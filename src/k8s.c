/* k8s.c -- see k8s.h. */
#include "k8s.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "http.h"
#include "json.h"
#include "log.h"
#include "metrics.h"
#include "podcache.h"
#include "util.h"

#define K8S_SA_DIR   "/var/run/secrets/kubernetes.io/serviceaccount"
#define K8S_CA_FILE  K8S_SA_DIR "/ca.crt"
#define K8S_TOKEN    K8S_SA_DIR "/token"

#define K8S_DEFAULT_HOST "kubernetes.default.svc"
static constexpr int K8S_DEFAULT_PORT = 443;

static constexpr unsigned K8S_BACKOFF_BASE = 1000u;
static constexpr unsigned K8S_BACKOFF_MAX  = 60000u;

/* Pods per LIST page. The size is chosen for memory, not for fewer round
 * trips, because the page size sets the peak memory of the parse. A pod is
 * about 11 KB of JSON and four times that once parsed, so 100 pods need about
 * 4 MB of arena. */
static constexpr unsigned K8S_LIST_PAGE = 100u;

/* The limit for one response and its two buffers (received and de-chunked).
 * An agent lists one node's pods in one response. That is at most 110 pods by
 * default, or 256 if configured, which is a few MB. A node with more data is
 * listed in pages. See list_too_large(). */
static constexpr unsigned K8S_MAX_LIST_BYTES = 8u * 1024 * 1024;

/* The lower limit for a paginated list, which the control plane uses. It is
 * nearly twice the size of a page of K8S_LIST_PAGE pods. The connection uses
 * at most six times this: two receive buffers and a parse four times the
 * size. Larger pods get smaller pages. See list_too_large(). */
static constexpr unsigned K8S_MAX_PAGE_BYTES = 2u * 1024 * 1024;

/* With allowWatchBookmarks, the apiserver writes regularly even when there
 * are no events. So a watch that is silent this long has a dead connection. */
static constexpr unsigned K8S_WATCH_IDLE_MS = 300000u;

/* Minimum time between watches, so that an apiserver or proxy that closes
 * them at once does not cause a reconnect storm. */
static constexpr unsigned K8S_REWATCH_MIN_MS = 250u;

/* A watch that lasts this long counts as working, even if it received
 * nothing. A refused watch ends within milliseconds. */
static constexpr uint64_t K8S_WATCH_PROVEN_MS = 30000u;

/* The longest wait before checking again for a resource whose API returned
 * 404 or 403. The waits start at one second and double, so they reach this
 * limit after nine checks. The early checks are quick because a wrong
 * absence, for example during a slow apiserver restart, removes the
 * resources from every agent. */
static constexpr unsigned K8S_ABSENT_RECHECK_MS = 5u * 60u * 1000u;

/* The number of 404s in a row before the agent accepts that the resource is
 * absent. A restarting apiserver returns 404 for its CRDs for a few seconds.
 * An uninstalled CRD returns 404 permanently. On the error backoff (1 s, then
 * 2 s, with 25% jitter), three responses span at least 2.25 s. */
static constexpr unsigned K8S_ABSENT_CONFIRMATIONS = 3u;

/* If objects are cached, the 404 must also last this long. Accepting the
 * 404 removes every team's routes, parsers and collect rules from every
 * agent. When a CRD is uninstalled normally, the watch first delivers the
 * deletion of its objects. So a 404 while objects are cached is nearly always
 * a restarting apiserver. */
static constexpr uint64_t K8S_ABSENT_HELD_MS = 60u * 1000u;

typedef enum {
    K8S_START = 0, /* nothing done yet, so start with a LIST */
    K8S_LISTING,
    K8S_WATCHING,
    K8S_REWATCH, /* the last watch ended cleanly, so start a new one soon */
    K8S_BACKOFF,
} k8s_state;

struct k8s {
    evloop      *loop;
    http_client *http;

    char     host[256];
    uint16_t port;
    char     node[256];
    bool     all_nodes;
    char    *ca_file;
    char    *token_file;
    bool     insecure;
    bool     plaintext;

    /* The collection path and the noun used in log messages. */
    char   path[256];
    char   what[32];
    size_t max_bytes;
    /* Objects per page. Halved when a page is too large. A node's list is
     * read whole from the watch cache until it is too large. After that,
     * `paged` is set. */
    unsigned page_limit;
    bool     paged;

    /* A 404 or 403 may mean "absent" instead of an error. See list_done. */
    bool absent_ok;
    bool absent;
    /* The number of 404s in a row, and when the first one arrived. */
    unsigned absent_strikes;
    uint64_t absent_since_ms;
    unsigned absent_looks; /* checks since the resource was found absent */

    uint64_t resync_ms;

    k8s_state state;
    unsigned  attempt;
    uint64_t  next_ms;
    uint64_t  resync_at_ms;
    /* The number of watches in a row that failed early, before any event and
     * before K8S_WATCH_PROVEN_MS. While this is nonzero, a successful list
     * does not end the outage. */
    unsigned  watch_strikes;
    uint64_t  watch_started_ms;
    /* Set when the current watch has delivered an event, which shows that
     * the watch works. */
    bool      watch_delivered;

    /* Set while a resync list runs during a working watch. If the list
     * fails, the watch resumes from resync_from. resync_attempt is a separate
     * backoff counter, because watch events keep resetting `attempt`. */
    bool      resyncing;
    /* Relist at the next tick, because the way objects are stored has
     * changed. */
    bool      relist_now;
    char      resync_from[32];
    unsigned  resync_attempt;

    char resource_version[32];
    /* The resourceVersion up to which the sink is complete: that of the last
     * completed list or applied event. Unlike resource_version, it does not
     * change during a relist or after an expiry, because the content of the
     * sink does not change then. */
    char watermark[32];
    /* The pagination token. It is opaque and contains its own
     * resourceVersion, so a continue request must not send one. */
    char     continue_token[2048];
    uint32_t list_kept;
    uint32_t list_seen; /* objects in the LIST, compared with list_kept */
    char token[8192];
    char auth[8256];

    /* The watch stream, joined into whole lines. */
    buf   stream;
    arena events;

    /* The sink owns the stored objects. For pods, the sink is `cache`,
     * wrapped by adapter functions. With an external sink, `cache` is
     * nullptr. */
    podcache       *cache;
    k8s_object_sink sink;

    char err[192];
    bool have_err;
    /* Set when the last list or watch failed. See k8s_failing(). */
    bool     failing;
    uint64_t failures; /* see k8s_failures() */

    metric *m_lists;
    metric *m_watches;
    metric *m_events;
    metric *m_errors[API_ERR_CAUSES]; /* failed requests, by cause */
    metric *m_stale;

    /* When the apiserver last confirmed the cache with a completed list or
     * an applied event. Failed attempts do not change it, so it measures the
     * length of an outage. */
    uint64_t last_good_ms;
    metric *m_pods;
};

/* ------------------------------------------------------------- plumbing -- */

/* Creates one series per cause at start, so that a rate exists before the
 * first failure. */
static void error_series(k8s *k, metric_family *family)
{
    for (unsigned i = 0; i < API_ERR_CAUSES; i++)
        k->m_errors[i] = metrics_series(family, api_error_name((api_error)i));
}

LA_PRINTF(4, 5) static void fail(k8s *k, uint64_t now_ms, api_error cause, const char *fmt, ...);
static void start_watch(k8s *k, uint64_t now_ms);

static void fail(k8s *k, uint64_t now_ms, api_error cause, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(k->err, sizeof(k->err), fmt, ap);
    va_end(ap);

    metric_inc(k->m_errors[(unsigned)cause < API_ERR_CAUSES ? cause : API_ERR_LOCAL]);

    /* A resync failed. The watch it interrupted was working, so resume the
     * watch from its last position and retry the resync later. Backing off
     * without a watch would miss every change in the meantime. */
    if (k->resyncing) {
        k->resyncing         = false;
        k->continue_token[0] = '\0';
        k->list_kept         = 0;
        k->list_seen         = 0;
        unsigned shift       = k->resync_attempt > 6 ? 6 : k->resync_attempt;
        uint64_t delay       = (uint64_t)K8S_BACKOFF_BASE << shift;
        if (delay > K8S_BACKOFF_MAX)
            delay = K8S_BACKOFF_MAX;
        delay = jitter_ms(delay);
        k->resync_attempt++;
        k->resync_at_ms = now_ms + delay;
        if (!k->have_err)
            log_warn("kubernetes: %s (a resync failed; the watch goes on, and the next resync "
                     "is in %llums)",
                     k->err, (unsigned long long)delay);
        else
            log_debug("kubernetes: %s (resync attempt %u)", k->err, k->resync_attempt);
        k->have_err = true;
        memcpy(k->resource_version, k->resync_from, sizeof(k->resource_version));
        start_watch(k, now_ms);
        return;
    }

    /* Retry from the first page. A continue token belongs to one snapshot,
     * and resuming from it could sweep away pods on pages that were never
     * read. The counters belong to one pass over the pages and are reset with
     * the token. */
    k->continue_token[0] = '\0';
    k->list_kept         = 0;
    k->list_seen         = 0;

    /* Six doublings exceed one minute. Capping the shift prevents overflow. */
    unsigned shift = k->attempt > 6 ? 6 : k->attempt;
    uint64_t delay = (uint64_t)K8S_BACKOFF_BASE << shift;
    if (delay > K8S_BACKOFF_MAX)
        delay = K8S_BACKOFF_MAX;
    delay = jitter_ms(delay);
    k->attempt++;

    k->state   = K8S_BACKOFF;
    k->next_ms = now_ms + delay;

    /* Warn once, then log at debug level. Records are still sent, with the
     * metadata from their paths only. */
    if (!k->have_err)
        log_warn("kubernetes: %s (enrichment is stale; retrying in %llums)", k->err,
                 (unsigned long long)delay);
    else
        log_debug("kubernetes: %s (attempt %u)", k->err, k->attempt);
    k->have_err = true;
    k->failing  = true;
    k->failures++;
}

/* The default sink: the podcache, wrapped in the callback table. */
static void cache_mark_unseen(void *ud)
{
    podcache_mark_unseen(ud);
}

static bool cache_put(void *ud, const json_value *obj)
{
    return podcache_put(ud, obj);
}

static void cache_remove(void *ud, const char *uid)
{
    podcache_remove(ud, uid);
}

static void cache_sweep(void *ud, uint64_t below)
{
    podcache_sweep(ud, below);
}

/* Returns the sweep watermark for the list just read. A consistent read is
 * complete, so this returns UINT64_MAX. The per-node list reads the watch
 * cache, which can lag behind the last watch. So this returns the list's
 * resourceVersion, and the sweep keeps entries newer than that. */
static uint64_t list_watermark(const k8s *k)
{
    if (k->all_nodes || k->paged)
        return UINT64_MAX;
    return strtoull(k->resource_version, nullptr, 10);
}

static bool cache_synced(void *ud)
{
    return podcache_synced(ud);
}

static void cache_set_synced(void *ud)
{
    podcache_set_synced(ud, true);
}

/* -------------------------------------------------------------- listing -- */

static void start_list(k8s *k, uint64_t now_ms);

static bool read_token(k8s *k)
{
    if (!k->token_file) {
        k->token[0] = '\0';
        return true;
    }
    return token_file_read(k->token_file, k->token, sizeof(k->token));
}

static size_t auth_headers(k8s *k, http_header *hdrs, size_t cap)
{
    size_t n = 0;
    if (n < cap)
        hdrs[n++] = (http_header){ "Accept", "application/json" };
    if (k->token[0] && n < cap) {
        snprintf(k->auth, sizeof(k->auth), "Bearer %s", k->token);
        hdrs[n++] = (http_header){ "Authorization", k->auth };
    }
    return n;
}

/* Handles a 404 or 403 that is taken as "not installed". Empties the sink,
 * marks it synced, and checks again on a slow timer that does not count as
 * an error. This way an uninstalled CRD does not look like an outage. */
static void list_absent(k8s *k, uint64_t now_ms, int status)
{
    k->continue_token[0] = '\0';
    k->list_kept         = 0;
    k->list_seen         = 0;
    k->resyncing         = false;
    k->absent_strikes    = 0;

    k->sink.mark_unseen(k->sink.ud);
    k->sink.sweep(k->sink.ud, UINT64_MAX);
    k->sink.set_synced(k->sink.ud);

    if (!k->absent) {
        k->absent_looks = 0;
        if (status == 403)
            log_warn("kubernetes: HTTP 403 listing %s -- the service account lacks "
                     "get/list/watch on them; treating the resource as empty and "
                     "checking again, within minutes and then every %u",
                     k->what, K8S_ABSENT_RECHECK_MS / 60000u);
        else
            log_info("kubernetes: the %s API is not installed; treating it as empty "
                     "and checking again, within minutes and then every %u",
                     k->what, K8S_ABSENT_RECHECK_MS / 60000u);
    }
    unsigned shift = k->absent_looks > 16 ? 16 : k->absent_looks;
    uint64_t wait  = (uint64_t)K8S_BACKOFF_BASE << shift;
    if (wait > K8S_ABSENT_RECHECK_MS)
        wait = K8S_ABSENT_RECHECK_MS;
    k->absent_looks++;
    k->absent       = true;
    k->attempt      = 0;
    k->have_err     = false;
    k->last_good_ms = now_ms; /* a 404 or 403 is a valid, current response */
    k->failing      = false;
    k->state        = K8S_BACKOFF;
    k->next_ms      = now_ms + jitter_ms(wait);
}

/* Called when a list response exceeded max_bytes. The same request would
 * fail again, so this function makes the page smaller. A node's whole list
 * from the watch cache becomes a paged consistent read, which costs an etcd
 * read. A paged list requests half as many objects. The change is permanent.
 * Returns false if the page is already one object. */
static bool list_too_large(k8s *k)
{
    if (!k->all_nodes && !k->paged) {
        k->paged = true;
        log_warn("kubernetes: this node's %s are more than %zu bytes in one response; listing "
                 "them %u at a time",
                 k->what, k->max_bytes, k->page_limit);
        return true;
    }
    if (k->page_limit <= 1)
        return false;
    k->page_limit /= 2;
    log_warn("kubernetes: a page of %s was more than %zu bytes; asking for %u at a time", k->what,
             k->max_bytes, k->page_limit);
    return true;
}

static void list_done(void *ud, const http_response *r)
{
    k8s     *k   = ud;
    uint64_t now = now_mono_ms();

    if (!r->ok) {
        /* The response was too large. Restart at once with smaller pages and
         * no backoff. This does not apply to a head that is too large or a
         * response that was cut off, because smaller pages do not fix those. */
        if (r->too_long && list_too_large(k)) {
            k->continue_token[0] = '\0';
            k->list_kept         = 0;
            k->list_seen         = 0;
            start_list(k, now);
            return;
        }
        fail(k, now, api_error_of(r), "listing %s: %s", k->what, r->error);
        return;
    }
    if (k->absent_ok && (r->status == 404 || r->status == 403)) {
        /* The resource is already treated as absent. It stays empty. */
        if (k->absent) {
            list_absent(k, now, r->status);
            return;
        }
        bool held = k->sink.synced(k->sink.ud);
        /* If objects are cached, a 403 does not show whether the resource
         * exists. It can come from a role that loses a verb during a rollout,
         * or from a webhook that is briefly down. Keep the objects. The
         * staleness gauge shows how long this lasts. */
        if (held && r->status == 403) {
            fail(k, now, API_ERR_FORBIDDEN,
                 "listing %s: HTTP 403 -- the service account lacks list on them; keeping "
                 "the %s held as they were",
                 k->what, k->what);
            return;
        }
        /* A 404 means an uninstalled CRD, or briefly a restarting apiserver.
         * A 403 with no cached objects means a role without the verb, or a
         * webhook that is not up yet. The response is accepted only if it
         * persists. If objects are cached, it must also last
         * K8S_ABSENT_HELD_MS. A control plane that accepted the first
         * response would send every agent a document with no LogConfigs. */
        if (k->absent_strikes++ == 0)
            k->absent_since_ms = now;
        if (k->absent_strikes >= K8S_ABSENT_CONFIRMATIONS &&
            (!held || now - k->absent_since_ms >= K8S_ABSENT_HELD_MS)) {
            if (held)
                log_info("kubernetes: the %s API has answered 404 %u times over %llums; it is "
                         "gone",
                         k->what, k->absent_strikes,
                         (unsigned long long)(now - k->absent_since_ms));
            list_absent(k, now, r->status);
            return;
        }
        if (held) {
            bool resync = k->resyncing;
            fail(k, now, API_ERR_NOT_FOUND, "listing %s: HTTP 404 -- keeping the %s held until the answer persists",
                 k->what, k->what);
            /* Retry when K8S_ABSENT_HELD_MS has passed, not after a longer
             * backoff. A failed resync retries at resync_at_ms, any other
             * failure at next_ms. */
            uint64_t  due  = k->absent_since_ms + K8S_ABSENT_HELD_MS;
            uint64_t *next = resync ? &k->resync_at_ms : &k->next_ms;
            if (due > now && *next > due)
                *next = due;
            return;
        }
        /* No objects are cached. Retry on the error backoff, but do not
         * count an error. */
        log_debug("kubernetes: listing %s: HTTP %d; asking again before taking them for absent",
                  k->what, r->status);
        k->continue_token[0] = '\0';
        k->list_kept         = 0;
        k->list_seen         = 0;
        k->state             = K8S_BACKOFF;
        k->next_ms = now + jitter_ms((uint64_t)K8S_BACKOFF_BASE << (k->absent_strikes - 1));
        return;
    }
    /* A bad token. The token is read again for every request, so a fixed
     * token is picked up. */
    if (r->status == 401) {
        fail(k, now, API_ERR_UNAUTHORIZED,
             "listing %s: HTTP 401 -- the apiserver does not accept the token%s%s; it is read "
             "again for every request",
             k->what, k->token_file ? " in " : "", k->token_file ? k->token_file : "");
        return;
    }
    if (r->status == 403) {
        fail(k, now, API_ERR_FORBIDDEN, "listing %s: HTTP 403 -- the service account needs get/list/watch on %s",
             k->what, k->what);
        return;
    }
    if (r->status != 200) {
        fail(k, now, api_error_of(r), "listing %s: HTTP %d", k->what, r->status);
        return;
    }

    arena       a;
    arena_init(&a, 64 * 1024);
    json_value *doc = json_parse_object(&a, r->body, r->body_len);
    if (!doc) {
        arena_free(&a);
        fail(k, now, API_ERR_ANSWER, "listing %s: the response was not JSON", k->what);
        return;
    }

    const json_value *meta = json_object_get(doc, "metadata");
    if (!jstr_copy(k->resource_version, sizeof(k->resource_version),
                   jstr_of(json_object_get(meta, "resourceVersion")))) {
        arena_free(&a);
        fail(k, now, API_ERR_ANSWER, "listing %s: no usable resourceVersion", k->what);
        return;
    }

    /* A LIST is complete, so objects that it does not contain are removed.
     * Mark on the first page and sweep after the last one. Otherwise objects
     * from earlier pages would be deleted. */
    if (!k->continue_token[0])
        k->sink.mark_unseen(k->sink.ud);

    const json_value *items = json_object_get(doc, "items");
    if (items && items->kind == JSON_ARRAY) {
        k->list_seen += items->u.arr.count;
        for (uint32_t i = 0; i < items->u.arr.count; i++)
            if (k->sink.put(k->sink.ud, items->u.arr.items[i]))
                k->list_kept++;
    }

    /* Check for more pages. A list from the watch cache returns no continue
     * token. */
    jstr cont = jstr_of(json_object_get(meta, "continue"));
    if (cont.s && cont.len > 0) {
        if (!jstr_copy(k->continue_token, sizeof(k->continue_token), cont)) {
            arena_free(&a);
            fail(k, now, API_ERR_ANSWER, "listing %s: the continue token was too long", k->what);
            return;
        }
        arena_free(&a);
        start_list(k, now);
        return;
    }

    k->continue_token[0] = '\0';
    uint32_t kept        = k->list_kept;
    uint32_t seen        = k->list_seen;
    k->list_kept         = 0;
    k->list_seen         = 0;
    k->sink.sweep(k->sink.ud, list_watermark(k));
    memcpy(k->watermark, k->resource_version, sizeof(k->watermark));

    arena_free(&a);

    metric_inc(k->m_lists);
    k->last_good_ms = now;
    k->failing      = false;
    /* A successful list ends an outage, unless watches keep failing early.
     * That happens with a role that has list but not watch, or with an
     * apiserver that drops long requests. Resetting the backoff then would
     * cause a full list and a refused watch every second. So the backoff
     * keeps growing until a watch works. */
    if (k->watch_strikes == 0) {
        k->attempt  = 0;
        k->have_err = false;
    }
    k->absent         = false;
    k->absent_strikes = 0;
    k->resyncing      = false;
    k->resync_attempt = 0;
    if (!k->sink.synced(k->sink.ud))
        log_info("kubernetes: %u %s %s", kept, k->what,
                 k->all_nodes ? "in the cluster" : "on this node");
    else
        log_debug("kubernetes: relisted, %u %s", kept, k->what);
    if (kept < seen)
        log_warn("kubernetes: the cache took %u of the %u %s listed; the rest are unknown to "
                 "it -- raise enrich.kubernetes.max_pods",
                 kept, seen, k->what);
    k->sink.set_synced(k->sink.ud);
    k->resync_at_ms = now + jitter_ms(k->resync_ms);

    start_watch(k, now);
}

static void start_list(k8s *k, uint64_t now_ms)
{
    if (!read_token(k)) {
        fail(k, now_ms, API_ERR_TOKEN, "cannot read the service-account token from %s", k->token_file);
        return;
    }

    /* Room for the path, a node selector and a continue token. Escaping can
     * triple the token's 2048 bytes, and truncation would corrupt it. */
    char path[8192];
    /* resourceVersion=0 reads the apiserver's watch cache. The watch cache
     * is indexed by spec.nodeName and costs no etcd read. It may lag, which
     * is safe because the watch resumes from the version that the list
     * returns. Without resourceVersion=0, the LIST scans every pod in etcd,
     * even for one node. But the watch cache ignores `limit` and returns the
     * whole collection, which has no size bound in a cluster. So the control
     * plane, and a node too large for one response, use consistent reads in
     * pages.
     *
     * A continue request sends no resourceVersion. The token holds the
     * position and the snapshot's resourceVersion, and sending both is an
     * error. */
    int n = snprintf(path, sizeof(path), "%s?limit=%u", k->path, k->page_limit);
    if (!k->all_nodes)
        n += snprintf(path + n, sizeof(path) - (size_t)n, "&fieldSelector=spec.nodeName=%s",
                      k->node);
    if (k->continue_token[0]) {
        char esc[sizeof(k->continue_token) * 3];
        if (!url_escape_query(esc, sizeof(esc), k->continue_token)) {
            fail(k, now_ms, API_ERR_LOCAL, "listing %s: the continue token did not fit", k->what);
            return;
        }
        snprintf(path + n, sizeof(path) - (size_t)n, "&continue=%s", esc);
    } else if (!k->all_nodes && !k->paged) {
        snprintf(path + n, sizeof(path) - (size_t)n, "&resourceVersion=0");
    }

    http_header hdrs[2];
    size_t      nh = auth_headers(k, hdrs, _Countof(hdrs));

    /* A list that starts from the first page stores every object again. It
     * counts as the relist that k8s_list_again requested. */
    if (!k->continue_token[0])
        k->relist_now = false;
    k->state = K8S_LISTING;
    if (!http_request(k->http, "GET", path, hdrs, nh, nullptr, 0, list_done, k))
        fail(k, now_ms, API_ERR_LOCAL, "could not start listing %s", k->what);
}

/* --------------------------------------------------------------- watch -- */

/* Handles a watch that the apiserver expired because its resourceVersion is
 * too old, and schedules a relist. After a watch that worked (it delivered an
 * event or lasted K8S_WATCH_PROVEN_MS), the relist starts at once. A watch
 * that expired as soon as it opened counts as a strike, and the relist backs
 * off (1, 2, 4 s and so on). Relisting at once in that case would mean a full
 * list every few milliseconds. */
static void watch_expired(k8s *k, uint64_t now_ms)
{
    k->resource_version[0] = '\0';
    bool young = !k->watch_delivered && now_ms - k->watch_started_ms < K8S_WATCH_PROVEN_MS;
    if (!young) {
        log_debug("kubernetes: the watch was expired by the apiserver; relisting");
        k->watch_strikes = 0;
        k->state         = K8S_START;
        k->next_ms       = now_ms;
        return;
    }
    k->watch_strikes++;
    unsigned shift = k->watch_strikes - 1 > 6 ? 6 : k->watch_strikes - 1;
    uint64_t delay = (uint64_t)K8S_BACKOFF_BASE << shift;
    if (delay > K8S_BACKOFF_MAX)
        delay = K8S_BACKOFF_MAX;
    delay = jitter_ms(delay);
    if (k->watch_strikes == 3)
        log_warn("kubernetes: every watch of %s is expired as it opens; relisting with a "
                 "backoff, %llums now",
                 k->what, (unsigned long long)delay);
    else
        log_debug("kubernetes: the watch was expired as it opened; relisting in %llums",
                  (unsigned long long)delay);
    k->state   = K8S_BACKOFF;
    k->next_ms = now_ms + delay;
}

/* Handles one watch event: {"type":"ADDED","object":{...a Pod...}}. */
static void handle_event(k8s *k, const char *line, size_t len)
{
    arena_reset(&k->events);

    json_value *ev = json_parse_object(&k->events, line, len);
    if (!ev)
        return;

    jstr              type = jstr_of(json_object_get(ev, "type"));
    const json_value *obj  = json_object_get(ev, "object");
    if (!type.s || !obj)
        return;

    metric_inc(k->m_events);

    if (JSTR_IS(type, "ERROR")) {
        /* Usually 410 Gone. It does not confirm the cache and does not show
         * that the watch works. */
        http_disconnect(k->http);
        watch_expired(k, now_mono_ms());
        return;
    }

    k->last_good_ms = now_mono_ms();
    k->failing      = false;
    /* Any other event shows that the watch works, so the next failure starts
     * a new outage. */
    k->watch_strikes   = 0;
    k->attempt         = 0;
    k->have_err        = false;
    k->watch_delivered = true;

    /* Every object, including a bookmark, carries the resourceVersion to
     * resume from. */
    const json_value *meta = json_object_get(obj, "metadata");
    bool              moved = jstr_copy(k->resource_version, sizeof(k->resource_version),
                                        jstr_of(json_object_get(meta, "resourceVersion")));
    /* The event is applied below before anything can read the watermark. A
     * bookmark means that the stream is complete up to its version. */
    if (moved)
        memcpy(k->watermark, k->resource_version, sizeof(k->watermark));

    if (JSTR_IS(type, "BOOKMARK"))
        return;

    if (JSTR_IS(type, "DELETED")) {
        char uid[PODCACHE_UID_MAX];
        if (jstr_copy(uid, sizeof(uid), jstr_of(json_object_get(meta, "uid"))))
            k->sink.remove(k->sink.ud, uid);
        return;
    }

    /* ADDED and MODIFIED both carry the current state of the object. */
    k->sink.put(k->sink.ud, obj);
}

/* The capacity that the watch's line buffer keeps between events. A pod's
 * line is a few KiB, more with a large annotation. */
static constexpr size_t K8S_STREAM_KEEP = 64u * 1024u;

static bool watch_chunk(void *ud, const char *data, size_t len)
{
    k8s *k = ud;

    if (buf_append(&k->stream, data, len) != 0)
        return false;

    /* Each line is one JSON object. A partial line stays in the buffer until
     * the rest arrives. */
    size_t start = 0;
    for (size_t i = 0; i < k->stream.len; i++) {
        if (k->stream.p[i] != '\n')
            continue;
        if (i > start)
            handle_event(k, k->stream.p + start, i - start);
        start = i + 1;
        /* An ERROR event ended the watch. The relist covers the remaining
         * events. */
        if (k->state != K8S_WATCHING) {
            buf_reset(&k->stream);
            buf_shrink(&k->stream, K8S_STREAM_KEEP);
            return true;
        }
    }

    if (start > 0) {
        memmove(k->stream.p, k->stream.p + start, k->stream.len - start);
        k->stream.len -= start;
    }
    /* A large event grows the buffer. Release the extra memory. */
    buf_compact(&k->stream, K8S_STREAM_KEEP);
    /* An incomplete event larger than max_bytes is an error. */
    return k->stream.len <= k->max_bytes;
}

static void watch_done(void *ud, const http_response *r)
{
    k8s     *k   = ud;
    uint64_t now = now_mono_ms();

    buf_reset(&k->stream);
    buf_shrink(&k->stream, K8S_STREAM_KEEP);

    /* A clean end is normal, because the apiserver closes watches on its own
     * schedule. Resume from the last position. Only failures back off. */
    if (r->ok && r->status == 200) {
        log_debug("kubernetes: the watch ended; resuming");
        k->watch_strikes = 0;
        k->attempt       = 0;
        k->have_err      = false;
        k->failing       = false;
        k->state         = K8S_REWATCH;
        k->next_ms       = now + K8S_REWATCH_MIN_MS;
        return;
    }
    if (r->ok && r->status == 410) {
        watch_expired(k, now);
        return;
    }
    if (r->ok && k->absent_ok && r->status == 404) {
        /* The API disappeared during the watch, because a CRD was
         * uninstalled or the apiserver is restarting. The following lists
         * show which one. */
        k->resource_version[0] = '\0';
        k->state               = K8S_START;
        k->next_ms             = now;
        return;
    }
    /* A watch that lasted K8S_WATCH_PROVEN_MS was working. This failure is a
     * new outage, and the backoff starts from the minimum. A watch that
     * failed early counts as a strike. */
    if (now - k->watch_started_ms >= K8S_WATCH_PROVEN_MS) {
        k->watch_strikes = 0;
        k->attempt       = 0;
        k->have_err      = false;
    } else {
        k->watch_strikes++;
    }
    if (!r->ok)
        fail(k, now, api_error_of(r), "watching %s: %s", k->what, r->error);
    else
        fail(k, now, api_error_of(r), "watching %s: HTTP %d", k->what, r->status);
}

static void start_watch(k8s *k, uint64_t now_ms)
{
    if (!k->resource_version[0]) {
        k->state   = K8S_START;
        k->next_ms = now_ms;
        return;
    }
    if (!read_token(k)) {
        fail(k, now_ms, API_ERR_TOKEN, "cannot read the service-account token from %s", k->token_file);
        return;
    }

    char path[640];
    /* No timeoutSeconds. The apiserver picks a random timeout for each watch
     * so that clients do not all reconnect at once. A fixed timeout would
     * prevent that. */
    if (k->all_nodes)
        snprintf(path, sizeof(path), "%s?watch=1&resourceVersion=%s&allowWatchBookmarks=true",
                 k->path, k->resource_version);
    else
        snprintf(path, sizeof(path),
                 "%s?fieldSelector=spec.nodeName=%s&watch=1&resourceVersion=%s"
                 "&allowWatchBookmarks=true",
                 k->path, k->node, k->resource_version);

    http_header hdrs[2];
    size_t      nh = auth_headers(k, hdrs, _Countof(hdrs));

    buf_reset(&k->stream);
    buf_shrink(&k->stream, K8S_STREAM_KEEP);
    k->state            = K8S_WATCHING;
    k->watch_started_ms = now_ms;
    k->watch_delivered  = false;
    metric_inc(k->m_watches);
    if (!http_request_stream(k->http, "GET", path, hdrs, nh, nullptr, 0, watch_chunk, watch_done, k))
        fail(k, now_ms, API_ERR_LOCAL, "could not start watching %s", k->what);
}

/* ----------------------------------------------------------------- api -- */

void k8s_pod_meta(k8s *k, pod_meta *out)
{
    if (k->cache)
        podcache_pod_meta(k->cache, out);
    else
        *out = (pod_meta){ 0 };
}

int k8s_keep_first(k8s *k, const char *key)
{
    int changed = k->cache ? podcache_keep_first(k->cache, key) : 0;
    if (changed > 0)
        k8s_list_again(k);
    return changed;
}

void k8s_list_again(k8s *k)
{
    /* While watching, k8s_tick starts the relist at the next tick. A list
     * that is already running may have stored pages the old way. That list
     * ends in a watch, which then relists. A list that has not started yet
     * is the relist (see start_list). */
    k->relist_now = true;
}

podcache *k8s_podcache(k8s *k)
{
    return k->cache;
}

const char *k8s_resource_version(const k8s *k)
{
    return k->watermark;
}

bool k8s_ready(const k8s *k)
{
    return k->sink.synced(k->sink.ud);
}

bool k8s_absent(const k8s *k)
{
    return k->absent;
}

bool k8s_failing(const k8s *k)
{
    return k && k->failing;
}

uint64_t k8s_failures(const k8s *k)
{
    return k ? k->failures : 0;
}

uint64_t k8s_stale_seconds(const k8s *k, uint64_t now_ms)
{
    if (!k || !k->last_good_ms || now_ms <= k->last_good_ms)
        return 0;
    return (now_ms - k->last_good_ms) / 1000u;
}

uint64_t k8s_tick(k8s *k, uint64_t now_ms)
{
    http_tick(k->http, now_ms);

    /* Set on every tick, not on change, because the value grows while
     * nothing happens. */
    metric_set(k->m_stale, k8s_stale_seconds(k, now_ms));

    switch (k->state) {
    case K8S_LISTING:
        return 100;

    case K8S_WATCHING:
        /* A periodic relist repairs the cache if the watch missed an event
         * without an error. */
        if ((k->resync_ms && now_ms >= k->resync_at_ms) || k->relist_now) {
            k->relist_now = false;
            http_disconnect(k->http);
            k->resyncing = true;
            memcpy(k->resync_from, k->resource_version, sizeof(k->resync_from));
            start_list(k, now_ms);
            return 100;
        }
        return k->resync_ms ? k->resync_at_ms - now_ms : 60000;

    case K8S_REWATCH:
        if (now_ms < k->next_ms)
            return k->next_ms - now_ms;
        start_watch(k, now_ms);
        return 100;

    case K8S_BACKOFF:
        if (now_ms < k->next_ms)
            return k->next_ms - now_ms;
        start_list(k, now_ms);
        return 100;

    case K8S_START:
        start_list(k, now_ms);
        return 100;
    }
    return 1000;
}

/* ----------------------------------------------------------- lifecycle -- */

k8s *k8s_new(evloop *l, const k8s_config *cfg)
{
    if (!cfg->all_nodes && (!cfg->node || !*cfg->node)) {
        log_error("kubernetes enrichment needs $NODE_NAME to know whose pods to watch; "
                  "set it from the Downward API or turn enrich.kubernetes off");
        return nullptr;
    }
    /* A partial resource description is a bug in the caller, so do not fill
     * in defaults. */
    if (cfg->sink && (!cfg->path || !cfg->what || !cfg->m_lists || !cfg->m_watches ||
                      !cfg->m_events || !cfg->errors || !cfg->m_stale)) {
        log_error("kubernetes: an external sink needs path, what and its own metrics");
        return nullptr;
    }

    k8s *k = calloc(1, sizeof(*k));
    if (!k)
        return nullptr;

    k->loop      = l;
    k->resync_ms = cfg->resync_ms;
    k->insecure  = cfg->insecure;
    k->plaintext = cfg->plaintext;
    k->all_nodes = cfg->all_nodes;
    k->absent_ok = cfg->absent_ok;
    k->last_good_ms = now_mono_ms();
    k->max_bytes = cfg->max_response_bytes  ? cfg->max_response_bytes
                   : cfg->all_nodes         ? K8S_MAX_PAGE_BYTES
                                            : K8S_MAX_LIST_BYTES;
    k->page_limit = K8S_LIST_PAGE;
    str_copy(k->path, sizeof(k->path), cfg->path ? cfg->path : "/api/v1/pods");
    str_copy(k->what, sizeof(k->what), cfg->what ? cfg->what : "pods");
    if (cfg->node)
        str_copy(k->node, sizeof(k->node), cfg->node);
    arena_init(&k->events, 16 * 1024);

    const char *host = K8S_DEFAULT_HOST;
    uint16_t    port = K8S_DEFAULT_PORT;
    char        hostbuf[256];

    if (cfg->endpoint && *cfg->endpoint) {
        const char *colon = strrchr(cfg->endpoint, ':');
        if (colon && colon[1]) {
            size_t n = (size_t)(colon - cfg->endpoint);
            if (n >= sizeof(hostbuf))
                n = sizeof(hostbuf) - 1;
            memcpy(hostbuf, cfg->endpoint, n);
            hostbuf[n] = '\0';
            host       = hostbuf;
            if (!parse_port(colon + 1, &port))
                log_warn("\"%s\" is not host:port with a port in 1-65535; using port %u",
                         cfg->endpoint, (unsigned)port);
        } else {
            host = cfg->endpoint;
        }
    } else {
        const char *env_host = getenv("KUBERNETES_SERVICE_HOST");
        const char *env_port = getenv("KUBERNETES_SERVICE_PORT");
        if (env_host && *env_host)
            host = env_host;
        if (env_port && *env_port)
            if (!parse_port(env_port, &port))
                log_warn("KUBERNETES_SERVICE_PORT \"%s\" is not a port; using %u", env_port,
                         (unsigned)port);
    }
    str_copy(k->host, sizeof(k->host), host);
    k->port = port;

    if (!k->plaintext) {
        const char *ca = cfg->ca_file ? cfg->ca_file : K8S_CA_FILE;
        if (!(k->ca_file = strdup(ca)))
            goto fail;
    }
    const char *tok = cfg->token_file ? cfg->token_file : K8S_TOKEN;
    if (*tok && !(k->token_file = strdup(tok)))
        goto fail;

    http_config hcfg = {
        .host               = k->host,
        .port               = k->port,
        .tls                = !k->plaintext,
        .ca_file            = k->ca_file,
        .insecure           = k->insecure,
        .connect_timeout_ms = 10000,
        .request_timeout_ms = K8S_WATCH_IDLE_MS,
        .max_response_bytes = k->max_bytes,
    };
    k->http = http_new(l, &hcfg);
    if (!k->http)
        goto fail;

    if (cfg->sink) {
        /* An external sink comes with its own metrics. See k8s_config.path. */
        k->sink      = *cfg->sink;
        k->m_lists   = cfg->m_lists;
        k->m_watches = cfg->m_watches;
        k->m_events  = cfg->m_events;
        error_series(k, cfg->errors);
        k->m_stale   = cfg->m_stale;
    } else {
        k->m_lists = metrics_series(
            metrics_define("logagent_k8s_lists_total", METRIC_COUNTER,
                           "Pod LIST requests that succeeded.", nullptr), nullptr);
        k->m_watches = metrics_series(
            metrics_define("logagent_k8s_watches_total", METRIC_COUNTER,
                           "Pod WATCH requests started.", nullptr), nullptr);
        k->m_events = metrics_series(
            metrics_define("logagent_k8s_events_total", METRIC_COUNTER,
                           "Watch events received.", nullptr), nullptr);
        error_series(k, metrics_define("logagent_k8s_errors_total", METRIC_COUNTER,
                                       "Failed apiserver requests for pods, by cause. No response, "
                                       "by how far the attempt got: resolve, connect, tls, "
                                       "timeout, connection. A response: unauthorized (401, the "
                                       "token), forbidden (403, the service account's role), "
                                       "not_found (404, a resource the apiserver does not serve), "
                                       "conflict (409), throttled (429), server (5xx), rejected "
                                       "(any other status). Neither: token (the token file could "
                                       "not be read), answer (a response that could not be used), "
                                       "local (a request that could not be built or started).",
                                       "cause"));
        /* Both roles use the same metric name. The role label distinguishes
         * them. */
        k->m_stale = metrics_series(
            metrics_define("logagent_k8s_stale_seconds", METRIC_GAUGE,
                           "Seconds since the apiserver last confirmed the cache.", nullptr),
            nullptr);
        /* The cluster's pods and a node's pods are different counts, so they
         * have different metric names. */
        k->m_pods = k->all_nodes
                        ? metrics_series(metrics_define("logagent_cp_pods", METRIC_GAUGE,
                                                        "Pods in the cluster, in the cache.",
                                                        nullptr),
                                         nullptr)
                        : metrics_series(metrics_define("logagent_k8s_pods", METRIC_GAUGE,
                                                        "Pods on this node in the cache.",
                                                        nullptr),
                                         nullptr);

        podcache_config pcfg = {
            .max_labels_per_pod = cfg->max_labels_per_pod,
            .max_pods           = cfg->max_pods,
            .pods               = k->m_pods,
            .keep_first    = cfg->keep_first,
            /* A cluster-wide watch is the control plane. It needs each pod's
             * node and IPs, and more hash buckets for a whole cluster. */
            .track_node = cfg->all_nodes,
            .buckets    = cfg->all_nodes ? 4096 : 256,
            .namespaces = cfg->namespaces,
        };
        if (!(k->cache = podcache_new(&pcfg)))
            goto fail;

        k->sink = (k8s_object_sink){
            .mark_unseen = cache_mark_unseen,
            .put         = cache_put,
            .remove      = cache_remove,
            .sweep       = cache_sweep,
            .synced      = cache_synced,
            .set_synced  = cache_set_synced,
            .ud          = k->cache,
        };
    }

    if (k->all_nodes)
        log_info("kubernetes: watching every one of the cluster's %s via %s://%s:%u", k->what,
                 k->plaintext ? "http" : "https", k->host, (unsigned)k->port);
    else
        log_info("kubernetes: watching %s on %s via %s://%s:%u", k->what, k->node,
                 k->plaintext ? "http" : "https", k->host, (unsigned)k->port);
    return k;

fail:
    podcache_free(k->cache);
    http_free(k->http);
    free(k->ca_file);
    free(k->token_file);
    arena_free(&k->events);
    free(k);
    return nullptr;
}

void k8s_free(k8s *k)
{
    if (!k)
        return;
    podcache_free(k->cache);
    http_free(k->http);
    free(k->ca_file);
    free(k->token_file);
    buf_free(&k->stream);
    arena_free(&k->events);
    free(k);
}
