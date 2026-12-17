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

/* Pods per LIST page, set for memory rather than round trips: the page sets
 * the parse's peak. A pod is about 11 KB of JSON and four times that parsed,
 * so a hundred is about 4 MB of arena. */
static constexpr unsigned K8S_LIST_PAGE = 100u;

/* The ceiling on one response and its two buffers (received, de-chunked).
 * An agent's list is one node's pods in one response: at most 110 by default,
 * 256 if configured, a few MB. A heavier node is listed in pages: see
 * list_too_large(). */
static constexpr unsigned K8S_MAX_LIST_BYTES = 8u * 1024 * 1024;

/* The tighter ceiling for a paginated list (the control plane): nearly twice
 * a page of K8S_LIST_PAGE pods. The connection costs at most six times this:
 * two receive buffers and a parse four times the size. Fatter pods get smaller
 * pages: see list_too_large(). */
static constexpr unsigned K8S_MAX_PAGE_BYTES = 2u * 1024 * 1024;

/* With allowWatchBookmarks the apiserver writes regularly even with no
 * events, so a watch silent this long is a dead connection. */
static constexpr unsigned K8S_WATCH_IDLE_MS = 300000u;

/* Minimum gap between watches, so an apiserver (or proxy) that closes them
 * at once does not cause a reconnect storm. */
static constexpr unsigned K8S_REWATCH_MIN_MS = 250u;

/* A watch that lasts this long worked, even if quiet; a refused watch ends
 * within milliseconds. */
static constexpr uint64_t K8S_WATCH_PROVEN_MS = 30000u;

/* The longest wait before looking again for a resource whose API answered
 * 404 or 403. The first waits start at one second and double, reaching this
 * after nine: a wrong absence (a slow apiserver restart) strips every agent
 * of the resources. */
static constexpr unsigned K8S_ABSENT_RECHECK_MS = 5u * 60u * 1000u;

/* A 404 is believed after this many in a row. A restarting apiserver gives
 * 404 for its CRDs for seconds, an uninstalled CRD for good. On the error
 * backoff (1 s, then 2 s, 25% jitter) three span at least 2.25 s. */
static constexpr unsigned K8S_ABSENT_CONFIRMATIONS = 3u;

/* With objects held, the 404 must also last this long. Believing it removes
 * every team's routes, parsers and collect rules from every agent, and a CRD
 * uninstalled normally has its objects deleted through the watch first: a 404
 * with objects held is nearly always a restarting apiserver. */
static constexpr uint64_t K8S_ABSENT_HELD_MS = 60u * 1000u;

typedef enum {
    K8S_START = 0, /* nothing yet: LIST */
    K8S_LISTING,
    K8S_WATCHING,
    K8S_REWATCH, /* the last watch ended cleanly; open another shortly */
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

    /* The collection path and the noun for log lines. */
    char   path[256];
    char   what[32];
    size_t max_bytes;
    /* Objects per page, halved when a page is too large. A node's list is
     * read whole from the watch cache until it is too large, then `paged`. */
    unsigned page_limit;
    bool     paged;

    /* 404/403 may mean "absent" rather than an error; see list_done. */
    bool absent_ok;
    bool absent;
    /* 404s in a row, and when the first came. */
    unsigned absent_strikes;
    uint64_t absent_since_ms;
    unsigned absent_looks; /* looks again since the absence was believed */

    uint64_t resync_ms;

    k8s_state state;
    unsigned  attempt;
    uint64_t  next_ms;
    uint64_t  resync_at_ms;
    /* Watches in a row that failed young: before any event and before
     * K8S_WATCH_PROVEN_MS. While nonzero, a good list ends no outage. */
    unsigned  watch_strikes;
    uint64_t  watch_started_ms;
    /* The current watch has delivered an event: it worked. */
    bool      watch_delivered;

    /* A resync list is running under a working watch; if it fails the watch
     * resumes from resync_from. resync_attempt is its own backoff, since
     * watch events keep resetting `attempt`. */
    bool      resyncing;
    /* Relist at once: how objects are stored has changed. */
    bool      relist_now;
    char      resync_from[32];
    unsigned  resync_attempt;

    char resource_version[32];
    /* The resourceVersion the sink is complete up to: the last completed list
     * or applied event. Unlike resource_version it holds still during a
     * relist and after an expiry, since the sink still holds the same. */
    char watermark[32];
    /* The pagination token: opaque, with its own resourceVersion, so a
     * continue request must not send one. */
    char     continue_token[2048];
    uint32_t list_kept;
    uint32_t list_seen; /* and how many the LIST carried, for the difference */
    char token[8192];
    char auth[8256];

    /* The watch stream, reassembled into whole lines. */
    buf   stream;
    arena events;

    /* The sink owns what is remembered: for pods, `cache` behind adapters;
     * with an external sink, `cache` is nullptr. */
    podcache       *cache;
    k8s_object_sink sink;

    char err[192];
    bool have_err;
    /* The last list or watch failed; see k8s_failing(). */
    bool     failing;
    uint64_t failures; /* see k8s_failures() */

    metric *m_lists;
    metric *m_watches;
    metric *m_events;
    metric *m_errors[API_ERR_CAUSES]; /* failed requests, by cause */
    metric *m_stale;

    /* When the apiserver last confirmed the cache: a completed list or an
     * applied event. Failed attempts leave it, so it measures the outage. */
    uint64_t last_good_ms;
    metric *m_pods;
};

/* ------------------------------------------------------------- plumbing -- */

/* A series per cause from the start, so a rate exists before a failure. */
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

    /* A failed resync: the watch it interrupted was working, so resume it
     * from where it stood and retry the resync later. Backing off without a
     * watch would miss every change meanwhile. */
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

    /* Retry from the first page: a continue token belongs to one snapshot,
     * and resuming would sweep away pods on pages never read. The counters
     * describe one walk and are reset with it. */
    k->continue_token[0] = '\0';
    k->list_kept         = 0;
    k->list_seen         = 0;

    /* Six doublings pass the minute; capping the shift prevents overflow. */
    unsigned shift = k->attempt > 6 ? 6 : k->attempt;
    uint64_t delay = (uint64_t)K8S_BACKOFF_BASE << shift;
    if (delay > K8S_BACKOFF_MAX)
        delay = K8S_BACKOFF_MAX;
    delay = jitter_ms(delay);
    k->attempt++;

    k->state   = K8S_BACKOFF;
    k->next_ms = now_ms + delay;

    /* Warn once, then debug; shipping goes on with what the paths say. */
    if (!k->have_err)
        log_warn("kubernetes: %s (enrichment is stale; retrying in %llums)", k->err,
                 (unsigned long long)delay);
    else
        log_debug("kubernetes: %s (attempt %u)", k->err, k->attempt);
    k->have_err = true;
    k->failing  = true;
    k->failures++;
}

/* The default sink: the podcache, behind the vtable. */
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

/* The sweep watermark for the list just read. A consistent read is complete;
 * the per-node list reads the watch cache, which can lag the last watch, so
 * entries newer than it stay. */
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

/* A 404 or 403 taken as "not installed": adopt the empty set, become synced,
 * and look again on a slow timer outside the error accounting, so an
 * uninstalled CRD does not look like an outage. */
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
    k->last_good_ms = now_ms; /* a 404 or 403 is an answer, and a fresh one */
    k->failing      = false;
    k->state        = K8S_BACKOFF;
    k->next_ms      = now_ms + jitter_ms(wait);
}

/* A list response exceeded max_bytes; the same request would fail again, so
 * shrink the page. A node's whole list from the watch cache becomes a paged
 * consistent read (an etcd cost); a paged list asks for half as many. The
 * change sticks. False when the page is already one object. */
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
        /* Too large: restart at once with smaller pages, no backoff. Not for
         * an oversized head or a cut-off response, which pages do not fix. */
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
        /* Already taken for absent: the empty set stands. */
        if (k->absent) {
            list_absent(k, now, r->status);
            return;
        }
        bool held = k->sink.synced(k->sink.ud);
        /* With objects held, a 403 says nothing about what exists (a role
         * losing a verb in a rollout, a webhook down for a moment). Keep
         * them; the staleness gauge shows for how long. */
        if (held && r->status == 403) {
            fail(k, now, API_ERR_FORBIDDEN,
                 "listing %s: HTTP 403 -- the service account lacks list on them; keeping "
                 "the %s held as they were",
                 k->what, k->what);
            return;
        }
        /* A 404 is an uninstalled CRD, or for a moment a restarting
         * apiserver; a 403 with nothing held is a role without the verb, or
         * a webhook not up yet. Believed only when it persists (with objects
         * held, for K8S_ABSENT_HELD_MS too): a control plane that believed
         * the first would give every agent a document with no LogConfigs. */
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
            /* Retry when K8S_ABSENT_HELD_MS is up, not a grown backoff
             * later: a failed resync at resync_at_ms, any other at next_ms. */
            uint64_t  due  = k->absent_since_ms + K8S_ABSENT_HELD_MS;
            uint64_t *next = resync ? &k->resync_at_ms : &k->next_ms;
            if (due > now && *next > due)
                *next = due;
            return;
        }
        /* Nothing held: retry on the error backoff, counting no error. */
        log_debug("kubernetes: listing %s: HTTP %d; asking again before taking them for absent",
                  k->what, r->status);
        k->continue_token[0] = '\0';
        k->list_kept         = 0;
        k->list_seen         = 0;
        k->state             = K8S_BACKOFF;
        k->next_ms = now + jitter_ms((uint64_t)K8S_BACKOFF_BASE << (k->absent_strikes - 1));
        return;
    }
    /* A bad token; it is re-read per request, so a fixed one is picked up. */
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

    /* A LIST is the truth: what it omits is gone. Mark on the first page,
     * sweep after the last, or earlier pages' objects would be deleted. */
    if (!k->continue_token[0])
        k->sink.mark_unseen(k->sink.ud);

    const json_value *items = json_object_get(doc, "items");
    if (items && items->kind == JSON_ARRAY) {
        k->list_seen += items->u.arr.count;
        for (uint32_t i = 0; i < items->u.arr.count; i++)
            if (k->sink.put(k->sink.ud, items->u.arr.items[i]))
                k->list_kept++;
    }

    /* More pages? A list from the watch cache returns no token. */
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
    /* A good list ends an outage unless watches keep dying young (a role
     * with list but not watch, an apiserver shedding long requests).
     * Resetting then would mean a full list and a refused watch every
     * second, so the backoff keeps climbing until a watch works. */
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

    /* Room for the path, a node selector and a continue token, which
     * escaping can triple from 2048 bytes; truncation would corrupt it. */
    char path[8192];
    /* resourceVersion=0 reads the apiserver's watch cache: indexed by
     * spec.nodeName, no etcd cost, and safe to lag since the watch resumes
     * from the version it returns. Without it the LIST scans etcd, every pod
     * even for one node. But the watch cache ignores `limit` and returns the
     * whole collection, unbounded for a cluster. So the control plane, and a
     * node too heavy for one response, read consistently in pages.
     *
     * A continue request sends neither: the token holds the position and the
     * snapshot's resourceVersion, and sending one too is an error. */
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

    /* A list from its first page stores every object anew: that is the
     * relist k8s_list_again asked for. */
    if (!k->continue_token[0])
        k->relist_now = false;
    k->state = K8S_LISTING;
    if (!http_request(k->http, "GET", path, hdrs, nh, nullptr, 0, list_done, k))
        fail(k, now_ms, API_ERR_LOCAL, "could not start listing %s", k->what);
}

/* --------------------------------------------------------------- watch -- */

/* The apiserver expired the watch (its resourceVersion is too old): relist.
 * After a watch that worked (an event, or K8S_WATCH_PROVEN_MS) at once. One
 * that expired as it opened is a strike and the relist backs off (1, 2, 4 s
 * and on); at once would be a full list every few milliseconds. */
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

/* One watch event: {"type":"ADDED","object":{...a Pod...}}. */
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
        /* Usually 410 Gone; says nothing about the sink or the watch. */
        http_disconnect(k->http);
        watch_expired(k, now_mono_ms());
        return;
    }

    k->last_good_ms = now_mono_ms();
    k->failing      = false;
    /* Any event means watching works: the next failure is a new outage. */
    k->watch_strikes   = 0;
    k->attempt         = 0;
    k->have_err        = false;
    k->watch_delivered = true;

    /* Every object, bookmarks included, carries the version to resume from. */
    const json_value *meta = json_object_get(obj, "metadata");
    bool              moved = jstr_copy(k->resource_version, sizeof(k->resource_version),
                                        jstr_of(json_object_get(meta, "resourceVersion")));
    /* The event is applied below before anyone can read the watermark; a
     * bookmark means the stream is complete up to it. */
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

    /* ADDED and MODIFIED are both "this is the object now". */
    k->sink.put(k->sink.ud, obj);
}

/* What the watch's line buffer keeps between events: a pod's line is a few
 * KiB, more with a large annotation. */
static constexpr size_t K8S_STREAM_KEEP = 64u * 1024u;

static bool watch_chunk(void *ud, const char *data, size_t len)
{
    k8s *k = ud;

    if (buf_append(&k->stream, data, len) != 0)
        return false;

    /* One JSON object per line; a partial line waits for the rest. */
    size_t start = 0;
    for (size_t i = 0; i < k->stream.len; i++) {
        if (k->stream.p[i] != '\n')
            continue;
        if (i > start)
            handle_event(k, k->stream.p + start, i - start);
        start = i + 1;
        /* An ERROR ended the watch; the relist covers the rest. */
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
    /* A large event grows the buffer; give back the excess. */
    buf_compact(&k->stream, K8S_STREAM_KEEP);
    /* An event this large is an error. */
    return k->stream.len <= k->max_bytes;
}

static void watch_done(void *ud, const http_response *r)
{
    k8s     *k   = ud;
    uint64_t now = now_mono_ms();

    buf_reset(&k->stream);
    buf_shrink(&k->stream, K8S_STREAM_KEEP);

    /* A clean end is normal: the apiserver closes watches on its own
     * schedule. Resume from where it stopped; only failures back off. */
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
        /* The API went away under the watch (an uninstalled CRD or a
         * restarting apiserver); the lists that follow tell which. */
        k->resource_version[0] = '\0';
        k->state               = K8S_START;
        k->next_ms             = now;
        return;
    }
    /* A watch that lasted was working: this is a new outage, retried from
     * the floor. One that died young is a strike. */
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
    /* No timeoutSeconds: the apiserver picks a random one per watch so
     * clients do not all reconnect at once, and a fixed one defeats that. */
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
    /* Taken up at the next tick while watching. A list already running may
     * have stored pages the old way; it ends in a watch, which then relists.
     * A list not yet started is the relist (see start_list). */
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

    /* Set here, not on change: it grows exactly when nothing happens. */
    metric_set(k->m_stale, k8s_stale_seconds(k, now_ms));

    switch (k->state) {
    case K8S_LISTING:
        return 100;

    case K8S_WATCHING:
        /* A periodic relist repairs a watch that silently missed an event. */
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
    /* Half a resource description is a bug at the call site, not a default. */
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
        /* An external sink brings its own metrics; see k8s_config.path. */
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
        /* One name for both roles; the role label tells them apart. */
        k->m_stale = metrics_series(
            metrics_define("logagent_k8s_stale_seconds", METRIC_GAUGE,
                           "Seconds since the apiserver last confirmed the cache.", nullptr),
            nullptr);
        /* A cluster's pods and a node's differ, so the names do too. */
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
            /* Cluster-wide is the control plane: it needs pods' nodes and
             * IPs, and more buckets for a cluster's pods. */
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
