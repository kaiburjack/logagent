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

static constexpr unsigned K8S_LIST_PAGE = 100u;

static constexpr unsigned K8S_MAX_LIST_BYTES = 8u * 1024 * 1024;

static constexpr unsigned K8S_MAX_PAGE_BYTES = 2u * 1024 * 1024;

static constexpr unsigned K8S_WATCH_IDLE_MS = 300000u;

static constexpr unsigned K8S_REWATCH_MIN_MS = 250u;

static constexpr uint64_t K8S_WATCH_PROVEN_MS = 30000u;

static constexpr unsigned K8S_ABSENT_RECHECK_MS = 5u * 60u * 1000u;

static constexpr unsigned K8S_ABSENT_CONFIRMATIONS = 3u;

static constexpr uint64_t K8S_ABSENT_HELD_MS = 60u * 1000u;

typedef enum {
    K8S_START = 0,
    K8S_LISTING,
    K8S_WATCHING,
    K8S_REWATCH,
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

    char   path[256];
    char   what[32];
    size_t max_bytes;
    unsigned page_limit;
    bool     paged;

    bool absent_ok;
    bool absent;
    unsigned absent_strikes;
    uint64_t absent_since_ms;
    unsigned absent_looks;

    uint64_t resync_ms;

    k8s_state state;
    unsigned  attempt;
    uint64_t  next_ms;
    uint64_t  resync_at_ms;
    unsigned  watch_strikes;
    uint64_t  watch_started_ms;
    bool      watch_delivered;

    bool      resyncing;
    bool      relist_now;
    char      resync_from[32];
    unsigned  resync_attempt;

    char resource_version[32];
    char watermark[32];
    char     continue_token[2048];
    uint32_t list_kept;
    uint32_t list_seen;
    char token[8192];
    char auth[8256];

    buf   stream;
    arena events;

    podcache       *cache;
    k8s_object_sink sink;

    char err[192];
    bool have_err;
    bool     failing;
    uint64_t failures;

    metric *m_lists;
    metric *m_watches;
    metric *m_events;
    metric *m_errors[API_ERR_CAUSES];
    metric *m_stale;

    uint64_t last_good_ms;
    metric *m_pods;
};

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

    k->continue_token[0] = '\0';
    k->list_kept         = 0;
    k->list_seen         = 0;

    unsigned shift = k->attempt > 6 ? 6 : k->attempt;
    uint64_t delay = (uint64_t)K8S_BACKOFF_BASE << shift;
    if (delay > K8S_BACKOFF_MAX)
        delay = K8S_BACKOFF_MAX;
    delay = jitter_ms(delay);
    k->attempt++;

    k->state   = K8S_BACKOFF;
    k->next_ms = now_ms + delay;

    if (!k->have_err)
        log_warn("kubernetes: %s (enrichment is stale; retrying in %llums)", k->err,
                 (unsigned long long)delay);
    else
        log_debug("kubernetes: %s (attempt %u)", k->err, k->attempt);
    k->have_err = true;
    k->failing  = true;
    k->failures++;
}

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
    k->last_good_ms = now_ms;
    k->failing      = false;
    k->state        = K8S_BACKOFF;
    k->next_ms      = now_ms + jitter_ms(wait);
}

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
        if (k->absent) {
            list_absent(k, now, r->status);
            return;
        }
        bool held = k->sink.synced(k->sink.ud);
        if (held && r->status == 403) {
            fail(k, now, API_ERR_FORBIDDEN,
                 "listing %s: HTTP 403 -- the service account lacks list on them; keeping "
                 "the %s held as they were",
                 k->what, k->what);
            return;
        }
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
            uint64_t  due  = k->absent_since_ms + K8S_ABSENT_HELD_MS;
            uint64_t *next = resync ? &k->resync_at_ms : &k->next_ms;
            if (due > now && *next > due)
                *next = due;
            return;
        }
        log_debug("kubernetes: listing %s: HTTP %d; asking again before taking them for absent",
                  k->what, r->status);
        k->continue_token[0] = '\0';
        k->list_kept         = 0;
        k->list_seen         = 0;
        k->state             = K8S_BACKOFF;
        k->next_ms = now + jitter_ms((uint64_t)K8S_BACKOFF_BASE << (k->absent_strikes - 1));
        return;
    }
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

    if (!k->continue_token[0])
        k->sink.mark_unseen(k->sink.ud);

    const json_value *items = json_object_get(doc, "items");
    if (items && items->kind == JSON_ARRAY) {
        k->list_seen += items->u.arr.count;
        for (uint32_t i = 0; i < items->u.arr.count; i++)
            if (k->sink.put(k->sink.ud, items->u.arr.items[i]))
                k->list_kept++;
    }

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

    char path[8192];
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

    if (!k->continue_token[0])
        k->relist_now = false;
    k->state = K8S_LISTING;
    if (!http_request(k->http, "GET", path, hdrs, nh, nullptr, 0, list_done, k))
        fail(k, now_ms, API_ERR_LOCAL, "could not start listing %s", k->what);
}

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
        http_disconnect(k->http);
        watch_expired(k, now_mono_ms());
        return;
    }

    k->last_good_ms = now_mono_ms();
    k->failing      = false;
    k->watch_strikes   = 0;
    k->attempt         = 0;
    k->have_err        = false;
    k->watch_delivered = true;

    const json_value *meta = json_object_get(obj, "metadata");
    bool              moved = jstr_copy(k->resource_version, sizeof(k->resource_version),
                                        jstr_of(json_object_get(meta, "resourceVersion")));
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

    k->sink.put(k->sink.ud, obj);
}

static constexpr size_t K8S_STREAM_KEEP = 64u * 1024u;

static bool watch_chunk(void *ud, const char *data, size_t len)
{
    k8s *k = ud;

    if (buf_append(&k->stream, data, len) != 0)
        return false;

    size_t start = 0;
    for (size_t i = 0; i < k->stream.len; i++) {
        if (k->stream.p[i] != '\n')
            continue;
        if (i > start)
            handle_event(k, k->stream.p + start, i - start);
        start = i + 1;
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
    buf_compact(&k->stream, K8S_STREAM_KEEP);
    return k->stream.len <= k->max_bytes;
}

static void watch_done(void *ud, const http_response *r)
{
    k8s     *k   = ud;
    uint64_t now = now_mono_ms();

    buf_reset(&k->stream);
    buf_shrink(&k->stream, K8S_STREAM_KEEP);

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
        k->resource_version[0] = '\0';
        k->state               = K8S_START;
        k->next_ms             = now;
        return;
    }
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

    metric_set(k->m_stale, k8s_stale_seconds(k, now_ms));

    switch (k->state) {
    case K8S_LISTING:
        return 100;

    case K8S_WATCHING:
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

k8s *k8s_new(evloop *l, const k8s_config *cfg)
{
    if (!cfg->all_nodes && (!cfg->node || !*cfg->node)) {
        log_error("kubernetes enrichment needs $NODE_NAME to know whose pods to watch; "
                  "set it from the Downward API or turn enrich.kubernetes off");
        return nullptr;
    }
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
        k->m_stale = metrics_series(
            metrics_define("logagent_k8s_stale_seconds", METRIC_GAUGE,
                           "Seconds since the apiserver last confirmed the cache.", nullptr),
            nullptr);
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
