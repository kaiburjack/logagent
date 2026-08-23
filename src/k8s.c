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
#define K8S_DEFAULT_PORT 443

#define K8S_BACKOFF_BASE 1000u
#define K8S_BACKOFF_MAX  60000u

/* One page of a list. A node's worth of pods arrives in a single page and the
 * pagination never engages; a cluster's does not, and 16 MB of response is
 * about 25 nodes' worth before the cap below refuses it outright. */
#define K8S_LIST_PAGE 500u

/* The ceiling on one page, not on a cluster. Kept generous because a list
 * served from the apiserver's watch cache -- which is what resourceVersion=0
 * asks for -- may ignore `limit` and hand back everything in one response. */
#define K8S_MAX_LIST_BYTES (64u * 1024 * 1024)

/* A watch is silent between events. What has to be noticed is a connection
 * that has stopped saying anything at all, and the apiserver's bookmarks make
 * that detectable: with allowWatchBookmarks it speaks up regularly. */
#define K8S_WATCH_IDLE_MS 300000u

/* A floor under how often a watch may be re-established. An apiserver that
 * closes watches as fast as they are opened -- a misconfigured proxy in front
 * of it, say -- would otherwise turn "reconnect immediately" into a connect
 * storm aimed at the control plane. */
#define K8S_REWATCH_MIN_MS 250u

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

    uint64_t resync_ms;

    k8s_state state;
    unsigned  attempt;
    uint64_t  next_ms;
    uint64_t  resync_at_ms;

    char resource_version[32];
    /* Pagination across a cluster-wide list. The token is opaque base64 and
     * carries its own resourceVersion, which is why a continue request must
     * not also send one. */
    char     continue_token[2048];
    uint32_t list_kept;
    char token[8192];
    char auth[8256];

    /* The watch stream, reassembled into whole lines. */
    buf   stream;
    arena events;

    /* Where the pods actually live. This file owns the connection and the
     * state machine; podcache owns everything that is remembered. */
    podcache *cache;

    char err[192];
    bool have_err;

    metric *m_lists;
    metric *m_watches;
    metric *m_events;
    metric *m_errors;
    metric *m_pods;
};

/* ------------------------------------------------------------- plumbing -- */

static void fail(k8s *k, uint64_t now_ms, const char *fmt, ...) LA_PRINTF(3, 4);

static void fail(k8s *k, uint64_t now_ms, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(k->err, sizeof(k->err), fmt, ap);
    va_end(ap);

    metric_inc(k->m_errors);

    /* Start the next attempt from the beginning. A continue token belongs to
     * one snapshot; resuming a half-walked list after an error would sweep
     * away every pod the pages we never reached would have confirmed. */
    k->continue_token[0] = '\0';
    k->list_kept         = 0;

    /* The shift is what bounds this, not the clamp: six doublings from one
     * second reach 32s, so K8S_BACKOFF_MAX was never the ceiling it looked
     * like. Shift to seven so the documented minute is actually reachable. */
    unsigned shift = k->attempt > 6 ? 6 : k->attempt;
    uint64_t delay = (uint64_t)K8S_BACKOFF_BASE << shift;
    if (delay > K8S_BACKOFF_MAX)
        delay = K8S_BACKOFF_MAX;
    delay = jitter_ms(delay);
    k->attempt++;

    k->state   = K8S_BACKOFF;
    k->next_ms = now_ms + delay;

    /* Loud the first time, then quiet: an apiserver that is unreachable will
     * be unreachable for a while, and the agent keeps shipping meanwhile with
     * whatever the paths say. */
    if (!k->have_err)
        log_warn("kubernetes: %s (enrichment is stale; retrying in %llums)", k->err,
                 (unsigned long long)delay);
    else
        log_debug("kubernetes: %s (attempt %u)", k->err, k->attempt);
    k->have_err = true;
}

/* -------------------------------------------------------------- listing -- */

static void start_list(k8s *k, uint64_t now_ms);
static void start_watch(k8s *k, uint64_t now_ms);

static bool read_token(k8s *k)
{
    if (!k->token_file) {
        k->token[0] = '\0';
        return true;
    }
    FILE *f = fopen(k->token_file, "re");
    if (!f)
        return false;
    size_t n    = fread(k->token, 1, sizeof(k->token) - 1, f);
    k->token[n] = '\0';
    fclose(f);
    while (n > 0 && (k->token[n - 1] == '\n' || k->token[n - 1] == '\r'))
        k->token[--n] = '\0';
    return n > 0;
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

static void list_done(void *ud, const http_response *r)
{
    k8s     *k   = ud;
    uint64_t now = now_mono_ms();

    if (!r->ok) {
        fail(k, now, "listing pods: %s", r->error);
        return;
    }
    if (r->status == 401 || r->status == 403) {
        fail(k, now,
             "listing pods: HTTP %d -- the service account needs get/list/watch on pods",
             r->status);
        return;
    }
    if (r->status != 200) {
        fail(k, now, "listing pods: HTTP %d", r->status);
        return;
    }

    arena       a;
    arena_init(&a, 64 * 1024);
    json_value *doc = json_parse_object(&a, r->body, r->body_len);
    if (!doc) {
        arena_free(&a);
        fail(k, now, "the pod list was not JSON");
        return;
    }

    const json_value *meta = json_object_get(doc, "metadata");
    if (!jstr_copy(k->resource_version, sizeof(k->resource_version),
                   jstr_of(json_object_get(meta, "resourceVersion")))) {
        arena_free(&a);
        fail(k, now, "the pod list carried no usable resourceVersion");
        return;
    }

    /* Mark and sweep: a LIST is the truth, so anything it does not mention is
     * gone, however the cache came to believe otherwise. Marking happens once,
     * on the first page; the sweep waits until the last, or a list spanning
     * pages would delete everything the earlier pages had just confirmed. */
    if (!k->continue_token[0])
        podcache_mark_unseen(k->cache);

    const json_value *items = json_object_get(doc, "items");
    if (items && items->kind == JSON_ARRAY)
        for (uint32_t i = 0; i < items->u.arr.count; i++)
            if (podcache_put(k->cache, items->u.arr.items[i]))
                k->list_kept++;

    /* More pages? A list served from the watch cache ignores `limit` and
     * returns no token, so an absent one means this was the whole thing. */
    jstr cont = jstr_of(json_object_get(meta, "continue"));
    if (cont.s && cont.len > 0) {
        if (!jstr_copy(k->continue_token, sizeof(k->continue_token), cont)) {
            arena_free(&a);
            fail(k, now, "the pod list's continue token was too long");
            return;
        }
        arena_free(&a);
        start_list(k, now);
        return;
    }

    k->continue_token[0] = '\0';
    uint32_t kept        = k->list_kept;
    k->list_kept         = 0;
    /* A LIST from the apiserver is authoritative: nothing it omits exists. */
    podcache_sweep(k->cache, UINT64_MAX);

    arena_free(&a);

    metric_inc(k->m_lists);
    k->attempt  = 0;
    k->have_err = false;
    if (!podcache_synced(k->cache))
        log_info("kubernetes: %u pod(s) %s", kept, k->all_nodes ? "in the cluster" : "on this node");
    else
        log_debug("kubernetes: relisted, %u pod(s)", kept);
    podcache_set_synced(k->cache, true);
    k->resync_at_ms = now + jitter_ms(k->resync_ms);

    start_watch(k, now);
}

static void start_list(k8s *k, uint64_t now_ms)
{
    if (!read_token(k)) {
        fail(k, now_ms, "cannot read the service-account token from %s", k->token_file);
        return;
    }

    char path[4096];
    /* resourceVersion=0 matters more than it looks. Without it the apiserver
     * treats the LIST as a consistent read: it goes to etcd and range-scans
     * every pod in the cluster, then applies the field selector server-side --
     * so each agent's "just my node" list costs a full-cluster etcd read, at
     * startup and again on every resync. With it the list is served from the
     * apiserver's own watch cache, which is indexed by spec.nodeName, and
     * costs etcd nothing.
     *
     * The cache may be slightly behind, which is the whole trade. It is safe
     * here because the watch that follows resumes from the resourceVersion
     * this list returned, so nothing between the two is missed.
     *
     * A continue request carries neither: the token encodes the position *and*
     * the resourceVersion of the snapshot being walked, and sending our own
     * alongside it is an error. */
    int n = snprintf(path, sizeof(path), "/api/v1/pods?limit=%u", K8S_LIST_PAGE);
    if (!k->all_nodes)
        n += snprintf(path + n, sizeof(path) - (size_t)n, "&fieldSelector=spec.nodeName=%s",
                      k->node);
    if (k->continue_token[0]) {
        char esc[sizeof(k->continue_token) * 3];
        if (!url_escape_query(esc, sizeof(esc), k->continue_token)) {
            fail(k, now_ms, "the pod list's continue token did not fit");
            return;
        }
        snprintf(path + n, sizeof(path) - (size_t)n, "&continue=%s", esc);
    } else {
        snprintf(path + n, sizeof(path) - (size_t)n, "&resourceVersion=0");
    }

    http_header hdrs[2];
    size_t      nh = auth_headers(k, hdrs, LA_ARRAY_LEN(hdrs));

    k->state = K8S_LISTING;
    if (!http_request(k->http, "GET", path, hdrs, nh, NULL, 0, list_done, k))
        fail(k, now_ms, "could not start the pod list");
}

/* --------------------------------------------------------------- watch -- */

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

    /* Every object carries the resourceVersion to resume from, bookmarks
     * included -- that is the entire point of asking for bookmarks. */
    const json_value *meta = json_object_get(obj, "metadata");
    (void)jstr_copy(k->resource_version, sizeof(k->resource_version),
                    jstr_of(json_object_get(meta, "resourceVersion")));

    if (JSTR_IS(type, "BOOKMARK"))
        return;

    if (JSTR_IS(type, "ERROR")) {
        /* Usually 410 Gone: the resourceVersion is too old to resume from.
         * Relisting is the documented recovery. */
        log_debug("kubernetes: the watch was expired by the apiserver; relisting");
        k->resource_version[0] = '\0';
        http_disconnect(k->http);
        k->state   = K8S_START;
        k->next_ms = 0;
        return;
    }

    if (JSTR_IS(type, "DELETED")) {
        char uid[PODCACHE_UID_MAX];
        if (jstr_copy(uid, sizeof(uid), jstr_of(json_object_get(meta, "uid"))))
            podcache_remove(k->cache, uid);
        return;
    }

    /* ADDED and MODIFIED are both "this is the pod now". */
    podcache_put(k->cache, obj);
}

static bool watch_chunk(void *ud, const char *data, size_t len)
{
    k8s *k = ud;

    if (buf_append(&k->stream, data, len) != 0)
        return false;

    /* The apiserver sends one JSON object per line. A partial line stays in
     * the buffer until the rest of it turns up. */
    size_t start = 0;
    for (size_t i = 0; i < k->stream.len; i++) {
        if (k->stream.p[i] != '\n')
            continue;
        if (i > start)
            handle_event(k, k->stream.p + start, i - start);
        start = i + 1;
    }

    if (start > 0) {
        memmove(k->stream.p, k->stream.p + start, k->stream.len - start);
        k->stream.len -= start;
    }
    /* A single event larger than this is not a Pod, it is a problem. */
    return k->stream.len <= K8S_MAX_LIST_BYTES;
}

static void watch_done(void *ud, const http_response *r)
{
    k8s     *k   = ud;
    uint64_t now = now_mono_ms();

    buf_reset(&k->stream);

    /* A watch ending is normal: the apiserver closes them on its own schedule.
     * What follows is another one, from where this left off -- and only a
     * failure counts against the backoff. */
    if (r->ok && r->status == 200) {
        log_debug("kubernetes: the watch ended; resuming");
        k->state   = K8S_REWATCH;
        k->next_ms = now + K8S_REWATCH_MIN_MS;
        return;
    }
    if (r->ok && r->status == 410) {
        k->resource_version[0] = '\0';
        k->state               = K8S_START;
        k->next_ms             = now;
        return;
    }
    if (!r->ok)
        fail(k, now, "watching pods: %s", r->error);
    else
        fail(k, now, "watching pods: HTTP %d", r->status);
}

static void start_watch(k8s *k, uint64_t now_ms)
{
    if (!k->resource_version[0]) {
        k->state   = K8S_START;
        k->next_ms = now_ms;
        return;
    }
    if (!read_token(k)) {
        fail(k, now_ms, "cannot read the service-account token from %s", k->token_file);
        return;
    }

    char path[640];
    /* No timeoutSeconds. Asking for a fixed one defeats the apiserver's own
     * randomisation: left to itself it picks a value in [minRequestTimeout,
     * 2x minRequestTimeout) for each watch precisely so that N clients do not
     * all come back at the same instant. Pinning it to half an hour recreated
     * the herd that parameter exists to prevent. */
    if (k->all_nodes)
        snprintf(path, sizeof(path),
                 "/api/v1/pods?watch=1&resourceVersion=%s&allowWatchBookmarks=true",
                 k->resource_version);
    else
        snprintf(path, sizeof(path),
                 "/api/v1/pods?fieldSelector=spec.nodeName=%s&watch=1&resourceVersion=%s"
                 "&allowWatchBookmarks=true",
                 k->node, k->resource_version);

    http_header hdrs[2];
    size_t      nh = auth_headers(k, hdrs, LA_ARRAY_LEN(hdrs));

    buf_reset(&k->stream);
    k->state = K8S_WATCHING;
    metric_inc(k->m_watches);
    if (!http_request_stream(k->http, "GET", path, hdrs, nh, NULL, 0, watch_chunk, watch_done, k))
        fail(k, now_ms, "could not start the pod watch");
}

/* ----------------------------------------------------------------- api -- */

void k8s_pod_meta(k8s *k, pod_meta *out)
{
    podcache_pod_meta(k->cache, out);
}

podcache *k8s_podcache(k8s *k)
{
    return k->cache;
}

const char *k8s_resource_version(const k8s *k)
{
    return k->resource_version;
}

bool k8s_ready(const k8s *k)
{
    return podcache_synced(k->cache);
}

uint64_t k8s_tick(k8s *k, uint64_t now_ms)
{
    http_tick(k->http, now_ms);

    switch (k->state) {
    case K8S_LISTING:
        return 100;

    case K8S_WATCHING:
        /* A periodic relist is cheap insurance: a watch that silently misses
         * an event leaves the cache wrong until something reconciles it. */
        if (k->resync_ms && now_ms >= k->resync_at_ms) {
            http_disconnect(k->http);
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
        return NULL;
    }

    k8s *k = calloc(1, sizeof(*k));
    if (!k)
        return NULL;

    k->loop      = l;
    k->resync_ms = cfg->resync_ms;
    k->insecure  = cfg->insecure;
    k->plaintext = cfg->plaintext;
    k->all_nodes = cfg->all_nodes;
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
            port       = (uint16_t)strtoul(colon + 1, NULL, 10);
        } else {
            host = cfg->endpoint;
        }
    } else {
        const char *env_host = getenv("KUBERNETES_SERVICE_HOST");
        const char *env_port = getenv("KUBERNETES_SERVICE_PORT");
        if (env_host && *env_host)
            host = env_host;
        if (env_port && *env_port)
            port = (uint16_t)strtoul(env_port, NULL, 10);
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
        .max_response_bytes = K8S_MAX_LIST_BYTES,
    };
    k->http = http_new(l, &hcfg);
    if (!k->http)
        goto fail;

    k->m_lists = metrics_series(
        metrics_define("logagent_k8s_lists_total", METRIC_COUNTER,
                       "Pod LIST requests that succeeded.", NULL), NULL);
    k->m_watches = metrics_series(
        metrics_define("logagent_k8s_watches_total", METRIC_COUNTER,
                       "Pod WATCH requests started.", NULL), NULL);
    k->m_events = metrics_series(
        metrics_define("logagent_k8s_events_total", METRIC_COUNTER,
                       "Watch events received.", NULL), NULL);
    k->m_errors = metrics_series(
        metrics_define("logagent_k8s_errors_total", METRIC_COUNTER,
                       "Failed apiserver requests.", NULL), NULL);
    /* A cluster's worth of pods and a node's worth are different quantities,
     * and a dashboard that adds them together is worse than one that shows
     * neither. So they get different names rather than the same one meaning
     * two things depending on who exported it. */
    k->m_pods = k->all_nodes
                    ? metrics_series(metrics_define("logagent_cp_pods", METRIC_GAUGE,
                                                    "Pods in the cluster, in the cache.", NULL),
                                     NULL)
                    : metrics_series(metrics_define("logagent_k8s_pods", METRIC_GAUGE,
                                                    "Pods on this node in the cache.", NULL),
                                     NULL);

    podcache_config pcfg = {
        .max_labels_per_pod = cfg->max_labels_per_pod,
        .max_pods           = cfg->max_pods,
        .pods               = k->m_pods,
        /* Cluster-wide means a control plane, which needs each pod's node to
         * fan out by and each pod's address to tell one subscriber from
         * another -- and needs more buckets, because a cluster's worth of pods
         * in a table sized for a node's is an eighty-deep chain per lookup. */
        .track_node = cfg->all_nodes,
        .buckets    = cfg->all_nodes ? 4096 : 256,
    };
    if (!(k->cache = podcache_new(&pcfg)))
        goto fail;

    if (k->all_nodes)
        log_info("kubernetes: watching every pod in the cluster via %s://%s:%u",
                 k->plaintext ? "http" : "https", k->host, (unsigned)k->port);
    else
        log_info("kubernetes: watching pods on %s via %s://%s:%u", k->node,
                 k->plaintext ? "http" : "https", k->host, (unsigned)k->port);
    return k;

fail:
    podcache_free(k->cache);
    http_free(k->http);
    free(k->ca_file);
    free(k->token_file);
    arena_free(&k->events);
    free(k);
    return NULL;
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
