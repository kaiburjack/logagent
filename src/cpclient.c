/* cpclient.c -- see cpclient.h. */
#include "cpclient.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "docguard.h"
#include "http.h"
#include "json.h"
#include "log.h"
#include "metrics.h"
#include "podcache.h"
#include "util.h"

/* Well above the control plane's keepalive: a quiet node sends nothing else,
 * so a missing keepalive is what tells a wedged connection from a quiet one. */
static constexpr unsigned CP_IDLE_MS = 90000u;

/* A subscription that ends this soon after its snapshot was dropped as too
 * slow, so the next one backs off rather than start at the floor. */
static constexpr uint64_t CP_SHORT_SUBSCRIPTION_MS = 30000u;

typedef enum {
    CP_START = 0,
    CP_STREAMING,
    CP_BACKOFF,
} cp_state;

struct cpclient {
    evloop      *loop;
    http_client *http;
    podcache    *cache;

    char host[256];
    char node[256];
    char  auth[640];
    bool  have_auth;
    char *token_file;   /* see cpclient_config */
    bool  token_warned; /* a failed read of it was logged */

    cp_state state;
    unsigned attempt;
    uint64_t next_ms;
    uint64_t min_ms;
    uint64_t max_ms;
    uint64_t last_good_ms;
    /* Whether this connection's snapshot completed. A stream dropped before
     * SYNCED also ends with a 200, but is a failure, not a clean close. */
    bool     synced_this_conn;
    /* The replica's last keepalive said it cannot read the apiserver, or
     * only the LogConfig resources. */
    bool     replica_unread;
    bool     replica_lc_unread;
    uint64_t synced_ms; /* when it did */

    /* The stream, reassembled into whole lines. */
    buf   stream;
    arena events;

    char err[192];
    bool have_err;

    bool (*on_override)(void *ud, const char *text, size_t len, uint64_t rv);
    void *on_override_ud;
    bool (*on_logconfig)(void *ud, const char *text, size_t len, uint64_t rv);
    void *on_logconfig_ud;

    metric *m_connects;
    metric *m_failures[API_ERR_CAUSES]; /* by cause */
    metric *m_events;
    metric *m_connected;
    metric *m_synced;
    metric *m_stale;
    metric *m_pods;
    metric *m_docs_ignored;

    /* Which override and LogConfig documents are applied. Kept across
     * reconnects and seeded with the saved versions, since reconnects and
     * restarts are when a lagging replica's document arrives. */
    docguard override;
    docguard logconfig;
    /* See cpclient_documents_in_force(). */
    bool override_heard;
    bool logconfig_heard;
    /* A document applied on this subscription, waiting for a keepalive
     * saying the replica reads its source. */
    bool override_owed;
    bool logconfig_owed;
};

/* ------------------------------------------------------------- plumbing -- */

static void start_subscribe(cpclient *cc, uint64_t now_ms);

LA_PRINTF(4, 5)
static void fail(cpclient *cc, uint64_t now_ms, api_error cause, const char *fmt, ...);

/* The wait before the next attempt, growing with failures. Jittered: when a
 * replica restarts, every agent notices at once and would return in step. */
static uint64_t backoff_ms(const cpclient *cc)
{
    unsigned shift = cc->attempt > 7 ? 7 : cc->attempt;
    uint64_t delay = cc->min_ms << shift;
    if (delay > cc->max_ms)
        delay = cc->max_ms;
    return jitter_ms(delay);
}

static void fail(cpclient *cc, uint64_t now_ms, api_error cause, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cc->err, sizeof(cc->err), fmt, ap);
    va_end(ap);

    metric_inc(cc->m_failures[(unsigned)cause < API_ERR_CAUSES ? cause : API_ERR_LOCAL]);
    metric_set(cc->m_connected, 0);

    /* A subscription that ran well past its snapshot had worked, so its end
     * starts a new outage: retry from the floor and warn. Only a clean end
     * resets the streak, and a dead node or a partition never sends one. */
    if (cc->synced_this_conn && now_ms - cc->synced_ms >= CP_SHORT_SUBSCRIPTION_MS) {
        cc->attempt  = 0;
        cc->have_err = false;
    }
    cc->synced_this_conn = false;

    uint64_t delay = backoff_ms(cc);
    cc->attempt++;

    cc->state   = CP_BACKOFF;
    cc->next_ms = now_ms + delay;

    /* Warn once, then debug: enrichment is stale, but records still ship. */
    if (!cc->have_err)
        log_warn("control plane: %s (enrichment is stale; retrying in %llums)", cc->err,
                 (unsigned long long)delay);
    else
        log_debug("control plane: %s (attempt %u)", cc->err, cc->attempt);
    cc->have_err = true;
}

/* ---------------------------------------------------------------- events -- */

typedef bool (*document_fn)(void *ud, const char *text, size_t len, uint64_t rv);

/* A pushed document's resourceVersion, 0 for none: no ConfigMap, no CRD (or
 * a replica that thinks so), or a control plane that does not stamp. */
static uint64_t stamp_of(const json_value *ev)
{
    char rv[24];
    if (!jstr_copy(rv, sizeof(rv), jstr_of(json_object_get(ev, "resourceVersion"))))
        return 0;
    char    *end = nullptr;
    uint64_t v   = strtoull(rv, &end, 10);
    return end && *end == '\0' ? v : 0;
}

/* Applies a document through `fn`. If applied, it waits for the next
 * keepalive to confirm it (cpclient_documents_in_force). */
static void document_apply(docguard *g, bool *owed, document_fn fn, void *ud, const char *text,
                           size_t len, uint64_t rv)
{
    if (fn && fn(ud, text, len, rv)) {
        docguard_taken(g, rv);
        *owed = true;
    }
}

/* Applies a pushed document unless it is older than the active one
 * (docguard.h). Then it is held back, counted and logged, and confirms
 * nothing: a lagging replica cannot say whether the active one still holds. */
static void document_pushed(cpclient *cc, docguard *g, bool *owed, const char *what,
                            const json_value *ev, document_fn fn, void *ud)
{
    uint64_t rv = stamp_of(ev);
    jstr     t  = jstr_of(json_object_get(json_object_get(ev, "object"), "text"));
    if (!docguard_offer(g, rv, t.s ? t.s : "", t.len, now_mono_ms())) {
        metric_inc(cc->m_docs_ignored);
        log_info("control plane: not applying the %s document at resourceVersion %llu; the one "
                 "in force is at %llu, and this replica is behind",
                 what, (unsigned long long)rv, (unsigned long long)g->held);
        return;
    }
    document_apply(g, owed, fn, ud, t.s ? t.s : "", t.len, rv);
}

/* A document held back for the whole patience with nothing as new since:
 * the history went back, so it is applied. */
static void document_due(docguard *g, bool *owed, const char *what, uint64_t now_ms,
                         document_fn fn, void *ud)
{
    uint64_t was = g->held, rv = 0;
    size_t   len  = 0;
    char    *text = docguard_due(g, now_ms, &len, &rv);
    if (!text)
        return;
    log_warn("control plane: every %s document for %llu minutes has been older than the one in "
             "force at resourceVersion %llu; putting the newest, at %llu, in force",
             what, (unsigned long long)(DOCGUARD_PATIENCE_MS / 60000u), (unsigned long long)was,
             (unsigned long long)rv);
    document_apply(g, owed, fn, ud, text, len, rv);
    free(text);
}

static void handle_event(cpclient *cc, const char *line, size_t len)
{
    arena_reset(&cc->events);

    json_value *ev = json_parse_object(&cc->events, line, len);
    if (!ev)
        return;

    jstr type = jstr_of(json_object_get(ev, "type"));
    if (!type.s)
        return;

    metric_inc(cc->m_events);
    cc->last_good_ms = now_mono_ms();

    if (JSTR_IS(type, "KEEPALIVE")) {
        /* A replica that cannot read the apiserver sends what it last read:
         * the patience for anything held back from it restarts. */
        const json_value *cur       = json_object_get(ev, "current");
        const json_value *lcv       = json_object_get(ev, "logconfigs");
        bool              unread    = cur && cur->kind == JSON_BOOL && !cur->u.b;
        bool              lc_unread = lcv && lcv->kind == JSON_BOOL && !lcv->u.b;
        uint64_t          now       = now_mono_ms();
        if (unread)
            docguard_unvouched(&cc->override, now);
        if (unread || lc_unread)
            docguard_unvouched(&cc->logconfig, now);
        if (unread && !cc->replica_unread)
            log_warn("control plane: this replica cannot read the apiserver; what it sends is "
                     "what it last read, and nothing older than the rules in force is put in "
                     "force while it says so");
        else if (!unread && cc->replica_unread)
            log_info("control plane: this replica reads the apiserver again");
        /* With the apiserver unreadable, the LogConfig flag means nothing
         * and its last value stands. */
        if (!unread) {
            if (lc_unread && !cc->replica_lc_unread)
                log_warn("control plane: this replica cannot read the LogConfig resources; the "
                         "LogConfig document it sends is what it last read, and none older "
                         "than the one in force is put in force while it says so");
            else if (!lc_unread && cc->replica_lc_unread)
                log_info("control plane: this replica reads the LogConfig resources again");
            cc->replica_lc_unread = lc_unread;
        }
        cc->replica_unread = unread;
        /* A keepalive saying the replica reads their sources confirms the
         * documents applied before it. */
        if (!unread && cc->override_owed) {
            cc->override_heard = true;
            cc->override_owed  = false;
        }
        if (!unread && !lc_unread && cc->logconfig_owed) {
            cc->logconfig_heard = true;
            cc->logconfig_owed  = false;
        }
        return;
    }

    /* An unknown kind is skipped, not an error, so the control plane can add
     * a kind without every agent being updated at once. */
    jstr kind = jstr_of(json_object_get(ev, "kind"));

    if (JSTR_IS(kind, "Override")) {
        /* The whole document every time. An absent or empty text is the
         * cleared overlay and is delivered like any other. */
        document_pushed(cc, &cc->override, &cc->override_owed, "override", ev, cc->on_override,
                        cc->on_override_ud);
        return;
    }

    if (JSTR_IS(kind, "LogConfig")) {
        /* The compiled LogConfig document, the same way. */
        document_pushed(cc, &cc->logconfig, &cc->logconfig_owed, "LogConfig", ev,
                        cc->on_logconfig, cc->on_logconfig_ud);
        return;
    }

    if (!JSTR_IS(kind, "Pod"))
        return;

    if (JSTR_IS(type, "SYNCED")) {
        /* The snapshot is complete: pods it did not mention are gone, except
         * those newer than its stamp, which this replica has not seen yet.
         * Without a stamp, every pod it did not mention goes. */
        uint64_t below = UINT64_MAX;
        char     rv[24];
        if (jstr_copy(rv, sizeof(rv), jstr_of(json_object_get(ev, "resourceVersion")))) {
            char *end = nullptr;
            uint64_t v = strtoull(rv, &end, 10);
            if (end && *end == '\0' && v > 0)
                below = v;
        }
        uint32_t dropped = podcache_sweep(cc->cache, below);
        bool     first   = !podcache_synced(cc->cache);
        cc->synced_this_conn = true;
        cc->synced_ms        = now_mono_ms();
        podcache_set_synced(cc->cache, true);
        metric_set(cc->m_synced, 1);
        if (first)
            log_info("control plane: %u pod(s) on %s", podcache_count(cc->cache), cc->node);
        else
            log_debug("control plane: resynchronised, %u pod(s), %u gone",
                      podcache_count(cc->cache), dropped);
        return;
    }

    const json_value *obj = json_object_get(ev, "object");
    if (!obj)
        return;

    if (JSTR_IS(type, "DELETED")) {
        const json_value *meta = json_object_get(obj, "metadata");
        char              uid[PODCACHE_UID_MAX];
        if (jstr_copy(uid, sizeof(uid), jstr_of(json_object_get(meta, "uid"))))
            podcache_remove(cc->cache, uid);
        return;
    }

    /* ADDED and MODIFIED are both "this is the pod now". */
    podcache_put(cc->cache, obj);
}

/* What the subscription's line buffer keeps between frames: a pod's is a
 * few KiB, a rules document's up to CPCLIENT_MAX_FRAME. */
static constexpr size_t CPCLIENT_STREAM_KEEP = 64u * 1024u;

static bool on_chunk(void *ud, const char *data, size_t len)
{
    cpclient *cc = ud;

    if (buf_append(&cc->stream, data, len) != 0)
        return false;

    /* One JSON object per line; a partial line waits for the rest. */
    size_t start = 0;
    for (size_t i = 0; i < cc->stream.len; i++) {
        if (cc->stream.p[i] != '\n')
            continue;
        if (i > start)
            handle_event(cc, cc->stream.p + start, i - start);
        start = i + 1;
    }
    if (start > 0) {
        memmove(cc->stream.p, cc->stream.p + start, cc->stream.len - start);
        cc->stream.len -= start;
    }
    /* The stream lives as long as the process: give back unused room. */
    buf_compact(&cc->stream, CPCLIENT_STREAM_KEEP);
    return cc->stream.len <= CPCLIENT_MAX_FRAME;
}

static void on_done(void *ud, const http_response *r)
{
    cpclient *cc  = ud;
    uint64_t  now = now_mono_ms();

    /* Nothing held back from a closed stream is applied later (docguard.h). */
    docguard_forget(&cc->override);
    docguard_forget(&cc->logconfig);
    buf_reset(&cc->stream);
    buf_shrink(&cc->stream, CPCLIENT_STREAM_KEEP);
    metric_set(cc->m_connected, 0);

    if (!r->ok) {
        fail(cc, now, api_error_of(r), "subscribing: %s", r->error);
        return;
    }
    if (r->status == 401 || r->status == 403) {
        fail(cc, now, api_error_of(r), "subscribing: HTTP %d -- check the shared secret",
             r->status);
        return;
    }
    if (r->status == 409) {
        fail(cc, now, API_ERR_CONFLICT,
             "subscribing: the control plane cannot tell this pod's node from its address "
             "yet (no pod holds it, or only one on another node)");
        return;
    }
    if (r->status != 200) {
        fail(cc, now, api_error_of(r), "subscribing: HTTP %d", r->status);
        return;
    }
    if (!cc->synced_this_conn) {
        fail(cc, now, API_ERR_CONNECTION,
             "subscribing: the control plane closed the stream before completing the snapshot");
        return;
    }

    /* A clean end is not a failure: replicas close every subscription on
     * shutdown, and a rolling restart would otherwise warn on every agent.
     * It still waits the jittered floor, so a replica that closes at once
     * cannot cause a connect storm. An end soon after the snapshot is a slow
     * agent being dropped, and climbs the backoff like a failure. */
    cc->state    = CP_BACKOFF;
    cc->have_err = false;
    if (now - cc->synced_ms < CP_SHORT_SUBSCRIPTION_MS) {
        log_debug("control plane: the subscription ended %llu ms after its snapshot; "
                  "resubscribing after a backoff (attempt %u)",
                  (unsigned long long)(now - cc->synced_ms), cc->attempt);
        cc->next_ms = now + backoff_ms(cc);
        cc->attempt++;
    } else {
        log_debug("control plane: the subscription ended; resubscribing");
        cc->next_ms = now + jitter_ms(cc->min_ms);
        cc->attempt = 0;
    }
}

/* The shared secret as the file holds it now. */
static void refresh_auth(cpclient *cc)
{
    if (!cc->token_file)
        return;
    char token[512];
    if (!token_file_read(cc->token_file, token, sizeof(token))) {
        if (!cc->token_warned) {
            cc->token_warned = true;
            log_warn("control plane client: cannot read the shared secret in %s; presenting "
                     "the one read before",
                     cc->token_file);
        }
        return;
    }
    cc->token_warned = false;
    char auth[sizeof(cc->auth)];
    snprintf(auth, sizeof(auth), "Bearer %s", token);
    if (cc->have_auth && strcmp(auth, cc->auth) == 0)
        return;
    if (cc->have_auth)
        log_info("control plane client: the shared secret in %s changed; presenting the new one",
                 cc->token_file);
    str_copy(cc->auth, sizeof(cc->auth), auth);
    cc->have_auth = true;
}

static void start_subscribe(cpclient *cc, uint64_t now_ms)
{
    /* Escaped: a node name is a DNS subdomain, but nothing here checks it. */
    char node_q[sizeof(cc->node) * 3];
    if (!url_escape_query(node_q, sizeof(node_q), cc->node))
        str_copy(node_q, sizeof(node_q), "");

    /* And the LogConfig version held, so a lagging replica resends the
     * document once it catches up (cpserver.c, lc_catch_up). */
    char path[2048];
    if (cc->logconfig.held)
        snprintf(path, sizeof(path), "/v1/subscribe?node=%s&logconfig=%llu", node_q,
                 (unsigned long long)cc->logconfig.held);
    else
        snprintf(path, sizeof(path), "/v1/subscribe?node=%s", node_q);

    http_header hdrs[2];
    size_t      nh  = 0;
    hdrs[nh++]      = (http_header){ "Accept", "application/x-ndjson" };
    refresh_auth(cc);
    if (cc->have_auth)
        hdrs[nh++] = (http_header){ "Authorization", cc->auth };

    /* Everything is unseen until the snapshot mentions it; SYNCED sweeps
     * the rest, which is how a reconnect reconciles. */
    podcache_mark_unseen(cc->cache);
    buf_reset(&cc->stream);
    buf_shrink(&cc->stream, CPCLIENT_STREAM_KEEP);
    cc->synced_this_conn  = false;
    cc->replica_unread    = false;
    cc->replica_lc_unread = false;
    /* The new subscription sends its documents again first, so nothing from
     * the earlier one stays pending. */
    cc->override_owed  = false;
    cc->logconfig_owed = false;
    docguard_forget(&cc->override);
    docguard_forget(&cc->logconfig);

    cc->state = CP_STREAMING;
    metric_inc(cc->m_connects);
    /* Set before the call: a request that fails inside it (a name that does
     * not resolve) completes through on_done, which clears the gauge. */
    metric_set(cc->m_connected, 1);
    if (!http_request_stream(cc->http, "GET", path, hdrs, nh, nullptr, 0, on_chunk, on_done, cc))
        fail(cc, now_ms, API_ERR_LOCAL, "could not start the subscription");
}

/* -------------------------------------------------------------------- api -- */

uint64_t cpclient_tick(cpclient *cc, uint64_t now_ms)
{
    http_tick(cc->http, now_ms);

    metric_set(cc->m_stale, (now_mono_ms() - cc->last_good_ms) / 1000u);
    document_due(&cc->override, &cc->override_owed, "override", now_ms, cc->on_override,
                 cc->on_override_ud);
    document_due(&cc->logconfig, &cc->logconfig_owed, "LogConfig", now_ms, cc->on_logconfig,
                 cc->on_logconfig_ud);

    switch (cc->state) {
    case CP_STREAMING:
        return 1000;
    case CP_BACKOFF:
        if (now_ms < cc->next_ms)
            return cc->next_ms - now_ms;
        start_subscribe(cc, now_ms);
        return 100;
    case CP_START:
        start_subscribe(cc, now_ms);
        return 100;
    }
    return 1000;
}

void cpclient_pod_meta(cpclient *cc, pod_meta *out)
{
    podcache_pod_meta(cc->cache, out);
}

/* A new subscription, at once: the control plane sends everything again. */
static void subscribe_again(cpclient *cc)
{
    if (cc->state != CP_STREAMING) {
        /* The next subscription will use them anyway. */
        return;
    }
    /* http_disconnect() runs no completion, so no failure is counted; the
     * next tick subscribes. */
    http_disconnect(cc->http);
    buf_reset(&cc->stream);
    buf_shrink(&cc->stream, CPCLIENT_STREAM_KEEP);
    metric_set(cc->m_connected, 0);
    cc->synced_this_conn = false;
    cc->state            = CP_START;
}

int cpclient_keep_first(cpclient *cc, const char *key)
{
    int changed = podcache_keep_first(cc->cache, key);
    if (changed > 0)
        subscribe_again(cc);
    return changed;
}

bool cpclient_ready(const cpclient *cc)
{
    return podcache_synced(cc->cache);
}

bool cpclient_documents_in_force(const cpclient *cc)
{
    return cc->override_heard && cc->logconfig_heard;
}

podcache *cpclient_podcache(cpclient *cc)
{
    return cc->cache;
}

/* --------------------------------------------------------------- lifetime -- */

cpclient *cpclient_new(evloop *l, const cpclient_config *cfg)
{
    if (!cfg->node || !*cfg->node) {
        log_error("a control-plane subscription needs $NODE_NAME to know whose pods to ask "
                  "for; set it from the Downward API or turn enrich.kubernetes off");
        return nullptr;
    }
    if (!cfg->endpoint || !*cfg->endpoint) {
        log_error("enrich.kubernetes.control_plane.endpoint is not set");
        return nullptr;
    }

    cpclient *cc = calloc(1, sizeof(*cc));
    if (!cc)
        return nullptr;

    cc->loop = l;
    /* From creation, or an agent that never reached a control plane would
     * show 0 stale seconds, like a healthy one. */
    cc->last_good_ms = now_mono_ms();
    cc->min_ms       = cfg->reconnect_min_ms ? cfg->reconnect_min_ms : 250;
    cc->max_ms = cfg->reconnect_max_ms ? cfg->reconnect_max_ms : 30000;
    cc->on_override    = cfg->on_override;
    cc->on_override_ud = cfg->on_override_ud;
    cc->on_logconfig    = cfg->on_logconfig;
    cc->on_logconfig_ud = cfg->on_logconfig_ud;
    docguard_init(&cc->override, cfg->override_rv);
    docguard_init(&cc->logconfig, cfg->logconfig_rv);
    /* A replica can briefly take the CRD for absent and send an unstamped
     * document (docguard.h). */
    cc->logconfig.unstamped_waits = true;
    str_copy(cc->node, sizeof(cc->node), cfg->node);
    arena_init(&cc->events, 16 * 1024);

    if (cfg->token && *cfg->token) {
        snprintf(cc->auth, sizeof(cc->auth), "Bearer %s", cfg->token);
        cc->have_auth = true;
    }
    if (cfg->token_file && *cfg->token_file && !(cc->token_file = strdup(cfg->token_file)))
        goto fail;

    uint16_t    port  = 9551;
    const char *colon = strrchr(cfg->endpoint, ':');
    if (colon && colon[1]) {
        size_t n = (size_t)(colon - cfg->endpoint);
        if (n >= sizeof(cc->host))
            n = sizeof(cc->host) - 1;
        memcpy(cc->host, cfg->endpoint, n);
        cc->host[n] = '\0';
        if (!parse_port(colon + 1, &port))
            log_warn("control plane: \"%s\" is not host:port with a port in 1-65535; using "
                     "port %u",
                     cfg->endpoint, (unsigned)port);
    } else {
        str_copy(cc->host, sizeof(cc->host), cfg->endpoint);
    }

    cc->m_connects = metrics_series(
        metrics_define("logagent_cp_client_connects_total", METRIC_COUNTER,
                       "Subscriptions started.", nullptr), nullptr);
    metric_family *failures = metrics_define(
        "logagent_cp_client_failures_total", METRIC_COUNTER,
        "Control plane subscriptions that failed or ended early, by cause. No response, by how far "
        "the attempt got: resolve, connect, tls, timeout, connection (also a stream closed before "
        "its snapshot was complete). A response: unauthorized (401) or forbidden (403), the shared "
        "secret; conflict (409), the control plane cannot yet tell this pod's node from its "
        "address; server (5xx), a control plane that is not ready or has no free subscriber slot; "
        "throttled (429), not_found (404) and rejected (any other status). Neither: answer, local. "
        "token is never counted here.",
        "cause");
    for (unsigned i = 0; i < API_ERR_CAUSES; i++)
        cc->m_failures[i] = metrics_series(failures, api_error_name((api_error)i));
    cc->m_events = metrics_series(
        metrics_define("logagent_cp_client_events_total", METRIC_COUNTER,
                       "Frames received from the control plane.", nullptr), nullptr);
    cc->m_connected = metrics_series(
        metrics_define("logagent_cp_client_connected", METRIC_GAUGE,
                       "Whether a subscription is currently open.", nullptr), nullptr);
    cc->m_synced = metrics_series(
        metrics_define("logagent_cp_client_synced", METRIC_GAUGE,
                       "Whether a complete snapshot has ever been received.", nullptr), nullptr);
    /* The one to alert on: otherwise stale metadata looks healthy. */
    cc->m_stale = metrics_series(
        metrics_define("logagent_cp_client_stale_seconds", METRIC_GAUGE,
                       "Seconds since anything was last received from the control plane.", nullptr),
        nullptr);
    cc->m_pods = metrics_series(
        metrics_define("logagent_k8s_pods", METRIC_GAUGE, "Pods on this node in the cache.", nullptr),
        nullptr);
    cc->m_docs_ignored = metrics_series(
        metrics_define("logagent_cp_client_documents_ignored_total", METRIC_COUNTER,
                       "Pushed override and LogConfig documents older than the one applied, and so "
                       "ignored: a control plane replica that is behind another.",
                       nullptr),
        nullptr);

    podcache_config pcfg = {
        .max_labels_per_pod = cfg->max_labels_per_pod,
        .max_pods           = cfg->max_pods,
        .pods               = cc->m_pods,
        .keep_first    = cfg->keep_first,
    };
    if (!(cc->cache = podcache_new(&pcfg)))
        goto fail;

    http_config hcfg = {
        .host               = cc->host,
        .port               = port,
        .tls                = false,
        .connect_timeout_ms = 5000,
        /* Streaming, so this is an idle deadline re-armed by every byte. */
        .request_timeout_ms = CP_IDLE_MS,
        .max_response_bytes = CPCLIENT_MAX_FRAME,
    };
    if (!(cc->http = http_new(l, &hcfg)))
        goto fail;

    log_info("control plane: subscribing for node %s via http://%s:%u", cc->node, cc->host,
             (unsigned)port);
    return cc;

fail:
    podcache_free(cc->cache);
    arena_free(&cc->events);
    free(cc->token_file);
    free(cc);
    return nullptr;
}

void cpclient_free(cpclient *cc)
{
    if (!cc)
        return;
    http_free(cc->http);
    podcache_free(cc->cache);
    buf_free(&cc->stream);
    arena_free(&cc->events);
    docguard_free(&cc->override);
    docguard_free(&cc->logconfig);
    free(cc->token_file);
    free(cc);
}
