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

/* Longer than the control plane's keepalive with room to spare. A silent
 * connection is normal -- a node whose pods are not changing produces nothing
 * -- so the keepalive is the only thing that distinguishes quiet from wedged,
 * and this deadline is what acts on the difference. */
static constexpr unsigned CP_IDLE_MS = 90000u;

/* A subscription that ends within this long of its snapshot was not closed
 * by a control plane going away but dropped by one that found the agent too
 * slow to keep -- and the next one, taken at the floor, goes the same way. */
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
    char sinks[256];
    char  auth[640];
    bool  have_auth;
    char *token_file;   /* see cpclient_config */
    bool  token_warned; /* a read of it failed, and was said */

    cp_state state;
    unsigned attempt;
    uint64_t next_ms;
    uint64_t min_ms;
    uint64_t max_ms;
    uint64_t last_good_ms;
    /* Whether this connection's snapshot completed. A subscription the
     * control plane accepts and then drops before SYNCED -- a slice that
     * does not fit its buffer -- ends with a 200 like a clean close, and
     * treated as one it would be resubscribed at the floor for ever, counted
     * nowhere. */
    bool     synced_this_conn;
    /* The replica this stream is from has said it cannot read the
     * apiserver, and has not said otherwise since; or that it cannot read
     * the LogConfig resources alone. */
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

    /* Which override and LogConfig documents are put in force. Kept across
     * reconnects, because a reconnect is exactly when a document from a
     * replica behind the last one arrives -- and started from the versions
     * recalled with the documents, because a restart is another. */
    docguard override;
    docguard logconfig;
    /* Whether a document of each kind the control plane sent in this run is
     * what is in force: see cpclient_documents_in_force(). */
    bool override_heard;
    bool logconfig_heard;
    /* A document of each kind put in force on this subscription, waiting
     * for the replica to say it reads what the document is made of. */
    bool override_owed;
    bool logconfig_owed;
};

/* ------------------------------------------------------------- plumbing -- */

static void start_subscribe(cpclient *cc, uint64_t now_ms);

LA_PRINTF(4, 5)
static void fail(cpclient *cc, uint64_t now_ms, api_error cause, const char *fmt, ...);

/* The wait before the next attempt, growing with the ones that failed.
 * Jitter is not cosmetic here. The stampede this architecture removes from
 * the apiserver reappears against the control plane the moment a replica
 * restarts: every agent notices within one round trip and comes back in
 * lockstep. */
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

    /* A subscription that ran on past its snapshot had proved the path, so
     * what ended it is the start of an outage and not one more attempt in
     * the streak before it: retried from the floor, and said out loud. The
     * streak is only ever cleared by a stream that ends cleanly, and a
     * replica whose node died, or a partition, never sends that ending --
     * left as it was, the first retry after days of a healthy stream waits
     * the whole ceiling and the outage is logged where nobody reads. */
    if (cc->synced_this_conn && now_ms - cc->synced_ms >= CP_SHORT_SUBSCRIPTION_MS) {
        cc->attempt  = 0;
        cc->have_err = false;
    }
    cc->synced_this_conn = false;

    uint64_t delay = backoff_ms(cc);
    cc->attempt++;

    cc->state   = CP_BACKOFF;
    cc->next_ms = now_ms + delay;

    /* Loud once, then quiet. Enrichment is stale, not broken: the cache is
     * still answering and records are still shipping. */
    if (!cc->have_err)
        log_warn("control plane: %s (enrichment is stale; retrying in %llums)", cc->err,
                 (unsigned long long)delay);
    else
        log_debug("control plane: %s (attempt %u)", cc->err, cc->attempt);
    cc->have_err = true;
}

/* ---------------------------------------------------------------- events -- */

typedef bool (*document_fn)(void *ud, const char *text, size_t len, uint64_t rv);

/* The resourceVersion a pushed document is stamped with, 0 for none: a
 * ConfigMap that does not exist, a CRD that is not installed -- or one a
 * replica takes for not installed (docguard.h) -- a control plane from
 * before the stamp. */
static uint64_t stamp_of(const json_value *ev)
{
    char rv[24];
    if (!jstr_copy(rv, sizeof(rv), jstr_of(json_object_get(ev, "resourceVersion"))))
        return 0;
    char    *end = nullptr;
    uint64_t v   = strtoull(rv, &end, 10);
    return end && *end == '\0' ? v : 0;
}

/* A document put in force by `fn`, or not. Put in force, it is owed the
 * replica's word that it reads what the document is made of: the next
 * keepalive that says so makes it heard (cpclient_documents_in_force). */
static void document_apply(docguard *g, bool *owed, document_fn fn, void *ud, const char *text,
                           size_t len, uint64_t rv)
{
    if (fn && fn(ud, text, len, rv)) {
        docguard_taken(g, rv);
        *owed = true;
    }
}

/* A pushed document, put in force unless it is older than the one in force
 * (docguard.h): then it is held back, counted and said. Held back, it is not
 * heard either: a replica behind the document in force says nothing about
 * whether that one still holds -- the cluster may have moved on past both. */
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

/* A document held back for the whole patience, with nothing as new since:
 * not a replica behind but a history that went back, and followed. */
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
        /* A replica that says it cannot read the apiserver: what it sent is
         * what it last read, and nothing held back from it is a history that
         * went back while it says so. */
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
        /* One that cannot read the apiserver at all says nothing about the
         * LogConfig resources apart, and what was last said of them stands. */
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
        /* Its word on what it reads is what makes a document it sent the
         * rules to decide by. */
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

    /* A kind this build does not know is skipped, not an error. That is what
     * lets the control plane start pushing something else -- routing rules
     * from a CRD, say -- to the agents that understand it without a flag day
     * across every node in the cluster. */
    jstr kind = jstr_of(json_object_get(ev, "kind"));

    if (JSTR_IS(kind, "Override")) {
        /* Whole document, every time, so there is no incremental state to get
         * out of step. An absent or empty text is the cleared overlay and is
         * delivered like any other -- silence is what a *missing* frame looks
         * like, and the two must not mean the same thing. */
        document_pushed(cc, &cc->override, &cc->override_owed, "override", ev, cc->on_override,
                        cc->on_override_ud);
        return;
    }

    if (JSTR_IS(kind, "LogConfig")) {
        /* The compiled LogConfig document: same contract as the overrides,
         * different callback because it is a different document with its own
         * life on the agent. */
        document_pushed(cc, &cc->logconfig, &cc->logconfig_owed, "LogConfig", ev,
                        cc->on_logconfig, cc->on_logconfig_ud);
        return;
    }

    if (!JSTR_IS(kind, "Pod"))
        return;

    if (JSTR_IS(type, "SYNCED")) {
        /* The snapshot is complete: whatever it did not mention is gone --
         * as far as whoever built it had read. Its watermark is what says how
         * far that was, and a pod newer than it is one this replica has not
         * caught up to rather than one that has been deleted. Without the
         * stamp we can only take the snapshot at its word. */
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

    /* One JSON object per line. A partial line stays in the buffer until the
     * rest of it turns up. */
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
    /* A rules document is up to CPCLIENT_MAX_FRAME, and the subscription
     * lives for the life of the process: what it no longer holds goes back. */
    buf_compact(&cc->stream, CPCLIENT_STREAM_KEEP);
    return cc->stream.len <= CPCLIENT_MAX_FRAME;
}

static void on_done(void *ud, const http_response *r)
{
    cpclient *cc  = ud;
    uint64_t  now = now_mono_ms();

    /* Nothing its replica sent is put in force once it has stopped saying
     * anything (docguard.h). */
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

    /* A clean end is not an error, and must not be counted as one. The
     * control plane closes every subscription on shutdown, so a rolling
     * restart of two replicas ends every subscription in the cluster -- and
     * counting those would light up the failure counter and the warning log on
     * every agent, at exactly the moment an operator is looking at both.
     *
     * It still goes through the backoff, with the floor and the jitter, so a
     * replica that closes as fast as it accepts cannot become a connect
     * storm.
     *
     * Unless it ended soon after its snapshot: that is the control plane
     * dropping a subscriber it found too slow, and a resubscription at the
     * floor is a snapshot sent again four times a second for as long as the
     * agent stays slow. Those climb the backoff like a failure would. */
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
    /* Both escaped. A node name is a DNS subdomain and would survive as it
     * is, but a sink name is whatever the ConfigMap called it -- nothing
     * checks it against a character set -- and one containing a space would
     * not corrupt the query string, it would corrupt the request line. */
    char node_q[sizeof(cc->node) * 3], sinks_q[sizeof(cc->sinks) * 3];
    if (!url_escape_query(node_q, sizeof(node_q), cc->node))
        str_copy(node_q, sizeof(node_q), "");
    if (!url_escape_query(sinks_q, sizeof(sinks_q), cc->sinks))
        str_copy(sinks_q, sizeof(sinks_q), "");

    /* And the LogConfig version it holds: a replica whose own has not got
     * that far yet sends the document again once it has (cpserver.c,
     * lc_catch_up). */
    char path[2048];
    if (cc->logconfig.held)
        snprintf(path, sizeof(path), "/v1/subscribe?node=%s&sinks=%s&logconfig=%llu", node_q,
                 sinks_q, (unsigned long long)cc->logconfig.held);
    else
        snprintf(path, sizeof(path), "/v1/subscribe?node=%s&sinks=%s", node_q, sinks_q);

    http_header hdrs[2];
    size_t      nh  = 0;
    hdrs[nh++]      = (http_header){ "Accept", "application/x-ndjson" };
    refresh_auth(cc);
    if (cc->have_auth)
        hdrs[nh++] = (http_header){ "Authorization", cc->auth };

    /* Everything currently held is provisional until the snapshot confirms it.
     * Marking here rather than on SYNCED is what makes a reconnect reconcile:
     * anything the fresh snapshot does not mention is swept when it ends. */
    podcache_mark_unseen(cc->cache);
    buf_reset(&cc->stream);
    buf_shrink(&cc->stream, CPCLIENT_STREAM_KEEP);
    cc->synced_this_conn  = false;
    cc->replica_unread    = false;
    cc->replica_lc_unread = false;
    /* A new subscription sends its documents again, first: nothing an
     * earlier one held back or put in force is owed anything by this one. */
    cc->override_owed  = false;
    cc->logconfig_owed = false;
    docguard_forget(&cc->override);
    docguard_forget(&cc->logconfig);

    cc->state = CP_STREAMING;
    metric_inc(cc->m_connects);
    /* Set before the call: a request that fails inside it -- a name that
     * does not resolve -- completes synchronously through on_done, which
     * clears the gauge, and setting it afterwards would undo that. */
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
        /* A subscription not yet made, or waiting out a backoff, will carry
         * them when it is made. */
        return;
    }
    /* Dropped without a completion -- see http_disconnect() -- so this ends
     * nothing that is counted as a failure, and the next tick subscribes. */
    http_disconnect(cc->http);
    buf_reset(&cc->stream);
    buf_shrink(&cc->stream, CPCLIENT_STREAM_KEEP);
    metric_set(cc->m_connected, 0);
    cc->synced_this_conn = false;
    cc->state            = CP_START;
}

void cpclient_set_sinks(cpclient *cc, const char *sinks)
{
    if (!sinks)
        sinks = "";
    if (strcmp(cc->sinks, sinks) == 0)
        return;
    str_copy(cc->sinks, sizeof(cc->sinks), sinks);
    log_info("control plane: this agent's sinks are now \"%s\"; subscribing again to say so",
             cc->sinks);
    subscribe_again(cc);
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
    /* From birth, not from the first frame. Left at zero, an agent that has
     * never reached a control plane reports nought seconds since it last heard
     * anything -- which is the reading of a perfectly healthy one, on the gauge
     * this arrangement is meant to be alerted on. */
    cc->last_good_ms = now_mono_ms();
    cc->min_ms       = cfg->reconnect_min_ms ? cfg->reconnect_min_ms : 250;
    cc->max_ms = cfg->reconnect_max_ms ? cfg->reconnect_max_ms : 30000;
    cc->on_override    = cfg->on_override;
    cc->on_override_ud = cfg->on_override_ud;
    cc->on_logconfig    = cfg->on_logconfig;
    cc->on_logconfig_ud = cfg->on_logconfig_ud;
    docguard_init(&cc->override, cfg->override_rv);
    docguard_init(&cc->logconfig, cfg->logconfig_rv);
    /* See docguard.h: unstamped is what a replica sends that takes the CRD
     * for not installed, which it can for a moment while it is. */
    cc->logconfig.unstamped_waits = true;
    str_copy(cc->node, sizeof(cc->node), cfg->node);
    if (cfg->sinks)
        str_copy(cc->sinks, sizeof(cc->sinks), cfg->sinks);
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
        "Subscriptions to the control plane that failed or ended early, by cause. No answer, "
        "by how far the attempt came: resolve, connect, tls, timeout, connection -- which is "
        "also a stream closed before its snapshot was whole. An answer: unauthorized (401) or "
        "forbidden (403), the shared secret; conflict (409), the control plane cannot tell "
        "this pod's node from its address yet; server (5xx), a control plane that is not "
        "ready or has no subscriber slot left; throttled (429), not_found (404) and rejected "
        "(any other status). Neither: answer, local. token is never counted here.",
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
    /* The one to alert on. Serving stale metadata for ever while looking
     * perfectly healthy is the failure this architecture introduces, and it is
     * invisible without this. */
    cc->m_stale = metrics_series(
        metrics_define("logagent_cp_client_stale_seconds", METRIC_GAUGE,
                       "Seconds since anything was last heard from the control plane.", nullptr),
        nullptr);
    cc->m_pods = metrics_series(
        metrics_define("logagent_k8s_pods", METRIC_GAUGE, "Pods on this node in the cache.", nullptr),
        nullptr);
    cc->m_docs_ignored = metrics_series(
        metrics_define("logagent_cp_client_documents_ignored_total", METRIC_COUNTER,
                       "Pushed override and LogConfig documents older than the one in force, and "
                       "so held back: a control-plane replica behind another.",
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
