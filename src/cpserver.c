/* cpserver.c -- see cpserver.h. */
#include "cpserver.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "cpclient.h"
#include "log.h"
#include "metrics.h"
#include "server.h"
#include "util.h"

#define CP_ROUTE "/v1/subscribe"

typedef struct {
    cpserver  *cp;
    http_conn *conn;
    char       node[256];
    /* The LogConfig version the agent holds, while it is newer than the
     * version this replica sent. 0 otherwise. See lc_catch_up(). */
    uint64_t   lc_wants;
    bool       in_use;
} subscriber;

/* The values of the `cause` label of logagent_cp_connects_denied_total. */
typedef enum {
    DENIED_TOKEN,       /* 401: no bearer token, or the wrong one */
    DENIED_NOT_READY,   /* 503: first lists or document reads not finished */
    DENIED_UNKNOWN_POD, /* 409: no pod has the client's address */
    DENIED_OTHER_NODE,  /* 409: the pod with that address is on another node */
    DENIED_SLOTS,       /* 503: all max_subscribers slots are taken */
    DENIED_CAUSES
} denied_cause;

struct cpserver {
    evloop      *loop;
    http_server *http;
    k8s         *watch;
    podcache    *cache;
    loop_timer  *keepalive;

    char     token[512];
    bool     check_token;
    char    *token_file;   /* see cpserver_config */
    bool     token_warned; /* a failed read of token_file was logged */
    uint64_t keepalive_ms;
    size_t   max_stream_bytes;

    cpstore   *overrides;
    lcstore   *logconfigs;
    bool       overrides_unknown;  /* see cpserver_config */
    bool       logconfigs_unknown;
    char       lc_covered[32]; /* see logconfig_stamp() */
    const k8s *logconfig_watch;
    uint64_t   lc_failures_compiled; /* see logconfigs_read() */

    subscriber *subs;
    uint32_t    sub_cap;
    uint32_t    sub_count;

    /* Each event is serialised once into this buffer and sent to all
     * subscribers on its node. */
    buf scratch;

    http_route route;

    metric *m_subscribers;
    metric *m_connects_ok;
    metric *m_connects_denied[DENIED_CAUSES];
    metric *m_drops;
    metric *m_events;
    metric *m_bytes;
};

/* ---------------------------------------------------------- serialising -- */

#define TRY(x)                                                                                     \
    do {                                                                                           \
        if ((x) != 0)                                                                              \
            return false;                                                                          \
    } while (0)

static bool put_field(buf *b, const char *key, const char *val)
{
    TRY(buf_printf(b, ",\"%s\":\"", key));
    TRY(buf_append_json_escaped(b, val, strlen(val)));
    TRY(buf_puts(b, "\""));
    return true;
}

static bool put_blob(buf *b, const char *key, const char *blob, uint32_t count)
{
    if (!blob || count == 0)
        return true;
    TRY(buf_printf(b, ",\"%s\":{", key));
    const char *p    = blob;
    uint32_t    left = count;
    const char *k, *v;
    bool        first = true;
    while (podcache_blob_next(&p, &left, &k, &v)) {
        if (!first)
            TRY(buf_puts(b, ","));
        first = false;
        TRY(buf_puts(b, "\""));
        TRY(buf_append_json_escaped(b, k, strlen(k)));
        TRY(buf_puts(b, "\":\""));
        TRY(buf_append_json_escaped(b, v, strlen(v)));
        TRY(buf_puts(b, "\""));
    }
    TRY(buf_puts(b, "}"));
    return true;
}

/* Writes one pod frame into `b`, in the shape of an apiserver watch event.
 * Returns false if the buffer cannot grow. */
static bool emit_pod(buf *b, const pod_entry *e, const char *type)
{
    buf_reset(b);
    TRY(buf_printf(b, "{\"type\":\"%s\",\"kind\":\"Pod\",\"object\":{\"metadata\":{\"uid\":\"",
                   type));
    TRY(buf_append_json_escaped(b, e->uid, strlen(e->uid)));
    TRY(buf_puts(b, "\""));

    if (e->namespace_ && !put_field(b, "namespace", e->namespace_))
        return false;
    if (e->name && !put_field(b, "name", e->name))
        return false;
    if (e->rv) {
        /* Written as a string, as the apiserver does. */
        TRY(buf_printf(b, ",\"resourceVersion\":\"%llu\"", (unsigned long long)e->rv));
    }
    if (!put_blob(b, "labels", e->labels, e->label_count))
        return false;
    if (!put_blob(b, "annotations", e->annotations, e->ann_count))
        return false;
    /* The owner is already resolved, for example to the Deployment instead
     * of its ReplicaSet. The agent uses it as is, because the
     * pod-template-hash label it would need may have been cut. */
    TRY(podcache_write_owner(b, e->owner));
    TRY(buf_puts(b, "}"));
    /* Whether the pod ended, and which containers terminated (see
     * podcache_put). */
    TRY(podcache_write_status(b, e, false));
    /* The labels of the pod's namespace, when namespaces are watched. The
     * apiserver never writes this member, so its presence means that the
     * namespace labels are known. */
    TRY(podcache_write_namespace_labels(b, e));

    TRY(buf_puts(b, "}}\n"));
    return true;
}

/* Writes a whole document into one frame, with `kind` naming the document.
 * doc_fits() decides whether the frame can be sent. `version` stamps the
 * frame with the resourceVersion the document was built from, so that an
 * agent that moves between replicas can detect an older document. Without a
 * ConfigMap or CRD there is no stamp. An agent applies an unstamped override
 * document at once, but delays an unstamped LogConfig document while it has
 * a stamped one (docguard.h). */
static bool emit_doc(buf *b, const char *kind, const char *version, const char *text, size_t len)
{
    buf_reset(b);
    TRY(buf_printf(b, "{\"type\":\"ADDED\",\"kind\":\"%s\",", kind));
    if (version && *version)
        TRY(buf_printf(b, "\"resourceVersion\":\"%s\",", version));
    TRY(buf_puts(b, "\"object\":{\"text\":\""));
    TRY(buf_append_json_escaped(b, text, len));
    TRY(buf_puts(b, "\"}}\n"));
    return true;
}

#undef TRY

static const char *logconfig_version(const cpserver *cp)
{
    return cp->logconfig_watch ? k8s_resource_version(cp->logconfig_watch) : nullptr;
}

/* Returns the stamp for the LogConfig document. Once the compiled document
 * includes every change up to the watch's resourceVersion, the stamp is that
 * version. While a compile is pending, the stamp stays at the last version
 * the document included. Compiling lags the watch by a debounce delay. If
 * the old document were stamped with the new version, an agent would accept
 * it in place of a newer document it already has. */
static const char *logconfig_stamp(cpserver *cp)
{
    const char *watch = logconfig_version(cp);
    if (!watch)
        return nullptr;
    if (!cp->logconfigs || !lcstore_pending(cp->logconfigs) || !cp->lc_covered[0])
        snprintf(cp->lc_covered, sizeof(cp->lc_covered), "%s", watch);
    return cp->lc_covered;
}

/* ------------------------------------------------------------ delivering -- */

/* The capacity the scratch buffer keeps between uses. */
static constexpr size_t CPSERVER_SCRATCH_KEEP = 64u * 1024u;

/* Empties the scratch buffer and shrinks it to CPSERVER_SCRATCH_KEEP, so that
 * a large document or pod does not keep its memory. */
static void scratch_settle(cpserver *cp)
{
    buf_reset(&cp->scratch);
    buf_shrink(&cp->scratch, CPSERVER_SCRATCH_KEEP);
}

/* Returns the node name for a log message, or "(unscheduled)" for a pod that
 * has no node yet. */
static const char *or_none(const char *s)
{
    return s && *s ? s : "(unscheduled)";
}

static void drop(subscriber *s, const char *why)
{
    if (!s->in_use)
        return;
    log_debug("control plane: dropping the subscriber for %s (%s)", s->node, why);
    metric_inc(s->cp->m_drops);
    /* Closing the connection runs on_subscriber_closed, which frees the
     * slot. */
    http_conn_close(s->conn);
}

static bool send_to(subscriber *s, const char *p, size_t n)
{
    if (!http_stream_write(s->conn, p, n)) {
        /* If the failed write already closed the connection, the slot is
         * free and drop() does nothing, so count the drop here. Otherwise,
         * for example when the subscriber is too far behind, the connection
         * is still open, and drop() closes it and counts it. */
        if (!s->in_use)
            metric_inc(s->cp->m_drops);
        drop(s, "too far behind, or gone");
        return false;
    }
    metric_add(s->cp->m_bytes, n);
    return true;
}

static void broadcast(cpserver *cp, const char *node, const char *p, size_t n)
{
    if (!node || !*node)
        return;
    for (uint32_t i = 0; i < cp->sub_cap; i++) {
        subscriber *s = &cp->subs[i];
        if (s->in_use && strcmp(s->node, node) == 0)
            (void)send_to(s, p, n);
    }
}

static void announce_change(cpserver *cp, podcache_op op, const pod_entry *e,
                            const char *prev_node)
{
    metric_inc(cp->m_events);

    /* If the pod's node changed, first send a deletion to the old node. A
     * pod's node only changes from none to a node. A change that cannot be
     * serialised is never sent again, so those subscribers stay out of date
     * until they reconnect. */
    if (prev_node && (!e->node || strcmp(prev_node, e->node) != 0)) {
        if (emit_pod(&cp->scratch, e, "DELETED"))
            broadcast(cp, prev_node, cp->scratch.p, cp->scratch.len);
        else
            log_warn("control plane: could not tell node %s that a pod left it", prev_node);
    }

    if (op == PODCACHE_DELETE) {
        if (emit_pod(&cp->scratch, e, "DELETED"))
            broadcast(cp, e->node, cp->scratch.p, cp->scratch.len);
        else
            log_warn("control plane: could not announce a deletion on node %s", or_none(e->node));
        return;
    }

    if (emit_pod(&cp->scratch, e, "MODIFIED"))
        broadcast(cp, e->node, cp->scratch.p, cp->scratch.len);
    else
        log_warn("control plane: could not announce a change on node %s", or_none(e->node));
}

static void on_change(void *ud, podcache_op op, const pod_entry *e, const char *prev_node)
{
    cpserver *cp = ud;
    announce_change(cp, op, e, prev_node);
    scratch_settle(cp);
}

/* Returns whether the document frame in the scratch buffer can be sent at
 * all. A frame larger than a subscriber's whole buffer or than
 * CPCLIENT_MAX_FRAME would drop every subscriber on every attempt. The buffer
 * can be as small as 64 KB, and documents can be four times that. Such a
 * frame is not sent. doc_fits() logs the setting to change, and the agents
 * keep their document and subscription. */
static bool doc_sendable(const cpserver *cp)
{
    return cp->scratch.len <= cp->max_stream_bytes && cp->scratch.len <= CPCLIENT_MAX_FRAME;
}

static bool doc_fits(const cpserver *cp, const char *kind, size_t text_len)
{
    if (doc_sendable(cp))
        return true;
    if (cp->scratch.len > CPCLIENT_MAX_FRAME)
        log_error("control plane: the %s document is %zu byte(s), %zu as a frame, and an "
                  "agent reads a frame of at most %u: it cannot be sent to any agent, and they "
                  "keep the rules they have. Shorten the document.",
                  kind, text_len, cp->scratch.len, CPCLIENT_MAX_FRAME);
    else
        log_error("control plane: the %s document is %zu byte(s), %zu as a frame, and a "
                  "subscriber's whole buffer is %zu: it cannot be sent to any agent, and they "
                  "keep the rules they have. Raise control_plane.subscriber_buffer.",
                  kind, text_len, cp->scratch.len, cp->max_stream_bytes);
    return false;
}

static void broadcast_all(cpserver *cp, const char *p, size_t n)
{
    for (uint32_t i = 0; i < cp->sub_cap; i++) {
        subscriber *s = &cp->subs[i];
        if (s->in_use)
            (void)send_to(s, p, n);
    }
}

/* Sends the override document to every subscriber, not per node. The
 * document applies to the whole cluster. Filtering it per node would mean
 * evaluating the rules here too, in a second place. */
static void push_overrides(cpserver *cp)
{
    size_t      n    = 0;
    const char *text = cpstore_text(cp->overrides, &n);

    if (!emit_doc(&cp->scratch, "Override", cpstore_document_version(cp->overrides), text, n)) {
        log_warn("control plane: could not serialise the override document (%zu bytes); "
                 "subscribers keep the rules they have until they reconnect", n);
        return;
    }
    if (!doc_fits(cp, "override", n))
        return;
    log_info("control plane: pushing %zu byte(s) of overrides to %u subscriber(s)", n,
             cp->sub_count);
    broadcast_all(cp, cp->scratch.p, cp->scratch.len);
}

static void on_override_change(void *ud)
{
    cpserver *cp = ud;
    push_overrides(cp);
    scratch_settle(cp);
}

static uint64_t version_number(const char *v)
{
    return v && *v ? strtoull(v, nullptr, 10) : 0;
}

/* Sends the compiled LogConfig document to every subscriber, like
 * push_overrides, because it also applies to the whole cluster. Then clears
 * lc_wants for subscribers whose version the sent stamp has reached. */
static void push_logconfigs(cpserver *cp)
{
    size_t      n    = 0;
    const char *text = lcstore_text(cp->logconfigs, &n);

    const char *stamp = logconfig_stamp(cp);
    if (!emit_doc(&cp->scratch, "LogConfig", stamp, text, n)) {
        log_warn("control plane: could not serialise the LogConfig document (%zu bytes); "
                 "subscribers keep the rules they have until they reconnect", n);
        return;
    }
    if (!doc_fits(cp, "LogConfig", n))
        return;
    log_info("control plane: pushing %zu byte(s) of LogConfig rules to %u subscriber(s)", n,
             cp->sub_count);
    broadcast_all(cp, cp->scratch.p, cp->scratch.len);
    uint64_t now = version_number(stamp);
    for (uint32_t i = 0; i < cp->sub_cap; i++)
        if (cp->subs[i].lc_wants && now >= cp->subs[i].lc_wants)
            cp->subs[i].lc_wants = 0;
}

static void on_logconfig_change(void *ud)
{
    cpserver *cp = ud;
    push_logconfigs(cp);
    scratch_settle(cp);
}

/* Each replica's LogConfig watch advances at its own pace. An agent that
 * connects to this replica may hold the same text under a newer stamp, and
 * would then delay the document this replica sends. When this replica's
 * stamp reaches the version the agent reported, the document is sent to
 * that agent again. */
static void lc_catch_up(cpserver *cp)
{
    if (cp->logconfigs_unknown)
        return;
    const char *version = logconfig_stamp(cp);
    uint64_t    now     = version_number(version);
    bool        built   = false;
    bool        sends   = true;
    for (uint32_t i = 0; i < cp->sub_cap; i++) {
        subscriber *s = &cp->subs[i];
        if (!s->in_use || !s->lc_wants || now < s->lc_wants)
            continue;
        if (!built) {
            size_t      n    = 0;
            const char *text = cp->logconfigs ? lcstore_text(cp->logconfigs, &n) : "";
            /* doc_fits() already logged a document that cannot be sent. */
            sends = emit_doc(&cp->scratch, "LogConfig", version, text, n) && doc_sendable(cp);
            built = true;
        }
        s->lc_wants = 0;
        if (sends)
            (void)send_to(s, cp->scratch.p, cp->scratch.len);
    }
}

/* Returns whether the LogConfig document being sent includes everything the
 * watch has read. Returns false while the watch fails, and after a failure
 * until the list that ended the failure has been compiled. */
static bool logconfigs_read(cpserver *cp)
{
    const k8s *w = cp->logconfig_watch;
    if (!w)
        return true;
    if (k8s_failing(w))
        return false;
    uint64_t failures = k8s_failures(w);
    if (failures != cp->lc_failures_compiled) {
        if (cp->logconfigs && lcstore_pending(cp->logconfigs))
            return false;
        cp->lc_failures_compiled = failures;
    }
    return true;
}

/* Returns the keepalive frame this replica sends now, and its length in
 * `len`. */
static const char *keepalive_frame(cpserver *cp, size_t *len)
{
    static const char ka[]    = "{\"type\":\"KEEPALIVE\"}\n";
    static const char stale[] = "{\"type\":\"KEEPALIVE\",\"current\":false}\n";

    /* The keepalive resets the agent's idle timeout, and a failed write
     * detects a peer that is gone. It also reports whether this replica can
     * read the apiserver. An agent must not mistake the old documents of a
     * cut-off replica for a history that went back (docguard.h). The override
     * polls decide this, because a healthy watch can be silent for minutes. */
    bool current = !cp->overrides || cpstore_current(cp->overrides);
    *len         = current ? sizeof(ka) - 1 : sizeof(stale) - 1;
    /* The LogConfig watch can fail by itself, for example when its RBAC is
     * removed, so it is reported separately. */
    static const char lc_stale[] = "{\"type\":\"KEEPALIVE\",\"logconfigs\":false}\n";
    if (current && !logconfigs_read(cp)) {
        *len = sizeof(lc_stale) - 1;
        return lc_stale;
    }
    return current ? ka : stale;
}

static void keepalive_tick(void *ud)
{
    cpserver *cp = ud;
    /* Send catch-up documents first, because an agent trusts a document only
     * after a keepalive that follows it. */
    lc_catch_up(cp);
    size_t      len = 0;
    const char *say = keepalive_frame(cp, &len);
    for (uint32_t i = 0; i < cp->sub_cap; i++) {
        subscriber *s = &cp->subs[i];
        if (s->in_use)
            (void)send_to(s, say, len);
    }
    scratch_settle(cp);
}

/* ------------------------------------------------------------ subscribing -- */

static void on_subscriber_closed(void *ud)
{
    subscriber *s = ud;
    if (!s->in_use)
        return;
    s->in_use = false;
    s->cp->sub_count--;
    metric_set(s->cp->m_subscribers, s->cp->sub_count);
}

/* Reads the shared secret from token_file again. If the read fails, keeps the
 * previous secret and logs a warning once. */
static void refresh_token(cpserver *cp)
{
    if (!cp->token_file)
        return;
    char token[sizeof(cp->token)];
    if (!token_file_read(cp->token_file, token, sizeof(token))) {
        if (!cp->token_warned) {
            cp->token_warned = true;
            log_warn("control plane: cannot read the shared secret in %s; checking "
                     "subscriptions against the one read before",
                     cp->token_file);
        }
        return;
    }
    cp->token_warned = false;
    if (strcmp(token, cp->token) == 0)
        return;
    log_info("control plane: the shared secret in %s changed; subscriptions are checked "
             "against the new one",
             cp->token_file);
    str_copy(cp->token, sizeof(cp->token), token);
}

static bool token_ok(cpserver *cp, const http_request *r)
{
    if (!cp->check_token)
        return true;
    refresh_token(cp);

    const char *v;
    size_t      vl;
    if (!http_request_header(r, "authorization", &v, &vl))
        return false;
    if (vl <= 7 || strncasecmp(v, "Bearer ", 7) != 0)
        return false;
    v += 7;
    vl -= 7;

    size_t want = strlen(cp->token);
    if (vl != want)
        return false;
    /* Compare in constant time over the token's length. It costs no extra
     * code. */
    unsigned diff = 0;
    for (size_t i = 0; i < want; i++)
        diff |= (unsigned char)v[i] ^ (unsigned char)cp->token[i];
    return diff == 0;
}

static http_route_result subscribe(void *ud, const http_request *r, http_conn *c)
{
    cpserver *cp = ud;

    /* Refuse HEAD. A HEAD request cannot receive a body that never ends, and
     * a stream for it would waste a subscriber slot. */
    if (r->head_only) {
        (void)http_respond(c, 405, "Method Not Allowed", "text/plain",
                           "subscribe with GET\n", 19, true);
        return HTTP_ROUTE_DONE;
    }

    if (!token_ok(cp, r)) {
        metric_inc(cp->m_connects_denied[DENIED_TOKEN]);
        log_warn("control plane: refusing a subscription from %s: bad or missing bearer token",
                 r->peer);
        (void)http_respond(c, 401, "Unauthorized", "text/plain", "unauthorized\n", 13, false);
        return HTTP_ROUTE_DONE;
    }

    /* Serve nothing until the first lists and document reads are complete.
     * Otherwise a replica that just started would send agents an empty pod
     * list and empty documents, and the agents cannot distinguish that from
     * the real state. The Service's readiness gate covers traffic through the
     * Service. This check covers all other traffic. */
    if ((cp->overrides && !cpstore_ready(cp->overrides)) ||
        (cp->logconfigs && !lcstore_ready(cp->logconfigs))) {
        metric_inc(cp->m_connects_denied[DENIED_NOT_READY]);
        (void)http_respond(c, 503, "Service Unavailable", "text/plain",
                           "the pushed documents are not read yet\n", 38, false);
        return HTTP_ROUTE_DONE;
    }

    if (!podcache_synced(cp->cache)) {
        metric_inc(cp->m_connects_denied[DENIED_NOT_READY]);
        (void)http_respond(c, 503, "Service Unavailable", "text/plain",
                           "the pod cache is not populated yet\n", 35, false);
        return HTTP_ROUTE_DONE;
    }
    /* Also wait for the namespace list, if namespaces are watched. A pod sent
     * before its namespace is listed would have no namespace labels, and the
     * agent would accept that as correct. */
    if (!podcache_namespace_synced(cp->cache)) {
        metric_inc(cp->m_connects_denied[DENIED_NOT_READY]);
        (void)http_respond(c, 503, "Service Unavailable", "text/plain",
                           "the namespaces are not listed yet\n", 34, false);
        return HTTP_ROUTE_DONE;
    }

    /* The node comes from the connection. The node name the agent sends is
     * only used to choose between pods that share its address. If the only
     * pod with that address is on another node, for example a pod on a dead
     * node that still has the address, refuse the subscription. Otherwise the
     * agent would get that node's pods and never its own. A later retry
     * succeeds once a pod on the agent's node has the address. */
    char named[256];
    if (!r->query || !url_query_get(r->query, r->query_len, "node", named, sizeof(named)))
        named[0] = '\0';
    const char *node = podcache_node_of_ip(cp->cache, r->peer, named);
    if (node && *node && named[0] && strcmp(node, named) != 0) {
        metric_inc(cp->m_connects_denied[DENIED_OTHER_NODE]);
        log_warn("control plane: %s asked to subscribe for node %s, but the pod holding that "
                 "address is on %s; refusing until a pod on %s holds it",
                 r->peer, named, node, named);
        (void)http_respond(c, 409, "Conflict", "text/plain",
                           "the pod holding this address is on another node\n",
                           sizeof("the pod holding this address is on another node\n") - 1,
                           false);
        return HTTP_ROUTE_DONE;
    }
    if (!node || !*node) {
        metric_inc(cp->m_connects_denied[DENIED_UNKNOWN_POD]);
        log_warn("control plane: %s asked to subscribe but no pod holds that address; "
                 "refusing rather than answering with an empty node",
                 r->peer);
        (void)http_respond(c, 409, "Conflict", "text/plain",
                           "no pod holds this address, so its node is unknown\n",
                           sizeof("no pod holds this address, so its node is unknown\n") - 1,
                           false);
        return HTTP_ROUTE_DONE;
    }

    subscriber *s = nullptr;
    for (uint32_t i = 0; i < cp->sub_cap; i++) {
        if (!cp->subs[i].in_use) {
            s = &cp->subs[i];
            break;
        }
    }
    if (!s) {
        metric_inc(cp->m_connects_denied[DENIED_SLOTS]);
        log_warn("control plane: refusing %s, all %u subscriber slots are taken", r->peer,
                 cp->sub_cap);
        (void)http_respond(c, 503, "Service Unavailable", "text/plain", "too many subscribers\n",
                           21, false);
        return HTTP_ROUTE_DONE;
    }

    if (http_stream_begin(c, "application/x-ndjson") != 0) {
        (void)http_respond(c, 500, "Internal Server Error", "text/plain", "cannot stream\n", 14,
                           false);
        return HTTP_ROUTE_DONE;
    }

    s->cp       = cp;
    s->conn     = c;
    s->in_use   = true;
    str_copy(s->node, sizeof(s->node), node);

    char held[24];
    s->lc_wants = 0;
    if (r->query && url_query_get(r->query, r->query_len, "logconfig", held, sizeof(held)) &&
        held[0] >= '0' && held[0] <= '9' &&
        version_number(held) > version_number(logconfig_stamp(cp)))
        s->lc_wants = version_number(held);
    cp->sub_count++;
    metric_set(cp->m_subscribers, cp->sub_count);
    metric_inc(cp->m_connects_ok);
    http_conn_on_close(c, on_subscriber_closed, s);

    /* Send the documents first, so that the agent uses old rules for as short
     * a time as possible. They are sent even when empty, because an agent
     * that restarted with a saved document must learn that it no longer
     * applies. */
    if (!cp->overrides_unknown) {
        size_t      olen = 0;
        const char *otext = cp->overrides ? cpstore_text(cp->overrides, &olen) : "";
        bool        built =
            emit_doc(&cp->scratch, "Override",
                     cp->overrides ? cpstore_document_version(cp->overrides) : nullptr, otext,
                     olen);
        if (built && !doc_fits(cp, "override", olen)) {
            /* The document cannot be sent to any agent. Dropping this agent
             * for it would mean dropping every agent. */
        } else if (!built || !send_to(s, cp->scratch.p, cp->scratch.len)) {
            log_warn("control plane: could not send %s the override document; dropping the "
                     "subscriber rather than letting it run on stale rules",
                     r->peer);
            drop(s, "the override document could not be sent");
            return HTTP_ROUTE_STREAM;
        }
    }

    /* Send the LogConfig document next, by the same rules. */
    if (!cp->logconfigs_unknown) {
        size_t      llen = 0;
        const char *ltext = cp->logconfigs ? lcstore_text(cp->logconfigs, &llen) : "";
        bool        built = emit_doc(&cp->scratch, "LogConfig", logconfig_stamp(cp), ltext, llen);
        if (built && !doc_fits(cp, "LogConfig", llen)) {
            /* Same as above. It cannot be sent to any agent. */
        } else if (!built || !send_to(s, cp->scratch.p, cp->scratch.len)) {
            log_warn("control plane: could not send %s the LogConfig document; dropping the "
                     "subscriber rather than letting it run on stale rules",
                     r->peer);
            drop(s, "the LogConfig document could not be sent");
            return HTTP_ROUTE_STREAM;
        }
    }

    /* Send the snapshot, then SYNCED. They go through the same ordered
     * buffer as any event sent in the meantime, so no event can overtake the
     * snapshot. A pod sent twice is harmless, because the agent compares a
     * pod with the cached one before storing it. */
    uint32_t n = 0;
    for (const pod_entry *e = podcache_node_first(cp->cache, node); e; e = e->next_by_node) {
        if (!e->node || strcmp(e->node, node) != 0)
            continue;
        if (!emit_pod(&cp->scratch, e, "ADDED")) {
            /* An incomplete snapshot must never end with SYNCED, because the
             * agent would then remove pods that exist. Drop the subscriber so
             * that it retries. */
            log_warn("control plane: could not serialise node %s's snapshot past %u pod(s); "
                     "dropping the subscriber rather than claiming it is complete",
                     node, n);
            drop(s, "the snapshot could not be built");
            return HTTP_ROUTE_STREAM;
        }
        if (!send_to(s, cp->scratch.p, cp->scratch.len)) {
            /* This is not a slow reader. The snapshot is written all at once,
             * so a failure here means the node's pods do not fit in a
             * subscriber's buffer, and every retry fails the same way. The
             * log message names the setting that fixes it. */
            log_warn("control plane: could not send %s the snapshot for node %s: it does not fit "
                     "in %zu byte(s), reached %u pod(s). Raise "
                     "control_plane.subscriber_buffer.",
                     r->peer, node, cp->max_stream_bytes, n);
            return HTTP_ROUTE_STREAM; /* already dropped and its slot freed */
        }
        n++;
    }

    /* SYNCED carries the resourceVersion this replica has read up to. An
     * agent connected to a replica that is behind then keeps pods newer than
     * that version instead of treating them as deleted. */
    buf_reset(&cp->scratch);
    if (buf_printf(&cp->scratch, "{\"type\":\"SYNCED\",\"kind\":\"Pod\",\"resourceVersion\":\"%s\"}\n",
                   k8s_resource_version(cp->watch)) == 0)
        (void)send_to(s, cp->scratch.p, cp->scratch.len);

    /* Send a keepalive now instead of at the first timer tick. Until a
     * keepalive arrives, the agent treats the documents as unconfirmed
     * (cpclient_documents_in_force). */
    size_t      ka_len = 0;
    const char *ka     = keepalive_frame(cp, &ka_len);
    (void)send_to(s, ka, ka_len);

    log_info("control plane: %s subscribed for node %s (%u pod(s))", r->peer, node, n);
    return HTTP_ROUTE_STREAM;
}

static http_route_result on_subscribe(void *ud, const http_request *r, http_conn *c)
{
    http_route_result res = subscribe(ud, r, c);
    scratch_settle(ud);
    return res;
}

/* -------------------------------------------------------------- lifetime -- */

cpserver *cpserver_new(evloop *loop, const cpserver_config *cfg)
{
    cpserver *cp = calloc(1, sizeof(*cp));
    if (!cp)
        return nullptr;

    cp->loop         = loop;
    cp->watch        = cfg->watch;
    cp->overrides    = cfg->overrides;
    cp->logconfigs   = cfg->logconfigs;
    cp->overrides_unknown  = cfg->overrides_unknown;
    cp->logconfigs_unknown = cfg->logconfigs_unknown;
    cp->logconfig_watch = cfg->logconfig_watch;
    cp->cache        = k8s_podcache(cfg->watch);
    cp->keepalive_ms = cfg->keepalive_ms ? cfg->keepalive_ms : 20000;
    /* Used by doc_sendable() and the log messages. 0 means the HTTP server's
     * default, which this value repeats. */
    cp->max_stream_bytes = cfg->max_stream_bytes ? cfg->max_stream_bytes : (1u << 20);
    cp->sub_cap      = cfg->max_subscribers ? cfg->max_subscribers : 256;
    cp->scratch      = (buf)BUF_INIT;

    if (cfg->token && *cfg->token) {
        str_copy(cp->token, sizeof(cp->token), cfg->token);
        cp->check_token = true;
        if (cfg->token_file && *cfg->token_file && !(cp->token_file = strdup(cfg->token_file))) {
            free(cp);
            return nullptr;
        }
    } else {
        log_warn("control plane: no shared secret configured; any pod on the network may "
                 "subscribe");
    }

    cp->subs = calloc(cp->sub_cap, sizeof(*cp->subs));
    if (!cp->subs) {
        free(cp->token_file);
        free(cp);
        return nullptr;
    }

    cp->m_subscribers = metrics_series(
        metrics_define("logagent_cp_subscribers", METRIC_GAUGE, "Agents currently subscribed.",
                       nullptr),
        nullptr);
    cp->m_connects_ok = metrics_series(
        metrics_define("logagent_cp_connects_total", METRIC_COUNTER,
                       "Subscriptions accepted.", nullptr), nullptr);
    static const char *const DENIED[DENIED_CAUSES] = {
        [DENIED_TOKEN] = "token",           [DENIED_NOT_READY] = "not_ready",
        [DENIED_OTHER_NODE] = "other_node", [DENIED_UNKNOWN_POD] = "unknown_pod",
        [DENIED_SLOTS] = "slots",
    };
    metric_family *denied = metrics_define(
        "logagent_cp_connects_denied_total", METRIC_COUNTER,
        "Subscriptions refused, by cause. token: the bearer token is missing or not this control "
        "plane's. not_ready: this replica has not yet listed the pods, the namespaces or the "
        "pushed documents. unknown_pod: no pod holds the address the agent connects from; every "
        "agent meets this once as it starts. other_node: the pod holding that address is on a "
        "different node than the one requested. slots: all control_plane.max_subscribers slots are "
        "taken.",
        "cause");
    for (unsigned i = 0; i < DENIED_CAUSES; i++)
        cp->m_connects_denied[i] = metrics_series(denied, DENIED[i]);
    cp->m_drops = metrics_series(
        metrics_define("logagent_cp_subscriber_drops_total", METRIC_COUNTER,
                       "Subscribers dropped after being accepted.", nullptr), nullptr);
    cp->m_events = metrics_series(
        metrics_define("logagent_cp_events_total", METRIC_COUNTER,
                       "Pod changes seen, before fan-out.", nullptr), nullptr);
    cp->m_bytes = metrics_series(
        metrics_define("logagent_cp_sent_bytes_total", METRIC_COUNTER,
                       "Bytes written to subscribers.", nullptr), nullptr);

    cp->route = (http_route){ .path = CP_ROUTE, .fn = on_subscribe, .ud = cp };

    http_server_config scfg = {
        .listen           = cfg->listen,
        .max_conns        = cp->sub_cap + 8, /* spare slots to send refusals */
        .max_stream_bytes = cfg->max_stream_bytes,
        .routes           = &cp->route,
        .route_count      = 1,
        .what             = CP_ROUTE,
        .name             = "control_plane",
    };
    cp->http = http_server_start_cfg(loop, &scfg);
    if (!cp->http) {
        free(cp->subs);
        free(cp->token_file);
        free(cp);
        return nullptr;
    }

    podcache_set_observer(cp->cache, on_change, cp);
    if (cp->overrides)
        cpstore_set_observer(cp->overrides, on_override_change, cp);
    if (cp->logconfigs)
        lcstore_set_observer(cp->logconfigs, on_logconfig_change, cp);
    cp->keepalive = loop_timer_add(loop, cp->keepalive_ms, cp->keepalive_ms, keepalive_tick, cp);
    if (!cp->keepalive) {
        log_error("control plane: no timer slot for the keepalive; not serving");
        cpserver_free(cp);
        return nullptr;
    }
    return cp;
}

void cpserver_free(cpserver *cp)
{
    if (!cp)
        return;
    podcache_set_observer(cp->cache, nullptr, nullptr);
    if (cp->overrides)
        cpstore_set_observer(cp->overrides, nullptr, nullptr);
    if (cp->logconfigs)
        lcstore_set_observer(cp->logconfigs, nullptr, nullptr);
    if (cp->keepalive)
        loop_timer_cancel(cp->loop, cp->keepalive);
    http_server_stop(cp->http);
    buf_free(&cp->scratch);
    free(cp->subs);
    free(cp->token_file);
    free(cp);
}
