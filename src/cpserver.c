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
    char       peer[64];
    char       sinks[256];
    uint64_t   since_ms;
    /* The LogConfig version the agent said it holds, while it is newer than
     * the one this replica sent it; see lc_catch_up(). */
    uint64_t   lc_wants;
    bool       in_use;
} subscriber;

/* Why a subscription was refused: the `cause` of
 * logagent_cp_connects_denied_total. */
typedef enum {
    DENIED_TOKEN,       /* 401: no bearer token, or not the one held here */
    DENIED_NOT_READY,   /* 503: nothing is served before the first lists are whole */
    DENIED_UNKNOWN_POD, /* 409: no pod holds the address asked from */
    DENIED_OTHER_NODE,  /* 409: the pod that holds it is on another node */
    DENIED_SLOTS,       /* 503: max_subscribers are taken */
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
    bool     token_warned; /* a read of it failed, and was said */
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

    /* Serialising once per event and writing the same bytes to every
     * subscriber on that node. A rollout is a thousand events in a few
     * seconds and most nodes are not involved in any given one. */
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

/* One frame, shaped like an apiserver watch event so the agent's consumer is
 * the one k8s.c already has. */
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
        /* A string on the wire, as the apiserver writes it, so the agent's
         * parser needs no special case. */
        TRY(buf_printf(b, ",\"resourceVersion\":\"%llu\"", (unsigned long long)e->rv));
    }
    if (!put_blob(b, "labels", e->labels, e->label_count))
        return false;
    if (!put_blob(b, "annotations", e->annotations, e->ann_count))
        return false;
    /* Resolved already -- a Deployment rather than its ReplicaSet, whose
     * pod-template-hash may be among the labels a pod with many has had
     * cut -- and read back by the agent as what it says. An agent that
     * predates owners skips the member as it skips any it does not know. */
    TRY(podcache_write_owner(b, e->owner));
    TRY(buf_puts(b, "}"));
    /* What an agent goes by in its status: whether it has ended, and which of
     * its containers have terminated, at which instance -- see podcache_put. */
    TRY(podcache_write_status(b, e, false));
    /* Its namespace's labels, where this control plane watches namespaces:
     * a member no apiserver writes, which is how an agent tells a control
     * plane that knows them from one that does not. */
    TRY(podcache_write_namespace_labels(b, e));

    TRY(buf_puts(b, "}}\n"));
    return true;
}

/* A whole document in one frame -- the override document and the compiled
 * LogConfig document travel identically, told apart by kind. Whole rather
 * than incremental on purpose: there is exactly one of each, and a complete
 * document means an agent's rules cannot drift from the source's by having
 * missed a message. Whether the frame fits a subscriber's buffer is
 * doc_fits()'s question, asked before it is sent anywhere. */
/* A document, stamped with the resourceVersion of what it was built from:
 * the override ConfigMap's own, or how far the LogConfig watch has read. Two
 * replicas are not at the same point in what the apiserver has told them, and
 * an agent that moves from one to the other is told by the stamp whether what
 * it is given is older than what it has. Unstamped when there is nothing to
 * stamp it with -- a ConfigMap that does not exist, a CRD that is not
 * installed. An agent applies an unstamped override document as it comes,
 * and holds an unstamped LogConfig document back while it has a stamped one,
 * for as long as it would one older (docguard.h). */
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

/* The stamp a LogConfig document carries: where the watch has got to while
 * the compiled document covers that, and otherwise the last place it did.
 * An event or a list moves the watch at once and the compile follows a
 * debounce later; stamped with the watch in between, the older document
 * would be taken for the newer, and an agent holding the newer one would put
 * it aside for it. */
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

/* The scratch buffer after a use: emptied, and its room given back past
 * CPSERVER_SCRATCH_KEEP. A rules document or a pod with a large annotation
 * grows it to its size, and nothing else would ever let that go. */
static constexpr size_t CPSERVER_SCRATCH_KEEP = 64u * 1024u;

static void scratch_settle(cpserver *cp)
{
    buf_reset(&cp->scratch);
    buf_shrink(&cp->scratch, CPSERVER_SCRATCH_KEEP);
}

/* A node name for a log line. A pod that has not been scheduled has none. */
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
    /* Closing runs on_subscriber_closed, which is what clears the slot. */
    http_conn_close(s->conn);
}

static bool send_to(subscriber *s, const char *p, size_t n)
{
    if (!http_stream_write(s->conn, p, n)) {
        /* A write the socket refused has closed the connection already, and
         * with the slot cleared drop() counts nothing: count it here, so the
         * peer that went away mid-frame shows up where the slow ones do. */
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

    /* A pod is scheduled once and never migrates, but it does go from
     * unscheduled to scheduled -- so on the one occasion the node changes,
     * withdraw it from the old one before announcing it to the new. */
    /* A change that cannot be serialised is a change the subscribers on that
     * node never hear about, and nothing resends it: their view stays wrong
     * until one of them reconnects. Serialising fails only when memory does
     * -- say so, rather than diverging in silence. */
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

/* Whether the document frame in the scratch buffer can be delivered at all.
 *
 * A frame larger than a subscriber's whole buffer is refused by the stream
 * however fast the peer reads, and the two sizes are set in different
 * places: the buffer in this process's configuration, down to 64 KB, the
 * documents by whoever edits a ConfigMap or applies a LogConfig, up to four
 * times that. Sent anyway, the refusal reads as a subscriber that fell
 * behind and the subscriber is dropped -- every one of them, on every
 * change, and again on every reconnect, since the document is the first
 * thing a subscription is sent. The agents then have neither the rules nor
 * their pods, and what says why is a line about a slow reader.
 *
 * So it is not sent, and it is said once per attempt with the setting that
 * fixes it. The agents keep the document they have, which is what a dropped
 * subscriber keeps too -- and they keep their subscription.
 *
 * The same for a frame longer than an agent reads (CPCLIENT_MAX_FRAME), which
 * a buffer raised past that would take: every agent would give up the
 * subscription it arrived on, on every attempt, and with it their pods. */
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

/* Sent to every subscriber rather than routed by node. The document is
 * cluster-wide and each rule inside it says what it applies to, so narrowing
 * the fan-out would mean the control plane deciding which nodes a match
 * expression can reach -- a second, silent evaluation of the same rules, in a
 * different place, that has to agree with the agent's. */
static void push_overrides(cpserver *cp)
{
    size_t      n    = 0;
    const char *text = cpstore_text(cp->overrides, &n);

    if (!emit_doc(&cp->scratch, "Override", cpstore_document_version(cp->overrides), text, n)) {
        /* Nothing resends this. A subscriber that never hears about a change
         * keeps applying the previous rules until it reconnects, which is a
         * fleet split in two by whichever agents happened to be connected. */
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

/* Same shape, same broadcast, same reasoning as the overrides: the compiled
 * LogConfig document is cluster-wide and self-describing. */
static uint64_t version_number(const char *v)
{
    return v && *v ? strtoull(v, nullptr, 10) : 0;
}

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

/* Each replica stamps the LogConfig document with where its own watch has
 * got to, and the two get there at their own times: an agent that moves to
 * this replica can hold the same text under a stamp this one has not
 * reached, take what it is sent for a history that went back, and wait out
 * docguard's patience before saying etcd was restored. It said what it holds
 * when it subscribed; once this replica's stamp passes that, the document
 * goes to it again under the new one, which it takes. */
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
            /* One that cannot be sent to anyone was said so when it was
             * compiled, and is not sent to this agent later either. */
            sends = emit_doc(&cp->scratch, "LogConfig", version, text, n) && doc_sendable(cp);
            built = true;
        }
        s->lc_wants = 0;
        if (sends)
            (void)send_to(s, cp->scratch.p, cp->scratch.len);
    }
}

/* Whether the LogConfig document this replica sends is what its watch has
 * read. Not while the watch is failing. Nor after a failure until what the
 * watch read since then is compiled: the list that ends an outage is in a
 * moment before the compile, and until the compile the document is still
 * the one from before the outage, without the LogConfig changes made
 * during it. */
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

/* The keepalive as this replica would send it now, and its length. */
static const char *keepalive_frame(cpserver *cp, size_t *len)
{
    static const char ka[]    = "{\"type\":\"KEEPALIVE\"}\n";
    static const char stale[] = "{\"type\":\"KEEPALIVE\",\"current\":false}\n";

    /* Three jobs. It re-arms the agent's idle deadline, which is what tells
     * it a silent connection is still alive; a write that fails is how a peer
     * that vanished without a FIN is noticed at all; and it says whether
     * this replica can read the apiserver. One cut off from it stays ready
     * and goes on sending what it last read, and an agent holding a newer
     * document must not take that for a history that went back (docguard.h).
     * The override store's reads are the measure: they run every poll, where
     * a watch can be silent for minutes and still be well. */
    bool current = !cp->overrides || cpstore_current(cp->overrides);
    *len         = current ? sizeof(ka) - 1 : sizeof(stale) - 1;
    /* The LogConfig document is read by a watch of its own, which can fail
     * while the override reads work -- the role's rights on the resource
     * taken away, say -- and is vouched for by it alone. */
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
    /* A document caught up first, and the keepalive after it: that is the
     * replica's word on what the document is made of, which the agent waits
     * for before it decides by it. The other way round, it waited for the
     * keepalive after. */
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

/* The shared secret as the file holds it now. */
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
    /* Constant time in the length we compare: not because a remote timing
     * attack on a shared secret over a pod network is likely, but because the
     * variable-time version is the same amount of code. */
    unsigned diff = 0;
    for (size_t i = 0; i < want; i++)
        diff |= (unsigned char)v[i] ^ (unsigned char)cp->token[i];
    return diff == 0;
}

/* Keeps of a reported list only what can name a sink. Anything that holds the
 * token and a pod's address reports what it likes, and the page offers it as
 * a sink and writes it into the override document when it is picked. */
static void keep_sink_names(char *list)
{
    char       *w = list;
    const char *p = list;
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t      len   = comma ? (size_t)(comma - p) : strlen(p);
        if (config_sink_name_ok(p, len)) {
            if (w != list)
                *w++ = ',';
            memmove(w, p, len);
            w += len;
        }
        if (!comma)
            break;
        p = comma + 1;
    }
    *w = '\0';
}

static http_route_result subscribe(void *ud, const http_request *r, http_conn *c)
{
    cpserver *cp = ud;

    /* A subscription is a body that never ends, which is not a thing HEAD can
     * ask for. Answering one by starting a stream would spend a subscriber
     * slot on a client waiting for headers alone. */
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

    /* Nothing is served before the first list completes. A cold replica that
     * answered would be telling every agent its node has no pods, and an agent
     * cannot tell that from the truth: it would mark itself synced against an
     * empty cache and treat every real pod as one that does not exist. */
    /* The documents count as much as the pod cache, and for the same reason:
     * a subscription answered before the stores are read hands the agent the
     * empty document -- which is "nothing is configured", a statement, not
     * "I have not looked yet". The Service's readiness gate enforces this for
     * traffic that comes through it; this enforces it for a connection that
     * does not. */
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
    /* And the namespaces, where they are watched: a pod sent before its
     * namespace is listed is a pod whose namespace has no labels that are
     * known, which an agent that knew them a moment ago would take as said. */
    if (!podcache_namespace_synced(cp->cache)) {
        metric_inc(cp->m_connects_denied[DENIED_NOT_READY]);
        (void)http_respond(c, 503, "Service Unavailable", "text/plain",
                           "the namespaces are not listed yet\n", 34, false);
        return HTTP_ROUTE_DONE;
    }

    /* Which node this is, from the connection rather than from anything it
     * asked for alone. See the header comment. The node it names settles
     * which of several pods holding its address it is, and one that holds
     * it alone on another node is refused: that is a pod on a node gone
     * down that still holds the address the network gave this agent, with
     * the agent's own pod not in the cache yet -- served, the agent would
     * be sent that node's pods, and never its own, for as long as it stays
     * subscribed. Asked again, it is found. */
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
    s->since_ms = now_mono_ms();
    str_copy(s->node, sizeof(s->node), node);
    str_copy(s->peer, sizeof(s->peer), r->peer ? r->peer : "");

    /* What sinks this agent has. Reported rather than known: they come from
     * the DaemonSet's ConfigMap, which the control plane does not read. An
     * agent that sends nothing usable simply contributes nothing to the
     * choice the page offers, which is the same as an agent that is not
     * connected. */
    s->sinks[0] = '\0';
    if (r->query && url_query_get(r->query, r->query_len, "sinks", s->sinks, sizeof(s->sinks)))
        keep_sink_names(s->sinks);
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

    /* The overrides go first, so the window in which this agent routes by the
     * previous rules is as short as the connection allows. Sent even when
     * there are none: an agent restarting with a document persisted from
     * before needs to be told it no longer applies, and silence cannot say
     * that. */
    if (!cp->overrides_unknown) {
        size_t      olen = 0;
        const char *otext = cp->overrides ? cpstore_text(cp->overrides, &olen) : "";
        bool        built =
            emit_doc(&cp->scratch, "Override",
                     cp->overrides ? cpstore_document_version(cp->overrides) : nullptr, otext,
                     olen);
        if (built && !doc_fits(cp, "override", olen)) {
            /* Nobody can be sent this one, so hanging up over it would hang
             * up on everybody. The agent goes on with the rules it has. */
        } else if (!built || !send_to(s, cp->scratch.p, cp->scratch.len)) {
            log_warn("control plane: could not send %s the override document; dropping the "
                     "subscriber rather than letting it run on stale rules",
                     r->peer);
            drop(s, "the override document could not be sent");
            return HTTP_ROUTE_STREAM;
        }
    }

    /* The LogConfig document next, for the same reason and with the same
     * rule: sent even when empty, because an agent restarting with a
     * persisted document has to be told it no longer applies, and silence
     * cannot say that. */
    if (!cp->logconfigs_unknown) {
        size_t      llen = 0;
        const char *ltext = cp->logconfigs ? lcstore_text(cp->logconfigs, &llen) : "";
        bool        built = emit_doc(&cp->scratch, "LogConfig", logconfig_stamp(cp), ltext, llen);
        if (built && !doc_fits(cp, "LogConfig", llen)) {
            /* The same: undeliverable to anyone is not this agent's fault. */
        } else if (!built || !send_to(s, cp->scratch.p, cp->scratch.len)) {
            log_warn("control plane: could not send %s the LogConfig document; dropping the "
                     "subscriber rather than letting it run on stale rules",
                     r->peer);
            drop(s, "the LogConfig document could not be sent");
            return HTTP_ROUTE_STREAM;
        }
    }

    /* The snapshot, then the marker that ends it. Both go into the same
     * ordered buffer as anything that happens while we are writing, so an
     * event cannot overtake the snapshot it belongs after. A pod announced
     * twice is harmless: the agent's put is an upsert and, because the cache
     * compares before it changes anything, the second one does nothing. */
    uint32_t n = 0;
    for (const pod_entry *e = podcache_node_first(cp->cache, node); e; e = e->next_by_node) {
        if (!e->node || strcmp(e->node, node) != 0)
            continue;
        if (!emit_pod(&cp->scratch, e, "ADDED")) {
            /* An incomplete snapshot must never be followed by SYNCED. The
             * agent treats that marker as "this is the node, entire", and
             * sweeps away everything it holds that the snapshot did not
             * mention -- so finishing here would tell it to forget pods that
             * exist. Drop it instead and let it try again. */
            log_warn("control plane: could not serialise node %s's snapshot past %u pod(s); "
                     "dropping the subscriber rather than claiming it is complete",
                     node, n);
            drop(s, "the snapshot could not be built");
            return HTTP_ROUTE_STREAM;
        }
        if (!send_to(s, cp->scratch.p, cp->scratch.len)) {
            /* Not a slow reader: a snapshot is written in one go, so failing
             * here means this node's slice does not fit in one subscriber's
             * buffer. The agent will reconnect and meet the same wall, and
             * again, and the only trace of it is a debug line and a counter
             * that says "dropped" without saying why. Name the node, the
             * ceiling and how far it got, because the fix is a number in the
             * configuration and nothing else will point at it. */
            log_warn("control plane: could not send %s the snapshot for node %s: it does not fit "
                     "in %zu byte(s), reached %u pod(s). Raise "
                     "control_plane.subscriber_buffer.",
                     r->peer, node, cp->max_stream_bytes, n);
            return HTTP_ROUTE_STREAM; /* dropped; the slot is already clear */
        }
        n++;
    }

    /* Stamped with how far this replica has read. Two replicas are not at the
     * same point in the apiserver's stream, so a subscriber that reconnects
     * onto the further-behind one would otherwise read this snapshot's silence
     * about a pod as "deleted" when it only means "not yet seen here". */
    buf_reset(&cp->scratch);
    if (buf_printf(&cp->scratch, "{\"type\":\"SYNCED\",\"kind\":\"Pod\",\"resourceVersion\":\"%s\"}\n",
                   k8s_resource_version(cp->watch)) == 0)
        (void)send_to(s, cp->scratch.p, cp->scratch.len);

    /* And what this replica reads, at once rather than at the first tick: an
     * agent holds the documents it was just sent as unconfirmed until it
     * hears it (cpclient_documents_in_force). */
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

/* ---------------------------------------------------------- for the page -- */

uint32_t cpserver_subscribers(const cpserver *cp, cpserver_subscriber *out, uint32_t cap)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < cp->sub_cap && n < cap; i++) {
        const subscriber *s = &cp->subs[i];
        if (!s->in_use)
            continue;
        out[n++] = (cpserver_subscriber){
            .node     = s->node,
            .peer     = s->peer,
            .sinks    = s->sinks,
            .since_ms = s->since_ms,
        };
    }
    return n;
}

uint32_t cpserver_subscriber_count(const cpserver *cp)
{
    return cp->sub_count;
}

size_t cpserver_max_stream_bytes(const cpserver *cp)
{
    return cp->max_stream_bytes;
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
    /* Kept so the snapshot path can say what it did not fit in. Zero means the
     * server's own default, which is what it will actually enforce. */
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
        "Subscriptions refused, by cause. token: a bearer token that is missing or not the "
        "one this control plane has. not_ready: this replica has not listed the pods, the "
        "namespaces or the pushed documents yet. unknown_pod: no pod holds the address the "
        "agent asks from, which every agent meets once as it starts. other_node: the pod "
        "holding that address is on another node than the one asked for. slots: "
        "control_plane.max_subscribers are all taken.",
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
        .max_conns        = cp->sub_cap + 8, /* room to answer a refusal */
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
