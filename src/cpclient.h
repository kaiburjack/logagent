/* cpclient.h -- pod metadata from a control plane instead of the apiserver.
 *
 * The same job as k8s.c and the same answers, over a different wire. Where
 * that one does a LIST and then a WATCH, this opens one request whose response
 * never ends and reads events off it: a run of ADDED for what the node has, a
 * SYNCED closing the snapshot, then changes as they happen. The frames are
 * shaped like apiserver watch events on purpose, so the parsing and the cache
 * underneath are the ones that already existed.
 *
 * **The cache is never cleared, and `synced` never goes back to false.** That
 * is the decision this whole client is built around. When the control plane is
 * unreachable the agent keeps answering from what it last knew and keeps
 * shipping; it does not fall back to the apiserver, because two hundred agents
 * doing that at once is precisely the load the control plane exists to remove.
 * A pod that appeared during the outage is genuinely unknown, and a filter that
 * asks about its labels defers the file -- the same three-valued answer the
 * agent already gives when the apiserver is unavailable, and lossless, because
 * the watcher remembers the offset it would have started from.
 *
 * The same stream carries the override document -- routing rules an operator
 * edited in the control plane's web interface. It is not pod metadata and does
 * not go into the cache; it is handed straight to the caller, which is what
 * keeps this file about one job. See config_overlay_parse for what is done
 * with it.
 *
 * A reconnect reconciles rather than rebuilds: everything is marked unseen, the
 * fresh snapshot marks back what still exists, and SYNCED sweeps the rest. Pods
 * that did not change keep their identity and do not disturb the generation
 * counter, so a reconnect costs no re-resolution anywhere in the agent.
 *
 * Two control-plane replicas are not at the same point in the apiserver's
 * stream, so a reconnect can land on the one that is further behind. The cache
 * refuses an update older than what it holds, per pod -- see podcache.h. That
 * is not belt and braces: a label that goes backwards can trip an exclude rule,
 * and a source retired by a filter is never revived.
 */
#ifndef LOGAGENT_CPCLIENT_H
#define LOGAGENT_CPCLIENT_H

#include <stdint.h>

#include "loop.h"
#include "podcache.h"
#include "route.h"
#include "source.h"

typedef struct cpclient cpclient;

/* The longest frame an agent reads. One is a pod's metadata or a whole
 * document, and anything longer than this is neither: the subscription it
 * arrives on is given up. The control plane sends no frame longer, whatever
 * room a subscriber's buffer has (cpserver.c, doc_fits). */
static constexpr unsigned CPCLIENT_MAX_FRAME = 1u << 20;

typedef struct {
    /* "host:port" of the control plane's Service. */
    const char *endpoint;
    /* Which node's slice to ask for. Sent for diagnostics only -- the control
     * plane decides from the connection, not from this -- but an agent with no
     * node has nothing to subscribe for and the client refuses to start. */
    const char *node;
    /* Shared secret, presented as `Authorization: Bearer ...`. */
    const char *token;
    /* Where it is kept, when it is kept in a file: the first line is read
     * again before each subscription, so that a Secret rotated in place
     * reaches a running agent at its next connection. A read that fails
     * keeps what was read before, said once. */
    const char *token_file;

    /* The names of this agent's sinks, comma-separated, sent with the
     * subscription. The control plane cannot know them -- they come from the
     * DaemonSet's ConfigMap, which it does not read -- and its web interface
     * needs them to offer a choice of where to route rather than a text box
     * where a typo is refused silently on every node.
     *
     * The subscription request is the only thing an agent ever sends, so it is
     * where anything an agent has to say has to go. */
    const char *sinks;

    uint32_t max_labels_per_pod;
    const char *keep_annotation; /* as k8s_config's */
    uint32_t max_pods;

    uint64_t reconnect_min_ms;
    uint64_t reconnect_max_ms;

    /* Called with the whole override document each time the control plane
     * sends one -- once per subscription and again on every change -- and
     * the resourceVersion it was built from, 0 when it carried none. `text`
     * is borrowed and is invalid the moment this returns, so a caller that
     * keeps it copies it.
     *
     * Not one older than the document in force, which a replica behind
     * another sends: that is held back (docguard.h), and called with only
     * when nothing as new has arrived in DOCGUARD_PATIENCE_MS of one
     * subscription, its replica saying throughout that it reads the
     * apiserver.
     *
     * An empty document is a real value and arrives the same way: it is how
     * "nothing is overridden any more" is said. A client with no callback
     * simply ignores the frames, which is what makes this optional rather than
     * a second mode. Returns whether the document is in force now: one the
     * agent refused leaves the version the client compares against where it
     * was. */
    bool (*on_override)(void *ud, const char *text, size_t len, uint64_t rv);
    void *on_override_ud;

    /* The compiled LogConfig document, same contract: the whole text every
     * time, empty meaning cleared, first frames of every subscription. */
    bool (*on_logconfig)(void *ud, const char *text, size_t len, uint64_t rv);
    void *on_logconfig_ud;

    /* The resourceVersions of the override and the LogConfig document in
     * force before the first subscription -- the ones recalled from disk --
     * or 0 for none: what a document from a replica behind is older than. */
    uint64_t override_rv;
    uint64_t logconfig_rv;
} cpclient_config;

cpclient *cpclient_new(evloop *l, const cpclient_config *cfg);
void      cpclient_free(cpclient *cc);

/* Drives the connection and the backoff. Returns how many milliseconds until
 * it wants to be called again. */
uint64_t cpclient_tick(cpclient *cc, uint64_t now_ms);

/* The same two entry points k8s.h offers, so main.c can hold either. */
void cpclient_pod_meta(cpclient *cc, pod_meta *out);
bool cpclient_ready(const cpclient *cc);

/* Whether the rules in force are the control plane's: both of its documents
 * have been heard in this run -- each put in force, and vouched for by its
 * replica's next keepalive saying it reads what the document is made of. A
 * document held back as older than the one in force is not heard: its
 * replica is behind, and says nothing about whether the one in force still
 * holds. Until then the rules are what was recalled from disk, or the
 * configured ones alone where that could not be read -- which a stop between
 * a decision and the document it came from leaves behind, and which nobody
 * has said still holds. */
bool cpclient_documents_in_force(const cpclient *cc);

/* The agent's sinks changed, by a reload: the control plane hears the new
 * names (cpclient_config.sinks) by a new subscription, made at once. The
 * cache and the documents in force stay as they are until its snapshot
 * reconciles them, as on any reconnect. Nothing happens when the names are
 * the ones it has. */
void cpclient_set_sinks(cpclient *cc, const char *sinks);

/* The annotations the cache keeps, changed (podcache_keep_annotation): a new
 * subscription, made at once, has the control plane send every pod again,
 * stored by them this time. True when they changed. */
bool cpclient_keep_annotation(cpclient *cc, const char *key);
/* The cache it fills, for main.c to write down and recall across a restart,
 * as k8s_podcache. */
podcache *cpclient_podcache(cpclient *cc);

#endif /* LOGAGENT_CPCLIENT_H */
