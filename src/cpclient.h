/* cpclient.h -- gets pod metadata from a control plane instead of the
 * apiserver.
 *
 * It works like k8s.c, but over one request whose response never ends. The
 * control plane sends ADDED events for the node's pods, then SYNCED to end the
 * snapshot, then changes. The frames have the same shape as apiserver watch
 * events, so the parser and the cache are shared with k8s.c. The override and
 * LogConfig documents arrive on the same stream. They are passed to the caller
 * (on_override, on_logconfig) and not stored in the cache.
 *
 * **The cache is never cleared, and `synced` never goes back to false.**
 * While the control plane is unreachable, the agent uses the metadata it last
 * received. It does not fall back to the apiserver, because hundreds of agents
 * doing that at once is the load the control plane exists to remove. A pod
 * created during the outage is unknown. A filter on its labels then defers the
 * file, so no lines are lost.
 *
 * A reconnect reconciles the cache. All pods are marked unseen, the new
 * snapshot marks the ones that exist, and SYNCED removes the rest. Unchanged
 * pods are not resolved again. A reconnect can reach a replica that is behind,
 * so the cache rejects an update for a pod that is older than the version it
 * holds (podcache.h). An older label could match an exclude rule, and a source
 * that was retired must never come back.
 */
#ifndef LOGAGENT_CPCLIENT_H
#define LOGAGENT_CPCLIENT_H

#include <stdint.h>

#include "loop.h"
#include "podcache.h"
#include "route.h"
#include "source.h"

typedef struct cpclient cpclient;

/* The longest frame an agent accepts. A longer frame ends the subscription.
 * The control plane never sends a longer one (doc_fits in cpserver.c). */
static constexpr unsigned CPCLIENT_MAX_FRAME = 1u << 20;

typedef struct {
    /* "host:port" of the control plane's Service. */
    const char *endpoint;
    /* This agent's node. Required. The control plane finds the node from the
     * connection's address. This name is only used to choose between pods
     * that share that address. */
    const char *node;
    /* The shared secret, sent as `Authorization: Bearer ...`. */
    const char *token;
    /* The file that holds the secret, if any. It is read again before each
     * subscription so that a rotated Secret takes effect. If a read fails,
     * the previous secret is kept and a warning is logged once. */
    const char *token_file;

    uint32_t max_labels_per_pod;
    const char *keep_first; /* same as in k8s_config */
    uint32_t max_pods;

    uint64_t reconnect_min_ms;
    uint64_t reconnect_max_ms;

    /* Optional. Called with the whole override document at the start of
     * every subscription and on every change, together with the
     * resourceVersion the document was built from (0 if none). `text` is
     * valid only during the call. An empty text means nothing is overridden.
     * A document older than the active one is delayed (docguard.h). Returns
     * whether the document is now active. If it returns false, the version
     * used for the age check stays unchanged. */
    bool (*on_override)(void *ud, const char *text, size_t len, uint64_t rv);
    void *on_override_ud;

    /* Same as on_override, for the compiled LogConfig document. */
    bool (*on_logconfig)(void *ud, const char *text, size_t len, uint64_t rv);
    void *on_logconfig_ud;

    /* The resourceVersions of the override and LogConfig documents loaded
     * from disk, or 0. A pushed document older than these is delayed. */
    uint64_t override_rv;
    uint64_t logconfig_rv;
} cpclient_config;

cpclient *cpclient_new(evloop *l, const cpclient_config *cfg);
void      cpclient_free(cpclient *cc);

/* Drives the connection and the backoff. Returns the milliseconds until the
 * next call. */
uint64_t cpclient_tick(cpclient *cc, uint64_t now_ms);

/* The same two functions k8s.h provides, so main.c can use either client. */
void cpclient_pod_meta(cpclient *cc, pod_meta *out);
bool cpclient_ready(const cpclient *cc);

/* Returns whether the active rules come from the control plane. This is true
 * once both documents were applied in this run, and a later keepalive from
 * the same replica reported that it can read their sources. Until then the
 * rules are the ones loaded from disk, or only the configured ones, and they
 * may be out of date. */
bool cpclient_documents_in_force(const cpclient *cc);

/* Calls podcache_keep_first. If that changed anything, starts a new
 * subscription without a backoff, so that every pod is sent and stored
 * again. Returns what podcache_keep_first returned. */
int cpclient_keep_first(cpclient *cc, const char *key);
/* Returns the cache, so that main.c can save and restore it across restarts
 * (like k8s_podcache). */
podcache *cpclient_podcache(cpclient *cc);

#endif /* LOGAGENT_CPCLIENT_H */
