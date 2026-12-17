/* cpclient.h -- pod metadata from a control plane instead of the apiserver.
 *
 * Like k8s.c, but over one request whose response never ends: ADDED events
 * for the node's pods, SYNCED to end the snapshot, then changes. The frames
 * are shaped like apiserver watch events, so parsing and cache are shared.
 * The override and LogConfig documents come on the same stream and go to the
 * caller (on_override, on_logconfig), not into the cache.
 *
 * **The cache is never cleared, and `synced` never goes back to false.**
 * While the control plane is unreachable the agent uses what it last knew.
 * It does not fall back to the apiserver: hundreds of agents doing so at
 * once is the load the control plane removes. A pod that appeared during the
 * outage is unknown, and a filter on its labels defers the file, which loses
 * nothing.
 *
 * A reconnect reconciles: everything is marked unseen, the new snapshot marks
 * what exists, and SYNCED sweeps the rest, so unchanged pods cause no
 * re-resolution. A reconnect can land on a replica that is behind, so the
 * cache refuses an update older than what it holds, per pod (podcache.h): an
 * older label could trip an exclude rule, and a retired source never revives.
 */
#ifndef LOGAGENT_CPCLIENT_H
#define LOGAGENT_CPCLIENT_H

#include <stdint.h>

#include "loop.h"
#include "podcache.h"
#include "route.h"
#include "source.h"

typedef struct cpclient cpclient;

/* The longest frame an agent reads; a longer one ends the subscription. The
 * control plane sends nothing longer (cpserver.c, doc_fits). */
static constexpr unsigned CPCLIENT_MAX_FRAME = 1u << 20;

typedef struct {
    /* "host:port" of the control plane's Service. */
    const char *endpoint;
    /* This agent's node, required. The control plane goes by the connection;
     * this only picks among pods that share the address. */
    const char *node;
    /* Shared secret, presented as `Authorization: Bearer ...`. */
    const char *token;
    /* The secret's file, if any: re-read before each subscription so a
     * rotated Secret applies; a failed read keeps the old one, logged once. */
    const char *token_file;

    uint32_t max_labels_per_pod;
    const char *keep_first; /* as k8s_config's */
    uint32_t max_pods;

    uint64_t reconnect_min_ms;
    uint64_t reconnect_max_ms;

    /* Optional. Called with the whole override document on every
     * subscription and every change, and the resourceVersion it was built
     * from (0 if none). `text` is borrowed for the call; empty means nothing
     * is overridden. One older than the active document is held back
     * (docguard.h). Returns whether the document is now active; a refused
     * one leaves the version compared against unchanged. */
    bool (*on_override)(void *ud, const char *text, size_t len, uint64_t rv);
    void *on_override_ud;

    /* The compiled LogConfig document, with the same contract. */
    bool (*on_logconfig)(void *ud, const char *text, size_t len, uint64_t rv);
    void *on_logconfig_ud;

    /* The resourceVersions of the override and LogConfig documents recalled
     * from disk, or 0: a pushed document older than these is held back. */
    uint64_t override_rv;
    uint64_t logconfig_rv;
} cpclient_config;

cpclient *cpclient_new(evloop *l, const cpclient_config *cfg);
void      cpclient_free(cpclient *cc);

/* Drives the connection and the backoff; returns ms until the next call. */
uint64_t cpclient_tick(cpclient *cc, uint64_t now_ms);

/* The same two entry points k8s.h offers, so main.c can hold either. */
void cpclient_pod_meta(cpclient *cc, pod_meta *out);
bool cpclient_ready(const cpclient *cc);

/* Whether the active rules are the control plane's: both documents were
 * applied in this run and confirmed by their replica's next keepalive saying
 * it reads their sources. Until then the rules are those recalled from disk,
 * or the configured ones alone, and may no longer hold. */
bool cpclient_documents_in_force(const cpclient *cc);

/* podcache_keep_first, then, if that changed anything, a new subscription
 * at once so every pod is sent and stored again. Same return value. */
int cpclient_keep_first(cpclient *cc, const char *key);
/* The cache, for main.c to save and restore across restarts (k8s_podcache). */
podcache *cpclient_podcache(cpclient *cc);

#endif /* LOGAGENT_CPCLIENT_H */
