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

#include <stdbool.h>
#include <stdint.h>

#include "loop.h"
#include "route.h"
#include "source.h"

typedef struct cpclient cpclient;

typedef struct {
    /* "host:port" of the control plane's Service. */
    const char *endpoint;
    /* Which node's slice to ask for. Sent for diagnostics only -- the control
     * plane decides from the connection, not from this -- but an agent with no
     * node has nothing to subscribe for and the client refuses to start. */
    const char *node;
    /* Shared secret, presented as `Authorization: Bearer ...`. */
    const char *token;

    uint32_t max_labels_per_pod;
    uint32_t max_pods;

    uint64_t reconnect_min_ms;
    uint64_t reconnect_max_ms;
} cpclient_config;

cpclient *cpclient_new(evloop *l, const cpclient_config *cfg);
void      cpclient_free(cpclient *cc);

/* Drives the connection and the backoff. Returns how many milliseconds until
 * it wants to be called again. */
uint64_t cpclient_tick(cpclient *cc, uint64_t now_ms);

/* The same two entry points k8s.h offers, so main.c can hold either. */
void cpclient_pod_meta(cpclient *cc, pod_meta *out);
bool cpclient_ready(const cpclient *cc);

#endif /* LOGAGENT_CPCLIENT_H */
