/* k8s.h -- pod metadata from the apiserver.
 *
 * The log file's path gives us a namespace, a pod name, a pod UID and a
 * container name. Everything else people want to route, filter and search by
 * -- labels, and above all "app" -- lives only in the apiserver. This keeps a
 * cache of it for the pods on *this* node, which is a few hundred objects
 * rather than a cluster's worth.
 *
 * It is a LIST followed by a WATCH, which is the only way to do this without
 * either polling the apiserver to death or missing changes:
 *
 *      LIST ?fieldSelector=spec.nodeName=<node>   -> the cache, and a
 *                                                    resourceVersion
 *      WATCH &watch=1&resourceVersion=<rv>        -> a stream of ADDED,
 *                                                    MODIFIED, DELETED
 *
 * The watch is a response body that never ends, which is why http.c grew a
 * streaming mode. When it fails -- and it will, the apiserver closes watches
 * routinely -- the cache is kept and a new LIST reconciles it.
 *
 * **Enrichment never blocks and never buffers.** A record whose pod is not in
 * the cache ships with what the path said, because the alternative is holding
 * log lines hostage to an API server. That is what makes the three-valued
 * filter answers in route.h necessary: "no" and "not yet" are different, and
 * only the filter waits.
 */
#ifndef LOGAGENT_K8S_H
#define LOGAGENT_K8S_H

#include <stdbool.h>
#include <stdint.h>

#include "loop.h"
#include "route.h"
#include "source.h"

typedef struct k8s k8s;

typedef struct {
    /* Which node's pods to watch. Normally $NODE_NAME from the Downward API;
     * without it there is nothing to select on and the client refuses to
     * start rather than watching the whole cluster. */
    const char *node;

    /* "host:port". NULL means $KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT,
     * and failing that kubernetes.default.svc:443. */
    const char *endpoint;

    /* NULL means the projected service-account paths, which is what a pod
     * always has. A token is re-read on every connection because projected
     * tokens are rotated under the pod. */
    const char *ca_file;
    const char *token_file;
    bool        insecure;
    bool        plaintext; /* for a stub apiserver in tests; never in a cluster */

    uint64_t resync_ms;          /* re-LIST this often even while healthy */
    uint32_t max_labels_per_pod; /* beyond this the rest are dropped */
    uint32_t max_pods;
} k8s_config;

k8s *k8s_new(evloop *l, const k8s_config *cfg);
void k8s_free(k8s *k);

/* Drives the connection, the list, the watch and the backoff. Returns how many
 * milliseconds until it wants to be called again. */
uint64_t k8s_tick(k8s *k, uint64_t now_ms);

/* Fills in the pod_meta view that route.c and the filters already speak. */
void k8s_pod_meta(k8s *k, pod_meta *out);

/* Bumped on every change to the cache. Consumers that resolve something per
 * pod -- the "app" label on a source, say -- compare it rather than looking up
 * again for every record. */
uint32_t k8s_generation(const k8s *k);

/* One label's value for one pod, or NULL if the pod is unknown or has no such
 * label. The two are different and the caller usually cares which. */
const char *k8s_pod_label(const k8s *k, const pod_identity *id, const char *key);

/* Whether the first LIST has completed. Until then nothing is known about any
 * pod, which filters treat as "ask again later". */
bool k8s_ready(const k8s *k);

/* The last failure, or NULL. */
const char *k8s_error(const k8s *k);

#endif /* LOGAGENT_K8S_H */
