/* k8s.h -- pod metadata from the apiserver.
 *
 * A log path gives the namespace, pod name, pod UID and container. Labels,
 * which most routes and filters use, live only in the apiserver. This keeps
 * a cache of the pods on this node: a few hundred objects, not a cluster's.
 *
 *      LIST ?fieldSelector=spec.nodeName=<node>   -> the cache, and a
 *                                                    resourceVersion
 *      WATCH &watch=1&resourceVersion=<rv>        -> a stream of ADDED,
 *                                                    MODIFIED, DELETED
 *
 * A watch that ends is resumed; one that fails or expires is followed by a
 * LIST, which reconciles the kept cache.
 *
 * **Enrichment never blocks and never buffers.** A record whose pod is not
 * cached ships with what the path says. That is why route.h's filters tell
 * "no" from "not yet": only the filter waits.
 */
#ifndef LOGAGENT_K8S_H
#define LOGAGENT_K8S_H

#include <stdint.h>

#include "conn.h"
#include "loop.h"
#include "metrics.h"
#include "podcache.h"
#include "route.h"
#include "source.h"

typedef struct k8s k8s;

/* Where a watched resource's objects go: the podcache by default, or a
 * second instance's own sink, e.g. for a custom resource. mark_unseen and
 * sweep bracket a complete LIST; what was not put() between them is gone.
 * put() takes ADDED and MODIFIED and returns whether the object was kept.
 * synced/set_synced hold the "complete snapshot seen" latch for readiness. */
typedef struct {
    void (*mark_unseen)(void *ud);
    bool (*put)(void *ud, const json_value *obj);
    void (*remove)(void *ud, const char *uid);
    /* `below` is the snapshot's resourceVersion, or UINT64_MAX for a
     * consistent read; see podcache_sweep. */
    void (*sweep)(void *ud, uint64_t below);
    bool (*synced)(void *ud);
    void (*set_synced)(void *ud);
    void *ud;
} k8s_object_sink;

typedef struct {
    /* Which node's pods to watch ($NODE_NAME). Required unless `all_nodes`. */
    const char *node;

    /* Watch every pod in the cluster. Control plane only: an agent would hold
     * a cluster's pods to serve one node's. This list is paginated. */
    bool all_nodes;

    /* "host:port". nullptr means $KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT,
     * and failing that kubernetes.default.svc:443. */
    const char *endpoint;

    /* nullptr means the projected service-account paths. The token is re-read
     * for every request, since projected tokens are rotated. */
    const char *ca_file;
    const char *token_file;
    bool        insecure;
    bool        plaintext; /* for a stub apiserver in tests; never in a cluster */

    uint64_t resync_ms;          /* re-LIST this often even while healthy */
    uint32_t max_labels_per_pod; /* beyond this the rest are dropped */
    /* Names kept first, one per line: podcache_config.keep_first. */
    const char *keep_first;
    uint32_t max_pods;
    /* A second instance feeds namespaces: podcache_config.namespaces. */
    bool namespaces;

    /* The resource. nullptr means pods, with an internal podcache and the
     * logagent_k8s_* metrics. Any other must set path, what, sink and its own
     * metric handles: a family registers once by name, and two instances
     * sharing one would double every rate. */
    const char            *path; /* "/apis/<group>/<version>/<plural>" */
    const char            *what; /* the plural noun for log lines */
    const k8s_object_sink *sink; /* where the objects go */

    metric *m_lists;   /* LISTs that succeeded */
    metric *m_watches; /* WATCHes started */
    metric *m_events;  /* watch events received */
    /* Failed requests, labelled `cause`: one series per api_error. */
    metric_family *errors;
    /* Seconds since the apiserver last confirmed the cache. Only this shows a
     * cache that has been wrong for a long time, which is worth alerting on. */
    metric *m_stale;

    /* 0 means 8 MiB for a node's list, 2 MiB for a cluster-wide page. Small
     * objects can set less, to stop a runaway response sooner. */
    size_t max_response_bytes;

    /* Treat a lasting 404 or 403 on the LIST as "not installed": adopt the
     * empty set, become synced, look again up to every five minutes (see
     * list_done). Readiness must not wait for a CRD the cluster lacks. */
    bool absent_ok;
} k8s_config;

k8s *k8s_new(evloop *l, const k8s_config *cfg);
void k8s_free(k8s *k);

/* Drives the connection, the list, the watch and the backoff. Returns how many
 * milliseconds until it wants to be called again. */
uint64_t k8s_tick(k8s *k, uint64_t now_ms);

/* Seconds since the apiserver last confirmed the cache (a completed list or
 * an applied event or bookmark): logagent_k8s_stale_seconds. */
uint64_t k8s_stale_seconds(const k8s *k, uint64_t now_ms);

/* Whether the last list or watch failed and nothing has confirmed the cache
 * since (a list, a watch event or bookmark, a clean end of a watch). A failed
 * resync under a working watch does not count. */
bool k8s_failing(const k8s *k);

/* Lists and watches failed since start. It only grows, so a caller comparing
 * with an earlier value sees a failure even if it is already over. */
uint64_t k8s_failures(const k8s *k);

/* Fills in the pod_meta view that route.c and the filters use. Empty
 * callbacks with an external sink. */
void k8s_pod_meta(k8s *k, pod_meta *out);

/* The cache this client fills, for snapshots, observers and save/recall.
 * nullptr with an external sink. */
podcache *k8s_podcache(k8s *k);

/* podcache_keep_first, plus a relist at once when the names changed, so that
 * held pods are stored by them too. Returns what podcache_keep_first does. */
int k8s_keep_first(k8s *k, const char *key);

/* Relists at the next tick while watching, so every object is stored anew.
 * A list that starts after this call counts as that relist. */
void k8s_list_again(k8s *k);

/* The resourceVersion the cache is complete up to: a snapshot built from it
 * is valid to there. Empty until the first list completes, and unchanged
 * during a relist until its last page is applied. */
const char *k8s_resource_version(const k8s *k);

/* Whether the first LIST has completed, or the resource was taken as absent.
 * Until then no pod is known, and filters wait. */
bool k8s_ready(const k8s *k);

/* Whether the resource is treated as absent after 404/403 (absent_ok only).
 * k8s_ready is true then too: "no such API" is a result, not a wait. */
bool k8s_absent(const k8s *k);

#endif /* LOGAGENT_K8S_H */
