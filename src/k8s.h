/* k8s.h -- pod metadata from the apiserver.
 *
 * A log path gives the namespace, pod name, pod UID and container. Labels
 * are only available from the apiserver, and most routes and filters use
 * them. This module keeps a cache of the pods on this node. That is a few
 * hundred objects, not the whole cluster.
 *
 *      LIST ?fieldSelector=spec.nodeName=<node>   -> the cache, and a
 *                                                    resourceVersion
 *      WATCH &watch=1&resourceVersion=<rv>        -> a stream of ADDED,
 *                                                    MODIFIED, DELETED
 *
 * When a watch ends cleanly, the module starts a new one. When a watch fails
 * or expires, the module runs a LIST, which brings the cache up to date.
 *
 * Enrichment never blocks and never buffers. A record whose pod is not in
 * the cache is sent with only the metadata from its path. That is why the
 * filters in route.h return "not yet" separately from "no". Only filtering
 * delays a file until its pod is known.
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

/* Callbacks that receive a watched resource's objects. By default they
 * update the podcache. A second instance, for example one for a custom
 * resource, passes its own. A complete LIST calls mark_unseen first and
 * sweep last. Objects not passed to put() in between are removed. put()
 * handles ADDED and MODIFIED and returns whether it kept the object.
 * synced and set_synced read and set the flag that a complete snapshot was
 * received. Readiness uses this flag. */
typedef struct {
    void (*mark_unseen)(void *ud);
    bool (*put)(void *ud, const json_value *obj);
    void (*remove)(void *ud, const char *uid);
    /* `below` is the resourceVersion of the snapshot, or UINT64_MAX for a
     * consistent read. See podcache_sweep. */
    void (*sweep)(void *ud, uint64_t below);
    bool (*synced)(void *ud);
    void (*set_synced)(void *ud);
    void *ud;
} k8s_object_sink;

typedef struct {
    /* The node whose pods to watch ($NODE_NAME). Required unless
     * `all_nodes` is set. */
    const char *node;

    /* Watches every pod in the cluster. Only the control plane sets this,
     * because an agent needs only the pods of its own node. This list is
     * paginated. */
    bool all_nodes;

    /* "host:port". nullptr means
     * $KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT, or
     * kubernetes.default.svc:443 if those are not set. */
    const char *endpoint;

    /* nullptr means the projected service-account paths. The token file is
     * read again for every request, because projected tokens are rotated. */
    const char *ca_file;
    const char *token_file;
    bool        insecure;
    bool        plaintext; /* only for a stub apiserver in tests */

    uint64_t resync_ms;          /* re-LIST this often, even when healthy */
    uint32_t max_labels_per_pod; /* further labels are dropped */
    /* Label names to keep first, one per line. See
     * podcache_config.keep_first. */
    const char *keep_first;
    uint32_t max_pods;
    /* Set on a second instance that watches namespaces. See
     * podcache_config.namespaces. */
    bool namespaces;

    /* The resource to watch. nullptr means pods, with an internal podcache
     * and the logagent_k8s_* metrics. Any other resource must set path, what,
     * sink and its own metric handles. A metric family registers once by
     * name, so two instances that share one would double every rate. */
    const char            *path; /* "/apis/<group>/<version>/<plural>" */
    const char            *what; /* plural noun used in log messages */
    const k8s_object_sink *sink; /* receives the objects */

    metric *m_lists;   /* LISTs that succeeded */
    metric *m_watches; /* WATCHes started */
    metric *m_events;  /* watch events received */
    /* Failed requests, with a `cause` label. One series per api_error. */
    metric_family *errors;
    /* Seconds since the apiserver last confirmed the cache. Only this metric
     * shows a cache that has been out of date for a long time, so this is the
     * one to alert on. */
    metric *m_stale;

    /* 0 means 8 MiB for a node's list and 2 MiB for a page of a cluster-wide
     * list. A resource with small objects can set less, so that a runaway
     * response is stopped sooner. */
    size_t max_response_bytes;

    /* Treats a lasting 404 or 403 on the LIST as "not installed". The
     * resource is then empty and synced, and the client checks again at
     * intervals of up to five minutes (see list_done). This way the agent
     * can become ready without a CRD that the cluster does not have. */
    bool absent_ok;
} k8s_config;

k8s *k8s_new(evloop *l, const k8s_config *cfg);
void k8s_free(k8s *k);

/* Runs the connection, the list, the watch and the backoff. Returns the
 * number of milliseconds until the next call is needed. */
uint64_t k8s_tick(k8s *k, uint64_t now_ms);

/* Returns the seconds since the apiserver last confirmed the cache with a
 * completed list, an applied event or a bookmark. This is the value of
 * logagent_k8s_stale_seconds. */
uint64_t k8s_stale_seconds(const k8s *k, uint64_t now_ms);

/* Returns whether the last list or watch failed and nothing has confirmed
 * the cache since. A list, a watch event, a bookmark or a clean end of a watch
 * confirms the cache. A failed resync while the watch works does not count as
 * a failure. */
bool k8s_failing(const k8s *k);

/* Returns the number of lists and watches that failed since start. The count
 * only grows, so a caller that compares it with an earlier value sees a
 * failure even after the failure has ended. */
uint64_t k8s_failures(const k8s *k);

/* Fills in the pod_meta view that route.c and the filters use. With an
 * external sink, all callbacks are nullptr. */
void k8s_pod_meta(k8s *k, pod_meta *out);

/* Returns the cache that this client fills, for snapshots, observers and
 * save/recall. Returns nullptr with an external sink. */
podcache *k8s_podcache(k8s *k);

/* Calls podcache_keep_first. If the names changed, also requests a relist at
 * the next tick, so that cached pods are stored with the new names too.
 * Returns the result of podcache_keep_first. */
int k8s_keep_first(k8s *k, const char *key);

/* Requests a relist at the next tick while watching, so that every object
 * is stored again. A list that starts after this call counts as that relist. */
void k8s_list_again(k8s *k);

/* Returns the resourceVersion up to which the cache is complete. A snapshot
 * built from the cache is valid up to this version. The string is empty until
 * the first list completes. During a relist it does not change until the last
 * page is applied. */
const char *k8s_resource_version(const k8s *k);

/* Returns whether the first LIST has completed or the resource was found
 * absent. Until then no pod is known, and filters delay files. */
bool k8s_ready(const k8s *k);

/* Returns whether the resource is treated as absent after a 404 or 403 (only
 * with absent_ok). k8s_ready is also true then, because a missing API is a
 * final result and not a reason to wait. */
bool k8s_absent(const k8s *k);

#endif /* LOGAGENT_K8S_H */
