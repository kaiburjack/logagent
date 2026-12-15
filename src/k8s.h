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

#include <stdint.h>

#include "conn.h"
#include "loop.h"
#include "metrics.h"
#include "podcache.h"
#include "route.h"
#include "source.h"

typedef struct k8s k8s;

/* Where a watched resource's objects go. The state machine below -- list,
 * paginate, watch, reconcile, back off -- is the same for any resource; what
 * differs is what is remembered. The default sink is the podcache, which is
 * what the agent and the pod fan-out want; a second watcher instance hands in
 * its own, which is how a custom resource is watched without this file
 * learning what one is.
 *
 * mark_unseen / sweep bracket an authoritative LIST: everything not put()
 * between them was deleted while nobody was watching. put() is called for
 * ADDED and MODIFIED alike and returns whether the object was kept. synced /
 * set_synced carry the "a complete snapshot has been seen" latch that
 * readiness is built on. */
typedef struct {
    void (*mark_unseen)(void *ud);
    bool (*put)(void *ud, const json_value *obj);
    void (*remove)(void *ud, const char *uid);
    /* `below` is the snapshot's resourceVersion, or UINT64_MAX for one the
     * apiserver served consistently: an unseen entry newer than a snapshot
     * served from the watch cache is one its author had not caught up to. */
    void (*sweep)(void *ud, uint64_t below);
    bool (*synced)(void *ud);
    void (*set_synced)(void *ud);
    void *ud;
} k8s_object_sink;

typedef struct {
    /* Which node's pods to watch. Normally $NODE_NAME from the Downward API;
     * without it there is nothing to select on and the client refuses to
     * start rather than watching the whole cluster. Ignored when `all_nodes`
     * is set. */
    const char *node;

    /* Watch every pod in the cluster instead of one node's. This is the
     * control plane's mode and nothing else's: it is the shape that made one
     * watcher per node worth avoiding, and an agent that used it would be
     * holding a cluster's worth of pods to answer questions about a hundred.
     * Because it drops the field selector, the list is also the one that has
     * to paginate. */
    bool all_nodes;

    /* "host:port". nullptr means $KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT,
     * and failing that kubernetes.default.svc:443. */
    const char *endpoint;

    /* nullptr means the projected service-account paths, which is what a pod
     * always has. A token is re-read on every connection because projected
     * tokens are rotated under the pod. */
    const char *ca_file;
    const char *token_file;
    bool        insecure;
    bool        plaintext; /* for a stub apiserver in tests; never in a cluster */

    uint64_t resync_ms;          /* re-LIST this often even while healthy */
    uint32_t max_labels_per_pod; /* beyond this the rest are dropped */
    /* The labels and annotations kept whatever else of a pod's metadata has
     * to go, one name a line: podcache_config.keep_first. */
    const char *keep_first;
    uint32_t max_pods;
    /* The pod cache is told the cluster's namespaces as well, by a second
     * instance watching them: podcache_config.namespaces. */
    bool namespaces;

    /* The resource being watched. nullptr means pods: path "/api/v1/pods",
     * described as "pods" in every log line, remembered in an internal
     * podcache, counted under the logagent_k8s_* metric names. A second
     * instance watching something else must fill all four of the fields
     * below, plus the metric handles -- metric families register by literal
     * name once, so two instances counting under one name would double
     * every rate. */
    const char            *path; /* "/apis/<group>/<version>/<plural>" */
    const char            *what; /* the plural noun for log lines */
    const k8s_object_sink *sink; /* where the objects go */

    metric *m_lists;   /* LISTs that succeeded */
    metric *m_watches; /* WATCHes started */
    metric *m_events;  /* watch events received */
    /* Failed requests: a counter with the one label `cause`, of which every
     * api_error gets a series. */
    metric_family *errors;
    /* Seconds since this watcher last heard anything true from the apiserver.
     * Counters say a request failed; only this says the cache has been wrong
     * for twenty minutes, which is the thing worth alerting on. */
    metric *m_stale;  /* failed requests */

    /* 0 means the pod default (64 MB). A resource whose objects are small can
     * say so and turn a runaway response into an error sooner. */
    size_t max_response_bytes;

    /* Treat a 404 -- and a 403 -- on the LIST as "this resource does not
     * exist here": adopt the empty set, become synced, and check again every
     * few minutes. For a custom resource whose CRD may simply not be
     * installed, that is a working cluster, not an error; readiness must not
     * be held hostage by a feature the cluster does not have. */
    bool absent_ok;
} k8s_config;

k8s *k8s_new(evloop *l, const k8s_config *cfg);
void k8s_free(k8s *k);

/* Drives the connection, the list, the watch and the backoff. Returns how many
 * milliseconds until it wants to be called again. */
uint64_t k8s_tick(k8s *k, uint64_t now_ms);

/* Seconds since the apiserver last confirmed this cache: a list that
 * completed or a watch event that applied, bookmarks included. The same
 * number logagent_k8s_stale_seconds publishes, for a caller that has to
 * decide something rather than draw it. */
uint64_t k8s_stale_seconds(const k8s *k, uint64_t now_ms);

/* Whether the last list or watch failed and nothing has confirmed the cache
 * since: a list, a watch event or bookmark, a watch the apiserver ended. A
 * resync that failed under a working watch is not failing. */
bool k8s_failing(const k8s *k);

/* How many lists and watches have failed since it started. It only grows, so
 * a caller that kept an earlier value can tell whether a failure came in
 * between, even one that is over by now. */
uint64_t k8s_failures(const k8s *k);

/* Fills in the pod_meta view that route.c and the filters already speak.
 * Empty callbacks when this instance feeds an external sink. */
void k8s_pod_meta(k8s *k, pod_meta *out);

/* The cache this client fills. The control plane needs it to serve snapshots
 * and to be told about changes, and an agent to write it down and recall it
 * across a restart. nullptr when the instance feeds an external sink. */
podcache *k8s_podcache(k8s *k);

/* The names the cache keeps, changed (podcache_keep_first): the pods are
 * listed again at once, so that those already held are stored by them too
 * -- or, before the first list, listed by them from the start. What
 * podcache_keep_first returns. */
int k8s_keep_first(k8s *k, const char *key);

/* Lists again at the next tick while watching: what is stored of each
 * object is decided anew. A list that begins after this is that list. */
void k8s_list_again(k8s *k);

/* The resourceVersion this client's cache is whole up to: the watermark a
 * snapshot built from it is good to. Empty until the first list completes,
 * and unmoved while a relist is under way -- the version that list will
 * resume a watch from is ahead of what the cache holds until its last page
 * has been applied, and after an expiry there is none at all. */
const char *k8s_resource_version(const k8s *k);

/* Whether the first LIST has completed. Until then nothing is known about any
 * pod, which filters treat as "ask again later". */
bool k8s_ready(const k8s *k);

/* Whether the resource is currently answering 404/403 and being treated as
 * empty (absent_ok only). Ready and absent are deliberately both true then:
 * "the cluster has no such API" is an answer, not a wait. */
bool k8s_absent(const k8s *k);

#endif /* LOGAGENT_K8S_H */
