/* podcache.h -- pod metadata, independent of its source.
 *
 * The cache is filled either by the agent's own LIST and WATCH, or by a
 * control plane that watches once and pushes each node its part. It works
 * the same for both. It stores what a log path does not contain: namespace,
 * name, UID, labels, annotations, owner, and which containers have ended.
 * With `track_node` (the control plane), it also stores each pod's node and
 * IP.
 *
 * Five properties. If one of them breaks, no error shows it:
 *
 *   - `generation` changes only when the cache changes. Callers cache
 *     results per file by it. Most MODIFIED events are status changes that
 *     are not stored here.
 *   - "Not yet" is not "no". Until a complete snapshot has been received,
 *     `known` is false for every pod, and a label filter delays the file.
 *     The flag stays set when the connection is lost.
 *   - Lookup is by UID, then by manifest hash, then by namespace/name. The
 *     fallbacks are for static pods, whose log directory contains the
 *     manifest hash instead of the mirror pod's UID. A lookup by a real UID
 *     never falls back, because that pod was deleted, and a StatefulSet
 *     reuses names.
 *   - A deleted pod is kept while its files are read, so that its last
 *     lines are routed with the same labels. See podcache_set_in_use.
 *   - An older version never overwrites a newer one. Control-plane replicas
 *     lag behind each other, so a reconnect can bring an older snapshot. It
 *     could change a label back, and a label that matches an `exclude` rule
 *     stops the source permanently.
 *
 * Label and annotation pointers stay valid until the next change to that
 * pod.
 */
#ifndef LOGAGENT_PODCACHE_H
#define LOGAGENT_PODCACHE_H

#include <stdint.h>

#include "json.h"
#include "metrics.h"
#include "route.h"
#include "source.h"

static constexpr int PODCACHE_UID_MAX = 40;

/* Whether a pod has ended permanently. Succeeded and Failed are final
 * phases. */
typedef enum : uint8_t { POD_NOT_ENDED = 0, POD_SUCCEEDED, POD_FAILED } pod_end;

struct pod_ns_labels; /* a namespace's labels, stored once for all its pods */

typedef struct pod_entry {
    struct pod_entry *next;         /* chain in the by-uid table */
    struct pod_entry *next_by_name; /* chain in the by-namespace/name table */
    struct pod_entry *next_by_node; /* chain in the by-node table, if tracked */
    struct pod_entry *next_by_ip;   /* chain in the by-podIP table, if tracked */
    struct pod_entry *next_by_mirror; /* chain in the by-manifest-hash table */

    char  uid[PODCACHE_UID_MAX];
    char *namespace_;
    char *name;
    /* A mirror pod's manifest hash (kubernetes.io/config.mirror). The pod's
     * log directory is named by this hash. Empty for other pods. */
    char mirror_of[PODCACHE_UID_MAX];

    /* Set only with `track_node` (the control plane). */
    char *node;
    char *pod_ip;

    /* "key\0value\0..." blobs, searched linearly. That is fast enough for a
     * few dozen pairs. */
    char    *labels;
    uint32_t label_count;
    char    *annotations;
    uint32_t ann_count;

    /* Containers with a terminated instance, as pairs of name and
     * restartCount (or ""). See pod_meta.finished. */
    char    *done;
    uint32_t done_count;

    /* How container instances ended, as pairs of name and "<instance> <exit
     * code> <signal> <finished, Unix s> <reason>". At most two per container:
     * the counted instance and the one before it. See pod_meta.terminated. */
    char    *ends;
    uint32_t end_count;

    /* The namespace's labels, shared with other pods. nullptr while unknown,
     * empty if there are none. They come from the watched namespaces
     * (podcache_config.namespaces), or else from the pod's namespaceLabels. */
    struct pod_ns_labels *ns_labels;

    /* "Kind/name" ("Deployment/web"), or nullptr. See owner_of. */
    char *owner;

    /* metadata.resourceVersion. 0 if it is not a number, which disables the
     * ordering check. */
    uint64_t rv;

    /* The generation of the last change to this entry. See
     * pod_meta.changed. */
    uint32_t changed;

    bool seen; /* the sweep removes entries without this flag */

    /* Ended permanently, like the pod of a finished Job. See podcache_put. */
    pod_end ended;

    /* Deleted, but kept while its files are read. Found only by UID or
     * manifest hash, and not counted by podcache_count. See
     * podcache_set_in_use. */
    bool     deleted;
    /* Loaded from the saved state after a restart. Becomes live again when a
     * list contains it. See podcache_recall. */
    bool     recalled;
    uint32_t deleted_seq; /* deletion order, for the limit on kept pods */
} pod_entry;

typedef struct podcache podcache;

typedef struct {
    /* Applies to labels and annotations separately. Further pairs are
     * dropped. */
    uint32_t max_labels_per_pod;
    uint32_t max_pods;
    /* Rounded up to a power of two. A whole cluster needs thousands. */
    uint32_t buckets;
    /* Index pods by spec.nodeName and status.podIP. Only the control plane
     * sets this. Its fan-out uses these indexes to find a node's pods and a
     * connection's node. */
    bool track_node;
    /* Optional gauge, set to the entry count whenever it changes. */
    metric *pods;
    /* Label and annotation names, one per line, to keep first when not all
     * fit (enrich.keep_first). The string is copied. nullptr or "" for
     * none. */
    const char *keep_first;
    /* Set if the namespaces are passed in with podcache_namespace_*. They
     * then provide the pods' namespace labels. Otherwise the pod object
     * provides them, if it has them. */
    bool namespaces;
} podcache_config;

podcache *podcache_new(const podcache_config *cfg);
void      podcache_free(podcache *pc);

/* Namespace functions, for a cache created with `namespaces`. They work like
 * the pod functions. A namespace's labels are stored once, with the same
 * limits as a pod's, and shared by its pods. A change to them updates its
 * pods, increments the generation and calls the observer. set_synced gives
 * their labels to pods that were put before it. Removing a namespace does not
 * change its pods. */
void podcache_namespace_mark_unseen(podcache *pc);
bool podcache_namespace_put(podcache *pc, const json_value *ns);
void podcache_namespace_remove(podcache *pc, const char *uid);
void podcache_namespace_sweep(podcache *pc, uint64_t below);
/* Returns whether a complete namespace list has been received. Always true
 * for a cache without `namespaces`. */
bool podcache_namespace_synced(const podcache *pc);
void podcache_namespace_set_synced(podcache *pc);
uint32_t podcache_namespace_count(const podcache *pc);

/* Appends `,"namespaceLabels":{...}` if the pod's namespace labels are
 * known, and nothing otherwise. Returns 0, or -1 when out of memory. */
int podcache_write_namespace_labels(buf *b, const pod_entry *e);

/* Adds or replaces one pod from a Pod object, received from the apiserver or
 * a control plane. Returns false if the object has no usable UID, the cache
 * is full, or memory runs out. An older or unchanged update only marks the
 * entry seen and returns true. */
bool podcache_put(podcache *pc, const json_value *pod);

/* Removes one pod by UID. Does nothing if the pod is not there. A pod whose
 * files are still read is kept and marked deleted. See podcache_set_in_use. */
void podcache_remove(podcache *pc, const char *uid);

/* Returns whether the agent still reads a pod's log files: a file is open,
 * or the pod's log directory is still on disk. Called at deletion and on each
 * reap. */
typedef bool (*podcache_in_use_fn)(void *ud, const char *namespace_, const char *name,
                                   const char *uid);

/* Keeps a deleted pod while `fn` returns true for its files. The kept pod is
 * found only by UID, because a StatefulSet's next pod may have the same name.
 * It is not changed, so the generation stays the same until the pod is
 * released. At most max_pods deleted pods are kept, and the one deleted
 * longest ago is dropped first. A nullptr `fn`, the default, keeps no
 * deleted pods. */
void podcache_set_in_use(podcache *pc, podcache_in_use_fn fn, void *ud);

/* Releases deleted pods whose files are no longer read. Call it regularly,
 * because on a node where no other pod is deleted, nothing else releases
 * them. */
void podcache_reap(podcache *pc);

/* Mark and sweep, for a snapshot. Mark every entry unseen, put every pod of
 * the snapshot, then sweep the entries that the snapshot did not contain.
 * Unchanged pods keep their entries and do not change `generation`. */
void podcache_mark_unseen(podcache *pc);

/* `below` is the snapshot's resourceVersion. An unseen entry at or above it
 * is newer than the snapshot, so it is kept. Pass UINT64_MAX for a complete
 * snapshot, such as a consistent LIST from the apiserver. Entries without a
 * version are always swept. Returns the number of dropped entries. */
uint32_t podcache_sweep(podcache *pc, uint64_t below);

/* Set and read the flag that separates "no" from "not yet" (see above). It
 * is set once the first complete snapshot has been received. */
void podcache_set_synced(podcache *pc, bool synced);
bool podcache_synced(const podcache *pc);

/* Called when the agent started without receiving the first snapshot in
 * time. Until the snapshot arrives, recalled pods count as known, with their
 * saved data, so that their lines keep their labels. */
void podcache_know_recalled(podcache *pc);

/* Returns whether all data about the pod comes from the saved state. That
 * is the case for a recalled pod before the first snapshot. */
bool podcache_recalled_only(const podcache *pc, const pod_identity *id);

uint32_t podcache_count(const podcache *pc);

/* How many refused pods are tracked one by one for logagent_k8s_pods_refused.
 * Beyond this number, the gauge only shows that there are more. */
static constexpr uint32_t PODCACHE_REFUSED_NOTED = 1024;

/* Fills in the pod_meta view that route.c and the filters use. */
void podcache_pod_meta(podcache *pc, pod_meta *out);

/* ----------------------------------------------------- control plane -- */

typedef enum {
    PODCACHE_UPSERT,
    PODCACHE_DELETE,
} podcache_op;

/* Called when the cache changes, never for status changes that podcache_put
 * ignores. `prev_node` is the pod's node before the change (a pod moves from
 * no node to a node), so that a fan-out can remove the pod from the old node.
 * `e` is valid only during the call. The observer must not change the
 * cache. */
typedef void (*podcache_observer_fn)(void *ud, podcache_op op, const pod_entry *e,
                                     const char *prev_node);

void podcache_set_observer(podcache *pc, podcache_observer_fn fn, void *ud);

/* Changes podcache_config.keep_first. Cached pods keep their stored pairs
 * until they are put again, and the caller must arrange that. Returns 1 if
 * the names changed, 0 if they are the same, and -1 when out of memory. On
 * -1 the old names stay, and the caller can try again. */
int podcache_keep_first(podcache *pc, const char *key);


/* Returns the first pod scheduled to `node`, or nullptr if the node has
 * none or this cache does not track nodes. Follow next_by_node for the rest.
 * The chain also holds pods of other nodes in the same hash bucket, so the
 * caller must check each entry's node. */
const pod_entry *podcache_node_first(const podcache *pc, const char *node);

/* Returns the node of the pod with address `ip`, or nullptr. The control
 * plane takes a subscriber's node from its connection, not only from the name
 * that the subscriber sends. If several pods have the address (one on a dead
 * node, another elsewhere), the pod on `named`, the node that the subscriber
 * sent, wins. Otherwise the first pod found wins. */
const char *podcache_node_of_ip(const podcache *pc, const char *ip, const char *named);

/* Steps through a "key\0value\0" blob. Set *left to the pair count before
 * the first call. Returns false when no pairs remain. */
bool podcache_blob_next(const char **p, uint32_t *left, const char **key, const char **val);

/* Appends `,"ownerReferences":[...]` for the resolved owner (the
 * Deployment, not its ReplicaSet). podcache_put reads it back unchanged.
 * Appends nothing if there is no owner. Returns 0, or -1 when the buffer
 * cannot grow. */
[[nodiscard]] int podcache_write_owner(buf *b, const char *owner);

/* Appends the part of the status that an agent uses, as `,"status":{...}`.
 * It contains an ended pod's phase, the terminated containers with their
 * restartCount, and how the counted instance (`state`) and the one before
 * (`lastState`) ended. Appends nothing if there is none. With
 * `counted_only`, terminated containers without a restartCount are left out,
 * because after a restart that data would be wrong. Returns 0, or -1 when the
 * buffer cannot grow. */
[[nodiscard]] int podcache_write_status(buf *b, const pod_entry *e, bool counted_only);

/* Writes every cached pod, including kept deleted ones, as one Pod object
 * per line. An agent saves this so that after a restart it still has the
 * pods that were deleted while it was down, or before it had read their last
 * lines. */
[[nodiscard]] int podcache_save(const podcache *pc, buf *out);

/* Loads the output of podcache_save, before the first snapshot. Each pod is
 * loaded as deleted and kept while its files are read. It becomes live again
 * when a snapshot puts it, at any version. Skips objects that are not pods,
 * pods already in the cache, and pods whose files are gone. Loads at most
 * max_pods deleted pods. Returns the number of pods loaded. */
uint32_t podcache_recall(podcache *pc, const char *text, size_t len);

#endif /* LOGAGENT_PODCACHE_H */
