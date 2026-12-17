/* podcache.h -- pod metadata, independent of where it came from.
 *
 * Filled either by the agent's own LIST and WATCH, or by a control plane
 * that watches once and pushes each node its slice; it behaves the same for
 * both. It stores what a log path does not say: namespace, name, UID,
 * labels, annotations, owner, and which containers have ended. With
 * `track_node` (the control plane) also each pod's node and IP.
 *
 * Five properties, each of which fails silently if broken:
 *
 *   - **`generation` changes only when the cache does.** Callers memoize on
 *     it per file; most MODIFIED events are status changes not stored here.
 *   - **"not yet" is not "no".** Until a complete snapshot has been seen,
 *     `known` is false for every pod and a label filter defers the file.
 *     The flag latches across lost connections.
 *   - **Lookup is by UID, then manifest hash, then namespace/name.** The
 *     fallbacks are for static pods, whose log directory carries the
 *     manifest hash instead of the mirror pod's UID. A real UID never falls
 *     back: that pod was deleted, and a StatefulSet reuses names.
 *   - **A deleted pod is kept while its files are read**, so its last lines
 *     are routed by the same labels. See podcache_set_in_use.
 *   - **An older version never overwrites a newer one.** Control-plane
 *     replicas lag each other, so a reconnect can bring an older snapshot.
 *     It could flip a label back, and a label that trips an `exclude` rule
 *     retires the source for good.
 *
 * Label and annotation pointers are borrowed until the next change to that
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

/* Whether a pod has ended for good: Succeeded and Failed are final phases. */
typedef enum : uint8_t { POD_NOT_ENDED = 0, POD_SUCCEEDED, POD_FAILED } pod_end;

struct pod_ns_labels; /* a namespace's labels, held once for all its pods */

typedef struct pod_entry {
    struct pod_entry *next;         /* chain in the by-uid table */
    struct pod_entry *next_by_name; /* chain in the by-namespace/name table */
    struct pod_entry *next_by_node; /* chain in the by-node table, if tracked */
    struct pod_entry *next_by_ip;   /* chain in the by-podIP table, if tracked */
    struct pod_entry *next_by_mirror; /* chain in the by-manifest-hash table */

    char  uid[PODCACHE_UID_MAX];
    char *namespace_;
    char *name;
    /* A mirror pod's manifest hash (kubernetes.io/config.mirror), which
     * names its log directory. Empty for other pods. */
    char mirror_of[PODCACHE_UID_MAX];

    /* Only with `track_node` (the control plane). */
    char *node;
    char *pod_ip;

    /* "key\0value\0..." blobs, scanned linearly: fine for a few dozen. */
    char    *labels;
    uint32_t label_count;
    char    *annotations;
    uint32_t ann_count;

    /* Containers whose instance has terminated: name, restartCount or "".
     * See pod_meta.finished. */
    char    *done;
    uint32_t done_count;

    /* How container instances ended: name, "<instance> <exit code> <signal>
     * <finished, Unix s> <reason>". At most the counted instance and the one
     * before, per container. See pod_meta.terminated. */
    char    *ends;
    uint32_t end_count;

    /* The namespace's labels, shared; nullptr while unknown, empty for none.
     * From podcache_config.namespaces, else the pod's namespaceLabels. */
    struct pod_ns_labels *ns_labels;

    /* "Kind/name" ("Deployment/web"), or nullptr; see owner_of. */
    char *owner;

    /* metadata.resourceVersion; 0 (no ordering check) if not a number. */
    uint64_t rv;

    /* The generation of the last change to it; see pod_meta.changed. */
    uint32_t changed;

    bool seen; /* set by a snapshot sweep; anything unseen afterwards is gone */

    /* Ended for good, like a finished Job's pod; see podcache_put. */
    pod_end ended;

    /* Deleted, but kept while its files are read: found by UID or manifest
     * hash only, not counted by podcache_count. See podcache_set_in_use. */
    bool     deleted;
    /* Recalled after a restart; live again when listed. See podcache_recall. */
    bool     recalled;
    uint32_t deleted_seq; /* the order it was deleted in, for the ceiling */
} pod_entry;

typedef struct podcache podcache;

typedef struct {
    /* For labels and annotations each; the rest are dropped. */
    uint32_t max_labels_per_pod;
    uint32_t max_pods;
    /* Rounded up to a power of two; a cluster needs thousands. */
    uint32_t buckets;
    /* Index by spec.nodeName and status.podIP. Control plane only: the
     * fan-out finds a node's pods, and a connection's node, by them. */
    bool track_node;
    /* Optional gauge, set to the entry count whenever it changes. */
    metric *pods;
    /* Label and annotation names, one per line, kept first when not all fit
     * (enrich.keep_first). Copied. nullptr or "" for none. */
    const char *keep_first;
    /* Told the namespaces (podcache_namespace_*), which give pods their
     * namespace labels; otherwise the pod object does, if it has them. */
    bool namespaces;
} podcache_config;

podcache *podcache_new(const podcache_config *cfg);
void      podcache_free(podcache *pc);

/* Namespaces, for a cache made with `namespaces`; the calls mean what the pod
 * ones do. Labels are held once, within a pod's limits, and shared: a change
 * moves its pods, the generation and the observer. set_synced gives pods put
 * before it their labels. Removing a namespace leaves its pods as they are. */
void podcache_namespace_mark_unseen(podcache *pc);
bool podcache_namespace_put(podcache *pc, const json_value *ns);
void podcache_namespace_remove(podcache *pc, const char *uid);
void podcache_namespace_sweep(podcache *pc, uint64_t below);
/* Whether a complete namespace list has been seen. Always true for a cache
 * without `namespaces`. */
bool podcache_namespace_synced(const podcache *pc);
void podcache_namespace_set_synced(podcache *pc);
uint32_t podcache_namespace_count(const podcache *pc);

/* Appends `,"namespaceLabels":{...}` when the pod's namespace labels are
 * known, nothing otherwise. 0, or -1 out of memory. */
int podcache_write_namespace_labels(buf *b, const pod_entry *e);

/* Adds or replaces one pod from a Pod object, from the apiserver or a control
 * plane. False with no usable UID, a full cache, or out of memory. An older or
 * unchanged update only marks the entry seen and returns true. */
bool podcache_put(podcache *pc, const json_value *pod);

/* Removes one pod by UID. Silent if it is not there. A pod whose files are
 * still read is kept, deleted; see podcache_set_in_use. */
void podcache_remove(podcache *pc, const char *uid);

/* Whether anything still reads a pod's log files: an open one, or its log
 * directory still on disk. Called at deletion and on each reap. */
typedef bool (*podcache_in_use_fn)(void *ud, const char *namespace_, const char *name,
                                   const char *uid);

/* Keeps a deleted pod while `fn` says its files are read: found by UID only
 * (a StatefulSet's next pod may hold the name), unchanged, so the generation
 * holds until it is let go. At most max_pods, longest deleted dropped first.
 * A nullptr `fn`, the default, keeps none. */
void podcache_set_in_use(podcache *pc, podcache_in_use_fn fn, void *ud);

/* Lets go of deleted pods nothing reads. Call it now and then: on a node
 * where no other pod is deleted, nothing else would. */
void podcache_reap(podcache *pc);

/* Mark and sweep, for a snapshot: mark everything unseen, put every pod it
 * carries, then sweep what it did not mention. Unchanged pods keep their
 * entries and do not move `generation`. */
void podcache_mark_unseen(podcache *pc);

/* `below` is the snapshot's resourceVersion: an unseen entry at or above it
 * is newer than the snapshot, so it stays. UINT64_MAX for an authoritative
 * snapshot, like a LIST from the apiserver. Entries without a version are
 * always swept. Returns how many were dropped. */
uint32_t podcache_sweep(podcache *pc, uint64_t below);

/* "no" versus "not yet" (see above): set once the first snapshot is whole. */
void podcache_set_synced(podcache *pc, bool synced);
bool podcache_synced(const podcache *pc);

/* For a start that waited for the first snapshot in vain: until it comes,
 * recalled pods count as known, as saved, so their lines keep their labels. */
void podcache_know_recalled(podcache *pc);

/* Whether all that is known of the pod comes from the saved state: a
 * recalled pod, before the first snapshot. */
bool podcache_recalled_only(const podcache *pc, const pod_identity *id);

uint32_t podcache_count(const podcache *pc);

/* How many refused pods are tracked one by one for logagent_k8s_pods_refused.
 * Past it, the gauge says only that there are more. */
static constexpr uint32_t PODCACHE_REFUSED_NOTED = 1024;

/* Fills in the pod_meta view that route.c and the filters use. */
void podcache_pod_meta(podcache *pc, pod_meta *out);

/* ----------------------------------------------------- control plane -- */

typedef enum {
    PODCACHE_UPSERT,
    PODCACHE_DELETE,
} podcache_op;

/* Called when the cache changes, never for status churn podcache_put ignores.
 * `prev_node` is the pod's node before the change (a pod goes from no node to
 * one), so a fan-out can withdraw it from the old node. `e` is valid only
 * during the call; the observer must not change the cache. */
typedef void (*podcache_observer_fn)(void *ud, podcache_op op, const pod_entry *e,
                                     const char *prev_node);

void podcache_set_observer(podcache *pc, podcache_observer_fn fn, void *ud);

/* Changes podcache_config.keep_first. Held pods keep their stored pairs until
 * put again, which the caller arranges. 1 when changed, 0 when the same, -1
 * out of memory (the old names stay; try again). */
int podcache_keep_first(podcache *pc, const char *key);


/* The pods scheduled to one node, as a chain walked through next_by_node.
 * nullptr when the node has none, or when this cache does not track nodes. */
const pod_entry *podcache_node_first(const podcache *pc, const char *node);

/* The node of the pod holding `ip`, or nullptr: a subscriber's node comes
 * from its connection, not only its claim. When several pods hold the address
 * (one on a dead node, another elsewhere), the one on `named`, the node the
 * subscriber names, wins; else the first found. */
const char *podcache_node_of_ip(const podcache *pc, const char *ip, const char *named);

/* Walks a "key\0value\0" blob. Call with *left set to the pair count; returns
 * false when there are none remaining. */
bool podcache_blob_next(const char **p, uint32_t *left, const char **key, const char **val);

/* Appends `,"ownerReferences":[...]` for the resolved owner (the Deployment,
 * not its ReplicaSet), which podcache_put reads back unchanged; nothing for
 * none. 0, or -1 when the buffer cannot grow. */
[[nodiscard]] int podcache_write_owner(buf *b, const char *owner);

/* Appends the status an agent uses as `,"status":{...}`: an ended pod's
 * phase, terminated containers with restartCount, and the ends of the counted
 * instance (`state`) and the one before (`lastState`); nothing if none. With
 * `counted_only`, terminated containers without a restartCount are left out:
 * after a restart that would be wrong. 0, or -1 when the buffer cannot grow. */
[[nodiscard]] int podcache_write_status(buf *b, const pod_entry *e, bool counted_only);

/* Every pod held, kept deleted ones too, as one Pod object per line. An agent
 * saves this so that after a restart it still knows pods deleted while it was
 * down or before it had read their last lines. */
[[nodiscard]] int podcache_save(const podcache *pc, buf *out);

/* Loads what podcache_save wrote, before the first snapshot. Each pod comes
 * back deleted, kept while its files are read, and live again when a snapshot
 * puts it at any version. Skips non-pods, pods held, and pods whose files are
 * gone; takes at most the deleted-pod ceiling. Returns how many it took. */
uint32_t podcache_recall(podcache *pc, const char *text, size_t len);

#endif /* LOGAGENT_PODCACHE_H */
