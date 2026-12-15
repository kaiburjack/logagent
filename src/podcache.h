/* podcache.h -- pod metadata, independent of where it came from.
 *
 * Two transports fill this: an apiserver LIST and WATCH on every node, or --
 * on a cluster large enough for that to be one watcher per node -- a single
 * control plane that watches once and pushes each node its own slice. They
 * have nothing in common; the cache and the answers it gives are identical,
 * because the rest of the agent cannot tell them apart and must not be able
 * to.
 *
 * What it stores is only what the apiserver knows and a log path does not:
 * namespace, name, UID, labels and annotations. Container identity comes from
 * the path and is never asked for here. A control plane additionally tracks
 * each pod's node and IP, which is how it decides who to send what -- see
 * `track_node`.
 *
 * Four properties are load-bearing, and each fails silently if broken:
 *
 *   - **`generation` changes only when the cache does.** Callers memoize on it
 *     per file rather than per record, so a counter that moved on every
 *     refresh would make every open file re-resolve its labels every time. The
 *     apiserver sends MODIFIED for every status change -- a restart, a
 *     readiness flip, an IP assignment -- and none of that is stored here.
 *
 *   - **"not yet" is not "no".** Until a complete snapshot has been seen,
 *     `known` answers false for every pod, and a filter that asks about a
 *     label defers the file rather than guessing. Answering "no such pod" for
 *     a cache that simply has not been filled yet would let an opt-in filter
 *     collect nothing for ever, and an opt-out one collect what it was told
 *     not to. The flag latches: losing a connection does not unknow what is
 *     already known.
 *
 *   - **Lookup is by UID, then by namespace/name.** The fallback exists for
 *     static pods, whose log directory carries the kubelet's manifest hash
 *     instead of the mirror pod's UID -- which is every pod in a node's own
 *     control plane. It is deliberately *not* used when the directory holds a
 *     real UID, because a pod that is missing under its UID has been deleted,
 *     and a StatefulSet reuses names on every rollout.
 *
 *   - **A deleted pod outlives its deletion while its files are read.** The
 *     apiserver lets go of a pod before an agent has read the last of its
 *     log: the kubelet keeps the files a minute or so, and an agent that was
 *     behind, or had a sink down, reads them later still. Every rule that
 *     decided where the pod's lines go asked about its labels, and the answer
 *     must not change for the last of them -- a route a label chose would
 *     hand them to the catch-all, a LogConfig rule would stop joining a trace
 *     half-way through. So an agent's cache keeps a deleted pod, answering as
 *     it did and found by its UID alone, until nothing reads its files; see
 *     podcache_set_in_use.
 *
 *   - **An older version never overwrites a newer one.** Each entry remembers
 *     the `metadata.resourceVersion` it was built from. Two control-plane
 *     replicas watch independently and are not at the same point in the
 *     stream, so an agent that reconnects can be handed a snapshot older than
 *     what it already holds. Applying it would flip labels backwards -- and a
 *     label that trips an `exclude` rule retires the source permanently, since
 *     watcher.c will not revive an excluded file. So a lower version is
 *     ignored rather than applied.
 *
 * Returned label and annotation pointers are borrowed and are invalidated by
 * the next change to that pod. Copy them before doing anything that can.
 */
#ifndef LOGAGENT_PODCACHE_H
#define LOGAGENT_PODCACHE_H

#include <stdint.h>

#include "json.h"
#include "metrics.h"
#include "route.h"
#include "source.h"

static constexpr int PODCACHE_UID_MAX = 40;

/* Whether a pod has stopped for good, and how: Succeeded and Failed are
 * phases a pod does not leave. */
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
    /* A static pod's mirror pod: the hash of the manifest the kubelet runs
     * it from, which names the pod's log directory where any other pod's
     * UID would (kubernetes.io/config.mirror). Empty for any other pod. */
    char mirror_of[PODCACHE_UID_MAX];

    /* Only populated when the cache was built with `track_node`, which is the
     * control plane. An agent has one node and does not need to be told. */
    char *node;
    char *pod_ip;

    /* "key\0value\0key\0value\0...", one allocation each. Lookup is a linear
     * scan, which for a few dozen entries beats anything with a hash in it. */
    char    *labels;
    uint32_t label_count;
    char    *annotations;
    uint32_t ann_count;

    /* The pod's container names, in the same pair layout with an empty value
     * -- so blob_same, podcache_blob_next and the free path are the ones that
     * already existed rather than three more of the same shape.
     *
     * Only populated with `track_node`, which is the control plane. It is
     * there so the web interface can offer the containers that exist rather
     * than a text box, and an agent already knows its own from the log paths. */
    char    *containers;
    uint32_t container_count;

    /* The containers whose instance has terminated, by name, in the same
     * layout: from the pod's status, on an agent and a control plane alike,
     * which tells its agents. See pod_meta.finished. */
    char    *done;
    uint32_t done_count;

    /* How instances of its containers ended, in the same layout: the
     * container's name, and "<instance> <exit code> <signal> <finishedAt>
     * <reason>" -- one pair for each instance the status says it of, two a
     * container at most. See pod_meta.terminated. */
    char    *ends;
    uint32_t end_count;

    /* The labels of the pod's namespace, or nullptr while they are not
     * known: from the namespaces this cache is told of
     * (podcache_config.namespaces), where every pod of a namespace points
     * at the one copy, or from the object the pod was put as, which says
     * them when a control plane or a restart wrote it. Known and empty is a
     * namespace without labels. See pod_meta.namespace_label. */
    struct pod_ns_labels *ns_labels;

    /* The workload the pod belongs to, as "Kind/name" -- "Deployment/web",
     * "StatefulSet/db" -- or nullptr for a pod no controller owns. See
     * owner_of in podcache.c. */
    char *owner;

    /* metadata.resourceVersion, parsed. Zero when it was absent or not a
     * number, which disables the ordering check for that pod rather than
     * guessing at it. */
    uint64_t rv;

    /* The cache's generation when what is kept of the pod last changed, its
     * namespace's labels among that. See pod_meta.changed. */
    uint32_t changed;

    bool seen; /* set by a snapshot sweep; anything unseen afterwards is gone */

    /* Stopped for good -- a finished Job's pod, which the apiserver keeps
     * for as long as nobody deletes it. See podcache_put. */
    pod_end ended;

    /* Deleted, and kept while something reads the pod's files: found by its
     * UID and by nothing else, and left out of podcache_count and the walk.
     * See podcache_set_in_use. */
    bool     deleted;
    /* Deleted only for want of a word since a restart: recalled, and a pod
     * again when any snapshot lists it. See podcache_recall. */
    bool     recalled;
    uint32_t deleted_seq; /* the order it was deleted in, for the ceiling */
} pod_entry;

typedef struct podcache podcache;

typedef struct {
    /* Beyond this the rest are dropped. Applies to labels and annotations
     * alike, since both are user input and some controllers write large ones. */
    uint32_t max_labels_per_pod;
    uint32_t max_pods;
    /* Rounded up to a power of two. An agent holds a node's worth and wants a
     * few hundred; a control plane holds a cluster's and wants thousands, or
     * every lookup walks an eighty-deep chain. */
    uint32_t buckets;
    /* Track spec.nodeName and status.podIP, and index by both. Control plane
     * only: it is how the fan-out finds a node's pods, and how it works out
     * which node a connection belongs to without being told. */
    bool track_node;
    /* Optional gauge, set to the entry count whenever it changes. */
    metric *pods;
    /* The labels and annotations that are kept whatever else has to go, of
     * a pod and of a namespace's labels, one name a line: what the
     * configuration reads by name (its enrich.keep_first). Copied. Nullptr
     * or "" for none. */
    const char *keep_first;
    /* This cache is told the cluster's namespaces (podcache_namespace_put
     * and the rest), and a pod's namespace labels are those. Without it
     * they are what the pod's own object says of them, if it says. */
    bool namespaces;
} podcache_config;

podcache *podcache_new(const podcache_config *cfg);
void      podcache_free(podcache *pc);

/* The namespaces, for a cache made with `namespaces`: what a list-and-watch
 * of /api/v1/namespaces feeds, with the meaning the pods' own calls have --
 * mark_unseen and sweep around a complete list, put for one added or
 * changed, remove by UID for one deleted. A namespace's labels are held up
 * to max_labels_per_pod and the bytes a pod's are, once, and are every
 * pod's of it: a put that changes them changes those pods, the generation,
 * and what an observer is told. Until the first complete list the pods
 * that were put before their namespace wait, and set_synced gives every
 * pod its namespace's in one pass. The pods of a namespace that is removed
 * keep what they had; they are on their way out themselves. */
void podcache_namespace_mark_unseen(podcache *pc);
bool podcache_namespace_put(podcache *pc, const json_value *ns);
void podcache_namespace_remove(podcache *pc, const char *uid);
void podcache_namespace_sweep(podcache *pc, uint64_t below);
/* Whether a complete list of them has been seen -- and so, with the pods',
 * whether everything this cache is to know has been: true of a cache that
 * is not told namespaces at all. */
bool podcache_namespace_synced(const podcache *pc);
void podcache_namespace_set_synced(podcache *pc);
uint32_t podcache_namespace_count(const podcache *pc);

/* `,"namespaceLabels":{...}` for a pod whose namespace's labels are known,
 * and nothing for one whose are not: how a pod written for an agent or for
 * the next start says them, as a member of the pod beside its metadata.
 * Zero, or -1 out of memory. */
int podcache_write_namespace_labels(buf *b, const pod_entry *e);

/* Adds or replaces one pod, from a parsed Pod object -- the apiserver's shape,
 * which is also what the control plane forwards, so both transports hand this
 * the same thing. Reads metadata.{uid,namespace,name,labels,annotations,
 * resourceVersion}, and with `track_node` also spec.nodeName and
 * status.podIP.
 *
 * False only on an object with no usable UID, or when the cache is full. An
 * update that is older than what is held, or that changes nothing, is *not* a
 * failure: it returns true having done nothing but mark the entry seen. */
bool podcache_put(podcache *pc, const json_value *pod);

/* Removes one pod by UID. Silent if it is not there. A pod whose files are
 * still read is kept, deleted; see podcache_set_in_use. */
void podcache_remove(podcache *pc, const char *uid);

/* Whether anything still reads a pod's log files -- an open one, or its log
 * directory still on disk. An agent's answer, asked when a pod is deleted and
 * again of every deleted pod it kept whenever another pod is deleted, a
 * snapshot is swept or podcache_reap asks. */
typedef bool (*podcache_in_use_fn)(void *ud, const char *namespace_, const char *name,
                                   const char *uid);

/* Keeps a deleted pod for as long as `fn` says its files are read: found by
 * its UID and by nothing else -- not by name, where a StatefulSet's next pod
 * of the same name belongs -- and answering what it answered before, so the
 * generation does not move until it is let go. A deleted pod put again is a
 * pod again, as one put after its removal always was. At most max_pods are
 * kept; past that the longest deleted goes first. A nullptr `fn`, the
 * default, keeps none and lets go of any kept. */
void podcache_set_in_use(podcache *pc, podcache_in_use_fn fn, void *ud);

/* Lets go of the deleted pods nothing reads any more. An agent asks from time
 * to time: the last of a deleted pod's files is done with well after the pod
 * was deleted, and nothing in the cache happens then to ask -- on a node
 * where no other pod is deleted, it would be kept, and written down, for
 * ever. */
void podcache_reap(podcache *pc);

/* Mark and sweep, for a source of truth that arrives whole: mark everything
 * unseen, put everything the snapshot carries, then sweep away what it did not
 * mention. This is how a relist -- or a reconnect to a control plane --
 * reconciles rather than rebuilds, so pods that did not change keep their
 * identity and do not disturb `generation`. Returns how many were dropped. */
void podcache_mark_unseen(podcache *pc);

/* `below` is the snapshot's watermark: the resourceVersion its author had
 * reached. Anything unseen and older than that really is gone, because the
 * author would have known about it. Anything unseen and *newer* is something
 * the author had not caught up to yet, and deleting it would be believing a
 * source that is behind us -- pass UINT64_MAX when the snapshot is
 * authoritative, which it is for a LIST straight from the apiserver.
 *
 * This is the second half of the ordering rule. The per-entry check stops a
 * lagging source rewriting a pod; this stops it erasing one. Entries with no
 * usable version are always swept, since there is nothing to compare. */
uint32_t podcache_sweep(podcache *pc, uint64_t below);

/* See the header comment: this is what separates "no" from "not yet". A
 * transport sets it once its first snapshot is complete and leaves it set. */
void podcache_set_synced(podcache *pc, bool synced);
bool podcache_synced(const podcache *pc);

/* Until the first snapshot, no pod is known -- not even one the last run
 * knew, which may have changed while the agent was down. A start that waited
 * for that snapshot and did not get it calls this: from then until the
 * snapshot, a pod recalled from what the last run wrote down is known, and
 * what that run knew of it is taken as what it is. Its lines are routed by
 * its labels and annotations then, rather than as a pod's with none. */
void podcache_know_recalled(podcache *pc);

/* Whether what is known of the pod comes only from what the last run wrote
 * down: a recalled pod, before the first snapshot. */
bool podcache_recalled_only(const podcache *pc, const pod_identity *id);

uint32_t podcache_count(const podcache *pc);

/* How many refused pods the cache notes one by one, to say how many there
 * are now (logagent_k8s_pods_refused). Past it, it says that there are more
 * and not how many. */
static constexpr uint32_t PODCACHE_REFUSED_NOTED = 1024;

/* Fills in the pod_meta view that route.c and the filters already speak. */
void podcache_pod_meta(podcache *pc, pod_meta *out);

/* ----------------------------------------------------- control plane -- */

typedef enum {
    PODCACHE_UPSERT,
    PODCACHE_DELETE,
} podcache_op;

/* Told when the cache actually changed -- never for the status churn that
 * podcache_put swallows, which is most of what an apiserver sends. `prev_node`
 * is what the pod's node was before this change, so a fan-out can withdraw it
 * from the old node's subscribers on the one occasion it moves: a pod is
 * scheduled once and never migrates, but it does go from unscheduled (no node)
 * to scheduled.
 *
 * `e` is valid only for the duration of the call, and the observer must not
 * change the cache. */
typedef void (*podcache_observer_fn)(void *ud, podcache_op op, const pod_entry *e,
                                     const char *prev_node);

void podcache_set_observer(podcache *pc, podcache_observer_fn fn, void *ud);

/* The names a pod with more than fit keeps before any other
 * (podcache_config.keep_first), changed: one a line, nullptr or "" for
 * none. A pod already held keeps what it was stored with until it is read
 * again, which whoever changes this asks for. 1 when they changed, 0 when
 * they are the ones there were, and -1 when there is no memory for the new
 * ones, which leaves the old in place: whoever asked asks again. */
int podcache_keep_first(podcache *pc, const char *key);


/* The pods scheduled to one node, as a chain walked through next_by_node.
 * nullptr when the node has none, or when this cache does not track nodes. */
const pod_entry *podcache_node_first(const podcache *pc, const char *node);

/* Which node a pod IP belongs to, or nullptr if no pod holds that address. This
 * is how a subscriber's node is established from its connection rather than
 * from anything it claims alone. Several pods can hold one address for a
 * while -- one on a node that went down holds it until the object is
 * deleted, and a network whose addresses are the cluster's rather than each
 * node's gives it to a pod elsewhere meanwhile -- and when one of them is on
 * `named`, the node the subscriber says it is on, that is the answer; when
 * none is, or nothing is named, the first one's node. */
const char *podcache_node_of_ip(const podcache *pc, const char *ip, const char *named);

/* Walks a "key\0value\0" blob. Call with *left set to the pair count; returns
 * false when there are none remaining. */
bool podcache_blob_next(const char **p, uint32_t *left, const char **key, const char **val);

/* A pod's owner as the apiserver would write its controller reference:
 * `,"ownerReferences":[...]`, and nothing for a pod with none. The resolved
 * owner -- the Deployment, not its ReplicaSet -- which podcache_put reads
 * back as itself; for the control plane's frames and podcache_save. 0, or
 * -1 when the buffer cannot grow. */
[[nodiscard]] int podcache_write_owner(buf *b, const char *owner);

/* What of a pod's status an agent goes by, as the apiserver would write it:
 * `,"status":{...}` with the phase of a pod that has ended, the containers
 * whose instance has terminated, each with its restartCount where that is
 * known, and how the instances ended of which the status says -- the one
 * the count names as `state.terminated`, the one before it as
 * `lastState.terminated`; nothing for a pod with none of these. With
 * `counted_only`, a terminated container whose restartCount is not known is
 * left out: said of every instance, it is not true across a restart. For
 * the control plane's frames and podcache_save. 0, or -1 when the buffer
 * cannot grow. */
[[nodiscard]] int podcache_write_status(buf *b, const pod_entry *e, bool counted_only);

/* Every pod the cache holds, deleted ones kept for their files too, as one
 * apiserver-shaped Pod object a line -- UID, namespace, name, resourceVersion,
 * labels, annotations, owner, and what of its status has ended for good: the
 * phase of a pod that has ended, the containers whose instance has
 * terminated, with its restartCount, and how instances ended
 * (podcache_write_status). What an agent
 * writes down so that a pod deleted while it was not running, or before it
 * had read the last of the pod's files, is still known for them after a
 * restart. */
[[nodiscard]] int podcache_save(const podcache *pc, buf *out);

/* Takes back what podcache_save wrote, before the first snapshot: each pod
 * as a deleted one, kept while its files are read, and a pod again when a
 * snapshot puts it -- at any version, older than the one recalled too. A
 * line that is not a pod, or one already held, is skipped; so is a pod whose
 * files are not on the node any more, as podcache_set_in_use says, which
 * would be let go at once and would take the place of one whose files are.
 * No more are taken than the deleted pods' ceiling. Returns how many were
 * taken. */
uint32_t podcache_recall(podcache *pc, const char *text, size_t len);

/* Visits every pod, in no particular order, deleted ones not among them.
 * Return false to stop early.
 *
 * For the control plane's web interface, which builds the lists an operator
 * picks from -- the namespaces that exist, the label keys in use -- rather
 * than making them type a namespace and find out afterwards that nothing
 * matched. The callback must not mutate the cache. */
typedef bool (*podcache_visit_fn)(void *ud, const pod_entry *e);
void podcache_walk(const podcache *pc, podcache_visit_fn fn, void *ud);

#endif /* LOGAGENT_PODCACHE_H */
