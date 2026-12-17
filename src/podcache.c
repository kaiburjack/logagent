/* podcache.c -- see podcache.h. */
#include "podcache.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "util.h"

/* The byte limit for each blob of a pod. Annotations are user input, and
 * some are large. For example, last-applied-configuration contains the whole
 * manifest. */
static constexpr int PODCACHE_MAX_META_BYTES = 4096;
static constexpr uint64_t NS_A_SECOND = UINT64_C(1000000000);
/* Values up to this length are stored first, because rules test short
 * values. */
static constexpr size_t PODCACHE_SHORT_VALUE = 256;

/* The labels of a namespace, stored once for all of its pods. */
struct pod_ns_labels {
    uint32_t refs;
    uint32_t count;
    char     pairs[]; /* "key\0value\0", like a pod's labels */
};

/* A namespace and its labels. Every pod in the namespace points to the
 * labels. */
typedef struct ns_entry {
    struct ns_entry      *next;
    char                  uid[PODCACHE_UID_MAX];
    char                 *name;
    struct pod_ns_labels *labels; /* never nullptr */
    uint64_t              rv;
    bool                  seen;
} ns_entry;

static void nsl_unref(struct pod_ns_labels *l);

/* A fixed-size table. Beyond PODCACHE_MAX_NAMESPACES, a namespace's labels
 * are unknown. */
static constexpr uint32_t NS_BUCKETS            = 256;
static constexpr uint32_t PODCACHE_MAX_NAMESPACES = 16384;

/* A pod that did not fit in the cache: a hash of its UID and the last
 * version received. The version is checked against a snapshot's watermark,
 * like that of a cached pod. */
typedef struct {
    uint64_t id;
    uint64_t rv;
    bool     seen;
} refused_pod;

struct podcache {
    uint32_t max_labels;
    uint32_t max_pods;
    metric  *m_pods;
    metric  *m_cut; /* labels and annotations that did not fit */
    /* Pods refused because the cache was full. Their lines are sent without
     * labels. */
    metric  *m_refused;
    /* Refused pods that still exist and are still not cached, for the gauge.
     * `refused_more` is set when there were more than the array can track.
     * It stays set until a list shows otherwise. */
    metric      *m_refused_now;
    refused_pod *refused;
    uint32_t     refused_count;
    uint32_t     refused_cap;
    bool         refused_more;
    bool         refused_more_seen;
    metric  *m_let_go_ended;
    metric  *m_let_go_deleted;
    char    *keep_first;
    bool     track_node;
    bool     full_warned; /* the max_pods warning is logged once */

    /* The cluster's namespaces, by name, if this cache receives them. */
    bool       namespaces;
    bool       ns_synced;
    bool       ns_full_warned;
    uint32_t   ns_count;
    ns_entry **ns_buckets; /* NS_BUCKETS of them */

    uint32_t    mask; /* buckets - 1; buckets is a power of two */
    pod_entry **buckets;
    /* The same entries by namespace/name, and mirror pods by manifest hash,
     * including kept deleted ones. A static pod's log directory is named by
     * the hash, not by the mirror pod's UID. */
    pod_entry **name_buckets;
    pod_entry **mirror_buckets;
    /* The same entries by node and by pod IP, for a control plane. nullptr
     * otherwise. */
    pod_entry **node_buckets;
    pod_entry **ip_buckets;

    uint32_t pod_count;
    uint32_t generation;
    bool     synced;
    bool recalled_known; /* see podcache_know_recalled */

    podcache_observer_fn observer;
    void                *observer_ud;

    /* Deleted pods that are kept for their files. See podcache_set_in_use. */
    podcache_in_use_fn in_use;
    void              *in_use_ud;
    uint32_t           deleted_count;
    uint32_t           deleted_seq;
    bool               deleted_full_warned;

    /* Set when the cache may hold a pod that has ended but is not deleted.
     * Set on put, and cleared when a search finds no such pod. */
    bool maybe_ended;
};

/* ---------------------------------------------------------------- hashes -- */

static uint32_t fnv(const char *s)
{
    uint32_t h = 2166136261u;
    for (const char *p = s; p && *p; p++) {
        h ^= (unsigned char)*p;
        h *= 16777619u;
    }
    return h;
}

static uint32_t hash_name(const char *ns, const char *name)
{
    uint32_t h = 2166136261u;
    for (const char *p = ns; p && *p; p++) {
        h ^= (unsigned char)*p;
        h *= 16777619u;
    }
    h ^= (unsigned char)'/';
    h *= 16777619u;
    for (const char *p = name; p && *p; p++) {
        h ^= (unsigned char)*p;
        h *= 16777619u;
    }
    return h;
}

/* ---------------------------------------------------------------- lookup -- */

static pod_entry *cache_find(const podcache *pc, const char *uid)
{
    for (pod_entry *e = pc->buckets[fnv(uid) & pc->mask]; e; e = e->next)
        if (strcmp(e->uid, uid) == 0)
            return e;
    return nullptr;
}

/* The annotation in which a mirror pod stores the hash of its manifest. */
static const char MIRROR_KEY[] = "kubernetes.io/config.mirror";

/* Returns the mirror pod of manifest `hash`. Prefers a live pod, and
 * otherwise returns a kept deleted one. */
static pod_entry *cache_find_mirror(const podcache *pc, const char *hash)
{
    pod_entry *kept = nullptr;
    for (pod_entry *e = pc->mirror_buckets[fnv(hash) & pc->mask]; e; e = e->next_by_mirror) {
        if (strcmp(e->mirror_of, hash) != 0)
            continue;
        if (!e->deleted)
            return e;
        if (!kept)
            kept = e;
    }
    return kept;
}

static void link_mirror(podcache *pc, pod_entry *e)
{
    if (!e->mirror_of[0])
        return;
    uint32_t b            = fnv(e->mirror_of) & pc->mask;
    e->next_by_mirror     = pc->mirror_buckets[b];
    pc->mirror_buckets[b] = e;
}

static void unlink_mirror(podcache *pc, pod_entry *e)
{
    if (!e->mirror_of[0])
        return;
    pod_entry **pp = &pc->mirror_buckets[fnv(e->mirror_of) & pc->mask];
    for (pod_entry *cur = *pp; cur; pp = &cur->next_by_mirror, cur = *pp) {
        if (cur == e) {
            *pp               = e->next_by_mirror;
            e->next_by_mirror = nullptr;
            return;
        }
    }
}

static pod_entry *cache_find_by_name(const podcache *pc, const char *ns, const char *name)
{
    for (pod_entry *e = pc->name_buckets[hash_name(ns, name) & pc->mask]; e; e = e->next_by_name)
        if (e->namespace_ && e->name && strcmp(e->namespace_, ns) == 0 &&
            strcmp(e->name, name) == 0)
            return e;
    return nullptr;
}

/* Returns whether the UID field of a log directory is an apiserver UID
 * (8-4-4-4-12 hex) and not a kubelet manifest hash (32 hex digits, no
 * dashes). */
static bool looks_like_uuid(const char *s)
{
    size_t i = 0;
    for (; s[i]; i++) {
        if (i >= 36)
            return false;
        bool want_dash = (i == 8 || i == 13 || i == 18 || i == 23);
        if (want_dash != (s[i] == '-'))
            return false;
        if (!want_dash && !isxdigit((unsigned char)s[i]))
            return false;
    }
    return i == 36;
}

/* Returns the pod of a log directory. Looks it up by UID first. For static
 * pods, such as the node's control plane, it then looks up the manifest hash
 * that the mirror pod carries, and then the namespace and name. The name
 * lookup returns nullptr if it finds a mirror pod of another manifest. That
 * happens after a manifest was edited, while the old pod's last lines are
 * still read. */
static const pod_entry *pod_lookup(const podcache *pc, const pod_identity *id)
{
    const pod_entry *e = id->pod_uid ? cache_find(pc, id->pod_uid) : nullptr;
    if (e)
        return e;

    /* Do not fall back for a real UID. That pod was most likely just
     * deleted, and the pod that now has its name is a different pod, because
     * a StatefulSet reuses names. */
    if (id->pod_uid && looks_like_uuid(id->pod_uid))
        return nullptr;
    if (id->pod_uid && *id->pod_uid) {
        e = cache_find_mirror(pc, id->pod_uid);
        if (e)
            return e;
    }
    if (!id->namespace_ || !id->pod)
        return nullptr;

    e = cache_find_by_name(pc, id->namespace_, id->pod);
    if (e && e->mirror_of[0] && id->pod_uid && *id->pod_uid)
        return nullptr;
    return e;
}

/* ----------------------------------------------------------------- links -- */

/* One unlink function per chain, because a generic one by field offset
 * needs a cast that -Wcast-align rejects. Each must run before the strings it
 * hashes are freed or replaced. Otherwise a renamed pod would stay linked
 * under its old key. */
static void unlink_by_name(podcache *pc, pod_entry *e)
{
    if (!e->namespace_ || !e->name)
        return;
    pod_entry **pp = &pc->name_buckets[hash_name(e->namespace_, e->name) & pc->mask];
    for (pod_entry *cur = *pp; cur; pp = &cur->next_by_name, cur = *pp) {
        if (cur == e) {
            *pp             = e->next_by_name;
            e->next_by_name = nullptr;
            return;
        }
    }
}

static void unlink_by_node(podcache *pc, pod_entry *e)
{
    if (!pc->node_buckets || !e->node)
        return;
    pod_entry **pp = &pc->node_buckets[fnv(e->node) & pc->mask];
    for (pod_entry *cur = *pp; cur; pp = &cur->next_by_node, cur = *pp) {
        if (cur == e) {
            *pp             = e->next_by_node;
            e->next_by_node = nullptr;
            return;
        }
    }
}

static void unlink_by_ip(podcache *pc, pod_entry *e)
{
    if (!pc->ip_buckets || !e->pod_ip)
        return;
    pod_entry **pp = &pc->ip_buckets[fnv(e->pod_ip) & pc->mask];
    for (pod_entry *cur = *pp; cur; pp = &cur->next_by_ip, cur = *pp) {
        if (cur == e) {
            *pp           = e->next_by_ip;
            e->next_by_ip = nullptr;
            return;
        }
    }
}

static void relink(podcache *pc, pod_entry *e)
{
    if (e->namespace_ && e->name) {
        uint32_t b           = hash_name(e->namespace_, e->name) & pc->mask;
        e->next_by_name      = pc->name_buckets[b];
        pc->name_buckets[b] = e;
    }
    if (pc->node_buckets && e->node) {
        uint32_t b          = fnv(e->node) & pc->mask;
        e->next_by_node     = pc->node_buckets[b];
        pc->node_buckets[b] = e;
    }
    if (pc->ip_buckets && e->pod_ip) {
        uint32_t b        = fnv(e->pod_ip) & pc->mask;
        e->next_by_ip     = pc->ip_buckets[b];
        pc->ip_buckets[b] = e;
    }
}

static void unlink_all(podcache *pc, pod_entry *e)
{
    unlink_by_name(pc, e);
    unlink_by_node(pc, e);
    unlink_by_ip(pc, e);
}

static void entry_free(pod_entry *e)
{
    free(e->owner);
    free(e->namespace_);
    free(e->name);
    free(e->node);
    free(e->pod_ip);
    free(e->labels);
    free(e->annotations);
    free(e->done);
    free(e->ends);
    nsl_unref(e->ns_labels);
    free(e);
}

/* Returns whether the apiserver has another, live mirror pod of the same
 * manifest. */
static bool mirror_succeeded(const podcache *pc, const pod_entry *e)
{
    for (const pod_entry *m = pc->mirror_buckets[fnv(e->mirror_of) & pc->mask]; m;
         m = m->next_by_mirror)
        if (m != e && !m->deleted && strcmp(m->mirror_of, e->mirror_of) == 0)
            return true;
    return false;
}

/* Returns whether the agent still reads a deleted pod's files. For a mirror
 * pod this includes the files under its manifest hash, unless a live mirror
 * pod of that manifest, recreated by the kubelet, now covers them. */
static bool still_read(const podcache *pc, const pod_entry *e)
{
    if (!pc->in_use)
        return false;
    return pc->in_use(pc->in_use_ud, e->namespace_, e->name, e->uid) ||
           (e->mirror_of[0] && !mirror_succeeded(pc, e) &&
            pc->in_use(pc->in_use_ud, e->namespace_, e->name, e->mirror_of));
}

/* Removes a kept pod from the mirror index and frees it. Besides the UID
 * table, the mirror index is the only one that holds a kept pod. */
static void entry_drop(podcache *pc, pod_entry *e)
{
    unlink_mirror(pc, e);
    entry_free(e);
}

/* Handles a pod that the apiserver no longer has. Removes it from the name,
 * node and IP indexes. Then frees it, or keeps it unchanged while its files
 * are read. A kept pod stays in the UID table and the mirror index. `pp` is
 * its link in the by-UID chain. Returns whether it was freed, which
 * increments the generation. */
static bool entry_delete(podcache *pc, pod_entry **pp, pod_entry *e)
{
    bool keep = still_read(pc, e);
    if (!keep)
        *pp = e->next;
    unlink_all(pc, e);
    if (pc->observer)
        pc->observer(pc->observer_ud, PODCACHE_DELETE, e, e->node);
    pc->pod_count--;
    if (keep) {
        e->deleted     = true;
        e->deleted_seq = ++pc->deleted_seq;
        pc->deleted_count++;
        return false;
    }
    entry_drop(pc, e);
    pc->generation++;
    return true;
}

/* Releases deleted pods whose files are no longer read. Then, while more
 * than max_pods deleted pods remain, releases the one deleted longest ago.
 * The rest of its files is read without labels. */
static void reap_deleted(podcache *pc)
{
    if (!pc->deleted_count)
        return;
    for (uint32_t i = 0; i <= pc->mask; i++) {
        pod_entry **pp = &pc->buckets[i];
        for (pod_entry *e = *pp; e;) {
            pod_entry *next = e->next;
            if (e->deleted && !still_read(pc, e)) {
                *pp = next;
                entry_drop(pc, e);
                pc->deleted_count--;
                pc->generation++;
            } else {
                pp = &e->next;
            }
            e = next;
        }
    }
    while (pc->deleted_count > pc->max_pods) {
        pod_entry **oldest = nullptr;
        for (uint32_t i = 0; i <= pc->mask; i++)
            for (pod_entry **pp = &pc->buckets[i]; *pp; pp = &(*pp)->next)
                if ((*pp)->deleted && (!oldest || (*pp)->deleted_seq < (*oldest)->deleted_seq))
                    oldest = pp;
        if (!oldest)
            break;
        if (!pc->deleted_full_warned) {
            pc->deleted_full_warned = true;
            log_warn("pod cache: more than %u deleted pods whose files are still read; the "
                     "longest deleted are let go, and the rest of their files is read without "
                     "their labels",
                     pc->max_pods);
        }
        metric_inc(pc->m_let_go_deleted);
        pod_entry *e = *oldest;
        *oldest      = e->next;
        entry_drop(pc, e);
        pc->deleted_count--;
        pc->generation++;
    }
}

/* ------------------------------------------------------------------ blobs -- */

/* Looks up one key in a "key\0value\0" blob. */
static const char *blob_get(const char *blob, uint32_t count, const char *key)
{
    const char *p = blob;
    for (uint32_t i = 0; blob && i < count; i++) {
        const char *k_ = p;
        p += strlen(p) + 1;
        const char *v = p;
        p += strlen(p) + 1;
        if (strcmp(k_, key) == 0)
            return v;
    }
    return nullptr;
}

bool podcache_blob_next(const char **p, uint32_t *left, const char **key, const char **val)
{
    if (!*p || *left == 0)
        return false;
    *key = *p;
    *p += strlen(*p) + 1;
    *val = *p;
    *p += strlen(*p) + 1;
    (*left)--;
    return true;
}

/* Returns whether two blobs hold the same pairs in the same order. Both
 * follow the object's member order, so the order is stable. */
static bool blob_same(const char *a, uint32_t ac, const char *b, uint32_t bc)
{
    if (ac != bc)
        return false;
    if (!a || !b)
        return a == b;
    for (uint32_t i = 0; i < ac * 2; i++) { /* keys and values alternately */
        if (strcmp(a, b) != 0)
            return false;
        a += strlen(a) + 1;
        b += strlen(b) + 1;
    }
    return true;
}

/* Creates a namespace's labels from a blob and frees the blob. Returns
 * nullptr when out of memory. */
static struct pod_ns_labels *nsl_new(char *blob, uint32_t count)
{
    const char *end = blob;
    for (uint32_t i = 0; blob && i < count * 2; i++)
        end += strlen(end) + 1;
    size_t                len = blob ? (size_t)(end - blob) : 0;
    struct pod_ns_labels *l   = malloc(sizeof(*l) + len + 1);
    if (l) {
        l->refs  = 1;
        l->count = blob ? count : 0;
        if (len)
            memcpy(l->pairs, blob, len);
        l->pairs[len] = '\0';
    }
    free(blob);
    return l;
}

static struct pod_ns_labels *nsl_ref(struct pod_ns_labels *l)
{
    if (l)
        l->refs++;
    return l;
}

static void nsl_unref(struct pod_ns_labels *l)
{
    if (l && --l->refs == 0)
        free(l);
}

/* Returns whether two label sets are equal. nullptr means unknown and is
 * equal only to nullptr. */
static bool nsl_same(const struct pod_ns_labels *a, const struct pod_ns_labels *b)
{
    if (a == b)
        return true;
    return a && b && a->count == b->count &&
           (a->count == 0 || blob_same(a->pairs, a->count, b->pairs, b->count));
}

/* Appends one pair to the blob. Returns 1 if stored, 0 if it does not fit,
 * and -1 when out of memory. */
static int store_pair(buf *b, const json_member *m)
{
    /* Cut at an embedded NUL (a decoded \u0000), because the blob is read
     * with strlen. */
    size_t      klen = m->key_len, vlen = m->value->u.str.len;
    const char *knul = memchr(m->key, '\0', klen);
    const char *vnul = memchr(m->value->u.str.s, '\0', vlen);
    if (knul)
        klen = (size_t)(knul - m->key);
    if (vnul)
        vlen = (size_t)(vnul - m->value->u.str.s);
    /* Skip a pair that does not fit and continue. Annotations arrive
     * sorted, so one large value early in the list
     * (last-applied-configuration) would otherwise push out every later one,
     * including the sink override. */
    if (b->len + klen + vlen + 2 > PODCACHE_MAX_META_BYTES)
        return 0;
    if (buf_append(b, m->key, klen) != 0 || buf_append(b, "", 1) != 0 ||
        buf_append(b, m->value->u.str.s, vlen) != 0 || buf_append(b, "", 1) != 0)
        return -1;
    return 1;
}

/* Returns whether `key` is one of the lines of `list`. */
static bool is_a_line_of(const char *list, const char *key, size_t klen)
{
    for (const char *p = list; *p;) {
        const char *nl = strchr(p, '\n');
        size_t      n  = nl ? (size_t)(nl - p) : strlen(p);
        if (n == klen && memcmp(p, key, klen) == 0)
            return true;
        p += n + (nl ? 1 : 0);
    }
    return false;
}

/* The order in which pairs are stored when not all of them fit. See
 * flatten. */
enum { THE_FIRST, THE_SHORT, THE_REST, PASSES };
/* A member that is not a string belongs to no pass. */
static constexpr uint8_t NOT_A_PAIR = PASSES;

/* The number of pairs whose pass is computed once and stored. Nearly every
 * object has fewer pairs. */
static constexpr uint32_t FLATTEN_CLASSED = 64;

static uint8_t pass_of(const json_member *m, const char *first, size_t first_len)
{
    if (!m->value || m->value->kind != JSON_STRING)
        return NOT_A_PAIR;
    if (first_len && is_a_line_of(first, m->key, m->key_len))
        return THE_FIRST;
    return m->value->u.str.len <= PODCACHE_SHORT_VALUE ? THE_SHORT : THE_REST;
}

/* Flattens a JSON object of strings into "key\0value\0...", within the count
 * and byte limits. Returns nullptr if there is nothing to store. When out of
 * memory, sets `oom` and returns nullptr. When not all pairs fit, the keys in
 * `first` (one per line) go first, then short values, then the rest. In
 * plain key order, early annotations could push out the one that names the
 * pod's sinks. `cut` counts the pairs left out. */
static char *flatten(const json_value *obj, uint32_t max_count, const char *first,
                     uint32_t *out_count, uint32_t *cut, bool *oom)
{
    *out_count = 0;
    if (!obj || obj->kind != JSON_OBJECT || obj->u.obj.count == 0)
        return nullptr;

    size_t   first_len = first ? strlen(first) : 0;
    uint8_t  passes[FLATTEN_CLASSED];
    uint32_t classed = 0;
    for (const json_member *m = obj->u.obj.first; m && classed < FLATTEN_CLASSED; m = m->next)
        passes[classed++] = pass_of(m, first, first_len);

    buf b = BUF_INIT;
    for (int pass = first_len ? THE_FIRST : THE_SHORT; pass < PASSES; pass++) {
        uint32_t i = 0;
        for (const json_member *m = obj->u.obj.first; m; m = m->next, i++) {
            if (pass != (i < classed ? passes[i] : pass_of(m, first, first_len)))
                continue;
            int stored = *out_count < max_count ? store_pair(&b, m) : 0;
            if (stored < 0) {
                buf_free(&b);
                *out_count = 0;
                *oom       = true;
                return nullptr;
            }
            if (stored)
                (*out_count)++;
            else
                (*cut)++;
        }
    }

    if (*out_count == 0) {
        buf_free(&b);
        return nullptr;
    }
    return b.p; /* the caller owns the blob */
}

/* The ended instances in one container's status. `state` and
 * `restartCount` describe the latest instance, and `lastState` the one
 * before. The exception is a container that waits to restart. The kubelet
 * then moves the latest instance's `state.terminated` to `lastState`. This
 * case is detected because `lastState` then has the same `containerID` as the
 * status. A container that the runtime lost (a reboot wiped its state) waits
 * with no containerID, and its `lastState` could be either instance. */
typedef struct {
    bool              done;    /* the instance of the restart count ended */
    bool              counted; /* the status has a restart count */
    /* The end of neither instance is known, because the runtime lost the
     * container. */
    bool              unsure;
    uint64_t          count;
    const json_value *cur;  /* how that instance ended, or nullptr */
    const json_value *prev; /* how the one before it ended, or nullptr */
} status_ends;

static void status_ends_of(const json_value *item, status_ends *out)
{
    *out = (status_ends){ 0 };
    const json_value *rc = json_object_get(item, "restartCount");
    if (rc && rc->kind == JSON_NUMBER && rc->u.num.is_int && rc->u.num.i >= 0) {
        out->counted = true;
        out->count   = (uint64_t)rc->u.num.i;
    }
    const json_value *st = json_object_get(json_object_get(item, "state"), "terminated");
    const json_value *ls = json_object_get(json_object_get(item, "lastState"), "terminated");
    if (st) {
        out->done = true;
        out->cur  = st;
        out->prev = ls;
        return;
    }
    if (!ls)
        return;
    jstr id  = jstr_of(json_object_get(item, "containerID"));
    jstr was = jstr_of(json_object_get(ls, "containerID"));
    if (id.s && id.len && was.s && was.len == id.len && memcmp(id.s, was.s, id.len) == 0) {
        out->done = true;
        out->cur  = ls;
    } else if (!(id.s && id.len) && json_object_get(json_object_get(item, "state"), "waiting")) {
        out->unsure = true;
    } else {
        out->prev = ls;
    }
}

/* Converts a status's `terminated` object to the stored form. Returns false
 * if it has no exit code or no time. */
static bool termination_of(const json_value *t, pod_termination *out)
{
    if (!t || t->kind != JSON_OBJECT)
        return false;
    const json_value *code = json_object_get(t, "exitCode");
    jstr              at   = jstr_of(json_object_get(t, "finishedAt"));
    uint64_t          ns;
    if (!code || code->kind != JSON_NUMBER || !code->u.num.is_int || code->u.num.i < INT32_MIN ||
        code->u.num.i > INT32_MAX)
        return false;
    /* Go's zero time, 0001-01-01T00:00:00Z, means that no time is set. */
    if (!at.s || at.len < 20 || memcmp(at.s, "1970", 4) < 0 ||
        !rfc3339_parse(at.s, at.len, &ns) || ns < NS_A_SECOND)
        return false;
    *out = (pod_termination){ .exit_code  = (int32_t)code->u.num.i,
                              .finished_s = ns / NS_A_SECOND };
    const json_value *sig = json_object_get(t, "signal");
    if (sig && sig->kind == JSON_NUMBER && sig->u.num.is_int && sig->u.num.i > 0 &&
        sig->u.num.i <= INT32_MAX)
        out->signal = (int32_t)sig->u.num.i;
    /* Turned into a single word, because it is written into a record. */
    jstr why = jstr_of(json_object_get(t, "reason"));
    for (size_t i = 0; why.s && i < why.len && i + 1 < sizeof(out->reason); i++) {
        unsigned char c = (unsigned char)why.s[i];
        out->reason[i]  = isalnum(c) || c == '.' || c == '-' ? (char)c : '_';
    }
    return true;
}

/* Converts an end to the value of its pair, and back. */
static int end_put(char *out, size_t cap, uint64_t instance, const pod_termination *t)
{
    return snprintf(out, cap, "%llu %d %d %llu %s", (unsigned long long)instance,
                    (int)t->exit_code, (int)t->signal, (unsigned long long)t->finished_s,
                    t->reason);
}

static bool end_get(const char *v, uint64_t *instance, pod_termination *t)
{
    unsigned long long inst, at;
    int                code, sig, used = 0;
    if (sscanf(v, "%llu %d %d %llu %n", &inst, &code, &sig, &at, &used) != 4 || !used)
        return false;
    *instance = inst;
    *t        = (pod_termination){ .exit_code = code, .signal = sig, .finished_s = at };
    str_copy(t->reason, sizeof(t->reason), v + used);
    return true;
}

/* Appends one pair for `name` to the blob of ends. Returns false when out of
 * memory. A pair that does not fit is left out, and the function returns
 * true. */
static bool end_add(buf *b, jstr name, const char *v, size_t vlen, uint32_t max_count,
                    uint32_t *count)
{
    if (*count >= max_count || b->len + name.len + vlen + 2 > PODCACHE_MAX_META_BYTES)
        return true;
    if (buf_append(b, name.s, name.len) != 0 || buf_append(b, "", 1) != 0 ||
        buf_append(b, v, vlen + 1) != 0)
        return false;
    (*count)++;
    return true;
}

/* Returns how the pod's container instances ended, as one pair per instance
 * that a status reports (status_ends_of). Each pair is the container name and
 * end_put's value. Where a status is unsure, the pairs are copied from
 * `held`, the cached entry of the pod. */
static char *flatten_ends(const json_value *pod, const pod_entry *held, uint32_t max_count,
                          uint32_t *out_count, bool *oom)
{
    static const char *const LISTS[] = { "initContainerStatuses", "containerStatuses",
                                         "ephemeralContainerStatuses" };
    *out_count = 0;
    const json_value *status = json_object_get(pod, "status");
    if (!status)
        return nullptr;

    buf b = BUF_INIT;
    for (size_t l = 0; l < _Countof(LISTS); l++) {
        const json_value *arr = json_object_get(status, LISTS[l]);
        if (!arr || arr->kind != JSON_ARRAY)
            continue;
        for (uint32_t i = 0; i < arr->u.arr.count; i++) {
            const json_value *item = arr->u.arr.items[i];
            jstr              nm   = jstr_of(json_object_get(item, "name"));
            status_ends       se;
            status_ends_of(item, &se);
            if (!nm.s || nm.len == 0)
                continue;
            bool ok = true;
            if (se.unsure) {
                const char *p    = held ? held->ends : nullptr, *k, *v;
                uint32_t    left = held ? held->end_count : 0;
                while (ok && podcache_blob_next(&p, &left, &k, &v))
                    if (strlen(k) == nm.len && memcmp(k, nm.s, nm.len) == 0)
                        ok = end_add(&b, nm, v, strlen(v), max_count, out_count);
            }
            const json_value *said[2] = { se.cur, se.count ? se.prev : nullptr };
            for (int k = 0; ok && k < 2 && se.counted && !se.unsure; k++) {
                pod_termination t;
                char            v[128];
                if (!termination_of(said[k], &t))
                    continue;
                int vlen = end_put(v, sizeof(v), se.count - (uint64_t)k, &t);
                if (vlen >= 0 && (size_t)vlen < sizeof(v))
                    ok = end_add(&b, nm, v, (size_t)vlen, max_count, out_count);
            }
            if (!ok) {
                buf_free(&b);
                *out_count = 0;
                *oom       = true;
                return nullptr;
            }
        }
    }
    if (*out_count == 0) {
        buf_free(&b);
        return nullptr;
    }
    return b.p;
}

/* Returns the entry names in the lists of `parent`, as a blob with empty
 * values. With `terminated`, returns only entries whose instance terminated
 * (status_ends_of), with their restartCount as the value
 * (pod_meta.finished). */
static char *flatten_list_names(const json_value *parent, const char *const *lists, size_t nlists,
                                bool terminated, uint32_t max_count, uint32_t *out_count,
                                bool *oom)
{
    *out_count = 0;
    if (!parent)
        return nullptr;

    buf b = BUF_INIT;
    for (size_t l = 0; l < nlists; l++) {
        const json_value *arr = json_object_get(parent, lists[l]);
        if (!arr || arr->kind != JSON_ARRAY)
            continue;
        for (uint32_t i = 0; i < arr->u.arr.count; i++) {
            if (*out_count >= max_count)
                break;
            const json_value *item = arr->u.arr.items[i];
            status_ends       se   = { 0 };
            if (terminated)
                status_ends_of(item, &se);
            if (terminated && !se.done)
                continue;
            jstr nm = jstr_of(json_object_get(item, "name"));
            if (!nm.s || nm.len == 0)
                continue;
            char count[24] = "";
            if (se.counted)
                snprintf(count, sizeof(count), "%llu", (unsigned long long)se.count);
            size_t clen = strlen(count);
            if (b.len + nm.len + clen + 2 > PODCACHE_MAX_META_BYTES)
                break;
            if (buf_append(&b, nm.s, nm.len) != 0 || buf_append(&b, "", 1) != 0 ||
                buf_append(&b, count, clen + 1) != 0) {
                buf_free(&b);
                *out_count = 0;
                *oom       = true;
                return nullptr;
            }
            (*out_count)++;
        }
    }

    if (*out_count == 0) {
        buf_free(&b);
        return nullptr;
    }
    return b.p;
}

/* Returns the containers whose instance has terminated: a finished init
 * container, or any container between an exit and its next start. The
 * instance's file gets no more lines. The next instance writes its own file. */
static char *flatten_terminated(const json_value *pod, uint32_t max_count, uint32_t *out_count,
                                bool *oom)
{
    static const char *const LISTS[] = { "initContainerStatuses", "containerStatuses",
                                         "ephemeralContainerStatuses" };
    return flatten_list_names(json_object_get(pod, "status"), LISTS, _Countof(LISTS), true,
                              max_count, out_count, oom);
}

/* --------------------------------------------------------------- mutation -- */

static uint64_t rv_of(const json_value *meta)
{
    char s[24];
    if (!jstr_copy(s, sizeof(s), jstr_of(json_object_get(meta, "resourceVersion"))))
        return 0;
    for (const char *p = s; *p; p++)
        if (!isdigit((unsigned char)*p))
            return 0; /* not a number, so no ordering check */
    return strtoull(s, nullptr, 10);
}

/* Makes room by removing an ended pod. Returns whether one was found. */
static bool evict_ended(podcache *pc)
{
    if (!pc->maybe_ended)
        return false;
    for (uint32_t i = 0; i <= pc->mask; i++)
        for (pod_entry **pp = &pc->buckets[i]; *pp; pp = &(*pp)->next)
            if ((*pp)->ended && !(*pp)->deleted) {
                entry_delete(pc, pp, *pp);
                metric_inc(pc->m_let_go_ended);
                return true;
            }
    pc->maybe_ended = false;
    return false;
}

/* The longest "Kind/name" that is stored. A name is at most 253 bytes. */
static constexpr size_t OWNER_MAX = 320;

/* Returns the length of `name` without a trailing `-<hash>`, or 0 if it has
 * none. */
static size_t cut_hash(jstr name, jstr hash)
{
    if (!hash.s || !hash.len || name.len < hash.len + 2)
        return 0;
    size_t at = name.len - hash.len;
    if (name.s[at - 1] != '-' || memcmp(name.s + at, hash.s, hash.len) != 0)
        return 0;
    return at - 1;
}

/* Returns the pod's workload as "Kind/name", from the owner reference marked
 * as controller, or nullptr if there is none. The ReplicaSet of a Deployment
 * or Argo Rollout is named `<workload>-<hash>`, and the pod has the hash in
 * pod-template-hash or rollouts-pod-template-hash. Removing the hash gives
 * the workload's name without another request. Any other owner is used as it
 * is. */
static char *owner_of(const json_value *meta, bool *oom)
{
    const json_value *refs = json_object_get(meta, "ownerReferences");
    if (!refs || refs->kind != JSON_ARRAY)
        return nullptr;
    const json_value *ctl = nullptr;
    for (uint32_t i = 0; i < refs->u.arr.count && !ctl; i++) {
        const json_value *c = json_object_get(refs->u.arr.items[i], "controller");
        if (c && c->kind == JSON_BOOL && c->u.b)
            ctl = refs->u.arr.items[i];
    }
    jstr kind = jstr_of(json_object_get(ctl, "kind"));
    jstr name = jstr_of(json_object_get(ctl, "name"));
    if (!kind.len || !name.len || kind.len + name.len + 2 > OWNER_MAX ||
        memchr(kind.s, '\0', kind.len) || memchr(name.s, '\0', name.len) ||
        memchr(kind.s, '/', kind.len))
        return nullptr;

    if (JSTR_IS(kind, "ReplicaSet") &&
        JSTR_IS(jstr_of(json_object_get(ctl, "apiVersion")), "apps/v1")) {
        const json_value *labels = json_object_get(meta, "labels");
        size_t            cut;
        if ((cut = cut_hash(name, jstr_of(json_object_get(labels, "pod-template-hash"))))) {
            kind = (jstr){ "Deployment", sizeof("Deployment") - 1 };
            name.len = cut;
        } else if ((cut = cut_hash(name, jstr_of(json_object_get(
                                              labels, "rollouts-pod-template-hash"))))) {
            kind = (jstr){ "Rollout", sizeof("Rollout") - 1 };
            name.len = cut;
        }
    }

    char *out = malloc(kind.len + name.len + 2);
    if (!out) {
        *oom = true;
        return nullptr;
    }
    memcpy(out, kind.s, kind.len);
    out[kind.len] = '/';
    memcpy(out + kind.len + 1, name.s, name.len);
    out[kind.len + 1 + name.len] = '\0';
    return out;
}

static bool str_same(const char *a, const char *b)
{
    return a == b || (a && b && strcmp(a, b) == 0);
}

/* ------------------------------------------------------------ namespaces -- */

static uint32_t fnv_n(const char *s, size_t len)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        h ^= (unsigned char)s[i];
        h *= 16777619u;
    }
    return h;
}

static ns_entry *ns_find(const podcache *pc, const char *name, size_t len)
{
    if (!pc->ns_buckets || !name)
        return nullptr;
    for (ns_entry *n = pc->ns_buckets[fnv_n(name, len) & (NS_BUCKETS - 1)]; n; n = n->next)
        if (strlen(n->name) == len && memcmp(n->name, name, len) == 0)
            return n;
    return nullptr;
}

static void ns_free(ns_entry *n)
{
    free(n->name);
    nsl_unref(n->labels);
    free(n);
}

/* Points a pod, including a kept deleted one, to its namespace's labels. If
 * the pod already had the same pairs (from the saved state), nothing else
 * changes. Otherwise the generation is incremented, and the observer is
 * called for a live pod. */
static void ns_stamp_pod(podcache *pc, pod_entry *e, const ns_entry *n)
{
    if (e->ns_labels == n->labels)
        return;
    bool same = nsl_same(e->ns_labels, n->labels);
    nsl_unref(e->ns_labels);
    e->ns_labels = nsl_ref(n->labels);
    if (same)
        return;
    e->changed = ++pc->generation;
    if (pc->observer && !e->deleted)
        pc->observer(pc->observer_ud, PODCACHE_UPSERT, e, e->node);
}

/* Applies a namespace's labels to all of its cached pods. This walks the
 * whole cache, but it is rare. */
static void ns_stamp(podcache *pc, const ns_entry *n)
{
    for (uint32_t i = 0; i <= pc->mask; i++)
        for (pod_entry *e = pc->buckets[i]; e; e = e->next)
            if (e->namespace_ && strcmp(e->namespace_, n->name) == 0)
                ns_stamp_pod(pc, e, n);
}

/* Gives every pod its namespace's labels, after the first complete list. */
static void ns_stamp_all(podcache *pc)
{
    for (uint32_t i = 0; i <= pc->mask; i++) {
        for (pod_entry *e = pc->buckets[i]; e; e = e->next) {
            const ns_entry *n =
                e->namespace_ ? ns_find(pc, e->namespace_, strlen(e->namespace_)) : nullptr;
            if (n)
                ns_stamp_pod(pc, e, n);
        }
    }
}

void podcache_namespace_mark_unseen(podcache *pc)
{
    for (uint32_t i = 0; pc->ns_buckets && i < NS_BUCKETS; i++)
        for (ns_entry *n = pc->ns_buckets[i]; n; n = n->next)
            n->seen = false;
}

bool podcache_namespace_put(podcache *pc, const json_value *ns)
{
    const json_value *meta = json_object_get(ns, "metadata");
    jstr              name = jstr_of(json_object_get(meta, "name"));
    char              uid[PODCACHE_UID_MAX];
    if (!pc->ns_buckets || !name.s || !name.len ||
        !jstr_copy(uid, sizeof(uid), jstr_of(json_object_get(meta, "uid"))))
        return false;

    uint32_t  count = 0, cut = 0;
    bool      oom   = false;
    char     *blob  = flatten(json_object_get(meta, "labels"), pc->max_labels, pc->keep_first,
                              &count, &cut, &oom);
    uint64_t  rv    = rv_of(meta);
    ns_entry *n     = ns_find(pc, name.s, name.len);
    /* Out of memory does not mean "no labels". Keep the old labels, and mark
     * the entry seen so that the list's sweep keeps it. */
    if (oom) {
        if (n)
            n->seen = true;
        return false;
    }
    if (n && n->labels->count == count &&
        (count == 0 || blob_same(blob, count, n->labels->pairs, count))) {
        /* No stored data changed. A namespace that was recreated with the
         * same labels only gets the new UID. */
        free(blob);
        str_copy(n->uid, sizeof(n->uid), uid);
        if (rv)
            n->rv = rv;
        n->seen = true;
        return true;
    }
    if (!n && pc->ns_count >= PODCACHE_MAX_NAMESPACES) {
        if (!pc->ns_full_warned) {
            pc->ns_full_warned = true;
            log_warn("pod cache: %u namespaces, which is all that are kept; the labels of "
                     "the namespaces past them are unknown",
                     PODCACHE_MAX_NAMESPACES);
        }
        free(blob);
        return false;
    }
    struct pod_ns_labels *labels = nsl_new(blob, count);
    if (!labels) {
        if (n)
            n->seen = true;
        return false;
    }
    if (!n) {
        n = calloc(1, sizeof(*n));
        if (n)
            n->name = jstr_dup(name);
        if (!n || !n->name) {
            free(n);
            nsl_unref(labels);
            return false;
        }
        ns_entry **head = &pc->ns_buckets[fnv_n(name.s, name.len) & (NS_BUCKETS - 1)];
        n->next         = *head;
        *head           = n;
        pc->ns_count++;
    } else {
        nsl_unref(n->labels);
    }
    if (cut)
        log_warn("namespace %s: %u label(s) do not fit in what is kept of a namespace (%u "
                 "entries, %d bytes) and were left out; a rule that names one of them will "
                 "not match",
                 n->name, cut, pc->max_labels, PODCACHE_MAX_META_BYTES);
    str_copy(n->uid, sizeof(n->uid), uid);
    n->labels = labels;
    n->rv     = rv;
    n->seen   = true;
    /* Before the first complete list, podcache_namespace_set_synced applies
     * the labels to all pods at once. */
    if (pc->ns_synced)
        ns_stamp(pc, n);
    return true;
}

static void ns_unlink(podcache *pc, ns_entry **pp, ns_entry *n)
{
    *pp = n->next;
    ns_free(n);
    pc->ns_count--;
}

void podcache_namespace_remove(podcache *pc, const char *uid)
{
    for (uint32_t i = 0; pc->ns_buckets && i < NS_BUCKETS; i++)
        for (ns_entry **pp = &pc->ns_buckets[i]; *pp; pp = &(*pp)->next)
            if (strcmp((*pp)->uid, uid) == 0) {
                ns_unlink(pc, pp, *pp);
                return;
            }
}

void podcache_namespace_sweep(podcache *pc, uint64_t below)
{
    for (uint32_t i = 0; pc->ns_buckets && i < NS_BUCKETS; i++) {
        for (ns_entry **pp = &pc->ns_buckets[i]; *pp;) {
            ns_entry *n = *pp;
            /* As for a pod, a namespace newer than the list is kept. */
            if (!n->seen && n->rv && n->rv >= below)
                n->seen = true;
            if (!n->seen)
                ns_unlink(pc, pp, n);
            else
                pp = &n->next;
        }
    }
}

bool podcache_namespace_synced(const podcache *pc)
{
    return !pc->namespaces || pc->ns_synced;
}

void podcache_namespace_set_synced(podcache *pc)
{
    if (pc->ns_synced || !pc->namespaces)
        return;
    pc->ns_synced = true;
    ns_stamp_all(pc);
}

uint32_t podcache_namespace_count(const podcache *pc)
{
    return pc->ns_count;
}

static void refused_said(podcache *pc)
{
    metric_set(pc->m_refused_now, pc->refused_count + (pc->refused_more ? 1u : 0u));
}

/* Records a refused pod, unless it is already recorded. */
static void refused_note(podcache *pc, const char *uid, uint64_t rv)
{
    uint64_t id = fnv1a64(uid, strlen(uid));
    for (uint32_t i = 0; i < pc->refused_count; i++) {
        if (pc->refused[i].id == id) {
            pc->refused[i].seen = true;
            pc->refused[i].rv   = rv;
            return;
        }
    }
    if (pc->refused_count == pc->refused_cap) {
        uint32_t     cap  = pc->refused_cap ? pc->refused_cap * 2 : 16;
        refused_pod *more = cap <= PODCACHE_REFUSED_NOTED
                                ? realloc(pc->refused, cap * sizeof(*more))
                                : nullptr;
        if (!more) {
            pc->refused_more = pc->refused_more_seen = true;
            refused_said(pc);
            return;
        }
        pc->refused     = more;
        pc->refused_cap = cap;
    }
    pc->refused[pc->refused_count++] = (refused_pod){ .id = id, .rv = rv, .seen = true };
    refused_said(pc);
}

/* Removes a pod from the refused list, because it is now cached or gone. */
static void refused_forget(podcache *pc, const char *uid)
{
    if (!pc->refused_count)
        return;
    uint64_t id = fnv1a64(uid, strlen(uid));
    for (uint32_t i = 0; i < pc->refused_count; i++) {
        if (pc->refused[i].id == id) {
            pc->refused[i] = pc->refused[--pc->refused_count];
            refused_said(pc);
            return;
        }
    }
}

bool podcache_put(podcache *pc, const json_value *pod)
{
    const json_value *meta = json_object_get(pod, "metadata");
    if (!meta)
        return false;

    /* From here on the UID is a bounded C string, the key of the by-UID
     * table. */
    char uid[PODCACHE_UID_MAX];
    if (!jstr_copy(uid, sizeof(uid), jstr_of(json_object_get(meta, "uid"))))
        return false;

    pod_entry *e  = cache_find(pc, uid);
    uint64_t   rv = rv_of(meta);

    /* The update is older than the cached entry, for example from a lagging
     * replica. Ignore it, but the pod exists, so mark it seen for the sweep.
     * A recalled pod becomes live again if there is room. A pod whose
     * deletion was received does not. */
    if (e && rv && e->rv && rv < e->rv) {
        e->seen = true;
        if (e->deleted && e->recalled && pc->pod_count < pc->max_pods) {
            e->deleted  = false;
            e->recalled = false;
            pc->deleted_count--;
            pc->pod_count++;
            relink(pc, e);
            e->changed = ++pc->generation;
            metric_set(pc->m_pods, pc->pod_count);
            if (pc->observer)
                pc->observer(pc->observer_ud, PODCACHE_UPSERT, e, e->node);
            refused_forget(pc, uid);
        }
        return true;
    }

    /* Ended pods stay in the apiserver until they are deleted. The pod of a
     * finished Job can stay for days. When the cache is full, a live pod
     * replaces an ended one, which is removed as if deleted. An ended pod is
     * refused when the cache is full. */
    jstr    phase = jstr_of(json_object_get(json_object_get(pod, "status"), "phase"));
    pod_end ended = JSTR_IS(phase, "Succeeded") ? POD_SUCCEEDED
                    : JSTR_IS(phase, "Failed")  ? POD_FAILED
                                                : POD_NOT_ENDED;

    if ((!e || e->deleted) && pc->pod_count >= pc->max_pods && (ended || !evict_ended(pc))) {
        /* Refuse the pod instead of growing the cache, and log a warning,
         * because no filter or route can see a refused pod's labels. */
        if (!pc->full_warned) {
            pc->full_warned = true;
            log_warn("pod cache: %u pods, which is the ceiling (enrich.kubernetes.max_pods); "
                     "pods past it are not tracked and their labels are unknown",
                     pc->max_pods);
        }
        metric_inc(pc->m_refused);
        refused_note(pc, uid, rv);
        return false;
    }

    jstr ns   = jstr_of(json_object_get(meta, "namespace"));
    jstr nm   = jstr_of(json_object_get(meta, "name"));
    jstr node = { nullptr, 0 };
    jstr ip   = { nullptr, 0 };
    if (pc->track_node) {
        const json_value *status = json_object_get(pod, "status");
        node = jstr_of(json_object_get(json_object_get(pod, "spec"), "nodeName"));
        ip   = jstr_of(json_object_get(status, "podIP"));
        /* An ended pod keeps its IP in its status while the network gives
         * the IP to another pod. So keep ended pods out of the IP index. */
        if (ended)
            ip = (jstr){ nullptr, 0 };
    }

    uint32_t label_count = 0, ann_count = 0, done_count = 0, cut = 0;
    bool     oom    = false;
    char    *new_ns = nullptr, *new_name = nullptr, *new_node = nullptr, *new_ip = nullptr;
    char    *labels = flatten(json_object_get(meta, "labels"), pc->max_labels, pc->keep_first,
                              &label_count, &cut, &oom);
    char    *anns   = flatten(json_object_get(meta, "annotations"), pc->max_labels,
                              pc->keep_first, &ann_count, &cut, &oom);
    char    *done   = flatten_terminated(pod, pc->max_labels, &done_count, &oom);
    uint32_t end_count = 0;
    char    *ends   = flatten_ends(pod, e, 2 * pc->max_labels, &end_count, &oom);
    char    *owner  = owner_of(meta, &oom);

    /* Namespace labels come from the namespaces this cache receives, or else
     * from the object's namespaceLabels. Without either, a cache with
     * `namespaces` keeps the entry's old labels until the namespace arrives.
     * Any other cache has no namespace labels. */
    struct pod_ns_labels *nsl      = nullptr;
    bool                  nsl_keep = false;
    const json_value     *nsl_obj  = json_object_get(pod, "namespaceLabels");
    const ns_entry       *nse      = pc->namespaces ? ns_find(pc, ns.s, ns.len) : nullptr;
    if (nse) {
        nsl = nsl_ref(nse->labels);
    } else if (nsl_obj && nsl_obj->kind == JSON_OBJECT) {
        uint32_t said = 0, ns_cut = 0;
        char    *blob = flatten(nsl_obj, pc->max_labels, pc->keep_first, &said, &ns_cut, &oom);
        nsl           = nsl_new(blob, said);
        oom |= !nsl;
    } else if (pc->namespaces && e && jstr_same(ns, e->namespace_)) {
        nsl_keep = true;
    }

    /* Read the mirror hash from the object, not from the stored annotations,
     * because it locates the pod's files. */
    char mirror[PODCACHE_UID_MAX];
    if (!jstr_copy(mirror, sizeof(mirror),
                   jstr_of(json_object_get(json_object_get(meta, "annotations"), MIRROR_KEY))))
        mirror[0] = '\0';

    /* The entry is stored whole or not at all, because out of memory does
     * not mean "the pod has no such label". Keep the old entry, and mark it
     * seen so that the sweep keeps it. */
    if (oom)
        goto no_memory;

    if (e && !e->deleted && e->ended == ended && jstr_same(ns, e->namespace_) &&
        jstr_same(nm, e->name) &&
        jstr_same(node, e->node) && jstr_same(ip, e->pod_ip) &&
        blob_same(labels, label_count, e->labels, e->label_count) &&
        blob_same(anns, ann_count, e->annotations, e->ann_count) &&
        blob_same(done, done_count, e->done, e->done_count) &&
        blob_same(ends, end_count, e->ends, e->end_count) && str_same(owner, e->owner) &&
        (nsl_keep || nsl_same(nsl, e->ns_labels)) && strcmp(mirror, e->mirror_of) == 0) {
        /* No stored data changed. This is the case for most MODIFIED events
         * and for every unchanged pod in a snapshot. Incrementing the
         * generation would make every open file look up its labels, sink
         * override and metric series again. */
        free(labels);
        free(anns);
        free(done);
        free(ends);
        free(owner);
        /* The pairs are the same. Use the namespace's shared copy if one was
         * found. */
        if (!nsl_keep && nsl != e->ns_labels) {
            nsl_unref(e->ns_labels);
            e->ns_labels = nsl;
        } else {
            nsl_unref(nsl);
        }
        if (rv)
            e->rv = rv;
        e->seen = true;
        return true;
    }

    /* Copy the new strings before freeing any part of the entry. */
    new_ns   = jstr_dup(ns);
    new_name = jstr_dup(nm);
    new_node = jstr_dup(node);
    new_ip   = jstr_dup(ip);
    if ((ns.s && !new_ns) || (nm.s && !new_name) || (node.s && !new_node) || (ip.s && !new_ip))
        goto no_memory;

    /* Report cut pairs when the entry is created or changed. A rule that
     * names a cut key does not match, and without the warning the reason
     * would be hidden. */
    if (cut) {
        metric_add(pc->m_cut, cut);
        log_warn("pod %s: %u label(s) or annotation(s) do not fit in what is kept of a pod "
                 "(%u entries, %d bytes) and were left out, the longest first; a rule that "
                 "names one of them will not match",
                 uid, cut, pc->max_labels, PODCACHE_MAX_META_BYTES);
    }

    /* Copy the node, because the entry's node is freed below, before the
     * observer runs. */
    char  prev_node_buf[256];
    char *prev_node = nullptr;
    if (e && e->node) {
        str_copy(prev_node_buf, sizeof(prev_node_buf), e->node);
        prev_node = prev_node_buf;
    }

    if (!e) {
        e = calloc(1, sizeof(*e));
        if (!e)
            goto no_memory;
        str_copy(e->uid, sizeof(e->uid), uid);
        uint32_t b      = fnv(uid) & pc->mask;
        e->next         = pc->buckets[b];
        pc->buckets[b]  = e;
        pc->pod_count++;
    } else {
        /* The pod was deleted and is put again, for example by a replica
         * that missed the deletion. It becomes live again and is relinked
         * below. */
        if (e->deleted) {
            e->deleted  = false;
            e->recalled = false;
            pc->deleted_count--;
            pc->pod_count++;
        }
        /* Unlink before the hashed strings are freed. Otherwise a renamed pod
         * would stay linked under its old key. */
        unlink_all(pc, e);
        free(e->namespace_);
        free(e->name);
        free(e->node);
        free(e->pod_ip);
        free(e->labels);
        free(e->annotations);
        free(e->done);
        free(e->ends);
        free(e->owner);
    }

    e->namespace_      = new_ns;
    e->name            = new_name;
    e->node            = new_node;
    e->pod_ip          = new_ip;
    e->labels          = labels;
    e->label_count     = label_count;
    e->annotations     = anns;
    e->ann_count       = ann_count;
    e->done            = done;
    e->done_count      = done_count;
    e->ends            = ends;
    e->end_count       = end_count;
    e->owner           = owner;
    if (!nsl_keep) {
        nsl_unref(e->ns_labels);
        e->ns_labels = nsl;
    }
    e->rv          = rv;
    e->seen        = true;
    e->ended       = ended;
    pc->maybe_ended |= ended != POD_NOT_ENDED;
    if (strcmp(mirror, e->mirror_of) != 0) {
        unlink_mirror(pc, e);
        str_copy(e->mirror_of, sizeof(e->mirror_of), mirror);
        link_mirror(pc, e);
    }

    relink(pc, e);

    e->changed = ++pc->generation;
    metric_set(pc->m_pods, pc->pod_count);
    if (pc->observer)
        pc->observer(pc->observer_ud, PODCACHE_UPSERT, e, prev_node);
    /* An ended pod that was removed to make room may be kept like a deleted
     * pod, under the same limit. */
    if (pc->deleted_count > pc->max_pods)
        reap_deleted(pc);
    refused_forget(pc, uid);
    return true;

no_memory:
    free(new_ns);
    free(new_name);
    free(new_node);
    free(new_ip);
    free(labels);
    free(anns);
    free(done);
    free(ends);
    free(owner);
    nsl_unref(nsl);
    if (e)
        e->seen = true;
    return false;
}

void podcache_remove(podcache *pc, const char *uid)
{
    pod_entry **pp = &pc->buckets[fnv(uid) & pc->mask];
    for (pod_entry *e = *pp; e; pp = &e->next, e = *pp) {
        if (strcmp(e->uid, uid) == 0) {
            if (e->deleted) {
                /* The deletion has now been received, so an older list
                 * cannot make the pod live again. */
                e->recalled = false;
            } else {
                entry_delete(pc, pp, e);
                metric_set(pc->m_pods, pc->pod_count);
            }
            break;
        }
    }
    refused_forget(pc, uid);
    reap_deleted(pc);
}

void podcache_mark_unseen(podcache *pc)
{
    for (uint32_t i = 0; i < pc->refused_count; i++)
        pc->refused[i].seen = false;
    pc->refused_more_seen = false;
    for (uint32_t i = 0; i <= pc->mask; i++)
        for (pod_entry *e = pc->buckets[i]; e; e = e->next)
            e->seen = false;
}

uint32_t podcache_sweep(podcache *pc, uint64_t below)
{
    /* Refused pods follow the same rule as cached ones. They are removed if
     * the snapshot did not contain them, unless they are newer than the
     * snapshot. */
    uint32_t still = 0;
    for (uint32_t i = 0; i < pc->refused_count; i++) {
        const refused_pod *r = &pc->refused[i];
        if (r->seen || (r->rv && r->rv >= below))
            pc->refused[still++] = *r;
    }
    pc->refused_count = still;
    pc->refused_more  = pc->refused_more_seen;
    refused_said(pc);

    uint32_t dropped = 0;
    for (uint32_t i = 0; i <= pc->mask; i++) {
        pod_entry **pp = &pc->buckets[i];
        for (pod_entry *e = *pp; e;) {
            pod_entry *next = e->next;
            if (e->deleted) {
                /* Already deleted. Reaped below if its files are no longer
                 * read. */
                pp = &e->next;
                e  = next;
                continue;
            }
            if (!e->seen && e->rv && e->rv >= below) {
                /* The entry is newer than the snapshot, so its absence from
                 * the snapshot means nothing. */
                e->seen = true;
                pp      = &e->next;
                e       = next;
                continue;
            }
            if (!e->seen) {
                if (!entry_delete(pc, pp, e))
                    pp = &e->next; /* kept, so still in the chain */
                dropped++;
            } else {
                pp = &e->next;
            }
            e = next;
        }
    }
    metric_set(pc->m_pods, pc->pod_count);
    reap_deleted(pc);
    return dropped;
}

/* -------------------------------------------------------------------- api -- */

static bool meta_known(void *ud, const pod_identity *id)
{
    podcache *pc = ud;
    if (pc->synced)
        return pod_lookup(pc, id) != nullptr;
    return pc->recalled_known && podcache_recalled_only(pc, id);
}

static const char *meta_label(void *ud, const pod_identity *id, const char *key)
{
    podcache        *pc = ud;
    const pod_entry *e  = pod_lookup(pc, id);
    return e ? blob_get(e->labels, e->label_count, key) : nullptr;
}

static const char *meta_annotation(void *ud, const pod_identity *id, const char *key)
{
    podcache        *pc = ud;
    const pod_entry *e  = pod_lookup(pc, id);
    return e ? blob_get(e->annotations, e->ann_count, key) : nullptr;
}

static const char *meta_owner(void *ud, const pod_identity *id)
{
    const pod_entry *e = pod_lookup(ud, id);
    return e ? e->owner : nullptr;
}

static uint32_t meta_generation(void *ud)
{
    return ((const podcache *)ud)->generation;
}

/* For a pod found by UID in a synced cache, returns the generation of the
 * entry's last change. Otherwise another entry can change the result, so
 * this returns the cache's generation. That is the case if the pod is not
 * cached, was found by name or hash, or the cache is not synced. Bit 32 keeps
 * the two kinds of value apart. */
static uint64_t meta_changed(void *ud, const pod_identity *id)
{
    const podcache  *pc = ud;
    const pod_entry *e  = pc->synced && id->pod_uid ? cache_find(pc, id->pod_uid) : nullptr;
    return e ? (uint64_t)1 << 32 | e->changed : pc->generation;
}

static bool meta_finished(void *ud, const pod_identity *id, uint64_t instance)
{
    const pod_entry *e = pod_lookup(ud, id);
    if (!e)
        return false;
    if (e->ended != POD_NOT_ENDED)
        return true;
    const char *count = id->container ? blob_get(e->done, e->done_count, id->container) : nullptr;
    if (!count) {
        /* The container is not in `done`. The instance is still finished if
         * the status has the end of this instance or a later one. */
        const char *p    = e->ends, *k, *v;
        uint32_t    left = e->end_count;
        while (id->container && instance != POD_INSTANCE_UNKNOWN &&
               podcache_blob_next(&p, &left, &k, &v)) {
            uint64_t        of;
            pod_termination t;
            if (strcmp(k, id->container) == 0 && end_get(v, &of, &t) && of >= instance)
                return true;
        }
        return false;
    }
    /* If the restart count is known, only instances up to the terminated one
     * are finished. A later instance's file is still written. */
    if (*count && instance != POD_INSTANCE_UNKNOWN)
        return instance <= strtoull(count, nullptr, 10);
    return true;
}

static pod_end_known meta_terminated(void *ud, const pod_identity *id, uint64_t instance,
                                     pod_termination *out)
{
    if (!id->container || instance == POD_INSTANCE_UNKNOWN)
        return POD_END_NEVER;
    const pod_entry *e = pod_lookup(ud, id);
    if (!e)
        return POD_END_NOT_YET;
    bool        later = false;
    const char *p     = e->ends, *k, *v;
    uint32_t    left  = e->end_count;
    while (podcache_blob_next(&p, &left, &k, &v)) {
        uint64_t        of;
        pod_termination t;
        if (strcmp(k, id->container) != 0 || !end_get(v, &of, &t))
            continue;
        if (of == instance) {
            *out = t;
            return POD_END_KNOWN;
        }
        later |= of > instance;
    }
    /* If the status already describes a later instance, it no longer covers
     * this one. An ended or deleted pod gets no more status. A recalled pod
     * may still appear in a list with a newer status. */
    if (later || e->ended != POD_NOT_ENDED || (e->deleted && !e->recalled))
        return POD_END_NEVER;
    return POD_END_NOT_YET;
}

static bool meta_namespace_known(void *ud, const pod_identity *id)
{
    const pod_entry *e = pod_lookup(ud, id);
    return e && e->ns_labels;
}

static const char *meta_namespace_label(void *ud, const pod_identity *id, const char *key)
{
    const pod_entry *e = pod_lookup(ud, id);
    return e && e->ns_labels ? blob_get(e->ns_labels->pairs, e->ns_labels->count, key) : nullptr;
}

void podcache_pod_meta(podcache *pc, pod_meta *out)
{
    out->terminated      = meta_terminated;
    out->namespace_known = meta_namespace_known;
    out->namespace_label = meta_namespace_label;
    out->known      = meta_known;
    out->label      = meta_label;
    out->annotation = meta_annotation;
    out->owner      = meta_owner;
    out->generation = meta_generation;
    out->changed    = meta_changed;
    out->finished   = meta_finished;
    out->ud         = pc;
}

int podcache_keep_first(podcache *pc, const char *key)
{
    if (!key || !*key)
        key = nullptr;
    if (key ? pc->keep_first && strcmp(key, pc->keep_first) == 0
            : !pc->keep_first)
        return 0;
    char *copy = nullptr;
    if (key && !(copy = strdup(key))) {
        log_warn("pod metadata: no memory for the names a pod keeps before its others; a pod "
                 "with more than fit keeps the ones it kept, until there is");
        return -1;
    }
    free(pc->keep_first);
    pc->keep_first = copy;
    return 1;
}

void podcache_set_observer(podcache *pc, podcache_observer_fn fn, void *ud)
{
    pc->observer    = fn;
    pc->observer_ud = ud;
}

void podcache_set_in_use(podcache *pc, podcache_in_use_fn fn, void *ud)
{
    pc->in_use    = fn;
    pc->in_use_ud = ud;
    reap_deleted(pc);
}

void podcache_reap(podcache *pc)
{
    reap_deleted(pc);
}

/* ------------------------------------------------------- across restarts -- */

/* Writes the pairs of a blob as a JSON object. Adds `also` with the value
 * `also_val` at the end if the blob does not contain `also`. */
static int blob_save(buf *out, const char *blob, uint32_t count, const char *also,
                     const char *also_val)
{
    if (buf_putc(out, '{') != 0)
        return -1;
    const char *p    = blob;
    uint32_t    left = count;
    const char *k, *v;
    bool        first = true;
    for (; podcache_blob_next(&p, &left, &k, &v); first = false) {
        if ((!first && buf_putc(out, ',') != 0) || json_write_string(out, k, strlen(k)) != 0 ||
            buf_putc(out, ':') != 0 || json_write_string(out, v, strlen(v)) != 0)
            return -1;
    }
    if (also && also_val && *also_val && !blob_get(blob, count, also) &&
        ((!first && buf_putc(out, ',') != 0) || json_write_string(out, also, strlen(also)) != 0 ||
         buf_putc(out, ':') != 0 || json_write_string(out, also_val, strlen(also_val)) != 0))
        return -1;
    return buf_putc(out, '}');
}

static int str_save(buf *out, const char *key, const char *s)
{
    if (!s)
        return 0;
    if (buf_printf(out, ",\"%s\":", key) != 0)
        return -1;
    return json_write_string(out, s, strlen(s));
}

int podcache_write_owner(buf *b, const char *owner)
{
    const char *slash = owner ? strchr(owner, '/') : nullptr;
    if (!slash)
        return 0;
    if (buf_puts_lit(b, ",\"ownerReferences\":[{\"kind\":") != 0 ||
        json_write_string(b, owner, (size_t)(slash - owner)) != 0 ||
        buf_puts_lit(b, ",\"name\":") != 0 ||
        json_write_string(b, slash + 1, strlen(slash + 1)) != 0 ||
        buf_puts_lit(b, ",\"controller\":true}]") != 0)
        return -1;
    return 0;
}

/* Finds how instance `instance` of container `name` ended. Returns false if
 * the pod has no such end. */
static bool end_find(const pod_entry *e, const char *name, uint64_t instance, pod_termination *out)
{
    const char *p    = e->ends, *k, *v;
    uint32_t    left = e->end_count;
    while (podcache_blob_next(&p, &left, &k, &v)) {
        uint64_t of;
        if (strcmp(k, name) == 0 && end_get(v, &of, out) && of == instance)
            return true;
    }
    return false;
}

/* Writes `{"terminated":{...}}` with the stored end, or with an empty object
 * if there is none. */
static int write_terminated(buf *b, const pod_termination *t)
{
    if (!t)
        return buf_puts_lit(b, "{\"terminated\":{}}");
    char when[32];
    size_t n = rfc3339_format(t->finished_s * NS_A_SECOND, when, sizeof(when));
    if (buf_printf(b, "{\"terminated\":{\"exitCode\":%d", (int)t->exit_code) != 0 ||
        (t->signal && buf_printf(b, ",\"signal\":%d", (int)t->signal) != 0) ||
        (t->reason[0] && (buf_puts_lit(b, ",\"reason\":") != 0 ||
                          json_write_string(b, t->reason, strlen(t->reason)) != 0)) ||
        buf_puts_lit(b, ",\"finishedAt\":") != 0 || json_write_string(b, when, n) != 0)
        return -1;
    return buf_puts_lit(b, "}}");
}

int podcache_write_status(buf *b, const pod_entry *e, bool counted_only)
{
    uint32_t    said = 0;
    const char *p    = e->done;
    uint32_t    left = e->done_count;
    const char *k, *v;
    while (podcache_blob_next(&p, &left, &k, &v))
        said += !counted_only || *v;
    /* Also count running containers for which the end of the previous
     * instance is known. */
    p    = e->ends;
    left = e->end_count;
    while (podcache_blob_next(&p, &left, &k, &v))
        said += !blob_get(e->done, e->done_count, k);
    if (!e->ended && !said)
        return 0;
    if (buf_puts_lit(b, ",\"status\":{") != 0)
        return -1;
    if (e->ended && buf_printf(b, "\"phase\":\"%s\"%s",
                               e->ended == POD_FAILED ? "Failed" : "Succeeded",
                               said ? "," : "") != 0)
        return -1;
    if (said) {
        if (buf_puts_lit(b, "\"containerStatuses\":[") != 0)
            return -1;
        bool first = true;
        p          = e->done;
        left       = e->done_count;
        while (podcache_blob_next(&p, &left, &k, &v)) {
            if (counted_only && !*v)
                continue;
            pod_termination cur, prev;
            uint64_t        count    = *v ? strtoull(v, nullptr, 10) : 0;
            bool            has_cur  = *v && end_find(e, k, count, &cur);
            bool            has_prev = *v && count && end_find(e, k, count - 1, &prev);
            if (buf_puts(b, first ? "{\"name\":" : ",{\"name\":") != 0 ||
                json_write_string(b, k, strlen(k)) != 0 ||
                (*v && buf_printf(b, ",\"restartCount\":%s", v) != 0) ||
                buf_puts_lit(b, ",\"state\":") != 0 ||
                write_terminated(b, has_cur ? &cur : nullptr) != 0 ||
                (has_prev && (buf_puts_lit(b, ",\"lastState\":") != 0 ||
                              write_terminated(b, &prev) != 0)) ||
                buf_puts_lit(b, "}") != 0)
                return -1;
            first = false;
        }
        p    = e->ends;
        left = e->end_count;
        while (podcache_blob_next(&p, &left, &k, &v)) {
            uint64_t        of;
            pod_termination prev;
            if (blob_get(e->done, e->done_count, k) || !end_get(v, &of, &prev))
                continue;
            if (buf_puts(b, first ? "{\"name\":" : ",{\"name\":") != 0 ||
                json_write_string(b, k, strlen(k)) != 0 ||
                buf_printf(b, ",\"restartCount\":%llu,\"lastState\":",
                           (unsigned long long)of + 1) != 0 ||
                write_terminated(b, &prev) != 0 || buf_puts_lit(b, "}") != 0)
                return -1;
            first = false;
        }
        if (buf_puts_lit(b, "]") != 0)
            return -1;
    }
    return buf_puts_lit(b, "}");
}

int podcache_write_namespace_labels(buf *b, const pod_entry *e)
{
    if (!e->ns_labels)
        return 0;
    if (buf_puts_lit(b, ",\"namespaceLabels\":") != 0)
        return -1;
    return blob_save(b, e->ns_labels->pairs, e->ns_labels->count, nullptr, nullptr);
}

int podcache_save(const podcache *pc, buf *out)
{
    for (uint32_t i = 0; i <= pc->mask; i++) {
        for (const pod_entry *e = pc->buckets[i]; e; e = e->next) {
            if (buf_puts_lit(out, "{\"metadata\":{\"uid\":") != 0 ||
                json_write_string(out, e->uid, strlen(e->uid)) != 0 ||
                str_save(out, "namespace", e->namespace_) != 0 ||
                str_save(out, "name", e->name) != 0 ||
                (e->rv && buf_printf(out, ",\"resourceVersion\":\"%llu\"",
                                     (unsigned long long)e->rv) != 0) ||
                buf_puts_lit(out, ",\"labels\":") != 0 ||
                blob_save(out, e->labels, e->label_count, nullptr, nullptr) != 0 ||
                buf_puts_lit(out, ",\"annotations\":") != 0 ||
                blob_save(out, e->annotations, e->ann_count, MIRROR_KEY, e->mirror_of) != 0 ||
                podcache_write_owner(out, e->owner) != 0 || buf_puts_lit(out, "}") != 0 ||
                podcache_write_status(out, e, true) != 0 ||
                podcache_write_namespace_labels(out, e) != 0 || buf_puts_lit(out, "}\n") != 0)
                return -1;
        }
    }
    return 0;
}

/* Returns whether the files of a saved pod are still there to read. */
static bool recalled_in_use(const podcache *pc, const json_value *meta, const char *uid)
{
    if (!pc->in_use)
        return true;
    char ns[256], name[256], hash[PODCACHE_UID_MAX];
    if (!jstr_copy(ns, sizeof(ns), jstr_of(json_object_get(meta, "namespace"))) ||
        !jstr_copy(name, sizeof(name), jstr_of(json_object_get(meta, "name"))))
        return true; /* podcache_put handles this case */
    if (pc->in_use(pc->in_use_ud, ns, name, uid))
        return true;
    const json_value *ann = json_object_get(meta, "annotations");
    return jstr_copy(hash, sizeof(hash), jstr_of(json_object_get(ann, MIRROR_KEY))) &&
           pc->in_use(pc->in_use_ud, ns, name, hash);
}

uint32_t podcache_recall(podcache *pc, const char *text, size_t len)
{
    arena a;
    arena_init(&a, 16384);
    uint32_t taken = 0;
    for (size_t at = 0; at < len;) {
        const char *nl  = memchr(text + at, '\n', len - at);
        size_t      end = nl ? (size_t)(nl - text) : len;

        const json_value *pod  = end > at ? json_parse_object(&a, text + at, end - at) : nullptr;
        const json_value *meta = pod ? json_object_get(pod, "metadata") : nullptr;
        char              uid[PODCACHE_UID_MAX];
        if (meta && jstr_copy(uid, sizeof(uid), jstr_of(json_object_get(meta, "uid"))) &&
            !cache_find(pc, uid) && pc->deleted_count < pc->max_pods &&
            recalled_in_use(pc, meta, uid) && podcache_put(pc, pod)) {
            pod_entry *e = cache_find(pc, uid);
            if (e) {
                unlink_all(pc, e);
                pc->pod_count--;
                e->deleted     = true;
                e->recalled    = true;
                e->deleted_seq = ++pc->deleted_seq;
                pc->deleted_count++;
                taken++;
            }
        }
        arena_reset(&a);
        at = end + 1;
    }
    arena_free(&a);
    metric_set(pc->m_pods, pc->pod_count);
    return taken;
}

void podcache_set_synced(podcache *pc, bool synced)
{
    /* This changes the result for every pod that is not cached, from unknown
     * to absent. So results cached before this must not be reused. */
    if (synced != pc->synced)
        pc->generation++;
    pc->synced = synced;
}

bool podcache_synced(const podcache *pc)
{
    return pc->synced;
}

void podcache_know_recalled(podcache *pc)
{
    /* This changes the result for every recalled pod. See
     * podcache_set_synced. */
    if (!pc->recalled_known)
        pc->generation++;
    pc->recalled_known = true;
}

bool podcache_recalled_only(const podcache *pc, const pod_identity *id)
{
    if (pc->synced)
        return false;
    const pod_entry *e = pod_lookup(pc, id);
    return e && e->recalled;
}

uint32_t podcache_count(const podcache *pc)
{
    return pc->pod_count;
}

const pod_entry *podcache_node_first(const podcache *pc, const char *node)
{
    if (!pc->node_buckets || !node || !*node)
        return nullptr;
    for (const pod_entry *e = pc->node_buckets[fnv(node) & pc->mask]; e; e = e->next_by_node)
        if (e->node && strcmp(e->node, node) == 0)
            return e;
    return nullptr;
}

const char *podcache_node_of_ip(const podcache *pc, const char *ip, const char *named)
{
    if (!pc->ip_buckets || !ip || !*ip)
        return nullptr;
    const char *first = nullptr;
    for (const pod_entry *e = pc->ip_buckets[fnv(ip) & pc->mask]; e; e = e->next_by_ip) {
        if (!e->pod_ip || strcmp(e->pod_ip, ip) != 0)
            continue;
        if (named && *named && e->node && strcmp(e->node, named) == 0)
            return e->node;
        if (!first)
            first = e->node;
    }
    return first;
}

/* --------------------------------------------------------------- lifetime -- */

podcache *podcache_new(const podcache_config *cfg)
{
    podcache *pc = calloc(1, sizeof(*pc));
    if (!pc)
        return nullptr;

    pc->max_labels = cfg->max_labels_per_pod ? cfg->max_labels_per_pod : 32;
    pc->max_pods   = cfg->max_pods ? cfg->max_pods : 512;
    pc->m_pods     = cfg->pods;
    pc->track_node = cfg->track_node;
    pc->m_cut      = metrics_series(
        metrics_define("logagent_k8s_metadata_cut_total", METRIC_COUNTER,
                       "Pod labels and annotations left out of the cache for want of room.",
                       nullptr),
        nullptr);
    pc->m_refused = metrics_series(
        metrics_define("logagent_k8s_pods_refused_total", METRIC_COUNTER,
                       "Pods the cache had no room for: their lines go without their labels.",
                       nullptr),
        nullptr);
    pc->m_refused_now = metrics_series(
        metrics_define("logagent_k8s_pods_refused", METRIC_GAUGE,
                       "Pods that exist now and that the cache has no room for. Their lines go "
                       "without their labels while they are counted here. Each pod counts once, "
                       "from its refusal until it is deleted or the cache takes it after all.",
                       nullptr),
        nullptr);
    metric_family *let_go = metrics_define(
        "logagent_k8s_pods_let_go_total", METRIC_COUNTER,
        "Pods the cache dropped to make room: an ended pod for one that has not ended, or a "
        "deleted pod whose files were still being read.",
        "reason");
    pc->m_let_go_ended   = metrics_series(let_go, "ended");
    pc->m_let_go_deleted = metrics_series(let_go, "deleted");
    if (cfg->keep_first && *cfg->keep_first &&
        !(pc->keep_first = strdup(cfg->keep_first)))
        goto fail;

    uint32_t want = cfg->buckets ? cfg->buckets : 256;
    uint32_t n    = 1;
    while (n < want && n < (1u << 20))
        n <<= 1;
    pc->mask = n - 1;

    pc->buckets        = calloc(n, sizeof(*pc->buckets));
    pc->name_buckets   = calloc(n, sizeof(*pc->name_buckets));
    pc->mirror_buckets = calloc(n, sizeof(*pc->mirror_buckets));
    if (!pc->buckets || !pc->name_buckets || !pc->mirror_buckets)
        goto fail;
    if (pc->track_node) {
        pc->node_buckets = calloc(n, sizeof(*pc->node_buckets));
        pc->ip_buckets   = calloc(n, sizeof(*pc->ip_buckets));
        if (!pc->node_buckets || !pc->ip_buckets)
            goto fail;
    }
    pc->namespaces = cfg->namespaces;
    if (pc->namespaces && !(pc->ns_buckets = calloc(NS_BUCKETS, sizeof(*pc->ns_buckets))))
        goto fail;

    /* Start at 1, not 0. Callers cache results by generation, and "never
     * looked up" must differ from "looked up in an empty cache". */
    pc->generation = 1;
    return pc;

fail:
    podcache_free(pc);
    return nullptr;
}

void podcache_free(podcache *pc)
{
    if (!pc)
        return;
    if (pc->buckets) {
        for (uint32_t i = 0; i <= pc->mask; i++) {
            pod_entry *e = pc->buckets[i];
            while (e) {
                pod_entry *next = e->next;
                entry_free(e);
                e = next;
            }
        }
    }
    for (uint32_t i = 0; pc->ns_buckets && i < NS_BUCKETS; i++) {
        ns_entry *n = pc->ns_buckets[i];
        while (n) {
            ns_entry *next = n->next;
            ns_free(n);
            n = next;
        }
    }
    free(pc->ns_buckets);
    free(pc->buckets);
    free(pc->name_buckets);
    free(pc->mirror_buckets);
    free(pc->node_buckets);
    free(pc->ip_buckets);
    free(pc->keep_first);
    free(pc->refused);
    free(pc);
}
