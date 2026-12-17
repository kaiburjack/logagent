/* podcache.c -- see podcache.h. */
#include "podcache.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "util.h"

/* Per pod. Both are bounded because a pod's annotations are user input and
 * some controllers write large ones -- last-applied-configuration in
 * particular, which is the whole manifest. */
static constexpr int PODCACHE_MAX_META_BYTES = 4096;
static constexpr uint64_t NS_A_SECOND = UINT64_C(1000000000);
/* A value no longer than this is stored before any that is longer. What a
 * rule asks about is short -- a team, a tier, "none" -- and what fills a pod's
 * annotations is not: a sidecar's status, a network attachment, a checksum
 * for every mounted ConfigMap. */
static constexpr size_t PODCACHE_SHORT_VALUE = 256;

/* The labels of a namespace, held once however many pods are of it. */
struct pod_ns_labels {
    uint32_t refs;
    uint32_t count;
    char     pairs[]; /* "key\0value\0", as a pod's labels */
};

/* A namespace: its labels, which every pod of it points at. */
typedef struct ns_entry {
    struct ns_entry      *next;
    char                  uid[PODCACHE_UID_MAX];
    char                 *name;
    struct pod_ns_labels *labels; /* never nullptr */
    uint64_t              rv;
    bool                  seen;
} ns_entry;

static void nsl_unref(struct pod_ns_labels *l);

/* A cluster has tens of namespaces, or hundreds; one that makes them by the
 * build has thousands. The table is a fixed number of chains, and the count
 * has a ceiling, past which a namespace's labels are not known. */
static constexpr uint32_t NS_BUCKETS            = 256;
static constexpr uint32_t PODCACHE_MAX_NAMESPACES = 16384;

/* A pod the cache had no room for: a number made of its UID, and the
 * version it was last offered at, which a snapshot's watermark is held
 * against as a held pod's is. */
typedef struct {
    uint64_t id;
    uint64_t rv;
    bool     seen;
} refused_pod;

struct podcache {
    uint32_t max_labels;
    uint32_t max_pods;
    metric  *m_pods;
    /* Labels and annotations that were left out of an entry for want of
     * room: a rule that names one of them does not match, and this is what
     * says so. */
    metric  *m_cut;
    /* Pods there was no room for, whose lines go without their labels; and
     * pods let go of to make room -- an ended one for one that has not
     * ended, a deleted one whose files were still read. */
    metric  *m_refused;
    /* The pods refused that are still there and still not held. A refusal
     * is counted when it happens, and again each time the pod is offered;
     * the pod is without its labels for as long as it exists and the cache
     * is full, and this is what says so then. `refused_more`: there are
     * some past the room to note them in, until a list says otherwise. */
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
    bool     full_warned; /* the ceiling is announced once */

    /* The cluster's namespaces, by name, when this cache is told them. */
    bool       namespaces;
    bool       ns_synced;
    bool       ns_full_warned;
    uint32_t   ns_count;
    ns_entry **ns_buckets; /* NS_BUCKETS of them */

    uint32_t    mask; /* buckets - 1; buckets is a power of two */
    pod_entry **buckets;
    /* The same entries again, chained by namespace/name. A static pod's log
     * directory is named with the kubelet's manifest hash rather than the
     * mirror pod's UID, so the by-uid table alone cannot find one. */
    pod_entry **name_buckets;
    /* And a static pod's mirror pod by the manifest hash that names the
     * directory, kept or not: a deleted one is found by it for as long as
     * it is kept, as any pod is by its UID. */
    pod_entry **mirror_buckets;
    /* And again by node and by pod IP, for a control plane. nullptr otherwise. */
    pod_entry **node_buckets;
    pod_entry **ip_buckets;

    uint32_t pod_count;
    uint32_t generation;
    bool     synced;
    /* Before the first snapshot, a recalled pod is known: see
     * podcache_know_recalled. */
    bool recalled_known;

    podcache_observer_fn observer;
    void                *observer_ud;

    /* Deleted pods kept for their files; see podcache_set_in_use. */
    podcache_in_use_fn in_use;
    void              *in_use_ud;
    uint32_t           deleted_count;
    uint32_t           deleted_seq;
    bool               deleted_full_warned;

    /* Whether a pod that has ended may be held other than as a deleted one:
     * set when one is put, cleared by a search that found none. */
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

/* The annotation a mirror pod carries the hash of its manifest in. */
static const char MIRROR_KEY[] = "kubernetes.io/config.mirror";

/* The mirror pod made from the manifest `hash`: the one the apiserver has, if
 * it has one, else the one kept. */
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

/* Whether a log directory's UID field is an apiserver UID rather than a
 * kubelet manifest hash. A UUID is 8-4-4-4-12 hex with dashes; the hash is
 * thirty-two hex digits with none. */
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

/* The pod behind a log directory.
 *
 * By UID first, because the directory is usually named with one. A static pod
 * is the exception and it is not a rare one: the kubelet names its directory
 * after the hash of the manifest it was created from, while the apiserver
 * gives the mirror pod a UID of its own, and the two never match. Every pod in
 * a node's control plane -- etcd, the apiserver, the scheduler, the controller
 * manager -- is a static pod, so a UID-only lookup silently returns nothing
 * for all of them: no labels, no annotations, no application name, and no
 * metadata a filter or a route could match on.
 *
 * So by the hash next, which the mirror pod carries: the pod made from that
 * very manifest, kept after its deletion while its files are read, as any
 * pod is by its UID. And by namespace and name last, which come out of the
 * same directory and are unique within a namespace at any one moment -- for
 * a mirror pod that does not say which manifest it is of. One that says it
 * is of another is another pod: the manifest edited, the old pod's last
 * lines still read. */
static const pod_entry *pod_lookup(const podcache *pc, const pod_identity *id)
{
    const pod_entry *e = id->pod_uid ? cache_find(pc, id->pod_uid) : nullptr;
    if (e)
        return e;

    /* The fallback is only for the case it was written for. A pod whose
     * directory carries a real UID and is not in the cache is a pod the
     * apiserver has not told us about -- most often one that has just been
     * deleted, whose last lines are still being drained. Answering that with
     * whatever pod holds the name now would attribute one workload's logs to
     * another, and a StatefulSet reuses names on every rollout. */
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

/* Three chains, three unlinks. A single generic one parameterised by the
 * offset of the `next` field needs a cast that -Wcast-align objects to, and
 * the explicit versions are shorter to read than the macro that would replace
 * them. Each is called before the strings it was hashed on are freed or
 * replaced -- a pod that was renamed would otherwise stay linked under its old
 * key. */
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
    free(e->containers);
    free(e->done);
    free(e->ends);
    nsl_unref(e->ns_labels);
    free(e);
}

/* Whether another mirror pod of the same manifest is one the apiserver has. */
static bool mirror_succeeded(const podcache *pc, const pod_entry *e)
{
    for (const pod_entry *m = pc->mirror_buckets[fnv(e->mirror_of) & pc->mask]; m;
         m = m->next_by_mirror)
        if (m != e && !m->deleted && strcmp(m->mirror_of, e->mirror_of) == 0)
            return true;
    return false;
}

/* Whether a deleted pod is kept: something still reads its files -- a
 * static pod's under the manifest hash that names its directory, unless a
 * mirror pod the apiserver has made of the same manifest answers for that
 * directory: a mirror pod deleted while its static pod runs on, which the
 * kubelet makes again. Kept for it, the old one stayed in memory, and in
 * what the agent writes down of its pods, until the static pod went. */
static bool still_read(const podcache *pc, const pod_entry *e)
{
    if (!pc->in_use)
        return false;
    return pc->in_use(pc->in_use_ud, e->namespace_, e->name, e->uid) ||
           (e->mirror_of[0] && !mirror_succeeded(pc, e) &&
            pc->in_use(pc->in_use_ud, e->namespace_, e->name, e->mirror_of));
}

/* Out of the one index a kept pod stays in besides the UID's, and freed. */
static void entry_drop(podcache *pc, pod_entry *e)
{
    unlink_mirror(pc, e);
    entry_free(e);
}

/* A pod the apiserver no longer has: out of every index but the UID's, and
 * freed -- or, while its files are read, kept. Nothing a kept pod answers
 * changes, so the generation moves only when it is freed. `pp` is the link
 * that points at it in its by-UID chain. Returns whether it was freed. */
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

/* Lets go of the deleted pods nothing reads any more -- and, past as many
 * as the cache holds live, of the longest deleted of the rest, whose files
 * are then read on without its labels. */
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

/* Whether two "key\0value\0" blobs hold the same pairs in the same order.
 * Order is stable because both were flattened from the same object's member
 * order, so this is an equality test and not a set one. */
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

/* A namespace's labels out of a flattened blob, which is given up; nullptr
 * out of memory. */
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

/* Whether two are the same labels: nullptr, not known, is only itself. */
static bool nsl_same(const struct pod_ns_labels *a, const struct pod_ns_labels *b)
{
    if (a == b)
        return true;
    return a && b && a->count == b->count &&
           (a->count == 0 || blob_same(a->pairs, a->count, b->pairs, b->count));
}

/* One pair onto the blob: 1 stored, 0 no room for it, -1 out of memory. */
static int store_pair(buf *b, const json_member *m)
{
    /* The blob is walked with strlen, so a decoded \u0000 inside a key or
     * value would shift every later boundary. Truncated at the NUL: the
     * walk stays in agreement with what was stored. */
    size_t      klen = m->key_len, vlen = m->value->u.str.len;
    const char *knul = memchr(m->key, '\0', klen);
    const char *vnul = memchr(m->value->u.str.s, '\0', vlen);
    if (knul)
        klen = (size_t)(knul - m->key);
    if (vnul)
        vlen = (size_t)(vnul - m->value->u.str.s);
    /* A pair that does not fit is skipped, not the end: the apiserver
     * serialises annotations sorted by key, and one oversize value early in
     * that order -- last-applied-configuration is the usual one -- would
     * otherwise cost the pod every annotation after it, the sink override
     * among them. */
    if (b->len + klen + vlen + 2 > PODCACHE_MAX_META_BYTES)
        return 0;
    if (buf_append(b, m->key, klen) != 0 || buf_append(b, "", 1) != 0 ||
        buf_append(b, m->value->u.str.s, vlen) != 0 || buf_append(b, "", 1) != 0)
        return -1;
    return 1;
}

/* Whether `key` is one of the lines of `list`. */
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

/* The order pairs are stored in, when not all of them fit: see flatten. */
enum { THE_FIRST, THE_SHORT, THE_REST, PASSES };
/* And what is in none of the passes: a member that is not a string. */
static constexpr uint8_t NOT_A_PAIR = PASSES;

/* As many pairs as an object nearly always has: for these, which of the
 * three a pair is stored with is worked out once. */
static constexpr uint32_t FLATTEN_CLASSED = 64;

static uint8_t pass_of(const json_member *m, const char *first, size_t first_len)
{
    if (!m->value || m->value->kind != JSON_STRING)
        return NOT_A_PAIR;
    if (first_len && is_a_line_of(first, m->key, m->key_len))
        return THE_FIRST;
    return m->value->u.str.len <= PODCACHE_SHORT_VALUE ? THE_SHORT : THE_REST;
}

/* Flattens a JSON object of strings into "key\0value\0...", within the
 * configured count and the byte ceiling. Returns nullptr when there is
 * nothing to store, which is the common case for annotations -- and when
 * there is no memory to store it in, which sets `oom`: a caller that took
 * the one for the other would hold a pod that says nothing.
 *
 * What does not fit is left out, and what is left out is chosen: the keys
 * `first` lists, one a line, are stored before anything else, those of them
 * the object has; then the pairs with short values, in the order the
 * apiserver gives them; then the rest. Taken in key order alone, a pod with
 * enough annotations sorting ahead of the one that names its sinks -- a
 * mesh's, a monitoring agent's -- has that one cut, and a pod that said
 * "none" has its logs shipped. `cut` is how many pairs were left out. */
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
    return b.p; /* ownership moves to the caller */
}

/* What one container's status says has ended.
 *
 * The kubelet makes a status from the two latest containers the runtime has
 * of that name: `state` and `restartCount` from the latest, `lastState` from
 * the one before. Then, for a container it is waiting to start again -- in
 * its back-off, or with an image that will not pull -- it moves the latest
 * one's `state.terminated` to `lastState` and writes `state.waiting` in its
 * place. So a `lastState.terminated` is the instance before the one the
 * count names, except there, where it is that very instance: which is the
 * case exactly when it names the container the status itself names, by
 * `containerID`. What a control plane sends and an agent writes down says
 * that case as `state.terminated`, which it is.
 *
 * A container the runtime has lost track of -- its state wiped by a reboot
 * -- is reported as waiting with no container named, and with the count and
 * the `lastState` the status had before: the counted instance's own where
 * the container had exited and waited, the one before's where it ran, and
 * nothing in the status to say which. */
typedef struct {
    bool              done;    /* the instance the count names has terminated */
    bool              counted; /* the status gives a restart count */
    /* The status says of neither instance how it ended, and takes nothing
     * back: a container the runtime has lost track of. */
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

/* A status's `terminated` as what is kept of it. False for one that does not
 * say how the instance ended, or when: a container the runtime lost track
 * of is reported terminated with neither. */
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
    /* The time that stands for none is the first second of the year one. */
    if (!at.s || at.len < 20 || memcmp(at.s, "1970", 4) < 0 ||
        !rfc3339_parse(at.s, at.len, &ns) || ns < NS_A_SECOND)
        return false;
    *out = (pod_termination){ .exit_code  = (int32_t)code->u.num.i,
                              .finished_s = ns / NS_A_SECOND };
    const json_value *sig = json_object_get(t, "signal");
    if (sig && sig->kind == JSON_NUMBER && sig->u.num.is_int && sig->u.num.i > 0 &&
        sig->u.num.i <= INT32_MAX)
        out->signal = (int32_t)sig->u.num.i;
    /* A word, whatever the status holds: it is written into a record. */
    jstr why = jstr_of(json_object_get(t, "reason"));
    for (size_t i = 0; why.s && i < why.len && i + 1 < sizeof(out->reason); i++) {
        unsigned char c = (unsigned char)why.s[i];
        out->reason[i]  = isalnum(c) || c == '.' || c == '-' ? (char)c : '_';
    }
    return true;
}

/* An end as the value of its pair, and back. */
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

/* One more pair of `name` in the blob of ends. False with no memory for it;
 * one there is no room for is left out. */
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

/* How instances of the pod's containers ended: a pair for each one a status
 * says it of (status_ends_of), the container's name and end_put's value.
 * Of a container whose status does not say, what `held` -- the pod as it is
 * kept -- has of it. */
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

/* The names in `parent`'s lists, in the key/value layout the other blobs use
 * so that everything downstream of it is shared, with an empty value -- with
 * `terminated`, of the entries whose status says so (status_ends_of), and
 * their restartCount as the value: the instance that terminated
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

/* The container names on a pod. Init containers are included because the
 * kubelet writes a log directory for them too. */
static char *flatten_names(const json_value *pod, uint32_t max_count, uint32_t *out_count,
                           bool *oom)
{
    static const char *const LISTS[] = { "containers", "initContainers" };
    return flatten_list_names(json_object_get(pod, "spec"), LISTS, _Countof(LISTS), false,
                              max_count, out_count, oom);
}

/* The containers whose instance has terminated: an init container that has
 * run, or any container between an exit and its next start, waiting for it
 * included. Its file is written to no more -- a next instance writes one of
 * its own. */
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
            return 0; /* opaque to us; the ordering check sits this one out */
    return strtoull(s, nullptr, 10);
}

/* Makes room in a full cache by letting go of a pod that has ended. Returns
 * whether there was one. */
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

/* The longest "Kind/name" kept: a kind is a CamelCase word and a name at
 * most a DNS subdomain's 253 bytes. */
static constexpr size_t OWNER_MAX = 320;

/* `name` with `-<hash>` taken off its end, when it ends so and something is
 * left before it: the length of what is left, or 0. */
static size_t cut_hash(jstr name, jstr hash)
{
    if (!hash.s || !hash.len || name.len < hash.len + 2)
        return 0;
    size_t at = name.len - hash.len;
    if (name.s[at - 1] != '-' || memcmp(name.s + at, hash.s, hash.len) != 0)
        return 0;
    return at - 1;
}

/* The workload a pod belongs to, as "Kind/name": the owner reference that
 * says it is the pod's controller -- the one object that made the pod and
 * makes the next -- and nullptr when none does, a pod made by hand.
 *
 * A Deployment and an Argo Rollout make their pods through a ReplicaSet,
 * one per version of the pod template, and the ReplicaSet is not what
 * anybody means by the workload. Both name it `<workload>-<hash>` and put
 * the hash on every pod they make, as pod-template-hash and
 * rollouts-pod-template-hash: so the workload's name is the ReplicaSet's
 * with the pod's own hash taken off, read rather than guessed, and with no
 * ReplicaSet to fetch. A ReplicaSet whose pods carry neither, or whose
 * name does not end in the hash, is somebody's own and is the owner as it
 * stands. Every other controller -- a StatefulSet, a DaemonSet, a Job, a
 * Node for a static pod's mirror, an operator's own kind -- is the owner as
 * its reference names it. */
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

/* A pod pointed at its namespace's labels, a deleted one whose files are
 * still read included. One that had the same pairs of its own -- written
 * down by the last run -- gives its copy up and nothing is said; for any
 * other the generation moves, and an observer is told of one that is a pod
 * still. */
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

/* A namespace's labels onto every pod of it that is held. A walk of the
 * whole cache, for what a cluster does to a namespace now and then. */
static void ns_stamp(podcache *pc, const ns_entry *n)
{
    for (uint32_t i = 0; i <= pc->mask; i++)
        for (pod_entry *e = pc->buckets[i]; e; e = e->next)
            if (e->namespace_ && strcmp(e->namespace_, n->name) == 0)
                ns_stamp_pod(pc, e, n);
}

/* Every pod its namespace's, in one walk: what the first complete list of
 * namespaces is followed by, however many of each there are. */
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
    /* With no memory for its labels it is not a namespace with none: it is
     * what it was, or not heard of yet -- and there, which a list's end
     * must not take for gone. */
    if (oom) {
        if (n)
            n->seen = true;
        return false;
    }
    if (n && n->labels->count == count &&
        (count == 0 || blob_same(blob, count, n->labels->pairs, count))) {
        /* Nothing of it that is kept changed -- a status, an annotation -- or
         * it is a list saying what was known. Recreated under its name with
         * the labels it had, it is a namespace by another UID. */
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
    /* Before the first complete list every pod is given its namespace's in
     * one walk, when the list is: see podcache_namespace_set_synced. */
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
            /* As for a pod: one newer than the list is one its author had
             * not caught up to. */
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

/* A pod was refused: one more that is, unless it was already. */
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

/* A pod is held, or is gone: not refused any more, if it was. */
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

    /* Terminated here and used as a C string from now on: it is the key of
     * both hash tables and it is bounded, so one copy answers for all of it. */
    char uid[PODCACHE_UID_MAX];
    if (!jstr_copy(uid, sizeof(uid), jstr_of(json_object_get(meta, "uid"))))
        return false;

    pod_entry *e  = cache_find(pc, uid);
    uint64_t   rv = rv_of(meta);

    /* Older than what we hold: ignore it, but it is still evidence the pod
     * exists, so it must survive the sweep. Two control-plane replicas are not
     * at the same point in the apiserver's stream, and a reconnect can land on
     * the further-behind one. A recalled pod it lists is a pod again, as one
     * listed at its own version is below -- what is held of it is the newer,
     * and stays -- unless the cache has no room for one more. One whose
     * deletion was seen is not: the deletion is newer than this. */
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

    /* A pod that has ended stays in the apiserver until somebody deletes it
     * -- a finished Job's, for days -- and a node that runs many Jobs can
     * hold more of those than of running pods. At the ceiling a pod that has
     * not ended takes the place of one that has, so the pods that can still
     * write are the ones whose labels are known. The pod given up is let go
     * as a deleted one is: an agent keeps it by its UID while its files are
     * read, and a control plane's agents are told it was deleted. An ended
     * pod past the ceiling is refused, as any pod is. */
    jstr    phase = jstr_of(json_object_get(json_object_get(pod, "status"), "phase"));
    pod_end ended = JSTR_IS(phase, "Succeeded") ? POD_SUCCEEDED
                    : JSTR_IS(phase, "Failed")  ? POD_FAILED
                                                : POD_NOT_ENDED;

    if ((!e || e->deleted) && pc->pod_count >= pc->max_pods && (ended || !evict_ended(pc))) {
        /* Something is wrong upstream and growing without bound is not the
         * answer -- but not silently: a pod the cache refuses is one whose
         * labels are unknown to every filter and route, and a gauge sitting
         * exactly at the ceiling looks like health. */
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
        /* A pod that has ended keeps the address in its status for as long
         * as the object exists -- a finished Job's pod, for days -- while
         * the network has long since handed it to somebody else. Left in
         * the address index it answers for that somebody, and the node a
         * subscriber is taken to be on is whichever of the two the chain
         * reaches first. An address belongs to a pod that is still using
         * it. */
        if (ended)
            ip = (jstr){ nullptr, 0 };
    }

    uint32_t label_count = 0, ann_count = 0, ctr_count = 0, done_count = 0, cut = 0;
    bool     oom    = false;
    char    *new_ns = nullptr, *new_name = nullptr, *new_node = nullptr, *new_ip = nullptr;
    char    *labels = flatten(json_object_get(meta, "labels"), pc->max_labels, pc->keep_first,
                              &label_count, &cut, &oom);
    char    *anns   = flatten(json_object_get(meta, "annotations"), pc->max_labels,
                              pc->keep_first, &ann_count, &cut, &oom);
    char    *ctrs   = pc->track_node ? flatten_names(pod, pc->max_labels, &ctr_count, &oom)
                                     : nullptr;
    char    *done   = flatten_terminated(pod, pc->max_labels, &done_count, &oom);
    uint32_t end_count = 0;
    char    *ends   = flatten_ends(pod, e, 2 * pc->max_labels, &end_count, &oom);
    char    *owner  = owner_of(meta, &oom);

    /* The labels of its namespace. From the namespaces this cache is told
     * of, when the pod's is among them; else from the object, which says
     * them when a control plane made it for an agent or a start wrote it
     * down for the next. An object that does not say leaves a cache that is
     * told its namespaces with what the entry had -- the namespace's own
     * word is on its way -- and any other with none. */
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

    /* Taken from the object, not from what is kept of its annotations: it is
     * how the pod's files are found, however many others it has. */
    char mirror[PODCACHE_UID_MAX];
    if (!jstr_copy(mirror, sizeof(mirror),
                   jstr_of(json_object_get(json_object_get(meta, "annotations"), MIRROR_KEY))))
        mirror[0] = '\0';

    /* A pod is stored whole or not at all. With no memory for something it
     * says, it is not a pod that does not say it -- one a label rule stops
     * matching, one whose "ship nowhere" was never said: it is what it was,
     * or not heard of yet, which everything that asks waits for. It is in
     * the list all the same, and the end of the list must not take it for
     * gone. */
    if (oom)
        goto no_memory;

    if (e && !e->deleted && e->ended == ended && jstr_same(ns, e->namespace_) &&
        jstr_same(nm, e->name) &&
        jstr_same(node, e->node) && jstr_same(ip, e->pod_ip) &&
        blob_same(labels, label_count, e->labels, e->label_count) &&
        blob_same(anns, ann_count, e->annotations, e->ann_count) &&
        blob_same(ctrs, ctr_count, e->containers, e->container_count) &&
        blob_same(done, done_count, e->done, e->done_count) &&
        blob_same(ends, end_count, e->ends, e->end_count) && str_same(owner, e->owner) &&
        (nsl_keep || nsl_same(nsl, e->ns_labels)) && strcmp(mirror, e->mirror_of) == 0) {
        /* Nothing we store actually changed.
         *
         * The apiserver sends MODIFIED for every change to a pod, and almost
         * all of them are status: a readiness probe flipped, an IP was
         * assigned, a restart was counted. Of all that only which containers
         * have terminated is stored here, which changes when one exits or
         * starts again, and four separate memos key off the generation
         * counter -- so moving it for the rest would make every open file on
         * the node re-resolve its labels, its sink override and its metric
         * series to arrive at the answer it already has.
         *
         * A snapshot is the same case multiplied: every pod re-put. Leaving
         * the counter alone here is what makes reconciling cheap enough to do
         * on every reconnect. */
        free(labels);
        free(anns);
        free(ctrs);
        free(done);
        free(ends);
        free(owner);
        /* The same pairs, and the namespace's own copy of them where that
         * is what was found: the pod points at it from here on. */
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

    /* What it is called and where it runs, before anything of the entry is
     * let go of. */
    new_ns   = jstr_dup(ns);
    new_name = jstr_dup(nm);
    new_node = jstr_dup(node);
    new_ip   = jstr_dup(ip);
    if ((ns.s && !new_ns) || (nm.s && !new_name) || (node.s && !new_node) || (ip.s && !new_ip))
        goto no_memory;

    /* Said when the entry is made or changes, which is when what was left
     * out was decided: a rule that names something cut does not match, and
     * silence would make that a rule that mysteriously does nothing. */
    if (cut) {
        metric_add(pc->m_cut, cut);
        log_warn("pod %s: %u label(s) or annotation(s) do not fit in what is kept of a pod "
                 "(%u entries, %d bytes) and were left out, the longest first; a rule that "
                 "names one of them will not match",
                 uid, cut, pc->max_labels, PODCACHE_MAX_META_BYTES);
    }

    /* Copied, not borrowed: the entry's own node string is freed a few lines
     * below and the observer is told after that. */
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
        /* Deleted and put again: a control-plane replica that had not seen
         * the deletion. A pod again, as one put after its removal always was;
         * the chains below take it back. */
        if (e->deleted) {
            e->deleted  = false;
            e->recalled = false;
            pc->deleted_count--;
            pc->pod_count++;
        }
        /* Out of every secondary chain before the strings they were hashed on
         * go away: a pod that was renamed -- or whose name failed to allocate
         * last time -- would otherwise stay linked under the old key. */
        unlink_all(pc, e);
        free(e->namespace_);
        free(e->name);
        free(e->node);
        free(e->pod_ip);
        free(e->labels);
        free(e->annotations);
        free(e->containers);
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
    e->containers      = ctrs;
    e->container_count = ctr_count;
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
    /* An ended pod given up to make room is kept like a deleted one while its
     * files are read, and the ceiling on those holds here too. */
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
    free(ctrs);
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
                /* A recalled one's deletion is seen now: no older listing
                 * brings it back. */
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
    /* The pods refused, by the rule for the ones held: one the snapshot did
     * not offer is gone, unless it is newer than the snapshot's author had
     * read to. */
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
                /* Already gone; reaped below if nothing reads it now. */
                pp = &e->next;
                e  = next;
                continue;
            }
            if (!e->seen && e->rv && e->rv >= below) {
                /* Newer than whoever built this snapshot. They had not caught
                 * up to it, so their silence is not evidence of anything. */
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

/* Of a pod found by its UID in a cache that has the whole picture, every
 * answer above is read off its entry, and the entry says when it changed.
 * Of any other -- one not held, one found by its name or its manifest's
 * hash, any before the first snapshot -- an answer can change with another
 * pod's entry, and it is the cache's generation that says so. The two are
 * never the same number. */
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
        /* Or the status says how this instance, or a later one, ended. */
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
    /* The instance that terminated, where the status said: a later one's
     * file is being written. */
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
    /* A status that says it of a later instance has moved on; a pod that has
     * ended, or is gone, has no status to come. One taken back from what was
     * written down may still be listed, with a newer one. */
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

/* The pairs of a blob as a JSON object, and `also` = `also_val` after them
 * when the blob does not have it. */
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

/* The end of `name`'s instance `instance` among the pod's, or false. */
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

/* `"terminated":{...}` with what is kept of how the instance ended, or with
 * nothing for one of which nothing is. */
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
    /* And the containers that run, of whose instance before this one the
     * status says how it ended. */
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

/* Whether the files of a pod written down are still there to read. */
static bool recalled_in_use(const podcache *pc, const json_value *meta, const char *uid)
{
    if (!pc->in_use)
        return true;
    char ns[256], name[256], hash[PODCACHE_UID_MAX];
    if (!jstr_copy(ns, sizeof(ns), jstr_of(json_object_get(meta, "namespace"))) ||
        !jstr_copy(name, sizeof(name), jstr_of(json_object_get(meta, "name"))))
        return true; /* podcache_put says what it makes of it */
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
    /* Being synced changes what the cache says about every pod it does not
     * hold -- unknown before, absent after -- and a memo made before it
     * would otherwise keep the first answer until some pod changed. */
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
    /* What the cache says about every recalled pod changes: see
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

void podcache_walk(const podcache *pc, podcache_visit_fn fn, void *ud)
{
    for (uint32_t i = 0; i <= pc->mask; i++) {
        for (const pod_entry *e = pc->buckets[i]; e; e = e->next) {
            if (!e->deleted && !fn(ud, e))
                return;
        }
    }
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

    /* Not zero: "never resolved" and "resolved against an empty cache" are
     * different answers, and callers memoize on this. */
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
