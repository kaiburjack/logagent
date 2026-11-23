/* podcache.c -- see podcache.h. */
#include "podcache.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "util.h"

/* Per pod. Both are bounded because a pod's annotations are user input and
 * some controllers write large ones -- last-applied-configuration in
 * particular, which is the whole manifest. */
static constexpr int PODCACHE_MAX_META_BYTES = 4096;

struct podcache {
    uint32_t max_labels;
    uint32_t max_pods;
    metric  *m_pods;
    bool     track_node;
    bool     full_warned; /* the ceiling is announced once */

    uint32_t    mask; /* buckets - 1; buckets is a power of two */
    pod_entry **buckets;
    /* The same entries again, chained by namespace/name. A static pod's log
     * directory is named with the kubelet's manifest hash rather than the
     * mirror pod's UID, so the by-uid table alone cannot find one. */
    pod_entry **name_buckets;
    /* And again by node and by pod IP, for a control plane. nullptr otherwise. */
    pod_entry **node_buckets;
    pod_entry **ip_buckets;

    uint32_t pod_count;
    uint32_t generation;
    bool     synced;

    podcache_observer_fn observer;
    void                *observer_ud;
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
 * Namespace and name come out of the same directory, do match, and are unique
 * within a namespace at any one moment, which is all this needs. */
static const pod_entry *pod_lookup(const podcache *pc, const pod_identity *id)
{
    const pod_entry *e = id->pod_uid ? cache_find(pc, id->pod_uid) : nullptr;
    if (e || !id->namespace_ || !id->pod)
        return e;

    /* The fallback is only for the case it was written for. A pod whose
     * directory carries a real UID and is not in the cache is a pod the
     * apiserver has not told us about -- most often one that has just been
     * deleted, whose last lines are still being drained. Answering that with
     * whatever pod holds the name now would attribute one workload's logs to
     * another, and a StatefulSet reuses names on every rollout. */
    if (id->pod_uid && looks_like_uuid(id->pod_uid))
        return nullptr;

    return cache_find_by_name(pc, id->namespace_, id->pod);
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
    free(e->namespace_);
    free(e->name);
    free(e->node);
    free(e->pod_ip);
    free(e->labels);
    free(e->annotations);
    free(e->containers);
    free(e);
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

/* Flattens a JSON object of strings into "key\0value\0...", stopping at the
 * configured count or byte ceiling. Returns nullptr when there is nothing to
 * store, which is the common case for annotations. */
static char *flatten(const json_value *obj, uint32_t max_count, uint32_t *out_count)
{
    *out_count = 0;
    if (!obj || obj->kind != JSON_OBJECT || obj->u.obj.count == 0)
        return nullptr;

    buf b = BUF_INIT;
    for (const json_member *m = obj->u.obj.first; m; m = m->next) {
        if (*out_count >= max_count)
            break;
        if (!m->value || m->value->kind != JSON_STRING)
            continue;
        /* The blob is walked with strlen, so a decoded \u0000 inside a key
         * or value would shift every later boundary. Truncated at the NUL:
         * the walk stays in agreement with what was stored. */
        size_t      klen = m->key_len, vlen = m->value->u.str.len;
        const char *knul = memchr(m->key, '\0', klen);
        const char *vnul = memchr(m->value->u.str.s, '\0', vlen);
        if (knul)
            klen = (size_t)(knul - m->key);
        if (vnul)
            vlen = (size_t)(vnul - m->value->u.str.s);
        /* A pair that does not fit is skipped, not the end: the apiserver
         * serialises annotations sorted by key, and one oversize value early
         * in that order -- last-applied-configuration is the usual one --
         * would otherwise cost the pod every annotation after it, the sink
         * override among them. */
        if (b.len + klen + vlen + 2 > PODCACHE_MAX_META_BYTES)
            continue;
        if (buf_append(&b, m->key, klen) != 0 || buf_append(&b, "", 1) != 0 ||
            buf_append(&b, m->value->u.str.s, vlen) != 0 ||
            buf_append(&b, "", 1) != 0) {
            buf_free(&b);
            *out_count = 0;
            return nullptr;
        }
        (*out_count)++;
    }

    if (*out_count == 0) {
        buf_free(&b);
        return nullptr;
    }
    return b.p; /* ownership moves to the caller */
}

/* The container names on a pod, in the key/value layout the other blobs use so
 * that everything downstream of it is shared. Init containers are included
 * because the kubelet writes a log directory for them too. */
static char *flatten_names(const json_value *pod, uint32_t max_count, uint32_t *out_count)
{
    static const char *LISTS[] = { "containers", "initContainers" };
    const json_value  *spec    = json_object_get(pod, "spec");

    *out_count = 0;
    if (!spec)
        return nullptr;

    buf b = BUF_INIT;
    for (size_t l = 0; l < _Countof(LISTS); l++) {
        const json_value *arr = json_object_get(spec, LISTS[l]);
        if (!arr || arr->kind != JSON_ARRAY)
            continue;
        for (uint32_t i = 0; i < arr->u.arr.count; i++) {
            if (*out_count >= max_count)
                break;
            jstr nm = jstr_of(json_object_get(arr->u.arr.items[i], "name"));
            if (!nm.s || nm.len == 0)
                continue;
            if (b.len + nm.len + 2 > PODCACHE_MAX_META_BYTES)
                break;
            if (buf_append(&b, nm.s, nm.len) != 0 || buf_append(&b, "", 1) != 0 ||
                buf_append(&b, "", 1) != 0) {
                buf_free(&b);
                *out_count = 0;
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
     * the further-behind one. */
    if (e && rv && e->rv && rv < e->rv) {
        e->seen = true;
        return true;
    }

    if (!e && pc->pod_count >= pc->max_pods) {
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
        jstr phase = jstr_of(json_object_get(status, "phase"));
        if (JSTR_IS(phase, "Succeeded") || JSTR_IS(phase, "Failed"))
            ip = (jstr){ nullptr, 0 };
    }

    uint32_t label_count = 0, ann_count = 0, ctr_count = 0;
    char    *labels = flatten(json_object_get(meta, "labels"), pc->max_labels, &label_count);
    char    *anns   = flatten(json_object_get(meta, "annotations"), pc->max_labels, &ann_count);
    char    *ctrs   = pc->track_node ? flatten_names(pod, pc->max_labels, &ctr_count) : nullptr;

    if (e && jstr_same(ns, e->namespace_) && jstr_same(nm, e->name) &&
        jstr_same(node, e->node) && jstr_same(ip, e->pod_ip) &&
        blob_same(labels, label_count, e->labels, e->label_count) &&
        blob_same(anns, ann_count, e->annotations, e->ann_count) &&
        blob_same(ctrs, ctr_count, e->containers, e->container_count)) {
        /* Nothing we store actually changed.
         *
         * The apiserver sends MODIFIED for every change to a pod, and almost
         * all of them are status: a container restarted, a readiness probe
         * flipped, an IP was assigned. None of that is stored here, and four
         * separate memos key off the generation counter -- so moving it for
         * any of that would make every open file on the node re-resolve its
         * labels, its sink override and its metric series to arrive at the
         * answer it already has.
         *
         * A snapshot is the same case multiplied: every pod re-put. Leaving
         * the counter alone here is what makes reconciling cheap enough to do
         * on every reconnect. */
        free(labels);
        free(anns);
        free(ctrs);
        if (rv)
            e->rv = rv;
        e->seen = true;
        return true;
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
        if (!e) {
            free(labels);
            free(anns);
            free(ctrs);
            return false;
        }
        str_copy(e->uid, sizeof(e->uid), uid);
        uint32_t b      = fnv(uid) & pc->mask;
        e->next         = pc->buckets[b];
        pc->buckets[b]  = e;
        pc->pod_count++;
    } else {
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
    }

    e->namespace_      = jstr_dup(ns);
    e->name            = jstr_dup(nm);
    e->node            = jstr_dup(node);
    e->pod_ip          = jstr_dup(ip);
    e->labels          = labels;
    e->label_count     = label_count;
    e->annotations     = anns;
    e->ann_count       = ann_count;
    e->containers      = ctrs;
    e->container_count = ctr_count;
    e->rv          = rv;
    e->seen        = true;

    relink(pc, e);

    pc->generation++;
    metric_set(pc->m_pods, pc->pod_count);
    if (pc->observer)
        pc->observer(pc->observer_ud, PODCACHE_UPSERT, e, prev_node);
    return true;
}

void podcache_remove(podcache *pc, const char *uid)
{
    pod_entry **pp = &pc->buckets[fnv(uid) & pc->mask];
    for (pod_entry *e = *pp; e; pp = &e->next, e = *pp) {
        if (strcmp(e->uid, uid) == 0) {
            *pp = e->next;
            unlink_all(pc, e);
            if (pc->observer)
                pc->observer(pc->observer_ud, PODCACHE_DELETE, e, e->node);
            entry_free(e);
            pc->pod_count--;
            pc->generation++;
            metric_set(pc->m_pods, pc->pod_count);
            return;
        }
    }
}

void podcache_mark_unseen(podcache *pc)
{
    for (uint32_t i = 0; i <= pc->mask; i++)
        for (pod_entry *e = pc->buckets[i]; e; e = e->next)
            e->seen = false;
}

uint32_t podcache_sweep(podcache *pc, uint64_t below)
{
    uint32_t dropped = 0;
    for (uint32_t i = 0; i <= pc->mask; i++) {
        pod_entry **pp = &pc->buckets[i];
        for (pod_entry *e = *pp; e;) {
            pod_entry *next = e->next;
            if (!e->seen && e->rv && e->rv >= below) {
                /* Newer than whoever built this snapshot. They had not caught
                 * up to it, so their silence is not evidence of anything. */
                e->seen = true;
                pp      = &e->next;
                e       = next;
                continue;
            }
            if (!e->seen) {
                *pp = next;
                unlink_all(pc, e);
                if (pc->observer)
                    pc->observer(pc->observer_ud, PODCACHE_DELETE, e, e->node);
                entry_free(e);
                pc->pod_count--;
                pc->generation++;
                dropped++;
            } else {
                pp = &e->next;
            }
            e = next;
        }
    }
    metric_set(pc->m_pods, pc->pod_count);
    return dropped;
}

/* -------------------------------------------------------------------- api -- */

static bool meta_known(void *ud, const pod_identity *id)
{
    podcache *pc = ud;
    if (!pc->synced)
        return false;
    return pod_lookup(pc, id) != nullptr;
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

static uint32_t meta_generation(void *ud)
{
    return ((const podcache *)ud)->generation;
}

void podcache_pod_meta(podcache *pc, pod_meta *out)
{
    out->known      = meta_known;
    out->label      = meta_label;
    out->annotation = meta_annotation;
    out->generation = meta_generation;
    out->ud         = pc;
}

void podcache_set_observer(podcache *pc, podcache_observer_fn fn, void *ud)
{
    pc->observer    = fn;
    pc->observer_ud = ud;
}

void podcache_set_synced(podcache *pc, bool synced)
{
    pc->synced = synced;
}

bool podcache_synced(const podcache *pc)
{
    return pc->synced;
}

void podcache_walk(const podcache *pc, podcache_visit_fn fn, void *ud)
{
    for (uint32_t i = 0; i <= pc->mask; i++) {
        for (const pod_entry *e = pc->buckets[i]; e; e = e->next) {
            if (!fn(ud, e))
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

const char *podcache_node_of_ip(const podcache *pc, const char *ip)
{
    if (!pc->ip_buckets || !ip || !*ip)
        return nullptr;
    for (const pod_entry *e = pc->ip_buckets[fnv(ip) & pc->mask]; e; e = e->next_by_ip)
        if (e->pod_ip && strcmp(e->pod_ip, ip) == 0)
            return e->node;
    return nullptr;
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

    uint32_t want = cfg->buckets ? cfg->buckets : 256;
    uint32_t n    = 1;
    while (n < want && n < (1u << 20))
        n <<= 1;
    pc->mask = n - 1;

    pc->buckets      = calloc(n, sizeof(*pc->buckets));
    pc->name_buckets = calloc(n, sizeof(*pc->name_buckets));
    if (!pc->buckets || !pc->name_buckets)
        goto fail;
    if (pc->track_node) {
        pc->node_buckets = calloc(n, sizeof(*pc->node_buckets));
        pc->ip_buckets   = calloc(n, sizeof(*pc->ip_buckets));
        if (!pc->node_buckets || !pc->ip_buckets)
            goto fail;
    }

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
    free(pc->buckets);
    free(pc->name_buckets);
    free(pc->node_buckets);
    free(pc->ip_buckets);
    free(pc);
}
