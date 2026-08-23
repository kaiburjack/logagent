/* k8s.c -- see k8s.h. */
#include "k8s.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "http.h"
#include "json.h"
#include "log.h"
#include "metrics.h"
#include "util.h"

#define K8S_SA_DIR   "/var/run/secrets/kubernetes.io/serviceaccount"
#define K8S_CA_FILE  K8S_SA_DIR "/ca.crt"
#define K8S_TOKEN    K8S_SA_DIR "/token"

#define K8S_DEFAULT_HOST "kubernetes.default.svc"
#define K8S_DEFAULT_PORT 443

#define K8S_BACKOFF_BASE 1000u
#define K8S_BACKOFF_MAX  60000u

/* A node's worth of pods, listed in one response. 110 pods is the kubelet's
 * default ceiling; at a few kilobytes each this is generous. */
#define K8S_MAX_LIST_BYTES (16u * 1024 * 1024)

/* A watch is silent between events. What has to be noticed is a connection
 * that has stopped saying anything at all, and the apiserver's bookmarks make
 * that detectable: with allowWatchBookmarks it speaks up regularly. */
#define K8S_WATCH_IDLE_MS 300000u

/* A floor under how often a watch may be re-established. An apiserver that
 * closes watches as fast as they are opened -- a misconfigured proxy in front
 * of it, say -- would otherwise turn "reconnect immediately" into a connect
 * storm aimed at the control plane. */
#define K8S_REWATCH_MIN_MS 250u

#define K8S_HASH_BUCKETS 256
#define K8S_UID_MAX      40

/* Per pod. Both are bounded because a pod's annotations are user input and
 * some controllers write large ones -- last-applied-configuration in
 * particular, which is the whole manifest. */
#define K8S_MAX_META_BYTES 4096

typedef struct pod_entry {
    struct pod_entry *next;         /* chain in the by-uid table */
    struct pod_entry *next_by_name; /* chain in the by-namespace/name table */

    char  uid[K8S_UID_MAX];
    char *namespace_;
    char *name;

    /* "key\0value\0key\0value\0...", one allocation each. Lookup is a linear
     * scan, which for a few dozen entries beats anything with a hash in it. */
    char    *labels;
    uint32_t label_count;
    char    *annotations;
    uint32_t ann_count;

    bool seen; /* set by a LIST sweep; anything unseen afterwards is gone */
} pod_entry;

typedef enum {
    K8S_START = 0, /* nothing yet: LIST */
    K8S_LISTING,
    K8S_WATCHING,
    K8S_REWATCH, /* the last watch ended cleanly; open another shortly */
    K8S_BACKOFF,
} k8s_state;

struct k8s {
    evloop      *loop;
    http_client *http;

    char     host[256];
    uint16_t port;
    char     node[256];
    char    *ca_file;
    char    *token_file;
    bool     insecure;
    bool     plaintext;

    uint64_t resync_ms;
    uint32_t max_labels;
    uint32_t max_pods;

    k8s_state state;
    unsigned  attempt;
    uint64_t  next_ms;
    uint64_t  resync_at_ms;

    char resource_version[32];
    char token[8192];
    char auth[8256];

    /* The watch stream, reassembled into whole lines. */
    buf   stream;
    arena events;

    pod_entry *buckets[K8S_HASH_BUCKETS];
    /* The same entries again, chained by namespace/name. A static pod's log
     * directory is named with the kubelet's manifest hash rather than the
     * mirror pod's UID, so the by-uid table alone cannot find one. */
    pod_entry *name_buckets[K8S_HASH_BUCKETS];
    uint32_t   pod_count;
    uint32_t   generation;
    bool       listed; /* the first LIST has completed */

    char err[192];
    bool have_err;

    metric *m_lists;
    metric *m_watches;
    metric *m_events;
    metric *m_errors;
    metric *m_pods;
};

/* ------------------------------------------------------------- plumbing -- */

static void fail(k8s *k, uint64_t now_ms, const char *fmt, ...) LA_PRINTF(3, 4);

static void fail(k8s *k, uint64_t now_ms, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(k->err, sizeof(k->err), fmt, ap);
    va_end(ap);

    metric_inc(k->m_errors);

    /* The shift is what bounds this, not the clamp: six doublings from one
     * second reach 32s, so K8S_BACKOFF_MAX was never the ceiling it looked
     * like. Shift to seven so the documented minute is actually reachable. */
    unsigned shift = k->attempt > 6 ? 6 : k->attempt;
    uint64_t delay = (uint64_t)K8S_BACKOFF_BASE << shift;
    if (delay > K8S_BACKOFF_MAX)
        delay = K8S_BACKOFF_MAX;
    delay = jitter_ms(delay);
    k->attempt++;

    k->state   = K8S_BACKOFF;
    k->next_ms = now_ms + delay;

    /* Loud the first time, then quiet: an apiserver that is unreachable will
     * be unreachable for a while, and the agent keeps shipping meanwhile with
     * whatever the paths say. */
    if (!k->have_err)
        log_warn("kubernetes: %s (enrichment is stale; retrying in %llums)", k->err,
                 (unsigned long long)delay);
    else
        log_debug("kubernetes: %s (attempt %u)", k->err, k->attempt);
    k->have_err = true;
}

static uint32_t hash_uid(const char *uid)
{
    uint32_t h = 2166136261u;
    for (const char *p = uid; *p; p++) {
        h ^= (unsigned char)*p;
        h *= 16777619u;
    }
    return h & (K8S_HASH_BUCKETS - 1);
}

static pod_entry *cache_find(const k8s *k, const char *uid)
{
    for (pod_entry *e = k->buckets[hash_uid(uid)]; e; e = e->next)
        if (strcmp(e->uid, uid) == 0)
            return e;
    return NULL;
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
    return h & (K8S_HASH_BUCKETS - 1);
}

static pod_entry *cache_find_by_name(const k8s *k, const char *ns, const char *name)
{
    for (pod_entry *e = k->name_buckets[hash_name(ns, name)]; e; e = e->next_by_name)
        if (e->namespace_ && e->name && strcmp(e->namespace_, ns) == 0 &&
            strcmp(e->name, name) == 0)
            return e;
    return NULL;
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

static const pod_entry *pod_lookup(const k8s *k, const pod_identity *id)
{
    const pod_entry *e = id->pod_uid ? cache_find(k, id->pod_uid) : NULL;
    if (e || !id->namespace_ || !id->pod)
        return e;

    /* The fallback is only for the case it was written for. A pod whose
     * directory carries a real UID and is not in the cache is a pod the
     * apiserver has not told us about -- most often one that has just been
     * deleted, whose last lines are still being drained. Answering that with
     * whatever pod holds the name now would attribute one workload's logs to
     * another, and a StatefulSet reuses names on every rollout. */
    if (id->pod_uid && looks_like_uuid(id->pod_uid))
        return NULL;

    return cache_find_by_name(k, id->namespace_, id->pod);
}

static void entry_free(pod_entry *e)
{
    free(e->namespace_);
    free(e->name);
    free(e->labels);
    free(e->annotations);
    free(e);
}

/* Unlinks from the by-name chain. Called before the entry leaves the by-uid
 * chain, and before its namespace and name are freed or replaced. */
static void unlink_by_name(k8s *k, pod_entry *e)
{
    if (!e->namespace_ || !e->name)
        return;
    pod_entry **pp = &k->name_buckets[hash_name(e->namespace_, e->name)];
    for (pod_entry *cur = *pp; cur; pp = &cur->next_by_name, cur = *pp) {
        if (cur == e) {
            *pp = e->next_by_name;
            e->next_by_name = NULL;
            return;
        }
    }
}

static void cache_remove(k8s *k, const char *uid)
{
    pod_entry **pp = &k->buckets[hash_uid(uid)];
    for (pod_entry *e = *pp; e; pp = &e->next, e = *pp) {
        if (strcmp(e->uid, uid) == 0) {
            *pp = e->next;
            unlink_by_name(k, e);
            entry_free(e);
            k->pod_count--;
            k->generation++;
            metric_set(k->m_pods, k->pod_count);
            return;
        }
    }
}

static void cache_clear(k8s *k)
{
    for (uint32_t i = 0; i < K8S_HASH_BUCKETS; i++) {
        pod_entry *e = k->buckets[i];
        while (e) {
            pod_entry *next = e->next;
            entry_free(e);
            e = next;
        }
        k->buckets[i] = NULL;
        k->name_buckets[i] = NULL;
    }
    k->pod_count = 0;
    k->generation++;
}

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
    return NULL;
}

/* Whether two "key\0value\0" blobs hold the same pairs in the same order.
 * Order is stable because both were flattened from the apiserver's own member
 * order for the same object, so this is an equality test and not a set one. */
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

/* ---------------------------------------------------------- pod parsing -- */

/* Flattens a JSON object of strings into "key\0value\0...", stopping at the
 * configured count or byte ceiling. Returns NULL when there is nothing to
 * store, which is the common case for annotations. */
static char *flatten(const json_value *obj, uint32_t max_count, uint32_t *out_count)
{
    *out_count = 0;
    if (!obj || obj->kind != JSON_OBJECT || obj->u.obj.count == 0)
        return NULL;

    buf b = BUF_INIT;
    for (const json_member *m = obj->u.obj.first; m; m = m->next) {
        if (*out_count >= max_count)
            break;
        if (!m->value || m->value->kind != JSON_STRING)
            continue;
        if (b.len + m->key_len + m->value->u.str.len + 2 > K8S_MAX_META_BYTES)
            break;
        if (buf_append(&b, m->key, m->key_len) != 0 || buf_append(&b, "", 1) != 0 ||
            buf_append(&b, m->value->u.str.s, m->value->u.str.len) != 0 ||
            buf_append(&b, "", 1) != 0) {
            buf_free(&b);
            *out_count = 0;
            return NULL;
        }
        (*out_count)++;
    }

    if (*out_count == 0) {
        buf_free(&b);
        return NULL;
    }
    return b.p; /* ownership moves to the caller */
}

/* A JSON string, which the parser borrows from the response and does not
 * terminate: the length is the only thing that says where it ends. Everything
 * this file does with one goes through the three helpers below, so that a
 * label or a name carrying a NUL -- which JSON permits and an apiserver will
 * hand over verbatim -- cannot be silently cut at it either. */
typedef struct {
    const char *s;
    size_t      len;
} jstr;

static jstr str_of(const json_value *v)
{
    if (v && v->kind == JSON_STRING)
        return (jstr){ v->u.str.s, v->u.str.len };
    return (jstr){ NULL, 0 };
}

/* Copies into a fixed buffer and terminates it. False when there is nothing
 * there or it does not fit, which for a UID or a resourceVersion means the
 * object is not one we can use. */
static bool jstr_copy(char *dst, size_t cap, jstr s)
{
    if (!s.s || s.len == 0 || s.len >= cap)
        return false;
    memcpy(dst, s.s, s.len);
    dst[s.len] = '\0';
    return true;
}

static bool jstr_is(jstr s, const char *lit, size_t lit_len)
{
    return s.s && s.len == lit_len && memcmp(s.s, lit, lit_len) == 0;
}

#define JSTR_IS(s, lit) jstr_is((s), "" lit, sizeof(lit) - 1)

/* A heap copy, terminated, or NULL for an absent string. */
static char *jstr_dup(jstr s)
{
    if (!s.s)
        return NULL;
    char *p = malloc(s.len + 1);
    if (!p)
        return NULL;
    memcpy(p, s.s, s.len);
    p[s.len] = '\0';
    return p;
}

static bool jstr_same(jstr s, const char *c)
{
    if (!c)
        return s.s == NULL;
    if (!s.s)
        return false;
    return strlen(c) == s.len && memcmp(c, s.s, s.len) == 0;
}

/* Adds or replaces one pod. Returns false only on a malformed object. */
static bool cache_put(k8s *k, const json_value *pod)
{
    const json_value *meta = json_object_get(pod, "metadata");
    if (!meta)
        return false;

    jstr ns = str_of(json_object_get(meta, "namespace"));
    jstr nm = str_of(json_object_get(meta, "name"));

    /* Terminated here and used as a C string from now on: it is the key of
     * both hash tables and it is bounded, so one copy answers for all of it. */
    char uid[K8S_UID_MAX];
    if (!jstr_copy(uid, sizeof(uid), str_of(json_object_get(meta, "uid"))))
        return false;

    if (!cache_find(k, uid) && k->pod_count >= k->max_pods) {
        /* A node cannot hold this many pods; something is wrong upstream and
         * growing without bound is not the answer. */
        return false;
    }

    uint32_t label_count = 0, ann_count = 0;
    char    *labels      = flatten(json_object_get(meta, "labels"), k->max_labels, &label_count);
    char    *anns = flatten(json_object_get(meta, "annotations"), k->max_labels, &ann_count);

    pod_entry *e = cache_find(k, uid);
    if (!e) {
        e = calloc(1, sizeof(*e));
        if (!e) {
            free(labels);
            free(anns);
            return false;
        }
        str_copy(e->uid, sizeof(e->uid), uid);
        uint32_t b    = hash_uid(uid);
        e->next       = k->buckets[b];
        k->buckets[b] = e;
        k->pod_count++;
    } else if (jstr_same(ns, e->namespace_) && jstr_same(nm, e->name) &&
               blob_same(labels, label_count, e->labels, e->label_count) &&
               blob_same(anns, ann_count, e->annotations, e->ann_count)) {
        /* Nothing we store actually changed.
         *
         * The apiserver sends MODIFIED for every change to a pod, and almost
         * all of them are status: a container restarted, a readiness probe
         * flipped, an IP was assigned. None of that is in this cache, but the
         * generation counter was bumped for it anyway -- and that counter is
         * what four separate memos key off (source_resolve_workload, the sink
         * override in pipeline.c, and the metric-series lookups in tailer.c).
         * So a busy cluster made every open file on the node re-resolve its
         * labels, its sink override and its metric series, repeatedly, to
         * arrive at the answer it already had.
         *
         * A relist is the same story multiplied: every pod re-put, every one
         * bumping the counter. Leaving it alone here is what makes reconciling
         * cheap. */
        free(labels);
        free(anns);
        e->seen = true;
        return true;
    } else {
        /* Out of the by-name chain before the strings it was hashed on go
         * away: a pod that was renamed -- or whose name failed to allocate
         * last time -- would otherwise stay linked under the old key. */
        unlink_by_name(k, e);
        free(e->namespace_);
        free(e->name);
        free(e->labels);
        free(e->annotations);
    }

    e->namespace_  = jstr_dup(ns);
    e->name        = jstr_dup(nm);
    e->labels      = labels;
    e->label_count = label_count;
    e->annotations = anns;
    e->ann_count   = ann_count;
    e->seen        = true;

    if (e->namespace_ && e->name) {
        uint32_t nb        = hash_name(e->namespace_, e->name);
        e->next_by_name    = k->name_buckets[nb];
        k->name_buckets[nb] = e;
    }

    k->generation++;
    metric_set(k->m_pods, k->pod_count);
    return true;
}

/* -------------------------------------------------------------- listing -- */

static void start_list(k8s *k, uint64_t now_ms);
static void start_watch(k8s *k, uint64_t now_ms);

static bool read_token(k8s *k)
{
    if (!k->token_file) {
        k->token[0] = '\0';
        return true;
    }
    FILE *f = fopen(k->token_file, "re");
    if (!f)
        return false;
    size_t n    = fread(k->token, 1, sizeof(k->token) - 1, f);
    k->token[n] = '\0';
    fclose(f);
    while (n > 0 && (k->token[n - 1] == '\n' || k->token[n - 1] == '\r'))
        k->token[--n] = '\0';
    return n > 0;
}

static size_t auth_headers(k8s *k, http_header *hdrs, size_t cap)
{
    size_t n = 0;
    if (n < cap)
        hdrs[n++] = (http_header){ "Accept", "application/json" };
    if (k->token[0] && n < cap) {
        snprintf(k->auth, sizeof(k->auth), "Bearer %s", k->token);
        hdrs[n++] = (http_header){ "Authorization", k->auth };
    }
    return n;
}

static void list_done(void *ud, const http_response *r)
{
    k8s     *k   = ud;
    uint64_t now = now_mono_ms();

    if (!r->ok) {
        fail(k, now, "listing pods: %s", r->error);
        return;
    }
    if (r->status == 401 || r->status == 403) {
        fail(k, now,
             "listing pods: HTTP %d -- the service account needs get/list/watch on pods",
             r->status);
        return;
    }
    if (r->status != 200) {
        fail(k, now, "listing pods: HTTP %d", r->status);
        return;
    }

    arena       a;
    arena_init(&a, 64 * 1024);
    json_value *doc = json_parse_object(&a, r->body, r->body_len);
    if (!doc) {
        arena_free(&a);
        fail(k, now, "the pod list was not JSON");
        return;
    }

    const json_value *meta = json_object_get(doc, "metadata");
    if (!jstr_copy(k->resource_version, sizeof(k->resource_version),
                   str_of(json_object_get(meta, "resourceVersion")))) {
        arena_free(&a);
        fail(k, now, "the pod list carried no usable resourceVersion");
        return;
    }

    /* Mark and sweep: a LIST is the truth, so anything it does not mention is
     * gone, however the cache came to believe otherwise. */
    for (uint32_t i = 0; i < K8S_HASH_BUCKETS; i++)
        for (pod_entry *e = k->buckets[i]; e; e = e->next)
            e->seen = false;

    uint32_t          kept  = 0;
    const json_value *items = json_object_get(doc, "items");
    if (items && items->kind == JSON_ARRAY)
        for (uint32_t i = 0; i < items->u.arr.count; i++)
            if (cache_put(k, items->u.arr.items[i]))
                kept++;

    for (uint32_t i = 0; i < K8S_HASH_BUCKETS; i++) {
        pod_entry **pp = &k->buckets[i];
        for (pod_entry *e = *pp; e;) {
            pod_entry *next = e->next;
            if (!e->seen) {
                *pp = next;
                unlink_by_name(k, e);
                entry_free(e);
                k->pod_count--;
                k->generation++;
            } else {
                pp = &e->next;
            }
            e = next;
        }
    }
    metric_set(k->m_pods, k->pod_count);

    arena_free(&a);

    metric_inc(k->m_lists);
    k->attempt  = 0;
    k->have_err = false;
    if (!k->listed)
        log_info("kubernetes: %u pod(s) on this node", kept);
    else
        log_debug("kubernetes: relisted, %u pod(s)", kept);
    k->listed       = true;
    k->resync_at_ms = now + jitter_ms(k->resync_ms);

    start_watch(k, now);
}

static void start_list(k8s *k, uint64_t now_ms)
{
    if (!read_token(k)) {
        fail(k, now_ms, "cannot read the service-account token from %s", k->token_file);
        return;
    }

    char path[512];
    /* resourceVersion=0 matters more than it looks. Without it the apiserver
     * treats the LIST as a consistent read: it goes to etcd and range-scans
     * every pod in the cluster, then applies the field selector server-side --
     * so each agent's "just my node" list costs a full-cluster etcd read, at
     * startup and again on every resync. With it the list is served from the
     * apiserver's own watch cache, which is indexed by spec.nodeName, and
     * costs etcd nothing.
     *
     * The cache may be slightly behind, which is the whole trade. It is safe
     * here because the watch that follows resumes from the resourceVersion
     * this list returned, so nothing between the two is missed. */
    snprintf(path, sizeof(path), "/api/v1/pods?fieldSelector=spec.nodeName=%s&resourceVersion=0",
             k->node);

    http_header hdrs[2];
    size_t      nh = auth_headers(k, hdrs, LA_ARRAY_LEN(hdrs));

    k->state = K8S_LISTING;
    if (!http_request(k->http, "GET", path, hdrs, nh, NULL, 0, list_done, k))
        fail(k, now_ms, "could not start the pod list");
}

/* --------------------------------------------------------------- watch -- */

/* One watch event: {"type":"ADDED","object":{...a Pod...}}. */
static void handle_event(k8s *k, const char *line, size_t len)
{
    arena_reset(&k->events);

    json_value *ev = json_parse_object(&k->events, line, len);
    if (!ev)
        return;

    jstr              type = str_of(json_object_get(ev, "type"));
    const json_value *obj  = json_object_get(ev, "object");
    if (!type.s || !obj)
        return;

    metric_inc(k->m_events);

    /* Every object carries the resourceVersion to resume from, bookmarks
     * included -- that is the entire point of asking for bookmarks. */
    const json_value *meta = json_object_get(obj, "metadata");
    (void)jstr_copy(k->resource_version, sizeof(k->resource_version),
                    str_of(json_object_get(meta, "resourceVersion")));

    if (JSTR_IS(type, "BOOKMARK"))
        return;

    if (JSTR_IS(type, "ERROR")) {
        /* Usually 410 Gone: the resourceVersion is too old to resume from.
         * Relisting is the documented recovery. */
        log_debug("kubernetes: the watch was expired by the apiserver; relisting");
        k->resource_version[0] = '\0';
        http_disconnect(k->http);
        k->state   = K8S_START;
        k->next_ms = 0;
        return;
    }

    if (JSTR_IS(type, "DELETED")) {
        char uid[K8S_UID_MAX];
        if (jstr_copy(uid, sizeof(uid), str_of(json_object_get(meta, "uid"))))
            cache_remove(k, uid);
        return;
    }

    /* ADDED and MODIFIED are both "this is the pod now". */
    cache_put(k, obj);
}

static bool watch_chunk(void *ud, const char *data, size_t len)
{
    k8s *k = ud;

    if (buf_append(&k->stream, data, len) != 0)
        return false;

    /* The apiserver sends one JSON object per line. A partial line stays in
     * the buffer until the rest of it turns up. */
    size_t start = 0;
    for (size_t i = 0; i < k->stream.len; i++) {
        if (k->stream.p[i] != '\n')
            continue;
        if (i > start)
            handle_event(k, k->stream.p + start, i - start);
        start = i + 1;
    }

    if (start > 0) {
        memmove(k->stream.p, k->stream.p + start, k->stream.len - start);
        k->stream.len -= start;
    }
    /* A single event larger than this is not a Pod, it is a problem. */
    return k->stream.len <= K8S_MAX_LIST_BYTES;
}

static void watch_done(void *ud, const http_response *r)
{
    k8s     *k   = ud;
    uint64_t now = now_mono_ms();

    buf_reset(&k->stream);

    /* A watch ending is normal: the apiserver closes them on its own schedule.
     * What follows is another one, from where this left off -- and only a
     * failure counts against the backoff. */
    if (r->ok && r->status == 200) {
        log_debug("kubernetes: the watch ended; resuming");
        k->state   = K8S_REWATCH;
        k->next_ms = now + K8S_REWATCH_MIN_MS;
        return;
    }
    if (r->ok && r->status == 410) {
        k->resource_version[0] = '\0';
        k->state               = K8S_START;
        k->next_ms             = now;
        return;
    }
    if (!r->ok)
        fail(k, now, "watching pods: %s", r->error);
    else
        fail(k, now, "watching pods: HTTP %d", r->status);
}

static void start_watch(k8s *k, uint64_t now_ms)
{
    if (!k->resource_version[0]) {
        k->state   = K8S_START;
        k->next_ms = now_ms;
        return;
    }
    if (!read_token(k)) {
        fail(k, now_ms, "cannot read the service-account token from %s", k->token_file);
        return;
    }

    char path[640];
    /* No timeoutSeconds. Asking for a fixed one defeats the apiserver's own
     * randomisation: left to itself it picks a value in [minRequestTimeout,
     * 2x minRequestTimeout) for each watch precisely so that N clients do not
     * all come back at the same instant. Pinning it to half an hour recreated
     * the herd that parameter exists to prevent. */
    snprintf(path, sizeof(path),
             "/api/v1/pods?fieldSelector=spec.nodeName=%s&watch=1&resourceVersion=%s"
             "&allowWatchBookmarks=true",
             k->node, k->resource_version);

    http_header hdrs[2];
    size_t      nh = auth_headers(k, hdrs, LA_ARRAY_LEN(hdrs));

    buf_reset(&k->stream);
    k->state = K8S_WATCHING;
    metric_inc(k->m_watches);
    if (!http_request_stream(k->http, "GET", path, hdrs, nh, NULL, 0, watch_chunk, watch_done, k))
        fail(k, now_ms, "could not start the pod watch");
}

/* ----------------------------------------------------------------- api -- */

static bool meta_known(void *ud, const pod_identity *id)
{
    k8s *k = ud;
    if (!k->listed)
        return false;
    return pod_lookup(k, id) != NULL;
}

static const char *meta_label(void *ud, const pod_identity *id, const char *key)
{
    k8s            *k = ud;
    const pod_entry *e = pod_lookup(k, id);
    return e ? blob_get(e->labels, e->label_count, key) : NULL;
}

static const char *meta_annotation(void *ud, const pod_identity *id, const char *key)
{
    k8s            *k = ud;
    const pod_entry *e = pod_lookup(k, id);
    return e ? blob_get(e->annotations, e->ann_count, key) : NULL;
}

static uint32_t meta_generation(void *ud)
{
    return ((const k8s *)ud)->generation;
}

void k8s_pod_meta(k8s *k, pod_meta *out)
{
    out->known      = meta_known;
    out->label      = meta_label;
    out->annotation = meta_annotation;
    out->generation = meta_generation;
    out->ud         = k;
}

bool k8s_ready(const k8s *k)
{
    return k->listed;
}

uint64_t k8s_tick(k8s *k, uint64_t now_ms)
{
    http_tick(k->http, now_ms);

    switch (k->state) {
    case K8S_LISTING:
        return 100;

    case K8S_WATCHING:
        /* A periodic relist is cheap insurance: a watch that silently misses
         * an event leaves the cache wrong until something reconciles it. */
        if (k->resync_ms && now_ms >= k->resync_at_ms) {
            http_disconnect(k->http);
            start_list(k, now_ms);
            return 100;
        }
        return k->resync_ms ? k->resync_at_ms - now_ms : 60000;

    case K8S_REWATCH:
        if (now_ms < k->next_ms)
            return k->next_ms - now_ms;
        start_watch(k, now_ms);
        return 100;

    case K8S_BACKOFF:
        if (now_ms < k->next_ms)
            return k->next_ms - now_ms;
        start_list(k, now_ms);
        return 100;

    case K8S_START:
        start_list(k, now_ms);
        return 100;
    }
    return 1000;
}

/* ----------------------------------------------------------- lifecycle -- */

k8s *k8s_new(evloop *l, const k8s_config *cfg)
{
    if (!cfg->node || !*cfg->node) {
        log_error("kubernetes enrichment needs $NODE_NAME to know whose pods to watch; "
                  "set it from the Downward API or turn enrich.kubernetes off");
        return NULL;
    }

    k8s *k = calloc(1, sizeof(*k));
    if (!k)
        return NULL;

    k->loop = l;
    /* Starts at one so that "never resolved" and "resolved when the cache was
     * empty" are distinguishable to anyone memoising on it. */
    k->generation = 1;
    k->resync_ms  = cfg->resync_ms;
    k->max_labels = cfg->max_labels_per_pod ? cfg->max_labels_per_pod : 32;
    k->max_pods   = cfg->max_pods ? cfg->max_pods : 512;
    k->insecure   = cfg->insecure;
    k->plaintext  = cfg->plaintext;
    str_copy(k->node, sizeof(k->node), cfg->node);
    arena_init(&k->events, 16 * 1024);

    const char *host = K8S_DEFAULT_HOST;
    uint16_t    port = K8S_DEFAULT_PORT;
    char        hostbuf[256];

    if (cfg->endpoint && *cfg->endpoint) {
        const char *colon = strrchr(cfg->endpoint, ':');
        if (colon && colon[1]) {
            size_t n = (size_t)(colon - cfg->endpoint);
            if (n >= sizeof(hostbuf))
                n = sizeof(hostbuf) - 1;
            memcpy(hostbuf, cfg->endpoint, n);
            hostbuf[n] = '\0';
            host       = hostbuf;
            port       = (uint16_t)strtoul(colon + 1, NULL, 10);
        } else {
            host = cfg->endpoint;
        }
    } else {
        const char *env_host = getenv("KUBERNETES_SERVICE_HOST");
        const char *env_port = getenv("KUBERNETES_SERVICE_PORT");
        if (env_host && *env_host)
            host = env_host;
        if (env_port && *env_port)
            port = (uint16_t)strtoul(env_port, NULL, 10);
    }
    str_copy(k->host, sizeof(k->host), host);
    k->port = port;

    if (!k->plaintext) {
        const char *ca = cfg->ca_file ? cfg->ca_file : K8S_CA_FILE;
        if (!(k->ca_file = strdup(ca)))
            goto fail;
    }
    const char *tok = cfg->token_file ? cfg->token_file : K8S_TOKEN;
    if (*tok && !(k->token_file = strdup(tok)))
        goto fail;

    http_config hcfg = {
        .host               = k->host,
        .port               = k->port,
        .tls                = !k->plaintext,
        .ca_file            = k->ca_file,
        .insecure           = k->insecure,
        .connect_timeout_ms = 10000,
        .request_timeout_ms = K8S_WATCH_IDLE_MS,
        .max_response_bytes = K8S_MAX_LIST_BYTES,
    };
    k->http = http_new(l, &hcfg);
    if (!k->http)
        goto fail;

    k->m_lists = metrics_series(
        metrics_define("logagent_k8s_lists_total", METRIC_COUNTER,
                       "Pod LIST requests that succeeded.", NULL), NULL);
    k->m_watches = metrics_series(
        metrics_define("logagent_k8s_watches_total", METRIC_COUNTER,
                       "Pod WATCH requests started.", NULL), NULL);
    k->m_events = metrics_series(
        metrics_define("logagent_k8s_events_total", METRIC_COUNTER,
                       "Watch events received.", NULL), NULL);
    k->m_errors = metrics_series(
        metrics_define("logagent_k8s_errors_total", METRIC_COUNTER,
                       "Failed apiserver requests.", NULL), NULL);
    k->m_pods = metrics_series(
        metrics_define("logagent_k8s_pods", METRIC_GAUGE,
                       "Pods on this node in the cache.", NULL), NULL);

    log_info("kubernetes: watching pods on %s via %s://%s:%u", k->node,
             k->plaintext ? "http" : "https", k->host, (unsigned)k->port);
    return k;

fail:
    http_free(k->http);
    free(k->ca_file);
    free(k->token_file);
    arena_free(&k->events);
    free(k);
    return NULL;
}

void k8s_free(k8s *k)
{
    if (!k)
        return;
    cache_clear(k);
    http_free(k->http);
    free(k->ca_file);
    free(k->token_file);
    buf_free(&k->stream);
    arena_free(&k->events);
    free(k);
}
