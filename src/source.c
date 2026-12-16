#include "source.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "log.h"
#include "metrics.h"
#include "route.h"

/* Scans backwards for the '/' that precedes the component ending at `from`.
 * Index based so the search never forms a pointer before the string. */
static bool prev_slash(const char *path, size_t from, size_t *out)
{
    for (size_t i = from; i-- > 0;) {
        if (path[i] == '/') {
            *out = i;
            return true;
        }
    }
    return false;
}

void pod_identity_free(pod_identity *id)
{
    /* The four strings live in one block that namespace_ heads -- see
     * source_parse_path, the only producer of an identity this is called
     * on. Everything else builds identities out of borrowed strings and
     * never frees them. */
    free(id->namespace_);
    id->namespace_ = nullptr;
    id->pod        = nullptr;
    id->pod_uid    = nullptr;
    id->container  = nullptr;
}

bool source_parse_path(const char *path, pod_identity *out)
{
    size_t len = strlen(path);

    /* <restart>.log */
    size_t file_slash;
    if (!prev_slash(path, len, &file_slash))
        return false;
    size_t file_start = file_slash + 1;
    if (len - file_start < 5) /* at least "0.log" */
        return false;
    if (memcmp(path + len - 4, ".log", 4) != 0)
        return false;

    /* <container>/ */
    size_t container_slash;
    if (!prev_slash(path, file_slash, &container_slash))
        return false;
    size_t container_start = container_slash + 1;
    if (container_start >= file_slash)
        return false;

    /* <namespace>_<pod>_<uid>/ */
    size_t poddir_slash;
    if (!prev_slash(path, container_slash, &poddir_slash))
        return false;
    size_t poddir_start = poddir_slash + 1;
    if (poddir_start >= container_slash)
        return false;

    /* Namespaces and pod names are DNS labels and cannot contain '_', while
     * the UID is a UUID, so the first and last underscores delimit the pod
     * name unambiguously even though the pod name may not. */
    size_t first_us = 0, last_us = 0;
    bool   have_first = false, have_last = false;
    for (size_t i = poddir_start; i < container_slash; i++) {
        if (path[i] != '_')
            continue;
        if (!have_first) {
            first_us   = i;
            have_first = true;
        }
        last_us   = i;
        have_last = true;
    }
    if (!have_first || !have_last || first_us == last_us)
        return false;
    if (first_us == poddir_start)                /* empty namespace */
        return false;
    if (last_us + 1 >= container_slash)          /* empty uid */
        return false;
    if (last_us <= first_us + 1)                 /* empty pod name */
        return false;

    /* One block for all four: they are born together from one path and die
     * together in pod_identity_free, and separate blocks per tracked file
     * add up to a real share of what the agent keeps live at rest.
     * namespace_ heads the block; the other three point into it. */
    size_t ns_n  = first_us - poddir_start;
    size_t pod_n = last_us - (first_us + 1);
    size_t uid_n = container_slash - (last_us + 1);
    size_t con_n = file_slash - container_start;

    char *block = malloc(ns_n + pod_n + uid_n + con_n + 4);
    if (!block)
        return false;

    pod_identity id = { 0 };
    char        *at = block;
    id.namespace_   = at;
    memcpy(at, path + poddir_start, ns_n);
    at[ns_n] = '\0';
    at += ns_n + 1;
    id.pod = at;
    memcpy(at, path + first_us + 1, pod_n);
    at[pod_n] = '\0';
    at += pod_n + 1;
    id.pod_uid = at;
    memcpy(at, path + last_us + 1, uid_n);
    at[uid_n] = '\0';
    at += uid_n + 1;
    id.container = at;
    memcpy(at, path + container_start, con_n);
    at[con_n] = '\0';

    *out = id;
    return true;
}

static uint32_t round_up_pow2(uint32_t v)
{
    if (v < 2)
        return 2;
    v--;
    v |= v >> 1;
    v |= v >> 2;
    v |= v >> 4;
    v |= v >> 8;
    v |= v >> 16;
    return v + 1;
}

static uint32_t g_serial;

/* Never zero, so a memo that starts empty cannot match a real source. */
static uint32_t next_serial(void)
{
    if (g_serial == UINT32_MAX)
        g_serial = 0;
    return ++g_serial;
}

source *source_new(const char *path, dev_t dev, ino_t ino, uint32_t ring_cap)
{
    /* The path rides in the struct's own block: it is set once here and
     * lives exactly as long as the source. */
    size_t  path_n = strlen(path) + 1;
    source *src    = calloc(1, sizeof(*src) + path_n);
    if (!src)
        return nullptr;
    src->path = (char *)(src + 1);
    memcpy(src->path, path, path_n);

    /* No ring yet: source_track makes one for the first record. Most of the
     * containers on a node say nothing for minutes at a time, and a file that
     * has nothing in flight has nothing to keep a ring for. */
    src->ring_max = round_up_pow2(ring_cap);

    /* A path that says no pod is still tracked: shipping a log without pod
     * metadata beats dropping it. Not said here: a rotated file's name says
     * none, and the caller gives it the identity of the log it was before
     * deciding whether there is anything to say (watcher.c). */
    (void)source_parse_path(path, &src->pod);

    src->dev    = dev;
    src->ino    = ino;
    src->fd     = -1;
    src->wd     = -1;
    src->refs   = 1;
    src->serial = next_serial();
    return src;
}

void source_ref(source *src)
{
    if (src)
        src->refs++;
}

const char *const SOURCE_LABEL_KEYS[SOURCE_LABEL_COUNT] = { "namespace", "pod", "container",
                                                           "app" };

void source_label_values(const source *src, const char *out[SOURCE_LABEL_COUNT])
{
    out[0] = src->pod.namespace_;
    out[1] = src->pod.pod;
    out[2] = src->pod.container;
    /* "unknown" rather than an absent label: a pod with no application label
     * and a pod the cache has not seen are the same thing to a dashboard, and
     * a series that sometimes has the label and sometimes does not is worse
     * than one that always says so. */
    /* Content, not just the pointer. A label that is present but empty is
     * deliberately treated as carried when it is resolved -- a workload that
     * set app="" said something -- but app="" is not a value Prometheus keeps:
     * it drops the label, and the series silently changes shape. The Loki sink
     * guards the same hazard the same way. */
    out[3] = (src->workload[WL_APP] && src->workload[WL_APP][0]) ? src->workload[WL_APP]
                                                                 : "unknown";
}

const char *source_describe(const source *src, char *out, size_t cap)
{
    if (src->pod.namespace_ && src->pod.pod && src->pod.container)
        snprintf(out, cap, "%s/%s/%s", src->pod.namespace_, src->pod.pod, src->pod.container);
    else
        snprintf(out, cap, "%s", src->path);
    return out;
}

metric *source_metric(source *src, unsigned slot, metric_family *family, const char *const *lead,
                      unsigned lead_count)
{
    uint32_t epoch = metrics_epoch();

    if (!src->series) {
        /* Without the table every call looks its series up, which is slower
         * and no less right. */
        src->series = calloc(SOURCE_SERIES, sizeof(*src->series));
    } else if (src->series_serial != src->serial || src->series_epoch != epoch) {
        memset(src->series, 0, SOURCE_SERIES * sizeof(*src->series));
    }
    src->series_serial = src->serial;
    src->series_epoch  = epoch;

    uint16_t known = src->series && slot < SOURCE_SERIES ? src->series[slot] : 0;
    if (known == SOURCE_SERIES_NONE)
        return nullptr;
    if (known)
        return metric_at(known);

    const char *values[METRIC_MAX_LABELS] = { nullptr };
    unsigned    n                         = 0;
    for (unsigned i = 0; i < lead_count && n < METRIC_MAX_LABELS; i++)
        values[n++] = lead[i];
    if (n + SOURCE_LABEL_COUNT > METRIC_MAX_LABELS)
        return nullptr; /* a family with more labels than a series can carry */
    source_label_values(src, &values[n]);
    n += SOURCE_LABEL_COUNT;

    metric *m = metrics_seriesv(family, values, n);
    if (src->series && slot < SOURCE_SERIES) {
        uint16_t number = metric_number(m);
        src->series[slot] = number ? number : SOURCE_SERIES_NONE;
    }
    return m;
}

bool source_series_claim(source *src, unsigned who)
{
    /* A serial is never zero, which is what a file that has claimed nothing
     * holds. */
    uint32_t epoch = metrics_epoch();
    if (src->series_claimed[who] == src->serial && src->series_claimed_epoch[who] == epoch)
        return false;
    src->series_claimed[who]       = src->serial;
    src->series_claimed_epoch[who] = epoch;
    return true;
}

void source_release(source *src)
{
    if (!src || --src->refs > 0)
        return;

    if (src->fd >= 0)
        close(src->fd);
    source_release(src->ahead);
    buf_free(&src->pending);
    buf_free(&src->partial[0]);
    buf_free(&src->partial[1]);
    buf_free(&src->joined);
    pod_identity_free(&src->pod);
    free(src->ring);
    free(src->series);
    for (unsigned d = 0; d < WL_COUNT; d++)
        free(src->workload[d]);
    free(src->fields);
    free(src->sink_choice);
    free(src->edit.prog);
    free(src->route.prog);
    free(src); /* the path lives in this block */
}

uint32_t source_inflight(const source *src)
{
    return (uint32_t)(src->ring_tail - src->ring_head);
}

bool source_ring_full(const source *src)
{
    return source_inflight(src) >= src->ring_max;
}

void source_set_ring_max(source *src, uint32_t ring_cap)
{
    src->ring_max = round_up_pow2(ring_cap);
}

/* Doubles the ring, rehoming what is in flight -- or makes the first one, of
 * SOURCE_RING_MIN slots, for a file that has none.
 *
 * The index is `seq & (cap - 1)`, so changing the capacity changes where every
 * live entry belongs: they have to be copied to their new slots rather than
 * the block merely reallocated. There are exactly ring_cap of them when this
 * runs, which is what makes it a straight walk from head to tail.
 *
 * False when the ceiling is reached or memory is not there. Both mean the same
 * thing to the caller -- wait -- and waiting is free: the entry has not been
 * consumed and the tailer will present the same bytes again. */
static bool grow_ring(source *src)
{
    if (src->ring_cap >= src->ring_max)
        return false;

    uint32_t cap = src->ring_cap * 2;
    if (cap == 0)
        cap = src->ring_max < SOURCE_RING_MIN ? src->ring_max : SOURCE_RING_MIN;
    inflight_slot *ring = calloc(cap, sizeof(*ring));
    if (!ring)
        return false;

    for (uint64_t seq = src->ring_head; seq < src->ring_tail; seq++)
        ring[seq & (cap - 1)] = src->ring[seq & (src->ring_cap - 1)];

    free(src->ring);
    src->ring     = ring;
    src->ring_cap = cap;
    return true;
}

bool source_track(source *src, uint64_t end_offset, uint64_t *out_seq)
{
    if (source_ring_full(src))
        return false;

    /* Full, but not at the ceiling yet: take the growth rather than the
     * pause. Reading stops when a file has ring_max records unacknowledged,
     * which is what the setting means; it should not stop because the ring
     * started small. */
    if (source_inflight(src) >= src->ring_cap && !grow_ring(src))
        return false;

    uint64_t seq                         = src->ring_tail++;
    src->ring[seq & (src->ring_cap - 1)] = (end_offset & INFLIGHT_OFFSET) | INFLIGHT_USED;
    src->ring_rested                     = false;
    *out_seq                             = seq;

    uint32_t inflight = source_inflight(src);
    if (inflight > src->ring_hw)
        src->ring_hw = inflight;
    return true;
}

bool source_set_workload(source *src, workload_dim dim, const char *value)
{
    char **slot = &src->workload[dim];

    if (!value) {
        if (*slot)
            src->serial = next_serial(); /* what this file encodes to has changed */
        free(*slot);
        *slot = nullptr;
        return true;
    }
    if (*slot && strcmp(*slot, value) == 0)
        return true;

    char *copy = strdup(value);
    if (!copy)
        return false;
    free(*slot);
    *slot       = copy;
    src->serial = next_serial();
    return true;
}

bool source_program_stale(const source *src, source_program *sp, const struct pod_meta *meta,
                          uint32_t tables)
{
    if (sp->tables != tables) {
        sp->tables = tables;
        return true;
    }
    if (!sp->asked)
        return false;
    uint32_t gen = meta && meta->generation ? meta->generation(meta->ud) : 0;
    if (sp->meta_gen == gen)
        return false;
    /* Something in the cache changed, and that is looked into once. */
    sp->meta_gen = gen;
    return !meta || !meta->changed || meta->changed(meta->ud, &src->pod) != sp->pod;
}

void source_program_made(const source *src, source_program *sp, const struct pod_meta *meta,
                         bool asked)
{
    sp->asked    = asked;
    sp->meta_gen = asked && meta && meta->generation ? meta->generation(meta->ud) : 0;
    sp->pod      = asked && meta && meta->changed ? meta->changed(meta->ud, &src->pod) : 0;
}

void source_resolve_workload(source *src, const struct pod_meta *meta,
                             const label_fallbacks *fallbacks, uint32_t cfg_gen)
{
    if (!meta || !meta->label || !fallbacks)
        return;

    /* All three dimensions share one generation: they come from the same pod's
     * labels in the same cache, so there is no state in which one of them is
     * stale and the others are not. The configuration generation is part of
     * the key as well, because which labels to look at is a setting -- and a
     * reload that changes enrich.workload has to reach files already open. */
    uint32_t gen = meta->generation ? meta->generation(meta->ud) : 1;
    if (src->workload_gen == gen && src->workload_cfg_gen == cfg_gen)
        return;

    /* "The cache cannot answer" is not "the pod carries no such label". A pod
     * that has been deleted -- a rollout, an eviction, a cache that has been
     * trimmed -- returns nullptr for every name, and overwriting a resolved
     * identity with that would strip the labels from records this file has
     * already produced and that are still queued: a record holds a pointer to
     * its source, not a copy of what it was called. A log file belongs to one
     * pod for its whole life, so the last identity the cache gave is still the
     * right one after the pod object is gone. */
    if (meta->known && !meta->known(meta->ud, &src->pod))
        return;

    src->workload_gen     = gen;
    src->workload_cfg_gen = cfg_gen;

    for (unsigned d = 0; d < WL_COUNT; d++) {
        const label_fallbacks *f = &fallbacks[d];
        const char            *v = nullptr;

        /* First label this pod actually carries. A label present but empty
         * counts as carried: a workload that set app="" said something, even
         * if what it said is not useful, and falling through to the next name
         * would report a different application than its own manifest names. */
        for (uint32_t i = 0; i < f->count && !v; i++)
            v = meta->label(meta->ud, &src->pod, f->labels[i]);

        /* A failed copy leaves this dimension holding what it had, and the
         * generation above is already stamped, so nothing asks again until
         * the pod's labels change. One dimension of one file reads stale
         * rather than empty, which is the better of the two on a node that
         * has just run out of memory. */
        (void)source_set_workload(src, (workload_dim)d, v);
    }
}

/* A value as it travels, written at `out` with its terminator: no more than
 * POD_FIELD_VALUE_MAX bytes of it, cut between characters, and every byte
 * that is not UTF-8, every control character and every U+FFFD an
 * underscore. A label's value has none of those; an annotation's is
 * whatever somebody wrote, and a sink that sends one of them as a Loki
 * label has the whole push refused. Returns its length, which is never
 * more than the bytes read. */
static size_t clean_value(char *out, const char *v)
{
    size_t len      = strlen(v);
    size_t n        = utf8_cut(v, len, len < POD_FIELD_VALUE_MAX ? len : POD_FIELD_VALUE_MAX);
    char  *const to = out;
    for (size_t i = 0; i < n;) {
        const unsigned char *p  = (const unsigned char *)v + i;
        size_t               sl = utf8_seq_len(p, n - i);
        if (sl == 0 || *p < 0x20 || *p == 0x7f) {
            *out++ = '_';
            i++;
        } else if (sl == 3 && memcmp(p, "\xEF\xBF\xBD", 3) == 0) {
            *out++ = '_';
            i += 3;
        } else {
            memcpy(out, p, sl);
            out += sl;
            i += sl;
        }
    }
    *out = '\0';
    return (size_t)(out - to);
}

/* A file's fields as they are being put together: the pairs, and where each
 * is. As large as they can be, and on the stack -- nearly every time they
 * come out as what the file has already, and then nothing is allocated. */
typedef struct {
    char     pairs[POD_FIELDS_MAX * (RECORD_PLAIN_MAX + 1 + POD_FIELD_VALUE_MAX + 1)];
    size_t   len;
    uint32_t count;
    uint16_t at[POD_FIELDS_MAX];
    uint16_t vlen[POD_FIELDS_MAX];
    uint8_t  nlen[POD_FIELDS_MAX];
} field_set;

/* One more pair, its value cleaned on the way in when it is not one a file
 * already carries. A name longer than a field's may be is no field: the
 * configuration takes none, so there is none to leave out. */
static void field_set_add(field_set *fs, const char *name, const char *value, bool clean)
{
    size_t nl = strlen(name);
    if (fs->count >= POD_FIELDS_MAX || nl > RECORD_PLAIN_MAX)
        return;
    fs->at[fs->count]   = (uint16_t)fs->len;
    fs->nlen[fs->count] = (uint8_t)nl;
    memcpy(fs->pairs + fs->len, name, nl + 1);
    fs->len += nl + 1;
    size_t vl;
    if (clean) {
        vl = clean_value(fs->pairs + fs->len, value);
    } else {
        vl = strlen(value);
        memcpy(fs->pairs + fs->len, value, vl + 1);
    }
    fs->vlen[fs->count] = (uint16_t)vl;
    fs->len += vl + 1;
    fs->count++;
}

/* Makes them the file's. False when they differ from what it has and there
 * is no memory for them: the file then says what it said. */
static bool field_set_install(source *src, const field_set *fs)
{
    if (fs->count == src->field_count && fs->len == src->fields_len &&
        (fs->len == 0 || memcmp(fs->pairs, src->fields, fs->len) == 0))
        return true;
    char *fresh = nullptr;
    if (fs->count) {
        fresh = malloc(fs->len);
        if (!fresh)
            return false;
        memcpy(fresh, fs->pairs, fs->len);
    }
    free(src->fields);
    src->fields      = fresh;
    src->field_count = fs->count;
    src->fields_len  = fs->count ? (uint32_t)fs->len : 0;
    for (uint32_t i = 0; i < fs->count; i++) {
        src->field_at[i]   = fs->at[i];
        src->field_vlen[i] = fs->vlen[i];
        src->field_nlen[i] = fs->nlen[i];
    }
    src->serial = next_serial(); /* what this file encodes to has changed */
    return true;
}

void source_resolve_fields(source *src, const struct pod_meta *meta, const pod_field *fields,
                           uint32_t count, uint32_t cfg_gen)
{
    /* Nearly every agent, and every record of it: no fields are configured
     * and the file has none. */
    if (count == 0 && !src->fields)
        return;
    if (count && (!meta || !meta->label))
        return;

    uint32_t gen = count && meta->generation ? meta->generation(meta->ud) : 1;
    if (src->fields_gen == gen && src->fields_cfg_gen == cfg_gen)
        return;

    field_set fs;
    fs.len   = 0;
    fs.count = 0;

    /* As for the workload: a pod the cache cannot answer for is not a pod
     * with no such label, and the file keeps what it was last told -- of
     * the fields there still are. One a reload took out of the
     * configuration is not the file's any more, whoever can be asked: a
     * name given to something else since would be on its records twice. */
    if (count && meta->known && !meta->known(meta->ud, &src->pod)) {
        if (!src->fields || src->fields_cfg_gen == cfg_gen)
            return;
        const char *name, *value;
        size_t      nlen, vlen;
        for (uint32_t i = 0; source_field_at(src, i, &name, &nlen, &value, &vlen); i++)
            for (uint32_t k = 0; k < count; k++)
                if (strlen(fields[k].name) == nlen && memcmp(fields[k].name, name, nlen) == 0) {
                    field_set_add(&fs, name, value, false);
                    break;
                }
        /* The pod is asked again at the next record; the configuration has
         * been heard. */
        if (field_set_install(src, &fs))
            src->fields_cfg_gen = cfg_gen;
        return;
    }

    for (uint32_t i = 0; i < count; i++) {
        const pod_field *f = &fields[i];
        const char      *v = nullptr;
        for (uint32_t k = 0; k < f->labels.count && !v; k++)
            v = meta->label(meta->ud, &src->pod, f->labels.labels[k]);
        for (uint32_t k = 0; meta->annotation && k < f->annotations.count && !v; k++)
            v = meta->annotation(meta->ud, &src->pod, f->annotations.labels[k]);
        if (!v && f->namespace_labels.count && meta->namespace_label && meta->namespace_known &&
            meta->namespace_known(meta->ud, &src->pod))
            for (uint32_t k = 0; k < f->namespace_labels.count && !v; k++)
                v = meta->namespace_label(meta->ud, &src->pod, f->namespace_labels.labels[k]);
        if (v && *v)
            field_set_add(&fs, f->name, v, true);
    }
    /* Not stamped when there was no memory for them: the next record asks
     * again, and until one is answered the file says what it said. */
    if (!field_set_install(src, &fs))
        return;
    src->fields_gen     = gen;
    src->fields_cfg_gen = cfg_gen;
}

/* The ring grows to what a sink outage needs and would otherwise keep that
 * capacity for the life of the file: after one deep queue, every busy file
 * holds an inflight_per_file-sized ring, allocated at the heap's worst
 * moment and pinning its pages against malloc_trim long after the queue has
 * drained. So an empty ring decays -- to twice the deepest it actually ran
 * since it last drained dry, never below where a ring starts. Steady flow
 * pays nothing: the ring is already no larger than twice its need, and the
 * decay right after the drain itself is a no-op because that cycle's
 * high-water is the outage's. The shrink lands one quiet cycle later. */
static void ring_decay(source *src)
{
    uint32_t want = round_up_pow2(2 * src->ring_hw);
    if (want < SOURCE_RING_MIN)
        want = SOURCE_RING_MIN;
    if (want > src->ring_max)
        want = src->ring_max;
    src->ring_hw = 0;
    if (want >= src->ring_cap)
        return;

    inflight_slot *ring = calloc(want, sizeof(*ring));
    if (!ring)
        return; /* the big ring still works; low memory is the wrong moment to insist */
    free(src->ring);
    src->ring     = ring;
    src->ring_cap = want;
}

void source_ack(source *src, uint64_t seq)
{
    /* Sequences below the head belong to a window that was already reaped, or
     * discarded by a seek after truncation. Ignoring them keeps late
     * acknowledgements harmless. */
    if (seq < src->ring_head || seq >= src->ring_tail)
        return;

    inflight_slot *slot = &src->ring[seq & (src->ring_cap - 1)];
    if (!(*slot & INFLIGHT_USED))
        return;
    *slot |= INFLIGHT_DONE;

    while (src->ring_head < src->ring_tail) {
        inflight_slot *head = &src->ring[src->ring_head & (src->ring_cap - 1)];
        if (!(*head & INFLIGHT_DONE))
            break;
        uint64_t end = *head & INFLIGHT_OFFSET;
        if (end > src->safe_offset) {
            src->safe_offset = end;
        }
        *head = 0;
        src->ring_head++;
    }

    if (src->ring_head == src->ring_tail)
        ring_decay(src);
}

void source_rest(source *src)
{
    if (src->ring_head != src->ring_tail)
        return;
    if (!src->ring_rested) {
        /* Empty now; whether it stays so is the next call's to see. */
        src->ring_rested = true;
        return;
    }
    /* Nothing in flight and nothing new for a whole interval: the file is at
     * rest, and gives back what it holds only for records -- the ring, the
     * table of series its lines are counted in, and whichever of its buffers
     * are empty. A line begun and not yet ended, or a group still open, is in
     * a buffer that is not empty and stays. */
    free(src->ring);
    src->ring     = nullptr;
    src->ring_cap = 0;
    src->ring_hw  = 0;
    free(src->series);
    src->series = nullptr;
    if (src->pending.len == 0)
        buf_free(&src->pending);
    if (src->joined.len == 0)
        buf_free(&src->joined);
    for (size_t i = 0; i < _Countof(src->partial); i++)
        if (src->partial[i].len == 0)
            buf_free(&src->partial[i]);
}

void source_seek(source *src, uint64_t offset)
{
    /* Reads say where they read from: the descriptor's own position is
     * not used. */
    src->read_offset = offset;
    src->guard_len   = 0;
    src->safe_offset = offset;
    src->eof         = false;
    src->maybe_more  = true;

    buf_reset(&src->pending);
    /* And the memory of an over-long line whose tail was being thrown away:
     * after a truncation there is no such line any more, and leaving this set
     * discards the first real line of the new content instead. */
    src->skipping = false;
    for (int pi = 0; pi < 2; pi++) {
        buf_reset(&src->partial[pi]);
        src->partial_active[pi]    = false;
        src->partial_truncated[pi] = false;
    }
    src->settle_owed = 0;

    /* A multiline group spans offsets that no longer mean anything after a
     * seek, so it goes too. */
    buf_reset(&src->joined);
    src->join_active = false;
    src->join_lines  = 0;

    /* Everything still in flight refers to offsets in the pre-seek file, so
     * retire the whole window; those acknowledgements become no-ops. */
    src->ring_head = src->ring_tail;
}
