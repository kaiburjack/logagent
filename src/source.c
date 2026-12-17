#include "source.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "log.h"
#include "metrics.h"
#include "queue.h"
#include "route.h"

/* Finds the last '/' before index `from` in `path` and stores its index in
 * *out. Returns false if there is none. The search uses indexes so that it
 * never forms a pointer before the start of the string. */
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
    /* source_parse_path put all four strings in one block that starts at
     * namespace_. An identity made of borrowed strings is never passed
     * here. */
    free(id->namespace_);
    id->namespace_ = nullptr;
    id->pod        = nullptr;
    id->pod_uid    = nullptr;
    id->container  = nullptr;
}

const char *source_log_instance(const char *name, uint64_t *instance)
{
    const char *p = name;
    uint64_t    n = 0;
    for (; *p >= '0' && *p <= '9'; p++) {
        if (n > (UINT64_MAX - 9) / 10)
            return nullptr;
        n = n * 10 + (uint64_t)(*p - '0');
    }
    if (p == name || strncmp(p, ".log", 4) != 0)
        return nullptr;
    *instance = n;
    return p + 4;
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

    /* Namespaces and pod names are DNS names without '_', and the UID is a
     * UUID. So the first and the last underscore delimit the pod name. */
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

    /* One block holds all four strings and starts at namespace_. Separate
     * blocks for each file would add up for files at rest. */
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

static uint32_t g_serial;

/* Returns the next serial. It is never zero, so an empty cache cannot match
 * a real source. */
static uint32_t next_serial(void)
{
    if (g_serial == UINT32_MAX)
        g_serial = 0;
    return ++g_serial;
}

source *source_new(const char *path, dev_t dev, ino_t ino, uint32_t ring_cap)
{
    /* The path is stored in the struct's own block, so it lives as long as
     * the source. */
    size_t  path_n = strlen(path) + 1;
    source *src    = calloc(1, sizeof(*src) + path_n);
    if (!src)
        return nullptr;
    src->path = (char *)(src + 1);
    memcpy(src->path, path, path_n);

    /* The ring is allocated at source_track's first record, because most
     * containers are quiet for minutes at a time. */
    src->ring_max = round_up_pow2(ring_cap);

    /* A path that names no pod is still tracked, because a log without pod
     * metadata is better than no log. Nothing is logged here, because a
     * rotated file's name names no pod either, and the caller then gives it
     * the identity of its log (watcher.c). */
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
    /* Use "unknown" instead of leaving the label out, so that every series
     * has the same labels. An empty value also becomes "unknown", because
     * Prometheus drops a label with an empty value (the Loki sink does the
     * same). */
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
        /* If calloc fails, each call looks up its series. That is slower
         * but still correct. */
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
        return nullptr; /* the family has more labels than a series can have */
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
    /* A serial is never 0, and a file that has claimed nothing holds 0. */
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
    free(src); /* the path is in this block too */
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

/* Doubles the ring, or allocates the first ring (SOURCE_RING_MIN slots, or
 * ring_max if that is smaller). A record's slot is `seq & (cap - 1)`, so the
 * live entries are copied to their new slots instead of using realloc.
 * Returns false at ring_max or when out of memory. The caller then retries
 * later, which costs nothing because the tailer reads the same bytes
 * again. */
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

    /* If the ring is full but below ring_max, grow it. Reading stops only at
     * ring_max. */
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
            src->serial = next_serial(); /* its encoded form changed */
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
    /* Something in the cache changed. Check once whether it was this
     * pod. */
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

    /* One generation covers all dimensions, because they come from the same
     * pod and cache. The config generation is checked too, so that a reload
     * of enrich.workload reaches open files. */
    uint32_t gen = meta->generation ? meta->generation(meta->ud) : 1;
    if (src->workload_gen == gen && src->workload_cfg_gen == cfg_gen)
        return;

    /* If the cache does not know the pod (deleted or trimmed), that does not
     * mean the pod lacks the label. Clearing the values would also strip them
     * from queued records, which point to their source. A file belongs to one
     * pod for its whole life, so the last result stays valid. */
    if (meta->known && !meta->known(meta->ud, &src->pod))
        return;

    src->workload_gen     = gen;
    src->workload_cfg_gen = cfg_gen;

    for (unsigned d = 0; d < WL_COUNT; d++) {
        const label_fallbacks *f = &fallbacks[d];
        const char            *v = nullptr;

        /* Take the first label the pod has. An empty value counts too,
         * because the next label could report an application that the
         * manifest does not name. */
        for (uint32_t i = 0; i < f->count && !v; i++)
            v = meta->label(meta->ud, &src->pod, f->labels[i]);

        /* If the copy fails, the old value stays until the labels change.
         * When memory runs out, an old value is better than none. */
        (void)source_set_workload(src, (workload_dim)d, v);
    }
}

/* Writes a cleaned, NUL-terminated copy of `v` to `out`. The copy is at most
 * POD_FIELD_VALUE_MAX bytes, cut between characters. Invalid UTF-8, control
 * characters and U+FFFD become '_'. This is needed because an annotation can
 * hold anything, and one bad Loki label fails a whole push. Returns the
 * length, which is never more than strlen(v). */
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

/* A file's fields while they are built, at full size on the stack. They
 * nearly always equal the file's current fields, and then nothing is
 * allocated. */
typedef struct {
    char     pairs[POD_FIELDS_MAX * (RECORD_PLAIN_MAX + 1 + POD_FIELD_VALUE_MAX + 1)];
    size_t   len;
    uint32_t count;
    uint16_t at[POD_FIELDS_MAX];
    uint16_t vlen[POD_FIELDS_MAX];
    uint8_t  nlen[POD_FIELDS_MAX];
} field_set;

/* Adds a name and value pair. Cleans the value if `clean` is set, which
 * callers do unless the value comes from the file's current fields. A name
 * too long for a field is skipped. The configuration does not accept such
 * names. */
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

/* Installs the built fields on the file. Returns false if they differ from
 * the file's fields and memory runs out. The old fields then stay. */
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
    src->serial = next_serial(); /* its encoded form changed */
    return true;
}

void source_resolve_fields(source *src, const struct pod_meta *meta, const pod_field *fields,
                           uint32_t count, uint32_t cfg_gen)
{
    /* The common case: no fields are configured and the file has none. */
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

    /* As for the workload, a pod that the cache does not know keeps its
     * fields. Only the fields that are still configured are kept, because a
     * removed name may now be used by something else, and would then appear
     * twice. */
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
        /* Only the config generation is recorded, so the pod is looked up
         * again on the next record. */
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
    /* If memory runs out, the generations are not recorded, so the next
     * record tries again. */
    if (!field_set_install(src, &fs))
        return;
    src->fields_gen     = gen;
    src->fields_cfg_gen = cfg_gen;
}

/* Shrinks an empty ring to twice the most records it held since it was last
 * empty, but not below SOURCE_RING_MIN. Without this, a ring grown during a
 * sink outage would keep that size for the file's life, and malloc_trim
 * could not return its pages. A steady flow costs nothing. After an outage,
 * the ring shrinks the second time it becomes empty. */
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
        return; /* keep the big ring, which still works */
    free(src->ring);
    src->ring     = ring;
    src->ring_cap = want;
}

void source_ack(source *src, uint64_t seq)
{
    /* A sequence number outside the window (reaped, or discarded by a seek)
     * is a late acknowledgement. Ignore it. */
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
        /* The ring is empty now. The next call checks whether it stayed
         * empty. */
        src->ring_rested = true;
        return;
    }
    /* Nothing was tracked for a whole interval. Free the ring, the series
     * table and the empty buffers. Keep a buffer that holds an open line or
     * group. */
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
    /* Reads pass their offset (pread), so the descriptor's file position is
     * not used. */
    src->read_offset = offset;
    src->guard_len   = 0;
    src->safe_offset = offset;
    src->eof         = false;
    src->maybe_more  = true;

    buf_reset(&src->pending);
    /* If this stayed set, the first line of the new content would be
     * discarded. */
    src->skipping = false;
    for (int pi = 0; pi < 2; pi++) {
        buf_reset(&src->partial[pi]);
        src->partial_active[pi]    = false;
        src->partial_truncated[pi] = false;
    }
    src->settle_owed = 0;

    /* A group's offsets are not valid after a seek. */
    buf_reset(&src->joined);
    src->join_active = false;
    src->join_lines  = 0;

    /* Drop the in-flight window, because its acknowledgements refer to old
     * offsets. */
    src->ring_head = src->ring_tail;
}
