#include "source.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "join.h"
#include "log.h"
#include "metrics.h"
#include "queue.h"
#include "route.h"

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

static bool parse_path(const char *path, size_t len, pod_identity *out, char **save_path)
{
    size_t file_slash;
    if (!prev_slash(path, len, &file_slash))
        return false;
    size_t file_start = file_slash + 1;
    if (len - file_start < 5)
        return false;
    if (memcmp(path + len - 4, ".log", 4) != 0)
        return false;

    size_t container_slash;
    if (!prev_slash(path, file_slash, &container_slash))
        return false;
    size_t container_start = container_slash + 1;
    if (container_start >= file_slash)
        return false;

    size_t poddir_slash;
    if (!prev_slash(path, container_slash, &poddir_slash))
        return false;
    size_t poddir_start = poddir_slash + 1;
    if (poddir_start >= container_slash)
        return false;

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
    if (first_us == poddir_start)
        return false;
    if (last_us + 1 >= container_slash)
        return false;
    if (last_us <= first_us + 1)
        return false;

    size_t ns_n  = first_us - poddir_start;
    size_t pod_n = last_us - (first_us + 1);
    size_t uid_n = container_slash - (last_us + 1);
    size_t con_n = file_slash - container_start;

    // The four names already occur together with single-byte separators.
    // Save the original path alongside them for the lifetime of a source.
    size_t names = file_slash - poddir_start + 1;
    char *block = malloc(names + (save_path ? len + 1 : 0));
    if (!block)
        return false;
    memcpy(block, path + poddir_start, names);
    out->namespace_ = block;
    out->pod       = out->namespace_ + ns_n + 1;
    out->pod_uid   = out->pod + pod_n + 1;
    out->container = out->pod_uid + uid_n + 1;
    out->namespace_[ns_n] = '\0';
    out->pod[pod_n]       = '\0';
    out->pod_uid[uid_n]   = '\0';
    out->container[con_n] = '\0';
    if (save_path)
        *save_path = block + names;
    return true;
}

bool source_parse_path(const char *path, pod_identity *out)
{
    return parse_path(path, strlen(path), out, nullptr);
}

static uint32_t g_serial;

static uint32_t next_serial(void)
{
    if (g_serial == UINT32_MAX)
        g_serial = 0;
    return ++g_serial;
}

source *source_new(const char *path, dev_t dev, ino_t ino, uint32_t ring_cap)
{
    size_t       len = strlen(path);
    pod_identity pod = { 0 };
    char        *owned = nullptr;
    // A rotated name may acquire its identity later. Keep its path with
    // the source itself when there is no name block to hold it.
    (void)parse_path(path, len, &pod, &owned);
    source *src = calloc(1, sizeof(*src) + (owned ? 0 : len + 1));
    if (!src) {
        pod_identity_free(&pod);
        return nullptr;
    }
    src->pod  = pod;
    src->path = owned ? owned : (char *)(src + 1);
    memcpy(src->path, path, len + 1);

    src->ring_max = round_up_pow2(ring_cap);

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

static void refresh_series(source *src)
{
    uint32_t epoch = metrics_epoch();
    if (src->series_serial == src->serial && src->series_epoch == epoch)
        return;
    if (src->series)
        memset(src->series, 0, SOURCE_SERIES * sizeof(*src->series));
    memset(src->series_claimed, 0, sizeof(src->series_claimed));
    src->series_serial = src->serial;
    src->series_epoch  = epoch;
}

metric *source_metric(source *src, unsigned slot, metric_family *family, const char *const *lead,
                      unsigned lead_count)
{
    refresh_series(src);
    if (!src->series)
        src->series = calloc(SOURCE_SERIES, sizeof(*src->series));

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
        return nullptr;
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
    refresh_series(src);
    if (src->series_claimed[who])
        return false;
    src->series_claimed[who] = true;
    return true;
}

void source_fragment_free(source_fragment *part)
{
    if (part) {
        buf_free(&part->msg);
        free(part);
    }
}

void source_release(source *src)
{
    if (!src || --src->refs > 0)
        return;

    if (src->fd >= 0)
        close(src->fd);
    source_release(src->ahead);
    buf_free(&src->pending);
    source_fragment_free(src->partial[0]);
    source_fragment_free(src->partial[1]);
    buf_free(&src->joined);
    join_forget(src);
    pod_identity_free(&src->pod);
    free(src->ring);
    free(src->series);
    for (unsigned d = 0; d < WL_COUNT; d++)
        free(src->workload[d]);
    free(src->fields);
    free(src->sink_choice);
    free(src->edit.prog);
    free(src->route.prog);
    free(src);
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

static constexpr uint16_t DELTA_SPILL = UINT16_MAX >> 1;
static constexpr uint32_t OFFSET_SPILL = UINT32_MAX >> 1;

static size_t ring_stride(source_ring_kind kind)
{
    return sizeof(uint16_t) << kind;
}

static uint64_t ring_slot(const source *src, uint64_t seq)
{
    uint32_t i = (uint32_t)seq & (src->ring_cap - 1);
    if (src->ring_kind == RING_DELTA16) {
        uint16_t slot = ((const uint16_t *)src->ring)[i];
        if ((slot >> 1) == DELTA_SPILL)
            return (src->ring_spill << 1) | (slot & 1u);
        return slot;
    }
    if (src->ring_kind == RING_OFFSET64)
        return ((const uint64_t *)src->ring)[i];
    uint32_t slot = ((const uint32_t *)src->ring)[i];
    if ((slot >> 1) == OFFSET_SPILL)
        return (src->ring_spill << 1) | (slot & 1u);
    return slot;
}

uint64_t source_pending_end(const source *src, uint32_t back)
{
    if (back >= source_inflight(src))
        return src->safe_offset;
    if (src->ring_kind != RING_DELTA16)
        return ring_slot(src, src->ring_tail - 1 - back) >> 1;

    uint64_t end = src->ring_last;
    for (uint32_t i = 0; i < back; i++)
        end -= ring_slot(src, src->ring_tail - 1 - i) >> 1;
    return end & INFLIGHT_OFFSET;
}

static void put_slot(void *ring, source_ring_kind kind, uint32_t i, uint64_t slot)
{
    if (kind == RING_DELTA16)
        ((uint16_t *)ring)[i] = (uint16_t)slot;
    else if (kind == RING_OFFSET32)
        ((uint32_t *)ring)[i] = (uint32_t)slot;
    else
        ((uint64_t *)ring)[i] = slot;
}

[[gnu::noinline]] static bool grow_ring(source *src, source_ring_kind kind)
{
    uint32_t old = src->ring_cap, cap = old;
    if (source_inflight(src) == old)
        cap = old ? 2 * old : LA_MIN(src->ring_max, SOURCE_RING_MIN);
    size_t stride = ring_stride(kind);
    if (kind != src->ring_kind) {
        void *wide = malloc(cap * stride);
        if (!wide)
            return false;
        uint64_t end = src->safe_offset;
        for (uint64_t seq = src->ring_head; seq < src->ring_tail; seq++) {
            uint64_t slot = ring_slot(src, seq);
            if (src->ring_kind == RING_DELTA16) {
                end = (end + (slot >> 1)) & INFLIGHT_OFFSET;
                slot = (end << 1) | (slot & 1u);
            }
            put_slot(wide, kind, (uint32_t)seq & (cap - 1), slot);
        }
        free(src->ring);
        src->ring       = wide;
        src->ring_cap   = cap;
        src->ring_kind  = kind;
        src->ring_spill = 0;
        return true;
    }
    char *ring = realloc(src->ring, cap * stride);
    if (!ring)
        return false;

    if (old) {
        uint32_t head = (uint32_t)src->ring_head & (old - 1);
        if (src->ring_head & old)
            memcpy(ring + (old + head) * stride, ring + head * stride, (old - head) * stride);
        else
            memcpy(ring + old * stride, ring, head * stride);
    }
    src->ring     = ring;
    src->ring_cap = cap;
    return true;
}

bool source_track(source *src, uint64_t end_offset, uint64_t *out_seq)
{
    if (source_ring_full(src))
        return false;

    uint32_t inflight = source_inflight(src);
    source_ring_kind kind = src->ring_kind;
    uint64_t value = end_offset & INFLIGHT_OFFSET;
    if (kind == RING_DELTA16) {
        uint64_t prev = inflight ? src->ring_last : src->safe_offset;
        if (value >= prev && value - prev < DELTA_SPILL && !src->ring_spill)
            value -= prev;
        else if (prev >= OFFSET_SPILL || value >= OFFSET_SPILL || src->ring_spill >= OFFSET_SPILL)
            kind = RING_OFFSET64;
        else
            kind = RING_OFFSET32;
    } else if (kind == RING_OFFSET32 && (value >= OFFSET_SPILL || src->ring_spill)) {
        kind = RING_OFFSET64;
    }
    if ((inflight >= src->ring_cap || kind != src->ring_kind) && !grow_ring(src, kind))
        return false;

    uint64_t seq = src->ring_tail++;
    put_slot(src->ring, kind, (uint32_t)seq & (src->ring_cap - 1), value << 1);
    if (kind == RING_DELTA16)
        src->ring_last = end_offset & INFLIGHT_OFFSET;
    src->ring_rested = false;
    *out_seq = seq;

    if (inflight + 1 > src->ring_hw)
        src->ring_hw = inflight + 1;
    return true;
}

bool source_set_workload(source *src, workload_dim dim, const char *value)
{
    char **slot = &src->workload[dim];

    if (!value) {
        if (*slot)
            src->serial = next_serial();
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

    uint32_t gen = meta->generation ? meta->generation(meta->ud) : 1;
    if (src->workload_gen == gen && src->workload_cfg_gen == cfg_gen)
        return;

    if (meta->known && !meta->known(meta->ud, &src->pod))
        return;

    src->workload_gen     = gen;
    src->workload_cfg_gen = cfg_gen;

    for (unsigned d = 0; d < WL_COUNT; d++) {
        const label_fallbacks *f = &fallbacks[d];
        const char            *v = nullptr;

        for (uint32_t i = 0; i < f->count && !v; i++)
            v = meta->label(meta->ud, &src->pod, f->labels[i]);

        (void)source_set_workload(src, (workload_dim)d, v);
    }
}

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

typedef struct {
    char     pairs[POD_FIELDS_MAX * (RECORD_PLAIN_MAX + 1 + POD_FIELD_VALUE_MAX + 1)];
    size_t   len;
    uint32_t count;
    uint16_t at[POD_FIELDS_MAX];
    uint16_t vlen[POD_FIELDS_MAX];
    uint8_t  nlen[POD_FIELDS_MAX];
} field_set;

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

static bool field_set_install(source *src, const field_set *fs)
{
    if (fs->count == src->field_count && fs->len == src->fields_len &&
        (fs->len == 0 || memcmp(fs->pairs, src->fields->pairs, fs->len) == 0))
        return true;
    source_fields *fresh = nullptr;
    if (fs->count) {
        fresh = malloc(sizeof(*fresh) + fs->len);
        if (!fresh)
            return false;
        memcpy(fresh->pairs, fs->pairs, fs->len);
        for (uint32_t i = 0; i < fs->count; i++) {
            fresh->at[i]   = fs->at[i];
            fresh->vlen[i] = fs->vlen[i];
            fresh->nlen[i] = fs->nlen[i];
        }
    }
    free(src->fields);
    src->fields      = fresh;
    src->field_count = fs->count;
    src->fields_len  = fs->count ? (uint32_t)fs->len : 0;
    src->serial = next_serial();
    return true;
}

void source_resolve_fields(source *src, const struct pod_meta *meta, const pod_field *fields,
                           uint32_t count, uint32_t cfg_gen)
{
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
    if (!field_set_install(src, &fs))
        return;
    src->fields_gen     = gen;
    src->fields_cfg_gen = cfg_gen;
}

[[gnu::noinline]] static void ring_decay(source *src)
{
    src->ring_spill = 0;
    uint32_t want = round_up_pow2(2 * src->ring_hw);
    if (want < SOURCE_RING_MIN)
        want = SOURCE_RING_MIN;
    if (want > src->ring_max)
        want = src->ring_max;
    src->ring_hw = 0;
    if (want >= src->ring_cap)
        return;

    void *ring = malloc(want * ring_stride(src->ring_kind));
    if (!ring)
        return;
    free(src->ring);
    src->ring     = ring;
    src->ring_cap = want;
}

void source_settle_dropped(source *src, uint64_t safe_end)
{
    if (src->ring_head == src->ring_tail) {
        if (safe_end > src->safe_offset)
            src->safe_offset = safe_end;
        return;
    }

    uint64_t seq = src->ring_tail - 1;
    uint64_t last = ring_slot(src, seq);
    uint64_t end = src->ring_kind == RING_DELTA16 ? src->ring_last : last >> 1;
    if (safe_end <= end)
        return;
    safe_end &= INFLIGHT_OFFSET;
    uint64_t limit = OFFSET_SPILL;
    if (src->ring_kind == RING_DELTA16) {
        src->ring_last = safe_end;
        safe_end = (safe_end - end + (last >> 1)) & INFLIGHT_OFFSET;
        limit = DELTA_SPILL;
    }
    // Dropping a line must never need an allocation. Only the newest
    // slot can be extended, and the next append widens before reusing it.
    if (src->ring_kind != RING_OFFSET64 && safe_end >= limit) {
        src->ring_spill = safe_end;
        safe_end = limit;
    }
    put_slot(src->ring, src->ring_kind, (uint32_t)seq & (src->ring_cap - 1),
             (safe_end << 1) | (last & 1u));
}

void source_ack(source *src, uint64_t seq)
{
    if (seq < src->ring_head || seq >= src->ring_tail)
        return;

    if (seq != src->ring_head) {
        uint32_t i = (uint32_t)seq & (src->ring_cap - 1);
        if (src->ring_kind == RING_DELTA16)
            ((uint16_t *)src->ring)[i] |= 1u;
        else if (src->ring_kind == RING_OFFSET64)
            ((uint64_t *)src->ring)[i] |= 1u;
        else
            ((uint32_t *)src->ring)[i] |= 1u;
        return;
    }

    uint64_t slot = ring_slot(src, seq);
    do {
        uint64_t end = slot >> 1;
        if (src->ring_kind == RING_DELTA16)
            end = (src->safe_offset + end) & INFLIGHT_OFFSET;
        if (end > src->safe_offset)
            src->safe_offset = end;
        if (++src->ring_head == src->ring_tail) {
            src->sent_to = 0;
            ring_decay(src);
            return;
        }
        slot = ring_slot(src, src->ring_head);
    } while (slot & 1u);
}

void source_rest(source *src)
{
    // Busy files may never drain their acknowledgement ring. A completed
    // stack trace needn't pin its large buffer while ordinary lines arrive.
    buf_shrink(&src->joined, 4096);
    if (src->ring_head != src->ring_tail)
        return;
    if (!src->ring_rested) {
        src->ring_rested = true;
        return;
    }
    free(src->ring);
    src->ring     = nullptr;
    src->ring_cap = 0;
    src->ring_hw  = 0;
    src->ring_kind = RING_DELTA16;
    free(src->series);
    src->series = nullptr;
    if (src->pending.len == 0)
        buf_free(&src->pending);
    if (src->joined.len == 0)
        buf_free(&src->joined);
    if (src->join)
        join_rest(src);
}

void source_seek(source *src, uint64_t offset)
{
    src->read_offset = offset;
    src->guard_len   = 0;
    src->cut_pending = false;
    src->safe_offset = offset;
    src->eof         = false;
    src->maybe_more  = true;

    buf_reset(&src->pending);
    src->pending_open = false;
    src->skipping    = false;
    src->last_cri_ns = 0;
    for (int pi = 0; pi < 2; pi++) {
        source_fragment_free(src->partial[pi]);
        src->partial[pi] = nullptr;
        src->text_memo[pi]         = 0;
        src->format_hint[pi]       = 0;
        src->ml_auto[pi]           = 0;
        src->ml_auto_at[pi]        = 0;
    }
    src->partial_retry = 0;
    src->crossed     = false;
    src->settle_owed = 0;

    buf_reset(&src->joined);
    join_forget(src);
    src->join_active = false;
    src->join_retry_single = false;
    src->join_lines  = 0;

    src->ring_head = src->ring_tail;
    src->ring_spill = 0;
}
