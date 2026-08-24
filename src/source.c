#include "source.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "log.h"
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

static char *dup_range(const char *s, size_t start, size_t end)
{
    size_t n = end - start;
    char  *p = malloc(n + 1);
    if (!p)
        return NULL;
    memcpy(p, s + start, n);
    p[n] = '\0';
    return p;
}

void pod_identity_free(pod_identity *id)
{
    free(id->namespace_);
    free(id->pod);
    free(id->pod_uid);
    free(id->container);
    id->namespace_ = NULL;
    id->pod        = NULL;
    id->pod_uid    = NULL;
    id->container  = NULL;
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

    pod_identity id = { 0 };
    id.namespace_   = dup_range(path, poddir_start, first_us);
    id.pod          = dup_range(path, first_us + 1, last_us);
    id.pod_uid      = dup_range(path, last_us + 1, container_slash);
    id.container    = dup_range(path, container_start, file_slash);
    if (!id.namespace_ || !id.pod || !id.pod_uid || !id.container) {
        pod_identity_free(&id);
        return false;
    }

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

source *source_new(const char *path, dev_t dev, ino_t ino, uint32_t ring_cap)
{
    source *src = calloc(1, sizeof(*src));
    if (!src)
        return NULL;

    src->path = strdup(path);
    if (!src->path) {
        free(src);
        return NULL;
    }

    src->ring_max = round_up_pow2(ring_cap);
    src->ring_cap = src->ring_max < SOURCE_RING_MIN ? src->ring_max : SOURCE_RING_MIN;
    src->ring     = calloc(src->ring_cap, sizeof(*src->ring));
    if (!src->ring) {
        free(src->path);
        free(src);
        return NULL;
    }

    if (!source_parse_path(path, &src->pod)) {
        /* Still tracked: shipping a log without pod metadata beats dropping
         * it, and the caller counts this. */
        log_warn("source: cannot derive pod identity from %s", path);
    }

    src->dev  = dev;
    src->ino  = ino;
    src->fd   = -1;
    src->wd   = -1;
    src->refs = 1;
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

void source_release(source *src)
{
    if (!src || --src->refs > 0)
        return;

    if (src->fd >= 0)
        close(src->fd);
    buf_free(&src->pending);
    buf_free(&src->partial[0]);
    buf_free(&src->partial[1]);
    buf_free(&src->joined);
    pod_identity_free(&src->pod);
    free(src->ring);
    for (unsigned d = 0; d < WL_COUNT; d++)
        free(src->workload[d]);
    free(src->path);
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

/* Doubles the ring, rehoming what is in flight.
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

    uint32_t       cap  = src->ring_cap * 2;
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

    uint64_t       seq  = src->ring_tail++;
    inflight_slot *slot = &src->ring[seq & (src->ring_cap - 1)];
    slot->end_offset    = end_offset;
    slot->done          = false;
    slot->used          = true;
    *out_seq            = seq;
    return true;
}

bool source_set_workload(source *src, workload_dim dim, const char *value)
{
    char **slot = &src->workload[dim];

    if (!value) {
        free(*slot);
        *slot = NULL;
        return true;
    }
    if (*slot && strcmp(*slot, value) == 0)
        return true;

    char *copy = strdup(value);
    if (!copy)
        return false;
    free(*slot);
    *slot = copy;
    return true;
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
     * trimmed -- returns NULL for every name, and overwriting a resolved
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
        const char            *v = NULL;

        /* First label this pod actually carries. A label present but empty
         * counts as carried: a workload that set app="" said something, even
         * if what it said is not useful, and falling through to the next name
         * would report a different application than its own manifest names. */
        for (uint32_t i = 0; i < f->count && !v; i++)
            v = meta->label(meta->ud, &src->pod, f->labels[i]);

        source_set_workload(src, (workload_dim)d, v);
    }
}

void source_ack(source *src, uint64_t seq)
{
    /* Sequences below the head belong to a window that was already reaped, or
     * discarded by a seek after truncation. Ignoring them keeps late
     * acknowledgements harmless. */
    if (seq < src->ring_head || seq >= src->ring_tail)
        return;

    inflight_slot *slot = &src->ring[seq & (src->ring_cap - 1)];
    if (!slot->used)
        return;
    slot->done = true;

    while (src->ring_head < src->ring_tail) {
        inflight_slot *head = &src->ring[src->ring_head & (src->ring_cap - 1)];
        if (!head->done)
            break;
        if (head->end_offset > src->safe_offset) {
            src->safe_offset = head->end_offset;
            src->dirty       = true;
        }
        head->used = false;
        head->done = false;
        src->ring_head++;
    }
}

void source_seek(source *src, uint64_t offset)
{
    if (src->fd >= 0 && lseek(src->fd, (off_t)offset, SEEK_SET) < 0)
        log_error("lseek(%s, %llu) failed", src->path, (unsigned long long)offset);

    src->read_offset = offset;
    src->safe_offset = offset;
    src->dirty       = true;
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

    /* A multiline group spans offsets that no longer mean anything after a
     * seek, so it goes too. */
    buf_reset(&src->joined);
    src->join_active = false;
    src->join_lines  = 0;

    /* Everything still in flight refers to offsets in the pre-seek file, so
     * retire the whole window; those acknowledgements become no-ops. */
    src->ring_head = src->ring_tail;
    src->seek_gen++;
}
