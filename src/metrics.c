#include "metrics.h"

#include <stdlib.h>
#include <string.h>

#include "log.h"

/* All families of agent and control plane, with room to spare;
 * scripts/metrics-doc.py fails when they no longer fit. */
static constexpr int METRICS_MAX_FAMILIES = 256;

/* The fixed set several times over, for workload series: fifty containers
 * times a dozen families. When full, new counters stop moving (logged), not
 * the agent. */
static constexpr int METRICS_MAX_SERIES = 4096;

/* The family value of a slot freed by a sweep; slots past g_series_count
 * were never used. */
static constexpr uint16_t SERIES_FREE = UINT16_MAX;
static_assert(METRICS_MAX_FAMILIES < SERIES_FREE,
              "a family's position must never read as a free slot");

static metric_family g_families[METRICS_MAX_FAMILIES];
static size_t        g_family_count;
static metric        g_series[METRICS_MAX_SERIES];
static size_t        g_series_count;
static bool          g_series_full_reported;
static bool          g_intern_full_reported;
/* See metrics_series_held(). */
static size_t        g_series_held;
static uint64_t      g_series_refused;
/* Refusals not tracked in g_refused, since room was last freed, and the
 * unbounded label: see metrics.h. */
static uint64_t      g_series_refused_now;
static const char   *g_unbounded_key;

/* A refused series its workload may still request: which series, and a
 * hash of its unbounded label value, by which the workload sweep sees the
 * workload is still present. Removed when the series is made or its
 * workload stays unnamed for the grace. Refusals without that label, or past
 * this table, count in g_series_refused_now until room is next freed. */
typedef struct {
    uint32_t hash;
    uint16_t family;
    uint16_t idle;
    uint64_t owner;
    bool     named;
} refused_series;
static constexpr unsigned REFUSED_KEPT = 256;
static refused_series     g_refused[REFUSED_KEPT];
static unsigned           g_refused_count;

static uint64_t owner_of(const char *value)
{
    uint64_t h = 14695981039346656037u;
    for (const unsigned char *c = (const unsigned char *)value; *c; c++) {
        h ^= *c;
        h *= 1099511628211u;
    }
    return h;
}

/* Records a refusal: of a family that found no slot (`family` nullptr), or
 * of series `want` of `family`, with hash `hash`. */
static void refused_one(const metric_family *family, const char *const *want, uint32_t hash)
{
    g_series_refused++;
    const char *owner = nullptr;
    for (unsigned i = 0; family && g_unbounded_key && i < family->label_count; i++)
        if (strcmp(family->label_keys[i], g_unbounded_key) == 0) {
            owner = want[i];
            break;
        }
    if (!owner || !*owner) {
        g_series_refused_now++;
        return;
    }
    uint16_t fam = (uint16_t)(family - g_families);
    for (unsigned i = 0; i < g_refused_count; i++)
        if (g_refused[i].hash == hash && g_refused[i].family == fam) {
            g_refused[i].idle = 0; /* requested again: its workload is here */
            return;
        }
    if (g_refused_count == REFUSED_KEPT) {
        g_series_refused_now++;
        return;
    }
    g_refused[g_refused_count++] =
        (refused_series){ .hash = hash, .family = fam, .owner = owner_of(owner) };
}

/* Series `hash` of family `fam` was made: no longer missing. */
static void refused_given(uint16_t fam, uint32_t hash)
{
    for (unsigned i = 0; i < g_refused_count; i++)
        if (g_refused[i].hash == hash && g_refused[i].family == fam) {
            g_refused[i] = g_refused[--g_refused_count];
            return;
        }
}

/* Index on family and label values: open addressing over twice the series
 * table, so at most half full. Nothing is deleted in place; a sweep that
 * retires series rebuilds it. Each family's list (creation order) is for
 * the exposition only; walking it per lookup would cost thousands of label
 * compares on a busy node. */
static constexpr int METRICS_INDEX_SIZE = METRICS_MAX_SERIES * 2;
/* A slot holds the series number plus one, 0 for empty: 16 bits keep the
 * index at four pages, all of which become resident once series spread. */
static uint16_t g_index[METRICS_INDEX_SIZE];
static_assert(METRICS_MAX_SERIES < 65535, "a series number plus one must fit the index's slot");

/* FNV-1a over the family's position and each label value. Each value ends
 * with a zero byte and an absent one hashes as 0xff, so different tuples
 * with the same concatenated bytes differ. */
static uint32_t series_hash(const metric_family *family, const char *const *want)
{
    uint32_t h   = 2166136261u;
    uint32_t fam = (uint32_t)(family - g_families);
    for (unsigned i = 0; i < sizeof(fam); i++) {
        h ^= (fam >> (8 * i)) & 0xffu;
        h *= 16777619u;
    }
    for (unsigned i = 0; i < METRIC_MAX_LABELS; i++) {
        if (!want[i]) {
            h ^= 0xffu;
            h *= 16777619u;
            continue;
        }
        for (const unsigned char *p = (const unsigned char *)want[i]; *p; p++) {
            h ^= *p;
            h *= 16777619u;
        }
        h *= 16777619u; /* the terminator: xor with zero, then the step */
    }
    return h;
}

/* Label values repeat across families, so each is stored once, in slabs;
 * a heap block per label per series would be a large share of the agent's
 * memory at rest. A value lives while a series carries it: a sweep that
 * retires series frees unused numbers and packs the rest into fresh slabs. */
static constexpr int INTERN_MAX  = 4096; /* distinct values; matches the series table's scale */
static constexpr int INTERN_SLAB = 4096; /* bytes per slab; label values are pod-name sized */

static const char *g_interned[INTERN_MAX];
static size_t      g_interned_count;
static char       *g_intern_slabs[64];
static size_t      g_intern_slab_count;
static size_t      g_intern_slab_used; /* into the newest slab */

static_assert(INTERN_MAX < 65535, "a value's number plus one must fit a series' label slot");

/* An interned value's number plus one; 0 when not interned. */
static uint16_t intern_find(const char *s)
{
    for (size_t i = 0; i < g_interned_count; i++) {
        if (g_interned[i] && strcmp(g_interned[i], s) == 0)
            return (uint16_t)(i + 1);
    }
    return 0;
}

/* Interns s; returns its number plus one, as series store it, or 0 when
 * there is no room for a new value. */
static uint16_t intern(const char *s)
{
    uint16_t known = intern_find(s);
    if (known)
        return known;
    /* When the table is full, reuse a hole a sweep left below the top. */
    size_t at = g_interned_count;
    if (at == INTERN_MAX) {
        for (at = 0; at < INTERN_MAX && g_interned[at]; at++)
            ;
        if (at == INTERN_MAX)
            return 0;
    }
    size_t n = strlen(s) + 1;
    if (n > INTERN_SLAB)
        return 0; /* too long to be a label */
    if (g_intern_slab_count == 0 || g_intern_slab_used + n > INTERN_SLAB) {
        if (g_intern_slab_count == _Countof(g_intern_slabs))
            return 0;
        char *slab = malloc(INTERN_SLAB);
        if (!slab)
            return 0;
        g_intern_slabs[g_intern_slab_count++] = slab;
        g_intern_slab_used                    = 0;
    }
    char *copy = g_intern_slabs[g_intern_slab_count - 1] + g_intern_slab_used;
    memcpy(copy, s, n);
    g_intern_slab_used += n;
    g_interned[at] = copy;
    if (at == g_interned_count)
        g_interned_count++;
    return (uint16_t)(at + 1);
}

/* A series' i-th label value, or nullptr. */
static const char *label_of(const metric *m, unsigned i)
{
    return m->label[i] ? g_interned[m->label[i] - 1] : nullptr;
}

static uint32_t g_epoch = 1;

uint16_t metric_number(const metric *m)
{
    return m ? (uint16_t)(m - g_series + 1) : 0;
}

metric *metric_at(uint16_t number)
{
    if (!number || number > g_series_count || g_series[number - 1].family == SERIES_FREE)
        return nullptr;
    return &g_series[number - 1];
}

uint32_t metrics_epoch(void)
{
    return g_epoch;
}

const metric *metric_next(const metric *m)
{
    return m && m->next ? &g_series[m->next - 1] : nullptr;
}

metric_family *metrics_define(const char *name, metric_kind kind, const char *help,
                              const char *label_key)
{
    return metrics_definev(name, kind, help, label_key ? &label_key : nullptr, label_key ? 1 : 0);
}

metric_family *metrics_definev(const char *name, metric_kind kind, const char *help,
                               const char *const *label_keys, unsigned label_count)
{
    for (size_t i = 0; i < g_family_count; i++) {
        if (strcmp(g_families[i].name, name) == 0)
            return &g_families[i];
    }
    if (g_family_count == METRICS_MAX_FAMILIES) {
        log_error("metrics: family table full, dropping %s", name);
        refused_one(nullptr, nullptr, 0);
        return nullptr;
    }
    if (label_count > METRIC_MAX_LABELS)
        label_count = METRIC_MAX_LABELS;

    metric_family *f = &g_families[g_family_count++];
    f->name          = name;
    f->help          = help;
    f->kind          = kind;
    f->label_count   = label_count;
    f->series        = nullptr;
    for (unsigned i = 0; i < label_count; i++)
        f->label_keys[i] = label_keys[i];
    return f;
}

static bool same_label(const char *a, const char *b)
{
    if (a == nullptr || b == nullptr)
        return a == b;
    return strcmp(a, b) == 0;
}

metric *metrics_series(metric_family *family, const char *label_value)
{
    return metrics_seriesv(family, &label_value, 1);
}

metric *metrics_seriesv(metric_family *family, const char *const *label_values,
                        unsigned label_count)
{
    if (!family)
        return nullptr;
    if (label_count > METRIC_MAX_LABELS)
        label_count = METRIC_MAX_LABELS;

    const char *want[METRIC_MAX_LABELS] = { nullptr };
    for (unsigned i = 0; i < label_count; i++)
        want[i] = label_values[i];

    uint32_t hash = series_hash(family, want);
    uint16_t fam  = (uint16_t)(family - g_families);
    size_t   slot = hash & (METRICS_INDEX_SIZE - 1);
    for (uint16_t s; (s = g_index[slot]) != 0; slot = (slot + 1) & (METRICS_INDEX_SIZE - 1)) {
        metric *m = &g_series[s - 1];
        if (m->hash != hash || m->family != fam)
            continue;
        bool hit = true;
        for (unsigned i = 0; i < METRIC_MAX_LABELS && hit; i++)
            hit = same_label(label_of(m, i), want[i]);
        if (hit)
            return m;
    }

    /* A never-used slot, else one a sweep freed; for an unbounded series,
     * neither once only the reserved places are left. */
    bool kept_out =
        g_unbounded_key && g_series_held + METRICS_SERIES_KEPT_FREE >= METRICS_MAX_SERIES;
    for (unsigned i = 0; kept_out && i <= family->label_count; i++)
        if (i == family->label_count)
            kept_out = false;
        else if (strcmp(family->label_keys[i], g_unbounded_key) == 0)
            break;
    metric *m     = nullptr;
    bool    fresh = !kept_out && g_series_count < METRICS_MAX_SERIES;
    if (fresh)
        m = &g_series[g_series_count];
    else if (!kept_out)
        for (size_t i = 0; i < METRICS_MAX_SERIES && !m; i++)
            if (g_series[i].family == SERIES_FREE)
                m = &g_series[i];

    if (!m) {
        refused_one(family, want, hash);
        /* Once: a hot-path caller would use up the log's rate limit. */
        if (!g_series_full_reported) {
            g_series_full_reported = true;
            log_error("metrics: series table full at %d; %s and anything else new will not be "
                      "counted. Turn off enrich.workload_metrics if this node runs more "
                      "containers than the table holds.",
                      METRICS_MAX_SERIES, family->name);
        }
        return nullptr;
    }

    memset(m, 0, sizeof(*m));
    for (unsigned i = 0; i < METRIC_MAX_LABELS; i++) {
        if (!want[i])
            continue;
        /* On failure, values already interned stay interned. */
        if (!(m->label[i] = intern(want[i]))) {
            /* Once, as for the series table, which normally fills first;
             * this covers the other order. */
            if (!g_intern_full_reported) {
                g_intern_full_reported = true;
                log_error("metrics: label value pool full; %s and anything else "
                          "with new label values will not be counted.",
                          family->name);
            }
            memset(m, 0, sizeof(*m));
            if (!fresh)
                m->family = SERIES_FREE;
            refused_one(family, want, hash);
            return nullptr;
        }
    }

    if (fresh)
        g_series_count++;
    g_series_held++;
    uint16_t self = (uint16_t)(m - g_series + 1);
    m->family     = fam;
    m->value      = 0;
    m->hash       = hash;
    m->next       = 0;
    g_index[slot] = self; /* the empty slot the probe stopped on */
    if (g_refused_count)
        refused_given(fam, hash);

    /* Append, so the exposition is in creation order; scrapes diff well. */
    if (!family->series) {
        family->series = m;
    } else {
        metric *last = family->series;
        while (last->next)
            last = &g_series[last->next - 1];
        last->next = self;
    }
    return m;
}

/* Invalid UTF-8 bytes become U+FFFD: Prometheus rejects the whole scrape
 * when any label value is not UTF-8. */
static int append_escaped(buf *out, const char *s, bool escape_quote)
{
    const char *end = s + strlen(s);
    for (const char *p = s; *p; p++) {
        switch (*p) {
        case '\\':
            if (buf_puts(out, "\\\\") != 0)
                return -1;
            break;
        case '\n':
            if (buf_puts(out, "\\n") != 0)
                return -1;
            break;
        case '"':
            if (escape_quote) {
                if (buf_puts(out, "\\\"") != 0)
                    return -1;
                break;
            }
            [[fallthrough]];
        default:
            if ((unsigned char)*p >= 0x80) {
                size_t n = utf8_seq_len((const unsigned char *)p, (size_t)(end - p));
                if (n == 0) {
                    if (buf_puts(out, "\xef\xbf\xbd") != 0)
                        return -1;
                } else {
                    if (buf_append(out, p, n) != 0)
                        return -1;
                    p += n - 1;
                }
                break;
            }
            if (buf_putc(out, *p) != 0)
                return -1;
        }
    }
    return 0;
}

static const char *g_global_key;
static const char *g_global_value;

void metrics_global_label(const char *key, const char *value)
{
    g_global_key   = key;
    g_global_value = key ? value : nullptr;
}

static int render_labels(buf *out, const metric_family *f, const metric *m)
{
    bool any = false;
    if (g_global_key) {
        if (buf_putc(out, '{') != 0 || buf_puts(out, g_global_key) != 0 ||
            buf_puts(out, "=\"") != 0 || append_escaped(out, g_global_value, true) != 0 ||
            buf_putc(out, '"') != 0)
            return -1;
        any = true;
    }
    for (unsigned i = 0; i < f->label_count; i++) {
        const char *value = label_of(m, i);
        if (!value)
            continue;
        if (buf_puts(out, any ? "," : "{") != 0)
            return -1;
        any = true;
        if (buf_puts(out, f->label_keys[i]) != 0 || buf_puts(out, "=\"") != 0 ||
            append_escaped(out, value, true) != 0 || buf_putc(out, '"') != 0)
            return -1;
    }
    return any ? buf_putc(out, '}') : 0;
}

int metrics_render(buf *out)
{
    for (size_t i = 0; i < g_family_count; i++) {
        const metric_family *f = &g_families[i];
        if (!f->series)
            continue;

        if (buf_puts(out, "# HELP ") != 0 || buf_puts(out, f->name) != 0 || buf_putc(out, ' ') != 0)
            return -1;
        if (append_escaped(out, f->help, false) != 0 || buf_putc(out, '\n') != 0)
            return -1;
        if (buf_puts(out, "# TYPE ") != 0 || buf_puts(out, f->name) != 0)
            return -1;
        if (buf_puts(out, f->kind == METRIC_COUNTER ? " counter\n" : " gauge\n") != 0)
            return -1;

        for (const metric *m = f->series; m; m = metric_next(m)) {
            if (buf_puts(out, f->name) != 0)
                return -1;
            if (render_labels(out, f, m) != 0)
                return -1;
            /* Folded on output only, so internal counters never go
             * backwards. Gauges are absolute and never folded. */
            uint64_t v = m->value;
            if (f->kind == METRIC_COUNTER)
                v &= METRIC_COUNTER_WRAP - 1;
            if (buf_printf(out, " %llu\n", (unsigned long long)v) != 0)
                return -1;
        }
    }
    return 0;
}

/* --- retiring ----------------------------------------------------------- */

/* Workloads named by metrics_keep() since the last sweep, as their values'
 * 16-bit numbers packed in one word: four keys at most. */
static constexpr unsigned SWEEP_MAX_KEYS = 4;
static uint64_t          *g_kept;
static size_t             g_kept_count, g_kept_cap;
static bool               g_kept_short; /* one could not be held: this sweep retires nothing */

void metrics_keep(const char *const *values, unsigned count)
{
    if (count == 0 || count > SWEEP_MAX_KEYS)
        return;
    /* A workload whose series were refused has values no series carries:
     * match it against the refusals first. */
    for (unsigned i = 0; g_refused_count && i < count; i++) {
        if (!values[i])
            continue;
        uint64_t o = owner_of(values[i]);
        for (unsigned r = 0; r < g_refused_count; r++)
            if (g_refused[r].owner == o)
                g_refused[r].named = true;
    }
    uint64_t t = 0;
    for (unsigned i = 0; i < count; i++) {
        uint16_t v = values[i] ? intern_find(values[i]) : 0;
        if (!v)
            return; /* a value no series carries: none of its series to keep */
        t |= (uint64_t)v << (16 * i);
    }
    /* The files of one container usually come one after another. */
    if (g_kept_count > 0 && g_kept[g_kept_count - 1] == t)
        return;
    if (g_kept_count == g_kept_cap) {
        size_t    cap  = g_kept_cap ? 2 * g_kept_cap : 64;
        uint64_t *grow = realloc(g_kept, cap * sizeof(*grow));
        if (!grow) {
            g_kept_short = true;
            return;
        }
        g_kept     = grow;
        g_kept_cap = cap;
    }
    g_kept[g_kept_count++] = t;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

/* The position of each of `keys` among the family's label keys; false when
 * one is missing, so its series belong to no workload. */
static bool key_positions(const metric_family *f, const char *const *keys, unsigned count,
                          unsigned *pos)
{
    for (unsigned k = 0; k < count; k++) {
        unsigned i = 0;
        while (i < f->label_count && strcmp(f->label_keys[i], keys[k]) != 0)
            i++;
        if (i == f->label_count)
            return false;
        pos[k] = i;
    }
    return true;
}

static void index_rebuild(void)
{
    memset(g_index, 0, sizeof(g_index));
    for (size_t fi = 0; fi < g_family_count; fi++)
        for (const metric *m = g_families[fi].series; m; m = metric_next(m)) {
            size_t slot = m->hash & (METRICS_INDEX_SIZE - 1);
            while (g_index[slot])
                slot = (slot + 1) & (METRICS_INDEX_SIZE - 1);
            g_index[slot] = metric_number(m);
        }
}

/* Whether the value `v` lies in `slab`. */
static bool interned_in(const char *v, const char *slab)
{
    return (uintptr_t)v - (uintptr_t)slab < INTERN_SLAB;
}

/* Frees the numbers of values no series carries, and packs the rest slab by
 * slab into fresh slabs. What is left of a slab fits one slab, so this never
 * needs more slabs than now; packing in number order could need twice as
 * many, since a reused number points into a later slab. All new slabs are
 * allocated before anything moves; if that fails, the numbers are still
 * freed and the bytes wait for a later sweep. */
static void interned_reclaim(void)
{
    bool used[INTERN_MAX] = { false };
    for (size_t fi = 0; fi < g_family_count; fi++)
        for (const metric *m = g_families[fi].series; m; m = metric_next(m))
            for (unsigned i = 0; i < METRIC_MAX_LABELS; i++)
                if (m->label[i])
                    used[m->label[i] - 1] = true;
    for (size_t i = 0; i < g_interned_count; i++)
        if (!used[i])
            g_interned[i] = nullptr;
    while (g_interned_count > 0 && !g_interned[g_interned_count - 1])
        g_interned_count--;

    size_t slabs = 0, fill = INTERN_SLAB;
    for (size_t k = 0; k < g_intern_slab_count; k++)
        for (size_t i = 0; i < g_interned_count; i++) {
            if (!g_interned[i] || !interned_in(g_interned[i], g_intern_slabs[k]))
                continue;
            size_t n = strlen(g_interned[i]) + 1;
            if (fill + n > INTERN_SLAB) {
                slabs++;
                fill = 0;
            }
            fill += n;
        }
    char *fresh[_Countof(g_intern_slabs)] = { nullptr };
    if (slabs > _Countof(fresh))
        return; /* never more than are in use, as above */
    for (size_t k = 0; k < slabs; k++)
        if (!(fresh[k] = malloc(INTERN_SLAB))) {
            for (size_t j = 0; j < k; j++)
                free(fresh[j]);
            return;
        }
    /* A value moved is in a fresh slab, which lies in none of the old. */
    size_t at = 0;
    fill      = slabs ? 0 : INTERN_SLAB;
    for (size_t k = 0; k < g_intern_slab_count; k++)
        for (size_t i = 0; i < g_interned_count; i++) {
            const char *v = g_interned[i];
            if (!v || !interned_in(v, g_intern_slabs[k]))
                continue;
            size_t n = strlen(v) + 1;
            if (fill + n > INTERN_SLAB) {
                at++;
                fill = 0;
            }
            memcpy(fresh[at] + fill, v, n);
            g_interned[i] = fresh[at] + fill;
            fill += n;
        }
    for (size_t k = 0; k < g_intern_slab_count; k++)
        free(g_intern_slabs[k]);
    memcpy(g_intern_slabs, fresh, sizeof(fresh));
    g_intern_slab_count = slabs;
    g_intern_slab_used  = slabs ? fill : 0;
}

size_t metrics_series_held(void)
{
    return g_series_held;
}

uint64_t metrics_series_refused(void)
{
    return g_series_refused;
}

uint64_t metrics_series_refused_now(void)
{
    return g_refused_count + g_series_refused_now;
}

size_t metrics_series_capacity(void)
{
    return METRICS_MAX_SERIES;
}

void metrics_unbounded_by(const char *label_key)
{
    g_unbounded_key = label_key;
}

/* A workload sweep (its keys include the unbounded label) drops refusals
 * of workloads gone for `grace` sweeps. With `aged` false it only clears
 * the named marks, for a sweep that could not record every workload. */
static void refused_sweep(const char *const *keys, unsigned count, unsigned grace, bool aged)
{
    bool workloads = false;
    for (unsigned k = 0; g_unbounded_key && k < count && !workloads; k++)
        workloads = strcmp(keys[k], g_unbounded_key) == 0;
    if (!workloads)
        return;
    for (unsigned i = 0; i < g_refused_count;) {
        refused_series *r = &g_refused[i];
        bool            named = r->named;
        r->named              = false;
        if (named)
            r->idle = 0;
        if (aged && !named && ++r->idle >= grace) {
            *r = g_refused[--g_refused_count];
            continue;
        }
        i++;
    }
}

size_t metrics_sweep(const char *const *keys, unsigned count, unsigned grace)
{
    bool lost    = g_kept_short;
    g_kept_short = false;
    if (count == 0 || count > SWEEP_MAX_KEYS || lost) {
        g_kept_count = 0;
        refused_sweep(keys, count <= SWEEP_MAX_KEYS ? count : 0, grace, false);
        return 0;
    }
    refused_sweep(keys, count, grace, true);
    if (g_kept_count > 1)
        qsort(g_kept, g_kept_count, sizeof(*g_kept), cmp_u64);

    size_t retired = 0;
    for (size_t fi = 0; fi < g_family_count; fi++) {
        metric_family *f = &g_families[fi];
        unsigned       pos[SWEEP_MAX_KEYS];
        if (!key_positions(f, keys, count, pos))
            continue;
        metric *prev = nullptr;
        for (metric *m = f->series; m;) {
            metric  *next  = m->next ? &g_series[m->next - 1] : nullptr;
            uint64_t t     = 0;
            bool     owned = true;
            for (unsigned k = 0; k < count && owned; k++) {
                owned = m->label[pos[k]] != 0;
                t |= (uint64_t)m->label[pos[k]] << (16 * k);
            }
            bool named = owned && g_kept_count &&
                         bsearch(&t, g_kept, g_kept_count, sizeof(*g_kept), cmp_u64);
            if (named)
                m->idle = 0;
            if (owned && !named && ++m->idle >= grace) {
                if (prev)
                    prev->next = m->next;
                else
                    f->series = next;
                memset(m, 0, sizeof(*m));
                m->family = SERIES_FREE;
                g_series_held--;
                retired++;
            } else {
                prev = m;
            }
            m = next;
        }
    }
    g_kept_count = 0;

    if (retired) {
        index_rebuild();
        interned_reclaim();
        g_epoch++;
        g_series_refused_now   = 0;
        g_series_full_reported = false;
        g_intern_full_reported = false;
    }
    return retired;
}

void metrics_reset(void)
{
    free(g_kept);
    g_kept       = nullptr;
    g_kept_count = 0;
    g_kept_cap   = 0;
    g_kept_short = false;
    for (size_t i = 0; i < g_intern_slab_count; i++)
        free(g_intern_slabs[i]);
    memset(g_intern_slabs, 0, sizeof(g_intern_slabs));
    memset(g_interned, 0, sizeof(g_interned));
    g_intern_slab_count = 0;
    g_intern_slab_used  = 0;
    g_interned_count    = 0;
    memset(g_series, 0, sizeof(g_series));
    memset(g_families, 0, sizeof(g_families));
    memset(g_index, 0, sizeof(g_index));
    g_series_count         = 0;
    g_family_count         = 0;
    g_series_held          = 0;
    g_series_refused       = 0;
    g_series_refused_now   = 0;
    g_refused_count        = 0;
    g_unbounded_key        = nullptr;
    g_series_full_reported = false;
    g_epoch++;
    g_intern_full_reported = false;
    g_global_key           = nullptr;
    g_global_value         = nullptr;
}
