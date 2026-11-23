#include "metrics.h"

#include <stdlib.h>
#include <string.h>

#include "log.h"

static constexpr int METRICS_MAX_FAMILIES = 128;

/* Enough for the fixed metric set several times over, which is what the
 * workload dimension needs: a node running fifty containers multiplies a dozen
 * families by fifty. Past this the affected counters stop moving rather than
 * the agent stopping, and it says so. */
static constexpr int METRICS_MAX_SERIES = 4096;

static metric_family g_families[METRICS_MAX_FAMILIES];
static size_t        g_family_count;
static metric        g_series[METRICS_MAX_SERIES];
static size_t        g_series_count;
static bool          g_series_full_reported;
static bool          g_intern_full_reported;

/* Series are found through an index on their family and label values: open
 * addressing over twice the series table, so it is never more than half
 * full, and never deleted from, because a series lives until metrics_reset()
 * clears the index with everything else. Each family also keeps its list, in
 * the order its series appeared, for the exposition; a lookup does not walk
 * it, which for the fixed set would be a dozen label compares and on a node
 * with hundreds of containers thousands, on every switch between files. */
static constexpr int METRICS_INDEX_SIZE = METRICS_MAX_SERIES * 2;
/* A slot holds the series' number in g_series plus one, zero being empty:
 * sixteen bits, so the index is four pages. The hash spreads series over
 * every page of the index once there are a few hundred, and it is the pages
 * touched that are resident. */
static uint16_t g_index[METRICS_INDEX_SIZE];
static_assert(METRICS_MAX_SERIES < 65535, "a series number plus one must fit the index's slot");

/* FNV-1a over the family's position and each label value. A byte no value
 * carries ends each value and another stands for an absent one, so a tuple
 * is told from every other tuple its bytes could also spell. */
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

/* Label values are interned. Series are never retired, so their values live
 * for the life of the registry -- and they repeat: every family a file feeds
 * carries the same namespace, pod, container and application strings. One
 * copy of each value, in slabs that only metrics_reset() returns, holds the
 * whole population; the alternative is one heap block per label per series,
 * which on a busy node is a large share of everything the agent keeps live
 * at rest. */
static constexpr int INTERN_MAX  = 4096; /* distinct values; matches the series table's scale */
static constexpr int INTERN_SLAB = 4096; /* bytes per slab; label values are pod-name sized */

static const char *g_interned[INTERN_MAX];
static size_t      g_interned_count;
static char       *g_intern_slabs[64];
static size_t      g_intern_slab_count;
static size_t      g_intern_slab_used; /* into the newest slab */

static_assert(INTERN_MAX < 65535, "a value's number plus one must fit a series' label slot");

/* The value's number among the interned ones plus one, which is how a series
 * names it; zero when there is no room left for a value not seen before. */
static uint16_t intern(const char *s)
{
    for (size_t i = 0; i < g_interned_count; i++) {
        if (strcmp(g_interned[i], s) == 0)
            return (uint16_t)(i + 1);
    }
    /* A series names its values by number, so a value with no number cannot
     * be one: the table of them fills, and that is the end of new values. */
    if (g_interned_count == INTERN_MAX)
        return 0;
    size_t n = strlen(s) + 1;
    if (n > INTERN_SLAB)
        return 0; /* longer than a slab has no business being a label */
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
    g_interned[g_interned_count++] = copy;
    return (uint16_t)g_interned_count;
}

/* A series' i-th label value, or nullptr where it has none. */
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
    return number && number <= g_series_count ? &g_series[number - 1] : nullptr;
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

    if (g_series_count == METRICS_MAX_SERIES) {
        /* Once, not per call: the caller is on a hot path and the log has a
         * rate limiter it would otherwise spend its whole budget on. */
        if (!g_series_full_reported) {
            g_series_full_reported = true;
            log_error("metrics: series table full at %d; %s and anything else new will not be "
                      "counted. Turn off enrich.workload_metrics if this node runs more "
                      "containers than the table holds.",
                      METRICS_MAX_SERIES, family->name);
        }
        return nullptr;
    }

    metric *m = &g_series[g_series_count];
    memset(m, 0, sizeof(*m));
    for (unsigned i = 0; i < METRIC_MAX_LABELS; i++) {
        if (!want[i])
            continue;
        /* Values already interned stay interned on failure -- the next
         * series to want them finds them for free. */
        if (!(m->label[i] = intern(want[i]))) {
            /* Once, like the series table: past this point a series with
             * label values not seen before cannot be created, and the
             * counters behind it stop moving rather than the agent. The
             * series table fills first on any realistic node; this exists
             * so that the other order does not fail silently. */
            if (!g_intern_full_reported) {
                g_intern_full_reported = true;
                log_error("metrics: label value pool full; %s and anything else "
                          "with new label values will not be counted.",
                          family->name);
            }
            memset(m, 0, sizeof(*m));
            return nullptr;
        }
    }

    g_series_count++;
    uint16_t self = (uint16_t)(m - g_series + 1);
    m->family     = fam;
    m->value      = 0;
    m->hash       = hash;
    m->next       = 0;
    g_index[slot] = self; /* the empty slot the probe above stopped on */

    /* Append rather than prepend so the exposition order matches the order in
     * which series appeared, which makes diffing two scrapes easier. */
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

static int append_escaped(buf *out, const char *s, bool escape_quote)
{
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
            /* Folded here rather than at every increment: the accounting is
             * exact and only what leaves the process is bounded, so nothing
             * inside has to reason about a counter that goes backwards. A
             * gauge is an absolute quantity and is never folded -- resident
             * bytes wrapping to zero would be a lie about the machine. */
            uint64_t v = m->value;
            if (f->kind == METRIC_COUNTER)
                v &= METRIC_COUNTER_WRAP - 1;
            if (buf_printf(out, " %llu\n", (unsigned long long)v) != 0)
                return -1;
        }
    }
    return 0;
}

void metrics_reset(void)
{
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
    g_series_full_reported = false;
    g_epoch++;
    g_intern_full_reported = false;
    g_global_key           = nullptr;
    g_global_value         = nullptr;
}
