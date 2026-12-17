#include "metrics.h"

#include <stdlib.h>
#include <string.h>

#include "log.h"

static constexpr int METRICS_MAX_FAMILIES = 256;

static constexpr int METRICS_MAX_SERIES = 4096;

static constexpr uint16_t SERIES_FREE = UINT16_MAX;
static_assert(METRICS_MAX_FAMILIES < SERIES_FREE, "a family's position must never read as a free slot");

static metric_family g_families[METRICS_MAX_FAMILIES];
static size_t        g_family_count;
static metric        g_series[METRICS_MAX_SERIES];
static size_t        g_series_count;
static bool          g_series_full_reported;
static bool          g_intern_full_reported;
static size_t        g_series_held;
static uint64_t      g_series_refused;
static uint64_t      g_series_refused_now;
static const char   *g_unbounded_key;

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
            g_refused[i].idle = 0;
            return;
        }
    if (g_refused_count == REFUSED_KEPT) {
        g_series_refused_now++;
        return;
    }
    g_refused[g_refused_count++] =
        (refused_series){ .hash = hash, .family = fam, .owner = owner_of(owner) };
}

static void refused_given(uint16_t fam, uint32_t hash)
{
    for (unsigned i = 0; i < g_refused_count; i++)
        if (g_refused[i].hash == hash && g_refused[i].family == fam) {
            g_refused[i] = g_refused[--g_refused_count];
            return;
        }
}

static constexpr int METRICS_INDEX_SIZE = METRICS_MAX_SERIES * 2;
static uint16_t g_index[METRICS_INDEX_SIZE];
static_assert(METRICS_MAX_SERIES < 65535, "a series number plus one must fit the index's slot");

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
        h *= 16777619u;
    }
    return h;
}

static constexpr int    INTERN_MAX   = 4096;
static constexpr size_t INTERN_BYTES = 256 << 10;
static constexpr size_t INTERN_VALUE = 4096;

static char  *g_interned[INTERN_MAX];
static size_t g_interned_count;
static size_t g_interned_bytes;

static_assert(INTERN_MAX < 65535, "a value's number plus one must fit a series' label slot");

static uint16_t intern_find(const char *s)
{
    for (size_t i = 0; i < g_interned_count; i++) {
        if (g_interned[i] && strcmp(g_interned[i], s) == 0)
            return (uint16_t)(i + 1);
    }
    return 0;
}

static uint16_t intern(const char *s)
{
    uint16_t known = intern_find(s);
    if (known)
        return known;
    size_t at = g_interned_count;
    if (at == INTERN_MAX) {
        for (at = 0; at < INTERN_MAX && g_interned[at]; at++)
            ;
        if (at == INTERN_MAX)
            return 0;
    }
    size_t n = strlen(s) + 1;
    if (n > INTERN_VALUE || g_interned_bytes + n > INTERN_BYTES || !(g_interned[at] = strdup(s)))
        return 0;
    g_interned_bytes += n;
    if (at == g_interned_count)
        g_interned_count++;
    return (uint16_t)(at + 1);
}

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

    bool kept_out = g_unbounded_key && g_series_held + METRICS_SERIES_KEPT_FREE >= METRICS_MAX_SERIES;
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
        if (!(m->label[i] = intern(want[i]))) {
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
    g_index[slot] = self;
    if (g_refused_count)
        refused_given(fam, hash);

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
            uint64_t v = m->value;
            if (f->kind == METRIC_COUNTER)
                v &= METRIC_COUNTER_WRAP - 1;
            if (buf_printf(out, " %llu\n", (unsigned long long)v) != 0)
                return -1;
        }
    }
    return 0;
}

static constexpr unsigned SWEEP_MAX_KEYS = 4;
static uint64_t          *g_kept;
static size_t             g_kept_count, g_kept_cap;
static bool               g_kept_short;

void metrics_keep(const char *const *values, unsigned count)
{
    if (count == 0 || count > SWEEP_MAX_KEYS)
        return;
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
            return;
        t |= (uint64_t)v << (16 * i);
    }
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

static void interned_reclaim(void)
{
    bool used[INTERN_MAX] = { false };
    for (size_t fi = 0; fi < g_family_count; fi++)
        for (const metric *m = g_families[fi].series; m; m = metric_next(m))
            for (unsigned i = 0; i < METRIC_MAX_LABELS; i++)
                if (m->label[i])
                    used[m->label[i] - 1] = true;
    for (size_t i = 0; i < g_interned_count; i++)
        if (!used[i] && g_interned[i]) {
            g_interned_bytes -= strlen(g_interned[i]) + 1;
            free(g_interned[i]);
            g_interned[i] = nullptr;
        }
    while (g_interned_count > 0 && !g_interned[g_interned_count - 1])
        g_interned_count--;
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
            bool named =
                owned && g_kept_count && bsearch(&t, g_kept, g_kept_count, sizeof(*g_kept), cmp_u64);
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
    for (size_t i = 0; i < g_interned_count; i++)
        free(g_interned[i]);
    memset(g_interned, 0, sizeof(g_interned));
    g_interned_count = 0;
    g_interned_bytes = 0;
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
