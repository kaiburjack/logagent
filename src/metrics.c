#include "metrics.h"

#include <stdlib.h>
#include <string.h>

#include "log.h"

#define METRICS_MAX_FAMILIES 128

/* Enough for the fixed metric set several times over, which is what the
 * workload dimension needs: a node running fifty containers multiplies a dozen
 * families by fifty. Past this the affected counters stop moving rather than
 * the agent stopping, and it says so. */
#define METRICS_MAX_SERIES 4096

static metric_family g_families[METRICS_MAX_FAMILIES];
static size_t        g_family_count;
static metric        g_series[METRICS_MAX_SERIES];
static size_t        g_series_count;
static bool          g_series_full_reported;

metric_family *metrics_define(const char *name, metric_kind kind, const char *help,
                              const char *label_key)
{
    return metrics_definev(name, kind, help, label_key ? &label_key : NULL, label_key ? 1 : 0);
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
        return NULL;
    }
    if (label_count > METRIC_MAX_LABELS)
        label_count = METRIC_MAX_LABELS;

    metric_family *f = &g_families[g_family_count++];
    f->name          = name;
    f->help          = help;
    f->kind          = kind;
    f->label_count   = label_count;
    f->series        = NULL;
    for (unsigned i = 0; i < label_count; i++)
        f->label_keys[i] = label_keys[i];
    return f;
}

static bool same_label(const char *a, const char *b)
{
    if (a == NULL || b == NULL)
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
        return NULL;
    if (label_count > METRIC_MAX_LABELS)
        label_count = METRIC_MAX_LABELS;

    const char *want[METRIC_MAX_LABELS] = { NULL };
    for (unsigned i = 0; i < label_count; i++)
        want[i] = label_values[i];

    for (metric *m = family->series; m; m = m->next) {
        bool hit = true;
        for (unsigned i = 0; i < METRIC_MAX_LABELS && hit; i++)
            hit = same_label(m->label_values[i], want[i]);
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
        return NULL;
    }

    metric *m = &g_series[g_series_count];
    memset(m, 0, sizeof(*m));
    for (unsigned i = 0; i < METRIC_MAX_LABELS; i++) {
        if (!want[i])
            continue;
        if (!(m->label_values[i] = strdup(want[i]))) {
            for (unsigned k = 0; k < i; k++)
                free(m->label_values[k]);
            memset(m, 0, sizeof(*m));
            return NULL;
        }
    }

    g_series_count++;
    m->family = family;
    m->value  = 0;

    /* Append rather than prepend so the exposition order matches the order in
     * which series appeared, which makes diffing two scrapes easier. */
    metric **tail = &family->series;
    while (*tail)
        tail = &(*tail)->next;
    m->next = NULL;
    *tail   = m;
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
            LA_FALLTHROUGH;
        default:
            if (buf_putc(out, *p) != 0)
                return -1;
        }
    }
    return 0;
}

static int render_labels(buf *out, const metric_family *f, const metric *m)
{
    bool any = false;
    for (unsigned i = 0; i < f->label_count; i++) {
        if (!m->label_values[i])
            continue;
        if (buf_puts(out, any ? "," : "{") != 0)
            return -1;
        any = true;
        if (buf_puts(out, f->label_keys[i]) != 0 || buf_puts(out, "=\"") != 0 ||
            append_escaped(out, m->label_values[i], true) != 0 || buf_putc(out, '"') != 0)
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

        for (const metric *m = f->series; m; m = m->next) {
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
    for (size_t i = 0; i < g_series_count; i++)
        for (unsigned k = 0; k < METRIC_MAX_LABELS; k++)
            free(g_series[i].label_values[k]);
    memset(g_series, 0, sizeof(g_series));
    memset(g_families, 0, sizeof(g_families));
    g_series_count         = 0;
    g_family_count         = 0;
    g_series_full_reported = false;
}
