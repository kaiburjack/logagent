/* metrics.h -- Prometheus counters and gauges.
 *
 * Families and series live in static storage: an update is a pointer
 * dereference and an add, with no lookup, allocation or atomics (one thread).
 * Finding a series is an index lookup; hot-path callers do it once per file
 * and remember it (the memos in tailer.c and pipeline.c).
 *
 * A family has up to METRIC_MAX_LABELS label keys. Anything about a
 * container's log carries the workload labels. A nullptr value is not
 * rendered, so the same call site gives an unlabelled series while workload
 * labels are off:
 *
 *      logagent_bytes_read_total{namespace="prod",pod="api-0",container="server",
 *                                app="checkout"}
 *
 * A workload's series live while it is on the node (see metrics_sweep());
 * the rest until metrics_reset().
 */
#ifndef LOGAGENT_METRICS_H
#define LOGAGENT_METRICS_H

#include <stdint.h>

#include "util.h"

static constexpr int METRIC_MAX_LABELS = 6;

typedef enum {
    METRIC_COUNTER,
    METRIC_GAUGE,
} metric_kind;

typedef struct metric        metric;
typedef struct metric_family metric_family;

/* One series. References are 16-bit table numbers, not pointers, keeping a
 * series at 32 bytes instead of 80; a busy node has thousands. */
struct metric {
    uint64_t value;
    uint32_t hash;   /* of the family and the label values; the registry's index key */
    uint16_t next;   /* the family's next series: table number plus one; 0 at the end */
    uint16_t family; /* the family's position in its table */
    uint16_t label[METRIC_MAX_LABELS]; /* interned value number plus one; 0 for none */
    uint16_t idle; /* sweeps in a row that found its workload gone */
};
static_assert(sizeof(metric) == 32, "a series is counted in the thousands; see above");

struct metric_family {
    const char *name;
    const char *help;
    const char *label_keys[METRIC_MAX_LABELS];
    unsigned    label_count;
    metric_kind kind;
    metric     *series;
};

/* Registers a family with no label (nullptr) or one. Returns nullptr only
 * when the static table is full, a programming error. */
metric_family *metrics_define(const char *name, metric_kind kind, const char *help,
                              const char *label_key);

/* Registers a family with several label keys, in metrics_seriesv() order. */
metric_family *metrics_definev(const char *name, metric_kind kind, const char *help,
                               const char *const *label_keys, unsigned label_count);

/* The series for a label value (nullptr for an unlabelled family), created
 * on first use. nullptr when the table is full; every mutator accepts
 * nullptr, so callers need not check. */
metric *metrics_series(metric_family *family, const char *label_value);

/* The series for a tuple of label values; any of them may be nullptr. */
metric *metrics_seriesv(metric_family *family, const char *const *label_values,
                        unsigned label_count);

/* Retiring the series of workloads that left the node. A series belongs to
 * a workload when its family has all the sweep's keys (the workload labels)
 * and it has a value for each. Before each sweep, metrics_keep() names the
 * workloads still present (values in key order). The sweep retires series
 * of workloads not named for `grace` sweeps in a row (the grace lets a
 * scrape see their last counts), frees their slots and unused label values,
 * and moves metrics_epoch(). Returns how many were retired. */
void   metrics_keep(const char *const *values, unsigned count);
size_t metrics_sweep(const char *const *keys, unsigned count, unsigned grace);

/* Series held, and requests refused for a full series table or label pool
 * (counters not kept, logged only once). Both since metrics_reset(). */
size_t   metrics_series_held(void);
uint64_t metrics_series_refused(void);

/* Refused series still missing. One with the unbounded label counts until
 * made (its workload asks again after metrics_epoch() moves, a quiet one on
 * its next line) or until a sweep finds its workload gone; a few hundred are
 * tracked this way. Other refusals count until the registry next frees room. */
uint64_t metrics_series_refused_now(void);

/* Total series capacity. */
size_t metrics_series_capacity(void);

/* Series with this label (workloads, by pod) are unbounded in number and
 * may not take the table's last METRICS_SERIES_KEPT_FREE places. A sink or
 * connection gets its series once, when made, and would otherwise count
 * nothing for its life. Unset, nothing is reserved. Until metrics_reset(). */
static constexpr unsigned METRICS_SERIES_KEPT_FREE = 256;
void                      metrics_unbounded_by(const char *label_key);

/* Counters are exported modulo this. Prometheus stores float64, exact only
 * up to 2^53. The wrap to zero looks like a restart, which rate() and
 * increase() handle; only the scrape interval spanning it under-counts.
 * Internally counters stay full uint64. */
static constexpr uint64_t METRIC_COUNTER_WRAP = UINT64_C(1) << 52;

/* The next series of m's family in creation order, or nullptr. */
const metric *metric_next(const metric *m);

/* A series by number: two bytes instead of an eight-byte pointer, small
 * enough for a table per tailed file. Numbers start at one; zero is no
 * series, both ways. A number is valid until metrics_epoch() moves, which it
 * does on metrics_reset() and on a sweep that retires series. */
uint16_t metric_number(const metric *m);
metric  *metric_at(uint16_t number);
uint32_t metrics_epoch(void);

static inline void metric_add(metric *m, uint64_t delta)
{
    if (m)
        m->value += delta;
}

static inline void metric_inc(metric *m)
{
    if (m)
        m->value++;
}

static inline void metric_set(metric *m, uint64_t value)
{
    if (m)
        m->value = value;
}

static inline void metric_sub(metric *m, uint64_t delta)
{
    if (m)
        m->value = m->value > delta ? m->value - delta : 0;
}

static inline uint64_t metric_get(const metric *m)
{
    return m ? m->value : 0;
}

/* One label pair added to every series, like an external label: the agent
 * and the control plane are one binary with the same families, and pod-name
 * patterns confuse them. Set once at startup before any render; the pointers
 * are borrowed and must outlive the registry. A nullptr key clears it. */
void metrics_global_label(const char *key, const char *value);

/* Renders the whole registry in Prometheus text exposition format. */
int metrics_render(buf *out);

/* Drops every family and series and frees their memory: for the tests and
 * at exit. */
void metrics_reset(void);

#endif /* LOGAGENT_METRICS_H */
