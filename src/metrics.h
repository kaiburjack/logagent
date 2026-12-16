/* metrics.h -- Prometheus counters and gauges.
 *
 * Families and series are registered once at start-up and live in static
 * storage, so the hot path is a pointer dereference and an add with no
 * lookup, no allocation and (single-threaded) no atomics.
 *
 * A family declares up to METRIC_MAX_LABELS label keys. Most declare one --
 * per sink, per reason, per stream -- but anything counted about a particular
 * container's log declares three, so that "which workload is producing all
 * this" and "which workload is dropping records" are queries rather than
 * inferences:
 *
 *      logagent_bytes_read_total{namespace="prod",pod="api-0",container="server",
 *                                app="checkout"}
 *      logagent_records_dropped_total{reason="routing_rule",namespace="prod",...}
 *
 * A series may leave later values nullptr, and those labels are then not
 * rendered. That is how the workload dimension stays off until it is asked
 * for: the same call site produces an unlabelled series when the values are
 * nullptr and a labelled one when they are not.
 *
 * Resolving a series is a lookup in an index on the family and the values, and
 * callers on the hot path still resolve once per *file* and remember the answer
 * -- see the memos in tailer.c and pipeline.c -- rather than once per record.
 *
 * A workload's series live as long as the workload is on the node: see
 * metrics_sweep(). Everything else lives until metrics_reset().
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

/* One series. Everything it refers to is named by number rather than by
 * pointer -- the next series of its family, the family, each label value --
 * because all of them live in tables of at most a few thousand entries, and
 * eight pointers made a series eighty bytes where this is thirty-two. A node
 * running a few hundred containers has thousands of them. */
struct metric {
    uint64_t value;
    uint32_t hash;   /* of the family and the label values; the registry's index key */
    uint16_t next;   /* the family's next series: its number in the table plus one, zero at the end */
    uint16_t family; /* the family's position in its table */
    uint16_t label[METRIC_MAX_LABELS]; /* each value's number among the interned ones plus one;
                                        * zero where the series has none */
    uint16_t idle; /* sweeps in a row that found its workload gone; see metrics_sweep() */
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

/* Registers a family with no labels (nullptr) or one. Returns nullptr only if the
 * static table is exhausted, which is a programming error rather than a
 * runtime condition. */
metric_family *metrics_define(const char *name, metric_kind kind, const char *help,
                              const char *label_key);

/* Registers a family with several label keys, in the order their values are
 * passed to metrics_seriesv(). */
metric_family *metrics_definev(const char *name, metric_kind kind, const char *help,
                               const char *const *label_keys, unsigned label_count);

/* Returns the series for a label value, creating it on first use. Pass nullptr
 * for an unlabelled family. Returns nullptr if the table is full; every mutator
 * tolerates a nullptr metric so callers need not check. */
metric *metrics_series(metric_family *family, const char *label_value);

/* The series for a tuple of label values; any of them may be nullptr. */
metric *metrics_seriesv(metric_family *family, const char *const *label_values,
                        unsigned label_count);

/* Retiring the series of a workload that has left the node.
 *
 * A series whose family has every one of a sweep's keys -- the workload
 * labels: namespace, pod, container, application -- and which carries a value
 * for each, belongs to that workload. Before each sweep, metrics_keep() names
 * the workloads still here, by their values in the order of the keys; the
 * sweep then retires every such series whose workload has not been named in
 * `grace` sweeps in a row. Its slot and the label values nothing else uses
 * are given back for the next series, so a node whose pods come and go holds
 * the series of the workloads it has, not of every one it has ever had.
 *
 * Retiring moves metrics_epoch(), so that nothing remembers a series by its
 * number past the sweep that gave the number back. The grace is what lets a
 * scrape see a gone workload's last counts before they leave the exposition.
 * Returns how many were retired. */
void   metrics_keep(const char *const *values, unsigned count);
size_t metrics_sweep(const char *const *keys, unsigned count, unsigned grace);

/* The series the registry holds, and the times one was asked for and could
 * not be made because the table of series or the pool of label values was
 * full. A count the second has moved by is counters that are not being kept:
 * the caller got nullptr, which every mutator takes, and nothing else says
 * so but one line in the log. Both since metrics_reset(). */
size_t   metrics_series_held(void);
uint64_t metrics_series_refused(void);

/* The series refused that are missing now. One with the unbounded label
 * (metrics_unbounded_by()) is missing until it is made -- its workload asks
 * again when metrics_epoch() moves, a quiet one on its next line -- or until
 * a sweep of the workloads has found its workload gone for the grace; up to
 * a few hundred such are told apart, by which series they would have been.
 * Any other refusal -- and one past those -- is counted until the registry
 * next gives room back. Above nothing, something asked for is not there. */
uint64_t metrics_series_refused_now(void);

/* The series there is room for in all. */
size_t metrics_series_capacity(void);

/* The series a process can have any number of are the ones that carry this
 * label -- a node's workloads, by their pod -- and they leave the table's
 * last METRICS_SERIES_KEPT_FREE places to every other series. A sink or a
 * connection takes its series once, as it is made, and one made while the
 * workloads had filled the table would count nothing for as long as it
 * lives. Not said, no places are kept. Until metrics_reset(). */
static constexpr unsigned METRICS_SERIES_KEPT_FREE = 256;
void                      metrics_unbounded_by(const char *label_key);

/* Counters are exported modulo this.
 *
 * Prometheus stores every sample as a float64, whose mantissa is 53 bits: it
 * represents integers exactly up to 2^53 and then starts rounding, so a
 * counter past that point stops moving by one and starts moving by two, then
 * four. What arrives is no longer the number this process is holding.
 *
 * So the exported value is folded into a range a float64 can carry exactly.
 * The fold is a power of two, which makes it exact, and the value drops to
 * zero when it crosses -- which Prometheus already understands, because it is
 * indistinguishable from the process restarting. rate() and increase() treat a
 * decrease as a reset and carry on; the only cost is the one scrape interval
 * that straddles the fold, which under-counts by the part before it.
 *
 * The counters themselves stay full-width uint64 internally. This is a
 * property of the exposition, not of the accounting. */
static constexpr uint64_t METRIC_COUNTER_WRAP = UINT64_C(1) << 52;

/* The series after m in its family, in the order they were created, or
 * nullptr after the last. */
const metric *metric_next(const metric *m);

/* A series by number: two bytes for what a pointer says in eight, which is
 * the difference between a table of them per tailed file and no table.
 * Numbers start at one; zero is no series, both ways. A number is good until
 * metrics_reset(), which metrics_epoch() tells apart: it moves each time the
 * registry is emptied. */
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

/* Renders the whole registry in Prometheus text exposition format. */
/* One label pair rendered onto every series this process exposes -- the
 * in-process equivalent of an external label. What it exists for: the agent
 * and the control plane are the same binary with the same families, and
 * telling their series apart by pod-name pattern is how a control-plane
 * reading gets mistaken for an agent's. Set once at start-up, before
 * anything renders; the pointers are borrowed and must outlive the registry.
 * A nullptr key clears it, which the tests use. */
void metrics_global_label(const char *key, const char *value);

int metrics_render(buf *out);

/* Drops every family and series. Tests only. */
void metrics_reset(void);

#endif /* LOGAGENT_METRICS_H */
