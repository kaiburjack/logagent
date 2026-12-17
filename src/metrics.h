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

struct metric {
    uint64_t value;
    uint32_t hash;
    uint16_t next;
    uint16_t family;
    uint16_t label[METRIC_MAX_LABELS];
    uint16_t idle;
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

metric_family *metrics_define(const char *name, metric_kind kind, const char *help,
                              const char *label_key);

metric_family *metrics_definev(const char *name, metric_kind kind, const char *help,
                               const char *const *label_keys, unsigned label_count);

metric *metrics_series(metric_family *family, const char *label_value);

metric *metrics_seriesv(metric_family *family, const char *const *label_values,
                        unsigned label_count);

void   metrics_keep(const char *const *values, unsigned count);
size_t metrics_sweep(const char *const *keys, unsigned count, unsigned grace);

size_t   metrics_series_held(void);
uint64_t metrics_series_refused(void);

uint64_t metrics_series_refused_now(void);

size_t metrics_series_capacity(void);

static constexpr unsigned METRICS_SERIES_KEPT_FREE = 256;
void                      metrics_unbounded_by(const char *label_key);

static constexpr uint64_t METRIC_COUNTER_WRAP = UINT64_C(1) << 52;

const metric *metric_next(const metric *m);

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

static inline uint64_t metric_get(const metric *m)
{
    return m ? m->value : 0;
}

void metrics_global_label(const char *key, const char *value);

int metrics_render(buf *out);

void metrics_reset(void);

#endif
