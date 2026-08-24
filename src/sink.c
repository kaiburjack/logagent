#include "sink.h"

#include <string.h>

#include "log.h"
#include "util.h"

static metric *series(const char *family_name, metric_kind kind, const char *help,
                      const char *sink_name)
{
    return metrics_series(metrics_define(family_name, kind, help, "sink"), sink_name);
}

/* The submitted counter's severity spellings; the pipeline's record counters
 * use the same ones, so the two families sum against each other. */
static const char *level_of(log_severity sev)
{
    switch (sev) {
    case LOG_SEV_TRACE:  return "trace";
    case LOG_SEV_DEBUG:  return "debug";
    case LOG_SEV_INFO:   return "info";
    case LOG_SEV_NOTICE: return "notice";
    case LOG_SEV_WARN:   return "warn";
    case LOG_SEV_ERROR:  return "error";
    case LOG_SEV_FATAL:  return "fatal";
    case LOG_SEV_UNKNOWN: break;
    }
    return "unknown";
}

bool sink_init(sink *s, const char *name, const sink_vtable *vt, uint32_t cap, uint64_t max_bytes)
{
    str_copy(s->name, sizeof(s->name), name);
    s->vt = vt;
    if (!rqueue_init(&s->q, cap, max_bytes))
        return false;

    /* Defined here, resolved per severity on first use in sink_submit. */
    (void)metrics_definev("logagent_sink_submitted_total", METRIC_COUNTER,
                          "Records accepted into a sink queue.",
                          (const char *[]){ "sink", "level" }, 2);
    s->m.sent = series("logagent_sink_sent_total", METRIC_COUNTER,
                            "Records confirmed delivered by a sink.", s->name);
    s->m.dropped   = series("logagent_sink_dropped_total", METRIC_COUNTER,
                            "Records discarded without delivery.", s->name);
    s->m.errors    = series("logagent_sink_errors_total", METRIC_COUNTER,
                            "Send attempts that failed.", s->name);
    s->m.queue_bytes = series("logagent_sink_queue_bytes", METRIC_GAUGE,
                              "Bytes of records waiting in a sink queue.", s->name);
    s->m.queue_len   = series("logagent_sink_queue_records", METRIC_GAUGE,
                              "Records waiting in a sink queue.", s->name);
    return true;
}

bool sink_submit(sink *s, record *r)
{
    if (!rqueue_push(&s->q, r))
        return false;

    metric **slot = &s->m.submitted[r->severity <= LOG_SEV_FATAL ? r->severity : 0];
    if (!*slot) {
        metric_family *f = metrics_definev("logagent_sink_submitted_total", METRIC_COUNTER,
                                           "Records accepted into a sink queue.",
                                           (const char *[]){ "sink", "level" }, 2);
        const char    *values[2] = { s->name, level_of(r->severity) };
        *slot                    = metrics_seriesv(f, values, 2);
    }
    metric_inc(*slot);
    return true;
}

bool sink_tick(sink *s, uint64_t now_ms)
{
    return s->vt->tick ? s->vt->tick(s, now_ms) : false;
}

void sink_request_flush(sink *s)
{
    if (s->vt->flush)
        s->vt->flush(s);
}

bool sink_quiet(const sink *s)
{
    if (!rqueue_empty(&s->q))
        return false;
    return s->vt->quiet ? s->vt->quiet(s) : true;
}

void sink_sample_gauges(sink *s)
{
    metric_set(s->m.queue_bytes, rqueue_bytes(&s->q));
    metric_set(s->m.queue_len, rqueue_len(&s->q));
}

int sink_local_fd(const sink *s)
{
    return s->vt->local_fd ? s->vt->local_fd(s) : -1;
}

void sink_destroy(sink *s)
{
    if (!s)
        return;
    uint32_t abandoned = rqueue_len(&s->q);
    if (abandoned)
        log_warn("sink %s: discarding %u queued record(s) at shutdown", s->name, abandoned);
    metric_add(s->m.dropped, abandoned);
    rqueue_free(&s->q);
    if (s->vt->destroy)
        s->vt->destroy(s);
}
