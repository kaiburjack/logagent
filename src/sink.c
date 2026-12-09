#include "sink.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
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

/* The drop counter's reason spellings, in enum order. */
static const char *reason_of(sink_drop_reason why)
{
    switch (why) {
    case SINK_DROP_REJECTED:        return "rejected";
    case SINK_DROP_TOO_LARGE:       return "too_large";
    case SINK_DROP_LABELS_TOO_LONG: return "labels_too_long";
    case SINK_DROP_UNENCODABLE:     return "unencodable";
    case SINK_DROP_UNWRITABLE:      return "unwritable";
    case SINK_DROP_SHUTDOWN:        return "shutdown";
    case SINK_DROP_REASONS:         break;
    }
    return "unknown";
}

bool sink_init(sink *s, const char *name, const sink_vtable *vt, uint32_t cap, uint64_t max_bytes)
{
    str_copy(s->name, sizeof(s->name), name);
    s->vt               = vt;
    s->resting          = false;
    s->resting_since_ms = 0;
    if (!rqueue_init(&s->q, cap, max_bytes))
        return false;

    /* Every level resolved now, like the drop reasons below: a series
     * resolved on first use is one the table may be full for by then --
     * workload metrics under pod churn fill it -- and a slot left null is a
     * count that never starts and a lookup that runs on every record. */
    metric_family *submitted = metrics_definev("logagent_sink_submitted_total", METRIC_COUNTER,
                                               "Records accepted into a sink queue.",
                                               (const char *[]){ "sink", "level" }, 2);
    for (unsigned i = 0; i <= LOG_SEV_FATAL; i++) {
        const char *values[2] = { s->name, level_of((log_severity)i) };
        s->m.submitted[i]     = metrics_seriesv(submitted, values, 2);
    }
    s->m.sent = series("logagent_sink_sent_total", METRIC_COUNTER,
                            "Records confirmed delivered by a sink.", s->name);

    /* Every reason resolved now rather than on first use, so a sink exposes
     * all of its zeroes from its first scrape: a rate() or increase() over a
     * series that appears only when something is lost begins with the loss
     * itself rather than with the rise to it. */
    metric_family *dropped = metrics_definev("logagent_sink_dropped_total", METRIC_COUNTER,
                                             "Records discarded without delivery.",
                                             (const char *[]){ "sink", "reason" }, 2);
    for (unsigned i = 0; i < SINK_DROP_REASONS; i++) {
        const char *values[2] = { s->name, reason_of((sink_drop_reason)i) };
        s->m.dropped[i]       = metrics_seriesv(dropped, values, 2);
    }

    s->m.errors    = series("logagent_sink_errors_total", METRIC_COUNTER,
                            "Send attempts that failed.", s->name);
    s->m.split     = series("logagent_sink_requests_split_total", METRIC_COUNTER,
                            "Requests refused as too large, by the destination or by something "
                            "on the way to it, whose records went again in smaller requests.",
                            s->name);
    s->m.queue_bytes = series("logagent_sink_queue_bytes", METRIC_GAUGE,
                              "Bytes of records waiting in a sink queue.", s->name);
    s->m.queue_len   = series("logagent_sink_queue_records", METRIC_GAUGE,
                              "Records waiting in a sink queue.", s->name);
    s->m.delay       = series("logagent_sink_delay_seconds", METRIC_GAUGE,
                              "How long the oldest record a sink holds, queued or being sent, "
                              "has waited since it was read; zero when it holds none.",
                              s->name);
    return true;
}

bool sink_submit(sink *s, record *r)
{
    if (!rqueue_push(&s->q, r))
        return false;

    metric_inc(s->m.submitted[r->severity <= LOG_SEV_FATAL ? r->severity : 0]);
    return true;
}

/* How often a refusal is said in full: see sink_refused(). */
static constexpr uint64_t SINK_REFUSALS_EVERY_MS = 60000;

static void refusals_told(sink *s)
{
    if (s->refused.pushes)
        log_error("sink %s: %u more push(es) refused for good since, %llu record(s) in all",
                  s->name, s->refused.pushes, (unsigned long long)s->refused.records);
    s->refused.pushes  = 0;
    s->refused.records = 0;
}

void sink_refused(sink *s, uint64_t now_ms, uint64_t records, const char *fmt, ...)
{
    if (s->refused.said && now_ms - s->refused.said_ms < SINK_REFUSALS_EVERY_MS) {
        s->refused.pushes++;
        s->refused.records += records;
        return;
    }
    refusals_told(s);
    char    line[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    log_error("%s", line);
    s->refused.said    = true;
    s->refused.said_ms = now_ms;
}

bool sink_tick(sink *s, uint64_t now_ms)
{
    /* The count of a spell that has ended, which no full line is coming to
     * carry. */
    if (s->refused.pushes && now_ms - s->refused.said_ms >= SINK_REFUSALS_EVERY_MS)
        refusals_told(s);
    return s->vt->tick ? s->vt->tick(s, now_ms) : false;
}

void sink_dropped(sink *s, sink_drop_reason why, uint64_t n)
{
    metric_add(s->m.dropped[why < SINK_DROP_REASONS ? why : SINK_DROP_REJECTED], n);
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

bool sink_retrying(const sink *s)
{
    return s->vt->retrying ? s->vt->retrying(s) : false;
}

bool sink_holds_aside(const sink *s)
{
    return s->vt->holds_aside ? s->vt->holds_aside(s) : false;
}

bool sink_check(const sink *s, char *why, size_t why_len)
{
    if (why_len)
        why[0] = '\0';
    return !s->vt->check || s->vt->check(s, why, why_len);
}

bool sink_oldest(const sink *s, uint32_t *read_ms)
{
    bool          any  = false;
    const record *head = rqueue_peek(&s->q);
    if (head) {
        *read_ms = head->read_ms;
        any      = true;
    }
    uint32_t held;
    if (s->vt->oldest && s->vt->oldest(s, &held)) {
        /* By difference: the stamps are milliseconds cut to 32 bits. */
        if (!any || (int32_t)(held - *read_ms) < 0)
            *read_ms = held;
        any = true;
    }
    return any;
}

void sink_sample_gauges(sink *s, uint64_t now_ms)
{
    uint32_t records = rqueue_len(&s->q);
    uint64_t bytes   = rqueue_bytes(&s->q);
    if (s->vt->sample)
        s->vt->sample(s, now_ms, &records, &bytes);
    metric_set(s->m.queue_bytes, bytes);
    metric_set(s->m.queue_len, records);

    /* What an alert about late logs reads: a destination that is down, or
     * slow, or refusing a batch it keeps being sent, holds what it was given,
     * and this is how long the oldest of it has been held. */
    uint32_t oldest;
    uint32_t waited = sink_oldest(s, &oldest) ? (uint32_t)now_ms - oldest : 0;
    metric_set(s->m.delay, waited / 1000);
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
    sink_dropped(s, SINK_DROP_SHUTDOWN, abandoned);
    rqueue_free(&s->q);
    if (s->vt->destroy)
        s->vt->destroy(s);
}

void sink_ceiling_init(sink_ceiling *c, uint64_t top)
{
    *c = (sink_ceiling){ .bytes = top, .top = top };
}

void sink_ceiling_refused(sink_ceiling *c, uint64_t was, uint64_t now_ms)
{
    c->refused_ms = now_ms;
    uint64_t half = was / 2 ? was / 2 : 1;
    if (half < c->bytes)
        c->bytes = half;
}

bool sink_ceiling_taken(sink_ceiling *c, const char *sink_name, uint64_t now_ms)
{
    if (c->bytes >= c->top || now_ms - c->refused_ms < SINK_CEILING_CLIMB_MS ||
        now_ms - c->climbed_ms < SINK_CEILING_CLIMB_MS)
        return false;
    c->bytes      = c->bytes > c->top / 2 ? c->top : c->bytes * 2;
    c->climbed_ms = now_ms;
    log_info("sink %s: requests back up to %" PRIu64 " bytes after %" PRIu64
             " ms with none refused as too large",
             sink_name, c->bytes, now_ms - c->refused_ms);
    return true;
}
