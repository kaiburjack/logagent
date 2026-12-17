#include "sink.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "grpc.h"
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
static const char *kind_of(sink_error_kind kind)
{
    switch (kind) {
    case SINK_ERR_RESOLVE:    return "resolve";
    case SINK_ERR_CONNECT:    return "connect";
    case SINK_ERR_TLS:        return "tls";
    case SINK_ERR_TIMEOUT:    return "timeout";
    case SINK_ERR_CONNECTION: return "connection";
    case SINK_ERR_AUTH:       return "auth";
    case SINK_ERR_THROTTLED:  return "throttled";
    case SINK_ERR_SERVER:     return "server";
    case SINK_ERR_REJECTED:   return "rejected";
    case SINK_ERR_ANSWER:     return "answer";
    case SINK_ERR_LOCAL:      return "local";
    case SINK_ERR_KINDS:      break;
    }
    return "unknown";
}

/* The wait counter's cause spellings: its own three, then the kinds. */
static const char *cause_of(unsigned waits)
{
    switch (waits) {
    case SINK_WAIT_BATCH:   return "batch";
    case SINK_WAIT_REQUEST: return "request";
    case SINK_WAIT_TOKEN:   return "token";
    default:                break;
    }
    return kind_of((sink_error_kind)(waits - SINK_WAIT_FAILED));
}

sink_error_kind sink_error_of_net(net_failure where)
{
    switch (where) {
    case NET_FAIL_RESOLVE:    return SINK_ERR_RESOLVE;
    case NET_FAIL_CONNECT:    return SINK_ERR_CONNECT;
    case NET_FAIL_TLS:        return SINK_ERR_TLS;
    case NET_FAIL_TIMEOUT:    return SINK_ERR_TIMEOUT;
    case NET_FAIL_CONNECTION: return SINK_ERR_CONNECTION;
    case NET_FAIL_ANSWER:     return SINK_ERR_ANSWER;
    case NET_FAIL_LOCAL:
    case NET_FAIL_NONE:       break;
    }
    return SINK_ERR_LOCAL;
}

sink_error_kind sink_error_of_status(int http_status)
{
    if (http_status == 401 || http_status == 403 || http_status == 407)
        return SINK_ERR_AUTH;
    if (http_status == 429)
        return SINK_ERR_THROTTLED;
    if (http_status >= 500)
        return SINK_ERR_SERVER;
    /* A success counted as a failure is one whose body was the trouble. */
    if (http_status >= 200 && http_status < 300)
        return SINK_ERR_ANSWER;
    return SINK_ERR_REJECTED;
}

sink_error_kind sink_error_of_grpc(int code)
{
    switch (code) {
    case GRPC_UNAUTHENTICATED:
    case GRPC_PERMISSION_DENIED:
        return SINK_ERR_AUTH;
    case GRPC_RESOURCE_EXHAUSTED:
        return SINK_ERR_THROTTLED;
    case GRPC_CANCELLED:
    case GRPC_UNKNOWN:
    case GRPC_DEADLINE_EXCEEDED:
    case GRPC_ABORTED:
    case GRPC_INTERNAL:
    case GRPC_UNAVAILABLE:
    case GRPC_DATA_LOSS:
        return SINK_ERR_SERVER;
    case GRPC_OK:
        /* A success counted as a failure is one whose message was the
         * trouble. */
        return SINK_ERR_ANSWER;
    default:
        return SINK_ERR_REJECTED;
    }
}

static const char *reason_of(sink_drop_reason why)
{
    switch (why) {
    case SINK_DROP_REJECTED:        return "rejected";
    case SINK_DROP_TOO_LARGE:       return "too_large";
    case SINK_DROP_LABELS_TOO_LONG: return "labels_too_long";
    case SINK_DROP_UNENCODABLE:     return "unencodable";
    case SINK_DROP_UNWRITABLE:      return "unwritable";
    case SINK_DROP_SHUTDOWN:        return "shutdown";
    case SINK_DROP_REMOVED:         return "removed";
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
    s->m.unverified =
        series("logagent_sink_sent_unverified_total", METRIC_COUNTER,
               "Records counted as sent on an answer that was not read in full, or could not be "
               "read: the destination took the request, and which of them it refused, if any, is "
               "not known.",
               s->name);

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

    /* And every kind of failure, for the same reason. */
    metric_family *errors = metrics_definev(
        "logagent_sink_errors_total", METRIC_COUNTER,
        "Send attempts that failed, by kind. No answer: resolve, connect, tls, timeout, "
        "connection, by how far the attempt came. An answer: auth (401, 403, 407), throttled "
        "(429), server (5xx), rejected (any other, and records refused within a success), or "
        "their gRPC codes. Neither: answer, one that could not be used, and local, a request "
        "that could not be built or started or a write to a local file that failed.",
        (const char *[]){ "sink", "kind" }, 2);
    for (unsigned i = 0; i < SINK_ERR_KINDS; i++) {
        const char *values[2] = { s->name, kind_of((sink_error_kind)i) };
        s->m.errors[i]        = metrics_seriesv(errors, values, 2);
    }
    s->m.requests =
        series("logagent_sink_requests_total", METRIC_COUNTER,
               "Requests a sink sent that have ended, with an answer of any kind or without one.",
               s->name);
    s->m.request_ms =
        series("logagent_sink_request_ms_total", METRIC_COUNTER,
               "Milliseconds from where each request left the agent, encoded, to where its "
               "answer was read or it ended without one, summed: divided by "
               "logagent_sink_requests_total over the same interval, how long the destination "
               "takes to answer, a connect and a TLS handshake included when the request "
               "needed them.",
               s->name);
    /* Every bound from the start, at zero: see the drop reasons above. */
    static const char *const SLOW_OVER[] = { "100ms", "1s", "10s" };
    static_assert(_Countof(SLOW_OVER) == _Countof(SINK_SLOW_MS), "a bound without a spelling");
    metric_family *slow = metrics_definev(
        "logagent_sink_slow_requests_total", METRIC_COUNTER,
        "Requests a sink sent that took longer than `over` -- `100ms`, `1s`, `10s` -- from "
        "their start to their end; one past a longer bound is counted under each shorter one "
        "too. Against logagent_sink_requests_total, the share of requests that were slow.",
        (const char *[]){ "sink", "over" }, 2);
    for (size_t i = 0; i < _Countof(SINK_SLOW_MS); i++) {
        const char *values[2] = { s->name, SLOW_OVER[i] };
        s->m.slow[i]          = metrics_seriesv(slow, values, 2);
    }
    s->m.fields_cut =
        series("logagent_sink_fields_cut_total", METRIC_COUNTER,
               "Labels, attributes and fields of records cut short or left out to fit the "
               "destination's limits, counted when the request that carried them was answered.",
               s->name);
    s->m.split     = series("logagent_sink_requests_split_total", METRIC_COUNTER,
                            "Requests refused as too large, by the destination or by something "
                            "on the way to it, whose records went again in smaller requests.",
                            s->name);
    /* Every cause from the start, at zero, as the kinds above are. */
    metric_family *wait = metrics_definev(
        "logagent_sink_wait_ms_total", METRIC_COUNTER,
        "Milliseconds a sink held records it had not delivered, by what it was waiting for. "
        "batch: for a batch to fill or batch_timeout to pass, nothing of it sent yet. request: "
        "for the destination's answer to a request sent for the first time. token: for "
        "credentials the sink fetches itself. The kinds of logagent_sink_errors_total: for a "
        "batch that failed that way to be taken -- the wait before it is sent again and the "
        "request that sends it, until the destination takes it or it fails another way. Over "
        "an interval, where a sink's time went: a second of it under one cause is a second "
        "its oldest records were late for that reason.",
        (const char *[]){ "sink", "cause" }, 2);
    for (unsigned i = SINK_WAIT_BATCH; i < SINK_WAITS; i++) {
        const char *values[2] = { s->name, cause_of(i) };
        s->m.wait[i]          = metrics_seriesv(wait, values, 2);
    }
    s->m.full_ms =
        series("logagent_sink_full_ms_total", METRIC_COUNTER,
               "Milliseconds a sink's queue was full and took no more records: reading of every "
               "file routed to the sink stood still for as long. Over an interval, the share of "
               "it this sink held the reading back: near all of it is a destination that takes "
               "records slower than the node writes them.",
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

unsigned sink_waits(const sink *s)
{
    unsigned on = s->vt->waits ? s->vt->waits(s) : (unsigned)SINK_WAIT_NOTHING;
    if (on >= SINK_WAITS)
        on = (unsigned)SINK_WAIT_FAILED + (unsigned)SINK_ERR_LOCAL;
    /* What is queued and not in hand yet is waiting for its batch. */
    if (on == SINK_WAIT_NOTHING && !rqueue_empty(&s->q))
        on = SINK_WAIT_BATCH;
    return on;
}

/* Counts the time since the sink was last looked at: under what it was
 * waiting for then, and as time its queue was full if it was full then or is
 * now. A queue found full was filled since the last look, by a reading that
 * stopped there; under load the two are a loop's turn apart, and at rest a
 * second, which is how far off this can be. */
static void wait_count(sink *s, uint64_t now_ms)
{
    if (s->wait.lane || s->wait.kin)
        return;
    if (!s->wait.looked) {
        s->wait.looked = true;
        s->wait.at_ms  = now_ms;
        return;
    }
    /* The loop's time is a turn old where the sampler's is the clock's. */
    if (now_ms <= s->wait.at_ms)
        return;
    uint64_t took = now_ms - s->wait.at_ms;
    if (s->wait.on != SINK_WAIT_NOTHING)
        metric_add(s->m.wait[s->wait.on], took);
    if (s->wait.full || rqueue_full(&s->q))
        metric_add(s->m.full_ms, took);
    s->wait.at_ms = now_ms;
}

/* What is found now, for the next count. */
static void wait_look(sink *s)
{
    if (s->wait.lane || s->wait.kin)
        return;
    s->wait.on = sink_waits(s);
    if (s->wait.kin_on > s->wait.on)
        s->wait.on = s->wait.kin_on;
    s->wait.full = rqueue_full(&s->q) || s->wait.kin_full;
}

bool sink_tick(sink *s, uint64_t now_ms)
{
    /* The count of a spell that has ended, which no full line is coming to
     * carry. */
    if (s->refused.pushes && now_ms - s->refused.said_ms >= SINK_REFUSALS_EVERY_MS)
        refusals_told(s);
    wait_count(s, now_ms);
    bool more = s->vt->tick ? s->vt->tick(s, now_ms) : false;
    wait_look(s);
    return more;
}

void sink_dropped(sink *s, sink_drop_reason why, uint64_t n)
{
    metric_add(s->m.dropped[why < SINK_DROP_REASONS ? why : SINK_DROP_REJECTED], n);
}

void sink_failed(sink *s, sink_error_kind kind)
{
    if (kind >= SINK_ERR_KINDS)
        kind = SINK_ERR_LOCAL;
    metric_inc(s->m.errors[kind]);
    s->wait.failed = kind;
}

uint64_t sink_attempt_started(sink *s)
{
    s->attempt.out   = true;
    s->attempt.at_ms = now_mono_ms();
    return s->attempt.at_ms;
}

void sink_attempt_unsent(sink *s)
{
    s->attempt.out = false;
}

void sink_attempt_done(sink *s, uint64_t now_ms)
{
    if (!s->attempt.out)
        return;
    s->attempt.out = false;
    uint64_t took  = now_ms > s->attempt.at_ms ? now_ms - s->attempt.at_ms : 0;
    metric_inc(s->m.requests);
    metric_add(s->m.request_ms, took);
    for (size_t i = 0; i < _Countof(SINK_SLOW_MS); i++)
        if (took > SINK_SLOW_MS[i])
            metric_inc(s->m.slow[i]);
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

void sink_count_sent(sink *s, uint64_t n)
{
    metric_add(s->m.sent, n);
    s->taken += n;
}

uint64_t sink_taken(const sink *s)
{
    return s->vt->taken ? s->vt->taken(s) : s->taken;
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

void sink_gauges_add(sink *s, uint64_t now_ms, sink_gauges *g)
{
    /* A sink waiting out a long retry is not ticked for as long: its time
     * is counted here, once a second, and not in one step when it ends. */
    wait_count(s, now_ms);
    wait_look(s);

    uint32_t records = rqueue_len(&s->q);
    uint64_t bytes   = rqueue_bytes(&s->q);
    if (s->vt->sample)
        s->vt->sample(s, now_ms, &records, &bytes);
    g->records += records;
    g->bytes += bytes;

    /* What an alert about late logs reads: a destination that is down, or
     * slow, or refusing a batch it keeps being sent, holds what it was given,
     * and this is how long the oldest of it has been held. */
    uint32_t oldest;
    uint32_t waited = sink_oldest(s, &oldest) ? (uint32_t)now_ms - oldest : 0;
    if (waited > g->waited_ms)
        g->waited_ms = waited;
}

void sink_gauges_set(sink *s, const sink_gauges *g)
{
    metric_set(s->m.queue_bytes, g->bytes);
    metric_set(s->m.queue_len, g->records);
    metric_set(s->m.delay, g->waited_ms / 1000);
}

void sink_sample_gauges(sink *s, uint64_t now_ms)
{
    sink_gauges g = { 0 };
    sink_gauges_add(s, now_ms, &g);
    sink_gauges_set(s, &g);
}

void sink_sample_name(sink *in_force, sink *const *retired, unsigned n, uint64_t now_ms)
{
    sink *counts = in_force ? in_force : (n ? retired[0] : nullptr);
    if (!counts)
        return;

    /* The others' state, which the one that counts takes with its own until
     * the next sample: a second, as far off as a look ever is. One the
     * others' time was counted by until now counts from here, its own time
     * having been the one in force's. */
    unsigned on   = SINK_WAIT_NOTHING;
    bool     full = false;
    for (unsigned i = 0; i < n; i++) {
        sink *r = retired[i];
        if (r == counts)
            continue;
        r->wait.kin = true;
        unsigned its = sink_waits(r);
        if (its > on)
            on = its;
        full = full || rqueue_full(&r->q);
    }
    if (counts->wait.kin) {
        counts->wait.kin    = false;
        counts->wait.looked = false;
    }
    counts->wait.kin_on   = on;
    counts->wait.kin_full = full;

    sink_gauges g = { 0 };
    for (unsigned i = 0; i < n; i++)
        sink_gauges_add(retired[i], now_ms, &g);
    if (in_force)
        sink_gauges_add(in_force, now_ms, &g);
    sink_gauges_set(counts, &g);
}

uint32_t sink_pass_queue(sink *from, sink *to)
{
    uint32_t moved = 0;
    /* Pushed before it is popped: a push that does not fit leaves the
     * record where it was, with its reference. Not through sink_submit: it
     * was counted as submitted under this name already. */
    for (record *r = rqueue_peek(&from->q); r && rqueue_push(&to->q, r); r = rqueue_peek(&from->q)) {
        (void)rqueue_pop(&from->q);
        moved++;
    }
    return moved;
}

void sink_zero_gauges(sink *s)
{
    metric_set(s->m.queue_bytes, 0);
    metric_set(s->m.queue_len, 0);
    metric_set(s->m.delay, 0);
    if (s->vt->zero)
        s->vt->zero(s);
}

int sink_local_fd(const sink *s)
{
    return s->vt->local_fd ? s->vt->local_fd(s) : -1;
}

/* What became of the records a sink put down. */
typedef struct {
    uint32_t handed, settled, abandoned;
} put_down_tally;

static void put_down_one(sink *s, record *r, put_down_tally *t)
{
    /* Straight into the queue rather than through sink_submit: it was
     * counted as submitted under this name when the pipeline gave it to
     * this sink, and it is the same submission still. */
    if (s->leaving.to && rqueue_push(&s->leaving.to->q, r)) {
        t->handed++;
        return;
    }
    if (s->leaving.settle) {
        /* Settled, not abandoned: abandoned, the record's position would
         * never move again while the agent runs, and nor would its file's. */
        record_release(r);
        t->settled++;
        return;
    }
    /* Abandoned, not released: these reached nothing, and releasing a
     * record is acknowledging it -- the position would move past lines
     * nobody has. */
    record_abandon(r);
    t->abandoned++;
}

static void put_down_told(sink *s, const put_down_tally *t, const char *where)
{
    if (t->handed)
        log_info("sink %s: %u record(s) %s go to the sink that replaced it", s->name, t->handed,
                 where);
    if (t->settled) {
        log_warn("sink %s: letting go of %u record(s) %s that its destination did not take",
                 s->name, t->settled, where);
        sink_dropped(s, SINK_DROP_REMOVED, t->settled);
    }
}

void sink_put_down(sink *s, record *const *recs, uint32_t n, const char *where)
{
    put_down_tally t = { 0 };
    for (uint32_t i = 0; i < n; i++)
        put_down_one(s, recs[i], &t);
    put_down_told(s, &t, where);
    if (t.abandoned)
        log_warn("sink %s: abandoning %u record(s) that were %s", s->name, t.abandoned, where);
    sink_dropped(s, SINK_DROP_SHUTDOWN, t.abandoned);
}

void sink_put_down_all(sink *s)
{
    /* What is in hand first: it was read before anything still queued. */
    if (s->vt->put_down)
        s->vt->put_down(s);
    put_down_tally t = { 0 };
    for (record *r = rqueue_pop(&s->q); r; r = rqueue_pop(&s->q))
        put_down_one(s, r, &t);
    put_down_told(s, &t, "queued");
    if (t.abandoned)
        log_warn("sink %s: discarding %u queued record(s) at shutdown", s->name, t.abandoned);
    sink_dropped(s, SINK_DROP_SHUTDOWN, t.abandoned);
}

void sink_destroy(sink *s)
{
    if (!s)
        return;
    sink_put_down_all(s);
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
