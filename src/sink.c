/* Included before sink.h, because sink.h declares netsink_post and
 * netsink_call only when these headers are already included. */
#include "grpc.h"
#include "http.h"
#include "sink.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "deflate.h"
#include "log.h"
#include "lz4.h"
#include "util.h"

static metric *series(const char *family_name, metric_kind kind, const char *help,
                      const char *sink_name)
{
    return metrics_series(metrics_define(family_name, kind, help, "sink"), sink_name);
}

/* Level labels, the same as the pipeline's record counters use. */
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

/* Kind labels of the error counter, in enum order. */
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

/* Cause labels of the wait counter: its own three, then the error kinds. */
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
    /* A 2xx counted as a failure had an unusable body. */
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
        /* OK counted as a failure had an unusable message. */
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

    /* Every level resolved now: by first use the table may be full (pod
     * churn), leaving a count that never starts. */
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
               "Records counted as sent on a response that was not read in full, or could not be "
               "read: the destination took the request, but which records it refused, if any, is "
               "unknown.",
               s->name);

    /* Every reason resolved now, so all show zero from the first scrape: a
     * series that first appears with a loss hides that loss from rate(). */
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
        "Failed send attempts, by kind. No response, by how far the attempt got: resolve, connect, "
        "tls, timeout, connection. A response: auth (401, 403, 407), throttled (429), server "
        "(5xx), rejected (any other status, and records refused within a success), or the matching "
        "gRPC codes. Neither: answer (a response that could not be used) and local (a request that "
        "could not be built or started, or a failed write to a local file).",
        (const char *[]){ "sink", "kind" }, 2);
    for (unsigned i = 0; i < SINK_ERR_KINDS; i++) {
        const char *values[2] = { s->name, kind_of((sink_error_kind)i) };
        s->m.errors[i]        = metrics_seriesv(errors, values, 2);
    }
    s->m.requests =
        series("logagent_sink_requests_total", METRIC_COUNTER,
               "Requests a sink sent that have ended, with a response of any kind or without one.",
               s->name);
    s->m.request_ms =
        series("logagent_sink_request_ms_total", METRIC_COUNTER,
               "Milliseconds from when each request left the agent, encoded, until its response "
               "was read or it ended without one, summed. Divided by logagent_sink_requests_total "
               "over the same interval, it is the destination's response time, including a connect "
               "and a TLS handshake when the request needed them.",
               s->name);
    /* Every bound from the start, at zero: see the drop reasons above. */
    static const char *const SLOW_OVER[] = { "100ms", "1s", "10s" };
    static_assert(_Countof(SLOW_OVER) == _Countof(SINK_SLOW_MS), "a bound without a spelling");
    metric_family *slow = metrics_definev(
        "logagent_sink_slow_requests_total", METRIC_COUNTER,
        "Requests a sink sent that took longer than `over` (`100ms`, `1s`, `10s`) from start to "
        "end. A request over a longer bound also counts under each shorter one. Compared with "
        "logagent_sink_requests_total, the share of slow requests.",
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
    /* Every cause from the start, at zero, as above. */
    metric_family *wait = metrics_definev(
        "logagent_sink_wait_ms_total", METRIC_COUNTER,
        "Milliseconds a sink held undelivered records, by what it waited for. batch: a batch to "
        "fill or batch_timeout to pass, with nothing sent yet. request: the response to a first "
        "attempt. token: credentials the sink fetches itself. A kind of "
        "logagent_sink_errors_total: a batch that failed that way, from the failure until the "
        "destination accepts it or it fails another way, the wait before each retry and the retry "
        "itself included. A second under a cause is a second the sink's oldest records were late "
        "for that reason.",
        (const char *[]){ "sink", "cause" }, 2);
    for (unsigned i = SINK_WAIT_BATCH; i < SINK_WAITS; i++) {
        const char *values[2] = { s->name, cause_of(i) };
        s->m.wait[i]          = metrics_seriesv(wait, values, 2);
    }
    s->m.full_ms =
        series("logagent_sink_full_ms_total", METRIC_COUNTER,
               "Milliseconds a sink's queue was full and accepted no more records. Reading of "
               "every file routed to the sink stood still for that time. Over an interval, the "
               "share shows how much this sink held reading back; nearly all of it means the "
               "destination takes records slower than the node writes them.",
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

/* How often a refusal is logged in full: see sink_refused(). */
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
    /* Queued records not yet in hand wait for their batch. */
    if (on == SINK_WAIT_NOTHING && !rqueue_empty(&s->q))
        on = SINK_WAIT_BATCH;
    return on;
}

/* Counts the time since the last look under the cause then found, and as
 * full time if the queue was full then or is now. */
static void wait_count(sink *s, uint64_t now_ms)
{
    if (s->wait.lane || s->wait.kin)
        return;
    if (!s->wait.looked) {
        s->wait.looked = true;
        s->wait.at_ms  = now_ms;
        return;
    }
    /* The loop's now_ms can be a turn older than the sampler's. */
    if (now_ms <= s->wait.at_ms)
        return;
    uint64_t took = now_ms - s->wait.at_ms;
    if (s->wait.on != SINK_WAIT_NOTHING)
        metric_add(s->m.wait[s->wait.on], took);
    if (s->wait.full || rqueue_full(&s->q))
        metric_add(s->m.full_ms, took);
    s->wait.at_ms = now_ms;
}

/* Records the current state for the next count. */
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
    /* A run of refusals ended: no full line will come to log its count. */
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
        /* By difference: the stamps are milliseconds truncated to 32 bits. */
        if (!any || (int32_t)(held - *read_ms) < 0)
            *read_ms = held;
        any = true;
    }
    return any;
}

void sink_gauges_add(sink *s, uint64_t now_ms, sink_gauges *g)
{
    /* A sink in a long retry is not ticked: count its time here, per second. */
    wait_count(s, now_ms);
    wait_look(s);

    uint32_t records = rqueue_len(&s->q);
    uint64_t bytes   = rqueue_bytes(&s->q);
    if (s->vt->sample)
        s->vt->sample(s, now_ms, &records, &bytes);
    g->records += records;
    g->bytes += bytes;

    /* What a late-logs alert reads: how long the oldest record has been held
     * by a destination that is down, slow or refusing. */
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

void sink_sample_name(sink *in_force, sink *const *retired, unsigned n, uint64_t now_ms)
{
    sink *counts = in_force ? in_force : (n ? retired[0] : nullptr);
    if (!counts)
        return;

    /* The others' state, which the counting sink adds to its own until the
     * next sample. A sink that was kin until now restarts its count here. */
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
    /* Push before pop: a push that does not fit leaves the record in place.
     * Not sink_submit: it was counted as submitted already. */
    for (record *r = rqueue_peek(&from->q); r && rqueue_push(&to->q, r);
         r = rqueue_peek(&from->q)) {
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
    /* Not sink_submit: it was counted as submitted under this name already. */
    if (s->leaving.to && rqueue_push(&s->leaving.to->q, r)) {
        t->handed++;
        return;
    }
    if (s->leaving.settle) {
        /* Settled, not abandoned: an abandoned record's position, and its
         * file's, would never move again while the agent runs. */
        record_release(r);
        t->settled++;
        return;
    }
    /* Abandoned, not released: releasing acknowledges, and the position
     * would move past lines nobody received. */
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
    /* In hand first: it was read before anything queued. */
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

bool sink_ceiling_climb(sink_ceiling *c, uint64_t target, uint64_t now_ms)
{
    if (c->bytes >= target || now_ms - c->refused_ms < SINK_CEILING_CLIMB_MS ||
        now_ms - c->climbed_ms < SINK_CEILING_CLIMB_MS)
        return false;
    c->bytes      = c->bytes > target / 2 ? target : c->bytes * 2;
    c->climbed_ms = now_ms;
    return true;
}

bool sink_ceiling_taken(sink_ceiling *c, const char *sink_name, uint64_t now_ms)
{
    if (!sink_ceiling_climb(c, c->top, now_ms))
        return false;
    log_info("sink %s: requests back up to %" PRIu64 " bytes after %" PRIu64
             " ms with none refused as too large",
             sink_name, c->bytes, now_ms - c->refused_ms);
    return true;
}

/* -------------------------------------------------------- network sinks -- */

bool netsink_parse_url(netsink_url *u, const char *name, const char *url, const char *expect,
                       const char *bare)
{
    if (!http_parse_url(url, &u->tls, u->host, sizeof(u->host), &u->port, u->path,
                        sizeof(u->path))) {
        log_error("sink %s: \"%s\" is not a usable url%s", name, url ? url : "", expect);
        return false;
    }
    /* A POST to "/" gets a 404 for every batch, and the sink treats a 404
     * as permanent. */
    if (bare && strcmp(u->path, "/") == 0) {
        str_copy(u->path, sizeof(u->path), bare);
        log_info("sink %s: no path in the url; using %s", name, u->path);
    }
    if (u->tls && !conn_tls_available()) {
        log_error("sink %s: %s needs TLS, which this build does not have", name, url);
        return false;
    }
    return true;
}

void netsink_init(netsink *ns, const netsink_kind *kind, evloop *l, const sink_config *sc)
{
    ns->kind             = kind;
    ns->loop             = l;
    ns->batch_entries    = sc->batch_entries;
    ns->batch_bytes      = sc->batch_bytes;
    ns->batch_timeout_ms = sc->batch_timeout_ms;
}

bool netsink_open(netsink *ns, const sink_config *sc, const netsink_url *u,
                  uint32_t max_response, const char *ca_pem, bool grpc)
{
    evloop *l = ns->loop;
    if (grpc) {
        const grpc_config gcfg = {
            .host               = u->host,
            .port               = u->port,
            .tls                = u->tls,
            .ca_file            = sc->ca_file,
            .ca_pem             = ca_pem,
            .insecure           = sc->insecure,
            .connect_timeout_ms = 10000,
            .request_timeout_ms = (uint32_t)sc->timeout_ms,
            .idle_timeout_ms    = (uint32_t)sc->idle_timeout_ms,
            .max_response_bytes = max_response,
        };
        if (!(ns->grpc = grpc_new(l, &gcfg))) {
            log_error("sink %s: this build cannot speak %s", sc->name, ns->kind->h2);
            return false;
        }
    } else {
        const http_config hcfg = {
            .host               = u->host,
            .port               = u->port,
            .tls                = u->tls,
            .ca_file            = sc->ca_file,
            .ca_pem             = ca_pem,
            .insecure           = sc->insecure,
            .connect_timeout_ms = 10000,
            .request_timeout_ms = (uint32_t)sc->timeout_ms,
            .idle_timeout_ms    = (uint32_t)sc->idle_timeout_ms,
            .max_response_bytes = max_response,
        };
        if (!(ns->http = http_new(l, &hcfg)))
            return false;
    }
    return (ns->timer = loop_timer_new(l, nullptr, nullptr)) != nullptr;
}

void netsink_free(netsink *ns)
{
    if (ns->timer)
        loop_timer_cancel(ns->loop, ns->timer);
    http_free(ns->http);
    grpc_free(ns->grpc);
    free(ns->recs);
}

uint64_t netsink_tick_transport(netsink *ns, uint64_t now_ms)
{
    if (ns->grpc)
        return grpc_tick(ns->grpc, now_ms);
    http_tick(ns->http, now_ms);
    return UINT64_MAX;
}

bool netsink_busy(netsink *ns, uint64_t now_ms)
{
    netsink_tick_transport(ns, now_ms);
    /* Keeps the tick running while a request is in flight. See
     * netsink_sending. */
    if (ns->state == NETSINK_INFLIGHT) {
        netsink_arm(ns, 1000);
        return true;
    }
    if (ns->state == NETSINK_BACKOFF && now_ms < ns->next_try_ms) {
        /* The timer and this check use different clocks. If the timer
         * fires a few milliseconds early, set it again for the rest of the
         * wait. Otherwise the retry waits until something else wakes the
         * loop. */
        netsink_arm(ns, ns->next_try_ms - now_ms);
        return true;
    }
    return false;
}

void netsink_take(netsink *ns, uint64_t now_ms)
{
    while (ns->rec_count < ns->batch_entries && ns->rec_bytes < ns->batch_bytes) {
        record *r = rqueue_pop(&ns->base.q);
        if (!r)
            break;
        if (ns->rec_count == 0)
            ns->first_added_ms = now_ms;
        ns->rec_bytes += record_footprint(r);
        ns->recs[ns->rec_count++] = r;
    }
}

bool netsink_rested(netsink *ns, uint64_t now_ms, bool holding)
{
    /* flush_now is cleared here and in netsink_begin, not when a batch is
     * released. Otherwise a shutdown that needs two batches would wait a
     * full batch_timeout for the second one. */
    ns->flush_now = false;
    if (!holding)
        return false;
    uint64_t left = sink_rest_left(&ns->base, now_ms);
    if (left)
        netsink_arm(ns, left);
    return left == 0;
}

void netsink_returned(const netsink *ns, size_t bytes)
{
    log_debug("sink %s: nothing to send; returning the %zu bytes of batch buffers", ns->base.name,
              bytes);
}

bool netsink_due(netsink *ns, uint64_t now_ms, bool full, uint64_t wake_ms)
{
    sink_stirred(&ns->base);
    uint64_t age = now_ms - ns->first_added_ms;
    if (full || netsink_full(ns) || age >= ns->batch_timeout_ms)
        return true;
    uint64_t left = ns->batch_timeout_ms - age;
    netsink_arm(ns, left < wake_ms ? left : wake_ms);
    return false;
}

void netsink_sending(netsink *ns)
{
    ns->state   = NETSINK_INFLIGHT;
    ns->sent_at = sink_attempt_started(&ns->base);
    netsink_arm(ns, 1000);
}

/* Logs and counts a request that the client could not start. */
static void netsink_unsent(netsink *ns)
{
    log_warn("sink %s: could not start the %s", ns->base.name, ns->kind->request);
    sink_attempt_unsent(&ns->base);
}

void netsink_post(netsink *ns, const char *path, const http_header *hdrs, size_t nh,
                  const char *body, size_t len, http_done_fn done)
{
    if (http_request(ns->http, "POST", path, hdrs, nh, body, len, done, ns))
        return;
    netsink_unsent(ns);
    const http_response failed = { .ok      = false,
                                   .error   = "the request could not be started",
                                   .failure = NET_FAIL_LOCAL };
    done(ns, &failed);
}

void netsink_call(netsink *ns, const char *method, const char *bearer, const char *msg,
                  size_t len, grpc_done_fn done)
{
    if (grpc_call(ns->grpc, method, bearer, msg, len, done, ns))
        return;
    netsink_unsent(ns);
    const grpc_response failed = { .ok      = false,
                                   .error   = "the call could not be started",
                                   .failure = NET_FAIL_LOCAL };
    done(ns, &failed);
}

bool netsink_mentions(const http_response *r, const char *needle, bool any_case)
{
    size_t nlen = strlen(needle);
    if (!r->body || r->body_len < nlen)
        return false;
    for (size_t i = 0; i + nlen <= r->body_len; i++) {
        size_t k = 0;
        if (any_case)
            while (k < nlen &&
                   tolower((unsigned char)r->body[i + k]) == tolower((unsigned char)needle[k]))
                k++;
        else
            while (k < nlen && r->body[i + k] == needle[k])
                k++;
        if (k == nlen)
            return true;
    }
    return false;
}

/* A failed attempt is logged as a warning on the first attempt and every
 * tenth, so that a long outage logs a line every few minutes, not every
 * second. */
static constexpr uint32_t NETSINK_COMPLAIN_EVERY = 10;
static constexpr uint64_t NETSINK_BACKOFF_BASE_MS = 500;

void netsink_retry(netsink *ns, uint64_t now_ms, uint64_t retry_after_ms, const char *why,
                   uint32_t count)
{
    ns->attempt++;
    metric_inc(ns->m_retries);

    uint64_t delay = retry_after_ms;
    if (delay == 0) {
        unsigned shift = ns->attempt - 1 > 6 ? 6 : ns->attempt - 1;
        delay          = NETSINK_BACKOFF_BASE_MS << shift;
        if (delay > ns->kind->backoff_max_ms)
            delay = ns->kind->backoff_max_ms;
        if (ns->kind->jitter) {
            uint64_t spread = delay / 2;
            delay           = delay - spread / 2 + (now_ms % (spread + 1));
        }
    }

    ns->state       = NETSINK_BACKOFF;
    ns->next_try_ms = now_ms + delay;
    netsink_arm(ns, delay);

    /* `why` is the error from the attempt. It lets an operator tell a
     * destination that is down from one that is slow. */
    if (ns->attempt == 1 || ns->attempt % NETSINK_COMPLAIN_EVERY == 0)
        log_warn("sink %s: attempt %u for %u %s failed (%s), retrying in %" PRIu64
                 "ms (stuck for %" PRIu64 "s)",
                 ns->base.name, ns->attempt, count, ns->kind->items, why, delay,
                 (now_ms - ns->batch_started_ms) / 1000);
    else
        log_debug("sink %s: attempt %u for %u %s failed (%s), retrying in %" PRIu64 "ms",
                  ns->base.name, ns->attempt, count, ns->kind->items, why, delay);
}

void netsink_recovered(const netsink *ns, uint32_t count)
{
    if (ns->attempt)
        log_info("sink %s: recovered after %u attempt(s), %u %s %s", ns->base.name, ns->attempt,
                 count, ns->kind->items, ns->kind->taken);
}

void sink_wire_trim(sink_wire *w, sink_compression codec)
{
    buf   *out  = sink_wire_out(w, codec);
    size_t most = buf_recent_most(&w->sent, out->len);
    size_t raw  = buf_recent_most(&w->raw_recent, w->raw_len);
    if (codec == SINK_COMPRESS_GZIP)
        most += gzip_stream_slack(raw);
    else if (codec == SINK_COMPRESS_LZ4)
        most += lz4_stream_slack(raw);
    buf_reset(&w->body);
    buf_reset(&w->packed);
    buf_shrink(out, 2 * most);
}

size_t sink_wire_free(sink_wire *w)
{
    size_t held = w->body.cap + w->packed.cap;
    buf_free(&w->body);
    buf_free(&w->packed);
    return held;
}

void netsink_carry(netsink *ns, uint32_t kept, uint32_t from, uint8_t *beside)
{
    uint32_t n = ns->rec_count - from;
    memmove(ns->recs + kept, ns->recs + from, n * sizeof(*ns->recs));
    if (beside)
        memmove(beside + kept, beside + from, n);
    ns->rec_count = kept + n;
}

void netsink_recount(netsink *ns)
{
    ns->rec_bytes = 0;
    for (uint32_t i = 0; i < ns->rec_count; i++)
        ns->rec_bytes += record_footprint(ns->recs[i]);
}

void netsink_put_down(sink *s)
{
    netsink *ns = (netsink *)s;
    sink_put_down(s, ns->recs, ns->rec_count, "in flight");
    ns->rec_count = 0;
}

void netsink_flush(sink *s)
{
    ((netsink *)s)->flush_now = true;
}

/* The sink is not quiet while it holds a batch, because the records have
 * left the queue but their offsets are not checkpointed yet. */
bool netsink_quiet(const sink *s)
{
    return ((const netsink *)s)->rec_count == 0;
}

bool netsink_retrying(const sink *s)
{
    const netsink *ns = (const netsink *)s;
    return ns->rec_count > 0 && ns->attempt > 0;
}

unsigned netsink_waits(const sink *s)
{
    const netsink *ns = (const netsink *)s;
    if (ns->rec_count == 0)
        return SINK_WAIT_NOTHING;
    if (ns->attempt > 0)
        return sink_wait_failed(s);
    return ns->state == NETSINK_INFLIGHT ? SINK_WAIT_REQUEST : SINK_WAIT_BATCH;
}

/* The batch is in queue order, so its first record is the oldest. */
bool netsink_oldest(const sink *s, uint32_t *read_ms)
{
    const netsink *ns = (const netsink *)s;
    if (ns->rec_count == 0)
        return false;
    *read_ms = ns->recs[0]->read_ms;
    return true;
}
