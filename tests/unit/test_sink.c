/* test_sink.c -- what every sink shares: the counters, and the words a drop is
 * counted under. The concrete sinks are exercised end to end by the
 * integration suite; this is the common floor they stand on. */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "deflate.h"
#include "grpc.h"
#include "loop.h"
#include "memstat.h"
#include "metrics.h"
#include "record.h"
#include "route.h"
#include "sink.h"
#include "source.h"
#include "suites.h"
#include "test.h"
#include "util.h"
#include "workload.h"

#if defined(__SANITIZE_ADDRESS__)
#  define TEST_LSAN 1
#elif defined(__has_feature)
#  if __has_feature(address_sanitizer)
#    define TEST_LSAN 1
#  endif
#endif
#if defined(TEST_LSAN)
#  include <sanitizer/lsan_interface.h>
#endif

/* A sink with no behaviour: it takes what it is given and does nothing with
 * it, which is all these tests need. */
static const sink_vtable inert = { .type = "inert" };

static source *g_src;
static buf     g_rendered;

static void setup(void)
{
    metrics_reset();
    g_src = source_new("/var/log/pods/ns_app-0_uid/app/0.log", 1, 1, 64);
}

static void teardown(void)
{
    source_release(g_src);
    g_src = nullptr;
    metrics_reset();
}

static record *make_record(uint64_t end_offset)
{
    uint64_t seq;
    if (!source_track(g_src, end_offset, &seq))
        return nullptr;
    record_spec spec = { .src = g_src, .seq = seq, .ts_ns = 1, .msg = "x", .msg_len = 1 };
    return record_new(&spec);
}

static char *render(void)
{
    buf_reset(&g_rendered);
    if (metrics_render(&g_rendered) != 0 || buf_putc(&g_rendered, '\0') != 0)
        return nullptr;
    return g_rendered.p;
}

static bool contains(const char *haystack, const char *needle)
{
    return haystack && strstr(haystack, needle) != nullptr;
}

/* A write that fails part of the way through a tick takes stdio's buffer
 * with it, the records written into it before the failure too: none of
 * them is counted sent. A small record and then one larger than the buffer,
 * to a file that refuses every byte. */
static void test_a_failed_write_takes_what_was_buffered_with_it(void)
{
#ifdef __linux__
    /* Linux's, and the case needs a file that refuses writes: missing
     * there, the test fails rather than pass without running. */
    CHECK(access("/dev/full", W_OK) == 0);
#endif
    if (access("/dev/full", W_OK) != 0)
        return;
    setup();
    sink *s = sink_stdout_new("out", "/dev/full", 8, 1u << 20);
    CHECK(s != nullptr);
    if (!s) {
        teardown();
        return;
    }
    static char big[64 * 1024];
    memset(big, 'b', sizeof(big));
    uint64_t seq = 0;
    CHECK(source_track(g_src, 10, &seq));
    record_spec small = { .src = g_src, .seq = seq, .ts_ns = 1, .msg = "small", .msg_len = 5 };
    CHECK(sink_submit(s, record_new(&small)));
    CHECK(source_track(g_src, 20, &seq));
    record_spec large = { .src = g_src, .seq = seq, .ts_ns = 1, .msg = big, .msg_len = sizeof(big) };
    CHECK(sink_submit(s, record_new(&large)));
    sink_tick(s, 1);

    const char *text = render();
    CHECK(contains(text, "logagent_sink_sent_total{sink=\"out\"} 0\n"));
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"out\",reason=\"unwritable\"} 2\n"));
    sink_destroy(s);
    teardown();
}

/* A dashboard asking for a reason's rate must find the series before the
 * first loss, at zero, or the first loss is drawn as a climb from nothing. */
static void test_every_reason_is_exposed_from_the_start(void)
{
    setup();
    sink s;
    memset(&s, 0, sizeof s);
    CHECK(sink_init(&s, "loki", &inert, 8, 1u << 20));

    const char *text = render();
    /* The submitted counter, per level, as well: resolved on first use it
     * would be a series the table may be full for by then. */
    CHECK(contains(text, "logagent_sink_submitted_total{sink=\"loki\",level=\"info\"} 0\n"));
    CHECK(contains(text, "logagent_sink_submitted_total{sink=\"loki\",level=\"fatal\"} 0\n"));
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"loki\",reason=\"rejected\"} 0\n"));
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"loki\",reason=\"too_large\"} 0\n"));
    CHECK(contains(text,
                   "logagent_sink_dropped_total{sink=\"loki\",reason=\"labels_too_long\"} 0\n"));
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"loki\",reason=\"unencodable\"} 0\n"));
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"loki\",reason=\"unwritable\"} 0\n"));
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"loki\",reason=\"shutdown\"} 0\n"));
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"loki\",reason=\"removed\"} 0\n"));
    /* And no series without a reason: the family has two labels, always. */
    CHECK(!contains(text, "logagent_sink_dropped_total{sink=\"loki\"}"));
    /* What it waits for, likewise: its own three causes and every kind. */
    CHECK(contains(text, "logagent_sink_wait_ms_total{sink=\"loki\",cause=\"batch\"} 0\n"));
    CHECK(contains(text, "logagent_sink_wait_ms_total{sink=\"loki\",cause=\"request\"} 0\n"));
    CHECK(contains(text, "logagent_sink_wait_ms_total{sink=\"loki\",cause=\"token\"} 0\n"));
    CHECK(contains(text, "logagent_sink_wait_ms_total{sink=\"loki\",cause=\"resolve\"} 0\n"));
    CHECK(contains(text, "logagent_sink_wait_ms_total{sink=\"loki\",cause=\"throttled\"} 0\n"));
    CHECK(contains(text, "logagent_sink_wait_ms_total{sink=\"loki\",cause=\"local\"} 0\n"));
    CHECK(!contains(text, "logagent_sink_wait_ms_total{sink=\"loki\",cause=\"unknown\"}"));
    CHECK(contains(text, "logagent_sink_full_ms_total{sink=\"loki\"} 0\n"));

    sink_destroy(&s);
    teardown();
}

static void test_a_drop_is_counted_under_its_reason(void)
{
    setup();
    sink s;
    memset(&s, 0, sizeof s);
    CHECK(sink_init(&s, "es", &inert, 8, 1u << 20));

    sink_dropped(&s, SINK_DROP_TOO_LARGE, 3);
    sink_dropped(&s, SINK_DROP_REJECTED, 1);
    sink_dropped(&s, SINK_DROP_TOO_LARGE, 2);

    const char *text = render();
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"es\",reason=\"too_large\"} 5\n"));
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"es\",reason=\"rejected\"} 1\n"));
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"es\",reason=\"unencodable\"} 0\n"));

    sink_destroy(&s);
    teardown();
}

/* The same for a failure's kind: all eleven at zero from the start and none
 * without a kind, a failure under the one it was given, and the requests
 * that ended beside the time they took. */
/* A request that left and ended `ms` later. */
static void attempt_of(sink *s, uint64_t ms)
{
    (void)sink_attempt_started(s);
    mono_advance(ms);
    sink_attempt_done(s, now_mono_ms());
}

static void test_a_failure_is_counted_under_its_kind(void)
{
    setup();
    sink s;
    memset(&s, 0, sizeof s);
    CHECK(sink_init(&s, "es", &inert, 8, 1u << 20));

    static const char *const KINDS[] = { "resolve", "connect",   "tls",    "timeout",
                                         "connection", "auth",   "throttled", "server",
                                         "rejected", "answer",   "local" };
    static_assert(_Countof(KINDS) == SINK_ERR_KINDS, "a kind without a spelling here");
    const char *text = render();
    for (size_t i = 0; i < _Countof(KINDS); i++) {
        char line[96];
        snprintf(line, sizeof(line), "logagent_sink_errors_total{sink=\"es\",kind=\"%s\"} 0\n",
                 KINDS[i]);
        CHECK(contains(text, line));
    }
    CHECK(!contains(text, "logagent_sink_errors_total{sink=\"es\"}"));
    CHECK(!contains(text, "kind=\"unknown\""));
    CHECK(contains(text, "logagent_sink_requests_total{sink=\"es\"} 0\n"));
    CHECK(contains(text, "logagent_sink_request_ms_total{sink=\"es\"} 0\n"));
    CHECK(contains(text, "logagent_sink_slow_requests_total{sink=\"es\",over=\"100ms\"} 0\n"));
    CHECK(contains(text, "logagent_sink_slow_requests_total{sink=\"es\",over=\"1s\"} 0\n"));
    CHECK(contains(text, "logagent_sink_slow_requests_total{sink=\"es\",over=\"10s\"} 0\n"));

    sink_failed(&s, SINK_ERR_THROTTLED);
    sink_failed(&s, SINK_ERR_TLS);
    sink_failed(&s, SINK_ERR_THROTTLED);
    sink_failed(&s, SINK_ERR_KINDS); /* not a kind: counted all the same */
    attempt_of(&s, 250);
    attempt_of(&s, 30);
    (void)sink_attempt_started(&s);
    sink_attempt_done(&s, now_mono_ms() - 10); /* a clock read before the send's: no time */

    text = render();
    CHECK(contains(text, "logagent_sink_errors_total{sink=\"es\",kind=\"throttled\"} 2\n"));
    CHECK(contains(text, "logagent_sink_errors_total{sink=\"es\",kind=\"tls\"} 1\n"));
    CHECK(contains(text, "logagent_sink_errors_total{sink=\"es\",kind=\"local\"} 1\n"));
    CHECK(contains(text, "logagent_sink_errors_total{sink=\"es\",kind=\"server\"} 0\n"));
    CHECK(contains(text, "logagent_sink_requests_total{sink=\"es\"} 3\n"));
    CHECK(contains(text, "logagent_sink_request_ms_total{sink=\"es\"} 280\n"));
    /* One of the three ran past a tenth of a second, and none past more. */
    CHECK(contains(text, "logagent_sink_slow_requests_total{sink=\"es\",over=\"100ms\"} 1\n"));
    CHECK(contains(text, "logagent_sink_slow_requests_total{sink=\"es\",over=\"1s\"} 0\n"));

    /* A request of exactly a bound has not run past it; one past a longer
     * bound is counted under every shorter one. */
    attempt_of(&s, 100);
    attempt_of(&s, 1000);
    attempt_of(&s, 1001);
    attempt_of(&s, 10000);
    attempt_of(&s, 10001);
    attempt_of(&s, 60000);
    text = render();
    CHECK(contains(text, "logagent_sink_requests_total{sink=\"es\"} 9\n"));
    CHECK(contains(text, "logagent_sink_slow_requests_total{sink=\"es\",over=\"100ms\"} 6\n"));
    CHECK(contains(text, "logagent_sink_slow_requests_total{sink=\"es\",over=\"1s\"} 4\n"));
    CHECK(contains(text, "logagent_sink_slow_requests_total{sink=\"es\",over=\"10s\"} 2\n"));

    /* An end with no request out is no request: one that ended already, one
     * the transport did not take, one that never left. */
    sink_attempt_done(&s, now_mono_ms() + 500);
    (void)sink_attempt_started(&s);
    sink_attempt_unsent(&s);
    mono_advance(500);
    sink_attempt_done(&s, now_mono_ms());
    text = render();
    CHECK(contains(text, "logagent_sink_requests_total{sink=\"es\"} 9\n"));
    CHECK(contains(text, "logagent_sink_request_ms_total{sink=\"es\"} 82382\n"));
    CHECK(contains(text, "logagent_sink_slow_requests_total{sink=\"es\",over=\"100ms\"} 6\n"));

    sink_destroy(&s);
    teardown();
}

/* Which kind an attempt's outcome is: by how far it came when there was no
 * answer, by the status or the gRPC code when there was one. The two tell
 * the same four stories -- the credential, slow down, the destination
 * failing, no -- so that a sink reads the same over either transport. */
static void test_an_outcome_has_one_kind(void)
{
    CHECK(sink_error_of_net(NET_FAIL_RESOLVE) == SINK_ERR_RESOLVE);
    CHECK(sink_error_of_net(NET_FAIL_CONNECT) == SINK_ERR_CONNECT);
    CHECK(sink_error_of_net(NET_FAIL_TLS) == SINK_ERR_TLS);
    CHECK(sink_error_of_net(NET_FAIL_TIMEOUT) == SINK_ERR_TIMEOUT);
    CHECK(sink_error_of_net(NET_FAIL_CONNECTION) == SINK_ERR_CONNECTION);
    CHECK(sink_error_of_net(NET_FAIL_ANSWER) == SINK_ERR_ANSWER);
    CHECK(sink_error_of_net(NET_FAIL_LOCAL) == SINK_ERR_LOCAL);
    /* A failure that says nothing of where it stopped never left. */
    CHECK(sink_error_of_net(NET_FAIL_NONE) == SINK_ERR_LOCAL);

    CHECK(sink_error_of_status(401) == SINK_ERR_AUTH);
    CHECK(sink_error_of_status(403) == SINK_ERR_AUTH);
    CHECK(sink_error_of_status(407) == SINK_ERR_AUTH);
    CHECK(sink_error_of_status(429) == SINK_ERR_THROTTLED);
    CHECK(sink_error_of_status(500) == SINK_ERR_SERVER);
    CHECK(sink_error_of_status(503) == SINK_ERR_SERVER);
    CHECK(sink_error_of_status(599) == SINK_ERR_SERVER);
    CHECK(sink_error_of_status(400) == SINK_ERR_REJECTED);
    CHECK(sink_error_of_status(404) == SINK_ERR_REJECTED);
    CHECK(sink_error_of_status(413) == SINK_ERR_REJECTED);
    CHECK(sink_error_of_status(301) == SINK_ERR_REJECTED);
    CHECK(sink_error_of_status(100) == SINK_ERR_REJECTED);
    /* A success counted as a failure is one whose body was the trouble. */
    CHECK(sink_error_of_status(200) == SINK_ERR_ANSWER);
    CHECK(sink_error_of_status(204) == SINK_ERR_ANSWER);

    CHECK(sink_error_of_grpc(GRPC_UNAUTHENTICATED) == SINK_ERR_AUTH);
    CHECK(sink_error_of_grpc(GRPC_PERMISSION_DENIED) == SINK_ERR_AUTH);
    CHECK(sink_error_of_grpc(GRPC_RESOURCE_EXHAUSTED) == SINK_ERR_THROTTLED);
    CHECK(sink_error_of_grpc(GRPC_UNAVAILABLE) == SINK_ERR_SERVER);
    CHECK(sink_error_of_grpc(GRPC_INTERNAL) == SINK_ERR_SERVER);
    CHECK(sink_error_of_grpc(GRPC_UNKNOWN) == SINK_ERR_SERVER);
    CHECK(sink_error_of_grpc(GRPC_DEADLINE_EXCEEDED) == SINK_ERR_SERVER);
    CHECK(sink_error_of_grpc(GRPC_ABORTED) == SINK_ERR_SERVER);
    CHECK(sink_error_of_grpc(GRPC_CANCELLED) == SINK_ERR_SERVER);
    CHECK(sink_error_of_grpc(GRPC_DATA_LOSS) == SINK_ERR_SERVER);
    CHECK(sink_error_of_grpc(GRPC_INVALID_ARGUMENT) == SINK_ERR_REJECTED);
    CHECK(sink_error_of_grpc(GRPC_NOT_FOUND) == SINK_ERR_REJECTED);
    CHECK(sink_error_of_grpc(GRPC_FAILED_PRECONDITION) == SINK_ERR_REJECTED);
    CHECK(sink_error_of_grpc(GRPC_OUT_OF_RANGE) == SINK_ERR_REJECTED);
    CHECK(sink_error_of_grpc(GRPC_UNIMPLEMENTED) == SINK_ERR_REJECTED);
    CHECK(sink_error_of_grpc(6 /* ALREADY_EXISTS */) == SINK_ERR_REJECTED);
    CHECK(sink_error_of_grpc(99) == SINK_ERR_REJECTED);
    CHECK(sink_error_of_grpc(GRPC_OK) == SINK_ERR_ANSWER);
}

/* A refusal is said in full once a minute, and counted in between: the first
 * at once, the ones in the minute after it counted, the first after the
 * minute said again -- and the count of a spell that ends is said by the
 * tick once its minute is up, and only once. */
static void test_refusals_are_said_once_a_minute(void)
{
    setup();
    sink s;
    memset(&s, 0, sizeof s);
    CHECK(sink_init(&s, "loki", &inert, 8, 1u << 20));

    sink_refused(&s, 1000, 10, "sink %s: refused %d", s.name, 1);
    CHECK(s.refused.said);
    CHECK_U64(s.refused.pushes, 0);
    for (unsigned i = 0; i < 40; i++)
        sink_refused(&s, 1000 + 1000 * i, 10, "sink %s: refused %d", s.name, 2);
    CHECK_U64(s.refused.pushes, 40);
    CHECK_U64(s.refused.records, 400);

    /* Past the minute: said in full, the count before it. */
    sink_refused(&s, 61000, 10, "sink %s: refused %d", s.name, 3);
    CHECK_U64(s.refused.pushes, 0);
    CHECK_U64(s.refused.said_ms, 61000);

    /* A spell that ends: counted, then told by the tick after its minute. */
    sink_refused(&s, 62000, 7, "sink %s: refused %d", s.name, 4);
    CHECK_U64(s.refused.pushes, 1);
    sink_tick(&s, 100000);
    CHECK_U64(s.refused.pushes, 1);
    sink_tick(&s, 121000);
    CHECK_U64(s.refused.pushes, 0);
    CHECK_U64(s.refused.records, 0);

    sink_destroy(&s);
    teardown();
}

/* Two sinks with the same reason are two series, not one shared counter. */
static void test_reasons_are_per_sink(void)
{
    setup();
    sink a, b;
    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    CHECK(sink_init(&a, "loki", &inert, 8, 1u << 20));
    CHECK(sink_init(&b, "gcp", &inert, 8, 1u << 20));

    sink_dropped(&a, SINK_DROP_REJECTED, 4);

    const char *text = render();
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"loki\",reason=\"rejected\"} 4\n"));
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"gcp\",reason=\"rejected\"} 0\n"));

    sink_destroy(&a);
    sink_destroy(&b);
    teardown();
}

/* What is still queued when a sink goes away was never acknowledged, so it
 * is counted -- and counted as what it is, which is not a loss. */
static void test_records_queued_at_teardown_count_as_shutdown(void)
{
    setup();
    sink s;
    memset(&s, 0, sizeof s);
    CHECK(sink_init(&s, "out", &inert, 8, 1u << 20));
    for (int i = 0; i < 2; i++) {
        record *r = make_record((uint64_t)(i + 1) * 2);
        CHECK(r != nullptr && sink_submit(&s, r));
    }

    sink_destroy(&s);

    const char *text = render();
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"out\",reason=\"shutdown\"} 2\n"));
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"out\",reason=\"rejected\"} 0\n"));
    teardown();
}

/* How long a sink holds its batch buffers once it has nothing to send: the
 * clock starts at the first tick that found nothing, not at the last batch,
 * runs down to zero and stays there, and starts again from the top after the
 * sink has had records in hand. */
static void test_rest_is_counted_from_the_first_empty_tick(void)
{
    setup();
    sink s;
    CHECK(sink_init(&s, "t", &inert, 8, 1 << 20));

    CHECK_U64(sink_rest_left(&s, 1000), SINK_REST_RELEASE_MS);
    CHECK_U64(sink_rest_left(&s, 1000 + 1200), SINK_REST_RELEASE_MS - 1200);
    CHECK_U64(sink_rest_left(&s, 1000 + SINK_REST_RELEASE_MS - 1), 1);
    CHECK_U64(sink_rest_left(&s, 1000 + SINK_REST_RELEASE_MS), 0);
    CHECK_U64(sink_rest_left(&s, 1000 + 10 * SINK_REST_RELEASE_MS), 0);

    /* Records in hand: whatever quiet came before no longer counts. */
    sink_stirred(&s);
    CHECK_U64(sink_rest_left(&s, 90000), SINK_REST_RELEASE_MS);
    CHECK_U64(sink_rest_left(&s, 90000 + SINK_REST_RELEASE_MS), 0);

    sink_destroy(&s);
    teardown();
}

/* A sink torn down with a batch in its hand has not delivered it, and must
 * not say it has. Each of the four network sinks, pointed at a port nothing
 * listens on: three records are taken into a batch and sent nowhere, and the
 * sink is destroyed. The file's position is where it was -- releasing a
 * record is acknowledging it, and a position moved past lines nobody has is
 * lines the next start never reads. */
static void test_teardown_does_not_acknowledge(void)
{
    static const struct {
        const char *type;
        sink *(*make)(const sink_config *sc, evloop *l, const char *node);
    } kinds[] = {
        { "loki", sink_loki_new },
        { "cloud_logging", sink_gcp_new },
        { "elasticsearch", sink_es_new },
        { "otlp", sink_otlp_new },
    };
    for (size_t k = 0; k < _Countof(kinds); k++) {
        setup();
        evloop *l = loop_new();
        CHECK(l != nullptr);
        sink_config sc = {
            .name              = "gone",
            .type              = kinds[k].type,
            .url               = "http://127.0.0.1:9/x",
            .metadata_endpoint = "127.0.0.1:9",
            .project           = "p",
            .cluster           = "c",
            .location          = "l",
            .index             = "logs",
            .queue_records     = 64,
            .queue_bytes       = 1u << 20,
            .batch_entries     = 3,
            .batch_bytes       = 1u << 20,
            .batch_timeout_ms  = 1000,
            .batches_in_flight = 1,
            .max_push_bytes    = 3u << 20,
            .timeout_ms        = 1000,
            .labels            = SINK_LABEL_NAMESPACE | SINK_LABEL_POD | SINK_LABEL_CONTAINER,
        };
        sink *s = l ? kinds[k].make(&sc, l, "node") : nullptr;
        CHECK(s != nullptr);
        if (s) {
            for (uint64_t at = 1; at <= 3; at++) {
                record *r = make_record(at * 10);
                CHECK(r != nullptr && sink_submit(s, r));
            }
            CHECK_U64(g_src->safe_offset, 0);
            sink_request_flush(s);
            sink_tick(s, now_mono_ms());
            /* In hand, whatever the sink could do with them. */
            CHECK(rqueue_empty(&s->q));
            if (sink_quiet(s))
                test_failf(__FILE__, __LINE__, "the %s sink has nothing in hand", kinds[k].type);
            sink_destroy(s);
            if (g_src->safe_offset != 0 || source_inflight(g_src) != 3)
                test_failf(__FILE__, __LINE__,
                           "the %s sink left the position at %llu with %u in flight",
                           kinds[k].type, (unsigned long long)g_src->safe_offset,
                           source_inflight(g_src));
        }
        if (l)
            loop_free(l);
        teardown();
    }
}

/* The largest configuration fits one loop: every sink at the most lanes it
 * may open, each lane a sink of its own with its clients and their timers,
 * and twice over -- a reload that replaces every sink holds the old ones
 * while they deliver what they have, beside the new. For each kind and
 * transport, since what a lane holds differs between them. A lane that
 * cannot be made is a configuration accepted and quietly given fewer batches
 * in flight than it says. */
static sink *(*g_wide_make)(const sink_config *sc, evloop *l, const char *node);
static sink_config g_wide_one;
static evloop     *g_wide_loop;

static sink *wide_lane(void *ud)
{
    (void)ud;
    return g_wide_make(&g_wide_one, g_wide_loop, "node");
}

static void test_the_largest_configuration_fits_one_loop(void)
{
    static const struct {
        const char *type;
        bool        grpc;
        sink *(*make)(const sink_config *sc, evloop *l, const char *node);
    } kinds[] = {
        { "loki", false, sink_loki_new },
        { "elasticsearch", false, sink_es_new },
        { "otlp", false, sink_otlp_new },
        { "otlp", true, sink_otlp_new },
        { "cloud_logging", false, sink_gcp_new },
        { "cloud_logging", true, sink_gcp_new },
    };
    enum { SETS = 2, PER_SET = CONFIG_MAX_SINKS * (1 + CONFIG_MAX_IN_FLIGHT) };
    static sink *made[SETS * PER_SET];
    for (size_t k = 0; k < _Countof(kinds); k++) {
#if !LOGAGENT_HAVE_H2
        if (kinds[k].grpc)
            continue;
#endif
        evloop *l = loop_new();
        CHECK(l != nullptr);
        if (!l)
            return;
        sink_config sc = {
            .name              = "wide",
            .type              = kinds[k].type,
            .url               = "http://127.0.0.1:9/x",
            .metadata_endpoint = "127.0.0.1:9",
            .project           = "p",
            .cluster           = "c",
            .location          = "l",
            .index             = "logs",
            .grpc              = kinds[k].grpc,
            .queue_records     = 64,
            .queue_bytes       = 1u << 20,
            .batch_entries     = 3,
            .batch_bytes       = 1u << 20,
            .batch_timeout_ms  = 1000,
            .batches_in_flight = CONFIG_MAX_IN_FLIGHT,
            .max_push_bytes    = 3u << 20,
            .timeout_ms        = 1000,
            .labels            = SINK_LABEL_NAMESPACE | SINK_LABEL_CONTAINER,
        };
        g_wide_make     = kinds[k].make;
        g_wide_one      = sink_lane_config(&sc);
        g_wide_loop     = l;
        unsigned count  = 0, failed = 0;
        for (unsigned set = 0; set < SETS; set++)
            for (unsigned s = 0; s < CONFIG_MAX_SINKS; s++) {
                /* The sink, which makes its first lane, and the rest of its
                 * lanes, which open under load. */
                sink *front = sink_lanes_new(&sc, l, wide_lane, nullptr);
                failed += front == nullptr;
                made[count++] = front;
                for (unsigned lane = 1; lane < CONFIG_MAX_IN_FLIGHT; lane++) {
                    sink *x = wide_lane(nullptr);
                    failed += x == nullptr;
                    made[count++] = x;
                }
            }
        if (failed)
            test_failf(__FILE__, __LINE__, "%u of %u %s%s sinks and lanes could not be made",
                       failed, count, kinds[k].type, kinds[k].grpc ? " (grpc)" : "");
        for (unsigned i = 0; i < count; i++)
            if (made[i])
                sink_destroy(made[i]);
        loop_free(l);
    }
}

/* One request read off a connection as far as its blank line, and answered
 * with a bare status. */
static bool answer_with(int listener, evloop *l, sink *s, int status, const char *body);

/* The Content-Length of the request answer_with() answered last. */
static size_t g_request_len;

static bool answer_one(int listener, evloop *l, sink *s, int status)
{
    return answer_with(listener, l, s, status, "");
}

/* The next request, answered with `status` and `body`. */
static bool answer_with(int listener, evloop *l, sink *s, int status, const char *body)
{
    int fd = -1;
    for (int i = 0; i < 200 && fd < 0; i++) {
        (void)sink_tick(s, now_mono_ms());
        (void)loop_run_once(l, 5);
        fd = accept4(listener, nullptr, nullptr, SOCK_NONBLOCK);
    }
    if (fd < 0)
        return false;
    char   req[8192];
    size_t have = 0;
    for (int i = 0; i < 200; i++) {
        (void)loop_run_once(l, 5);
        ssize_t n = read(fd, req + have, sizeof(req) - 1 - have);
        if (n > 0)
            have += (size_t)n;
        req[have] = '\0';
        if (strstr(req, "\r\n\r\n"))
            break;
    }
    const char *cl = strstr(req, "Content-Length: ");
    g_request_len  = cl ? strtoul(cl + 16, nullptr, 10) : 0;
    char   resp[512];
    int    len  = snprintf(resp, sizeof(resp),
                           "HTTP/1.1 %d Stub\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                           status, strlen(body), body);
    bool   sent = write(fd, resp, (size_t)len) == len;
    for (int i = 0; i < 20; i++) {
        (void)loop_run_once(l, 5);
        (void)sink_tick(s, now_mono_ms());
    }
    close(fd);
    return sent && have > 0;
}

/* The same for what an OTLP sink has set aside. A request of four records --
 * two from one file, then two from another -- is called too large; the first
 * two go again and the other two wait. Torn down then, the sink has
 * delivered none of the four, and all four are still owed. The second
 * file is the one that shows it: every record it has was among the ones
 * waiting, and its position has not moved.
 */
static void test_teardown_does_not_acknowledge_what_was_set_aside(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(l != nullptr && listener >= 0);
    struct sockaddr_in at = { .sin_family = AF_INET };
    at.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
    socklen_t alen        = sizeof(at);
    CHECK(bind(listener, (struct sockaddr *)&at, sizeof(at)) == 0 && listen(listener, 4) == 0 &&
          getsockname(listener, (struct sockaddr *)&at, &alen) == 0);
    char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/v1/logs", (int)ntohs(at.sin_port));

    sink_config sc = {
        .name              = "aside",
        .type              = "otlp",
        .url               = url,
        .queue_records     = 64,
        .queue_bytes       = 1u << 20,
        .batch_entries     = 4,
        .batch_bytes       = 1u << 20,
        .batch_timeout_ms  = 1000,
        .batches_in_flight = 1,
        .timeout_ms        = 5000,
    };
    sink *s = l ? sink_otlp_new(&sc, l, "node") : nullptr;
    CHECK(s != nullptr);
    source *other = source_new("/var/log/pods/ns_app-1_uid2/app/0.log", 1, 2, 64);
    CHECK(other != nullptr);
    if (s && other) {
        for (uint64_t off = 1; off <= 2; off++) {
            record *r = make_record(off * 10);
            CHECK(r != nullptr && sink_submit(s, r));
        }
        for (uint64_t off = 1; off <= 2; off++) {
            uint64_t seq = 0;
            CHECK(source_track(other, off * 10, &seq));
            record_spec spec = { .src = other, .seq = seq, .ts_ns = 1, .msg = "y", .msg_len = 1 };
            record     *r    = record_new(&spec);
            CHECK(r != nullptr && sink_submit(s, r));
        }
        sink_request_flush(s);
        CHECK(answer_one(listener, l, s, 413));
        /* The first half is on its way again, unanswered; the second waits. */
        int half = -1;
        for (int i = 0; i < 200 && half < 0; i++) {
            (void)sink_tick(s, now_mono_ms());
            (void)loop_run_once(l, 5);
            half = accept4(listener, nullptr, nullptr, SOCK_NONBLOCK);
        }
        CHECK(half >= 0);
        CHECK(rqueue_empty(&s->q));
        CHECK(!sink_quiet(s));

        sink_destroy(s);
        s = nullptr;
        CHECK_U64(g_src->safe_offset, 0);
        CHECK_U64(source_inflight(g_src), 2);
        CHECK_U64(other->safe_offset, 0);
        CHECK_U64(source_inflight(other), 2);
        if (half >= 0)
            close(half);
    }
    if (s)
        sink_destroy(s);
    if (other)
        source_release(other);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

/* A lane of the Loki sink loki_at() made, as main.c makes one. */
static sink_config g_loki_sc;
static evloop     *g_loki_loop;

static sink *make_loki_lane(void *ud)
{
    (void)ud;
    sink_config one = sink_lane_config(&g_loki_sc);
    return sink_loki_new(&one, g_loki_loop, "node");
}

/* A Loki sink against a listener on the loopback, labelled by what a path
 * alone tells: the namespace and the container. */
static sink *loki_at(evloop *l, int listener, uint32_t batch_entries, uint32_t in_flight,
                     uint64_t timeout_ms)
{
    struct sockaddr_in at   = { 0 };
    socklen_t          alen = sizeof(at);
    if (getsockname(listener, (struct sockaddr *)&at, &alen) != 0)
        return nullptr;
    static char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/loki/api/v1/push", (int)ntohs(at.sin_port));
    g_loki_sc = (sink_config){
        .name              = "loki",
        .type              = "loki",
        .url               = url,
        .labels            = SINK_LABEL_NAMESPACE | SINK_LABEL_CONTAINER,
        .queue_records     = 64,
        .queue_bytes       = 1u << 20,
        .batch_entries     = batch_entries,
        .batch_bytes       = 1u << 20,
        .batch_timeout_ms  = timeout_ms,
        .batches_in_flight = in_flight,
        .max_push_bytes    = 1u << 20,
        .timeout_ms        = 5000,
    };
    g_loki_loop = l;
    return in_flight > 1 ? sink_lanes_new(&g_loki_sc, l, make_loki_lane, nullptr)
                         : sink_loki_new(&g_loki_sc, l, "node");
}

static int listen_loopback(void)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    struct sockaddr_in at = { .sin_family = AF_INET };
    at.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&at, sizeof(at)) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* A record of `len` bytes of message from `src`. */
static record *sized_record(source *src, uint64_t end_offset, size_t len)
{
    static char text[32768];
    memset(text, 'x', sizeof(text));
    uint64_t seq;
    if (len > sizeof(text) || !source_track(src, end_offset, &seq))
        return nullptr;
    record_spec spec = { .src = src, .seq = seq, .ts_ns = 1, .msg = text, .msg_len = len };
    return record_new(&spec);
}

static void check_sink(sink *s, int line)
{
    char why[256];
    test_checks++;
    if (!sink_check(s, why, sizeof(why)))
        test_failf(__FILE__, line, "the sink is inconsistent: %s", why);
}

/* A push refused as too large is cut to a prefix of the batch, the prefix
 * goes, and the rest is kept and the streams rebuilt around it: each stream
 * then accounts for the records it still holds, and for no others. */
static void test_loki_streams_hold_what_a_prefix_left(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_at(l, listener, 6, 1, 60000) : nullptr;
    source *other    = source_new("/var/log/pods/web_web-0_uid2/web/0.log", 1, 2, 64);
    CHECK(s != nullptr && other != nullptr);
    if (s && other) {
        for (uint64_t i = 1; i <= 6; i++) {
            record *r = sized_record(i % 2 ? g_src : other, i * 10, 2000);
            CHECK(r != nullptr && sink_submit(s, r));
        }
        sink_request_flush(s);
        CHECK(answer_one(listener, l, s, 413)); /* the whole batch: too large */
        check_sink(s, __LINE__);
        CHECK(answer_one(listener, l, s, 204)); /* the prefix it was cut to */
        check_sink(s, __LINE__);
        CHECK(answer_one(listener, l, s, 204)); /* and the rest */
        check_sink(s, __LINE__);
    }
    if (s)
        sink_destroy(s);
    if (other)
        source_release(other);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

/* ------------------------------------------------- loki and pod fields -- */

/* A pod every label of which has g_field_value, as the cache of generation
 * g_field_gen says it. */
static char     g_field_value[320];
static uint32_t g_field_gen = 1;

static bool fields_known(void *ud, const pod_identity *id)
{
    (void)ud;
    (void)id;
    return true;
}

static const char *fields_label(void *ud, const pod_identity *id, const char *key)
{
    (void)ud;
    (void)id;
    (void)key;
    return g_field_value;
}

static const char *fields_annotation(void *ud, const pod_identity *id, const char *key)
{
    (void)ud;
    (void)id;
    (void)key;
    return nullptr;
}

static uint32_t fields_generation(void *ud)
{
    (void)ud;
    return g_field_gen;
}

/* Eight fields on the file, as many as there can be, each with a value of
 * `value_len` bytes. */
static void give_fields(source *src, size_t value_len)
{
    static const pod_field FIELDS[] = {
        { .name = "f0", .labels = { { "l" }, 1 } }, { .name = "f1", .labels = { { "l" }, 1 } },
        { .name = "f2", .labels = { { "l" }, 1 } }, { .name = "f3", .labels = { { "l" }, 1 } },
        { .name = "f4", .labels = { { "l" }, 1 } }, { .name = "f5", .labels = { { "l" }, 1 } },
        { .name = "f6", .labels = { { "l" }, 1 } }, { .name = "f7", .labels = { { "l" }, 1 } },
    };
    memset(g_field_value, 'v', value_len);
    g_field_value[value_len] = '\0';
    g_field_gen++;
    pod_meta m = { .known      = fields_known,
                   .label      = fields_label,
                   .annotation = fields_annotation,
                   .generation = fields_generation };
    source_resolve_fields(src, &m, FIELDS, _Countof(FIELDS), 1);
}

/* The next request, answered as a Loki whose message limit is `limit` bytes
 * answers it: taken when the push decodes to no more than that, refused
 * otherwise in Loki's words, which name both numbers. What it decodes to is
 * what a snappy block begins with. 1 taken, 0 refused, -1 when none came. */
static int answer_by_size(int listener, evloop *l, sink *s, size_t limit, size_t *raw)
{
    int fd = -1;
    for (int i = 0; i < 200 && fd < 0; i++) {
        (void)sink_tick(s, now_mono_ms());
        (void)loop_run_once(l, 5);
        fd = accept4(listener, nullptr, nullptr, SOCK_NONBLOCK);
    }
    if (fd < 0)
        return -1;
    static char req[16384];
    size_t      have = 0;
    const char *body = nullptr;
    for (int i = 0; i < 400; i++) {
        (void)loop_run_once(l, 5);
        ssize_t n = read(fd, req + have, sizeof(req) - 1 - have);
        if (n > 0)
            have += (size_t)n;
        req[have] = '\0';
        const char *end = strstr(req, "\r\n\r\n");
        if (end && have >= (size_t)(end + 4 - req) + 5) {
            body = end + 4;
            break;
        }
    }
    size_t decoded = 0;
    for (unsigned shift = 0, i = 0; body && i < 5; i++, shift += 7) {
        unsigned char c = (unsigned char)body[i];
        decoded |= (size_t)(c & 0x7f) << shift;
        if (!(c & 0x80))
            break;
    }
    *raw = decoded;
    bool taken = body && decoded <= limit;
    char said[160] = "", resp[512];
    if (!taken)
        snprintf(said, sizeof(said),
                 "grpc: received message larger than max (%zu vs. %zu)",
                 decoded, limit);
    int len = snprintf(resp, sizeof(resp),
                       "HTTP/1.1 %d Stub\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                       taken ? 204 : 500, strlen(said), said);
    bool sent = write(fd, resp, (size_t)len) == len;
    for (int i = 0; i < 20; i++) {
        (void)loop_run_once(l, 5);
        (void)sink_tick(s, now_mono_ms());
    }
    close(fd);
    return !sent || !body ? -1 : taken ? 1 : 0;
}

/* A Loki sink that writes pod fields as structured metadata, set to three
 * quarters of a 64 KiB limit as the documentation has it set. */
enum { FIELDS_LOKI_LIMIT = 64 * 1024 };

static sink *loki_for_fields(evloop *l, int listener)
{
    struct sockaddr_in at   = { 0 };
    socklen_t          alen = sizeof(at);
    if (getsockname(listener, (struct sockaddr *)&at, &alen) != 0)
        return nullptr;
    static char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/loki/api/v1/push", (int)ntohs(at.sin_port));
    g_loki_sc = (sink_config){
        .name                = "loki",
        .type                = "loki",
        .url                 = url,
        .labels              = SINK_LABEL_NAMESPACE | SINK_LABEL_CONTAINER,
        .structured_metadata = true,
        .queue_records       = 512,
        .queue_bytes         = 4u << 20,
        .batch_entries       = 256,
        .batch_bytes         = 4u << 20,
        .batch_timeout_ms    = 60000,
        .batches_in_flight   = 1,
        .max_push_bytes      = FIELDS_LOKI_LIMIT - FIELDS_LOKI_LIMIT / 4,
        .timeout_ms          = 5000,
    };
    g_loki_loop = l;
    return sink_loki_new(&g_loki_sc, l, "node");
}

/* Answers by size until the file's records up to `end` are acknowledged.
 * No push the sink is left with is one Loki refuses: none is dropped. */
static void deliver_by_size(int listener, evloop *l, sink *s, source *src, uint64_t end,
                            unsigned *taken, unsigned *refused)
{
    *taken = *refused = 0;
    for (int i = 0; i < 64 && src->safe_offset < end; i++) {
        size_t raw = 0;
        /* Whatever is left is to go now, not when its batch is due. */
        sink_request_flush(s);
        int got = answer_by_size(listener, l, s, FIELDS_LOKI_LIMIT, &raw);
        if (got < 0)
            break;
        if (got)
            (*taken)++;
        else
            (*refused)++;
    }
    CHECK_U64(src->safe_offset, end);
    const char *text = render();
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"loki\",reason=\"too_large\"} 0\n"));
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"loki\",reason=\"rejected\"} 0\n"));
}

/* What a pod's fields add to every entry is part of what a push is admitted
 * at. Eight fields of 256 bytes are two kilobytes an entry, on lines of ten
 * bytes: admitted without them, a push under the sink's ceiling comes to
 * more than Loki takes, and one that is refused while its estimate is under
 * the ceiling cannot be made shorter by it. Every push goes at the first
 * try, and every record arrives. */
static void test_loki_counts_pod_fields_in_a_push(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_for_fields(l, listener) : nullptr;
    source *src      = source_new("/var/log/pods/ns_big-0_uid9/app/0.log", 1, 9, 512);
    CHECK(s != nullptr && src != nullptr);
    if (s && src) {
        give_fields(src, 256);
        CHECK_U64(src->field_count, 8);
        for (uint64_t i = 1; i <= 120; i++) {
            record *r = sized_record(src, i * 10, 10);
            CHECK(r != nullptr && sink_submit(s, r));
        }
        sink_request_flush(s);
        unsigned taken = 0, refused = 0;
        deliver_by_size(listener, l, s, src, 1200, &taken, &refused);
        CHECK(taken >= 2);
        CHECK_U64(refused, 0);
        CHECK(contains(render(), "logagent_sink_sent_total{sink=\"loki\"} 120\n"));
        check_sink(s, __LINE__);
    }
    if (s)
        sink_destroy(s);
    if (src)
        source_release(src);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

/* A push can still come to more than it was admitted at: its records were
 * taken into the batch while their pod said little, and are encoded after
 * it was relabelled to say a great deal. Refused, such a push is cut by what
 * it came to and not by what it was admitted at -- by which it fits already
 * -- and goes in pieces. Nothing is dropped for having been measured short. */
static void test_loki_cuts_a_push_that_outgrew_its_estimate(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_for_fields(l, listener) : nullptr;
    source *src      = source_new("/var/log/pods/ns_big-0_uid9/app/0.log", 1, 9, 512);
    CHECK(s != nullptr && src != nullptr);
    if (s && src) {
        give_fields(src, 2);
        for (uint64_t i = 1; i <= 31; i++) {
            record *r = sized_record(src, i * 10, 10);
            CHECK(r != nullptr && sink_submit(s, r));
        }
        /* Taken into the batch, which is not due. */
        for (int i = 0; i < 3; i++) {
            (void)sink_tick(s, now_mono_ms());
            (void)loop_run_once(l, 5);
        }
        give_fields(src, 256);
        sink_request_flush(s);
        unsigned taken = 0, refused = 0;
        deliver_by_size(listener, l, s, src, 310, &taken, &refused);
        CHECK(refused >= 1);
        CHECK(taken >= 2);
        CHECK(contains(render(), "logagent_sink_sent_total{sink=\"loki\"} 31\n"));
        check_sink(s, __LINE__);
    }
    if (s)
        sink_destroy(s);
    if (src)
        source_release(src);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

/* ------------------------------------------------------- loki tenants -- */

/* The tenant the request take_request() last read came under, or "". */
static char g_request_tenant[160];

/* The next request, read and not answered: its descriptor, or -1 when none
 * comes. The sink is ticked at `now`, or at the clock's own time for zero:
 * what a sink makes of a batch it decides by the time it is ticked at, so a
 * case about waiting says what time it is and does not wait. */
static int take_request(int listener, evloop *l, sink *s, uint64_t now)
{
    int fd = -1;
    for (int i = 0; i < 400 && fd < 0; i++) {
        (void)sink_tick(s, now ? now : now_mono_ms());
        (void)loop_run_once(l, 5);
        fd = accept4(listener, nullptr, nullptr, SOCK_NONBLOCK);
    }
    g_request_tenant[0] = '\0';
    if (fd < 0)
        return -1;
    char   req[8192];
    size_t have = 0;
    req[0]      = '\0';
    for (int i = 0; i < 200; i++) {
        (void)loop_run_once(l, 5);
        ssize_t n = read(fd, req + have, sizeof(req) - 1 - have);
        if (n > 0)
            have += (size_t)n;
        req[have] = '\0';
        if (strstr(req, "\r\n\r\n"))
            break;
    }
    const char *t = strstr(req, "X-Scope-OrgID: ");
    if (t) {
        t += 15;
        size_t n = strcspn(t, "\r\n");
        snprintf(g_request_tenant, sizeof(g_request_tenant), "%.*s", (int)n, t);
    }
    return fd;
}

/* Answers a request taken, and gives the sink the time to take the answer:
 * until it has asked for something else, or a while. */
static bool answer_taken(int fd, int listener, evloop *l, sink *s, uint64_t now, int status)
{
    if (fd < 0)
        return false;
    char resp[128];
    int  len  = snprintf(resp, sizeof(resp),
                         "HTTP/1.1 %d Stub\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status);
    bool sent = write(fd, resp, (size_t)len) == len;
    for (int i = 0; i < 20; i++) {
        (void)loop_run_once(l, 5);
        (void)sink_tick(s, now ? now : now_mono_ms());
        struct pollfd p = { .fd = listener, .events = POLLIN };
        if (i >= 2 && poll(&p, 1, 0) == 1)
            break;
    }
    close(fd);
    return sent;
}

/* Whether no request comes, the sink ticked at `now` the while. */
static bool no_request(int listener, evloop *l, sink *s, uint64_t now)
{
    for (int i = 0; i < 30; i++) {
        (void)sink_tick(s, now);
        (void)loop_run_once(l, 5);
        int fd = accept4(listener, nullptr, nullptr, SOCK_NONBLOCK);
        if (fd >= 0) {
            close(fd);
            return false;
        }
    }
    return true;
}

/* What the wait counter of the sink "loki" says under `cause`. */
static bool waited(const char *cause, unsigned long long ms)
{
    char line[160];
    snprintf(line, sizeof(line), "logagent_sink_wait_ms_total{sink=\"loki\",cause=\"%s\"} %llu\n",
             cause, ms);
    bool is = contains(render(), line);
    if (!is) {
        snprintf(line, sizeof(line), "logagent_sink_wait_ms_total{sink=\"loki\",cause=\"%s\"} ",
                 cause);
        const char *at = g_rendered.p ? strstr(g_rendered.p, line) : nullptr;
        fprintf(stderr, "       %s: %.*s, want %llu\n", cause,
                at ? (int)strcspn(at + strlen(line), "\n") : 7, at ? at + strlen(line) : "nothing",
                ms);
    }
    return is;
}

/* Every millisecond a sink holds records is counted under what it was
 * waiting for: a batch to fill, the answer to a request, and -- from a
 * refusal until the destination takes the batch -- the kind of the refusal,
 * through the wait before it goes again and the request that carries it.
 * The times are the ones the sink is ticked at; a scrape counts as a tick
 * does, so a wait of minutes is not one step at its end. */
static void test_the_wait_is_counted_under_its_cause(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_at(l, listener, 16, 1, 1000) : nullptr;
    CHECK(s != nullptr);
    if (s) {
        /* From the clock's own time: what the sink is told to wait it adds
         * to that, and the times it is ticked at here have to be past it. */
        const uint64_t t0 = now_mono_ms() + 3000;
        (void)sink_tick(s, t0 - 3000); /* nothing held: nothing counted */
        record *r = sized_record(g_src, 10, 100);
        CHECK(r != nullptr && sink_submit(s, r));
        (void)sink_tick(s, t0);
        CHECK(waited("batch", 0));

        /* Less than a batch, for its second. */
        CHECK(no_request(listener, l, s, t0 + 400));
        CHECK(waited("batch", 400));
        int fd = take_request(listener, l, s, t0 + 1000);
        CHECK(waited("batch", 1000));

        /* Out for 700 ms, and told to come back in thirty seconds. */
        static const char SLOW_DOWN[] = "HTTP/1.1 429 Stub\r\nRetry-After: 30\r\n"
                                        "Content-Length: 0\r\nConnection: close\r\n\r\n";
        CHECK(fd >= 0 && write(fd, SLOW_DOWN, sizeof(SLOW_DOWN) - 1) == sizeof(SLOW_DOWN) - 1);
        for (int i = 0; i < 40 && !sink_retrying(s); i++) {
            (void)loop_run_once(l, 5);
            (void)sink_tick(s, t0 + 1700);
        }
        if (fd >= 0)
            close(fd);
        CHECK(sink_retrying(s));
        CHECK(waited("request", 700));
        CHECK(waited("throttled", 0));

        /* The wait, seen by a scrape and by a tick while it lasts, and after
         * it by the request that goes again -- which is the refusal's too,
         * until it is answered. */
        sink_sample_name(s, nullptr, 0, t0 + 11700);
        CHECK(waited("throttled", 10000));
        (void)sink_tick(s, t0 + 21700);
        CHECK(waited("throttled", 20000));
        fd = take_request(listener, l, s, t0 + 101700);
        CHECK(waited("throttled", 100000));
        CHECK(answer_taken(fd, listener, l, s, t0 + 102000, 204));
        CHECK(sink_quiet(s));
        CHECK(waited("throttled", 100300));

        /* Delivered: nothing is held, and nothing more is counted. */
        (void)sink_tick(s, t0 + 190000);
        sink_sample_name(s, nullptr, 0, t0 + 195000);
        CHECK(waited("batch", 1000));
        CHECK(waited("request", 700));
        CHECK(waited("throttled", 100300));
        CHECK(waited("timeout", 0));
        CHECK(waited("server", 0));
        CHECK(contains(render(), "logagent_sink_full_ms_total{sink=\"loki\"} 0\n"));
    }
    if (s)
        sink_destroy(s);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

/* A sink whose request failed on the server's side, whatever it holds. */
static unsigned fails_on_the_server(const sink *s)
{
    (void)s;
    return (unsigned)SINK_WAIT_FAILED + (unsigned)SINK_ERR_SERVER;
}
static const sink_vtable failing = { .type = "inert", .waits = fails_on_the_server };

/* A sink a reload replaced, still trying the batch it had in hand, and the
 * sink in its place share the name's series. A second is a second of the
 * name's, counted once, under the worse of what the two wait for: the time
 * the name's records were late, which the alerts read as a share of the
 * time that passed. */
static void test_a_name_waits_once_while_its_old_sink_retires(void)
{
    setup();
    sink old, in_force;
    memset(&old, 0, sizeof old);
    memset(&in_force, 0, sizeof in_force);
    CHECK(sink_init(&old, "loki", &failing, 4, 1u << 20)); /* room for three */
    CHECK(sink_init(&in_force, "loki", &inert, 8, 1u << 20));
    for (uint64_t end = 10; end <= 30; end += 10) {
        record *r = make_record(end);
        CHECK(r != nullptr && sink_submit(&old, r));
    }
    record *r = make_record(40);
    CHECK(r != nullptr && sink_submit(&in_force, r));
    CHECK(!sink_accepts(&old));

    sink *retired[] = { &old };
    sink_sample_name(&in_force, retired, 1, 1000);
    /* Both are ticked between the samples, as the agent ticks them. */
    (void)sink_tick(&old, 1400);
    (void)sink_tick(&in_force, 1500);
    (void)sink_tick(&old, 1700);
    sink_sample_name(&in_force, retired, 1, 2000);
    CHECK(waited("server", 1000));
    CHECK(waited("batch", 0));
    CHECK(contains(render(), "logagent_sink_full_ms_total{sink=\"loki\"} 1000\n"));
    CHECK(contains(render(), "logagent_sink_queue_records{sink=\"loki\"} 4\n"));

    /* The old one gone, the one in force counts its own: the second since
     * the last look is under what was found then. */
    sink_destroy(&old);
    sink_sample_name(&in_force, nullptr, 0, 3000);
    sink_sample_name(&in_force, nullptr, 0, 4000);
    CHECK(waited("server", 2000));
    CHECK(waited("batch", 1000));
    CHECK(contains(render(), "logagent_sink_full_ms_total{sink=\"loki\"} 2000\n"));
    sink_destroy(&in_force);

    /* Two retired under a name none is in force under: still once. */
    sink a, b;
    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    CHECK(sink_init(&a, "loki", &inert, 8, 1u << 20));
    CHECK(sink_init(&b, "loki", &failing, 8, 1u << 20));
    record *ra = make_record(50), *rb = make_record(60);
    CHECK(ra != nullptr && sink_submit(&a, ra));
    CHECK(rb != nullptr && sink_submit(&b, rb));
    sink *both[] = { &a, &b };
    sink_sample_name(nullptr, both, 2, 5000);
    (void)sink_tick(&a, 5500);
    (void)sink_tick(&b, 5600);
    sink_sample_name(nullptr, both, 2, 6000);
    CHECK(waited("server", 3000));
    CHECK(waited("batch", 1000));
    CHECK(contains(render(), "logagent_sink_queue_records{sink=\"loki\"} 2\n"));
    sink_destroy(&a);
    sink_destroy(&b);
    teardown();
}

/* The time a sink's queue is full is counted: a queue found full was filled
 * since it was last looked at, and one that was full then stayed so until
 * something was taken from it. */
static void test_a_full_queue_is_counted(void)
{
    setup();
    sink s;
    memset(&s, 0, sizeof s);
    CHECK(sink_init(&s, "loki", &inert, 4, 1u << 20)); /* room for three */
    (void)sink_tick(&s, 1000);

    for (uint64_t end = 10; end <= 30; end += 10) {
        record *r = make_record(end);
        CHECK(r != nullptr && sink_submit(&s, r));
    }
    CHECK(!sink_accepts(&s));
    (void)sink_tick(&s, 1500);
    CHECK(contains(render(), "logagent_sink_full_ms_total{sink=\"loki\"} 500\n"));
    /* It held nothing when it was last looked at: the half second is not a
     * wait for anything. */
    CHECK(waited("batch", 0));
    (void)sink_tick(&s, 2000);
    CHECK(contains(render(), "logagent_sink_full_ms_total{sink=\"loki\"} 1000\n"));
    CHECK(waited("batch", 500));

    /* Room again: full until now, and not from here. */
    record *taken = rqueue_pop(&s.q);
    CHECK(taken != nullptr);
    if (taken)
        record_release(taken);
    CHECK(sink_accepts(&s));
    (void)sink_tick(&s, 2600);
    CHECK(contains(render(), "logagent_sink_full_ms_total{sink=\"loki\"} 1600\n"));
    sink_sample_name(&s, nullptr, 0, 3000);
    CHECK(contains(render(), "logagent_sink_full_ms_total{sink=\"loki\"} 1600\n"));
    CHECK(waited("batch", 1500));

    /* A clock that reads earlier than the last look counts nothing, and
     * does not put the look back. */
    (void)sink_tick(&s, 2900);
    CHECK(waited("batch", 1500));
    (void)sink_tick(&s, 3100);
    CHECK(waited("batch", 1600));

    /* A sink is counted from its first look, whatever the clock reads then
     * and whatever it holds by then. */
    sink late;
    memset(&late, 0, sizeof late);
    CHECK(sink_init(&late, "es", &inert, 4, 1u << 20));
    for (uint64_t end = 40; end <= 60; end += 10) {
        record *r = make_record(end);
        CHECK(r != nullptr && sink_submit(&late, r));
    }
    (void)sink_tick(&late, 9000);
    CHECK(contains(render(), "logagent_sink_full_ms_total{sink=\"es\"} 0\n"));
    (void)sink_tick(&late, 9250);
    CHECK(contains(render(), "logagent_sink_full_ms_total{sink=\"es\"} 250\n"));
    CHECK(contains(render(), "logagent_sink_wait_ms_total{sink=\"es\",cause=\"batch\"} 250\n"));
    sink_destroy(&late);

    sink_destroy(&s);
    teardown();
}

/* loki_at()'s sink with each record under its namespace as the tenant, and
 * "fallback" for one whose namespace is not a tenant Loki would take. */
static sink *loki_tenants_labelled(evloop *l, int listener, uint32_t batch_entries,
                                   uint64_t timeout_ms, uint32_t labels)
{
    struct sockaddr_in at   = { 0 };
    socklen_t          alen = sizeof(at);
    if (getsockname(listener, (struct sockaddr *)&at, &alen) != 0)
        return nullptr;
    static char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/loki/api/v1/push", (int)ntohs(at.sin_port));
    g_loki_sc = (sink_config){
        .name              = "loki",
        .type              = "loki",
        .url               = url,
        .labels            = labels,
        .tenant            = "fallback",
        .tenant_from       = "namespace",
        .queue_records     = 128,
        .queue_bytes       = 1u << 20,
        .batch_entries     = batch_entries,
        .batch_bytes       = 1u << 20,
        .batch_timeout_ms  = timeout_ms,
        .batches_in_flight = 1,
        .max_push_bytes    = 1u << 20,
        .timeout_ms        = 5000,
    };
    g_loki_loop = l;
    return sink_loki_new(&g_loki_sc, l, "node");
}

static sink *loki_tenants_at(evloop *l, int listener, uint32_t batch_entries, uint64_t timeout_ms)
{
    return loki_tenants_labelled(l, listener, batch_entries, timeout_ms,
                                 SINK_LABEL_NAMESPACE | SINK_LABEL_CONTAINER);
}

/* Two tenants' lines under one label set are two streams, and two pushes:
 * the labels do not have to tell tenants apart for the tenants to be. */
static void test_loki_tenants_share_no_stream(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0
                           ? loki_tenants_labelled(l, listener, 16, 60000, SINK_LABEL_CONTAINER)
                           : nullptr;
    /* The suite's own source is ns/app-0/app: the same container name. */
    source *web = source_new("/var/log/pods/web_web-0_uid2/app/0.log", 1, 2, 64);
    CHECK(s != nullptr && web != nullptr);
    if (s && web) {
        for (uint64_t i = 1; i <= 4; i++) {
            record *r = sized_record(i % 2 ? g_src : web, (i + 1) / 2 * 10, 100);
            CHECK(r != nullptr && sink_submit(s, r));
        }
        sink_request_flush(s);
        int fd = take_request(listener, l, s, 0);
        CHECK_STR(g_request_tenant, "ns");
        check_sink(s, __LINE__);
        CHECK(answer_taken(fd, listener, l, s, 0, 204));
        CHECK_U64(g_src->safe_offset, 20);
        CHECK_U64(web->safe_offset, 0);
        fd = take_request(listener, l, s, 0);
        CHECK_STR(g_request_tenant, "web");
        check_sink(s, __LINE__);
        CHECK(answer_taken(fd, listener, l, s, 0, 204));
        CHECK_U64(web->safe_offset, 20);
        CHECK(sink_quiet(s));
    }
    if (s)
        sink_destroy(s);
    if (web)
        source_release(web);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

/* A push is of one tenant. A batch of three tenants' records goes as three
 * pushes, the first record's tenant first, each with all of its records in
 * the order they came -- and each file's place moves when its own push is
 * taken, not before. A namespace Loki would not have as a tenant goes under
 * the sink's own. */
static void test_loki_pushes_a_tenant_at_a_time(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_tenants_at(l, listener, 16, 60000) : nullptr;
    source *web      = source_new("/var/log/pods/web_web-0_uid2/web/0.log", 1, 2, 64);
    source *odd      = source_new("/var/log/pods/not%a%tenant_x-0_uid3/x/0.log", 1, 3, 64);
    CHECK(s != nullptr && web != nullptr && odd != nullptr);
    if (s && web && odd) {
        static const struct {
            int      who; /* 0 the suite's own source, in namespace "ns" */
            uint64_t end;
        } LINES[] = { { 0, 10 }, { 1, 10 }, { 0, 20 }, { 2, 10 }, { 1, 20 }, { 0, 30 } };
        source *const from[] = { g_src, web, odd };
        for (size_t i = 0; i < _Countof(LINES); i++) {
            record *r = sized_record(from[LINES[i].who], LINES[i].end, 100);
            CHECK(r != nullptr && sink_submit(s, r));
        }
        sink_request_flush(s);

        int fd = take_request(listener, l, s, 0);
        CHECK_STR(g_request_tenant, "ns");
        check_sink(s, __LINE__);
        CHECK_U64(g_src->safe_offset, 0);
        CHECK(answer_taken(fd, listener, l, s, 0, 204));
        CHECK_U64(g_src->safe_offset, 30);
        CHECK_U64(web->safe_offset, 0);
        check_sink(s, __LINE__);

        fd = take_request(listener, l, s, 0);
        CHECK_STR(g_request_tenant, "web");
        check_sink(s, __LINE__);
        CHECK(answer_taken(fd, listener, l, s, 0, 204));
        CHECK_U64(web->safe_offset, 20);
        CHECK_U64(odd->safe_offset, 0);

        fd = take_request(listener, l, s, 0);
        CHECK_STR(g_request_tenant, "fallback");
        CHECK(answer_taken(fd, listener, l, s, 0, 204));
        CHECK_U64(odd->safe_offset, 10);
        CHECK(sink_quiet(s));
        check_sink(s, __LINE__);
    }
    if (s)
        sink_destroy(s);
    if (web)
        source_release(web);
    if (odd)
        source_release(odd);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

/* What comes in while a batch is going out, a tenant a push, is a batch of
 * its own: it waits batch_timeout from when the one ahead of it was found
 * old enough, and is not sent the moment its turn comes for the age of
 * records that have left. Left to that, two tenants that keep logging are a
 * push for every line. */
static void test_loki_tenants_what_comes_behind_waits(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_tenants_at(l, listener, 16, 1000) : nullptr;
    source *web      = source_new("/var/log/pods/web_web-0_uid2/web/0.log", 1, 2, 64);
    CHECK(s != nullptr && web != nullptr);
    if (s && web) {
        const uint64_t t0 = now_mono_ms();
        record        *r  = sized_record(g_src, 10, 100);
        CHECK(r != nullptr && sink_submit(s, r));
        r = sized_record(web, 10, 100);
        CHECK(r != nullptr && sink_submit(s, r));
        /* Taken at t0, and not old enough yet. */
        CHECK(no_request(listener, l, s, t0));
        CHECK(no_request(listener, l, s, t0 + 999));

        /* Old enough: the first tenant's goes. Another line of it comes in
         * while that is out. */
        int fd = take_request(listener, l, s, t0 + 1000);
        CHECK_STR(g_request_tenant, "ns");
        r = sized_record(g_src, 20, 100);
        CHECK(r != nullptr && sink_submit(s, r));
        CHECK(answer_taken(fd, listener, l, s, t0 + 1001, 204));
        CHECK_U64(g_src->safe_offset, 10);

        /* The other tenant's, which was as old, goes at once. */
        fd = take_request(listener, l, s, t0 + 1002);
        CHECK_STR(g_request_tenant, "web");
        check_sink(s, __LINE__);
        CHECK(answer_taken(fd, listener, l, s, t0 + 1003, 204));
        CHECK_U64(web->safe_offset, 10);

        /* The line that came in behind them waits its own time out... */
        CHECK(no_request(listener, l, s, t0 + 1500));
        CHECK(!sink_quiet(s));
        CHECK_U64(g_src->safe_offset, 10);
        /* ... which runs from when the batch ahead of it was due. */
        fd = take_request(listener, l, s, t0 + 2000);
        CHECK_STR(g_request_tenant, "ns");
        CHECK(answer_taken(fd, listener, l, s, t0 + 2001, 204));
        CHECK_U64(g_src->safe_offset, 20);
        CHECK(sink_quiet(s));
        check_sink(s, __LINE__);
    }
    if (s)
        sink_destroy(s);
    if (web)
        source_release(web);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

/* A tenant's push refused as too large is cut as any push is: a part of that
 * tenant's records goes, then the rest of them, and only then the next
 * tenant's -- nothing of one tenant under another's name at any cut. */
static void test_loki_tenants_survive_a_cut(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_tenants_at(l, listener, 8, 60000) : nullptr;
    source *web      = source_new("/var/log/pods/web_web-0_uid2/web/0.log", 1, 2, 64);
    CHECK(s != nullptr && web != nullptr);
    if (s && web) {
        /* ns web ns web ns ns: four of the one, two of the other. */
        static const int WHO[] = { 0, 1, 0, 1, 0, 0 };
        uint64_t         end[] = { 0, 0 };
        for (size_t i = 0; i < _Countof(WHO); i++) {
            end[WHO[i]] += 10;
            /* Long enough that half of a push of four is over the floor a
             * ceiling is lowered to, and so a push to cut. */
            record *r = sized_record(WHO[i] ? web : g_src, end[WHO[i]], 3000);
            CHECK(r != nullptr && sink_submit(s, r));
        }
        sink_request_flush(s);

        int fd = take_request(listener, l, s, 0);
        CHECK_STR(g_request_tenant, "ns");
        CHECK(answer_taken(fd, listener, l, s, 0, 413)); /* all four: too large */
        check_sink(s, __LINE__);
        CHECK_U64(g_src->safe_offset, 0);

        unsigned ns_pushes = 0;
        while (g_src->safe_offset < 40 && ns_pushes < 8) {
            fd = take_request(listener, l, s, 0);
            CHECK_STR(g_request_tenant, "ns");
            CHECK(answer_taken(fd, listener, l, s, 0, 204));
            check_sink(s, __LINE__);
            CHECK_U64(web->safe_offset, 0);
            ns_pushes++;
            if (fd < 0)
                break;
        }
        CHECK(ns_pushes >= 2); /* cut, and so more than one */
        CHECK_U64(g_src->safe_offset, 40);

        /* The other tenant's, under the ceiling the first one's lowered. */
        for (unsigned n = 0; web->safe_offset < 20 && n < 4; n++) {
            fd = take_request(listener, l, s, 0);
            CHECK_STR(g_request_tenant, "web");
            CHECK(answer_taken(fd, listener, l, s, 0, 204));
            check_sink(s, __LINE__);
            if (fd < 0)
                break;
        }
        CHECK_U64(web->safe_offset, 20);
        CHECK(sink_quiet(s));
    }
    if (s)
        sink_destroy(s);
    if (web)
        source_release(web);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

/* More tenants than one batch holds records of: the batch closes at the
 * last it has room for, and the rest follow in the next. Every record goes,
 * each under its own tenant, once. */
static void test_loki_more_tenants_than_a_batch_holds(void)
{
    enum { TENANTS = 40 };
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_tenants_at(l, listener, 64, 60000) : nullptr;
    source *of[TENANTS] = { nullptr };
    bool    made        = s != nullptr;
    for (int i = 0; i < TENANTS; i++) {
        char path[96];
        snprintf(path, sizeof(path), "/var/log/pods/team-%02d_p-0_uid%d/app/0.log", i, i);
        of[i] = source_new(path, 1, (ino_t)(100 + i), 64);
        made  = made && of[i] != nullptr;
    }
    CHECK(made);
    if (made) {
        for (int i = 0; i < TENANTS; i++) {
            record *r = sized_record(of[i], 10, 100);
            CHECK(r != nullptr && sink_submit(s, r));
        }
        sink_request_flush(s);
        bool seen[TENANTS] = { false };
        int  pushes        = 0;
        for (; pushes < TENANTS + 2; pushes++) {
            if (sink_quiet(s) && rqueue_empty(&s->q))
                break;
            sink_request_flush(s);
            int fd = take_request(listener, l, s, 0);
            if (fd < 0)
                break;
            int t = -1;
            if (sscanf(g_request_tenant, "team-%d", &t) == 1 && t >= 0 && t < TENANTS) {
                CHECK(!seen[t]);
                seen[t] = true;
            } else {
                test_failf(__FILE__, __LINE__, "a push under \"%s\"", g_request_tenant);
            }
            CHECK(answer_taken(fd, listener, l, s, 0, 204));
            check_sink(s, __LINE__);
        }
        CHECK_U64((uint64_t)pushes, TENANTS);
        for (int i = 0; i < TENANTS; i++) {
            CHECK(seen[i]);
            CHECK_U64(of[i]->safe_offset, 10);
        }
    }
    if (s)
        sink_destroy(s);
    for (int i = 0; i < TENANTS; i++)
        if (of[i])
            source_release(of[i]);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

/* A lane made after Loki has named the most it takes knows it too, as the
 * first lane does: a record no push under that limit can carry is dropped as
 * it is taken, rather than sent alone to be refused while every lane waits.
 * The first lane learns the limit from a refusal; its re-cut push goes, and
 * its next is left unanswered, so that the record, in a whole batch, can
 * only go to a new lane. */
static void test_loki_lane_adopts_the_named_limit(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_at(l, listener, 4, 2, 60000) : nullptr;
    source *other    = source_new("/var/log/pods/web_web-0_uid2/web/0.log", 1, 2, 64);
    CHECK(s != nullptr && other != nullptr);
    if (s && other) {
        for (uint64_t i = 1; i <= 4; i++) {
            record *r = sized_record(i % 2 ? g_src : other, i * 10, 2000);
            CHECK(r != nullptr && sink_submit(s, r));
        }
        sink_request_flush(s);
        CHECK(answer_with(listener, l, s, 413,
                          "grpc: received message larger than max (8400 vs. 6000)"));
        CHECK(answer_one(listener, l, s, 204)); /* the prefix it was cut to */
        check_sink(s, __LINE__);

        /* Past what Loki takes, inside what this sink is configured for, and
         * three more to make a batch. */
        record *big = sized_record(g_src, 100, 7000);
        CHECK(big != nullptr && sink_submit(s, big));
        for (uint64_t i = 1; i <= 3; i++) {
            record *r = sized_record(other, 100 + i * 10, 2000);
            CHECK(r != nullptr && sink_submit(s, r));
        }
        for (int i = 0; i < 100; i++) {
            (void)sink_tick(s, now_mono_ms());
            (void)loop_run_once(l, 2);
        }
        check_sink(s, __LINE__);
        const char *m = render();
        CHECK(m && contains(m, "logagent_sink_dropped_total{sink=\"loki\",reason=\"too_large\"} 1"));
    }
    if (s)
        sink_destroy(s);
    if (other)
        source_release(other);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

/* An Elasticsearch sink against a listener on the loopback, uncompressed, so
 * that a request's length is what the sink counted it as. */
static sink *es_at(evloop *l, int listener, sink_compression codec)
{
    struct sockaddr_in at   = { 0 };
    socklen_t          alen = sizeof(at);
    if (getsockname(listener, (struct sockaddr *)&at, &alen) != 0)
        return nullptr;
    static char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d", (int)ntohs(at.sin_port));
    sink_config sc = {
        .name              = "es",
        .type              = "elasticsearch",
        .url               = url,
        .index             = "logs",
        .compression       = codec,
        .queue_records     = 64,
        .queue_bytes       = 1u << 20,
        .batch_entries     = 8,
        .batch_bytes       = 1u << 20,
        .batch_timeout_ms  = 20,
        .batches_in_flight = 1,
        .timeout_ms        = 5000,
    };
    return sink_es_new(&sc, l, "node");
}

static bool submit_sized(sink *s, uint64_t *offset, uint32_t n, size_t len)
{
    for (uint32_t i = 0; i < n; i++) {
        record *r = sized_record(g_src, *offset += 10, len);
        if (!r || !sink_submit(s, r))
            return false;
    }
    return true;
}

/* What a refusal for size lowers, requests taken raise again: a doubling
 * at a time, each after SINK_CEILING_CLIMB_MS with none refused and
 * SINK_CEILING_CLIMB_MS after the last, to where it started and no further.
 * A refusal while it climbs starts the wait over, and half of a request
 * larger than the ceiling does not raise it. */
static void test_ceiling_climbs_back(void)
{
    static constexpr uint64_t T0 = 1000000;
    static constexpr uint64_t W  = SINK_CEILING_CLIMB_MS;
    setup();
    sink_ceiling c;
    sink_ceiling_init(&c, 1000);
    CHECK_U64(c.bytes, 1000);
    CHECK(!sink_ceiling_taken(&c, "s", T0)); /* at the top, nothing to climb */

    sink_ceiling_refused(&c, 600, T0);
    CHECK_U64(c.bytes, 300);
    sink_ceiling_refused(&c, 1000, T0 + 1); /* half of it is more than 300 */
    CHECK_U64(c.bytes, 300);

    CHECK(!sink_ceiling_taken(&c, "s", T0 + 1 + W - 1));
    CHECK_U64(c.bytes, 300);
    CHECK(sink_ceiling_taken(&c, "s", T0 + 1 + W));
    CHECK_U64(c.bytes, 600);
    CHECK(!sink_ceiling_taken(&c, "s", T0 + 1 + W + W - 1)); /* paced */
    CHECK_U64(c.bytes, 600);
    CHECK(sink_ceiling_taken(&c, "s", T0 + 1 + 2 * W));
    CHECK_U64(c.bytes, 1000); /* the top, not 1200 */
    CHECK(!sink_ceiling_taken(&c, "s", T0 + 9 * W));
    CHECK_U64(c.bytes, 1000);

    /* Refused again on the way back up: the wait starts over. */
    sink_ceiling_refused(&c, 400, 2 * T0);
    CHECK(sink_ceiling_taken(&c, "s", 2 * T0 + W) && c.bytes == 400);
    sink_ceiling_refused(&c, 500, 2 * T0 + W + 1);
    CHECK_U64(c.bytes, 250);
    CHECK(!sink_ceiling_taken(&c, "s", 2 * T0 + 2 * W));
    CHECK(sink_ceiling_taken(&c, "s", 2 * T0 + 2 * W + 1));
    CHECK_U64(c.bytes, 500);

    /* However small the refused request, the ceiling is not left at zero,
     * where doubling would hold it for ever. */
    sink_ceiling_refused(&c, 1, 3 * T0);
    CHECK_U64(c.bytes, 1);
    CHECK(sink_ceiling_taken(&c, "s", 3 * T0 + W));
    CHECK_U64(c.bytes, 2);
    teardown();
}

/* A refusal of a request as too large only ever lowers what requests are
 * held to. A request is cut once it reaches the ceiling, so it carries one
 * document past it, and when that one is larger than the ceiling, half the
 * refused request is more than the ceiling was: requests of small documents
 * after it must be held as they were before it. */
static void test_es_ceiling_only_comes_down(void)
{
    static constexpr char ok[] = "{\"errors\":false}";
    setup();
    evloop  *l        = loop_new();
    int      listener = listen_loopback();
    sink    *s        = l && listener >= 0 ? es_at(l, listener, SINK_COMPRESS_NONE) : nullptr;
    uint64_t offset   = 0;
    CHECK(s != nullptr);
    if (s) {
        CHECK(submit_sized(s, &offset, 4, 2000));
        CHECK(answer_one(listener, l, s, 413)); /* four: the ceiling is two of them */
        CHECK(answer_with(listener, l, s, 200, ok));
        size_t held = g_request_len;
        CHECK(answer_with(listener, l, s, 200, ok));

        /* A small document, then one many times the ceiling. */
        CHECK(submit_sized(s, &offset, 1, 2000) && submit_sized(s, &offset, 1, 30000));
        CHECK(answer_one(listener, l, s, 413));
        CHECK(answer_with(listener, l, s, 200, ok)); /* the small one */
        CHECK(answer_with(listener, l, s, 200, ok)); /* the large one */

        CHECK(submit_sized(s, &offset, 6, 2000));
        CHECK(answer_with(listener, l, s, 200, ok));
        test_checks++;
        if (g_request_len >= 2 * held)
            test_failf(__FILE__, __LINE__,
                       "a request of %zu bytes after the second refusal, of %zu before it",
                       g_request_len, held);
    }
    if (s)
        sink_destroy(s);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

/* A request called too large goes again in halves, which takes a list of
 * the batch's records set aside. When that list cannot be had, the batch is
 * dropped as one that could not be sent, which is what it is -- not as a
 * record too large on its own, which none of them was shown to be. The list
 * is the only allocation of its size: one record pointer per batch entry, and
 * a batch of 37. */
static void test_otlp_batch_not_halved_for_want_of_memory(void)
{
    if (!memstat_can_fail())
        return;
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = nullptr;
    if (l && listener >= 0) {
        struct sockaddr_in at   = { 0 };
        socklen_t          alen = sizeof(at);
        char               url[64];
        CHECK(getsockname(listener, (struct sockaddr *)&at, &alen) == 0);
        snprintf(url, sizeof(url), "http://127.0.0.1:%d/v1/logs", (int)ntohs(at.sin_port));
        sink_config sc = {
            .name              = "halves",
            .type              = "otlp",
            .url               = url,
            .queue_records     = 64,
            .queue_bytes       = 1u << 20,
            .batch_entries     = 37,
            .batch_bytes       = 1u << 20,
            .batch_timeout_ms  = 1000,
            .batches_in_flight = 1,
            .timeout_ms        = 5000,
        };
        s = sink_otlp_new(&sc, l, "node");
    }
    CHECK(s != nullptr);
    if (s) {
        for (uint64_t off = 1; off <= 4; off++) {
            record *r = make_record(off * 10);
            CHECK(r != nullptr && sink_submit(s, r));
        }
        sink_request_flush(s);
        uint64_t failed = memstat_failed();
        memstat_fail_size(37 * sizeof(record *));
        CHECK(answer_one(listener, l, s, 413));
        memstat_fail_size(0);
        CHECK_U64(memstat_failed() - failed, 1);
        const char *m = render();
        CHECK(m && contains(m, "logagent_sink_dropped_total{sink=\"halves\",reason=\"unencodable\"} 4"));
        CHECK(m && contains(m, "logagent_sink_dropped_total{sink=\"halves\",reason=\"too_large\"} 0"));
        CHECK(sink_quiet(s));
    }
    if (s)
        sink_destroy(s);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

/* An OTLP/HTTP sink against a listener on the loopback. */
static sink *otlp_at(evloop *l, int listener, sink_compression codec)
{
    struct sockaddr_in at   = { 0 };
    socklen_t          alen = sizeof(at);
    if (getsockname(listener, (struct sockaddr *)&at, &alen) != 0)
        return nullptr;
    static char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/v1/logs", (int)ntohs(at.sin_port));
    sink_config sc = {
        .name              = "otlp",
        .type              = "otlp",
        .url               = url,
        .compression       = codec,
        .queue_records     = 64,
        .queue_bytes       = 1u << 20,
        .batch_entries     = 8,
        .batch_bytes       = 1u << 20,
        .batch_timeout_ms  = 20,
        .batches_in_flight = 1,
        .timeout_ms        = 5000,
    };
    return sink_otlp_new(&sc, l, "node");
}

/* One record through the sink `s`, on a turn of the loop that began at
 * `turn`: the request it makes is taken, kept for `kept_ms` and answered
 * with `status` and `body`. Whether the sink took the answer. The loop is
 * run without a wait, which on the stopped clock is without moving it, and
 * what has to arrive is waited for by the kernel's clock: the only time that
 * passes for the sink is the time this says. */
static uint64_t g_one_offset;

static bool one_request(int listener, evloop *l, sink *s, uint64_t turn, uint64_t kept_ms,
                        int status, const char *body)
{
    record *r = sized_record(g_src, g_one_offset += 10, 100);
    if (!r || !sink_submit(s, r))
        return false;
    sink_request_flush(s);
    int fd = -1;
    for (int i = 0; i < 400 && fd < 0; i++) {
        (void)sink_tick(s, turn);
        (void)loop_run_once(l, 0);
        struct pollfd p = { .fd = listener, .events = POLLIN };
        (void)poll(&p, 1, 5);
        fd = accept4(listener, nullptr, nullptr, SOCK_NONBLOCK);
    }
    if (fd < 0)
        return false;
    /* The whole request, so that closing the connection is no reset. */
    char   req[8192];
    size_t have = 0, want = 0;
    for (int i = 0; i < 400 && (want == 0 || have < want); i++) {
        (void)loop_run_once(l, 0);
        struct pollfd p = { .fd = fd, .events = POLLIN };
        (void)poll(&p, 1, 5);
        ssize_t n = read(fd, req + have, sizeof(req) - 1 - have);
        if (n > 0)
            have += (size_t)n;
        req[have]       = '\0';
        const char *end = strstr(req, "\r\n\r\n");
        const char *cl  = strstr(req, "Content-Length: ");
        if (end && cl)
            want = (size_t)(end + 4 - req) + strtoul(cl + 16, nullptr, 10);
    }
    mono_advance(kept_ms);
    char resp[256];
    int  len  = snprintf(resp, sizeof(resp),
                         "HTTP/1.1 %d Stub\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                         status, strlen(body), body);
    bool sent = want && have >= want && write(fd, resp, (size_t)len) == len;
    for (int i = 0; i < 400 && !sink_quiet(s); i++) {
        (void)loop_run_once(l, 0);
        if (!sink_quiet(s))
            usleep(1000);
    }
    close(fd);
    return sent && sink_quiet(s);
}

/* What the three counters of a sink's requests say. */
static bool requests_are(const char *name, unsigned requests, unsigned long long ms,
                         unsigned over_100ms)
{
    char want[3][128];
    snprintf(want[0], sizeof(want[0]), "logagent_sink_requests_total{sink=\"%s\"} %u\n", name,
             requests);
    snprintf(want[1], sizeof(want[1]), "logagent_sink_request_ms_total{sink=\"%s\"} %llu\n", name,
             ms);
    snprintf(want[2], sizeof(want[2]),
             "logagent_sink_slow_requests_total{sink=\"%s\",over=\"100ms\"} %u\n", name,
             over_100ms);
    const char *text = render();
    bool        is   = true;
    for (size_t i = 0; i < 3; i++)
        if (!contains(text, want[i])) {
            char *sp = strrchr(want[i], ' ');
            *sp      = '\0';
            const char *at = strstr(text, want[i]);
            fprintf(stderr, "       %s: %.*s, want %s", want[i],
                    at ? (int)strcspn(at + strlen(want[i]) + 1, "\n") : 7,
                    at ? at + strlen(want[i]) + 1 : "nothing", sp + 1);
            is = false;
        }
    return is;
}

/* A request's time is the destination's: from when the request leaves to
 * when its answer is read. The time a sink is ticked at is the loop's, taken
 * at the top of a turn, before the turn read and parsed what the files held
 * and before this sink encoded its batch: counted from there, a request is
 * charged the agent's own work, and a destination that answers at once is a
 * slow one on exactly the agent that is busy. Each of the three sinks that
 * can be reached without a credential, on a turn that took 150 ms before it
 * came to the sink; and after it a request the destination did keep. */
static void test_a_requests_time_starts_when_it_leaves(void)
{
    static const struct {
        const char *name;
        int         status;
        const char *body;
    } SINKS[] = {
        { "loki", 204, "" },
        { "es", 200, "{\"errors\":false}" },
        { "otlp", 200, "" },
    };
    for (size_t k = 0; k < _Countof(SINKS); k++) {
        setup();
        g_one_offset     = 0;
        evloop *l        = loop_new();
        int     listener = listen_loopback();
        sink   *s        = nullptr;
        if (l && listener >= 0)
            s = k == 0   ? loki_at(l, listener, 8, 1, 20)
                : k == 1 ? es_at(l, listener, SINK_COMPRESS_NONE)
                         : otlp_at(l, listener, SINK_COMPRESS_NONE);
        CHECK(s != nullptr);
        if (s) {
            uint64_t turn = now_mono_ms();
            mono_advance(150); /* the turn's reading and parsing */
            CHECK(one_request(listener, l, s, turn, 0, SINKS[k].status, SINKS[k].body));
            CHECK(requests_are(SINKS[k].name, 1, 0, 0));

            turn = now_mono_ms();
            CHECK(one_request(listener, l, s, turn, 250, SINKS[k].status, SINKS[k].body));
            CHECK(requests_are(SINKS[k].name, 2, 250, 1));
        }
        if (s)
            sink_destroy(s);
        if (listener >= 0)
            close(listener);
        if (l)
            loop_free(l);
        teardown();
    }
}

/* A request that could not be started is no request that ended: nothing was
 * sent, and no time passed for a destination to be charged with. A header
 * value that would end its line is what the client refuses to send; the
 * failure is counted as the local one it is, and that is all. */
static void test_a_request_never_sent_has_not_ended(void)
{
    for (int k = 0; k < 2; k++) {
        setup();
        evloop *l        = loop_new();
        int     listener = listen_loopback();
        sink   *s        = nullptr;
        if (l && listener >= 0) {
            struct sockaddr_in at   = { 0 };
            socklen_t          alen = sizeof(at);
            CHECK(getsockname(listener, (struct sockaddr *)&at, &alen) == 0);
            char url[64];
            snprintf(url, sizeof(url), "http://127.0.0.1:%d/x", (int)ntohs(at.sin_port));
            sink_config sc = {
                .name              = k == 0 ? "loki" : "otlp",
                .type              = k == 0 ? "loki" : "otlp",
                .url               = url,
                .labels            = SINK_LABEL_NAMESPACE,
                .queue_records     = 64,
                .queue_bytes       = 1u << 20,
                .batch_entries     = 8,
                .batch_bytes       = 1u << 20,
                .batch_timeout_ms  = 20,
                .batches_in_flight = 1,
                .max_push_bytes    = 1u << 20,
                .timeout_ms        = 5000,
            };
            if (k == 0) {
                sc.tenant = "one\ntwo";
            } else {
                sc.headers[0]   = (sink_kv){ "x-scope", "one\ntwo" };
                sc.header_count = 1;
            }
            s = k == 0 ? sink_loki_new(&sc, l, "node") : sink_otlp_new(&sc, l, "node");
        }
        CHECK(s != nullptr);
        if (s) {
            const char *name = k == 0 ? "loki" : "otlp";
            record     *r    = sized_record(g_src, 10, 100);
            CHECK(r != nullptr && sink_submit(s, r));
            sink_request_flush(s);
            const uint64_t turn = now_mono_ms();
            mono_advance(150);
            for (int i = 0; i < 10 && !sink_retrying(s); i++) {
                (void)sink_tick(s, turn);
                (void)loop_run_once(l, 0);
            }
            CHECK(sink_retrying(s));
            char line[128];
            snprintf(line, sizeof(line),
                     "logagent_sink_errors_total{sink=\"%s\",kind=\"local\"} 1\n", name);
            CHECK(contains(render(), line));
            CHECK(requests_are(name, 0, 0, 0));
        }
        if (s)
            sink_destroy(s);
        if (listener >= 0)
            close(listener);
        if (l)
            loop_free(l);
        teardown();
    }
}

/* What a sink has settled, by its own count: sent, or dropped for a reason. */
static uint64_t settled(const sink *s)
{
    uint64_t n = metric_get(s->m.sent);
    for (int r = 0; r < SINK_DROP_REASONS; r++)
        n += metric_get(s->m.dropped[r]);
    return n;
}

typedef struct {
    int    fd;
    size_t have;
    bool   answered;
    char   req[65536];
} peer;

/* What a request is answered with. A scenario is a list of them, the n-th
 * for the n-th request and the last for every one after. */
typedef struct {
    int         status;
    const char *body;
} answer;

/* Reads what a peer has sent; answers once the request is whole -- its
 * head, and the body its Content-Length says -- and then waits for the
 * close. False once the peer is done with. */
static bool serve(peer *p, const answer *with, size_t answers, size_t *served)
{
    for (;;) {
        ssize_t n = read(p->fd, p->req + p->have, sizeof(p->req) - 1 - p->have);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK))
            return false;
        if (n < 0)
            break;
        p->have += (size_t)n;
        if (p->have == sizeof(p->req) - 1)
            p->have = 0; /* a body past the buffer: only its length matters */
    }
    p->req[p->have] = '\0';
    const char *end = strstr(p->req, "\r\n\r\n");
    const char *cl  = strstr(p->req, "Content-Length: ");
    if (p->answered || !end || (cl && p->have < (size_t)(end + 4 - p->req) +
                                                    strtoul(cl + 16, nullptr, 10)))
        return true;
    const answer *a = &with[*served < answers ? *served : answers - 1];
    char          resp[512];
    int           len =
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 %d Stub\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                 a->status, strlen(a->body), a->body);
    p->answered = true;
    (*served)++;
    return write(p->fd, resp, (size_t)len) == len;
}

/* Drives a sink until it has settled `want` records and is quiet, answering
 * the requests it makes as `with` says and checking it after every step, or
 * until `ms` have passed. */
static bool drive(sink *s, evloop *l, int listener, const answer *with, size_t answers,
                  uint64_t want, uint64_t ms, char *why, size_t why_len)
{
    static peer peers[4];
    size_t      served = 0;
    for (int i = 0; i < 4; i++)
        peers[i].fd = -1;
    uint64_t end  = now_mono_ms() + ms;
    bool     done = false;
    while (!done && now_mono_ms() < end) {
        (void)sink_tick(s, now_mono_ms());
        (void)loop_run_once(l, 1);
        if (!sink_check(s, why, why_len))
            break;
        int fd = accept4(listener, nullptr, nullptr, SOCK_NONBLOCK);
        for (int i = 0; fd >= 0 && i < 4; i++) {
            if (peers[i].fd < 0) {
                peers[i] = (peer){ .fd = fd };
                fd       = -1;
            }
        }
        if (fd >= 0)
            close(fd);
        bool open = false;
        for (int i = 0; i < 4; i++) {
            if (peers[i].fd >= 0 && !serve(&peers[i], with, answers, &served)) {
                close(peers[i].fd);
                peers[i].fd = -1;
            }
            open = open || peers[i].fd >= 0;
        }
        done = settled(s) == want && sink_quiet(s) && !open;
    }
    for (int i = 0; i < 4; i++)
        if (peers[i].fd >= 0)
            close(peers[i].fd);
    if (!done && !why[0])
        snprintf(why, why_len, "%llu of %llu record(s) settled after %llu ms%s",
                 (unsigned long long)settled(s), (unsigned long long)want,
                 (unsigned long long)ms, sink_retrying(s) ? ", retrying" : "");
    return done;
}

/* A batch delivered with each allocation the sink makes for it made to fail
 * in turn: the first, then the second, and so on until one the delivery
 * does not get to. Whatever fails, the sink stays consistent after every
 * step, and every record ends sent -- the try again after a failure that
 * can be tried again -- or counted as dropped, and none leaks. */
static void fail_each_allocation(const char *what, sink *(*make)(evloop *, int),
                                 const answer *with, size_t answers)
{
    if (!memstat_can_fail())
        return;

    /* Made, first: a sink that cannot be made frees what it had. */
    uint64_t k = 1;
    for (; k < 5000; k++) {
        setup();
        evloop *l        = loop_new();
        int     listener = listen_loopback();
        CHECK(l != nullptr && listener >= 0);
        uint64_t before = memstat_failed();
        memstat_fail_nth(k);
        sink *s = l && listener >= 0 ? make(l, listener) : nullptr;
        memstat_fail_nth(0);
        bool fired = memstat_failed() != before;
        if (s)
            sink_destroy(s);
        if (listener >= 0)
            close(listener);
        if (l)
            loop_free(l);
        teardown();
#if defined(TEST_LSAN)
        test_checks++;
        if (__lsan_do_recoverable_leak_check())
            test_failf(__FILE__, __LINE__, "%s made, allocation %llu failing: a leak", what,
                       (unsigned long long)k);
#endif
        if (!fired)
            break;
    }
    uint64_t making = k - 1;

    for (k = 1; k < 5000; k++) {
        setup();
        evloop *l        = loop_new();
        int     listener = listen_loopback();
        sink   *s        = l && listener >= 0 ? make(l, listener) : nullptr;
        source *other    = source_new("/var/log/pods/web_web-0_uid2/web/0.log", 1, 2, 64);
        bool    made     = s != nullptr && other != nullptr;
        for (uint64_t i = 1; made && i <= 6; i++) {
            record *r = sized_record(i % 2 ? g_src : other, i * 10, 300 * i);
            made      = r != nullptr && sink_submit(s, r);
        }
        CHECK(made);
        bool fired = false;
        if (made) {
            uint64_t before = memstat_failed();
            char     why[256] = "";
            /* The window every sink writes its requests into is the
             * process's, and made by whichever needs it first; freed, it is
             * made in this pass too. */
            (void)gzip_rest(gzip_shared());
            memstat_fail_nth(k);
            sink_request_flush(s);
            bool ok = drive(s, l, listener, with, answers, 6, 4000, why, sizeof(why));
            memstat_fail_nth(0);
            fired = memstat_failed() != before;
            test_checks++;
            if (!ok)
                test_failf(__FILE__, __LINE__, "%s, allocation %llu failing: %s", what,
                           (unsigned long long)k, why);
        }
        if (s)
            sink_destroy(s);
        if (other)
            source_release(other);
        if (listener >= 0)
            close(listener);
        if (l)
            loop_free(l);
        teardown();
#if defined(TEST_LSAN)
        test_checks++;
        if (__lsan_do_recoverable_leak_check())
            test_failf(__FILE__, __LINE__, "%s, allocation %llu failing: a leak", what,
                       (unsigned long long)k);
#endif
        if (!fired || !made)
            break;
    }
    fprintf(stderr, "       %s: %llu allocation(s) made to fail in the making, %llu after\n",
            what, (unsigned long long)making, (unsigned long long)(k - 1));
}

static sink *loki_one(evloop *l, int listener)
{
    return loki_at(l, listener, 8, 1, 20);
}

static sink *otlp_gzip(evloop *l, int listener)
{
    return otlp_at(l, listener, SINK_COMPRESS_GZIP);
}

static sink *otlp_lz4(evloop *l, int listener)
{
    return otlp_at(l, listener, SINK_COMPRESS_LZ4);
}

static sink *es_gzip(evloop *l, int listener)
{
    return es_at(l, listener, SINK_COMPRESS_GZIP);
}

static void test_loki_fails_each_allocation(void)
{
    static const answer ok[]  = { { 204, "" } };
    static const answer cut[] = {
        { 413, "grpc: received message larger than max (9000 vs. 8000)" },
        { 204, "" },
    };
    fail_each_allocation("loki", loki_one, ok, 1);
    fail_each_allocation("loki cut", loki_one, cut, 2);
}

static void test_otlp_fails_each_allocation(void)
{
    static const answer ok[]     = { { 200, "" } };
    static const answer halved[] = { { 413, "" }, { 200, "" } };
    fail_each_allocation("otlp gzip", otlp_gzip, ok, 1);
    fail_each_allocation("otlp lz4", otlp_lz4, ok, 1);
    fail_each_allocation("otlp halved", otlp_gzip, halved, 2);
}

static void test_es_fails_each_allocation(void)
{
    static const answer ok[]     = { { 200, "{\"errors\":false}" } };
    static const answer halved[] = { { 413, "" }, { 200, "{\"errors\":false}" } };
    fail_each_allocation("es gzip", es_gzip, ok, 1);
    fail_each_allocation("es halved", es_gzip, halved, 2);
}

/* A record made with its keys said to be plain says so, and one made without
 * does not. The fields come back as they went in either way. */
static void test_a_record_keeps_its_plain_mark(void)
{
    setup();
    const log_field in[] = {
        { .key = "thread", .key_len = 6, .val = "main", .val_len = 4 },
        { .key = "logger", .key_len = 6, .val = "c.e.App", .val_len = 7 },
        { .key = "a.b", .key_len = 3, .val = "x", .val_len = 1 },
    };
    for (uint32_t count = 2; count <= 3; count++) {
        uint64_t seq;
        CHECK(source_track(g_src, count, &seq));
        record_spec spec = { .src = g_src, .seq = seq, .ts_ns = 1, .msg = "x", .msg_len = 1,
                             .fields = in, .field_count = count, .keys_plain = count == 2 };
        record     *r    = record_new(&spec);
        CHECK(r != nullptr);
        if (!r)
            continue;
        CHECK(r->keys_plain == (count == 2));
        record_field_iter it;
        log_field         f;
        size_t            n = 0;
        for (record_fields_begin(r, &it); record_field_next(&it, &f); n++) {
            CHECK(n < count);
            if (n >= count)
                break;
            CHECK_U64(f.key_len, in[n].key_len);
            CHECK(memcmp(f.key, in[n].key, f.key_len) == 0);
            CHECK_U64(f.val_len, in[n].val_len);
            CHECK(memcmp(f.val, in[n].val, f.val_len) == 0);
        }
        CHECK_U64(n, count);
        record_abandon(r);
    }
    teardown();
}

/* Two sinks of one name, as a reload leaves them: the one taken out of
 * service with room for `from_cap`, the one that took its place with
 * `to_cap`. */
static void two_of_a_name(sink *from, sink *to, uint32_t from_cap, uint32_t to_cap)
{
    memset(from, 0, sizeof(*from));
    memset(to, 0, sizeof(*to));
    CHECK(sink_init(from, "l", &inert, from_cap, 1u << 20));
    CHECK(sink_init(to, "l", &inert, to_cap, 1u << 20));
}

/* A sink a reload replaced hands the new one its queue, oldest first and as
 * far as the new one has room. What does not fit stays with the old one,
 * which delivers it under the old settings; and nothing is counted twice:
 * it was submitted under the name once. */
static void test_a_queue_is_passed_as_far_as_there_is_room(void)
{
    setup();
    sink from, to;
    two_of_a_name(&from, &to, 16, 4);
    uint32_t room = rqueue_room(&to.q);
    CHECK(room >= 1 && room < 15);

    record *r[16] = { nullptr };
    for (uint32_t i = 0; i < room + 2; i++) {
        r[i] = make_record(10 * (i + 1));
        CHECK(r[i] != nullptr && sink_submit(&from, r[i]));
    }
    CHECK_U64(sink_pass_queue(&from, &to), room);
    CHECK_U64(rqueue_len(&to.q), room);
    CHECK(rqueue_peek(&to.q) == r[0]);
    CHECK_U64(rqueue_len(&from.q), 2);
    CHECK(rqueue_peek(&from.q) == r[room]);
    /* Passing again moves nothing: the new one is full. */
    CHECK_U64(sink_pass_queue(&from, &to), 0);

    const char *text = render();
    CHECK(contains(text, "logagent_sink_submitted_total{sink=\"l\",level=\"unknown\"} "));
    char want[128];
    snprintf(want, sizeof(want),
             "logagent_sink_submitted_total{sink=\"l\",level=\"unknown\"} %u\n", room + 2);
    CHECK(contains(text, want));

    sink_destroy(&from);
    sink_destroy(&to);
    CHECK_U64(g_src->safe_offset, 0);
    teardown();
}

/* What a sink that is taken down does with what it holds, in flight or
 * queued: handed to the sink of its name while that has room; past that,
 * settled -- counted as dropped for "removed" -- when it is let go of, so the
 * file's position moves on once the handed ones are delivered too; and with
 * nowhere to go and no letting go -- at shutdown -- abandoned: not settled,
 * and read again by the next start. */
static void test_put_down_hands_then_settles_or_abandons(void)
{
    setup();
    sink from, to;
    two_of_a_name(&from, &to, 16, 4);
    uint32_t room = rqueue_room(&to.q);

    record *r[16] = { nullptr };
    uint32_t n    = room + 2;
    for (uint32_t i = 0; i < n; i++) {
        r[i] = make_record(10 * (i + 1));
        CHECK(r[i] != nullptr);
    }
    from.leaving.to     = &to;
    from.leaving.settle = true;
    sink_put_down(&from, r, n, "in flight");
    CHECK_U64(rqueue_len(&to.q), room);
    CHECK(rqueue_peek(&to.q) == r[0]);
    /* Two settled, behind the handed ones: the position waits for those. */
    CHECK_U64(g_src->safe_offset, 0);
    const char *text = render();
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"l\",reason=\"removed\"} 2\n"));
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"l\",reason=\"shutdown\"} 0\n"));

    /* The new sink delivers what it was handed, and the position moves past
     * all of them. */
    for (record *x = rqueue_pop(&to.q); x; x = rqueue_pop(&to.q))
        record_release(x);
    CHECK_U64(g_src->safe_offset, 10ull * n);
    CHECK_U64(source_inflight(g_src), 0);

    /* Queued ones go the same way when the sink is torn down. */
    record *q[3];
    for (unsigned i = 0; i < 3; i++) {
        q[i] = make_record(10ull * (n + 1 + i));
        CHECK(q[i] != nullptr && sink_submit(&from, q[i]));
    }
    sink_destroy(&from);
    CHECK_U64(rqueue_len(&to.q), 3 < room ? 3 : room);
    text = render();
    char want[128];
    snprintf(want, sizeof(want),
             "logagent_sink_dropped_total{sink=\"l\",reason=\"removed\"} %u\n",
             2 + (3 > room ? 3 - room : 0));
    CHECK(contains(text, want));
    for (record *x = rqueue_pop(&to.q); x; x = rqueue_pop(&to.q))
        record_release(x);
    CHECK_U64(g_src->safe_offset, 10ull * (n + 3));

    /* At shutdown nothing is handed or settled: abandoned, the position
     * stays where it was and the next start reads them again. */
    record *last = make_record(10ull * (n + 4));
    CHECK(last != nullptr && sink_submit(&to, last));
    sink_destroy(&to);
    CHECK_U64(g_src->safe_offset, 10ull * (n + 3));
    text = render();
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"l\",reason=\"shutdown\"} 1\n"));
    teardown();
}

/* A sink with a batch in flight: what a destination sink holds outside its
 * queue. */
static record  *g_flight[4];
static uint32_t g_flight_n;

static void flight_put_down(sink *s)
{
    sink_put_down(s, g_flight, g_flight_n, "in flight");
    g_flight_n = 0;
}

static const sink_vtable in_flight = { .type = "inert", .put_down = flight_put_down };

/* Taken down, a sink hands the one that took its place what it has in
 * flight before what it has queued: the batch was read first. Handed the
 * queue first, the new sink sent the newer lines ahead of the older, and
 * when it was short of room it was the older it had none for. */
static void test_put_down_hands_what_is_in_flight_first(void)
{
    setup();
    sink from, to;
    two_of_a_name(&from, &to, 16, 16);
    from.vt     = &in_flight;
    g_flight[0] = make_record(10);
    g_flight[1] = make_record(20);
    g_flight_n  = 2;
    record *queued = make_record(30);
    CHECK(g_flight[0] && g_flight[1] && queued && sink_submit(&from, queued));

    from.leaving.to     = &to;
    from.leaving.settle = true;
    record *f0 = g_flight[0], *f1 = g_flight[1];
    sink_destroy(&from);
    CHECK_U64(rqueue_len(&to.q), 3);
    record *got[3];
    for (unsigned i = 0; i < 3; i++)
        got[i] = rqueue_pop(&to.q);
    CHECK(got[0] == f0);
    CHECK(got[1] == f1);
    CHECK(got[2] == queued);
    for (unsigned i = 0; i < 3; i++)
        if (got[i])
            record_release(got[i]);
    CHECK_U64(g_src->safe_offset, 30);
    sink_destroy(&to);
    teardown();
}

/* Taken down with nothing to hand to: what is in flight is abandoned as what
 * is queued is, and counted with it -- not only said in a log line, with the
 * counter showing the queue alone. Neither is acknowledged; the next start
 * reads them again. */
static void test_in_flight_at_teardown_counts_as_shutdown(void)
{
    setup();
    sink s;
    memset(&s, 0, sizeof(s));
    CHECK(sink_init(&s, "l", &in_flight, 16, 1u << 20));
    g_flight[0] = make_record(10);
    g_flight[1] = make_record(20);
    g_flight_n  = 2;
    record *queued = make_record(30);
    CHECK(g_flight[0] && g_flight[1] && queued && sink_submit(&s, queued));
    sink_destroy(&s);
    CHECK_U64(g_src->safe_offset, 0);
    CHECK(contains(render(), "logagent_sink_dropped_total{sink=\"l\",reason=\"shutdown\"} 3\n"));
    teardown();
}

void suite_sink(void)
{
    test_run("sink/teardown-does-not-acknowledge", test_teardown_does_not_acknowledge);
    test_run("sink/a-failed-write-takes-what-was-buffered-with-it",
             test_a_failed_write_takes_what_was_buffered_with_it);
    test_run("sink/the-largest-configuration-fits-one-loop",
             test_the_largest_configuration_fits_one_loop);
    test_run("sink/a-record-keeps-its-plain-mark", test_a_record_keeps_its_plain_mark);
    test_run("sink/the-wait-is-counted-under-its-cause", test_the_wait_is_counted_under_its_cause);
    test_run("sink/a-full-queue-is-counted", test_a_full_queue_is_counted);
    test_run("sink/a-name-waits-once-while-its-old-sink-retires",
             test_a_name_waits_once_while_its_old_sink_retires);
    test_run("sink/a-requests-time-starts-when-it-leaves",
             test_a_requests_time_starts_when_it_leaves);
    test_run("sink/a-request-never-sent-has-not-ended", test_a_request_never_sent_has_not_ended);
    test_run("sink/loki-streams-hold-what-a-prefix-left", test_loki_streams_hold_what_a_prefix_left);
    test_run("sink/loki-counts-pod-fields-in-a-push", test_loki_counts_pod_fields_in_a_push);
    test_run("sink/loki-cuts-a-push-that-outgrew-its-estimate",
             test_loki_cuts_a_push_that_outgrew_its_estimate);
    test_run("sink/loki-lane-adopts-the-named-limit", test_loki_lane_adopts_the_named_limit);
    test_run("sink/loki-pushes-a-tenant-at-a-time", test_loki_pushes_a_tenant_at_a_time);
    test_run("sink/loki-tenants-what-comes-behind-waits",
             test_loki_tenants_what_comes_behind_waits);
    test_run("sink/loki-tenants-survive-a-cut", test_loki_tenants_survive_a_cut);
    test_run("sink/loki-tenants-share-no-stream", test_loki_tenants_share_no_stream);
    test_run("sink/loki-more-tenants-than-a-batch-holds",
             test_loki_more_tenants_than_a_batch_holds);
    test_run("sink/es-ceiling-only-comes-down", test_es_ceiling_only_comes_down);
    test_run("sink/ceiling-climbs-back", test_ceiling_climbs_back);
    test_run("sink/otlp-batch-not-halved-for-want-of-memory",
             test_otlp_batch_not_halved_for_want_of_memory);
    test_run("sink/loki-fails-each-allocation", test_loki_fails_each_allocation);
    test_run("sink/otlp-fails-each-allocation", test_otlp_fails_each_allocation);
    test_run("sink/es-fails-each-allocation", test_es_fails_each_allocation);
    test_run("sink/teardown-does-not-acknowledge-what-was-set-aside",
             test_teardown_does_not_acknowledge_what_was_set_aside);
    test_run("sink/every-reason-exposed-from-the-start", test_every_reason_is_exposed_from_the_start);
    test_run("sink/a-failure-is-counted-under-its-kind", test_a_failure_is_counted_under_its_kind);
    test_run("sink/an-outcome-has-one-kind", test_an_outcome_has_one_kind);
    test_run("sink/refusals-are-said-once-a-minute", test_refusals_are_said_once_a_minute);
    test_run("sink/drop-counted-under-its-reason", test_a_drop_is_counted_under_its_reason);
    test_run("sink/reasons-are-per-sink", test_reasons_are_per_sink);
    test_run("sink/teardown-counts-shutdown", test_records_queued_at_teardown_count_as_shutdown);
    test_run("sink/in-flight-at-teardown-counts-as-shutdown",
             test_in_flight_at_teardown_counts_as_shutdown);
    test_run("sink/a-queue-is-passed-as-far-as-there-is-room",
             test_a_queue_is_passed_as_far_as_there_is_room);
    test_run("sink/put-down-hands-then-settles-or-abandons",
             test_put_down_hands_then_settles_or_abandons);
    test_run("sink/put-down-hands-what-is-in-flight-first",
             test_put_down_hands_what_is_in_flight_first);
    test_run("sink/rest-counted-from-the-first-empty-tick",
             test_rest_is_counted_from_the_first_empty_tick);
    buf_free(&g_rendered);
}
