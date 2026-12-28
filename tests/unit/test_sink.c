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
#include "gcemeta.h"
#include "grpc.h"
#include "http.h"
#include "log.h"
#include "loop.h"
#include "memstat.h"
#include "metrics.h"
#include "proto.h"
#include "record.h"
#include "route.h"
#include "sink.h"
#include "source.h"
#include "suites.h"
#include "test.h"
#include "text.h"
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

static void test_a_failed_write_takes_what_was_buffered_with_it(void)
{
#ifdef __linux__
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

static void test_every_reason_is_exposed_from_the_start(void)
{
    setup();
    sink s;
    memset(&s, 0, sizeof s);
    CHECK(sink_init(&s, "loki", &inert, 8, 1u << 20));

    const char *text = render();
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
    CHECK(!contains(text, "logagent_sink_dropped_total{sink=\"loki\"}"));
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
    sink_failed(&s, SINK_ERR_KINDS);
    attempt_of(&s, 250);
    attempt_of(&s, 30);
    (void)sink_attempt_started(&s);
    sink_attempt_done(&s, now_mono_ms() - 10);

    text = render();
    CHECK(contains(text, "logagent_sink_errors_total{sink=\"es\",kind=\"throttled\"} 2\n"));
    CHECK(contains(text, "logagent_sink_errors_total{sink=\"es\",kind=\"tls\"} 1\n"));
    CHECK(contains(text, "logagent_sink_errors_total{sink=\"es\",kind=\"local\"} 1\n"));
    CHECK(contains(text, "logagent_sink_errors_total{sink=\"es\",kind=\"server\"} 0\n"));
    CHECK(contains(text, "logagent_sink_requests_total{sink=\"es\"} 3\n"));
    CHECK(contains(text, "logagent_sink_request_ms_total{sink=\"es\"} 280\n"));
    CHECK(contains(text, "logagent_sink_slow_requests_total{sink=\"es\",over=\"100ms\"} 1\n"));
    CHECK(contains(text, "logagent_sink_slow_requests_total{sink=\"es\",over=\"1s\"} 0\n"));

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

static void test_an_outcome_has_one_kind(void)
{
    CHECK(sink_error_of_net(NET_FAIL_RESOLVE) == SINK_ERR_RESOLVE);
    CHECK(sink_error_of_net(NET_FAIL_CONNECT) == SINK_ERR_CONNECT);
    CHECK(sink_error_of_net(NET_FAIL_TLS) == SINK_ERR_TLS);
    CHECK(sink_error_of_net(NET_FAIL_TIMEOUT) == SINK_ERR_TIMEOUT);
    CHECK(sink_error_of_net(NET_FAIL_CONNECTION) == SINK_ERR_CONNECTION);
    CHECK(sink_error_of_net(NET_FAIL_ANSWER) == SINK_ERR_ANSWER);
    CHECK(sink_error_of_net(NET_FAIL_LOCAL) == SINK_ERR_LOCAL);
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
    CHECK(sink_error_of_grpc(6) == SINK_ERR_REJECTED);
    CHECK(sink_error_of_grpc(99) == SINK_ERR_REJECTED);
    CHECK(sink_error_of_grpc(GRPC_OK) == SINK_ERR_ANSWER);
}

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

    sink_refused(&s, 61000, 10, "sink %s: refused %d", s.name, 3);
    CHECK_U64(s.refused.pushes, 0);
    CHECK_U64(s.refused.said_ms, 61000);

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

    sink_stirred(&s);
    CHECK_U64(sink_rest_left(&s, 90000), SINK_REST_RELEASE_MS);
    CHECK_U64(sink_rest_left(&s, 90000 + SINK_REST_RELEASE_MS), 0);

    sink_destroy(&s);
    teardown();
}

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

static bool answer_with(int listener, evloop *l, sink *s, int status, const char *body);

static size_t g_request_len;

static bool answer_one(int listener, evloop *l, sink *s, int status)
{
    return answer_with(listener, l, s, status, "");
}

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

enum { G_PROJECT, G_CLUSTER, G_LOCATION, G_INSTANCE, G_ZONE, G_TOKEN, G_ASKS };
static constexpr unsigned G_NAMES = 1u << G_CLUSTER | 1u << G_LOCATION;

typedef struct {
    int      listener;
    evloop  *loop;
    sink    *s;
    gcemeta *meta;
    unsigned fails;
    unsigned times;
    int      status;
    unsigned asked[G_ASKS];
    unsigned writes;
    char     written[8192];
} google;

static void google_opens(google *g, char *at, size_t cap)
{
    struct sockaddr_in in   = { .sin_family = AF_INET };
    socklen_t          alen = sizeof(in);
    in.sin_addr.s_addr      = htonl(INADDR_LOOPBACK);
    g->loop                 = loop_new();
    g->listener             = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(g->loop != nullptr && g->listener >= 0);
    CHECK(bind(g->listener, (struct sockaddr *)&in, sizeof(in)) == 0 &&
          listen(g->listener, 8) == 0 &&
          getsockname(g->listener, (struct sockaddr *)&in, &alen) == 0);
    snprintf(at, cap, "127.0.0.1:%d", (int)ntohs(in.sin_port));
}

static void google_closes(google *g)
{
    close(g->listener);
    if (g->loop)
        loop_free(g->loop);
}

static int google_says(google *g, const char *req, const char **body)
{
    static const struct {
        const char *path;
        const char *value;
    } KNOWS[G_ASKS] = {
        [G_PROJECT]  = { "/project/project-id ", "p-1" },
        [G_CLUSTER]  = { "/attributes/cluster-name ", "cluster-1" },
        [G_LOCATION] = { "/attributes/cluster-location ", "europe-west3" },
        [G_INSTANCE] = { "/instance/name ", "node-1" },
        [G_ZONE]     = { "/instance/zone ", "projects/1/zones/europe-west3-c" },
        [G_TOKEN]    = { "/default/token ", "{\"access_token\":\"t-1\",\"expires_in\":3600}" },
    };
    for (unsigned i = 0; i < G_ASKS; i++) {
        if (!strstr(req, KNOWS[i].path))
            continue;
        bool fails = g->fails >> i & 1u && g->asked[i] < g->times;
        g->asked[i]++;
        *body = fails ? "" : KNOWS[i].value;
        return fails ? g->status : 200;
    }
    g->writes++;
    snprintf(g->written, sizeof(g->written), "%s", req);
    *body = "{}";
    return 200;
}

static bool google_answers(google *g)
{
    struct pollfd p = { .fd = g->listener, .events = POLLIN };
    (void)loop_run_once(g->loop, 0);
    if (g->s)
        (void)sink_tick(g->s, now_mono_ms());
    else
        (void)gcemeta_tick(g->meta, now_mono_ms());
    if (poll(&p, 1, 1) != 1 || (p.fd = accept(g->listener, nullptr, nullptr)) < 0)
        return false;

    static char req[8192];
    size_t      have = 0, want = SIZE_MAX;
    for (int i = 0; i < 2000 && have < want; i++) {
        (void)loop_run_once(g->loop, 0);
        ssize_t n = poll(&p, 1, 1) == 1 ? read(p.fd, req + have, sizeof(req) - 1 - have) : 0;
        have += n > 0 ? (size_t)n : 0;
        req[have]        = '\0';
        const char *body = strstr(req, "\r\n\r\n");
        const char *len  = strstr(req, "Content-Length: ");
        if (body)
            want = (size_t)(body + 4 - req) + (len ? strtoul(len + 16, nullptr, 10) : 0);
    }
    CHECK(have == want);

    const char *body   = "";
    int         status = google_says(g, req, &body);
    char        resp[512];
    int         len = snprintf(resp, sizeof(resp),
                               "HTTP/1.1 %d so\r\nContent-Length: %zu\r\n"
                               "Connection: close\r\n\r\n%s",
                               status, strlen(body), body);
    CHECK(!status || write(p.fd, resp, (size_t)len) == len);
    close(p.fd);
    return true;
}

static void google_for(google *g, uint64_t ms)
{
    for (uint64_t end = now_mono_ms() + ms; now_mono_ms() < end; mono_advance(100))
        while (google_answers(g)) {}
}

static void names_are_asked_for_once_a_minute(google *g)
{
    static const struct {
        unsigned fails;
        int      status;
    } MINUTES[] = { { G_NAMES, 404 }, { G_NAMES, 500 }, { G_NAMES, 0 }, { 1u << G_CLUSTER, 404 } };
    for (size_t i = 0; i < _Countof(MINUTES); i++) {
        unsigned cluster = g->asked[G_CLUSTER], location = g->asked[G_LOCATION];
        uint64_t warned = log_said_count(LOG_WARN);
        g->fails        = MINUTES[i].fails;
        g->status       = MINUTES[i].status;
        mono_advance(60000);
        google_for(g, 5000);
        CHECK_U64(g->asked[G_CLUSTER], cluster + 1);
        CHECK_U64(g->asked[G_LOCATION], location + 1);
        CHECK_U64(log_said_count(LOG_WARN), warned);
    }
}

static void test_cloud_logging_asks_again_for_a_missing_name(void)
{
#define LABELS(location, cluster)                                                                  \
    "\"location\":\"" location "\",\"cluster_name\":\"" cluster "\""
    static const char NAMED[]   = LABELS("europe-west3", "cluster-1");
    static const char UNNAMED[] = LABELS("europe-west3-c", "");
    static const char GIVEN[]   = LABELS("here", "mine");
#undef LABELS
    enum { ALWAYS = 1000 };
    static const struct {
        const char *what;
        unsigned    fails;
        unsigned    times;
        int         status;
        bool        given;
        bool        hurried;
        unsigned    within_ms;
        const char *first;
        unsigned    at;
        unsigned    asked;
    } RUNS[] = {
        { "nothing", 0, 0, 0, false, false, 1500, NAMED, G_CLUSTER, 1 },
        { "names once", G_NAMES, 1, 404, false, false, 3000, NAMED, G_CLUSTER, 2 },
        { "names", G_NAMES, ALWAYS, 404, false, false, 6500, UNNAMED, G_CLUSTER, 4 },
        { "names at a stop", G_NAMES, ALWAYS, 404, false, true, 1500, UNNAMED, G_CLUSTER, 1 },
        { "names given here", G_NAMES, ALWAYS, 404, true, false, 1500, GIVEN, G_CLUSTER, 0 },
        { "names, says 500", G_NAMES, ALWAYS, 500, false, false, 20000, nullptr, G_CLUSTER, 6 },
        { "names, hangs up", G_NAMES, ALWAYS, 0, false, false, 20000, nullptr, G_CLUSTER, 6 },
        { "instance", 1u << G_INSTANCE, ALWAYS, 404, false, false, 20000, nullptr, G_INSTANCE, 6 },
        { "token", 1u << G_TOKEN, ALWAYS, 404, false, false, 20000, nullptr, G_TOKEN, 6 },
    };
    for (size_t i = 0; i < _Countof(RUNS); i++) {
        setup();
        google g = { .fails = RUNS[i].fails, .times = RUNS[i].times, .status = RUNS[i].status };
        char   url[96], metadata[64];
        google_opens(&g, metadata, sizeof(metadata));
        snprintf(url, sizeof(url), "http://%s/v2/entries:write", metadata);

        sink_config sc = {
            .name              = "gcp",
            .type              = "cloud_logging",
            .url               = url,
            .metadata_endpoint = metadata,
            .cluster           = RUNS[i].given ? "mine" : nullptr,
            .location          = RUNS[i].given ? "here" : nullptr,
            .queue_records     = 64,
            .queue_bytes       = 1u << 20,
            .batch_entries     = 1,
            .batch_bytes       = 1u << 20,
            .batch_timeout_ms  = 100,
            .batches_in_flight = 1,
            .timeout_ms        = 5000,
        };
        g.s = g.loop ? sink_gcp_new(&sc, g.loop, "node") : nullptr;
        CHECK(g.s != nullptr);
        if (g.s) {
            uint64_t warned = log_said_count(LOG_WARN);
            CHECK(sink_submit(g.s, make_record(10)));
            if (RUNS[i].hurried)
                sink_hurry(g.s);
            google_for(&g, RUNS[i].within_ms);
            if (g.asked[RUNS[i].at] != RUNS[i].asked)
                test_failf(__FILE__, __LINE__, "lacking %s: asked %u time(s), want %u",
                           RUNS[i].what, g.asked[RUNS[i].at], RUNS[i].asked);
            CHECK(RUNS[i].fails || log_said_count(LOG_WARN) == warned + 1);
            CHECK_U64(g.writes, RUNS[i].first != nullptr);
            if (RUNS[i].first && !strstr(g.written, RUNS[i].first))
                test_failf(__FILE__, __LINE__, "lacking %s: the first entry has no %s",
                           RUNS[i].what, RUNS[i].first);
            if (RUNS[i].first == UNNAMED)
                names_are_asked_for_once_a_minute(&g);

            g.fails = 0;
            mono_advance(60000);
            google_for(&g, 1000);
            CHECK(sink_submit(g.s, make_record(20)));
            google_for(&g, 1000);
            CHECK_U64(g.writes, 2);
            const char *later = RUNS[i].given ? GIVEN : NAMED;
            if (!strstr(g.written, later))
                test_failf(__FILE__, __LINE__, "lacking %s: a minute later an entry has no %s",
                           RUNS[i].what, later);
            CHECK_U64(g.asked[G_TOKEN], RUNS[i].at == G_TOKEN ? RUNS[i].asked + 1 : 1);
            sink_destroy(g.s);
        }
        google_closes(&g);
        teardown();
    }
}

static void test_a_token_waits_for_no_missing_name(void)
{
    setup();
    google g = { .fails = G_NAMES, .times = 1000, .status = 404 };
    char   metadata[64];
    google_opens(&g, metadata, sizeof(metadata));
    g.meta = g.loop ? gcemeta_new(g.loop, metadata, nullptr, nullptr) : nullptr;
    CHECK(g.meta != nullptr);
    if (g.meta) {
        google_for(&g, 7000);
        CHECK(gcemeta_facts(g.meta) != nullptr && gcemeta_token(g.meta) != nullptr);
        CHECK_U64(g.asked[G_TOKEN], 1);

        mono_advance(2850000);
        google_for(&g, 1000);
        unsigned names = g.asked[G_CLUSTER];
        uint64_t next  = gcemeta_tick(g.meta, now_mono_ms());
        CHECK(next > 15000 && next < 30000);
        CHECK_U64(g.asked[G_TOKEN], 1);

        mono_advance(60000);
        CHECK(google_answers(&g));
        CHECK_U64(g.asked[G_TOKEN], 2);
        CHECK_U64(g.asked[G_CLUSTER], names);
        google_for(&g, 1000);
        CHECK_U64(g.asked[G_TOKEN], 2);
        CHECK_U64(g.asked[G_CLUSTER], names + 1);
        gcemeta_free(g.meta);
    }
    google_closes(&g);
    teardown();
}

static sink_config g_loki_sc;
static evloop     *g_loki_loop;

static sink *make_loki_lane(void *ud)
{
    (void)ud;
    sink_config one = sink_lane_config(&g_loki_sc);
    return sink_loki_new(&one, g_loki_loop, "node");
}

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

static void test_loki_stream_links_past_65535(void)
{
    setup();
    evloop *l = loop_new();
    sink_config sc = {
        .name             = "loki",
        .type             = "loki",
        .url              = "http://127.0.0.1:3100",
        .labels           = SINK_LABEL_CONTAINER,
        .queue_records    = 64,
        .queue_bytes      = 1u << 20,
        .batch_entries    = 100000,
        .batch_bytes      = 32u << 20,
        .max_push_bytes   = 256u << 20,
        .batch_timeout_ms = 60000,
        .timeout_ms       = 5000,
    };
    sink *s = l ? sink_loki_new(&sc, l, "node") : nullptr;
    CHECK(s != nullptr);
    if (s) {
        // Keep the batch just short of a push and walk the entire stream.
        source_set_ring_max(g_src, sc.batch_entries);
        for (uint32_t i = 1; i < sc.batch_entries; i++) {
            record *r = make_record(i);
            if (!r || !sink_submit(s, r)) {
                if (r)
                    record_release(r);
                break;
            }
            if (rqueue_full(&s->q))
                (void)sink_tick(s, 1);
        }
        (void)sink_tick(s, 1);
        CHECK(rqueue_empty(&s->q));
        CHECK_U64(source_inflight(g_src), sc.batch_entries - 1);
        check_sink(s, __LINE__);
        sink_destroy(s);

        sc.batch_entries = 131073; // One past the largest representable batch.
        s = sink_loki_new(&sc, l, "node");
        CHECK(s == nullptr);
        if (s)
            sink_destroy(s);
    }
    if (l)
        loop_free(l);
    teardown();
}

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
        CHECK(answer_one(listener, l, s, 413));
        check_sink(s, __LINE__);
        CHECK(answer_one(listener, l, s, 204));
        check_sink(s, __LINE__);
        CHECK(answer_one(listener, l, s, 204));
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

static int answer_by_size(int listener, evloop *l, sink *s, size_t limit, size_t *raw, buf *push)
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
            if (push) {
                const char *cl = strstr(req, "Content-Length: ");
                if (!cl || have - (size_t)(end + 4 - req) < strtoul(cl + 16, nullptr, 10))
                    continue;
                CHECK(snappy_ref_uncompress(end + 4, have - (size_t)(end + 4 - req), push));
            }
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

enum { FIELDS_LOKI_LIMIT = 64 * 1024 };

static sink *loki_for_fields(evloop *l, int listener, bool promote, bool lift_nulls)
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
        .label_fields        = { "f0" },
        .label_field_count   = promote ? 1u : 0u,
        .lift_nulls          = lift_nulls,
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

static void deliver_by_size(int listener, evloop *l, sink *s, source *src, uint64_t end,
                            unsigned *taken, unsigned *refused)
{
    *taken = *refused = 0;
    for (int i = 0; i < 64 && src->safe_offset < end; i++) {
        size_t raw = 0;
        sink_request_flush(s);
        int got = answer_by_size(listener, l, s, FIELDS_LOKI_LIMIT, &raw, nullptr);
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

static void test_loki_promoted_label_streams(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_for_fields(l, listener, true, true) : nullptr;
    source *other    = source_new("/var/log/pods/web_app-1_uid2/app/0.log", 1, 2, 64);
    CHECK(s && other && g_src);
    if (s && other && g_src) {
        char long_value[129];
        memset(long_value, 'x', sizeof(long_value));
        long_value[128] = '\0';
        const struct {
            source     *src;
            const char *expected;
            log_field   first;
            log_field   second;
        } rows[] = {
            { g_src, "200", { "f0", 2, "200", 3 }, { 0 } },
            { g_src, "200", { "f1", 2, "500", 3 }, { "f0", 2, "200", 3 } },
            { g_src, "201", { "f0", 2, "201", 3 }, { "f0", 2, "200", 3 } },
            { g_src, "", { "f1", 2, "201", 3 }, { 0 } },
            { g_src, "201", { "f0", 2, "null", 4 }, { "f0", 2, "201", 3 } },
            { g_src, "", { 0 }, { 0 } },
            { g_src, "", { "f0", 2, "", 0 }, { "f0", 2, "201", 3 } },
            { g_src, "a_b", { "f0", 2, "a\0b", 3 }, { 0 } },
            { g_src, "a_c", { "f0", 2, "a\0c", 3 }, { 0 } },
            { g_src, "0123456789abcdef", { "f0", 2, "0123456789abcdef", 16 }, { 0 } },
            { g_src, "0123456789abcdef", { "f0", 2, "0123456789abcdef", 16 }, { 0 } },
            { g_src, "0123456789abcdef0", { "f0", 2, "0123456789abcdef0", 17 }, { 0 } },
            { g_src, "0123456789abcdef1", { "f0", 2, "0123456789abcdef1", 17 }, { 0 } },
            { g_src, long_value, { "f0", 2, long_value, 128 }, { 0 } },
            { g_src, long_value, { "f0", 2, long_value, 127 }, { 0 } },
            { g_src, "200", { "f0", 2, "200", 3 }, { 0 } },
            { other, "200", { "f0", 2, "200", 3 }, { 0 } },
            { other, "vv", { "f0", 2, "200", 3 }, { 0 } },
        };
        for (size_t i = 0; i < _Countof(rows); i++) {
            if (i + 1 == _Countof(rows))
                give_fields(other, 2);
            source     *src      = rows[i].src;
            log_field   fields[] = { rows[i].first, rows[i].second };
            const char *v        = rows[i].expected;
            char msg[256];
            snprintf(msg, sizeof(msg), "{namespace=\"%s\",container=\"app\"%s%.127s%s}",
                     src->pod.namespace_, *v ? ",f0=\"" : "", v, *v ? "\"" : "");
            record_spec spec = { .src         = src,
                                 .msg         = msg,
                                 .msg_len     = strlen(msg),
                                 .ts_ns       = 1,
                                 .fields      = fields,
                                 .field_count = fields[1].key ? 2u : fields[0].key ? 1u : 0u };
            CHECK(source_track(src, i + 1, &spec.seq));
            record *r = record_new(&spec);
            CHECK(r && sink_submit(s, r));
            (void)sink_tick(s, now_mono_ms());
        }
        sink_request_flush(s);
        buf    push = { 0 };
        size_t raw = 0, lines = 0;
        CHECK(answer_by_size(listener, l, s, FIELDS_LOKI_LIMIT, &raw, &push) == 1);
        CHECK_U64(push.len, raw);
        CHECK_U64(metric_get(s->m.fields_cut), 1);
        pb_reader batch, stream, entry;
        pb_field  st, labels, item, f;
        pb_read_init(&batch, push.p ? push.p : "", push.len);
        while (pb_read(&batch, &st)) {
            pb_read_init(&stream, st.data, st.len);
            if (!pb_read(&stream, &labels) || labels.field != 1)
                break;
            while (pb_read(&stream, &item)) {
                pb_read_init(&entry, item.data, item.len);
                while (pb_read(&entry, &f))
                    if (f.field == 2) {
                        CHECK(labels.len == f.len && memcmp(labels.data, f.data, f.len) == 0);
                        lines++;
                    }
            }
        }
        CHECK_U64(lines, _Countof(rows));
        buf_free(&push);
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

// Compare the entire decompressed protobuf. The first entry initializes
// the identity memo. Exercise shared columns, changing values, both forms
// of an empty final field and an extra marker through the general encoder.
static void test_loki_compact_logfmt(void)
{
    setup();
    evloop *l = loop_new();
    int listener = listen_loopback();
    sink *s = l && listener >= 0 ? loki_for_fields(l, listener, true, false) : nullptr;
    CHECK(s && g_src);
    buf pushes[2] = { 0 };
    if (s && g_src) {
        record_keys *keys = nullptr;
        for (unsigned pass = 0; pass < 2; pass++) {
            for (unsigned row = 0; row < 5; row++) {
                char line[512];
                char *p = line;
                log_field fields[12];
                static const unsigned lens[] = { 3, 0, 1, 4, 8, 15, 16, 17, 31, 32, 33, 120 };
                static_assert(_Countof(fields) == _Countof(lens));
                for (unsigned i = 0; i < _Countof(fields); i++) {
                    if (i)
                        *p++ = ' ';
                    bool quote = (row + i) % 2 == 0;
                    char *key = p;
                    int n = snprintf(p, 8, "f%u", i);
                    p += n;
                    *p++ = '=';
                    if (quote)
                        *p++ = '"';
                    unsigned len = i == 11 && row >= 3 ? 0 : lens[i];
                    fields[i] = (log_field){ key, (uint32_t)n, p, len };
                    // The promoted label never changes. Keep the wide
                    // fields stable for two rows before replacing them.
                    unsigned vary = !i || (i >= 7 && row == 1) ? 0 : row;
                    memset(p, 'a' + (int)(i + vary), len);
                    p += len;
                    if (quote)
                        *p++ = '"';
                }
                record_spec spec = { .src = g_src, .msg = line, .msg_len = (size_t)(p - line),
                                     .fields = fields, .field_count = _Countof(fields),
                                     .ts_ns = 1000000000 + row, .severity = LOG_SEV_WARN,
                                     .keys_plain = true, .layout = RECORD_KEYS_LOGFMT,
                                     .allow_compact = pass != 0, .reassembled = row == 2 };
                CHECK(source_track(g_src, 1 + row + 5 * pass, &spec.seq));
                record *r = record_new_cached(&spec, pass ? &keys : nullptr);
                CHECK(r && record_compact_logfmt(r) == (pass != 0));
                if (r && pass) {
                    record_field_iter it;
                    record_fields_begin(r, &it);
                    CHECK((it.columns != nullptr) == (row < 2));
                }
                CHECK(r && sink_submit(s, r));
                (void)sink_tick(s, now_mono_ms());
            }
            sink_request_flush(s);
            size_t raw = 0;
            CHECK(answer_by_size(listener, l, s, FIELDS_LOKI_LIMIT, &raw, &pushes[pass]) == 1);
            CHECK(raw && pushes[pass].len == raw);
        }
        CHECK(pushes[0].len && pushes[0].len == pushes[1].len &&
              !memcmp(pushes[0].p, pushes[1].p, pushes[0].len));
        CHECK_U64(g_src->safe_offset, 10);
        record_keys_release(keys);
    }
    buf_free(&pushes[0]);
    buf_free(&pushes[1]);
    if (s)
        sink_destroy(s);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

// Compare the complete request with and without a shared JSON line.
// Change two values, then a normally fixed value, then resume the layout.
static void test_loki_compact_json(void)
{
    setup();
    evloop *l = loop_new();
    int listener = listen_loopback();
    sink *s = l && listener >= 0 ? loki_for_fields(l, listener, false, false) : nullptr;
    CHECK(s && g_src);
    if (s && g_src) {
        for (unsigned i = 0; i < 32; i++)
            source_ref(g_src);
        unsigned off = 0;
        // The largest pair straddles the one-byte protobuf length limit.
        for (unsigned width = 28; width <= 29; width++) {
            buf pushes[2] = { 0 };
            record_keys *keys = nullptr;
            for (unsigned pass = 0; pass < 2; pass++) {
                for (unsigned j = 0; j < 9; j++) {
                    char line[256];
                    unsigned id = j < 3 ? 0 : j;
                    int n = snprintf(line, sizeof(line),
                                     "{\"id\":\"%016u\", \"%.*s\":\"%095u\", \"status\":%u}",
                                     id, (int)width, "abcdefghijklmnopqrstuvwxyzabc",
                                     (unsigned)(j == 6), 200 + id);
                    log_field fields[] = {
                        { "id", 2, line + 7, 16 },
                        { line + 27, width, line + 30 + width, 95 },
                        { "status", 6, line + n - 4, 3 },
                    };
                    record_spec spec = { .src = g_src, .msg = line, .msg_len = (size_t)n,
                                         .fields = fields, .field_count = _Countof(fields),
                                         .keys_plain = true, .layout = RECORD_KEYS_JSON,
                                         .layout_id = width, .json_value_bytes = 114,
                                         .ts_ns = 1000000000 + j, .severity = LOG_SEV_INFO,
                                         .reassembled = j == 5 };
                    CHECK(source_track(g_src, ++off, &spec.seq));
                    record *r = pass ? record_new_raw_json(&spec, &keys) : record_new(&spec);
                    CHECK(r && record_compact_json(r) == (pass && j != 6));
                    if (r && record_compact_json(r))
                        CHECK((record_json_short_offsets(r) != nullptr) == (width == 28));
                    CHECK(r && sink_submit(s, r));
                    (void)sink_tick(s, now_mono_ms());
                }
                sink_request_flush(s);
                size_t raw = 0;
                CHECK(answer_by_size(listener, l, s, FIELDS_LOKI_LIMIT, &raw, &pushes[pass]) == 1);
                CHECK(raw && pushes[pass].len == raw);
            }
            CHECK(pushes[0].len && pushes[0].len == pushes[1].len &&
                  !memcmp(pushes[0].p, pushes[1].p, pushes[0].len));
            buf_free(&pushes[0]);
            buf_free(&pushes[1]);
            record_keys_release(keys);
        }
        CHECK_U64(g_src->safe_offset, off);
        for (unsigned i = 0; i < 32; i++)
            source_release(g_src);
    }
    if (s)
        sink_destroy(s);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

// Indexed metadata and compact logfmt share scratch storage for one
// push. Alternate two sources on the same stream, including consecutive
// hits of each kind, and compare with ordinary, independently owned fields.
static void test_loki_switch_metadata_cache(void)
{
    setup();
    evloop *l = loop_new();
    int listener = listen_loopback();
    sink *s = l && listener >= 0 ? loki_for_fields(l, listener, false, false) : nullptr;
    source *other = source_new("/var/log/pods/ns_app-1_uid2/app/0.log", 1, 2, 64);
    CHECK(s && g_src && other);
    buf pushes[2] = { 0 };
    if (s && g_src && other) {
        record_keys *indexed = nullptr, *compact = nullptr;
        for (unsigned pass = 0; pass < 2; pass++) {
            unsigned tagged = 0;
            // Three groups fit in a single request even with Loki's
            // conservative per-entry estimate for structured metadata.
            for (unsigned j = 0; j < 24; j++) {
                bool proxy = j % 8 >= 3;
                char line[256];
                log_field fields[12] = { { "pid", 3, "42", 2 }, { "thread", 6, "main", 4 } };
                if (j >= 8 && j < 16)
                    fields[1] = (log_field){ "thread", 6, "http-worker-3", 13 };
                record_spec spec = { .src = proxy ? other : g_src, .msg = "application", .msg_len = 11,
                                     .fields = fields, .field_count = 2, .keys_plain = true,
                                     .ts_ns = 1000000000 + j, .severity = j & 1 ? LOG_SEV_WARN : LOG_SEV_INFO };
                if (proxy) {
                    int n = snprintf(line, sizeof(line),
                                     "id=%08u path=\"/route/%04u\" client=client-name service=service-name "
                                     "server=server-name cluster=cluster-name route=route-name "
                                     "host=backend.local status=200 empty=\"\"", j, j);
                    logfmt_summary info = { 0 };
                    for (unsigned i = 0; i < (j == 3 ? 160u : 1u); i++)
                        CHECK_U64(text_scan_fields(line, (size_t)n, fields, _Countof(fields), &info), 10);
                    CHECK(info.logfmt_layout_id != 0);
                    spec.msg = line;
                    spec.msg_len = (size_t)n;
                    spec.field_count = 10;
                    spec.layout = RECORD_KEYS_LOGFMT;
                    spec.allow_compact = pass != 0;
                    spec.layout_id = info.logfmt_layout_id;
                }
                CHECK(source_track(spec.src, 24 * pass + j + 1, &spec.seq));
                record_keys **cache = proxy ? &compact : &indexed;
                record *r = record_new_cached(&spec, pass ? cache : nullptr);
                CHECK(r && record_indexed(r) == (pass && !proxy));
                CHECK(r && record_compact_logfmt(r) == (pass && proxy));
                if (pass && proxy && r) {
                    record_field_iter it;
                    record_fields_begin(r, &it);
                    tagged += it.values != nullptr;
                }
                CHECK(r && sink_submit(s, r));
                (void)sink_tick(s, now_mono_ms());
            }
            CHECK_U64(tagged, pass ? 13 : 0);
            sink_request_flush(s);
            size_t raw = 0;
            CHECK(answer_by_size(listener, l, s, FIELDS_LOKI_LIMIT, &raw, &pushes[pass]) == 1);
            CHECK(raw && pushes[pass].len == raw);
            CHECK_U64(g_src->safe_offset, 24 * pass + 19);
            CHECK_U64(other->safe_offset, 24 * pass + 24);
        }
        CHECK(pushes[0].len && pushes[0].len == pushes[1].len &&
              !memcmp(pushes[0].p, pushes[1].p, pushes[0].len));
        record_keys_release(indexed);
        record_keys_release(compact);
    }
    buf_free(&pushes[0]);
    buf_free(&pushes[1]);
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

static void test_loki_counts_pod_fields_in_a_push(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_for_fields(l, listener, true, false) : nullptr;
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
        // Every entry uses the shortened f0 label, including stream memo hits.
        CHECK_U64(metric_get(s->m.fields_cut), 120);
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

static void test_loki_cuts_a_push_that_outgrew_its_estimate(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_for_fields(l, listener, false, false) : nullptr;
    source *src      = source_new("/var/log/pods/ns_big-0_uid9/app/0.log", 1, 9, 512);
    CHECK(s != nullptr && src != nullptr);
    if (s && src) {
        give_fields(src, 2);
        for (uint64_t i = 1; i <= 31; i++) {
            record *r = sized_record(src, i * 10, 10);
            CHECK(r != nullptr && sink_submit(s, r));
        }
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

static void test_loki_estimates_do_not_drop_records(void)
{
    enum { LIMIT = 16384 };
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_at(l, listener, 2, 1, 60000) : nullptr;
    CHECK(s && g_src);
    if (s && g_src) {
        size_t raw = 0;
        for (uint64_t i = 1; i <= 2; i++) {
            record *r = sized_record(g_src, i, 9000);
            CHECK(r && sink_submit(s, r));
        }
        CHECK(answer_by_size(listener, l, s, LIMIT, &raw, nullptr) == 0 && raw > LIMIT);
        for (int i = 0; i < 2; i++) {
            sink_request_flush(s);
            CHECK(answer_by_size(listener, l, s, LIMIT, &raw, nullptr) == 1);
        }
        CHECK_U64(g_src->safe_offset, 2);

        record *large = sized_record(g_src, 3, LIMIT - 512);
        CHECK(large && sink_submit(s, large));
        sink_request_flush(s);
        CHECK(answer_by_size(listener, l, s, LIMIT, &raw, nullptr) == 1);
        CHECK(raw > LIMIT - 512 && raw <= LIMIT);

        static char value[9000];
        log_field field = { "detail", 6, value, sizeof(value) };
        record_spec spec = { .src = g_src, .ts_ns = 1, .msg = "ok", .msg_len = 2,
                             .fields = &field, .field_count = 1 };
        for (uint64_t i = 4; i <= 5; i++) {
            CHECK(source_track(g_src, i, &spec.seq));
            record *r = record_new(&spec);
            CHECK(r && sink_submit(s, r));
        }
        CHECK(answer_by_size(listener, l, s, LIMIT, &raw, nullptr) == 1);
        CHECK(raw < sizeof(value));
        CHECK_U64(g_src->safe_offset, 5);
        CHECK_U64(metric_get(s->m.sent), 5);
        CHECK_U64(metric_get(s->m.dropped[SINK_DROP_TOO_LARGE]), 0);
        check_sink(s, __LINE__);
    }
    if (s)
        sink_destroy(s);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

static const char CLIPPED_LOKI_SIZE_ERROR[] =
    "grpc: received message after decompression larger than max (13000 vs. 8";

static void test_loki_refusals_near_the_push_floor(void)
{
    static const struct {
        int         status;
        size_t      bytes;
        size_t      limit;
        bool        grow, split;
        const char *reason;
    } cases[] = {
        { 413, 2700, 4096, false, true, "" },
        { 413, 10, 4096, true, true, "" },
        { 413, 100, 4096, false, false, "" },
        { 413, 2700, 4096, false, true, "proxy: request too large (6 KB vs. 4 KB)" },
        { 413, 2700, 4096, false, true, "larger than max (5600 vs. 4 KiB)" },
        { 413, 2700, 4096, false, true, "grpc: received message larger than max (5600 vs. 4" },
        { 413, 2700, 4096, false, true, "larger than max (3 vs. 4)" },
        { 413, 2700, 4096, false, true, "proxy: request count larger than max (6 vs. 4)" },
        { 400, 6500, 8192, false, true, CLIPPED_LOKI_SIZE_ERROR },
        { 400, 6500, 8192, false, true, "grpc: received message larger than max" },
        { 400, 6500, 8192, false, true, "grpc: received message after decompression larger than max" },
        { 400, 6500, 8192, false, true, "rpc: Message Larger Than Max\n" },
        { 500, 6500, 8192, false, true,
          "grpc: received message after decompression larger than max (13000 vs. 8192)" },
    };
    for (size_t c = 0; c < _Countof(cases); c++) {
        setup();
        evloop *l        = loop_new();
        int     listener = listen_loopback();
        sink   *s = l && listener >= 0 ? loki_for_fields(l, listener, false, false) : nullptr;
        CHECK(s && g_src);
        if (s && g_src) {
            for (uint64_t i = 1; i <= 2; i++) {
                record *r = sized_record(g_src, i, cases[c].bytes);
                CHECK(r && sink_submit(s, r));
            }
            (void)sink_tick(s, now_mono_ms());
            if (cases[c].grow)
                give_fields(g_src, 256);
            sink_request_flush(s);
            CHECK(answer_with(listener, l, s, cases[c].status, cases[c].reason));
            CHECK_U64(metric_get(s->m.split), cases[c].split ? 1 : 0);
            if (cases[c].split && !sink_quiet(s)) {
                CHECK_U64(g_src->safe_offset, 0);
                for (uint64_t i = 1; i <= 2; i++) {
                    sink_request_flush(s);
                    size_t raw = 0;
                    CHECK(answer_by_size(listener, l, s, cases[c].limit, &raw, nullptr) == 1);
                    CHECK_U64(g_src->safe_offset, i);
                }
            }
            CHECK_U64(metric_get(s->m.sent), cases[c].split ? 2 : 0);
            if (*cases[c].reason) {
                // A partial number in the diagnostic must not become a
                // byte limit for future records.
                record *r = sized_record(g_src, 3, 100);
                CHECK(r && sink_submit(s, r));
                sink_request_flush(s);
                (void)sink_tick(s, now_mono_ms());
                if (!sink_quiet(s))
                    CHECK(answer_one(listener, l, s, 204));
                CHECK_U64(metric_get(s->m.sent), 3);
                CHECK_U64(g_src->safe_offset, 3);
            }
            CHECK_U64(metric_get(s->m.dropped[SINK_DROP_TOO_LARGE]), cases[c].split ? 0 : 2);
            check_sink(s, __LINE__);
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

static void test_loki_transient_responses_keep_the_push(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_at(l, listener, 1, 1, 60000) : nullptr;
    CHECK(s && g_src);
    if (s && g_src) {
        static const char rate[] = "request rate larger than maximum";
        static const struct {
            int         status;
            const char *reason;
        } cases[] = {
            { 429, rate }, { 408, rate }, { 307, rate }, { 503, rate },
            { 503, "message larger than maximum rate" },
            { 503, "message larger than max_rate" },
            { 429, CLIPPED_LOKI_SIZE_ERROR }, { 408, CLIPPED_LOKI_SIZE_ERROR },
        };
        for (size_t i = 0; i < _Countof(cases); i++) {
            record *r = sized_record(g_src, i + 1, 100);
            CHECK(r && sink_submit(s, r));
            CHECK(answer_with(listener, l, s, cases[i].status, cases[i].reason));
            CHECK(sink_retrying(s));
            CHECK_U64(g_src->safe_offset, i);
            CHECK_U64(metric_get(s->m.dropped[SINK_DROP_TOO_LARGE]), 0);
            if (!sink_quiet(s))
                CHECK(answer_one(listener, l, s, 204));
            CHECK_U64(metric_get(s->m.sent), i + 1);
            CHECK_U64(g_src->safe_offset, i + 1);
            check_sink(s, __LINE__);
        }
    }
    if (s)
        sink_destroy(s);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

static char g_request_tenant[160];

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

static void test_the_wait_is_counted_under_its_cause(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_at(l, listener, 16, 1, 1000) : nullptr;
    CHECK(s != nullptr);
    if (s) {
        const uint64_t t0 = now_mono_ms() + 3000;
        (void)sink_tick(s, t0 - 3000);
        record *r = sized_record(g_src, 10, 100);
        CHECK(r != nullptr && sink_submit(s, r));
        (void)sink_tick(s, t0);
        CHECK(waited("batch", 0));

        CHECK(no_request(listener, l, s, t0 + 400));
        CHECK(waited("batch", 400));
        int fd = take_request(listener, l, s, t0 + 1000);
        CHECK(waited("batch", 1000));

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

        sink_sample_name(s, nullptr, 0, t0 + 11700);
        CHECK(waited("throttled", 10000));
        (void)sink_tick(s, t0 + 21700);
        CHECK(waited("throttled", 20000));
        fd = take_request(listener, l, s, t0 + 101700);
        CHECK(waited("throttled", 100000));
        CHECK(answer_taken(fd, listener, l, s, t0 + 102000, 204));
        CHECK(sink_quiet(s));
        CHECK(waited("throttled", 100300));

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

static uint64_t until_a_request(int listener, evloop *l, sink *s)
{
    uint64_t from = now_mono_ms();
    for (int i = 0; i < 10000; i++) {
        (void)sink_tick(s, now_mono_ms());
        (void)loop_run_once(l, 5);
        struct pollfd p = { .fd = listener, .events = POLLIN };
        if (poll(&p, 1, 0) == 1)
            break;
    }
    return now_mono_ms() - from;
}

static uint64_t refusals_of(const sink *s)
{
    return metric_get(s->m.errors[SINK_ERR_SERVER]) + metric_get(s->m.errors[SINK_ERR_THROTTLED]);
}

static bool refuse_next(int listener, evloop *l, sink *s, const char *answer)
{
    uint64_t before = refusals_of(s);
    int      fd     = take_request(listener, l, s, 0);
    bool     sent   = fd >= 0 && write(fd, answer, strlen(answer)) == (ssize_t)strlen(answer);
    for (int i = 0; i < 100 && refusals_of(s) == before; i++)
        (void)loop_run_once(l, 1);
    if (fd >= 0)
        close(fd);
    return sent && refusals_of(s) == before + 1;
}

static const char NOT_NOW[] =
    "HTTP/1.1 503 Stub\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

static void check_pause(int line, uint64_t got, uint64_t base)
{
    if (got < base * 3 / 4 || got > base * 5 / 4 + 100)
        test_failf(__FILE__, line, "a pause of %llu ms, want %llu give or take a quarter",
                   (unsigned long long)got, (unsigned long long)base);
}

static void test_hurry_ends_the_pause_and_keeps_the_next_ones_short(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_at(l, listener, 1, 1, 60000) : nullptr;
    CHECK(s != nullptr);
    if (s) {
        record *r = sized_record(g_src, 10, 100);
        CHECK(r != nullptr && sink_submit(s, r));

        static const uint64_t PAUSES[] = { 500, 1000, 2000, 4000, 8000, 16000, 30000, 30000 };
        CHECK(refuse_next(listener, l, s, NOT_NOW));
        for (size_t i = 0; i < _Countof(PAUSES); i++) {
            check_pause(__LINE__, until_a_request(listener, l, s), PAUSES[i]);
            CHECK(refuse_next(listener, l, s, NOT_NOW));
        }

        sink_hurry(s);
        CHECK(until_a_request(listener, l, s) <= 100);
        for (int batch = 1; batch <= 2; batch++) {
            for (int i = 0; i < 10; i++) {
                CHECK(refuse_next(listener, l, s, NOT_NOW));
                check_pause(__LINE__, until_a_request(listener, l, s), 500);
            }
            CHECK(answer_taken(take_request(listener, l, s, 0), listener, l, s, 0, 204));
            CHECK(sink_quiet(s));
            CHECK_U64(metric_get(s->m.sent), batch);
            r = sized_record(g_src, 10 + 10 * (uint64_t)batch, 100);
            CHECK(r != nullptr && sink_submit(s, r));
        }
    }
    if (s)
        sink_destroy(s);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

static void test_hurry_with_a_request_out_shortens_the_next_pauses(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_at(l, listener, 1, 1, 60000) : nullptr;
    CHECK(s != nullptr);
    if (s) {
        record *r = sized_record(g_src, 10, 100);
        CHECK(r != nullptr && sink_submit(s, r));
        for (int i = 0; i < 5; i++) {
            (void)until_a_request(listener, l, s);
            CHECK(refuse_next(listener, l, s, NOT_NOW));
        }

        (void)until_a_request(listener, l, s);
        int fd = take_request(listener, l, s, 0);
        CHECK(fd >= 0);
        sink_hurry(s);
        CHECK(no_request(listener, l, s, now_mono_ms()));
        CHECK(fd >= 0 && write(fd, NOT_NOW, sizeof(NOT_NOW) - 1) == sizeof(NOT_NOW) - 1);
        for (int i = 0; i < 3; i++) {
            check_pause(__LINE__, until_a_request(listener, l, s), 500);
            CHECK(refuse_next(listener, l, s, NOT_NOW));
        }
        if (fd >= 0)
            close(fd);
    }
    if (s)
        sink_destroy(s);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

static void test_hurry_leaves_the_time_a_server_names(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_at(l, listener, 1, 1, 60000) : nullptr;
    CHECK(s != nullptr);
    if (s) {
        record *r = sized_record(g_src, 10, 100);
        CHECK(r != nullptr && sink_submit(s, r));
        static const char LATER[] = "HTTP/1.1 429 Stub\r\nRetry-After: 12\r\n"
                                    "Content-Length: 0\r\nConnection: close\r\n\r\n";
        CHECK(refuse_next(listener, l, s, LATER));
        sink_hurry(s);
        uint64_t waited_ms = until_a_request(listener, l, s);
        CHECK(waited_ms >= 11800 && waited_ms <= 12100);

        CHECK(refuse_next(listener, l, s, NOT_NOW));
        sink_hurry(s);
        CHECK(until_a_request(listener, l, s) <= 100);
        CHECK(answer_taken(take_request(listener, l, s, 0), listener, l, s, 0, 204));
        CHECK(sink_quiet(s));

        sink_hurry(s);
        CHECK(no_request(listener, l, s, now_mono_ms()));
    }
    if (s)
        sink_destroy(s);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

static unsigned fails_on_the_server(const sink *s)
{
    (void)s;
    return (unsigned)SINK_WAIT_FAILED + (unsigned)SINK_ERR_SERVER;
}
static const sink_vtable failing = { .type = "inert", .waits = fails_on_the_server };

static void test_a_name_waits_once_while_its_old_sink_retires(void)
{
    setup();
    sink old, in_force;
    memset(&old, 0, sizeof old);
    memset(&in_force, 0, sizeof in_force);
    CHECK(sink_init(&old, "loki", &failing, 4, 1u << 20));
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
    (void)sink_tick(&old, 1400);
    (void)sink_tick(&in_force, 1500);
    (void)sink_tick(&old, 1700);
    sink_sample_name(&in_force, retired, 1, 2000);
    CHECK(waited("server", 1000));
    CHECK(waited("batch", 0));
    CHECK(contains(render(), "logagent_sink_full_ms_total{sink=\"loki\"} 1000\n"));
    CHECK(contains(render(), "logagent_sink_queue_records{sink=\"loki\"} 4\n"));

    sink_destroy(&old);
    sink_sample_name(&in_force, nullptr, 0, 3000);
    sink_sample_name(&in_force, nullptr, 0, 4000);
    CHECK(waited("server", 2000));
    CHECK(waited("batch", 1000));
    CHECK(contains(render(), "logagent_sink_full_ms_total{sink=\"loki\"} 2000\n"));
    sink_destroy(&in_force);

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

static void test_a_full_queue_is_counted(void)
{
    setup();
    sink s;
    memset(&s, 0, sizeof s);
    CHECK(sink_init(&s, "loki", &inert, 4, 1u << 20));
    (void)sink_tick(&s, 1000);

    for (uint64_t end = 10; end <= 30; end += 10) {
        record *r = make_record(end);
        CHECK(r != nullptr && sink_submit(&s, r));
    }
    CHECK(!sink_accepts(&s));
    (void)sink_tick(&s, 1500);
    CHECK(contains(render(), "logagent_sink_full_ms_total{sink=\"loki\"} 500\n"));
    CHECK(waited("batch", 0));
    (void)sink_tick(&s, 2000);
    CHECK(contains(render(), "logagent_sink_full_ms_total{sink=\"loki\"} 1000\n"));
    CHECK(waited("batch", 500));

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

    (void)sink_tick(&s, 2900);
    CHECK(waited("batch", 1500));
    (void)sink_tick(&s, 3100);
    CHECK(waited("batch", 1600));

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

static void test_loki_tenants_share_no_stream(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0
                           ? loki_tenants_labelled(l, listener, 16, 60000, SINK_LABEL_CONTAINER)
                           : nullptr;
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
            int      who;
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
        CHECK(no_request(listener, l, s, t0));
        CHECK(no_request(listener, l, s, t0 + 999));

        int fd = take_request(listener, l, s, t0 + 1000);
        CHECK_STR(g_request_tenant, "ns");
        r = sized_record(g_src, 20, 100);
        CHECK(r != nullptr && sink_submit(s, r));
        CHECK(answer_taken(fd, listener, l, s, t0 + 1001, 204));
        CHECK_U64(g_src->safe_offset, 10);

        fd = take_request(listener, l, s, t0 + 1002);
        CHECK_STR(g_request_tenant, "web");
        check_sink(s, __LINE__);
        CHECK(answer_taken(fd, listener, l, s, t0 + 1003, 204));
        CHECK_U64(web->safe_offset, 10);

        CHECK(no_request(listener, l, s, t0 + 1500));
        CHECK(!sink_quiet(s));
        CHECK_U64(g_src->safe_offset, 10);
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

static void test_loki_tenants_survive_a_cut(void)
{
    setup();
    evloop *l        = loop_new();
    int     listener = listen_loopback();
    sink   *s        = l && listener >= 0 ? loki_tenants_at(l, listener, 8, 60000) : nullptr;
    source *web      = source_new("/var/log/pods/web_web-0_uid2/web/0.log", 1, 2, 64);
    CHECK(s != nullptr && web != nullptr);
    if (s && web) {
        static const int WHO[] = { 0, 1, 0, 1, 0, 0 };
        uint64_t         end[] = { 0, 0 };
        for (size_t i = 0; i < _Countof(WHO); i++) {
            end[WHO[i]] += 10;
            record *r = sized_record(WHO[i] ? web : g_src, end[WHO[i]], 3000);
            CHECK(r != nullptr && sink_submit(s, r));
        }
        sink_request_flush(s);

        int fd = take_request(listener, l, s, 0);
        CHECK_STR(g_request_tenant, "ns");
        CHECK(answer_taken(fd, listener, l, s, 0, 413));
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
        CHECK(ns_pushes >= 2);
        CHECK_U64(g_src->safe_offset, 40);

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
                          "proxy (1 vs. 9999): grpc: received message larger than max "
                          "(8400 vs. 6000)"));
        CHECK(answer_one(listener, l, s, 204));
        check_sink(s, __LINE__);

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

static void test_ceiling_climbs_back(void)
{
    static constexpr uint64_t T0 = 1000000;
    static constexpr uint64_t W  = SINK_CEILING_CLIMB_MS;
    setup();
    sink_ceiling c;
    sink_ceiling_init(&c, 1000);
    CHECK_U64(c.bytes, 1000);
    CHECK(!sink_ceiling_taken(&c, "s", T0));

    sink_ceiling_refused(&c, 600, T0);
    CHECK_U64(c.bytes, 300);
    sink_ceiling_refused(&c, 1000, T0 + 1);
    CHECK_U64(c.bytes, 300);

    CHECK(!sink_ceiling_taken(&c, "s", T0 + 1 + W - 1));
    CHECK_U64(c.bytes, 300);
    CHECK(sink_ceiling_taken(&c, "s", T0 + 1 + W));
    CHECK_U64(c.bytes, 600);
    CHECK(!sink_ceiling_taken(&c, "s", T0 + 1 + W + W - 1));
    CHECK_U64(c.bytes, 600);
    CHECK(sink_ceiling_taken(&c, "s", T0 + 1 + 2 * W));
    CHECK_U64(c.bytes, 1000);
    CHECK(!sink_ceiling_taken(&c, "s", T0 + 9 * W));
    CHECK_U64(c.bytes, 1000);

    sink_ceiling_refused(&c, 400, 2 * T0);
    CHECK(sink_ceiling_taken(&c, "s", 2 * T0 + W) && c.bytes == 400);
    sink_ceiling_refused(&c, 500, 2 * T0 + W + 1);
    CHECK_U64(c.bytes, 250);
    CHECK(!sink_ceiling_taken(&c, "s", 2 * T0 + 2 * W));
    CHECK(sink_ceiling_taken(&c, "s", 2 * T0 + 2 * W + 1));
    CHECK_U64(c.bytes, 500);

    sink_ceiling_refused(&c, 1, 3 * T0);
    CHECK_U64(c.bytes, 1);
    CHECK(sink_ceiling_taken(&c, "s", 3 * T0 + W));
    CHECK_U64(c.bytes, 2);
    teardown();
}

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
        CHECK(answer_one(listener, l, s, 413));
        CHECK(answer_with(listener, l, s, 200, ok));
        size_t held = g_request_len;
        CHECK(answer_with(listener, l, s, 200, ok));

        CHECK(submit_sized(s, &offset, 1, 2000) && submit_sized(s, &offset, 1, 30000));
        CHECK(answer_one(listener, l, s, 413));
        CHECK(answer_with(listener, l, s, 200, ok));
        CHECK(answer_with(listener, l, s, 200, ok));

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
            mono_advance(150);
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

typedef struct {
    int         status;
    const char *body;
} answer;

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
            p->have = 0;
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

static void fail_each_allocation(const char *what, sink *(*make)(evloop *, int),
                                 const answer *with, size_t answers)
{
    if (!memstat_can_fail())
        return;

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

static void two_of_a_name(sink *from, sink *to, uint32_t from_cap, uint32_t to_cap)
{
    memset(from, 0, sizeof(*from));
    memset(to, 0, sizeof(*to));
    CHECK(sink_init(from, "l", &inert, from_cap, 1u << 20));
    CHECK(sink_init(to, "l", &inert, to_cap, 1u << 20));
}

static void test_loki_reload_queue_limit(void)
{
    setup();
    evloop *l = loop_new();
    int listener = listen_loopback();
    sink *from = l && listener >= 0 ? loki_at(l, listener, 8, 1, 1000) : nullptr;
    sink *to = from ? loki_at(l, listener, 8, 2, 1000) : nullptr;
    record *batch[2];
    netsink plain = { .recs = batch, .batch_entries = _Countof(batch), .batch_bytes = 160 };
    bool ready = to && sink_init(&plain.base, "replacement", &inert, 8, 4096);
    CHECK(ready && g_src);
    if (ready && g_src) {
        char line[160];
        memset(line, 't', sizeof(line));
        memcpy(line, "a=", 2);
        memcpy(line + 67, " b=", 3);
        log_field fields[] = { { line, 1, line + 2, 65 }, { line + 68, 1, line + 70, 90 } };
        record_spec spec = { .src = g_src, .msg = line, .msg_len = sizeof(line),
                             .fields = fields, .field_count = 2, .keys_plain = true,
                             .allow_compact = true, .layout = RECORD_KEYS_LOGFMT };
        record_keys *keys = nullptr;
        from->leaving.to = to;
        for (unsigned i = 0; i < 2; i++) {
            CHECK(source_track(g_src, i + 1, &spec.seq));
            record *r = record_new_cached(&spec, &keys);
            CHECK(r && record_compact_logfmt(r));
            if (!r)
                break;
            if (!i) {
                // There is room for both records if the in-flight one
                // stays compact during the change to a multi-lane sink.
                to->q.max_bytes = 2 * record_footprint(r);
                sink_put_down(from, &r, 1, "in flight");
            } else
                CHECK(sink_submit(from, r));
        }
        record_keys_release(keys);
        CHECK_U64(sink_pass_queue(from, to), 1);
        CHECK_U64(rqueue_bytes(&to->q), to->q.max_bytes);
        CHECK_U64(rqueue_len(&to->q), 2);
        CHECK_U64(g_src->safe_offset, 0);
        // A different sink type can read the same packed records.
        CHECK_U64(sink_pass_queue(to, &plain.base), 2);
        CHECK(rqueue_bytes(&plain.base.q) < plain.batch_bytes);
        for (unsigned i = 0; i < 2; i++) {
            netsink_take(&plain, 1);
            CHECK_U64(plain.rec_count, 1);
            if (plain.rec_count != 1)
                break;
            record *r = plain.recs[0];
            CHECK(netsink_full(&plain));
            netsink_recount(&plain);
            CHECK_U64(plain.rec_bytes, sizeof(*r) + sizeof(line));
            record_line_cache cache = { 0 };
            record_text msg = record_message_view(r, &cache);
            CHECK(record_compact_logfmt(r) && msg.len == sizeof(line) &&
                  !memcmp(msg.p, line, sizeof(line)));
            record_release(r);
            plain.rec_count = 0;
            netsink_recount(&plain);
        }
        CHECK_U64(g_src->safe_offset, 2);
        from->leaving.to = nullptr;
    }
    if (ready)
        sink_destroy(&plain.base);
    if (to)
        sink_destroy(to);
    if (from)
        sink_destroy(from);
    if (listener >= 0)
        close(listener);
    if (l)
        loop_free(l);
    teardown();
}

static void test_how_an_answer_begins(void)
{
    static const struct {
        const char *body;
        size_t      len;
        char        opens;
        const char *excerpt;
    } ANSWERS[] = {
        { "", 0, '\0', "(empty)" },
        { " \r\n\t", 4, '\0', "    " },
        { "OK", 2, 'O', "OK" },
        { "\r\n <a>", 6, '<', "   <a>" },
        { "\xEF\xBB\xBF\n<a>", 7, '<', "\xEF\xBB\xBF <a>" },
        { "\xEF\xBB<", 3, '\xEF', "\xEF\xBB<" },
        { "\xEF\xBB\xBF<", 2, '\xEF', "\xEF\xBB" },
        { "<\0b\x7f>", 5, '<', "< b >" },
        { "<html>long", 10, '<', "<html>l" },
    };
    for (size_t i = 0; i < _Countof(ANSWERS); i++) {
        char          out[8];
        http_response r = { .body = ANSWERS[i].body, .body_len = ANSWERS[i].len };
        CHECK_U64((unsigned char)netsink_body_opens(&r), (unsigned char)ANSWERS[i].opens);
        CHECK_STR(netsink_excerpt(&r, out, sizeof(out)), ANSWERS[i].excerpt);
    }
}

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
    CHECK_U64(g_src->safe_offset, 0);
    const char *text = render();
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"l\",reason=\"removed\"} 2\n"));
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"l\",reason=\"shutdown\"} 0\n"));

    for (record *x = rqueue_pop(&to.q); x; x = rqueue_pop(&to.q))
        record_release(x);
    CHECK_U64(g_src->safe_offset, 10ull * n);
    CHECK_U64(source_inflight(g_src), 0);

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

    record *last = make_record(10ull * (n + 4));
    CHECK(last != nullptr && sink_submit(&to, last));
    sink_destroy(&to);
    CHECK_U64(g_src->safe_offset, 10ull * (n + 3));
    text = render();
    CHECK(contains(text, "logagent_sink_dropped_total{sink=\"l\",reason=\"shutdown\"} 1\n"));
    teardown();
}

static record  *g_flight[4];
static uint32_t g_flight_n;

static void flight_put_down(sink *s)
{
    sink_put_down(s, g_flight, g_flight_n, "in flight");
    g_flight_n = 0;
}

static const sink_vtable in_flight = { .type = "inert", .put_down = flight_put_down };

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
    test_run("sink/hurry-ends-the-pause-and-keeps-the-next-ones-short",
             test_hurry_ends_the_pause_and_keeps_the_next_ones_short);
    test_run("sink/hurry-with-a-request-out-shortens-the-next-pauses",
             test_hurry_with_a_request_out_shortens_the_next_pauses);
    test_run("sink/hurry-leaves-the-time-a-server-names", test_hurry_leaves_the_time_a_server_names);
    test_run("sink/a-full-queue-is-counted", test_a_full_queue_is_counted);
    test_run("sink/a-name-waits-once-while-its-old-sink-retires",
             test_a_name_waits_once_while_its_old_sink_retires);
    test_run("sink/a-requests-time-starts-when-it-leaves",
             test_a_requests_time_starts_when_it_leaves);
    test_run("sink/a-request-never-sent-has-not-ended", test_a_request_never_sent_has_not_ended);
    test_run("sink/loki-stream-links-past-65535", test_loki_stream_links_past_65535);
    test_run("sink/loki-streams-hold-what-a-prefix-left", test_loki_streams_hold_what_a_prefix_left);
    test_run("sink/loki-counts-pod-fields-in-a-push", test_loki_counts_pod_fields_in_a_push);
    test_run("sink/loki-promoted-label-streams", test_loki_promoted_label_streams);
    test_run("sink/loki-compact-logfmt", test_loki_compact_logfmt);
    test_run("sink/loki-compact-json", test_loki_compact_json);
    test_run("sink/loki-switch-metadata-cache", test_loki_switch_metadata_cache);
    test_run("sink/loki-reload-queue-limit", test_loki_reload_queue_limit);
    test_run("sink/loki-cuts-a-push-that-outgrew-its-estimate",
             test_loki_cuts_a_push_that_outgrew_its_estimate);
    test_run("sink/loki-estimates-do-not-drop-records", test_loki_estimates_do_not_drop_records);
    test_run("sink/loki-refusals-near-the-push-floor", test_loki_refusals_near_the_push_floor);
    test_run("sink/loki-transient-responses-keep-the-push",
             test_loki_transient_responses_keep_the_push);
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
    test_run("sink/how-an-answer-begins", test_how_an_answer_begins);
    test_run("sink/a-queue-is-passed-as-far-as-there-is-room",
             test_a_queue_is_passed_as_far_as_there_is_room);
    test_run("sink/put-down-hands-then-settles-or-abandons",
             test_put_down_hands_then_settles_or_abandons);
    test_run("sink/put-down-hands-what-is-in-flight-first",
             test_put_down_hands_what_is_in_flight_first);
    test_run("sink/rest-counted-from-the-first-empty-tick",
             test_rest_is_counted_from_the_first_empty_tick);
    test_run("sink/cloud-logging-asks-again-for-a-missing-name",
             test_cloud_logging_asks_again_for_a_missing_name);
    test_run("sink/a-token-waits-for-no-missing-name", test_a_token_waits_for_no_missing_name);
    buf_free(&g_rendered);
}
