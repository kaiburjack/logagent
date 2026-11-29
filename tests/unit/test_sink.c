/* test_sink.c -- what every sink shares: the counters, and the words a drop is
 * counted under. The concrete sinks are exercised end to end by the
 * integration suite; this is the common floor they stand on. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "loop.h"
#include "metrics.h"
#include "record.h"
#include "sink.h"
#include "source.h"
#include "suites.h"
#include "test.h"
#include "util.h"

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
    /* And no series without a reason: the family has two labels, always. */
    CHECK(!contains(text, "logagent_sink_dropped_total{sink=\"loki\"}"));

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

/* One request read off a connection as far as its blank line, and answered
 * with a bare status. */
static bool answer_one(int listener, evloop *l, sink *s, int status)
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
    char   resp[128];
    int    len  = snprintf(resp, sizeof(resp),
                           "HTTP/1.1 %d Stub\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                           status);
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

void suite_sink(void)
{
    test_run("sink/teardown-does-not-acknowledge", test_teardown_does_not_acknowledge);
    test_run("sink/a-record-keeps-its-plain-mark", test_a_record_keeps_its_plain_mark);
    test_run("sink/teardown-does-not-acknowledge-what-was-set-aside",
             test_teardown_does_not_acknowledge_what_was_set_aside);
    test_run("sink/every-reason-exposed-from-the-start", test_every_reason_is_exposed_from_the_start);
    test_run("sink/refusals-are-said-once-a-minute", test_refusals_are_said_once_a_minute);
    test_run("sink/drop-counted-under-its-reason", test_a_drop_is_counted_under_its_reason);
    test_run("sink/reasons-are-per-sink", test_reasons_are_per_sink);
    test_run("sink/teardown-counts-shutdown", test_records_queued_at_teardown_count_as_shutdown);
    test_run("sink/rest-counted-from-the-first-empty-tick",
             test_rest_is_counted_from_the_first_empty_tick);
    buf_free(&g_rendered);
}
