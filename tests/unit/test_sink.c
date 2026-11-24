/* test_sink.c -- what every sink shares: the counters, and the words a drop is
 * counted under. The concrete sinks are exercised end to end by the
 * integration suite; this is the common floor they stand on. */
#include <string.h>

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

void suite_sink(void)
{
    test_run("sink/teardown-does-not-acknowledge", test_teardown_does_not_acknowledge);
    test_run("sink/every-reason-exposed-from-the-start", test_every_reason_is_exposed_from_the_start);
    test_run("sink/drop-counted-under-its-reason", test_a_drop_is_counted_under_its_reason);
    test_run("sink/reasons-are-per-sink", test_reasons_are_per_sink);
    test_run("sink/teardown-counts-shutdown", test_records_queued_at_teardown_count_as_shutdown);
    test_run("sink/rest-counted-from-the-first-empty-tick",
             test_rest_is_counted_from_the_first_empty_tick);
    buf_free(&g_rendered);
}
