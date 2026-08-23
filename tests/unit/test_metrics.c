#include <string.h>

#include "metrics.h"
#include "suites.h"
#include "test.h"
#include "util.h"

/* Reused across calls so that a pointer a test is still holding stays valid.
 * Released by the suite rather than left to the exit: memcheck runs here with
 * every leak kind fatal, and "still reachable" is a leak in a program that
 * frees what it owns. */
static buf g_rendered;

/* Renders the registry into a NUL-terminated string the tests can search. */
static char *render(void)
{
    buf_reset(&g_rendered);
    if (metrics_render(&g_rendered) != 0 || buf_putc(&g_rendered, '\0') != 0)
        return NULL;
    return g_rendered.p;
}

static bool contains(const char *haystack, const char *needle)
{
    return haystack && strstr(haystack, needle) != NULL;
}

static void test_counter_unlabelled(void)
{
    metrics_reset();

    metric_family *f = metrics_define("logagent_test_total", METRIC_COUNTER, "A test counter.",
                                      NULL);
    metric        *m = metrics_series(f, NULL);
    CHECK(f != NULL && m != NULL);

    metric_inc(m);
    metric_add(m, 41);
    CHECK_U64(metric_get(m), 42);

    const char *text = render();
    CHECK(contains(text, "# HELP logagent_test_total A test counter.\n"));
    CHECK(contains(text, "# TYPE logagent_test_total counter\n"));
    CHECK(contains(text, "\nlogagent_test_total 42\n"));

    metrics_reset();
}

static void test_labelled_series(void)
{
    metrics_reset();

    metric_family *f = metrics_define("logagent_sink_sent_total", METRIC_COUNTER,
                                      "Records sent per sink.", "sink");
    metric *loki = metrics_series(f, "loki");
    metric *gcp  = metrics_series(f, "gcp");
    CHECK(loki != NULL && gcp != NULL);
    CHECK(loki != gcp);

    /* Asking again for the same label must return the same series, not a new
     * one -- otherwise every call site would fork its own counter. */
    CHECK(metrics_series(f, "loki") == loki);

    metric_add(loki, 10);
    metric_add(gcp, 5);

    const char *text = render();
    CHECK(contains(text, "logagent_sink_sent_total{sink=\"loki\"} 10\n"));
    CHECK(contains(text, "logagent_sink_sent_total{sink=\"gcp\"} 5\n"));
    /* Exposition order follows registration order. */
    const char *a = strstr(text, "sink=\"loki\"");
    const char *b = strstr(text, "sink=\"gcp\"");
    CHECK(a && b && a < b);

    metrics_reset();
}

static void test_define_is_idempotent(void)
{
    metrics_reset();

    metric_family *f1 = metrics_define("logagent_dup", METRIC_GAUGE, "help", NULL);
    metric_family *f2 = metrics_define("logagent_dup", METRIC_GAUGE, "help", NULL);
    CHECK(f1 == f2);

    metric *m = metrics_series(f1, NULL);
    metric_set(m, 7);
    CHECK_U64(metric_get(metrics_series(f2, NULL)), 7);

    metrics_reset();
}

static void test_gauge_semantics(void)
{
    metrics_reset();

    metric *g = metrics_series(metrics_define("logagent_queue_bytes", METRIC_GAUGE,
                                              "Queued bytes.", NULL),
                               NULL);
    metric_set(g, 100);
    metric_sub(g, 30);
    CHECK_U64(metric_get(g), 70);

    /* Gauges are unsigned; subtracting past zero must clamp, not wrap. */
    metric_sub(g, 1000);
    CHECK_U64(metric_get(g), 0);

    const char *text = render();
    CHECK(contains(text, "# TYPE logagent_queue_bytes gauge\n"));
    CHECK(contains(text, "\nlogagent_queue_bytes 0\n"));

    metrics_reset();
}

static void test_null_metric_is_safe(void)
{
    /* metrics_series() returns NULL when the table is full. Every mutator has
     * to tolerate that so no call site needs a NULL check on a hot path. */
    metric_inc(NULL);
    metric_add(NULL, 5);
    metric_set(NULL, 5);
    metric_sub(NULL, 5);
    CHECK_U64(metric_get(NULL), 0);
}

static void test_label_escaping(void)
{
    metrics_reset();

    metric_family *f = metrics_define("logagent_escape_test", METRIC_COUNTER, "Quotes \" and \\.",
                                      "reason");
    metric_inc(metrics_series(f, "a\"b\\c"));

    const char *text = render();
    CHECK(contains(text, "logagent_escape_test{reason=\"a\\\"b\\\\c\"} 1\n"));
    /* HELP text escapes backslashes but leaves quotes alone, per the
     * exposition format. */
    CHECK(contains(text, "# HELP logagent_escape_test Quotes \" and \\\\.\n"));

    metrics_reset();
}

static void test_empty_family_is_omitted(void)
{
    metrics_reset();

    metrics_define("logagent_never_used", METRIC_COUNTER, "No series.", NULL);
    const char *text = render();
    CHECK(!contains(text, "logagent_never_used"));

    metrics_reset();
}

void suite_metrics(void)
{
    test_run("metrics/counter-unlabelled", test_counter_unlabelled);
    test_run("metrics/labelled-series", test_labelled_series);
    test_run("metrics/define-idempotent", test_define_is_idempotent);
    test_run("metrics/gauge-semantics", test_gauge_semantics);
    test_run("metrics/null-metric-safe", test_null_metric_is_safe);
    test_run("metrics/label-escaping", test_label_escaping);
    test_run("metrics/empty-family-omitted", test_empty_family_is_omitted);
    buf_free(&g_rendered);
}
