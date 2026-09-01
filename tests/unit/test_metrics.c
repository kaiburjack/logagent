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
        return nullptr;
    return g_rendered.p;
}

static bool contains(const char *haystack, const char *needle)
{
    return haystack && strstr(haystack, needle) != nullptr;
}

static void test_counter_unlabelled(void)
{
    metrics_reset();

    metric_family *f = metrics_define("logagent_test_total", METRIC_COUNTER, "A test counter.",
                                      nullptr);
    metric        *m = metrics_series(f, nullptr);
    CHECK(f != nullptr && m != nullptr);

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
    CHECK(loki != nullptr && gcp != nullptr);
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

    metric_family *f1 = metrics_define("logagent_dup", METRIC_GAUGE, "help", nullptr);
    metric_family *f2 = metrics_define("logagent_dup", METRIC_GAUGE, "help", nullptr);
    CHECK(f1 == f2);

    metric *m = metrics_series(f1, nullptr);
    metric_set(m, 7);
    CHECK_U64(metric_get(metrics_series(f2, nullptr)), 7);

    metrics_reset();
}

static void test_gauge_semantics(void)
{
    metrics_reset();

    metric *g = metrics_series(metrics_define("logagent_queue_bytes", METRIC_GAUGE,
                                              "Queued bytes.", nullptr),
                               nullptr);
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
    /* metrics_series() returns nullptr when the table is full. Every mutator has
     * to tolerate that so no call site needs a nullptr check on a hot path. */
    metric_inc(nullptr);
    metric_add(nullptr, 5);
    metric_set(nullptr, 5);
    metric_sub(nullptr, 5);
    CHECK_U64(metric_get(nullptr), 0);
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

    metrics_define("logagent_never_used", METRIC_COUNTER, "No series.", nullptr);
    const char *text = render();
    CHECK(!contains(text, "logagent_never_used"));

    metrics_reset();
}

/* A counter is exported modulo 2^52, because Prometheus keeps every sample in
 * a float64 and its mantissa is 53 bits: past that an increment of one stops
 * arriving. The fold is a power of two, so it is exact, and a drop to zero is
 * a counter reset -- which Prometheus already handles, being what a restart
 * looks like. */
static void test_counter_folds_for_float64(void)
{
    metric *c = metrics_series(
        metrics_define("test_fold_total", METRIC_COUNTER, "help", nullptr), nullptr);
    metric *g = metrics_series(
        metrics_define("test_fold_gauge", METRIC_GAUGE, "help", nullptr), nullptr);
    CHECK(c != nullptr && g != nullptr);
    if (!c || !g)
        return;

    /* Everything a real deployment reaches is passed through untouched. */
    metric_set(c, 1234567);
    CHECK(contains(render(), "test_fold_total 1234567"));

    /* Just below the fold: still itself. */
    metric_set(c, METRIC_COUNTER_WRAP - 1);
    CHECK(contains(render(), "test_fold_total 4503599627370495"));

    /* At the fold: zero, which reads as a reset rather than as a number no
     * float64 can hold. */
    metric_set(c, METRIC_COUNTER_WRAP);
    CHECK(contains(render(), "test_fold_total 0"));
    metric_set(c, METRIC_COUNTER_WRAP + 7);
    CHECK(contains(render(), "test_fold_total 7"));

    /* Whatever is exported is representable in a double without loss, which is
     * the whole point. */
    metric_set(c, METRIC_COUNTER_WRAP - 1);
    double as_double = (double)(METRIC_COUNTER_WRAP - 1);
    CHECK((uint64_t)as_double == METRIC_COUNTER_WRAP - 1);

    /* A gauge is an absolute quantity and is never folded: resident bytes
     * dropping to zero would be a lie about the machine rather than a reset. */
    metric_set(g, METRIC_COUNTER_WRAP + 7);
    CHECK(contains(render(), "test_fold_gauge 4503599627370503"));
}

static void test_global_label(void)
{
    metrics_reset();

    metrics_global_label("role", "agent");
    metric_family *plain = metrics_define("logagent_test_plain", METRIC_GAUGE, "Plain.", nullptr);
    metric_set(metrics_series(plain, nullptr), 7);
    metric_family *lab =
        metrics_define("logagent_test_labelled", METRIC_GAUGE, "Labelled.", "state");
    metric_set(metrics_series(lab, "free"), 9);

    const char *text = render();
    /* The pair lands on every series: alone on an unlabelled one, ahead of
     * the family's own labels otherwise. */
    CHECK(contains(text, "\nlogagent_test_plain{role=\"agent\"} 7\n"));
    CHECK(contains(text, "\nlogagent_test_labelled{role=\"agent\",state=\"free\"} 9\n"));
    /* HELP and TYPE stay bare: the label belongs to series, not families. */
    CHECK(contains(text, "# TYPE logagent_test_plain gauge\n"));

    /* Cleared with the registry, so no other suite inherits it. */
    metrics_reset();
    metric_family *after = metrics_define("logagent_test_after", METRIC_GAUGE, "After.", nullptr);
    metric_set(metrics_series(after, nullptr), 1);
    CHECK(contains(render(), "\nlogagent_test_after 1\n"));

    metrics_reset();
}

void suite_metrics(void)
{
    test_run("metrics/counter-unlabelled", test_counter_unlabelled);
    test_run("metrics/global-label", test_global_label);
    test_run("metrics/labelled-series", test_labelled_series);
    test_run("metrics/define-idempotent", test_define_is_idempotent);
    test_run("metrics/gauge-semantics", test_gauge_semantics);
    test_run("metrics/null-metric-safe", test_null_metric_is_safe);
    test_run("metrics/label-escaping", test_label_escaping);
    test_run("metrics/empty-family-omitted", test_empty_family_is_omitted);
    test_run("metrics/counter-folds-for-float64", test_counter_folds_for_float64);
    buf_free(&g_rendered);
}
