#include <stdio.h>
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

/* Whether `text` is UTF-8 from end to end. */
static bool is_utf8(const char *text)
{
    size_t len = strlen(text);
    for (size_t i = 0; i < len;) {
        size_t n = utf8_seq_len((const unsigned char *)text + i, len - i);
        if (!n)
            return false;
        i += n;
    }
    return true;
}

/* The page is UTF-8 whatever a label value holds. Prometheus refuses a
 * scrape with one label value that is not, and with it every series of the
 * agent: every rule over them goes quiet at once. A byte that begins no
 * sequence, a sequence cut short, an overlong one and half a surrogate pair
 * are each written as U+FFFD, a byte at a time; text that is UTF-8 is written
 * as it is. */
static void test_a_label_value_that_is_not_text_keeps_the_page_readable(void)
{
    metrics_reset();

    metric_family *f = metrics_define("logagent_bytes_test", METRIC_COUNTER, "Bytes.", "pod");
    metric_inc(metrics_series(f, "caf\xc3\xa9"));         /* é */
    metric_inc(metrics_series(f, "a\xff\xfe" "b"));       /* no sequence begins so */
    metric_inc(metrics_series(f, "cut\xe2\x82"));         /* the euro sign, less its last byte */
    metric_inc(metrics_series(f, "long\xc0\xaf"));        /* a slash in two bytes */
    metric_inc(metrics_series(f, "half\xed\xa0\x80"));    /* a high surrogate alone */
    metric_inc(metrics_series(f, "\xf0\x9f\x98\x80"));    /* four bytes, as they should be */

    const char *text = render();
    CHECK(text != nullptr && is_utf8(text));
    CHECK(contains(text, "logagent_bytes_test{pod=\"caf\xc3\xa9\"} 1\n"));
    CHECK(contains(text, "logagent_bytes_test{pod=\"a\xef\xbf\xbd\xef\xbf\xbd" "b\"} 1\n"));
    CHECK(contains(text, "logagent_bytes_test{pod=\"cut\xef\xbf\xbd\xef\xbf\xbd\"} 1\n"));
    CHECK(contains(text, "logagent_bytes_test{pod=\"long\xef\xbf\xbd\xef\xbf\xbd\"} 1\n"));
    CHECK(contains(text,
                   "logagent_bytes_test{pod=\"half\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\"} 1\n"));
    CHECK(contains(text, "logagent_bytes_test{pod=\"\xf0\x9f\x98\x80\"} 1\n"));

    /* And under the label every series carries. */
    metrics_global_label("cluster", "east\xff");
    text = render();
    CHECK(text != nullptr && is_utf8(text));
    CHECK(contains(text, "cluster=\"east\xef\xbf\xbd\""));
    metrics_global_label(nullptr, nullptr);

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
    /* Read back through the exposition, which is where the double would lose
     * it: comparing the constant to its own cast asks nothing of the code. */
    char want[64];
    snprintf(want, sizeof want, "test_fold_total %llu", (unsigned long long)(METRIC_COUNTER_WRAP - 1));
    CHECK(contains(render(), want));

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

static void test_series_index(void)
{
    metrics_reset();

    /* Tuples whose bytes could spell each other stay apart: the index hashes
     * values with a stop after each and a mark for an absent one. */
    static const char *const KEYS[3] = { "a", "b", "c" };
    metric_family *f = metrics_definev("logagent_test_tuples", METRIC_COUNTER, "Tuples.", KEYS, 3);
    const char *t1[3] = { "ab", "c", nullptr };
    const char *t2[3] = { "a", "bc", nullptr };
    const char *t3[3] = { "a", nullptr, "bc" };
    const char *t4[3] = { nullptr, "a", "bc" };
    const char *t5[3] = { "", "abc", nullptr };
    const char *t6[3] = { "abc", "", nullptr };
    metric *m1 = metrics_seriesv(f, t1, 3);
    metric *m2 = metrics_seriesv(f, t2, 3);
    metric *m3 = metrics_seriesv(f, t3, 3);
    metric *m4 = metrics_seriesv(f, t4, 3);
    metric *m5 = metrics_seriesv(f, t5, 3);
    metric *m6 = metrics_seriesv(f, t6, 3);
    CHECK(m1 && m2 && m3 && m4 && m5 && m6);
    CHECK(m1 != m2 && m1 != m3 && m1 != m4 && m1 != m5 && m1 != m6);
    CHECK(m2 != m3 && m2 != m4 && m2 != m5 && m2 != m6);
    CHECK(m3 != m4 && m3 != m5 && m3 != m6 && m4 != m5 && m4 != m6 && m5 != m6);
    CHECK(metrics_seriesv(f, t1, 3) == m1 && metrics_seriesv(f, t4, 3) == m4);
    CHECK(metrics_seriesv(f, t5, 3) == m5 && metrics_seriesv(f, t6, 3) == m6);

    /* The same tuple under another family is another series. */
    metric_family *g =
        metrics_definev("logagent_test_tuples_too", METRIC_COUNTER, "Tuples.", KEYS, 3);
    metric *g1 = metrics_seriesv(g, t1, 3);
    CHECK(g1 && g1 != m1);
    CHECK(metrics_seriesv(g, t1, 3) == g1);
    CHECK(metrics_seriesv(f, t1, 3) == m1);

    /* Many series, then each found again from a fresh copy of its values --
     * the lookup compares bytes, not pointers -- and listed in the order they
     * appeared, which the exposition depends on. */
    enum { MANY = 600 };
    static char    names[MANY][16];
    static metric *made[MANY];
    for (unsigned i = 0; i < MANY; i++) {
        snprintf(names[i], sizeof names[i], "pod-%u", i);
        const char *v[3] = { names[i], i % 2 ? "x" : nullptr, "c" };
        made[i]          = metrics_seriesv(f, v, 3);
        CHECK(made[i] != nullptr);
    }
    for (unsigned i = 0; i < MANY; i++) {
        char copy[16];
        snprintf(copy, sizeof copy, "pod-%u", i);
        const char *v[3] = { copy, i % 2 ? "x" : nullptr, "c" };
        CHECK(metrics_seriesv(f, v, 3) == made[i]);
    }
    const metric *m = f->series;
    for (unsigned skip = 0; skip < 6 && m; skip++)
        m = metric_next(m);
    for (unsigned i = 0; i < MANY; i++) {
        CHECK(m == made[i]);
        m = metric_next(m);
    }
    CHECK(m == nullptr);

    /* A reset empties the index with the table: a lookup afterwards creates
     * afresh rather than handing back a series the reset threw away. */
    metric_add(m1, 7);
    metrics_reset();
    f = metrics_definev("logagent_test_tuples", METRIC_COUNTER, "Tuples.", KEYS, 3);
    metric *again = metrics_seriesv(f, t1, 3);
    CHECK(again != nullptr);
    CHECK_U64(again ? again->value : 1, 0);

    metrics_reset();
}

/* A workload's series go when the workload has: kept at every sweep that is
 * told it is here, retired at the grace-th sweep in a row that is not, and
 * nothing else with them -- not a series of no workload in the same family,
 * not another family's, not the workload still here, which all read back as
 * they were. A retired series asked for again is made afresh at zero, and the
 * epoch has moved, so nothing goes on counting into its slot by number. */
static void test_the_series_of_a_gone_workload_are_retired(void)
{
    metrics_reset();
    static const char *const W[] = { "namespace", "pod", "container", "app" };
    static const char *const K[] = { "reason", "namespace", "pod", "container", "app" };
    metric_family *f = metrics_definev("t_dropped_total", METRIC_COUNTER, "by workload", K, 5);
    metric_family *g = metrics_define("t_sink_total", METRIC_COUNTER, "by sink", "sink");
    const char    *a[] = { "oom", "prod", "api-0", "server", "checkout" };
    const char    *b[] = { "oom", "prod", "api-1", "server", "checkout" };
    const char    *none[] = { "oom" };
    metric        *ma = metrics_seriesv(f, a, 5);
    metric        *mb = metrics_seriesv(f, b, 5);
    metric        *mn = metrics_seriesv(f, none, 1);
    metric        *ms = metrics_series(g, "loki");
    CHECK(ma && mb && mn && ms);
    metric_add(ma, 3);
    metric_add(mb, 4);
    metric_add(mn, 6);
    metric_add(ms, 5);

    uint32_t epoch = metrics_epoch();
    for (unsigned i = 0; i < 4; i++) {
        metrics_keep(&a[1], 4);
        CHECK_U64(metrics_sweep(W, 4, 5), 0);
    }
    CHECK(contains(render(), "pod=\"api-1\""));
    CHECK_U64(metrics_epoch(), epoch);

    metrics_keep(&a[1], 4);
    CHECK_U64(metrics_sweep(W, 4, 5), 1);
    char *r = render();
    CHECK(!contains(r, "pod=\"api-1\""));
    CHECK(contains(r, "t_dropped_total{reason=\"oom\",namespace=\"prod\",pod=\"api-0\","
                      "container=\"server\",app=\"checkout\"} 3\n"));
    CHECK(contains(r, "t_dropped_total{reason=\"oom\"} 6\n"));
    CHECK(contains(r, "t_sink_total{sink=\"loki\"} 5\n"));
    CHECK(metrics_epoch() != epoch);

    /* What is left is found again by its values; what went is made afresh. */
    CHECK(metrics_seriesv(f, a, 5) == ma);
    CHECK(metrics_seriesv(f, none, 1) == mn);
    CHECK(metrics_series(g, "loki") == ms);
    metric *again = metrics_seriesv(f, b, 5);
    CHECK(again != nullptr);
    CHECK_U64(again ? again->value : 1, 0);

    /* Named at every sweep, a workload outlives any number of them. */
    for (unsigned i = 0; i < 20; i++) {
        metrics_keep(&b[1], 4);
        metrics_keep(&a[1], 4);
        CHECK_U64(metrics_sweep(W, 4, 5), 0);
    }
    CHECK(metrics_seriesv(f, a, 5) == ma);
    CHECK_U64(ma->value, 3);

    /* And the sweeps that count are the ones in a row: unnamed four times,
     * named once, it has four more before it goes. */
    for (unsigned i = 0; i < 4; i++)
        CHECK_U64(metrics_sweep(W, 4, 5), 0);
    metrics_keep(&a[1], 4);
    metrics_keep(&b[1], 4);
    CHECK_U64(metrics_sweep(W, 4, 5), 0);
    for (unsigned i = 0; i < 4; i++)
        CHECK_U64(metrics_sweep(W, 4, 5), 0);
    CHECK_U64(metrics_sweep(W, 4, 5), 2); /* the two workloads' series, and not mn */
    metrics_reset();
}

/* A node whose pods come and go makes far more series over its life than the
 * table holds; it is the ones on the node at once that have to fit. Rounds of
 * fresh workloads, each gone by the next, make four times the series the table
 * has room for, twice the label values and more bytes of them than the slabs
 * hold, and every one is made; each round's values read back as written, and
 * so do those of the workloads here throughout, from the slabs the sweeps
 * have packed them into. A value whose number was given back is no value: an
 * empty one made after is one of its own. */
static void test_workloads_that_come_and_go_fit_in_the_table(void)
{
    metrics_reset();
    static const char *const W[] = { "namespace", "pod", "container", "app" };
    metric_family *f = metrics_definev("t_lines_total", METRIC_COUNTER, "by workload", W, 4);
    metric_family *g = metrics_definev("t_bytes_total", METRIC_COUNTER, "by workload", W, 4);
    const char    *dns[] = { "kube-system", "coredns-0", "coredns", "kube-dns" };
    metric        *kept  = metrics_seriesv(f, dns, 4);
    CHECK(kept != nullptr);

    const char    *ops[] = { "ops", "collector-0", "collector", "ops" };
    metric        *later = nullptr;

    enum { ROUNDS = 30, PODS = 300 };
    unsigned made = 0;
    for (unsigned round = 0; round < ROUNDS; round++) {
        for (unsigned i = 0; i < PODS; i++) {
            char pod[48];
            snprintf(pod, sizeof pod, "web-checkout-7d9f8c6b5d-%04u-%04u", round, i);
            const char *v[] = { "prod", pod, "server", "web" };
            metric     *a   = metrics_seriesv(f, v, 4);
            metric     *b   = metrics_seriesv(g, v, 4);
            made += a && b;
            metric_add(a, round + 1);
            metric_add(b, 2 * (round + 1));
        }
        metric_add(metrics_seriesv(f, dns, 4), 1);
        char want[160];
        snprintf(want, sizeof want,
                 "t_bytes_total{namespace=\"prod\",pod=\"web-checkout-7d9f8c6b5d-%04u-%04u\","
                 "container=\"server\",app=\"web\"} %u\n",
                 round, (unsigned)PODS - 1, 2 * (round + 1));
        CHECK(contains(render(), want));
        /* Halfway, a workload that stays: its values are numbered above
         * those the next sweep gives back. */
        if (round == ROUNDS / 2)
            later = metrics_seriesv(g, ops, 4);
        metric_add(later, 1);
        metrics_keep(dns, 4);
        if (later)
            metrics_keep(ops, 4);
        metrics_sweep(W, 4, 1);
    }
    CHECK_U64(made, ROUNDS * PODS);
    CHECK(metrics_seriesv(f, dns, 4) == kept);
    CHECK(later != nullptr && metrics_seriesv(g, ops, 4) == later);
    char *r = render();
    CHECK(contains(r, "t_lines_total{namespace=\"kube-system\",pod=\"coredns-0\","
                      "container=\"coredns\",app=\"kube-dns\"} 30\n"));
    CHECK(contains(r, "t_bytes_total{namespace=\"ops\",pod=\"collector-0\","
                      "container=\"collector\",app=\"ops\"} 15\n"));

    const char *empty[] = { "prod", "late", "server", "" };
    metric_add(metrics_seriesv(f, empty, 4), 1);
    CHECK(contains(render(), "t_lines_total{namespace=\"prod\",pod=\"late\","
                             "container=\"server\",app=\"\"} 1\n"));
    metrics_reset();
}

/* A series names its label values by their number among the interned ones,
 * so the table of those is a ceiling of its own: when it is full, a series
 * with a value not seen before cannot be made -- it is refused, and nothing
 * is half made -- while every series made of values already known still can
 * be, and what was made before reads back as it was written. Six labels a
 * series fills that table before the series table fills. */
static void test_label_values_run_out_before_series_do(void)
{
    metrics_reset();
    static const char *const keys[] = { "a", "b", "c", "d", "e", "f" };
    metric_family *f = metrics_definev("t_wide_total", METRIC_COUNTER, "six labels", keys, 6);
    CHECK(f != nullptr);

    char     v[6][16];
    unsigned made = 0;
    metric  *first = nullptr, *last = nullptr;
    for (unsigned i = 0; i < 2000; i++) {
        const char *vals[6];
        for (unsigned k = 0; k < 6; k++) {
            snprintf(v[k], sizeof(v[k]), "v%u-%u", i, k);
            vals[k] = v[k];
        }
        metric *m = metrics_seriesv(f, vals, 6);
        if (!m)
            break;
        if (!first)
            first = m;
        last = m;
        metric_add(m, i + 1);
        made++;
    }
    /* It stopped, and well short of the series table's own limit. */
    CHECK(made > 600 && made < 800);

    /* Values already known still make a series: the last one's, in a family
     * of its own. */
    metric_family *g = metrics_definev("t_known_total", METRIC_COUNTER, "known values", keys, 6);
    const char    *known[6];
    char           kv[6][16];
    for (unsigned k = 0; k < 6; k++) {
        snprintf(kv[k], sizeof(kv[k]), "v%u-%u", made - 1, k);
        known[k] = kv[k];
    }
    metric *again = metrics_seriesv(g, known, 6);
    CHECK(again != nullptr);
    metric_add(again, 7);

    /* And the first and the last made read back with their own values. */
    buf out = BUF_INIT;
    CHECK(metrics_render(&out) == 0);
    CHECK(buf_putc(&out, '\0') == 0);
    char want[160];
    snprintf(want, sizeof(want),
             "t_wide_total{a=\"v0-0\",b=\"v0-1\",c=\"v0-2\",d=\"v0-3\",e=\"v0-4\",f=\"v0-5\"} 1\n");
    CHECK(strstr(out.p, want) != nullptr);
    snprintf(want, sizeof(want), "t_wide_total{a=\"v%u-0\",b=\"v%u-1\"", made - 1, made - 1);
    CHECK(strstr(out.p, want) != nullptr);
    snprintf(want, sizeof(want), "t_known_total{a=\"v%u-0\"", made - 1);
    CHECK(strstr(out.p, want) != nullptr);
    CHECK(first != nullptr && last != nullptr && metric_next(last) == nullptr);
    buf_free(&out);
    metrics_reset();
}

/* A value given a number a sweep freed lies in a later slab than the values
 * numbered either side of it. Here forty pairs of 2 KB values fill forty
 * slabs, a pair to each, with a small value numbered between the two of
 * each pair. A sweep frees those numbers, and 100-byte values take them,
 * and land in a slab of their own after the pairs. The next sweep packs the
 * values: in the order of their numbers, each 2 KB value would need a slab
 * of its own, eighty in all, past the sixty-four there can be. Packed slab
 * by slab, they need the forty-two they are in. Every value reads back as
 * it was. */
static void test_label_values_repack_in_the_slabs_they_had(void)
{
    metrics_reset();
    static const char *const fill_keys[] = { "w", "a", "b", "c", "d", "e" };
    metric_family *keep  = metrics_define("t_kept_total", METRIC_COUNTER, "kept", "v");
    metric_family *die   = metrics_define("t_gone_total", METRIC_COUNTER, "swept", "w");
    metric_family *die6  = metrics_definev("t_gone6_total", METRIC_COUNTER, "swept", fill_keys, 6);
    CHECK(keep != nullptr && die != nullptr && die6 != nullptr);
    if (!keep || !die || !die6)
        return;

    enum { PAIRS = 40, BIG = 2040, SMALL = 100 };
    static char big[2 * PAIRS][BIG], small[2 * PAIRS][SMALL];
    metric     *pair[2 * PAIRS] = { nullptr }, *between[2 * PAIRS] = { nullptr };
    unsigned    numbered        = 0;
    for (unsigned i = 0; i < 2 * PAIRS; i++) {
        /* 2039 characters and the terminator: two of them and two of the
         * four-byte values between fill a slab to 4088 bytes. */
        snprintf(big[i], BIG, "%c%02u-", i % 2 ? 'm' : 'b', i / 2);
        memset(big[i] + 4, 'x', BIG - 5);
        big[i][BIG - 1] = '\0';
        pair[i]         = metrics_series(keep, big[i]);
        char x[8];
        snprintf(x, sizeof(x), "x%02u", i);
        metric_add(metrics_series(die, x), 1);
        numbered += 2;
        CHECK(pair[i] != nullptr);
    }
    /* The rest of the numbers, to the last, which a kept value takes: only
     * with every number in use is a freed one given out again. */
    char     f[6][8];
    unsigned k = 0;
    while (numbered < 4095) {
        const char *v[6];
        unsigned    n = 0;
        for (; n < 6 && numbered < 4095; n++, numbered++) {
            snprintf(f[n], sizeof(f[n]), "f%04u", k++);
            v[n] = f[n];
        }
        CHECK(metrics_seriesv(die6, v, n) != nullptr);
    }
    metric *last = metrics_series(keep, "t");
    CHECK(last != nullptr);

    CHECK(metrics_sweep((const char *const[]){ "w" }, 1, 1) > 0);
    for (unsigned i = 0; i < 2 * PAIRS; i++) {
        snprintf(small[i], SMALL, "s%02u-", i);
        memset(small[i] + 4, 'y', SMALL - 5);
        small[i][SMALL - 1] = '\0';
        between[i]          = metrics_series(keep, small[i]);
        CHECK(between[i] != nullptr);
        metric_add(between[i], i + 1);
    }
    metric_add(metrics_series(die, "z"), 1);
    CHECK(metrics_sweep((const char *const[]){ "w" }, 1, 1) == 1);

    for (unsigned i = 0; i < 2 * PAIRS; i++) {
        CHECK(metrics_series(keep, big[i]) == pair[i]);
        CHECK(metrics_series(keep, small[i]) == between[i]);
    }
    CHECK(metrics_series(keep, "t") == last);
    char want[160];
    snprintf(want, sizeof(want), "t_kept_total{v=\"%s\"} %u\n", small[2 * PAIRS - 1],
             (unsigned)(2 * PAIRS));
    CHECK(contains(render(), want));
    /* And a value not seen before still finds room. */
    CHECK(metrics_series(keep, "after") != nullptr);
    metrics_reset();
}

/* The registry says how many series it holds and how many it had to refuse:
 * a full table is counters that stop moving, and one line in the log is all
 * that says so otherwise. Held follows what is made and what a sweep
 * retires; refused counts each asking that got nothing, of either table. */
static void test_series_held_and_refused_are_counted(void)
{
    metrics_reset();
    CHECK_U64(metrics_series_held(), 0);
    CHECK_U64(metrics_series_refused(), 0);

    static const char *const W[] = { "namespace", "pod", "container", "app" };
    metric_family *f = metrics_definev("t_read_total", METRIC_COUNTER, "by workload", W, 4);
    metric_family *g = metrics_define("t_sink_total", METRIC_COUNTER, "by sink", "sink");
    const char    *a[] = { "prod", "api-0", "server", "checkout" };
    const char    *b[] = { "prod", "api-1", "server", "checkout" };
    CHECK(metrics_seriesv(f, a, 4) && metrics_seriesv(f, b, 4) && metrics_series(g, "loki"));
    CHECK_U64(metrics_series_held(), 3);
    /* Found again, not made again. */
    CHECK(metrics_seriesv(f, a, 4) != nullptr);
    CHECK_U64(metrics_series_held(), 3);

    /* One workload goes: its series is given back. */
    metrics_keep(a, 4);
    CHECK_U64(metrics_sweep(W, 4, 1), 1);
    CHECK_U64(metrics_series_held(), 2);
    CHECK_U64(metrics_series_refused(), 0);

    /* The table filled, by seventy values of each of two labels, which are
     * few and make 4900 series: each asking past its room is a refusal, and
     * what is held is what there is room for. */
    static const char *const XY[] = { "x", "y" };
    metric_family *h = metrics_definev("t_many_total", METRIC_COUNTER, "many", XY, 2);
    char           x[16], y[16];
    unsigned       made = 0;
    for (unsigned i = 0; i < 4900; i++) {
        snprintf(x, sizeof(x), "x%u", i / 70);
        snprintf(y, sizeof(y), "y%u", i % 70);
        made += metrics_seriesv(h, (const char *[]){ x, y }, 2) != nullptr;
    }
    CHECK(made > 4000 && made < 4900);
    CHECK_U64(metrics_series_held(), 2 + made);
    CHECK_U64(metrics_series_refused(), 4900 - made);
    /* One that is held is still found, and asking for it is no refusal. */
    CHECK(metrics_seriesv(h, (const char *[]){ "x0", "y0" }, 2) != nullptr);
    CHECK_U64(metrics_series_refused(), 4900 - made);

    /* And the pool of label values, which series that share none run out
     * of first. */
    metrics_reset();
    CHECK_U64(metrics_series_held(), 0);
    CHECK_U64(metrics_series_refused(), 0);
    static const char *const keys[] = { "a", "b", "c", "d", "e", "f" };
    metric_family *wide = metrics_definev("t_wide_total", METRIC_COUNTER, "six labels", keys, 6);
    char           wv[6][16];
    made = 0;
    for (unsigned i = 0; i < 1000; i++) {
        const char *vals[6];
        for (unsigned k = 0; k < 6; k++) {
            snprintf(wv[k], sizeof(wv[k]), "v%u-%u", i, k);
            vals[k] = wv[k];
        }
        made += metrics_seriesv(wide, vals, 6) != nullptr;
    }
    CHECK(made > 600 && made < 800);
    CHECK_U64(metrics_series_held(), made);
    CHECK_U64(metrics_series_refused(), 1000 - made);
    metrics_reset();
}

/* A refusal is counted when it happens, and what was refused is missing for
 * as long as the registry has no room: it also says how many it has refused
 * since it last gave room back. Whoever was refused asks again when that
 * moves -- metrics_epoch() -- so the number starts again from there, and is
 * above nothing for as long as something asked for is not there. */
static void test_what_is_refused_is_missing_until_there_is_room(void)
{
    metrics_reset();
    CHECK_U64(metrics_series_refused_now(), 0);
    static const char *const W[] = { "namespace", "pod", "container", "app" };
    metric_family *f = metrics_definev("t_read_total", METRIC_COUNTER, "by workload", W, 4);
    char           pod[24];
    unsigned       made = 0, asked = 0;
    while (asked < 5000) {
        snprintf(pod, sizeof(pod), "pod-%u", asked++);
        if (!metrics_seriesv(f, (const char *[]){ "prod", pod, "server", "x" }, 4))
            break;
        made++;
    }
    CHECK(made > 3000 && made < 4200);
    CHECK_U64(metrics_series_refused(), 1);
    CHECK_U64(metrics_series_refused_now(), 1);
    CHECK(!metrics_seriesv(f, (const char *[]){ "prod", "another", "server", "x" }, 4));
    CHECK_U64(metrics_series_refused_now(), 2);

    /* A sweep that finds every workload still there retires nothing: no
     * room, and what was refused is refused still. */
    uint32_t epoch = metrics_epoch();
    for (unsigned i = 0; i < made; i++) {
        snprintf(pod, sizeof(pod), "pod-%u", i);
        metrics_keep((const char *const[]){ "prod", pod, "server", "x" }, 4);
    }
    CHECK_U64(metrics_sweep(W, 4, 1), 0);
    CHECK_U64(metrics_epoch(), epoch);
    CHECK_U64(metrics_series_refused_now(), 2);

    /* One workload goes: there is room, and nothing is said to be missing
     * until somebody asks and is refused again. What was counted stays. */
    for (unsigned i = 1; i < made; i++) {
        snprintf(pod, sizeof(pod), "pod-%u", i);
        metrics_keep((const char *const[]){ "prod", pod, "server", "x" }, 4);
    }
    CHECK_U64(metrics_sweep(W, 4, 1), 1);
    CHECK(metrics_epoch() != epoch);
    CHECK_U64(metrics_series_refused_now(), 0);
    CHECK_U64(metrics_series_refused(), 2);
    CHECK(metrics_seriesv(f, (const char *[]){ "prod", "another", "server", "x" }, 4) != nullptr);
    CHECK_U64(metrics_series_refused_now(), 0);
    CHECK(!metrics_seriesv(f, (const char *[]){ "prod", "one-more", "server", "x" }, 4));
    CHECK_U64(metrics_series_refused_now(), 1);
    CHECK_U64(metrics_series_refused(), 3);
    metrics_reset();
    CHECK_U64(metrics_series_refused_now(), 0);
}

/* The series a node can have any number of are its workloads', and they do
 * not take the table's last places: a sink a reload adds while workload
 * metrics have filled the table takes its series once, as it starts, and
 * with no place for them would count nothing for as long as it lives. The
 * places kept are for every series that is not a workload's. */
static void test_workload_series_leave_room_for_the_rest(void)
{
    metrics_reset();
    metrics_unbounded_by("pod");
    static const char *const W[] = { "namespace", "pod", "container", "app" };
    metric_family *f = metrics_definev("t_read_total", METRIC_COUNTER, "by workload", W, 4);
    metric_family *g = metrics_definev("t_sink_total", METRIC_COUNTER, "by sink and reason",
                                       (const char *[]){ "sink", "reason" }, 2);
    char           v[24];
    unsigned       made = 0;
    for (unsigned i = 0; i < 5000; i++) {
        snprintf(v, sizeof(v), "pod-%u", i);
        if (!metrics_seriesv(f, (const char *[]){ "prod", v, "server", "x" }, 4))
            break;
        made++;
    }
    CHECK_U64(made, metrics_series_capacity() - METRICS_SERIES_KEPT_FREE);
    CHECK_U64(metrics_series_refused_now(), 1);

    /* A sink's worth of series, and another's: made, each of them. */
    unsigned fixed = 0;
    for (unsigned i = 0; i < 160; i++) {
        snprintf(v, sizeof(v), "reason-%u", i % 80);
        fixed += metrics_seriesv(g, (const char *[]){ i < 80 ? "loki" : "es", v }, 2) != nullptr;
    }
    CHECK_U64(fixed, 160);
    CHECK_U64(metrics_series_refused_now(), 1);
    CHECK_U64(metrics_series_held(), made + 160);

    /* And the kept places are no workload's however many of them are left. */
    CHECK(!metrics_seriesv(f, (const char *[]){ "prod", "late", "server", "x" }, 4));
    /* Past them the table is full for everybody. */
    unsigned more = 0;
    for (unsigned i = 0; i < METRICS_SERIES_KEPT_FREE; i++) {
        snprintf(v, sizeof(v), "sink-%u", i);
        more += metrics_seriesv(g, (const char *[]){ v, "rejected" }, 2) != nullptr;
    }
    CHECK_U64(more, METRICS_SERIES_KEPT_FREE - 160);
    CHECK_U64(metrics_series_held(), metrics_series_capacity());

    /* The sinks go, and their places are given back: kept places still, and
     * no workload's. */
    static const char *const by_sink[] = { "sink" };
    CHECK_U64(metrics_sweep(by_sink, 1, 1), METRICS_SERIES_KEPT_FREE);
    CHECK(!metrics_seriesv(f, (const char *[]){ "prod", "later", "server", "x" }, 4));
    CHECK(metrics_seriesv(g, (const char *[]){ "loki", "rejected" }, 2) != nullptr);
    CHECK_U64(metrics_series_held(), metrics_series_capacity() - METRICS_SERIES_KEPT_FREE + 1);

    /* Without the word, a registry keeps no places: a control plane's. */
    metrics_reset();
    f = metrics_definev("t_read_total", METRIC_COUNTER, "by workload", W, 4);
    made = 0;
    for (unsigned i = 0; i < 5000; i++) {
        snprintf(v, sizeof(v), "pod-%u", i);
        if (!metrics_seriesv(f, (const char *[]){ "prod", v, "server", "x" }, 4))
            break;
        made++;
    }
    CHECK(made > metrics_series_capacity() - METRICS_SERIES_KEPT_FREE);
    metrics_reset();
}

/* What a workload was refused is missing while that workload is here and
 * has not been given it: not after the workload has gone, with nothing of
 * it missing, and not before it has asked again, because room was given
 * back for another. A workload asks again when the registry gives room
 * back, and a quiet one only on its next line. */
static void fill_to_the_kept_places(metric_family *f, unsigned *made)
{
    char v[24];
    *made = 0;
    for (unsigned i = 0; i < 5000; i++) {
        snprintf(v, sizeof(v), "pod-%u", i);
        if (!metrics_seriesv(f, (const char *[]){ "prod", v, "server", "x" }, 4))
            break;
        (*made)++;
    }
}

/* Names every pod filled in but `but`, for the sweep after. */
static void keep_but(unsigned made, unsigned but)
{
    char v[24];
    for (unsigned i = 0; i < made; i++) {
        if (i == but)
            continue;
        snprintf(v, sizeof(v), "pod-%u", i);
        metrics_keep((const char *const[]){ "prod", v, "server", "x" }, 4);
    }
}

static void test_what_is_refused_is_missing_while_its_workload_waits(void)
{
    static const char *const W[] = { "namespace", "pod", "container", "app" };

    /* A Job's pod, refused every series it asked for, done and deleted:
     * nothing of the workloads here is missing. The pod that found the
     * table at its kept places was refused too, and goes the same way. */
    metrics_reset();
    metrics_unbounded_by("pod");
    metric_family *f = metrics_definev("t_read_total", METRIC_COUNTER, "by workload", W, 4);
    unsigned       made;
    fill_to_the_kept_places(f, &made);
    CHECK(!metrics_seriesv(f, (const char *[]){ "prod", "job-1", "server", "x" }, 4));
    CHECK(!metrics_seriesv(f, (const char *[]){ "prod", "job-1", "sidecar", "x" }, 4));
    CHECK_U64(metrics_series_refused_now(), 3);
    keep_but(made, made);
    metrics_keep((const char *const[]){ "prod", "job-1", "server", "x" }, 4);
    CHECK_U64(metrics_sweep(W, 4, 2), 0);
    CHECK_U64(metrics_series_refused_now(), 3);
    for (int sweep = 0; sweep < 2; sweep++) {
        keep_but(made, made);
        CHECK_U64(metrics_sweep(W, 4, 2), 0);
    }
    CHECK_U64(metrics_series_refused_now(), 0);
    CHECK_U64(metrics_series_refused(), 3);

    /* Two quiet pods refused, and another pod's series retired: there is
     * room, and they are missing still, until each has asked and been
     * given its series. */
    metrics_reset();
    metrics_unbounded_by("pod");
    f = metrics_definev("t_read_total", METRIC_COUNTER, "by workload", W, 4);
    fill_to_the_kept_places(f, &made);
    CHECK(!metrics_seriesv(f, (const char *[]){ "prod", "p", "server", "x" }, 4));
    CHECK(!metrics_seriesv(f, (const char *[]){ "prod", "q", "server", "x" }, 4));
    CHECK_U64(metrics_series_refused_now(), 3);
    keep_but(made, 0);
    metrics_keep((const char *const[]){ "prod", "p", "server", "x" }, 4);
    metrics_keep((const char *const[]){ "prod", "q", "server", "x" }, 4);
    CHECK_U64(metrics_sweep(W, 4, 1), 1);
    CHECK(metrics_series_refused_now() >= 2);
    /* p asks and is given its series; q asks twice, refused twice: one
     * series missing, counted once. */
    CHECK(metrics_seriesv(f, (const char *[]){ "prod", "p", "server", "x" }, 4) != nullptr);
    CHECK(!metrics_seriesv(f, (const char *[]){ "prod", "q", "server", "x" }, 4));
    CHECK(!metrics_seriesv(f, (const char *[]){ "prod", "q", "server", "x" }, 4));
    CHECK(metrics_series_refused_now() >= 1);
    /* q goes, and nothing of what is here is missing. */
    for (int sweep = 0; sweep < 2; sweep++) {
        keep_but(made, 0);
        metrics_keep((const char *const[]){ "prod", "p", "server", "x" }, 4);
        (void)metrics_sweep(W, 4, 1);
    }
    CHECK_U64(metrics_series_refused_now(), 0);
    metrics_reset();
}

/* A family past the table of families is not there, and none of its series:
 * that is a refusal too, and counted as one. */
static void test_a_family_with_no_place_is_a_refusal(void)
{
    metrics_reset();
    static char names[400][24];
    unsigned    defined = 0;
    for (unsigned i = 0; i < 400; i++) {
        snprintf(names[i], sizeof(names[i]), "t_family_%u_total", i);
        defined += metrics_define(names[i], METRIC_COUNTER, "one of many", nullptr) != nullptr;
    }
    CHECK(defined >= 200 && defined < 400);
    CHECK_U64(metrics_series_refused(), 400 - defined);
    CHECK_U64(metrics_series_refused_now(), 400 - defined);
    /* One that has its place is found again, and asking is no refusal. */
    CHECK(metrics_define(names[0], METRIC_COUNTER, "one of many", nullptr) != nullptr);
    CHECK_U64(metrics_series_refused(), 400 - defined);
    metrics_reset();
}

/* Every family the source defines has a place: the agent's and the control
 * plane's are not registered by one process, and all of them together still
 * fit with the table's room to spare. */
static void test_the_family_table_has_room(void)
{
    metrics_reset();
    char     names[200][24];
    unsigned made = 0;
    for (unsigned i = 0; i < 200; i++) {
        snprintf(names[i], sizeof(names[i]), "t_family_%u", i);
        made += metrics_define(names[i], METRIC_GAUGE, "one of many", nullptr) != nullptr;
    }
    CHECK_U64(made, 200);
    metrics_reset();
}

void suite_metrics(void)
{
    test_run("metrics/counter-unlabelled", test_counter_unlabelled);
    test_run("metrics/series-index", test_series_index);
    test_run("metrics/global-label", test_global_label);
    test_run("metrics/labelled-series", test_labelled_series);
    test_run("metrics/define-idempotent", test_define_is_idempotent);
    test_run("metrics/gauge-semantics", test_gauge_semantics);
    test_run("metrics/null-metric-safe", test_null_metric_is_safe);
    test_run("metrics/label-escaping", test_label_escaping);
    test_run("metrics/a-label-value-that-is-not-text-keeps-the-page-readable",
             test_a_label_value_that_is_not_text_keeps_the_page_readable);
    test_run("metrics/empty-family-omitted", test_empty_family_is_omitted);
    test_run("metrics/counter-folds-for-float64", test_counter_folds_for_float64);
    test_run("metrics/series-held-and-refused-are-counted",
             test_series_held_and_refused_are_counted);
    test_run("metrics/what-is-refused-is-missing-until-there-is-room",
             test_what_is_refused_is_missing_until_there_is_room);
    test_run("metrics/workload-series-leave-room-for-the-rest",
             test_workload_series_leave_room_for_the_rest);
    test_run("metrics/what-is-refused-is-missing-while-its-workload-waits",
             test_what_is_refused_is_missing_while_its_workload_waits);
    test_run("metrics/a-family-with-no-place-is-a-refusal",
             test_a_family_with_no_place_is_a_refusal);
    test_run("metrics/the-family-table-has-room", test_the_family_table_has_room);
    test_run("metrics/label-values-run-out-before-series-do",
             test_label_values_run_out_before_series_do);
    test_run("metrics/label-values-repack-in-the-slabs-they-had",
             test_label_values_repack_in_the_slabs_they_had);
    test_run("metrics/the-series-of-a-gone-workload-are-retired",
             test_the_series_of_a_gone_workload_are_retired);
    test_run("metrics/workloads-that-come-and-go-fit-in-the-table",
             test_workloads_that_come_and_go_fit_in_the_table);
    buf_free(&g_rendered);
}
