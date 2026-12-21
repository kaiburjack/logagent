#include <stdio.h>
#include <string.h>

#include "memstat.h"
#include "metrics.h"
#include "suites.h"
#include "test.h"
#include "util.h"

static buf g_rendered;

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

    CHECK(metrics_series(f, "loki") == loki);

    metric_add(loki, 10);
    metric_add(gcp, 5);

    const char *text = render();
    CHECK(contains(text, "logagent_sink_sent_total{sink=\"loki\"} 10\n"));
    CHECK(contains(text, "logagent_sink_sent_total{sink=\"gcp\"} 5\n"));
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
    CHECK_U64(metric_get(g), 100);
    metric_set(g, 0);
    CHECK_U64(metric_get(g), 0);

    const char *text = render();
    CHECK(contains(text, "# TYPE logagent_queue_bytes gauge\n"));
    CHECK(contains(text, "\nlogagent_queue_bytes 0\n"));

    metrics_reset();
}

static void test_null_metric_is_safe(void)
{
    metric_inc(nullptr);
    metric_add(nullptr, 5);
    metric_set(nullptr, 5);
    CHECK_U64(metric_get(nullptr), 0);
}

static void test_label_escaping(void)
{
    metrics_reset();

    metric_family *f = metrics_define("logagent_escape_test", METRIC_COUNTER, "Quotes \" and \\.",
                                      "reason");
    metric_inc(metrics_series(f, "a\"b\\c"));
    metric_inc(metrics_series(f, "0123456789abcdef\n\"\\\r\t\xc3\xa9\xff" "end"));
    metric_inc(metrics_series(f, ""));

    const char *text = render();
    CHECK(contains(text, "logagent_escape_test{reason=\"a\\\"b\\\\c\"} 1\n"));
    CHECK(contains(text, "reason=\"0123456789abcdef\\n\\\"\\\\\r\t\xc3\xa9\xef\xbf\xbd" "end\"} 1\n"));
    CHECK(contains(text, "logagent_escape_test{reason=\"\"} 1\n"));
    CHECK(contains(text, "# HELP logagent_escape_test Quotes \" and \\\\.\n"));

    metrics_reset();
}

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

static void test_a_label_value_that_is_not_text_keeps_the_page_readable(void)
{
    metrics_reset();

    metric_family *f = metrics_define("logagent_bytes_test", METRIC_COUNTER, "Bytes.", "pod");
    metric_inc(metrics_series(f, "caf\xc3\xa9"));
    metric_inc(metrics_series(f, "a\xff\xfe" "b"));
    metric_inc(metrics_series(f, "cut\xe2\x82"));
    metric_inc(metrics_series(f, "long\xc0\xaf"));
    metric_inc(metrics_series(f, "half\xed\xa0\x80"));
    metric_inc(metrics_series(f, "\xf0\x9f\x98\x80"));

    const char *text = render();
    CHECK(text != nullptr && is_utf8(text));
    CHECK(contains(text, "logagent_bytes_test{pod=\"caf\xc3\xa9\"} 1\n"));
    CHECK(contains(text, "logagent_bytes_test{pod=\"a\xef\xbf\xbd\xef\xbf\xbd" "b\"} 1\n"));
    CHECK(contains(text, "logagent_bytes_test{pod=\"cut\xef\xbf\xbd\xef\xbf\xbd\"} 1\n"));
    CHECK(contains(text, "logagent_bytes_test{pod=\"long\xef\xbf\xbd\xef\xbf\xbd\"} 1\n"));
    CHECK(contains(text,
                   "logagent_bytes_test{pod=\"half\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\"} 1\n"));
    CHECK(contains(text, "logagent_bytes_test{pod=\"\xf0\x9f\x98\x80\"} 1\n"));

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

static void test_counter_folds_for_float64(void)
{
    metric *c = metrics_series(
        metrics_define("test_fold_total", METRIC_COUNTER, "help", nullptr), nullptr);
    metric *g = metrics_series(
        metrics_define("test_fold_gauge", METRIC_GAUGE, "help", nullptr), nullptr);
    CHECK(c != nullptr && g != nullptr);
    if (!c || !g)
        return;

    metric_set(c, 1234567);
    CHECK(contains(render(), "test_fold_total 1234567"));

    metric_set(c, METRIC_COUNTER_WRAP - 1);
    CHECK(contains(render(), "test_fold_total 4503599627370495"));

    metric_set(c, METRIC_COUNTER_WRAP);
    CHECK(contains(render(), "test_fold_total 0"));
    metric_set(c, METRIC_COUNTER_WRAP + 7);
    CHECK(contains(render(), "test_fold_total 7"));

    metric_set(c, METRIC_COUNTER_WRAP - 1);
    char want[64];
    snprintf(want, sizeof want, "test_fold_total %llu", (unsigned long long)(METRIC_COUNTER_WRAP - 1));
    CHECK(contains(render(), want));

    metric_set(g, METRIC_COUNTER_WRAP + 7);
    CHECK(contains(render(), "test_fold_gauge 4503599627370503"));
    metric_set(g, UINT64_MAX);
    CHECK(contains(render(), "test_fold_gauge 18446744073709551615\n"));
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
    CHECK(contains(text, "\nlogagent_test_plain{role=\"agent\"} 7\n"));
    CHECK(contains(text, "\nlogagent_test_labelled{role=\"agent\",state=\"free\"} 9\n"));
    CHECK(contains(text, "# TYPE logagent_test_plain gauge\n"));

    metrics_reset();
    metric_family *after = metrics_define("logagent_test_after", METRIC_GAUGE, "After.", nullptr);
    metric_set(metrics_series(after, nullptr), 1);
    CHECK(contains(render(), "\nlogagent_test_after 1\n"));

    metrics_reset();
}

static void test_series_index(void)
{
    metrics_reset();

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

    metric_family *g =
        metrics_definev("logagent_test_tuples_too", METRIC_COUNTER, "Tuples.", KEYS, 3);
    metric *g1 = metrics_seriesv(g, t1, 3);
    CHECK(g1 && g1 != m1);
    CHECK(metrics_seriesv(g, t1, 3) == g1);
    CHECK(metrics_seriesv(f, t1, 3) == m1);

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

    metric_add(m1, 7);
    metrics_reset();
    f = metrics_definev("logagent_test_tuples", METRIC_COUNTER, "Tuples.", KEYS, 3);
    metric *again = metrics_seriesv(f, t1, 3);
    CHECK(again != nullptr);
    CHECK_U64(again ? again->value : 1, 0);

    metrics_reset();
}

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

    CHECK(metrics_seriesv(f, a, 5) == ma);
    CHECK(metrics_seriesv(f, none, 1) == mn);
    CHECK(metrics_series(g, "loki") == ms);
    metric *again = metrics_seriesv(f, b, 5);
    CHECK(again != nullptr);
    CHECK_U64(again ? again->value : 1, 0);

    for (unsigned i = 0; i < 20; i++) {
        metrics_keep(&b[1], 4);
        metrics_keep(&a[1], 4);
        CHECK_U64(metrics_sweep(W, 4, 5), 0);
    }
    CHECK(metrics_seriesv(f, a, 5) == ma);
    CHECK_U64(ma->value, 3);

    for (unsigned i = 0; i < 4; i++)
        CHECK_U64(metrics_sweep(W, 4, 5), 0);
    metrics_keep(&a[1], 4);
    metrics_keep(&b[1], 4);
    CHECK_U64(metrics_sweep(W, 4, 5), 0);
    for (unsigned i = 0; i < 4; i++)
        CHECK_U64(metrics_sweep(W, 4, 5), 0);
    CHECK_U64(metrics_sweep(W, 4, 5), 2);
    metrics_reset();
}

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
    CHECK(made > 600 && made < 800);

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

static void test_label_values_read_back_across_freed_numbers(void)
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
    CHECK(metrics_series(keep, "after") != nullptr);
    metrics_reset();
}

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
    CHECK(metrics_seriesv(f, a, 4) != nullptr);
    CHECK_U64(metrics_series_held(), 3);

    metrics_keep(a, 4);
    CHECK_U64(metrics_sweep(W, 4, 1), 1);
    CHECK_U64(metrics_series_held(), 2);
    CHECK_U64(metrics_series_refused(), 0);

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
    CHECK(metrics_seriesv(h, (const char *[]){ "x0", "y0" }, 2) != nullptr);
    CHECK_U64(metrics_series_refused(), 4900 - made);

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

    uint32_t epoch = metrics_epoch();
    for (unsigned i = 0; i < made; i++) {
        snprintf(pod, sizeof(pod), "pod-%u", i);
        metrics_keep((const char *const[]){ "prod", pod, "server", "x" }, 4);
    }
    CHECK_U64(metrics_sweep(W, 4, 1), 0);
    CHECK_U64(metrics_epoch(), epoch);
    CHECK_U64(metrics_series_refused_now(), 2);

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

    unsigned fixed = 0;
    for (unsigned i = 0; i < 160; i++) {
        snprintf(v, sizeof(v), "reason-%u", i % 80);
        fixed += metrics_seriesv(g, (const char *[]){ i < 80 ? "loki" : "es", v }, 2) != nullptr;
    }
    CHECK_U64(fixed, 160);
    CHECK_U64(metrics_series_refused_now(), 1);
    CHECK_U64(metrics_series_held(), made + 160);

    CHECK(!metrics_seriesv(f, (const char *[]){ "prod", "late", "server", "x" }, 4));
    unsigned more = 0;
    for (unsigned i = 0; i < METRICS_SERIES_KEPT_FREE; i++) {
        snprintf(v, sizeof(v), "sink-%u", i);
        more += metrics_seriesv(g, (const char *[]){ v, "rejected" }, 2) != nullptr;
    }
    CHECK_U64(more, METRICS_SERIES_KEPT_FREE - 160);
    CHECK_U64(metrics_series_held(), metrics_series_capacity());

    static const char *const by_sink[] = { "sink" };
    CHECK_U64(metrics_sweep(by_sink, 1, 1), METRICS_SERIES_KEPT_FREE);
    CHECK(!metrics_seriesv(f, (const char *[]){ "prod", "later", "server", "x" }, 4));
    CHECK(metrics_seriesv(g, (const char *[]){ "loki", "rejected" }, 2) != nullptr);
    CHECK_U64(metrics_series_held(), metrics_series_capacity() - METRICS_SERIES_KEPT_FREE + 1);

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
    CHECK(metrics_seriesv(f, (const char *[]){ "prod", "p", "server", "x" }, 4) != nullptr);
    CHECK(!metrics_seriesv(f, (const char *[]){ "prod", "q", "server", "x" }, 4));
    CHECK(!metrics_seriesv(f, (const char *[]){ "prod", "q", "server", "x" }, 4));
    CHECK(metrics_series_refused_now() >= 1);
    for (int sweep = 0; sweep < 2; sweep++) {
        keep_but(made, 0);
        metrics_keep((const char *const[]){ "prod", "p", "server", "x" }, 4);
        (void)metrics_sweep(W, 4, 1);
    }
    CHECK_U64(metrics_series_refused_now(), 0);
    metrics_reset();
}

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
    CHECK(metrics_define(names[0], METRIC_COUNTER, "one of many", nullptr) != nullptr);
    CHECK_U64(metrics_series_refused(), 400 - defined);
    metrics_reset();
}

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

static void test_cgroup_file_pages(void)
{
    memstat_cgroup m = memstat_cgroup_parse(32768,
        "file 16384\ninactive_file 12288\nactive_file 4096\nactive_anon 8192\n");
    CHECK_U64(m.working_set, 20480);
    CHECK_U64(m.active_file, 4096);

    m = memstat_cgroup_parse(0, "active_file 8589934592\ninactive_file 4096");
    CHECK_U64(m.working_set, 0);
    CHECK_U64(m.active_file, UINT64_C(8589934592));

    m = memstat_cgroup_parse(16384, "inactive_file 8192\ntotal_active_file 2048\n");
    CHECK_U64(m.working_set, 8192);
    CHECK_U64(m.active_file, 0);
}

void suite_metrics(void)
{
    test_run("metrics/cgroup-file-pages", test_cgroup_file_pages);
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
    test_run("metrics/label-values-read-back-across-freed-numbers",
             test_label_values_read_back_across_freed_numbers);
    test_run("metrics/the-series-of-a-gone-workload-are-retired",
             test_the_series_of_a_gone_workload_are_retired);
    test_run("metrics/workloads-that-come-and-go-fit-in-the-table",
             test_workloads_that_come_and_go_fit_in_the_table);
    buf_free(&g_rendered);
}
