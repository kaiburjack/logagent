#include <stdio.h>
#include <string.h>

#include "config.h"
#include "memstat.h"
#include "suites.h"
#include "test.h"

static char g_err[CONFIG_ERROR_MAX];

static const char *BASE =
    "sinks:\n"
    "  - name: loki\n"
    "    type: loki\n"
    "    url: http://loki:3100/loki/api/v1/push\n"
    "  - name: out\n"
    "    type: stdout\n"
    "routes:\n"
    "  - match: {}\n"
    "    sinks: [out]\n";

static config *base_config(void)
{
    char    err[CONFIG_ERROR_MAX] = { 0 };
    config *c                     = config_parse(BASE, strlen(BASE), err, sizeof(err));
    if (!c)
        test_failf(__FILE__, __LINE__, "the base configuration did not load: %s", err);
    return c;
}

static config_overlay *parse(const config *base, const char *text)
{
    g_err[0] = '\0';
    return config_overlay_parse(base, text, strlen(text), g_err, sizeof(g_err));
}

static void reject(const config *base, const char *text, const char *hint)
{
    config_overlay *o = parse(base, text);
    CHECK(o == nullptr);
    if (o) {
        config_overlay_free(o);
        return;
    }
    CHECK(g_err[0] != '\0');
    if (hint && !strstr(g_err, hint))
        test_failf(__FILE__, __LINE__, "error \"%s\" does not mention \"%s\"", g_err, hint);
}

static void test_empty_is_the_cleared_overlay(void)
{
    config *base = base_config();
    if (!base)
        return;

    const char *blank[] = { "", "\n", "   \n\t\n", "overrides: []\n" };
    for (size_t i = 0; i < _Countof(blank); i++) {
        config_overlay *o = parse(base, blank[i]);
        CHECK(o != nullptr);
        if (!o) {
            test_failf(__FILE__, __LINE__, "blank[%zu] was refused: %s", i, g_err);
            continue;
        }
        CHECK_U64(config_overlay_rule_count(o), 0);
        CHECK(config_overlay_routes(o)->count == 0);
        config_overlay_free(o);
    }
    config_free(base);
}

static void test_rules_are_bound_like_routes(void)
{
    config *base = base_config();
    if (!base)
        return;

    config_overlay *o = parse(base,
                              "overrides:\n"
                              "  - match: {namespace: payments, container: istio-proxy}\n"
                              "    action: drop\n"
                              "  - match: {label: \"tier=debug\", min_severity: error}\n"
                              "    sinks: [loki]\n");
    CHECK(o != nullptr);
    if (!o) {
        test_failf(__FILE__, __LINE__, "refused: %s", g_err);
        config_free(base);
        return;
    }

    const route_table *t = config_overlay_routes(o);
    CHECK_U64(t->count, 2);
    if (t->count == 2) {
        CHECK(t->rules[0].drop);
        CHECK_STR(t->rules[0].match.namespace_, "payments");
        CHECK_STR(t->rules[0].match.container, "istio-proxy");

        CHECK(!t->rules[1].drop);
        CHECK_U64(t->rules[1].sinks, 1u);
        CHECK_STR(t->rules[1].match.label.key, "tier");
        CHECK_STR(t->rules[1].match.label.value, "debug");
        CHECK(t->rules[1].match.min_severity == LOG_SEV_ERROR);
    }

    CHECK(strstr(config_overlay_text(o), "istio-proxy") != nullptr);
    CHECK_U64(config_overlay_text_len(o), strlen(config_overlay_text(o)));
    CHECK(config_overlay_generation(o) != 0);

    config_overlay_free(o);
    config_free(base);
}

static void test_a_rule_must_not_match_everything(void)
{
    config *base = base_config();
    if (!base)
        return;

    reject(base,
           "overrides:\n"
           "  - match: {}\n"
           "    action: drop\n",
           "shadow");
    reject(base,
           "overrides:\n"
           "  - action: drop\n",
           "shadow");

    config_overlay *o = parse(base,
                              "overrides:\n"
                              "  - match: {namespace: \"*\"}\n"
                              "    action: drop\n");
    CHECK(o != nullptr);
    if (o)
        config_overlay_free(o);

    config_free(base);
}

static void test_sinks_are_resolved_against_the_agent(void)
{
    config *base = base_config();
    if (!base)
        return;

    reject(base,
           "overrides:\n"
           "  - match: {namespace: payments}\n"
           "    sinks: [gcp]\n",
           "not configured");

    reject(base,
           "overrides:\n"
           "  - match: {namespace: payments}\n"
           "    sinks: []\n",
           "action: drop");

    config_free(base);
}

static void test_an_overlay_outlives_the_configuration(void)
{
    config *base = base_config();
    if (!base)
        return;

    char text[] = "overrides:\n"
                  "  - match: {namespace: payments, message: 'order *'}\n"
                  "    sinks: [loki]\n";
    memstat_fail_size(sizeof(config));
    config_overlay *o = parse(base, text);
    memstat_fail_size(0);
    memset(text, 0, sizeof(text));
    CHECK(o != nullptr);
    if (!o) {
        config_free(base);
        return;
    }

    config_free(base);

    const route_table *t = config_overlay_routes(o);
    CHECK_U64(t->count, 1);
    if (t->count == 1) {
        CHECK_STR(t->rules[0].match.namespace_, "payments");
        CHECK_U64(t->rules[0].sinks, 1u);
        pod_identity id = { .namespace_ = (char *)"payments" };
        route_input  in = { .id = &id, .msg = "order 42", .msg_len = 8 };
        CHECK(route_lookup(t, &in, nullptr) == t->rules);
    }
    CHECK(strstr(config_overlay_text(o), "payments") != nullptr);
    CHECK_U64(config_overlay_text_len(o), sizeof(text) - 1);
    CHECK_STR(config_overlay_sink_name(o, 0), "loki");
    CHECK_STR(config_overlay_sink_name(o, 1), "out");
    CHECK(config_overlay_sink_name(o, 2) == nullptr);
    CHECK(config_overlay_sink_name(o, 99) == nullptr);
    config_overlay_free(o);
}

static void test_a_configuration_file_is_not_an_overlay(void)
{
    config *base = base_config();
    if (!base)
        return;

    reject(base,
           "routes:\n"
           "  - match: {namespace: payments}\n"
           "    sinks: [loki]\n",
           "overrides");

    reject(base, "sinks: []\n", "unknown setting");
    reject(base, "overrides: {}\n", "must be a list");
    reject(base, "- match: {}\n", "map");
    reject(base,
           "overrides:\n"
           "  - match: {namespace: payments}\n"
           "    sinks: [loki]\n"
           "    action: drop\n",
           "both");

    config_free(base);
}

static route_rule cfg_rule(uint32_t pos, const char *ns)
{
    route_rule r      = { 0 };
    r.match.namespace_ = ns;
    r.priority         = (pos + 1) * ROUTE_PRIORITY_STEP;
    r.line             = (int)pos + 1;
    return r;
}

static route_rule ov_rule(uint32_t priority, const char *ns)
{
    route_rule r       = { 0 };
    r.match.namespace_ = ns;
    r.priority         = priority;
    r.source           = ROUTE_FROM_OVERRIDE;
    return r;
}

static void check_order(const route_rule *out, uint32_t n, const char *expected)
{
    char got[128] = { 0 };
    size_t at = 0;
    for (uint32_t i = 0; i < n && at + 4 < sizeof(got); i++)
        at += (size_t)snprintf(got + at, sizeof(got) - at, "%s%s", i ? "," : "",
                               out[i].match.namespace_);
    CHECK_STR(got, expected);
}

static void test_priority_orders_the_merge(void)
{
    route_rule base[] = { cfg_rule(0, "a"), cfg_rule(1, "b"), cfg_rule(2, "c") };
    route_table cfg   = { base, 3 };
    route_rule  out[8];
    uint32_t    n = 0;

    route_rule ov0[] = { ov_rule(0, "X") };
    route_table o0   = { ov0, 1 };
    CHECK(route_merge(&cfg, &o0, out, _Countof(out), &n));
    CHECK_U64(n, 4);
    check_order(out, n, "X,a,b,c");

    route_rule ov1[] = { ov_rule(150, "X") };
    route_table o1   = { ov1, 1 };
    CHECK(route_merge(&cfg, &o1, out, _Countof(out), &n));
    check_order(out, n, "a,X,b,c");

    route_rule ov2[] = { ov_rule(200, "X") };
    route_table o2   = { ov2, 1 };
    CHECK(route_merge(&cfg, &o2, out, _Countof(out), &n));
    check_order(out, n, "a,X,b,c");

    route_rule ov3[] = { ov_rule(1000, "X") };
    route_table o3   = { ov3, 1 };
    CHECK(route_merge(&cfg, &o3, out, _Countof(out), &n));
    check_order(out, n, "a,b,c,X");
}

static void test_merge_is_stable(void)
{
    route_rule  base[] = { cfg_rule(0, "a"), cfg_rule(1, "b") };
    route_table cfg    = { base, 2 };

    route_rule  ov[] = { ov_rule(150, "X"), ov_rule(150, "Y"), ov_rule(150, "Z") };
    route_table o    = { ov, 3 };
    route_rule  out[8];
    uint32_t    n = 0;
    CHECK(route_merge(&cfg, &o, out, _Countof(out), &n));
    CHECK_U64(n, 5);
    check_order(out, n, "a,X,Y,Z,b");

    route_rule  mixed[] = { ov_rule(300, "Z"), ov_rule(0, "X"), ov_rule(150, "Y") };
    route_table m       = { mixed, 3 };
    CHECK(route_merge(&cfg, &m, out, _Countof(out), &n));
    check_order(out, n, "X,a,Y,b,Z");
}

static route_rule lc_rule(uint32_t priority, const char *ns)
{
    route_rule r       = { 0 };
    r.match.namespace_ = ns;
    r.priority         = priority;
    r.source           = ROUTE_FROM_LOGCONFIG;
    return r;
}

static void test_merge_ranks_three_sources(void)
{
    route_rule  base[] = { cfg_rule(0, "c") };
    route_table cfg    = { base, 1 };
    route_rule  lc[]   = { lc_rule(100, "L") };
    route_table l      = { lc, 1 };
    route_rule  ov[]   = { ov_rule(100, "O") };
    route_table o      = { ov, 1 };

    const route_table *const tables[] = { &cfg, &l, &o };
    route_rule               out[8];
    uint32_t                 n = 0;
    CHECK(route_merge_n(tables, 3, out, _Countof(out), &n));
    CHECK_U64(n, 3);
    check_order(out, n, "O,L,c");

    route_rule  early[] = { lc_rule(40, "L") };
    route_table e       = { early, 1 };
    const route_table *const tables2[] = { &cfg, &e, &o };
    CHECK(route_merge_n(tables2, 3, out, _Countof(out), &n));
    check_order(out, n, "L,O,c");
}

static void test_default_catchall_sits_behind_the_bands(void)
{
    config *c = config_defaults();
    CHECK(c != nullptr);
    if (!c)
        return;

    route_rule                lc[]     = { lc_rule(40, "L") };
    route_table               doc      = { lc, 1 };
    const route_table *const  tables[] = { &c->routes, &doc };
    route_rule                out[4];
    uint32_t                  n = 0;
    CHECK(route_merge_n(tables, 2, out, _Countof(out), &n));
    CHECK_U64(n, 2);
    CHECK(out[0].source == ROUTE_FROM_LOGCONFIG);
    CHECK_U64(out[1].priority, ROUTE_PRIORITY_STEP);

    config_free(c);
}

static void test_merge_refuses_what_does_not_fit(void)
{
    route_rule  base[] = { cfg_rule(0, "a") };
    route_table cfg    = { base, 1 };
    route_rule  ov[]   = { ov_rule(0, "X") };
    route_table o      = { ov, 1 };
    route_rule  out[1];
    uint32_t    n = 99;

    CHECK(!route_merge(&cfg, &o, out, 1, &n));
    CHECK_U64(n, 99);

    CHECK(route_merge(&cfg, nullptr, out, 1, &n));
    CHECK_U64(n, 1);
}

static void test_priority_is_bound_from_the_document(void)
{
    config *base = base_config();
    if (!base)
        return;

    config_overlay *o = parse(base,
                              "overrides:\n"
                              "  - match: {namespace: a}\n"
                              "    priority: 250\n"
                              "    action: drop\n"
                              "  - match: {namespace: b}\n"
                              "    action: drop\n");
    CHECK(o != nullptr);
    if (!o) {
        test_failf(__FILE__, __LINE__, "refused: %s", g_err);
        config_free(base);
        return;
    }
    const route_table *t = config_overlay_routes(o);
    CHECK_U64(t->count, 2);
    if (t->count == 2) {
        CHECK_U64(t->rules[0].priority, 250);
        CHECK(t->rules[0].source == ROUTE_FROM_OVERRIDE);
        CHECK_U64(t->rules[1].priority, 0);
        CHECK(t->rules[1].source == ROUTE_FROM_OVERRIDE);
    }
    config_overlay_free(o);

    char    err[CONFIG_ERROR_MAX] = { 0 };
    config *c = config_parse(BASE, strlen(BASE), err, sizeof(err));
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(c->routes.count, 1);
        CHECK_U64(c->routes.rules[0].priority, ROUTE_PRIORITY_STEP);
        CHECK(c->routes.rules[0].source == ROUTE_FROM_CONFIG);
        config_free(c);
    }

    static const char NUMBERED[] =
        "sinks:\n  - {name: out, type: stdout}\n"
        "routes:\n  - {match: {}, sinks: [out], priority: 5}\n";
    c = config_parse(NUMBERED, sizeof(NUMBERED) - 1, err, sizeof(err));
    CHECK(c == nullptr);
    if (c)
        config_free(c);
    else if (!strstr(err, "priority"))
        test_failf(__FILE__, __LINE__, "error \"%s\" does not mention \"priority\"", err);

    config_free(base);
}

void suite_overlay(void)
{
    test_run("overlay/empty-is-the-cleared-overlay", test_empty_is_the_cleared_overlay);
    test_run("overlay/rules-are-bound-like-routes", test_rules_are_bound_like_routes);
    test_run("overlay/a-rule-must-not-match-everything", test_a_rule_must_not_match_everything);
    test_run("overlay/sinks-resolved-against-the-agent", test_sinks_are_resolved_against_the_agent);
    test_run("overlay/outlives-the-configuration", test_an_overlay_outlives_the_configuration);
    test_run("overlay/a-config-file-is-not-an-overlay", test_a_configuration_file_is_not_an_overlay);
    test_run("overlay/priority-orders-the-merge", test_priority_orders_the_merge);
    test_run("overlay/merge-is-stable", test_merge_is_stable);
    test_run("overlay/merge-ranks-three-sources", test_merge_ranks_three_sources);
    test_run("overlay/default-catchall-behind-the-bands",
             test_default_catchall_sits_behind_the_bands);
    test_run("overlay/merge-refuses-what-does-not-fit", test_merge_refuses_what_does_not_fit);
    test_run("overlay/priority-is-bound", test_priority_is_bound_from_the_document);
}
