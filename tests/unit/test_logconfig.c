/* test_logconfig.c -- the compiled LogConfig document.
 *
 * The document is machine-written by the control plane, which changes what
 * strictness means: an overlay tolerates what a person plausibly leaves out,
 * this parser refuses it, because an omission here is a compiler bug on the
 * other end of a socket. The cases mirror test_overlay.c where the two share
 * a binder and diverge exactly where the documents do -- version, mandatory
 * priorities, the collect list, and multiline rules that may name labels.
 */
#include <stdio.h>
#include <string.h>

#include "config.h"
#include "edit.h"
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

static config_logconfig *parse(const config *base, const char *text)
{
    g_err[0] = '\0';
    return config_logconfig_parse(base, text, strlen(text), g_err, sizeof(g_err));
}

static void reject(const config *base, const char *text, const char *hint)
{
    config_logconfig *d = parse(base, text);
    CHECK(d == nullptr);
    if (d) {
        config_logconfig_free(d);
        return;
    }
    CHECK(g_err[0] != '\0');
    if (hint && !strstr(g_err, hint))
        test_failf(__FILE__, __LINE__, "error \"%s\" does not mention \"%s\"", g_err, hint);
}

/* ------------------------------------------------------------------------- */

static void test_empty_is_the_cleared_document(void)
{
    config *base = base_config();
    if (!base)
        return;

    /* Deleting the last LogConfig in the cluster pushes an empty document,
     * and it must apply -- silence cannot tell an agent its rules are gone. */
    const char *blank[] = { "", "\n", "   \n\t\n" };
    for (size_t i = 0; i < _Countof(blank); i++) {
        config_logconfig *d = parse(base, blank[i]);
        CHECK(d != nullptr);
        if (!d) {
            test_failf(__FILE__, __LINE__, "blank[%zu] was refused: %s", i, g_err);
            continue;
        }
        CHECK_U64(config_logconfig_rule_count(d), 0);
        CHECK(config_logconfig_routes(d)->count == 0);
        config_logconfig_free(d);
    }
    config_free(base);
}

static void test_version_is_mandatory_and_exact(void)
{
    config *base = base_config();
    if (!base)
        return;

    reject(base, "routes: []\n", "version");
    /* A version 2 document means the meaning changed. Applying the parts this
     * parser recognises would run a policy nobody wrote. */
    reject(base,
           "version: 2\n"
           "routes:\n"
           "  - match: {namespace: a}\n"
           "    priority: 40\n"
           "    sinks: [loki]\n",
           "version");

    config_free(base);
}

static void test_all_four_sections_bind(void)
{
    config *base = base_config();
    if (!base)
        return;

    config_logconfig *d = parse(base,
                                "version: 1\n"
                                "routes:\n"
                                "  - origin: payments/checkout\n"
                                "    priority: 40\n"
                                "    match: {namespace: payments, where: 'label.app == "
                                "\"checkout\"'}\n"
                                "    sinks: [loki]\n"
                                "  - origin: logagent-dev/default\n"
                                "    priority: 80\n"
                                "    match: {namespace: \"*\"}\n"
                                "    sinks: [out]\n"
                                "collect:\n"
                                "  - origin: payments/checkout\n"
                                "    match: {namespace: payments, container: istio-proxy}\n"
                                "    collect: false\n"
                                "multiline:\n"
                                "  - origin: payments/checkout\n"
                                "    match: {namespace: payments, label: app=checkout}\n"
                                "    mode: java\n"
                                "text:\n"
                                "  - origin: payments/checkout\n"
                                "    match: {namespace: payments, container: gw}\n"
                                "    mode: istio\n");
    CHECK(d != nullptr);
    if (!d) {
        test_failf(__FILE__, __LINE__, "refused: %s", g_err);
        config_free(base);
        return;
    }

    const route_table *t = config_logconfig_routes(d);
    CHECK_U64(t->count, 2);
    if (t->count == 2) {
        CHECK(t->rules[0].source == ROUTE_FROM_LOGCONFIG);
        CHECK_STR(t->rules[0].origin, "payments/checkout");
        CHECK_U64(t->rules[0].priority, 40);
        CHECK_U64(t->rules[0].sinks, 1u); /* loki is sink 0 in the base */
        CHECK(t->rules[0].match.where != nullptr);
        CHECK_STR(t->rules[1].match.namespace_, "*");
        CHECK_U64(t->rules[1].priority, 80);
    }

    uint32_t            n  = 0;
    const collect_rule *cr = config_logconfig_collect(d, &n);
    CHECK_U64(n, 1);
    if (n == 1) {
        CHECK(!cr[0].collect);
        CHECK_STR(cr[0].origin, "payments/checkout");
        CHECK_STR(cr[0].match.container, "istio-proxy");
    }

    const multiline_override *ml = config_logconfig_multiline(d, &n);
    CHECK_U64(n, 1);
    if (n == 1) {
        CHECK(ml[0].rule.mode == ML_JAVA);
        /* The built-in guard rails, not any configuration file's: one
         * document must mean the same thing on every node. */
        CHECK_U64(ml[0].rule.flush_timeout_ms, 1000);
        CHECK_U64(ml[0].rule.max_lines, 500);
        CHECK_U64(ml[0].rule.max_bytes, 64u * 1024u);
        CHECK_STR(ml[0].match.label.key, "app");
    }

    const text_override *tx = config_logconfig_text(d, &n);
    CHECK_U64(n, 1);
    if (n == 1)
        CHECK(tx[0].mode == TEXT_ISTIO);

    CHECK_U64(config_logconfig_rule_count(d), 5);
    config_logconfig_free(d);
    config_free(base);
}

static void test_routes_are_strict(void)
{
    config *base = base_config();
    if (!base)
        return;

    /* No priority: a compiled rule that does not say its tier is a compiler
     * bug, and defaulting to zero would jump it into the override band. */
    reject(base,
           "version: 1\n"
           "routes:\n"
           "  - match: {namespace: a}\n"
           "    sinks: [loki]\n",
           "priority");

    /* Match-everything is still refused: the compiler spells a deliberate
     * cluster-wide rule namespace: "*". */
    reject(base,
           "version: 1\n"
           "routes:\n"
           "  - match: {}\n"
           "    priority: 80\n"
           "    sinks: [loki]\n",
           "matches everything");

    config_free(base);
}

/* A resource that names a sink this agent does not have is left out here --
 * every rule it has, in every section -- and the rest of the document is in
 * force: what the control plane does itself when it can check the names,
 * and what it cannot do when it has nothing to check them against. One
 * team's typo is that team's problem, not every team's. */
static void test_a_resource_naming_a_foreign_sink_is_left_out(void)
{
    config *base = base_config();
    if (!base)
        return;

    config_logconfig *d = parse(base,
                                "version: 1\n"
                                "routes:\n"
                                "  - origin: payments/checkout\n"
                                "    priority: 40\n"
                                "    match: {namespace: payments, container: api}\n"
                                "    sinks: [loki]\n"
                                "  - origin: payments/checkout\n"
                                "    priority: 40\n"
                                "    match: {namespace: payments}\n"
                                "    sinks: [out, nowhere]\n"
                                "  - origin: shop/default\n"
                                "    priority: 60\n"
                                "    match: {namespace: shop}\n"
                                "    sinks: [loki]\n"
                                "  - origin: ops/typo\n"
                                "    priority: 60\n"
                                "    match: {namespace: ops}\n"
                                "    sinks: [elsewhere]\n"
                                "collect:\n"
                                "  - origin: payments/checkout\n"
                                "    match: {namespace: payments, container: debug}\n"
                                "    collect: false\n"
                                "  - origin: shop/default\n"
                                "    match: {namespace: shop, container: debug}\n"
                                "    collect: false\n"
                                "multiline:\n"
                                "  - origin: payments/checkout\n"
                                "    match: {namespace: payments}\n"
                                "    mode: java\n"
                                "text:\n"
                                "  - origin: payments/checkout\n"
                                "    match: {namespace: payments}\n"
                                "    mode: istio\n"
                                "  - origin: shop/default\n"
                                "    match: {namespace: shop}\n"
                                "    mode: nginx\n");
    CHECK(d != nullptr);
    if (!d) {
        test_failf(__FILE__, __LINE__, "refused: %s", g_err);
        config_free(base);
        return;
    }

    const route_table *t = config_logconfig_routes(d);
    CHECK_U64(t->count, 1);
    if (t->count == 1)
        CHECK_STR(t->rules[0].origin, "shop/default");
    uint32_t n = 99;
    const collect_rule *c = config_logconfig_collect(d, &n);
    CHECK_U64(n, 1);
    if (n == 1)
        CHECK_STR(c[0].origin, "shop/default");
    config_logconfig_multiline(d, &n);
    CHECK_U64(n, 0);
    const text_override *x = config_logconfig_text(d, &n);
    CHECK_U64(n, 1);
    if (n == 1)
        CHECK(x[0].mode == TEXT_NGINX);
    CHECK_U64(config_logconfig_rule_count(d), 3);

    /* What was left out, and why: the first sink each one named that this
     * agent does not have. */
    const char *origin[4] = { 0 }, *sink[4] = { 0 };
    CHECK_U64(config_logconfig_left_out(d, origin, sink, 4), 2);
    CHECK_STR(origin[0] ? origin[0] : "", "payments/checkout");
    CHECK_STR(sink[0] ? sink[0] : "", "nowhere");
    CHECK_STR(origin[1] ? origin[1] : "", "ops/typo");
    CHECK_STR(sink[1] ? sink[1] : "", "elsewhere");
    /* Counted past what there is room to name. */
    CHECK_U64(config_logconfig_left_out(d, origin, sink, 1), 2);
    config_logconfig_free(d);

    /* A rule that says no resource is its own, alone. */
    d = parse(base,
              "version: 1\n"
              "routes:\n"
              "  - priority: 40\n"
              "    match: {namespace: a}\n"
              "    sinks: [nowhere]\n"
              "  - priority: 40\n"
              "    match: {namespace: b}\n"
              "    sinks: [loki]\n");
    CHECK(d != nullptr);
    if (d) {
        CHECK_U64(config_logconfig_routes(d)->count, 1);
        CHECK_U64(config_logconfig_left_out(d, origin, sink, 4), 1);
        CHECK(origin[0] == nullptr);
        CHECK_STR(sink[0] ? sink[0] : "", "nowhere");
        config_logconfig_free(d);
    }

    /* A document that is wrong in shape is still refused whole, whatever
     * resource the fault is in. */
    reject(base,
           "version: 1\n"
           "routes:\n"
           "  - origin: ops/typo\n"
           "    priority: 60\n"
           "    match: {namespace: ops}\n"
           "    sinks: [elsewhere]\n"
           "    colour: blue\n",
           "colour");

    /* Without a base -- the control plane checking its own output -- sink
     * names are taken on trust and nothing is left out. */
    d = parse(nullptr,
              "version: 1\n"
              "routes:\n"
              "  - origin: ops/typo\n"
              "    priority: 60\n"
              "    match: {namespace: ops}\n"
              "    sinks: [elsewhere]\n");
    CHECK(d != nullptr);
    if (d) {
        CHECK_U64(config_logconfig_routes(d)->count, 1);
        CHECK_U64(config_logconfig_left_out(d, origin, sink, 4), 0);
        config_logconfig_free(d);
    }
    config_free(base);
}

static void test_collect_is_strict(void)
{
    config *base = base_config();
    if (!base)
        return;

    /* The verdict itself is not optional. */
    reject(base,
           "version: 1\n"
           "collect:\n"
           "  - match: {namespace: a}\n",
           "collect");

    /* An unconditional collect: false is the collection analogue of the
     * shadow-everything override. */
    reject(base,
           "version: 1\n"
           "collect:\n"
           "  - match: {}\n"
           "    collect: false\n",
           "matches everything");

    /* Record-scoped conditions cannot decide whether to read a file. */
    reject(base,
           "version: 1\n"
           "collect:\n"
           "  - match: {namespace: a, stream: stderr}\n"
           "    collect: false\n",
           "stream");

    /* Labels are fine: the watcher defers until the pod cache can answer. */
    config_logconfig *d = parse(base,
                                "version: 1\n"
                                "collect:\n"
                                "  - match: {label: noisy=true}\n"
                                "    collect: false\n");
    CHECK(d != nullptr);
    if (!d)
        test_failf(__FILE__, __LINE__, "refused: %s", g_err);
    config_logconfig_free(d);
    config_free(base);
}

static void test_multiline_may_name_labels_but_not_records(void)
{
    config *base = base_config();
    if (!base)
        return;

    /* The relaxation: a configured multiline rule is path-only because the
     * tailer cannot wait, but this list is resolved in the pipeline against
     * pod metadata, so labels are allowed... */
    config_logconfig *d = parse(base,
                                "version: 1\n"
                                "multiline:\n"
                                "  - match: {label: app=checkout}\n"
                                "    mode: python\n");
    CHECK(d != nullptr);
    if (!d)
        test_failf(__FILE__, __LINE__, "refused: %s", g_err);
    config_logconfig_free(d);

    /* ...record conditions are still not: a join rule is per file. */
    reject(base,
           "version: 1\n"
           "multiline:\n"
           "  - match: {min_severity: error}\n"
           "    mode: java\n",
           "min_severity");

    /* And a rule with no mode does nothing, which nobody compiled on purpose. */
    reject(base,
           "version: 1\n"
           "multiline:\n"
           "  - match: {namespace: a}\n",
           "mode");

    /* Pattern rules keep bind_multiline_rule's own checks. */
    reject(base,
           "version: 1\n"
           "multiline:\n"
           "  - match: {namespace: a}\n"
           "    mode: java\n"
           "    start: \"x*\"\n",
           "pattern");

    config_free(base);
}

static void test_text_needs_a_mode(void)
{
    config *base = base_config();
    if (!base)
        return;

    reject(base,
           "version: 1\n"
           "text:\n"
           "  - match: {namespace: a}\n",
           "mode");
    reject(base,
           "version: 1\n"
           "text:\n"
           "  - match: {namespace: a}\n"
           "    mode: csv\n",
           "mode");

    config_free(base);
}

/* The edit section: rules as the ConfigMap's edit section takes them, each
 * with the resource it came from, in the order they apply. */
static void test_edit_rules_bind_with_their_origin(void)
{
    config *base = base_config();
    if (!base)
        return;

    config_logconfig *d = parse(base,
                                "version: 1\n"
                                "edit:\n"
                                "  - origin: logagent-dev/default\n"
                                "    match: {namespace: \"*\", stream: stderr}\n"
                                "    default_severity: error\n"
                                "  - origin: payments/checkout\n"
                                "    match: {namespace: payments, where: 'label.app == "
                                "\"checkout\"'}\n"
                                "    remove: [\"card_hint\", \"debug_*\"]\n"
                                "    rename: {\"usr\": \"user\"}\n"
                                "    set: {\"team\": \"pay \\\"ments\\\"\"}\n"
                                "    severity: warn\n");
    CHECK(d != nullptr);
    if (!d) {
        test_failf(__FILE__, __LINE__, "refused: %s", g_err);
        config_free(base);
        return;
    }
    const edit_table *t = config_logconfig_edit(d);
    CHECK(t != nullptr);
    if (t) {
        CHECK_U64(t->count, 2);
        if (t->count == 2) {
            CHECK_STR(t->rules[0].origin ? t->rules[0].origin : "", "logagent-dev/default");
            CHECK_U64(t->rules[0].act_count, 1);
            CHECK(t->rules[0].acts[0].op == EDIT_SEVERITY);
            CHECK_STR(t->rules[1].origin ? t->rules[1].origin : "", "payments/checkout");
            /* Two removals, a rename, a set and the severity. */
            CHECK_U64(t->rules[1].act_count, 5);
            CHECK(t->rules[1].match.where != nullptr);
            const edit_text *v = t->rules[1].acts[3].arg;
            CHECK_STR(v ? v->s : "", "pay \"ments\"");
        }
        /* What the rules need of the pods, made ready as the ConfigMap's
         * are. */
        CHECK(t->needs_meta);
        CHECK_U64(t->adds, 1);
    }
    CHECK_U64(config_logconfig_rule_count(d), 2);
    config_logconfig_free(d);

    /* Held to what the ConfigMap's rules are held to, and refused whole. */
    reject(base, "version: 1\nedit:\n  - origin: a/b\n    match: {namespace: a}\n", "does nothing");
    reject(base,
           "version: 1\nedit:\n  - origin: a/b\n    match: {namespace: a}\n"
           "    rename: {x: x}\n",
           "the name it has");
    reject(base,
           "version: 1\nedit:\n  - origin: a/b\n    match: {namespace: a}\n"
           "    severity: loud\n",
           "is not a severity");
    reject(base,
           "version: 1\nedit:\n  - origin: a/b\n    match: {namespace: a}\n"
           "    set: {x: y}\n    colour: blue\n",
           "colour");
    config_free(base);
}

/* A resource left out for naming a sink this agent lacks loses its edit
 * rules with the rest. */
static void test_a_foreign_sink_leaves_out_its_edit_rules(void)
{
    config *base = base_config();
    if (!base)
        return;

    config_logconfig *d = parse(base,
                                "version: 1\n"
                                "routes:\n"
                                "  - origin: ops/typo\n"
                                "    priority: 60\n"
                                "    match: {namespace: ops}\n"
                                "    sinks: [elsewhere]\n"
                                "edit:\n"
                                "  - origin: shop/default\n"
                                "    match: {namespace: shop}\n"
                                "    set: {shop: \"1\"}\n"
                                "  - origin: ops/typo\n"
                                "    match: {namespace: ops}\n"
                                "    set: {ops: \"1\"}\n");
    CHECK(d != nullptr);
    if (d) {
        const edit_table *t = config_logconfig_edit(d);
        CHECK_U64(t ? t->count : 99, 1);
        if (t && t->count == 1)
            CHECK_STR(t->rules[0].origin ? t->rules[0].origin : "", "shop/default");
        const char *origin[4] = { 0 }, *sink[4] = { 0 };
        CHECK_U64(config_logconfig_left_out(d, origin, sink, 4), 1);
        CHECK_STR(origin[0] ? origin[0] : "", "ops/typo");
        config_logconfig_free(d);
    }
    config_free(base);
}

/* A pod the rules below ask nothing of. */
static bool any_pod(void *ud, const pod_identity *id)
{
    (void)ud;
    (void)id;
    return true;
}

/* The fields of a record, after the edit rules, as "key=value ...". */
static const char *fields_shown(const log_field *f, uint32_t n)
{
    static char out[512];
    size_t      at = 0;
    out[0]         = '\0';
    for (uint32_t i = 0; i < n && at + 1 < sizeof(out); i++)
        at += (size_t)snprintf(out + at, sizeof(out) - at, "%s%.*s=%.*s", i ? " " : "",
                               (int)f[i].key_len, f[i].key, (int)f[i].val_len, f[i].val);
    return out;
}

/* What edited() makes the file's program in; the test that asks frees it. */
static edit_work g_edited_work;

/* One record through the file's program, or through the rules as written. */
static const char *edited(const edit_table *t, bool written, const char *msg, const char *kind)
{
    static pod_identity id   = { (char *)"shop", (char *)"web-0", (char *)"u", (char *)"app" };
    edit_work          *work = &g_edited_work;
    pod_meta            meta = { .known = any_pod };
    log_field           f[PARSE_MAX_FIELDS];
    f[0]             = (log_field){ "kind", 4, kind, (uint32_t)strlen(kind) };
    f[1]             = (log_field){ "card", 4, "1", 1 };
    route_input in   = { .id          = &id,
                         .stream      = LOG_STREAM_STDOUT,
                         .severity    = LOG_SEV_INFO,
                         .fields      = f,
                         .field_count = 2,
                         .msg         = msg,
                         .msg_len     = strlen(msg) };
    bool        plain = true;
    if (written) {
        edit_apply(t, &meta, &in, f, PARSE_MAX_FIELDS, &plain);
    } else {
        uint16_t trial = 0, steps = edit_program(t, &id, &meta, work);
        CHECK(steps > 1);
        if (steps > 1)
            edit_run(work->prog, &in, f, PARSE_MAX_FIELDS, &plain, &trial);
    }
    return fields_shown(f, in.field_count);
}

/* The rules after a resource that is left out move up in the table, and
 * each keeps its own patterns: a record meets the program made of them as
 * it meets the rules as they are written. */
static void test_edit_rules_after_one_left_out_keep_their_patterns(void)
{
    config *base = base_config();
    if (!base)
        return;

    config_logconfig *d = parse(base,
                                "version: 1\n"
                                "routes:\n"
                                "  - origin: ops/typo\n"
                                "    priority: 60\n"
                                "    match: {namespace: ops}\n"
                                "    sinks: [elsewhere]\n"
                                "edit:\n"
                                "  - origin: ops/typo\n"
                                "    match: {namespace: ops}\n"
                                "    set: {ops: \"1\"}\n"
                                "  - origin: shop/pay\n"
                                "    match: {field: \"kind=pay*\"}\n"
                                "    remove: [card]\n"
                                "  - origin: shop/ship\n"
                                "    match: {field: \"kind=ship*\"}\n"
                                "    set: {carrier: dhl}\n"
                                "  - origin: shop/refund\n"
                                "    match: {message: \"*refund*\"}\n"
                                "    set: {refund: \"1\"}\n"
                                "  - origin: shop/resend\n"
                                "    match: {message: \"*resend*\"}\n"
                                "    set: {resend: \"1\"}\n");
    CHECK(d != nullptr);
    if (!d) {
        test_failf(__FILE__, __LINE__, "did not parse: %s", g_err);
        config_free(base);
        return;
    }
    const edit_table *t = config_logconfig_edit(d);
    CHECK_U64(t ? t->count : 99, 4);
    if (t && t->count == 4) {
        for (int written = 0; written < 2; written++) {
            CHECK_STR(edited(t, written, "paid", "payment"), "kind=payment");
            CHECK_STR(edited(t, written, "sent", "shipping"),
                      "kind=shipping card=1 carrier=dhl");
            CHECK_STR(edited(t, written, "a refund", "x"), "kind=x card=1 refund=1");
            CHECK_STR(edited(t, written, "a resend", "x"), "kind=x card=1 resend=1");
        }
    }
    edit_work_free(&g_edited_work);
    config_logconfig_free(d);
    config_free(base);
}

/* What the rules can add to a record, the ConfigMap's and the resources'
 * together, has to fit beside what a line can have lifted, and a value
 * they set has to be one a line could have. A resource whose edit rules
 * would take a record past it is left out, every rule of it, and every
 * resource that fits is in force, after it too. In the order the rules
 * apply: the first that fit are kept. */
static void test_edit_rules_past_a_records_room_are_left_out(void)
{
    static const char *const ROOMY =
        "parse:\n"
        "  json:\n"
        "    max_fields: 120\n"
        "    max_field_bytes: 16\n"
        "sinks:\n"
        "  - name: out\n"
        "    type: stdout\n"
        "edit:\n"
        "  - set: { a: \"1\", b: \"1\" }\n"
        "routes:\n"
        "  - match: {}\n"
        "    sinks: [out]\n";
    char    err[CONFIG_ERROR_MAX] = { 0 };
    config *base                  = config_parse(ROOMY, strlen(ROOMY), err, sizeof(err));
    CHECK(base != nullptr);
    if (!base) {
        test_failf(__FILE__, __LINE__, "the base did not load: %s", err);
        return;
    }
    /* 120 lifted and 2 the ConfigMap sets: 6 more fit. The cluster's
     * default adds two (a is the ConfigMap's already), shop/wide five more,
     * which is past it, and web/narrow one. */
    config_logconfig *d = parse(base,
                                "version: 1\n"
                                "routes:\n"
                                "  - origin: shop/wide\n"
                                "    priority: 60\n"
                                "    match: {namespace: shop}\n"
                                "    sinks: [out]\n"
                                "edit:\n"
                                "  - origin: logagent-dev/default\n"
                                "    match: {namespace: \"*\"}\n"
                                "    set: {c: \"1\", d: \"1\", a: \"2\"}\n"
                                "  - origin: shop/wide\n"
                                "    match: {namespace: shop}\n"
                                "    set: {e: \"1\", f: \"1\"}\n"
                                "  - origin: shop/wide\n"
                                "    match: {namespace: shop, container: api}\n"
                                "    set: {g: \"1\", h: \"1\", j: \"1\"}\n"
                                "  - origin: web/narrow\n"
                                "    match: {namespace: web}\n"
                                "    set: {i: \"1\"}\n"
                                "    default_severity: info\n"
                                "  - origin: web/long\n"
                                "    match: {namespace: web}\n"
                                "    set: {k: \"seventeen bytes!!\"}\n");
    CHECK(d != nullptr);
    if (d) {
        const edit_table *t = config_logconfig_edit(d);
        CHECK_U64(t ? t->count : 99, 2);
        if (t && t->count == 2) {
            CHECK_STR(t->rules[0].origin ? t->rules[0].origin : "", "logagent-dev/default");
            CHECK_STR(t->rules[1].origin ? t->rules[1].origin : "", "web/narrow");
        }
        /* Its route goes with them. */
        CHECK_U64(config_logconfig_routes(d)->count, 0);
        const char *origin[4] = { 0 }, *sink[4] = { 0 };
        CHECK_U64(config_logconfig_left_out(d, origin, sink, 4), 2);
        CHECK_STR(origin[0] ? origin[0] : "", "shop/wide");
        CHECK(sink[0] == nullptr);
        CHECK_STR(origin[1] ? origin[1] : "", "web/long");
        CHECK(sink[1] == nullptr);
        config_logconfig_free(d);
    }

    /* Without a base nothing is known of the room, and nothing is left
     * out. */
    d = parse(nullptr,
              "version: 1\n"
              "edit:\n"
              "  - origin: shop/wide\n"
              "    match: {namespace: shop}\n"
              "    set: {e: \"1\", f: \"1\"}\n");
    CHECK(d != nullptr);
    if (d) {
        CHECK_U64(config_logconfig_edit(d)->count, 1);
        config_logconfig_free(d);
    }
    config_free(base);
}

static void test_unknown_keys_refuse_the_document(void)
{
    config *base = base_config();
    if (!base)
        return;

    reject(base,
           "version: 1\n"
           "tier: app\n",
           "unknown setting");
    reject(base,
           "version: 1\n"
           "routes:\n"
           "  - match: {namespace: a}\n"
           "    priority: 40\n"
           "    sinks: [loki]\n"
           "    tier: app\n",
           "unknown setting");

    config_free(base);
}

static void test_the_document_outlives_the_configuration(void)
{
    config *base = base_config();
    if (!base)
        return;

    config_logconfig *d = parse(base,
                                "version: 1\n"
                                "routes:\n"
                                "  - origin: a/b\n"
                                "    priority: 60\n"
                                "    match: {namespace: payments}\n"
                                "    sinks: [loki]\n");
    CHECK(d != nullptr);
    if (!d) {
        config_free(base);
        return;
    }

    /* A reload frees the configuration this was parsed against. Nothing in
     * the document may point into that arena. */
    config_free(base);

    const route_table *t = config_logconfig_routes(d);
    CHECK_U64(t->count, 1);
    if (t->count == 1) {
        CHECK_STR(t->rules[0].match.namespace_, "payments");
        CHECK_STR(t->rules[0].origin, "a/b");
        CHECK_U64(t->rules[0].sinks, 1u);
    }
    CHECK(strstr(config_logconfig_document(d), "payments") != nullptr);
    /* The sink names: the one thing here that would still be pointing into
     * the freed arena if they were borrowed rather than copied, and the one
     * thing nothing above reads. */
    CHECK_STR(config_logconfig_sink_name(d, 0), "loki");
    CHECK(config_logconfig_sink_name(d, 99) == nullptr);
    config_logconfig_free(d);
}

static void test_shape_check_without_a_base(void)
{
    /* The control plane validating its own compiled output has no agent
     * configuration; a nullptr base takes sink names on trust, like the
     * overlay's. */
    config_logconfig *d = parse(nullptr,
                                "version: 1\n"
                                "routes:\n"
                                "  - origin: a/b\n"
                                "    priority: 40\n"
                                "    match: {namespace: a}\n"
                                "    sinks: [whatever]\n");
    CHECK(d != nullptr);
    if (!d) {
        test_failf(__FILE__, __LINE__, "refused: %s", g_err);
        return;
    }
    CHECK_U64(config_logconfig_rule_count(d), 1);
    config_logconfig_free(d);
}

/* -------------------------------------------------------- collect_check -- */

/* pod_identity's fields are mutable because they normally point into buffers
 * the watcher owns; a test's literals need the same cast the podcache suite
 * uses. */
static pod_identity id_of(const char *ns, const char *pod, const char *container)
{
    return (pod_identity){ .namespace_ = (char *)ns, .pod = (char *)pod,
                           .container = (char *)container };
}

static void test_collect_check_first_match_wins(void)
{
    collect_rule rules[2] = { 0 };
    rules[0].match.container = "istio-proxy";
    rules[0].collect         = false;
    rules[1].match.namespace_ = "payments";
    rules[1].collect          = true;

    pod_identity id = id_of("payments", "p", "istio-proxy");

    /* The first rule decides; the second never speaks. */
    CHECK(collect_check(rules, 2, &id, nullptr) == COLLECT_SKIP);

    id = id_of("payments", "p", "app");
    CHECK(collect_check(rules, 2, &id, nullptr) == COLLECT_READ);

    id = id_of("other", "p", "app");
    CHECK(collect_check(rules, 2, &id, nullptr) == COLLECT_DEFAULT);
}

static void test_collect_check_unknown_poisons(void)
{
    /* A label rule with no pod cache is undecidable. In front of a decisive
     * match it leaves the answer open -- it might have decided differently --
     * and behind one it is never consulted. */
    collect_rule rules[2] = { 0 };
    rules[0].match.label.key = "noisy";
    rules[0].collect         = false;
    rules[1].match.namespace_ = "payments";
    rules[1].collect          = true;

    pod_identity id = id_of("payments", "p", "c");
    CHECK(collect_check(rules, 2, &id, nullptr) == COLLECT_UNKNOWN);

    /* Swapped, the decisive rule is first and the pending one is shadowed. */
    collect_rule swapped[2] = { rules[1], rules[0] };
    CHECK(collect_check(swapped, 2, &id, nullptr) == COLLECT_READ);

    /* Undecidable with nothing decisive after it: still unknown. */
    id = id_of("other", "p", "c");
    CHECK(collect_check(rules, 2, &id, nullptr) == COLLECT_UNKNOWN);
}

void suite_logconfig(void)
{
    test_run("logconfig/empty-is-the-cleared-document", test_empty_is_the_cleared_document);
    test_run("logconfig/version-is-mandatory-and-exact", test_version_is_mandatory_and_exact);
    test_run("logconfig/all-four-sections-bind", test_all_four_sections_bind);
    test_run("logconfig/routes-are-strict", test_routes_are_strict);
    test_run("logconfig/a-foreign-sink-leaves-out-its-resource",
             test_a_resource_naming_a_foreign_sink_is_left_out);
    test_run("logconfig/collect-is-strict", test_collect_is_strict);
    test_run("logconfig/multiline-labels-not-records",
             test_multiline_may_name_labels_but_not_records);
    test_run("logconfig/text-needs-a-mode", test_text_needs_a_mode);
    test_run("logconfig/unknown-keys-refuse", test_unknown_keys_refuse_the_document);
    test_run("logconfig/edit-rules-bind-with-their-origin", test_edit_rules_bind_with_their_origin);
    test_run("logconfig/a-foreign-sink-leaves-out-its-edit-rules",
             test_a_foreign_sink_leaves_out_its_edit_rules);
    test_run("edit rules after one left out keep their patterns",
             test_edit_rules_after_one_left_out_keep_their_patterns);
    test_run("logconfig/edit-rules-past-a-records-room-are-left-out",
             test_edit_rules_past_a_records_room_are_left_out);
    test_run("logconfig/outlives-the-configuration", test_the_document_outlives_the_configuration);
    test_run("logconfig/shape-check-without-a-base", test_shape_check_without_a_base);
    test_run("logconfig/collect-first-match-wins", test_collect_check_first_match_wins);
    test_run("logconfig/collect-unknown-poisons", test_collect_check_unknown_poisons);
}
