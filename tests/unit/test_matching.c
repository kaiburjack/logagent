/* test_matching.c tests rule matching as a whole.
 *
 * test_route.c covers the fixed conditions and test_expr.c covers the
 * expression language. This file covers the bugs that only show up where the
 * two meet:
 *
 *   - A match block with both must require both.
 *   - There are two ways to check a rule against a pod. One evaluates the
 *     expression and one must not.
 *   - Unknown metadata must stay unknown through a filter that has an
 *     expression.
 *   - Priorities merge two rule tables into one order.
 *   - The proof that every record of a container is dropped. This is the only
 *     part of rule matching where a bug loses logs silently.
 */
#include <stdio.h>
#include <string.h>

#include "config.h"
#include "log.h"
#include "memstat.h"
#include "metrics.h"
#include "pipeline.h"
#include "record.h"
#include "route.h"
#include "sink.h"
#include "source.h"
#include "suites.h"
#include "tailer.h"
#include "test.h"

/* ------------------------------------------------------- a fake pod cache -- */

typedef struct {
    const char *label_key;
    const char *label_value;
    const char *ann_key;
    const char *ann_value;
    bool        known;
    uint32_t    generation; /* a test increments it after changing a field */
} fake_cache;

static bool fake_known(void *ud, const pod_identity *id)
{
    (void)id;
    return ((fake_cache *)ud)->known;
}

static const char *fake_label(void *ud, const pod_identity *id, const char *key)
{
    fake_cache *c = ud;
    (void)id;
    return (c->label_key && strcmp(c->label_key, key) == 0) ? c->label_value : nullptr;
}

static const char *fake_annotation(void *ud, const pod_identity *id, const char *key)
{
    fake_cache *c = ud;
    (void)id;
    return (c->ann_key && strcmp(c->ann_key, key) == 0) ? c->ann_value : nullptr;
}

static uint32_t fake_generation(void *ud)
{
    return ((fake_cache *)ud)->generation;
}

static pod_meta meta_for(fake_cache *c)
{
    return (pod_meta){ .known      = fake_known,
                       .label      = fake_label,
                       .annotation = fake_annotation,
                       .generation = fake_generation,
                       .ud         = c };
}

static pod_identity ID = {
    .namespace_ = (char *)"prod",
    .pod        = (char *)"api-7d9f",
    .pod_uid    = (char *)"uid-1",
    .container  = (char *)"app",
};

static arena g_arena;

static const expr *ex(const char *text)
{
    char        err[192] = { 0 };
    const expr *e        = expr_parse(&g_arena, text, strlen(text), err, sizeof(err));
    if (!e)
        test_failf(__FILE__, __LINE__, "\"%s\" did not parse: %s", text, err);
    return e;
}

/* -------------------------------------- fixed conditions and expressions -- */

/* Checks that a match block with fixed conditions and an expression requires
 * both. A bug here makes a rule match when it should not, or never match.
 * Both look like the rule simply not working. */
static void test_fixed_and_expression_both_hold(void)
{
    fake_cache cache = { .known = true };
    pod_meta   meta  = meta_for(&cache);

    log_field fields[] = { { .key = "response_code", .key_len = 13, .val = "503",
                             .val_len = 3 } };
    route_input in = { .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_ERROR,
                       .fields = fields, .field_count = 1 };

    match_rule m = { 0 };
    m.container  = "app";
    m.where      = ex("response_code >= 500");
    CHECK(match_rule_matches(&m, &in, &meta));

    /* A failing fixed condition alone makes the match fail. */
    m.container = "sidecar";
    CHECK(!match_rule_matches(&m, &in, &meta));

    /* So does a failing expression. */
    m.container = "app";
    m.where     = ex("response_code >= 600");
    CHECK(!match_rule_matches(&m, &in, &meta));

    /* Without an expression, the fixed conditions decide alone. */
    m.where = nullptr;
    CHECK(match_rule_matches(&m, &in, &meta));
}

/* Checks that an expression is a condition, so a rule with one is not a
 * catch-all. Because of this, an override with only `where:` is not refused
 * as matching everything. */
static void test_an_expression_makes_a_rule_specific(void)
{
    match_rule m = { 0 };
    CHECK(!match_rule_is_specific(&m));
    m.where = ex("severity >= warn");
    CHECK(match_rule_is_specific(&m));
}

/* Checks that match_rule_needs_meta and match_rule_is_file_scoped look into
 * the expression. Otherwise a filter that has a label condition only in its
 * expression would never wait for the pod cache. */
static void test_scope_and_meta_see_through_the_expression(void)
{
    match_rule m = { 0 };
    m.container  = "app";
    CHECK(!match_rule_needs_meta(&m));
    CHECK(match_rule_is_file_scoped(&m));

    m.where = ex("label.tier = debug");
    CHECK(match_rule_needs_meta(&m));
    CHECK(match_rule_is_file_scoped(&m));

    m.where = ex("severity >= warn");
    CHECK(!match_rule_needs_meta(&m));
    CHECK(!match_rule_is_file_scoped(&m));

    m.where = ex("response_code = 5*");
    CHECK(!match_rule_is_file_scoped(&m));

    m.where = ex("stream = stderr");
    CHECK(!match_rule_is_file_scoped(&m));
}

/* Checks the two ways to check a rule against a pod, and how they differ.
 *
 * match_rule_check evaluates the expression against an input that has only
 * the pod. That is correct only for a file-scoped expression. A filter's
 * expression is always file-scoped, because the config binder refuses any
 * other. Code that holds a rule that may not be file-scoped must use
 * match_rule_check_pod instead. A severity check without a record does not
 * return "unknown". It returns a definite result for a record that does not
 * exist. */
static void test_pod_check_leaves_the_expression_alone(void)
{
    fake_cache cache = { .known = true };
    pod_meta   meta  = meta_for(&cache);

    match_rule m = { 0 };
    m.container  = "app";
    m.where      = ex("severity >= error");

    /* Checks only the pod. The container matches, so the result is yes. */
    CHECK(match_rule_check_pod(&m, &ID, &meta) == MATCH_YES);

    /* Checks the whole rule against a missing record. Severity zero is below
     * every threshold, so the result is no. Each result is correct for what
     * its function checks, so the caller must call the right function. */
    CHECK(match_rule_check(&m, &ID, &meta) == MATCH_NO);
}

/* Checks that unknown metadata in an expression makes the filter result
 * unknown. The file then waits, instead of being collected or skipped. */
static void test_filter_defers_on_an_expression(void)
{
    fake_cache cache = { .label_key = "collect", .label_value = "true", .known = false };
    pod_meta   meta  = meta_for(&cache);

    match_rule include = { 0 };
    include.where      = ex("label.collect = true");
    filter_set f       = { .include = &include, .include_count = 1 };

    CHECK(filter_check(&f, &ID, &meta) == FILTER_UNKNOWN);

    cache.known = true;
    CHECK(filter_check(&f, &ID, &meta) == FILTER_ACCEPT);

    cache.label_value = "false";
    CHECK(filter_check(&f, &ID, &meta) == FILTER_REJECT);

    /* An exclude that cannot be decided must block acceptance. It must not
     * be treated as "does not exclude". */
    match_rule exclude = { 0 };
    exclude.where      = ex("label.collect = false");
    filter_set g       = { .exclude = &exclude, .exclude_count = 1 };
    cache.known        = false;
    CHECK(filter_check(&g, &ID, &meta) == FILTER_UNKNOWN);
}

/* Checks an "or" in a filter, which is the main reason expressions exist. A
 * file can qualify in two ways, and only one of them must hold. */
static void test_filter_with_an_or(void)
{
    fake_cache cache = { .label_key = "team", .label_value = "payments", .known = true };
    pod_meta   meta  = meta_for(&cache);

    match_rule include = { 0 };
    include.where      = ex("label.team = payments || namespace = infra");
    filter_set f       = { .include = &include, .include_count = 1 };
    CHECK(filter_check(&f, &ID, &meta) == FILTER_ACCEPT);

    cache.label_value = "search";
    CHECK(filter_check(&f, &ID, &meta) == FILTER_REJECT);

    /* The other half of the "or" is enough on its own. */
    pod_identity infra = { .namespace_ = (char *)"infra", .pod = (char *)"x",
                           .container = (char *)"y" };
    CHECK(filter_check(&f, &infra, &meta) == FILTER_ACCEPT);
}

/* ------------------------------------------------------------- route order -- */

static route_rule cfg_rule(uint32_t pos, const char *ns, bool drop)
{
    route_rule r       = { 0 };
    r.match.namespace_ = ns;
    r.priority         = (pos + 1) * ROUTE_PRIORITY_STEP;
    r.drop             = drop;
    r.sinks            = drop ? 0u : 1u;
    return r;
}

/* Checks that merging changes only when a rule is checked, not what it means.
 * A rule placed after a catch-all is never reached. This must be visible in
 * the merged order, so that it does not surprise anyone later. */
static void test_merge_can_place_a_rule_out_of_reach(void)
{
    route_rule  base[] = { cfg_rule(0, "prod", false), cfg_rule(1, nullptr, false) };
    route_table cfg    = { base, 2 };

    route_rule  after[] = { { .match = { .namespace_ = "prod" }, .drop = true,
                              .priority = 999, .source = ROUTE_FROM_OVERRIDE } };
    route_table o       = { after, 1 };

    route_rule out[8];
    uint32_t   n = 0;
    CHECK(route_merge(&cfg, &o, out, _Countof(out), &n));
    CHECK_U64(n, 3);

    /* The catch-all at priority 200 is reached first, so the override at 999
     * is never reached. This is allowed. */
    route_input in = { .id = &ID };
    const route_rule *hit = route_lookup(&(route_table){ out, n }, &in, nullptr);
    CHECK(hit != nullptr);
    if (hit)
        CHECK(!hit->drop);
}

/* ------------------------------------ proving that a file routes nowhere -- */

typedef struct {
    config   *cfg;
    pipeline *pipe;
} rig;

static bool rig_up(rig *r, const char *yaml, fake_cache *cache)
{
    char err[CONFIG_ERROR_MAX] = { 0 };
    r->cfg                     = config_parse(yaml, strlen(yaml), err, sizeof(err));
    if (!r->cfg) {
        test_failf(__FILE__, __LINE__, "configuration did not load: %s", err);
        return false;
    }
    r->pipe = pipeline_new();
    if (!r->pipe) {
        config_free(r->cfg);
        return false;
    }
    pipeline_configure(r->pipe, r->cfg, nullptr, 0);
    if (cache) {
        pod_meta m = meta_for(cache);
        pipeline_set_pod_meta(r->pipe, &m);
    }
    return true;
}

static void rig_down(rig *r)
{
    pipeline_free(r->pipe);
    config_free(r->cfg);
}

/* A sink that keeps the records it receives in its queue. */
static const sink_vtable keeps = { .type = "keeps" };

static bool emit_line(pipeline *p, source *src, uint64_t end, const char *msg)
{
    entry e = { .src          = src,
                .ts_ns        = 1,
                .start_offset = end - 10,
                .end_offset   = end,
                .safe_end     = end,
                .msg          = msg,
                .msg_len      = strlen(msg),
                .line_count   = 1 };
    return pipeline_emit(p, &e);
}

/* Checks that a pod's sink annotation selects sinks by name, also across a
 * reload. The file stores the chosen sinks as their positions in the sink
 * list. A reload may move the sinks, so the positions are looked up again by
 * name. If the pod is still in the cache, the names come from its
 * annotation. If it is not, the names come from the last value of the
 * annotation. This is the case for a pod that is gone while its file is still
 * read. If the old positions were kept, the rest of that file would go to
 * whichever sinks are now at those positions. */
static void test_a_pods_own_sinks_are_names_across_a_reload(void)
{
#define OWN_SINKS(first, second)                                       \
    "enrich:\n"                                                        \
    "  sink_annotation: logagent/sinks\n"                              \
    "sinks:\n"                                                         \
    "  - { name: " first ", type: stdout, path: /dev/null }\n"         \
    "  - { name: " second ", type: stdout, path: /dev/null }\n"        \
    "routes:\n"                                                        \
    "  - { match: {}, sinks: [a] }\n"
    fake_cache cache = { .known      = true,
                         .ann_key    = "logagent/sinks",
                         .ann_value  = "b",
                         .generation = 1 };
    rig r;
    if (!rig_up(&r, OWN_SINKS("a", "b"), &cache))
        return;
    sink a, b;
    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    CHECK(sink_init(&a, "a", &keeps, 8, 1u << 20) && sink_init(&b, "b", &keeps, 8, 1u << 20));
    sink *as_made[] = { &a, &b };
    pipeline_configure(r.pipe, r.cfg, as_made, 2);

    source *src = source_new("/var/log/pods/prod_api-7d9f_uid-1/app/0.log", 1, 7, 64);
    CHECK(src != nullptr);
    if (src) {
        CHECK(emit_line(r.pipe, src, 10, "to the sink the pod named"));
        CHECK_U64(rqueue_len(&b.q), 1);
        CHECK_U64(rqueue_len(&a.q), 0);

        /* The pod is gone from the cache, and a reload lists the sinks in
         * reverse order. */
        cache.known = false;
        char    err[CONFIG_ERROR_MAX] = { 0 };
        config *turned = config_parse(OWN_SINKS("b", "a"), strlen(OWN_SINKS("b", "a")), err,
                                      sizeof(err));
        CHECK(turned != nullptr);
        if (turned) {
            sink *as_turned[] = { &b, &a };
            pipeline_configure(r.pipe, turned, as_turned, 2);
            CHECK(emit_line(r.pipe, src, 20, "still to the sink the pod named"));
            CHECK_U64(rqueue_len(&b.q), 2);
            CHECK_U64(rqueue_len(&a.q), 0);

            /* Reload with the first order, with the pod in the cache again.
             * The annotation is read as usual. */
            cache.known = true;
            cache.generation++;
            pipeline_configure(r.pipe, r.cfg, as_made, 2);
            CHECK(emit_line(r.pipe, src, 30, "and after the next reload"));
            CHECK_U64(rqueue_len(&b.q), 3);
            CHECK_U64(rqueue_len(&a.q), 0);

            /* If a reload removes the sink the pod named, that name is no
             * longer a configured sink. The routing table decides, as it does
             * for a known pod. */
            cache.known = false;
            config *less = config_parse(
                "enrich:\n  sink_annotation: logagent/sinks\n"
                "sinks:\n  - { name: a, type: stdout, path: /dev/null }\n"
                "routes:\n  - { match: {}, sinks: [a] }\n",
                strlen("enrich:\n  sink_annotation: logagent/sinks\n"
                       "sinks:\n  - { name: a, type: stdout, path: /dev/null }\n"
                       "routes:\n  - { match: {}, sinks: [a] }\n"),
                err, sizeof(err));
            CHECK(less != nullptr);
            if (less) {
                sink *only[] = { &a };
                pipeline_configure(r.pipe, less, only, 1);
                CHECK(emit_line(r.pipe, src, 40, "to the table's sink"));
                CHECK_U64(rqueue_len(&b.q), 3);
                CHECK_U64(rqueue_len(&a.q), 1);
                pipeline_configure(r.pipe, r.cfg, as_made, 2);
                config_free(less);
            }

            /* The file keeps the last value of the annotation, not the
             * first. */
            cache.known     = true;
            cache.ann_value = "a";
            cache.generation++;
            CHECK(emit_line(r.pipe, src, 50, "the pod chose again"));
            CHECK_U64(rqueue_len(&a.q), 2);
            cache.known = false;
            pipeline_configure(r.pipe, turned, as_turned, 2);
            CHECK(emit_line(r.pipe, src, 60, "and its last choice stands"));
            CHECK_U64(rqueue_len(&a.q), 3);
            CHECK_U64(rqueue_len(&b.q), 3);
            pipeline_configure(r.pipe, r.cfg, as_made, 2);

            /* When the annotation is removed, the pod names no sinks, and
             * nothing of the old value is kept. */
            cache.known     = true;
            cache.ann_value = "b";
            cache.generation++;
            CHECK(emit_line(r.pipe, src, 70, "to the second sink once more"));
            CHECK_U64(rqueue_len(&b.q), 4);
            cache.ann_value = nullptr;
            cache.generation++;
            CHECK(emit_line(r.pipe, src, 80, "the pod names none"));
            CHECK_U64(rqueue_len(&a.q), 4);
            cache.known = false;
            pipeline_configure(r.pipe, turned, as_turned, 2);
            CHECK(emit_line(r.pipe, src, 90, "and none it is"));
            CHECK_U64(rqueue_len(&a.q), 5);
            CHECK_U64(rqueue_len(&b.q), 4);
            pipeline_configure(r.pipe, r.cfg, as_made, 2);
            config_free(turned);
        }
    }
    sink_destroy(&a);
    sink_destroy(&b);
    if (src)
        source_release(src);
    rig_down(&r);
#undef OWN_SINKS
}

/* Returns whether the record at the head of the sink's queue has the field
 * `key` with the value `val`. */
static bool head_has(const sink *s, const char *key, const char *val)
{
    const record *r = rqueue_peek(&s->q);
    if (!r)
        return false;
    record_field_iter it;
    log_field         f;
    record_fields_begin(r, &it);
    while (record_field_next(&it, &f))
        if (f.key_len == strlen(key) && memcmp(f.key, key, f.key_len) == 0)
            return f.val_len == strlen(val) && memcmp(f.val, val, f.val_len) == 0;
    return false;
}

/* Checks that edit rules that do not fit into a program still apply. Each
 * record is run through the rules as written. That is slower, so the agent
 * logs one warning for the active rules, and
 * logagent_edit_programs_built_total does not count a program. Here the
 * rules name more fields than a program can hold. */
static void test_rules_no_program_holds_are_run_as_written(void)
{
    static char yaml[96 * 1024];
    size_t      at = (size_t)snprintf(yaml, sizeof(yaml),
                                      "sinks:\n  - { name: a, type: stdout, path: /dev/null }\n"
                                      "routes:\n  - { match: {}, sinks: [a] }\n"
                                      "edit:\n");
    for (unsigned rule = 0; rule < 66; rule++) {
        at += (size_t)snprintf(yaml + at, sizeof(yaml) - at, "  - remove: [");
        for (unsigned k = 0; k < 63; k++)
            at += (size_t)snprintf(yaml + at, sizeof(yaml) - at, "%sn%u_%u", k ? ", " : "", rule,
                                   k);
        at += (size_t)snprintf(yaml + at, sizeof(yaml) - at, "]\n");
    }
    /* Add one rule that matches on the pod, so that each file has its own
     * set of rules to compile into a program. */
    snprintf(yaml + at, sizeof(yaml) - at,
             "  - match: { namespace: prod }\n    remove: [gone]\n    set: { marked: \"1\" }\n");

    rig r;
    if (!rig_up(&r, yaml, nullptr))
        return;
    sink a;
    memset(&a, 0, sizeof a);
    CHECK(sink_init(&a, "a", &keeps, 8, 1u << 20));
    sink *sinks[] = { &a };
    pipeline_configure(r.pipe, r.cfg, sinks, 1);
    metric *made = metrics_series(
        metrics_define("logagent_edit_programs_built_total", METRIC_COUNTER, "", nullptr),
        nullptr);
    uint64_t made_was = metric_get(made), warned = log_said_count(LOG_WARN);

    source *src   = source_new("/var/log/pods/prod_api-7d9f_uid-1/app/0.log", 1, 7, 64);
    source *other = nullptr;
    CHECK(src != nullptr);
    if (src) {
        CHECK(emit_line(r.pipe, src, 10, "{\"msg\":\"one\",\"gone\":\"x\",\"kept\":\"y\"}"));
        CHECK_U64(rqueue_len(&a.q), 1);
        CHECK(head_has(&a, "marked", "1"));
        CHECK(head_has(&a, "kept", "y"));
        CHECK(!head_has(&a, "gone", "x"));
        CHECK_U64(metric_get(made), made_was);
        CHECK_U64(log_said_count(LOG_WARN), warned + 1);

        /* The warning is logged once for the rules, not once per record or
         * per file. */
        CHECK(emit_line(r.pipe, src, 20, "{\"msg\":\"two\"}"));
        CHECK_U64(rqueue_len(&a.q), 2);
        other = source_new("/var/log/pods/prod_web-1_uid-2/web/0.log", 1, 8, 64);
        CHECK(other != nullptr);
        if (other) {
            CHECK(emit_line(r.pipe, other, 10, "{\"msg\":\"three\"}"));
            CHECK_U64(rqueue_len(&a.q), 3);
        }
        CHECK_U64(log_said_count(LOG_WARN), warned + 1);
        CHECK_U64(metric_get(made), made_was);
    }
    sink_destroy(&a);
    if (other)
        source_release(other);
    if (src)
        source_release(src);
    rig_down(&r);
}

static const char *SINKS = "sinks:\n"
                           "  - { name: out, type: stdout }\n"
                           "  - { name: other, type: stdout, path: /dev/null }\n";

static bool nowhere(const char *routes, fake_cache *cache, const pod_identity *id)
{
    char yaml[2048];
    snprintf(yaml, sizeof(yaml), "%s%s", SINKS, routes);
    rig r;
    if (!rig_up(&r, yaml, cache))
        return false;
    bool v = pipeline_routes_nowhere(r.pipe, id ? id : &ID);
    rig_down(&r);
    return v;
}

static void test_proof_needs_a_certain_drop(void)
{
    /* A drop rule that certainly applies. No record can get past it. */
    CHECK(nowhere("routes:\n"
                  "  - { match: {container: app}, action: drop }\n"
                  "  - { match: {}, sinks: [out] }\n",
                  nullptr, nullptr));

    /* The same rule for another container decides nothing here. */
    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: sidecar}, action: drop }\n"
                   "  - { match: {}, sinks: [out] }\n",
                   nullptr, nullptr));

    /* A rule that drops only *some* records is not a proof, because the
     * other records are shipped. */
    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: app, min_severity: error}, action: drop }\n"
                   "  - { match: {}, sinks: [out] }\n",
                   nullptr, nullptr));
    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: app, stream: stderr}, action: drop }\n"
                   "  - { match: {}, sinks: [out] }\n",
                   nullptr, nullptr));
    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: app, field: \"code=5*\"}, action: drop }\n"
                   "  - { match: {}, sinks: [out] }\n",
                   nullptr, nullptr));

    /* A delivering rule *before* the drop decides the other way, whatever
     * follows. */
    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: app}, sinks: [out] }\n"
                   "  - { match: {container: app}, action: drop }\n",
                   nullptr, nullptr));

    /* A glob that matches counts as certain. */
    CHECK(nowhere("routes:\n"
                  "  - { match: {pod: \"api-*\"}, action: drop }\n"
                  "  - { match: {}, sinks: [out] }\n",
                  nullptr, nullptr));
}

/* Checks the main bug this file guards against. A rule whose expression reads
 * the record must never be evaluated against a missing record. That would
 * make the rule look like it does not apply. The drop rule after it would then
 * "prove" that the file can be skipped, although its error records would
 * have been shipped. */
static void test_proof_never_judges_a_record_scoped_expression(void)
{
    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: app, where: \"severity >= error\"}, sinks: [out] }\n"
                   "  - { match: {container: app}, action: drop }\n",
                   nullptr, nullptr));
    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: app, where: \"response_code >= 500\"}, sinks: [out] }\n"
                   "  - { match: {container: app}, action: drop }\n",
                   nullptr, nullptr));
    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: app, where: \"stream = stderr\"}, sinks: [out] }\n"
                   "  - { match: {container: app}, action: drop }\n",
                   nullptr, nullptr));

    /* A record-scoped expression also must not make a *drop* rule look
     * certain. */
    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: app, where: \"severity >= trace\"}, action: drop }\n"
                   "  - { match: {}, sinks: [out] }\n",
                   nullptr, nullptr));

    /* A file-scoped expression can be decided from the pod alone, so it may
     * prove the case. */
    CHECK(nowhere("routes:\n"
                  "  - { match: {where: \"container = app\"}, action: drop }\n"
                  "  - { match: {}, sinks: [out] }\n",
                  nullptr, nullptr));
    CHECK(!nowhere("routes:\n"
                   "  - { match: {where: \"container = sidecar\"}, action: drop }\n"
                   "  - { match: {}, sinks: [out] }\n",
                   nullptr, nullptr));
}

/* Checks that a condition the pod cache cannot decide yet counts as "may
 * apply", in both directions. It cannot rule out a delivering rule, and it
 * cannot make a drop rule certain. */
static void test_proof_is_conservative_about_unknown_metadata(void)
{
    fake_cache unknown = { .label_key = "tier", .label_value = "debug", .known = false };

    /* The drop rule may or may not apply, so nothing is proved. */
    CHECK(!nowhere("routes:\n"
                   "  - { match: {label: \"tier=debug\"}, action: drop }\n"
                   "  - { match: {}, sinks: [out] }\n",
                   &unknown, nullptr));

    /* A delivering rule that may apply keeps the file being read, even when
     * a certain drop follows it. */
    CHECK(!nowhere("routes:\n"
                   "  - { match: {label: \"tier=debug\"}, sinks: [out] }\n"
                   "  - { match: {container: app}, action: drop }\n",
                   &unknown, nullptr));

    /* Once the pod is in the cache, the same configurations are decided. */
    fake_cache known = { .label_key = "tier", .label_value = "debug", .known = true };
    CHECK(nowhere("routes:\n"
                  "  - { match: {label: \"tier=debug\"}, action: drop }\n"
                  "  - { match: {}, sinks: [out] }\n",
                  &known, nullptr));

    fake_cache other = { .label_key = "tier", .label_value = "prod", .known = true };
    CHECK(!nowhere("routes:\n"
                   "  - { match: {label: \"tier=debug\"}, action: drop }\n"
                   "  - { match: {}, sinks: [out] }\n",
                   &other, nullptr));
}

/* Checks that matching no rule is not a proof, on purpose. Such records are
 * dropped as unrouted. Their counter only grows while the file is read, and
 * that counter shows that someone forgot a catch-all rule. */
static void test_no_matching_route_is_not_a_proof(void)
{
    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: sidecar}, sinks: [out] }\n",
                   nullptr, nullptr));
    CHECK(!nowhere("routes:\n"
                   "  - { match: {namespace: other}, action: drop }\n",
                   nullptr, nullptr));
}

static bool delivers_now(const char *routes, fake_cache *cache)
{
    char yaml[2048];
    snprintf(yaml, sizeof(yaml), "%s%s", SINKS, routes);
    rig r;
    if (!rig_up(&r, yaml, cache))
        return false;
    bool v = pipeline_delivers_now(r.pipe, &ID);
    rig_down(&r);
    return v;
}

/* Checks pipeline_delivers_now. While the active rules are not final, a file
 * is read only if this returns true. It returns whether the file's records
 * reach a sink, based on what is known about the pod now. A record that
 * matches no rule is not delivered. A rule that waits for the pod cache does
 * not count. Conditions on the record itself do not prevent delivery. */
static void test_delivers_now_by_what_is_known(void)
{
    CHECK(delivers_now("routes:\n"
                       "  - { match: {}, sinks: [out] }\n",
                       nullptr));
    /* Some records pass a minimum severity, so the file is delivered. */
    CHECK(delivers_now("routes:\n"
                       "  - { match: {container: app, min_severity: warn}, sinks: [out] }\n",
                       nullptr));
    /* No rule matches, so the records would be dropped as unrouted. */
    CHECK(!delivers_now("routes:\n"
                        "  - { match: {namespace: kube-system}, sinks: [out] }\n",
                        nullptr));
    /* A certain drop before all other rules. */
    CHECK(!delivers_now("routes:\n"
                        "  - { match: {namespace: prod}, action: drop }\n"
                        "  - { match: {}, sinks: [out] }\n",
                        nullptr));
    /* A drop that may not apply does not drop anything for certain. */
    CHECK(delivers_now("routes:\n"
                       "  - { match: {namespace: prod, min_severity: warn}, action: drop }\n"
                       "  - { match: {}, sinks: [out] }\n",
                       nullptr));

    /* A label the cache cannot decide yet does not count, whether a certain
     * drop or the end of the table follows it. */
    fake_cache unknown = { .label_key = "app", .label_value = "checkout", .known = false };
    CHECK(!delivers_now("routes:\n"
                        "  - { match: {label: \"app=checkout\"}, sinks: [out] }\n"
                        "  - { match: {}, action: drop }\n",
                        &unknown));
    CHECK(!delivers_now("routes:\n"
                        "  - { match: {label: \"app=checkout\"}, sinks: [out] }\n",
                        &unknown));
    /* Neither does an expression that reads the pod's labels for each
     * record. */
    CHECK(!delivers_now("routes:\n"
                        "  - { match: {where: \"label.app = checkout && severity >= warn\"}, "
                        "sinks: [out] }\n",
                        &unknown));
    /* Once the pod is in the cache, the label decides. */
    fake_cache known = { .label_key = "app", .label_value = "checkout", .known = true };
    CHECK(delivers_now("routes:\n"
                       "  - { match: {label: \"app=checkout\"}, sinks: [out] }\n",
                       &known));
    CHECK(delivers_now("routes:\n"
                       "  - { match: {where: \"label.app = checkout && severity >= warn\"}, "
                       "sinks: [out] }\n",
                       &known));

    /* A known pod's sink annotation decides the result either way. An
     * unknown pod's annotation is not used, because the record path does not
     * use it either. */
    fake_cache none = { .ann_key = "logagent.dev/sinks", .ann_value = "none", .known = true };
    CHECK(!delivers_now("routes:\n"
                        "  - { match: {}, sinks: [out] }\n",
                        &none));
    fake_cache named = { .ann_key = "logagent.dev/sinks", .ann_value = "other", .known = true };
    CHECK(delivers_now("routes:\n"
                       "  - { match: {}, action: drop }\n",
                       &named));
    fake_cache named_unknown = { .ann_key = "logagent.dev/sinks", .ann_value = "other",
                                 .known = false };
    CHECK(!delivers_now("routes:\n"
                        "  - { match: {}, action: drop }\n",
                        &named_unknown));
}

/* Checks that the proof follows the sink annotation. If a pod's annotation is
 * "none", the result is decided without the routing table. If the annotation
 * names a sink, the result is decided the other way. The annotation overrides
 * the table in both cases. */
static void test_proof_follows_the_sink_annotation(void)
{
    fake_cache none = { .ann_key = "logagent.dev/sinks", .ann_value = "none", .known = true };
    CHECK(nowhere("routes:\n"
                  "  - { match: {}, sinks: [out] }\n",
                  &none, nullptr));

    fake_cache named = { .ann_key = "logagent.dev/sinks", .ann_value = "out", .known = true };
    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: app}, action: drop }\n"
                   "  - { match: {}, sinks: [out] }\n",
                   &named, nullptr));

    /* A name that is not a configured sink is a typo, not a request to ship
     * nowhere. The table decides, exactly as on the record path. With a table
     * that delivers, the file is read. With a table that drops, it is not. */
    fake_cache bogus = { .ann_key = "logagent.dev/sinks", .ann_value = "nowhere", .known = true };
    CHECK(!nowhere("routes:\n"
                   "  - { match: {}, sinks: [out] }\n",
                   &bogus, nullptr));
    CHECK(nowhere("routes:\n"
                  "  - { match: {}, action: drop }\n",
                  &bogus, nullptr));

    /* A typo next to a real name is ignored. The real name decides. */
    fake_cache mixed = { .ann_key = "logagent.dev/sinks", .ann_value = "nowhere, out",
                         .known   = true };
    CHECK(!nowhere("routes:\n"
                   "  - { match: {}, action: drop }\n",
                   &mixed, nullptr));

    /* An unknown pod's annotation cannot be read, and it could name a sink.
     * So no drop in the table proves anything about the pod. A pod deleted
     * while its file is still read is no longer in the cache. Its last
     * annotation still routes the rest of the file, because the record path
     * keeps the last override it read. */
    fake_cache unknown = { .ann_key = "logagent.dev/sinks", .ann_value = "none", .known = false };
    CHECK(!nowhere("routes:\n"
                   "  - { match: {}, sinks: [out] }\n",
                   &unknown, nullptr));
    CHECK(!nowhere("routes:\n"
                   "  - { match: {}, action: drop }\n",
                   &unknown, nullptr));
    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: app}, action: drop }\n"
                   "  - { match: {}, sinks: [out] }\n",
                   &unknown, nullptr));
}

/* Checks that an override changes the result. A drop rule pushed from the
 * control plane must be able to stop a file from being read. */
static void test_proof_sees_overrides(void)
{
    char yaml[2048];
    snprintf(yaml, sizeof(yaml), "%sroutes:\n  - { match: {}, sinks: [out] }\n", SINKS);

    rig r;
    if (!rig_up(&r, yaml, nullptr))
        return;
    CHECK(!pipeline_routes_nowhere(r.pipe, &ID));

    char            err[CONFIG_ERROR_MAX] = { 0 };
    static const char DOC[] = "overrides:\n  - match: {container: app}\n    action: drop\n";
    config_overlay *o = config_overlay_parse(r.cfg, DOC, sizeof(DOC) - 1, err, sizeof(err));
    CHECK(o != nullptr);
    if (o) {
        CHECK(pipeline_set_overlay(r.pipe, config_overlay_routes(o)));
        CHECK(pipeline_routes_nowhere(r.pipe, &ID));

        /* Clearing the override makes the file deliverable again. */
        CHECK(pipeline_set_overlay(r.pipe, nullptr));
        CHECK(!pipeline_routes_nowhere(r.pipe, &ID));
        config_overlay_free(o);
    }
    rig_down(&r);
}

/* Checks that an override with a priority *after* a delivering rule proves
 * nothing, because the delivering rule is reached first. Priority only sets
 * the order in which rules are checked. */
static void test_proof_respects_priority(void)
{
    char yaml[2048];
    snprintf(yaml, sizeof(yaml),
             "%sroutes:\n"
             "  - { match: {container: app}, sinks: [out] }\n"
             "  - { match: {}, sinks: [out] }\n",
             SINKS);

    rig r;
    if (!rig_up(&r, yaml, nullptr))
        return;

    char err[CONFIG_ERROR_MAX] = { 0 };
    /* After the delivering rule, which has priority 100. */
    static const char BEHIND[] =
        "overrides:\n  - match: {container: app}\n    priority: 150\n    action: drop\n";
    config_overlay *late = config_overlay_parse(r.cfg, BEHIND, sizeof(BEHIND) - 1, err,
                                                sizeof(err));
    CHECK(late != nullptr);
    if (late) {
        CHECK(pipeline_set_overlay(r.pipe, config_overlay_routes(late)));
        CHECK(!pipeline_routes_nowhere(r.pipe, &ID));
        config_overlay_free(late);
    }

    /* With the default priority, the override comes first and the result
     * changes. */
    static const char FRONT[] = "overrides:\n  - match: {container: app}\n    action: drop\n";
    config_overlay *early = config_overlay_parse(r.cfg, FRONT, sizeof(FRONT) - 1, err,
                                                 sizeof(err));
    CHECK(early != nullptr);
    if (early) {
        CHECK(pipeline_set_overlay(r.pipe, config_overlay_routes(early)));
        CHECK(pipeline_routes_nowhere(r.pipe, &ID));
        config_overlay_free(early);
    }
    rig_down(&r);
}

/* Checks that overrides that cannot be activated change nothing. The active
 * overrides stay active, as for a LogConfig document. The next table built
 * for another reason is built from the active overrides, so the refused ones
 * do not get in that way either. */
static void test_overrides_are_put_in_force_whole_or_not_at_all(void)
{
    if (!memstat_can_fail())
        return;
    char yaml[2048];
    snprintf(yaml, sizeof(yaml), "%sroutes:\n  - { match: {}, sinks: [out] }\n", SINKS);
    rig r;
    if (!rig_up(&r, yaml, nullptr))
        return;

    char              err[CONFIG_ERROR_MAX] = { 0 };
    static const char DROP[]                = "overrides:\n  - match: {container: app}\n"
                                              "    action: drop\n";
    static const char ELSEWHERE[] = "overrides:\n  - match: {container: web}\n    action: drop\n"
                                    "  - match: {container: db}\n    action: drop\n";
    config_overlay *in_force = config_overlay_parse(r.cfg, DROP, sizeof(DROP) - 1, err,
                                                    sizeof(err));
    config_overlay *refused  = config_overlay_parse(r.cfg, ELSEWHERE, sizeof(ELSEWHERE) - 1, err,
                                                    sizeof(err));
    CHECK(in_force != nullptr && refused != nullptr);
    if (in_force && refused) {
        CHECK(pipeline_set_overlay(r.pipe, config_overlay_routes(in_force)));
        CHECK(pipeline_routes_nowhere(r.pipe, &ID));

        /* One configured rule and two overrides make three rules, one more
         * than the table has room for. */
        uint64_t failed = memstat_failed();
        memstat_fail_size(3 * sizeof(route_rule));
        CHECK(!pipeline_set_overlay(r.pipe, config_overlay_routes(refused)));
        memstat_fail_size(0);
        CHECK_U64(memstat_failed() - failed, 1);
        CHECK(pipeline_routes_nowhere(r.pipe, &ID));

        CHECK(pipeline_set_logconfig(r.pipe, nullptr));
        CHECK(pipeline_routes_nowhere(r.pipe, &ID));

        /* After pipeline_reserve, a table that fits the reserved room is
         * built without allocating. The current table moves into that room
         * and routes as before. */
        CHECK(pipeline_reserve(r.pipe, 64));
        CHECK(pipeline_routes_nowhere(r.pipe, &ID));
        failed = memstat_failed();
        memstat_fail_nth(1);
        CHECK(pipeline_set_overlay(r.pipe, config_overlay_routes(refused)));
        memstat_fail_nth(0);
        CHECK_U64(memstat_failed() - failed, 0);
        CHECK(!pipeline_routes_nowhere(r.pipe, &ID));
        CHECK(pipeline_set_overlay(r.pipe, nullptr));
    }
    config_overlay_free(in_force);
    config_overlay_free(refused);
    rig_down(&r);
}

/* Checks config_text_for_meta against the fake cache. A label condition on a
 * configured text rule is applied, and its result can be yes, no or unknown.
 * A resolver that looks only at the path would ignore the condition and
 * match too broadly. This test guards against that bug. */
static void test_text_for_meta_honors_labels(void)
{
    static const char *YAML = "parse:\n"
                              "  text:\n"
                              "    default: none\n"
                              "    rules:\n"
                              "      - { match: { label: \"format=logfmt\" }, mode: logfmt }\n"
                              "routes:\n  - { match: {}, sinks: [stdout] }\n";
    char    err[CONFIG_ERROR_MAX] = { 0 };
    config *c = config_parse(YAML, strlen(YAML), err, sizeof(err));
    CHECK(c != nullptr);
    if (!c)
        return;

    fake_cache cache = { .label_key = "format", .label_value = "logfmt", .known = true };
    pod_meta   meta  = meta_for(&cache);
    CHECK(config_text_for_meta(c, &ID, &meta) == TEXT_LOGFMT);

    cache.label_value = "json";
    CHECK(config_text_for_meta(c, &ID, &meta) == TEXT_NONE);

    /* The pod is not known yet. The rule cannot be decided, so it does not
     * apply. */
    cache.known = false;
    CHECK(config_text_for_meta(c, &ID, &meta) == TEXT_NONE);

    config_free(c);
}

/* --------------------------------------------- per-file routing programs -- */

/* A table with every kind of condition, in an order where each one can
 * decide the result. First come the path, a label (so the pod may not be in
 * the cache), an annotation and a file-scoped expression. Then come the
 * conditions that vary by record: severity, stream, a lifted field, the
 * message and a record-scoped expression. A catch-all rule is last. */
static const char *PROGRAM_ROUTES =
    "routes:\n"
    "  - { match: {namespace: \"kube-*\"}, sinks: [other] }\n"
    "  - { match: {container: app, min_severity: error}, sinks: [other] }\n"
    "  - { match: {label: \"tier=edge\"}, action: drop }\n"
    "  - { match: {namespace: prod, annotation: \"team=core\"}, sinks: [out] }\n"
    "  - { match: {where: 'label[tier] == \"web\" && namespace == \"prod\"'}, sinks: [other] }\n"
    "  - { match: {stream: stderr}, sinks: [out] }\n"
    "  - { match: {field: \"code=5*\"}, action: drop }\n"
    "  - { match: {message: \"*panic*\"}, sinks: [other] }\n"
    "  - { match: {where: 'severity >= warn || field[user] == \"root\"'}, sinks: [out] }\n"
    "  - { match: {pod: \"batch-*\"}, action: drop }\n"
    "  - { match: {}, sinks: [out, other] }\n";

static source *file_source(const char *path)
{
    source *src = source_new(path, 1, 1, 64);
    CHECK(src != nullptr);
    return src;
}

/* Checks that a file's routing program picks the same rule as the table. The
 * program is the table compiled for the file, so the table is the reference.
 * For every file, every state of its pod and every record, both must pick
 * the same rule. With only configured rules, the pipeline routes with the
 * configured table itself, so the rule pointers can be compared. */
static void test_route_program_agrees_with_the_table(void)
{
    char yaml[4096];
    snprintf(yaml, sizeof(yaml), "%s%s", SINKS, PROGRAM_ROUTES);
    fake_cache cache = { .generation = 1 };
    rig        r;
    if (!rig_up(&r, yaml, &cache))
        return;
    pod_meta meta = meta_for(&cache);

    static const char *PATHS[] = {
        "/var/log/pods/prod_api-7d9f_11111111-1111-1111-1111-111111111111/app/0.log",
        "/var/log/pods/kube-system_proxy-1_22222222-2222-2222-2222-222222222222/proxy/0.log",
        "/var/log/pods/prod_batch-9_33333333-3333-3333-3333-333333333333/worker/0.log",
        "/var/log/pods/dev_web-1_44444444-4444-4444-4444-444444444444/app/0.log",
        "/nonsense/path.log",
    };
    static const char *TIERS[] = { nullptr, "edge", "web", "db" };
    static const char *TEAMS[] = { nullptr, "core" };
    static const log_severity SEVS[] = { LOG_SEV_UNKNOWN, LOG_SEV_INFO, LOG_SEV_WARN,
                                         LOG_SEV_ERROR };
    static const log_stream STREAMS[] = { LOG_STREAM_STDOUT, LOG_STREAM_STDERR };
    static const char *MSGS[] = { "all is well", "kernel panic now", "" };
    log_field fields[2][2] = {
        { { .key = "code", .key_len = 4, .val = "503", .val_len = 3 },
          { .key = "user", .key_len = 4, .val = "bob", .val_len = 3 } },
        { { .key = "code", .key_len = 4, .val = "200", .val_len = 3 },
          { .key = "user", .key_len = 4, .val = "root", .val_len = 4 } },
    };

    unsigned compared = 0, wrong = 0;
    for (size_t pi = 0; pi < _Countof(PATHS); pi++) {
        source *src = file_source(PATHS[pi]);
        if (!src)
            continue;
        /* Run one file through every state of its pod. The cache's
         * generation changes with each state, as in the real cache. */
        for (int known = 0; known <= 1; known++)
            for (size_t ti = 0; ti < _Countof(TIERS); ti++)
                for (size_t ai = 0; ai < _Countof(TEAMS); ai++) {
                    cache.known       = known;
                    cache.label_key   = TIERS[ti] ? "tier" : nullptr;
                    cache.label_value = TIERS[ti];
                    cache.ann_key     = TEAMS[ai] ? "team" : nullptr;
                    cache.ann_value   = TEAMS[ai];
                    cache.generation++;
                    for (size_t si = 0; si < _Countof(SEVS); si++)
                        for (size_t st = 0; st < _Countof(STREAMS); st++)
                            for (size_t mi = 0; mi < _Countof(MSGS); mi++)
                                for (unsigned fi = 0; fi <= 2; fi++) {
                                    route_input in = {
                                        .id          = &src->pod,
                                        .stream      = STREAMS[st],
                                        .severity    = SEVS[si],
                                        .fields      = fi < 2 ? fields[fi] : nullptr,
                                        .field_count = fi < 2 ? 2 : 0,
                                        .msg         = MSGS[mi],
                                        .msg_len     = strlen(MSGS[mi]),
                                    };
                                    const route_rule *want =
                                        route_lookup(&r.cfg->routes, &in, &meta);
                                    const route_rule *got = pipeline_route(r.pipe, src, &in);
                                    compared++;
                                    if (got != want)
                                        wrong++;
                                }
                }
        source_release(src);
    }
    CHECK(compared > 1000);
    CHECK_U64(wrong, 0);
    rig_down(&r);
}

/* Checks that a label change for an open file applies to its next record. A
 * file's program is valid only for one generation of the pod cache. */
static void test_route_program_follows_the_pod(void)
{
    char yaml[2048];
    snprintf(yaml, sizeof(yaml),
             "%sroutes:\n"
             "  - { match: {label: \"tier=edge\"}, sinks: [other] }\n"
             "  - { match: {}, sinks: [out] }\n",
             SINKS);
    fake_cache cache = { .label_key = "tier", .label_value = "web", .known = true,
                         .generation = 1 };
    rig r;
    if (!rig_up(&r, yaml, &cache))
        return;
    source *src = file_source(
        "/var/log/pods/prod_api-7d9f_11111111-1111-1111-1111-111111111111/app/0.log");
    if (src) {
        route_input       in  = { .id = &src->pod, .msg = "x", .msg_len = 1 };
        const route_rule *r1  = pipeline_route(r.pipe, src, &in);
        CHECK(r1 == &r.cfg->routes.rules[1]);
        CHECK(pipeline_route(r.pipe, src, &in) == r1);

        cache.label_value = "edge";
        cache.generation++;
        CHECK(pipeline_route(r.pipe, src, &in) == &r.cfg->routes.rules[0]);

        /* The pod is gone from the cache. The label is unknown, and routing
         * does not wait for it. */
        cache.known = false;
        cache.generation++;
        CHECK(pipeline_route(r.pipe, src, &in) == &r.cfg->routes.rules[1]);
        source_release(src);
    }
    rig_down(&r);
}

/* Checks that an override pushed while a file is open applies to the file's
 * next record, before the rule the file used so far. That rule is no longer
 * at the position stored in the file's program, because the override moves
 * every later rule down by one. The override here was not prepared with
 * route_rule_ready, so the table is checked rule by rule as written. */
static void test_route_program_sees_an_override(void)
{
    char yaml[2048];
    snprintf(yaml, sizeof(yaml),
             "%sroutes:\n"
             "  - { match: {namespace: \"kube-*\"}, sinks: [other] }\n"
             "  - { match: {}, sinks: [out] }\n",
             SINKS);
    fake_cache cache = { .known = true, .generation = 1 };
    rig        r;
    if (!rig_up(&r, yaml, &cache))
        return;
    source *src = file_source(
        "/var/log/pods/prod_api-7d9f_11111111-1111-1111-1111-111111111111/app/0.log");
    if (src) {
        route_input       in = { .id = &src->pod, .msg = "x", .msg_len = 1 };
        const route_rule *r1 = pipeline_route(r.pipe, src, &in);
        CHECK(r1 == &r.cfg->routes.rules[1]);

        route_rule  over[] = { { .match = { .namespace_ = "prod" }, .drop = true,
                                 .source = ROUTE_FROM_OVERRIDE } };
        route_table ot     = { over, 1 };
        CHECK(pipeline_set_overlay(r.pipe, &ot));
        const route_rule *r2 = pipeline_route(r.pipe, src, &in);
        CHECK(r2 != nullptr && r2->drop);

        CHECK(pipeline_set_overlay(r.pipe, nullptr));
        CHECK(pipeline_route(r.pipe, src, &in) == &r.cfg->routes.rules[1]);
        source_release(src);
    }
    rig_down(&r);
}

/* Checks a table of twelve rules, each on its own field. Each record must get
 * the rule the table has for it, the last rule as well as the first. */
static void test_route_program_of_a_rule_a_field(void)
{
    char yaml[4096];
    int  n = snprintf(yaml, sizeof(yaml), "%sroutes:\n", SINKS);
    for (int i = 0; i < 12; i++)
        n += snprintf(yaml + n, sizeof(yaml) - (size_t)n,
                      "  - { match: {field: \"k%d=v\"}, sinks: [%s] }\n", i,
                      i % 2 ? "out" : "other");
    snprintf(yaml + n, sizeof(yaml) - (size_t)n, "  - { match: {}, action: drop }\n");
    rig r;
    if (!rig_up(&r, yaml, nullptr))
        return;
    source *src = file_source(
        "/var/log/pods/prod_api-7d9f_11111111-1111-1111-1111-111111111111/app/0.log");
    if (src) {
        for (int i = 0; i <= 12; i++) {
            char      key[8];
            int       kl = snprintf(key, sizeof(key), "k%d", i);
            log_field f  = { .key = key, .key_len = (uint32_t)kl, .val = "v", .val_len = 1 };
            route_input in = { .id = &src->pod, .fields = &f, .field_count = 1,
                               .msg = "x", .msg_len = 1 };
            CHECK(pipeline_route(r.pipe, src, &in) == &r.cfg->routes.rules[i]);
        }
        source_release(src);
    }
    rig_down(&r);
}

/* Checks that a table with no pod conditions is one program shared by every
 * file, so no file keeps a program of its own. An override for a namespace
 * makes the agent build one program per file, with the pod's conditions
 * already resolved in it. Once the override is gone, the files have no
 * programs of their own again. */
static void test_route_one_program_where_no_rule_names_a_pod(void)
{
    char yaml[2048];
    snprintf(yaml, sizeof(yaml),
             "%sroutes:\n"
             "  - { match: {field: \"code=5*\"}, sinks: [other] }\n"
             "  - { match: {min_severity: error}, sinks: [other] }\n"
             "  - { match: {}, sinks: [out] }\n",
             SINKS);
    fake_cache cache = { .known = true, .generation = 1 };
    rig        r;
    if (!rig_up(&r, yaml, &cache))
        return;
    source *prod = file_source(
        "/var/log/pods/prod_api-7d9f_11111111-1111-1111-1111-111111111111/app/0.log");
    source *dev = file_source(
        "/var/log/pods/dev_web-1_44444444-4444-4444-4444-444444444444/app/0.log");
    if (prod && dev) {
        log_field   code   = { .key = "code", .key_len = 4, .val = "503", .val_len = 3 };
        route_input plain  = { .id = &prod->pod, .msg = "x", .msg_len = 1 };
        route_input failed = { .id = &prod->pod, .fields = &code, .field_count = 1, .msg = "x",
                               .msg_len = 1 };
        route_input loud   = { .id = &dev->pod, .severity = LOG_SEV_ERROR, .msg = "x",
                               .msg_len = 1 };
        route_input quiet  = { .id = &dev->pod, .msg = "x", .msg_len = 1 };
        CHECK(pipeline_route(r.pipe, prod, &plain) == &r.cfg->routes.rules[2]);
        CHECK(pipeline_route(r.pipe, prod, &failed) == &r.cfg->routes.rules[0]);
        CHECK(pipeline_route(r.pipe, dev, &loud) == &r.cfg->routes.rules[1]);
        CHECK(pipeline_route(r.pipe, dev, &quiet) == &r.cfg->routes.rules[2]);
        CHECK(prod->route.prog == nullptr && prod->route.room == 0);
        CHECK(dev->route.prog == nullptr && dev->route.room == 0);

        /* Add an override for one namespace. Every record of the prod file
         * matches that override, so that file needs no program. The other
         * file gets the rest of the table as its own program. */
        route_rule over[] = { { .match = { .namespace_ = "prod" }, .drop = true,
                                .source = ROUTE_FROM_OVERRIDE } };
        CHECK(route_rule_ready(&over[0], &g_arena));
        route_table ot = { over, 1 };
        CHECK(pipeline_set_overlay(r.pipe, &ot));
        const route_rule *dropped = pipeline_route(r.pipe, prod, &failed);
        CHECK(dropped != nullptr && dropped->drop);
        CHECK(prod->route.room == 0);
        const route_rule *kept = pipeline_route(r.pipe, dev, &loud);
        CHECK(kept != nullptr && !kept->drop && kept->sinks == r.cfg->routes.rules[1].sinks);
        CHECK(dev->route.prog != nullptr && dev->route.room > 1);
        kept = pipeline_route(r.pipe, dev, &quiet);
        CHECK(kept != nullptr && !kept->drop && kept->sinks == r.cfg->routes.rules[2].sinks);

        /* Remove the override again. */
        CHECK(pipeline_set_overlay(r.pipe, nullptr));
        CHECK(pipeline_route(r.pipe, dev, &loud) == &r.cfg->routes.rules[1]);
        CHECK(pipeline_route(r.pipe, prod, &failed) == &r.cfg->routes.rules[0]);
        CHECK(dev->route.prog == nullptr && dev->route.room == 0);
        CHECK(prod->route.prog == nullptr && prod->route.room == 0);
    }
    if (prod)
        source_release(prod);
    if (dev)
        source_release(dev);
    rig_down(&r);
}

/* Checks a table that does not depend on the record either: one rule for
 * everything, or no rule that any record can match. Such a table needs no
 * program, and its one result applies to every file. When overrides change
 * the table, the result follows the new table. */
static void test_route_a_table_that_asks_nothing(void)
{
    char yaml[1024];
    snprintf(yaml, sizeof(yaml), "%sroutes:\n  - { match: {}, sinks: [other] }\n", SINKS);
    fake_cache cache = { .known = true, .generation = 1 };
    rig        r;
    if (!rig_up(&r, yaml, &cache))
        return;
    source *src = file_source(
        "/var/log/pods/prod_api-7d9f_11111111-1111-1111-1111-111111111111/app/0.log");
    if (src) {
        route_input in = { .id = &src->pod, .msg = "x", .msg_len = 1 };
        CHECK(pipeline_route(r.pipe, src, &in) == &r.cfg->routes.rules[0]);
        CHECK(src->route.prog == nullptr && src->route.room == 0);

        /* Overrides before it drop everything. The first override now
         * applies to every record, and the configured rule to none. */
        route_rule over[] = { { .drop = true, .source = ROUTE_FROM_OVERRIDE },
                              { .match = { .min_severity = LOG_SEV_ERROR },
                                .drop = true, .source = ROUTE_FROM_OVERRIDE } };
        CHECK(route_rule_ready(&over[0], &g_arena) && route_rule_ready(&over[1], &g_arena));
        route_table ot = { over, 2 };
        CHECK(pipeline_set_overlay(r.pipe, &ot));
        const route_rule *t = pipeline_route(r.pipe, src, &in);
        CHECK(t != nullptr && t->drop && t->match.min_severity == 0);
        CHECK(pipeline_set_overlay(r.pipe, nullptr));
        CHECK(pipeline_route(r.pipe, src, &in) == &r.cfg->routes.rules[0]);
        source_release(src);
    }
    rig_down(&r);

    /* The first rule matches no record, because it requires one stream and
     * its where requires the other. With a second rule, every record gets
     * the second rule. With the first rule alone, no record gets a rule. */
    for (unsigned alone = 0; alone < 2; alone++) {
        snprintf(yaml, sizeof(yaml),
                 "%sroutes:\n"
                 "  - { match: { stream: stderr, where: \"stream = stdout\" }, sinks: [other] }\n"
                 "%s",
                 SINKS, alone ? "" : "  - { match: {}, sinks: [other] }\n");
        if (!rig_up(&r, yaml, &cache))
            return;
        src = file_source(
            "/var/log/pods/prod_api-7d9f_11111111-1111-1111-1111-111111111111/app/0.log");
        if (src) {
            for (unsigned err = 0; err < 2; err++) {
                route_input in = { .id      = &src->pod,
                                   .stream  = err ? LOG_STREAM_STDERR : LOG_STREAM_STDOUT,
                                   .msg     = "x",
                                   .msg_len = 1 };
                CHECK(pipeline_route(r.pipe, src, &in) ==
                      (alone ? nullptr : &r.cfg->routes.rules[1]));
            }
            source_release(src);
        }
        rig_down(&r);
    }
}

void suite_matching(void)
{
    arena_init(&g_arena, 32 * 1024);
    test_run("matching/text-for-meta-honors-labels", test_text_for_meta_honors_labels);
    test_run("matching/fixed-and-expression", test_fixed_and_expression_both_hold);
    test_run("matching/expression-is-specific", test_an_expression_makes_a_rule_specific);
    test_run("matching/scope-sees-the-expression", test_scope_and_meta_see_through_the_expression);
    test_run("matching/pod-check-leaves-it-alone", test_pod_check_leaves_the_expression_alone);
    test_run("matching/filter-defers-on-expression", test_filter_defers_on_an_expression);
    test_run("matching/filter-with-an-or", test_filter_with_an_or);
    test_run("matching/merge-can-orphan-a-rule", test_merge_can_place_a_rule_out_of_reach);
    test_run("matching/a-pods-own-sinks-are-names-across-a-reload",
             test_a_pods_own_sinks_are_names_across_a_reload);
    test_run("matching/rules-no-program-holds-are-run-as-written",
             test_rules_no_program_holds_are_run_as_written);
    test_run("unrouted/needs-a-certain-drop", test_proof_needs_a_certain_drop);
    test_run("unrouted/never-judges-a-record", test_proof_never_judges_a_record_scoped_expression);
    test_run("unrouted/conservative-about-unknown", test_proof_is_conservative_about_unknown_metadata);
    test_run("unrouted/unrouted-is-not-a-proof", test_no_matching_route_is_not_a_proof);
    test_run("unrouted/follows-the-annotation", test_proof_follows_the_sink_annotation);
    test_run("unrouted/sees-overrides", test_proof_sees_overrides);
    test_run("unrouted/respects-priority", test_proof_respects_priority);
    test_run("unrouted/delivers-now-by-what-is-known", test_delivers_now_by_what_is_known);
    test_run("unrouted/overrides-whole-or-not-at-all",
             test_overrides_are_put_in_force_whole_or_not_at_all);
    test_run("route/program-agrees-with-the-table", test_route_program_agrees_with_the_table);
    test_run("route/program-follows-the-pod", test_route_program_follows_the_pod);
    test_run("route/program-sees-an-override", test_route_program_sees_an_override);
    test_run("route/program-of-a-rule-a-field", test_route_program_of_a_rule_a_field);
    test_run("route/one-program-where-no-rule-names-a-pod",
             test_route_one_program_where_no_rule_names_a_pod);
    test_run("route/a-table-that-asks-nothing", test_route_a_table_that_asks_nothing);
    arena_free(&g_arena);
}
