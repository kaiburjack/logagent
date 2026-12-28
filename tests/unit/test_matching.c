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

typedef struct {
    const char *label_key;
    const char *label_value;
    const char *ann_key;
    const char *ann_value;
    bool        known;
    uint32_t    generation;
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

    m.container = "sidecar";
    CHECK(!match_rule_matches(&m, &in, &meta));

    m.container = "app";
    m.where     = ex("response_code >= 600");
    CHECK(!match_rule_matches(&m, &in, &meta));

    m.where = nullptr;
    CHECK(match_rule_matches(&m, &in, &meta));
}

static void test_an_expression_makes_a_rule_specific(void)
{
    match_rule m = { 0 };
    CHECK(!match_rule_is_specific(&m));
    m.where = ex("severity >= warn");
    CHECK(match_rule_is_specific(&m));
}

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

static void test_pod_check_leaves_the_expression_alone(void)
{
    fake_cache cache = { .known = true };
    pod_meta   meta  = meta_for(&cache);

    match_rule m = { 0 };
    m.container  = "app";
    m.where      = ex("severity >= error");

    CHECK(match_rule_check_pod(&m, &ID, &meta) == MATCH_YES);

    CHECK(match_rule_check(&m, &ID, &meta) == MATCH_NO);
}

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

    match_rule exclude = { 0 };
    exclude.where      = ex("label.collect = false");
    filter_set g       = { .exclude = &exclude, .exclude_count = 1 };
    cache.known        = false;
    CHECK(filter_check(&g, &ID, &meta) == FILTER_UNKNOWN);
}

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

    pod_identity infra = { .namespace_ = (char *)"infra", .pod = (char *)"x",
                           .container = (char *)"y" };
    CHECK(filter_check(&f, &infra, &meta) == FILTER_ACCEPT);
}

static route_rule cfg_rule(uint32_t pos, const char *ns, bool drop)
{
    route_rule r       = { 0 };
    r.match.namespace_ = ns;
    r.priority         = (pos + 1) * ROUTE_PRIORITY_STEP;
    r.drop             = drop;
    r.sinks            = drop ? 0u : 1u;
    return r;
}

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

    route_input in = { .id = &ID };
    const route_rule *hit = route_lookup(&(route_table){ out, n }, &in, nullptr);
    CHECK(hit != nullptr);
    if (hit)
        CHECK(!hit->drop);
}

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

static const char *agent_owner(void *ud, const pod_identity *id)
{
    if (strcmp(id->pod, "agent-new") == 0)
        return "DaemonSet/agent";
    return *(const char **)ud;
}

static void test_collect_self_checks_the_daemonset(void)
{
    rig r;
    if (!rig_up(&r, "sinks:\n"
                    "  - { name: a, type: stdout, path: /dev/null }\n"
                    "routes:\n"
                    "  - { match: {}, sinks: [a] }\n", nullptr))
        return;
    char ns[] = "logs", other[] = "other", current[] = "agent-new", previous[] = "agent-old";
    pipeline_set_self(r.pipe, ns, current);
    pod_identity old = { .namespace_ = ns, .pod = previous };
    CHECK(pipeline_accept_file(r.pipe, &old) == FILTER_ACCEPT);
    const char *owner = "DaemonSet/agent";
    pod_meta    meta  = { .owner = agent_owner, .ud = &owner };
    pipeline_set_pod_meta(r.pipe, &meta);
    CHECK(pipeline_accept_file(r.pipe, &old) == FILTER_SELF);
    r.cfg->input.collect_self = true;
    CHECK(pipeline_accept_file(r.pipe, &old) == FILTER_ACCEPT);
    r.cfg->input.collect_self = false;
    old.namespace_ = other;
    CHECK(pipeline_accept_file(r.pipe, &old) == FILTER_ACCEPT);
    old.namespace_ = ns;
    owner = "DaemonSet/agent-other";
    CHECK(pipeline_accept_file(r.pipe, &old) == FILTER_ACCEPT);
    owner = "Deployment/agent";
    CHECK(pipeline_accept_file(r.pipe, &old) == FILTER_ACCEPT);
    rig_down(&r);
}

static void test_drops_behind_a_full_ring(void)
{
    rig r;
    if (!rig_up(&r, "sinks:\n"
                    "  - { name: a, type: stdout, path: /dev/null }\n"
                    "routes:\n"
                    "  - { match: { message: 'drop' }, action: drop }\n",
                nullptr))
        return;
    source *src = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 64);
    CHECK(src != nullptr);
    if (src) {
        uint64_t seq[64] = { 0 };
        for (unsigned i = 0; i < _Countof(seq); i++)
            CHECK(source_track(src, 10 * (i + 1), &seq[i]));
        CHECK(source_ring_full(src));
        CHECK(emit_line(r.pipe, src, 650, "drop"));
        source_ack(src, seq[63]);
        CHECK(emit_line(r.pipe, src, 660, "unrouted"));
        for (unsigned i = 1; i < 63; i++)
            source_ack(src, seq[i]);
        CHECK_U64(src->safe_offset, 0);
        source_ack(src, seq[0]);
        CHECK_U64(src->safe_offset, 660);
        CHECK_U64(source_inflight(src), 0);
        CHECK(emit_line(r.pipe, src, 670, "drop"));
        CHECK_U64(src->safe_offset, 670);
        source_release(src);
    }
    rig_down(&r);
}

static void test_only_routes_needing_ids_keep_the_offset(void)
{
    rig r;
    if (!rig_up(&r, "sinks:\n"
                    "  - { name: a, type: stdout, path: /dev/null }\n"
                    "  - { name: b, type: elasticsearch, index: logs, url: 'http://es:9200' }\n"
                    "routes:\n"
                    "  - { match: { message: 'both' }, sinks: [a, b] }\n"
                    "  - { match: {}, sinks: [a] }\n", nullptr))
        return;
    sink a = { 0 }, b = { 0 };
    CHECK(sink_init(&a, "a", &keeps, 8, 1u << 20) && sink_init(&b, "b", &keeps, 8, 1u << 20));
    sink *sinks[] = { &a, &b };
    pipeline_configure(r.pipe, r.cfg, sinks, 2);
    source *src = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 64);
    CHECK(src != nullptr);
    if (src) {
        CHECK(emit_line(r.pipe, src, 10, "only"));
        CHECK(emit_line(r.pipe, src, 20, "both"));
        record *small = rqueue_pop(&a.q);
        record *full  = rqueue_pop(&a.q);
        CHECK(small && small->origin == ORIGIN_NONE);
        CHECK(full && full->origin == ORIGIN_OFFSET && full == rqueue_peek(&b.q));
        if (small && full) {
            CHECK_U64(record_footprint(full), record_footprint(small) + sizeof(uint32_t));
            CHECK_U64(record_origin_of(full).end_offset, 20);
            CHECK_U64(record_origin_of(full).stamp, record_stamp(1));
        }
        record_release(small);
        record_release(full);
        CHECK_U64(src->safe_offset, 10);
        r.cfg->sinks[1].document_ids = false;
        pipeline_configure(r.pipe, r.cfg, sinks, 2);
        CHECK(emit_line(r.pipe, src, 30, "both"));
        record *old = rqueue_pop(&b.q);
        CHECK(old && record_origin_of(old).end_offset == 20);
        record_release(old);
        CHECK_U64(src->safe_offset, 20);
        record *next = rqueue_pop(&a.q);
        CHECK(next && next->origin == ORIGIN_NONE && next == rqueue_peek(&b.q));
        record_release(next);
        record_release(rqueue_pop(&b.q));
        CHECK_U64(src->safe_offset, 30);
        source_release(src);
    }
    sink_destroy(&a);
    sink_destroy(&b);
    rig_down(&r);
}

static void test_loki_prefix_survives_sink_replacement(void)
{
#define PREFIX "0123456789abcdef0123456789abcdef0123456789abcdef"
#define LINE(suffix) "{\"msg\":\"" PREFIX suffix "\",\"worker\":\"worker-blue-0001\",\"logger\":\"example.Listener\"}"
    rig r;
    if (!rig_up(&r, "sinks:\n"
                    "  - { name: a, type: loki, url: 'http://loki:3100/loki/api/v1/push' }\n"
                    "  - { name: b, type: stdout, path: /dev/null }\n"
                    "routes:\n"
                    "  - { match: { message: '" PREFIX "both*' }, sinks: [a, b] }\n"
                    "  - { match: {}, sinks: [a] }\n", nullptr))
        return;
    uint64_t before = record_live_bytes();
    sink a = { 0 }, b = { 0 };
    CHECK(sink_init(&a, "a", &keeps, 8, 1u << 20) && sink_init(&b, "b", &keeps, 8, 1u << 20));
    a.accepts_compact = true; // Emulate the Loki encoder in this in-memory sink.
    sink *sinks[] = { &a, &b };
    pipeline_configure(r.pipe, r.cfg, sinks, 2);
    source *src = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 64);
    CHECK(src != nullptr);
    if (src) {
        CHECK(emit_line(r.pipe, src, 10, LINE("both")));
        record_line_cache cache = { 0 };
        record *both = rqueue_pop_for_handoff(&a.q);
        CHECK(both && both == rqueue_peek(&b.q));
        if (both) {
            record_text msg = record_message_view(both, &cache);
            CHECK_MEM(msg.p, msg.len, PREFIX "both");
        }
        record_release(both);
        CHECK_U64(src->safe_offset, 0);
        record_release(rqueue_pop(&b.q));
        CHECK(emit_line(r.pipe, src, 20, LINE("sent")));
        CHECK(emit_line(r.pipe, src, 30, LINE("next")));
        record *sent = rqueue_pop(&a.q);
        CHECK(sent && sent->field_width == FIELD_VALUES_PREFIXED && sent->msg_len == 4);
        CHECK_U64(sink_pass_queue(&a, &b), 1);
        CHECK_U64(rqueue_bytes(&a.q), 0);
        a.leaving.to = &b;
        if (sent)
            sink_put_down(&a, &sent, 1, "in flight");
        CHECK_U64(src->safe_offset, 10);
        const char *want[] = { PREFIX "next", PREFIX "sent" };
        for (size_t i = 0; i < _Countof(want); i++) {
            record *rec = rqueue_pop(&b.q);
            CHECK(rec && rec->field_width == FIELD_VALUES_PREFIXED);
            if (rec) {
                record_text msg = record_message_view(rec, &cache);
                CHECK(msg.len == strlen(want[i]) && !memcmp(msg.p, want[i], msg.len));
            }
            record_release(rec);
            CHECK_U64(src->safe_offset, i ? 30 : 10);
        }
        CHECK_U64(rqueue_bytes(&b.q), 0);
        char line[RECORD_LINE_CACHE_BYTES + 128];
        char fill[RECORD_LINE_CACHE_BYTES];
        memset(fill, 'x', sizeof(fill));
        for (unsigned i = 0; i < 3; i++) {
            size_t len = RECORD_LINE_CACHE_BYTES + (i != 0);
            snprintf(line, sizeof(line), LINE("%s%.*s"), i == 2 ? "only" : "both",
                     (int)(len - strlen(PREFIX "both")), fill);
            CHECK(emit_line(r.pipe, src, 40 + 10 * i, line));
            record *rec = rqueue_peek(&a.q);
            CHECK(rec && (record_prefix_len(rec) != 0) == (i != 1));
            if (i != 2)
                CHECK(rec == rqueue_peek(&b.q));
            else if (rec) {
                record_ref(rec);
                CHECK(record_for_handoff(rec) == nullptr);
                record_release(rec);
            }
            rec = rqueue_pop_for_handoff(&a.q);
            CHECK(rec && (record_prefix_len(rec) != 0) == (i == 0));
            if (rec) {
                CHECK_U64(netsink_batch_cost(rec), record_footprint(rec) + record_prefix_len(rec));
                record_text msg = record_message_view(rec, &cache);
                CHECK(msg.len == len && !memcmp(msg.p, line + strlen("{\"msg\":\""), len));
            }
            record_release(rec);
            if (i != 2)
                record_release(rqueue_pop(&b.q));
            CHECK_U64(src->safe_offset, 40 + 10 * i);
        }
        source_release(src);
    }
    sink_destroy(&a);
    sink_destroy(&b);
    rig_down(&r);
    CHECK_U64(record_live_bytes(), before);
#undef LINE
#undef PREFIX
}

static void test_logfmt_severity_after_layout_change(void)
{
    static const char *const parsers[] = {
        "  text: {default: logfmt}\n",
        "  library:\n"
        "    version: 1\n"
        "    patterns:\n"
        "      row: {scan: [{pairs: {as: kv}}]}\n"
        "    formats:\n"
        "      proxy:\n"
        "        rules:\n"
        "          - pattern: row\n"
        "            emit:\n"
        "              message: {from: kv, keys: message_keys, consume: true}\n"
        "              time: {from: kv, keys: time_keys, consume: true}\n"
        "              severity: {from: kv, keys: severity_keys, consume: true}\n"
        "              fields: {from: kv}\n"
        "        fallback: raw\n"
        "  text: {use: proxy}\n",
    };
    // Keep layouts hot across value changes. Move, replace and remove
    // severity keys without changing the number of fields or their widths.
    static const struct {
        const char  *line;
        log_severity want;
        bool         projected;
    } rows[] = {
        { "a=1 b=2 status=404 d=4 e=5 f=6 g=7", LOG_SEV_WARN, false },
        { "a=2 b=3 status=503 d=4 e=5 f=6 g=7", LOG_SEV_ERROR, false },
        { "a=100 b=3 status=5x3 d=4 e=5 f=6 g=7", LOG_SEV_UNKNOWN, false },
        { "a=1 b=2 states=503 d=4 e=5 f=6 g=7", LOG_SEV_UNKNOWN, false },
        { "a=1 b=2 states=503 d=4 e=5 f=6 status=200", LOG_SEV_INFO, false },
        { "a=1 b=2 status=500 d=4 e=5 response_code=404 severity=debug", LOG_SEV_DEBUG, false },
        { "a=1 b=2 status=500 d=4 e=5 response_code=404 severity=other", LOG_SEV_ERROR, false },
        { "a=1 b=2 status=000 d=4 e=5 response_code=404 severity=other", LOG_SEV_WARN, false },
        { "level=info b=2 status=502 d=4 e=5 response_code=404 severity=warn", LOG_SEV_INFO, false },
        { "msg=hello b=2 status=502 d=4 e=5 response_code=404 severity=warn", LOG_SEV_WARN, true },
        { "msg=hello b=2 status=502 d=4 e=5 f=6 g=7", LOG_SEV_ERROR, true },
        { "prio=trace b=2 status=502 d=4 e=5 f=6 level=debug", LOG_SEV_TRACE, true },
    };
    for (size_t i = 0; i < _Countof(parsers); i++) {
        char yaml[1024];
        snprintf(yaml, sizeof(yaml), "parse:\n  json: {severity_keys: [prio]}\n%s", parsers[i]);
        rig r;
        if (!rig_up(&r, yaml, nullptr))
            return;
        source src = { .pod = ID };
        entry e = { .src = &src, .line_count = 1, .ts_ns = 11 };
        parsed_line pl;
        for (size_t j = 0; j < _Countof(rows); j++) {
            e.msg = rows[j].line;
            e.msg_len = strlen(e.msg);
            for (int k = 0; k < 48; k++) {
                (void)pipeline_preview(r.pipe, &e, &pl);
                CHECK(pl.matched);
                CHECK_U64(pl.severity, rows[j].want);
                if (rows[j].projected)
                    CHECK_U64(pl.infer.count, 0);
            }
            if (!rows[j].projected) {
                CHECK_U64(pl.infer.count, pl.field_count);
                CHECK(pl.layout_id != 0);
            }
        }
        rig_down(&r);
    }
}

static void test_compact_events_without_a_level(void)
{
    rig r;
    if (!rig_up(&r, "sinks: [{name: a, type: stdout, path: /dev/null}]\n"
                    "routes: [{match: {}, sinks: [a]}]\n", nullptr))
        return;
    source *src = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 64);
    static const struct {
        const char  *line;
        log_severity want;
    } rows[] = {
        { "{\"@t\":\"2026-12-27T20:00:00Z\",\"@mt\":\"up\"}", LOG_SEV_INFO },
        { "{\"@t\":\"2026-12-27T20:00:00Z\",\"@m\":\"up\",\"Id\":1}", LOG_SEV_INFO },
        { "{\"@t\":\"2024-12-27T20:00:00Z\",\"@mt\":\"up\"}", LOG_SEV_INFO },
        { "{\"@t\":\"2026-12-27T20:00:00Z\",\"@mt\":\"up\",\"status\":503}", LOG_SEV_INFO },
        { "{\"@t\":\"2026-12-27T20:00:00Z\",\"@mt\":\"up\",\"@l\":\"Error\"}", LOG_SEV_ERROR },
        { "{\"@t\":\"2026-12-27T20:00:00Z\",\"@mt\":\"up\",\"@l\":3}", LOG_SEV_UNKNOWN },
        { "{\"@t\":\"2026-12-27T20:00:00Z\",\"@mt\":\"up\",\"@l\":\"Audit\"}", LOG_SEV_UNKNOWN },
        { "{\"@t\":\"yesterday\",\"@mt\":\"up\"}", LOG_SEV_UNKNOWN },
        { "{\"@timestamp\":\"2026-12-27T20:00:00Z\",\"message\":\"up\"}", LOG_SEV_UNKNOWN },
        { "{\"ts\":\"2026-12-27T20:00:00Z\",\"message\":\"up\"}", LOG_SEV_UNKNOWN },
        { "{\"@timestamp\":\"2026-12-27T20:00:00Z\",\"message\":\"up\",\"status\":503}", LOG_SEV_ERROR },
    };
    uint64_t now = 0;
    CHECK(rfc3339_parse("2026-12-27T20:00:01Z", 20, &now));
    for (size_t j = 0; j < 40 * _Countof(rows); j++) {
        const char *line = rows[j / 40].line;
        entry e = { .src = src, .line_count = 1, .ts_ns = now, .msg = line, .msg_len = strlen(line) };
        parsed_line pl;
        (void)pipeline_preview(r.pipe, &e, &pl);
        CHECK(pl.matched);
        CHECK_U64(pl.severity, rows[j / 40].want);
    }
    source_release(src);
    rig_down(&r);
}

static void test_levels_of_mongodb(void)
{
    static const struct {
        const char  *members;
        log_severity want;
    } rows[] = {
        { "\"s\":\"F\",\"c\":\"NETWORK\",\"id\":1,\"ctx\":\"main\"", LOG_SEV_FATAL },
        { "\"s\":\"E\",\"c\":\"NETWORK\",\"id\":1,\"ctx\":\"main\"", LOG_SEV_ERROR },
        { "\"s\":\"W\",\"c\":\"NETWORK\",\"id\":1,\"ctx\":\"main\",\"svc\":\"R\"", LOG_SEV_WARN },
        { "\"s\":\"I\",\"c\":\"-\",\"id\":1,\"ctx\":\"main\",\"status\":503", LOG_SEV_INFO },
        { "\"s\":\"D\",\"c\":\"NETWORK\",\"id\":1,\"ctx\":\"main\"", LOG_SEV_DEBUG },
        { "\"s\":\"D1\",\"c\":\"NETWORK\",\"id\":1,\"ctx\":\"main\"", LOG_SEV_DEBUG },
        { "\"s\":\"D5\",\"c\":\"NETWORK\",\"id\":1,\"ctx\":\"main\"", LOG_SEV_DEBUG },
        { "\"s\":\"D0\",\"c\":\"NETWORK\",\"id\":1,\"ctx\":\"main\"", LOG_SEV_UNKNOWN },
        { "\"s\":\"D6\",\"c\":\"NETWORK\",\"id\":1,\"ctx\":\"main\"", LOG_SEV_UNKNOWN },
        { "\"s\":\"D11\",\"c\":\"NETWORK\",\"id\":1,\"ctx\":\"main\"", LOG_SEV_UNKNOWN },
        { "\"s\":\"I2\",\"c\":\"NETWORK\",\"id\":1,\"ctx\":\"main\"", LOG_SEV_UNKNOWN },
        { "\"s\":\"X\",\"c\":\"NETWORK\",\"id\":1,\"ctx\":\"main\"", LOG_SEV_UNKNOWN },
        { "\"s\":\"\",\"c\":\"NETWORK\",\"id\":1,\"ctx\":\"main\"", LOG_SEV_UNKNOWN },
        { "\"s\":\"E\",\"c\":\"NETWORK\",\"id\":1", LOG_SEV_UNKNOWN },
        { "\"s\":\"E\",\"c\":\"NETWORK\",\"ctx\":\"main\"", LOG_SEV_UNKNOWN },
        { "\"s\":\"E\",\"id\":1,\"ctx\":\"main\"", LOG_SEV_UNKNOWN },
        { "\"c\":\"NETWORK\",\"id\":1,\"ctx\":\"main\"", LOG_SEV_UNKNOWN },
        { "\"level\":\"debug\",\"s\":\"E\",\"c\":\"NETWORK\",\"id\":1,\"ctx\":\"main\"", LOG_SEV_DEBUG },
    };
    rig r;
    if (!rig_up(&r, "sinks: [{name: a, type: stdout, path: /dev/null}]\n"
                    "routes: [{match: {}, sinks: [a]}]\n", nullptr))
        return;
    source *src = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 64);
    for (size_t j = 0; j < 40 * _Countof(rows); j++) {
        char line[300];
        snprintf(line, sizeof(line),
                 "{\"t\":{\"$date\":\"2026-12-27T20:00:%02zu.500+00:00\"},%s,\"msg\":\"up\","
                 "\"attr\":{\"n\":%zu}}", j % 60, rows[j / 40].members, j);
        entry e = { .src = src, .line_count = 1, .ts_ns = 11, .msg = line, .msg_len = strlen(line) };
        parsed_line pl;
        (void)pipeline_preview(r.pipe, &e, &pl);
        CHECK_MEM(pl.msg, pl.msg_len, "up");
        CHECK_U64(pl.severity, rows[j / 40].want);
        if (j < 40)
            CHECK_U64(pl.field_count, 6);
    }
    source_release(src);
    rig_down(&r);
}

static void test_json_severity_after_layout_change(void)
{
    rig r;
    if (!rig_up(&r, "parse: {json: {severity_keys: [prio]}}\n"
                    "sinks: [{name: a, type: stdout, path: /dev/null}]\n"
                    "routes: [{match: {}, sinks: [a]}]\n", nullptr))
        return;
    source *src = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 64);
    CHECK(src != nullptr);
    if (src) {
        static const struct {
            const char *line;
            log_severity want;
        } rows[] = {
            { "{\"msg\":\"a\",\"x\":1,\"status\":200,\"y\":\"foo\"}", LOG_SEV_INFO },
            { "{\"msg\":\"a\",\"x\":2,\"status\":500,\"y\":\"bar\"}", LOG_SEV_ERROR },
            { "{\"msg\":\"a\",\"x\":3,\"status\":404,\"y\":\"baz\"}", LOG_SEV_WARN },
            { "{\"msg\":\"a\",\"x\":4,\"status\":404,\"level\":\"debug\"}", LOG_SEV_DEBUG },
            { "{\"msg\":\"a\",\"x\":5,\"status\":101,\"response_code\":501}", LOG_SEV_ERROR },
            { "{\"msg\":\"a\",\"x\":6,\"code\":500,\"y\":\"foo\"}", LOG_SEV_UNKNOWN },
            { "{\"msg\":\"a\",\"x\":7,\"status\":503,\"y\":\"foo\"}", LOG_SEV_ERROR },
        };
        entry e = { .src = src, .line_count = 1, .ts_ns = 11 };
        for (size_t j = 0; j < _Countof(rows); j++) {
            e.msg     = rows[j].line;
            e.msg_len = strlen(e.msg);
            parsed_line pl;
            (void)pipeline_preview(r.pipe, &e, &pl);
            CHECK(pl.matched);
            CHECK_U64(pl.severity, rows[j].want);
            if (j == 1 || j == 2)
                CHECK(pl.layout_id != 0);
        }

        // Two candidate status fields need their original order. A valid
        // explicit severity wins even if it is the very last field.
        static const char *const levels[] = { "?", "debug", "warn", "info" };
        static const log_severity want[] = {
            LOG_SEV_ERROR, LOG_SEV_DEBUG, LOG_SEV_WARN, LOG_SEV_INFO
        };
        char line[256];
        pipeline_configure(r.pipe, r.cfg, nullptr, 0);
        for (unsigned j = 0; j < 20; j++) {
            snprintf(line, sizeof(line),
                     "{\"a\":1,\"status\":%u,\"x\":4,\"response_code\":500,"
                     "\"x2\":5,\"severity\":\"%s\",\"tail\":\"ok\"}",
                     j % 4 ? 404u : 100u, levels[j % 4]);
            e.msg     = line;
            e.msg_len = strlen(line);
            parsed_line pl;
            (void)pipeline_preview(r.pipe, &e, &pl);
            CHECK_U64(pl.severity, want[j % 4]);
            if (j)
                CHECK(pl.layout_id != 0);
        }
        source_release(src);
    }
    rig_down(&r);
}

static void test_raw_json_field_spans(void)
{
    rig r;
    if (!rig_up(&r, "sinks: [{name: a, type: elasticsearch, index: logs, url: 'http://es:9200'}]\n"
                    "routes: [{match: {}, sinks: [a]}]\n", nullptr))
        return;
    sink a = { 0 };
    CHECK(sink_init(&a, "a", &keeps, 16, 1u << 20));
    sink *sinks[] = { &a };
    pipeline_configure(r.pipe, r.cfg, sinks, 1);
    source *src = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 64);
    CHECK(src != nullptr);
    if (src) {
        static const char id[] = "1234567890abcdef1234567890abcdef1234567890abcdef";
        static const char *const values[] = { "first", "second", "a\\tb", "last" };
        char line[256];
        for (unsigned i = 0; i < _Countof(values); i++) {
            snprintf(line, sizeof(line), "{\"id\":\"%s\",\"ref\":\"%s\",\"tag\":\"%s\"}",
                     id, id, values[i]);
            CHECK(emit_line(r.pipe, src, (i + 1) * 10, line));
        }
        memset(line, '?', sizeof(line));
        for (unsigned i = 0; i < _Countof(values); i++) {
            record *rec = rqueue_pop(&a.q);
            CHECK(rec != nullptr);
            if (!rec)
                break;
            // A decoded tab must come from the owned fields, never the raw escape.
            const char *tag = i == 2 ? "a\tb" : values[i];
            CHECK(record_fields_in_message(rec) == (i != 2));
            if (i != 2) {
                CHECK(rec->field_width == FIELD_IN_MESSAGE_DELTA);
                CHECK_U64(record_blob_len(rec), 4 + 3 * 2);
            }
            CHECK_U64(record_origin_of(rec).end_offset, (i + 1) * 10);
            CHECK_U64(record_field_data_bytes(rec), 8 + 2 * strlen(id) + strlen(tag));
            record_field_iter it;
            record_fields_begin(rec, &it);
            log_field f;
            unsigned j = 0;
            while (record_field_next(&it, &f)) {
                CHECK_MEM(f.key, f.key_len, j == 0 ? "id" : j == 1 ? "ref" : "tag");
                CHECK_MEM(f.val, f.val_len, j < 2 ? id : tag);
                CHECK(log_field_in_message(&f, rec->msg, rec->msg_len) == (i != 2));
                j++;
            }
            CHECK_U64(j, 3);
            record_release(rec);
        }
        CHECK_U64(src->safe_offset, 40);
        source_release(src);
    }
    sink_destroy(&a);
    rig_down(&r);
}

static void test_spring_shares_with_json_queued(void)
{
    rig r;
    if (!rig_up(&r, "parse: {text: {default: auto}}\n"
                    "sinks: [{name: a, type: loki, url: 'http://loki:3100/loki/api/v1/push'}]\n"
                    "routes: [{match: {}, sinks: [a]}]\n", nullptr))
        return;
    uint64_t before = record_live_bytes();
    sink a = { 0 };
    CHECK(sink_init(&a, "a", &keeps, 16, 1u << 20));
    a.accepts_compact = true;
    sink *sinks[] = { &a };
    pipeline_configure(r.pipe, r.cfg, sinks, 1);
    source *json = source_new("/var/log/pods/prod_api_uid/web/0.log", 1, 7, 64);
    source *spring = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 8, 64);
    CHECK(json && spring);
    if (json && spring) {
        const char *line = "{\"msg\":\"access\",\"status\":200,\"method\":\"GET\"}";
        CHECK(emit_line(r.pipe, json, 10, line));
        CHECK(emit_line(r.pipe, json, 20, line));
        CHECK(json->field_keys != nullptr);
        const char *msg = "upstream http://orders.default.svc.cluster.local answered 200";
        char event[256];
        snprintf(event, sizeof(event), "2026-12-18T10:00:00.000Z  INFO 1 --- [api] [worker-1] "
                 "dev.orders.Controller : %s", msg);
        CHECK(emit_line(r.pipe, spring, 10, event));
        CHECK(emit_line(r.pipe, spring, 20, event));
        CHECK(spring->field_keys && spring->field_keys != json->field_keys);
        CHECK(emit_line(r.pipe, json, 30, line));
        // Both tables must survive pipeline shutdown until their own last release.
        rig_down(&r);
        unsigned i = 0;
        for (record *rec = rqueue_pop(&a.q); rec; rec = rqueue_pop(&a.q)) {
            if (rec->src == spring) {
                CHECK(record_indexed(rec) && record_prefix_len(rec) > 0);
                CHECK_U64(rec->field_count, 4);
                char restored[256];
                record_write_message(restored, rec);
                CHECK_MEM(restored, record_message_len(rec), msg);
            } else if (i) {
                CHECK(rec->shared_keys);
                CHECK_U64(rec->field_count, 2);
            }
            record_release(rec);
            i++;
        }
        CHECK_U64(i, 5);
        CHECK_U64(json->safe_offset, 30);
        CHECK_U64(spring->safe_offset, 20);
    } else {
        rig_down(&r);
    }
    source_release(json);
    source_release(spring);
    sink_destroy(&a);
    CHECK_U64(record_live_bytes(), before);
}

static void test_layouts_of_each_stream(void)
{
    rig r;
    if (!rig_up(&r, "sinks: [{name: a, type: loki, url: 'http://loki:3100/loki/api/v1/push'}]\n"
                    "routes: [{match: {}, sinks: [a]}]\n", nullptr))
        return;
    sink a = { 0 };
    CHECK(sink_init(&a, "a", &keeps, 256, 1u << 20));
    sink *sinks[] = { &a };
    pipeline_configure(r.pipe, r.cfg, sinks, 1);
    source *src[] = { source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 256),
                      source_new("/var/log/pods/prod_web_uid/app/0.log", 1, 8, 256) };
    CHECK(src[0] && src[1]);
    for (unsigned i = 0; src[0] && src[1] && i < 160; i++) {
        unsigned which = i % 4;
        char     line[128];
        if (which == 3)
            snprintf(line, sizeof(line), "{\"n\":1,\"key%u\":%u,\"msg\":\"m\"}", i, i);
        else
            snprintf(line, sizeof(line), "{\"n\":1,\"%c\":%u}", (int)('a' + which), i);
        CHECK(which == 3 || strlen(line) < sizeof(lanes16));
        if (i >= 120 && which < 3)
            src[which / 2]->json_unknown[which % 2] = 20;
        entry e = { .src          = src[which / 2],
                    .stream       = which % 2 ? LOG_STREAM_STDERR : LOG_STREAM_STDOUT,
                    .ts_ns        = 1,
                    .start_offset = 10 * i,
                    .end_offset   = 10 * i + 10,
                    .safe_end     = 10 * i + 10,
                    .msg          = line,
                    .msg_len      = strlen(line),
                    .line_count   = 1 };
        CHECK(pipeline_emit(r.pipe, &e));
        CHECK_U64(src[1]->json_unknown[1], i / 4 < 31 ? (i + 1) / 4 : 16 + (i + 1) / 4 % 16);
        if (i >= 120)
            CHECK(!src[0]->json_unknown[0] && !src[0]->json_unknown[1] && !src[1]->json_unknown[0]);
    }
    if (src[0] && src[1]) {
        const uint8_t *one = src[0]->json_layout, *two = src[1]->json_layout;
        CHECK(one[0] != one[1] && one[0] != two[0] && one[1] != two[0]);
    }
    rig_down(&r);
    source_release(src[0]);
    source_release(src[1]);
    sink_destroy(&a);
}

static void test_json_shares_any_names(void)
{
    rig r;
    if (!rig_up(&r, "redact: {keys: [token]}\n"
                    "sinks: [{name: a, type: loki, url: 'http://loki:3100/loki/api/v1/push'}]\n"
                    "routes: [{match: {}, sinks: [a]}]\n", nullptr))
        return;
    static constexpr unsigned MIXED = 12, LINES = 90;
    static const char *const NAMES[] = { "service.name", "statusCode", "example.com/labels", "traceId" };
    uint64_t before = record_live_bytes();
    sink a = { 0 };
    CHECK(sink_init(&a, "a", &keeps, 128, 1u << 20));
    a.accepts_compact = true;
    sink *sinks[] = { &a };
    pipeline_configure(r.pipe, r.cfg, sinks, 1);
    source *mixed = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 128);
    source *plain = source_new("/var/log/pods/prod_web_uid/app/0.log", 1, 8, 128);
    CHECK(mixed && plain);
    if (mixed && plain) {
        char line[512];
        for (unsigned i = 0; i < LINES; i++) {
            if (i < MIXED)
                snprintf(line, sizeof(line),
                         "{\"msg\":\"served\",\"service.name\":\"api\",\"statusCode\":%u,"
                         "\"example.com/labels\":{\"tenant\":\"t%u\",\"tags\":[1,true]},"
                         "\"traceId\":\"%s\"}",
                         200 + i, i, i == 9 ? "token=fake" : "0123456789ab");
            else
                snprintf(line, sizeof(line), "{\"msg\":\"plain\",\"status\":%u,\"path\":\"/%u\"}",
                         200 + i, i);
            CHECK(emit_line(r.pipe, i < MIXED ? mixed : plain, 10 * (i + 1), line));
        }
        memset(line, '?', sizeof(line));
        CHECK(mixed->field_keys && plain->field_keys && mixed->field_keys != plain->field_keys);
        rig_down(&r);
        for (unsigned i = 0; i < LINES; i++) {
            record *rec = rqueue_pop(&a.q);
            CHECK(rec != nullptr);
            if (!rec)
                break;
            CHECK(rec->src == (i < MIXED ? mixed : plain));
            if ((i && i < MIXED) || i > MIXED + 65)
                CHECK(rec->shared_keys);
            if (i < MIXED) {
                char status[8], labels[64];
                snprintf(status, sizeof(status), "%u", 200 + i);
                snprintf(labels, sizeof(labels), "{\"tenant\":\"t%u\",\"tags\":[1,true]}", i);
                const char *want[] = { "api", status, labels,
                                       i == 9 ? "token=" REDACT_MASK : "0123456789ab" };
                CHECK(!rec->keys_plain);
                CHECK_U64(rec->field_count, _Countof(NAMES));
                record_field_iter it;
                log_field         f;
                record_fields_begin(rec, &it);
                size_t bytes = 0;
                for (unsigned k = 0; k < _Countof(NAMES); k++) {
                    bool next = record_field_next(&it, &f);
                    CHECK(next);
                    if (!next)
                        break;
                    CHECK_MEM(f.key, f.key_len, NAMES[k]);
                    CHECK_MEM(f.val, f.val_len, want[k]);
                    bytes += f.key_len + f.val_len;
                }
                CHECK(!record_field_next(&it, &f));
                CHECK_U64(record_field_data_bytes(rec), bytes);
            }
            record_release(rec);
        }
    } else {
        rig_down(&r);
    }
    source_release(mixed);
    source_release(plain);
    sink_destroy(&a);
    CHECK_U64(record_live_bytes(), before);
}

static void test_json_fields_survive_changes(void)
{
#define JSON_CONFIG                                                                             \
    "redact: {keys: [token]}\n"                                                                \
    "sinks: [{name: a, type: loki, url: 'http://loki:3100/loki/api/v1/push'}]\n"              \
    "routes: [{match: {}, sinks: [a]}]\n"
    static const struct {
        const char *key, *value, *expected;
    } rows[] = {
        { "b", "learn", "learn" },
        { "b", "short", "short" },
        { "b", "", "" },
        { "b", "longer than the previous value", "longer than the previous value" },
        { "b", "token=fake", "token=" REDACT_MASK },
        { "token", "x", REDACT_MASK },
        { "b", "ok", "ok" },
        { "b", "old", "rewritten" },
        { "b", "old again", "rewritten" },
    };
    rig r, change;
    if (!rig_up(&r, JSON_CONFIG, nullptr))
        return;
    if (!rig_up(&change, JSON_CONFIG "edit: [{set: {b: rewritten}}]\n", nullptr)) {
        rig_down(&r);
        return;
    }
    uint64_t before = record_live_bytes();
    sink a = { 0 };
    CHECK(sink_init(&a, "a", &keeps, 64, 1u << 20));
    a.accepts_compact = true;
    sink *sinks[] = { &a };
    pipeline_configure(r.pipe, r.cfg, sinks, 1);
    source *src = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 64);
    CHECK(src != nullptr);
    if (src) {
        char line[256];
        uint64_t end = 0;
        // Hold the old rows through a reload and overwrite each input.
        for (unsigned i = 0; i < _Countof(rows); i++) {
            if (i + 2 == _Countof(rows)) {
                change.cfg->generation = r.cfg->generation + 1;
                pipeline_configure(r.pipe, change.cfg, sinks, 1);
            }
            snprintf(line, sizeof(line), "{\"msg\":\"json\",\"a\":%u,\"%s\":\"%s\"}",
                     i, rows[i].key, rows[i].value);
            CHECK(emit_line(r.pipe, src, end += 10, line));
        }
        memset(line, '?', sizeof(line));
        for (unsigned i = 0; i < _Countof(rows); i++) {
            record *rec = rqueue_pop(&a.q);
            CHECK(rec != nullptr);
            if (!rec)
                break;
            if (i == 2 || i == 3)
                CHECK(rec->shared_keys);
            CHECK_MEM(rec->msg, rec->msg_len, "json");
            CHECK_U64(rec->field_count, 2);
            record_field_iter it;
            record_fields_begin(rec, &it);
            log_field f;
            if (record_field_next(&it, &f)) {
                CHECK_MEM(f.key, f.key_len, "a");
                CHECK(f.val_len == 1 && f.val[0] == '0' + (char)i);
            } else
                CHECK(false);
            if (record_field_next(&it, &f)) {
                CHECK_MEM(f.key, f.key_len, rows[i].key);
                CHECK_MEM(f.val, f.val_len, rows[i].expected);
            } else
                CHECK(false);
            CHECK(!record_field_next(&it, &f));
            CHECK_U64(record_field_data_bytes(rec),
                      2 + strlen(rows[i].key) + strlen(rows[i].expected));
            record_release(rec);
        }
        CHECK_U64(src->safe_offset, end);
        source_release(src);
    }
    sink_destroy(&a);
    rig_down(&r);
    rig_down(&change);
    CHECK_U64(record_live_bytes(), before);
#undef JSON_CONFIG
}

static void test_loki_logfmt_survives_changes(void)
{
#define LOGFMT_CONFIG "parse: {text: {default: logfmt}}\n"                                 \
                      "redact: {shapes: [bearer]}\n"                                       \
                      "sinks: [{name: a, type: loki, url: 'http://loki:3100/loki/api/v1/push'}]\n" \
                      "routes: [{match: {}, sinks: [a]}]\n"
#define ROW(method, user) "method=" method " path=/api/orders protocol=HTTP/2 response_code=200 " \
                          "response_flags=- route_name=inbound trace_id=1234567890 user=\"" user "\""
#define CODE " abcdefghijklmnopqrstuvwxyz"
    static const char clean[] = ROW("GET", "Public" CODE);
    static const char next[] = ROW("PUT", "Client" CODE);
    static const char secret[] = ROW("PUT", "Bearer" CODE);
    static const char moved[] = ROW("\"G\"", "Client" CODE);
    static_assert(sizeof(clean) == sizeof(secret) && sizeof(clean) == sizeof(moved));
    static const struct {
        const char *input, *message, *method, *user;
        bool compact;
    } rows[] = {
        { next, next, "PUT", "Client" CODE, true },
        { secret, ROW("PUT", "Bearer " REDACT_MASK), "PUT", "Bearer " REDACT_MASK, false },
        { clean, clean, "GET", "Public" CODE, true },
        { moved, moved, "G", "Client" CODE, true },
        { next, next, "PUT", "Client" CODE, true },
        { clean, clean, "GET", "edited", false },
    };
    rig r, change;
    if (!rig_up(&r, LOGFMT_CONFIG, nullptr))
        return;
    if (!rig_up(&change, LOGFMT_CONFIG "edit: [{set: {user: edited}}]\n", nullptr)) {
        rig_down(&r);
        return;
    }
    uint64_t before = record_live_bytes();
    sink a = { 0 };
    CHECK(sink_init(&a, "a", &keeps, 64, 1u << 20));
    a.accepts_compact = true;
    sink *sinks[] = { &a };
    pipeline_configure(r.pipe, r.cfg, sinks, 1);
    source *src = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 64);
    CHECK(src != nullptr);
    if (src) {
        // Keep the entire batch alive. The same source and key table must
        // work before and after a mask, moved quotes, and a field edit.
        unsigned warm = 32;
        uint64_t end = 0;
        for (unsigned i = 0; i < warm; i++)
            CHECK(emit_line(r.pipe, src, end += 10, clean));
        for (unsigned i = 0; i < _Countof(rows); i++) {
            if (i + 1 == _Countof(rows)) {
                change.cfg->generation = r.cfg->generation + 1;
                pipeline_configure(r.pipe, change.cfg, sinks, 1);
            }
            CHECK(emit_line(r.pipe, src, end += 10, rows[i].input));
        }
        for (unsigned i = 0; i < warm; i++)
            record_release(rqueue_pop(&a.q));
        for (unsigned i = 0; i < _Countof(rows); i++) {
            record *rec = rqueue_pop(&a.q);
            CHECK(rec && record_compact_logfmt(rec) == rows[i].compact);
            if (!rec)
                break;
            char msg[sizeof(clean) * 2];
            size_t len = record_message_len(rec);
            CHECK(len < sizeof(msg));
            if (len < sizeof(msg)) {
                record_write_message(msg, rec);
                CHECK_MEM(msg, len, rows[i].message);
            }
            record_field_iter it;
            record_fields_begin(rec, &it);
            log_field f;
            unsigned j = 0;
            while (record_field_next(&it, &f)) {
                if (!j) {
                    CHECK_MEM(f.key, f.key_len, "method");
                    CHECK_MEM(f.val, f.val_len, rows[i].method);
                } else if (j == 7) {
                    CHECK_MEM(f.key, f.key_len, "user");
                    CHECK_MEM(f.val, f.val_len, rows[i].user);
                }
                j++;
            }
            CHECK_U64(j, 8);
            record_release(rec);
        }
        CHECK_U64(src->safe_offset, end);
        source_release(src);
    }
    sink_destroy(&a);
    rig_down(&r);
    rig_down(&change);
    CHECK_U64(record_live_bytes(), before);
#undef CODE
#undef ROW
#undef LOGFMT_CONFIG
}

static void test_logfmt_fanout_handoff(void)
{
#define ACCESS(method, client)                                                                    \
    "method=" method " path=\"/api/v1/orders/123\" protocol=HTTP/2 response_code=200 "             \
    "upstream=orders.default.svc.cluster.local route_name=inbound client=\"" client "\""
    static const char *const lines[] = {
        ACCESS("GET", "first client"), ACCESS("PUT", "other client"), ACCESS("GET", "a\\\"b"),
    };
#undef ACCESS
    rig r;
    if (!rig_up(&r, "parse: {text: {default: logfmt}}\n"
                    "sinks:\n"
                    "  - {name: a, type: loki, url: 'http://loki:3100/loki/api/v1/push'}\n"
                    "  - {name: b, type: elasticsearch, index: logs, url: 'http://es:9200'}\n"
                    "routes: [{match: {}, sinks: [a, b]}]\n", nullptr))
        return;
    uint64_t before = record_live_bytes();
    sink a = { 0 }, b = { 0 }, replacement = { 0 };
    CHECK(sink_init(&a, "a", &keeps, 8, 4096));
    CHECK(sink_init(&b, "b", &keeps, 8, 4096));
    CHECK(sink_init(&replacement, "a", &keeps, 8, 4096));
    a.accepts_compact = true;
    sink *sinks[] = { &a, &b };
    pipeline_configure(r.pipe, r.cfg, sinks, 2);
    source *src = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 64);
    CHECK(src != nullptr);
    if (src) {
        for (unsigned i = 0; i < _Countof(lines); i++)
            CHECK(emit_line(r.pipe, src, (i + 1) * 10, lines[i]));
        // Replace Loki while Elasticsearch still owns every record.
        // The first record is in flight and the others are queued.
        record *first = rqueue_pop(&a.q);
        CHECK(first && first == rqueue_peek(&b.q));
        a.leaving.to = &replacement;
        if (first)
            sink_put_down(&a, &first, 1, "in flight");
        CHECK_U64(sink_pass_queue(&a, &replacement), _Countof(lines) - 1);
        CHECK_U64(rqueue_bytes(&replacement.q), rqueue_bytes(&b.q));
        for (unsigned i = 0; i < _Countof(lines); i++) {
            record *rec = rqueue_pop(&replacement.q);
            CHECK(rec && rec == rqueue_peek(&b.q));
            if (rec) {
                CHECK(record_compact_logfmt(rec) == (i != 2));
                record_line_cache cache = { 0 };
                record_text msg = record_message_view(rec, &cache);
                CHECK_MEM(msg.p, msg.len, lines[i]);
                CHECK_U64(record_origin_of(rec).end_offset, (i + 1) * 10);
                record_release(rec);
            }
            CHECK_U64(src->safe_offset, i * 10);
            record_release(rqueue_pop(&b.q));
            CHECK_U64(src->safe_offset, (i + 1) * 10);
        }
        source_release(src);
    }
    sink_destroy(&a);
    sink_destroy(&b);
    sink_destroy(&replacement);
    rig_down(&r);
    CHECK_U64(record_live_bytes(), before);
}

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

            cache.known = true;
            cache.generation++;
            pipeline_configure(r.pipe, r.cfg, as_made, 2);
            CHECK(emit_line(r.pipe, src, 30, "and after the next reload"));
            CHECK_U64(rqueue_len(&b.q), 3);
            CHECK_U64(rqueue_len(&a.q), 0);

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

static void test_idle_pipeline_releases_scratch(void)
{
    rig r;
    if (!rig_up(&r, "redact: {keys: [token]}\n", nullptr))
        return;
    sink out = { 0 };
    CHECK(sink_init(&out, "stdout", &keeps, 8, 1u << 20));
    sink *sinks[] = { &out };
    pipeline_configure(r.pipe, r.cfg, sinks, 1);
    source *src = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 8);
    CHECK(src != nullptr);
    if (src) {
        static const char line[] = "{\"msg\":\"token=secret\",\"data\":{\"n\": 1}}";
        CHECK(emit_line(r.pipe, src, 10, line));
        pipeline_rest(r.pipe);
        pipeline_rest(r.pipe);
        CHECK(emit_line(r.pipe, src, 20, line));

        memstat_counts before, after;
        memstat_read(&before);
        pipeline_rest(r.pipe);
        pipeline_rest(r.pipe);
        memstat_read(&after);
        CHECK_U64(after.frees, before.frees);
        pipeline_rest(r.pipe);
        memstat_read(&after);
        if (memstat_counting())
            CHECK(after.frees >= before.frees + 3);

        CHECK(emit_line(r.pipe, src, 30, line));
        for (unsigned i = 1; i <= 3; i++) {
            CHECK(head_has(&out, "data", "{\"n\":1}"));
            record *rec = rqueue_pop(&out.q);
            if (!rec)
                break;
            record_line_cache cache = { 0 };
            record_text msg = record_message_view(rec, &cache);
            CHECK_MEM(msg.p, msg.len, "token=" REDACT_MASK);
            record_release(rec);
            CHECK_U64(src->safe_offset, i * 10);
        }
        source_release(src);
    }
    sink_destroy(&out);
    rig_down(&r);
}

static void test_termination_retries_reuse_redaction_scratch(void)
{
    rig r;
    if (!rig_up(&r, "redact: {shapes: [aws_key]}\n", nullptr))
        return;
    sink out = { 0 };
    CHECK(sink_init(&out, "stdout", &keeps, 8, 1));
    sink *sinks[] = { &out };
    pipeline_configure(r.pipe, r.cfg, sinks, 1);
    source *src = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 8);
    CHECK(src != nullptr);
    if (src) {
        tailer t;
        CHECK(tailer_init(&t, 4096, 4096, 4096, pipeline_emit, r.pipe));
        const pod_termination end = { .reason = "AKIAIOSFODNN7EXAMPLE" };
        CHECK(emit_line(r.pipe, src, 10, "fill"));
        CHECK(!sink_accepts(&out));
        CHECK(!tailer_emit_end(&t, src, 0, &end));

        memstat_counts before, after;
        memstat_read(&before);
        for (unsigned i = 0; i < 4096; i++)
            CHECK(!tailer_emit_end(&t, src, 0, &end));
        memstat_read(&after);
        CHECK_U64(after.mallocs, before.mallocs);

        record_release(rqueue_pop(&out.q));
        CHECK(tailer_emit_end(&t, src, 0, &end));
        CHECK(head_has(&out, "reason", "[REDACTED]"));
        record_release(rqueue_pop(&out.q));
        tailer_free(&t);
        source_release(src);
    }
    sink_destroy(&out);
    rig_down(&r);
}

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
    CHECK(nowhere("routes:\n"
                  "  - { match: {container: app}, action: drop }\n"
                  "  - { match: {}, sinks: [out] }\n",
                  nullptr, nullptr));

    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: sidecar}, action: drop }\n"
                   "  - { match: {}, sinks: [out] }\n",
                   nullptr, nullptr));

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

    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: app}, sinks: [out] }\n"
                   "  - { match: {container: app}, action: drop }\n",
                   nullptr, nullptr));

    CHECK(nowhere("routes:\n"
                  "  - { match: {pod: \"api-*\"}, action: drop }\n"
                  "  - { match: {}, sinks: [out] }\n",
                  nullptr, nullptr));
}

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

    CHECK(!nowhere("routes:\n"
                   "  - { match: {container: app, where: \"severity >= trace\"}, action: drop }\n"
                   "  - { match: {}, sinks: [out] }\n",
                   nullptr, nullptr));

    CHECK(nowhere("routes:\n"
                  "  - { match: {where: \"container = app\"}, action: drop }\n"
                  "  - { match: {}, sinks: [out] }\n",
                  nullptr, nullptr));
    CHECK(!nowhere("routes:\n"
                   "  - { match: {where: \"container = sidecar\"}, action: drop }\n"
                   "  - { match: {}, sinks: [out] }\n",
                   nullptr, nullptr));
}

static void test_proof_is_conservative_about_unknown_metadata(void)
{
    fake_cache unknown = { .label_key = "tier", .label_value = "debug", .known = false };

    CHECK(!nowhere("routes:\n"
                   "  - { match: {label: \"tier=debug\"}, action: drop }\n"
                   "  - { match: {}, sinks: [out] }\n",
                   &unknown, nullptr));

    CHECK(!nowhere("routes:\n"
                   "  - { match: {label: \"tier=debug\"}, sinks: [out] }\n"
                   "  - { match: {container: app}, action: drop }\n",
                   &unknown, nullptr));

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

static void test_delivers_now_by_what_is_known(void)
{
    CHECK(delivers_now("routes:\n"
                       "  - { match: {}, sinks: [out] }\n",
                       nullptr));
    CHECK(delivers_now("routes:\n"
                       "  - { match: {container: app, min_severity: warn}, sinks: [out] }\n",
                       nullptr));
    CHECK(!delivers_now("routes:\n"
                        "  - { match: {namespace: kube-system}, sinks: [out] }\n",
                        nullptr));
    CHECK(!delivers_now("routes:\n"
                        "  - { match: {namespace: prod}, action: drop }\n"
                        "  - { match: {}, sinks: [out] }\n",
                        nullptr));
    CHECK(delivers_now("routes:\n"
                       "  - { match: {namespace: prod, min_severity: warn}, action: drop }\n"
                       "  - { match: {}, sinks: [out] }\n",
                       nullptr));

    fake_cache unknown = { .label_key = "app", .label_value = "checkout", .known = false };
    CHECK(!delivers_now("routes:\n"
                        "  - { match: {label: \"app=checkout\"}, sinks: [out] }\n"
                        "  - { match: {}, action: drop }\n",
                        &unknown));
    CHECK(!delivers_now("routes:\n"
                        "  - { match: {label: \"app=checkout\"}, sinks: [out] }\n",
                        &unknown));
    CHECK(!delivers_now("routes:\n"
                        "  - { match: {where: \"label.app = checkout && severity >= warn\"}, "
                        "sinks: [out] }\n",
                        &unknown));
    fake_cache known = { .label_key = "app", .label_value = "checkout", .known = true };
    CHECK(delivers_now("routes:\n"
                       "  - { match: {label: \"app=checkout\"}, sinks: [out] }\n",
                       &known));
    CHECK(delivers_now("routes:\n"
                       "  - { match: {where: \"label.app = checkout && severity >= warn\"}, "
                       "sinks: [out] }\n",
                       &known));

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

    fake_cache bogus = { .ann_key = "logagent.dev/sinks", .ann_value = "nowhere", .known = true };
    CHECK(!nowhere("routes:\n"
                   "  - { match: {}, sinks: [out] }\n",
                   &bogus, nullptr));
    CHECK(nowhere("routes:\n"
                  "  - { match: {}, action: drop }\n",
                  &bogus, nullptr));

    fake_cache mixed = { .ann_key = "logagent.dev/sinks", .ann_value = "nowhere, out",
                         .known   = true };
    CHECK(!nowhere("routes:\n"
                   "  - { match: {}, action: drop }\n",
                   &mixed, nullptr));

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

        CHECK(pipeline_set_overlay(r.pipe, nullptr));
        CHECK(!pipeline_routes_nowhere(r.pipe, &ID));
        config_overlay_free(o);
    }
    rig_down(&r);
}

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

        uint64_t failed = memstat_failed();
        memstat_fail_size(3 * sizeof(route_rule));
        CHECK(!pipeline_set_overlay(r.pipe, config_overlay_routes(refused)));
        memstat_fail_size(0);
        CHECK_U64(memstat_failed() - failed, 1);
        CHECK(pipeline_routes_nowhere(r.pipe, &ID));

        CHECK(pipeline_set_logconfig(r.pipe, nullptr));
        CHECK(pipeline_routes_nowhere(r.pipe, &ID));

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

static void test_logconfig_rebinds_multiline_limits(void)
{
    rig r;
    if (!rig_up(&r, "parse:\n"
                    "  multiline:\n"
                    "    default: pattern\n"
                    "    start: \"BEGIN *\"\n"
                    "    max_lines: 2\n"
                    "    max_bytes: 4KB\n"
                    "    flush_timeout: 50ms\n"
                    "    rules:\n"
                    "      - { match: { container: batch }, mode: auto, max_lines: 10 }\n"
                    "      - { match: { container: worker }, mode: none }\n", nullptr))
        return;
    static const char DOC[] =
        "version: 1\n"
        "multiline:\n"
        "  - { match: { container: worker }, mode: pattern, continuation: '> *' }\n"
        "  - { match: { namespace: '*' }, mode: auto }\n";
    static const char NEXT[] =
        "parse:\n"
        "  multiline: { default: none, max_lines: 7, max_bytes: 8KB, flush_timeout: 2s }\n";
    char err[CONFIG_ERROR_MAX] = { 0 };
    config_logconfig *doc = config_logconfig_parse(r.cfg, DOC, sizeof(DOC) - 1, err, sizeof(err));
    config *next = config_parse(NEXT, sizeof(NEXT) - 1, err, sizeof(err));
    CHECK(doc && next);
    if (doc && next) {
        CHECK(pipeline_set_logconfig(r.pipe, doc));
        source app = { .pod = ID }, worker = { .pod = ID }, batch = { .pod = ID };
        worker.pod.container = (char *)"worker";
        batch.pod.container  = (char *)"batch";
        const multiline_rule *m = pipeline_multiline(r.pipe, &app);
        CHECK(m->mode == ML_AUTO && !m->start);
        CHECK_U64(m->max_lines, 2);
        CHECK_U64(m->max_bytes, 4096);
        CHECK_U64(m->flush_timeout_ms, 50);
        m = pipeline_multiline(r.pipe, &worker);
        CHECK(m->mode == ML_PATTERN && !m->start);
        CHECK_STR(m->cont, "> *");
        CHECK_U64(m->max_lines, 2);
        m = pipeline_multiline(r.pipe, &batch);
        CHECK(m->mode == ML_AUTO);
        CHECK_U64(m->max_lines, 10);
        CHECK_U64(m->flush_timeout_ms, 50);

        config_logconfig *rebound = config_logconfig_parse(next, config_logconfig_document(doc),
                                                           config_logconfig_document_len(doc),
                                                           err, sizeof(err));
        CHECK(rebound != nullptr);
        if (rebound) {
            pipeline_configure(r.pipe, next, nullptr, 0);
            CHECK(pipeline_set_logconfig(r.pipe, rebound));
            m = pipeline_multiline(r.pipe, &app);
            CHECK(m->mode == ML_AUTO);
            CHECK_U64(m->max_lines, 7);
            CHECK_U64(m->max_bytes, 8192);
            CHECK_U64(m->flush_timeout_ms, 2000);
            CHECK_U64(pipeline_multiline(r.pipe, &worker)->max_lines, 7);
            CHECK_U64(pipeline_multiline(r.pipe, &batch)->max_lines, 7);
            CHECK(pipeline_set_logconfig(r.pipe, nullptr));
            config_logconfig_free(rebound);
        }
    }
    rig_down(&r);
    config_free(next);
    config_logconfig_free(doc);
}

static void test_restored_time_field_layout(void)
{
    rig r;
    if (!rig_up(&r, "parse: {json: {enabled: true}}\n", nullptr))
        return;
    source src = { .pod = ID };
    const char *line = "{\"time\":1780000000,\"msg\":\"ok\",\"x\":1}";
    const uint64_t stamp = UINT64_C(1780000000000000000);
    entry e = { .src = &src, .msg = line, .msg_len = strlen(line) };
    for (unsigned i = 0; i < 6; i++) {
        // Only the CRI instant changes. The same cached JSON columns can
        // cause a different field list when the timestamp is restored.
        bool restore = i == 0 || i == 3 || i == 4;
        e.ts_ns = restore ? stamp + UINT64_C(86400000000001) : stamp + 1;
        parsed_line pl;
        CHECK_U64(pipeline_preview(r.pipe, &e, &pl), e.ts_ns);
        CHECK_U64(pl.ts_ns, stamp);
        CHECK(pl.has_ts && pl.matched && !pl.lift_incomplete);
        CHECK_U64(pl.field_count, restore ? 2 : 1);
        CHECK(parsed_line_has_key(&pl, "time", 4, key_bloom_bit("time", 4)) == restore);
        if (restore) {
            CHECK_U64(pl.layout_id, 0);
            if (pl.field_count == 2)
                CHECK_MEM(pl.fields[1].val, pl.fields[1].val_len, "1780000000");
        } else {
            CHECK(pl.layout_id != 0);
            CHECK_U64(pl.json_value_bytes, 1);
        }
    }
    rig_down(&r);
}

static void test_a_rejected_time_comes_on_top(void)
{
    static const struct {
        uint32_t max, others, sets, kept, warned;
    } rows[] = {
        { 4, 3, 0, 1, 0 },     { 4, 4, 0, 1, 0 },     { 4, 9, 0, 1, 0 },
        { 1, 1, 3, 1, 0 },     { 125, 125, 2, 1, 0 }, { 126, 126, 2, 0, 1 },
        { 126, 125, 2, 1, 0 }, { 128, 127, 0, 1, 0 }, { 128, 128, 0, 0, 1 },
        { 0, 3, 0, 0, 0 },     { 0, 3, 2, 0, 0 },
    };
    for (size_t i = 0; i < 2 * _Countof(rows); i++) {
        uint32_t max    = rows[i / 2].max, others = rows[i / 2].others, sets = rows[i / 2].sets;
        uint32_t lifted = others < max ? others : max;
        bool     kept   = rows[i / 2].kept, message = i % 2 == 0;
        buf      yaml = { 0 }, line = { 0 };
        bool     made = buf_printf(&yaml,
                                   "parse: {json: {max_fields: %u}}\n"
                                   "sinks: [{name: a, type: loki, url: 'http://loki/loki/api/v1/push'}]\n"
                                   "routes: [{match: {}, sinks: [a]}]\n", max) == 0;
        for (uint32_t k = 0; k < sets; k++)
            made &= buf_printf(&yaml, "%s  - set: {set%u: x}\n", k ? "" : "edit:\n", k) == 0;
        made &= buf_printf(&line, "{\"time\":\"2024-08-21T10:11:12Z\",\"msg\":%s",
                           message ? "\"m\"" : "null") == 0;
        for (uint32_t k = 0; k < others; k++)
            made &= buf_printf(&line, ",\"f%u\":%u", k, k) == 0;
        CHECK(made && buf_append(&yaml, "", 1) == 0 && buf_append(&line, "}", 2) == 0);

        rig r;
        if (!rig_up(&r, yaml.p, nullptr))
            return;
        sink a = { 0 };
        CHECK(sink_init(&a, "a", &keeps, 16, 1u << 20));
        sink *sinks[] = { &a };
        pipeline_configure(r.pipe, r.cfg, sinks, 1);
        source  *src    = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 64);
        uint64_t warned = log_said_count(LOG_WARN);
        for (unsigned again = 0; again < 3; again++) {
            CHECK(emit_line(r.pipe, src, 10 * (again + 1), line.p));
            CHECK(head_has(&a, "time", "2024-08-21T10:11:12Z") == kept);
            for (uint32_t k = 0; k < lifted + sets; k++) {
                char key[16], val[16];
                bool set = k >= lifted;
                snprintf(key, sizeof(key), set ? "set%u" : "f%u", set ? k - lifted : k);
                snprintf(val, sizeof(val), set ? "x" : "%u", k);
                CHECK(head_has(&a, key, val));
            }
            record *rec = rqueue_pop(&a.q);
            CHECK(rec != nullptr);
            if (rec) {
                CHECK_U64(rec->field_count, lifted + sets + kept);
                CHECK_U64(record_message_len(rec), message ? 1 : line.len - 1);
                record_release(rec);
            }
        }
        CHECK_U64(log_said_count(LOG_WARN), warned + (message ? rows[i / 2].warned : 0));
        source_release(src);
        sink_destroy(&a);
        rig_down(&r);
        buf_free(&yaml);
        buf_free(&line);
    }
}

static void test_a_rejected_time_that_is_no_field(void)
{
#define JSON_LINE "{\"time\":\"2024-08-21T10:11:12Z\",\"msg\":\"m\"}"
#define PAIR_LINE "start time=2024-08-21T10:11:12Z"
#define FORMAT(message)                                                                      \
    "json: {max_field_bytes: 19}, text: {use: custom}, library: {version: 1, "               \
    "patterns: {row: {scan: [{until: {delimiter: ' ', as: title}}, {pairs: {as: kv}}]}}, "   \
    "formats: {custom: {rules: [{pattern: row, emit: {" message                              \
    "time: {from: kv, keys: time_keys, consume: true}, fields: {from: kv}}}], fallback: raw}}}"
    static const struct {
        const char *parse, *line, *msg;
        bool        field, warned;
    } rows[] = {
        { "json: {max_field_bytes: 20}", JSON_LINE, "m", true, false },
        { "json: {max_field_bytes: 19}", JSON_LINE, "m", false, true },
        { "json: {max_field_bytes: 19}", "{\"time\":\"2024-08-21T10:11:12Z\"}",
          "{\"time\":\"2024-08-21T10:11:12Z\"}", false, false },
        { "json: {lift_fields: false}", JSON_LINE, "m", false, false },
        { FORMAT("message: title, "), PAIR_LINE, "start", false, true },
        { FORMAT(""), PAIR_LINE, PAIR_LINE, false, false },
    };
#undef JSON_LINE
#undef PAIR_LINE
#undef FORMAT
    for (size_t i = 0; i < _Countof(rows); i++) {
        char yaml[600];
        snprintf(yaml, sizeof(yaml), "parse: {%s}\n", rows[i].parse);
        rig r;
        if (!rig_up(&r, yaml, nullptr))
            return;
        source  *src    = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 64);
        uint64_t warned = log_said_count(LOG_WARN);
        entry e = { .src = src, .line_count = 1, .ts_ns = UINT64_C(1780000000000000000),
                    .msg = rows[i].line, .msg_len = strlen(rows[i].line) };
        parsed_line pl;
        CHECK_U64(pipeline_preview(r.pipe, &e, &pl), e.ts_ns);
        CHECK(pl.has_ts && pl.lift_incomplete == !rows[i].field);
        CHECK_MEM(pl.msg, pl.msg_len, rows[i].msg);
        CHECK_U64(pl.field_count, rows[i].field);
        CHECK_U64(log_said_count(LOG_WARN), warned + rows[i].warned);
        source_release(src);
        rig_down(&r);
    }
}

static uint64_t stored_time(rig *r, const char *line, uint64_t stamp, bool malformed)
{
    source src = { .pod = ID };
    entry e = { .src = &src, .msg = line, .msg_len = strlen(line), .ts_ns = stamp,
                .malformed = malformed };
    parsed_line pl;
    return pipeline_preview(r->pipe, &e, &pl);
}

static void test_missing_digits_come_from_the_stamp(void)
{
    static constexpr uint64_t S = UINT64_C(1780000000000000000);
    static constexpr uint64_t SECOND = UINT64_C(1000000000);
    static const struct {
        const char *line;
        uint64_t    stamp, want;
    } CASES[] = {
        { "{\"time\":1780000000,\"msg\":\"ok\"}", S + 123456789, S + 123456789 },
        { "{\"time\":\"2026-05-28T20:26:40Z\",\"msg\":\"ok\"}", S + 999999999, S + 999999999 },
        { "{\"time\":\"2026-05-28T22:26:40+02:00\",\"msg\":\"ok\"}", S + 1, S + 1 },
        { "{\"time\":\"2026-05-28T20:26:40Z\",\"msg\":\"ok\"}", S, S },
        { "{\"time\":\"2026-05-28T20:26:40Z\",\"msg\":\"ok\"}", S + SECOND + 20000, S + 990002000 },
        { "{\"time\":\"2026-05-28T20:26:40Z\",\"msg\":\"ok\"}", S + SECOND + 99999990, S + 999999999 },
        { "{\"time\":\"2026-05-28T20:26:40Z\",\"msg\":\"ok\"}", S + 7200 * SECOND + 345678901,
          S + 345678901 },
        { "{\"time\":\"2026-05-28T20:26:40Z\",\"msg\":\"ok\"}", S - 300000000, S + 7000000 },
        { "{\"time\":1780000000123,\"msg\":\"ok\"}", S + 123045000, S + 123004500 },
        { "{\"time\":\"1780000000123\",\"msg\":\"ok\"}", S + 125300000, S + 123230000 },
        { "{\"time\":\"2026-05-28T20:26:40.123Z\",\"msg\":\"ok\"}", S + 123045000, S + 123004500 },
        { "{\"time\":\"2026-05-28T22:26:40.123+0200\",\"msg\":\"ok\"}", S + 123045000, S + 123004500 },
        { "{\"time\":\"2026-05-28T22:26:40.120+02:00\",\"msg\":\"ok\"}", S + 145000000, S + 120500000 },
        { "{\"time\":\"2026-05-28T20:26:40.12Z\",\"msg\":\"ok\"}", S + 145000000, S + 122500000 },
        { "{\"time\":\"2026-05-28T20:26:40.000Z\",\"msg\":\"ok\"}", S + 5000000, S + 500000 },
        { "{\"time\":1780000000000,\"msg\":\"ok\"}", S + 5000000, S + 500000 },
        { "{\"time\":1780000000.123,\"msg\":\"ok\"}", S + 123045000, S + 123004500 },
        { "{\"time\":1780000000.000,\"msg\":\"ok\"}", S + 5000000, S + 500000 },
        { "{\"time\":1780000000123.5,\"msg\":\"ok\"}", S + 123540000, S + 123500400 },
        { "{\"time\":\"2026-05-28T20:26:40.123456Z\",\"msg\":\"ok\"}", S + 123496756, S + 123456407 },
        { "{\"time\":1780000000123456,\"msg\":\"ok\"}", S + 123496756, S + 123456407 },
        { "{\"time\":\"2026-05-28T20:26:40.123456789Z\",\"msg\":\"ok\"}", S + 123496756, S + 123456789 },
        { "{\"time\":\"2026-05-28T20:26:40.120000000Z\",\"msg\":\"ok\"}", S + 123496756, S + 120000000 },
        { "{\"time\":1780000000120000000,\"msg\":\"ok\"}", S + 123496756, S + 120000000 },
        { "time=2026-05-28T20:26:40Z level=info msg=ok", S + 123456789, S + 123456789 },
        { "time=2026-05-28T20:26:40.000Z level=info msg=ok", S + 5000000, S + 500000 },
        { "10.0.0.1 - - [28/May/2026:20:26:40 +0000] \"GET / HTTP/1.1\" 200 5 \"-\" \"curl/8.0\"",
          S + 123456789, S + 123456789 },
        { "2026-05-28T20:26:40.000Z  INFO 1 --- [main] c.e.App : ok", S + 5000000, S + 500000 },
        { "2026-05-28T20:26:40.000Z\tinfo\tcontroller\tok", S + 5000000, S + 500000 },
        { "[2026-05-28T20:26:40.000Z] \"GET / HTTP/1.1\" 200 - via_upstream - \"-\" 0 5 1 0 \"-\" "
          "\"curl/8.0\" \"0f\" \"a\" \"10.0.0.1:80\" outbound|80||a 10.0.0.1:1 10.0.0.1:80 10.0.0.1:2 - default",
          S + 5000000, S + 500000 },
    };
    rig r;
    if (!rig_up(&r, "parse: {json: {enabled: true}, text: {default: auto}}\n", nullptr))
        return;
    for (size_t i = 0; i < _Countof(CASES); i++) {
        uint64_t got = stored_time(&r, CASES[i].line, CASES[i].stamp, false);
        if (got != CASES[i].want)
            test_failf(__FILE__, __LINE__, "%s: stored %llu, want %llu", CASES[i].line,
                       (unsigned long long)got, (unsigned long long)CASES[i].want);
        CHECK_U64(got, CASES[i].want);
    }
    CHECK_U64(stored_time(&r, CASES[0].line, S + 123456789, true), S);
    rig_down(&r);
}

static void test_filled_times_keep_the_order(void)
{
    static constexpr uint64_t S = UINT64_C(1780000000);
    static const uint64_t     UNITS[] = { 1000000000, 1000000, 1000 };
    rig r;
    if (!rig_up(&r, "parse: {json: {enabled: true}}\n", nullptr))
        return;
    for (size_t u = 0; u < _Countof(UNITS); u++) {
        uint64_t unit = UNITS[u], last_own = 0, last = 0;
        // Within a line's delay of ten milliseconds, of a tenth of one for microseconds.
        uint64_t delay = unit == 1000 ? 20000 : 1000000, now = S * 1000000000 + 5;
        for (unsigned i = 0; i < 4000; i++) {
            now += 1700 + i % 7 * 311;
            uint64_t own = now / unit * unit, stamp = now + delay + i * 13 % 1000;
            char     line[96];
            snprintf(line, sizeof(line), "{\"time\":%llu,\"msg\":\"ok\"}",
                     (unsigned long long)(own / unit));
            uint64_t got = stored_time(&r, line, stamp, false);
            CHECK(got >= own && got - own < unit);
            CHECK(own != last_own || got > last);
            CHECK_U64(stored_time(&r, line, stamp, false), got);
            last_own = own;
            last     = got;
        }
    }
    rig_down(&r);
}

static void test_restored_time_field_key_limit(void)
{
    for (unsigned len = PARSE_MAX_KEY_BYTES; len <= PARSE_MAX_KEY_BYTES + 1; len++) {
        char key[PARSE_MAX_KEY_BYTES + 2], yaml[1024], line[256];
        memset(key, 'a', len);
        key[len] = '\0';
        snprintf(yaml, sizeof(yaml),
                 "parse:\n"
                 "  library:\n"
                 "    version: 1\n"
                 "    patterns:\n"
                 "      row: {scan: [{pairs: {as: kv}}]}\n"
                 "    formats:\n"
                 "      test:\n"
                 "        rules:\n"
                 "          - pattern: row\n"
                 "            emit:\n"
                 "              time: {from: kv.%s, consume: true, layout: unix}\n"
                 "              fields: {from: kv}\n"
                 "        fallback: raw\n"
                 "  text: {use: test}\n", key);
        rig r;
        if (!rig_up(&r, yaml, nullptr))
            return;
        snprintf(line, sizeof(line), "%s=1", key);
        source src = { .pod = ID };
        entry e = { .src = &src, .msg = line, .msg_len = strlen(line),
                    .ts_ns = UINT64_C(1780000000000000000) };
        parsed_line pl;
        CHECK_U64(pipeline_preview(r.pipe, &e, &pl), e.ts_ns);
        CHECK(pl.has_ts && pl.ts_key_len == len);
        CHECK_U64(pl.field_count, len == PARSE_MAX_KEY_BYTES ? 1 : 0);
        CHECK(pl.lift_incomplete == (len > PARSE_MAX_KEY_BYTES));
        rig_down(&r);
    }
}

static void test_custom_selector_precedence(void)
{
    rig r;
    fake_cache cache = { .label_key = "type", .label_value = "web" };
    if (!rig_up(&r,
        "parse:\n"
        "  text:\n"
        "    format: 'DEFAULT {message}'\n"
        "    rules:\n"
        "      - {match: {label: 'type=web'}, format: 'APP {level} {message}'}\n"
        "      - {match: {container: app}, format: 'APP {message}'}\n"
        "  multiline:\n"
        "    rules: [{match: {container: app}, start: 'APP *', single: 'AUDIT *'}]\n", &cache))
        return;
    source src = { .pod = ID };
    entry e = { .src = &src, .msg = "APP warn low", .msg_len = 12 };
    parsed_line pl;
    CHECK(pipeline_accept_file(r.pipe, &ID) == FILTER_UNKNOWN);
    cache.known = true;
    cache.generation++;
    CHECK(pipeline_accept_file(r.pipe, &ID) == FILTER_ACCEPT);
    (void)pipeline_preview(r.pipe, &e, &pl);
    CHECK_MEM(pl.msg, pl.msg_len, "low");
    CHECK(pl.severity == LOG_SEV_WARN);
    cache.label_value = "database";
    cache.generation++;
    (void)pipeline_preview(r.pipe, &e, &pl);
    CHECK_MEM(pl.msg, pl.msg_len, "warn low");
    CHECK(pl.severity == LOG_SEV_UNKNOWN);

    char err[CONFIG_ERROR_MAX] = "";
    static const char *const modes[] = { "none", "auto" };
    for (size_t i = 0; i < _Countof(modes); i++) {
        char doc[320];
        snprintf(doc, sizeof(doc),
                 "version: 1\ntext: [{match: {container: app}, mode: %s}]\n"
                 "multiline: [{match: {container: app}, mode: %s}]\n", modes[i], modes[i]);
        config_logconfig *lc = config_logconfig_parse(r.cfg, doc, strlen(doc), err, sizeof(err));
        CHECK(lc && pipeline_set_logconfig(r.pipe, lc));
        if (!lc)
            continue;
        (void)pipeline_preview(r.pipe, &e, &pl);
        CHECK_MEM(pl.msg, pl.msg_len, i ? "warn low" : "APP warn low");
        const multiline_rule *ml = pipeline_multiline(r.pipe, &src);
        CHECK(ml && ml->mode == (i ? ML_PATTERN : ML_NONE));
        CHECK(ml && !!ml->single == !!i);
        cache.known = false;
        cache.generation++;
        CHECK(pipeline_accept_file(r.pipe, &ID) == (i ? FILTER_UNKNOWN : FILTER_ACCEPT));
        cache.known = true;
        cache.generation++;
        CHECK(pipeline_set_logconfig(r.pipe, nullptr));
        config_logconfig_free(lc);
    }
    const char *invalid[] = {
        "text: [{match: {container: app}, mode: none, format: '{message}'}]",
        "text: [{match: {container: app}, use: builtin.none}]",
        "multiline: [{match: {container: app}, mode: java, single: '*'}]",
        "multiline: [{match: {container: app}, use: builtin.none}]",
        "library: {version: 1}"
    };
    for (size_t i = 0; i < _Countof(invalid); i++) {
        char doc[256];
        snprintf(doc, sizeof(doc), "version: 1\n%s\n", invalid[i]);
        config_logconfig *lc = config_logconfig_parse(r.cfg, doc, strlen(doc), err, sizeof(err));
        CHECK(!lc);
        config_logconfig_free(lc);
    }
    rig_down(&r);
}

static void test_rejected_entries_keep_parser_preference(void)
{
    static const char *const modes[] = {
        "parse: {text: {default: auto}}\n",
        "parse: {text: {use: builtin.auto}}\n",
    };
    for (size_t i = 0; i < _Countof(modes); i++) {
        rig r;
        if (!rig_up(&r, modes[i], nullptr))
            continue;
        source *src = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 8);
        CHECK(src != nullptr);
        if (src) {
            uint64_t seq[8] = { 0 };
            for (unsigned j = 0; j < _Countof(seq); j++)
                CHECK(source_track(src, j + 1, &seq[j]));
            CHECK(source_ring_full(src));
            const char *line = "[14:31:09.123] TRACE (7 on edge): receiving";
            CHECK(!emit_line(r.pipe, src, 20, line));
            CHECK_U64(src->text_memo[0], TEXT_NONE);
            CHECK_U64(src->format_hint[0], 0);
            for (unsigned j = 0; j < _Countof(seq); j++)
                source_ack(src, seq[j]);
            CHECK(emit_line(r.pipe, src, 20, line));
            CHECK(i ? src->format_hint[0] != 0 : src->text_memo[0] == TEXT_NODE);
            CHECK_U64(src->safe_offset, 20);
            // Repeat with a full sink and a nonempty preference.
            sink out = { 0 };
            CHECK(sink_init(&out, "stdout", &keeps, 8, 1));
            sink *sinks[] = { &out };
            pipeline_configure(r.pipe, r.cfg, sinks, 1);
            CHECK(emit_line(r.pipe, src, 30, line));
            CHECK(!sink_accepts(&out));
            uint16_t before = src->format_hint[0];
            CHECK(!emit_line(r.pipe, src, 40, "msg=hello level=info"));
            CHECK_U64(src->format_hint[0], before);
            CHECK_U64(src->text_memo[0], i ? TEXT_NONE : TEXT_NODE);
            record_release(rqueue_pop(&out.q));
            CHECK(emit_line(r.pipe, src, 40, "msg=hello level=info"));
            CHECK(i ? src->format_hint[0] != before : src->text_memo[0] == TEXT_LOGFMT);
            record_release(rqueue_pop(&out.q));
            CHECK_U64(src->safe_offset, 40);
            sink_destroy(&out);
            source_release(src);
        }
        rig_down(&r);
    }
}

static void test_only_effective_parser_waits_for_metadata(void)
{
    rig r;
    if (!rig_up(&r, "parse:\n"
                    "  text:\n"
                    "    default: logfmt\n"
                    "    rules:\n"
                    "      - { match: { label: 'format=nginx' }, mode: nginx }\n", nullptr))
        return;
    CHECK(pipeline_accept_file(r.pipe, &ID) == FILTER_ACCEPT);
    fake_cache cache = { 0 };
    pod_meta meta = meta_for(&cache);
    pipeline_set_pod_meta(r.pipe, &meta);
    CHECK(pipeline_accept_file(r.pipe, &ID) == FILTER_UNKNOWN);
    static const char DOC[] =
        "version: 1\n"
        "text:\n"
        "  - { match: { container: app }, mode: spring }\n"
        "  - { match: { namespace: '*' }, mode: auto }\n";
    char err[CONFIG_ERROR_MAX] = { 0 };
    config_logconfig *doc = config_logconfig_parse(r.cfg, DOC, sizeof(DOC) - 1, err, sizeof(err));
    CHECK(doc != nullptr);
    if (doc) {
        CHECK(pipeline_set_logconfig(r.pipe, doc));
        CHECK(pipeline_accept_file(r.pipe, &ID) == FILTER_ACCEPT);
        pod_identity worker = ID;
        worker.container = (char *)"worker";
        CHECK(pipeline_accept_file(r.pipe, &worker) == FILTER_UNKNOWN);
        cache.known = true;
        CHECK(pipeline_accept_file(r.pipe, &worker) == FILTER_ACCEPT);
        CHECK(pipeline_set_logconfig(r.pipe, nullptr));
    }
    config_logconfig_free(doc);
    rig_down(&r);
}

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

    cache.known = false;
    CHECK(config_text_for_meta(c, &ID, &meta) == TEXT_NONE);

    config_free(c);
}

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

        cache.known = false;
        cache.generation++;
        CHECK(pipeline_route(r.pipe, src, &in) == &r.cfg->routes.rules[1]);
        source_release(src);
    }
    rig_down(&r);
}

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
    test_run("matching/compact-events-without-a-level", test_compact_events_without_a_level);
    test_run("matching/levels-of-mongodb", test_levels_of_mongodb);
    test_run("matching/json-severity-after-layout-change", test_json_severity_after_layout_change);
    test_run("matching/logfmt-severity-after-layout-change", test_logfmt_severity_after_layout_change);
    test_run("matching/layouts-of-each-stream", test_layouts_of_each_stream);
    test_run("matching/json-shares-any-names", test_json_shares_any_names);
    test_run("matching/json-fields-survive-changes", test_json_fields_survive_changes);
    test_run("matching/raw-json-field-spans", test_raw_json_field_spans);
    test_run("matching/spring-shares-with-json-queued", test_spring_shares_with_json_queued);
    test_run("matching/logconfig-rebinds-multiline-limits", test_logconfig_rebinds_multiline_limits);
    test_run("matching/custom-selector-precedence", test_custom_selector_precedence);
    test_run("matching/restored-time-field-layout", test_restored_time_field_layout);
    test_run("matching/restored-time-field-key-limit", test_restored_time_field_key_limit);
    test_run("matching/a-rejected-time-comes-on-top", test_a_rejected_time_comes_on_top);
    test_run("matching/a-rejected-time-that-is-no-field", test_a_rejected_time_that_is_no_field);
    test_run("matching/missing-digits-come-from-the-stamp", test_missing_digits_come_from_the_stamp);
    test_run("matching/filled-times-keep-the-order", test_filled_times_keep_the_order);
    test_run("matching/rejected-entries-keep-preference",
             test_rejected_entries_keep_parser_preference);
    test_run("matching/idle-pipeline-releases-scratch", test_idle_pipeline_releases_scratch);
    test_run("matching/termination-retries-reuse-redaction-scratch",
             test_termination_retries_reuse_redaction_scratch);
    test_run("matching/text-for-meta-honors-labels", test_text_for_meta_honors_labels);
    test_run("matching/only-effective-parser-waits-for-metadata",
             test_only_effective_parser_waits_for_metadata);
    test_run("matching/fixed-and-expression", test_fixed_and_expression_both_hold);
    test_run("matching/expression-is-specific", test_an_expression_makes_a_rule_specific);
    test_run("matching/scope-sees-the-expression", test_scope_and_meta_see_through_the_expression);
    test_run("matching/pod-check-leaves-it-alone", test_pod_check_leaves_the_expression_alone);
    test_run("matching/filter-defers-on-expression", test_filter_defers_on_an_expression);
    test_run("matching/filter-with-an-or", test_filter_with_an_or);
    test_run("matching/collect-self-daemonset", test_collect_self_checks_the_daemonset);
    test_run("matching/merge-can-orphan-a-rule", test_merge_can_place_a_rule_out_of_reach);
    test_run("matching/drops-behind-a-full-ring", test_drops_behind_a_full_ring);
    test_run("matching/only-routes-needing-ids-keep-the-offset",
             test_only_routes_needing_ids_keep_the_offset);
    test_run("matching/loki-prefix-survives-sink-replacement",
             test_loki_prefix_survives_sink_replacement);
    test_run("matching/loki-logfmt-survives-changes", test_loki_logfmt_survives_changes);
    test_run("matching/logfmt-fanout-handoff", test_logfmt_fanout_handoff);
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
