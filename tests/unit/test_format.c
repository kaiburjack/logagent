#include "pattern.h"
#include "suites.h"
#include "test.h"

typedef struct {
    arena mem, scratch;
    pat_builder b;
    char err[512];
    const format_program *program;
    json_parse_config json;
    parsed_line out;
    uint16_t hint;
} fixture;

static yaml_node scalar(const char *s)
{
    return (yaml_node){ .kind = YAML_SCALAR, .line = 1, .u.scalar = { s, strlen(s) } };
}

static void setup(fixture *f)
{
    *f = (fixture){ 0 };
    arena_init(&f->mem, 4096);
    arena_init(&f->scratch, 32768);
    f->b = (pat_builder){ .mem = &f->mem, .err = f->err, .errcap = sizeof(f->err),
                          .path = "parse.library" };
    parse_config_defaults(&f->json);
}

static void teardown(fixture *f)
{
    arena_free(&f->scratch);
    arena_free(&f->mem);
}

static bool load(fixture *f, const char *yaml)
{
    yaml_error error = { 0 };
    yaml_node *node = yaml_parse(&f->mem, yaml, strlen(yaml), &error);
    if (!node)
        test_failf(__FILE__, __LINE__, "fixture at %d: %s", error.line, error.msg);
    return node && pat_library(&f->b, node);
}

static void select_format(fixture *f, const char *name)
{
    yaml_node n = scalar(name);
    f->program = pat_format(&f->b, &n);
    f->hint = 0;
    if (!f->program)
        test_failf(__FILE__, __LINE__, "format %s: %s", name, f->err);
}

static void compile(fixture *f, const char *yaml)
{
    setup(f);
    if (!load(f, yaml))
        test_failf(__FILE__, __LINE__, "%s", f->err);
    else
        select_format(f, "custom");
}

static bool run(fixture *f, const char *event)
{
    if (!f->program)
        return false;
    arena_reset(&f->scratch);
    pat_context ctx = { .scratch = &f->scratch, .json = &f->json,
                        .raw = event, .len = strlen(event) };
    bool matched = format_run(f->program, &ctx, &f->out, &f->hint);
    if (format_infers(f->program))
        format_infer(f->program, &ctx, &f->out);
    return matched;
}

static void field(const fixture *f, unsigned i, const char *key, const char *value)
{
    CHECK(i < f->out.field_count);
    if (i < f->out.field_count) {
        const log_field *v = &f->out.fields[i];
        CHECK_MEM(v->key, v->key_len, key);
        CHECK_MEM(v->val, v->val_len, value);
    }
}

static void test_template_projections(void)
{
    fixture f;
    setup(&f);
    yaml_node fmt = scalar("APP {time} {level} {service} | {message}");
    f.program = format_template(&f.b, &fmt);
    CHECK(f.program != nullptr);
    CHECK(!format_explicit_json(f.program));
    CHECK(!format_infers(f.program));
    CHECK(run(&f, "APP 2026-12-18T14:31:06Z ERROR checkout | failed\r\n\tat app\nend"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "failed\r\n\tat app\nend");
    CHECK(f.out.severity == LOG_SEV_ERROR && f.out.has_ts && f.out.lift_incomplete);
    uint64_t expected;
    CHECK(rfc3339_parse("2026-12-18T14:31:06Z", 20, &expected));
    CHECK_U64(f.out.ts_ns, expected);
    CHECK_U64(f.out.field_count, 1);
    field(&f, 0, "service", "checkout");
    CHECK(!run(&f, "APP 2026-12-18T14:31:06Z WHAT checkout | test"));
    CHECK(!f.out.matched && !f.out.field_count && !f.out.has_ts);
    CHECK(!run(&f, "APP 2026-02-29T14:31:06Z WARN checkout | test"));
    CHECK(run(&f, "APP 2026-12-18T14:31:06Z WARN checkout | "));
    CHECK(f.out.msg != nullptr && f.out.msg_len == 0);

    fmt = scalar("{{{level}}} {_}/{_} {service}");
    f.program = format_template(&f.b, &fmt);
    const char *raw = "{INFO} a/b web\r\n  detail";
    CHECK(run(&f, raw));
    CHECK(f.out.msg == raw && f.out.msg_len == strlen(raw));
    CHECK_U64(f.out.field_count, 1);
    field(&f, 0, "service", "web");
    teardown(&f);
}

#define PAIRS "version: 1\npatterns:\n" \
              "  pairs: {scan: [{pairs: {as: kv, min: 2}}]}\nformats:\n"

static void test_proxy_fields_and_ranges(void)
{
    fixture f;
    compile(&f, PAIRS
        "  custom:\n"
        "    rules:\n"
        "      - pattern: pairs\n"
        "        when: 'kv.method && kv.path && kv.response_code = \"[0-9][0-9][0-9]\"'\n"
        "        emit:\n"
        "          message: raw\n"
        "          time: {from: kv.start_time, layout: rfc3339}\n"
        "          severity:\n"
        "            from: kv.response_code\n"
        "            ranges: {\"500..599\": error, \"400..499\": warn}\n"
        "            map: {\"503\": fatal}\n"
        "            default: info\n"
        "          fields: {from: kv}\n"
        "    fallback: raw\n");
    const char *raw = "start_time=2026-12-18T14:31:07Z method=GET path=\"/ready\" response_code=503";
    CHECK(run(&f, raw));
    CHECK(f.out.layout == RECORD_KEYS_LOGFMT);
    CHECK(f.out.severity == LOG_SEV_FATAL && f.out.has_ts);
    CHECK(f.out.ts_key == nullptr);
    CHECK_MEM(f.out.msg, f.out.msg_len, raw);
    CHECK_U64(f.out.field_count, 4);
    field(&f, 0, "start_time", "2026-12-18T14:31:07Z");
    field(&f, 1, "method", "GET");
    field(&f, 2, "path", "/ready");
    field(&f, 3, "response_code", "503");
    CHECK(run(&f, "method=GET path=/ response_code=500") && f.out.severity == LOG_SEV_ERROR);
    CHECK(run(&f, "method=GET path=/ response_code=404") && f.out.severity == LOG_SEV_WARN);
    CHECK(run(&f, "method=GET path=/ response_code=302") && f.out.severity == LOG_SEV_INFO);
    CHECK(!run(&f, "method=GET path=/ response_code=0"));
    CHECK(!run(&f, "method=GET path=/ response_code=200 user_agent=\"unterminated"));
    CHECK(!f.out.matched && !f.out.field_count && f.out.severity == LOG_SEV_UNKNOWN);
    teardown(&f);
}

static void test_ranked_keys_and_consumption(void)
{
    fixture f;
    compile(&f, PAIRS
        "  custom:\n"
        "    rules:\n"
        "      - pattern: pairs\n"
        "        emit:\n"
        "          message: {from: kv, keys: [msg, message], consume: true, default: missing}\n"
        "          time: {from: [kv.t, kv.ts], layout: unix_ms, consume: true}\n"
        "          severity: {from: [kv.level, kv.sev], consume: true, default: notice}\n"
        "          fields: {from: kv, alias: kv.id}\n"
        "    fallback: raw\n");
    CHECK(run(&f, "message=other t=bad id=42 msg=chosen level=bad sev=warn ts=1234000 alias=old"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "chosen");
    CHECK(f.out.severity == LOG_SEV_WARN && f.out.has_ts);
    CHECK_U64(f.out.ts_ns, UINT64_C(1234000000000));
    CHECK_MEM(f.out.ts_key, f.out.ts_key_len, "ts");
    CHECK_MEM(f.out.ts_val, f.out.ts_val_len, "1234000");
    CHECK_U64(f.out.field_count, 5);
    field(&f, 0, "alias", "42");
    field(&f, 1, "message", "other");
    field(&f, 2, "t", "bad");
    field(&f, 3, "id", "42");
    field(&f, 4, "level", "bad");
    CHECK(f.out.lift_incomplete);
    CHECK(run(&f, "id=4 ts=invalid"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "missing");
    CHECK(f.out.severity == LOG_SEV_NOTICE && !f.out.has_ts);
    CHECK_U64(f.out.field_count, 3);
    teardown(&f);
}

static void test_pg_detail_projection(void)
{
    fixture f;
    compile(&f, "version: 1\n"
        "patterns:\n"
        "  db:\n"
        "    scan:\n"
        "      - timestamp: {layout: rfc3339, as: clock}\n"
        "      - literal: ' ['\n"
        "      - unsigned: {as: pid}\n"
        "      - literal: '] '\n"
        "      - word: {as: tag}\n"
        "      - literal: ':  '\n"
        "      - rest: {as: body}\n"
        "formats:\n"
        "  custom:\n"
        "    rules:\n"
        "      - pattern: db\n"
        "        emit:\n"
        "          message: body\n"
        "          severity: {from: tag, map: {ERROR: error, FATAL: fatal}}\n"
        "          time: {from: clock}\n"
        "          fields: {pid: pid}\n"
        "          detail:\n"
        "            - {pattern: db, when: 'same(pid, head.pid)', message: body}\n"
        "            - {message: raw}\n"
        "    fallback: raw\n");
    CHECK(run(&f, "2026-12-18T14:31:06Z [41] ERROR:  insert failed\r\n"
                  "2026-12-18T14:31:06Z [41] DETAIL:  duplicate key\r\n"
                  "2026-12-18T14:31:06Z [041] HINT:  unrelated\n"
                  "\n  caret\n"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "insert failed\r\nduplicate key\r\n"
              "2026-12-18T14:31:06Z [041] HINT:  unrelated\n\n  caret\n");
    CHECK(f.out.has_ts && f.out.severity == LOG_SEV_ERROR);
    CHECK_U64(f.out.field_count, 1);
    field(&f, 0, "pid", "41");
    teardown(&f);
}

static void test_explicit_json_and_inference(void)
{
    fixture f;
    compile(&f,
        "version: 1\n"
        "patterns:\n"
        "  obj: {scan: [{json: {as: obj}}]}\n"
        "formats:\n"
        "  custom:\n"
        "    json: explicit\n"
        "    rules:\n"
        "      - pattern: obj\n"
        "        subject: event\n"
        "        emit:\n"
        "          message: {from: obj.msg, consume: true}\n"
        "          severity: {from: obj.level, consume: true}\n"
        "          fields: {from: obj}\n"
        "    infer:\n"
        "      - {when: 'result.fields.status = 503', severity: error}\n"
        "      - {when: 'result.level = warn && result.message = \"fatal*\"', override: true, severity: fatal}\n"
        "      - {subject: last, when: 'joined && raw = \"Trace:*\"', severity: debug}\n"
        "    fallback: raw\n"
        "  none: {rules: [], fallback: raw, infer: []}\n");
    CHECK(format_explicit_json(f.program));
    CHECK(format_infers(f.program));
    CHECK(run(&f, "{\n  \"msg\":\"escaped\\nword\", \"status\":503, \"ctx\":{\"k\":1}\n}"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "escaped\nword");
    CHECK(f.out.severity == LOG_SEV_ERROR);
    CHECK_U64(f.out.field_count, 2);
    field(&f, 0, "status", "503");
    field(&f, 1, "ctx", "{\"k\":1}");
    CHECK(run(&f, "{\"msg\":\"done\",\"status\":503,\"level\":\"info\"}"));
    CHECK(f.out.severity == LOG_SEV_INFO);
    CHECK(run(&f, "{\"msg\":\"fatal!\",\"status\":503,\"level\":\"warn\"}"));
    CHECK(f.out.severity == LOG_SEV_FATAL);
    CHECK(!run(&f, "bad\nTrace: no parser"));
    CHECK(f.out.severity == LOG_SEV_DEBUG);
    CHECK(!run(&f, "{\"msg\":false,}"));
    CHECK(!f.out.matched && !f.out.field_count && f.out.severity == LOG_SEV_UNKNOWN);
    f.json.enabled = false;
    CHECK(!run(&f, "{\"msg\":\"valid but disabled\"}"));

    select_format(&f, "none");
    CHECK(format_infers(f.program) && !format_explicit_json(f.program));
    CHECK(!run(&f, "bad\nTrace: no parser") && f.out.severity == LOG_SEV_UNKNOWN);
    teardown(&f);
}

static void test_level_from_the_configured_names(void)
{
    static const struct {
        const char  *line;
        log_severity want;
        uint32_t     fields;
    } rows[] = {
        { "{\"LogLevel\":\"Error\",\"n\":1}", LOG_SEV_ERROR, 1 },
        { "{\"LogLevel\":2,\"n\":1}", LOG_SEV_UNKNOWN, 2 },
        { "{\"Level\":\"2\",\"level\":\"3\"}", LOG_SEV_ERROR, 1 },
        { "{\"level\":2,\"n\":1}", LOG_SEV_FATAL, 1 },
        { "{\"level\":\"\",\"LogLevel\":\"\"}", LOG_SEV_UNKNOWN, 2 },
    };
    fixture f;
    compile(&f, "version: 1\n"
        "patterns:\n"
        "  obj: {scan: [{json: {as: obj}}]}\n"
        "formats:\n"
        "  custom:\n"
        "    json: explicit\n"
        "    rules:\n"
        "      - pattern: obj\n"
        "        emit:\n"
        "          severity: {from: obj, keys: severity_keys, consume: true}\n"
        "          fields: {from: obj}\n"
        "    fallback: raw\n");
    for (size_t i = 0; i < _Countof(rows); i++) {
        CHECK(run(&f, rows[i].line));
        CHECK_U64(f.out.severity, rows[i].want);
        CHECK_U64(f.out.field_count, rows[i].fields);
    }
    teardown(&f);

    static const char *const severities[] = {
        "obj.LogLevel", "{from: obj, keys: severity_keys, map: {'3': error}}",
        "{from: obj, keys: severity_keys, ranges: {'2..4': error}}",
    };
    for (size_t i = 0; i < _Countof(severities); i++) {
        char yaml[400];
        snprintf(yaml, sizeof(yaml),
                 "version: 1\n"
                 "patterns: {obj: {scan: [{json: {as: obj}}]}}\n"
                 "formats:\n"
                 "  custom: {json: explicit, rules: [{pattern: obj, emit: {severity: %s}}], fallback: raw}\n",
                 severities[i]);
        compile(&f, yaml);
        CHECK(run(&f, "{\"LogLevel\":3}"));
        CHECK_U64(f.out.severity, LOG_SEV_ERROR);
        teardown(&f);
    }
}

static void test_preference_and_includes(void)
{
    fixture f;
    compile(&f, PAIRS
        "  custom:\n"
        "    prefer: last_match\n"
        "    rules:\n"
        "      - {id: first, when: 'raw = \"one*\"', emit: {severity: info}}\n"
        "      - {include: base, except: [omit]}\n"
        "      - {include: builtin.logfmt, except: [permissive]}\n"
        "    fallback: raw\n"
        "  base:\n"
        "    rules:\n"
        "      - {id: omit, emit: {severity: trace}}\n"
        "      - id: second\n"
        "        when: 'raw = \"two*\"'\n"
        "        retry_when: 'raw = \"*retry\"'\n"
        "        emit: {severity: warn}\n"
        "      - id: third\n"
        "        when: 'raw = \"three*\"'\n"
        "        remember: {when: 'result.message = \"three*remember\"', rule: second}\n"
        "        emit: {severity: error}\n"
        "    fallback: raw\n"
        "  ordered:\n"
        "    rules: [{include: custom}]\n"
        "    fallback: raw\n");
    CHECK(run(&f, "one") && f.out.severity == LOG_SEV_INFO && f.hint == 1);
    CHECK(run(&f, "two") && f.out.severity == LOG_SEV_WARN && f.hint == 2);
    CHECK(run(&f, "one retry") && f.out.severity == LOG_SEV_WARN && f.hint == 2);
    CHECK(run(&f, "two") && f.out.severity == LOG_SEV_WARN);
    CHECK(run(&f, "one") && f.out.severity == LOG_SEV_INFO);
    CHECK(run(&f, "three") && f.out.severity == LOG_SEV_ERROR && f.hint == 3);
    CHECK(run(&f, "three remember") && f.hint == 2);
    CHECK(!run(&f, "none") && f.hint == 2);
    CHECK(run(&f, "one retry") && f.out.severity == LOG_SEV_WARN);
    CHECK(run(&f, "msg=working level=debug") && f.out.severity == LOG_SEV_DEBUG);
    CHECK(!run(&f, "stray pair=bad"));

    select_format(&f, "ordered");
    CHECK(run(&f, "two") && f.out.severity == LOG_SEV_WARN && !f.hint);
    CHECK(run(&f, "one retry") && f.out.severity == LOG_SEV_INFO);
    teardown(&f);
}

static void test_lists_and_required_values(void)
{
    fixture f;
    compile(&f, PAIRS
        "  custom:\n"
        "    rules:\n"
        "      - pattern: pairs\n"
        "        emit:\n"
        "          message: [{literal: '['}, 'kv[\"trace.id\"]', {literal: '] '}, {from: kv.msg, required: true}]\n"
        "          time: {from: kv.ts, consume: true, layout: unix_ns, required: true}\n"
        "          severity: {from: kv.level, required: true}\n"
        "          fields: {from: kv, ts: kv.level}\n"
        "      - pattern: pairs\n"
        "        emit:\n"
        "          message: [{from: kv.msg, consume: true}, kv.missing]\n"
        "          fields: {from: kv}\n"
        "    fallback: raw\n");
    CHECK(run(&f, "level=error ts=1234 trace.id=9 msg=timeout"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "[9] timeout");
    CHECK(f.out.severity == LOG_SEV_ERROR && f.out.has_ts && f.out.ts_ns == 1234);
    CHECK(f.out.ts_key == nullptr);
    field(&f, 0, "ts", "error");
    const char *raw[] = {
        "level=error ts=bogus trace.id=9 msg=timeout",
        "level=error ts=1234 trace.id=9",
        "level=unknown ts=1234 trace.id=9 msg=timeout"
    };
    for (unsigned i = 0; i < _Countof(raw); i++) {
        CHECK(run(&f, raw[i]));
        CHECK(f.out.severity == LOG_SEV_UNKNOWN && !f.out.has_ts && !f.out.ts_key);
        CHECK_MEM(f.out.msg, f.out.msg_len, raw[i]);
        CHECK_U64(f.out.field_count, i == 1 ? 3 : 4);
    }
    teardown(&f);
}

static void test_required_time_defaults(void)
{
    fixture f;
    compile(&f, PAIRS
        "  custom:\n"
        "    rules:\n"
        "      - pattern: pairs\n"
        "        emit:\n"
        "          time: {from: [kv.ts, kv.at], consume: true, required: true, default: cri}\n"
        "          message: kv.msg\n"
        "          fields: {from: kv}\n"
        "    fallback: raw\n"
        "  strict:\n"
        "    rules: [{pattern: pairs, emit: {time: {from: kv.ts, required: true}}}]\n"
        "    fallback: raw\n"
        "  fixed:\n"
        "    rules: [{pattern: pairs, emit: {time: {from: kv.ts, required: true, default: 42}}}]\n"
        "    fallback: raw\n");
    const char *rows[] = { "msg=ok id=9", "msg=ok ts=bad" };
    for (size_t i = 0; i < _Countof(rows); i++) {
        CHECK(run(&f, rows[i]));
        CHECK(!f.out.has_ts && !f.out.ts_key);
        CHECK_MEM(f.out.msg, f.out.msg_len, "ok");
        CHECK_U64(f.out.field_count, 2);
        field(&f, 1, i ? "ts" : "id", i ? "bad" : "9");
    }
    CHECK(run(&f, "msg=ok ts=bad at=12"));
    CHECK(f.out.has_ts && f.out.ts_ns == UINT64_C(12000000000));
    CHECK_U64(f.out.field_count, 2);
    field(&f, 1, "ts", "bad");
    select_format(&f, "strict");
    CHECK(!run(&f, rows[0]));
    CHECK(!run(&f, rows[1]));
    select_format(&f, "fixed");
    CHECK(run(&f, rows[1]));
    CHECK(f.out.has_ts && f.out.ts_ns == UINT64_C(42000000000));
    teardown(&f);
}

static void test_duplicates_and_caps(void)
{
    fixture f;
    compile(&f, PAIRS
        "  custom: {rules: [{pattern: pairs, emit: {message: kv.id, fields: {from: kv}}}], fallback: raw}\n"
        "  last: {rules: [{pattern: pairs, emit: {message: kv.id, fields: {from: kv, duplicates: last}}}], fallback: raw}\n"
        "  keep: {rules: [{pattern: pairs, emit: {message: kv.id, fields: {from: kv, duplicates: keep}}}], fallback: raw}\n"
        "  reject: {rules: [{pattern: pairs, emit: {severity: info, fields: {from: kv, duplicates: reject}}}], fallback: raw}\n");
    const char *dups = "id=first x=2 id=second";
    CHECK(run(&f, dups));
    CHECK_U64(f.out.field_count, 2);
    CHECK_MEM(f.out.msg, f.out.msg_len, "first");
    CHECK(f.out.lift_incomplete && f.out.keys_plain);
    field(&f, 0, "id", "first");
    field(&f, 1, "x", "2");
    f.json.max_fields = 1;
    f.json.max_field_bytes = 6;
    CHECK(run(&f, "id=ab€cd x=second") && f.out.lift_incomplete);
    CHECK_U64(f.out.field_count, 1);
    field(&f, 0, "id", "ab...");
    CHECK_MEM(f.out.msg, f.out.msg_len, "ab€cd");
    f.json.lift_fields = false;
    CHECK(run(&f, dups) && !f.out.field_count && f.out.lift_incomplete);
    parse_config_defaults(&f.json);
    select_format(&f, "last");
    CHECK(run(&f, dups) && f.out.lift_incomplete);
    CHECK_MEM(f.out.msg, f.out.msg_len, "second");
    field(&f, 0, "x", "2");
    field(&f, 1, "id", "second");
    select_format(&f, "keep");
    CHECK(run(&f, "id=first x=2 di=3") && f.out.keys_plain);
    CHECK(run(&f, dups) && !f.out.lift_incomplete && !f.out.keys_plain);
    CHECK_U64(f.out.field_count, 3);
    CHECK_MEM(f.out.msg, f.out.msg_len, "first");
    field(&f, 2, "id", "second");
    select_format(&f, "reject");
    CHECK(!run(&f, dups));
    CHECK(!f.out.field_count && !f.out.matched && f.out.severity == LOG_SEV_UNKNOWN);
    CHECK(run(&f, "a=one b=two") && f.out.severity == LOG_SEV_INFO);
    teardown(&f);
}

static void test_raw_field_coverage(void)
{
    fixture f;
    compile(&f, "version: 1\n"
        "patterns:\n"
        "  pairs: {scan: [{optional: [{literal: 'WARN '}]}, {pairs: {as: kv}}]}\n"
        "  prefix: {scan: [{pairs: {as: kv, complete: false}}, {literal: ' tail'}]}\n"
        "formats:\n"
        "  custom:\n"
        "    rules:\n"
        "      - {pattern: pairs, emit: {fields: {from: kv}}}\n"
        "      - {pattern: prefix, emit: {fields: {from: kv}}}\n"
        "    fallback: raw\n"
        "  plain: {rules: [{pattern: pairs, emit: {message: kv.msg, fields: {from: kv}}}], fallback: raw}\n"
        "  roles:\n"
        "    rules:\n"
        "      - pattern: pairs\n"
        "        emit:\n"
        "          message: {from: kv, keys: message_keys, consume: true}\n"
        "          severity: {from: kv, keys: severity_keys, consume: true}\n"
        "          time: {from: kv, keys: time_keys, consume: true}\n"
        "          fields: {from: kv}\n"
        "    fallback: raw\n"
        "  subset: {rules: [{pattern: pairs, emit: {fields: {id: kv.id}}}], fallback: raw}\n"
        "  copy: {rules: [{emit: {fields: {line: raw}}}], fallback: raw}\n");
    const char *profiles[] = { "custom", "plain", "roles" };
    for (unsigned i = 0; i < _Countof(profiles); i++) {
        select_format(&f, profiles[i]);
        CHECK(run(&f, "id=3 path=/") && !f.out.lift_incomplete);
        CHECK(run(&f, "id=3 path=/\r") && !f.out.lift_incomplete);
        CHECK_U64(f.out.field_count, 2);
        CHECK(f.out.layout == RECORD_KEYS_LOGFMT);
        CHECK(run(&f, "WARN id=3 path=/") && f.out.lift_incomplete);
        CHECK_MEM(f.out.msg, f.out.msg_len, "WARN id=3 path=/");
        CHECK_U64(f.out.field_count, 2);
        field(&f, 0, "id", "3");
        field(&f, 1, "path", "/");
        if (i) {
            CHECK(run(&f, "WARN id=3 msg=ready") && !f.out.lift_incomplete);
            CHECK_MEM(f.out.msg, f.out.msg_len, "ready");
        }
        // A warmed map can cover the entire scan without covering the raw
        // event. The leading literal and duplicate keys still matter.
        parse_config_index(&f.json);
        for (unsigned j = 0; j < 32; j++)
            CHECK(run(&f, "id=3 path=/ a=1 b=2 c=3 d=4") && !f.out.lift_incomplete);
        CHECK(run(&f, "id=3 path=/ a=1 b=2 c=3 d=4\r") && !f.out.lift_incomplete);
        CHECK_U64(f.out.layout_id, 0);
        CHECK_MEM(f.out.msg, f.out.msg_len, "id=3 path=/ a=1 b=2 c=3 d=4\r");
        CHECK(run(&f, "WARN id=3 path=/ a=1 b=2 c=3 d=4") && f.out.lift_incomplete);
        CHECK_U64(f.out.layout_id, 0);
        CHECK_MEM(f.out.msg, f.out.msg_len, "WARN id=3 path=/ a=1 b=2 c=3 d=4");
        CHECK_U64(f.out.field_count, 6);
        CHECK(run(&f, "id=3 path=/ a=1 b=2 c=3 id=4") && f.out.lift_incomplete);
        CHECK_U64(f.out.layout_id, 0);
        CHECK_U64(f.out.field_count, 5);
        field(&f, 0, "id", "3");
    }
    select_format(&f, "custom");
    CHECK(run(&f, "id=3 path=/ tail") && f.out.lift_incomplete);
    CHECK_MEM(f.out.msg, f.out.msg_len, "id=3 path=/ tail");
    CHECK_U64(f.out.field_count, 2);
    select_format(&f, "subset");
    CHECK(run(&f, "id=3 path=/") && f.out.lift_incomplete);
    CHECK_U64(f.out.field_count, 1);
    field(&f, 0, "id", "3");
    select_format(&f, "copy");
    CHECK(run(&f, "id=3 path=/") && !f.out.lift_incomplete);
    field(&f, 0, "line", "id=3 path=/");
    teardown(&f);
}

static void test_detail_last_line(void)
{
    fixture f;
    compile(&f, "version: 1\n"
        "patterns:\n"
        "  body: {scan: [{literal: body}], require: 'last = END && previous = BEGIN'}\n"
        "formats:\n"
        "  custom:\n"
        "    rules:\n"
        "      - emit:\n"
        "          detail:\n"
        "            - {when: 'matches(body, raw)', message: {literal: rewritten}}\n"
        "            - {when: 'previous = body && same(raw, last)', message: {literal: done}}\n"
        "    infer:\n"
        "      - {when: 'last = END', severity: info}\n"
        "      - {subject: event, when: 'last && len(last) = 0', severity: debug}\n"
        "    fallback: raw\n");
    CHECK(run(&f, "BEGIN\nbody\nEND"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "BEGIN\nrewritten\ndone");
    CHECK(f.out.severity == LOG_SEV_INFO);
    CHECK(run(&f, "BEGIN\r\nbody\r\nEND\r"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "BEGIN\r\nrewritten\r\ndone");
    CHECK(f.out.severity == LOG_SEV_INFO);
    CHECK(run(&f, "BEGIN\nbody\nEND\n"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "BEGIN\nbody\nEND\n");
    CHECK(f.out.severity == LOG_SEV_DEBUG);
    CHECK(run(&f, "END"));
    CHECK(f.out.severity == LOG_SEV_INFO);
    teardown(&f);
}

static void test_copied_crlf(void)
{
    fixture f;
    compile(&f, "version: 1\n"
        "formats:\n"
        "  custom:\n"
        "    rules:\n"
        "      - emit:\n"
        "          message: [{literal: 'H '}, raw]\n"
        "          detail:\n"
        "            - {when: 'raw = \"A*\"', message: [{literal: 'D '}, raw]}\n"
        "            - {message: raw}\n"
        "    fallback: raw\n"
        "  simple:\n"
        "    rules: [{emit: {message: [{literal: 'H '}, raw]}}]\n"
        "    fallback: raw\n");
    CHECK(run(&f, "first\r\nA detail\r\nraw\r\n\r\nlast"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "H first\r\nD A detail\r\nraw\r\n\r\nlast");
    CHECK(run(&f, "first\nA detail\r\nlast"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "H first\nD A detail\r\nlast");
    select_format(&f, "simple");
    CHECK(run(&f, "first\r\nlast"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "H first\r\nlast");
    teardown(&f);
}

static void test_logfmt_cached_projection(void)
{
    fixture f;
    compile(&f, "version: 1\nformats:\n  custom:\n"
                "    rules: [{pattern: builtin.access, emit: {message: raw, fields: {from: kv}}}]\n"
                "    fallback: raw\n");
    static const char access[] = "method=GET path=/orders protocol=HTTP/2 response_code=200 "
                                 "response_flags=- route_name=inbound";
    static const char other[] = "a=1 b=2 c=3 d=4 e=5 f=6";
    yaml_node name = scalar("builtin.access");
    const pattern *p = pat_get(&f.b, &name);
    CHECK(p);
    if (!p) {
        teardown(&f);
        return;
    }

    arena scratch;
    arena_init(&scratch, 4096);
    pat_match match;
    pat_context ctx = { .raw = access, .len = sizeof(access) - 1, .scratch = &scratch, .json = &f.json };
    for (unsigned i = 0; i < 32; i++) {
        arena_reset(&scratch);
        CHECK(pat_run(p, &ctx, &match));
    }
    CHECK(match.values[0].logfmt);
    uint64_t id = match.values[0].logfmt ? match.values[0].logfmt->logfmt_layout_id : 0;
    CHECK(id != 0);
    // A previous group can be emitted after scanning the new single line.
    // Replace the learned names while that line's captures are still live.
    for (unsigned i = 0; i < 32; i++)
        CHECK(run(&f, other));
    ctx.cached = &match;
    ctx.scratch = &f.scratch;
    uint64_t bloom = 0, tail = 0;
    for (unsigned i = 0; i < match.values[0].count; i++) {
        const log_field *v = &match.values[0].fields[i];
        bloom |= key_bloom_bit(v->key, v->key_len);
        if (i)
            tail |= key_bloom_bit(v->key, v->key_len);
    }
    const char *formats[] = { "custom", "builtin.istio" };
    for (unsigned i = 0; i < _Countof(formats); i++) {
        select_format(&f, formats[i]);
        parse_config_defaults(&f.json);
        parse_config_index(&f.json);
        CHECK(format_run(f.program, &ctx, &f.out, nullptr));
        CHECK(f.out.keys_plain && !f.out.lift_incomplete && f.out.layout == RECORD_KEYS_LOGFMT);
        CHECK_U64(f.out.layout_id, id);
        CHECK_U64(f.out.key_bloom, bloom);
        CHECK_MEM(f.out.msg, f.out.msg_len, access);
        CHECK_U64(f.out.field_count, 6);
        field(&f, 5, "route_name", "inbound");
        f.json.max_fields = 5;
        CHECK(format_run(f.program, &ctx, &f.out, nullptr));
        CHECK(f.out.lift_incomplete && f.out.field_count == 5);
        CHECK_U64(f.out.layout_id, 0);
        f.json.max_fields = 6;
        f.json.max_field_bytes = 6;
        CHECK(format_run(f.program, &ctx, &f.out, nullptr) && f.out.lift_incomplete);
        CHECK_U64(f.out.layout_id, 0);
        field(&f, 5, "route_name", "inb...");
        f.json.lift_fields = false;
        CHECK(format_run(f.program, &ctx, &f.out, nullptr) && !f.out.field_count);
        CHECK_U64(f.out.layout_id, 0);
    }
    // The executing format determines roles, including the first field.
    parse_config_defaults(&f.json);
    f.json.message_keys[0] = "method";
    f.json.max_fields = 5;
    parse_config_index(&f.json);
    CHECK(format_run(f.program, &ctx, &f.out, nullptr) && f.out.field_count == 5);
    CHECK_MEM(f.out.msg, f.out.msg_len, "GET");
    CHECK(f.out.keys_plain && !f.out.lift_incomplete && f.out.layout == RECORD_KEYS_DYNAMIC);
    CHECK_U64(f.out.layout_id, 0);
    CHECK_U64(f.out.key_bloom, tail);
    field(&f, 0, "path", "/orders");
    field(&f, 4, "route_name", "inbound");
    f.json.indexed = false;
    CHECK(format_run(f.program, &ctx, &f.out, nullptr) && f.out.field_count == 5);
    CHECK_MEM(f.out.msg, f.out.msg_len, "GET");
    CHECK_U64(f.out.key_bloom, tail);
    f.json.message_keys[0] = "route_name";
    parse_config_index(&f.json);
    CHECK(format_run(f.program, &ctx, &f.out, nullptr) && f.out.field_count == 5);
    CHECK_MEM(f.out.msg, f.out.msg_len, "inbound");
    // A name in both lists must still prefer a valid severity or timestamp.
    f.json.message_keys[0] = "method";
    f.json.severity_keys[0] = "method";
    f.json.time_keys[0] = "method";
    parse_config_index(&f.json);
    for (unsigned i = 0; i < 32; i++) {
        static const char error[] = "method=ERROR path=/orders protocol=HTTP/2 response_code=200 "
                                    "response_flags=- route_name=inbound";
        static const char dated[] = "method=2026-01-02T03:04:05Z path=/orders protocol=HTTP/2 "
                                    "response_code=200 response_flags=- route_name=inbound";
        CHECK(run(&f, error) && f.out.severity == LOG_SEV_ERROR);
        CHECK_MEM(f.out.msg, f.out.msg_len, error);
        CHECK(run(&f, dated) && f.out.has_ts);
        CHECK_MEM(f.out.msg, f.out.msg_len, dated);
        CHECK(run(&f, access) && !f.out.has_ts && f.out.field_count == 5);
        CHECK_MEM(f.out.msg, f.out.msg_len, "GET");
    }
    arena_free(&scratch);
    teardown(&f);
}

static void test_configured_role_crlf(void)
{
    fixture f;
    compile(&f, "version: 1\n"
        "patterns:\n"
        "  original: {view: original, scan: [{pairs: {as: kv}}]}\n"
        "formats:\n"
        "  custom:\n"
        "    rules:\n"
        "      - pattern: original\n"
        "        emit:\n"
        "          message: {from: kv, keys: message_keys, consume: true}\n"
        "          severity: {from: kv, keys: severity_keys, consume: true}\n"
        "          time: {from: kv, keys: time_keys, consume: true}\n"
        "          fields: {from: kv}\n"
        "    fallback: raw\n");
    CHECK(run(&f, "id=1 msg=ok\r\n  detail"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "ok\r\n  detail");
    field(&f, 0, "id", "1");
    CHECK(run(&f, "msg=ok id=1\r\n  detail"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "ok\r\n  detail");
    field(&f, 0, "id", "1\r");
    CHECK(run(&f, "id=1 msg=\r\n  detail"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "\r\n  detail");
    CHECK(run(&f, "id=1 msg=ok\r"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "ok\r");
    // A decoded CR inside the value is distinct from the original separator.
    CHECK(run(&f, "msg=\"ok\\r\" id=1\r\n  detail"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "ok\r\r\n  detail");
    teardown(&f);
}

static void test_unzoned_numeric_date(void)
{
    fixture f;
    compile(&f, "version: 1\n"
        "patterns:\n"
        "  dated: {scan: [{timestamp: {layout: '%Y%m%d', as: day}}, {literal: ' '}, {rest: {as: body}}]}\n"
        "formats:\n"
        "  custom:\n"
        "    rules:\n"
        "      - pattern: dated\n"
        "        emit: {message: body, time: {from: day}, fields: {date: day}}\n"
        "    fallback: raw\n"
        "  strict:\n"
        "    rules:\n"
        "      - pattern: dated\n"
        "        emit: {message: body, time: {from: day, required: true}}\n"
        "    fallback: raw\n"
        "  ranked:\n"
        "    rules:\n"
        "      - pattern: dated\n"
        "        emit: {time: {from: [day, body], layout: auto, required: true}}\n"
        "    fallback: raw\n");
    CHECK(run(&f, "20261218 finished"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "finished");
    field(&f, 0, "date", "20261218");
    CHECK(!f.out.has_ts);
    select_format(&f, "strict");
    CHECK(!run(&f, "20261218 finished"));
    CHECK(!f.out.matched && !f.out.has_ts);
    select_format(&f, "ranked");
    CHECK(run(&f, "20261218 1797552000"));
    CHECK(f.out.has_ts);
    CHECK_U64(f.out.ts_ns, UINT64_C(1797552000000000000));
    teardown(&f);
}

static void test_auto_initial_go_indent(void)
{
    fixture f;
    setup(&f);
    CHECK(load(&f, "version: 1\n"));
    select_format(&f, "builtin.auto");
    const char *line = " 2026/08/22 13:20:12 INFO ready";
    parsed_line native = { 0 };
    CHECK(text_detect(&f.scratch, &f.json, line, strlen(line), &native, TEXT_NONE) == TEXT_NONE);
    CHECK(!run(&f, line));
    CHECK(!f.hint);
    // Once a Go header has established the mode, its retry accepts indentation.
    CHECK(run(&f, line + 1));
    CHECK(run(&f, line));
    CHECK_MEM(f.out.msg, f.out.msg_len, "ready");
    select_format(&f, "builtin.go");
    CHECK(run(&f, line));
    select_format(&f, "builtin.istio");
    CHECK(run(&f, line));
    teardown(&f);
}

static void test_detail_scratch(void)
{
    fixture f;
    compile(&f, "version: 1\n"
        "formats:\n"
        "  custom:\n"
        "    rules: [{emit: {detail: [{pattern: builtin.logfmt, message: raw}]}}]\n"
        "    fallback: raw\n"
        "  projected:\n"
        "    rules: [{emit: {detail: [{pattern: builtin.logfmt, message: kv.msg}]}}]\n"
        "    fallback: raw\n");
    // Both rules successfully decode a map on every detail line. Only the
    // second needs an output buffer, and it must survive scratch reuse.
    enum { LINES = 512 };
    static const char line[] = "\r\nid=42 msg=\"ok\\t1\" tag=abcdefghij";
    static const char part[] = "\r\nok\t1";
    char raw[sizeof("head") + LINES * (sizeof(line) - 1)] = "head";
    char projected[sizeof("head") + LINES * (sizeof(part) - 1)] = "head";
    for (unsigned i = 0; i < LINES; i++) {
        memcpy(raw + 4 + i * (sizeof(line) - 1), line, sizeof(line) - 1);
        memcpy(projected + 4 + i * (sizeof(part) - 1), part, sizeof(part) - 1);
    }
    CHECK(run(&f, raw));
    CHECK(f.out.msg == raw && f.out.msg_len == sizeof(raw) - 1);
    CHECK(arena_bytes(&f.scratch) <= 64 * 1024);
    select_format(&f, "projected");
    CHECK(run(&f, raw));
    CHECK_MEM(f.out.msg, f.out.msg_len, projected);
    CHECK(arena_bytes(&f.scratch) <= 64 * 1024);
    teardown(&f);
}

static void test_bounded_detail(void)
{
    fixture f;
    compile(&f, "version: 1\n"
        "formats:\n"
        "  custom:\n"
        "    rules:\n"
        "      - emit:\n"
        "          message: raw\n"
        "          detail:\n"
        "            - {message: [{literal: p}, {literal: too-long}]}\n"
        "            - {message: raw}\n"
        "    fallback: raw\n");
    f.json.max_line_bytes = 6;
    CHECK(run(&f, "abc\nz"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "abc\nz");
    teardown(&f);
}

static void test_declarative_presets(void)
{
    fixture f;
    setup(&f);
    CHECK(load(&f, "version: 1\n"));
    select_format(&f, "builtin.spring_common");
    CHECK(run(&f, "2026-08-24T10:11:33.100Z  WARN 1 --- [billing] [    main] d.l.Noise : queue deep\n\tat App"));
    CHECK(f.out.has_ts && f.out.severity == LOG_SEV_WARN);
    CHECK_MEM(f.out.msg, f.out.msg_len, "queue deep\n\tat App");
    CHECK_U64(f.out.field_count, 4);
    field(&f, 0, "pid", "1");
    field(&f, 1, "application", "billing");
    field(&f, 2, "thread", "main");
    field(&f, 3, "logger", "d.l.Noise");
    CHECK(run(&f, "2026-08-24T10:11:33.100Z  INFO 17 --- [main] a.b.C  : started"));
    CHECK_U64(f.out.field_count, 3);
    field(&f, 1, "thread", "main");
    CHECK(!run(&f, "2026-08-24T10:11:33.100Z  WHAT 17 --- [main] a.b.C  : unknown"));

    select_format(&f, "builtin.envoy_common");
    CHECK(run(&f, "[2026-12-18T14:31:06.123Z][19][warning][config] failed"));
    CHECK(f.out.has_ts && f.out.severity == LOG_SEV_WARN);
    CHECK_MEM(f.out.msg, f.out.msg_len, "failed");
    field(&f, 0, "component", "config");
    CHECK(run(&f, "[INFO] started") && f.out.severity == LOG_SEV_INFO);
    CHECK(!run(&f, "[foo] started"));
    const char *standard =
        "[2026-12-18T14:31:06.123Z] \"GET /hello HTTP/2\" 404 - 0 42 13 12 \"-\" "
        "\"user agent\" \"id\" \"service\" \"10.0.0.1\"";
    CHECK(run(&f, standard) && f.out.severity == LOG_SEV_WARN);
    CHECK_MEM(f.out.msg, f.out.msg_len, standard);
    field(&f, 1, "path", "/hello");
    field(&f, 3, "response_code", "404");
    field(&f, 6, "bytes_sent", "42");
    field(&f, 8, "user_agent", "user agent");
    field(&f, 10, "upstream_host", "10.0.0.1");

    select_format(&f, "builtin.istio_common");
    const char *extended =
        "[2026-12-18T14:31:06.123Z] \"POST /orders HTTP/1.1\" 503 - via_upstream - \"-\" 12 5 "
        "30 30 \"-\" \"oha/1.15.0\" \"id\" \"orders:8080\" \"10.1.1.1\" inbound|8080|| - - - - -";
    CHECK(run(&f, extended) && f.out.severity == LOG_SEV_ERROR);
    field(&f, 5, "response_code_details", "via_upstream");
    field(&f, 6, "bytes_received", "12");
    field(&f, 12, "upstream_cluster", "inbound|8080||");
    CHECK(run(&f, "method=GET path=\"/ready\" response_code=200 id=3"));
    CHECK(f.out.severity == LOG_SEV_INFO);
    field(&f, 2, "response_code", "200");
    CHECK(!run(&f, "method=GET path=/ response_code=2000"));
    CHECK(run(&f, "2026-12-18T14:31:06Z\tinfo\tads\tupdated\tid=1 node=n"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "updated");
    field(&f, 0, "scope", "ads");
    field(&f, 2, "node", "n");
    CHECK(run(&f, "2026-12-18T14:31:06Z\twarn\tads\tnot ready"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "not ready");
    CHECK_U64(f.out.field_count, 1);
    CHECK(run(&f, "2026-12-18T14:31:06Z\tinfo\tstartup"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "startup");
    CHECK_U64(f.out.field_count, 0);
    teardown(&f);
}

static void test_slice_fields(void)
{
    fixture f;
    compile(&f, PAIRS
        "  custom:\n"
        "    rules:\n"
        "      - pattern: pairs\n"
        "        emit:\n"
        "          message: [{call: basename, from: kv.file}, {literal: ': '}, {call: trim, from: kv.msg}]\n"
        "          severity: {call: after, from: kv.level, arg: '=', consume: true}\n"
        "          time: {call: before, from: kv.ts, arg: '|', layout: rfc3339, consume: true}\n"
        "          fields:\n"
        "            from: kv\n"
        "            dir: {call: dirname, from: kv.file, required: true}\n"
        "            component: {call: before_last, from: kv.id, arg: '::'}\n"
        "            instance: {call: after_last, from: kv.id, arg: '::'}\n"
        "            code: {call: strip_prefix, from: kv.level, arg: 'log='}\n"
        "            path: {call: strip_suffix, from: kv.file, arg: .go}\n"
        "            value: {call: get, from: kv, arg: 'trace.id'}\n"
        "            skip: {call: get, from: kv, arg: skip, omit: '-'}\n"
        "          detail: [{message: {call: ltrim, from: raw}}]\n"
        "    fallback: raw\n");
    CHECK(run(&f, "file=/opt/log/main.go msg=\"  failed  \" level=log=ERROR "
                  "ts=2026-12-18T14:31:06Z|local id=ops::api::one trace.id=77 skip=-\n  retry"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "main.go: failed\nretry");
    CHECK(f.out.severity == LOG_SEV_ERROR && f.out.has_ts);
    CHECK_MEM(f.out.ts_key, f.out.ts_key_len, "ts");
    CHECK_MEM(f.out.ts_val, f.out.ts_val_len, "2026-12-18T14:31:06Z|local");
    CHECK_U64(f.out.field_count, 11);
    field(&f, 0, "dir", "/opt/log");
    field(&f, 1, "component", "ops::api");
    field(&f, 2, "instance", "one");
    field(&f, 3, "code", "ERROR");
    field(&f, 4, "path", "/opt/log/main");
    field(&f, 5, "value", "77");
    field(&f, 6, "file", "/opt/log/main.go");
    field(&f, 10, "skip", "-");
    CHECK(!run(&f, "file=local msg=failed"));
    teardown(&f);
}

static void test_slice_fallback(void)
{
    fixture f;
    compile(&f, PAIRS
        "  custom:\n"
        "    rules:\n"
        "      - pattern: pairs\n"
        "        emit:\n"
        "          message:\n"
        "            from: [{call: after, from: kv.msg, arg: ':'}, {call: get, from: kv, arg: fallback}]\n"
        "            consume: true\n"
        "            default: unknown\n"
        "          fields: {from: kv, duplicates: last}\n"
        "    infer:\n"
        "      - {subject: last, severity: {call: strip_prefix, from: raw, arg: 'level='}}\n"
        "    fallback: raw\n");
    CHECK(run(&f, "msg=id:failed fallback=other\nlevel=warn"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "failed\nlevel=warn");
    CHECK(f.out.severity == LOG_SEV_WARN);
    CHECK_U64(f.out.field_count, 1);
    field(&f, 0, "fallback", "other");
    CHECK(run(&f, "msg=ignored fallback=one fallback=two"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "two");
    CHECK_U64(f.out.field_count, 1);
    field(&f, 0, "msg", "ignored");
    CHECK(run(&f, "msg=id: fallback=next"));
    CHECK(f.out.msg && !f.out.msg_len);
    CHECK(run(&f, "x=1 y=2"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "unknown");
    CHECK_U64(f.out.field_count, 2);
    teardown(&f);
}

static void test_slice_raw(void)
{
    fixture f;
    compile(&f, PAIRS
        "  custom:\n"
        "    rules:\n"
        "      - {pattern: pairs, emit: {message: {call: rtrim, from: raw}, fields: {from: kv}}}\n"
        "      - {emit: {message: {call: unquote, from: raw, required: true}}}\n"
        "      - {emit: {message: {call: after, from: raw, arg: '', required: true}}}\n"
        "    fallback: raw\n");
    CHECK(run(&f, "a=b c=d   "));
    CHECK_MEM(f.out.msg, f.out.msg_len, "a=b c=d");
    CHECK_U64(f.out.field_count, 2);
    CHECK(run(&f, "\"quoted text\""));
    CHECK_MEM(f.out.msg, f.out.msg_len, "quoted text");
    CHECK(!run(&f, "\"unclosed"));
    teardown(&f);
}

static void test_slice_captures(void)
{
    fixture f;
    compile(&f,
        "version: 1\n"
        "patterns:\n"
        "  record:\n"
        "    scan:\n"
        "      - optional: [{timestamp: {as: clock, layout: rfc3339}}, {literal: ' '}]\n"
        "      - rest: {as: body}\n"
        "formats:\n"
        "  custom:\n"
        "    rules:\n"
        "      - pattern: record\n"
        "        emit:\n"
        "          message: {call: after, from: body, arg: ': '}\n"
        "          severity: {call: before, from: body, arg: ': '}\n"
        "          time: {call: before, from: clock, arg: T}\n"
        "          fields: {day: {call: before, from: clock, arg: T}}\n"
        "    fallback: raw\n");
    CHECK(run(&f, "2026-12-18T14:31:06Z ERROR: failed"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "failed");
    CHECK(f.out.severity == LOG_SEV_ERROR);
    // The projected date has no usable instant, even though its source had one.
    CHECK(!f.out.has_ts);
    field(&f, 0, "day", "2026-12-18");
    CHECK(run(&f, "WARN: missing clock"));
    CHECK_MEM(f.out.msg, f.out.msg_len, "missing clock");
    CHECK(f.out.severity == LOG_SEV_WARN && !f.out.has_ts && !f.out.field_count);
    teardown(&f);
}

static void test_invalid_format_rules(void)
{
    static const char *const invalid[] = {
        "{rules: []}",
        "{rules: [], fallback: drop}",
        "{rules: [], fallback: raw, prefer: recent}",
        "{rules: [], fallback: raw, json: last}",
        "{rules: [{include: custom}], fallback: raw}",
        "{rules: [{include: builtin.auto, except: [bogus]}], fallback: raw}",
        "{rules: [{include: builtin.auto, except: [go, go]}], fallback: raw}",
        "{rules: [{id: same, emit: {}}, {id: same, emit: {}}], fallback: raw}",
        "{rules: [{id: 'bad id', emit: {}}], fallback: raw}",
        "{rules: [{parser: auto}], fallback: raw}",
        "{rules: [{parser: go, emit: {}}], fallback: raw}",
        "{rules: [{emit: {}, remember: missing}], fallback: raw}",
        "{rules: [{emit: {}, remember: {when: raw}}], fallback: raw}",
        "{rules: [{when: result.severity, emit: {}}], fallback: raw}",
        "{rules: [{retry_when: result.fields.status, emit: {}}], fallback: raw}",
        "{rules: [{when: head.id, emit: {}}], fallback: raw}",
        "{rules: [{emit: {detail: [{when: head.id, message: raw}]}}], fallback: raw}",
        "{rules: [{subject: event, emit: {detail: append}}], fallback: raw}",
        "{rules: [{subject: last, emit: {}}], fallback: raw}",
        "{rules: [{emit: {message: unknown}}], fallback: raw}",
        "{rules: [{emit: {message: []}}], fallback: raw}",
        "{rules: [{emit: {message: {from: raw, consume: true}}}], fallback: raw}",
        "{rules: [{emit: {message: {call: unknown, from: raw}}}], fallback: raw}",
        "{rules: [{emit: {message: {call: len, from: raw}}}], fallback: raw}",
        "{rules: [{emit: {message: {call: starts_with, from: raw, arg: a}}}], fallback: raw}",
        "{rules: [{emit: {message: {call: trim, from: raw, arg: a}}}], fallback: raw}",
        "{rules: [{emit: {message: {call: after, from: raw}}}], fallback: raw}",
        "{rules: [{emit: {time: {call: trim, from: [raw]}}}], fallback: raw}",
        "{rules: [{emit: {severity: {call: before, from: raw, arg: [a]}}}], fallback: raw}",
        "{rules: [{emit: {fields: {x: {call: trim}}}}], fallback: raw}",
        "{rules: [{emit: {message: {call: get, from: raw, arg: x}}}], fallback: raw}",
        "{rules: [{pattern: pairs, emit: {message: {call: trim, from: kv}}}], fallback: raw}",
        "{rules: [{pattern: pairs, emit: {message: {call: get, from: kv.x, arg: x}}}], fallback: raw}",
        "{rules: [{pattern: pairs, emit: {message: {call: get, from: kv, keys: [x], arg: x}}}], fallback: raw}",
        "{rules: [{pattern: pairs, emit: {message: {from: [{call: trim, from: kv.x, typo: true}]}}}], fallback: raw}",
        "{rules: [{emit: {severity: {from: raw, default: purple}}}], fallback: raw}",
        "{rules: [{emit: {severity: {from: raw, ranges: {'2..1': info}}}}], fallback: raw}",
        "{rules: [{emit: {severity: {from: raw, ranges: {'1..5': info, '5..8': error}}}}], fallback: raw}",
        "{rules: [{emit: {time: {from: raw, layout: clock}}}], fallback: raw}",
        "{rules: [{emit: {fields: {from: raw}}}], fallback: raw}",
        "{rules: [{pattern: pairs, emit: {message: kv}}], fallback: raw}",
        "{rules: [{pattern: pairs, emit: {message: 'kv[]'}}], fallback: raw}",
        "{rules: [{pattern: pairs, emit: {message: {from: kv, keys: other}}}], fallback: raw}",
        "{rules: [{pattern: pairs, emit: {fields: {from: kv, duplicates: maybe}}}], fallback: raw}",
        "{rules: [{pattern: pairs, emit: {detail: [{when: head.nope, message: raw}]}}], fallback: raw}",
        "{rules: [], fallback: raw, infer: [{when: raw}]}",
        "{rules: [], fallback: raw, infer: [{when: head.unknown, severity: error}]}",
    };
    for (unsigned i = 0; i < _Countof(invalid); i++) {
        fixture f;
        setup(&f);
        char yaml[512];
        snprintf(yaml, sizeof(yaml), PAIRS "  custom: %s\n", invalid[i]);
        test_checks++;
        if (load(&f, yaml) || !strstr(f.err, "line ") || !strstr(f.err, "parse.library"))
            test_failf(__FILE__, __LINE__, "expected a config error for %s, got %s",
                       invalid[i], f.err);
        teardown(&f);
    }
}

static bool same_bytes(const char *a, size_t an, const char *b, size_t bn)
{
    return an == bn && (!an || (a && b && !memcmp(a, b, an)));
}

static void test_common_profiles(void)
{
    static const struct {
        const char *profile;
        const char *line;
        const char *message;
        log_severity severity;
        bool zoned;
    } cases[] = {
        { "go", "2026/08/22 13:20:12.123456 WARN disk almost full",
          "disk almost full", LOG_SEV_WARN, false },
        { "go", "2026/08/22 13:20:12 serving", "serving", LOG_SEV_UNKNOWN, false },
        { "nats", "[7] 2025/02/05 23:24:52.677852 [INF] Starting nats-server",
          "Starting nats-server", LOG_SEV_INFO, false },
        { "redis", "1:M 06 Jan 2021 02:19:16.201 * Ready to accept connections",
          "Ready to accept connections", LOG_SEV_NOTICE, false },
        { "varnish", "Info: Child (12) said Error: unavailable",
          "Child (12) said Error: unavailable", LOG_SEV_ERROR, false },
        { "nextjs", " \xe2\x9a\xa0 metadata.metadataBase is not set",
          "metadata.metadataBase is not set", LOG_SEV_WARN, false },
        { "nextjs", " \xe2\x9a\xa0\xef\xb8\x8f missing metadata",
          "missing metadata", LOG_SEV_WARN, false },
        { "nextjs", " \xe2\xa8\xaf load failed", "load failed", LOG_SEV_ERROR, false },
        { "nextjs", " \xe2\x9c\x93 Ready", "Ready", LOG_SEV_INFO, false },
        { "zerolog", "\x1b[34m2024-04-09T06:49:32Z\x1b[0m INF Stats collection is enabled.",
          "Stats collection is enabled.", LOG_SEV_INFO, true },
        { "node", "[20:18:42.698] INFO (1): order accepted",
          "order accepted", LOG_SEV_INFO, false },
        { "node", "POST /orders 503 2.4 ms - -", nullptr, LOG_SEV_ERROR, false },
        { "haproxy", "[NOTICE]   (1) : New worker (8) forked",
          "New worker (8) forked", LOG_SEV_NOTICE, false },
        { "haproxy", "127.0.0.1:33318 [15/Oct/2003:08:31:57.130] px-http px-http/srv1 "
          "6559/0/7/147/6723 200 243 - - ---- 5/3/3/1/0 0/0 \"HEAD / HTTP/1.0\"",
          nullptr, LOG_SEV_INFO, false },
        { "nginx", "10.0.0.9 - - [24/Aug/2026:10:49:01 +0000] \"GET /b HTTP/1.1\" 404 5 \"-\" \"x\"",
          nullptr, LOG_SEV_WARN, true },
        { "nginx", "2026/08/24 10:49:01 [error] 44#44: open failed, client: 10.1.1.1, server: api",
          "open failed", LOG_SEV_ERROR, false },
        { "nginx", "2026/08/24 10:49:01 [error] 44#44: failed, client: a, client: b, server: api",
          "failed, client: a, client: b, server: api", LOG_SEV_ERROR, false },
        { "postgres", "2026-09-07 11:03:55.845 UTC [81] ERROR:  duplicate key\n"
                      "2026-09-07 11:03:55.845 UTC [81] DETAIL:  id=4",
          "duplicate key\nid=4", LOG_SEV_ERROR, true },
        { "postgres", "2026-09-07 11:02:55: pid 174: WARNING:  file missing",
          "file missing", LOG_SEV_WARN, false },
        { "klog", "E0203 21:49:52.058394       1 controller.go:157] \"re-queuing item\" err=\"ACME\"",
          "re-queuing item", LOG_SEV_ERROR, false },
        { "klog", "E0203 21:49:52.058394       1 controller.go:157] \"request failed\" err=<\n"
                  "\tService unavailable\n\t{\"code\":503}\n >",
          "request failed", LOG_SEV_ERROR, false },
        { "klog", "W0824 10:00:02.123456       1 volume.go:88] \"pvc-17\" is still attached to node a",
          "\"pvc-17\" is still attached to node a", LOG_SEV_WARN, false },
        { "klog", "W0824 10:00:02.123456       1 volume.go:88] \"vol-1\" mount failed: exit=32 wrong type",
          "\"vol-1\" mount failed: exit=32 wrong type", LOG_SEV_WARN, false },
        { "logfmt", "level=info msg=ready id=4", "ready", LOG_SEV_INFO, false }
    };
    fixture f;
    setup(&f);
    CHECK(load(&f, "version: 1\n"));
    for (unsigned pass = 0; pass < 2; pass++) {
        if (pass)
            select_format(&f, "builtin.auto_common");
        for (unsigned i = 0; i < _Countof(cases); i++) {
            if (!pass) {
                char profile[64];
                snprintf(profile, sizeof(profile), "builtin.%s_common", cases[i].profile);
                select_format(&f, profile);
            }
            if (!f.program)
                break;
            const char *line = cases[i].line;
            const char *msg = cases[i].message ? cases[i].message : line;
            test_checks++;
            if (!run(&f, line) || f.out.severity != cases[i].severity ||
                f.out.has_ts != cases[i].zoned || !same_bytes(f.out.msg, f.out.msg_len, msg, strlen(msg)))
                test_failf(__FILE__, __LINE__, "%s %s sample %u: severity %u time %d msg %.*s",
                           pass ? "auto" : "explicit", cases[i].profile, i, (unsigned)f.out.severity,
                           f.out.has_ts, (int)f.out.msg_len, f.out.msg ? f.out.msg : "");
        }
    }
    select_format(&f, "builtin.klog_common");
    const char *block = "E0203 21:49:52.058394       1 ctrl.go:12] \"failed\" err=<\n\tone\n\ttwo\n >";
    CHECK(run(&f, block));
    CHECK_U64(f.out.field_count, 3);
    field(&f, 0, "err", "one\ntwo");
    field(&f, 1, "file", "ctrl.go");
    field(&f, 2, "line", "12");
    const char *pair_behind = "E0203 21:49:52.058394       1 ctrl.go:12] \"failed\" err=<\n\tone\n > id=7";
    CHECK(run(&f, pair_behind));
    CHECK_MEM(f.out.msg, f.out.msg_len, "\"failed\" err=<\n\tone\n > id=7");
    CHECK_U64(f.out.field_count, 2);
    field(&f, 0, "file", "ctrl.go");
    field(&f, 1, "line", "12");
    f.json.max_field_bytes = 4;
    CHECK(run(&f, block));
    CHECK_MEM(f.out.msg, f.out.msg_len, "\"failed\" err=<\n\tone\n\ttwo\n >");
    CHECK_U64(f.out.field_count, 2);
    field(&f, 0, "file", "c...");
    field(&f, 1, "line", "12");
    teardown(&f);
}

static void test_dropped_pair_keeps_the_line(void)
{
    fixture f;
    setup(&f);
    CHECK(load(&f, "version: 1\n"));
    select_format(&f, "builtin.logfmt");
    for (int over = 0; over < 2; over++) {
        char line[256];
        snprintf(line, sizeof(line), "level=info msg=ready %0*d=details id=7",
                 PARSE_MAX_KEY_BYTES + over, 7);
        CHECK(run(&f, line) && f.out.severity == LOG_SEV_INFO);
        CHECK(f.out.lift_incomplete == over);
        CHECK_MEM(f.out.msg, f.out.msg_len, over ? line : "ready");
        field(&f, 1 - (unsigned)over, "id", "7");
        CHECK_U64(f.out.field_count, over ? 1 : 2);
    }
    teardown(&f);
}

static void test_high_index_consumption(void)
{
    fixture f;
    compile(&f, PAIRS
        "  custom:\n"
        "    rules:\n"
        "      - pattern: pairs\n"
        "        emit:\n"
        "          message: {from: kv.msg, consume: true}\n"
        "          fields: {from: kv}\n"
        "    fallback: raw\n");
    f.json.max_fields = PARSE_MAX_FIELDS;
    char text[2048];
    size_t n = 0;
    for (unsigned i = 0; i < PARSE_MAX_FIELDS - 1; i++)
        n += (size_t)snprintf(text + n, sizeof(text) - n, "k%u=%u ", i, i);
    snprintf(text + n, sizeof(text) - n, "msg=last");
    CHECK(run(&f, text));
    CHECK_MEM(f.out.msg, f.out.msg_len, "last");
    CHECK_U64(f.out.field_count, 127);
    CHECK(!f.out.lift_incomplete);
    field(&f, 64, "k64", "64");
    field(&f, 126, "k126", "126");
    snprintf(text + n, sizeof(text) - n, "msg=last extra=too-many");
    CHECK(!run(&f, text) && !f.out.field_count);
    teardown(&f);
}

static bool equivalent(const parsed_line *a, const parsed_line *b)
{
    if (a->matched != b->matched || a->has_ts != b->has_ts || a->ts_ns != b->ts_ns ||
        a->ts_digits != b->ts_digits ||
        a->severity != b->severity || a->field_count != b->field_count ||
        a->lift_incomplete != b->lift_incomplete ||
        !same_bytes(a->ts_key, a->ts_key_len, b->ts_key, b->ts_key_len) ||
        !same_bytes(a->ts_val, a->ts_val_len, b->ts_val, b->ts_val_len) ||
        !same_bytes(a->msg, a->msg_len, b->msg, b->msg_len))
        return false;
    for (unsigned i = 0; i < a->field_count; i++) {
        const log_field *x = &a->fields[i], *y = &b->fields[i];
        if (!same_bytes(x->key, x->key_len, y->key, y->key_len) ||
            !same_bytes(x->val, x->val_len, y->val, y->val_len))
            return false;
    }
    return true;
}

// Each standalone mode and each adjacent pair of voices go through both
// native parsing and the corresponding expanded preset. This also exercises
// the retry path when the new line belongs to a different format.
static void test_editable_presets(void)
{
    static const char *const modes[] = {
        "builtin.none", "builtin.logfmt", "builtin.istio", "builtin.envoy",
        "builtin.spring", "builtin.nginx", "builtin.nextjs", "builtin.varnish",
        "builtin.klog", "builtin.nats", "builtin.redis", "builtin.zerolog",
        "builtin.haproxy", "builtin.node", "builtin.go", "builtin.postgres", "builtin.auto"
    };
    static const char *const corpus[] = {
        "", "unmatched prose", "a=1", "level=warn msg=\"finished call\" grpc.code=OK",
        "time=2026-01-02T03:04:05Z lvl=debug method=GET path=\"/greet?q=a b\" response_code=503",
        "msg=\"hello\\nworld\" k1=foo k2=\"a\\\"b\"",
        "time=bad level=unknown msg=\"\" id=7", "k=1 k=2 msg=hello", "  k=1 k2=two",
        "level=info msg=top\r\n\tat App.run()\n  cause",
        "id=7 msg=ok\r\r\n  detail", "msg=ok id=7\r\r\n  detail", "a=1 b=2\r\n  detail",
        "level=error msg=\"unterminated",
        "2026-08-25T14:07:21.21Z\tinfo\tFLAG: --concurrency=\"0\"",
        "2026-08-25T14:07:21.21Z\twarn\tads\tpush\tid=1 node=n",
        "2026-08-25T14:07:21.21Z\terror\tbad\r\n  at handler",
        "[2026-08-22T13:21:06.564Z] \"GET /boom HTTP/1.1\" 500 - via_upstream - \"-\" 0 5 0 0 "
        "\"-\" \"curl/8.14.1\" \"id\" \"service:8080\" \"10.244.0.26:8080\" inbound|8080|| "
        "127.0.0.6:42005 10.244.0.26:8080 10.244.0.27:57110 - default",
        "[2026-12-18T14:31:06.123Z][19][warning][config] failed\n\ttrace",
        "2026-08-24T10:11:33.100Z  WARN 1 --- [main] d.l.Noise : queue deep",
        "10.0.0.9 - - [24/Aug/2026:10:49:01 +0000] \"GET /b HTTP/1.1\" 404 5 \"-\" \"x\"",
        " \xe2\x9a\xa0 metadata.metadataBase is not set", "Debug: Version: varnish-6.0.18",
        "E0203 21:49:52.058394       1 controller.go:157] \"re-queuing item\" err=\"ACME\"",
        "[7] 2025/02/05 23:24:52.677852 [INF] Starting nats-server",
        "1:M 06 Jan 2021 02:19:16.201 * Ready to accept connections",
        "2024-04-09T06:49:32Z INF Stats collection is enabled.",
        "[NOTICE]   (1) : New worker (8) forked", "[20:18:42.698] INFO (1): order accepted",
        "2026/08/22 13:20:12 INFO starting server port=8080",
        "2026-09-07 11:03:55.845 UTC [81] ERROR:  duplicate key value",
        "message=other msg=primary lvl=debug level=info id=1",
        "level=warn level=error msg=one msg=two",
        "time=2026-01-02T03:04:05Z t=2026-01-02T03:04:06Z",
        "k=1\tk2=two", "a=1 b=2\tc=3", "k=1 -.-=bad",
        "a=1 b=2\r", "2026-08-25T14:07:21.21Z\twarn\tsomething\r",
        "Error: no child", "Warning: no child",
    };
    fixture f;
    setup(&f);
    CHECK(load(&f, "version: 1\n"));
    arena scratch;
    arena_init(&scratch, 32768);
    for (unsigned i = 0; i < _Countof(modes); i++) {
        text_mode mode = TEXT_NONE;
        CHECK(text_mode_from_name(modes[i] + 8, &mode));
        select_format(&f, modes[i]);
        if (!f.program)
            break;
        text_mode hint = TEXT_NONE;
        for (unsigned j = 0; j < _Countof(corpus); j++) {
            const char *s = corpus[j];
            arena_reset(&scratch);
            parsed_line native = { 0 };
            bool expected;
            if (mode == TEXT_AUTO) {
                text_mode detected = text_detect(&scratch, &f.json, s, strlen(s), &native, hint);
                expected = detected != TEXT_NONE;
                if (expected)
                    hint = detected;
            } else {
                expected = text_parse(mode, &scratch, &f.json, s, strlen(s), &native);
            }
            bool actual = run(&f, s);
            test_checks++;
            if (actual != expected || (expected && !equivalent(&native, &f.out)))
                test_failf(__FILE__, __LINE__,
                           "%s sample %u: matched %d/%d fields %u/%u msg %zu/%zu lift %d/%d",
                           modes[i], j, actual, expected, f.out.field_count, native.field_count,
                           f.out.msg_len, native.msg_len, f.out.lift_incomplete, native.lift_incomplete);
        }
    }
    arena_free(&scratch);
    teardown(&f);
}

static void test_lifting_disabled(void)
{
    static const struct {
        const char *profile;
        const char *line;
        const char *message;
        log_severity severity;
    } cases[] = {
        { "builtin.spring", "2026-08-24T10:11:33.100Z  INFO 7 --- [billing] [main] a.B : ready",
          "ready", LOG_SEV_INFO },
        { "builtin.auto", "2026-08-24T10:11:33.100Z ERROR 7 --- [main] a.B : failed",
          "failed", LOG_SEV_ERROR },
        { "builtin.envoy", "[2026-12-18T14:31:06.123Z][19][warning][config] missing",
          "missing", LOG_SEV_WARN },
        { "builtin.logfmt", "level=info msg=ready id=4", "ready", LOG_SEV_INFO },
        { "builtin.spring_common", "2026-08-24T10:11:33.100Z  WARN 1 --- [billing] [main] a.B : late",
          "late", LOG_SEV_WARN },
    };
    fixture f;
    setup(&f);
    CHECK(load(&f, "version: 1\n"));
    for (unsigned i = 0; i < _Countof(cases); i++) {
        select_format(&f, cases[i].profile);
        f.json.lift_fields = true;
        CHECK(run(&f, cases[i].line) && f.out.field_count);
        f.json.lift_fields = false;
        CHECK(run(&f, cases[i].line));
        CHECK_U64(f.out.field_count, 0);
        CHECK(f.out.severity == cases[i].severity);
        CHECK_MEM(f.out.msg, f.out.msg_len, cases[i].message);
    }
    teardown(&f);
}

static void test_declined_scratch(void)
{
    fixture f;
#define DECLINE "      - {pattern: quoted, when: 'value = rejected', emit: {}}\n"
    compile(&f,
        "version: 1\npatterns:\n"
        "  quoted: {scan: [{quoted: {as: value, escape: json}}]}\n"
        "formats:\n  custom:\n"
        "    rules:\n"
        DECLINE DECLINE DECLINE DECLINE DECLINE DECLINE DECLINE DECLINE
        "      - {pattern: quoted, emit: {message: value}}\n"
        "    fallback: raw\n"
        "    infer:\n"
        "      - {pattern: quoted, when: 'value = rejected', severity: info}\n"
        "      - {pattern: quoted, severity: error}\n");
#undef DECLINE
    // Each tentative decode is larger than half a scratch block. Only
    // the selected message needs to remain live after inference.
    char raw[24001];
    memset(raw, 'x', sizeof(raw));
    memcpy(raw, "\"\\t", 3);
    raw[23999] = '"';
    raw[24000] = '\0';
    CHECK(run(&f, raw));
    CHECK_U64(f.out.severity, LOG_SEV_ERROR);
    CHECK_U64(f.out.msg_len, 23997);
    CHECK(f.out.msg && f.out.msg[0] == '\t' && f.out.msg[23996] == 'x');
    CHECK(arena_bytes(&f.scratch) <= 64 * 1024);
    teardown(&f);
}

void suite_format(void)
{
    test_run("format/slice-fields", test_slice_fields);
    test_run("format/slice-fallback", test_slice_fallback);
    test_run("format/slice-raw", test_slice_raw);
    test_run("format/slice-captures", test_slice_captures);
    test_run("format/declined-scratch", test_declined_scratch);
    test_run("format/editable-presets", test_editable_presets);
    test_run("format/declarative-presets", test_declarative_presets);
    test_run("format/common-profiles", test_common_profiles);
    test_run("format/invalid-format-rules", test_invalid_format_rules);
    test_run("format/dropped-pair-keeps-the-line", test_dropped_pair_keeps_the_line);
    test_run("format/high-index-consumption", test_high_index_consumption);
    test_run("format/template-projections", test_template_projections);
    test_run("format/proxy-fields-and-ranges", test_proxy_fields_and_ranges);
    test_run("format/ranked-keys-and-consumption", test_ranked_keys_and_consumption);
    test_run("format/pg-detail-projection", test_pg_detail_projection);
    test_run("format/explicit-json-and-inference", test_explicit_json_and_inference);
    test_run("format/level-from-the-configured-names", test_level_from_the_configured_names);
    test_run("format/preference-and-includes", test_preference_and_includes);
    test_run("format/lists-and-required-values", test_lists_and_required_values);
    test_run("format/required-time-defaults", test_required_time_defaults);
    test_run("format/duplicates-and-caps", test_duplicates_and_caps);
    test_run("format/raw-field-coverage", test_raw_field_coverage);
    test_run("format/detail-scratch", test_detail_scratch);
    test_run("format/lifting-disabled", test_lifting_disabled);
    test_run("format/bounded-detail", test_bounded_detail);
    test_run("format/detail-last-line", test_detail_last_line);
    test_run("format/copied-crlf", test_copied_crlf);
    test_run("format/logfmt-cached-projection", test_logfmt_cached_projection);
    test_run("format/configured-role-crlf", test_configured_role_crlf);
    test_run("format/unzoned-numeric-date", test_unzoned_numeric_date);
    test_run("format/auto-initial-go-indent", test_auto_initial_go_indent);
}
