#include <stdlib.h>

#include "pattern.h"
#include "suites.h"
#include "test.h"

typedef struct {
    arena       mem, scratch;
    pat_builder builder;
    char        err[512];
    pat_match   match;
} fixture;

static yaml_node scalar(const char *s)
{
    return (yaml_node){ .kind = YAML_SCALAR, .line = 1, .u.scalar = { s, strlen(s) } };
}

static void setup(fixture *f)
{
    arena_init(&f->mem, 4096);
    arena_init(&f->scratch, 4096);
    f->err[0] = 0;
    f->builder = (pat_builder){ .mem = &f->mem, .err = f->err, .errcap = sizeof(f->err),
                                .path = "parse.library" };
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
        test_failf(__FILE__, __LINE__, "invalid fixture at %d: %s", error.line, error.msg);
    return node && pat_library(&f->builder, node);
}

static const pattern *compile(fixture *f, const char *yaml)
{
    setup(f);
    if (!load(f, yaml)) {
        test_failf(__FILE__, __LINE__, "%s", f->err);
        return nullptr;
    }
    yaml_node name = scalar("entry");
    return pat_get(&f->builder, &name);
}

static bool matches(fixture *f, const pattern *p, const char *line)
{
    arena_reset(&f->scratch);
    pat_context ctx = { .raw = line, .len = strlen(line), .scratch = &f->scratch };
    return pat_run(p, &ctx, &f->match);
}

static void capture(fixture *f, const char *name, const char *expected)
{
    pat_value tmp;
    const pat_value *v = pat_lookup(&f->match, name, &tmp);
    if (expected && v)
        CHECK_MEM(v->s, v->len, expected);
    else if (expected || v)
        test_failf(__FILE__, __LINE__, "%s should be %s", name, expected ? expected : "absent");
}

static void test_template(void)
{
    fixture f;
    setup(&f);
    pattern p = { 0 };
    yaml_node tmpl = scalar("{{{level}}} {_}/{_} {time} {service} | {message}");
    CHECK(scan_template(&f.builder, &p, &tmpl));
    CHECK_U64(p.count, 4);
    CHECK(matches(&f, &p, "{WARN} us/3 2024-02-29T11:22:33Z app | hello | world\r"));
    capture(&f, "_", nullptr);
    capture(&f, "level", "WARN");
    capture(&f, "time", "2024-02-29T11:22:33Z");
    capture(&f, "service", "app");
    capture(&f, "message", "hello | world");
    CHECK(matches(&f, &p, "{INFO} a/b 2024-02-29T11:22:33Z app | "));
    capture(&f, "message", "");
    CHECK(!matches(&f, &p, "{NOPE} us/3 2024-02-29T11:22:33Z app | hello"));
    CHECK(!matches(&f, &p, "{WARN} us/3 2023-02-29T11:22:33Z app | hello"));
    CHECK(!matches(&f, &p, "{WARN} /3 2024-02-29T11:22:33Z app | hello"));
    CHECK(!matches(&f, &p, "{WARN} us/3 2024-02-29T11:22:33Z  | hello"));
    static const char *const invalid[] = {
        "", "{a}{b}", "{}", "{a", "{a}}", "x }", "{1abc}", "{a}={a}", "{_}{_}",
    };
    for (size_t i = 0; i < _Countof(invalid); i++) {
        tmpl = scalar(invalid[i]);
        p = (pattern){ 0 };
        f.err[0] = 0;
        CHECK(!scan_template(&f.builder, &p, &tmpl));
        CHECK(f.err[0]);
    }
    teardown(&f);
}

static void test_scan_views(void)
{
    fixture f;
    const pattern *p = compile(&f,
        "version: 1\npatterns:\n"
        "  entry:\n"
        "    view: ansi\n"
        "    scan:\n"
        "      - literal: '[ '\n"
        "      - word: {as: level}\n"
        "      - space: {}\n"
        "      - unsigned: {as: pid}\n"
        "      - literal: '] '\n"
        "      - class: {as: key, chars: 'a-z0-9-', max: 8}\n"
        "      - literal: '='\n"
        "      - take: {bytes: 2, as: status}\n"
        "      - rest: {as: body}\n"
        "  raw: {view: original, scan: [{rest: {as: body}}]}\n");
    const char *line = "\x1b[34m[ WARN\t0028] req-3=OK\x1b[0m done\r";
    CHECK(matches(&f, p, line));
    capture(&f, "level", "WARN");
    capture(&f, "pid", "0028");
    capture(&f, "key", "req-3");
    capture(&f, "status", "OK");
    capture(&f, "body", " done");
    CHECK(!matches(&f, p, "[ WARN 1] req-12345=OK"));
    CHECK(!matches(&f, p, "[ WARN 1] req=X"));
    CHECK(!matches(&f, p, "[ WARN y] req=XX"));
    yaml_node name = scalar("raw");
    CHECK(matches(&f, pat_get(&f.builder, &name), line));
    capture(&f, "body", line);
    teardown(&f);
}

static void test_ansi_runs(void)
{
    fixture f;
    const pattern *p = compile(&f,
        "version: 1\npatterns:\n"
        "  entry:\n"
        "    view: {strip_ansi: true, trim_cr: false}\n"
        "    scan: [{rest: {as: body}}]\n");
    if (!p) {
        teardown(&f);
        return;
    }
    // Move the first escape and the following run across word boundaries.
    // Preserve literal escapes and the line after a truncated CSI sequence.
    static const char colour[]   = "\x1b[38;5;201m\x1b[1m";
    static const char tail[]     = "\x1b[0m\x1bX\x1b[31\r\nnext\x1b[m!\x1b";
    static const char stripped[] = "\x1bX\r\nnext!\x1b";
    for (size_t prefix = 0; prefix <= 17; prefix++) {
        for (size_t run = 0; run <= 80; run++) {
            char raw[192], plain[192];
            memset(raw, 'a', prefix);
            memset(plain, 'a', prefix);
            memcpy(raw + prefix, colour, sizeof(colour) - 1);
            size_t at = prefix + sizeof(colour) - 1;
            memset(raw + at, 'z', run);
            memset(plain + prefix, 'z', run);
            memcpy(raw + at + run, tail, sizeof(tail));
            memcpy(plain + prefix + run, stripped, sizeof(stripped));
            CHECK(matches(&f, p, raw));
            capture(&f, "body", plain);
        }
    }
    // A view spans the supplied length, including any embedded NUL.
    static const char raw[]   = "\x1b[1mready\0detail\x1b[0m\r";
    static const char plain[] = "ready\0detail\r";
    arena_reset(&f.scratch);
    pat_context ctx = { .raw = raw, .len = sizeof(raw) - 1, .scratch = &f.scratch };
    CHECK(pat_run(p, &ctx, &f.match));
    pat_value tmp;
    const pat_value *v = pat_lookup(&f.match, "body", &tmp);
    CHECK(v && v->len == sizeof(plain) - 1 && memcmp(v->s, plain, sizeof(plain) - 1) == 0);
    teardown(&f);
}

static void test_template_explanation(void)
{
    fixture f;
    setup(&f);
    pattern p = { 0 };
    yaml_node tmpl = scalar("[{level}]\t{time} \"{_}\" {message}");
    CHECK(scan_template(&f.builder, &p, &tmpl));
    char *expanded = nullptr;
    size_t size = 0;
    FILE *stream = open_memstream(&expanded, &size);
    CHECK(stream != nullptr);
    if (!stream) {
        teardown(&f);
        return;
    }
    scan_explain(&p, stream);
    CHECK(fclose(stream) == 0);
    yaml_error err = { 0 };
    yaml_node *node = yaml_parse(&f.mem, expanded, size, &err);
    free(expanded);
    CHECK(node != nullptr);
    pattern copy = { 0 };
    CHECK(scan_compile(&f.builder, &copy, node));
    CHECK_U64(copy.count, p.count);
    CHECK_U64(copy.steps, p.steps);
    static const char *const lines[] = {
        "[WARN]\t2024-02-29T11:22:33Z \"node 1\" done",
        "[WARN]\t2024-02-29T11:22:33Z \"node 1\" ",
        "[INFO]\t2024-02-29T11:22:33Z \"\" empty",
        "[INFO]\tinvalid \"node 2\" bad date",
        "[OOPS]\t2024-02-29T11:22:33Z \"node 1\" bad level",
    };
    for (size_t i = 0; i < _Countof(lines); i++) {
        bool ok = matches(&f, &p, lines[i]);
        CHECK(ok == (i < 2));
        CHECK(matches(&f, &copy, lines[i]) == ok);
        if (ok)
            capture(&f, "message", i == 0 ? "done" : "");
    }
    teardown(&f);
}

static void test_branches(void)
{
    fixture f;
    const pattern *p = compile(&f,
        "version: 1\npatterns:\n"
        "  entry:\n"
        "    scan:\n"
        "      - choice:\n"
        "          - [{word: {as: name}}, {literal: ':'}]\n"
        "          - [{word: {as: name}}, {literal: '='}]\n"
        "      - optional: [{unsigned: {as: pid}}, {literal: '/'}]\n"
        "      - repeat: {min: 1, max: 3, scan: [{unsigned: {as: last_number}}, {literal: '.'}]}\n"
        "      - word: {as: body}\n"
        "  committed: {scan: [{choice: [{literal: a}, {literal: ab}]}, {literal: c}]}\n");
    CHECK(matches(&f, p, "node=1.2.done"));
    capture(&f, "name", "node");
    capture(&f, "pid", nullptr);
    capture(&f, "last_number", "2");
    capture(&f, "body", "done");
    CHECK(matches(&f, p, "node:7/1.end"));
    capture(&f, "pid", "7");
    CHECK(!matches(&f, p, "node=done"));
    CHECK(!matches(&f, p, "node=1.2.3.4.done"));
    capture(&f, "last_number", nullptr);
    yaml_node name = scalar("committed");
    p = pat_get(&f.builder, &name);
    CHECK(matches(&f, p, "ac"));
    CHECK(!matches(&f, p, "abc"));
    teardown(&f);
}

static void test_trial_scratch(void)
{
    fixture f;
    const pattern *p = compile(&f,
        "version: 1\npatterns:\n"
        "  entry:\n"
        "    scan:\n"
        "      - quoted: {as: prefix}\n"
        "      - literal: ' '\n"
        "      - optional: [{quoted: {as: ignored}}, {literal: '@'}]\n"
        "      - choice:\n"
        "          - [{quoted: {as: rejected}}, {literal: ':'}]\n"
        "          - [{quoted: {as: body}}, {literal: '!'}]\n"
        "  direct: {scan: [{quoted: {as: prefix}}, {literal: ' '}, {quoted: {as: body}}, {literal: '!'}]}\n");
    if (!p) {
        teardown(&f);
        return;
    }
    // Both failed branches decode the same large escaped string before
    // missing their delimiter. Keep the earlier capture and the winning arm.
    arena_init(&f.scratch, 128);
    char input[512], expected[512];
    snprintf(input, sizeof(input), "\"a\\tb\" \"%0400u\\nend\"!", 1u);
    snprintf(expected, sizeof(expected), "%0400u\nend", 1u);
    yaml_node name = scalar("direct");
    CHECK(matches(&f, pat_get(&f.builder, &name), input));
    size_t direct = arena_bytes(&f.scratch);
    CHECK(matches(&f, p, input));
    CHECK_U64(arena_bytes(&f.scratch), direct);
    capture(&f, "prefix", "a\tb");
    capture(&f, "ignored", nullptr);
    capture(&f, "rejected", nullptr);
    capture(&f, "body", expected);
    teardown(&f);
}

static void test_submatch_scratch(void)
{
    fixture f;
    const pattern *p = compile(&f,
        "version: 1\npatterns:\n"
        "  entry:\n"
        "    scan: [{rest: {as: message}}]\n"
        "    require: 'matches(decoded, message) && !matches(declined, message)'\n"
        "  decoded: {scan: [{quoted: {as: body}}]}\n"
        "  declined: {scan: [{quoted: {as: body}}], require: 'body = other'}\n"
        "  suffix: {scan: [{quoted: {as: body}}, {literal: '!'}]}\n");
    if (!p) {
        teardown(&f);
        return;
    }
    arena_init(&f.scratch, 128);
    char input[512];
    snprintf(input, sizeof(input), "\"%0400u\\nend\"", 2u);
    pat_context ctx = { .raw = input, .len = strlen(input), .scratch = &f.scratch };
    const char *keep = arena_strdup(&f.scratch, "earlier capture");
    size_t base = arena_bytes(&f.scratch);
    // A submatch supplies only a boolean. Neither its successful captures
    // nor captures rejected by a require expression escape the guard.
    CHECK(pat_run(p, &ctx, &f.match));
    CHECK_U64(arena_bytes(&f.scratch), base);
    capture(&f, "message", input);
    const char *const failed[] = { "declined", "suffix" };
    for (unsigned i = 0; i < _Countof(failed); i++) {
        yaml_node name = scalar(failed[i]);
        const pattern *bad = pat_get(&f.builder, &name);
        CHECK(bad && !pat_run(bad, &ctx, &f.match));
        CHECK_U64(arena_bytes(&f.scratch), base);
        capture(&f, "body", nullptr);
    }
    CHECK_STR(keep, "earlier capture");
    teardown(&f);
}

static void test_nested_scan(void)
{
    fixture f;
    const pattern *p = compile(&f,
        "version: 1\npatterns:\n"
        "  entry:\n"
        "    scan:\n"
        "      - quoted: {as: request}\n"
        "      - ref: {pattern: split, from: request}\n"
        "      - literal: ' '\n"
        "      - ref: status\n"
        "  split:\n"
        "    scan: [{word: {as: method}}, {literal: ' '}, {rest: {as: path, min: 1}}]\n"
        "    require: 'method = GET || method = HEAD'\n"
        "  status: {scan: [{unsigned: {as: code, min: 3, max: 3}}]}\n"
        "  access: {scan: [{tokens: {as: fields}}, {ref: {pattern: split, from: fields.1}}]}\n");
    CHECK(matches(&f, p, "\"GET /a\\\"b\" 204"));
    capture(&f, "request", "GET /a\"b");
    capture(&f, "method", "GET");
    capture(&f, "path", "/a\"b");
    capture(&f, "code", "204");
    CHECK(!matches(&f, p, "\"PUT /ok\" 204"));
    CHECK(!matches(&f, p, "\"GET /ok\" 2000"));
    CHECK(!matches(&f, p, "\"GET /ok 200"));
    CHECK(!matches(&f, p, "\"GET \" 200"));
    yaml_node name = scalar("access");
    p = pat_get(&f.builder, &name);
    CHECK(matches(&f, p, "[local time] \"HEAD /ready\" 204"));
    capture(&f, "fields.0", "local time");
    capture(&f, "method", "HEAD");
    capture(&f, "path", "/ready");
    CHECK(!matches(&f, p, "[local time]"));
    teardown(&f);
}

static void test_delimiters(void)
{
    fixture f;
    const pattern *p = compile(&f,
        "version: 1\npatterns:\n"
        "  entry:\n"
        "    scan:\n"
        "      - until: {delimiter: ' -> ', consume: false, unique: true, min: 1, max: 3, as: src}\n"
        "      - literal: ' -> '\n"
        "      - quoted: {quote: \"'\", escape: double, as: dst}\n"
        "      - literal: '/'\n"
        "      - quoted: {escape: json, as: detail}\n");
    CHECK(matches(&f, p, "api -> 'it''s ok'/\"x\\u0020y\""));
    capture(&f, "src", "api");
    capture(&f, "dst", "it's ok");
    capture(&f, "detail", "x y");
    CHECK(!matches(&f, p, "apps -> 'db'/\"ok\""));
    CHECK(!matches(&f, p, " -> 'db'/\"ok\""));
    CHECK(!matches(&f, p, "a -> 'b -> c'/\"ok\""));
    CHECK(!matches(&f, p, "a -> 'b'/\"bad\\q\""));
    teardown(&f);
}

static void test_map_scan(void)
{
    fixture f;
    const pattern *p = compile(&f,
        "version: 1\npatterns:\n"
        "  entry:\n"
        "    scan: [{pairs: {syntax: logfmt, as: kv, min: 2, max: 4, duplicates: last}}]\n"
        "    require: 'kv.path && kv.code = \"[0-9][0-9][0-9]\"'\n"
        "  strict: {scan: [{pairs: {as: m, separator: ',', assign: ':', duplicates: reject}}]}\n"
        "  partial: {scan: [{pairs: {as: m, quoted_keys: true, complete: false}}, {rest: {as: suffix}}]}\n"
        "  permissive: {scan: [{pairs: {as: m, malformed: skip, duplicates: first}}]}\n");
    CHECK(matches(&f, p, "path=\"/a b\" code=200 code=503\r"));
    capture(&f, "kv.path", "/a b");
    capture(&f, "kv.code", "503");
    CHECK(!matches(&f, p, "path=/ code=50"));
    capture(&f, "kv.code", nullptr);
    CHECK(!matches(&f, p, " path=/ code=200"));
    CHECK(!matches(&f, p, "path=/ code=200 bad=\"oops"));
    CHECK(!matches(&f, p, "path=/ code=200 a=b c=d e=f"));
    yaml_node name = scalar("strict");
    p = pat_get(&f.builder, &name);
    CHECK(matches(&f, p, "a:b,x:\"z,y\""));
    capture(&f, "m.x", "z,y");
    CHECK(!matches(&f, p, "a:b,a:c"));
    name = scalar("partial");
    CHECK(matches(&f, pat_get(&f.builder, &name), "\"err\"=\"line\\nnext\" suffix"));
    capture(&f, "m.err", "line\nnext");
    capture(&f, "suffix", " suffix");
    name = scalar("permissive");
    CHECK(matches(&f, pat_get(&f.builder, &name), "start a=1 other a=2 b=ok"));
    capture(&f, "m.a", "1");
    capture(&f, "m.b", "ok");
    CHECK(f.match.values[0].incomplete);
    teardown(&f);
}

static void test_json_scan(void)
{
    fixture f;
    const pattern *p = compile(&f,
        "version: 1\npatterns:\n"
        "  entry:\n"
        "    scan: [{json: {as: data, keys: [msg, count, ok, tags, meta], duplicates: reject}}]\n");
    CHECK(matches(&f, p, "{\"msg\":\"a\\tb\",\"count\":1.20,\"ok\":true,\"omit\":3,"
                         "\"tags\": [1, 2], \"meta\":{\"x\":false}}"));
    capture(&f, "data.msg", "a\tb");
    capture(&f, "data.count", "1.20");
    capture(&f, "data.ok", "true");
    capture(&f, "data.omit", nullptr);
    capture(&f, "data.tags", "[1, 2]");
    capture(&f, "data.meta", "{\"x\":false}");
    CHECK(!matches(&f, p, "{\"msg\":1,\"msg\":2}"));
    CHECK(!matches(&f, p, "{\"msg\":1,}"));
    CHECK(!matches(&f, p, "{\"msg\":1} tail"));
    CHECK(!matches(&f, p, "[1,2]"));
    json_parse_config json = { .enabled = false };
    pat_context ctx = { .scratch = &f.scratch, .json = &json, .raw = "{}", .len = 2 };
    CHECK(!pat_run(p, &ctx, &f.match));
    teardown(&f);
}

static void test_logfmt_specialization(void)
{
    fixture f;
    const pattern *fast = compile(&f,
        "version: 1\npatterns:\n"
        "  entry: {scan: [{pairs: {as: m, alnum_key: true, min: 2}}]}\n"
        "  narrow: {scan: [{pairs: {as: m, key_chars: 'a-z0-9._-', alnum_key: true, min: 2}}]}\n"
        "  raw: {view: original, scan: [{pairs: {as: m}}]}\n");
    yaml_node name = scalar("narrow");
    const pattern *narrow = pat_get(&f.builder, &name);
    static const char *const good[] = {
        "method=GET path=/ready code=204",
        "method=GET path=\"/a b\\\"c\" code=200\r",
        "k.k=v _id=9",
        "msg=blank data=\r",
        "key=first key=second",
    };
    for (size_t i = 0; i < _Countof(good); i++) {
        const char *line = good[i];
        CHECK(matches(&f, fast, line));
        if (i == 0)
            CHECK(f.match.values[0].keys_plain);
        if (i == 2)
            CHECK(!f.match.values[0].keys_plain);
        pat_context ctx = { .scratch = &f.scratch, .raw = line, .len = strlen(line) };
        pat_match other;
        CHECK(pat_run(narrow, &ctx, &other));
        const pat_value *left = &f.match.values[0], *right = &other.values[0];
        CHECK_U64(left->count, right->count);
        for (unsigned j = 0; j < left->count; j++) {
            const log_field *a = left->fields + j, *b = right->fields + j;
            CHECK(a->key_len == b->key_len && !memcmp(a->key, b->key, a->key_len));
            CHECK(a->val_len == b->val_len && !memcmp(a->val, b->val, a->val_len));
        }
    }
    CHECK(!matches(&f, fast, "k=1 _=2"));
    CHECK(!matches(&f, fast, "a=b ...=2"));
    CHECK(!matches(&f, fast, " key=one k=2"));
    CHECK(!matches(&f, fast, "k=1 b=\"open"));
    CHECK(!matches(&f, narrow, "UPPER=1 b=good"));
    name = scalar("raw");
    CHECK(matches(&f, pat_get(&f.builder, &name), "k=1 id=2\r"));
    capture(&f, "m.id", "2\r");
    char many[512];
    for (unsigned i = 0; i < 64; i++)
        memcpy(many + i * 4, "a=1 ", 4);
    str_copy(many + 256, sizeof(many) - 256, "last=65");
    CHECK(matches(&f, fast, many));
    CHECK_U64(f.match.values[0].count, 65);
    capture(&f, "m.last", "65");
    teardown(&f);
}

// A terminal pairs operation must consume the whole subject. Setting
// complete: false with malformed: reject forces the generic implementation
// without changing that condition, even at the field limit.
static void compare_pairs(fixture *f, const pattern *fast, const pattern *slow,
                          const char *line, unsigned count)
{
    bool ok = matches(f, fast, line);
    pat_context ctx = { .scratch = &f->scratch, .raw = line, .len = strlen(line) };
    pat_match ref;
    bool other = pat_run(slow, &ctx, &ref);
    if (ok != other || ok != (count != 0)) {
        test_failf(__FILE__, __LINE__, "unexpected pair acceptance on '%s'", line);
        return;
    }
    if (!ok)
        return;
    const pat_value *left = f->match.values, *right = ref.values;
    CHECK_U64(left->count, count);
    CHECK_U64(right->count, count);
    CHECK_U64(left->len, right->len);
    CHECK(!left->incomplete && !right->incomplete);
    if (left->count != count || right->count != count)
        return;
    for (unsigned i = 0; i < count; i++) {
        const log_field *x = left->fields + i, *y = right->fields + i;
        if (x->key_len != y->key_len || memcmp(x->key, y->key, x->key_len) ||
            x->val_len != y->val_len || memcmp(x->val, y->val, x->val_len))
            test_failf(__FILE__, __LINE__, "different field %u on '%s'", i, line);
        if (left->keys_plain && !record_name_is_plain(x->key, x->key_len))
            test_failf(__FILE__, __LINE__, "nonplain key marked plain on '%s'", line);
    }
}

static void test_logfmt_shared_scan(void)
{
    fixture f;
    const pattern *reject = compile(&f,
        "version: 1\npatterns:\n"
        "  entry: {scan: [{ref: builtin.access}], require: 'kv.kind = access'}\n"
        "  few: {scan: [{pairs: {as: m, max: 5}}]}\n"
        "  many: {scan: [{pairs: {as: m, min: 7}}]}\n"
        "  six: {scan: [{pairs: {as: m, min: 6, max: 6}}]}\n"
        "  first: {scan: [{pairs: {as: m, duplicates: first}}]}\n"
        "  original: {view: original, scan: [{pairs: {as: m, leading_space: true}}]}\n");
    const char *names[] = { "few", "many", "six", "first", "original" };
    const pattern *rules[_Countof(names)];
    for (unsigned i = 0; i < _Countof(names); i++) {
        yaml_node name = scalar(names[i]);
        rules[i] = pat_get(&f.builder, &name);
        CHECK(rules[i]);
    }
    CHECK(reject && reject->uses_logfmt);

    static const char line[] = "kind=other id=a id=b b= c=\"x y\" d=ok";
    size_t len = sizeof(line) - 1;
    pat_pairs *pairs = arena_alloc(&f.mem, sizeof(*pairs) + pat_pair_limit(len) * sizeof(log_field));
    CHECK(pairs != nullptr);
    if (!pairs) {
        teardown(&f);
        return;
    }
    pairs->line = line;
    pairs->len = len;
    pairs->count = 0;
    pat_context ctx = { .raw = line, .len = len, .pairs = pairs, .scratch = &f.scratch };
    // A small cap fails before the scan completes. A later rule can still
    // scan all six fields, even if its own requirement then rejects them.
    CHECK(!pat_run(rules[0], &ctx, &f.match));
    CHECK_U64(pairs->count, 0);
    CHECK(!pat_run(reject, &ctx, &f.match));
    CHECK_U64(pairs->count, 6);
    arena_reset(&f.scratch);
    CHECK(!pat_run(rules[0], &ctx, &f.match));
    CHECK(!pat_run(rules[1], &ctx, &f.match));
    CHECK(pat_run(rules[2], &ctx, &f.match));
    CHECK(f.match.values[0].fields == pairs->fields);
    capture(&f, "m.id", "a");
    capture(&f, "m.b", "");
    capture(&f, "m.c", "x y");
    CHECK(pat_run(rules[3], &ctx, &f.match));
    CHECK(f.match.values[0].fields != pairs->fields && f.match.values[0].count == 5);
    capture(&f, "m.id", "a");

    // Neither another buffer of the same size nor a shorter view of this
    // one is the cached subject. Both must leave the original map intact.
    char copy[sizeof(line)];
    memcpy(copy, line, sizeof(copy));
    copy[len - 1] = 'z';
    ctx.raw = copy;
    CHECK(pat_run(rules[2], &ctx, &f.match));
    capture(&f, "m.d", "oz");
    ctx.raw = line;
    ctx.len--;
    CHECK(pat_run(rules[2], &ctx, &f.match));
    capture(&f, "m.d", "o");
    ctx.len++;
    CHECK(pat_run(rules[2], &ctx, &f.match));
    capture(&f, "m.d", "ok");
    CHECK(f.match.values[0].fields == pairs->fields);

    static const char indented[] = " a=1 b=2 c=3 d=4 e=5 f=6\r";
    pairs->line = ctx.raw = indented;
    pairs->len = ctx.len = sizeof(indented) - 1;
    pairs->count = 0;
    CHECK(pat_run(rules[4], &ctx, &f.match));
    CHECK(f.match.values[0].fields == pairs->fields);
    capture(&f, "m.f", "6\r");
    CHECK(!pat_run(rules[2], &ctx, &f.match));
    teardown(&f);
}

static void test_logfmt_differential(void)
{
    fixture f;
    const pattern *fast = compile(&f,
        "version: 1\npatterns:\n"
        "  entry: {view: original, scan: [{pairs: {as: m, quoted_keys: true, leading_space: true, alnum_key: true}}]}\n"
        "  reference: {view: original, scan: [{pairs: {as: m, quoted_keys: true, leading_space: true, alnum_key: true, "
        "complete: false, malformed: reject}}]}\n"
        "  trimmed: {scan: [{pairs: {as: m, max: 2}}]}\n"
        "  standard: {scan: [{pairs: {as: m, max: 2, complete: false, malformed: reject}}]}\n");
    yaml_node name = scalar("reference");
    const pattern *slow = pat_get(&f.builder, &name);
    static const struct {
        const char *line;
        unsigned raw_count, trimmed_count;
    } cases[] = {
        { "a=", 1, 1 },
        { "  a=1   b=2  ", 2, 0 },
        { "\ta=1 b=2", 0, 0 },
        { "a=one\tb=two c=", 2, 2 },
        { "a=\"one\"\tb=two", 0, 0 },
        { "a=\"one\ttwo\" b=", 2, 2 },
        { "a=\"one\"b=two", 0, 0 },
        { "a=\"one \\\"two\\\"\" b=\"\\t\\\\\\n\"", 2, 2 },
        { "a=\"one\\", 0, 0 },
        { "a=\"unfinished", 0, 0 },
        { "a=\"\" b=\"\"", 2, 2 },
        { "a=b b=c\r", 2, 2 },
        { "a=\"b\" b=\"c\"\r", 0, 2 },
        { "a=b b=\"c\"\r\r", 0, 0 },
        { "a=b  b=c \r", 0, 2 },
        { "a=b  b=c d=e", 3, 0 },
        { "A=1 0=2", 2, 2 },
        { "_=1 ...=x", 0, 2 },
        { "__1=1 .x-=y", 2, 2 },
        { "a:b/k=5 v=x", 2, 2 },
        { "\"request id\"=a b=\"two words\"", 2, 0 },
        { "\"...\"=no", 0, 0 },
        { "a=1 a=1", 2, 2 },
        { "a=1 b=\"0123456789abcdef\\\"quoted\"", 2, 2 },
        { "abcdefghijABCDEFGHIJKLMN=1 b=2", 2, 2 },
        { "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklm=1", 1, 1 },
    };
    name = scalar("trimmed");
    const pattern *trimmed = pat_get(&f.builder, &name);
    name = scalar("standard");
    const pattern *standard = pat_get(&f.builder, &name);
    for (unsigned i = 0; i < _Countof(cases); i++) {
        compare_pairs(&f, fast, slow, cases[i].line, cases[i].raw_count);
        compare_pairs(&f, trimmed, standard, cases[i].line, cases[i].trimmed_count);
    }
    char line[129 * 4 + 1];
    for (unsigned n = 1; n <= 129; n++) {
        char *end = line + 4 * (n - 1);
        memcpy(end, "k=1 ", 4);
        if (n == 63 || n == 64 || n == 65 || n >= 127) {
            end[0] = 'Z';
            end[3] = '\0';
            compare_pairs(&f, fast, slow, line, n <= PARSE_MAX_FIELDS ? n : 0);
            memcpy(end, "k=1 ", 4);
        }
    }
    teardown(&f);
}

static void test_token_and_block_scans(void)
{
    fixture f;
    const pattern *p = compile(&f,
        "version: 1\npatterns:\n"
        "  entry:\n"
        "    scan: [{tokens: {as: parts, min: 2, max: 4}}]\n"
        "  block:\n"
        "    scan: [{block: {start: '<', end: ' >', prefix: \"\\t\", as: err, min: 1, max: 2}}]\n");
    CHECK(matches(&f, p, "[local time] \"GET /foo bar HTTP/1.1\" 404 -"));
    capture(&f, "parts.0", "local time");
    capture(&f, "parts.1", "GET /foo bar HTTP/1.1");
    capture(&f, "parts.2", "404");
    capture(&f, "parts.count", "4");
    CHECK(!matches(&f, p, "[unclosed a b"));
    CHECK(!matches(&f, p, "a b c d e"));
    yaml_node name = scalar("block");
    p = pat_get(&f.builder, &name);
    CHECK(matches(&f, p, "<\r\n\tbroken\r\n\t{\"why\":1}\r\n >\r"));
    capture(&f, "err", "broken\r\n{\"why\":1}");
    CHECK(matches(&f, p, "<\n\t\n >"));
    capture(&f, "err", "");
    CHECK(!matches(&f, p, "<\n\tbroken\n"));
    CHECK(!matches(&f, p, "<\nmissing tab\n >"));
    CHECK(!matches(&f, p, "<\n\t1\n\t2\n\t3\n >"));
    teardown(&f);
}

static void test_timestamp_scan(void)
{
    fixture f;
    const pattern *p = compile(&f,
        "version: 1\npatterns:\n"
        "  entry:\n"
        "    scan: [{timestamp: {layout: rfc3339, as: ts}}, {literal: '|'}, {word: {as: name}}]\n"
        "  http:\n"
        "    scan: [{timestamp: {layout: '%d/%b/%Y:%H:%M:%S %z', as: ts}}]\n"
        "  local:\n"
        "    scan: [{timestamp: {layout: [date, {literal: ' '}, clock], as: ts}}]\n"
        "  precise:\n"
        "    scan: [{timestamp: {layout: [date, {literal: ' '}, clock, {literal: '.'}, fraction, "
        "{literal: ' '}, utc], as: ts}}]\n"
        "  epoch: {scan: [{timestamp: {layout: unix_ms, as: ts}}]}\n");
    CHECK(matches(&f, p, "2024-02-29T23:15:00Z|edge"));
    capture(&f, "ts", "2024-02-29T23:15:00Z");
    capture(&f, "name", "edge");
    CHECK(f.match.values[0].has_ts);
    uint64_t expected = f.match.values[0].ts_ns;
    CHECK(matches(&f, p, "2024-03-01T04:45:00.002+05:30|edge"));
    CHECK_U64(f.match.values[0].ts_ns, expected + 2000000);
    CHECK(!matches(&f, p, "2024-02-29T23:15:00|edge"));
    CHECK(!matches(&f, p, "2024-02-29T23:15:00+05:60|edge"));
    CHECK(!matches(&f, p, "2024-02-29T23:15:00.1+0|edge"));

    yaml_node name = scalar("http");
    p = pat_get(&f.builder, &name);
    CHECK(matches(&f, p, "29/Feb/2024:19:45:00 -0330"));
    CHECK(f.match.values[0].has_ts);
    CHECK_U64(f.match.values[0].ts_ns, expected);
    CHECK(!matches(&f, p, "29/Feb/2023:19:45:00 -0330"));
    CHECK(!matches(&f, p, "29/Xxx/2024:19:45:00 -0330"));
    name = scalar("local");
    p = pat_get(&f.builder, &name);
    CHECK(matches(&f, p, "2024-02-29 23:15:00"));
    CHECK(!f.match.values[0].has_ts);
    capture(&f, "ts", "2024-02-29 23:15:00");
    CHECK(!matches(&f, p, "2024-02-29 24:15:00"));
    CHECK(!matches(&f, p, "2023-02-29 23:15:00"));
    name = scalar("precise");
    p = pat_get(&f.builder, &name);
    CHECK(matches(&f, p, "2024-02-29 23:15:00.123456789 UTC"));
    CHECK_U64(f.match.values[0].ts_ns, expected + 123456789);
    CHECK(!matches(&f, p, "2024-02-29 23:15:00.123 PST"));
    name = scalar("epoch");
    p = pat_get(&f.builder, &name);
    CHECK(matches(&f, p, "0123456"));
    CHECK_U64(f.match.values[0].ts_ns, UINT64_C(123456000000));
    CHECK(!matches(&f, p, "18446744073710"));
    teardown(&f);
}

static void test_epoch_units(void)
{
    static const struct {
        const char *layout;
        const char *max;
        const char *overflow;
        uint64_t unit;
    } cases[] = {
        { "unix", "18446744073", "18446744074", 1000000000 },
        { "unix_ms", "18446744073709", "18446744073710", 1000000 },
        { "unix_us", "18446744073709551", "18446744073709552", 1000 },
        { "unix_ns", "18446744073709551615", "18446744073709551616", 1 },
    };
    for (unsigned i = 0; i < _Countof(cases); i++) {
        const char *key = cases[i].layout;
        uint64_t t = 0;
        CHECK(scan_timestamp(key, cases[i].max, strlen(cases[i].max), &t));
        CHECK_U64(t, UINT64_MAX - UINT64_MAX % cases[i].unit);
        CHECK(!scan_timestamp(key, cases[i].overflow, strlen(cases[i].overflow), &t));
        CHECK(!scan_timestamp(key, "-12", 3, &t));
        CHECK(!scan_timestamp(key, "", 0, &t));
        CHECK(scan_timestamp(key, "0", 1, &t));
        CHECK_U64(t, 0);
    }
}

static void test_scan_validation(void)
{
    static const char *const invalid[] = {
        "scan: []", "scan: [{unknown: {}}]", "scan: [{literal: ''}]",
        "scan: [{word: {as: x}}, {unsigned: {as: x}}]",
        "scan: [{word: {as: x, typo: 42}}]",
        "scan: [{word: {min: 2, max: 1}}]",
        "scan: [{class: {chars: 'z-a'}}]",
        "scan: [{take: {bytes: 0}}]",
        "scan: [{until: {delimiter: ''}}]",
        "scan: [{quoted: {escape: guess}}]",
        "scan: [{timestamp: {layout: '%Y/%Y'}}]",
        "scan: [{timestamp: {layout: [year, bogus]}}]",
        "scan: [{pairs: {as: kv, duplicates: merge}}]",
        "scan: [{pairs: {as: kv, max: 129}}]",
        "scan: [{tokens: {as: t, max: 128}}]",
        "scan: [{json: {as: data, keys: id}}]",
        "scan: [{block: {start: BEGIN}}]",
        "scan: [{ref: entry}]", "scan: [{ref: missing}]",
        "scan: [{ref: {pattern: entry, from: absent}}]",
        "scan: [{choice: []}]",
        "scan: [{repeat: {scan: [{word: {}}]}}]",
        "scan: [{repeat: {max: 2, scan: [{optional: [{word: {}}]}]}}]",
        "scan: [{repeat: {max: 2, scan: [{until: ';'}]}}]",
        "scan: [{repeat: {max: 4096, scan: [{literal: a}]}}]",
        "view: invalid, scan: [{rest: {}}]",
    };
    for (unsigned i = 0; i < _Countof(invalid); i++) {
        fixture f;
        setup(&f);
        char yaml[512];
        snprintf(yaml, sizeof(yaml), "version: 1\npatterns:\n  entry: {%s}\n", invalid[i]);
        if (load(&f, yaml))
            test_failf(__FILE__, __LINE__, "compiled invalid scan: %s", invalid[i]);
        CHECK(strstr(f.err, "parse.library") != nullptr);
        teardown(&f);
    }
}

void suite_scan(void)
{
    test_run("scan/template", test_template);
    test_run("scan/template-explanation", test_template_explanation);
    test_run("scan/views", test_scan_views);
    test_run("scan/ansi-runs", test_ansi_runs);
    test_run("scan/timestamps", test_timestamp_scan);
    test_run("scan/epoch-units", test_epoch_units);
    test_run("scan/validation", test_scan_validation);
    test_run("scan/branches", test_branches);
    test_run("scan/trial-scratch", test_trial_scratch);
    test_run("scan/submatch-scratch", test_submatch_scratch);
    test_run("scan/nested", test_nested_scan);
    test_run("scan/delimiters", test_delimiters);
    test_run("scan/pairs", test_map_scan);
    test_run("scan/json", test_json_scan);
    test_run("scan/logfmt-specialization", test_logfmt_specialization);
    test_run("scan/logfmt-shared-scan", test_logfmt_shared_scan);
    test_run("scan/logfmt-differential", test_logfmt_differential);
    test_run("scan/tokens-and-blocks", test_token_and_block_scans);
}
