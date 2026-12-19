#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "config.h"
#include "parse_debug.h"
#include "pattern.h"
#include "suites.h"
#include "test.h"

#define LIB "parse:\n  library:\n    version: 1\n"
#define PAT LIB "    patterns:\n"

static config *compile(const char *doc)
{
    char err[CONFIG_ERROR_MAX];
    config *c = config_parse(doc, strlen(doc), err, sizeof(err));
    if (!c)
        test_failf(__FILE__, __LINE__, "rejected %s: %s", doc, err);
    return c;
}

static void reject(const char *doc)
{
    char err[CONFIG_ERROR_MAX] = "";
    config *c = config_parse(doc, strlen(doc), err, sizeof(err));
    if (c) {
        test_failf(__FILE__, __LINE__, "accepted invalid config %s", doc);
        config_free(c);
    }
    CHECK(*err);
}

static yaml_node scalar(const char *s)
{
    return (yaml_node){ .kind = YAML_SCALAR, .line = 1, .u.scalar = { s, strlen(s) } };
}

static void test_binding(void)
{
    static const char *const invalid[] = {
        "parse: {library: {}}", "parse: {library: {version: 0}}",
        "parse: {library: {version: 2}}", "parse: {library: {version: [1]}}",
        LIB "    patterns: []", LIB "    joins: x", LIB "    formats: [a]",
        LIB "    extension: true", PAT "      builtin.x: { scan: [{ rest: {as: m} }] }",
        PAT "      name: 7", PAT "      bad: { scan: [{ref: nope}] }",
        PAT "      a: {scan: [{ref: a}]}",
        PAT "      a: {scan: [{ref: b}]}\n      b: {scan: [{ref: a}]}",
        PAT "      a: {scan: [{rest: {as: m}}], require: 'matches(a, m)'}",
        LIB "    formats: { foo: {rules: [{include: foo}], fallback: raw} }",
        LIB "    joins: { foo: {rules: [{include: foo}], fallback: single} }",
        LIB "    joins: { foo: {rules: [{include: bar}], fallback: single} }",
        LIB "    joins: { foo: {rules: [], fallback: single} }\n  text: {use: foo}",
        "parse: {text: {use: foo}}", "parse: {multiline: {use: foo}}",
        "parse: {text: {use: builtin.xyz}}", "parse: {multiline: {use: builtin.xyz}}",
        "parse: {text: {default: auto, use: builtin.none}}",
        "parse: {text: {default: none, format: '{message}'}}",
        "parse: {text: {use: builtin.none, format: '{message}'}}",
        "parse: {multiline: {default: auto, use: builtin.none}}",
        "parse: {multiline: {use: builtin.java, start: '*'}}",
        "parse: {multiline: {use: builtin.java, continuation: '*'}}",
        "parse: {multiline: {single: ''}}", "parse: {multiline: {single: [foo]}}",
        "parse: {text: {format: ''}}", "parse: {text: {format: []}}",
    };
    for (size_t i = 0; i < _Countof(invalid); i++)
        reject(invalid[i]);
}

static void test_bad_guards(void)
{
    static const char *const invalid[] = {
        "", "!", "()", "x &&", "x ||", "&& x", "(x", "x)", "x = ", "x x", "x = y z",
        "x === y", "x & y", "x | y", "x > = 3", "x < >", "x ! x", "x = \"unterminated",
        "ghost", "x.bad", "x[]", "x[", "x[foo]", "fields.service", "metadata.uid",
        "head.undeclared", "result.severity", "result.fields.foo", "result.message",
        "len(x)", "len(x,y) = 2", "len() = 0", "same()", "same(x)", "same(,x)",
        "same(x,)", "same(x,x,x)", "same(x,x) = yes", "same(x,absent)", "matches(x)",
        "matches(noSuchName,x)", "unknown(x)", "x,raw", "((x) && (raw) || )"
    };
    for (size_t i = 0; i < _Countof(invalid); i++) {
        char doc[512];
        snprintf(doc, sizeof(doc), PAT
                 "      input: {scan: [{rest: {as: x}}], require: '%s'}", invalid[i]);
        reject(doc);
    }
}

static void test_reference(void)
{
    // Compare the compiled jumps with the direct truth tables, including all
    // short circuits, both streams and the difference between absent and empty.
    arena a;
    arena_init(&a, 4096);
    char err[192] = "";
    pat_builder b = { .mem = &a, .err = err, .errcap = sizeof(err) };
    const pat_slot slots[] = { { .name = "x" }, { .name = "kv", .map = true } };
    const pattern p = { .slots = slots, .count = _Countof(slots) };
    pat_match m = { .pat = &p };
    const char *const exprs[] = {
        "open && malformed || indented", "open || malformed && indented",
        "(open || malformed) && indented", "!open && !malformed && !indented",
        "!(open && (malformed || indented))", "!!open || !(!malformed || !indented)",
        "!(open || malformed) && (indented || stream = stderr)",
        "stream != stdout && (x || !indented)", "x && len(x) = 0", "x != foo",
        "x = 'f?o' && !malformed", "same(raw,x)", "len(raw) >= 3 && len(raw) < 4",
        "(x && same(x,raw)) || (malformed && open) || stream = stderr",
        "open && x || !open && !x", "raw = '[a-z]*' && x = 'f*'",
        "raw != '*o' || (x && !same(x,raw))",
        "mode && !state", "joined && joined = true", "kv && kv.id && !kv.missing",
        "kv.id && len(kv.id) = 0", "kv.id = foo", "malformed = false || !open",
    };
    const pat_guard *g[_Countof(exprs)];
    for (size_t j = 0; j < _Countof(g); j++) {
        yaml_node n = scalar(exprs[j]);
        g[j] = pat_condition(&b, &n, &p);
        if (!g[j])
            test_failf(__FILE__, __LINE__, "%s: %s", exprs[j], err);
    }
    for (unsigned i = 0; i < 64; i++) {
        bool o = i & 1, bad = i & 2, ind = i & 4, se = i & 8, x = i & 16, full = x && (i & 32);
        pat_context ctx = { .raw = ind ? " foo" : "foo", .len = ind ? 4u : 3u,
                            .open = o, .malformed = bad,
                            .mode = se ? "go" : nullptr, .state = o ? "detail" : nullptr,
                            .event = full ? "x\ny" : "x", .first_len = 1, .event_len = full ? 3u : 1u,
                            .stream = se ? LOG_STREAM_STDERR : LOG_STREAM_STDOUT };
        m.values[0] = (pat_value){ .s = full ? "foo" : x ? "" : nullptr, .len = full ? 3u : 0u };
        log_field id = { .key = "id", .key_len = 2, .val = full ? "foo" : "", .val_len = full ? 3u : 0u };
        m.values[1] = (pat_value){ .s = "", .map = true, .fields = x ? &id : nullptr, .count = x };
        const bool ref[] = {
            (o && bad) || ind, o || (bad && ind), (o || bad) && ind, !o && !bad && !ind,
            !(o && (bad || ind)), o || (bad && ind), !(o || bad) && (ind || se),
            se && (x || !ind), x && !full, !full, full && !bad, full && !ind, !ind,
            (full && !ind) || (bad && o) || se, o == x, !ind && full, x && (!full || ind),
            se && !o, full, x, x && !full, full, !bad || !o
        };
        static_assert(_Countof(ref) == _Countof(g));
        for (size_t j = 0; j < _Countof(g); j++)
            CHECK(pat_test(g[j], &ctx, &m) == ref[j]);
    }
    arena_free(&a);
}

static void test_intern(void)
{
    config *c = compile("parse:\n"
                        "  text:\n"
                        "    format: '[{level}] {message}'\n"
                        "    rules:\n"
                        "      - {match: {container: api}, format: '[{level}] {message}'}\n"
                        "      - {match: {container: db}, format: '{level} {message}'}\n"
                        "      - {match: {container: worker}, mode: none}\n"
                        "  multiline: {start: 'APP *', single: 'AUDIT *'}\n");
    if (!c)
        return;
    CHECK(c->text.custom && c->text.program);
    CHECK(c->text.rules[0].program == c->text.program);
    CHECK(c->text.rules[1].program && c->text.rules[1].program != c->text.program);
    CHECK(!c->text.rules[2].program);
    CHECK(c->multiline.dflt.mode == ML_PATTERN && c->multiline.dflt.single_plan);
    CHECK(pat_bytes(c->library) > 0);
    config_free(c);
}

static void test_nested(void)
{
    config *c = compile(PAT
        "      first: { scan: [{rest: {as: msg}}], require: 'matches(second, msg)' }\n"
        "      second: { scan: [{rest: {as: body}}], require: 'body = \"[a-z]*\"' }\n");
    if (!c)
        return;
    pat_builder b = { .mem = &c->arena, .lib = c->library };
    yaml_node name = scalar("first");
    const pattern *p = pat_get(&b, &name);
    CHECK(p && p == pat_get(&b, &name));
    arena scratch;
    arena_init(&scratch, 4096);
    pat_match m, cached;
    pat_context ctx = { .raw = "foo", .len = 3, .scratch = &scratch };
    CHECK(pat_run(p, &ctx, &cached));
    ctx.cached = &cached;
    CHECK(pat_run(p, &ctx, &m));
    CHECK(m.pat == p && m.values[0].s == ctx.raw);
    ctx.raw = "Foo";
    CHECK(!pat_run(p, &ctx, &m));
    CHECK(!m.pat);
    arena_free(&scratch);
    config_free(c);
}

static void test_presets(void)
{
    arena a;
    arena_init(&a, 4096);
    char err[CONFIG_ERROR_MAX] = "";
    pat_builder b = { .mem = &a, .err = err, .errcap = sizeof(err) };
    if (!pat_presets(&b))
        test_failf(__FILE__, __LINE__, "preset error: %s", err);
    CHECK(pat_bytes(b.lib) > 0);
    CHECK(!pat_preset_yaml("unknown"));
    arena_free(&a);
}

static void test_lazy_presets(void)
{
    arena a;
    arena_init(&a, 4096);
    char err[CONFIG_ERROR_MAX] = "";
    pat_builder b = { .mem = &a, .err = err, .errcap = sizeof(err) };
    yaml_node spring = scalar("builtin.spring"), logfmt = scalar("builtin.logfmt");
    yaml_node join = scalar("builtin.indented");
    const format_program *first = pat_format(&b, &spring);
    CHECK(first && pat_format(&b, &logfmt) && pat_join(&b, &join));
    // logfmt imports a scanner of the same name. Loading a few small
    // programs must not retain three complete preset syntax trees.
    CHECK_U64(pat_builds(b.lib), 4);
    size_t before = arena_bytes(&a);
    CHECK(before < 32 * 1024);
    const pattern *p = pat_get(&b, &logfmt);
    CHECK(p && pat_format(&b, &spring) == first);
    CHECK_U64(pat_builds(b.lib), 4);
    CHECK_U64(arena_bytes(&a), before);

    // Source locations must match a full-file parse, including nested keys.
    const char *yaml = pat_preset_yaml("patterns");
    yaml_node *whole = yaml_parse(&a, yaml, strlen(yaml), nullptr);
    yaml_node *ref = yaml_map_get(whole, "builtin.logfmt");
    CHECK(p && p->definition && ref);
    if (p && p->definition && ref) {
        CHECK(p->definition->line == ref->line);
        const yaml_pair *actual = p->definition->u.map.first;
        const yaml_pair *expected = ref->u.map.first;
        CHECK(actual->line == expected->line);
        CHECK(actual->value->u.seq.items[0]->line == expected->value->u.seq.items[0]->line);
    }

    char *text = nullptr;
    size_t n = 0;
    FILE *stream = open_memstream(&text, &n);
    CHECK(stream);
    if (stream) {
        pat_explain(b.lib, stream);
        CHECK(fclose(stream) == 0);
        const char *early = strstr(text, "formats.builtin.logfmt\n");
        CHECK(early && strstr(early, "formats.builtin.spring\n"));
        CHECK(!strstr(text, "formats.builtin.istio\n"));
        free(text);
    }
    // Full validation after selective loading must reuse existing programs.
    CHECK(pat_presets(&b));
    CHECK(pat_get(&b, &logfmt) == p && pat_format(&b, &spring) == first);
    arena_free(&a);
}

static void test_guard_specialization(void)
{
    arena a;
    arena_init(&a, 4096);
    pat_builder b = { .mem = &a };
    static const char *const globs[] = {
        "[0-9]", "[0-9][0-9][0-9]", "[0-9][0-9]?", "[0-9]*", "[0-9]0", "2[0-9][0-9]"
    };
    for (size_t g = 0; g < _Countof(globs); g++) {
        char eq[96], ne[96];
        snprintf(eq, sizeof(eq), "raw == '%s'", globs[g]);
        snprintf(ne, sizeof(ne), "raw != '%s'", globs[g]);
        yaml_node n1 = scalar(eq), n2 = scalar(ne);
        const pat_guard *yes = pat_condition(&b, &n1, nullptr);
        const pat_guard *no = pat_condition(&b, &n2, nullptr);
        CHECK(yes && no);
        for (unsigned i = 0; i < 2048; i++) {
            char input[16];
            size_t n = (size_t)snprintf(input, sizeof(input), "%u", i);
            if (i & 1)
                input[n - 1] = 'x';
            bool expected = glob_match_n(globs[g], input, n);
            if (i & 2)
                input[n++] = '\r';
            pat_context ctx = { .raw = input, .len = n };
            CHECK(pat_test(yes, &ctx, nullptr) == expected);
            CHECK(pat_test(no, &ctx, nullptr) != expected);
        }
    }
    const char *const guards[] = {
        "open = false", "!malformed && indented = false", "raw = xyz && len(raw) = 4",
        "result.level >= warn && result.level < fatal", "result.severity = WARN",
        "result.message = '*' && result.fields['foo.bar'] = 1", "same(previous, raw)",
        "head = xyz && previous = xyz && joined"
    };
    parsed_line result = { .severity = LOG_SEV_WARN, .msg = "", .field_count = 1,
                           .fields = { { .key = "foo.bar", .key_len = 7, .val = "1", .val_len = 1 } } };
    pat_context ctx = { .raw = "xyz\r", .len = 4, .first = "xyz\r", .first_len = 4,
                        .previous = "xyz\r", .previous_len = 4, .event = "xyz\r\nxyz\r",
                        .event_len = 9, .result = &result };
    for (size_t i = 0; i < _Countof(guards); i++) {
        yaml_node n = scalar(guards[i]);
        const pat_guard *guard = pat_condition(&b, &n, nullptr);
        if (!guard || !pat_test(guard, &ctx, nullptr))
            test_failf(__FILE__, __LINE__, "expected true guard %s", guards[i]);
    }
    arena_free(&a);
}

static void test_contextual_captures(void)
{
    config *c = compile(PAT
        "      inner: {scan: [{rest: {as: m}}], require: 'open && stream = stdout'}\n"
        "      ref: {scan: [{ref: inner}]}\n"
        "      matches: {scan: [{rest: {as: m}}], require: 'matches(inner, m)'}\n");
    if (!c)
        return;
    pat_builder b = { .mem = &c->arena, .lib = c->library };
    const char *const names[] = { "inner", "ref", "matches" };
    for (size_t i = 0; i < _Countof(names); i++) {
        yaml_node n = scalar(names[i]);
        const pattern *p = pat_get(&b, &n);
        pat_context ctx = { .raw = "a", .len = 1, .open = true };
        pat_match cached, out;
        CHECK(p && p->contextual);
        CHECK(pat_run(p, &ctx, &cached));
        ctx.cached = &cached;
        ctx.open = false;
        CHECK(!pat_run(p, &ctx, &out));
        ctx.open = true;
        ctx.stream = LOG_STREAM_STDERR;
        CHECK(!pat_run(p, &ctx, &out));
    }
    config_free(c);
}

static void test_bounds(void)
{
    for (unsigned reverse = 0; reverse < 2; reverse++) {
        for (unsigned count = PAT_MAX_DEPTH; count <= PAT_MAX_DEPTH + 1; count++) {
            buf doc = { 0 };
            MUST_OK(buf_puts(&doc, PAT));
            for (unsigned i = 0; i < count; i++) {
                unsigned k = reverse ? count - 1 - i : i;
                if (k + 1 == count)
                    MUST_OK(buf_printf(&doc, "      p%u: {scan: [{literal: x}]}\n", k));
                else
                    MUST_OK(buf_printf(&doc, "      p%u: {scan: [{ref: p%u}]}\n", k, k + 1));
            }
            MUST_OK(buf_putc(&doc, '\0'));
            if (count == PAT_MAX_DEPTH)
                config_free(compile(doc.p));
            else
                reject(doc.p);
            buf_free(&doc);
        }
    }
    // A compact acyclic graph can still describe excessive evaluation work.
    buf dag = { 0 };
    MUST_OK(buf_puts(&dag, PAT "      p0: {scan: [{literal: x}]}\n"));
    for (unsigned i = 1; i < 14; i++)
        MUST_OK(buf_printf(&dag, "      p%u: {scan: [{rest: {}}], "
                           "require: 'matches(p%u, raw) || matches(p%u, raw)'}\n", i, i - 1, i - 1));
    MUST_OK(buf_putc(&dag, '\0'));
    reject(dag.p);
    buf_free(&dag);

    arena a;
    arena_init(&a, 4096);
    char err[CONFIG_ERROR_MAX] = "";
    pat_builder b = { .mem = &a, .err = err, .errcap = sizeof(err) };
    CHECK(pat_library(&b, nullptr));
    size_t before = pat_bytes(b.lib);
    CHECK(!pat_alloc(&b, SIZE_MAX));
    CHECK(strstr(err, "1 MiB") != nullptr);
    CHECK_U64(pat_bytes(b.lib), before);
    arena_free(&a);
}

static void test_debug(void)
{
    char *text = nullptr;
    size_t n = 0;
    FILE *stream = open_memstream(&text, &n);
    CHECK(stream);
    if (!stream)
        return;
    CHECK(parse_print_presets(stream));
    CHECK(fclose(stream) == 0);
    CHECK(n && strstr(text, "preset.istio") && strstr(text, "preset.auto"));
    config *copy = compile(text);
    free(text);
    if (copy) {
        CHECK(pat_bytes(copy->library) > 0);
        config_free(copy);
    }
    config *c = compile("parse:\n"
                        "  text: {format: 'APP {level} {message}'}\n"
                        "  multiline: {start: 'APP *', single: 'AUDIT *'}\n");
    if (!c)
        return;
    char path[] = "/tmp/logagent-parse-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    if (fd < 0) {
        config_free(c);
        return;
    }
    static const char cri[] = "2026-12-18T14:31:06Z stdout P APP w\n"
                              "2026-12-18T14:31:06Z stdout F arn test\n"
                              "2026-12-18T14:31:06Z stdout F   abc\n"
                              "2026-12-18T14:31:06Z stdout F AUDIT done\n";
    CHECK(write(fd, cri, sizeof(cri) - 1) == (ssize_t)(sizeof(cri) - 1));
    close(fd);
    text = nullptr;
    stream = open_memstream(&text, &n);
    CHECK(stream);
    if (stream) {
        pat_explain(c->library, stream);
        CHECK(parse_trace(c, path, nullptr, stream));
        CHECK(parse_trace(c, path, "/var/log/pods/default_demo_uid/app/0.log", stream));
        CHECK(!parse_trace(c, path, "invalid-path", stream));
        CHECK(fclose(stream) == 0);
        CHECK(strstr(text, "literal: \"APP \"") && strstr(text, "validate: level"));
        CHECK(strstr(text, "line 1\n  partial\nline 2\n  start\nline 3\n  append\n"));
        CHECK(strstr(text, "lines=2") && strstr(text, "level=WARNING") &&
              strstr(text, "message=\"test\\n  abc\""));
        CHECK(strstr(text, "message=\"AUDIT done\"\n  single\n"));
        free(text);
    }
    unlink(path);
    config_free(c);
}

void suite_patterns(void)
{
    test_run("patterns/guard-specializations", test_guard_specialization);
    test_run("patterns/contextual-captures", test_contextual_captures);
    test_run("patterns/bounds", test_bounds);
    test_run("patterns/debug", test_debug);
    test_run("patterns/library-binding", test_binding);
    test_run("patterns/bad-guards", test_bad_guards);
    test_run("patterns/guard-reference", test_reference);
    test_run("patterns/templates", test_intern);
    test_run("patterns/nested", test_nested);
    test_run("patterns/presets", test_presets);
    test_run("patterns/lazy-presets", test_lazy_presets);
}
