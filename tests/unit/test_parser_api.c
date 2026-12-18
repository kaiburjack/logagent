#include "pattern.h"
#include "suites.h"
#include "test.h"

static const pat_slot slots[] = {
    { .name = "arg" }, { .name = "kv", .map = true },
    { .name = "missing" }, { .name = "absent", .map = true }
};
static const pattern input = { .slots = slots, .count = _Countof(slots) };

static yaml_node scalar(const char *text)
{
    return (yaml_node){ .kind = YAML_SCALAR, .line = 7, .u.scalar = { text, strlen(text) } };
}

static const pat_guard *compile(pat_builder *b, const char *expression)
{
    // Deliberately discard the expression bytes before execution. Both the
    // literal argument and the comparison value must belong to the program.
    char text[512];
    CHECK(strlen(expression) < sizeof(text));
    snprintf(text, sizeof(text), "%s", expression);
    yaml_node n = scalar(text);
    const pat_guard *g = pat_condition(b, &n, &input);
    if (!g)
        test_failf(__FILE__, __LINE__, "rejected %s: %s", expression, b->err);
    memset(text, '!', sizeof(text));
    return g;
}

typedef struct {
    const char *expr;
    const char *raw;
    bool expected;
} example;

static void examples(const example *rows, size_t count)
{
    arena a;
    arena_init(&a, 4096);
    char err[256] = "";
    pat_builder b = { .mem = &a, .err = err, .errcap = sizeof(err) };
    for (size_t i = 0; i < count; i++) {
        const example *row = &rows[i];
        const pat_guard *g = compile(&b, row->expr);
        if (!g)
            continue;
        // A scanner capture need not terminate at the end of its buffer.
        char bytes[256];
        CHECK(strlen(row->raw) + 2 <= sizeof(bytes));
        snprintf(bytes, sizeof(bytes), "%s!", row->raw);
        pat_context ctx = { .raw = bytes, .len = strlen(row->raw) };
        test_checks++;
        if (pat_test(g, &ctx, nullptr) != row->expected)
            test_failf(__FILE__, __LINE__, "%s on case %zu (%zu bytes) expected %s",
                       row->expr, i, ctx.len, row->expected ? "true" : "false");
    }
    arena_free(&a);
}

static void test_predicates(void)
{
    static const example rows[] = {
        { "starts_with(raw, 'WARN ')", "WARN disk", true },
        { "starts_with(raw, 'WARN ')", " WARN disk", false },
        { "starts_with(raw, 'ab')", "a", false },
        { "ends_with(raw, 'ok')", "status=ok", true },
        { "ends_with(raw, 'ok')", "status=ok\r", false },
        { "ends_with(raw, '!')", "", false },
        { "contains(raw, 'a,b)')", "(a,b)", true },
        { "contains(raw, '*')", "plain", false },
        { "contains(raw, '?')", "a?b", true },
        { "equals(raw, 'a*b')", "axxb", false },
        { "equals(raw, 'a*b')", "a*b", true },
        { "equals(raw, '')", "", true },
        { "equals(raw, 'Ab')", "ab", false },
        { "equals_ignore_case(raw, 'HTTP')", "hTtP", true },
        { "equals_ignore_case(raw, 'HTTP')", "HTTPS", false },
        { "starts_with_ignore_case(raw, 'Get ')", "GET /", true },
        { "starts_with_ignore_case(raw, 'Get ')", "POST /", false },
        { "ends_with_ignore_case(raw, '.JPG')", "/image.jpg", true },
        { "ends_with_ignore_case(raw, '.JPG')", "/image.jpgx", false },
        { "is_empty(raw)", "", true },
        { "is_empty(raw)", " ", false },
        { "is_blank(raw)", " \t\r\n\v\f", true },
        { "is_blank(raw)", "\xc2\xa0", false },
        { "is_ascii(raw)", "a\t\x7f", true },
        { "is_ascii(raw)", "a\x80", false },
        { "is_utf8(raw)", "a\xc2\xa3\xe2\x82\xac\xf0\x9f\x8c\x8d", true },
        { "is_utf8(raw)", "\x80", false },
        { "is_utf8(raw)", "\xc0\x80", false },
        { "is_utf8(raw)", "\xe2\x82", false },
        { "is_utf8(raw)", "\xed\xa0\x80", false },
        { "is_utf8(raw)", "\xf4\x90\x80\x80", false },
        { "is_digits(raw)", "007", true },
        { "is_digits(raw)", "", false },
        { "is_digits(raw)", "-2", false },
        { "is_integer(raw)", "-42", true },
        { "is_integer(raw)", "+0", true },
        { "is_integer(raw)", "-", false },
        { "is_integer(raw)", "1.0", false },
        { "is_hex(raw)", "01ABCdef", true },
        { "is_hex(raw)", "0x0F", false },
        { "is_hex(raw)", "12g", false },
        { "is_hex(raw)", "", false },
        { "is_number(raw)", "-1.5e+4", true },
        { "is_number(raw)", ".5", true },
        { "is_number(raw)", "1e", false },
        { "is_number(raw)", "NaN", false },
        { "is_number(raw)", "1e9999", false },
        { "is_number(raw)", " 42", false },
        { "is_uuid(raw)", "123e4567-e89b-42D3-a456-426614174000", true },
        { "is_uuid(raw)", "123e4567-e89b-42D3-a45g-426614174000", false },
        { "is_uuid(raw)", "123e4567Xe89b-42D3-a456-426614174000", false },
        { "is_ipv4(raw)", "0.0.0.0", true },
        { "is_ipv4(raw)", "255.255.255.255", true },
        { "is_ipv4(raw)", "256.0.0.1", false },
        { "is_ipv4(raw)", "127.1", false },
        { "is_ipv4(raw)", "127.0.0.1:80", false },
        { "is_ipv6(raw)", "::1", true },
        { "is_ipv6(raw)", "2001:DB8::42", true },
        { "is_ipv6(raw)", "::ffff:192.0.2.1", true },
        { "is_ipv6(raw)", "2001::db8::42", false },
        { "is_ipv6(raw)", "[::1]:443", false },
        { "is_identifier(raw)", "request_id2", true },
        { "is_identifier(raw)", "2bad", false },
        { "is_identifier(raw)", "two words", false },
        { "is_quoted(raw)", "\"a b\"", true },
        { "is_quoted(raw)", "''", true },
        { "is_quoted(raw)", "'a\"", false },
        { "is_quoted(raw)", "'", false },
    };
    examples(rows, _Countof(rows));
}

static void test_slices_and_counts(void)
{
    static const example rows[] = {
        { "trim(raw) = 'ok'", " \r\n\tok\v\f ", true },
        { "trim(raw) = ''", " \t ", true },
        { "ltrim(raw) = 'ok '", " \tok ", true },
        { "rtrim(raw) = ' ok'", " ok \r\n", true },
        { "before(raw, '::') = a", "a::b::c", true },
        { "after(raw, '::') = 'b::c'", "a::b::c", true },
        { "before_last(raw, '::') = 'a::b'", "a::b::c", true },
        { "after_last(raw, '::') = c", "a::b::c", true },
        { "before(raw, ':') = ''", ":empty", true },
        { "after_last(raw, ':') = ''", "empty:", true },
        { "before_last(raw, '/') = 'a/b'", "a/b/c", true },
        { "after(raw, '/') = 'b/c'", "a/b/c", true },
        { "before(raw, '') != ''", "abc", false },
        { "after(raw, '::') != x", "abc", false },
        { "after_last(raw, '/') != x", "abc", false },
        { "before_last(raw, 'long') != x", "abc", false },
        { "strip_prefix(raw, 'id=') = 'id=5'", "id=id=5", true },
        { "strip_suffix(raw, '.gz') = 'a.gz'", "a.gz.gz", true },
        { "strip_prefix(raw, 'id=') != x", "a=b", false },
        { "strip_suffix(raw, '.gz') != x", "a.txt", false },
        { "basename(raw) = '*.log'", "/var/log/app.log", true },
        { "basename(raw) = ''", "dir/", true },
        { "basename(raw) = file", "file", true },
        { "dirname(raw) = '/var/log'", "/var/log/app.log", true },
        { "dirname(raw) = '/'", "/file", true },
        { "dirname(raw) != x", "file", false },
        { "unquote(raw) != x", "'bad", false },
        { "unquote(raw) = 'abc'", "\"abc\"", true },
        { "unquote(raw) = 'abc'", "'abc'", true },
        { "unquote(raw) = ''", "\"\"", true },
        { "trim(raw) > 10", " 12 ", true },
        { "trim(raw) > 10", " 2 ", false },
        { "lines(raw) = 3", "first\r\n\nlast", true },
        { "lines(raw) = 0", "", true },
        { "lines(raw) = 2", "one\n", true },
        { "lines(raw) < 18446744073709551615", "one", true },
        { "lines(raw) >= 2", "one", false },
        { "lines(raw) < 3", "a\nb", true },
        { "indent(raw) = 3", "   text", true },
        { "indent(raw) = 2", "\t \n  x", true },
        { "indent(raw) != 0", "text   ", false },
        { "indent(raw) > 9", "          text", true },
        { "indent(raw) <= 1", "  text", false },
    };
    examples(rows, _Countof(rows));
}

static void test_operands(void)
{
    arena a;
    arena_init(&a, 4096);
    char err[256] = "";
    pat_builder b = { .mem = &a, .err = err, .errcap = sizeof(err) };
    const log_field fields[] = {
        { .key = "id", .key_len = 2, .val = "42", .val_len = 2 },
        { .key = "http.path", .key_len = 9, .val = "", .val_len = 0 },
    };
    pat_match m = { .pat = &input, .values = {
        { .s = "id!", .len = 2 },
        { .map = true, .fields = fields, .count = _Countof(fields), .incomplete = true },
    } };
    pat_context ctx = { .raw = "id:hello", .len = 8 };
    static const char *const yes[] = {
        "starts_with(raw, arg)", "ends_with(raw, 'hello')", "contains(raw, arg)",
        "equals(arg, 'id')", "equals_ignore_case(arg, 'Id')",
        "before(raw, ':') = id", "after(raw, arg) = ':hello'",
        "has_key(kv, arg)", "has_key(kv, 'http.path')", "incomplete(kv)",
        "count(kv) = 2", "count(kv) > 1", "get(kv, arg) = 42", "get(kv, 'id') >= 40",
        "get(kv, 'http.path') = ''", "is_empty(kv['http.path'])",
        "is_integer(kv.id)", "equals(kv.id, '42')",
    };
    static const char *const no[] = {
        "starts_with(raw, 'arg')", "equals(arg, raw)", "equals(raw, missing)",
        "is_empty(missing)", "is_blank(missing)", "is_ascii(missing)",
        "has_key(kv, missing)", "has_key(kv, 'ID')", "incomplete(absent)",
        "get(kv, 'missing') != x", "get(kv, missing) != x", "get(absent, 'id') != x",
        "count(absent) != 0", "lines(missing) != 2", "indent(missing) != 0",
        "trim(missing) != x", "before(raw, missing) != x", "strip_prefix(missing, arg) != x",
        "is_empty(kv.unknown)", "count(kv) > 2",
    };
    for (unsigned pass = 0; pass < 2; pass++) {
        const char *const *rows = pass ? yes : no;
        size_t count = pass ? _Countof(yes) : _Countof(no);
        for (size_t i = 0; i < count; i++) {
            const pat_guard *g = compile(&b, rows[i]);
            test_checks++;
            if (g && pat_test(g, &ctx, &m) != (pass != 0))
                test_failf(__FILE__, __LINE__, "unexpected result for %s", rows[i]);
        }
    }
    const pat_guard *dynamic = compile(&b, "incomplete(kv) && get(kv, arg) = 42");
    CHECK(dynamic && pat_test(dynamic, &ctx, &m));
    m.values[1].incomplete = false;
    CHECK(dynamic && !pat_test(dynamic, &ctx, &m));
    m.values[1].incomplete = true;
    m.values[0] = (pat_value){ .s = "http.path", .len = 9 };
    CHECK(dynamic && !pat_test(dynamic, &ctx, &m));
    m.values[1] = (pat_value){ .s = "{}", .len = 2, .map = true };
    const pat_guard *empty = compile(&b, "count(kv) = 0 && !has_key(kv, 'id')");
    CHECK(empty && pat_test(empty, &ctx, &m));

    // Embedded NUL is data. C-string helpers must not accept just a prefix.
    ctx = (pat_context){ .raw = "1\0bad", .len = 5 };
    const pat_guard *binary = compile(&b, "!is_number(raw) && contains(raw, 'bad')");
    CHECK(binary && pat_test(binary, &ctx, nullptr));
    ctx = (pat_context){ .raw = "2\0bad", .len = 5 };
    const pat_guard *order = compile(&b, "!is_number(raw) && trim(raw) > 10");
    CHECK(order && pat_test(order, &ctx, nullptr));
    ctx = (pat_context){ .raw = "127.0.0.1\0x", .len = 11 };
    const pat_guard *ip = compile(&b, "is_ipv4(raw)");
    CHECK(ip && !pat_test(ip, &ctx, nullptr));
    arena_free(&a);
}

static void test_context(void)
{
    arena a;
    arena_init(&a, 4096);
    char err[256] = "";
    pat_builder b = { .mem = &a, .err = err, .errcap = sizeof(err) };
    const pat_guard *g = compile(&b, "starts_with(raw, head.arg) && get(head.kv, arg) = live");
    const pattern *patterns[] = { &input };
    yaml_node n = scalar("when");
    CHECK(g && pat_contextual(g) && pat_needs_head(g));
    CHECK(pat_reads_head(g, "arg") && pat_reads_head(g, "kv"));
    CHECK(!pat_reads_head(g, "ar") && !pat_reads_head(g, "missing"));
    CHECK(pat_heads(&b, &n, g, patterns, _Countof(patterns)));
    const log_field field = { .key = "status", .key_len = 6, .val = "live", .val_len = 4 };
    pat_match header = { .pat = &input, .values = {
        { .s = "GET", .len = 3 }, { .map = true, .fields = &field, .count = 1 }
    } };
    pat_match m = { .pat = &input, .values = { { .s = "status", .len = 6 } } };
    pat_context ctx = { .raw = "GET /", .len = 5, .head = &header };
    CHECK(g && pat_test(g, &ctx, &m));
    // Another header variant can capture a map under the same name.
    // Its raw bytes must not pass a text predicate on the second operand.
    header.values[0].map = true;
    CHECK(g && !pat_test(g, &ctx, &m));
    ctx.head = nullptr;
    CHECK(g && !pat_test(g, &ctx, &m));
    CHECK(!pat_heads(&b, &n, g, nullptr, 0));
    const pat_guard *bad_map = compile(&b, "has_key(head.arg, 'status')");
    const pat_guard *bad_text = compile(&b, "equals(arg, head.kv)");
    CHECK(bad_map && !pat_heads(&b, &n, bad_map, patterns, _Countof(patterns)));
    CHECK(bad_text && !pat_heads(&b, &n, bad_text, patterns, _Countof(patterns)));
    const pat_guard *state = compile(&b, "equals(arg, state) && starts_with(mode, 'db')");
    const char *const states[] = { "status" }, *const modes[] = { "db" };
    CHECK(state && pat_contextual(state) && !pat_needs_head(state));
    CHECK(pat_states(&b, &n, state, states, 1, modes, 1));
    ctx.state = "status";
    ctx.mode = "db";
    CHECK(state && pat_test(state, &ctx, &m));
    ctx.state = "initial";
    CHECK(state && !pat_test(state, &ctx, &m));
    CHECK(!pat_states(&b, &n, state, nullptr, 0, nullptr, 0));
    const pat_guard *result = compile(&b, "contains(raw, result.message)");
    CHECK(result && !pat_result_ok(&b, &n, result));
    arena_free(&a);
}

static void test_invalid_calls(void)
{
    static const char *const invalid[] = {
        "is_digits('raw')", "equals('raw', 'x')", "trim('arg') = x",
        "contains()", "contains(raw)", "contains(raw, 'x', 'y')",
        "contains(raw, unknown)", "is_empty(raw, arg)", "is_empty(raw) = true",
        "starts_with(raw, 'x') != yes", "equals(raw, is_digits(arg))",
        "trim(raw)", "trim(raw, 'x') = x", "after(raw) = x", "after(raw, ':')",
        "get(kv, 'key')", "get(kv) = x", "has_key(kv)", "incomplete(raw)",
        "get(raw, 'key') = x", "has_key(arg, 'x')", "count(arg) > 0",
        "count(kv.id) = 2", "equals(kv, 'x')", "contains(arg, kv)", "get(kv, kv) = x",
        "lines(raw)", "indent(raw) > many", "lines(raw) = 2.5", "count(kv) = '*'",
        "count(kv, 'key') = 1", "count(kv) = 18446744073709551616",
    };
    arena a;
    arena_init(&a, 4096);
    for (size_t i = 0; i < _Countof(invalid); i++) {
        char err[256] = "";
        pat_builder b = { .mem = &a, .err = err, .errcap = sizeof(err) };
        yaml_node n = scalar(invalid[i]);
        test_checks++;
        if (pat_condition(&b, &n, &input))
            test_failf(__FILE__, __LINE__, "accepted invalid call %s", invalid[i]);
        else if (!strstr(err, "line 7"))
            test_failf(__FILE__, __LINE__, "missing location for %s: %s", invalid[i], err);
        arena_reset(&a);
    }
    arena_free(&a);
}

static void test_library(void)
{
    static const char doc[] =
        "version: 1\n"
        "patterns:\n"
        "  record:\n"
        "    scan: [{pairs: {as: kv, malformed: skip}}]\n"
        "    require: 'is_digits(kv.id) && !incomplete(kv)'\n"
        "formats:\n"
        "  custom:\n"
        "    rules:\n"
        "      - pattern: record\n"
        "        when: 'get(kv, \"id\") = 42 && starts_with(kv.msg, \"ok\")'\n"
        "        emit: {message: kv.msg, severity: info}\n"
        "    fallback: raw\n";
    arena a, scratch;
    arena_init(&a, 4096);
    arena_init(&scratch, 4096);
    char err[256] = "";
    pat_builder b = { .mem = &a, .err = err, .errcap = sizeof(err) };
    yaml_node *node = yaml_parse(&a, doc, sizeof(doc) - 1, nullptr);
    if (!node || !pat_library(&b, node)) {
        test_failf(__FILE__, __LINE__, "parser library: %s", err);
        goto done;
    }
    const pat_guard *g = compile(&b, "equals(raw, 'id=42') || matches(record, raw)");
    const pat_guard *h = compile(&b, "is_empty(raw) && matches(record, raw)");
    json_parse_config json;
    parse_config_defaults(&json);
    pat_context ctx = { .raw = "id=42", .len = 5, .scratch = &scratch, .json = &json };
    CHECK(g && pat_test(g, &ctx, nullptr));
    CHECK(h && !pat_test(h, &ctx, nullptr));
    // The pair scanner needs scratch storage. Neither branch should run it.
    CHECK_U64(arena_bytes(&scratch), 0);
    ctx.raw = "id=43";
    CHECK(g && pat_test(g, &ctx, nullptr));
    CHECK(arena_bytes(&scratch) > 0);
    ctx.raw = "id=xx";
    CHECK(g && !pat_test(g, &ctx, nullptr));
    ctx.raw = "bad id=42";
    ctx.len = strlen(ctx.raw);
    CHECK(g && !pat_test(g, &ctx, nullptr));

    yaml_node name = scalar("custom");
    const format_program *format = pat_format(&b, &name);
    CHECK(format);
    if (format) {
        uint16_t hint = 0;
        const char *const events[] = { "id=42 msg=okay", "id=41 msg=okay", "id=42 msg=no", "id=42 msg=ok" };
        for (size_t i = 0; i < _Countof(events); i++) {
            arena_reset(&scratch);
            ctx.raw = events[i];
            ctx.len = strlen(ctx.raw);
            parsed_line out = { 0 };
            bool matched = format_run(format, &ctx, &out, &hint);
            CHECK(matched == (i == 0 || i == 3));
            if (matched)
                CHECK_MEM(out.msg, out.msg_len, i == 0 ? "okay" : "ok");
        }
    }
done:
    arena_free(&scratch);
    arena_free(&a);
}

void suite_parser_api(void)
{
    test_run("parser_api/predicates", test_predicates);
    test_run("parser_api/slices-and-counts", test_slices_and_counts);
    test_run("parser_api/operands", test_operands);
    test_run("parser_api/context", test_context);
    test_run("parser_api/invalid-calls", test_invalid_calls);
    test_run("parser_api/library", test_library);
}
