#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "suites.h"
#include "test.h"

static arena g_arena;

static json_value *parse(const char *text)
{
    arena_reset(&g_arena);
    return json_parse(&g_arena, text, strlen(text));
}

static void check_str(const json_value *v, const char *want)
{
    CHECK(v != nullptr && v->kind == JSON_STRING);
    if (v && v->kind == JSON_STRING)
        CHECK_MEM(v->u.str.s, v->u.str.len, want);
}

typedef struct {
    unsigned seen;
    unsigned stop;
} event_count;

static bool receive_object(void *ud, const json_value *event)
{
    event_count *count = ud;
    check_str(json_object_get(event, "s"), count->seen ? "two" : "one\n\xc3\xa9");
    return ++count->seen != count->stop;
}

static void test_json_lines(void)
{
    static const char input[] =
        "\n{\"s\":\"one\\n\xc3\xa9\"}\r\n{}\x01\n[]\n\n{\"s\":\"two\"}\npart";
    for (size_t step = 1; step <= sizeof(input); step++) {
        event_count count = { 0 };
        json_lines lines;
        json_lines_init(&lines);
        for (size_t i = 0; i < sizeof(input) - 1; i += step) {
            size_t n = LA_MIN(step, sizeof(input) - 1 - i);
            CHECK(json_lines_feed(&lines, input + i, n, 64, receive_object, &count));
        }
        CHECK_U64(count.seen, 2);
        CHECK_MEM(lines.partial.p, lines.partial.len, "part");
        CHECK(json_lines_feed(&lines, "ial", 3, 8, receive_object, &count));
        CHECK(!json_lines_feed(&lines, "x", 1, 8, receive_object, &count));
        json_lines_reset(&lines);
        count = (event_count){ .stop = 1 };
        CHECK(json_lines_feed(&lines, input, sizeof(input) - 1, 64, receive_object, &count));
        CHECK_U64(count.seen, 1);
        CHECK_U64(lines.partial.len, 0);
        json_lines_free(&lines);
    }

    json_lines lines;
    json_lines_init(&lines);
    event_count count = { 0 };
    CHECK(json_lines_feed(&lines, input, sizeof(input) - 5, 64, receive_object, &count));
    CHECK_U64(count.seen, 2);
    CHECK(lines.partial.p == nullptr);
    size_t kept = arena_bytes(&lines.events);
    char blob[4096];
    memset(blob, 'a', sizeof(blob));
    static const char start[] = "{\"s\":\"two\",\"data\":\"\\n";
    CHECK(json_lines_feed(&lines, start, sizeof(start) - 1, 65536, receive_object, &count));
    for (int i = 0; i < 10; i++)
        CHECK(json_lines_feed(&lines, blob, sizeof(blob), 65536, receive_object, &count));
    CHECK(json_lines_feed(&lines, "\"}\n", 3, 65536, receive_object, &count));
    CHECK_U64(count.seen, 3);
    CHECK(lines.partial.cap <= sizeof(blob));
    CHECK_U64(arena_bytes(&lines.events), kept);
    CHECK(json_lines_feed(&lines, blob, sizeof(blob), 65536, receive_object, &count));
    CHECK(json_lines_feed(&lines, blob, sizeof(blob), 65536, receive_object, &count));
    json_lines_reset(&lines);
    CHECK(lines.partial.p == nullptr);
    json_lines_free(&lines);
}

static void test_json_frame_limit_includes_the_newline(void)
{
    static const char frame[] = "{\"s\":\"two\"}\n";
    const size_t      len     = sizeof(frame) - 1;
    json_lines lines;
    json_lines_init(&lines);
    for (size_t split = 0; split < len; split++) {
        event_count count = { .seen = 1 };
        CHECK(json_lines_feed(&lines, frame, split, len, receive_object, &count));
        CHECK(json_lines_feed(&lines, frame + split, len - split, len, receive_object, &count));
        CHECK_U64(count.seen, 2);
        bool ok = json_lines_feed(&lines, frame, split, len - 1, receive_object, &count);
        if (ok)
            ok = json_lines_feed(&lines, frame + split, len - split, len - 1, receive_object, &count);
        CHECK(!ok);
        CHECK_U64(count.seen, 2);
        json_lines_reset(&lines);
    }
    json_lines_free(&lines);
}

static void test_scalars(void)
{
    CHECK(parse("null")->kind == JSON_NULL);
    CHECK(parse("true")->u.b == true);
    CHECK(parse("false")->u.b == false);
    check_str(parse("\"\""), "");
    check_str(parse("  \"padded\"  "), "padded");

    json_value *n = parse("42");
    CHECK(n->kind == JSON_NUMBER && n->u.num.is_int);
    CHECK_U64((uint64_t)n->u.num.i, 42);
    CHECK_MEM(n->u.num.raw, n->u.num.raw_len, "42");

    n = parse("-17");
    CHECK(n->u.num.is_int && n->u.num.i == -17);

    n = parse("1.5e3");
    CHECK(n->kind == JSON_NUMBER && !n->u.num.is_int);
    CHECK_U64((uint64_t)json_number_double(n), 1500);
}

static void test_large_integers(void)
{
    json_value *n = parse("1755763200123456789");
    CHECK(n != nullptr && n->kind == JSON_NUMBER);
    if (!n || n->kind != JSON_NUMBER)
        return;
    CHECK(n->u.num.is_int);
    CHECK_U64((uint64_t)n->u.num.i, 1755763200123456789ULL);
    CHECK_MEM(n->u.num.raw, n->u.num.raw_len, "1755763200123456789");
}

static void test_integers_of_every_length(void)
{
    static const char DIGITS[] = "987654321098765432109";
    for (size_t n = 1; n <= 21; n++) {
        for (int neg = 0; neg <= 1; neg++) {
            char text[32];
            snprintf(text, sizeof(text), "%s%.*s", neg ? "-" : "", (int)n, DIGITS);
            errno          = 0;
            long long want = strtoll(text, nullptr, 10);
            bool      fits = errno == 0;

            json_value *v = parse(text);
            CHECK(v != nullptr && v->kind == JSON_NUMBER);
            if (!v || v->kind != JSON_NUMBER)
                continue;
            CHECK(v->u.num.is_int == fits);
            if (fits)
                CHECK(v->u.num.i == want);
            CHECK_MEM(v->u.num.raw, v->u.num.raw_len, text);
        }
    }

    static const struct {
        const char *text;
        bool        fits;
        int64_t     want;
    } EDGE[] = {
        { "0", true, 0 },
        { "-0", true, 0 },
        { "999999999999999999", true, INT64_C(999999999999999999) },
        { "-999999999999999999", true, -INT64_C(999999999999999999) },
        { "1000000000000000000", true, INT64_C(1000000000000000000) },
        { "9223372036854775807", true, INT64_MAX },
        { "9223372036854775808", false, 0 },
        { "-9223372036854775808", true, INT64_MIN },
        { "-9223372036854775809", false, 0 },
        { "18446744073709551615", false, 0 },
        { "-18446744073709551616", false, 0 },
        { "18446744073709551617", false, 0 },
        { "36893488147419103233", false, 0 },
        { "9999999999999999999999999999999999999999", false, 0 },
        { "9223372036854775807.0", false, 0 },
        { "-9223372036854775808E+0", false, 0 },
        { "-0.0e-000", false, 0 },
        { "0.00123456789E+03", false, 0 },
        { "1.0", false, 0 },
        { "1e3", false, 0 },
    };
    json_key_prefix prefix;
    CHECK(json_key_prefix_init(&prefix, "n", 1, true));
    for (size_t i = 0; i < _Countof(EDGE); i++) {
        json_value *v = parse(EDGE[i].text);
        CHECK(v != nullptr && v->kind == JSON_NUMBER);
        if (!v || v->kind != JSON_NUMBER)
            continue;
        CHECK(v->u.num.is_int == EDGE[i].fits);
        if (EDGE[i].fits)
            CHECK(v->u.num.i == EDGE[i].want);

        char             input[64];
        json_scan        sc;
        json_scan_member members[2];
        uint32_t         count, matched;
        snprintf(input, sizeof(input), "{\"n\":%s}", EDGE[i].text);
        CHECK(json_scan_begin(&sc, &g_arena, input, strlen(input)));
        CHECK(json_scan_prefixed(&sc, members, 2, &count, &prefix, 1, &matched) == 0);
        CHECK_U64(count, 1);
        CHECK_U64(matched, 1);
        CHECK(members[0].val.kind == JSON_NUMBER && members[0].val.is_int == EDGE[i].fits);
        if (EDGE[i].fits)
            CHECK(members[0].val.i == EDGE[i].want);
        CHECK_MEM(members[0].val.s, members[0].val.len, EDGE[i].text);
    }

    static const char *const BAD[] = {
        "-", "00", "-01.2", "0.", "1.e7", "1.2.3", "1.2E", "1.2e+", "1.2E-",
        "1e+-1", "-0e1e2", "9223372036854775807.", "-9223372036854775808E+",
        "18446744073709551616.00e-", "18446744073709551617e3.5",
    };
    for (size_t i = 0; i < _Countof(BAD); i++) {
        CHECK(parse(BAD[i]) == nullptr);
        char input[64];
        snprintf(input, sizeof(input), "{\"n\":%s}", BAD[i]);
        for (unsigned cached = 0; cached < 2; cached++) {
            json_scan sc;
            json_scan_member members[2];
            uint32_t count, matched;
            CHECK(json_scan_begin(&sc, &g_arena, input, strlen(input)));
            int rc = cached ? json_scan_prefixed(&sc, members, 2, &count, &prefix, 1, &matched)
                            : json_scan_batch(&sc, members, 2, &count);
            CHECK(rc < 0);
        }
    }
}

static void test_objects_and_arrays(void)
{
    json_value *v = parse("{\"a\":1,\"b\":[true,null,\"x\"],\"c\":{\"d\":\"e\"}}");
    CHECK(v != nullptr && v->kind == JSON_OBJECT);
    if (!v || v->kind != JSON_OBJECT)
        return;
    CHECK_U64(v->u.obj.count, 3);

    const json_value *arr = json_object_get(v, "b");
    CHECK(arr && arr->kind == JSON_ARRAY);
    if (arr && arr->kind == JSON_ARRAY) {
        CHECK_U64(arr->u.arr.count, 3);
        CHECK(arr->u.arr.items[0]->kind == JSON_BOOL);
        CHECK(arr->u.arr.items[1]->kind == JSON_NULL);
        check_str(arr->u.arr.items[2], "x");
    }

    const json_value *obj = json_object_get(v, "c");
    check_str(json_object_get(obj, "d"), "e");
    CHECK(json_object_get(v, "nope") == nullptr);

    CHECK_MEM(v->u.obj.first->key, v->u.obj.first->key_len, "a");
}

static void test_string_escapes(void)
{
    check_str(parse("\"a\\\"b\""), "a\"b");
    check_str(parse("\"a\\\\b\""), "a\\b");
    check_str(parse("\"\\n\\t\\r\\b\\f\\/\""), "\n\t\r\b\f/");
    check_str(parse("\"\\u0041\\u00e9\""), "A\xC3\xA9");
    check_str(parse("\"\\ud83d\\ude00\""), "\xF0\x9F\x98\x80");
    check_str(parse("\"\\ud83d\""), "\xEF\xBF\xBD");

    json_value *v = parse("\"a\\u0000b\"");
    CHECK(v != nullptr && v->kind == JSON_STRING);
    if (v && v->kind == JSON_STRING) {
        CHECK_U64(v->u.str.len, 3);
        CHECK(memcmp(v->u.str.s, "a\0b", 3) == 0);
    }
}

static void test_string_span_boundaries(void)
{
    char doc[128], body[64];

    for (size_t n = 0; n <= 40; n++) {
        for (size_t i = 0; i < n; i++)
            body[i] = (char)('a' + (i % 26));
        body[n] = '\0';

        CHECK((size_t)snprintf(doc, sizeof(doc), "\"%s\"", body) < sizeof(doc));
        json_value *v = parse(doc);
        CHECK(v != nullptr && v->kind == JSON_STRING);
        if (v && v->kind == JSON_STRING)
            CHECK_MEM(v->u.str.s, v->u.str.len, body);

        for (size_t at = 0; at < n; at++) {
            char want[64];
            memcpy(want, body, n);
            want[at] = '\t';
            want[n]  = '\0';

            char esc[80];
            size_t w = 0;
            for (size_t i = 0; i < n; i++) {
                if (i == at) {
                    esc[w++] = '\\';
                    esc[w++] = 't';
                } else {
                    esc[w++] = body[i];
                }
            }
            esc[w] = '\0';
            CHECK((size_t)snprintf(doc, sizeof(doc), "\"%s\"", esc) < sizeof(doc));
            v = parse(doc);
            CHECK(v != nullptr && v->kind == JSON_STRING);
            if (v && v->kind == JSON_STRING)
                CHECK_MEM(v->u.str.s, v->u.str.len, want);
        }

        for (size_t at = 0; at < n; at++) {
            char raw[64];
            memcpy(raw, body, n);
            raw[at] = '\x01';
            CHECK((size_t)snprintf(doc, sizeof(doc), "\"%.*s\"", (int)n, raw) < sizeof(doc));
            CHECK(parse(doc) == nullptr);
        }

        CHECK((size_t)snprintf(doc, sizeof(doc), "\"%s", body) < sizeof(doc));
        CHECK(parse(doc) == nullptr);
    }

    check_str(parse("\"caf\xC3\xA9 au lait, twenty-eight bytes\""),
              "caf\xC3\xA9 au lait, twenty-eight bytes");

    check_str(parse("\"ends with a backslash\\\\\""), "ends with a backslash\\");
}

static void test_rejections(void)
{
    static const char *const BAD[] = {
        "",          "{",        "}",         "[",         "]",        "{\"a\"}",
        "{\"a\":}",  "{a:1}",    "[1,]",      "{\"a\":1,}", "01",      "-",
        ".5",        "1.",       "1e",        "tru",       "nul",     "\"unterminated",
        "\"\\q\"",   "{\"a\":1} trailing",   "[1 2]",      "\"raw\nnewline\"",
    };

    for (size_t i = 0; i < _Countof(BAD); i++)
        CHECK(parse(BAD[i]) == nullptr);
}

static void test_parse_object_only(void)
{
    arena_reset(&g_arena);
    CHECK(json_parse_object(&g_arena, "hello world", 11) == nullptr);
    CHECK(json_parse_object(&g_arena, "[1,2]", 5) == nullptr);
    CHECK(json_parse_object(&g_arena, "\"a\"", 3) == nullptr);
    CHECK(json_parse_object(&g_arena, "  {\"a\":1}", 9) != nullptr);
    CHECK(json_parse_object(&g_arena, "", 0) == nullptr);
}

static void test_depth_limit(void)
{
    buf b = BUF_INIT;
    for (int i = 0; i < 200; i++)
        MUST_OK(buf_putc(&b, '['));
    for (int i = 0; i < 200; i++)
        MUST_OK(buf_putc(&b, ']'));

    arena_reset(&g_arena);
    CHECK(json_parse(&g_arena, b.p, b.len) == nullptr);
    buf_free(&b);
}

static void test_writer(void)
{
    buf b = BUF_INIT;

    CHECK(json_write(&b, parse("{\"a\":1,\"b\":[true,null],\"c\":\"x\"}")) == 0);
    CHECK_MEM(b.p, b.len, "{\"a\":1,\"b\":[true,null],\"c\":\"x\"}");

    buf_reset(&b);
    CHECK(json_write(&b, parse("{\"t\":1755763200123456789}")) == 0);
    CHECK_MEM(b.p, b.len, "{\"t\":1755763200123456789}");

    buf_reset(&b);
    CHECK(json_write_string(&b, "quote\"and\nnewline", 17) == 0);
    CHECK_MEM(b.p, b.len, "\"quote\\\"and\\nnewline\"");

    buf_free(&b);
}

static bool scan_agrees(const char *text, size_t len)
{
    arena_reset(&g_arena);
    const json_value *obj = json_parse_object(&g_arena, text, len);
    json_scan         sc;
    if (!json_scan_begin(&sc, &g_arena, text, len))
        return obj == nullptr;
    const json_member *m = obj ? obj->u.obj.first : nullptr;
    for (;;) {
        const char *key;
        size_t      key_len;
        json_scalar v;
        int         rc = json_scan_next(&sc, &key, &key_len, &v);
        if (rc < 0)
            return obj == nullptr;
        if (rc == 0)
            return obj != nullptr && m == nullptr;
        if (!obj)
            continue;
        if (!m || m->key_len != key_len || memcmp(m->key, key, key_len) != 0 ||
            m->value->kind != v.kind)
            return false;
        if (v.kind == JSON_STRING &&
            (m->value->u.str.len != v.len || memcmp(m->value->u.str.s, v.s, v.len) != 0))
            return false;
        if (v.kind == JSON_NUMBER &&
            (m->value->u.num.raw_len != v.len || memcmp(m->value->u.num.raw, v.s, v.len) != 0 ||
             m->value->u.num.is_int != v.is_int || (v.is_int && m->value->u.num.i != v.i)))
            return false;
        m = m->next;
    }
}

static void test_scan_windows_and_pad(void)
{
    char text[256];
    for (unsigned len = 0; len <= 40; len++) {
        char run[48];
        memset(run, 'x', len);
        run[len] = '\0';
        size_t n = (size_t)snprintf(text, sizeof(text), "{\"a\":\"%s\"}", run);
        CHECK(scan_agrees(text, n));
        n = (size_t)snprintf(text, sizeof(text), "{\"%s\":1}", run);
        CHECK(scan_agrees(text, n));
        n = (size_t)snprintf(text, sizeof(text), "{\"a\":\"%s", run);
        CHECK(scan_agrees(text, n));
        n = (size_t)snprintf(text, sizeof(text), "{\"a\":\"%s\\\"\"}", run);
        CHECK(scan_agrees(text, n));
        n = (size_t)snprintf(text, sizeof(text), "{\"a\":\"%s\\", run);
        CHECK(scan_agrees(text, n));
        n = (size_t)snprintf(text, sizeof(text), "{\"a\":\"%s\"} ", run);
        CHECK(scan_agrees(text, n));
        n = (size_t)snprintf(text, sizeof(text), "{\"a\":\"%s\"}x", run);
        CHECK(scan_agrees(text, n));
        n = (size_t)snprintf(text, sizeof(text), "{\"a\":%u%s}", len, len % 2 ? ".5" : "");
        CHECK(scan_agrees(text, n));
        if (len) {
            n = (size_t)snprintf(text, sizeof(text), "{\"a\":\"%s\"}", run);
            text[6 + len / 2] = '\t';
            CHECK(scan_agrees(text, n));
            text[6 + len / 2] = '\0';
            CHECK(scan_agrees(text, n));
        }
    }
    static const char *const SHORT[] = {
        "{}", "{ }", "{\"\":1}", "{\"a\":1", "{\"a\"", "{\"a\":", "{\"a\":t", "{\"a\":tru",
        "{\"a\":true}", "{\"a\":nul}", "{\"a\":-}", "{\"a\":01}", "{\"a\":[1]}", "{\"a\":1,}",
    };
    for (size_t i = 0; i < _Countof(SHORT); i++)
        CHECK(scan_agrees(SHORT[i], strlen(SHORT[i])));
}

// Use an explicit length so the invalid cases include embedded NULs.
static void check_escaped_member(const char *doc, size_t len, const char *want, size_t n)
{
    arena_reset(&g_arena);
    const json_value *obj = json_parse_object(&g_arena, doc, len);
    CHECK((obj != nullptr) == (want != nullptr));
    if (want && obj) {
        const json_value *v = json_object_get(obj, "a");
        CHECK(v && v->kind == JSON_STRING && v->u.str.len == n && !memcmp(v->u.str.s, want, n));
    }

    json_key_prefix prefix;
    CHECK(json_key_prefix_init(&prefix, "a", 1, true));
    for (unsigned cached = 0; cached < 2; cached++) {
        arena_reset(&g_arena);
        json_scan sc;
        json_scan_member members[2];
        uint32_t count, matched;
        CHECK(json_scan_begin(&sc, &g_arena, doc, len));
        int rc = cached ? json_scan_prefixed(&sc, members, 2, &count, &prefix, 1, &matched)
                        : json_scan_batch(&sc, members, 2, &count);
        if (!want) {
            CHECK(rc < 0);
            continue;
        }
        CHECK(rc == 0 && count == 1 && (!cached || matched == 1));
        if (rc == 0 && count == 1) {
            const json_scalar *v = &members[0].val;
            CHECK(v->kind == JSON_STRING && v->len == n && !memcmp(v->s, want, n));
        }
    }
}

static void test_escaped_runs(void)
{
    char doc[512], want[512];
    memcpy(doc, "{\"a\":\"", 6);
    // Test every possible byte after a backslash in both short and long
    // messages. A Unicode escape consumes the four digits that follow it.
    static const char codes[] = "\"\\/bfnrtu";
    static const char decoded[] = "\"\\/\b\f\n\r\tA";
    for (size_t pad = 0; pad <= 192; pad += 192) {
        memset(doc + 6, 'z', pad);
        memset(want, 'z', pad);
        memcpy(doc + 6 + pad, "\\?0041\"}", 8);
        for (unsigned c = 0; c <= 255; c++) {
            doc[7 + pad] = (char)c;
            const char *at = memchr(codes, (int)c, sizeof(codes) - 1);
            if (at) {
                want[pad] = decoded[at - codes];
                memcpy(want + pad + 1, "0041", 4);
            }
            check_escaped_member(doc, 14 + pad, at ? want : nullptr, pad + (c == 'u' ? 1 : 5));
        }
    }
    // Move the first escape, a surrogate pair and a control byte across
    // every alignment in the input and the shorter, decoded destination.
    static const char pair[] = "\\ud83d\\ude00\\u0000\\t";
    for (size_t i = 0; i <= 192; i++) {
        size_t run = 15 + i % 65;
        memset(doc + 6, 'x', i);
        memcpy(doc + 6 + i, "\\n", 2);
        memset(doc + 8 + i, 'y', run);
        memcpy(doc + 8 + i + run, pair, sizeof(pair) - 1);
        size_t end = 8 + i + run + sizeof(pair) - 1;
        memcpy(doc + end, "\"}", 2);
        memset(want, 'x', i);
        want[i] = '\n';
        memset(want + i + 1, 'y', run);
        memcpy(want + i + 1 + run, "\xf0\x9f\x98\x80\0\t", 6);
        check_escaped_member(doc, end + 2, want, i + 7 + run);
        check_escaped_member(doc, end - 1, nullptr, 0);
        doc[8 + i + run / 2] = (char)(i % 32);
        check_escaped_member(doc, end + 2, nullptr, 0);
    }
}

static void test_unicode_escape_digits(void)
{
    static const char digits[] = "0123456789abcdefABCDEF";
    char doc[] = "{\"a\":\"\\u0000\"}";
    for (unsigned pos = 0; pos < 4; pos++) {
        for (unsigned c = 0; c <= 255; c++) {
            doc[8 + pos] = (char)c;
            bool valid = memchr(digits, (int)c, sizeof(digits) - 1) != nullptr;
            arena_reset(&g_arena);
            CHECK((json_parse_object(&g_arena, doc, sizeof(doc) - 1) != nullptr) == valid);
            CHECK(scan_agrees(doc, sizeof(doc) - 1));
            if (!valid)
                check_escaped_member(doc, sizeof(doc) - 1, nullptr, 0);
        }
        doc[8 + pos] = '0';
    }

    check_str(parse("\"\\uAaFf\""), "\xea\xab\xbf");
    check_str(parse("\"\\uD800\\u0041\""), "\xef\xbf\xbd" "A");
    check_str(parse("\"\\uD800\\uD83D\\uDE00\""), "\xef\xbf\xbd\xf0\x9f\x98\x80");
    check_str(parse("\"\\uDFFF\\uDC00\""), "\xef\xbf\xbd\xef\xbf\xbd");
    CHECK(parse("\"\\uD800\\uDC0X\"") == nullptr);
    CHECK(parse("\"\\uD800\\uDC0\"") == nullptr);
}

static void test_escaped_arena_space(void)
{
    // Cross both thresholds, room for the decoded value and room for
    // the whole encoded input. The first member must survive the second.
    static const char end[] = "\\ud83d\\ude00\\u0000\\n\",\"b\":\"ok\\t\"}";
    char doc[2048], want[512];
    memcpy(doc, "{\"a\":\"", 6);
    for (size_t n = 0; n <= 300; n += 5) {
        for (size_t i = 0; i < n; i++)
            memcpy(doc + 6 + i * 6, "\\u0061", 6);
        size_t at = 6 + 6 * n;
        memcpy(doc + at, end, sizeof(end));
        size_t len = at + sizeof(end) - 1;
        memset(want, 'a', n);
        memcpy(want + n, "\xf0\x9f\x98\x80\0\n", 7);
        for (size_t room = 0; room <= 512; room += 16) {
            arena a;
            arena_init(&a, 512);
            CHECK(arena_alloc(&a, 1));
            arena_reset(&a);
            if (room != 512)
                CHECK(arena_alloc(&a, 512 - room));
            arena_mark before = arena_save(&a);
            size_t bytes = arena_bytes(&a);

            json_scan sc;
            json_scan_member members[3];
            uint32_t count;
            doc[at + 19] = 'q'; // Bad escape after the surrogate pair and NUL.
            CHECK(json_scan_begin(&sc, &a, doc, len));
            CHECK(json_scan_batch(&sc, members, 3, &count) < 0);
            CHECK(arena_bytes(&a) == bytes && arena_save(&a).used == before.used);
            doc[at + 19] = 'n';
            CHECK(json_scan_begin(&sc, &a, doc, len));
            int rc = json_scan_batch(&sc, members, 3, &count);
            CHECK(rc == 0 && count == 2);
            if (!rc && count == 2) {
                CHECK(members[0].val.len == n + 6 && !memcmp(members[0].val.s, want, n + 7));
                CHECK(members[1].val.len == 3 && !memcmp(members[1].val.s, "ok\t", 4));
            }
            if (room >= n + 7 + 16)
                CHECK(arena_bytes(&a) == bytes);
            arena_free(&a);
        }
    }
}

static void test_scan_batch_boundaries(void)
{
    char   text[2048];
    size_t n = 0;
    text[n++] = '{';
    for (int i = 0; i < 70; i++)
        n += (size_t)snprintf(text + n, sizeof(text) - n, "%s\"k%d\":%s", i ? "," : "", i,
                              i % 3 == 0 ? "\"v\"" : i % 3 == 1 ? "12" : "null");
    text[n++] = '}';

    static const uint32_t SIZES[] = { 1, 7, 32 };
    for (size_t s = 0; s < _Countof(SIZES); s++) {
        json_scan        sc;
        json_scan_member got[32];
        uint32_t         seen = 0, count;
        int              rc;
        arena_reset(&g_arena);
        CHECK(json_scan_begin(&sc, &g_arena, text, n));
        do {
            rc = json_scan_batch(&sc, got, SIZES[s], &count);
            CHECK(rc >= 0);
            CHECK(count <= SIZES[s]);
            for (uint32_t i = 0; i < count; i++) {
                char want[8];
                int  wn = snprintf(want, sizeof(want), "k%u", seen + i);
                CHECK_MEM(got[i].key, got[i].key_len, want);
                CHECK(got[i].val.kind == ((seen + i) % 3 == 0   ? JSON_STRING
                                          : (seen + i) % 3 == 1 ? JSON_NUMBER
                                                                : JSON_NULL));
                (void)wn;
            }
            seen += count;
        } while (rc > 0);
        CHECK_U64(seen, 70);
        CHECK(rc == 0);
        CHECK(json_scan_batch(&sc, got, 1, &count) == -1 && count == 0);
    }

    json_scan        sc;
    json_scan_member got[8];
    uint32_t         count;
    const char      *bad = "{\"a\":1,\"b\":\"x\",\"c\":tru}";
    CHECK(json_scan_begin(&sc, &g_arena, bad, strlen(bad)));
    CHECK(json_scan_batch(&sc, got, 8, &count) == -1);
    CHECK_U64(count, 2);

    const char *empty = "{}";
    CHECK(json_scan_begin(&sc, &g_arena, empty, 2));
    CHECK(json_scan_batch(&sc, got, 8, &count) == 0);
    CHECK_U64(count, 0);

    const char *trailing = "{\"a\":1} x";
    CHECK(json_scan_begin(&sc, &g_arena, trailing, strlen(trailing)));
    CHECK(json_scan_batch(&sc, got, 8, &count) == -1);
    CHECK_U64(count, 1);
}

// Try a learned layout on the same bytes as the general scanner. Compare
// the usable members even when a later value is truncated or malformed.
static void check_prefixed(const char *text, size_t len, const json_key_prefix *prefixes,
                           uint32_t expected, uint32_t capacity)
{
    arena_reset(&g_arena);
    json_scan plain, fast;
    CHECK(json_scan_begin(&plain, &g_arena, text, len));
    CHECK(json_scan_begin(&fast, &g_arena, text, len));
    int rc;
    do {
        json_scan_member a[5], b[5];
        uint32_t na, nb, matched;
        bool first = fast.first;
        rc = json_scan_batch(&plain, a, capacity, &na);
        int got = json_scan_prefixed(&fast, b, capacity, &nb, prefixes, expected, &matched);
        if (got != rc || na != nb || nb > capacity) {
            test_failf(__FILE__, __LINE__, "prefix scan of %.*s returned %d/%u, expected %d/%u",
                       (int)len, text, got, nb, rc, na);
            return;
        }
        CHECK(matched <= nb && matched <= expected);
        if (!first || expected >= capacity)
            CHECK_U64(matched, 0);
        CHECK(plain.open == fast.open);
        for (uint32_t i = 0; i < na; i++) {
            const json_scalar *x = &a[i].val, *y = &b[i].val;
            CHECK(a[i].key_len == b[i].key_len && !memcmp(a[i].key, b[i].key, a[i].key_len));
            CHECK(x->kind == y->kind && x->b == y->b && x->is_int == y->is_int && x->i == y->i);
            CHECK(x->len == y->len && (!x->len || !memcmp(x->s, y->s, x->len)));
            if (x->nested && y->nested) {
                buf left = BUF_INIT, right = BUF_INIT;
                MUST_OK(json_write(&left, x->nested));
                MUST_OK(json_write(&right, y->nested));
                CHECK(left.len == right.len && !memcmp(left.p, right.p, left.len));
                buf_free(&left);
                buf_free(&right);
            } else
                CHECK(!x->nested && !y->nested);
        }
    } while (rc > 0);
}

static void test_prefix_scanner_boundaries(void)
{
    json_key_prefix keys[3];
    CHECK(!json_key_prefix_init(keys, "", 0, true));
    CHECK(!json_key_prefix_init(keys, "123456789012345678901234567890123", 33, true));
    CHECK(!json_key_prefix_init(keys, "a\0b", 3, true));
    CHECK(!json_key_prefix_init(keys, "a\"b", 3, true));
    CHECK(!json_key_prefix_init(keys, "a\\b", 3, true));
    CHECK(json_key_prefix_init(&keys[0], "ts", 2, true));
    CHECK(json_key_prefix_init(&keys[1], "message", 7, false));
    CHECK(json_key_prefix_init(&keys[2], "request_duration", 16, false));
    static const char *const INPUTS[] = {
        "{\"ts\":1755766800.123456789,\"message\":\"abc\\u0000\\n\\ud83d\\ude00\",\"request_duration\":-1e-2}",
        "{\"ts\":9223372036854775808,\"message\":null,\"request_duration\":false,\"more\":true}",
        "{\"ts\":0, \"message\": \"abc\",\"request_duration\": 1.0}",
        "{\"ts\":true,\"message\":{\"k\":[1,2]},\"request_duration\":[\"x\",{}]}",
        "{\"ts\":null,\"mess\\u0061ge\":\"ok\",\"request_duration\":1}",
        "{\"ts\":-9223372036854775808,\"message\":\"ok\",\"message\":\"again\"}",
        "{\"ts\":1,\"message\":\"bad\\ud800x\",\"request_duration\":0}",
        "{\"ts\":1,\"message\":\"x\",\"request_duration\":1e+}",
        "{\"ts\":1,\"message\":false,\"request_duration\":null}junk",
        "{\"ts\":1,\"message\":2,\"request_duration\":3,\"a\":4,\"b\":5,\"c\":6}",
    };
    for (size_t i = 0; i < _Countof(INPUTS); i++) {
        size_t n = strlen(INPUTS[i]);
        for (size_t len = 1; len <= n; len++)
            check_prefixed(INPUTS[i], len, keys, _Countof(keys), 5);
        for (uint32_t cap = 1; cap <= 5; cap++)
            for (uint32_t expected = 0; expected <= _Countof(keys); expected++)
                check_prefixed(INPUTS[i], n, keys, expected, cap);
    }
}

void suite_json(void)
{
    arena_init(&g_arena, 16 * 1024);

    test_run("json/scalars", test_scalars);
    test_run("json/lines", test_json_lines);
    test_run("json/frame-limit-includes-the-newline", test_json_frame_limit_includes_the_newline);
    test_run("json/large-integers", test_large_integers);
    test_run("json/integers-of-every-length", test_integers_of_every_length);
    test_run("json/objects-and-arrays", test_objects_and_arrays);
    test_run("json/string-escapes", test_string_escapes);
    test_run("json/string-span-boundaries", test_string_span_boundaries);
    test_run("json/rejections", test_rejections);
    test_run("json/object-only", test_parse_object_only);
    test_run("json/depth-limit", test_depth_limit);
    test_run("json/writer", test_writer);
    test_run("json/scan-windows-and-pad", test_scan_windows_and_pad);
    test_run("json/escaped-runs", test_escaped_runs);
    test_run("json/unicode-escape-digits", test_unicode_escape_digits);
    test_run("json/escaped-arena-space", test_escaped_arena_space);
    test_run("json/scan-batch-boundaries", test_scan_batch_boundaries);
    test_run("json/prefix-scanner-boundaries", test_prefix_scanner_boundaries);

    arena_free(&g_arena);
}
