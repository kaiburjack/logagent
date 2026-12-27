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

static int put_keys(json_key_sets *keys, bool skips_null, const char *const *text, size_t count)
{
    json_key_draft draft = { .skips_null = skips_null };
    for (size_t i = 0; i + 1 < count; i++) {
        const char *end = strrchr(text[i], '"'), *key = end;
        while (key[-1] != '"')
            key--;
        CHECK(json_draft_column(&draft, text[i], strlen(text[i]), (size_t)(key - text[i]),
                                (size_t)(end - key)));
    }
    CHECK(json_draft_end(&draft, text[count - 1], strlen(text[count - 1])));
    return json_keys_put(keys, &draft);
}

#define PUT_KEYS(keys, skips_null, ...) \
    put_keys(keys, skips_null, (const char *const[]){ __VA_ARGS__ }, \
             _Countof(((const char *const[]){ __VA_ARGS__ })))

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
    static json_key_sets keys;
    CHECK(PUT_KEYS(&keys, false, "{\"n\":", "}") == 0);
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
        json_scan_member members[JSON_KEY_COLUMNS + 1];
        uint32_t         count;
        json_known       known = { .search = true };
        snprintf(input, sizeof(input), "{\"n\":%s}", EDGE[i].text);
        CHECK(json_scan_begin(&sc, &g_arena, input, strlen(input)));
        CHECK(json_scan_known(&sc, members, _Countof(members), &count, &keys, &known) == 0);
        CHECK_U64(count, 1);
        CHECK_U64(known.matched, 1);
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
            json_scan_member members[JSON_KEY_COLUMNS + 1];
            uint32_t count;
            json_known known = { .search = true };
            CHECK(json_scan_begin(&sc, &g_arena, input, strlen(input)));
            int rc = cached ? json_scan_known(&sc, members, _Countof(members), &count, &keys, &known)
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

static bool scan_of_copy_agrees(const char *text, size_t len)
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

static bool scan_agrees(const char *text, size_t len)
{
    char *copy = malloc(len ? len : 1);
    CHECK(copy != nullptr);
    if (!copy)
        return false;
    memcpy(copy, text, len);
    bool agrees = scan_of_copy_agrees(copy, len);
    free(copy);
    return agrees;
}

static void test_scan_blocks_and_ends(void)
{
    char text[512];
    for (unsigned len = 0; len <= 200; len++) {
        char run[208];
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
        n = (size_t)snprintf(text, sizeof(text), "{\"%s\":\"\",\"b\":\"\\\\\",\"c\":\"%.7s\"}", run,
                             run);
        CHECK(scan_agrees(text, n));
        for (size_t cut = n - 24; cut < n; cut++)
            CHECK(scan_agrees(text, cut));
        n = (size_t)snprintf(text, sizeof(text), "{\"a\":1%0*u,\"b\":\"c\",\"d\":\"%.9s\"}",
                             (int)len + 1, 0u, run);
        CHECK(scan_agrees(text, n));
        n = (size_t)snprintf(text, sizeof(text), "{\"a\":[ \"%s\"],\"b\":\"c\",\"d\":\"%.9s\"}",
                             run, run);
        CHECK(scan_agrees(text, n));
        if (len) {
            static const char ODD[] = { '\0', '\t', '\x1f', ' ', '\x7f' };
            n = (size_t)snprintf(text, sizeof(text), "{\"a\":\"%s\"}", run);
            for (size_t i = 0; i < _Countof(ODD); i++) {
                text[6 + len / 2] = ODD[i];
                CHECK(scan_agrees(text, n));
            }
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

    static json_key_sets keys;
    if (!keys.count)
        CHECK(PUT_KEYS(&keys, false, "{\"a\":", "}") == 0);
    for (unsigned cached = 0; cached < 2; cached++) {
        arena_reset(&g_arena);
        json_scan sc;
        json_scan_member members[JSON_KEY_COLUMNS + 1];
        uint32_t count;
        json_known known = { .search = true };
        CHECK(json_scan_begin(&sc, &g_arena, doc, len));
        int rc = cached ? json_scan_known(&sc, members, _Countof(members), &count, &keys, &known)
                        : json_scan_batch(&sc, members, 2, &count);
        if (!want) {
            CHECK(rc < 0);
            continue;
        }
        CHECK(rc == 0 && count == 1 && (!cached || known.matched == 1));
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

static uint32_t without_nulls(json_scan_member *m, uint32_t n)
{
    uint32_t kept = 0;
    for (uint32_t i = 0; i < n; i++)
        if (m[i].val.kind != JSON_NULL)
            m[kept++] = m[i];
    return kept;
}

static bool same_value(const json_scalar *x, const json_scalar *y)
{
    if (x->kind != y->kind || x->b != y->b || x->is_int != y->is_int || x->i != y->i ||
        x->len != y->len || (x->len && memcmp(x->s, y->s, x->len)) || !x->nested != !y->nested)
        return false;
    if (!x->nested)
        return true;
    buf left = BUF_INIT, right = BUF_INIT;
    MUST_OK(json_write(&left, x->nested));
    MUST_OK(json_write(&right, y->nested));
    bool same = left.len == right.len && !memcmp(left.p, right.p, left.len);
    buf_free(&left);
    buf_free(&right);
    return same;
}

static int scan_all_members(json_scan *sc, json_scan_member *out, uint32_t cap, uint32_t step,
                            uint32_t n, int rc)
{
    while (rc > 0 && n + step <= cap) {
        uint32_t more;
        rc = json_scan_batch(sc, out + n, step, &more);
        n += more;
    }
    out[n].key = nullptr;
    return rc;
}

static uint32_t member_count(const json_scan_member *m)
{
    uint32_t n = 0;
    while (m[n].key)
        n++;
    return n;
}

static bool check_scan(const char *text, size_t len, const json_key_sets *keys, uint8_t slot,
                       bool nulls, bool search, uint32_t capacity)
{
    arena_reset(&g_arena);
    static json_scan_member a[513], b[513];
    json_scan               plain, fast;
    uint32_t                n = 0;
    CHECK(json_scan_begin(&plain, &g_arena, text, len));
    CHECK(json_scan_begin(&fast, &g_arena, text, len));
    int rc    = scan_all_members(&plain, a, 512, 64, 0, 1);
    json_known known = { .slot = slot, .nulls = nulls, .search = search };
    int got   = json_scan_known(&fast, b, capacity, &n, keys, &known);
    CHECK(search || known.slot == slot);
    slot      = known.slot;
    uint32_t matched = known.matched;
    bool same = got == 0 && matched && matched == n && n == keys->set[slot].count;
    CHECK(matched <= n && n <= capacity);
    if (capacity <= JSON_KEY_COLUMNS)
        CHECK_U64(matched, 0);
    if (same) {
        const char *column = keys->text + keys->set[slot].at;
        for (uint32_t i = 0; i < n; i++, column = json_column_next(column)) {
            size_t      key_len;
            const char *key = json_column_key(column, &key_len);
            CHECK(b[i].key_len == key_len && !memcmp(b[i].key, key, key_len));
        }
    }
    got         = scan_all_members(&fast, b, 512, 64, n, got);
    uint32_t na = member_count(a), nb = member_count(b);
    if (!nulls) {
        na = without_nulls(a, na);
        nb = without_nulls(b, nb);
    }
    bool equal = rc == got && na == nb && plain.open == fast.open;
    for (uint32_t i = 0; equal && i < na; i++)
        equal = a[i].key_len == b[i].key_len && !memcmp(a[i].key, b[i].key, a[i].key_len) &&
                same_value(&a[i].val, &b[i].val);
    if (!equal)
        test_failf(__FILE__, __LINE__, "scan from set %u of %.*s returned %d/%u, expected %d/%u",
                   slot, (int)len, text, got, nb, rc, na);
    return same;
}

static bool check_known(const char *text, size_t len, const json_key_sets *keys, uint8_t slot,
                        bool nulls, uint32_t capacity)
{
    bool start = check_scan(text, len, keys, slot, nulls, false, capacity);
    bool any   = check_scan(text, len, keys, slot, nulls, true, capacity);
    CHECK(any || !start);
    return any;
}

typedef enum { NESTED_REFUSED, NESTED_TREE, NESTED_COPY, NESTED_SPAN } nested_form;

static nested_form scan_nested(const char *text, size_t len, bool as_text, buf *out)
{
    buf_reset(out);
    json_scan sc;
    if (!json_scan_begin(&sc, &g_arena, text, len))
        return NESTED_REFUSED;
    sc.nested_as_text = as_text;
    json_scan_member m[2];
    uint32_t         n;
    if (json_scan_batch(&sc, m, _Countof(m), &n) != 0)
        return NESTED_REFUSED;
    const json_scalar *v = &m[0].val;
    CHECK_U64(n, 1);
    CHECK((v->s != nullptr) != (v->nested != nullptr));
    CHECK(v->kind == JSON_OBJECT || v->kind == JSON_ARRAY);
    if (v->s)
        MUST_OK(buf_append(out, v->s, v->len));
    else
        MUST_OK(json_write(out, v->nested));
    CHECK(out->p[0] == (v->kind == JSON_OBJECT ? '{' : '['));
    if (!v->s)
        return NESTED_TREE;
    bool inside = (uintptr_t)v->s - (uintptr_t)text < len;
    CHECK(!inside || v->s + v->len < text + len);
    return inside ? NESTED_SPAN : NESTED_COPY;
}

static void check_nested(const char *text, size_t len, nested_form want)
{
    buf tree = BUF_INIT, direct = BUF_INIT;
    arena_reset(&g_arena);
    CHECK(arena_alloc(&g_arena, 1) != nullptr);
    CHECK(scan_nested(text, len, false, &tree) == (want ? NESTED_TREE : NESTED_REFUSED));
    nested_form got = scan_nested(text, len, true, &direct);
    if (got != want || direct.len != tree.len || (tree.len && memcmp(direct.p, tree.p, tree.len)))
        test_failf(__FILE__, __LINE__, "%.*s has form %d, expected %d: %.*s instead of %.*s",
                   (int)len, text, got, want, (int)direct.len, direct.len ? direct.p : "",
                   (int)tree.len, tree.len ? tree.p : "");
    buf_free(&tree);
    buf_free(&direct);
}

static void test_nested_values_in_written_form(void)
{
    static const struct {
        const char *value;
        nested_form form;
    } CASES[] = {
        { "{}", NESTED_SPAN },
        { "[]", NESTED_SPAN },
        { "[{},[],{\"a\":{}}]", NESTED_SPAN },
        { "[{\"a\":1},{\"b\":2}]", NESTED_SPAN },
        { "{\"a\":[1,2],\"b\":3}", NESTED_SPAN },
        { "{\"file\":\"main.go\",\"line\":\"7\",\"function\":\"main.handle\"}", NESTED_SPAN },
        { "[0,-1,1.5,-2e10,3E-2,123456789012345678901234567890,true,false,null,\"\"]", NESTED_SPAN },
        { "{\"a\":[1,{\"b\":[true,{\"c\":\"0123456789abcdef0123456789\"}]}],\"a\":2}", NESTED_SPAN },
        { "{\"gr\xc3\xbc\xc3\x9f\x65\":\"\xe6\x97\xa5\xf0\x9f\x98\x80\"}", NESTED_SPAN },
        { "{\"del\":\"\x7f\"}", NESTED_SPAN },
        { "{\"a\": 1}", NESTED_COPY },
        { "[1, 2]", NESTED_COPY },
        { "[ ]", NESTED_COPY },
        { "{\"a\":1\t}", NESTED_COPY },
        { "{\"a\\u0062\":1}", NESTED_COPY },
        { "[\"a\\\"b\"]", NESTED_SPAN },
        { "{\"a\":\"line\\nnext\"}", NESTED_SPAN },
        { "{\"\\\"\\\\\\b\\f\\n\\r\\t\":\"\\\\\"}", NESTED_SPAN },
        { "{\"stack\":\"Error: no\\n    at main (/app/index.js:1:2)\\n    at run\\n\"}", NESTED_SPAN },
        { "{\"etag\":\"W/\\\"0123456789\\\"\",\"ua\":\"\\\"Chromium\\\";v=\\\"99\\\"\"}", NESTED_SPAN },
        { "[\"\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\"]", NESTED_SPAN },
        { "[\"a\\/b\"]", NESTED_COPY },
        { "[\"\\u001b[0m\"]", NESTED_COPY },
        { "[\"\\n\\u00e9\"]", NESTED_COPY },
        { "[\"\\x\"]", NESTED_REFUSED },
        { "[\"\\\"]", NESTED_REFUSED },
        { "[\"\xc3\\n\"]", NESTED_TREE },
        { "[\"\xff\"]", NESTED_TREE },
        { "{\"cut\xc3\":1}", NESTED_TREE },
        { "[1,]", NESTED_REFUSED },
        { "[,1]", NESTED_REFUSED },
        { "{\"a\":1,}", NESTED_REFUSED },
        { "{\"a\"}", NESTED_REFUSED },
        { "{\"a\",1}", NESTED_REFUSED },
        { "{1:2}", NESTED_REFUSED },
        { "[1:2]", NESTED_REFUSED },
        { "[1}", NESTED_REFUSED },
        { "{\"a\":1]", NESTED_REFUSED },
        { "[01]", NESTED_REFUSED },
        { "[1.]", NESTED_REFUSED },
        { "[1e]", NESTED_REFUSED },
        { "[-]", NESTED_REFUSED },
        { "[tru]", NESTED_REFUSED },
        { "[nulll]", NESTED_REFUSED },
        { "[\"a\x01\"]", NESTED_REFUSED },
        { "{ \"a\" : [ 1 , { } , [\t] , \"b c\" ] , \"d\" : null }", NESTED_COPY },
        { "{\"a\":1,\n \"b\":{\r\"c\":-1.5e+3}}", NESTED_COPY },
        { "{\"method\": \"GET\", \"path\": \"/a/b\", \"tls\": true, \"via\": [\"x\", \"y\"]}", NESTED_COPY },
        { "{\"\\u0041\\/\":\"\\\"\\u0022\\\\\\u005c\\u000a\\u0000\\u007f\"}", NESTED_COPY },
        { "[\"\\ud83d\\ude00\",\"\\ud83d\",\"\\ude00\",\"\\ud83d\\u0041\",\"\\ud83d\\ud83d\\ude00\"]", NESTED_COPY },
        { "[\"\\u00e9\\u20ac\", \"0123456789abcdef\\/0123456789abcdef\\n\"]", NESTED_COPY },
        { "[ \"\xe6\x97\xa5\"]", NESTED_COPY },
        { "{\"a\": \"a plain text of more than sixteen bytes\"}", NESTED_COPY },
        { "[ \"0123456789abcde\\\"\",\"0123456789abcde\\u0041\"]", NESTED_COPY },
        { "[ \"\xe6\x97\"]", NESTED_TREE },
        { "[\"\\u00e9\xff\"]", NESTED_TREE },
        { "[\"\\ud83d\\ude0\"]", NESTED_REFUSED },
        { "[\"\\u12g4\"]", NESTED_REFUSED },
        { "[\"\\/\x01\"]", NESTED_REFUSED },
        { "[ \"a\"b ]", NESTED_REFUSED },
        { "{ \"a\" 1 }", NESTED_REFUSED },
        { "{ \"a\" : }", NESTED_REFUSED },
        { "{ \"a\" : 1 , }", NESTED_REFUSED },
        { "{ 1 : 1 }", NESTED_REFUSED },
        { "[ 1 2 ]", NESTED_REFUSED },
        { "[1 :2]", NESTED_REFUSED },
        { "{\"a\": 1;\"b\": 2}", NESTED_REFUSED },
        { "[ 1 , ]", NESTED_REFUSED },
        { "[ 1 }", NESTED_REFUSED },
        { "[ tru ]", NESTED_REFUSED },
        { "[ 1. ]", NESTED_REFUSED },
        { "[ \v1 ]", NESTED_REFUSED },
        { "{\r\"a\":1}", NESTED_COPY },
        { "{\"a\":1\r}", NESTED_COPY },
        { "[1,\n2]", NESTED_COPY },
        { "{a\":1}", NESTED_REFUSED },
        { "{ a\":1}", NESTED_REFUSED },
        { "{ \"b\":1,a\":1}", NESTED_REFUSED },
        { "[\"a\x01n\"]", NESTED_REFUSED },
        { "[ \"a\x01n\"]", NESTED_REFUSED },
        { "[ \"a\x01/\"]", NESTED_REFUSED },
        { "[\"a\nn\"]", NESTED_REFUSED },
    };
    char text[256];
    for (size_t i = 0; i < _Countof(CASES); i++) {
        size_t n = (size_t)snprintf(text, sizeof(text), "{\"k\":%s}", CASES[i].value);
        for (size_t len = 1; len < n; len++)
            check_nested(text, len, NESTED_REFUSED);
        check_nested(text, n, CASES[i].form);
        n = (size_t)snprintf(text, sizeof(text), "{ \"k\" : %s \t }", CASES[i].value);
        check_nested(text, n, CASES[i].form);
    }
    for (int depth = 1; depth <= JSON_MAX_DEPTH + 4; depth++) {
        for (int kind = 0; kind < 8; kind++) {
            bool filled = kind & 1, object = kind & 2, blank = kind & 4;
            buf  b      = BUF_INIT;
            MUST_OK(buf_puts(&b, "{\"k\":"));
            for (int i = 0; i < depth; i++) {
                MUST_OK(buf_puts(&b, i + 1 < depth && object ? "{\"k\":" : "["));
                if (blank)
                    MUST_OK(buf_putc(&b, ' '));
            }
            if (filled)
                MUST_OK(buf_putc(&b, '1'));
            for (int i = depth; i-- > 0;)
                MUST_OK(buf_putc(&b, i + 1 < depth && object ? '}' : ']'));
            MUST_OK(buf_putc(&b, '}'));
            check_nested(b.p, b.len, depth + filled > JSON_MAX_DEPTH ? NESTED_REFUSED
                                     : blank                         ? NESTED_COPY
                                                                     : NESTED_SPAN);
            buf_free(&b);
        }
    }
}

static void test_every_escape_in_a_nested_value(void)
{
    char text[96];
    for (unsigned c = 1; c < 256; c++) {
        size_t n = (size_t)snprintf(text, sizeof(text), "{\"k\":[\"ab\\%cd\"]}", (int)c);
        check_nested(text, n, c == '/' ? NESTED_COPY : c != 'u' && strchr("\"\\bfnrt", (int)c)
                                                     ? NESTED_SPAN : NESTED_REFUSED);
        n = (size_t)snprintf(text, sizeof(text), "{\"k\":[ \"ab\\%cd\"]}", (int)c);
        check_nested(text, n, c != 'u' && strchr("/\"\\bfnrt", (int)c) ? NESTED_COPY : NESTED_REFUSED);
    }
    for (unsigned c = 0; c <= 0xFFFF; c += c < 0x900 || c - 0xD7F0 < 0x830 ? 1 : 61) {
        size_t n = (size_t)snprintf(text, sizeof(text), "{\"k\":{\"a\\u%04x\":\"\\uD83D\\u%04X.\"}}", c, c);
        check_nested(text, n, NESTED_COPY);
    }
}

static void test_nested_values_side_by_side(void)
{
    static const char line[] = "{\"a\":{\"x\": 1},\"b\":[\"\\u0041\"],\"c\":\"d\\/e\",\"f\":{\"y\":2},\"g\":[ ]}";
    static const char *const WANT[] = { "{\"x\":1}", "[\"A\"]", "d/e", "{\"y\":2}", "[]" };
    json_scan        sc;
    json_scan_member m[8];
    uint32_t         n;
    arena_reset(&g_arena);
    CHECK(arena_alloc(&g_arena, 1) != nullptr);
    CHECK(json_scan_begin(&sc, &g_arena, line, sizeof(line) - 1));
    sc.nested_as_text = true;
    CHECK(json_scan_batch(&sc, m, _Countof(m), &n) == 0);
    CHECK_U64(n, _Countof(WANT));
    for (uint32_t i = 0; i < n; i++)
        CHECK_MEM(m[i].val.s, m[i].val.len, WANT[i]);
}

static void check_nested_then_string(const char *text, size_t len, const char *after)
{
    char *copy = malloc(len);
    CHECK(copy != nullptr);
    if (!copy)
        return;
    memcpy(copy, text, len);
    arena_reset(&g_arena);
    CHECK(arena_alloc(&g_arena, 1) != nullptr);
    const json_value *obj = json_parse_object(&g_arena, copy, len);
    CHECK((obj != nullptr) == (after != nullptr));
    json_scan        sc;
    json_scan_member m[3];
    uint32_t         n;
    CHECK(json_scan_begin(&sc, &g_arena, copy, len));
    sc.nested_as_text = true;
    int rc            = json_scan_batch(&sc, m, _Countof(m), &n);
    CHECK(rc == (after ? 0 : -1));
    if (obj && !rc) {
        buf want = BUF_INIT;
        MUST_OK(json_write(&want, json_object_get(obj, "k")));
        CHECK_U64(n, 2);
        CHECK_MEM(m[1].val.s, m[1].val.len, after);
        if (m[0].val.len != want.len || memcmp(m[0].val.s, want.p, want.len))
            test_failf(__FILE__, __LINE__, "%.*s became %.*s instead of %.*s", (int)len, text,
                       (int)m[0].val.len, m[0].val.s, (int)want.len, want.p);
        buf_free(&want);
    }
    free(copy);
}

static void test_nested_values_across_blocks(void)
{
    static const char *const AROUND[][2] = {
        { "[\"", "\",\"\\\\\"]" },
        { "[\"", "\", \"\\u0041\\\"\"]" },
        { "{\"", "\":{\"x\":\"\\n\\\"\"},\"y\":[]}" },
        { "{\"", "\":{\"x\":\"\\/\"},\"y\":[ ]}" },
        { "[\"\\\"", "\\\\\",-1.5e3,null]" },
    };
    static const size_t AFTER[] = { 0, 1, 40, 70 };
    char                text[512], run[208], after[80];
    for (size_t len = 0; len <= 200; len++) {
        memset(run, 'x', len);
        run[len] = '\0';
        for (size_t f = 0; f < _Countof(AROUND); f++) {
            for (size_t a = 0; a < _Countof(AFTER); a++) {
                memset(after, 'y', AFTER[a]);
                after[AFTER[a]] = '\0';
                size_t n = (size_t)snprintf(text, sizeof(text), "{\"k\":%s%s%s,\"b\":\"%s\"}",
                                            AROUND[f][0], run, AROUND[f][1], after);
                check_nested_then_string(text, n, after);
                check_nested_then_string(text, n - 1 - len % 12, nullptr);
            }
        }
    }
}

static void test_nested_value_without_room(void)
{
    static const char spaced[] = "{\"k\":{\"a\": [1, 2, 3], \"b\": \"\\u00e9\\/\"}}";
    buf         want = BUF_INIT, got = BUF_INIT;
    nested_form first = NESTED_COPY;
    arena_reset(&g_arena);
    CHECK(arena_alloc(&g_arena, 1) != nullptr);
    CHECK(scan_nested(spaced, sizeof(spaced) - 1, true, &want) == NESTED_COPY);
    CHECK_MEM(want.p, want.len, "{\"a\":[1,2,3],\"b\":\"\xc3\xa9/\"}");
    unsigned rounds = 0;
    for (; first == NESTED_COPY && rounds < 1u << 20; rounds++) {
        arena_mark mark = arena_save(&g_arena);
        first           = scan_nested(spaced, sizeof(spaced) - 1, true, &got);
        CHECK_MEM(got.p, got.len, "{\"a\":[1,2,3],\"b\":\"\xc3\xa9/\"}");
        arena_rewind(&g_arena, mark);
        CHECK(arena_alloc(&g_arena, 16) != nullptr);
    }
    CHECK(first == NESTED_TREE && rounds > 1);
    buf_free(&want);
    buf_free(&got);
}

static size_t scratch_for_unreadable(const char *text, const json_key_sets *keys, uint8_t slot,
                                     bool as_text)
{
    json_scan        sc;
    json_scan_member m[JSON_KEY_COLUMNS + 1];
    json_known       known = { .slot = slot, .search = true };
    uint32_t         n;
    arena_reset(&g_arena);
    CHECK(arena_alloc(&g_arena, 1) != nullptr);
    size_t before = arena_save(&g_arena).used;
    CHECK(json_scan_begin(&sc, &g_arena, text, strlen(text)));
    sc.nested_as_text = as_text;
    int rc = keys ? json_scan_known(&sc, m, _Countof(m), &n, keys, &known)
                  : json_scan_batch(&sc, m, _Countof(m), &n);
    CHECK(rc < 0 && !sc.open);
    CHECK_U64(n, 1);
    return arena_save(&g_arena).used - before;
}

static void test_unreadable_nested_value_is_read_once(void)
{
    static const char *const VALUES[] = {
        "{\"loss\":NaN,\"step\":3}}",
        "{\"loss\": NaN, \"step\": 3}}",
        "{\"a\":{\"b\":[1,2,3",
        "{\"a\": {\"b\": [1, 2, 3",
        "[\"cut",
        "[\"a\\n\",\"cut",
        "[\"a\\/\",\"cut",
        "[\"a\\",
        "[{\"a\":1.}]}",
        "[{\"a\":-}]}",
        "[{\"a\":tru}]}",
        "[{\"a\"}]}",
        "[{\"a\x01\":1}]}",
        "[1,]}",
        "[1}",
        "{\"a\":1,}}",
        "[",
        "[1",
        "{\"a\"",
        "{\"a\":",
    };
    static json_key_sets keys;
    int                  other = PUT_KEYS(&keys, false, "{\"other\":", ",\"v\":", "}");
    int                  same  = PUT_KEYS(&keys, false, "{\"a b\":", ",\"v\":", "}");
    CHECK(other >= 0 && same >= 0 && other != same);
    char text[128];
    for (size_t i = 0; i < _Countof(VALUES); i++) {
        snprintf(text, sizeof(text), "{\"a b\":\"c d e\",\"v\":%s", VALUES[i]);
        for (int as_text = 0; as_text < 2; as_text++) {
            size_t once = scratch_for_unreadable(text, nullptr, 0, as_text);
            CHECK((once == 0) == as_text);
            CHECK_U64(scratch_for_unreadable(text, &keys, (uint8_t)same, as_text), once);
            CHECK_U64(scratch_for_unreadable(text, &keys, (uint8_t)other, as_text), once);
        }
    }
}

static void test_known_key_limits(void)
{
    static json_key_sets keys;
    json_key_draft       draft = { 0 };
    char                 wide[300];
    memset(wide, 'k', sizeof(wide));
    CHECK(!json_draft_end(&draft, "}", 1));
    CHECK(!json_draft_column(&draft, "\"\":", 3, 1, 0));
    CHECK(!json_draft_column(&draft, wide, 256, 2, 1));
    CHECK(!json_draft_column(&draft, wide, 8, 2, 9));
    CHECK(json_draft_column(&draft, ",\"\":", 4, 2, 0));
    CHECK(json_draft_column(&draft, wide, 255, 2, 250));
    CHECK_U64(draft.count, 2);
    for (unsigned i = 2; i < JSON_KEY_COLUMNS; i++)
        CHECK(json_draft_column(&draft, ",\"ab\":", 6, 2, 2));
    CHECK(!json_draft_column(&draft, ",\"ab\":", 6, 2, 2));
    CHECK(!json_draft_end(&draft, wide, 256));
    CHECK(json_draft_end(&draft, "}", 1));

    draft = (json_key_draft){ 0 };
    while (json_draft_column(&draft, wide, 255, 2, 250))
        ;
    CHECK_U64(draft.count, JSON_KEY_SET_TEXT / (255 + JSON_COLUMN_HEAD));
    CHECK(json_draft_end(&draft, wide, sizeof(draft.text) - draft.bytes >= 258 ? 255 : 1));

    unsigned held = 0;
    for (;; held++) {
        json_key_draft next = { 0 };
        wide[0] = (char)('a' + held);
        for (unsigned i = 0; i < 5; i++)
            CHECK(json_draft_column(&next, wide, 255, 2, 250));
        CHECK(json_draft_end(&next, "}", 1));
        int slot = json_keys_put(&keys, &next);
        if (slot < 0)
            break;
        CHECK_U64(slot, held);
    }
    CHECK_U64(held, JSON_KEY_TEXT / (5 * (255 + JSON_COLUMN_HEAD) + 1 + JSON_COLUMN_HEAD));
    size_t left = JSON_KEY_TEXT - keys.used;
    CHECK(left > 520 && left < 700);
    for (size_t more = sizeof(uint64_t) + 1; more-- > 0;) {
        json_key_draft next = { 0 };
        for (unsigned i = 0; i < 2; i++)
            CHECK(json_draft_column(&next, wide, 255, 2, 250));
        CHECK(json_draft_end(&next, wide, left + more - next.bytes - JSON_COLUMN_HEAD));
        CHECK_U64(next.bytes, left + more);
        CHECK((json_keys_put(&keys, &next) < 0) == (more != 0));
    }
    CHECK_U64(keys.used, JSON_KEY_TEXT);
    json_keys_drop(&keys, 3);
    CHECK_U64(PUT_KEYS(&keys, false, "{\"a\":", "}"), 3);
}

static size_t sorted_as(char c)
{
    static const char LAST[] = "n \r\n\t";
    const char       *found  = strchr(LAST, c);
    return found ? 256 + (size_t)(found - LAST) : (unsigned char)c;
}

static void check_key_sets(const json_key_sets *keys, const char text[][128], const size_t *bytes)
{
    unsigned count = 0;
    size_t   used  = 0;
    for (unsigned i = 0; i < JSON_KEY_SETS; i++) {
        const json_key_set *set = &keys->set[i];
        CHECK(!set->count == !bytes[i] && set->bytes == bytes[i]);
        if (!bytes[i])
            continue;
        count++;
        used += bytes[i];
        CHECK(!memcmp(keys->text + set->at, text[i], bytes[i]));
        CHECK(keys->rank[i] < keys->count && keys->order[keys->rank[i]] == i);
    }
    CHECK(count == keys->count && used == keys->used);
    for (unsigned i = 0; i < JSON_KEY_SETS; i++) {
        unsigned n = 0;
        if (i && i < keys->count) {
            const char *p = keys->text + keys->set[keys->order[i - 1]].at;
            const char *q = keys->text + keys->set[keys->order[i]].at;
            for (;; n++) {
                size_t a = (uint8_t)p[0], b = (uint8_t)q[0], k = 0;
                while (k < a && k < b && p[JSON_COLUMN_HEAD + k] == q[JSON_COLUMN_HEAD + k])
                    k++;
                if (k == a || k == b)
                    CHECK(a <= b);
                else
                    CHECK(sorted_as(p[JSON_COLUMN_HEAD + k]) < sorted_as(q[JSON_COLUMN_HEAD + k]));
                if (k < a || a != b || !p[1])
                    break;
                p = json_column_next(p);
                q = json_column_next(q);
            }
        }
        for (unsigned k = 0; k < JSON_KEY_COLUMNS; k++)
            CHECK_U64(keys->joined[k] >> i & 1, n > k);
    }
}

static void check_finds_every_set(const json_key_sets *keys, uint8_t from, bool nulls)
{
    static const char *const VALUES[] = { "7", "true", "false", "{}", "[]", "\"\"", "-1", "null" };
    for (unsigned i = 0; i < JSON_KEY_SETS; i++) {
        const json_key_set *want = &keys->set[i];
        char                line[192];
        size_t              len = 0, value = from + i;
        if (!want->count)
            continue;
        for (const char *p = keys->text + want->at;; p = json_column_next(p)) {
            memcpy(line + len, p + JSON_COLUMN_HEAD, (uint8_t)p[0]);
            len += (uint8_t)p[0];
            if (!p[1])
                break;
            const char *text = VALUES[value++ % (_Countof(VALUES) - !nulls)];
            memcpy(line + len, text, strlen(text));
            len += strlen(text);
        }
        arena_reset(&g_arena);
        json_scan        sc;
        json_scan_member m[JSON_KEY_COLUMNS + 1];
        uint32_t         n;
        json_known       known = { .slot = from, .nulls = nulls, .search = true };
        CHECK(json_scan_begin(&sc, &g_arena, line, len));
        CHECK(!json_scan_known(&sc, m, _Countof(m), &n, keys, &known));
        CHECK(n == want->count && known.matched == n && known.slot == i);
    }
}

static void check_key_table(bool nulls)
{
    static const char *const COLUMNS[] = { "\"a\":", "\"a\": ", "\"a\":  ", "\"ab\":", "\"abc\":",
                                           "\"b\":", " \"a\":", "\"n\":", "\"a\":null,\"b\":",
                                           "\"a\":null,\"ab\":", "\"a\":null,\"b\":null,\"c\":" };
    static const char *const ENDS[]    = { "}", "}\n", "} ", ",\"a\":null}", ",\"b\":null}" };
    static json_key_sets keys;
    static char          text[JSON_KEY_SETS][128];
    size_t               columns = nulls ? 8 : _Countof(COLUMNS), ends = nulls ? 3 : _Countof(ENDS);
    memset(&keys, 0, sizeof(keys));
    size_t               bytes[JSON_KEY_SETS] = { 0 };
    uint32_t             random = 1;
    for (unsigned step = 0; step < 4000; step++) {
        random = random * 1664525 + 1013904223;
        unsigned slot = (random >> 8) % JSON_KEY_SETS;
        if (bytes[slot] && (random >> 28) < (step / 500 % 2 ? 12 : 3)) {
            json_keys_drop(&keys, slot);
            bytes[slot] = 0;
        } else {
            json_key_draft draft = { 0 };
            uint32_t       pick  = random * 2654435769u;
            for (unsigned i = 0; i < 1 + (random >> 16) % 4; i++, pick /= (uint32_t)columns) {
                char        column[32] = { i ? ',' : '{' };
                const char *name       = COLUMNS[pick % columns];
                size_t      width      = strlen(name) + 1;
                memcpy(column + 1, name, width);
                size_t end = (size_t)(strrchr(column, '"') - column), at = end;
                while (column[at - 1] != '"')
                    at--;
                CHECK(json_draft_column(&draft, column, width, at, end - at));
            }
            const char *end = ENDS[(random >> 20) % ends];
            CHECK(json_draft_end(&draft, end, strlen(end)));
            int      put = json_keys_put(&keys, &draft), there = -1;
            unsigned held = 0;
            for (unsigned i = 0; i < JSON_KEY_SETS; i++) {
                held += bytes[i] != 0;
                if (bytes[i] == draft.bytes && !memcmp(text[i], draft.text, draft.bytes))
                    there = (int)i;
            }
            CHECK(there < 0 ? (put < 0) == (held == JSON_KEY_SETS) : put == there);
            if (put >= 0 && there < 0) {
                CHECK(!bytes[put] && draft.bytes <= sizeof(text[0]));
                memcpy(text[put], draft.text, draft.bytes);
                bytes[put] = draft.bytes;
            }
        }
        check_key_sets(&keys, text, bytes);
        if (step % 10 == 0)
            check_finds_every_set(&keys, (uint8_t)(random >> 26), nulls);
    }
}

static void test_known_key_table(void)
{
    check_key_table(false);
    check_key_table(true);
}

static void test_known_scanner_boundaries(void)
{
    static json_key_sets keys[2], empty;
    for (unsigned i = 0; i < _Countof(keys); i++) {
        PUT_KEYS(&keys[i], false, "{\"ts\":", ",\"message\":", ",\"request_duration\":", "}");
        PUT_KEYS(&keys[i], false, "{\"ts\":", ",\"message\":", ",\"more\":", "}");
        PUT_KEYS(&keys[i], false, "{\"ts\":", ",\"message\":", "}");
        PUT_KEYS(&keys[i], false, "{\"ts\":", ",\"message\":", "}\n");
        PUT_KEYS(&keys[i], false, "{\"ts\":", "}");
        PUT_KEYS(&keys[i], false, "{\"ts\": ", ", \"message\": ", ", \"request_duration\": ", "}");
        PUT_KEYS(&keys[i], false, "{\"message\":", ",\"ts\":", "}");
        PUT_KEYS(&keys[i], false, "{\"\":", ",\"\":", "}");
    }
    PUT_KEYS(&keys[0], true, "{\"ts\":", ",\"message\":null,\"request_duration\":", "}");
    PUT_KEYS(&keys[0], true, "{\"ts\":null,\"message\":", ",\"request_duration\":null}");
    PUT_KEYS(&keys[0], true, "{\"ts\":", ",\"message\":", ",\"request_duration\":null}");
    CHECK(keys[0].count == 11 && keys[1].count == 8);
    static const struct { const char *text; int known; } INPUTS[] = {
        { "{\"ts\":1755766800.123456789,\"message\":\"abc\\u0000\\n\\ud83d\\ude00\",\"request_duration\":-1e-2}", 1 },
        { "{\"ts\":9223372036854775808,\"message\":null,\"request_duration\":false,\"more\":true}", 0 },
        { "{\"ts\":0, \"message\": \"abc\",\"request_duration\": 1.0}", 0 },
        { "{\"ts\": 0, \"message\": \"abc\", \"request_duration\": 1.0}", 1 },
        { "{\"ts\":  0, \"message\": \"abc\", \"request_duration\": 1.0}", 0 },
        { "{\"ts\":true,\"message\":{\"k\":[1,2]},\"request_duration\":[\"x\",{}]}", 1 },
        { "{\"ts\":null,\"mess\\u0061ge\":\"ok\",\"request_duration\":1}", 0 },
        { "{\"ts\":null,\"message\":\"ok\",\"request_duration\":null}", 1 },
        { "{\"ts\":1,\"message\":\"ok\",\"request_duration\":null}", 1 },
        { "{\"ts\":1,\"message\":null,\"request_duration\":2}", 1 },
        { "{\"ts\":1,\"message\":null,\"request_duration\":2,\"more\":3}", 0 },
        { "{\"ts\":-9223372036854775808,\"message\":\"ok\",\"message\":\"again\"}", 0 },
        { "{\"ts\":1,\"message\":\"ok\",\"more\":\"again\"}", 1 },
        { "{\"ts\":1,\"message\":\"ok\"}", 1 },
        { "{\"ts\":1,\"message\":\"ok\"}\n", 1 },
        { "{\"ts\":1,\"message\":\"ok\"}\r\n", -1 },
        { "{\"ts\":1}", 1 },
        { "{\"ts\":1 }", -1 },
        { " \t{\"message\":\"a \\\"quoted\\\" word\",\"ts\":7}", 1 },
        { "{\"\":1,\"\":2}", 1 },
        { "{\"ts\":1,\"message\":\"bad\\ud800x\",\"request_duration\":0}", 1 },
        { "{\"ts\":1,\"message\":\"x\",\"request_duration\":1e+}", 0 },
        { "{\"ts\":1,\"message\":false,\"request_duration\":null}junk", 0 },
        { "{\"ts\":1,\"message\":nul,\"request_duration\":2}", 0 },
        { "{\"ts\":1,\"message\":2,\"request_duration\":3,\"a\":4,\"b\":5,\"c\":6}", 0 },
        { "{\"ts\":1,\"message\":,\"request_duration\":3}", 0 },
        { "{}", 0 },
    };
    for (size_t i = 0; i < _Countof(INPUTS); i++) {
        const char *text = INPUTS[i].text;
        size_t      n    = strlen(text);
        for (uint8_t slot = 0; slot < keys[0].count + 1; slot++) {
            for (int nulls = 0; nulls < 2; nulls++) {
                check_known(text, n, &keys[0], slot, nulls, JSON_KEY_COLUMNS + 1);
                bool known = check_known(text, n, &keys[nulls], slot, nulls, JSON_KEY_COLUMNS + 1);
                if (INPUTS[i].known >= 0 && known != INPUTS[i].known)
                    test_failf(__FILE__, __LINE__, "set %u, nulls %d: %s was %sknown", slot,
                               nulls, text, known ? "" : "not ");
                check_known(text, n, &keys[0], slot, nulls, JSON_KEY_COLUMNS);
                CHECK(!check_known(text, n, &empty, slot, nulls, JSON_KEY_COLUMNS + 9));
                for (size_t len = 1; len < n; len++)
                    if (memchr(text, '{', len))
                        check_known(text, len, &keys[0], slot, nulls, JSON_KEY_COLUMNS + 1);
            }
        }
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
    test_run("json/scan-blocks-and-ends", test_scan_blocks_and_ends);
    test_run("json/escaped-runs", test_escaped_runs);
    test_run("json/unicode-escape-digits", test_unicode_escape_digits);
    test_run("json/escaped-arena-space", test_escaped_arena_space);
    test_run("json/nested-values-in-written-form", test_nested_values_in_written_form);
    test_run("json/every-escape-in-a-nested-value", test_every_escape_in_a_nested_value);
    test_run("json/nested-values-side-by-side", test_nested_values_side_by_side);
    test_run("json/nested-values-across-blocks", test_nested_values_across_blocks);
    test_run("json/nested-value-without-room", test_nested_value_without_room);
    test_run("json/unreadable-nested-value-is-read-once", test_unreadable_nested_value_is_read_once);
    test_run("json/scan-batch-boundaries", test_scan_batch_boundaries);
    test_run("json/known-key-limits", test_known_key_limits);
    test_run("json/known-key-table", test_known_key_table);
    test_run("json/known-scanner-boundaries", test_known_scanner_boundaries);

    arena_free(&g_arena);
}
