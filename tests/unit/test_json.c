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

/* A nanosecond timestamp needs 61 bits and does not survive a double, which is
 * why the integer and the original text are both kept. */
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

/* An integer is added up as its digits are walked when it has eighteen or
 * fewer, and checked step by step when it has more; where the two meet, and
 * where the second one stops fitting, are the lengths worth reading back.
 * Every length from one digit to twenty-one, both signs, against what the
 * C library makes of the same text. */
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

    /* The edges of the range themselves, and one past each. */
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
        { "1.0", false, 0 },
        { "1e3", false, 0 },
    };
    for (size_t i = 0; i < _Countof(EDGE); i++) {
        json_value *v = parse(EDGE[i].text);
        CHECK(v != nullptr && v->kind == JSON_NUMBER);
        if (!v || v->kind != JSON_NUMBER)
            continue;
        CHECK(v->u.num.is_int == EDGE[i].fits);
        if (EDGE[i].fits)
            CHECK(v->u.num.i == EDGE[i].want);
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

    /* Members keep document order, which is what the field lifter relies on. */
    CHECK_MEM(v->u.obj.first->key, v->u.obj.first->key_len, "a");
}

static void test_string_escapes(void)
{
    check_str(parse("\"a\\\"b\""), "a\"b");
    check_str(parse("\"a\\\\b\""), "a\\b");
    check_str(parse("\"\\n\\t\\r\\b\\f\\/\""), "\n\t\r\b\f/");
    check_str(parse("\"\\u0041\\u00e9\""), "A\xC3\xA9");
    /* A surrogate pair becomes one four-byte code point. */
    check_str(parse("\"\\ud83d\\ude00\""), "\xF0\x9F\x98\x80");
    /* A lone surrogate cannot be encoded and becomes U+FFFD. */
    check_str(parse("\"\\ud83d\""), "\xEF\xBF\xBD");

    /* An escaped NUL is legal JSON and must survive with its length intact. */
    json_value *v = parse("\"a\\u0000b\"");
    CHECK(v != nullptr && v->kind == JSON_STRING);
    if (v && v->kind == JSON_STRING) {
        CHECK_U64(v->u.str.len, 3);
        CHECK(memcmp(v->u.str.s, "a\0b", 3) == 0);
    }
}

/* The span scan reads eight bytes at a time, so where a string ends relative
 * to a word boundary decides which arm of it answers: inside a word, exactly
 * on one, or past the twenty-four byte window into the memchr path. Every
 * length from nothing to well past that boundary is walked here, with each of
 * the three bytes that can end a span placed at each position in turn.
 *
 * A scan that stopped one byte early or late, or that read a lane's flag from
 * the wrong neighbour, would show up as a string of the wrong length rather
 * than as a parse failure -- which is to say, silently. */
static void test_string_span_boundaries(void)
{
    char doc[128], body[64];

    for (size_t n = 0; n <= 40; n++) {
        for (size_t i = 0; i < n; i++)
            body[i] = (char)('a' + (i % 26));
        body[n] = '\0';

        /* Clean: the whole run, then the closing quote. */
        CHECK((size_t)snprintf(doc, sizeof(doc), "\"%s\"", body) < sizeof(doc));
        json_value *v = parse(doc);
        CHECK(v != nullptr && v->kind == JSON_STRING);
        if (v && v->kind == JSON_STRING)
            CHECK_MEM(v->u.str.s, v->u.str.len, body);

        /* An escape at each position: everything before it is borrowed, the
         * rest is decoded, and the two halves must join up. */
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

        /* A raw control byte at each position is not legal JSON, wherever in
         * the word it falls. */
        for (size_t at = 0; at < n; at++) {
            char raw[64];
            memcpy(raw, body, n);
            raw[at] = '\x01';
            CHECK((size_t)snprintf(doc, sizeof(doc), "\"%.*s\"", (int)n, raw) < sizeof(doc));
            CHECK(parse(doc) == nullptr);
        }

        /* Unterminated, at every length: the scan must run out rather than
         * walk off the end. */
        CHECK((size_t)snprintf(doc, sizeof(doc), "\"%s", body) < sizeof(doc));
        CHECK(parse(doc) == nullptr);
    }

    /* A high byte is not a control byte, and must not end a span -- the
     * lane test for "less than 0x20" is the one that could get this wrong. */
    check_str(parse("\"caf\xC3\xA9 au lait, twenty-eight bytes\""),
              "caf\xC3\xA9 au lait, twenty-eight bytes");

    /* A quote immediately after a backslash-escaped backslash: the escape is
     * consumed, so the quote that follows really does close the string. */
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

/* Log lines are overwhelmingly not JSON; that has to be cheap and correct. */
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

    /* Numbers go back out exactly as they came in, not through a double. */
    buf_reset(&b);
    CHECK(json_write(&b, parse("{\"t\":1755763200123456789}")) == 0);
    CHECK_MEM(b.p, b.len, "{\"t\":1755763200123456789}");

    buf_reset(&b);
    CHECK(json_write_string(&b, "quote\"and\nnewline", 17) == 0);
    CHECK_MEM(b.p, b.len, "\"quote\\\"and\\nnewline\"");

    buf_free(&b);
}

/* Whether the scan and the tree agree on a text: the same members in the
 * same order, the same keys and scalar bytes, and a refusal for exactly what
 * the tree refuses. The fuzz target asks the same of every input it makes;
 * these are the inputs the scan's sixteen-byte windows and its pad make
 * interesting, kept so that a change to either is held to them by name. */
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
    /* A value and a key of every length up to past two windows, closed,
     * unterminated, escaped at the end, and broken by a control byte -- so
     * that the byte that stops the search falls at every place a window or
     * the pad puts it, the text's end included. */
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
            text[6 + len / 2] = '\t'; /* a raw control byte inside the string */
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

static void test_scan_batch_boundaries(void)
{
    /* Seventy members read a batch at a time come out as they do one by one,
     * whatever the batch: one, seven, or the thirty-two parse_line asks for. */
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
        CHECK(json_scan_batch(&sc, got, 1, &count) == -1 && count == 0); /* closed */
    }

    /* A malformed member after two good ones: the two are handed over and
     * the batch says the line is not JSON. */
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

void suite_json(void)
{
    arena_init(&g_arena, 16 * 1024);

    test_run("json/scalars", test_scalars);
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
    test_run("json/scan-batch-boundaries", test_scan_batch_boundaries);

    arena_free(&g_arena);
}
