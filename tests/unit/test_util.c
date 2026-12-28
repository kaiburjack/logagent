#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "log.h"
#include "memstat.h"
#include "suites.h"
#include "test.h"
#include "util.h"

#define T_20260821 UINT64_C(1787270400)

static void test_arena_basic(void)
{
    arena a;
    arena_init(&a, 1024);

    char *p1 = arena_alloc(&a, 10);
    char *p2 = arena_alloc(&a, 10);
    CHECK(p1 != nullptr && p2 != nullptr);
    CHECK(p2 >= p1 + 10);
    CHECK_U64((uintptr_t)p1 % 16, 0);
    CHECK_U64((uintptr_t)p2 % 16, 0);

    char *z = arena_calloc(&a, 32);
    CHECK(z != nullptr);
    for (int i = 0; i < 32; i++)
        CHECK_U64((unsigned char)z[i], 0);

    char *s = arena_strdup(&a, "hello");
    CHECK_STR(s, "hello");
    char *n = arena_strndup(&a, "hello world", 5);
    CHECK_STR(n, "hello");

    CHECK(arena_bytes(&a) >= 1024);
    arena_free(&a);
    CHECK_U64(arena_bytes(&a), 0);
}

static void test_arena_tail(void)
{
    arena a;
    arena_init(&a, 79);
    CHECK(arena_tail(&a, 1) == nullptr);
    CHECK(arena_bytes(&a) == 0);
    CHECK(arena_alloc(&a, 1));
    arena_mark mark = arena_save(&a);
    char *tail = arena_tail(&a, 48);
    CHECK(tail);
    CHECK(arena_tail(&a, 0) == nullptr);
    CHECK(arena_tail(&a, 49) == nullptr);
    CHECK(arena_tail(&a, SIZE_MAX) == nullptr);
    CHECK(arena_tail(&a, 1) == tail);
    CHECK(arena_save(&a).used == mark.used);
    if (tail) {
        memset(tail, 'a', 48);
        CHECK(arena_alloc(&a, 9) == tail);
        CHECK_MEM(tail, 9, "aaaaaaaaa");
        CHECK(arena_tail(&a, 32) == tail + 16);
        CHECK(arena_alloc(&a, 32) == tail + 16);
        CHECK(arena_tail(&a, 1) == nullptr);
        arena_rewind(&a, mark);
        CHECK(arena_tail(&a, 48) == tail);
        CHECK(arena_alloc(&a, 48) == tail);
    }
    arena_free(&a);
}

static void test_arena_rewind(void)
{
    arena a;
    arena_init(&a, 1024);
    arena_mark empty = arena_save(&a);
    char *saved = arena_strdup(&a, "preserved");
    char *prior = arena_alloc(&a, 3000);
    CHECK(prior);
    prior[0] = 'a';
    size_t before = arena_bytes(&a);
    arena_mark outer = arena_save(&a);
    char *small = arena_alloc(&a, 32);
    CHECK(small);
    CHECK(arena_alloc(&a, 5000));
    arena_mark inner = arena_save(&a);
    size_t during = arena_bytes(&a);
    CHECK(arena_alloc(&a, 2000));
    for (unsigned i = 0; i < 5; i++)
        CHECK(arena_alloc(&a, 512));
    CHECK(arena_alloc(&a, 6000));
    arena_rewind(&a, inner);
    CHECK_U64(arena_bytes(&a), during);
    arena_rewind(&a, outer);
    CHECK_U64(arena_bytes(&a), before);
    CHECK(arena_alloc(&a, 32) == small);
    CHECK_STR(saved, "preserved");
    CHECK(prior[0] == 'a');
    arena_rewind(&a, empty);
    CHECK(arena_bytes(&a) < before);
    arena_free(&a);
}

static void test_arena_large_alloc(void)
{
    arena a;
    arena_init(&a, 1024);

    char *small = arena_alloc(&a, 16);
    CHECK(small != nullptr);
    memset(small, 'x', 16);

    char *big = arena_alloc(&a, 100000);
    CHECK(big != nullptr);
    memset(big, 'y', 100000);

    char *after = arena_alloc(&a, 16);
    CHECK(after != nullptr);
    CHECK(after >= small && after < small + 1024);

    for (int i = 0; i < 16; i++)
        CHECK_U64((unsigned char)small[i], 'x');

    arena_free(&a);
}

static void test_arena_reset(void)
{
    arena a;
    arena_init(&a, 256);
    for (int i = 0; i < 100; i++)
        CHECK(arena_alloc(&a, 200) != nullptr);

    size_t grown = arena_bytes(&a);
    CHECK(grown > 256 * 10);

    arena_reset(&a);
    CHECK(arena_bytes(&a) < grown);
    CHECK(arena_alloc(&a, 16) != nullptr);
    arena_free(&a);
}

static void test_arena_reset_releases_a_big_first_block(void)
{
    arena a;
    arena_init(&a, 1024);
    CHECK(arena_alloc(&a, 512 * 1024) != nullptr);
    size_t big = arena_bytes(&a);
    CHECK(big > 512 * 1024);

    arena_reset(&a);
    CHECK(arena_bytes(&a) < big);
    CHECK(arena_bytes(&a) < 64 * 1024);

    CHECK(arena_alloc(&a, 16) != nullptr);
    CHECK(arena_alloc(&a, 512 * 1024) != nullptr);
    CHECK(arena_bytes(&a) > 512 * 1024);
    arena_reset(&a);
    CHECK(arena_bytes(&a) < big);
    arena_free(&a);
}

static void test_buf_basic(void)
{
    buf b = BUF_INIT;
    CHECK_U64(buf_puts(&b, "abc"), 0);
    CHECK_U64(buf_putc(&b, 'd'), 0);
    CHECK_U64(buf_printf(&b, "-%d-%s", 42, "x"), 0);
    CHECK_MEM(b.p, b.len, "abcd-42-x");

    buf_consume(&b, 4);
    CHECK_MEM(b.p, b.len, "-42-x");

    buf_consume(&b, 100);
    CHECK_U64(b.len, 0);

    buf_reset(&b);
    CHECK_U64(b.len, 0);
    CHECK(b.cap > 0);
    buf_free(&b);
    CHECK(b.p == nullptr);
    CHECK_U64(b.cap, 0);
}

static void test_buf_large_growth(void)
{
    buf b = BUF_INIT;
    CHECK(buf_puts(&b, "keep") == 0);
    CHECK(buf_reserve(&b, (128u << 10) + 1 - b.len) == 0);
    CHECK_U64(b.cap, 256u << 10);
    for (size_t size = 256u << 10; size <= 512u << 10; size *= 2) {
        size_t mid = size + size / 2;
        CHECK(buf_reserve(&b, size - b.len) == 0);
        CHECK_U64(b.cap, size);
        CHECK(buf_reserve(&b, size + 1 - b.len) == 0);
        CHECK_U64(b.cap, mid);
        CHECK(buf_reserve(&b, mid - b.len) == 0);
        CHECK_U64(b.cap, mid);
        CHECK(buf_reserve(&b, mid + 1 - b.len) == 0);
        CHECK_U64(b.cap, 2 * size);
        CHECK_MEM(b.p, b.len, "keep");
    }
    size_t before = b.cap;
    CHECK(buf_reserve(&b, SIZE_MAX) != 0);
    CHECK_U64(b.cap, before);
    CHECK_MEM(b.p, b.len, "keep");
    buf_free(&b);
}

static void test_buf_large_printf(void)
{
    buf b = BUF_INIT;
    char big[5000];
    memset(big, 'q', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';

    CHECK_U64(buf_printf(&b, "%s", big), 0);
    CHECK_U64(b.len, sizeof(big) - 1);
    CHECK_U64((unsigned char)b.p[0], 'q');
    CHECK_U64((unsigned char)b.p[b.len - 1], 'q');
    buf_free(&b);
}

static void check_escape(const char *in, size_t in_len, const char *want)
{
    buf b = BUF_INIT;
    CHECK_U64(buf_append_json_escaped(&b, in, in_len), 0);
    CHECK_MEM(b.p, b.len, want);
    buf_free(&b);
}

static void test_json_escape(void)
{
    check_escape("plain", 5, "plain");
    check_escape("a\"b", 3, "a\\\"b");
    check_escape("a\\b", 3, "a\\\\b");
    check_escape("a\nb\tc\rd", 7, "a\\nb\\tc\\rd");
    check_escape("\b\f", 2, "\\b\\f");
    check_escape("\x01\x1f", 2, "\\u0001\\u001f");
    check_escape("del\x7f", 4, "del\x7f");

    check_escape("a\0b", 3, "a\\u0000b");

    check_escape("h\xC3\xA9llo", 6, "h\xC3\xA9llo");
    check_escape("\xE2\x82\xAC", 3, "\xE2\x82\xAC");
    check_escape("\xF0\x9F\x98\x80", 4, "\xF0\x9F\x98\x80");

    check_escape("\xff", 1, "\xEF\xBF\xBD");
    check_escape("\xC3", 1, "\xEF\xBF\xBD");
    check_escape("\xC0\xAF", 2, "\xEF\xBF\xBD\xEF\xBF\xBD");
    check_escape("\xED\xA0\x80", 3,
                 "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD");
    check_escape("ok\xffgo", 5, "ok\xEF\xBF\xBDgo");
}

static void test_json_escape_every_length(void)
{
    static const unsigned char SPECIAL[] = { 'x', '"', '\\', '\n', 0x01, 0x1f, ' ', 0x80, 0x7f,
                                             0xff };
    for (size_t n = 0; n <= 70; n++) {
        char *in = malloc(n + 1);
        CHECK(in != nullptr);
        if (!in)
            return;
        for (size_t s = 0; s < _Countof(SPECIAL); s++) {
            bool ok = true;
            for (size_t at = 0; at < (n ? n : 1) && ok; at++) {
                for (size_t i = 0; i < n; i++)
                    in[i] = (char)('a' + i % 26);
                if (n)
                    in[at] = (char)SPECIAL[s];

                buf want = BUF_INIT, got = BUF_INIT;
                ok = buf_puts(&want, "{\"k\":\"") == 0 && buf_puts(&got, "{\"k\":\"") == 0;
                for (size_t i = 0; i < n && ok; i++) {
                    unsigned char c = (unsigned char)in[i];
                    if (c == '"')
                        ok = buf_puts(&want, "\\\"") == 0;
                    else if (c == '\\')
                        ok = buf_puts(&want, "\\\\") == 0;
                    else if (c == '\n')
                        ok = buf_puts(&want, "\\n") == 0;
                    else if (c < 0x20)
                        ok = buf_printf(&want, "\\u%04x", c) == 0;
                    else if (c == 0x80 || c == 0xff)
                        ok = buf_puts(&want, "\xEF\xBF\xBD") == 0;
                    else
                        ok = buf_putc(&want, (char)c) == 0;
                }
                ok = ok && buf_append_json_escaped(&got, in, n) == 0 && got.len == want.len &&
                     (got.len == 0 || memcmp(got.p, want.p, got.len) == 0);
                buf_free(&got);
                buf_free(&want);
            }
            CHECK(ok);
        }
        free(in);
    }
}

static void test_json_escape_across_words(void)
{
    static const unsigned char SPECIAL[] = { '"', '\\', '\n', 0x01, 0x80, 0xC3 };
    for (size_t s = 0; s < _Countof(SPECIAL); s++) {
        for (size_t at = 0; at < 20; at++) {
            char in[24];
            memset(in, 'x', sizeof in);
            in[at] = (char)SPECIAL[s];
            if (SPECIAL[s] == 0xC3)
                in[at + 1] = (char)0xA9;

            buf want = BUF_INIT;
            for (size_t i = 0; i < sizeof in; i++) {
                unsigned char c = (unsigned char)in[i];
                if (c == '"')
                    CHECK_U64(buf_puts(&want, "\\\""), 0);
                else if (c == '\\')
                    CHECK_U64(buf_puts(&want, "\\\\"), 0);
                else if (c == '\n')
                    CHECK_U64(buf_puts(&want, "\\n"), 0);
                else if (c < 0x20)
                    CHECK_U64(buf_printf(&want, "\\u%04x", c), 0);
                else if (c == 0x80)
                    CHECK_U64(buf_puts(&want, "\xEF\xBF\xBD"), 0);
                else
                    CHECK_U64(buf_putc(&want, (char)c), 0);
            }

            buf got = BUF_INIT;
            CHECK_U64(buf_append_json_escaped(&got, in, sizeof in), 0);
            CHECK(got.len == want.len && memcmp(got.p, want.p, got.len) == 0);
            buf_free(&got);
            buf_free(&want);
        }
    }
}

static void test_swar_helpers(void)
{
    char s[40];
    // The first differing bit can be anywhere, including in the low
    // half of a byte and across a word boundary.
    for (unsigned c = 0; c <= UINT8_MAX; c++) {
        memset(s, (int)c, sizeof(s));
        for (size_t j = 0; j < 17; j++) {
            for (unsigned bit = 0; bit < 8; bit++) {
                s[1 + j] = (char)(c ^ (1u << bit));
                CHECK_U64(swar_skip_byte(s, 1, 25, (unsigned char)c), j + 1);
            }
            s[1 + j] = (char)c;
        }
        CHECK_U64(swar_skip_byte(s, 1, 25, (unsigned char)c), 25);
    }

    for (size_t run = 0; run < 24; run++) {
        for (size_t at = 0; at + run < 32; at++) {
            memset(s, 'x', sizeof s);
            memset(s + at, ' ', run);
            CHECK_U64(swar_skip_byte(s, at, 32, ' '), at + run);
            CHECK_U64(swar_find_byte(s, 0, 32, ' '), run ? at : 32);
            CHECK_U64(swar_find_byte(s, at + run, 32, ' '), 32);
            CHECK_U64(swar_skip_byte(s, 32, 32, ' '), 32);
        }
    }

    {
        const char    w[8] = { ' ', ' ' + 1, ' ' - 1, 'a', ' ', 0, (char)0xA0, (char)0x80 };
        unsigned char e[8];
        for (size_t i = 0; i < 8; i++)
            e[i] = w[i] == ' ' ? 0x80 : 0;
        uint64_t v, want;
        memcpy(&v, w, 8);
        memcpy(&want, e, 8);
        CHECK(swar_is_byte(v, ' ') == want);
    }

    uint32_t n = 0;
#if !(defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
      __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    CHECK(swar_digits8("12345678", &n) && n == 12345678u);
    CHECK(swar_digits8("00000000", &n) && n == 0);
    CHECK(swar_digits8("99999999", &n) && n == 99999999u);
    CHECK(swar_digits8("00000001", &n) && n == 1);
#endif
    static const unsigned char BAD[] = { '/', ':', ' ', 'a', 'Z', '.', '\0', '+', '-',
                                         0x7F, 0x80, 0xB9, 0xBA, 0xC0, 0xFF };
    for (size_t b = 0; b < _Countof(BAD); b++) {
        for (size_t at = 0; at < 8; at++) {
            char d[8];
            memcpy(d, "12345678", 8);
            d[at] = (char)BAD[b];
            CHECK(!swar_digits8(d, &n));
        }
    }

    for (int c = 0; c < 256; c++) {
        bool want = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    c == '_';
        for (size_t at = 0; at < 8; at++) {
            char w[8];
            memcpy(w, "az09__za", 8);
            w[at] = (char)c;
            uint64_t v = load_u64(w);
            CHECK(swar_all_label_bytes(v, true) == want);
            CHECK(swar_all_label_bytes(v, false) == (want && !(c >= 'A' && c <= 'Z')));
        }
    }
}

static void test_mem_copy(void)
{
    char     src[64], dst[96], want[96];
    unsigned wrong = 0;
    for (size_t i = 0; i < sizeof(src); i++)
        src[i] = (char)(i * 37 + 11);
    for (size_t n = 0; n <= 40; n++) {
        for (size_t from = 0; from < 8; from++) {
            for (size_t to = 8; to < 16; to++) {
                memset(dst, 0x5a, sizeof(dst));
                memset(want, 0x5a, sizeof(want));
                memcpy(want + to, src + from, n);
                mem_copy(dst + to, src + from, n);
                wrong += memcmp(dst, want, sizeof(dst)) != 0;
            }
        }
    }
    CHECK_U64(wrong, 0);
}

static char label_byte(unsigned char c, bool first)
{
    bool letter = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    return letter || (c >= '0' && c <= '9' && !first) ? (char)c : '_';
}

static void test_label_copy(void)
{
    unsigned wrong = 0;
    for (size_t n = 0; n <= 130; n++) {
        char *src = malloc(n ? n : 1), dst[160], want[160];
        CHECK(src != nullptr);
        if (!src)
            return;
        for (size_t at = 0; at < (n ? n : 1); at++) {
            for (unsigned c = 0; c < 256; c++) {
                for (size_t i = 0; i < n; i++)
                    src[i] = "aZ_9.-"[(i * 5 + n + at) % 6];
                if (n)
                    src[at] = (char)c;
                memset(dst, 0x5a, sizeof(dst));
                memset(want, 0x5a, sizeof(want));
                for (size_t i = 0; i < n; i++)
                    want[8 + i] = label_byte((unsigned char)src[i], i == 0);
                label_copy(dst + 8, src, n);
                wrong += memcmp(dst, want, sizeof(dst)) != 0;
            }
        }
        free(src);
    }
    CHECK_U64(wrong, 0);
}

static void test_rfc3339_parse(void)
{
    uint64_t ns = 0;

    CHECK(rfc3339_parse("1970-01-01T00:00:00Z", 20, &ns));
    CHECK_U64(ns, 0);

    CHECK(rfc3339_parse("2000-01-01T00:00:00Z", 20, &ns));
    CHECK_U64(ns, UINT64_C(946684800) * 1000000000u);

    CHECK(rfc3339_parse("2026-08-21T00:00:00Z", 20, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u);

    CHECK(rfc3339_parse("2026-08-21T00:00:00.123456789Z", 30, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 123456789u);

    CHECK(rfc3339_parse("2026-08-21T00:00:00.5Z", 22, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 500000000u);
    CHECK(rfc3339_parse("2026-08-21T00:00:00.000000001Z", 30, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 1u);

    CHECK(rfc3339_parse("2026-08-21T00:00:00.1234567891Z", 31, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 123456789u);

    CHECK(rfc3339_parse("2026-08-21T02:00:00+02:00", 25, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u);
    CHECK(rfc3339_parse("2026-08-20T22:00:00-0200", 24, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u);

    CHECK(rfc3339_parse("2026-08-21t00:00:00z", 20, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u);
    CHECK(rfc3339_parse("2026-08-21 00:00:00Z", 20, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u);

    CHECK(rfc3339_parse("2016-12-31T23:59:60Z", 20, &ns));
    CHECK_U64(ns, UINT64_C(1483228799) * 1000000000u);

    CHECK(rfc3339_parse("2024-02-29T00:00:00Z", 20, &ns));
    CHECK(!rfc3339_parse("2023-02-29T00:00:00Z", 20, &ns));
    CHECK(!rfc3339_parse("2100-02-29T00:00:00Z", 20, &ns));

    CHECK(rfc3339_parse("2026-08-21T00:00:00.100000000Z", 30, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 100000000u);
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.1x", 22, &ns));
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.", 20, &ns));
    CHECK(rfc3339_parse("2026-08-21T00:00:00.2+01:00", 27, &ns));
    CHECK_U64(ns, (T_20260821 - 3600) * 1000000000u + 200000000u);

    CHECK(rfc3339_parse("2026-08-21T00:00:00.12345678Z", 29, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 123456780u);
    CHECK(rfc3339_parse("2026-08-21T00:00:00.1234567Z", 28, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 123456700u);
    CHECK(rfc3339_parse("2026-08-21T00:00:00.12345678+01:00", 34, &ns));
    CHECK_U64(ns, (T_20260821 - 3600) * 1000000000u + 123456780u);
    CHECK(rfc3339_parse("2026-08-21T00:00:00.000000009Z", 30, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 9u);
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.1234x678Z", 29, &ns));
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.1234\xC3" "678Z", 29, &ns));
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.12345678", 28, &ns));

    CHECK(rfc3339_parse("2026-08-21T00:00:00.602+01:00", 29, &ns));
    CHECK_U64(ns, (T_20260821 - 3600) * 1000000000u + 602000000u);
    CHECK(rfc3339_parse("2026-08-21T00:00:00.009Z", 24, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 9000000u);
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.602", 23, &ns));
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.602x", 24, &ns));
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.60x2Z", 25, &ns));
    CHECK(rfc3339_parse("2026-08-21T00:00:00.6025Z", 25, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 602500000u);
    {
        unsigned wrong = 0;
        uint32_t seed  = 7;
        for (size_t n = 1; n <= 12; n++) {
            for (unsigned k = 0; k < 200; k++) {
                char     t[48];
                uint64_t want = 0, scale = 100000000u;
                memcpy(t, "2026-08-21T00:00:00.", 20);
                for (size_t d = 0; d < n; d++) {
                    seed       = seed * 1103515245u + 12345u;
                    unsigned v = (seed >> 16) % 10;
                    t[20 + d]  = (char)('0' + v);
                    if (d < 9) {
                        want += v * scale;
                        scale /= 10;
                    }
                }
                t[20 + n] = 'Z';
                wrong += !rfc3339_parse(t, 21 + n, &ns) || ns != T_20260821 * 1000000000u + want;
            }
        }
        CHECK_U64(wrong, 0);
    }
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.123456789", 29, &ns));
}

static void test_rfc3339_reject(void)
{
    uint64_t ns = 0;
    CHECK(!rfc3339_parse("", 0, &ns));
    CHECK(!rfc3339_parse("not a timestamp at all", 22, &ns));
    CHECK(!rfc3339_parse("2026-08-21T00:00:00", 19, &ns));
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.Z", 21, &ns));
    CHECK(!rfc3339_parse("2026-13-01T00:00:00Z", 20, &ns));
    CHECK(!rfc3339_parse("2026-00-01T00:00:00Z", 20, &ns));
    CHECK(!rfc3339_parse("2026-04-31T00:00:00Z", 20, &ns));
    CHECK(!rfc3339_parse("2026-08-21T24:00:00Z", 20, &ns));
    CHECK(!rfc3339_parse("2026-08-21T00:60:00Z", 20, &ns));
    CHECK(!rfc3339_parse("2026-08-21T00:00:61Z", 20, &ns));
    CHECK(!rfc3339_parse("2026-08-21T00:00:00Zx", 21, &ns));
    CHECK(!rfc3339_parse("2026/08/21T00:00:00Z", 20, &ns));
    CHECK(!rfc3339_parse("1969-12-31T23:59:59Z", 20, &ns));
    CHECK(!rfc3339_parse("2026-08-21T00:00:00+99:00", 25, &ns));

    CHECK(!rfc3339_parse("2026-08-21T00:00:00Z", 15, &ns));

    CHECK(rfc3339_parse("2554-07-21T23:34:33.709551615Z", 30, &ns));
    CHECK_U64(ns, UINT64_C(18446744073709551615));
    CHECK(!rfc3339_parse("2554-07-21T23:34:33.709551616Z", 30, &ns));
    CHECK(!rfc3339_parse("2554-07-21T23:34:33.999999999Z", 30, &ns));
    CHECK(!rfc3339_parse("2554-07-21T23:34:34Z", 20, &ns));

    CHECK(rfc3339_parse("2554-07-21T23:34:32.999999999Z", 30, &ns));
    CHECK_U64(ns, UINT64_C(18446744072999999999));
}

static void test_rfc3339_format(void)
{
    char out[32];

    CHECK_U64(rfc3339_format(0, out, sizeof(out)), 30);
    CHECK_STR(out, "1970-01-01T00:00:00.000000000Z");

    CHECK(rfc3339_format(T_20260821 * 1000000000u + 123456789u, out, sizeof(out)) == 30);
    CHECK_STR(out, "2026-08-21T00:00:00.123456789Z");

    CHECK(rfc3339_format(UINT64_C(946684800) * 1000000000u, out, sizeof(out)) == 30);
    CHECK_STR(out, "2000-01-01T00:00:00.000000000Z");

    char small[8] = { 'k' };
    CHECK_U64(rfc3339_format(0, small, sizeof(small)), 0);
    CHECK_U64((unsigned char)small[0], 'k');
}

static void test_rfc3339_format_second_after_second(void)
{
    static const struct {
        uint64_t    secs;
        uint32_t    frac;
        const char *want;
    } t[] = {
        { 1787303742, 1, "2026-08-21T09:15:42.000000001Z" },
        { 1787303742, 999999999, "2026-08-21T09:15:42.999999999Z" },
        { 1787303742, 120034005, "2026-08-21T09:15:42.120034005Z" },
        { 1787303743, 0, "2026-08-21T09:15:43.000000000Z" },
        { 1787303802, 7, "2026-08-21T09:16:42.000000007Z" },
        { 1787303742, 1, "2026-08-21T09:15:42.000000001Z" },
        { 0, 5, "1970-01-01T00:00:00.000000005Z" },
        { 1, 0, "1970-01-01T00:00:01.000000000Z" },
        { 0, 0, "1970-01-01T00:00:00.000000000Z" },
        { 951782400, 10, "2000-02-29T00:00:00.000000010Z" },
        { 951868799, 0, "2000-02-29T23:59:59.000000000Z" },
        { 951868800, 0, "2000-03-01T00:00:00.000000000Z" },
        { UINT64_C(18446744073), 709551615, "2554-07-21T23:34:33.709551615Z" },
        { 1787303742, 3, "2026-08-21T09:15:42.000000003Z" },
    };
    for (size_t i = 0; i < _Countof(t); i++) {
        char out[32];
        CHECK_U64(rfc3339_format(t[i].secs * UINT64_C(1000000000) + t[i].frac, out, sizeof(out)), 30);
        CHECK_STR(out, t[i].want);
    }
}

static void u64_decimal_matches(uint64_t v)
{
    char got[24], want[24];
    memset(got, '#', sizeof(got));
    size_t len  = u64_decimal(got + 2, v);
    int    wlen = snprintf(want, sizeof(want), "%" PRIu64, v);
    if (len != (size_t)wlen || memcmp(got + 2, want, len) != 0)
        test_failf(__FILE__, __LINE__, "u64_decimal(%s) gave %zu byte(s): %.*s", want, len,
                   (int)(len < 20 ? len : 20), got + 2);
    if (got[0] != '#' || got[1] != '#' || got[2 + len] != '#')
        test_failf(__FILE__, __LINE__, "u64_decimal(%s) wrote outside its digits", want);
}

static void test_u64_decimal_every_width(void)
{
    for (unsigned b = 0; b < 64; b++) {
        uint64_t p = UINT64_C(1) << b;
        u64_decimal_matches(p);
        u64_decimal_matches(p - 1);
        u64_decimal_matches(p + 1);
        u64_decimal_matches(p | (p - 1));
    }
    for (uint64_t p = 1;; p *= 10) {
        u64_decimal_matches(p - 1);
        u64_decimal_matches(p);
        u64_decimal_matches(p + 1);
        if (p > UINT64_MAX / 10)
            break;
    }
    uint64_t x = 0x9e3779b97f4a7c15u;
    for (int i = 0; i < 200000; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        u64_decimal_matches(x >> (x & 63));
    }
    u64_decimal_matches(UINT64_MAX);
}

static void test_u64_decimal(void)
{
    uint64_t v[64];
    size_t   n = 0;
    v[n++]     = 0;
    for (uint64_t p = 1; n + 3 < _Countof(v); p *= 10) {
        v[n++] = p - 1;
        v[n++] = p;
        v[n++] = p + 7;
        if (p > UINT64_MAX / 10)
            break;
    }
    v[n++] = UINT64_MAX;
    v[n++] = 12345678901234567890u;
    for (size_t i = 0; i < n; i++) {
        char got[24], want[24];
        memset(got, '#', sizeof(got));
        size_t len  = u64_decimal(got + 2, v[i]);
        int    wlen = snprintf(want, sizeof(want), "%" PRIu64, v[i]);
        CHECK_U64(len, (uint64_t)wlen);
        CHECK(len == (size_t)wlen && memcmp(got + 2, want, len) == 0);
        CHECK(got[0] == '#' && got[1] == '#' && got[22] == '#' && got[23] == '#');
    }
}

static void test_token_file_read(void)
{
    char path[] = "/tmp/logagent-test-token-XXXXXX";
    int  fd     = mkstemp(path);
    CHECK(fd >= 0);
    if (fd < 0)
        return;
    close(fd);

    static const struct {
        const char *file;
        bool        ok;
        const char *token;
    } t[] = {
        { "eyJhbGciOi.x.y", true, "eyJhbGciOi.x.y" },
        { "abc\n", true, "abc" },
        { "abc\r\n", true, "abc" },
        { "abc\ndef\n", true, "abc" },
        { "abc\n\n", true, "abc" },
        { "", false, "" },
        { "\nabc\n", false, "" },
    };
    for (size_t i = 0; i < _Countof(t); i++) {
        FILE *f = fopen(path, "w");
        CHECK(f != nullptr);
        if (!f)
            break;
        fputs(t[i].file, f);
        fclose(f);
        char out[16] = "unchanged";
        CHECK(token_file_read(path, out, sizeof(out)) == t[i].ok);
        CHECK_STR(out, t[i].token);
    }

    FILE *f = fopen(path, "w");
    if (f) {
        fputs("0123456789abcde", f);
        fclose(f);
    }
    char out[16];
    CHECK(token_file_read(path, out, sizeof(out)));
    CHECK_STR(out, "0123456789abcde");
    f = fopen(path, "w");
    if (f) {
        fputs("0123456789abcdef", f);
        fclose(f);
    }
    CHECK(!token_file_read(path, out, sizeof(out)));
    CHECK_STR(out, "");

    unlink(path);
    CHECK(!token_file_read(path, out, sizeof(out)));
}

static void test_rfc3339_format_local(void)
{
    const char *had = getenv("TZ");
    char       *old = had ? strdup(had) : nullptr;
    char        out[40];

    setenv("TZ", "Europe/Berlin", 1);
    tzset();
    CHECK(rfc3339_format_local(UINT64_C(1787824800) * 1000000000u + 5, out, sizeof(out)) > 0);
    CHECK_STR(out, "2026-08-27T12:00:00.000000005+02:00");
    CHECK(rfc3339_format_local(UINT64_C(1768471200) * 1000000000u, out, sizeof(out)) > 0);
    CHECK_STR(out, "2026-01-15T11:00:00.000000000+01:00");

    setenv("TZ", "UTC", 1);
    tzset();
    CHECK(rfc3339_format_local(UINT64_C(1768471200) * 1000000000u, out, sizeof(out)) > 0);
    CHECK_STR(out, "2026-01-15T10:00:00.000000000Z");

    if (old) {
        setenv("TZ", old, 1);
        free(old);
    } else {
        unsetenv("TZ");
    }
    tzset();
}

static void test_rfc3339_parse_two_clocks(void)
{
    static const struct {
        const char *text;
        uint64_t    want;
    } t[] = {
        { "2026-11-25T09:44:00.486192889Z", UINT64_C(1795599840486192889) },
        { "2026-11-25T10:44:00.486+01:00", UINT64_C(1795599840486000000) },
        { "2026-11-25T09:44:00.999999999Z", UINT64_C(1795599840999999999) },
        { "2026-11-25 10:44:00.999+01:00", UINT64_C(1795599840999000000) },
        { "2026-11-25T09:44:01.000000001Z", UINT64_C(1795599841000000001) },
        { "2026-11-25T10:44:00.5+01:00", UINT64_C(1795599840500000000) },
        { "2026-11-25T10:44:01.25+01:00", UINT64_C(1795599841250000000) },
        { "2026-11-25T09:44:01.75Z", UINT64_C(1795599841750000000) },
        { "2026-11-25T09:44:00.1Z", UINT64_C(1795599840100000000) },
        { "2026-11-25T03:44:01.2-06:00", UINT64_C(1795599841200000000) },
        { "2026-11-25T10:44:01.3+01:00", UINT64_C(1795599841300000000) },
        { "2026-11-25T03:44:01.4-06:00", UINT64_C(1795599841400000000) },
        { "2026-11-25T09:44:01.5Z", UINT64_C(1795599841500000000) },
    };
    for (int round = 0; round < 2; round++) {
        for (size_t i = 0; i < _Countof(t); i++) {
            uint64_t ns = 0;
            CHECK(rfc3339_parse(t[i].text, strlen(t[i].text), &ns));
            CHECK_U64(ns, t[i].want);
        }
    }
    uint64_t before = rfc3339_dates_worked_out;
    for (int i = 0; i < 100; i++) {
        char     cri[40], app[40];
        uint64_t a = 0, b = 0;
        snprintf(cri, sizeof(cri), "2026-11-25T09:50:07.%09dZ", i * 1000 + 17);
        snprintf(app, sizeof(app), "2026-11-25 10:50:07.%03d+01:00", i);
        CHECK(rfc3339_parse(cri, strlen(cri), &a));
        CHECK(rfc3339_parse(app, strlen(app), &b));
        CHECK_U64(a / 1000000000u, b / 1000000000u);
    }
    CHECK_U64(rfc3339_dates_worked_out - before, 2);

    uint64_t ns = 7;
    CHECK(!rfc3339_parse("2026-13-25T09:44:00.5Z", 22, &ns));
    CHECK(!rfc3339_parse("2026-13-25T09:44:00.5Z", 22, &ns));
    CHECK(!rfc3339_parse("2026-11-31T10:44:00.5Z", 22, &ns));
    CHECK(!rfc3339_parse("2026-13-25T09:44:00.5Z", 22, &ns));
    CHECK(!rfc3339_parse("2026-11-31T10:44:00.5Z", 22, &ns));
    CHECK_U64(ns, 7);
}

static void test_rfc3339_roundtrip(void)
{
    static const char *stamps[] = {
        "1970-01-01T00:00:00.000000000Z", "1999-12-31T23:59:59.999999999Z",
        "2000-02-29T12:34:56.000000001Z", "2024-02-29T23:59:59.500000000Z",
        "2026-08-21T09:15:42.123456789Z", "2038-01-19T03:14:08.000000000Z",
        "2106-02-07T06:28:16.000000000Z", "2200-12-31T00:00:00.000000000Z",
    };
    for (size_t i = 0; i < _Countof(stamps); i++) {
        uint64_t ns = 0;
        CHECK(rfc3339_parse(stamps[i], strlen(stamps[i]), &ns));
        char out[32];
        CHECK_U64(rfc3339_format(ns, out, sizeof(out)), 30);
        CHECK_STR(out, stamps[i]);
    }
}

static void test_glob(void)
{
    CHECK(glob_match("*", ""));
    CHECK(glob_match("*", "anything"));
    CHECK(glob_match("kube-*", "kube-system"));
    CHECK(!glob_match("kube-*", "default"));
    CHECK(glob_match("*-system", "kube-system"));
    CHECK(glob_match("*system*", "kube-system-x"));
    CHECK(glob_match("a?c", "abc"));
    CHECK(!glob_match("a?c", "ac"));
    CHECK(!glob_match("a?c", "abbc"));
    CHECK(glob_match("*.log", "0.log"));
    CHECK(!glob_match("*.log", "0.log.gz"));
    CHECK(glob_match("exact", "exact"));
    CHECK(!glob_match("exact", "exacts"));
    CHECK(!glob_match("exact", "exac"));
    CHECK(glob_match("", ""));
    CHECK(!glob_match("", "x"));
    CHECK(glob_match("**", "abc"));
    CHECK(glob_match("*a*b*c*", "xxaxxbxxcxx"));
    CHECK(!glob_match("*a*b*c*", "xxaxxcxxbxx"));
}

static void test_glob_classes(void)
{
    CHECK(glob_match("[abc]", "b"));
    CHECK(!glob_match("[abc]", "d"));
    CHECK(glob_match("[a-z]", "q"));
    CHECK(!glob_match("[a-z]", "Q"));
    CHECK(glob_match("[!0-9]", "x"));
    CHECK(!glob_match("[!0-9]", "5"));
    CHECK(glob_match("[^0-9]", "x"));

    CHECK(glob_match("[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*",
                     "2026-08-21T09:00:00Z hello"));
    CHECK(!glob_match("[0-9][0-9][0-9][0-9]-*", "hello 2026"));

    CHECK(glob_match("[]]", "]"));
    CHECK(glob_match("[a-]", "-"));
    CHECK(glob_match("[a-]", "a"));

    CHECK(glob_match("[abc", "[abc"));
    CHECK(!glob_match("[abc", "a"));

    CHECK(glob_match("a\\*b", "a*b"));
    CHECK(!glob_match("a\\*b", "axxb"));
    CHECK(glob_match("\\[x", "[x"));

    CHECK(glob_match("*[0-9]", "abc7"));
    CHECK(!glob_match("*[0-9]", "abc"));
}

static void test_glob_bounded(void)
{
    CHECK(glob_match_n("abc", "abcdef", 3));
    CHECK(!glob_match_n("abc", "abcdef", 4));
    CHECK(glob_match_n("ab*", "abcdef", 6));
    CHECK(glob_match_n("*", "", 0));
    CHECK(!glob_match_n("?", "", 0));

    CHECK(glob_match_n("a?c", "a\0c", 3));

    CHECK(!glob_match("*a*a*a*a*a*a*b", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
}

static double seconds_between(const struct timespec *t0, const struct timespec *t1)
{
    return (double)(t1->tv_sec - t0->tv_sec) + (double)(t1->tv_nsec - t0->tv_nsec) / 1e9;
}

static double glob_seconds(const char *pattern, const char *s, size_t n, size_t lines)
{
    double best  = 1e9;
    int    count = 0;
    for (int t = 0; t < 400 && count < 3; t++) {
        struct timespec c0, c1, w0, w1;
        size_t          hits = 0;
        clock_gettime(CLOCK_MONOTONIC, &w0);
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c0);
        for (size_t i = 0; i < lines; i++)
            hits += glob_match_n(pattern, s + i * n, n);
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c1);
        clock_gettime(CLOCK_MONOTONIC, &w1);
        CHECK_U64(hits, 0);
        double took = seconds_between(&c0, &c1), wall = seconds_between(&w0, &w1);
        if (took <= 0 || took * 2 < wall)
            continue;
        count++;
        if (took < best)
            best = took;
    }
    return count == 3 ? best : -1;
}

static bool glob_costs_under(const char *pattern, double times, const char *s, size_t n,
                             size_t lines)
{
    for (int attempt = 0; attempt < 5; attempt++) {
        double base = glob_seconds("*b", s, n, lines);
        double took = glob_seconds(pattern, s, n, lines);
        if (base > 0 && took > 0 && took < times * base)
            return true;
    }
    return false;
}

static void test_glob_hostile_patterns(void)
{
    enum { LONG = 256 * 1024, SHORT = 256, MAX = 256, WITHIN = 32 };
    char *s = malloc(LONG);
    CHECK(s != nullptr);
    if (!s)
        return;
    memset(s, 'a', LONG);

    char runs[MAX + 1], anys[MAX + 1], sets[MAX + 1], half[SHORT / 2 + 2];
    runs[0] = anys[0] = half[0] = '*';
    memset(runs + 1, 'a', MAX - 2);
    memset(anys + 1, '?', MAX - 2);
    runs[MAX - 1] = anys[MAX - 1] = 'b';
    runs[MAX] = anys[MAX] = '\0';
    memset(half + 1, 'a', SHORT / 2 - 1);
    half[SHORT / 2]     = 'b';
    half[SHORT / 2 + 1] = '\0';
    size_t k = 0;
    sets[k++] = '*';
    while (k + 4 <= MAX) {
        memcpy(sets + k, "[a]", 3);
        k += 3;
    }
    sets[k++] = 'b';
    sets[k]   = '\0';

    const char *hostile[] = { runs, anys, sets, half };
    for (size_t p = 0; p < _Countof(hostile); p++) {
        CHECK(strlen(hostile[p]) <= MAX);
        CHECK(glob_costs_under(hostile[p], WITHIN, s, LONG, 1));
        CHECK(glob_costs_under(hostile[p], WITHIN, s, SHORT, LONG / SHORT));
    }

    s[LONG - 1] = 'b';
    for (size_t p = 0; p < _Countof(hostile); p++) {
        CHECK(glob_match_n(hostile[p], s, LONG));
        CHECK(glob_match_n(hostile[p], s + LONG - SHORT, SHORT));
        CHECK(!glob_match_n(hostile[p], s + LONG - SHORT, SHORT - 1));
        CHECK(!glob_match_n(hostile[p], s, 100));
    }
    free(s);
}

static void test_glob_patterns_at_one_address(void)
{
    enum { N = 64 * 1024 };
    char *s = malloc(N);
    CHECK(s != nullptr);
    if (!s)
        return;
    memset(s, 'a', N);
    s[N - 1] = 'b';

    static char pattern[300];
    memset(pattern, 0, sizeof(pattern));
    pattern[0] = '*';
    memset(pattern + 1, 'a', 200);
    pattern[201] = 'b';
    CHECK(glob_match_n(pattern, s, N));
    CHECK(glob_match_n(pattern, s, N));

    pattern[201] = 'c';
    CHECK(!glob_match_n(pattern, s, N));
    CHECK(!glob_match_n(pattern, s, N));
    s[N - 1] = 'c';
    CHECK(glob_match_n(pattern, s, N));

    memcpy(pattern, "*c", 3);
    CHECK(glob_match_n(pattern, s, N));
    s[N - 1] = 'a';
    CHECK(!glob_match_n(pattern, s, N));
    free(s);
}

static void test_glob_automaton_agrees(void)
{
    static const char *const atoms[] = { "a",     "b",   "*",    "**",  "?",  "[ab]", "[!a]",
                                         "[a-b]", "\\*", "\\[", "[",   "]",  "\\",   "[]a]",
                                         "[!]",   "-",   "[b-a]", "[\\]]" };
    static const char subject_bytes[] = { 'a', 'b', '*', '[', ']', '-', '\\', '!', '\0' };
    uint64_t state = 0x9e3779b97f4a7c15ULL;
    size_t   wrong = 0;
    for (int t = 0; t < 40000; t++) {
        char   pattern[64];
        size_t pl = 0;
        state     = state * 6364136223846793005ULL + 1442695040888963407ULL;
        for (int a = 0, atoms_n = (int)((state >> 33) % 7); a < atoms_n; a++) {
            state            = state * 6364136223846793005ULL + 1442695040888963407ULL;
            const char *atom = atoms[(state >> 33) % _Countof(atoms)];
            size_t      al   = strlen(atom);
            if (pl + al >= sizeof(pattern))
                break;
            memcpy(pattern + pl, atom, al);
            pl += al;
        }
        pattern[pl] = '\0';
        char   subject[16] = { 0 };
        state    = state * 6364136223846793005ULL + 1442695040888963407ULL;
        size_t n = (state >> 33) % sizeof(subject);
        for (size_t i = 0; i < n; i++) {
            state      = state * 6364136223846793005ULL + 1442695040888963407ULL;
            subject[i] = subject_bytes[(state >> 33) % sizeof(subject_bytes)];
        }
        if (glob_match_n(pattern, subject, n) != glob_match_linear(pattern, subject, n))
            wrong++;
    }
    CHECK_U64(wrong, 0);
}

static void test_parse_size(void)
{
    uint64_t v = 0;
    CHECK(parse_size("0", &v) && v == 0);
    CHECK(parse_size("512", &v) && v == 512);
    CHECK(parse_size("512B", &v) && v == 512);
    CHECK(parse_size("64KB", &v) && v == 65536);
    CHECK(parse_size("64kb", &v) && v == 65536);
    CHECK(parse_size("64K", &v) && v == 65536);
    CHECK(parse_size("64KiB", &v) && v == 65536);
    CHECK(parse_size("4MB", &v) && v == 4u * 1024 * 1024);
    CHECK(parse_size("1GB", &v) && v == 1024u * 1024 * 1024);
    CHECK(parse_size("1 MB", &v) && v == 1024u * 1024);

    CHECK(!parse_size("", &v));
    CHECK(!parse_size("MB", &v));
    CHECK(!parse_size("12x", &v));
    CHECK(!parse_size("12KBB", &v));
    CHECK(!parse_size("-5", &v));
    CHECK(!parse_size("99999999999999999999999", &v));
}

static void test_parse_duration(void)
{
    uint64_t v = 0;
    CHECK(parse_duration("0", &v) && v == 0);
    CHECK(parse_duration("250ms", &v) && v == 250);
    CHECK(parse_duration("5s", &v) && v == 5000);
    CHECK(parse_duration("10m", &v) && v == 600000);
    CHECK(parse_duration("2h", &v) && v == 7200000);
    CHECK(parse_duration("1 s", &v) && v == 1000);

    CHECK(!parse_duration("5", &v));
    CHECK(!parse_duration("", &v));
    CHECK(!parse_duration("s", &v));
    CHECK(!parse_duration("5sec", &v));
    CHECK(!parse_duration("5 m s", &v));
}

static void test_str_copy(void)
{
    char dst[8];
    CHECK_U64(str_copy(dst, sizeof(dst), "abc"), 3);
    CHECK_STR(dst, "abc");

    CHECK_U64(str_copy(dst, sizeof(dst), "0123456789"), 10);
    CHECK_STR(dst, "0123456");

    CHECK_U64(str_copy(dst, 0, "abc"), 3);
    CHECK_STR(dst, "0123456");
}

static void test_buf_shrink(void)
{
    buf b = BUF_INIT;

    char big[64 * 1024];
    memset(big, 'x', sizeof(big));
    CHECK_U64(buf_append(&b, big, sizeof(big)), 0);
    size_t grown = b.cap;
    CHECK(grown >= sizeof(big));

    buf_shrink(&b, 1024);
    CHECK_U64(b.cap, grown);
    CHECK_U64(b.len, sizeof(big));

    buf_reset(&b);
    CHECK_U64(b.cap, grown);

    buf_shrink(&b, 1024);
    CHECK_U64(b.cap, 0);
    CHECK(b.p == nullptr);

    CHECK_U64(buf_puts(&b, "abc"), 0);
    size_t small = b.cap;
    buf_reset(&b);
    buf_shrink(&b, small);
    CHECK_U64(b.cap, small);

    buf_free(&b);
}

static void test_buf_compact(void)
{
    buf b = BUF_INIT;

    char big[256 * 1024];
    memset(big, 'x', sizeof(big));
    CHECK_U64(buf_append(&b, big, sizeof(big)), 0);
    size_t grown = b.cap;
    CHECK(grown >= sizeof(big));

    b.len = 100;
    buf_compact(&b, 1024);
    CHECK_U64(b.len, 100);
    CHECK(b.cap >= 1024 && b.cap < grown);
    CHECK(b.p != nullptr);
    for (size_t i = 0; i < b.len; i++)
        CHECK(b.p[i] == 'x');

    CHECK_U64(buf_append(&b, big, 8192), 0);
    size_t held = b.len;
    buf_compact(&b, 16);
    CHECK_U64(b.len, held);
    CHECK(b.cap >= held);

    buf_reset(&b);
    CHECK_U64(buf_append(&b, big, 4096), 0);
    buf_compact(&b, 4096);
    size_t settled = b.cap;
    buf_compact(&b, 4096);
    CHECK_U64(b.cap, settled);
    buf_compact(&b, 4096);
    CHECK_U64(b.cap, settled);

    buf empty = BUF_INIT;
    buf_compact(&empty, 4096);
    CHECK_U64(empty.cap, 0);
    CHECK(empty.p == nullptr);

    buf zero = BUF_INIT;
    CHECK_U64(buf_append(&zero, big, 4096), 0);
    buf_reset(&zero);
    buf_compact(&zero, 0);
    CHECK(zero.p == nullptr);
    CHECK_U64(zero.cap, 0);
    CHECK_U64(buf_append(&zero, "x", 1), 0);
    CHECK_U64(zero.len, 1);
    buf_free(&zero);

    buf_free(&b);
}

static void test_buf_shrink_decays_after_spike(void)
{
    enum { SPIKE = 512 * 1024, NORMAL = 32 * 1024 };
    static char data[SPIKE];
    memset(data, 'x', sizeof(data));

    buf b = BUF_INIT;

    CHECK_U64(buf_append(&b, data, SPIKE), 0);
    size_t spiked = b.cap;
    CHECK(spiked >= SPIKE);

    size_t keep = 2 * b.len;
    buf_reset(&b);
    buf_shrink(&b, keep);
    CHECK_U64(b.cap, spiked);

    CHECK_U64(buf_append(&b, data, NORMAL), 0);
    keep = 2 * b.len;
    buf_reset(&b);
    buf_shrink(&b, keep);
    CHECK(b.cap < spiked);

    for (int i = 0; i < 4; i++) {
        CHECK_U64(buf_append(&b, data, NORMAL), 0);
        keep = 2 * b.len;
        buf_reset(&b);
        buf_shrink(&b, keep);
    }
    size_t settled = b.cap;
    CHECK(settled >= NORMAL);
    CHECK(settled < spiked);

    for (int i = 0; i < 4; i++) {
        CHECK_U64(buf_append(&b, data, NORMAL), 0);
        keep = 2 * b.len;
        buf_reset(&b);
        buf_shrink(&b, keep);
        CHECK_U64(b.cap, settled);
    }

    buf_free(&b);
}

static void test_utf8_cut(void)
{
    CHECK_U64(utf8_cut("abc", 3, 10), 3);
    CHECK_U64(utf8_cut("abc", 3, 3), 3);

    CHECK_U64(utf8_cut("abcdef", 6, 4), 4);

    CHECK_U64(utf8_cut("\xC3\xA9" "x", 3, 1), 0);
    CHECK_U64(utf8_cut("\xC3\xA9" "x", 3, 2), 2);

    const char *emoji = "ab" "\xF0\x9F\x94\xA5" "cd";
    CHECK_U64(utf8_cut(emoji, 8, 3), 2);
    CHECK_U64(utf8_cut(emoji, 8, 4), 2);
    CHECK_U64(utf8_cut(emoji, 8, 5), 2);
    CHECK_U64(utf8_cut(emoji, 8, 6), 6);
    CHECK_U64(utf8_cut(emoji, 8, 7), 7);

    CHECK_U64(utf8_cut("\xC3\xA9", 2, 0), 0);
    CHECK_U64(utf8_cut("\x80\x80\x80", 3, 2), 0);

    static const char BINARY[] = "\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80";
    CHECK_U64(utf8_cut(BINARY, 10, 8), 5);
}

static size_t written_len(const char *s, size_t n, bool json)
{
    buf b  = BUF_INIT;
    int rc = json ? buf_append_json_escaped(&b, s, n) : buf_append_utf8_fixed(&b, s, n);
    CHECK(rc == 0);
    size_t len = b.len;
    buf_free(&b);
    return len;
}

static void test_text_cut(void)
{
    static const char *const PART[] = { "a", " ", "\x7f", "\"", "\\", "\n", "\r", "\t", "\b", "\f",
                                        "\x01", "\x1f", "\xC3\xA9", "\xE2\x82\xAC",
                                        "\xF0\x9F\x94\xA5", "\xC3", "\xF0\x9F", "\xA9", "\xFF" };
    uint32_t x = 2463534242u;
    for (int round = 0; round < 40; round++) {
        buf in = BUF_INIT;
        for (int i = 0; i < 40; i++) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            CHECK(buf_puts(&in, PART[x % _Countof(PART)]) == 0);
        }
        for (int json = 0; json < 2; json++) {
            bool   ok = true;
            size_t n  = 0;
            for (size_t cap = 0; n < in.len && ok; cap++) {
                n  = text_cut(in.p, in.len, cap, json);
                ok = n <= in.len && written_len(in.p, n, json) <= cap;
                if (n < in.len) {
                    size_t seq = utf8_seq_len((const unsigned char *)in.p + n, in.len - n);
                    ok         = ok && written_len(in.p, n + (seq ? seq : 1), json) > cap;
                }
            }
            CHECK(ok);
        }
        buf_free(&in);
    }
    CHECK_U64(text_cut("", 0, 10, true), 0);
    CHECK_U64(text_cut("abc", 3, SIZE_MAX, true), 3);
}

static void test_utf8_valid(void)
{
    for (size_t n = 0; n <= 40; n++) {
        char *s = malloc(n ? n : 1);
        CHECK(s != nullptr);
        if (!s)
            return;
        memset(s, 'a', n);
        CHECK(text_ascii(s, n));
        CHECK(utf8_valid(s, n));
        for (size_t at = 0; at < n; at++) {
            memset(s, 'a', n);
            s[at] = (char)0xE9;
            CHECK(!text_ascii(s, n));
            CHECK(!utf8_valid(s, n));
            if (at + 1 == n)
                continue;
            memcpy(s + at, "\xC3\xA9", 2);
            CHECK(!text_ascii(s, n));
            CHECK(utf8_valid(s, n));
            for (size_t bad = at + 2; bad < n; bad++) {
                s[bad] = (char)0xE9;
                CHECK(!utf8_valid(s, n));
                s[bad] = 'a';
            }
        }
        free(s);
    }
    CHECK(utf8_valid("caf\xC3\xA9 ok", 8));
    CHECK(utf8_valid("ab\xF0\x9F\x94\xA5" "cd", 8));
    CHECK(!utf8_valid("ab\xF0\x9F\x94" "cd", 7));
    CHECK(!utf8_valid("\xC0\xAF", 2));
    CHECK(!utf8_valid("\xED\xA0\x80", 3));
}

static void test_buf_append_utf8_fixed(void)
{
    buf b = {};
    CHECK(buf_append_utf8_fixed(&b, "caf\xC3\xA9", 5) == 0);
    CHECK_MEM(b.p, b.len, "caf\xC3\xA9");
    buf_reset(&b);
    CHECK(buf_append_utf8_fixed(&b, "a\xE9z\xF0\x9F", 5) == 0);
    CHECK_MEM(b.p, b.len, "a\xEF\xBF\xBDz\xEF\xBF\xBD\xEF\xBF\xBD");
    buf_reset(&b);
    CHECK(buf_append_utf8_fixed(&b, "", 0) == 0);
    CHECK_U64(b.len, 0);
    buf_free(&b);
}

static void test_url_roundtrip(void)
{
    static const char *CASES[] = {
        "loki", "loki,gcp", "a b", "a+b", "a%b", "a=b&c", "\xc3\xa9", "",
    };
    for (size_t i = 0; i < _Countof(CASES); i++) {
        char enc[256], dec[256];
        CHECK(url_escape_query(enc, sizeof(enc), CASES[i]));
        CHECK(url_unescape(dec, sizeof(dec), enc, strlen(enc)));
        CHECK_STR(dec, CASES[i]);
    }
}

static void test_parse_port(void)
{
    uint16_t p = 0;
    CHECK(parse_port("80", &p));
    CHECK_U64(p, 80);
    CHECK(parse_port("65535", &p));
    CHECK_U64(p, 65535);
    CHECK(parse_port("007", &p));
    CHECK_U64(p, 7);
    CHECK(!parse_port("0", &p));
    CHECK(!parse_port("65536", &p));
    CHECK(!parse_port("70000", &p));
    CHECK(!parse_port("8a", &p));
    CHECK(!parse_port("", &p));
    CHECK(!parse_port(" 80", &p));
    CHECK(!parse_port(nullptr, &p));
}

static void test_url_unescape_rejects(void)
{
    char dst[64];
    CHECK(!url_unescape(dst, sizeof(dst), "%zz", 3));
    CHECK(!url_unescape(dst, sizeof(dst), "%4", 2));
    CHECK(!url_unescape(dst, sizeof(dst), "%", 1));
    char small[4];
    CHECK(!url_unescape(small, sizeof(small), "abcdef", 6));

    CHECK(url_unescape(dst, sizeof(dst), "a+b", 3));
    CHECK_STR(dst, "a b");
}

static void test_url_unescape_empties_on_refusal(void)
{
    char dst[64];

    str_copy(dst, sizeof(dst), "an-earlier-agents-sinks");
    CHECK(!url_unescape(dst, sizeof(dst), "loki,%zz", 8));
    CHECK_STR(dst, "");

    str_copy(dst, sizeof(dst), "an-earlier-agents-sinks");
    CHECK(!url_unescape(dst, sizeof(dst), "loki,%", 6));
    CHECK_STR(dst, "");

    char small[4];
    str_copy(small, sizeof(small), "abc");
    CHECK(!url_unescape(small, sizeof(small), "abcdef", 6));
    CHECK_STR(small, "");

    CHECK(!url_unescape(dst, 0, "a", 1));
}

static void test_url_query_get(void)
{
    static const char Q[] = "node=kind-worker&sinks=loki%2Cgcp&empty=";
    char               v[128];

    CHECK(url_query_get(Q, sizeof(Q) - 1, "node", v, sizeof(v)));
    CHECK_STR(v, "kind-worker");
    CHECK(url_query_get(Q, sizeof(Q) - 1, "sinks", v, sizeof(v)));
    CHECK_STR(v, "loki,gcp");
    CHECK(url_query_get(Q, sizeof(Q) - 1, "empty", v, sizeof(v)));
    CHECK_STR(v, "");

    CHECK(!url_query_get(Q, sizeof(Q) - 1, "absent", v, sizeof(v)));
    CHECK(!url_query_get(Q, sizeof(Q) - 1, "nod", v, sizeof(v)));
    CHECK(!url_query_get(Q, sizeof(Q) - 1, "sink", v, sizeof(v)));
    CHECK(!url_query_get("", 0, "node", v, sizeof(v)));
}

static void test_base64_decode(void)
{
    unsigned char out[64];

    const struct {
        const char *in;
        const char *want;
    } OK[] = {
        { "", "" },           { "Zg==", "f" },        { "Zm8=", "fo" },
        { "Zm9v", "foo" },    { "Zm9vYg==", "foob" }, { "Zm9vYmE=", "fooba" },
        { "Zm9vYmFy", "foobar" },
    };
    for (size_t i = 0; i < _Countof(OK); i++) {
        ssize_t n = base64_decode(out, sizeof(out), OK[i].in, strlen(OK[i].in));
        CHECK(n >= 0);
        CHECK_U64((uint64_t)(n < 0 ? 0 : n), strlen(OK[i].want));
        if (n > 0)
            CHECK_MEM(out, (size_t)n, OK[i].want);
    }

    CHECK_U64((uint64_t)base64_decode(out, sizeof(out), "Zg", 2), 1);
    CHECK_MEM(out, 1, "f");
    CHECK_U64((uint64_t)base64_decode(out, sizeof(out), "Zm8", 3), 2);
    CHECK_MEM(out, 2, "fo");

    unsigned char standard[8], urlsafe[8];
    CHECK_U64((uint64_t)base64_decode(standard, sizeof(standard), "++//", 4), 3);
    CHECK_U64((uint64_t)base64_decode(urlsafe, sizeof(urlsafe), "--__", 4), 3);
    CHECK(memcmp(standard, urlsafe, 3) == 0);
    CHECK_U64(standard[0], 0xfb);

    const unsigned char raw[] = { 0x00, 0xff, 0x0a, 0x0d, 0x80, 0x7f };
    CHECK_U64((uint64_t)base64_decode(out, sizeof(out), "AP8KDYB/", 8), sizeof(raw));
    CHECK(memcmp(out, raw, sizeof(raw)) == 0);

    CHECK(base64_decode(out, sizeof(out), "Zm9v!", 5) < 0);
    CHECK(base64_decode(out, sizeof(out), "Zm 9v", 5) < 0);
    CHECK(base64_decode(out, sizeof(out), "Zm9vZ", 5) < 0);
    CHECK(base64_decode(out, sizeof(out), "Zh==", 4) < 0);
    CHECK(base64_decode(out, 2, "Zm9vYmFy", 8) < 0);
}

static void test_base64_encode(void)
{
    char out[64];

    const struct {
        const char *in;
        const char *want;
    } OK[] = {
        { "", "" },           { "f", "Zg==" },        { "fo", "Zm8=" },
        { "foo", "Zm9v" },    { "foob", "Zm9vYg==" }, { "fooba", "Zm9vYmE=" },
        { "foobar", "Zm9vYmFy" },
    };
    for (size_t i = 0; i < _Countof(OK); i++) {
        ssize_t n = base64_encode(out, sizeof(out), OK[i].in, strlen(OK[i].in));
        CHECK_U64((uint64_t)(n < 0 ? 0 : n), strlen(OK[i].want));
        CHECK_STR(out, OK[i].want);
    }

    CHECK(base64_encode(out, sizeof(out), "elastic:s3cr3t", 14) == 20);
    CHECK_STR(out, "ZWxhc3RpYzpzM2NyM3Q=");

    const unsigned char raw[] = { 0x00, 0xff, 0x0a, 0x0d, 0x80, 0x7f };
    CHECK(base64_encode(out, sizeof(out), raw, sizeof(raw)) == 8);
    CHECK_STR(out, "AP8KDYB/");

    unsigned char back[64];
    ssize_t       n = base64_encode(out, sizeof(out), raw, sizeof(raw));
    CHECK_U64((uint64_t)base64_decode(back, sizeof(back), out, (size_t)n), sizeof(raw));
    CHECK(memcmp(back, raw, sizeof(raw)) == 0);

    char tight[9];
    CHECK(base64_encode(tight, sizeof(tight), "foobar", 6) == 8);
    CHECK_STR(tight, "Zm9vYmFy");
    CHECK(base64_encode(tight, 8, "foobar", 6) < 0);
    CHECK(base64_encode(tight, 0, "", 0) < 0);
}

static void test_hex64_put(void)
{
    char got[17], want[17];
    CHECK_U64(hex64_put(got, 0), 1);
    CHECK(got[0] == '0');
    for (unsigned bits = 1; bits <= 64; bits++) {
        uint64_t low  = UINT64_C(1) << (bits - 1);
        uint64_t high = bits == 64 ? UINT64_MAX : (UINT64_C(1) << bits) - 1;
        uint64_t mid  = low | (UINT64_C(0x0123456789abcdef) & (low - 1));
        for (int k = 0; k < 3; k++) {
            uint64_t v = k == 0 ? low : k == 1 ? high : mid;
            int      n = snprintf(want, sizeof(want), "%llx", (unsigned long long)v);
            CHECK_U64(hex64_put(got, v), (uint64_t)n);
            CHECK(memcmp(got, want, (size_t)n) == 0);
        }
    }
}

static void test_mem_eq(void)
{
    for (size_t n = 0; n <= 40; n++) {
        char *a = malloc(n + 1), *b = malloc(n + 1);
        CHECK(a != nullptr && b != nullptr);
        if (!a || !b) {
            free(a);
            free(b);
            return;
        }
        for (size_t i = 0; i < n; i++)
            a[i] = b[i] = (char)('a' + i % 26);
        bool ok = mem_eq(a, b, n);
        for (size_t at = 0; at < n && ok; at++) {
            b[at] ^= 0x20;
            ok = !mem_eq(a, b, n) && mem_eq(a, b, at);
            b[at] ^= 0x20;
        }
        CHECK(ok);
        free(a);
        free(b);
    }
}

static void test_mem_same(void)
{
    static const size_t lengths[] = {
        0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 257, 258, 287, 288, 512
    };
    for (size_t j = 0; j < _Countof(lengths); j++) {
        size_t n = lengths[j];
        for (size_t pad = 0; pad < 8; pad++) {
            // End both allocations exactly at the comparison bound.
            size_t other = (pad * 3 + 1) % 8;
            char *x = malloc(n + pad + 8), *y = malloc(n + other + 8);
            CHECK(x && y);
            if (!x || !y) {
                free(x);
                free(y);
                return;
            }
            char *a = x + pad + 8, *b = y + other + 8;
            for (size_t i = 0; i < n; i++)
                a[i] = b[i] = (char)(i * 197);
            CHECK_U64(mem_same(a, b, n), n);
            // Keep later mismatches in place to test the first one.
            for (size_t i = n; i-- > 0;) {
                b[i] ^= (char)(1u << (i % 8));
                CHECK_U64(mem_same(a, b, n), i);
            }
            free(x);
            free(y);
        }
    }
}

static void test_mem_find(void)
{
    for (size_t pad = 0; pad < 16; pad++) {
        for (size_t n = 0; n <= 196; n++) {
            size_t bytes = pad + n;
            char *block = malloc(bytes ? bytes : 1);
            CHECK(block != nullptr);
            if (!block)
                return;
            char *s = block + pad;
            for (int high = 0; high <= 1; high++) {
                const char needle = high ? (char)0xe2 : '\n';
                const char other  = high ? (char)0x62 : 'x';
                memset(block, needle, pad);
                memset(s, other, n);
                bool ok = mem_find(s, (unsigned char)needle, n) == nullptr;
                for (size_t at = 0; at < n && ok; at++) {
                    s[at] = needle;
                    ok    = mem_find(s, (unsigned char)needle, n) == s + at;
                    if (ok && at + 1 < n) {
                        s[n - 1] = needle;
                        ok       = mem_find(s, (unsigned char)needle, n) == s + at;
                        s[n - 1] = other;
                    }
                    ok    = ok && mem_find(s, (unsigned char)needle, at) == nullptr;
                    s[at] = other;
                }
                CHECK(ok);
            }
            free(block);
        }
    }
    static char longer[5000];
    memset(longer, 'a', sizeof(longer));
    longer[4321] = '\n';
    CHECK(mem_find(longer, '\n', sizeof(longer)) == longer + 4321);
    CHECK(mem_find(longer, '\n', 4321) == nullptr);
    CHECK(mem_find(longer + 1, 'a', 0) == nullptr);
}

static void test_fnv1a64_vectors(void)
{
    CHECK_U64(fnv1a64("", 0), UINT64_C(0xcbf29ce484222325));
    CHECK_U64(fnv1a64("a", 1), UINT64_C(0xaf63dc4c8601ec8c));
    CHECK_U64(fnv1a64("foobar", 6), UINT64_C(0x85944171f73967e8));
    CHECK(fnv1a64("foobar", 5) != fnv1a64("foobar", 6));
    CHECK(fnv1a64("a\0b", 3) != fnv1a64("a\0c", 3));
}

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#  define TEST_ALLOCATOR_ABORTS 1
#elif defined(__has_feature)
#  if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#    define TEST_ALLOCATOR_ABORTS 1
#  endif
#endif

static void test_an_allocation_refused_is_no_block(void)
{
#if defined(TEST_ALLOCATOR_ABORTS)
    printf("  (skipped: a sanitizer's allocator ends the process where another refuses)\n");
#else
    if (!memstat_counting()) {
        printf("  (skipped: a build that does not count allocations)\n");
        return;
    }
    volatile size_t never = SIZE_MAX / 2;
    memstat_counts  before, after;
    memstat_read(&before);
    uint64_t live = memstat_live_blocks();

    void *a = malloc(never);
    void *b = calloc(never, 1);
    void *c = realloc(nullptr, never);
    CHECK(a == nullptr && b == nullptr && c == nullptr);
    memstat_read(&after);
    CHECK_U64(after.mallocs, before.mallocs);
    CHECK_U64(after.callocs, before.callocs);
    CHECK_U64(after.frees, before.frees);
    CHECK_U64(memstat_live_blocks(), live);

    char *p = malloc(16);
    CHECK(p != nullptr);
    CHECK_U64(memstat_live_blocks(), live + 1);
    void *q = realloc(p, never);
    CHECK(q == nullptr);
    CHECK_U64(memstat_live_blocks(), live + 1);
    free(p);
    CHECK_U64(memstat_live_blocks(), live);
#endif
}

static void test_the_heap_is_known_where_it_is_read(void)
{
    void *held = malloc(4096);
    CHECK(held != nullptr);
    memstat_heap h;
    memstat_heap_read(&h);
    if (!memstat_heap_known())
        CHECK_U64(h.in_use + h.heap_free + h.mmapped + h.releasable + h.arena, 0);
    else
        CHECK(h.in_use >= 4096);
    free(held);
}

static void test_the_limiters_own_line_is_counted(void)
{
    char path[] = "/tmp/logagent-test-log-XXXXXX";
    int  to     = mkstemp(path);
    int  keep   = dup(STDERR_FILENO);
    CHECK(keep >= 0 && to >= 0);
    if (keep < 0 || to < 0)
        return;
    unlink(path);
    fflush(stderr);
    CHECK(dup2(to, STDERR_FILENO) >= 0);

    log_level was = log_get_level();
    log_set_level(LOG_INFO);
    mono_advance(60000);
    log_info("the limiter's line for what came before, if it owes one");
    off_t from = lseek(to, 0, SEEK_CUR);
    mono_advance(60000);
    uint64_t dropped = log_suppressed_count();
    for (unsigned k = 0; k < 400; k++)
        log_info("flood %u", k);
    uint64_t dropped2 = log_suppressed_count();
    uint64_t w = log_said_count(LOG_WARN), i = log_said_count(LOG_INFO);
    mono_advance(60000);
    log_info("the one that gets through, behind the limiter's line");
    uint64_t w2 = log_said_count(LOG_WARN), i2 = log_said_count(LOG_INFO);
    log_info("and one more, with nothing dropped before it");
    uint64_t w3 = log_said_count(LOG_WARN);
    log_set_level(was);

    CHECK(dup2(keep, STDERR_FILENO) >= 0);
    close(keep);

    static char text[256 * 1024];
    ssize_t     n = pread(to, text, sizeof(text) - 1, from);
    close(to);
    CHECK(n > 0);
    text[n > 0 ? n : 0] = '\0';
    const char *line    = strstr(text, "log rate limit exceeded, suppressed ");
    CHECK(line != nullptr);
    CHECK(line && strstr(line + 1, "log rate limit exceeded") == nullptr);

    CHECK(dropped2 >= dropped + 150);
    CHECK_U64(i2, i + 1);
    CHECK_U64(w2, w + 1);
    CHECK_U64(w3, w2);
}

static void test_log_messages_are_counted_by_level(void)
{
    int keep = dup(STDERR_FILENO);
    int null = open("/dev/null", O_WRONLY | O_CLOEXEC);
    CHECK(keep >= 0 && null >= 0);
    if (keep < 0 || null < 0)
        return;
    fflush(stderr);
    CHECK(dup2(null, STDERR_FILENO) >= 0);

    log_level was = log_get_level();
    log_set_level(LOG_INFO);
    uint64_t e = log_said_count(LOG_ERROR), w = log_said_count(LOG_WARN);
    uint64_t i = log_said_count(LOG_INFO), d = log_said_count(LOG_DEBUG);
    log_warn("counted as a warning");
    log_info("counted as information");
    log_info("and again");
    log_debug("below the level, and not said");
    uint64_t dropped = log_suppressed_count();
    for (unsigned k = 0; k < 400; k++)
        log_error("flood %u", k);
    uint64_t e2 = log_said_count(LOG_ERROR), w2 = log_said_count(LOG_WARN);
    uint64_t i2 = log_said_count(LOG_INFO), d2 = log_said_count(LOG_DEBUG);
    uint64_t dropped2 = log_suppressed_count();
    log_set_level(LOG_DEBUG);
    log_msg(LOG_DEBUG, "said once the level allows it");
    uint64_t d3 = log_said_count(LOG_DEBUG);
    log_set_level(LOG_WARN);
    log_info("below the level");
    log_msg(LOG_DEBUG, "and so is this");
    uint64_t i3 = log_said_count(LOG_INFO), d4 = log_said_count(LOG_DEBUG);
    log_set_level(was);

    CHECK(dup2(keep, STDERR_FILENO) >= 0);
    close(keep);
    close(null);

    CHECK_U64(w2, w + 1);
    CHECK_U64(i2, i + 2);
    CHECK_U64(d2, d);
    CHECK_U64(e2, e + 400);
    CHECK(dropped2 >= dropped + 150);
    CHECK_U64(d3, d + 1);
    CHECK_U64(i3, i2);
    CHECK_U64(d4, d3);
    CHECK_U64(log_said_count((log_level)99), 0);
}

static void test_a_file_error_has_its_cause(void)
{
    static const struct {
        int         err;
        const char *cause;
    } CASE[] = {
        { EACCES, "permission" },  { EPERM, "permission" },   { ENOENT, "missing" },
        { ENOTDIR, "missing" },    { EMFILE, "descriptors" }, { ENFILE, "descriptors" },
        { ENOSPC, "no_space" },    { EDQUOT, "no_space" },    { EROFS, "read_only" },
        { ENOMEM, "memory" },      { 0, "memory" },           { EIO, "io" },
        { ESTALE, "io" },          { EINVAL, "other" },       { ELOOP, "other" },
        { EFBIG, "other" },        { ENAMETOOLONG, "other" },
    };
    for (size_t i = 0; i < sizeof(CASE) / sizeof(CASE[0]); i++)
        CHECK_STR(file_error_name(file_error_of(CASE[i].err)), CASE[i].cause);

    for (unsigned i = 0; i < FILE_ERR_CAUSES; i++) {
        const char *name = file_error_name((file_error)i);
        CHECK(name != nullptr && *name != '\0');
        for (unsigned j = 0; j < i; j++)
            CHECK(strcmp(name, file_error_name((file_error)j)) != 0);
    }
    CHECK_STR(file_error_name(FILE_ERR_CAUSES), "other");
}

void suite_util(void)
{
    test_run("util/a-file-error-has-its-cause", test_a_file_error_has_its_cause);
    test_run("base64/decode", test_base64_decode);
    test_run("base64/encode", test_base64_encode);
    test_run("arena/basic", test_arena_basic);
    test_run("arena/tail", test_arena_tail);
    test_run("arena/rewind", test_arena_rewind);
    test_run("arena/large-alloc", test_arena_large_alloc);
    test_run("arena/reset", test_arena_reset);
    test_run("arena/reset-releases-a-big-first-block",
             test_arena_reset_releases_a_big_first_block);
    test_run("buf/basic", test_buf_basic);
    test_run("buf/large-growth", test_buf_large_growth);
    test_run("buf/large-printf", test_buf_large_printf);
    test_run("json/escape", test_json_escape);
    test_run("json/escape-across-words", test_json_escape_across_words);
    test_run("json/escape-every-length", test_json_escape_every_length);
    test_run("swar/helpers", test_swar_helpers);
    test_run("rfc3339/parse", test_rfc3339_parse);
    test_run("util/mem-copy", test_mem_copy);
    test_run("util/label-copy", test_label_copy);
    test_run("rfc3339/reject", test_rfc3339_reject);
    test_run("rfc3339/format", test_rfc3339_format);
    test_run("rfc3339/parse-two-clocks", test_rfc3339_parse_two_clocks);
    test_run("rfc3339/format-second-after-second", test_rfc3339_format_second_after_second);
    test_run("util/u64-decimal", test_u64_decimal);
    test_run("util/u64-decimal-every-width", test_u64_decimal_every_width);
    test_run("util/token-file-read", test_token_file_read);
    test_run("util/log-messages-are-counted-by-level", test_log_messages_are_counted_by_level);
    test_run("util/the-limiters-own-line-is-counted", test_the_limiters_own_line_is_counted);
    test_run("util/the-heap-is-known-where-it-is-read", test_the_heap_is_known_where_it_is_read);
    test_run("util/an-allocation-refused-is-no-block", test_an_allocation_refused_is_no_block);
    test_run("util/fnv1a64-vectors", test_fnv1a64_vectors);
    test_run("rfc3339/format-local", test_rfc3339_format_local);
    test_run("rfc3339/roundtrip", test_rfc3339_roundtrip);
    test_run("glob", test_glob);
    test_run("glob-classes", test_glob_classes);
    test_run("glob-bounded", test_glob_bounded);
    test_run("glob-hostile-patterns", test_glob_hostile_patterns);
    test_run("glob-patterns-at-one-address", test_glob_patterns_at_one_address);
    test_run("glob-automaton-agrees", test_glob_automaton_agrees);
    test_run("parse_size", test_parse_size);
    test_run("parse_duration", test_parse_duration);
    test_run("str_copy", test_str_copy);
    test_run("buf/shrink", test_buf_shrink);
    test_run("buf/compact", test_buf_compact);
    test_run("buf/shrink-decays-after-spike", test_buf_shrink_decays_after_spike);
    test_run("utf8_cut", test_utf8_cut);
    test_run("text_cut", test_text_cut);
    test_run("utf8_valid", test_utf8_valid);
    test_run("buf_append_utf8_fixed", test_buf_append_utf8_fixed);
    test_run("mem_find/agrees-with-a-byte-loop", test_mem_find);
    test_run("mem_eq/agrees-with-memcmp", test_mem_eq);
    test_run("mem_same/first-difference", test_mem_same);
    test_run("url/roundtrip", test_url_roundtrip);
    test_run("url/unescape-rejects", test_url_unescape_rejects);
    test_run("util/parse-port", test_parse_port);
    test_run("util/hex64-put", test_hex64_put);
    test_run("url/unescape-empties-on-refusal", test_url_unescape_empties_on_refusal);
    test_run("url/query-get", test_url_query_get);
}
