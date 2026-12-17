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

/* 2026-08-21T00:00:00Z, computed independently of the code under test:
 * 20686 days since the epoch * 86400. */
#define T_20260821 UINT64_C(1787270400)

static void test_arena_basic(void)
{
    arena a;
    arena_init(&a, 1024);

    char *p1 = arena_alloc(&a, 10);
    char *p2 = arena_alloc(&a, 10);
    CHECK(p1 != nullptr && p2 != nullptr);
    CHECK(p2 >= p1 + 10);
    CHECK_U64((uintptr_t)p1 % 16, 0); /* 16-byte alignment */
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

static void test_arena_large_alloc(void)
{
    arena a;
    arena_init(&a, 1024);

    /* A small allocation, then one far larger than a block: the big one must
     * get its own block without discarding the room left in the current one. */
    char *small = arena_alloc(&a, 16);
    CHECK(small != nullptr);
    memset(small, 'x', 16);

    char *big = arena_alloc(&a, 100000);
    CHECK(big != nullptr);
    memset(big, 'y', 100000);

    char *after = arena_alloc(&a, 16);
    CHECK(after != nullptr);
    /* The follow-up allocation should still come from the original block. */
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
    CHECK(arena_alloc(&a, 16) != nullptr); /* still usable */
    arena_free(&a);
}

/* One oversized allocation is given a block of its own, spliced in behind the
 * head so that a reset can free it. Asked for first, when there is no head to
 * splice behind, it used to become the head itself -- and a reset only frees
 * what is after the head, so that block was pinned for the arena's life. One
 * pathological line arriving before any other held its megabytes for the life
 * of the process, where the same line arriving second did not. */
static void test_arena_reset_releases_a_big_first_block(void)
{
    arena a;
    arena_init(&a, 1024);
    CHECK(arena_alloc(&a, 512 * 1024) != nullptr); /* the very first request */
    size_t big = arena_bytes(&a);
    CHECK(big > 512 * 1024);

    arena_reset(&a);
    CHECK(arena_bytes(&a) < big);
    CHECK(arena_bytes(&a) < 64 * 1024);

    /* Still an arena afterwards, and a later reset still gives the block back. */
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

    buf_consume(&b, 100); /* over-consume empties rather than underflows */
    CHECK_U64(b.len, 0);

    buf_reset(&b);
    CHECK_U64(b.len, 0);
    CHECK(b.cap > 0); /* reset keeps capacity */
    buf_free(&b);
    CHECK(b.p == nullptr);
    CHECK_U64(b.cap, 0);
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
    check_escape("del\x7f", 4, "del\x7f"); /* 0x7f needs no escape in JSON */

    /* Embedded NULs are legal in a log line and must survive as an escape. */
    check_escape("a\0b", 3, "a\\u0000b");

    /* Valid UTF-8 passes through untouched. */
    check_escape("h\xC3\xA9llo", 6, "h\xC3\xA9llo");
    check_escape("\xE2\x82\xAC", 3, "\xE2\x82\xAC");         /* euro sign */
    check_escape("\xF0\x9F\x98\x80", 4, "\xF0\x9F\x98\x80"); /* emoji */

    /* Invalid sequences become U+FFFD, one per offending byte, so that a
     * container emitting binary garbage cannot produce an unparseable batch. */
    check_escape("\xff", 1, "\xEF\xBF\xBD");
    check_escape("\xC3", 1, "\xEF\xBF\xBD");                        /* truncated 2-byte */
    check_escape("\xC0\xAF", 2, "\xEF\xBF\xBD\xEF\xBF\xBD");        /* overlong */
    check_escape("\xED\xA0\x80", 3,                                 /* surrogate half */
                 "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD");
    check_escape("ok\xffgo", 5, "ok\xEF\xBF\xBDgo");
}

/* The escaper decides first whether a string needs escaping at all, and how
 * it reads and copies one depends on the string's length: under a word in
 * overlapping halves, a word or more with the last word read from the end,
 * sixteen or more a block at a time with the last block read from the end,
 * and the copy in halves again up to thirty-two bytes. So every length that
 * crosses one of those lines, with nothing to escape and with one byte of
 * each kind at every position -- the bytes either side of the control range
 * and of ASCII's end among them -- from a heap block of exactly that length,
 * so the address sanitizer objects to a read past it, and into a buffer that
 * already holds something, so a copy that lands in the wrong place shows. */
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
                    else if (c == 0x80 || c == 0xff) /* neither begins a character */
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

/* The escaper scans a word at a time and finishes by the byte, so a byte that
 * needs attention must be found wherever it falls: in the first word, in a
 * word's last lane, in the next word's first, in the tail. Every class of
 * such byte at every offset across three words, against a reference that
 * only ever looks at one byte. */
static void test_json_escape_across_words(void)
{
    static const unsigned char SPECIAL[] = { '"', '\\', '\n', 0x01, 0x80, 0xC3 };
    for (size_t s = 0; s < _Countof(SPECIAL); s++) {
        for (size_t at = 0; at < 20; at++) {
            char in[24];
            memset(in, 'x', sizeof in);
            in[at] = (char)SPECIAL[s];
            if (SPECIAL[s] == 0xC3)
                in[at + 1] = (char)0xA9; /* a whole "é": the lead byte is not an error */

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
                else if (c == 0x80) /* a lone continuation byte is not UTF-8 */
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
    /* Runs and hits at every offset of a small buffer, crossing the word
     * boundaries, against what a byte loop answers. */
    char s[40];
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

    /* Exact means the lanes beside a hit stay dark: the byte above the
     * wanted one, the byte below it, and a high byte, each next to a hit. */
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

    /* Eight digits fold to their number; anything that is not a digit in
     * the word is refused, whichever lane it sits in. */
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

    /* Every byte value alone in a word of label bytes, against the rule. */
    for (int c = 0; c < 256; c++) {
        char w[8];
        memcpy(w, "aZ09__zA", 8);
        w[3] = (char)c;
        uint64_t v;
        memcpy(&v, w, 8);
        bool want = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    c == '_';
        CHECK(swar_all_label_bytes(v) == want);
    }
}

/* mem_copy at every length to forty, from and to every offset in a word,
 * against memcpy, with the bytes on either side of the destination left as
 * they were. */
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

static void test_rfc3339_parse(void)
{
    uint64_t ns = 0;

    CHECK(rfc3339_parse("1970-01-01T00:00:00Z", 20, &ns));
    CHECK_U64(ns, 0);

    CHECK(rfc3339_parse("2000-01-01T00:00:00Z", 20, &ns));
    CHECK_U64(ns, UINT64_C(946684800) * 1000000000u);

    CHECK(rfc3339_parse("2026-08-21T00:00:00Z", 20, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u);

    /* Full CRI precision. */
    CHECK(rfc3339_parse("2026-08-21T00:00:00.123456789Z", 30, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 123456789u);

    /* Fewer fractional digits scale correctly. */
    CHECK(rfc3339_parse("2026-08-21T00:00:00.5Z", 22, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 500000000u);
    CHECK(rfc3339_parse("2026-08-21T00:00:00.000000001Z", 30, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 1u);

    /* More than nanosecond precision truncates rather than failing. */
    CHECK(rfc3339_parse("2026-08-21T00:00:00.1234567891Z", 31, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 123456789u);

    /* Numeric offsets, with and without the colon. */
    CHECK(rfc3339_parse("2026-08-21T02:00:00+02:00", 25, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u);
    CHECK(rfc3339_parse("2026-08-20T22:00:00-0200", 24, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u);

    /* Lowercase t/z and a space separator are all seen in the wild. */
    CHECK(rfc3339_parse("2026-08-21t00:00:00z", 20, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u);
    CHECK(rfc3339_parse("2026-08-21 00:00:00Z", 20, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u);

    /* Leap second clamps instead of being rejected. */
    CHECK(rfc3339_parse("2016-12-31T23:59:60Z", 20, &ns));
    CHECK_U64(ns, UINT64_C(1483228799) * 1000000000u);

    /* Leap-year handling. */
    CHECK(rfc3339_parse("2024-02-29T00:00:00Z", 20, &ns));
    CHECK(!rfc3339_parse("2023-02-29T00:00:00Z", 20, &ns));
    CHECK(!rfc3339_parse("2100-02-29T00:00:00Z", 20, &ns)); /* not a leap year */

    /* The same-second memo: one prefix, several tails, one of them garbage.
     * A bad tail after a cached prefix must fail without poisoning it. */
    CHECK(rfc3339_parse("2026-08-21T00:00:00.100000000Z", 30, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 100000000u);
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.1x", 22, &ns));
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.", 20, &ns));
    CHECK(rfc3339_parse("2026-08-21T00:00:00.2+01:00", 27, &ns));
    CHECK_U64(ns, (T_20260821 - 3600) * 1000000000u + 200000000u);

    /* The fraction's first eight digits are read as one word. A shorter
     * fraction, and one with a byte in that word that is not a digit, go a
     * digit at a time or are refused, with the same answers as before. */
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
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.12345678", 28, &ns)); /* no zone after the word */

    /* Three digits are milliseconds and taken at once, when what follows is
     * not a digit; at the very end there is no zone, and a fourth digit
     * sends it a digit at a time. */
    CHECK(rfc3339_parse("2026-08-21T00:00:00.602+01:00", 29, &ns));
    CHECK_U64(ns, (T_20260821 - 3600) * 1000000000u + 602000000u);
    CHECK(rfc3339_parse("2026-08-21T00:00:00.009Z", 24, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 9000000u);
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.602", 23, &ns));
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.602x", 24, &ns));
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.60x2Z", 25, &ns));
    CHECK(rfc3339_parse("2026-08-21T00:00:00.6025Z", 25, &ns));
    CHECK_U64(ns, T_20260821 * 1000000000u + 602500000u);
    /* And every length of fraction, one to twelve digits, against the value
     * its first nine are worth. */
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
    CHECK(!rfc3339_parse("2026-08-21T00:00:00", 19, &ns));    /* no zone */
    CHECK(!rfc3339_parse("2026-08-21T00:00:00.Z", 21, &ns));  /* dot, no digits */
    CHECK(!rfc3339_parse("2026-13-01T00:00:00Z", 20, &ns));   /* month 13 */
    CHECK(!rfc3339_parse("2026-00-01T00:00:00Z", 20, &ns));   /* month 0 */
    CHECK(!rfc3339_parse("2026-04-31T00:00:00Z", 20, &ns));   /* April has 30 */
    CHECK(!rfc3339_parse("2026-08-21T24:00:00Z", 20, &ns));   /* hour 24 */
    CHECK(!rfc3339_parse("2026-08-21T00:60:00Z", 20, &ns));   /* minute 60 */
    CHECK(!rfc3339_parse("2026-08-21T00:00:61Z", 20, &ns));   /* second 61 */
    CHECK(!rfc3339_parse("2026-08-21T00:00:00Zx", 21, &ns));  /* trailing junk */
    CHECK(!rfc3339_parse("2026/08/21T00:00:00Z", 20, &ns));   /* wrong separators */
    CHECK(!rfc3339_parse("1969-12-31T23:59:59Z", 20, &ns));   /* pre-epoch */
    CHECK(!rfc3339_parse("2026-08-21T00:00:00+99:00", 25, &ns));

    /* A truncated buffer must not be read past its length. */
    CHECK(!rfc3339_parse("2026-08-21T00:00:00Z", 15, &ns));

    /* Nanoseconds in a uint64 run out part-way through 2554-07-21T23:34:33Z,
     * and the fraction is part of the sum. Checking the seconds alone left a
     * one-second window whose timestamps wrapped round to 1970. */
    CHECK(rfc3339_parse("2554-07-21T23:34:33.709551615Z", 30, &ns));
    CHECK_U64(ns, UINT64_C(18446744073709551615));
    CHECK(!rfc3339_parse("2554-07-21T23:34:33.709551616Z", 30, &ns));
    CHECK(!rfc3339_parse("2554-07-21T23:34:33.999999999Z", 30, &ns));
    CHECK(!rfc3339_parse("2554-07-21T23:34:34Z", 20, &ns));

    /* The second before the boundary is still fine. */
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

    /* A buffer that cannot hold the result writes nothing. */
    char small[8] = { 'k' };
    CHECK_U64(rfc3339_format(0, small, sizeof(small)), 0);
    CHECK_U64((unsigned char)small[0], 'k');
}

/* One timestamp after another, as a sink formats them. The date and the time
 * to the second are written once for a run of timestamps in the same second
 * and copied after that, so what has to hold is that a second which is not
 * the one before is noticed -- the next one in the same minute, the same
 * second of the next minute, one long past, the first there is -- and that
 * going back to one seen earlier gives what it gave then. */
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

/* A number's digits, against the library's. Every count of digits there is,
 * the values either side of each power of ten and of each power of two --
 * the digit count is worked out from the bit length -- and that nothing is
 * written in front of where it was told to write, nor past the digits. */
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

/* A token file, as a projected service-account token or a mounted secret
 * arrives: the first line and nothing after a line break, which would ride
 * into an Authorization header; and no token at all from a file that holds
 * nothing, cannot be read, or holds more than fits. */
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

    /* Fifteen bytes fit in sixteen with the terminator; sixteen do not. */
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

/* The local variant follows TZ -- across a DST boundary -- and renders the
 * established Z shape when TZ is UTC or unset. */
static void test_rfc3339_format_local(void)
{
    const char *had = getenv("TZ");
    char       *old = had ? strdup(had) : nullptr;
    char        out[40];

    setenv("TZ", "Europe/Berlin", 1);
    tzset();
    /* 2026-08-27T10:00:00Z is summer time in Berlin... */
    CHECK(rfc3339_format_local(UINT64_C(1787824800) * 1000000000u + 5, out, sizeof(out)) > 0);
    CHECK_STR(out, "2026-08-27T12:00:00.000000005+02:00");
    /* ...and 2026-01-15T10:00:00Z is standard time. */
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

/* Two clocks in turn, which is how a line of text is parsed: the runtime's
 * timestamp in UTC and then the application's own, in whatever zone it
 * writes. The front of each is remembered from one call to the next, both
 * of them, so each must get back its own -- across a change of second on
 * one of them and not the other, a separator that is a space, a third zone
 * that puts one of the two out, and a return to one that was put out. */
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
    /* And both are remembered: a hundred lines of one second, the two clocks
     * in turn, are two dates worked out and not two hundred. */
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

    /* What is not a date is not remembered as one, in either place. */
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
    /* Every parse/format pair must agree across a wide span of dates. */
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

/* Bracket expressions are what let a multiline rule recognise a date prefix
 * without a regex engine. */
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

    /* A ']' first in the set is a literal, and so is a trailing '-'. */
    CHECK(glob_match("[]]", "]"));
    CHECK(glob_match("[a-]", "-"));
    CHECK(glob_match("[a-]", "a"));

    /* An unterminated class is matched literally, the way a shell does it:
     * a typo in a config pattern must not silently match everything. */
    CHECK(glob_match("[abc", "[abc"));
    CHECK(!glob_match("[abc", "a"));

    /* Escapes make the metacharacters themselves matchable. */
    CHECK(glob_match("a\\*b", "a*b"));
    CHECK(!glob_match("a\\*b", "axxb"));
    CHECK(glob_match("\\[x", "[x"));

    /* Combined with '*', backtracking still has to work. */
    CHECK(glob_match("*[0-9]", "abc7"));
    CHECK(!glob_match("*[0-9]", "abc"));
}

/* The length-bounded form is the one the tailer uses: log lines are not
 * NUL-terminated. */
static void test_glob_bounded(void)
{
    CHECK(glob_match_n("abc", "abcdef", 3));
    CHECK(!glob_match_n("abc", "abcdef", 4));
    CHECK(glob_match_n("ab*", "abcdef", 6));
    CHECK(glob_match_n("*", "", 0));
    CHECK(!glob_match_n("?", "", 0));

    /* A NUL inside the subject is just another byte. */
    CHECK(glob_match_n("a?c", "a\0c", 3));

    /* The classic backtracking blow-up: must return, and quickly. */
    CHECK(!glob_match("*a*a*a*a*a*a*b", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
}

static double seconds_between(const struct timespec *t0, const struct timespec *t1)
{
    return (double)(t1->tv_sec - t0->tv_sec) + (double)(t1->tv_nsec - t0->tv_nsec) / 1e9;
}

/* CPU time of matching `pattern` against `lines` subjects of `n` bytes laid
 * end to end in `s`: the least of three tries, so that a busy machine is not
 * taken for a slow matcher. None of them matches.
 *
 * A try counts when the process's clock and the wall's agree on it. Each is
 * wrong in one direction: the wall's is long when something else ran in
 * between, and the process's is short -- nothing at all, for tens of
 * milliseconds at a time -- on a virtual machine whose kernel takes the time
 * a processor was away from it for time spent on interrupts, which it
 * charges to no process. A try both took for about the same is one neither
 * was wrong about. Negative when no three such tries were had. */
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

/* Whether `pattern` costs under `times` what the cheapest match there is,
 * "*b", does on the same subjects. Asked again when it does not look so:
 * the two are measured one after the other, and the least of three tries
 * is still long when the machine was busy for all three -- a process is
 * charged for the time its processor was away from it, where a virtual
 * machine is not told of that. A matcher that backtracks is hundreds of
 * times over, every time it is asked. */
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

/* A LogConfig's globs are written by whoever owns a namespace and run on
 * every line its pods write -- a startPattern on each line, a message glob
 * on each record. Matched by backtracking alone, one of the 256 bytes a
 * LogConfig allows could cost its own length for every byte of the line:
 * "*aaa...ab" fits the run of a's at every byte of a line of a's and fails
 * at its end, 60 million steps for a 256 KB line, a tenth of a second of
 * the agent's one thread a record. Whatever the pattern, matching costs a
 * small multiple of the cheapest match there is, "*b" on the same lines:
 * on long lines, and on short ones a pattern is matched against again and
 * again -- where the run that costs most is half the line. */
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
    /* A set is read again at every step it is tried. */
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

    /* And the answers are the ones backtracking gives. */
    s[LONG - 1] = 'b';
    for (size_t p = 0; p < _Countof(hostile); p++) {
        CHECK(glob_match_n(hostile[p], s, LONG));
        CHECK(glob_match_n(hostile[p], s + LONG - SHORT, SHORT));
        CHECK(!glob_match_n(hostile[p], s + LONG - SHORT, SHORT - 1));
        CHECK(!glob_match_n(hostile[p], s, 100));
    }
    free(s);
}

/* What a costly pattern is matched with is kept by the pattern's address;
 * an address that holds another pattern later -- a LogConfig replaced, its
 * memory used again -- answers for the pattern it holds. */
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

    pattern[201] = 'c'; /* the same address, another pattern */
    CHECK(!glob_match_n(pattern, s, N));
    CHECK(!glob_match_n(pattern, s, N));
    s[N - 1] = 'c';
    CHECK(glob_match_n(pattern, s, N));

    memcpy(pattern, "*c", 3); /* and a cheap one */
    CHECK(glob_match_n(pattern, s, N));
    s[N - 1] = 'a';
    CHECK(!glob_match_n(pattern, s, N));
    free(s);
}

/* The automaton gives the answers backtracking gives, on patterns and
 * subjects made of what the two could read differently: stars and runs of
 * them, sets open and closed, negated, ranges, a ']' first in a set, an
 * escape, a trailing backslash, a NUL in the subject. */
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
    CHECK(!parse_size("99999999999999999999999", &v)); /* overflow */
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

    CHECK(!parse_duration("5", &v)); /* a unit is required */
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

    CHECK_U64(str_copy(dst, sizeof(dst), "0123456789"), 10); /* returns source length */
    CHECK_STR(dst, "0123456");                               /* truncated, terminated */

    CHECK_U64(str_copy(dst, 0, "abc"), 3); /* zero-size destination is untouched */
    CHECK_STR(dst, "0123456");
}

/* A buffer that had to hold one pathological line must not hold that much for
 * the rest of the process.
 *
 * Keeping capacity is the right default -- it is what stops the read loop
 * reallocating on every pass -- but a 4 MiB JSON blob on a single line doubles
 * the pending buffer of whatever source it lands on until it fits, and nothing
 * ever gave it back. On a node where that happens to fifty containers it is
 * 200 MiB against a 32 MB budget. */
static void test_buf_shrink(void)
{
    buf b = BUF_INIT;

    char big[64 * 1024];
    memset(big, 'x', sizeof(big));
    CHECK_U64(buf_append(&b, big, sizeof(big)), 0);
    size_t grown = b.cap;
    CHECK(grown >= sizeof(big));

    /* Not while there is anything in it: those bytes belong to the caller. */
    buf_shrink(&b, 1024);
    CHECK_U64(b.cap, grown);
    CHECK_U64(b.len, sizeof(big));

    buf_reset(&b);
    CHECK_U64(b.cap, grown); /* reset keeps capacity, deliberately */

    /* Empty, and far above the working set. */
    buf_shrink(&b, 1024);
    CHECK_U64(b.cap, 0);
    CHECK(b.p == nullptr);

    /* A buffer already inside the keep is left alone. Shrinking one on every
     * pass would reintroduce exactly the reallocation buf_reset avoids. */
    CHECK_U64(buf_puts(&b, "abc"), 0);
    size_t small = b.cap;
    buf_reset(&b);
    buf_shrink(&b, small);
    CHECK_U64(b.cap, small);

    buf_free(&b);
}

/* buf_compact is for the buffer buf_shrink cannot touch: one that always has
 * something in it. A watch's receive buffer holds the tail of a partial event
 * for ever, so its length is never zero -- and if one earlier response on that
 * connection was a megabyte, that is what it goes on holding. */
static void test_buf_compact(void)
{
    buf b = BUF_INIT;

    char big[256 * 1024];
    memset(big, 'x', sizeof(big));
    CHECK_U64(buf_append(&b, big, sizeof(big)), 0);
    size_t grown = b.cap;
    CHECK(grown >= sizeof(big));

    /* The contents survive, and are still the contents. */
    b.len = 100;
    buf_compact(&b, 1024);
    CHECK_U64(b.len, 100);
    CHECK(b.cap >= 1024 && b.cap < grown);
    CHECK(b.p != nullptr);
    for (size_t i = 0; i < b.len; i++)
        CHECK(b.p[i] == 'x');

    /* Never below what is in it, whatever the keep says. */
    CHECK_U64(buf_append(&b, big, 8192), 0);
    size_t held = b.len;
    buf_compact(&b, 16);
    CHECK_U64(b.len, held);
    CHECK(b.cap >= held);

    /* Within a factor of two of its contents is not worth a realloc, so a
     * stream that compacts on every event pays for it once and not per event. */
    buf_reset(&b);
    CHECK_U64(buf_append(&b, big, 4096), 0);
    buf_compact(&b, 4096);
    size_t settled = b.cap;
    buf_compact(&b, 4096);
    CHECK_U64(b.cap, settled);
    buf_compact(&b, 4096);
    CHECK_U64(b.cap, settled);

    /* An empty buffer that never grew is left alone rather than given a
     * pointer it did not ask for. */
    buf empty = BUF_INIT;
    buf_compact(&empty, 4096);
    CHECK_U64(empty.cap, 0);
    CHECK(empty.p == nullptr);

    /* Nothing to keep at all is released outright, never realloc'd to zero
     * -- which frees the block and hands back nullptr, leaving a pointer to
     * freed memory behind with its old capacity. */
    buf zero = BUF_INIT;
    CHECK_U64(buf_append(&zero, big, 4096), 0);
    buf_reset(&zero);
    buf_compact(&zero, 0);
    CHECK(zero.p == nullptr);
    CHECK_U64(zero.cap, 0);
    CHECK_U64(buf_append(&zero, "x", 1), 0); /* and still a buffer */
    CHECK_U64(zero.len, 1);
    buf_free(&zero);

    buf_free(&b);
}

/* The Loki sink's batch buffers use buf_shrink with a keep of twice the batch
 * it just sent, which is what stops one large batch pinning memory for the life
 * of the process. Measured before the fix: 4 MB of address space each and
 * 3.1 MB resident on a node whose steady-state batch needed about 600 KB, held
 * because a startup backlog had once filled them.
 *
 * The property that matters is that the spike *decays* -- a keep of twice the
 * current batch does nothing on the spike's own push, since twice a large batch
 * is larger still, and the release happens on the pushes after it. This models
 * that sequence, because getting it wrong is silent: the agent would simply go
 * on using the memory and no test would notice. */
static void test_buf_shrink_decays_after_spike(void)
{
    enum { SPIKE = 512 * 1024, NORMAL = 32 * 1024 };
    static char data[SPIKE];
    memset(data, 'x', sizeof(data));

    buf b = BUF_INIT;

    /* One unusually large batch. */
    CHECK_U64(buf_append(&b, data, SPIKE), 0);
    size_t spiked = b.cap;
    CHECK(spiked >= SPIKE);

    /* Its own push keeps it: twice a large batch is larger than the buffer. */
    size_t keep = 2 * b.len;
    buf_reset(&b);
    buf_shrink(&b, keep);
    CHECK_U64(b.cap, spiked);

    /* The next ordinary batch is what releases it. */
    CHECK_U64(buf_append(&b, data, NORMAL), 0);
    keep = 2 * b.len;
    buf_reset(&b);
    buf_shrink(&b, keep);
    CHECK(b.cap < spiked);

    /* And it then settles: a steady stream of similar batches must not
     * reallocate every time, which is the whole reason buf_reset keeps
     * capacity. Capacity is allowed to move on the first pass after the
     * release, and must be stable from there. */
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

/* Cutting a string to a byte budget without severing a code point.
 *
 * The Loki sink lifts record fields into stream labels and caps each value at
 * 127 bytes. A plain memcpy at that boundary can leave half a character in a
 * label, and Loki may refuse the push -- taking the whole batch with it, not
 * just the one record, because a 4xx is permanent. */
static void test_utf8_cut(void)
{
    /* At or under the cap is returned untouched. */
    CHECK_U64(utf8_cut("abc", 3, 10), 3);
    CHECK_U64(utf8_cut("abc", 3, 3), 3);

    /* ASCII cuts anywhere. */
    CHECK_U64(utf8_cut("abcdef", 6, 4), 4);

    /* U+00E9 is two bytes: cutting at 1 would sever it, so it goes entirely. */
    CHECK_U64(utf8_cut("\xC3\xA9" "x", 3, 1), 0);
    CHECK_U64(utf8_cut("\xC3\xA9" "x", 3, 2), 2);

    /* A four-byte code point, cut at every offset inside it. */
    const char *emoji = "ab" "\xF0\x9F\x94\xA5" "cd"; /* ab, U+1F525, cd */
    CHECK_U64(utf8_cut(emoji, 8, 3), 2);
    CHECK_U64(utf8_cut(emoji, 8, 4), 2);
    CHECK_U64(utf8_cut(emoji, 8, 5), 2);
    CHECK_U64(utf8_cut(emoji, 8, 6), 6); /* the whole thing fits */
    CHECK_U64(utf8_cut(emoji, 8, 7), 7);

    /* A cap of zero, and a string of nothing but continuation bytes: there is
     * no boundary to find, so nothing is kept rather than something arbitrary
     * being invented. */
    CHECK_U64(utf8_cut("\xC3\xA9", 2, 0), 0);
    CHECK_U64(utf8_cut("\x80\x80\x80", 3, 2), 0);

    /* And the walk back is bounded by what a sequence can be. A value that is
     * nothing but continuation bytes -- binary in a lifted field -- used to
     * walk all the way to zero, whatever its length, and the whole value went
     * away. On a Loki label that is the empty stream label the caller repairs
     * bad bytes to avoid, so the repair has to be given something to work on. */
    static const char BINARY[] = "\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80";
    CHECK_U64(utf8_cut(BINARY, 10, 8), 5); /* three back at the most */
}

/* Checks text_ascii and utf8_valid at every length up to 17, with one high
 * byte at each position, so that every word-size branch and every overlap is
 * covered. Also checks the cases utf8_valid rejects. */
static void test_utf8_valid(void)
{
    char s[17];
    for (size_t n = 0; n <= sizeof(s); n++) {
        memset(s, 'a', sizeof(s));
        CHECK(text_ascii(s, n));
        CHECK(utf8_valid(s, n));
        for (size_t at = 0; at < n; at++) {
            memset(s, 'a', sizeof(s));
            s[at] = (char)0xE9;
            CHECK(!text_ascii(s, n));
            CHECK(!utf8_valid(s, n));
        }
    }
    CHECK(utf8_valid("caf\xC3\xA9 ok", 8));
    CHECK(utf8_valid("ab\xF0\x9F\x94\xA5" "cd", 8));
    CHECK(!utf8_valid("ab\xF0\x9F\x94" "cd", 7));  /* truncated */
    CHECK(!utf8_valid("\xC0\xAF", 2));              /* overlong */
    CHECK(!utf8_valid("\xED\xA0\x80", 3));         /* surrogate */
}

/* Checks that buf_append_utf8_fixed appends valid text as it is, and
 * replaces each byte that does not start a valid sequence with U+FFFD. */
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

/* The query string is what an agent uses to tell the control plane which sinks
 * it has, and a sink name is whatever the ConfigMap called it -- so this has to
 * survive the characters nobody thought about. */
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

/* A port is digits only, 1..65535; anything strtoul would have folded into
 * some other port is refused. */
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
    /* A malformed escape is refused rather than passed through. Passing it
     * through is how a value rejected at one end arrives intact at the other. */
    CHECK(!url_unescape(dst, sizeof(dst), "%zz", 3));
    CHECK(!url_unescape(dst, sizeof(dst), "%4", 2));
    CHECK(!url_unescape(dst, sizeof(dst), "%", 1));
    /* And one that does not fit is a refusal, not a truncation. */
    char small[4];
    CHECK(!url_unescape(small, sizeof(small), "abcdef", 6));

    /* '+' is a space: that is what a browser form sends. */
    CHECK(url_unescape(dst, sizeof(dst), "a+b", 3));
    CHECK_STR(dst, "a b");
}

/* A refusal leaves nothing behind. The callers pass a buffer and ignore the
 * answer, and one of them -- the subscriber table's sinks field -- is a slot
 * that outlives its occupant: a half-decoded value would be this agent's
 * prefix followed by the previous agent's tail, and nothing would say so. */
static void test_url_unescape_empties_on_refusal(void)
{
    char dst[64];

    str_copy(dst, sizeof(dst), "an-earlier-agents-sinks");
    CHECK(!url_unescape(dst, sizeof(dst), "loki,%zz", 8));
    CHECK_STR(dst, "");

    str_copy(dst, sizeof(dst), "an-earlier-agents-sinks");
    CHECK(!url_unescape(dst, sizeof(dst), "loki,%", 6));
    CHECK_STR(dst, "");

    /* Including the one that refuses because the value does not fit. */
    char small[4];
    str_copy(small, sizeof(small), "abc");
    CHECK(!url_unescape(small, sizeof(small), "abcdef", 6));
    CHECK_STR(small, "");

    /* A zero-length buffer has nowhere to put even that, and must not be
     * written to at all. */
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
    /* A name that is a prefix of a present one must not match it. */
    CHECK(!url_query_get(Q, sizeof(Q) - 1, "nod", v, sizeof(v)));
    CHECK(!url_query_get(Q, sizeof(Q) - 1, "sink", v, sizeof(v)));
    CHECK(!url_query_get("", 0, "node", v, sizeof(v)));
}

/* base64, which exists for exactly one caller: gRPC's binary metadata, where
 * the errors Cloud Logging returns for the entries it refused arrive as a
 * base64 header value. So the input is a header a server wrote, and the
 * failures worth testing are the ones a server can produce. */
static void test_base64_decode(void)
{
    unsigned char out[64];

    /* The RFC's own vectors, which cover all three padding cases. */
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
        CHECK(n >= 0); /* or a refusal reads as the empty row's zero */
        CHECK_U64((uint64_t)(n < 0 ? 0 : n), strlen(OK[i].want));
        if (n > 0)
            CHECK_MEM(out, (size_t)n, OK[i].want);
    }

    /* Unpadded, which is what gRPC servers are allowed to send and what many
     * of them do. A decoder that insisted on padding would refuse them. */
    CHECK_U64((uint64_t)base64_decode(out, sizeof(out), "Zg", 2), 1);
    CHECK_MEM(out, 1, "f");
    CHECK_U64((uint64_t)base64_decode(out, sizeof(out), "Zm8", 3), 2);
    CHECK_MEM(out, 2, "fo");

    /* Both alphabets: '+/' and the URL-safe '-_' decode to the same bytes.
     * CHECK_MEM is not the tool here or below -- it compares against a C
     * string, and these are bytes, one of which is a NUL. */
    unsigned char standard[8], urlsafe[8];
    CHECK_U64((uint64_t)base64_decode(standard, sizeof(standard), "++//", 4), 3);
    CHECK_U64((uint64_t)base64_decode(urlsafe, sizeof(urlsafe), "--__", 4), 3);
    CHECK(memcmp(standard, urlsafe, 3) == 0);
    CHECK_U64(standard[0], 0xfb);

    /* Arbitrary bytes, including the ones a text decoder would mangle: a NUL
     * in the middle, a high bit set, a newline and a carriage return. */
    const unsigned char raw[] = { 0x00, 0xff, 0x0a, 0x0d, 0x80, 0x7f };
    CHECK_U64((uint64_t)base64_decode(out, sizeof(out), "AP8KDYB/", 8), sizeof(raw));
    CHECK(memcmp(out, raw, sizeof(raw)) == 0);

    /* A digit that is not one. */
    CHECK(base64_decode(out, sizeof(out), "Zm9v!", 5) < 0);
    CHECK(base64_decode(out, sizeof(out), "Zm 9v", 5) < 0);
    /* One digit left over is six bits, which is not a byte and never was. */
    CHECK(base64_decode(out, sizeof(out), "Zm9vZ", 5) < 0);
    /* Bits past the end that are set: the last digit encoded something no
     * byte claims, so the input was not produced by an encoder. */
    CHECK(base64_decode(out, sizeof(out), "Zh==", 4) < 0);
    /* And no room. */
    CHECK(base64_decode(out, 2, "Zm9vYmFy", 8) < 0);
}

/* The encoder exists for one caller too: an Elasticsearch sink building a
 * Basic authorization header. So it always pads and always uses '+/' -- the
 * two things a server reading that header is entitled to assume. */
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

    /* The shape it is actually for. */
    CHECK(base64_encode(out, sizeof(out), "elastic:s3cr3t", 14) == 20);
    CHECK_STR(out, "ZWxhc3RpYzpzM2NyM3Q=");

    /* Bytes rather than text: a NUL in the middle and a high bit set, neither
     * of which a password is forbidden to contain. */
    const unsigned char raw[] = { 0x00, 0xff, 0x0a, 0x0d, 0x80, 0x7f };
    CHECK(base64_encode(out, sizeof(out), raw, sizeof(raw)) == 8);
    CHECK_STR(out, "AP8KDYB/");

    /* Whatever this writes, the decoder reads back. */
    unsigned char back[64];
    ssize_t       n = base64_encode(out, sizeof(out), raw, sizeof(raw));
    CHECK_U64((uint64_t)base64_decode(back, sizeof(back), out, (size_t)n), sizeof(raw));
    CHECK(memcmp(back, raw, sizeof(raw)) == 0);

    /* Room for the digits and the terminator, exactly -- and one byte less,
     * which is a refusal and not a truncation. */
    char tight[9];
    CHECK(base64_encode(tight, sizeof(tight), "foobar", 6) == 8);
    CHECK_STR(tight, "Zm9vYmFy");
    CHECK(base64_encode(tight, 8, "foobar", 6) < 0);
    CHECK(base64_encode(tight, 0, "", 0) < 0);
}

/* mem_eq against memcmp: every length from nothing to a few words, equal
 * and with one byte different at every position, from heap blocks of exactly
 * that length so that a read past either is caught. */
/* Every length a number can have in hex, at its smallest and its largest,
 * against the library's own spelling: the digit count is worked out from the
 * top bit, and one too few is a different inode in an insertId. */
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

/* mem_find against the loop it replaces: every length from nothing to a few
 * blocks, a hit at every position and none at all, from every alignment a
 * block can start on -- in a heap block of exactly the length searched, so
 * that under the address sanitizer a read one byte past it is a failure and
 * not luck. The needle is a byte with its high bit set in half the cases,
 * since that is where a signed char would compare wrongly. */
static void test_mem_find(void)
{
    for (size_t pad = 0; pad < 16; pad++) {
        for (size_t n = 0; n <= 70; n++) {
            char *block = malloc(pad + n + 1);
            CHECK(block != nullptr);
            if (!block)
                return;
            char *s = block + pad;
            for (int high = 0; high <= 1; high++) {
                const char needle = high ? (char)0xe2 : '\n';
                const char other  = high ? (char)0x62 : 'x';
                memset(block, needle, pad); /* a hit just before the range is not one */
                memset(s, other, n);
                bool ok = mem_find(s, (unsigned char)needle, n) == nullptr;
                for (size_t at = 0; at < n && ok; at++) {
                    s[at] = needle;
                    ok    = mem_find(s, (unsigned char)needle, n) == s + at;
                    /* And the first of two, wherever the second is. */
                    if (ok && at + 1 < n) {
                        s[n - 1] = needle;
                        ok       = mem_find(s, (unsigned char)needle, n) == s + at;
                        s[n - 1] = other;
                    }
                    /* Searching only up to it does not find it. */
                    ok    = ok && mem_find(s, (unsigned char)needle, at) == nullptr;
                    s[at] = other;
                }
                CHECK(ok);
            }
            free(block);
        }
    }
    /* Long enough for the loop to run many times before the hit. */
    static char longer[5000];
    memset(longer, 'a', sizeof(longer));
    longer[4321] = '\n';
    CHECK(mem_find(longer, '\n', sizeof(longer)) == longer + 4321);
    CHECK(mem_find(longer, '\n', 4321) == nullptr);
    CHECK(mem_find(longer + 1, 'a', 0) == nullptr);
}

/* FNV-1a, 64 bits, against the vectors its authors publish: what a text is
 * told by must be the same number on every machine that reads it. */
static void test_fnv1a64_vectors(void)
{
    CHECK_U64(fnv1a64("", 0), UINT64_C(0xcbf29ce484222325));
    CHECK_U64(fnv1a64("a", 1), UINT64_C(0xaf63dc4c8601ec8c));
    CHECK_U64(fnv1a64("foobar", 6), UINT64_C(0x85944171f73967e8));
    /* Every byte counts, the last and a zero among them. */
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

/* An allocation the allocator refused made no block: it is no allocation in
 * the counts, and nothing a free will ever take away again. Counted, each
 * one left the live blocks one too high for good -- on a process that is out
 * of memory, where that number is what is being read. A size no allocator
 * can give is what makes it refuse; a sanitizer's ends the process instead
 * of refusing, so those builds have nothing to ask. */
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

    /* One that is given is counted as ever, and a block that could not be
     * made larger is the block it was. */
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

/* The heap's account is said to be known where it is: read, it is not four
 * zeroes there, and it is nothing but zeroes where it is not. */
static void test_the_heap_is_known_where_it_is_read(void)
{
    void *held = malloc(4096);
    CHECK(held != nullptr);
    memstat_heap h;
    memstat_heap_read(&h);
    /* Not known under a sanitizer or valgrind either, whose allocator
     * stands in for glibc's and answers nothing. */
    if (!memstat_heap_known())
        CHECK_U64(h.in_use + h.heap_free + h.mmapped + h.releasable + h.arena, 0);
    else
        CHECK(h.in_use >= 4096);
    free(held);
}

/* The line the rate limiter writes about what it dropped is a line the agent
 * said, at warn: it is in the log, and counted as what is there. */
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
    /* Whatever an earlier flood left unsaid is said before this line, and
     * is not what is looked at. */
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

/* What the agent says of itself is counted by level, whether the line was
 * written or the rate limiter dropped it: a flood of errors reads as its own
 * rate, not as the limiter's hundred a second. What is below the level in
 * force is not said, and not counted. */
static void test_log_messages_are_counted_by_level(void)
{
    /* The lines themselves are nothing this test reads. */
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
    /* And one that the level does not allow is not counted, whoever asks. */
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
    /* The burst is two hundred: the rest of the flood was dropped, and
     * counted all the same. */
    CHECK(dropped2 >= dropped + 150);
    CHECK_U64(d3, d + 1);
    CHECK_U64(i3, i2);
    CHECK_U64(d4, d3);
    CHECK_U64(log_said_count((log_level)99), 0);
}

/* What a file operation failed with is counted under the few causes that
 * each have a remedy of their own -- a full volume is not a read-only one,
 * and neither is a mode that keeps the agent out -- and under `other` when
 * it is none of them. A failure that left no errno is one for want of
 * memory, which is how those that could not build a path say it. */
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

    /* Every cause has a name of its own, which is what makes it a series. */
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
    test_run("arena/large-alloc", test_arena_large_alloc);
    test_run("arena/reset", test_arena_reset);
    test_run("arena/reset-releases-a-big-first-block",
             test_arena_reset_releases_a_big_first_block);
    test_run("buf/basic", test_buf_basic);
    test_run("buf/large-printf", test_buf_large_printf);
    test_run("json/escape", test_json_escape);
    test_run("json/escape-across-words", test_json_escape_across_words);
    test_run("json/escape-every-length", test_json_escape_every_length);
    test_run("swar/helpers", test_swar_helpers);
    test_run("rfc3339/parse", test_rfc3339_parse);
    test_run("util/mem-copy", test_mem_copy);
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
    test_run("utf8_valid", test_utf8_valid);
    test_run("buf_append_utf8_fixed", test_buf_append_utf8_fixed);
    test_run("mem_find/agrees-with-a-byte-loop", test_mem_find);
    test_run("mem_eq/agrees-with-memcmp", test_mem_eq);
    test_run("url/roundtrip", test_url_roundtrip);
    test_run("url/unescape-rejects", test_url_unescape_rejects);
    test_run("util/parse-port", test_parse_port);
    test_run("util/hex64-put", test_hex64_put);
    test_run("url/unescape-empties-on-refusal", test_url_unescape_empties_on_refusal);
    test_run("url/query-get", test_url_query_get);
}
