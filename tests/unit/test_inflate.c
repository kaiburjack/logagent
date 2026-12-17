/* inflate: the kubelet's compressed rotations read back.
 *
 * The vectors are Go's compress/gzip -- what the kubelet compresses a rotated
 * log with -- made by tools/perf/gzvectors from the same generators as below:
 * a dynamic-code member of container lines, a stored one, one with a name in
 * its header, and one whose matches reach as far back as a distance can,
 * across several slides of the window. The rest is what a power cut or a
 * stray bit leaves of a file: every cut, every flipped bit, a distance from
 * before the member began.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "deflate.h"
#include "inflate.h"
#include "inflate_vectors.h"
#include "suites.h"
#include "test.h"

/* ----------------------------------------------- the vectors' plain texts -- */

/* xorshift32, as tools/perf/gzvectors has it. */
static uint32_t next(uint32_t *r)
{
    uint32_t x = *r;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return *r = x;
}

static void cri_lines(buf *b, int n)
{
    uint32_t r = 12345;
    for (int i = 0; i < n; i++) {
        const char *stream = next(&r) % 7 == 0 ? "stderr" : "stdout";
        uint32_t    nanos  = next(&r) % 1000000000u;
        uint32_t    ms     = next(&r) % 5000u;
        MUST_OK(buf_printf(b,
                           "2026-12-12T16:01:%02d.%09" PRIu32
                           "Z %s F {\"seq\":%d,\"msg\":\"request served\",\"ms\":%" PRIu32 "}\n",
                           i % 60, nanos, stream, i, ms));
    }
}

static void far_matches(buf *b)
{
    uint32_t      r = 777;
    unsigned char block[1024];
    for (size_t i = 0; i < sizeof(block); i++)
        block[i] = (unsigned char)next(&r);
    for (int k = 0; k < 6; k++) {
        unsigned char c[sizeof(block)];
        memcpy(c, block, sizeof(c));
        c[(k * 131) % (int)sizeof(c)] ^= (unsigned char)(k + 1);
        MUST_OK(buf_append(b, c, sizeof(c)));
        for (size_t i = 0; i < 32700 - sizeof(c); i++)
            MUST_OK(buf_putc(b, 'x'));
    }
}

/* ----------------------------------------------------------- decoding -- */

typedef struct {
    buf    out;
    size_t pieces;
    size_t largest;
    size_t stop_after; /* pieces; 0 for never */
} got;

static bool take(void *ud, const unsigned char *p, size_t n)
{
    got *g = ud;
    MUST_OK(buf_append(&g->out, p, n));
    g->pieces++;
    if (n > g->largest)
        g->largest = n;
    return g->stop_after == 0 || g->pieces < g->stop_after;
}

static gunzip_status decode(const void *in, size_t n, got *g)
{
    *g = (got){ .out = BUF_INIT };
    uint64_t      produced = 99;
    gunzip_status st       = gunzip(in, n, take, g, &produced);
    CHECK_U64(produced, g->out.len);
    return st;
}

static bool same(const got *g, const buf *want, size_t len)
{
    return g->out.len == len && (len == 0 || memcmp(g->out.p, want->p, len) == 0);
}

static bool is_prefix(const got *g, const buf *want)
{
    return g->out.len <= want->len && (g->out.len == 0 || memcmp(g->out.p, want->p, g->out.len) == 0);
}

static void test_go_default(void)
{
    buf plain = BUF_INIT;
    cri_lines(&plain, 150);
    got g;
    CHECK(decode(GZ_CRI_DEFAULT, sizeof(GZ_CRI_DEFAULT), &g) == GUNZIP_OK);
    CHECK(same(&g, &plain, plain.len));
    buf_free(&g.out);
    buf_free(&plain);
}

static void test_go_stored(void)
{
    buf plain = BUF_INIT;
    cri_lines(&plain, 150);
    got g;
    CHECK(decode(GZ_CRI_STORED, sizeof(GZ_CRI_STORED), &g) == GUNZIP_OK);
    CHECK(same(&g, &plain, 1000));
    buf_free(&g.out);
    buf_free(&plain);
}

static void test_go_named(void)
{
    buf plain = BUF_INIT;
    cri_lines(&plain, 150);
    got g;
    CHECK(decode(GZ_CRI_NAMED, sizeof(GZ_CRI_NAMED), &g) == GUNZIP_OK);
    CHECK(same(&g, &plain, 500));
    buf_free(&g.out);
    buf_free(&plain);
}

/* As far back as a distance reaches, across three slides of the window, and
 * handed over in pieces no larger than it. */
static void test_far_matches(void)
{
    buf plain = BUF_INIT;
    far_matches(&plain);
    got g;
    CHECK(decode(GZ_FAR, sizeof(GZ_FAR), &g) == GUNZIP_OK);
    CHECK(same(&g, &plain, 196200));
    CHECK(g.pieces >= 3);
    CHECK(g.largest <= 65536);
    buf_free(&g.out);
    buf_free(&plain);
}

/* The named vector's member with every optional header field: an extra
 * field, a name, a comment and a header CRC. */
static void test_every_header_field(void)
{
    buf plain = BUF_INIT;
    cri_lines(&plain, 150);
    /* Its own header is ten bytes and the name. */
    size_t        skip = 10 + strlen("0.log.20261212-160116") + 1;
    buf           gz   = BUF_INIT;
    unsigned char head[10];
    memcpy(head, GZ_CRI_NAMED, 10);
    head[3] = 4 | 8 | 16 | 2;
    MUST_OK(buf_append(&gz, head, 10));
    MUST_OK(buf_append(&gz, "\x05\x00" "ab\0cd", 7));
    MUST_OK(buf_append(&gz, "0.log\0", 6));
    MUST_OK(buf_append(&gz, "a comment\0", 10));
    MUST_OK(buf_append(&gz, "\x12\x34", 2));
    MUST_OK(buf_append(&gz, GZ_CRI_NAMED + skip, sizeof(GZ_CRI_NAMED) - skip));
    got g;
    CHECK(decode(gz.p, gz.len, &g) == GUNZIP_OK);
    CHECK(same(&g, &plain, 500));
    buf_free(&g.out);

    /* A reserved flag is not gzip as this knows it. */
    gz.p[3] |= 0x20;
    CHECK(decode(gz.p, gz.len, &g) == GUNZIP_CORRUPT);
    CHECK_U64(g.out.len, 0);
    buf_free(&g.out);
    buf_free(&gz);
    buf_free(&plain);
}

/* Members one after another are one file; after the last, what does not
 * start another is ignored. */
static void test_members_follow_each_other(void)
{
    buf plain = BUF_INIT, want = BUF_INIT, gz = BUF_INIT;
    cri_lines(&plain, 150);
    MUST_OK(buf_append(&want, plain.p, 1000));
    MUST_OK(buf_append(&want, plain.p, 500));
    MUST_OK(buf_append(&gz, GZ_CRI_STORED, sizeof(GZ_CRI_STORED)));
    MUST_OK(buf_append(&gz, GZ_CRI_NAMED, sizeof(GZ_CRI_NAMED)));
    got g;
    CHECK(decode(gz.p, gz.len, &g) == GUNZIP_OK);
    CHECK(same(&g, &want, want.len));
    buf_free(&g.out);

    static const unsigned char zeros[64];
    MUST_OK(buf_append(&gz, zeros, sizeof(zeros)));
    CHECK(decode(gz.p, gz.len, &g) == GUNZIP_OK);
    CHECK(same(&g, &want, want.len));
    buf_free(&g.out);

    /* The start of a member that is not all there is a cut member. */
    gz.len -= sizeof(zeros);
    MUST_OK(buf_append(&gz, GZ_CRI_NAMED, 20));
    CHECK(decode(gz.p, gz.len, &g) == GUNZIP_TRUNCATED);
    CHECK(same(&g, &want, want.len));
    buf_free(&g.out);
    buf_free(&gz);
    buf_free(&want);
    buf_free(&plain);
}

/* A file cut anywhere -- a power cut while the kubelet wrote it -- is
 * truncated, and what came out before the cut is the start of the file. */
static void cut_everywhere(const unsigned char *gz, size_t n, const buf *plain, size_t step)
{
    for (size_t len = 0; len < n; len += step) {
        got           g;
        gunzip_status st = decode(gz, len, &g);
        if (st != GUNZIP_TRUNCATED) {
            test_failf(__FILE__, __LINE__, "cut at %zu of %zu: %s", len, n, gunzip_status_name(st));
            buf_free(&g.out);
            return;
        }
        if (!is_prefix(&g, plain)) {
            test_failf(__FILE__, __LINE__, "cut at %zu of %zu: not the start of the file", len, n);
            buf_free(&g.out);
            return;
        }
        buf_free(&g.out);
    }
    test_checks++;
}

static void test_every_cut_is_truncated(void)
{
    buf plain = BUF_INIT, far = BUF_INIT;
    cri_lines(&plain, 150);
    far_matches(&far);
    cut_everywhere(GZ_CRI_NAMED, sizeof(GZ_CRI_NAMED), &plain, 1);
    cut_everywhere(GZ_CRI_STORED, sizeof(GZ_CRI_STORED), &plain, 1);
    cut_everywhere(GZ_CRI_DEFAULT, sizeof(GZ_CRI_DEFAULT), &plain, 7);
    cut_everywhere(GZ_FAR, sizeof(GZ_FAR), &far, 13);
    buf_free(&far);
    buf_free(&plain);
}

/* Any one bit wrong: nothing read or written outside what it owns (the
 * sanitizers' part), and "ok" only for the file's own bytes. */
static void test_a_flipped_bit(void)
{
    buf plain = BUF_INIT;
    cri_lines(&plain, 150);
    unsigned char gz[sizeof(GZ_CRI_NAMED)];
    unsigned      wrong = 0;
    for (size_t bit = 0; bit < sizeof(gz) * 8; bit++) {
        memcpy(gz, GZ_CRI_NAMED, sizeof(gz));
        gz[bit / 8] ^= (unsigned char)(1u << (bit % 8));
        got           g;
        gunzip_status st = decode(gz, sizeof(gz), &g);
        if (st == GUNZIP_OK && !same(&g, &plain, 500))
            wrong++;
        buf_free(&g.out);
    }
    CHECK_U64(wrong, 0);
    buf_free(&plain);
}

/* What the agent's own writer makes reads back as it went in. */
static void test_the_writers_members(void)
{
    gzip_ctx *ctx = gzip_new();
    CHECK(ctx != nullptr);
    if (!ctx)
        return;
    uint32_t r     = 99;
    size_t   lens[] = { 0, 1, 2, 100, 4096, 70000, 200000 };
    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        buf in = BUF_INIT, gz = BUF_INIT;
        for (size_t j = 0; j < lens[i]; j++)
            MUST_OK(buf_putc(&in, (char)(i % 2 ? next(&r) : 'a' + next(&r) % 4)));
        MUST_OK(gzip_stream_begin(ctx, &gz, in.len));
        MUST_OK(gzip_stream_feed(ctx, &gz, in.p, in.len));
        MUST_OK(gzip_stream_end(ctx, &gz));
        got g;
        CHECK(decode(gz.p, gz.len, &g) == GUNZIP_OK);
        CHECK(same(&g, &in, in.len));
        buf_free(&g.out);
        buf_free(&gz);
        buf_free(&in);
    }
    gzip_free(ctx);
}

static void test_stops_when_asked(void)
{
    got g = { .out = BUF_INIT, .stop_after = 1 };
    uint64_t      produced = 0;
    gunzip_status st       = gunzip(GZ_FAR, sizeof(GZ_FAR), take, &g, &produced);
    CHECK(st == GUNZIP_STOPPED);
    CHECK_U64(g.pieces, 1);
    CHECK_U64(produced, g.out.len);
    CHECK(produced > 0 && produced < 196200);
    buf_free(&g.out);
}

static void test_not_gzip(void)
{
    got g;
    CHECK(decode("", 0, &g) == GUNZIP_TRUNCATED);
    buf_free(&g.out);
    CHECK(decode("hello, world", 12, &g) == GUNZIP_CORRUPT);
    CHECK_U64(g.out.len, 0);
    buf_free(&g.out);
}

/* --------------------------------------------- a stream written by hand -- */

typedef struct {
    buf      b;
    uint32_t acc;
    unsigned n;
} bitw;

/* Values low bit first. */
static void put_bits(bitw *w, uint32_t v, unsigned k)
{
    for (unsigned i = 0; i < k; i++) {
        w->acc |= ((v >> i) & 1u) << w->n;
        if (++w->n == 8) {
            MUST_OK(buf_putc(&w->b, (char)w->acc));
            w->acc = 0;
            w->n   = 0;
        }
    }
}

/* Huffman codes high bit first. */
static void put_code(bitw *w, uint32_t code, unsigned len)
{
    for (unsigned i = len; i-- > 0;)
        put_bits(w, (code >> i) & 1u, 1);
}

static void put_fixed_literal(bitw *w, unsigned c)
{
    if (c < 144)
        put_code(w, 0x30 + c, 8);
    else
        put_code(w, 0x190 + (c - 144), 9);
}

/* "a", then three bytes from two back: one byte before the member began. */
static void test_a_distance_before_the_member(void)
{
    bitw w = { .b = BUF_INIT };
    MUST_OK(buf_append(&w.b, "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03", 10));
    put_bits(&w, 1, 1); /* the last block */
    put_bits(&w, 1, 2); /* fixed codes */
    put_fixed_literal(&w, 'a');
    put_code(&w, 1, 7); /* 257: length 3 */
    put_code(&w, 1, 5); /* distance code 1: two back */
    put_code(&w, 0, 7); /* 256: the end */
    put_bits(&w, 0, 7);
    MUST_OK(buf_append(&w.b, "\0\0\0\0\0\0\0\0", 8));
    got g;
    CHECK(decode(w.b.p, w.b.len, &g) == GUNZIP_CORRUPT);
    CHECK_MEM(g.out.p, g.out.len, "a"); /* what came before the fault */
    buf_free(&g.out);

    /* The same stream with the distance one back is "aaaa", and only the
     * trailer is wrong. */
    bitw ok = { .b = BUF_INIT };
    MUST_OK(buf_append(&ok.b, "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03", 10));
    put_bits(&ok, 1, 1);
    put_bits(&ok, 1, 2);
    put_fixed_literal(&ok, 'a');
    put_code(&ok, 1, 7);
    put_code(&ok, 0, 5); /* distance code 0: one back */
    put_code(&ok, 0, 7);
    put_bits(&ok, 0, 7);
    uint32_t crc = gzip_crc32("aaaa", 4);
    for (int i = 0; i < 4; i++)
        MUST_OK(buf_putc(&ok.b, (char)(crc >> (8 * i))));
    MUST_OK(buf_append(&ok.b, "\x04\0\0\0", 4));
    CHECK(decode(ok.b.p, ok.b.len, &g) == GUNZIP_OK);
    CHECK_MEM(g.out.p, g.out.len, "aaaa");
    buf_free(&g.out);
    ok.b.p[ok.b.len - 4] = 5; /* a length that is not the member's */
    CHECK(decode(ok.b.p, ok.b.len, &g) == GUNZIP_CORRUPT);
    CHECK_MEM(g.out.p, g.out.len, "aaaa");
    buf_free(&g.out);
    buf_free(&ok.b);
    buf_free(&w.b);
}

static void test_the_checksum_goes_on(void)
{
    const char *s = "the quick brown fox jumps over the lazy dog";
    size_t      n = strlen(s);
    for (size_t cut = 0; cut <= n; cut++)
        CHECK_U64(gzip_crc32_more(gzip_crc32(s, cut), s + cut, n - cut), gzip_crc32(s, n));
    CHECK_U64(gzip_crc32_more(0, s, n), gzip_crc32(s, n));
}

void suite_inflate(void)
{
    test_run("inflate/go-default", test_go_default);
    test_run("inflate/go-stored", test_go_stored);
    test_run("inflate/go-named", test_go_named);
    test_run("inflate/far-matches", test_far_matches);
    test_run("inflate/every-header-field", test_every_header_field);
    test_run("inflate/members-follow-each-other", test_members_follow_each_other);
    test_run("inflate/every-cut-is-truncated", test_every_cut_is_truncated);
    test_run("inflate/a-flipped-bit", test_a_flipped_bit);
    test_run("inflate/the-writers-members", test_the_writers_members);
    test_run("inflate/stops-when-asked", test_stops_when_asked);
    test_run("inflate/not-gzip", test_not_gzip);
    test_run("inflate/a-distance-before-the-member", test_a_distance_before_the_member);
    test_run("inflate/the-checksum-goes-on", test_the_checksum_goes_on);
}
