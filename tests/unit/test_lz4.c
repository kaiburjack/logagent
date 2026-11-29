/* The LZ4 frame compressor. Every case compresses, decodes with the reference
 * decoder in tests/lz4_ref.c -- written from the format description, and
 * strict about the block's end rules -- and checks the bytes came back; what
 * a real receiver makes of the output is scripts/otel-check.sh's to show, and
 * the real lz4's (tools/perf/bench/lz4/interop.sh). */
#include <stdlib.h>
#include <string.h>

#include "lz4.h"
#include "lz4_ref.h"
#include "suites.h"
#include "test.h"

static size_t round_trip(const char *in, size_t n, int line)
{
    buf z = BUF_INIT, back = BUF_INIT;
    test_checks++;
    if (lz4_compress(&z, in, n) != 0) {
        test_failf(__FILE__, line, "lz4_compress failed for %zu byte(s)", n);
        buf_free(&z);
        return 0;
    }
    if (z.len > lz4_max_compressed_len(n))
        test_failf(__FILE__, line, "%zu byte(s) became %zu, past the stated bound %zu", n, z.len,
                   lz4_max_compressed_len(n));
    test_checks++;
    if (!lz4_ref_uncompress(z.p, z.len, &back)) {
        test_failf(__FILE__, line, "the reference decoder refused %zu byte(s) from %zu", z.len, n);
    } else {
        test_checks++;
        if (back.len != n || (n && memcmp(back.p, in, n) != 0))
            test_failf(__FILE__, line, "round trip changed the bytes: %zu in, %zu out", n, back.len);
    }
    size_t out = z.len;
    buf_free(&z);
    buf_free(&back);
    return out;
}

static uint32_t g_seed = 12345;
static unsigned rnd(unsigned n)
{
    g_seed = g_seed * 1103515245u + 12345u;
    return (g_seed >> 16) % n;
}

/* The reference's own hash, against the published values, so that what it
 * says of the encoder's descriptor checksum can be believed. */
static void test_xxh32_vectors(void)
{
    CHECK_U64(lz4_ref_xxh32("", 0), 0x02CC5D05u);
    CHECK_U64(lz4_ref_xxh32("abc", 3), 0x32D153FFu);
    const char *s = "Nobody inspects the spammish repetition";
    CHECK_U64(lz4_ref_xxh32(s, strlen(s)), 0xE2293B2Fu);
}

/* Magic, version 01 with independent blocks and no checksums, blocks of up to
 * 4 MB, and the descriptor's checksum; then nothing but the end mark for an
 * empty input. */
static void test_frame_header(void)
{
    buf z = BUF_INIT;
    CHECK_U64(lz4_compress(&z, "", 0), 0);
    static const unsigned char d[] = { 0x60, 0x70 };
    unsigned char want[] = { 0x04, 0x22, 0x4D, 0x18, 0x60, 0x70,
                             (unsigned char)((lz4_ref_xxh32(d, 2) >> 8) & 0xff), 0, 0, 0, 0 };
    CHECK_U64(z.len, sizeof(want));
    CHECK(z.len == sizeof(want) && memcmp(z.p, want, sizeof(want)) == 0);
    buf_free(&z);
}

static void test_short_inputs(void)
{
    char b[64];
    for (size_t n = 0; n <= sizeof(b); n++) {
        for (size_t i = 0; i < n; i++)
            b[i] = (char)('a' + i % 3);
        round_trip(b, n, __LINE__);
    }
}

static void test_every_byte_value(void)
{
    char b[512];
    for (size_t i = 0; i < sizeof(b); i++)
        b[i] = (char)(i & 0xff);
    round_trip(b, sizeof(b), __LINE__);
}

/* A run is a match of the byte before it, at an offset of one, which a
 * decoder copies over itself. */
static void test_runs(void)
{
    char b[5000];
    for (size_t n = 1; n <= sizeof(b); n += 97) {
        memset(b, 'z', n);
        round_trip(b, n, __LINE__);
    }
}

/* Literal lengths either side of the nibble's 15 and of each 255 after it,
 * and match lengths either side of 4 + 15 and 4 + 15 + 255: a literal run of
 * k bytes no hash can match, then a long repeat, then a run of m matched. */
static void test_lengths_at_the_edges(void)
{
    static const size_t EDGES[] = { 1, 2, 13, 14, 15, 16, 17, 254, 255, 256, 269, 270, 271, 524, 525, 526 };
    char *b = malloc(8192);
    CHECK(b != nullptr);
    if (!b)
        return;
    for (size_t e = 0; e < _Countof(EDGES); e++) {
        for (size_t f = 0; f < _Countof(EDGES); f++) {
            size_t lit = EDGES[e], m = EDGES[f] + 4, n = 0;
            for (size_t i = 0; i < lit; i++)
                b[n++] = (char)(rnd(256));
            for (size_t i = 0; i < 40; i++)
                b[n++] = (char)('A' + i % 7);
            for (size_t i = 0; i < m; i++)
                b[n++] = b[lit + i % 40];
            for (size_t i = 0; i < 20; i++)
                b[n++] = (char)rnd(256);
            round_trip(b, n, __LINE__);
        }
    }
    free(b);
}

/* A repeat exactly 65535 back is a match; one 65536 back cannot be, and the
 * encoder has to find that out rather than write an offset of zero. */
static void test_offsets_at_the_window(void)
{
    /* The repeat is 64 bytes at 100 + gap, and twenty more follow it. */
    size_t n = 100 + 65537 + 64 + 20;
    char  *b = malloc(n);
    CHECK(b != nullptr);
    if (!b)
        return;
    for (size_t gap = 65534; gap <= 65537; gap++) {
        for (size_t i = 0; i < n; i++)
            b[i] = (char)rnd(256);
        memcpy(b + 100 + gap, b + 100, 64);
        round_trip(b, 100 + gap + 64 + 20, __LINE__);
    }
    free(b);
}

/* Bytes with nothing to match: the block goes as it is, and says so. */
static void test_incompressible(void)
{
    size_t n = 100000;
    char  *b = malloc(n);
    CHECK(b != nullptr);
    if (!b)
        return;
    for (size_t i = 0; i < n; i++)
        b[i] = (char)rnd(256);
    size_t z = round_trip(b, n, __LINE__);
    CHECK(z > n && z <= n + 15); /* stored: the input and the framing, no more */
    free(b);
}

/* What the sink sends: the same shape of record over and over, the values
 * changing. It has to compress, and well. */
static void test_records(void)
{
    buf b = BUF_INIT;
    for (unsigned i = 0; i < 2000; i++)
        CHECK_U64(buf_printf(&b, "{\"k8s.pod.name\":\"gateway-6b7f\",\"seq\":%u,\"msg\":\"upstream "
                                 "http://logdemo:8080/ok answered %u in %ums\"}\n",
                             i, 200 + i % 3, i % 17),
                  0);
    size_t z = round_trip(b.p, b.len, __LINE__);
    CHECK(z * 8 < b.len);
    buf_free(&b);
}

/* More than one block: 4 MB each, the last one short. */
static void test_several_blocks(void)
{
    size_t n = ((size_t)9 << 20) + 12345;
    char  *b = malloc(n);
    CHECK(b != nullptr);
    if (!b)
        return;
    for (size_t i = 0; i < n; i++)
        b[i] = (char)(i % 251 < 200 ? 'a' + i % 26 : rnd(256));
    round_trip(b, n, __LINE__);
    free(b);
}

/* The worst case into exactly the room the bound promises, with a guard past
 * it: the compressor writes through a cursor with no check of its own. */
static void test_stays_inside_its_reserve(void)
{
    enum { GUARD = 16 };
    char *noise = malloc(70000);
    CHECK(noise != nullptr);
    if (!noise)
        return;
    for (size_t i = 0; i < 70000; i++)
        noise[i] = (char)rnd(256);
    unsigned trampled = 0, wrong = 0;
    for (size_t n = 0; n <= 70000; n = n < 600 ? n + 1 : n * 3 + 1) {
        size_t room = lz4_max_compressed_len(n);
        buf    z    = { .p = malloc(room + GUARD), .len = 0, .cap = room };
        if (!z.p) {
            CHECK(z.p != nullptr);
            break;
        }
        memset(z.p + room, 0xA5, GUARD);
        buf back = BUF_INIT;
        if (lz4_compress(&z, noise, n) != 0 || z.cap != room)
            wrong++;
        for (size_t i = 0; i < GUARD; i++)
            trampled += (unsigned char)z.p[room + i] != 0xA5;
        if (!lz4_ref_uncompress(z.p, z.len, &back) || back.len != n ||
            (n && memcmp(back.p, noise, n) != 0))
            wrong++;
        free(z.p);
        buf_free(&back);
    }
    CHECK_U64(trampled, 0);
    CHECK_U64(wrong, 0);
    free(noise);
}

/* Random mixtures of every kind of piece, at random lengths. */
static void test_mixtures(void)
{
    char *b = malloc(20000);
    CHECK(b != nullptr);
    if (!b)
        return;
    for (unsigned round = 0; round < 400; round++) {
        size_t n = 0, want = 1 + rnd(20000);
        while (n < want) {
            size_t piece = 1 + rnd(300);
            if (piece > want - n)
                piece = want - n;
            switch (rnd(4)) {
            case 0:
                for (size_t i = 0; i < piece; i++)
                    b[n + i] = (char)rnd(256);
                break;
            case 1:
                memset(b + n, (char)rnd(256), piece);
                break;
            default:
                if (n > 0) {
                    size_t from = rnd((unsigned)n);
                    for (size_t i = 0; i < piece; i++)
                        b[n + i] = b[from + i % (n - from)];
                } else {
                    memset(b + n, 'x', piece);
                }
                break;
            }
            n += piece;
        }
        round_trip(b, n, __LINE__);
    }
    free(b);
}

void suite_lz4(void)
{
    test_run("lz4/xxh32-vectors", test_xxh32_vectors);
    test_run("lz4/frame-header", test_frame_header);
    test_run("lz4/short-inputs", test_short_inputs);
    test_run("lz4/every-byte-value", test_every_byte_value);
    test_run("lz4/runs", test_runs);
    test_run("lz4/lengths-at-the-edges", test_lengths_at_the_edges);
    test_run("lz4/offsets-at-the-window", test_offsets_at_the_window);
    test_run("lz4/incompressible", test_incompressible);
    test_run("lz4/records", test_records);
    test_run("lz4/several-blocks", test_several_blocks);
    test_run("lz4/stays-inside-its-reserve", test_stays_inside_its_reserve);
    test_run("lz4/mixtures", test_mixtures);
}
