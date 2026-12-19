#include <stdlib.h>
#include <string.h>

#include "lz4.h"
#include "lz4_ref.h"
#include "suites.h"
#include "test.h"

static lz4_ctx *g_wctx;

static int lz4_whole(buf *out, const char *in, size_t n)
{
    if (!g_wctx && !(g_wctx = lz4_new()))
        return -1;
    if (lz4_stream_begin(g_wctx, out, n) != 0 || lz4_stream_feed(g_wctx, out, in, n) != 0)
        return -1;
    return lz4_stream_end(g_wctx, out);
}

static size_t round_trip(const char *in, size_t n, int line)
{
    buf z = BUF_INIT, back = BUF_INIT;
    test_checks++;
    if (lz4_whole(&z, in, n) != 0) {
        test_failf(__FILE__, line, "compression failed for %zu byte(s)", n);
        buf_free(&z);
        return 0;
    }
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

static void test_xxh32_vectors(void)
{
    CHECK_U64(lz4_ref_xxh32("", 0), 0x02CC5D05u);
    CHECK_U64(lz4_ref_xxh32("abc", 3), 0x32D153FFu);
    const char *s = "Nobody inspects the spammish repetition";
    CHECK_U64(lz4_ref_xxh32(s, strlen(s)), 0xE2293B2Fu);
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

static void test_runs(void)
{
    char b[5000];
    for (size_t n = 1; n <= sizeof(b); n += 97) {
        memset(b, 'z', n);
        round_trip(b, n, __LINE__);
    }
}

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

static void test_offsets_at_the_window(void)
{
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
    CHECK(z > n && z <= n + 19);
    free(b);
}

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

static lz4_ctx *g_lctx;

static bool stream_pieces(const char *in, size_t n, size_t hint, buf *out)
{
    buf_reset(out);
    if (lz4_stream_begin(g_lctx, out, hint) != 0)
        return false;
    for (size_t at = 0; at < n;) {
        size_t piece = rnd(4) == 0 ? 1 + rnd(8) : 1 + rnd(50000);
        if (piece > n - at)
            piece = n - at;
        if (lz4_stream_feed(g_lctx, out, in + at, piece) != 0)
            return false;
        at += piece;
    }
    return lz4_stream_end(g_lctx, out) == 0;
}

static void stream_round_trip(const char *in, size_t n, int line)
{
    buf z = BUF_INIT, back = BUF_INIT;
    test_checks++;
    if (!stream_pieces(in, n, n, &z)) {
        test_failf(__FILE__, line, "the stream failed for %zu byte(s)", n);
    } else if (!lz4_ref_uncompress(z.p, z.len, &back)) {
        test_failf(__FILE__, line, "the reference decoder refused a stream of %zu byte(s)", n);
    } else if (back.len != n || (n && memcmp(back.p, in, n) != 0)) {
        test_failf(__FILE__, line, "the stream changed the bytes: %zu in, %zu out", n, back.len);
    }
    buf_free(&z);
    buf_free(&back);
}

static void test_stream_window_wraps(void)
{
    enum { BLOCK = 65536, LEN = 10 * BLOCK + 37 };
    char *data = malloc(LEN);
    CHECK(data != nullptr);
    if (!data)
        return;
    for (size_t gap = BLOCK - 1; gap <= BLOCK + 1; gap++) {
        for (size_t i = 0; i < gap; i++)
            data[i] = (char)(i * 17 + (i >> 7));
        // The middle distance wraps to zero and cannot be encoded.
        // Small edits leave both short and long matches across slides.
        for (size_t i = gap; i < LEN; i++)
            data[i] = (char)(data[i - gap] ^ (i % 277 == 0));
        stream_round_trip(data, LEN, __LINE__);
        for (size_t tail = 11; tail <= 14; tail++)
            stream_round_trip(data, 4 * BLOCK + tail, __LINE__);
    }
    free(data);
}

static void test_stream_header(void)
{
    buf z = BUF_INIT;
    g_lctx = lz4_new();
    CHECK(g_lctx != nullptr);
    CHECK_U64(lz4_stream_begin(g_lctx, &z, 0), 0);
    CHECK_U64(lz4_stream_end(g_lctx, &z), 0);
    static const unsigned char d[] = { 0x40, 0x40 };
    unsigned char want[] = { 0x04, 0x22, 0x4D, 0x18, 0x40, 0x40,
                             (unsigned char)((lz4_ref_xxh32(d, 2) >> 8) & 0xff), 0, 0, 0, 0 };
    CHECK(z.len == sizeof(want) && memcmp(z.p, want, sizeof(want)) == 0);
    buf_free(&z);
}

static void test_stream_round_trips(void)
{
    char *b = malloc(600000);
    CHECK(b != nullptr);
    if (!b)
        return;
    for (size_t n = 0; n <= 64; n++) {
        for (size_t i = 0; i < n; i++)
            b[i] = (char)('a' + i % 3);
        stream_round_trip(b, n, __LINE__);
    }
    for (unsigned round = 0; round < 60; round++) {
        size_t n = 0, want = 1 + rnd(round < 50 ? 70000 : 600000);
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
                    size_t from = n > 70000 && rnd(2) ? n - 60000 - rnd(10000) : rnd((unsigned)n);
                    for (size_t i = 0; i < piece; i++)
                        b[n + i] = b[from + i % (n - from)];
                } else {
                    memset(b + n, 'x', piece);
                }
                break;
            }
            n += piece;
        }
        stream_round_trip(b, n, __LINE__);
    }
    for (size_t i = 0; i < 300000; i++)
        b[i] = (char)rnd(256);
    stream_round_trip(b, 300000, __LINE__);
    free(b);
}

static void test_stream_records(void)
{
    buf b = BUF_INIT, whole = BUF_INIT, z = BUF_INIT;
    for (unsigned i = 0; i < 6000; i++)
        CHECK_U64(buf_printf(&b, "{\"k8s.pod.name\":\"gateway-6b7f\",\"seq\":%u,\"msg\":\"upstream "
                                 "http://logdemo:8080/ok answered %u in %ums\"}\n",
                             i, 200 + i % 3, i % 17),
                  0);
    stream_round_trip(b.p, b.len, __LINE__);
    CHECK_U64(lz4_whole(&whole, b.p, b.len), 0);
    CHECK(stream_pieces(b.p, b.len, b.len, &z));
    CHECK(z.len == whole.len && memcmp(z.p, whole.p, z.len) == 0);
    buf_free(&b);
    buf_free(&whole);
    buf_free(&z);
    lz4_free(g_lctx);
    g_lctx = nullptr;
}

static void test_stream_written_in_place(void)
{
    g_lctx = lz4_new();
    CHECK(g_lctx != nullptr);
    if (!g_lctx)
        return;
    buf      z = BUF_INIT, back = BUF_INIT, kept = BUF_INIT;
    unsigned bad = 0;
    for (unsigned round = 0; round < 30; round++) {
        buf_reset(&z);
        buf_reset(&kept);
        bad += lz4_stream_begin(g_lctx, &z, 1u << 20) != 0;
        unsigned pieces = 1 + rnd(round < 20 ? 300 : 3000);
        for (unsigned d = 0; d < pieces; d++) {
            buf   *room   = lz4_stream_room(g_lctx);
            size_t before = room->len;
            size_t pad    = rnd(40) == 0 ? 30000 + rnd(150000) : rnd(300);
            bad += buf_printf(room, "{\"seq\":%u,\"msg\":\"piece %u of %u\",\"pad\":\"", d, d,
                              pieces) != 0;
            for (size_t i = 0; i < pad; i++)
                bad += buf_putc(room, (char)('a' + (i * 7 + d) % 23)) != 0;
            bad += buf_puts(room, "\"}\n") != 0;
            if (rnd(5) == 0) {
                room->len = before;
                continue;
            }
            bad += buf_append(&kept, room->p + before, room->len - before) != 0;
            if (rnd(3))
                bad += lz4_stream_take(g_lctx, &z) != 0;
        }
        bad += lz4_stream_end(g_lctx, &z) != 0;
        if (!lz4_ref_uncompress(z.p, z.len, &back) || back.len != kept.len ||
            (kept.len && memcmp(back.p, kept.p, kept.len) != 0))
            bad++;
    }
    CHECK_U64(bad, 0);
    buf_free(&z);
    buf_free(&back);
    buf_free(&kept);
    lz4_free(g_lctx);
    g_lctx = nullptr;
}

static void test_stream_slack_is_enough(void)
{
    g_lctx = lz4_new();
    CHECK(g_lctx != nullptr);
    char *b = malloc(400000);
    CHECK(b != nullptr);
    if (!b || !g_lctx)
        return;
    unsigned grew = 0, cases = 0;
    for (int kind = 0; kind < 2; kind++) {
        size_t n = 0;
        while (n < 400000) {
            int k = snprintf(b + n, 400000 - n, "{\"seq\":%zu,\"msg\":\"answered in %zums\"}\n", n,
                             n % 17);
            if (k <= 0 || (size_t)k >= 400000 - n)
                break;
            n += (size_t)k;
        }
        if (kind)
            for (size_t i = 0; i < 400000; i++)
                b[i] = (char)rnd(256);
        for (size_t len = 0; len <= 400000; len = len < 64 ? len + 1 : len * 3 / 2 + 7) {
            buf z = BUF_INIT;
            if (lz4_stream_begin(g_lctx, &z, len) != 0 || lz4_stream_feed(g_lctx, &z, b, len) != 0 ||
                lz4_stream_end(g_lctx, &z) != 0) {
                grew++;
                buf_free(&z);
                continue;
            }
            size_t room = z.len + lz4_stream_slack(len);
            buf    w    = { .p = malloc(room), .len = 0, .cap = room };
            CHECK(w.p != nullptr);
            if (!w.p) {
                buf_free(&z);
                break;
            }
            if (lz4_stream_begin(g_lctx, &w, len) != 0)
                grew++;
            for (size_t at = 0, piece = 1; at < len; at += piece, piece = piece * 2 + 1) {
                if (piece > len - at)
                    piece = len - at;
                if (lz4_stream_feed(g_lctx, &w, b + at, piece) != 0)
                    grew++;
            }
            if (lz4_stream_end(g_lctx, &w) != 0 || w.cap != room || w.len != z.len)
                grew++;
            cases++;
            free(w.p);
            buf_free(&z);
        }
    }
    CHECK(cases > 100);
    CHECK_U64(grew, 0);
    free(b);
    lz4_free(g_lctx);
    g_lctx = nullptr;
}

void suite_lz4(void)
{
    test_run("lz4/xxh32-vectors", test_xxh32_vectors);
    test_run("lz4/short-inputs", test_short_inputs);
    test_run("lz4/every-byte-value", test_every_byte_value);
    test_run("lz4/runs", test_runs);
    test_run("lz4/lengths-at-the-edges", test_lengths_at_the_edges);
    test_run("lz4/offsets-at-the-window", test_offsets_at_the_window);
    test_run("lz4/incompressible", test_incompressible);
    test_run("lz4/records", test_records);
    test_run("lz4/mixtures", test_mixtures);
    test_run("lz4/stream-header", test_stream_header);
    test_run("lz4/stream-round-trips", test_stream_round_trips);
    test_run("lz4/stream-window-wraps", test_stream_window_wraps);
    test_run("lz4/stream-records", test_stream_records);
    test_run("lz4/stream-written-in-place", test_stream_written_in_place);
    test_run("lz4/stream-slack-is-enough", test_stream_slack_is_enough);
    lz4_free(g_wctx);
    g_wctx = nullptr;
}
