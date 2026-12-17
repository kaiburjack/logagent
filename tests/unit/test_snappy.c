#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "snappy.h"
#include "suites.h"
#include "test.h"


/* ------------------------------------------------------------- checks -- */

static void round_trip(const char *what, const char *data, size_t n)
{
    buf packed = BUF_INIT, back = BUF_INIT;

    if (snappy_compress(&packed, data, n) != 0) {
        test_failf(__FILE__, __LINE__, "%s: compress failed", what);
        goto out;
    }

    test_checks++;
    if (packed.len > snappy_max_compressed_len(n))
        test_failf(__FILE__, __LINE__, "%s: %zu bytes exceeds the %zu-byte bound", what,
                   packed.len, snappy_max_compressed_len(n));

    test_checks++;
    if (!snappy_ref_uncompress(packed.p, packed.len, &back)) {
        test_failf(__FILE__, __LINE__, "%s: output is not decodable", what);
        goto out;
    }

    test_checks++;
    if (back.len != n || (n && memcmp(back.p, data, n) != 0))
        test_failf(__FILE__, __LINE__, "%s: round trip differs (%zu vs %zu bytes)", what, back.len,
                   n);

out:
    buf_free(&packed);
    buf_free(&back);
}

static void test_empty_and_tiny(void)
{
    round_trip("empty", "", 0);
    round_trip("one byte", "x", 1);
    round_trip("short", "hello", 5);

    /* An empty input is a single zero-length varint and nothing else. */
    buf b = BUF_INIT;
    CHECK(snappy_compress(&b, "", 0) == 0);
    CHECK_U64(b.len, 1);
    CHECK_U64((unsigned char)b.p[0], 0);
    buf_free(&b);
}

/* Below the matcher's lookahead margin a block is emitted as one literal,
 * which is the boundary most worth walking over. */
static void test_margin_boundary(void)
{
    char data[64];
    for (size_t i = 0; i < sizeof(data); i++)
        data[i] = (char)('a' + (i % 26));

    for (size_t n = 0; n <= sizeof(data); n++) {
        char what[32];
        snprintf(what, sizeof(what), "len %zu", n);
        round_trip(what, data, n);
    }
}

/* Literal lengths of 60 and above move out of the tag byte and into one,
 * two, or three trailing bytes. */
static void test_literal_length_forms(void)
{
    static const size_t sizes[] = { 59, 60, 61, 255, 256, 257, 65535, 65536, 70000 };
    char               *data    = malloc(70000);
    CHECK(data != nullptr);
    if (!data)
        return;

    /* Incompressible enough that the encoder has to emit literals. */
    uint32_t x = 123456789u;
    for (size_t i = 0; i < 70000; i++) {
        x    = x * 1103515245u + 12345u;
        data[i] = (char)(x >> 24);
    }

    for (size_t i = 0; i < _Countof(sizes); i++) {
        char what[32];
        snprintf(what, sizeof(what), "random %zu", sizes[i]);
        round_trip(what, data, sizes[i]);
    }
    free(data);
}

static void test_repetitive(void)
{
    char data[8192];
    memset(data, 'a', sizeof(data));
    round_trip("all one byte", data, sizeof(data));

    /* This must actually compress, not merely survive the trip: a run of one
     * byte is the case back-references exist for. A copy encodes at most 64
     * bytes in three, so 21:1 is the format's ceiling and anything near it
     * means the matcher is extending runs properly. */
    buf b = BUF_INIT;
    CHECK(snappy_compress(&b, data, sizeof(data)) == 0);
    CHECK(b.len < sizeof(data) / 15);
    buf_free(&b);

    for (size_t i = 0; i < sizeof(data); i++)
        data[i] = (char)('a' + (i % 7));
    round_trip("short period", data, sizeof(data));
}

/* Log lines are the actual workload: highly repetitive prefixes with a little
 * variation, which is what the copy encoding is good at. */
static void test_log_lines(void)
{
    buf lines = BUF_INIT;
    for (int i = 0; i < 400; i++)
        MUST_OK(buf_printf(&lines,
                           "{\"ts\":\"2026-08-21T09:%02d:%02d.123456789Z\",\"level\":\"info\","
                           "\"msg\":\"request served\",\"path\":\"/api/v1/items\","
                           "\"status\":200,\"latency_ms\":%d}\n",
                           i / 60, i % 60, i % 97));

    round_trip("log lines", lines.p, lines.len);

    buf b = BUF_INIT;
    CHECK(snappy_compress(&b, lines.p, lines.len) == 0);
    /* Loki's push path lives or dies on this ratio. */
    CHECK(b.len < lines.len / 5);
    buf_free(&b);
    buf_free(&lines);
}

/* A literal of up to sixteen bytes between two matches is written as one
 * sixteen-byte copy, reading past its end and writing past the cursor; a
 * literal in the block's tail is not. Every literal length from one to
 * twenty, in both places, and a literal that ends exactly on the matcher's
 * margin, each decoded back to the byte. */
static void test_short_literals(void)
{
    char data[1024];
    for (size_t lit = 1; lit <= 20; lit++) {
        /* Sixty repeating bytes, the literal, sixty more of the run, then a
         * tail literal of the same length at the very end. */
        size_t n = 0;
        memset(data + n, 'r', 60);
        n += 60;
        for (size_t i = 0; i < lit; i++)
            data[n++] = (char)('0' + (i % 10));
        memset(data + n, 'r', 60);
        n += 60;
        for (size_t i = 0; i < lit; i++)
            data[n++] = (char)('a' + (i % 26));
        round_trip("literal between matches, and at the tail", data, n);

        /* The literal ends where the matcher stops looking. */
        round_trip("literal into the margin", data, 60 + lit + 15);
        round_trip("literal into the margin, one short", data, 60 + lit + 14);
    }

    /* Many short literals in a row, as digits between copies of an entry. */
    size_t n = 0;
    for (unsigned i = 0; i < 40 && n + 24 < sizeof data; i++) {
        memcpy(data + n, "entry-", 6);
        n += 6;
        n += (size_t)snprintf(data + n, sizeof data - n, "%u", i * 7919u);
        memcpy(data + n, "-fields-", 8);
        n += 8;
    }
    round_trip("digits between copies", data, n);
}

/* Input larger than one 64 KB block, so the encoder resets its table and the
 * offsets stay inside sixteen bits. */
static void test_multiple_blocks(void)
{
    size_t n    = 200 * 1024;
    char  *data = malloc(n);
    CHECK(data != nullptr);
    if (!data)
        return;

    uint32_t x = 42;
    for (size_t i = 0; i < n; i++) {
        x = x * 1103515245u + 12345u;
        /* Compressible, but with enough noise to produce real matches rather
         * than one enormous run. */
        data[i] = (char)((x >> 24) % 8 + 'a');
    }

    round_trip("200 KB", data, n);
    round_trip("exactly one block", data, 65536);
    round_trip("one block plus one", data, 65537);
    round_trip("one block less one", data, 65535);
    free(data);
}

/* The block format written a piece at a time into a buffer of the caller's,
 * some pieces cut back before they are taken and takes now after one piece
 * and now after several: what decodes is what was kept, whatever length was
 * hinted. */
static uint32_t g_sseed = 4242;
static unsigned srnd(unsigned n)
{
    g_sseed = g_sseed * 1103515245u + 12345u;
    return (g_sseed >> 16) % n;
}

/* Fed: appended in quarter-blocks and taken after each, as a copying caller
 * would. */
static bool sn_feed(snappy_stream *ss, buf *out, buf *in, const char *data, size_t n)
{
    while (n > 0) {
        size_t piece = n < 16384 ? n : 16384;
        if (buf_append(in, data, piece) != 0 || snappy_stream_take(ss, out, in) != 0)
            return false;
        data += piece;
        n -= piece;
    }
    return true;
}

/* As sn_feed(), in pieces of `piece` bytes. */
static bool sn_feed_by(snappy_stream *ss, buf *out, buf *in, const char *data, size_t n,
                       size_t piece)
{
    while (n > 0) {
        size_t k = n < piece ? n : piece;
        if (buf_append(in, data, k) != 0 || snappy_stream_take(ss, out, in) != 0)
            return false;
        data += k;
        n -= k;
    }
    return true;
}

static void test_stream_round_trips(void)
{
    char *b = malloc(400000);
    CHECK(b != nullptr);
    if (!b)
        return;
    for (size_t i = 0; i < 400000; i++)
        b[i] = i % 977 < 600 ? "the same words over and over "[i % 29] : (char)srnd(256);
    snappy_stream ss;
    buf           z = BUF_INIT, back = BUF_INIT, kept = BUF_INIT, in = BUF_INIT;
    unsigned      bad = 0, rounds = 0;
    for (size_t n = 0; n <= 400000; n = n < 70 ? n + 1 : n * 2 + 13, rounds++) {
        for (int cut = 0; cut < 2; cut++) {
            /* A hint of nothing, of the length, and of far more: the length the
             * format starts with comes out right either way. */
            for (size_t hint = 0; hint < 3; hint++) {
                buf_reset(&z);
                buf_reset(&kept);
                buf_reset(&in);
                size_t h = hint == 0 ? 0 : hint == 1 ? n : n * 300 + 100000;
                bad += snappy_stream_begin(&ss, &z, h) != 0;
                for (size_t at = 0; at < n;) {
                    size_t piece = srnd(4) == 0 ? 1 + srnd(9) : 1 + srnd(16000);
                    if (piece > n - at)
                        piece = n - at;
                    if (cut) {
                        size_t before = in.len;
                        bad += buf_append(&in, b + at, piece) != 0;
                        if (srnd(5) == 0) {
                            in.len = before;
                        } else {
                            bad += buf_append(&kept, b + at, piece) != 0;
                            if (srnd(3))
                                bad += snappy_stream_take(&ss, &z, &in) != 0;
                        }
                    } else {
                        bad += !sn_feed(&ss, &z, &in, b + at, piece);
                        bad += buf_append(&kept, b + at, piece) != 0;
                    }
                    at += piece;
                }
                bad += snappy_stream_end(&ss, &z, &in) != 0;
                buf_reset(&back);
                if (!snappy_ref_uncompress(z.p, z.len, &back) || back.len != kept.len ||
                    (kept.len && memcmp(back.p, kept.p, kept.len) != 0))
                    bad++;
                if (z.len > snappy_max_compressed_len(kept.len) + 5)
                    bad++;
            }
        }
    }
    CHECK(rounds > 20);
    CHECK_U64(bad, 0);
    buf_free(&z);
    buf_free(&back);
    buf_free(&kept);
    buf_free(&in);
    free(b);
}

/* A run longer than a block -- written whole and taken at once -- with a
 * repeat just inside and just past what a two-byte offset reaches: the far one
 * has to be found out and written as literals, not as an offset that wraps. */
static void test_stream_region_reach(void)
{
    enum { LEN = 90000 };
    snappy_stream ss;
    buf           z = BUF_INIT, back = BUF_INIT, in = BUF_INIT;
    unsigned      bad = 0;
    for (size_t gap = 65533; gap <= 65538; gap++) {
        buf_reset(&z);
        buf_reset(&in);
        bad += snappy_stream_begin(&ss, &z, LEN) != 0;
        bad += buf_reserve(&in, LEN) != 0;
        /* Filler that matches all along keeps the encoder probing every
         * position rather than skipping ahead as it does over noise, so the
         * one stretch of noise is in its table where it was first written
         * and looked up where it is written again. */
        char *p = in.p;
        for (size_t i = 0; i < LEN; i++)
            p[i] = "abcdefgh"[i % 8];
        for (size_t i = 0; i < 64; i++)
            p[100 + i] = (char)(0x80 | srnd(128));
        memcpy(p + 100 + gap, p + 100, 64);
        in.len = LEN;
        static char want[LEN];
        memcpy(want, p, LEN);
        bad += snappy_stream_take(&ss, &z, &in) != 0;
        bad += snappy_stream_end(&ss, &z, &in) != 0;
        buf_reset(&back);
        if (!snappy_ref_uncompress(z.p, z.len, &back) || back.len != LEN ||
            memcmp(back.p, want, LEN) != 0)
            bad++;
    }
    CHECK_U64(bad, 0);
    buf_free(&z);
    buf_free(&back);
    buf_free(&in);
}

/* Checks that a run longer than 64 KB with no match in it decodes. A take
 * compresses everything written since the last one, so the Loki sink can
 * produce such a run from incompressible lines. Its literal is then longer
 * than a two-byte length can hold, and needs the three-byte form. */
static void test_stream_literal_past_64k(void)
{
    static const size_t SIZES[] = { 65536, 65537, 70000, 300000 };
    snappy_stream       ss;
    buf                 z = BUF_INIT, back = BUF_INIT, in = BUF_INIT, want = BUF_INIT;
    unsigned            bad = 0;
    for (size_t k = 0; k < _Countof(SIZES); k++) {
        buf_reset(&z);
        buf_reset(&in);
        buf_reset(&want);
        for (size_t i = 0; i < SIZES[k]; i++)
            bad += buf_putc(&want, (char)srnd(256)) != 0;
        bad += buf_append(&in, want.p, want.len) != 0;
        bad += snappy_stream_begin(&ss, &z, want.len) != 0;
        bad += snappy_stream_end(&ss, &z, &in) != 0;
        buf_reset(&back);
        if (!snappy_ref_uncompress(z.p, z.len, &back) || back.len != want.len ||
            memcmp(back.p, want.p, want.len) != 0)
            bad++;
        if (z.len > snappy_max_compressed_len(want.len))
            bad++;
    }
    CHECK_U64(bad, 0);
    buf_free(&z);
    buf_free(&back);
    buf_free(&in);
    buf_free(&want);
}

/* Fed a quarter-block at a time, the stream is the one-shot, byte for byte:
 * its runs are exactly the one-shot's blocks. */
static void test_stream_is_the_one_shot(void)
{
    buf b = BUF_INIT, whole = BUF_INIT, z = BUF_INIT, in = BUF_INIT;
    for (unsigned i = 0; i < 5000; i++)
        CHECK_U64(buf_printf(&b, "{\"seq\":%u,\"msg\":\"answered %u in %ums\"}\n", i,
                             200 + i % 3, i % 17),
                  0);
    snappy_stream ss;
    CHECK_U64(snappy_compress(&whole, b.p, b.len), 0);
    CHECK_U64(snappy_stream_begin(&ss, &z, b.len), 0);
    CHECK(sn_feed(&ss, &z, &in, b.p, b.len));
    CHECK_U64(snappy_stream_end(&ss, &z, &in), 0);
    CHECK(z.len == whole.len && memcmp(z.p, whole.p, z.len) == 0);
    buf_free(&b);
    buf_free(&whole);
    buf_free(&z);
    buf_free(&in);
}

/* The same when more than a quarter of a block is written between takes, as
 * the Loki sink writes it: pieces it closes once they reach 16 KB, so each
 * one past that by the entry that crossed the line -- 32 KB here, a stack
 * trace joined into one -- after the short last pieces of other streams have
 * left a block less a byte waiting. Log lines, which compress well, so that
 * the output of the run does not pay for its own reserve. */
static void test_stream_slack_holds_past_a_quarter_block(void)
{
    static constexpr size_t PIECES[] = { 16896, 16896, 16896, 14847, 16384 + 32768 };
    buf b = BUF_INIT, in = BUF_INIT, z = BUF_INIT;
    for (unsigned i = 0; b.len < 200000; i++)
        CHECK_U64(buf_printf(&b, "{\"seq\":%u,\"msg\":\"answered %u in %ums\"}\n", i,
                             200 + i % 3, i % 17),
                  0);
    size_t len = 0;
    for (size_t i = 0; i < _Countof(PIECES); i++)
        len += PIECES[i];
    snappy_stream ss;
    bool          ok = snappy_stream_begin(&ss, &z, len) == 0;
    for (size_t i = 0, at = 0; ok && i < _Countof(PIECES); at += PIECES[i++])
        ok = sn_feed_by(&ss, &z, &in, b.p + at, PIECES[i], PIECES[i]);
    CHECK(ok && snappy_stream_end(&ss, &z, &in) == 0);

    size_t room = z.len + snappy_stream_slack(len, PIECES[_Countof(PIECES) - 1]);
    buf    w    = { .p = malloc(room), .len = 0, .cap = room };
    CHECK(w.p != nullptr);
    if (w.p) {
        buf_reset(&in);
        ok = snappy_stream_begin(&ss, &w, len) == 0;
        for (size_t i = 0, at = 0; ok && i < _Countof(PIECES); at += PIECES[i++])
            ok = sn_feed_by(&ss, &w, &in, b.p + at, PIECES[i], PIECES[i]);
        CHECK(ok && snappy_stream_end(&ss, &w, &in) == 0);
        test_checks++;
        if (w.cap != room)
            test_failf(__FILE__, __LINE__, "grew from %zu to %zu for %zu bytes in", room, w.cap,
                       len);
        free(w.p);
    }
    buf_free(&b);
    buf_free(&in);
    buf_free(&z);
}

/* What a stream asks of `out` past what it writes is snappy_stream_slack(): a
 * buffer with exactly the output and that much room is never grown -- which
 * is what the Loki sink's keep rests on, so that the buffer is not freed and
 * made again around every push. */
static void test_stream_slack_is_enough(void)
{
    char *b = malloc(300000);
    CHECK(b != nullptr);
    if (!b)
        return;
    for (size_t i = 0; i < 300000; i++)
        b[i] = (char)(i & 1 ? srnd(256) : 'q');
    snappy_stream ss;
    buf           in    = BUF_INIT;
    unsigned      grew  = 0, cases = 0;
    for (size_t len = 0; len <= 300000; len = len < 64 ? len + 1 : len * 3 / 2 + 7, cases++) {
        buf z = BUF_INIT;
        buf_reset(&in);
        if (snappy_stream_begin(&ss, &z, len) != 0 || !sn_feed(&ss, &z, &in, b, len) ||
            snappy_stream_end(&ss, &z, &in) != 0) {
            grew++;
            buf_free(&z);
            continue;
        }
        size_t room = z.len + snappy_stream_slack(len, 16384);
        buf    w    = { .p = malloc(room), .len = 0, .cap = room };
        if (!w.p) {
            buf_free(&z);
            break;
        }
        buf_reset(&in);
        if (snappy_stream_begin(&ss, &w, len) != 0)
            grew++;
        for (size_t at = 0, piece = 1; at < len; at += piece, piece = piece * 2 + 1) {
            if (piece > len - at)
                piece = len - at;
            if (!sn_feed(&ss, &w, &in, b + at, piece))
                grew++;
        }
        if (snappy_stream_end(&ss, &w, &in) != 0 || w.cap != room)
            grew++;
        free(w.p);
        buf_free(&z);
    }
    CHECK(cases > 50);
    CHECK_U64(grew, 0);
    buf_free(&in);
    free(b);
}

void suite_snappy(void)
{
    test_run("snappy/empty-and-tiny", test_empty_and_tiny);
    test_run("snappy/margin-boundary", test_margin_boundary);
    test_run("snappy/literal-length-forms", test_literal_length_forms);
    test_run("snappy/repetitive", test_repetitive);
    test_run("snappy/log-lines", test_log_lines);
    test_run("snappy/short-literals", test_short_literals);
    test_run("snappy/multiple-blocks", test_multiple_blocks);
    test_run("snappy/stream-round-trips", test_stream_round_trips);
    test_run("snappy/stream-region-reach", test_stream_region_reach);
    test_run("snappy/stream-literal-past-64k", test_stream_literal_past_64k);
    test_run("snappy/stream-is-the-one-shot", test_stream_is_the_one_shot);
    test_run("snappy/stream-slack-is-enough", test_stream_slack_is_enough);
    test_run("snappy/stream-slack-holds-past-a-quarter-block",
             test_stream_slack_holds_past_a_quarter_block);
}
