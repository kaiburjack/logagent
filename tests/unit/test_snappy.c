#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "snappy.h"
#include "suites.h"
#include "test.h"

static int sn_whole(buf *out, const char *data, size_t n)
{
    snappy_stream ss;
    buf           in = BUF_INIT;
    int           rc = snappy_stream_begin(&ss, out, n) != 0 || buf_append(&in, data, n) != 0 ||
                     snappy_stream_end(&ss, out, &in) != 0
                           ? -1
                           : 0;
    buf_free(&in);
    return rc;
}

static void round_trip(const char *what, const char *data, size_t n)
{
    buf packed = BUF_INIT, back = BUF_INIT;

    if (sn_whole(&packed, data, n) != 0) {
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

    buf b = BUF_INIT;
    CHECK(sn_whole(&b, "", 0) == 0);
    CHECK_U64(b.len, 1);
    CHECK_U64((unsigned char)b.p[0], 0);
    buf_free(&b);
}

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

static void test_literal_length_forms(void)
{
    static const size_t sizes[] = { 59, 60, 61, 255, 256, 257, 65535, 65536, 70000 };
    char               *data    = malloc(70000);
    CHECK(data != nullptr);
    if (!data)
        return;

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

    buf b = BUF_INIT;
    CHECK(sn_whole(&b, data, sizeof(data)) == 0);
    CHECK(b.len < sizeof(data) / 15);
    buf_free(&b);

    for (size_t i = 0; i < sizeof(data); i++)
        data[i] = (char)('a' + (i % 7));
    round_trip("short period", data, sizeof(data));
}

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
    CHECK(sn_whole(&b, lines.p, lines.len) == 0);
    CHECK(b.len < lines.len / 5);
    buf_free(&b);
    buf_free(&lines);
}

static void test_short_literals(void)
{
    char data[1024];
    for (size_t i = 0; i < 80; i++)
        data[i] = (char)i;
    for (size_t match = 4; match <= 76; match++) {
        memcpy(data + 80, data, match);
        memset(data + 80 + match, 0xff, 16);
        round_trip("match followed by a mismatch", data, 96 + match);
        round_trip("match at the input margin", data, 80 + match);
        memcpy(data + 80 + match, data + 1, 16);
        round_trip("another match just inside the search limit", data, 96 + match);
        round_trip("another match just outside the search limit", data, 95 + match);
    }

    for (size_t lit = 1; lit <= 20; lit++) {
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

        round_trip("literal into the margin", data, 60 + lit + 15);
        round_trip("literal into the margin, one short", data, 60 + lit + 14);
    }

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

static void test_one_byte_between_matches(void)
{
    char data[64];
    for (size_t i = 0; i < 32; i++)
        data[i] = (char)('A' + i);

    // Place the mismatch in each byte of the first word after the four-byte
    // match. The next probe needs the fifth byte starting at that mismatch.
    for (size_t match = 4; match < 12; match++) {
        memcpy(data + 32, data + 1, match);
        data[32 + match] = '-';
        memcpy(data + 33 + match, data + 13, 16);
        size_t n = 49 + match;
        round_trip("one literal byte between matches", data, n);

        // A missed probe still decodes, but leaves the final 16 bytes literal.
        buf packed = BUF_INIT;
        MUST_OK(sn_whole(&packed, data, n));
        CHECK(packed.len < 50);
        buf_free(&packed);
    }
}

static void test_search_after_a_copy(void)
{
    // The copy of C..J ends at offset 32. Put the final match at each
    // distance where the search changes stride or reaches its input limit.
    // Resetting the skip counter after a missed one-byte probe changes
    // which of these matches are found, even though decoding still works.
    char data[32 + 39 + 17];
    memcpy(data, "ABCDEFGHIJKLMNOPQRSTUVWX", 24);
    memcpy(data + 24, data + 2, 8);
    for (size_t gap = 0; gap <= 39; gap++) {
        for (size_t i = 0; i < gap; i++)
            data[32 + i] = (char)(128 + i);
        for (size_t tail = 15; tail <= 17; tail++) {
            memcpy(data + 32 + gap, data + 3, tail);
            size_t n = 32 + gap + tail;
            round_trip("search after a copy", data, n);
            buf packed = BUF_INIT;
            MUST_OK(sn_whole(&packed, data, n));
            bool found = tail > 15 && (gap <= 32 || (tail == 17 && gap % 2));
            size_t literal = gap + (found ? 0 : tail);
            // One byte for the block size, 25 for the initial literal
            // and two for the first copy. A second copy uses three.
            CHECK_U64(packed.len, 28 + (literal ? 1 + literal : 0) + (found ? 3 : 0));
            buf_free(&packed);
        }
    }
}

static void test_match_probe_window(void)
{
    // The first match starts at byte 32. Give it just under, exactly and
    // just over 264 bytes of input, with no allocator slack at the end.
    for (size_t room = 263; room <= 265; room++) {
        size_t n = 32 + room;
        char *data = malloc(n);
        CHECK(data != nullptr);
        if (!data)
            return;
        for (size_t i = 0; i < n; i++)
            data[i] = (char)(i % 32);
        for (size_t match = 4; match <= room; match++) {
            if (match < room)
                data[32 + match] = '-';
            buf in = { .p = data, .len = n, .cap = n };
            buf packed = BUF_INIT, back = BUF_INIT;
            snappy_stream ss;
            MUST_OK(snappy_stream_begin(&ss, &packed, n));
            MUST_OK(snappy_stream_end(&ss, &packed, &in));
            CHECK_U64(in.len, 0);
            CHECK(packed.len < 80);
            CHECK(snappy_ref_uncompress(packed.p, packed.len, &back));
            CHECK(back.len == n && memcmp(back.p, data, n) == 0);
            buf_free(&packed);
            buf_free(&back);
            if (match < room)
                data[32 + match] = (char)(match % 32);
        }
        free(data);
    }
}

static void test_copy_tag_boundaries(void)
{
    // The run of 'z' ends at the second "abcd". The following match
    // points at byte zero. Twelve bytes of literal data keep a four-byte
    // match within reach and leave no room for another match afterwards.
    static const size_t OFFSETS[] = { 255, 256, 511, 512, 1024, 1792, 2047, 2048, 2049, 65535 };
    static const struct {
        size_t length, last;
    } MATCHES[] = {
        { 4, 4 }, { 5, 5 }, { 10, 10 }, { 11, 11 }, { 12, 12 }, { 13, 13 },
        { 63, 63 }, { 64, 64 }, { 65, 5 }, { 66, 6 }, { 67, 7 }, { 68, 4 },
        { 75, 11 }, { 76, 12 }, { 128, 64 }, { 129, 5 }, { 132, 4 },
    };
    static const char END[] = "ABCDEFGHIJKL";
    char *data = malloc(65535 + 132 + sizeof(END));
    CHECK(data != nullptr);
    if (!data)
        return;
    for (size_t i = 0; i < _Countof(OFFSETS); i++) {
        size_t off = OFFSETS[i];
        memcpy(data, "abcd", 4);
        memset(data + 4, 'z', off - 4);
        for (size_t j = 0; j < _Countof(MATCHES); j++) {
            size_t len = MATCHES[j].length, last = MATCHES[j].last;
            memcpy(data + off, data, len);
            memcpy(data + off + len, END, sizeof(END) - 1);
            size_t n = off + len + sizeof(END) - 1;
            buf packed = BUF_INIT, back = BUF_INIT;
            MUST_OK(sn_whole(&packed, data, n));
            CHECK(snappy_ref_uncompress(packed.p, packed.len, &back));
            CHECK(back.len == n && !memcmp(back.p, data, n));
            // A legal but unnecessarily wide tag still round trips.
            size_t width = off < 2048 && last < 12 ? 2 : 3;
            CHECK(packed.len >= sizeof(END) + width);
            if (packed.len >= sizeof(END) + width) {
                const unsigned char *p = (const unsigned char *)packed.p +
                                         packed.len - sizeof(END) - width;
                CHECK_U64(p[width], (sizeof(END) - 2) << 2);
                if (width == 2) {
                    CHECK_U64(p[0] & 3, 1);
                    CHECK_U64(((p[0] >> 2) & 7) + 4, last);
                    CHECK_U64(((p[0] >> 5) << 8) | p[1], off);
                } else {
                    CHECK_U64(p[0] & 3, 2);
                    CHECK_U64((p[0] >> 2) + 1, last);
                    CHECK_U64((p[2] << 8) | p[1], off);
                }
            }
            buf_free(&packed);
            buf_free(&back);
        }
    }
    free(data);
}

static void test_match_ends_at_table_wrap(void)
{
    char *data = malloc(2 * 65536 + 32);
    CHECK(data != nullptr);
    if (!data)
        return;
    for (size_t at = 65536; at <= 2 * 65536; at += 65536) {
        // The first match ends exactly where an untouched slot's zero offset
        // would point back to the current position.
        memset(data, 'a', at);
        memset(data + at, 'b', 32);
        round_trip("zero distance after table wrap", data, at + 32);
    }
    free(data);
}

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
        data[i] = (char)((x >> 24) % 8 + 'a');
    }

    round_trip("200 KB", data, n);
    round_trip("exactly one block", data, 65536);
    round_trip("one block plus one", data, 65537);
    round_trip("one block less one", data, 65535);
    free(data);
}

static uint32_t g_sseed = 4242;
static unsigned srnd(unsigned n)
{
    g_sseed = g_sseed * 1103515245u + 12345u;
    return (g_sseed >> 16) % n;
}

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
    test_run("snappy/one-byte-between-matches", test_one_byte_between_matches);
    test_run("snappy/search-after-a-copy", test_search_after_a_copy);
    test_run("snappy/match-probe-window", test_match_probe_window);
    test_run("snappy/copy-tag-boundaries", test_copy_tag_boundaries);
    test_run("snappy/match-ends-at-table-wrap", test_match_ends_at_table_wrap);
    test_run("snappy/multiple-blocks", test_multiple_blocks);
    test_run("snappy/stream-round-trips", test_stream_round_trips);
    test_run("snappy/stream-region-reach", test_stream_region_reach);
    test_run("snappy/stream-literal-past-64k", test_stream_literal_past_64k);
    test_run("snappy/stream-slack-is-enough", test_stream_slack_is_enough);
    test_run("snappy/stream-slack-holds-past-a-quarter-block",
             test_stream_slack_holds_past_a_quarter_block);
}
