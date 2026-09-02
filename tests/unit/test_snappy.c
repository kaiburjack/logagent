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

void suite_snappy(void)
{
    test_run("snappy/empty-and-tiny", test_empty_and_tiny);
    test_run("snappy/margin-boundary", test_margin_boundary);
    test_run("snappy/literal-length-forms", test_literal_length_forms);
    test_run("snappy/repetitive", test_repetitive);
    test_run("snappy/log-lines", test_log_lines);
    test_run("snappy/short-literals", test_short_literals);
    test_run("snappy/multiple-blocks", test_multiple_blocks);
}
