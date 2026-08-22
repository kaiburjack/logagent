#include <stdlib.h>
#include <string.h>

#include "snappy.h"
#include "suites.h"
#include "test.h"

/* ------------------------------------------------------------ decoder --
 *
 * An independent decompressor, written from the format description rather
 * than from src/snappy.c. That independence is the point: a round trip
 * through a decoder derived from the encoder would agree with it about any
 * shared misunderstanding. Loki's own Go decoder is the other half of this
 * check, and it runs in the integration pass.
 */

static bool copy_back(buf *out, size_t off, size_t len)
{
    if (off == 0 || off > out->len)
        return false;
    /* One byte at a time on purpose: offsets smaller than the length are
     * legal and mean the output repeats what it just produced. */
    for (size_t i = 0; i < len; i++)
        if (buf_putc(out, out->p[out->len - off]) != 0)
            return false;
    return true;
}

static bool sn_uncompress(const char *in, size_t n, buf *out)
{
    size_t   ip    = 0;
    uint64_t ulen  = 0;
    unsigned shift = 0;

    for (;;) {
        if (ip >= n || shift > 56)
            return false;
        unsigned char c = (unsigned char)in[ip++];
        ulen |= (uint64_t)(c & 0x7f) << shift;
        if (!(c & 0x80))
            break;
        shift += 7;
    }

    while (ip < n) {
        unsigned char tag = (unsigned char)in[ip++];
        size_t        len, off;

        switch (tag & 0x03) {
        case 0: /* literal */
            len = tag >> 2;
            if (len >= 60) {
                size_t cnt = len - 59; /* 1..4 length bytes follow */
                if (ip + cnt > n)
                    return false;
                size_t v = 0;
                for (size_t i = 0; i < cnt; i++)
                    v |= (size_t)(unsigned char)in[ip + i] << (8 * i);
                ip += cnt;
                len = v;
            }
            len += 1;
            if (ip + len > n || buf_append(out, in + ip, len) != 0)
                return false;
            ip += len;
            break;

        case 1: /* copy, 3-bit length, 11-bit offset */
            if (ip + 1 > n)
                return false;
            len = 4 + ((tag >> 2) & 0x07);
            off = ((size_t)(tag >> 5) << 8) | (unsigned char)in[ip];
            ip += 1;
            if (!copy_back(out, off, len))
                return false;
            break;

        case 2: /* copy, 6-bit length, 16-bit offset */
            if (ip + 2 > n)
                return false;
            len = 1 + (tag >> 2);
            off = (size_t)(unsigned char)in[ip] | ((size_t)(unsigned char)in[ip + 1] << 8);
            ip += 2;
            if (!copy_back(out, off, len))
                return false;
            break;

        default: /* copy, 6-bit length, 32-bit offset */
            if (ip + 4 > n)
                return false;
            len = 1 + (tag >> 2);
            off = 0;
            for (size_t i = 0; i < 4; i++)
                off |= (size_t)(unsigned char)in[ip + i] << (8 * i);
            ip += 4;
            if (!copy_back(out, off, len))
                return false;
            break;
        }
    }

    return out->len == ulen;
}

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
    if (!sn_uncompress(packed.p, packed.len, &back)) {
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
    CHECK(data != NULL);
    if (!data)
        return;

    /* Incompressible enough that the encoder has to emit literals. */
    uint32_t x = 123456789u;
    for (size_t i = 0; i < 70000; i++) {
        x    = x * 1103515245u + 12345u;
        data[i] = (char)(x >> 24);
    }

    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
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
        buf_printf(&lines,
                   "{\"ts\":\"2026-08-21T09:%02d:%02d.123456789Z\",\"level\":\"info\","
                   "\"msg\":\"request served\",\"path\":\"/api/v1/items\",\"status\":200,"
                   "\"latency_ms\":%d}\n",
                   i / 60, i % 60, i % 97);

    round_trip("log lines", lines.p, lines.len);

    buf b = BUF_INIT;
    CHECK(snappy_compress(&b, lines.p, lines.len) == 0);
    /* Loki's push path lives or dies on this ratio. */
    CHECK(b.len < lines.len / 5);
    buf_free(&b);
    buf_free(&lines);
}

/* Input larger than one 64 KB block, so the encoder resets its table and the
 * offsets stay inside sixteen bits. */
static void test_multiple_blocks(void)
{
    size_t n    = 200 * 1024;
    char  *data = malloc(n);
    CHECK(data != NULL);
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
    test_run("snappy/multiple-blocks", test_multiple_blocks);
}
