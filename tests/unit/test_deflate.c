/* gzip, checked against a decoder written from the RFC rather than from the
 * encoder.
 *
 * A compressor is the kind of code that is either exactly right or quietly
 * wrong: a stream with one bit out of place still looks like a stream, and the
 * first thing that notices is a receiver rejecting a whole batch. So every
 * case here does the same thing -- compress, inflate with the reference,
 * compare against the original -- and the interesting part is the inputs.
 */
#include <stdlib.h>
#include <string.h>

#include "deflate.h"
#include "suites.h"
#include "test.h"

/* Compresses, inflates with the independent decoder, and checks the bytes came
 * back. Returns the compressed size so a caller can say something about it. */
/* One context for the suite: the point of it being a handle is that it is not
 * rebuilt per call, and reusing it here is also what proves calls really are
 * independent -- every case below round-trips through the same tables. */
static gzip_ctx *g_ctx;

static size_t round_trip(const char *in, size_t n, int line)
{
    buf gz = BUF_INIT, back = BUF_INIT;

    test_checks++;
    if (gzip_compress(g_ctx, &gz, in, n) != 0) {
        test_failf(__FILE__, line, "gzip_compress failed for %zu byte(s)", n);
        buf_free(&gz);
        return 0;
    }
    if (gz.len > gzip_max_compressed_len(n))
        test_failf(__FILE__, line, "%zu byte(s) compressed to %zu, past the stated bound %zu", n,
                   gz.len, gzip_max_compressed_len(n));

    test_checks++;
    if (!gzip_ref_uncompress(gz.p, gz.len, &back)) {
        test_failf(__FILE__, line, "the reference decoder refused %zu compressed byte(s)",
                   gz.len);
        buf_free(&gz);
        buf_free(&back);
        return 0;
    }

    test_checks++;
    if (back.len != n || (n && memcmp(back.p, in, n) != 0)) {
        test_failf(__FILE__, line, "round trip changed the bytes: %zu in, %zu out", n, back.len);
        for (size_t i = 0; i < n && i < back.len; i++) {
            if (in[i] != back.p[i]) {
                test_failf(__FILE__, line, "first difference at byte %zu: 0x%02x -> 0x%02x", i,
                           (unsigned char)in[i], (unsigned char)back.p[i]);
                break;
            }
        }
    }

    size_t out = gz.len;
    buf_free(&gz);
    buf_free(&back);
    return out;
}

static void test_short_inputs(void)
{
    /* Nothing at all still has to be a valid member: an empty request body is
     * a thing a receiver can be sent. */
    round_trip("", 0, __LINE__);

    /* Shorter than the shortest match, so nothing can be anything but a
     * literal -- which is the branch that skips the match finder entirely. */
    round_trip("a", 1, __LINE__);
    round_trip("ab", 2, __LINE__);
    round_trip("abc", 3, __LINE__);
    round_trip("abcd", 4, __LINE__);
}

static void test_every_byte_value(void)
{
    /* All 256 values, which is what reaches the nine-bit half of the fixed
     * alphabet -- everything above 143 -- and the only case where the output
     * can be larger than the input. */
    char all[256];
    for (int i = 0; i < 256; i++)
        all[i] = (char)i;
    round_trip(all, sizeof(all), __LINE__);

    /* And the same values repeated, so they are matched rather than emitted. */
    char rep[4096];
    for (size_t i = 0; i < sizeof(rep); i++)
        rep[i] = (char)(i & 0xff);
    round_trip(rep, sizeof(rep), __LINE__);
}

static void test_runs(void)
{
    /* A run longer than the longest match, so it has to be several. */
    char *run = malloc(100000);
    CHECK(run != nullptr);
    if (!run)
        return;
    memset(run, 'x', 100000);
    size_t got = round_trip(run, 100000, __LINE__);
    /* A hundred thousand identical bytes is the easiest thing deflate does; if
     * this is not tiny, the match finder is not finding anything. */
    CHECK(got < 2000);

    /* A distance of one, which means the copy overlaps itself. */
    memcpy(run, "ab", 2);
    for (size_t i = 2; i < 100000; i++)
        run[i] = run[i - 2];
    round_trip(run, 100000, __LINE__);
    free(run);
}

static void test_incompressible(void)
{
    /* Bytes with no structure: every one is a literal, and the stream grows.
     * The stated bound has to hold here or the caller's reserve is wrong. */
    char *noise = malloc(65536);
    CHECK(noise != nullptr);
    if (!noise)
        return;
    uint32_t s = 12345;
    for (size_t i = 0; i < 65536; i++) {
        s        = s * 1103515245u + 12345u;
        noise[i] = (char)((s >> 16) & 0xff);
    }
    round_trip(noise, 65536, __LINE__);
    free(noise);
}

/* Past the window, so a match has to be refused for being too far back and the
 * position arithmetic has to survive wrapping. */
static void test_past_the_window(void)
{
    size_t n   = 200000;
    char  *big = malloc(n);
    CHECK(big != nullptr);
    if (!big)
        return;

    /* A distinctive head, a long uncompressible middle, then the head again --
     * which is further back than 32768 and must not be matched to. */
    memcpy(big, "THE-HEAD-OF-THE-INPUT-", 22);
    uint32_t s = 999;
    for (size_t i = 22; i < n - 22; i++) {
        s      = s * 1103515245u + 12345u;
        big[i] = (char)((s >> 16) & 0xff);
    }
    memcpy(big + n - 22, "THE-HEAD-OF-THE-INPUT-", 22);
    round_trip(big, n, __LINE__);
    free(big);
}

/* The shape this encoder exists for, and the number the plan is measured
 * against: an OTLP body is the same attribute keys again on every record. */
static void test_repetitive_records(void)
{
    buf b = BUF_INIT;
    for (int i = 0; i < 2000; i++) {
        char line[256];
        int  n = snprintf(line, sizeof(line),
                          "k8s.namespace.nameprodk8s.pod.nameapi-0k8s.container.nameapi"
                          "http.response.status_code%dhttp.request.methodGETurl.path/v1/items/%d",
                          200 + (i % 5) * 100, i);
        CHECK_U64(buf_append(&b, line, (size_t)n), 0);
    }
    size_t got = round_trip(b.p, b.len, __LINE__);
    CHECK(got > 0);
    /* Ten to one is a low bar for this shape of data; the measured figure on a
     * real body was better. It is here to fail if the match finder regresses
     * into emitting literals. */
    if (got && b.len / got < 10)
        test_failf(__FILE__, __LINE__, "%zu bytes compressed to %zu, only %zux", b.len, got,
                   b.len / (got ? got : 1));
    buf_free(&b);
}

/* Every length from nothing to past the longest match, because the length
 * alphabet has twenty-nine slots with different extra-bit widths and an
 * off-by-one in the slot lookup only shows up at a boundary. */
static void test_all_match_lengths(void)
{
    for (size_t len = 1; len <= 300; len++) {
        buf b = BUF_INIT;
        /* "abc" then len bytes that repeat it, so the encoder has to name a
         * match of about that length. */
        CHECK_U64(buf_append(&b, "abc", 3), 0);
        for (size_t i = 0; i < len; i++)
            CHECK_U64(buf_putc(&b, "abc"[i % 3]), 0);
        round_trip(b.p, b.len, __LINE__);
        buf_free(&b);
    }
}

/* Nothing may read past what it was given, and the bound has to hold for a
 * size that is not a whole number of anything. */
static void test_odd_sizes(void)
{
    char *src = malloc(70000);
    CHECK(src != nullptr);
    if (!src)
        return;
    for (size_t i = 0; i < 70000; i++)
        src[i] = (char)('a' + (i % 26) + (i / 1000 % 3));
    static const size_t SIZES[] = { 5, 31, 32, 33, 127, 128, 129, 255, 257, 511,
                                    1023, 1024, 1025, 32767, 32768, 32769, 65535, 65536, 70000 };
    for (size_t i = 0; i < sizeof(SIZES) / sizeof(SIZES[0]); i++)
        round_trip(src, SIZES[i], __LINE__);
    free(src);
}

void suite_deflate(void)
{
    g_ctx = gzip_new();
    CHECK(g_ctx != nullptr);
    if (!g_ctx)
        return;
    test_run("deflate/short-inputs", test_short_inputs);
    test_run("deflate/every-byte-value", test_every_byte_value);
    test_run("deflate/runs", test_runs);
    test_run("deflate/incompressible", test_incompressible);
    test_run("deflate/past-the-window", test_past_the_window);
    test_run("deflate/repetitive-records", test_repetitive_records);
    test_run("deflate/all-match-lengths", test_all_match_lengths);
    test_run("deflate/odd-sizes", test_odd_sizes);
    gzip_free(g_ctx);
    g_ctx = nullptr;
}
