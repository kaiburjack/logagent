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

/* The worst case into exactly the room the bound promises, with a guard past
 * it, at every length to six hundred and some beyond: bytes that fixed codes
 * spend nine bits on, with nothing to match -- random bytes are not the worst
 * case, being mostly eight-bit literals. The bit writer stores several bytes
 * at a time, and none of its stores may reach past the room either. */
static void test_stays_inside_its_reserve(void)
{
    enum { GUARD = 16 };
    char *noise = malloc(70000);
    CHECK(noise != nullptr);
    if (!noise)
        return;
    uint32_t s = 777;
    for (size_t i = 0; i < 70000; i++) {
        s        = s * 1103515245u + 12345u;
        noise[i] = (char)(144 + (s >> 16) % 112);
    }
    unsigned trampled = 0, wrong = 0;
    for (size_t n = 0; n <= 70000; n = n < 600 ? n + 1 : n * 3 + 1) {
        size_t room = gzip_max_compressed_len(n);
        buf    gz   = { .p = malloc(room + GUARD), .len = 0, .cap = room };
        if (!gz.p) {
            CHECK(gz.p != nullptr);
            break;
        }
        memset(gz.p + room, 0xA5, GUARD);
        buf back = BUF_INIT;
        if (gzip_compress(g_ctx, &gz, noise, n) != 0 || gz.cap != room)
            wrong++;
        for (size_t i = 0; i < GUARD; i++)
            trampled += (unsigned char)gz.p[room + i] != 0xA5;
        if (!gzip_ref_uncompress(gz.p, gz.len, &back) || back.len != n ||
            (n && memcmp(back.p, noise, n) != 0))
            wrong++;
        free(gz.p);
        buf_free(&back);
    }
    CHECK_U64(trampled, 0);
    CHECK_U64(wrong, 0);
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

/* CRC-32 a bit at a time, from the polynomial and nothing else: what the
 * encoder's ways of computing it are held to. */
static uint32_t crc_bit_by_bit(const unsigned char *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++)
            c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
    }
    return c ^ 0xFFFFFFFFu;
}

/* The checksum, by every way there is of computing it. The reference decoder
 * checks the one a member carries, but on any one machine the encoder
 * computes it one way only -- arm64's instruction, x86-64's carry-less
 * multiplication, or tables -- so the way this machine takes and the tables
 * are both held here to the figures everybody quotes and to a third
 * computation that shares nothing with either, at every length and alignment
 * any of them has an edge at: the instruction takes thirty-two bytes a step
 * and then eight, the multiplication sixty-four once there are sixty-four
 * and then sixteen, and what is left over goes to the tables. */
static void test_the_checksum_every_way(void)
{
    CHECK_U64(gzip_crc32_tables("123456789", 9), 0xCBF43926u);
    CHECK_U64(gzip_crc32("123456789", 9), 0xCBF43926u);
    CHECK_U64(gzip_crc32_tables("", 0), 0);
    CHECK_U64(gzip_crc32("", 0), 0);
    CHECK_U64(gzip_crc32_tables("The quick brown fox jumps over the lazy dog", 43), 0x414FA339u);
    CHECK_U64(gzip_crc32("The quick brown fox jumps over the lazy dog", 43), 0x414FA339u);

    /* Which way this machine takes, and that it is one of the ways it can. */
    const char *how = gzip_crc32_method();
    uint32_t    got = 0;
#if defined(__aarch64__)
    CHECK(strcmp(how, "pmull-eor3") == 0 || strcmp(how, "pmull") == 0 ||
          strcmp(how, "crc32") == 0);
    /* Every arm64 this runs on has the CRC instruction. */
    CHECK(gzip_crc32_by("crc32", "123456789", 9, &got));
#else
    CHECK(strcmp(how, "pclmulqdq") == 0 || strcmp(how, "tables") == 0);
#endif
    CHECK(gzip_crc32_by(how, "123456789", 9, &got));
    CHECK_U64(got, 0xCBF43926u);
    CHECK(!gzip_crc32_by("abacus", "123456789", 9, &got));

    /* Every way this machine has, at every length up to a few of the widest
     * step and from every alignment: the steps, their setup, the folding of
     * the lanes into one and the tail behind it. */
    static const char *const WAYS[] = { "tables", "crc32", "pmull", "pmull-eor3", "pclmulqdq" };
    static unsigned char     bytes[720];
    uint32_t                 s = 7;
    for (size_t i = 0; i < sizeof(bytes); i++) {
        s        = s * 1103515245u + 12345u;
        bytes[i] = (unsigned char)(s >> 16);
    }
    int wrong = 0, wrong_default = 0, ways = 0;
    for (size_t w = 0; w < _Countof(WAYS); w++) {
        if (!gzip_crc32_by(WAYS[w], "", 0, &got))
            continue;
        ways++;
        for (size_t from = 0; from < 16; from++) {
            for (size_t len = 0; from + len <= sizeof(bytes); len++) {
                uint32_t want = crc_bit_by_bit(bytes + from, len);
                wrong += !gzip_crc32_by(WAYS[w], bytes + from, len, &got) || got != want;
                if (w == 0)
                    wrong_default += gzip_crc32(bytes + from, len) != want;
            }
        }
    }
    CHECK(ways >= 2);
    CHECK_U64((uint64_t)wrong, 0);
    CHECK_U64((uint64_t)wrong_default, 0);

    /* And a body's worth, where the steps run for longer than their setup. */
    size_t         n   = 300007;
    unsigned char *big = malloc(n);
    CHECK(big != nullptr);
    if (!big)
        return;
    for (size_t i = 0; i < n; i++) {
        s      = s * 1103515245u + 12345u;
        big[i] = (unsigned char)(s >> 16);
    }
    uint32_t want  = crc_bit_by_bit(big, n);
    uint32_t want3 = crc_bit_by_bit(big + 3, n - 3);
    CHECK_U64(gzip_crc32(big, n), want);
    CHECK_U64(gzip_crc32_tables(big, n), want);
    CHECK_U64(gzip_crc32(big + 3, n - 3), want3);
    for (size_t w = 0; w < _Countof(WAYS); w++) {
        if (!gzip_crc32_by(WAYS[w], big, n, &got))
            continue;
        CHECK_U64(got, want);
        CHECK(gzip_crc32_by(WAYS[w], big + 3, n - 3, &got));
        CHECK_U64(got, want3);
    }
    free(big);
}

static void fill_noise(char *p, size_t n, uint32_t seed)
{
    for (size_t i = 0; i < n; i++) {
        seed = seed * 1103515245u + 12345u;
        p[i] = (char)(seed >> 16);
    }
}

/* A match begins where it begins, not where it was found -- and is no longer
 * for it than a match can be.
 *
 * Inside a long match only some positions go into the chains -- the first
 * few, the last few and one in sixteen between -- so text that turns up
 * again later, beginning somewhere inside, is found a few bytes after its
 * beginning, at the next position that is in. The bytes before that are the
 * match's all the same, and are not written as literals.
 *
 * The input is 700 bytes of noise, R, three times with noise between: once
 * as literals, once as long matches of the first -- which is what leaves R's
 * inside thinly in the chains, with the first copy by then too far back to
 * be reached -- and then only a stretch of it, three ways:
 *
 *   199 bytes from offset 101, a position that is in the chains;
 *   203 bytes from offset 97, four before it. Both are one match, of lengths
 *       and distances that cost the same bits, so the two inputs compress
 *       to the same number of bytes: four literals in front of the second
 *       would make it four or five longer;
 *   603 bytes from offset 97. What is found at 101 is already as long as a
 *       match can be, so the four bytes before it stay literals.
 *
 * Eight bytes copied from elsewhere stand in front of each stretch, so that
 * the distance of the match before is not the distance the stretch is found
 * at.
 *
 * This leans on DF_INSERT_EDGE being 4 and DF_INSERT_STRIDE 16: offset 101
 * is in, and 97 to 100 are not. */
static void test_a_match_begins_where_it_begins(void)
{
    enum { R = 700, GAP = 20000, MAX = 2 * GAP + R };
    static const size_t from[3] = { 101, 97, 97 };
    static const size_t take[3] = { 199, 203, 603 };
    size_t              packed[3] = { 0, 0, 0 };

    char r[R];
    fill_noise(r, sizeof(r), 4242);
    for (int v = 0; v < 3; v++) {
        char *in = malloc(MAX);
        CHECK(in != nullptr);
        if (!in)
            return;
        fill_noise(in, MAX, 99);
        memcpy(in, r, R);
        memcpy(in + GAP, r, R);
        size_t at = 2 * GAP;
        memcpy(in + at - 8, in + at - 8 - 5000, 8);
        memcpy(in + at, r + from[v], take[v]);
        packed[v] = round_trip(in, at + take[v], __LINE__);
        free(in);
    }
    CHECK(packed[0] > 0);
    CHECK_U64(packed[1], packed[0]);
    /* Four literals and a match more than the first, and no fewer. */
    CHECK(packed[2] >= packed[0] + 4);
}

/* A body of documents, as the Elasticsearch sink sends one: an action line
 * and a document, a thousand times, the same but for an id, an offset and a
 * few words. It comes back as it went in, and goes out at better than ten
 * to one -- the long matches a record apart are found, and what is left out
 * of the chains inside them does not cost the ones that follow. */
static void test_a_body_of_documents(void)
{
    buf b = BUF_INIT;
    for (int i = 0; i < 1000; i++) {
        char doc[700];
        int  n = snprintf(doc, sizeof(doc),
                          "{\"create\":{\"_index\":\"logs-k8s-ns%d\",\"_id\":\"node-c874da2-18eb13e6a0d31b95-"
                          "1-%d\"}}\n"
                          "{\"stream\":\"stdout\",\"kubernetes.namespace\":\"ns%d\",\"kubernetes.pod.name\":"
                          "\"pod%d\",\"kubernetes.pod.uid\":\"0000000%d-0000-0000-0000-000000000000\","
                          "\"kubernetes.container.name\":\"app\",\"container.name\":\"app\",\"log.file.path\":"
                          "\"/var/log/pods/ns%d_pod%d_0000000%d-0000-0000-0000-000000000000/app/0.log\","
                          "\"@timestamp\":\"2026-08-23T10:00:%02d.%09dZ\",\"log.level\":\"%s\","
                          "\"http.response.status_code\":%d,\"event.duration\":%d000000,"
                          "\"message\":\"line %d container %d took %d ms\"}\n",
                          i / 250, 118 * (i + 1), i / 250, i / 250, i / 250, i / 250, i / 250, i / 250,
                          i % 60, i * 7919 % 1000000000, i % 7 ? "info" : "warn", 200 + (i % 5) * 100,
                          i % 90, i, i / 250, i * 31 % 977);
        CHECK(n > 0 && (size_t)n < sizeof(doc));
        CHECK_U64(buf_append(&b, doc, (size_t)n), 0);
    }
    size_t got = round_trip(b.p, b.len, __LINE__);
    CHECK(got > 0);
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
    for (size_t i = 0; i < _Countof(SIZES); i++)
        round_trip(src, SIZES[i], __LINE__);
    free(src);
}

/* A member written in pieces: begin, feed, end. Up to the stream's window,
 * however the input is cut, it is the member gzip_compress() writes for it
 * whole, byte for byte -- the finder holds a longest match back at every cut,
 * so it decides everything as it would have; past the window it is one that
 * decodes to the input, a hair longer at most for the literals a slide writes
 * early. And the context goes back and forth between the two. */
static uint32_t g_dseed = 99;
static unsigned drnd(unsigned n)
{
    g_dseed = g_dseed * 1103515245u + 12345u;
    return (g_dseed >> 16) % n;
}

static bool stream_in_pieces(const char *in, size_t n, size_t hint, buf *out)
{
    buf_reset(out);
    if (gzip_stream_begin(g_ctx, out, hint) != 0)
        return false;
    for (size_t at = 0; at < n;) {
        size_t piece = drnd(4) == 0 ? 1 + drnd(8) : 1 + drnd(40000);
        if (piece > n - at)
            piece = n - at;
        if (gzip_stream_feed(g_ctx, out, in + at, piece) != 0)
            return false;
        at += piece;
    }
    return gzip_stream_end(g_ctx, out) == 0;
}

static void test_a_stream_is_the_member_whole(void)
{
    buf body = BUF_INIT, whole = BUF_INIT, pieces = BUF_INIT, back = BUF_INIT;
    for (unsigned i = 0; i < 4000; i++)
        CHECK_U64(buf_printf(&body, "{\"pod\":\"gateway-6b7f\",\"seq\":%u,\"msg\":\"answered %u in %ums\"}\n",
                             i, 200 + i % 3, i % 17),
                  0);
    unsigned differ = 0, bad = 0, rounds = 0;
    for (size_t n = 0; n <= body.len; n = n < 300 ? n + 7 : n * 2 + 1) {
        size_t len = n < body.len ? n : body.len;
        for (unsigned r = 0; r < 4; r++, rounds++) {
            buf_reset(&whole);
            if (gzip_compress(g_ctx, &whole, body.p, len) != 0 ||
                !stream_in_pieces(body.p, len, len, &pieces)) {
                bad++;
                continue;
            }
            buf_reset(&back);
            if (!gzip_ref_uncompress(pieces.p, pieces.len, &back) || back.len != len ||
                (len && memcmp(back.p, body.p, len) != 0))
                bad++;
            if (len <= 128 * 1024) {
                differ += pieces.len != whole.len || memcmp(pieces.p, whole.p, whole.len) != 0;
            } else {
                differ += pieces.len > whole.len + whole.len / 100;
            }
        }
        if (len == body.len)
            break;
    }
    CHECK(rounds > 100);
    CHECK_U64(bad, 0);
    CHECK_U64(differ, 0);

    /* Bytes with nothing to match, past the window several times over: the
     * slide writes the literals it passes, and nothing is lost. */
    char *noise = malloc(400000);
    CHECK(noise != nullptr);
    if (noise) {
        for (size_t i = 0; i < 400000; i++)
            noise[i] = (char)drnd(256);
        CHECK(stream_in_pieces(noise, 400000, 400000, &pieces));
        buf_reset(&back);
        CHECK(gzip_ref_uncompress(pieces.p, pieces.len, &back) && back.len == 400000 &&
              memcmp(back.p, noise, 400000) == 0);
        free(noise);
    }
    /* An empty stream is an empty member. */
    CHECK(stream_in_pieces("", 0, 0, &pieces));
    buf_reset(&back);
    CHECK(gzip_ref_uncompress(pieces.p, pieces.len, &back) && back.len == 0);

    buf_free(&body);
    buf_free(&whole);
    buf_free(&pieces);
    buf_free(&back);
}

/* Written in the stream's own window and taken from there, some documents
 * cut back before they were taken, takes now after one document and now after
 * several, and now and then a document far larger than the window: the member
 * is the one gzip_compress() writes for what was kept -- byte for byte inside
 * the window -- and decodes to it. The same documents are made twice from one
 * seed, once to learn what is kept, so that the stream is given the hint the
 * whole call sizes its table by. */
static unsigned written_in_place(buf *kept, buf *z)
{
    unsigned docs = 1 + drnd(2000), bad = 0;
    for (unsigned d = 0; d < docs; d++) {
        buf   *room   = z ? gzip_stream_room(g_ctx) : kept;
        size_t before = room->len;
        size_t pad    = drnd(50) == 0 ? 20000 + drnd(120000) : drnd(200);
        if (buf_printf(room, "{\"seq\":%u,\"msg\":\"document %u of %u\",\"pad\":\"", d, d, docs) != 0)
            bad++;
        for (size_t i = 0; i < pad; i++)
            if (buf_putc(room, (char)('a' + (i * 7 + d) % 23)) != 0)
                bad++;
        if (buf_puts(room, "\"}\n") != 0)
            bad++;
        if (drnd(5) == 0) {
            room->len = before; /* one not to send */
            continue;
        }
        bool take_now = drnd(3) != 0; /* drawn either way, for both makings to agree */
        if (z) {
            if (buf_append(kept, room->p + before, room->len - before) != 0)
                bad++;
            if (take_now && gzip_stream_take(g_ctx, z) != 0)
                bad++;
        }
    }
    return bad;
}

static void test_a_stream_written_in_place(void)
{
    buf      plan = BUF_INIT, kept = BUF_INIT, whole = BUF_INIT, z = BUF_INIT, back = BUF_INIT;
    unsigned bad = 0, differ = 0, rounds = 0;
    for (unsigned round = 0; round < 24; round++, rounds++) {
        uint32_t seed = g_dseed;
        buf_reset(&plan);
        bad += written_in_place(&plan, nullptr);
        g_dseed = seed;
        buf_reset(&kept);
        buf_reset(&z);
        if (gzip_stream_begin(g_ctx, &z, plan.len) != 0) {
            bad++;
            continue;
        }
        bad += written_in_place(&kept, &z);
        if (gzip_stream_end(g_ctx, &z) != 0 || kept.len != plan.len) {
            bad++;
            continue;
        }
        buf_reset(&back);
        if (!gzip_ref_uncompress(z.p, z.len, &back) || back.len != kept.len ||
            memcmp(back.p, kept.p, kept.len) != 0)
            bad++;
        if (kept.len <= 128 * 1024) {
            buf_reset(&whole);
            if (gzip_compress(g_ctx, &whole, kept.p, kept.len) != 0)
                bad++;
            differ += whole.len != z.len || memcmp(whole.p, z.p, z.len) != 0;
        }
    }
    CHECK_U64(rounds, 24);
    CHECK_U64(bad, 0);
    CHECK_U64(differ, 0);
    buf_free(&plan);
    buf_free(&kept);
    buf_free(&whole);
    buf_free(&z);
    buf_free(&back);
}

/* What a stream asks of `out` past what it writes is gzip_stream_slack(): a
 * buffer with exactly the member and that much room is never grown -- which is
 * what the OTLP sink's keep rests on, so that the buffer is not freed and made
 * again around every export. */
static void test_stream_slack_is_enough(void)
{
    char *b = malloc(400000);
    CHECK(b != nullptr);
    if (!b)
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
                b[i] = (char)drnd(256);
        for (size_t len = 0; len <= 400000; len = len < 64 ? len + 1 : len * 3 / 2 + 7) {
            buf z = BUF_INIT;
            if (gzip_stream_begin(g_ctx, &z, len) != 0 || gzip_stream_feed(g_ctx, &z, b, len) != 0 ||
                gzip_stream_end(g_ctx, &z) != 0) {
                grew++;
                buf_free(&z);
                continue;
            }
            size_t room = z.len + gzip_stream_slack(len);
            buf    w    = { .p = malloc(room), .len = 0, .cap = room };
            CHECK(w.p != nullptr);
            if (!w.p) {
                buf_free(&z);
                break;
            }
            if (gzip_stream_begin(g_ctx, &w, len) != 0)
                grew++;
            for (size_t at = 0, piece = 1; at < len; at += piece, piece = piece * 2 + 1) {
                if (piece > len - at)
                    piece = len - at;
                if (gzip_stream_feed(g_ctx, &w, b + at, piece) != 0)
                    grew++;
            }
            if (gzip_stream_end(g_ctx, &w) != 0 || w.cap != room || w.len != z.len)
                grew++;
            cases++;
            free(w.p);
            buf_free(&z);
        }
    }
    CHECK(cases > 100);
    CHECK_U64(grew, 0);
    free(b);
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
    test_run("deflate/stays-inside-its-reserve", test_stays_inside_its_reserve);
    test_run("deflate/past-the-window", test_past_the_window);
    test_run("deflate/repetitive-records", test_repetitive_records);
    test_run("deflate/the-checksum-every-way", test_the_checksum_every_way);
    test_run("deflate/a-match-begins-where-it-begins", test_a_match_begins_where_it_begins);
    test_run("deflate/a-body-of-documents", test_a_body_of_documents);
    test_run("deflate/all-match-lengths", test_all_match_lengths);
    test_run("deflate/odd-sizes", test_odd_sizes);
    test_run("deflate/a-stream-is-the-member-whole", test_a_stream_is_the_member_whole);
    test_run("deflate/a-stream-written-in-place", test_a_stream_written_in_place);
    test_run("deflate/stream-slack-is-enough", test_stream_slack_is_enough);
    gzip_free(g_ctx);
    g_ctx = nullptr;
}
