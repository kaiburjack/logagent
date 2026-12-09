#include <string.h>

#include "grpc.h"
#include "proto.h"
#include "suites.h"
#include "test.h"

static buf g_b;

static void reset(void)
{
    buf_reset(&g_b);
}

/* Compares the buffer against a hex string like "0a 15 7b". Written this way
 * because the interesting assertions here are about exact bytes on the wire,
 * and a hex dump is what the protobuf documentation is written in. */
static void check_hex(const char *want)
{
    char   got[512];
    size_t n = 0;

    for (size_t i = 0; i < g_b.len && n + 3 < sizeof(got); i++) {
        static const char digits[] = "0123456789abcdef";
        if (n)
            got[n++] = ' ';
        got[n++] = digits[(unsigned char)g_b.p[i] >> 4];
        got[n++] = digits[(unsigned char)g_b.p[i] & 0xf];
    }
    got[n] = '\0';
    CHECK_STR(got, want);
}

static void test_varint(void)
{
    reset();
    CHECK(pb_varint(&g_b, 0) == 0);
    check_hex("00");

    reset();
    CHECK(pb_varint(&g_b, 1) == 0);
    check_hex("01");

    /* The one-to-two byte boundary. */
    reset();
    CHECK(pb_varint(&g_b, 127) == 0);
    check_hex("7f");

    reset();
    CHECK(pb_varint(&g_b, 128) == 0);
    check_hex("80 01");

    reset();
    CHECK(pb_varint(&g_b, 300) == 0);
    check_hex("ac 02");

    reset();
    CHECK(pb_varint(&g_b, 16383) == 0);
    check_hex("ff 7f");

    reset();
    CHECK(pb_varint(&g_b, 16384) == 0);
    check_hex("80 80 01");

    reset();
    CHECK(pb_varint(&g_b, UINT64_MAX) == 0);
    check_hex("ff ff ff ff ff ff ff ff ff 01");

    CHECK_U64(pb_varint_size(0), 1);
    CHECK_U64(pb_varint_size(127), 1);
    CHECK_U64(pb_varint_size(128), 2);
    CHECK_U64(pb_varint_size(16383), 2);
    CHECK_U64(pb_varint_size(16384), 3);
    CHECK_U64(pb_varint_size(UINT64_MAX), 10);

    /* Every width, at both of its edges, against what is written: the size
     * is arithmetic on the bit length, the writer a loop, and the two must
     * agree wherever a byte is added. */
    for (unsigned bit = 0; bit < 64; bit++) {
        uint64_t edge    = (uint64_t)1 << bit;
        uint64_t near[4] = { edge - 1, edge, edge + 1, edge | (edge - 1) };
        for (size_t i = 0; i < 4; i++) {
            char   out[16];
            size_t wrote = pb_varint_put(out, near[i]);
            if (pb_varint_size(near[i]) != wrote)
                CHECK_U64(pb_varint_size(near[i]), wrote);
        }
    }
}

static void test_scalar_fields(void)
{
    reset();
    CHECK(pb_uint64(&g_b, 1, 1) == 0);
    check_hex("08 01");

    reset();
    CHECK(pb_uint64(&g_b, 2, 2) == 0);
    check_hex("10 02");

    /* Field 16 is where the tag itself needs two bytes. */
    reset();
    CHECK(pb_uint64(&g_b, 16, 1) == 0);
    check_hex("80 01 01");

    reset();
    CHECK(pb_string(&g_b, 2, "hi") == 0);
    check_hex("12 02 68 69");

    reset();
    CHECK(pb_bytes(&g_b, 1, "", 0) == 0);
    check_hex("0a 00");

    /* proto3 sign-extends a negative int32 to ten bytes rather than five. */
    reset();
    CHECK(pb_int32(&g_b, 2, -1) == 0);
    check_hex("10 ff ff ff ff ff ff ff ff ff 01");

    reset();
    CHECK(pb_int64(&g_b, 1, 300) == 0);
    check_hex("08 ac 02");
}

static void test_nesting(void)
{
    size_t m;

    reset();
    CHECK(pb_begin(&g_b, 1, &m) == 0);
    CHECK(pb_uint64(&g_b, 1, 1) == 0);
    CHECK(pb_uint64(&g_b, 2, 2) == 0);
    CHECK(pb_end(&g_b, m) == 0);
    check_hex("0a 04 08 01 10 02");

    /* An empty submessage still carries its length. */
    reset();
    CHECK(pb_begin(&g_b, 3, &m) == 0);
    CHECK(pb_end(&g_b, m) == 0);
    check_hex("1a 00");

    /* Two levels, the inner one closed first. */
    reset();
    size_t outer, inner;
    CHECK(pb_begin(&g_b, 1, &outer) == 0);
    CHECK(pb_begin(&g_b, 2, &inner) == 0);
    CHECK(pb_uint64(&g_b, 1, 7) == 0);
    CHECK(pb_end(&g_b, inner) == 0);
    CHECK(pb_end(&g_b, outer) == 0);
    check_hex("0a 04 12 02 08 07");
}

/* The case the shifting in pb_end() exists for: a body long enough that its
 * length varint is more than one byte, so everything written since the marker
 * has to move over. */
static void test_nesting_long_body(void)
{
    char big[200];
    memset(big, 'x', sizeof(big));

    reset();
    size_t m;
    CHECK(pb_begin(&g_b, 1, &m) == 0);
    CHECK(pb_bytes(&g_b, 1, big, sizeof(big)) == 0);
    CHECK(pb_end(&g_b, m) == 0);

    /* tag(1) len(2 bytes: 203) [ tag(1) len(2 bytes: 200) 200 payload ] */
    CHECK_U64(g_b.len, 1 + 2 + 1 + 2 + 200);
    CHECK_U64((unsigned char)g_b.p[0], 0x0a);
    CHECK_U64((unsigned char)g_b.p[1], 0xcb); /* 203 = 0xcb 0x01 */
    CHECK_U64((unsigned char)g_b.p[2], 0x01);
    CHECK_U64((unsigned char)g_b.p[3], 0x0a);
    CHECK_U64((unsigned char)g_b.p[4], 0xc8); /* 200 = 0xc8 0x01 */
    CHECK_U64((unsigned char)g_b.p[5], 0x01);
    CHECK_U64((unsigned char)g_b.p[6], 'x');
    CHECK_U64((unsigned char)g_b.p[g_b.len - 1], 'x');
}

/* A whole Loki push request, byte for byte.
 *
 * This is the regression guard on the field numbers in sink_loki.c. They were
 * read off grafana/loki's pkg/push/push.proto; if anyone renumbers something
 * by mistake, this test says so rather than Loki quietly rejecting a batch in
 * production.
 */
static void test_loki_push_request(void)
{
    reset();

    size_t stream, entry, ts;
    CHECK(pb_begin(&g_b, 1, &stream) == 0); /* PushRequest.streams */
    CHECK(pb_string(&g_b, 1, "{a=\"b\"}") == 0); /* StreamAdapter.labels */
    CHECK(pb_begin(&g_b, 2, &entry) == 0);      /* StreamAdapter.entries */
    CHECK(pb_begin(&g_b, 1, &ts) == 0);         /* EntryAdapter.timestamp */
    CHECK(pb_int64(&g_b, 1, 1) == 0);           /* Timestamp.seconds */
    CHECK(pb_int32(&g_b, 2, 2) == 0);           /* Timestamp.nanos */
    CHECK(pb_end(&g_b, ts) == 0);
    CHECK(pb_string(&g_b, 2, "hi") == 0); /* EntryAdapter.line */
    CHECK(pb_end(&g_b, entry) == 0);
    CHECK(pb_end(&g_b, stream) == 0);

    check_hex("0a 15 0a 07 7b 61 3d 22 62 22 7d 12 0a 0a 04 08 01 10 02 12 02 68 69");
}

/* ------------------------------------------------------------ fixed64 -- */

static void test_fixed_width(void)
{
    reset();
    pb_fixed64(&g_b, 1, 0);
    check_hex("09 00 00 00 00 00 00 00 00");

    reset();
    pb_fixed64(&g_b, 2, 0x0102030405060708ull);
    /* Little-endian, so the low byte leads. */
    check_hex("11 08 07 06 05 04 03 02 01");

    /* A double is those eight bytes with an IEEE 754 pattern in them. 1.0 is
     * 0x3ff0000000000000, and 0.5 is that exponent one lower. */
    reset();
    pb_double(&g_b, 2, 1.0);
    check_hex("11 00 00 00 00 00 00 f0 3f");

    reset();
    pb_double(&g_b, 2, 0.5);
    check_hex("11 00 00 00 00 00 00 e0 3f");

    reset();
    pb_double(&g_b, 2, -2.0);
    check_hex("11 00 00 00 00 00 00 00 c0");

    /* The one number the Cloud Logging encoder cares about being exact: a
     * fifteen-digit integer survives the trip through a double, which is why
     * the sink's ceiling is where it is. */
    reset();
    pb_double(&g_b, 1, 999999999999999.0);
    pb_reader r;
    pb_field  f;
    pb_read_init(&r, g_b.p, g_b.len);
    CHECK(pb_read(&r, &f));
    CHECK_U64(f.wire, PB_WIRE_I64);
    /* Bit-exact: the point is that the pattern survived, not that it is
     * close, and -Wfloat-equal is right that == is usually the wrong question
     * about a double. */
    double back, want = 999999999999999.0;
    memcpy(&back, &f.varint, sizeof back);
    CHECK(memcmp(&back, &want, sizeof back) == 0);
}

/* ------------------------------------------------------------ reading -- */

/* What the encoder wrote, read back. The two halves are tested against each
 * other on purpose here and against fixed bytes everywhere else: a round trip
 * that agrees proves consistency, not correctness, and the hex above is what
 * proves correctness. */
static void test_read_round_trip(void)
{
    reset();
    pb_uint64(&g_b, 1, 300);
    pb_string(&g_b, 2, "hello");
    pb_double(&g_b, 3, 2.5);
    pb_int32(&g_b, 4, -1);

    pb_reader r;
    pb_field  f;
    pb_read_init(&r, g_b.p, g_b.len);

    CHECK(pb_read(&r, &f));
    CHECK_U64(f.field, 1);
    CHECK_U64(f.wire, PB_WIRE_VARINT);
    CHECK_U64(f.varint, 300);

    CHECK(pb_read(&r, &f));
    CHECK_U64(f.field, 2);
    CHECK_U64(f.wire, PB_WIRE_LEN);
    CHECK_U64(f.len, 5);
    CHECK_MEM(f.data, f.len, "hello");

    CHECK(pb_read(&r, &f));
    CHECK_U64(f.field, 3);
    CHECK_U64(f.wire, PB_WIRE_I64);
    double d, want25 = 2.5;
    memcpy(&d, &f.varint, sizeof d);
    CHECK(memcmp(&d, &want25, sizeof d) == 0);

    CHECK(pb_read(&r, &f));
    CHECK_U64(f.field, 4);
    /* proto3 sign-extends a negative int32 to ten bytes. */
    CHECK_U64(f.varint, 0xffffffffffffffffull);

    CHECK(!pb_read(&r, &f)); /* the end */
    CHECK(pb_read_ok(&r));   /* and it is the end, not a failure */
}

static void test_read_nested(void)
{
    reset();
    size_t m;
    pb_begin(&g_b, 7, &m);
    pb_string(&g_b, 1, "inner");
    pb_uint64(&g_b, 2, 42);
    pb_end(&g_b, m);

    pb_reader outer;
    pb_field  f;
    pb_read_init(&outer, g_b.p, g_b.len);
    CHECK(pb_read(&outer, &f));
    CHECK_U64(f.field, 7);
    CHECK_U64(f.wire, PB_WIRE_LEN);

    pb_reader inner;
    pb_read_init(&inner, f.data, f.len);
    CHECK(pb_read(&inner, &f));
    CHECK_U64(f.field, 1);
    CHECK_MEM(f.data, f.len, "inner");
    CHECK(pb_read(&inner, &f));
    CHECK_U64(f.varint, 42);
    CHECK(!pb_read(&inner, &f));
    CHECK(pb_read_ok(&inner));
}

/* Fields nobody asked about are stepped over, whatever their shape. A reader
 * that could only walk messages it fully understood would break on the first
 * field Google adds. */
static void test_read_skips_unknown(void)
{
    reset();
    pb_fixed64(&g_b, 1, 0xdeadbeefull);
    pb_string(&g_b, 2, "skip me");
    pb_uint64(&g_b, 3, 1);
    pb_tag(&g_b, 4, PB_WIRE_I32);
    MUST_OK(buf_append(&g_b, "\x01\x02\x03\x04", 4));
    pb_string(&g_b, 5, "wanted");

    pb_reader r;
    pb_field  f;
    pb_read_init(&r, g_b.p, g_b.len);

    const char *found = nullptr;
    size_t      flen  = 0;
    while (pb_read(&r, &f)) {
        if (f.field == 5 && f.wire == PB_WIRE_LEN) {
            found = f.data;
            flen  = f.len;
        }
    }
    CHECK(pb_read_ok(&r));
    CHECK(found != nullptr);
    if (found)
        CHECK_MEM(found, flen, "wanted");
}

/* Every way a message can be malformed ends the walk and says so. These are
 * bytes from the network, and the failure that matters is the one that reads
 * past the end of the buffer rather than the one that returns nonsense. */
static void test_read_rejects(void)
{
    pb_reader r;
    pb_field  f;

    /* A length that claims more than is there. */
    pb_read_init(&r, "\x0a\x7f" "short", 7);
    CHECK(!pb_read(&r, &f));
    CHECK(!pb_read_ok(&r));

    /* A varint that never terminates. */
    pb_read_init(&r, "\x08\xff\xff\xff", 4);
    CHECK(!pb_read(&r, &f));
    CHECK(!pb_read_ok(&r));

    /* Eleven continuation bytes: longer than any 64-bit value. */
    pb_read_init(&r, "\x08\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x01", 12);
    CHECK(!pb_read(&r, &f));
    CHECK(!pb_read_ok(&r));

    /* Field number zero. */
    pb_read_init(&r, "\x00\x01", 2);
    CHECK(!pb_read(&r, &f));
    CHECK(!pb_read_ok(&r));

    /* A group marker: wire type 3, gone from the language. */
    pb_read_init(&r, "\x0b", 1);
    CHECK(!pb_read(&r, &f));
    CHECK(!pb_read_ok(&r));

    /* Wire type 7, which has never existed. */
    pb_read_init(&r, "\x0f", 1);
    CHECK(!pb_read(&r, &f));
    CHECK(!pb_read_ok(&r));

    /* A truncated fixed64: the tag is there, the eight bytes are not. */
    pb_read_init(&r, "\x09\x01\x02\x03", 4);
    CHECK(!pb_read(&r, &f));
    CHECK(!pb_read_ok(&r));

    /* An empty message is the end, not a failure. */
    pb_read_init(&r, "", 0);
    CHECK(!pb_read(&r, &f));
    CHECK(pb_read_ok(&r));

    /* And once it has failed it stays failed, so a caller may check once. */
    pb_read_init(&r, "\x0a\x7f", 2);
    CHECK(!pb_read(&r, &f));
    CHECK(!pb_read(&r, &f));
    CHECK(!pb_read_ok(&r));
}

/* An Any names its type by a URL whose last component is the message's full
 * name. Only that component is worth checking -- the prefix is a convention,
 * not an identity. */
static bool type_url_is(const void *p, size_t n, const char *suffix)
{
    size_t w = strlen(suffix);
    return n >= w && memcmp((const char *)p + n - w, suffix, w) == 0;
}

/* The message this reader was built for, byte for byte: a google.rpc.Status
 * whose details carry a WriteLogEntriesPartialErrors naming the entries Cloud
 * Logging refused. Assembled here with the encoder and walked with the reader,
 * because that is exactly the shape the sink has to get out of a trailer. */
static void test_read_partial_errors(void)
{
    reset();
    pb_int32(&g_b, 1, 3); /* Status.code = INVALID_ARGUMENT */
    pb_string(&g_b, 2, "some entries could not be written");

    size_t any;
    pb_begin(&g_b, 3, &any); /* Status.details[0], a google.protobuf.Any */
    pb_string(&g_b, 1,
              "type.googleapis.com/google.logging.v2.WriteLogEntriesPartialErrors");
    size_t val;
    pb_begin(&g_b, 2, &val); /* Any.value */
    for (int idx = 1; idx <= 2; idx++) {
        size_t ent;
        pb_begin(&g_b, 1, &ent); /* log_entry_errors map entry */
        pb_int32(&g_b, 1, idx);  /* key */
        size_t st;
        pb_begin(&g_b, 2, &st); /* value: a Status of its own */
        pb_int32(&g_b, 1, 3);
        pb_end(&g_b, st);
        pb_end(&g_b, ent);
    }
    pb_end(&g_b, val);
    pb_end(&g_b, any);

    /* Walk it the way the sink will: find the Any, confirm the type, count the
     * map entries inside. */
    pb_reader r;
    pb_field  f;
    pb_read_init(&r, g_b.p, g_b.len);

    int      code    = -1;
    unsigned refused = 0;
    while (pb_read(&r, &f)) {
        if (f.field == 1 && f.wire == PB_WIRE_VARINT) {
            code = (int)f.varint;
        } else if (f.field == 3 && f.wire == PB_WIRE_LEN) {
            pb_reader d;
            pb_field  df;
            bool      is_partial = false;
            pb_read_init(&d, f.data, f.len);
            while (pb_read(&d, &df)) {
                if (df.field == 1 && df.wire == PB_WIRE_LEN) {
                    is_partial = type_url_is(
                      df.data, df.len,
                      "/google.logging.v2.WriteLogEntriesPartialErrors");
                } else if (df.field == 2 && df.wire == PB_WIRE_LEN && is_partial) {
                    pb_reader m;
                    pb_field  mf;
                    pb_read_init(&m, df.data, df.len);
                    while (pb_read(&m, &mf))
                        if (mf.field == 1 && mf.wire == PB_WIRE_LEN)
                            refused++;
                    CHECK(pb_read_ok(&m));
                }
            }
            CHECK(pb_read_ok(&d));
        }
    }
    CHECK(pb_read_ok(&r));
    CHECK_U64(code, 3);
    CHECK_U64(refused, 2);
}

/* The two-byte reservation, which exists so a Cloud Logging entry does not
 * shift its own body forward on every encode. All three outcomes matter: the
 * one it is sized for, the one that turns out smaller, and the one that
 * outgrows it -- and the last two have to move bytes correctly rather than
 * merely not crash, because a wrong length is a message the server reads as
 * some other message. */
static void test_nesting_sized(void)
{
    /* Smaller than the reservation: the gap closes. */
    reset();
    size_t m;
    pb_begin_big(&g_b, 1, &m);
    pb_uint64(&g_b, 1, 1);
    pb_end_big(&g_b, m);
    check_hex("0a 02 08 01");

    /* Exactly at the boundary, on both sides of it. A 127-byte body is one
     * length byte and a 128-byte body is two, which is the whole question. */
    for (size_t body = 126; body <= 129; body++) {
        reset();
        pb_begin_big(&g_b, 1, &m);
        /* A string of `body - 2` bytes: two for its own tag and length. */
        char filler[200];
        memset(filler, 'x', sizeof(filler));
        pb_bytes(&g_b, 1, filler, body - 2);
        pb_end_big(&g_b, m);

        pb_reader r;
        pb_field  f;
        pb_read_init(&r, g_b.p, g_b.len);
        CHECK(pb_read(&r, &f));
        CHECK_U64(f.field, 1);
        CHECK_U64(f.len, body);
        CHECK(pb_read_ok(&r));

        /* And the child inside it survived the shift, whichever way it went. */
        pb_reader in;
        pb_field  cf;
        pb_read_init(&in, f.data, f.len);
        CHECK(pb_read(&in, &cf));
        CHECK_U64(cf.len, body - 2);
        CHECK(((const char *)cf.data)[0] == 'x');
        CHECK(((const char *)cf.data)[body - 3] == 'x');
        CHECK(!pb_read(&in, &cf));
        CHECK(pb_read_ok(&in));
    }

    /* Past what two bytes can say: 16384 needs three, so the body moves
     * forward by one and the length is rewritten as a three-byte varint. */
    reset();
    static char big[20000];
    memset(big, 'y', sizeof(big));
    pb_begin_big(&g_b, 2, &m);
    pb_bytes(&g_b, 1, big, 16382); /* + 3 bytes of tag and length = 16385 */
    pb_end_big(&g_b, m);

    pb_reader r;
    pb_field  f;
    pb_read_init(&r, g_b.p, g_b.len);
    CHECK(pb_read(&r, &f));
    CHECK_U64(f.field, 2);
    CHECK_U64(f.len, 16385);
    pb_reader in;
    pb_field  cf;
    pb_read_init(&in, f.data, f.len);
    CHECK(pb_read(&in, &cf));
    CHECK_U64(cf.len, 16382);
    CHECK(((const char *)cf.data)[16381] == 'y');
    CHECK(pb_read_ok(&in));

    /* Nesting the two kinds, which is what the sink does: a sized entry
     * holding a sized payload holding ordinary small children. */
    reset();
    size_t outer, inner;
    pb_begin_big(&g_b, 4, &outer);
    pb_string(&g_b, 12, "projects/p/logs/stdout");
    pb_begin_big(&g_b, 6, &inner);
    for (int i = 0; i < 8; i++) {
        size_t leaf;
        pb_begin(&g_b, 1, &leaf);
        pb_string(&g_b, 1, "a-key-of-some-length");
        pb_string(&g_b, 2, "a-value-of-some-length");
        pb_end(&g_b, leaf);
    }
    pb_end_big(&g_b, inner);
    pb_end_big(&g_b, outer);

    pb_read_init(&r, g_b.p, g_b.len);
    CHECK(pb_read(&r, &f));
    CHECK_U64(f.field, 4);
    pb_read_init(&in, f.data, f.len);
    unsigned leaves = 0;
    while (pb_read(&in, &cf)) {
        if (cf.field != 6)
            continue;
        pb_reader deep;
        pb_field  df;
        pb_read_init(&deep, cf.data, cf.len);
        while (pb_read(&deep, &df))
            leaves++;
        CHECK(pb_read_ok(&deep));
    }
    CHECK(pb_read_ok(&in));
    CHECK_U64(leaves, 8);
}

/* A field number is 29 bits. A tag naming one above 2^32 must be refused, not
 * narrowed: 4294967303 wraps to 7, and field 7 means something. */
/* A body that outgrows the bytes held back for its length is moved up to
 * make room, and moved in blocks. Every size from nothing to a few blocks,
 * so that every length of tail and every count of whole blocks is one of
 * them, and then the sizes at which the length takes another byte; with
 * content that says where each byte started out, because a move that puts
 * the right number of bytes in the wrong order still has the right length. */
static void body_survives(bool big, size_t n)
{
    static char src[2200000];
    for (size_t i = 0; i < n; i++)
        src[i] = (char)((i * 131u + (i >> 8) * 7u + 3u) & 0xff);

    reset();
    size_t m;
    if (big)
        CHECK(pb_begin_big(&g_b, 3, &m) == 0);
    else
        CHECK(pb_begin(&g_b, 3, &m) == 0);
    CHECK(buf_append(&g_b, src, n) == 0);
    CHECK((big ? pb_end_big(&g_b, m) : pb_end(&g_b, m)) == 0);

    pb_reader r;
    pb_field  f;
    pb_read_init(&r, g_b.p, g_b.len);
    CHECK(pb_read(&r, &f));
    CHECK_U64(f.field, 3);
    CHECK_U64(f.len, n);
    CHECK(f.len == n && (n == 0 || memcmp(f.data, src, n) == 0));
    CHECK(!pb_read(&r, &f));
    CHECK(pb_read_ok(&r));
}

static void test_shifted_bodies(void)
{
    for (int big = 0; big <= 1; big++) {
        for (size_t n = 0; n <= 300; n++)
            body_survives(big != 0, n);
        static const size_t edges[] = { 16383, 16384, 16385, 16415, 16416, 16417, 100003,
                                        2097151, 2097152, 2097153 };
        for (size_t i = 0; i < _Countof(edges); i++)
            body_survives(big != 0, edges[i]);
    }
}

static void test_field_number_ceiling(void)
{
    const unsigned char wrapped[] = { 0xba, 0x80, 0x80, 0x80, 0x80, 0x01, 0x02, 'h', 'i' };
    pb_reader           r;
    pb_field            f;
    pb_read_init(&r, wrapped, sizeof wrapped);
    CHECK(!pb_read(&r, &f));
    CHECK(!pb_read_ok(&r));

    /* The largest legal one still reads. */
    const unsigned char biggest[] = { 0xfa, 0xff, 0xff, 0xff, 0x0f, 0x02, 'h', 'i' };
    pb_read_init(&r, biggest, sizeof biggest);
    CHECK(pb_read(&r, &f));
    CHECK_U64(f.field, 536870911u);
    CHECK_U64(f.wire, 2);
}

/* A grpc-status is digits and nothing else. What is not -- nothing at all,
 * words, a number no status has -- must not come out as the zero that means
 * the batch was taken. */
/* What Cloud Logging's sink sends again and what it gives up on. The ones
 * about the moment, the credential and the call are held; the ones about the
 * request are final. */
static void test_grpc_codes_to_send_again(void)
{
    static const int AGAIN[] = { GRPC_UNAVAILABLE,     GRPC_DEADLINE_EXCEEDED, GRPC_RESOURCE_EXHAUSTED,
                                 GRPC_INTERNAL,        GRPC_UNKNOWN,           GRPC_UNAUTHENTICATED,
                                 GRPC_PERMISSION_DENIED, GRPC_CANCELLED,       GRPC_ABORTED };
    static const int FINAL[] = { GRPC_INVALID_ARGUMENT, GRPC_NOT_FOUND, GRPC_FAILED_PRECONDITION,
                                 GRPC_OUT_OF_RANGE,     GRPC_UNIMPLEMENTED };
    for (size_t i = 0; i < _Countof(AGAIN); i++)
        CHECK(grpc_code_retryable(AGAIN[i]));
    for (size_t i = 0; i < _Countof(FINAL); i++)
        CHECK(!grpc_code_retryable(FINAL[i]));
}

/* What reads as a request too large: a proxy's 413, which comes with no
 * gRPC status of its own, and RESOURCE_EXHAUSTED in the words the common
 * servers use for size. Not one that names a time to come back at, which
 * is a quota; not one about anything else; not another code with the same
 * words; and not a call that got no answer. */
static void test_grpc_response_too_large(void)
{
    grpc_response r = { .ok = true, .http_status = 413, .code = GRPC_UNKNOWN, .message = "HTTP 413" };
    CHECK(grpc_response_too_large(&r));

    static const char *const SIZE[] = {
        "grpc: received message larger than max (5242880 vs. 4194304)",
        "Received message exceeds maximum size",
        "request too large",
    };
    for (size_t i = 0; i < _Countof(SIZE); i++) {
        r = (grpc_response){ .ok = true, .http_status = 200, .code = GRPC_RESOURCE_EXHAUSTED,
                             .message = SIZE[i] };
        CHECK(grpc_response_too_large(&r));
        r.retry_after_ms = 1000;
        CHECK(!grpc_response_too_large(&r));
        r = (grpc_response){ .ok = true, .http_status = 200, .code = GRPC_INVALID_ARGUMENT,
                             .message = SIZE[i] };
        CHECK(!grpc_response_too_large(&r));
    }

    r = (grpc_response){ .ok = true, .http_status = 200, .code = GRPC_RESOURCE_EXHAUSTED,
                         .message = "Quota exceeded for quota metric 'Write requests'" };
    CHECK(!grpc_response_too_large(&r));
    r.message = nullptr;
    CHECK(!grpc_response_too_large(&r));
    r = (grpc_response){ .ok = false, .http_status = 413, .error = "no response" };
    CHECK(!grpc_response_too_large(&r));
}

static void test_grpc_status(void)
{
    int code = -1;
    CHECK(grpc_status_parse("0", &code) && code == 0);
    CHECK(grpc_status_parse("14", &code) && code == 14);
    CHECK(grpc_status_parse("007", &code) && code == 7);
    static const char *const not_a_status[] = { "", " ", "OK", "0 ", " 0", "1x", "-1", "1000",
                                                "99999999999999999999" };
    for (size_t i = 0; i < _Countof(not_a_status); i++) {
        code = -1;
        CHECK(!grpc_status_parse(not_a_status[i], &code));
        CHECK(code == -1);
    }
}

void suite_proto(void)
{
    test_run("proto/grpc-codes-to-send-again", test_grpc_codes_to_send_again);
    test_run("proto/grpc-status", test_grpc_status);
    test_run("proto/grpc-response-too-large", test_grpc_response_too_large);
    test_run("proto/field-number-ceiling", test_field_number_ceiling);
    test_run("proto/varint", test_varint);
    test_run("proto/scalar-fields", test_scalar_fields);
    test_run("proto/nesting", test_nesting);
    test_run("proto/nesting-long-body", test_nesting_long_body);
    test_run("proto/nesting-sized", test_nesting_sized);
    test_run("proto/shifted-bodies", test_shifted_bodies);
    test_run("proto/loki-push-request", test_loki_push_request);
    test_run("proto/fixed-width", test_fixed_width);
    test_run("proto/read-round-trip", test_read_round_trip);
    test_run("proto/read-nested", test_read_nested);
    test_run("proto/read-skips-unknown", test_read_skips_unknown);
    test_run("proto/read-rejects", test_read_rejects);
    test_run("proto/read-partial-errors", test_read_partial_errors);

    buf_free(&g_b);
}
