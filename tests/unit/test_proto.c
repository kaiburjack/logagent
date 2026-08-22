#include <string.h>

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

void suite_proto(void)
{
    test_run("proto/varint", test_varint);
    test_run("proto/scalar-fields", test_scalar_fields);
    test_run("proto/nesting", test_nesting);
    test_run("proto/nesting-long-body", test_nesting_long_body);
    test_run("proto/loki-push-request", test_loki_push_request);

    buf_free(&g_b);
}
