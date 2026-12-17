/* The OTLP protocol's pure half: what a severity becomes, what a status
 * means, and what a trace id has to look like to be one.
 *
 * Three tables out of a specification, which is exactly the kind of code that
 * looks too simple to test and is worth testing anyway -- a wrong row is
 * invisible in review, silent on the wire, and shows up as a dashboard that
 * files warnings under info. */
#include <stdlib.h>
#include <string.h>

#include "grpc.h"
#include "otlpwire.h"
#include "proto.h"
#include "suites.h"
#include "test.h"

static void test_severity_numbers(void)
{
    CHECK_U64(otlp_severity_number(LOG_SEV_UNKNOWN), OTLP_SEVERITY_UNSPECIFIED);
    CHECK_U64(otlp_severity_number(LOG_SEV_TRACE), OTLP_SEVERITY_TRACE);
    CHECK_U64(otlp_severity_number(LOG_SEV_DEBUG), OTLP_SEVERITY_DEBUG);
    CHECK_U64(otlp_severity_number(LOG_SEV_INFO), OTLP_SEVERITY_INFO);
    CHECK_U64(otlp_severity_number(LOG_SEV_NOTICE), OTLP_SEVERITY_INFO2);
    CHECK_U64(otlp_severity_number(LOG_SEV_WARN), OTLP_SEVERITY_WARN);
    CHECK_U64(otlp_severity_number(LOG_SEV_ERROR), OTLP_SEVERITY_ERROR);
    CHECK_U64(otlp_severity_number(LOG_SEV_FATAL), OTLP_SEVERITY_FATAL);

    /* Past the end of the enum. UNSPECIFIED, not INFO: a severity the agent
     * cannot name must not arrive somewhere as one it can. */
    CHECK_U64(otlp_severity_number((log_severity)(LOG_SEV_FATAL + 1)),
              OTLP_SEVERITY_UNSPECIFIED);
}

/* The enum is ordered least to most severe so that a minimum-severity filter
 * is a comparison (record.h). If the mapping did not preserve that, a filter
 * applied here and a filter applied at the far end would disagree. */
static void test_severity_is_monotonic(void)
{
    for (int s = LOG_SEV_TRACE; s < LOG_SEV_FATAL; s++) {
        uint32_t lo = otlp_severity_number((log_severity)s);
        uint32_t hi = otlp_severity_number((log_severity)(s + 1));
        CHECK(lo < hi);
    }
    /* And UNKNOWN sits below all of them rather than in the middle. */
    CHECK(otlp_severity_number(LOG_SEV_UNKNOWN) < otlp_severity_number(LOG_SEV_TRACE));
}

static void test_http_retryable(void)
{
    static const struct {
        int  status;
        bool retry;
    } CASES[] = {
        { 200, false }, { 202, false },
        /* The four the specification names, and a proxy's 408. */
        { 429, true },  { 502, true },  { 503, true },  { 504, true },  { 408, true },
        /* 400 is defined as permanent data corruption, and 500 is not on the
         * list either -- a receiver meaning "later" has three codes for it. */
        { 400, false }, { 401, false }, { 403, false }, { 404, false },
        { 405, false }, { 413, false }, { 415, false },
        { 500, false }, { 501, false }, { 505, false },
        /* Nothing a server would send, but nothing that may crash us either. */
        { 0, false },   { -1, false },  { 99, false },  { 999, false },
    };

    for (size_t i = 0; i < _Countof(CASES); i++) {
        bool got = otlp_http_retryable(CASES[i].status);
        if (got != CASES[i].retry)
            test_failf(__FILE__, __LINE__, "http %d: got %s, want %s", CASES[i].status,
                       got ? "retry" : "permanent", CASES[i].retry ? "retry" : "permanent");
        test_checks++;
    }
}

static void test_grpc_retryable(void)
{
    /* `throttled` only moves RESOURCE_EXHAUSTED, so every other row must
     * answer the same both ways -- which is what the loop below checks. */
    static const struct {
        int  code;
        bool retry;
    } CASES[] = {
        { GRPC_OK, false },
        { GRPC_CANCELLED, true },
        { GRPC_UNKNOWN, false },
        { GRPC_INVALID_ARGUMENT, false },
        { GRPC_DEADLINE_EXCEEDED, true },
        { GRPC_NOT_FOUND, false },
        { GRPC_PERMISSION_DENIED, false },
        { GRPC_FAILED_PRECONDITION, false },
        { GRPC_ABORTED, true },
        { GRPC_OUT_OF_RANGE, true },
        { GRPC_UNIMPLEMENTED, false },
        { GRPC_INTERNAL, false },
        { GRPC_UNAVAILABLE, true },
        { GRPC_DATA_LOSS, true },
        { GRPC_UNAUTHENTICATED, false },
        { 6, false },  /* ALREADY_EXISTS, which nothing here names */
        { -1, false }, { 99, false },
    };

    for (size_t i = 0; i < _Countof(CASES); i++) {
        if (CASES[i].code == GRPC_RESOURCE_EXHAUSTED)
            continue;
        for (int t = 0; t < 2; t++) {
            bool got = otlp_grpc_retryable(CASES[i].code, t != 0);
            if (got != CASES[i].retry)
                test_failf(__FILE__, __LINE__, "grpc %d (throttled=%d): got %s, want %s",
                           CASES[i].code, t, got ? "retry" : "permanent",
                           CASES[i].retry ? "retry" : "permanent");
            test_checks++;
        }
    }

    /* The one code whose answer depends on what the server said. */
    CHECK(otlp_grpc_retryable(GRPC_RESOURCE_EXHAUSTED, true));
    CHECK(!otlp_grpc_retryable(GRPC_RESOURCE_EXHAUSTED, false));
}

/* This set is deliberately not grpc_code_retryable()'s. Asserting where they
 * differ is what stops someone "tidying" the two into one. */
static void test_grpc_set_differs_from_cloud_loggings(void)
{
    CHECK(otlp_grpc_retryable(GRPC_OUT_OF_RANGE, false));
    CHECK(!grpc_code_retryable(GRPC_OUT_OF_RANGE));

    CHECK(!otlp_grpc_retryable(GRPC_INTERNAL, false));
    CHECK(grpc_code_retryable(GRPC_INTERNAL));

    CHECK(!otlp_grpc_retryable(GRPC_UNAUTHENTICATED, false));
    CHECK(grpc_code_retryable(GRPC_UNAUTHENTICATED));
}

static void test_hex_id(void)
{
    uint8_t id[OTLP_TRACE_ID_LEN];

    memset(id, 0xee, sizeof(id));
    CHECK(otlp_hex_id("4bf92f3577b34da6a3ce929d0e0e4736", 32, id, OTLP_TRACE_ID_LEN));
    CHECK_U64(id[0], 0x4b);
    CHECK_U64(id[1], 0xf9);
    CHECK_U64(id[15], 0x36);

    memset(id, 0xee, sizeof(id));
    CHECK(otlp_hex_id("00f067aa0ba902b7", 16, id, OTLP_SPAN_ID_LEN));
    CHECK_U64(id[0], 0x00);
    CHECK_U64(id[1], 0xf0);
    CHECK_U64(id[2], 0x67);
    CHECK_U64(id[7], 0xb7);

    /* W3C writes lowercase; not everything emitting these follows it. */
    memset(id, 0xee, sizeof(id));
    CHECK(otlp_hex_id("4BF92F3577B34DA6A3CE929D0E0E4736", 32, id, OTLP_TRACE_ID_LEN));
    CHECK_U64(id[0], 0x4b);
    CHECK_U64(id[15], 0x36);
}

static void test_hex_id_rejects(void)
{
    uint8_t id[OTLP_TRACE_ID_LEN];

    /* One short and one long, which is what a truncated field looks like. */
    CHECK(!otlp_hex_id("4bf92f3577b34da6a3ce929d0e0e473", 31, id, OTLP_TRACE_ID_LEN));
    CHECK(!otlp_hex_id("4bf92f3577b34da6a3ce929d0e0e47360", 33, id, OTLP_TRACE_ID_LEN));
    CHECK(!otlp_hex_id("00f067aa0ba902b", 15, id, OTLP_SPAN_ID_LEN));
    CHECK(!otlp_hex_id("", 0, id, OTLP_TRACE_ID_LEN));
    CHECK(!otlp_hex_id(nullptr, 32, id, OTLP_TRACE_ID_LEN));

    /* A span id where a trace id was wanted: right hex, wrong width. */
    CHECK(!otlp_hex_id("00f067aa0ba902b7", 16, id, OTLP_TRACE_ID_LEN));

    /* Not hex, in each half of a byte and at each end of the string. */
    CHECK(!otlp_hex_id("gbf92f3577b34da6a3ce929d0e0e4736", 32, id, OTLP_TRACE_ID_LEN));
    CHECK(!otlp_hex_id("4gf92f3577b34da6a3ce929d0e0e4736", 32, id, OTLP_TRACE_ID_LEN));
    CHECK(!otlp_hex_id("4bf92f3577b34da6a3ce929d0e0e473z", 32, id, OTLP_TRACE_ID_LEN));
    CHECK(!otlp_hex_id("4bf92f3577b34da6a3ce929d0e0e47 6", 32, id, OTLP_TRACE_ID_LEN));

    /* All zeroes means "unset" in OTLP, so it is not an id even though every
     * byte of it parsed. Emitting it would offer a link to a trace that does
     * not exist. */
    CHECK(!otlp_hex_id("00000000000000000000000000000000", 32, id, OTLP_TRACE_ID_LEN));
    CHECK(!otlp_hex_id("0000000000000000", 16, id, OTLP_SPAN_ID_LEN));

    /* One bit anywhere is enough to make it real. */
    CHECK(otlp_hex_id("00000000000000000000000000000001", 32, id, OTLP_TRACE_ID_LEN));
    CHECK(otlp_hex_id("0100000000000000", 16, id, OTLP_SPAN_ID_LEN));
}

/* The decoder reads a field out of a log line, so it is handed whatever the
 * line held. Nothing here may read past what it was given. */
static void test_hex_id_stays_in_bounds(void)
{
    static const char src[] = "4bf92f3577b34da6a3ce929d0e0e4736XXXXXXXX";
    uint8_t            id[OTLP_TRACE_ID_LEN];

    CHECK(otlp_hex_id(src, 32, id, OTLP_TRACE_ID_LEN));
    CHECK_U64(id[15], 0x36);

    /* A length that claims more than the caller meant is the caller's bug,
     * but a length shorter than the buffer must simply be honoured. */
    CHECK(!otlp_hex_id(src, 16, id, OTLP_TRACE_ID_LEN));
}

/* ------------------------------------------------------------- response -- */

/* Builds an ExportLogsServiceResponse the way a receiver would. */
static void put_response(buf *b, bool have_partial, bool have_count, uint64_t rejected,
                         const char *msg)
{
    buf inner = BUF_INIT;
    if (have_count)
        CHECK_U64(pb_uint64(&inner, OTLP_F_REJECTED_RECORDS, rejected), 0);
    if (msg)
        CHECK_U64(pb_bytes(&inner, OTLP_F_ERROR_MESSAGE, msg, strlen(msg)), 0);
    buf_reset(b);
    if (have_partial)
        CHECK_U64(pb_bytes(b, OTLP_F_PARTIAL_SUCCESS, inner.p, inner.len), 0);
    buf_free(&inner);
}

static void test_response(void)
{
    otlp_result res;
    buf         b = BUF_INIT;

    /* The ordinary answer, and the one a 204 gives: no body at all. */
    CHECK(otlp_response_read(nullptr, 0, &res));
    CHECK_U64(res.rejected, 0);
    CHECK_STR(res.message, "");

    /* A response present but empty says the same thing. */
    put_response(&b, false, false, 0, nullptr);
    CHECK(otlp_response_read(b.p, b.len, &res));
    CHECK_U64(res.rejected, 0);

    /* partial_success present but saying nothing was refused -- which is what
     * a receiver sends when it wants to attach a warning. */
    put_response(&b, true, true, 0, "one attribute was truncated");
    CHECK(otlp_response_read(b.p, b.len, &res));
    CHECK_U64(res.rejected, 0);
    CHECK_STR(res.message, "one attribute was truncated");

    put_response(&b, true, true, 17, "17 log records were rejected");
    CHECK(otlp_response_read(b.p, b.len, &res));
    CHECK_U64(res.rejected, 17);
    CHECK_STR(res.message, "17 log records were rejected");

    /* A count with no message, and a message with no count. */
    put_response(&b, true, true, 3, nullptr);
    CHECK(otlp_response_read(b.p, b.len, &res));
    CHECK_U64(res.rejected, 3);
    CHECK_STR(res.message, "");

    put_response(&b, true, false, 0, "just a note");
    CHECK(otlp_response_read(b.p, b.len, &res));
    CHECK_U64(res.rejected, 0);
    CHECK_STR(res.message, "just a note");

    buf_free(&b);
}

/* The message reaches a log line, so what a receiver puts in it is what a
 * receiver can write into the agent's log. */
static void test_response_message_is_tamed(void)
{
    otlp_result res;
    buf         b = BUF_INIT;

    put_response(&b, true, true, 1, "line one\nline two\r\tand a tab");
    CHECK(otlp_response_read(b.p, b.len, &res));
    CHECK_STR(res.message, "line one line two  and a tab");

    /* Longer than the buffer: cut, and still terminated. */
    char big[600];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    put_response(&b, true, true, 1, big);
    CHECK(otlp_response_read(b.p, b.len, &res));
    CHECK_U64(strlen(res.message), sizeof(res.message) - 1);

    buf_free(&b);
}

static void test_response_refuses_what_it_cannot_read(void)
{
    otlp_result res;

    /* A length that runs past the end -- the one check the reader exists for. */
    static const unsigned char OVERLONG[] = { 0x0a, 0x40, 0x08, 0x01 };
    CHECK(!otlp_response_read(OVERLONG, sizeof(OVERLONG), &res));
    CHECK_U64(res.rejected, 0);
    CHECK_STR(res.message, "");

    /* Field number zero, which would read a run of zero bytes as an endless
     * message of empty fields. */
    static const unsigned char ZERO_FIELD[] = { 0x00, 0x00, 0x00 };
    CHECK(!otlp_response_read(ZERO_FIELD, sizeof(ZERO_FIELD), &res));

    /* A varint that never terminates. */
    static const unsigned char RUNAWAY[] = { 0x08, 0xff, 0xff, 0xff, 0xff, 0xff,
                                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    CHECK(!otlp_response_read(RUNAWAY, sizeof(RUNAWAY), &res));

    /* Truncated inside partial_success. */
    static const unsigned char SHORT_INNER[] = { 0x0a, 0x03, 0x08 };
    CHECK(!otlp_response_read(SHORT_INNER, sizeof(SHORT_INNER), &res));

    /* A wire type that is not one of the four. */
    static const unsigned char BAD_WIRE[] = { 0x0b, 0x01 };
    CHECK(!otlp_response_read(BAD_WIRE, sizeof(BAD_WIRE), &res));
}

/* A receiver may send fields this agent has never heard of -- updated_schema
 * on a newer response, an extension nobody has written yet. They are stepped
 * over, not treated as damage. */
static void test_response_ignores_what_it_does_not_know(void)
{
    otlp_result res;
    buf         b = BUF_INIT, inner = BUF_INIT;

    CHECK_U64(pb_uint64(&inner, OTLP_F_REJECTED_RECORDS, 5), 0);
    CHECK_U64(pb_bytes(&inner, 9, "something new", 13), 0);
    CHECK_U64(pb_uint64(&inner, 12, 99), 0);
    CHECK_U64(pb_bytes(&b, OTLP_F_PARTIAL_SUCCESS, inner.p, inner.len), 0);
    CHECK_U64(pb_bytes(&b, 7, "a field from the future", 23), 0);

    CHECK(otlp_response_read(b.p, b.len, &res));
    CHECK_U64(res.rejected, 5);

    buf_free(&inner);
    buf_free(&b);
}

/* ------------------------------------------------------------- encoding -- */

static void check_bytes(const buf *b, const unsigned char *want, size_t want_len, int line)
{
    test_checks++;
    if (b->len != want_len) {
        test_failf(__FILE__, line, "encoded %zu byte(s), want %zu", b->len, want_len);
        return;
    }
    if (memcmp(b->p, want, want_len) != 0) {
        for (size_t i = 0; i < want_len; i++) {
            if ((unsigned char)b->p[i] != want[i]) {
                test_failf(__FILE__, line, "byte %zu: got 0x%02x, want 0x%02x", i,
                           (unsigned char)b->p[i], want[i]);
                return;
            }
        }
    }
}

/* A KeyValue is four nested messages deep for two bytes of payload, which is
 * exactly the sort of thing that is easier to get wrong than to notice. */
static void test_kv_golden(void)
{
    buf b = BUF_INIT;

    /* {"a": "b"} as a Resource attribute (field 1):
     *   0a 08          field 1, 8 bytes
     *     0a 01 61       key   = "a"
     *     12 03          value, 3 bytes
     *       0a 01 62       string_value = "b"                                */
    static const unsigned char WANT_RESOURCE[] = { 0x0a, 0x08, 0x0a, 0x01, 0x61,
                                                   0x12, 0x03, 0x0a, 0x01, 0x62 };
    CHECK_U64(otlp_put_kv(&b, OTLP_F_RESOURCE_ATTRIBUTES, "a", 1, "b", 1), 0);
    check_bytes(&b, WANT_RESOURCE, sizeof(WANT_RESOURCE), __LINE__);

    /* The same pair as a LogRecord attribute (field 6) differs only in the
     * outermost tag: 6 << 3 | 2 == 0x32. */
    buf_reset(&b);
    static const unsigned char WANT_RECORD[] = { 0x32, 0x08, 0x0a, 0x01, 0x61,
                                                 0x12, 0x03, 0x0a, 0x01, 0x62 };
    CHECK_U64(otlp_put_kv(&b, OTLP_F_ATTRIBUTES, "a", 1, "b", 1), 0);
    check_bytes(&b, WANT_RECORD, sizeof(WANT_RECORD), __LINE__);

    /* An empty value is a string_value of length zero, not an absent one:
     * AnyValue is a oneof, and leaving it out says the attribute has no value
     * rather than an empty one. */
    buf_reset(&b);
    static const unsigned char WANT_EMPTY[] = { 0x0a, 0x07, 0x0a, 0x01, 0x61, 0x12, 0x02, 0x0a,
                                                0x00 };
    CHECK_U64(otlp_put_kv(&b, OTLP_F_RESOURCE_ATTRIBUTES, "a", 1, "", 0), 0);
    check_bytes(&b, WANT_EMPTY, sizeof(WANT_EMPTY), __LINE__);

    /* A NUL is a legal byte in a proto3 string and a log line may hold one.
     * Everything here is length-prefixed, so it travels; nothing may treat the
     * value as a C string. */
    buf_reset(&b);
    CHECK_U64(otlp_put_kv(&b, OTLP_F_ATTRIBUTES, "k", 1, "a\0b", 3), 0);
    CHECK_U64(b.len, 12);
    CHECK_U64((unsigned char)b.p[9], 'a');
    CHECK_U64((unsigned char)b.p[10], 0);
    CHECK_U64((unsigned char)b.p[11], 'b');

    buf_free(&b);
}

/* A value long enough that its own length needs two varint bytes, and so does
 * every length wrapping it. Off-by-one in that arithmetic is the failure this
 * whole encoder is shaped to avoid. */
static void test_kv_multibyte_lengths(void)
{
    buf   b = BUF_INIT;
    char  val[300];
    memset(val, 'x', sizeof(val));

    CHECK_U64(otlp_put_kv(&b, OTLP_F_ATTRIBUTES, "key", 3, val, sizeof(val)), 0);

    /* string_value: tag + 2 length bytes + 300  = 303
     * value:        tag + 2 length bytes + 303  = 306
     * key:          tag + 1 length byte  + 3    = 5
     * KeyValue:     311; outer: tag + 2 + 311   = 314                        */
    CHECK_U64(b.len, 314);

    pb_reader r;
    pb_field  f;
    pb_read_init(&r, b.p, b.len);
    CHECK(pb_read(&r, &f));
    CHECK_U64(f.field, OTLP_F_ATTRIBUTES);
    CHECK_U64(f.len, 311);
    CHECK(pb_read_ok(&r));
    CHECK(!pb_read(&r, &f)); /* and nothing trailing */
    CHECK(pb_read_ok(&r));

    buf_free(&b);
}

/* Every pair whose lengths fit one byte each is written as stores and every
 * other one by sizing each part: on either side of that edge, and at every
 * length of key and of value around it, the bytes are protobuf's, as a
 * plain encoder built here from the varint helpers says. */
static size_t ref_kv(char *o, uint32_t field, const char *k, size_t kl, const char *v, size_t vl)
{
    size_t any = 1 + pb_varint_size(vl) + vl;
    size_t kv  = 1 + pb_varint_size(kl) + kl + 1 + pb_varint_size(any) + any;
    char  *p   = o;
    *p++       = (char)((field << 3) | PB_WIRE_LEN);
    p += pb_varint_put(p, kv);
    *p++ = (char)((OTLP_F_KEY << 3) | PB_WIRE_LEN);
    p += pb_varint_put(p, kl);
    memcpy(p, k, kl);
    p += kl;
    *p++ = (char)((OTLP_F_VALUE << 3) | PB_WIRE_LEN);
    p += pb_varint_put(p, any);
    *p++ = (char)((OTLP_F_STRING_VALUE << 3) | PB_WIRE_LEN);
    p += pb_varint_put(p, vl);
    memcpy(p, v, vl);
    return (size_t)(p + vl - o);
}

static void test_kv_every_length_at_the_edge(void)
{
    static char key[200], val[200], want[512];
    for (size_t i = 0; i < sizeof(key); i++) {
        key[i] = (char)('a' + i % 26);
        val[i] = (char)('0' + i % 10);
    }
    buf      b     = BUF_INIT;
    unsigned wrong = 0, cases = 0;
    for (size_t kl = 0; kl <= 140; kl++) {
        for (size_t vl = 0; vl <= 140; vl += (kl + vl > 100 && kl + vl < 140) ? 1 : 7) {
            buf_reset(&b);
            size_t n = ref_kv(want, OTLP_F_ATTRIBUTES, key, kl, val, vl);
            cases++;
            if (otlp_put_kv(&b, OTLP_F_ATTRIBUTES, key, kl, val, vl) != 0 || b.len != n ||
                memcmp(b.p, want, n) != 0)
                wrong++;
        }
    }
    CHECK(cases > 3000);
    CHECK_U64(wrong, 0);
    buf_free(&b);
}

/* Walks an ExportLogsServiceRequest and reports what it found, so a test can
 * assert on the structure rather than on bytes. Returns false the moment
 * anything does not parse. */
struct walked {
    unsigned groups;
    unsigned records;
    unsigned resource_attrs;
    size_t   scope_len;
    size_t   last_record_len;
};

static bool walk_request(const void *data, size_t len, struct walked *w)
{
    pb_reader top;
    pb_field  f;
    pb_read_init(&top, data, len);
    memset(w, 0, sizeof(*w));

    while (pb_read(&top, &f)) {
        if (f.field != OTLP_F_RESOURCE_LOGS || f.wire != PB_WIRE_LEN)
            return false;
        w->groups++;

        pb_reader rl;
        pb_field  g;
        pb_read_init(&rl, f.data, f.len);
        while (pb_read(&rl, &g)) {
            if (g.field == OTLP_F_RESOURCE) {
                pb_reader res;
                pb_field  a;
                pb_read_init(&res, g.data, g.len);
                while (pb_read(&res, &a)) {
                    if (a.field != OTLP_F_RESOURCE_ATTRIBUTES)
                        return false;
                    w->resource_attrs++;
                }
                if (!pb_read_ok(&res))
                    return false;
            } else if (g.field == OTLP_F_SCOPE_LOGS) {
                pb_reader sl;
                pb_field  s;
                pb_read_init(&sl, g.data, g.len);
                while (pb_read(&sl, &s)) {
                    if (s.field == OTLP_F_SCOPE) {
                        w->scope_len = s.len;
                    } else if (s.field == OTLP_F_LOG_RECORDS) {
                        w->records++;
                        w->last_record_len = s.len;
                    } else {
                        return false;
                    }
                }
                if (!pb_read_ok(&sl))
                    return false;
            } else {
                return false;
            }
        }
        if (!pb_read_ok(&rl))
            return false;
    }
    return pb_read_ok(&top);
}

/* One ResourceLogs as the sink writes it: the head sized for the records and
 * written in front of them. */
static int put_group(buf *out, const char *scope, size_t scope_len, const char *resource,
                     size_t resource_len, const char *records, size_t records_len)
{
    size_t head = otlp_group_head_size(scope_len, resource_len, records_len);
    if (buf_reserve(out, head + records_len) != 0)
        return -1;
    otlp_group_head_write(out->p + out->len, scope, scope_len, resource, resource_len,
                          records_len);
    if (records_len)
        memcpy(out->p + out->len + head, records, records_len);
    out->len += head + records_len;
    return 0;
}

static void test_group_round_trip(void)
{
    buf scope = BUF_INIT, resource = BUF_INIT, records = BUF_INIT, out = BUF_INIT;

    CHECK_U64(otlp_put_scope(&scope, "logagent", "9.9.9"), 0);
    CHECK_U64(otlp_put_kv(&resource, OTLP_F_RESOURCE_ATTRIBUTES, "k8s.namespace.name", 18, "prod",
                          4),
              0);
    CHECK_U64(otlp_put_kv(&resource, OTLP_F_RESOURCE_ATTRIBUTES, "service.name", 12, "api", 3), 0);

    for (int i = 0; i < 3; i++)
        CHECK_U64(pb_bytes(&records, OTLP_F_LOG_RECORDS, "body", 4), 0);

    CHECK_U64(put_group(&out, scope.p, scope.len, resource.p, resource.len, records.p,
                        records.len),
              0);

    struct walked w;
    CHECK(walk_request(out.p, out.len, &w));
    CHECK_U64(w.groups, 1);
    CHECK_U64(w.resource_attrs, 2);
    CHECK_U64(w.records, 3);
    CHECK_U64(w.scope_len, scope.len);
    CHECK_U64(w.last_record_len, 4);

    /* Two groups in one request is the ordinary case -- a batch spanning two
     * containers -- and they concatenate with nothing between them. */
    CHECK_U64(put_group(&out, scope.p, scope.len, resource.p, resource.len, records.p,
                        records.len),
              0);
    CHECK(walk_request(out.p, out.len, &w));
    CHECK_U64(w.groups, 2);
    CHECK_U64(w.records, 6);

    buf_free(&scope);
    buf_free(&resource);
    buf_free(&records);
    buf_free(&out);
}

/* The reason the group head is sized ahead instead of using pb_begin/pb_end.
 *
 * A ResourceLogs body is a whole batch. Past 16383 bytes its length needs a
 * third varint byte, and every length wrapping it needs one too -- so this is
 * where an encoder that reserved a fixed guess starts writing lengths that
 * disagree with their bodies. A real receiver would answer 400 and this test
 * would not exist to say why. */
static void test_group_past_the_varint_boundary(void)
{
    static const size_t SIZES[] = { 100, 16380, 16384, 40000, 300000 };

    for (size_t c = 0; c < _Countof(SIZES); c++) {
        buf scope = BUF_INIT, resource = BUF_INIT, records = BUF_INIT, out = BUF_INIT;
        CHECK_U64(otlp_put_scope(&scope, "logagent", "9.9.9"), 0);
        CHECK_U64(otlp_put_kv(&resource, OTLP_F_RESOURCE_ATTRIBUTES, "a", 1, "b", 1), 0);

        char *payload = malloc(SIZES[c]);
        CHECK(payload != nullptr);
        if (!payload)
            return;
        memset(payload, 'z', SIZES[c]);

        unsigned want = 0;
        while (records.len < SIZES[c]) {
            CHECK_U64(pb_bytes(&records, OTLP_F_LOG_RECORDS, payload, SIZES[c] / 4 + 1), 0);
            want++;
        }
        free(payload);

        CHECK_U64(put_group(&out, scope.p, scope.len, resource.p, resource.len, records.p,
                            records.len),
                  0);

        struct walked w;
        CHECK(walk_request(out.p, out.len, &w));
        CHECK_U64(w.groups, 1);
        CHECK_U64(w.records, want);
        CHECK_U64(w.resource_attrs, 1);
        CHECK_U64(w.scope_len, scope.len);

        /* Nothing over-reserved and nothing left dangling: the request is
         * exactly its own declared length, which is what a receiver checks. */
        pb_reader r;
        pb_field  f;
        pb_read_init(&r, out.p, out.len);
        CHECK(pb_read(&r, &f));
        /* The frame is the whole message: its body plus the key and the
         * length that introduce it. Comparing f.len + (out.len - f.len) to
         * out.len, as this once did, is true whatever the encoder wrote. */
        CHECK(f.len > 0);
        CHECK_U64(f.len + (size_t)((const uint8_t *)f.data - (const uint8_t *)out.p), out.len);
        CHECK(!pb_read(&r, &f));
        CHECK(pb_read_ok(&r));

        buf_free(&scope);
        buf_free(&resource);
        buf_free(&records);
        buf_free(&out);
    }
}

/* A group with nothing in it still has to be a well-formed ResourceLogs: the
 * sink can reach this when every record in a group was dropped for being
 * oversized. */
static void test_group_empty_runs(void)
{
    buf out = BUF_INIT;
    CHECK_U64(put_group(&out, nullptr, 0, nullptr, 0, nullptr, 0), 0);

    struct walked w;
    CHECK(walk_request(out.p, out.len, &w));
    CHECK_U64(w.groups, 1);
    CHECK_U64(w.records, 0);
    CHECK_U64(w.resource_attrs, 0);
    CHECK_U64(w.scope_len, 0);

    buf_free(&out);
}

static void test_scope(void)
{
    buf b = BUF_INIT;

    /*   0a 08 "logagent"   name
     *   12 05 "9.9.9"      version                                           */
    static const unsigned char WANT[] = { 0x0a, 0x08, 'l', 'o', 'g', 'a', 'g', 'e',
                                          'n',  't',  0x12, 0x05, '9', '.', '9', '.', '9' };
    CHECK_U64(otlp_put_scope(&b, "logagent", "9.9.9"), 0);
    check_bytes(&b, WANT, sizeof(WANT), __LINE__);

    /* An unversioned scope is legal; an empty version is left out rather than
     * written as an empty string. */
    buf_reset(&b);
    CHECK_U64(otlp_put_scope(&b, "logagent", ""), 0);
    CHECK_U64(b.len, 10);
    buf_reset(&b);
    CHECK_U64(otlp_put_scope(&b, "logagent", nullptr), 0);
    CHECK_U64(b.len, 10);

    buf_free(&b);
}

void suite_otlp(void)
{
    test_run("otlp/severity-numbers", test_severity_numbers);
    test_run("otlp/severity-is-monotonic", test_severity_is_monotonic);
    test_run("otlp/http-retryable", test_http_retryable);
    test_run("otlp/grpc-retryable", test_grpc_retryable);
    test_run("otlp/grpc-set-differs-from-cloud-loggings",
             test_grpc_set_differs_from_cloud_loggings);
    test_run("otlp/hex-id", test_hex_id);
    test_run("otlp/hex-id-rejects", test_hex_id_rejects);
    test_run("otlp/hex-id-stays-in-bounds", test_hex_id_stays_in_bounds);
    test_run("otlp/response", test_response);
    test_run("otlp/response-message-is-tamed", test_response_message_is_tamed);
    test_run("otlp/response-refuses-what-it-cannot-read",
             test_response_refuses_what_it_cannot_read);
    test_run("otlp/response-ignores-what-it-does-not-know",
             test_response_ignores_what_it_does_not_know);
    test_run("otlp/kv-golden", test_kv_golden);
    test_run("otlp/kv-multibyte-lengths", test_kv_multibyte_lengths);
    test_run("otlp/kv-every-length-at-the-edge", test_kv_every_length_at_the_edge);
    test_run("otlp/scope", test_scope);
    test_run("otlp/group-round-trip", test_group_round_trip);
    test_run("otlp/group-past-the-varint-boundary", test_group_past_the_varint_boundary);
    test_run("otlp/group-empty-runs", test_group_empty_runs);
}
