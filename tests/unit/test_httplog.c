/* Deciding that a set of lifted fields is an access log.
 *
 * Two sinks act on this answer and they must not act on different ones, which
 * is why it is one function and why it is tested here rather than through
 * either of them. The interesting half is everything it declines to believe:
 * the values arrive as text with no type and no unit, and an application's own
 * `duration=` must not become a request latency it never meant.
 */
#include <string.h>

#include "httplog.h"
#include "source.h"
#include "suites.h"
#include "test.h"

#define POD_PATH "/var/log/pods/prod_api-0_uid/app/0.log"

/* One record carrying exactly the fields given, and nothing else. */
static record *rec_with(const log_field *fields, uint32_t n)
{
    source *s = source_new(POD_PATH, 1, 2, 8);
    if (!s)
        return NULL;
    uint64_t seq = 0;
    if (!source_track(s, 1, &seq)) {
        source_release(s);
        return NULL;
    }
    record_spec spec = {
        .src         = s,
        .seq         = seq,
        .end_offset  = 1,
        .ts_ns       = 1,
        .msg         = "line",
        .msg_len     = 4,
        .fields      = fields,
        .field_count = n,
    };
    record *r = record_new(&spec);
    source_release(s);
    return r;
}

#define F(k, v) { (k), (uint32_t)(sizeof(k) - 1), (v), (uint32_t)(sizeof(v) - 1) }

static void check_slot(const httplog_val *slot, int which, const char *want)
{
    if (!want) {
        if (slot[which].v)
            test_failf(__FILE__, __LINE__, "slot %d is set to \"%.*s\" and should not be", which,
                       (int)slot[which].len, slot[which].v);
        return;
    }
    if (!slot[which].v) {
        test_failf(__FILE__, __LINE__, "slot %d is unset, wanted \"%s\"", which, want);
        return;
    }
    CHECK_MEM(slot[which].v, slot[which].len, want);
}

static void test_recognises_an_access_log(void)
{
    const log_field fields[] = {
        F("method", "GET"),          F("path", "/healthz"),
        F("protocol", "HTTP/1.1"),   F("response_code", "503"),
        F("bytes_received", "0"),    F("bytes_sent", "1234"),
        F("duration_ms", "42"),      F("user_agent", "curl/8.4.0"),
        F("remote_addr", "10.244.2.7"), F("referer", "http://example.test/"),
    };
    record *r = rec_with(fields, 10);
    CHECK(r != NULL);
    if (!r)
        return;

    httplog_val slot[HTTPLOG_COUNT] = { { NULL, 0 } };
    uint64_t    consumed            = httplog_slots(r, slot);

    /* Every one of them was taken, so none of them is also an ordinary
     * field: the mask is what stops a document saying everything twice. */
    CHECK_U64(consumed, 0x3ff);

    check_slot(slot, HTTPLOG_METHOD, "GET");
    check_slot(slot, HTTPLOG_URL, "/healthz");
    check_slot(slot, HTTPLOG_PROTOCOL, "HTTP/1.1");
    check_slot(slot, HTTPLOG_STATUS, "503");
    check_slot(slot, HTTPLOG_REQ_SIZE, "0");
    check_slot(slot, HTTPLOG_RESP_SIZE, "1234");
    check_slot(slot, HTTPLOG_LATENCY_MS, "42");
    check_slot(slot, HTTPLOG_UA, "curl/8.4.0");
    check_slot(slot, HTTPLOG_REMOTE_IP, "10.244.2.7");
    check_slot(slot, HTTPLOG_REFERER, "http://example.test/");

    CHECK_U64(httplog_number(&slot[HTTPLOG_STATUS]), 503);
    CHECK_U64(httplog_number(&slot[HTTPLOG_RESP_SIZE]), 1234);
    CHECK_U64(httplog_number(&slot[HTTPLOG_LATENCY_MS]), 42);
    record_release(r);
}

/* The gate. A line with neither a method nor a status is not a request,
 * whatever else it happens to carry -- and plenty of ordinary logging carries
 * a `duration`. */
static void test_the_gate(void)
{
    const log_field ordinary[] = {
        F("duration", "1500"), F("bytes", "99"), F("user_agent", "not really"),
    };
    record *r = rec_with(ordinary, 3);
    CHECK(r != NULL);
    if (!r)
        return;
    httplog_val slot[HTTPLOG_COUNT] = { { NULL, 0 } };
    CHECK_U64(httplog_slots(r, slot), 0);
    /* And nothing is left behind. All three of those names are in the table
     * and all three fill a slot on the way through, so a caller reading the
     * slots before the mask would find a request where there is none. */
    for (int i = 0; i < HTTPLOG_COUNT; i++)
        check_slot(slot, i, NULL);
    record_release(r);

    /* A status alone is enough, and so is a method alone. */
    const log_field just_status[] = { F("status", "200") };
    r                             = rec_with(just_status, 1);
    CHECK(r != NULL);
    if (r) {
        httplog_val s2[HTTPLOG_COUNT] = { { NULL, 0 } };
        CHECK(httplog_slots(r, s2) != 0);
        check_slot(s2, HTTPLOG_STATUS, "200");
        record_release(r);
    }

    const log_field just_method[] = { F("method", "POST") };
    r                             = rec_with(just_method, 1);
    CHECK(r != NULL);
    if (r) {
        httplog_val s3[HTTPLOG_COUNT] = { { NULL, 0 } };
        CHECK(httplog_slots(r, s3) != 0);
        check_slot(s3, HTTPLOG_METHOD, "POST");
        record_release(r);
    }
}

/* Every value is checked before it is believed. What fails the check stays an
 * ordinary field rather than becoming a wrong one. */
static void test_values_are_checked(void)
{
    const log_field bad[] = {
        F("method", "Get"),          /* not a run of capitals */
        F("status", "99"),           /* not three digits */
        F("bytes_sent", "1.5k"),     /* not digits */
        F("duration_ms", "31.2"),    /* not a whole number of them */
        F("response_code", "700"),   /* no such class of status */
    };
    record *r = rec_with(bad, 5);
    CHECK(r != NULL);
    if (!r)
        return;

    httplog_val slot[HTTPLOG_COUNT] = { { NULL, 0 } };
    /* Nothing believable, so not a request at all. */
    CHECK_U64(httplog_slots(r, slot), 0);
    check_slot(slot, HTTPLOG_METHOD, NULL);
    check_slot(slot, HTTPLOG_STATUS, NULL);
    check_slot(slot, HTTPLOG_RESP_SIZE, NULL);
    check_slot(slot, HTTPLOG_LATENCY_MS, NULL);
    record_release(r);

    /* And a believable status rescues the record without rescuing the fields
     * that were not believable. */
    const log_field mixed[] = {
        F("status", "200"), F("bytes_sent", "1.5k"), F("duration", "31.2"),
    };
    r = rec_with(mixed, 3);
    CHECK(r != NULL);
    if (r) {
        httplog_val s2[HTTPLOG_COUNT] = { { NULL, 0 } };
        uint64_t    consumed          = httplog_slots(r, s2);
        CHECK_U64(consumed, 1); /* only the status */
        check_slot(s2, HTTPLOG_RESP_SIZE, NULL);
        check_slot(s2, HTTPLOG_LATENCY_MS, NULL);
        record_release(r);
    }
}

/* Both spellings of a slot exist because different proxies write different
 * ones. The first that appears wins, so a line carrying both does not depend
 * on the order of the table. */
static void test_first_spelling_wins(void)
{
    const log_field both[] = {
        F("method", "GET"), F("bytes_sent", "10"), F("bytes", "20"),
    };
    record *r = rec_with(both, 3);
    CHECK(r != NULL);
    if (!r)
        return;
    httplog_val slot[HTTPLOG_COUNT] = { { NULL, 0 } };
    uint64_t    consumed            = httplog_slots(r, slot);
    check_slot(slot, HTTPLOG_RESP_SIZE, "10");
    /* And the one that lost is not consumed, so it survives as a field. */
    CHECK_U64(consumed & 4u, 0);
    record_release(r);
}

/* An empty value says nothing, and a record with no fields at all is not a
 * request. */
static void test_empty_and_absent(void)
{
    const log_field empty[] = { F("method", ""), F("status", "200") };
    record         *r       = rec_with(empty, 2);
    CHECK(r != NULL);
    if (r) {
        httplog_val slot[HTTPLOG_COUNT] = { { NULL, 0 } };
        CHECK(httplog_slots(r, slot) != 0);
        check_slot(slot, HTTPLOG_METHOD, NULL);
        record_release(r);
    }

    r = rec_with(NULL, 0);
    CHECK(r != NULL);
    if (r) {
        httplog_val slot[HTTPLOG_COUNT] = { { NULL, 0 } };
        CHECK_U64(httplog_slots(r, slot), 0);
        record_release(r);
    }
}

/* The mask describes sixty-four fields. Past that a field is not consumed --
 * which is the safe direction: it stays an ordinary field rather than being
 * silently dropped from both places. */
static void test_beyond_the_mask(void)
{
    log_field many[70];
    char      keys[70][8];
    for (int i = 0; i < 70; i++) {
        snprintf(keys[i], sizeof(keys[i]), "k%d", i);
        many[i].key     = keys[i];
        many[i].key_len = (uint32_t)strlen(keys[i]);
        many[i].val     = "v";
        many[i].val_len = 1;
    }
    /* One recognisable field, right at the front, and one past the mask. */
    many[0].key     = "status";
    many[0].key_len = 6;
    many[0].val     = "200";
    many[0].val_len = 3;
    many[68].key     = "method";
    many[68].key_len = 6;
    many[68].val     = "GET";
    many[68].val_len = 3;

    record *r = rec_with(many, 70);
    CHECK(r != NULL);
    if (!r)
        return;
    httplog_val slot[HTTPLOG_COUNT] = { { NULL, 0 } };
    uint64_t    consumed            = httplog_slots(r, slot);
    CHECK_U64(consumed, 1);
    check_slot(slot, HTTPLOG_STATUS, "200");
    /* The method past the mask was never looked at. */
    check_slot(slot, HTTPLOG_METHOD, NULL);
    record_release(r);
}

void suite_httplog(void)
{
    test_run("httplog/recognises-an-access-log", test_recognises_an_access_log);
    test_run("httplog/the-gate", test_the_gate);
    test_run("httplog/values-are-checked", test_values_are_checked);
    test_run("httplog/first-spelling-wins", test_first_spelling_wins);
    test_run("httplog/empty-and-absent", test_empty_and_absent);
    test_run("httplog/beyond-the-mask", test_beyond_the_mask);
}
