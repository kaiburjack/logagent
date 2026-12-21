#include <string.h>

#include "httplog.h"
#include "source.h"
#include "suites.h"
#include "test.h"

#define POD_PATH "/var/log/pods/prod_api-0_uid/app/0.log"

static record *rec_with(const log_field *fields, uint32_t n)
{
    source *s = source_new(POD_PATH, 1, 2, 8);
    if (!s)
        return nullptr;
    uint64_t seq = 0;
    if (!source_track(s, 1, &seq)) {
        source_release(s);
        return nullptr;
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

static uint64_t low64(field_mask m)
{
    return m.w[0];
}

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
    CHECK(r != nullptr);
    if (!r)
        return;

    httplog_val slot[HTTPLOG_COUNT] = { { nullptr, 0 } };
    field_mask  consumed            = httplog_slots(r, slot, false, UINT64_MAX);

    CHECK_U64(low64(consumed), 0x3ff);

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

static void test_the_gate(void)
{
    const log_field ordinary[] = {
        F("duration", "1500"), F("bytes", "99"), F("user_agent", "not really"),
    };
    record *r = rec_with(ordinary, 3);
    CHECK(r != nullptr);
    if (!r)
        return;
    httplog_val slot[HTTPLOG_COUNT] = { { nullptr, 0 } };
    CHECK(!field_mask_any(httplog_slots(r, slot, false, UINT64_MAX)));
    for (int i = 0; i < HTTPLOG_COUNT; i++)
        check_slot(slot, i, nullptr);
    record_release(r);

    const log_field just_status[] = { F("status", "200") };
    r                             = rec_with(just_status, 1);
    CHECK(r != nullptr);
    if (r) {
        httplog_val s2[HTTPLOG_COUNT] = { { nullptr, 0 } };
        CHECK(field_mask_any(httplog_slots(r, s2, false, UINT64_MAX)));
        check_slot(s2, HTTPLOG_STATUS, "200");
        record_release(r);
    }

    const log_field just_method[] = { F("method", "POST") };
    r                             = rec_with(just_method, 1);
    CHECK(r != nullptr);
    if (r) {
        httplog_val s3[HTTPLOG_COUNT] = { { nullptr, 0 } };
        CHECK(field_mask_any(httplog_slots(r, s3, false, UINT64_MAX)));
        check_slot(s3, HTTPLOG_METHOD, "POST");
        record_release(r);
    }
}

static void test_values_are_checked(void)
{
    const log_field bad[] = {
        F("method", "Get"),
        F("status", "99"),
        F("bytes_sent", "1.5k"),
        F("duration_ms", "31.2"),
        F("response_code", "700"),
        F("bytes_in", "9999999999999999999"),
    };
    record *r = rec_with(bad, 6);
    CHECK(r != nullptr);
    if (!r)
        return;

    httplog_val slot[HTTPLOG_COUNT] = { { nullptr, 0 } };
    CHECK(!field_mask_any(httplog_slots(r, slot, false, UINT64_MAX)));
    check_slot(slot, HTTPLOG_METHOD, nullptr);
    check_slot(slot, HTTPLOG_STATUS, nullptr);
    check_slot(slot, HTTPLOG_RESP_SIZE, nullptr);
    check_slot(slot, HTTPLOG_LATENCY_MS, nullptr);
    record_release(r);

    const log_field mixed[] = {
        F("status", "200"), F("bytes_sent", "1.5k"), F("duration", "31.2"),
    };
    r = rec_with(mixed, 3);
    CHECK(r != nullptr);
    if (r) {
        httplog_val s2[HTTPLOG_COUNT] = { { nullptr, 0 } };
        field_mask  consumed          = httplog_slots(r, s2, false, UINT64_MAX);
        CHECK_U64(low64(consumed), 1);
        check_slot(s2, HTTPLOG_RESP_SIZE, nullptr);
        check_slot(s2, HTTPLOG_LATENCY_MS, nullptr);
        record_release(r);
    }

    const log_field slow[] = { F("status", "200"), F("duration_ms", "99999999999999") };
    r = rec_with(slow, 2);
    CHECK(r != nullptr);
    if (r) {
        httplog_val s3[HTTPLOG_COUNT] = { { nullptr, 0 } };
        CHECK_U64(low64(httplog_slots(r, s3, false, UINT64_MAX)), 3);
        check_slot(s3, HTTPLOG_LATENCY_MS, "99999999999999");
        record_release(r);
    }
    const log_field absurd[] = { F("status", "200"), F("duration_ms", "999999999999999") };
    r = rec_with(absurd, 2);
    CHECK(r != nullptr);
    if (r) {
        httplog_val s4[HTTPLOG_COUNT] = { { nullptr, 0 } };
        CHECK_U64(low64(httplog_slots(r, s4, false, UINT64_MAX)), 1);
        check_slot(s4, HTTPLOG_LATENCY_MS, nullptr);
        record_release(r);
    }
}

static void test_first_spelling_wins(void)
{
    const log_field both[] = {
        F("method", "GET"), F("bytes_sent", "10"), F("bytes", "20"),
    };
    record *r = rec_with(both, 3);
    CHECK(r != nullptr);
    if (!r)
        return;
    httplog_val slot[HTTPLOG_COUNT] = { { nullptr, 0 } };
    field_mask  consumed            = httplog_slots(r, slot, false, UINT64_MAX);
    check_slot(slot, HTTPLOG_RESP_SIZE, "10");
    CHECK_U64(low64(consumed) & 4u, 0);
    record_release(r);
}

static void test_unmapped_values_stay_in_payload(void)
{
    const log_field fields[] = {
        F("status", "200"), F("path", "null"), F("duration", "9223372036855"),
        F("duration_ms", "42"),
    };
    record *r = rec_with(fields, _Countof(fields));
    CHECK(r != nullptr);
    if (!r)
        return;

    httplog_val raw[HTTPLOG_COUNT] = { 0 };
    CHECK_U64(low64(httplog_slots(r, raw, false, UINT64_MAX)), 7);
    check_slot(raw, HTTPLOG_URL, "null");
    check_slot(raw, HTTPLOG_LATENCY_MS, "9223372036855");

    httplog_val ecs[HTTPLOG_COUNT] = { 0 };
    CHECK_U64(low64(httplog_slots(r, ecs, true, INT64_MAX / 1000000u)), 9);
    check_slot(ecs, HTTPLOG_URL, nullptr);
    check_slot(ecs, HTTPLOG_LATENCY_MS, "42");
    record_release(r);
}

static void test_empty_and_absent(void)
{
    const log_field empty[] = { F("method", ""), F("status", "200") };
    record         *r       = rec_with(empty, 2);
    CHECK(r != nullptr);
    if (r) {
        httplog_val slot[HTTPLOG_COUNT] = { { nullptr, 0 } };
        CHECK(field_mask_any(httplog_slots(r, slot, false, UINT64_MAX)));
        check_slot(slot, HTTPLOG_METHOD, nullptr);
        record_release(r);
    }

    r = rec_with(nullptr, 0);
    CHECK(r != nullptr);
    if (r) {
        httplog_val slot[HTTPLOG_COUNT] = { { nullptr, 0 } };
        CHECK(!field_mask_any(httplog_slots(r, slot, false, UINT64_MAX)));
        record_release(r);
    }
}

static void test_beyond_the_mask(void)
{
    enum { N = PARSE_MAX_FIELDS + 6 };
    log_field many[N];
    char      keys[N][8];
    for (int i = 0; i < N; i++) {
        snprintf(keys[i], sizeof(keys[i]), "k%d", i);
        many[i].key     = keys[i];
        many[i].key_len = (uint32_t)strlen(keys[i]);
        many[i].val     = "v";
        many[i].val_len = 1;
    }
    many[0].key     = "status";
    many[0].key_len = 6;
    many[0].val     = "200";
    many[0].val_len = 3;
    many[68].key     = "method";
    many[68].key_len = 6;
    many[68].val     = "GET";
    many[68].val_len = 3;
    many[N - 1].key     = "url";
    many[N - 1].key_len = 3;
    many[N - 1].val     = "/x";
    many[N - 1].val_len = 2;

    record *r = rec_with(many, N);
    CHECK(r != nullptr);
    if (!r)
        return;
    httplog_val slot[HTTPLOG_COUNT] = { { nullptr, 0 } };
    field_mask  consumed            = httplog_slots(r, slot, false, UINT64_MAX);

    check_slot(slot, HTTPLOG_STATUS, "200");
    check_slot(slot, HTTPLOG_METHOD, "GET");
    CHECK(field_mask_get(consumed, 0));
    CHECK(field_mask_get(consumed, 68));

    check_slot(slot, HTTPLOG_URL, nullptr);
    CHECK(!field_mask_get(consumed, N - 1));
    record_release(r);
}

void suite_httplog(void)
{
    test_run("httplog/recognises-an-access-log", test_recognises_an_access_log);
    test_run("httplog/the-gate", test_the_gate);
    test_run("httplog/values-are-checked", test_values_are_checked);
    test_run("httplog/first-spelling-wins", test_first_spelling_wins);
    test_run("httplog/unmapped-values-stay-in-payload", test_unmapped_values_stay_in_payload);
    test_run("httplog/empty-and-absent", test_empty_and_absent);
    test_run("httplog/beyond-the-mask", test_beyond_the_mask);
}
