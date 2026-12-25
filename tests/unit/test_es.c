#include <stdio.h>
#include <string.h>

#include "eswire.h"
#include "suites.h"
#include "test.h"

static void values_clear(const char *v[ES_INDEX_VALUES])
{
    for (size_t i = 0; i < ES_INDEX_VALUES; i++)
        v[i] = nullptr;
}

#define V_NAMESPACE 0
#define V_POD       1
#define V_CONTAINER 2
#define V_NODE      3
#define V_STREAM    4
#define V_POD_UID   5
#define V_APP       6

static void test_constant(void)
{
    es_index ix;
    char     err[256] = "";
    CHECK(es_index_compile(&ix, "logs-k8s", err, sizeof(err)));
    CHECK(ix.constant);

    const char *v[ES_INDEX_VALUES];
    values_clear(v);
    char out[ES_INDEX_MAX];
    CHECK_U64(es_index_render(&ix, v, out, sizeof(out), nullptr), 8);
    CHECK_STR(out, "logs-k8s");
    es_index_free(&ix);
}

static void test_placeholders(void)
{
    es_index ix;
    char     err[256] = "";
    CHECK(es_index_compile(&ix, "logs-%{namespace}-%{container}", err, sizeof(err)));
    CHECK(!ix.constant);

    const char *v[ES_INDEX_VALUES];
    values_clear(v);
    v[V_NAMESPACE] = "prod";
    v[V_CONTAINER] = "app";

    char out[ES_INDEX_MAX];
    CHECK_U64(es_index_render(&ix, v, out, sizeof(out), nullptr), 13);
    CHECK_STR(out, "logs-prod-app");

    es_index_free(&ix);
    CHECK(es_index_compile(&ix,
                           "a%{namespace}b%{pod}c%{container}d%{node}e%{stream}f%{pod_uid}",
                           err, sizeof(err)));
    values_clear(v);
    v[V_NAMESPACE] = "n";
    v[V_POD]       = "p";
    v[V_CONTAINER] = "c";
    v[V_NODE]      = "o";
    v[V_STREAM]    = "s";
    v[V_POD_UID]   = "u";
    CHECK_U64(es_index_render(&ix, v, out, sizeof(out), nullptr), 12);
    CHECK_STR(out, "anbpccdoesfu");
    es_index_free(&ix);
}

static void test_folds_a_hostile_value(void)
{
    es_index ix;
    char     err[256] = "";
    CHECK(es_index_compile(&ix, "logs-%{app}", err, sizeof(err)));

    const char *v[ES_INDEX_VALUES];
    values_clear(v);
    char out[ES_INDEX_MAX];

    v[V_APP] = "My/App Name";
    CHECK(es_index_render(&ix, v, out, sizeof(out), nullptr) > 0);
    CHECK_STR(out, "logs-my-app-name");

    v[V_APP] = "caf\xc3\xa9";
    CHECK(es_index_render(&ix, v, out, sizeof(out), nullptr) > 0);
    CHECK_STR(out, "logs-caf--");

    v[V_APP] = nullptr;
    CHECK(es_index_render(&ix, v, out, sizeof(out), nullptr) > 0);
    CHECK_STR(out, "logs-unknown");
    v[V_APP] = "";
    CHECK(es_index_render(&ix, v, out, sizeof(out), nullptr) > 0);
    CHECK_STR(out, "logs-unknown");

    es_index_free(&ix);
}

static void test_leading_bytes_are_trimmed(void)
{
    es_index ix;
    char     err[256] = "";
    CHECK(es_index_compile(&ix, "%{app}-logs", err, sizeof(err)));

    const char *v[ES_INDEX_VALUES];
    values_clear(v);
    char out[ES_INDEX_MAX];

    v[V_APP] = "_internal";
    CHECK(es_index_render(&ix, v, out, sizeof(out), nullptr) > 0);
    CHECK_STR(out, "internal-logs");

    v[V_APP] = "///";
    CHECK(es_index_render(&ix, v, out, sizeof(out), nullptr) > 0);
    CHECK_STR(out, "logs");
    es_index_free(&ix);
}

static void test_length_is_capped(void)
{
    es_index ix;
    char     err[256] = "";
    CHECK(es_index_compile(&ix, "logs-%{pod}", err, sizeof(err)));

    char long_pod[512];
    memset(long_pod, 'a', sizeof(long_pod) - 1);
    long_pod[sizeof(long_pod) - 1] = '\0';

    const char *v[ES_INDEX_VALUES];
    values_clear(v);
    v[V_POD] = long_pod;

    char   out[ES_INDEX_MAX];
    size_t n = es_index_render(&ix, v, out, sizeof(out), nullptr);
    CHECK_U64(n, ES_INDEX_MAX - 1);
    CHECK_U64(strlen(out), n);

    bool cut = false;
    CHECK_U64(es_index_render(&ix, v, out, sizeof(out), &cut), ES_INDEX_MAX - 1);
    CHECK(cut);
    long_pod[ES_INDEX_MAX - 1 - 5] = '\0';
    CHECK_U64(es_index_render(&ix, v, out, sizeof(out), &cut), ES_INDEX_MAX - 1);
    CHECK(!cut);
    es_index_free(&ix);
}

static void test_rejects_a_template_that_leaves_no_room(void)
{
    es_index ix;
    char     err[256] = "";

    char t[ES_INDEX_MAX + 32];
    memset(t, 'a', ES_INDEX_MAX - 1);
    memcpy(t + ES_INDEX_MAX - 1, "%{app}", sizeof("%{app}"));
    CHECK(!es_index_compile(&ix, t, err, sizeof(err)));
    CHECK(strstr(err, "shorter than") != nullptr);

    memset(t, 'a', ES_INDEX_MAX - 2);
    memcpy(t + ES_INDEX_MAX - 2, "%{app}", sizeof("%{app}"));
    CHECK(es_index_compile(&ix, t, err, sizeof(err)));

    const char *v[ES_INDEX_VALUES];
    values_clear(v);
    v[V_APP] = "zebra";
    char   out[ES_INDEX_MAX];
    size_t n = es_index_render(&ix, v, out, sizeof(out), nullptr);
    CHECK_U64(n, ES_INDEX_MAX - 1);
    CHECK_U64(out[ES_INDEX_MAX - 2], 'z');
    es_index_free(&ix);
}

static void test_rejects(void)
{
    es_index ix;
    char     err[256];

    const char *BAD[] = {
        "",
        "Logs",
        "logs/k8s",
        "logs k8s",
        "_logs",
        ".logs",
        "logs-%{nope}",
        "logs-%{namespace",
        "logs-%namespace",
        "logs-%{}",
        "a%{pod}b%{pod}c%{pod}d%{pod}e%{pod}f%{pod}g%{pod}h%{pod}i%{pod}",
    };
    for (size_t i = 0; i < _Countof(BAD); i++) {
        err[0] = '\0';
        CHECK(!es_index_compile(&ix, BAD[i], err, sizeof(err)));
        CHECK(err[0] != '\0');
    }
    CHECK(!es_index_compile(&ix, nullptr, err, sizeof(err)));
}

static void test_vocabulary_matches_labels(void)
{
    const char *NAMES[] = { "namespace", "pod",     "container", "node", "stream",
                            "pod_uid",   "app",     "instance",  "component" };
    CHECK_U64(_Countof(NAMES), ES_INDEX_VALUES);
    for (size_t i = 0; i < _Countof(NAMES); i++) {
        CHECK(sink_label_bit_named(NAMES[i]) != 0);

        char tmpl[64];
        snprintf(tmpl, sizeof(tmpl), "logs-%%{%s}", NAMES[i]);
        es_index ix;
        char     err[256] = "";
        CHECK(es_index_compile(&ix, tmpl, err, sizeof(err)));
        es_index_free(&ix);
    }
    CHECK_U64(sink_label_bit_named("containers"), 0);
}

static es_item verdict_of(int status)
{
    return es_item_verdict(status, nullptr, 0);
}

static es_item verdict_with(int status, const char *type)
{
    return es_item_verdict(status, type, strlen(type));
}

static void test_item_verdicts(void)
{
    CHECK_U64(verdict_of(200), ES_ITEM_ACCEPTED);
    CHECK_U64(verdict_of(201), ES_ITEM_ACCEPTED);
    CHECK_U64(verdict_of(299), ES_ITEM_ACCEPTED);
    CHECK_U64(verdict_with(409, "version_conflict_engine_exception"), ES_ITEM_ACCEPTED);
    CHECK_U64(verdict_with(409, "version_conflict_engine_exception_"), ES_ITEM_DROP);
    CHECK_U64(verdict_with(409, "resource_already_exists_exception"), ES_ITEM_DROP);
    CHECK_U64(verdict_of(409), ES_ITEM_DROP);

    CHECK_U64(verdict_of(429), ES_ITEM_RETRY);
    CHECK_U64(verdict_of(502), ES_ITEM_RETRY);
    CHECK_U64(verdict_of(503), ES_ITEM_RETRY);
    CHECK_U64(verdict_of(504), ES_ITEM_RETRY);

    CHECK_U64(verdict_of(401), ES_ITEM_FORBIDDEN);
    CHECK_U64(verdict_of(403), ES_ITEM_FORBIDDEN);

    CHECK_U64(verdict_of(500), ES_ITEM_FAULT);
    CHECK_U64(verdict_with(500, "node_disconnected_exception"), ES_ITEM_FAULT);
    CHECK_U64(verdict_of(501), ES_ITEM_FAULT);
    CHECK_U64(verdict_of(599), ES_ITEM_FAULT);

    CHECK_U64(verdict_of(400), ES_ITEM_DROP);
    CHECK_U64(verdict_of(404), ES_ITEM_DROP);
    CHECK_U64(verdict_of(413), ES_ITEM_DROP);
    CHECK_U64(verdict_of(0), ES_ITEM_DROP);
    CHECK_U64(verdict_of(-1), ES_ITEM_DROP);
    CHECK_U64(verdict_of(99), ES_ITEM_DROP);
    CHECK_U64(verdict_of(600), ES_ITEM_DROP);
}

static bool judged_tries(es_refusals *st, uint64_t now, const char *body, uint32_t n, uint8_t *v,
                         uint8_t *f, es_bulk_result *out, bool *for_privilege)
{
    if (!es_bulk_read(body, strlen(body), n, v, out))
        return false;
    *for_privilege = es_refusals_judge(st, now, v, f, n, out);
    return true;
}

static bool judged(es_refusals *st, uint64_t now, const char *body, uint32_t n, uint8_t *v,
                   es_bulk_result *out, bool *for_privilege)
{
    uint8_t f[16] = { 0 };
    return n <= 16 && judged_tries(st, now, body, n, v, f, out, for_privilege);
}

#define ITEM_OK      "{\"create\":{\"status\":201}}"
#define ITEM_403     "{\"create\":{\"status\":403,\"error\":{\"type\":\"security_exception\"}}}"
#define ITEM_500     "{\"create\":{\"status\":500,\"error\":{\"type\":\"node_disconnected_exception\"}}}"
#define ITEM_429     "{\"create\":{\"status\":429,\"error\":{\"type\":\"es_rejected_execution_exception\"}}}"
#define BULK(items)  "{\"errors\":true,\"items\":[" items "]}"

static void test_forbidden_among_others_is_held_and_then_given_up(void)
{
    es_refusals    st = { 0 };
    uint8_t        v[3];
    es_bulk_result out;
    bool           priv = false;
    uint64_t       t0   = 1000000;

    CHECK(judged(&st, t0, BULK(ITEM_OK "," ITEM_403 "," ITEM_OK), 3, v, &out, &priv));
    CHECK_U64(v[1], ES_ITEM_RETRY);
    CHECK_U64(out.retried, 1);
    CHECK_U64(out.dropped, 0);
    CHECK(priv);

    CHECK(judged(&st, t0 + ES_FORBIDDEN_HOLD_MS - 1000, BULK(ITEM_403), 1, v, &out, &priv));
    CHECK_U64(v[0], ES_ITEM_RETRY);
    CHECK(priv);

    CHECK(judged(&st, t0 + ES_FORBIDDEN_HOLD_MS, BULK(ITEM_403), 1, v, &out, &priv));
    CHECK_U64(v[0], ES_ITEM_DROP);
    CHECK_U64(out.dropped, 1);
    CHECK_U64(out.retried, 0);
    CHECK(!priv);
    CHECK(judged(&st, t0 + ES_FORBIDDEN_HOLD_MS + 5000, BULK(ITEM_OK "," ITEM_403), 2, v, &out,
                 &priv));
    CHECK_U64(v[1], ES_ITEM_DROP);

    CHECK(judged(&st, t0 + ES_FORBIDDEN_HOLD_MS + 600000, BULK(ITEM_OK "," ITEM_429), 2, v, &out,
                 &priv));
    CHECK(judged(&st, t0 + ES_FORBIDDEN_HOLD_MS + 1200000, BULK(ITEM_403), 1, v, &out, &priv));
    CHECK_U64(v[0], ES_ITEM_DROP);

    uint64_t later = t0 + ES_FORBIDDEN_HOLD_MS + 1200000 + ES_FORBIDDEN_FORGET_MS;
    CHECK(judged(&st, later, BULK(ITEM_OK "," ITEM_403), 2, v, &out, &priv));
    CHECK_U64(v[1], ES_ITEM_RETRY);
    CHECK(priv);
}

static void test_forbidden_with_nothing_taken_is_held(void)
{
    es_refusals    st = { 0 };
    uint8_t        v[2];
    es_bulk_result out;
    bool           priv = false;
    uint64_t       t0   = 5000;

    for (uint64_t at = t0; at < t0 + 3 * ES_FORBIDDEN_HOLD_MS; at += 60000) {
        CHECK(judged(&st, at, BULK(ITEM_403 "," ITEM_403), 2, v, &out, &priv));
        CHECK_U64(v[0], ES_ITEM_RETRY);
        CHECK_U64(v[1], ES_ITEM_RETRY);
        CHECK_U64(out.retried, 2);
        CHECK(priv);
    }
    CHECK(judged(&st, t0 + 4 * ES_FORBIDDEN_HOLD_MS, BULK(ITEM_OK "," ITEM_403), 2, v, &out,
                 &priv));
    CHECK_U64(v[1], ES_ITEM_DROP);
}

static void test_a_fault_is_tried_again_a_few_times(void)
{
    es_refusals    st = { 0 };
    uint8_t        v[2];
    uint8_t        f[2] = { 0, 0 };
    es_bulk_result out;
    bool           priv = true;

    for (uint32_t i = 0; i < ES_FAULT_TRIES; i++) {
        f[0] = 0;
        CHECK(judged_tries(&st, 1000 + i, BULK(ITEM_OK "," ITEM_500), 2, v, f, &out, &priv));
        CHECK_U64(v[1], ES_ITEM_RETRY);
        CHECK_U64(out.retried, 1);
        CHECK_U64(out.dropped, 0);
        CHECK(!priv);
    }
    f[0] = 0;
    CHECK(judged_tries(&st, 2000, BULK(ITEM_OK "," ITEM_500), 2, v, f, &out, &priv));
    CHECK_U64(v[1], ES_ITEM_DROP);
    CHECK_U64(out.dropped, 1);
    CHECK_U64(out.retried, 0);
    CHECK_U64(out.first_status, 500);
    CHECK_STR(out.first_type, "node_disconnected_exception");

    for (uint32_t i = 0; i < ES_FAULT_TRIES; i++) {
        CHECK(judged(&st, 4000 + i, BULK(ITEM_500), 1, v, &out, &priv));
        CHECK_U64(v[0], ES_ITEM_RETRY);
    }
}

static void test_a_fault_is_counted_per_document(void)
{
    es_refusals    st = { 0 };
    uint8_t        v[2];
    uint8_t        f[2] = { 0, 0 };
    es_bulk_result out;
    bool           priv = true;

    for (uint32_t i = 0; i < ES_FAULT_TRIES; i++) {
        CHECK(judged_tries(&st, 1000 + i, BULK(ITEM_500), 1, v, f, &out, &priv));
        CHECK_U64(v[0], ES_ITEM_RETRY);
    }
    CHECK(judged_tries(&st, 2000, BULK(ITEM_500 "," ITEM_500), 2, v, f, &out, &priv));
    CHECK_U64(v[0], ES_ITEM_DROP);
    CHECK_U64(v[1], ES_ITEM_RETRY);
    CHECK_U64(out.dropped, 1);
    CHECK_U64(out.retried, 1);
    CHECK_U64(f[1], 1);
}

static void test_held_for_a_privilege_and_for_load(void)
{
    es_refusals    st = { 0 };
    uint8_t        v[3];
    es_bulk_result out;
    bool           priv = true;
    CHECK(judged(&st, 1000, BULK(ITEM_OK "," ITEM_403 "," ITEM_429), 3, v, &out, &priv));
    CHECK_U64(v[1], ES_ITEM_RETRY);
    CHECK_U64(v[2], ES_ITEM_RETRY);
    CHECK_U64(out.retried, 2);
    CHECK(!priv);
}

static void test_bulk_all_accepted(void)
{
    uint8_t        v[8];
    es_bulk_result out;

    const char *ok = "{\"took\":3,\"errors\":false}";
    CHECK(es_bulk_read(ok, strlen(ok), 5, v, &out));
    CHECK_U64(out.accepted, 5);
    CHECK_U64(out.retried, 0);
    CHECK_U64(out.dropped, 0);
    for (int i = 0; i < 5; i++)
        CHECK_U64(v[i], ES_ITEM_ACCEPTED);

    const char *both = "{\"errors\":false,\"items\":[{\"create\":{\"status\":201}}]}";
    CHECK(es_bulk_read(both, strlen(both), 4, v, &out));
    CHECK_U64(out.accepted, 4);

    CHECK(es_bulk_read(ok, strlen(ok), 0, v, &out));
    CHECK_U64(out.accepted, 0);

    const char *created = "{\"errors\":false,\"took\":103,\"items\":["
                          "{\"create\":{\"status\":201}},{\"create\":{\"status\":201}}]}";
    memset(v, 0xee, sizeof(v));
    CHECK(es_bulk_read(created, strlen(created), 2, v, &out));
    CHECK_U64(out.accepted, 2);
    CHECK_U64(v[0], ES_ITEM_ACCEPTED);
    CHECK_U64(v[1], ES_ITEM_ACCEPTED);
    CHECK_U64(v[2], 0xee);
    for (size_t len = 0; len < strlen(created); len++)
        CHECK(!es_bulk_read(created, len, 2, v, &out));

    const char *first = "{\"took\":0,\"errors\":false,\"items\":[{\"create\":{\"status\":201}}]}";
    CHECK(es_bulk_read(first, strlen(first), 1, v, &out));
    CHECK_U64(out.accepted, 1);
}

static void test_bulk_mixed(void)
{
    const char *body =
        "{\"took\":9,\"errors\":true,\"items\":["
        "{\"create\":{\"status\":201}},"
        "{\"create\":{\"status\":429,\"error\":{\"type\":\"es_rejected_execution_exception\"}}},"
        "{\"create\":{\"status\":400,\"error\":{\"type\":\"document_parsing_exception\"}}},"
        "{\"create\":{\"status\":200}}]}";

    uint8_t        v[4];
    es_bulk_result out;
    CHECK(es_bulk_read(body, strlen(body), 4, v, &out));

    CHECK_U64(out.accepted, 2);
    CHECK_U64(out.retried, 1);
    CHECK_U64(out.dropped, 1);
    CHECK_U64(v[0], ES_ITEM_ACCEPTED);
    CHECK_U64(v[1], ES_ITEM_RETRY);
    CHECK_U64(v[2], ES_ITEM_DROP);
    CHECK_U64(v[3], ES_ITEM_ACCEPTED);

    CHECK_U64(out.first_status, 429);
    CHECK_STR(out.first_type, "es_rejected_execution_exception");
}

static void test_bulk_action_name_is_not_read(void)
{
    const char *body = "{\"errors\":true,\"items\":[{\"index\":{\"status\":429}},"
                       "{\"whatever\":{\"status\":201}}]}";
    uint8_t        v[2];
    es_bulk_result out;
    CHECK(es_bulk_read(body, strlen(body), 2, v, &out));
    CHECK_U64(v[0], ES_ITEM_RETRY);
    CHECK_U64(v[1], ES_ITEM_ACCEPTED);
}

static void test_bulk_error_without_a_type(void)
{
    const char *body = "{\"errors\":true,\"items\":[{\"create\":{\"status\":400}}]}";
    uint8_t        v[1];
    es_bulk_result out;
    CHECK(es_bulk_read(body, strlen(body), 1, v, &out));
    CHECK_U64(out.dropped, 1);
    CHECK_U64(out.first_status, 400);
    CHECK_STR(out.first_type, "no type given");

    const char *odd = "{\"errors\":true,\"items\":[{\"create\":{\"status\":400,"
                      "\"error\":{\"type\":123}}}]}";
    CHECK(es_bulk_read(odd, strlen(odd), 1, v, &out));
    CHECK_STR(out.first_type, "no type given");
}

static void test_bulk_refuses_what_it_cannot_match(void)
{
    uint8_t        v[8];
    es_bulk_result out;

    const struct {
        const char *what;
        const char *body;
        uint32_t    expected;
    } BAD[] = {
        { "empty", "", 2 },
        { "not json", "not json at all", 2 },
        { "truncated", "{\"errors\":true,\"items\":[{\"create\":{\"status\":2", 2 },
        { "not an object", "[1,2,3]", 2 },
        { "no items", "{\"errors\":true}", 2 },
        { "items is not an array", "{\"errors\":true,\"items\":{}}", 2 },
        { "too few items", "{\"errors\":true,\"items\":[{\"create\":{\"status\":201}}]}", 2 },
        { "too many items",
          "{\"errors\":true,\"items\":[{\"create\":{\"status\":201}},"
          "{\"create\":{\"status\":201}},{\"create\":{\"status\":201}}]}",
          2 },
        { "item is not an object", "{\"errors\":true,\"items\":[1,2]}", 2 },
        { "item is empty", "{\"errors\":true,\"items\":[{},{}]}", 2 },
        { "action is not an object", "{\"errors\":true,\"items\":[{\"create\":1},{\"create\":2}]}",
          2 },
        { "no status",
          "{\"errors\":true,\"items\":[{\"create\":{\"error\":{}}},{\"create\":{}}]}", 2 },
        { "status is a string",
          "{\"errors\":true,\"items\":[{\"create\":{\"status\":\"201\"}},"
          "{\"create\":{\"status\":\"201\"}}]}",
          2 },
        { "status is not a whole number",
          "{\"errors\":true,\"items\":[{\"create\":{\"status\":2.5}},"
          "{\"create\":{\"status\":2.5}}]}",
          2 },
        { "errors is a string", "{\"errors\":\"false\"}", 2 },
        { "errors is absent", "{\"took\":1}", 2 },
        { "no errors flag", "{\"took\":1,\"items\":[{\"create\":{\"status\":201}}]}", 2 },
        { "bad number", "{\"took\":01,\"errors\":false,\"items\":[{\"create\":{\"status\":201}}]}", 1 },
        { "trailing comma", "{\"errors\":false,\"items\":[{\"create\":{\"status\":201}},]}", 1 },
        { "trailing bytes", "{\"errors\":false,\"items\":[{\"create\":{\"status\":201}}]}!", 1 },
    };

    for (size_t i = 0; i < _Countof(BAD); i++) {
        memset(v, 0xee, sizeof(v));
        if (es_bulk_read(BAD[i].body, strlen(BAD[i].body), BAD[i].expected, v, &out))
            test_failf(__FILE__, __LINE__, "\"%s\" was accepted", BAD[i].what);
        CHECK_U64(out.accepted + out.retried + out.dropped, 0);
    }
}

static void test_bulk_absurd_status(void)
{
    const char *body = "{\"errors\":true,\"items\":[{\"create\":"
                       "{\"status\":99999999999999999}}]}";
    uint8_t        v[1];
    es_bulk_result out;
    CHECK(es_bulk_read(body, strlen(body), 1, v, &out));
    CHECK_U64(v[0], ES_ITEM_DROP);
}

static void test_bulk_verdicts_are_exhaustive(void)
{
    char body[4096];
    int  n = snprintf(body, sizeof(body), "{\"errors\":true,\"items\":[");
    const int STATUS[] = { 201, 429, 400, 200, 503, 204, 404, 502 };
    for (int i = 0; i < 8; i++)
        n += snprintf(body + n, sizeof(body) - (size_t)n, "%s{\"create\":{\"status\":%d}}",
                      i ? "," : "", STATUS[i]);
    snprintf(body + n, sizeof(body) - (size_t)n, "]}");

    uint8_t        v[8];
    es_bulk_result out;
    CHECK(es_bulk_read(body, strlen(body), 8, v, &out));
    CHECK_U64(out.accepted + out.retried + out.dropped, 8);
    CHECK_U64(out.accepted, 3);
    CHECK_U64(out.retried, 3);
    CHECK_U64(out.dropped, 2);
    for (int i = 0; i < 8; i++)
        CHECK(v[i] <= ES_ITEM_DROP);
}

static void test_bulk_borrowed_body(void)
{
    static const char raw[] = "{\"errors\":false}TRAILING GARBAGE";
    uint8_t           v[2];
    es_bulk_result    out;
    CHECK(es_bulk_read(raw, sizeof("{\"errors\":false}") - 1, 2, v, &out));
    CHECK_U64(out.accepted, 2);
}

static void test_metadata_names_are_reserved(void)
{
    CHECK(es_field_reserved("_id"));
    CHECK(es_field_reserved("_index"));
    CHECK(es_field_reserved("_routing"));
    CHECK(es_field_reserved("_source"));
    CHECK(es_field_reserved("message"));
    CHECK(!es_field_reserved("id"));
    CHECK(!es_field_reserved("tenant"));
}

void suite_es(void)
{
    test_run("es/index-constant", test_constant);
    test_run("es/index-placeholders", test_placeholders);
    test_run("es/index-folds-a-hostile-value", test_folds_a_hostile_value);
    test_run("es/index-leading-bytes-are-trimmed", test_leading_bytes_are_trimmed);
    test_run("es/index-length-is-capped", test_length_is_capped);
    test_run("es/index-rejects-a-template-that-leaves-no-room",
             test_rejects_a_template_that_leaves_no_room);
    test_run("es/index-rejects", test_rejects);
    test_run("es/index-vocabulary-matches-labels", test_vocabulary_matches_labels);
    test_run("es/item-verdicts", test_item_verdicts);
    test_run("es/forbidden-among-others-is-held-and-then-given-up",
             test_forbidden_among_others_is_held_and_then_given_up);
    test_run("es/forbidden-with-nothing-taken-is-held", test_forbidden_with_nothing_taken_is_held);
    test_run("es/a-fault-is-tried-again-a-few-times", test_a_fault_is_tried_again_a_few_times);
    test_run("es/a-fault-is-counted-per-document", test_a_fault_is_counted_per_document);
    test_run("es/held-for-a-privilege-and-for-load", test_held_for_a_privilege_and_for_load);
    test_run("es/bulk-all-accepted", test_bulk_all_accepted);
    test_run("es/bulk-mixed", test_bulk_mixed);
    test_run("es/bulk-action-name-is-not-read", test_bulk_action_name_is_not_read);
    test_run("es/bulk-error-without-a-type", test_bulk_error_without_a_type);
    test_run("es/bulk-refuses-what-it-cannot-match", test_bulk_refuses_what_it_cannot_match);
    test_run("es/bulk-absurd-status", test_bulk_absurd_status);
    test_run("es/bulk-verdicts-are-exhaustive", test_bulk_verdicts_are_exhaustive);
    test_run("es/bulk-borrowed-body", test_bulk_borrowed_body);
    test_run("es/metadata-names-are-reserved", test_metadata_names_are_reserved);
}
