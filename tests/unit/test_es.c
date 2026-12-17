/* The Elasticsearch index name: a template compiled once and rendered per
 * record. Two callers compile it -- the configuration binder, to find out
 * whether it is usable, and the sink, to use it -- so what is tested here is
 * one thing both of them get.
 *
 * The values it substitutes come from pod labels, which are constrained by
 * Kubernetes and not by Elasticsearch. Most of what follows is about what
 * happens when the two disagree. */
#include <stdio.h>
#include <string.h>

#include "eswire.h"
#include "suites.h"
#include "test.h"

/* The nine slots es_index_render addresses, in SINK_LABEL_* bit order. */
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

    /* Every name in the vocabulary resolves, and each one lands in its own
     * slot -- which is the part a wrong bit-to-slot mapping would break
     * without any of the other cases noticing. */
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

/* A value from a pod label is not an index name and was never chosen to be
 * one: uppercase, dots, slashes and spaces are all legal there and rejected
 * by Elasticsearch. Folding them is what keeps a pod nobody thought about
 * from taking a sink down. */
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

    /* Above ASCII, where "lowercase" has no answer worth relying on. */
    v[V_APP] = "caf\xc3\xa9";
    CHECK(es_index_render(&ix, v, out, sizeof(out), nullptr) > 0);
    CHECK_STR(out, "logs-caf--");

    /* An absent value is a word, not a hole: a pod without an `app` label is
     * ordinary, and dropping its logs over one is not a trade worth making. */
    v[V_APP] = nullptr;
    CHECK(es_index_render(&ix, v, out, sizeof(out), nullptr) > 0);
    CHECK_STR(out, "logs-unknown");
    v[V_APP] = "";
    CHECK(es_index_render(&ix, v, out, sizeof(out), nullptr) > 0);
    CHECK_STR(out, "logs-unknown");

    es_index_free(&ix);
}

/* Elasticsearch refuses a name beginning with '-', '_' or '+', and a template
 * that starts with a placeholder can render one. */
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

    /* Folded to dashes first, then trimmed: nothing is left of the value but
     * the literal still names an index. */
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

    /* And says it was, which a name that fits exactly is not. */
    bool cut = false;
    CHECK_U64(es_index_render(&ix, v, out, sizeof(out), &cut), ES_INDEX_MAX - 1);
    CHECK(cut);
    long_pod[ES_INDEX_MAX - 1 - 5] = '\0'; /* "logs-" and the rest, to the byte */
    CHECK_U64(es_index_render(&ix, v, out, sizeof(out), &cut), ES_INDEX_MAX - 1);
    CHECK(!cut);
    es_index_free(&ix);
}

/* The budget belongs to the whole name, and a literal is never folded to fit.
 * So a template whose own text already fills it has placeholders that cannot
 * contribute a byte: it would validate, and then render one name for every
 * record in the cluster. Refused at compile time, where the operator is still
 * looking at the message. */
static void test_rejects_a_template_that_leaves_no_room(void)
{
    es_index ix;
    char     err[256] = "";

    char t[ES_INDEX_MAX + 32];
    memset(t, 'a', ES_INDEX_MAX - 1);
    memcpy(t + ES_INDEX_MAX - 1, "%{app}", sizeof("%{app}"));
    CHECK(!es_index_compile(&ix, t, err, sizeof(err)));
    CHECK(strstr(err, "shorter than") != nullptr);

    /* One byte shorter is accepted, and the placeholder does get that byte:
     * the check has to draw the line where rendering does, not near it. */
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

/* A literal is the operator's own bytes and is never folded: correcting it
 * would hide the typo rather than report it. */
static void test_rejects(void)
{
    es_index ix;
    char     err[256];

    const char *BAD[] = {
        "",                   /* nothing at all */
        "Logs",               /* uppercase, which Elasticsearch refuses */
        "logs/k8s",           /* a character the server rejects */
        "logs k8s",           /* and another */
        "_logs",              /* may not begin with an underscore */
        ".logs",              /* a hidden index, which nobody meant */
        "logs-%{nope}",       /* not in the vocabulary */
        "logs-%{namespace",   /* never closed */
        "logs-%namespace",    /* a per cent that begins nothing */
        "logs-%{}",           /* names nothing */
        "a%{pod}b%{pod}c%{pod}d%{pod}e%{pod}f%{pod}g%{pod}h%{pod}i%{pod}", /* too many */
    };
    for (size_t i = 0; i < _Countof(BAD); i++) {
        err[0] = '\0';
        CHECK(!es_index_compile(&ix, BAD[i], err, sizeof(err)));
        /* Every refusal says why, because this one is read in a config file. */
        CHECK(err[0] != '\0');
    }
    CHECK(!es_index_compile(&ix, nullptr, err, sizeof(err)));
}

/* The name of every label `labels:` accepts also works in an index template.
 * They are the same closed set by construction -- one table, in config.c --
 * and this is the check that says so out loud. */
static void test_vocabulary_matches_labels(void)
{
    const char *NAMES[] = { "namespace", "pod",     "container", "node", "stream",
                            "pod_uid",   "app",     "instance",  "component" };
    /* Walking the names forward only says every name works; it does not say
     * these are all of them. A label added to config.c's table without a slot
     * here renders as the sentinel and truncates the index name silently. */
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

/* ---------------------------------------------------- the bulk response -- */

/* The status table, every row of it. Getting one of these wrong is not a
 * crash: it is a document quietly binned, or one retried for ever. */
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
    /* Indexed. 200 is an update, 201 a create; both mean it is in. */
    CHECK_U64(verdict_of(200), ES_ITEM_ACCEPTED);
    CHECK_U64(verdict_of(201), ES_ITEM_ACCEPTED);
    CHECK_U64(verdict_of(299), ES_ITEM_ACCEPTED);
    /* Already there, which is the outcome create was asking for -- when
     * that is what the conflict is. A 409 that says anything else, or
     * nothing, is not this document having arrived. */
    CHECK_U64(verdict_with(409, "version_conflict_engine_exception"), ES_ITEM_ACCEPTED);
    CHECK_U64(verdict_with(409, "version_conflict_engine_exception_"), ES_ITEM_DROP);
    CHECK_U64(verdict_with(409, "resource_already_exists_exception"), ES_ITEM_DROP);
    CHECK_U64(verdict_of(409), ES_ITEM_DROP);

    /* Refused for load or movement: true now, not true in a second. */
    CHECK_U64(verdict_of(429), ES_ITEM_RETRY);
    CHECK_U64(verdict_of(502), ES_ITEM_RETRY);
    CHECK_U64(verdict_of(503), ES_ITEM_RETRY);
    CHECK_U64(verdict_of(504), ES_ITEM_RETRY);

    /* Refused for who is asking. Whether that passes is not something one
     * response says. */
    CHECK_U64(verdict_of(401), ES_ITEM_FORBIDDEN);
    CHECK_U64(verdict_of(403), ES_ITEM_FORBIDDEN);

    /* The cluster's own trouble, far more often than the document's. */
    CHECK_U64(verdict_of(500), ES_ITEM_FAULT);
    CHECK_U64(verdict_with(500, "node_disconnected_exception"), ES_ITEM_FAULT);
    CHECK_U64(verdict_of(501), ES_ITEM_FAULT);
    CHECK_U64(verdict_of(599), ES_ITEM_FAULT);

    /* Wrong in a way that will still be wrong. */
    CHECK_U64(verdict_of(400), ES_ITEM_DROP);
    CHECK_U64(verdict_of(404), ES_ITEM_DROP);
    CHECK_U64(verdict_of(413), ES_ITEM_DROP);
    /* And nonsense is not accepted, which is the direction that matters: a
     * status nobody recognises must not release a document. */
    CHECK_U64(verdict_of(0), ES_ITEM_DROP);
    CHECK_U64(verdict_of(-1), ES_ITEM_DROP);
    CHECK_U64(verdict_of(99), ES_ITEM_DROP);
    CHECK_U64(verdict_of(600), ES_ITEM_DROP);
}

/* A response read and its open verdicts settled, as the sink does it: `f`
 * is each document's faults before it, brought up to date. */
static bool judged_tries(es_refusals *st, uint64_t now, const char *body, uint32_t n, uint8_t *v,
                         uint8_t *f, es_bulk_result *out, bool *for_privilege)
{
    if (!es_bulk_read(body, strlen(body), n, v, out))
        return false;
    *for_privilege = es_refusals_judge(st, now, v, f, n, out);
    return true;
}

/* The same for documents sent for the first time. */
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

/* A document refused for a privilege, with others taken beside it, is held
 * for as long as a role may be on its way and then given up: one namespace
 * whose index the role does not cover must not be what every other
 * namespace on the node waits behind for ever. Until then it does not keep
 * them waiting either -- that is what the answer says. */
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

    /* Sent again alone, refused again: still held, a second short of the
     * limit. */
    CHECK(judged(&st, t0 + ES_FORBIDDEN_HOLD_MS - 1000, BULK(ITEM_403), 1, v, &out, &priv));
    CHECK_U64(v[0], ES_ITEM_RETRY);
    CHECK(priv);

    /* And at the limit, given up -- it, and whatever is refused the same
     * way from here on, at once. */
    CHECK(judged(&st, t0 + ES_FORBIDDEN_HOLD_MS, BULK(ITEM_403), 1, v, &out, &priv));
    CHECK_U64(v[0], ES_ITEM_DROP);
    CHECK_U64(out.dropped, 1);
    CHECK_U64(out.retried, 0);
    CHECK(!priv);
    CHECK(judged(&st, t0 + ES_FORBIDDEN_HOLD_MS + 5000, BULK(ITEM_OK "," ITEM_403), 2, v, &out,
                 &priv));
    CHECK_U64(v[1], ES_ITEM_DROP);

    /* Responses that refuse nothing do not start the count again: a pod
     * that logs every ten minutes would otherwise be five minutes of
     * holding, every ten. */
    CHECK(judged(&st, t0 + ES_FORBIDDEN_HOLD_MS + 600000, BULK(ITEM_OK "," ITEM_429), 2, v, &out,
                 &priv));
    CHECK(judged(&st, t0 + ES_FORBIDDEN_HOLD_MS + 1200000, BULK(ITEM_403), 1, v, &out, &priv));
    CHECK_U64(v[0], ES_ITEM_DROP);

    /* An hour without one, and the next is a new matter: held. */
    uint64_t later = t0 + ES_FORBIDDEN_HOLD_MS + 1200000 + ES_FORBIDDEN_FORGET_MS;
    CHECK(judged(&st, later, BULK(ITEM_OK "," ITEM_403), 2, v, &out, &priv));
    CHECK_U64(v[1], ES_ITEM_RETRY);
    CHECK(priv);
}

/* With nothing taken at all it is the credential and not an index: every
 * document is held for as long as it takes, as it is when the whole request
 * is refused. Losing a node's logs because a role was edited while the
 * agent ran is the worse of the two failures. */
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
    /* The first document taken is what says the credential works; the
     * limit has long passed, so the one still refused goes. */
    CHECK(judged(&st, t0 + 4 * ES_FORBIDDEN_HOLD_MS, BULK(ITEM_OK "," ITEM_403), 2, v, &out,
                 &priv));
    CHECK_U64(v[1], ES_ITEM_DROP);
}

/* A document refused with a fault is sent again a few times -- a node that
 * left with the request in its hands -- and not for ever, because it may be
 * the document: one that breaks an ingest pipeline must not hold the sink. */
static void test_a_fault_is_tried_again_a_few_times(void)
{
    es_refusals    st = { 0 };
    uint8_t        v[2];
    uint8_t        f[2] = { 0, 0 };
    es_bulk_result out;
    bool           priv = true;

    for (uint32_t i = 0; i < ES_FAULT_TRIES; i++) {
        f[0] = 0; /* each time a document taken, and the one held beside it */
        CHECK(judged_tries(&st, 1000 + i, BULK(ITEM_OK "," ITEM_500), 2, v, f, &out, &priv));
        CHECK_U64(v[1], ES_ITEM_RETRY);
        CHECK_U64(out.retried, 1);
        CHECK_U64(out.dropped, 0);
        CHECK(!priv); /* held, but not for a privilege */
    }
    f[0] = 0;
    CHECK(judged_tries(&st, 2000, BULK(ITEM_OK "," ITEM_500), 2, v, f, &out, &priv));
    CHECK_U64(v[1], ES_ITEM_DROP);
    CHECK_U64(out.dropped, 1);
    CHECK_U64(out.retried, 0);
    CHECK_U64(out.first_status, 500);
    CHECK_STR(out.first_type, "node_disconnected_exception");

    /* A document sent for the first time is on its first try. */
    for (uint32_t i = 0; i < ES_FAULT_TRIES; i++) {
        CHECK(judged(&st, 4000 + i, BULK(ITEM_500), 1, v, &out, &priv));
        CHECK_U64(v[0], ES_ITEM_RETRY);
    }
}

/* The tries are each document's own. One that faults for the first time in a
 * response where another faults for its sixth is sent again: a node that
 * answers with faults for longer than five responses, or a poison document
 * at the head of the batch, does not take every document that meets it with
 * it. */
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

/* What is held for a privilege need not keep other documents waiting; what
 * is held because the server asked for less must. Both at once is the
 * second. */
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

/* "errors": false is answered without reading the items, which is the common
 * case on every busy node in the cluster. */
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

    /* Even with an items array present, false is false and the array is not
     * consulted -- so its length cannot matter. */
    const char *both = "{\"errors\":false,\"items\":[{\"create\":{\"status\":201}}]}";
    CHECK(es_bulk_read(both, strlen(both), 4, v, &out));
    CHECK_U64(out.accepted, 4);

    /* Nothing sent, nothing to say. */
    CHECK(es_bulk_read(ok, strlen(ok), 0, v, &out));
    CHECK_U64(out.accepted, 0);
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

    /* The first thing that went wrong, and only the first: a line per
     * document is not a log. */
    CHECK_U64(out.first_status, 429);
    CHECK_STR(out.first_type, "es_rejected_execution_exception");
}

/* The action's name is ours to choose and a proxy may rewrite it. The position
 * is what the API guarantees, so that is what is read. */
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

/* An error with no type still has a status, and the log has to say something.
 */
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

/* Everything that means "this response cannot be lined up with what was sent".
 * All of it has to come back false with nothing counted, because a verdict
 * that might belong to another document is worse than no verdict at all. */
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
        /* errors is present but not a boolean: it says nothing, so the items
         * decide -- and here there are none to decide with. */
        { "errors is a string", "{\"errors\":\"false\"}", 2 },
        { "errors is absent", "{\"took\":1}", 2 },
    };

    for (size_t i = 0; i < _Countof(BAD); i++) {
        memset(v, 0xee, sizeof(v));
        if (es_bulk_read(BAD[i].body, strlen(BAD[i].body), BAD[i].expected, v, &out))
            test_failf(__FILE__, __LINE__, "\"%s\" was accepted", BAD[i].what);
        /* And nothing is left counted, so a caller that ignores the return
         * value still cannot settle anything on the strength of it. */
        CHECK_U64(out.accepted + out.retried + out.dropped, 0);
    }
}

/* A status far outside anything HTTP has is still not an acceptance. */
static void test_bulk_absurd_status(void)
{
    const char *body = "{\"errors\":true,\"items\":[{\"create\":"
                       "{\"status\":99999999999999999}}]}";
    uint8_t        v[1];
    es_bulk_result out;
    CHECK(es_bulk_read(body, strlen(body), 1, v, &out));
    CHECK_U64(v[0], ES_ITEM_DROP);
}

/* Every document gets exactly one verdict, and they add up. This is the
 * invariant the sink's release depends on: a document counted twice is a
 * record released twice. */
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
    CHECK_U64(out.accepted, 3); /* 201, 200, 204 */
    CHECK_U64(out.retried, 3);  /* 429, 503, 502 */
    CHECK_U64(out.dropped, 2);  /* 400, 404 */
    for (int i = 0; i < 8; i++)
        CHECK(v[i] <= ES_ITEM_DROP);
}

/* A body that is not NUL-terminated, which is what an http response is. */
static void test_bulk_borrowed_body(void)
{
    static const char raw[] = "{\"errors\":false}TRAILING GARBAGE";
    uint8_t           v[2];
    es_bulk_result    out;
    CHECK(es_bulk_read(raw, sizeof("{\"errors\":false}") - 1, 2, v, &out));
    CHECK_U64(out.accepted, 2);
}

/* Every name Elasticsearch keeps for itself begins with an underscore: a
 * document carrying one as a field is refused whole, so a promoted field
 * may not take such a name. */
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
