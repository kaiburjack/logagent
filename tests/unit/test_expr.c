/* test_expr.c -- the match expression language.
 *
 * Two things are worth most of the cases here. Precedence, because `a && b ||
 * c` grouping the wrong way is a rule that looks right and is not. And
 * three-valued evaluation, because a term about a pod label is undecidable
 * until the cache knows that pod, and collapsing that to true or to false is a
 * silent data bug in one direction or the other.
 */
#include <string.h>

#include "route.h"
#include "suites.h"
#include "test.h"

static arena g_arena;
static char  g_err[192];

static const expr *ex(const char *text)
{
    g_err[0]        = '\0';
    const expr *e = expr_parse(&g_arena, text, strlen(text), g_err, sizeof(g_err));
    /* expr_eval answers MATCH_YES for a null expression -- "no condition
     * holds" -- so a case that parses its text here and checks for MATCH_YES
     * would pass on a parse failure. Say so at the source rather than at
     * twenty call sites. */
    if (!e)
        test_failf(__FILE__, __LINE__, "\"%s\" did not parse: %s", text, g_err);
    return e;
}

/* For the cases that mean to parse something invalid. */
static const expr *ex_raw(const char *text)
{
    g_err[0] = '\0';
    return expr_parse(&g_arena, text, strlen(text), g_err, sizeof(g_err));
}

static void bad(const char *text, const char *hint)
{
    const expr *e = ex_raw(text);
    CHECK(e == nullptr);
    if (e)
        return;
    CHECK(g_err[0] != '\0');
    if (hint && !strstr(g_err, hint))
        test_failf(__FILE__, __LINE__, "error \"%s\" does not mention \"%s\"", g_err, hint);
}

/* ------------------------------------------------------- a fake pod cache -- */

typedef struct {
    const char *label_key;
    const char *label_value;
    bool        known;
} fake_cache;

static bool fake_known(void *ud, const pod_identity *id)
{
    (void)id;
    return ((fake_cache *)ud)->known;
}

static const char *fake_label(void *ud, const pod_identity *id, const char *key)
{
    fake_cache *c = ud;
    (void)id;
    return (c->label_key && strcmp(c->label_key, key) == 0) ? c->label_value : nullptr;
}

static pod_meta meta_for(fake_cache *c)
{
    return (pod_meta){ .known = fake_known, .label = fake_label, .ud = c };
}

static pod_identity ID = {
    .namespace_ = (char *)"prod",
    .pod        = (char *)"api-7d9f",
    .container  = (char *)"app",
};

static log_field FIELDS[] = {
    { .key = "response_code", .key_len = 13, .val = "503", .val_len = 3 },
    { .key = "msg", .key_len = 3, .val = "connection refused", .val_len = 18 },
    { .key = "latency", .key_len = 7, .val = "NaN", .val_len = 3 },
    { .key = "hexcode", .key_len = 7, .val = "0x1F4", .val_len = 5 },
};

static route_input input_at(log_severity sev)
{
    return (route_input){
        .id          = &ID,
        .stream      = LOG_STREAM_STDOUT,
        .severity    = sev,
        .fields      = FIELDS,
        .field_count = 4,
        .msg         = "connection refused",
        .msg_len     = 18,
    };
}

static void yes(const char *text, log_severity sev)
{
    const expr  *e  = ex(text);
    route_input  in = input_at(sev);
    if (!e) {
        test_failf(__FILE__, __LINE__, "\"%s\" did not parse: %s", text, g_err);
        return;
    }
    if (expr_eval(e, &in, nullptr) != MATCH_YES)
        test_failf(__FILE__, __LINE__, "\"%s\" should hold", text);
}

static void no(const char *text, log_severity sev)
{
    const expr  *e  = ex(text);
    route_input  in = input_at(sev);
    if (!e) {
        test_failf(__FILE__, __LINE__, "\"%s\" did not parse: %s", text, g_err);
        return;
    }
    if (expr_eval(e, &in, nullptr) != MATCH_NO)
        test_failf(__FILE__, __LINE__, "\"%s\" should not hold", text);
}

/* ------------------------------------------------------------------------- */

static void test_the_documented_example(void)
{
    /* The shape this whole language was asked for. */
    const char *E = "severity >= info && severity <= warn || response_code = 2*";

    yes(E, LOG_SEV_INFO);
    yes(E, LOG_SEV_WARN);
    no(E, LOG_SEV_DEBUG);  /* below the range, and 503 is not a 2xx */
    no(E, LOG_SEV_ERROR);  /* above it */
}

static void test_precedence(void)
{
    /* && binds tighter than ||, so the example above is (a && b) || c and not
     * a && (b || c). With severity error the left half is false and the right
     * half is false, so the whole thing is false -- which it would not be if
     * the grouping went the other way. */
    no("severity >= info && severity <= warn || response_code = 2*", LOG_SEV_ERROR);
    yes("severity >= info && (severity <= warn || response_code = 5*)", LOG_SEV_ERROR);

    /* ! binds tighter than both. */
    yes("!severity = debug && response_code = 503", LOG_SEV_ERROR);
    no("!(severity = error && response_code = 503)", LOG_SEV_ERROR);
}

static void test_comparisons(void)
{
    /* Ordering on a field is numeric when both sides are numbers, so 503 is
     * above 99 rather than below it as a string compare would have it. */
    yes("response_code >= 500", LOG_SEV_INFO);
    yes("response_code > 99", LOG_SEV_INFO);
    no("response_code < 500", LOG_SEV_INFO);

    /* `=` is a glob, like every other pattern in the configuration. */
    yes("response_code = 5*", LOG_SEV_INFO);
    yes("msg = *refused*", LOG_SEV_INFO);
    no("msg = *accepted*", LOG_SEV_INFO);

    /* Path components, and a presence test. */
    yes("namespace = prod && container = app", LOG_SEV_INFO);
    yes("response_code", LOG_SEV_INFO);
    no("nothing_here", LOG_SEV_INFO);

    /* Absence satisfies a negated test: "not a 2xx" is true of a line that
     * carries no response code at all, which is the reading the fixed
     * conditions already take. */
    yes("nothing_here != 2*", LOG_SEV_INFO);
    no("nothing_here = 2*", LOG_SEV_INFO);

    /* Quoting, for a value the bare form cannot hold. */
    yes("msg = \"connection refused\"", LOG_SEV_INFO);
}

/* Only something spelled like a number compares as one; the rest is text.
 * strtod on its own also takes "nan", "inf" and hex: a NaN compares neither
 * below nor above anything, so it would satisfy every <= and >=, and "0x1F4"
 * would compare as 500, which no JSON number spells. */
static void test_only_numbers_compare_as_numbers(void)
{
    no("latency <= 1000", LOG_SEV_INFO);
    no("latency >= 1000 && latency <= 1000", LOG_SEV_INFO);
    yes("latency = NaN", LOG_SEV_INFO);
    no("response_code >= nan", LOG_SEV_INFO); /* the literal, likewise */
    no("hexcode > 499", LOG_SEV_INFO);        /* as a number it would be 500 */
    yes("hexcode = 0x*", LOG_SEV_INFO);
    yes("response_code > 99", LOG_SEV_INFO);  /* numbers are still numbers */
}

static void test_unknown_propagates(void)
{
    fake_cache cache = { .label_key = "tier", .label_value = "debug", .known = false };
    pod_meta   meta  = meta_for(&cache);
    route_input in   = input_at(LOG_SEV_ERROR);

    /* The cache does not know this pod, so anything about its labels is
     * undecidable -- and stays undecidable through a conjunction whose other
     * half is true. */
    CHECK(expr_eval(ex("label.tier = debug"), &in, &meta) == MATCH_UNKNOWN);
    CHECK(expr_eval(ex("label.tier = debug && severity >= warn"), &in, &meta) == MATCH_UNKNOWN);
    CHECK(expr_eval(ex("label.tier = debug || severity >= warn"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("!label.tier = debug"), &in, &meta) == MATCH_UNKNOWN);

    /* A definite no on the other side settles a conjunction: the label cannot
     * rescue it, so there is nothing to wait for. */
    CHECK(expr_eval(ex("label.tier = debug && severity >= fatal"), &in, &meta) == MATCH_NO);
    /* And a definite no on both sides of a disjunction is a no, not a wait. */
    CHECK(expr_eval(ex("severity = debug || severity = trace"), &in, &meta) == MATCH_NO);
    /* But undecidable beside a no is still undecidable. */
    CHECK(expr_eval(ex("label.tier = debug || severity >= fatal"), &in, &meta) == MATCH_UNKNOWN);

    /* Once the cache knows the pod, "no such label" is a definite no. */
    cache.known = true;
    CHECK(expr_eval(ex("label.tier = debug"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("label.absent = x"), &in, &meta) == MATCH_NO);
    CHECK(expr_eval(ex("label.absent != x"), &in, &meta) == MATCH_YES);
}

/* `owner` names the pod's workload: pod metadata like a label, so unknown
 * until the cache knows the pod, file-scoped, and a pod nothing owns is
 * absent -- which a negated test is true of. */
static const char *g_owner = "Deployment/web";

static const char *fake_owner(void *ud, const pod_identity *id)
{
    (void)ud;
    (void)id;
    return g_owner;
}

/* `namespace_label` names a label of the pod's namespace. Known apart from
 * the pod: a namespace nobody has listed is "not yet", for a pod that is
 * known too. */
static bool        g_ns_known;
static const char *g_ns_team = "payments";

static bool fake_ns_known(void *ud, const pod_identity *id)
{
    (void)ud;
    (void)id;
    return g_ns_known;
}

static const char *fake_ns_label(void *ud, const pod_identity *id, const char *key)
{
    (void)ud;
    (void)id;
    return strcmp(key, "team") == 0 ? g_ns_team : nullptr;
}

static void test_namespace_label(void)
{
    fake_cache  cache = { .label_key = "team", .label_value = "the-pods-own", .known = true };
    pod_meta    meta  = meta_for(&cache);
    route_input in    = input_at(LOG_SEV_ERROR);

    CHECK(expr_needs_meta(ex("namespace_label.team = payments")));
    CHECK(expr_needs_namespaces(ex("namespace_label.team = payments")));
    CHECK(expr_needs_namespaces(ex("severity >= warn && !(namespace_label.team = a)")));
    CHECK(!expr_needs_namespaces(ex("label.team = payments || namespace = prod")));
    CHECK(expr_is_file_scoped(ex("namespace_label.team = payments")));

    /* Nothing here watches namespaces: undecidable, whatever the pod. */
    CHECK(expr_eval(ex("namespace_label.team = payments"), &in, &meta) == MATCH_UNKNOWN);
    CHECK(expr_eval(ex("namespace_label.team"), &in, &meta) == MATCH_UNKNOWN);

    meta.namespace_known = fake_ns_known;
    meta.namespace_label = fake_ns_label;
    g_ns_known           = false;
    CHECK(expr_eval(ex("namespace_label.team = payments"), &in, &meta) == MATCH_UNKNOWN);
    CHECK(expr_eval(ex("namespace_label.team != payments"), &in, &meta) == MATCH_UNKNOWN);

    g_ns_known = true;
    CHECK(expr_eval(ex("namespace_label.team = payments"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("namespace_label.team = pay*"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("namespace_label[team] = payments"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("namespace_label.team"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("namespace_label.team = the-pods-own"), &in, &meta) == MATCH_NO);
    CHECK(expr_eval(ex("label.team = the-pods-own"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("namespace_label.absent"), &in, &meta) == MATCH_NO);
    CHECK(expr_eval(ex("namespace_label.absent != x"), &in, &meta) == MATCH_YES);

    /* A pod the cache does not know has no namespace it can answer for. */
    cache.known = false;
    CHECK(expr_eval(ex("namespace_label.team = payments"), &in, &meta) == MATCH_UNKNOWN);
}

static void test_owner(void)
{
    fake_cache  cache = { .known = false };
    pod_meta    meta  = meta_for(&cache);
    route_input in    = input_at(LOG_SEV_ERROR);
    meta.owner        = fake_owner;

    CHECK(expr_needs_meta(ex("owner = Deployment/web")));
    CHECK(expr_is_file_scoped(ex("owner = Deployment/web || namespace = prod")));
    CHECK(expr_eval(ex("owner = Deployment/web"), &in, &meta) == MATCH_UNKNOWN);

    cache.known = true;
    g_owner     = "Deployment/web";
    CHECK(expr_eval(ex("owner = Deployment/web"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("owner == \"Deployment/web\""), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("owner = */web && severity >= warn"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("owner = StatefulSet/*"), &in, &meta) == MATCH_NO);
    CHECK(expr_eval(ex("owner != Deployment/web"), &in, &meta) == MATCH_NO);
    CHECK(expr_eval(ex("owner"), &in, &meta) == MATCH_YES);

    g_owner = nullptr;
    CHECK(expr_eval(ex("owner = *"), &in, &meta) == MATCH_NO);
    CHECK(expr_eval(ex("owner != Deployment/web"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("owner"), &in, &meta) == MATCH_NO);

    /* Without an owner callback, nothing can be said. */
    meta.owner = nullptr;
    CHECK(expr_eval(ex("owner = Deployment/web"), &in, &meta) == MATCH_UNKNOWN);
    g_owner = "Deployment/web";
}

static void test_scope(void)
{
    /* What a filter may ask: it decides about a whole file before any record
     * exists, so anything per-record is out. */
    CHECK(expr_is_file_scoped(ex("namespace = prod")));
    CHECK(expr_is_file_scoped(ex("label.tier = debug || pod = api-*")));
    CHECK(!expr_is_file_scoped(ex("severity >= warn")));
    CHECK(!expr_is_file_scoped(ex("response_code = 5*")));
    CHECK(!expr_is_file_scoped(ex("stream = stderr")));
    CHECK(!expr_is_file_scoped(ex("namespace = prod && severity >= warn")));

    /* And which ones need the pod cache at all. */
    CHECK(!expr_needs_meta(ex("namespace = prod")));
    CHECK(expr_needs_meta(ex("label.tier = debug")));
    CHECK(expr_needs_meta(ex("annotation.x = y || namespace = prod")));
}

static void test_rejects(void)
{
    bad("", "empty");
    bad("severity >=", "value");
    bad("&& severity = info", "expected a name");
    bad("(severity = info", "\")\"");
    bad("severity = info)", "unexpected");
    bad("severity = notaseverity", "not a severity");
    bad("a & b", "&&");
    bad("a | b", "||");
    bad("msg = \"unterminated", "unterminated");

    /* Always-true tests are refused rather than accepted and then invisible. */
    bad("severity", "always present");
    bad("stream && namespace = prod", "always present");
}

/* A flat a&&a&&a chain builds a left-leaning tree the evaluator recurses to
 * its full height, so the budget on terms is what keeps a 256 KB where:
 * value in a pushed document from becoming a stack overflow. */
static void test_operator_chains_are_bounded(void)
{
    char   text[8192];
    size_t at = (size_t)snprintf(text, sizeof(text), "namespace = a");
    for (int i = 0; i < 300 && at + 20 < sizeof(text); i++)
        at += (size_t)snprintf(text + at, sizeof(text) - at, " && namespace = a");
    CHECK(ex_raw(text) == nullptr);
    CHECK(strstr(g_err, "terms") != nullptr);

    /* A chain a person might actually write still parses. */
    at = (size_t)snprintf(text, sizeof(text), "namespace = a");
    for (int i = 0; i < 40; i++)
        at += (size_t)snprintf(text + at, sizeof(text) - at, " && namespace = a");
    CHECK(ex(text) != nullptr);
}

/* The msg accessor reads the record's message; without a record in hand the
 * answer is "not yet", never a guess. */
static void test_message_accessor(void)
{
    const expr *e = ex("msg = \"*connection refused*\"");
    CHECK(e != nullptr);
    if (!e)
        return;
    route_input hit  = { .msg = "dial tcp: connection refused by peer", .msg_len = 36 };
    route_input miss = { .msg = "ready", .msg_len = 5 };
    route_input none = { 0 };
    CHECK(expr_eval(e, &hit, nullptr) == MATCH_YES);
    CHECK(expr_eval(e, &miss, nullptr) == MATCH_NO);
    CHECK(expr_eval(e, &none, nullptr) == MATCH_UNKNOWN);

    /* "message" spells the same accessor; a bare one is a rule that is true
     * of every record, which is never what was meant. */
    CHECK(ex("message = \"*x*\"") != nullptr);
    bad("msg", "always present");
}

static void test_text_is_kept(void)
{
    const char *T = "severity >= warn || response_code >= 500";
    const expr *e = ex(T);
    CHECK(e != nullptr);
    if (e)
        CHECK_STR(expr_text(e), T);
}

/* Operators and their edges. Each of these has a plausible wrong reading that
 * would make a rule quietly never fire. */
static void test_operator_edges(void)
{
    /* == is = , and both are globs rather than string equality. */
    yes("response_code == 503", LOG_SEV_INFO);
    yes("response_code = 50?", LOG_SEV_INFO);
    yes("msg = connection*", LOG_SEV_INFO);
    no("msg = onnection*", LOG_SEV_INFO);

    /* Ordering falls back to lexicographic when a side is not a number, and
     * the comparison is over the value's own length -- a lifted field is not
     * terminated, so a prefix must not compare equal to the whole. */
    yes("msg > conn", LOG_SEV_INFO);
    no("msg < conn", LOG_SEV_INFO);
    yes("msg >= \"connection refused\"", LOG_SEV_INFO);
    no("msg > \"connection refused\"", LOG_SEV_INFO);

    /* Severity ordering, over the whole scale rather than the spelling. */
    yes("severity > info", LOG_SEV_WARN);
    yes("severity = warn", LOG_SEV_WARN);
    /* A literal is parsed as a severity, not compared as a word, so every
       spelling the parser knows for a level means that level. */
    yes("severity = warning", LOG_SEV_WARN);
    yes("severity = WARN", LOG_SEV_WARN);
    no("severity = warn", LOG_SEV_ERROR);
    yes("level >= error", LOG_SEV_FATAL);
    no("level >= error", LOG_SEV_WARN);
    /* A record whose severity nothing could parse sorts below everything,
     * which is what stops "errors only" quietly collecting plain text. */
    no("severity >= trace", LOG_SEV_UNKNOWN);
    yes("severity < trace", LOG_SEV_UNKNOWN);

    /* Streams. */
    yes("stream = stdout", LOG_SEV_INFO);
    no("stream = stderr", LOG_SEV_INFO);
}

/* Precedence again, in the combinations a person actually writes. */
static void test_precedence_combinations(void)
{
    /* !a && b is (!a) && b. */
    yes("!severity = debug && response_code = 503", LOG_SEV_ERROR);
    no("!severity = error && response_code = 503", LOG_SEV_ERROR);

    /* a || b && c is a || (b && c): the disjunction is the loosest. */
    yes("severity = error || severity = debug && response_code = 999", LOG_SEV_ERROR);
    no("severity = trace || severity = debug && response_code = 999", LOG_SEV_ERROR);

    /* Parentheses override it. */
    no("(severity = error || severity = debug) && response_code = 999", LOG_SEV_ERROR);

    /* Nesting, and a double negation. */
    yes("!!(severity >= warn)", LOG_SEV_ERROR);
    yes("((((severity >= warn))))", LOG_SEV_ERROR);
    yes("!(severity < warn || response_code = 200)", LOG_SEV_ERROR);
}

/* Accessors that name a key, including the forms a Kubernetes label needs. */
static void test_accessor_forms(void)
{
    fake_cache cache = { .label_key = "app.kubernetes.io/name", .label_value = "checkout",
                         .known = true };
    pod_meta   meta  = meta_for(&cache);
    route_input in   = input_at(LOG_SEV_INFO);

    CHECK(expr_eval(ex("label.app.kubernetes.io/name = checkout"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("label[app.kubernetes.io/name] = checkout"), &in, &meta) == MATCH_YES);
    /* The documented spelling, and the one a key with a space needs. */
    CHECK(expr_eval(ex("label[\"app.kubernetes.io/name\"] = checkout"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("label['app.kubernetes.io/name'] = checkout"), &in, &meta) == MATCH_YES);
    fake_cache spaced = { .label_key = "team name", .label_value = "pay ments", .known = true };
    pod_meta   smeta  = meta_for(&spaced);
    CHECK(expr_eval(ex("label[\"team name\"] = \"pay ments\""), &in, &smeta) == MATCH_YES);
    CHECK(expr_eval(ex("label[\"team name\"] = other"), &in, &smeta) == MATCH_NO);
    CHECK(expr_eval(ex("label.app.kubernetes.io/name = search"), &in, &meta) == MATCH_NO);

    /* A bare name is a lifted field, and field.<key> reaches the same thing --
     * which is the only way to get at one called "level", since that spelling
     * is taken by the severity. */
    CHECK(expr_eval(ex("field.response_code = 503"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("response_code = 503"), &in, &meta) == MATCH_YES);

    /* Presence, for a key whose value nobody cares about. */
    CHECK(expr_eval(ex("field.msg"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("label.app.kubernetes.io/name"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("label.absent"), &in, &meta) == MATCH_NO);
}

/* Whitespace and quoting, because an expression comes out of a YAML scalar and
 * people lay them out however they like. */
static void test_lexing_tolerance(void)
{
    yes("severity>=info&&response_code=503", LOG_SEV_INFO);
    yes("  severity   >=   info   ", LOG_SEV_INFO);
    yes("severity >= info\n\t&& response_code = 503", LOG_SEV_INFO);
    yes("msg = 'connection refused'", LOG_SEV_INFO);
    yes("'msg' = \"connection refused\"", LOG_SEV_INFO);
    /* A glob with characters an operator could be mistaken for. */
    yes("msg = *refused", LOG_SEV_INFO);
    yes("msg = conn[a-z]ction*", LOG_SEV_INFO);
}

/* Three-valued logic over the whole truth table, because every one of these
 * has a wrong answer that looks reasonable. */
static void test_three_valued_table(void)
{
    fake_cache cache = { .label_key = "tier", .label_value = "debug", .known = false };
    pod_meta   meta  = meta_for(&cache);
    route_input in   = input_at(LOG_SEV_ERROR);

    const expr *U = ex("label.tier = debug");            /* unknown */
    const expr *T = ex("severity >= warn");              /* true */
    const expr *F = ex("severity >= fatal");             /* false */
    route_input *i = &in;

    CHECK(expr_eval(U, i, &meta) == MATCH_UNKNOWN);
    CHECK(expr_eval(T, i, &meta) == MATCH_YES);
    CHECK(expr_eval(F, i, &meta) == MATCH_NO);

    CHECK(expr_eval(ex("label.tier = debug && severity >= warn"), i, &meta) == MATCH_UNKNOWN);
    CHECK(expr_eval(ex("severity >= warn && label.tier = debug"), i, &meta) == MATCH_UNKNOWN);
    CHECK(expr_eval(ex("label.tier = debug && severity >= fatal"), i, &meta) == MATCH_NO);
    CHECK(expr_eval(ex("severity >= fatal && label.tier = debug"), i, &meta) == MATCH_NO);

    CHECK(expr_eval(ex("label.tier = debug || severity >= warn"), i, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("severity >= warn || label.tier = debug"), i, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("label.tier = debug || severity >= fatal"), i, &meta) == MATCH_UNKNOWN);
    CHECK(expr_eval(ex("severity >= fatal || label.tier = debug"), i, &meta) == MATCH_UNKNOWN);

    CHECK(expr_eval(ex("!label.tier = debug"), i, &meta) == MATCH_UNKNOWN);
    CHECK(expr_eval(ex("label.tier = debug && label.other = x"), i, &meta) == MATCH_UNKNOWN);

    /* With no cache at all -- the state before the first pod list -- every
     * metadata term is undecidable rather than false. */
    CHECK(expr_eval(U, i, nullptr) == MATCH_UNKNOWN);
    CHECK(expr_eval(T, i, nullptr) == MATCH_YES);
}

/* Absence, which the fixed conditions already treat carefully and which the
 * expression has to treat the same way. */
static void test_absence(void)
{
    fake_cache cache = { .label_key = "tier", .label_value = "debug", .known = true };
    pod_meta   meta  = meta_for(&cache);
    route_input in   = input_at(LOG_SEV_INFO);

    /* A field that is not there fails an equality and satisfies an
     * inequality: "not a 2xx" is true of a line that never was a request. */
    CHECK(expr_eval(ex("absent = anything"), &in, &meta) == MATCH_NO);
    CHECK(expr_eval(ex("absent != anything"), &in, &meta) == MATCH_YES);
    CHECK(expr_eval(ex("absent"), &in, &meta) == MATCH_NO);
    /* Ordering against nothing is false either way, rather than sorting as an
     * empty string would. */
    CHECK(expr_eval(ex("absent > 0"), &in, &meta) == MATCH_NO);
    CHECK(expr_eval(ex("absent < 999999"), &in, &meta) == MATCH_NO);

    /* A label the pod does not carry, once the cache can say so. */
    CHECK(expr_eval(ex("label.missing = x"), &in, &meta) == MATCH_NO);
    CHECK(expr_eval(ex("label.missing != x"), &in, &meta) == MATCH_YES);
}

/* More ways to write something that cannot mean anything. */
static void test_more_rejects(void)
{
    bad("(", "expected a name");
    bad(")", "expected a name");
    bad("()", "expected a name");
    bad("a &&", "expected a name");
    bad("a ||", "expected a name");
    bad("a && && b", "expected a name");
    bad("!", "expected a name");
    bad("= b", "expected a name");
    bad("a = = b", "expected a value");
    bad("((a = b)", "\")\"");
    bad("a = b))", "unexpected");
    bad("   ", "empty");
    bad("severity < notaseverity", "not a severity");
    bad("level != nope", "not a severity");

    /* Deep enough to matter: the parser must refuse rather than recurse into
     * the stack. */
    char deep[512];
    size_t at = 0;
    for (int i = 0; i < 200 && at + 2 < sizeof(deep); i++)
        deep[at++] = '(';
    at += (size_t)snprintf(deep + at, sizeof(deep) - at, "a = b");
    bad(deep, "nested");
}

void suite_expr(void)
{
    arena_init(&g_arena, 16 * 1024);
    test_run("expr/the-documented-example", test_the_documented_example);
    test_run("expr/precedence", test_precedence);
    test_run("expr/only-numbers-compare-as-numbers", test_only_numbers_compare_as_numbers);
    test_run("expr/comparisons", test_comparisons);
    test_run("expr/unknown-propagates", test_unknown_propagates);
    test_run("expr/scope", test_scope);
    test_run("expr/owner", test_owner);
    test_run("expr/namespace-label", test_namespace_label);
    test_run("expr/rejects", test_rejects);
    test_run("expr/text-is-kept", test_text_is_kept);
    test_run("expr/operator-edges", test_operator_edges);
    test_run("expr/precedence-combinations", test_precedence_combinations);
    test_run("expr/accessor-forms", test_accessor_forms);
    test_run("expr/lexing-tolerance", test_lexing_tolerance);
    test_run("expr/three-valued-table", test_three_valued_table);
    test_run("expr/absence", test_absence);
    test_run("expr/more-rejects", test_more_rejects);
    test_run("expr/operator-chains-bounded", test_operator_chains_are_bounded);
    test_run("expr/message-accessor", test_message_accessor);
    arena_free(&g_arena);
}
