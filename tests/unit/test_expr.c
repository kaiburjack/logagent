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
    g_err[0] = '\0';
    return expr_parse(&g_arena, text, strlen(text), g_err, sizeof(g_err));
}

static void bad(const char *text, const char *hint)
{
    const expr *e = ex(text);
    CHECK(e == NULL);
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
    return (c->label_key && strcmp(c->label_key, key) == 0) ? c->label_value : NULL;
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
};

static route_input input_at(log_severity sev)
{
    return (route_input){
        .id          = &ID,
        .stream      = LOG_STREAM_STDOUT,
        .severity    = sev,
        .fields      = FIELDS,
        .field_count = 2,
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
    if (expr_eval(e, &in, NULL) != MATCH_YES)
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
    if (expr_eval(e, &in, NULL) != MATCH_NO)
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

static void test_text_is_kept(void)
{
    const char *T = "severity >= warn || response_code >= 500";
    const expr *e = ex(T);
    CHECK(e != NULL);
    if (e)
        CHECK_STR(expr_text(e), T);
}

void suite_expr(void)
{
    arena_init(&g_arena, 16 * 1024);
    test_run("expr/the-documented-example", test_the_documented_example);
    test_run("expr/precedence", test_precedence);
    test_run("expr/comparisons", test_comparisons);
    test_run("expr/unknown-propagates", test_unknown_propagates);
    test_run("expr/scope", test_scope);
    test_run("expr/rejects", test_rejects);
    test_run("expr/text-is-kept", test_text_is_kept);
    arena_free(&g_arena);
}
