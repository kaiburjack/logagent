/* test_edit.c -- the edit rules, and the program a file's are made into.
 *
 * Two things are held here. What the rules do to a record's fields, case by
 * case: the order the fields are left in, what a rename does to the field
 * that had the name, what is a change and what is not. And that the program
 * made for a file (edit_program, cond.c) gives the answer the rules give
 * applied as they are written (edit_apply): for the cases written out, and
 * for tables, pods and records made at random -- a program reorders tests,
 * merges them, answers for the pod ahead of time and leaves rules out, and
 * each of those is right only if no record can tell.
 */
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "edit.h"
#include "suites.h"
#include "test.h"

/* ------------------------------------------------------- a fake pod cache -- */

typedef struct {
    bool        known;
    const char *tier;  /* the pod's label "tier", or nullptr */
    const char *owner;
    bool        ns_known;
    const char *team;  /* the namespace's label "team", or nullptr */
    uint32_t    asked; /* how many times a label was asked for */
} fake_pods;

static bool fake_known(void *ud, const pod_identity *id)
{
    (void)id;
    return ((fake_pods *)ud)->known;
}

static const char *fake_label(void *ud, const pod_identity *id, const char *key)
{
    fake_pods *c = ud;
    (void)id;
    c->asked++;
    return strcmp(key, "tier") == 0 ? c->tier : nullptr;
}

static const char *fake_annotation(void *ud, const pod_identity *id, const char *key)
{
    (void)ud;
    (void)id;
    (void)key;
    return nullptr;
}

static const char *fake_owner(void *ud, const pod_identity *id)
{
    (void)id;
    return ((fake_pods *)ud)->owner;
}

static bool fake_ns_known(void *ud, const pod_identity *id)
{
    (void)id;
    return ((fake_pods *)ud)->ns_known;
}

static const char *fake_ns_label(void *ud, const pod_identity *id, const char *key)
{
    (void)id;
    return strcmp(key, "team") == 0 ? ((fake_pods *)ud)->team : nullptr;
}

static pod_meta meta_of(fake_pods *c)
{
    return (pod_meta){
        .known           = fake_known,
        .label           = fake_label,
        .annotation      = fake_annotation,
        .owner           = fake_owner,
        .namespace_known = fake_ns_known,
        .namespace_label = fake_ns_label,
        .ud              = c,
    };
}

static pod_identity ID = {
    .namespace_ = (char *)"payments",
    .pod        = (char *)"api-7d9f",
    .pod_uid    = (char *)"uid-1",
    .container  = (char *)"api",
};

/* ------------------------------------------------------------- a fixture -- */

static config   *g_cfg;
static char      g_err[512];
static edit_work        g_work;
static const cond_insn *g_prog;
static uint16_t         g_steps;
static uint16_t         g_trial; /* what edit_run keeps of a file's records */
static const cond_insn  NOTHING = { .op = EDIT_END };

/* The i-th step of the program made last, and how many there are before
 * its end. */
#define STEP(i) (g_prog[1 + (i)])

static uint16_t steps_run(void)
{
    uint16_t n = 0;
    if (g_steps > 1)
        while (STEP(n).op != EDIT_END)
            n++;
    return n;
}

/* The configuration whose edit section is `edit`, which is a document of
 * its own: a list under "edit:". */
static bool load(const char *edit)
{
    static char text[1 << 17];
    snprintf(text, sizeof(text),
             "enrich:\n  kubernetes:\n    enabled: true\n    namespaces: true\n%s", edit);
    if (g_cfg)
        config_free(g_cfg);
    g_err[0] = '\0';
    g_cfg    = config_parse(text, strlen(text), g_err, sizeof(g_err));
    return g_cfg != nullptr;
}

static void must_load(const char *edit)
{
    if (!load(edit))
        test_failf(__FILE__, __LINE__, "did not load: %s\n%s", g_err, edit);
}

static void refused(const char *edit, const char *hint)
{
    CHECK(!load(edit));
    if (g_cfg)
        return;
    if (!strstr(g_err, hint))
        test_failf(__FILE__, __LINE__, "error \"%s\" does not mention \"%s\"", g_err, hint);
}

/* The program of the file of pod ID, as `pods` has that pod. */
static void program(fake_pods *pods)
{
    pod_meta m = meta_of(pods);
    /* A configuration that did not load has said so: an empty program, for
     * the checks that follow to fail on and not fall over. */
    g_prog  = &NOTHING;
    g_steps = 1;
    if (!g_cfg)
        return;
    g_steps = edit_program(&g_cfg->edit, &ID, &m, &g_work);
    CHECK(g_steps > 0);
    if (g_steps)
        g_prog = g_work.prog;
    else
        g_steps = 1;
}

typedef struct {
    log_field    f[PARSE_MAX_FIELDS];
    uint32_t     n;
    log_stream   stream;
    log_severity sev;
    const char  *msg;
    bool         plain;
    uint32_t     changes;
} rec;

static void put(rec *r, const char *key, const char *val)
{
    r->f[r->n++] = (log_field){ key, (uint32_t)strlen(key), val, (uint32_t)strlen(val) };
}

static rec saying(const char *msg)
{
    return (rec){ .stream = LOG_STREAM_STDOUT, .sev = LOG_SEV_INFO, .msg = msg, .plain = true };
}

static route_input input_of(rec *r)
{
    return (route_input){
        .id          = &ID,
        .stream      = r->stream,
        .severity    = r->sev,
        .fields      = r->f,
        .field_count = r->n,
        .msg         = r->msg,
        .msg_len     = strlen(r->msg),
    };
}

/* The record through the program made last. */
static void run(rec *r)
{
    route_input in = input_of(r);
    r->changes =
        g_steps > 1 ? edit_run(g_prog, &in, r->f, PARSE_MAX_FIELDS, &r->plain, &g_trial) : 0;
    r->n           = in.field_count;
}

/* And through the rules as they are written. */
static void apply(rec *r, fake_pods *pods)
{
    pod_meta    m  = meta_of(pods);
    route_input in = input_of(r);
    if (!g_cfg)
        return;
    r->changes = edit_apply(&g_cfg->edit, &m, &in, r->f, PARSE_MAX_FIELDS, &r->plain);
    r->n       = in.field_count;
}

/* The fields as "key=value key=value", in the order they are in. */
static const char *shown(const rec *r)
{
    static char out[4096];
    size_t      at = 0;
    out[0]         = '\0';
    for (uint32_t i = 0; i < r->n && at + 1 < sizeof(out); i++)
        at += (size_t)snprintf(out + at, sizeof(out) - at, "%s%.*s=%.*s", i ? " " : "",
                               (int)r->f[i].key_len, r->f[i].key, (int)r->f[i].val_len,
                               r->f[i].val);
    return out;
}

static unsigned tests_run(void)
{
    unsigned t = 0;
    for (uint16_t i = 0, n = steps_run(); i < n; i++)
        t += STEP(i).op < COND_ACTS;
    return t;
}

/* ------------------------------------------------------- what the rules do -- */

static fake_pods KNOWN = { .known = true, .tier = "prod", .owner = "Deployment/api",
                           .ns_known = true, .team = "a" };

static void test_remove_rename_set(void)
{
    must_load("edit:\n"
              "  - remove: [trace, \"debug_*\"]\n"
              "    rename: { lvl: level }\n"
              "    set: { team: payments }\n");
    program(&KNOWN);

    rec r = saying("m");
    put(&r, "a", "1");
    put(&r, "trace", "t");
    put(&r, "debug_x", "x");
    put(&r, "lvl", "warn");
    put(&r, "debug_y", "y");
    put(&r, "z", "9");
    run(&r);
    /* The fields that are left keep their order, a renamed one its place,
     * and one that was not there is put at the end. */
    CHECK_STR(shown(&r), "a=1 level=warn z=9 team=payments");
    CHECK_U64(r.changes, 5);
    CHECK(r.plain);

    /* Nothing of it is in the record: only the set is a change. */
    rec none = saying("m");
    put(&none, "a", "1");
    run(&none);
    CHECK_STR(shown(&none), "a=1 team=payments");
    CHECK_U64(none.changes, 1);

    /* And a record of no fields at all gets the one. */
    rec empty = saying("m");
    run(&empty);
    CHECK_STR(shown(&empty), "team=payments");
}

/* No two fields of a record have one key. */
static void test_one_field_a_key(void)
{
    must_load("edit:\n"
              "  - rename: { lvl: level }\n"
              "    set: { env: live }\n");
    program(&KNOWN);

    rec r = saying("m");
    put(&r, "level", "info");
    put(&r, "env", "dev");
    put(&r, "lvl", "warn");
    run(&r);
    /* The renamed field is the one under the name; the one that had it is
     * gone. A field that is set keeps its place and has the value. */
    CHECK_STR(shown(&r), "env=live level=warn");
    CHECK_U64(r.changes, 2);
}

/* Within a rule: removed, then renamed, then set, whatever order the three
 * are written in; between rules, the order of the rules. */
static void test_order(void)
{
    must_load("edit:\n"
              "  - set: { a: s }\n"
              "    rename: { b: a }\n"
              "    remove: [a]\n");
    program(&KNOWN);
    rec r = saying("m");
    put(&r, "a", "1");
    put(&r, "b", "2");
    run(&r);
    /* a removed, b renamed to a, a set. */
    CHECK_STR(shown(&r), "a=s");

    must_load("edit:\n"
              "  - set: { a: s }\n"
              "  - rename: { a: c }\n"
              "  - remove: [c]\n");
    program(&KNOWN);
    rec q = saying("m");
    put(&q, "x", "1");
    run(&q);
    CHECK_STR(shown(&q), "x=1");
    CHECK_U64(q.changes, 3);

    /* Renames in the order they are written: a chain is followed. */
    must_load("edit:\n  - rename: { a: b, b: c }\n");
    program(&KNOWN);
    rec c = saying("m");
    put(&c, "a", "1");
    put(&c, "b", "2");
    run(&c);
    CHECK_STR(shown(&c), "c=1");
}

/* A rule sees the record as the rules before it left it. */
static void test_a_rule_sees_the_rules_before_it(void)
{
    must_load("edit:\n"
              "  - remove: [code]\n"
              "  - match: { field: code }\n"
              "    set: { had_code: \"yes\" }\n"
              "  - match: { where: \"!code\" }\n"
              "    set: { no_code: \"yes\" }\n"
              "  - set: { tier: gold }\n"
              "  - match: { field: \"tier=gold\" }\n"
              "    rename: { tier: plan }\n"
              "  - match: { where: \"plan = g*\" }\n"
              "    remove: [\"no_*\"]\n");
    program(&KNOWN);
    rec r = saying("m");
    put(&r, "code", "500");
    run(&r);
    CHECK_STR(shown(&r), "plan=gold");

    rec a = saying("m");
    put(&a, "code", "500");
    apply(&a, &KNOWN);
    CHECK_STR(shown(&a), "plan=gold");
}

static void test_names_that_are_not_plain(void)
{
    must_load("edit:\n  - rename: { a: b }\n    set: { c: \"1\" }\n");
    program(&KNOWN);
    rec r = saying("m");
    put(&r, "a", "1");
    run(&r);
    CHECK(r.plain);

    must_load("edit:\n  - rename: { a: \"Not Plain\" }\n");
    program(&KNOWN);
    rec q = saying("m");
    put(&q, "a", "1");
    run(&q);
    CHECK(!q.plain);
    /* A rename that finds nothing gives no field a name. */
    rec none = saying("m");
    put(&none, "b", "1");
    run(&none);
    CHECK(none.plain);

    must_load("edit:\n  - set: { \"http.status\": \"200\" }\n");
    program(&KNOWN);
    rec s = saying("m");
    run(&s);
    CHECK(!s.plain);
    /* Set where the field is: no name is given, the value is. */
    rec had = saying("m");
    put(&had, "http.status", "500");
    run(&had);
    CHECK(had.plain);
    CHECK_STR(shown(&had), "http.status=200");

    /* And a record that was not plain is not made so. */
    must_load("edit:\n  - remove: [\"Not Plain\"]\n");
    program(&KNOWN);
    rec was   = saying("m");
    was.plain = false;
    put(&was, "Not Plain", "1");
    run(&was);
    CHECK(!was.plain);
}

/* A removal is a name, or a pattern over names; a name with a star in it is
 * written with the star escaped. */
static void test_removal_patterns(void)
{
    must_load("edit:\n  - remove: [\"a\\\\*\", \"x_?\", \"[k-m]*\"]\n");
    program(&KNOWN);
    rec r = saying("m");
    put(&r, "a*", "1");
    put(&r, "ab", "2");
    put(&r, "x_1", "3");
    put(&r, "x_10", "4");
    put(&r, "kind", "5");
    put(&r, "name", "6");
    run(&r);
    CHECK_STR(shown(&r), "ab=2 x_10=4 name=6");
    CHECK_U64(r.changes, 3);

    must_load("edit:\n  - remove: [\"*\"]\n  - set: { only: this }\n");
    program(&KNOWN);
    rec all = saying("m");
    put(&all, "a", "1");
    put(&all, "b", "2");
    run(&all);
    CHECK_STR(shown(&all), "only=this");
}

/* A record holds so many fields: one set into a full record that has had a
 * field taken out finds the room, and one into a record with none is left
 * as it is. */
static void test_a_full_record(void)
{
    must_load("edit:\n  - remove: [k3]\n    set: { extra: e }\n");
    program(&KNOWN);

    static char keys[8][4];
    rec         r = saying("m");
    for (unsigned i = 0; i < 8; i++) {
        snprintf(keys[i], sizeof(keys[i]), "k%u", i);
        put(&r, keys[i], "v");
    }
    route_input in      = input_of(&r);
    bool        plain   = true;
    uint32_t    changes = edit_run(g_prog, &in, r.f, 8, &plain, &g_trial);
    r.n                 = in.field_count;
    CHECK_U64(changes, 2);
    CHECK_STR(shown(&r), "k0=v k1=v k2=v k4=v k5=v k6=v k7=v extra=e");

    must_load("edit:\n  - set: { extra: e }\n");
    program(&KNOWN);
    rec full = saying("m");
    for (unsigned i = 0; i < 8; i++)
        put(&full, keys[i], "v");
    in      = input_of(&full);
    changes = edit_run(g_prog, &in, full.f, 8, &plain, &g_trial);
    CHECK_U64(changes, 0);
    CHECK_U64(in.field_count, 8);
}

/* --------------------------------------------------- what is in a program -- */

/* A rule the file's pod cannot meet is not in the file's program. */
static void test_rules_of_other_pods_are_left_out(void)
{
    must_load("edit:\n"
              "  - match: { namespace: web }\n"
              "    remove: [a]\n"
              "  - match: { container: proxy, field: a }\n"
              "    remove: [a]\n"
              "  - match: { label: \"tier=debug\" }\n"
              "    remove: [a]\n"
              "  - match: { where: \"namespace = web || container != api\" }\n"
              "    remove: [a]\n"
              "  - match: { where: \"namespace = web && a = 1\" }\n"
              "    remove: [a]\n");
    program(&KNOWN);
    /* The end, and nothing before it. */
    CHECK_U64(g_steps, 1);
    CHECK(g_prog[0].op == EDIT_END);
}

/* A rule every record of the file meets has no test left. */
static void test_rules_the_pod_settles_have_no_test(void)
{
    must_load("edit:\n"
              "  - match: { namespace: \"pay*\", label: \"tier=prod\", owner: \"Deployment/*\" }\n"
              "    remove: [a]\n"
              "  - match: { where: \"namespace = web || label.tier != debug\" }\n"
              "    remove: [b]\n"
              "  - match: { namespace_label: team, where: \"!(container = proxy) && (namespace = web || severity >= trace || severity < trace)\" }\n"
              "    remove: [c]\n");
    program(&KNOWN);
    /* Nor a step: what every record loses is left out as its fields are
     * read. */
    CHECK_U64(steps_run(), 0);
    CHECK(g_prog[0].op == EDIT_HEAD);
    CHECK_U64(edit_head_of(g_prog).keys, 3);
    rec r = saying("m");
    put(&r, "a", "1");
    put(&r, "keep", "k");
    put(&r, "c", "3");
    put(&r, "b", "2");
    run(&r);
    CHECK_STR(shown(&r), "keep=k");
    CHECK_U64(r.changes, 3);
}

/* What is left is what a record can decide: here one test of two that were
 * written, the other being the pod's. */
static void test_only_what_a_record_decides_is_tested(void)
{
    must_load("edit:\n"
              "  - match: { where: \"(namespace = web && code = 404) || "
              "(label.tier = prod && code >= 500)\" }\n"
              "    set: { bad: \"1\" }\n");
    program(&KNOWN);
    CHECK_U64(steps_run(), 2);
    CHECK(STEP(0).op == COND_FIELD_ORDER);
    CHECK(STEP(1).op == EDIT_SET);

    rec hit = saying("m");
    put(&hit, "code", "503");
    run(&hit);
    CHECK_STR(shown(&hit), "code=503 bad=1");
    rec miss = saying("m");
    put(&miss, "code", "404");
    run(&miss);
    CHECK_STR(shown(&miss), "code=404");
}

/* The tests of stream and severity are one test however many were written,
 * and it runs first; the message is read last. */
static void test_tests_are_merged_and_ordered(void)
{
    must_load("edit:\n"
              "  - match: { message: \"*timeout*\", field: \"code=5*\", stream: stderr, "
              "min_severity: info, where: \"severity <= error && code\" }\n"
              "    set: { slow: \"1\" }\n");
    program(&KNOWN);
    /* "code" and "code=5*" are one test: the second asks what the first
     * does. */
    CHECK_U64(tests_run(), 3);
    CHECK(STEP(0).op == COND_BITS);
    CHECK(STEP(1).op == COND_FIELD_BEGINS);
    CHECK(STEP(2).op == COND_MSG_GLOB);
    /* stderr, info to error: bits 8+3 .. 8+6. */
    CHECK_U64(STEP(0).n, 0x7800);

    rec r    = saying("upstream timeout");
    r.stream = LOG_STREAM_STDERR;
    r.sev    = LOG_SEV_WARN;
    put(&r, "code", "504");
    run(&r);
    CHECK_STR(shown(&r), "code=504 slow=1");
    r        = saying("upstream timeout");
    r.stream = LOG_STREAM_STDERR;
    r.sev    = LOG_SEV_FATAL;
    put(&r, "code", "504");
    run(&r);
    CHECK_STR(shown(&r), "code=504");

    /* Severities that leave nothing, and ones that leave everything. */
    must_load("edit:\n"
              "  - match: { min_severity: error, where: \"severity < warn\" }\n"
              "    set: { never: \"1\" }\n"
              "  - match: { where: \"severity >= info || severity < info\" }\n"
              "    set: { always: \"1\" }\n"
              "  - match: { where: \"code = 1 && (severity >= info || severity < info || msg = x)\" }\n"
              "    set: { one: \"1\" }\n"
              "  - match: { where: \"code = 1 || (severity >= error && severity < warn && msg = x)\" }\n"
              "    set: { two: \"1\" }\n");
    program(&KNOWN);
    /* And "code = 1" is asked once for the two rules that ask it. */
    CHECK_U64(tests_run(), 1);
    CHECK(STEP(0).op == EDIT_SET);
    CHECK(STEP(1).op == COND_FIELD_IS);
    CHECK(STEP(2).op == EDIT_SET && STEP(3).op == EDIT_SET);
    rec one = saying("m");
    put(&one, "code", "1");
    run(&one);
    CHECK_STR(shown(&one), "code=1 always=1 one=1 two=1");
    rec other = saying("m");
    put(&other, "code", "2");
    run(&other);
    CHECK_STR(shown(&other), "code=2 always=1");
}

/* A pattern that every value matches asks whether there is a value. */
static void test_a_star_is_presence(void)
{
    must_load("edit:\n"
              "  - match: { field: \"a=*\", message: \"*\", where: \"b != * || msg = **\" }\n"
              "    set: { x: \"1\" }\n");
    program(&KNOWN);
    /* The message tests are true of every record: only the field is asked. */
    CHECK_U64(tests_run(), 1);
    CHECK(STEP(0).op == COND_FIELD_HAS);
}

/* A rule about a label does not apply to a pod the cache does not know, and
 * is not a rule that is unmet either: its opposite does not apply. Once the
 * pod is known, the program made then has it. */
static void test_a_pod_not_known_yet(void)
{
    must_load("edit:\n"
              "  - match: { label: \"tier=prod\" }\n"
              "    set: { a: \"1\" }\n"
              "  - match: { where: \"label.tier = prod\" }\n"
              "    set: { b: \"1\" }\n"
              "  - match: { where: \"!(label.tier = prod)\" }\n"
              "    set: { c: \"1\" }\n"
              "  - match: { where: \"label.tier != prod || code = 1\" }\n"
              "    set: { d: \"1\" }\n"
              "  - match: { where: \"!(label.tier = prod && code = 1)\" }\n"
              "    set: { e: \"1\" }\n");
    fake_pods unknown = { .known = false };
    program(&unknown);
    rec r = saying("m");
    put(&r, "code", "1");
    run(&r);
    /* d: the field settles it whatever the label is. */
    CHECK_STR(shown(&r), "code=1 d=1");
    rec q = saying("m");
    put(&q, "code", "2");
    run(&q);
    /* e: not both, whatever the label is. */
    CHECK_STR(shown(&q), "code=2 e=1");

    program(&KNOWN);
    rec k = saying("m");
    put(&k, "code", "2");
    run(&k);
    CHECK_STR(shown(&k), "code=2 a=1 b=1 e=1");
}

/* The pod is asked about when the program is made, and not for each
 * record. */
static void test_the_pod_is_asked_once(void)
{
    must_load("edit:\n"
              "  - match: { label: \"tier=prod\", where: \"label.tier != debug && code\" }\n"
              "    set: { a: \"1\" }\n");
    fake_pods pods = KNOWN;
    program(&pods);
    uint32_t asked = pods.asked;
    CHECK(asked > 0);
    for (int i = 0; i < 100; i++) {
        rec r = saying("m");
        put(&r, "code", "1");
        run(&r);
    }
    CHECK_U64(pods.asked, asked);
}

/* -------------------------------------------------- what is refused at load -- */

static void test_refused(void)
{
    refused("edit: nope\n", "edit must be");
    refused("edit:\n  - match: { namespace: a }\n", "does nothing");
    refused("edit:\n  - remove: []\n", "does nothing");
    refused("edit:\n  - remove: [\"\"]\n", "name of a field");
    refused("edit:\n  - remove: a\n", "remove must be");
    refused("edit:\n  - rename: { a: a }\n", "the name it has");
    refused("edit:\n  - rename: { a: \"\" }\n", "must be given a name");
    refused("edit:\n  - rename: { a: [b] }\n", "must be given a name");
    refused("edit:\n  - set: { a: [b] }\n", "must be a value");
    refused("edit:\n  - set: { \"a\\tb\": c }\n", "cannot name a field");
    refused("edit:\n  - remove: [a]\n    delete: [b]\n", "delete");
    refused("edit:\n  - match: { where: \"a ==\" }\n    remove: [a]\n", "where");

    /* A value no longer than a lifted one is let be. */
    char text[4096], big[2049];
    memset(big, 'v', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    snprintf(text, sizeof(text), "edit:\n  - set: { a: %s }\n", big);
    refused(text, "max_field_bytes");
    snprintf(text, sizeof(text), "parse:\n  json:\n    max_field_bytes: 4KB\nedit:\n  - set: { a: %s }\n",
             big);
    CHECK(load(text));

    /* Room for what the rules add. */
    refused("parse:\n  json:\n    max_fields: 127\n"
            "edit:\n  - set: { a: \"1\" }\n  - set: { b: \"1\", a: \"2\" }\n",
            "a record holds");
    CHECK(load("parse:\n  json:\n    max_fields: 126\n"
               "edit:\n  - set: { a: \"1\" }\n  - set: { b: \"1\", a: \"2\" }\n"));

    /* So many rules, and so much in one. */
    static char many[32768];
    size_t at = (size_t)snprintf(many, sizeof(many), "edit:\n");
    for (unsigned i = 0; i < EDIT_MAX_RULES + 1; i++)
        at += (size_t)snprintf(many + at, sizeof(many) - at, "  - remove: [a%u]\n", i);
    refused(many, "at most");
    at = (size_t)snprintf(many, sizeof(many), "edit:\n  - remove: [");
    for (unsigned i = 0; i < EDIT_MAX_ACTS + 1; i++)
        at += (size_t)snprintf(many + at, sizeof(many) - at, "%sa%u", i ? ", " : "", i);
    snprintf(many + at, sizeof(many) - at, "]\n");
    refused(many, "write a second rule");
}

static void test_needs_the_pods(void)
{
    must_load("edit:\n  - match: { namespace: a, field: b }\n    remove: [a]\n");
    CHECK(!g_cfg->edit.needs_meta);
    must_load("edit:\n  - remove: [a]\n  - match: { where: \"owner = Job/*\" }\n    remove: [a]\n");
    CHECK(g_cfg->edit.needs_meta);
    must_load("edit:\n  - match: { label: a }\n    remove: [a]\n");
    CHECK(g_cfg->edit.needs_meta);
}

/* Rules that ask nothing of a pod are the same program for every file, and
 * the table says so; one name of a pod, a container or a label, in a match
 * block or an expression, and they are not. */
static void test_rules_of_no_pod_are_one_program(void)
{
    static const char *const SAME[] = {
        "edit:\n  - remove: [a, \"debug_*\"]\n",
        "edit:\n  - match: { field: \"code=5*\", min_severity: warn, stream: stderr }\n"
        "    set: { failed: \"1\" }\n",
        "edit:\n  - match: { message: \"*timeout*\" }\n    rename: { a: b }\n"
        "  - match: { where: \"code >= 500 || msg = *panic* || severity >= error\" }\n"
        "    remove: [a]\n",
    };
    static const char *const OWN[] = {
        "edit:\n  - remove: [a]\n  - match: { namespace: a }\n    remove: [b]\n",
        "edit:\n  - match: { pod: \"api-*\" }\n    remove: [b]\n",
        "edit:\n  - match: { container: api }\n    remove: [b]\n",
        "edit:\n  - match: { label: tier }\n    remove: [b]\n",
        "edit:\n  - match: { annotation: \"a=b\" }\n    remove: [b]\n",
        "edit:\n  - match: { namespace_label: \"team=x\" }\n    remove: [b]\n",
        "edit:\n  - match: { owner: \"Job/*\" }\n    remove: [b]\n",
        "edit:\n  - match: { where: \"code >= 500 && namespace = a\" }\n    remove: [b]\n",
        "edit:\n  - match: { where: \"container != istio-proxy\" }\n    remove: [b]\n",
        "edit:\n  - match: { where: \"label.tier = prod || code = 1\" }\n    remove: [b]\n",
    };
    for (size_t i = 0; i < _Countof(SAME); i++) {
        must_load(SAME[i]);
        CHECK(g_cfg && !g_cfg->edit.per_file);
        /* Made for no pod at all, as the pipeline makes it, it is the
         * program any pod's file has. */
        static cond_insn         none[64];
        static const pod_identity NO_POD = { 0 };
        fake_pods                 pods   = KNOWN;
        pod_meta                  m      = meta_of(&pods);
        uint16_t                  n      = edit_program(&g_cfg->edit, &NO_POD, &m, &g_work);
        CHECK(n > 1 && n <= _Countof(none));
        CHECK(!g_work.asked_pod);
        if (n < 2 || n > _Countof(none))
            continue;
        memcpy(none, g_work.prog, n * sizeof(*none));
        program(&pods);
        CHECK_U64(g_steps, n);
        CHECK(g_steps == n && memcmp(none, g_prog, n * sizeof(*none)) == 0);
    }
    for (size_t i = 0; i < _Countof(OWN); i++) {
        must_load(OWN[i]);
        if (!(g_cfg && g_cfg->edit.per_file))
            test_failf(__FILE__, __LINE__, "not a file's own: %s", OWN[i]);
    }
}

/* A program says whether making it asked the pod cache anything. One whose
 * rules about labels were ruled out by the pod's names did not, and is the
 * file's whatever the cache comes to say. */
static void test_a_program_says_whether_it_asked_the_cache(void)
{
    fake_pods pods = KNOWN;
    pods.asked     = 0;

    /* Another namespace's rule: not asked. */
    must_load("edit:\n"
              "  - remove: [a]\n"
              "  - match: { namespace: shop, label: \"tier=prod\" }\n    set: { t: \"1\" }\n"
              "  - match: { container: sidecar, owner: \"Job/*\" }\n    set: { j: \"1\" }\n");
    CHECK(g_cfg->edit.needs_meta);
    program(&pods);
    CHECK(!g_work.asked_pod);
    CHECK_U64(pods.asked, 0);

    /* This namespace's: asked. */
    must_load("edit:\n"
              "  - remove: [a]\n"
              "  - match: { namespace: payments, label: \"tier=prod\" }\n    set: { t: \"1\" }\n");
    program(&pods);
    CHECK(g_work.asked_pod);

    /* Whether the pod is known at all is a question to the cache too. */
    fake_pods unknown = { 0 };
    program(&unknown);
    CHECK(g_work.asked_pod);

    /* An owner, a namespace's label, an expression. */
    must_load("edit:\n  - match: { owner: \"Job/*\" }\n    set: { j: \"1\" }\n");
    program(&pods);
    CHECK(g_work.asked_pod);
    must_load("edit:\n  - match: { namespace_label: \"team=x\" }\n    set: { j: \"1\" }\n");
    program(&pods);
    CHECK(g_work.asked_pod);
    must_load("edit:\n  - match: { where: \"label.tier = prod && code >= 500\" }\n"
              "    set: { j: \"1\" }\n");
    program(&pods);
    CHECK(g_work.asked_pod);

    /* The pod's names alone are not the cache's to say. */
    must_load("edit:\n  - match: { namespace: payments, container: api }\n    set: { j: \"1\" }\n"
              "  - match: { where: \"namespace = payments && code >= 500\" }\n"
              "    set: { k: \"1\" }\n");
    program(&pods);
    CHECK(!g_work.asked_pod);
    CHECK(steps_run() > 0);
}

/* ------------------------------------------------------------- numbers -- */

static void test_numbers(void)
{
    static const char *const same[] = {
        "0", "7", "-7", "+7", "007", "-0", "200", "999999999999999", "-999999999999999",
        "1000000000000000", "12345678901234567890", "1.5", "1e3", "-2.5E-3", ".5", "5.",
        "1e999", "-", "+", "", "e", "1e", "0x10", "nan", "inf", "1 ", " 1", "1_0", "12a", "--1",
        "+-1", "1-", "٣",
    };
    for (size_t i = 0; i < _Countof(same); i++) {
        double a = 0, b = 0;
        bool   fa = cond_number(same[i], strlen(same[i]), &a);
        bool   fb = expr_value_number(same[i], strlen(same[i]), &b);
        if (fa != fb || (fa && memcmp(&a, &b, sizeof(a)) != 0))
            test_failf(__FILE__, __LINE__, "\"%s\": %d %.17g, and the expression has %d %.17g",
                       same[i], fa, a, fb, b);
        CHECK(fa == fb);
    }
    /* Every count of digits, with each sign. */
    for (unsigned digits = 1; digits <= 18; digits++) {
        for (unsigned sign = 0; sign < 3; sign++) {
            char   s[32];
            size_t n = 0;
            if (sign)
                s[n++] = sign == 1 ? '-' : '+';
            for (unsigned d = 0; d < digits; d++)
                s[n++] = (char)('1' + (d * 7 + digits) % 9);
            s[n]      = '\0';
            double a = 0, b = 0;
            CHECK(cond_number(s, n, &a) && expr_value_number(s, n, &b) &&
                  memcmp(&a, &b, sizeof(a)) == 0);
        }
    }
}

/* --------------------------------------------------------- what follows -- */

/* How many tests the program made last asks of the record. It is walked as
 * it would be run, with no change made: for programs whose rules do not
 * change the fields they ask about. */
static unsigned asked(rec *r)
{
    if (g_steps <= 1)
        return 0;
    const edit_head  h    = edit_head_of(g_prog);
    const cond_insn *keys = (const cond_insn *)(const void *)((const char *)g_prog + h.keys_at);
    const unsigned   bit  = cond_bit(r->stream, r->sev);
    unsigned         n    = 0;

    for (const cond_insn *s = &g_prog[1]; s->op != EDIT_END;) {
        if (s->op >= COND_ACTS) {
            s = &g_prog[s->no];
            continue;
        }
        n++;
        if (s->op == COND_BITS) {
            s = &g_prog[(s->n >> bit) & 1u ? s->yes : s->no];
            continue;
        }
        if (!cond_asks_fields(s->op)) {
            s = &g_prog[cond_holds_of(s, r->msg, strlen(r->msg)) ? s->yes : s->no];
            continue;
        }
        const log_field *f = nullptr;
        for (uint32_t i = 0; i < r->n; i++)
            if (r->f[i].key_len == keys[s->n].n &&
                memcmp(r->f[i].key, keys[s->n].key, r->f[i].key_len) == 0)
                f = &r->f[i];
        if (s->op == COND_FIELD_HAS)
            s = &g_prog[f ? s->yes : s->no];
        else if (!f)
            s = &g_prog[s->gone];
        else if (s->op == COND_FIELD_AMONG)
            s = &g_prog[cond_among(g_prog, s,
                                   (const uint8_t *)g_prog + h.slots_at + 2 * (size_t)s->yes,
                                   f->val, f->val_len)];
        else
            s = &g_prog[cond_holds_of(s, f->val, f->val_len) ? s->yes : s->no];
    }
    return n;
}

/* The program made last, a step a line: for a case that fails. */
static void listed(void)
{
    static const char *const OPS[] = {
        [COND_BITS] = "bits",        [COND_MSG_GLOB] = "msg-glob",   [COND_MSG_ORDER] = "msg-order",
        [COND_MSG_IS] = "msg-is",    [COND_MSG_BEGINS] = "msg-begins", [COND_FIELD_HAS] = "has",
        [COND_FIELD_GLOB] = "glob",  [COND_FIELD_ORDER] = "order",   [COND_FIELD_IS] = "is",
        [COND_FIELD_BEGINS] = "begins", [COND_FIELD_AMONG] = "among", [EDIT_REMOVE] = "remove",
        [EDIT_REMOVE_GLOB] = "remove-glob", [EDIT_RENAME] = "rename", [EDIT_SET] = "set",
        [EDIT_REMOVE_KEYS] = "remove-keys", [EDIT_END] = "end",      [EDIT_HEAD] = "head",
    };
    if (g_steps <= 1)
        return;
    const edit_head  h    = edit_head_of(g_prog);
    const cond_insn *keys = (const cond_insn *)(const void *)((const char *)g_prog + h.keys_at);
    for (uint16_t i = 1;; i++) {
        const cond_insn *s = &g_prog[i];
        fprintf(stderr, "  %3u %-11s", i, OPS[s->op]);
        if (s->op == EDIT_END) {
            fprintf(stderr, "\n");
            break;
        }
        if (cond_asks_fields(s->op) || (s->op >= COND_ACTS && s->op != EDIT_REMOVE_GLOB))
            fprintf(stderr, " %.*s", (int)keys[s->n].n, keys[s->n].key);
        if (s->op == EDIT_REMOVE_KEYS)
            fprintf(stderr, " .. %.*s", (int)keys[s->n + s->len - 1].n, keys[s->n + s->len - 1].key);
        if (s->op == COND_FIELD_IS || s->op == COND_FIELD_BEGINS || s->op == COND_MSG_IS ||
            s->op == COND_MSG_BEGINS)
            fprintf(stderr, " \"%.*s\"", (int)s->len, (const char *)s->arg);
        if (s->op < COND_ACTS)
            fprintf(stderr, "  yes %u no %u gone %u\n", s->yes, s->no, s->gone);
        else
            fprintf(stderr, "  then %u\n", s->no);
    }
}

/* A record with the one field, through the program: what it is left with,
 * and how many tests that took. */
static const char *with(const char *key, const char *val, unsigned *tests)
{
    rec r = saying("m");
    if (key)
        put(&r, key, val);
    *tests = asked(&r);
    run(&r);
    return shown(&r);
}

static void test_what_follows_is_not_asked(void)
{
    unsigned n;

    /* A path under one prefix is under the shorter one, is not under
     * another, and one that is under neither is not the path below. */
    must_load("edit:\n"
              "  - match: { field: \"path=/api/v1/*\" }\n    set: { a: \"1\" }\n"
              "  - match: { field: \"path=/api/*\" }\n    set: { b: \"1\" }\n"
              "  - match: { field: \"path=/health*\" }\n    set: { c: \"1\" }\n"
              "  - match: { field: \"path=/api/v1/orders\" }\n    set: { d: \"1\" }\n");
    program(&KNOWN);
    if (getenv("EDIT_TEST_SAYS"))
        listed();
    CHECK_STR(with("path", "/api/v1/orders", &n), "path=/api/v1/orders a=1 b=1 d=1");
    CHECK_U64(n, 2);
    CHECK_STR(with("path", "/api/v1/carts", &n), "path=/api/v1/carts a=1 b=1");
    CHECK_U64(n, 2);
    CHECK_STR(with("path", "/api/v2/orders", &n), "path=/api/v2/orders b=1");
    CHECK_U64(n, 2);
    CHECK_STR(with("path", "/healthz", &n), "path=/healthz c=1");
    CHECK_U64(n, 3);
    CHECK_STR(with("path", "/other", &n), "path=/other");
    CHECK_U64(n, 3);
    CHECK_STR(with(nullptr, nullptr, &n), "");
    CHECK_U64(n, 1);

    /* Numbers: 500 or more is 400 or more, is not below 300 and is not
     * 404. */
    must_load("edit:\n"
              "  - match: { where: \"code >= 500\" }\n    set: { a: \"1\" }\n"
              "  - match: { where: \"code >= 400\" }\n    set: { b: \"1\" }\n"
              "  - match: { where: \"code < 300\" }\n    set: { c: \"1\" }\n"
              "  - match: { where: \"code = 404\" }\n    set: { d: \"1\" }\n");
    program(&KNOWN);
    CHECK_STR(with("code", "503", &n), "code=503 a=1 b=1");
    CHECK_U64(n, 1);
    CHECK_STR(with("code", "404", &n), "code=404 b=1 d=1");
    CHECK_U64(n, 3);
    CHECK_STR(with("code", "200", &n), "code=200 c=1");
    CHECK_U64(n, 3);
    /* Below 400 is not 404. */
    CHECK_STR(with("code", "350", &n), "code=350");
    CHECK_U64(n, 3);
    /* Not a number: ordered by its bytes, and by them it is "5..". */
    CHECK_STR(with("code", "5xx", &n), "code=5xx a=1 b=1");
    CHECK_U64(n, 1);

    /* A bound of more digits is not above one of fewer for a value that is
     * not a number: "2x" is above "1000" and below "500". Nothing follows,
     * and both are asked. */
    must_load("edit:\n"
              "  - match: { where: \"ms >= 1000\" }\n    set: { a: \"1\" }\n"
              "  - match: { where: \"ms >= 500\" }\n    set: { b: \"1\" }\n");
    program(&KNOWN);
    CHECK_STR(with("ms", "2000", &n), "ms=2000 a=1 b=1");
    CHECK_U64(n, 2);
    CHECK_STR(with("ms", "2x", &n), "ms=2x a=1");
    CHECK_U64(n, 2);
    CHECK_STR(with("ms", "700", &n), "ms=700 b=1");
    CHECK_U64(n, 2);

    /* Patterns with an end to them, and the message as a field is. */
    must_load("edit:\n"
              "  - match: { message: \"GET /api/*.json\" }\n    set: { a: \"1\" }\n"
              "  - match: { message: \"GET *\" }\n    set: { b: \"1\" }\n"
              "  - match: { message: \"*.json\" }\n    set: { c: \"1\" }\n"
              "  - match: { message: \"POST *\" }\n    set: { d: \"1\" }\n"
              "  - match: { message: \"*.html\" }\n    set: { e: \"1\" }\n");
    program(&KNOWN);
    rec r = saying("GET /api/orders.json");
    CHECK_U64(asked(&r), 1);
    run(&r);
    CHECK_STR(shown(&r), "a=1 b=1 c=1");
    r = saying("POST /upload.html");
    CHECK_U64(asked(&r), 5);
    run(&r);
    CHECK_STR(shown(&r), "d=1 e=1");

    /* What a rule before set is a value like another: the rules after it
     * that ask about the field are answered, whatever they ask. */
    must_load("edit:\n"
              "  - set: { tier: gold }\n"
              "  - match: { field: \"tier=g*\" }\n    set: { a: \"1\" }\n"
              "  - match: { where: \"tier > silver || tier = *x*\" }\n    set: { b: \"1\" }\n"
              "  - match: { where: \"tier <= gold\" }\n    set: { c: \"1\" }\n");
    program(&KNOWN);
    CHECK_U64(tests_run(), 0);
    CHECK_STR(with(nullptr, nullptr, &n), "tier=gold a=1 c=1");

    /* What is known is kept across the tests of other fields, a rule after
     * a rule: the steps between are there once for each thing known. */
    must_load("edit:\n"
              "  - match: { field: \"path=/api/*\" }\n    set: { a: \"1\" }\n"
              "  - match: { field: \"user=x\" }\n    set: { u: \"1\" }\n"
              "  - match: { field: \"verb=GET\" }\n    set: { v: \"1\" }\n"
              "  - match: { field: \"path=/api/v1/*\" }\n    set: { b: \"1\" }\n"
              "  - match: { field: \"path=/static/*\" }\n    set: { c: \"1\" }\n");
    program(&KNOWN);
    CHECK_STR(with("path", "/img/a.png", &n), "path=/img/a.png");
    /* The two prefixes, the two other fields; "/api/v1/" not. */
    CHECK_U64(n, 4);
    CHECK_STR(with("path", "/api/v1/x", &n), "path=/api/v1/x a=1 b=1");
    CHECK_U64(n, 4);
    CHECK_STR(with("path", "/api/v2/x", &n), "path=/api/v2/x a=1");
    CHECK_U64(n, 4);
    CHECK_STR(with("path", "/static/s.css", &n), "path=/static/s.css c=1");
    CHECK_U64(n, 4);

    /* Only so often. A table of rules that know something of one another
     * at every step is not made many times over: the program is at most a
     * quarter and sixteen steps longer than its rules. */
    static char text[1 << 14];
    size_t      at = (size_t)snprintf(text, sizeof(text), "edit:\n");
    for (unsigned i = 0; i < 60; i++)
        at += (size_t)snprintf(text + at, sizeof(text) - at,
                               "  - match: { field: \"%s=/p%u/*\" }\n    set: { m%u: \"1\" }\n",
                               i % 2 ? "path" : "host", i, i);
    must_load(text);
    program(&KNOWN);
    CHECK(steps_run() >= 120);
    CHECK(steps_run() <= 120 + 120 / 4 + 16);
    rec r2 = saying("m");
    put(&r2, "path", "/p7/x");
    put(&r2, "host", "/p8/y");
    run(&r2);
    CHECK_STR(shown(&r2), "path=/p7/x host=/p8/y m7=1 m8=1");
}

/* A test of a field's value, as a program has it. */
typedef struct {
    cond_insn  step;
    cond_order order;
    glob_plan  plan;
    char       text[48];
} probe;

static void probe_pattern(probe *p, arena *a, const char *pattern)
{
    snprintf(p->text, sizeof(p->text), "= %s", pattern);
    CHECK(glob_plan_make(&p->plan, a, pattern));
    p->step = (cond_insn){ .op = COND_FIELD_GLOB, .yes = 1, .no = 2, .arg = &p->plan };
    cond_settle(&p->step, 0);
}

static void probe_order(probe *p, uint8_t op, const char *lit)
{
    static const char *const OPS[] = { [COND_LT] = "<", [COND_LE] = "<=", [COND_GT] = ">",
                                       [COND_GE] = ">=" };
    snprintf(p->text, sizeof(p->text), "%s %s", OPS[op], lit);
    p->order = (cond_order){ .lit = lit, .lit_len = (uint32_t)strlen(lit), .op = op };
    p->order.num_ok = expr_value_number(lit, strlen(lit), &p->order.num);
    p->step = (cond_insn){ .op = COND_FIELD_ORDER, .yes = 1, .no = 2, .arg = &p->order };
    cond_settle(&p->step, 0);
}

/* What cond_follows says of two tests is so of every value: here, of every
 * value of a list that has the bounds, the prefixes and what lies either
 * side of each, as numbers and not. */
static void test_what_follows_is_so(void)
{
    static const char *const PATTERNS[] = {
        "abc", "ab", "abd", "", "500", "404", "503", "/health", "/api/v1/orders", "a*", "ab*",
        "abc*", "abd*",
        "b*", "/api/*", "/api/v1/*", "/health*", "5*", "50*", "ab*cd", "a*d", "*cd", "*d",
        "a*b*d", "*b*", "a?c", "[a-c]*", "*", "ab*d", "abc*cd", "*/orders", "/api/*/orders",
        "5*0", "*0", "ab*ab", "*ab", "a*a", "aa*a", "**", "a**d", "*a*",
    };
    static const char *const BOUNDS[] = { "500", "400",   "404", "300", "1000", "5", "05",
                                          "450", "4.5e2", "abc", "abd", "ab",   "m", "",
                                          "-7",  "5x",    "0",   "-0",  "500.0" };
    static const char *const VALUES[] = {
        "",     "a",     "ab",     "abc",   "abd",    "abcd",  "abcab",   "aba",   "aa",
        "aaa",  "b",     "ba",     "bcd",   "abXcd",  "ab_cd", "abcdcd",  "abcd",  "cd",
        "d",    "ad",    "abd",    "axc",   "acb",    "500",   "400",     "404",   "399",
        "300",  "299",   "1000",   "999",   "1001",   "5",     "05",      "0500",  "450",
        "4.5e2", "-7",   "-8",     "+500",  "5x",     "4x",    "2x",      "x5",    "50",
        "5000", "499.99", "500.0", "1e3",   "0",      "-0",    "m",       "n",     "l",
        "abc0", "ab0",   "/api/",  "/api/v1/", "/api/v1/orders", "/api/v2/orders",
        "/api/v2", "/health", "/healthz", "/api/v1/x/orders", "/orders", "5 ", " 5", "501",
        "401",  "403",   "405",    "4",     "6",      "40",    "449",     "451",   "-6",
    };
    static probe probes[_Countof(PATTERNS) + 4 * _Countof(BOUNDS)];
    arena        a;
    size_t       count = 0;
    arena_init(&a, 4096);
    for (size_t i = 0; i < _Countof(PATTERNS); i++)
        probe_pattern(&probes[count++], &a, PATTERNS[i]);
    for (size_t i = 0; i < _Countof(BOUNDS); i++)
        for (uint8_t op = COND_LT; op <= COND_GE; op++)
            probe_order(&probes[count++], op, BOUNDS[i]);

    unsigned said = 0, shown_so = 0, wrong = 0;
    for (size_t i = 0; i < count; i++) {
        for (size_t j = 0; j < count; j++) {
            for (int held = 0; held <= 1; held++) {
                const cond_insn *x = &probes[i].step, *y = &probes[j].step;
                int              f = cond_follows(x, held, y);
                if (!f)
                    continue;
                said++;
                bool any = false;
                for (size_t v = 0; v < _Countof(VALUES); v++) {
                    size_t len = strlen(VALUES[v]);
                    if (cond_holds_of(x, VALUES[v], len) != (bool)held)
                        continue;
                    any = true;
                    if (cond_holds_of(y, VALUES[v], len) == (f > 0))
                        continue;
                    if (wrong++ < 5)
                        test_failf(__FILE__, __LINE__,
                                   "\"%s\" %s, so \"%s\" %s: not of \"%s\"", probes[i].text,
                                   held ? "holds" : "does not", probes[j].text,
                                   f > 0 ? "holds" : "does not", VALUES[v]);
                }
                shown_so += any;
            }
        }
    }
    CHECK_U64(wrong, 0);
    /* And it is not silent: thousands of pairs, most of them with a value
     * here to be held to. */
    CHECK(said > 3000);
    CHECK(shown_so > said / 2);
    if (getenv("EDIT_TEST_SAYS"))
        fprintf(stderr, "follows: %u of %zu, %u with a value\n", said, 2 * count * count,
                shown_so);

    /* The ones a table of rules is likely to have. */
    static const struct {
        const char *a;
        bool        held;
        const char *b;
        int         follows;
    } CASES[] = {
        { ">= 500", true, ">= 400", 1 },      { ">= 500", true, "> 400", 1 },
        { ">= 500", true, "< 300", -1 },      { ">= 500", true, "<= 500", 0 },
        { ">= 500", true, "< 500", -1 },      { ">= 500", false, ">= 500", -1 },
        { ">= 500", false, "> 500", -1 },     { ">= 500", false, "< 500", 1 },
        { ">= 500", false, "<= 500", 1 },     { ">= 400", false, ">= 500", -1 },
        { ">= 400", true, ">= 500", 0 },      { "< 300", true, "< 400", 1 },
        { "< 300", true, ">= 400", -1 },      { "< 300", false, ">= 300", 1 },
        { ">= 1000", true, ">= 500", 0 },     { ">= 500", true, "= 404", -1 },
        { ">= 500", false, "= 503", -1 },     { ">= 500", true, "= 503", 0 },
        { ">= abd", true, "> abc", 1 },       { "< abc", true, ">= abd", -1 },
        { ">= 500", true, ">= abc", 0 },      { "= /api/v1/*", true, "= /api/*", 1 },
        { "= /api/v1/*", true, "= /health*", -1 }, { "= /api/*", false, "= /api/v1/*", -1 },
        { "= /api/*", true, "= /api/v1/*", 0 },    { "= /api/*", false, "= /api/v1/orders", -1 },
        { "= /api/*", true, "= /health", -1 },     { "= /api/v1/orders", true, "= /api/*", 1 },
        { "= /api/v1/orders", false, "= /api/*", 0 }, { "= ab*cd", true, "= a*d", 1 },
        { "= ab*cd", true, "= ab*", 1 },      { "= ab*cd", true, "= *d", 1 },
        { "= ab*cd", true, "= b*", -1 },      { "= ab*cd", true, "= *ab", -1 },
        { "= a*d", false, "= ab*cd", -1 },    { "= a*d", true, "= ab*cd", 0 },
        { "= a*b*d", true, "= a*d", 1 },      { "= a*d", true, "= a*b*d", 0 },
        { "= a?c", true, "= a*", 0 },         { "= a*a", true, "= aa*a", 0 },
        { "= aa*a", true, "= a*a", 1 },       { "= ab*ab", true, "= ab*", 1 },
    };
    for (size_t c = 0; c < _Countof(CASES); c++) {
        const probe *x = nullptr, *y = nullptr;
        for (size_t i = 0; i < count; i++) {
            if (strcmp(probes[i].text, CASES[c].a) == 0)
                x = &probes[i];
            if (strcmp(probes[i].text, CASES[c].b) == 0)
                y = &probes[i];
        }
        CHECK(x && y);
        if (!x || !y)
            continue;
        int f = cond_follows(&x->step, CASES[c].held, &y->step);
        if (f != CASES[c].follows)
            test_failf(__FILE__, __LINE__, "\"%s\" %s: \"%s\" is said to be %d, not %d",
                       CASES[c].a, CASES[c].held ? "holds" : "does not", CASES[c].b, f,
                       CASES[c].follows);
        CHECK(f == CASES[c].follows);
    }
    arena_free(&a);
}

/* ------------------------------------------------- programs, at random -- */

static uint32_t g_rng;

static uint32_t rnd(uint32_t n)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return n ? g_rng % n : 0;
}

#define PICK(a) ((a)[rnd(_Countof(a))])

static const char *const ATOMS[] = {
    "severity >= warn", "severity = info", "severity != error", "severity < debug",
    "level <= notice", "stream = stderr", "stream != stderr", "stream = std*",
    "stream > stdout", "code >= 500", "code < 300", "code = 2*", "code != 404", "code = *",
    "code != *", "code", "!code", "user", "user = a*c", "user != zed", "latency > 1.5e2",
    "latency <= 150", "name < m", "name >= abc", "field[\"odd key\"]", "field[\"odd key\"] = *z*",
    "msg = *timeout*", "message != \"GET *\"", "msg = \"\"", "msg > H", "msg = *",
    "label.tier = debug", "label.tier != prod", "label.tier", "!label.tier",
    "label.other = x", "namespace = pay*", "namespace != payments", "container != api",
    "container = api", "pod = api-*", "owner = Deployment/*", "owner != Job/*",
    "annotation.x", "annotation.x != y", "namespace_label.team = a",
    "namespace_label.team != a", "namespace_label.other",
};

static size_t expression(char *out, size_t cap, unsigned depth)
{
    unsigned kind = depth ? rnd(6) : 0;
    if (kind <= 1)
        return (size_t)snprintf(out, cap, "%s", PICK(ATOMS));
    size_t at = 0;
    if (kind == 2) {
        at += (size_t)snprintf(out + at, cap - at, "!(");
        at += expression(out + at, cap - at, depth - 1);
        return at + (size_t)snprintf(out + at, cap - at, ")");
    }
    at += (size_t)snprintf(out + at, cap - at, "(");
    at += expression(out + at, cap - at, depth - 1);
    unsigned more = 1 + rnd(3);
    for (unsigned i = 0; i < more; i++) {
        at += (size_t)snprintf(out + at, cap - at, kind <= 4 ? " && " : " || ");
        at += expression(out + at, cap - at, depth - 1);
    }
    return at + (size_t)snprintf(out + at, cap - at, ")");
}

/* How like one another the rules of a table are: 0 for rules that have
 * little in common, more for rules that ask the same few things of a
 * record -- a rule a value of one field, the same severity for all -- and 3
 * for rules whose conditions follow from one another's: a path under a
 * path, a bound above a bound. */
static unsigned g_alike;

static const char *const FAMILY_FIELDS[] = {
    "path=/api/*",    "path=/api/v1/*", "path=/api/v2/*",     "path=/api/v1/orders",
    "path=/health*",  "path=/healthz",  "path=*/orders",      "path=/api/*/orders",
    "path!=/api/*",   "path=/a*s",      "path=*",             "path",
    "code=5*",        "code=50*",       "code=503",           "code!=5*",
    "name=ab*",       "name=abc*",      "name=a*c",           "name=*c",
    "name=abc",       "name!=ab*",
};
static const char *const FAMILY_ATOMS[] = {
    "code >= 500", "code >= 400",  "code > 400",   "code < 400",  "code <= 399", "code < 300",
    "code >= 1000", "code < 1000", "code > 5",     "code >= 05",  "code > 4.5e2", "code = 404",
    "code != 404", "code >= 404",  "code <= 404",  "name >= abc", "name > ab",   "name < abd",
    "name <= m",   "name = ab*",   "path = /api/*", "path != /api/v1/*", "path >= /api/",
    "path < /b",   "msg = GET*",   "msg = \"GET /api/*\"", "msg = *s", "msg != *out*",
    "msg > G",     "msg <= H",     "latency >= 150", "latency > 1.5e2", "latency < 200",
};

static size_t rule(char *out, size_t cap)
{
    static const char *const NAMESPACES[] = { "payments", "web", "pay*", "*" };
    static const char *const CONTAINERS[] = { "api", "proxy", "a*" };
    static const char *const LABELS[]     = { "tier", "tier=debug", "tier!=debug", "tier=p*",
                                              "other" };
    static const char *const NS_LABELS[]  = { "team", "team=a", "team!=a" };
    static const char *const OWNERS[]     = { "Deployment/*", "Job/*", "*/api" };
    static const char *const FIELDS[]     = { "code", "code=5*", "code!=2*", "user", "user=*",
                                              "user!=*", "team=a", "code=200", "code=404",
                                              "code=500", "code=503", "code=150", "code!=404",
                                              "user=abc", "user=zed", "user=a", "user=m",
                                              "name=abc", "name=m", "name=a", "name=zed",
                                              "name=200" };
    static const char *const MESSAGES[]   = { "*timeout*", "GET *", "*", "*s", "eat", "*e*t*" };
    static const char *const SEVS[]       = { "trace", "info", "warn", "fatal" };
    static const char *const REMOVES[]    = { "code", "user", "\"x_*\"", "\"*\"", "status",
                                              "\"[a-m]*\"", "\"odd key\"", "team", "\"l?tency\"",
                                              "name", "x_a", "x_b", "\"na*\"", "even_key" };
    static const char *const RENAMES[]    = { "code: status", "user: code", "status: code",
                                              "name: \"Not Plain\"", "x_a: x_b", "team: squad",
                                              "\"odd key\": even_key", "latency: user" };
    static const char *const SETS[]       = { "team: a", "code: \"200\"", "\"Odd Name\": v",
                                              "status: \"\"", "x_c: c", "user: zed",
                                              "latency: \"150\"" };

    size_t at = (size_t)snprintf(out, cap, "  - match:\n      pod: \"*\"\n");
    if (!rnd(4))
        at += (size_t)snprintf(out + at, cap - at, "      namespace: \"%s\"\n", PICK(NAMESPACES));
    if (!rnd(5))
        at += (size_t)snprintf(out + at, cap - at, "      container: \"%s\"\n", PICK(CONTAINERS));
    if (!rnd(5))
        at += (size_t)snprintf(out + at, cap - at, "      label: \"%s\"\n", PICK(LABELS));
    if (!rnd(8))
        at += (size_t)snprintf(out + at, cap - at, "      namespace_label: \"%s\"\n",
                               PICK(NS_LABELS));
    if (!rnd(8))
        at += (size_t)snprintf(out + at, cap - at, "      owner: \"%s\"\n", PICK(OWNERS));
    if (g_alike == 3) {
        if (rnd(3))
            at += (size_t)snprintf(out + at, cap - at, "      field: \"%s\"\n",
                                   PICK(FAMILY_FIELDS));
    } else if (g_alike ? rnd(4) != 0 : !rnd(4))
        at += (size_t)snprintf(out + at, cap - at, "      field: \"%s\"\n",
                               g_alike > 1 ? FIELDS[7 + rnd(5)] : PICK(FIELDS));
    if (!rnd(5))
        at += (size_t)snprintf(out + at, cap - at, "      message: \"%s\"\n",
                               g_alike ? MESSAGES[0] : PICK(MESSAGES));
    if (!rnd(5))
        at += (size_t)snprintf(out + at, cap - at, "      stream: %s\n",
                               rnd(2) ? "stderr" : "stdout");
    if (g_alike ? rnd(3) != 0 : !rnd(4))
        at += (size_t)snprintf(out + at, cap - at, "      min_severity: %s\n",
                               g_alike ? SEVS[1 + rnd(2)] : PICK(SEVS));
    if (g_alike == 3) {
        if (rnd(3)) {
            at += (size_t)snprintf(out + at, cap - at, "      where: '%s", PICK(FAMILY_ATOMS));
            for (unsigned more = rnd(3); more; more--)
                at += (size_t)snprintf(out + at, cap - at, " %s %s%s", rnd(2) ? "&&" : "||",
                                       rnd(5) ? "" : "!", PICK(FAMILY_ATOMS));
            at += (size_t)snprintf(out + at, cap - at, "'\n");
        }
    } else if (g_alike ? !rnd(4) : rnd(3)) {
        at += (size_t)snprintf(out + at, cap - at, "      where: '");
        at += expression(out + at, cap - at, 1 + rnd(3));
        at += (size_t)snprintf(out + at, cap - at, "'\n");
    }

    unsigned acts = 0;
    if (g_alike == 3 && rnd(4)) {
        static const char *const MARKS[] = { "x_c: c", "team: a", "status: \"\"", "mark: m" };
        return at + (size_t)snprintf(out + at, cap - at, "    set: { %s }\n", PICK(MARKS));
    }
    if (!rnd(2)) {
        at += (size_t)snprintf(out + at, cap - at, "    remove: [%s", PICK(REMOVES));
        if (!rnd(3))
            at += (size_t)snprintf(out + at, cap - at, ", %s", PICK(REMOVES));
        at += (size_t)snprintf(out + at, cap - at, "]\n");
        acts++;
    }
    if (!rnd(2)) {
        at += (size_t)snprintf(out + at, cap - at, "    rename: { %s }\n", PICK(RENAMES));
        acts++;
    }
    if (!acts || !rnd(2))
        at += (size_t)snprintf(out + at, cap - at, "    set: { %s }\n", PICK(SETS));
    return at;
}

static rec saying_at_random(void)
{
    static const char *const KEYS[]   = { "code", "user", "latency", "name", "x_a", "x_b",
                                          "odd key", "team", "status", "path" };
    static const char *const VALUES[] = {
        "200",  "404",   "500",    "503",  "abc",      "zed",  "1.5e2",          "150.5",
        "",     "-7",    "2x",     "a",    "aXc",      "150",  "m",              "400",
        "399",  "1000",  "5",      "05",   "450",      "4x",   "5x",             "999",
        "abd",  "ab",    "abcd",   "/api/", "/api/v1/orders", "/api/v2/orders", "/api/v1/x",
        "/healthz", "/health", "/orders", "/apis", "405", "299",  "300",          "0500",
    };
    static const char *const MSGS[]   = { "GET /healthz", "request timeout after 30s", "",
                                          "timeout", "Hello", "eat", "GET timeout s",
                                          "GET /api/orders", "G", "POST /api/orders" };
    rec r    = saying(PICK(MSGS));
    r.stream = rnd(2) ? LOG_STREAM_STDERR : LOG_STREAM_STDOUT;
    r.sev    = (log_severity)rnd(LOG_SEV_FATAL + 1);
    r.plain  = rnd(2);
    for (size_t k = 0; k < _Countof(KEYS); k++)
        if (rnd(3) == 0 || (g_alike == 3 && rnd(2)))
            put(&r, KEYS[k], PICK(VALUES));
    /* In any order: the rules must not count on the one above. */
    for (uint32_t i = r.n; i > 1; i--) {
        uint32_t  j = rnd(i);
        log_field t = r.f[i - 1];
        r.f[i - 1]  = r.f[j];
        r.f[j]      = t;
    }
    return r;
}

static bool same(const rec *a, const rec *b)
{
    if (a->n != b->n || a->changes != b->changes || a->plain != b->plain)
        return false;
    for (uint32_t i = 0; i < a->n; i++)
        if (a->f[i].key_len != b->f[i].key_len || a->f[i].val_len != b->f[i].val_len ||
            memcmp(a->f[i].key, b->f[i].key, a->f[i].key_len) != 0 ||
            memcmp(a->f[i].val, b->f[i].val, a->f[i].val_len) != 0)
            return false;
    return true;
}

/* Tables, pods and records at random: the program gives every record what
 * the rules as written give it. */
static void test_a_program_is_its_rules(void)
{
    static const char *const TIERS[]  = { nullptr, "debug", "prod" };
    static const char *const OWNERS[] = { nullptr, "Deployment/api", "Job/nightly" };
    static const char *const TEAMS[]  = { nullptr, "a", "b" };

    g_rng           = 2463534242u;
    unsigned failed = 0, programs = 0, applied = 0, tested = 0;
    unsigned among = 0, longest = 0;
    for (unsigned round = 0; round < 3000 && failed < 3; round++) {
        static char text[1 << 16];
        size_t      at = (size_t)snprintf(text, sizeof(text), "edit:\n");
        /* A few rules mostly; and tables of dozens whose rules are alike,
         * which is where a program has most to leave out. */
        g_alike        = round % 4 == 3 ? 1 + rnd(2) : round % 4 == 1 ? 3 : 0;
        unsigned rules = g_alike == 3 ? 3 + rnd(12) : g_alike ? 8 + rnd(40) : 1 + rnd(5);
        for (unsigned i = 0; i < rules; i++)
            at += rule(text + at, sizeof(text) - at);
        if (!load(text)) {
            test_failf(__FILE__, __LINE__, "round %u did not load: %s\n%s", round, g_err, text);
            failed++;
            continue;
        }

        for (unsigned pod = 0; pod < 3; pod++) {
            fake_pods pods = { .known    = rnd(4) != 0,
                               .tier     = PICK(TIERS),
                               .owner    = PICK(OWNERS),
                               .ns_known = rnd(4) != 0,
                               .team     = PICK(TEAMS) };
            ID.namespace_  = (char *)(rnd(3) ? "payments" : "web");
            ID.container   = (char *)(rnd(3) ? "api" : "proxy");
            program(&pods);
            /* The file's records have shown anything of it, or nothing. */
            g_trial = rnd(2) ? 0 : (uint16_t)rnd(UINT16_MAX + 1u);
            /* Every step a step goes on to is a later step of the program. */
            for (uint16_t i = 0, n = steps_run(); i < n; i++) {
                const cond_insn *s = &STEP(i);
                CHECK(s->no > i + 1u && s->no <= n + 1u);
                if (s->op < COND_ACTS && s->op != COND_FIELD_AMONG)
                    CHECK(s->yes > i + 1u && s->yes <= n + 1u);
                if (s->op > COND_FIELD_HAS && s->op < COND_ACTS)
                    CHECK(s->gone > i + 1u && s->gone <= n + 1u);
            }
            programs++;
            tested += tests_run();
            for (uint16_t i = 0, n = steps_run(); i < n; i++)
                among += STEP(i).op == COND_FIELD_AMONG;
            if (steps_run() > longest)
                longest = steps_run();

            for (unsigned k = 0; k < 24; k++) {
                rec r = saying_at_random();
                rec a = r, b = r;
                run(&a);
                apply(&b, &pods);
                applied += a.changes != 0;
                if (same(&a, &b))
                    continue;
                char got[4096], want[4096];
                snprintf(got, sizeof(got), "%s", shown(&a));
                snprintf(want, sizeof(want), "%s", shown(&b));
                test_failf(__FILE__, __LINE__,
                           "round %u: the program left [%s] (%u changes), the rules [%s] (%u)\n"
                           "pod: %s/%s known=%d tier=%s owner=%s ns_known=%d team=%s\n"
                           "record: stream=%d severity=%d msg=\"%s\" plain=%d [%s]\n%s",
                           round, got, a.changes, want, b.changes, ID.namespace_,
                           ID.container, pods.known, pods.tier ? pods.tier : "-",
                           pods.owner ? pods.owner : "-", pods.ns_known,
                           pods.team ? pods.team : "-", r.stream, r.sev, r.msg, r.plain,
                           shown(&r), text);
                failed++;
                break;
            }
        }
    }
    ID.namespace_ = (char *)"payments";
    ID.container  = (char *)"api";
    g_trial       = 0;
    CHECK_U64(failed, 0);
    /* And the cases were not all of one kind. */
    CHECK(programs == 9000);
    CHECK(applied > 20000);
    CHECK(tested > 5000);
    CHECK(among > 100);
    CHECK(longest > 60);
    if (getenv("EDIT_TEST_SAYS"))
        fprintf(stderr, "programs %u, records changed %u, tests %u, among %u, longest %u\n",
                programs, applied, tested, among, longest);
}

/* ------------------------------------------------ a field's key is found -- */

/* The record through the program made last and through the rules as they
 * are written, which leave the same of it: what it is left with, and how
 * many changes that was. */
static const char *both(rec r, uint32_t *changes)
{
    rec a = r, b = r;
    run(&a);
    apply(&b, &KNOWN);
    if (!same(&a, &b)) {
        char got[4096];
        snprintf(got, sizeof(got), "%s", shown(&a));
        test_failf(__FILE__, __LINE__, "the program left [%s] (%u changes), the rules [%s] (%u)",
                   got, a.changes, shown(&b), b.changes);
    }
    if (changes)
        *changes = a.changes;
    return shown(&a);
}

/* The kinds of lookup the program made last has for the lengths of its
 * keys, a bit a kind. */
static unsigned lookups(void)
{
    const edit_head h     = edit_head_of(g_prog);
    unsigned        kinds = 0;
    for (unsigned len = 1; len <= h.longest; len++) {
        cond_class c;
        memcpy(&c, (const char *)g_prog + h.lengths_at + sizeof(c) * len, sizeof(c));
        if (c.kind != COND_CLASS_BYTE || c.at) /* a length some key has */
            kinds |= 1u << c.kind;
    }
    return kinds;
}

/* The kind it has for one length. */
static unsigned lookup_of(unsigned len)
{
    cond_class c;
    memcpy(&c, (const char *)g_prog + edit_head_of(g_prog).lengths_at + sizeof(c) * len,
           sizeof(c));
    return c.kind;
}

enum { NAME_ROOM = 132, NAMES_MAX = 2048 };

typedef struct {
    char     s[NAMES_MAX][NAME_ROOM];
    unsigned n;
} names;

static bool among_names(const names *l, const char *s)
{
    for (unsigned i = 0; i < l->n; i++)
        if (strcmp(l->s[i], s) == 0)
            return true;
    return false;
}

static void name_add(names *l, const char *s)
{
    if (l->n < NAMES_MAX && !among_names(l, s))
        snprintf(l->s[l->n++], NAME_ROOM, "%s", s);
}

/* For every name the names it is one byte from, at its first byte, its
 * middle and its last: none of them a name. */
static void near_names(const names *l, names *near)
{
    near->n = 0;
    for (unsigned i = 0; i < l->n; i++) {
        size_t len     = strlen(l->s[i]);
        size_t where[] = { 0, len / 2, len - 1 };
        for (size_t w = 0; w < _Countof(where); w++) {
            char other[NAME_ROOM];
            snprintf(other, sizeof(other), "%s", l->s[i]);
            other[where[w]] = 'Q';
            if (!among_names(l, other))
                name_add(near, other);
        }
    }
}

/* Rules that remove the names, sixty-four a rule: from every record, which
 * the pass that finds a record's fields then does; or from a warning up,
 * which steps do. */
static void removing(const names *l, unsigned count, bool always)
{
    static char text[1 << 16];
    size_t      at = (size_t)snprintf(text, sizeof(text), "edit:\n");
    for (unsigned i = 0; i < count; i++) {
        if (i % 64 == 0)
            at += (size_t)snprintf(text + at, sizeof(text) - at, "%s  - %sremove: [",
                                   i ? "]\n" : "",
                                   always ? "" : "match: { min_severity: warn }\n    ");
        at += (size_t)snprintf(text + at, sizeof(text) - at, "%s\"%s\"", i % 64 ? ", " : "",
                               l->s[i]);
    }
    snprintf(text + at, sizeof(text) - at, "]\n");
    must_load(text);
    program(&KNOWN);
}

/* Every name is taken out of a record and nothing near one is, a hundred
 * fields a record, a name and another in turn. How many records that was. */
static unsigned names_go(const names *l, const names *near, log_severity sev, bool taken)
{
    unsigned i = 0, o = 0, records = 0;
    while (i < l->n || o < near->n) {
        rec      r    = saying("m");
        unsigned mine = 0;
        r.sev         = sev;
        while (r.n < 100 && (i < l->n || o < near->n)) {
            if (i < l->n && (r.n % 2 == 0 || o == near->n)) {
                put(&r, l->s[i++], "v");
                mine++;
            } else {
                put(&r, near->s[o++], "v");
            }
        }
        uint32_t changes;
        both(r, &changes);
        CHECK_U64(changes, taken ? mine : 0);
        records++;
    }
    return records;
}

/* The names through rules for every record and through rules for warnings:
 * the lookup made for them is of the kinds `kinds`, and no other. */
static void names_are_found(const names *l, unsigned kinds)
{
    static names near;
    near_names(l, &near);
    CHECK(near.n > l->n / 2);

    removing(l, l->n, true);
    CHECK_U64(lookups(), kinds);
    CHECK(names_go(l, &near, LOG_SEV_INFO, true) > 0);

    removing(l, l->n, false);
    CHECK_U64(lookups(), kinds);
    names_go(l, &near, LOG_SEV_WARN, true);
    names_go(l, &near, LOG_SEV_INFO, false);
}

/* A field's key is looked up by its length first, and then as the keys of
 * that length are told apart: one key by its bytes, several by a byte that
 * is another in each, or by two, or by all of them. */
static void test_a_key_is_found_by_its_length(void)
{
    static names l;
    char         s[NAME_ROOM];

    /* A key of every length a name has, alone in it. */
    l.n = 0;
    for (unsigned len = 1; len <= 128; len++) {
        for (unsigned i = 0; i < len; i++)
            s[i] = (char)('a' + (i * 7 + len) % 26);
        s[len] = '\0';
        name_add(&l, s);
    }
    CHECK_U64(l.n, 128);
    names_are_found(&l, 1u << COND_CLASS_ONE);

    /* Keys of two bytes that the second tells apart, and of twenty-four
     * that the last does; of three that no one byte does; three hundred of
     * four, which is more than slots are looked for; and of twenty that are
     * one in their first eight bytes and in their last. */
    l.n = 0;
    for (char c = 'a'; c <= 'z'; c++) {
        snprintf(s, sizeof(s), "k%c", c);
        name_add(&l, s);
        snprintf(s, sizeof(s), "a_key_of_24_bytes_long_%c", c);
        name_add(&l, s);
    }
    for (char x = 'a'; x <= 'f'; x++)
        for (char y = 'a'; y <= 'f'; y++) {
            snprintf(s, sizeof(s), "c%c%c", x, y);
            name_add(&l, s);
        }
    for (unsigned i = 0; i < 300; i++) {
        snprintf(s, sizeof(s), "h%03u", i);
        name_add(&l, s);
    }
    for (unsigned i = 0; i < 10; i++) {
        snprintf(s, sizeof(s), "samehead_m%u_sametail", i);
        name_add(&l, s);
    }
    CHECK_U64(l.n, 2 * 26 + 36 + 300 + 10);
    CHECK_U64(strlen(l.s[1]), 24);
    CHECK_U64(strlen(l.s[l.n - 1]), 20);
    names_are_found(&l, 1u << COND_CLASS_BYTE | 1u << COND_CLASS_BYTES | 1u << COND_CLASS_HASHED);
    CHECK_U64(lookup_of(2), COND_CLASS_BYTE);
    CHECK_U64(lookup_of(24), COND_CLASS_BYTE);
    CHECK_U64(lookup_of(3), COND_CLASS_BYTES);
    CHECK_U64(lookup_of(4), COND_CLASS_HASHED);
    CHECK_U64(lookup_of(20), COND_CLASS_HASHED);

    /* A length is told from the others of the first sixty-four alone: a
     * field whose key is sixty-four bytes longer than a key, or shorter,
     * is none of them. */
    l.n = 0;
    name_add(&l, "abc");
    memset(s, 'x', 100);
    s[100] = '\0';
    name_add(&l, s);
    removing(&l, l.n, true);
    rec r = saying("m");
    static char longer[68], shorter[37];
    memset(longer, 'a', 67);
    memset(shorter, 'x', 36);
    put(&r, longer, "1");
    put(&r, "abc", "2");
    put(&r, shorter, "3");
    put(&r, s, "4");
    put(&r, "abd", "5");
    uint32_t changes;
    both(r, &changes);
    CHECK_U64(changes, 2);
}

/* ------------------------------------------- names removed by one step -- */

/* The names a rule removes one after another are taken out by one step,
 * eight of them looked at at a time. */
static void test_names_are_removed_together(void)
{
    static const unsigned COUNTS[] = { 2, 7, 8, 9, 15, 16, 17, 63, 64 };
    static names          l;
    static char           kept[16][8];
    char                  s[NAME_ROOM];
    l.n = 0;
    for (unsigned i = 0; i < 64; i++) {
        snprintf(s, sizeof(s), "n%02u", i);
        name_add(&l, s);
    }
    for (unsigned i = 0; i < 16; i++)
        snprintf(kept[i], sizeof(kept[i]), "kept%u", i);

    for (size_t c = 0; c < _Countof(COUNTS); c++) {
        unsigned n = COUNTS[c];
        removing(&l, n, false);
        CHECK_U64(steps_run(), 2);
        CHECK(STEP(1).op == EDIT_REMOVE_KEYS);
        CHECK_U64(STEP(1).len, n);

        /* Each of them alone, */
        for (unsigned i = 0; i < n; i++) {
            rec r = saying("m");
            r.sev = LOG_SEV_WARN;
            put(&r, "a", "1");
            put(&r, l.s[i], "v");
            put(&r, "z", "9");
            uint32_t changes;
            CHECK_STR(both(r, &changes), "a=1 z=9");
            CHECK_U64(changes, 1);
        }
        /* all of them from among fields that stay, */
        rec      all  = saying("m");
        unsigned keep = 0;
        all.sev       = LOG_SEV_ERROR;
        for (unsigned i = 0; i < n; i++) {
            if (i % 5 == 0)
                put(&all, kept[keep++], "k");
            put(&all, l.s[n - 1 - i], "v");
        }
        uint32_t changes;
        both(all, &changes);
        CHECK_U64(changes, n);
        /* and none of them from a record that is no warning. */
        all.sev = LOG_SEV_INFO;
        both(all, &changes);
        CHECK_U64(changes, 0);
    }

    /* A name among them that a later rule sets, asks about and removes
     * again is all of that. */
    must_load("edit:\n"
              "  - match: { min_severity: warn }\n"
              "    remove: [a, b, c, d, e, f, g, h, i, j]\n"
              "  - match: { min_severity: warn, where: \"!c\" }\n"
              "    set: { c: again }\n"
              "  - match: { min_severity: error }\n"
              "    remove: [b, c, x, j, y]\n"
              "  - match: { where: \"d || y\" }\n"
              "    set: { seen: \"1\" }\n");
    program(&KNOWN);
    static const char *const HAS[] = { "a", "b", "c", "d", "e", "f", "g",
                                       "h", "i", "j", "x", "y", "keep" };
    rec                      r     = saying("m");
    for (size_t i = 0; i < _Countof(HAS); i++)
        put(&r, HAS[i], "1");
    CHECK_STR(both(r, nullptr), "a=1 b=1 c=1 d=1 e=1 f=1 g=1 h=1 i=1 j=1 x=1 y=1 keep=1 seen=1");
    r.sev = LOG_SEV_WARN;
    CHECK_STR(both(r, nullptr), "x=1 y=1 keep=1 c=again seen=1");
    r.sev = LOG_SEV_ERROR;
    CHECK_STR(both(r, nullptr), "keep=1");
}

/* -------------------------------------------- the first field, alone -- */

/* A program that asks about one field before any other looks for that
 * field alone, and a record this sends to the end is read no further. A
 * record is left the same whether that is done or not; and a file whose
 * records it does not settle is read without it, but for one record in
 * sixty-four. */
static void test_the_first_field_is_looked_for_alone(void)
{
    must_load("edit:\n  - match: { field: \"level=error\" }\n    set: { x: \"1\" }\n");
    program(&KNOWN);

    rec settled = saying("m"), unsettled = saying("m"), without = saying("m");
    put(&settled, "a", "1");
    put(&settled, "level", "info");
    put(&unsettled, "a", "1");
    put(&unsettled, "level", "error");
    put(&without, "a", "1");

    /* A record the look does not settle counts against it, up to eight; */
    g_trial = 0;
    for (unsigned i = 1; i <= 8; i++) {
        CHECK_STR(both(unsettled, nullptr), "a=1 level=error x=1");
        CHECK_U64(g_trial, i);
    }
    /* from there the file's records are read without it -- the next is
     * the first of them -- but for one in sixty-four, */
    CHECK_STR(both(unsettled, nullptr), "a=1 level=error x=1");
    CHECK_U64(g_trial, 1u << 8 | 8);
    unsigned looked = 0;
    for (unsigned i = 0; i < 640; i++) {
        CHECK_STR(both(unsettled, nullptr), "a=1 level=error x=1");
        looked += g_trial >> 8 == 0;
    }
    CHECK_U64(looked, 10);
    /* while one whose records it settles half the time is read with it. */
    g_trial = 0;
    looked  = 0;
    for (unsigned i = 0; i < 640; i++) {
        CHECK_STR(both(i % 2 ? unsettled : settled, nullptr),
                  i % 2 ? "a=1 level=error x=1" : "a=1 level=info");
        looked += g_trial < 8;
    }
    CHECK_U64(looked, 640);
    /* and a record it settles counts for it, twice over: one with another
     * value, and one with no such field. */
    g_trial = 7;
    CHECK_STR(both(settled, nullptr), "a=1 level=info");
    CHECK_U64(g_trial, 5);
    CHECK_STR(both(without, nullptr), "a=1");
    CHECK_U64(g_trial, 3);
    both(settled, nullptr);
    both(settled, nullptr);
    CHECK_U64(g_trial, 0);
    both(settled, nullptr);
    CHECK_U64(g_trial, 0);

    /* A field whose key is the first field's but for a byte past its
     * eighth is not that field. */
    must_load("edit:\n  - match: { field: \"request_path=/x\" }\n    set: { x: \"1\" }\n");
    program(&KNOWN);
    rec near = saying("m");
    put(&near, "request_pass", "/x");
    put(&near, "request_path", "/y");
    g_trial = 0;
    CHECK_STR(both(near, nullptr), "request_pass=/x request_path=/y");
    CHECK_U64(g_trial, 0);
    must_load("edit:\n  - match: { field: \"level=error\" }\n    set: { x: \"1\" }\n");
    program(&KNOWN);

    /* Whatever the file's word is, a record is left the same. */
    unsigned wrong = 0;
    for (unsigned t = 0; t <= UINT16_MAX; t++) {
        static const char *const LEFT[] = { "a=1 level=info", "a=1 level=error x=1", "a=1" };
        const rec *const         of[]   = { &settled, &unsettled, &without };
        for (size_t i = 0; i < _Countof(of); i++) {
            rec r   = *of[i];
            g_trial = (uint16_t)t;
            run(&r);
            wrong += strcmp(shown(&r), LEFT[i]) != 0 || r.changes != (i == 1);
        }
    }
    CHECK_U64(wrong, 0);

    /* Every kind of test of the one field, and what comes after them. */
    must_load("edit:\n"
              "  - match: { where: \"code >= 500 && code < 600\" }\n    set: { band: high }\n"
              "  - match: { field: \"code=404\" }\n    set: { missing: \"1\" }\n"
              "  - match: { field: \"code=403\" }\n    set: { refused: \"1\" }\n"
              "  - match: { field: \"code=4*\" }\n    set: { four: \"1\" }\n"
              "  - match: { where: \"code = *0*3\" }\n    set: { three: \"1\" }\n"
              "  - match: { where: \"code = 6* && user = a*\" }\n    set: { both: \"1\" }\n");
    program(&KNOWN);
    static const char *const CODES[] = { "503", "404", "403", "200", "abc", "", "4",
                                         "600", "5e2", "499.9", "0503", "x03" };
    unsigned                 won = 0, lost = 0;
    for (size_t i = 0; i <= _Countof(CODES); i++) {
        for (unsigned user = 0; user < 3; user++) {
            rec r = saying("m");
            put(&r, "z", "9");
            if (user)
                put(&r, "user", user == 1 ? "abc" : "zed");
            if (i < _Countof(CODES))
                put(&r, "code", CODES[i]);
            g_trial = 2;
            both(r, nullptr);
            won += g_trial == 0;
            lost += g_trial == 3;
        }
    }
    CHECK(won > 3);
    CHECK(lost > 20);
    g_trial = 0;
}

/* ------------------------------------------------- a number, read once -- */

/* The number a field's value spells is read once for the orderings of it
 * that follow one another: not past the field's value being set, and not
 * past the fields moving up into the room of those taken out. */
static void test_a_number_is_read_for_the_value_there(void)
{
    /* The rename is what keeps the second ordering from being asked
     * before the first rule's changes: `size` is what they leave. */
    must_load("edit:\n"
              "  - match: { where: \"code >= 500\" }\n"
              "    remove: [pad, more]\n"
              "    rename: { raw: size }\n"
              "    set: { added: \"1\" }\n"
              "  - match: { where: \"size >= 500\" }\n"
              "    set: { big: \"1\" }\n");
    program(&KNOWN);
    for (unsigned big = 0; big < 2; big++) {
        rec r = saying("m");
        put(&r, "pad", "p");
        put(&r, "code", "503");
        put(&r, "raw", big ? "900" : "100");
        put(&r, "more", "m");
        put(&r, "other", "o");
        /* A record that is full: the set makes room, and the field that was
         * third is where the second was. */
        rec         b       = r;
        route_input in      = input_of(&r);
        bool        plain   = true;
        g_trial             = 0;
        uint32_t    changes = edit_run(g_prog, &in, r.f, 5, &plain, &g_trial);
        r.n                 = in.field_count;
        CHECK_STR(shown(&r), big ? "code=503 size=900 other=o added=1 big=1"
                                 : "code=503 size=100 other=o added=1");
        CHECK_U64(changes, big ? 5 : 4);
        apply(&b, &KNOWN);
        CHECK_STR(shown(&b), big ? "code=503 size=900 other=o added=1 big=1"
                                 : "code=503 size=100 other=o added=1");
    }

    /* A value set between two orderings of one field. */
    must_load("edit:\n"
              "  - match: { where: \"code >= 500\" }\n    set: { a: \"1\" }\n"
              "  - match: { field: \"user=zed\" }\n    set: { code: \"200\" }\n"
              "  - match: { where: \"code >= 300\" }\n    set: { late: \"1\" }\n"
              "  - match: { field: \"user=abc\" }\n    rename: { other: code }\n"
              "  - match: { where: \"code < 100\" }\n    set: { low: \"1\" }\n");
    program(&KNOWN);
    static const char *const USERS[] = { nullptr, "zed", "abc", "x" };
    static const char *const CODES[] = { nullptr, "503", "350", "50", "abc" };
    for (size_t u = 0; u < _Countof(USERS); u++)
        for (size_t c = 0; c < _Countof(CODES); c++)
            for (size_t o = 0; o < _Countof(CODES); o++) {
                rec r = saying("m");
                if (CODES[c])
                    put(&r, "code", CODES[c]);
                if (USERS[u])
                    put(&r, "user", USERS[u]);
                if (CODES[o])
                    put(&r, "other", CODES[o]);
                g_trial = (uint16_t)(o % 2 ? 0 : 8);
                both(r, nullptr);
            }
    rec r = saying("m");
    put(&r, "code", "503");
    put(&r, "user", "zed");
    g_trial = 0;
    CHECK_STR(both(r, nullptr), "code=200 user=zed a=1");
    g_trial = 0;
}

/* ------------------------------------------ names removed by a pattern -- */

/* A pattern over names that is a beginning and a star is put to a field
 * whose name begins with its first byte, and any other pattern to every
 * field. */
static void test_patterns_take_the_names_they_match(void)
{
    static const char *const FIELDS[] = { "debug_a", "debug_", "debug", "$ebug_x", "Debug_x",
                                          "dx",      "d",      "a_bak", "_bak",    "bak",
                                          "x_1",     "x_12",   "kind",  "mind",    "nind",
                                          "tmpx",    "tm",     "\344ebug_x", "zz_bak" };
    static const struct {
        const char *remove, *left_out;
    } CASES[] = {
        { "\"debug_*\"", "debug_a debug_" },
        { "\"debug_*\", \"tm*\"", "debug_a debug_ tmpx tm" },
        { "\"debug_*\", \"*_bak\", \"x_?\"", "debug_a debug_ a_bak _bak x_1 zz_bak" },
        { "\"[k-m]*\", \"tmp*\"", "kind mind tmpx" },
        { "\"?ebug_*\", dx", "debug_a debug_ $ebug_x Debug_x dx \344ebug_x" },
        { "\"d*\", debug, kind", "debug_a debug_ debug dx d kind" },
    };
    for (size_t c = 0; c < _Countof(CASES); c++) {
        /* From every record, in the pass that finds its fields; from a
         * warning, by a step; and in that pass with steps behind it. */
        for (unsigned how = 0; how < 3; how++) {
            char text[512];
            snprintf(text, sizeof(text), "edit:\n  - %sremove: [%s]\n%s",
                     how == 1 ? "match: { min_severity: warn }\n    " : "", CASES[c].remove,
                     how == 2 ? "  - match: { field: \"dx=1\" }\n    set: { seen: \"1\" }\n" : "");
            must_load(text);
            program(&KNOWN);
            rec r = saying("m");
            r.sev = LOG_SEV_WARN;
            for (size_t i = 0; i < _Countof(FIELDS); i++)
                put(&r, FIELDS[i], "1");
            /* What is left out is every field the case names, and no other. */
            char   left[512] = "";
            size_t at        = 0;
            for (size_t i = 0; i < _Countof(FIELDS); i++) {
                char one[40];
                snprintf(one, sizeof(one), " %s ", FIELDS[i]);
                char all[160];
                snprintf(all, sizeof(all), " %s ", CASES[c].left_out);
                if (!strstr(all, one))
                    at += (size_t)snprintf(left + at, sizeof(left) - at, "%s%s=1", at ? " " : "",
                                           FIELDS[i]);
            }
            if (how == 2 && strstr(left, "dx=1"))
                snprintf(left + at, sizeof(left) - at, " seen=1");
            CHECK_STR(both(r, nullptr), left);
        }
    }

    /* A name a pattern takes that a rule then sets is there again. */
    must_load("edit:\n  - remove: [\"t*\"]\n  - set: { team: a }\n"
              "  - match: { field: \"trace\" }\n    set: { traced: \"1\" }\n");
    program(&KNOWN);
    rec r = saying("m");
    put(&r, "team", "old");
    put(&r, "trace", "1");
    put(&r, "a", "1");
    CHECK_STR(both(r, nullptr), "a=1 team=a");
}

void suite_edit(void)
{
    test_run("edit/remove-rename-set", test_remove_rename_set);
    test_run("edit/one-field-a-key", test_one_field_a_key);
    test_run("edit/order", test_order);
    test_run("edit/a-rule-sees-the-rules-before-it", test_a_rule_sees_the_rules_before_it);
    test_run("edit/names-that-are-not-plain", test_names_that_are_not_plain);
    test_run("edit/removal-patterns", test_removal_patterns);
    test_run("edit/a-full-record", test_a_full_record);
    test_run("edit/rules-of-other-pods-are-left-out", test_rules_of_other_pods_are_left_out);
    test_run("edit/rules-the-pod-settles-have-no-test", test_rules_the_pod_settles_have_no_test);
    test_run("edit/only-what-a-record-decides-is-tested",
             test_only_what_a_record_decides_is_tested);
    test_run("edit/tests-are-merged-and-ordered", test_tests_are_merged_and_ordered);
    test_run("edit/a-star-is-presence", test_a_star_is_presence);
    test_run("edit/a-pod-not-known-yet", test_a_pod_not_known_yet);
    test_run("edit/the-pod-is-asked-once", test_the_pod_is_asked_once);
    test_run("edit/refused", test_refused);
    test_run("edit/needs-the-pods", test_needs_the_pods);
    test_run("edit/rules-of-no-pod-are-one-program", test_rules_of_no_pod_are_one_program);
    test_run("edit/a-program-says-whether-it-asked-the-cache",
             test_a_program_says_whether_it_asked_the_cache);
    test_run("edit/numbers", test_numbers);
    test_run("edit/what-follows-is-so", test_what_follows_is_so);
    test_run("edit/what-follows-is-not-asked", test_what_follows_is_not_asked);
    test_run("edit/a-program-is-its-rules", test_a_program_is_its_rules);
    test_run("edit/a-key-is-found-by-its-length", test_a_key_is_found_by_its_length);
    test_run("edit/names-are-removed-together", test_names_are_removed_together);
    test_run("edit/the-first-field-is-looked-for-alone", test_the_first_field_is_looked_for_alone);
    test_run("edit/a-number-is-read-for-the-value-there",
             test_a_number_is_read_for_the_value_there);
    test_run("edit/patterns-take-the-names-they-match", test_patterns_take_the_names_they_match);
    if (g_cfg)
        config_free(g_cfg);
    g_cfg = nullptr;
    edit_work_free(&g_work);
    g_prog = nullptr;
}
