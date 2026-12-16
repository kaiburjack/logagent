/* test_edit.c -- the edit rules, and the program a file's are made into;
 * and the routing table, made into a program the same way.
 *
 * Two things are held here. What the rules do to a record's fields, case by
 * case: the order the fields are left in, what a rename does to the field
 * that had the name, what is a change and what is not. And that the program
 * made for a file (edit_program, cond.c) gives the answer the rules give
 * applied as they are written (edit_apply): for the cases written out, and
 * for tables, pods and records made at random -- a program reorders tests,
 * merges them, answers for the pod ahead of time and leaves rules out, and
 * each of those is right only if no record can tell.
 *
 * The routing table's program (route_program) is held the same way to the
 * table as it is written (route_lookup): the rule that takes a record is
 * the first it meets, whichever of the two is asked.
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
    r->sev         = in.severity;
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
    r->sev     = in.severity;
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
              "    rename: { usr: user }\n"
              "    set: { team: payments }\n");
    program(&KNOWN);

    rec r = saying("m");
    put(&r, "a", "1");
    put(&r, "trace", "t");
    put(&r, "debug_x", "x");
    put(&r, "usr", "ann");
    put(&r, "debug_y", "y");
    put(&r, "z", "9");
    run(&r);
    /* The fields that are left keep their order, a renamed one its place,
     * and one that was not there is put at the end. */
    CHECK_STR(shown(&r), "a=1 user=ann z=9 team=payments");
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
              "  - rename: { usr: user }\n"
              "    set: { env: live }\n");
    program(&KNOWN);

    rec r = saying("m");
    put(&r, "user", "bob");
    put(&r, "env", "dev");
    put(&r, "usr", "ann");
    run(&r);
    /* The renamed field is the one under the name; the one that had it is
     * gone. A field that is set keeps its place and has the value. */
    CHECK_STR(shown(&r), "env=live user=ann");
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

/* A record with no severity, a record whose severity was inferred or
 * written: the stream gives the first one, and a status code replaces any.
 * Both ways of applying the rules give the same. */
static void test_a_rule_sets_the_severity(void)
{
    must_load("edit:\n"
              "  - match: { stream: stderr }\n"
              "    default_severity: error\n"
              "  - match: { stream: stdout }\n"
              "    default_severity: info\n"
              "  - match: { field: \"status=5*\" }\n"
              "    severity: warning\n");
    program(&KNOWN);
    CHECK(g_steps > 1);
    static const struct {
        log_stream   stream;
        log_severity sev;
        const char  *status;
        log_severity want;
    } CASES[] = {
        { LOG_STREAM_STDOUT, LOG_SEV_UNKNOWN, nullptr, LOG_SEV_INFO },
        { LOG_STREAM_STDERR, LOG_SEV_UNKNOWN, nullptr, LOG_SEV_ERROR },
        { LOG_STREAM_STDERR, LOG_SEV_DEBUG, nullptr, LOG_SEV_DEBUG },
        { LOG_STREAM_STDOUT, LOG_SEV_FATAL, "200", LOG_SEV_FATAL },
        { LOG_STREAM_STDOUT, LOG_SEV_ERROR, "503", LOG_SEV_WARN },
        { LOG_STREAM_STDERR, LOG_SEV_UNKNOWN, "500", LOG_SEV_WARN },
        { LOG_STREAM_STDOUT, LOG_SEV_TRACE, "500", LOG_SEV_WARN },
    };
    for (size_t i = 0; i < _Countof(CASES); i++) {
        rec r    = saying("m");
        r.stream = CASES[i].stream;
        r.sev    = CASES[i].sev;
        if (CASES[i].status)
            put(&r, "status", CASES[i].status);
        rec a = r;
        run(&r);
        apply(&a, &KNOWN);
        CHECK_U64(r.sev, CASES[i].want);
        CHECK_U64(a.sev, CASES[i].want);
        /* A severity is not a field: the fields are as they were. */
        CHECK_U64(r.changes, 0);
        CHECK_U64(r.n, CASES[i].status ? 1 : 0);
    }
}

/* What a rule made the severity is what the rules after it ask about: a
 * min_severity, a where that names it, and a test of the stream and the
 * severity that came before the change is asked again. */
static void test_a_rule_sees_the_severity_set_before_it(void)
{
    must_load("edit:\n"
              "  - match: { min_severity: warn }\n"
              "    set: { before: \"1\" }\n"
              "  - match: { stream: stderr }\n"
              "    default_severity: error\n"
              "  - match: { field: \"status=503\" }\n"
              "    severity: debug\n"
              "  - match: { min_severity: warn }\n"
              "    set: { loud: \"1\" }\n"
              "  - match: { where: \"severity = debug\" }\n"
              "    set: { quiet: \"1\" }\n");
    program(&KNOWN);
    static const struct {
        log_stream   stream;
        log_severity sev;
        const char  *status;
        const char  *want;
    } CASES[] = {
        { LOG_STREAM_STDERR, LOG_SEV_UNKNOWN, nullptr, "loud=1" },
        { LOG_STREAM_STDOUT, LOG_SEV_UNKNOWN, nullptr, "" },
        { LOG_STREAM_STDERR, LOG_SEV_ERROR, nullptr, "before=1 loud=1" },
        { LOG_STREAM_STDERR, LOG_SEV_ERROR, "503", "status=503 before=1 quiet=1" },
        { LOG_STREAM_STDERR, LOG_SEV_UNKNOWN, "503", "status=503 quiet=1" },
        { LOG_STREAM_STDOUT, LOG_SEV_DEBUG, nullptr, "quiet=1" },
    };
    for (size_t i = 0; i < _Countof(CASES); i++) {
        rec r    = saying("m");
        r.stream = CASES[i].stream;
        r.sev    = CASES[i].sev;
        if (CASES[i].status)
            put(&r, "status", CASES[i].status);
        rec a = r;
        run(&r);
        apply(&a, &KNOWN);
        CHECK_STR(shown(&r), CASES[i].want);
        CHECK_STR(shown(&a), CASES[i].want);
    }
}

/* A change the severity is known to have had already is no step: after a
 * default for every record there is no record without one, and a second
 * default does nothing; nor does setting the one a record is known to
 * have. */
static void test_a_severity_known_is_not_set_again(void)
{
    must_load("edit:\n"
              "  - default_severity: info\n"
              "  - default_severity: error\n"
              "  - match: { stream: stderr }\n"
              "    severity: notice\n"
              "  - match: { stream: stderr }\n"
              "    severity: notice\n");
    program(&KNOWN);
    unsigned sets = 0;
    for (uint16_t i = 0, n = steps_run(); i < n; i++)
        sets += STEP(i).op == EDIT_SEVERITY;
    CHECK_U64(sets, 2);
    rec r = saying("m");
    r.sev = LOG_SEV_UNKNOWN;
    run(&r);
    CHECK_U64(r.sev, LOG_SEV_INFO);
    r        = saying("m");
    r.sev    = LOG_SEV_UNKNOWN;
    r.stream = LOG_STREAM_STDERR;
    run(&r);
    CHECK_U64(r.sev, LOG_SEV_NOTICE);
}

/* The severity is the stream's in a rule of only that: the program asks
 * nothing of the fields of a record for it. */
static void test_a_severity_alone_reads_no_field(void)
{
    must_load("edit:\n"
              "  - match: { stream: stderr }\n"
              "    default_severity: error\n");
    program(&KNOWN);
    rec r    = saying("m");
    r.sev    = LOG_SEV_UNKNOWN;
    r.stream = LOG_STREAM_STDERR;
    put(&r, "a", "1");
    run(&r);
    CHECK_U64(r.sev, LOG_SEV_ERROR);
    CHECK_STR(shown(&r), "a=1");
    rec o = saying("m");
    o.sev = LOG_SEV_UNKNOWN;
    run(&o);
    CHECK_U64(o.sev, LOG_SEV_UNKNOWN);
}

/* The severity a rule sets is no field of the record: its program is of
 * one shape whichever it sets. */
static void test_a_severity_is_no_fields(void)
{
    static const char *const SEVS[] = { "trace", "debug", "info",  "notice",
                                        "warn",  "error", "fatal" };
    static const char *const RULES[] = {
        "edit:\n  - match:\n      where: '(label.other = x || field[\"odd key\"] || !code || "
        "code = *)'\n    default_severity: ",
        "edit:\n  - match:\n      field: \"name=200\"\n      where: 'user != zed'\n"
        "    severity: ",
    };
    for (size_t r = 0; r < _Countof(RULES); r++) {
        cond_insn first[64];
        uint16_t  first_steps = 0;
        for (size_t v = 0; v < _Countof(SEVS); v++) {
            char text[512];
            snprintf(text, sizeof(text), "%s%s\n", RULES[r], SEVS[v]);
            must_load(text);
            program(&KNOWN);
            CHECK(g_steps > 1 && g_steps <= _Countof(first));
            if (g_steps <= 1 || g_steps > _Countof(first))
                return;
            if (!v) {
                first_steps = g_steps;
                memcpy(first, g_prog, g_steps * sizeof(*first));
                continue;
            }
            CHECK_U64(g_steps, first_steps);
            for (uint16_t i = 0; i < g_steps && i < first_steps; i++) {
                const cond_insn *a = &first[i], *b = &g_prog[i];
                CHECK(a->op == b->op && a->yes == b->yes && a->no == b->no &&
                      (a->op == EDIT_SEVERITY || a->n == b->n));
            }
        }
    }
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
    refused("edit:\n  - match: { namespace: a }\n", "default_severity");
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
    refused("edit:\n  - severity: loud\n", "is not a severity");
    refused("edit:\n  - default_severity: [info]\n", "is not a severity");
    refused("edit:\n  - severity: \"\"\n", "is not a severity");
    refused("edit:\n  - severity: info\n    default_severity: info\n", "not both");
    CHECK(load("edit:\n  - severity: WARNING\n"));
    CHECK(load("edit:\n  - match: { stream: stdout }\n    default_severity: info\n"));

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

/* A rule that could do nothing, or other than it reads, is refused when
 * the file is read. */
static void test_rules_that_cannot_do_what_they_say(void)
{
    /* What the parser takes as a record's severity, its time or its message
     * is never a field: a rule that removes or renames one would find none. */
    refused("edit:\n  - rename: { lvl: level }\n", "parse.json.severity_keys");
    refused("edit:\n  - remove: [severity]\n", "parse.json.severity_keys");
    refused("edit:\n  - remove: [ts]\n", "parse.json.time_keys");
    refused("edit:\n  - remove: [a, msg]\n", "parse.json.message_keys");
    refused("parse:\n  json:\n    severity_keys: [sev]\nedit:\n  - remove: [sev]\n",
            "parse.json.severity_keys");
    /* A name the rules give a field is one, whatever the parser calls it;
     * a pattern is over whatever fields there are; and a key the lists do
     * not have is a field like any other. */
    CHECK(load("edit:\n  - set: { level: high }\n  - remove: [level]\n"));
    CHECK(load("edit:\n  - rename: { sev: level }\n  - rename: { level: lev }\n"));
    CHECK(load("edit:\n  - remove: [\"l*\"]\n"));
    CHECK(load("parse:\n  json:\n    severity_keys: [sev]\nedit:\n  - rename: { lvl: rank }\n"));

    /* A name is as long as a key lifted out of a line can be, with nothing
     * in it a terminal would act on: for what is removed and what is
     * renamed as for what a field is called. */
    char text[1024], long_name[PARSE_MAX_KEY_BYTES + 2];
    memset(long_name, 'k', sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = '\0';
    snprintf(text, sizeof(text), "edit:\n  - remove: [%s]\n", long_name);
    refused(text, "1 to 128 bytes");
    snprintf(text, sizeof(text), "edit:\n  - rename: { %s: b }\n", long_name);
    refused(text, "1 to 128 bytes");
    refused("edit:\n  - remove: [\"a\\tb\"]\n", "1 to 128 bytes");
    refused("edit:\n  - rename: { \"a\\tb\": c }\n", "1 to 128 bytes");
    long_name[PARSE_MAX_KEY_BYTES] = '\0';
    snprintf(text, sizeof(text), "edit:\n  - remove: [%s]\n  - rename: { %s: b }\n", long_name,
             long_name);
    CHECK(load(text));

    /* Renames of one rule are made in the order written, and a value that
     * comes back to the name it had has moved nothing, at the cost of what
     * the names between held. */
    refused("edit:\n  - rename: { a: b, b: a }\n", "back to the name it had");
    refused("edit:\n  - rename: { a: b, x: y, b: c, c: a }\n", "back to the name it had");
    CHECK(load("edit:\n  - rename: { a: b, b: c }\n"));
    CHECK(load("edit:\n  - rename: { a: b, c: a }\n"));
    CHECK(load("edit:\n  - rename: { a: spare, b: a, spare: b }\n"));
    CHECK(load("edit:\n  - rename: { a: b }\n  - rename: { b: a }\n"));

    /* Room for what the rules add, however a name comes to be free again. */
    refused("parse:\n  json:\n    max_fields: 127\n"
            "edit:\n  - set: { a: \"1\" }\n  - rename: { a: b }\n  - set: { a: \"2\" }\n",
            "a record holds");
    CHECK(load("parse:\n  json:\n    max_fields: 126\n"
               "edit:\n  - set: { a: \"1\" }\n  - rename: { a: b }\n  - set: { a: \"2\" }\n"));
    CHECK(load("parse:\n  json:\n    max_fields: 127\n"
               "edit:\n  - set: { a: \"1\" }\n  - remove: [a]\n  - set: { a: \"2\" }\n"));
    /* Renamed onto a field that was set, it takes that one's place. */
    CHECK(load("parse:\n  json:\n    max_fields: 126\n"
               "edit:\n  - set: { a: \"1\", b: \"2\" }\n  - rename: { a: b }\n"
               "  - set: { a: \"3\" }\n"));
    refused("parse:\n  json:\n    max_fields: 127\n"
            "edit:\n  - set: { a: \"1\", b: \"2\" }\n  - rename: { a: b }\n"
            "  - set: { a: \"3\" }\n",
            "a record holds");
}

/* And the record the count is for: as many fields as a line may have, and
 * every set of the rules finds room. */
static void test_a_set_always_finds_room(void)
{
    must_load("parse:\n  json:\n    max_fields: 126\n"
              "edit:\n  - set: { a: \"1\" }\n  - rename: { a: b }\n  - set: { a: \"2\" }\n");
    program(&KNOWN);
    rec r = saying("m");
    char key[126][8];
    for (unsigned i = 0; i < 126; i++) {
        snprintf(key[i], sizeof(key[i]), "f%u", i);
        put(&r, key[i], "v");
    }
    run(&r);
    const char *all = shown(&r);
    CHECK(strstr(all, " b=1 a=2") != nullptr);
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

/* Whether the `n` bytes at `text` are anywhere in the `len` at `val`. */
static bool holds(const char *val, size_t len, const char *text, size_t n)
{
    for (size_t i = 0; i + n <= len; i++)
        if (memcmp(val + i, text, n) == 0)
            return true;
    return false;
}

/* Where an EDIT_PICK step of the program made last sends the record, read
 * from the words as edit.h lays them out and by no lookup: every rule of
 * every kind is put to the record, and the first behind the step whose
 * text it has is where it goes. */
static uint16_t pick_goes(const cond_insn *s, const rec *r)
{
    const edit_head  h     = edit_head_of(g_prog);
    const cond_insn *keys  = (const cond_insn *)(const void *)((const char *)g_prog + h.keys_at);
    const uint8_t   *words = (const uint8_t *)g_prog + h.slots_at;
    const unsigned   u     = (unsigned)(s - g_prog);
    unsigned         best  = s->no;

    for (unsigned d = 0; d < s->n; d++) {
        const uint8_t *kind  = words + 2 * ((size_t)s->yes + PICK_WORDS * d);
        const unsigned key   = cond_word(kind, PICK_W_KEY);
        const unsigned how   = cond_word(kind, PICK_W_HOW) >> 14;
        const unsigned bytes = cond_word(kind, PICK_W_HOW) & PICK_LEN_MAX;
        const unsigned mask  = cond_word(kind, PICK_W_MASK);
        const uint8_t *slots = words + 2 * (size_t)cond_word(kind, PICK_W_SLOTS);
        const char    *val   = r->msg;
        size_t         len   = strlen(r->msg);
        if (key != COND_NO_KEY) {
            const log_field *f = nullptr;
            for (uint32_t i = 0; i < r->n; i++)
                if (r->f[i].key_len == keys[key].n &&
                    memcmp(r->f[i].key, keys[key].key, r->f[i].key_len) == 0)
                    f = &r->f[i];
            if (!f)
                continue;
            val = f->val;
            len = f->val_len;
        }
        for (unsigned i = 0; i <= mask; i++)
            for (unsigned m = cond_word(slots, i); m; m = g_prog[m].no) {
                const char  *text = g_prog[m].arg;
                const size_t n    = g_prog[m].len;
                bool         can;
                if (how == PICK_WHOLE)
                    can = n == len && memcmp(text, val, n) == 0;
                else if (how == PICK_BEGINS)
                    can = n <= len && memcmp(text, val, n) == 0;
                else if (how == PICK_ENDS)
                    can = n <= len && memcmp(text, val + len - n, n) == 0;
                else
                    can = holds(val, len, text, bytes);
                if (can && g_prog[m].yes > u && g_prog[m].yes < best)
                    best = g_prog[m].yes;
            }
    }
    return (uint16_t)best;
}

/* How many tests the program made last asks of the record, a step that
 * looks a record's values up among the rules' being one. It is walked as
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
        if (s->op == EDIT_PICK) {
            n++;
            s = &g_prog[pick_goes(s, r)];
            continue;
        }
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

static int walk(const rec *r, bool *by_pick);

/* The rule the program made last has for the record by a walk of this
 * file's own, which is no part of what is tested: its place, or -1. */
static int walked(const rec *r)
{
    bool by_pick;
    return walk(r, &by_pick);
}

/* Whether the last step before the end of that walk that sent the record
 * anywhere but on was an EDIT_PICK: the rule that took it was found. */
static bool walked_by_pick(const rec *r)
{
    bool by_pick = false;
    return walk(r, &by_pick) >= 0 && by_pick;
}

static int walk(const rec *r, bool *by_pick)
{
    *by_pick = false;
    if (g_steps <= 1)
        return g_prog->op == EDIT_TAKE ? (int)g_prog->len : -1;
    const edit_head  h    = edit_head_of(g_prog);
    const cond_insn *keys = (const cond_insn *)(const void *)((const char *)g_prog + h.keys_at);
    const unsigned   bit  = cond_bit(r->stream, r->sev);

    for (const cond_insn *s = &g_prog[1];;) {
        if (s->op == EDIT_END)
            return -1;
        if (s->op == EDIT_TAKE)
            return (int)s->len;
        if (s->op == EDIT_PICK) {
            const uint16_t to = pick_goes(s, r);
            *by_pick          = to != s->no;
            s                 = &g_prog[to];
            continue;
        }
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
        [EDIT_SEVERITY] = "severity",
        [EDIT_REMOVE_KEYS] = "remove-keys", [EDIT_END] = "end",      [EDIT_HEAD] = "head",
        [EDIT_TAKE] = "take",          [EDIT_PICK] = "pick",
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
        if (s->op == EDIT_TAKE)
            fprintf(stderr, " rule %u", s->len);
        else if (s->op == EDIT_PICK)
            fprintf(stderr, " %u kinds", s->n);
        else if (cond_asks_fields(s->op) || (s->op >= COND_ACTS && s->op != EDIT_REMOVE_GLOB))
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

/* A rule's match block, at random. */
static size_t matching(char *out, size_t cap)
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
    return at;
}

/* An edit rule: a match block, and what it does to the fields. */
static size_t rule(char *out, size_t cap)
{
    static const char *const REMOVES[]    = { "code", "user", "\"x_*\"", "\"*\"", "status",
                                              "\"[a-m]*\"", "\"odd key\"", "team", "\"l?tency\"",
                                              "name", "x_a", "x_b", "\"na*\"", "even_key" };
    static const char *const RENAMES[]    = { "code: status", "user: code", "status: code",
                                              "name: \"Not Plain\"", "x_a: x_b", "team: squad",
                                              "\"odd key\": even_key", "latency: user" };
    static const char *const SETS[]       = { "team: a", "code: \"200\"", "\"Odd Name\": v",
                                              "status: \"\"", "x_c: c", "user: zed",
                                              "latency: \"150\"" };
    static const char *const SEVERITIES[] = { "trace", "info", "notice", "warn", "error",
                                              "fatal" };

    size_t at = matching(out, cap);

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
    if (!rnd(5)) {
        at += (size_t)snprintf(out + at, cap - at, "    %sseverity: %s\n",
                               rnd(2) ? "default_" : "", PICK(SEVERITIES));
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
    if (a->n != b->n || a->changes != b->changes || a->plain != b->plain || a->sev != b->sev)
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

/* ------------------------------------------ the routing table, a program -- */

/* The routing program made last is at g_prog, as an edit program is, with
 * g_steps its steps: the helpers above that walk a program walk this one. */
static uint16_t g_route_trial; /* what route_run keeps of a file's records */

/* The configuration whose routes are `routes`, a list under "routes:", to
 * the sinks a and b. */
static bool load_routes(const char *routes)
{
    static char text[(1 << 21) + 256];
    snprintf(text, sizeof(text),
             "enrich:\n  kubernetes:\n    enabled: true\n    namespaces: true\n"
             "sinks:\n"
             "  - { name: a, type: stdout }\n"
             "  - { name: b, type: stdout }\n"
             "%s",
             routes);
    if (g_cfg)
        config_free(g_cfg);
    g_err[0] = '\0';
    g_cfg    = config_parse(text, strlen(text), g_err, sizeof(g_err));
    return g_cfg != nullptr;
}

static void must_route(const char *routes)
{
    if (!load_routes(routes))
        test_failf(__FILE__, __LINE__, "did not load: %s\n%s", g_err, routes);
}

/* The routing program of the file of pod ID, as `pods` has that pod. */
static void routing_of(fake_pods *pods, const pod_identity *id)
{
    pod_meta m = meta_of(pods);
    g_prog  = &NOTHING;
    g_steps = 1;
    if (!g_cfg)
        return;
    g_steps = route_program(&g_cfg->routes, id, &m, &g_work);
    CHECK(g_steps > 0);
    if (g_steps)
        g_prog = g_work.prog;
    else
        g_steps = 1;
}

static void routing(fake_pods *pods)
{
    routing_of(pods, &ID);
}

/* The rule the program made last has for the record: its place, or -1. */
static int taken(rec *r)
{
    route_input in = input_of(r);
    uint32_t    to = g_steps > 1               ? route_run(g_prog, &in, &g_route_trial)
                     : g_prog->op == EDIT_TAKE ? g_prog->len
                                               : ROUTE_NO_RULE;
    return to == ROUTE_NO_RULE ? -1 : (int)to;
}

/* And the rule the table has for it, as it is written. */
static int written(rec *r, fake_pods *pods)
{
    pod_meta          m  = meta_of(pods);
    route_input       in = input_of(r);
    const route_rule *t  = g_cfg ? route_lookup(&g_cfg->routes, &in, &m) : nullptr;
    return t ? (int)(t - g_cfg->routes.rules) : -1;
}

/* Both, which are one answer: that, or -2 where they are not. */
static int routed_to(rec r, fake_pods *pods)
{
    int got = taken(&r), want = written(&r, pods), stepped = walked(&r);
    if (got != want)
        test_failf(__FILE__, __LINE__, "the program says rule %d, the table rule %d", got, want);
    if (stepped != want)
        test_failf(__FILE__, __LINE__, "the program, walked, says rule %d, the table rule %d",
                   stepped, want);
    return got == want && stepped == want ? got : -2;
}

static rec at_severity(log_severity sev, const char *msg)
{
    rec r = saying(msg);
    r.sev = sev;
    return r;
}

static rec having(const char *key, const char *val)
{
    rec r = saying("m");
    put(&r, key, val);
    return r;
}

/* What a file's path and its pod settle is settled when the program is
 * made: where that is all the table asks, every record of the file is one
 * rule's, and there is nothing to run. */
static void test_a_file_one_rule_takes_has_no_program(void)
{
    must_route("routes:\n"
               "  - { match: { namespace: web }, sinks: [b] }\n"
               "  - { match: { namespace: \"pay*\", label: \"tier=prod\" }, sinks: [a, b] }\n"
               "  - { match: { container: api }, action: drop }\n"
               "  - { match: {}, sinks: [a] }\n");
    routing(&KNOWN);
    CHECK_U64(g_steps, 1);
    CHECK(g_prog->op == EDIT_TAKE);
    CHECK_U64(g_prog->len, 1);
    CHECK(routed_to(saying("m"), &KNOWN) == 1);
    CHECK(g_work.asked_pod);

    /* A pod the cache does not know meets no rule that asks of it, and
     * routing does not wait: the next rule has the file. */
    fake_pods unknown = { .known = false };
    routing(&unknown);
    CHECK_U64(g_steps, 1);
    CHECK(routed_to(saying("m"), &unknown) == 2);

    fake_pods debug = KNOWN;
    debug.tier      = "debug";
    routing(&debug);
    CHECK(routed_to(saying("m"), &debug) == 2);

    ID.container = (char *)"proxy";
    routing(&debug);
    CHECK_U64(g_steps, 1);
    CHECK(routed_to(saying("m"), &debug) == 3);
    ID.container = (char *)"api";

    /* A table with no rule for the file: no record of it is anybody's. */
    must_route("routes:\n"
               "  - { match: { namespace: web }, sinks: [b] }\n"
               "  - { match: { container: proxy, min_severity: warn }, sinks: [a] }\n");
    routing(&KNOWN);
    CHECK_U64(g_steps, 1);
    CHECK(g_prog->op == EDIT_END);
    CHECK(routed_to(at_severity(LOG_SEV_ERROR, "m"), &KNOWN) == -1);
    /* Nothing was asked of the cache: the program is the file's whatever
     * the cache comes to say. */
    CHECK(!g_work.asked_pod);
}

/* The first rule a record meets is its rule, and what is behind a rule
 * that every record of the file meets is not in the program. */
static void test_the_first_rule_met_takes_the_record(void)
{
    must_route("routes:\n"
               "  - { match: { namespace: web }, sinks: [b] }\n"
               "  - { match: { min_severity: error }, sinks: [a, b] }\n"
               "  - { match: { field: \"path=/healthz*\" }, action: drop }\n"
               "  - { match: { message: \"*timeout*\" }, sinks: [b] }\n"
               "  - { match: { namespace: payments }, sinks: [a] }\n"
               "  - { match: { field: \"user=root\" }, sinks: [b] }\n"
               "  - { match: {}, sinks: [a, b] }\n");
    routing(&KNOWN);
    CHECK(g_steps > 1);
    /* Three rules ask something of a record; the two behind the one that
     * takes whatever is left ask nothing. */
    CHECK_U64(tests_run(), 3);
    unsigned takes = 0;
    for (uint16_t i = 0, n = steps_run(); i < n; i++)
        takes += STEP(i).op == EDIT_TAKE;
    CHECK_U64(takes, 4);

    rec r = at_severity(LOG_SEV_ERROR, "request timeout");
    put(&r, "path", "/healthz");
    CHECK(routed_to(r, &KNOWN) == 1);
    r.sev = LOG_SEV_INFO;
    CHECK(routed_to(r, &KNOWN) == 2);
    r.n = 0;
    CHECK(routed_to(r, &KNOWN) == 3);
    CHECK(routed_to(saying("all is well"), &KNOWN) == 4);
    CHECK(routed_to(having("user", "root"), &KNOWN) == 4);
    CHECK(routed_to(having("path", "/api/orders"), &KNOWN) == 4);
    /* A record its severity settles is asked nothing else. */
    r = at_severity(LOG_SEV_FATAL, "m");
    CHECK_U64(asked(&r), 1);

    /* With no rule for what is left, such a record is nobody's. */
    must_route("routes:\n"
               "  - { match: { min_severity: error }, sinks: [a, b] }\n"
               "  - { match: { field: \"path=/healthz*\" }, action: drop }\n");
    routing(&KNOWN);
    CHECK(routed_to(at_severity(LOG_SEV_ERROR, "m"), &KNOWN) == 0);
    CHECK(routed_to(having("path", "/healthz"), &KNOWN) == 1);
    CHECK(routed_to(having("path", "/api"), &KNOWN) == -1);
    CHECK(routed_to(saying("m"), &KNOWN) == -1);
}

/* What the rules before have settled of a record is not asked by the rules
 * after: a record a rule did not take is known not to meet it. */
static void test_a_rule_asks_what_the_rules_before_left(void)
{
    must_route("routes:\n"
               "  - { match: { field: \"kind=probe\" }, action: drop }\n"
               "  - { match: { field: \"kind=probe\", min_severity: warn }, sinks: [b] }\n"
               "  - { match: { where: \"kind = probe || code >= 500\" }, sinks: [a, b] }\n"
               "  - { match: { where: \"code >= 400\" }, sinks: [b] }\n"
               "  - { match: {}, sinks: [a] }\n");
    routing(&KNOWN);
    if (getenv("EDIT_TEST_SAYS"))
        listed();
    /* The second rule is one no record comes to; the third asks of the
     * code alone; the fourth, of a record that has no code, nothing. */
    CHECK_U64(tests_run(), 3);
    rec r = having("kind", "probe");
    CHECK_U64(asked(&r), 1);
    CHECK(routed_to(r, &KNOWN) == 0);
    r = having("kind", "request");
    put(&r, "code", "503");
    CHECK_U64(asked(&r), 2);
    CHECK(routed_to(r, &KNOWN) == 2);
    r = having("code", "404");
    CHECK_U64(asked(&r), 3);
    CHECK(routed_to(r, &KNOWN) == 3);
    r = having("code", "200");
    CHECK(routed_to(r, &KNOWN) == 4);
    r = saying("m");
    CHECK_U64(asked(&r), 2);
    CHECK(routed_to(r, &KNOWN) == 4);
}

/* The steps of the program made last that are of the kind. */
static unsigned steps_of(uint8_t op)
{
    unsigned n = 0;
    for (uint16_t i = 0, steps = steps_run(); i < steps; i++)
        n += STEP(i).op == op;
    return n;
}

/* How many kinds of value the EDIT_PICK steps of the program made last
 * look up, 0 where it has no such step, and the key of the first. */
static unsigned kinds_picked(const char **key)
{
    const edit_head  h    = edit_head_of(g_prog);
    const cond_insn *keys = (const cond_insn *)(const void *)((const char *)g_prog + h.keys_at);
    for (uint16_t i = 0, steps = steps_run(); i < steps; i++) {
        const cond_insn *s = &STEP(i);
        if (s->op != EDIT_PICK)
            continue;
        const uint8_t *words = (const uint8_t *)g_prog + h.slots_at;
        const unsigned k     = cond_word(words, s->yes);
        if (key)
            *key = k == COND_NO_KEY ? "(message)" : keys[k].key;
        /* The kinds are as edit.h lays them out, which the run goes by:
         * in the order of their first rules; the rules of each one after
         * another in the table's order, from its first to its last, and
         * every one of them in a slot; the lengths of beginnings and of
         * ends shortest first, with every rule's among them. */
        unsigned before = 0;
        for (unsigned d = 0; d < s->n; d++) {
            const uint8_t *kind  = words + 2 * ((size_t)s->yes + PICK_WORDS * d);
            const unsigned how   = cond_word(kind, PICK_W_HOW) >> 14;
            const unsigned bytes = cond_word(kind, PICK_W_HOW) & PICK_LEN_MAX;
            const unsigned mask  = cond_word(kind, PICK_W_MASK);
            const uint8_t *slots = words + 2 * (size_t)cond_word(kind, PICK_W_SLOTS);
            const uint8_t *lens  = words + 2 * (size_t)cond_word(kind, PICK_W_LENS);
            const bool     sized = how == PICK_BEGINS || how == PICK_ENDS;
            unsigned       m = cond_word(kind, PICK_W_FIRST), last = 0, rules = 0, slotted = 0;
            bool           well = m != 0 && g_prog[m].yes == cond_word(kind, PICK_W_LOW) &&
                                  g_prog[m].yes >= before;
            before = cond_word(kind, PICK_W_LOW);
            for (; m; m = g_prog[m].more, rules++) {
                well = well && g_prog[m].yes >= last && g_prog[m].flags == how;
                last = g_prog[m].yes;
                bool among = !sized;
                for (unsigned l = 0; l < bytes && sized; l++)
                    among |= cond_word(lens, l) == g_prog[m].len;
                well = well && among && (how != PICK_HOLDS || g_prog[m].len == bytes);
            }
            well = well && last == cond_word(kind, PICK_W_HIGH);
            for (unsigned l = 1; l < bytes && sized; l++)
                well = well && cond_word(lens, l - 1) < cond_word(lens, l);
            for (unsigned at = 0; at <= mask; at++)
                for (m = cond_word(slots, at); m; m = g_prog[m].no)
                    slotted++;
            CHECK(well);
            CHECK_U64(slotted, rules);
        }
        return s->n;
    }
    return 0;
}

/* A rule a tenant, a rule a logger: the field is looked up among the
 * values once, however many rules there are. */
static void test_a_rule_a_value_is_one_lookup(void)
{
    static char text[1 << 14];
    size_t      at = (size_t)snprintf(text, sizeof(text), "routes:\n");
    for (unsigned i = 0; i < 40; i++)
        at += (size_t)snprintf(text + at, sizeof(text) - at,
                               "  - { match: { field: \"tenant=t%u\" }, %s }\n", i,
                               i % 5 == 0 ? "action: drop" : i % 2 ? "sinks: [a]" : "sinks: [b]");
    snprintf(text + at, sizeof(text) - at, "  - { match: {}, sinks: [a, b] }\n");
    must_route(text);
    routing(&KNOWN);
    /* One step that finds the rule, and behind it nothing but the rules:
     * no test is left of the forty. */
    CHECK_U64(steps_of(EDIT_PICK), 1);
    CHECK_U64(kinds_picked(nullptr), 1);
    CHECK_U64(tests_run(), 0);
    CHECK_U64(steps_of(EDIT_TAKE), 41);
    for (unsigned i = 0; i < 40; i++) {
        char tenant[8];
        snprintf(tenant, sizeof(tenant), "t%u", i);
        rec r = having("tenant", tenant);
        CHECK_U64(asked(&r), 1);
        CHECK(routed_to(r, &KNOWN) == (int)i);
    }
    CHECK(routed_to(having("tenant", "t40"), &KNOWN) == 40);
    CHECK(routed_to(having("tenant", ""), &KNOWN) == 40);
    CHECK(routed_to(having("other", "t3"), &KNOWN) == 40);
    CHECK(routed_to(saying("m"), &KNOWN) == 40);
}

/* Rules for the values of several fields, one after another in any order,
 * are one row: a record is asked once what values it has, and is the first
 * rule's in the table's order that it has the value of -- not the first
 * rule's of the first field looked at. */
static void test_rules_of_several_fields_are_found_together(void)
{
    static char text[1 << 15];
    size_t      at = (size_t)snprintf(text, sizeof(text), "routes:\n");
    for (unsigned i = 0; i < 90; i++) {
        if (i % 3 == 0)
            at += (size_t)snprintf(text + at, sizeof(text) - at,
                                   "  - { match: { field: \"tenant=t%u\", min_severity: warn }, "
                                   "sinks: [a] }\n",
                                   i);
        else if (i % 3 == 1)
            at += (size_t)snprintf(text + at, sizeof(text) - at,
                                   "  - { match: { where: \"method = POST && code = %u\" }, "
                                   "sinks: [b] }\n",
                                   400 + i);
        else
            at += (size_t)snprintf(text + at, sizeof(text) - at,
                                   "  - { match: { field: \"logger=l%u\" }, sinks: [a, b] }\n", i);
    }
    snprintf(text + at, sizeof(text) - at, "  - { match: {}, sinks: [a] }\n");
    must_route(text);
    routing(&KNOWN);
    if (getenv("EDIT_TEST_SAYS"))
        listed();
    /* Found by the tenant, the code -- which tells the rules apart, as the
     * method does not -- and the logger. */
    const char *key = nullptr;
    CHECK_U64(kinds_picked(&key), 3);
    CHECK(steps_of(EDIT_PICK) > 0);
    CHECK_U64(steps_of(COND_FIELD_IS), 30); /* the method, of each rule that asks it */

    /* The last rule of each field: found, and its other test put. */
    rec r = having("logger", "l89");
    CHECK(routed_to(r, &KNOWN) == 89);
    CHECK_U64(asked(&r), 1);
    r = having("code", "488");
    put(&r, "method", "POST");
    CHECK(routed_to(r, &KNOWN) == 88);
    CHECK_U64(asked(&r), 2);
    r     = having("tenant", "t87");
    r.sev = LOG_SEV_ERROR;
    CHECK(routed_to(r, &KNOWN) == 87);
    CHECK_U64(asked(&r), 2);

    /* A record that has the values of several rules is the first one's,
     * whichever field that rule is for. */
    r = having("logger", "l50");
    put(&r, "tenant", "t60");
    put(&r, "code", "440");
    put(&r, "method", "POST");
    r.sev = LOG_SEV_ERROR;
    CHECK(routed_to(r, &KNOWN) == 40);
    r = having("tenant", "t60");
    put(&r, "logger", "l50");
    put(&r, "code", "470");
    put(&r, "method", "POST");
    r.sev = LOG_SEV_ERROR;
    CHECK(routed_to(r, &KNOWN) == 50);
    /* The rule found whose other test fails is passed: on to the next the
     * record has a value of, and with none to what is behind the row. */
    r = having("tenant", "t60");
    put(&r, "logger", "l74");
    put(&r, "code", "470");
    put(&r, "method", "GET");
    r.sev = LOG_SEV_INFO;
    CHECK(routed_to(r, &KNOWN) == 74);
    CHECK_U64(asked(&r), 5); /* the lookup; t60 and its severity; 470 and its method; l74 */
    r = having("tenant", "t60");
    CHECK(routed_to(r, &KNOWN) == 90);
    r = having("tenant", "t61"); /* no rule's: 61 is a code rule's place */
    CHECK(routed_to(r, &KNOWN) == 90);
    CHECK_U64(asked(&r), 1);
    CHECK(routed_to(saying("m"), &KNOWN) == 90);
}

/* Rules for the beginnings of a field are found as rules for its values
 * are: a path under two of them is the first one's, the longer or the
 * shorter. And a value that is asked for whole beside them. */
static void test_rules_for_beginnings_are_found(void)
{
    must_route("routes:\n"
               "  - { match: { field: \"path=/api/v1/orders/*\" }, sinks: [a] }\n"
               "  - { match: { field: \"path=/api/v1/*\" }, sinks: [b] }\n"
               "  - { match: { field: \"path=/api/v2/*\", min_severity: error }, sinks: [a] }\n"
               "  - { match: { field: \"path=/api/*\" }, sinks: [a, b] }\n"
               "  - { match: { field: \"path=/api/v2/*\" }, sinks: [b] }\n"
               "  - { match: { field: \"path=/healthz\" }, action: drop }\n"
               "  - { match: { field: \"path=/health*\" }, sinks: [b] }\n"
               "  - { match: { field: \"path=/api/v1/orders/7\" }, sinks: [a] }\n"
               "  - { match: {}, sinks: [a] }\n");
    routing(&KNOWN);
    if (getenv("EDIT_TEST_SAYS"))
        listed();
    /* The whole value; and a beginning, of four lengths. */
    CHECK_U64(kinds_picked(nullptr), 2);
    CHECK(routed_to(having("path", "/api/v1/orders/7"), &KNOWN) == 0);
    CHECK(routed_to(having("path", "/api/v1/orders/"), &KNOWN) == 0);
    CHECK(routed_to(having("path", "/api/v1/orders"), &KNOWN) == 1);
    CHECK(routed_to(having("path", "/api/v1/"), &KNOWN) == 1);
    CHECK(routed_to(having("path", "/api/v1"), &KNOWN) == 3);
    rec r = having("path", "/api/v2/x");
    CHECK(routed_to(r, &KNOWN) == 3); /* the shorter beginning is the earlier rule */
    r.sev = LOG_SEV_ERROR;
    CHECK(routed_to(r, &KNOWN) == 2);
    CHECK(routed_to(having("path", "/api/"), &KNOWN) == 3);
    CHECK(routed_to(having("path", "/api"), &KNOWN) == 8);
    CHECK(routed_to(having("path", "/healthz"), &KNOWN) == 5);
    CHECK(routed_to(having("path", "/healthzz"), &KNOWN) == 6);
    CHECK(routed_to(having("path", "/health"), &KNOWN) == 6);
    CHECK(routed_to(having("path", "/healt"), &KNOWN) == 8);
    CHECK(routed_to(having("path", ""), &KNOWN) == 8);
    CHECK(routed_to(having("other", "/api/v1/x"), &KNOWN) == 8);
    CHECK(routed_to(saying("m"), &KNOWN) == 8);

    /* The message's values and beginnings, the same. */
    must_route("routes:\n"
               "  - { match: { message: \"GET /healthz\" }, action: drop }\n"
               "  - { match: { message: \"GET *\", min_severity: warn }, sinks: [b] }\n"
               "  - { match: { message: \"POST *\" }, sinks: [a, b] }\n"
               "  - { match: { message: \"GET /api/*\" }, sinks: [b] }\n"
               "  - { match: { message: \"shutdown\" }, action: drop }\n"
               "  - { match: {}, sinks: [a] }\n");
    routing(&KNOWN);
    const char *key = nullptr;
    CHECK_U64(kinds_picked(&key), 2);
    CHECK_STR(key, "(message)");
    CHECK(routed_to(saying("GET /healthz"), &KNOWN) == 0);
    CHECK(routed_to(saying("GET /api/orders"), &KNOWN) == 3);
    CHECK(routed_to(at_severity(LOG_SEV_ERROR, "GET /api/orders"), &KNOWN) == 1);
    CHECK(routed_to(saying("GET /healthz2"), &KNOWN) == 5);
    CHECK(routed_to(saying("POST /api/orders"), &KNOWN) == 2);
    CHECK(routed_to(saying("shutdown"), &KNOWN) == 4);
    CHECK(routed_to(saying("shutdown now"), &KNOWN) == 5);
    CHECK(routed_to(saying(""), &KNOWN) == 5);
    CHECK(routed_to(saying("PUT /api"), &KNOWN) == 5);
}

/* Rules for a phrase in the message are found by reading the message once
 * for all of them: a message is the first rule's whose phrase it holds,
 * wherever in it the phrases are. */
static void test_rules_for_a_phrase_are_found(void)
{
    static const char *const PHRASES[] = {
        "connection refused", "timeout while",  "disk full",           "out of memory",
        "permission denied",  "no route to host", "broken pipe",       "too many open files",
        "deadline exceeded",  "quota exceeded", "err",                 "not found",
    };
    static char text[1 << 13];
    size_t      at = (size_t)snprintf(text, sizeof(text), "routes:\n");
    for (unsigned i = 0; i < _Countof(PHRASES); i++)
        at += (size_t)snprintf(text + at, sizeof(text) - at,
                               "  - { match: { message: \"*%s*\"%s }, sinks: [%s] }\n", PHRASES[i],
                               i == 5 ? ", min_severity: error" : "", i % 2 ? "a" : "b");
    snprintf(text + at, sizeof(text) - at, "  - { match: {}, sinks: [a, b] }\n");
    must_route(text);
    routing(&KNOWN);
    if (getenv("EDIT_TEST_SAYS"))
        listed();
    const char *key = nullptr;
    CHECK_U64(kinds_picked(&key), 1);
    CHECK_STR(key, "(message)");
    for (unsigned i = 0; i < _Countof(PHRASES); i++) {
        char msg[96];
        snprintf(msg, sizeof(msg), "pid 7: %s (again)", PHRASES[i]);
        CHECK(routed_to(at_severity(LOG_SEV_ERROR, msg), &KNOWN) == (int)i);
        CHECK(routed_to(at_severity(LOG_SEV_ERROR, PHRASES[i]), &KNOWN) == (int)i);
    }
    /* The lookup, and the pattern of the one rule found. */
    rec r = saying("write failed: disk full");
    CHECK_U64(asked(&r), 2);
    r = saying("all is well");
    CHECK(routed_to(r, &KNOWN) == 12);
    CHECK_U64(asked(&r), 1);
    CHECK(routed_to(saying(""), &KNOWN) == 12);
    CHECK(routed_to(saying("er"), &KNOWN) == 12);
    /* Two phrases: the earlier rule's, whichever comes first in the text. */
    CHECK(routed_to(saying("disk full: broken pipe"), &KNOWN) == 2);
    CHECK(routed_to(saying("broken pipe, then disk full"), &KNOWN) == 2);
    /* A phrase's first bytes are not the phrase. */
    CHECK(routed_to(saying("disconnected"), &KNOWN) == 12);
    CHECK(routed_to(saying("disconnected by a broken pipe"), &KNOWN) == 6);
    /* The rule found whose other test fails is passed. */
    CHECK(routed_to(saying("no route to host"), &KNOWN) == 12);
    CHECK(routed_to(saying("no route to host: not found"), &KNOWN) == 11);
    CHECK(routed_to(at_severity(LOG_SEV_FATAL, "no route to host: not found"), &KNOWN) == 5);
    /* More phrases in one message than a record is kept at: every rule in
     * its turn, and the first is still the one. */
    static const char ALL[] =
        "connection refused timeout while disk full out of memory permission denied "
        "broken pipe too many open files deadline exceeded quota exceeded not found";
    CHECK(routed_to(saying(ALL), &KNOWN) == 0);
    CHECK(routed_to(saying(ALL + strlen("connection refused ")), &KNOWN) == 1);
    /* And as many beginnings of phrases, with one phrase whole. */
    CHECK(routed_to(saying("con tim dis out per no  bro too dea quota exceeded"), &KNOWN) == 9);
    CHECK(routed_to(saying("con tim dis out per no  bro too dea quo not"), &KNOWN) == 12);

    /* A field's values likewise, and a piece too short to be found by is a
     * rule tried in its turn, between the rows either side of it. */
    at = (size_t)snprintf(text, sizeof(text), "routes:\n");
    for (unsigned i = 0; i < _Countof(PHRASES); i++)
        at += (size_t)snprintf(text + at, sizeof(text) - at,
                               "  - { match: { field: \"reason=*%s*\" }, sinks: [a] }\n",
                               i == 6 ? "ab" : PHRASES[i]);
    must_route(text);
    routing(&KNOWN);
    CHECK_U64(kinds_picked(&key), 1);
    CHECK_STR(key, "reason");
    /* Before each of the two rows, and behind each rule of a row but its
     * last: a rule found by a piece can still fail its pattern. */
    CHECK_U64(steps_of(EDIT_PICK), 11);
    CHECK(routed_to(having("reason", "the disk full"), &KNOWN) == 2);
    CHECK(routed_to(having("reason", "cab: quota exceeded"), &KNOWN) == 6);
    CHECK(routed_to(having("reason", "cab: disk full"), &KNOWN) == 2);
    CHECK(routed_to(having("reason", "quota exceeded"), &KNOWN) == 9);
    CHECK(routed_to(having("reason", "fine"), &KNOWN) == -1);
    CHECK(routed_to(having("other", "disk full"), &KNOWN) == -1);
    CHECK(routed_to(saying("disk full"), &KNOWN) == -1);

    /* Phrases that begin alike are found apart: each by bytes of its own
     * that the others do not have, and a message is put to the one rule
     * whose phrase it holds, not to every rule for a "connection". */
    static const char *const ALIKE[] = {
        "connection refused", "connection reset",   "connection timed out",
        "connection closed",  "connection aborted", "connection lost",
        "connection error",   "connection denied",  "connection failed",
    };
    at = (size_t)snprintf(text, sizeof(text), "routes:\n");
    for (unsigned i = 0; i < _Countof(ALIKE); i++)
        at += (size_t)snprintf(text + at, sizeof(text) - at,
                               "  - { match: { message: \"*%s*\" }, sinks: [a] }\n", ALIKE[i]);
    must_route(text);
    routing(&KNOWN);
    CHECK_U64(kinds_picked(&key), 1);
    for (unsigned i = 0; i < _Countof(ALIKE); i++) {
        char msg[96];
        snprintf(msg, sizeof(msg), "upstream: %s (10.0.0.7:5432)", ALIKE[i]);
        r = saying(msg);
        CHECK(routed_to(r, &KNOWN) == (int)i);
        CHECK_U64(asked(&r), 2);
    }
    r = saying("connection established");
    CHECK(routed_to(r, &KNOWN) == -1);
    CHECK_U64(asked(&r), 1);

    /* A few such rules are not worth reading the message for: seven are
     * tests in a row, and eight are found. */
    for (unsigned n = 7; n <= 8; n++) {
        at = (size_t)snprintf(text, sizeof(text), "routes:\n");
        for (unsigned i = 0; i < n; i++)
            at += (size_t)snprintf(text + at, sizeof(text) - at,
                                   "  - { match: { message: \"*%s*\" }, sinks: [a] }\n",
                                   PHRASES[i]);
        must_route(text);
        routing(&KNOWN);
        CHECK(n == 8 ? steps_of(EDIT_PICK) > 0 : steps_of(EDIT_PICK) == 0);
        CHECK_U64(tests_run(), n);
        CHECK(routed_to(saying("a broken pipe"), &KNOWN) == 6);
        CHECK(routed_to(saying("quota exceeded"), &KNOWN) == -1);
    }
}

/* A row of rules is worth a lookup from four on: three are tried in their
 * turn. */
static void test_a_row_is_found_from_four_rules_on(void)
{
    for (unsigned n = 3; n <= 4; n++) {
        char   text[512];
        size_t at = (size_t)snprintf(text, sizeof(text), "routes:\n");
        for (unsigned i = 0; i < n; i++)
            at += (size_t)snprintf(text + at, sizeof(text) - at,
                                   "  - { match: { field: \"tenant=t%u\" }, sinks: [a] }\n", i);
        must_route(text);
        routing(&KNOWN);
        CHECK_U64(steps_of(EDIT_PICK), n == 4 ? 1 : 0);
        CHECK_U64(tests_run(), n == 4 ? 0 : 3);
        CHECK(routed_to(having("tenant", "t2"), &KNOWN) == 2);
        CHECK(routed_to(having("tenant", "t9"), &KNOWN) == -1);
    }
}

/* And rules for how a value ends, or begins and ends: found by the end,
 * and the pattern put to the record that has it. */
static void test_rules_for_an_end_are_found(void)
{
    must_route("routes:\n"
               "  - { match: { field: \"host=*.internal.example.com\" }, sinks: [a] }\n"
               "  - { match: { field: \"host=*.example.com\", min_severity: warn }, sinks: [b] }\n"
               "  - { match: { field: \"host=*.example.org\" }, sinks: [a, b] }\n"
               "  - { match: { field: \"host=*.example.com\" }, sinks: [a] }\n"
               "  - { match: { field: \"host=db-*.example.net\" }, action: drop }\n"
               "  - { match: { field: \"host=*.local\" }, sinks: [b] }\n"
               "  - { match: {}, sinks: [a] }\n");
    routing(&KNOWN);
    if (getenv("EDIT_TEST_SAYS"))
        listed();
    /* Ends, of three lengths: the rule that begins "db-" is found by its
     * end as well, which is one of more texts than its beginning. */
    CHECK_U64(kinds_picked(nullptr), 1);
    CHECK(routed_to(having("host", "a.internal.example.com"), &KNOWN) == 0);
    rec r = having("host", "a.example.com");
    CHECK(routed_to(r, &KNOWN) == 3);
    /* The lookup; the severity the first rule found asks for; the step
     * behind that rule; the pattern of the second. */
    CHECK_U64(asked(&r), 4);
    r.sev = LOG_SEV_WARN;
    CHECK(routed_to(r, &KNOWN) == 1);
    CHECK(routed_to(having("host", "x.example.org"), &KNOWN) == 2);
    CHECK(routed_to(having("host", "db-1.example.net"), &KNOWN) == 4);
    CHECK(routed_to(having("host", "web-1.example.net"), &KNOWN) == 6);
    CHECK(routed_to(having("host", "a.local"), &KNOWN) == 5);
    CHECK(routed_to(having("host", ".example.com"), &KNOWN) == 3);
    CHECK(routed_to(having("host", "example.com"), &KNOWN) == 6);
    CHECK(routed_to(having("host", "local"), &KNOWN) == 6);
    CHECK(routed_to(having("host", ""), &KNOWN) == 6);
    CHECK(routed_to(saying("a.example.com"), &KNOWN) == 6);
}

/* A table of thousands of rules is a program, and a record of the last of
 * them is asked no more than one of the first. One too long for a program
 * is none: tried as it is written. */
static void test_a_table_of_thousands(void)
{
    static char text[1 << 21];
    size_t      at = (size_t)snprintf(text, sizeof(text), "routes:\n");
    for (unsigned i = 0; i < 3000; i++) {
        if (i % 3 == 0)
            at += (size_t)snprintf(text + at, sizeof(text) - at,
                                   "  - { match: { field: \"tenant=t%u\" }, sinks: [a] }\n", i);
        else if (i % 3 == 1)
            at += (size_t)snprintf(text + at, sizeof(text) - at,
                                   "  - { match: { field: \"path=/svc%u/*\" }, sinks: [b] }\n", i);
        else
            at += (size_t)snprintf(text + at, sizeof(text) - at,
                                   "  - { match: { message: \"*phrase%u.*\" }, action: drop }\n",
                                   i);
    }
    must_route(text);
    routing(&KNOWN);
    CHECK(g_steps > 3000);
    CHECK_U64(tests_run(), 1000); /* the patterns of the phrases, each behind the step that finds it */
    static const unsigned AT[] = { 0, 1, 2, 1500, 1501, 1502, 2997, 2998, 2999 };
    for (unsigned k = 0; k < _Countof(AT); k++) {
        const unsigned i = AT[k];
        char           val[64];
        rec            r;
        if (i % 3 == 0) {
            snprintf(val, sizeof(val), "t%u", i);
            r = having("tenant", val);
        } else if (i % 3 == 1) {
            snprintf(val, sizeof(val), "/svc%u/orders", i);
            r = having("path", val);
        } else {
            snprintf(val, sizeof(val), "a phrase%u. in it", i);
            r = saying(val);
        }
        CHECK(routed_to(r, &KNOWN) == (int)i);
        /* The lookup, and for a phrase its pattern. */
        CHECK_U64(asked(&r), i % 3 == 2 ? 2 : 1);
    }
    rec none = having("tenant", "t1");
    CHECK(routed_to(none, &KNOWN) == -1);
    CHECK_U64(asked(&none), 1);
    /* A record of two rules is the earlier one's. */
    rec both = having("tenant", "t2700");
    put(&both, "path", "/svc1000/x");
    CHECK(routed_to(both, &KNOWN) == 1000);
    both.msg = "phrase5. and phrase8.";
    CHECK(routed_to(both, &KNOWN) == 5);

    /* More rules than a program has steps for. */
    at = (size_t)snprintf(text, sizeof(text), "routes:\n");
    for (unsigned i = 0; i < 24000; i++)
        at += (size_t)snprintf(text + at, sizeof(text) - at,
                               "  - { match: { field: \"tenant=t%u\" }, sinks: [a] }\n", i);
    must_route(text);
    if (!g_cfg)
        return;
    pod_meta m = meta_of(&KNOWN);
    CHECK_U64(route_program(&g_cfg->routes, &ID, &m, &g_work), 0);
    route_input       in = { .id = &ID, .msg = "m", .msg_len = 1,
                             .fields = &(log_field){ "tenant", 6, "t23999", 6 },
                             .field_count = 1 };
    const route_rule *t  = route_lookup(&g_cfg->routes, &in, &m);
    CHECK(t == &g_cfg->routes.rules[23999]);
}

/* Several rules for one value are tried in their order, each with its own
 * other tests, and a record that is none's goes on past them. */
static void test_rules_of_one_value_are_tried_in_order(void)
{
    must_route("routes:\n"
               "  - { match: { where: \"tenant = acme && code >= 500\" }, sinks: [a, b] }\n"
               "  - { match: { field: \"tenant=other\" }, action: drop }\n"
               "  - { match: { where: \"tenant = acme && code >= 400\" }, sinks: [b] }\n"
               "  - { match: { field: \"tenant=acme\", min_severity: error }, sinks: [a] }\n"
               "  - { match: { field: \"tenant=third\" }, action: drop }\n"
               "  - { match: { field: \"tenant=acme\" }, sinks: [b] }\n"
               "  - { match: { field: \"tenant=acme\", min_severity: warn }, sinks: [a] }\n"
               "  - { match: {}, sinks: [a] }\n");
    routing(&KNOWN);
    if (getenv("EDIT_TEST_SAYS"))
        listed();
    CHECK_U64(kinds_picked(nullptr), 1);
    rec r = having("tenant", "acme");
    put(&r, "code", "503");
    CHECK(routed_to(r, &KNOWN) == 0);
    r = having("tenant", "acme");
    put(&r, "code", "404");
    CHECK(routed_to(r, &KNOWN) == 2);
    r = having("tenant", "acme");
    put(&r, "code", "200");
    CHECK(routed_to(r, &KNOWN) == 5);
    r.sev = LOG_SEV_ERROR;
    CHECK(routed_to(r, &KNOWN) == 3);
    r = having("tenant", "acme");
    CHECK(routed_to(r, &KNOWN) == 5);
    /* The last of them is behind one that takes every record of the
     * value. */
    r.sev = LOG_SEV_WARN;
    CHECK(routed_to(r, &KNOWN) == 5);
    CHECK(routed_to(having("tenant", "other"), &KNOWN) == 1);
    CHECK(routed_to(having("tenant", "third"), &KNOWN) == 4);
    CHECK(routed_to(having("tenant", "fourth"), &KNOWN) == 7);
}

/* A rule that can be found by nothing is tried in its turn, between the
 * rows before it and behind it: a record that is its and a later rule's
 * is its, and one that is an earlier rule's is that one's. A row of a few
 * rules is not worth a lookup, and is tried in its turn as well. */
static void test_a_rule_between_rows_keeps_its_turn(void)
{
    static char text[1 << 14];
    size_t      at = (size_t)snprintf(text, sizeof(text), "routes:\n");
    for (unsigned i = 0; i < 6; i++)
        at += (size_t)snprintf(text + at, sizeof(text) - at,
                               "  - { match: { field: \"tenant=t%u\" }, sinks: [a] }\n", i);
    at += (size_t)snprintf(text + at, sizeof(text) - at,
                           "  - { match: { message: \"*timeout*\" }, sinks: [a, b] }\n");
    for (unsigned i = 7; i < 13; i++)
        at += (size_t)snprintf(text + at, sizeof(text) - at,
                               "  - { match: { field: \"tenant=t%u\" }, sinks: [b] }\n", i);
    at += (size_t)snprintf(text + at, sizeof(text) - at,
                           "  - { match: { min_severity: fatal }, sinks: [a, b] }\n");
    for (unsigned i = 14; i < 17; i++)
        at += (size_t)snprintf(text + at, sizeof(text) - at,
                               "  - { match: { field: \"tenant=t%u\" }, sinks: [b] }\n", i);
    must_route(text);
    routing(&KNOWN);
    if (getenv("EDIT_TEST_SAYS"))
        listed();
    /* Two rows found, and the three rules at the end tested one by one. */
    CHECK_U64(steps_of(EDIT_PICK), 2);
    CHECK_U64(steps_of(COND_FIELD_IS), 3);
    rec r = having("tenant", "t3");
    CHECK(routed_to(r, &KNOWN) == 3);
    r.msg = "a timeout";
    CHECK(routed_to(r, &KNOWN) == 3);
    r = having("tenant", "t9");
    CHECK(routed_to(r, &KNOWN) == 9);
    r.msg = "a timeout";
    CHECK(routed_to(r, &KNOWN) == 6);
    r     = having("tenant", "t15");
    CHECK(routed_to(r, &KNOWN) == 15);
    r.sev = LOG_SEV_FATAL;
    CHECK(routed_to(r, &KNOWN) == 13);
    r     = having("tenant", "t9");
    r.sev = LOG_SEV_FATAL;
    CHECK(routed_to(r, &KNOWN) == 9);
    CHECK(routed_to(having("tenant", "t6"), &KNOWN) == -1);
    CHECK(routed_to(at_severity(LOG_SEV_FATAL, "m"), &KNOWN) == 13);
    CHECK(routed_to(saying("timeout"), &KNOWN) == 6);
    CHECK(routed_to(saying("m"), &KNOWN) == -1);

    /* Three rules alone: tests in a row, as they are written. */
    must_route("routes:\n"
               "  - { match: { field: \"tenant=a\" }, sinks: [a] }\n"
               "  - { match: { field: \"tenant=b\" }, sinks: [b] }\n"
               "  - { match: { field: \"tenant=c\" }, action: drop }\n");
    routing(&KNOWN);
    CHECK_U64(steps_of(EDIT_PICK), 0);
    CHECK_U64(tests_run(), 3);
    CHECK(routed_to(having("tenant", "c"), &KNOWN) == 2);
    CHECK(routed_to(having("tenant", "d"), &KNOWN) == -1);
}

/* A value that begins with more of the rules' texts than are kept of a
 * record is put to every rule of the kind in its turn, and is the first
 * rule's that it begins with: the rules found by all that their test says
 * have no test of their own to send it on. The same from the end. */
static void test_a_value_of_more_texts_than_are_kept(void)
{
    static char text[1 << 16], path[128];
    for (unsigned ends = 0; ends < 2; ends++) {
        size_t at = (size_t)snprintf(text, sizeof(text), "routes:\n");
        /* A beginning of every length from 2 to 81, each four times: under
         * a letter of its own, and every third with a severity. */
        for (unsigned i = 0; i < 320; i++) {
            unsigned len = 2 + i % 80;
            memset(path, 'a' + (int)(i / 80), len);
            path[ends ? len - 1 : 0] = '/';
            path[len]                = '\0';
            at += (size_t)snprintf(text + at, sizeof(text) - at,
                                   "  - { match: { field: \"path=%s%s%s\"%s }, sinks: [a] }\n",
                                   ends ? "*" : "", path, ends ? "" : "*",
                                   i % 3 == 0 ? ", min_severity: error" : "");
        }
        must_route(text);
        routing(&KNOWN);
        CHECK_U64(kinds_picked(nullptr), 1);
        for (unsigned i = 0; i < 320; i += 7) {
            unsigned len = 2 + i % 80;
            memset(path, 'a' + (int)(i / 80), len);
            path[ends ? len - 1 : 0] = '/';
            path[len]                = '\0';
            /* The shortest beginning of its letter is the first rule with
             * it; the one after, for a record the severity sends on. */
            const unsigned first = i / 80 * 80;
            int            want  = -1;
            for (unsigned j = first; j <= first + len - 2 && want < 0; j++)
                if (j % 3 != 0)
                    want = (int)j;
            rec r = having("path", path);
            CHECK(routed_to(r, &KNOWN) == want);
            r.sev = LOG_SEV_ERROR;
            CHECK(routed_to(r, &KNOWN) == (int)first);
        }
        CHECK(routed_to(having("path", "/"), &KNOWN) == -1);
        CHECK(routed_to(having("path", ends ? "e/" : "/e"), &KNOWN) == -1);
    }

    /* The longest first, as a table of paths under paths is written: the
     * rule of a value under all eighty is the first of the table, and the
     * last its reading comes to. */
    for (unsigned ends = 0; ends < 2; ends++) {
        size_t at = (size_t)snprintf(text, sizeof(text), "routes:\n");
        for (unsigned i = 0; i < 80; i++) {
            unsigned len = 81 - i;
            memset(path, 'a', len);
            path[ends ? len - 1 : 0] = '/';
            path[len]                = '\0';
            at += (size_t)snprintf(text + at, sizeof(text) - at,
                                   "  - { match: { field: \"path=%s%s%s\" }, sinks: [a] }\n",
                                   ends ? "*" : "", path, ends ? "" : "*");
        }
        must_route(text);
        routing(&KNOWN);
        CHECK_U64(kinds_picked(nullptr), 1);
        for (unsigned len = 2; len <= 90; len += 11) {
            memset(path, 'a', len);
            path[ends ? len - 1 : 0] = '/';
            path[len]                = '\0';
            CHECK(routed_to(having("path", path), &KNOWN) == (len >= 81 ? 0 : (int)(81 - len)));
        }
    }
}

/* There is room for a rule of every kind, whatever the kinds before took:
 * a path under sixty of the rules' paths is put to those in turn when the
 * sixty kinds behind it each need a place, and every rule is still found. */
static void test_room_is_kept_for_every_kind(void)
{
    static char text[1 << 16], path[80];
    size_t      at = (size_t)snprintf(text, sizeof(text), "routes:\n");
    /* Sixty paths, each under the one before and for errors alone, and
     * between the first of them and the rest the first value of each of
     * sixty fields: rule 0, rules 1 to 60, rules 61 to 119. Then three
     * more values of every field, the last for errors: from rule 120. */
    for (unsigned i = 0; i < 60; i++) {
        for (unsigned j = 0; i == 1 && j < 60; j++)
            at += (size_t)snprintf(text + at, sizeof(text) - at,
                                   "  - { match: { field: \"f%u=v0\" }, sinks: [b] }\n", j);
        memset(path, 'p', i + 2);
        path[0]     = '/';
        path[i + 2] = '\0';
        at += (size_t)snprintf(
            text + at, sizeof(text) - at,
            "  - { match: { field: \"path=%s*\", min_severity: error }, sinks: [a] }\n", path);
    }
    for (unsigned i = 60; i < 240; i++)
        at += (size_t)snprintf(text + at, sizeof(text) - at,
                               "  - { match: { field: \"f%u=v%u\"%s }, sinks: [b] }\n", i % 60,
                               i / 60, i / 60 == 3 ? ", min_severity: error" : "");
    must_route(text);
    routing(&KNOWN);
    CHECK_U64(kinds_picked(nullptr), 61);

    /* A record under every path, with the last value of every field. While
     * it is no error the first path's rule sends it on, and from there a
     * rule of every field is kept beside the fifty-nine paths' still
     * ahead: none of them takes it. */
    memset(path, 'p', 70);
    path[0]  = '/';
    path[70] = '\0';
    rec r    = having("path", path);
    char keys[60][8];
    for (unsigned j = 0; j < 60; j++) {
        snprintf(keys[j], sizeof(keys[j]), "f%u", j);
        put(&r, keys[j], "v3");
    }
    CHECK(routed_to(r, &KNOWN) == -1);
    r.sev = LOG_SEV_ERROR;
    CHECK(routed_to(r, &KNOWN) == 0);
    /* With the second value of the last field: that one's rule, behind
     * every path's. */
    r.sev       = LOG_SEV_INFO;
    r.f[60].val = "v1";
    CHECK(routed_to(r, &KNOWN) == 120 + 59);
    r.f[60].val = "v3";
    /* Under none of the paths: the first of its fields' rules. */
    r.sev          = LOG_SEV_ERROR;
    r.f[0].val     = "/q";
    r.f[0].val_len = 2;
    CHECK(routed_to(r, &KNOWN) == 240);
    /* Under the first forty, and of the first value of one field, whose
     * rule is between the paths'. */
    path[41]       = '\0';
    r.f[0].val     = path;
    r.f[0].val_len = 41;
    r.sev          = LOG_SEV_INFO;
    r.f[32].val    = "v0";
    CHECK(routed_to(r, &KNOWN) == 1 + 31);
    r.sev = LOG_SEV_ERROR;
    CHECK(routed_to(r, &KNOWN) == 0);
}

/* More kinds than are kept: the rules that would need another are tried
 * in their turn. */
static void test_more_kinds_than_are_looked_up(void)
{
    static char text[1 << 16];
    size_t      at = (size_t)snprintf(text, sizeof(text), "routes:\n");
    /* Seventy fields, four values of each. */
    for (unsigned i = 0; i < 280; i++)
        at += (size_t)snprintf(text + at, sizeof(text) - at,
                               "  - { match: { field: \"f%u=v%u\" }, sinks: [a] }\n", i % 70,
                               i / 70);
    must_route(text);
    routing(&KNOWN);
    CHECK_U64(kinds_picked(nullptr), 64);
    CHECK(tests_run() > 0);
    for (unsigned i = 0; i < 280; i += 3) {
        char key[16], val[16];
        snprintf(key, sizeof(key), "f%u", i % 70);
        snprintf(val, sizeof(val), "v%u", i / 70);
        CHECK(routed_to(having(key, val), &KNOWN) == (int)i);
    }
    CHECK(routed_to(having("f69", "v4"), &KNOWN) == -1);
    CHECK(routed_to(having("f0", "v4"), &KNOWN) == -1);
    CHECK(routed_to(having("f70", "v0"), &KNOWN) == -1);
    rec both = having("f69", "v3");
    put(&both, "f2", "v1");
    CHECK(routed_to(both, &KNOWN) == 72);
}

/* A record the first field asked about settles has that field looked for
 * alone, while that pays for the file's records; and the answer is the
 * same whether it is or not. */
static void test_a_route_looks_for_its_first_field_alone(void)
{
    must_route("routes:\n"
               "  - { match: { field: \"path=/healthz*\" }, action: drop }\n"
               "  - { match: { field: \"user=root\", where: \"code >= 500\" }, sinks: [b] }\n"
               "  - { match: {}, sinks: [a] }\n");
    routing(&KNOWN);
    rec health = having("path", "/healthz");
    rec root   = having("user", "root");
    put(&root, "code", "503");
    put(&root, "path", "/api");

    /* Settled by the one field, time after time: looked for alone. */
    g_route_trial = 0;
    for (unsigned i = 0; i < 50; i++)
        CHECK(routed_to(health, &KNOWN) == 0);
    CHECK_U64(g_route_trial, 0);
    /* Not settled by it, time after time: the look alone is given up, and
     * the answers are what they were. */
    for (unsigned i = 0; i < 50; i++)
        CHECK(routed_to(root, &KNOWN) == 1);
    CHECK((g_route_trial & 0xFFu) >= 8);
    CHECK(routed_to(health, &KNOWN) == 0);
    CHECK(routed_to(saying("m"), &KNOWN) == 2);
    g_route_trial = 0;
}

/* A rule that was not made ready has no program: the table it is in is
 * tried as it is written. */
static void test_a_rule_not_made_ready_has_no_program(void)
{
    must_route("routes:\n"
               "  - { match: { min_severity: error }, sinks: [a, b] }\n"
               "  - { match: {}, sinks: [a] }\n");
    pod_meta   m    = meta_of(&KNOWN);
    route_rule copy[2];
    memcpy(copy, g_cfg->routes.rules, sizeof(copy));
    route_table t = { copy, 2 };
    CHECK(route_program(&t, &ID, &m, &g_work) > 1);
    copy[0].record = nullptr;
    CHECK_U64(route_program(&t, &ID, &m, &g_work), 0);
    /* Every rule read from a configuration is. */
    for (uint32_t i = 0; i < g_cfg->routes.count; i++)
        CHECK(g_cfg->routes.rules[i].record != nullptr);
    config *defaults = config_defaults();
    CHECK(defaults != nullptr);
    if (defaults) {
        CHECK(defaults->routes.count == 1 && defaults->routes.rules[0].record != nullptr);
        CHECK_U64(route_program(&defaults->routes, &ID, &m, &g_work), 1);
        CHECK(g_work.prog[0].op == EDIT_TAKE && g_work.prog[0].len == 0);
        config_free(defaults);
    }
}

/* A routing rule: a match block, and where the record goes. */
static size_t route(char *out, size_t cap)
{
    static const char *const TO[] = { "sinks: [a]", "sinks: [b]", "sinks: [a, b]",
                                      "action: drop" };
    size_t at = matching(out, cap);
    return at + (size_t)snprintf(out + at, cap - at, "    %s\n", PICK(TO));
}

/* Whether the rows at random are, half of them, rules for a pattern of
 * text between stars; and whether none of them names a pod. */
static bool g_pieces, g_no_pod;

/* A routing rule of a table of many that are found by a value: for a
 * field's value or its beginning or the message's, most of them, a few of
 * values and beginnings for one field so that rules share them and lie
 * within one another, with other tests beside; and now and then a rule
 * found by nothing, or one for another pod. */
static size_t row_route(char *out, size_t cap)
{
    static const char *const FOUND[] = {
        "code=200",  "code=404",       "code=500",       "code=503",            "code=5*",
        "code=50*",  "code=4*",        "name=abc",       "name=ab*",            "name=a*",
        "name=m",    "name=zed",       "user=abc",       "user=a",              "user=zed",
        "user=m",    "path=/api/*",    "path=/api/v1/*", "path=/api/v1/orders", "path=/health*",
        "path=/healthz", "path=/api/v2/orders", "team=a", "status=150",         "status=1*",
    };
    static const char *const MSGS[] = { "eat", "GET *", "timeout", "GET /api/*", "G*", "Hello" };
    /* Found by an end, by a beginning or an end, by a piece held -- of
     * three bytes and of more -- and by nothing. */
    static const char *const PIECES[] = {
        "*timeout*", "*after*",  "*GET*",    "*api*",     "*orders*", "*health*", "*request*",
        "*ell*",     "*out*",    "*30s*",    "* /*",      "*s",       "GET *s",   "*e*t*",
        "*ab*",      "*/api/*",  "*orders",  "*time*after*", "*t s",   "*st tim*",
    };
    static const char *const FIELD_PIECES[] = {
        "path=*/orders", "path=/api/*/orders", "path=*v1*", "path=*/api/*", "path=*health*",
        "name=*c",       "name=a*c",           "name=*bc*", "code=*0",      "code=5*3",
        "user=*ed",      "path=*orders*",      "path=*api*", "path=*/v2/*", "name=*abc*",
    };
    static const char *const SEVS[] = { "info", "warn", "error" };
    static const char *const TO[]   = { "sinks: [a]", "sinks: [b]", "sinks: [a, b]",
                                        "action: drop" };

    size_t at = (size_t)snprintf(out, cap, "  - match:\n");
    if (!g_no_pod)
        at += (size_t)snprintf(out + at, cap - at, "      pod: \"*\"\n");
    const size_t none = at;
    unsigned     kind = rnd(g_pieces ? 24 : 12);
    if (kind >= 18)
        at += (size_t)snprintf(out + at, cap - at, "      message: \"%s\"\n", PICK(PIECES));
    else if (kind >= 12)
        at += (size_t)snprintf(out + at, cap - at, "      field: \"%s\"\n",
                               PICK(FIELD_PIECES));
    else if (kind < 8)
        at += (size_t)snprintf(out + at, cap - at, "      field: \"%s\"\n", PICK(FOUND));
    else if (kind < 10)
        at += (size_t)snprintf(out + at, cap - at, "      message: \"%s\"\n", PICK(MSGS));
    else if (kind == 10)
        at += (size_t)snprintf(out + at, cap - at, "      message: \"*timeout*\"\n");
    if (!rnd(3))
        at += (size_t)snprintf(out + at, cap - at, "      min_severity: %s\n", PICK(SEVS));
    if (!rnd(6))
        at += (size_t)snprintf(out + at, cap - at, "      stream: %s\n",
                               rnd(2) ? "stderr" : "stdout");
    if (!rnd(16) && !g_no_pod)
        at += (size_t)snprintf(out + at, cap - at, "      namespace: web\n");
    /* A match block says something. */
    if (g_no_pod && at == none)
        at += (size_t)snprintf(out + at, cap - at, "      stream: stderr\n");
    if (!rnd(3)) {
        at += (size_t)snprintf(out + at, cap - at, "      where: '%s", PICK(FAMILY_ATOMS));
        if (!rnd(3))
            at += (size_t)snprintf(out + at, cap - at, " %s %s", rnd(2) ? "&&" : "||",
                                   PICK(FAMILY_ATOMS));
        at += (size_t)snprintf(out + at, cap - at, "'\n");
    }
    return at + (size_t)snprintf(out + at, cap - at, "    %s\n", PICK(TO));
}

/* Tables, pods and records at random: the program has every record for the
 * rule the table as written has it for. */
static void test_a_routing_program_is_its_table(void)
{
    static const char *const TIERS[]  = { nullptr, "debug", "prod" };
    static const char *const OWNERS[] = { nullptr, "Deployment/api", "Job/nightly" };
    static const char *const TEAMS[]  = { nullptr, "a", "b" };

    g_rng           = 88172645u;
    unsigned failed = 0, programs = 0, fixed = 0, none = 0, tested = 0, among = 0, longest = 0;
    unsigned taken_by[2] = { 0, 0 }, rules_taking = 0;
    /* The steps that find a rule; the programs that have one; the records
     * put to those, and the ones a rule behind such a step took. */
    unsigned picks = 0, picking = 0, picked = 0, picked_taken = 0, kinds_most = 0;
    /* The programs made for no pod at all, of tables that name none; those
     * of them with steps that find a rule; and the records they took. */
    unsigned shared = 0, shared_picking = 0, shared_taken = 0;
    for (unsigned round = 0; round < 4500 && failed < 3; round++) {
        static char text[1 << 16];
        size_t      at = (size_t)snprintf(text, sizeof(text), "routes:\n");
        /* The last third are tables of rows, every other of them with
         * patterns of text between stars. */
        const bool rows = round >= 3000;
        g_pieces        = rows && round % 2;
        g_no_pod        = rows && round % 3 == 0;
        g_alike         = rows ? 3 : round % 4 == 3 ? 1 + rnd(2) : round % 4 == 1 ? 3 : 0;
        unsigned rules  = rows ? 4 + rnd(60)
                               : g_alike == 3 ? 3 + rnd(12) : g_alike ? 8 + rnd(40) : 1 + rnd(5);
        for (unsigned i = 0; i < rules; i++)
            at += rows ? row_route(text + at, sizeof(text) - at)
                       : route(text + at, sizeof(text) - at);
        /* Most tables end with a rule for whatever is left. */
        if (rnd(3))
            at += (size_t)snprintf(text + at, sizeof(text) - at,
                                   "  - { match: {}, sinks: [a] }\n");
        if (!load_routes(text)) {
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
            /* A table that names no pod in any rule is one program for
             * every file: made for no pod at all, every other time, it has
             * this pod's records for the rules the table has them for, and
             * asked the pod cache nothing. */
            static const pod_identity NOBODY = { 0 };
            bool                      named  = false;
            for (uint32_t i = 0; i < g_cfg->routes.count; i++)
                named |= match_rule_names_pod(&g_cfg->routes.rules[i].match);
            const bool nobody = !named && pod != 1;
            routing_of(&pods, nobody ? &NOBODY : &ID);
            if (nobody)
                CHECK(!g_work.asked_pod);
            shared += nobody;
            g_route_trial = rnd(2) ? 0 : (uint16_t)rnd(UINT16_MAX + 1u);
            /* Every step a step goes on to is a later step of the program. */
            for (uint16_t i = 0, n = steps_run(); i < n; i++) {
                const cond_insn *s = &STEP(i);
                CHECK(s->no > i + 1u && s->no <= n + 1u);
                if (s->op < COND_ACTS && s->op != COND_FIELD_AMONG)
                    CHECK(s->yes > i + 1u && s->yes <= n + 1u);
                if (s->op > COND_FIELD_HAS && s->op < COND_ACTS)
                    CHECK(s->gone > i + 1u && s->gone <= n + 1u);
                /* And a rule that takes a record is the end for it. */
                if (s->op == EDIT_TAKE)
                    CHECK(s->no == n + 1u && s->len < g_cfg->routes.count);
                among += s->op == COND_FIELD_AMONG;
                picks += s->op == EDIT_PICK;
            }
            const unsigned kinds = g_steps > 1 ? kinds_picked(nullptr) : 0;
            picking += kinds != 0;
            shared_picking += nobody && kinds != 0;
            if (kinds > kinds_most)
                kinds_most = kinds;
            programs++;
            fixed += g_steps == 1;
            tested += tests_run();
            if (steps_run() > longest)
                longest = steps_run();

            bool rule_takes[64] = { false };
            for (unsigned k = 0; k < 24; k++) {
                rec r = saying_at_random();
                /* A message that holds what many rules are found by. */
                if (g_pieces && !rnd(3))
                    r.msg = rnd(2) ? "GET /api/orders: request timeout after 30s, health s"
                                   : "timeout after request: Hello, GET /api/v1/orders";
                int got = taken(&r), want = written(&r, &pods);
                none += want < 0;
                taken_by[g_steps > 1] += want >= 0;
                shared_taken += nobody && want >= 0;
                if (want >= 0 && want < 64)
                    rule_takes[want] = true;
                if (kinds) {
                    picked++;
                    /* Taken by a rule that is found, and not by one tried in
                     * its turn: the walk of the program came to an EDIT_PICK
                     * on its way. */
                    picked_taken += want >= 0 && asked(&r) > 0 && walked_by_pick(&r);
                }
                if (got == want && walked(&r) == want)
                    continue;
                test_failf(__FILE__, __LINE__,
                           "round %u: the program says rule %d, the table rule %d\n"
                           "pod: %s/%s known=%d tier=%s owner=%s ns_known=%d team=%s\n"
                           "record: stream=%d severity=%d msg=\"%s\" [%s]\n%s",
                           round, got, want, ID.namespace_, ID.container, pods.known,
                           pods.tier ? pods.tier : "-", pods.owner ? pods.owner : "-",
                           pods.ns_known, pods.team ? pods.team : "-", r.stream, r.sev, r.msg,
                           shown(&r), text);
                listed();
                failed++;
                break;
            }
            for (unsigned i = 0; i < 64; i++)
                rules_taking += rule_takes[i];
        }
    }
    ID.namespace_ = (char *)"payments";
    ID.container  = (char *)"api";
    g_route_trial = 0;
    CHECK_U64(failed, 0);
    /* And the cases were not all of one kind. */
    if (getenv("EDIT_TEST_SAYS"))
        fprintf(stderr,
                "routing programs %u, fixed %u, records nobody's %u, taken %u + %u, rules "
                "taking %u, tests %u, among %u, longest %u; steps that find a rule %u in %u "
                "programs, of %u kinds at most, records %u, taken by a rule found %u; for no "
                "pod %u, %u of them finding a rule, records taken %u\n",
                programs, fixed, none, taken_by[0], taken_by[1], rules_taking, tested, among,
                longest, picks, picking, kinds_most, picked, picked_taken, shared,
                shared_picking, shared_taken);
    CHECK(programs == 13500);
    CHECK(shared == 1000 && shared_picking > 500 && shared_taken > 10000);
    CHECK(fixed > 500 && fixed < 6000);
    CHECK(none > 5000);
    CHECK(taken_by[0] > 5000 && taken_by[1] > 50000);
    CHECK(rules_taking > 10000);
    CHECK(tested > 5000);
    CHECK(longest > 60);
    /* Rules were found by their values, of many kinds at once, and took
     * records that way. */
    CHECK(picks > 20000 && picking > 3000);
    CHECK(kinds_most >= 12);
    CHECK(picked > 80000 && picked_taken > 15000);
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

/* A severity set on the way leaves the first field to be looked for alone,
 * as without it: before the field is asked about, for some records or for
 * every one, or after, on the way to the end. A rule giving the lines that
 * name none a severity, ahead of every other, costs the rules after it
 * nothing of that. */
static void test_a_severity_set_first_keeps_the_first_field_alone(void)
{
    static const char *const SETS[] = {
        "edit:\n"
        "  - match: { stream: stderr }\n"
        "    default_severity: error\n"
        "  - match: { field: \"level=error\" }\n"
        "    set: { x: \"1\" }\n",
        "edit:\n"
        "  - default_severity: error\n"
        "  - match: { field: \"level=error\" }\n"
        "    set: { x: \"1\" }\n",
        "edit:\n"
        "  - match: { field: \"level=error\" }\n"
        "    set: { x: \"1\" }\n"
        "  - default_severity: error\n",
    };
    for (size_t k = 0; k < _Countof(SETS); k++) {
        must_load(SETS[k]);
        program(&KNOWN);

        rec settled = saying("m"), unsettled = saying("m");
        settled.stream = unsettled.stream = LOG_STREAM_STDERR;
        settled.sev = unsettled.sev = LOG_SEV_UNKNOWN;
        put(&settled, "a", "1");
        put(&settled, "level", "info");
        put(&unsettled, "a", "1");
        put(&unsettled, "level", "error");

        /* A record the look does not settle counts against it, */
        g_trial = 0;
        for (unsigned i = 1; i <= 3; i++) {
            CHECK_STR(both(unsettled, nullptr), "a=1 level=error x=1");
            CHECK_U64(g_trial, i);
        }
        /* one it settles for it; */
        CHECK_STR(both(settled, nullptr), "a=1 level=info");
        CHECK_U64(g_trial, 1);
        /* and the severity is set, settled or not. */
        rec a = settled, b = unsettled;
        run(&a);
        run(&b);
        CHECK_U64(a.sev, LOG_SEV_ERROR);
        CHECK_U64(b.sev, LOG_SEV_ERROR);
        rec out = settled;
        out.stream = LOG_STREAM_STDOUT;
        run(&out);
        CHECK_U64(out.sev, k ? LOG_SEV_ERROR : LOG_SEV_UNKNOWN);
    }
    g_trial = 0;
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
static unsigned names_go(const names *l, const names *near, log_severity sev, bool removed)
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
        CHECK_U64(changes, removed ? mine : 0);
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
    test_run("edit/a-rule-sets-the-severity", test_a_rule_sets_the_severity);
    test_run("edit/a-rule-sees-the-severity-set-before-it",
             test_a_rule_sees_the_severity_set_before_it);
    test_run("edit/a-severity-known-is-not-set-again", test_a_severity_known_is_not_set_again);
    test_run("edit/a-severity-alone-reads-no-field", test_a_severity_alone_reads_no_field);
    test_run("edit/a-severity-is-no-fields", test_a_severity_is_no_fields);
    test_run("edit/a-severity-set-first-keeps-the-first-field-alone",
             test_a_severity_set_first_keeps_the_first_field_alone);
    test_run("edit/rules-that-cannot-do-what-they-say", test_rules_that_cannot_do_what_they_say);
    test_run("edit/a-set-always-finds-room", test_a_set_always_finds_room);
    test_run("edit/needs-the-pods", test_needs_the_pods);
    test_run("edit/rules-of-no-pod-are-one-program", test_rules_of_no_pod_are_one_program);
    test_run("edit/a-program-says-whether-it-asked-the-cache",
             test_a_program_says_whether_it_asked_the_cache);
    test_run("edit/numbers", test_numbers);
    test_run("edit/what-follows-is-so", test_what_follows_is_so);
    test_run("edit/what-follows-is-not-asked", test_what_follows_is_not_asked);
    test_run("edit/a-program-is-its-rules", test_a_program_is_its_rules);
    test_run("route-program/a-file-one-rule-takes-has-no-program",
             test_a_file_one_rule_takes_has_no_program);
    test_run("route-program/the-first-rule-met-takes-the-record",
             test_the_first_rule_met_takes_the_record);
    test_run("route-program/a-rule-asks-what-the-rules-before-left",
             test_a_rule_asks_what_the_rules_before_left);
    test_run("route-program/a-rule-a-value-is-one-lookup", test_a_rule_a_value_is_one_lookup);
    test_run("route-program/rules-of-several-fields-are-found-together",
             test_rules_of_several_fields_are_found_together);
    test_run("route-program/rules-for-beginnings-are-found", test_rules_for_beginnings_are_found);
    test_run("route-program/rules-for-a-phrase-are-found", test_rules_for_a_phrase_are_found);
    test_run("route-program/rules-for-an-end-are-found", test_rules_for_an_end_are_found);
    test_run("route-program/a-table-of-thousands", test_a_table_of_thousands);
    test_run("route-program/rules-of-one-value-are-tried-in-order",
             test_rules_of_one_value_are_tried_in_order);
    test_run("route-program/a-rule-between-rows-keeps-its-turn",
             test_a_rule_between_rows_keeps_its_turn);
    test_run("route-program/a-value-of-more-texts-than-are-kept",
             test_a_value_of_more_texts_than_are_kept);
    test_run("route-program/room-is-kept-for-every-kind", test_room_is_kept_for_every_kind);
    test_run("route-program/a-row-is-found-from-four-rules-on",
             test_a_row_is_found_from_four_rules_on);
    test_run("route-program/more-kinds-than-are-looked-up", test_more_kinds_than_are_looked_up);
    test_run("route-program/its-first-field-alone", test_a_route_looks_for_its_first_field_alone);
    test_run("route-program/a-rule-not-made-ready-has-no-program",
             test_a_rule_not_made_ready_has_no_program);
    test_run("route-program/a-program-is-its-table", test_a_routing_program_is_its_table);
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
