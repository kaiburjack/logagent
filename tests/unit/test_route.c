#include <string.h>

#include "route.h"
#include "suites.h"
#include "test.h"

static pod_identity ID = {
    .namespace_ = (char *)"prod-web",
    .pod        = (char *)"api-7d9f",
    .pod_uid    = (char *)"uid-1",
    .container  = (char *)"app",
};

/* ------------------------------------------------------- a fake pod cache -- */

typedef struct {
    const char *label_key;
    const char *label_value;
    const char *annotation_key;
    const char *annotation_value;
    const char *owner;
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

static const char *fake_annotation(void *ud, const pod_identity *id, const char *key)
{
    fake_cache *c = ud;
    (void)id;
    return (c->annotation_key && strcmp(c->annotation_key, key) == 0) ? c->annotation_value
                                                                     : nullptr;
}

static const char *fake_owner(void *ud, const pod_identity *id)
{
    (void)id;
    return ((fake_cache *)ud)->owner;
}

static pod_meta meta_for(fake_cache *c)
{
    pod_meta m = {
        .known      = fake_known,
        .label      = fake_label,
        .annotation = fake_annotation,
        .owner      = fake_owner,
        .ud         = c,
    };
    return m;
}

/* ------------------------------------------------------------ path rules -- */

static void test_empty_rule_matches_everything(void)
{
    match_rule m = { 0 };
    CHECK(match_rule_matches_path(&m, &ID));
    CHECK(match_rule_check(&m, &ID, nullptr) == MATCH_YES);
    CHECK(match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_UNKNOWN }, nullptr));
    CHECK(match_rule_is_file_scoped(&m));
    CHECK(!match_rule_needs_meta(&m));
}

/* A message condition is a glob over the record's content -- and content
 * conditions can never decide about a whole file. */
static void test_message_condition(void)
{
    match_rule  m    = { .message = "*timeout*" };
    route_input hit  = { .id = &ID, .msg = "upstream timeout after 3 retries", .msg_len = 32 };
    route_input miss = { .id = &ID, .msg = "connection established", .msg_len = 22 };
    CHECK(match_rule_matches(&m, &hit, nullptr));
    CHECK(!match_rule_matches(&m, &miss, nullptr));

    /* Globs are anchored: a bare word must be the whole message. */
    m = (match_rule){ .message = "timeout" };
    CHECK(!match_rule_matches(&m, &hit, nullptr));
    route_input exact = { .id = &ID, .msg = "timeout", .msg_len = 7 };
    CHECK(match_rule_matches(&m, &exact, nullptr));

    m = (match_rule){ .message = "*timeout*" };
    CHECK(!match_rule_is_file_scoped(&m));
    CHECK(match_rule_applies(&m, &ID, nullptr) == APPLIES_MAYBE);
    CHECK(match_rule_check(&m, &ID, nullptr) == MATCH_UNKNOWN);

    /* The pod narrowing gates the glob: a rule for another namespace never
     * reads this record's body. */
    m = (match_rule){ .namespace_ = "other", .message = "*timeout*" };
    route_input other = { .id = &ID, .msg = "upstream timeout", .msg_len = 16 };
    CHECK(!match_rule_matches(&m, &other, nullptr));

    /* An empty message is a real record's message, not "no record": it must
     * not match a contains-glob, and must match a catch-all. */
    route_input empty = { .id = &ID, .msg = "", .msg_len = 0 };
    m = (match_rule){ .message = "*x*" };
    CHECK(!match_rule_matches(&m, &empty, nullptr));
    m = (match_rule){ .message = "*" };
    CHECK(match_rule_matches(&m, &empty, nullptr));
}

static void test_path_globs(void)
{
    match_rule m = { .namespace_ = "prod-*" };
    CHECK(match_rule_matches_path(&m, &ID));

    m = (match_rule){ .namespace_ = "dev-*" };
    CHECK(!match_rule_matches_path(&m, &ID));

    m = (match_rule){ .pod = "api-????" };
    CHECK(match_rule_matches_path(&m, &ID));

    m = (match_rule){ .namespace_ = "prod-*", .container = "app" };
    CHECK(match_rule_matches_path(&m, &ID));

    m = (match_rule){ .namespace_ = "prod-*", .container = "sidecar" };
    CHECK(!match_rule_matches_path(&m, &ID));
}

/* A path we could not parse must not satisfy a pattern. */
static void test_unparsed_identity_never_matches(void)
{
    pod_identity empty = { 0 };
    match_rule   m     = { .namespace_ = "*" };
    CHECK(!match_rule_matches_path(&m, &empty));

    match_rule any = { 0 };
    CHECK(match_rule_matches_path(&any, &empty));
}

static void test_stream_and_severity(void)
{
    match_rule m = { .has_stream = true, .stream = LOG_STREAM_STDERR };
    CHECK(!match_rule_is_file_scoped(&m));
    CHECK(match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDERR, .severity = LOG_SEV_UNKNOWN }, nullptr));
    CHECK(!match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_UNKNOWN }, nullptr));

    m = (match_rule){ .min_severity = LOG_SEV_WARN };
    CHECK(!match_rule_is_file_scoped(&m));
    CHECK(match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_ERROR }, nullptr));
    CHECK(match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_WARN }, nullptr));
    CHECK(!match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, nullptr));
    /* An entry with no severity at all is below any threshold. */
    CHECK(!match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_UNKNOWN }, nullptr));
}

/* ------------------------------------------------------- metadata rules -- */

static void test_metadata_three_valued(void)
{
    fake_cache c = { .known = true, .label_key = "app", .label_value = "nginx" };
    pod_meta   m = meta_for(&c);

    match_rule presence = { .label = { .key = "app" } };
    CHECK(match_rule_needs_meta(&presence));
    CHECK(match_rule_is_file_scoped(&presence)); /* still a per-file question */
    CHECK(match_rule_check(&presence, &ID, &m) == MATCH_YES);

    match_rule value = { .label = { .key = "app", .value = "nginx" } };
    CHECK(match_rule_check(&value, &ID, &m) == MATCH_YES);

    match_rule glob = { .label = { .key = "app", .value = "ngin*" } };
    CHECK(match_rule_check(&glob, &ID, &m) == MATCH_YES);

    match_rule wrong = { .label = { .key = "app", .value = "apache" } };
    CHECK(match_rule_check(&wrong, &ID, &m) == MATCH_NO);

    /* The pod is known and simply has no such label: a definite no. */
    match_rule absent = { .label = { .key = "team" } };
    CHECK(match_rule_check(&absent, &ID, &m) == MATCH_NO);

    /* The pod is not in the cache: undecidable, not "no". Conflating the two
     * is what would make an opt-in filter silently collect nothing forever. */
    c.known = false;
    CHECK(match_rule_check(&presence, &ID, &m) == MATCH_UNKNOWN);

    /* No cache at all -- the state before the apiserver watch exists. */
    CHECK(match_rule_check(&presence, &ID, nullptr) == MATCH_UNKNOWN);

    /* A path condition that fails is decided without ever asking the cache. */
    match_rule mismatched = { .namespace_ = "dev-*", .label.key = "app" };
    CHECK(match_rule_check(&mismatched, &ID, nullptr) == MATCH_NO);
}

/* Routing cannot wait for enrichment, so undecidable counts as "no match" and
 * the record falls through to the next rule. */
static void test_routing_never_waits(void)
{
    match_rule m = { .label = { .key = "app" } };
    CHECK(!match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, nullptr));
}

static void test_annotations(void)
{
    fake_cache c = {
        .known            = true,
        .annotation_key   = "logagent.dev/exclude",
        .annotation_value = "true",
    };
    pod_meta m = meta_for(&c);

    match_rule r = { .annotation = { .key = "logagent.dev/exclude", .value = "true" } };
    CHECK(match_rule_check(&r, &ID, &m) == MATCH_YES);

    match_rule presence = { .annotation = { .key = "logagent.dev/exclude" } };
    CHECK(match_rule_check(&presence, &ID, &m) == MATCH_YES);

    match_rule other = { .annotation = { .key = "logagent.dev/parser" } };
    CHECK(match_rule_check(&other, &ID, &m) == MATCH_NO);
}

/* A label of the pod's namespace: "not yet" until the namespace is known,
 * which is not when the pod is, and never where nothing watches them. */
static bool        g_ns_known;
static const char *g_ns_env = "prod";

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
    return strcmp(key, "env") == 0 ? g_ns_env : nullptr;
}

static void test_namespace_label(void)
{
    fake_cache c = { .known = true, .label_key = "env", .label_value = "the-pods-own" };
    pod_meta   m = meta_for(&c);

    match_rule is_prod = { .namespace_label = { .key = "env", .value = "prod" } };
    match_rule has_env = { .namespace_label = { .key = "env" } };
    match_rule not_dev = { .namespace_label = { .key = "env", .value = "dev", .negated = true } };
    match_rule other   = { .namespace_label = { .key = "team" } };
    match_rule both    = { .label           = { .key = "env", .value = "the-pods-own" },
                           .namespace_label = { .key = "env", .value = "pr*" } };
    CHECK(match_rule_needs_meta(&is_prod));
    CHECK(match_rule_is_specific(&is_prod));

    /* No way to ask: the rule cannot be decided. */
    CHECK(match_rule_check(&is_prod, &ID, &m) == MATCH_UNKNOWN);
    m.namespace_known = fake_ns_known;
    m.namespace_label = fake_ns_label;
    g_ns_known        = false;
    CHECK(match_rule_check(&is_prod, &ID, &m) == MATCH_UNKNOWN);
    CHECK(match_rule_check(&not_dev, &ID, &m) == MATCH_UNKNOWN);
    /* ... unless something the pod itself says already settles it. */
    match_rule never = { .label           = { .key = "env", .value = "something-else" },
                         .namespace_label = { .key = "env", .value = "prod" } };
    CHECK(match_rule_check(&never, &ID, &m) == MATCH_NO);
    /* Routing never waits: not known is not matched. */
    route_input in = { .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO };
    CHECK(!match_rule_matches(&is_prod, &in, &m));

    g_ns_known = true;
    CHECK(match_rule_check(&is_prod, &ID, &m) == MATCH_YES);
    CHECK(match_rule_check(&has_env, &ID, &m) == MATCH_YES);
    CHECK(match_rule_check(&not_dev, &ID, &m) == MATCH_YES);
    CHECK(match_rule_check(&other, &ID, &m) == MATCH_NO);
    CHECK(match_rule_check(&both, &ID, &m) == MATCH_YES);
    CHECK(match_rule_matches(&is_prod, &in, &m));
    g_ns_env = "dev";
    CHECK(match_rule_check(&is_prod, &ID, &m) == MATCH_NO);
    CHECK(match_rule_check(&not_dev, &ID, &m) == MATCH_NO);
    g_ns_env = "prod";

    /* The pod not known: nothing about it is, its namespace included. */
    c.known = false;
    CHECK(match_rule_check(&is_prod, &ID, &m) == MATCH_UNKNOWN);
}

/* The workload, as a glob over Kind/name: a question for the pod cache, so
 * "not yet" until it knows the pod, and a pod nothing owns matches no
 * pattern. */
static void test_owner(void)
{
    fake_cache c = { .known = false, .owner = "Rollout/checkout" };
    pod_meta   m = meta_for(&c);

    match_rule r = { .owner = "Rollout/checkout" };
    CHECK(match_rule_needs_meta(&r));
    CHECK(match_rule_is_specific(&r));
    CHECK(match_rule_check(&r, &ID, &m) == MATCH_UNKNOWN);
    c.known = true;
    CHECK(match_rule_check(&r, &ID, &m) == MATCH_YES);

    match_rule any = { .owner = "*/checkout" };
    CHECK(match_rule_check(&any, &ID, &m) == MATCH_YES);
    match_rule dep = { .owner = "Deployment/*" };
    CHECK(match_rule_check(&dep, &ID, &m) == MATCH_NO);
    /* With the path, the labels and the owner all asked, all must hold. */
    match_rule all = { .namespace_ = "prod-*", .owner = "Rollout/*" };
    CHECK(match_rule_check(&all, &ID, &m) == MATCH_YES);
    all.namespace_ = "dev";
    CHECK(match_rule_check(&all, &ID, &m) == MATCH_NO);

    c.owner = nullptr;
    CHECK(match_rule_check(&r, &ID, &m) == MATCH_NO);
    match_rule star = { .owner = "*" };
    CHECK(match_rule_check(&star, &ID, &m) == MATCH_NO);

    /* A cache that cannot say owners cannot say no either. */
    m.owner = nullptr;
    CHECK(match_rule_check(&r, &ID, &m) == MATCH_UNKNOWN);
}

/* ----------------------------------------------------------------- filter -- */

static void test_filter_paths(void)
{
    match_rule include[] = { { .namespace_ = "prod-*" } };
    match_rule exclude[] = { { .container = "istio-proxy" } };

    filter_set f = { .include = include, .include_count = 1 };
    CHECK(filter_check(&f, &ID, nullptr) == FILTER_ACCEPT);

    include[0].namespace_ = "dev-*";
    CHECK(filter_check(&f, &ID, nullptr) == FILTER_REJECT);

    /* No include list means everything, minus the exclusions. */
    f = (filter_set){ .exclude = exclude, .exclude_count = 1 };
    CHECK(filter_check(&f, &ID, nullptr) == FILTER_ACCEPT);

    exclude[0].container = "app";
    CHECK(filter_check(&f, &ID, nullptr) == FILTER_REJECT);

    /* An empty set accepts everything. */
    f = (filter_set){ 0 };
    CHECK(filter_check(&f, &ID, nullptr) == FILTER_ACCEPT);
}

static void test_filter_exclude_wins(void)
{
    match_rule include[] = { { .namespace_ = "prod-*" } };
    match_rule exclude[] = { { .container = "app" } };
    filter_set f         = {
                .include = include, .include_count = 1, .exclude = exclude, .exclude_count = 1
    };
    CHECK(filter_check(&f, &ID, nullptr) == FILTER_REJECT);
}

static void test_filter_defers_on_unknown_metadata(void)
{
    fake_cache c       = { .known = false };
    pod_meta   m       = meta_for(&c);
    match_rule include[] = { { .label.key = "logging", .label.value = "enabled" } };
    filter_set f       = { .include = include, .include_count = 1 };

    CHECK(filter_needs_meta(&f));
    CHECK(filter_check(&f, &ID, &m) == FILTER_UNKNOWN);

    /* Once the pod cache knows the pod, the answer becomes definite. */
    c.known       = true;
    c.label_key   = "logging";
    c.label_value = "enabled";
    CHECK(filter_check(&f, &ID, &m) == FILTER_ACCEPT);

    c.label_value = "disabled";
    CHECK(filter_check(&f, &ID, &m) == FILTER_REJECT);
}

/* An include rule that already matches on the path must not be held up by an
 * unrelated exclude rule that needs metadata -- except that it must, because
 * that exclude rule might yet say no, and collecting-then-retracting is worse
 * than waiting. */
static void test_filter_pending_exclude_blocks_accept(void)
{
    fake_cache c         = { .known = false };
    pod_meta   m         = meta_for(&c);
    match_rule include[] = { { .namespace_ = "prod-*" } };
    match_rule exclude[] = { { .annotation.key = "logagent.dev/exclude" } };
    filter_set f         = {
                .include = include, .include_count = 1, .exclude = exclude, .exclude_count = 1
    };
    CHECK(filter_check(&f, &ID, &m) == FILTER_UNKNOWN);

    /* The pod turns out not to carry the annotation: accept. */
    c.known = true;
    CHECK(filter_check(&f, &ID, &m) == FILTER_ACCEPT);

    /* ...or it does: reject, and reject wins over any include. */
    c.annotation_key   = "logagent.dev/exclude";
    c.annotation_value = "true";
    CHECK(filter_check(&f, &ID, &m) == FILTER_REJECT);
}

/* A definite exclusion is decided immediately, without waiting for metadata a
 * different rule would have needed. */
static void test_filter_definite_reject_short_circuits(void)
{
    fake_cache c         = { .known = false };
    pod_meta   m         = meta_for(&c);
    match_rule exclude[] = {
        { .container = "app" },
        { .label.key = "whatever" },
    };
    filter_set f = { .exclude = exclude, .exclude_count = 2 };
    CHECK(filter_check(&f, &ID, &m) == FILTER_REJECT);
}

/* ------------------------------------------------------------------ route -- */

static void test_first_match_wins(void)
{
    route_rule rules[] = {
        { .match = { .namespace_ = "kube-system" }, .sinks = 0x1 },
        { .match = { .namespace_ = "prod-*" }, .sinks = 0x3 },
        { .match = { 0 }, .sinks = 0x1 }, /* catch-all */
    };
    route_table t = { .rules = rules, .count = 3 };

    const route_rule *r = route_lookup(&t, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, nullptr);
    CHECK(r == &rules[1]);
    CHECK_U64(r->sinks, 3);

    pod_identity other = { .namespace_ = (char *)"kube-system",
                           .pod        = (char *)"kube-dns",
                           .container  = (char *)"dns" };
    CHECK(route_lookup(&t, &(route_input){ .id = &other, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, nullptr) == &rules[0]);

    pod_identity third = { .namespace_ = (char *)"default",
                           .pod        = (char *)"x",
                           .container  = (char *)"c" };
    CHECK(route_lookup(&t, &(route_input){ .id = &third, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, nullptr) == &rules[2]);
}

static void test_drop_and_no_match(void)
{
    route_rule rules[] = {
        { .match = { .container = "app" }, .drop = true },
        { .match = { .namespace_ = "prod-*" }, .sinks = 0x1 },
    };
    route_table t = { .rules = rules, .count = 2 };

    const route_rule *r = route_lookup(&t, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, nullptr);
    CHECK(r == &rules[0]);
    CHECK(r->drop);

    /* Without a catch-all, an entry can match nothing at all. */
    route_table only_kube = { .rules = &rules[1], .count = 1 };
    pod_identity dev      = { .namespace_ = (char *)"dev", .pod = (char *)"p",
                              .container = (char *)"c" };
    CHECK(route_lookup(&only_kube, &(route_input){ .id = &dev, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, nullptr) == nullptr);
}

static void test_severity_routing(void)
{
    route_rule rules[] = {
        { .match = { .min_severity = LOG_SEV_ERROR }, .sinks = 0x3 },
        { .match = { 0 }, .sinks = 0x1 },
    };
    route_table t = { .rules = rules, .count = 2 };

    CHECK(route_lookup(&t, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_ERROR }, nullptr) == &rules[0]);
    CHECK(route_lookup(&t, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, nullptr) == &rules[1]);
}

/* ------------------------------------------------------ conditions in full -- */

static route_input rec(log_stream stream, log_severity sev, const log_field *f, uint32_t n)
{
    return (route_input){ .id = &ID, .stream = stream, .severity = sev, .fields = f,
                          .field_count = n };
}

/* The three forms a label, annotation or field condition takes, against a key
 * that is present and matching, present and not, and absent. Nine answers, and
 * the interesting one is the bottom right: absence satisfies a negation. */
static void test_condition_forms(void)
{
    fake_cache cache = { .label_key = "tier", .label_value = "debug", .known = true };
    pod_meta   meta  = meta_for(&cache);

    /* presence */
    match_rule m = { .label = { .key = "tier" } };
    CHECK(match_rule_check(&m, &ID, &meta) == MATCH_YES);
    m = (match_rule){ .label = { .key = "absent" } };
    CHECK(match_rule_check(&m, &ID, &meta) == MATCH_NO);

    /* equality */
    m = (match_rule){ .label = { .key = "tier", .value = "debug" } };
    CHECK(match_rule_check(&m, &ID, &meta) == MATCH_YES);
    m = (match_rule){ .label = { .key = "tier", .value = "prod" } };
    CHECK(match_rule_check(&m, &ID, &meta) == MATCH_NO);
    m = (match_rule){ .label = { .key = "absent", .value = "anything" } };
    CHECK(match_rule_check(&m, &ID, &meta) == MATCH_NO);

    /* negation -- and absence satisfying it, which is the row that stops
     * "everything except X" from quietly excluding what never was an X. */
    m = (match_rule){ .label = { .key = "tier", .value = "debug", .negated = true } };
    CHECK(match_rule_check(&m, &ID, &meta) == MATCH_NO);
    m = (match_rule){ .label = { .key = "tier", .value = "prod", .negated = true } };
    CHECK(match_rule_check(&m, &ID, &meta) == MATCH_YES);
    m = (match_rule){ .label = { .key = "absent", .value = "anything", .negated = true } };
    CHECK(match_rule_check(&m, &ID, &meta) == MATCH_YES);

    /* A bare negated key is "does not have this key". */
    m = (match_rule){ .label = { .key = "tier", .negated = true } };
    CHECK(match_rule_check(&m, &ID, &meta) == MATCH_NO);
    m = (match_rule){ .label = { .key = "absent", .negated = true } };
    CHECK(match_rule_check(&m, &ID, &meta) == MATCH_YES);
}

/* The same three forms over a lifted field, which reads the record rather than
 * the cache and therefore never answers "not yet". */
static void test_field_condition_forms(void)
{
    log_field f[] = {
        { .key = "response_code", .key_len = 13, .val = "503", .val_len = 3 },
        { .key = "msg", .key_len = 3, .val = "connection refused", .val_len = 18 },
    };
    route_input in = rec(LOG_STREAM_STDOUT, LOG_SEV_INFO, f, 2);

    match_rule m = { .field = { .key = "response_code" } };
    CHECK(match_rule_matches(&m, &in, nullptr));
    m = (match_rule){ .field = { .key = "absent" } };
    CHECK(!match_rule_matches(&m, &in, nullptr));

    m = (match_rule){ .field = { .key = "response_code", .value = "5*" } };
    CHECK(match_rule_matches(&m, &in, nullptr));
    m = (match_rule){ .field = { .key = "response_code", .value = "2*" } };
    CHECK(!match_rule_matches(&m, &in, nullptr));

    m = (match_rule){ .field = { .key = "response_code", .value = "2*", .negated = true } };
    CHECK(match_rule_matches(&m, &in, nullptr));
    m = (match_rule){ .field = { .key = "absent", .value = "2*", .negated = true } };
    CHECK(match_rule_matches(&m, &in, nullptr));

    /* A record with no fields at all is the ordinary case for plain text. */
    route_input bare = rec(LOG_STREAM_STDOUT, LOG_SEV_INFO, nullptr, 0);
    m = (match_rule){ .field = { .key = "response_code", .value = "5*" } };
    CHECK(!match_rule_matches(&m, &bare, nullptr));
    m = (match_rule){ .field = { .key = "response_code", .value = "5*", .negated = true } };
    CHECK(match_rule_matches(&m, &bare, nullptr));
}

/* A field value is matched against its own length. Copying it into a fixed
 * buffer first meant a long value was compared truncated -- so a pattern
 * looking for something past the cut quietly stopped matching -- and a value
 * containing a NUL was cut at it. */
static void test_field_values_are_not_truncated(void)
{
    static char big[4096];
    memset(big, 'x', sizeof(big));
    memcpy(big + sizeof(big) - 6, "needle", 6);

    log_field   f[] = { { .key = "msg", .key_len = 3, .val = big, .val_len = sizeof(big) } };
    route_input in  = rec(LOG_STREAM_STDOUT, LOG_SEV_INFO, f, 1);

    match_rule m = { .field = { .key = "msg", .value = "*needle" } };
    CHECK(match_rule_matches(&m, &in, nullptr));

    /* And a NUL inside the value does not end it. */
    static const char withnul[] = "before\0after";
    log_field   g[] = { { .key = "msg", .key_len = 3, .val = withnul,
                          .val_len = sizeof(withnul) - 1 } };
    route_input jn  = rec(LOG_STREAM_STDOUT, LOG_SEV_INFO, g, 1);
    m = (match_rule){ .field = { .key = "msg", .value = "*after" } };
    CHECK(match_rule_matches(&m, &jn, nullptr));

    /* A key is compared by length too, so one key is not a prefix of another. */
    log_field   h[] = { { .key = "code", .key_len = 4, .val = "1", .val_len = 1 } };
    route_input kn  = rec(LOG_STREAM_STDOUT, LOG_SEV_INFO, h, 1);
    m = (match_rule){ .field = { .key = "cod" } };
    CHECK(!match_rule_matches(&m, &kn, nullptr));
    m = (match_rule){ .field = { .key = "codes" } };
    CHECK(!match_rule_matches(&m, &kn, nullptr));
    m = (match_rule){ .field = { .key = "code" } };
    CHECK(match_rule_matches(&m, &kn, nullptr));
}

/* A pattern is anchored at both ends: it describes the whole value, not a
 * substring of it. Anything else would make `container: app` also select
 * `app-sidecar`. */
static void test_globs_are_anchored(void)
{
    match_rule m = { .container = "ap" };
    CHECK(!match_rule_matches_path(&m, &ID));
    m = (match_rule){ .container = "app-extra" };
    CHECK(!match_rule_matches_path(&m, &ID));
    m = (match_rule){ .container = "app" };
    CHECK(match_rule_matches_path(&m, &ID));
    m = (match_rule){ .container = "ap*" };
    CHECK(match_rule_matches_path(&m, &ID));
    m = (match_rule){ .container = "*pp" };
    CHECK(match_rule_matches_path(&m, &ID));

    /* Bracket expressions and negation inside them. */
    m = (match_rule){ .pod = "api-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]" };
    CHECK(match_rule_matches_path(&m, &ID));
    /* The pod is api-7d9f, so the character after the dash is a digit: the
       negated class must not match it, and the plain one must. */
    m = (match_rule){ .pod = "api-[!0-9]*" };
    CHECK(!match_rule_matches_path(&m, &ID));
    m = (match_rule){ .pod = "api-[0-9]*" };
    CHECK(match_rule_matches_path(&m, &ID));

    /* Matching is case-sensitive, as a Kubernetes name is. */
    m = (match_rule){ .container = "APP" };
    CHECK(!match_rule_matches_path(&m, &ID));
}

/* Everything in a match block has to hold at once. Each condition is knocked
 * out in turn against a record that otherwise passes. */
static void test_conjunction_is_a_conjunction(void)
{
    fake_cache cache = { .label_key = "tier", .label_value = "debug",
                         .annotation_key = "team", .annotation_value = "payments",
                         .known = true };
    pod_meta   meta  = meta_for(&cache);

    log_field   f[] = { { .key = "code", .key_len = 4, .val = "503", .val_len = 3 } };
    route_input in  = rec(LOG_STREAM_STDERR, LOG_SEV_ERROR, f, 1);

    const match_rule full = {
        .namespace_   = "prod-*",
        .pod          = "api-*",
        .container    = "app",
        .has_stream   = true,
        .stream       = LOG_STREAM_STDERR,
        .label        = { .key = "tier", .value = "debug" },
        .annotation   = { .key = "team", .value = "payments" },
        .field        = { .key = "code", .value = "5*" },
        .min_severity = LOG_SEV_WARN,
    };
    CHECK(match_rule_matches(&full, &in, &meta));

    match_rule m;
    m = full; m.namespace_ = "dev-*";                 CHECK(!match_rule_matches(&m, &in, &meta));
    m = full; m.pod = "web-*";                        CHECK(!match_rule_matches(&m, &in, &meta));
    m = full; m.container = "sidecar";                CHECK(!match_rule_matches(&m, &in, &meta));
    m = full; m.stream = LOG_STREAM_STDOUT;           CHECK(!match_rule_matches(&m, &in, &meta));
    m = full; m.label.value = "prod";                 CHECK(!match_rule_matches(&m, &in, &meta));
    m = full; m.annotation.value = "search";          CHECK(!match_rule_matches(&m, &in, &meta));
    m = full; m.field.value = "2*";                   CHECK(!match_rule_matches(&m, &in, &meta));
    m = full; m.min_severity = LOG_SEV_FATAL;         CHECK(!match_rule_matches(&m, &in, &meta));
}

/* min_severity at every step of the scale, because an off-by-one here silences
 * or floods a sink and looks like neither. */
static void test_severity_thresholds(void)
{
    static const log_severity SCALE[] = { LOG_SEV_TRACE, LOG_SEV_DEBUG, LOG_SEV_INFO,
                                          LOG_SEV_NOTICE, LOG_SEV_WARN, LOG_SEV_ERROR,
                                          LOG_SEV_FATAL };
    for (size_t t = 0; t < _Countof(SCALE); t++) {
        match_rule m = { .min_severity = SCALE[t] };
        for (size_t v = 0; v < _Countof(SCALE); v++) {
            route_input in = rec(LOG_STREAM_STDOUT, SCALE[v], nullptr, 0);
            bool        want = v >= t;
            if (match_rule_matches(&m, &in, nullptr) != want)
                test_failf(__FILE__, __LINE__, "min_severity %s against %s: want %d",
                           log_severity_name(SCALE[t]), log_severity_name(SCALE[v]), want);
        }
        /* And an unparsed severity is below every threshold. */
        route_input none = rec(LOG_STREAM_STDOUT, LOG_SEV_UNKNOWN, nullptr, 0);
        CHECK(!match_rule_matches(&m, &none, nullptr));
    }
}

/* ------------------------------------------------------- filters in full -- */

/* The four shapes of a filter set, before any metadata is involved. */
static void test_filter_set_shapes(void)
{
    match_rule app     = { .container = "app" };
    match_rule sidecar = { .container = "sidecar" };

    /* Neither list: everything. */
    filter_set none = { 0 };
    CHECK(filter_check(&none, &ID, nullptr) == FILTER_ACCEPT);

    /* Include only: an opt-in list. */
    filter_set inc = { .include = &app, .include_count = 1 };
    CHECK(filter_check(&inc, &ID, nullptr) == FILTER_ACCEPT);
    filter_set inc2 = { .include = &sidecar, .include_count = 1 };
    CHECK(filter_check(&inc2, &ID, nullptr) == FILTER_REJECT);

    /* Exclude only: an opt-out list. */
    filter_set exc = { .exclude = &app, .exclude_count = 1 };
    CHECK(filter_check(&exc, &ID, nullptr) == FILTER_REJECT);
    filter_set exc2 = { .exclude = &sidecar, .exclude_count = 1 };
    CHECK(filter_check(&exc2, &ID, nullptr) == FILTER_ACCEPT);

    /* Both, with exclusion winning over a matching include. */
    filter_set both = { .include = &app, .include_count = 1, .exclude = &app,
                        .exclude_count = 1 };
    CHECK(filter_check(&both, &ID, nullptr) == FILTER_REJECT);
}

/* Several rules in a list: any include accepting is enough, any exclude
 * rejecting is enough. */
static void test_filter_lists_are_disjunctions(void)
{
    match_rule includes[] = { { .container = "sidecar" }, { .container = "app" },
                             { .container = "other" } };
    filter_set inc        = { .include = includes, .include_count = 3 };
    CHECK(filter_check(&inc, &ID, nullptr) == FILTER_ACCEPT);

    includes[1].container = "nothing";
    CHECK(filter_check(&inc, &ID, nullptr) == FILTER_REJECT);

    match_rule excludes[] = { { .container = "sidecar" }, { .container = "app" } };
    filter_set exc        = { .exclude = excludes, .exclude_count = 2 };
    CHECK(filter_check(&exc, &ID, nullptr) == FILTER_REJECT);
    excludes[1].container = "nothing";
    CHECK(filter_check(&exc, &ID, nullptr) == FILTER_ACCEPT);
}

/* Undecidable rules mixed with decided ones, which is the arithmetic that
 * decides whether a file waits, is read, or is left alone. */
static void test_filter_three_valued_arithmetic(void)
{
    fake_cache cache = { .label_key = "tier", .label_value = "debug", .known = false };
    pod_meta   meta  = meta_for(&cache);

    match_rule by_label = { .label = { .key = "tier", .value = "debug" } };
    match_rule by_path  = { .container = "app" };
    match_rule no_match = { .container = "sidecar" };

    /* An include that already matches settles it, whatever else is pending. */
    match_rule inc_mixed[] = { by_label, by_path };
    filter_set a = { .include = inc_mixed, .include_count = 2 };
    CHECK(filter_check(&a, &ID, &meta) == FILTER_ACCEPT);

    /* An include that cannot be decided, beside one that definitely does not
     * match, leaves the answer open. */
    match_rule inc_pending[] = { by_label, no_match };
    filter_set b = { .include = inc_pending, .include_count = 2 };
    CHECK(filter_check(&b, &ID, &meta) == FILTER_UNKNOWN);

    /* A pending exclude blocks an otherwise definite accept: collecting and
     * then retracting is not something a log shipper can do. */
    filter_set d = { .include = &by_path, .include_count = 1, .exclude = &by_label,
                     .exclude_count = 1 };
    CHECK(filter_check(&d, &ID, &meta) == FILTER_UNKNOWN);

    /* A definite exclude wins even over a pending one -- there is nothing left
     * to wait for. */
    match_rule exc_mixed[] = { by_label, by_path };
    filter_set e = { .exclude = exc_mixed, .exclude_count = 2 };
    CHECK(filter_check(&e, &ID, &meta) == FILTER_REJECT);

    /* Once the cache answers, every one of these becomes definite. */
    cache.known = true;
    CHECK(filter_check(&b, &ID, &meta) == FILTER_ACCEPT);
    CHECK(filter_check(&d, &ID, &meta) == FILTER_REJECT);
}

/* --------------------------------------------------------- route tables -- */

static void test_route_table_edges(void)
{
    route_input in = rec(LOG_STREAM_STDOUT, LOG_SEV_INFO, nullptr, 0);

    /* An empty table refuses everything, which the caller counts as a drop. */
    route_table empty = { nullptr, 0 };
    CHECK(route_lookup(&empty, &in, nullptr) == nullptr);

    /* A table of nothing but drops still answers -- with the drop. */
    route_rule  drops[] = { { .match = { .container = "app" }, .drop = true } };
    route_table dt      = { drops, 1 };
    const route_rule *r = route_lookup(&dt, &in, nullptr);
    CHECK(r != nullptr);
    if (r)
        CHECK(r->drop);

    /* A rule naming several sinks hands back the whole mask. */
    route_rule  fan[] = { { .match = { 0 }, .sinks = 0x5u } };
    route_table ft    = { fan, 1 };
    r = route_lookup(&ft, &in, nullptr);
    CHECK(r != nullptr);
    if (r)
        CHECK_U64(r->sinks, 0x5u);

    /* Order decides, not specificity: a broad rule written first wins over a
     * narrow one written after it. */
    route_rule  order[] = { { .match = { 0 }, .sinks = 1u },
                            { .match = { .container = "app" }, .sinks = 2u } };
    route_table ot      = { order, 2 };
    r = route_lookup(&ot, &in, nullptr);
    CHECK(r != nullptr);
    if (r)
        CHECK_U64(r->sinks, 1u);
}


void suite_route(void)
{
    test_run("route/empty-matches-all", test_empty_rule_matches_everything);
    test_run("route/path-globs", test_path_globs);
    test_run("route/message-condition", test_message_condition);
    test_run("route/unparsed-identity", test_unparsed_identity_never_matches);
    test_run("route/stream-and-severity", test_stream_and_severity);
    test_run("route/metadata-three-valued", test_metadata_three_valued);
    test_run("route/routing-never-waits", test_routing_never_waits);
    test_run("route/annotations", test_annotations);
    test_run("route/namespace-label", test_namespace_label);
    test_run("route/owner", test_owner);
    test_run("filter/paths", test_filter_paths);
    test_run("filter/exclude-wins", test_filter_exclude_wins);
    test_run("filter/defers-on-unknown", test_filter_defers_on_unknown_metadata);
    test_run("filter/pending-exclude-blocks", test_filter_pending_exclude_blocks_accept);
    test_run("filter/definite-reject-short-circuits", test_filter_definite_reject_short_circuits);
    test_run("route/first-match-wins", test_first_match_wins);
    test_run("route/drop-and-no-match", test_drop_and_no_match);
    test_run("route/severity", test_severity_routing);
    test_run("route/condition-forms", test_condition_forms);
    test_run("route/field-condition-forms", test_field_condition_forms);
    test_run("route/field-values-not-truncated", test_field_values_are_not_truncated);
    test_run("route/globs-are-anchored", test_globs_are_anchored);
    test_run("route/conjunction", test_conjunction_is_a_conjunction);
    test_run("route/severity-thresholds", test_severity_thresholds);
    test_run("filter/set-shapes", test_filter_set_shapes);
    test_run("filter/lists-are-disjunctions", test_filter_lists_are_disjunctions);
    test_run("filter/three-valued-arithmetic", test_filter_three_valued_arithmetic);
    test_run("route/table-edges", test_route_table_edges);
}
