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

static const char *fake_annotation(void *ud, const pod_identity *id, const char *key)
{
    fake_cache *c = ud;
    (void)id;
    return (c->annotation_key && strcmp(c->annotation_key, key) == 0) ? c->annotation_value
                                                                     : NULL;
}

static pod_meta meta_for(fake_cache *c)
{
    pod_meta m = {
        .known      = fake_known,
        .label      = fake_label,
        .annotation = fake_annotation,
        .ud         = c,
    };
    return m;
}

/* ------------------------------------------------------------ path rules -- */

/* The route inputs, built from the pieces each case cares about. Grouping
 * them in the API keeps the call sites from growing an argument every time a
 * rule learns a new condition; this puts that back for the tests. */
static route_input rin(const pod_identity *id, log_stream stream, log_severity sev)
{
    route_input in = { .id = id, .stream = stream, .severity = sev };
    return in;
}

static void test_empty_rule_matches_everything(void)
{
    match_rule m = { 0 };
    CHECK(match_rule_matches_path(&m, &ID));
    CHECK(match_rule_check(&m, &ID, NULL) == MATCH_YES);
    CHECK(match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_UNKNOWN }, NULL));
    CHECK(match_rule_is_file_scoped(&m));
    CHECK(!match_rule_needs_meta(&m));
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
    CHECK(match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDERR, .severity = LOG_SEV_UNKNOWN }, NULL));
    CHECK(!match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_UNKNOWN }, NULL));

    m = (match_rule){ .min_severity = LOG_SEV_WARN };
    CHECK(!match_rule_is_file_scoped(&m));
    CHECK(match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_ERROR }, NULL));
    CHECK(match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_WARN }, NULL));
    CHECK(!match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, NULL));
    /* An entry with no severity at all is below any threshold. */
    CHECK(!match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_UNKNOWN }, NULL));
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
    CHECK(match_rule_check(&presence, &ID, NULL) == MATCH_UNKNOWN);

    /* A path condition that fails is decided without ever asking the cache. */
    match_rule mismatched = { .namespace_ = "dev-*", .label.key = "app" };
    CHECK(match_rule_check(&mismatched, &ID, NULL) == MATCH_NO);
}

/* Routing cannot wait for enrichment, so undecidable counts as "no match" and
 * the record falls through to the next rule. */
static void test_routing_never_waits(void)
{
    match_rule m = { .label = { .key = "app" } };
    CHECK(!match_rule_matches(&m, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, NULL));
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

/* ----------------------------------------------------------------- filter -- */

static void test_filter_paths(void)
{
    match_rule include[] = { { .namespace_ = "prod-*" } };
    match_rule exclude[] = { { .container = "istio-proxy" } };

    filter_set f = { .include = include, .include_count = 1 };
    CHECK(filter_check(&f, &ID, NULL) == FILTER_ACCEPT);

    include[0].namespace_ = "dev-*";
    CHECK(filter_check(&f, &ID, NULL) == FILTER_REJECT);

    /* No include list means everything, minus the exclusions. */
    f = (filter_set){ .exclude = exclude, .exclude_count = 1 };
    CHECK(filter_check(&f, &ID, NULL) == FILTER_ACCEPT);

    exclude[0].container = "app";
    CHECK(filter_check(&f, &ID, NULL) == FILTER_REJECT);

    /* An empty set accepts everything. */
    f = (filter_set){ 0 };
    CHECK(filter_check(&f, &ID, NULL) == FILTER_ACCEPT);
}

static void test_filter_exclude_wins(void)
{
    match_rule include[] = { { .namespace_ = "prod-*" } };
    match_rule exclude[] = { { .container = "app" } };
    filter_set f         = {
                .include = include, .include_count = 1, .exclude = exclude, .exclude_count = 1
    };
    CHECK(filter_check(&f, &ID, NULL) == FILTER_REJECT);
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

    const route_rule *r = route_lookup(&t, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, NULL);
    CHECK(r == &rules[1]);
    CHECK_U64(r->sinks, 3);

    pod_identity other = { .namespace_ = (char *)"kube-system",
                           .pod        = (char *)"kube-dns",
                           .container  = (char *)"dns" };
    CHECK(route_lookup(&t, &(route_input){ .id = &other, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, NULL) == &rules[0]);

    pod_identity third = { .namespace_ = (char *)"default",
                           .pod        = (char *)"x",
                           .container  = (char *)"c" };
    CHECK(route_lookup(&t, &(route_input){ .id = &third, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, NULL) == &rules[2]);
}

static void test_drop_and_no_match(void)
{
    route_rule rules[] = {
        { .match = { .container = "app" }, .drop = true },
        { .match = { .namespace_ = "prod-*" }, .sinks = 0x1 },
    };
    route_table t = { .rules = rules, .count = 2 };

    const route_rule *r = route_lookup(&t, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, NULL);
    CHECK(r == &rules[0]);
    CHECK(r->drop);

    /* Without a catch-all, an entry can match nothing at all. */
    route_table only_kube = { .rules = &rules[1], .count = 1 };
    pod_identity dev      = { .namespace_ = (char *)"dev", .pod = (char *)"p",
                              .container = (char *)"c" };
    CHECK(route_lookup(&only_kube, &(route_input){ .id = &dev, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, NULL) == NULL);
}

static void test_severity_routing(void)
{
    route_rule rules[] = {
        { .match = { .min_severity = LOG_SEV_ERROR }, .sinks = 0x3 },
        { .match = { 0 }, .sinks = 0x1 },
    };
    route_table t = { .rules = rules, .count = 2 };

    CHECK(route_lookup(&t, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_ERROR }, NULL) == &rules[0]);
    CHECK(route_lookup(&t, &(route_input){ .id = &ID, .stream = LOG_STREAM_STDOUT, .severity = LOG_SEV_INFO }, NULL) == &rules[1]);
}

void suite_route(void)
{
    test_run("route/empty-matches-all", test_empty_rule_matches_everything);
    test_run("route/path-globs", test_path_globs);
    test_run("route/unparsed-identity", test_unparsed_identity_never_matches);
    test_run("route/stream-and-severity", test_stream_and_severity);
    test_run("route/metadata-three-valued", test_metadata_three_valued);
    test_run("route/routing-never-waits", test_routing_never_waits);
    test_run("route/annotations", test_annotations);
    test_run("filter/paths", test_filter_paths);
    test_run("filter/exclude-wins", test_filter_exclude_wins);
    test_run("filter/defers-on-unknown", test_filter_defers_on_unknown_metadata);
    test_run("filter/pending-exclude-blocks", test_filter_pending_exclude_blocks_accept);
    test_run("filter/definite-reject-short-circuits", test_filter_definite_reject_short_circuits);
    test_run("route/first-match-wins", test_first_match_wins);
    test_run("route/drop-and-no-match", test_drop_and_no_match);
    test_run("route/severity", test_severity_routing);
}
