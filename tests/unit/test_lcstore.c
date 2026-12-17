/* test_lcstore.c tests the LogConfig store, validator and compiler.
 *
 * Most tests run without an event loop or an apiserver. They feed resources
 * through the object-sink vtable, as the watcher does. The tests check three
 * things: the compiled document is deterministic, a failure in one resource
 * affects only that resource, and the agents' own parser always accepts the
 * output. The tests that read the agents' ConfigMap use an event loop and a
 * stand-in apiserver on the loopback.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "config.h"
#include "cpstore.h"
#include "edit.h"
#include "json.h"
#include "lcstore.h"
#include "loop.h"
#include "mono.h"
#include "suites.h"
#include "test.h"

#define CP_NS "logagent-dev"

static lcstore *store_new(void)
{
    lcstore_config cfg = { .cp_namespace = CP_NS };
    lcstore       *s   = lcstore_new(nullptr, &cfg);
    if (!s)
        test_failf(__FILE__, __LINE__, "lcstore_new failed");
    return s;
}

/* Feeds one resource to the store, given as the JSON of a watch event. */
static bool put_json(lcstore *s, const char *json)
{
    arena a;
    arena_init(&a, 16 * 1024);
    json_value *v = json_parse_object(&a, json, strlen(json));
    if (!v) {
        test_failf(__FILE__, __LINE__, "test JSON does not parse: %s", json);
        arena_free(&a);
        return false;
    }
    bool ok = lcstore_sink(s)->put(lcstore_sink(s)->ud, v);
    arena_free(&a);
    return ok;
}

/* Simulates a LIST of the given resources: marks the entries unseen, puts
 * each resource, sweeps, marks the store synced and compiles. */
static void list_and_compile(lcstore *s, const char *const *docs, size_t n)
{
    const k8s_object_sink *k = lcstore_sink(s);
    k->mark_unseen(k->ud);
    for (size_t i = 0; i < n; i++)
        put_json(s, docs[i]);
    k->sweep(k->ud, UINT64_MAX);
    k->set_synced(k->ud);
    lcstore_tick(s, 1000);
    lcstore_tick(s, 5000); /* past the debounce */
}

/* One example resource for each of the three tiers. */
static const char *CR_APP =
    "{\"metadata\":{\"uid\":\"u-app\",\"namespace\":\"payments\",\"name\":\"checkout\","
    "\"resourceVersion\":\"101\",\"generation\":1},"
    "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"checkout\"}},"
    "\"routes\":[{\"match\":{\"container\":\"istio-proxy\",\"minSeverity\":\"warn\"},"
    "\"action\":\"drop\"},{\"sinks\":[\"loki\"]}],"
    "\"collect\":{\"default\":true,\"exclude\":[\"istio-proxy\"]},"
    "\"multiline\":[{\"container\":\"app\",\"mode\":\"java\"}],"
    "\"parser\":[{\"container\":\"istio-proxy\",\"mode\":\"istio\"}]}}";

static const char *CR_NS =
    "{\"metadata\":{\"uid\":\"u-ns\",\"namespace\":\"payments\",\"name\":\"default\","
    "\"resourceVersion\":\"102\",\"generation\":1},"
    "\"spec\":{\"routes\":[{\"match\":{\"minSeverity\":\"error\"},\"sinks\":[\"loki\"]}]}}";

static const char *CR_CLUSTER =
    "{\"metadata\":{\"uid\":\"u-cl\",\"namespace\":\"" CP_NS "\",\"name\":\"default\","
    "\"resourceVersion\":\"103\",\"generation\":1},"
    "\"spec\":{\"routes\":[{\"sinks\":[\"loki\"]}]}}";

/* ------------------------------------------------------------------------- */

static void test_three_tiers_compile_in_order(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    CHECK(!lcstore_ready(s));
    const char *docs[] = { CR_APP, CR_NS, CR_CLUSTER };
    list_and_compile(s, docs, 3);

    CHECK(lcstore_ready(s));
    CHECK_U64(lcstore_count(s), 3);
    CHECK_U64(lcstore_rejected(s), 0);
    CHECK_U64(lcstore_generation(s), 1);

    /* The compiled table, as read by the agents' own parser. The application
     * tier comes first, then the namespace default, then the cluster
     * default. */
    const route_table *t = lcstore_routes(s);
    CHECK_U64(t->count, 4);
    if (t->count == 4) {
        CHECK_U64(t->rules[0].priority, LC_BAND_APP);
        CHECK(t->rules[0].drop);
        CHECK_STR(t->rules[0].origin, "payments/checkout");
        CHECK_U64(t->rules[1].priority, LC_BAND_APP);
        CHECK_U64(t->rules[2].priority, LC_BAND_NS);
        CHECK_STR(t->rules[2].origin, "payments/default");
        CHECK_U64(t->rules[3].priority, LC_BAND_CLUSTER);
        /* The cluster default is written as namespace: "*", never as an
         * empty match, because the agents refuse an empty match. */
        CHECK_STR(t->rules[3].match.namespace_, "*");
    }

    /* The selector is compiled into an expression that the agents
     * evaluate. */
    size_t      len  = 0;
    const char *text = lcstore_text(s, &len);
    CHECK(strstr(text, "where: \"label[app] == \\\"checkout\\\"\"") != nullptr);
    CHECK(strstr(text, "collect:") != nullptr);
    CHECK(strstr(text, "multiline:") != nullptr);
    CHECK(strstr(text, "text:") != nullptr);
    CHECK(strstr(text, "mode: istio") != nullptr);

    /* The whole document passes the agents' parser. The sinks are not
     * resolved, which is how the control plane must check it. */
    char              err[256] = { 0 };
    config_logconfig *d        = config_logconfig_parse(nullptr, text, len, err, sizeof(err));
    CHECK(d != nullptr);
    if (!d)
        test_failf(__FILE__, __LINE__, "round trip failed: %s", err);
    config_logconfig_free(d);

    lcstore_free(s);
}

static void test_compilation_is_deterministic(void)
{
    lcstore *a = store_new();
    lcstore *b = store_new();
    if (!a || !b)
        return;

    const char *fwd[] = { CR_APP, CR_NS, CR_CLUSTER };
    const char *rev[] = { CR_CLUSTER, CR_NS, CR_APP };
    list_and_compile(a, fwd, 3);
    list_and_compile(b, rev, 3);

    size_t      alen = 0, blen = 0;
    const char *at = lcstore_text(a, &alen);
    const char *bt = lcstore_text(b, &blen);
    CHECK_U64(alen, blen);
    CHECK(alen == blen && memcmp(at, bt, alen) == 0);
    /* Each store compiles once. The insertion order must not change even
     * the generation count. */
    CHECK_U64(lcstore_generation(a), 1);
    CHECK_U64(lcstore_generation(b), 1);

    lcstore_free(a);
    lcstore_free(b);
}

static void test_selector_keys_are_sorted_and_bracketed(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    const char *cr =
        "{\"metadata\":{\"uid\":\"u1\",\"namespace\":\"shop\",\"name\":\"web\","
        "\"resourceVersion\":\"1\",\"generation\":1},"
        "\"spec\":{\"selector\":{\"matchLabels\":{"
        "\"app.kubernetes.io/part-of\":\"shop\",\"app\":\"web\"}},"
        "\"routes\":[{\"sinks\":[\"loki\"]}]}}";
    const char *docs[] = { cr };
    list_and_compile(s, docs, 1);

    /* Keys are sorted and always use the bracket form, so that dots and
     * slashes in a label key do not depend on the expression lexer's word
     * rules. */
    const char *text = lcstore_text(s, nullptr);
    CHECK(strstr(text,
                 "where: \"label[app] == \\\"web\\\" && "
                 "label[app.kubernetes.io/part-of] == \\\"shop\\\"\"") != nullptr);

    lcstore_free(s);
}

static void test_one_broken_resource_stays_one(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    /* A selector in the control plane's namespace has no defined tier. */
    const char *bad =
        "{\"metadata\":{\"uid\":\"u-bad\",\"namespace\":\"" CP_NS "\",\"name\":\"sneaky\","
        "\"resourceVersion\":\"5\",\"generation\":1},"
        "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"x\"}},"
        "\"routes\":[{\"sinks\":[\"loki\"]}]}}";
    const char *docs[] = { CR_NS, bad };
    list_and_compile(s, docs, 2);

    CHECK_U64(lcstore_count(s), 2);
    CHECK_U64(lcstore_rejected(s), 1);
    /* The valid resource is still active. */
    CHECK_U64(lcstore_routes(s)->count, 1);
    CHECK(strstr(lcstore_text(s, nullptr), "payments/default") != nullptr);
    CHECK(strstr(lcstore_text(s, nullptr), "sneaky") == nullptr);

    lcstore_free(s);
}

struct verdicts {
    uint32_t seen;
    char     reason_of_loser[64];
};

static void collect_verdicts(void *ud, const lcstore_item *it)
{
    struct verdicts *v = ud;
    v->seen++;
    if (!it->accepted && strcmp(it->name, "zz-later") == 0)
        str_copy(v->reason_of_loser, sizeof(v->reason_of_loser), it->reason);
}

/* Returns a new application-tier resource in `ns` with `routes` routes. The
 * caller frees it. */
static char *app_with_routes(const char *ns, const char *name, unsigned routes)
{
    buf b = BUF_INIT;
    MUST_OK(buf_printf(&b,
                       "{\"metadata\":{\"uid\":\"u-%s\",\"namespace\":\"%s\",\"name\":\"%s\","
                       "\"resourceVersion\":\"7\",\"generation\":1},"
                       "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"%s\"}},\"routes\":[",
                       name, ns, name, name));
    for (unsigned i = 0; i < routes; i++)
        MUST_OK(buf_printf(&b, "%s{\"match\":{\"container\":\"c%u\"},\"sinks\":[\"loki\"]}",
                           i ? "," : "", i));
    MUST_OK(buf_puts(&b, "]}}"));
    MUST_OK(buf_putc(&b, '\0')); /* the caller reads it with strlen */
    return b.p;
}

struct budget_verdicts {
    char reason[8][64];
    char name[8][64];
    uint32_t n;
};

static void collect_budget(void *ud, const lcstore_item *it)
{
    struct budget_verdicts *v = ud;
    if (v->n < 8) {
        str_copy(v->name[v->n], sizeof(v->name[v->n]), it->name);
        str_copy(v->reason[v->n], sizeof(v->reason[v->n]), it->accepted ? "Accepted" : it->reason);
        v->n++;
    }
}

static const char *budget_reason(const struct budget_verdicts *v, const char *name)
{
    for (uint32_t i = 0; i < v->n; i++)
        if (strcmp(v->name[i], name) == 0)
            return v->reason[i];
    return "(absent)";
}

/* Checks that a resource's edit rules are narrowed by its namespace and
 * selector, as its routes are. The edit rules are compiled in the order they
 * apply: the cluster tier first, then the namespace, then the application.
 * This is the reverse of the route order. Every matching edit rule applies,
 * so the most specific resource comes last and has the final effect. */
static void test_edit_rules_compile_cluster_first(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    const char *app =
        "{\"metadata\":{\"uid\":\"u-app\",\"namespace\":\"payments\",\"name\":\"checkout\","
        "\"resourceVersion\":\"201\",\"generation\":1},"
        "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"checkout\"}},"
        "\"edit\":[{\"match\":{\"field\":\"status=5*\",\"where\":\"path = /api/*\"},"
        "\"severity\":\"warn\"},"
        "{\"remove\":[\"card_hint\",\"debug_*\"],\"rename\":{\"usr\":\"user\"},"
        "\"set\":{\"team\":\"pay \\\"ments\\\" \\\\ co\"}}]}}";
    const char *ns =
        "{\"metadata\":{\"uid\":\"u-ns\",\"namespace\":\"payments\",\"name\":\"default\","
        "\"resourceVersion\":\"202\",\"generation\":1},"
        "\"spec\":{\"edit\":[{\"match\":{\"stream\":\"stderr\"},"
        "\"defaultSeverity\":\"error\"}]}}";
    const char *cluster =
        "{\"metadata\":{\"uid\":\"u-cl\",\"namespace\":\"" CP_NS "\",\"name\":\"default\","
        "\"resourceVersion\":\"203\",\"generation\":1},"
        "\"spec\":{\"edit\":[{\"match\":{\"container\":\"istio-proxy\"},"
        "\"remove\":[\"x_*\"]}]}}";
    const char *docs[] = { app, ns, cluster };
    list_and_compile(s, docs, 3);
    CHECK_U64(lcstore_rejected(s), 0);

    size_t      len  = 0;
    const char *text = lcstore_text(s, &len);
    CHECK(strstr(text, "edit:") != nullptr);
    char              err[256] = { 0 };
    config_logconfig *d        = config_logconfig_parse(nullptr, text, len, err, sizeof(err));
    CHECK(d != nullptr);
    if (!d) {
        test_failf(__FILE__, __LINE__, "round trip failed: %s\n%s", err, text);
        lcstore_free(s);
        return;
    }
    const edit_table *t = config_logconfig_edit(d);
    CHECK_U64(t ? t->count : 0, 4);
    if (t && t->count == 4) {
        CHECK_STR(t->rules[0].origin, CP_NS "/default");
        CHECK_STR(t->rules[0].match.namespace_, "*");
        CHECK_STR(t->rules[0].match.container, "istio-proxy");
        CHECK_STR(t->rules[1].origin, "payments/default");
        CHECK_STR(t->rules[1].match.namespace_, "payments");
        CHECK(t->rules[1].match.has_stream);
        CHECK(t->rules[1].acts[0].op == EDIT_SEVERITY &&
              (t->rules[1].acts[0].flags & EDIT_F_UNSET));
        CHECK_STR(t->rules[2].origin, "payments/checkout");
        CHECK_STR(t->rules[2].match.namespace_, "payments");
        CHECK(t->rules[2].acts[0].op == EDIT_SEVERITY &&
              !(t->rules[2].acts[0].flags & EDIT_F_UNSET));
        CHECK_STR(t->rules[3].origin, "payments/checkout");
        CHECK_U64(t->rules[3].act_count, 4);
        if (t->rules[3].act_count == 4) {
            const edit_text *v = t->rules[3].acts[3].arg;
            CHECK_STR(v ? v->s : "", "pay \"ments\" \\ co");
        }
    }
    /* The selector is combined with the rule's own where, and both must
     * hold. */
    CHECK(strstr(text, "where: \"(label[app] == \\\"checkout\\\") && (path = /api/*)\"") !=
          nullptr);
    config_logconfig_free(d);
    lcstore_free(s);
}

/* Checks that an edit rule the agents would refuse is refused here, with the
 * agents' reason in its resource's status. The agents accept or refuse the
 * document as a whole, so one team's bad rule would make every agent refuse
 * the rules of every team. */
static void test_a_broken_edit_rule_is_its_resources_alone(void)
{
    lcstore *s = store_new();
    if (!s)
        return;
    const char *bad =
        "{\"metadata\":{\"uid\":\"u-bad\",\"namespace\":\"shop\",\"name\":\"default\","
        "\"resourceVersion\":\"301\",\"generation\":1},"
        "\"spec\":{\"edit\":[{\"set\":{\"ok\":\"1\"}},{\"rename\":{\"a\":\"a\"}}]}}";
    const char *bad_name =
        "{\"metadata\":{\"uid\":\"u-bad2\",\"namespace\":\"ops\",\"name\":\"default\","
        "\"resourceVersion\":\"302\",\"generation\":1},"
        "\"spec\":{\"edit\":[{\"set\":{\"a\\u0001b\":\"1\"}}]}}";
    const char *nothing =
        "{\"metadata\":{\"uid\":\"u-bad3\",\"namespace\":\"web\",\"name\":\"default\","
        "\"resourceVersion\":\"303\",\"generation\":1},"
        "\"spec\":{\"edit\":[{\"match\":{\"stream\":\"stderr\"}}]}}";
    const char *docs[] = { CR_NS, bad, bad_name, nothing };
    list_and_compile(s, docs, 4);

    CHECK_U64(lcstore_count(s), 4);
    CHECK_U64(lcstore_rejected(s), 3);
    struct budget_verdicts v = { 0 };
    lcstore_walk(s, collect_budget, &v);
    uint32_t invalid = 0;
    for (uint32_t i = 0; i < v.n; i++)
        invalid += strcmp(v.reason[i], "InvalidEdit") == 0;
    CHECK_U64(invalid, 3);
    /* The valid resource is active. */
    CHECK_U64(lcstore_routes(s)->count, 1);
    CHECK(strstr(lcstore_text(s, nullptr), "edit:") == nullptr);
    lcstore_free(s);
}

/* Checks how the room for 512 routes in the compiled document is shared when
 * the teams' resources want more. The room is given out by privilege. The
 * cluster default, written by the platform operators, gets its room before
 * any team's resource. A team's resource is left out only if it does not
 * fit. Resources get room by tier, then by namespace, and a resource after
 * one that did not fit is still admitted if it fits. If the room were given
 * out in canonical order, which puts the application tier first, the
 * operators' own default would be left out once the teams had used up the
 * room. If everything after the first misfit were left out, resources that
 * still fit would be lost. */
static void test_the_budget_serves_the_cluster_tier_first(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    /* Sorted by name, the applications come in this order. 200 + 200 + 112
     * routes fill exactly the 512 there is room for. If the applications got
     * room first, none would be left for the cluster default's one route. */
    char *a = app_with_routes("alpha", "a-first", 200);
    char *b = app_with_routes("beta", "b-second", 200);
    char *c = app_with_routes("gamma", "c-third", 200);  /* 1 + 400 + 200: no room */
    char *d = app_with_routes("zeta", "d-fourth", 112);  /* 1 + 400 + 112: no room */
    char *f = app_with_routes("zz", "e-fifth", 10);      /* 1 + 400 + 10: room */
    const char *docs[] = { a, b, c, d, f, CR_CLUSTER };
    list_and_compile(s, docs, 6);

    struct budget_verdicts v = { 0 };
    lcstore_walk(s, collect_budget, &v);
    CHECK_U64(v.n, 6);
    CHECK_STR(budget_reason(&v, "default"), "Accepted");
    CHECK_STR(budget_reason(&v, "a-first"), "Accepted");
    CHECK_STR(budget_reason(&v, "b-second"), "Accepted");
    CHECK_STR(budget_reason(&v, "c-third"), "Overflow");
    CHECK_STR(budget_reason(&v, "d-fourth"), "Overflow");
    CHECK_STR(budget_reason(&v, "e-fifth"), "Accepted");
    CHECK_U64(lcstore_rejected(s), 2);

    /* The document holds exactly those, in the agents' priority order: the
     * application tier first, the cluster default last. */
    const route_table *t = lcstore_routes(s);
    CHECK_U64(t->count, 200 + 200 + 10 + 1);
    if (t->count == 411)
        CHECK_U64(t->rules[410].priority, LC_BAND_CLUSTER);

    free(a);
    free(b);
    free(c);
    free(d);
    free(f);
    lcstore_free(s);
}

static void test_duplicate_default_loses_deterministically(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    const char *first =
        "{\"metadata\":{\"uid\":\"u-a\",\"namespace\":\"payments\",\"name\":\"default\","
        "\"resourceVersion\":\"1\",\"generation\":1},"
        "\"spec\":{\"routes\":[{\"sinks\":[\"loki\"]}]}}";
    const char *later =
        "{\"metadata\":{\"uid\":\"u-b\",\"namespace\":\"payments\",\"name\":\"zz-later\","
        "\"resourceVersion\":\"2\",\"generation\":1},"
        "\"spec\":{\"routes\":[{\"action\":\"drop\"}]}}";

    /* The losing resource is inserted first. The winner is the resource
     * whose name sorts first, not the one that arrived first. */
    const char *docs[] = { later, first };
    list_and_compile(s, docs, 2);

    CHECK_U64(lcstore_rejected(s), 1);
    const route_table *t = lcstore_routes(s);
    CHECK_U64(t->count, 1);
    if (t->count == 1)
        CHECK(!t->rules[0].drop);

    struct verdicts v = { 0 };
    lcstore_walk(s, collect_verdicts, &v);
    CHECK_U64(v.seen, 2);
    CHECK_STR(v.reason_of_loser, "DuplicateDefault");

    lcstore_free(s);
}

/* Checks that a resource demoted by the compile pass keeps its parsed rules.
 * Here it is demoted as a duplicate default. When the demotion no longer
 * applies, the resource comes back whole. If its compiled rules were
 * discarded with the demotion, it would come back as Accepted in its status
 * but be missing from the document. */
static void test_a_demoted_resource_returns_whole(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    const char *first =
        "{\"metadata\":{\"uid\":\"u-a\",\"namespace\":\"payments\",\"name\":\"default\","
        "\"resourceVersion\":\"1\",\"generation\":1},"
        "\"spec\":{\"routes\":[{\"sinks\":[\"loki\"]}]}}";
    const char *later =
        "{\"metadata\":{\"uid\":\"u-b\",\"namespace\":\"payments\",\"name\":\"zz-later\","
        "\"resourceVersion\":\"2\",\"generation\":1},"
        "\"spec\":{\"routes\":[{\"action\":\"drop\"}],"
        "\"collect\":{\"default\":true,\"exclude\":[\"sidecar\"]}}}";
    const char *docs[] = { later, first };
    list_and_compile(s, docs, 2);
    CHECK_U64(lcstore_rejected(s), 1);
    CHECK_U64(lcstore_routes(s)->count, 1);
    CHECK(strstr(lcstore_text(s, nullptr), "sidecar") == nullptr);

    /* Delete the winner. The other resource is now the namespace default,
     * with its routes and its collect rule. */
    lcstore_sink(s)->remove(lcstore_sink(s)->ud, "u-a");
    lcstore_tick(s, 10000);
    lcstore_tick(s, 20000);
    CHECK_U64(lcstore_count(s), 1);
    CHECK_U64(lcstore_rejected(s), 0);
    const route_table *t = lcstore_routes(s);
    CHECK_U64(t->count, 1);
    if (t->count == 1) {
        CHECK(t->rules[0].drop);
        CHECK_STR(t->rules[0].origin, "payments/zz-later");
    }
    CHECK(strstr(lcstore_text(s, nullptr), "sidecar") != nullptr);

    lcstore_free(s);
}

struct first_reason {
    char reason[64];
};

static void collect_first_reason(void *ud, const lcstore_item *it)
{
    struct first_reason *v = ud;
    if (!it->accepted && !v->reason[0])
        str_copy(v->reason, sizeof(v->reason), it->reason);
}

/* Checks that the sink check lists each sink name of a resource's routes
 * once. A resource can name one sink hundreds of times. A resource that names
 * more distinct sinks than the list holds is refused, instead of being
 * checked only in part. A name the check skipped would go into the document,
 * and every agent refuses a document that names a sink it does not have. */
static void test_sink_names_are_listed_once(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    buf b = BUF_INIT;
    MUST_OK(buf_puts(&b, "{\"metadata\":{\"uid\":\"u-many\",\"namespace\":\"payments\","
                         "\"name\":\"many\",\"resourceVersion\":\"1\",\"generation\":1},"
                         "\"spec\":{\"routes\":["));
    for (int i = 0; i < 300; i++)
        MUST_OK(buf_printf(&b, "%s{\"match\":{\"container\":\"c%d\"},\"sinks\":[\"loki\"]}",
                           i ? "," : "", i));
    MUST_OK(buf_puts(&b, "]}}"));
    MUST_OK(buf_putc(&b, '\0'));
    const char *docs[] = { b.p };
    list_and_compile(s, docs, 1);
    CHECK_U64(lcstore_rejected(s), 0);
    CHECK_U64(lcstore_routes(s)->count, 300);
    buf_free(&b);

    buf too = BUF_INIT;
    MUST_OK(buf_puts(&too, "{\"metadata\":{\"uid\":\"u-wide\",\"namespace\":\"payments\","
                           "\"name\":\"wide\",\"resourceVersion\":\"2\",\"generation\":1},"
                           "\"spec\":{\"routes\":["));
    for (int i = 0; i < 257; i++)
        MUST_OK(buf_printf(&too, "%s{\"match\":{\"container\":\"c%d\"},\"sinks\":[\"s%d\"]}",
                           i ? "," : "", i, i));
    MUST_OK(buf_puts(&too, "]}}"));
    MUST_OK(buf_putc(&too, '\0'));
    const char *wide[] = { too.p };
    list_and_compile(s, wide, 1);
    CHECK_U64(lcstore_rejected(s), 1);
    struct first_reason v = { 0 };
    lcstore_walk(s, collect_first_reason, &v);
    CHECK_STR(v.reason, "InvalidRoute");
    buf_free(&too);

    lcstore_free(s);
}

static void test_status_echo_does_not_recompile(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    const char *docs[] = { CR_NS };
    list_and_compile(s, docs, 1);
    CHECK_U64(lcstore_generation(s), 1);

    /* The same resource comes back with a higher resourceVersion and a
     * status. This is the echo of this replica's status patch, or of the
     * other replica's. generation is unchanged, so nothing is parsed or sent
     * again. */
    put_json(s, "{\"metadata\":{\"uid\":\"u-ns\",\"namespace\":\"payments\","
                "\"name\":\"default\",\"resourceVersion\":\"200\",\"generation\":1},"
                "\"status\":{\"observedGeneration\":1,\"tier\":\"namespace\","
                "\"accepted\":\"True\",\"reason\":\"Accepted\",\"message\":\"\"},"
                "\"spec\":{\"routes\":[{\"match\":{\"minSeverity\":\"error\"},"
                "\"sinks\":[\"loki\"]}]}}");
    lcstore_tick(s, 10000);
    lcstore_tick(s, 20000);
    CHECK_U64(lcstore_generation(s), 1);

    /* A real spec change increments generation and causes a new compile. */
    put_json(s, "{\"metadata\":{\"uid\":\"u-ns\",\"namespace\":\"payments\","
                "\"name\":\"default\",\"resourceVersion\":\"201\",\"generation\":2},"
                "\"spec\":{\"routes\":[{\"action\":\"drop\"}]}}");
    lcstore_tick(s, 30000);
    lcstore_tick(s, 40000);
    CHECK_U64(lcstore_generation(s), 2);
    CHECK(lcstore_routes(s)->count == 1 && lcstore_routes(s)->rules[0].drop);

    lcstore_free(s);
}

/* Checks a restore of etcd from a snapshot without --bump-revision. The
 * relist after the restore brings a resource back as it was, with a lower
 * resourceVersion and an older generation. This is the only case in which a
 * consistent list, and the watch after it, is older than what the store had
 * before. If the store kept the newer entry, it would keep compiling a spec
 * the cluster no longer has. It would also ignore every change to the
 * resource until the version passed the old one. */
static void test_a_restored_resource_is_taken_back(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    const char *now[] = { "{\"metadata\":{\"uid\":\"u-ns\",\"namespace\":\"payments\","
                          "\"name\":\"default\",\"resourceVersion\":\"500\",\"generation\":3},"
                          "\"spec\":{\"routes\":[{\"action\":\"drop\"}]}}" };
    list_and_compile(s, now, 1);
    CHECK(lcstore_routes(s)->count == 1 && lcstore_routes(s)->rules[0].drop);

    const char *restored[] = { "{\"metadata\":{\"uid\":\"u-ns\",\"namespace\":\"payments\","
                               "\"name\":\"default\",\"resourceVersion\":\"400\","
                               "\"generation\":2},"
                               "\"spec\":{\"routes\":[{\"sinks\":[\"loki\"]}]}}" };
    list_and_compile(s, restored, 1);
    CHECK(lcstore_routes(s)->count == 1 && !lcstore_routes(s)->rules[0].drop);

    /* A change made after the restore is also accepted, although its
     * version is still below the one the store had before. */
    put_json(s, "{\"metadata\":{\"uid\":\"u-ns\",\"namespace\":\"payments\","
                "\"name\":\"default\",\"resourceVersion\":\"401\",\"generation\":3},"
                "\"spec\":{\"routes\":[{\"match\":{\"minSeverity\":\"error\"},"
                "\"action\":\"drop\"}]}}");
    lcstore_tick(s, 60000);
    lcstore_tick(s, 70000);
    CHECK(lcstore_routes(s)->count == 1 && lcstore_routes(s)->rules[0].drop);
    CHECK_U64(lcstore_routes(s)->count ? lcstore_routes(s)->rules[0].match.min_severity : 0,
              (uint64_t)LOG_SEV_ERROR);

    lcstore_free(s);
}

/* Checks an etcd restore where the resource is edited again before this
 * replica lists it, because its relist was in backoff while the apiserver
 * came back. The list then shows the same generation the store has, but a
 * different spec. If this were treated as a status echo, the store would
 * keep compiling the lost spec until the next edit. */
static void test_the_same_generation_with_another_spec_is_taken(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    const char *held[] = { "{\"metadata\":{\"uid\":\"u-ns\",\"namespace\":\"payments\","
                           "\"name\":\"default\",\"resourceVersion\":\"500\",\"generation\":6},"
                           "\"spec\":{\"routes\":[{\"action\":\"drop\"}]}}" };
    list_and_compile(s, held, 1);
    CHECK(lcstore_routes(s)->count == 1 && lcstore_routes(s)->rules[0].drop);
    uint64_t gen = lcstore_generation(s);

    const char *again[] = { "{\"metadata\":{\"uid\":\"u-ns\",\"namespace\":\"payments\","
                            "\"name\":\"default\",\"resourceVersion\":\"430\",\"generation\":6},"
                            "\"spec\":{\"routes\":[{\"sinks\":[\"loki\"]}]}}" };
    list_and_compile(s, again, 1);
    CHECK(lcstore_routes(s)->count == 1 && !lcstore_routes(s)->rules[0].drop);
    CHECK(lcstore_generation(s) > gen);

    lcstore_free(s);
}

/* Checks that the first compile waits for the agents' ConfigMap, because
 * sink names are checked against it. Nothing is compiled, and no status is
 * written, until the read has succeeded or failed. Otherwise a LogConfig LIST
 * that arrives before the read would mark a resource with an unknown sink as
 * Accepted, and demote it a moment later. A failed read does not delay the
 * compile. */
static void test_the_first_compile_waits_for_the_agents_configmap(void)
{
    cpstore_config ccfg = {
        .document   = CPSTORE_AGENT_CONFIG,
        .namespace_ = CP_NS,
        .name       = "logagent",
        .key        = "logagent.yaml",
        .endpoint   = "127.0.0.1:1",
        .token_file = "/nonexistent/logagent-test-token",
        .plaintext  = true,
    };
    cpstore *agents = cpstore_new(nullptr, &ccfg);
    CHECK(agents != nullptr);
    if (!agents)
        return;

    lcstore_config cfg = { .cp_namespace = CP_NS, .agent_config = agents };
    lcstore       *s   = lcstore_new(nullptr, &cfg);
    CHECK(s != nullptr);
    if (!s) {
        cpstore_free(agents);
        return;
    }
    const char *docs[] = { CR_CLUSTER };
    list_and_compile(s, docs, 1);
    CHECK(!cpstore_answered(agents));
    CHECK(!lcstore_ready(s));
    CHECK_U64(lcstore_generation(s), 0);

    /* The read fails, here because the token file cannot be read. The
     * compile then runs without the ConfigMap. */
    cpstore_tick(agents, 6000);
    CHECK(cpstore_answered(agents));
    CHECK(!cpstore_ready(agents));
    lcstore_tick(s, 6000);
    lcstore_tick(s, 7000);
    CHECK(lcstore_ready(s));
    CHECK_U64(lcstore_generation(s), 1);
    CHECK_U64(lcstore_count(s), 1);

    lcstore_free(s);
    cpstore_free(agents);
}

struct edit_reasons {
    char message[4][256];
    uint32_t n;
};

static void collect_messages(void *ud, const lcstore_item *it)
{
    struct edit_reasons *r = ud;
    if (!it->accepted && r->n < 4)
        str_copy(r->message[r->n++], sizeof(r->message[0]), it->message);
}

/* Checks that edit rules count against the document's limit of 512, like the
 * other sections. Seventeen namespaces with 32 rules each want 544. The last
 * namespace in name order is left out with Overflow, and the others are
 * active. */
static void test_edit_rules_have_a_ceiling(void)
{
    lcstore *s = store_new();
    if (!s)
        return;
    char       *docs[17];
    const char *view[17];
    for (unsigned d = 0; d < 17; d++) {
        buf b = BUF_INIT;
        MUST_OK(buf_printf(&b,
                           "{\"metadata\":{\"uid\":\"u-e%02u\",\"namespace\":\"ns%02u\","
                           "\"name\":\"edits\",\"resourceVersion\":\"7\",\"generation\":1},"
                           "\"spec\":{\"edit\":[",
                           d, d));
        for (unsigned i = 0; i < 32; i++)
            MUST_OK(buf_printf(&b, "%s{\"set\":{\"f%u\":\"1\"}}", i ? "," : "", i));
        MUST_OK(buf_puts(&b, "]}}"));
        MUST_OK(buf_putc(&b, '\0'));
        docs[d] = b.p;
        view[d] = docs[d];
    }
    list_and_compile(s, view, 17);
    struct budget_verdicts v = { 0 };
    lcstore_walk(s, collect_budget, &v);
    CHECK_U64(lcstore_rejected(s), 1);
    char              err[256] = { 0 };
    size_t            len      = 0;
    const char       *text     = lcstore_text(s, &len);
    config_logconfig *d        = config_logconfig_parse(nullptr, text, len, err, sizeof(err));
    CHECK(d != nullptr);
    if (d) {
        CHECK_U64(config_logconfig_edit(d)->count, 512);
        config_logconfig_free(d);
    }
    CHECK(strstr(text, "ns15/edits") != nullptr);
    CHECK(strstr(text, "ns16/edits") == nullptr);
    for (unsigned i = 0; i < 17; i++)
        free(docs[i]);
    lcstore_free(s);
}

/* Compiles one resource with the given `spec`. Returns its status message if
 * it is refused, or "" if not. The result is in a static buffer. */
static const char *refusal(const char *spec)
{
    static char message[256];
    message[0] = '\0';
    lcstore *s = store_new();
    if (!s)
        return message;
    char doc[1024];
    snprintf(doc, sizeof(doc),
             "{\"metadata\":{\"uid\":\"u-r\",\"namespace\":\"shop\",\"name\":\"default\","
             "\"resourceVersion\":\"1\",\"generation\":1},\"spec\":%s}",
             spec);
    const char *docs[] = { doc };
    list_and_compile(s, docs, 1);
    struct edit_reasons r = { 0 };
    lcstore_walk(s, collect_messages, &r);
    if (r.n == 1)
        str_copy(message, sizeof(message), r.message[0]);
    lcstore_free(s);
    return message;
}

/* Checks the status message of a refused edit rule. It names the rule and
 * the reason. It uses the resource's own field names where they exist, and
 * the agents' error text for checks that only the agents do. */
static void test_a_refused_edit_rule_says_why(void)
{
    CHECK(strstr(refusal("{\"edit\":[{\"severity\":\"warn\",\"defaultSeverity\":\"info\"}]}"),
                 "edit[0] takes severity or defaultSeverity, not both") != nullptr);
    CHECK(strstr(refusal("{\"edit\":[{\"set\":{\"a\":\"1\"}},{\"match\":{\"stream\":"
                         "\"stderr\"}}]}"),
                 "edit[1] does nothing: it takes remove, rename, set, severity or "
                 "defaultSeverity") != nullptr);
    CHECK(strstr(refusal("{\"edit\":[{\"rename\":{\"a\\u0001\":\"b\"}}]}"),
                 "edit[0].rename has a key that is not a field's name") != nullptr);
    CHECK(strstr(refusal("{\"edit\":[{\"remove\":[\"ok\",\"a\\u007f\"]}]}"),
                 "edit[0].remove[1] is not a field's name") != nullptr);
    CHECK(strstr(refusal("{\"edit\":[{\"set\":{\"a\":\"x\\ty\"}}]}"),
                 "edit[0].set.a must be up to 256 characters") != nullptr);

    lcstore *s = store_new();
    if (!s)
        return;
    const char *bad =
        "{\"metadata\":{\"uid\":\"u-bad\",\"namespace\":\"shop\",\"name\":\"default\","
        "\"resourceVersion\":\"301\",\"generation\":1},"
        "\"spec\":{\"edit\":[{\"set\":{\"ok\":\"1\"}},{\"rename\":{\"a\":\"a\"}}]}}";
    const char *docs[] = { bad };
    list_and_compile(s, docs, 1);
    struct edit_reasons r = { 0 };
    lcstore_walk(s, collect_messages, &r);
    CHECK_U64(r.n, 1);
    if (r.n == 1) {
        CHECK(strstr(r.message[0], "edit[1]") != nullptr);
        CHECK(strstr(r.message[0], "the name it has") != nullptr);
        /* No line number, because it would refer to the compiled document,
         * which users do not see. */
        CHECK(strncmp(r.message[0], "line ", 5) != 0);
    }
    lcstore_free(s);
}

/* Checks that a rename map whose result depends on order is refused. The
 * apiserver returns the map with its keys sorted, not as written, and the
 * agents rename in the order they receive. The status says what to write
 * instead. */
static void test_a_rename_that_hangs_on_order_is_refused(void)
{
    /* x and y are swapped through tmp. In the order the apiserver sends, the
     * agents would rename tmp first, then x to tmp, then y to x. */
    const char *swap = refusal("{\"edit\":[{\"rename\":{\"tmp\":\"y\",\"x\":\"tmp\","
                               "\"y\":\"x\"}}]}");
    CHECK(strstr(swap, "edit[0].rename") != nullptr);
    CHECK(strstr(swap, "one rule for each step") != nullptr);
    /* A chain, in either order. */
    CHECK(strstr(refusal("{\"edit\":[{\"rename\":{\"a\":\"b\",\"b\":\"c\"}}]}"),
                 "edit[0].rename renames a to b, and b to another name") != nullptr);
    CHECK(strstr(refusal("{\"edit\":[{\"set\":{\"k\":\"v\"}},{\"rename\":{\"b\":\"c\","
                         "\"a\":\"b\"}}]}"),
                 "edit[1].rename renames a to b, and b to another name") != nullptr);
    /* Two fields renamed to one name. Which one remains would depend on the
     * sort order. */
    CHECK(strstr(refusal("{\"edit\":[{\"rename\":{\"a\":\"x\",\"b\":\"x\"}}]}"),
                 "edit[0].rename gives x to two fields") != nullptr);
    /* The same steps as separate rules are applied in the order written, so
     * they are accepted. */
    CHECK_STR(refusal("{\"edit\":[{\"rename\":{\"x\":\"tmp\"}},{\"rename\":{\"y\":\"x\"}},"
                      "{\"rename\":{\"tmp\":\"y\"}}]}"),
              "");
    /* Renames that do not overlap are accepted. */
    CHECK_STR(refusal("{\"edit\":[{\"rename\":{\"usr\":\"user\",\"lvl\":\"level\"}}]}"), "");
}

/* Checks a where that the agents accept as written, but not after the
 * resource's selector is put in front of it, which adds one level of
 * parentheses and a few terms. The resource is refused with the agents'
 * reason. Every other resource is compiled and sent as before. */
static void test_a_where_too_deep_with_its_selector_is_its_resources_alone(void)
{
    char deep[256] = { 0 }, wide[1100] = { 0 };
    size_t at = 0;
    for (int i = 0; i < 32; i++)
        deep[at++] = '(';
    at += (size_t)snprintf(deep + at, sizeof(deep) - at, "path = /a");
    for (int i = 0; i < 32; i++)
        deep[at++] = ')';
    at = 0;
    /* 511 terms alone, and two more with the selector's test and its
     * "and". */
    for (int i = 0; i < 256; i++)
        at += (size_t)snprintf(wide + at, sizeof(wide) - at, "%sa", i ? "||" : "");
    const char *const WHERE[] = { deep, wide };

    for (size_t k = 0; k < _Countof(WHERE); k++) {
        lcstore *s = store_new();
        if (!s)
            return;
        char culprit[2048];
        snprintf(culprit, sizeof(culprit),
                 "{\"metadata\":{\"uid\":\"u-deep\",\"namespace\":\"team-a\",\"name\":\"deep\","
                 "\"resourceVersion\":\"5\",\"generation\":1},"
                 "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"api\"}},"
                 "\"routes\":[{\"match\":{\"where\":\"%s\"},\"sinks\":[\"loki\"]}]}}",
                 WHERE[k]);
        const char *docs[] = {
            "{\"metadata\":{\"uid\":\"u-b\",\"namespace\":\"team-b\",\"name\":\"default\","
            "\"resourceVersion\":\"4\",\"generation\":1},"
            "\"spec\":{\"routes\":[{\"sinks\":[\"loki\"]}]}}",
            culprit,
        };
        list_and_compile(s, docs, 2);
        CHECK_U64(lcstore_rejected(s), 1);
        struct edit_reasons r = { 0 };
        lcstore_walk(s, collect_messages, &r);
        CHECK_U64(r.n, 1);
        if (r.n == 1)
            CHECK(strstr(r.message[0], "routes[0].match.where") != nullptr);
        size_t      len  = 0;
        const char *text = lcstore_text(s, &len);
        CHECK(text && strstr(text, "team-b/default") != nullptr);
        CHECK(!text || strstr(text, "team-a/deep") == nullptr);
        lcstore_free(s);
    }
}

/* Acts as the apiserver on the loopback. Accepts the next request on
 * `listener` and responds with the agents' ConfigMap, which has `yaml` under
 * logagent.yaml. Returns true once the store holds it. */
static bool configmap_served(int listener, evloop *l, cpstore *c, const char *yaml)
{
    int fd = -1;
    for (int i = 0; i < 400 && fd < 0; i++) {
        (void)cpstore_tick(c, now_mono_ms());
        (void)loop_run_once(l, 5);
        fd = accept4(listener, nullptr, nullptr, SOCK_NONBLOCK);
    }
    if (fd < 0)
        return false;
    char   req[4096] = { 0 };
    size_t have      = 0;
    for (int i = 0; i < 200 && !strstr(req, "\r\n\r\n"); i++) {
        (void)loop_run_once(l, 5);
        ssize_t n = read(fd, req + have, sizeof(req) - 1 - have);
        if (n > 0)
            have += (size_t)n;
        req[have] = '\0';
    }
    buf body = BUF_INIT;
    MUST_OK(buf_puts(&body, "{\"metadata\":{\"resourceVersion\":\"1\"},"
                            "\"data\":{\"logagent.yaml\":\""));
    for (const char *q = yaml; *q; q++) {
        if (*q == '\n')
            MUST_OK(buf_puts(&body, "\\n"));
        else if (*q == '"' || *q == '\\')
            MUST_OK(buf_printf(&body, "\\%c", *q));
        else
            MUST_OK(buf_putc(&body, *q));
    }
    MUST_OK(buf_puts(&body, "\"}}"));
    char head[160];
    int  hl = snprintf(head, sizeof(head),
                       "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                       "Content-Length: %zu\r\n\r\n",
                       body.len);
    bool sent = strstr(req, "GET /api/v1/namespaces/" CP_NS "/configmaps/logagent") &&
                write(fd, head, (size_t)hl) == hl &&
                write(fd, body.p, body.len) == (ssize_t)body.len;
    buf_free(&body);
    for (int i = 0; sent && i < 400 && !cpstore_ready(c); i++) {
        (void)cpstore_tick(c, now_mono_ms());
        (void)loop_run_once(l, 5);
    }
    close(fd);
    return sent && cpstore_ready(c);
}

/* A control plane's store of the agents' ConfigMap, read from a stand-in
 * apiserver. agents_up returns false, with nothing stored, if the ConfigMap
 * was not read. */
typedef struct {
    int      listener;
    evloop  *l;
    cpstore *agents;
} agents_env;

static bool agents_up(agents_env *a, const char *yaml)
{
    *a                    = (agents_env){ .listener = -1 };
    a->listener           = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in at = { .sin_family = AF_INET };
    at.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
    socklen_t alen        = sizeof(at);
    CHECK(a->listener >= 0 && bind(a->listener, (struct sockaddr *)&at, sizeof(at)) == 0 &&
          listen(a->listener, 4) == 0 &&
          getsockname(a->listener, (struct sockaddr *)&at, &alen) == 0);
    char endpoint[32];
    snprintf(endpoint, sizeof(endpoint), "127.0.0.1:%d", (int)ntohs(at.sin_port));
    a->l                = loop_new();
    cpstore_config ccfg = {
        .document   = CPSTORE_AGENT_CONFIG,
        .namespace_ = CP_NS,
        .name       = "logagent",
        .key        = "logagent.yaml",
        .endpoint   = endpoint,
        .token_file = "",
        .plaintext  = true,
    };
    a->agents = a->l ? cpstore_new(a->l, &ccfg) : nullptr;
    CHECK(a->agents != nullptr);
    if (a->agents && configmap_served(a->listener, a->l, a->agents, yaml))
        return true;
    test_failf(__FILE__, __LINE__, "the agents' ConfigMap was not read");
    return false;
}

static void agents_down(agents_env *a)
{
    cpstore_free(a->agents);
    loop_free(a->l);
    if (a->listener >= 0)
        close(a->listener);
}

/* Checks resources against the agents' ConfigMap. A resource that every
 * agent would drop is left out of the document, and its status says why.
 * This happens for a sink that no agent has, and for edit rules that do not
 * fit into a record. Edit rules do not fit if they add more fields than fit
 * next to the fields a line can have lifted. This counts the ConfigMap's own
 * edit rules and those of earlier resources in the order the rules apply.
 * Edit rules also do not fit if they set a value longer than a lifted value
 * may be. The other resources are active. */
static void test_the_agents_configmap_is_the_evidence(void)
{
    static const char *const AGENTS = "parse:\n"
                                      "  json:\n"
                                      "    max_fields: 120\n"
                                      "    max_field_bytes: 16\n"
                                      "sinks:\n"
                                      "  - name: loki\n"
                                      "    type: stdout\n"
                                      "edit:\n"
                                      "  - set: { a: \"1\", b: \"1\" }\n"
                                      "routes:\n"
                                      "  - match: {}\n"
                                      "    sinks: [loki]\n";
    agents_env a;
    if (!agents_up(&a, AGENTS)) {
        agents_down(&a);
        return;
    }

    lcstore_config cfg = { .cp_namespace = CP_NS, .agent_config = a.agents };
    lcstore       *s   = lcstore_new(nullptr, &cfg);
    CHECK(s != nullptr);
    if (s) {
#define LC(ns_, name_, spec)                                                                       \
    "{\"metadata\":{\"uid\":\"u-" name_ "\",\"namespace\":\"" ns_ "\",\"name\":\"" name_ "\","   \
    "\"resourceVersion\":\"9\",\"generation\":1},\"spec\":" spec "}"
        const char *docs[] = {
            /* The cluster resource adds two of the six fields there is room
             * for. */
            LC(CP_NS, "platform", "{\"edit\":[{\"set\":{\"c\":\"1\",\"d\":\"1\",\"a\":\"2\"}}]}"),
            /* A value longer than the agents allow for a field. */
            LC("ops", "long", "{\"edit\":[{\"set\":{\"k\":\"seventeen bytes!!\"}}]}"),
            /* Five more fields, but only four are left. */
            LC("shop", "wide",
               "{\"edit\":[{\"set\":{\"e\":\"1\",\"f\":\"1\"}},"
               "{\"match\":{\"container\":\"api\"},\"set\":{\"g\":\"1\",\"h\":\"1\",\"i\":\"1\"}}]}"),
            /* One more field after that, which fits. */
            LC("web", "narrow", "{\"edit\":[{\"set\":{\"j\":\"1\"}}]}"),
            LC("pay", "typo", "{\"routes\":[{\"sinks\":[\"nowhere\"]}]}"),
            LC("billing", "fine", "{\"routes\":[{\"sinks\":[\"loki\"]}]}"),
        };
#undef LC
        list_and_compile(s, docs, _Countof(docs));
        struct budget_verdicts v = { 0 };
        lcstore_walk(s, collect_budget, &v);
        CHECK_STR(budget_reason(&v, "platform"), "Accepted");
        CHECK_STR(budget_reason(&v, "long"), "EditDoesNotFit");
        CHECK_STR(budget_reason(&v, "wide"), "EditDoesNotFit");
        CHECK_STR(budget_reason(&v, "narrow"), "Accepted");
        CHECK_STR(budget_reason(&v, "typo"), "UnknownSink");
        CHECK_STR(budget_reason(&v, "fine"), "Accepted");
        CHECK_U64(lcstore_rejected(s), 3);
        const char *text = lcstore_text(s, nullptr);
        CHECK(strstr(text, "\"" CP_NS "/platform\"") != nullptr);
        CHECK(strstr(text, "\"web/narrow\"") != nullptr);
        CHECK(strstr(text, "\"billing/fine\"") != nullptr);
        CHECK(strstr(text, "ops/long") == nullptr);
        CHECK(strstr(text, "shop/wide") == nullptr);
        CHECK(strstr(text, "pay/typo") == nullptr);
        lcstore_free(s);
    }
    agents_down(&a);
}

/* The status reason of every resource, by namespace and name. */
struct verdicts_by_ns {
    char     at[48][80];
    char     reason[48][64];
    uint32_t n;
};

static void collect_by_ns(void *ud, const lcstore_item *it)
{
    struct verdicts_by_ns *v = ud;
    if (v->n < 48) {
        snprintf(v->at[v->n], sizeof(v->at[v->n]), "%s/%s", it->ns, it->name);
        str_copy(v->reason[v->n], sizeof(v->reason[v->n]), it->accepted ? "Accepted" : it->reason);
        v->n++;
    }
}

static const char *verdict_of(const struct verdicts_by_ns *v, const char *at)
{
    for (uint32_t i = 0; i < v->n; i++)
        if (strcmp(v->at[i], at) == 0)
            return v->reason[i];
    return "(absent)";
}

/* Writes to `out` a namespace default with `rules` edit rules. Each rule sets
 * the severity, except the first, which is `first` if that is not null. */
static void default_with_rules(char *out, size_t cap, const char *ns, unsigned rules,
                               const char *first)
{
    int n = snprintf(out, cap,
                     "{\"metadata\":{\"uid\":\"u-%s\",\"namespace\":\"%s\","
                     "\"name\":\"default\",\"resourceVersion\":\"9\",\"generation\":1},"
                     "\"spec\":{\"edit\":[",
                     ns, ns);
    for (unsigned i = 0; i < rules && n > 0 && (size_t)n < cap; i++)
        n += snprintf(out + n, cap - (size_t)n, "%s%s", i ? "," : "",
                      i == 0 && first ? first : "{\"severity\":\"info\"}");
    if (n > 0 && (size_t)n < cap)
        snprintf(out + n, cap - (size_t)n, "]}}");
}

/* Checks that the room in a record is computed from the rules the document
 * keeps after its limits. A resource that the limits leave out uses none of
 * the room. A resource in the document is checked even if all resources
 * together ask for more rules than the agents' parser accepts in one
 * document. The limits exist for that case. */
static void test_the_room_is_judged_on_what_the_ceilings_keep(void)
{
    static const char *const AGENTS = "parse:\n"
                                      "  json:\n"
                                      "    max_fields: 127\n"
                                      "sinks:\n"
                                      "  - name: loki\n"
                                      "    type: stdout\n"
                                      "routes:\n"
                                      "  - match: {}\n"
                                      "    sinks: [loki]\n";
    agents_env a;
    if (!agents_up(&a, AGENTS)) {
        agents_down(&a);
        return;
    }
    lcstore_config cfg = { .cp_namespace = CP_NS, .agent_config = a.agents };
    static char    docs[40][2048];
    const char    *list[40];

    /* There is room for one field. Ten cluster rules and fifteen defaults of
     * 32 rules use 490 of the 512 edit rules allowed. The sixteenth default,
     * which would set the one field, does not fit. The application's
     * resource, which sets another field, fits and gets the room. */
    lcstore *s = lcstore_new(nullptr, &cfg);
    CHECK(s != nullptr);
    if (s) {
        unsigned n = 0;
        default_with_rules(docs[n], sizeof(docs[n]), CP_NS, 10, nullptr);
        n++;
        for (unsigned i = 1; i <= 16; i++, n++) {
            char ns[8];
            snprintf(ns, sizeof(ns), "n%02u", i);
            default_with_rules(docs[n], sizeof(docs[n]), ns, 32,
                               i == 16 ? "{\"set\":{\"x\":\"1\"}}" : nullptr);
        }
        snprintf(docs[n++], sizeof(docs[0]), "%s",
                 "{\"metadata\":{\"uid\":\"u-api\",\"namespace\":\"payments\","
                 "\"name\":\"api\",\"resourceVersion\":\"9\",\"generation\":1},"
                 "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"api\"}},"
                 "\"edit\":[{\"set\":{\"y\":\"1\"}}]}}");
        for (unsigned i = 0; i < n; i++)
            list[i] = docs[i];
        list_and_compile(s, list, n);
        struct verdicts_by_ns v = { 0 };
        lcstore_walk(s, collect_by_ns, &v);
        CHECK_STR(verdict_of(&v, "payments/api"), "Accepted");
        CHECK_STR(verdict_of(&v, "n16/default"), "Overflow");
        const char *text = lcstore_text(s, nullptr);
        CHECK(strstr(text, "\"payments/api\"") != nullptr);
        CHECK(strstr(text, "n16/default") == nullptr);
        lcstore_free(s);
    }

    /* Thirty-three defaults of 32 rules each, more than the agents' parser
     * accepts in one document. Sixteen fit the limits. Of those, the fifth
     * sets two fields where there is room for one. Its status says so, and
     * the seventeenth takes its place. */
    s = lcstore_new(nullptr, &cfg);
    CHECK(s != nullptr);
    if (s) {
        unsigned n = 0;
        for (unsigned i = 1; i <= 33; i++, n++) {
            char ns[8];
            snprintf(ns, sizeof(ns), "n%02u", i);
            default_with_rules(docs[n], sizeof(docs[n]), ns, 32,
                               i == 5 ? "{\"set\":{\"x\":\"1\",\"y\":\"1\"}}" : nullptr);
        }
        for (unsigned i = 0; i < n; i++)
            list[i] = docs[i];
        list_and_compile(s, list, n);
        const char *text = lcstore_text(s, nullptr);
        CHECK(strstr(text, "n05/default") == nullptr);
        CHECK(strstr(text, "n04/default") != nullptr);
        CHECK(strstr(text, "n17/default") != nullptr);
        CHECK(strstr(text, "n18/default") == nullptr);
        struct verdicts_by_ns v = { 0 };
        lcstore_walk(s, collect_by_ns, &v);
        CHECK_STR(verdict_of(&v, "n05/default"), "EditDoesNotFit");
        CHECK_STR(verdict_of(&v, "n17/default"), "Accepted");
        CHECK_STR(verdict_of(&v, "n18/default"), "Overflow");
        CHECK_U64(lcstore_rejected(s), 33 - 16);
        lcstore_free(s);
    }
    agents_down(&a);
}

static void test_deletion_recompiles_to_less(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    const char *docs[] = { CR_NS, CR_CLUSTER };
    list_and_compile(s, docs, 2);
    CHECK_U64(lcstore_routes(s)->count, 2);

    lcstore_sink(s)->remove(lcstore_sink(s)->ud, "u-ns");
    lcstore_tick(s, 10000);
    lcstore_tick(s, 20000);
    CHECK_U64(lcstore_count(s), 1);
    CHECK_U64(lcstore_routes(s)->count, 1);
    CHECK(strstr(lcstore_text(s, nullptr), "payments") == nullptr);

    /* Deleting the last resource compiles an empty document. The empty
     * document must be sent, because sending nothing cannot revoke the old
     * rules. */
    lcstore_sink(s)->remove(lcstore_sink(s)->ud, "u-cl");
    lcstore_tick(s, 30000);
    lcstore_tick(s, 40000);
    size_t len = 99;
    lcstore_text(s, &len);
    CHECK_U64(len, 0);
    CHECK(lcstore_ready(s));

    lcstore_free(s);
}

static void test_empty_cluster_is_ready_and_empty(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    /* The case where the CRD does not exist: the store takes an empty
     * LIST. */
    list_and_compile(s, nullptr, 0);
    CHECK(lcstore_ready(s));
    size_t len = 99;
    lcstore_text(s, &len);
    CHECK_U64(len, 0);
    CHECK_U64(lcstore_generation(s), 0); /* it was always empty */

    lcstore_free(s);
}

/* Checks that nothing is compiled during a relist. Between the first page of
 * a relist and its sweep, the store holds a mix of re-applied and stale
 * entries. */
static void test_no_compile_during_a_relist(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    const char *docs[] = { CR_NS };
    list_and_compile(s, docs, 1);
    size_t      len1 = 0;
    const char *t1   = lcstore_text(s, &len1);
    CHECK(len1 > 0);
    (void)t1;
    uint32_t gen = lcstore_generation(s);

    /* The next list of the resync begins. Page one is applied and the sweep
     * has not run. A tick after the debounce must not compile this
     * half-applied set. */
    const k8s_object_sink *k = lcstore_sink(s);
    k->mark_unseen(k->ud);
    put_json(s, CR_APP);
    lcstore_tick(s, 10000);
    lcstore_tick(s, 20000);
    CHECK_U64(lcstore_generation(s), gen);

    /* The sweep ends the list. Only then does the compile happen. */
    k->sweep(k->ud, UINT64_MAX);
    lcstore_tick(s, 30000);
    lcstore_tick(s, 40000);
    CHECK(lcstore_generation(s) != gen);
    CHECK(strstr(lcstore_text(s, nullptr), "payments/checkout") != nullptr);

    lcstore_free(s);
}

/* Checks that a message glob in a LogConfig route passes through the
 * compiler and back through the agents' parser. A glob with a quote or a
 * backslash is escaped, not refused. */
static void test_message_glob_rides_the_route(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    const char *cr =
        "{\"metadata\":{\"uid\":\"u-msg\",\"namespace\":\"payments\",\"name\":\"quiet\","
        "\"resourceVersion\":\"9\",\"generation\":1},"
        "\"spec\":{\"routes\":[{\"match\":{\"message\":\"*ping ok*\"},"
        "\"action\":\"drop\"}]}}";
    const char *docs[] = { cr };
    list_and_compile(s, docs, 1);

    CHECK_U64(lcstore_rejected(s), 0);
    CHECK(strstr(lcstore_text(s, nullptr), "message: \"*ping ok*\"") != nullptr);
    CHECK_U64(lcstore_routes(s)->count, 1);
    CHECK(lcstore_routes(s)->rules[0].match.message != nullptr);

    lcstore_free(s);

    s = store_new();
    if (!s)
        return;
    /* A quote inside the glob is escaped in the document. It is not a
     * reason to refuse the resource, because the agent's own routes accept
     * such a glob. A control byte cannot be carried, and
     * test_injection_cannot_escape_the_quotes checks that. */
    const char *quoted =
        "{\"metadata\":{\"uid\":\"u-msgq\",\"namespace\":\"payments\",\"name\":\"q\","
        "\"resourceVersion\":\"9\",\"generation\":1},"
        "\"spec\":{\"routes\":[{\"match\":{\"message\":\"x\\\" beep\"},"
        "\"action\":\"drop\"}]}}";
    const char *docs2[] = { quoted };
    list_and_compile(s, docs2, 1);
    CHECK_U64(lcstore_rejected(s), 0);
    CHECK(strstr(lcstore_text(s, nullptr), "beep") != nullptr);
    CHECK_U64(lcstore_routes(s)->count, 1);
    /* After the round trip through the agent's parser, the value is as
     * written, quote included. */
    CHECK(lcstore_routes(s)->rules[0].match.message != nullptr);
    if (lcstore_routes(s)->rules[0].match.message)
        CHECK_STR(lcstore_routes(s)->rules[0].match.message, "x\" beep");

    lcstore_free(s);

    /* A backslash makes the matcher take a bracket literally, so a LogConfig
     * must be able to carry a glob with a backslash. */
    s = store_new();
    if (!s)
        return;
    const char *esc =
        "{\"metadata\":{\"uid\":\"u-msgesc\",\"namespace\":\"payments\",\"name\":\"esc\","
        "\"resourceVersion\":\"9\",\"generation\":1},"
        "\"spec\":{\"routes\":[{\"match\":{\"message\":\"*\\\\[warn\\\\]*\"},"
        "\"action\":\"drop\"}]}}";
    const char *docs3[] = { esc };
    list_and_compile(s, docs3, 1);
    CHECK_U64(lcstore_rejected(s), 0);
    CHECK_U64(lcstore_routes(s)->count, 1);
    if (lcstore_routes(s)->count == 1 && lcstore_routes(s)->rules[0].match.message)
        CHECK_STR(lcstore_routes(s)->rules[0].match.message, "*\\[warn\\]*");

    lcstore_free(s);

    /* A route may name any sink name that the agent's own configuration
     * accepts. Refusing the resource for an uppercase letter would refuse a
     * sink the cluster has. */
    s = store_new();
    if (!s)
        return;
    const char *mixed =
        "{\"metadata\":{\"uid\":\"u-mixed\",\"namespace\":\"payments\",\"name\":\"mixed\","
        "\"resourceVersion\":\"9\",\"generation\":1},"
        "\"spec\":{\"routes\":[{\"sinks\":[\"loki-EU\"]}]}}";
    const char *docs4[] = { mixed };
    list_and_compile(s, docs4, 1);
    CHECK_U64(lcstore_rejected(s), 0);
    CHECK(strstr(lcstore_text(s, nullptr), "loki-EU") != nullptr);

    lcstore_free(s);
}

static const char *where_of(const route_rule *r)
{
    const char *t = r->match.where ? expr_text(r->match.where) : nullptr;
    return t ? t : "";
}

/* Checks an owner selector, which names one workload of the namespace, alone
 * or together with matchLabels. A route's field and where conditions are kept
 * and combined with the selector. Anything the agents would refuse makes the
 * resource refused, not the whole document. */
static void test_owner_selector_and_route_conditions(void)
{
    lcstore *s = store_new();
    if (!s)
        return;
    const char *by_owner =
        "{\"metadata\":{\"uid\":\"u-o\",\"namespace\":\"payments\",\"name\":\"checkout\","
        "\"resourceVersion\":\"9\",\"generation\":1},"
        "\"spec\":{\"selector\":{\"owner\":{\"kind\":\"Rollout\",\"name\":\"checkout\"}},"
        "\"routes\":[{\"match\":{\"field\":\"status=5*\"},\"sinks\":[\"gcp\"]},"
        "{\"match\":{\"where\":\"severity >= warn || msg = \\\"*it's*\\\"\"},"
        "\"sinks\":[\"loki\"]},{\"action\":\"drop\"}]}}";
    const char *both =
        "{\"metadata\":{\"uid\":\"u-b\",\"namespace\":\"payments\",\"name\":\"both\","
        "\"resourceVersion\":\"9\",\"generation\":1},"
        "\"spec\":{\"selector\":{\"matchLabels\":{\"tier\":\"web\"},"
        "\"owner\":{\"kind\":\"Deployment\",\"name\":\"front.end\"}},"
        "\"routes\":[{\"sinks\":[\"loki\"]}]}}";
    const char *docs[] = { by_owner, both };
    list_and_compile(s, docs, 2);
    CHECK_U64(lcstore_rejected(s), 0);
    const route_table *r = lcstore_routes(s);
    CHECK_U64(r->count, 4);
    if (r->count == 4) {
        /* Within the application tier, resources are compiled in name
         * order: both, then checkout. */
        CHECK_STR(where_of(&r->rules[0]),
                  "label[tier] == \"web\" && owner == \"Deployment/front.end\"");
        CHECK(r->rules[1].match.field.key && strcmp(r->rules[1].match.field.key, "status") == 0);
        CHECK_STR(where_of(&r->rules[1]), "owner == \"Rollout/checkout\"");
        CHECK_STR(where_of(&r->rules[2]),
                  "(owner == \"Rollout/checkout\") && (severity >= warn || msg = \"*it's*\")");
        CHECK(r->rules[3].drop);
    }
    lcstore_free(s);

    static const struct {
        const char *spec, *reason;
    } BAD[] = {
        { "{\"selector\":{\"owner\":{\"kind\":\"Roll out\",\"name\":\"x\"}},"
          "\"routes\":[{\"sinks\":[\"loki\"]}]}", "InvalidSelector" },
        { "{\"selector\":{\"owner\":{\"kind\":\"Deployment\"}},"
          "\"routes\":[{\"sinks\":[\"loki\"]}]}", "InvalidSelector" },
        { "{\"selector\":{\"owner\":{\"kind\":\"Deployment\",\"name\":\"web-*\"}},"
          "\"routes\":[{\"sinks\":[\"loki\"]}]}", "InvalidSelector" },
        { "{\"selector\":{},\"routes\":[{\"sinks\":[\"loki\"]}]}", "InvalidSelector" },
        { "{\"routes\":[{\"match\":{\"where\":\"severity >= \"},\"sinks\":[\"loki\"]}]}",
          "InvalidValue" },
        { "{\"routes\":[{\"match\":{\"where\":\"severity >= notasev\"},\"sinks\":[\"loki\"]}]}",
          "InvalidValue" },
        { "{\"routes\":[{\"match\":{\"field\":\"=5*\"},\"sinks\":[\"loki\"]}]}", "InvalidValue" },
        { "{\"routes\":[{\"match\":{\"field\":\"!=5*\"},\"sinks\":[\"loki\"]}]}", "InvalidValue" },
    };
    for (size_t i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++) {
        s = store_new();
        if (!s)
            return;
        char doc[1024];
        snprintf(doc, sizeof(doc),
                 "{\"metadata\":{\"uid\":\"u-bad\",\"namespace\":\"payments\",\"name\":\"bad\","
                 "\"resourceVersion\":\"9\",\"generation\":1},\"spec\":%s}",
                 BAD[i].spec);
        const char *one[] = { doc, CR_NS };
        list_and_compile(s, one, 2);
        CHECK_U64(lcstore_rejected(s), 1);
        struct first_reason v = { 0 };
        lcstore_walk(s, collect_first_reason, &v);
        CHECK_STR(v.reason, BAD[i].reason);
        /* The other resource is still active. */
        CHECK_U64(lcstore_routes(s)->count, 1);
        lcstore_free(s);
    }
}

static void test_injection_cannot_escape_the_quotes(void)
{
    lcstore *s = store_new();
    if (!s)
        return;

    /* A container glob with a quote and a newline would end its YAML scalar
     * and start new rules. The charset check refuses the resource and sets
     * its status, instead of emitting half a document. */
    const char *evil =
        "{\"metadata\":{\"uid\":\"u-evil\",\"namespace\":\"payments\",\"name\":\"evil\","
        "\"resourceVersion\":\"9\",\"generation\":1},"
        "\"spec\":{\"routes\":[{\"match\":{\"container\":\"x\\\"\\ncollect:\"},"
        "\"sinks\":[\"loki\"]}]}}";
    const char *docs[] = { evil, CR_NS };
    list_and_compile(s, docs, 2);

    CHECK_U64(lcstore_rejected(s), 1);
    CHECK(strstr(lcstore_text(s, nullptr), "evil") == nullptr);
    CHECK_U64(lcstore_routes(s)->count, 1);

    lcstore_free(s);
}

/* Checks lcstore_pending. The control plane marks the compiled document with
 * the watch position only while the document includes everything up to that
 * position. An event or a list moves the watch position at once, and the
 * compile follows after a debounce. Until then, lcstore_pending returns
 * true. */
static void test_pending_until_the_compile(void)
{
    lcstore    *s   = store_new();
    const char *one = CR_APP;
    list_and_compile(s, &one, 1);
    CHECK(!lcstore_pending(s));

    size_t      n    = 0;
    const char *text = lcstore_text(s, &n);
    char       *was  = strndup(text, n);
    CHECK(put_json(s, "{\"metadata\":{\"uid\":\"u-app\",\"namespace\":\"payments\","
                      "\"name\":\"checkout\",\"resourceVersion\":\"102\",\"generation\":2},"
                      "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"checkout\"}},"
                      "\"routes\":[{\"sinks\":[\"loki\"]}]}}"));
    CHECK(lcstore_pending(s));
    lcstore_tick(s, 6000); /* the debounce starts */
    CHECK(lcstore_pending(s));
    text = lcstore_text(s, &n);
    CHECK(was && strlen(was) == n && memcmp(was, text, n) == 0);
    lcstore_tick(s, 9000); /* after the debounce */
    CHECK(!lcstore_pending(s));
    text = lcstore_text(s, &n);
    CHECK(was && !(strlen(was) == n && memcmp(was, text, n) == 0));

    /* A list that has only partly arrived. */
    const k8s_object_sink *k = lcstore_sink(s);
    k->mark_unseen(k->ud);
    CHECK(lcstore_pending(s));
    k->sweep(k->ud, UINT64_MAX);
    CHECK(lcstore_pending(s)); /* the sweep removed the resource */
    lcstore_tick(s, 12000);
    lcstore_tick(s, 15000);
    CHECK(!lcstore_pending(s));

    free(was);
    lcstore_free(s);
}

void suite_lcstore(void)
{
    test_run("lcstore/three-tiers-compile-in-order", test_three_tiers_compile_in_order);
    test_run("lcstore/pending-until-the-compile", test_pending_until_the_compile);
    test_run("lcstore/compilation-is-deterministic", test_compilation_is_deterministic);
    test_run("lcstore/selector-keys-sorted-and-bracketed",
             test_selector_keys_are_sorted_and_bracketed);
    test_run("lcstore/one-broken-resource-stays-one", test_one_broken_resource_stays_one);
    test_run("lcstore/edit-rules-compile-cluster-first", test_edit_rules_compile_cluster_first);
    test_run("lcstore/a-broken-edit-rule-is-its-resources-alone",
             test_a_broken_edit_rule_is_its_resources_alone);
    test_run("lcstore/a-refused-edit-rule-says-why", test_a_refused_edit_rule_says_why);
    test_run("lcstore/a-rename-that-hangs-on-order-is-refused",
             test_a_rename_that_hangs_on_order_is_refused);
    test_run("lcstore/a-where-too-deep-with-its-selector-is-its-resources-alone",
             test_a_where_too_deep_with_its_selector_is_its_resources_alone);
    test_run("lcstore/edit-rules-have-a-ceiling", test_edit_rules_have_a_ceiling);
    test_run("lcstore/the-room-is-judged-on-what-the-ceilings-keep",
             test_the_room_is_judged_on_what_the_ceilings_keep);
    test_run("lcstore/the-agents-configmap-is-the-evidence",
             test_the_agents_configmap_is_the_evidence);
    test_run("lcstore/duplicate-default-loses-deterministically",
             test_duplicate_default_loses_deterministically);
    test_run("lcstore/the-budget-serves-the-cluster-tier-first",
             test_the_budget_serves_the_cluster_tier_first);
    test_run("lcstore/status-echo-does-not-recompile", test_status_echo_does_not_recompile);
    test_run("lcstore/a-restored-resource-is-taken-back", test_a_restored_resource_is_taken_back);
    test_run("lcstore/the-same-generation-with-another-spec-is-taken",
             test_the_same_generation_with_another_spec_is_taken);
    test_run("lcstore/demoted-resource-returns-whole", test_a_demoted_resource_returns_whole);
    test_run("lcstore/sink-names-listed-once", test_sink_names_are_listed_once);
    test_run("lcstore/deletion-recompiles-to-less", test_deletion_recompiles_to_less);
    test_run("lcstore/the-first-compile-waits-for-the-agents-configmap",
             test_the_first_compile_waits_for_the_agents_configmap);
    test_run("lcstore/empty-cluster-is-ready-and-empty", test_empty_cluster_is_ready_and_empty);
    test_run("lcstore/injection-cannot-escape-the-quotes", test_injection_cannot_escape_the_quotes);
    test_run("lcstore/message-glob-rides-the-route", test_message_glob_rides_the_route);
    test_run("lcstore/owner-selector-and-route-conditions",
             test_owner_selector_and_route_conditions);
    test_run("lcstore/no-compile-during-a-relist", test_no_compile_during_a_relist);
}
