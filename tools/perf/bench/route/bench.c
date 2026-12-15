/* What routing costs a record: a table, a pod, and records put to the
 * file's program (route_program, route_run) and to the table as it is
 * written (route_lookup), which is what a table too long for a program is
 * routed by.
 *
 *   bench <scenario> <mode> <count>
 *     scenario  0..N-1, see SCENARIOS
 *     mode      none | prog | plain | build
 *
 * `build` makes the file's program <count> times and routes nothing. The
 * others print the scenario, the program's length and a sum over the rules
 * the records came to, which is the same for prog and plain; `none` makes
 * the records and asks nothing, which is what is taken off. Built and
 * counted by cg.sh.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "edit.h"

#define SINKS "sinks:\n  - { name: loki, type: stdout }\n  - { name: gcp, type: stdout }\n"

static const char *const SCENARIOS[][2] = {
    { "one rule for everything",
      SINKS "routes:\n"
            "  - { match: {}, sinks: [loki] }\n" },
    { "five rules by namespace and label",
      SINKS "routes:\n"
            "  - { match: { namespace: \"kube-*\" }, action: drop }\n"
            "  - { match: { namespace: web }, sinks: [gcp] }\n"
            "  - { match: { label: \"tier=debug\" }, sinks: [gcp] }\n"
            "  - { match: { namespace: \"pay*\", container: api }, sinks: [loki, gcp] }\n"
            "  - { match: {}, sinks: [loki] }\n" },
    { "errors also to a second sink",
      SINKS "routes:\n"
            "  - { match: { container: api, min_severity: error }, sinks: [loki, gcp] }\n"
            "  - { match: {}, sinks: [loki] }\n" },
    { "health checks dropped by a field",
      SINKS "routes:\n"
            "  - { match: { field: \"path=/healthz*\" }, action: drop }\n"
            "  - { match: { container: api, min_severity: error }, sinks: [loki, gcp] }\n"
            "  - { match: {}, sinks: [loki] }\n" },
    { "a where of fields and the message",
      SINKS "routes:\n"
            "  - { match: { where: \"(code >= 500 && method = POST) || msg = *timeout*\" }, "
            "sinks: [loki, gcp] }\n"
            "  - { match: { where: \"duration_ms > 1000 && user != \\\"-\\\"\" }, sinks: [gcp] }\n"
            "  - { match: {}, sinks: [loki] }\n" },
    /* The rest are written by scenario_text(). */
    { "300 namespaces, a rule each", nullptr },
    { "600 rules: 300 namespaces, errors apart", nullptr },
    { "400 rules by a label", nullptr },
    { "500 tenants by a field", nullptr },
    { "200 path prefixes", nullptr },
    { "60 message patterns", nullptr },
    { "800 rules, 8 of them this pod's", nullptr },
    { "300 rules, every one this pod's", nullptr },
    { "8 rules by severity and stream", nullptr },
    { "40 rules by a status code's value", nullptr },
    { "5 rules by a status code's range", nullptr },
    { "200 rules by a number's range", nullptr },
    { "300 host name endings", nullptr },
    { "250 logger beginnings of many lengths", nullptr },
    { "120 paths under paths, 40 lengths", nullptr },
};

static char g_text[1 << 18];

static const char *scenario_text(size_t which)
{
    if (SCENARIOS[which][1])
        return SCENARIOS[which][1];
    static const char *const OURS[] = {
        "  - { match: { namespace: payments, field: \"path=/healthz*\" }, action: drop }\n",
        "  - { match: { namespace: \"pay*\", min_severity: error }, sinks: [loki, gcp] }\n",
        "  - { match: { container: api, where: \"code >= 500 && method = POST\" }, sinks: [gcp] }\n",
        "  - { match: { label: \"tier=prod\", message: \"*timeout*\" }, sinks: [loki, gcp] }\n",
        "  - { match: { namespace: payments, field: \"tenant=acme\" }, sinks: [gcp] }\n",
        "  - { match: { where: \"owner = Deployment/* && duration_ms > 1000\" }, sinks: [gcp] }\n",
        "  - { match: { namespace: payments, stream: stderr }, sinks: [loki, gcp] }\n",
        "  - { match: { namespace: payments }, sinks: [loki] }\n",
    };
    size_t at = (size_t)snprintf(g_text, sizeof(g_text), SINKS "routes:\n");
#define SAY(...) at += (size_t)snprintf(g_text + at, sizeof(g_text) - at, __VA_ARGS__)
#define TO(i)    ((i) % 3 == 0 ? "[loki]" : (i) % 3 == 1 ? "[gcp]" : "[loki, gcp]")
    switch (which) {
    case 5:
        for (unsigned i = 0; i < 300; i++)
            SAY("  - { match: { namespace: %s }, sinks: %s }\n",
                i == 222 ? "payments" : (snprintf(g_text + sizeof(g_text) - 32, 32, "team-%u", i),
                                         g_text + sizeof(g_text) - 32),
                TO(i));
        break;
    case 6:
        for (unsigned i = 0; i < 300; i++) {
            char ns[32];
            snprintf(ns, sizeof(ns), i == 222 ? "payments" : "team-%u", i);
            SAY("  - { match: { namespace: %s, min_severity: error }, sinks: [loki, gcp] }\n", ns);
            SAY("  - { match: { namespace: %s }, sinks: %s }\n", ns, TO(i));
        }
        break;
    case 7:
        for (unsigned i = 0; i < 400; i++)
            SAY("  - { match: { label: \"app=svc-%u\" }, sinks: %s }\n", i, TO(i));
        SAY("  - { match: { label: \"tier=prod\" }, sinks: [loki] }\n");
        break;
    case 8:
        for (unsigned i = 0; i < 500; i++)
            SAY("  - { match: { field: \"tenant=%s%u\" }, sinks: %s }\n",
                i == 77 ? "acme" : i == 311 ? "globex" : "tenant-", i == 77 || i == 311 ? 0 : i,
                TO(i));
        SAY("  - { match: {}, sinks: [loki] }\n");
        break;
    case 9:
        for (unsigned i = 0; i < 200; i++) {
            if (i == 40)
                SAY("  - { match: { field: \"path=/api/v1/orders/*\" }, sinks: [gcp] }\n");
            else if (i == 120)
                SAY("  - { match: { field: \"path=/api/v1/cart/*\" }, sinks: [loki, gcp] }\n");
            else
                SAY("  - { match: { field: \"path=/svc/%u/*\" }, sinks: %s }\n", i, TO(i));
        }
        SAY("  - { match: {}, sinks: [loki] }\n");
        break;
    case 10:
        for (unsigned i = 0; i < 60; i++) {
            if (i == 45)
                SAY("  - { match: { message: \"*timeout*\" }, sinks: [loki, gcp] }\n");
            else
                SAY("  - { match: { message: \"*error code E%04u*\" }, sinks: %s }\n", i, TO(i));
        }
        SAY("  - { match: {}, sinks: [loki] }\n");
        break;
    case 11:
        for (unsigned i = 0, ours = 0; i < 800; i++) {
            if (i % 100 == 50)
                SAY("%s", OURS[ours++]);
            else if (i % 4 == 0)
                SAY("  - { match: { namespace: team-%u }, sinks: %s }\n", i, TO(i));
            else if (i % 4 == 1)
                SAY("  - { match: { label: \"app=svc-%u\", min_severity: warn }, sinks: %s }\n", i,
                    TO(i));
            else if (i % 4 == 2)
                SAY("  - { match: { namespace: ns-%u, field: \"tenant=t%u\" }, sinks: %s }\n", i, i,
                    TO(i));
            else
                SAY("  - { match: { where: \"namespace = ns-%u && code >= %u\" }, sinks: %s }\n", i,
                    400 + i % 100, TO(i));
        }
        break;
    case 12:
        for (unsigned i = 0; i < 300; i++) {
            if (i % 3 == 0)
                SAY("  - { match: { field: \"tenant=tenant-%u\", min_severity: warn }, sinks: %s }\n",
                    i, TO(i));
            else if (i % 3 == 1)
                SAY("  - { match: { where: \"code = %u && method = POST\" }, sinks: %s }\n",
                    400 + i, TO(i));
            else
                SAY("  - { match: { field: \"logger=com.example.svc%u.Service\" }, sinks: %s }\n", i,
                    TO(i));
        }
        SAY("  - { match: {}, sinks: [loki] }\n");
        break;
    case 13:
        SAY("  - { match: { min_severity: fatal }, sinks: [loki, gcp] }\n");
        SAY("  - { match: { stream: stderr, min_severity: error }, sinks: [gcp] }\n");
        SAY("  - { match: { min_severity: error }, sinks: [loki, gcp] }\n");
        SAY("  - { match: { where: \"level = warn && stream = stderr\" }, sinks: [gcp] }\n");
        SAY("  - { match: { min_severity: warn }, sinks: [loki] }\n");
        SAY("  - { match: { where: \"level <= debug\" }, action: drop }\n");
        SAY("  - { match: { stream: stderr }, sinks: [loki, gcp] }\n");
        SAY("  - { match: {}, sinks: [loki] }\n");
        break;
    case 14:
        for (unsigned i = 0; i < 40; i++)
            SAY("  - { match: { field: \"code=%u\" }, sinks: %s }\n",
                i < 20 ? 400 + i : 500 + (i - 20), TO(i));
        SAY("  - { match: {}, sinks: [loki] }\n");
        break;
    case 15:
        SAY("  - { match: { where: \"code >= 500\" }, sinks: [loki, gcp] }\n");
        SAY("  - { match: { where: \"code >= 400\" }, sinks: [gcp] }\n");
        SAY("  - { match: { where: \"code >= 300\" }, sinks: [loki] }\n");
        SAY("  - { match: { where: \"code < 200\" }, action: drop }\n");
        SAY("  - { match: {}, sinks: [loki] }\n");
        break;
    case 16:
        for (unsigned i = 0; i < 200; i++)
            SAY("  - { match: { where: \"duration_ms >= %u && duration_ms < %u\" }, sinks: %s }\n",
                40000 - i * 200, 40200 - i * 200, TO(i));
        SAY("  - { match: {}, sinks: [loki] }\n");
        break;
    case 17:
        for (unsigned i = 0; i < 300; i++) {
            if (i == 150)
                SAY("  - { match: { field: \"logger=*.PaymentService\" }, sinks: [gcp] }\n");
            else if (i == 250)
                SAY("  - { match: { field: \"logger=*.CartService\" }, sinks: [loki, gcp] }\n");
            else
                SAY("  - { match: { field: \"logger=*.svc%u.Service\" }, sinks: %s }\n", i, TO(i));
        }
        SAY("  - { match: {}, sinks: [loki] }\n");
        break;
    case 18: {
        /* Packages as teams name them: no two parts of a length, so that
         * the beginnings the rules are for have some thirty lengths. */
        static const char *const PARTS[] = { "io",       "auth",     "cart",      "orders",
                                             "billing",  "shipping", "inventory", "fulfilment",
                                             "accounting", "notification" };
        for (unsigned i = 0; i < 250; i++) {
            if (i == 90)
                SAY("  - { match: { field: \"logger=com.example.checkout.Payment*\" }, sinks: [gcp] }\n");
            else if (i == 200)
                SAY("  - { match: { field: \"logger=com.example.checkout.*\" }, sinks: [loki, gcp] }\n");
            else
                SAY("  - { match: { field: \"logger=com.example.%s.%s%u.*\" }, sinks: %s }\n",
                    PARTS[i % 10], PARTS[(i / 10) % 10], i, TO(i));
        }
        SAY("  - { match: {}, sinks: [loki] }\n");
        break;
    }
    case 19:
        /* Every path a beginning of the next: a record's path has many of
         * them, and the first in the table is its rule. */
        for (unsigned i = 0; i < 120; i++) {
            static const char DEEP[] = "/api/v1/orders/1234/items/5678/options/colour/red";
            const unsigned    n      = 2 + (i * 7) % 40;
            if (i % 3 == 0)
                SAY("  - { match: { field: \"path=%.*s*\", min_severity: error }, sinks: %s }\n",
                    (int)n, DEEP, TO(i));
            else if (i % 3 == 1)
                SAY("  - { match: { field: \"path=/svc%u%.*s*\" }, sinks: %s }\n", i, (int)n, DEEP,
                    TO(i));
            else
                SAY("  - { match: { field: \"path=%.*s*\", where: \"method = DELETE\" }, sinks: %s }\n",
                    (int)n, DEEP, TO(i));
        }
        SAY("  - { match: {}, sinks: [loki] }\n");
        break;
    default:
        break;
    }
#undef SAY
#undef TO
    return g_text;
}

/* A pod the cache knows, with one label. */
static bool known(void *ud, const pod_identity *id)
{
    (void)ud;
    (void)id;
    return true;
}

static const char *label(void *ud, const pod_identity *id, const char *key)
{
    (void)ud;
    (void)id;
    return strcmp(key, "tier") == 0 ? "prod" : strcmp(key, "app") == 0 ? "checkout" : nullptr;
}

static const char *none(void *ud, const pod_identity *id, const char *key)
{
    (void)ud;
    (void)id;
    (void)key;
    return nullptr;
}

static const char *owner(void *ud, const pod_identity *id)
{
    (void)ud;
    (void)id;
    return "Deployment/checkout";
}

#define F(k, v) { k, sizeof(k) - 1, v, sizeof(v) - 1 }

/* Four records of one service, twelve fields each: what a JSON line of an
 * application with tracing has once its time, level and message are out. */
typedef struct {
    log_field    f[12];
    log_severity sev;
    const char  *msg;
} shape;

static const shape SHAPES[] = {
    { { F("logger", "com.example.checkout.PaymentService"), F("thread", "http-nio-8080-exec-7"),
        F("trace_id", "4bf92f3577b34da6a3ce929d0e0e4736"), F("span_id", "00f067aa0ba902b7"),
        F("trace_flags", "01"), F("method", "GET"), F("path", "/api/v1/orders/1234"),
        F("code", "200"), F("duration_ms", "12"), F("user", "u-1234"), F("tenant", "acme"),
        F("lvl", "info") },
      LOG_SEV_INFO, "request completed" },
    { { F("logger", "com.example.checkout.PaymentService"), F("thread", "http-nio-8080-exec-2"),
        F("trace_id", "7a085853722dc6d2a3ce929d0e0e4736"), F("span_id", "53995c3f42cd8ad8"),
        F("trace_flags", "01"), F("method", "POST"), F("path", "/api/v1/payments"),
        F("code", "503"), F("duration_ms", "30004"), F("user", "u-88"), F("tenant", "globex"),
        F("lvl", "error") },
      LOG_SEV_ERROR, "upstream request timeout after 30000ms calling inventory-service" },
    { { F("logger", "com.example.checkout.Health"), F("thread", "http-nio-8080-exec-1"),
        F("trace_id", "00000000000000000000000000000000"), F("span_id", "0000000000000000"),
        F("trace_flags", "00"), F("method", "GET"), F("path", "/healthz"), F("code", "200"),
        F("duration_ms", "0"), F("user", "-"), F("tenant", "initech"), F("lvl", "debug") },
      LOG_SEV_DEBUG, "health check" },
    { { F("logger", "com.example.checkout.CartService"), F("thread", "http-nio-8080-exec-5"),
        F("trace_id", "5b8aa5a2d2c872e8321cf37308d69df2"), F("span_id", "051581bf3cb55c13"),
        F("trace_flags", "01"), F("method", "POST"), F("path", "/api/v1/cart/items"),
        F("code", "201"), F("duration_ms", "1840"), F("user", "u-4411"), F("tenant", "tenant-12"),
        F("lvl", "warn") },
      LOG_SEV_WARN, "cart updated slowly: the lock on the row was held by another request" },
};

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: bench <scenario 0..%zu> none|prog|plain|build <count>\n",
                _Countof(SCENARIOS) - 1);
        return 2;
    }
    size_t which = strtoul(argv[1], nullptr, 10);
    if (which >= _Countof(SCENARIOS))
        return 2;
    const char *mode    = argv[2];
    long        records = strtol(argv[3], nullptr, 10);

    char        err[256];
    const char *text = scenario_text(which);
    config     *cfg  = config_parse(text, strlen(text), err, sizeof(err));
    if (!cfg) {
        fprintf(stderr, "%s\n", err);
        return 1;
    }
    const route_table *t = &cfg->routes;

    pod_identity id   = { .namespace_ = (char *)"payments", .pod = (char *)"checkout-7d9f-x2x",
                          .pod_uid = (char *)"uid", .container = (char *)"api" };
    pod_meta     meta = { .known = known, .label = label, .annotation = none, .owner = owner };

    edit_work work  = { 0 };
    uint16_t  steps = route_program(t, &id, &meta, &work);
    if (!steps)
        return 1;
    if (strcmp(mode, "build") == 0) {
        unsigned sum = 0;
        for (long i = 0; i < records; i++)
            sum += route_program(t, &id, &meta, &work);
        printf("%s: %u rules, %u steps, %zu bytes, sum %u\n", SCENARIOS[which][0], t->count,
               steps, steps > 1 ? (size_t)steps * sizeof(cond_insn) : 0, sum);
        return 0;
    }
    const cond_insn *prog  = work.prog;
    const uint32_t   fixed = prog[0].op == EDIT_TAKE ? prog[0].len : ROUTE_NO_RULE;

    bool run   = strcmp(mode, "prog") == 0;
    bool plain = strcmp(mode, "plain") == 0;

    uint64_t sum   = 0;
    uint16_t trial = 0;
    for (long i = 0; i < records; i++) {
        const shape *s  = &SHAPES[(size_t)i % _Countof(SHAPES)];
        route_input  in = {
             .id          = &id,
             .stream      = LOG_STREAM_STDOUT,
             .severity    = s->sev,
             .fields      = s->f,
             .field_count = _Countof(s->f),
             .msg         = s->msg,
             .msg_len     = strlen(s->msg),
        };
        uint32_t rule = 0;
        if (run) {
            rule = steps > 1 ? route_run(prog, &in, &trial) : fixed;
        } else if (plain) {
            const route_rule *r = route_lookup(t, &in, &meta);
            rule                = r ? (uint32_t)(r - t->rules) : ROUTE_NO_RULE;
        }
        sum += (rule + 1) * 131u + in.msg_len;
    }
    printf("%s: %u steps, sum %llu\n", SCENARIOS[which][0], steps, (unsigned long long)sum);
    edit_work_free(&work);
    config_free(cfg);
    return 0;
}
