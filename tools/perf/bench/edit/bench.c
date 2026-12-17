/* What the edit rules cost a record: a table, a pod, and records run through
 * the file's program (edit_run), through the rules as they are written
 * (edit_apply), through the same rules written out by hand in C where there
 * is such a function below -- what machine code made for the rules could
 * come to -- or only copied, which is what all of them begin with here, and
 * what is taken off.
 *
 *   bench <scenario> <mode> <count>
 *     scenario  0..N-1, see SCENARIOS
 *     mode      copy | prog | plain | hand | build
 *
 * `build` makes the file's program <count> times and runs nothing. The
 * others print the scenario, the program's length and a sum over what was
 * left, which is the same for prog, plain and hand. Built and counted by
 * cg.sh.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "edit.h"

static const char *const SCENARIOS[][2] = {
    { "rules of other pods",
      "edit:\n"
      "  - match: { namespace: web }\n    remove: [trace_flags]\n"
      "  - match: { namespace: \"kube-*\" }\n    remove: [\"debug_*\"]\n"
      "  - match: { container: istio-proxy }\n    remove: [upstream_host]\n"
      "  - match: { label: \"tier=debug\" }\n    set: { tier: debug }\n"
      "  - match: { owner: \"Job/*\" }\n    rename: { loglvl: level }\n"
      "  - match: { where: \"namespace = web || container != api\" }\n    remove: [user]\n" },
    { "remove two",
      "edit:\n"
      "  - remove: [trace_flags, span_id]\n" },
    { "remove, rename, set",
      "edit:\n"
      "  - remove: [trace_flags, \"debug_*\"]\n"
      "    rename: { loglvl: level }\n"
      "    set: { team: payments }\n" },
    { "one condition on a field",
      "edit:\n"
      "  - match: { field: \"path=/healthz*\" }\n"
      "    remove: [user, thread]\n" },
    { "severity, a number and the message",
      "edit:\n"
      "  - match: { min_severity: warn, where: \"code >= 500 || msg = *timeout*\" }\n"
      "    set: { alert: \"1\" }\n" },
    { "a long where",
      "edit:\n"
      "  - match:\n"
      "      where: \"(severity >= warn && code >= 500) || (method = POST && duration_ms > "
      "1000) || msg = *timeout* || (namespace = web && user) || label.tier = debug\"\n"
      "    set: { slow: \"1\" }\n" },
    { "a table of eight",
      "edit:\n"
      "  - match: { namespace: web }\n    remove: [a]\n"
      "  - remove: [trace_flags, \"debug_*\"]\n    rename: { loglvl: level }\n"
      "  - match: { min_severity: warn, where: \"code >= 500 || msg = *timeout*\" }\n"
      "    set: { alert: \"1\" }\n"
      "  - match: { container: api, field: \"path=/healthz*\" }\n    remove: [user, thread]\n"
      "  - match: { label: \"tier=prod\" }\n    set: { tier: prod }\n"
      "  - match: { container: istio-proxy }\n    remove: [upstream_host]\n"
      "  - match: { where: \"method != GET && code < 400\" }\n    remove: [span_id]\n"
      "  - match: { namespace: \"kube-*\" }\n    remove: [\"*\"]\n" },
    /* The rest are written by scenario_text(). */
    { "300 rules, 6 of them this pod's", nullptr },
    { "40 rules under one condition", nullptr },
    { "100 rules, each a logger's", nullptr },
    { "200 names removed", nullptr },
    { "30 rules for paths under paths", nullptr },
    { "status bands",
      "edit:\n"
      "  - match: { where: \"code >= 500\" }\n    set: { band: 5xx }\n"
      "  - match: { where: \"code >= 400\" }\n    set: { failed: \"1\" }\n"
      "  - match: { field: \"method=POST\" }\n    set: { writes: \"1\" }\n"
      "  - match: { where: \"code < 300\" }\n    set: { ok: \"1\" }\n"
      "  - match: { where: \"code = 404\" }\n    set: { missing: \"1\" }\n"
      "  - match: { where: \"code >= 300 && code < 400\" }\n    set: { moved: \"1\" }\n"
      "  - match: { where: \"code = 503 || code = 504\" }\n    set: { upstream: \"1\" }\n"
      "  - match: { where: \"code < 500 && code >= 200\" }\n    set: { served: \"1\" }\n" },
};

static char g_text[1 << 17];

static const char *scenario_text(size_t which)
{
    if (SCENARIOS[which][1])
        return SCENARIOS[which][1];
    static const char *const OURS[] = {
        "  - remove: [trace_flags, \"debug_*\"]\n",
        "  - match: { namespace: \"pay*\", min_severity: warn }\n    set: { alert: \"1\" }\n",
        "  - match: { container: api, field: \"path=/healthz*\" }\n    remove: [user, thread]\n",
        "  - match: { namespace: payments }\n    rename: { loglvl: level }\n",
        "  - match: { where: \"owner = Deployment/* && code >= 500\" }\n    set: { failed: \"1\" }\n",
        "  - match: { label: \"tier=prod\" }\n    set: { tier: prod }\n",
    };
    size_t at = (size_t)snprintf(g_text, sizeof(g_text), "edit:\n");
#define SAY(...) at += (size_t)snprintf(g_text + at, sizeof(g_text) - at, __VA_ARGS__)
    switch (which) {
    case 7:
        for (unsigned i = 0, ours = 0; i < 300; i++) {
            if (i % 50 == 25) {
                SAY("%s", OURS[ours++]);
            } else if (i % 3 == 0) {
                SAY("  - match: { namespace: team-%u }\n    remove: [f%u, g%u]\n", i, i, i);
            } else if (i % 3 == 1) {
                SAY("  - match: { label: \"app=svc-%u\", min_severity: warn }\n"
                    "    set: { owner_team: t%u }\n", i, i % 7);
            } else {
                SAY("  - match: { where: \"namespace = ns-%u && code >= %u\" }\n"
                    "    rename: { old%u: new%u }\n", i, 400 + i % 100, i, i);
            }
        }
        break;
    case 8:
        for (unsigned i = 0; i < 40; i++)
            SAY("  - match: { min_severity: warn, field: \"method=POST\" }\n"
                "    remove: [scratch_%u]\n", i);
        break;
    case 9:
        for (unsigned i = 0; i < 100; i++) {
            const char *logger = i == 10   ? "com.example.checkout.PaymentService"
                                 : i == 50 ? "com.example.checkout.Health"
                                 : i == 90 ? "com.example.checkout.CartService"
                                           : nullptr;
            if (logger)
                SAY("  - match: { field: \"logger=%s\" }\n    set: { team: t%u }\n", logger, i);
            else
                SAY("  - match: { field: \"logger=com.example.svc%u.Service\" }\n"
                    "    set: { team: t%u }\n", i, i);
        }
        break;
    case 11: {
        static const char *const SERVICES[] = { "orders", "payments", "cart" };
        for (unsigned i = 0; i < 24; i++) {
            if (i % 8 == 3)
                SAY("  - match: { field: \"path=/api/v1/%s/*\" }\n    set: { service: %s }\n",
                    SERVICES[i / 8], SERVICES[i / 8]);
            else if (i % 4 == 1)
                SAY("  - match: { field: \"user=batch-%u\" }\n    set: { batch: \"%u\" }\n", i, i);
            else
                SAY("  - match: { field: \"path=/api/v1/svc%u/*\" }\n    set: { service: s%u }\n",
                    i, i);
        }
        SAY("  - match: { field: \"path=/api/v1/*\" }\n    set: { api: v1 }\n"
            "  - match: { field: \"path=/api/v2/*\" }\n    set: { api: v2 }\n"
            "  - match: { field: \"path=/api/*\" }\n    set: { kind: api }\n"
            "  - match: { field: \"path=/health*\" }\n    set: { kind: probe }\n"
            "  - match: { field: \"path=/static/*\" }\n    set: { kind: asset }\n"
            "  - match: { field: \"path=/api/v1/orders/export\" }\n    set: { heavy: \"1\" }\n");
        break;
    }
    default:
        for (unsigned r = 0; r < 4; r++) {
            SAY("  - remove: [");
            for (unsigned i = 0; i < 50; i++)
                SAY("%s%s%u", i ? ", " : "", r == 0 ? "debug_" : r == 1 ? "tmp" : r == 2 ? "x" : "internal_field_",
                    r == 0 && i == 0 ? 0 : i);
            SAY("]\n");
        }
        SAY("  - remove: [debug_sql, trace_flags]\n");
        break;
    }
#undef SAY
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
    return strcmp(key, "tier") == 0 ? "prod" : nullptr;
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
        F("code", "200"), F("duration_ms", "12"), F("user", "u-1234"),
        F("debug_sql", "select * from orders where id = ?"), F("loglvl", "info") },
      LOG_SEV_INFO, "request completed" },
    { { F("logger", "com.example.checkout.PaymentService"), F("thread", "http-nio-8080-exec-2"),
        F("trace_id", "7a085853722dc6d2a3ce929d0e0e4736"), F("span_id", "53995c3f42cd8ad8"),
        F("trace_flags", "01"), F("method", "POST"), F("path", "/api/v1/payments"),
        F("code", "503"), F("duration_ms", "30004"), F("user", "u-88"),
        F("debug_sql", "insert into payments values (?, ?, ?)"), F("loglvl", "error") },
      LOG_SEV_ERROR, "upstream request timeout after 30000ms calling inventory-service" },
    { { F("logger", "com.example.checkout.Health"), F("thread", "http-nio-8080-exec-1"),
        F("trace_id", "00000000000000000000000000000000"), F("span_id", "0000000000000000"),
        F("trace_flags", "00"), F("method", "GET"), F("path", "/healthz"), F("code", "200"),
        F("duration_ms", "0"), F("user", "-"), F("debug_sql", ""), F("loglvl", "debug") },
      LOG_SEV_DEBUG, "health check" },
    { { F("logger", "com.example.checkout.CartService"), F("thread", "http-nio-8080-exec-5"),
        F("trace_id", "5b8aa5a2d2c872e8321cf37308d69df2"), F("span_id", "051581bf3cb55c13"),
        F("trace_flags", "01"), F("method", "POST"), F("path", "/api/v1/cart/items"),
        F("code", "201"), F("duration_ms", "1840"), F("user", "u-4411"),
        F("debug_sql", "update cart set items = ? where id = ?"), F("loglvl", "warn") },
      LOG_SEV_WARN, "cart updated slowly: the lock on the row was held by another request" },
};

/* ---- the rules of four scenarios, written out: what is asked of a record
 * and done to it, with nothing looked up that the rules already say ---- */

#define IS(f, name) ((f).key_len == sizeof(name) - 1 && memcmp((f).key, name, sizeof(name) - 1) == 0)

static uint32_t hand_remove_two(route_input *in, log_field *f)
{
    uint32_t n = in->field_count, w = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (IS(f[i], "trace_flags") || IS(f[i], "span_id"))
            continue;
        if (w != i)
            f[w] = f[i];
        w++;
    }
    in->field_count = w;
    return n - w;
}

static uint32_t hand_remove_rename_set(route_input *in, log_field *f)
{
    uint32_t n = in->field_count, w = 0;
    int      lvl = -1, level = -1, team = -1;
    for (uint32_t i = 0; i < n; i++) {
        if (IS(f[i], "trace_flags") || (f[i].key_len >= 6 && memcmp(f[i].key, "debug_", 6) == 0))
            continue;
        if (IS(f[i], "loglvl"))
            lvl = (int)w;
        else if (IS(f[i], "level"))
            level = (int)w;
        else if (IS(f[i], "team"))
            team = (int)w;
        if (w != i)
            f[w] = f[i];
        w++;
    }
    uint32_t changes = n - w;
    if (lvl >= 0) {
        f[lvl].key     = "level";
        f[lvl].key_len = 5;
        changes++;
        if (level >= 0) {
            memmove(&f[level], &f[level + 1], (w - (uint32_t)level - 1) * sizeof(*f));
            w--;
            if (team > level)
                team--;
        }
    }
    if (team < 0) {
        team             = (int)w++;
        f[team].key      = "team";
        f[team].key_len  = 4;
    }
    f[team].val     = "payments";
    f[team].val_len = 8;
    in->field_count = w;
    return changes + 1;
}

static uint32_t hand_one_condition(route_input *in, log_field *f)
{
    uint32_t n    = in->field_count;
    int      path = -1, user = -1, thread = -1;
    for (uint32_t i = 0; i < n; i++) {
        if (IS(f[i], "path"))
            path = (int)i;
        else if (IS(f[i], "user"))
            user = (int)i;
        else if (IS(f[i], "thread"))
            thread = (int)i;
    }
    if (path < 0 || f[path].val_len < 8 || memcmp(f[path].val, "/healthz", 8) != 0)
        return 0;
    uint32_t w = 0;
    for (uint32_t i = 0; i < n; i++) {
        if ((int)i == user || (int)i == thread)
            continue;
        if (w != i)
            f[w] = f[i];
        w++;
    }
    in->field_count = w;
    return n - w;
}

static glob_plan  g_timeout;
static cond_order g_500 = { .lit = "500", .lit_len = 3, .op = COND_GE, .num_ok = true, .num = 500 };

static uint32_t hand_severity_number_message(route_input *in, log_field *f)
{
    if (in->severity < LOG_SEV_WARN)
        return 0;
    uint32_t n    = in->field_count;
    int      code = -1, alert = -1;
    for (uint32_t i = 0; i < n; i++) {
        if (IS(f[i], "code"))
            code = (int)i;
        else if (IS(f[i], "alert"))
            alert = (int)i;
    }
    if (!(code >= 0 && cond_order_holds(&g_500, f[code].val, f[code].val_len)) &&
        !glob_plan_match(&g_timeout, in->msg, in->msg_len))
        return 0;
    if (alert < 0) {
        alert            = (int)in->field_count++;
        f[alert].key     = "alert";
        f[alert].key_len = 5;
    }
    f[alert].val     = "1";
    f[alert].val_len = 1;
    return 1;
}

typedef uint32_t (*hand_fn)(route_input *, log_field *);
static const hand_fn HANDS[] = { nullptr, hand_remove_two, hand_remove_rename_set,
                                 hand_one_condition, hand_severity_number_message };

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: bench <scenario 0..%zu> copy|prog|plain|hand|build <count>\n",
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

    pod_identity id   = { .namespace_ = (char *)"payments", .pod = (char *)"checkout-7d9f-x2x",
                          .pod_uid = (char *)"uid", .container = (char *)"api" };
    pod_meta     meta = { .known = known, .label = label, .annotation = none, .owner = owner };

    edit_work work  = { 0 };
    uint16_t  steps = edit_program(&cfg->edit, &id, &meta, &work);
    if (!steps)
        return 1;
    if (strcmp(mode, "build") == 0) {
        unsigned sum = 0;
        for (long i = 0; i < records; i++)
            sum += edit_program(&cfg->edit, &id, &meta, &work);
        printf("%s: %u rules, %u steps, %zu bytes, sum %u\n", SCENARIOS[which][0], cfg->edit.count,
               steps, (size_t)steps * sizeof(cond_insn), sum);
        return 0;
    }
    const cond_insn *prog = work.prog;

    bool    run   = strcmp(mode, "prog") == 0;
    bool    plain = strcmp(mode, "plain") == 0;
    hand_fn hand  = strcmp(mode, "hand") == 0 && which < _Countof(HANDS) ? HANDS[which] : nullptr;
    if (strcmp(mode, "hand") == 0 && !hand)
        return 3;
    arena a = { 0 };
    if (!glob_plan_make(&g_timeout, &a, "*timeout*"))
        return 1;

    uint64_t  sum   = 0;
    uint16_t  trial = 0;
    log_field fields[PARSE_MAX_FIELDS];
    for (long i = 0; i < records; i++) {
        const shape *s = &SHAPES[(size_t)i % _Countof(SHAPES)];
        memcpy(fields, s->f, sizeof(s->f));
        route_input in = {
            .id          = &id,
            .stream      = LOG_STREAM_STDOUT,
            .severity    = s->sev,
            .fields      = fields,
            .field_count = _Countof(s->f),
            .msg         = s->msg,
            .msg_len     = strlen(s->msg),
        };
        bool     keys_plain = true;
        uint32_t changes    = 0;
        if (run && steps > 1)
            changes = edit_run(prog, &in, fields, PARSE_MAX_FIELDS, &keys_plain, &trial);
        else if (plain)
            changes = edit_apply(&cfg->edit, &meta, &in, fields, PARSE_MAX_FIELDS, &keys_plain);
        else if (hand)
            changes = hand(&in, fields);
        sum += changes * 131u + in.field_count * 7u + keys_plain;
        for (uint32_t k = 0; k < in.field_count; k++)
            sum += fields[k].key_len + (unsigned char)fields[k].key[0] + fields[k].val_len;
    }
    printf("%s: %u steps, sum %llu\n", SCENARIOS[which][0], steps, (unsigned long long)sum);
    edit_work_free(&work);
    arena_free(&a);
    config_free(cfg);
    return 0;
}
