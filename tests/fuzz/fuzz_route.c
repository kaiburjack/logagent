/* Checks that the compiled routing program picks the same rule as the
 * routing table checked rule by rule.
 *
 * The agent does not test a file's records against the routing rules one by
 * one. It compiles the table into a program (edit.h). The program resolves
 * once the conditions that depend only on the file's pod. It does not repeat
 * a test whose result is already known. It finds the rules that match some
 * text of a field or of the message by looking that text up. route_lookup()
 * checks the table rule by rule, in order. Both must pick the same rule for
 * every record:
 *
 *   route_run(route_program(table, pod)) == route_lookup(table, record)
 *
 * If the program picks a different rule, a record goes to another sink, or
 * to none, and nothing later can detect it.
 *
 * The input builds a table, a pod and some records. The rules' texts come
 * from a small word list and from pieces of three longer strings, chosen by
 * position and length. This is because two random strings never match, and a
 * target that never matches explores nothing. With these pieces, prefixes
 * contain one another, suffixes contain one another and substrings overlap.
 * Those are the cases the lookups can get wrong. The records' values are
 * built the same way, or are raw input bytes. Each value is in its own block
 * of exactly its size, so that the sanitizer catches a read past its end. A
 * record has at most one field of each name. This matches the parsers, which
 * keep the first one (parse.c and text.c), and every edit keeps it that way.
 * So no test has to pick one of two fields with the same name.
 *
 * If no rule in the table matches on the pod, one program serves every file.
 * That program is built with no pod at all, and it is checked the same way.
 */
#include <string.h>

#include "config.h"
#include "edit.h"
#include "fuzz.h"
#include "route.h"

static const char DEEP[] =
    "/api/v1/orders/1234/items/5678/options/colour/red/size/large/stock/warehouse-7";
static const char HOST[] = "db-7.eu-west-1.internal.payments.example.com";
static const char TEXT[] =
    "upstream connect error: connection refused by peer, connection reset, connection "
    "timed out after 30000ms; disk full on /var/lib; retry";

static const char *const KEYS[]   = { "path", "host", "note", "code", "tenant", "user" };
static const char *const VALUES[] = { "acme", "globex", "200", "404", "503", "a", "", "root" };
static const char *const SEVS[]   = { "info", "warn", "error" };
static const char *const TO[] = { "sinks: [a]", "sinks: [b]", "sinks: [a, b]", "action: drop" };

typedef struct {
    bool        known;
    const char *team;
} cache;

static bool meta_known(void *ud, const pod_identity *id)
{
    (void)id;
    return ((const cache *)ud)->known;
}

static const char *meta_label(void *ud, const pod_identity *id, const char *key)
{
    const cache *c = ud;
    (void)id;
    return c->known && c->team && strcmp(key, "team") == 0 ? c->team : nullptr;
}

/* Writes one rule of the table as YAML to `out`, built from five input
 * bytes. Returns the length written. */
static size_t rule(char *out, size_t cap, const uint8_t *b)
{
    const unsigned deep = 1 + b[2] % (sizeof(DEEP) - 1);
    const unsigned host = 1 + b[2] % (sizeof(HOST) - 1);
    const unsigned from = b[1] % (sizeof(TEXT) - 1);
    unsigned       some = 1 + b[2] % 24;
    if (from + some > sizeof(TEXT) - 1)
        some = (unsigned)(sizeof(TEXT) - 1) - from;
    const unsigned text = 1 + b[2] % (sizeof(TEXT) - 1);

    size_t at = (size_t)snprintf(out, cap, "  - { match: { ");
#define SAY(...) at += (size_t)snprintf(out + at, cap - at, __VA_ARGS__)
    switch (b[0] % 14) {
    case 0:
        SAY("field: \"%s=%s\"", KEYS[b[1] % _Countof(KEYS)], VALUES[b[2] % _Countof(VALUES)]);
        break;
    case 1:
        SAY("field: \"path=%.*s*\"", (int)deep, DEEP);
        break;
    case 2:
        SAY("field: \"path=%.*s\"", (int)deep, DEEP);
        break;
    case 3:
        SAY("field: \"host=*%s\"", HOST + sizeof(HOST) - 1 - host);
        break;
    case 4:
        SAY("field: \"note=*%.*s*\"", (int)some, TEXT + from);
        break;
    case 5:
        SAY("message: \"*%.*s*\"", (int)some, TEXT + from);
        break;
    case 6:
        SAY("message: \"%.*s*\"", (int)text, TEXT);
        break;
    case 7:
        SAY("message: \"*%s\"", TEXT + sizeof(TEXT) - 1 - text);
        break;
    case 8:
        SAY("message: \"%.*s\"", (int)text, TEXT);
        break;
    case 9:
        SAY("field: \"path=/api/*%s\"", DEEP + sizeof(DEEP) - 1 - deep);
        break;
    case 10:
        SAY("where: 'code >= %u'", 100u * (b[1] % 6));
        break;
    case 11:
        SAY("namespace: %s", b[1] & 1u ? "payments" : "web");
        break;
    case 12:
        SAY("label: \"team=%s\"", b[1] & 1u ? "a" : "b");
        break;
    default:
        /* A rule with an empty match matches every record, so no later rule
         * is reached. Make one only in a quarter of these cases. */
        if (b[1] & 3u)
            SAY("field: \"%s=%s\"", KEYS[b[1] % _Countof(KEYS)],
                VALUES[b[2] % _Countof(VALUES)]);
        break;
    }
    const bool said = out[at - 1] != ' ';
    if (b[3] & 1u)
        SAY("%smin_severity: %s", said ? ", " : "", SEVS[(b[3] >> 1) % _Countof(SEVS)]);
    if (b[3] & 8u)
        SAY("%sstream: %s", said || (b[3] & 1u) ? ", " : "", b[3] & 16u ? "stderr" : "stdout");
    SAY(" }, %s }\n", TO[b[4] % _Countof(TO)]);
#undef SAY
    return at;
}

/* Returns a heap copy of the `n` bytes at `s`, in a block of exactly that
 * size. */
static char *own(const char *s, size_t n)
{
    char *p = malloc(n ? n : 1);
    FUZZ_ASSERT(p != nullptr, "no memory for a value");
    memcpy(p, s, n);
    return p;
}

/* Returns a new value or message, chosen by two bytes, and stores its length
 * in `*len`. The value is a word, a prefix of DEEP, a suffix of HOST, a piece
 * of TEXT, or the input's bytes at `raw`. */
static char *value(uint8_t kind, uint8_t n, const uint8_t *raw, size_t raw_len, size_t *len)
{
    switch (kind % 6) {
    case 0:
        *len = strlen(VALUES[n % _Countof(VALUES)]);
        return own(VALUES[n % _Countof(VALUES)], *len);
    case 1:
        *len = n % sizeof(DEEP);
        return own(DEEP, *len);
    case 2:
        *len = n % sizeof(HOST);
        return own(HOST + sizeof(HOST) - 1 - *len, *len);
    case 3: {
        const size_t from = n % (sizeof(TEXT) - 1);
        *len              = (size_t)(kind >> 3) + 1;
        if (from + *len > sizeof(TEXT) - 1)
            *len = sizeof(TEXT) - 1 - from;
        return own(TEXT + from, *len);
    }
    case 4:
        *len = n % sizeof(TEXT);
        return own(TEXT + sizeof(TEXT) - 1 - *len, *len);
    default:
        *len = raw_len < 24 ? raw_len : 24;
        return own((const char *)raw, *len);
    }
}

typedef struct {
    log_field    f[4];
    uint32_t     n;
    log_stream   stream;
    log_severity sev;
    char        *msg;
    size_t       msg_len;
} rec;

static constexpr unsigned RECORDS = 12;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char      text[1 << 15];
    static edit_work work;
    if (size < 4)
        return 0;
    const unsigned rules = 1 + data[0] % 48;
    cache          c     = { .known = data[1] & 1u, .team = data[1] & 2u ? "a" : "b" };
    pod_identity   id    = { .namespace_ = (char *)(data[1] & 4u ? "payments" : "web"),
                             .pod        = (char *)"api-7d9f",
                             .pod_uid    = (char *)"uid-1",
                             .container  = (char *)"api" };
    uint16_t       trial = (uint16_t)(data[2] | data[3] << 8);
    pod_meta       meta  = { .known = meta_known, .label = meta_label, .ud = &c };
    data += 4;
    size -= 4;

    size_t at = (size_t)snprintf(text, sizeof(text),
                                 "enrich:\n  kubernetes:\n    enabled: true\n"
                                 "sinks:\n"
                                 "  - { name: a, type: stdout }\n"
                                 "  - { name: b, type: stdout }\n"
                                 "routes:\n");
    for (unsigned i = 0; i < rules && size >= 5; i++, data += 5, size -= 5)
        at += rule(text + at, sizeof(text) - at, data);
    char    err[256];
    config *cfg = config_parse(text, at, err, sizeof(err));
    if (!cfg)
        return 0;

    /* Build the records from the rest of the input. */
    rec      r[RECORDS];
    unsigned n = 0;
    for (; n < RECORDS && size >= 4; n++) {
        rec *o    = &r[n];
        o->stream = data[0] & 1u ? LOG_STREAM_STDERR : LOG_STREAM_STDOUT;
        o->sev    = (log_severity)((data[0] >> 1) % (LOG_SEV_FATAL + 1));
        o->n      = 0;
        const unsigned fields = data[1] % (_Countof(o->f) + 1);
        const uint8_t  kind = data[2], some = data[3];
        data += 4;
        size -= 4;
        o->msg = value(kind, some, data, size, &o->msg_len);
        for (unsigned i = 0; i < fields && size >= 3; i++, data += 3, size -= 3) {
            size_t      len;
            const char *key = KEYS[data[0] % _Countof(KEYS)];
            bool        has = false;
            for (uint32_t k = 0; k < o->n; k++)
                has |= o->f[k].key == key;
            if (has)
                continue;
            char *val    = value(data[1], data[2], data + 3, size - 3, &len);
            o->f[o->n++] = (log_field){ key, (uint32_t)strlen(key), val, (uint32_t)len };
        }
    }

    bool named = false;
    for (uint32_t i = 0; i < cfg->routes.count; i++)
        named |= match_rule_names_pod(&cfg->routes.rules[i].match);
    static const pod_identity NOBODY = { 0 };
    for (unsigned whose = 0; whose < (named ? 1u : 2u); whose++) {
        const uint16_t steps = route_program(&cfg->routes, whose ? &NOBODY : &id, &meta, &work);
        FUZZ_ASSERT(steps > 0, "a table of a few rules is no program");
        for (unsigned i = 0; i < n; i++) {
            const route_input in = { .id          = &id,
                                     .stream      = r[i].stream,
                                     .severity    = r[i].sev,
                                     .fields      = r[i].f,
                                     .field_count = r[i].n,
                                     .msg         = r[i].msg,
                                     .msg_len     = r[i].msg_len };
            const route_rule *want = route_lookup(&cfg->routes, &in, &meta);
            uint32_t          got  = steps > 1                      ? route_run(work.prog, &in, &trial)
                                     : work.prog[0].op == EDIT_TAKE ? work.prog[0].len
                                                                    : ROUTE_NO_RULE;
            FUZZ_ASSERT(want ? got == (uint32_t)(want - cfg->routes.rules) : got == ROUTE_NO_RULE,
                        "the program and the table name different rules");
            sink_u64(got);
        }
    }

    for (unsigned i = 0; i < n; i++) {
        for (uint32_t k = 0; k < r[i].n; k++)
            free((void *)(uintptr_t)r[i].f[k].val);
        free(r[i].msg);
    }
    config_free(cfg);
    return 0;
}
