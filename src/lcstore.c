/* lcstore.c -- see lcstore.h. */
#include "lcstore.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "http.h"
#include "json.h"
#include "log.h"
#include "metrics.h"
#include "multiline.h"
#include "route.h"
#include "text.h"
#include "util.h"

#define LC_SA_DIR  "/var/run/secrets/kubernetes.io/serviceaccount"
#define LC_CA_FILE LC_SA_DIR "/ca.crt"
#define LC_TOKEN   LC_SA_DIR "/token"

#define LC_DEFAULT_HOST "kubernetes.default.svc"
static constexpr int LC_DEFAULT_PORT = 443;

static constexpr unsigned LC_BUCKETS = 256u;

/* Compile once for a burst of watch events, such as a kubectl apply of a
 * directory. */
static constexpr unsigned LC_COMPILE_DEBOUNCE_MS = 100u;

/* Pacing for the status writer. One patch is in flight at a time, writes are
 * at least LC_WRITE_SPACING_MS apart, and a resource that the apiserver keeps
 * refusing gets its own backoff. */
static constexpr unsigned LC_WRITE_SPACING_MS  = 250u;
static constexpr unsigned LC_WRITE_BACKOFF_MS  = 5000u;
static constexpr unsigned LC_WRITE_BACKOFF_MAX = 60000u;
static constexpr unsigned LC_WRITE_TIMEOUT_MS  = 15000u;

typedef struct lc_entry {
    struct lc_entry *next;

    char  uid[64];
    char *ns;     /* in the entry arena */
    char *name;
    char *origin; /* "ns/name" */

    int64_t  gen;     /* metadata.generation (changes only with the spec) */
    uint64_t spec_fp; /* hash of the spec (spec_fingerprint) */
    bool    seen;

    /* Memory for the results of parsing the spec. Reset completely before
     * each new parse. */
    arena a;

    unsigned    band; /* LC_BAND_* */
    const char *tier; /* "application" / "namespace" / "cluster" */
    bool        has_selector;

    /* The compiled fragments: YAML list entries ready to concatenate. */
    char    *frag_routes, *frag_collect, *frag_multiline, *frag_text, *frag_edit;
    uint32_t n_routes, n_collect, n_multiline, n_text, n_edit;

    char   **sinks; /* sink names the routes use, for the unknown-sink check */
    uint32_t n_sinks;

    /* The verdict. A rejection found while parsing is final until the spec
     * changes. compile() can also reject an accepted resource. */
    bool accepted;
    char reason[64];
    char message[256];

    /* The object's .status as last received, so that each verdict is written
     * only once. */
    int64_t st_gen;
    char    st_accepted[8];
    char    st_reason[64];
    char    st_message[256];
    char    st_tier[16];

    bool     st_dirty;
    uint64_t st_retry_ms;
    unsigned st_attempts;
} lc_entry;

struct lcstore {
    evloop *loop; /* nullptr: no status writer, as in the unit tests */

    char     cp_ns[256];
    bool     status_updates;
    cpstore *agent_cfg_store; /* borrowed */

    /* The agents' ConfigMap, parsed and cached by its generation. */
    config  *agent_parsed;
    uint32_t agent_parsed_gen;
    bool     agent_parse_failed;
    /* The last seen generation of the agents' ConfigMap. A change triggers a
     * recompile. */
    uint32_t agent_seen_gen;

    lc_entry *buckets[LC_BUCKETS];
    uint32_t  count;
    bool      synced;
    bool      listing; /* a LIST is in progress, entries partly updated */
    bool      dirty;
    uint64_t  compile_at_ms;
    bool      compiled_once;

    buf               text;   /* the compiled document */
    config_logconfig *parsed; /* the document as parsed by the agents' parser */
    uint32_t          generation;

    void (*observer)(void *ud);
    void *observer_ud;

    k8s_object_sink sink;

    /* The status writer's HTTP client. The watcher uses its own client for
     * the watch stream. */
    http_client *http;
    char         host[256];
    uint16_t     port;
    char        *ca_file;
    char        *token_file;
    bool         insecure;
    bool         plaintext;
    char         token[8192];
    char         auth[8208];
    bool         writing;
    lc_entry    *inflight;
    int64_t      inflight_gen; /* the in-flight patch's observedGeneration */
    /* The verdict the in-flight patch writes. The status has these values
     * once the patch succeeds. */
    char inflight_accepted[8];
    char inflight_reason[64];
    char inflight_message[256];
    char inflight_tier[16];
    uint64_t     next_write_ms;
    buf          patch;
    char         patch_path[1200];

    metric *m_objects;
    metric *m_rejected;
    metric *m_generation;
    metric *m_status_writes;
    metric *m_status_errors;
    /* The number of status writes that failed in a row (see
     * LC_COMPLAIN_EVERY). */
    uint32_t status_failing;
};

/* A failed status write is logged as a warning for the first failure in a
 * row and for every tenth. Other failures are logged at debug level. */
static constexpr uint32_t LC_COMPLAIN_EVERY = 10;

/* ------------------------------------------------------------- verdicts -- */

LA_PRINTF(3, 4) static void entry_reject(lc_entry *e, const char *reason, const char *fmt, ...);

/* Rejects a resource while its spec is parsed. The rejection stays until the
 * spec changes. */
static void entry_reject(lc_entry *e, const char *reason, const char *fmt, ...)
{
    e->accepted = false;
    str_copy(e->reason, sizeof(e->reason), reason);
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(e->message, sizeof(e->message), fmt, ap);
    va_end(ap);
    /* A rejected resource contributes nothing, including the fragments built
     * so far. */
    e->frag_routes = e->frag_collect = e->frag_multiline = e->frag_text = e->frag_edit = nullptr;
    e->n_routes = e->n_collect = e->n_multiline = e->n_text = e->n_edit = 0;
    e->n_sinks  = 0;
}

LA_PRINTF(3, 4) static void entry_demote(lc_entry *e, const char *reason, const char *fmt, ...);

/* Rejects a resource during compile(). The resource is left out of this
 * document, but its fragments are kept, because a later compile may accept
 * it again. */
static void entry_demote(lc_entry *e, const char *reason, const char *fmt, ...)
{
    e->accepted = false;
    str_copy(e->reason, sizeof(e->reason), reason);
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(e->message, sizeof(e->message), fmt, ap);
    va_end(ap);
}

/* -------------------------------------------------------------- charset -- */

static bool span_in(jstr s, const char *extra)
{
    for (size_t i = 0; i < s.len; i++) {
        unsigned char c = (unsigned char)s.s[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
            continue;
        if (c && strchr(extra, (char)c))
            continue;
        return false;
    }
    return true;
}

static bool valid_label_key(jstr s)
{
    return s.len > 0 && s.len <= 320 && span_in(s, "._-/");
}

static bool valid_label_value(jstr s)
{
    return s.len <= 63 && span_in(s, "._-");
}

/* Checks a sink name with the same rule as config.c, so that a resource can
 * route to any sink an agent can have. The name is written quoted. */
static bool valid_sink_name(jstr s)
{
    if (s.len == 0 || s.len >= CONFIG_NAME_MAX)
        return false;
    if (s.len == 4 && memcmp(s.s, "none", 4) == 0)
        return false; /* reserved: the annotation's "none" means no sink */
    for (size_t i = 0; i < s.len; i++) {
        unsigned char c = (unsigned char)s.s[i];
        if (c < 0x20 || c == 0x7f || c == ',' || c == ' ' || c == '\t')
            return false;
    }
    return true;
}

/* Checks a routes[].match.field: "key", "key=glob" or "key!=glob". A name
 * must come before any '=', because an empty name would make the agents
 * reject the whole document. */
static bool valid_field_condition(jstr s)
{
    const char *eq = memchr(s.s, '=', s.len);
    if (!eq)
        return true;
    size_t name = (size_t)(eq - s.s);
    if (name && s.s[name - 1] == '!')
        name--;
    return name > 0;
}

/* Returns whether the agents' parser accepts the expression. If not, writes
 * the parser's error message to `err`. */
static bool expr_parses(const char *s, size_t len, char *err, size_t errcap)
{
    arena a;
    arena_init(&a, 4096);
    bool ok = expr_parse(&a, s, len, err, errcap) != nullptr;
    arena_free(&a);
    return ok;
}

/* Checks a routes[].match.where. It must pass the same checks as
 * safe_scalar, but with a length limit of 1024 for expressions, and the
 * agents' parser must accept it. */
static bool valid_where(jstr s, char *err, size_t errcap)
{
    if (s.len == 0 || s.len > 1024) {
        snprintf(err, errcap, "must be 1 to 1024 characters");
        return false;
    }
    for (size_t i = 0; i < s.len; i++) {
        unsigned char c = (unsigned char)s.s[i];
        if (c < 0x20 || c == 0x7f) {
            snprintf(err, errcap, "holds a control character");
            return false;
        }
    }
    return expr_parses(s.s, s.len, err, errcap);
}

/* Checks a field name in an edit rule with the same rule as the agents
 * (config.c). */
static bool valid_field_name(jstr s)
{
    if (!s.s || s.len == 0 || s.len > (size_t)PARSE_MAX_KEY_BYTES)
        return false;
    for (size_t i = 0; i < s.len; i++) {
        unsigned char c = (unsigned char)s.s[i];
        if (c < 0x20 || c == 0x7f)
            return false;
    }
    return true;
}

/* Checks a value that an edit rule sets. The value may be empty. */
static bool valid_set_value(const json_value *v)
{
    if (!v || v->kind != JSON_STRING || v->u.str.len > 256)
        return false;
    for (size_t i = 0; i < v->u.str.len; i++) {
        unsigned char c = (unsigned char)v->u.str.s[i];
        if (c < 0x20 || c == 0x7f)
            return false;
    }
    return true;
}

/* Checks a glob or pattern for the generated YAML. It must not contain a
 * control character, because a control character could start a new line.
 * put_quoted escapes everything else. */
static bool safe_scalar(jstr s)
{
    if (s.len == 0 || s.len > 256)
        return false;
    for (size_t i = 0; i < s.len; i++) {
        unsigned char c = (unsigned char)s.s[i];
        if (c < 0x20 || c == 0x7f)
            return false;
    }
    return true;
}

/* ------------------------------------------------------------- emission -- */

#define TRY(x)                                                                                     \
    do {                                                                                           \
        if ((x) != 0)                                                                              \
            return -1;                                                                             \
    } while (0)

/* Writes `s` as a double-quoted YAML scalar, with '"' and backslash escaped,
 * so that a glob such as `*\\[warn\\]*` arrives unchanged. */
static int put_quoted(buf *b, const char *s)
{
    TRY(buf_putc(b, '"'));
    for (const char *p = s; *p; p++) {
        if (*p == '"' || *p == '\\')
            TRY(buf_putc(b, '\\'));
        TRY(buf_putc(b, *p));
    }
    return buf_putc(b, '"');
}

/* Writes the head of one list entry: the origin, an optional priority, and
 * the match block. Every value has passed a character check, and the final
 * parse of the compiled document catches any mistake. */
static int put_head(buf *b, const lc_entry *e, bool with_priority, const char *container,
                    const char *stream, const char *minsev, const char *where,
                    const char *message, const char *field)
{
    TRY(buf_puts(b, "  - origin: "));
    TRY(put_quoted(b, e->origin));
    TRY(buf_putc(b, '\n'));
    if (with_priority)
        TRY(buf_printf(b, "    priority: %u\n", e->band));
    TRY(buf_puts(b, "    match:\n      namespace: "));
    TRY(put_quoted(b, e->band == LC_BAND_CLUSTER ? "*" : e->ns));
    TRY(buf_putc(b, '\n'));
    if (container) {
        TRY(buf_puts(b, "      container: "));
        TRY(put_quoted(b, container));
        TRY(buf_putc(b, '\n'));
    }
    if (stream)
        TRY(buf_printf(b, "      stream: %s\n", stream));
    if (minsev)
        TRY(buf_printf(b, "      min_severity: %s\n", minsev));
    if (message) {
        TRY(buf_puts(b, "      message: "));
        TRY(put_quoted(b, message));
        TRY(buf_putc(b, '\n'));
    }
    if (field) {
        TRY(buf_puts(b, "      field: "));
        TRY(put_quoted(b, field));
        TRY(buf_putc(b, '\n'));
    }
    if (where) {
        TRY(buf_puts(b, "      where: "));
        TRY(put_quoted(b, where));
        TRY(buf_putc(b, '\n'));
    }
    return 0;
}

#undef TRY

/* ----------------------------------------------------------- spec parse -- */

static char *astrndup(lc_entry *e, jstr s)
{
    return arena_strndup(&e->a, s.s, s.len);
}

static char *frag_take(lc_entry *e, const buf *b)
{
    /* An empty fragment stays nullptr, which means the section has no
     * entries. */
    if (b->len == 0)
        return nullptr;
    return arena_strndup(&e->a, b->p, b->len);
}

/* Returns the selector as an agent expression, or nullptr if the selector is
 * invalid or memory runs out. The label keys are sorted and always use the
 * bracket form, because label keys can contain dots and slashes. */
static char *selector_where(lc_entry *e, const json_value *ml, const json_value *owner)
{
    jstr keys[8], vals[8];
    uint32_t n = 0;

    /* The owner selects a workload in this namespace by its exact kind and
     * name. Neither can contain glob characters, so the owner matches exactly
     * one workload. */
    jstr okind = { nullptr, 0 }, oname = { nullptr, 0 };
    if (owner) {
        if (owner->kind != JSON_OBJECT)
            return nullptr;
        okind = jstr_of(json_object_get(owner, "kind"));
        oname = jstr_of(json_object_get(owner, "name"));
        if (!okind.len || okind.len > 63 || !span_in(okind, "") || !oname.len ||
            oname.len > 253 || !span_in(oname, ".-"))
            return nullptr;
    }
    if (!ml && !owner)
        return nullptr;

    for (const json_member *m = ml ? ml->u.obj.first : nullptr; m; m = m->next) {
        if (n >= 8)
            return nullptr; /* the CRD schema also allows at most 8 */
        if (!m->value || m->value->kind != JSON_STRING)
            return nullptr;
        keys[n] = (jstr){ m->key, m->key_len };
        vals[n] = jstr_of(m->value);
        if (!valid_label_key(keys[n]) || !valid_label_value(vals[n]))
            return nullptr;
        n++;
    }
    if (ml && n == 0)
        return nullptr;

    for (uint32_t i = 1; i < n; i++) { /* insertion sort, n <= 8 */
        jstr k = keys[i], v = vals[i];
        uint32_t j = i;
        while (j > 0) {
            size_t min = keys[j - 1].len < k.len ? keys[j - 1].len : k.len;
            int    c   = memcmp(keys[j - 1].s, k.s, min);
            if (c < 0 || (c == 0 && keys[j - 1].len <= k.len))
                break;
            keys[j] = keys[j - 1];
            vals[j] = vals[j - 1];
            j--;
        }
        keys[j] = k;
        vals[j] = v;
    }

    buf b = BUF_INIT;
    for (uint32_t i = 0; i < n; i++) {
        if ((i && buf_puts(&b, " && ") != 0) || buf_puts(&b, "label[") != 0 ||
            buf_append(&b, keys[i].s, keys[i].len) != 0 || buf_puts(&b, "] == \"") != 0 ||
            buf_append(&b, vals[i].s, vals[i].len) != 0 || buf_putc(&b, '"') != 0) {
            buf_free(&b);
            return nullptr;
        }
    }
    if (owner && ((n && buf_puts(&b, " && ") != 0) || buf_puts(&b, "owner == \"") != 0 ||
                  buf_append(&b, okind.s, okind.len) != 0 || buf_putc(&b, '/') != 0 ||
                  buf_append(&b, oname.s, oname.len) != 0 || buf_putc(&b, '"') != 0)) {
        buf_free(&b);
        return nullptr;
    }
    char *out = arena_strndup(&e->a, b.p, b.len);
    buf_free(&b);
    return out;
}

/* A rule's match block, as used by routes[] and edit[]. */
typedef struct {
    const char *container, *stream, *minsev, *message, *field;
    /* The rule's where combined with the selector, or the selector alone. */
    const char *where;
} lc_match;

/* Checks each condition of a match block and combines the rule's where with
 * the selector `sel`. `what` names the rule, for example "routes[3]". Rejects
 * the entry if a condition is invalid. Returns -1 only when out of memory,
 * and 0 otherwise. */
static int parse_match(lc_entry *e, const json_value *match, const char *what, const char *sel,
                       lc_match *m)
{
    *m = (lc_match){ .where = sel };
    jstr js;
    js = jstr_of(json_object_get(match, "message"));
    if (js.s) {
        if (!safe_scalar(js)) {
            entry_reject(e, "InvalidValue", "%s.match.message", what);
            return 0;
        }
        /* The copy is checked because put_head() writes no line for a
         * nullptr condition. A failed copy would make the rule match more,
         * and a drop rule could then drop a whole namespace. */
        if (!(m->message = astrndup(e, js)))
            return -1;
    }
    js = jstr_of(json_object_get(match, "container"));
    if (js.s) {
        if (!safe_scalar(js)) {
            entry_reject(e, "InvalidValue", "%s.match.container", what);
            return 0;
        }
        if (!(m->container = astrndup(e, js)))
            return -1;
    }
    js = jstr_of(json_object_get(match, "stream"));
    if (js.s) {
        if (!(JSTR_IS(js, "stdout") || JSTR_IS(js, "stderr"))) {
            entry_reject(e, "InvalidValue", "%s.match.stream", what);
            return 0;
        }
        if (!(m->stream = astrndup(e, js)))
            return -1;
    }
    js = jstr_of(json_object_get(match, "minSeverity"));
    if (js.s) {
        log_severity sev;
        char        *c = astrndup(e, js);
        if (!c)
            return -1;
        if (!log_severity_parse(c, strlen(c), &sev)) {
            entry_reject(e, "InvalidValue", "%s.match.minSeverity", what);
            return 0;
        }
        m->minsev = c;
    }
    js = jstr_of(json_object_get(match, "field"));
    if (js.s) {
        if (!safe_scalar(js) || !valid_field_condition(js)) {
            entry_reject(e, "InvalidValue", "%s.match.field", what);
            return 0;
        }
        if (!(m->field = astrndup(e, js)))
            return -1;
    }
    js = jstr_of(json_object_get(match, "where"));
    if (js.s) {
        char why[160];
        if (!valid_where(js, why, sizeof(why))) {
            entry_reject(e, "InvalidValue", "%s.match.where: %s", what, why);
            return 0;
        }
        buf w  = BUF_INIT;
        int rc = 0;
        if (sel && (buf_putc(&w, '(') != 0 || buf_puts(&w, sel) != 0 || buf_puts(&w, ") && (") != 0))
            rc = -1;
        if (rc == 0 && (buf_append(&w, js.s, js.len) != 0 || (sel && buf_putc(&w, ')') != 0)))
            rc = -1;
        m->where = rc == 0 ? arena_strndup(&e->a, w.p, w.len) : nullptr;
        buf_free(&w);
        if (!m->where)
            return -1;
        /* The agents parse the combined expression, which is longer and more
         * deeply nested. If it is rejected here, only this resource fails,
         * not the whole document. */
        if (sel && !expr_parses(m->where, strlen(m->where), why, sizeof(why))) {
            entry_reject(e, "InvalidValue", "%s.match.where: behind the selector, %s", what, why);
            return 0;
        }
    }
    return 0;
}

/* The severity names used in the document, indexed by log_severity. */
static const char *const LC_SEVERITY[] = {
    [LOG_SEV_TRACE] = "trace", [LOG_SEV_DEBUG] = "debug", [LOG_SEV_INFO] = "info",
    [LOG_SEV_NOTICE] = "notice", [LOG_SEV_WARN] = "warn", [LOG_SEV_ERROR] = "error",
    [LOG_SEV_FATAL] = "fatal",
};

/* Returns whether a rename map gives the same result in any order. This
 * matters because the apiserver returns the keys sorted, not in the order
 * they were written. A chain, a swap, or one new name for two fields rejects
 * the entry. Each step needs its own rule. */
static bool rename_order_free(lc_entry *e, const json_value *map, const char *what)
{
    for (const json_member *a = map->u.obj.first; a; a = a->next) {
        if (a->value->kind != JSON_STRING)
            continue;
        jstr to = jstr_of(a->value);
        for (const json_member *o = map->u.obj.first; o; o = o->next) {
            if (o == a)
                continue;
            if (o->key_len == to.len && memcmp(o->key, to.s, to.len) == 0) {
                entry_reject(e, "InvalidEdit",
                             "%s.rename renames %.*s to %.*s, and %.*s to another name: a "
                             "LogConfig's renames are taken in no set order, so a chain or a "
                             "swap takes one rule for each step",
                             what, (int)(a->key_len > 64 ? 64 : a->key_len), a->key,
                             (int)(to.len > 64 ? 64 : to.len), to.s,
                             (int)(to.len > 64 ? 64 : to.len), to.s);
                return false;
            }
            if (o->value->kind == JSON_STRING && o->value->u.str.len == to.len &&
                memcmp(o->value->u.str.s, to.s, to.len) == 0) {
                entry_reject(e, "InvalidEdit",
                             "%s.rename gives %.*s to two fields: which one it kept would be "
                             "down to the order its names come in, which a LogConfig does not set",
                             what, (int)(to.len > 64 ? 64 : to.len), to.s);
                return false;
            }
        }
    }
    return true;
}

/* Writes an edit rule's actions, after checking and quoting them. An empty or
 * invalid rule rejects the entry. Returns -1 only when out of memory. */
static int put_edit_acts(lc_entry *e, buf *b, const json_value *r, const char *what)
{
    const json_value *rm = json_object_get(r, "remove");
    const json_value *rn = json_object_get(r, "rename");
    const json_value *st = json_object_get(r, "set");
    const json_value *sv = json_object_get(r, "severity");
    const json_value *ds = json_object_get(r, "defaultSeverity");
    if (!rm && !rn && !st && !sv && !ds) {
        entry_reject(e, "InvalidEdit",
                     "%s does nothing: it takes remove, rename, set, severity or defaultSeverity",
                     what);
        return 0;
    }
    if (sv && ds) {
        entry_reject(e, "InvalidEdit", "%s takes severity or defaultSeverity, not both", what);
        return 0;
    }
    int rc = 0;
    if (rm) {
        if (rm->kind != JSON_ARRAY || rm->u.arr.count == 0 || rm->u.arr.count > 32) {
            entry_reject(e, "InvalidEdit", "%s.remove must name 1 to 32 fields", what);
            return 0;
        }
        rc |= buf_puts(b, "    remove: [");
        for (uint32_t k = 0; k < rm->u.arr.count; k++) {
            jstr  js   = jstr_of(rm->u.arr.items[k]);
            char *name = valid_field_name(js) ? astrndup(e, js) : nullptr;
            if (!valid_field_name(js)) {
                entry_reject(e, "InvalidEdit", "%s.remove[%u] is not a field's name", what, k);
                return 0;
            }
            if (!name)
                return -1;
            rc |= k ? buf_puts(b, ", ") : 0;
            rc |= put_quoted(b, name);
        }
        rc |= buf_puts(b, "]\n");
    }
    const struct {
        const json_value *map;
        const char       *key;
    } MAPS[] = { { rn, "rename" }, { st, "set" } };
    for (size_t x = 0; x < _Countof(MAPS); x++) {
        const json_value *map = MAPS[x].map;
        if (!map)
            continue;
        uint32_t members = 0;
        for (const json_member *mb = map->kind == JSON_OBJECT ? map->u.obj.first : nullptr; mb;
             mb = mb->next)
            members++;
        if (map->kind != JSON_OBJECT || members == 0 || members > 32) {
            entry_reject(e, "InvalidEdit", "%s.%s must hold 1 to 32 fields", what, MAPS[x].key);
            return 0;
        }
        if (x == 0 && !rename_order_free(e, map, what))
            return 0;
        rc |= buf_printf(b, "    %s: {", MAPS[x].key);
        uint32_t k = 0;
        for (const json_member *mb = map->u.obj.first; mb; mb = mb->next, k++) {
            jstr name = { mb->key, mb->key_len };
            bool set  = x == 1;
            if (!valid_field_name(name)) {
                entry_reject(e, "InvalidEdit", "%s.%s has a key that is not a field's name", what,
                             MAPS[x].key);
                return 0;
            }
            if (set ? !valid_set_value(mb->value) : !valid_field_name(jstr_of(mb->value))) {
                entry_reject(e, "InvalidEdit",
                             set ? "%s.%s.%.*s must be up to 256 characters, none of them a "
                                   "control character"
                                 : "%s.%s.%.*s is not a field's name",
                             what, MAPS[x].key, (int)(name.len > 64 ? 64 : name.len), name.s);
                return 0;
            }
            char *k_s = astrndup(e, name);
            char *v_s = arena_strndup(&e->a, mb->value->u.str.s, mb->value->u.str.len);
            if (!k_s || !v_s)
                return -1;
            rc |= k ? buf_puts(b, ", ") : 0;
            rc |= put_quoted(b, k_s);
            rc |= buf_puts(b, ": ");
            rc |= put_quoted(b, v_s);
        }
        rc |= buf_puts(b, "}\n");
    }
    const json_value *sev = sv ? sv : ds;
    if (sev) {
        jstr         js = jstr_of(sev);
        log_severity to = LOG_SEV_UNKNOWN;
        char        *c  = js.s ? astrndup(e, js) : nullptr;
        if (js.s && !c)
            return -1;
        if (!c || !log_severity_parse(c, strlen(c), &to) || to == LOG_SEV_UNKNOWN ||
            (size_t)to >= _Countof(LC_SEVERITY)) {
            entry_reject(e, "InvalidEdit", "%s.%s is not a severity", what,
                         sv ? "severity" : "defaultSeverity");
            return 0;
        }
        rc |= buf_printf(b, "    %s: %s\n", sv ? "severity" : "default_severity", LC_SEVERITY[to]);
    }
    return rc;
}

/* Parses one spec into fragments and a verdict. Copies the data it keeps into
 * the entry arena, which the caller has reset. */
static void parse_spec(lcstore *s, lc_entry *e, const json_value *obj)
{
    e->accepted = true;
    str_copy(e->reason, sizeof(e->reason), "Accepted");
    e->message[0] = '\0';

    const json_value *spec     = json_object_get(obj, "spec");
    const json_value *selector = json_object_get(spec, "selector");
    const json_value *ml       = json_object_get(selector, "matchLabels");
    const json_value *owner    = json_object_get(selector, "owner");
    bool              cp_ns    = strcmp(e->ns, s->cp_ns) == 0;

    e->has_selector = selector != nullptr;
    if (e->has_selector && cp_ns) {
        /* It is not yet defined whether a platform-wide application rule
         * should take precedence over a team's own rule. Rejecting it now
         * keeps the option to allow it later. */
        entry_reject(e, "SelectorInControlPlaneNamespace",
                     "a selector in the control plane's namespace has no defined tier; "
                     "put application rules in the application's namespace");
        return;
    }
    e->band = e->has_selector ? LC_BAND_APP : (cp_ns ? LC_BAND_CLUSTER : LC_BAND_NS);
    e->tier = e->has_selector ? "application" : (cp_ns ? "cluster" : "namespace");

    char *where = nullptr;
    if (e->has_selector) {
        if ((ml && ml->kind != JSON_OBJECT) || !(where = selector_where(e, ml, owner))) {
            entry_reject(e, "InvalidSelector",
                         "the selector needs matchLabels, a non-empty map of valid label keys "
                         "and values, or owner, a kind and a name, or both");
            return;
        }
    }

    buf b = BUF_INIT;
    int rc = 0;

    /* routes */
    const json_value *routes = json_object_get(spec, "routes");
    if (routes && routes->kind == JSON_ARRAY) {
        for (uint32_t i = 0; i < routes->u.arr.count && e->accepted; i++) {
            const json_value *r     = routes->u.arr.items[i];
            const json_value *match = json_object_get(r, "match");
            const json_value *sinks = json_object_get(r, "sinks");
            const json_value *act   = json_object_get(r, "action");

            if ((sinks == nullptr) == (act == nullptr)) {
                entry_reject(e, "InvalidRoute",
                             "routes[%u] must name sinks or say action: drop, not both and "
                             "not neither", i);
                break;
            }

            lc_match m = { 0 };
            char     what[32];
            snprintf(what, sizeof(what), "routes[%u]", i);
            if (parse_match(e, match, what, where, &m) != 0) {
                rc = -1;
                break;
            }
            if (!e->accepted)
                break;
            jstr js;
            rc |= put_head(&b, e, true, m.container, m.stream, m.minsev, m.where, m.message,
                           m.field);
            if (act) {
                js = jstr_of(act);
                if (!JSTR_IS(js, "drop")) {
                    entry_reject(e, "InvalidRoute", "routes[%u].action may only be \"drop\"", i);
                    break;
                }
                rc |= buf_puts(&b, "    action: drop\n");
            } else {
                if (sinks->kind != JSON_ARRAY || sinks->u.arr.count == 0 ||
                    sinks->u.arr.count > ROUTE_MAX_SINKS) {
                    entry_reject(e, "InvalidRoute", "routes[%u].sinks must name 1 to %u sinks",
                                 i, ROUTE_MAX_SINKS);
                    break;
                }
                rc |= buf_puts(&b, "    sinks: [");
                for (uint32_t k = 0; k < sinks->u.arr.count; k++) {
                    js = jstr_of(sinks->u.arr.items[k]);
                    if (!valid_sink_name(js)) {
                        entry_reject(e, "InvalidRoute", "routes[%u].sinks[%u] is not a sink "
                                     "name", i, k);
                        break;
                    }
                    char *name = astrndup(e, js);
                    if (!name || (e->sinks == nullptr &&
                                  !(e->sinks = arena_calloc(&e->a, 256 * sizeof(char *))))) {
                        rc = -1;
                        break;
                    }
                    /* List each distinct name once. The sink check uses
                     * this list, and a name missing from it would not be
                     * checked. So a resource with more than 256 distinct
                     * names is rejected. */
                    bool listed = false;
                    for (uint32_t l = 0; l < e->n_sinks && !listed; l++)
                        listed = strcmp(e->sinks[l], name) == 0;
                    if (!listed && e->n_sinks >= 256) {
                        entry_reject(e, "InvalidRoute", "routes name more than 256 distinct "
                                                        "sinks");
                        break;
                    }
                    if (!listed)
                        e->sinks[e->n_sinks++] = name;
                    if (k)
                        rc |= buf_puts(&b, ", ");
                    rc |= put_quoted(&b, name);
                }
                if (!e->accepted || rc != 0)
                    break;
                rc |= buf_puts(&b, "]\n");
            }
            e->n_routes++;
        }
    }
    if (e->accepted && rc == 0) {
        e->frag_routes = frag_take(e, &b);
        buf_reset(&b);
    }

    /* collect: the exclusions first, because they are more specific, then
     * the default. */
    const json_value *collect = json_object_get(spec, "collect");
    if (e->accepted && rc == 0 && collect) {
        const json_value *excl = json_object_get(collect, "exclude");
        if (excl && excl->kind == JSON_ARRAY) {
            for (uint32_t i = 0; i < excl->u.arr.count && e->accepted; i++) {
                jstr js = jstr_of(excl->u.arr.items[i]);
                if (!safe_scalar(js)) {
                    entry_reject(e, "InvalidValue", "collect.exclude[%u]", i);
                    break;
                }
                /* The copy is checked because put_head() treats a nullptr
                 * container as every container, which would exclude the
                 * whole namespace. */
                char *excluded = astrndup(e, js);
                if (!excluded) {
                    rc = -1;
                    break;
                }
                rc |= put_head(&b, e, false, excluded, nullptr, nullptr, where, nullptr, nullptr);
                rc |= buf_puts(&b, "    collect: false\n");
                e->n_collect++;
            }
        }
        const json_value *dflt = json_object_get(collect, "default");
        if (e->accepted && dflt && dflt->kind == JSON_BOOL) {
            rc |= put_head(&b, e, false, nullptr, nullptr, nullptr, where, nullptr, nullptr);
            rc |= buf_printf(&b, "    collect: %s\n", dflt->u.b ? "true" : "false");
            e->n_collect++;
        }
    }
    if (e->accepted && rc == 0) {
        e->frag_collect = frag_take(e, &b);
        buf_reset(&b);
    }

    /* multiline */
    const json_value *mline = json_object_get(spec, "multiline");
    if (e->accepted && rc == 0 && mline && mline->kind == JSON_ARRAY) {
        for (uint32_t i = 0; i < mline->u.arr.count && e->accepted; i++) {
            const json_value *r = mline->u.arr.items[i];

            jstr           mode = jstr_of(json_object_get(r, "mode"));
            multiline_mode mm;
            char          *ms = mode.s ? astrndup(e, mode) : nullptr;
            if (!ms || !multiline_mode_from_name(ms, &mm)) {
                entry_reject(e, "InvalidValue", "multiline[%u].mode", i);
                break;
            }
            jstr start = jstr_of(json_object_get(r, "startPattern"));
            jstr cont  = jstr_of(json_object_get(r, "continuationPattern"));
            if (mm == ML_PATTERN && !start.s && !cont.s) {
                entry_reject(e, "InvalidValue",
                             "multiline[%u]: mode pattern needs startPattern or "
                             "continuationPattern", i);
                break;
            }
            if (mm != ML_PATTERN && (start.s || cont.s)) {
                entry_reject(e, "InvalidValue",
                             "multiline[%u]: startPattern/continuationPattern only apply to "
                             "mode: pattern", i);
                break;
            }
            if ((start.s && !safe_scalar(start)) || (cont.s && !safe_scalar(cont))) {
                entry_reject(e, "InvalidValue", "multiline[%u] pattern", i);
                break;
            }

            const char *container = nullptr;
            jstr        js        = jstr_of(json_object_get(r, "container"));
            if (js.s) {
                if (!safe_scalar(js)) {
                    entry_reject(e, "InvalidValue", "multiline[%u].container", i);
                    break;
                }
                container = astrndup(e, js);
                if (!container) {
                    rc = -1; /* nullptr means every container */
                    break;
                }
            }
            const char *start_s = start.s ? astrndup(e, start) : nullptr;
            const char *cont_s  = cont.s ? astrndup(e, cont) : nullptr;
            if ((start.s && !start_s) || (cont.s && !cont_s)) {
                rc = -1;
                break;
            }

            rc |= put_head(&b, e, false, container, nullptr, nullptr, where, nullptr, nullptr);
            rc |= buf_printf(&b, "    mode: %s\n", ms);
            if (start_s) {
                rc |= buf_puts(&b, "    start: ");
                rc |= put_quoted(&b, start_s);
                rc |= buf_putc(&b, '\n');
            }
            if (cont_s) {
                rc |= buf_puts(&b, "    continuation: ");
                rc |= put_quoted(&b, cont_s);
                rc |= buf_putc(&b, '\n');
            }
            e->n_multiline++;
        }
    }
    if (e->accepted && rc == 0) {
        e->frag_multiline = frag_take(e, &b);
        buf_reset(&b);
    }

    /* parser: written to the document's text section */
    const json_value *parser = json_object_get(spec, "parser");
    if (e->accepted && rc == 0 && parser && parser->kind == JSON_ARRAY) {
        for (uint32_t i = 0; i < parser->u.arr.count && e->accepted; i++) {
            const json_value *r = parser->u.arr.items[i];

            jstr      mode = jstr_of(json_object_get(r, "mode"));
            text_mode tm;
            char     *ms = mode.s ? astrndup(e, mode) : nullptr;
            if (!ms || !text_mode_from_name(ms, &tm)) {
                entry_reject(e, "InvalidValue", "parser[%u].mode", i);
                break;
            }
            const char *container = nullptr;
            jstr        js        = jstr_of(json_object_get(r, "container"));
            if (js.s) {
                if (!safe_scalar(js)) {
                    entry_reject(e, "InvalidValue", "parser[%u].container", i);
                    break;
                }
                container = astrndup(e, js);
                if (!container) {
                    rc = -1; /* nullptr means every container */
                    break;
                }
            }
            rc |= put_head(&b, e, false, container, nullptr, nullptr, where, nullptr, nullptr);
            rc |= buf_printf(&b, "    mode: %s\n", ms);
            e->n_text++;
        }
    }
    if (e->accepted && rc == 0) {
        e->frag_text = frag_take(e, &b);
        buf_reset(&b);
    }

    /* edit */
    const json_value *edit = json_object_get(spec, "edit");
    if (e->accepted && rc == 0 && edit && edit->kind == JSON_ARRAY) {
        for (uint32_t i = 0; i < edit->u.arr.count && e->accepted && rc == 0; i++) {
            const json_value *r = edit->u.arr.items[i];
            char              what[32];
            snprintf(what, sizeof(what), "edit[%u]", i);
            lc_match m = { 0 };
            if (parse_match(e, json_object_get(r, "match"), what, where, &m) != 0) {
                rc = -1;
                break;
            }
            if (!e->accepted)
                break;
            rc |= put_head(&b, e, false, m.container, m.stream, m.minsev, m.where, m.message,
                           m.field);
            if (rc == 0)
                rc = put_edit_acts(e, &b, r, what);
            e->n_edit++;
        }
    }
    /* The agents accept or reject the document as a whole. So an edit rule
     * the agents would reject is rejected here with their reason, and only
     * this resource fails. */
    if (e->accepted && rc == 0 && b.len) {
        buf t = BUF_INIT;
        if (buf_puts(&t, "version: 1\nedit:\n") != 0 || buf_append(&t, b.p, b.len) != 0) {
            rc = -1;
        } else {
            char              why[CONFIG_ERROR_MAX] = { 0 };
            config_logconfig *d = config_logconfig_parse(nullptr, t.p, t.len, why, sizeof(why));
            if (!d) {
                /* Remove the line number, because it refers to a document
                 * nobody sees. */
                const char *at    = why;
                const char *colon = strstr(why, ": ");
                if (strncmp(why, "line ", 5) == 0 && colon)
                    at = colon + 2;
                entry_reject(e, "InvalidEdit", "%s", at);
            }
            config_logconfig_free(d);
        }
        buf_free(&t);
    }
    if (e->accepted && rc == 0)
        e->frag_edit = frag_take(e, &b);

    buf_free(&b);
    if (rc != 0 && e->accepted)
        entry_reject(e, "Internal", "out of memory compiling the resource");
}

/* --------------------------------------------------------------- entries -- */

static uint32_t uid_hash(const char *uid)
{
    uint32_t h = 2166136261u;
    for (const char *p = uid; *p; p++)
        h = (h ^ (uint32_t)(unsigned char)*p) * 16777619u;
    return h;
}

static lc_entry *entry_find(lcstore *s, const char *uid)
{
    for (lc_entry *e = s->buckets[uid_hash(uid) & (LC_BUCKETS - 1)]; e; e = e->next)
        if (strcmp(e->uid, uid) == 0)
            return e;
    return nullptr;
}

static void entry_free(lcstore *s, lc_entry *e)
{
    if (s->inflight == e)
        s->inflight = nullptr;
    arena_free(&e->a);
    free(e);
}

static void entry_unlink(lcstore *s, lc_entry *e)
{
    lc_entry **pp = &s->buckets[uid_hash(e->uid) & (LC_BUCKETS - 1)];
    while (*pp && *pp != e)
        pp = &(*pp)->next;
    if (*pp)
        *pp = e->next;
    s->count--;
}

/* Stores the object's .status. The watch event caused by a status write also
 * arrives here, so neither two replicas nor one replica writes the same
 * verdict twice. */
static void adopt_status(lc_entry *e, const json_value *obj)
{
    const json_value *st = json_object_get(obj, "status");
    const json_value *og = json_object_get(st, "observedGeneration");
    e->st_gen            = og && og->kind == JSON_NUMBER && og->u.num.is_int ? og->u.num.i : -1;
    if (!jstr_copy(e->st_accepted, sizeof(e->st_accepted),
                   jstr_of(json_object_get(st, "accepted"))))
        e->st_accepted[0] = '\0';
    if (!jstr_copy(e->st_reason, sizeof(e->st_reason), jstr_of(json_object_get(st, "reason"))))
        e->st_reason[0] = '\0';
    if (!jstr_copy(e->st_message, sizeof(e->st_message),
                   jstr_of(json_object_get(st, "message"))))
        e->st_message[0] = '\0';
    if (!jstr_copy(e->st_tier, sizeof(e->st_tier), jstr_of(json_object_get(st, "tier"))))
        e->st_tier[0] = '\0';
}

static bool status_current(const lc_entry *e)
{
    return e->st_gen == e->gen && strcmp(e->st_tier, e->tier ? e->tier : "") == 0 &&
           strcmp(e->st_accepted, e->accepted ? "True" : "False") == 0 &&
           strcmp(e->st_reason, e->reason) == 0 && strcmp(e->st_message, e->message) == 0;
}

/* ----------------------------------------------------------- object sink -- */

static void sink_mark_unseen(void *ud)
{
    lcstore *s = ud;
    /* Until the sweep, the store holds a mix of new and stale entries,
     * because a list can span pages. Compiling that mix would send a
     * document that matches no real state of the resources. */
    s->listing = true;
    for (uint32_t i = 0; i < LC_BUCKETS; i++)
        for (lc_entry *e = s->buckets[i]; e; e = e->next)
            e->seen = false;
}

static uint64_t fp_mix(uint64_t h, const void *p, size_t n)
{
    const uint8_t *b = p;
    for (size_t i = 0; i < n; i++)
        h = (h ^ b[i]) * 1099511628211ull;
    return h;
}

static uint64_t fp_value(uint64_t h, const json_value *v)
{
    uint8_t kind = v ? (uint8_t)v->kind : 0xff;
    h            = fp_mix(h, &kind, 1);
    if (!v)
        return h;
    switch (v->kind) {
    case JSON_BOOL: {
        uint8_t b = v->u.b;
        return fp_mix(h, &b, 1);
    }
    case JSON_NUMBER:
        h = fp_mix(h, &v->u.num.raw_len, sizeof(v->u.num.raw_len));
        return fp_mix(h, v->u.num.raw, v->u.num.raw_len);
    case JSON_STRING:
        h = fp_mix(h, &v->u.str.len, sizeof(v->u.str.len));
        return fp_mix(h, v->u.str.s, v->u.str.len);
    case JSON_ARRAY:
        h = fp_mix(h, &v->u.arr.count, sizeof(v->u.arr.count));
        for (uint32_t i = 0; i < v->u.arr.count; i++)
            h = fp_value(h, v->u.arr.items[i]);
        return h;
    case JSON_OBJECT:
        h = fp_mix(h, &v->u.obj.count, sizeof(v->u.obj.count));
        for (const json_member *m = v->u.obj.first; m; m = m->next) {
            h = fp_mix(h, &m->key_len, sizeof(m->key_len));
            h = fp_mix(h, m->key, m->key_len);
            h = fp_value(h, m->value);
        }
        return h;
    default:
        return h;
    }
}

/* Returns a 64-bit hash of a resource's spec. The hash is needed because
 * after an etcd restore, a resource can come back with the same generation
 * but a different spec. */
static uint64_t spec_fingerprint(const json_value *obj)
{
    return fp_value(14695981039346656037ull, json_object_get(obj, "spec"));
}

static bool sink_put(void *ud, const json_value *obj)
{
    lcstore *s = ud;

    const json_value *meta = json_object_get(obj, "metadata");
    char              uid[sizeof(((lc_entry *)0)->uid)];
    char              ns[256], name[256];
    if (!jstr_copy(uid, sizeof(uid), jstr_of(json_object_get(meta, "uid"))) ||
        !jstr_copy(ns, sizeof(ns), jstr_of(json_object_get(meta, "namespace"))) ||
        !jstr_copy(name, sizeof(name), jstr_of(json_object_get(meta, "name"))))
        return false;
    /* Both values go into the document. The apiserver validates them, so this
     * check is only a safety net. A document that does not parse would block
     * every change, not only this resource's. */
    if (!safe_scalar((jstr){ ns, strlen(ns) }) || !safe_scalar((jstr){ name, strlen(name) })) {
        log_warn("logconfigs: ignoring a resource whose namespace or name is not printable");
        return false;
    }

    const json_value *g   = json_object_get(meta, "generation");
    int64_t           gen = g && g->kind == JSON_NUMBER && g->u.num.is_int ? g->u.num.i : 0;

    lc_entry *e = entry_find(s, uid);
    if (!e) {
        if (s->count >= LC_MAX_CRS) {
            log_warn("logconfigs: more than %u resources; ignoring %s/%s", LC_MAX_CRS, ns, name);
            return false;
        }
        e = calloc(1, sizeof(*e));
        if (!e)
            return false;
        str_copy(e->uid, sizeof(e->uid), uid);
        arena_init(&e->a, 4096);
        e->gen        = -1; /* force the first parse */
        lc_entry **pp = &s->buckets[uid_hash(uid) & (LC_BUCKETS - 1)];
        e->next       = *pp;
        *pp           = e;
        s->count++;
    }
    /* Accept any resourceVersion. Lists are consistent reads, so an older
     * object means etcd was restored, and the older object is the resource's
     * current state. */
    e->seen = true;

    /* The generation changes only when the spec changes. The same generation
     * and spec means that only the status changed, for example after a
     * status write. Store the status and do not recompile. A different spec
     * at the same generation (see spec_fingerprint) is parsed like any other
     * change. */
    uint64_t fp = spec_fingerprint(obj);
    if (gen == e->gen && fp == e->spec_fp) {
        adopt_status(e, obj);
        if (e->st_dirty && status_current(e))
            e->st_dirty = false;
        return true;
    }

    e->gen     = gen;
    e->spec_fp = fp;
    arena_reset(&e->a);
    e->frag_routes = e->frag_collect = e->frag_multiline = e->frag_text = e->frag_edit = nullptr;
    e->n_routes = e->n_collect = e->n_multiline = e->n_text = e->n_edit = 0;
    e->sinks   = nullptr;
    e->n_sinks = 0;
    e->ns      = arena_strdup(&e->a, ns);
    e->name    = arena_strdup(&e->a, name);
    size_t olen = strlen(ns) + 1 + strlen(name) + 1;
    e->origin   = arena_calloc(&e->a, olen);
    if (!e->ns || !e->name || !e->origin) {
        entry_unlink(s, e);
        entry_free(s, e);
        return false;
    }
    snprintf(e->origin, olen, "%s/%s", ns, name);

    parse_spec(s, e, obj);
    adopt_status(e, obj);
    s->dirty = true;
    return true;
}

static void sink_remove(void *ud, const char *uid)
{
    lcstore  *s = ud;
    lc_entry *e = entry_find(s, uid);
    if (!e)
        return;
    entry_unlink(s, e);
    entry_free(s, e);
    s->dirty = true;
}

static void sink_sweep(void *ud, uint64_t below)
{
    /* `below` is unused. LogConfig lists are consistent reads, and there are
     * few LogConfigs. */
    (void)below;
    lcstore *s = ud;
    for (uint32_t i = 0; i < LC_BUCKETS; i++) {
        lc_entry **pp = &s->buckets[i];
        while (*pp) {
            lc_entry *e = *pp;
            if (e->seen) {
                pp = &e->next;
                continue;
            }
            *pp = e->next;
            s->count--;
            entry_free(s, e);
            s->dirty = true;
        }
    }
    s->listing = false;
}

static bool sink_synced(void *ud)
{
    const lcstore *s = ud;
    return s->synced;
}

static void sink_set_synced(void *ud)
{
    lcstore *s = ud;
    s->synced  = true;
    /* Compile even when there are no resources, because readiness waits for
     * a compile. */
    s->dirty = true;
}

/* -------------------------------------------------------------- compile -- */

static const config *agent_cfg(lcstore *s)
{
    if (!s->agent_cfg_store || !cpstore_ready(s->agent_cfg_store))
        return nullptr;
    uint32_t g = cpstore_generation(s->agent_cfg_store);
    if (s->agent_parsed_gen == g)
        return s->agent_parse_failed ? nullptr : s->agent_parsed;

    config_free(s->agent_parsed);
    s->agent_parsed       = nullptr;
    s->agent_parsed_gen   = g;
    s->agent_parse_failed = true;

    size_t      len  = 0;
    const char *text = cpstore_text(s->agent_cfg_store, &len);
    if (!len)
        return nullptr;
    char err[256];
    s->agent_parsed = config_parse(text, len, err, sizeof(err));
    if (!s->agent_parsed) {
        log_debug("logconfigs: the agents' ConfigMap does not parse here (%s); "
                  "sink names go unchecked", err);
        return nullptr;
    }
    s->agent_parse_failed = false;
    return s->agent_parsed;
}

/* Writes the edit section in the order the rules apply. Every matching rule
 * applies and the last one wins, so the cluster tier comes first, then
 * namespaces, then applications. `list` is sorted by band, lowest first. */
static int put_edits(buf *out, lc_entry *const *list, uint32_t n)
{
    int  rc  = 0;
    bool any = false;
    for (uint32_t end = n; end > 0 && rc == 0;) {
        uint32_t start = end - 1;
        while (start > 0 && list[start - 1]->band == list[end - 1]->band)
            start--;
        for (uint32_t i = start; i < end && rc == 0; i++) {
            const lc_entry *e = list[i];
            if (!e->accepted || !e->frag_edit)
                continue;
            if (!any) {
                rc |= buf_puts(out, "edit:\n");
                any = true;
            }
            rc |= buf_puts(out, e->frag_edit);
        }
        end = start;
    }
    return rc;
}

/* Rejects resources whose edit rules would not fit a record under the
 * agents' ConfigMap limits: too many fields, or a value that is too long. An
 * agent would silently leave such rules out (config.c). Works in rounds,
 * because the parser reports only a few resources at a time. Returns how
 * many resources were rejected, or -1 when out of memory. */
static int edits_crowded(const config *acfg, lc_entry *const *list, uint32_t n)
{
    static const char head[] = "version: 1\n";
    int               left   = 0;
    for (;;) {
        buf doc = BUF_INIT;
        int rc  = buf_puts(&doc, head);
        rc |= put_edits(&doc, list, n);
        if (rc != 0) {
            buf_free(&doc);
            return -1;
        }
        /* No edit rules, so there is nothing to check. */
        if (doc.len == sizeof(head) - 1) {
            buf_free(&doc);
            return left;
        }
        char              err[256] = { 0 };
        config_logconfig *d        = config_logconfig_parse(acfg, doc.p, doc.len, err, sizeof(err));
        buf_free(&doc);
        if (!d) {
            /* Each resource's rules were parsed on their own, and the
             * document limits keep them in bounds. If they still fail
             * together, the final parse in compile() reports the error. */
            log_debug("logconfigs: the edit rules do not parse against the agents' ConfigMap "
                      "(%s)",
                      err);
            return left;
        }
        const char *origin[16], *sink[16];
        uint32_t    lo      = config_logconfig_left_out(d, origin, sink, 16);
        uint32_t    demoted = 0;
        for (uint32_t k = 0; k < lo && k < 16; k++) {
            if (sink[k] || !origin[k])
                continue;
            for (uint32_t i = 0; i < n; i++) {
                lc_entry *e = list[i];
                if (!e->accepted || strcmp(e->origin, origin[k]) != 0)
                    continue;
                entry_demote(e, "EditDoesNotFit",
                             "its edit rules would give a record more fields than the agents' "
                             "parse.json.max_fields leaves room for, or set a value longer "
                             "than parse.json.max_field_bytes");
                demoted++;
                break;
            }
        }
        config_logconfig_free(d);
        if (!demoted)
            return left;
        left += (int)demoted;
    }
}

/* How much of the document the accepted resources use. */
typedef struct {
    uint32_t routes, collect, mline, text, edit;
    size_t   bytes;
} lc_taken;

/* Applies the document limits to whole resources, by tier: the cluster tier
 * first, then namespace defaults, then applications, in sorted order within
 * each tier. A resource that does not fit is left out, with the reason in its
 * status. A later resource that fits is still included. */
static void draw_ceilings(lc_entry *const *list, uint32_t n, lc_taken *t)
{
    *t = (lc_taken){ 0 };
    for (uint32_t end = n; end > 0;) {
        /* The list is sorted by band, lowest first. Walking the bands from
         * the end gives the cluster tier first. Within a band, walking
         * forward keeps the sorted order. */
        uint32_t start = end - 1;
        while (start > 0 && list[start - 1]->band == list[end - 1]->band)
            start--;
        for (uint32_t i = start; i < end; i++) {
            lc_entry *e = list[i];
            if (!e->accepted)
                continue;
            size_t fb = (e->frag_routes ? strlen(e->frag_routes) : 0) +
                        (e->frag_collect ? strlen(e->frag_collect) : 0) +
                        (e->frag_multiline ? strlen(e->frag_multiline) : 0) +
                        (e->frag_text ? strlen(e->frag_text) : 0) +
                        (e->frag_edit ? strlen(e->frag_edit) : 0);
            if (t->routes + e->n_routes > LC_MAX_ROUTES ||
                t->collect + e->n_collect > LC_MAX_SECTION ||
                t->mline + e->n_multiline > LC_MAX_SECTION ||
                t->text + e->n_text > LC_MAX_SECTION || t->edit + e->n_edit > LC_MAX_SECTION ||
                t->bytes + fb > LC_DOC_MAX_BYTES) {
                entry_demote(e, "Overflow", "the compiled document is at its ceiling; this "
                                            "resource is not in force");
                continue;
            }
            t->routes += e->n_routes;
            t->collect += e->n_collect;
            t->mline += e->n_multiline;
            t->text += e->n_text;
            t->edit += e->n_edit;
            t->bytes += fb;
        }
        end = start;
    }
}

static int entry_cmp(const void *pa, const void *pb)
{
    const lc_entry *a = *(lc_entry *const *)pa;
    const lc_entry *b = *(lc_entry *const *)pb;
    if (a->band != b->band)
        return a->band < b->band ? -1 : 1;
    int c = strcmp(a->ns, b->ns);
    if (c)
        return c;
    c = strcmp(a->name, b->name);
    if (c)
        return c;
    /* Compare the uid last so that the order is total. After a delete and
     * recreate, two entries can briefly have the same namespace and name, and
     * the output must be identical on every replica. */
    return strcmp(a->uid, b->uid);
}

static void compile(lcstore *s)
{
    lc_entry *list[LC_MAX_CRS] = { nullptr };
    uint32_t  n = 0;
    for (uint32_t i = 0; i < LC_BUCKETS; i++)
        for (lc_entry *e = s->buckets[i]; e; e = e->next)
            if (n < LC_MAX_CRS)
                list[n++] = e;
    qsort(list, n, sizeof(*list), entry_cmp);

    /* Reset the rejections made by the last compile. Rejections made while
     * parsing stay. */
    for (uint32_t i = 0; i < n; i++) {
        lc_entry *e = list[i];
        if (!e->accepted && (strcmp(e->reason, "DuplicateDefault") == 0 ||
                             strcmp(e->reason, "UnknownSink") == 0 ||
                             strcmp(e->reason, "EditDoesNotFit") == 0 ||
                             strcmp(e->reason, "Overflow") == 0)) {
            e->accepted = true;
            str_copy(e->reason, sizeof(e->reason), "Accepted");
            e->message[0] = '\0';
        }
    }

    /* Allow one resource without a selector per namespace. Because the list
     * is sorted, every replica picks the same one. */
    const char *dflt_ns = nullptr;
    unsigned    dflt_band = 0;
    for (uint32_t i = 0; i < n; i++) {
        lc_entry *e = list[i];
        if (!e->accepted || e->has_selector)
            continue;
        if (dflt_ns && e->band == dflt_band && strcmp(e->ns, dflt_ns) == 0) {
            entry_demote(e, "DuplicateDefault",
                         "another selector-less LogConfig already covers this scope");
            continue;
        }
        dflt_ns   = e->ns;
        dflt_band = e->band;
    }

    /* Check sink names. An agent would skip a resource that names a sink it
     * does not have. Rejecting the resource here puts the reason in its
     * status. */
    const config *acfg = agent_cfg(s);
    for (uint32_t i = 0; acfg && i < n; i++) {
        lc_entry *e = list[i];
        for (uint32_t k = 0; e->accepted && k < e->n_sinks; k++)
            if (config_sink_index(acfg, e->sinks[k]) < 0)
                entry_demote(e, "UnknownSink", "no agent has a sink named \"%s\"", e->sinks[k]);
    }
    /* Apply the document limits, then check that the edit rules within those
     * limits fit in a record. A resource rejected for record room frees
     * space under the document limits, so the limits are applied again. Each
     * round rejects at least one more resource for good, so the loop ends. */
    lc_taken t;
    for (;;) {
        draw_ceilings(list, n, &t);
        int left = acfg ? edits_crowded(acfg, list, n) : 0;
        if (left < 0) {
            log_error("logconfigs: out of memory compiling the document; keeping the previous "
                      "one");
            return;
        }
        if (left == 0)
            break;
        for (uint32_t i = 0; i < n; i++) {
            lc_entry *e = list[i];
            if (!e->accepted && strcmp(e->reason, "Overflow") == 0) {
                e->accepted = true;
                str_copy(e->reason, sizeof(e->reason), "Accepted");
                e->message[0] = '\0';
            }
        }
    }

    /* Write the document. A section is written only if it has entries. */
    buf out = BUF_INIT;
    int rc  = 0;
    if (t.routes + t.collect + t.mline + t.text + t.edit > 0) {
        rc |= buf_puts(&out, "version: 1\n");
        const struct {
            const char *key;
            size_t      off; /* offset of the fragment pointer in lc_entry */
        } sections[4] = {
            { "routes", offsetof(lc_entry, frag_routes) },
            { "collect", offsetof(lc_entry, frag_collect) },
            { "multiline", offsetof(lc_entry, frag_multiline) },
            { "text", offsetof(lc_entry, frag_text) },
        };
        for (int sec = 0; sec < 4 && rc == 0; sec++) {
            bool any = false;
            for (uint32_t i = 0; i < n && rc == 0; i++) {
                lc_entry *e = list[i];
                if (!e->accepted)
                    continue;
                const char *frag =
                    *(char *const *)(const void *)((const char *)e + sections[sec].off);
                if (!frag)
                    continue;
                if (!any) {
                    rc |= buf_printf(&out, "%s:\n", sections[sec].key);
                    any = true;
                }
                rc |= buf_puts(&out, frag);
            }
        }
        rc |= put_edits(&out, list, n);
    }
    if (rc != 0) {
        log_error("logconfigs: out of memory compiling the document; keeping the previous one");
        buf_free(&out);
        return;
    }

    /* Parse the document with the agents' parser first (see lcstore.h). */
    char              err[256] = { 0 };
    config_logconfig *parsed = config_logconfig_parse(nullptr, out.p ? out.p : "", out.len, err,
                                                      sizeof(err));
    if (!parsed) {
        log_error("logconfigs: the compiled document does not parse (%s); "
                  "keeping the previous one",
                  err);
        buf_free(&out);
        /* This still counts as a compile. The previous document stays
         * active, and readiness must not wait for a compiler bug to be
         * fixed. */
        s->compiled_once = true;
        return;
    }

    /* The verdicts are final now. Count them and mark the statuses that need
     * writing. */
    uint32_t rejected = 0;
    for (uint32_t i = 0; i < n; i++) {
        lc_entry *e = list[i];
        if (!e->accepted)
            rejected++;
        e->st_dirty = !status_current(e);
    }
    metric_set(s->m_objects, n);
    metric_set(s->m_rejected, rejected);

    /* Add a NUL terminator. If memory runs out here, the previous document
     * stays. */
    bool terminated = buf_reserve(&out, 1) == 0;
    if (terminated)
        out.p[out.len] = '\0';

    bool changed = terminated &&
                   (out.len != s->text.len ||
                    (out.len && memcmp(out.p, s->text.p, out.len) != 0));
    if (changed) {
        buf_free(&s->text);
        s->text = out;
        config_logconfig_free(s->parsed);
        s->parsed = parsed;
        s->generation++;
        metric_set(s->m_generation, s->generation);
        log_info("logconfigs: %u resource(s) compiled to %zu byte(s), %u rejected", n,
                 s->text.len, rejected);
    } else {
        buf_free(&out);
        config_logconfig_free(parsed);
    }
    s->compiled_once = true;

    if (changed && s->observer)
        s->observer(s->observer_ud);
}

/* -------------------------------------------------------- status writer -- */

static bool read_token_file(lcstore *s)
{
    if (!s->token_file || !*s->token_file) {
        s->token[0] = '\0';
        return true;
    }
    return token_file_read(s->token_file, s->token, sizeof(s->token));
}

static void patch_done(void *ud, const http_response *r)
{
    lcstore *s = ud;
    s->writing = false;
    s->next_write_ms = now_mono_ms() + LC_WRITE_SPACING_MS;

    lc_entry *e = s->inflight;
    s->inflight = nullptr;
    if (!e)
        return; /* deleted while the patch was in flight */

    if (r->ok && (r->status == 200 || r->status == 201)) {
        metric_inc(s->m_status_writes);
        if (s->status_failing)
            log_info("logconfigs: status writes are taken again, after %u that failed",
                     s->status_failing);
        s->status_failing = 0;
        e->st_attempts = 0;
        /* Store the written status now instead of waiting for the watch
         * event, so that the next compile does not queue the same write.
         * Store the values the patch carried, because the entry may have
         * changed in the meantime and still need a write. */
        e->st_gen = s->inflight_gen;
        str_copy(e->st_accepted, sizeof(e->st_accepted), s->inflight_accepted);
        str_copy(e->st_reason, sizeof(e->st_reason), s->inflight_reason);
        str_copy(e->st_message, sizeof(e->st_message), s->inflight_message);
        str_copy(e->st_tier, sizeof(e->st_tier), s->inflight_tier);
        e->st_dirty = !status_current(e);
        return;
    }
    if (r->ok && r->status == 404) {
        /* The resource was deleted after the verdict and before the write.
         * There is nothing to write. */
        e->st_dirty = false;
        return;
    }

    metric_inc(s->m_status_errors);
    uint64_t backoff = (uint64_t)LC_WRITE_BACKOFF_MS << (e->st_attempts > 3 ? 3 : e->st_attempts);
    if (backoff > LC_WRITE_BACKOFF_MAX)
        backoff = LC_WRITE_BACKOFF_MAX;
    e->st_attempts++;
    e->st_retry_ms = now_mono_ms() + jitter_ms(backoff);
    /* Teams see their verdicts only in the status, so a failing writer is
     * logged, not only counted. */
    s->status_failing++;
    log_level level =
        s->status_failing == 1 || s->status_failing % LC_COMPLAIN_EVERY == 0 ? LOG_WARN : LOG_DEBUG;
    if (r->ok && (r->status == 401 || r->status == 403))
        log_msg(level,
                "logconfigs: cannot write the status of %s: HTTP %d -- the service account needs "
                "patch on logconfigs/status; the teams do not see their verdicts (%u failed)",
                e->origin, r->status, s->status_failing);
    else if (r->ok)
        log_msg(level, "logconfigs: cannot write the status of %s: HTTP %d (%u failed)", e->origin,
                r->status, s->status_failing);
    else
        log_msg(level, "logconfigs: cannot write the status of %s: %s (%u failed)", e->origin,
                r->error ? r->error : "no reply", s->status_failing);
}

static void start_patch(lcstore *s, lc_entry *e)
{
    if (!read_token_file(s)) {
        e->st_retry_ms = now_mono_ms() + LC_WRITE_BACKOFF_MS;
        return;
    }

    buf_reset(&s->patch);
    int rc = buf_printf(&s->patch,
                        "{\"status\":{\"observedGeneration\":%lld,\"tier\":\"%s\","
                        "\"accepted\":\"%s\",\"reason\":\"",
                        (long long)e->gen, e->tier ? e->tier : "",
                        e->accepted ? "True" : "False");
    rc |= buf_append_json_escaped(&s->patch, e->reason, strlen(e->reason));
    rc |= buf_puts(&s->patch, "\",\"message\":\"");
    rc |= buf_append_json_escaped(&s->patch, e->message, strlen(e->message));
    rc |= buf_printf(&s->patch,
                     "\",\"conditions\":[{\"type\":\"Accepted\",\"status\":\"%s\",\"reason\":\"",
                     e->accepted ? "True" : "False");
    rc |= buf_append_json_escaped(&s->patch, e->reason, strlen(e->reason));
    rc |= buf_puts(&s->patch, "\",\"message\":\"");
    rc |= buf_append_json_escaped(&s->patch, e->message, strlen(e->message));
    rc |= buf_printf(&s->patch, "\",\"observedGeneration\":%lld}]}}", (long long)e->gen);
    if (rc != 0)
        return;

    snprintf(s->patch_path, sizeof(s->patch_path),
             "/apis/logagent.dev/v1alpha1/namespaces/%s/logconfigs/%s/status", e->ns, e->name);

    http_header hdrs[3];
    size_t      nh = 0;
    hdrs[nh++]     = (http_header){ "Accept", "application/json" };
    if (s->token[0]) {
        snprintf(s->auth, sizeof(s->auth), "Bearer %s", s->token);
        hdrs[nh++] = (http_header){ "Authorization", s->auth };
    }
    hdrs[nh++] = (http_header){ "Content-Type", "application/merge-patch+json" };

    s->writing      = true;
    s->inflight     = e;
    s->inflight_gen = e->gen;
    str_copy(s->inflight_accepted, sizeof(s->inflight_accepted), e->accepted ? "True" : "False");
    str_copy(s->inflight_reason, sizeof(s->inflight_reason), e->reason);
    str_copy(s->inflight_message, sizeof(s->inflight_message), e->message);
    str_copy(s->inflight_tier, sizeof(s->inflight_tier), e->tier ? e->tier : "");
    if (!http_request(s->http, "PATCH", s->patch_path, hdrs, nh, s->patch.p, s->patch.len,
                      patch_done, s)) {
        s->writing     = false;
        s->inflight    = nullptr;
        e->st_retry_ms = now_mono_ms() + LC_WRITE_BACKOFF_MS;
    }
}

/* ----------------------------------------------------------------- tick -- */

uint64_t lcstore_tick(lcstore *s, uint64_t now_ms)
{
    if (s->http)
        http_tick(s->http, now_ms);

    /* The valid sink names come from the agents' ConfigMap, so recompile
     * when it changes. */
    if (s->agent_cfg_store && cpstore_ready(s->agent_cfg_store)) {
        uint32_t g = cpstore_generation(s->agent_cfg_store);
        if (g != s->agent_seen_gen) {
            s->agent_seen_gen = g;
            s->dirty          = true;
        }
    }

    /* The first compile waits until the first read of the agents' ConfigMap
     * finishes. Otherwise a resource that names a missing sink would be
     * written as Accepted and then rejected. */
    bool evidence = !s->agent_cfg_store || cpstore_answered(s->agent_cfg_store);
    if (s->dirty && s->synced && !s->listing && evidence) {
        if (!s->compile_at_ms)
            s->compile_at_ms = now_ms + LC_COMPILE_DEBOUNCE_MS;
        if (now_ms >= s->compile_at_ms) {
            s->dirty         = false;
            s->compile_at_ms = 0;
            compile(s);
        }
    }

    if (s->http && s->status_updates && s->compiled_once && !s->writing &&
        now_ms >= s->next_write_ms) {
        /* Start at most one patch per tick. `writing` alone does not ensure
         * this, because a request that fails at once completes inside
         * start_patch and clears `writing`. */
        bool started = false;
        for (uint32_t i = 0; i < LC_BUCKETS && !started; i++)
            for (lc_entry *e = s->buckets[i]; e; e = e->next)
                if (e->st_dirty && now_ms >= e->st_retry_ms) {
                    start_patch(s, e);
                    started = true;
                    break;
                }
    }

    if (s->writing || (s->dirty && s->synced && !s->listing))
        return 100;
    return 1000;
}

/* ------------------------------------------------------------ accessors -- */

const k8s_object_sink *lcstore_sink(lcstore *s)
{
    return &s->sink;
}

bool lcstore_ready(const lcstore *s)
{
    return s->synced && s->compiled_once;
}

bool lcstore_pending(const lcstore *s)
{
    return s->dirty || s->listing;
}

const char *lcstore_text(const lcstore *s, size_t *len)
{
    if (len)
        *len = s->text.len;
    return s->text.p ? s->text.p : "";
}

uint32_t lcstore_generation(const lcstore *s)
{
    return s->generation;
}

void lcstore_set_observer(lcstore *s, void (*fn)(void *ud), void *ud)
{
    s->observer    = fn;
    s->observer_ud = ud;
}

const route_table *lcstore_routes(const lcstore *s)
{
    return config_logconfig_routes(s->parsed);
}

void lcstore_walk(const lcstore *s, void (*fn)(void *ud, const lcstore_item *it), void *ud)
{
    /* Sort the resources in the order they apply. */
    lc_entry *list[LC_MAX_CRS] = { nullptr };
    uint32_t  n = 0;
    for (uint32_t i = 0; i < LC_BUCKETS; i++)
        for (lc_entry *e = s->buckets[i]; e; e = e->next)
            if (n < LC_MAX_CRS)
                list[n++] = e;
    qsort(list, n, sizeof(*list), entry_cmp);

    for (uint32_t i = 0; i < n; i++) {
        const lc_entry *e  = list[i];
        lcstore_item    it = {
               .ns       = e->ns,
               .name     = e->name,
               .tier     = e->tier ? e->tier : "",
               .accepted = e->accepted,
               .reason   = e->reason,
               .message  = e->message,
               .rules    = e->n_routes + e->n_collect + e->n_multiline + e->n_text + e->n_edit,
        };
        fn(ud, &it);
    }
}

uint32_t lcstore_count(const lcstore *s)
{
    return s->count;
}

uint32_t lcstore_rejected(const lcstore *s)
{
    uint32_t rejected = 0;
    for (uint32_t i = 0; i < LC_BUCKETS; i++)
        for (const lc_entry *e = s->buckets[i]; e; e = e->next)
            if (!e->accepted)
                rejected++;
    return rejected;
}

/* ------------------------------------------------------------- lifetime -- */

lcstore *lcstore_new(evloop *l, const lcstore_config *cfg)
{
    if (!cfg->cp_namespace || !*cfg->cp_namespace) {
        log_error("the LogConfig store needs its own namespace to know which resources are "
                  "cluster defaults; set $POD_NAMESPACE from the Downward API");
        return nullptr;
    }

    lcstore *s = calloc(1, sizeof(*s));
    if (!s)
        return nullptr;

    s->loop            = l;
    s->status_updates  = cfg->status_updates;
    s->agent_cfg_store = cfg->agent_config;
    s->insecure        = cfg->insecure;
    s->plaintext       = cfg->plaintext;
    s->text            = (buf)BUF_INIT;
    s->patch           = (buf)BUF_INIT;
    str_copy(s->cp_ns, sizeof(s->cp_ns), cfg->cp_namespace);

    s->sink = (k8s_object_sink){
        .mark_unseen = sink_mark_unseen,
        .put         = sink_put,
        .remove      = sink_remove,
        .sweep       = sink_sweep,
        .synced      = sink_synced,
        .set_synced  = sink_set_synced,
        .ud          = s,
    };

    /* Start with an empty parsed document, so that lcstore_routes never
     * returns nullptr. */
    char err[128];
    s->parsed = config_logconfig_parse(nullptr, "", 0, err, sizeof(err));
    if (!s->parsed)
        goto fail;

    s->m_objects = metrics_series(
        metrics_define("logagent_cp_logconfigs", METRIC_GAUGE,
                       "LogConfig resources in the cluster.", nullptr), nullptr);
    s->m_rejected = metrics_series(
        metrics_define("logagent_cp_logconfigs_rejected", METRIC_GAUGE,
                       "LogConfig resources not applied, with the reason in their status.",
                       nullptr), nullptr);
    s->m_generation = metrics_series(
        metrics_define("logagent_cp_logconfig_generation", METRIC_GAUGE,
                       "Increments each time the compiled LogConfig document changes.", nullptr),
        nullptr);
    s->m_status_writes = metrics_series(
        metrics_define("logagent_cp_logconfig_status_writes_total", METRIC_COUNTER,
                       "LogConfig status writes that succeeded.", nullptr), nullptr);
    s->m_status_errors = metrics_series(
        metrics_define("logagent_cp_logconfig_status_errors_total", METRIC_COUNTER,
                       "LogConfig status writes the apiserver refused.", nullptr), nullptr);

    if (!l || !cfg->status_updates)
        return s; /* store and compiler only, without a status writer */

    const char *host = LC_DEFAULT_HOST;
    uint16_t    port = LC_DEFAULT_PORT;
    char        hostbuf[256];
    if (cfg->endpoint && *cfg->endpoint) {
        const char *colon = strrchr(cfg->endpoint, ':');
        if (colon && colon[1]) {
            size_t hn = (size_t)(colon - cfg->endpoint);
            if (hn >= sizeof(hostbuf))
                hn = sizeof(hostbuf) - 1;
            memcpy(hostbuf, cfg->endpoint, hn);
            hostbuf[hn] = '\0';
            host        = hostbuf;
            if (!parse_port(colon + 1, &port))
                log_warn("\"%s\" is not host:port with a port in 1-65535; using port %u",
                         cfg->endpoint, (unsigned)port);
        } else {
            host = cfg->endpoint;
        }
    } else {
        const char *env_host = getenv("KUBERNETES_SERVICE_HOST");
        const char *env_port = getenv("KUBERNETES_SERVICE_PORT");
        if (env_host && *env_host)
            host = env_host;
        if (env_port && *env_port)
            if (!parse_port(env_port, &port))
                log_warn("KUBERNETES_SERVICE_PORT \"%s\" is not a port; using %u", env_port,
                         (unsigned)port);
    }
    str_copy(s->host, sizeof(s->host), host);
    s->port = port;

    if (!s->plaintext) {
        const char *ca = cfg->ca_file ? cfg->ca_file : LC_CA_FILE;
        if (!(s->ca_file = strdup(ca)))
            goto fail;
    }
    const char *tok = cfg->token_file ? cfg->token_file : LC_TOKEN;
    if (*tok && !(s->token_file = strdup(tok)))
        goto fail;

    http_config hcfg = {
        .host               = s->host,
        .port               = s->port,
        .tls                = !s->plaintext,
        .ca_file            = s->ca_file,
        .insecure           = s->insecure,
        .connect_timeout_ms = 10000,
        .request_timeout_ms = LC_WRITE_TIMEOUT_MS,
        .max_response_bytes = 2u * 1024u * 1024u,
    };
    if (!(s->http = http_new(l, &hcfg)))
        goto fail;

    return s;

fail:
    lcstore_free(s);
    return nullptr;
}

void lcstore_free(lcstore *s)
{
    if (!s)
        return;
    for (uint32_t i = 0; i < LC_BUCKETS; i++) {
        lc_entry *e = s->buckets[i];
        while (e) {
            lc_entry *next = e->next;
            arena_free(&e->a);
            free(e);
            e = next;
        }
    }
    config_logconfig_free(s->parsed);
    config_free(s->agent_parsed);
    http_free(s->http);
    free(s->ca_file);
    free(s->token_file);
    buf_free(&s->text);
    buf_free(&s->patch);
    free(s);
}
