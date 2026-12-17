#include "config.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "eswire.h"
#include "grpc.h"
#include "http.h"
#include "yaml.h"

/* The largest config file the agent reads. Real ones are far smaller. */
static constexpr unsigned CONFIG_MAX_FILE = 1u << 20;

/* Limits for input.inflight_per_file: the range that a config file may set,
 * and the minimum used when the file does not set it. */
static constexpr uint32_t INFLIGHT_PER_FILE_MIN         = 8;
static constexpr uint32_t INFLIGHT_PER_FILE_MAX         = 65536;
static constexpr uint32_t INFLIGHT_PER_FILE_MIN_DEFAULT = 1024;

/* --------------------------------------------------------------- binder -- */

typedef struct {
    config *c;
    char   *err;
    size_t  errcap;
    bool    failed;
    /* Set for a LogConfig document. Unknown sink names are skipped here,
     * because leave_out() checks them. */
    bool    sinks_unknown;
    /* Set if a rule reads a namespace label, which needs the namespaces
     * watched. asks_namespaces_line is the line of the first such rule. */
    bool    asks_namespaces;
    int     asks_namespaces_line;
} binder;

LA_PRINTF(3, 4) static void berr(binder *b, int line, const char *fmt, ...);

static void berr(binder *b, int line, const char *fmt, ...)
{
    if (b->failed)
        return;
    b->failed = true;
    if (!b->errcap)
        return;

    char msg[CONFIG_ERROR_MAX];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    if (line > 0)
        snprintf(b->err, b->errcap, "line %d: %s", line, msg);
    else
        snprintf(b->err, b->errcap, "%s", msg);
}

static bool want_kind(binder *b, const yaml_node *n, yaml_kind kind, const char *path)
{
    if (n->kind == kind)
        return true;
    berr(b, n->line, "%s must be %s, not %s", path, yaml_kind_name(kind), yaml_kind_name(n->kind));
    return false;
}

/* Each bind_* function below leaves the current (default) value unchanged
 * when the key is missing, so a config file only needs the settings it
 * changes. */

static bool bind_string(binder *b, yaml_node *map, const char *key, const char *path,
                        const char **out)
{
    yaml_node *n = yaml_map_get(map, key);
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_SCALAR, path))
        return false;
    if (n->u.scalar.len == 0) {
        berr(b, n->line, "%s must not be empty", path);
        return false;
    }
    *out = n->u.scalar.s;
    return true;
}

/* Like bind_string(), but accepts "" as a value. For example, an empty
 * sink_annotation turns the feature off. */
static bool bind_string_allow_empty(binder *b, yaml_node *map, const char *key, const char *path,
                                    const char **out)
{
    yaml_node *n = yaml_map_get(map, key);
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_SCALAR, path))
        return false;
    *out = n->u.scalar.s;
    return true;
}

static bool bind_bool(binder *b, yaml_node *map, const char *key, const char *path, bool *out)
{
    yaml_node *n = yaml_map_get(map, key);
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_SCALAR, path))
        return false;
    if (!yaml_as_bool(n, out)) {
        berr(b, n->line, "%s must be true or false, not \"%s\"", path, n->u.scalar.s);
        return false;
    }
    return true;
}

static bool bind_u64(binder *b, yaml_node *map, const char *key, const char *path, uint64_t min,
                     uint64_t max, uint64_t *out)
{
    yaml_node *n = yaml_map_get(map, key);
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_SCALAR, path))
        return false;

    uint64_t v;
    if (!yaml_as_u64(n, &v)) {
        berr(b, n->line, "%s must be a whole number, not \"%s\"", path, n->u.scalar.s);
        return false;
    }
    if (v < min || v > max) {
        berr(b, n->line, "%s must be between %llu and %llu, not %llu", path,
             (unsigned long long)min, (unsigned long long)max, (unsigned long long)v);
        return false;
    }
    *out = v;
    return true;
}

static bool bind_u32(binder *b, yaml_node *map, const char *key, const char *path, uint64_t min,
                     uint64_t max, uint32_t *out)
{
    uint64_t v = *out;
    if (!bind_u64(b, map, key, path, min, max, &v))
        return false;
    *out = (uint32_t)v;
    return true;
}

static bool bind_size(binder *b, yaml_node *map, const char *key, const char *path, uint64_t min,
                      uint64_t max, size_t *out)
{
    yaml_node *n = yaml_map_get(map, key);
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_SCALAR, path))
        return false;

    uint64_t v;
    if (!yaml_as_size(n, &v)) {
        berr(b, n->line, "%s must be a size such as \"64KB\", not \"%s\"", path, n->u.scalar.s);
        return false;
    }
    if (v < min || v > max) {
        berr(b, n->line, "%s must be between %llu and %llu bytes, not %llu", path,
             (unsigned long long)min, (unsigned long long)max, (unsigned long long)v);
        return false;
    }
    *out = (size_t)v;
    return true;
}

static bool bind_duration(binder *b, yaml_node *map, const char *key, const char *path,
                          uint64_t min, uint64_t max, uint64_t *out)
{
    yaml_node *n = yaml_map_get(map, key);
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_SCALAR, path))
        return false;

    uint64_t v;
    if (!yaml_as_duration(n, &v)) {
        berr(b, n->line, "%s must be a duration such as \"5s\", not \"%s\"", path,
             n->u.scalar.s);
        return false;
    }
    if (v < min || v > max) {
        berr(b, n->line, "%s must be between %llums and %llums, not %llums", path,
             (unsigned long long)min, (unsigned long long)max, (unsigned long long)v);
        return false;
    }
    *out = v;
    return true;
}

/* Binds a list of non-empty strings, such as the JSON key lists. */
static bool bind_string_list(binder *b, yaml_node *map, const char *key, const char *path,
                             const char **out, uint32_t *out_count, uint32_t cap)
{
    yaml_node *n = yaml_map_get(map, key);
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_SEQ, path))
        return false;
    if (n->u.seq.count > cap) {
        berr(b, n->line, "%s takes at most %u entries", path, cap);
        return false;
    }

    *out_count = 0;
    for (uint32_t i = 0; i < n->u.seq.count; i++) {
        yaml_node *item = n->u.seq.items[i];
        if (item->kind != YAML_SCALAR || item->u.scalar.len == 0) {
            berr(b, item->line, "%s entries must be non-empty values", path);
            return false;
        }
        out[(*out_count)++] = item->u.scalar.s;
    }
    return true;
}

/* Binds a map of any names to values, such as request headers or resource
 * attributes. Each value is still read with yaml_map_get(), because that
 * marks the pair used. find_unused() rejects the file if any pair is left
 * unused. */
static bool bind_kv_map(binder *b, yaml_node *map, const char *key, const char *path,
                        sink_kv *out, uint32_t *out_count, uint32_t cap)
{
    yaml_node *n = yaml_map_get(map, key);
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, path))
        return false;
    if (n->u.map.count > cap) {
        berr(b, n->line, "%s takes at most %u entries", path, cap);
        return false;
    }

    *out_count = 0;
    for (const yaml_pair *e = n->u.map.first; e; e = e->next) {
        if (!e->key[0]) {
            berr(b, e->line, "%s has an entry with no name", path);
            return false;
        }
        yaml_node *v = yaml_map_get(n, e->key);
        if (!v || v->kind != YAML_SCALAR) {
            berr(b, e->line, "%s.%s must be a value", path, e->key);
            return false;
        }
        out[*out_count].name  = e->key;
        out[*out_count].value = v->u.scalar.s;
        (*out_count)++;
    }
    return true;
}

/* Returns why a header name is invalid, or nullptr if it is valid.
 * header_value_fault() does the same for a value. An RFC 9110 name or value
 * cannot contain CR or LF, which would split the request. http.c checks
 * again, but checking here lets `logagent -t` report the error before
 * anything is deployed. */
static const char *header_name_fault(const char *name)
{
    if (!name || !*name)
        return "a header needs a name";
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        bool ok = (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                  (*p >= '0' && *p <= '9') || strchr("!#$%&'*+-.^_`|~", *p) != nullptr;
        if (!ok)
            return "a header name holds only letters, digits and !#$%&'*+-.^_`|~";
    }
    return nullptr;
}

static const char *header_value_fault(const char *value)
{
    if (!value)
        return "a header needs a value";
    for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
        if (*p == '\r' || *p == '\n')
            return "a header value cannot carry a carriage return or a newline";
        /* RFC 9110 allows a tab in a field value. Other control bytes may be
         * dropped or changed in transit. */
        if (*p < 0x20 && *p != '\t')
            return "a header value cannot carry a control character";
    }
    return nullptr;
}

/* Returns why a value is invalid for a static label, or nullptr if it is
 * valid. Loki rejects a whole push if a label holds a character that it
 * cannot decode, and it treats U+FFFD as one (see build_labels in
 * sink_loki.c). Loki also drops a label with an empty value. */
static const char *static_value_fault(const char *value)
{
    size_t len = value ? strlen(value) : 0;
    if (len == 0)
        return "needs a value";
    if (len > SINK_STATIC_VALUE_MAX)
        return "is longer than 63 bytes";
    for (size_t i = 0; i < len;) {
        const unsigned char *p  = (const unsigned char *)value + i;
        size_t               sl = utf8_seq_len(p, len - i);
        if (sl == 0)
            return "is not UTF-8";
        if (*p < 0x20 || *p == 0x7f)
            return "carries a control character";
        if (sl == 3 && memcmp(p, "\xEF\xBF\xBD", 3) == 0)
            return "carries U+FFFD, which Loki takes for a byte it could not decode";
        i += sl;
    }
    return nullptr;
}

/* Returns the length of `name="value",` in a Loki label set, including the
 * escapes. */
static size_t static_label_text(const char *name, const char *value)
{
    size_t n = strlen(name) + strlen(value) + 4;
    for (const char *p = value; *p; p++)
        n += *p == '"' || *p == '\\';
    return n;
}

/* The stream labels by name. An unknown name is an error. Otherwise a typo
 * such as "containers" for "container" would merge all of a pod's
 * containers into one stream. */
static const struct {
    const char *name;
    uint32_t    bit;
} known[] = {
    { "namespace", SINK_LABEL_NAMESPACE }, { "pod", SINK_LABEL_POD },
    { "container", SINK_LABEL_CONTAINER }, { "node", SINK_LABEL_NODE },
    { "stream", SINK_LABEL_STREAM },       { "pod_uid", SINK_LABEL_POD_UID },
    { "app", SINK_LABEL_APP },             { "instance", SINK_LABEL_INSTANCE },
    { "component", SINK_LABEL_COMPONENT },
};

uint32_t config_stream_label_names(const sink_config *sc)
{
    if (strcmp(sc->type, "loki") != 0)
        return 0;
    uint32_t n = (uint32_t)__builtin_popcount(sc->labels) + (sc->cluster ? 1 : 0);
    /* Loki counts every name except service_name. Loki adds service_name
     * itself to a stream that has none. */
    for (uint32_t i = 0; i < sc->label_field_count; i++)
        n += strcmp(sc->label_fields[i], "service_name") != 0;
    for (uint32_t i = 0; i < sc->static_label_count; i++)
        n += strcmp(sc->static_labels[i].name, "service_name") != 0;
    return n;
}

uint32_t sink_label_bit_named(const char *name)
{
    for (size_t i = 0; i < _Countof(known); i++) {
        if (strcmp(known[i].name, name) == 0)
            return known[i].bit;
    }
    return 0;
}

static bool bind_labels(binder *b, yaml_node *map, const char *path, uint32_t *out)
{

    yaml_node *n = yaml_map_get(map, "labels");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_SEQ, path))
        return false;

    uint32_t bits = 0;
    for (uint32_t i = 0; i < n->u.seq.count; i++) {
        yaml_node  *item = n->u.seq.items[i];
        const char *name;
        if (!yaml_as_string(item, &name)) {
            berr(b, item->line, "%s entries must be label names", path);
            return false;
        }
        uint32_t bit = 0;
        for (size_t k = 0; k < _Countof(known); k++)
            if (strcmp(name, known[k].name) == 0)
                bit = known[k].bit;
        if (!bit) {
            berr(b, item->line,
                 "%s: \"%s\" is not a label; use namespace, pod, container, node, stream, "
                 "pod_uid, app, instance or component",
                 path, name);
            return false;
        }
        bits |= bit;
    }
    *out = bits;
    return true;
}

/* Binds label_fields, the parsed fields that become stream labels. Names are
 * checked the way Loki checks label names, because Loki rejects a whole push
 * with a malformed one. */
static bool bind_label_fields(binder *b, yaml_node *map, const char *path, sink_config *s)
{
    yaml_node *n = yaml_map_get(map, "label_fields");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_SEQ, path))
        return false;
    if (n->u.seq.count > SINK_MAX_LABEL_FIELDS) {
        berr(b, n->line, "%s takes at most %d field(s)", path, SINK_MAX_LABEL_FIELDS);
        return false;
    }

    for (uint32_t i = 0; i < n->u.seq.count; i++) {
        yaml_node  *item = n->u.seq.items[i];
        const char *name;
        if (!yaml_as_string(item, &name) || !*name) {
            berr(b, item->line, "%s entries must be field names", path);
            return false;
        }
        bool says_something = false;
        for (const char *c = name; *c; c++) {
            bool ok = (*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || *c == '_' ||
                      (c != name && *c >= '0' && *c <= '9');
            says_something |= ok && *c != '_';
            if (!ok) {
                berr(b, item->line,
                     "%s: \"%s\" is not a usable label name; use letters, digits and "
                     "underscores, starting with a letter",
                     path, name);
                return false;
            }
        }
        /* A name of only underscores passes the check above, but it is not
         * a valid name. Loki rejects every push that has one as a label. */
        if (!says_something) {
            berr(b, item->line,
                 "%s: \"%s\" is not a usable label name; it needs a letter or a digit", path,
                 name);
            return false;
        }
        /* Loki rejects a repeated label name. This loop catches repeats
         * within this list. bind_sinks() catches clashes with the sink's
         * other labels. */
        for (uint32_t k = 0; k < s->label_field_count; k++) {
            if (strcmp(s->label_fields[k], name) == 0) {
                berr(b, item->line, "%s: \"%s\" is listed twice", path, name);
                return false;
            }
        }
        s->label_fields[s->label_field_count++] = name;
    }
    return true;
}

/* Finds the first key, in file order, that the binder never looked up, and
 * sets *key and *line. It searches into the values of used keys, so the error
 * names the misspelled key itself, not its parent. */
static bool find_unused(const yaml_node *n, const char **key, int *line)
{
    if (!n)
        return false;
    if (n->kind == YAML_SEQ) {
        for (uint32_t i = 0; i < n->u.seq.count; i++)
            if (find_unused(n->u.seq.items[i], key, line))
                return true;
        return false;
    }
    if (n->kind != YAML_MAP)
        return false;

    for (const yaml_pair *e = n->u.map.first; e; e = e->next) {
        if (!e->used) {
            *key  = e->key;
            *line = e->line;
            return true;
        }
        if (find_unused(e->value, key, line))
            return true;
    }
    return false;
}

/* ------------------------------------------------------------ match rule -- */

/* Binds a key condition. "key" tests that the key exists, "key=glob" tests
 * its value, and "key!=glob" negates the value test, so that "all but these"
 * needs only one rule. */
static bool bind_condition(binder *b, yaml_node *map, const char *key, const char *path,
                           kv_condition *out)
{
    yaml_node *n = yaml_map_get(map, key);
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_SCALAR, path))
        return false;

    const char *s   = n->u.scalar.s;
    const char *eq  = strchr(s, '=');
    const char *end = eq;
    out->negated    = false;

    if (eq && eq != s && eq[-1] == '!') {
        out->negated = true;
        end          = eq - 1;
    }

    if (!eq) {
        if (!*s) {
            berr(b, n->line, "%s must not be empty", path);
            return false;
        }
        out->key   = s;
        out->value = nullptr;
        return true;
    }
    if (end == s) {
        berr(b, n->line, "%s has an empty name before '%s'", path, out->negated ? "!=" : "=");
        return false;
    }
    char *k = arena_strndup(&b->c->arena, s, (size_t)(end - s));
    if (!k) {
        berr(b, n->line, "out of memory");
        return false;
    }
    out->key   = k;
    out->value = eq + 1;
    return true;
}

/* Binds the fields of a match block. They are under a "match:" key, or
 * directly in a filter list entry, which reads better without the extra
 * nesting. */
static bool bind_match_fields(binder *b, yaml_node *n, const char *path, match_rule *out)
{
    char sub[192];
    snprintf(sub, sizeof(sub), "%s.namespace", path);
    if (!bind_string(b, n, "namespace", sub, &out->namespace_))
        return false;
    snprintf(sub, sizeof(sub), "%s.pod", path);
    if (!bind_string(b, n, "pod", sub, &out->pod))
        return false;
    snprintf(sub, sizeof(sub), "%s.container", path);
    if (!bind_string(b, n, "container", sub, &out->container))
        return false;
    snprintf(sub, sizeof(sub), "%s.label", path);
    if (!bind_condition(b, n, "label", sub, &out->label))
        return false;
    snprintf(sub, sizeof(sub), "%s.annotation", path);
    if (!bind_condition(b, n, "annotation", sub, &out->annotation))
        return false;
    snprintf(sub, sizeof(sub), "%s.namespace_label", path);
    if (!bind_condition(b, n, "namespace_label", sub, &out->namespace_label))
        return false;
    if (out->namespace_label.key && !b->asks_namespaces) {
        b->asks_namespaces      = true;
        b->asks_namespaces_line = n->line;
    }
    snprintf(sub, sizeof(sub), "%s.owner", path);
    if (!bind_string(b, n, "owner", sub, &out->owner))
        return false;
    snprintf(sub, sizeof(sub), "%s.field", path);
    if (!bind_condition(b, n, "field", sub, &out->field))
        return false;
    snprintf(sub, sizeof(sub), "%s.message", path);
    if (!bind_string(b, n, "message", sub, &out->message))
        return false;

    yaml_node *stream = yaml_map_get(n, "stream");
    if (stream) {
        const char *s;
        if (!yaml_as_string(stream, &s)) {
            berr(b, stream->line, "%s.stream must be a value", path);
            return false;
        }
        if (strcmp(s, "stdout") == 0) {
            out->stream = LOG_STREAM_STDOUT;
        } else if (strcmp(s, "stderr") == 0) {
            out->stream = LOG_STREAM_STDERR;
        } else {
            berr(b, stream->line, "%s.stream must be stdout or stderr, not \"%s\"", path, s);
            return false;
        }
        out->has_stream = true;
    }

    yaml_node *w = yaml_map_get(n, "where");
    if (w) {
        const char *s;
        if (!yaml_as_string(w, &s)) {
            berr(b, w->line, "%s.where must be an expression in a string", path);
            return false;
        }
        char experr[192] = { 0 };
        out->where = expr_parse(&b->c->arena, s, strlen(s), experr, sizeof(experr));
        if (out->where && expr_needs_namespaces(out->where) && !b->asks_namespaces) {
            b->asks_namespaces      = true;
            b->asks_namespaces_line = w->line;
        }
        if (!out->where) {
            berr(b, w->line, "%s.where: %s", path, experr);
            return false;
        }
    }

    yaml_node *sev = yaml_map_get(n, "min_severity");
    if (sev) {
        const char *s;
        if (!yaml_as_string(sev, &s) || !log_severity_parse(s, strlen(s), &out->min_severity)) {
            berr(b, sev->line, "%s.min_severity is not a severity: \"%s\"", path,
                 sev->kind == YAML_SCALAR ? sev->u.scalar.s : "");
            return false;
        }
    }
    return true;
}

static bool bind_match(binder *b, yaml_node *map, const char *key, const char *path,
                       match_rule *out)
{
    memset(out, 0, sizeof(*out));

    yaml_node *n = yaml_map_get(map, key);
    if (!n)
        return true; /* no match block, so the rule matches everything */
    if (n->kind == YAML_SCALAR && n->u.scalar.len == 0)
        return true; /* "match:" with nothing under it */
    if (!want_kind(b, n, YAML_MAP, path))
        return false;

    return bind_match_fields(b, n, path, out);
}

/* Rejects a match block that decides about a whole file but tests something
 * that varies per record. Such a rule would never match, so it is an error at
 * load time. */
static bool require_file_scoped(binder *b, const match_rule *m, yaml_node *n, const char *path)
{
    if (match_rule_is_file_scoped(m))
        return true;
    berr(b, n ? n->line : 0,
         "%s cannot use stream, min_severity, a field, the message, or an expression over any "
         "of them: it decides whether to read a whole file, before any record exists",
         path);
    return false;
}

/* Like require_file_scoped(), but also rejects labels and annotations, so
 * that the rule tests only the path. Multiline and redact rules are chosen
 * once per file and cached, and the choice cannot be delayed until pod
 * metadata arrives. */
static bool require_path_only(binder *b, const match_rule *m, yaml_node *n, const char *path)
{
    if (!require_file_scoped(b, m, n, path))
        return false;
    if (!match_rule_needs_meta(m))
        return true;
    berr(b, n ? n->line : 0,
         "%s cannot match on a label or annotation: the rule is chosen from the file's path "
         "alone and cannot wait for pod metadata",
         path);
    return false;
}

/* -------------------------------------------------------------- sections -- */

static bool bind_filter_list(binder *b, yaml_node *map, const char *key, const char *path,
                             match_rule **out, uint32_t *out_count)
{
    yaml_node *n = yaml_map_get(map, key);
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_SEQ, path))
        return false;
    if (n->u.seq.count == 0)
        return true;

    match_rule *rules = arena_calloc(&b->c->arena, n->u.seq.count * sizeof(*rules));
    if (!rules) {
        berr(b, n->line, "out of memory");
        return false;
    }

    for (uint32_t i = 0; i < n->u.seq.count; i++) {
        yaml_node *item = n->u.seq.items[i];
        if (!want_kind(b, item, YAML_MAP, path))
            return false;

        char sub[128];
        snprintf(sub, sizeof(sub), "%s[%u]", path, i);

        memset(&rules[i], 0, sizeof(rules[i]));
        if (!bind_match_fields(b, item, sub, &rules[i]) ||
            !require_file_scoped(b, &rules[i], item, sub))
            return false;

        /* A filter that tests nothing matches every file. The check uses
         * match_rule_is_specific(), so that the list of fields is kept in one
         * place. */
        if (!match_rule_is_specific(&rules[i])) {
            berr(b, item->line,
                 "%s tests nothing, so it matches every file; name a namespace, pod, container, "
                 "label, annotation or an expression",
                 sub);
            return false;
        }
    }

    *out       = rules;
    *out_count = n->u.seq.count;
    return true;
}

static bool bind_input(binder *b, yaml_node *root)
{
    yaml_node *n = yaml_map_get(root, "input");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, "input"))
        return false;

    input_config *in = &b->c->input;

    if (!bind_string(b, n, "pods_dir", "input.pods_dir", &in->pods_dir) ||
        !bind_bool(b, n, "collect_self", "input.collect_self", &in->collect_self) ||
        !bind_bool(b, n, "termination_records", "input.termination_records",
                   &in->termination_records) ||
        !bind_bool(b, n, "skip_unrouted", "input.skip_unrouted", &in->skip_unrouted))
        return false;

    yaml_node *sp = yaml_map_get(n, "start_position");
    if (sp) {
        const char *s;
        if (!yaml_as_string(sp, &s)) {
            berr(b, sp->line, "input.start_position must be a value");
            return false;
        }
        if (strcmp(s, "end") == 0) {
            in->start_at_end = true;
        } else if (strcmp(s, "beginning") == 0 || strcmp(s, "start") == 0) {
            in->start_at_end = false;
        } else {
            berr(b, sp->line, "input.start_position must be \"end\" or \"beginning\", not \"%s\"",
                 s);
            return false;
        }
    }

    if (!bind_size(b, n, "read_chunk", "input.read_chunk", 1024, 4u << 20, &in->read_chunk) ||
        !bind_size(b, n, "max_line_bytes", "input.max_line_bytes", 1024, 64u << 20,
                   &in->max_line_bytes) ||
        !bind_size(b, n, "max_record_bytes", "input.max_record_bytes", 1024, 64u << 20,
                   &in->max_record_bytes) ||
        !bind_size(b, n, "iteration_budget", "input.iteration_budget", 4096, 256u << 20,
                   &in->iteration_budget) ||
        !bind_duration(b, n, "rotated_linger", "input.rotated_linger", 0, 300000,
                       &in->rotated_linger_ms) ||
        !bind_size(b, n, "max_deleted_bytes", "input.max_deleted_bytes", 0, UINT64_C(1) << 40,
                   &in->max_deleted_bytes) ||
        !bind_u32(b, n, "max_open_files", "input.max_open_files", 1, 65536,
                  &in->max_open_files) ||
        !bind_u32(b, n, "inflight_per_file", "input.inflight_per_file", INFLIGHT_PER_FILE_MIN,
                  INFLIGHT_PER_FILE_MAX, &in->inflight_per_file) ||
        !bind_duration(b, n, "scan_interval", "input.scan_interval", 100, 3600000,
                       &in->scan_interval_ms) ||
        !bind_duration(b, n, "read_interval", "input.read_interval", 0, 1000,
                       &in->read_interval_ms))
        return false;

    if (!bind_filter_list(b, n, "include", "input.include", &in->filter.include,
                          &in->filter.include_count) ||
        !bind_filter_list(b, n, "exclude", "input.exclude", &in->filter.exclude,
                          &in->filter.exclude_count))
        return false;

    if (in->max_record_bytes < in->max_line_bytes) {
        berr(b, n->line,
             "input.max_record_bytes (%zu) must be at least input.max_line_bytes (%zu)",
             in->max_record_bytes, in->max_line_bytes);
        return false;
    }
    return true;
}

static bool bind_checkpoint(binder *b, yaml_node *root)
{
    yaml_node *n = yaml_map_get(root, "checkpoint");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, "checkpoint"))
        return false;

    return bind_string(b, n, "path", "checkpoint.path", &b->c->checkpoint.path) &&
           bind_duration(b, n, "interval", "checkpoint.interval", 100, 600000,
                         &b->c->checkpoint.interval_ms);
}

static bool bind_buffer(binder *b, yaml_node *root)
{
    yaml_node *n = yaml_map_get(root, "buffer");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, "buffer"))
        return false;

    if (!bind_u32(b, n, "max_records", "buffer.max_records", 16, 1u << 22,
                  &b->c->buffer.queue_records))
        return false;

    size_t bytes = (size_t)b->c->buffer.queue_bytes;
    if (!bind_size(b, n, "max_bytes", "buffer.max_bytes", 64u << 10, 1024u << 20, &bytes))
        return false;
    b->c->buffer.queue_bytes = bytes;
    return true;
}

/* Binds the labels for one part of a workload's identity: one name, or a
 * list of names to try in order. */
static bool bind_fallbacks(binder *b, yaml_node *map, const char *key, const char *path,
                           label_fallbacks *out)
{
    yaml_node *n = yaml_map_get(map, key);
    if (!n)
        return true;

    if (n->kind == YAML_SCALAR) {
        if (n->u.scalar.len == 0) {
            berr(b, n->line, "%s must not be empty", path);
            return false;
        }
        out->labels[0] = n->u.scalar.s;
        out->count     = 1;
        return true;
    }
    if (n->kind != YAML_SEQ) {
        berr(b, n->line, "%s must be a label name or a list of them", path);
        return false;
    }

    out->count = 0;
    return bind_string_list(b, map, key, path, out->labels, &out->count,
                            WORKLOAD_MAX_LABELS);
}

/* Binds enrich.workload, the pod labels for each part of a workload's
 * identity. enrich.app_label is another name for enrich.workload.app. */
static bool bind_workload(binder *b, yaml_node *map, enrich_config *en)
{
    if (!bind_fallbacks(b, map, "app_label", "enrich.app_label", &en->workload[WL_APP]))
        return false;

    yaml_node *n = yaml_map_get(map, "workload");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, "enrich.workload"))
        return false;

    static const struct {
        workload_dim dim;
        const char  *key;
        const char  *path;
    } DIMS[] = {
        { WL_APP, "app", "enrich.workload.app" },
        { WL_INSTANCE, "instance", "enrich.workload.instance" },
        { WL_COMPONENT, "component", "enrich.workload.component" },
    };
    for (size_t i = 0; i < _Countof(DIMS); i++)
        if (!bind_fallbacks(b, n, DIMS[i].key, DIMS[i].path, &en->workload[DIMS[i].dim]))
            return false;
    return true;
}

/* Returns true if a sink already writes this name on a record. These names
 * are the path and workload facts, cluster, severity, the agent's marks and
 * the members of a stdout line. */
static bool enrich_name_taken(const char *name)
{
    static const char *const TAKEN[] = {
        "cluster", "severity", RECORD_MARK_TRUNCATED, RECORD_MARK_REASSEMBLED,
        RECORD_MARK_JOINED, "ts", "message", "fields", "joined", "lines",
    };
    if (sink_label_bit_named(name))
        return true;
    for (size_t i = 0; i < _Countof(TAKEN); i++)
        if (strcmp(name, TAKEN[i]) == 0)
            return true;
    return false;
}

/* Binds enrich.fields. Each entry has a name and the place on the pod to read
 * its value from:
 *
 *     fields:
 *       version: [app.kubernetes.io/version, version]
 *       commit:  { annotations: [example.com/git-commit] }
 *       team:    { labels: [team], annotations: [example.com/team] }
 *
 * A list, or a single name, means pod labels. The map form can also name
 * annotations and namespace labels. Labels are tried before annotations. */
static bool bind_enrich_fields(binder *b, yaml_node *map, enrich_config *en)
{
    yaml_node *n = yaml_map_get(map, "fields");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, "enrich.fields"))
        return false;
    if (n->u.map.count > POD_FIELDS_MAX) {
        berr(b, n->line, "enrich.fields takes at most %d entries", POD_FIELDS_MAX);
        return false;
    }

    en->field_count = 0;
    for (const yaml_pair *e = n->u.map.first; e; e = e->next) {
        char path[128];
        snprintf(path, sizeof(path), "enrich.fields.%s", e->key);
        if (!record_name_is_plain(e->key, strlen(e->key))) {
            berr(b, e->line,
                 "enrich.fields: \"%s\" is not a usable field name; use lowercase letters, "
                 "digits and underscores, starting with a letter",
                 e->key);
            return false;
        }
        if (enrich_name_taken(e->key)) {
            berr(b, e->line,
                 "enrich.fields: \"%s\" is a name every record already has something under",
                 e->key);
            return false;
        }

        pod_field *f = &en->fields[en->field_count];
        *f           = (pod_field){ .name = e->key };
        /* Call yaml_map_get() because it marks the pair used. See
         * bind_kv_map(). */
        yaml_node *v = yaml_map_get(n, e->key);
        if (v && v->kind == YAML_MAP) {
            char sub[160];
            snprintf(sub, sizeof(sub), "%s.labels", path);
            if (!bind_fallbacks(b, v, "labels", sub, &f->labels))
                return false;
            snprintf(sub, sizeof(sub), "%s.annotations", path);
            if (!bind_fallbacks(b, v, "annotations", sub, &f->annotations))
                return false;
            snprintf(sub, sizeof(sub), "%s.namespace_labels", path);
            if (!bind_fallbacks(b, v, "namespace_labels", sub, &f->namespace_labels))
                return false;
            if (f->namespace_labels.count && !b->asks_namespaces) {
                b->asks_namespaces      = true;
                b->asks_namespaces_line = e->line;
            }
        } else if (!bind_fallbacks(b, n, e->key, path, &f->labels)) {
            return false;
        }
        if (f->labels.count + f->annotations.count + f->namespace_labels.count == 0) {
            berr(b, e->line,
                 "%s names no label and no annotation to read it from: it takes a list of pod "
                 "labels, or { labels: [...], annotations: [...], namespace_labels: [...] }",
                 path);
            return false;
        }
        en->field_count++;
    }
    return true;
}

bool config_loki_tenant_ok(const char *id)
{
    size_t n = 0;
    for (; id[n]; n++) {
        unsigned char c  = (unsigned char)id[n];
        bool          ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                           (c >= '0' && c <= '9') || strchr("!-_.*'()", c);
        if (!ok || n >= 150)
            return false;
    }
    return n > 0 && strcmp(id, ".") != 0 && strcmp(id, "..") != 0;
}

/* Checks a sink's tenant_from. Only a loki sink may set it, and it must be
 * "namespace" or the name of an enrich.fields entry. The sink also needs a
 * valid `tenant` for the records that have no usable value. */
static bool loki_tenant_from_ok(binder *b, int line, const char *path, const sink_config *s,
                                bool is_loki)
{
    const config *c = b->c;
    if (!is_loki) {
        berr(b, line, "%s.tenant_from is for a loki sink", path);
        return false;
    }
    bool named = strcmp(s->tenant_from, "namespace") == 0;
    for (uint32_t i = 0; i < c->enrich.field_count && !named; i++)
        named = strcmp(c->enrich.fields[i].name, s->tenant_from) == 0;
    if (!named) {
        berr(b, line,
             "%s.tenant_from \"%s\" is neither \"namespace\" nor the name of an entry of "
             "enrich.fields",
             path, s->tenant_from);
        return false;
    }
    if (!s->tenant) {
        berr(b, line,
             "%s.tenant_from needs %s.tenant beside it: the tenant of a record that has no "
             "namespace, or no value Loki takes as a tenant",
             path, path);
        return false;
    }
    if (!config_loki_tenant_ok(s->tenant)) {
        berr(b, line,
             "%s.tenant \"%s\" is not a tenant id Loki takes: up to 150 letters, digits and "
             "!-_.*'()",
             path, s->tenant);
        return false;
    }
    return true;
}

/* Each sink writes pod fields in the same place as other pod facts, so the
 * name of a pod field must not clash with anything else the sink writes
 * there. */
static bool enrich_fields_fit_sinks(binder *b)
{
    const config *c = b->c;
    for (uint32_t i = 0; i < c->enrich.field_count; i++) {
        const char *name = c->enrich.fields[i].name;
        for (uint32_t k = 0; k < c->sink_count; k++) {
            const sink_config *s    = &c->sinks[k];
            const char        *with = nullptr;
            /* In Loki, a stream label and structured metadata with the same
             * name are ambiguous. Elasticsearch keeps them apart. */
            if (strcmp(s->type, "loki") == 0)
                for (uint32_t j = 0; j < s->static_label_count && !with; j++)
                    if (strcmp(s->static_labels[j].name, name) == 0)
                        with = "static_labels";
            /* An OTLP Resource holds the pod fields as
             * k8s.pod.label.<name>. */
            for (uint32_t j = 0; j < s->resource_attr_count && !with; j++) {
                const char *attr = s->resource_attributes[j].name;
                if (strncmp(attr, POD_FIELD_OTLP_PREFIX, sizeof(POD_FIELD_OTLP_PREFIX) - 1) == 0 &&
                    strcmp(attr + sizeof(POD_FIELD_OTLP_PREFIX) - 1, name) == 0)
                    with = "resource_attributes";
            }
            /* Cloud Logging has one label map per entry, which holds both
             * pod fields and fields taken from the line. In Loki, naming a
             * pod field in label_fields is how it becomes a stream label, so
             * Loki is not checked here. */
            if (strcmp(s->type, "cloud_logging") == 0)
                for (uint32_t j = 0; j < s->label_field_count && !with; j++)
                    if (strcmp(s->label_fields[j], name) == 0)
                        with = "label_fields";
            if (with) {
                berr(b, 0,
                     "enrich.fields: \"%s\" is also named in the %s of sink \"%s\"; it would "
                     "be on a record twice",
                     name, with, s->name);
                return false;
            }
        }
    }
    return true;
}

static int by_name(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* Builds enrich.keep_first: every label and annotation name that the
 * settings read. The list is sorted and unique, so that its user can compare
 * it with the previous list and read every pod again when it changes. */
static bool settle_keep_first(config *c)
{
    enrich_config *en = &c->enrich;
    const char    *names[1 + (WL_COUNT + 3 * POD_FIELDS_MAX) * WORKLOAD_MAX_LABELS];
    size_t         n = 0;
    if (en->sink_annotation && *en->sink_annotation)
        names[n++] = en->sink_annotation;
    for (unsigned d = 0; d < WL_COUNT; d++)
        for (uint32_t k = 0; k < en->workload[d].count; k++)
            names[n++] = en->workload[d].labels[k];
    for (uint32_t i = 0; i < en->field_count; i++) {
        const label_fallbacks *const read[] = { &en->fields[i].labels, &en->fields[i].annotations,
                                                &en->fields[i].namespace_labels };
        for (size_t r = 0; r < _Countof(read); r++)
            for (uint32_t k = 0; k < read[r]->count; k++)
                names[n++] = read[r]->labels[k];
    }
    en->keep_first = nullptr;
    if (n == 0)
        return true;
    qsort(names, n, sizeof(names[0]), by_name);

    buf  b  = BUF_INIT;
    bool ok = true;
    for (size_t i = 0; ok && i < n; i++) {
        if (!*names[i] || (i && strcmp(names[i], names[i - 1]) == 0))
            continue;
        ok = (b.len == 0 || buf_putc(&b, '\n') == 0) && buf_puts(&b, names[i]) == 0;
    }
    if (ok && b.len) {
        if (buf_putc(&b, '\0') == 0)
            en->keep_first = arena_strdup(&c->arena, b.p);
        ok = en->keep_first != nullptr;
    }
    buf_free(&b);
    return ok;
}

static bool bind_shutdown(binder *b, yaml_node *root)
{
    yaml_node *n = yaml_map_get(root, "shutdown");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, "shutdown"))
        return false;

    return bind_duration(b, n, "drain_timeout", "shutdown.drain_timeout", 0, 300000,
                         &b->c->shutdown.drain_timeout_ms);
}

static bool bind_security(binder *b, yaml_node *root)
{
    yaml_node *n = yaml_map_get(root, "security");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, "security"))
        return false;

    return bind_bool(b, n, "landlock", "security.landlock", &b->c->security.landlock) &&
           bind_bool(b, n, "seccomp", "security.seccomp", &b->c->security.seccomp);
}

static bool bind_pod_source(binder *b, yaml_node *k, enrich_config *en)
{
    yaml_node *n = yaml_map_get(k, "source");
    if (!n)
        return true;
    const char *s;
    if (!yaml_as_string(n, &s)) {
        berr(b, n->line, "enrich.kubernetes.source must be a value");
        return false;
    }
    if (strcmp(s, "apiserver") == 0) {
        en->source = POD_SOURCE_APISERVER;
    } else if (strcmp(s, "control_plane") == 0) {
        en->source = POD_SOURCE_CONTROL_PLANE;
    } else {
        berr(b, n->line,
             "enrich.kubernetes.source must be \"apiserver\" or \"control_plane\", not \"%s\"",
             s);
        return false;
    }
    return true;
}

static bool bind_cp_client(binder *b, yaml_node *k, enrich_config *en)
{
    yaml_node *n = yaml_map_get(k, "control_plane");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, "enrich.kubernetes.control_plane"))
        return false;

    if (!bind_string(b, n, "endpoint", "enrich.kubernetes.control_plane.endpoint",
                     &en->control_plane.endpoint) ||
        !bind_string(b, n, "token_file", "enrich.kubernetes.control_plane.token_file",
                     &en->control_plane.token_file) ||
        !bind_duration(b, n, "reconnect_min", "enrich.kubernetes.control_plane.reconnect_min",
                       50, 60000, &en->control_plane.reconnect_min_ms) ||
        !bind_duration(b, n, "reconnect_max", "enrich.kubernetes.control_plane.reconnect_max",
                       1000, 600000, &en->control_plane.reconnect_max_ms))
        return false;
    /* The backoff doubles from min to max, so min must not be above max. */
    if (en->control_plane.reconnect_min_ms > en->control_plane.reconnect_max_ms) {
        berr(b, n->line,
             "enrich.kubernetes.control_plane.reconnect_min (%llums) must not exceed "
             "reconnect_max (%llums)",
             (unsigned long long)en->control_plane.reconnect_min_ms,
             (unsigned long long)en->control_plane.reconnect_max_ms);
        return false;
    }
    return true;
}

/* Getting pods from a control plane needs its endpoint. Without one, the
 * agent would run with no pod metadata, and the documents saved by the last
 * run would stay applied forever. */
static bool cp_source_reachable(binder *b, yaml_node *k, const enrich_config *en)
{
    if (!en->kubernetes || en->source != POD_SOURCE_CONTROL_PLANE ||
        (en->control_plane.endpoint && *en->control_plane.endpoint))
        return true;
    berr(b, k->line,
         "enrich.kubernetes.source is control_plane, and enrich.kubernetes.control_plane.endpoint "
         "says where it is: set it, e.g. \"logagent-control-plane.<namespace>:9551\"");
    return false;
}

static bool bind_enrich(binder *b, yaml_node *root)
{
    yaml_node *n = yaml_map_get(root, "enrich");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, "enrich"))
        return false;

    enrich_config *en = &b->c->enrich;

    /* An empty sink_annotation is allowed and turns the feature off. */
    if (!bind_string_allow_empty(b, n, "sink_annotation", "enrich.sink_annotation",
                                 &en->sink_annotation) ||
        !bind_workload(b, n, en) || !bind_enrich_fields(b, n, en) ||
        !bind_bool(b, n, "workload_metrics", "enrich.workload_metrics", &en->workload_metrics))
        return false;

    yaml_node *k = yaml_map_get(n, "kubernetes");
    if (!k)
        return true;
    if (!want_kind(b, k, YAML_MAP, "enrich.kubernetes"))
        return false;

    return bind_bool(b, k, "enabled", "enrich.kubernetes.enabled", &en->kubernetes) &&
           bind_bool(b, k, "namespaces", "enrich.kubernetes.namespaces", &en->namespaces) &&
           bind_duration(b, k, "resync", "enrich.kubernetes.resync", 1000, 24 * 3600 * 1000,
                         &en->resync_ms) &&
           bind_u32(b, k, "max_labels_per_pod", "enrich.kubernetes.max_labels_per_pod", 1, 256,
                    &en->max_labels_per_pod) &&
           bind_u32(b, k, "max_pods", "enrich.kubernetes.max_pods", 8, 262144, &en->max_pods) &&
           bind_duration(b, k, "startup_grace", "enrich.kubernetes.startup_grace", 0, 60000,
                         &en->startup_grace_ms) &&
           bind_string(b, k, "endpoint", "enrich.kubernetes.endpoint", &en->endpoint) &&
           bind_string(b, k, "ca_file", "enrich.kubernetes.ca_file", &en->ca_file) &&
           bind_string(b, k, "token_file", "enrich.kubernetes.token_file", &en->token_file) &&
           bind_bool(b, k, "insecure", "enrich.kubernetes.insecure", &en->insecure) &&
           bind_bool(b, k, "plaintext", "enrich.kubernetes.plaintext", &en->plaintext) &&
           bind_pod_source(b, k, en) && bind_cp_client(b, k, en) && cp_source_reachable(b, k, en);
}

/* Binds the control plane's settings. They are bound in both modes, so that
 * a DaemonSet and a Deployment can share one ConfigMap, and a typo is an
 * error in both. */
static bool bind_control_plane(binder *b, yaml_node *root)
{
    yaml_node *n = yaml_map_get(root, "control_plane");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, "control_plane"))
        return false;

    control_plane_config *cp = &b->c->control_plane;
    if (!bind_string(b, n, "listen", "control_plane.listen", &cp->listen) ||
        !bind_u32(b, n, "max_subscribers", "control_plane.max_subscribers", 1, 8192,
                  &cp->max_subscribers) ||
        !bind_duration(b, n, "restart_when_stale", "control_plane.restart_when_stale", 0,
                       86400000, &cp->stale_restart_ms) ||
        /* At most a minute, because an agent drops a subscription that is
         * silent for 90 s. */
        !bind_duration(b, n, "keepalive", "control_plane.keepalive", 1000, 60000,
                       &cp->keepalive_ms) ||
        !bind_size(b, n, "subscriber_buffer", "control_plane.subscriber_buffer", 64u << 10,
                   64u << 20, &cp->subscriber_buffer) ||
        !bind_string(b, n, "token_file", "control_plane.token_file", &cp->token_file))
        return false;

    yaml_node *ov = yaml_map_get(n, "overrides");
    if (ov) {
        if (!want_kind(b, ov, YAML_MAP, "control_plane.overrides"))
            return false;
        if (!bind_string(b, ov, "configmap", "control_plane.overrides.configmap",
                         &cp->overrides.configmap) ||
            !bind_string(b, ov, "key", "control_plane.overrides.key", &cp->overrides.key) ||
            /* The minimum keeps the polling of one ConfigMap from loading
             * the apiserver. The maximum limits how long a kubectl edit takes
             * to apply. */
            !bind_duration(b, ov, "poll", "control_plane.overrides.poll", 1000, 300000,
                           &cp->overrides.poll_ms))
            return false;
    }

    yaml_node *ac = yaml_map_get(n, "agent_config");
    if (ac) {
        if (!want_kind(b, ac, YAML_MAP, "control_plane.agent_config"))
            return false;
        if (!bind_string(b, ac, "configmap", "control_plane.agent_config.configmap",
                         &cp->agent_config.configmap) ||
            !bind_string(b, ac, "key", "control_plane.agent_config.key", &cp->agent_config.key) ||
            /* Polled less often, because the DaemonSet's ConfigMap rarely
             * changes. */
            !bind_duration(b, ac, "poll", "control_plane.agent_config.poll", 5000, 3600000,
                           &cp->agent_config.poll_ms))
            return false;
    }

    yaml_node *lc = yaml_map_get(n, "logconfigs");
    if (lc) {
        if (!want_kind(b, lc, YAML_MAP, "control_plane.logconfigs"))
            return false;
        if (!bind_bool(b, lc, "enabled", "control_plane.logconfigs.enabled",
                       &cp->logconfigs.enabled) ||
            !bind_duration(b, lc, "resync", "control_plane.logconfigs.resync", 1000, 86400000,
                           &cp->logconfigs.resync_ms) ||
            !bind_bool(b, lc, "status_updates", "control_plane.logconfigs.status_updates",
                       &cp->logconfigs.status_updates))
            return false;
    }
    return true;
}

static bool bind_telemetry(binder *b, yaml_node *root)
{
    yaml_node *n = yaml_map_get(root, "telemetry");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, "telemetry"))
        return false;

    if (!bind_string(b, n, "listen", "telemetry.listen", &b->c->telemetry.listen))
        return false;

    if (!bind_bool(b, n, "instructions", "telemetry.instructions",
                   &b->c->telemetry.instructions))
        return false;

    yaml_node *lvl = yaml_map_get(n, "log_level");
    if (lvl) {
        const char *s;
        if (!yaml_as_string(lvl, &s) || !log_level_from_name(s, &b->c->telemetry.level)) {
            berr(b, lvl->line, "telemetry.log_level must be error, warn, info or debug");
            return false;
        }
    }
    return true;
}

static bool bind_multiline_rule(binder *b, yaml_node *n, const char *path, multiline_rule *out)
{
    /* Whether this rule sets its own patterns instead of inheriting them.
     * Only then is a mode that ignores the patterns an error. */
    bool explicit_pattern = yaml_map_get(n, "start") || yaml_map_get(n, "continuation");

    yaml_node *mode = yaml_map_get(n, "mode");
    if (mode) {
        const char *s;
        if (!yaml_as_string(mode, &s) || !multiline_mode_from_name(s, &out->mode)) {
            berr(b, mode->line,
                 "%s.mode must be none, indented, java, python, go, timestamp, pattern, node, postgres or auto",
                 path);
            return false;
        }
    }

    char sub[160];
    snprintf(sub, sizeof(sub), "%s.start", path);
    if (!bind_string(b, n, "start", sub, &out->start))
        return false;
    snprintf(sub, sizeof(sub), "%s.continuation", path);
    if (!bind_string(b, n, "continuation", sub, &out->cont))
        return false;
    snprintf(sub, sizeof(sub), "%s.flush_timeout", path);
    if (!bind_duration(b, n, "flush_timeout", sub, 10, 600000, &out->flush_timeout_ms))
        return false;
    snprintf(sub, sizeof(sub), "%s.max_lines", path);
    if (!bind_u32(b, n, "max_lines", sub, 2, 100000, &out->max_lines))
        return false;
    snprintf(sub, sizeof(sub), "%s.max_bytes", path);
    if (!bind_size(b, n, "max_bytes", sub, 1024, 64u << 20, &out->max_bytes))
        return false;

    if (out->mode == ML_PATTERN && !out->start && !out->cont) {
        berr(b, n->line, "%s uses mode \"pattern\" but sets neither start nor continuation",
             path);
        return false;
    }
    if (out->mode != ML_PATTERN && explicit_pattern) {
        berr(b, n->line, "%s sets start/continuation, which only apply to mode \"pattern\"",
             path);
        return false;
    }
    return true;
}

/* Binds parse.text, which sets the format of a container's lines that are
 * not JSON. */
static bool bind_text(binder *b, yaml_node *parse)
{
    yaml_node *n = yaml_map_get(parse, "text");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, "parse.text"))
        return false;

    yaml_node *d = yaml_map_get(n, "default");
    if (d) {
        const char *s;
        if (!yaml_as_string(d, &s) || !text_mode_from_name(s, &b->c->text.dflt)) {
            berr(b, d->line,
                 "parse.text.default must be none, logfmt, istio, envoy, spring, nginx, nextjs, varnish, klog, nats, redis, zerolog, haproxy, node, go, postgres or auto");
            return false;
        }
    }

    yaml_node *rules = yaml_map_get(n, "rules");
    if (!rules)
        return true;
    if (!want_kind(b, rules, YAML_SEQ, "parse.text.rules"))
        return false;

    b->c->text.rules = arena_calloc(&b->c->arena, rules->u.seq.count * sizeof(text_override));
    if (!b->c->text.rules) {
        berr(b, rules->line, "out of memory");
        return false;
    }

    for (uint32_t i = 0; i < rules->u.seq.count; i++) {
        yaml_node *item = rules->u.seq.items[i];
        char       path[64];
        snprintf(path, sizeof(path), "parse.text.rules[%u]", i);
        if (!want_kind(b, item, YAML_MAP, path))
            return false;

        text_override *o = &b->c->text.rules[i];
        char           sub[96];
        snprintf(sub, sizeof(sub), "%s.match", path);
        /* A text rule chooses a parser for a whole file, so it may test only
         * what is fixed for the file, labels included. */
        if (!bind_match(b, item, "match", sub, &o->match) ||
            !require_file_scoped(b, &o->match, yaml_map_get(item, "match"), sub))
            return false;

        yaml_node *m = yaml_map_get(item, "mode");
        if (!m) {
            berr(b, item->line, "%s needs a mode", path);
            return false;
        }
        const char *s;
        if (!yaml_as_string(m, &s) || !text_mode_from_name(s, &o->mode)) {
            berr(b, m->line, "%s.mode must be none, logfmt, istio, envoy, spring, nginx, nextjs, varnish, klog, nats, redis, zerolog, haproxy, node, go, postgres or auto", path);
            return false;
        }
        b->c->text.rule_count++;
    }
    return true;
}

static bool bind_parse(binder *b, yaml_node *root)
{
    yaml_node *n = yaml_map_get(root, "parse");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, "parse"))
        return false;

    /* Bind parse.text first, because the sections below may return early.
     * Otherwise its keys would be reported as unknown on those paths. */
    if (!bind_text(b, n))
        return false;

    yaml_node *j = yaml_map_get(n, "json");
    if (j) {
        if (!want_kind(b, j, YAML_MAP, "parse.json"))
            return false;
        json_parse_config *jc = &b->c->json;
        if (!bind_bool(b, j, "enabled", "parse.json.enabled", &jc->enabled) ||
            !bind_bool(b, j, "lift_fields", "parse.json.lift_fields", &jc->lift_fields) ||
            !bind_bool(b, j, "lift_nulls", "parse.json.lift_nulls", &jc->lift_nulls) ||
            !bind_u32(b, j, "max_fields", "parse.json.max_fields", 0, PARSE_MAX_FIELDS,
                      &jc->max_fields) ||
            !bind_size(b, j, "max_field_bytes", "parse.json.max_field_bytes", 16, 1u << 20,
                       &jc->max_field_bytes) ||
            !bind_string_list(b, j, "severity_keys", "parse.json.severity_keys",
                              jc->severity_keys, &jc->severity_key_count, PARSE_MAX_KEYS) ||
            !bind_string_list(b, j, "time_keys", "parse.json.time_keys", jc->time_keys,
                              &jc->time_key_count, PARSE_MAX_KEYS) ||
            !bind_string_list(b, j, "message_keys", "parse.json.message_keys", jc->message_keys,
                              &jc->message_key_count, PARSE_MAX_KEYS))
            return false;
    }

    yaml_node *m = yaml_map_get(n, "multiline");
    if (!m)
        return true;
    if (!want_kind(b, m, YAML_MAP, "parse.multiline"))
        return false;

    /* The top level of parse.multiline is the default rule. "rules:" holds
     * overrides per container, which start as a copy of the default rule. */
    yaml_node *dflt = yaml_map_get(m, "default");
    if (dflt) {
        const char *s;
        if (!yaml_as_string(dflt, &s) || !multiline_mode_from_name(s, &b->c->multiline.dflt.mode)) {
            berr(b, dflt->line, "parse.multiline.default is not a mode");
            return false;
        }
    }
    if (!bind_duration(b, m, "flush_timeout", "parse.multiline.flush_timeout", 10, 600000,
                       &b->c->multiline.dflt.flush_timeout_ms) ||
        !bind_u32(b, m, "max_lines", "parse.multiline.max_lines", 2, 100000,
                  &b->c->multiline.dflt.max_lines) ||
        !bind_size(b, m, "max_bytes", "parse.multiline.max_bytes", 1024, 64u << 20,
                   &b->c->multiline.dflt.max_bytes) ||
        !bind_string(b, m, "start", "parse.multiline.start", &b->c->multiline.dflt.start) ||
        !bind_string(b, m, "continuation", "parse.multiline.continuation",
                     &b->c->multiline.dflt.cont))
        return false;

    if (b->c->multiline.dflt.mode == ML_PATTERN && !b->c->multiline.dflt.start &&
        !b->c->multiline.dflt.cont) {
        berr(b, m->line,
             "parse.multiline uses mode \"pattern\" but sets neither start nor continuation");
        return false;
    }
    if (b->c->multiline.dflt.mode != ML_PATTERN &&
        (b->c->multiline.dflt.start || b->c->multiline.dflt.cont)) {
        berr(b, m->line,
             "parse.multiline sets start/continuation, which only apply to mode \"pattern\"");
        return false;
    }

    yaml_node *rules = yaml_map_get(m, "rules");
    if (!rules)
        return true;
    if (!want_kind(b, rules, YAML_SEQ, "parse.multiline.rules"))
        return false;
    if (rules->u.seq.count == 0)
        return true;

    multiline_override *ov = arena_calloc(&b->c->arena, rules->u.seq.count * sizeof(*ov));
    if (!ov) {
        berr(b, rules->line, "out of memory");
        return false;
    }

    for (uint32_t i = 0; i < rules->u.seq.count; i++) {
        yaml_node *item = rules->u.seq.items[i];
        char       path[64];
        snprintf(path, sizeof(path), "parse.multiline.rules[%u]", i);
        if (!want_kind(b, item, YAML_MAP, path))
            return false;

        ov[i].rule = b->c->multiline.dflt; /* copy mode, patterns and limits */

        char sub[96];
        snprintf(sub, sizeof(sub), "%s.match", path);
        if (!bind_match(b, item, "match", sub, &ov[i].match) ||
            !require_path_only(b, &ov[i].match, yaml_map_get(item, "match"), sub) ||
            !bind_multiline_rule(b, item, path, &ov[i].rule))
            return false;
    }

    b->c->multiline.rules      = ov;
    b->c->multiline.rule_count = rules->u.seq.count;
    return true;
}

/* Returns true if s is a key that the redact scanner can find: 2 to
 * REDACT_MAX_KEY_LEN bytes of logfmt key characters. Any other key could
 * never match. */
static bool redact_key_ok(const char *s)
{
    size_t n = 0;
    for (; s[n]; n++) {
        char c  = s[n];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '_' || c == '.' || c == '-';
        if (!ok)
            return false;
    }
    return n >= 2 && n <= REDACT_MAX_KEY_LEN;
}

static bool bind_redact_rule(binder *b, yaml_node *n, const char *path, redact_rule *out)
{
    char sub[160];
    snprintf(sub, sizeof(sub), "%s.keys", path);
    yaml_node *keys = yaml_map_get(n, "keys");
    if (keys) {
        if (!bind_string_list(b, n, "keys", sub, out->keys, &out->key_count, REDACT_MAX_KEYS))
            return false;
        for (uint32_t i = 0; i < out->key_count; i++) {
            if (!redact_key_ok(out->keys[i])) {
                berr(b, keys->line,
                     "%s: \"%s\" cannot name a key: 2 to %d characters of letters, digits, "
                     "'_', '.' or '-'",
                     sub, out->keys[i], REDACT_MAX_KEY_LEN);
                return false;
            }
        }
    }

    snprintf(sub, sizeof(sub), "%s.shapes", path);
    yaml_node *shapes = yaml_map_get(n, "shapes");
    if (shapes) {
        if (!want_kind(b, shapes, YAML_SEQ, sub))
            return false;
        out->shapes = 0; /* a list replaces the inherited shapes, like keys */
        for (uint32_t i = 0; i < shapes->u.seq.count; i++) {
            yaml_node  *item = shapes->u.seq.items[i];
            const char *name;
            if (!yaml_as_string(item, &name)) {
                berr(b, item->line, "%s entries must be shape names", sub);
                return false;
            }
            if (strcmp(name, "bearer") == 0)
                out->shapes |= REDACT_SHAPE_BEARER;
            else if (strcmp(name, "jwt") == 0)
                out->shapes |= REDACT_SHAPE_JWT;
            else if (strcmp(name, "aws_key") == 0)
                out->shapes |= REDACT_SHAPE_AWS_KEY;
            else if (strcmp(name, "gcp_key") == 0)
                out->shapes |= REDACT_SHAPE_GCP_KEY;
            else if (strcmp(name, "pem") == 0)
                out->shapes |= REDACT_SHAPE_PEM;
            else {
                berr(b, item->line,
                     "%s: \"%s\" is not a shape; use bearer, jwt, aws_key, gcp_key or pem", sub,
                     name);
                return false;
            }
        }
    }
    return true;
}

/* Binds the top-level redact section. Its own keys and shapes are the
 * default. Each entry in `rules:` replaces them for the workloads it matches,
 * and matches on the path only (require_path_only()). */
static bool bind_redact(binder *b, yaml_node *root)
{
    yaml_node *n = yaml_map_get(root, "redact");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_MAP, "redact"))
        return false;

    if (!bind_redact_rule(b, n, "redact", &b->c->redact.dflt))
        return false;

    yaml_node *rules = yaml_map_get(n, "rules");
    if (!rules)
        return true;
    if (!want_kind(b, rules, YAML_SEQ, "redact.rules"))
        return false;
    if (rules->u.seq.count == 0)
        return true;

    redact_override *ov = arena_calloc(&b->c->arena, rules->u.seq.count * sizeof(*ov));
    if (!ov) {
        berr(b, rules->line, "out of memory");
        return false;
    }

    for (uint32_t i = 0; i < rules->u.seq.count; i++) {
        yaml_node *item = rules->u.seq.items[i];
        char       path[64];
        snprintf(path, sizeof(path), "redact.rules[%u]", i);
        if (!want_kind(b, item, YAML_MAP, path))
            return false;

        ov[i].rule = b->c->redact.dflt; /* inherit keys and shapes */

        char sub[96];
        snprintf(sub, sizeof(sub), "%s.match", path);
        if (!bind_match(b, item, "match", sub, &ov[i].match) ||
            !require_path_only(b, &ov[i].match, yaml_map_get(item, "match"), sub) ||
            !bind_redact_rule(b, item, path, &ov[i].rule))
            return false;
    }

    b->c->redact.rules      = ov;
    b->c->redact.rule_count = rules->u.seq.count;
    return true;
}

/* Returns a sink's queue depth when none is set: one batch plus one, because
 * a queue with n slots holds n - 1 records, and at least 16. The queue rounds
 * the depth up to a power of two. */
static uint32_t queue_for_batch(uint32_t batch_entries)
{
    return batch_entries + 1 < 16 ? 16 : batch_entries + 1;
}

uint32_t sink_batch_entries(const sink_config *s)
{
    if (s->type && strcmp(s->type, "cloud_logging") == 0 &&
        s->batch_entries > CLOUD_LOGGING_MAX_ENTRIES)
        return CLOUD_LOGGING_MAX_ENTRIES;
    return s->batch_entries;
}

uint64_t sink_batch_bytes(const sink_config *s)
{
    /* Use half the request size. The other half is for the framing around
     * the entries. */
    if (s->type && strcmp(s->type, "cloud_logging") == 0 &&
        s->batch_bytes > CLOUD_LOGGING_MAX_REQUEST / 2)
        return CLOUD_LOGGING_MAX_REQUEST / 2;
    return s->batch_bytes;
}

/* The byte limit for a queue whose depth is set above one batch but whose
 * bytes are not set. Without it, the queue would be limited to one batch's
 * bytes. One batch's bytes is used if that is larger. */
static constexpr uint64_t QUEUE_BYTES_WHEN_DEEPENED = 16u * 1024u * 1024u;

/* Sets a sink's queue size once its batch size is known. 0 means not set.
 *   - Neither set: one batch, in records and in bytes.
 *   - Depth set above one batch, bytes not set: that depth, and
 *     QUEUE_BYTES_WHEN_DEEPENED bytes.
 *   - Depth set to one batch or less, bytes not set: one batch's bytes.
 *   - Bytes set, depth not set: those bytes, and one batch of records. */
static void settle_queue(sink_config *s)
{
    uint32_t batch    = queue_for_batch(sink_batch_entries(s));
    uint64_t bytes    = sink_batch_bytes(s);
    bool     deepened = s->queue_records > batch;
    if (!s->queue_records)
        s->queue_records = batch;
    if (!s->queue_bytes)
        s->queue_bytes = deepened && bytes < QUEUE_BYTES_WHEN_DEEPENED ? QUEUE_BYTES_WHEN_DEEPENED
                                                                      : bytes;
}

/* Returns true if a url has a user name before its host, which means an @ in
 * the authority. The authority is the part between the scheme and the first
 * '/', '?' or '#'. An @ in the path is part of the path. */
static bool url_has_userinfo(const char *url)
{
    const char *p = strstr(url, "://");
    for (p = p ? p + 3 : url; *p && *p != '/' && *p != '?' && *p != '#'; p++)
        if (*p == '@')
            return true;
    return false;
}

static bool bind_sinks(binder *b, yaml_node *root)
{
    yaml_node *n = yaml_map_get(root, "sinks");
    if (!n) {
        /* Keep the built-in stdout sink. It was created before `buffer:` was
         * read, so give it those sizes now, as a configured sink gets them. */
        b->c->sinks[0].queue_records = b->c->buffer.queue_records;
        b->c->sinks[0].queue_bytes   = b->c->buffer.queue_bytes;
        settle_queue(&b->c->sinks[0]);
        return true;
    }
    if (!want_kind(b, n, YAML_SEQ, "sinks"))
        return false;
    if (n->u.seq.count == 0) {
        berr(b, n->line, "sinks must not be empty: there would be nowhere to send anything");
        return false;
    }
    if (n->u.seq.count > CONFIG_MAX_SINKS) {
        berr(b, n->line, "at most %u sinks are supported", CONFIG_MAX_SINKS);
        return false;
    }

    b->c->sink_count = 0;
    for (uint32_t i = 0; i < n->u.seq.count; i++) {
        yaml_node *item = n->u.seq.items[i];
        char       path[32];
        snprintf(path, sizeof(path), "sinks[%u]", i);
        if (!want_kind(b, item, YAML_MAP, path))
            return false;

        sink_config *s = &b->c->sinks[i];
        memset(s, 0, sizeof(*s));
        s->queue_records = b->c->buffer.queue_records;
        s->queue_bytes   = b->c->buffer.queue_bytes;
        s->batch_bytes   = 1u << 20;
        s->batch_entries = 1000;
        s->batch_timeout_ms = 1000;
        s->batches_in_flight = 1;
        /* 3 MiB is below Loki's default message limit of 4 MiB. The gap
         * leaves room for error in the sink's estimate of the encoded
         * size. */
        s->max_push_bytes = 3u << 20;
        s->path          = "-";
        s->timeout_ms    = 30000;
        s->structured_metadata = true;
        s->document_ids        = true;
        /* The default labels are the smallest set that people select by (see
         * SINK_LABEL_*). The rest is sent as structured metadata. `pod` is not
         * included, because it changes on every rollout. */
        s->labels = SINK_LABEL_APP | SINK_LABEL_CONTAINER;

        char sub[64];
        snprintf(sub, sizeof(sub), "%s.name", path);
        if (!bind_string(b, item, "name", sub, &s->name))
            return false;
        snprintf(sub, sizeof(sub), "%s.type", path);
        if (!bind_string(b, item, "type", sub, &s->type))
            return false;
        snprintf(sub, sizeof(sub), "%s.path", path);
        if (!bind_string(b, item, "path", sub, &s->path))
            return false;
        snprintf(sub, sizeof(sub), "%s.url", path);
        if (!bind_string(b, item, "url", sub, &s->url))
            return false;
        snprintf(sub, sizeof(sub), "%s.queue_records", path);
        if (!bind_u32(b, item, "queue_records", sub, 16, 1u << 22, &s->queue_records))
            return false;
        snprintf(sub, sizeof(sub), "%s.queue_bytes", path);
        {
            size_t qb = (size_t)s->queue_bytes;
            if (!bind_size(b, item, "queue_bytes", sub, 64u << 10, 1024u << 20, &qb))
                return false;
            s->queue_bytes = qb;
        }
        snprintf(sub, sizeof(sub), "%s.batch_bytes", path);
        {
            size_t bb = (size_t)s->batch_bytes;
            if (!bind_size(b, item, "batch_bytes", sub, 1024, 64u << 20, &bb))
                return false;
            s->batch_bytes = bb;
        }
        snprintf(sub, sizeof(sub), "%s.batch_entries", path);
        if (!bind_u32(b, item, "batch_entries", sub, 1, 100000, &s->batch_entries))
            return false;
        snprintf(sub, sizeof(sub), "%s.batch_timeout", path);
        if (!bind_duration(b, item, "batch_timeout", sub, 10, 600000, &s->batch_timeout_ms))
            return false;
        snprintf(sub, sizeof(sub), "%s.batches_in_flight", path);
        if (!bind_u32(b, item, "batches_in_flight", sub, 1, CONFIG_MAX_IN_FLIGHT,
                      &s->batches_in_flight))
            return false;
        settle_queue(s);
        snprintf(sub, sizeof(sub), "%s.max_push_bytes", path);
        {
            size_t mp = (size_t)s->max_push_bytes;
            if (!bind_size(b, item, "max_push_bytes", sub, 64u << 10, 1024u << 20, &mp))
                return false;
            s->max_push_bytes = mp;
        }
        snprintf(sub, sizeof(sub), "%s.tenant", path);
        if (!bind_string(b, item, "tenant", sub, &s->tenant))
            return false;
        if (s->tenant) {
            /* The tenant becomes a header value. A line break in it would
             * start a second header, and http.c would refuse every send. */
            const char *bad = header_value_fault(s->tenant);
            if (bad) {
                berr(b, item->line, "%s: %s", sub, bad);
                return false;
            }
        }
        snprintf(sub, sizeof(sub), "%s.tenant_from", path);
        if (!bind_string(b, item, "tenant_from", sub, &s->tenant_from))
            return false;
        snprintf(sub, sizeof(sub), "%s.ca_file", path);
        if (!bind_string(b, item, "ca_file", sub, &s->ca_file))
            return false;
        snprintf(sub, sizeof(sub), "%s.insecure", path);
        if (!bind_bool(b, item, "insecure", sub, &s->insecure))
            return false;
        snprintf(sub, sizeof(sub), "%s.structured_metadata", path);
        if (!bind_bool(b, item, "structured_metadata", sub, &s->structured_metadata))
            return false;
        snprintf(sub, sizeof(sub), "%s.timeout", path);
        if (!bind_duration(b, item, "timeout", sub, 100, 600000, &s->timeout_ms))
            return false;
        snprintf(sub, sizeof(sub), "%s.idle_timeout", path);
        if (!bind_duration(b, item, "idle_timeout", sub, 100, 3600000, &s->idle_timeout_ms))
            return false;
        snprintf(sub, sizeof(sub), "%s.labels", path);
        if (!bind_labels(b, item, sub, &s->labels))
            return false;
        snprintf(sub, sizeof(sub), "%s.label_fields", path);
        if (!bind_label_fields(b, item, sub, s))
            return false;
        snprintf(sub, sizeof(sub), "%s.project", path);
        if (!bind_string(b, item, "project", sub, &s->project))
            return false;
        snprintf(sub, sizeof(sub), "%s.cluster", path);
        if (!bind_string(b, item, "cluster", sub, &s->cluster))
            return false;
        snprintf(sub, sizeof(sub), "%s.location", path);
        if (!bind_string(b, item, "location", sub, &s->location))
            return false;
        snprintf(sub, sizeof(sub), "%s.static_labels", path);
        if (!bind_kv_map(b, item, "static_labels", sub, s->static_labels,
                         &s->static_label_count, SINK_MAX_STATIC_LABELS))
            return false;
        snprintf(sub, sizeof(sub), "%s.metadata_endpoint", path);
        if (!bind_string(b, item, "metadata_endpoint", sub, &s->metadata_endpoint))
            return false;

        snprintf(sub, sizeof(sub), "%s.index", path);
        if (!bind_string(b, item, "index", sub, &s->index))
            return false;
        snprintf(sub, sizeof(sub), "%s.pipeline", path);
        if (!bind_string(b, item, "pipeline", sub, &s->pipeline))
            return false;
        snprintf(sub, sizeof(sub), "%s.username", path);
        if (!bind_string(b, item, "username", sub, &s->username))
            return false;
        snprintf(sub, sizeof(sub), "%s.password_file", path);
        if (!bind_string(b, item, "password_file", sub, &s->password_file))
            return false;
        snprintf(sub, sizeof(sub), "%s.api_key_file", path);
        if (!bind_string(b, item, "api_key_file", sub, &s->api_key_file))
            return false;
        snprintf(sub, sizeof(sub), "%s.document_ids", path);
        if (!bind_bool(b, item, "document_ids", sub, &s->document_ids))
            return false;

        snprintf(sub, sizeof(sub), "%s.headers", path);
        if (!bind_kv_map(b, item, "headers", sub, s->headers, &s->header_count,
                         SINK_MAX_HEADERS))
            return false;
        snprintf(sub, sizeof(sub), "%s.header_file", path);
        if (!bind_string(b, item, "header_file", sub, &s->header_file))
            return false;
        snprintf(sub, sizeof(sub), "%s.resource_attributes", path);
        if (!bind_kv_map(b, item, "resource_attributes", sub, s->resource_attributes,
                         &s->resource_attr_count, SINK_MAX_RESOURCE_ATTRS))
            return false;

        snprintf(sub, sizeof(sub), "%s.body", path);
        const char *body = nullptr;
        if (!bind_string(b, item, "body", sub, &body))
            return false;
        if (body) {
            if (strcmp(body, "line") == 0) {
                s->body_mode = SINK_BODY_LINE;
            } else if (strcmp(body, "message") == 0) {
                s->body_mode = SINK_BODY_MESSAGE;
            } else if (strcmp(body, "none") == 0) {
                s->body_mode = SINK_BODY_NONE;
            } else {
                berr(b, item->line,
                     "%s.body \"%s\" is not known; \"line\", \"message\" and \"none\" are", path,
                     body);
                return false;
            }
        }

        snprintf(sub, sizeof(sub), "%s.compression", path);
        const char *compression = nullptr;
        if (!bind_string(b, item, "compression", sub, &compression))
            return false;
        if (compression) {
            if (strcmp(compression, "gzip") == 0) {
                s->compression = SINK_COMPRESS_GZIP;
            } else if (strcmp(compression, "lz4") == 0) {
                s->compression = SINK_COMPRESS_LZ4;
            } else if (strcmp(compression, "none") == 0) {
                s->compression = SINK_COMPRESS_NONE;
            } else {
                berr(b, item->line,
                     "%s.compression \"%s\" is not known; \"gzip\", \"lz4\" and \"none\" are",
                     path, compression);
                return false;
            }
        }

        /* `transport` takes a name instead of a bool, so that the config
         * names the transport it uses. The name other than "grpc" depends on
         * the type bound above: "rest" for Cloud Logging, "http" for OTLP. */
        snprintf(sub, sizeof(sub), "%s.transport", path);
        const char *transport = nullptr;
        if (!bind_string(b, item, "transport", sub, &transport))
            return false;
        if (transport) {
            const char *other = s->type && strcmp(s->type, "otlp") == 0 ? "http" : "rest";
            if (strcmp(transport, "grpc") == 0) {
                s->grpc = true;
            } else if (strcmp(transport, other) != 0) {
                berr(b, item->line, "%s.transport \"%s\" is not known; \"%s\" and \"grpc\" are",
                     path, transport, other);
                return false;
            }
        }

        if (!s->name || !s->type) {
            berr(b, item->line, "%s needs both a name and a type", path);
            return false;
        }
        /* lz4 is an OTLP/HTTP Content-Encoding. gRPC receivers accept gzip,
         * and Elasticsearch accepts gzip or deflate, so lz4 would fail every
         * request to them. */
        if (s->compression == SINK_COMPRESS_LZ4 && strcmp(s->type, "otlp") != 0) {
            berr(b, item->line, "%s.compression lz4 is for an otlp sink; this one takes \"gzip\" "
                                "or \"none\"",
                 path);
            return false;
        }
        if (s->compression == SINK_COMPRESS_LZ4 && s->grpc) {
            berr(b, item->line,
                 "%s.compression lz4 is for transport http; over gRPC it is \"gzip\" or \"none\"",
                 path);
            return false;
        }
        if (strlen(s->name) >= CONFIG_NAME_MAX) {
            berr(b, item->line, "%s.name must be shorter than %d characters", path,
                 CONFIG_NAME_MAX);
            return false;
        }
        if (!config_sink_name_ok(s->name, strlen(s->name))) {
            berr(b, item->line, "%s.name \"%s\" cannot be named everywhere a sink is: letters, "
                                "digits, '.', '_' and '-' only, and not \"none\"",
                 path, s->name);
            return false;
        }
        bool is_stdout = strcmp(s->type, "stdout") == 0;
        bool is_loki   = strcmp(s->type, "loki") == 0;
        bool is_gcp    = strcmp(s->type, "cloud_logging") == 0;
        bool is_es     = strcmp(s->type, "elasticsearch") == 0;
        bool is_otlp   = strcmp(s->type, "otlp") == 0;
        if (!is_stdout && !is_loki && !is_gcp && !is_es && !is_otlp) {
            berr(b, item->line,
                 "%s.type \"%s\" is not implemented yet; \"stdout\", \"loki\", "
                 "\"cloud_logging\", \"elasticsearch\" and \"otlp\" are available",
                 path, s->type);
            return false;
        }
        if (is_loki && !s->url) {
            berr(b, item->line, "%s is a loki sink and needs a url", path);
            return false;
        }
        if (s->tenant_from && !loki_tenant_from_ok(b, item->line, path, s, is_loki))
            return false;
        if (is_stdout && s->batches_in_flight > 1) {
            /* A stdout sink writes each record as it arrives, so there is no
             * round trip to overlap. */
            berr(b, item->line, "%s.batches_in_flight is for a sink that sends over a network; "
                                "a stdout sink has no batches",
                 path);
            return false;
        }
        if (is_es) {
            if (!s->url) {
                berr(b, item->line, "%s is an elasticsearch sink and needs a url", path);
                return false;
            }
            /* Compile the template and discard it, so that a bad template
             * fails the load and `logagent -t`. */
            es_index  ix;
            char      why[CONFIG_ERROR_MAX];
            if (!es_index_compile(&ix, s->index, why, sizeof(why))) {
                berr(b, item->line, "%s.index: %s", path, why);
                return false;
            }
            es_index_free(&ix);
            /* A username without a password file, or the reverse, cannot
             * authenticate. */
            if ((s->username != nullptr) != (s->password_file != nullptr)) {
                berr(b, item->line, "%s needs username and password_file together, or neither",
                     path);
                return false;
            }
            for (uint32_t k = 0; k < s->label_field_count; k++) {
                if (es_field_reserved(s->label_fields[k])) {
                    berr(b, item->line,
                         "%s.label_fields: \"%s\" is a name this sink already writes; "
                         "promoting a field to it makes a document Elasticsearch refuses, and "
                         "a refusal it will repeat is a document lost",
                         path, s->label_fields[k]);
                    return false;
                }
            }
            if (s->api_key_file && s->username) {
                berr(b, item->line,
                     "%s sets both api_key_file and username; a request carries one "
                     "authorization, so choose",
                     path);
                return false;
            }
        }
        if (is_otlp) {
            if (!s->url) {
                berr(b, item->line, "%s is an otlp sink and needs a url", path);
                return false;
            }
            /* CR or LF would split the request. See header_name_fault(). */
            for (uint32_t k = 0; k < s->header_count; k++) {
                const char *bad = header_name_fault(s->headers[k].name);
                if (!bad)
                    bad = header_value_fault(s->headers[k].value);
                if (bad) {
                    berr(b, item->line, "%s.headers.%s: %s", path, s->headers[k].name, bad);
                    return false;
                }
            }
        }
        /* Parse the url the way the sink will, so that `logagent -t` reports
         * what startup would. Credentials before the host are an error and
         * are not stripped, because no sink sends them and the url is logged.
         * The error names the setting, not its value. */
        if (s->url) {
            if (url_has_userinfo(s->url)) {
                berr(b, item->line,
                     "%s.url has credentials before the host, which no sink sends from a url "
                     "and the agent's log would show; elasticsearch takes them as username "
                     "and password_file, otlp as a header",
                     path);
                return false;
            }
            bool     tls;
            uint16_t port;
            char     host[256], upath[512];
            if (!http_parse_url(s->url, &tls, host, sizeof(host), &port, upath, sizeof(upath))) {
                berr(b, item->line,
                     "%s.url is not one this agent can use: http:// or https://, a host, and "
                     "an optional port and path of up to 511 bytes",
                     path);
                return false;
            }
        }
#if !LOGAGENT_HAVE_TLS
        /* A build without TLS rejects an https endpoint instead of sending
         * logs unencrypted. Checked here so that `logagent -t` reports it
         * too. */
        if (s->url && strncmp(s->url, "https://", 8) == 0) {
            berr(b, item->line,
                 "%s uses https, but this build has no TLS support (build with TLS=1)", path);
            return false;
        }
        /* Cloud Logging accepts only https, so a build without TLS cannot
         * have this sink. */
        if (is_gcp && !s->url) {
            berr(b, item->line,
                 "%s is a cloud_logging sink, which needs TLS; this build has none "
                 "(build with TLS=1)",
                 path);
            return false;
        }
#endif
        /* This is an error, not a fallback to the other transport, because
         * the sink would still deliver and nobody would notice the change. */
        if (s->grpc && !grpc_available()) {
            berr(b, item->line,
                 "%s.transport is grpc, which this build cannot speak (build with H2=1)", path);
            return false;
        }
        /* A field in label_fields cannot use a name that the Cloud Logging
         * sink already writes into the entry's labels: the workload keys and
         * the agent's marks. With a duplicate key, one of the values is
         * silently lost. */
        if (is_gcp) {
            static const char *const TAKEN[] = {
                RECORD_MARK_TRUNCATED, RECORD_MARK_REASSEMBLED, RECORD_MARK_JOINED,
            };
            for (uint32_t k = 0; k < s->label_field_count; k++) {
                const char *bad = nullptr;
                for (unsigned d = 0; d < WL_COUNT && !bad; d++)
                    if (strcmp(s->label_fields[k], WORKLOAD_KEYS[d]) == 0)
                        bad = s->label_fields[k];
                for (size_t j = 0; j < _Countof(TAKEN) && !bad; j++)
                    if (strcmp(s->label_fields[k], TAKEN[j]) == 0)
                        bad = s->label_fields[k];
                if (bad) {
                    berr(b, item->line,
                         "%s.label_fields: \"%s\" is a label this sink already writes; two of "
                         "the same name in one entry is one of them silently winning",
                         path, bad);
                    return false;
                }
            }
        }
        if (is_loki) {
            /* A field in label_fields may not repeat a stream label, because
             * Loki rejects the push. Other sinks write the stream labels apart
             * from these fields. */
            for (uint32_t k = 0; k < s->label_field_count; k++) {
                if (sink_label_bit_named(s->label_fields[k]) & s->labels) {
                    berr(b, item->line,
                         "%s.label_fields: \"%s\" is already a stream label of this sink; a "
                         "label cannot be named twice",
                         path, s->label_fields[k]);
                    return false;
                }
            }
        }
        if (is_loki && s->labels == 0) {
            berr(b, item->line,
                 "%s.labels is empty; Loki needs at least one stream label", path);
            return false;
        }
        if (s->static_label_count && !is_loki && !is_es) {
            berr(b, item->line,
                 "%s.static_labels is for a loki or an elasticsearch sink%s", path,
                 is_otlp ? "; an otlp sink takes resource_attributes" : "");
            return false;
        }
        if (s->cluster && is_stdout) {
            berr(b, item->line,
                 "%s.cluster is for a loki, an elasticsearch, an otlp or a cloud_logging "
                 "sink; a stdout sink writes none",
                 path);
            return false;
        }
        if (is_otlp) {
            /* A Resource has each attribute once. If there were two, the
             * receiver would decide which one to keep. */
            static const char *const WRITTEN[] = {
                OTLP_RES_K8S_NAMESPACE, OTLP_RES_K8S_POD,      OTLP_RES_K8S_POD_UID,
                OTLP_RES_K8S_CONTAINER, OTLP_RES_K8S_NODE,     OTLP_RES_SERVICE_NAME,
                OTLP_RES_SERVICE_NS,    OTLP_RES_SERVICE_INST, OTLP_RES_COMPONENT,
            };
            for (uint32_t k = 0; k < s->resource_attr_count; k++) {
                const char *attr = s->resource_attributes[k].name;
                if (s->cluster && strcmp(attr, OTLP_RES_K8S_CLUSTER) == 0) {
                    berr(b, item->line,
                         "%s.resource_attributes: \"%s\" is what %s.cluster is written as; "
                         "name the cluster once",
                         path, attr, path);
                    return false;
                }
                for (size_t w = 0; w < _Countof(WRITTEN); w++)
                    if (strcmp(attr, WRITTEN[w]) == 0) {
                        berr(b, item->line,
                             "%s.resource_attributes: \"%s\" is an attribute the sink writes "
                             "itself, from the pod; a Resource has each once",
                             path, attr);
                        return false;
                    }
            }
        }
        if (is_loki || is_es) {
            /* The cluster name and the static labels are on every record. A
             * name that Loki rejects, or one that the sink already writes,
             * would fail every push. */
            static const char *const TAKEN[] = {
                "cluster", "severity", RECORD_MARK_TRUNCATED, RECORD_MARK_REASSEMBLED,
                RECORD_MARK_JOINED,
            };
            const char *bad  = s->cluster ? static_value_fault(s->cluster) : nullptr;
            size_t      text = s->cluster ? static_label_text("cluster", s->cluster) : 0;
            if (bad) {
                berr(b, item->line, "%s.cluster %s", path, bad);
                return false;
            }
            for (uint32_t k = 0; k < s->static_label_count; k++) {
                const char *name = s->static_labels[k].name;
                if (!record_name_is_plain(name, strlen(name))) {
                    berr(b, item->line,
                         "%s.static_labels: \"%s\" is not a usable label name; use lowercase "
                         "letters, digits and underscores, starting with a letter",
                         path, name);
                    return false;
                }
                if ((bad = static_value_fault(s->static_labels[k].value))) {
                    berr(b, item->line, "%s.static_labels.%s %s", path, name, bad);
                    return false;
                }
                text += static_label_text(name, s->static_labels[k].value);
                if (!is_loki)
                    continue;
                bool taken = sink_label_bit_named(name) != 0;
                for (size_t j = 0; j < _Countof(TAKEN) && !taken; j++)
                    taken = strcmp(name, TAKEN[j]) == 0;
                if (taken) {
                    berr(b, item->line,
                         "%s.static_labels: \"%s\" is a name this sink already writes; a "
                         "label cannot be named twice",
                         path, name);
                    return false;
                }
            }
            for (uint32_t k = 0; is_loki && k < s->label_field_count; k++) {
                bool twice = s->cluster && strcmp(s->label_fields[k], "cluster") == 0;
                for (uint32_t j = 0; j < s->static_label_count && !twice; j++)
                    twice = strcmp(s->label_fields[k], s->static_labels[j].name) == 0;
                if (twice) {
                    berr(b, item->line,
                         "%s.label_fields: \"%s\" is already a label every record of this "
                         "sink carries; a label cannot be named twice",
                         path, s->label_fields[k]);
                    return false;
                }
            }
            if (is_loki && text > SINK_STATIC_LABELS_TEXT) {
                berr(b, item->line,
                     "%s: cluster and static_labels come to %zu bytes of every stream's "
                     "label set; %zu is what they may take of it",
                     path, text, SINK_STATIC_LABELS_TEXT);
                return false;
            }
        }
        for (uint32_t k = 0; k < i; k++) {
            if (strcmp(b->c->sinks[k].name, s->name) == 0) {
                berr(b, item->line, "two sinks are named \"%s\"", s->name);
                return false;
            }
        }
        b->c->sink_count++;
    }

    /* See sink_config.lift_nulls. */
    for (uint32_t k = 0; k < b->c->sink_count; k++)
        b->c->sinks[k].lift_nulls = b->c->json.lift_nulls;
    return true;
}

/* Binds a list in the `routes:` format: ordered rules, each with a match and
 * an action, where the first match wins. The file's routing table and the
 * documents that the control plane pushes both use it, so they have the same
 * match syntax and errors.
 *
 * `src` controls two differences. First, an empty match matches every
 * record. That is the catch-all at the end of the file's table. A pushed
 * table is checked before the file's, so a catch-all there would hide the
 * whole file, and a pushed rule must test something. Second, only the
 * file's rules get a priority from their position. */
static bool bind_route_list(binder *b, yaml_node *n, const char *what, route_source src,
                            route_table *out)
{
    bool allow_catchall = src == ROUTE_FROM_CONFIG;

    if (!want_kind(b, n, YAML_SEQ, what))
        return false;

    out->rules = nullptr;
    out->count = 0;
    if (n->u.seq.count == 0)
        return true; /* the caller decides whether an empty list is allowed */

    route_rule *rules = arena_calloc(&b->c->arena, n->u.seq.count * sizeof(*rules));
    if (!rules) {
        berr(b, n->line, "out of memory");
        return false;
    }

    for (uint32_t i = 0; i < n->u.seq.count; i++) {
        yaml_node *item = n->u.seq.items[i];
        char       path[48];
        snprintf(path, sizeof(path), "%s[%u]", what, i);
        if (!want_kind(b, item, YAML_MAP, path))
            return false;

        char sub[80];
        rules[i].line   = item->line;
        rules[i].source = src;
        rules[i].origin = nullptr;

        /* A file rule gets a priority from its position, so the file order
         * is the evaluation order. A pushed rule sets its own priority.
         * Without one, its priority is 0 and it goes first. */
        if (allow_catchall) {
            rules[i].priority = (i + 1) * ROUTE_PRIORITY_STEP;
        } else {
            /* A compiled LogConfig rule always has a priority. A missing
             * priority is a bug in the compiler, and 0 would put the rule
             * among the overrides. Its origin names the resource, so that a
             * drop can be traced to it. */
            if (src == ROUTE_FROM_LOGCONFIG) {
                if (!yaml_map_get(item, "priority")) {
                    berr(b, item->line, "%s has no priority; a compiled rule must say its tier",
                         path);
                    return false;
                }
                snprintf(sub, sizeof(sub), "%s.origin", path);
                if (!bind_string(b, item, "origin", sub, &rules[i].origin))
                    return false;
            }
            snprintf(sub, sizeof(sub), "%s.priority", path);
            /* A compiled rule's priority lies between the overrides (from 0)
             * and the file's table (from ROUTE_PRIORITY_STEP). A value in
             * either of those ranges is an error. */
            if (!bind_u32(b, item, "priority", sub, src == ROUTE_FROM_LOGCONFIG ? 1 : 0,
                          src == ROUTE_FROM_LOGCONFIG ? ROUTE_PRIORITY_STEP - 1 : UINT32_MAX,
                          &rules[i].priority))
                return false;
        }

        snprintf(sub, sizeof(sub), "%s.match", path);
        if (!bind_match(b, item, "match", sub, &rules[i].match))
            return false;
        if (!route_rule_ready(&rules[i], &b->c->arena)) {
            berr(b, item->line, "out of memory");
            return false;
        }

        if (!allow_catchall && !match_rule_is_specific(&rules[i].match)) {
            berr(b, item->line,
                 "%s matches everything: an override is evaluated before the configured routes, "
                 "so this one would shadow all of them. Say what it applies to.",
                 path);
            return false;
        }

        yaml_node *action = yaml_map_get(item, "action");
        yaml_node *sinks  = yaml_map_get(item, "sinks");

        if (action) {
            const char *s;
            if (!yaml_as_string(action, &s) || strcmp(s, "drop") != 0) {
                berr(b, action->line, "%s.action may only be \"drop\"", path);
                return false;
            }
            if (sinks) {
                berr(b, action->line, "%s sets both action and sinks", path);
                return false;
            }
            rules[i].drop = true;
            continue;
        }

        if (!sinks) {
            berr(b, item->line, "%s must name sinks, or set action: drop", path);
            return false;
        }
        snprintf(sub, sizeof(sub), "%s.sinks", path);
        if (!want_kind(b, sinks, YAML_SEQ, sub))
            return false;
        if (sinks->u.seq.count == 0) {
            berr(b, sinks->line, "%s.sinks is empty; use action: drop to say so plainly", path);
            return false;
        }

        for (uint32_t k = 0; k < sinks->u.seq.count; k++) {
            yaml_node  *item_sink = sinks->u.seq.items[k];
            const char *name;
            if (!yaml_as_string(item_sink, &name)) {
                berr(b, item_sink->line, "%s.sinks entries must be sink names", path);
                return false;
            }
            int idx = config_sink_index(b->c, name);
            if (idx < 0) {
                if (b->sinks_unknown)
                    continue;
                berr(b, item_sink->line, "%s names sink \"%s\", which is not configured", path,
                     name);
                return false;
            }
            rules[i].sinks |= 1u << (unsigned)idx;
        }
    }

    out->rules = rules;
    out->count = n->u.seq.count;
    return true;
}

static bool bind_routes(binder *b, yaml_node *root)
{
    yaml_node *n = yaml_map_get(root, "routes");
    if (!n)
        return true;
    if (n->kind == YAML_SEQ && n->u.seq.count == 0) {
        berr(b, n->line, "routes must not be empty; write \"- match: {}\" for a catch-all");
        return false;
    }
    return bind_route_list(b, n, "routes", ROUTE_FROM_CONFIG, &b->c->routes);
}

/* ------------------------------------------------------------------ edit --
 *
 *     edit:
 *       - match: { container: api }
 *         remove: [trace_flags, "debug_*"]
 *         rename: { usr: user }
 *         set:    { team: payments }
 *
 * See edit.h. `remove` takes field names or patterns over the names.
 * `rename` and `set` take exact field names. */

/* Returns true if s is a valid field name for an edit rule. It may be as long
 * as a key parsed from a line (PARSE_MAX_KEY_BYTES), and must not contain a
 * control character that a terminal would act on. */
static bool edit_name_ok(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > PARSE_MAX_KEY_BYTES)
        return false;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)s[i] < 0x20 || s[i] == 0x7f)
            return false;
    return true;
}

static bool edit_step(binder *b, int line, const char *path, edit_rule *r, cond_insn step)
{
    if (r->act_count == EDIT_MAX_ACTS) {
        berr(b, line, "%s removes, renames and sets more than %u fields; write a second rule",
             path, EDIT_MAX_ACTS);
        return false;
    }
    r->acts[r->act_count++] = step;
    return true;
}

static bool bind_edit_rule(binder *b, yaml_node *item, const char *path, edit_rule *r)
{
    arena *a = &b->c->arena;
    char   sub[96];

    snprintf(sub, sizeof(sub), "%s.match", path);
    if (!bind_match(b, item, "match", sub, &r->match))
        return false;
    r->line = item->line;
    r->acts = arena_calloc(a, EDIT_MAX_ACTS * sizeof(*r->acts));
    if (!r->acts) {
        berr(b, item->line, "out of memory");
        return false;
    }

    yaml_node *remove = yaml_map_get(item, "remove");
    yaml_node *rename = yaml_map_get(item, "rename");
    yaml_node *set    = yaml_map_get(item, "set");
    yaml_node *sev    = yaml_map_get(item, "severity");
    yaml_node *unset  = yaml_map_get(item, "default_severity");
    if (!remove && !rename && !set && !sev && !unset) {
        berr(b, item->line,
             "%s does nothing: it takes remove, rename, set, severity or default_severity",
             path);
        return false;
    }
    /* `severity` replaces any severity, and `default_severity` sets one only
     * where there is none. With both, default_severity could never apply. */
    if (sev && unset) {
        berr(b, unset->line, "%s takes severity or default_severity, not both", path);
        return false;
    }

    if (remove) {
        snprintf(sub, sizeof(sub), "%s.remove", path);
        if (!want_kind(b, remove, YAML_SEQ, sub))
            return false;
        for (uint32_t i = 0; i < remove->u.seq.count; i++) {
            const char *s;
            if (!yaml_as_string(remove->u.seq.items[i], &s) || !*s) {
                berr(b, remove->u.seq.items[i]->line,
                     "%s[%u] must be the name of a field, or a pattern over names", sub, i);
                return false;
            }
            if (!edit_name_ok(s)) {
                berr(b, remove->u.seq.items[i]->line,
                     "%s[%u] can be the name of no field, nor a pattern over names: 1 to %d "
                     "bytes, with no control character among them",
                     sub, i, PARSE_MAX_KEY_BYTES);
                return false;
            }
            glob_plan *g = arena_calloc(a, sizeof(*g));
            if (!g || !glob_plan_make(g, a, s)) {
                berr(b, remove->line, "out of memory");
                return false;
            }
            /* A pattern without wildcards is an exact name. */
            cond_insn step = g->kind == GLOB_PLAN_EXACT
                                 ? (cond_insn){ .op  = EDIT_REMOVE,
                                                .key = g->head,
                                                .n   = (uint16_t)g->head_len }
                                 : (cond_insn){ .op = EDIT_REMOVE_GLOB, .arg = g };
            if (!edit_step(b, remove->line, path, r, step))
                return false;
        }
    }

    if (rename) {
        snprintf(sub, sizeof(sub), "%s.rename", path);
        if (!want_kind(b, rename, YAML_MAP, sub))
            return false;
        for (const yaml_pair *e = rename->u.map.first; e; e = e->next) {
            /* Call yaml_map_get() because it marks the pair used. See
             * bind_kv_map(). */
            yaml_node  *v = yaml_map_get(rename, e->key);
            const char *to;
            if (!edit_name_ok(e->key)) {
                berr(b, e->line,
                     "%s: \"%.40s\" can be the name of no field: 1 to %d bytes, with no "
                     "control character among them",
                     sub, e->key, PARSE_MAX_KEY_BYTES);
                return false;
            }
            if (!v || !yaml_as_string(v, &to) || !edit_name_ok(to)) {
                berr(b, e->line,
                     "%s: \"%s\" must be given a name of 1 to %d bytes, with no control "
                     "character in it",
                     sub, e->key, PARSE_MAX_KEY_BYTES);
                return false;
            }
            if (strcmp(e->key, to) == 0) {
                berr(b, e->line, "%s renames \"%s\" to the name it has", sub, e->key);
                return false;
            }
            /* Renames apply in order. A rename that gives a value back its
             * earlier name, as in (a: b, b: a), does not move the value, and
             * the values that the names in between held are lost. It is not a
             * swap. */
            const char *was = e->key;
            for (uint16_t k = r->act_count; k-- > 0;) {
                const cond_insn *up = &r->acts[k];
                if (up->op != EDIT_RENAME)
                    break;
                const edit_text *named = up->arg;
                if (named->len == strlen(was) && memcmp(named->s, was, named->len) == 0)
                    was = up->key; /* NUL-terminated, a key from the file */
            }
            if (was != e->key && strcmp(was, to) == 0) {
                berr(b, e->line,
                     "%s: \"%s\" comes back to the name it had, and what the names between "
                     "held is lost; a swap takes a spare name (a: spare, b: a, spare: b)",
                     sub, to);
                return false;
            }
            edit_text *t = arena_calloc(a, sizeof(*t));
            if (!t) {
                berr(b, e->line, "out of memory");
                return false;
            }
            *t = (edit_text){ .s = to, .len = (uint32_t)strlen(to) };
            if (!edit_step(b, e->line, path, r,
                           (cond_insn){ .op    = EDIT_RENAME,
                                        .key   = e->key,
                                        .n     = (uint16_t)strlen(e->key),
                                        .arg   = t,
                                        .flags = record_name_is_plain(to, t->len) ? EDIT_F_PLAIN
                                                                                  : 0 }))
                return false;
        }
    }

    if (set) {
        snprintf(sub, sizeof(sub), "%s.set", path);
        if (!want_kind(b, set, YAML_MAP, sub))
            return false;
        for (const yaml_pair *e = set->u.map.first; e; e = e->next) {
            yaml_node  *v = yaml_map_get(set, e->key);
            const char *val;
            if (!edit_name_ok(e->key)) {
                berr(b, e->line,
                     "%s: \"%s\" cannot name a field: 1 to %d bytes, with no control "
                     "character among them",
                     sub, e->key, PARSE_MAX_KEY_BYTES);
                return false;
            }
            if (!v || !yaml_as_string(v, &val)) {
                berr(b, e->line, "%s.%s must be a value", sub, e->key);
                return false;
            }
            /* A set value may be no longer than a value parsed from a line,
             * which is limited by parse.json.max_field_bytes. */
            if (strlen(val) > b->c->json.max_field_bytes) {
                berr(b, e->line,
                     "%s.%s is %zu bytes, and parse.json.max_field_bytes lets a field have %zu",
                     sub, e->key, strlen(val), b->c->json.max_field_bytes);
                return false;
            }
            edit_text *t = arena_calloc(a, sizeof(*t));
            if (!t) {
                berr(b, e->line, "out of memory");
                return false;
            }
            *t           = (edit_text){ .s = val, .len = (uint32_t)strlen(val) };
            size_t n     = strlen(e->key);
            if (!edit_step(b, e->line, path, r,
                           (cond_insn){ .op    = EDIT_SET,
                                        .key   = e->key,
                                        .n     = (uint16_t)n,
                                        .arg   = t,
                                        .flags = record_name_is_plain(e->key, n) ? EDIT_F_PLAIN
                                                                                 : 0 }))
                return false;
        }
    }

    /* Add the severity step after the field steps. The order does not
     * matter, because this step changes no field, and all of a rule's tests
     * run before any of its actions. */
    if (sev || unset) {
        yaml_node   *v = sev ? sev : unset;
        const char  *s;
        log_severity to;
        if (!yaml_as_string(v, &s) || !log_severity_parse(s, strlen(s), &to) ||
            to == LOG_SEV_UNKNOWN) {
            berr(b, v->line, "%s.%s is not a severity: \"%s\"", path,
                 sev ? "severity" : "default_severity",
                 v->kind == YAML_SCALAR ? v->u.scalar.s : "");
            return false;
        }
        if (!edit_step(b, v->line, path, r,
                       (cond_insn){ .op    = EDIT_SEVERITY,
                                    .n     = (uint16_t)to,
                                    .flags = unset ? EDIT_F_UNSET : 0 }))
            return false;
    }

    if (r->act_count == 0) {
        berr(b, item->line, "%s does nothing: its remove, rename and set are all empty", path);
        return false;
    }
    if (!edit_rule_ready(r, a)) {
        berr(b, item->line, "out of memory");
        return false;
    }
    return true;
}

/* Returns true if a rule in the table sets this field or renames a field to
 * it. */
static bool edit_makes(const edit_table *t, const char *key, size_t len)
{
    for (uint32_t i = 0; i < t->count; i++)
        for (uint16_t k = 0; k < t->rules[i].act_count; k++) {
            const cond_insn *s = &t->rules[i].acts[k];
            if (s->op == EDIT_SET && s->n == len && memcmp(s->key, key, len) == 0)
                return true;
            const edit_text *to = s->op == EDIT_RENAME ? s->arg : nullptr;
            if (to && to->len == len && memcmp(to->s, key, len) == 0)
                return true;
        }
    return false;
}

/* Checks that no rule removes or renames a severity, time or message key.
 * The parser never makes a field from such a key (parse.h), so removing or
 * renaming it finds nothing. This is an error unless a rule in the table
 * creates a field with that name. */
static bool edit_names_are_fields(binder *b, const yaml_node *n, const edit_table *t)
{
    const json_parse_config *jc = &b->c->json;
    const struct {
        const char *const *keys;
        uint32_t           count;
        const char        *list, *what;
    } ROLES[] = {
        { jc->severity_keys, jc->severity_key_count, "severity_keys", "severity" },
        { jc->time_keys, jc->time_key_count, "time_keys", "time" },
        { jc->message_keys, jc->message_key_count, "message_keys", "message" },
    };
    for (uint32_t i = 0; i < t->count; i++)
        for (uint16_t k = 0; k < t->rules[i].act_count; k++) {
            const cond_insn *s = &t->rules[i].acts[k];
            if (s->op != EDIT_REMOVE && s->op != EDIT_RENAME)
                continue;
            for (size_t role = 0; role < _Countof(ROLES); role++)
                for (uint32_t j = 0; j < ROLES[role].count; j++) {
                    const char *key = ROLES[role].keys[j];
                    if (strlen(key) != s->n || memcmp(key, s->key, s->n) != 0 ||
                        edit_makes(t, key, s->n))
                        continue;
                    berr(b, n->u.seq.items[i]->line,
                         "edit[%u] %s \"%s\", which is one of parse.json.%s: the parser "
                         "takes it as the record's %s and it is never a field",
                         i, s->op == EDIT_REMOVE ? "removes" : "renames", key,
                         ROLES[role].list, ROLES[role].what);
                    return false;
                }
        }
    return true;
}

static bool bind_edit(binder *b, yaml_node *root)
{
    yaml_node *n = yaml_map_get(root, "edit");
    if (!n)
        return true;
    if (!want_kind(b, n, YAML_SEQ, "edit"))
        return false;
    if (n->u.seq.count > EDIT_MAX_RULES) {
        berr(b, n->line, "edit takes at most %u rules", EDIT_MAX_RULES);
        return false;
    }
    edit_table *t = &b->c->edit;
    if (n->u.seq.count == 0)
        return true;
    t->rules = arena_calloc(&b->c->arena, n->u.seq.count * sizeof(*t->rules));
    if (!t->rules) {
        berr(b, n->line, "out of memory");
        return false;
    }
    for (uint32_t i = 0; i < n->u.seq.count; i++) {
        yaml_node *item = n->u.seq.items[i];
        char       path[32];
        snprintf(path, sizeof(path), "edit[%u]", i);
        if (!want_kind(b, item, YAML_MAP, path) || !bind_edit_rule(b, item, path, &t->rules[i]))
            return false;
    }
    t->count = n->u.seq.count;
    edit_table_ready(t);
    if (!edit_names_are_fields(b, n, t))
        return false;

    /* A record has at most PARSE_MAX_FIELDS fields, and the sinks rely on
     * that limit. The fields parsed from a line plus the fields that the
     * rules add must fit. */
    if (b->c->json.max_fields + t->adds > PARSE_MAX_FIELDS) {
        berr(b, n->line,
             "edit sets %u fields of its own and parse.json.max_fields lets a line have %u: "
             "together they are past the %d a record holds",
             t->adds, b->c->json.max_fields, PARSE_MAX_FIELDS);
        return false;
    }
    return true;
}

/* -------------------------------------------------------------- defaults -- */

/* Returns a new non-zero number for every configuration object built, either
 * a loaded file or a pushed document. Users cache decisions and compare
 * generations to check that the cache still refers to live memory. 0 means
 * "never resolved". All kinds share one sequence, so a generation identifies
 * one object. */
static uint32_t next_generation(void)
{
    static uint32_t g = 0;
    g += 1;
    return g;
}

config *config_defaults(void)
{
    config *c = calloc(1, sizeof(*c));
    if (!c)
        return nullptr;
    arena_init(&c->arena, 16u * 1024u);
    c->generation = next_generation();

    c->input.pods_dir          = "/var/log/pods";
    c->input.start_at_end      = true;
    c->input.collect_self      = false;
    c->input.termination_records = false;
    c->input.skip_unrouted     = true;
    c->input.read_chunk        = 64u * 1024u;
    c->input.max_line_bytes    = 256u * 1024u;
    c->input.max_record_bytes  = 256u * 1024u;
    c->input.max_open_files    = 512;
    /* The most records that one file may have read but not yet acknowledged.
     * It also limits how much of one file a sink gets per round trip, so it
     * must be larger than a batch (1000 entries). At 256 and a 50 ms sink, one
     * container is limited to 5000 lines/s. More costs memory per file for
     * little gain. A config file that does not set it gets a value from its
     * sinks. See inflight_from_sinks(). */
    c->input.inflight_per_file   = INFLIGHT_PER_FILE_MIN_DEFAULT;
    c->input.inflight_from_sinks = true;
    c->input.scan_interval_ms  = 10000;
    /* 100 ms is short compared with the delay a reader notices, because a
     * sink holds a batch for 1 s anyway. It is long compared with the gap
     * between a busy container's lines. The cost is wakeups, about 25 us
     * each. Lines read a few at a time also cost 50% more than lines read in
     * a run, because the caches are cold. At 3,500 lines/s into three sinks
     * the agent uses 7.6 mCPU at 20 ms, 6.5 at 50 ms, 5.3 at 100 ms, and no
     * less at 200 ms. */
    c->input.read_interval_ms  = 100;
    c->input.iteration_budget  = 1024u * 1024u;
    /* Long enough for a writer that is in the middle of a line at rotation.
     * Short enough that a node rotating hundreds of files does not keep
     * their descriptors open for long. */
    c->input.rotated_linger_ms = 2000;
    c->input.max_deleted_bytes = (size_t)1 << 30;

    c->checkpoint.path        = "/var/lib/logagent/positions";
    c->checkpoint.interval_ms = 5000;

    /* The sink queue smooths the flow and holds no backlog. When it is full,
     * the tailer stops reading, and the rest stays in the kubelet's files.
     * It only needs to hold the batch that fills while another batch is in
     * flight. A deeper queue costs memory and does not make the sink faster.
     * 0 means "not set", which gives one batch of the sink's own size, in
     * records and bytes. See settle_queue(). */
    c->buffer.queue_records = 0;
    c->buffer.queue_bytes   = 0;

    c->shutdown.drain_timeout_ms = 5000;

    c->enrich.kubernetes         = true;
    c->enrich.resync_ms          = 10 * 60 * 1000;
    c->enrich.max_labels_per_pod = 32;
    /* 0 means not set, so the role decides. See config_max_pods(). */
    c->enrich.max_pods           = 0;
    c->enrich.startup_grace_ms   = 2000;
    /* source defaults to apiserver, which is 0. */
    c->enrich.control_plane.reconnect_min_ms = 250;
    c->enrich.control_plane.reconnect_max_ms = 30000;

    c->control_plane.listen          = "0.0.0.0:9551";
    c->control_plane.max_subscribers = 256;
    c->control_plane.keepalive_ms    = 20000;
    c->control_plane.subscriber_buffer = 1u << 20;
    /* The default labels for each part of a workload's identity, based on
     * the labels that real pods have. "k8s-app" names the add-ons, and
     * "component" names the static control plane pods. "tier" is not used,
     * because all control plane pods have tier=control-plane, which would
     * merge etcd and the apiserver into one workload. "app" stays first,
     * because moving it would rename existing workloads. */
    static const char *const APP[]       = { "app", "app.kubernetes.io/name", "k8s-app",
                                             "app.kubernetes.io/component", "component" };
    static const char *const INSTANCE[]  = { "app.kubernetes.io/instance", "release" };
    static const char *const COMPONENT[] = { "app.kubernetes.io/component", "component" };

    static const struct {
        workload_dim        dim;
        const char *const  *labels;
        size_t              count;
    } DEFAULTS[] = {
        { WL_APP, APP, _Countof(APP) },
        { WL_INSTANCE, INSTANCE, _Countof(INSTANCE) },
        { WL_COMPONENT, COMPONENT, _Countof(COMPONENT) },
    };
    for (size_t d = 0; d < _Countof(DEFAULTS); d++) {
        label_fallbacks *f = &c->enrich.workload[DEFAULTS[d].dim];
        for (size_t i = 0; i < DEFAULTS[d].count; i++)
            f->labels[f->count++] = DEFAULTS[d].labels[i];
    }
    c->enrich.sink_annotation    = "logagent.dev/sinks";
    c->enrich.workload_metrics   = false;

    c->telemetry.listen = "0.0.0.0:9550";
    c->telemetry.level  = LOG_INFO;
    c->telemetry.instructions = true;

    c->security.landlock = true;
    c->security.seccomp  = true;

    parse_config_defaults(&c->json);
    /* JSON parsing covers a whole line, as in config_parse(). */
    c->json.max_line_bytes = c->input.max_line_bytes;
    parse_config_index(&c->json);

    c->multiline.dflt = multiline_rule_defaults();
    /* c->redact stays zeroed: no keys and no shapes, so masking is off. The
     * operator decides what counts as a secret. A default would only be a
     * guess. */

    c->sinks[0].name             = "stdout";
    c->sinks[0].type             = "stdout";
    c->control_plane.logconfigs.enabled        = true;
    c->control_plane.logconfigs.resync_ms      = 10 * 60 * 1000;
    c->control_plane.logconfigs.status_updates = true;
    c->control_plane.overrides.configmap = "logagent-overrides";
    c->control_plane.overrides.key       = "overrides.yaml";
    c->control_plane.overrides.poll_ms   = 5000;
    c->control_plane.agent_config.key     = "config.yaml";
    c->control_plane.agent_config.poll_ms = 60000;

    c->sinks[0].path             = "-";
    c->sinks[0].batch_bytes      = 1u << 20;
    c->sinks[0].batch_entries    = 1000;
    settle_queue(&c->sinks[0]);
    c->sinks[0].batches_in_flight = 1;
    c->sinks[0].batch_timeout_ms = 1000;
    c->sinks[0].max_push_bytes   = 3u << 20;
    c->sinks[0].timeout_ms       = 30000;
    c->sinks[0].structured_metadata = true;
    c->sinks[0].document_ids        = true;
    c->sinks[0].labels = SINK_LABEL_APP | SINK_LABEL_CONTAINER;
    c->sink_count                = 1;

    /* A catch-all route to the one sink. It is allocated from the arena, so
     * that config_free() stays one arena_free(). Its priority is the same as
     * in a routes list with one rule, so overrides and LogConfig rules also
     * come before it. */
    route_rule *r = arena_calloc(&c->arena, sizeof(*r));
    if (!r || !route_rule_ready(r, &c->arena)) {
        config_free(c);
        return nullptr;
    }
    r->sinks         = 1u;
    r->priority      = ROUTE_PRIORITY_STEP;
    c->routes.rules  = r;
    c->routes.count  = 1;
    /* Build keep_first for the defaults too, because a process without a
     * config file uses them. */
    if (!settle_keep_first(c)) {
        config_free(c);
        return nullptr;
    }
    return c;
}

/* ----------------------------------------------------------------- load -- */

/* Returns how much one file may have in flight when the config does not set
 * it. This is the most that any sink can carry, with all its batches full and
 * in flight, so that one busy container can fill everything its sink may
 * send. The result is at least INFLIGHT_PER_FILE_MIN_DEFAULT and at most
 * INFLIGHT_PER_FILE_MAX. */
static uint32_t inflight_from_sinks(const config *c)
{
    uint64_t most = INFLIGHT_PER_FILE_MIN_DEFAULT;
    for (uint32_t i = 0; i < c->sink_count; i++) {
        uint64_t carries =
            (uint64_t)sink_batch_entries(&c->sinks[i]) * c->sinks[i].batches_in_flight;
        if (carries > most)
            most = carries;
    }
    return most > INFLIGHT_PER_FILE_MAX ? INFLIGHT_PER_FILE_MAX : (uint32_t)most;
}

config *config_parse(const char *text, size_t len, char *err, size_t errcap)
{
    config *c = config_defaults();
    if (!c) {
        if (errcap)
            snprintf(err, errcap, "out of memory");
        return nullptr;
    }
    /* 0 means "not set". A config file cannot set 0, because the minimum it
     * can set is INFLIGHT_PER_FILE_MIN. */
    c->input.inflight_per_file = 0;
    c->text_hash               = fnv1a64(text, len);
    c->text_len                = len;

    yaml_error yerr;
    yaml_node *root = yaml_parse(&c->arena, text, len, &yerr);
    if (!root) {
        if (errcap) {
            if (yerr.line > 0)
                snprintf(err, errcap, "line %d: %s", yerr.line, yerr.msg);
            else
                snprintf(err, errcap, "%s", yerr.msg);
        }
        config_free(c);
        return nullptr;
    }
    if (root->kind != YAML_MAP) {
        if (errcap)
            snprintf(err, errcap, "the document must be a map of settings");
        config_free(c);
        return nullptr;
    }

    binder b = { .c = c, .err = err, .errcap = errcap };

    /* The order matters. The buffer settings are the sinks' defaults, and
     * the sinks must exist before routes can name them. */
    bool ok = bind_input(&b, root) && bind_checkpoint(&b, root) && bind_buffer(&b, root) &&
              bind_telemetry(&b, root) && bind_shutdown(&b, root) && bind_security(&b, root) &&
              bind_enrich(&b, root) &&
              bind_control_plane(&b, root) &&
              bind_parse(&b, root) && bind_redact(&b, root) && bind_edit(&b, root) &&
              bind_sinks(&b, root) && bind_routes(&b, root) && enrich_fields_fit_sinks(&b);
    /* A rule on a namespace label never matches if no namespace is known,
     * and a filter with such a rule would stay undecided forever. Report the
     * line now. */
    if (ok && b.asks_namespaces && !(c->enrich.kubernetes && c->enrich.namespaces)) {
        berr(&b, b.asks_namespaces_line,
             "a label of a namespace is asked about, and nothing watches the namespaces: set "
             "enrich.kubernetes.namespaces: true (the agent, or its control plane, needs to "
             "list and watch namespaces)");
        ok = false;
    }
    /* termination_records needs the pods, because the reason a container
     * instance ended comes from its pod's status. */
    if (ok && c->input.termination_records && !c->enrich.kubernetes) {
        yaml_node *in = yaml_map_get(root, "input");
        yaml_node *tr = in ? yaml_map_get(in, "termination_records") : nullptr;
        berr(&b, tr ? tr->line : 0,
             "input.termination_records needs the pods, and enrich.kubernetes.enabled is false");
        ok = false;
    }
    /* enrich.fields also needs the pods, because a pod's fields are read
     * from its labels and annotations. */
    if (ok && c->enrich.field_count && !c->enrich.kubernetes) {
        yaml_node *en = yaml_map_get(root, "enrich");
        yaml_node *f  = en ? yaml_map_get(en, "fields") : nullptr;
        berr(&b, f ? f->line : 0,
             "enrich.fields reads the pods, and enrich.kubernetes.enabled is false");
        ok = false;
    }
    if (ok && !settle_keep_first(c)) {
        berr(&b, 0, "out of memory reading enrich");
        ok = false;
    }
    /* JSON parsing covers the whole length of a line. A smaller limit would
     * send a long JSON line as a plain message without fields, and without
     * any sign of the reason. */
    if (ok) {
        c->json.max_line_bytes = c->input.max_line_bytes;
        /* The key lists are final from here on. */
        parse_config_index(&c->json);
        /* If the config file does not set inflight_per_file, derive it from
         * the sinks. */
        c->input.inflight_from_sinks = !c->input.inflight_per_file;
        if (c->input.inflight_from_sinks)
            c->input.inflight_per_file = inflight_from_sinks(c);
    }

    const char *unknown_key = nullptr;
    int         unknown_line = 0;
    if (ok && find_unused(root, &unknown_key, &unknown_line)) {
        berr(&b, unknown_line, "unknown setting \"%s\"", unknown_key);
        ok = false;
    }

    if (!ok || b.failed) {
        config_free(c);
        return nullptr;
    }
    return c;
}

static int read_file(const char *path, buf *out, char *err, size_t errcap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errcap)
            snprintf(err, errcap, "cannot open %s: %s", path, strerror(errno));
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || (uint64_t)st.st_size > CONFIG_MAX_FILE) {
        if (errcap)
            snprintf(err, errcap, "%s is not a readable configuration file", path);
        close(fd);
        return -1;
    }

    if (buf_reserve(out, (size_t)st.st_size + 1) != 0) {
        if (errcap)
            snprintf(err, errcap, "out of memory reading %s", path);
        close(fd);
        return -1;
    }

    for (;;) {
        ssize_t n = read(fd, out->p + out->len, out->cap - out->len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errcap)
                snprintf(err, errcap, "cannot read %s: %s", path, strerror(errno));
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        out->len += (size_t)n;
        if (out->len == out->cap && buf_reserve(out, 4096) != 0) {
            if (errcap)
                snprintf(err, errcap, "out of memory reading %s", path);
            close(fd);
            return -1;
        }
    }
    close(fd);
    return 0;
}

config *config_load_for_reload(const char *path, char *err, size_t errcap)
{
    buf text = BUF_INIT;
    if (read_file(path, &text, err, errcap) != 0) {
        buf_free(&text);
        return nullptr;
    }
    size_t i = 0;
    while (i < text.len && (text.p[i] == ' ' || text.p[i] == '\t' || text.p[i] == '\n' ||
                            text.p[i] == '\r'))
        i++;
    if (i == text.len) {
        if (errcap)
            snprintf(err, errcap, "%s is empty; a file of only a comment is the built-in defaults", path);
        buf_free(&text);
        return nullptr;
    }
    config *c = config_parse(text.p, text.len, err, errcap);
    buf_free(&text);
    return c;
}

bool config_file_differs(const config *c, const char *path)
{
    buf  text    = BUF_INIT;
    bool differs = read_file(path, &text, nullptr, 0) == 0 &&
                   fnv1a64(text.p ? text.p : "", text.len) != c->text_hash;
    buf_free(&text);
    return differs;
}

config *config_load(const char *path, char *err, size_t errcap)
{
    buf text = BUF_INIT;
    if (read_file(path, &text, err, errcap) != 0) {
        buf_free(&text);
        return nullptr;
    }
    config *c = config_parse(text.p ? text.p : "", text.len, err, errcap);
    buf_free(&text);
    return c;
}

void config_free(config *c)
{
    if (!c)
        return;
    if (c->holds > 0) {
        c->holds--;
        return;
    }
    arena_free(&c->arena);
    free(c);
}

config *config_hold(config *c)
{
    if (c)
        c->holds++;
    return c;
}

/* A sink name must be a plain word, because the pod annotation separates
 * names with commas or spaces, and reads "none" as no sink. */
bool config_sink_name_ok(const char *name, size_t len)
{
    if (len == 0 || len >= CONFIG_NAME_MAX || (len == 4 && memcmp(name, "none", 4) == 0))
        return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '_' || c == '-'))
            return false;
    }
    return true;
}

int config_sink_index(const config *c, const char *name)
{
    for (uint32_t i = 0; i < c->sink_count; i++) {
        if (strcmp(c->sinks[i].name, name) == 0)
            return (int)i;
    }
    return -1;
}

/* ---------------------------------------------------------------- overlay --
 *
 * See config.h. The document is parsed into its own `config`, which uses only
 * the arena, the sink names and the route table. This way bind_route_list()
 * checks an override with the same code as the file. */
struct config_overlay {
    config  *shim;
    char    *text;
    size_t   len;
    uint32_t rule_count;
};

static bool all_space(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (!isspace((unsigned char)s[i]))
            return false;
    }
    return true;
}

config_overlay *config_overlay_parse(const config *base, const char *text, size_t len, char *err,
                                     size_t errcap)
{
    if (len > CONFIG_OVERLAY_MAX_BYTES) {
        if (errcap)
            snprintf(err, errcap, "the override document is %zu bytes; the limit is %u", len,
                     CONFIG_OVERLAY_MAX_BYTES);
        return nullptr;
    }

    config_overlay *o = calloc(1, sizeof(*o));
    if (!o) {
        if (errcap)
            snprintf(err, errcap, "out of memory");
        return nullptr;
    }

    o->shim = calloc(1, sizeof(*o->shim));
    o->text = malloc(len + 1);
    if (!o->shim || !o->text) {
        config_overlay_free(o);
        if (errcap)
            snprintf(err, errcap, "out of memory");
        return nullptr;
    }
    arena_init(&o->shim->arena, 8u * 1024u);
    o->shim->generation = next_generation();
    memcpy(o->text, text, len);
    o->text[len] = '\0';
    o->len       = len;

    /* Copy the sink names instead of pointing to them, because an overlay
     * outlives the config it was parsed against, and a reload frees that
     * config. */
    for (uint32_t i = 0; i < base->sink_count && i < CONFIG_MAX_SINKS; i++) {
        o->shim->sinks[i].name = arena_strdup(&o->shim->arena, base->sinks[i].name);
        if (!o->shim->sinks[i].name) {
            config_overlay_free(o);
            if (errcap)
                snprintf(err, errcap, "out of memory");
            return nullptr;
        }
        o->shim->sink_count++;
    }

    /* An empty document is valid and means no overrides. */
    if (all_space(text, len))
        return o;

    yaml_error yerr;
    yaml_node *root = yaml_parse(&o->shim->arena, text, len, &yerr);
    if (!root) {
        if (errcap) {
            if (yerr.line > 0)
                snprintf(err, errcap, "line %d: %s", yerr.line, yerr.msg);
            else
                snprintf(err, errcap, "%s", yerr.msg);
        }
        config_overlay_free(o);
        return nullptr;
    }
    if (root->kind != YAML_MAP) {
        if (errcap)
            snprintf(err, errcap, "an override document must be a map with an \"overrides\" key");
        config_overlay_free(o);
        return nullptr;
    }

    /* A likely mistake is a block pasted from the agent's ConfigMap. Name the
     * expected key instead of reporting "unknown setting". */
    if (yaml_map_get(root, "routes")) {
        if (errcap)
            snprintf(err, errcap,
                     "an override document names its rules \"overrides\", not \"routes\": they "
                     "are consulted before the configured routes rather than replacing them");
        config_overlay_free(o);
        return nullptr;
    }

    binder     b  = { .c = o->shim, .err = err, .errcap = errcap,
                      .sinks_unknown = false };
    yaml_node *n  = yaml_map_get(root, "overrides");
    bool       ok = true;
    if (n) {
        if (n->kind == YAML_SEQ && n->u.seq.count > CONFIG_OVERLAY_MAX_RULES) {
            berr(&b, n->line, "%u overrides; the limit is %u", n->u.seq.count,
                 CONFIG_OVERLAY_MAX_RULES);
            ok = false;
        } else {
            ok = bind_route_list(&b, n, "overrides", ROUTE_FROM_OVERRIDE, &o->shim->routes);
        }
    }

    const char *unknown_key  = nullptr;
    int         unknown_line = 0;
    if (ok && find_unused(root, &unknown_key, &unknown_line)) {
        berr(&b, unknown_line, "unknown setting \"%s\"", unknown_key);
        ok = false;
    }

    if (!ok || b.failed) {
        config_overlay_free(o);
        return nullptr;
    }

    o->rule_count = o->shim->routes.count;
    return o;
}

void config_overlay_free(config_overlay *o)
{
    if (!o)
        return;
    config_free(o->shim);
    free(o->text);
    free(o);
}

const route_table *config_overlay_routes(const config_overlay *o)
{
    return o ? &o->shim->routes : nullptr;
}

const char *config_overlay_text(const config_overlay *o)
{
    return o ? o->text : "";
}

size_t config_overlay_text_len(const config_overlay *o)
{
    return o ? o->len : 0;
}

uint32_t config_overlay_generation(const config_overlay *o)
{
    return o ? o->shim->generation : 0;
}

const char *config_overlay_sink_name(const config_overlay *o, uint32_t i)
{
    if (!o || !o->shim || i >= o->shim->sink_count)
        return nullptr;
    return o->shim->sinks[i].name;
}

uint32_t config_overlay_rule_count(const config_overlay *o)
{
    return o ? o->rule_count : 0;
}

/* -------------------------------------------------------------- logconfig --
 *
 * See config.h. The structure is like the overlay's: a shim config with the
 * arena, sink names, route table and edit table. It adds the collect,
 * multiline and text lists. A route without a priority, or an unknown
 * version, is an error. */
/* How many left-out resources a document describes by name. The count of
 * left-out resources goes on past this number. */
static constexpr uint32_t LC_LEFT_OUT_NAMED = 16;

struct config_logconfig {
    config             *shim;
    collect_rule       *collect;
    uint32_t            collect_count;
    multiline_override *multiline;
    uint32_t            multiline_count;
    text_override      *text;
    uint32_t            text_count;
    /* The edit rules are in the shim's edit table, each with its origin. */
    char               *doc;
    size_t              doc_len;
    uint32_t            rule_count;
    /* The number of resources left out, and the first LC_LEFT_OUT_NAMED of
     * them in the form that config_logconfig_left_out() returns. See
     * leave_out(). */
    uint32_t            left_out;
    const char         *left_out_origin[LC_LEFT_OUT_NAMED];
    const char         *left_out_sink[LC_LEFT_OUT_NAMED];
};

static bool bind_lc_collect(binder *b, yaml_node *n, config_logconfig *d)
{
    if (!want_kind(b, n, YAML_SEQ, "collect"))
        return false;
    if (n->u.seq.count > CONFIG_LOGCONFIG_MAX_RULES) {
        berr(b, n->line, "%u collect rules; the limit is %u", n->u.seq.count,
             CONFIG_LOGCONFIG_MAX_RULES);
        return false;
    }
    if (n->u.seq.count == 0)
        return true;

    collect_rule *rules = arena_calloc(&b->c->arena, n->u.seq.count * sizeof(*rules));
    if (!rules) {
        berr(b, n->line, "out of memory");
        return false;
    }
    for (uint32_t i = 0; i < n->u.seq.count; i++) {
        yaml_node *item = n->u.seq.items[i];
        char       path[48];
        snprintf(path, sizeof(path), "collect[%u]", i);
        if (!want_kind(b, item, YAML_MAP, path))
            return false;

        char sub[96];
        snprintf(sub, sizeof(sub), "%s.match", path);
        if (!bind_match(b, item, "match", sub, &rules[i].match))
            return false;
        if (!match_rule_is_specific(&rules[i].match)) {
            berr(b, item->line,
                 "%s matches everything; a deliberate cluster-wide rule says namespace: \"*\"",
                 path);
            return false;
        }
        if (!require_file_scoped(b, &rules[i].match, item, sub))
            return false;
        if (!yaml_map_get(item, "collect")) {
            berr(b, item->line, "%s says neither collect: true nor collect: false", path);
            return false;
        }
        snprintf(sub, sizeof(sub), "%s.collect", path);
        if (!bind_bool(b, item, "collect", sub, &rules[i].collect))
            return false;
        snprintf(sub, sizeof(sub), "%s.origin", path);
        if (!bind_string(b, item, "origin", sub, &rules[i].origin))
            return false;
    }
    d->collect       = rules;
    d->collect_count = n->u.seq.count;
    return true;
}

static bool bind_lc_multiline(binder *b, yaml_node *n, config_logconfig *d)
{
    if (!want_kind(b, n, YAML_SEQ, "multiline"))
        return false;
    if (n->u.seq.count > CONFIG_LOGCONFIG_MAX_RULES) {
        berr(b, n->line, "%u multiline rules; the limit is %u", n->u.seq.count,
             CONFIG_LOGCONFIG_MAX_RULES);
        return false;
    }
    if (n->u.seq.count == 0)
        return true;

    multiline_override *ov = arena_calloc(&b->c->arena, n->u.seq.count * sizeof(*ov));
    if (!ov) {
        berr(b, n->line, "out of memory");
        return false;
    }
    for (uint32_t i = 0; i < n->u.seq.count; i++) {
        yaml_node *item = n->u.seq.items[i];
        char       path[48];
        snprintf(path, sizeof(path), "multiline[%u]", i);
        if (!want_kind(b, item, YAML_MAP, path))
            return false;

        char sub[96];
        snprintf(sub, sizeof(sub), "%s.match", path);
        if (!bind_match(b, item, "match", sub, &ov[i].match))
            return false;
        /* These rules may test labels, not only the path. Unlike the
         * ConfigMap's rules, the pipeline resolves them against pod metadata,
         * and delays a file until its metadata arrives. */
        if (!require_file_scoped(b, &ov[i].match, item, sub))
            return false;
        if (!yaml_map_get(item, "mode")) {
            berr(b, item->line, "%s has no mode", path);
            return false;
        }
        ov[i].rule = multiline_rule_defaults();
        if (!bind_multiline_rule(b, item, path, &ov[i].rule))
            return false;
        const char *origin = nullptr;
        snprintf(sub, sizeof(sub), "%s.origin", path);
        if (!bind_string(b, item, "origin", sub, &origin))
            return false;
    }
    d->multiline       = ov;
    d->multiline_count = n->u.seq.count;
    return true;
}

/* Binds the edit section: rules in the format of the ConfigMap's `edit:`,
 * each with its origin. Checks that depend on the agent's config, such as the
 * number of added fields or the length of a set value, are done in
 * leave_out(), because the control plane checks its own output without an
 * agent config. Removing or renaming a severity, time or message key is not
 * an error here. It just finds nothing. */
static bool bind_lc_edit(binder *b, yaml_node *n, config_logconfig *d)
{
    if (!want_kind(b, n, YAML_SEQ, "edit"))
        return false;
    if (n->u.seq.count > CONFIG_LOGCONFIG_MAX_RULES) {
        berr(b, n->line, "%u edit rules; the limit is %u", n->u.seq.count,
             CONFIG_LOGCONFIG_MAX_RULES);
        return false;
    }
    if (n->u.seq.count == 0)
        return true;

    edit_table *t = &d->shim->edit;
    t->rules      = arena_calloc(&b->c->arena, n->u.seq.count * sizeof(*t->rules));
    if (!t->rules) {
        berr(b, n->line, "out of memory");
        return false;
    }
    for (uint32_t i = 0; i < n->u.seq.count; i++) {
        yaml_node *item = n->u.seq.items[i];
        char       path[48], sub[64];
        snprintf(path, sizeof(path), "edit[%u]", i);
        if (!want_kind(b, item, YAML_MAP, path) || !bind_edit_rule(b, item, path, &t->rules[i]))
            return false;
        snprintf(sub, sizeof(sub), "%s.origin", path);
        if (!bind_string(b, item, "origin", sub, &t->rules[i].origin))
            return false;
    }
    t->count = n->u.seq.count;
    edit_table_ready(t);
    return true;
}

static bool bind_lc_text(binder *b, yaml_node *n, config_logconfig *d)
{
    if (!want_kind(b, n, YAML_SEQ, "text"))
        return false;
    if (n->u.seq.count > CONFIG_LOGCONFIG_MAX_RULES) {
        berr(b, n->line, "%u text rules; the limit is %u", n->u.seq.count,
             CONFIG_LOGCONFIG_MAX_RULES);
        return false;
    }
    if (n->u.seq.count == 0)
        return true;

    text_override *ov = arena_calloc(&b->c->arena, n->u.seq.count * sizeof(*ov));
    if (!ov) {
        berr(b, n->line, "out of memory");
        return false;
    }
    for (uint32_t i = 0; i < n->u.seq.count; i++) {
        yaml_node *item = n->u.seq.items[i];
        char       path[48];
        snprintf(path, sizeof(path), "text[%u]", i);
        if (!want_kind(b, item, YAML_MAP, path))
            return false;

        char sub[96];
        snprintf(sub, sizeof(sub), "%s.match", path);
        if (!bind_match(b, item, "match", sub, &ov[i].match))
            return false;
        if (!require_file_scoped(b, &ov[i].match, item, sub))
            return false;

        yaml_node *m = yaml_map_get(item, "mode");
        const char *name;
        if (!m || !yaml_as_string(m, &name) || !text_mode_from_name(name, &ov[i].mode)) {
            berr(b, m ? m->line : item->line, "%s.mode must be none, logfmt, istio, envoy, spring, nginx, nextjs, varnish, klog, nats, redis, zerolog, haproxy, node, go, postgres or auto",
                 path);
            return false;
        }
        const char *origin = nullptr;
        snprintf(sub, sizeof(sub), "%s.origin", path);
        if (!bind_string(b, item, "origin", sub, &origin))
            return false;
    }
    d->text       = ov;
    d->text_count = n->u.seq.count;
    return true;
}

/* Returns the resource that a LogConfig list entry was compiled from, or
 * nullptr. */
static const char *lc_origin(yaml_node *item)
{
    const char *s = nullptr;
    yaml_node  *o = item && item->kind == YAML_MAP ? yaml_map_get(item, "origin") : nullptr;
    return o && yaml_as_string(o, &s) ? s : nullptr;
}

/* Returns the first sink named by a route entry that `base` does not have, or
 * nullptr. */
static const char *lc_foreign_sink(const config *base, yaml_node *item)
{
    yaml_node *sinks = item && item->kind == YAML_MAP ? yaml_map_get(item, "sinks") : nullptr;
    for (uint32_t k = 0; sinks && sinks->kind == YAML_SEQ && k < sinks->u.seq.count; k++) {
        const char *name;
        if (yaml_as_string(sinks->u.seq.items[k], &name) && config_sink_index(base, name) < 0)
            return name;
    }
    return nullptr;
}

/* Returns entry i of a section, or nullptr. */
static yaml_node *lc_item(yaml_node *seq, uint32_t i)
{
    return seq && seq->kind == YAML_SEQ && i < seq->u.seq.count ? seq->u.seq.items[i] : nullptr;
}

static bool lc_gone(const char *const *gone, uint32_t n, const char *origin)
{
    for (uint32_t i = 0; origin && i < n; i++)
        if (strcmp(gone[i], origin) == 0)
            return true;
    return false;
}

/* Returns true if the edit rules of `t` that are marked in `in` fit a record,
 * after the ConfigMap's rules and next to the fields that `base` lets a line
 * have. `all` holds the ConfigMap's `mine` rules and has room for the rest.
 * The rules fit if they add no more fields than there is room for, as
 * bind_edit() checks, and if no set value is longer than
 * parse.json.max_field_bytes. */
static bool lc_edit_fits(const config *base, edit_rule *all, uint32_t mine, const edit_table *t,
                         const uint8_t *in)
{
    uint32_t n = mine;
    for (uint32_t i = 0; i < t->count; i++) {
        if (!in[i])
            continue;
        for (uint16_t k = 0; k < t->rules[i].act_count; k++) {
            const cond_insn *s = &t->rules[i].acts[k];
            if (s->op == EDIT_SET && ((const edit_text *)s->arg)->len > base->json.max_field_bytes)
                return false;
        }
        all[n++] = t->rules[i];
    }
    edit_table trial = { .rules = all, .count = n };
    edit_table_ready(&trial);
    return base->json.max_fields + trial.adds <= PARSE_MAX_FIELDS;
}

/* Adds to `gone` the resources whose edit rules do not fit a record, and
 * marks in `alone` the rules without an origin that do not fit. It goes in
 * rule order and takes all of a resource's rules together. A resource is
 * kept if it fits together with the rules kept before it. Returns false only
 * when out of memory. */
static bool lc_edit_crowded(const config *base, config_logconfig *d, const char **gone,
                            uint32_t *ngone, uint8_t *alone)
{
    const edit_table *t    = &d->shim->edit;
    const uint32_t    mine = base->edit.count;
    edit_rule        *all  = malloc((size_t)(mine + t->count) * sizeof(*all));
    uint8_t          *in   = malloc(t->count);
    if (!all || !in) {
        free(all);
        free(in);
        return false;
    }
    if (mine)
        memcpy(all, base->edit.rules, (size_t)mine * sizeof(*all));

    /* Try all of them at once first. If they all fit, no further checks are
     * needed. */
    for (uint32_t i = 0; i < t->count; i++)
        in[i] = !lc_gone(gone, *ngone, t->rules[i].origin);
    if (!lc_edit_fits(base, all, mine, t, in)) {
        memset(in, 0, t->count);
        for (uint32_t i = 0; i < t->count; i++) {
            const char *o = t->rules[i].origin;
            if (in[i] || lc_gone(gone, *ngone, o))
                continue; /* already decided with its resource */
            for (uint32_t j = i; j < t->count; j++)
                if (j == i || (o && t->rules[j].origin && strcmp(t->rules[j].origin, o) == 0))
                    in[j] = 2;
            const bool fits = lc_edit_fits(base, all, mine, t, in);
            for (uint32_t j = i; j < t->count; j++)
                if (in[j] == 2)
                    in[j] = fits;
            if (fits)
                continue;
            if (o)
                gone[(*ngone)++] = o;
            else
                alone[i] = 1;
            if (d->left_out < LC_LEFT_OUT_NAMED) {
                d->left_out_origin[d->left_out] = o;
                d->left_out_sink[d->left_out]   = nullptr;
            }
            d->left_out++;
        }
    }
    free(all);
    free(in);
    return true;
}

/* Leaves out a resource, with all its rules in every section, when its
 * routes name a sink that this agent does not have, or when its edit rules
 * do not fit a record after the ConfigMap's rules and those of earlier
 * resources (lc_edit_fits()). The rest of the document applies. Rejecting
 * the whole document would let one team's typo block changes to every
 * team's LogConfigs. A rule without an origin is left out by itself.
 *
 * This function runs on a document that is already fully bound. Entry i of
 * each section is rule i of what was bound. Returns false only when out of
 * memory. */
static bool leave_out(const config *base, yaml_node *root, config_logconfig *d)
{
    yaml_node  *routes = yaml_map_get(root, "routes");
    uint32_t    nr     = routes && routes->kind == YAML_SEQ ? routes->u.seq.count : 0;
    edit_table *et     = &d->shim->edit;
    if (!nr && !et->count)
        return true;
    const char **gone  = arena_calloc(&d->shim->arena, (size_t)(nr + et->count) * sizeof(*gone));
    uint8_t     *alone = et->count ? arena_calloc(&d->shim->arena, et->count) : nullptr;
    if (!gone || (et->count && !alone))
        return false;
    uint32_t ngone = 0;
    for (uint32_t i = 0; i < nr; i++) {
        yaml_node  *item = lc_item(routes, i);
        const char *sink = lc_foreign_sink(base, item);
        const char *o    = lc_origin(item);
        if (!sink || lc_gone(gone, ngone, o))
            continue;
        if (o)
            gone[ngone++] = o;
        if (d->left_out < LC_LEFT_OUT_NAMED) {
            d->left_out_origin[d->left_out] = o;
            d->left_out_sink[d->left_out]   = sink;
        }
        d->left_out++;
    }
    if (et->count && !lc_edit_crowded(base, d, gone, &ngone, alone))
        return false;
    if (!d->left_out)
        return true;

    route_table *t    = &d->shim->routes;
    uint32_t     keep = 0;
    for (uint32_t i = 0; i < t->count; i++) {
        yaml_node  *item = lc_item(routes, i);
        const char *o    = lc_origin(item);
        if (o ? !lc_gone(gone, ngone, o) : !lc_foreign_sink(base, item))
            t->rules[keep++] = t->rules[i];
    }
    t->count = keep;

    keep = 0;
    for (uint32_t i = 0; i < d->collect_count; i++)
        if (!lc_gone(gone, ngone, d->collect[i].origin))
            d->collect[keep++] = d->collect[i];
    d->collect_count = keep;

    yaml_node *ml = yaml_map_get(root, "multiline");
    keep          = 0;
    for (uint32_t i = 0; i < d->multiline_count; i++)
        if (!lc_gone(gone, ngone, lc_origin(lc_item(ml, i))))
            d->multiline[keep++] = d->multiline[i];
    d->multiline_count = keep;

    yaml_node *tx = yaml_map_get(root, "text");
    keep          = 0;
    for (uint32_t i = 0; i < d->text_count; i++)
        if (!lc_gone(gone, ngone, lc_origin(lc_item(tx, i))))
            d->text[keep++] = d->text[i];
    d->text_count = keep;

    keep = 0;
    for (uint32_t i = 0; i < et->count; i++) {
        const char *o = et->rules[i].origin;
        if (o ? lc_gone(gone, ngone, o) : alone[i])
            continue;
        /* Skip the copy when the rule is already in place. A rule is large,
         * and the copy is a memcpy(). */
        if (keep != i)
            et->rules[keep] = et->rules[i];
        keep++;
    }
    et->count = keep;
    edit_table_ready(et);
    return true;
}

config_logconfig *config_logconfig_parse(const config *base, const char *text, size_t len,
                                         char *err, size_t errcap)
{
    if (len > CONFIG_LOGCONFIG_MAX_BYTES) {
        if (errcap)
            snprintf(err, errcap, "the LogConfig document is %zu bytes; the limit is %u", len,
                     CONFIG_LOGCONFIG_MAX_BYTES);
        return nullptr;
    }

    config_logconfig *d = calloc(1, sizeof(*d));
    if (!d) {
        if (errcap)
            snprintf(err, errcap, "out of memory");
        return nullptr;
    }
    d->shim = calloc(1, sizeof(*d->shim));
    d->doc  = malloc(len + 1);
    if (!d->shim || !d->doc) {
        config_logconfig_free(d);
        if (errcap)
            snprintf(err, errcap, "out of memory");
        return nullptr;
    }
    arena_init(&d->shim->arena, 8u * 1024u);
    d->shim->generation = next_generation();
    /* leave_out() checks the agent's limit on the length of a set value. */
    d->shim->json.max_field_bytes = SIZE_MAX;
    memcpy(d->doc, text, len);
    d->doc[len] = '\0';
    d->doc_len  = len;

    /* Copy the sink names, as the overlay does. */
    for (uint32_t i = 0; base && i < base->sink_count && i < CONFIG_MAX_SINKS; i++) {
        d->shim->sinks[i].name = arena_strdup(&d->shim->arena, base->sinks[i].name);
        if (!d->shim->sinks[i].name) {
            config_logconfig_free(d);
            if (errcap)
                snprintf(err, errcap, "out of memory");
            return nullptr;
        }
        d->shim->sink_count++;
    }

    /* An empty document means there are no LogConfigs. The control plane
     * pushes one when the last resource is deleted. */
    if (all_space(text, len))
        return d;

    yaml_error yerr;
    yaml_node *root = yaml_parse(&d->shim->arena, text, len, &yerr);
    if (!root) {
        if (errcap) {
            if (yerr.line > 0)
                snprintf(err, errcap, "line %d: %s", yerr.line, yerr.msg);
            else
                snprintf(err, errcap, "%s", yerr.msg);
        }
        config_logconfig_free(d);
        return nullptr;
    }
    if (root->kind != YAML_MAP) {
        if (errcap)
            snprintf(err, errcap, "a LogConfig document must be a map with a \"version\" key");
        config_logconfig_free(d);
        return nullptr;
    }

    /* leave_out() checks the sink names, and whether the edit rules fit a
     * record, after the whole document is bound. */
    binder b = { .c = d->shim, .err = err, .errcap = errcap, .sinks_unknown = true };

    /* Reject the whole document if the version is not 1. A new version means
     * that the meaning changed, and applying only the parts this parser
     * supports would apply a policy that nobody wrote. */
    yaml_node  *v = yaml_map_get(root, "version");
    const char *vs;
    if (!v || !yaml_as_string(v, &vs)) {
        berr(&b, root->line, "the document has no version; this agent speaks version 1");
    } else if (strcmp(vs, "1") != 0) {
        berr(&b, v->line, "document version \"%s\" is not understood; this agent speaks "
                          "version 1 (is the control plane newer than this agent?)",
             vs);
    }

    bool ok = !b.failed;

    yaml_node *n;
    if (ok && (n = yaml_map_get(root, "routes")) != nullptr) {
        if (n->kind == YAML_SEQ && n->u.seq.count > CONFIG_LOGCONFIG_MAX_ROUTES) {
            berr(&b, n->line, "%u routes; the limit is %u", n->u.seq.count,
                 CONFIG_LOGCONFIG_MAX_ROUTES);
            ok = false;
        } else {
            ok = bind_route_list(&b, n, "routes", ROUTE_FROM_LOGCONFIG, &d->shim->routes);
        }
    }
    if (ok && (n = yaml_map_get(root, "collect")) != nullptr)
        ok = bind_lc_collect(&b, n, d);
    if (ok && (n = yaml_map_get(root, "multiline")) != nullptr)
        ok = bind_lc_multiline(&b, n, d);
    if (ok && (n = yaml_map_get(root, "text")) != nullptr)
        ok = bind_lc_text(&b, n, d);
    if (ok && (n = yaml_map_get(root, "edit")) != nullptr)
        ok = bind_lc_edit(&b, n, d);

    const char *unknown_key  = nullptr;
    int         unknown_line = 0;
    if (ok && find_unused(root, &unknown_key, &unknown_line)) {
        berr(&b, unknown_line, "unknown setting \"%s\"", unknown_key);
        ok = false;
    }

    if (!ok || b.failed) {
        config_logconfig_free(d);
        return nullptr;
    }
    if (base && !leave_out(base, root, d)) {
        if (errcap)
            snprintf(err, errcap, "out of memory");
        config_logconfig_free(d);
        return nullptr;
    }

    d->rule_count = d->shim->routes.count + d->collect_count + d->multiline_count +
                    d->text_count + d->shim->edit.count;
    return d;
}

void config_logconfig_free(config_logconfig *d)
{
    if (!d)
        return;
    config_free(d->shim);
    free(d->doc);
    free(d);
}

const route_table *config_logconfig_routes(const config_logconfig *d)
{
    return d ? &d->shim->routes : nullptr;
}

const edit_table *config_logconfig_edit(const config_logconfig *d)
{
    return d ? &d->shim->edit : nullptr;
}

const collect_rule *config_logconfig_collect(const config_logconfig *d, uint32_t *count)
{
    *count = d ? d->collect_count : 0;
    return d ? d->collect : nullptr;
}

const multiline_override *config_logconfig_multiline(const config_logconfig *d, uint32_t *count)
{
    *count = d ? d->multiline_count : 0;
    return d ? d->multiline : nullptr;
}

const text_override *config_logconfig_text(const config_logconfig *d, uint32_t *count)
{
    *count = d ? d->text_count : 0;
    return d ? d->text : nullptr;
}

const char *config_logconfig_sink_name(const config_logconfig *d, uint32_t i)
{
    if (!d || !d->shim || i >= d->shim->sink_count)
        return nullptr;
    return d->shim->sinks[i].name;
}

const char *config_logconfig_document(const config_logconfig *d)
{
    return d ? d->doc : "";
}

size_t config_logconfig_document_len(const config_logconfig *d)
{
    return d ? d->doc_len : 0;
}

uint32_t config_logconfig_generation(const config_logconfig *d)
{
    return d ? d->shim->generation : 0;
}

uint32_t config_logconfig_rule_count(const config_logconfig *d)
{
    return d ? d->rule_count : 0;
}

uint32_t config_logconfig_left_out(const config_logconfig *d, const char **origins,
                                   const char **sinks, uint32_t cap)
{
    if (!d)
        return 0;
    for (uint32_t i = 0; i < cap && i < d->left_out && i < LC_LEFT_OUT_NAMED; i++) {
        origins[i] = d->left_out_origin[i];
        sinks[i]   = d->left_out_sink[i];
    }
    return d->left_out;
}

text_mode config_text_for(const config *c, const pod_identity *id)
{
    for (uint32_t i = 0; i < c->text.rule_count; i++) {
        if (match_rule_matches_path(&c->text.rules[i].match, id))
            return c->text.rules[i].mode;
    }
    return c->text.dflt;
}

/* A rule that cannot be decided yet counts as not matching, so the choice of
 * parser is never delayed until pod metadata arrives. */
text_mode config_text_for_meta(const config *c, const pod_identity *id, const pod_meta *meta)
{
    for (uint32_t i = 0; i < c->text.rule_count; i++) {
        if (match_rule_check(&c->text.rules[i].match, id, meta) == MATCH_YES)
            return c->text.rules[i].mode;
    }
    return c->text.dflt;
}

/* Never returns the ConfigMap's default, because `auto` exists to replace
 * it. The first matching rule decides. If its mode is auto, this function
 * returns false. */
bool config_text_rule_for_meta(const config *c, const pod_identity *id, const pod_meta *meta,
                               text_mode *out)
{
    for (uint32_t i = 0; i < c->text.rule_count; i++) {
        if (match_rule_check(&c->text.rules[i].match, id, meta) == MATCH_YES) {
            if (c->text.rules[i].mode == TEXT_AUTO)
                return false;
            *out = c->text.rules[i].mode;
            return true;
        }
    }
    return false;
}

bool config_text_needs_meta(const config *c)
{
    for (uint32_t i = 0; i < c->text.rule_count; i++)
        if (match_rule_needs_meta(&c->text.rules[i].match))
            return true;
    return false;
}

bool config_text_undecided(const config *c, const pod_identity *id, const pod_meta *meta)
{
    for (uint32_t i = 0; i < c->text.rule_count; i++) {
        match_result r = match_rule_check(&c->text.rules[i].match, id, meta);
        if (r == MATCH_YES)
            return false;
        if (r == MATCH_UNKNOWN)
            return true;
    }
    return false;
}

const multiline_rule *config_multiline_for(const config *c, const pod_identity *id)
{
    for (uint32_t i = 0; i < c->multiline.rule_count; i++) {
        if (match_rule_matches_path(&c->multiline.rules[i].match, id))
            return &c->multiline.rules[i].rule;
    }
    return &c->multiline.dflt;
}

/* Works like config_text_rule_for_meta(). It uses the rules only, never the
 * default, and returns nullptr if the first matching rule's mode is auto. */
const multiline_rule *config_multiline_rule_for(const config *c, const pod_identity *id)
{
    for (uint32_t i = 0; i < c->multiline.rule_count; i++) {
        if (match_rule_matches_path(&c->multiline.rules[i].match, id)) {
            if (c->multiline.rules[i].rule.mode == ML_AUTO)
                return nullptr;
            return &c->multiline.rules[i].rule;
        }
    }
    return nullptr;
}

const redact_rule *config_redact_for(const config *c, const pod_identity *id)
{
    for (uint32_t i = 0; i < c->redact.rule_count; i++) {
        if (match_rule_matches_path(&c->redact.rules[i].match, id))
            return &c->redact.rules[i].rule;
    }
    return &c->redact.dflt;
}

/* --------------------------------------------------------------- reload -- */

static bool differs(const char *a, const char *b)
{
    if (a == b)
        return false;
    if (!a || !b)
        return true;
    return strcmp(a, b) != 0;
}

static bool label_fields_differ(const sink_config *a, const sink_config *b)
{
    if (a->label_field_count != b->label_field_count)
        return true;
    for (uint32_t i = 0; i < a->label_field_count; i++) {
        if (differs(a->label_fields[i], b->label_fields[i]))
            return true;
    }
    return false;
}

/* A different order counts as a difference. Reordered pairs at worst replace
 * a sink without need, so the pairs are not sorted. */
static bool kv_map_differs(const sink_kv *a, uint32_t an, const sink_kv *b, uint32_t bn)
{
    if (an != bn)
        return true;
    for (uint32_t i = 0; i < an; i++) {
        if (differs(a[i].name, b[i].name) || differs(a[i].value, b[i].value))
            return true;
    }
    return false;
}

uint32_t config_max_pods(const config *c, bool control_plane)
{
    if (c->enrich.max_pods)
        return c->enrich.max_pods;
    return control_plane ? 32768 : 512;
}

bool config_reload_ok(const config *cur, const config *next, char *err, size_t errcap)
{
    struct {
        bool        changed;
        const char *what;
    } fixed[] = {
        { differs(cur->input.pods_dir, next->input.pods_dir), "input.pods_dir" },
        { differs(cur->checkpoint.path, next->checkpoint.path), "checkpoint.path" },
        { differs(cur->telemetry.listen, next->telemetry.listen), "telemetry.listen" },
        /* The counter is opened once, and the metric exists only if that
         * worked. Enabling it later would leave a series that nothing
         * writes. */
        { cur->telemetry.instructions != next->telemetry.instructions,
          "telemetry.instructions" },
        /* Applied once at startup and never undone. */
        { cur->security.landlock != next->security.landlock, "security.landlock" },
        { cur->security.seccomp != next->security.seccomp, "security.seccomp" },
        { cur->input.read_chunk != next->input.read_chunk, "input.read_chunk" },
        { cur->input.max_line_bytes != next->input.max_line_bytes, "input.max_line_bytes" },
        { cur->input.max_record_bytes != next->input.max_record_bytes,
          "input.max_record_bytes" },
        /* The watcher's accept and routes-nowhere callbacks are set at
         * startup, and watcher_reconfigure() changes neither. */
        { cur->input.skip_unrouted != next->input.skip_unrouted, "input.skip_unrouted" },
        /* Sinks copy this value when they are created, and the parser reads
         * the current value. The two must agree, so a change needs a
         * restart. */
        { cur->json.lift_nulls != next->json.lift_nulls, "parse.json.lift_nulls" },

        /* The apiserver watch is built once from these settings. There is no
         * k8s_reconfigure(). enrich.sink_annotation, workload, fields and
         * workload_metrics are not listed, because a reload applies them. */
        { cur->enrich.kubernetes != next->enrich.kubernetes, "enrich.kubernetes.enabled" },
        { cur->enrich.namespaces != next->enrich.namespaces, "enrich.kubernetes.namespaces" },
        { differs(cur->enrich.endpoint, next->enrich.endpoint), "enrich.kubernetes.endpoint" },
        { differs(cur->enrich.ca_file, next->enrich.ca_file), "enrich.kubernetes.ca_file" },
        { differs(cur->enrich.token_file, next->enrich.token_file),
          "enrich.kubernetes.token_file" },
        { cur->enrich.insecure != next->enrich.insecure, "enrich.kubernetes.insecure" },
        { cur->enrich.plaintext != next->enrich.plaintext, "enrich.kubernetes.plaintext" },
        { cur->enrich.resync_ms != next->enrich.resync_ms, "enrich.kubernetes.resync" },
        { cur->enrich.startup_grace_ms != next->enrich.startup_grace_ms,
          "enrich.kubernetes.startup_grace" },
        { cur->enrich.max_labels_per_pod != next->enrich.max_labels_per_pod,
          "enrich.kubernetes.max_labels_per_pod" },
        /* Compare the effective value, so that writing out the default is
         * not a change. Only an agent reloads, so the agent's default is
         * used. */
        { config_max_pods(cur, false) != config_max_pods(next, false),
          "enrich.kubernetes.max_pods" },

        /* The same applies here. The client copies these settings when it
         * is built at startup. */
        { cur->enrich.source != next->enrich.source, "enrich.kubernetes.source" },
        { differs(cur->enrich.control_plane.endpoint, next->enrich.control_plane.endpoint),
          "enrich.kubernetes.control_plane.endpoint" },
        { differs(cur->enrich.control_plane.token_file, next->enrich.control_plane.token_file),
          "enrich.kubernetes.control_plane.token_file" },
        { cur->enrich.control_plane.reconnect_min_ms != next->enrich.control_plane.reconnect_min_ms,
          "enrich.kubernetes.control_plane.reconnect_min" },
        { cur->enrich.control_plane.reconnect_max_ms != next->enrich.control_plane.reconnect_max_ms,
          "enrich.kubernetes.control_plane.reconnect_max" },

        /* The control plane builds all of this once, at startup. */
        { differs(cur->control_plane.listen, next->control_plane.listen),
          "control_plane.listen" },
        { cur->control_plane.max_subscribers != next->control_plane.max_subscribers,
          "control_plane.max_subscribers" },
        { cur->control_plane.stale_restart_ms != next->control_plane.stale_restart_ms,
          "control_plane.restart_when_stale" },
        { cur->control_plane.keepalive_ms != next->control_plane.keepalive_ms,
          "control_plane.keepalive" },
        { cur->control_plane.subscriber_buffer != next->control_plane.subscriber_buffer,
          "control_plane.subscriber_buffer" },
        { differs(cur->control_plane.token_file, next->control_plane.token_file),
          "control_plane.token_file" },
        { differs(cur->control_plane.overrides.configmap, next->control_plane.overrides.configmap),
          "control_plane.overrides.configmap" },
        { differs(cur->control_plane.overrides.key, next->control_plane.overrides.key),
          "control_plane.overrides.key" },
        { cur->control_plane.overrides.poll_ms != next->control_plane.overrides.poll_ms,
          "control_plane.overrides.poll" },
        { differs(cur->control_plane.agent_config.configmap,
                  next->control_plane.agent_config.configmap),
          "control_plane.agent_config.configmap" },
        { differs(cur->control_plane.agent_config.key, next->control_plane.agent_config.key),
          "control_plane.agent_config.key" },
        { cur->control_plane.logconfigs.enabled != next->control_plane.logconfigs.enabled,
          "control_plane.logconfigs.enabled" },
        { cur->control_plane.logconfigs.resync_ms != next->control_plane.logconfigs.resync_ms,
          "control_plane.logconfigs.resync" },
        { cur->control_plane.logconfigs.status_updates !=
              next->control_plane.logconfigs.status_updates,
          "control_plane.logconfigs.status_updates" },
        { cur->control_plane.agent_config.poll_ms != next->control_plane.agent_config.poll_ms,
          "control_plane.agent_config.poll" },
    };

    for (size_t i = 0; i < _Countof(fixed); i++) {
        if (fixed[i].changed) {
            if (errcap)
                snprintf(err, errcap, "%s cannot be changed without a restart", fixed[i].what);
            return false;
        }
    }

    return true;
}

/* A sink's open file or connection, its current batch and its batch-sized
 * arrays are never rebuilt while a batch is in flight. So a changed sink is
 * replaced, and the old sink first delivers the records it holds.
 * config_sink_same() must compare every setting, or a change would be
 * accepted but not applied. */
#if UINTPTR_MAX == UINT64_MAX
static_assert(sizeof(sink_config) == 824,
              "a sink_config field was added or resized: compare it in config_sink_same, "
              "then update this size");
#endif

bool config_sink_same(const sink_config *a, const sink_config *b, const char **what)
{
    struct {
        bool        changed;
        const char *what;
    } settings[] = {
        { differs(a->name, b->name), "name" },
        { differs(a->type, b->type), "type" },
        { differs(a->url, b->url), "url" },
        { differs(a->path, b->path), "path" },
        { differs(a->tenant, b->tenant), "tenant" },
        { differs(a->tenant_from, b->tenant_from), "tenant_from" },
        { differs(a->ca_file, b->ca_file), "ca_file" },
        { differs(a->project, b->project), "project" },
        { differs(a->cluster, b->cluster), "cluster" },
        { differs(a->location, b->location), "location" },
        { differs(a->metadata_endpoint, b->metadata_endpoint), "metadata_endpoint" },
        { differs(a->index, b->index), "index" },
        { differs(a->pipeline, b->pipeline), "pipeline" },
        { differs(a->username, b->username), "username" },
        /* Compare the path, not the contents. A rotated Secret keeps its
         * file name, and the sink reads it again on the next rejection. */
        { differs(a->password_file, b->password_file), "password_file" },
        { differs(a->api_key_file, b->api_key_file), "api_key_file" },
        { a->document_ids != b->document_ids, "document_ids" },
        /* Compare the path, not the contents, as for password_file. */
        { differs(a->header_file, b->header_file), "header_file" },
        { kv_map_differs(a->headers, a->header_count, b->headers, b->header_count),
          "headers" },
        { kv_map_differs(a->resource_attributes, a->resource_attr_count,
                         b->resource_attributes, b->resource_attr_count),
          "resource_attributes" },
        { kv_map_differs(a->static_labels, a->static_label_count, b->static_labels,
                         b->static_label_count),
          "static_labels" },
        { a->body_mode != b->body_mode, "body" },
        { a->compression != b->compression, "compression" },
        { a->insecure != b->insecure, "insecure" },
        /* The transport decides which client the sink was built with, and
         * a sink is never rebuilt while a batch is in flight. */
        { a->grpc != b->grpc, "transport" },
        { a->structured_metadata != b->structured_metadata, "structured_metadata" },
        { a->labels != b->labels, "labels" },
        { label_fields_differ(a, b), "label_fields" },
        /* Compare the batch before the queue. A queue size that is not set
         * follows the batch size, so this order makes the reload report the
         * batch as the change. */
        { a->batch_entries != b->batch_entries, "batch_entries" },
        { a->batch_bytes != b->batch_bytes, "batch_bytes" },
        { a->queue_records != b->queue_records, "queue_records" },
        { a->queue_bytes != b->queue_bytes, "queue_bytes" },
        { a->batch_timeout_ms != b->batch_timeout_ms, "batch_timeout" },
        { a->batches_in_flight != b->batches_in_flight, "batches_in_flight" },
        { a->max_push_bytes != b->max_push_bytes, "max_push_bytes" },
        { a->timeout_ms != b->timeout_ms, "timeout" },
        { a->idle_timeout_ms != b->idle_timeout_ms, "idle_timeout" },
        /* config_reload_ok() already rejects a change. It is compared here
         * so that every field is compared. */
        { a->lift_nulls != b->lift_nulls, "parse.json.lift_nulls" },
    };
    for (size_t k = 0; k < _Countof(settings); k++) {
        if (settings[k].changed) {
            if (what)
                *what = settings[k].what;
            return false;
        }
    }
    return true;
}
