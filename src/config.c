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

/* A configuration file that does not fit in this is not a configuration file. */
static constexpr unsigned CONFIG_MAX_FILE = 1u << 20;

/* input.inflight_per_file: what the file may ask for, and what a
 * configuration that does not ask gets at least. */
static constexpr uint32_t INFLIGHT_PER_FILE_MIN         = 8;
static constexpr uint32_t INFLIGHT_PER_FILE_MAX         = 65536;
static constexpr uint32_t INFLIGHT_PER_FILE_MIN_DEFAULT = 1024;

/* --------------------------------------------------------------- binder -- */

typedef struct {
    config *c;
    char   *err;
    size_t  errcap;
    bool    failed;
    /* Set only when checking an override document somewhere that does not
     * know what sinks the agents have -- the control plane validating what a
     * web form produced. A named sink is then taken on trust rather than
     * resolved, and the resulting bitmasks mean nothing, which is safe
     * precisely because that caller never routes with them. */
    bool    sinks_unknown;
    /* Something in the file asks about a label of a namespace: said back
     * when nothing watches the namespaces. */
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

/* Every binder below leaves the existing (default) value alone when the key is
 * absent, so a config file only has to mention what it changes. */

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

/* As bind_string, but an empty scalar is a value rather than a mistake. Only
 * for settings where "" means something -- enrich.sink_annotation uses it to
 * turn the mechanism off. */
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

/* A list of plain strings, as used by the JSON key lists. */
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

/* A map of names to values the binder does not know ahead of time -- request
 * headers, resource attributes. Every other binder in this file asks for keys
 * by name; this one has to ask for whatever is there.
 *
 * yaml_map_get() is still what fetches each value, and not because iterating
 * would be harder: it is the call that marks a pair used. An unbound key
 * anywhere in the tree fails the whole configuration (find_unused), so a map
 * read by walking the pairs directly would be a map that reads correctly and
 * then refuses the file it came from. */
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

/* Why a header will not do, or nullptr if it will.
 *
 * A name is RFC 9110's token and a value is visible bytes: what both of them
 * exclude, and the reason this is checked at all, is a carriage return or a
 * newline. One of those in a name or a value ends the header and starts
 * whatever follows it as another one -- request splitting, written into a
 * ConfigMap. http.c refuses them again when the request is built; refusing
 * them here is what makes `logagent -t` say so before anything is deployed. */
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
        /* A tab is field content in RFC 9110 and travels; everything else
         * below a space is not, and would be discarded or rewritten by
         * something between here and the server. */
        if (*p < 0x20 && *p != '\t')
            return "a header value cannot carry a control character";
    }
    return nullptr;
}

/* Why a value will not do for a label every record of a sink carries, or
 * nullptr if it will.
 *
 * Loki reads a stream's labels a rune at a time and refuses the whole push
 * over one it cannot decode -- U+FFFD among them, well-formed as it is (see
 * build_labels in sink_loki.c) -- and an empty value is a label it does not
 * keep. A value typed into the file is the same on every record, so one that
 * cannot be sent is a sink that delivers nothing: the file does not load. */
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

/* What `name="value",` comes to in a Loki label set, escapes counted. */
static size_t static_label_text(const char *name, const char *value)
{
    size_t n = strlen(name) + strlen(value) + 4;
    for (const char *p = value; *p; p++)
        n += *p == '"' || *p == '\\';
    return n;
}

/* Stream labels, by name. Rejecting an unknown name matters more here than
 * elsewhere: "containers" instead of "container" would otherwise silently
 * merge every container in a pod into one stream. */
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
    /* Loki counts every name but service_name, which it adds itself to a
     * stream that has none. */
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

/* Lifted fields that become stream labels. Names are validated as Prometheus
 * and Loki validate label names, because Loki rejects the whole push if one is
 * malformed -- and a batch that fails permanently is worse than a rejected
 * configuration. */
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
        /* Underscores alone are in the alphabet and are not a name: Loki
         * refuses every push that carries one as a label. */
        if (!says_something) {
            berr(b, item->line,
                 "%s: \"%s\" is not a usable label name; it needs a letter or a digit", path,
                 name);
            return false;
        }
        /* A stream label can only be named once. Loki rejects a push whose
         * label set repeats a name, so a lifted field colliding with one of
         * the built-ins -- or with an earlier entry of this same list -- is a
         * sink that never delivers anything. Caught here, by name, rather than
         * as a 400 in production. */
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

/* Reports the first key the binder never asked about, anywhere in the tree.
 * Depth-first so the message points at the innermost mistake. */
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

/* "app" tests presence; "app=nginx" tests the value, itself a glob. */
/* "key", "key=glob" or "key!=glob". The last is what makes "everything except
 * the successful ones" expressible without a second rule to shadow it. */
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

/* The shared body of a match block. Used both under a "match:" key and, for
 * the filter lists, at the top level of each entry -- a list of filters reads
 * better without the extra nesting. */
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
        return true; /* no match block at all: matches everything */
    if (n->kind == YAML_SCALAR && n->u.scalar.len == 0)
        return true; /* "match:" with nothing under it */
    if (!want_kind(b, n, YAML_MAP, path))
        return false;

    return bind_match_fields(b, n, path, out);
}

/* A match block that decides about a whole file cannot test the things that
 * vary from record to record. Saying so at load time beats a rule that
 * silently never fires. */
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

/* Stricter still: path components only. The multiline and redact rules both
 * live behind per-file memos with no way to wait for the pod cache -- so they
 * stay on what is known the moment the file is found. */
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

        /* A filter that tests nothing is a filter that matches every file,
         * which as an include list is a very long way to write nothing and as
         * an exclude list is a way to collect nothing at all.
         *
         * Asked through match_rule_is_specific rather than by listing the
         * fields here, because a hand-written list is one that stops being
         * true: this one did not know about `where`, and refused a filter
         * written entirely as an expression with a message naming everything
         * except the thing it had. */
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

/* One dimension's label list. Takes either one name or a list of them to try
 * in order; a scalar is accepted because "app: app" reads better than a
 * one-element list for the many pods where one name is the whole answer. */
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

/* enrich.workload names the pod labels behind each part of a workload's
 * identity. enrich.app_label is the older spelling of workload.app and still
 * works: it was the only dimension there was, and a configuration that names
 * it should not stop working because two more were added beside it. */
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

/* Whether a name is one a record already has something under, in some sink:
 * the path's and the workload's facts, the cluster, the severity, what the
 * agent had to do to the entry, and the members a stdout sink's line is made
 * of. A field of the pod's by one of these names would be two of the name on
 * the same record. */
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

/* enrich.fields: a name, and where on the pod its value is.
 *
 *     fields:
 *       version: [app.kubernetes.io/version, version]
 *       commit:  { annotations: [example.com/git-commit] }
 *       team:    { labels: [team], annotations: [example.com/team] }
 *
 * A list, or one name, is pod labels -- as enrich.workload's are, and for
 * the same reason: it is what nearly every entry is. The map says which,
 * and is how an annotation is named; labels are tried before annotations. */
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
        /* yaml_map_get is what marks the pair read: see bind_kv_map. */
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

/* tenant_from: a Loki sink's, naming the namespace or a field enrich.fields
 * reads, with a tenant beside it for the record that has neither. */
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

/* A field of the pod's is written where each sink writes what it knows of
 * the pod, and may not be named as something else the sink writes there. */
static bool enrich_fields_fit_sinks(binder *b)
{
    const config *c = b->c;
    for (uint32_t i = 0; i < c->enrich.field_count; i++) {
        const char *name = c->enrich.fields[i].name;
        for (uint32_t k = 0; k < c->sink_count; k++) {
            const sink_config *s    = &c->sinks[k];
            const char        *with = nullptr;
            /* In Loki a stream label and a piece of a line's metadata by one
             * name are two answers to one question. An Elasticsearch
             * document has fields.* for the one and kubernetes.labels.* for
             * the other. */
            if (strcmp(s->type, "loki") == 0)
                for (uint32_t j = 0; j < s->static_label_count && !with; j++)
                    if (strcmp(s->static_labels[j].name, name) == 0)
                        with = "static_labels";
            /* A Resource has the pod's fields as k8s.pod.label.<name>. */
            for (uint32_t j = 0; j < s->resource_attr_count && !with; j++) {
                const char *attr = s->resource_attributes[j].name;
                if (strncmp(attr, POD_FIELD_OTLP_PREFIX, sizeof(POD_FIELD_OTLP_PREFIX) - 1) == 0 &&
                    strcmp(attr + sizeof(POD_FIELD_OTLP_PREFIX) - 1, name) == 0)
                    with = "resource_attributes";
            }
            /* Cloud Logging has one map of labels an entry: the pod's fields
             * are in it, and so is a field promoted out of the line. Loki's
             * label_fields is how a pod's field is made a stream label. */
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

/* enrich.keep_first, from the settings that read a pod's label or annotation
 * by name: the annotation a pod names its sinks with, the labels that say
 * what it is, and what enrich.fields reads of the pod and of its namespace.
 * Each name once and in one order, however the file has them: whoever holds
 * the list compares it with the one before, and has every pod read again
 * when they differ. */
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
    /* The backoff doubles from the one and stops at the other; with the two
     * the wrong way round the first wait is the long one and every later
     * wait the short one, and the documented curve never happens. */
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

/* Pods from a control plane need one to ask. Without an endpoint the agent
 * started all the same, with no pod metadata and the documents it remembered
 * in force for good, and the configuration check said ok. */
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

    /* Empty is allowed, and is the documented way to switch the mechanism
     * off: the pipeline already tests for it. bind_string refuses an empty
     * scalar everywhere else, which is right everywhere else. */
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

/* The control plane's own settings. Bound whatever the mode, so that a
 * DaemonSet and a Deployment can share one ConfigMap and a typo is still an
 * error on both. */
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
        /* At most a minute: an agent gives up on a subscription that has
         * been silent for ninety seconds, and a keepalive slower than that
         * is every agent resubscribing on a quiet cluster. */
        !bind_duration(b, n, "keepalive", "control_plane.keepalive", 1000, 60000,
                       &cp->keepalive_ms) ||
        !bind_size(b, n, "subscriber_buffer", "control_plane.subscriber_buffer", 64u << 10,
                   64u << 20, &cp->subscriber_buffer) ||
        !bind_string(b, n, "token_file", "control_plane.token_file", &cp->token_file))
        return false;

    yaml_node *ui = yaml_map_get(n, "ui");
    if (ui) {
        if (!want_kind(b, ui, YAML_MAP, "control_plane.ui"))
            return false;
        if (!bind_string_allow_empty(b, ui, "listen", "control_plane.ui.listen",
                                     &cp->ui.listen) ||
            !bind_string_list(b, ui, "hosts", "control_plane.ui.hosts", cp->ui.hosts,
                              &cp->ui.host_count, CONFIG_UI_HOSTS_MAX))
            return false;
    }

    yaml_node *ov = yaml_map_get(n, "overrides");
    if (ov) {
        if (!want_kind(b, ov, YAML_MAP, "control_plane.overrides"))
            return false;
        if (!bind_string(b, ov, "configmap", "control_plane.overrides.configmap",
                         &cp->overrides.configmap) ||
            !bind_string(b, ov, "key", "control_plane.overrides.key", &cp->overrides.key) ||
            /* The floor is what stops a misconfiguration from turning one
             * ConfigMap into an apiserver load generator; the ceiling is how
             * long the other replica may serve rules this one has replaced. */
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
            /* Read far less often than the overrides: this changes when
             * somebody edits the DaemonSet's ConfigMap, which is the thing the
             * whole override mechanism exists to avoid doing. */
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
    /* Whether *this* rule spells the patterns out, as opposed to inheriting
     * them from the default. Only an explicit one is worth complaining about
     * when the mode does not use them. */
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

/* parse.text: which non-JSON format a container's lines are in. */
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
        /* A text rule chooses a parser for a whole file, so it can only ask
         * about the file -- the same restriction the multiline rules have, and
         * for the same reason. */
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

    /* Before the sections that return early on their own: a setting that is
     * only looked at on some paths is a setting that is "unknown" on the
     * others, which is a confusing way to reject a valid file. */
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

    /* The top level of parse.multiline is the default rule; "rules:" holds
     * per-container overrides that inherit its guard rails. */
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

        ov[i].rule = b->c->multiline.dflt; /* inherit mode, patterns, guard rails */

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

/* A key must be a token the redact scanner can produce: the logfmt key
 * class, 2..REDACT_MAX_KEY_LEN bytes. Anything else can never match, and
 * saying so at load time beats a rule that silently does nothing. */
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
        out->shapes = 0; /* a list is a replacement, like keys */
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

/* Top-level redact: what must be masked before a record reaches any sink.
 * The section's own keys and shapes are the cluster default; rules: replaces
 * them per workload, matching on path identity only -- the restriction
 * multiline rules carry, for the same reason: the answer is memoised per
 * file, before pod metadata is guaranteed to exist. */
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

/* How deep a sink's queue is when neither buffer.max_records nor the sink's
 * own queue_records says: one batch. A queue of n slots holds n - 1 records,
 * so one more than the batch, which the queue rounds up to a power of two. */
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
    /* Half the request: the sink leaves the rest for the framing around the
     * entries. */
    if (s->type && strcmp(s->type, "cloud_logging") == 0 &&
        s->batch_bytes > CLOUD_LOGGING_MAX_REQUEST / 2)
        return CLOUD_LOGGING_MAX_REQUEST / 2;
    return s->batch_bytes;
}

/* The byte bound of a queue that was made deeper than a batch and whose
 * bytes were not set: a queue somebody deepened is not cut back to a batch
 * behind their back. It is what sixteen megabytes of eight-kilobyte lines
 * comes to at the depth people set -- and never less than a batch, or the
 * depth would have been raised to hold batches the bytes then refuse. */
static constexpr uint64_t QUEUE_BYTES_WHEN_DEEPENED = 16u * 1024u * 1024u;

/* A sink's queue, once its batch is known. Nothing set: one batch, in
 * records and in bytes. A depth set above a batch, and no bytes: the depth,
 * and the bound above. A depth set at or below a batch is a queue no deeper
 * than it would have been, and keeps a batch's bytes. Bytes set, depth not:
 * those bytes, and a batch of records. */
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

/* Whether a url names a user before its host: an @ in the authority, the
 * part between the scheme and the first slash. An @ in the path is a path. */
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
        /* The built-in stdout sink stays. It was seeded before the file's
         * buffer block was read, so it takes those sizes now, as a listed
         * sink would. */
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
        /* Under Loki's default message limit of 4 MiB, with room for the
         * sink's estimate of the encoded size to err high. */
        s->max_push_bytes = 3u << 20;
        s->path          = "-";
        s->timeout_ms    = 30000;
        s->structured_metadata = true;
        s->document_ids        = true;
        /* Stream labels are the expensive part of Loki: every distinct
         * combination is a separate stream with its own index and its own
         * chunks. The default is therefore the smallest set that people
         * actually select by -- the application and the container -- and
         * everything else the agent knows travels as structured metadata,
         * which is queryable without being part of the stream's identity.
         *
         * `pod` in particular is deliberately not here: a pod name changes on
         * every rollout, and putting it in the index means a new stream per
         * deploy, forever. */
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
            /* It becomes a header value; a line break in it is a second
             * header, which http.c refuses at send time -- for ever. */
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

        /* Two spellings of the same API. Named rather than a bool, because
         * "transport: grpc" says which one and "grpc: true" only says that
         * something is on -- and because a third would fit here without the
         * key having to be renamed.
         *
         * The other spelling depends on the type, and the type is bound above
         * this: Cloud Logging's alternative to gRPC is a REST transcoding and
         * OTLP's is its own HTTP binding, so calling either of them by the
         * other's name would be wrong in the file and wrong in the error. */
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
        /* lz4 is a Content-Encoding an OTLP/HTTP receiver may take. gRPC
         * names its compression in its own frames, where receivers take gzip,
         * and Elasticsearch decompresses gzip and deflate and nothing else:
         * either would refuse every request, so neither is let start. */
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
            /* It writes each record as it gets it: there is no round trip
             * to have several of. */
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
            /* Compiled here, and thrown away, so that a template that cannot
             * work is a configuration error rather than a surprise on the
             * first record. -t reports it without a sink ever existing. */
            es_index  ix;
            char      why[CONFIG_ERROR_MAX];
            if (!es_index_compile(&ix, s->index, why, sizeof(why))) {
                berr(b, item->line, "%s.index: %s", path, why);
                return false;
            }
            es_index_free(&ix);
            /* Half a basic credential authenticates as nobody. Named here
             * rather than discovered as a 401 in production. */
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
            /* A header name is an HTTP token, and the one byte that matters is
             * a newline: a name or value carrying CR or LF splits one request
             * into two, which is header injection written into a ConfigMap.
             * http.c refuses it again at send time; refusing it here is what
             * makes -t say so before anything is deployed. */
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
        /* The url is read here as the sink will read it, into the same room,
         * so that -t says what startup would. Credentials before the host
         * are refused rather than stripped: no sink sends them from a url,
         * and the url is written into the agent's log -- so the refusal names
         * the setting and not what it holds. */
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
        /* Caught here rather than at startup so that -t says it too: a build
         * without TLS must refuse an https endpoint, never quietly send logs
         * to it in the clear. */
        if (s->url && strncmp(s->url, "https://", 8) == 0) {
            berr(b, item->line,
                 "%s uses https, but this build has no TLS support (build with TLS=1)", path);
            return false;
        }
        /* Cloud Logging is https and nothing else, so without TLS the sink
         * cannot exist at all rather than merely being misconfigured. */
        if (is_gcp && !s->url) {
            berr(b, item->line,
                 "%s is a cloud_logging sink, which needs TLS; this build has none "
                 "(build with TLS=1)",
                 path);
            return false;
        }
#endif
        /* Refused here rather than at startup, and refused rather than
         * downgraded: a sink that quietly used the other transport would
         * still be delivering, and impossible to notice. Same reasoning as
         * the TLS check above. */
        if (s->grpc && !grpc_available()) {
            berr(b, item->line,
                 "%s.transport is grpc, which this build cannot speak (build with H2=1)", path);
            return false;
        }
        /* A promoted field cannot be given a name the Cloud Logging sink
         * already writes into the same labels map.
         *
         * The entry labels hold the workload -- app, instance, component --
         * and whatever the agent had to do to the entry, and label_fields
         * promotes a lifted field in beside them. Two of the same name is a
         * JSON object with a duplicate key and a protobuf map where the last
         * one silently wins: either way the label says something other than
         * what was configured, on a billed API, for as long as nobody
         * notices.
         *
         * `app` was already refused, but only by accident -- the check above
         * catches it because the default `labels` happens to contain it, and
         * that check is about Loki's stream labels. instance and component
         * were not caught at all. */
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
            /* A stream label can only be named once. Loki rejects a push
             * whose label set repeats a name, so a lifted field colliding
             * with one of the built-ins is a sink that never delivers
             * anything. Caught here, by name, rather than as a 400 in
             * production -- and only here: the other sinks write the
             * built-ins elsewhere than the promoted fields land. */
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
            /* A Resource has each attribute once, and which of two a
             * receiver keeps is its own choice. */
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
            /* The cluster's name and the static labels are on every record
             * this sink sends, so each is held to what the destination takes
             * before any record is: a name Loki refuses, or one the sink
             * writes already, is every push refused. */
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

    /* One question answered in one place. parse.json.lift_nulls decides
     * whether a null becomes a field at all; a sink that renders a lifted
     * "null" as a null has to agree with that decision, or it invents one for
     * every string that happens to spell it. */
    for (uint32_t k = 0; k < b->c->sink_count; k++)
        b->c->sinks[k].lift_nulls = b->c->json.lift_nulls;
    return true;
}

/* One `routes:`-shaped sequence: an ordered list of match-plus-action rules,
 * first match wins.
 *
 * Shared by the configuration file's table and by an overlay pushed from the
 * control plane, so both speak exactly the same match language and fail with
 * exactly the same diagnostics. Anyone who has read docs/config.md can already
 * read what the web interface writes, and a rule can be moved between the two
 * by cutting and pasting it.
 *
 * `src` decides the two ways the callers differ. A rule with an empty match
 * block matches every record: at the bottom of the configured table that is
 * the catch-all the whole file is built around, but a pushed table is
 * consulted *before* that one, so there the same rule shadows all of it. That
 * is never what overriding one workload means, and it is exactly what an
 * unfilled form field produces. A pushed rule that really does want to reach
 * every record says so with a pattern -- which is a deliberate act, and is
 * legible as one to the next person reading the document. And only the
 * configured table is numbered by position; a pushed rule says where it goes.
 */
static bool bind_route_list(binder *b, yaml_node *n, const char *what, route_source src,
                            route_table *out)
{
    bool allow_catchall = src == ROUTE_FROM_CONFIG;

    if (!want_kind(b, n, YAML_SEQ, what))
        return false;

    out->rules = nullptr;
    out->count = 0;
    if (n->u.seq.count == 0)
        return true; /* legal or not is the caller's question, not this one's */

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

        /* A configured rule is numbered by where it is written: the file's
         * order is the evaluation order, and nobody has to maintain numbers by
         * hand. An override says where it goes, and defaults to ahead of
         * everything -- which is what an override means unless it says
         * otherwise, and is the behaviour of one that names no priority at
         * all. */
        if (allow_catchall) {
            rules[i].priority = (i + 1) * ROUTE_PRIORITY_STEP;
        } else {
            /* A LogConfig document is compiled by a machine that knows each
             * rule's tier; a rule arriving without a priority is a compiler
             * bug, and defaulting it to zero would silently jump the rule
             * into the override band. It also says which resource it came
             * from, so a drop can be attributed. */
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
            /* A compiled rule sits between the overrides, which default to
             * zero, and the configured table, which starts at the first
             * step: a document claiming either band is not one the control
             * plane compiled. */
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
 * See edit.h. A removal names a field or is a pattern over the keys; a
 * rename and a set name fields as they are spelled, with nothing in the name
 * a pattern. */

/* A name a rule gives a field: as long as a key lifted out of a line can
 * be, and nothing in it that a terminal would act on. */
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
    /* One replaces any severity, the other gives one to a record that has
     * none: together the second could never apply. */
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
            /* A pattern with nothing in it to match is the name it spells. */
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
            /* yaml_map_get is what marks the pair read: see bind_kv_map. */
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
            /* The renames of a rule are made in the order written. One that
             * gives a value the name it had before the renames above it --
             * a: b, b: a -- has moved nothing, and what the names between
             * held is gone: a swap it is not. */
            const char *was = e->key;
            for (uint16_t k = r->act_count; k-- > 0;) {
                const cond_insn *up = &r->acts[k];
                if (up->op != EDIT_RENAME)
                    break;
                const edit_text *named = up->arg;
                if (named->len == strlen(was) && memcmp(named->s, was, named->len) == 0)
                    was = up->key; /* NUL-terminated: a key of the file */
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
            /* No longer than a value lifted out of a line is let be. */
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

    /* After the fields: what the rule does to the severity does not change
     * them, and a rule's tests were all asked before any of it was done. */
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

/* Whether a rule of the table gives a field this name: a set of it, or a
 * rename to it. */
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

/* What the parser takes as a record's severity, its time or its message is
 * never a field, whatever the member held (parse.h): a rule that removes or
 * renames a field by one of those names finds none, on any line. Refused,
 * unless a rule of the table makes a field of that name. */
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

    /* A record holds so many fields and no more, and the sinks count on it:
     * what a line can have lifted and what the rules can add have to fit. */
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

/* Every configuration object ever built -- a loaded file or a pushed overlay
 * -- gets a distinct, non-zero number from here. Consumers cache decisions
 * taken from one and compare generations to find out whether that cache still
 * refers to memory that exists. Zero is reserved for "never resolved", which
 * is what a fresh source holds. One sequence for both kinds, so a generation
 * identifies the object it came from and not merely its slot.
 */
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
    /* What one file may have read and not yet acknowledged. It is also how
     * much of one file a sink can be sent in a round trip, so it has to be
     * clear of a batch -- a thousand entries -- or a container that is alone
     * in logging is read a ring at a time however large a batch may be: at
     * 256, and a sink fifty milliseconds away, five thousand lines a second
     * and no more. Not larger than that needs, because what it allows one
     * file to hold is memory: twice and four times this deliver two or three
     * lines in a hundred more and hold a quarter and three quarters of a
     * megabyte more while they do. A configuration that does not set it
     * gets it from its sinks: see inflight_from_sinks(). */
    c->input.inflight_per_file   = INFLIGHT_PER_FILE_MIN_DEFAULT;
    c->input.inflight_from_sinks = true;
    c->input.scan_interval_ms  = 10000;
    /* Short against anything a reader of logs would notice -- a sink holds a
     * batch for a second before sending it -- and long against the time
     * between two lines of a container that is busy.
     *
     * And long enough for what it is there to save. Being woken is what
     * costs: some twenty-five microseconds of processor before the first
     * line is looked at, and lines read a few at a time cost half as much
     * again each as lines read in a run, the agent's code and data having
     * been pushed out of the caches by whatever ran in between. At 3,500
     * lines a second into three sinks that is 7.6 thousandths of a core
     * when writing is looked at every 20 ms, 6.5 at 50 ms, 5.3 at 100 ms,
     * and no less at 200. */
    c->input.read_interval_ms  = 100;
    c->input.iteration_budget  = 1024u * 1024u;
    /* Long enough for a writer that was mid-line when the kubelet renamed the
     * file, short enough that a node rotating hundreds of files does not hold
     * hundreds of descriptors for long. */
    c->input.rotated_linger_ms = 2000;
    c->input.max_deleted_bytes = (size_t)1 << 30;

    c->checkpoint.path        = "/var/lib/logagent/positions";
    c->checkpoint.interval_ms = 5000;

    /* The sink queue is a smoothing buffer, not a backlog: when it fills, the
     * tailer stops reading and the kubelet's files hold what has not been
     * taken yet, which is where a backlog belongs. Every record in it is
     * resident memory, and all it has to hold is the batch that gathers
     * while another is out. Less caps the batch at the queue's own depth --
     * at 512 a backlog took 393 pushes averaging 508 entries where a queue
     * that held a batch took 201 averaging 994 -- and more is read ahead of
     * a sink that is no faster for it: a queue of two batches delivers what
     * a queue of one does and holds a third of a megabyte more behind a
     * sink that is the limit.
     *
     * So zero here, which is "not set": each sink's queue is then as deep
     * as one of its own batches, in records and in bytes. The bytes are
     * what bounds it when lines are long: a thousand stack traces of eight
     * kilobytes are eight megabytes, and a batch of them is one. See
     * queue_for_batch(). */
    c->buffer.queue_records = 0;
    c->buffer.queue_bytes   = 0;

    c->shutdown.drain_timeout_ms = 5000;

    c->enrich.kubernetes         = true;
    c->enrich.resync_ms          = 10 * 60 * 1000;
    c->enrich.max_labels_per_pod = 32;
    /* Left unset, so that the role can size it: an agent caches the pods of
     * one node and a control plane caches a cluster's, and one number cannot
     * be right for both. A node-sized default on a control plane is a cache
     * that silently stops taking pods partway through the cluster. See
     * config_max_pods(). */
    c->enrich.max_pods           = 0;
    c->enrich.startup_grace_ms   = 2000;
    /* source defaults to apiserver, which is zero, so an existing deployment
     * that says nothing keeps the behaviour it has. */
    c->enrich.control_plane.reconnect_min_ms = 250;
    c->enrich.control_plane.reconnect_max_ms = 30000;

    c->control_plane.listen          = "0.0.0.0:9551";
    c->control_plane.max_subscribers = 256;
    c->control_plane.keepalive_ms    = 20000;
    c->control_plane.subscriber_buffer = 1u << 20;
    /* The label lists behind each dimension.
     *
     * Chosen by looking at what pods in a real cluster actually carry, not at
     * what they ought to: of the pods with no "app" label, "k8s-app" named the
     * add-ons (kube-dns, kube-proxy, metrics-server) and "component" named the
     * whole static control plane (etcd, kube-apiserver, kube-controller-
     * manager, kube-scheduler) with exactly the right values.
     *
     * "tier" was considered and rejected. Five pods carry it and it looks
     * useful until you read the values: four distinct control-plane workloads
     * all say tier=control-plane, so admitting it would file etcd and the
     * apiserver under one name -- which is worse than leaving them unnamed,
     * because it merges their metric series and their log streams.
     *
     * "app" stays first in the app list. Reordering it renames every workload
     * in every cluster that already resolved, and where a pod carries both it
     * and app.kubernetes.io/name the two nearly always agree anyway. */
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
    /* As far as a line may be, as config_parse() has it. */
    c->json.max_line_bytes = c->input.max_line_bytes;
    parse_config_index(&c->json);

    c->multiline.dflt = multiline_rule_defaults();
    /* c->redact stays zeroed: no keys, no shapes, masking off. What counts as
     * a secret is an operator's decision, not a default's guess. */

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

    /* A catch-all to the one sink. Allocated from the arena like everything
     * else so config_free stays a single arena_free. Its priority is the one
     * a written single-rule routes list gets, so everything that belongs in
     * front of the configured band -- an override, a LogConfig tier -- sits
     * in front of the default table too. */
    route_rule *r = arena_calloc(&c->arena, sizeof(*r));
    if (!r || !route_rule_ready(r, &c->arena)) {
        config_free(c);
        return nullptr;
    }
    r->sinks         = 1u;
    r->priority      = ROUTE_PRIORITY_STEP;
    c->routes.rules  = r;
    c->routes.count  = 1;
    /* What the defaults read of a pod by name is kept of it as what a file
     * reads is: a process with no file runs on these as they are. */
    if (!settle_keep_first(c)) {
        config_free(c);
        return nullptr;
    }
    return c;
}

/* ----------------------------------------------------------------- load -- */

/* What one file may have in flight when the configuration does not say: as
 * much as the sink that can carry most has room for -- every batch it may
 * have in flight, full -- and never less than the default. A container that
 * is most of a node's traffic then fills what the sink was configured to
 * send, where a fixed allowance would read it a thousand lines a round trip
 * behind a sink told to keep four thousand in flight. */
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
    /* Zero is "not set", which the file cannot say: the least it can ask for
     * is INFLIGHT_PER_FILE_MIN. */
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

    /* Order matters: buffer defaults feed the sinks, and the sinks have to
     * exist before routes can name them. */
    bool ok = bind_input(&b, root) && bind_checkpoint(&b, root) && bind_buffer(&b, root) &&
              bind_telemetry(&b, root) && bind_shutdown(&b, root) && bind_security(&b, root) &&
              bind_enrich(&b, root) &&
              bind_control_plane(&b, root) &&
              bind_parse(&b, root) && bind_redact(&b, root) && bind_edit(&b, root) &&
              bind_sinks(&b, root) && bind_routes(&b, root) && enrich_fields_fit_sinks(&b);
    /* A rule about a namespace's label never holds where no namespace is
     * known, and a filter made of one waits for ever: said here, where it
     * is a line of the file, and not found out from logs that never come. */
    if (ok && b.asks_namespaces && !(c->enrich.kubernetes && c->enrich.namespaces)) {
        berr(&b, b.asks_namespaces_line,
             "a label of a namespace is asked about, and nothing watches the namespaces: set "
             "enrich.kubernetes.namespaces: true (the agent, or its control plane, needs to "
             "list and watch namespaces)");
        ok = false;
    }
    /* How an instance ended is what its pod's status says. */
    if (ok && c->input.termination_records && !c->enrich.kubernetes) {
        yaml_node *in = yaml_map_get(root, "input");
        yaml_node *tr = in ? yaml_map_get(in, "termination_records") : nullptr;
        berr(&b, tr ? tr->line : 0,
             "input.termination_records needs the pods, and enrich.kubernetes.enabled is false");
        ok = false;
    }
    /* And a pod's fields are read from its labels and annotations. */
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
    /* JSON parsing reaches as far as a line may be: a separate, smaller cap
     * here would ship a long JSON event as a plain message with none of its
     * fields, and nothing in the file would say why. */
    if (ok) {
        c->json.max_line_bytes = c->input.max_line_bytes;
        /* The key lists are final from here on. */
        parse_config_index(&c->json);
        /* Said one way or the other: the defaults this began from say it
         * follows the sinks, and a file that sets it does not. */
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

/* The pod annotation names sinks separated by commas or spaces and reads
 * "none" as nowhere; an agent reports its sinks to the control plane as one
 * comma-separated query parameter; and the control plane's page writes the
 * names it was told into a YAML flow list. A name any of them could not carry
 * whole could not be asked for, and one the control plane were told could
 * write a document of its own choosing -- so a name is a plain word, and what
 * a subscriber reports is held to the same. */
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
 * Rules that arrive over a socket rather than out of the ConfigMap, and are
 * consulted before it. The document is parsed into a `config` of its own whose
 * only meaningful fields are its arena, its sink names and its route table --
 * which is what lets bind_route_list run over it unchanged, and is why an
 * override is validated by exactly the code that validates the file.
 */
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

config *config_for_sink_names(const char *const *names, uint32_t count)
{
    config *c = calloc(1, sizeof(*c));
    if (!c)
        return nullptr;
    arena_init(&c->arena, 4u * 1024u);
    c->generation = next_generation();
    for (uint32_t i = 0; i < count && i < CONFIG_MAX_SINKS; i++) {
        c->sinks[i].name = arena_strdup(&c->arena, names[i]);
        if (!c->sinks[i].name) {
            config_free(c);
            return nullptr;
        }
        c->sink_count++;
    }
    return c;
}

config_overlay *config_overlay_parse(const config *base, const char *text, size_t len, char *err,
                                     size_t errcap)
{
    /* A nullptr base means "check the shape, not the sink names". The control
     * plane validating what somebody typed is in exactly that position: it
     * knows the rules language but not what sinks the agents were configured
     * with, and the alternative -- refusing every named sink -- would make the
     * page unable to save anything at all. */
    const bool sinks_unknown = (base == nullptr);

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

    /* The sink names are copied, not borrowed. An overlay is meant to outlive
     * the configuration it was parsed against -- a reload builds a new one and
     * frees the old -- and a name still pointing into that freed arena would
     * keep reading correctly right up until the allocator handed those bytes
     * to somebody else. */
    for (uint32_t i = 0; base && i < base->sink_count && i < CONFIG_MAX_SINKS; i++) {
        o->shim->sinks[i].name = arena_strdup(&o->shim->arena, base->sinks[i].name);
        if (!o->shim->sinks[i].name) {
            config_overlay_free(o);
            if (errcap)
                snprintf(err, errcap, "out of memory");
            return nullptr;
        }
        o->shim->sink_count++;
    }

    /* An empty document is the cleared overlay, and it has to be spellable:
     * it is what "remove every override" writes, and refusing it would mean
     * the only way back to the ConfigMap alone was to edit the ConfigMap. */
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

    /* The rules are spelled exactly like the file's, so this is the mistake
     * people will actually make -- pasting a block from the ConfigMap. Say
     * which key this document wants rather than "unknown setting". */
    if (yaml_map_get(root, "routes")) {
        if (errcap)
            snprintf(err, errcap,
                     "an override document names its rules \"overrides\", not \"routes\": they "
                     "are consulted before the configured routes rather than replacing them");
        config_overlay_free(o);
        return nullptr;
    }

    binder     b  = { .c = o->shim, .err = err, .errcap = errcap,
                      .sinks_unknown = sinks_unknown };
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
 * See config.h. Shaped like the overlay -- a shim config carrying the arena,
 * the sink names and the route table -- plus the three decision lists that
 * routing does not have. Machine-written by the control plane, so several
 * things the overlay tolerates are errors here: a route without a priority,
 * a version this parser does not speak.
 */
/* How many of the resources left out of a document it names; the count goes
 * on past them. */
static constexpr uint32_t LC_LEFT_OUT_NAMED = 16;

struct config_logconfig {
    config             *shim;
    collect_rule       *collect;
    uint32_t            collect_count;
    multiline_override *multiline;
    uint32_t            multiline_count;
    text_override      *text;
    uint32_t            text_count;
    /* The edit rules are the shim's edit table, each with its origin. */
    char               *doc;
    size_t              doc_len;
    uint32_t            rule_count;
    /* Resources left out, and the first of them: origin (nullptr for a rule
     * that names none) and the sink it names that this agent does not have,
     * or nullptr where its edit rules do not fit a record. See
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
        /* File-scoped, not path-only: labels are allowed here, unlike the
         * configured rules, because this list is resolved in the pipeline
         * against pod metadata -- and a file whose metadata has not arrived
         * defers rather than joining wrongly. */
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

/* The edit section: rules as the ConfigMap's edit section takes them, each
 * with the resource it came from. What turns on the agent's own
 * configuration -- how many fields the rules add beside what a line can
 * have lifted, and how long a value set may be -- is not checked here,
 * where the control plane checking its output has none: see leave_out().
 * Nor is a rule that removes or renames a field the agent takes as a
 * record's severity, time or message: it finds none. */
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

/* The resource a LogConfig document's list entry says it was compiled from,
 * or nullptr. */
static const char *lc_origin(yaml_node *item)
{
    const char *s = nullptr;
    yaml_node  *o = item && item->kind == YAML_MAP ? yaml_map_get(item, "origin") : nullptr;
    return o && yaml_as_string(o, &s) ? s : nullptr;
}

/* The first sink a route entry names that `base` does not have, or nullptr. */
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

/* Entry i of a section, or nullptr. */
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

/* Whether the edit rules of `t` marked in `in`, after the ConfigMap's
 * (`all` holds those, and room for the rest), fit a record beside what
 * `base` lets a line have lifted: no more fields added to one record than
 * there is room for, as the ConfigMap's own are held to (bind_edit), and
 * no value set longer than a lifted one may be. */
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

/* The resources whose edit rules do not fit a record, added to `gone`, and
 * the rules naming none that do not, marked in `alone`. In the order the
 * rules apply, a resource's rules all at once: the first that fit are kept,
 * and any after one that did not are kept when they fit. False only out of
 * memory. */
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

    /* All of them at once first: what fits whole needs no more asking. */
    for (uint32_t i = 0; i < t->count; i++)
        in[i] = !lc_gone(gone, *ngone, t->rules[i].origin);
    if (!lc_edit_fits(base, all, mine, t, in)) {
        memset(in, 0, t->count);
        for (uint32_t i = 0; i < t->count; i++) {
            const char *o = t->rules[i].origin;
            if (in[i] || lc_gone(gone, *ngone, o))
                continue; /* taken with its resource, or left out with it */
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

/* A resource is left out here -- every rule of it, in every section -- when
 * its routes name a sink this agent does not have, or when its edit rules,
 * after the ConfigMap's and those of the resources before it, would not fit
 * a record (lc_edit_fits); and the rest of the document is in force. It is
 * what the control plane does itself when it can check the resources
 * against the agents' ConfigMap, and what it cannot do when it has nothing
 * to check them against: one team's typo, refused whole here, would freeze
 * every team's LogConfigs on every node, and leave a node starting with
 * none of them. A rule that says no resource is its own, and goes alone.
 * Run on a document already bound whole, so that what is wrong in shape
 * anywhere still refuses all of it; entry i of each section is rule i of
 * what it bound. False only out of memory. */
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
        /* Not onto itself: a rule is large, and the copy is a memcpy. */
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
    /* A value an edit rule sets is held to the agent's bound apart, in
     * leave_out(). */
    d->shim->json.max_field_bytes = SIZE_MAX;
    memcpy(d->doc, text, len);
    d->doc[len] = '\0';
    d->doc_len  = len;

    /* Copied, not borrowed: the document outlives the configuration it was
     * parsed against, exactly as the overlay does. */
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

    /* The cleared document: no LogConfigs anywhere. It has to be spellable,
     * because it is what deleting the last resource pushes. */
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

    /* Sink names, and what the edit rules ask of a record's room, are not
     * this binding's question: leave_out() asks them of the whole document
     * once it is bound. */
    binder b = { .c = d->shim, .err = err, .errcap = errcap, .sinks_unknown = true };

    /* Refused whole rather than picked over: a future control plane that
     * bumps the version is saying the meaning changed, and running the parts
     * this parser happens to recognise would apply a policy nobody wrote. */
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

/* The same question with the pod cache in hand. This exists because the
 * binder has always *allowed* a text rule to name a label -- file-scoped is
 * the restriction, not path-only -- while the resolver above silently ignored
 * the condition and matched too broadly. Three-valued, and an unanswerable
 * rule simply does not match: the parser choice must never hold a line
 * hostage to enrichment. */
text_mode config_text_for_meta(const config *c, const pod_identity *id, const pod_meta *meta)
{
    for (uint32_t i = 0; i < c->text.rule_count; i++) {
        if (match_rule_check(&c->text.rules[i].match, id, meta) == MATCH_YES)
            return c->text.rules[i].mode;
    }
    return c->text.dflt;
}

/* The ConfigMap's explicit per-container knowledge, rules only. A LogConfig
 * that says `auto` yields to a configured rule that names this container's
 * format, and to nothing else: the ConfigMap's *default* is exactly what
 * auto exists to replace. First decisive match answers; a matching rule
 * that itself says auto declines the claim rather than passing it down. */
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

/* The multiline twin of config_text_rule_for_meta: rules only, never the
 * default, and a matching rule that says auto declines the claim. */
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

static bool lists_differ(const char *const *a, uint32_t an, const char *const *b, uint32_t bn)
{
    if (an != bn)
        return true;
    for (uint32_t i = 0; i < an; i++)
        if (differs(a[i], b[i]))
            return true;
    return false;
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

/* Order counts as a difference. Two maps holding the same pairs in a different
 * order are the same configuration, but telling that apart costs a sort, and
 * the answer either way is "restart to change this" -- so the cheap comparison
 * is the one that can only ever refuse a reload that was already refusable. */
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
        /* The counter is opened once and the metric is defined from whether
         * that worked, so turning it on later would leave a series nothing
         * ever writes to. */
        { cur->telemetry.instructions != next->telemetry.instructions,
          "telemetry.instructions" },
        /* Put in force once, at startup, and never undone. */
        { cur->security.landlock != next->security.landlock, "security.landlock" },
        { cur->security.seccomp != next->security.seccomp, "security.seccomp" },
        { cur->input.read_chunk != next->input.read_chunk, "input.read_chunk" },
        { cur->input.max_line_bytes != next->input.max_line_bytes, "input.max_line_bytes" },
        { cur->input.max_record_bytes != next->input.max_record_bytes,
          "input.max_record_bytes" },
        /* The watcher's accept and routes-nowhere callbacks are startup
         * wiring, like the listener socket: watcher_reconfigure applies
         * neither, so a flipped value here would be accepted and ignored. */
        { cur->input.skip_unrouted != next->input.skip_unrouted, "input.skip_unrouted" },
        /* Every sink copies this at construction, because it decides how a
         * lifted value spelling null is written; the parser reads it live.
         * The two must agree, so a change is a restart. */
        { cur->json.lift_nulls != next->json.lift_nulls, "parse.json.lift_nulls" },

        /* The apiserver watch is built once, at startup, from all of these --
         * there is no k8s_reconfigure -- so a reload that changed one would be
         * accepted and then ignored, which is the failure this whole list
         * exists to prevent. enrich.sink_annotation, enrich.workload,
         * enrich.fields and enrich.workload_metrics are deliberately absent:
         * those do apply. */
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
        /* As it applies: the default said in so many words is no change.
         * Only an agent reloads. */
        { config_max_pods(cur, false) != config_max_pods(next, false),
          "enrich.kubernetes.max_pods" },

        /* Same reason as the block above, one layer out: which client exists
         * is decided once, at startup, and the client itself copies its
         * endpoint and its backoff when it is built. A reload that changed one
         * would be accepted and then ignored, which is the failure this list
         * exists to prevent. */
        { cur->enrich.source != next->enrich.source, "enrich.kubernetes.source" },
        { differs(cur->enrich.control_plane.endpoint, next->enrich.control_plane.endpoint),
          "enrich.kubernetes.control_plane.endpoint" },
        { differs(cur->enrich.control_plane.token_file, next->enrich.control_plane.token_file),
          "enrich.kubernetes.control_plane.token_file" },
        { cur->enrich.control_plane.reconnect_min_ms != next->enrich.control_plane.reconnect_min_ms,
          "enrich.kubernetes.control_plane.reconnect_min" },
        { cur->enrich.control_plane.reconnect_max_ms != next->enrich.control_plane.reconnect_max_ms,
          "enrich.kubernetes.control_plane.reconnect_max" },

        /* The listener is an open socket and the rest are sized tables and
         * buffers, so all of it is startup-only -- telemetry.listen is refused
         * for exactly the same reason. */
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
        { differs(cur->control_plane.ui.listen, next->control_plane.ui.listen),
          "control_plane.ui.listen" },
        { lists_differ(cur->control_plane.ui.hosts, cur->control_plane.ui.host_count,
                       next->control_plane.ui.hosts, next->control_plane.ui.host_count),
          "control_plane.ui.hosts" },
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

/* A sink is an open file or a connection, with a batch part-way through it
 * and arrays sized from its batch: none of that is rebuilt underneath a batch
 * already in flight. So a sink whose settings changed is a new sink, made
 * from them, and the one it replaces delivers what it holds first -- which
 * is why this has to see every setting: one it missed would be a change
 * accepted and quietly not applied, the failure that costs an afternoon. */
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
        /* The path, not the contents. A rotated Secret keeps the same file
         * name and is picked up on the next rejection, which is the whole
         * reason these are files -- so only pointing at a different file
         * is a change the running sink cannot make. */
        { differs(a->password_file, b->password_file), "password_file" },
        { differs(a->api_key_file, b->api_key_file), "api_key_file" },
        { a->document_ids != b->document_ids, "document_ids" },
        /* Same reasoning as password_file: the path, not the contents. */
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
         * a sink is never rebuilt under a live batch. */
        { a->grpc != b->grpc, "transport" },
        { a->structured_metadata != b->structured_metadata, "structured_metadata" },
        { a->labels != b->labels, "labels" },
        { label_fields_differ(a, b), "label_fields" },
        /* Before the queue, which follows them when nobody set one: a
         * changed batch is then what the reload names as the change. */
        { a->batch_entries != b->batch_entries, "batch_entries" },
        { a->batch_bytes != b->batch_bytes, "batch_bytes" },
        { a->queue_records != b->queue_records, "queue_records" },
        { a->queue_bytes != b->queue_bytes, "queue_bytes" },
        { a->batch_timeout_ms != b->batch_timeout_ms, "batch_timeout" },
        { a->batches_in_flight != b->batches_in_flight, "batches_in_flight" },
        { a->max_push_bytes != b->max_push_bytes, "max_push_bytes" },
        { a->timeout_ms != b->timeout_ms, "timeout" },
        { a->idle_timeout_ms != b->idle_timeout_ms, "idle_timeout" },
        /* From parse.json.lift_nulls, which a reload cannot change; here
         * for completeness, so that every field is compared. */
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
