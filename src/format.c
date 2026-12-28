#include "pattern.h"

#include <string.h>

#include "parser_api.h"

// The compiler resolves capture names to slots. Only keys in a captured map
// still need a lookup at emission. A source may be absent, even on a match.
typedef struct {
    const char *s;
    size_t      len;
} span;

enum { REF_RAW = -1, REF_LITERAL = -2 };

typedef struct {
    const parser_function *fn;
    span                   arg;
} slice_call;

typedef struct {
    int               slot;
    span              key;
    const slice_call *call;
} value_ref;

typedef struct {
    value_ref *refs;
    unsigned   count;
    unsigned   role;
    int        map;
    bool       consume;
    bool       required;
} selection;

typedef struct {
    span         key;
    uint64_t     low, high;
    log_severity level;
} level_map;

typedef struct {
    selection    from;
    level_map   *entries;
    unsigned     count;
    log_severity fallback;
} level_spec;

typedef struct {
    selection   from;
    clock_type  clock;
    bool        layout;
    uint64_t    fallback;
    uint8_t     fallback_digits;
} time_spec;

typedef struct {
    selection *parts;
    unsigned   count;
    span       fallback;
} message_spec;

typedef enum { DUP_FIRST, DUP_LAST, DUP_KEEP, DUP_REJECT } duplicate_policy;

typedef struct {
    span      key;
    value_ref value;
    span      omit;
    bool      required;
} projection;

typedef struct {
    projection      *explicit;
    unsigned         count;
    int              map;
    duplicate_policy duplicates;
} field_spec;

typedef struct {
    const pattern   *pat;
    const pat_guard *when;
} predicate;

typedef struct {
    predicate    test;
    message_spec message;
} detail_rule;

typedef enum { SUBJECT_HEAD, SUBJECT_EVENT, SUBJECT_LAST } subject;

typedef struct {
    predicate        test;
    subject          on;
    level_spec       severity;
    bool             override;
} inference;

typedef struct {
    const char      *id;
    const char      *remember;
    const pat_guard *retry;
    const pat_guard *remember_if;
    bool             probe;
    bool             configured_roles;
    bool             raw_map;
    predicate        test;
    subject          on;
    text_mode        builtin;
    const char      *parser;
    message_spec     message;
    level_spec       severity;
    time_spec        time;
    field_spec       fields;
    detail_rule     *detail;
    unsigned         details;
    unsigned         steps;
} format_action;

typedef struct {
    const format_action *action;
    uint16_t             remember;
} format_rule;

struct format_program {
    format_rule *rules;
    unsigned     count;
    unsigned     steps;
    inference   *infer;
    unsigned     inferences;
    bool         custom_infer;
    bool         explicit_json;
    bool         prefer_last;
};

static span str_span(const char *s)
{
    return (span){ s, strlen(s) };
}

static bool same_span(span a, span b)
{
    return a.len == b.len && memcmp(a.s, b.s, a.len) == 0;
}

static bool is(const yaml_node *node, const char *name)
{
    return node && node->kind == YAML_SCALAR && strcmp(node->u.scalar.s, name) == 0;
}

static bool option(pat_builder *b, yaml_node *n, const char *key, bool *out)
{
    yaml_node *v = yaml_map_get(n, key);
    return !v || yaml_as_bool(v, out) || pat_error(b, v, "%s must be a boolean", key);
}

static bool decimal(span value, uint64_t *out)
{
    if (!value.len)
        return false;
    uint64_t v = 0;
    for (size_t i = 0; i < value.len; i++) {
        unsigned digit = (unsigned)(value.s[i] - '0');
        if (digit > 9 || v > (UINT64_MAX - digit) / 10)
            return false;
        v = v * 10 + digit;
    }
    *out = v;
    return true;
}

static bool charge(pat_builder *b, const yaml_node *node, unsigned *steps, unsigned count)
{
    if (count > PAT_MAX_STEPS - *steps)
        return pat_error(b, node, "format exceeds %d steps", PAT_MAX_STEPS);
    *steps += count;
    return true;
}

static const char *copy_bytes(pat_builder *b, const char *s, size_t n)
{
    char *copy = pat_alloc(b, n + 1);
    if (copy)
        memcpy(copy, s, n);
    return copy;
}

static bool bind_ref(pat_builder *b, const yaml_node *n, const pattern *p, value_ref *out)
{
    if (is(n, "raw")) {
        out->slot = REF_RAW;
        return true;
    }
    if (n->kind != YAML_SCALAR || !n->u.scalar.len || strlen(n->u.scalar.s) != n->u.scalar.len)
        return pat_error(b, n, "expected a capture name");
    const char *name = n->u.scalar.s;
    size_t base_len = strcspn(name, ".[");
    const char *base = name[base_len] ? copy_bytes(b, name, base_len) : name;
    if (!base)
        return false;
    int slot = p ? pat_index(p, base) : -1;
    if (slot < 0)
        return pat_error(b, n, "unknown capture '%s'", name);
    if (name[base_len]) {
        const char *key;
        size_t len;
        if (!pat_key(name + base_len, &key, &len) || !p->slots[slot].map)
            return pat_error(b, n, "'%s' requires a map capture and key", name);
        out->key = (span){ copy_bytes(b, key, len), len };
        if (!out->key.s)
            return false;
    } else if (p->slots[slot].map) {
        return pat_error(b, n, "map '%s' needs a key", name);
    }
    out->slot = slot;
    return true;
}

static bool bind_source(pat_builder *b, yaml_node *n, const pattern *p, value_ref *out,
                        unsigned *steps)
{
    if (n->kind != YAML_MAP)
        return bind_ref(b, n, p, out);
    const yaml_node *call = yaml_map_get(n, "call");
    const yaml_node *from = yaml_map_get(n, "from");
    const yaml_node *arg = yaml_map_get(n, "arg");
    if (!call || !from || from->kind != YAML_SCALAR)
        return pat_error(b, n, "a value function needs call and a single source in from");
    const char *name = pat_string(b, call);
    if (!name)
        return false;
    const parser_function *fn = parser_lookup(name);
    if (!fn || !fn->slice)
        return pat_error(b, call, "expected a slice function, got '%s'", name);
    if (!charge(b, call, steps, 1))
        return false;
    const char *literal = nullptr;
    if (fn->signature == PARSER_TEXT) {
        if (arg)
            return pat_error(b, arg, "'%s' does not accept arg", name);
    } else {
        if (!arg)
            return pat_error(b, call, "'%s' requires arg", name);
        literal = pat_string(b, arg);
        if (!literal)
            return false;
    }
    if (fn->signature == PARSER_MAP_KEY) {
        int slot = p && strlen(from->u.scalar.s) == from->u.scalar.len
                       ? pat_index(p, from->u.scalar.s) : -1;
        if (slot < 0 || !p->slots[slot].map)
            return pat_error(b, from, "'%s' requires a map capture", name);
        // A literal get is a direct key reference. Keep the selected field
        // for consumption, duplicate policy and timestamp restoration.
        out->slot = slot;
        out->key = str_span(literal);
        return true;
    }
    if (!bind_ref(b, from, p, out))
        return false;
    slice_call *op = pat_alloc(b, sizeof(*op));
    if (!op)
        return false;
    op->fn = fn;
    if (literal)
        op->arg = str_span(literal);
    out->call = op;
    return true;
}

static bool one_ref(pat_builder *b, selection *out, value_ref ref)
{
    out->refs = pat_alloc(b, sizeof(*out->refs));
    if (!out->refs)
        return false;
    out->refs[0] = ref;
    out->count   = 1;
    return true;
}

// Both from: [kv.msg, kv.message] and from: kv, keys: [msg, message]
// compile to the same ranked selection.
static bool bind_selection(pat_builder *b, yaml_node *n, const pattern *p, selection *out,
                           unsigned *steps)
{
    yaml_node *from = n->kind == YAML_MAP ? yaml_map_get(n, "from") : n;
    yaml_node *keys = yaml_map_get(n, "keys");
    if (!from)
        return pat_error(b, n, "missing from in format projection");
    if (!option(b, n, "consume", &out->consume) || !option(b, n, "required", &out->required))
        return false;
    if (yaml_map_get(n, "call")) {
        if (keys)
            return pat_error(b, keys, "choose either call or keys");
        from = n;
    }
    int map = -1;
    if (keys) {
        if (from->kind != YAML_SCALAR || !p || (map = pat_index(p, from->u.scalar.s)) < 0 ||
            !p->slots[map].map)
            return pat_error(b, n, "keys requires a map capture in from");
        if (keys->kind != YAML_SEQ) {
            if (is(keys, "time_keys"))
                out->role = PARSE_ROLE_TIME;
            else if (is(keys, "severity_keys"))
                out->role = PARSE_ROLE_SEVERITY;
            else if (is(keys, "message_keys"))
                out->role = PARSE_ROLE_MESSAGE;
            else
                return pat_error(b, keys, "expected a list or configured role keys");
            out->map = map;
            return true;
        }
        from = keys;
    }
    unsigned count = from->kind == YAML_SEQ ? from->u.seq.count : 1;
    if (!count || count > PARSE_MAX_KEYS)
        return pat_error(b, from, "expected 1 to %d ranked sources", PARSE_MAX_KEYS);
    out->refs = pat_alloc(b, count * sizeof(*out->refs));
    if (!out->refs)
        return false;
    out->count = count;
    for (unsigned i = 0; i < count; i++) {
        yaml_node *v = from->kind == YAML_SEQ ? from->u.seq.items[i] : from;
        value_ref *r = &out->refs[i];
        if (keys) {
            const char *name = pat_string(b, v);
            if (!name)
                return false;
            r->slot = map;
            r->key  = str_span(name);
        } else if (!bind_source(b, v, p, r, steps) || (v != n && !pat_done(b, v))) {
            return false;
        }
        if (out->consume && !r->key.s)
            return pat_error(b, v, "consume requires a map key");
    }
    return true;
}

static bool bind_level(pat_builder *b, yaml_node *n, log_severity *out)
{
    if (n->kind == YAML_SCALAR && log_severity_parse(n->u.scalar.s, n->u.scalar.len, out))
        return true;
    return pat_error(b, n, "invalid severity");
}

static bool bind_level_map(pat_builder *b, yaml_node *n, bool ranges, level_spec *out)
{
    if (!n)
        return true;
    for (yaml_pair *e = n->u.map.first; e; e = e->next) {
        e->used = true;
        level_map *item = &out->entries[out->count];
        if (!bind_level(b, e->value, &item->level))
            return false;
        if (ranges) {
            const char *sep = strstr(e->key, "..");
            if (!sep || !decimal((span){ e->key, (size_t)(sep - e->key) }, &item->low) ||
                !decimal(str_span(sep + 2), &item->high) || item->low > item->high)
                return pat_error(b, e->value, "invalid severity range '%s'", e->key);
            for (unsigned i = 0; i < out->count; i++) {
                const level_map *prev = &out->entries[i];
                if (!prev->key.s && prev->low <= item->high && item->low <= prev->high)
                    return pat_error(b, e->value, "overlapping severity range '%s'", e->key);
            }
        } else {
            const char *key = copy_bytes(b, e->key, strlen(e->key));
            if (!key)
                return pat_error(b, n, "out of memory");
            item->key = str_span(key);
        }
        out->count++;
    }
    return true;
}

static bool bind_severity(pat_builder *b, yaml_node *n, const pattern *p, level_spec *out,
                          unsigned *steps)
{
    if (!n)
        return true;
    if (n->kind == YAML_SCALAR && (!p || pat_index(p, n->u.scalar.s) < 0) &&
        log_severity_parse(n->u.scalar.s, n->u.scalar.len, &out->fallback))
        return true;
    if (!bind_selection(b, n, p, &out->from, steps))
        return false;
    yaml_node *fallback = yaml_map_get(n, "default");
    if (fallback && !bind_level(b, fallback, &out->fallback))
        return false;
    yaml_node *map    = yaml_map_get(n, "map");
    yaml_node *ranges = yaml_map_get(n, "ranges");
    if (map || ranges) {
        if ((map && map->kind != YAML_MAP) || (ranges && ranges->kind != YAML_MAP))
            return pat_error(b, n, "severity map and ranges must be mappings");
        unsigned count = (map ? map->u.map.count : 0) + (ranges ? ranges->u.map.count : 0);
        if (!count || count > PAT_MAX_CAPTURES)
            return pat_error(b, n, "expected 1 to %d severity mappings", PAT_MAX_CAPTURES);
        out->entries = pat_alloc(b, count * sizeof(*out->entries));
        if (!out->entries || !bind_level_map(b, map, false, out) ||
            !bind_level_map(b, ranges, true, out))
            return false;
    }
    return pat_done(b, n);
}

static bool bind_time(pat_builder *b, yaml_node *n, const pattern *p, time_spec *out,
                      unsigned *steps)
{
    if (!n)
        return true;
    if (!bind_selection(b, n, p, &out->from, steps))
        return false;
    yaml_node *layout = yaml_map_get(n, "layout");
    if (layout) {
        if (layout->kind != YAML_SCALAR || !scan_clock_kind(layout->u.scalar.s, &out->clock))
            return pat_error(b, layout, "unknown time layout");
        out->layout = true;
    }
    yaml_node *fallback = yaml_map_get(n, "default");
    // Keeping the CRI instant satisfies a required time just like a
    // literal default. It needs no timestamp override at runtime.
    if (is(fallback, "cri"))
        out->from.required = false;
    else if (fallback && (fallback->kind != YAML_SCALAR ||
                          !parse_ts_from_text(fallback->u.scalar.s, fallback->u.scalar.len,
                                              &out->fallback, &out->fallback_digits) ||
                          !out->fallback))
        return pat_error(b, fallback, "time default must be cri or a timestamp");
    return pat_done(b, n);
}

static bool bind_message(pat_builder *b, yaml_node *n, const pattern *p, message_spec *out,
                         unsigned *steps)
{
    if (!n)
        return true;
    unsigned count = n->kind == YAML_SEQ ? n->u.seq.count : 1;
    if (!count || count > PAT_MAX_CAPTURES)
        return pat_error(b, n, "expected 1 to %d message parts", PAT_MAX_CAPTURES);
    out->parts = pat_alloc(b, count * sizeof(*out->parts));
    if (!out->parts)
        return false;
    out->count = count;
    for (unsigned i = 0; i < count; i++) {
        yaml_node *part = n->kind == YAML_SEQ ? n->u.seq.items[i] : n;
        yaml_node *literal = yaml_map_get(part, "literal");
        if (literal) {
            if (literal->kind != YAML_SCALAR)
                return pat_error(b, literal, "expected a literal string");
            const char *s = pat_string(b, literal);
            if (!s || !one_ref(b, &out->parts[i], (value_ref){ .slot = REF_LITERAL, .key = str_span(s) }))
                return pat_error(b, literal, "out of memory");
        } else if (!bind_selection(b, part, p, &out->parts[i], steps)) {
            return false;
        }
        yaml_node *fallback = part == n ? yaml_map_get(n, "default") : nullptr;
        if (fallback) {
            const char *s = pat_string(b, fallback);
            if (!s)
                return false;
            out->fallback = str_span(s);
        }
        if (!pat_done(b, part))
            return false;
    }
    return true;
}

static bool bind_fields(pat_builder *b, yaml_node *n, const pattern *p, field_spec *out,
                        unsigned *steps)
{
    out->map = -1;
    if (!n)
        return true;
    if (n->kind != YAML_MAP)
        return pat_error(b, n, "fields must be a mapping");
    yaml_node *from = yaml_map_get(n, "from");
    if (from) {
        if (!p || from->kind != YAML_SCALAR || (out->map = pat_index(p, from->u.scalar.s)) < 0 ||
            !p->slots[out->map].map)
            return pat_error(b, from, "fields.from must name a map capture");
        yaml_node *dup = yaml_map_get(n, "duplicates");
        if (is(dup, "last"))
            out->duplicates = DUP_LAST;
        else if (is(dup, "keep"))
            out->duplicates = DUP_KEEP;
        else if (is(dup, "reject"))
            out->duplicates = DUP_REJECT;
        else if (dup && !is(dup, "first"))
            return pat_error(b, dup, "duplicates must be first, last, keep or reject");
    }
    unsigned count = n->u.map.count - (from ? 1u : 0u) -
                     (from && yaml_map_get(n, "duplicates") ? 1u : 0u);
    if (count > PARSE_MAX_FIELDS)
        return pat_error(b, n, "at most %d explicit fields", PARSE_MAX_FIELDS);
    if (count && !(out->explicit = pat_alloc(b, count * sizeof(*out->explicit))))
        return false;
    for (yaml_pair *e = n->u.map.first; e; e = e->next) {
        if (e->used)
            continue;
        e->used = true;
        projection *proj = &out->explicit[out->count++];
        if (!*e->key || strlen(e->key) > PARSE_MAX_KEY_BYTES)
            return pat_error(b, e->value, "invalid field name");
        const char *name = copy_bytes(b, e->key, strlen(e->key));
        if (!name)
            return pat_error(b, n, "out of memory");
        proj->key = str_span(name);
        yaml_node *spec = e->value;
        if (spec->kind == YAML_MAP) {
            yaml_node *omit = yaml_map_get(spec, "omit");
            if (omit) {
                const char *s = pat_string(b, omit);
                if (!s)
                    return false;
                proj->omit = str_span(s);
            }
            if (!option(b, spec, "required", &proj->required))
                return false;
            if (!yaml_map_get(spec, "call"))
                spec = yaml_map_get(spec, "from");
            if (!spec)
                return pat_error(b, e->value, "missing from in field projection");
        }
        if (!bind_source(b, spec, p, &proj->value, steps) || !pat_done(b, spec) ||
            (spec != e->value && !pat_done(b, e->value)))
            return false;
    }
    return true;
}

static bool bind_predicate(pat_builder *b, yaml_node *n, predicate *out, unsigned *steps,
                           const pattern *head, bool result)
{
    if (n->kind != YAML_MAP)
        return pat_error(b, n, "expected a format rule mapping");
    yaml_node *pat = yaml_map_get(n, "pattern");
    yaml_node *when = yaml_map_get(n, "when");
    if (pat && (!(out->pat = pat_get(b, pat)) ||
                !pat_pattern_states(b, pat, out->pat, nullptr, 0, nullptr, 0)))
        return false;
    if (when) {
        out->when = pat_condition(b, when, out->pat);
        if (!out->when || (!result && !pat_result_ok(b, when, out->when)) ||
            !pat_states(b, when, out->when, nullptr, 0, nullptr, 0) ||
            !pat_heads(b, when, out->when, head ? &head : nullptr, head ? 1 : 0) ||
            !charge(b, when, steps, pat_guard_steps(out->when)))
            return false;
    }
    return charge(b, n, steps, 1 + (out->pat ? out->pat->steps : 0));
}

static bool bind_subject(pat_builder *b, yaml_node *n, bool last, subject *out)
{
    yaml_node *on = yaml_map_get(n, "subject");
    if (!on || is(on, "head"))
        *out = SUBJECT_HEAD;
    else if (is(on, "event"))
        *out = SUBJECT_EVENT;
    else if (last && is(on, "last"))
        *out = SUBJECT_LAST;
    else
        return pat_error(b, on, "expected subject head, event%s", last ? " or last" : "");
    return true;
}

static bool bind_detail(pat_builder *b, yaml_node *n, format_action *a)
{
    if (!n)
        return true;
    if (a->on == SUBJECT_EVENT)
        return pat_error(b, n, "detail cannot be applied to an event subject");
    if (is(n, "append"))
        return true;
    if (n->kind != YAML_SEQ || n->u.seq.count > PAT_MAX_STEPS)
        return pat_error(b, n, "detail must be append or a list of rules");
    a->details = n->u.seq.count;
    a->detail  = pat_alloc(b, a->details * sizeof(*a->detail));
    if (!a->detail)
        return false;
    for (unsigned i = 0; i < a->details; i++) {
        detail_rule *d = &a->detail[i];
        yaml_node *item = n->u.seq.items[i];
        yaml_node *msg = yaml_map_get(item, "message");
        if (!msg)
            return pat_error(b, item, "missing detail message");
        if (!bind_predicate(b, item, &d->test, &a->steps, a->test.pat, false) ||
            !bind_message(b, msg, d->test.pat, &d->message, &a->steps) ||
            !charge(b, item, &a->steps, d->message.count) || !pat_done(b, item))
            return false;
    }
    return true;
}

static bool bind_infer(pat_builder *b, yaml_node *n, format_program *out)
{
    if (!n)
        return true;
    if (n->kind != YAML_SEQ || n->u.seq.count > PAT_MAX_STEPS)
        return pat_error(b, n, "infer must be a list of rules");
    out->custom_infer = true;
    out->inferences = n->u.seq.count;
    if (!out->inferences)
        return true;
    out->infer = pat_alloc(b, out->inferences * sizeof(*out->infer));
    if (!out->infer)
        return false;
    for (unsigned i = 0; i < out->inferences; i++) {
        yaml_node *entry = n->u.seq.items[i];
        inference *rule = &out->infer[i];
        yaml_node *level = yaml_map_get(entry, "severity");
        if (!level)
            return pat_error(b, entry, "missing infer severity");
        if (!bind_predicate(b, entry, &rule->test, &out->steps, nullptr, true) ||
            !bind_subject(b, entry, true, &rule->on) ||
            !bind_severity(b, level, rule->test.pat, &rule->severity, &out->steps) ||
            !charge(b, entry, &out->steps, rule->severity.count) ||
            !option(b, entry, "override", &rule->override) || !pat_done(b, entry))
            return false;
    }
    return true;
}

static bool configured_role(const selection *sel, int map, unsigned role)
{
    return sel->map == map && sel->role == role && sel->consume && !sel->required;
}

// Configured logfmt keys have streaming precedence. Only combine the
// assignments if every role uses that policy on the same captured map.
static bool configured_roles(const format_action *a)
{
    int map = a->fields.map;
    return map >= 0 && !a->fields.count && a->fields.duplicates == DUP_FIRST &&
           !a->details && a->message.count == 1 && !a->message.fallback.s &&
           !a->time.layout && !a->time.fallback && !a->severity.count &&
           a->severity.fallback == LOG_SEV_UNKNOWN &&
           configured_role(a->message.parts, map, PARSE_ROLE_MESSAGE) &&
           configured_role(&a->severity.from, map, PARSE_ROLE_SEVERITY) &&
           configured_role(&a->time.from, map, PARSE_ROLE_TIME);
}

static const format_action *bind_action(pat_builder *b, yaml_node *n)
{
    format_action *a = pat_alloc(b, sizeof(*a));
    if (!a || !bind_predicate(b, n, &a->test, &a->steps, nullptr, false) ||
        !bind_subject(b, n, false, &a->on))
        return nullptr;
    yaml_node *id = yaml_map_get(n, "id");
    yaml_node *remember = yaml_map_get(n, "remember");
    yaml_node *retry = yaml_map_get(n, "retry_when");
    const pattern *p = a->test.pat;
    if (remember && remember->kind == YAML_MAP) {
        yaml_node *when = yaml_map_get(remember, "when");
        yaml_node *target = yaml_map_get(remember, "rule");
        if (!when || !target) {
            pat_error(b, remember, "conditional remember needs when and rule");
            return nullptr;
        }
        a->remember_if = pat_condition(b, when, p);
        if (!a->remember_if || !pat_heads(b, when, a->remember_if, nullptr, 0) ||
            !pat_states(b, when, a->remember_if, nullptr, 0, nullptr, 0) ||
            !charge(b, when, &a->steps, pat_guard_steps(a->remember_if)) || !pat_done(b, remember))
            return nullptr;
        remember = target;
    }
    if ((id && !(a->id = pat_string(b, id))) ||
        (remember && !(a->remember = pat_string(b, remember))))
        return nullptr;
    if (a->id && (!*a->id || strlen(a->id) > 64 ||
                  a->id[strspn(a->id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")])) {
        pat_error(b, id, "expected a rule id of 1..64 letters, digits, dots, dashes or underscores");
        return nullptr;
    }
    if (retry) {
        a->retry = pat_condition(b, retry, p);
        if (!a->retry || !pat_result_ok(b, retry, a->retry) ||
            !pat_states(b, retry, a->retry, nullptr, 0, nullptr, 0) ||
            !pat_heads(b, retry, a->retry, nullptr, 0) ||
            !charge(b, retry, &a->steps, pat_guard_steps(a->retry)))
            return nullptr;
    }
    yaml_node *parser = yaml_map_get(n, "parser");
    if (parser) {
        if (parser->kind != YAML_SCALAR || !text_mode_from_name(parser->u.scalar.s, &a->builtin) ||
            a->builtin == TEXT_AUTO || a->builtin == TEXT_NONE) {
            pat_error(b, parser, "expected a concrete text parser");
            return nullptr;
        }
        a->parser = pat_string(b, parser);
        return a->parser && option(b, n, "probe", &a->probe) && pat_done(b, n) ? a : nullptr;
    }
    yaml_node *emit = yaml_map_get(n, "emit");
    if (!emit || emit->kind != YAML_MAP) {
        pat_error(b, n, "format rule requires an emit mapping");
        return nullptr;
    }
    if (!bind_message(b, yaml_map_get(emit, "message"), p, &a->message, &a->steps) ||
        !bind_severity(b, yaml_map_get(emit, "severity"), p, &a->severity, &a->steps) ||
        !bind_time(b, yaml_map_get(emit, "time"), p, &a->time, &a->steps) ||
        !bind_fields(b, yaml_map_get(emit, "fields"), p, &a->fields, &a->steps) ||
        !bind_detail(b, yaml_map_get(emit, "detail"), a) ||
        !charge(b, emit, &a->steps, a->message.count + a->fields.count + a->severity.count) ||
        !pat_done(b, emit) || !pat_done(b, n))
        return nullptr;
    a->configured_roles = configured_roles(a);
    // A raw access event with the entire map retained needs neither a
    // message writer nor a consumption/duplicate-policy pass.
    a->raw_map = a->fields.map >= 0 && !a->fields.count && a->fields.duplicates == DUP_FIRST &&
                 !a->severity.from.consume && !a->time.from.consume &&
                 (!a->message.count || (a->message.count == 1 && a->message.parts->count == 1 &&
                                        a->message.parts->refs[0].slot == REF_RAW &&
                                        !a->message.parts->refs[0].call));
    return a;
}

static int find_rule(const format_program *prog, const char *id)
{
    for (unsigned i = 0; i < prog->count; i++) {
        const char *name = prog->rules[i].action->id;
        if (name && strcmp(name, id) == 0)
            return (int)i;
    }
    return -1;
}

static bool push_action(pat_builder *b, const yaml_node *item, format_program *out,
                        const format_action *a)
{
    if (!a || !charge(b, item, &out->steps, a->steps))
        return false;
    if (a->id && find_rule(out, a->id) >= 0)
        return pat_error(b, item, "duplicate format rule id '%s'", a->id);
    if (!(out->count & (out->count - 1))) {
        size_t size = (out->count ? 2 * out->count : 1) * sizeof(*out->rules);
        format_rule *rules = pat_alloc(b, size);
        if (!rules)
            return false;
        if (out->count)
            memcpy(rules, out->rules, out->count * sizeof(*rules));
        out->rules = rules;
    }
    out->rules[out->count].action = a;
    out->count++;
    return true;
}

static bool include_rules(pat_builder *b, yaml_node *item, yaml_node *name, format_program *out)
{
    const format_program *included = pat_format(b, name);
    if (!included)
        return false;
    yaml_node *except = yaml_map_get(item, "except");
    if (except && (except->kind != YAML_SEQ || except->u.seq.count > PAT_MAX_STEPS))
        return pat_error(b, except, "except must be a list of format rule IDs");
    bool *skip = nullptr;
    if (except) {
        skip = pat_alloc(b, included->count * sizeof(*skip));
        if (!skip)
            return false;
        for (unsigned i = 0; i < except->u.seq.count; i++) {
            yaml_node *id = except->u.seq.items[i];
            int at = id->kind == YAML_SCALAR ? find_rule(included, id->u.scalar.s) : -1;
            if (at < 0 || skip[at])
                return pat_error(b, id, "unknown or repeated format rule in except");
            skip[at] = true;
        }
    }
    for (unsigned i = 0; i < included->count; i++)
        if ((!skip || !skip[i]) && !push_action(b, item, out, included->rules[i].action))
            return false;
    return pat_done(b, item);
}

const format_program *format_compile(pat_builder *b, yaml_node *def)
{
    format_program *out = pat_alloc(b, sizeof(*out));
    if (!out)
        return nullptr;
    yaml_node *rules = yaml_map_get(def, "rules");
    yaml_node *json = yaml_map_get(def, "json");
    yaml_node *prefer = yaml_map_get(def, "prefer");
    if (!rules || rules->kind != YAML_SEQ || rules->u.seq.count > PAT_MAX_STEPS) {
        pat_error(b, def, "format rules must be a list of at most %d rules", PAT_MAX_STEPS);
        return nullptr;
    }
    if (!is(yaml_map_get(def, "fallback"), "raw")) {
        pat_error(b, def, "format requires fallback: raw");
        return nullptr;
    }
    if (json && !is(json, "first") && !is(json, "explicit")) {
        pat_error(b, json, "json must be first or explicit");
        return nullptr;
    }
    if (prefer && !is(prefer, "last_match") && !is(prefer, "ordered")) {
        pat_error(b, prefer, "prefer must be ordered or last_match");
        return nullptr;
    }
    out->prefer_last = is(prefer, "last_match");
    out->explicit_json = is(json, "explicit");
    for (unsigned i = 0; i < rules->u.seq.count; i++) {
        yaml_node *n = rules->u.seq.items[i];
        yaml_node *include = yaml_map_get(n, "include");
        if (include) {
            if (!include_rules(b, n, include, out))
                return nullptr;
        } else if (!push_action(b, n, out, bind_action(b, n))) {
            return nullptr;
        }
    }
    for (unsigned i = 0; i < out->count; i++) {
        const char *remember = out->rules[i].action->remember;
        int target = remember ? find_rule(out, remember) : (int)i;
        if (target < 0) {
            pat_error(b, def, "unknown format rule in remember '%s'", remember);
            return nullptr;
        }
        out->rules[i].remember = (uint16_t)(target + 1);
    }
    if (!bind_infer(b, yaml_map_get(def, "infer"), out) || !pat_done(b, def))
        return nullptr;
    return out;
}

const format_program *format_template(pat_builder *b, const yaml_node *format)
{
    pattern *p = pat_alloc(b, sizeof(*p));
    format_action *a = pat_alloc(b, sizeof(*a));
    format_program *out = pat_alloc(b, sizeof(*out));
    if (!p || !a || !out || !scan_template(b, p, format))
        return nullptr;
    a->test.pat = p;
    a->steps = p->steps + 1;
    a->fields.map = -1;
    if (p->count && !(a->fields.explicit = pat_alloc(b, p->count * sizeof(projection))))
        return nullptr;
    for (unsigned i = 0; i < p->count; i++) {
        const char *name = p->slots[i].name;
        value_ref ref = { .slot = (int)i };
        selection *to;
        if (strcmp(name, "message") == 0) {
            a->message.parts = pat_alloc(b, sizeof(selection));
            if (!a->message.parts)
                return nullptr;
            a->message.count = 1;
            to = a->message.parts;
        } else if (strcmp(name, "level") == 0) {
            to = &a->severity.from;
        } else if (strcmp(name, "time") == 0) {
            to = &a->time.from;
        } else {
            a->fields.explicit[a->fields.count++] = (projection){ .key = str_span(name), .value = ref };
            continue;
        }
        if (!one_ref(b, to, ref))
            return nullptr;
        to->required = true;
    }
    return push_action(b, format, out, a) ? out : nullptr;
}

bool format_explicit_json(const format_program *prog)
{
    return prog && prog->explicit_json;
}

bool format_infers(const format_program *prog)
{
    return prog && prog->custom_infer;
}

void format_explain(const format_program *prog, FILE *out)
{
    fprintf(out, "format: %u rules, %u inference rules, %u steps, prefer=%s json=%s\n",
            prog->count, prog->inferences, prog->steps,
            prog->prefer_last ? "last_match" : "ordered", prog->explicit_json ? "explicit" : "first");
    for (unsigned i = 0; i < prog->count; i++) {
        const format_action *a = prog->rules[i].action;
        fprintf(out, "  rule %u", i + 1);
        if (a->id)
            fprintf(out, " id=%s", a->id);
        if (a->test.pat && a->test.pat->name)
            fprintf(out, " pattern=%s", a->test.pat->name);
        if (a->parser)
            fprintf(out, " parser=%s%s", a->parser, a->probe ? " probe" : "");
        if (a->configured_roles)
            fputs(" configured role keys", out);
        if (a->test.when)
            fputs(" guarded", out);
        if (a->remember)
            fprintf(out, " remember=%s", a->remember);
        fprintf(out, " subject=%s details=%u steps=%u\n",
                a->on == SUBJECT_HEAD ? "head" : "event", a->details, a->steps);
        if (a->test.pat && !a->test.pat->name)
            scan_explain(a->test.pat, out);
        pat_guard_explain(a->test.when, out);
        pat_guard_explain(a->retry, out);
        pat_guard_explain(a->remember_if, out);
        for (unsigned j = 0; j < a->details; j++)
            pat_guard_explain(a->detail[j].test.when, out);
    }
    for (unsigned i = 0; i < prog->inferences; i++)
        pat_guard_explain(prog->infer[i].test.when, out);
}

// Runtime. All spans borrowed by a parsed_line belong to the immutable plan,
// the current event or the same scratch arena used by the rest of the parser.
typedef struct {
    const pat_context *ctx;
    const pat_match   *match;
    const field_spec  *fields;
    field_mask         consumed;
} emission;

typedef struct {
    span item;
    const pat_value *capture;
    const log_field *field;
} selected;

static bool matches(const predicate *test, const pat_guard *retry, const pat_context *ctx,
                    pat_match *m)
{
    m->pat = nullptr;
    if (test->pat && !pat_run(test->pat, ctx, m))
        return false;
    const pat_guard *guard = retry ? retry : test->when;
    return !guard || pat_test(guard, ctx, m);
}

static bool lookup_plain(const emission *e, const value_ref *ref, selected *out)
{
    *out = (selected){ 0 };
    if (ref->slot == REF_RAW) {
        out->item = (span){ e->ctx->raw, e->ctx->len };
        return true;
    }
    if (ref->slot == REF_LITERAL) {
        out->item = ref->key;
        return true;
    }
    const pat_value *v = &e->match->values[ref->slot];
    if (!ref->key.s) {
        out->capture = v;
        out->item = (span){ v->s, v->len };
        return v->s != nullptr;
    }
    bool last = e->fields && e->fields->map == ref->slot && e->fields->duplicates == DUP_LAST;
    for (unsigned i = 0; i < v->count; i++) {
        const log_field *f = &v->fields[last ? v->count - 1 - i : i];
        if (same_span(ref->key, (span){ f->key, f->key_len })) {
            out->field = f;
            out->item  = (span){ f->val, f->val_len };
            return true;
        }
    }
    return false;
}

static bool lookup(const emission *e, const value_ref *ref, selected *out)
{
    if (!lookup_plain(e, ref, out))
        return false;
    const slice_call *call = ref->call;
    if (!call)
        return true;
    const pat_value input = { .s = out->item.s, .len = out->item.len };
    const pat_value arg = { .s = call->arg.s, .len = call->arg.len };
    pat_value value;
    if (!call->fn->slice(&input, arg.s ? &arg : nullptr, &value))
        return false;
    out->item = (span){ value.s, value.len };
    // A sliced timestamp needs conversion from the returned bytes.
    out->capture = nullptr;
    return true;
}

static unsigned source_count(const emission *e, const selection *sel)
{
    switch (sel->role) {
    case PARSE_ROLE_MESSAGE: return e->ctx->json->message_key_count;
    case PARSE_ROLE_SEVERITY: return e->ctx->json->severity_key_count;
    case PARSE_ROLE_TIME: return e->ctx->json->time_key_count;
    default: return sel->count;
    }
}

static bool source_value(const emission *e, const selection *sel, unsigned i, selected *v)
{
    if (!sel->role)
        return lookup(e, &sel->refs[i], v);
    const json_parse_config *cfg = e->ctx->json;
    const char *key = sel->role == PARSE_ROLE_MESSAGE ? cfg->message_keys[i] :
                      sel->role == PARSE_ROLE_SEVERITY ? cfg->severity_keys[i] : cfg->time_keys[i];
    return lookup_plain(e, &(value_ref){ .slot = sel->map, .key = str_span(key) }, v);
}

static void consume(emission *e, const selection *sel, unsigned i, const selected *v)
{
    if (!sel->consume || !v->field || !e->fields)
        return;
    if ((sel->role ? sel->map : sel->refs[i].slot) == e->fields->map) {
        const pat_value *map = &e->match->values[e->fields->map];
        field_mask_set(&e->consumed, (unsigned)(v->field - map->fields));
    }
}

static log_severity map_level(const level_spec *spec, span key)
{
    log_severity level = LOG_SEV_UNKNOWN;
    if (!spec->count) {
        (void)log_severity_parse(key.s, key.len, &level);
        return level;
    }
    unsigned i = 0;
    for (; i < spec->count && spec->entries[i].key.s; i++)
        if (same_span(key, spec->entries[i].key))
            return spec->entries[i].level;
    uint64_t number;
    if (i < spec->count && decimal(key, &number))
        for (; i < spec->count; i++)
            if (spec->entries[i].low <= number && number <= spec->entries[i].high)
                return spec->entries[i].level;
    return LOG_SEV_UNKNOWN;
}

static log_severity read_level(emission *e, const level_spec *spec)
{
    for (unsigned i = 0; i < source_count(e, &spec->from); i++) {
        selected v;
        if (!source_value(e, &spec->from, i, &v))
            continue;
        log_severity level = LOG_SEV_UNKNOWN;
        if (v.field && spec->from.role && !spec->count)
            (void)parse_level(v.field->key, v.field->key_len, v.item.s, v.item.len, &level);
        else
            level = map_level(spec, v.item);
        if (level != LOG_SEV_UNKNOWN) {
            consume(e, &spec->from, i, &v);
            return level;
        }
    }
    return spec->fallback;
}

static bool read_time(emission *e, const time_spec *time, parsed_line *out)
{
    for (unsigned i = 0; i < source_count(e, &time->from); i++) {
        selected v;
        if (!source_value(e, &time->from, i, &v))
            continue;
        // A date like 20261218 has already been checked as a calendar
        // value. Automatic conversion must not reinterpret it as epoch seconds.
        if (v.capture && v.capture->partial_clock && (!time->layout || time->clock == CLOCK_AUTO))
            continue;
        uint64_t ts;
        uint8_t  digits;
        if (!time->layout && v.capture && v.capture->has_ts) {
            ts     = v.capture->ts_ns;
            digits = v.capture->ts_digits;
        } else if (!scan_time(time->layout ? time->clock : CLOCK_AUTO, v.item.s, v.item.len, &ts,
                              &digits)) {
            continue;
        }
        if (!ts)
            continue;
        out->has_ts = true;
        out->ts_ns = ts;
        out->ts_digits = digits;
        if (time->from.consume && v.field) {
            consume(e, &time->from, i, &v);
            // The pipeline restores the field if it falls outside the CRI window.
            out->ts_key = v.field->key;
            out->ts_key_len = v.field->key_len;
            out->ts_val = v.field->val;
            out->ts_val_len = v.field->val_len;
        }
        return true;
    }
    out->ts_ns = time->fallback;
    out->ts_digits = time->fallback_digits;
    out->has_ts = time->fallback != 0;
    return out->has_ts || !time->from.required;
}

// A contiguous message (the usual captured suffix plus its stack) can use
// the input directly. Copy only if the projection changes the byte sequence.
typedef struct {
    arena *scratch;
    size_t limit;
    span value;
    char *copy;
    const char *last_end;
    size_t capacity;
} writer;

static bool append(writer *w, span part)
{
    size_t used = w->value.len;
    if (part.len > w->limit - used)
        return false;
    // When the output is a concatenation its address no longer tells
    // whether the last selected input span already contained the CR.
    if (part.len)
        w->last_end = part.s + part.len;
    if (!w->copy && !used) {
        w->value = part;
        return true;
    }
    if (!part.len)
        return true;
    if (!w->copy && w->value.s + used == part.s) {
        w->value.len += part.len;
        return true;
    }
    if (!w->copy || used + part.len > w->capacity) {
        size_t room = LA_MIN(w->limit, (used + part.len) * 2);
        char *larger = arena_alloc(w->scratch, room);
        if (!larger)
            return false;
        if (used)
            memcpy(larger, w->value.s, used);
        w->copy = larger;
        w->capacity = room;
        w->value.s = larger;
    }
    memcpy(w->copy + used, part.s, part.len);
    w->value.len += part.len;
    return true;
}

static bool render_message(emission *e, const message_spec *spec, writer *w)
{
    span raw = { e->ctx->raw, e->ctx->len };
    if (!spec->count)
        return append(w, raw);
    // An absent capture rolls back both the rendered prefix and any
    // tentative key consumption for this line.
    writer before = *w;
    field_mask saved = e->consumed;
    bool missing = false;
    for (unsigned i = 0; i < spec->count; i++) {
        const selection *sel = &spec->parts[i];
        unsigned k = 0, count = source_count(e, sel);
        for (; k < count; k++) {
            selected v;
            if (source_value(e, sel, k, &v)) {
                if (!missing) {
                    if (!append(w, v.item))
                        return false;
                    consume(e, sel, k, &v);
                }
                break;
            }
        }
        if (k == count) {
            e->consumed = saved;
            *w = before;
            if (spec->fallback.s)
                return append(w, spec->fallback);
            if (sel->required)
                return false;
            missing = true;
        }
    }
    return !missing || append(w, raw);
}

static bool render_detail(const format_action *a, const emission *e, writer *w)
{
    pat_context line = *e->ctx;
    size_t at = line.len;
    line.head = e->match;
    line.open = true;
    line.cached = nullptr;
    line.detail_parent = e->ctx;
    while (at < line.event_len) {
        if (line.event[at] != '\n')
            return false;
        // Keep the original CR with the newline unless the last input
        // span already included it. This also covers a copied message.
        size_t sep = at;
        if (at && line.event[at - 1] == '\r' && w->last_end != line.event + at)
            sep--;
        if (!a->details)
            return append(w, (span){ line.event + sep, line.event_len - sep });
        at++;
        if (!append(w, (span){ line.event + sep, at - sep }))
            return false;
        line.previous = line.raw;
        line.previous_len = line.len;
        line.raw = line.event + at;
        const char *nl = mem_find(line.raw, '\n', line.event_len - at);
        size_t next = nl ? (size_t)(nl - line.event) : line.event_len;
        line.len = next - at;
        at = next;
        bool applied = false;
        arena_mark mark = arena_save(line.scratch);
        for (unsigned i = 0; i < a->details; i++) {
            const detail_rule *d = &a->detail[i];
            pat_match match;
            if (!matches(&d->test, nullptr, &line, &match)) {
                arena_rewind(line.scratch, mark);
                continue;
            }
            emission part = { .ctx = &line, .match = &match };
            writer before = *w;
            if (render_message(&part, &d->message, w)) {
                // The separator made the writer nonempty. Unless it grew,
                // new bytes are contiguous input or already in its buffer.
                // Keep only the input endpoint needed for CRLF handling.
                if (w->copy == before.copy) {
                    if (w->last_end != line.event + at)
                        w->last_end = nullptr;
                    arena_rewind(line.scratch, mark);
                }
                applied = true;
                break;
            }
            *w = before;
            arena_rewind(line.scratch, mark);
        }
        if (!applied && !append(w, (span){ line.raw, line.len }))
            return false;
    }
    return true;
}

static void add_field(const pat_context *ctx, parsed_line *out, span key, span value, bool plain)
{
    const json_parse_config *cfg = ctx->json;
    if (!cfg->lift_fields || out->field_count >= cfg->max_fields ||
        out->field_count >= PARSE_MAX_FIELDS || !key.len || key.len > PARSE_MAX_KEY_BYTES) {
        out->lift_incomplete = true;
        return;
    }
    if (value.len > cfg->max_field_bytes) {
        out->lift_incomplete = true;
        if (cfg->max_field_bytes < CUT_MARKER_LEN)
            return;
        size_t kept = utf8_cut(value.s, value.len, cfg->max_field_bytes - CUT_MARKER_LEN);
        char *cut = arena_alloc(ctx->scratch, kept + CUT_MARKER_LEN);
        if (!cut)
            return;
        memcpy(cut, value.s, kept);
        memcpy(cut + kept, CUT_MARKER, CUT_MARKER_LEN);
        value = (span){ cut, kept + CUT_MARKER_LEN };
    }
    out->key_bloom |= key_bloom_bit(key.s, key.len);
    if (out->keys_plain && !plain)
        out->keys_plain = record_name_is_plain(key.s, key.len);
    out->fields[out->field_count++] = (log_field){
        .key = key.s, .key_len = (uint32_t)key.len, .val = value.s, .val_len = (uint32_t)value.len
    };
}

// Most access logs import a whole map without changing any fields. Check
// duplicates against the fields already emitted and keep the original slices.
static void import_fields(const pat_context *ctx, parsed_line *out, const pat_value *map)
{
    const json_parse_config *cfg = ctx->json;
    for (unsigned i = 0; i < map->count; i++) {
        const log_field *v = &map->fields[i];
        if (!cfg->lift_fields || out->field_count >= cfg->max_fields ||
            out->field_count >= PARSE_MAX_FIELDS) {
            out->lift_incomplete = true;
            break;
        }
        if (!v->key_len || v->key_len > PARSE_MAX_KEY_BYTES) {
            out->lift_incomplete = true;
            continue;
        }
        uint64_t bit = key_bloom_bit(v->key, v->key_len);
        if (parsed_line_has_key(out, v->key, v->key_len, bit)) {
            out->lift_incomplete = true;
            continue;
        }
        if (v->val_len > cfg->max_field_bytes) {
            add_field(ctx, out, (span){ v->key, v->key_len }, (span){ v->val, v->val_len },
                      map->keys_plain);
            continue;
        }
        out->key_bloom |= bit;
        if (out->keys_plain && !map->keys_plain)
            out->keys_plain = record_name_is_plain(v->key, v->key_len);
        out->fields[out->field_count++] = *v;
    }
}

static bool project_fields(emission *e, parsed_line *out)
{
    const field_spec *f = e->fields;
    out->keys_plain = true;
    for (unsigned i = 0; i < f->count; i++) {
        const projection *proj = &f->explicit[i];
        selected v;
        if (!lookup(e, &proj->value, &v) || (proj->omit.s && same_span(proj->omit, v.item))) {
            if (proj->required)
                return false;
            continue;
        }
        if (proj->required && (!e->ctx->json->lift_fields ||
                               out->field_count >= e->ctx->json->max_fields ||
                               v.item.len > e->ctx->json->max_field_bytes))
            return false;
        if (out->ts_key && same_span(proj->key, (span){ out->ts_key, out->ts_key_len }))
            out->ts_key = nullptr;
        add_field(e->ctx, out, proj->key, v.item, false);
    }
    if (f->map < 0)
        return true;
    const pat_value *map = &e->match->values[f->map];
    out->lift_incomplete |= map->incomplete;
    if (!f->count && !field_mask_any(e->consumed) && f->duplicates == DUP_FIRST) {
        import_fields(e->ctx, out, map);
        return true;
    }
    uint32_t named = out->field_count;
    field_mask skip = e->consumed;
    // Scan backwards for last so retained keys still appear in input order.
    if (f->duplicates != DUP_KEEP) {
        uint64_t seen = 0;
        for (unsigned j = 0; j < map->count; j++) {
            unsigned i = f->duplicates == DUP_LAST ? map->count - j - 1 : j;
            const log_field *v = &map->fields[i];
            if (!v->key_len)
                continue;
            uint64_t bit = key_bloom_bit(v->key, v->key_len);
            if (seen & bit) {
                for (unsigned k = 0; k < j; k++) {
                    const log_field *prior = &map->fields[f->duplicates == DUP_LAST
                                                              ? map->count - k - 1 : k];
                    if (prior->key_len != v->key_len || memcmp(prior->key, v->key, v->key_len) != 0)
                        continue;
                    if (f->duplicates == DUP_REJECT)
                        return false;
                    field_mask_set(&skip, i);
                    out->lift_incomplete = true;
                    break;
                }
            }
            seen |= bit;
        }
    }
    for (unsigned i = 0; i < map->count; i++) {
        if (field_mask_get(skip, i))
            continue;
        const log_field *v = &map->fields[i];
        bool collision = false;
        for (unsigned j = 0; j < named; j++)
            if (out->fields[j].key_len == v->key_len &&
                !memcmp(out->fields[j].key, v->key, v->key_len)) {
                collision = true;
                break;
            }
        if (collision) {
            out->lift_incomplete = true;
            continue;
        }
        if (f->duplicates == DUP_KEEP && v->key_len &&
            parsed_line_has_key(out, v->key, v->key_len, key_bloom_bit(v->key, v->key_len)))
            out->keys_plain = false;
        add_field(e->ctx, out, (span){ v->key, v->key_len }, (span){ v->val, v->val_len },
                  map->keys_plain);
    }
    return true;
}

static pat_context subject_view(const pat_context *ctx, subject on)
{
    pat_context view = *ctx;
    if (!view.event) {
        view.event = ctx->raw;
        view.event_len = ctx->len;
    }
    if (!view.first) {
        const char *nl = mem_find(view.event, '\n', view.event_len);
        view.first = view.event;
        view.first_len = nl ? (size_t)(nl - view.event) : view.event_len;
    }
    if (!view.previous) {
        size_t at = view.first_len == view.event_len ? 0 : view.event_len;
        while (at && view.event[at - 1] != '\n')
            at--;
        view.previous = view.event + at;
        view.previous_len = view.event_len - at;
    }
    view.raw = on == SUBJECT_HEAD ? view.first : on == SUBJECT_LAST ? view.previous : view.event;
    view.len = on == SUBJECT_HEAD ? view.first_len :
               on == SUBJECT_LAST ? view.previous_len : view.event_len;
    return view;
}

// The scanner has already compared every name and separator. Copy the
// slices in one pass, optionally consuming a leading message.
static bool copy_logfmt(const pat_context *view, const pat_value *map, bool roles,
                        parsed_line *out)
{
    const json_parse_config *cfg = view->json;
    const logfmt_summary *s = map->logfmt;
    if (!s || !cfg->lift_fields || s->longest > cfg->max_field_bytes)
        return false;
    if (roles && (!cfg->indexed || (s->tail_shapes[0] & cfg->role_shapes[0]) ||
                  (s->tail_shapes[1] & cfg->role_shapes[1])))
        return false;
    unsigned bit = s->first_shape;
    bool message = roles && ((cfg->role_shapes[bit >> 6] >> (bit & 63u)) & 1u);
    uint32_t count = map->count - (unsigned)message;
    const log_field *fields = map->fields;
    if (count > cfg->max_fields || count > PARSE_MAX_FIELDS ||
        (message && !text_message_only(cfg, fields->key, fields->key_len)))
        return false;
    if (message) {
        out->msg = fields->val;
        out->msg_len = fields->val_len;
        fields++;
    } else {
        out->msg = view->event;
        out->msg_len = view->event_len;
        out->layout = RECORD_KEYS_LOGFMT;
        out->infer = s->infer;
        if (map->s == view->event && map->len == view->event_len)
            out->layout_id = s->logfmt_layout_id;
    }
    memcpy(out->fields, fields, count * sizeof(*fields));
    out->field_count = count;
    out->key_bloom = message ? s->tail_bloom : s->unique_bloom;
    out->keys_plain = true;
    out->matched = true;
    return true;
}

static bool apply_action(const format_action *a, const pat_context *view, const pat_match *match,
                         parsed_line *out)
{
    if (a->configured_roles) {
        const pat_value *map = &match->values[a->fields.map];
        if (map->count) {
            size_t head = view->len;
            if (head < view->event_len && head && view->event[head - 1] == '\r')
                head--;
            out->lift_incomplete = map->incomplete;
            if (head == view->event_len && copy_logfmt(view, map, true, out))
                return true;
            return text_project_logfmt(view->scratch, view->json, view->event, head,
                                       view->event_len, out, map->fields, map->keys_plain, map->count);
        }
    }
    emission e = { .ctx = view, .match = match, .fields = &a->fields };
    out->severity = read_level(&e, &a->severity);
    if ((a->severity.from.required && out->severity == LOG_SEV_UNKNOWN) ||
        !read_time(&e, &a->time, out))
        return false;
    if (a->raw_map && view->len == view->event_len) {
        const pat_value *map = &match->values[a->fields.map];
        out->lift_incomplete = map->incomplete;
        if (copy_logfmt(view, map, false, out))
            return true;
        out->keys_plain = true;
        import_fields(view, out, map);
        out->msg = view->event;
        out->msg_len = view->event_len;
        out->layout = RECORD_KEYS_LOGFMT;
        out->matched = true;
        return true;
    }
    size_t max = view->json->max_line_bytes;
    writer w = { .scratch = view->scratch,
                 .limit = max > view->event_len ? max : view->event_len };
    if (!render_message(&e, &a->message, &w))
        return false;
    if (a->on == SUBJECT_HEAD && view->len < view->event_len) {
        if (!render_detail(a, &e, &w))
            return false;
        out->lift_incomplete = true;
    }
    if (!project_fields(&e, out))
        return false;
    out->msg = w.value.s;
    out->msg_len = w.value.len;
    // Let record.c borrow verified spans from the retained raw event.
    // It falls back to owned fields after unescaping, clipping or edits.
    if (out->msg == view->event && out->msg_len == view->event_len &&
        a->fields.map >= 0 && !a->fields.count)
        out->layout = RECORD_KEYS_LOGFMT;
    out->matched = true;
    return true;
}

static bool spans_event(const pat_context *view, const char *s, size_t len)
{
    return s == view->event && (len == view->event_len ||
                                (len + 1 == view->event_len && s[len] == '\r'));
}

static bool fields_cover_event(const field_spec *fields, const pat_context *view,
                               const pat_match *match, const parsed_line *out)
{
    if (fields->map >= 0) {
        const pat_value *map = &match->values[fields->map];
        if (spans_event(view, map->s, map->len))
            return true;
    }
    for (unsigned i = 0; i < fields->count && i < out->field_count; i++)
        if (spans_event(view, out->fields[i].val, out->fields[i].val_len))
            return true;
    return false;
}

static bool try_rule(const format_rule *rule, unsigned index, bool retry, const pat_context *ctx,
                     parsed_line *out, uint16_t *hint)
{
    const format_action *a = rule->action;
    pat_context view = subject_view(ctx, a->on);
    pat_match local;
    const pat_match *match = &local;
    const pat_guard *again = retry ? a->retry : nullptr;
    if (a->test.pat && pat_reusable(a->test.pat, &view)) {
        match = view.cached;
        const pat_guard *guard = again ? again : a->test.when;
        if (guard && !pat_test(guard, &view, match))
            return false;
    } else if (!matches(&a->test, again, &view, &local))
        return false;
    parsed_line_reset(out);
    if (a->builtin != TEXT_NONE) {
        bool ok = a->probe ? text_probe(a->builtin, retry, ctx->scratch, ctx->json,
                                        ctx->raw, ctx->len, out)
                           : text_parse(a->builtin, ctx->scratch, ctx->json,
                                        ctx->raw, ctx->len, out);
        if (!ok)
            return false;
    } else if (!apply_action(a, &view, match, out)) {
        return false;
    } else if (out->msg == view.event && out->msg_len == view.event_len && out->field_count &&
               !out->lift_incomplete && !fields_cover_event(&a->fields, &view, match, out)) {
        out->lift_incomplete = true;
    }
    if (hint) {
        view.result = out;
        *hint = !a->remember_if || pat_test(a->remember_if, &view, match)
                    ? rule->remember : (uint16_t)(index + 1);
    }
    return true;
}

bool format_run(const format_program *prog, const pat_context *ctx, parsed_line *out,
                uint16_t *hint)
{
    uint16_t *memo = prog->prefer_last ? hint : nullptr;
    unsigned skip = prog->count;
    arena_mark mark = arena_save(ctx->scratch);
    if (memo && *memo && *memo <= prog->count) {
        unsigned i = *memo - 1u;
        const format_action *a = prog->rules[i].action;
        if (try_rule(&prog->rules[i], i, true, ctx, out, memo))
            return true;
        arena_rewind(ctx->scratch, mark);
        if (!a->retry && !a->probe)
            skip = i;
    }
    for (unsigned i = 0; i < prog->count; i++) {
        if (i == skip)
            continue;
        if (try_rule(&prog->rules[i], i, false, ctx, out, memo))
            return true;
        arena_rewind(ctx->scratch, mark);
    }
    parsed_line_reset(out);
    return false;
}

void format_infer(const format_program *prog, const pat_context *ctx, parsed_line *out)
{
    arena_mark mark = arena_save(ctx->scratch);
    for (unsigned i = 0; i < prog->inferences; i++) {
        const inference *rule = &prog->infer[i];
        if (!rule->override && out->severity != LOG_SEV_UNKNOWN)
            continue;
        pat_context view = subject_view(ctx, rule->on);
        view.result = out;
        pat_match match;
        if (!matches(&rule->test, nullptr, &view, &match)) {
            arena_rewind(ctx->scratch, mark);
            continue;
        }
        emission e = { .ctx = &view, .match = &match };
        log_severity level = read_level(&e, &rule->severity);
        arena_rewind(ctx->scratch, mark);
        if (level != LOG_SEV_UNKNOWN) {
            out->severity = level;
            return;
        }
    }
}
