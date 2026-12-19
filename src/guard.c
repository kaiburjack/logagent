#include "pattern.h"

#include <stdio.h>
#include <stdlib.h>

#include "cond.h"
#include "parser_api.h"

typedef enum {
    CAPTURE, HEAD_CAPTURE, RAW, FIRST, PREVIOUS, LAST, EVENT, STREAM, OPEN, INDENTED,
    MALFORMED, STATE, MODE, JOINED, LEVEL, MESSAGE, FIELD, CONSTANT
} part;

typedef struct {
    part kind;
    int slot;
    const char *key;
    size_t len;
} operand;

typedef struct {
    operand left, right;
    enum { VALUE, LENGTH, SAME, MATCHES, CALL } fn;
    union {
        const pattern *pattern;
        const parser_function *function;
    };
    cmp_op op;
    log_severity level;
    uint16_t digits;
    const char *lit;
    union {
        glob_plan glob;
        cond_order order;
        uint64_t limit;
    } test;
} predicate;

struct pat_guard {
    const char *source;
    uint64_t hash;
    cond_insn *steps;
    uint16_t count;
    uint16_t cost;
    bool needs_head;
    bool needs_result;
    bool contextual;
    bool uses_json;
};

typedef struct {
    pat_builder *builder;
    const yaml_node *node;
    const pattern *pat;
    pat_guard *guard;
    unsigned cost;
    unsigned leaves;
} binding;

static char *copy_text(pat_builder *b, const char *s)
{
    size_t n = strlen(s) + 1;
    char *result = pat_alloc(b, n);
    if (result)
        memcpy(result, s, n);
    return result;
}

static const struct { const char *name; part kind; } facts[] = {
    { "raw", RAW }, { "head", FIRST }, { "previous", PREVIOUS }, { "last", LAST },
    { "event", EVENT }, { "stream", STREAM }, { "open", OPEN }, { "indented", INDENTED },
    { "malformed", MALFORMED }, { "state", STATE }, { "mode", MODE }, { "joined", JOINED },
    { "result.level", LEVEL }, { "result.severity", LEVEL }, { "result.message", MESSAGE }
};

bool pat_reserved(const char *name)
{
    for (size_t i = 0; i < _Countof(facts); i++)
        if (!strcmp(facts[i].name, name))
            return true;
    return !strcmp(name, "result");
}

// A scan, predicate and projection must resolve a flat map key identically.
// Both m.a.b and m["a.b"] select a single key. Nested lookups are invalid.
bool pat_key(const char *suffix, const char **key, size_t *len)
{
    if (*suffix != '[' && *suffix != '.')
        return false;
    const char *s = suffix + 1;
    size_t n = strlen(s);
    if (*suffix == '[') {
        if (n < 2 || s[n - 1] != ']')
            return false;
        n--;
        if (*s == '"' || *s == '\'') {
            if (n < 3 || s[n - 1] != *s || memchr(s + 1, *s, n - 2))
                return false;
            *key = s + 1;
            *len = n - 2;
            return true;
        }
    }
    if (!n || memchr(s, '[', n) || memchr(s, ']', n))
        return false;
    *key = s;
    *len = n;
    return true;
}

static bool bind_operand(binding *env, const char *name, operand *out)
{
    pat_builder *b = env->builder;
    for (size_t i = 0; i < _Countof(facts); i++) {
        if (!strcmp(facts[i].name, name)) {
            out->kind = facts[i].kind;
            if (out->kind != RAW && out->kind != INDENTED)
                env->guard->contextual = true;
            if (out->kind == LEVEL || out->kind == MESSAGE)
                env->guard->needs_result = true;
            return true;
        }
    }

    char *base = copy_text(b, name);
    if (!base)
        return false;
    char *start = !strncmp(base, "head.", 5) ? base + 5 :
                  !strncmp(base, "result.fields", 13) ? base + 13 : base;
    char *suffix = start + strcspn(start, ".[");
    if (*suffix) {
        const char *part_key;
        size_t len;
        if (!pat_key(suffix, &part_key, &len))
            return pat_error(b, env->node, "invalid map reference '%s'", name);
        memmove(suffix + 1, part_key, len);
        suffix[len + 1] = '\0';
        *suffix = '.';
    }
    if (!strncmp(base, "head.", 5) && base[5]) {
        out->kind = HEAD_CAPTURE;
        out->key = base + 5;
        env->guard->needs_head = true;
        env->guard->contextual = true;
        return true;
    }
    if (!strncmp(base, "result.fields.", 14) && base[14]) {
        out->kind = FIELD;
        env->guard->needs_result = true;
        out->key = base + 14;
        out->len = strlen(out->key);
        return true;
    }
    char *key = strchr(base, '.');
    if (key)
        *key++ = '\0';
    out->kind = CAPTURE;
    out->slot = pat_index(env->pat, base);
    if (out->slot < 0)
        return pat_error(b, env->node, "unknown capture '%s'", base);
    if (key) {
        if (!*key || !env->pat->slots[out->slot].map)
            return pat_error(b, env->node, "invalid map reference '%s'", name);
        out->key = key;
        out->len = strlen(key);
    }
    return true;
}

static bool map_argument(const predicate *p, const operand *o)
{
    return p->fn == CALL && o == &p->left &&
           (p->function->signature == PARSER_MAP || p->function->signature == PARSER_MAP_KEY);
}

static bool bind_function(binding *env, predicate *p, const char *name, const char *arg,
                          const char *other, bool quoted, cmp_op op)
{
    pat_builder *b = env->builder;
    const parser_function *fn = parser_lookup(name);
    if (!fn)
        return pat_error(b, env->node, "unknown parser function '%s'", name);
    bool binary = fn->signature == PARSER_PAIR || fn->signature == PARSER_MAP_KEY;
    if (binary != (other != nullptr))
        return pat_error(b, env->node, "%s requires %d arguments", name, binary ? 2 : 1);
    if ((fn->test != nullptr) != (op == OP_PRESENT))
        return pat_error(b, env->node, "%s %s a comparison", name,
                         fn->test ? "does not accept" : "requires");
    p->fn = CALL;
    p->function = fn;
    for (unsigned i = 0; i <= (unsigned)binary; i++) {
        operand *o = i ? &p->right : &p->left;
        if (i && quoted) {
            log_severity threshold;
            if (!strcmp(name, "severity_at_least") &&
                !log_severity_parse(other, strlen(other), &threshold))
                return pat_error(b, env->node, "invalid severity threshold '%s'", other);
            o->kind = CONSTANT;
            o->key = copy_text(b, other);
            if (!o->key)
                return false;
            o->len = strlen(other);
            continue;
        }
        if (!bind_operand(env, i ? other : arg, o))
            return false;
        // Header types are known only after all start rules are compiled.
        if (o->kind == HEAD_CAPTURE)
            continue;
        bool map = o->kind == CAPTURE && !o->key && env->pat->slots[o->slot].map;
        if (map_argument(p, o) != map)
            return pat_error(b, env->node, "%s argument %u must be %s", name, i + 1,
                             map ? "text" : "a map");
    }
    return true;
}

static bool count_literal(const char *s, uint64_t *out)
{
    if (!s || !*s)
        return false;
    uint64_t n = 0;
    for (; *s; s++) {
        unsigned d = (unsigned)(*s - '0');
        if (d > 9 || n > (UINT64_MAX - d) / 10)
            return false;
        n = n * 10 + d;
    }
    *out = n;
    return true;
}

static const void *bind_predicate(void *ud, const char *name, const char *arg,
                                  const char *other, bool quoted_a, bool quoted_b, cmp_op op,
                                  const char *lit)
{
    binding *env = ud;
    pat_builder *b = env->builder;
    predicate *p = pat_alloc(b, sizeof(*p));
    if (!p)
        return nullptr;
    if (!arg) {
        if (!bind_operand(env, name, &p->left))
            return nullptr;
    } else if (!strcmp(name, "same") && other && op == OP_PRESENT) {
        p->fn = SAME;
        if (!bind_operand(env, arg, &p->left) || !bind_operand(env, other, &p->right))
            return nullptr;
    } else if (!strcmp(name, "len") && !other && op != OP_PRESENT) {
        p->fn = LENGTH;
        if (!bind_operand(env, arg, &p->left))
            return nullptr;
    } else if (!strcmp(name, "matches") && other && op == OP_PRESENT) {
        p->fn = MATCHES;
        yaml_node ref = { .kind = YAML_SCALAR, .line = env->node->line,
                          .u.scalar = { arg, strlen(arg) } };
        p->pattern = pat_get(b, &ref);
        if (!p->pattern || !bind_operand(env, other, &p->left))
            return nullptr;
        env->guard->hash = (env->guard->hash ^ p->pattern->hash) * UINT64_C(1099511628211);
        env->guard->contextual |= p->pattern->contextual;
        env->guard->uses_json |= p->pattern->uses_json;
        env->cost += p->pattern->steps;
    } else if (quoted_a) {
        pat_error(b, env->node, "%s requires an operand as its first argument", name);
        return nullptr;
    } else if (!bind_function(env, p, name, arg, other, quoted_b, op)) {
        return nullptr;
    }
    p->op = op;
    env->leaves++;
    if (++env->cost > PAT_MAX_STEPS) {
        pat_error(b, env->node, "guard exceeds %d steps", PAT_MAX_STEPS);
        return nullptr;
    }
    if (lit) {
        if (p->fn == CALL && p->function->count) {
            if (!count_literal(lit, &p->test.limit)) {
                pat_error(b, env->node, "%s requires an unsigned integer threshold", name);
                return nullptr;
            }
            return p;
        }
        p->lit = copy_text(b, lit);
        if (!p->lit)
            return nullptr;
        if (p->fn == VALUE && p->left.kind == LEVEL) {
            if (log_severity_parse(lit, strlen(lit), &p->level))
                return p;
            if (op != OP_EQ && op != OP_NE) {
                pat_error(b, env->node, "invalid severity threshold '%s'", lit);
                return nullptr;
            }
        }
        if (op == OP_EQ || op == OP_NE) {
            // Fixed-width decimal globs are common for status codes and
            // process IDs. They need no class interpreter or backtracking.
            const char *q = lit;
            while (!strncmp(q, "[0-9]", 5))
                q += 5;
            if (q != lit && !*q && (q - lit) / 5 <= UINT16_MAX) {
                p->digits = (uint16_t)((q - lit) / 5);
                return p;
            }
            if (!pat_glob(b, env->node, &p->test.glob, p->lit))
                return nullptr;
        } else {
            cond_order *o = &p->test.order;
            o->lit = p->lit;
            o->lit_len = (uint32_t)strlen(lit);
            o->op = (uint8_t)(op - OP_LT);
            o->num_ok = expr_value_number(lit, o->lit_len, &o->num);
        }
    }
    return p;
}

const pat_guard *pat_condition(pat_builder *b, const yaml_node *node, const pattern *p)
{
    const char *text;
    if (!yaml_as_string(node, &text) || !*text || strlen(text) != node->u.scalar.len) {
        pat_error(b, node, "expected a nonempty condition");
        return nullptr;
    }
    pat_guard *guard = pat_alloc(b, sizeof(*guard));
    if (!guard)
        return nullptr;
    guard->hash = pat_hash(node);
    guard->source = copy_text(b, text);
    if (!guard->source)
        return nullptr;
    binding env = { .builder = b, .node = node, .pat = p, .guard = guard };
    // Only the typed predicates and their forward branches survive binding.
    arena tmp;
    arena_init(&tmp, 4096);
    char err[192];
    expr *e = expr_predicates(&tmp, text, bind_predicate, &env, err, sizeof(err));
    if (!e) {
        arena_free(&tmp);
        if (*err)
            pat_error(b, node, "%s", err);
        return nullptr;
    }
    cond_build build;
    cond_build_reset(&build);
    cond_ref root = expr_residual(e, true, nullptr, nullptr, &build);
    if (!build.full && root != COND_TRUE && root != COND_FALSE) {
        guard->cost = (uint16_t)env.cost;
        guard->steps = pat_alloc(b, env.leaves * sizeof(*guard->steps));
        if (guard->steps)
            (void)cond_emit(&build, root, guard->steps, &guard->count);
    }
    arena_free(&tmp);
    if (!guard->count) {
        pat_error(b, node, "cannot compile condition");
        return nullptr;
    }
    return guard;
}

bool pat_needs_head(const pat_guard *guard)
{
    return guard && guard->needs_head;
}

bool pat_contextual(const pat_guard *guard)
{
    return guard && guard->contextual;
}

bool pat_uses_json(const pat_guard *guard)
{
    return guard && guard->uses_json;
}

bool pat_guard_source_is(const pat_guard *guard, const yaml_node *node)
{
    return guard && node && node->kind == YAML_SCALAR &&
           strlen(guard->source) == node->u.scalar.len &&
           !memcmp(guard->source, node->u.scalar.s, node->u.scalar.len);
}

bool pat_guard_equal(const pat_guard *a, const pat_guard *b)
{
    if (a == b)
        return true;
    if (!a || !b || a->hash != b->hash || a->count != b->count ||
        strcmp(a->source, b->source) != 0)
        return false;
    for (uint16_t i = 0; i < a->count; i++) {
        const predicate *left = a->steps[i].arg;
        const predicate *right = b->steps[i].arg;
        if (left->fn == MATCHES && !pat_equal(left->pattern, right->pattern))
            return false;
    }
    return true;
}

bool pat_reads_head(const pat_guard *guard, const char *name)
{
    if (!pat_needs_head(guard))
        return false;
    size_t n = strlen(name);
    for (uint16_t i = 0; i < guard->count; i++) {
        const predicate *p = guard->steps[i].arg;
        const operand *ops[] = { &p->left, &p->right };
        for (size_t j = 0; j < _Countof(ops); j++) {
            const char *key = ops[j]->key;
            if (ops[j]->kind == HEAD_CAPTURE && !strncmp(name, key, n) &&
                (!key[n] || key[n] == '.'))
                return true;
        }
    }
    return false;
}

unsigned pat_guard_steps(const pat_guard *guard)
{
    return guard ? guard->cost : 0;
}

void pat_guard_explain(const pat_guard *guard, FILE *out)
{
    if (!guard)
        return;
    fprintf(out, "  when: %s\n", guard->source);
    for (uint16_t i = 0; i < guard->count; i++) {
        const cond_insn *ins = &guard->steps[i];
        fprintf(out, "  guard[%u] yes=%u no=%u\n", i, ins->yes, ins->no);
    }
    fprintf(out, "  pass=%u fail=%u\n", guard->count, (unsigned)COND_GOES_PAST);
}

bool pat_result_ok(pat_builder *b, const yaml_node *node, const pat_guard *guard)
{
    return !guard || !guard->needs_result ||
           pat_error(b, node, "result is unavailable before formatting");
}

bool pat_heads(pat_builder *b, const yaml_node *node, const pat_guard *guard,
               const pattern *const *patterns, unsigned n)
{
    if (!pat_needs_head(guard))
        return true;
    for (uint16_t i = 0; i < guard->count; i++) {
        const predicate *p = guard->steps[i].arg;
        const operand *ops[] = { &p->left, &p->right };
        for (size_t j = 0; j < _Countof(ops); j++) {
            if (ops[j]->kind != HEAD_CAPTURE)
                continue;
            const char *key = ops[j]->key;
            size_t len = strcspn(key, ".");
            bool found = false;
            for (unsigned k = 0; k < n && !found; k++) {
                const pattern *pat = patterns[k];
                for (unsigned slot = 0; pat && slot < pat->count && !found; slot++) {
                    const pat_slot *s = &pat->slots[slot];
                    found = strlen(s->name) == len && !memcmp(s->name, key, len) &&
                            (!key[len] || (s->map && key[len + 1]));
                    if (found && p->fn == CALL)
                        found = map_argument(p, ops[j]) == (!key[len] && s->map);
                }
            }
            if (!found)
                return pat_error(b, node, "unknown head capture '%s'", key);
        }
    }
    return true;
}

uint64_t pat_guard_hash(const pat_guard *guard)
{
    return guard ? guard->hash : 0;
}

bool pat_states(pat_builder *b, const yaml_node *node, const pat_guard *guard,
                const char *const *states, unsigned state_count,
                const char *const *modes, unsigned mode_count)
{
    if (!guard)
        return true;
    for (uint16_t i = 0; i < guard->count; i++) {
        const predicate *p = guard->steps[i].arg;
        if (p->fn == MATCHES &&
            !pat_pattern_states(b, node, p->pattern, states, state_count, modes, mode_count))
            return false;
        if (!states && (p->left.kind == STATE || p->left.kind == MODE ||
                        p->right.kind == STATE || p->right.kind == MODE))
            return pat_error(b, node, "group state and mode are unavailable in a format");
        if (p->left.kind != STATE && p->left.kind != MODE)
            continue;
        const char *lit;
        if (p->fn == VALUE && (p->op == OP_EQ || p->op == OP_NE) &&
            p->test.glob.kind == GLOB_PLAN_EXACT)
            lit = p->lit;
        else if (p->fn == CALL && p->right.kind == CONSTANT && !strcmp(p->function->name, "equals"))
            lit = p->right.key;
        else
            continue;
        bool state = p->left.kind == STATE;
        const char *const *names = state ? states : modes;
        unsigned n = state ? state_count : mode_count;
        bool found = state && !strcmp(lit, "initial");
        for (unsigned j = 0; j < n && !found; j++)
            found = names[j] && !strcmp(names[j], lit);
        if (!found)
            return pat_error(b, node, "unknown %s '%s'", state ? "state" : "mode", lit);
    }
    return true;
}

static pat_value span(const char *s, size_t n)
{
    return (pat_value){ .s = s, .len = n };
}

static const log_field *find_field(const operand *src, const log_field *fields, uint32_t count)
{
    for (uint32_t i = 0; i < count; i++)
        if (fields[i].key_len == src->len && !memcmp(fields[i].key, src->key, src->len))
            return &fields[i];
    return nullptr;
}

static bool flag_value(part kind, const pat_context *ctx)
{
    switch (kind) {
    case OPEN: return ctx->open;
    case MALFORMED: return ctx->malformed;
    case INDENTED: return ctx->len && (ctx->raw[0] == '\t' || ctx->raw[0] == ' ');
    case JOINED: return ctx->event && ctx->event_len > ctx->first_len;
    default: return false;
    }
}

static pat_value read_part(const operand *src, const pat_context *ctx, const pat_match *match)
{
    const char *s = nullptr;
    switch (src->kind) {
    case CAPTURE: {
        if (!match || !match->pat || (unsigned)src->slot >= match->pat->count)
            break;
        const pat_value *v = &match->values[src->slot];
        if (!src->key)
            return *v;
        const log_field *f = find_field(src, v->fields, v->count);
        if (f)
            return span(f->val, f->val_len);
        break;
    }
    case HEAD_CAPTURE: {
        pat_value tmp;
        const pat_value *v = pat_lookup(ctx->head, src->key, &tmp);
        if (v)
            return *v;
        break;
    }
    case RAW: return span(ctx->raw, ctx->len);
    case CONSTANT: return span(src->key, src->len);
    case FIRST: return span(ctx->first, ctx->first_len);
    case LAST:
        if (ctx->detail_parent)
            ctx = ctx->detail_parent;
        [[fallthrough]];
    case PREVIOUS: return span(ctx->previous, ctx->previous_len);
    case EVENT: return span(ctx->event, ctx->event_len);
    case STREAM: s = log_stream_name(ctx->stream); break;
    case MODE: s = ctx->mode; break;
    case STATE: s = ctx->state; break;
    case MALFORMED: case INDENTED: case JOINED: case OPEN:
        return flag_value(src->kind, ctx) ? span("true", 4) : span("false", 5);
    case LEVEL:
        if (ctx->result && ctx->result->severity)
            s = log_severity_name(ctx->result->severity);
        break;
    case MESSAGE:
        if (ctx->result)
            return ctx->result->msg ? span(ctx->result->msg, ctx->result->msg_len)
                                    : span(ctx->event, ctx->event_len);
        break;
    case FIELD:
        if (ctx->result) {
            const log_field *f = find_field(src, ctx->result->fields, ctx->result->field_count);
            if (f)
                return span(f->val, f->val_len);
        }
        break;
    }
    return span(s, s ? strlen(s) : 0);
}

static bool submatch(const pattern *p, const pat_context *ctx, const pat_value *v)
{
    pat_context child = *ctx;
    child.raw = v->s;
    child.len = v->len;
    pat_match match;
    arena_mark mark = arena_save(child.scratch);
    bool ok = pat_run(p, &child, &match);
    arena_rewind(child.scratch, mark);
    return ok;
}

static bool count_test(cmp_op op, uint64_t n, uint64_t limit)
{
    switch (op) {
    case OP_EQ: return n == limit;
    case OP_NE: return n != limit;
    case OP_LT: return n < limit;
    case OP_LE: return n <= limit;
    case OP_GT: return n > limit;
    case OP_GE: return n >= limit;
    default:    return false;
    }
}

static bool test_value(const predicate *p, const pat_context *ctx, const pat_match *m)
{
    // Presence tests need no temporary string or copy of the captured map.
    if (p->fn == VALUE && p->op == OP_PRESENT) {
        const operand *src = &p->left;
        switch (src->kind) {
        case OPEN: case INDENTED: case MALFORMED: case JOINED: return flag_value(src->kind, ctx);
        case MODE: return ctx->mode != nullptr;
        case STATE: return ctx->state != nullptr;
        case CAPTURE: {
            if (!m || !m->pat || (unsigned)src->slot >= m->pat->count)
                return false;
            const pat_value *v = &m->values[src->slot];
            if (!src->key)
                return v->s || v->fields;
            const log_field *f = find_field(src, v->fields, v->count);
            return f && f->val;
        }
        default: break;
        }
    }
    if (p->level) {
        log_severity level = ctx->result ? ctx->result->severity : LOG_SEV_UNKNOWN;
        if (!level)
            return p->op == OP_NE;
        switch (p->op) {
        case OP_EQ: return level == p->level;
        case OP_NE: return level != p->level;
        case OP_LT: return level < p->level;
        case OP_LE: return level <= p->level;
        case OP_GT: return level > p->level;
        default:    return level >= p->level;
        }
    }
    pat_value v = read_part(&p->left, ctx, m);
    if (!v.s && !v.fields)
        return p->fn != CALL && p->op == OP_NE;
    if (p->fn == SAME) {
        pat_value other = read_part(&p->right, ctx, m);
        return other.s && v.s && other.len == v.len && !memcmp(v.s, other.s, v.len);
    }
    if (p->fn == MATCHES)
        return v.s && submatch(p->pattern, ctx, &v);
    if (p->fn == CALL) {
        const parser_function *fn = p->function;
        // Different header alternatives can use a name for different types.
        if (p->left.kind == HEAD_CAPTURE && map_argument(p, &p->left) != (v.map || v.fields))
            return false;
        if (fn->count)
            return count_test(p->op, fn->count(&v), p->test.limit);
        pat_value other;
        const pat_value *arg = nullptr;
        if (fn->signature == PARSER_PAIR || fn->signature == PARSER_MAP_KEY) {
            other = read_part(&p->right, ctx, m);
            if (!other.s || other.map || other.fields)
                return false;
            arg = &other;
        }
        if (fn->test)
            return fn->test(&v, arg);
        pat_value result;
        if (!fn->slice(&v, arg, &result))
            return false;
        v = result;
    }
    if (p->op == OP_PRESENT)
        return true;
    char digits[32];
    if (p->fn == LENGTH) {
        v.len = u64_decimal(digits, v.len);
        v.s = digits;
    }
    if (!v.s)
        return p->op == OP_NE;
    if (p->op == OP_EQ || p->op == OP_NE) {
        // A CRLF terminator is not part of a line glob. Byte operations
        // (same, len, raw-view scans) still see the exact application bytes.
        if (p->fn == VALUE && (p->left.kind == RAW || p->left.kind == FIRST ||
                               p->left.kind == PREVIOUS || p->left.kind == LAST) &&
            v.len && v.s[v.len - 1] == '\r')
            v.len--;
        if (p->digits) {
            if (v.len != p->digits)
                return p->op == OP_NE;
            for (size_t i = 0; i < v.len; i++)
                if ((unsigned)(v.s[i] - '0') > 9)
                    return p->op == OP_NE;
            return p->op == OP_EQ;
        }
        return glob_plan_match(&p->test.glob, v.s, v.len) == (p->op == OP_EQ);
    }
    return cond_order_holds(&p->test.order, v.s, v.len);
}

bool pat_test(const pat_guard *guard, const pat_context *ctx, const pat_match *match)
{
    if (!guard)
        return true;
    uint16_t at = 0;
    while (at < guard->count) {
        const cond_insn *step = &guard->steps[at];
        at = test_value(step->arg, ctx, match) ? step->yes : step->no;
    }
    return at == guard->count;
}
