#include "join.h"

#include <stdlib.h>
#include <string.h>

#include "config.h"

// An include is flattened at load time. Native probes reuse the conventional
// classifiers, with the program supplying rule order and the fallback.
typedef enum : uint8_t {
    J_RULE, J_OBJECT, J_MAP, J_UNDATED, J_TIME, J_DETAIL, J_PYTHON, J_SIGNAL,
    J_DUMP, J_GO_FRAME, J_V8, J_ERROR, J_PINO, J_NODE, J_POSTGRES, J_KLOG, J_GO,
    J_FILE, J_CLASS, J_BLANK, J_PY_CONTEXT, J_FAILURE, J_NODE_ERROR, J_BRACKET,
    J_REGISTERS, J_NGINX, J_HAPROXY, J_ENVOY,
    J_AUTO_SINGLE, J_AUTO_END, J_AUTO_APPEND,
} join_op;

typedef struct {
    const char      *id;
    const pattern   *pat;
    const pat_guard *when;
    const char      *target;
    multiline_action action;
    join_op          op;
    uint8_t          transition;
    uint16_t         same_when;
    field_mask       keep;
} join_step;

typedef struct {
    join_step       *v;
    unsigned         n;
} join_list;

struct join_program {
    join_list        select;
    join_list        rules;
    multiline_action fallback;
    unsigned         steps;
    uint64_t         hash;
    bool             needs_head;
    bool             uses_json;
    const char     **states;
    const char     **modes;
    uint64_t        *names;
    unsigned         mode_count;
    uint8_t          auto_mode[SOURCE_ML_AUTO_MAX + 1];
};

static const char *const AUTO_NAMES[] = {
    nullptr, "timestamp", "node", "indented", "go", "postgres",
};

static const char *const PROBES[] = {
        [J_OBJECT] = "object", [J_MAP] = "map", [J_UNDATED] = "undated",
        [J_TIME] = "timestamp", [J_DETAIL] = "postgres-detail",
        [J_PYTHON] = "python-continuation", [J_SIGNAL] = "signal",
        [J_DUMP] = "go-dump", [J_GO_FRAME] = "go-frame", [J_V8] = "v8-frame",
        [J_ERROR] = "error-head", [J_PINO] = "pino-head", [J_NODE] = "node",
        [J_POSTGRES] = "postgres", [J_KLOG] = "klog", [J_GO] = "go",
        [J_FILE] = "python-file", [J_CLASS] = "python-class", [J_BLANK] = "blank",
        [J_PY_CONTEXT] = "python-context", [J_FAILURE] = "failure", [J_NODE_ERROR] = "node-error",
        [J_BRACKET] = "bracketed", [J_REGISTERS] = "go-registers", [J_NGINX] = "nginx-access",
        [J_HAPROXY] = "haproxy-access", [J_ENVOY] = "envoy-access",
        [J_AUTO_SINGLE] = "auto-single", [J_AUTO_END] = "auto-end",
        [J_AUTO_APPEND] = "auto-append",
};

static bool bind_probe(pat_builder *b, yaml_node *node, join_step *s)
{
    const char *name;
    if (yaml_as_string(node, &name))
        for (unsigned i = 1; i < _Countof(PROBES); i++)
            if (strcmp(name, PROBES[i]) == 0) {
                s->op = (join_op)i;
                return true;
            }
    return pat_error(b, node, "unknown join probe");
}

static bool action(pat_builder *b, yaml_node *node, multiline_action *out, bool fallback)
{
    const char *name;
    if (node && yaml_as_string(node, &name)) {
        if (strcmp(name, "single") == 0)
            *out = ML_SINGLE;
        else if (strcmp(name, "start") == 0)
            *out = ML_START;
        else if (!fallback && strcmp(name, "append") == 0)
            *out = ML_CONTINUE;
        else if (!fallback && strcmp(name, "end") == 0)
            *out = ML_END;
        else
            goto invalid;
        return true;
    }
invalid:
    return pat_error(b, node, "%s", fallback ? "fallback must be single or start"
                                            : "action must be single, start, append or end");
}

static const char *identifier(pat_builder *b, yaml_node *node)
{
    const char *s = pat_string(b, node);
    if (!s)
        return nullptr;
    if (!*s || strlen(s) > 64 ||
        s[strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")]) {
        pat_error(b, node, "expected a name of 1..64 letters, digits, dots, dashes or underscores");
        return nullptr;
    }
    return s;
}

static bool compile_step(pat_builder *b, yaml_node *node, bool select, join_step *s,
                         const join_step *prev)
{
    yaml_node *id = yaml_map_get(node, "id");
    if (id && !(s->id = identifier(b, id)))
        return false;
    yaml_node *pat = yaml_map_get(node, "pattern");
    if (pat && !(s->pat = pat_get(b, pat)))
        return false;
    yaml_node *probe = yaml_map_get(node, "probe");
    if (probe && pat)
        return pat_error(b, node, "choose either probe or pattern");
    if (probe && !bind_probe(b, probe, s))
        return false;
    if (select && s->op >= J_AUTO_SINGLE)
        return pat_error(b, node, "automatic boundaries follow mode selection");
    yaml_node *when = yaml_map_get(node, "when");
    if (prev && prev->pat == s->pat && pat_guard_source_is(prev->when, when))
        s->when = prev->when;
    else if (when && !(s->when = pat_condition(b, when, s->pat)))
        return false;
    yaml_node *to = yaml_map_get(node, select ? "remember" : "next");
    if (select) {
        if (!to)
            return pat_error(b, node, "select requires remember");
    } else {
        yaml_node *act = yaml_map_get(node, "action");
        if (!act)
            return pat_error(b, node, "join rule requires action");
        if (!action(b, act, &s->action, false))
            return false;
        if (to && (s->action == ML_SINGLE || s->action == ML_END))
            return pat_error(b, to, "next requires start or append");
    }
    if (to && !(s->target = identifier(b, to)))
        return false;
    return pat_done(b, node);
}

static bool include_list(pat_builder *b, yaml_node *node, yaml_node *inc, bool select,
                         join_step *out, unsigned *n)
{
    const char *name;
    if (!yaml_as_string(inc, &name))
        return pat_error(b, inc, "include expects a join name");
    const join_program *other = pat_join(b, inc);
    if (!other)
        return false;
    join_list list = select ? other->select : other->rules;
    bool drop[PAT_MAX_STEPS] = { false };
    yaml_node *except = yaml_map_get(node, "except");
    if (except) {
        if (except->kind != YAML_SEQ || except->u.seq.count > list.n)
            return pat_error(b, except, "except must list rule IDs from %s", name);
        for (unsigned i = 0; i < except->u.seq.count; i++) {
            yaml_node *item = except->u.seq.items[i];
            const char *id;
            if (!yaml_as_string(item, &id))
                return pat_error(b, item, "except expects a rule ID");
            unsigned j = 0;
            while (j < list.n && (!list.v[j].id || strcmp(id, list.v[j].id) != 0))
                j++;
            if (j == list.n || drop[j])
                return pat_error(b, item, "unknown or repeated except ID %s in %s", id, name);
            drop[j] = true;
        }
    }
    for (unsigned i = 0; i < list.n; i++) {
        if (drop[i])
            continue;
        if (*n == PAT_MAX_STEPS)
            return pat_error(b, node, "too many expanded join rules");
        out[(*n)++] = list.v[i];
    }
    return pat_done(b, node);
}

typedef struct {
    const char *names[PAT_MAX_STATES];
    unsigned count;
} symbols;

// Zero means absent (mode) or unchanged (next). All declared IDs start at 1.
static uint8_t intern(symbols *s, const char *name)
{
    for (unsigned i = 0; i < s->count; i++)
        if (strcmp(s->names[i], name) == 0)
            return (uint8_t)(i + 1);
    if (s->count == PAT_MAX_STATES)
        return 0;
    s->names[s->count++] = name;
    return (uint8_t)s->count;
}

static uint64_t mix(uint64_t h, uint64_t v)
{
    return (h ^ v) * UINT64_C(1099511628211);
}

static bool compile_list(pat_builder *b, yaml_node *items, join_program *p, bool select,
                         symbols *states, symbols *modes, join_step *work)
{
    if (!items || items->kind != YAML_SEQ || items->u.seq.count > PAT_MAX_STEPS)
        return pat_error(b, items, "%s must be a bounded sequence", select ? "select" : "rules");
    unsigned n = 0;
    for (unsigned i = 0; i < items->u.seq.count; i++) {
        yaml_node *item = items->u.seq.items[i];
        if (item->kind != YAML_MAP)
            return pat_error(b, item, "join rules must be maps");
        yaml_node *inc = yaml_map_get(item, "include");
        if (inc) {
            if (!include_list(b, item, inc, select, work, &n))
                return false;
        } else {
            if (n == PAT_MAX_STEPS)
                return pat_error(b, item, "too many expanded join rules");
            work[n] = (join_step){ 0 };
            if (!compile_step(b, item, select, &work[n], n ? &work[n - 1] : nullptr))
                return false;
            n++;
        }
    }

    // Recompute runs after include/except has changed the adjacency. Neither
    // the mode nor the captures change between probes of the same pattern.
    unsigned end = n;
    for (unsigned i = n; i-- > 0;) {
        join_step *s = &work[i];
        if (!s->when || i + 1 == n || s->pat != work[i + 1].pat ||
            !pat_guard_equal(s->when, work[i + 1].when))
            end = i + 1;
        s->same_when = (uint16_t)(end - i - 1);
    }

    p->hash = mix(p->hash, n);
    for (unsigned i = 0; i < n; i++) {
        join_step *s = &work[i];
        if (s->id)
            for (unsigned j = 0; j < i; j++)
                if (work[j].id && strcmp(s->id, work[j].id) == 0)
                    return pat_error(b, items, "duplicate join rule ID %s", s->id);
        p->steps += 1 + (s->pat ? s->pat->steps : 0) + pat_guard_steps(s->when);
        if (p->steps > PAT_MAX_STEPS)
            return pat_error(b, items, "join exceeds %u expanded steps", (unsigned)PAT_MAX_STEPS);
        if (s->target && !(s->transition = intern(select ? modes : states, s->target)))
            return pat_error(b, items, "too many join %s", select ? "modes" : "states");
        p->needs_head |= pat_needs_head(s->when) || (s->pat && pat_needs_head(s->pat->require));
        p->uses_json |= (s->pat && s->pat->uses_json) || pat_uses_json(s->when);
        p->hash = mix(p->hash, s->op);
        p->hash = mix(p->hash, s->action);
        p->hash = mix(p->hash, s->pat ? s->pat->hash : 0);
        p->hash = mix(p->hash, s->when ? pat_guard_hash(s->when) : 0);
        p->hash = mix(p->hash, s->target ? fnv1a64(s->target, strlen(s->target)) : 0);
    }
    if (n) {
        join_step *steps = pat_alloc(b, n * sizeof(*steps));
        if (!steps)
            return false;
        memcpy(steps, work, n * sizeof(*steps));
        join_list *dst = select ? &p->select : &p->rules;
        *dst = (join_list){ steps, n };
    }
    return true;
}

static bool reads_slot(const join_program *p, const char *name)
{
    const join_list lists[] = { p->select, p->rules };
    for (unsigned k = 0; k < _Countof(lists); k++)
        for (unsigned j = 0; j < lists[k].n; j++) {
            const join_step *s = &lists[k].v[j];
            if (pat_reads_head(s->when, name) || (s->pat && pat_reads_head(s->pat->require, name)))
                return true;
        }
    return false;
}

static bool validate_guards(pat_builder *b, const yaml_node *def, const join_program *p,
                            const symbols *states, const symbols *modes, const pattern **heads)
{
    unsigned n = 0;
    for (unsigned i = 0; i < p->rules.n; i++) {
        join_step *r = &p->rules.v[i];
        r->keep = (field_mask){ 0 };
        if (r->pat && r->action != ML_SINGLE) {
            heads[n++] = r->pat;
            if (p->needs_head)
                for (unsigned j = 0; j < r->pat->count; j++)
                    if (reads_slot(p, r->pat->slots[j].name))
                        field_mask_set(&r->keep, j);
        }
    }
    const join_list lists[] = { p->select, p->rules };
    for (unsigned k = 0; k < _Countof(lists); k++)
        for (unsigned i = 0; i < lists[k].n; i++) {
            const join_step *s = &lists[k].v[i];
            if (!pat_pattern_states(b, def, s->pat, states->names, states->count,
                                    modes->names, modes->count) ||
                !pat_states(b, def, s->when, states->names, states->count,
                            modes->names, modes->count) ||
                !pat_heads(b, def, s->when, heads, n) || !pat_result_ok(b, def, s->when))
                return false;
        }
    return true;
}

const join_program *join_compile(pat_builder *b, yaml_node *def)
{
    if (!def || def->kind != YAML_MAP) {
        pat_error(b, def, "expected a join definition");
        return nullptr;
    }
    join_program *p = pat_alloc(b, sizeof(*p));
    if (!p)
        return nullptr;
    yaml_node *fallback = yaml_map_get(def, "fallback");
    yaml_node *select = yaml_map_get(def, "select");
    yaml_node *rules = yaml_map_get(def, "rules");
    if (!fallback || !rules) {
        pat_error(b, def, "join requires rules and fallback");
        return nullptr;
    }
    if (!action(b, fallback, &p->fallback, true))
        return nullptr;
    p->hash = mix(UINT64_C(0xcbf29ce484222325), p->fallback);
    symbols states = { .names = { "initial" }, .count = 1 }, modes = { 0 };
    union {
        join_step rules[PAT_MAX_STEPS];
        const pattern *heads[PAT_MAX_STEPS];
    } *work = malloc(sizeof(*work));
    if (!work) {
        pat_error(b, def, "out of memory compiling join rules");
        return nullptr;
    }
    if (!select)
        p->hash = mix(p->hash, 0);
    bool ok = (!select || compile_list(b, select, p, true, &states, &modes, work->rules)) &&
              compile_list(b, rules, p, false, &states, &modes, work->rules) &&
              validate_guards(b, def, p, &states, &modes, work->heads);
    free(work);
    if (!ok || !pat_done(b, def))
        return nullptr;
    p->states = pat_alloc(b, states.count * sizeof(*p->states));
    if (!p->states)
        return nullptr;
    memcpy(p->states, states.names, states.count * sizeof(*p->states));
    if (modes.count) {
        p->mode_count = modes.count;
        p->modes = pat_alloc(b, modes.count * sizeof(*p->modes));
        p->names = pat_alloc(b, modes.count * sizeof(*p->names));
        if (!p->modes || !p->names)
            return nullptr;
        for (unsigned i = 0; i < modes.count; i++) {
            p->modes[i] = modes.names[i];
            for (unsigned j = 1; j < _Countof(AUTO_NAMES); j++)
                if (strcmp(modes.names[i], AUTO_NAMES[j]) == 0)
                    p->auto_mode[j] = (uint8_t)(i + 1);
            p->names[i] = fnv1a64(modes.names[i], strlen(modes.names[i]));
        }
    }
    return p;
}

uint64_t join_hash(const join_program *prog, bool json_enabled)
{
    // Keep saved selections valid when the plan has no JSON scanner.
    return prog->uses_json && !json_enabled ? ~prog->hash : prog->hash;
}

void join_explain(const join_program *p, FILE *out)
{
    static const char *const ACTIONS[] = {
        [ML_START] = "start", [ML_CONTINUE] = "append", [ML_END] = "end", [ML_SINGLE] = "single",
    };
    fprintf(out, "join: %u selectors, %u rules, %u steps, head captures %s\n",
            p->select.n, p->rules.n, p->steps, p->needs_head ? "yes" : "no");
    const join_list lists[] = { p->select, p->rules };
    for (unsigned k = 0; k < _Countof(lists); k++) {
        for (unsigned i = 0; i < lists[k].n; i++) {
            const join_step *s = &lists[k].v[i];
            fprintf(out, "  %s %u", k ? "rule" : "select", i + 1);
            if (s->id)
                fprintf(out, " id=%s", s->id);
            if (s->pat)
                fprintf(out, " pattern=%s", s->pat->name);
            if (s->op)
                fprintf(out, " probe=%s", PROBES[s->op]);

            if (k)
                fprintf(out, " action=%s", ACTIONS[s->action]);
            if (s->target)
                fprintf(out, " %s=%s", k ? "next" : "remember", s->target);
            fputc('\n', out);
            pat_guard_explain(s->when, out);
        }
    }
    fprintf(out, "  fallback=%s\n", ACTIONS[p->fallback]);
}

// A selector can change its answer several times while records await ACKs.
// Keep only changes, and coalesce the ones inside a single open group. The
// checkpoint must see the selection at the safe offset, not the newest one.
typedef struct {
    join_selection *pending;
    size_t read, count, cap;
    join_selection saved;
    uint64_t group_start;
} join_history;

typedef struct {
    pat_value value;
    size_t offset;
    unsigned slot;
} saved_capture;

typedef struct {
    arena mem;
    saved_capture *slots;
    unsigned n;
} header;

typedef struct join_memory {
    uint64_t plan;
    config *owner;
    const join_program *program;
    const char *single;
    join_history history[2];
    uint8_t mode[2];
    uint8_t state;
    uint16_t head_rule;
    size_t previous_len;
    header active, staged;

    // The old group may already have been accepted before the new single
    // blocked. Preserve the decision that depended on that group.
    bool retry;
    uint64_t start, end;
    log_stream stream;
    join_decision decision;
} join_memory;

static bool same_string(const char *a, const char *b)
{
    return a == b || (a && b && strcmp(a, b) == 0);
}

static bool same_list(join_list a, join_list b)
{
    if (a.n != b.n)
        return false;
    for (unsigned i = 0; i < a.n; i++) {
        const join_step *x = &a.v[i], *y = &b.v[i];
        if (x->op != y->op || x->action != y->action || !same_string(x->target, y->target) ||
            !pat_equal(x->pat, y->pat) || !pat_guard_equal(x->when, y->when))
            return false;
    }
    return true;
}

// Hold the generation only while its program can still be consulted. On an
// equivalent reload transfer the reference, so an idle file cannot pin it.
bool join_matches(source *src, const multiline_rule *r)
{
    join_memory *m = src->join;
    if (!m || !r || !r->program || m->plan != r->pattern_hash)
        return false;
    if (m->program == r->program && m->single == r->single)
        return true;
    if (m->program && (!same_string(m->single, r->single) ||
                       (m->program->uses_json && m->owner && r->json &&
                        m->owner->json.enabled != r->json->enabled) ||
                       m->program->fallback != r->program->fallback ||
                       !same_list(m->program->select, r->program->select) ||
                       !same_list(m->program->rules, r->program->rules)))
        return false;
    config *old = m->owner;
    m->owner = config_hold(r->owner);
    m->program = r->program;
    m->single = r->single;
    config_free(old);
    return true;
}

void join_closed(source *src)
{
    join_memory *m = src->join;
    if (m && m->active.n) {
        arena_reset(&m->active.mem);
        m->active.n = 0;
    }
}

void join_forget(source *src)
{
    join_memory *m = src->join;
    if (!m)
        return;
    config_free(m->owner);
    arena_free(&m->active.mem);
    arena_free(&m->staged.mem);
    for (unsigned i = 0; i < 2; i++)
        free(m->history[i].pending);
    free(m);
    src->join = nullptr;
}

static join_memory *memory_for(source *src, uint64_t hash)
{
    if (src->join && src->join->plan != hash)
        join_forget(src);
    if (!src->join) {
        join_memory *m = calloc(1, sizeof(*m));
        if (!m)
            return nullptr;
        m->plan = hash;
        arena_init(&m->active.mem, 256);
        arena_init(&m->staged.mem, 256);
        src->join = m;
    }
    return src->join;
}

size_t join_pending(const source *src)
{
    const join_memory *m = src->join;
    if (!m)
        return 0;
    const join_history *h = m->history;
    return h[0].count + h[1].count;
}

static size_t index_of(const join_history *h, size_t i)
{
    return (h->read + i) & (h->cap - 1);
}

bool join_snapshot(const source *src, join_modes *modes)
{
    const join_memory *m = src->join;
    if (!m)
        return false;
    *modes = (join_modes){ .plan = m->plan };
    for (unsigned i = 0; i < 2; i++) {
        const join_history *h = &m->history[i];
        if (h->saved.end <= src->safe_offset)
            modes->stream[i] = h->saved;
        for (size_t j = 0; j < h->count; j++) {
            join_selection change = h->pending[index_of(h, j)];
            if (change.end > src->safe_offset)
                break;
            modes->stream[i] = change;
        }
    }
    return modes->stream[0].name || modes->stream[1].name;
}

void join_restore(source *src, const join_modes *modes)
{
    for (unsigned i = 0; i < 2; i++) {
        join_selection sel = modes->stream[i];
        if (!sel.name || !sel.end || sel.end > src->safe_offset)
            continue;
        join_memory *m = memory_for(src, modes->plan);
        if (m)
            m->history[i].saved = sel;
    }
}

static void settle_history(join_history *h, uint64_t safe)
{
    while (h->count && h->pending[h->read].end <= safe) {
        h->saved = h->pending[h->read];
        h->read = index_of(h, 1);
        h->count--;
    }
}

void join_rest(source *src)
{
    join_memory *m = src->join;
    if (!m || src->join_active || m->retry)
        return;
    bool selected = false;
    for (unsigned i = 0; i < 2; i++) {
        join_history *h = &m->history[i];
        settle_history(h, src->safe_offset);
        selected |= h->saved.name || h->count;
        if (!h->count) {
            free(h->pending);
            h->pending = nullptr;
            h->read = 0;
            h->cap = 0;
        }
    }
    if (!selected) {
        join_forget(src);
        return;
    }
    arena_free(&m->active.mem);
    arena_free(&m->staged.mem);
    m->active.n = m->staged.n = 0;
}

static bool reserve_change(join_history *h)
{
    if (h->count < h->cap)
        return true;
    size_t cap = h->cap ? h->cap * 2 : 8;
    if (cap > SIZE_MAX / sizeof(*h->pending))
        return false;
    join_selection *pending = realloc(h->pending, cap * sizeof(*pending));
    if (!pending)
        return false;
    // Keep ACK and append constant time even if a full queue retires a
    // single record per turn. Unwrap the prefix only when doubling.
    if (h->read)
        memcpy(pending + h->cap, pending, h->read * sizeof(*pending));
    h->pending = pending;
    h->cap = cap;
    return true;
}

static void remember(join_memory *m, const join_program *p, const entry *e, uint8_t mode)
{
    unsigned i = e->stream == LOG_STREAM_STDERR;
    if (!mode || mode == m->mode[i])
        return;
    m->mode[i] = mode;
    join_history *h = &m->history[i];
    const source *src = e->src;
    settle_history(h, src->safe_offset);
    join_selection change = { p->names[mode - 1], e->end_offset };
    if (change.end <= src->safe_offset) {
        h->saved = change;
        return;
    }
    // No position can split a group. Nor can an outstanding ACK advance
    // past an earlier CRI partial that still pins both changes.
    uint64_t group = src->join_active ? src->join_start_offset : e->start_offset;
    uint32_t inflight = source_inflight(src);
    uint64_t last = source_pending_end(src, 0);
    if (h->count && h->group_start == group)
        h->count--;
    while (h->count && h->pending[index_of(h, h->count - 1)].end > last)
        h->count--;
    // Dropping a record extends the last ACK in place. Only its newest
    // selection can be recovered. An open group may have just displaced
    // a dropped group, leaving its own selection beyond that ACK.
    if (inflight && h->count) {
        uint64_t before = source_pending_end(src, 1);
        join_selection tail = h->pending[index_of(h, h->count - 1)];
        if (tail.end > before) {
            do {
                h->count--;
            } while (h->count && h->pending[index_of(h, h->count - 1)].end > before);
            if (change.end > last)
                h->pending[index_of(h, h->count++)] = tail;
        }
    }
    h->group_start = group;
    h->pending[index_of(h, h->count++)] = change;
}

// Save only referenced slots. Raw captures use offsets into the group's
// movable buffer. Decoded values and map fields need owned storage. Prepare
// the new header before attempting any irreversible delivery of the old one.
static bool stage_header(header *h, const pat_match *m, field_mask keep)
{
    arena_reset(&h->mem);
    h->n = 0;
    if (!m || !field_mask_any(keep))
        return true;
    unsigned count = 0;
    for (unsigned i = 0; i < m->pat->count; i++)
        count += field_mask_get(keep, i);
    h->slots = arena_alloc(&h->mem, count * sizeof(*h->slots));
    if (!h->slots)
        return false;
    for (unsigned i = 0; i < m->pat->count; i++) {
        const pat_value *v = &m->values[i];
        if (!field_mask_get(keep, i) || (!v->s && !v->fields))
            continue;
        saved_capture *c = &h->slots[h->n++];
        *c = (saved_capture){ .value = *v, .slot = i, .offset = SIZE_MAX };
        if (v->s) {
            uintptr_t offset = (uintptr_t)v->s - (uintptr_t)m->raw;
            if (offset <= m->len && v->len <= m->len - offset) {
                c->offset = offset;
                c->value.s = nullptr;
            } else if (!(c->value.s = arena_strndup(&h->mem, v->s, v->len))) {
                return false;
            }
        }
        if (v->fields) {
            log_field *fields = arena_alloc(&h->mem, v->count * sizeof(*fields));
            if (!fields)
                return false;
            for (unsigned j = 0; j < v->count; j++) {
                const log_field *f = &v->fields[j];
                fields[j] = *f;
                fields[j].key = arena_strndup(&h->mem, f->key, f->key_len);
                fields[j].val = arena_strndup(&h->mem, f->val, f->val_len);
                if (!fields[j].key || !fields[j].val)
                    return false;
            }
            c->value.fields = fields;
            c->value.logfmt = nullptr;
        }
    }
    return true;
}

static bool prepare_head(const join_memory *m, const join_program *p, pat_context *ctx)
{
    if (!m->active.n || !m->head_rule || m->head_rule > p->rules.n)
        return true;
    const pattern *pat = p->rules.v[m->head_rule - 1].pat;
    if (!pat)
        return true;
    pat_match *head = arena_alloc(ctx->scratch, sizeof(*head));
    if (!head)
        return false;
    head->pat = pat;
    head->raw = ctx->first;
    head->len = ctx->first_len;
    memset(head->values, 0, pat->count * sizeof(*head->values));
    for (unsigned i = 0; i < m->active.n; i++) {
        const saved_capture *c = &m->active.slots[i];
        head->values[c->slot] = c->value;
        if (c->offset != SIZE_MAX)
            head->values[c->slot].s = ctx->first + c->offset;
    }
    ctx->head = head;
    return true;
}

static bool prefix(const pat_context *c, const char *s)
{
    return c->len >= strlen(s) && memcmp(c->raw, s, strlen(s)) == 0;
}

static void run_auto(const join_program *p, const pat_context *c, entry *e, join_decision *out)
{
    source *src = e->src;
    bool open = c->open;
    if (open && src->join_python) {
        if (multiline_python_continuation(c->first, src->joined.len, c->raw, c->len)) {
            out->action = ML_CONTINUE;
            out->python = true;
            return;
        }
        open = false;
    }
    uint8_t code = 0;
    for (unsigned i = 1; i < _Countof(AUTO_NAMES); i++)
        if (out->remember && out->remember == p->auto_mode[i])
            code = (uint8_t)i;
    multiline_mode mode = multiline_detected_mode(code);
    bool py = multiline_python_header(c->raw, c->len);
    if (mode == ML_NONE && !c->malformed && py)
        mode = ML_PYTHON;
    if (mode != ML_TIMESTAMP && mode != ML_GO && open &&
        multiline_go_evidence(c->first, c->first_len))
        mode = ML_GO;
    if ((mode == ML_TIMESTAMP || mode == ML_GO) && !c->malformed &&
        text_logfmt_lead(c->raw, c->len)) {
        logfmt_scan *scan = arena_alloc(c->scratch, sizeof(*scan));
        if (scan && text_logfmt_record(c->raw, c->len, scan) &&
            !(open && multiline_go_registers(c->first, src->joined.len, c->raw, c->len))) {
            e->logfmt = scan;
            out->action = ML_SINGLE;
            return;
        }
    }
    out->python = py;
    out->action = mode == ML_NONE ? ML_SINGLE :
        multiline_classify_auto_cached(mode, open ? c->first : nullptr, open ? c->first_len : 0,
                                       open ? src->joined.len : 0, c->raw, c->len, &src->join_panic);
}

static bool probe(join_op op, const pat_context *c, const source *src)
{
    multiline_action object;
    size_t n = c->len;
    if (n && c->raw[n - 1] == '\r')
        n--;
    switch (op) {
    case J_OBJECT:
    case J_MAP:
        return multiline_object(c->raw, n, &object) &&
               object == (op == J_OBJECT ? ML_SINGLE : ML_START);
    case J_UNDATED:
        return c->open && multiline_leads_timestamp(c->first, c->first_len) &&
               !multiline_leads_timestamp(c->raw, n);
    case J_TIME: return multiline_leads_timestamp(c->raw, n);
    case J_DETAIL:
        return c->open && text_postgres_continuation(c->first, c->first_len, c->raw, n);
    case J_PYTHON:
        return c->open && multiline_classify(&(multiline_rule){ .mode = ML_PYTHON }, c->first,
                                              src->joined.len, c->raw, c->len) == ML_CONTINUE;
    case J_FILE: return c->len && c->raw[0] == ' ' && multiline_python_header(c->raw, c->len);
    case J_CLASS: return multiline_python_class(c->raw, n);
    case J_BLANK:
        for (size_t i = 0; i < n; i++)
            if (c->raw[i] != ' ' && c->raw[i] != '\t')
                return false;
        return true;
    case J_PY_CONTEXT: return c->open && multiline_introduces_error(c->first, c->first_len, true);
    case J_FAILURE: return multiline_introduces_error(c->raw, c->len, false);
    case J_NODE_ERROR: return line_error_led(c->raw, n);
    case J_BRACKET: return multiline_bracketed_level(c->raw, n);
    case J_REGISTERS: return c->open && multiline_go_registers(c->previous, c->previous_len, c->raw, n);
    case J_NGINX: return text_nginx_access(c->raw, c->len);
    case J_HAPROXY: return text_haproxy_access(c->raw, c->len);
    case J_ENVOY: return text_envoy_access(c->raw, c->len);
    case J_SIGNAL: return prefix(c, "[signal ");
    case J_DUMP:
        return c->open && multiline_go_evidence(c->first, c->first_len) &&
               !multiline_go_evidence(c->raw, n) && !multiline_leads_timestamp(c->raw, n);
    case J_GO_FRAME: return multiline_go_frame(c->raw, n);
    case J_V8: return line_v8_frame(c->raw, n);
    case J_ERROR: return c->open && line_error_led(c->first, c->first_len);
    case J_PINO: return c->open && multiline_pino_head(c->first, c->first_len);
    case J_NODE: return multiline_node_evidence(c->raw, c->len);
    case J_POSTGRES: return multiline_postgres_evidence(c->raw, c->len);
    case J_KLOG: return multiline_klog_evidence(c->raw, c->len);
    case J_GO: return multiline_go_evidence(c->raw, c->len);
    default: return false;
    }
}

static bool evaluate(const join_program *p, pat_context *ctx, entry *e, join_decision *out)
{
    pat_match *match = nullptr;
    const pattern *last = nullptr;
    arena_mark mark = { 0 };
    bool hit = false, auto_ran = false;
    for (unsigned pass = 0; pass < 2; pass++) {
        join_list list = pass ? p->rules : p->select;
        unsigned accepted = 0;
        for (unsigned i = 0; i < list.n; i++) {
            const join_step *s = &list.v[i];
            if (s->pat && s->pat != last) {
                if (!match) {
                    match = arena_alloc(ctx->scratch, sizeof(*match));
                    if (!match)
                        return false;
                } else {
                    arena_rewind(ctx->scratch, mark);
                }
                // Keep the map outside rule-local rewinds. Captures and
                // conditions still belong to the individual pattern.
                if (!ctx->pairs && s->pat->uses_logfmt) {
                    size_t size = sizeof(pat_pairs) + pat_pair_limit(ctx->len) * sizeof(log_field);
                    ctx->pairs = arena_alloc(ctx->scratch, size);
                    if (ctx->pairs) {
                        ctx->pairs->line = ctx->raw;
                        ctx->pairs->len = ctx->len;
                        ctx->pairs->count = 0;
                    }
                }
                mark = arena_save(ctx->scratch);
                last = s->pat;
                hit = pat_run(s->pat, ctx, match);
            }
            if (s->pat && !hit)
                continue;
            if (s->when && i >= accepted) {
                if (!pat_test(s->when, ctx, s->pat ? match : nullptr)) {
                    i += s->same_when;
                    continue;
                }
                accepted = i + 1 + s->same_when;
            }
            if (s->op >= J_AUTO_SINGLE) {
                if (!auto_ran) {
                    run_auto(p, ctx, e, out);
                    // A borrowed logfmt scan survives through synchronous emit.
                    if (match && e->logfmt)
                        mark = arena_save(ctx->scratch);
                    auto_ran = true;
                }
                multiline_action want = s->op == J_AUTO_SINGLE ? ML_SINGLE :
                                        s->op == J_AUTO_END ? ML_END : ML_CONTINUE;
                if (out->action != want)
                    continue;
            } else if (s->op != J_RULE && !probe(s->op, ctx, e->src)) {
                continue;
            }
            if (!pass) {
                if (e->src->join_python && ctx->open &&
                    multiline_python_continuation(ctx->first, e->src->joined.len, ctx->raw, ctx->len))
                    break;
                out->remember = s->transition;
                ctx->mode = p->modes[s->transition - 1];
                if (last && last->contextual)
                    last = nullptr;
                break;
            }
            out->rule = (uint16_t)(i + 1);
            out->next = s->transition;
            out->action = s->action;
            out->captures = s->pat ? match : nullptr;
            return true;
        }
    }
    out->action = p->fallback;
    return true;
}

bool join_decide(const multiline_rule *r, entry *e, arena *scratch, size_t limit, join_decision *out)
{
    const join_program *p = r->program;
    source *src = e->src;
    join_memory *m = memory_for(src, r->pattern_hash);
    if (!m)
        return false;
    if (!join_matches(src, r)) {
        join_forget(src);
        m = memory_for(src, r->pattern_hash);
        if (!m || !join_matches(src, r))
            return false;
    }
    e->pairs = nullptr;
    arena_reset(scratch);
    if (m->retry && m->stream == e->stream && m->start == e->start_offset &&
        m->end == e->end_offset) {
        *out = m->decision;
        return true;
    }
    m->retry = false;
    unsigned i = e->stream == LOG_STREAM_STDERR;
    join_history *h = &m->history[i];
    if (!m->mode[i] && h->saved.name) {
        for (unsigned j = 0; j < p->mode_count; j++)
            if (p->names[j] == h->saved.name)
                m->mode[i] = (uint8_t)(j + 1);
        if (!m->mode[i])
            h->saved = (join_selection){ 0 };
    }
    pat_context ctx = {
        .raw = e->msg, .len = e->msg_len, .stream = e->stream, .malformed = e->malformed,
        .json = r->json, .scratch = scratch, .open = src->join_active,
        .mode = m->mode[i] ? p->modes[m->mode[i] - 1] : nullptr,
    };
    if (ctx.open) {
        ctx.state = p->states[m->state - 1];
        ctx.first = src->joined.len ? src->joined.p : "";
        ctx.first_len = src->join_first_len;
        ctx.previous_len = m->previous_len;
        ctx.previous = ctx.first + (src->joined.len - m->previous_len);
        if (!prepare_head(m, p, &ctx))
            return false;
    }
    *out = (join_decision){ .remember = m->mode[i] };
    if (!evaluate(p, &ctx, e, out))
        return false;
    if (out->action == ML_SINGLE && ctx.pairs && ctx.pairs->count)
        e->pairs = ctx.pairs;
    if (p->needs_head && out->action != ML_SINGLE &&
        (!ctx.open || out->action == ML_START || src->joined.len + 1 + e->msg_len > limit ||
         (r->max_lines && src->join_lines >= r->max_lines))) {
        field_mask keep = out->rule ? p->rules.v[out->rule - 1].keep : (field_mask){ 0 };
        if (!stage_header(&m->staged, out->captures, keep))
            return false;
    }
    if (!out->remember || out->remember == m->mode[i])
        return true;
    settle_history(h, src->safe_offset);
    return reserve_change(h);
}

void join_accept(const multiline_rule *r, const entry *e, const join_decision *d, bool had_group)
{
    join_memory *m = e->src->join;
    m->retry = false;
    remember(m, r->program, e, d->remember);
    if (!e->src->join_active) {
        // A newly opened group can flush immediately at a cap.
        if (m->staged.n) {
            m->staged.n = 0;
            arena_reset(&m->staged.mem);
        }
        return;
    }
    m->previous_len = e->msg_len;
    if (e->src->join_lines == 1) {
        bool cut = had_group && (d->action == ML_CONTINUE || d->action == ML_END);
        m->state = cut || !d->next ? 1 : d->next;
        m->head_rule = d->rule;
        if (r->program->needs_head) {
            header old = m->active;
            m->active = m->staged;
            m->staged = old;
            m->staged.n = 0;
            arena_reset(&m->staged.mem);
        }
    } else if (d->next) {
        m->state = d->next;
    }
    // A byte-limit split can turn a continuation into the first line
    // of a new group. Only a traceback header can start Python state.
    e->src->join_python = d->python && (e->src->join_lines > 1 ||
                                        multiline_python_header(e->msg, e->msg_len));
}

void join_retry(const entry *e, const join_decision *d)
{
    join_memory *m = e->src->join;
    m->retry = true;
    m->stream = e->stream;
    m->start = e->start_offset;
    m->end = e->end_offset;
    m->decision = *d;
    m->decision.captures = nullptr;
    if (d->action == ML_CONTINUE || d->action == ML_END)
        m->decision.next = 0;
}
