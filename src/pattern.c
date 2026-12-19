#include "pattern.h"

#include <stdio.h>
#include <stdlib.h>

#include "join.h"

enum { SCANNER, FORMAT, JOIN, KINDS };
enum { TABLE_LIMIT = 1024 * 1024 };

typedef struct pat_ref {
    const pattern *child;
    const struct pat_ref *next;
} pat_ref;

typedef struct {
    // A nonzero key_len denotes an unparsed slice of embedded YAML. Replace
    // it with the regular name and node before resolving any references.
    union {
        struct {
            const char *name;
            union {
                yaml_node *node;
                int line; // Once compiled, keep the location for depth errors.
            };
        };
        struct {
            const char *start;
            uint32_t len;
            int offset;
        } slice;
    };
    const void *plan;
    pattern *scanning;
    bool visiting;
    uint8_t key_len;
    unsigned depth;
} definition;

typedef struct inline_program {
    const char *text;
    const format_program *program;
    struct inline_program *next;
} inline_program;

typedef struct boundary {
    glob_plan plan;
    struct boundary *next;
} boundary;

struct pattern_library {
    inline_program *templates;
    boundary *globs;
    definition *items[KINDS];
    definition *presets[KINDS];
    uint32_t preset_count[KINDS];
    uint32_t count[KINDS];
    size_t bytes;
    unsigned builds;
    bool failed;
    definition *parent;
};

static const char *const KINDS_NAMES[] = { "patterns", "formats", "joins" };

void pat_explain(const pattern_library *lib, FILE *out)
{
    fprintf(out, "compiled parser tables: %zu bytes, %u plans\n", pat_bytes(lib), pat_builds(lib));
    if (!lib)
        return;
    for (const boundary *g = lib->globs; g; g = g->next)
        fprintf(out, "boundary glob: %s (minimum %zu bytes)\n", g->plan.pattern, g->plan.min_len);
    for (unsigned kind = 0; kind < KINDS; kind++) {
        for (unsigned preset = 0; preset < 2; preset++) {
            const definition *items = preset ? lib->presets[kind] : lib->items[kind];
            uint32_t count = preset ? lib->preset_count[kind] : lib->count[kind];
            for (uint32_t i = 0; i < count; i++) {
                const definition *d = &items[i];
                if (!d->plan)
                    continue;
                fprintf(out, "%s.%s\n", KINDS_NAMES[kind], d->name);
                if (kind == SCANNER) {
                    const pattern *p = d->plan;
                    fprintf(out, "  steps=%u slots=%u", p->steps, p->count);
                    for (unsigned j = 0; j < p->count; j++)
                        fprintf(out, " %s%s", p->slots[j].name, p->slots[j].map ? "[]" : "");
                    fputc('\n', out);
                    pat_guard_explain(p->require, out);
                    scan_explain(p, out);
                } else if (kind == FORMAT)
                    format_explain(d->plan, out);
                else
                    join_explain(d->plan, out);
            }
        }
    }
    for (const inline_program *p = lib->templates; p; p = p->next) {
        fprintf(out, "format: %s\n", p->text);
        format_explain(p->program, out);
    }
}

// #embed produces byte values up to 255, including UTF-8 glyphs in the
// Next.js presets. Only view them as text at the YAML interface.
static const unsigned char PATTERNS[] = {
#embed "presets/patterns.yaml" suffix(, 0)
};
static const unsigned char FORMATS[] = {
#embed "presets/formats.yaml" suffix(, 0)
};
static const unsigned char JOINS[] = {
#embed "presets/joins.yaml" suffix(, 0)
};

const char *pat_preset_yaml(const char *kind)
{
    if (!strcmp(kind, "patterns"))
        return (const char *)PATTERNS;
    if (!strcmp(kind, "formats"))
        return (const char *)FORMATS;
    return !strcmp(kind, "joins") ? (const char *)JOINS : nullptr;
}

bool pat_error(pat_builder *b, const yaml_node *node, const char *fmt, ...)
{
    if (b->lib && b->lib->failed)
        return false;
    if (b->lib)
        b->lib->failed = true;
    if (b->errcap) {
        char detail[256];
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(detail, sizeof(detail), fmt, ap);
        va_end(ap);
        const char *path = b->path ? b->path : "parse";
        if (node && node->line)
            snprintf(b->err, b->errcap, "line %d: %s: %s", node->line, path, detail);
        else
            snprintf(b->err, b->errcap, "%s: %s", path, detail);
    }
    return false;
}

size_t pat_bytes(const pattern_library *lib)
{
    return lib ? lib->bytes : 0;
}

unsigned pat_builds(const pattern_library *lib)
{
    return lib ? lib->builds : 0;
}

void *pat_alloc(pat_builder *b, size_t bytes)
{
    if (bytes > TABLE_LIMIT - pat_bytes(b->lib)) {
        pat_error(b, nullptr, "compiled parser tables exceed 1 MiB");
        return nullptr;
    }
    void *p = arena_calloc(b->mem, bytes ? bytes : 1);
    if (!p)
        pat_error(b, nullptr, "out of memory");
    else if (b->lib)
        b->lib->bytes += bytes;
    return p;
}

bool pat_glob(pat_builder *b, const yaml_node *node, glob_plan *plan, const char *s)
{
    // Reserve room for glob_plan_make's literal storage and intermediate
    // pieces before allocating. An escaped star can only reduce the cost.
    size_t stars = 0;
    for (const char *p = s; *p; p++)
        stars += *p == '*';
    size_t bytes = strlen(s) + 1 + (stars > 1 ? (stars - 1) * sizeof(glob_piece) : 0);
    if (bytes > TABLE_LIMIT - pat_bytes(b->lib))
        return pat_error(b, node, "compiled parser tables exceed 1 MiB");
    if (!glob_plan_make(plan, b->mem, s))
        return pat_error(b, node, "cannot compile glob");
    if (b->lib && plan->kind != GLOB_PLAN_GENERAL)
        b->lib->bytes += bytes;
    return true;
}

const glob_plan *pat_boundary(pat_builder *b, const yaml_node *node, const char *s)
{
    if (!b->lib && !pat_library(b, nullptr))
        return nullptr;
    for (const boundary *g = b->lib->globs; g; g = g->next)
        if (!strcmp(s, g->plan.pattern))
            return &g->plan;
    boundary *g = pat_alloc(b, sizeof(*g));
    if (!g || !pat_glob(b, node, &g->plan, s))
        return nullptr;
    g->next = b->lib->globs;
    b->lib->globs = g;
    b->lib->builds++;
    return &g->plan;
}

const char *pat_string(pat_builder *b, const yaml_node *node)
{
    if (!node || node->kind != YAML_SCALAR || strlen(node->u.scalar.s) != node->u.scalar.len) {
        pat_error(b, node, "expected a string without embedded NUL");
        return nullptr;
    }
    char *s = pat_alloc(b, node->u.scalar.len + 1);
    if (s)
        memcpy(s, node->u.scalar.s, node->u.scalar.len + 1);
    return s;
}

bool pat_done(pat_builder *b, const yaml_node *node)
{
    const char *key;
    int line;
    if (yaml_unused_key(node, &key, &line))
        return pat_error(b, &(yaml_node){ .line = line }, "unexpected key '%s'", key);
    return true;
}

static uint64_t combine(uint64_t a, uint64_t b)
{
    return (a ^ b) * UINT64_C(1099511628211);
}

uint64_t pat_hash(const yaml_node *node)
{
    if (!node)
        return 0;
    uint64_t h = (uint64_t)node->kind + 1;
    switch (node->kind) {
    case YAML_SCALAR:
        return combine(h, fnv1a64(node->u.scalar.s, node->u.scalar.len));
    case YAML_SEQ:
        for (uint32_t i = 0; i < node->u.seq.count; i++)
            h = combine(h, pat_hash(node->u.seq.items[i]));
        break;
    case YAML_MAP:
        for (const yaml_pair *e = node->u.map.first; e; e = e->next) {
            h = combine(h, fnv1a64(e->key, strlen(e->key)));
            h = combine(h, pat_hash(e->value));
        }
        break;
    }
    return h;
}

// Compare the same structure as pat_hash. YAML line numbers and the
// binder's "used" flags do not affect a program's decisions.
static bool same_node(const yaml_node *a, const yaml_node *b)
{
    if (a == b)
        return true;
    if (!a || !b || a->kind != b->kind)
        return false;
    switch (a->kind) {
    case YAML_SCALAR:
        return a->u.scalar.len == b->u.scalar.len &&
               memcmp(a->u.scalar.s, b->u.scalar.s, a->u.scalar.len) == 0;
    case YAML_SEQ:
        if (a->u.seq.count != b->u.seq.count)
            return false;
        for (unsigned i = 0; i < a->u.seq.count; i++)
            if (!same_node(a->u.seq.items[i], b->u.seq.items[i]))
                return false;
        return true;
    case YAML_MAP: {
        const yaml_pair *x = a->u.map.first, *y = b->u.map.first;
        for (; x && y; x = x->next, y = y->next)
            if (strcmp(x->key, y->key) != 0 || !same_node(x->value, y->value))
                return false;
        return !x && !y;
    }
    }
    return false;
}

bool pat_equal(const pattern *a, const pattern *b)
{
    if (a == b)
        return true;
    if (!a || !b || a->hash != b->hash || !a->definition || !b->definition ||
        !same_node(a->definition, b->definition) || !pat_guard_equal(a->require, b->require))
        return false;
    const pat_ref *x = a->refs, *y = b->refs;
    for (; x && y; x = x->next, y = y->next)
        if (!pat_equal(x->child, y->child))
            return false;
    return !x && !y;
}

// A pattern can be reused by joins declaring different states. Validate
// the whole dependency graph at each use, including refs inside choices.
bool pat_pattern_states(pat_builder *b, const yaml_node *node, const pattern *pat,
                        const char *const *states, unsigned state_count,
                        const char *const *modes, unsigned mode_count)
{
    if (!pat || !pat->contextual)
        return true;
    for (const pat_ref *r = pat->refs; r; r = r->next)
        if (!pat_pattern_states(b, node, r->child, states, state_count, modes, mode_count))
            return false;
    return pat_states(b, node, pat->require, states, state_count, modes, mode_count);
}

// Diagnostics for a slice still refer to the full, exported preset file.
static void offset_lines(yaml_node *node, int offset)
{
    node->line += offset;
    if (node->kind == YAML_MAP) {
        for (yaml_pair *e = node->u.map.first; e; e = e->next) {
            e->line += offset;
            offset_lines(e->value, offset);
        }
    } else if (node->kind == YAML_SEQ) {
        for (uint32_t i = 0; i < node->u.seq.count; i++)
            offset_lines(node->u.seq.items[i], offset);
    }
}

static bool parse_preset(pat_builder *b, unsigned kind, definition *d, arena *scratch)
{
    // pat_equal compares scanner trees. For other presets only the name
    // and compiled plan need to survive the binding of this slice.
    char key[UINT8_MAX + 1];
    memcpy(key, d->slice.start, d->key_len);
    key[d->key_len] = '\0';
    yaml_error error = { 0 };
    yaml_node *map = kind == SCANNER
        ? yaml_parse_split(scratch, b->mem, key, d->slice.start, d->slice.len, &error)
        : yaml_parse(scratch, d->slice.start, d->slice.len, &error);
    if (!map || map->kind != YAML_MAP || map->u.map.count != 1 ||
        strcmp(map->u.map.first->key, key) != 0)
        return pat_error(b, map, "invalid embedded %s: %s", KINDS_NAMES[kind], error.msg);
    yaml_pair *e = map->u.map.first;
    offset_lines(e->value, d->slice.offset);
    const char *name = kind == SCANNER ? e->key : arena_strdup(b->mem, e->key);
    if (!name)
        return pat_error(b, map, "out of memory");
    d->name = name;
    d->node = e->value;
    d->key_len = 0;
    return true;
}

static const void *compile_node(pat_builder *b, unsigned kind, definition *d)
{
    if (d->visiting || b->depth >= PAT_MAX_DEPTH || b->depth + d->depth > PAT_MAX_DEPTH) {
        yaml_node where = { .line = d->plan ? d->line : d->node->line };
        pat_error(b, &where, "cyclic or too deeply nested reference to '%s'", d->name);
        return nullptr;
    }
    definition *parent = b->lib->parent;
    if (!d->plan) {
        char path[160];
        snprintf(path, sizeof(path), "parse.library.%s.%s", KINDS_NAMES[kind], d->name);
        pat_builder sub = *b;
        sub.depth++;
        sub.path = path;
        d->visiting = true;
        d->depth = 1;
        b->lib->parent = d;
        if (kind == SCANNER) {
            pattern *p = pat_alloc(&sub, sizeof(*p));
            if (p) {
                p->name = d->name;
                p->definition = d->node;
                d->scanning = p;
                bool ok = scan_compile(&sub, p, d->node);
                d->scanning = nullptr;
                if (ok) {
                    yaml_node *req = yaml_map_get(d->node, "require");
                    if (req)
                        p->require = pat_condition(&sub, req, p);
                    p->contextual |= pat_contextual(p->require);
                    p->uses_json |= pat_uses_json(p->require);
                    p->steps += pat_guard_steps(p->require);
                    if (p->steps > PAT_MAX_STEPS)
                        pat_error(&sub, req, "pattern exceeds %d expanded steps", PAT_MAX_STEPS);
                    p->hash = combine(p->hash, pat_guard_hash(p->require));
                    if ((!req || p->require) && pat_result_ok(&sub, req, p->require) &&
                        pat_heads(&sub, req, p->require, nullptr, 0) && pat_done(&sub, d->node))
                        d->plan = p;
                }
            }
        } else if (kind == FORMAT)
            d->plan = format_compile(&sub, d->node);
        else
            d->plan = join_compile(&sub, d->node);
        b->lib->parent = parent;
        d->visiting = false;
        if (!d->plan || b->lib->failed) {
            pat_error(&sub, d->node, "failed to compile definition");
            return nullptr;
        }
        d->line = d->node->line;
        b->lib->builds++;
    }
    if (parent && parent->depth <= d->depth)
        parent->depth = d->depth + 1;
    return d->plan;
}

static const void *compile_definition(pat_builder *b, unsigned kind, definition *d)
{
    if (b->lib->failed)
        return nullptr;
    if (!d->key_len)
        return compile_node(b, kind, d);
    arena scratch;
    arena_init(&scratch, 4096);
    const void *plan = parse_preset(b, kind, d, &scratch) ? compile_node(b, kind, d) : nullptr;
    arena_free(&scratch);
    return plan;
}

// Only the embedded files use this index. Each top-level key is an unquoted
// builtin.name: on its own line. Keep source order for pat_explain, but parse
// just the definitions reachable from the selected programs.
static bool load_presets(pat_builder *b, unsigned kind)
{
    if (!b->lib && !pat_library(b, nullptr))
        return false;
    if (b->lib->presets[kind])
        return true;
    const char *data = pat_preset_yaml(KINDS_NAMES[kind]);
    if (!data)
        return pat_error(b, nullptr, "missing embedded %s", KINDS_NAMES[kind]);
    uint32_t count = !strncmp(data, "builtin.", 8);
    for (const char *p = data; (p = strstr(p, "\nbuiltin.")); p++)
        count++;
    definition *defs = pat_alloc(b, count * sizeof(*defs));
    if (!defs)
        return false;
    uint32_t n = 0;
    int offset = 0;
    const char *p = data;
    while (*p) {
        const char *end = strchr(p, '\n');
        if (!end)
            end = p + strlen(p);
        if (*p != ' ' && *p != '#' && *p != '\n' && *p != '\r') {
            const char *colon = memchr(p, ':', (size_t)(end - p));
            if (n >= count || strncmp(p, "builtin.", 8) != 0 || !colon || colon - p > UINT8_MAX)
                return pat_error(b, nullptr, "invalid embedded %s heading", KINDS_NAMES[kind]);
            uint8_t key_len = (uint8_t)(colon - p);
            for (uint32_t i = 0; i < n; i++)
                if (defs[i].key_len == key_len && !memcmp(defs[i].slice.start, p, key_len))
                    return pat_error(b, nullptr, "duplicate embedded %s heading", KINDS_NAMES[kind]);
            if (n)
                defs[n - 1].slice.len = (uint32_t)(p - defs[n - 1].slice.start);
            defs[n].key_len = key_len;
            defs[n].slice.start = p;
            defs[n].slice.offset = offset;
            n++;
        }
        p = end + (*end == '\n');
        offset++;
    }
    if (!n)
        return pat_error(b, nullptr, "empty embedded %s", KINDS_NAMES[kind]);
    defs[n - 1].slice.len = (uint32_t)(p - defs[n - 1].slice.start);
    b->lib->presets[kind] = defs;
    b->lib->preset_count[kind] = n;
    return true;
}

bool pat_presets(pat_builder *b)
{
    for (unsigned kind = 0; kind < KINDS; kind++) {
        if (!load_presets(b, kind))
            return false;
        for (uint32_t i = 0; i < b->lib->preset_count[kind]; i++)
            if (!compile_definition(b, kind, &b->lib->presets[kind][i]))
                return false;
    }
    return true;
}

static const void *resolve(pat_builder *b, unsigned kind, const yaml_node *name)
{
    const char *s;
    if (!yaml_as_string(name, &s) || !*s) {
        pat_error(b, name, "expected a name from %s", KINDS_NAMES[kind]);
        return nullptr;
    }
    bool builtin = !strncmp(s, "builtin.", 8);
    if (builtin && !load_presets(b, kind))
        return nullptr;
    if (b->lib) {
        definition *items = builtin ? b->lib->presets[kind] : b->lib->items[kind];
        uint32_t count = builtin ? b->lib->preset_count[kind] : b->lib->count[kind];
        size_t len = builtin ? strlen(s) : 0;
        for (uint32_t i = 0; i < count; i++) {
            definition *d = &items[i];
            if (d->key_len ? d->key_len == len && !memcmp(s, d->slice.start, len)
                           : !strcmp(s, d->name))
                return compile_definition(b, kind, d);
        }
    }
    pat_error(b, name, "unknown reference '%s' in %s", s, KINDS_NAMES[kind]);
    return nullptr;
}

const pattern *pat_get(pat_builder *b, const yaml_node *name)
{
    const pattern *p = resolve(b, SCANNER, name);
    if (p && b->lib->parent && b->lib->parent->scanning) {
        pattern *parent = b->lib->parent->scanning;
        parent->contextual |= p->contextual;
        parent->uses_json |= p->uses_json;
        parent->uses_logfmt |= p->uses_logfmt;
        pat_ref *ref = pat_alloc(b, sizeof(*ref));
        if (!ref)
            return nullptr;
        *ref = (pat_ref){ .child = p, .next = parent->refs };
        parent->refs = ref;
    }
    return p;
}

const format_program *pat_format(pat_builder *b, const yaml_node *name)
{
    return resolve(b, FORMAT, name);
}

const format_program *pat_inline(pat_builder *b, const yaml_node *format)
{
    const char *text;
    if (!yaml_as_string(format, &text) || !*text || strlen(text) != format->u.scalar.len) {
        pat_error(b, format, "format must be a nonempty template");
        return nullptr;
    }
    for (inline_program *i = b->lib->templates; i; i = i->next)
        if (!strcmp(text, i->text))
            return i->program;
    inline_program *item = pat_alloc(b, sizeof(*item));
    if (!item || !(item->program = format_template(b, format)))
        return nullptr;
    item->text = text;
    item->next = b->lib->templates;
    b->lib->templates = item;
    b->lib->builds++;
    return item->program;
}

const join_program *pat_join(pat_builder *b, const yaml_node *name)
{
    return resolve(b, JOIN, name);
}

bool pat_library(pat_builder *b, yaml_node *node)
{
    pattern_library *lib = pat_alloc(b, sizeof(*lib));
    if (!lib)
        return false;
    b->lib = lib;
    lib->bytes = sizeof(*lib);
    if (!node)
        return true;
    uint64_t version;
    if (!yaml_as_u64(yaml_map_get(node, "version"), &version) || version != 1)
        return pat_error(b, node, "expected version: 1");
    for (unsigned kind = 0; kind < KINDS; kind++) {
        yaml_node *map = yaml_map_get(node, KINDS_NAMES[kind]);
        if (!map)
            continue;
        if (map->kind != YAML_MAP || map->u.map.count > PAT_MAX_STEPS)
            return pat_error(b, map, "%s must be a map of up to %u definitions",
                             KINDS_NAMES[kind], (unsigned)PAT_MAX_STEPS);
        lib->items[kind] = pat_alloc(b, map->u.map.count * sizeof(definition));
        if (!lib->items[kind])
            return false;
        for (yaml_pair *e = map->u.map.first; e; e = e->next) {
            e->used = true;
            if (e->value->kind != YAML_MAP || !*e->key || strlen(e->key) > 96 ||
                strncmp(e->key, "builtin.", 8) == 0)
                return pat_error(b, e->value, "invalid or reserved %s definition '%s'",
                                 KINDS_NAMES[kind], e->key);
            definition *d = &lib->items[kind][lib->count[kind]++];
            d->name = e->key;
            d->node = e->value;
        }
    }
    // Validate even unused definitions at load time. Forward references are fine.
    for (unsigned kind = 0; kind < KINDS; kind++)
        for (uint32_t i = 0; i < lib->count[kind]; i++)
            if (!compile_definition(b, kind, &lib->items[kind][i]))
                return false;
    return pat_done(b, node);
}

int pat_index(const pattern *p, const char *name)
{
    if (p && name)
        for (unsigned i = 0; i < p->count; i++)
            if (!strcmp(p->slots[i].name, name))
                return (int)i;
    return -1;
}

static const pat_value *map_item(const log_field *fields, uint32_t count,
                                  const char *key, size_t n, pat_value *tmp)
{
    for (uint32_t i = 0; i < count; i++) {
        const log_field *f = &fields[i];
        if (f->key_len == n && !memcmp(f->key, key, n)) {
            *tmp = (pat_value){ .s = f->val, .len = f->val_len };
            return tmp;
        }
    }
    return nullptr;
}

const pat_value *pat_lookup(const pat_match *m, const char *name, pat_value *tmp)
{
    if (!m || !m->pat)
        return nullptr;
    size_t n = strcspn(name, ".");
    for (unsigned i = 0; i < m->pat->count; i++) {
        const pat_slot *slot = &m->pat->slots[i];
        if (strlen(slot->name) != n || memcmp(name, slot->name, n) != 0)
            continue;
        const pat_value *v = &m->values[i];
        if (name[n])
            return map_item(v->fields, v->count, name + n + 1, strlen(name + n + 1), tmp);
        return v->s || v->fields ? v : nullptr;
    }
    return nullptr;
}

bool pat_run(const pattern *p, const pat_context *ctx, pat_match *out)
{
    if (!p)
        return false;
    // The handoff lasts for a single synchronous emission. A requirement
    // depending on group state can change between joining and formatting.
    if (pat_reusable(p, ctx)) {
        if (ctx->cached != out) {
            out->pat = p;
            out->raw = ctx->raw;
            out->len = ctx->len;
            memcpy(out->values, ctx->cached->values, p->count * sizeof(pat_value));
        }
        return true;
    }
    out->pat = p;
    arena_mark mark = arena_save(ctx->scratch);
    if (!scan_match(p, ctx, out) || (p->require && !pat_test(p->require, ctx, out))) {
        arena_rewind(ctx->scratch, mark);
        out->pat = nullptr;
        return false;
    }
    out->raw = ctx->raw;
    out->len = ctx->len;
    return true;
}
