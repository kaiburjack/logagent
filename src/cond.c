/* cond.c -- a rule's condition for the records of one file: see cond.h. */
#include "cond.h"

#include <string.h>

/* ---------------------------------------------------------------- values -- */

/* Short integers (statuses, counts, durations) skip the C library; the rest
 * go to the expression language's parser. */
bool cond_number(const char *s, size_t len, double *out)
{
    static constexpr size_t EXACT_DIGITS = 15; /* 10^15 < 2^53 */

    if (len == 0)
        return false;
    size_t i = s[0] == '-' || s[0] == '+' ? 1 : 0;
    if (len > i && len - i <= EXACT_DIGITS) {
        uint64_t v = 0;
        size_t   k = i;
        for (; k < len && s[k] >= '0' && s[k] <= '9'; k++)
            v = v * 10 + (uint64_t)(s[k] - '0');
        if (k == len) {
            *out = s[0] == '-' ? -(double)v : (double)v;
            return true;
        }
    }
    return expr_value_number(s, len, out);
}

bool cond_order_of_bytes(const cond_order *o, const char *val, size_t len)
{
    size_t n   = len < o->lit_len ? len : o->lit_len;
    int    cmp = n ? memcmp(val, o->lit, n) : 0;
    if (cmp == 0 && len != o->lit_len)
        cmp = len < o->lit_len ? -1 : 1;
    switch (o->op) {
    case COND_LT: return cmp < 0;
    case COND_LE: return cmp <= 0;
    case COND_GT: return cmp > 0;
    default:      return cmp >= 0;
    }
}

bool cond_order_holds(const cond_order *o, const char *val, size_t len)
{
    double v;
    if (o->num_ok && cond_number(val, len, &v))
        return cond_order_of_number(o, v);
    return cond_order_of_bytes(o, val, len);
}

/* ----------------------------------------------------------- match block -- */

bool cond_match_make(cond_match *cm, arena *a, const match_rule *m)
{
    memset(cm, 0, sizeof(*cm));

    if (m->has_stream || m->min_severity != LOG_SEV_UNKNOWN) {
        uint16_t bits = 0;
        for (unsigned st = 0; st < 2; st++) {
            log_stream stream = st ? LOG_STREAM_STDERR : LOG_STREAM_STDOUT;
            if (m->has_stream && m->stream != stream)
                continue;
            for (unsigned sev = 0; sev <= LOG_SEV_FATAL; sev++)
                if (m->min_severity == LOG_SEV_UNKNOWN || sev >= m->min_severity)
                    bits |= (uint16_t)(1u << cond_bit(stream, (log_severity)sev));
        }
        cm->bits     = (cond_leaf){ .on = COND_ON_BITS, .bits = bits };
        cm->has_bits = true;
    }

    if (m->field.key) {
        size_t key_len = strlen(m->field.key);
        cm->field      = (cond_leaf){
            .on       = COND_ON_FIELD,
            .is       = COND_IS_PRESENT,
            .key      = m->field.key,
            .key_len  = (uint16_t)key_len,
            .unfit    = key_len > UINT16_MAX,
            .inverted = m->field.negated,
            .absent   = m->field.negated,
        };
        if (m->field.value) {
            glob_plan *plan = arena_alloc(a, sizeof(*plan));
            if (!plan || !glob_plan_make(plan, a, m->field.value))
                return false;
            /* A pattern every value matches only tests whether there is one. */
            if (plan->kind != GLOB_PLAN_ALL) {
                cm->field.is     = COND_IS_GLOB;
                cm->field.u.glob = plan;
            }
        }
        cm->has_field = true;
    }

    if (m->message) {
        glob_plan *plan = arena_alloc(a, sizeof(*plan));
        if (!plan || !glob_plan_make(plan, a, m->message))
            return false;
        if (plan->kind != GLOB_PLAN_ALL) {
            cm->message     = (cond_leaf){ .on = COND_ON_MSG, .is = COND_IS_GLOB, .u.glob = plan };
            cm->has_message = true;
        }
    }
    return true;
}

/* ----------------------------------------------------------------- build -- */

enum : uint8_t { N_LEAF, N_BITS, N_BOTH, N_EITHER };

static constexpr uint16_t BITS_ALL = 0xFFFF;

static bool is_node(cond_ref r)
{
    return r != COND_TRUE && r != COND_FALSE;
}

static cond_ref node_new(cond_build *b, uint8_t kind)
{
    if (b->count == COND_MAX_NODES) {
        b->full = true;
        return COND_FALSE;
    }
    b->nodes[b->count] = (cond_node){ .kind = kind };
    return b->count++;
}

/* Records whose cond_bit is in `bits`: all, none, or a test. */
static cond_ref bits_node(cond_build *b, uint16_t bits)
{
    if (bits == BITS_ALL)
        return COND_TRUE;
    if (bits == 0)
        return COND_FALSE;
    cond_ref n = node_new(b, N_BITS);
    if (is_node(n))
        b->nodes[n].bits = bits;
    return n;
}

cond_ref cond_test(cond_build *b, const cond_leaf *leaf, bool negated)
{
    if (leaf->on == COND_ON_BITS)
        return bits_node(b, negated ? (uint16_t)~leaf->bits : leaf->bits);
    if (leaf->unfit) {
        b->full = true;
        return COND_FALSE;
    }
    /* Every record has a message. */
    if (leaf->on == COND_ON_MSG && leaf->is == COND_IS_PRESENT)
        return leaf->inverted == negated ? COND_TRUE : COND_FALSE;

    cond_ref n = node_new(b, N_LEAF);
    if (!is_node(n))
        return n;
    b->nodes[n].negated = negated;
    b->nodes[n].u.leaf  = leaf;
    /* Relative cost, for run order: a key lookup, a few value bytes, or the
     * whole line. */
    b->nodes[n].cost = leaf->on == COND_ON_MSG ? 8 : leaf->is == COND_IS_PRESENT ? 1 : 2;
    return n;
}

static cond_ref pair(cond_build *b, uint8_t kind, cond_ref l, cond_ref r)
{
    const cond_node *ln = &b->nodes[l], *rn = &b->nodes[r];
    if (ln->kind == N_BITS && rn->kind == N_BITS)
        return bits_node(b, kind == N_BOTH ? ln->bits & rn->bits : ln->bits | rn->bits);

    unsigned cost = (unsigned)ln->cost + rn->cost;
    cond_ref n    = node_new(b, kind);
    if (!is_node(n))
        return n;
    b->nodes[n].cost   = (uint8_t)(cost > UINT8_MAX ? UINT8_MAX : cost);
    b->nodes[n].u.of.l = l;
    b->nodes[n].u.of.r = r;
    return n;
}

cond_ref cond_both(cond_build *b, cond_ref l, cond_ref r)
{
    if (l == COND_FALSE || r == COND_FALSE)
        return COND_FALSE;
    if (l == COND_TRUE)
        return r;
    if (r == COND_TRUE)
        return l;
    return pair(b, N_BOTH, l, r);
}

cond_ref cond_either(cond_build *b, cond_ref l, cond_ref r)
{
    if (l == COND_TRUE || r == COND_TRUE)
        return COND_TRUE;
    if (l == COND_FALSE)
        return r;
    if (r == COND_FALSE)
        return l;
    return pair(b, N_EITHER, l, r);
}

cond_ref cond_rule(cond_build *b, const match_rule *m, const cond_match *cm,
                   const pod_identity *id, const pod_meta *meta)
{
    if (match_rule_check_pod(m, id, meta) != MATCH_YES)
        return COND_FALSE;

    cond_ref c = COND_TRUE;
    if (cm->has_bits)
        c = cond_both(b, c, cond_test(b, &cm->bits, false));
    if (cm->has_field)
        c = cond_both(b, c, cond_test(b, &cm->field, false));
    if (cm->has_message)
        c = cond_both(b, c, cond_test(b, &cm->message, false));
    if (c != COND_FALSE && m->where)
        c = cond_both(b, c, expr_residual(m->where, true, id, meta, b));
    return c;
}

/* ------------------------------------------------------------------ emit -- */

/* Steps are written last first, so every target already exists or is one of
 * the two exits. Until reversed, a step is named by its write index. */
typedef struct {
    cond_build *b;
    cond_insn  *out;
    uint16_t    n;
} emitter;

static uint16_t gen(emitter *g, cond_ref r, uint16_t yes, uint16_t no);

/* Pushes the members of the `kind` list rooted at `r` onto the work stack;
 * nested lists of the same kind flatten into one. */
static void members(cond_build *b, cond_ref r, uint8_t kind)
{
    const cond_node *n = &b->nodes[r];
    if (n->kind == kind) {
        members(b, n->u.of.l, kind);
        members(b, n->u.of.r, kind);
        return;
    }
    b->work[b->work_top++] = r;
}

static uint16_t gen_bits(emitter *g, uint16_t bits, uint16_t yes, uint16_t no)
{
    g->out[g->n] = (cond_insn){ .op = COND_BITS, .n = bits, .yes = yes, .no = no };
    return g->n++;
}

static uint16_t gen_leaf(emitter *g, const cond_node *n, uint16_t yes, uint16_t no)
{
    const cond_leaf *l = n->u.leaf;
    cond_insn        i = {
        .flags = (uint8_t)((l->inverted ? COND_F_INVERTED : 0) | (l->absent ? COND_F_ABSENT : 0)),
        .yes   = n->negated ? no : yes,
        .no    = n->negated ? yes : no,
        .n     = l->key_len,
        .key   = l->key,
    };
    if (l->on == COND_ON_MSG) {
        i.op  = l->is == COND_IS_GLOB ? COND_MSG_GLOB : COND_MSG_ORDER;
        i.arg = l->is == COND_IS_GLOB ? (const void *)l->u.glob : (const void *)l->u.order;
    } else if (l->is == COND_IS_PRESENT) {
        i.op = COND_FIELD_HAS;
    } else if (l->is == COND_IS_GLOB) {
        i.op  = COND_FIELD_GLOB;
        i.arg = l->u.glob;
    } else {
        i.op  = COND_FIELD_ORDER;
        i.arg = l->u.order;
    }
    g->out[g->n] = i;
    return g->n++;
}

/* A list: all members of a both must hold, any of an either. The stream and
 * severity tests merge into one that runs first; the rest run cheapest
 * first, which is safe since tests have no side effects. */
static uint16_t gen_list(emitter *g, cond_ref r, uint16_t yes, uint16_t no)
{
    cond_build *b     = g->b;
    uint8_t     kind  = b->nodes[r].kind;
    bool        both  = kind == N_BOTH;
    uint16_t    mark  = b->work_top;
    uint16_t    start = g->n;
    /* The exit that ends the list at once. */
    uint16_t    out   = both ? no : yes;

    members(b, r, kind);

    uint16_t bits     = both ? BITS_ALL : 0;
    bool     has_bits = false;
    uint16_t count    = 0;
    for (uint16_t k = mark; k < b->work_top; k++) {
        const cond_node *n = &b->nodes[b->work[k]];
        if (n->kind == N_BITS) {
            bits     = both ? bits & n->bits : bits | n->bits;
            has_bits = true;
        } else {
            b->work[mark + count++] = b->work[k];
        }
    }
    b->work_top = mark + count;
    if (has_bits && bits == (both ? 0 : BITS_ALL)) {
        b->work_top = mark;
        return out;
    }
    if (bits == (both ? BITS_ALL : 0))
        has_bits = false;

    cond_ref *m = &b->work[mark];
    for (uint16_t k = 1; k < count; k++) {
        cond_ref t = m[k];
        uint16_t j = k;
        for (; j > 0 && b->nodes[m[j - 1]].cost > b->nodes[t].cost; j--)
            m[j] = m[j - 1];
        m[j] = t;
    }

    uint16_t next = both ? yes : no;
    for (uint16_t k = count; k-- > 0;) {
        next = both ? gen(g, m[k], next, no) : gen(g, m[k], yes, next);
        if (next == out) {
            /* A member decided the list: drop what was written for it. */
            g->n        = start;
            b->work_top = mark;
            return out;
        }
    }
    if (has_bits)
        next = both ? gen_bits(g, bits, next, no) : gen_bits(g, bits, yes, next);
    b->work_top = mark;
    return next;
}

static uint16_t gen(emitter *g, cond_ref r, uint16_t yes, uint16_t no)
{
    const cond_node *n = &g->b->nodes[r];
    switch (n->kind) {
    case N_LEAF: return gen_leaf(g, n, yes, no);
    case N_BITS: return gen_bits(g, n->bits, yes, no);
    default:     return gen_list(g, r, yes, no);
    }
}

cond_ref cond_emit(cond_build *b, cond_ref root, cond_insn *out, uint16_t *len)
{
    emitter  g     = { .b = b, .out = out + *len };
    uint16_t entry = gen(&g, root, COND_GOES_ON, COND_GOES_PAST);
    if (entry == COND_GOES_ON)
        return COND_TRUE;
    if (entry == COND_GOES_PAST)
        return COND_FALSE;

    /* Reverse into run order and turn targets into program positions. */
    uint16_t base = *len, n = g.n;
    for (uint16_t i = 0, j = (uint16_t)(n - 1); i < j; i++, j--) {
        cond_insn t = g.out[i];
        g.out[i]    = g.out[j];
        g.out[j]    = t;
    }
    for (uint16_t i = 0; i < n; i++) {
        cond_insn *t = &g.out[i];
        if (t->yes == COND_GOES_ON)
            t->yes = (uint16_t)(base + n);
        else if (t->yes != COND_GOES_PAST)
            t->yes = (uint16_t)(base + (n - 1 - t->yes));
        if (t->no == COND_GOES_ON)
            t->no = (uint16_t)(base + n);
        else if (t->no != COND_GOES_PAST)
            t->no = (uint16_t)(base + (n - 1 - t->no));
    }
    *len = (uint16_t)(base + n);
    return root;
}

void cond_resolve(cond_insn *out, uint16_t from, uint16_t to, uint16_t past)
{
    for (uint16_t i = from; i < to; i++) {
        if (out[i].op >= COND_ACTS)
            continue;
        if (out[i].yes == COND_GOES_PAST)
            out[i].yes = past;
        if (out[i].no == COND_GOES_PAST)
            out[i].no = past;
    }
}

void cond_settle(cond_insn *s, uint16_t key)
{
    const uint16_t holds = s->yes, fails = s->no;
    const bool     inverted = s->flags & COND_F_INVERTED, absent = s->flags & COND_F_ABSENT;
    const void    *arg = s->arg;

    if (s->op == COND_BITS)
        return;
    s->flags = 0;
    s->len   = 0;
    s->more  = 0;
    s->gone  = absent ? holds : fails;
    s->yes   = inverted ? fails : holds;
    s->no    = inverted ? holds : fails;
    if (s->op == COND_FIELD_HAS) {
        /* Two exits only: present or missing. */
        s->no   = s->gone;
        s->gone = 0;
    }
    bool field = cond_asks_fields(s->op);
    s->n       = field ? key : 0;
    if (s->op == COND_FIELD_GLOB || s->op == COND_MSG_GLOB) {
        const glob_plan *g = arg;
        if (g->kind == GLOB_PLAN_EXACT || g->kind == GLOB_PLAN_BEGINS) {
            s->op  = g->kind == GLOB_PLAN_EXACT ? (field ? COND_FIELD_IS : COND_MSG_IS)
                                                : (field ? COND_FIELD_BEGINS : COND_MSG_BEGINS);
            s->arg = g->head;
            s->len = g->head_len;
        }
    }
}

bool cond_same_test(const cond_insn *a, const cond_insn *b)
{
    if (a->op != b->op || a->n != b->n)
        return false;
    switch (a->op) {
    case COND_FIELD_HAS:
        return true;
    case COND_FIELD_IS:
    case COND_FIELD_BEGINS:
    case COND_MSG_IS:
    case COND_MSG_BEGINS:
        return a->len == b->len && mem_eq(a->arg, b->arg, a->len);
    case COND_FIELD_GLOB:
    case COND_MSG_GLOB: {
        const glob_plan *x = a->arg, *y = b->arg;
        return x == y || strcmp(x->pattern, y->pattern) == 0;
    }
    case COND_FIELD_ORDER:
    case COND_MSG_ORDER: {
        const cond_order *x = a->arg, *y = b->arg;
        return x->op == y->op && x->lit_len == y->lit_len && mem_eq(x->lit, y->lit, x->lit_len);
    }
    default:
        return false;
    }
}

bool cond_holds_of(const cond_insn *s, const char *val, size_t len)
{
    switch (s->op) {
    case COND_FIELD_IS:
    case COND_MSG_IS:
        return len == s->len && mem_eq(val, s->arg, len);
    case COND_FIELD_BEGINS:
    case COND_MSG_BEGINS:
        return len >= s->len && mem_eq(val, s->arg, s->len);
    case COND_FIELD_GLOB:
    case COND_MSG_GLOB:
        return glob_plan_match(s->arg, val, len);
    default:
        return cond_order_holds(s->arg, val, len);
    }
}

/* -1, 0 or 1, comparing bytes as cond_order_holds does. */
static int bytes_cmp(const char *a, size_t a_len, const char *b, size_t b_len)
{
    size_t n   = a_len < b_len ? a_len : b_len;
    int    cmp = n ? memcmp(a, b, n) : 0;
    if (cmp == 0 && a_len != b_len)
        cmp = a_len < b_len ? -1 : 1;
    return cmp < 0 ? -1 : cmp > 0;
}

static bool order_below(uint8_t op)
{
    return op == COND_LT || op == COND_LE;
}

static bool order_closed(uint8_t op)
{
    return op == COND_LE || op == COND_GE;
}

/* Two orderings whose bounds compare as `cmp`: 1 when b holds of every value
 * a holds of, -1 when of none, 0 when of some. */
static int order_rel(uint8_t a, uint8_t b, int cmp)
{
    /* > 0: a's bound lies past b's on the side a's values are on. */
    int in = order_below(a) ? -cmp : cmp;
    if (order_below(a) == order_below(b))
        return in > 0 || (in == 0 && !(order_closed(a) && !order_closed(b))) ? 1 : 0;
    return in > 0 || (in == 0 && !(order_closed(a) && order_closed(b))) ? -1 : 0;
}

/* A value compares numerically when it is a number and bytewise when not,
 * and a field can hold either, so an implication must hold in both orders.
 * "1000" and "500" order differently by bytes and by number: nothing
 * follows. */
static int order_follows(const cond_order *a, bool held, const cond_order *b)
{
    static const uint8_t NOT[] = {
        [COND_LT] = COND_GE, [COND_LE] = COND_GT, [COND_GT] = COND_LE, [COND_GE] = COND_LT
    };
    if (a->num_ok != b->num_ok)
        return 0;
    uint8_t op    = held ? a->op : NOT[a->op];
    int     bytes = order_rel(op, b->op, bytes_cmp(a->lit, a->lit_len, b->lit, b->lit_len));
    if (!a->num_ok)
        return bytes;
    int number = order_rel(op, b->op, a->num < b->num ? -1 : a->num > b->num);
    return number == bytes ? number : 0;
}

/* What every value a pattern matches has: a prefix, a suffix and at least
 * `least` bytes. `whole` when every value with these is matched. */
typedef struct {
    const char *head, *tail;
    size_t      head_len, tail_len, least;
    bool        known, whole;
} cond_shape;

static cond_shape shape_of(const cond_insn *s)
{
    if (s->op == COND_FIELD_BEGINS || s->op == COND_MSG_BEGINS)
        return (cond_shape){ .head = s->arg, .tail = "", .head_len = s->len, .least = s->len,
                             .known = true, .whole = true };
    const glob_plan *g = s->arg;
    if (g->kind != GLOB_PLAN_PIECES && g->kind != GLOB_PLAN_BEGINS && g->kind != GLOB_PLAN_ALL)
        return (cond_shape){ 0 };
    return (cond_shape){ .head = g->head, .tail = g->tail, .head_len = g->head_len,
                         .tail_len = g->tail_len, .least = g->min_len, .known = true,
                         .whole = g->mid_count == 0 };
}

/* No value has both shapes. */
static bool shapes_apart(const cond_shape *x, const cond_shape *y)
{
    size_t h = x->head_len < y->head_len ? x->head_len : y->head_len;
    size_t t = x->tail_len < y->tail_len ? x->tail_len : y->tail_len;
    return !mem_eq(x->head, y->head, h) ||
           !mem_eq(x->tail + x->tail_len - t, y->tail + y->tail_len - t, t);
}

/* Every value of shape x is one y matches. */
static bool shape_within(const cond_shape *x, const cond_shape *y)
{
    return y->whole && y->head_len <= x->head_len && y->tail_len <= x->tail_len &&
           x->least >= y->head_len + y->tail_len && mem_eq(x->head, y->head, y->head_len) &&
           mem_eq(x->tail + x->tail_len - y->tail_len, y->tail, y->tail_len);
}

int cond_follows(const cond_insn *a, bool held, const cond_insn *b)
{
    static const uint8_t EXACT = 1, ORDER = 2, PATTERN = 3;
    static const uint8_t KIND[COND_ACTS] = {
        [COND_MSG_IS] = EXACT,       [COND_FIELD_IS] = EXACT,
        [COND_MSG_ORDER] = ORDER,    [COND_FIELD_ORDER] = ORDER,
        [COND_MSG_BEGINS] = PATTERN, [COND_FIELD_BEGINS] = PATTERN,
        [COND_MSG_GLOB] = PATTERN,   [COND_FIELD_GLOB] = PATTERN,
    };
    if (a->op >= COND_ACTS || b->op >= COND_ACTS || !KIND[a->op] || !KIND[b->op] ||
        cond_asks_fields(a->op) != cond_asks_fields(b->op))
        return 0;
    if (cond_same_test(a, b))
        return held ? 1 : -1;

    /* An exact test pins the value when it held, or rules one value out. */
    if (KIND[a->op] == EXACT)
        return !held ? 0 : cond_holds_of(b, a->arg, a->len) ? 1 : -1;
    if (KIND[b->op] == EXACT)
        return cond_holds_of(a, b->arg, b->len) != held ? -1 : 0;

    if (KIND[a->op] != KIND[b->op])
        return 0;
    if (KIND[a->op] == ORDER)
        return order_follows(a->arg, held, b->arg);

    cond_shape x = shape_of(a), y = shape_of(b);
    if (!x.known || !y.known)
        return 0;
    if (!held)
        return shape_within(&y, &x) ? -1 : 0;
    return shapes_apart(&x, &y) ? -1 : shape_within(&x, &y) ? 1 : 0;
}

/* ------------------------------------------------------------------ keys -- */

uint16_t cond_key(cond_keys *ck, const char *key, size_t key_len, bool *unfit)
{
    if (key_len == 0 || key_len > COND_KEY_BYTES_MAX) {
        *unfit = true;
        return COND_NO_KEY;
    }
    /* While building, `yes` links to the previous key of the same length. */
    for (uint16_t k = ck->first[key_len]; k != COND_NO_KEY; k = ck->keys[k].yes)
        if (mem_eq(ck->keys[k].key, key, key_len))
            return k;
    if (ck->count == ck->room || ck->count == COND_KEYS_MAX) {
        *unfit = ck->count == COND_KEYS_MAX;
        return COND_NO_KEY;
    }
    uint16_t k  = ck->count++;
    ck->keys[k] = (cond_insn){
        .op = COND_ACTS, .n = (uint16_t)key_len, .key = key, .yes = ck->first[key_len],
        .no = COND_NO_KEY,
        /* The head, for cond_key_head. */
        .arg = (const void *)(uintptr_t)(key_len ? cond_head(key, (uint32_t)key_len) : 0),
    };
    ck->first[key_len] = k;
    if (key_len > ck->longest)
        ck->longest = (uint16_t)key_len;
    return k;
}

static uint32_t keys_of_length(const cond_keys *ck, unsigned len)
{
    uint32_t n = 0;
    for (uint16_t k = ck->first[len]; k != COND_NO_KEY; k = ck->keys[k].yes)
        n++;
    return n;
}

/* A class in words, and the words of all classes, length 0 to the longest. */
static constexpr uint32_t CLASS_WORDS = sizeof(cond_class) / sizeof(uint16_t);

static uint32_t length_words(const cond_keys *ck)
{
    return CLASS_WORDS * ((uint32_t)ck->longest + 1);
}

/* Above CLASS_TRIED_MAX keys of one length the search for picking bytes is
 * too long and a hash picks the slot. CLASS_SIZES table sizes are tried,
 * each double the last. */
static constexpr uint32_t CLASS_TRIED_MAX = 256;
static constexpr unsigned CLASS_SIZES     = 3;

/* At least twice as many slots as keys, so a field that is none of them
 * mostly lands in an empty slot. */
static uint32_t class_slots(uint32_t keys)
{
    uint32_t n = COND_CLASS_STEP;
    while (n < 2 * keys)
        n *= 2;
    return n;
}

/* A class's `at` is 16 bits in COND_CLASS_STEP units; even with every length
 * at its largest size tried (under 32 slots a key) the slots fit. */
static_assert(COND_CLASS_STEP + 32 * COND_KEYS_MAX <= COND_CLASS_STEP * COND_NO_KEY);

/* The most slots the lengths can take, plus the first, empty ones. */
static uint32_t slots_most(const cond_keys *ck)
{
    uint32_t slots = COND_CLASS_STEP;
    for (unsigned len = 1; len <= ck->longest; len++) {
        uint32_t n = keys_of_length(ck, len);
        if (n > 1)
            slots += class_slots(n) << (n <= CLASS_TRIED_MAX ? CLASS_SIZES - 1 : 0);
    }
    return slots;
}

uint32_t cond_keys_words(const cond_keys *ck)
{
    return length_words(ck) + slots_most(ck);
}

uint64_t cond_keys_lengths(const cond_keys *ck)
{
    uint64_t lengths = 0;
    for (unsigned len = 1; len <= ck->longest; len++)
        if (ck->first[len] != COND_NO_KEY)
            lengths |= (uint64_t)1 << (len & 63);
    return lengths;
}

/* Places the keys of one length in empty `slots` by the byte at `p` plus `m`
 * times the byte at `q`. False, with the slots emptied again, on a clash. */
static bool placed(const cond_keys *ck, unsigned len, uint16_t *slots, uint32_t mask, unsigned p,
                   unsigned q, unsigned m)
{
    for (uint16_t k = ck->first[len]; k != COND_NO_KEY; k = ck->keys[k].yes) {
        const unsigned char *u    = (const unsigned char *)ck->keys[k].key;
        uint16_t            *slot = &slots[(u[p] + u[q] * m) & mask];
        if (*slot == COND_NO_KEY) {
            *slot = k;
            continue;
        }
        for (uint16_t d = ck->first[len]; d != k; d = ck->keys[d].yes) {
            const unsigned char *v          = (const unsigned char *)ck->keys[d].key;
            slots[(v[p] + v[q] * m) & mask] = COND_NO_KEY;
        }
        return false;
    }
    return true;
}

/* The key bytes tried: the first eight and the last eight. */
static unsigned tried(unsigned len, uint8_t *at)
{
    unsigned n = len < 16 ? len : 16;
    for (unsigned i = 0; i < n; i++)
        at[i] = (uint8_t)(i < 8 ? i : len - n + i);
    return n;
}

/* Gives each key of one length its own slot, by one byte if possible, else
 * two, in the smallest size tried that works. The slot count, or 0. */
static uint32_t place(const cond_keys *ck, unsigned len, uint32_t n, uint16_t *slots,
                      cond_class *c)
{
    uint8_t  at[16];
    unsigned bytes = tried(len, at);
    uint32_t size  = class_slots(n);
    for (unsigned grown = 0; grown < CLASS_SIZES; grown++, size *= 2) {
        for (uint32_t i = 0; i < size; i++)
            slots[i] = COND_NO_KEY;
        for (unsigned i = 0; i < bytes; i++)
            if (placed(ck, len, slots, size - 1, at[i], at[i], 0)) {
                c->p    = at[i];
                c->kind = COND_CLASS_BYTE;
                return size;
            }
        for (unsigned i = 0; i < bytes; i++)
            for (unsigned j = 0; j < bytes; j++)
                if (i != j && placed(ck, len, slots, size - 1, at[i], at[j], COND_CLASS_TIMES)) {
                    c->p    = at[i];
                    c->q    = at[j];
                    c->kind = COND_CLASS_BYTES;
                    return size;
                }
    }
    return 0;
}

uint32_t cond_keys_table(const cond_keys *ck, uint16_t *words)
{
    uint16_t *slots = words + length_words(ck);
    uint32_t  used  = COND_CLASS_STEP; /* the first slots stay empty */

    memset(words, 0, length_words(ck) * sizeof(*words));
    for (uint32_t i = 0; i < used; i++)
        slots[i] = COND_NO_KEY;
    for (unsigned len = 1; len <= ck->longest; len++) {
        uint32_t n = keys_of_length(ck, len);
        if (!n)
            continue;
        if (n == 1) {
            uint16_t    k    = ck->first[len];
            const char *key  = ck->keys[k].key;
            cond_class  c    = { .head = cond_head(key, len), .at = k, .kind = COND_CLASS_ONE };
            if (len > COND_HEAD_BYTES)
                c.tail = cond_tail(key, len);
            memcpy(&words[CLASS_WORDS * len], &c, sizeof(c));
            continue;
        }
        uint16_t  *own  = &slots[used];
        cond_class c    = { .at = (uint16_t)(used / COND_CLASS_STEP) };
        uint32_t   size = n <= CLASS_TRIED_MAX ? place(ck, len, n, own, &c) : 0;
        if (!size) {
            size   = class_slots(n);
            c.kind = COND_CLASS_HASHED;
            for (uint32_t i = 0; i < size; i++)
                own[i] = COND_NO_KEY;
            for (uint16_t k = ck->first[len]; k != COND_NO_KEY; k = ck->keys[k].yes) {
                uint32_t h = cond_hash(ck->keys[k].key, len);
                while (own[h & (size - 1)] != COND_NO_KEY)
                    h++;
                own[h & (size - 1)] = k;
            }
        }
        c.mask = (uint16_t)(size - 1);
        memcpy(&words[CLASS_WORDS * len], &c, sizeof(c));
        used += size;
    }
    return length_words(ck) + used;
}

[[gnu::noinline]] bool cond_key_rest(const char *have, const char *key, uint32_t len)
{
    return mem_eq(have + COND_HEAD_BYTES, key + COND_HEAD_BYTES, len - COND_HEAD_BYTES);
}

[[gnu::noinline]] unsigned cond_key_hashed(const cond_insn *keys, const uint8_t *slots,
                                           unsigned mask, const char *key, uint32_t len)
{
    for (uint32_t h = cond_hash(key, len);; h++) {
        unsigned k = cond_word(slots, h & mask);
        if (k == COND_NO_KEY)
            return COND_NO_KEY;
        if (mem_eq(keys[k].key, key, len))
            return k;
    }
}

/* ----------------------------------------------------------------- among -- */

uint32_t cond_among_slots(uint32_t values)
{
    uint32_t n = 8;
    while (n < 2 * values)
        n *= 2;
    return n;
}

void cond_among_fill(const cond_insn *prog, const uint16_t *tests, uint32_t count,
                     uint16_t *slots, uint32_t slot_count)
{
    for (uint32_t i = 0; i < slot_count; i++)
        slots[i] = 0;
    for (uint32_t i = 0; i < count; i++) {
        const cond_insn *m = &prog[tests[i]];
        unsigned         h = m->len ? cond_hash(m->arg, m->len) : 0;
        while (slots[h & (slot_count - 1)])
            h++;
        slots[h & (slot_count - 1)] = tests[i];
    }
}
