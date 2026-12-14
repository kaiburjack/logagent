/* cond.c -- a rule's condition as the records of one file meet it: see
 * cond.h. */
#include "cond.h"

#include <string.h>

/* ---------------------------------------------------------------- values -- */

/* Most numbers in a log line are a status, a count, a duration: a few
 * digits, which are their own value without a call into the C library. The
 * rest are read the way the expression language reads them. */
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

bool cond_order_holds(const cond_order *o, const char *val, size_t len)
{
    int    cmp;
    double v;
    if (o->num_ok && cond_number(val, len, &v)) {
        cmp = v < o->num ? -1 : v > o->num ? 1 : 0;
    } else {
        size_t n = len < o->lit_len ? len : o->lit_len;
        cmp      = n ? memcmp(val, o->lit, n) : 0;
        if (cmp == 0 && len != o->lit_len)
            cmp = len < o->lit_len ? -1 : 1;
    }
    switch (o->op) {
    case COND_LT: return cmp < 0;
    case COND_LE: return cmp <= 0;
    case COND_GT: return cmp > 0;
    default:      return cmp >= 0;
    }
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
            if (!glob_plan_make(&cm->field_glob, a, m->field.value))
                return false;
            /* A pattern every value matches asks only whether there is one. */
            if (cm->field_glob.kind != GLOB_PLAN_ALL) {
                cm->field.is     = COND_IS_GLOB;
                cm->field.u.glob = &cm->field_glob;
            }
        }
        cm->has_field = true;
    }

    if (m->message) {
        if (!glob_plan_make(&cm->message_glob, a, m->message))
            return false;
        if (cm->message_glob.kind != GLOB_PLAN_ALL) {
            cm->message = (cond_leaf){ .on     = COND_ON_MSG,
                                       .is     = COND_IS_GLOB,
                                       .u.glob = &cm->message_glob };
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

/* The records whose stream and severity are among `bits`: all of them,
 * none, or a test. */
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
    /* Every record has a message, so asking whether it has one asks
     * nothing. */
    if (leaf->on == COND_ON_MSG && leaf->is == COND_IS_PRESENT)
        return leaf->inverted == negated ? COND_TRUE : COND_FALSE;

    cond_ref n = node_new(b, N_LEAF);
    if (!is_node(n))
        return n;
    b->nodes[n].negated = negated;
    b->nodes[n].u.leaf  = leaf;
    /* What a test costs beside the others, for the order they run in: a
     * key is looked for among a record's fields, a value is a few bytes,
     * and the message is the line. */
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

/* The steps are written last one first: where a test goes is then always a
 * step that is already there, or one of the two ways out. While they are
 * being written a step is named by how many were written before it. */
typedef struct {
    cond_build *b;
    cond_insn  *out;
    uint16_t    n;
} emitter;

static uint16_t gen(emitter *g, cond_ref r, uint16_t yes, uint16_t no);

/* The members of the list of `kind` that `r` is the top of, onto the work
 * stack: a both of boths is one list. */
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

/* A list: every member of a both has to hold, any member of an either. The
 * tests of stream and severity among them are one test, and it runs first;
 * the others run cheapest first, which no answer depends on -- a test reads
 * the record and changes nothing. */
static uint16_t gen_list(emitter *g, cond_ref r, uint16_t yes, uint16_t no)
{
    cond_build *b     = g->b;
    uint8_t     kind  = b->nodes[r].kind;
    bool        both  = kind == N_BOTH;
    uint16_t    mark  = b->work_top;
    uint16_t    start = g->n;
    /* What ends the list at once, and what goes on to its next member. */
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
            /* A member decided the list: nothing written for it stands. */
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

    /* Turned round into the order they run in -- the test written last is
     * the first -- with each given its place in the program. */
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
        /* Two ways out: there is one, and there is none. */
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

/* How the bytes at a compare with those at b, as cond_order_holds has it. */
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

/* Two orderings in one order of values, the first against a bound that
 * compares as `cmp` with the second's: 1 when the second holds of every
 * value the first holds of, -1 when of none of them, 0 when of some. */
static int order_rel(uint8_t a, uint8_t b, int cmp)
{
    /* How far a's bound is on the side of b's that a's values are on. */
    int in = order_below(a) ? -cmp : cmp;
    if (order_below(a) == order_below(b))
        return in > 0 || (in == 0 && !(order_closed(a) && !order_closed(b))) ? 1 : 0;
    return in > 0 || (in == 0 && !(order_closed(a) && order_closed(b))) ? -1 : 0;
}

/* A value is ordered by number against a number where it is one, and by
 * byte where it is not: what one ordering says of another has to be so in
 * both orders, since a field can hold either. Two bounds of as many digits
 * are in the same order both ways; "1000" and "500" are not, and nothing
 * follows from one about the other. */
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

/* What every value a pattern matches has: the bytes it begins with, the
 * bytes it ends with, and no fewer bytes than `least`. `whole` when a
 * value that has them is matched. */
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

    /* A value that is known, and a value that is ruled out: one that the
     * first test would not have answered as it did. */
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
    /* While the table is being made a key names the one of its length that
     * was added before it. */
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
    };
    ck->first[key_len] = k;
    if (key_len > ck->longest)
        ck->longest = (uint16_t)key_len;
    return k;
}

/* The slots the keys of one length are spread over: a power of two, twice
 * as many as the keys at least. */
static uint32_t class_slots(uint32_t keys)
{
    uint32_t n = 4;
    while (n < 2 * keys)
        n *= 2;
    return n;
}

static uint32_t keys_of_length(const cond_keys *ck, unsigned len)
{
    uint32_t n = 0;
    for (uint16_t k = ck->first[len]; k != COND_NO_KEY; k = ck->keys[k].yes)
        n++;
    return n;
}

/* The words the lengths take, one each from none to the longest. */
static uint32_t length_words(const cond_keys *ck)
{
    return (uint32_t)ck->longest + 1;
}

/* The classes there are, and the slots of those of several keys. */
static uint32_t classes_of(const cond_keys *ck, uint32_t *slots)
{
    uint32_t classes = 0;
    *slots           = 0;
    for (unsigned len = 1; len <= ck->longest; len++) {
        uint32_t n = keys_of_length(ck, len);
        classes += n > 0;
        if (n > 1)
            *slots += class_slots(n);
    }
    return classes;
}

uint32_t cond_keys_words(const cond_keys *ck)
{
    uint32_t slots, classes = classes_of(ck, &slots);
    uint32_t firsts = slots ? COND_FIRSTS_BYTES / (uint32_t)sizeof(uint16_t) : 0;
    /* A class names its slots in sixteen bits, counted from the classes. */
    return 2 * classes + slots > COND_NO_KEY ? 0
                                             : firsts + length_words(ck) + 2 * classes + slots;
}

uint32_t cond_keys_table(cond_keys *ck, uint16_t *words)
{
    uint32_t  slots, count = classes_of(ck, &slots);
    uint32_t  before  = slots ? COND_FIRSTS_BYTES / (uint32_t)sizeof(uint16_t) : 0;
    uint8_t  *firsts  = (uint8_t *)words;
    uint16_t *lengths = words + before;
    uint16_t *classes = lengths + length_words(ck);
    uint32_t  used    = 2 * count; /* the slots follow the classes */

    memset(words, 0, ((size_t)before + length_words(ck)) * sizeof(*words));
    count = 0;
    for (unsigned len = 1; len <= ck->longest; len++) {
        uint32_t n = keys_of_length(ck, len);
        if (!n)
            continue;
        uint16_t *cls = &classes[2 * count];
        lengths[len]  = (uint16_t)++count;
        cls[0]        = ck->first[len];
        cls[1]        = 0;
        if (n == 1) {
            unsigned first = (unsigned char)ck->keys[ck->first[len]].key[0];
            lengths[len]   = (uint16_t)(lengths[len] | first << 8);
            continue;
        }
        uint32_t size = class_slots(n);
        cls[0]        = (uint16_t)used;
        cls[1]        = (uint16_t)(size - 1);
        for (uint32_t i = 0; i < size; i++)
            classes[used + i] = COND_NO_KEY;
        for (uint16_t k = ck->first[len]; k != COND_NO_KEY; k = ck->keys[k].yes) {
            const char *key  = ck->keys[k].key;
            unsigned    c    = (unsigned char)key[0];
            uint16_t   *slot = &classes[used + (cond_mix(key, len) & (size - 1))];
            ck->keys[k].no   = *slot;
            *slot            = k;
            firsts[c >> 3]   = (uint8_t)(firsts[c >> 3] | 1u << (c & 7));
        }
        used += size;
    }
    return before;
}

[[gnu::noinline]] unsigned cond_key_in(const cond_insn *keys, const uint8_t *classes,
                                       unsigned which, const char *key, uint32_t len)
{
    cond_class c;
    memcpy(&c, classes + sizeof(c) * (which - 1), sizeof(c));
    unsigned k = c.first;
    if (c.mask)
        k = cond_word(classes, k + (cond_mix(key, len) & c.mask));
    for (; k != COND_NO_KEY; k = keys[k].no)
        if (mem_eq(keys[k].key, key, len))
            return k;
    return COND_NO_KEY;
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
        unsigned         h = m->len ? cond_mix(m->arg, m->len) : 0;
        while (slots[h & (slot_count - 1)])
            h++;
        slots[h & (slot_count - 1)] = tests[i];
    }
}
