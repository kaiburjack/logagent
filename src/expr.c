/* expr.c -- the match expression language.
 *
 * A match block is an AND of fixed conditions and cannot say "either of
 * these". `where` can:
 *
 *     where: "severity >= warn && response_code >= 500 || label.tier = debug"
 *
 * It sits beside the match block and both must hold, so simple rules need no
 * expression.
 *
 * Evaluation is three-valued. A pod label test cannot be decided until the
 * pod cache knows the pod, so `unknown` is a normal result and follows
 * Kleene logic:
 *
 *     unknown && no   = no        unknown || yes = yes
 *     unknown && yes  = unknown   unknown || no  = unknown
 *
 * Treating unknown as false would make an opt-in filter collect nothing for
 * ever; treating it as true would collect what was excluded. Routing turns
 * unknown into "does not match" at the end, as for a plain match block,
 * because routing cannot wait for enrichment.
 *
 * The grammar, in precedence order:
 *
 *     or      := and ( "||" and )*
 *     and     := not ( "&&" not )*
 *     not     := "!" not | primary
 *     primary := "(" or ")" | accessor [ op literal ]
 *     op      := "=" | "==" | "!=" | "<" | "<=" | ">" | ">="
 *
 * An accessor with no operator is a presence test. `=` is a glob match, like
 * every other pattern in the configuration. Ordering is numeric when both
 * sides are numbers and bytewise otherwise, so `response_code >= 500` works
 * as expected; severities compare by severity order, not by spelling.
 */
#include <stdarg.h>
#include <stdio.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "cond.h"
#include "log.h"
#include "route.h"
#include "util.h"

/* The depth bounds the parser's recursion on nesting. The node limit bounds
 * a flat a&&a&&a... chain, whose left-leaning tree the evaluator and the tree
 * walkers recurse through in full. */
static constexpr int EXPR_MAX_DEPTH = 32;
static constexpr int EXPR_MAX_NODES = 512;

/* A longer value is never a number. Bounds the stack copy number parsing
 * needs, since a lifted field is not NUL-terminated. */
static constexpr int EXPR_NUM_MAX = 40;

typedef enum {
    EX_OR,
    EX_AND,
    EX_NOT,
    EX_TEST,
} expr_kind;

typedef enum {
    ACC_NAMESPACE,
    ACC_POD,
    ACC_CONTAINER,
    ACC_STREAM,
    ACC_SEVERITY,
    ACC_LABEL,
    ACC_ANNOTATION,
    ACC_NS_LABEL,
    ACC_OWNER,
    ACC_FIELD,
    ACC_MSG,
} accessor;

typedef enum {
    OP_PRESENT, /* no operator at all */
    OP_EQ,
    OP_NE,
    OP_LT,
    OP_LE,
    OP_GT,
    OP_GE,
} cmp_op;

struct expr {
    expr_kind kind;
    union {
        struct {
            struct expr *l, *r;
        } bin;
        struct expr *un;
        struct {
            accessor    acc;
            const char *key; /* label/annotation/field only */
            cmp_op      op;
            const char *lit;
            /* Parsed once, not per record. */
            bool         lit_num_ok;
            double       lit_num;
            bool         lit_sev_ok;
            log_severity lit_sev;
            /* A record test (stream, severity, field, message) as a leaf for
             * file programs (cond.h); null for a pod test. */
            struct expr_leaf *leaf;
        } test;
    } u;
    /* The source text, on the root node only, so diagnostics can quote what
     * was written. */
    const char *text;
};

struct expr_leaf {
    cond_leaf  leaf;
    glob_plan  glob;
    cond_order order;
};

static bool leaves_make(arena *a, struct expr *e);

/* ------------------------------------------------------------------ lex -- */

typedef enum {
    T_END,
    T_IDENT,
    T_STRING, /* was quoted: never an operator, never a keyword */
    T_OP,
    T_LPAREN,
    T_RPAREN,
    T_AND,
    T_OR,
    T_NOT,
} tok_kind;

typedef struct {
    arena      *a;
    const char *s;
    size_t      len;
    size_t      i;

    tok_kind kind;
    char    *text; /* T_IDENT / T_STRING, NUL-terminated in the arena */
    cmp_op   op;

    char  *err;
    size_t errcap;
    bool   failed;
} lexer;

LA_PRINTF(2, 3) static void lex_fail(lexer *lx, const char *fmt, ...);

static void lex_fail(lexer *lx, const char *fmt, ...)
{
    if (lx->failed)
        return;
    lx->failed = true;
    if (!lx->errcap)
        return;

    char msg[192];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    /* The offset, to find a missing bracket in a one-line expression. */
    snprintf(lx->err, lx->errcap, "%s at offset %zu", msg, lx->i);
}

/* A bare word ends at whitespace, a parenthesis, a quote or an operator
 * character, so a glob (`2*`), a label key (`app.kubernetes.io/name`) and a
 * number (`1.5`) need no quotes. */
static bool word_stops(char c)
{
    return c == '\0' || c == ' ' || c == '\t' || c == '\n' || c == '(' || c == ')' || c == '=' ||
           c == '!' || c == '<' || c == '>' || c == '&' || c == '|' || c == '"' || c == '\'';
}

static char *lex_quoted(lexer *lx, char quote)
{
    size_t start = ++lx->i;
    while (lx->i < lx->len && lx->s[lx->i] != quote)
        lx->i++;
    if (lx->i >= lx->len) {
        lex_fail(lx, "unterminated %c quote", quote);
        return nullptr;
    }
    char *out = arena_strndup(lx->a, lx->s + start, lx->i - start);
    lx->i++; /* past the closing quote */
    if (!out)
        lex_fail(lx, "out of memory");
    return out;
}

static void lex_next(lexer *lx)
{
    lx->text = nullptr;

    while (lx->i < lx->len && (lx->s[lx->i] == ' ' || lx->s[lx->i] == '\t' || lx->s[lx->i] == '\n'))
        lx->i++;
    if (lx->i >= lx->len) {
        lx->kind = T_END;
        return;
    }

    char c = lx->s[lx->i];
    switch (c) {
    case '(':
        lx->i++;
        lx->kind = T_LPAREN;
        return;
    case ')':
        lx->i++;
        lx->kind = T_RPAREN;
        return;
    case '&':
        if (lx->i + 1 < lx->len && lx->s[lx->i + 1] == '&') {
            lx->i += 2;
            lx->kind = T_AND;
            return;
        }
        lex_fail(lx, "\"&\" on its own; write \"&&\"");
        lx->kind = T_END;
        return;
    case '|':
        if (lx->i + 1 < lx->len && lx->s[lx->i + 1] == '|') {
            lx->i += 2;
            lx->kind = T_OR;
            return;
        }
        lex_fail(lx, "\"|\" on its own; write \"||\"");
        lx->kind = T_END;
        return;
    case '=':
        lx->i++;
        if (lx->i < lx->len && lx->s[lx->i] == '=')
            lx->i++;
        lx->kind = T_OP;
        lx->op   = OP_EQ;
        return;
    case '!':
        if (lx->i + 1 < lx->len && lx->s[lx->i + 1] == '=') {
            lx->i += 2;
            lx->kind = T_OP;
            lx->op   = OP_NE;
            return;
        }
        lx->i++;
        lx->kind = T_NOT;
        return;
    case '<':
    case '>':
        lx->i++;
        if (lx->i < lx->len && lx->s[lx->i] == '=') {
            lx->i++;
            lx->op = c == '<' ? OP_LE : OP_GE;
        } else {
            lx->op = c == '<' ? OP_LT : OP_GT;
        }
        lx->kind = T_OP;
        return;
    case '"':
    case '\'':
        lx->text = lex_quoted(lx, c);
        lx->kind = lx->text ? T_STRING : T_END;
        return;
    default:
        break;
    }

    size_t start = lx->i;
    while (lx->i < lx->len && !word_stops(lx->s[lx->i])) {
        if (lx->s[lx->i] == '[') {
            /* A bracketed key runs to its closing bracket, so a quoted key
             * may hold spaces and quotes. An unclosed bracket is an ordinary
             * character, as in a glob. */
            size_t j = lx->i + 1;
            char   q = j < lx->len && (lx->s[j] == '"' || lx->s[j] == '\'') ? lx->s[j] : '\0';
            if (q) {
                j++;
                while (j < lx->len && lx->s[j] != q)
                    j++;
            }
            while (j < lx->len && lx->s[j] != ']')
                j++;
            if (j < lx->len) {
                lx->i = j + 1;
                continue;
            }
        }
        lx->i++;
    }
    if (lx->i == start) {
        lex_fail(lx, "cannot read \"%c\"", c);
        lx->kind = T_END;
        return;
    }
    lx->text = arena_strndup(lx->a, lx->s + start, lx->i - start);
    if (!lx->text) {
        lex_fail(lx, "out of memory");
        lx->kind = T_END;
        return;
    }
    lx->kind = T_IDENT;
}

/* --------------------------------------------------------------- parse -- */

typedef struct {
    lexer   *lx;
    arena   *a;
    uint32_t nodes;
} parser;

static struct expr *parse_or(parser *p, int depth);

static struct expr *node(parser *p, expr_kind kind)
{
    if (++p->nodes > EXPR_MAX_NODES) {
        lex_fail(p->lx, "more than %d terms", EXPR_MAX_NODES);
        return nullptr;
    }
    struct expr *e = arena_calloc(p->a, sizeof(*e));
    if (!e)
        lex_fail(p->lx, "out of memory");
    else
        e->kind = kind;
    return e;
}

/* "label.tier" and "label[tier]" both name a label; the bracket form is for
 * keys a bare word cannot hold. */
static bool split_accessor(char *ident, accessor *acc, const char **key)
{
    static const struct {
        const char *name;
        accessor    acc;
    } PLAIN[] = {
        { "namespace", ACC_NAMESPACE }, { "pod", ACC_POD },
        { "container", ACC_CONTAINER }, { "stream", ACC_STREAM },
        { "severity", ACC_SEVERITY },   { "level", ACC_SEVERITY },
        { "msg", ACC_MSG },             { "message", ACC_MSG },
        { "owner", ACC_OWNER },
    };
    static const struct {
        const char *prefix;
        size_t      len;
        accessor    acc;
    } PREFIXED[] = {
        { "label", 5, ACC_LABEL },
        { "annotation", 10, ACC_ANNOTATION },
        { "namespace_label", 15, ACC_NS_LABEL },
        { "field", 5, ACC_FIELD },
    };

    for (size_t i = 0; i < _Countof(PLAIN); i++) {
        if (strcmp(ident, PLAIN[i].name) == 0) {
            *acc = PLAIN[i].acc;
            *key = nullptr;
            return true;
        }
    }

    for (size_t i = 0; i < _Countof(PREFIXED); i++) {
        char  *p = ident;
        size_t      n = PREFIXED[i].len;
        if (strncmp(p, PREFIXED[i].prefix, n) != 0)
            continue;
        if (p[n] == '.' && p[n + 1]) {
            *acc = PREFIXED[i].acc;
            *key = p + n + 1;
            return true;
        }
        if (p[n] == '[') {
            /* The lexer keeps the brackets in the word. */
            size_t len = strlen(p + n + 1);
            if (len > 1 && p[n + 1 + len - 1] == ']') {
                char *k    = p + n + 1;
                k[len - 1] = '\0';
                len--;
                /* One layer of quotes comes off: label["a b"] names a b. */
                if (len >= 2 && (k[0] == '"' || k[0] == '\'') && k[len - 1] == k[0]) {
                    k[len - 1] = '\0';
                    k++;
                }
                *acc = PREFIXED[i].acc;
                *key = k;
                return *k != '\0';
            }
        }
    }

    /* Anything else is a lifted field, so `response_code = 2*` works. */
    *acc = ACC_FIELD;
    *key = ident;
    return true;
}

static bool literal_number(const char *s, double *out)
{
    if (!s || !*s)
        return false;
    /* JSON number characters only. strtod also takes "nan", "inf" and hex,
     * and a NaN would satisfy `latency >= 1000`. Those compare as strings. */
    for (const char *p = s; *p; p++)
        if (!((*p >= '0' && *p <= '9') || *p == '+' || *p == '-' || *p == '.' || *p == 'e' ||
              *p == 'E'))
            return false;
    char  *end = nullptr;
    double v   = strtod(s, &end);
    if (!end || *end != '\0' || !isfinite(v))
        return false;
    *out = v;
    return true;
}

static struct expr *parse_primary(parser *p, int depth)
{
    lexer *lx = p->lx;

    if (lx->kind == T_LPAREN) {
        lex_next(lx);
        struct expr *inner = parse_or(p, depth + 1);
        if (!inner)
            return nullptr;
        if (lx->kind != T_RPAREN) {
            lex_fail(lx, "expected \")\"");
            return nullptr;
        }
        lex_next(lx);
        return inner;
    }

    if (lx->kind != T_IDENT && lx->kind != T_STRING) {
        lex_fail(lx, "expected a name");
        return nullptr;
    }

    char        *ident = lx->text;
    struct expr *e     = node(p, EX_TEST);
    if (!e)
        return nullptr;
    if (!split_accessor(ident, &e->u.test.acc, &e->u.test.key)) {
        lex_fail(lx, "\"%s\" does not name anything", ident);
        return nullptr;
    }
    lex_next(lx);

    if (lx->kind != T_OP) {
        e->u.test.op = OP_PRESENT;
        if (e->u.test.acc == ACC_SEVERITY || e->u.test.acc == ACC_STREAM ||
            e->u.test.acc == ACC_MSG) {
            /* These always have a value: a presence test would match every
             * record, which is never what was meant. */
            lex_fail(lx, "\"%s\" is always present; compare it to something", ident);
            return nullptr;
        }
        return e;
    }

    e->u.test.op = lx->op;
    lex_next(lx);
    if (lx->kind != T_IDENT && lx->kind != T_STRING) {
        lex_fail(lx, "expected a value to compare with");
        return nullptr;
    }
    e->u.test.lit = lx->text;
    lex_next(lx);

    e->u.test.lit_num_ok = literal_number(e->u.test.lit, &e->u.test.lit_num);
    e->u.test.lit_sev_ok =
        log_severity_parse(e->u.test.lit, strlen(e->u.test.lit), &e->u.test.lit_sev);

    /* A severity compared with a non-severity never matches. Reject it here,
     * where the position is known. */
    if (e->u.test.acc == ACC_SEVERITY && !e->u.test.lit_sev_ok) {
        lex_fail(lx, "\"%s\" is not a severity", e->u.test.lit);
        return nullptr;
    }
    return e;
}

static struct expr *parse_not(parser *p, int depth)
{
    if (depth > EXPR_MAX_DEPTH) {
        lex_fail(p->lx, "nested deeper than %d", EXPR_MAX_DEPTH);
        return nullptr;
    }
    if (p->lx->kind == T_NOT) {
        lex_next(p->lx);
        struct expr *inner = parse_not(p, depth + 1);
        if (!inner)
            return nullptr;
        struct expr *e = node(p, EX_NOT);
        if (!e)
            return nullptr;
        e->u.un = inner;
        return e;
    }
    return parse_primary(p, depth);
}

static struct expr *parse_and(parser *p, int depth)
{
    struct expr *l = parse_not(p, depth);
    while (l && p->lx->kind == T_AND) {
        lex_next(p->lx);
        struct expr *r = parse_not(p, depth);
        if (!r)
            return nullptr;
        struct expr *e = node(p, EX_AND);
        if (!e)
            return nullptr;
        e->u.bin.l = l;
        e->u.bin.r = r;
        l          = e;
    }
    return l;
}

static struct expr *parse_or(parser *p, int depth)
{
    struct expr *l = parse_and(p, depth);
    while (l && p->lx->kind == T_OR) {
        lex_next(p->lx);
        struct expr *r = parse_and(p, depth);
        if (!r)
            return nullptr;
        struct expr *e = node(p, EX_OR);
        if (!e)
            return nullptr;
        e->u.bin.l = l;
        e->u.bin.r = r;
        l          = e;
    }
    return l;
}

expr *expr_parse(arena *a, const char *text, size_t len, char *err, size_t errcap)
{
    if (errcap)
        err[0] = '\0';

    lexer lx = { .a = a, .s = text, .len = len, .err = err, .errcap = errcap };
    parser p = { .lx = &lx, .a = a };

    lex_next(&lx);
    if (lx.kind == T_END && !lx.failed) {
        if (errcap)
            snprintf(err, errcap, "the expression is empty");
        return nullptr;
    }

    struct expr *e = parse_or(&p, 0);
    if (!e || lx.failed)
        return nullptr;
    if (lx.kind != T_END) {
        if (errcap)
            snprintf(err, errcap, "unexpected input at offset %zu", lx.i);
        return nullptr;
    }

    e->text = arena_strndup(a, text, len);
    if (!e->text || !leaves_make(a, e)) {
        if (errcap)
            snprintf(err, errcap, "out of memory");
        return nullptr;
    }
    return e;
}

const char *expr_text(const expr *e)
{
    return e && e->text ? e->text : "";
}

/* --------------------------------------------------------------- shape -- */

bool expr_needs_meta(const expr *e)
{
    if (!e)
        return false;
    switch (e->kind) {
    case EX_OR:
    case EX_AND:
        return expr_needs_meta(e->u.bin.l) || expr_needs_meta(e->u.bin.r);
    case EX_NOT:
        return expr_needs_meta(e->u.un);
    case EX_TEST:
        return e->u.test.acc == ACC_LABEL || e->u.test.acc == ACC_ANNOTATION ||
               e->u.test.acc == ACC_NS_LABEL || e->u.test.acc == ACC_OWNER;
    }
    return false;
}

bool expr_names_pod(const expr *e)
{
    if (!e)
        return false;
    switch (e->kind) {
    case EX_OR:
    case EX_AND:
        return expr_names_pod(e->u.bin.l) || expr_names_pod(e->u.bin.r);
    case EX_NOT:
        return expr_names_pod(e->u.un);
    case EX_TEST:
        return e->u.test.acc != ACC_STREAM && e->u.test.acc != ACC_SEVERITY &&
               e->u.test.acc != ACC_FIELD && e->u.test.acc != ACC_MSG;
    }
    return false;
}

bool expr_needs_namespaces(const expr *e)
{
    if (!e)
        return false;
    switch (e->kind) {
    case EX_OR:
    case EX_AND:
        return expr_needs_namespaces(e->u.bin.l) || expr_needs_namespaces(e->u.bin.r);
    case EX_NOT:
        return expr_needs_namespaces(e->u.un);
    case EX_TEST:
        return e->u.test.acc == ACC_NS_LABEL;
    }
    return false;
}

bool expr_is_file_scoped(const expr *e)
{
    if (!e)
        return true;
    switch (e->kind) {
    case EX_OR:
    case EX_AND:
        return expr_is_file_scoped(e->u.bin.l) && expr_is_file_scoped(e->u.bin.r);
    case EX_NOT:
        return expr_is_file_scoped(e->u.un);
    case EX_TEST:
        /* These vary per record; a filter decides on a whole file before any
         * record exists. */
        return e->u.test.acc != ACC_STREAM && e->u.test.acc != ACC_SEVERITY &&
               e->u.test.acc != ACC_FIELD && e->u.test.acc != ACC_MSG;
    }
    return true;
}

/* ---------------------------------------------------------------- eval -- */

static match_result and3(match_result a, match_result b)
{
    if (a == MATCH_NO || b == MATCH_NO)
        return MATCH_NO;
    if (a == MATCH_UNKNOWN || b == MATCH_UNKNOWN)
        return MATCH_UNKNOWN;
    return MATCH_YES;
}

static match_result or3(match_result a, match_result b)
{
    if (a == MATCH_YES || b == MATCH_YES)
        return MATCH_YES;
    if (a == MATCH_UNKNOWN || b == MATCH_UNKNOWN)
        return MATCH_UNKNOWN;
    return MATCH_NO;
}

static match_result not3(match_result a)
{
    if (a == MATCH_YES)
        return MATCH_NO;
    if (a == MATCH_NO)
        return MATCH_YES;
    return MATCH_UNKNOWN;
}

bool expr_value_number(const char *s, size_t len, double *out)
{
    if (!s || len == 0 || len >= EXPR_NUM_MAX)
        return false;
    char tmp[EXPR_NUM_MAX];
    memcpy(tmp, s, len);
    tmp[len] = '\0';
    return literal_number(tmp, out);
}

/* Compares a present value. A lifted field is not NUL-terminated: use `len`. */
static bool compare(const struct expr *e, const char *val, size_t len)
{
    switch (e->u.test.op) {
    case OP_PRESENT:
        return true;
    case OP_EQ:
        return glob_match_n(e->u.test.lit, val, len);
    case OP_NE:
        return !glob_match_n(e->u.test.lit, val, len);
    default:
        break;
    }

    int cmp;
    double v;
    if (e->u.test.lit_num_ok && expr_value_number(val, len, &v)) {
        cmp = v < e->u.test.lit_num ? -1 : v > e->u.test.lit_num ? 1 : 0;
    } else {
        size_t llen = strlen(e->u.test.lit);
        size_t n    = len < llen ? len : llen;
        cmp         = n ? memcmp(val, e->u.test.lit, n) : 0;
        if (cmp == 0 && len != llen)
            cmp = len < llen ? -1 : 1;
    }

    switch (e->u.test.op) {
    case OP_LT: return cmp < 0;
    case OP_LE: return cmp <= 0;
    case OP_GT: return cmp > 0;
    case OP_GE: return cmp >= 0;
    default:    return false;
    }
}

static bool compare_severity(const struct expr *e, log_severity have)
{
    switch (e->u.test.op) {
    case OP_EQ: return have == e->u.test.lit_sev;
    case OP_NE: return have != e->u.test.lit_sev;
    case OP_LT: return have < e->u.test.lit_sev;
    case OP_LE: return have <= e->u.test.lit_sev;
    case OP_GT: return have > e->u.test.lit_sev;
    case OP_GE: return have >= e->u.test.lit_sev;
    default:    return true;
    }
}

/* A missing value satisfies only `!=`, as in the fixed conditions: "not a
 * 2xx" holds for a line with no response code. Orderings are false. */
static bool absent_satisfies(const struct expr *e)
{
    return e->u.test.op == OP_NE;
}

static match_result eval_test(const struct expr *e, const route_input *in, const pod_meta *meta)
{
    const char *v = nullptr;

    switch (e->u.test.acc) {
    case ACC_NAMESPACE: v = in->id ? in->id->namespace_ : nullptr; break;
    case ACC_POD:       v = in->id ? in->id->pod : nullptr; break;
    case ACC_CONTAINER: v = in->id ? in->id->container : nullptr; break;
    case ACC_STREAM:    v = log_stream_name(in->stream); break;

    case ACC_SEVERITY:
        return compare_severity(e, in->severity) ? MATCH_YES : MATCH_NO;

    case ACC_LABEL:
    case ACC_ANNOTATION: {
        /* Unknown until the cache knows the pod, or an unknown pod would read
         * as "no such label" and an opt-in filter would collect nothing. */
        if (!meta || !meta->known || !in->id || !meta->known(meta->ud, in->id))
            return MATCH_UNKNOWN;
        const char *(*get)(void *, const pod_identity *, const char *) =
            e->u.test.acc == ACC_LABEL ? meta->label : meta->annotation;
        if (!get)
            return MATCH_UNKNOWN;
        v = get(meta->ud, in->id, e->u.test.key);
        break;
    }

    case ACC_NS_LABEL:
        if (!meta || !meta->known || !in->id || !meta->known(meta->ud, in->id) ||
            !meta->namespace_known || !meta->namespace_label ||
            !meta->namespace_known(meta->ud, in->id))
            return MATCH_UNKNOWN;
        v = meta->namespace_label(meta->ud, in->id, e->u.test.key);
        break;

    case ACC_OWNER:
        if (!meta || !meta->known || !in->id || !meta->known(meta->ud, in->id) || !meta->owner)
            return MATCH_UNKNOWN;
        v = meta->owner(meta->ud, in->id);
        break;

    case ACC_MSG:
        if (!in->msg)
            return MATCH_UNKNOWN; /* no record here; binders refuse this */
        return compare(e, in->msg, in->msg_len) ? MATCH_YES : MATCH_NO;

    case ACC_FIELD: {
        size_t klen = strlen(e->u.test.key);
        for (uint32_t i = 0; i < in->field_count; i++) {
            if (in->fields[i].key_len != klen ||
                memcmp(in->fields[i].key, e->u.test.key, klen) != 0)
                continue;
            return compare(e, in->fields[i].val, in->fields[i].val_len) ? MATCH_YES : MATCH_NO;
        }
        return absent_satisfies(e) ? MATCH_YES : MATCH_NO;
    }
    }

    if (!v)
        return absent_satisfies(e) ? MATCH_YES : MATCH_NO;
    return compare(e, v, strlen(v)) ? MATCH_YES : MATCH_NO;
}

/* ------------------------------------------------------------ for a file --
 *
 * See cond.h. Record tests become leaves once, at parse time; pod tests are
 * decided per file by eval_test. */

static bool of_the_record(accessor acc)
{
    return acc == ACC_STREAM || acc == ACC_SEVERITY || acc == ACC_FIELD || acc == ACC_MSG;
}

static bool leaf_make(arena *a, struct expr *e)
{
    if (!of_the_record(e->u.test.acc))
        return true;
    struct expr_leaf *lf = arena_calloc(a, sizeof(*lf));
    if (!lf)
        return false;
    e->u.test.leaf = lf;
    cond_leaf *l   = &lf->leaf;

    if (e->u.test.acc == ACC_STREAM || e->u.test.acc == ACC_SEVERITY) {
        /* The result for each of two streams times eight severities. */
        l->on = COND_ON_BITS;
        for (unsigned st = 0; st < 2; st++) {
            log_stream  stream = st ? LOG_STREAM_STDERR : LOG_STREAM_STDOUT;
            const char *name   = log_stream_name(stream);
            for (unsigned sev = 0; sev <= LOG_SEV_FATAL; sev++) {
                bool holds = e->u.test.acc == ACC_STREAM
                                 ? compare(e, name, strlen(name))
                                 : compare_severity(e, (log_severity)sev);
                if (holds)
                    l->bits |= (uint16_t)(1u << cond_bit(stream, (log_severity)sev));
            }
        }
        return true;
    }

    l->on = e->u.test.acc == ACC_MSG ? COND_ON_MSG : COND_ON_FIELD;
    if (e->u.test.acc == ACC_FIELD) {
        size_t key_len = strlen(e->u.test.key);
        l->key         = e->u.test.key;
        l->key_len     = (uint16_t)key_len;
        l->unfit       = key_len > UINT16_MAX;
    }
    switch (e->u.test.op) {
    case OP_PRESENT:
        l->is = COND_IS_PRESENT;
        break;
    case OP_EQ:
    case OP_NE:
        if (!glob_plan_make(&lf->glob, a, e->u.test.lit))
            return false;
        /* A pattern every value matches only tests whether there is one. */
        l->is       = lf->glob.kind == GLOB_PLAN_ALL ? COND_IS_PRESENT : COND_IS_GLOB;
        l->u.glob   = &lf->glob;
        l->inverted = e->u.test.op == OP_NE;
        l->absent   = absent_satisfies(e);
        break;
    default:
        lf->order = (cond_order){
            .lit     = e->u.test.lit,
            .lit_len = (uint32_t)strlen(e->u.test.lit),
            .op      = e->u.test.op == OP_LT   ? COND_LT
                       : e->u.test.op == OP_LE ? COND_LE
                       : e->u.test.op == OP_GT ? COND_GT
                                               : COND_GE,
            .num_ok  = e->u.test.lit_num_ok,
            .num     = e->u.test.lit_num,
        };
        l->is      = COND_IS_ORDER;
        l->u.order = &lf->order;
        break;
    }
    return true;
}

static bool leaves_make(arena *a, struct expr *e)
{
    switch (e->kind) {
    case EX_OR:
    case EX_AND:
        return leaves_make(a, e->u.bin.l) && leaves_make(a, e->u.bin.r);
    case EX_NOT:
        return leaves_make(a, e->u.un);
    case EX_TEST:
        return leaf_make(a, e);
    }
    return true;
}

cond_ref expr_residual(const expr *e, bool met, const pod_identity *id, const pod_meta *meta,
                       cond_build *b)
{
    if (!e)
        return met ? COND_TRUE : COND_FALSE;

    switch (e->kind) {
    case EX_OR:
    case EX_AND: {
        /* For met, `and` needs both and `or` either; for unmet, the reverse.
         * The right side is skipped when the left decides, as in expr_eval. */
        bool     both = (e->kind == EX_AND) == met;
        cond_ref l    = expr_residual(e->u.bin.l, met, id, meta, b);
        if (l == (both ? COND_FALSE : COND_TRUE))
            return l;
        cond_ref r = expr_residual(e->u.bin.r, met, id, meta, b);
        return both ? cond_both(b, l, r) : cond_either(b, l, r);
    }
    case EX_NOT:
        return expr_residual(e->u.un, !met, id, meta, b);
    case EX_TEST:
        break;
    }

    if (e->u.test.leaf)
        return cond_test(b, &e->u.test.leaf->leaf, !met);

    /* A pod test, decided now for the whole file. Unknown is neither. */
    route_input  in = { .id = id };
    match_result r  = eval_test(e, &in, meta);
    return r == (met ? MATCH_YES : MATCH_NO) ? COND_TRUE : COND_FALSE;
}

match_result expr_eval(const expr *e, const route_input *in, const pod_meta *meta)
{
    if (!e)
        return MATCH_YES;

    switch (e->kind) {
    case EX_OR: {
        /* Short-circuit only on the absorbing value: yes for or, no for and. */
        match_result l = expr_eval(e->u.bin.l, in, meta);
        if (l == MATCH_YES)
            return MATCH_YES;
        return or3(l, expr_eval(e->u.bin.r, in, meta));
    }
    case EX_AND: {
        match_result l = expr_eval(e->u.bin.l, in, meta);
        if (l == MATCH_NO)
            return MATCH_NO;
        return and3(l, expr_eval(e->u.bin.r, in, meta));
    }
    case EX_NOT:
        return not3(expr_eval(e->u.un, in, meta));
    case EX_TEST:
        return eval_test(e, in, meta);
    }
    return MATCH_YES;
}
