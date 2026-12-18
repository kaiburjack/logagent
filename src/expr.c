#include <stdarg.h>
#include <stdio.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "cond.h"
#include "log.h"
#include "route.h"
#include "util.h"

static constexpr int EXPR_MAX_DEPTH = 32;
static constexpr int EXPR_MAX_NODES = 512;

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

struct expr {
    expr_kind kind;
    union {
        struct {
            struct expr *l, *r;
        } bin;
        struct expr *un;
        struct {
            accessor    acc;
            const char *key;
            cmp_op      op;
            const char *lit;
            bool         lit_num_ok;
            double       lit_num;
            bool         lit_sev_ok;
            log_severity lit_sev;
            struct expr_leaf *leaf;
        } test;
    } u;
    const char *text;
    uint16_t accs;
};

static constexpr uint16_t ACCS_RECORD = 1u << ACC_STREAM | 1u << ACC_SEVERITY |
                                        1u << ACC_FIELD | 1u << ACC_MSG;
static constexpr uint16_t ACCS_META   = 1u << ACC_LABEL | 1u << ACC_ANNOTATION |
                                        1u << ACC_NS_LABEL | 1u << ACC_OWNER;

struct expr_leaf {
    cond_leaf  leaf;
    glob_plan  glob;
    cond_order order;
};

static bool leaves_make(arena *a, struct expr *e, uint16_t *accs);

typedef enum {
    T_END,
    T_IDENT,
    T_STRING,
    T_OP,
    T_LPAREN,
    T_RPAREN,
    T_AND,
    T_OR,
    T_NOT,
    T_COMMA,
} tok_kind;

typedef struct {
    arena      *a;
    const char *s;
    size_t      len;
    size_t      i;

    tok_kind kind;
    char    *text;
    cmp_op   op;

    char  *err;
    size_t errcap;
    bool   failed;
    expr_bind_fn bind;
    void  *ud;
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
    snprintf(lx->err, lx->errcap, "%s at offset %zu", msg, lx->i);
}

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
    lx->i++;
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
    if (lx->bind && c == ',') {
        lx->i++;
        lx->kind = T_COMMA;
        return;
    }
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
    while (lx->i < lx->len && !word_stops(lx->s[lx->i]) &&
           !(lx->bind && lx->s[lx->i] == ',')) {
        if (lx->s[lx->i] == '[') {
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
            size_t len = strlen(p + n + 1);
            if (len > 1 && p[n + 1 + len - 1] == ']') {
                char *k    = p + n + 1;
                k[len - 1] = '\0';
                len--;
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

    *acc = ACC_FIELD;
    *key = ident;
    return true;
}

static bool literal_number(const char *s, double *out)
{
    if (!s || !*s)
        return false;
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

static expr *predicate(parser *p, expr *e, const char *name)
{
    lexer *lx = p->lx;
    const char *a = nullptr, *b = nullptr, *lit = nullptr;
    bool quoted_a = false, quoted_b = false;
    cmp_op op = OP_PRESENT;
    lex_next(lx);
    if (lx->kind == T_LPAREN) {
        lex_next(lx);
        if (lx->kind != T_IDENT && lx->kind != T_STRING)
            goto invalid;
        quoted_a = lx->kind == T_STRING;
        a = lx->text;
        lex_next(lx);
        if (lx->kind == T_COMMA) {
            lex_next(lx);
            if (lx->kind != T_IDENT && lx->kind != T_STRING)
                goto invalid;
            quoted_b = lx->kind == T_STRING;
            b = lx->text;
            lex_next(lx);
        }
        if (lx->kind != T_RPAREN)
            goto invalid;
        lex_next(lx);
    }
    if (lx->kind == T_OP) {
        op = lx->op;
        lex_next(lx);
        if (lx->kind != T_IDENT && lx->kind != T_STRING)
            goto invalid;
        lit = lx->text;
        lex_next(lx);
    }
    const void *arg = lx->bind(lx->ud, name, a, b, quoted_a, quoted_b, op, lit);
    if (!arg)
        return nullptr;
    e->u.test.leaf = arena_calloc(p->a, sizeof(*e->u.test.leaf));
    if (!e->u.test.leaf) {
        lex_fail(lx, "out of memory");
        return nullptr;
    }
    e->u.test.leaf->leaf = (cond_leaf){ .on = COND_ON_PREDICATE, .u.predicate = arg };
    return e;
invalid:
    lex_fail(lx, "invalid arguments or comparison for %s", name);
    return nullptr;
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
    if (lx->bind)
        return predicate(p, e, ident);
    if (!split_accessor(ident, &e->u.test.acc, &e->u.test.key)) {
        lex_fail(lx, "\"%s\" does not name anything", ident);
        return nullptr;
    }
    lex_next(lx);

    if (lx->kind != T_OP) {
        e->u.test.op = OP_PRESENT;
        if (e->u.test.acc == ACC_SEVERITY || e->u.test.acc == ACC_STREAM ||
            e->u.test.acc == ACC_MSG) {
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

static expr *parse_expression(arena *a, const char *text, size_t len, expr_bind_fn bind,
                              void *ud, char *err, size_t errcap)
{
    if (errcap)
        err[0] = '\0';

    lexer lx = { .a = a, .s = text, .len = len, .err = err, .errcap = errcap,
                 .bind = bind, .ud = ud };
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

    if (bind)
        return e;
    e->text = arena_strndup(a, text, len);
    if (!e->text || !leaves_make(a, e, &e->accs)) {
        if (errcap)
            snprintf(err, errcap, "out of memory");
        return nullptr;
    }
    return e;
}

expr *expr_parse(arena *a, const char *text, size_t len, char *err, size_t errcap)
{
    return parse_expression(a, text, len, nullptr, nullptr, err, errcap);
}

expr *expr_predicates(arena *a, const char *text, expr_bind_fn bind, void *ud,
                      char *err, size_t errcap)
{
    return parse_expression(a, text, strlen(text), bind, ud, err, errcap);
}

const char *expr_text(const expr *e)
{
    return e && e->text ? e->text : "";
}

bool expr_needs_meta(const expr *e)
{
    return e && (e->accs & ACCS_META);
}

bool expr_names_pod(const expr *e)
{
    return e && (e->accs & ~ACCS_RECORD);
}

bool expr_needs_namespaces(const expr *e)
{
    return e && (e->accs & 1u << ACC_NS_LABEL);
}

bool expr_is_file_scoped(const expr *e)
{
    return !e || !(e->accs & ACCS_RECORD);
}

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
    if (!s || len == 0 || len >= EXPR_NUM_MAX || memchr(s, '\0', len))
        return false;
    char tmp[EXPR_NUM_MAX];
    memcpy(tmp, s, len);
    tmp[len] = '\0';
    return literal_number(tmp, out);
}

static cond_order order_of(const struct expr *e)
{
    return (cond_order){
        .lit     = e->u.test.lit,
        .lit_len = (uint32_t)strlen(e->u.test.lit),
        .op      = e->u.test.op == OP_LT   ? COND_LT
                   : e->u.test.op == OP_LE ? COND_LE
                   : e->u.test.op == OP_GT ? COND_GT
                                           : COND_GE,
        .num_ok  = e->u.test.lit_num_ok,
        .num     = e->u.test.lit_num,
    };
}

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

    const cond_order o = order_of(e);
    return cond_order_holds(&o, val, len);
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
            return MATCH_UNKNOWN;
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
        l->is       = lf->glob.kind == GLOB_PLAN_ALL ? COND_IS_PRESENT : COND_IS_GLOB;
        l->u.glob   = &lf->glob;
        l->inverted = e->u.test.op == OP_NE;
        l->absent   = absent_satisfies(e);
        break;
    default:
        lf->order = order_of(e);
        l->is      = COND_IS_ORDER;
        l->u.order = &lf->order;
        break;
    }
    return true;
}

static bool leaves_make(arena *a, struct expr *e, uint16_t *accs)
{
    switch (e->kind) {
    case EX_OR:
    case EX_AND:
        return leaves_make(a, e->u.bin.l, accs) && leaves_make(a, e->u.bin.r, accs);
    case EX_NOT:
        return leaves_make(a, e->u.un, accs);
    case EX_TEST:
        *accs |= (uint16_t)(1u << e->u.test.acc);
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
