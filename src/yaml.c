#include "yaml.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Deep enough for any configuration a human writes, shallow enough that a
 * malformed file cannot exhaust the stack through the flow parser. */
static constexpr int YAML_MAX_DEPTH = 32;

/* A physical line, reduced to indentation plus content with comments and
 * trailing space already removed. Sequence entries are rewritten in place --
 * "- key: value" becomes a line at the column of "key" -- so that a map nested
 * in a sequence item parses through exactly the same code as any other map. */
typedef struct {
    const char *text;
    size_t      len;
    int         indent;
    int         line; /* 1-based, for error messages */
} yline;

typedef struct {
    arena      *a;
    yline      *lines;
    size_t      count;
    size_t      pos;
    yaml_error *err;
    bool        failed;
} yparser;

/* ------------------------------------------------------------- helpers -- */

LA_PRINTF(3, 4) static void fail(yparser *p, int line, const char *fmt, ...);

static void fail(yparser *p, int line, const char *fmt, ...)
{
    if (p->failed)
        return; /* keep the first, most specific error */
    p->failed    = true;
    p->err->line = line;

    va_list ap;
    va_start(ap, fmt);
    vsnprintf(p->err->msg, sizeof(p->err->msg), fmt, ap);
    va_end(ap);
}

static bool is_space(char c)
{
    return c == ' ' || c == '\t';
}

static yaml_node *node_new(yparser *p, yaml_kind kind, int line)
{
    yaml_node *n = arena_calloc(p->a, sizeof(*n));
    if (!n) {
        fail(p, line, "out of memory");
        return nullptr;
    }
    n->kind = kind;
    n->line = line;
    return n;
}

static yaml_node *scalar_new(yparser *p, const char *s, size_t len, bool quoted, int line)
{
    yaml_node *n = node_new(p, YAML_SCALAR, line);
    if (!n)
        return nullptr;
    n->u.scalar.s      = s;
    n->u.scalar.len    = len;
    n->u.scalar.quoted = quoted;
    return n;
}

static bool map_put(yparser *p, yaml_node *map, const char *key, yaml_node *value, int line)
{
    for (yaml_pair *e = map->u.map.first; e; e = e->next) {
        if (strcmp(e->key, key) == 0) {
            fail(p, line, "duplicate key \"%s\" (first seen on line %d)", key, e->line);
            return false;
        }
    }

    yaml_pair *e = arena_calloc(p->a, sizeof(*e));
    if (!e) {
        fail(p, line, "out of memory");
        return false;
    }
    e->key   = key;
    e->value = value;
    e->line  = line;

    if (map->u.map.last)
        map->u.map.last->next = e;
    else
        map->u.map.first = e;
    map->u.map.last = e;
    map->u.map.count++;
    return true;
}

static bool seq_push(yparser *p, yaml_node *seq, yaml_node *item, int line)
{
    if (seq->u.seq.count == seq->u.seq.cap) {
        uint32_t    cap = seq->u.seq.cap ? seq->u.seq.cap * 2 : 8;
        yaml_node **v   = arena_alloc(p->a, (size_t)cap * sizeof(*v));
        if (!v) {
            fail(p, line, "out of memory");
            return false;
        }
        if (seq->u.seq.count)
            memcpy(v, seq->u.seq.items, seq->u.seq.count * sizeof(*v));
        seq->u.seq.items = v;
        seq->u.seq.cap   = cap;
    }
    seq->u.seq.items[seq->u.seq.count++] = item;
    return true;
}

/* -------------------------------------------------------- line scanner -- */

/* Splits the document into lines, strips comments, and records indentation.
 * Comment stripping has to know about quotes: a '#' inside "a#b" is data. */
static bool split_lines(yparser *p, const char *text, size_t len)
{
    size_t cap = 16;
    for (size_t i = 0; i < len; i++)
        if (text[i] == '\n')
            cap++;

    p->lines = arena_alloc(p->a, cap * sizeof(*p->lines));
    if (!p->lines) {
        fail(p, 0, "out of memory");
        return false;
    }

    size_t i    = 0;
    int    lineno = 0;
    while (i <= len) {
        size_t start = i;
        while (i < len && text[i] != '\n')
            i++;
        size_t end = i;
        if (end > start && text[end - 1] == '\r')
            end--; /* tolerate CRLF: config files travel through Windows */
        lineno++;

        /* Indentation. A tab here is always a mistake, and guessing its width
         * would produce a file that means something different from what its
         * author is looking at. */
        size_t c = start;
        while (c < end && text[c] == ' ')
            c++;
        if (c < end && text[c] == '\t') {
            fail(p, lineno, "tab used for indentation; use spaces");
            return false;
        }
        int indent = (int)(c - start);

        /* Find the end of the content: an unquoted '#' at the start or after a
         * space begins a comment. */
        size_t stop   = end;
        bool   in_sq  = false;
        bool   in_dq  = false;
        for (size_t k = c; k < end; k++) {
            char ch = text[k];
            if (in_dq) {
                if (ch == '\\' && k + 1 < end)
                    k++;
                else if (ch == '"')
                    in_dq = false;
            } else if (in_sq) {
                /* '' is an escaped apostrophe, not the end of the scalar. */
                if (ch == '\'' && k + 1 < end && text[k + 1] == '\'')
                    k++;
                else if (ch == '\'')
                    in_sq = false;
            } else {
                /* A quoted scalar only starts where a scalar can start:
                 * after structure or space. An apostrophe inside a plain
                 * scalar (don't) is a literal character, and reading it as
                 * an opener would swallow the rest of the line, trailing
                 * comment and all. */
                char prev     = k == c ? '\0' : text[k - 1];
                bool at_start = k == c || is_space(prev) || prev == ':' || prev == ',' ||
                                prev == '[' || prev == '{' || prev == '-';
                if (ch == '"' && at_start) {
                    in_dq = true;
                } else if (ch == '\'' && at_start) {
                    in_sq = true;
                } else if (ch == '#' && (k == c || is_space(prev))) {
                    stop = k;
                    break;
                }
            }
        }
        while (stop > c && is_space(text[stop - 1]))
            stop--;

        if (stop > c) {
            yline *l = &p->lines[p->count++];
            l->text   = text + c;
            l->len    = stop - c;
            l->indent = indent;
            l->line   = lineno;
        }

        if (i >= len)
            break;
        i++; /* step over the newline */
    }
    return true;
}

/* --------------------------------------------------------- flow parser -- */

typedef struct {
    yparser    *p;
    const char *s;
    size_t      len;
    size_t      i;
    int         line;
} flow;

static yaml_node *flow_value(flow *f, int depth);

static void flow_skip_space(flow *f)
{
    while (f->i < f->len && is_space(f->s[f->i]))
        f->i++;
}

/* Copies a double-quoted scalar, decoding the escapes YAML shares with JSON.
 * \uXXXX is not supported: a config file has no need for it and a half-correct
 * surrogate implementation would be worse than a clear error. */
static yaml_node *flow_dquote(flow *f)
{
    yparser *p     = f->p;
    size_t   start = ++f->i; /* past the opening quote */
    size_t   n     = 0;

    for (size_t k = start; k < f->len; k++) {
        if (f->s[k] == '\\') {
            if (k + 1 >= f->len)
                break;
            k++;
            n++;
        } else if (f->s[k] == '"') {
            char *out = arena_alloc(p->a, n + 1);
            if (!out) {
                fail(p, f->line, "out of memory");
                return nullptr;
            }
            size_t w = 0;
            for (size_t j = start; j < k; j++) {
                if (f->s[j] != '\\') {
                    out[w++] = f->s[j];
                    continue;
                }
                char e = f->s[++j];
                switch (e) {
                case 'n': out[w++] = '\n'; break;
                case 't': out[w++] = '\t'; break;
                case 'r': out[w++] = '\r'; break;
                case 'b': out[w++] = '\b'; break;
                case 'f': out[w++] = '\f'; break;
                case '"': out[w++] = '"'; break;
                case '\\': out[w++] = '\\'; break;
                case '/': out[w++] = '/'; break;
                case '0':
                    /* A valid YAML escape that this parser cannot represent:
                     * scalars are handed out as C strings, so a NUL in the
                     * middle of one makes its recorded length and its
                     * terminator describe different strings -- the same split
                     * that makes a literal NUL in the document a refusal.
                     * Found by fuzzing, which reached it through the escape
                     * after the literal byte was closed off. */
                    fail(p, f->line, "\"\\0\" is not usable here: a scalar cannot contain a NUL");
                    return nullptr;
                default:
                    fail(p, f->line, "unknown escape \"\\%c\" in a quoted scalar", e);
                    return nullptr;
                }
            }
            out[w] = '\0';
            f->i   = k + 1;
            return scalar_new(p, out, w, true, f->line);
        } else {
            n++;
        }
    }
    fail(p, f->line, "unterminated double-quoted scalar");
    return nullptr;
}

/* Single quotes are literal apart from '' meaning one quote. */
static yaml_node *flow_squote(flow *f)
{
    yparser *p     = f->p;
    size_t   start = ++f->i;
    size_t   n     = 0;

    for (size_t k = start; k < f->len; k++) {
        if (f->s[k] != '\'') {
            n++;
            continue;
        }
        if (k + 1 < f->len && f->s[k + 1] == '\'') {
            k++;
            n++;
            continue;
        }
        char *out = arena_alloc(p->a, n + 1);
        if (!out) {
            fail(p, f->line, "out of memory");
            return nullptr;
        }
        size_t w = 0;
        for (size_t j = start; j < k; j++) {
            out[w++] = f->s[j];
            if (f->s[j] == '\'')
                j++; /* skip the second quote of the pair */
        }
        out[w] = '\0';
        f->i   = k + 1;
        return scalar_new(p, out, w, true, f->line);
    }
    fail(p, f->line, "unterminated single-quoted scalar");
    return nullptr;
}

static yaml_node *flow_plain(flow *f)
{
    size_t start = f->i;
    while (f->i < f->len) {
        char c = f->s[f->i];
        if (c == ',' || c == '}' || c == ']')
            break;
        f->i++;
    }
    size_t end = f->i;
    while (end > start && is_space(f->s[end - 1]))
        end--;
    if (end == start) {
        fail(f->p, f->line, "empty value in a flow collection");
        return nullptr;
    }
    if (f->s[start] == '&' || f->s[start] == '*' || f->s[start] == '!') {
        fail(f->p, f->line,
             "anchors, aliases and tags are not supported; quote the value if it is literal");
        return nullptr;
    }
    char *s = arena_strndup(f->p->a, f->s + start, end - start);
    if (!s) {
        fail(f->p, f->line, "out of memory");
        return nullptr;
    }
    return scalar_new(f->p, s, end - start, false, f->line);
}

static const char *flow_key(flow *f)
{
    yaml_node *n = nullptr;
    flow_skip_space(f);
    if (f->i < f->len && f->s[f->i] == '"')
        n = flow_dquote(f);
    else if (f->i < f->len && f->s[f->i] == '\'')
        n = flow_squote(f);
    else {
        size_t start = f->i;
        while (f->i < f->len && f->s[f->i] != ':' && f->s[f->i] != ',' && f->s[f->i] != '}')
            f->i++;
        size_t end = f->i;
        while (end > start && is_space(f->s[end - 1]))
            end--;
        if (end == start) {
            fail(f->p, f->line, "empty key in a flow map");
            return nullptr;
        }
        char *s = arena_strndup(f->p->a, f->s + start, end - start);
        if (!s) {
            fail(f->p, f->line, "out of memory");
            return nullptr;
        }
        return s;
    }
    return n ? n->u.scalar.s : nullptr;
}

static yaml_node *flow_map(flow *f, int depth)
{
    yaml_node *m = node_new(f->p, YAML_MAP, f->line);
    if (!m)
        return nullptr;
    f->i++; /* past '{' */

    flow_skip_space(f);
    if (f->i < f->len && f->s[f->i] == '}') {
        f->i++;
        return m;
    }

    for (;;) {
        const char *key = flow_key(f);
        if (!key)
            return nullptr;
        flow_skip_space(f);
        if (f->i >= f->len || f->s[f->i] != ':') {
            fail(f->p, f->line, "expected ':' after \"%s\" in a flow map", key);
            return nullptr;
        }
        f->i++;
        flow_skip_space(f);

        yaml_node *v = flow_value(f, depth + 1);
        if (!v)
            return nullptr;
        if (!map_put(f->p, m, key, v, f->line))
            return nullptr;

        flow_skip_space(f);
        if (f->i < f->len && f->s[f->i] == ',') {
            f->i++;
            flow_skip_space(f);
            /* Allow a trailing comma: "{a: 1, }". */
            if (f->i < f->len && f->s[f->i] == '}') {
                f->i++;
                return m;
            }
            continue;
        }
        if (f->i < f->len && f->s[f->i] == '}') {
            f->i++;
            return m;
        }
        fail(f->p, f->line, "expected ',' or '}' in a flow map");
        return nullptr;
    }
}

static yaml_node *flow_seq(flow *f, int depth)
{
    yaml_node *s = node_new(f->p, YAML_SEQ, f->line);
    if (!s)
        return nullptr;
    f->i++; /* past '[' */

    flow_skip_space(f);
    if (f->i < f->len && f->s[f->i] == ']') {
        f->i++;
        return s;
    }

    for (;;) {
        yaml_node *v = flow_value(f, depth + 1);
        if (!v)
            return nullptr;
        if (!seq_push(f->p, s, v, f->line))
            return nullptr;

        flow_skip_space(f);
        if (f->i < f->len && f->s[f->i] == ',') {
            f->i++;
            flow_skip_space(f);
            if (f->i < f->len && f->s[f->i] == ']') {
                f->i++;
                return s;
            }
            continue;
        }
        if (f->i < f->len && f->s[f->i] == ']') {
            f->i++;
            return s;
        }
        fail(f->p, f->line, "expected ',' or ']' in a flow sequence");
        return nullptr;
    }
}

static yaml_node *flow_value(flow *f, int depth)
{
    if (depth > YAML_MAX_DEPTH) {
        fail(f->p, f->line, "nesting deeper than %d levels", YAML_MAX_DEPTH);
        return nullptr;
    }
    flow_skip_space(f);
    if (f->i >= f->len) {
        fail(f->p, f->line, "value expected");
        return nullptr;
    }
    switch (f->s[f->i]) {
    case '{': return flow_map(f, depth);
    case '[': return flow_seq(f, depth);
    case '"': return flow_dquote(f);
    case '\'': return flow_squote(f);
    default: return flow_plain(f);
    }
}

/* Parses one line's worth of value text: a flow collection, a quoted scalar or
 * a plain scalar running to the end of the line. */
static yaml_node *parse_inline(yparser *p, const char *s, size_t len, int line, int depth)
{
    flow f = { .p = p, .s = s, .len = len, .i = 0, .line = line };
    flow_skip_space(&f);
    if (f.i >= f.len) {
        fail(p, line, "value expected");
        return nullptr;
    }

    yaml_node *n = nullptr;
    switch (f.s[f.i]) {
    case '{': n = flow_map(&f, depth); break;
    case '[': n = flow_seq(&f, depth); break;
    case '"': n = flow_dquote(&f); break;
    case '\'': n = flow_squote(&f); break;
    default: {
        /* A plain scalar owns the rest of the line, commas and all, so that
         * "message: hello, world" behaves the way it reads. */
        size_t end = f.len;
        while (end > f.i && is_space(f.s[end - 1]))
            end--;
        /* Read as text these would be a URL of "*loki" that -t accepts and
         * the sink refuses to start with. */
        if (end > f.i && (f.s[f.i] == '&' || f.s[f.i] == '*' || f.s[f.i] == '!')) {
            fail(p, line,
                 "anchors, aliases and tags are not supported; quote the value if it is literal");
            return nullptr;
        }
        char *v = arena_strndup(p->a, f.s + f.i, end - f.i);
        if (!v) {
            fail(p, line, "out of memory");
            return nullptr;
        }
        return scalar_new(p, v, end - f.i, false, line);
    }
    }
    if (!n)
        return nullptr;

    flow_skip_space(&f);
    if (f.i != f.len) {
        fail(p, line, "trailing text after a value");
        return nullptr;
    }
    return n;
}

/* -------------------------------------------------------- block parser -- */

/* Finds the ':' that separates a key from its value: the first one that is
 * followed by a space or ends the line, skipping quoted regions and anything
 * inside a flow collection. Returns SIZE_MAX when the line is not a map entry. */
static size_t key_colon(const char *s, size_t len)
{
    bool in_sq = false, in_dq = false;
    int  flow_depth = 0;

    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (in_dq) {
            if (c == '\\' && i + 1 < len)
                i++;
            else if (c == '"')
                in_dq = false;
        } else if (in_sq) {
            if (c == '\'')
                in_sq = false;
        } else if (c == '"') {
            in_dq = true;
        } else if (c == '\'') {
            in_sq = true;
        } else if (c == '{' || c == '[') {
            flow_depth++;
        } else if (c == '}' || c == ']') {
            if (flow_depth > 0)
                flow_depth--;
        } else if (c == ':' && flow_depth == 0) {
            if (i + 1 == len || is_space(s[i + 1]))
                return i;
        }
    }
    return SIZE_MAX;
}

static bool is_seq_text(const char *s, size_t len)
{
    return len > 0 && s[0] == '-' && (len == 1 || is_space(s[1]));
}

static bool is_seq_line(const yline *l)
{
    return is_seq_text(l->text, l->len);
}

static yaml_node *parse_block(yparser *p, int indent, int depth);

/* Reads the value that belongs to a key or a sequence dash: either the rest of
 * the current line, or the indented block that follows it. */
static yaml_node *parse_value_after(yparser *p, const char *rest, size_t rest_len, int line,
                                    int indent, int depth)
{
    if (rest_len > 0)
        return parse_inline(p, rest, rest_len, line, depth);

    if (p->pos < p->count && p->lines[p->pos].indent > indent)
        return parse_block(p, p->lines[p->pos].indent, depth + 1);

    /* "key:" with nothing under it is an explicit empty value. */
    return scalar_new(p, "", 0, false, line);
}

static yaml_node *parse_map(yparser *p, int indent, int depth)
{
    yaml_node *m = node_new(p, YAML_MAP, p->lines[p->pos].line);
    if (!m)
        return nullptr;

    while (p->pos < p->count) {
        yline *l = &p->lines[p->pos];
        if (l->indent < indent)
            break;
        if (l->indent > indent) {
            fail(p, l->line, "unexpected indentation (expected %d spaces, found %d)", indent,
                 l->indent);
            return nullptr;
        }
        if (is_seq_line(l)) {
            fail(p, l->line, "sequence entry where a \"key: value\" was expected");
            return nullptr;
        }

        size_t colon = key_colon(l->text, l->len);
        if (colon == SIZE_MAX) {
            fail(p, l->line, "expected \"key: value\"");
            return nullptr;
        }

        size_t key_end = colon;
        while (key_end > 0 && is_space(l->text[key_end - 1]))
            key_end--;
        if (key_end == 0) {
            fail(p, l->line, "empty key");
            return nullptr;
        }

        const char *kstart = l->text;
        size_t      klen   = key_end;
        if (klen >= 2 && ((kstart[0] == '"' && kstart[klen - 1] == '"') ||
                          (kstart[0] == '\'' && kstart[klen - 1] == '\''))) {
            kstart++;
            klen -= 2;
        }
        char *key = arena_strndup(p->a, kstart, klen);
        if (!key) {
            fail(p, l->line, "out of memory");
            return nullptr;
        }

        const char *rest     = l->text + colon + 1;
        size_t      rest_len = l->len - colon - 1;
        while (rest_len > 0 && is_space(*rest)) {
            rest++;
            rest_len--;
        }
        int line = l->line;
        p->pos++;

        yaml_node *v = parse_value_after(p, rest, rest_len, line, indent, depth);
        if (!v || !map_put(p, m, key, v, line))
            return nullptr;
    }
    return m;
}

static yaml_node *parse_seq(yparser *p, int indent, int depth)
{
    yaml_node *s = node_new(p, YAML_SEQ, p->lines[p->pos].line);
    if (!s)
        return nullptr;

    while (p->pos < p->count) {
        yline *l = &p->lines[p->pos];
        if (l->indent < indent)
            break;
        if (l->indent > indent) {
            fail(p, l->line, "unexpected indentation (expected %d spaces, found %d)", indent,
                 l->indent);
            return nullptr;
        }
        if (!is_seq_line(l))
            break;

        /* Skip the dash and the space after it. What remains is treated as a
         * line starting at that column, so "- key: value" with more keys
         * aligned under "key" parses as an ordinary nested map. */
        size_t off = 1;
        while (off < l->len && is_space(l->text[off]))
            off++;

        int line = l->line;
        if (off >= l->len) {
            /* A bare "-": the item is whatever is indented beneath it. */
            p->pos++;
            yaml_node *item = parse_value_after(p, nullptr, 0, line, indent, depth);
            if (!item || !seq_push(p, s, item, line))
                return nullptr;
            continue;
        }

        const char *rest     = l->text + off;
        size_t      rest_len = l->len - off;
        int         col      = l->indent + (int)off;

        yaml_node *item;
        if (key_colon(rest, rest_len) != SIZE_MAX || is_seq_text(rest, rest_len)) {
            /* Rewrite the line in place and let the block parsers handle it. */
            l->text   = rest;
            l->len    = rest_len;
            l->indent = col;
            item      = parse_block(p, col, depth + 1);
        } else {
            p->pos++;
            item = parse_inline(p, rest, rest_len, line, depth);
        }
        if (!item || !seq_push(p, s, item, line))
            return nullptr;
    }
    return s;
}

static yaml_node *parse_block(yparser *p, int indent, int depth)
{
    if (depth > YAML_MAX_DEPTH) {
        fail(p, p->pos < p->count ? p->lines[p->pos].line : 0, "nesting deeper than %d levels",
             YAML_MAX_DEPTH);
        return nullptr;
    }
    if (p->pos >= p->count)
        return node_new(p, YAML_MAP, 0);

    return is_seq_line(&p->lines[p->pos]) ? parse_seq(p, indent, depth)
                                          : parse_map(p, indent, depth);
}

/* ----------------------------------------------------------- entry point -- */

yaml_node *yaml_parse(arena *a, const char *text, size_t len, yaml_error *err)
{
    yaml_error local;
    if (!err)
        err = &local;
    err->msg[0] = '\0';
    err->line   = 0;

    /* A NUL anywhere in the document is a corrupt file, and one that is let
     * through stops being harmless immediately: every scalar records both a
     * length and a terminator, and from the NUL onwards those two disagree.
     * map_put compares keys with strcmp while the binder reports unknown ones
     * by length, so two keys differing only after a NUL are one key to the
     * duplicate check and two to everything else -- which is a way to put a
     * setting into a config that nothing will report as unrecognised.
     *
     * Found by fuzzing, which is the only way anybody was ever going to type
     * this. */
    /* A byte-order mark, which Windows editors add and which is invisible
     * afterwards. Left in place it becomes part of the first key, so the whole
     * first section is reported as an unrecognised setting whose name renders
     * perfectly in the error message. The same concession the CRLF handling
     * below makes, for the same journey. */
    if (len >= 3 && memcmp(text, "\xEF\xBB\xBF", 3) == 0) {
        text += 3;
        len -= 3;
    }

    const char *nul = memchr(text, '\0', len);
    if (nul) {
        int line = 1;
        for (const char *c = text; c < nul; c++)
            if (*c == '\n')
                line++;
        snprintf(err->msg, sizeof(err->msg), "the document contains a NUL byte");
        err->line = line;
        return nullptr;
    }

    yparser p = { .a = a, .err = err };
    if (!split_lines(&p, text, len))
        return nullptr;

    if (p.count == 0) {
        yaml_node *empty = node_new(&p, YAML_MAP, 0);
        return p.failed ? nullptr : empty;
    }

    /* A leading "---" is common enough in Kubernetes manifests to accept, even
     * though multiple documents are not supported. */
    if (p.lines[0].len == 3 && memcmp(p.lines[0].text, "---", 3) == 0)
        p.pos = 1;

    if (p.pos >= p.count) {
        yaml_node *empty = node_new(&p, YAML_MAP, 0);
        return p.failed ? nullptr : empty;
    }

    int        indent = p.lines[p.pos].indent;
    yaml_node *root   = parse_block(&p, indent, 0);
    if (p.failed)
        return nullptr;

    if (p.pos != p.count) {
        const yline *l = &p.lines[p.pos];
        if (l->len == 3 && memcmp(l->text, "---", 3) == 0)
            fail(&p, l->line, "multiple documents are not supported");
        else
            fail(&p, l->line, "unexpected content");
        return nullptr;
    }
    return root;
}

/* ------------------------------------------------------------ accessors -- */

yaml_node *yaml_map_get(yaml_node *n, const char *key)
{
    if (!n || n->kind != YAML_MAP)
        return nullptr;
    for (yaml_pair *e = n->u.map.first; e; e = e->next) {
        if (strcmp(e->key, key) == 0) {
            e->used = true;
            return e->value;
        }
    }
    return nullptr;
}

bool yaml_unused_key(const yaml_node *n, const char **out_key, int *out_line)
{
    if (!n || n->kind != YAML_MAP)
        return false;
    for (const yaml_pair *e = n->u.map.first; e; e = e->next) {
        if (e->used)
            continue;
        if (out_key)
            *out_key = e->key;
        if (out_line)
            *out_line = e->line;
        return true;
    }
    return false;
}

bool yaml_as_string(const yaml_node *n, const char **out)
{
    if (!n || n->kind != YAML_SCALAR)
        return false;
    *out = n->u.scalar.s;
    return true;
}

bool yaml_as_bool(const yaml_node *n, bool *out)
{
    const char *s;
    if (!yaml_as_string(n, &s))
        return false;
    if (strcmp(s, "true") == 0 || strcmp(s, "yes") == 0 || strcmp(s, "on") == 0) {
        *out = true;
        return true;
    }
    if (strcmp(s, "false") == 0 || strcmp(s, "no") == 0 || strcmp(s, "off") == 0) {
        *out = false;
        return true;
    }
    return false;
}

bool yaml_as_u64(const yaml_node *n, uint64_t *out)
{
    const char *s;
    if (!yaml_as_string(n, &s) || !*s)
        return false;

    uint64_t v     = 0;
    bool     digit = false;
    for (const char *p = s; *p; p++) {
        if (*p == '_')
            continue; /* 1_000_000 is legal YAML and readable in a config */
        if (*p < '0' || *p > '9')
            return false;
        if (v > (UINT64_MAX - 9) / 10)
            return false;
        v     = v * 10 + (uint64_t)(*p - '0');
        digit = true;
    }
    if (!digit)
        return false; /* "_" alone is not zero */
    *out = v;
    return true;
}

bool yaml_as_size(const yaml_node *n, uint64_t *out)
{
    const char *s;
    if (!yaml_as_string(n, &s))
        return false;
    return parse_size(s, out);
}

bool yaml_as_duration(const yaml_node *n, uint64_t *out)
{
    const char *s;
    if (!yaml_as_string(n, &s))
        return false;
    return parse_duration(s, out);
}

const char *yaml_kind_name(yaml_kind k)
{
    switch (k) {
    case YAML_SCALAR: return "a value";
    case YAML_MAP: return "a map";
    case YAML_SEQ: return "a list";
    }
    return "?";
}
