#include "json.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    arena      *a;
    const char *s;
    size_t      len;
    size_t      i;
    bool        failed;
    /* Storage the next value_new() takes instead of allocating its own, so an
     * object's member and that member's value come out of one arena_alloc
     * rather than two. Set immediately before the parse_value() that should
     * use it and cleared by whoever set it, so it can never be inherited by a
     * recursive call that did not ask for it. */
    json_value *pending;
} jparser;

/* A member and its value, adjacent, which is the whole point: the two are
 * always allocated together and always live and die together. */
typedef struct {
    json_member m;
    json_value  v;
} member_slot;

static json_value *parse_value(jparser *p, int depth);

static json_value *value_new(jparser *p, json_kind kind)
{
    /* Not calloc: a node is allocated for every value of every line, and
     * zeroing the whole union was a visible slice of the parse. The
     * aggregate kinds start their arm empty here because their parsers
     * append into it; every scalar parser writes its arm whole before the
     * node is returned to anybody. */
    json_value *v = p->pending;
    if (v)
        p->pending = nullptr;
    else
        v = arena_alloc(p->a, sizeof(*v));
    if (!v) {
        p->failed = true;
        return nullptr;
    }
    v->kind = kind;
    switch (kind) {
    case JSON_OBJECT:
        v->u.obj.first = nullptr;
        v->u.obj.last  = nullptr;
        v->u.obj.count = 0;
        break;
    case JSON_ARRAY:
        v->u.arr.items = nullptr;
        v->u.arr.count = 0;
        v->u.arr.cap   = 0;
        break;
    default:
        break;
    }
    return v;
}

static void skip_ws(jparser *p)
{
    while (p->i < p->len) {
        char c = p->s[p->i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
            p->i++;
        else
            break;
    }
}

static bool literal(jparser *p, const char *word, size_t n)
{
    if (p->len - p->i < n || memcmp(p->s + p->i, word, n) != 0)
        return false;
    p->i += n;
    return true;
}

/* ---------------------------------------------------------------- string -- */

static int hex4(const char *s, uint32_t *out)
{
    uint32_t v = 0;
    for (int k = 0; k < 4; k++) {
        char     c = s[k];
        uint32_t d;
        if (c >= '0' && c <= '9')
            d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f')
            d = (uint32_t)(c - 'a') + 10;
        else if (c >= 'A' && c <= 'F')
            d = (uint32_t)(c - 'A') + 10;
        else
            return -1;
        v = v * 16 + d;
    }
    *out = v;
    return 0;
}

static size_t utf8_len(uint32_t cp)
{
    if (cp < 0x80)
        return 1;
    if (cp < 0x800)
        return 2;
    if (cp < 0x10000)
        return 3;
    return 4;
}

static size_t utf8_encode(uint32_t cp, char *out)
{
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

/* Scans a string starting at the opening quote and copies it, unescaped, into
 * the arena. The scan happens twice -- once to size the copy, once to fill it
 * -- which costs a second pass but keeps the allocation exact, and exactness is
 * what makes an arena that is reset per line stay small. */
/* Eight bytes of a string span at a time.
 *
 * A JSON string ends at one of three classes of byte -- the closing quote, a
 * backslash, or a control character -- and the byte loop below tests all
 * three per byte. These test a whole word for all three at once, in the usual
 * way: a lane whose value is what we are hunting borrows into its own high
 * bit, and nothing else does.
 *
 * The one wrinkle is that a borrow can cross into the next lane, so a lane
 * can light up because the lane *below* it matched. That can only ever add a
 * bit above a real one, never below, so the lowest set lane is always a true
 * match -- which is the only thing read out of the mask. */
static constexpr unsigned long long SWAR_ONES  = 0x0101010101010101ull;
static constexpr unsigned long long SWAR_HIGHS = 0x8080808080808080ull;

static inline uint64_t swar_has_byte(uint64_t v, unsigned char c)
{
    uint64_t x = v ^ (SWAR_ONES * c);
    return (x - SWAR_ONES) & ~x & SWAR_HIGHS;
}

static inline uint64_t swar_has_less(uint64_t v, unsigned char n)
{
    return (v - SWAR_ONES * n) & ~v & SWAR_HIGHS;
}

/* Which byte of the word ended the span. Only meaningful for a non-zero mask. */
static inline size_t swar_first(uint64_t mask)
{
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return (size_t)(__builtin_clzll(mask) >> 3);
#else
    return (size_t)(__builtin_ctzll(mask) >> 3);
#endif
}

/* Where the span starting at s[from] ends: the first quote, backslash or
 * control byte at or after it, or stop when the window holds none of them.
 * Words while there is a word left, then single bytes for the tail that
 * cannot fill one -- and the word that finds something has already said
 * where, so nothing is walked twice. */
static size_t span_scan(const char *s, size_t from, size_t stop)
{
    while (stop - from >= sizeof(uint64_t)) {
        uint64_t v;
        memcpy(&v, s + from, sizeof(v));
        uint64_t m = swar_has_byte(v, '"') | swar_has_byte(v, '\\') | swar_has_less(v, 0x20);
        if (m)
            return from + swar_first(m);
        from += sizeof(uint64_t);
    }
    while (from < stop) {
        unsigned char c = (unsigned char)s[from];
        if (c == '"' || c == '\\' || c < 0x20)
            break;
        from++;
    }
    return from;
}

static bool parse_string(jparser *p, const char **out, size_t *out_len)
{
    if (p->i >= p->len || p->s[p->i] != '"')
        return false;
    size_t start = p->i + 1;

    /* Two regimes, decided by where the string ends. A short string -- every
     * key, "info", most values -- closes within a couple of dozen bytes,
     * where memchr's setup costs more than the walk it replaces: the window
     * below resolves it, a word at a time, falling to single bytes only for
     * the tail that will not fill one. A long one -- a stack trace shipped
     * as a JSON string -- is worth two memchr sweeps and a one-compare range
     * check instead of a byte-state machine. Either way a clean string is
     * borrowed and nothing is copied; anything carrying a backslash falls
     * through to the decoding walk, which then always copies, because every
     * escape consumes at least two input bytes and produces at most one
     * code point. */
    /* pstop is bounded by p->len, so the wide loads inside span_scan never
     * reach a byte a plain walk would not have. */
    const bool windowed = start + 24 < p->len;
    size_t     pstop    = windowed ? start + 24 : p->len;
    size_t     probe    = span_scan(p->s, start, pstop);
    if (probe < pstop && p->s[probe] == '"') { /* short and clean: borrow */
        p->i     = probe + 1;
        *out     = p->s + start;
        *out_len = probe - start;
        return true;
    }
    if (probe == pstop && windowed) {
        /* Long: the window held no quote, escape or control byte; hunt the
         * quote from here with memchr. A backslash before it would be the
         * only thing able to escape it, so a second memchr settles that. */
        const char *close = memchr(p->s + probe, '"', p->len - probe);
        if (!close)
            return false; /* unterminated */
        size_t span_end = (size_t)(close - p->s);
        if (!memchr(p->s + probe, '\\', span_end - probe)) {
            const unsigned char *b = (const unsigned char *)p->s;
            for (size_t j = probe; j < span_end; j++)
                if (b[j] < 0x20)
                    return false; /* raw control characters are not legal */
            p->i     = span_end + 1;
            *out     = p->s + start;
            *out_len = span_end - start;
            return true;
        }
    }

    size_t need = 0;
    size_t k    = start;
    for (; k < p->len && p->s[k] != '"'; k++) {
        unsigned char c = (unsigned char)p->s[k];
        if (c < 0x20)
            return false; /* raw control characters are not legal in JSON */
        if (c != '\\') {
            need++;
            continue;
        }
        if (++k >= p->len)
            return false;
        switch (p->s[k]) {
        case '"': case '\\': case '/': case 'b':
        case 'f': case 'n': case 'r': case 't':
            need++;
            break;
        case 'u': {
            if (k + 4 >= p->len)
                return false;
            uint32_t cp;
            if (hex4(p->s + k + 1, &cp) != 0)
                return false;
            k += 4;
            if (cp >= 0xD800 && cp < 0xDC00 && k + 6 < p->len && p->s[k + 1] == '\\' &&
                p->s[k + 2] == 'u') {
                uint32_t lo;
                if (hex4(p->s + k + 3, &lo) == 0 && lo >= 0xDC00 && lo < 0xE000) {
                    k += 6;
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                }
            }
            /* A lone surrogate cannot be encoded; it becomes U+FFFD, three
             * bytes, which is also the widest of the small cases. */
            need += (cp >= 0xD800 && cp < 0xE000) ? 3 : utf8_len(cp); /* U+FFFD is 3 */
            break;
        }
        default:
            return false;
        }
    }
    if (k >= p->len)
        return false; /* unterminated */

    /* Escapes, whose decoded bytes exist nowhere but here. */
    char *dst = arena_alloc(p->a, need + 1);
    if (!dst) {
        p->failed = true;
        return false;
    }

    size_t w = 0;

    for (size_t j = start; j < k; j++) {
        if (p->s[j] != '\\') {
            dst[w++] = p->s[j];
            continue;
        }
        char e = p->s[++j];
        switch (e) {
        case '"': dst[w++] = '"'; break;
        case '\\': dst[w++] = '\\'; break;
        case '/': dst[w++] = '/'; break;
        case 'b': dst[w++] = '\b'; break;
        case 'f': dst[w++] = '\f'; break;
        case 'n': dst[w++] = '\n'; break;
        case 'r': dst[w++] = '\r'; break;
        case 't': dst[w++] = '\t'; break;
        case 'u': {
            uint32_t cp;
            /* The measuring pass above rejected any \u not followed by four
             * hex digits, so this cannot fail. Checking anyway, because "cannot
             * fail" here means "two passes over the same bytes agree", and the
             * cost of not relying on that is one branch on a path that has
             * already read them. Unchecked, a disagreement is a read of an
             * uninitialised cp rather than a rejected line. */
            if (hex4(p->s + j + 1, &cp) != 0)
                return false;
            j += 4;
            if (cp >= 0xD800 && cp < 0xDC00 && j + 6 < p->len && p->s[j + 1] == '\\' &&
                p->s[j + 2] == 'u') {
                uint32_t lo;
                if (hex4(p->s + j + 3, &lo) == 0 && lo >= 0xDC00 && lo < 0xE000) {
                    j += 6;
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                }
            }
            if (cp >= 0xD800 && cp < 0xE000)
                cp = 0xFFFD;
            w += utf8_encode(cp, dst + w);
            break;
        }
        default: break; /* unreachable: the sizing pass rejected it */
        }
    }
    dst[w] = '\0';

    p->i     = k + 1;
    *out     = dst;
    *out_len = w;
    return true;
}

/* ---------------------------------------------------------------- number -- */

/* The integer an all-digit span denotes, or false if it does not fit in an
 * int64_t. Read from the span rather than handed to strtoll on a copy: the
 * text is borrowed from the input and has no terminator, and a bounded digit
 * loop says exactly what "did not fit" means without going through errno. */
static bool int_from_span(const char *s, size_t n, int64_t *out)
{
    size_t i   = 0;
    bool   neg = false;

    if (i < n && s[i] == '-') {
        neg = true;
        i++;
    }
    if (i >= n)
        return false;

    uint64_t v = 0;
    for (; i < n; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        uint64_t d = (uint64_t)(s[i] - '0');
        if (v > (UINT64_MAX - d) / 10)
            return false;
        v = v * 10 + d;
    }

    /* INT64_MIN is one past the magnitude the positive range holds. */
    if (neg) {
        if (v > (uint64_t)INT64_MAX + 1u)
            return false;
        *out = v == (uint64_t)INT64_MAX + 1u ? INT64_MIN : -(int64_t)v;
    } else {
        if (v > (uint64_t)INT64_MAX)
            return false;
        *out = (int64_t)v;
    }
    return true;
}

static json_value *parse_number(jparser *p)
{
    size_t start = p->i;
    if (p->i < p->len && p->s[p->i] == '-')
        p->i++;

    if (p->i >= p->len || p->s[p->i] < '0' || p->s[p->i] > '9')
        return nullptr;
    if (p->s[p->i] == '0')
        p->i++;
    else
        while (p->i < p->len && p->s[p->i] >= '0' && p->s[p->i] <= '9')
            p->i++;

    bool is_int = true;
    if (p->i < p->len && p->s[p->i] == '.') {
        is_int = false;
        p->i++;
        if (p->i >= p->len || p->s[p->i] < '0' || p->s[p->i] > '9')
            return nullptr;
        while (p->i < p->len && p->s[p->i] >= '0' && p->s[p->i] <= '9')
            p->i++;
    }
    if (p->i < p->len && (p->s[p->i] == 'e' || p->s[p->i] == 'E')) {
        is_int = false;
        p->i++;
        if (p->i < p->len && (p->s[p->i] == '+' || p->s[p->i] == '-'))
            p->i++;
        if (p->i >= p->len || p->s[p->i] < '0' || p->s[p->i] > '9')
            return nullptr;
        while (p->i < p->len && p->s[p->i] >= '0' && p->s[p->i] <= '9')
            p->i++;
    }

    size_t      n   = p->i - start;
    const char *raw = p->s + start;

    json_value *v = value_new(p, JSON_NUMBER);
    if (!v)
        return nullptr;
    v->u.num.raw     = raw;
    v->u.num.raw_len = n;
    /* Written on every path: the node is no longer zeroed at birth, so a
     * float leaving is_int untouched would leave it as garbage. */
    v->u.num.is_int = is_int && int_from_span(raw, n, &v->u.num.i);
    return v;
}

double json_number_double(const json_value *v)
{
    if (!v || v->kind != JSON_NUMBER)
        return 0.0;

    /* strtod needs a terminator and the number's text is borrowed from the
     * input, which has none. A double's text is short; anything longer than
     * this is not a number a log line meant, and strtod stops reading long
     * before the end of it anyway. */
    char   text[64];
    size_t n = v->u.num.raw_len < sizeof(text) - 1 ? v->u.num.raw_len : sizeof(text) - 1;
    memcpy(text, v->u.num.raw, n);
    text[n] = '\0';
    return strtod(text, nullptr);
}

/* --------------------------------------------------------------- values -- */

static json_value *parse_array(jparser *p, int depth)
{
    json_value *v = value_new(p, JSON_ARRAY);
    if (!v)
        return nullptr;
    p->i++; /* '[' */

    skip_ws(p);
    if (p->i < p->len && p->s[p->i] == ']') {
        p->i++;
        return v;
    }

    for (;;) {
        json_value *item = parse_value(p, depth + 1);
        if (!item)
            return nullptr;

        if (v->u.arr.count == v->u.arr.cap) {
            uint32_t     cap = v->u.arr.cap ? v->u.arr.cap * 2 : 8;
            json_value **arr = arena_alloc(p->a, (size_t)cap * sizeof(*arr));
            if (!arr) {
                p->failed = true;
                return nullptr;
            }
            if (v->u.arr.count)
                memcpy(arr, v->u.arr.items, v->u.arr.count * sizeof(*arr));
            v->u.arr.items = arr;
            v->u.arr.cap   = cap;
        }
        v->u.arr.items[v->u.arr.count++] = item;

        skip_ws(p);
        if (p->i < p->len && p->s[p->i] == ',') {
            p->i++;
            skip_ws(p);
            continue;
        }
        if (p->i < p->len && p->s[p->i] == ']') {
            p->i++;
            return v;
        }
        return nullptr;
    }
}

static json_value *parse_object(jparser *p, int depth)
{
    json_value *v = value_new(p, JSON_OBJECT);
    if (!v)
        return nullptr;
    p->i++; /* '{' */

    skip_ws(p);
    if (p->i < p->len && p->s[p->i] == '}') {
        p->i++;
        return v;
    }

    for (;;) {
        skip_ws(p);
        const char *key;
        size_t      key_len;
        if (!parse_string(p, &key, &key_len))
            return nullptr;

        skip_ws(p);
        if (p->i >= p->len || p->s[p->i] != ':')
            return nullptr;
        p->i++;

        member_slot *slot = arena_alloc(p->a, sizeof(*slot));
        if (!slot) {
            p->failed = true;
            return nullptr;
        }

        /* Offered to the value about to be parsed. A scalar takes it; a nested
         * object or array takes it too, for its own node, and allocates its
         * children as it goes. Cleared here either way -- an arm that failed
         * before value_new() must not leave it for somebody else. */
        p->pending        = &slot->v;
        json_value *val   = parse_value(p, depth + 1);
        p->pending        = nullptr;
        if (!val)
            return nullptr;

        json_member *m = &slot->m;
        m->key     = key;
        m->key_len = key_len;
        m->value   = val;
        m->next    = nullptr;
        if (v->u.obj.last)
            v->u.obj.last->next = m;
        else
            v->u.obj.first = m;
        v->u.obj.last = m;
        v->u.obj.count++;

        skip_ws(p);
        if (p->i < p->len && p->s[p->i] == ',') {
            p->i++;
            continue;
        }
        if (p->i < p->len && p->s[p->i] == '}') {
            p->i++;
            return v;
        }
        return nullptr;
    }
}

static json_value *parse_value(jparser *p, int depth)
{
    if (depth > JSON_MAX_DEPTH) {
        p->failed = true;
        return nullptr;
    }
    skip_ws(p);
    if (p->i >= p->len)
        return nullptr;

    switch (p->s[p->i]) {
    case '{':
        return parse_object(p, depth);
    case '[':
        return parse_array(p, depth);
    case '"': {
        const char *s;
        size_t      n;
        if (!parse_string(p, &s, &n))
            return nullptr;
        json_value *v = value_new(p, JSON_STRING);
        if (!v)
            return nullptr;
        v->u.str.s   = s;
        v->u.str.len = n;
        return v;
    }
    case 't':
        if (!literal(p, "true", 4))
            return nullptr;
        {
            json_value *v = value_new(p, JSON_BOOL);
            if (v)
                v->u.b = true;
            return v;
        }
    case 'f':
        if (!literal(p, "false", 5))
            return nullptr;
        {
            json_value *v = value_new(p, JSON_BOOL);
            if (v)
                v->u.b = false;
            return v;
        }
    case 'n':
        return literal(p, "null", 4) ? value_new(p, JSON_NULL) : nullptr;
    default:
        return parse_number(p);
    }
}

json_value *json_parse(arena *a, const char *text, size_t len)
{
    jparser p = { .a = a, .s = text, .len = len };

    json_value *v = parse_value(&p, 0);
    if (!v)
        return nullptr;
    skip_ws(&p);
    return p.i == p.len ? v : nullptr; /* trailing bytes mean it was not JSON */
}

json_value *json_parse_object(arena *a, const char *text, size_t len)
{
    /* Cheap rejection first: the overwhelming majority of log lines are not
     * JSON at all, and it is not worth entering the parser to learn that. */
    size_t i = 0;
    while (i < len && (text[i] == ' ' || text[i] == '\t'))
        i++;
    if (i >= len || text[i] != '{')
        return nullptr;

    json_value *v = json_parse(a, text, len);
    return (v && v->kind == JSON_OBJECT) ? v : nullptr;
}

const json_value *json_object_get(const json_value *v, const char *key)
{
    if (!v || v->kind != JSON_OBJECT)
        return nullptr;
    size_t n = strlen(key);
    for (const json_member *m = v->u.obj.first; m; m = m->next) {
        if (m->key_len == n && memcmp(m->key, key, n) == 0)
            return m->value;
    }
    return nullptr;
}

/* ---------------------------------------------------------------- writer -- */

int json_write_string(buf *b, const char *s, size_t len)
{
    if (buf_putc(b, '"') != 0 || buf_append_json_escaped(b, s, len) != 0)
        return -1;
    return buf_putc(b, '"');
}

int json_write(buf *b, const json_value *v)
{
    if (!v)
        return buf_puts(b, "null");

    switch (v->kind) {
    case JSON_NULL:
        return buf_puts(b, "null");
    case JSON_BOOL:
        return buf_puts(b, v->u.b ? "true" : "false");
    case JSON_NUMBER:
        return buf_append(b, v->u.num.raw, v->u.num.raw_len);
    case JSON_STRING:
        return json_write_string(b, v->u.str.s, v->u.str.len);
    case JSON_ARRAY:
        if (buf_putc(b, '[') != 0)
            return -1;
        for (uint32_t i = 0; i < v->u.arr.count; i++) {
            if (i && buf_putc(b, ',') != 0)
                return -1;
            if (json_write(b, v->u.arr.items[i]) != 0)
                return -1;
        }
        return buf_putc(b, ']');
    case JSON_OBJECT:
        if (buf_putc(b, '{') != 0)
            return -1;
        for (const json_member *m = v->u.obj.first; m; m = m->next) {
            if (m != v->u.obj.first && buf_putc(b, ',') != 0)
                return -1;
            if (json_write_string(b, m->key, m->key_len) != 0 || buf_putc(b, ':') != 0)
                return -1;
            if (json_write(b, m->value) != 0)
                return -1;
        }
        return buf_putc(b, '}');
    }
    return -1;
}

/* ------------------------------------------------------------- borrowed -- */

char *jstr_dup(jstr s)
{
    if (!s.s)
        return nullptr;
    char *p = malloc(s.len + 1);
    if (!p)
        return nullptr;
    memcpy(p, s.s, s.len);
    p[s.len] = '\0';
    return p;
}
