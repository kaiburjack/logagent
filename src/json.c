#include "json.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#elif defined(__x86_64__)
#include <emmintrin.h>
#endif

/* The parser and the scanner share one state struct (json.h). */
typedef json_scan jparser;

/* A member and its value, allocated together. */
typedef struct {
    json_member m;
    json_value  v;
} member_slot;

static json_value *parse_value(jparser *p, int depth);

static json_value *value_new(jparser *p, json_kind kind)
{
    /* Not zeroed, for speed: aggregates start empty here, and every scalar
     * parser writes its whole arm before returning the node. */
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

static inline void skip_ws(jparser *p)
{
    /* Compact JSON has no blanks: one compare settles the common case. */
    if (p->i < p->len && (unsigned char)p->s[p->i] > ' ')
        return;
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

/* The first quote, backslash or control byte in s[from, stop), or stop.
 * Eight bytes at a time, then single bytes for the tail. */
static size_t span_scan(const char *s, size_t from, size_t stop)
{
    while (stop - from >= sizeof(uint64_t)) {
        uint64_t v;
        memcpy(&v, s + from, sizeof(v));
        uint64_t m = swar_has_byte(v, '"') | swar_has_byte(v, '\\') | swar_has_less(v, 0x20);
        if (m) {
            /* Jump to the first lit lane; the byte loop below confirms it
             * (on some byte orders a false lane can come first). */
            from += swar_first(m);
            break;
        }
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

static bool parse_string_rest(jparser *p, size_t start, size_t probe, size_t pstop, bool windowed,
                              const char **out, size_t *out_len);

/* A string from its opening quote. Short strings without escapes (most
 * keys and values) are handled inline; the rest by parse_string_rest. */
static inline bool parse_string(jparser *p, const char **out, size_t *out_len)
{
    if (p->i >= p->len || p->s[p->i] != '"')
        return false;
    size_t start = p->i + 1;

    /* pstop <= p->len, so span_scan's wide loads stay inside the text. */
    const bool windowed = start + 24 < p->len;
    size_t     pstop    = windowed ? start + 24 : p->len;
    size_t     probe    = span_scan(p->s, start, pstop);
    if (probe < pstop && p->s[probe] == '"') { /* short and clean: borrow */
        p->i     = probe + 1;
        *out     = p->s + start;
        *out_len = probe - start;
        return true;
    }
    return parse_string_rest(p, start, probe, pstop, windowed, out, out_len);
}

static bool parse_string_rest(jparser *p, size_t start, size_t probe, size_t pstop, bool windowed,
                              const char **out, size_t *out_len)
{
    /* A long string (the window held no special byte), such as a stack
     * trace: find the quote with mem_find, and if no backslash comes before
     * it, borrow the string after checking for control bytes. */
    if (probe == pstop && windowed) {
        const char *close = mem_find(p->s + probe, '"', p->len - probe);
        if (!close)
            return false; /* unterminated */
        size_t span_end = (size_t)(close - p->s);
        if (!mem_find(p->s + probe, '\\', span_end - probe)) {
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

    /* Escapes: decode into the arena. The pass above measured the exact
     * size, which keeps the per-line arena small. */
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
            /* The measuring pass already checked the digits; checked again
             * so cp is never read uninitialised. */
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
 * int64_t. Not strtoll: the span has no terminator. */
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

/* A number's span and value, without a node; shared by parse_number and the
 * scanner. */
static bool scan_number(jparser *p, json_scalar *out)
{
    size_t start = p->i;
    bool   neg   = false;
    if (p->i < p->len && p->s[p->i] == '-') {
        neg = true;
        p->i++;
    }

    if (p->i >= p->len || p->s[p->i] < '0' || p->s[p->i] > '9')
        return false;
    /* Up to eighteen digits cannot overflow and are summed here; a longer
     * run goes to int_from_span, which checks each step. */
    uint64_t whole  = 0;
    size_t   digits = p->i;
    if (p->s[p->i] == '0')
        p->i++;
    else
        while (p->i < p->len && p->s[p->i] >= '0' && p->s[p->i] <= '9')
            whole = whole * 10 + (uint64_t)(p->s[p->i++] - '0');
    digits = p->i - digits;

    bool is_int = true;
    if (p->i < p->len && p->s[p->i] == '.') {
        is_int = false;
        p->i++;
        if (p->i >= p->len || p->s[p->i] < '0' || p->s[p->i] > '9')
            return false;
        while (p->i < p->len && p->s[p->i] >= '0' && p->s[p->i] <= '9')
            p->i++;
    }
    if (p->i < p->len && (p->s[p->i] == 'e' || p->s[p->i] == 'E')) {
        is_int = false;
        p->i++;
        if (p->i < p->len && (p->s[p->i] == '+' || p->s[p->i] == '-'))
            p->i++;
        if (p->i >= p->len || p->s[p->i] < '0' || p->s[p->i] > '9')
            return false;
        while (p->i < p->len && p->s[p->i] >= '0' && p->s[p->i] <= '9')
            p->i++;
    }

    out->kind   = JSON_NUMBER;
    out->s      = p->s + start;
    out->len    = p->i - start;
    out->nested = nullptr;
    out->i      = 0;
    if (is_int && digits <= 18) {
        out->i      = neg ? -(int64_t)whole : (int64_t)whole;
        out->is_int = true;
    } else {
        out->is_int = is_int && int_from_span(out->s, out->len, &out->i);
    }
    return true;
}

static json_value *parse_number(jparser *p)
{
    json_scalar n;
    if (!scan_number(p, &n))
        return nullptr;
    json_value *v = value_new(p, JSON_NUMBER);
    if (!v)
        return nullptr;
    v->u.num.raw     = n.s;
    v->u.num.raw_len = n.len;
    /* Always written: value_new() does not zero the node. */
    v->u.num.is_int = n.is_int;
    v->u.num.i      = n.i;
    return v;
}

double json_number_text_double(const char *raw, size_t raw_len)
{
    /* strtod needs a terminator, so copy; longer text is cut, as no real
     * double needs it. */
    char   text[64];
    size_t n = raw_len < sizeof(text) - 1 ? raw_len : sizeof(text) - 1;
    memcpy(text, raw, n);
    text[n] = '\0';
    return strtod(text, nullptr);
}

double json_number_double(const json_value *v)
{
    if (!v || v->kind != JSON_NUMBER)
        return 0.0;
    return json_number_text_double(v->u.num.raw, v->u.num.raw_len);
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

        /* The value's node goes in the slot. Cleared after either way, in case
         * parsing failed before value_new() took it. */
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
    /* Most log lines are not JSON: reject them before the parser. */
    size_t i = 0;
    while (i < len && (text[i] == ' ' || text[i] == '\t'))
        i++;
    if (i >= len || text[i] != '{')
        return nullptr;

    json_value *v = json_parse(a, text, len);
    return (v && v->kind == JSON_OBJECT) ? v : nullptr;
}

/* ---------------------------------------------------------------- scan -- */

/* The tree's grammar without the tree, tuned for every JSON log line: one
 * pass per member over locals, strings searched sixteen bytes at a time,
 * small integers summed inline. Escapes, non-integer or long numbers and
 * nested values go to the tree's own code, so the two agree; the fuzz
 * target checks the rest.
 *
 * The sixteen-byte loads never read past the text: near the end they read
 * the pad (json_scan_begin). Its zeros count as control bytes, so a string
 * that runs into them is unterminated, as it should be. */

/* The offset of the first quote, backslash or control byte in sixteen
 * bytes, or 16. */
#if defined(__aarch64__)
static inline unsigned special16(const char *p)
{
    uint8x16_t v = vld1q_u8((const uint8_t *)p);
    uint8x16_t m = vorrq_u8(vorrq_u8(vceqq_u8(v, vdupq_n_u8('"')), vceqq_u8(v, vdupq_n_u8('\\'))),
                            vcltq_u8(v, vdupq_n_u8(0x20)));
    /* Narrow the compare to four bits per byte. */
    uint64_t bits = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(m), 4)), 0);
    return bits ? (unsigned)__builtin_ctzll(bits) >> 2 : 16u;
}
#elif defined(__x86_64__)
static inline unsigned special16(const char *p)
{
    __m128i v = _mm_loadu_si128((const __m128i *)(const void *)p);
    /* Unsigned: a byte is below 0x20 when its minimum with 0x1f is itself. */
    __m128i m = _mm_or_si128(_mm_or_si128(_mm_cmpeq_epi8(v, _mm_set1_epi8('"')),
                                          _mm_cmpeq_epi8(v, _mm_set1_epi8('\\'))),
                             _mm_cmpeq_epi8(_mm_min_epu8(v, _mm_set1_epi8(0x1f)), v));
    unsigned bits = (unsigned)_mm_movemask_epi8(m);
    return bits ? (unsigned)__builtin_ctz(bits) : 16u;
}
#else
static inline unsigned special16(const char *p)
{
    for (unsigned k = 0; k < 16; k++) {
        unsigned char c = (unsigned char)p[k];
        if (c == '"' || c == '\\' || c < 0x20)
            return k;
    }
    return 16u;
}
#endif

/* A string from its opening quote at s[at]; *next is the byte after it.
 * Borrowed unless it has an escape, which the tree's code decodes. A quote
 * found is inside the text (the pad has none past the end); any other stop
 * byte but a backslash is an error, including the end of the text. */
static inline __attribute__((always_inline)) bool scan_string(json_scan *sc, size_t at,
                                                              const char **out, size_t *out_len,
                                                              size_t *next)
{
    size_t start = at + 1;
    for (size_t pos = start;; pos += 16) {
        const char *w = pos + 16 <= sc->len ? sc->s + pos : sc->pad + (pos - sc->pad_at);
        unsigned    k = special16(w);
        if (k == 16)
            continue;
        if (w[k] == '"') {
            *out     = sc->s + start;
            *out_len = pos + k - start;
            *next    = pos + k + 1;
            return true;
        }
        if (w[k] != '\\')
            return false; /* a raw control byte, or the end of the text */
        /* A backslash: decode from the start with the tree's code. */
        if (!parse_string_rest(sc, start, pos + k, pos + k + 1, false, out, out_len))
            return false;
        *next = sc->i;
        return true;
    }
}

/* A number from its first byte at s[at]. Integers of up to eighteen digits
 * are handled here; anything else by scan_number, so both agree. */
static inline __attribute__((always_inline)) bool scan_number_at(json_scan *sc, size_t at,
                                                                 json_scalar *out, size_t *next)
{
    const char *s   = sc->s;
    size_t      len = sc->len;
    size_t      q   = at;
    bool        neg = s[q] == '-';
    q += neg;
    if (q >= len || (unsigned char)(s[q] - '0') > 9)
        return false;
    size_t   digits = q;
    uint64_t whole  = 0;
    if (s[q] == '0')
        q++;
    else
        while (q < len && (unsigned char)(s[q] - '0') <= 9)
            whole = whole * 10 + (uint64_t)(s[q++] - '0');
    digits = q - digits;
    if (digits > 18 || (q < len && (s[q] == '.' || s[q] == 'e' || s[q] == 'E'))) {
        sc->i = at;
        if (!scan_number(sc, out))
            return false;
        *next = sc->i;
        return true;
    }
    out->kind   = JSON_NUMBER;
    out->s      = s + at;
    out->len    = q - at;
    out->is_int = true;
    out->i      = neg ? -(int64_t)whole : (int64_t)whole;
    *next       = q;
    return true;
}

/* skip_ws() over locals: the index after any blanks. */
static inline size_t blanks(const char *s, size_t len, size_t i)
{
    if (i < len && (unsigned char)s[i] > ' ')
        return i;
    while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r'))
        i++;
    return i;
}

bool json_scan_begin(json_scan *sc, arena *a, const char *text, size_t len)
{
    /* Cheap rejection, as in json_parse_object. */
    size_t i = 0;
    while (i < len && (text[i] == ' ' || text[i] == '\t'))
        i++;
    if (i >= len || text[i] != '{')
        return false;

    sc->a       = a;
    sc->s       = text;
    sc->len     = len;
    sc->i       = i + 1;
    sc->failed  = false;
    sc->pending = nullptr;
    sc->open    = true;
    sc->first   = true;
    sc->pad_at  = len > 16 ? len - 16 : 0;
    memset(sc->pad, 0, sizeof(sc->pad));
    memcpy(sc->pad, text + sc->pad_at, len - sc->pad_at);
    return true;
}

/* A member's value from its first byte at s[at]; *next is the byte after. */
static inline __attribute__((always_inline)) bool scan_value_at(json_scan *sc, size_t at,
                                                                json_scalar *val, size_t *next)
{
    const char *s   = sc->s;
    size_t      len = sc->len;
    val->nested     = nullptr;
    val->b          = false;
    val->is_int     = false;
    val->i          = 0;
    switch (s[at]) {
    case '"':
        val->kind = JSON_STRING;
        return scan_string(sc, at, &val->s, &val->len, next);
    case 't':
        if (len - at < 4 || memcmp(s + at, "true", 4) != 0)
            return false;
        val->kind = JSON_BOOL;
        val->b    = true;
        val->s    = "true";
        val->len  = 4;
        *next     = at + 4;
        return true;
    case 'f':
        if (len - at < 5 || memcmp(s + at, "false", 5) != 0)
            return false;
        val->kind = JSON_BOOL;
        val->s    = "false";
        val->len  = 5;
        *next     = at + 5;
        return true;
    case 'n':
        if (len - at < 4 || memcmp(s + at, "null", 4) != 0)
            return false;
        val->kind = JSON_NULL;
        val->s    = "null";
        val->len  = 4;
        *next     = at + 4;
        return true;
    case '{':
    case '[': {
        sc->i               = at;
        const json_value *v = parse_value(sc, 1);
        if (!v)
            return false;
        val->kind   = v->kind;
        val->nested = v;
        val->s      = nullptr;
        val->len    = 0;
        *next       = sc->i;
        return true;
    }
    default:
        return scan_number_at(sc, at, val, next);
    }
}

/* The byte at s[i], or zero past the end, which the grammar never accepts. */
static inline unsigned char byte_at(const char *s, size_t len, size_t i)
{
    return i < len ? (unsigned char)s[i] : 0;
}

/* The next non-blank byte from s[*i]; one test for compact JSON. */
static inline __attribute__((always_inline)) unsigned char token(const char *s, size_t len,
                                                                 size_t *i)
{
    unsigned char c = byte_at(s, len, *i);
    if (c > ' ')
        return c;
    *i = blanks(s, len, *i);
    return byte_at(s, len, *i);
}

int json_scan_batch(json_scan *sc, json_scan_member *restrict out, uint32_t max, uint32_t *count)
{
    *count = 0;
    if (!sc->open)
        return -1;

    /* parse_object's grammar over locals, for as many members as fit. */
    const char *s     = sc->s;
    size_t      len   = sc->len;
    size_t      i     = sc->i;
    bool        first = sc->first;
    uint32_t    n     = 0;
    int         rc    = 1;
    while (n < max) {
        unsigned char c = token(s, len, &i);
        if (c == '}') {
            /* Only blanks may follow the closing brace, as in json_parse. */
            i        = blanks(s, len, i + 1);
            rc       = i == len ? 0 : -1;
            sc->open = false;
            break;
        }
        if (!first) {
            if (c != ',')
                goto malformed;
            i++;
            c = token(s, len, &i);
        }
        first = false;

        json_scan_member *m = &out[n];
        size_t            next;
        if (c != '"' || !scan_string(sc, i, &m->key, &m->key_len, &next))
            goto malformed;
        i = next;
        if (token(s, len, &i) != ':')
            goto malformed;
        i++;
        if (!token(s, len, &i) || !scan_value_at(sc, i, &m->val, &next))
            goto malformed;
        i = next;
        n++;
    }
    sc->i     = i;
    sc->first = first;
    *count    = n;
    return rc;

malformed:
    sc->open  = false;
    sc->i     = i;
    sc->first = first;
    *count    = n;
    return -1;
}

int json_scan_next(json_scan *sc, const char **key, size_t *key_len, json_scalar *val)
{
    json_scan_member m;
    uint32_t         n;
    int              rc = json_scan_batch(sc, &m, 1, &n);
    if (!n)
        return rc;
    *key     = m.key;
    *key_len = m.key_len;
    *val     = m.val;
    return 1;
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
