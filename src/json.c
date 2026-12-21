#include "json.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#elif defined(__x86_64__)
#include <emmintrin.h>
#endif

typedef json_scan jparser;

typedef struct {
    json_member m;
    json_value  v;
} member_slot;

static json_value *parse_value(jparser *p, int depth);

static json_value *value_new(jparser *p, json_kind kind)
{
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

static int hex4(const char *s, uint32_t *out)
{
    // Bit four marks valid digits, including zero. Check all four
    // together before combining their low nibbles.
    static const uint8_t HEX[256] = {
        ['0'] = 0x10, ['1'] = 0x11, ['2'] = 0x12, ['3'] = 0x13, ['4'] = 0x14,
        ['5'] = 0x15, ['6'] = 0x16, ['7'] = 0x17, ['8'] = 0x18, ['9'] = 0x19,
        ['A'] = 0x1a, ['B'] = 0x1b, ['C'] = 0x1c, ['D'] = 0x1d, ['E'] = 0x1e, ['F'] = 0x1f,
        ['a'] = 0x1a, ['b'] = 0x1b, ['c'] = 0x1c, ['d'] = 0x1d, ['e'] = 0x1e, ['f'] = 0x1f,
    };
    uint32_t a = HEX[(uint8_t)s[0]], b = HEX[(uint8_t)s[1]];
    uint32_t c = HEX[(uint8_t)s[2]], d = HEX[(uint8_t)s[3]];
    if (!(a & b & c & d))
        return -1;
    *out = ((a & 15) << 12) | ((b & 15) << 8) | ((c & 15) << 4) | (d & 15);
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

static size_t span_scan(const char *s, size_t from, size_t stop)
{
    while (stop - from >= sizeof(uint64_t)) {
        uint64_t v;
        memcpy(&v, s + from, sizeof(v));
        uint64_t m = swar_has_byte(v, '"') | swar_has_byte(v, '\\') | swar_has_less(v, 0x20);
        if (m) {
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

static inline bool parse_string(jparser *p, const char **out, size_t *out_len)
{
    if (p->i >= p->len || p->s[p->i] != '"')
        return false;
    size_t start = p->i + 1;

    const bool windowed = start + 24 < p->len;
    size_t     pstop    = windowed ? start + 24 : p->len;
    size_t     probe    = span_scan(p->s, start, pstop);
    if (probe < pstop && p->s[probe] == '"') {
        p->i     = probe + 1;
        *out     = p->s + start;
        *out_len = probe - start;
        return true;
    }
    return parse_string_rest(p, start, probe, pstop, windowed, out, out_len);
}

// Both the size pass and the copy pass must consume the same number of
// bytes, including for a lone surrogate followed by another escape.
[[gnu::always_inline]] static inline bool escaped_codepoint(const char *s, size_t len, size_t *at,
                                                           uint32_t *cp)
{
    size_t i = *at;
    if (len - i <= 4 || hex4(s + i + 1, cp) != 0)
        return false;
    i += 4;
    if (*cp >= 0xD800 && *cp < 0xDC00 && len - i > 6 && s[i + 1] == '\\' && s[i + 2] == 'u') {
        uint32_t lo;
        if (hex4(s + i + 3, &lo) == 0 && lo >= 0xDC00 && lo < 0xE000) {
            i += 6;
            *cp = 0x10000 + ((*cp - 0xD800) << 10) + (lo - 0xDC00);
        }
    }
    if (*cp >= 0xD800 && *cp < 0xE000)
        *cp = 0xFFFD;
    *at = i;
    return true;
}

// With no destination, validate and count the decoded bytes. Keep the
// short scalar loop separate from the run scanner on long inputs.
[[gnu::always_inline]] static inline bool decode_part(const jparser *p, size_t start, size_t probe,
                                                     bool runs, char *dst, size_t *written,
                                                     size_t *next)
{
    static const char ESCAPE[256] = {
        ['"'] = '"', ['\\'] = '\\', ['/'] = '/', ['b'] = '\b', ['f'] = '\f',
        ['n'] = '\n', ['r'] = '\r', ['t'] = '\t',
    };
    size_t w = probe - start;
    if (dst)
        mem_copy(dst, p->s + start, w);
    size_t k = probe;
    for (; k < p->len && p->s[k] != '"'; k++) {
        unsigned char c = (unsigned char)p->s[k];
        if (c < 0x20)
            return false;
        if (c != '\\') {
            if (runs && p->len - k >= 16) {
                size_t end = span_scan(p->s, k + 1, p->len);
                if (dst)
                    mem_copy(dst + w, p->s + k, end - k);
                w += end - k;
                k = end - 1;
            } else {
                if (dst)
                    dst[w] = (char)c;
                w++;
            }
            continue;
        }
        if (++k >= p->len)
            return false;
        if (p->s[k] == 'u') {
            uint32_t cp;
            if (!escaped_codepoint(p->s, p->len, &k, &cp))
                return false;
            w += dst ? utf8_encode(cp, dst + w) : utf8_len(cp);
        } else {
            char e = ESCAPE[(unsigned char)p->s[k]];
            if (!e)
                return false;
            if (dst)
                dst[w] = e;
            w++;
        }
    }
    if (k >= p->len)
        return false;
    *next    = k + 1;
    *written = w;
    return true;
}

static bool decode_escaped(jparser *p, size_t start, size_t probe, const char **out, size_t *out_len)
{
    // An escape never expands, and the closing quote covers the NUL.
    // Decode directly into free space when even the upper bound fits.
    // Otherwise count first so a short string in a large document never
    // causes an allocation the size of the remaining document.
    char  *room = arena_tail(p->a, p->len - start);
    size_t need, next;
    if (__builtin_expect(!room, 0)) {
        if (!decode_part(p, start, probe, true, nullptr, &need, &next))
            return false;
    } else if (p->len - start < 128) {
        if (!decode_part(p, start, start, false, room, &need, &next))
            return false;
    } else if (!decode_part(p, start, probe, true, room, &need, &next)) {
        return false;
    }

    char *dst = arena_alloc(p->a, need + 1);
    if (!dst) {
        p->failed = true;
        return false;
    }
    if (__builtin_expect(!room, 0) && !decode_part(p, start, probe, true, dst, &need, &next))
        return false;
    dst[need] = '\0';
    p->i      = next;
    *out      = dst;
    *out_len  = need;
    return true;
}

static bool parse_string_rest(jparser *p, size_t start, size_t probe, size_t pstop, bool windowed,
                              const char **out, size_t *out_len)
{
    if (probe == pstop && windowed) {
        const char *close = mem_find(p->s + probe, '"', p->len - probe);
        if (!close)
            return false;
        size_t span_end = (size_t)(close - p->s);
        if (!mem_find(p->s + probe, '\\', span_end - probe)) {
            const unsigned char *b = (const unsigned char *)p->s;
            for (size_t j = probe; j < span_end; j++)
                if (b[j] < 0x20)
                    return false;
            p->i     = span_end + 1;
            *out     = p->s + start;
            *out_len = span_end - start;
            return true;
        }
    }

    return decode_escaped(p, start, probe, out, out_len);
}

// The integer part has already been scanned. Return the next offset,
// or zero for an incomplete fraction or exponent. Keep this path out
// of the common short integer loop.
[[gnu::noinline]] static size_t number_tail(const json_scan *sc, size_t at, size_t q,
                                            uint64_t whole, json_scalar *out)
{
    const char *s   = sc->s;
    size_t      len = sc->len;
    size_t      end = q;
    if (q < len && s[q] == '.') {
        size_t first = ++q;
        while (q < len && (unsigned)(s[q] - '0') < 10)
            q++;
        if (q == first)
            return 0;
    }
    if (q < len && (s[q] == 'e' || s[q] == 'E')) {
        q++;
        if (q < len && (s[q] == '+' || s[q] == '-'))
            q++;
        size_t first = q;
        while (q < len && (unsigned)(s[q] - '0') < 10)
            q++;
        if (q == first)
            return 0;
    }

    out->kind   = JSON_NUMBER;
    out->s      = s + at;
    out->len    = q - at;
    out->i      = 0;
    out->is_int = false;
    // All 19-digit magnitudes fit in uint64_t. A longer integer
    // cannot fit in int64_t, so its wrapped accumulator is never used.
    bool neg = s[at] == '-';
    if (q == end && q - at - neg == 19 && whole <= (uint64_t)INT64_MAX + neg) {
        out->i      = whole > INT64_MAX ? INT64_MIN : neg ? -(int64_t)whole : (int64_t)whole;
        out->is_int = true;
    }
    return q;
}

static inline __attribute__((always_inline)) bool scan_number_at(json_scan *sc, size_t at,
                                                                 json_scalar *out, size_t *next)
{
    const char *s   = sc->s;
    size_t      len = sc->len;
    bool        neg = s[at] == '-';
    size_t      q   = at + neg;
    if (q >= len)
        return false;
    size_t   start = q;
    uint64_t whole = (unsigned char)(s[q++] - '0');
    if (whole > 9)
        return false;
    if (whole) {
        while (q < len) {
            unsigned digit = (unsigned char)(s[q] - '0');
            if (digit > 9)
                break;
            whole = whole * 10 + digit;
            q++;
        }
    }
    if (q - start > 18 || (q < len && (s[q] == '.' || s[q] == 'e' || s[q] == 'E'))) {
        *next = number_tail(sc, at, q, whole, out);
        return *next != 0;
    }
    out->kind   = JSON_NUMBER;
    out->s      = s + at;
    out->len    = q - at;
    out->is_int = true;
    out->i      = neg ? -(int64_t)whole : (int64_t)whole;
    *next       = q;
    return true;
}

static json_value *parse_number(jparser *p)
{
    json_scalar n;
    if (!scan_number_at(p, p->i, &n, &p->i))
        return nullptr;
    json_value *v = value_new(p, JSON_NUMBER);
    if (!v)
        return nullptr;
    v->u.num.raw     = n.s;
    v->u.num.raw_len = n.len;
    v->u.num.is_int = n.is_int;
    v->u.num.i      = n.i;
    return v;
}

double json_number_text_double(const char *raw, size_t raw_len)
{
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

static json_value *parse_array(jparser *p, int depth)
{
    json_value *v = value_new(p, JSON_ARRAY);
    if (!v)
        return nullptr;
    p->i++;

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
    p->i++;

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
    return p.i == p.len ? v : nullptr;
}

json_value *json_parse_object(arena *a, const char *text, size_t len)
{
    size_t i = 0;
    while (i < len && (text[i] == ' ' || text[i] == '\t'))
        i++;
    if (i >= len || text[i] != '{')
        return nullptr;

    json_value *v = json_parse(a, text, len);
    return (v && v->kind == JSON_OBJECT) ? v : nullptr;
}

static constexpr size_t JSON_LINES_KEEP = 4096;

void json_lines_init(json_lines *lines)
{
    lines->partial = BUF_INIT;
    arena_init(&lines->events, 16u * 1024);
}

void json_lines_reset(json_lines *lines)
{
    buf_reset(&lines->partial);
    buf_shrink(&lines->partial, JSON_LINES_KEEP);
}

void json_lines_free(json_lines *lines)
{
    buf_free(&lines->partial);
    arena_free(&lines->events);
}

bool json_lines_feed(json_lines *lines, const char *data, size_t len, size_t max_frame,
                     json_event_fn *accept, void *ud)
{
    buf *pending = &lines->partial;
    while (len) {
        const char *lf = memchr(data, '\n', len);
        size_t      n  = lf ? (size_t)(lf - data) : len;
        if (n >= max_frame || pending->len >= max_frame - n)
            return false;
        if (!lf) {
            if (buf_append(pending, data, len) != 0)
                return false;
            break;
        }
        const char *line = data;
        data = lf + 1;
        len -= n + 1;
        if (pending->len) {
            if (buf_append(pending, line, n) != 0)
                return false;
            line = pending->p;
            n = pending->len;
        }
        if (!n)
            continue;
        json_value *event = json_parse_object(&lines->events, line, n);
        bool more = !event || accept(ud, event);
        arena_reset(&lines->events);
        buf_reset(pending);
        if (!more)
            break;
    }
    buf_compact(pending, JSON_LINES_KEEP);
    return true;
}

#if defined(__aarch64__)
static inline unsigned special16(const char *p)
{
    uint8x16_t v = vld1q_u8((const uint8_t *)p);
    uint8x16_t m = vorrq_u8(vorrq_u8(vceqq_u8(v, vdupq_n_u8('"')), vceqq_u8(v, vdupq_n_u8('\\'))),
                            vcltq_u8(v, vdupq_n_u8(0x20)));
    uint64_t bits = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(m), 4)), 0);
    return bits ? (unsigned)__builtin_ctzll(bits) >> 2 : 16u;
}
#elif defined(__x86_64__)
static inline unsigned special16(const char *p)
{
    __m128i v = _mm_loadu_si128((const __m128i *)(const void *)p);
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
            return false;
        if (!parse_string_rest(sc, start, pos + k, pos + k + 1, false, out, out_len))
            return false;
        *next = sc->i;
        return true;
    }
}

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

static inline __attribute__((always_inline)) bool scan_value_at(json_scan *sc, size_t at,
                                                                json_scalar *val, size_t *next)
{
    const char *s   = sc->s;
    size_t      len = sc->len;
    val->nested     = nullptr;
    val->b          = false;
    val->is_int     = false;
    val->i          = 0;
    // Let the common nonnegative integer path skip the sign check.
    if ((unsigned)(s[at] - '0') < 10)
        return scan_number_at(sc, at, val, next);
    if (s[at] == '"') {
        val->kind = JSON_STRING;
        return scan_string(sc, at, &val->s, &val->len, next);
    }
    switch (s[at]) {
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

static inline unsigned char byte_at(const char *s, size_t len, size_t i)
{
    return i < len ? (unsigned char)s[i] : 0;
}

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

    const char *s     = sc->s;
    size_t      len   = sc->len;
    size_t      i     = sc->i;
    bool        first = sc->first;
    uint32_t    n     = 0;
    int         rc    = 1;
    while (n < max) {
        unsigned char c = token(s, len, &i);
        if (c == '}') {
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

bool json_key_prefix_init(json_key_prefix *prefix, const char *key, size_t len, bool first)
{
    if (!len || len > sizeof(prefix->text) - 4)
        return false;
    for (size_t i = 0; i < len; i++)
        if ((unsigned char)key[i] < 0x20 || key[i] == '"' || key[i] == '\\')
            return false;
    prefix->len     = (uint8_t)len;
    prefix->text[0] = first ? '{' : ',';
    prefix->text[1] = '"';
    mem_copy(prefix->text + 2, key, len);
    prefix->text[len + 2] = '"';
    prefix->text[len + 3] = ':';
    return true;
}

static inline bool prefix_matches(const char *a, const char *b, size_t width)
{
    if (width <= 8)
        return load_u32(a) == load_u32(b) && load_u32(a + width - 4) == load_u32(b + width - 4);
    if (width <= 16)
        return load_u64(a) == load_u64(b) && load_u64(a + width - 8) == load_u64(b + width - 8);
    return mem_eq(a, b, width);
}

int json_scan_prefixed(json_scan *sc, json_scan_member *restrict out, uint32_t max, uint32_t *count,
                       const json_key_prefix *prefixes, uint32_t expected, uint32_t *matched)
{
    *matched = 0;
    if (!sc->open || !sc->first || !expected || expected >= max)
        return json_scan_batch(sc, out, max, count);

    const char *s = sc->s;
    size_t      i = sc->i - 1;
    uint32_t    n = 0;
    for (; n < expected; n++) {
        const json_key_prefix *prefix = &prefixes[n];
        size_t                 width  = (size_t)prefix->len + 4;
        if (sc->len - i <= width || !prefix_matches(prefix->text, s + i, width) ||
            (unsigned char)s[i + width] <= ' ')
            break;
        out[n].key     = s + i + 2;
        out[n].key_len = prefix->len;
        if (!scan_value_at(sc, i + width, &out[n].val, &i)) {
            sc->open = false;
            *count   = n;
            return -1;
        }
    }
    if (n) {
        *matched  = n;
        sc->first = false;
        sc->i     = i;
        if (n == expected && sc->len - i == 1 && s[i] == '}') {
            sc->open = false;
            sc->i++;
            *count = n;
            return 0;
        }
    }
    int rc = json_scan_batch(sc, out + n, max - n, count);
    *count += n;
    return rc;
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
