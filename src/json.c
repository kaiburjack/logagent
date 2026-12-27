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
    for (; stop - from >= sizeof(uint64_t); from += sizeof(uint64_t)) {
        uint64_t v = load_u64(s + from);
        uint64_t m = swar_has_byte(v, '"') | swar_has_byte(v, '\\') | swar_has_less(v, 0x20);
        if (m)
            return from + swar_first(m);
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
static inline uint8x16_t special_bytes(const char *p)
{
    uint8x16_t v = vld1q_u8((const uint8_t *)p);
    return vorrq_u8(vorrq_u8(vceqq_u8(v, vdupq_n_u8('"')), vceqq_u8(v, vdupq_n_u8('\\'))),
                    vcltq_u8(v, vdupq_n_u8(0x20)));
}

static inline uint64_t special64(const char *p)
{
    const uint8x16_t bit = vreinterpretq_u8_u64(vdupq_n_u64(0x8040201008040201ull));
    uint8x16_t       a = vandq_u8(special_bytes(p), bit), b = vandq_u8(special_bytes(p + 16), bit);
    uint8x16_t c = vandq_u8(special_bytes(p + 32), bit), d = vandq_u8(special_bytes(p + 48), bit);
    uint8x16_t low = vpaddq_u8(a, b), high = vpaddq_u8(c, d);
    return vgetq_lane_u64(vreinterpretq_u64_u8(vpaddq_u8(vpaddq_u8(low, high), low)), 0);
}
#elif defined(__x86_64__)
static inline unsigned special_bits(const char *p)
{
    __m128i v = _mm_loadu_si128((const __m128i *)(const void *)p);
    __m128i m = _mm_or_si128(_mm_or_si128(_mm_cmpeq_epi8(v, _mm_set1_epi8('"')),
                                          _mm_cmpeq_epi8(v, _mm_set1_epi8('\\'))),
                             _mm_cmpeq_epi8(_mm_min_epu8(v, _mm_set1_epi8(0x1f)), v));
    return (unsigned)_mm_movemask_epi8(m);
}

static inline uint64_t special64(const char *p)
{
    uint64_t low  = special_bits(p) | special_bits(p + 16) << 16;
    uint64_t high = special_bits(p + 32) | special_bits(p + 48) << 16;
    return low | high << 32;
}
#else
static inline uint64_t special64(const char *p)
{
    uint64_t bits = 0;
    for (unsigned k = 0; k < 64; k++) {
        unsigned char c = (unsigned char)p[k];
        bits |= (uint64_t)(c == '"' || c == '\\' || c < 0x20) << k;
    }
    return bits;
}
#endif

static inline unsigned char byte_at(const char *s, size_t len, size_t i)
{
    return i < len ? (unsigned char)s[i] : 0;
}

static inline uint64_t special_at(const json_scan *sc, size_t at)
{
    size_t left = at < sc->len ? sc->len - at : 0;
    if (left >= 64)
        return special64(sc->s + at);
    if (!left)
        return UINT64_MAX;
    if (sc->len >= 64)
        return special64(sc->s + sc->len - 64) >> (64 - left) | UINT64_MAX << left;
    char tail[64] = {};
    mem_copy(tail, sc->s + at, left);
    return special64(tail);
}

[[gnu::always_inline]] static inline size_t next_special(const json_scan *sc, json_special *sp,
                                                         size_t pos)
{
    for (;;) {
        size_t into = pos - sp->at, next = sp->at + 64;
        if (into < 64) {
            uint64_t left = sp->bits >> into;
            if (left)
                return pos + (size_t)__builtin_ctzll(left);
            pos = next;
        } else if (into >= 128) {
            next = pos & ~(size_t)63;
        }
        sp->at   = next;
        sp->bits = special_at(sc, next);
    }
}

[[gnu::always_inline]] static inline bool scan_string(json_scan *sc, json_special *sp, size_t at,
                                                      const char **out, size_t *out_len,
                                                      size_t *next)
{
    size_t        start = at + 1;
    size_t        pos   = next_special(sc, sp, start);
    unsigned char c     = byte_at(sc->s, sc->len, pos);
    if (c == '"') {
        *out     = sc->s + start;
        *out_len = pos - start;
        *next    = pos + 1;
        return true;
    }
    if (c != '\\' || !parse_string_rest(sc, start, pos, pos + 1, false, out, out_len))
        return false;
    *next = sc->i;
    return true;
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
    sc->nested_as_text = false;
    sc->special = (json_special){.bits = special_at(sc, 0)};
    return true;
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

static inline bool written_escape(unsigned char c)
{
    return c == '"' || c == '\\' || c == 'b' || c == 'f' || c == 'n' || c == 'r' || c == 't';
}

[[gnu::always_inline]] static inline bool skip_written_string(const json_scan *sc, json_special *sp,
                                                              size_t *at)
{
    for (size_t pos = *at + 1;; pos += 2) {
        pos             = next_special(sc, sp, pos);
        unsigned char c = byte_at(sc->s, sc->len, pos);
        if (c == '"') {
            *at = pos + 1;
            return true;
        }
        if (c != '\\' || !written_escape(byte_at(sc->s, sc->len, pos + 1))) {
            *at = pos;
            return false;
        }
    }
}

[[gnu::always_inline]] static inline size_t scalar_end(json_scan *sc, size_t i, unsigned char c)
{
    const char *s    = sc->s + i;
    size_t      left = sc->len - i;
    if (c == 't' || c == 'n')
        return left >= 4 && !memcmp(s, c == 't' ? "true" : "null", 4) ? i + 4 : 0;
    if (c == 'f')
        return left >= 5 && !memcmp(s, "false", 5) ? i + 5 : 0;
    json_scalar number;
    size_t      end;
    return c && scan_number_at(sc, i, &number, &end) ? end : 0;
}

static_assert(JSON_MAX_DEPTH <= 64);

static constexpr size_t NOT_JSON = SIZE_MAX;
static constexpr size_t NOT_UTF8 = SIZE_MAX - 1;

static size_t written_form_end(json_scan *sc, json_special sp, size_t at)
{
    const char *s       = sc->s;
    size_t      len     = sc->len;
    size_t      i       = at;
    uint64_t    objects = 0;
    int         depth   = 0;
    bool        key     = false;
    for (;;) {
        if (key) {
            if (byte_at(s, len, i) != '"' || !skip_written_string(sc, &sp, &i) ||
                byte_at(s, len, i) != ':')
                break;
            i++;
        }
        unsigned char c = byte_at(s, len, i);
        if (c == '{' || c == '[') {
            depth++;
            objects = objects << 1 | (c == '{');
            if (byte_at(s, len, ++i) != c + 2) {
                if (depth == JSON_MAX_DEPTH)
                    break;
                key = c == '{';
                continue;
            }
        } else if (c == '"') {
            if (!skip_written_string(sc, &sp, &i))
                break;
        } else {
            size_t end = scalar_end(sc, i, c);
            if (!end)
                break;
            i = end;
        }
        while ((c = byte_at(s, len, i)) == (objects & 1 ? '}' : ']')) {
            i++;
            objects >>= 1;
            if (--depth == 0)
                return utf8_valid(s + at, i - at) ? i : NOT_UTF8;
        }
        if (c != ',')
            break;
        i++;
        key = objects & 1;
    }
    char c = (char)byte_at(s, len, i);
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\\' ? 0 : NOT_JSON;
}

static size_t write_codepoint(uint32_t cp, char *out)
{
    static const char SHORT[] = {
        ['\b'] = 'b', ['\f'] = 'f', ['\n'] = 'n', ['\r'] = 'r', ['\t'] = 't',
        ['"'] = '"', ['\\'] = '\\',
    };
    char name = cp < sizeof(SHORT) ? SHORT[cp] : '\0';
    if (name) {
        out[0] = '\\';
        out[1] = name;
        return 2;
    }
    if (cp >= 0x20)
        return utf8_encode(cp, out);
    memcpy(out, "\\u00", 4);
    out[4] = (char)('0' + (cp >> 4));
    out[5] = "0123456789abcdef"[cp & 15];
    return 6;
}

static bool write_string(const json_scan *sc, json_special *sp, size_t *at, char **out)
{
    const char *s    = sc->s;
    char       *to   = *out;
    size_t      from = *at;
    for (size_t pos = from + 1;;) {
        pos             = next_special(sc, sp, pos);
        unsigned char c = byte_at(s, sc->len, pos);
        if (c == '"') {
            pos++;
            mem_copy(to, s + from, pos - from);
            *out = to + (pos - from);
            *at  = pos;
            return true;
        }
        unsigned char escape = c == '\\' ? byte_at(s, sc->len, pos + 1) : 0;
        if (written_escape(escape)) {
            pos += 2;
            continue;
        }
        mem_copy(to, s + from, pos - from);
        to += pos - from;
        pos++;
        uint32_t cp = '/';
        if (escape != '/' && (escape != 'u' || !escaped_codepoint(s, sc->len, &pos, &cp)))
            return false;
        to += write_codepoint(cp, to);
        from = ++pos;
    }
}

[[gnu::noinline]] static size_t write_nested(json_scan *sc, json_special sp, size_t at,
                                             json_scalar *val)
{
    const char *s       = sc->s;
    size_t      len     = sc->len;
    char       *text    = arena_tail(sc->a, len - at);
    char       *to      = text;
    uint64_t    objects = 0;
    int         depth   = 0;
    bool        key     = false;
    if (!text)
        return 0;
    for (size_t i = at;;) {
        unsigned char c = token(s, len, &i);
        if (key) {
            if (c != '"' || !write_string(sc, &sp, &i, &to) || token(s, len, &i) != ':')
                return NOT_JSON;
            *to++ = ':';
            i++;
            c = token(s, len, &i);
        }
        if (c == '{' || c == '[') {
            depth++;
            objects = objects << 1 | (c == '{');
            *to++   = (char)c;
            i++;
            if (token(s, len, &i) != c + 2) {
                if (depth == JSON_MAX_DEPTH)
                    return NOT_JSON;
                key = c == '{';
                continue;
            }
        } else if (c == '"') {
            if (!write_string(sc, &sp, &i, &to))
                return NOT_JSON;
        } else {
            size_t end = scalar_end(sc, i, c);
            if (!end)
                return NOT_JSON;
            mem_copy(to, s + i, end - i);
            to += end - i;
            i = end;
        }
        while ((c = token(s, len, &i)) == (objects & 1 ? '}' : ']')) {
            *to++ = (char)c;
            i++;
            objects >>= 1;
            if (--depth)
                continue;
            size_t n = (size_t)(to - text);
            if (!utf8_valid(text, n))
                return 0;
            val->s   = arena_alloc(sc->a, n);
            val->len = n;
            return i;
        }
        if (c != ',')
            return NOT_JSON;
        *to++ = ',';
        i++;
        key = objects & 1;
    }
}

[[gnu::noinline]] static size_t scan_nested(json_scan *sc, json_special sp, size_t at,
                                            json_scalar *val)
{
    val->kind = sc->s[at] == '{' ? JSON_OBJECT : JSON_ARRAY;
    if (sc->nested_as_text) {
        size_t end = written_form_end(sc, sp, at);
        val->s     = sc->s + at;
        val->len   = end - at;
        if (!end)
            end = write_nested(sc, sp, at, val);
        if (end && end != NOT_UTF8)
            return end == NOT_JSON ? 0 : end;
    }
    sc->i       = at;
    val->s      = nullptr;
    val->len    = 0;
    val->nested = parse_value(sc, 1);
    return val->nested ? sc->i : 0;
}

static inline __attribute__((always_inline)) bool scan_value_at(json_scan *sc, json_special *sp,
                                                                size_t at, json_scalar *val,
                                                                size_t *next)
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
        return scan_string(sc, sp, at, &val->s, &val->len, next);
    }
    switch (s[at]) {
    case 't':
        if (len - at < 4 || memcmp(s + at, "true", 4) != 0)
            return false;
        val->kind = JSON_BOOL;
        val->b    = true;
        val->s    = s + at;
        val->len  = 4;
        *next     = at + 4;
        return true;
    case 'f':
        if (len - at < 5 || memcmp(s + at, "false", 5) != 0)
            return false;
        val->kind = JSON_BOOL;
        val->s    = s + at;
        val->len  = 5;
        *next     = at + 5;
        return true;
    case 'n':
        if (len - at < 4 || memcmp(s + at, "null", 4) != 0)
            return false;
        val->kind = JSON_NULL;
        val->s    = s + at;
        val->len  = 4;
        *next     = at + 4;
        return true;
    case '{':
    case '[': {
        size_t end = scan_nested(sc, *sp, at, val);
        if (!end)
            return false;
        *next = end;
        return true;
    }
    default:
        return scan_number_at(sc, at, val, next);
    }
}

int json_scan_batch(json_scan *sc, json_scan_member *restrict out, uint32_t max, uint32_t *count)
{
    *count = 0;
    if (!sc->open)
        return -1;

    const char  *s     = sc->s;
    size_t       len   = sc->len;
    size_t       i     = sc->i;
    bool         first = sc->first;
    uint32_t     n     = 0;
    int          rc    = 1;
    json_special sp    = sc->special;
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
        if (c != '"' || !scan_string(sc, &sp, i, &m->key, &m->key_len, &next))
            goto malformed;
        i = next;
        if (token(s, len, &i) != ':')
            goto malformed;
        i++;
        if (!token(s, len, &i) || !scan_value_at(sc, &sp, i, &m->val, &next))
            goto malformed;
        i = next;
        n++;
    }
    sc->i       = i;
    sc->first   = first;
    sc->special = sp;
    *count      = n;
    return rc;

malformed:
    sc->open  = false;
    sc->i     = i;
    sc->first = first;
    *count    = n;
    return -1;
}

static bool draft_append(json_key_draft *draft, const char *text, size_t width, size_t key_at,
                         size_t key_len)
{
    if (width > UINT8_MAX || key_len > width ||
        width + JSON_COLUMN_HEAD > sizeof(draft->text) - draft->bytes)
        return false;
    char *p = draft->text + draft->bytes;
    p[0]    = (char)width;
    p[1]    = (char)key_at;
    p[2]    = (char)key_len;
    mem_copy(p + JSON_COLUMN_HEAD, text, width);
    draft->bytes = (uint16_t)(draft->bytes + JSON_COLUMN_HEAD + width);
    return true;
}

bool json_draft_column(json_key_draft *draft, const char *text, size_t width, size_t key_at,
                       size_t key_len)
{
    if (draft->count == JSON_KEY_COLUMNS || width < sizeof(uint32_t) ||
        !draft_append(draft, text, width, key_at, key_len))
        return false;
    draft->count++;
    return true;
}

bool json_draft_end(json_key_draft *draft, const char *text, size_t width)
{
    return draft->count && draft_append(draft, text, width, 0, 0);
}

static const char *ordered_text(const json_key_sets *keys, unsigned at)
{
    return keys->text + keys->set[keys->order[at]].at;
}

static int byte_order(char c)
{
    unsigned char byte = (unsigned char)c;
    return byte <= ' ' ? 512 - byte : byte == 'n' ? 256 : byte;
}

static int text_order(const char *a, size_t a_len, const char *b, size_t b_len)
{
    size_t least = a_len < b_len ? a_len : b_len;
    size_t same  = mem_same(a, b, least);
    if (same < least)
        return byte_order(a[same]) - byte_order(b[same]);
    return (a_len > b_len) - (a_len < b_len);
}

static int set_order(const char *a, const char *b)
{
    for (;; a = json_column_next(a), b = json_column_next(b)) {
        int order = text_order(a + JSON_COLUMN_HEAD, (uint8_t)a[0], b + JSON_COLUMN_HEAD,
                               (uint8_t)b[0]);
        if (order || !a[1])
            return order;
    }
}

static void join_sets(json_key_sets *keys, unsigned at)
{
    uint64_t    bit  = UINT64_C(1) << at;
    const char *b    = ordered_text(keys, at);
    const char *a    = at ? ordered_text(keys, at - 1) : b;
    bool        same = at > 0;
    for (unsigned n = 0; n < JSON_KEY_COLUMNS; n++) {
        same = same && a[1] && *a == *b && mem_eq(a, b, JSON_COLUMN_HEAD + (uint8_t)*a);
        keys->joined[n] = (keys->joined[n] & ~bit) | (same ? bit : 0);
        if (same) {
            a = json_column_next(a);
            b = json_column_next(b);
        }
    }
}

static void rank_sets(json_key_sets *keys, unsigned at)
{
    for (; at < keys->count; at++)
        keys->rank[keys->order[at]] = (uint8_t)at;
}

int json_keys_put(json_key_sets *keys, const json_key_draft *draft)
{
    unsigned slot = 0, at = 0, end = keys->count;
    while (at < end) {
        unsigned mid = (at + end) / 2;
        if (set_order(ordered_text(keys, mid), draft->text) < 0)
            at = mid + 1;
        else
            end = mid;
    }
    if (at < keys->count && set_order(ordered_text(keys, at), draft->text) == 0)
        return keys->order[at];
    if (keys->count == JSON_KEY_SETS || draft->bytes > JSON_KEY_TEXT - keys->used)
        return -1;
    while (keys->set[slot].count)
        slot++;
    memcpy(keys->text + keys->used, draft->text, draft->bytes);
    keys->set[slot] = (json_key_set){ .at = keys->used, .bytes = draft->bytes,
                                      .count = draft->count, .skips_null = draft->skips_null };
    keys->used      = (uint16_t)(keys->used + draft->bytes);

    uint64_t below = (UINT64_C(1) << at) - 1;
    for (unsigned n = 0; n < JSON_KEY_COLUMNS; n++)
        keys->joined[n] = (keys->joined[n] & below) | (keys->joined[n] & ~below) << 1;
    mem_shift_up((char *)keys->order + at, keys->count - at, 1);
    keys->order[at] = (uint8_t)slot;
    keys->count++;
    join_sets(keys, at);
    if (at + 1 < keys->count)
        join_sets(keys, at + 1);
    rank_sets(keys, at);
    return (int)slot;
}

void json_keys_drop(json_key_sets *keys, unsigned slot)
{
    json_key_set gone = keys->set[slot];
    size_t       end  = (size_t)gone.at + gone.bytes;
    unsigned     at   = keys->rank[slot];
    mem_shift_down(keys->text + end, keys->used - end, gone.bytes);
    keys->used = (uint16_t)(keys->used - gone.bytes);
    for (unsigned i = 0; i < JSON_KEY_SETS; i++)
        if (keys->set[i].at > gone.at)
            keys->set[i].at = (uint16_t)(keys->set[i].at - gone.bytes);
    keys->set[slot] = (json_key_set){ 0 };

    uint64_t below = (UINT64_C(1) << at) - 1;
    for (unsigned n = 0; n < JSON_KEY_COLUMNS; n++)
        keys->joined[n] = (keys->joined[n] & below) | (keys->joined[n] >> 1 & ~below);
    keys->count--;
    mem_shift_down((char *)keys->order + at + 1, keys->count - at, 1);
    if (at < keys->count)
        join_sets(keys, at);
    rank_sets(keys, at);
}

static inline bool prefix_matches(const char *a, const char *b, size_t width)
{
    if (width <= 8)
        return load_u32(a) == load_u32(b) && load_u32(a + width - 4) == load_u32(b + width - 4);
    if (width <= 16)
        return load_u64(a) == load_u64(b) && load_u64(a + width - 8) == load_u64(b + width - 8);
    return mem_eq(a, b, width);
}

static inline bool end_matches(const char *end, const char *s, size_t left)
{
    return left == (uint8_t)end[0] && mem_eq(end + JSON_COLUMN_HEAD, s, left);
}

static inline size_t equal_bytes(uint64_t diff)
{
    if (!diff)
        return sizeof(diff);
    bool little = __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__;
    return (size_t)(little ? __builtin_ctzll(diff) : __builtin_clzll(diff)) >> 3;
}

[[gnu::noinline]] static bool other_set(const json_key_sets *keys, uint8_t *slot, uint32_t n,
                                        size_t offset, const char *s, size_t left, bool nulls)
{
    unsigned low = 0, high = keys->count;
    if (n) {
        unsigned rank  = keys->rank[*slot];
        uint64_t apart = ~keys->joined[n - 1], above = apart >> rank >> 1;
        low = rank - (unsigned)__builtin_clzll(apart << (63 - rank));
        if (above)
            high = rank + 1 + (unsigned)__builtin_ctzll(above);
    }
    char head[sizeof(uint64_t)] = { 0 };
    mem_copy(head, s, left < sizeof(head) ? left : sizeof(head));
    while (low < high) {
        unsigned            mid   = (low + high) / 2;
        const json_key_set *set   = &keys->set[keys->order[mid]];
        const char         *item  = keys->text + set->at + offset;
        const char         *text  = item + JSON_COLUMN_HEAD;
        size_t              width = (uint8_t)item[0], least = width < left ? width : left;
        size_t              same  = equal_bytes(load_u64(text) ^ load_u64(head));
        if (same == sizeof(head) && least > same)
            same += mem_same(text + same, s + same, least - same);
        int order = same < least ? byte_order(text[same]) - byte_order(s[same]) : width > left;
        if (!order) {
            unsigned char next = width < left ? (unsigned char)s[width] : 0;
            if (item[1] ? next > ' ' && (next != 'n' || nulls) : width == left) {
                if (nulls && set->skips_null)
                    return false;
                *slot = keys->order[mid];
                return true;
            }
        }
        if (order <= 0)
            low = mid + 1;
        else
            high = mid;
    }
    return false;
}

typedef enum { COLUMNS_UNREADABLE = -1, COLUMNS_DONE, COLUMNS_DIFFER } column_walk;

[[gnu::always_inline]] static inline column_walk walk_columns(json_scan *sc,
                                                              json_scan_member *restrict out,
                                                              uint32_t *count, const char **column,
                                                              size_t *at, bool nulls)
{
    const char       *s    = sc->s;
    size_t            len  = sc->len;
    const char       *p    = *column;
    size_t            i    = *at;
    json_scan_member *m    = out + *count;
    char              skip = nulls ? '\0' : 'n';
    column_walk       how  = COLUMNS_DIFFER;
    json_special      sp   = sc->special;
    for (;; m++) {
        size_t width = (uint8_t)p[0], key_at = (uint8_t)p[1];
        if (!key_at) {
            if (end_matches(p, s + i, len - i))
                how = COLUMNS_DONE;
            break;
        }
        if (len - i <= width || !prefix_matches(p + JSON_COLUMN_HEAD, s + i, width) ||
            s[i + width] == skip)
            break;
        m->key     = s + i + key_at;
        m->key_len = (uint8_t)p[2];
        size_t value = i + width;
        if (!scan_value_at(sc, &sp, value, &m->val, &i)) {
            if ((unsigned char)s[value] > ' ')
                how = COLUMNS_UNREADABLE;
            break;
        }
        p += JSON_COLUMN_HEAD + width;
    }
    *count      = (uint32_t)(m - out);
    *column     = p;
    *at         = i;
    sc->special = sp;
    return how;
}

static int known_end(json_scan *sc, column_walk how, uint32_t n, uint32_t *count,
                     uint32_t *matched)
{
    sc->open  = false;
    sc->first = false;
    sc->i     = sc->len;
    *count    = n;
    *matched  = n;
    return how;
}

[[gnu::noinline]] static int scan_other(json_scan *sc, json_scan_member *restrict out,
                                        uint32_t max, uint32_t *count, const json_key_sets *keys,
                                        json_known *known, const char *p, size_t i)
{
    uint32_t n = *count;
    while (known->search) {
        size_t offset = n ? (size_t)(p - (keys->text + keys->set[known->slot].at)) : 0;
        if (!other_set(keys, &known->slot, n, offset, sc->s + i, sc->len - i, known->nulls))
            break;
        p               = keys->text + keys->set[known->slot].at + offset;
        column_walk how = walk_columns(sc, out, &n, &p, &i, known->nulls);
        if (how != COLUMNS_DIFFER)
            return known_end(sc, how, n, count, &known->matched);
    }
    known->matched = n;
    sc->first      = !n;
    sc->i          = n ? i : i + 1;
    int rc         = json_scan_batch(sc, out + n, max - n, count);
    *count += n;
    return rc;
}

int json_scan_known(json_scan *sc, json_scan_member *restrict out, uint32_t max, uint32_t *count,
                    const json_key_sets *keys, json_known *known)
{
    known->matched = 0;
    if (!sc->open || !sc->first || max <= JSON_KEY_COLUMNS)
        return json_scan_batch(sc, out, max, count);

    const json_key_set *set = &keys->set[known->slot];
    const char         *p   = keys->text + set->at;
    size_t              i   = sc->i - 1;
    uint32_t            n   = 0;
    column_walk         how = COLUMNS_DIFFER;
    if (set->count && !(known->nulls && set->skips_null))
        how = walk_columns(sc, out, &n, &p, &i, known->nulls);
    if (how != COLUMNS_DIFFER)
        return known_end(sc, how, n, count, &known->matched);
    *count = n;
    return scan_other(sc, out, max, count, keys, known, p, i);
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
