#ifndef LOGAGENT_UTIL_H
#define LOGAGENT_UTIL_H

#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

#include "mono.h"

#define LA_PRINTF(fmt_idx, arg_idx) [[gnu::format(printf, fmt_idx, arg_idx)]]
#define LA_VPRINTF(fmt_idx)         [[gnu::format(printf, fmt_idx, 0)]]

#define LA_MIN(a, b)    ((a) < (b) ? (a) : (b))

typedef struct arena_block arena_block;

typedef struct {
    arena_block *head;
    size_t       block_size;
} arena;

static constexpr unsigned ARENA_DEFAULT_BLOCK = 64u * 1024u;

void  arena_init(arena *a, size_t block_size);
// Borrow up to max bytes without advancing the arena. Returns null when
// the current block has no room. The next arena_alloc of 1..max bytes
// commits the prefix at the same address. Any arena mutation ends the loan.
[[nodiscard]] char *arena_tail(arena *a, size_t max);
[[nodiscard]] void *arena_alloc(arena *a, size_t n);
[[nodiscard]] void *arena_calloc(arena *a, size_t n);
[[nodiscard]] char *arena_strdup(arena *a, const char *s);
[[nodiscard]] char *arena_strndup(arena *a, const char *s, size_t n);
void  arena_reset(arena *a);
void  arena_free(arena *a);
size_t arena_bytes(const arena *a);

// Save and restore scratch allocations in LIFO order. A mark remains
// valid until the arena is reset, freed or rewound past it.
typedef struct {
    arena_block *head;
    arena_block *next;
    size_t       used;
} arena_mark;

arena_mark arena_save(const arena *a);
void arena_rewind(arena *a, arena_mark mark);

typedef struct {
    char  *p;
    size_t len;
    size_t cap;
} buf;

#define BUF_INIT ((buf){ nullptr, 0, 0 })

[[nodiscard]] int buf_grow(buf *b, size_t extra);

[[nodiscard]] static inline int buf_reserve(buf *b, size_t extra)
{
    return b->cap - b->len >= extra ? 0 : buf_grow(b, extra);
}

[[nodiscard]] int buf_append_slow(buf *b, const void *data, size_t n);

#ifdef LOGAGENT_GCC_ANALYZER
[[nodiscard]] int buf_append(buf *b, const void *data, size_t n);
[[nodiscard]] int buf_putc(buf *b, char c);
#else
[[nodiscard]] static inline int buf_append(buf *b, const void *data, size_t n)
{
    if (n == 0)
        return 0;
    if (b->cap - b->len < n)
        return buf_append_slow(b, data, n);
    size_t at = b->len;
    b->len    = at + n;
    memcpy(b->p + at, data, n);
    return 0;
}

[[nodiscard]] static inline int buf_putc(buf *b, char c)
{
    if (b->cap == b->len)
        return buf_append_slow(b, &c, 1);
    b->p[b->len++] = c;
    return 0;
}
#endif

[[nodiscard]] int buf_puts(buf *b, const char *s);
#define buf_puts_lit(b, s) buf_append((b), "" s, sizeof(s) - 1)
[[nodiscard]] LA_PRINTF(2, 3) int buf_printf(buf *b, const char *fmt, ...);
[[nodiscard]] LA_VPRINTF(2) int buf_vprintf(buf *b, const char *fmt, va_list ap);
[[nodiscard]] int buf_append_json_escaped(buf *b, const char *s, size_t n);
[[nodiscard]] size_t utf8_cut(const char *s, size_t len, size_t cap);
[[nodiscard]] size_t text_cut(const char *s, size_t len, size_t cap, bool json);

[[nodiscard]] size_t utf8_seq_len(const unsigned char *p, size_t avail);

static inline bool text_ascii(const char *s, size_t n)
{
    const unsigned char *p = (const unsigned char *)s;
    if (n >= 8) {
        uint64_t w, any = 0;
        for (size_t i = 0; i + 8 <= n; i += 8) {
            memcpy(&w, p + i, sizeof(w));
            any |= w;
        }
        memcpy(&w, p + (n - 8), sizeof(w));
        return !((any | w) & UINT64_C(0x8080808080808080));
    }
    if (n >= 4) {
        uint32_t a, b;
        memcpy(&a, p, sizeof(a));
        memcpy(&b, p + (n - 4), sizeof(b));
        return !((a | b) & UINT32_C(0x80808080));
    }
    if (n >= 2) {
        uint16_t a, b;
        memcpy(&a, p, sizeof(a));
        memcpy(&b, p + (n - 2), sizeof(b));
        return !((a | b) & 0x8080u);
    }
    return n == 0 || p[0] < 0x80;
}

[[nodiscard]] bool utf8_valid_walk(const char *s, size_t n);
static inline bool utf8_valid(const char *s, size_t n)
{
    return text_ascii(s, n) || utf8_valid_walk(s, n);
}

[[nodiscard]] int buf_append_utf8_fixed(buf *b, const char *s, size_t n);

void buf_reset(buf *b);
void buf_free(buf *b);

void buf_shrink(buf *b, size_t keep);

void buf_compact(buf *b, size_t keep);

typedef struct {
    size_t  held[4];
    uint8_t at;
} buf_recent;

size_t buf_recent_most(buf_recent *r, size_t len);

buf *stream_window(void);

void stream_window_free(void);

static constexpr size_t STREAM_WINDOW_KEEP = (size_t)256 << 10;

void buf_consume(buf *b, size_t n);

[[nodiscard]] bool url_escape_query(char *dst, size_t cap, const char *src);

[[nodiscard]] bool parse_port(const char *s, uint16_t *out);

[[nodiscard]] bool url_unescape(char *dst, size_t cap, const char *src, size_t src_len);

[[nodiscard]] bool url_query_get(const char *query, size_t query_len, const char *name,
                                 char *dst, size_t cap);

[[nodiscard]] ssize_t base64_decode(void *dst, size_t cap, const char *src, size_t src_len);

[[nodiscard]] ssize_t base64_encode(char *dst, size_t cap, const void *src, size_t len);

uint64_t jitter_ms(uint64_t ms);

uint64_t now_real_ns(void);

bool rfc3339_parse(const char *s, size_t len, uint64_t *out_ns);

static inline uint8_t rfc3339_digits(const char *s, size_t len)
{
    if (s[19] != '.')
        return 0;
    size_t zone = (s[len - 1] | 0x20) == 'z' ? 1 : s[len - 3] == ':' ? 6 : 5;
    return (uint8_t)LA_MIN(len - 20 - zone, 9);
}

extern uint64_t rfc3339_dates_worked_out;

extern const char DIGIT_PAIRS[201];

static inline size_t u64_decimal(char *p, uint64_t v)
{
    static const uint64_t POW10[20] = {
        1u, 10u, 100u, 1000u, 10000u, 100000u, 1000000u, 10000000u, 100000000u, 1000000000u,
        10000000000u, 100000000000u, 1000000000000u, 10000000000000u, 100000000000000u,
        1000000000000000u, 10000000000000000u, 100000000000000000u, 1000000000000000000u,
        10000000000000000000u
    };
    if (v < 10) {
        p[0] = (char)('0' + v);
        return 1;
    }
    unsigned bits = 64u - (unsigned)__builtin_clzll(v);
    unsigned t    = (bits * 1233u) >> 12;
    size_t   n    = t + 1u - (v < POW10[t]);
    char    *at   = p + n;
    while (v >= 100) {
        uint64_t q = v / 100;
        at -= 2;
        memcpy(at, DIGIT_PAIRS + 2 * (v - q * 100), 2);
        v = q;
    }
    if (v >= 10) {
        at -= 2;
        memcpy(at, DIGIT_PAIRS + 2 * v, 2);
    } else {
        *--at = (char)('0' + v);
    }
    return n;
}

extern uint64_t rfc3339_memo_secs;
extern char     rfc3339_memo[21];
void            rfc3339_second(uint64_t secs);

static inline size_t rfc3339_format(uint64_t ns, char *out, size_t cap)
{
    if (cap < 31)
        return 0;
    uint64_t secs = ns / 1000000000u;
    uint32_t frac = (uint32_t)(ns - secs * 1000000000u);
    if (secs != rfc3339_memo_secs)
        rfc3339_second(secs);
    memcpy(out, rfc3339_memo, 20);
    for (int i = 27; i >= 21; i -= 2) {
        uint32_t q = frac / 100u;
        memcpy(out + i, DIGIT_PAIRS + 2 * (frac - q * 100u), 2);
        frac = q;
    }
    out[20] = (char)('0' + frac);
    out[29] = 'Z';
    out[30] = '\0';
    return 30;
}

size_t rfc3339_format_local(uint64_t ns, char *out, size_t cap);

bool glob_match(const char *pattern, const char *s);

bool line_v8_frame(const char *s, size_t len);
bool line_error_led(const char *s, size_t len);
bool glob_match_n(const char *pattern, const char *s, size_t n);
bool glob_match_linear(const char *pattern, const char *s, size_t n);
void glob_cache_free(void);

typedef struct {
    const char *s;
    uint32_t    len;
    uint32_t    at;
} glob_piece;

enum : uint8_t {
    GLOB_PLAN_GENERAL,
    GLOB_PLAN_ALL,
    GLOB_PLAN_EXACT,
    GLOB_PLAN_BEGINS,
    GLOB_PLAN_PIECES,
};

typedef struct {
    const char       *pattern;
    const char       *head;
    const char       *tail;
    const glob_piece *mid;
    size_t            min_len;
    uint32_t          head_len;
    uint32_t          tail_len;
    uint16_t          mid_count;
    uint8_t           kind;
} glob_plan;

[[nodiscard]] bool glob_plan_make(glob_plan *g, arena *a, const char *pattern);
bool               glob_plan_match_pieces(const glob_plan *g, const char *s, size_t n);

bool parse_size(const char *s, uint64_t *out_bytes);
bool parse_duration(const char *s, uint64_t *out_ms);

size_t str_copy(char *dst, size_t dst_size, const char *src);

bool token_file_read(const char *path, char *out, size_t cap);

typedef enum {
    FILE_ERR_PERMISSION,
    FILE_ERR_MISSING,
    FILE_ERR_DESCRIPTORS,
    FILE_ERR_NO_SPACE,
    FILE_ERR_READ_ONLY,
    FILE_ERR_MEMORY,
    FILE_ERR_IO,
    FILE_ERR_OTHER,
    FILE_ERR_CAUSES
} file_error;

file_error  file_error_of(int err);
const char *file_error_name(file_error cause);

static inline bool errno_would_block(int e)
{
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
    return e == EAGAIN || e == EWOULDBLOCK;
#else
    return e == EAGAIN;
#endif
}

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

static inline size_t hex64_put(char *p, uint64_t v)
{
    static const char HEX[] = "0123456789abcdef";
    size_t            n     = v ? (67u - (size_t)__builtin_clzll(v)) / 4 : 1;
    for (size_t i = n; i-- > 0; v >>= 4)
        p[i] = HEX[v & 15];
    return n;
}

static inline size_t swar_first(uint64_t mask)
{
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return (size_t)(__builtin_clzll(mask) >> 3);
#else
    return (size_t)(__builtin_ctzll(mask) >> 3);
#endif
}

static inline uint64_t swar_is_byte(uint64_t v, unsigned char c)
{
    uint64_t x = v ^ (SWAR_ONES * c);
    return ~(((x & ~SWAR_HIGHS) + ~SWAR_HIGHS) | x | ~SWAR_HIGHS);
}

static inline size_t swar_skip_byte(const char *s, size_t i, size_t len, unsigned char c)
{
    while (len - i >= sizeof(uint64_t)) {
        uint64_t v;
        memcpy(&v, s + i, sizeof(v));
        // swar_first only needs a nonzero bit in the first differing byte.
        uint64_t other = v ^ (SWAR_ONES * c);
        if (other)
            return i + swar_first(other);
        i += sizeof(uint64_t);
    }
    while (i < len && (unsigned char)s[i] == c)
        i++;
    return i;
}

static inline bool mem_eq(const char *a, const char *b, size_t n)
{
    if (n >= sizeof(uint64_t)) {
        uint64_t x, y;
        size_t   i = 0;
        for (; n - i >= sizeof(x); i += sizeof(x)) {
            memcpy(&x, a + i, sizeof(x));
            memcpy(&y, b + i, sizeof(y));
            if (x != y)
                return false;
        }
        if (i == n)
            return true;
        memcpy(&x, a + (n - sizeof(x)), sizeof(x));
        memcpy(&y, b + (n - sizeof(y)), sizeof(y));
        return x == y;
    }
    if (n >= sizeof(uint32_t)) {
        uint32_t x, y, xe, ye;
        memcpy(&x, a, sizeof(x));
        memcpy(&y, b, sizeof(y));
        memcpy(&xe, a + (n - sizeof(xe)), sizeof(xe));
        memcpy(&ye, b + (n - sizeof(ye)), sizeof(ye));
        return x == y && xe == ye;
    }
    for (size_t i = 0; i < n; i++)
        if (a[i] != b[i])
            return false;
    return true;
}

static inline void mem_copy(char *dst, const char *src, size_t n)
{
    if (n >= 8) {
        if (n > 16) {
            memcpy(dst, src, n);
            return;
        }
        uint64_t a, b;
        memcpy(&a, src, sizeof(a));
        memcpy(&b, src + (n - sizeof(b)), sizeof(b));
        memcpy(dst, &a, sizeof(a));
        memcpy(dst + (n - sizeof(b)), &b, sizeof(b));
    } else if (n >= 4) {
        uint32_t a, b;
        memcpy(&a, src, sizeof(a));
        memcpy(&b, src + (n - sizeof(b)), sizeof(b));
        memcpy(dst, &a, sizeof(a));
        memcpy(dst + (n - sizeof(b)), &b, sizeof(b));
    } else if (n) {
        dst[0]     = src[0];
        dst[n / 2] = src[n / 2];
        dst[n - 1] = src[n - 1];
    }
}

static inline void mem_shift_up(char *p, size_t n, size_t k)
{
    char *top = p + n;
    while (top - p >= 64) {
        uint64_t w[8];
        top -= sizeof(w);
        memcpy(w, top, sizeof(w));
        memcpy(top + k, w, sizeof(w));
    }
    while (top - p >= 8) {
        uint64_t w;
        top -= sizeof(w);
        memcpy(&w, top, sizeof(w));
        memcpy(top + k, &w, sizeof(w));
    }
    while (top > p) {
        top--;
        top[k] = top[0];
    }
}

static inline void mem_shift_down(char *p, size_t n, size_t k)
{
    char *const end = p + n;
    while (end - p >= 64) {
        uint64_t w[8];
        memcpy(w, p, sizeof(w));
        memcpy(p - k, w, sizeof(w));
        p += sizeof(w);
    }
    while (end - p >= 8) {
        uint64_t w;
        memcpy(&w, p, sizeof(w));
        memcpy(p - k, &w, sizeof(w));
        p += sizeof(w);
    }
    for (; p < end; p++)
        p[-(ptrdiff_t)k] = p[0];
}

typedef unsigned char lanes16 [[gnu::vector_size(16)]];
typedef union {
    unsigned char b[16];
    uint64_t      w[2];
    lanes16       v;
} block16;

static inline uint32_t load_u32(const void *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint64_t load_u64(const void *p)
{
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline block16 label_block(block16 b)
{
    const lanes16 letters = (lanes16){} + 26, digits = (lanes16){} + 10;
    lanes16       letter  = (b.v | 0x20) - 'a', digit = b.v - '0';
    lanes16       keep    = (lanes16)(letter < letters) | (lanes16)(digit < digits);
    lanes16       other   = '_' & ~keep;
    return (block16){ .v = (b.v & keep) | other };
}

static inline void label_copy(char *dst, const char *src, size_t n)
{
    if (!n)
        return;
    if (n >= sizeof(block16)) {
        block16 b;
        for (size_t i = 0; n - i > sizeof(b); i += sizeof(b)) {
            memcpy(&b, src + i, sizeof(b));
            b = label_block(b);
            memcpy(dst + i, &b, sizeof(b));
        }
        memcpy(&b, src + (n - sizeof(b)), sizeof(b));
        b = label_block(b);
        memcpy(dst + (n - sizeof(b)), &b, sizeof(b));
    } else if (n >= 8) {
        block16 b = label_block((block16){ .w = { load_u64(src), load_u64(src + (n - 8)) } });
        memcpy(dst, &b.w[0], 8);
        memcpy(dst + (n - 8), &b.w[1], 8);
    } else if (n >= 4) {
        block16  b    = label_block((block16){ .w = { load_u32(src), load_u32(src + (n - 4)) } });
        uint32_t head = (uint32_t)b.w[0], tail = (uint32_t)b.w[1];
        memcpy(dst, &head, 4);
        memcpy(dst + (n - 4), &tail, 4);
    } else {
        block16 b = label_block((block16){ .b = { (unsigned char)src[0], (unsigned char)src[n / 2],
                                                  (unsigned char)src[n - 1] } });
        dst[0]     = (char)b.b[0];
        dst[n / 2] = (char)b.b[1];
        dst[n - 1] = (char)b.b[2];
    }
    if ((unsigned)(src[0] - '0') < 10)
        dst[0] = '_';
}

static inline size_t mem_same(const void *a, const void *b, size_t max)
{
    const unsigned char *x = a, *y = b;
    size_t               l = 0;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    // Most matches end in the first few words. Bound the common
    // case once and stop loading as soon as a word differs.
    static constexpr size_t probe = 32 * 8;
    if (__builtin_expect(max >= probe, 1)) {
        for (; l < probe; l += 8) {
            uint64_t diff = load_u64(x + l) ^ load_u64(y + l);
            if (diff)
                return l + ((size_t)__builtin_ctzll(diff) >> 3);
        }
    }
    while (l + 32 <= max) {
        uint64_t d0 = load_u64(x + l) ^ load_u64(y + l);
        uint64_t d1 = load_u64(x + l + 8) ^ load_u64(y + l + 8);
        uint64_t d2 = load_u64(x + l + 16) ^ load_u64(y + l + 16);
        uint64_t d3 = load_u64(x + l + 24) ^ load_u64(y + l + 24);
        if (d0 | d1 | d2 | d3) {
            if (d0)
                return l + ((size_t)__builtin_ctzll(d0) >> 3);
            if (d1)
                return l + 8 + ((size_t)__builtin_ctzll(d1) >> 3);
            if (d2)
                return l + 16 + ((size_t)__builtin_ctzll(d2) >> 3);
            return l + 24 + ((size_t)__builtin_ctzll(d3) >> 3);
        }
        l += 32;
    }
    while (l + 8 <= max) {
        uint64_t d = load_u64(x + l) ^ load_u64(y + l);
        if (d)
            return l + ((size_t)__builtin_ctzll(d) >> 3);
        l += 8;
    }
#endif
    while (l < max && x[l] == y[l])
        l++;
    return l;
}

static inline uint64_t swar_load_short(const unsigned char *p, size_t n)
{
    if (n >= 4) {
        uint32_t head, tail;
        memcpy(&head, p, sizeof(head));
        memcpy(&tail, p + (n - sizeof(tail)), sizeof(tail));
        return (uint64_t)head << 32 | tail;
    }
    if (n >= 2) {
        uint16_t head, tail;
        memcpy(&head, p, sizeof(head));
        memcpy(&tail, p + (n - sizeof(tail)), sizeof(tail));
        return 0x3030303000000000u | (uint64_t)head << 16 | tail;
    }
    return 0x3030303030303000u | p[0];
}

static inline bool glob_plan_match(const glob_plan *g, const char *s, size_t n)
{
    switch (g->kind) {
    case GLOB_PLAN_EXACT:
        return n == g->head_len && mem_eq(s, g->head, n);
    case GLOB_PLAN_BEGINS:
        return n >= g->head_len && mem_eq(s, g->head, g->head_len);
    case GLOB_PLAN_ALL:
        return true;
    default:
        return glob_plan_match_pieces(g, s, n);
    }
}

static inline int glob_plan_first(const glob_plan *g)
{
    return g->kind != GLOB_PLAN_GENERAL && g->head_len ? (unsigned char)g->head[0] : -1;
}

const char *mem_find(const char *s, int c, size_t n);

static inline size_t swar_find_byte(const char *s, size_t i, size_t len, unsigned char c)
{
    const char *p = mem_find(s + i, c, len - i);
    return p ? (size_t)(p - s) : len;
}

static inline bool swar_digits8(const char *s, uint32_t *out)
{
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    (void)s;
    (void)out;
    return false;
#else
    uint64_t v;
    memcpy(&v, s, sizeof(v));
    if (((v + 0x4646464646464646ull) | (v - 0x3030303030303030ull)) & SWAR_HIGHS)
        return false;
    v -= 0x3030303030303030ull;
    v = (v * 10 + (v >> 8)) & 0x00FF00FF00FF00FFull;
    v = (v * 100 + (v >> 16)) & 0x0000FFFF0000FFFFull;
    v = (v * 10000 + (v >> 32)) & 0xFFFFFFFFull;
    *out = (uint32_t)v;
    return true;
#endif
}

static inline bool swar_all_label_bytes(uint64_t v, bool allow_upper)
{
    if (v & SWAR_HIGHS)
        return false;
    uint64_t g     = v | SWAR_HIGHS;
    uint64_t digit = (g - SWAR_ONES * '0') & ~(g - SWAR_ONES * ('9' + 1));
    uint64_t f     = allow_upper ? g | SWAR_ONES * 0x20 : g;
    uint64_t alpha = (f - SWAR_ONES * 'a') & ~(f - SWAR_ONES * ('z' + 1));
    uint64_t under = swar_is_byte(v, '_');
    return ((digit | alpha | under) & SWAR_HIGHS) == SWAR_HIGHS;
}

uint64_t fnv1a64(const void *data, size_t len);

int days_in_month(int y, int m);

uint64_t file_birth_ns(int fd);
uint64_t path_birth_ns(const char *path);

#endif
