/* util.h -- arena allocator, growable buffers, time and string helpers.
 *
 * Single-threaded: logagent runs one event loop on one thread, so nothing
 * here locks.
 */
#ifndef LOGAGENT_UTIL_H
#define LOGAGENT_UTIL_H

#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>    /* memcpy, for the inline appends below */
#include <sys/types.h> /* ssize_t */

#include "mono.h" /* now_mono_ms */

/* printf format checking. C23 has no standard attribute for it; the [[gnu::]]
 * form needs no #if, as a compiler that does not know it must ignore it.
 * Put it before the declaration: after it, clang applies it to the function
 * type and silently drops it. */
#define LA_PRINTF(fmt_idx, arg_idx) [[gnu::format(printf, fmt_idx, arg_idx)]]
/* The va_list form: argument index 0 checks the format with no varargs. */
#define LA_VPRINTF(fmt_idx)         [[gnu::format(printf, fmt_idx, 0)]]

#define LA_MIN(a, b)    ((a) < (b) ? (a) : (b))
#define LA_MAX(a, b)    ((a) > (b) ? (a) : (b))

/* ---------------------------------------------------------------- arena --
 *
 * Bump allocator: allocations are never freed one by one; the arena is reset
 * or destroyed as a whole. For per-batch and per-config data.
 */
typedef struct arena_block arena_block;

typedef struct {
    arena_block *head;
    size_t       block_size; /* size of a fresh block, in bytes */
    size_t       total;      /* bytes obtained from malloc */
} arena;

static constexpr unsigned ARENA_DEFAULT_BLOCK = 64u * 1024u;

void  arena_init(arena *a, size_t block_size);
[[nodiscard]] void *arena_alloc(arena *a, size_t n);  /* 16-byte aligned; nullptr on OOM */
[[nodiscard]] void *arena_calloc(arena *a, size_t n);
[[nodiscard]] char *arena_strdup(arena *a, const char *s);
[[nodiscard]] char *arena_strndup(arena *a, const char *s, size_t n);
void  arena_reset(arena *a); /* recycle: keeps one block, frees the rest */
void  arena_free(arena *a);
size_t arena_bytes(const arena *a);

/* ------------------------------------------------------------------ buf --
 *
 * Growable byte buffer. Mutators return 0, or -1 if allocation failed.
 */
typedef struct {
    char  *p;
    size_t len;
    size_t cap;
} buf;

#define BUF_INIT ((buf){ nullptr, 0, 0 })

/* Grows the buffer so `extra` more bytes fit. buf_reserve() does the check
 * inline, since there is almost always room already. */
[[nodiscard]] int buf_grow(buf *b, size_t extra);

[[nodiscard]] static inline int buf_reserve(buf *b, size_t extra)
{
    return b->cap - b->len >= extra ? 0 : buf_grow(b, extra);
}

/* The append that grows first: the inline appends' only call, so they never
 * touch p after a growth they cannot see. */
[[nodiscard]] int buf_append_slow(buf *b, const void *data, size_t n);

/* Inline: the encoders are built from small appends, and with the length in
 * view the copy becomes a store or two. Under LOGAGENT_GCC_ANALYZER they are
 * the out-of-line versions in util.c: inlined, the analyzer cannot see the
 * growth in buf_append_slow and reports a null dereference. */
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
    /* Length first, then copy, so nothing must be kept across the memcpy. */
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
/* buf_puts for a string literal, with its length known at compile time. The
 * `"" s` makes anything but a literal a compile error. */
#define buf_puts_lit(b, s) buf_append((b), "" s, sizeof(s) - 1)
[[nodiscard]] LA_PRINTF(2, 3) int buf_printf(buf *b, const char *fmt, ...);
[[nodiscard]] LA_VPRINTF(2) int buf_vprintf(buf *b, const char *fmt, va_list ap);
/* Appends s as the *contents* of a JSON string (no surrounding quotes),
 * escaping per RFC 8259. Invalid UTF-8 bytes become U+FFFD. */
[[nodiscard]] int buf_append_json_escaped(buf *b, const char *s, size_t n);
/* Cuts `len` bytes to at most `cap`, on a UTF-8 boundary. Returns the length
 * to use. */
[[nodiscard]] size_t utf8_cut(const char *s, size_t len, size_t cap);

/* The length of the UTF-8 sequence at p, or 0 if invalid (bad lead,
 * truncated, overlong, surrogate, above U+10FFFF). */
[[nodiscard]] size_t utf8_seq_len(const unsigned char *p, size_t avail);

/* Returns true if none of the n bytes has its top bit set. Most log text is
 * ASCII, and the sinks call this for every value, often only a few bytes
 * long. So it reads whole words. When n is not a multiple of the word size,
 * the last word overlaps the one before it, which reads some bytes twice. */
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

/* Returns true if the n bytes are valid UTF-8. utf8_valid checks for ASCII
 * inline, and calls utf8_valid_walk only for text that is not ASCII. */
[[nodiscard]] bool utf8_valid_walk(const char *s, size_t n);
static inline bool utf8_valid(const char *s, size_t n)
{
    return text_ascii(s, n) || utf8_valid_walk(s, n);
}

/* Appends the n bytes to b, and replaces each byte that does not start a
 * valid UTF-8 sequence with U+FFFD. Returns 0, or -1 if out of memory. */
[[nodiscard]] int buf_append_utf8_fixed(buf *b, const char *s, size_t n);

void buf_reset(buf *b); /* keeps capacity */
void buf_free(buf *b);

/* Frees an empty buffer's capacity if it grew past `keep`, so one huge line
 * does not pin memory for the process lifetime. No-op unless empty. */
void buf_shrink(buf *b, size_t keep);

/* buf_shrink for a buffer that is never empty, such as a stream's receive
 * buffer holding a partial message. Reallocates down to max(len, keep), and
 * only when the capacity is more than twice that. */
void buf_compact(buf *b, size_t keep);

/* The sizes of the last four pushes, to size the room a buffer filled once per
 * push keeps between pushes; a spike is forgotten four pushes later. */
typedef struct {
    size_t  held[4];
    uint8_t at;
} buf_recent;

/* Records `len` as the latest push's and returns the most of the last four. */
size_t buf_recent_most(buf_recent *r, size_t len);

/* The input window shared by the sinks' compression streams (gzip, lz4,
 * Loki's snappy buffer). One thread compresses one request at a time. */
buf *stream_window(void);

/* Frees the window at exit, after gzip_shared_free() and lz4_shared_free(),
 * whose streams point at it. */
void stream_window_free(void);

/* The most the window keeps between requests; a larger one is freed when the
 * next stream starts. */
static constexpr size_t STREAM_WINDOW_KEEP = (size_t)256 << 10;

/* Drops the first n bytes, shifting the remainder down. */
void buf_consume(buf *b, size_t n);

/* ---------------------------------------------------------- url, base64 -- */

/* Percent-encodes a query-string value; false if it does not fit. Needed for
 * the apiserver's base64 `continue` token, whose '+' would mean a space. */
[[nodiscard]] bool url_escape_query(char *dst, size_t cap, const char *src);

/* A TCP port as text: digits only, 1..65535. False for anything else. */
[[nodiscard]] bool parse_port(const char *s, uint16_t *out);

/* Percent-decodes an unterminated span (a query value) into a NUL-terminated
 * string. False if it does not fit or an escape is malformed: callers act on
 * the result, so a bad escape must not pass through. */
[[nodiscard]] bool url_unescape(char *dst, size_t cap, const char *src, size_t src_len);

/* Finds one parameter in a borrowed query string ("a=1&b=2"), unescaped.
 * False when it is absent, malformed, or does not fit. */
[[nodiscard]] bool url_query_get(const char *query, size_t query_len, const char *name,
                                 char *dst, size_t cap);

/* Decodes base64 into `dst`; returns the bytes written, or -1 if invalid or
 * too long. For gRPC `-bin` metadata: padding optional, standard and URL-safe
 * alphabets both accepted, no whitespace. */
[[nodiscard]] ssize_t base64_decode(void *dst, size_t cap, const char *src, size_t src_len);

/* Encodes `len` bytes as padded standard base64, NUL-terminated (`cap` counts
 * the NUL). Returns the digits written, or -1 if it does not fit. */
[[nodiscard]] ssize_t base64_encode(char *dst, size_t cap, const void *src, size_t len);

/* ----------------------------------------------------------------- time -- */

/* Spreads a repeating delay over [0.75x, 1.25x), so a DaemonSet's agents do
 * not hit a server in waves. Not cryptographic. */
uint64_t jitter_ms(uint64_t ms);

uint64_t now_real_ns(void); /* CLOCK_REALTIME nanoseconds since the epoch */

/* Parses RFC 3339 with 0..9 fractional digits and a 'Z' or +/-HH:MM offset.
 * Returns false, leaving *out_ns alone, if the input is malformed. */
bool rfc3339_parse(const char *s, size_t len, uint64_t *out_ns);

/* How many times rfc3339_parse() computed a date rather than reusing a
 * remembered one. For the tests: the results are the same either way. */
extern uint64_t rfc3339_dates_worked_out;

/* "00" to "99", end to end: two digits for one division. */
extern const char DIGIT_PAIRS[201];

/* Writes the decimal digits of v at p (room for 20, no terminator) and
 * returns their count. Not snprintf: sinks write numbers on every record, and
 * format parsing cost 3% of the agent in a drill. */
static inline size_t u64_decimal(char *p, uint64_t v)
{
    /* Digit count from the bit length (1233/4096 ~ log10 2) and one compare,
     * then two digits per division, right to left. */
    static const uint64_t POW10[20] = {
        1u,
        10u,
        100u,
        1000u,
        10000u,
        100000u,
        1000000u,
        10000000u,
        100000000u,
        1000000000u,
        10000000000u,
        100000000000u,
        1000000000000u,
        10000000000000u,
        100000000000000u,
        1000000000000000u,
        10000000000000000u,
        100000000000000000u,
        1000000000000000000u,
        10000000000000000000u,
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

/* rfc3339_format()'s memo: the last second formatted and its text up to the
 * fraction ("2026-08-21T09:15:42."). rfc3339_second() sets it. */
extern uint64_t rfc3339_memo_secs;
extern char     rfc3339_memo[21];
void            rfc3339_second(uint64_t secs);

/* Formats as YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ. Needs a 31-byte buffer; returns
 * the bytes written, or 0 if cap is too small. Records come many per second,
 * so the date part is computed only when the second changes. */
static inline size_t rfc3339_format(uint64_t ns, char *out, size_t cap)
{
    if (cap < 31)
        return 0;
    uint64_t secs = ns / 1000000000u;
    uint32_t frac = (uint32_t)(ns - secs * 1000000000u);
    if (secs != rfc3339_memo_secs)
        rfc3339_second(secs);
    memcpy(out, rfc3339_memo, 20);
    /* Nine digits: four pairs from the right and the one that is left. */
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

/* The same instant as local time with a numeric offset, following TZ; the UTC
 * form when TZ is unset or UTC. Needs cap >= 36. Only for the agent's own log;
 * record timestamps stay epoch or UTC. */
size_t rfc3339_format_local(uint64_t ns, char *out, size_t cap);

/* --------------------------------------------------------------- string -- */

/* Shell-style glob: '*', '?', bracket expressions ("[a-z]", "[!0-9]") and '\'
 * escapes. No recursion. Any namespace owner can write a LogConfig, so a
 * pattern too costly to backtrack is matched by an automaton instead, kept
 * for the pattern's next line. */
bool glob_match(const char *pattern, const char *s);

/* Node runtime shapes: a V8 stack frame ("    at f (file:1:2)") and the line
 * heading one ("TypeError: ...", any first token ending in Error). Shared so
 * the joiner and the text parser agree on them. */
bool line_v8_frame(const char *s, size_t len);
bool line_error_led(const char *s, size_t len);
/* glob_match for a subject that is not NUL-terminated, such as a log line. */
bool glob_match_n(const char *pattern, const char *s, size_t n);
/* glob_match_n, always by the automaton it uses when backtracking costs too
 * much. Exposed so tests can compare the two. */
bool glob_match_linear(const char *pattern, const char *s, size_t n);
/* Frees the automata glob_match_n keeps, on the way out. */
void glob_cache_free(void);

/* A pattern prepared once, for matching every record. Text between stars
 * ("kube-*", "*timeout*", "exact") is a compare at each end and a fast search
 * for each middle piece; patterns with '?' or brackets use glob_match_n.
 * Results always equal glob_match_n's. */
typedef struct {
    const char *s;
    uint32_t    len;
    uint32_t    at; /* the byte of it that is searched for */
} glob_piece;

enum : uint8_t {
    GLOB_PLAN_GENERAL, /* as glob_match_n has it */
    GLOB_PLAN_ALL,     /* stars only: every subject */
    GLOB_PLAN_EXACT,   /* no star: the subject is `head` */
    GLOB_PLAN_BEGINS,  /* "head*": begins with `head` */
    GLOB_PLAN_PIECES,  /* begins with `head`, ends with `tail`, `mid` between */
};

typedef struct {
    const char       *pattern; /* as written, and borrowed */
    const char       *head;
    const char       *tail;
    const glob_piece *mid;
    size_t            min_len; /* no shorter subject matches */
    uint32_t          head_len;
    uint32_t          tail_len;
    uint16_t          mid_count;
    uint8_t           kind;
} glob_plan;

/* Prepares `pattern`, which the plan borrows, allocating from `a`. False if
 * allocation fails. */
[[nodiscard]] bool glob_plan_make(glob_plan *g, arena *a, const char *pattern);
bool               glob_plan_match_pieces(const glob_plan *g, const char *s, size_t n);

/* "512", "64KB", "4MB", "1GiB" -> bytes. Binary multipliers. */
bool parse_size(const char *s, uint64_t *out_bytes);
/* "250ms", "5s", "10m", "2h" -> milliseconds. A unit is required. */
bool parse_duration(const char *s, uint64_t *out_ms);

/* strlcpy semantics: always NUL-terminates, returns strlen(src). */
size_t str_copy(char *dst, size_t dst_size, const char *src);

/* Reads the first line of a token file into `out` (a line break would make
 * the HTTP client refuse the header). False if unreadable, empty, or too long
 * (a cut token is wrong). Read on every call: projected tokens rotate. */
bool token_file_read(const char *path, char *out, size_t cap);

/* ---------------------------------------------------------------- errno -- */

/* Why a file operation failed, as a metric's `cause` label: one value per
 * distinct remedy, `other` for the rest (the log line has the details). */
typedef enum {
    FILE_ERR_PERMISSION,  /* EACCES, EPERM: the mode, the owner, a security profile */
    FILE_ERR_MISSING,     /* ENOENT, ENOTDIR: it, or a directory on the way, is gone */
    FILE_ERR_DESCRIPTORS, /* EMFILE, ENFILE: the process, or the node, has none left */
    FILE_ERR_NO_SPACE,    /* ENOSPC, EDQUOT: the volume is full, or its quota is */
    FILE_ERR_READ_ONLY,   /* EROFS */
    FILE_ERR_MEMORY,      /* ENOMEM, and the 0 of a failure that left no errno */
    FILE_ERR_IO,          /* EIO and the device's other answers */
    FILE_ERR_OTHER,
    FILE_ERR_CAUSES
} file_error;

file_error  file_error_of(int err);
const char *file_error_name(file_error cause);

/* EAGAIN and EWOULDBLOCK may be equal (they are on Linux); testing both at
 * each call site would trip -Wlogical-op. */
static inline bool errno_would_block(int e)
{
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
    return e == EAGAIN || e == EWOULDBLOCK;
#else
    return e == EAGAIN;
#endif
}

/* ----------------------------------------------------- eight bytes at once --
 *
 * Tests a word for a byte class (quote, backslash, control byte) at once: a
 * matching lane borrows into its high bit. A borrow can also set the lane
 * above a match, never below, so the lowest set lane is a true match. On
 * big-endian swar_first() may name a lane before the first match, so scanners
 * resume a byte loop there. swar_is_byte's mask is exact. */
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

/* Writes v in lowercase hex at p, without leading zeros ("0" for zero).
 * Returns the digit count, at most 16. */
static inline size_t hex64_put(char *p, uint64_t v)
{
    static const char HEX[] = "0123456789abcdef";
    size_t            n     = v ? (67u - (size_t)__builtin_clzll(v)) / 4 : 1;
    for (size_t i = n; i-- > 0; v >>= 4)
        p[i] = HEX[v & 15];
    return n;
}

/* Which byte of the word lit the mask. Only meaningful for a non-zero mask. */
static inline size_t swar_first(uint64_t mask)
{
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return (size_t)(__builtin_clzll(mask) >> 3);
#else
    return (size_t)(__builtin_ctzll(mask) >> 3);
#endif
}

/* An exact mask of the lanes holding byte c. Two operations dearer than
 * swar_has_byte, which suffices for finding the first hit. */
static inline uint64_t swar_is_byte(uint64_t v, unsigned char c)
{
    uint64_t x = v ^ (SWAR_ONES * c);
    return ~(((x & ~SWAR_HIGHS) + ~SWAR_HIGHS) | x | ~SWAR_HIGHS);
}

/* The index of the first byte at or after i that is not c, or len. Skips
 * padding (aligned log columns) a word at a time. */
static inline size_t swar_skip_byte(const char *s, size_t i, size_t len, unsigned char c)
{
    while (len - i >= sizeof(uint64_t)) {
        uint64_t v;
        memcpy(&v, s + i, sizeof(v));
        uint64_t other = ~swar_is_byte(v, c) & SWAR_HIGHS;
        if (other)
            return i + swar_first(other);
        i += sizeof(uint64_t);
    }
    while (i < len && (unsigned char)s[i] == c)
        i++;
    return i;
}

/* The index of the first byte c at or after i, or len. For short distances
 * such as a token, where memchr's setup costs more. */
static inline size_t swar_find_byte(const char *s, size_t i, size_t len, unsigned char c)
{
    while (len - i >= sizeof(uint64_t)) {
        uint64_t v;
        memcpy(&v, s + i, sizeof(v));
        /* Resume the byte loop at the lit lane (exact on little-endian). */
        uint64_t m = swar_has_byte(v, c);
        if (m) {
            i += swar_first(m);
            break;
        }
        i += sizeof(uint64_t);
    }
    while (i < len && (unsigned char)s[i] != c)
        i++;
    return i;
}

/* Whether n bytes at a and b are equal. Inline and a word at a time, the last
 * word read from the end: compared names are about a dozen bytes, and musl's
 * memcmp is a call plus a byte loop. */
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

/* memcpy for short runs (field names, statuses), where musl's call is most of
 * the cost: overlapping first and last 8 or 4 bytes, or up to three single
 * bytes. Runs over 16 bytes go to memcpy. */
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

/* Moves the n bytes at p up to p + k or down to p - k, as when a length
 * prefix written at a guessed width was off by a byte or two. Not memmove:
 * musl copies a byte at a time when source and destination differ in
 * alignment. Each block is read whole before it is written; up goes top
 * down, down goes bottom up, so nothing is overwritten before it moves. */
static inline void mem_shift_up(char *p, size_t n, size_t k)
{
    char *top = p + n; /* one past what is still to be moved */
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

/* Sixteen bytes as one vector, for scanners that test 16 at once. Lane-wise
 * results are exact; read back as two words, a bit count gives a position.
 * The union also states the size for tools that do not know vector types. */
typedef unsigned char lanes16 [[gnu::vector_size(16)]];
typedef union {
    unsigned char b[16];
    uint64_t      w[2];
    lanes16       v;
} block16;

/* Loads 4 or 8 bytes from any address, in the machine's byte order. */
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

/* Returns how many bytes at a and b are equal, up to max. The lz4 and snappy
 * compressors extend each match with it. Matches in a request of records run
 * to hundreds of bytes, so it compares 32 bytes a step, then 8. That needs
 * little-endian, where the XOR's lowest set bit is in the first differing
 * byte; elsewhere it compares a byte at a time. */
static inline size_t mem_same(const void *a, const void *b, size_t max)
{
    const unsigned char *x = a, *y = b;
    size_t               l = 0;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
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

/* One to seven bytes as a word, for a yes/no test over all of them, built
 * from overlapping halves. Unused lanes hold '0', which is clean in JSON and
 * legal in a label name. Lane order is not preserved. */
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

/* Matches a plan; "name" and "name*", the common cases, are one compare. */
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

/* The byte every match of the plan begins with, or -1 if there is none. */
static inline int glob_plan_first(const glob_plan *g)
{
    return g->kind != GLOB_PLAN_GENERAL && g->head_len ? (unsigned char)g->head[0] : -1;
}

/* memchr: the first c in s[0..n), or nullptr. Faster than musl's for finding
 * every line's newline: 16 bytes a step from any start, ending on the last 16
 * rather than a byte loop. Reads nothing outside s[0..n). */
const char *mem_find(const char *s, int c, size_t n);

/* Eight ASCII digits as a number, or false if any byte is not a digit. Adding
 * 0x46 sets the high bit of a byte above '9'; subtracting '0' sets it for one
 * below. A carry can only make a digit next to a bad byte fail, never let a
 * non-digit pass, and the caller's byte loop handles those. The fold reads
 * the first digit from the lowest lane, so big-endian always returns false. */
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

/* Whether every byte is a letter, digit or underscore (what a Prometheus or
 * Loki label name may hold after its first byte). Each lane gets 0x80 ORed in
 * so a borrow cannot leave it: subtracting lo leaves the high bit set iff the
 * byte >= lo, subtracting hi + 1 iff byte > hi. Letters are case-folded first,
 * which maps nothing else into their range. */
static inline bool swar_all_label_bytes(uint64_t v)
{
    if (v & SWAR_HIGHS)
        return false; /* a byte past ASCII is never a label byte */
    uint64_t g     = v | SWAR_HIGHS;
    uint64_t digit = (g - SWAR_ONES * '0') & ~(g - SWAR_ONES * ('9' + 1));
    uint64_t f     = v | SWAR_ONES * 0x20 | SWAR_HIGHS;
    uint64_t alpha = (f - SWAR_ONES * 'a') & ~(f - SWAR_ONES * ('z' + 1));
    uint64_t under = swar_is_byte(v, '_');
    return ((digit | alpha | under) & SWAR_HIGHS) == SWAR_HIGHS;
}

/* FNV-1a, 64 bits, to tell texts apart. Not for adversary-chosen input. */
uint64_t fnv1a64(const void *data, size_t len);

/* Days in a month (Gregorian). Shared so every parser refuses impossible
 * dates rather than folding them into real ones. */
int days_in_month(int y, int m);

/* When a file was created, in ns since the epoch, or 0 if the filesystem does
 * not say. With device and inode it identifies a file even after its inode
 * number is reused. A 0 on either side of a comparison matches. */
uint64_t file_birth_ns(int fd);
uint64_t path_birth_ns(const char *path);

#endif /* LOGAGENT_UTIL_H */
