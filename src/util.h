/* util.h -- arena allocator, growable buffers, time and string helpers.
 *
 * Everything here is single-threaded by design: logagent runs one event loop
 * on one thread, so none of these types carry locks.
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

/* printf format checking, which C23 has no standard spelling for: there is no
 * [[format]], so this is a vendor attribute and stays one. The bracket syntax
 * is still what it is written in, because that is the form needing no #if
 * around it -- a C23 compiler that does not recognise the gnu:: namespace is
 * required to ignore the attribute, where __attribute__ is a syntax error
 * anywhere but GCC and clang.
 *
 * In front of the declaration, never after it. Trailing, clang reads the
 * attribute as appertaining to the function *type* rather than the function,
 * cannot apply gnu::format to a type, and drops it -- so the format checking
 * stops happening. GCC honours both positions, which is exactly what makes
 * the trailing form look fine right up until clang is the compiler.
 *
 * The standard attributes need no macro at all and are written at the site:
 * [[nodiscard]] on everything below whose answer is the whole point of the
 * call, [[fallthrough]] on a case that means to fall through. */
#define LA_PRINTF(fmt_idx, arg_idx) [[gnu::format(printf, fmt_idx, arg_idx)]]
/* The va_list form. An argument index of zero means "this is a printf format
 * string, but there are no varargs here to check it against" -- which both
 * checks the callers and tells the compiler the format reaching vsnprintf
 * inside is a format, not an attacker-supplied string. */
#define LA_VPRINTF(fmt_idx)         [[gnu::format(printf, fmt_idx, 0)]]

#define LA_MIN(a, b)    ((a) < (b) ? (a) : (b))
#define LA_MAX(a, b)    ((a) > (b) ? (a) : (b))

/* ---------------------------------------------------------------- arena --
 *
 * Bump allocator. Individual allocations are never freed; the whole arena is
 * reset or destroyed at once. Used for per-batch and per-config allocations
 * where the lifetime is obvious and malloc churn is not worth paying for.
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
 * Growable byte buffer. Every mutator returns 0 on success and -1 if the
 * allocation failed; a daemon with a memory budget must be able to see that.
 */
typedef struct {
    char  *p;
    size_t len;
    size_t cap;
} buf;

#define BUF_INIT ((buf){ nullptr, 0, 0 })

/* Grows the buffer so that `extra` more bytes fit. The check is inline and
 * the growth is not: every append in the agent goes through here, and on the
 * hot path the answer is almost always "there is already room", which is a
 * subtraction and a branch rather than a call. */
[[nodiscard]] int buf_grow(buf *b, size_t extra);

[[nodiscard]] static inline int buf_reserve(buf *b, size_t extra)
{
    return b->cap - b->len >= extra ? 0 : buf_grow(b, extra);
}

/* The append that has to grow the buffer first. Out of line, and the only
 * place the inline appends below hand a buffer to: it grows, copies and
 * returns, so the inline code never touches p after a growth it cannot see
 * -- which is also what keeps GCC's analyzer, reading a caller, from taking
 * an empty buffer's null p for a null dereference. */
[[nodiscard]] int buf_append_slow(buf *b, const void *data, size_t n);

/* Inline, both of them: the encoders are made of appends of a few bytes,
 * and even under LTO sixty call sites were calling out for a subtraction,
 * a branch and a memcpy the compiler can turn into a store or two when it
 * sees the length. The fast path is the one with room already.
 *
 * Not for GCC's analyzer, which the Makefile tells apart with
 * LOGAGENT_GCC_ANALYZER: reading a caller with the append inlined into it,
 * it keeps an empty buffer's null p across the growth in buf_append_slow --
 * another module, which it cannot see into -- and reports the store after
 * it as a null dereference. For that pass the two are the functions in
 * util.c, where the growth is in view and the same code analyses clean. */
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
    /* The length first, then the bytes: with nothing left to do after the
     * copy but return, nothing has to be kept in a saved register across it,
     * here or in a caller this is inlined into -- and where it is not
     * inlined, this is called ten times for a Cloud Logging entry. */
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
/* buf_puts for a string literal, whose length the compiler already knows. The
 * JSON and Cloud Logging writers are made of these, and measuring a constant
 * per call was showing up as strlen in the profile. The `"" s` is what makes
 * anything other than a literal a compile error. */
#define buf_puts_lit(b, s) buf_append((b), "" s, sizeof(s) - 1)
[[nodiscard]] LA_PRINTF(2, 3) int buf_printf(buf *b, const char *fmt, ...);
[[nodiscard]] LA_VPRINTF(2) int buf_vprintf(buf *b, const char *fmt, va_list ap);
/* Appends s as the *contents* of a JSON string (no surrounding quotes),
 * escaping per RFC 8259. Invalid UTF-8 bytes become U+FFFD. */
[[nodiscard]] int buf_append_json_escaped(buf *b, const char *s, size_t n);
/* Cuts `len` bytes down to at most `cap`, on a UTF-8 boundary, so a sink never
 * has to deal with half a code point. Returns the length to use. */
[[nodiscard]] size_t utf8_cut(const char *s, size_t len, size_t cap);

/* The byte length of the UTF-8 sequence starting at p, or 0 when it is not
 * a valid sequence (bad lead, truncated, overlong, surrogate, past the
 * plane ceiling). */
[[nodiscard]] size_t utf8_seq_len(const unsigned char *p, size_t avail);

void buf_reset(buf *b); /* keeps capacity */
void buf_free(buf *b);

/* Releases an empty buffer's capacity when it has grown past `keep`. Keeping
 * capacity is the right default -- it is what stops a hot loop reallocating --
 * but a buffer that had to hold one pathological line should not hold that
 * much for the rest of the process. A no-op unless the buffer is empty. */
void buf_shrink(buf *b, size_t keep);

/* The same idea for a buffer that is never empty. A stream's receive buffer
 * always holds the tail of a message that has not arrived in full, so
 * buf_shrink can never touch it -- and if one earlier message on that
 * connection was megabytes, the capacity it needed stays for the life of the
 * process. This reallocates down to what is in it, or `keep`, whichever is
 * larger, and only when the capacity is more than twice that: a buffer within
 * a factor of two of its contents is not worth a realloc. */
void buf_compact(buf *b, size_t keep);

/* The room a buffer that is filled and emptied once a push keeps between
 * pushes: twice the most it held in any of the last four, which is what the
 * next push is likely to need again. A push smaller than the one before it --
 * a quiet pod's lone line between two of the busy pod's batches -- does not
 * take that room away from the push after it, and a one-off spike is
 * forgotten four pushes later. */
typedef struct {
    size_t  held[4];
    uint8_t at;
} buf_recent;

/* Records `len` as the latest push's and returns the most of the last four. */
size_t buf_recent_most(buf_recent *r, size_t len);

/* The window the sinks' streams take their input in -- gzip's and lz4's, and
 * the buffer the Loki sink encodes into for snappy -- one for the process. A
 * request is encoded and compressed in one go, on the one thread, so no two
 * ever have it at once, and one window serves them all where one each would
 * be a window for every sink and every lane of one. */
buf *stream_window(void);

/* Gives the window back, on the way out (after gzip_shared_free() and
 * lz4_shared_free(), whose streams point at it). */
void stream_window_free(void);

/* The most it is kept at between requests: one a large record grew past that
 * is given back when a stream next begins with it, rather than kept for a
 * size it may not see again. */
static constexpr size_t STREAM_WINDOW_KEEP = (size_t)256 << 10;

/* Drops the first n bytes, shifting the remainder down. */
void buf_consume(buf *b, size_t n);

/* ----------------------------------------------------------------- time -- */

/* Percent-encodes a query-string value. Returns false if it does not fit.
 *
 * Needed for the apiserver's `continue` token, which is base64 and therefore
 * contains '+', '/' and '=' -- and in a query string a literal '+' means a
 * space, so passing one through unencoded silently corrupts the token and the
 * next page is refused. */
[[nodiscard]] bool url_escape_query(char *dst, size_t cap, const char *src);

/* A TCP port as text: digits only, 1..65535. False for anything else, which
 * strtoul would have folded into some other port. */
[[nodiscard]] bool parse_port(const char *s, uint16_t *out);

/* The inverse, over a borrowed and unterminated span -- which is what a query
 * string is once it has been split on '&' and '='. Writes a NUL-terminated
 * result and returns false if it does not fit, or if an escape is malformed.
 *
 * A bad escape is a refusal rather than a pass-through: the callers here use
 * the result to decide something, and "%zz" quietly becoming "%zz" is how a
 * value that was rejected on one side arrives intact on the other. */
[[nodiscard]] bool url_unescape(char *dst, size_t cap, const char *src, size_t src_len);

/* Finds one parameter in a borrowed query string ("a=1&b=2"), unescaped.
 * False when it is absent, malformed, or does not fit. */
[[nodiscard]] bool url_query_get(const char *query, size_t query_len, const char *name,
                                 char *dst, size_t cap);

/* Decodes base64 into `dst`, returning the number of bytes written, or -1 if
 * the input is not base64 or the result does not fit.
 *
 * Padding is optional, because the thing this decodes -- gRPC's binary
 * metadata, where a `-bin` header carries bytes -- is allowed to omit it, and
 * a decoder that insisted would refuse half the servers in the world. Both
 * alphabets are accepted for the same reason: '+/' is what the standard says
 * and '-_' is what a URL-safe encoder emits, and no byte means one thing in
 * one and something else in the other.
 *
 * Whitespace is not skipped. This decodes a header value, not a PEM file. */
[[nodiscard]] ssize_t base64_decode(void *dst, size_t cap, const char *src, size_t src_len);

/* Encodes `len` bytes into `dst` as padded base64, NUL-terminates it, and
 * returns the number of digits written -- or -1 if the result does not fit.
 * `cap` must have room for the terminator too.
 *
 * The standard '+/' alphabet, and always padded: this builds an HTTP
 * Authorization header, which is the one spelling every server is obliged to
 * understand. The decoder above is deliberately the more forgiving of the
 * two, because it reads what other people wrote and this writes what they
 * read. */
[[nodiscard]] ssize_t base64_encode(char *dst, size_t cap, const void *src, size_t len);

/* Spreads a repeating delay over [0.75x, 1.25x).
 *
 * Every agent in a DaemonSet starts within a second of its neighbours and then
 * keeps the same schedule for ever, so a bare interval turns N nodes into one
 * synchronised wave arriving at whatever it is they all talk to. That is the
 * difference between a load an apiserver barely notices and a spike every
 * resync period. Not cryptographic and does not need to be -- it only has to
 * stop everyone agreeing. */
uint64_t jitter_ms(uint64_t ms);

uint64_t now_real_ns(void); /* CLOCK_REALTIME nanoseconds since the epoch */

/* Parses RFC 3339 with 0..9 fractional digits and a 'Z' or +/-HH:MM offset,
 * which covers what the CRI writes and what applications tend to log.
 * Returns false (leaving *out_ns untouched) if the input is malformed. */
bool rfc3339_parse(const char *s, size_t len, uint64_t *out_ns);

/* How many times rfc3339_parse() has worked a date out of its digits rather
 * than recognised the front of the timestamp from a call before. It is what
 * a line of text costs twice over when the remembering does not work, and
 * nothing else shows it: the answers are the same either way. For the tests. */
extern uint64_t rfc3339_dates_worked_out;

/* "00" to "99", end to end: two digits for one division. */
extern const char DIGIT_PAIRS[201];

/* The decimal digits of v at p, and how many there are: up to twenty, so p
 * needs room for twenty. Nothing past the digits is written, and no
 * terminator.
 *
 * Written out rather than left to snprintf: a sink writes a number or three
 * on every record, and parsing a format string to learn that it says "%llu"
 * was three per cent of the agent on a drill. And here rather than in
 * util.c, because it is short and the call is a tenth of it. */
static inline size_t u64_decimal(char *p, uint64_t v)
{
    /* How many digits first, from the number's bit length and one comparison
     * -- a number of b bits has floor(b log10 2) digits or one more, and
     * 1233/4096 is log10 2 closely enough for every b up to 64 -- and then
     * two digits a division, written from the right straight into place. A
     * digit at a time and then reversed is fifteen instructions a digit, on
     * numbers every record carries: its offset in the file, a status, a
     * size. */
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

/* The date and the time of day down to the second -- "2026-08-21T09:15:42."
 * -- of the second rfc3339_format() was last asked about, and that second.
 * rfc3339_second() makes them so for another. */
extern uint64_t rfc3339_memo_secs;
extern char     rfc3339_memo[21];
void            rfc3339_second(uint64_t secs);

/* Formats as YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ. Needs a 31-byte buffer;
 * returns the number of bytes written, or 0 if cap is too small.
 *
 * A sink that writes timestamps as text writes one for every record, and
 * records come many to a second: the calendar and the six numbers of a date
 * are worked out when the second is not the one before, and copied while it
 * is. What is left for each record is here rather than in util.c -- a
 * division, a comparison, twenty bytes copied and nine digits. rfc3339_parse
 * keeps the same memo for the way in. One thread, so one of these. */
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

/* The same instant as local wall-clock time with a numeric offset suffix,
 * honouring TZ the way every other workload's logger does. Renders the plain
 * UTC form when TZ is unset or UTC. Needs cap >= 36. Used for the agent's own
 * diagnostics only -- record timestamps stay epoch or UTC on the wire. */
size_t rfc3339_format_local(uint64_t ns, char *out, size_t cap);

/* --------------------------------------------------------------- string -- */

/* Shell-style glob supporting '*', '?', bracket expressions ("[a-z]", "[!0-9]")
 * and '\' escapes. Iterative: no recursion, so a hostile pattern cannot blow
 * the stack. Nor spend the agent's time -- a LogConfig is written by whoever
 * owns a namespace: a pattern that would cost more than a few times reading
 * the line to backtrack through is matched as an automaton instead, at a few
 * operations a byte for every sixty-four positions of the pattern, and the
 * automaton is kept for the pattern's next line. Bracket expressions are what
 * let multiline rules recognise a "[0-9][0-9][0-9][0-9]-" line prefix without
 * dragging in a regex engine.
 *
 * The _n form matches a subject that is not NUL-terminated, which is every log
 * line the tailer produces. */
bool glob_match(const char *pattern, const char *s);

/* Two shapes a Node runtime prints that several layers need to agree on: a
 * V8 stack frame ("    at f (file:1:2)"), and the line that heads one --
 * "Error: ...", "TypeError: ...", anything whose first token ends in Error.
 * Shared here because the joiner uses them to keep a stack one record and
 * the text parser uses them to give that record its severity, and two
 * hand-rolled copies of "what does a frame look like" is how the two would
 * eventually disagree. */
bool line_v8_frame(const char *s, size_t len);
bool line_error_led(const char *s, size_t len);
bool glob_match_n(const char *pattern, const char *s, size_t n);
/* The same answer, always from the automaton: what glob_match_n turns to when
 * backtracking would cost more than a few pattern bytes a subject byte.
 * Exposed so that tests can hold the two to the same answers. */
bool glob_match_linear(const char *pattern, const char *s, size_t n);
/* Frees the automata glob_match_n keeps, on the way out. */
void glob_cache_free(void);

/* A pattern read once, for one that is matched on every record. Most of the
 * patterns people write are text between stars -- "kube-*", "*timeout*",
 * "exact" -- and such a pattern is a comparison at either end and a search
 * for each piece between: the line is passed sixteen bytes a step where
 * glob_match_n reads the pattern again for each of its bytes. A pattern
 * with a '?' or a bracket expression is matched by glob_match_n; the answer
 * is glob_match_n's for every pattern and every subject, and no pattern
 * costs more here than it does there. */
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

/* Reads `pattern`, which the plan borrows, with what it keeps of it in `a`.
 * False when that could not be had. */
[[nodiscard]] bool glob_plan_make(glob_plan *g, arena *a, const char *pattern);
bool               glob_plan_match_pieces(const glob_plan *g, const char *s, size_t n);

/* "512", "64KB", "4MB", "1GiB" -> bytes. Binary multipliers. */
bool parse_size(const char *s, uint64_t *out_bytes);
/* "250ms", "5s", "10m", "2h" -> milliseconds. A unit is required. */
bool parse_duration(const char *s, uint64_t *out_ms);

/* strlcpy semantics: always NUL-terminates, returns strlen(src). */
size_t str_copy(char *dst, size_t dst_size, const char *src);

/* The first line of a token file -- a projected service-account token, a
 * mounted secret -- into `out`. Nothing after a line break: it would ride into
 * an Authorization header, which the HTTP client refuses as header injection,
 * and every request made with it would fail without reaching the server.
 * False when the file cannot be read, when its first line is empty, and when
 * the file holds more than fits: a token cut short is a wrong token, not a
 * shorter one. Read afresh on every call, because a projected token is
 * rotated in place. */
bool token_file_read(const char *path, char *out, size_t cap);

/* ---------------------------------------------------------------- errno -- */

/* Why an operation on a file failed, as the `cause` label of whatever counts
 * such failures: the answers that each have a remedy of their own, and
 * `other` for the rest, which the log line beside the count spells out. */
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

/* POSIX permits EAGAIN and EWOULDBLOCK to be the same value, and on Linux they
 * are. Spelled out at each call site that is `e == 11 || e == 11`, which is
 * both pointless and, to -Wlogical-op, indistinguishable from the copy-paste
 * bug that flag exists to catch. Written once, the portability is kept and the
 * warning stays useful everywhere else. */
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
 * Scanning for a byte class -- a quote, a backslash, a control character --
 * is what the JSON parser does to find the end of a string and what the
 * JSON escaper does to find the run that needs no escaping, and a byte loop
 * tests every class per byte. These test a whole word for a class at once,
 * in the usual way: a lane whose value is what we are hunting borrows into
 * its own high bit, and nothing else does.
 *
 * The one wrinkle is that a borrow can cross into the next lane, so a lane
 * can light up because the lane *below* it matched. That can only ever add a
 * bit above a real one, never below, so the arithmetically lowest set lane is
 * always a true match.
 *
 * Which lane that is in the *string* is a different question, and the two
 * answers agree only on a little-endian load. On the other order the lane
 * swar_first() names can lie before the true one, never after it. So a
 * scanner takes that lane as where to resume, not as the answer, and the
 * byte loop it ends with confirms it: one test where the orders agree, a few
 * where they do not. swar_is_byte's mask is exact and can be read directly. */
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

/* The lowercase hex digits of v at p, with no zeros in front and "0" for
 * zero. Returns how many there are; sixteen is the most. The count comes
 * first, from where the top bit is, so that each digit is written where it
 * goes. */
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

/* An exact mask of the lanes holding byte c: a lane lights only for its own
 * byte, so the whole mask can be read, not just its lowest lane. Two
 * operations dearer than swar_has_byte, which is why the scanners that only
 * ever ask where the first hit is keep the cheaper one. */
static inline uint64_t swar_is_byte(uint64_t v, unsigned char c)
{
    uint64_t x = v ^ (SWAR_ONES * c);
    return ~(((x & ~SWAR_HIGHS) + ~SWAR_HIGHS) | x | ~SWAR_HIGHS);
}

/* The index of the first byte at or past i that is not c, or len. A run of
 * padding -- the columns a log format aligns -- is skipped a word at a time
 * while a whole word remains, then a byte at a time. */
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

/* The index of the first byte c at or past i, or len. memchr answers the
 * same question and wins past a few dozen bytes; below that its setup is the
 * cost, and a token ends within a word or two. */
static inline size_t swar_find_byte(const char *s, size_t i, size_t len, unsigned char c)
{
    while (len - i >= sizeof(uint64_t)) {
        uint64_t v;
        memcpy(&v, s + i, sizeof(v));
        /* The lane that lit is where the loop below resumes, and on the
         * usual byte order where it stops at once. */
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

/* Whether two ranges of n bytes hold the same bytes: memcmp's answer for a
 * caller that only wants to know if a key is the key it is looking for.
 * Inline and by the word, the last word read from the end, because the names
 * compared are a dozen bytes and musl's memcmp is a call and a byte loop:
 * seven instructions for each of them. */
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

/* memcpy for the short runs a record is made of -- a field's name, a status,
 * a thread -- which are under sixteen bytes nearly always: the first and last
 * eight, or four, overlapping when n is not twice that, and up to three a
 * byte at a time. musl's memcpy is a call, and for a dozen bytes the call is
 * most of the cost. Longer runs are handed to it. */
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

/* Moves the n bytes at p by k: up to p + k, or down to p - k. What a length
 * written ahead of a body at a guessed width does to the body when the
 * guess was wrong, which is by a byte or two. Not memmove: a C library may
 * move a byte at a time whenever source and destination are not aligned
 * alike, which a shift by less than a word never is, and musl -- what the
 * release binary is linked against -- then spends four instructions on
 * every byte of the body.
 *
 * A block at a time, each read whole before any of it is written. Up, top
 * down: what is written lands k above where it was read, above everything
 * not yet read. Down, bottom up: it lands k below, below everything not yet
 * read. So nothing is overwritten before its turn. */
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

/* Sixteen bytes as one value, for the scanners that want to ask something
 * of sixteen at once. Compared or combined lane by lane the answer is exact
 * in every lane, and read back as two words it is a bit count away from a
 * position. The union is how the bytes get in and the words get out: the
 * same sixteen bytes under three names, with the size written where every
 * tool that reads this can see it, including the ones that do not know what
 * a vector type is. */
typedef unsigned char lanes16 [[gnu::vector_size(16)]];
typedef union {
    unsigned char b[16];
    uint64_t      w[2];
    lanes16       v;
} block16;

/* One to seven bytes as a word, for a test whose answer is yes or no about
 * all of them. Halves that overlap rather than a loop, and the lanes no byte
 * reaches hold the digit '0', which is as plain as a byte gets: clean in a
 * JSON string, legal in a label name. Which lane holds which byte is not
 * something the result says. */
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

/* A plan against a subject. A name and a name with a star after it are
 * most of what is written, and are a comparison here. */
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

/* The byte every subject the plan matches begins with, or -1 where there
 * is no one such byte to name. */
static inline int glob_plan_first(const glob_plan *g)
{
    return g->kind != GLOB_PLAN_GENERAL && g->head_len ? (unsigned char)g->head[0] : -1;
}

/* The first byte c in the n bytes at s, or nullptr: memchr's question and
 * memchr's answer, from here rather than from the C library.
 *
 * The release binary is linked against musl, whose memchr is a word at a time
 * behind a byte loop that first walks to an aligned address: two instructions
 * a byte on a log line, for the search that finds the newline ending every
 * line there is. This reads sixteen bytes a step with one compare, wherever
 * they start, and finishes on the last sixteen instead of on a byte loop;
 * glibc's own is no slower than this, so the development build is where it
 * would be without it. Nothing outside s[0..n) is read. */
const char *mem_find(const char *s, int c, size_t n);

/* Eight ASCII digits as the number they spell, or false if any of the eight
 * bytes is not a digit. The digit test is lane-wise: adding 0x46 lifts any
 * byte past '9' into its high bit, subtracting '0' borrows any byte below it
 * into its high bit. A carry out of a lane can only push the lane above it
 * over, never rescue it, so a non-digit is always refused and a digit beside
 * a high byte occasionally is; the caller's byte loop then gives the same
 * answer for those. The fold to a number pairs lanes three times: digits to
 * pairs, pairs to quads, quads to the whole. That reads the first digit from
 * the lowest lane, which is the little-endian order; on the other order the
 * fold is not attempted and the byte loop stands. */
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

/* Whether every byte of the word is a letter, a digit or an underscore: the
 * bytes a Prometheus or Loki label name may carry past its first. The three
 * ranges are tested with the lane's own high bit as a guard, so a borrow
 * cannot leave its lane: after ORing 0x80 into a lane below 0x80, taking lo
 * away leaves the high bit set exactly when the byte was at least lo, and
 * taking hi + 1 away leaves it set exactly when the byte was past hi. Case is
 * folded first for the letters, which maps nothing else into their range. */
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

/* When a file was created, in nanoseconds since the epoch, or 0 when the
 * filesystem does not say. With the device and inode it makes an identity
 * that survives the inode number being handed to the next file: two files
 * cannot be created at the same nanosecond with the same number. A 0 on
 * either side of a comparison matches, so a filesystem without birth times
 * loses nothing over the pair alone. */
/* FNV-1a over `len` bytes, 64 bits: a number for what a text is, to be told
 * from another text by. Not for anything an adversary chooses the input of. */
uint64_t fnv1a64(const void *data, size_t len);

/* Days in a month of a year, Gregorian. Shared so that every clock in the
 * tree refuses an impossible date rather than folding it into a real one. */
int days_in_month(int y, int m);

uint64_t file_birth_ns(int fd);
uint64_t path_birth_ns(const char *path);

#endif /* LOGAGENT_UTIL_H */
