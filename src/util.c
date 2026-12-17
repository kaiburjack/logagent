#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------------ url -- */

bool parse_port(const char *s, uint16_t *out)
{
    if (!s || *s < '0' || *s > '9')
        return false;
    unsigned v = 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            return false;
        v = v * 10 + (unsigned)(*s - '0');
        if (v > 65535)
            return false;
    }
    if (v == 0)
        return false;
    *out = (uint16_t)v;
    return true;
}

bool url_escape_query(char *dst, size_t cap, const char *src)
{
    static const char HEX[] = "0123456789ABCDEF";
    size_t            n     = 0;
    for (const char *p = src; *p; p++) {
        unsigned char c = (unsigned char)*p;
        /* RFC 3986 unreserved; everything else is escaped, more than needed. */
        bool plain = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                     (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
        if (plain) {
            if (n + 1 >= cap)
                return false;
            dst[n++] = (char)c;
        } else {
            if (n + 3 >= cap)
                return false;
            dst[n++] = '%';
            dst[n++] = HEX[c >> 4];
            dst[n++] = HEX[c & 0x0F];
        }
    }
    if (n >= cap)
        return false;
    dst[n] = '\0';
    return true;
}

static int hex_digit(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

bool url_unescape(char *dst, size_t cap, const char *src, size_t src_len)
{
    size_t n = 0;
    for (size_t i = 0; i < src_len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '%') {
            if (i + 2 >= src_len)
                goto refuse;
            int hi = hex_digit((unsigned char)src[i + 1]);
            int lo = hex_digit((unsigned char)src[i + 2]);
            if (hi < 0 || lo < 0)
                goto refuse;
            c = (unsigned char)((hi << 4) | lo);
            i += 2;
        } else if (c == '+') {
            /* Form encoding, which is what a browser sends. */
            c = ' ';
        }
        if (n + 1 >= cap)
            goto refuse;
        dst[n++] = (char)c;
    }
    if (n >= cap)
        goto refuse;
    dst[n] = '\0';
    return true;

    /* Empty, not half-decoded: callers read the buffer either way, and in a
     * reused slot the bytes past a partial write are the previous value's. */
refuse:
    if (cap)
        dst[0] = '\0';
    return false;
}

bool url_query_get(const char *query, size_t query_len, const char *name, char *dst, size_t cap)
{
    size_t nlen = strlen(name);
    const char *p = query;
    size_t left   = query_len;

    while (p && left) {
        const char *amp = memchr(p, '&', left);
        size_t      one = amp ? (size_t)(amp - p) : left;

        const char *eq = memchr(p, '=', one);
        if (eq && (size_t)(eq - p) == nlen && memcmp(p, name, nlen) == 0)
            return url_unescape(dst, cap, eq + 1, one - nlen - 1);

        if (!amp)
            break;
        left -= one + 1;
        p = amp + 1;
    }
    return false;
}

/* --------------------------------------------------------------- jitter -- */

/* xorshift32, seeded from the pid and the clock: enough for two pods started
 * in the same second to differ. */
static uint32_t rnd_next(void)
{
    static uint32_t s;
    if (s == 0) {
        s = (uint32_t)getpid() * 2654435761u ^ (uint32_t)now_mono_ms();
        if (s == 0)
            s = 2463534242u;
    }
    s ^= s << 13;
    s ^= s >> 17;
    s ^= s << 5;
    return s;
}

uint64_t jitter_ms(uint64_t ms)
{
    uint64_t span = ms / 2; /* the full width of the window, so +/- 25% */
    if (span == 0)
        return ms;
    return ms - span / 2 + rnd_next() % span;
}

/* ---------------------------------------------------------------- arena -- */

static constexpr unsigned ARENA_ALIGN = 16u;

struct arena_block {
    arena_block *next;
    size_t       cap;
    size_t       used;
    /* The header is 24 bytes on LP64; without this every offset in the
     * payload would be misaligned by 8. */
    _Alignas(ARENA_ALIGN) char data[];
};

void arena_init(arena *a, size_t block_size)
{
    a->head       = nullptr;
    a->block_size = block_size ? block_size : ARENA_DEFAULT_BLOCK;
    a->total      = 0;
}

static arena_block *arena_new_block(arena *a, size_t cap)
{
    arena_block *b = malloc(sizeof(*b) + cap);
    if (!b)
        return nullptr;
    b->next = nullptr;
    b->cap  = cap;
    b->used = 0;
    a->total += sizeof(*b) + cap;
    return b;
}

void *arena_alloc(arena *a, size_t n)
{
    if (n == 0)
        n = 1;
    size_t need = (n + (ARENA_ALIGN - 1)) & ~(size_t)(ARENA_ALIGN - 1);
    if (need < n) /* rounding overflowed */
        return nullptr;

    arena_block *b = a->head;
    if (b && b->cap - b->used >= need) {
        void *p = b->data + b->used;
        b->used += need;
        return p;
    }

    /* A large request gets its own block, linked behind the head so the head's
     * free space stays usable for small allocations. */
    if (need > a->block_size / 2) {
        arena_block *big = arena_new_block(a, need);
        if (!big)
            return nullptr;
        big->used = need;
        if (!b) {
            /* No head yet: add an ordinary one, so a reset frees the big block
             * (as the head it would be kept for the arena's life). */
            arena_block *first = arena_new_block(a, a->block_size);
            if (!first) {
                a->total -= sizeof(*big) + big->cap;
                free(big);
                return nullptr;
            }
            a->head = first;
            b       = first;
        }
        big->next = b->next;
        b->next   = big;
        return big->data;
    }

    arena_block *nb = arena_new_block(a, a->block_size);
    if (!nb)
        return nullptr;
    nb->next = a->head;
    a->head  = nb;
    nb->used = need;
    return nb->data;
}

void *arena_calloc(arena *a, size_t n)
{
    void *p = arena_alloc(a, n);
    if (p)
        memset(p, 0, n);
    return p;
}

char *arena_strndup(arena *a, const char *s, size_t n)
{
    char *p = arena_alloc(a, n + 1);
    if (!p)
        return nullptr;
    if (n)
        memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

char *arena_strdup(arena *a, const char *s)
{
    return arena_strndup(a, s, strlen(s));
}

void arena_reset(arena *a)
{
    arena_block *b = a->head;
    if (!b) {
        a->total = 0;
        return;
    }
    for (arena_block *n = b->next; n;) {
        arena_block *next = n->next;
        a->total -= sizeof(*n) + n->cap;
        free(n);
        n = next;
    }
    b->next = nullptr;
    b->used = 0;
}

void arena_free(arena *a)
{
    for (arena_block *b = a->head; b;) {
        arena_block *next = b->next;
        free(b);
        b = next;
    }
    a->head  = nullptr;
    a->total = 0;
}

size_t arena_bytes(const arena *a)
{
    return a->total;
}

/* ------------------------------------------------------------------ buf -- */

int buf_grow(buf *b, size_t extra)
{
    size_t need = b->len + extra;
    if (need < b->len)
        return -1;
    size_t cap = b->cap ? b->cap : 64;
    while (cap < need) {
        if (cap > SIZE_MAX / 2)
            return -1;
        cap *= 2;
    }
    char *p = realloc(b->p, cap);
    if (!p)
        return -1;
    b->p   = p;
    b->cap = cap;
    return 0;
}

/* Out-of-line appends for GCC's analyzer only; see util.h. */
#ifdef LOGAGENT_GCC_ANALYZER
int buf_append(buf *b, const void *data, size_t n)
{
    if (n == 0)
        return 0;
    if (buf_reserve(b, n) != 0)
        return -1;
    memcpy(b->p + b->len, data, n);
    b->len += n;
    return 0;
}

int buf_putc(buf *b, char c)
{
    if (buf_reserve(b, 1) != 0)
        return -1;
    b->p[b->len++] = c;
    return 0;
}
#endif

int buf_append_slow(buf *b, const void *data, size_t n)
{
    if (buf_grow(b, n) != 0)
        return -1;
    memcpy(b->p + b->len, data, n);
    b->len += n;
    return 0;
}

int buf_puts(buf *b, const char *s)
{
    return buf_append(b, s, strlen(s));
}

int buf_vprintf(buf *b, const char *fmt, va_list ap)
{
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(nullptr, 0, fmt, ap2);
    va_end(ap2);
    if (n < 0)
        return -1;
    if (buf_reserve(b, (size_t)n + 1) != 0)
        return -1;
    int w = vsnprintf(b->p + b->len, (size_t)n + 1, fmt, ap);
    if (w < 0)
        return -1;
    /* w is what it would have written. Add at most n: only n + 1 bytes were
     * reserved, and len past cap would break buf_reserve's cap - len. */
    b->len += (size_t)w < (size_t)n ? (size_t)w : (size_t)n;
    return 0;
}

int buf_printf(buf *b, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int rc = buf_vprintf(b, fmt, ap);
    va_end(ap);
    return rc;
}

size_t utf8_seq_len(const unsigned char *p, size_t avail)
{
    if (avail == 0)
        return 0; /* p[0] would be past the end */
    unsigned char c = p[0];
    if (c < 0x80)
        return 1;
    if ((c & 0xE0) == 0xC0) {
        if (avail < 2 || (p[1] & 0xC0) != 0x80 || c < 0xC2)
            return 0;
        return 2;
    }
    if ((c & 0xF0) == 0xE0) {
        if (avail < 3 || (p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80)
            return 0;
        if (c == 0xE0 && p[1] < 0xA0) /* overlong */
            return 0;
        if (c == 0xED && p[1] >= 0xA0) /* UTF-16 surrogate half */
            return 0;
        return 3;
    }
    if ((c & 0xF8) == 0xF0) {
        if (avail < 4 || (p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80 || (p[3] & 0xC0) != 0x80)
            return 0;
        if (c == 0xF0 && p[1] < 0x90) /* overlong */
            return 0;
        if (c > 0xF4 || (c == 0xF4 && p[1] >= 0x90)) /* beyond U+10FFFF */
            return 0;
        return 4;
    }
    return 0;
}

/* The lanes of a word that cannot go into a JSON string unchecked: a control
 * byte, quote, backslash or high bit. Zero if all eight can. */
static inline uint64_t json_special(uint64_t v)
{
    return swar_has_less(v, 0x20) | swar_has_byte(v, '"') | swar_has_byte(v, '\\') |
           (v & SWAR_HIGHS);
}

/* The same for sixteen bytes. After subtracting 0x20, control bytes wrap to
 * the top, so one unsigned compare finds them and bytes >= 0x80. */
static inline block16 json_special16(const unsigned char *p)
{
    static const lanes16 SPACE = { 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
                                   0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20 };
    static const lanes16 PAST  = { 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f,
                                   0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f };
    static const lanes16 QUOTE = { '"', '"', '"', '"', '"', '"', '"', '"',
                                   '"', '"', '"', '"', '"', '"', '"', '"' };
    static const lanes16 BACK  = { '\\', '\\', '\\', '\\', '\\', '\\', '\\', '\\',
                                   '\\', '\\', '\\', '\\', '\\', '\\', '\\', '\\' };
    block16 in, hit;
    memcpy(in.b, p, sizeof(in.b));
    hit.v = (lanes16)((in.v - SPACE) > PAST) | (lanes16)(in.v == QUOTE) |
            (lanes16)(in.v == BACK);
    return hit;
}

/* How many leading bytes of p[0..n) need no escaping (n if all). Scans 16 or
 * 8 bytes a step and reads the last block from the end, not by a byte loop;
 * if that tail is not clean, only the blocks before it count. */
static inline size_t json_clean_prefix(const unsigned char *p, size_t n)
{
    if (n >= sizeof(block16)) {
        size_t i = 0;
        for (; n - i >= sizeof(block16); i += sizeof(block16)) {
            block16 m = json_special16(p + i);
            if (m.w[0] | m.w[1])
                return i + (m.w[0] ? swar_first(m.w[0]) : 8 + swar_first(m.w[1]));
        }
        if (i == n)
            return n;
        block16 m = json_special16(p + n - sizeof(block16));
        return (m.w[0] | m.w[1]) ? i : n;
    }
    if (n >= sizeof(uint64_t)) {
        size_t   i = 0;
        uint64_t v;
        for (; n - i >= sizeof(v); i += sizeof(v)) {
            memcpy(&v, p + i, sizeof(v));
            uint64_t m = json_special(v);
            if (m)
                return i + swar_first(m);
        }
        if (i == n)
            return n;
        memcpy(&v, p + n - sizeof(v), sizeof(v));
        return json_special(v) ? i : n;
    }
    return n && json_special(swar_load_short(p, n)) ? 0 : n;
}

/* Copies n bytes (1 <= n <= 32) as two overlapping halves, so the escaper's
 * entry point calls nothing for a short string. */
static inline void copy_upto32(char *d, const char *s, size_t n)
{
    if (n >= 16) {
        memcpy(d, s, 16);
        memcpy(d + n - 16, s + n - 16, 16);
    } else if (n >= 8) {
        memcpy(d, s, 8);
        memcpy(d + n - 8, s + n - 8, 8);
    } else if (n >= 4) {
        memcpy(d, s, 4);
        memcpy(d + n - 4, s + n - 4, 4);
    } else if (n >= 2) {
        memcpy(d, s, 2);
        memcpy(d + n - 2, s + n - 2, 2);
    } else {
        d[0] = s[0];
    }
}

/* An append known to fit. Separate so the escaper's entry point makes only
 * tail calls and saves nothing on entry. */
[[gnu::noinline]] static int append_fits(buf *b, const char *s, size_t n)
{
    size_t at = b->len;
    b->len    = at + n;
    memcpy(b->p + at, s, n);
    return 0;
}

/* A string with something to escape at or after byte i; the bytes before i
 * are clean and not yet written. */
[[gnu::noinline]] static int json_escape_from(buf *b, const char *s, size_t n, size_t i)
{
    static const char hex[] = "0123456789abcdef";
    const unsigned char *p = (const unsigned char *)s;

    /* Room for the string as it stands; each escape then grows it a little. */
    if (buf_reserve(b, n) != 0 || buf_append(b, s, i) != 0)
        return -1;

    while (i < n) {
        /* Most of a log line needs no escaping: find the clean run, a word at
         * a time, and append it at once. The byte loop finishes a short tail
         * or re-tests the byte a word flagged. */
        size_t run = i;
        while (n - run >= sizeof(uint64_t)) {
            uint64_t v;
            memcpy(&v, p + run, sizeof(v));
            uint64_t m = json_special(v);
            if (m) {
                run += swar_first(m);
                break;
            }
            run += sizeof(uint64_t);
        }
        while (run < n) {
            unsigned char c = p[run];
            if (c < 0x20 || c == '"' || c == '\\' || c >= 0x80)
                break;
            run++;
        }
        if (run > i) {
            if (buf_append(b, p + i, run - i) != 0)
                return -1;
            i = run;
            continue;
        }

        unsigned char c = p[i];
        if (c >= 0x80) {
            size_t seq = utf8_seq_len(p + i, n - i);
            if (seq == 0) {
                /* Log bytes are arbitrary; keep the record shippable. */
                if (buf_append(b, "\xEF\xBF\xBD", 3) != 0)
                    return -1;
                i++;
                continue;
            }
            if (buf_append(b, p + i, seq) != 0)
                return -1;
            i += seq;
            continue;
        }
        i++;
        switch (c) {
        case '"':  if (buf_append(b, "\\\"", 2) != 0) return -1; break;
        case '\\': if (buf_append(b, "\\\\", 2) != 0) return -1; break;
        case '\n': if (buf_append(b, "\\n", 2) != 0) return -1; break;
        case '\r': if (buf_append(b, "\\r", 2) != 0) return -1; break;
        case '\t': if (buf_append(b, "\\t", 2) != 0) return -1; break;
        case '\b': if (buf_append(b, "\\b", 2) != 0) return -1; break;
        case '\f': if (buf_append(b, "\\f", 2) != 0) return -1; break;
        default: {
            /* Only a control character can reach here: the run above consumed
             * every other printable ASCII byte. */
            char esc[6] = { '\\', 'u', '0', '0', hex[c >> 4], hex[c & 0xF] };
            if (buf_append(b, esc, 6) != 0)
                return -1;
            break;
        }
        }
    }
    return 0;
}

int buf_append_json_escaped(buf *b, const char *s, size_t n)
{
    /* Most strings here (keys, levels, most messages) need no escaping: check
     * a few words, then copy once. Runs several times per line, so every call
     * is a tail call and needs no stack frame. */
    size_t clean = json_clean_prefix((const unsigned char *)s, n);
    if (clean != n)
        return json_escape_from(b, s, n, clean);
    if (b->cap - b->len < n)
        return buf_append_slow(b, s, n);
    if (n > 32)
        return append_fits(b, s, n);
    if (n == 0)
        return 0;
    char *d = b->p + b->len;
    b->len += n;
    copy_upto32(d, s, n);
    return 0;
}

/* ------------------------------------------------------------ mem_find -- */

static constexpr size_t BLOCK = sizeof(block16);

/* Where in the sixteen bytes at p the first byte of `needle` is, or BLOCK. */
static inline size_t block16_find(const char *p, lanes16 needle)
{
    block16 in, hit;
    memcpy(in.b, p, sizeof(in.b));
    hit.v = (lanes16)(in.v == needle);
    if (hit.w[0])
        return swar_first(hit.w[0]);
    if (hit.w[1])
        return sizeof(hit.w[0]) + swar_first(hit.w[1]);
    return BLOCK;
}

const char *mem_find(const char *s, int c, size_t n)
{
    const unsigned char want = (unsigned char)c;

    if (n >= BLOCK) {
        const lanes16 needle = { want, want, want, want, want, want, want, want,
                                 want, want, want, want, want, want, want, want };
        size_t        i      = 0;
        for (; n - i >= BLOCK; i += BLOCK) {
            size_t at = block16_find(s + i, needle);
            if (at < BLOCK)
                return s + i + at;
        }
        if (i == n)
            return nullptr;
        /* Read the tail as the last whole block. Its overlap with the block
         * before was clean, so its first hit is the first hit. */
        size_t at = block16_find(s + n - BLOCK, needle);
        return at < BLOCK ? s + n - BLOCK + at : nullptr;
    }
    if (n >= sizeof(uint64_t)) {
        /* The same, a word at a time: the first eight, then the last eight. */
        uint64_t v, m;
        memcpy(&v, s, sizeof(v));
        if ((m = swar_is_byte(v, want)) != 0)
            return s + swar_first(m);
        memcpy(&v, s + n - sizeof(v), sizeof(v));
        if ((m = swar_is_byte(v, want)) != 0)
            return s + n - sizeof(v) + swar_first(m);
        return nullptr;
    }
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)s[i] == want)
            return s + i;
    return nullptr;
}

void buf_reset(buf *b)
{
    b->len = 0;
}

size_t utf8_cut(const char *s, size_t len, size_t cap)
{
    if (len <= cap)
        return len;
    /* Back up to the start of the sequence: at most three bytes. Unbounded,
     * a value of only continuation bytes would be cut to nothing, the empty
     * Loki label the caller is avoiding. */
    size_t n = cap;
    for (int back = 0; back < 3 && n > 0 && ((unsigned char)s[n] & 0xC0) == 0x80; back++)
        n--;
    return n;
}

bool utf8_valid_walk(const char *s, size_t n)
{
    const unsigned char *p = (const unsigned char *)s;
    for (size_t i = 0;;) {
        while (i < n && p[i] < 0x80)
            i++;
        if (i >= n)
            return true;
        size_t seq = utf8_seq_len(p + i, n - i);
        if (seq == 0)
            return false;
        i += seq;
    }
}

int buf_append_utf8_fixed(buf *b, const char *s, size_t n)
{
    const unsigned char *p = (const unsigned char *)s;
    for (size_t k = 0; k < n;) {
        size_t run = k;
        while (run < n && p[run] < 0x80)
            run++;
        if (run > k) {
            if (buf_append(b, p + k, run - k) != 0)
                return -1;
            k = run;
            continue;
        }
        size_t seq = utf8_seq_len(p + k, n - k);
        int    rc  = seq ? buf_append(b, p + k, seq) : buf_append(b, "\xEF\xBF\xBD", 3);
        if (rc != 0)
            return -1;
        k += seq ? seq : 1;
    }
    return 0;
}

void buf_shrink(buf *b, size_t keep)
{
    if (b->len == 0 && b->cap > keep)
        buf_free(b);
}

static buf g_stream_window;

buf *stream_window(void)
{
    return &g_stream_window;
}

void stream_window_free(void)
{
    buf_free(&g_stream_window);
}

size_t buf_recent_most(buf_recent *r, size_t len)
{
    r->held[r->at] = len;
    r->at          = (uint8_t)((r->at + 1u) % _Countof(r->held));
    size_t most    = 0;
    for (size_t i = 0; i < _Countof(r->held); i++)
        if (r->held[i] > most)
            most = r->held[i];
    return most;
}

void buf_compact(buf *b, size_t keep)
{
    size_t want = b->len > keep ? b->len : keep;
    if (b->cap <= want * 2)
        return;
    /* Free rather than realloc to zero, which frees the block and returns
     * nullptr, leaving p dangling. */
    if (want == 0) {
        buf_free(b);
        return;
    }
    /* A shrinking realloc can fail; the buffer is then intact and only the
     * saving is lost. */
    char *p = realloc(b->p, want);
    if (!p)
        return;
    b->p   = p;
    b->cap = want;
}

void buf_free(buf *b)
{
    free(b->p);
    b->p   = nullptr;
    b->len = 0;
    b->cap = 0;
}

void buf_consume(buf *b, size_t n)
{
    if (n >= b->len) {
        b->len = 0;
        return;
    }
    memmove(b->p, b->p + n, b->len - n);
    b->len -= n;
}

/* ----------------------------------------------------------------- time -- */

uint64_t now_real_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

/* Howard Hinnant civil-date algorithms: no libc calls, no timezone database. */
static int64_t days_from_civil(int y, int m, int d)
{
    y -= (m <= 2);
    int era = (y >= 0 ? y : y - 399) / 400;
    int yoe = y - era * 400;              /* [0, 399] */
    int mp  = (m + 9) % 12;               /* March = 0 */
    int doy = (153 * mp + 2) / 5 + d - 1; /* [0, 365] */
    int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t)era * 146097 + doe - 719468;
}

/* Consecutive lines nearly always share a date, so the last result is cached.
 * No date has month 0, so the zeroed start never hits. */
static int     civil_y, civil_m, civil_d;
static int64_t civil_days;

static int64_t days_from_civil_cached(int y, int m, int d)
{
    if (y == civil_y && m == civil_m && d == civil_d)
        return civil_days;
    civil_days = days_from_civil(y, m, d);
    civil_y    = y;
    civil_m    = m;
    civil_d    = d;
    return civil_days;
}

static void civil_from_days(int64_t z, int *y, int *m, int *d)
{
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    int64_t doe = z - era * 146097;                                      /* [0, 146096] */
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; /* [0, 399] */
    int64_t yy  = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);               /* [0, 365] */
    int64_t mp  = (5 * doy + 2) / 153;                                   /* [0, 11] */
    int64_t dd  = doy - (153 * mp + 2) / 5 + 1;                          /* [1, 31] */
    int64_t mm  = mp + (mp < 10 ? 3 : -9);                               /* [1, 12] */
    *y = (int)(yy + (mm <= 2));
    *m = (int)mm;
    *d = (int)dd;
}

static bool is_digit(char c)
{
    return c >= '0' && c <= '9';
}

static bool two_digits(const char *s, int *out)
{
    if (!is_digit(s[0]) || !is_digit(s[1]))
        return false;
    *out = (s[0] - '0') * 10 + (s[1] - '0');
    return true;
}

uint64_t fnv1a64(const void *data, size_t len)
{
    uint64_t h = UINT64_C(14695981039346656037);
    for (const unsigned char *p = data, *end = p + len; p < end; p++)
        h = (h ^ *p) * UINT64_C(1099511628211);
    return h;
}

int days_in_month(int y, int m)
{
    static const int dm[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (m == 2) {
        bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        return leap ? 29 : 28;
    }
    return dm[m - 1];
}

uint64_t rfc3339_dates_worked_out;

/* Whether the 19 bytes at s are the remembered front, ignoring byte 10. As
 * 16 + 3 bytes, which compile to loads; 19 would be a library call. */
static inline bool rfc3339_memo_is(bool ok, const char *prefix, const char *s)
{
    return ok && ((memcmp(s, prefix, 16) == 0 && memcmp(s + 16, prefix + 16, 3) == 0) ||
                  ((s[10] == 'T' || s[10] == 't' || s[10] == ' ') && memcmp(s, prefix, 10) == 0 &&
                   memcmp(s + 11, prefix + 11, 8) == 0));
}

/* The validated calendar seconds of the 19 bytes at s, or false. The memo
 * spares nearly every call; out of line so a memo hit needs no frame. */
[[gnu::noinline]] static bool rfc3339_wall(const char *s, int64_t *out)
{
    if (!is_digit(s[0]) || !is_digit(s[1]) || !is_digit(s[2]) || !is_digit(s[3]))
        return false;
    int year = (s[0] - '0') * 1000 + (s[1] - '0') * 100 + (s[2] - '0') * 10 + (s[3] - '0');

    int month, day, hour, minute, sec;
    if (s[4] != '-' || !two_digits(s + 5, &month) || s[7] != '-' || !two_digits(s + 8, &day))
        return false;
    if (s[10] != 'T' && s[10] != 't' && s[10] != ' ')
        return false;
    if (!two_digits(s + 11, &hour) || s[13] != ':' || !two_digits(s + 14, &minute) ||
        s[16] != ':' || !two_digits(s + 17, &sec))
        return false;

    if (month < 1 || month > 12 || day < 1 || day > days_in_month(year, month))
        return false;
    if (hour > 23 || minute > 59 || sec > 60)
        return false;
    if (sec == 60) /* leap second: clamp rather than reject */
        sec = 59;

    *out = days_from_civil_cached(year, month, day) * 86400 + hour * 3600 + minute * 60 + sec;
    rfc3339_dates_worked_out++;
    return true;
}

/* The memo rfc3339_parse keeps; see there. */
static char     rfc_memo_prefix[2][19];
static bool     rfc_memo_ok[2];
static int64_t  rfc_memo_wall[2];
static unsigned rfc_memo_last; /* which of the two was used last */
static unsigned rfc_memo_next; /* which of the two to try first */

/* What follows the 19 bytes the memo covers (fraction, zone, range check),
 * given the front's wall-clock seconds. */
static inline bool rfc3339_tail(const char *s, size_t len, int64_t wall, uint64_t *out_ns)
{
    size_t   i    = 19;
    uint32_t frac = 0;
    if (s[i] == '.') { /* s[19] exists: len >= 20 was checked at entry */
        i++;
        size_t start = i;
        /* Digit k is worth SCALE[k] ns: a lookup, not a division per digit. */
        static const uint32_t SCALE[9] = { 100000000u, 10000000u, 1000000u, 100000u, 10000u,
                                           1000u,      100u,      10u,      1u };
        size_t   digit = 0;
        uint32_t eight;
        /* Fast paths: a runtime's nine digits as eight plus one, and an
         * application's three (milliseconds) followed by a non-digit. */
        if (len - i >= 8 && swar_digits8(s + i, &eight)) {
            frac  = eight * 10u;
            digit = 8;
            i += 8;
        } else if (len - i >= 4 && is_digit(s[i]) && is_digit(s[i + 1]) && is_digit(s[i + 2]) &&
                   !is_digit(s[i + 3])) {
            frac = (uint32_t)(s[i] - '0') * 100000000u + (uint32_t)(s[i + 1] - '0') * 10000000u +
                   (uint32_t)(s[i + 2] - '0') * 1000000u;
            digit = 3;
            i += 3;
        }
        while (i < len && is_digit(s[i])) {
            if (digit < 9)
                frac += (uint32_t)(s[i] - '0') * SCALE[digit];
            digit++;
            i++;
        }
        if (i == start) /* '.' with no digits after it */
            return false;
    }

    int64_t offset_sec = 0;
    if (i >= len)
        return false;
    if (s[i] == 'Z' || s[i] == 'z') {
        i++;
    } else if (s[i] == '+' || s[i] == '-') {
        int sign = s[i] == '-' ? -1 : 1;
        i++;
        int oh, om;
        if (i + 2 > len || !two_digits(s + i, &oh))
            return false;
        i += 2;
        if (i < len && s[i] == ':')
            i++;
        if (i + 2 > len || !two_digits(s + i, &om))
            return false;
        i += 2;
        if (oh > 23 || om > 59)
            return false;
        offset_sec = sign * (oh * 3600 + om * 60);
    } else {
        return false;
    }
    if (i != len)
        return false;

    int64_t secs = wall - offset_sec;
    if (secs < 0) /* pre-epoch: refused */
        return false;
    /* Nanoseconds in a uint64 end at 2554-07-21T23:34:33.709551615Z; refuse
     * rather than wrap. The fraction counts: the last second can wrap too. */
    if (secs > 18446744073LL || (secs == 18446744073LL && frac > 709551615u))
        return false;

    *out_ns = (uint64_t)secs * 1000000000u + frac;
    return true;
}

/* A front not in the memo: computed and stored over the memo not used last.
 * A separate tail call, so a memo hit needs no frame. */
[[gnu::noinline]] static bool rfc3339_parse_new_front(const char *s, size_t len,
                                                     uint64_t *out_ns)
{
    int64_t wall;
    if (!rfc3339_wall(s, &wall))
        return false;
    unsigned m = rfc_memo_last ^ 1u;
    memcpy(rfc_memo_prefix[m], s, sizeof(rfc_memo_prefix[m]));
    rfc_memo_wall[m] = wall;
    rfc_memo_ok[m]   = true;
    rfc_memo_next    = m ^ 1u;
    rfc_memo_last    = m;
    return rfc3339_tail(s, len, wall, out_ns);
}

bool rfc3339_parse(const char *s, size_t len, uint64_t *out_ns)
{
    if (len < 20)
        return false;

    /* Lines within one second share the front "2026-08-27T14:21:02", so a
     * compare against a remembered, validated front replaces six field
     * parses. The separator at byte 10 is ignored: a text line's timestamp
     * may have a space where the runtime's has a T. The zone is in the tail.
     *
     * Two memos, as the runtime's UTC and the application's local time on
     * one line differ as wall clocks. When the last two calls alternated
     * between them, the other memo is tried first. */
    unsigned m = rfc_memo_next;
    if (!rfc3339_memo_is(rfc_memo_ok[m], rfc_memo_prefix[m], s)) {
        m ^= 1u;
        if (!rfc3339_memo_is(rfc_memo_ok[m], rfc_memo_prefix[m], s))
            return rfc3339_parse_new_front(s, len, out_ns);
    }
    rfc_memo_next = m == rfc_memo_last ? m : m ^ 1u;
    rfc_memo_last = m;
    return rfc3339_tail(s, len, rfc_memo_wall[m], out_ns);
}

const char DIGIT_PAIRS[201] = "00010203040506070809101112131415161718192021222324"
                              "25262728293031323334353637383940414243444546474849"
                              "50515253545556575859606162636465666768697071727374"
                              "75767778798081828384858687888990919293949596979899";

/* v in exactly `width` digits, zeroes in front. */
static char *put_digits(char *p, unsigned v, int width)
{
    int i = width;
    for (; i >= 2; i -= 2) {
        unsigned q = v / 100;
        memcpy(p + i - 2, DIGIT_PAIRS + 2 * (v - q * 100), 2);
        v = q;
    }
    if (i)
        p[0] = (char)('0' + v % 10);
    return p + width;
}

uint64_t rfc3339_memo_secs;
char     rfc3339_memo[21] = "1970-01-01T00:00:00.";

void rfc3339_second(uint64_t secs)
{
    int64_t  days = (int64_t)(secs / 86400u);
    uint32_t sod  = (uint32_t)(secs % 86400u);

    int y, m, d;
    civil_from_days(days, &y, &m, &d);

    char *p = rfc3339_memo;
    p    = put_digits(p, (unsigned)y, 4);
    *p++ = '-';
    p    = put_digits(p, (unsigned)m, 2);
    *p++ = '-';
    p    = put_digits(p, (unsigned)d, 2);
    *p++ = 'T';
    p    = put_digits(p, sod / 3600u, 2);
    *p++ = ':';
    p    = put_digits(p, (sod / 60u) % 60u, 2);
    *p++ = ':';
    p    = put_digits(p, sod % 60u, 2);
    *p   = '.';
    rfc3339_memo_secs = secs;
}

size_t rfc3339_format_local(uint64_t ns, char *out, size_t cap)
{
    time_t    secs = (time_t)(ns / 1000000000u);
    struct tm tm;
    /* An unset or UTC TZ gives the Z form. */
    if (!localtime_r(&secs, &tm) || tm.tm_gmtoff == 0)
        return rfc3339_format(ns, out, cap);
    if (cap < 36)
        return 0;

    long     off  = tm.tm_gmtoff;
    uint32_t frac = (uint32_t)(ns % 1000000000u);

    char *p = out;
    p    = put_digits(p, (unsigned)(tm.tm_year + 1900), 4);
    *p++ = '-';
    p    = put_digits(p, (unsigned)(tm.tm_mon + 1), 2);
    *p++ = '-';
    p    = put_digits(p, (unsigned)tm.tm_mday, 2);
    *p++ = 'T';
    p    = put_digits(p, (unsigned)tm.tm_hour, 2);
    *p++ = ':';
    p    = put_digits(p, (unsigned)tm.tm_min, 2);
    *p++ = ':';
    p    = put_digits(p, (unsigned)tm.tm_sec, 2);
    *p++ = '.';
    p    = put_digits(p, frac, 9);
    *p++ = off < 0 ? '-' : '+';
    if (off < 0)
        off = -off;
    p    = put_digits(p, (unsigned)(off / 3600), 2);
    *p++ = ':';
    p    = put_digits(p, (unsigned)((off / 60) % 60), 2);
    *p   = '\0';
    return (size_t)(p - out);
}

/* --------------------------------------------------------------- string -- */

/* The position past the ']' closing the bracket expression at p, or nullptr
 * if unclosed. Then the '[' matches literally, as in shells, so a typo does
 * not match everything. */
static const char *class_end(const char *p)
{
    const char *q = p + 1;
    if (*q == '!' || *q == '^')
        q++;
    if (*q == ']') /* a ']' immediately after the (negated) open is literal */
        q++;
    while (*q && *q != ']') {
        if (*q == '\\' && q[1])
            q++;
        q++;
    }
    return *q == ']' ? q + 1 : nullptr;
}

static bool class_match(const char *p, unsigned char c)
{
    const char *q      = p + 1;
    bool        negate = false;
    bool        hit    = false;

    if (*q == '!' || *q == '^') {
        negate = true;
        q++;
    }

    for (bool first = true; *q && (*q != ']' || first); first = false) {
        if (*q == '\\' && q[1])
            q++;
        unsigned char lo = (unsigned char)*q++;

        /* "a-z", but a trailing '-' before the close is a literal '-'. */
        if (*q == '-' && q[1] && q[1] != ']') {
            q++;
            if (*q == '\\' && q[1])
                q++;
            unsigned char hi = (unsigned char)*q++;
            if (c >= lo && c <= hi)
                hit = true;
        } else if (c == lo) {
            hit = true;
        }
    }
    return hit != negate;
}

/* The backtracking matcher: on a mismatch the last '*' takes one more byte
 * and the rest of the pattern is retried. Iterative, but it can cost the
 * pattern's length per subject byte ("*aaa...ab", 256 bytes, against a 256 KB
 * line of a's is sixty million steps). So it counts pattern bytes read and
 * returns -1 past `budget`; otherwise 1 for a match, 0 for none. */
static int glob_backtrack(const char *pattern, const char *s, size_t n, size_t budget)
{
    const char *star  = nullptr; /* pattern position just after the last '*' */
    size_t      retry = 0;       /* subject position that '*' last consumed up to */
    size_t      i     = 0;
    size_t      spent = 0;

    while (i < n) {
        if (*pattern == '*') {
            while (*pattern == '*')
                pattern++;
            if (*pattern == '\0')
                return 1; /* a trailing '*' takes whatever is left */
            star  = pattern;
            retry = i;
            continue;
        }

        unsigned char c    = (unsigned char)s[i];
        const char   *next = nullptr;
        bool          hit  = false;

        if (*pattern == '?') {
            hit  = true;
            next = pattern + 1;
        } else if (*pattern == '[' && (next = class_end(pattern)) != nullptr) {
            hit = class_match(pattern, c);
        } else if (*pattern == '\\' && pattern[1]) {
            hit  = (unsigned char)pattern[1] == c;
            next = pattern + 2;
        } else if (*pattern != '\0') {
            hit  = (unsigned char)*pattern == c;
            next = pattern + 1;
        }
        spent += next ? (size_t)(next - pattern) : 1;
        if (spent > budget)
            return -1;

        if (hit) {
            pattern = next;
            i++;
        } else if (star) {
            /* Backtrack: let the last '*' swallow one more byte. */
            pattern = star;
            i       = ++retry;
        } else {
            return 0;
        }
    }

    while (*pattern == '*')
        pattern++;
    return *pattern == '\0';
}

/* One position of a pattern, as the automaton takes it. */
typedef struct {
    const char *at; /* where it is written in the pattern */
    uint8_t     kind;
    uint8_t     lit;
} glob_unit;

enum : uint8_t { GLOB_LIT, GLOB_ANY, GLOB_CLASS, GLOB_STAR };

/* Reads the pattern position at p as glob_backtrack does (a run of '*' is
 * one; an unclosed '[' or a trailing '\' is literal); returns the next. */
static const char *glob_unit_at(const char *p, glob_unit *u)
{
    if (*p == '*') {
        *u = (glob_unit){ p, GLOB_STAR, 0 };
        while (*p == '*')
            p++;
        return p;
    }
    if (*p == '?') {
        *u = (glob_unit){ p, GLOB_ANY, 0 };
        return p + 1;
    }
    const char *end = *p == '[' ? class_end(p) : nullptr;
    if (end) {
        *u = (glob_unit){ p, GLOB_CLASS, 0 };
        return end;
    }
    if (*p == '\\' && p[1]) {
        *u = (glob_unit){ p, GLOB_LIT, (uint8_t)p[1] };
        return p + 2;
    }
    *u = (glob_unit){ p, GLOB_LIT, (uint8_t)*p };
    return p + 1;
}

static size_t glob_units(const char *p, glob_unit *u)
{
    size_t m = 0;
    while (*p)
        p = glob_unit_at(p, &u[m++]);
    return m;
}

/* A pattern as a bit-parallel automaton: bit k means "the first k positions
 * match what has been read", 64 positions per word. Each subject byte moves
 * on the bits of the positions it fits, and a '*' keeps its own: a few
 * operations per word, whatever the pattern. */
typedef struct {
    const char *key;        /* the address the pattern was given at */
    char       *pattern;    /* the pattern itself, which `u` points into */
    glob_unit  *u;
    size_t      m;          /* positions */
    size_t      w;          /* words in a set of them */
    uint64_t   *rows;       /* the positions each byte fits: 256 rows of w words */
    uint64_t   *star;       /* the positions that are '*' */
    uint64_t   *d, *next;   /* the positions reached, before a byte and after */
    bool        known[256]; /* whether a byte's row has been worked out */
} glob_auto;

static void glob_auto_free(glob_auto *a)
{
    if (!a)
        return;
    free(a->rows);
    free(a->u);
    free(a->pattern);
    free(a);
}

static glob_auto *glob_compile(const char *pattern)
{
    size_t     plen = strlen(pattern);
    glob_auto *a    = calloc(1, sizeof(*a));
    if (!a)
        return nullptr;
    a->pattern = malloc(plen + 1);
    a->u       = malloc((plen + 1) * sizeof(*a->u));
    if (!a->pattern || !a->u) {
        glob_auto_free(a);
        return nullptr;
    }
    memcpy(a->pattern, pattern, plen + 1);
    a->m    = glob_units(a->pattern, a->u);
    a->w    = (a->m + 1 + 63) / 64;
    a->rows = calloc((256 + 3) * a->w, sizeof(uint64_t));
    if (!a->rows) {
        glob_auto_free(a);
        return nullptr;
    }
    a->star = a->rows + 256 * a->w;
    a->d    = a->star + a->w;
    a->next = a->d + a->w;
    for (size_t k = 0; k < a->m; k++)
        if (a->u[k].kind == GLOB_STAR)
            a->star[k / 64] |= 1ULL << (k % 64);
    return a;
}

/* The positions byte c fits, computed the first time c is seen. */
static const uint64_t *glob_row(glob_auto *a, unsigned char c)
{
    uint64_t *row = a->rows + (size_t)c * a->w;
    if (!a->known[c]) {
        a->known[c] = true;
        for (size_t k = 0; k < a->m; k++) {
            const glob_unit *u = &a->u[k];
            if (u->kind == GLOB_ANY || (u->kind == GLOB_LIT && u->lit == c) ||
                (u->kind == GLOB_CLASS && class_match(u->at, c)))
                row[k / 64] |= 1ULL << (k % 64);
        }
    }
    return row;
}

/* A '*' also matches nothing, so a position reached before one is reached
 * after it too. A run of '*' is one position, so one pass suffices. */
static void glob_close(uint64_t *v, const uint64_t *star, size_t w)
{
    uint64_t carry = 0;
    for (size_t j = 0; j < w; j++) {
        uint64_t e = v[j] & star[j];
        v[j] |= (e << 1) | carry;
        carry = e >> 63;
    }
}

static bool glob_run(glob_auto *a, const char *s, size_t n)
{
    size_t    w = a->w;
    uint64_t *d = a->d, *next = a->next;
    memset(d, 0, w * sizeof(*d));
    d[0] = 1;
    glob_close(d, a->star, w);
    for (size_t i = 0; i < n; i++) {
        const uint64_t *row   = glob_row(a, (unsigned char)s[i]);
        uint64_t        carry = 0, alive = 0;
        for (size_t j = 0; j < w; j++) {
            uint64_t step = d[j] & row[j];
            next[j]       = (step << 1) | carry | (d[j] & a->star[j]);
            carry         = step >> 63;
            alive |= next[j];
        }
        if (!alive)
            return false;
        glob_close(next, a->star, w);
        uint64_t *t = d;
        d           = next;
        next        = t;
    }
    return (d[a->m / 64] >> (a->m % 64)) & 1;
}

/* Automata of costly patterns, keyed by the pattern's address (a pattern
 * lives as long as its config and is matched on every line) and checked
 * against its text, since the address may be reused. Usually there are none;
 * past GLOB_KEPT the oldest is replaced. */
enum { GLOB_KEPT = 16 };
static glob_auto *g_glob_kept[GLOB_KEPT];
static size_t     g_glob_kept_n;
static size_t     g_glob_oldest;

static glob_auto *glob_kept(const char *pattern)
{
    for (size_t i = 0; i < g_glob_kept_n; i++) {
        glob_auto *a = g_glob_kept[i];
        if (a->key == pattern && strcmp(a->pattern, pattern) == 0)
            return a;
    }
    return nullptr;
}

static glob_auto *glob_keep(const char *pattern)
{
    glob_auto *a = glob_compile(pattern);
    if (!a)
        return nullptr;
    a->key      = pattern;
    size_t slot = g_glob_kept_n;
    for (size_t i = 0; i < g_glob_kept_n; i++)
        if (g_glob_kept[i]->key == pattern) {
            slot = i; /* the pattern the address held before */
            break;
        }
    if (slot == GLOB_KEPT) {
        slot          = g_glob_oldest;
        g_glob_oldest = (g_glob_oldest + 1) % GLOB_KEPT;
    }
    if (slot < g_glob_kept_n)
        glob_auto_free(g_glob_kept[slot]);
    else
        g_glob_kept_n++;
    g_glob_kept[slot] = a;
    return a;
}

void glob_cache_free(void)
{
    for (size_t i = 0; i < g_glob_kept_n; i++)
        glob_auto_free(g_glob_kept[i]);
    g_glob_kept_n = 0;
    g_glob_oldest = 0;
}

bool glob_match_linear(const char *pattern, const char *s, size_t n)
{
    glob_auto *a = glob_compile(pattern);
    if (!a)
        return glob_backtrack(pattern, s, n, SIZE_MAX) == 1;
    bool hit = glob_run(a, s, n);
    glob_auto_free(a);
    return hit;
}

bool glob_match_n(const char *pattern, const char *s, size_t n)
{
    glob_auto *a = g_glob_kept_n ? glob_kept(pattern) : nullptr;
    if (a)
        return glob_run(a, s, n);
    /* Four pattern bytes per subject byte, plus 1024: more than ordinary
     * patterns need, and no match costs more than a few reads of the line. */
    size_t budget = n < (SIZE_MAX - 1024) / 4 ? 4 * n + 1024 : SIZE_MAX;
    int    r      = glob_backtrack(pattern, s, n, budget);
    if (r >= 0)
        return r == 1;
    a = glob_keep(pattern);
    return a ? glob_run(a, s, n) : glob_backtrack(pattern, s, n, SIZE_MAX) == 1;
}

bool line_v8_frame(const char *s, size_t len)
{
    size_t i = 0;
    while (i < len && (s[i] == ' ' || s[i] == '\t'))
        i++;
    return i > 0 && i + 3 < len && s[i] == 'a' && s[i + 1] == 't' && s[i + 2] == ' ';
}

bool line_error_led(const char *s, size_t len)
{
    size_t i = 0;
    while (i < len && s[i] == ' ')
        i++;
    size_t tok = i;
    /* Error class names end well within 48 characters. The bound keeps a
     * line-long token (a base64 dump) from being scanned on every line. */
    size_t stop = tok + 48 < len ? tok + 48 : len;
    while (i < stop &&
           ((s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z') ||
            (s[i] >= '0' && s[i] <= '9') || s[i] == '_'))
        i++;
    if (i == stop && stop != len)
        return false; /* the token outruns any severity word */
    if (i - tok < 5 || i >= len || memcmp(s + i - 5, "Error", 5) != 0)
        return false;
    if (s[i] == ':')
        return true;
    /* Node brackets the code: "TypeError [ERR_INVALID_ARG_TYPE]: ..." */
    if (s[i] == ' ' && i + 1 < len && s[i + 1] == '[') {
        size_t j = i + 2, jstop = j + 40 < len ? j + 40 : len;
        while (j < jstop &&
               ((s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= '0' && s[j] <= '9') || s[j] == '_'))
            j++;
        return j > i + 2 && j + 1 < len && s[j] == ']' && s[j + 1] == ':';
    }
    return false;
}

bool glob_match(const char *pattern, const char *s)
{
    return glob_match_n(pattern, s, strlen(s));
}

/* How rare a byte is in log lines, as a rank. A piece is searched for by its
 * rarest byte, so most of the line is skipped 16 bytes a step. Speed only. */
static unsigned glob_byte_rank(unsigned char c)
{
    if (c == ' ' || c == 'e' || c == 't' || c == 'a' || c == 'o' || c == 'i' || c == 'n' ||
        c == 's' || c == 'r')
        return 0;
    if ((c >= 'a' && c <= 'z') || c == '"' || c == ':' || c == ',' || c == '=' || c == '.' ||
        c == '-' || c == '_' || c == '/')
        return 1;
    if (c >= '0' && c <= '9')
        return 2;
    return 3;
}

bool glob_plan_make(glob_plan *g, arena *a, const char *pattern)
{
    *g = (glob_plan){ .pattern = pattern, .kind = GLOB_PLAN_GENERAL };

    /* What the pattern is made of: text and stars only, or more. */
    size_t    stars = 0, text = 0;
    glob_unit u;
    for (const char *p = pattern; *p;) {
        p = glob_unit_at(p, &u);
        if (u.kind == GLOB_ANY || u.kind == GLOB_CLASS)
            return true;
        if (u.kind == GLOB_STAR)
            stars++;
        else
            text++;
    }
    if (stars > UINT16_MAX)
        return true;

    /* The unescaped text, and the pieces between two stars. */
    char       *bytes = arena_alloc(a, text + 1);
    glob_piece *mid   = stars > 1 ? arena_calloc(a, (stars - 1) * sizeof(*mid)) : nullptr;
    if (!bytes || (stars > 1 && !mid))
        return false;

    size_t at = 0, piece = 0, seen = 0, from = 0;
    for (const char *p = pattern;; ) {
        bool end = *p == '\0';
        if (!end)
            p = glob_unit_at(p, &u);
        if (!end && u.kind == GLOB_LIT) {
            bytes[at++] = (char)u.lit;
            continue;
        }
        /* A star, or the end: the piece before it is whole. */
        size_t len = at - from;
        if (seen == 0) {
            g->head     = bytes + from;
            g->head_len = (uint32_t)len;
        }
        if (end && seen > 0) {
            g->tail     = bytes + from;
            g->tail_len = (uint32_t)len;
        } else if (seen > 0 && len > 0 && piece + 1 < stars) {
            /* A piece between two stars. */
            glob_piece *m = &mid[piece++];
            m->s          = bytes + from;
            m->len        = (uint32_t)len;
            for (size_t k = 1; k < len; k++)
                if (glob_byte_rank((unsigned char)m->s[k]) >
                    glob_byte_rank((unsigned char)m->s[m->at]))
                    m->at = (uint32_t)k;
        }
        if (end)
            break;
        from = at;
        seen++;
    }
    bytes[at] = '\0';
    if (!g->tail)
        g->tail = bytes + at;
    g->mid       = mid;
    g->mid_count = (uint16_t)piece;
    g->min_len   = at;
    if (stars == 0)
        g->kind = GLOB_PLAN_EXACT;
    else if (at == 0)
        g->kind = GLOB_PLAN_ALL;
    else if (stars == 1 && g->head_len == at)
        g->kind = GLOB_PLAN_BEGINS;
    else
        g->kind = GLOB_PLAN_PIECES;
    return true;
}

/* Where the piece first occurs in [p, end), or nullptr. *spent counts bytes
 * compared at failed places; past `budget` it returns nullptr. */
static const char *glob_piece_find(const glob_piece *m, const char *p, const char *end,
                                   size_t *spent, size_t budget)
{
    if ((size_t)(end - p) < m->len)
        return nullptr;
    const unsigned char c     = (unsigned char)m->s[m->at];
    const char         *q     = p + m->at;
    const char         *q_end = end - (m->len - 1 - m->at);
    while (q < q_end) {
        const char *hit = mem_find(q, c, (size_t)(q_end - q));
        if (!hit)
            return nullptr;
        if (mem_eq(hit - m->at, m->s, m->len))
            return hit - m->at;
        *spent += m->len;
        if (*spent > budget)
            return nullptr;
        q = hit + 1;
    }
    return nullptr;
}

bool glob_plan_match_pieces(const glob_plan *g, const char *s, size_t n)
{
    if (g->kind != GLOB_PLAN_PIECES)
        return glob_match_n(g->pattern, s, n);

    if (n < g->min_len || !mem_eq(s, g->head, g->head_len) ||
        !mem_eq(s + n - g->tail_len, g->tail, g->tail_len))
        return false;

    /* Each piece at its first fit after the one before: plain text matches
     * one way, so the earliest place leaves the most for the rest. Budgeted
     * like glob_match_n's backtracking; over budget it goes there. */
    const char *p      = s + g->head_len;
    const char *end    = s + n - g->tail_len;
    size_t      spent  = 0;
    size_t      budget = n < (SIZE_MAX - 1024) / 4 ? 4 * n + 1024 : SIZE_MAX;
    for (uint16_t i = 0; i < g->mid_count; i++) {
        p = glob_piece_find(&g->mid[i], p, end, &spent, budget);
        if (!p)
            return spent > budget && glob_match_n(g->pattern, s, n);
        p += g->mid[i].len;
    }
    return true;
}

bool parse_size(const char *s, uint64_t *out_bytes)
{
    while (*s == ' ' || *s == '\t')
        s++;
    if (!is_digit(*s))
        return false;

    uint64_t v = 0;
    while (is_digit(*s)) {
        if (v > (UINT64_MAX - 9) / 10)
            return false;
        v = v * 10 + (uint64_t)(*s - '0');
        s++;
    }
    while (*s == ' ' || *s == '\t')
        s++;

    char unit[4] = { 0 };
    for (size_t i = 0; i < 3 && s[i]; i++)
        unit[i] = (char)tolower((unsigned char)s[i]);

    uint64_t mult;
    if (unit[0] == '\0' || strcmp(unit, "b") == 0)
        mult = 1u;
    else if (strcmp(unit, "k") == 0 || strcmp(unit, "kb") == 0 || strcmp(unit, "kib") == 0)
        mult = 1024u;
    else if (strcmp(unit, "m") == 0 || strcmp(unit, "mb") == 0 || strcmp(unit, "mib") == 0)
        mult = 1048576u;
    else if (strcmp(unit, "g") == 0 || strcmp(unit, "gb") == 0 || strcmp(unit, "gib") == 0)
        mult = 1073741824u;
    else
        return false;

    if (s[strlen(unit)] != '\0')
        return false;
    if (v > UINT64_MAX / mult)
        return false;

    *out_bytes = v * mult;
    return true;
}

bool parse_duration(const char *s, uint64_t *out_ms)
{
    while (*s == ' ' || *s == '\t')
        s++;
    if (!is_digit(*s))
        return false;

    uint64_t v = 0;
    while (is_digit(*s)) {
        if (v > (UINT64_MAX - 9) / 10)
            return false;
        v = v * 10 + (uint64_t)(*s - '0');
        s++;
    }
    while (*s == ' ' || *s == '\t')
        s++;

    uint64_t mult;
    if (strcmp(s, "ms") == 0 || (*s == '\0' && v == 0)) /* a bare 0 needs no unit */
        mult = 1u;
    else if (strcmp(s, "s") == 0)
        mult = 1000u;
    else if (strcmp(s, "m") == 0)
        mult = 60u * 1000u;
    else if (strcmp(s, "h") == 0)
        mult = 60u * 60u * 1000u;
    else
        return false;

    if (v > UINT64_MAX / mult)
        return false;
    *out_ms = v * mult;
    return true;
}

file_error file_error_of(int err)
{
    switch (err) {
    case EACCES:
    case EPERM:
        return FILE_ERR_PERMISSION;
    case ENOENT:
    case ENOTDIR:
        return FILE_ERR_MISSING;
    case EMFILE:
    case ENFILE:
        return FILE_ERR_DESCRIPTORS;
    case ENOSPC:
    case EDQUOT:
        return FILE_ERR_NO_SPACE;
    case EROFS:
        return FILE_ERR_READ_ONLY;
    case 0:
    case ENOMEM:
        return FILE_ERR_MEMORY;
    case EIO:
    case ENXIO:
    case ENODEV:
    case ESTALE:
    case EUCLEAN:
    case EREMOTEIO:
        return FILE_ERR_IO;
    default:
        return FILE_ERR_OTHER;
    }
}

const char *file_error_name(file_error cause)
{
    static const char *const NAME[FILE_ERR_CAUSES] = {
        [FILE_ERR_PERMISSION] = "permission", [FILE_ERR_MISSING] = "missing",
        [FILE_ERR_DESCRIPTORS] = "descriptors", [FILE_ERR_NO_SPACE] = "no_space",
        [FILE_ERR_READ_ONLY] = "read_only",   [FILE_ERR_MEMORY] = "memory",
        [FILE_ERR_IO] = "io",                 [FILE_ERR_OTHER] = "other",
    };
    return (unsigned)cause < FILE_ERR_CAUSES ? NAME[cause] : "other";
}

bool token_file_read(const char *path, char *out, size_t cap)
{
    if (cap < 2)
        return false;
    /* Zeroed first, and the last byte is never read into: always terminated. */
    memset(out, 0, cap);
    FILE *f = fopen(path, "re");
    if (!f)
        return false;
    size_t n    = fread(out, 1, cap - 1, f);
    bool   more = n == cap - 1 && fgetc(f) != EOF;
    fclose(f);
    if (more) {
        out[0] = '\0';
        return false;
    }
    char *br = strpbrk(out, "\r\n");
    if (br)
        *br = '\0';
    return out[0] != '\0';
}

size_t str_copy(char *dst, size_t dst_size, const char *src)
{
    size_t len = strlen(src);
    if (dst_size) {
        size_t n = LA_MIN(len, dst_size - 1);
        memcpy(dst, src, n);
        dst[n] = '\0';
    }
    return len;
}

/* ---------------------------------------------------------------- base64 -- */

/* One lookup per digit. '-' and '_' decode like '+' and '/', the only
 * characters where the standard and URL-safe alphabets differ. */
static const unsigned char B64[256] = {
    ['A'] = 0,  ['B'] = 1,  ['C'] = 2,  ['D'] = 3,  ['E'] = 4,  ['F'] = 5,  ['G'] = 6,
    ['H'] = 7,  ['I'] = 8,  ['J'] = 9,  ['K'] = 10, ['L'] = 11, ['M'] = 12, ['N'] = 13,
    ['O'] = 14, ['P'] = 15, ['Q'] = 16, ['R'] = 17, ['S'] = 18, ['T'] = 19, ['U'] = 20,
    ['V'] = 21, ['W'] = 22, ['X'] = 23, ['Y'] = 24, ['Z'] = 25, ['a'] = 26, ['b'] = 27,
    ['c'] = 28, ['d'] = 29, ['e'] = 30, ['f'] = 31, ['g'] = 32, ['h'] = 33, ['i'] = 34,
    ['j'] = 35, ['k'] = 36, ['l'] = 37, ['m'] = 38, ['n'] = 39, ['o'] = 40, ['p'] = 41,
    ['q'] = 42, ['r'] = 43, ['s'] = 44, ['t'] = 45, ['u'] = 46, ['v'] = 47, ['w'] = 48,
    ['x'] = 49, ['y'] = 50, ['z'] = 51, ['0'] = 52, ['1'] = 53, ['2'] = 54, ['3'] = 55,
    ['4'] = 56, ['5'] = 57, ['6'] = 58, ['7'] = 59, ['8'] = 60, ['9'] = 61, ['+'] = 62,
    ['/'] = 63, ['-'] = 62, ['_'] = 63,
};

/* Bytes missing from the table read as 0, like 'A'; only 'A' is valid. */
static bool b64_bad(unsigned char c)
{
    return B64[c] == 0 && c != 'A';
}

ssize_t base64_decode(void *dst, size_t cap, const char *src, size_t src_len)
{
    /* Trailing padding carries no bits; anything after it is not input. */
    while (src_len && src[src_len - 1] == '=')
        src_len--;

    /* Four digits carry three bytes; one leftover digit is invalid. */
    if (src_len % 4 == 1)
        return -1;

    size_t   out = 0;
    uint32_t acc = 0;
    unsigned bits = 0;

    for (size_t i = 0; i < src_len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (b64_bad(c))
            return -1;
        acc  = (acc << 6) | B64[c];
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (out >= cap)
                return -1;
            ((unsigned char *)dst)[out++] = (unsigned char)((acc >> bits) & 0xff);
        }
    }

    /* The leftover bits are padding and must be zero. */
    if (bits && (acc & ((1u << bits) - 1u)) != 0)
        return -1;

    return (ssize_t)out;
}

/* The standard alphabet ('+/', as HTTP headers need), indexed by six bits. */
static const char B64_DIGIT[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                  "abcdefghijklmnopqrstuvwxyz"
                                  "0123456789+/";

ssize_t base64_encode(char *dst, size_t cap, const void *src, size_t len)
{
    /* Four digits per three bytes, a remainder padded to four, plus the NUL. */
    size_t need = (len + 2) / 3 * 4;
    if (cap < need + 1)
        return -1;

    const unsigned char *p   = src;
    size_t               out = 0;
    size_t               i   = 0;
    for (; i + 3 <= len; i += 3) {
        uint32_t v = ((uint32_t)p[i] << 16) | ((uint32_t)p[i + 1] << 8) | p[i + 2];
        dst[out++] = B64_DIGIT[(v >> 18) & 0x3f];
        dst[out++] = B64_DIGIT[(v >> 12) & 0x3f];
        dst[out++] = B64_DIGIT[(v >> 6) & 0x3f];
        dst[out++] = B64_DIGIT[v & 0x3f];
    }

    /* One or two bytes left: the digits that carry bits, then '='. */
    if (i < len) {
        uint32_t v = (uint32_t)p[i] << 16;
        if (i + 1 < len)
            v |= (uint32_t)p[i + 1] << 8;
        dst[out++] = B64_DIGIT[(v >> 18) & 0x3f];
        dst[out++] = B64_DIGIT[(v >> 12) & 0x3f];
        dst[out++] = i + 1 < len ? B64_DIGIT[(v >> 6) & 0x3f] : '=';
        dst[out++] = '=';
    }

    dst[out] = '\0';
    return (ssize_t)out;
}

/* ------------------------------------------------------------- identity -- */

static uint64_t birth_of(int dirfd, const char *path, int flags)
{
    struct statx sx;
    if (statx(dirfd, path, flags | AT_STATX_SYNC_AS_STAT, STATX_BTIME, &sx) != 0 ||
        !(sx.stx_mask & STATX_BTIME) || sx.stx_btime.tv_sec <= 0)
        return 0;
    return (uint64_t)sx.stx_btime.tv_sec * 1000000000ull + (uint64_t)sx.stx_btime.tv_nsec;
}

uint64_t file_birth_ns(int fd)
{
    return birth_of(fd, "", AT_EMPTY_PATH);
}

uint64_t path_birth_ns(const char *path)
{
    return birth_of(AT_FDCWD, path, 0);
}
