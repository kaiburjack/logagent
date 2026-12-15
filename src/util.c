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
        /* RFC 3986 unreserved. Everything else is escaped, which is more than
         * strictly required and costs nothing here. */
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

    /* Empty rather than half-decoded. Every caller reads the buffer whether
     * this said yes or no, and a part-written one does not merely hold a
     * truncated value: in a slot that is reused -- a subscriber table's -- the
     * bytes past the prefix this call wrote are the previous occupant's. */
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

/* xorshift32. Seeded from the pid and the clock, which is enough to make two
 * pods started in the same second disagree, and is the whole requirement. */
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
    /* The header is 24 bytes on LP64, so without this the payload would start
     * 8 bytes past a 16-byte boundary and every "aligned" offset inside it
     * would be misaligned by 8. */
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

    /* A large request gets a dedicated block spliced in *behind* the head so
     * the head block's remaining space stays available for small allocations. */
    if (need > a->block_size / 2) {
        arena_block *big = arena_new_block(a, need);
        if (!big)
            return nullptr;
        big->used = need;
        if (!b) {
            /* Nothing to splice behind yet. An ordinary block goes in front,
             * so that the oversized one is reachable as head->next and a
             * reset can free it: made the head instead, it always has room,
             * nothing is ever pushed in front of it, and it is pinned for the
             * life of the arena. One 4 MB line arriving first would hold its
             * block for the process's life, where the same line arriving
             * second does not. */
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

/* The appends as GCC's analyzer sees them; every other build has util.h's
 * inline ones, and the reason is written there. */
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
    /* What it would have written, not what it did -- and only n + 1 bytes were
     * reserved. Taking it at its word on a disagreement between the two passes
     * puts len past cap, where buf_reserve's cap - len underflows and every
     * later append writes past the block with no growth at all. */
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

/* Returns the length of the UTF-8 sequence starting at p, or 0 if the bytes
 * are not a valid, shortest-form, non-surrogate encoding. */
size_t utf8_seq_len(const unsigned char *p, size_t avail)
{
    if (avail == 0)
        return 0; /* the header offers 0 as an input; reading p[0] first is a byte past the end */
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

/* The lanes of a word that need a look before they can go into a JSON
 * string as they are: a control byte, a quote, a backslash, or a byte with
 * its high bit set. Zero says all eight can. */
static inline uint64_t json_special(uint64_t v)
{
    return swar_has_less(v, 0x20) | swar_has_byte(v, '"') | swar_has_byte(v, '\\') |
           (v & SWAR_HIGHS);
}

/* The same of sixteen bytes at once, a lane each. Below 0x20 and at 0x80 or
 * above is one unsigned compare once 0x20 is taken away: the control bytes
 * wrap round to the top. */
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

/* How much of the front of p[0..n) is known to need no escaping: n when
 * none of it does. Sixteen bytes at a time while sixteen are left, else a
 * word, and the last block or word read from the end rather than a byte loop
 * over what is left of it. A string with something in its tail gets back
 * only the blocks before it, which is all the caller needs: the rest is the
 * slow path's to walk. */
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

/* The same n bytes copied as two halves that overlap, so that the escaper's
 * entry point can finish a short string without calling anything. 1 <= n <= 32. */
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

/* An append the buffer is known to have room for, by memcpy. Its own
 * function so that the escaper's entry point makes no call it has to come
 * back from, and so needs to save nothing on the way in. */
[[gnu::noinline]] static int append_fits(buf *b, const char *s, size_t n)
{
    size_t at = b->len;
    b->len    = at + n;
    memcpy(b->p + at, s, n);
    return 0;
}

/* The string that does have something to escape, from byte i on; everything
 * before i is known clean and not yet written. */
[[gnu::noinline]] static int json_escape_from(buf *b, const char *s, size_t n, size_t i)
{
    static const char hex[] = "0123456789abcdef";
    const unsigned char *p = (const unsigned char *)s;

    /* Room for the string as it stands; each escape then grows it a little. */
    if (buf_reserve(b, n) != 0 || buf_append(b, s, i) != 0)
        return -1;

    while (i < n) {
        /* Almost none of a log line needs escaping, so find the run that does
         * not and take it in one append. A byte at a time through buf_putc is
         * a call and a capacity check per character, and lands near the top of
         * the profile.
         *
         * Words while a word is left, the way the JSON parser scans a
         * string: a lane under 0x20, a quote, a backslash or a high bit set
         * is a byte that needs looking at, and the lowest such lane is where
         * the run ends. The byte loop then finishes a tail too short for a
         * word, or re-tests the one byte a word found. */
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
    /* Almost no string that reaches here has anything in it to escape: a
     * key, a level, a logger, a thread name, most messages. Those are the
     * ones this function is for -- a few words to see that they are clean and
     * one copy -- and every call it makes is its last act, so that it needs
     * no frame of its own: it runs several times for every log line and the
     * strings average twenty bytes, where the entry and exit of a larger
     * function cost more than the scan. Anything else goes to the loop
     * above. */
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
        /* What is left is shorter than a block, so it is read as the last
         * whole one. The bytes that block shares with the one before were
         * just found clean, so its first hit is the first hit. */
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
    /* Back to the start of the sequence the cut landed inside. At most three
     * bytes: a sequence is four at the longest, so a fourth continuation byte
     * is not part of one and there is nothing to back out of. Unbounded, a
     * value that is entirely continuation bytes -- binary in a lifted field --
     * walks all the way to zero and the whole value is thrown away, which on
     * a Loki label is the empty stream label the caller is trying to avoid. */
    size_t n = cap;
    for (int back = 0; back < 3 && n > 0 && ((unsigned char)s[n] & 0xC0) == 0x80; back++)
        n--;
    return n;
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
    /* Nothing to keep at all: release rather than realloc to zero, which
     * frees the block and hands back nullptr -- a dangling p with its old
     * cap, and the next append writes into freed memory. */
    if (want == 0) {
        buf_free(b);
        return;
    }
    /* A realloc that shrinks can still fail, and glibc's may return a
     * different block; either way the buffer is intact and the only thing
     * lost is the saving. */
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

/* Consecutive log lines carry the same date essentially always, and this runs
 * once per line on the CRI timestamp. A pure function of three small integers,
 * so the last answer is worth remembering: it turns six divisions into three
 * comparisons. A real date never has month zero, so the zeroed initial state
 * cannot be hit. */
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

/* Whether the nineteen bytes at s are the remembered front of a timestamp,
 * the separator at byte 10 aside.
 *
 * Sixteen bytes and three rather than nineteen at once: a compare of a word
 * or two the compiler turns into loads, one it cannot becomes a call to the
 * library, and this is two calls per line of text. */
static inline bool rfc3339_memo_is(bool ok, const char *prefix, const char *s)
{
    return ok && ((memcmp(s, prefix, 16) == 0 && memcmp(s + 16, prefix + 16, 3) == 0) ||
                  ((s[10] == 'T' || s[10] == 't' || s[10] == ' ') && memcmp(s, prefix, 10) == 0 &&
                   memcmp(s + 11, prefix + 11, 8) == 0));
}

/* The calendar seconds of the nineteen bytes at s, validated, or false: what
 * the memo below spares nearly every call. Out of line, so that a call the
 * memo answers needs no frame. */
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

/* The memo rfc3339_parse keeps; see there. Single-threaded, like
 * everything here. */
static char     rfc_memo_prefix[2][19];
static bool     rfc_memo_ok[2];
static int64_t  rfc_memo_wall[2];
static unsigned rfc_memo_last; /* which of the two was used last */
static unsigned rfc_memo_next; /* which of the two to try first */

/* Everything after the nineteen bytes the memo covers: the fraction, the
 * zone, and the bounds, given the wall-clock seconds of the front. */
static inline bool rfc3339_tail(const char *s, size_t len, int64_t wall, uint64_t *out_ns)
{
    size_t   i    = 19;
    uint32_t frac = 0;
    if (s[i] == '.') { /* s[19] exists: len >= 20 was checked at entry */
        i++;
        size_t start = i;
        /* The first digit is worth 1e8 ns, the ninth 1. Looked up rather than
         * divided down: a nanosecond timestamp has nine of them and this runs
         * on every line, so it was nine integer divisions per log line. */
        static const uint32_t SCALE[9] = { 100000000u, 10000000u, 1000000u, 100000u, 10000u,
                                           1000u,      100u,      10u,      1u };
        size_t   digit = 0;
        uint32_t eight;
        /* A runtime's timestamp carries nine digits, so the fraction is a
         * word of digits and one more: the word is converted in one go and
         * the loop takes the ninth. An application's carries three --
         * milliseconds, as Java and most loggers write them -- which are
         * taken at once when a byte that is not a digit follows. Anything
         * else is read a digit at a time. */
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
    if (secs < 0) /* pre-epoch timestamps are not something we ship */
        return false;
    /* Nanoseconds in a uint64 run out on 2554-07-21, and the year here comes
     * from four digits of somebody's log line, so 9999 is reachable and wraps
     * silently. The same boundary the JSON number path enforces: a date we
     * cannot represent is refused, not folded into a plausible-looking one.
     *
     * The fraction is part of the sum and therefore part of the check. On the
     * last representable second, 2554-07-21T23:34:33Z, everything from
     * .709551616 up wraps to 1970 -- a one-second window that a check on the
     * seconds alone lets straight through. */
    if (secs > 18446744073LL || (secs == 18446744073LL && frac > 709551615u))
        return false;

    *out_ns = (uint64_t)secs * 1000000000u + frac;
    return true;
}

/* A front the memo does not have: worked out, remembered over the memo that
 * was not used last, and the rest read as for any other. A call of its own,
 * reached as the last thing rfc3339_parse does, so that a call the memo
 * answers needs no frame for it. */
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

    /* Consecutive lines land within the same second, so the civil front of
     * the timestamp -- "2026-08-27T14:21:02" -- repeats for hundreds of lines
     * while only the fraction moves. A compare against the last prefix
     * replaces six field parses and their validation. The memo keys on the
     * digits and punctuation but not on the separator at byte 10: a text
     * line's own timestamp writes a space where the runtime's writes a T,
     * and the two are parsed in turn for every line of it, so keying on that
     * byte would miss on every call. The memo holds only prefixes that passed
     * validation, and stores wall-clock seconds with no zone applied: the
     * zone is part of the tail and is parsed fresh every time.
     *
     * Two of them, the one used last and the one before it. The runtime
     * writes UTC and an application writes what its TZ says, so the two
     * timestamps of a line are the same second and, as wall clocks, an hour
     * or several apart: with one memo each of them evicted the other on
     * every call, and every line parsed two calendars.
     *
     * And which to try first follows from the last two calls: the two
     * timestamps of a text line are asked in turn, and when the last two
     * answers came from different memos the next is the other one's again --
     * tried first, it spares every call of such a line a failed compare.
     * Single-threaded, like everything here. */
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
    /* An unset or UTC TZ renders the established shape: +00:00 and Z name
     * the same instant, and Z is what this agent's logs have always said. */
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

/* Returns the position just past the ']' of the bracket expression that starts
 * at p, or nullptr if there is no closing bracket -- in which case the '[' is
 * matched literally, which is what shells do and what keeps a typo in a config
 * pattern from silently matching everything. */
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

/* The matcher that backtracks: when a byte does not fit, the last '*' takes
 * one more and the rest of the pattern is tried again from there. Fast for
 * the patterns people write, and iterative, so a hostile one cannot blow the
 * stack -- but the rest of the pattern can match most of the way at every
 * byte before it fails, which costs the pattern's length for every byte of
 * the subject: "*aaa...ab", 256 bytes, against a 256 KB line of a's is sixty
 * million steps. So it counts the pattern bytes it reads, and gives up with
 * -1 past `budget`; otherwise 1 for a match, 0 for none. */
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

/* The position of a pattern that begins at p, read as glob_backtrack reads
 * it -- a run of '*' is one, an unclosed '[' and a trailing '\' are
 * themselves -- and where the next one begins. */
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

/* A pattern as an automaton run on all of its states at once: a bit per
 * position, bit k standing for "the first k positions match what has been
 * read", a word for every sixty-four of them. A byte of the subject moves
 * on one the bits of the positions it fits, and a '*' keeps its own: a few
 * operations a word, whatever the pattern. */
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

/* The positions byte c fits, worked out the first time c is met: a line of
 * few distinct bytes costs few rows. */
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

/* A '*' matches nothing as well: a position reached before one is reached
 * after it too. A run of '*' is one position, so no two stand side by side
 * and one pass is enough. */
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

/* The automata of the patterns that have needed one, kept by the address the
 * pattern was given at -- a pattern lives as long as the configuration that
 * holds it, and is matched again on every line -- and checked against its
 * text, since the address can come to hold another. One for each costly
 * pattern a configuration holds, which for the patterns people write is
 * none; past that the oldest makes way. */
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
    /* Four pattern bytes a subject byte, and a thousand to begin with: more
     * than the patterns people write spend, and little enough that no match
     * costs more than a few times reading the line. */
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
    /* Even an application's own error class name ("DatabaseConnectionError")
     * ends well inside 48 characters, and this runs on every undecided line
     * -- the bounded walk keeps a line-long token (a base64 dump, say) from
     * being scanned end to end for nothing. */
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

/* How likely a byte is to be met in a log line, as a rank: the byte of a
 * piece that is searched for is the one met least, so that most of the line
 * is passed sixteen bytes a step. Nothing depends on it but the time. */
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

    /* The text with its escapes taken out, a piece after a piece, and the
     * pieces between two stars each: there is one fewer of those than there
     * are stars. */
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
            /* Between two stars, of which there is one fewer than stars. */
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

/* The first place the piece is at in [p, end), or nullptr; *spent is the
 * bytes compared at places it was not, and past `budget` the answer is
 * nullptr with *spent above it. */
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

    /* Each piece at the first place it fits after the one before: text has
     * one way to match, so the first place leaves the most for the rest.
     * Spent like the backtracking is, and past that the pattern is matched
     * the way one that costs is. */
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
    /* Cleared first, so that whatever is read is terminated by the zeroes
     * behind it -- the last byte is never read into -- and nothing indexes
     * the buffer by a count that came out of the file. */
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

/* One lookup per digit. '-' and '_' map to the same values as '+' and '/':
 * the two alphabets differ only in those two characters, so accepting both
 * costs two entries and refuses nothing that either would have produced. */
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

/* Everything not in the table above reads as zero, which is also what 'A'
 * legitimately decodes to -- so the one character that means zero is named
 * here, and every other zero is a byte that is not base64 at all. */
static bool b64_bad(unsigned char c)
{
    return B64[c] == 0 && c != 'A';
}

ssize_t base64_decode(void *dst, size_t cap, const char *src, size_t src_len)
{
    /* Trailing padding carries no bits; anything after it is not input. */
    while (src_len && src[src_len - 1] == '=')
        src_len--;

    /* Four digits carry three bytes. A remainder of one digit is impossible:
     * six bits is not a byte, and an encoder that produced it was not
     * encoding. */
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

    /* Whatever is left is the padding's worth of zero bits. If any of them are
     * set, the last digit encoded bits that no byte claims -- which means the
     * input was not produced by an encoder, and the bytes before it are not
     * necessarily what was meant either. */
    if (bits && (acc & ((1u << bits) - 1u)) != 0)
        return -1;

    return (ssize_t)out;
}

/* The alphabet in its canonical order: six bits index straight into it. Only
 * '+/' appears -- an encoder has to choose one spelling, and the URL-safe one
 * would be wrong in the header this builds. */
static const char B64_DIGIT[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                  "abcdefghijklmnopqrstuvwxyz"
                                  "0123456789+/";

ssize_t base64_encode(char *dst, size_t cap, const void *src, size_t len)
{
    /* Three bytes become four digits, and a remainder still costs a whole
     * quantum because it is padded out to one. Plus the terminator. */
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

    /* One or two bytes left over: pad the value out to a full quantum, emit
     * the digits that carry real bits, and '=' for the ones that do not. */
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
