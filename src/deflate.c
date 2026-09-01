#include "deflate.h"

#include <stdlib.h>
#include <string.h>

/* The window DEFLATE allows, and the match lengths it can name. A distance is
 * at most 32768 back and a match at most 258 long, both from RFC 1951. */
/* Left at DEFLATE's maximum. Halving it would save thirty-two kilobytes and
 * cost three and a half per cent on plain log lines, which is the one trade in
 * this file the measurements argue against.
 *
 * These three are #ifndef so that `make bench-gzip` can be rebuilt over them
 * without editing anything -- see the sweep the comments above refer to. That
 * is also why they, alone in this file, are macros rather than constexpr: a
 * -D on the command line can override a macro and cannot touch an object. */
#ifndef DF_WINDOW
#define DF_WINDOW  32768u
#endif
/* Overridable from the command line, so the two things the match search takes
 * for granted are checked rather than trusted: it masks positions with
 * DF_WINDOW - 1, which is only the window's low bits if the window is a power
 * of two, and DEFLATE itself has no way to name a distance beyond 32 KB. */
static_assert((DF_WINDOW & (DF_WINDOW - 1u)) == 0u && DF_WINDOW <= 32768u,
              "DF_WINDOW must be a power of two and at most 32 KB");
static constexpr unsigned DF_MIN_MATCH = 3u;
static constexpr unsigned DF_MAX_MATCH = 258u;

/* The hash is over three bytes -- the shortest match worth naming -- folded
 * into the table's index width.
 *
 * Thirteen bits, not the fifteen that would give a slot per window position.
 * `make bench-gzip` says the difference is nothing: at eight thousand entries
 * and at thirty-two thousand the output is the same size to within a hundred
 * bytes in a megabyte, and the throughput is the same. Collisions cost chain
 * steps, and a chain step that is wrong is one byte comparison -- so a table
 * four times too small is cheaper than the cache it would otherwise occupy.
 *
 * Eleven bits is where it starts to move, so this is one step above the first
 * measured degradation rather than at it. */
#ifndef DF_HASH_BITS
#define DF_HASH_BITS 13u
#endif
static constexpr unsigned DF_HASH_SIZE = 1u << DF_HASH_BITS;
static constexpr unsigned DF_HASH_MASK = DF_HASH_SIZE - 1u;

/* How far down a chain to look, and a length good enough to stop looking.
 *
 * Sixty-four rather than the hundred and twenty-eight zlib uses at its default
 * level, because on this payload the extra sixty-four steps buy nothing:
 * `make bench-gzip` measures the same size on an OTLP body and a *smaller* one
 * on plain log lines, at one and a half times the speed. The chains that
 * matter are short, and the ones that are long are long because the data
 * repeats -- which is when the first few candidates are already as good as the
 * last. Below thirty-two the ratio does start to pay for the speed. */
#ifndef DF_MAX_CHAIN
#define DF_MAX_CHAIN 64u
#endif
/* A match this long is good enough to stop looking for a better one. Left
 * high: shortening it to 64 or 32 buys about nine per cent of throughput and
 * costs ten per cent of the ratio on an OTLP body, which is the wrong way
 * round for a sink whose whole reason for compressing is the wire. */
#ifndef DF_NICE_LEN
#define DF_NICE_LEN  128u
#endif


/* ------------------------------------------------------------------ crc -- */

static uint32_t g_crc_table[256];
static bool     g_crc_ready;

static void crc_init(void)
{
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
        g_crc_table[i] = c;
    }
    g_crc_ready = true;
}

static uint32_t crc32_of(const unsigned char *p, size_t n)
{
    if (!g_crc_ready)
        crc_init();
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++)
        c = g_crc_table[(c ^ p[i]) & 0xff] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

/* ----------------------------------------------------------- bit writer -- */

/* DEFLATE packs bits from the least significant end of each byte, so a value
 * of n bits is shifted in above whatever is already waiting. Huffman codes are
 * the exception the RFC calls out -- they are stored most significant bit
 * first -- and are reversed once when the code tables are built rather than
 * once per symbol here. */
typedef struct {
    buf     *out;
    uint32_t acc;
    unsigned nbits;
    bool     failed;
} bitw;

static void bw_put(bitw *w, uint32_t v, unsigned n)
{
    w->acc |= (v & ((1u << n) - 1u)) << w->nbits;
    w->nbits += n;
    while (w->nbits >= 8) {
        if (buf_reserve(w->out, 1) != 0) {
            w->failed = true;
            return;
        }
        w->out->p[w->out->len++] = (char)(w->acc & 0xff);
        w->acc >>= 8;
        w->nbits -= 8;
    }
}

static void bw_flush(bitw *w)
{
    if (w->nbits == 0)
        return;
    if (buf_reserve(w->out, 1) != 0) {
        w->failed = true;
        return;
    }
    w->out->p[w->out->len++] = (char)(w->acc & 0xff);
    w->acc   = 0;
    w->nbits = 0;
}

/* --------------------------------------------------------- fixed tables -- */

/* The literal/length and distance codes of a fixed block, already reversed so
 * bw_put can shift them in directly.
 *
 * Built rather than written out: the RFC gives the code *lengths* and says the
 * codes follow from them by the canonical rule, so deriving them here is the
 * same statement with no second copy to get wrong. */
static uint16_t g_lit_code[288];
static uint8_t  g_lit_bits[288];
static uint16_t g_dist_code[30];
static bool     g_tables_ready;

static uint16_t reverse_bits(uint16_t v, unsigned n)
{
    uint16_t r = 0;
    for (unsigned i = 0; i < n; i++) {
        r = (uint16_t)((r << 1) | (v & 1));
        v >>= 1;
    }
    return r;
}

static void tables_init(void)
{
    /* RFC 1951 section 3.2.6, verbatim as lengths. */
    for (unsigned i = 0; i < 144; i++)
        g_lit_bits[i] = 8;
    for (unsigned i = 144; i < 256; i++)
        g_lit_bits[i] = 9;
    for (unsigned i = 256; i < 280; i++)
        g_lit_bits[i] = 7;
    for (unsigned i = 280; i < 288; i++)
        g_lit_bits[i] = 8;

    /* The canonical assignment: count the lengths, give each length a starting
     * code one past the end of the shorter ones, hand them out in order. */
    unsigned count[16] = { 0 };
    for (unsigned i = 0; i < 288; i++)
        count[g_lit_bits[i]]++;

    uint16_t next[16] = { 0 };
    uint16_t code     = 0;
    for (unsigned bits = 1; bits < 16; bits++) {
        code       = (uint16_t)((code + count[bits - 1]) << 1);
        next[bits] = code;
    }
    for (unsigned i = 0; i < 288; i++) {
        unsigned n    = g_lit_bits[i];
        g_lit_code[i] = reverse_bits(next[n]++, n);
    }

    /* Distances are a flat five-bit code, 0 through 29. */
    for (unsigned i = 0; i < 30; i++)
        g_dist_code[i] = reverse_bits((uint16_t)i, 5);

    g_tables_ready = true;
}

/* The length and distance alphabets, from RFC 1951 section 3.2.5. */
static const uint16_t LEN_BASE[29] = { 3,  4,  5,  6,  7,  8,  9,  10,  11,  13,
                                       15, 17, 19, 23, 27, 31, 35, 43,  51,  59,
                                       67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const uint8_t  LEN_EXTRA[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                        2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const uint16_t DIST_BASE[30] = { 1,    2,    3,    4,    5,    7,     9,     13,
                                        17,   25,   33,   49,   65,   97,    129,   193,
                                        257,  385,  513,  769,  1025, 1537,  2049,  3073,
                                        4097, 6145, 8193, 12289, 16385, 24577 };
static const uint8_t DIST_EXTRA[30] = { 0, 0, 0,  0,  1,  1,  2,  2,  3,  3,
                                        4, 4, 5,  5,  6,  6,  7,  7,  8,  8,
                                        9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

static unsigned len_slot(unsigned len)
{
    unsigned i = 28;
    while (i > 0 && len < LEN_BASE[i])
        i--;
    return i;
}

static unsigned dist_slot(unsigned d)
{
    unsigned i = 29;
    while (i > 0 && d < DIST_BASE[i])
        i--;
    return i;
}

static void emit_literal(bitw *w, unsigned c)
{
    bw_put(w, g_lit_code[c], g_lit_bits[c]);
}

static void emit_match(bitw *w, unsigned len, unsigned dist)
{
    unsigned ls  = len_slot(len);
    unsigned sym = 257 + ls;
    bw_put(w, g_lit_code[sym], g_lit_bits[sym]);
    if (LEN_EXTRA[ls])
        bw_put(w, len - LEN_BASE[ls], LEN_EXTRA[ls]);

    unsigned ds = dist_slot(dist);
    bw_put(w, g_dist_code[ds], 5);
    if (DIST_EXTRA[ds])
        bw_put(w, dist - DIST_BASE[ds], DIST_EXTRA[ds]);
}

/* ------------------------------------------------------- the match finder -- */

/* head maps a hash to the most recent windowed position carrying it; prev
 * threads each hash's positions backwards.
 *
 * Only `head` is cleared between calls, and that is not an oversight. A chain
 * is only ever entered through `head`, and inserting a position writes its
 * `prev` in the same breath -- so every prev entry a walk can reach was
 * written during that same call. Clearing prev as well would be clearing
 * sixty-four kilobytes that nothing can read. */
struct gzip_ctx {
    uint16_t *head;
    uint16_t *prev;
};

static unsigned hash3(const unsigned char *p)
{
    uint32_t h = ((uint32_t)p[0] << 10) ^ ((uint32_t)p[1] << 5) ^ (uint32_t)p[2];
    return (unsigned)((h * 2654435761u) >> (32 - DF_HASH_BITS)) & DF_HASH_MASK;
}

/* The longest match for the bytes at `pos`, or 0. `*dist_out` is how far back
 * it starts.
 *
 * The tables hold positions modulo the window, which is what keeps them at two
 * bytes an entry. Recovering the absolute position is one mask and at most one
 * subtraction rather than a walk, because the window is a power of two: the
 * candidate is either in the same window as `pos` or in the one before it, and
 * nothing older is reachable anyway. */
static unsigned find_match(const gzip_ctx *c, const unsigned char *in, size_t n, size_t pos,
                           unsigned *dist_out)
{
    size_t maxlen = n - pos;
    if (maxlen > DF_MAX_MATCH)
        maxlen = DF_MAX_MATCH;
    if (maxlen < DF_MIN_MATCH)
        return 0;

    unsigned best = 0, best_dist = 0;
    size_t   limit = pos > DF_WINDOW ? pos - DF_WINDOW : 0;
    uint16_t slot  = c->head[hash3(in + pos)];

    /* This walk is where the function spends itself: an instrumented build
     * counts about fifty steps per position, which is most of the work in the
     * whole encoder. Hoisting the window base out of it by hand and keeping
     * the two bytes a candidate is rejected on in locals was measured and made
     * no difference at all -- gcc already does both -- so the plain form
     * stands, and it is one less thing that has to be kept in step. */
    for (unsigned chain = 0; chain < DF_MAX_CHAIN; chain++) {
        /* The bound, stated rather than relied upon. Every value written into
         * these tables is either a position masked into the window or DF_NIL,
         * so this can only be the empty slot -- but "can only be" is an
         * invariant three lines of this file maintain and none of them
         * declares, and the next index is into a heap array. */
        if (slot >= DF_WINDOW)
            break;

        size_t cand = (pos & ~(size_t)(DF_WINDOW - 1)) | slot;
        if (cand >= pos) {
            if (cand < DF_WINDOW)
                break; /* the previous window is before the start of the input */
            cand -= DF_WINDOW;
        }
        if (cand < limit)
            break;

        /* The byte that would extend the best match so far is checked before
         * the run: most candidates fail on it, and failing there costs one
         * comparison instead of a loop. */
        if (in[cand + best] == in[pos + best] && in[cand] == in[pos]) {
            size_t l = 0;
            while (l < maxlen && in[cand + l] == in[pos + l])
                l++;
            if (l > best) {
                best      = (unsigned)l;
                best_dist = (unsigned)(pos - cand);
                if (best >= DF_NICE_LEN || best >= maxlen)
                    break;
            }
        }
        slot = c->prev[slot];
    }

    if (best < DF_MIN_MATCH)
        return 0;
    *dist_out = best_dist;
    return best;
}

/* ------------------------------------------------------------------ gzip -- */

gzip_ctx *gzip_new(void)
{
    gzip_ctx *ctx = malloc(sizeof(*ctx));
    if (!ctx)
        return nullptr;
    ctx->head = malloc(DF_HASH_SIZE * sizeof(*ctx->head));
    ctx->prev = malloc(DF_WINDOW * sizeof(*ctx->prev));
    if (!ctx->head || !ctx->prev) {
        gzip_free(ctx);
        return nullptr;
    }
    memset(ctx->head, 0xff, DF_HASH_SIZE * sizeof(*ctx->head));
    return ctx;
}

void gzip_free(gzip_ctx *ctx)
{
    if (!ctx)
        return;
    free(ctx->head);
    free(ctx->prev);
    free(ctx);
}

size_t gzip_max_compressed_len(size_t n)
{
    /* Nine bits a byte at worst, plus the ten-byte header, the eight-byte
     * trailer, the three-bit block header and a byte of flush slack. */
    return n + n / 8 + 32;
}

int gzip_compress(gzip_ctx *ctx, buf *out, const char *in, size_t n)
{
    if (!ctx)
        return -1;
    if (!g_tables_ready)
        tables_init();

    if (buf_reserve(out, gzip_max_compressed_len(n)) != 0)
        return -1;

    /* RFC 1952: magic, deflate, no flags, no mtime, no extra flags, unknown
     * operating system. Nothing here identifies the machine that wrote it,
     * which is one fewer thing leaving the node. */
    static const char HDR[10] = { '\x1f', '\x8b', 8, 0, 0, 0, 0, 0, 0, '\xff' };
    if (buf_append(out, HDR, sizeof(HDR)) != 0)
        return -1;

    bitw w = { .out = out };

    /* One fixed-Huffman block for the whole input: BFINAL=1, BTYPE=01. */
    bw_put(&w, 1, 1);
    bw_put(&w, 1, 2);

    const unsigned char *p = (const unsigned char *)in;

    if (n >= DF_MIN_MATCH) {
        /* 0xff rather than 0: position 0 is a real position, so an empty slot
         * has to be a value no position can take. Filling with 0xff makes
         * every entry 0xffff, which is outside the window -- and outside the
         * window is exactly what find_match stops on.
         *
         * Every call starts from empty: a match naming a position in the
         * previous input would still be verified byte by byte against this
         * one and so could never be wrong, but it would be a chain walked for
         * nothing, and it would make one member's size depend on what was
         * compressed before it. */
        memset(ctx->head, 0xff, DF_HASH_SIZE * sizeof(*ctx->head));

        gzip_ctx *c = ctx;
        size_t    pos = 0;
        while (pos + DF_MIN_MATCH <= n) {
            unsigned dist = 0;
            unsigned len  = find_match(c, p, n, pos, &dist);

            if (len) {
                emit_match(&w, len, dist);
                /* Every position the match covers goes into the chains, all
                 * of them, which is nearly one hash per input byte and looks
                 * like the obvious thing to cut. It is not: `make bench-gzip`
                 * over strides of two, four, eight and sixteen makes plain log
                 * lines both six to ten per cent larger *and* slower, because
                 * the positions not inserted are matches not found later, and
                 * a position that has to be searched costs a chain walk where
                 * inserting it costs a hash and two stores. Searching is the
                 * expensive half; this is the cheap one. */
                for (unsigned k = 0; k < len; k++) {
                    if (pos + k + DF_MIN_MATCH > n)
                        break;
                    unsigned hk = hash3(p + pos + k);
                    c->prev[(pos + k) & (DF_WINDOW - 1)] = c->head[hk];
                    c->head[hk] = (uint16_t)((pos + k) & (DF_WINDOW - 1));
                }
                pos += len;
            } else {
                unsigned h = hash3(p + pos);
                emit_literal(&w, p[pos]);
                c->prev[pos & (DF_WINDOW - 1)] = c->head[h];
                c->head[h]                     = (uint16_t)(pos & (DF_WINDOW - 1));
                pos++;
            }
            if (w.failed)
                return -1;
        }
        while (pos < n)
            emit_literal(&w, p[pos++]);
    } else {
        for (size_t i = 0; i < n; i++)
            emit_literal(&w, p[i]);
    }

    bw_put(&w, g_lit_code[256], g_lit_bits[256]); /* end of block */
    bw_flush(&w);
    if (w.failed)
        return -1;

    uint32_t crc  = crc32_of(p, n);
    uint32_t isize = (uint32_t)(n & 0xffffffffu);
    char     tail[8];
    for (int i = 0; i < 4; i++)
        tail[i] = (char)((crc >> (8 * i)) & 0xff);
    for (int i = 0; i < 4; i++)
        tail[4 + i] = (char)((isize >> (8 * i)) & 0xff);
    return buf_append(out, tail, sizeof(tail));
}
