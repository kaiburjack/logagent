#include "lz4.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"

static constexpr unsigned LZ_MIN_MATCH     = 4u;
static constexpr unsigned LZ_LAST_LITERALS = 5u;
static constexpr unsigned LZ_MF_LIMIT      = 12u;
static_assert(LZ_MF_LIMIT >= sizeof(uint64_t) && LZ_MF_LIMIT >= LZ_MIN_MATCH + LZ_LAST_LITERALS);

static constexpr uint32_t LZ_STORED = UINT32_C(1) << 31;

static constexpr unsigned LZ_MAX_HASH_BITS = 13u;
static constexpr unsigned LZ_MIN_HASH_BITS = 8u;

static void put32le(char *p, uint32_t v)
{
    p[0] = (char)(v & 0xff);
    p[1] = (char)((v >> 8) & 0xff);
    p[2] = (char)((v >> 16) & 0xff);
    p[3] = (char)(v >> 24);
}

static uint32_t xxh32_under4(const unsigned char *p, size_t n)
{
    static constexpr uint32_t P1 = 2654435761u;
    static constexpr uint32_t P2 = 2246822519u;
    static constexpr uint32_t P3 = 3266489917u;
    static constexpr uint32_t P5 = 374761393u;
    uint32_t h = P5 + (uint32_t)n;
    for (size_t i = 0; i < n; i++) {
        h += p[i] * P5;
        h = ((h << 11) | (h >> 21)) * P1;
    }
    h ^= h >> 15;
    h *= P2;
    h ^= h >> 13;
    h *= P3;
    h ^= h >> 16;
    return h;
}

// A seven-byte hash distinguishes common prefixes in structured log
// fields. A hit still requires an exact match of the first four bytes.
static inline const char *find_match(const char *ip, const char *lo, uint16_t *table,
                                     unsigned shift)
{
    uint64_t word = load_u64(ip);
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
    word = __builtin_bswap64(word);
#endif
    uint32_t h        = (uint32_t)(((word << 8) * UINT64_C(0x9e3779b185ebca87)) >> shift);
    size_t   at       = (size_t)(ip - lo);
    uint16_t distance = (uint16_t)(at - table[h]);
    table[h]          = (uint16_t)at;
    // The low 16 bits always refer to the most recent 64 KiB. Zero
    // distance is out of range, and old entries can only suggest a match.
    if (!distance || distance > at || load_u32(ip - distance) != load_u32(ip))
        return nullptr;
    return ip - distance;
}

static char *put_more(char *op, size_t v)
{
    while (v >= 255) {
        *op++ = (char)255;
        v -= 255;
    }
    *op++ = (char)v;
    return op;
}

static char *emit_sequence(char *op, const char *lit, size_t lit_len, size_t offset,
                           size_t match)
{
    char    *token = op++;
    unsigned t;
    if (lit_len >= 15) {
        t  = 15u << 4;
        op = put_more(op, lit_len - 15);
    } else {
        t = (unsigned)lit_len << 4;
    }
    mem_copy(op, lit, lit_len);
    op += lit_len;
    op[0] = (char)(offset & 0xff);
    op[1] = (char)(offset >> 8);
    op += 2;
    size_t ml = match - LZ_MIN_MATCH;
    if (ml >= 15) {
        t |= 15u;
        op = put_more(op, ml - 15);
    } else {
        t |= (unsigned)ml;
    }
    *token = (char)t;
    return op;
}

static char *emit_last(char *op, const char *lit, size_t lit_len)
{
    if (lit_len >= 15) {
        *op++ = (char)(15u << 4);
        op    = put_more(op, lit_len - 15);
    } else {
        *op++ = (char)(lit_len << 4);
    }
    memcpy(op, lit, lit_len);
    return op + lit_len;
}

[[gnu::always_inline]] static inline char *compress_block(char *op, const char *lo,
                                                          const char *base, size_t n,
                                                          uint16_t *table, unsigned shift)
{
    const char *anchor = base;
    const char *iend   = base + n;
    if (n < LZ_MF_LIMIT + 1)
        return emit_last(op, anchor, n);

    const char *matchlimit = iend - LZ_LAST_LITERALS;
    size_t      pos        = 1;
    unsigned    tries      = 1u << 6;
    while (pos <= n - LZ_MF_LIMIT) {
        const char *ip   = base + pos;
        const char *cand = find_match(ip, lo, table, shift);
        if (!cand) {
            pos += tries++ >> 6;
            continue;
        }
        while (ip > anchor && cand > lo && ip[-1] == cand[-1]) {
            ip--;
            cand--;
        }
        size_t match = LZ_MIN_MATCH + mem_same(ip + LZ_MIN_MATCH, cand + LZ_MIN_MATCH,
                                               (size_t)(matchlimit - ip - LZ_MIN_MATCH));
        op = emit_sequence(op, anchor, (size_t)(ip - anchor), (size_t)(ip - cand), match);
        ip += match;
        anchor = ip;
        pos    = (size_t)(ip - base);
        tries  = 1u << 6;
    }
    return emit_last(op, anchor, (size_t)(iend - anchor));
}

static constexpr size_t  LZ_SBLOCK   = (size_t)64 << 10;
static constexpr size_t  LZ_HISTORY  = (size_t)64 << 10;
static constexpr size_t  LZ_SLIDE_AT = LZ_HISTORY + 2 * LZ_SBLOCK;
static constexpr size_t  LZ_SWIN     = LZ_SLIDE_AT + LZ_SBLOCK;
static_assert(LZ_SBLOCK == LZ_HISTORY && LZ_HISTORY == UINT16_MAX + 1u);
static_assert(LZ_SWIN <= STREAM_WINDOW_KEEP, "a window kept smaller than its working size is made again every stream");
static constexpr uint8_t LZ_SFLG     = 0x40;
static constexpr uint8_t LZ_SBD      = 0x40;

struct lz4_ctx {
    uint16_t table[1u << LZ_MAX_HASH_BITS];
    unsigned shift;
    buf     *win;
    buf      own;
    size_t   done;
};

lz4_ctx *lz4_new(void)
{
    lz4_ctx *ctx = calloc(1, sizeof(lz4_ctx));
    if (ctx)
        ctx->win = &ctx->own;
    return ctx;
}

static lz4_ctx *g_lz4_shared;

lz4_ctx *lz4_shared(void)
{
    if (!g_lz4_shared) {
        g_lz4_shared = lz4_new();
        if (g_lz4_shared)
            g_lz4_shared->win = stream_window();
    }
    return g_lz4_shared;
}

void lz4_shared_free(void)
{
    lz4_free(g_lz4_shared);
    g_lz4_shared = nullptr;
}

void lz4_free(lz4_ctx *ctx)
{
    if (!ctx)
        return;
    buf_free(&ctx->own);
    free(ctx);
}

size_t lz4_rest(lz4_ctx *ctx)
{
    if (!ctx)
        return 0;
    size_t held = ctx->win->cap;
    buf_free(ctx->win);
    return held;
}

int lz4_stream_begin(lz4_ctx *ctx, buf *out, size_t hint)
{
    if (!ctx)
        return -1;
    buf_reset(ctx->win);
    if (ctx->win->cap > STREAM_WINDOW_KEEP)
        buf_free(ctx->win);
    if (buf_reserve(ctx->win, LZ_SWIN) != 0 || buf_reserve(out, 7) != 0)
        return -1;
    char               *op  = out->p + out->len;
    const unsigned char d[] = { LZ_SFLG, LZ_SBD };
    put32le(op, 0x184D2204u);
    op[4] = (char)LZ_SFLG;
    op[5] = (char)LZ_SBD;
    op[6] = (char)((xxh32_under4(d, sizeof(d)) >> 8) & 0xff);
    out->len += 7;

    uint32_t bits = LZ_MIN_HASH_BITS;
    while (bits < LZ_MAX_HASH_BITS && ((size_t)1 << bits) < hint)
        bits++;
    ctx->shift = 64 - bits;
    memset(ctx->table, 0, ((size_t)1 << bits) * sizeof(ctx->table[0]));
    ctx->done = 0;
    return 0;
}

buf *lz4_stream_room(lz4_ctx *ctx)
{
    return ctx->win;
}

static int stream_block(lz4_ctx *ctx, buf *out, size_t upto)
{
    size_t len = upto - ctx->done;
    if (len == 0)
        return 0;
    if (buf_reserve(out, 4 + len + len / 255 + 16) != 0)
        return -1;
    const char *win    = ctx->win->p;
    const char *base   = win + ctx->done;
    char       *data   = out->p + out->len + 4;
    char       *end    = compress_block(data, win, base, len, ctx->table, ctx->shift);
    size_t      packed = (size_t)(end - data);
    if (packed >= len) {
        memcpy(data, base, len);
        put32le(data - 4, (uint32_t)len | LZ_STORED);
        out->len += 4 + len;
    } else {
        put32le(data - 4, (uint32_t)packed);
        out->len += 4 + packed;
    }
    ctx->done = upto;
    return 0;
}

int lz4_stream_take(lz4_ctx *ctx, buf *out)
{
    while (ctx->win->len - ctx->done >= LZ_SBLOCK)
        if (stream_block(ctx, out, ctx->done + LZ_SBLOCK) != 0)
            return -1;
    if (ctx->win->len >= LZ_SLIDE_AT && ctx->done > LZ_HISTORY) {
        // Only whole 64 KiB blocks slide out, preserving every table entry's low bits.
        size_t drop = ctx->done - LZ_HISTORY;
        memmove(ctx->win->p, ctx->win->p + drop, ctx->win->len - drop);
        ctx->win->len -= drop;
        ctx->done -= drop;
    }
    return 0;
}

int lz4_stream_feed(lz4_ctx *ctx, buf *out, const void *data, size_t n)
{
    const char *in = data;
    while (n > 0) {
        size_t piece = n < LZ_SBLOCK / 2 ? n : LZ_SBLOCK / 2;
        if (buf_append(ctx->win, in, piece) != 0 || lz4_stream_take(ctx, out) != 0)
            return -1;
        in += piece;
        n -= piece;
    }
    return 0;
}

int lz4_stream_end(lz4_ctx *ctx, buf *out)
{
    if (lz4_stream_take(ctx, out) != 0 || stream_block(ctx, out, ctx->win->len) != 0 ||
        buf_reserve(out, 4) != 0)
        return -1;
    put32le(out->p + out->len, 0);
    out->len += 4;
    if (ctx == g_lz4_shared)
        buf_reset(ctx->win);
    return 0;
}

size_t lz4_stream_slack(size_t n)
{
    size_t m = n < LZ_SBLOCK ? n : LZ_SBLOCK;
    return 4 + m + m / 255 + 16;
}
