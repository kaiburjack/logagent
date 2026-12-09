#include "snappy.h"

#include "util.h"

#include <stdint.h>
#include <string.h>

/* Snappy compresses in independent 64 KB blocks. That is not an arbitrary
 * choice on our part -- it is what makes every back-reference offset fit in
 * sixteen bits, so the four-byte-offset copy form can never occur and is not
 * implemented below. */
static constexpr unsigned SN_BLOCK_LOG = 16u;
static constexpr unsigned SN_BLOCK     = 1u << SN_BLOCK_LOG;
/* The paragraph above is a claim about the emitter, so let the build hold it:
 * past sixteen bits an offset needs the four-byte copy form, and the encoder
 * below would silently emit a two-byte one for a distance that does not fit. */
static_assert(SN_BLOCK_LOG <= 16u,
              "a block over 64 KB needs the four-byte-offset copy form, which "
              "this encoder does not implement");

static constexpr unsigned SN_MAX_HASH_BITS = 14u;
static constexpr unsigned SN_MIN_HASH_BITS = 8u;

/* Bytes of lookahead the matcher assumes it can read past the current
 * position without checking. Below this, a block is emitted as one literal.
 * The wide literal in emit_literal reads sixteen bytes from a literal that
 * ends at most this far before the block's end, which is what the bound on
 * it below holds. */
static constexpr unsigned SN_INPUT_MARGIN = 15u;
static_assert(SN_INPUT_MARGIN >= 15u, "the wide literal reads sixteen bytes from its start");

size_t snappy_max_compressed_len(size_t n)
{
    return 32 + n + n / 6;
}

static uint32_t load32(const char *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

/* Only ever compared against itself, so the byte order of load32 does not
 * matter: on a big-endian machine this is a different hash, not a wrong one. */
static uint32_t hash4(uint32_t bytes, uint32_t shift)
{
    return (bytes * 0x1e35a7bdu) >> shift;
}

/* Everything below writes through a raw cursor rather than through buf_putc.
 * snappy_compress() reserves the worst case for the whole output up front --
 * the bound is exactly what snappy_max_compressed_len() is for -- so the inner
 * loop needs no capacity check and no call per byte. A three-byte copy tag was
 * three function calls before, and copies are what log data is made of. */

static uint64_t load64(const char *p)
{
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

/* How many bytes match from a and b onward, without reading a past `limit`.
 * b is always earlier in the same buffer, so it needs no limit of its own. */
static size_t match_len(const char *a, const char *b, const char *limit)
{
    size_t m = 0;

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    /* Sixteen bytes a step, then eight. Log lines repeat long runs -- a
     * timestamp, a level, a path prefix, the whole of the previous entry's
     * metadata -- so matches run to hundreds of bytes and the extension is
     * the matcher's main cost; two words a step is one loop branch per
     * sixteen bytes. The XOR's lowest set bit is in the first byte that
     * differs, which is only true little-endian; elsewhere the plain loop
     * below runs. */
    /* And before either, thirty-two: two blocks from each side, and one
     * question of all four -- is anything different. This loop only says
     * yes or no; the steps below find where. */
    while (a + m + 32 <= limit) {
        block16 a0, a1, b0, b1, diff;
        memcpy(a0.b, a + m, sizeof(a0.b));
        memcpy(a1.b, a + m + 16, sizeof(a1.b));
        memcpy(b0.b, b + m, sizeof(b0.b));
        memcpy(b1.b, b + m + 16, sizeof(b1.b));
        diff.v = (a0.v ^ b0.v) | (a1.v ^ b1.v);
        if (diff.w[0] | diff.w[1])
            break;
        m += 32;
    }
    while (a + m + 16 <= limit) {
        uint64_t x = load64(a + m) ^ load64(b + m);
        uint64_t y = load64(a + m + 8) ^ load64(b + m + 8);
        if ((x | y) != 0) {
            if (x != 0)
                return m + (size_t)(__builtin_ctzll(x) >> 3);
            return m + 8 + (size_t)(__builtin_ctzll(y) >> 3);
        }
        m += 16;
    }
    if (a + m + 8 <= limit) {
        uint64_t x = load64(a + m) ^ load64(b + m);
        if (x != 0)
            return m + (size_t)(__builtin_ctzll(x) >> 3);
        m += 8;
    }
#endif
    while (a + m < limit && a[m] == b[m])
        m++;
    return m;
}

static char *put_varint(char *op, size_t v)
{
    while (v >= 0x80) {
        *op++ = (char)((v & 0x7f) | 0x80);
        v >>= 7;
    }
    *op++ = (char)v;
    return op;
}

/* Tag byte 0b......00. Lengths up to 60 ride in the tag; longer ones put
 * len-1 in one to four little-endian bytes after it.
 *
 * With `wide`, a literal of up to sixteen bytes is written as one
 * sixteen-byte copy and the cursor moved by its length: two word stores
 * where a call to memcpy would be a call. That reads past the literal's end
 * and writes past the cursor, so it is allowed only from the main loop,
 * where at least SN_INPUT_MARGIN bytes of input follow the literal -- the
 * read stays inside the block -- and the output's reservation, the worst
 * case for all of the input plus thirty-two, is further off than sixteen
 * bytes because those input bytes are still to be written. The block's
 * tail, which has neither guarantee, takes the exact copy. */
static char *emit_literal(char *op, const char *lit, size_t len, bool wide)
{
    size_t n = len - 1;

    if (wide && len <= 16) {
        *op++ = (char)(n << 2);
        memcpy(op, lit, 16);
        return op + len;
    }

    /* The length less one follows the tag, little-endian, in as few bytes as
     * hold it. A literal is never longer than its block, so that is one byte
     * or two, and they are written in place. */
    static_assert(SN_BLOCK <= 0x10000, "a literal's length less one must fit in two bytes");
    if (n < 60) {
        *op++ = (char)(n << 2);
    } else if (n < 0x100) {
        op[0] = (char)(60 << 2);
        op[1] = (char)n;
        op += 2;
    } else {
        op[0] = (char)(61 << 2);
        op[1] = (char)(n & 0xff);
        op[2] = (char)(n >> 8);
        op += 3;
    }
    memcpy(op, lit, len);
    return op + len;
}

/* Tag byte 0b......10 plus a two-byte little-endian offset. Length 1..64. */
static char *emit_copy64(char *op, size_t offset, size_t len)
{
    *op++ = (char)(0x02 | ((len - 1) << 2));
    *op++ = (char)(offset & 0xff);
    *op++ = (char)((offset >> 8) & 0xff);
    return op;
}

static char *emit_copy(char *op, size_t offset, size_t len)
{
    /* Split so that what is left is never 1..3 bytes, which the short form
     * cannot express. */
    while (len >= 68) {
        op = emit_copy64(op, offset, 64);
        len -= 64;
    }
    if (len > 64) {
        op = emit_copy64(op, offset, 60);
        len -= 60;
    }

    /* Tag byte 0b......01: three bits of length and three high bits of the
     * offset packed into the tag, one byte of offset after it. */
    if (len < 12 && offset < 2048) {
        *op++ = (char)(0x01 | ((len - 4) << 2) | ((offset >> 8) << 5));
        *op++ = (char)(offset & 0xff);
        return op;
    }
    return emit_copy64(op, offset, len);
}

/* The farthest back a copy reaches: its two-byte form's offset. Also the
 * mask a position is kept to in the table, below. */
static constexpr size_t SN_MAX_OFFSET = 65535u;
static_assert((SN_MAX_OFFSET & (SN_MAX_OFFSET + 1)) == 0, "a mask: one less than a power of two");

/* `far` is for a region longer than a block, which a stream compresses whole
 * (see SN_RUN_AT). The table holds positions modulo 65536 either way, and
 * `far` reads a candidate as that far back, modulo 65536 -- never further than
 * a two-byte offset reaches. In a block it is the position the table names;
 * past one, an entry older than that is read as some position within reach
 * instead, which the four bytes compared next either bear out, as a match as
 * good as any, or not. Only a distance of nothing is no candidate at all.
 * Inlined into both callers, so a block of the one-shot pays nothing for
 * it. */
[[gnu::always_inline]] static inline char *compress_block(char *op, const char *base, size_t n,
                                                          uint16_t *table, uint32_t shift,
                                                          bool far)
{
    const char *ip        = base;
    const char *next_emit = base;
    const char *ip_end    = base + n;

    if (n < SN_INPUT_MARGIN)
        goto remainder;

    {
        const char *ip_limit = ip_end - SN_INPUT_MARGIN;
        uint32_t    next_hash;
        const char *candidate;

        next_hash = hash4(load32(++ip), shift);
        for (;;) {
            /* Nothing matched recently, so step further between probes: on
             * incompressible input this degrades to a memcpy rather than
             * hashing every byte. */
            uint32_t    skip    = 32;
            const char *next_ip = ip;
            do {
                ip                    = next_ip;
                uint32_t h            = next_hash;
                uint32_t bytes_between = skip >> 5;
                skip += bytes_between;
                next_ip = ip + bytes_between;
                if (next_ip > ip_limit)
                    goto remainder;
                next_hash = hash4(load32(next_ip), shift);
                uint32_t at = (uint32_t)(ip - base);
                candidate   = far ? ip - ((at - table[h]) & SN_MAX_OFFSET) : base + table[h];
                table[h]    = (uint16_t)at;
            } while ((far && candidate == ip) || load32(ip) != load32(candidate));

            op = emit_literal(op, next_emit, (size_t)(ip - next_emit), true);

            /* A match. Extend it, emit it, and keep going as long as the very
             * next position also matches -- runs of repeated structure are the
             * common case in log lines. */
            do {
                const char *match_start = ip;
                size_t      matched     = 4 + match_len(ip + 4, candidate + 4, ip_end);
                ip += matched;

                op        = emit_copy(op, (size_t)(match_start - candidate), matched);
                next_emit = ip;
                if (ip >= ip_limit)
                    goto remainder;

                table[hash4(load32(ip - 1), shift)] = (uint16_t)(ip - 1 - base);
                uint32_t cur = hash4(load32(ip), shift);
                uint32_t at  = (uint32_t)(ip - base);
                candidate    = far ? ip - ((at - table[cur]) & SN_MAX_OFFSET) : base + table[cur];
                table[cur]   = (uint16_t)at;
            } while (!(far && candidate == ip) && load32(ip) == load32(candidate));

            next_hash = hash4(load32(++ip), shift);
        }
    }

remainder:
    if (next_emit < ip_end)
        op = emit_literal(op, next_emit, (size_t)(ip_end - next_emit), false);
    return op;
}

int snappy_compress(buf *out, const char *in, size_t n)
{
    uint16_t table[1u << SN_MAX_HASH_BITS];

    /* The whole output, once. Everything below writes through `op` with no
     * bounds check, which is only sound because this bound holds: a copy is
     * at most three bytes for four or more input bytes, so literals are the
     * worst case, and 32 + n + n/6 covers every block's framing on top of the
     * input itself. */
    if (buf_reserve(out, snappy_max_compressed_len(n)) != 0)
        return -1;

    char *op = out->p + out->len;
    op       = put_varint(op, n);

    for (size_t off = 0; off < n; off += SN_BLOCK) {
        size_t len = n - off < SN_BLOCK ? n - off : SN_BLOCK;

        /* Size the table to the block: a 200-byte block does not need 16384
         * slots, and zeroing them would cost more than the search saves. */
        uint32_t bits = SN_MIN_HASH_BITS;
        while (bits < SN_MAX_HASH_BITS && ((size_t)1 << bits) < len)
            bits++;
        memset(table, 0, ((size_t)1 << bits) * sizeof(table[0]));

        op = compress_block(op, in + off, len, table, 32 - bits, false);
    }

    out->len = (size_t)(op - out->p);
    return 0;
}

/* -------------------------------------------------------------- stream -- */

/* A stream compresses from the caller's own buffer, once a block's worth has
 * been written to it, and empties it; nothing of one run is named by the
 * next, so a stream keeps no history and owns no buffer.
 *
 * What is there goes as one region, a block and up to a piece -- the
 * format's blocks are only an encoder's, and what a decoder holds a copy to
 * is its offset, which `far` keeps inside sixteen bits. A run is never
 * shorter than one of the one-shot's blocks, and given a quarter-block at a
 * time it is exactly one, which makes the stream the one-shot byte for byte. */
static constexpr size_t SN_RUN_AT = SN_BLOCK;

static unsigned varint_width(uint64_t v)
{
    unsigned n = 1;
    while (v >= 0x80) {
        v >>= 7;
        n++;
    }
    return n;
}

int snappy_stream_begin(snappy_stream *ss, buf *out, size_t hint)
{
    /* The length the format begins with, which is the whole input's: room
     * for as many bytes as `hint` takes, settled at the end, where a guess
     * of the wrong width moves what was written by the difference. */
    ss->width = varint_width(hint);
    ss->at    = out->len;
    ss->total = 0;
    if (buf_reserve(out, ss->width) != 0)
        return -1;
    memset(out->p + out->len, 0, ss->width);
    out->len += ss->width;
    return 0;
}

/* All of `in`, as one region, and `in` emptied. */
static int stream_run(snappy_stream *ss, buf *out, buf *in)
{
    size_t n = in->len;
    if (n == 0)
        return 0;
    if (buf_reserve(out, snappy_max_compressed_len(n)) != 0)
        return -1;
    uint16_t table[1u << SN_MAX_HASH_BITS];
    uint32_t bits = SN_MIN_HASH_BITS;
    while (bits < SN_MAX_HASH_BITS && ((size_t)1 << bits) < n)
        bits++;
    memset(table, 0, ((size_t)1 << bits) * sizeof(table[0]));
    char *op = compress_block(out->p + out->len, in->p, n, table, 32 - bits, true);
    out->len = (size_t)(op - out->p);
    ss->total += n;
    in->len = 0;
    return 0;
}

int snappy_stream_take(snappy_stream *ss, buf *out, buf *in)
{
    return in->len >= SN_RUN_AT ? stream_run(ss, out, in) : 0;
}

int snappy_stream_end(snappy_stream *ss, buf *out, buf *in)
{
    if (stream_run(ss, out, in) != 0)
        return -1;
    unsigned need = varint_width(ss->total);
    if (need != ss->width) {
        if (need > ss->width && buf_reserve(out, need - ss->width) != 0)
            return -1;
        char  *from = out->p + ss->at + ss->width;
        size_t n    = (size_t)(out->p + out->len - from);
        if (need > ss->width)
            mem_shift_up(from, n, need - ss->width);
        else
            mem_shift_down(from, n, ss->width - need);
        out->len = out->len + need - ss->width;
    }
    put_varint(out->p + ss->at, (size_t)ss->total);
    return 0;
}

size_t snappy_stream_slack(size_t n, size_t between)
{
    /* stream_run's reserve, past what it writes: the worst case of the most
     * it compresses at once -- a take runs once a block is waiting, so a
     * block less a byte and what was written after it -- and the length's
     * widening. */
    size_t run = between < SIZE_MAX - SN_RUN_AT ? SN_RUN_AT - 1 + between : SIZE_MAX;
    size_t m   = n < run ? n : run;
    return snappy_max_compressed_len(m) + 5;
}
