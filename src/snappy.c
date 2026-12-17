#include "snappy.h"

#include "util.h"

#include <stdint.h>
#include <string.h>

/* Snappy works in independent 64 KB blocks, so every back-reference offset
 * fits in 16 bits; the four-byte-offset copy form is not implemented. */
static constexpr unsigned SN_BLOCK_LOG = 16u;
static constexpr unsigned SN_BLOCK     = 1u << SN_BLOCK_LOG;
static_assert(SN_BLOCK_LOG <= 16u,
              "a block over 64 KB needs the four-byte-offset copy form, which "
              "this encoder does not implement");

static constexpr unsigned SN_MAX_HASH_BITS = 14u;
static constexpr unsigned SN_MIN_HASH_BITS = 8u;

/* Bytes the matcher reads past the current position without checking. A
 * shorter block is emitted as one literal. emit_literal's wide copy reads 16
 * bytes from a literal that ends at least this far before the block's end. */
static constexpr unsigned SN_INPUT_MARGIN = 15u;
static_assert(SN_INPUT_MARGIN >= 15u, "the wide literal reads sixteen bytes from its start");

size_t snappy_max_compressed_len(size_t n)
{
    return 32 + n + n / 6;
}

/* Only compared with itself, so load_u32's byte order does not matter. */
static uint32_t hash4(uint32_t bytes, uint32_t shift)
{
    return (bytes * 0x1e35a7bdu) >> shift;
}

/* Output goes through a raw cursor, not buf_putc: stream_run reserves
 * snappy_max_compressed_len() up front, so the loop has no capacity checks. */

static char *put_varint(char *op, size_t v)
{
    while (v >= 0x80) {
        *op++ = (char)((v & 0x7f) | 0x80);
        v >>= 7;
    }
    *op++ = (char)v;
    return op;
}

/* Tag byte 0b......00. Lengths up to 60 go in the tag; longer ones put len-1
 * in one to four little-endian bytes after it. With `wide`, a literal of up
 * to 16 bytes is written as one 16-byte copy, reading past the literal and
 * writing past the cursor. Only the main loop uses it: at least
 * SN_INPUT_MARGIN input bytes follow the literal, and the output reservation
 * has room for them. The block's tail takes the exact copy. */
static char *emit_literal(char *op, const char *lit, size_t len, bool wide)
{
    size_t n = len - 1;

    if (wide && len <= 16) {
        *op++ = (char)(n << 2);
        memcpy(op, lit, 16);
        return op + len;
    }

    /* len-1 follows the tag, little-endian, in one to four bytes. A stream's
     * run can be longer than 64 KB, so a literal can need three bytes, or
     * four past 16 MB. */
    if (n < 60) {
        *op++ = (char)(n << 2);
    } else if (n < 0x100) {
        op[0] = (char)(60 << 2);
        op[1] = (char)n;
        op += 2;
    } else if (n < 0x10000) {
        op[0] = (char)(61 << 2);
        op[1] = (char)(n & 0xff);
        op[2] = (char)(n >> 8);
        op += 3;
    } else {
        unsigned bytes = n < 0x1000000 ? 3 : 4;
        *op++          = (char)((59 + bytes) << 2);
        for (unsigned i = 0; i < bytes; i++)
            *op++ = (char)(n >> (8 * i));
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

/* The farthest back a copy reaches (a two-byte offset). Also the mask for
 * positions in the hash table. */
static constexpr size_t SN_MAX_OFFSET = 65535u;
static_assert((SN_MAX_OFFSET & (SN_MAX_OFFSET + 1)) == 0, "a mask: one less than a power of two");

/* Compresses n bytes at `base`, which may be longer than a block (see
 * SN_RUN_AT). The table holds positions modulo 65536, so a candidate is that
 * distance back, modulo 65536, always within a two-byte offset. A stale entry
 * then names some other position in reach, which the four-byte compare checks
 * like any candidate; a distance of zero is none. */
[[gnu::always_inline]] static inline char *compress_block(char *op, const char *base, size_t n,
                                                          uint16_t *table, uint32_t shift)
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

        next_hash = hash4(load_u32(++ip), shift);
        for (;;) {
            /* No recent match: probe further apart, so incompressible input
             * costs about a memcpy rather than a hash per byte. */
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
                next_hash = hash4(load_u32(next_ip), shift);
                uint32_t at = (uint32_t)(ip - base);
                candidate   = ip - ((at - table[h]) & SN_MAX_OFFSET);
                table[h]    = (uint16_t)at;
            } while (candidate == ip || load_u32(ip) != load_u32(candidate));

            op = emit_literal(op, next_emit, (size_t)(ip - next_emit), true);

            /* A match: extend and emit it, and repeat while the next position
             * also matches, as repeated structure is common in log lines. */
            do {
                const char *match_start = ip;
                size_t matched = 4 + mem_same(ip + 4, candidate + 4, (size_t)(ip_end - ip - 4));
                ip += matched;

                op        = emit_copy(op, (size_t)(match_start - candidate), matched);
                next_emit = ip;
                if (ip >= ip_limit)
                    goto remainder;

                table[hash4(load_u32(ip - 1), shift)] = (uint16_t)(ip - 1 - base);
                uint32_t cur = hash4(load_u32(ip), shift);
                uint32_t at  = (uint32_t)(ip - base);
                candidate    = ip - ((at - table[cur]) & SN_MAX_OFFSET);
                table[cur]   = (uint16_t)at;
            } while (candidate != ip && load_u32(ip) == load_u32(candidate));

            next_hash = hash4(load_u32(++ip), shift);
        }
    }

remainder:
    if (next_emit < ip_end)
        op = emit_literal(op, next_emit, (size_t)(ip_end - next_emit), false);
    return op;
}

/* -------------------------------------------------------------- stream -- */

/* A stream compresses from the caller's buffer once a block's worth is there,
 * then empties it; runs never refer to each other, so it keeps no history. A
 * run is one region, a block plus up to one piece, and compress_block keeps
 * its offsets within 16 bits. */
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
    /* Reserve the leading length varint at the width `hint` needs.
     * snappy_stream_end() fills it in, moving the output if the width differs. */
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
    char *op = compress_block(out->p + out->len, in->p, n, table, 32 - bits);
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
    /* stream_run's reservation: the worst case for the most it compresses at
     * once (a take runs once a block is waiting, so a block less one byte plus
     * what came after), plus 5 for widening the length varint. */
    size_t run = between < SIZE_MAX - SN_RUN_AT ? SN_RUN_AT - 1 + between : SIZE_MAX;
    size_t m   = n < run ? n : run;
    return snappy_max_compressed_len(m) + 5;
}
