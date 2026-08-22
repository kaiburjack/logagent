#include "snappy.h"

#include <stdint.h>
#include <string.h>

/* Snappy compresses in independent 64 KB blocks. That is not an arbitrary
 * choice on our part -- it is what makes every back-reference offset fit in
 * sixteen bits, so the four-byte-offset copy form can never occur and is not
 * implemented below. */
#define SN_BLOCK_LOG 16u
#define SN_BLOCK     (1u << SN_BLOCK_LOG)

#define SN_MAX_HASH_BITS 14u
#define SN_MIN_HASH_BITS 8u

/* Bytes of lookahead the matcher assumes it can read past the current
 * position without checking. Below this, a block is emitted as one literal. */
#define SN_INPUT_MARGIN 15u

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

static int put_varint(buf *b, size_t v)
{
    while (v >= 0x80) {
        if (buf_putc(b, (char)((v & 0x7f) | 0x80)) != 0)
            return -1;
        v >>= 7;
    }
    return buf_putc(b, (char)v);
}

/* Tag byte 0b......00. Lengths up to 60 ride in the tag; longer ones put
 * len-1 in one to four little-endian bytes after it. */
static int emit_literal(buf *b, const char *lit, size_t len)
{
    size_t n = len - 1;

    if (n < 60) {
        if (buf_putc(b, (char)(n << 2)) != 0)
            return -1;
    } else {
        char   ext[4];
        size_t cnt = 0;
        size_t v   = n;
        while (v > 0) {
            ext[cnt++] = (char)(v & 0xff);
            v >>= 8;
        }
        if (buf_putc(b, (char)((59 + cnt) << 2)) != 0 || buf_append(b, ext, cnt) != 0)
            return -1;
    }
    return buf_append(b, lit, len);
}

/* Tag byte 0b......10 plus a two-byte little-endian offset. Length 1..64. */
static int emit_copy64(buf *b, size_t offset, size_t len)
{
    if (buf_putc(b, (char)(0x02 | ((len - 1) << 2))) != 0)
        return -1;
    if (buf_putc(b, (char)(offset & 0xff)) != 0)
        return -1;
    return buf_putc(b, (char)((offset >> 8) & 0xff));
}

static int emit_copy(buf *b, size_t offset, size_t len)
{
    /* Split so that what is left is never 1..3 bytes, which the short form
     * cannot express. */
    while (len >= 68) {
        if (emit_copy64(b, offset, 64) != 0)
            return -1;
        len -= 64;
    }
    if (len > 64) {
        if (emit_copy64(b, offset, 60) != 0)
            return -1;
        len -= 60;
    }

    /* Tag byte 0b......01: three bits of length and three high bits of the
     * offset packed into the tag, one byte of offset after it. */
    if (len < 12 && offset < 2048) {
        if (buf_putc(b, (char)(0x01 | ((len - 4) << 2) | ((offset >> 8) << 5))) != 0)
            return -1;
        return buf_putc(b, (char)(offset & 0xff));
    }
    return emit_copy64(b, offset, len);
}

static int compress_block(buf *out, const char *base, size_t n, uint16_t *table, uint32_t shift)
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
                candidate = base + table[h];
                table[h]  = (uint16_t)(ip - base);
            } while (load32(ip) != load32(candidate));

            if (emit_literal(out, next_emit, (size_t)(ip - next_emit)) != 0)
                return -1;

            /* A match. Extend it, emit it, and keep going as long as the very
             * next position also matches -- runs of repeated structure are the
             * common case in log lines. */
            do {
                const char *match_start = ip;
                size_t      matched     = 4;
                while (ip + matched < ip_end && candidate[matched] == ip[matched])
                    matched++;
                ip += matched;

                if (emit_copy(out, (size_t)(match_start - candidate), matched) != 0)
                    return -1;
                next_emit = ip;
                if (ip >= ip_limit)
                    goto remainder;

                table[hash4(load32(ip - 1), shift)] = (uint16_t)(ip - 1 - base);
                uint32_t cur = hash4(load32(ip), shift);
                candidate    = base + table[cur];
                table[cur]   = (uint16_t)(ip - base);
            } while (load32(ip) == load32(candidate));

            next_hash = hash4(load32(++ip), shift);
        }
    }

remainder:
    if (next_emit < ip_end)
        return emit_literal(out, next_emit, (size_t)(ip_end - next_emit));
    return 0;
}

int snappy_compress(buf *out, const char *in, size_t n)
{
    uint16_t table[1u << SN_MAX_HASH_BITS];

    if (put_varint(out, n) != 0)
        return -1;

    for (size_t off = 0; off < n; off += SN_BLOCK) {
        size_t len = n - off < SN_BLOCK ? n - off : SN_BLOCK;

        /* Size the table to the block: a 200-byte block does not need 16384
         * slots, and zeroing them would cost more than the search saves. */
        uint32_t bits = SN_MIN_HASH_BITS;
        while (bits < SN_MAX_HASH_BITS && ((size_t)1 << bits) < len)
            bits++;
        memset(table, 0, ((size_t)1 << bits) * sizeof(table[0]));

        if (compress_block(out, in + off, len, table, 32 - bits) != 0)
            return -1;
    }
    return 0;
}
