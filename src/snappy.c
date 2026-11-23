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

    if (n < 60) {
        *op++ = (char)(n << 2);
    } else {
        char   ext[4];
        size_t cnt = 0;
        size_t v   = n;
        while (v > 0) {
            ext[cnt++] = (char)(v & 0xff);
            v >>= 8;
        }
        *op++ = (char)((59 + cnt) << 2);
        memcpy(op, ext, cnt);
        op += cnt;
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

static char *compress_block(char *op, const char *base, size_t n, uint16_t *table, uint32_t shift)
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
                candidate    = base + table[cur];
                table[cur]   = (uint16_t)(ip - base);
            } while (load32(ip) == load32(candidate));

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

        op = compress_block(op, in + off, len, table, 32 - bits);
    }

    out->len = (size_t)(op - out->p);
    return 0;
}
