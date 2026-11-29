#include "lz4.h"

#include <stdint.h>
#include <string.h>

#include "util.h"

/* The block format's own limits (lz4_Block_format.md). A match is four bytes
 * at the least and reaches back at most 65535; the last five bytes of a block
 * are always literals, and no match starts in its last twelve -- which is
 * what lets a decoder copy in wide strides without checking each one. */
static constexpr unsigned LZ_MIN_MATCH     = 4u;
static constexpr unsigned LZ_LAST_LITERALS = 5u;
static constexpr unsigned LZ_MF_LIMIT      = 12u;
static constexpr size_t   LZ_MAX_DISTANCE  = 65535u;

/* Blocks of up to 4 MB, the largest the descriptor can name: an OTLP request
 * is held under 3 MB, so a request is one block, and the match finder sees all
 * of it. Independent, so that no block names bytes of another. */
static constexpr size_t  LZ_BLOCK    = (size_t)4 << 20;
static constexpr uint8_t LZ_FLG      = 0x60; /* version 01, independent blocks */
static constexpr uint8_t LZ_BD       = 0x70; /* blocks of up to 4 MB */
static constexpr uint32_t LZ_STORED  = UINT32_C(1) << 31; /* a block size: kept as it was */

/* The match table's size: eight thousand places, 32 KB. Measured on the
 * captured OTLP requests, sixteen thousand (64 KB) was 3% slower for 0.5%
 * fewer bytes, four thousand 6% slower for 1.5% more, and two-byte entries
 * kept modulo 64 KB -- the same entries in half the room -- 4% slower than
 * these for the arithmetic of turning them back into places. */
static constexpr unsigned LZ_MAX_HASH_BITS = 13u;
static constexpr unsigned LZ_MIN_HASH_BITS = 8u;

static uint32_t load32(const char *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static uint64_t load64(const char *p)
{
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static void put32le(char *p, uint32_t v)
{
    p[0] = (char)(v & 0xff);
    p[1] = (char)((v >> 8) & 0xff);
    p[2] = (char)((v >> 16) & 0xff);
    p[3] = (char)(v >> 24);
}

/* xxHash32, seed 0, of fewer than four bytes -- its byte-at-a-time tail is
 * the whole of it then -- which is all the frame asks of it here: the
 * descriptor's checksum is the second byte of the hash of its two bytes. */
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

/* Only compared with itself, so byte order does not matter: on a big-endian
 * machine this is a different hash, not a wrong one. */
static uint32_t hash4(uint32_t bytes, uint32_t shift)
{
    return (bytes * 2654435761u) >> shift;
}

/* How many bytes match from a and b onward, without reading a past `limit`;
 * b is earlier in the same block and needs no limit of its own. The same
 * extension snappy.c makes: matches in a request of records run to hundreds
 * of bytes, and thirty-two at a step is one question for all of them. */
static size_t match_len(const char *a, const char *b, const char *limit)
{
    size_t m = 0;
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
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
    while (a + m + 8 <= limit) {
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

/* A length past what its nibble holds: 255 for every 255 of it, then the
 * rest, which may be 0. */
static char *put_more(char *op, size_t v)
{
    while (v >= 255) {
        *op++ = (char)255;
        v -= 255;
    }
    *op++ = (char)v;
    return op;
}

/* A sequence: the token, the literals' length past fifteen, the literals, the
 * offset, and the match's length past nineteen. */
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

/* The block's last sequence: literals and nothing after them. */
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

static char *compress_block(char *op, const char *base, size_t n, uint32_t *table, uint32_t shift)
{
    const char *anchor = base;
    const char *iend   = base + n;

    if (n < LZ_MF_LIMIT + 1)
        return emit_last(op, anchor, n);

    /* A match may begin before mflimit and must end by matchlimit. */
    const char *mflimit    = iend - LZ_MF_LIMIT;
    const char *matchlimit = iend - LZ_LAST_LITERALS;
    const char *ip         = base + 1;

    for (;;) {
        /* The next match: every position while they come, and further apart
         * the longer nothing does, so that incompressible input is little more
         * than a copy (LZ4's own acceleration, at its default). */
        const char *cand;
        unsigned    tries = 1u << 6;
        for (;;) {
            if (ip > mflimit)
                return emit_last(op, anchor, (size_t)(iend - anchor));
            uint32_t h = hash4(load32(ip), shift);
            cand       = base + table[h];
            table[h]   = (uint32_t)(ip - base);
            if (cand < ip && (size_t)(ip - cand) <= LZ_MAX_DISTANCE && load32(cand) == load32(ip))
                break;
            ip += tries++ >> 6;
        }

        /* Back over the literals as far as the two still agree: the hash found
         * the match where it found it, not where it begins. */
        while (ip > anchor && cand > base && ip[-1] == cand[-1]) {
            ip--;
            cand--;
        }

        for (;;) {
            size_t match = LZ_MIN_MATCH + match_len(ip + LZ_MIN_MATCH, cand + LZ_MIN_MATCH,
                                                    matchlimit);
            op           = emit_sequence(op, anchor, (size_t)(ip - anchor), (size_t)(ip - cand),
                                         match);
            ip += match;
            anchor = ip;
            if (ip > mflimit)
                return emit_last(op, anchor, (size_t)(iend - anchor));

            /* Two back from here goes in too, and the next position is asked at
             * once: a record's structure repeats a field at a time, and a match
             * that follows a match needs no literals between them. */
            table[hash4(load32(ip - 2), shift)] = (uint32_t)(ip - 2 - base);
            uint32_t h                          = hash4(load32(ip), shift);
            cand                                = base + table[h];
            table[h]                            = (uint32_t)(ip - base);
            if (!(cand < ip && (size_t)(ip - cand) <= LZ_MAX_DISTANCE &&
                  load32(cand) == load32(ip)))
                break;
        }
        ip++;
    }
}

size_t lz4_max_compressed_len(size_t n)
{
    size_t blocks = n / LZ_BLOCK + 1;
    /* The descriptor and the end mark, and per block its size and the worst
     * of storing it as it is and of what compress_block can write: a token
     * and a length's extension per 255 literals. */
    return 7 + 4 + n + n / 255 + blocks * (4 + 16);
}

int lz4_compress(buf *out, const char *in, size_t n)
{
    uint32_t table[1u << LZ_MAX_HASH_BITS];

    /* The whole frame, once: everything below writes through `op` unchecked,
     * which is sound because of this bound. */
    if (buf_reserve(out, lz4_max_compressed_len(n)) != 0)
        return -1;

    char               *op  = out->p + out->len;
    const unsigned char d[] = { LZ_FLG, LZ_BD };
    put32le(op, 0x184D2204u);
    op[4] = (char)LZ_FLG;
    op[5] = (char)LZ_BD;
    static_assert(sizeof(d) < 4, "xxh32_under4 has no word-at-a-time part");
    op[6] = (char)((xxh32_under4(d, sizeof(d)) >> 8) & 0xff);
    op += 7;

    for (size_t off = 0; off < n; off += LZ_BLOCK) {
        size_t len = n - off < LZ_BLOCK ? n - off : LZ_BLOCK;

        /* Sized to the block, as snappy.c's is: a request of a few kilobytes
         * neither clears nor spreads over the table a megabyte needs. */
        uint32_t bits = LZ_MIN_HASH_BITS;
        while (bits < LZ_MAX_HASH_BITS && ((size_t)1 << bits) < len)
            bits++;
        memset(table, 0, ((size_t)1 << bits) * sizeof(table[0]));

        char  *size_at = op;
        char  *data    = op + 4;
        char  *end     = compress_block(data, in + off, len, table, 32 - bits);
        size_t packed  = (size_t)(end - data);
        if (packed >= len) {
            /* Nothing gained: the block goes as it is, which the size says. */
            memcpy(data, in + off, len);
            put32le(size_at, (uint32_t)len | LZ_STORED);
            op = data + len;
        } else {
            put32le(size_at, (uint32_t)packed);
            op = end;
        }
    }

    put32le(op, 0); /* the end mark */
    op += 4;
    out->len = (size_t)(op - out->p);
    return 0;
}
