/* A deliberately plain LZ4 frame decoder, for checking src/lz4.c.
 *
 * Written from the format descriptions (lz4_Frame_format.md,
 * lz4_Block_format.md), not from the encoder: a byte at a time, every length
 * and offset checked before it is used, and every rule a strict decoder holds
 * a block to enforced -- the last five bytes literals, no match starting in
 * the last twelve -- so that an encoder breaking one of them fails here and
 * not first in somebody's collector. Speed is not a goal.
 */
#include "lz4_ref.h"

#include <string.h>

static constexpr uint32_t P1 = 2654435761u;
static constexpr uint32_t P2 = 2246822519u;
static constexpr uint32_t P3 = 3266489917u;
static constexpr uint32_t P4 = 668265263u;
static constexpr uint32_t P5 = 374761393u;

static uint32_t rd32(const unsigned char *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint32_t rotl(uint32_t v, unsigned r)
{
    return (v << r) | (v >> (32 - r));
}

uint32_t lz4_ref_xxh32(const void *data, size_t n)
{
    const unsigned char *p = data, *end = p + n;
    uint32_t             h;
    if (n >= 16) {
        uint32_t v1 = P1 + P2, v2 = P2, v3 = 0, v4 = 0u - P1;
        while (end - p >= 16) {
            v1 = rotl(v1 + rd32(p) * P2, 13) * P1;
            v2 = rotl(v2 + rd32(p + 4) * P2, 13) * P1;
            v3 = rotl(v3 + rd32(p + 8) * P2, 13) * P1;
            v4 = rotl(v4 + rd32(p + 12) * P2, 13) * P1;
            p += 16;
        }
        h = rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18);
    } else {
        h = P5;
    }
    h += (uint32_t)n;
    while (end - p >= 4) {
        h = rotl(h + rd32(p) * P3, 17) * P4;
        p += 4;
    }
    while (p < end)
        h = rotl(h + *p++ * P5, 11) * P1;
    h ^= h >> 15;
    h *= P2;
    h ^= h >> 13;
    h *= P3;
    h ^= h >> 16;
    return h;
}

/* One block, appended to out; `from` is where the block's output begins, and
 * `reach` the first byte a match may name: `from` itself for an independent
 * block, the frame's first byte for a linked one, whose matches may name what
 * the blocks before it decoded to. */
static bool block(const unsigned char *p, size_t n, buf *out, size_t from, size_t reach)
{
    size_t i = 0;
    for (;;) {
        if (i >= n)
            return false; /* a block ends with a sequence of literals, not with nothing */
        unsigned token = p[i++];
        size_t   lit   = token >> 4;
        if (lit == 15) {
            unsigned more;
            do {
                if (i >= n)
                    return false;
                more = p[i++];
                lit += more;
            } while (more == 255);
        }
        if (n - i < lit)
            return false;
        if (buf_append(out, p + i, lit) != 0)
            return false;
        i += lit;
        if (i == n) {
            /* The last sequence: only literals, and at least five of them --
             * unless the whole block is shorter than that. */
            size_t produced = out->len - from;
            return lit >= 5 || produced == lit;
        }
        if (n - i < 2)
            return false;
        size_t offset = (size_t)p[i] | (size_t)p[i + 1] << 8;
        i += 2;
        size_t match = token & 15;
        if (match == 15) {
            unsigned more;
            do {
                if (i >= n)
                    return false;
                more = p[i++];
                match += more;
            } while (more == 255);
        }
        match += 4;
        if (offset == 0 || offset > out->len - reach)
            return false;
        /* No match may start in the block's last twelve bytes, nor end in its
         * last five: what is left of the input says where that is, and the
         * block's own output is all of it once decoded, so it is checked once
         * the block is done -- here only that a match ends before the end. */
        for (size_t k = 0; k < match; k++) {
            char c = out->p[out->len - offset];
            if (buf_putc(out, c) != 0)
                return false;
        }
    }
}

/* Whether every match of the decoded block kept to the end-of-block rules:
 * re-walked over the compressed bytes, now that the block's length is known. */
static bool ends_by_the_rules(const unsigned char *p, size_t n, size_t total)
{
    size_t i = 0, at = 0;
    while (i < n) {
        unsigned token = p[i++];
        size_t   lit   = token >> 4;
        if (lit == 15) {
            unsigned more;
            do {
                more = p[i++];
                lit += more;
            } while (more == 255);
        }
        i += lit;
        at += lit;
        if (i == n)
            return true;
        i += 2;
        size_t match = token & 15;
        if (match == 15) {
            unsigned more;
            do {
                more = p[i++];
                match += more;
            } while (more == 255);
        }
        match += 4;
        if (at + 12 > total || at + match + 5 > total)
            return false;
        at += match;
    }
    return true;
}

bool lz4_ref_uncompress(const char *in, size_t n, buf *out)
{
    const unsigned char *p = (const unsigned char *)in;
    buf_reset(out);
    if (n < 7 || rd32(p) != 0x184D2204u)
        return false;
    unsigned flg = p[4], bd = p[5];
    if ((flg >> 6) != 1 || (flg & 0x02) || (bd & 0x8f))
        return false; /* version 01; the reserved bits are zero */
    unsigned bmax_code = (bd >> 4) & 7;
    if (bmax_code < 4)
        return false;
    size_t block_max = (size_t)1 << (2 * bmax_code + 8); /* 4: 64 KB ... 7: 4 MB */
    bool   indep = flg & 0x20;
    bool   bchk = flg & 0x10, csize = flg & 0x08, cchk = flg & 0x04, dict = flg & 0x01;
    size_t hdr  = 6 + (csize ? 8 : 0) + (dict ? 4 : 0);
    if (n < hdr + 1)
        return false;
    if (((lz4_ref_xxh32(p + 4, hdr - 4) >> 8) & 0xff) != p[hdr])
        return false; /* the descriptor's checksum */
    if (dict)
        return false; /* no dictionary is ever named here */
    size_t i = hdr + 1;

    for (;;) {
        if (n - i < 4)
            return false;
        uint32_t size = rd32(p + i);
        i += 4;
        if (size == 0)
            break; /* the end mark */
        bool   stored = size & 0x80000000u;
        size_t len    = size & 0x7fffffffu;
        if (len > block_max || n - i < len + (bchk ? 4 : 0))
            return false;
        if (bchk && lz4_ref_xxh32(p + i, len) != rd32(p + i + len))
            return false;
        size_t from = out->len;
        if (stored) {
            if (buf_append(out, p + i, len) != 0)
                return false;
        } else {
            if (!block(p + i, len, out, from, indep ? from : 0))
                return false;
            if (out->len - from > block_max || !ends_by_the_rules(p + i, len, out->len - from))
                return false;
        }
        i += len + (bchk ? 4 : 0);
    }
    if (cchk) {
        if (n - i < 4 || lz4_ref_xxh32(out->p, out->len) != rd32(p + i))
            return false;
        i += 4;
    }
    if (csize) {
        uint64_t want = 0;
        for (int k = 7; k >= 0; k--)
            want = want << 8 | p[6 + k];
        if (want != out->len)
            return false;
    }
    return i == n; /* one frame, and nothing after it */
}
