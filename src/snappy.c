#include "snappy.h"

#include "util.h"

#include <stdint.h>
#include <string.h>

static constexpr unsigned SN_BLOCK_LOG = 16u;
static constexpr unsigned SN_BLOCK     = 1u << SN_BLOCK_LOG;
static_assert(SN_BLOCK_LOG <= 16u,
              "a block over 64 KB needs the four-byte-offset copy form, which "
              "this encoder does not implement");

static constexpr unsigned SN_MAX_HASH_BITS = 14u;
static constexpr unsigned SN_MIN_HASH_BITS = 8u;

static constexpr unsigned SN_INPUT_MARGIN = 15u;
static_assert(SN_INPUT_MARGIN >= 15u, "the wide literal reads sixteen bytes from its start");

size_t snappy_max_compressed_len(size_t n)
{
    return 32 + n + n / 6;
}

static uint32_t hash4(uint32_t bytes, uint32_t shift)
{
    return (bytes * 0x1e35a7bdu) >> shift;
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

static char *emit_copy64(char *op, size_t offset, size_t len)
{
    *op++ = (char)(0x02 | ((len - 1) << 2));
    *op++ = (char)(offset & 0xff);
    *op++ = (char)((offset >> 8) & 0xff);
    return op;
}

static constexpr size_t SN_SPLIT_AT = 68;

static char *emit_copy(char *op, size_t offset, size_t len)
{
    while (len >= SN_SPLIT_AT) {
        op = emit_copy64(op, offset, 64);
        len -= 64;
    }
    if (len > 64) {
        op = emit_copy64(op, offset, 60);
        len -= 60;
    }

    // Both tags carry the low offset byte in the same place. Write the
    // third byte unconditionally, within the space for a four-byte match.
    uint8_t short_tag = (uint8_t)(0x01 | ((len - 4) << 2) | ((offset >> 8) << 5));
    uint8_t long_tag  = (uint8_t)(0x02 | ((len - 1) << 2));
    bool    two       = len < 12 && offset < 2048;
    op[0] = (char)(two ? short_tag : long_tag);
    op[1] = (char)(offset & 0xff);
    op[2] = (char)(offset >> 8);
    return op + (two ? 2 : 3);
}

static constexpr size_t SN_MAX_OFFSET = 65535u;
static_assert((SN_MAX_OFFSET & (SN_MAX_OFFSET + 1)) == 0, "a mask: one less than a power of two");

static inline const char *find_match(const char *base, const char *ip, uint16_t *slot,
                                     uint32_t bytes)
{
    size_t   at  = (size_t)(ip - base);
    uint16_t pos = *slot;
    *slot        = (uint16_t)at;

    // Until the first wrap, the stored offset points strictly before ip.
    const char *candidate;
    if (__builtin_expect(at <= SN_MAX_OFFSET, 1)) {
        candidate = base + pos;
    } else {
        size_t distance = (at - pos) & SN_MAX_OFFSET;
        if (!distance)
            return nullptr;
        candidate = ip - distance;
    }
    return bytes == load_u32(candidate) ? candidate : nullptr;
}

[[gnu::always_inline]] static inline size_t match_length(const char *a, const char *b, size_t n, uint64_t *next)
{
    size_t i = 4;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    // Check the whole probe window once. The last overlapping load needs
    // four more bytes. Short tails go through the bounded scan below.
    static constexpr size_t probe_end = 4 + 32 * 8;
    if (n >= probe_end + 4) {
        for (; i < probe_end; i += 8) {
            uint64_t word = load_u64(a + i);
            uint64_t diff = word ^ load_u64(b + i);
            if (diff) {
                // Leave five bytes for the hashes at the mismatch and one byte beyond it.
                unsigned off = (unsigned)__builtin_ctzll(diff) >> 3;
                uint64_t hi  = load_u64(a + i + 4);
                *next = (off < 4 ? word : hi) >> (8 * (off & 3u));
                return i + off;
            }
        }
    }
#endif
    i += mem_same(a + i, b + i, n - i);
    *next = n - i > SN_INPUT_MARGIN ? load_u64(a + i) : 0;
    return i;
}

[[gnu::always_inline]] static inline char *compress_block(char *op, const char *base, size_t n,
                                                          uint16_t *table, uint32_t shift)
{
    const char *ip        = base;
    const char *next_emit = base;
    const char *ip_end    = base + n;

    if (n <= SN_INPUT_MARGIN)
        goto remainder;

    {
        const char *ip_limit = ip_end - SN_INPUT_MARGIN;
        uint32_t    next_hash = hash4(load_u32(++ip), shift);
        uint32_t    skip = 32;
        const char *candidate;

        for (;;) {
            const char *next_ip = ip;
            do {
                ip                    = next_ip;
                uint32_t h            = next_hash;
                uint32_t bytes_between = skip >> 5;
                skip += bytes_between;
                if ((size_t)(ip_limit - ip) < bytes_between)
                    goto remainder;
                next_ip   = ip + bytes_between;
                next_hash = hash4(load_u32(next_ip), shift);
                candidate = find_match(base, ip, &table[h], load_u32(ip));
            } while (!candidate);

            op = emit_literal(op, next_emit, (size_t)(ip - next_emit), true);

            for (;;) {
                uint64_t bytes;
                const char *match_start = ip;
                size_t matched = match_length(ip, candidate, (size_t)(ip_end - ip), &bytes);
                ip += matched;

                // Usually the next match follows immediately or after one
                // literal. Read both positions before emitting this copy.
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
                uint32_t here = (uint32_t)bytes, after = (uint32_t)(bytes >> 8);
#else
                uint32_t here = (uint32_t)(bytes >> 32), after = (uint32_t)(bytes >> 24);
#endif
                uint32_t cur = hash4(here, shift), one = hash4(after, shift);
                uint16_t pos = table[cur], following = table[one];

                op        = emit_copy(op, (size_t)(match_start - candidate), matched);
                next_emit = ip;
                if (ip >= ip_limit)
                    goto remainder;

                size_t   at   = (size_t)(ip - base);
                uint32_t prev = hash4(load_u32(ip - 1), shift);
                table[prev]   = (uint16_t)(at - 1);
                // After a wrap, or if an earlier insert changed either
                // slot, use the normal ordered lookups.
                if (__builtin_expect(at < SN_MAX_OFFSET && prev != cur && one != prev &&
                                     one != cur && ip + 1 < ip_limit, 1)) {
                    table[cur] = (uint16_t)at;
                    candidate  = base + pos;
                    if (load_u32(candidate) == here)
                        continue;
                    table[one] = (uint16_t)(at + 1);
                    ip++;
                    candidate = base + following;
                    if (load_u32(candidate) == after) {
                        *op++ = 0;
                        *op++ = *next_emit;
                        continue;
                    }
                    // The one-byte probe already took the first search step.
                    skip = 33;
                    next_hash = hash4(load_u32(++ip), shift);
                } else {
                    candidate = find_match(base, ip, &table[cur], here);
                    if (candidate)
                        continue;
                    ++ip;
                    skip = 32;
                    next_hash = one;
                }
                break;
            }
        }
    }

remainder:
    if (next_emit < ip_end)
        op = emit_literal(op, next_emit, (size_t)(ip_end - next_emit), false);
    return op;
}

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
    ss->width = varint_width(hint);
    ss->at    = out->len;
    ss->total = 0;
    if (buf_reserve(out, ss->width) != 0)
        return -1;
    memset(out->p + out->len, 0, ss->width);
    out->len += ss->width;
    return 0;
}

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
    size_t run = between < SIZE_MAX - SN_RUN_AT ? SN_RUN_AT - 1 + between : SIZE_MAX;
    size_t m   = n < run ? n : run;
    return snappy_max_compressed_len(m) + 5;
}
