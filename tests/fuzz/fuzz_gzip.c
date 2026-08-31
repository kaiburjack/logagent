/* gzip, over arbitrary bytes.
 *
 * A compressor is either exactly right or quietly wrong. A stream with one bit
 * out of place is still a stream; what notices is a receiver rejecting a whole
 * batch, hours later, with a message about the request rather than about the
 * bit. So the invariant checked here is the only one that means anything --
 * that what comes back out is what went in -- and it is checked over inputs
 * nobody would think to write.
 *
 * The decoder below is deliberately a third implementation, after src/deflate.c
 * and the one in tests/harness.c. It is written from RFC 1951 and RFC 1952,
 * and it is here rather than shared because the fuzz targets link only against
 * src/ -- and because, as tests/fuzz/fuzz_esindex.c puts it about its own
 * restated table, a check that reads the same code it is checking proves
 * nothing. Two decoders that agree with the encoder and with each other is a
 * stronger statement than one.
 */
#include <string.h>

#include "deflate.h"
#include "fuzz.h"

/* ------------------------------------------------------- a small inflate -- */

typedef struct {
    const unsigned char *p;
    size_t               n;
    size_t               pos;
    unsigned             bit;
    bool                 bad;
} inbits;

static unsigned ib_bit(inbits *r)
{
    if (r->pos >= r->n) {
        r->bad = true;
        return 0;
    }
    unsigned v = (r->p[r->pos] >> r->bit) & 1u;
    if (++r->bit == 8) {
        r->bit = 0;
        r->pos++;
    }
    return v;
}

/* Values are packed low bit first; Huffman codes are the exception and read
 * high bit first. RFC 1951 section 3.1.1. */
static unsigned ib_bits(inbits *r, unsigned count)
{
    unsigned v = 0;
    for (unsigned i = 0; i < count; i++)
        v |= ib_bit(r) << i;
    return v;
}

static unsigned ib_code(inbits *r, unsigned count)
{
    unsigned v = 0;
    for (unsigned i = 0; i < count; i++)
        v = (v << 1) | ib_bit(r);
    return v;
}

static const unsigned short LB[29] = { 3,  4,  5,  6,  7,  8,  9,  10,  11,  13,
                                       15, 17, 19, 23, 27, 31, 35, 43,  51,  59,
                                       67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const unsigned char  LE[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                       2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const unsigned short DB[30] = { 1,    2,    3,    4,    5,    7,     9,     13,
                                       17,   25,   33,   49,   65,   97,    129,   193,
                                       257,  385,  513,  769,  1025, 1537,  2049,  3073,
                                       4097, 6145, 8193, 12289, 16385, 24577 };
static const unsigned char  DE[30] = { 0, 0, 0,  0,  1,  1,  2,  2,  3,  3,
                                       4, 4, 5,  5,  6,  6,  7,  7,  8,  8,
                                       9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

/* The fixed alphabet by its code ranges, straight out of section 3.2.6. */
static int fixed_symbol(inbits *r)
{
    unsigned v = ib_code(r, 7);
    if (v <= 0x17)
        return (int)(256 + v);
    v = (v << 1) | ib_bit(r);
    if (v >= 0x30 && v <= 0xBF)
        return (int)(v - 0x30);
    if (v >= 0xC0 && v <= 0xC7)
        return (int)(280 + (v - 0xC0));
    v = (v << 1) | ib_bit(r);
    if (v >= 0x190 && v <= 0x1FF)
        return (int)(144 + (v - 0x190));
    return -1;
}

static uint32_t crc32_ref(const unsigned char *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++)
            c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
    }
    return c ^ 0xFFFFFFFFu;
}

static bool inflate_member(const char *in, size_t n, buf *out)
{
    const unsigned char *p = (const unsigned char *)in;

    if (n < 18 || p[0] != 0x1f || p[1] != 0x8b || p[2] != 8 || p[3] != 0)
        return false;

    inbits r = { .p = p, .n = n - 8, .pos = 10, .bit = 0, .bad = false };

    for (;;) {
        unsigned final = ib_bit(&r);
        unsigned type  = ib_bits(&r, 2);
        if (r.bad || type != 1)
            return false; /* this encoder emits fixed blocks and nothing else */

        for (;;) {
            int sym = fixed_symbol(&r);
            if (sym < 0 || r.bad)
                return false;
            if (sym == 256)
                break;
            if (sym < 256) {
                if (buf_putc(out, (char)sym) != 0)
                    return false;
                continue;
            }
            unsigned ls = (unsigned)sym - 257;
            if (ls >= 29)
                return false;
            unsigned len = LB[ls] + ib_bits(&r, LE[ls]);
            unsigned ds  = ib_code(&r, 5);
            if (ds >= 30 || r.bad)
                return false;
            unsigned dist = DB[ds] + ib_bits(&r, DE[ds]);
            if (r.bad || dist == 0 || dist > out->len)
                return false;
            for (unsigned i = 0; i < len; i++)
                if (buf_putc(out, out->p[out->len - dist]) != 0)
                    return false;
        }
        if (final)
            break;
    }

    uint32_t crc = (uint32_t)p[n - 8] | ((uint32_t)p[n - 7] << 8) | ((uint32_t)p[n - 6] << 16) |
                   ((uint32_t)p[n - 5] << 24);
    uint32_t isize = (uint32_t)p[n - 4] | ((uint32_t)p[n - 3] << 8) |
                     ((uint32_t)p[n - 2] << 16) | ((uint32_t)p[n - 1] << 24);
    if (isize != (uint32_t)(out->len & 0xffffffffu))
        return false;
    return crc == crc32_ref((const unsigned char *)out->p, out->len);
}

/* ------------------------------------------------------------------------- */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* One context for the whole run, which is also how the sink uses it: a
     * table reused across millions of inputs is the state a mutator gets to
     * probe, and rebuilding it per input would hide exactly that. */
    static gzip_ctx *ctx;
    if (!ctx && !(ctx = gzip_new()))
        return 0;

    buf gz = BUF_INIT, back = BUF_INIT;

    if (gzip_compress(ctx, &gz, (const char *)data, size) != 0) {
        /* Only an allocation may fail; there is no input it refuses. */
        buf_free(&gz);
        return 0;
    }

    /* The caller reserves on this before compressing, so exceeding it is a
     * heap overflow waiting for the right input rather than a size mistake. */
    FUZZ_ASSERT(gz.len <= gzip_max_compressed_len(size), "past the stated bound");

    /* A member always has the wrapper, whatever is between. */
    FUZZ_ASSERT(gz.len >= 18, "shorter than a header and a trailer");
    FUZZ_ASSERT((unsigned char)gz.p[0] == 0x1f && (unsigned char)gz.p[1] == 0x8b,
                "not a gzip member");

    FUZZ_ASSERT(inflate_member(gz.p, gz.len, &back), "the stream did not inflate");
    FUZZ_ASSERT(back.len == size, "the round trip changed the length");
    FUZZ_ASSERT(size == 0 || memcmp(back.p, data, size) == 0,
                "the round trip changed the bytes");

    buf_free(&gz);
    buf_free(&back);
    return 0;
}
