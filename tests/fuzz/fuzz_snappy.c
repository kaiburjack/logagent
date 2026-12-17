/* The snappy compressor, whose inner loop writes through a raw cursor with no
 * bounds check and reads sixteen bytes at a time past a literal's end: every
 * byte it writes must land inside the reservation snappy_max_compressed_len
 * sized, and what it wrote must decode, through the reference decoder, to
 * exactly the input. Under the sanitiser a read or write past either buffer
 * is the crash this exists to find.
 */
#include "fuzz.h"
#include "snappy.h"
#include "snappy_ref.h"

/* Where a stream's pieces end: from the input itself, so a mutator steers
 * them, from one byte to past a block. */
static size_t next_cut(uint32_t *state, size_t left)
{
    *state     = *state * 1103515245u + 12345u;
    uint32_t r = *state >> 8;
    size_t   n = (r & 3) == 0 ? 1 + (r >> 2) % 7 : 1 + (r >> 2) % 90000;
    return n < left ? n : left;
}

/* The input again and again with one byte changing, past several blocks: a
 * mutator's inputs are a few kilobytes, and a run is a block. */
static uint8_t *stretched(const uint8_t *data, size_t size, size_t *out_len)
{
    size_t   n = size == 0 ? 0 : ((size_t)300000 / size + 1) * size;
    uint8_t *p = malloc(n ? n : 1);
    if (!p)
        return nullptr;
    for (size_t at = 0, k = 0; at < n; at += size, k++) {
        memcpy(p + at, data, size);
        p[at] ^= (uint8_t)k;
    }
    *out_len = n;
    return p;
}

/* The input through a stream, written into a buffer of our own in pieces the
 * input chooses -- some larger than a block, so a run is longer than one --
 * and, when `cut`, every piece whose first byte is odd cut back before it is
 * taken, with takes after some pieces and not others. What decodes is what
 * was kept. */
static void stream_check(const uint8_t *data, size_t size, bool cut)
{
    snappy_stream ss;
    buf           z = { 0 }, back = { 0 }, kept = { 0 }, in = { 0 };
    uint32_t      st = (uint32_t)size * 2654435761u ^ (size ? data[0] : 0) ^ (cut ? 7u : 0u);
    FUZZ_ASSERT(snappy_stream_begin(&ss, &z, (st & 1) ? size : size / 3) == 0,
                "the stream would not begin");
    for (size_t at = 0; at < size;) {
        size_t n      = next_cut(&st, size - at);
        size_t before = in.len;
        FUZZ_ASSERT(buf_append(&in, data + at, n) == 0, "out of memory");
        if (cut && (data[at] & 1)) {
            in.len = before;
        } else {
            FUZZ_ASSERT(buf_append(&kept, data + at, n) == 0, "out of memory");
            if (!cut || ((st >> 3) & 1))
                FUZZ_ASSERT(snappy_stream_take(&ss, &z, &in) == 0, "a take failed");
        }
        at += n;
    }
    FUZZ_ASSERT(snappy_stream_end(&ss, &z, &in) == 0, "the stream would not end");
    FUZZ_ASSERT(snappy_ref_uncompress(z.p, z.len, &back), "the reference decoder refused a stream");
    FUZZ_ASSERT(back.len == kept.len && (kept.len == 0 || memcmp(back.p, kept.p, kept.len) == 0),
                "the stream's round trip is not what was kept");
    buf_free(&z);
    buf_free(&back);
    buf_free(&kept);
    buf_free(&in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    buf packed = { 0 }, back = { 0 }, in = { 0 };

    /* A buffer of the length's varint and exactly the bound, so that writing
     * one byte past it is a heap overflow the sanitiser sees rather than
     * slack it does not. A run of the whole input reserves exactly the bound,
     * so the buffer does not grow. */
    size_t bound = 5 + snappy_max_compressed_len(size);
    packed.p     = malloc(bound);
    FUZZ_ASSERT(packed.p != nullptr, "out of memory");
    packed.cap = bound;

    snappy_stream ss;
    FUZZ_ASSERT(snappy_stream_begin(&ss, &packed, size) == 0 &&
                    buf_append(&in, data, size) == 0 &&
                    snappy_stream_end(&ss, &packed, &in) == 0,
                "compress failed with the bound reserved");
    FUZZ_ASSERT(packed.cap == bound, "the run reserved more than the bound");
    buf_free(&in);

    FUZZ_ASSERT(snappy_ref_uncompress(packed.p, packed.len, &back),
                "the reference decoder refused the output");
    FUZZ_ASSERT(back.len == size && (size == 0 || memcmp(back.p, data, size) == 0),
                "the round trip differs from the input");

    sink_bytes(packed.p, packed.len);
    buf_free(&packed);
    buf_free(&back);

    size_t   long_len = 0;
    uint8_t *longer   = stretched(data, size, &long_len);
    for (int cut = 0; cut < 2; cut++) {
        stream_check(data, size, cut);
        if (longer)
            stream_check(longer, long_len, cut);
    }
    free(longer);
    return 0;
}
