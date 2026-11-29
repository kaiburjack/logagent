/* The LZ4 frame compressor, whose block loop writes through a raw cursor with
 * no bounds check: every byte it writes must land inside the reservation
 * lz4_max_compressed_len sized, and what it wrote must decode, through the
 * reference decoder -- strict about the block's end rules -- to exactly the
 * input. Under the sanitiser a read or write past either buffer is the crash
 * this exists to find.
 */
#include "fuzz.h"
#include "lz4.h"
#include "lz4_ref.h"

/* Where a stream's pieces end: from the input itself, so a mutator steers
 * them, and anything from one byte to more than a window. */
static size_t next_cut(uint32_t *state, size_t left)
{
    *state      = *state * 1103515245u + 12345u;
    uint32_t r  = *state >> 8;
    size_t   n  = (r & 3) == 0 ? 1 + (r >> 2) % 7 : 1 + (r >> 2) % 70000;
    return n < left ? n : left;
}

static uint32_t seed_of(const uint8_t *data, size_t size)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < size && i < 16; i++)
        h = (h ^ data[i]) * 16777619u;
    return h ^ (uint32_t)size;
}

/* The input, and the input again and again with one byte changing, until it
 * is past every window a stream keeps: the slides are where a stream can lose
 * a byte, and a mutator's inputs are a few kilobytes. */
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

/* The same bytes as a stream, cut where the input says: linked blocks whose
 * matches reach back into the blocks before them. */
static void stream_check(lz4_ctx *ctx, const uint8_t *data, size_t size)
{
    buf      z = { 0 }, back = { 0 };
    uint32_t st = seed_of(data, size);
    FUZZ_ASSERT(lz4_stream_begin(ctx, &z, size) == 0, "the stream would not begin");
    for (size_t at = 0; at < size;) {
        size_t n = next_cut(&st, size - at);
        FUZZ_ASSERT(lz4_stream_feed(ctx, &z, data + at, n) == 0, "a feed failed");
        at += n;
    }
    FUZZ_ASSERT(lz4_stream_end(ctx, &z) == 0, "the stream would not end");
    FUZZ_ASSERT(lz4_ref_uncompress(z.p, z.len, &back), "the reference decoder refused the stream");
    FUZZ_ASSERT(back.len == size && (size == 0 || memcmp(back.p, data, size) == 0),
                "the stream's round trip differs from the input");
    buf_free(&z);
    buf_free(&back);
}

/* The input as pieces written in the stream's own window: cut where the input
 * says, every one whose first byte is odd cut back again before it is taken,
 * takes after some pieces and not others. What decodes is what was kept. */
static void in_place_check(lz4_ctx *ctx, const uint8_t *data, size_t size)
{
    buf      z = { 0 }, back = { 0 }, kept = { 0 };
    uint32_t st = seed_of(data, size) ^ 0x9e3779b9u;
    FUZZ_ASSERT(lz4_stream_begin(ctx, &z, size) == 0, "the stream would not begin");
    for (size_t at = 0; at < size;) {
        size_t n      = next_cut(&st, size - at);
        buf   *room   = lz4_stream_room(ctx);
        size_t before = room->len;
        FUZZ_ASSERT(buf_append(room, data + at, n) == 0, "the window would not grow");
        if (data[at] & 1) {
            room->len = before;
        } else {
            FUZZ_ASSERT(buf_append(&kept, data + at, n) == 0, "out of memory");
            if ((st >> 3) & 1)
                FUZZ_ASSERT(lz4_stream_take(ctx, &z) == 0, "a take failed");
        }
        at += n;
    }
    FUZZ_ASSERT(lz4_stream_end(ctx, &z) == 0, "the stream would not end");
    FUZZ_ASSERT(lz4_ref_uncompress(z.p, z.len, &back), "the reference decoder refused the stream");
    FUZZ_ASSERT(back.len == kept.len && (kept.len == 0 || memcmp(back.p, kept.p, kept.len) == 0),
                "the in-place stream is not what was kept");
    buf_free(&z);
    buf_free(&back);
    buf_free(&kept);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    buf packed = { 0 }, back = { 0 };

    /* A buffer of exactly the bound, so that writing one byte past it is a
     * heap overflow the sanitiser sees rather than slack it does not. */
    size_t bound = lz4_max_compressed_len(size);
    packed.p     = malloc(bound);
    FUZZ_ASSERT(packed.p != nullptr, "out of memory");
    packed.cap = bound;

    FUZZ_ASSERT(lz4_compress(&packed, (const char *)data, size) == 0,
                "compress failed with the bound reserved");
    FUZZ_ASSERT(packed.len <= bound, "output exceeds lz4_max_compressed_len");

    FUZZ_ASSERT(lz4_ref_uncompress(packed.p, packed.len, &back),
                "the reference decoder refused the output");
    FUZZ_ASSERT(back.len == size && (size == 0 || memcmp(back.p, data, size) == 0),
                "the round trip differs from the input");

    sink_bytes(packed.p, packed.len);
    buf_free(&packed);
    buf_free(&back);

    /* One context for the run, as a sink keeps one: its table and window
     * carry from input to input, which is the state a mutator gets to probe. */
    static lz4_ctx *ctx;
    if (!ctx && !(ctx = lz4_new()))
        return 0;
    stream_check(ctx, data, size);
    in_place_check(ctx, data, size);
    size_t   long_len = 0;
    uint8_t *longer   = stretched(data, size, &long_len);
    if (longer) {
        stream_check(ctx, longer, long_len);
        in_place_check(ctx, longer, long_len);
        free(longer);
    }
    return 0;
}
