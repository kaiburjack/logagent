#include "fuzz.h"
#include "lz4.h"
#include "lz4_ref.h"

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
