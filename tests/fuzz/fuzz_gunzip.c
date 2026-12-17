/* gunzip, over arbitrary bytes.
 *
 * The input is read two ways. As a compressed file: whatever it holds, the
 * decoder reads and writes only what it owns -- the sanitizers' part -- hands
 * its output over in pieces no larger than its window, and counts what it
 * handed over. And as a plain one: compressed by the agent's own writer, it
 * has to come back as it went in.
 *
 * The corpus starts from tests/unit/inflate_vectors.h, Go's compress/gzip as
 * the kubelet uses it, so the mutations start from dynamic codes and stored
 * blocks rather than from nothing.
 */
#include <string.h>

#include "deflate.h"
#include "fuzz.h"
#include "inflate.h"

typedef struct {
    uint64_t total;
    buf     *keep; /* null: only counted */
} taken;

/* Far more than any input here decodes to, and few enough that a stream of
 * repeats does not make one input take a minute. */
enum { CAP = 8u << 20 };

static bool take(void *ud, const unsigned char *p, size_t n)
{
    taken *t = ud;
    FUZZ_ASSERT(n > 0 && n <= 65536, "a piece larger than the window, or empty");
    sink_bytes(p, n < 64 ? n : 64);
    t->total += n;
    if (t->keep)
        FUZZ_ASSERT(buf_append(t->keep, p, n) == 0, "out of memory");
    return t->total < CAP;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    taken         t        = { 0 };
    uint64_t      produced = 0;
    gunzip_status st       = gunzip(data, size, take, &t, &produced);
    FUZZ_ASSERT(produced == t.total, "what it says it produced is not what it handed over");
    FUZZ_ASSERT(st != GUNZIP_NOMEM, "out of memory");
    sink_u64(produced);

    static gzip_ctx *ctx;
    if (!ctx)
        ctx = gzip_new();
    FUZZ_ASSERT(ctx != nullptr, "out of memory");
    buf gz = { 0 }, back = { 0 };
    FUZZ_ASSERT(gzip_stream_begin(ctx, &gz, size) == 0 &&
                    gzip_stream_feed(ctx, &gz, data, size) == 0 && gzip_stream_end(ctx, &gz) == 0,
                "compress failed");
    taken r = { .keep = &back };
    st      = gunzip(gz.p, gz.len, take, &r, nullptr);
    FUZZ_ASSERT(st == GUNZIP_OK, "the writer's member does not decode");
    FUZZ_ASSERT(back.len == size && (size == 0 || memcmp(back.p, data, size) == 0),
                "the round trip differs from the input");
    buf_free(&gz);
    buf_free(&back);
    return 0;
}
