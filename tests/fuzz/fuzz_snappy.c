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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    buf packed = { 0 }, back = { 0 };

    /* A buffer of exactly the bound, so that writing one byte past it is a
     * heap overflow the sanitiser sees rather than slack it does not. */
    size_t bound = snappy_max_compressed_len(size);
    packed.p     = malloc(bound ? bound : 1);
    FUZZ_ASSERT(packed.p != nullptr, "out of memory");
    packed.cap = bound;

    FUZZ_ASSERT(snappy_compress(&packed, (const char *)data, size) == 0,
                "compress failed with the bound reserved");
    FUZZ_ASSERT(packed.len <= bound, "output exceeds snappy_max_compressed_len");

    FUZZ_ASSERT(snappy_ref_uncompress(packed.p, packed.len, &back),
                "the reference decoder refused the output");
    FUZZ_ASSERT(back.len == size && (size == 0 || memcmp(back.p, data, size) == 0),
                "the round trip differs from the input");

    sink_bytes(packed.p, packed.len);
    buf_free(&packed);
    buf_free(&back);
    return 0;
}
