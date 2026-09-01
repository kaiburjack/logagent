/* The protobuf reader, over arbitrary bytes.
 *
 * It parses one thing: the error detail Cloud Logging returns for the entries
 * it refused. That arrives over gRPC in a trailer, base64-decoded, from a
 * server we authenticated but whose output is still a wire format we did not
 * write -- and a length-delimited format is exactly the shape where a claimed
 * length that nobody checked reads past the end of the buffer.
 *
 * So the input is the message. The walk below is the one the sink performs:
 * every field of the top level, and a nested walk of every length-delimited
 * one, which is where a bad length inside a good outer frame would land.
 */
#include "fuzz.h"
#include "proto.h"

/* Walks one message, recursing into every length-delimited field. Depth is
 * capped because nothing stops an input from nesting a thousand deep, and a
 * stack overflow found by this would be the harness's bug rather than the
 * reader's. */
static void walk(const void *data, size_t len, unsigned depth)
{
    pb_reader r;
    pb_field  f;

    pb_read_init(&r, data, len);
    while (pb_read(&r, &f)) {
        sink_u64(f.field);
        sink_u64(f.wire);
        sink_u64(f.varint);

        /* Whatever it says, it must point inside what we handed it. */
        if (f.wire == PB_WIRE_LEN) {
            FUZZ_ASSERT(f.data != nullptr, "a length-delimited field with no data");
            FUZZ_ASSERT((const uint8_t *)f.data >= (const uint8_t *)data,
                        "a field pointing before the message");
            FUZZ_ASSERT((const uint8_t *)f.data + f.len <= (const uint8_t *)data + len,
                        "a field pointing past the end of the message");
            sink_bytes(f.data, f.len);
            if (depth < 8)
                walk(f.data, f.len, depth + 1);
        } else {
            FUZZ_ASSERT(f.data == nullptr, "a scalar field carrying a pointer");
            FUZZ_ASSERT(f.len == 0, "a scalar field carrying a length");
        }

        /* Field zero is not a field, whatever the bytes said. */
        FUZZ_ASSERT(f.field != 0, "field number zero was accepted");
    }
    sink_bool(pb_read_ok(&r));

    /* Failure latches: once the walk stopped, it stays stopped. A reader that
     * resumed after a bad length would be reading from an offset it guessed. */
    if (!pb_read_ok(&r)) {
        pb_field again;
        FUZZ_ASSERT(!pb_read(&r, &again), "the reader continued after a failure");
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    walk(data, size, 0);
    return 0;
}
