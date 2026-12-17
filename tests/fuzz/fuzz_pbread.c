#include "fuzz.h"
#include "proto.h"

static void walk(const void *data, size_t len, unsigned depth)
{
    pb_reader r;
    pb_field  f;

    pb_read_init(&r, data, len);
    while (pb_read(&r, &f)) {
        sink_u64(f.field);
        sink_u64(f.wire);
        sink_u64(f.varint);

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

        FUZZ_ASSERT(f.field != 0, "field number zero was accepted");
    }
    sink_bool(pb_read_ok(&r));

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
