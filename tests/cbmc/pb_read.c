// cbmc: --unwind 12
/* One pb_read, for every message of up to MESSAGE_MAX_BYTES bytes -- every
 * sequence of bytes, which is what a server may answer with. It reads
 * nothing outside the message. When it hands a field back, the cursor has
 * moved on by two bytes at least and is still in the message, the field
 * number is one the format has, and a length-delimited value is the bytes
 * that end where the cursor now is. When it declines, the reader says the
 * message was bad, unless there was no message.
 *
 * A walk over a message is this call again and again, each time on what is
 * left: what holds for one call on any bytes holds for every call of the
 * walk, and since each field takes two bytes the walk ends.
 *
 * Twenty bytes hold a tag at its longest, a varint at its longest and one
 * byte longer than that, and a length that claims more than is there. */
#include <stdlib.h>

#include "proto.c"

enum : size_t { MESSAGE_MAX_BYTES = 20 };

size_t nondet_size(void);

int main(void)
{
    size_t len = nondet_size();
    __CPROVER_assume(len <= MESSAGE_MAX_BYTES);
    uint8_t *data = malloc(len);
    if (!data)
        return 0;

    pb_reader r;
    pb_read_init(&r, data, len);
    pb_field f;
    if (pb_read(&r, &f)) {
        __CPROVER_assert(r.p >= data + 2 && r.p <= data + len, "the cursor moved on, in the message");
        __CPROVER_assert(f.field >= 1 && f.field <= 536870911u, "a field number the format has");
        __CPROVER_assert(f.wire == PB_WIRE_VARINT || f.wire == PB_WIRE_I64 ||
                             f.wire == PB_WIRE_LEN || f.wire == PB_WIRE_I32,
                         "a wire type there is");
        __CPROVER_assert(f.wire != PB_WIRE_LEN ||
                             ((const uint8_t *)f.data >= data &&
                              (const uint8_t *)f.data + f.len == r.p),
                         "a length-delimited value ends where the cursor is");
        __CPROVER_assert(!r.bad, "and the reader is not bad");
    } else {
        __CPROVER_assert(r.p >= data && r.p <= data + len, "the cursor is in the message");
        __CPROVER_assert(r.bad || len == 0, "a refusal is a bad message, or none");
    }
    free(data);
    return 0;
}
