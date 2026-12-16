// cbmc: --unwind 11
// expect: failure
/* "A varint is nine bytes at most" is false by one value in two: a value
 * with its top bit set takes ten. */
#include "proto.c"

uint64_t nondet_u64(void);

int main(void)
{
    __CPROVER_assert(pb_varint_size(nondet_u64()) <= 9, "nine bytes at most");
    return 0;
}
