// cbmc: --unwind 11
// expect: failure
#include "proto.c"

uint64_t nondet_u64(void);

int main(void)
{
    __CPROVER_assert(pb_varint_size(nondet_u64()) <= 9, "nine bytes at most");
    return 0;
}
