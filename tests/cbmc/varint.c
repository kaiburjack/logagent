// cbmc: --unwind 11
#include <stdlib.h>

#include "proto.c"

uint64_t nondet_u64(void);

int main(void)
{
    uint64_t v = nondet_u64();
    size_t   n = pb_varint_size(v);
    __CPROVER_assert(n >= 1 && n <= 10, "one to ten bytes");

    char *p = malloc(n);
    if (!p)
        return 0;
    __CPROVER_assert(pb_varint_put(p, v) == n, "written in as many bytes as it was measured at");

    pb_reader r;
    pb_read_init(&r, p, n);
    uint64_t back = ~v;
    __CPROVER_assert(read_varint(&r, &back) && back == v, "read back as the value written");
    __CPROVER_assert(r.p == r.end && !r.bad, "to the last byte and no further");
    free(p);
    return 0;
}
