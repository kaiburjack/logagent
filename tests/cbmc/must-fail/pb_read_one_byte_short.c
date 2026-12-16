// cbmc: --unwind 12
// expect: failure
/* The message is one byte shorter than pb_read is told: the read of that
 * byte is what has to be found. */
#include <stdlib.h>

#include "proto.c"

size_t nondet_size(void);

int main(void)
{
    size_t len = nondet_size();
    __CPROVER_assume(len >= 1 && len <= 20);
    uint8_t *data = malloc(len - 1);
    if (!data)
        return 0;
    pb_reader r;
    pb_read_init(&r, data, len);
    pb_field f;
    (void)pb_read(&r, &f);
    free(data);
    return 0;
}
