// cbmc: --unwindset mem_find.0:4,mem_find.1:9
// expect: failure
/* The buffer is one byte shorter than mem_find is told: the read of that
 * byte is what has to be found, in each of its three ways of looking. */
#include <stdlib.h>

#include "util.c"

size_t nondet_size(void);
int    nondet_int(void);

int main(void)
{
    size_t len = nondet_size();
    __CPROVER_assume(len >= 1 && len <= 40);
    char *s = malloc(len - 1);
    if (!s)
        return 0;
    (void)mem_find(s, nondet_int(), len);
    free(s);
    return 0;
}
