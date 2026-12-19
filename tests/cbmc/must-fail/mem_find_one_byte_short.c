// cbmc: --unwind 9 --unwindset mem_find.0:1,mem_find.1:3
// expect: failure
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
