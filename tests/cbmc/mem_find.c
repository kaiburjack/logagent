// cbmc: --unwind 9 --unwindset main.0:41,mem_find.0:1,mem_find.1:3
// Up to 40 bytes allow no 64-byte steps and at most two 16-byte steps.
// The default covers the scalar loop and keeps new loops bounded.
#include <stdlib.h>

#include "util.c"

enum : size_t { BUFFER_MAX_BYTES = 40 };

size_t nondet_size(void);
int    nondet_int(void);

int main(void)
{
    size_t len = nondet_size();
    __CPROVER_assume(len <= BUFFER_MAX_BYTES);
    char *s = malloc(len);
    if (!s)
        return 0;
    int c = nondet_int();

    const char *found = mem_find(s, c, len);

    const char *first = nullptr;
    for (size_t i = 0; i < len && !first; i++)
        if ((unsigned char)s[i] == (unsigned char)c)
            first = s + i;
    __CPROVER_assert(found == first, "the first position that holds the byte, or none");
    free(s);
    return 0;
}
