// cbmc: --unwindset main.0:41,mem_find.0:4,mem_find.1:9
/* mem_find, for every buffer of up to BUFFER_MAX_BYTES bytes and every byte
 * to look for: it reads nothing outside the buffer, and its answer is the
 * one a loop over the bytes gives -- the first position that holds the
 * byte, or none. Forty bytes take it through all three of its ways of
 * looking: byte by byte below eight, a word at a time below sixteen, and
 * sixteen at a time with the last block read from the end. */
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
