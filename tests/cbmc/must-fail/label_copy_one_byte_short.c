// cbmc: --unwind 4
// expect: failure
#include <stdlib.h>
#include <string.h>

#include "util.h"

int main(void)
{
    char *src = malloc(20), *dst = malloc(19);
    if (!src || !dst)
        return 0;
    label_copy(dst, src, 20);
    return 0;
}
