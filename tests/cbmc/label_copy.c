// cbmc: --unwind 4 --unwindset main.0:35,check.0:34
#include <stdlib.h>
#include <string.h>

#include "util.h"

enum : size_t { TEXT_MAX_BYTES = 33 };

static void check(size_t len)
{
    char *src = malloc(len), *dst = malloc(len);
    if (!src || !dst)
        return;

    label_copy(dst, src, len);

    for (size_t i = 0; i < len; i++) {
        char c     = src[i];
        bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        bool digit = c >= '0' && c <= '9';
        char want  = alpha || (digit && i > 0) ? c : '_';
        __CPROVER_assert(dst[i] == want, "letters and digits stay, the rest is an underscore");
    }
    free(src);
    free(dst);
}

int main(void)
{
    for (size_t len = 0; len <= TEXT_MAX_BYTES; len++)
        check(len);
    return 0;
}
