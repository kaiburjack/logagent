#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
/* The slot stride musl gives a request of n bytes: the smallest distance
 * between blocks of that size allocated one after another. */
static size_t stride(size_t n)
{
    enum { K = 24 };
    void  *p[K];
    size_t best = SIZE_MAX;
    for (int i = 0; i < K; i++)
        p[i] = malloc(n);
    for (int i = 0; i < K; i++)
        for (int j = 0; j < K; j++) {
            uintptr_t a = (uintptr_t)p[i], b = (uintptr_t)p[j];
            if (a < b && b - a < best)
                best = b - a;
        }
    for (int i = 0; i < K; i++)
        free(p[i]);
    return best;
}
int main(void)
{
    size_t last = 0;
    for (size_t n = 1; n <= 4100; n++) {
        size_t s = stride(n);
        if (s != last) {
            printf("%zu:%zu ", n, s);
            last = s;
        }
    }
    printf("\n");
    return 0;
}
