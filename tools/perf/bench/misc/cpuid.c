#include <cpuid.h>
#include <stdio.h>
int main(void) {
    unsigned a, b, c, d;
    __get_cpuid(1, &a, &b, &c, &d);
    printf("pclmul=%u sse4.2=%u avx=%u osxsave=%u\n", (c >> 1) & 1, (c >> 20) & 1, (c >> 28) & 1, (c >> 27) & 1);
    __get_cpuid_count(7, 0, &a, &b, &c, &d);
    printf("avx2=%u avx512f=%u vpclmulqdq=%u vaes=%u bmi2=%u\n", (b >> 5) & 1, (b >> 16) & 1, (c >> 10) & 1, (c >> 9) & 1, (b >> 8) & 1);
    return 0;
}
