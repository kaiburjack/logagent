#ifndef LOGAGENT_FUZZ_H
#define LOGAGENT_FUZZ_H

#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "util.h"

#define FUZZ_ASSERT(cond, what)                                                                    \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "fuzz: %s (%s:%d)\n", (what), __FILE__, __LINE__);                     \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

extern volatile unsigned char fuzz_sink;

static inline void sink_bytes(const void *p, size_t n)
{
    const unsigned char *b = p;
    unsigned char        x = 0;
    for (size_t i = 0; i < n; i++)
        x = (unsigned char)(x ^ b[i]);
    fuzz_sink = (unsigned char)(fuzz_sink ^ x);
}

static inline void sink_u64(uint64_t v)
{
    sink_bytes(&v, sizeof(v));
}

static inline void sink_bool(bool v)
{
    fuzz_sink = (unsigned char)(fuzz_sink ^ (v ? 1u : 0u));
}

static inline arena *fuzz_scratch(void)
{
    static arena a;
    static bool  ready;
    if (!ready) {
        arena_init(&a, 16u * 1024u);
        ready = true;
    }
    arena_reset(&a);
    return &a;
}

static inline void fuzz_split(const uint8_t *data, size_t size, const uint8_t **a, size_t *alen,
                              const uint8_t **b, size_t *blen)
{
    const uint8_t *nul = memchr(data, 0, size);
    if (!nul) {
        *a    = data;
        *alen = size;
        *b    = data + size;
        *blen = 0;
        return;
    }
    *a    = data;
    *alen = (size_t)(nul - data);
    *b    = nul + 1;
    *blen = size - *alen - 1;
}

#endif
