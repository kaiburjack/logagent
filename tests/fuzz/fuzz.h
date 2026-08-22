/* Shared scaffolding for the fuzz targets.
 *
 * Every parser in this agent eats bytes that some container on the node
 * produced. Nothing about a log line is trusted: not its length, not its
 * encoding, not whether it is the shape its container's other lines were. The
 * unit tests cover the shapes somebody thought of; these cover the rest.
 *
 * Each target is a libFuzzer entry point over one parser. They are deliberately
 * thin -- a harness that does much of its own work is a harness whose crashes
 * are its own -- and they all follow the same rules:
 *
 *   - The input is used as-is. No length prefix, no framing, nothing that
 *     makes the corpus mean something other than "a line".
 *   - Scratch memory is reset per iteration, not leaked and not reallocated,
 *     which is what the pipeline does and keeps the leak checker honest.
 *   - Results are consumed through sink_bytes() so the optimiser cannot
 *     delete the parse it was asked to perform.
 */
#ifndef LOGAGENT_FUZZ_H
#define LOGAGENT_FUZZ_H

#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "util.h"

/* An invariant the harness checks for itself, as opposed to the ones the
 * sanitisers check.
 *
 * abort(), not __builtin_trap(): libFuzzer installs a handler for SIGABRT and
 * writes the input out as a reproducer, and installs nothing for the SIGTRAP a
 * trap raises -- which leaves a dead process, no artifact, and no way to run
 * the thing again. */
#define FUZZ_ASSERT(cond, what)                                                                    \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "fuzz: %s (%s:%d)\n", (what), __FILE__, __LINE__);                     \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

/* Somewhere for a result to go. Without this a target that parses and then
 * ignores what it parsed can be optimised down to nothing, and a green fuzz
 * run means the compiler was clever rather than the code correct. */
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

/* One scratch arena for the whole run, reset between inputs. A fresh arena per
 * iteration would also work and would be slower; what matters is that nothing
 * carries over, so a crash reproduces from the one input that caused it. */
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

/* Splits the input at the first NUL into two pieces, for the parsers that take
 * two strings. A NUL is the right separator precisely because it is the byte a
 * C string cannot contain: the mutator finds it quickly, and neither half can
 * smuggle one into the other. */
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

#endif /* LOGAGENT_FUZZ_H */
