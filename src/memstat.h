/* memstat.h -- what the allocator is doing, as numbers.
 *
 * Two different questions, and this answers both because neither is enough on
 * its own.
 *
 * **How hard is it churning.** Counts of malloc, calloc, realloc, strdup and
 * free, taken from wrappers the linker puts in front of the real functions.
 * A log agent's memory problems are almost never a leak -- valgrind says so
 * every time -- they are churn: a few hundred thousand small, short-lived
 * blocks a second, which fragment the heap and leave it holding far more than
 * anything live. That is invisible in a resident-size gauge, which shows the
 * consequence and never the cause. The difference between allocations and
 * frees is also the cheapest leak alarm there is: on this agent it should sit
 * still once the file set has settled.
 *
 * **How much it is holding, and why.** glibc's own accounting: bytes handed
 * out, bytes free inside the heap, bytes in mmap'd blocks, and how much of the
 * heap malloc_trim could actually return. The gap between "in use" and the
 * process's resident size is the whole story of this agent's footprint, and
 * before these existed it could only be got at by reading /proc/self/smaps by
 * hand.
 *
 * Only the counts are portable. The rest is glibc's mallinfo2 and reads as
 * zero elsewhere -- musl, which `make static` builds against, has no
 * equivalent and returns memory to the kernel on its own.
 */
#ifndef LOGAGENT_MEMSTAT_H
#define LOGAGENT_MEMSTAT_H

#include <stdbool.h>
#include <stdint.h>

/* Call counts since the process started. Free-running and never reset:
 * Prometheus works out the rate, and a restart is a counter reset it already
 * understands. */
typedef struct {
    uint64_t mallocs;  /* malloc + strdup + strndup */
    uint64_t callocs;
    uint64_t reallocs;
    uint64_t frees; /* free() of a non-NULL pointer */
} memstat_counts;

void memstat_read(memstat_counts *out);

/* Whether the wrappers are actually in front of the allocator. False when the
 * link did not use --wrap, in which case the counts above stay at zero and
 * would otherwise read as an agent that never allocates anything. */
bool memstat_counting(void);

/* glibc's view of the heap, in bytes. All zero where mallinfo2 is not
 * available. */
typedef struct {
    uint64_t in_use;     /* handed out and not yet freed */
    uint64_t heap_free;  /* free chunks inside the heap: what fragmentation costs */
    uint64_t mmapped;    /* in blocks the allocator took straight from mmap */
    uint64_t releasable; /* what malloc_trim could give back right now */
    uint64_t arena;      /* the heap itself, as the allocator sees it */
} memstat_heap;

void memstat_heap_read(memstat_heap *out);

#endif /* LOGAGENT_MEMSTAT_H */
