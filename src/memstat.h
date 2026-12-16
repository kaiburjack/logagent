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
 * still once the file set has settled -- which it only does because a resize
 * is counted apart from an allocation. See memstat_counts.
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

#include <stddef.h>
#include <stdint.h>

/* Call counts since the process started. Free-running and never reset:
 * Prometheus works out the rate, and a restart is a counter reset it already
 * understands. */
typedef struct {
    uint64_t mallocs;  /* malloc + strdup + strndup */
    uint64_t callocs;
    /* Only the calls that resized a block that already existed. A realloc of
     * nullptr is a malloc and is counted as one; a realloc to zero frees and is
     * counted as a free. That split is what makes `mallocs + callocs - frees`
     * the number of blocks currently held: a resize creates nothing, and
     * counting it as an allocation made a process that leaks nothing look like
     * one that leaks steadily. */
    uint64_t reallocs;
    uint64_t frees; /* free() of a non-nullptr pointer, and realloc(p, 0) */
} memstat_counts;

void memstat_read(memstat_counts *out);

/* Nothing the calling thread allocates or frees is counted from here on. For
 * a thread other than the loop's whose blocks never outlive what it does
 * with them, so that the counts stay those of the loop. */
void memstat_thread_uncounted(void);

/* Allocations made and not yet freed: a count of blocks, not of bytes.
 *
 * Computed here rather than left to whoever reads the counters, because it is
 * a gauge and the two counters are not. Subtracting them in a query is wrong
 * in two ways that only appear later: each is folded independently at
 * METRIC_COUNTER_WRAP, so a query straddling one fold sees a difference of
 * about 2^52, and a query spanning a restart sees whichever counter the scrape
 * caught first. Done in uint64 at the source, neither can happen. */
uint64_t memstat_live_blocks(void);

/* Whether the wrappers are actually in front of the allocator. False when the
 * link did not use --wrap, in which case the counts above stay at zero and
 * would otherwise read as an agent that never allocates anything. */
bool memstat_counting(void);

/* Whether allocate-minus-free is a count of the blocks held right now, or only
 * the two counters separately are meaningful.
 *
 * --wrap rewrites references the linker resolves, which is not the same set on
 * every build. Dynamically linked, libc's own malloc and free calls stay inside
 * libc and neither is seen: a pair it makes is invisible, and the difference
 * stays true. Statically linked, libc's objects are linked like ours -- and if
 * only one half of a pair resolves through the wrappers, every such pair adds
 * one to a difference that never comes back down.
 *
 * That is not hypothetical. The shipping image is static musl, where the agent
 * gained one phantom block per opendir() in the file-tree scan: about seven a
 * second on a busy node, a hundred and forty thousand over an afternoon, while
 * resident memory sat flat at four megabytes.
 *
 * So this asks rather than assumes. It runs one allocate-and-free through a
 * libc call the agent does not make itself and reports whether both halves were
 * counted -- the same question, answered by the linker that actually linked
 * this binary. */
bool memstat_live_reliable(void);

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

/* Whether the allocator in use keeps that account: glibc's, from 2.33, when
 * it is the one allocating. musl's keeps none, and neither does one standing
 * in for glibc's -- a sanitizer's, valgrind's, one preloaded: a read there
 * is four zeroes that say nothing, which is also what a heap holding nothing
 * would read. Asked once something has been allocated. */
bool memstat_heap_known(void);

/* Allocations made to fail, for the unit tests: they link this file built
 * with LOGAGENT_ALLOC_FAULTS, and the agent does not, so in the agent these do
 * nothing and memstat_can_fail() is false -- as it is in a build that does not
 * wrap the allocator. A failed allocation returns nullptr and leaves errno
 * as it was; a realloc that fails leaves its block where it was. */
bool memstat_can_fail(void);
/* The n-th allocation from now fails, counting from 1; 0 stops it. */
void memstat_fail_nth(uint64_t n);
/* The next allocation of exactly `bytes` bytes fails -- a calloc's by its
 * product, a strdup's by the string's length and its terminator; 0 stops it. */
void memstat_fail_size(size_t bytes);
/* How many allocations have been made to fail. */
uint64_t memstat_failed(void);

#endif /* LOGAGENT_MEMSTAT_H */
