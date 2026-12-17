/* memstat.h -- what the allocator is doing, as numbers.
 *
 * Churn: counts of malloc, calloc, realloc, strdup and free, from wrappers
 * the linker puts in front of the real functions. A log agent's memory
 * problem is rarely a leak but churn: many small short-lived blocks that
 * fragment the heap, which a resident-size gauge shows only as a result.
 * Allocations minus frees is also a cheap leak alarm: it should stay flat
 * once the file set settles (see memstat_counts).
 *
 * Holdings: glibc's accounting of bytes in use, free inside the heap, in
 * mmap'd blocks, and what malloc_trim could return. The gap between in use
 * and resident size explains the footprint.
 *
 * Only the counts are portable. The rest is glibc's mallinfo2 and reads zero
 * elsewhere; musl (`make static`) has no equivalent.
 */
#ifndef LOGAGENT_MEMSTAT_H
#define LOGAGENT_MEMSTAT_H

#include <stddef.h>
#include <stdint.h>

/* Call counts since the process started; never reset. */
typedef struct {
    uint64_t mallocs;  /* malloc + strdup + strndup */
    uint64_t callocs;
    /* Resizes of an existing block only. realloc(nullptr, n) counts as a
     * malloc and realloc(p, 0) as a free, so `mallocs + callocs - frees` is
     * the number of blocks held. */
    uint64_t reallocs;
    uint64_t frees; /* free() of a non-nullptr pointer, and realloc(p, 0) */
} memstat_counts;

void memstat_read(memstat_counts *out);

/* Stops counting the calling thread's allocations, so the counts stay the
 * loop's. For a thread whose blocks never outlive its own work. */
void memstat_thread_uncounted(void);

/* Blocks allocated and not yet freed (a count, not bytes). Computed here, not
 * in a query: each counter folds separately at METRIC_COUNTER_WRAP, and a
 * restart resets them at different scrapes. */
uint64_t memstat_live_blocks(void);

/* Whether the wrappers are linked in. False without --wrap; the counts then
 * stay zero and must not be read as an agent that never allocates. */
bool memstat_counting(void);

/* Whether allocations minus frees is the number of blocks held, or only the
 * two counters are meaningful on their own.
 *
 * --wrap rewrites only references the linker resolves. Dynamically linked,
 * libc's internal calls are invisible, so the difference holds. Statically
 * linked (the shipping musl image), libc's objects link like ours, and if
 * only one half of a libc pair goes through the wrappers, the difference
 * grows for ever. So this runs one libc allocate-and-free (opendir) and
 * checks that both halves were counted. */
bool memstat_live_reliable(void);

/* glibc's view of the heap, in bytes. All zero without mallinfo2. */
typedef struct {
    uint64_t in_use;     /* handed out and not yet freed */
    uint64_t heap_free;  /* free chunks inside the heap: what fragmentation costs */
    uint64_t mmapped;    /* in blocks the allocator took straight from mmap */
    uint64_t releasable; /* what malloc_trim could give back right now */
    uint64_t arena;      /* the heap itself, as the allocator sees it */
} memstat_heap;

void memstat_heap_read(memstat_heap *out);

/* Whether the allocator in use keeps that account: only glibc's (2.33+)
 * when it is the one allocating, not musl's, a sanitizer's, valgrind's or a
 * preloaded one, whose zeroes mean nothing. Call once something has been
 * allocated. */
bool memstat_heap_known(void);

/* Forced allocation failures for the unit tests, which build this file with
 * LOGAGENT_ALLOC_FAULTS. Elsewhere these do nothing and memstat_can_fail() is
 * false. A failed allocation returns nullptr and leaves errno alone; a failed
 * realloc leaves its block in place. */
bool memstat_can_fail(void);
/* The n-th allocation from now fails, counting from 1; 0 stops it. */
void memstat_fail_nth(uint64_t n);
/* The next allocation of exactly `bytes` fails (calloc: the product; strdup:
 * length plus terminator); 0 stops it. */
void memstat_fail_size(size_t bytes);
/* How many allocations have been made to fail. */
uint64_t memstat_failed(void);

#endif /* LOGAGENT_MEMSTAT_H */
