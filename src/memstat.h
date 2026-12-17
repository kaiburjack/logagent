/* memstat.h -- allocator statistics.
 *
 * Churn: counts of malloc, calloc, realloc, strdup and free calls. Wrappers
 * that the linker puts in front of the real functions count them. A log
 * agent's memory problem is rarely a leak. It is usually churn: many small,
 * short-lived blocks that fragment the heap. A resident-size gauge shows only
 * the result of that. Allocations minus frees is also a cheap leak alarm. It
 * should stay flat once the set of files stops changing (see
 * memstat_counts).
 *
 * Heap usage: glibc's figures for bytes in use, bytes free inside the heap,
 * bytes in mmap'd blocks, and bytes that malloc_trim could return. The
 * difference between bytes in use and resident size explains the footprint.
 *
 * Only the counts are portable. The heap figures come from glibc's mallinfo2
 * and read zero elsewhere. musl (`make static`) has no equivalent.
 */
#ifndef LOGAGENT_MEMSTAT_H
#define LOGAGENT_MEMSTAT_H

#include <stddef.h>
#include <stdint.h>

/* Call counts since the process started. They are never reset. */
typedef struct {
    uint64_t mallocs;  /* malloc + strdup + strndup */
    uint64_t callocs;
    /* Counts only resizes of an existing block. realloc(nullptr, n) counts as
     * a malloc and realloc(p, 0) as a free, so `mallocs + callocs - frees` is
     * the number of live blocks. */
    uint64_t reallocs;
    uint64_t frees; /* free() of a non-nullptr pointer, and realloc(p, 0) */
} memstat_counts;

void memstat_read(memstat_counts *out);

/* Stops counting the calling thread's allocations, so that the counts cover
 * only the loop's thread. Use it only in a thread that frees every block it
 * allocates before its work ends. */
void memstat_thread_uncounted(void);

/* Returns the number of blocks allocated and not yet freed (a count, not
 * bytes). It is computed here, not in a query, because each counter wraps at
 * METRIC_COUNTER_WRAP on its own, and after a restart a query may see the
 * counters reset at different scrapes. */
uint64_t memstat_live_blocks(void);

/* Returns whether the wrappers are linked in. Returns false without --wrap.
 * The counts then stay zero, and must not be read as an agent that never
 * allocates. */
bool memstat_counting(void);

/* Returns whether allocations minus frees equals the number of live blocks.
 * If not, only each counter on its own is meaningful.
 *
 * --wrap rewrites only the references that the linker resolves. In a dynamic
 * link, libc's internal calls are not counted at all, so the difference is
 * correct. In a static link (the shipped musl image), libc's objects are
 * linked like ours. If only one call of a libc allocate and free pair goes
 * through the wrappers, the difference grows for ever. So this function runs
 * one libc allocate and free (opendir and closedir) and checks that both
 * calls were counted, or neither. */
bool memstat_live_reliable(void);

/* Heap figures from glibc, in bytes. All are zero without mallinfo2. */
typedef struct {
    uint64_t in_use;     /* allocated and not yet freed */
    uint64_t heap_free;  /* free chunks inside the heap (fragmentation) */
    uint64_t mmapped;    /* in blocks allocated directly with mmap */
    uint64_t releasable; /* what malloc_trim could return now */
    uint64_t arena;      /* total heap size, as the allocator counts it */
} memstat_heap;

void memstat_heap_read(memstat_heap *out);

/* Returns whether the active allocator provides these figures. Only glibc's
 * allocator (2.33 or later) does, and only when it is the one allocating.
 * musl, sanitizers, valgrind and preloaded allocators report zeroes that mean
 * nothing. Call this after something has been allocated. */
bool memstat_heap_known(void);

/* Forced allocation failures for the unit tests, which build this file with
 * LOGAGENT_ALLOC_FAULTS. In other builds these functions do nothing and
 * memstat_can_fail() returns false. A forced failure returns nullptr and does
 * not change errno. A failed realloc leaves its block in place. */
bool memstat_can_fail(void);
/* Makes the n-th allocation from now fail, counting from 1. 0 cancels it. */
void memstat_fail_nth(uint64_t n);
/* Makes the next allocation of exactly `bytes` fail. For calloc the size is
 * the product of its arguments, for strdup the length plus the terminator.
 * 0 cancels it. */
void memstat_fail_size(size_t bytes);
/* Returns how many allocations were forced to fail. */
uint64_t memstat_failed(void);

#endif /* LOGAGENT_MEMSTAT_H */
