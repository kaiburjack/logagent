/* memstat.c -- see memstat.h. */
#include "memstat.h"

#include <dirent.h>

#include <stdlib.h>
#include <string.h>

#if defined(__GLIBC__)
#  include <malloc.h>
#endif

/* Only when the Makefile links with --wrap; otherwise __real_malloc and the
 * rest are undefined and the link fails. */
#if defined(LOGAGENT_WRAP_MALLOC)

/* Plain counters, not metrics: they are bumped a few hundred thousand times
 * a second, and the sampler publishes them once a second.
 *
 * Not atomic: only the loop's thread is counted. The resolver thread
 * (resolver.c) calls memstat_thread_uncounted(); its blocks live only inside
 * getaddrinfo and freeaddrinfo. */
static uint64_t g_mallocs;
static uint64_t g_callocs;
static uint64_t g_reallocs;
static uint64_t g_frees;

/* How deep we are inside our own wrappers. Only the outermost call counts:
 * on a static link, libc's calls between its own allocator functions (musl's
 * calloc is malloc plus memset) also go through --wrap and would count one
 * block twice.
 *
 * Per thread, so the resolver thread's depth never hides the loop's calls. */
static _Thread_local unsigned g_depth;

/* Forced failures for the unit tests (see memstat.h). Only the outermost
 * call fails, as only it is counted. In the agent's build fails() folds away. */
#if defined(LOGAGENT_ALLOC_FAULTS)
static uint64_t g_fail_in;   /* allocations until the one that fails; 0: none */
static size_t   g_fail_size; /* or the next of exactly this many bytes; 0: none */
static uint64_t g_failed;

static bool fails(size_t n)
{
    if (g_depth)
        return false;
    bool now = (g_fail_size && n == g_fail_size) || (g_fail_in && --g_fail_in == 0);
    if (now) {
        g_fail_size = 0;
        g_failed++;
    }
    return now;
}
#else
static inline bool fails(size_t n)
{
    (void)n;
    return false;
}
#endif

/* NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp,misc-use-internal-linkage)
 *
 * --wrap fixes these names and needs them external. */
extern void *__real_malloc(size_t n);
extern void *__real_calloc(size_t n, size_t size);
extern void *__real_realloc(void *p, size_t n);
extern void  __real_free(void *p);

void *__wrap_malloc(size_t n);
void *__wrap_calloc(size_t n, size_t size);
void *__wrap_realloc(void *p, size_t n);
void  __wrap_free(void *p);

void *__wrap_malloc(size_t n)
{
    if (fails(n))
        return nullptr;
    bool outer = g_depth++ == 0;
    void *p    = __real_malloc(n);
    g_depth--;
    /* A failed call made no block, so it is not counted. Same below. */
    if (outer && p)
        g_mallocs++;
    return p;
}

void *__wrap_calloc(size_t n, size_t size)
{
    if (fails(n * size))
        return nullptr;
    bool  outer = g_depth++ == 0;
    void *p     = __real_calloc(n, size);
    g_depth--;
    if (outer && p)
        g_callocs++;
    return p;
}

void *__wrap_realloc(void *p, size_t n)
{
    /* Three functions in one: realloc(nullptr, n) allocates; realloc(p, 0)
     * frees on glibc (musl returns a small live block, but the tree never
     * asks: buf_grow floors at 64 and buf_compact calls buf_free); the rest
     * resize, creating nothing. */
    if (n && fails(n))
        return nullptr;
    bool  outer = g_depth++ == 0;
    void *q     = __real_realloc(p, n);
    g_depth--;
    if (!outer)
        return q; /* a resize libc built out of malloc and free is still one */
    if (!p)
        g_mallocs += q != nullptr;
    else if (n == 0)
        g_frees++;
    else
        g_reallocs++;
    return q;
}

void __wrap_free(void *p)
{
    /* free(nullptr) is a no-op and not counted. */
    bool outer = g_depth++ == 0;
    if (outer && p)
        g_frees++;
    __real_free(p);
    g_depth--;
}

/* glibc's strdup calls malloc inside libc, out of --wrap's reach, so strdup
 * is wrapped too and counted as a malloc. */
extern char *__real_strdup(const char *s);
extern char *__real_strndup(const char *s, size_t n);

char *__wrap_strdup(const char *s);
char *__wrap_strndup(const char *s, size_t n);

char *__wrap_strdup(const char *s)
{
    if (fails(strlen(s) + 1))
        return nullptr;
    bool  outer = g_depth++ == 0;
    char *p     = __real_strdup(s);
    g_depth--;
    if (outer && p)
        g_mallocs++;
    return p;
}

char *__wrap_strndup(const char *s, size_t n)
{
    if (fails(strnlen(s, n) + 1))
        return nullptr;
    bool  outer = g_depth++ == 0;
    char *p     = __real_strndup(s, n);
    g_depth--;
    if (outer && p)
        g_mallocs++;
    return p;
}
/* NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp,misc-use-internal-linkage) */

void memstat_read(memstat_counts *out)
{
    out->mallocs  = g_mallocs;
    out->callocs  = g_callocs;
    out->reallocs = g_reallocs;
    out->frees    = g_frees;
}

uint64_t memstat_live_blocks(void)
{
    /* Resizes create nothing. Saturates at zero: the counters are not atomic,
     * and a torn pair must not show as a huge number. */
    uint64_t made = g_mallocs + g_callocs;
    return made > g_frees ? made - g_frees : 0;
}

bool memstat_live_reliable(void)
{
    /* A property of the link: computed once. */
    static int answer = -1;
    if (answer >= 0)
        return answer == 1;

    uint64_t made_before  = g_mallocs + g_callocs;
    uint64_t freed_before = g_frees;

    /* opendir allocates and closedir frees, both inside libc; a static link
     * may count only one half. */
    DIR *d = opendir("/");
    if (d)
        closedir(d);

    uint64_t made  = (g_mallocs + g_callocs) - made_before;
    uint64_t freed = g_frees - freed_before;

    /* Equal means both halves counted, or neither; either is reliable. */
    answer = made == freed ? 1 : 0;
    return answer == 1;
}

bool memstat_counting(void)
{
    return true;
}

void memstat_thread_uncounted(void)
{
    /* As if inside a wrapper for the thread's life: nothing is outermost. */
    g_depth = 1;
}

#else /* the link did not wrap the allocator */

void memstat_thread_uncounted(void) {}

void memstat_read(memstat_counts *out)
{
    memset(out, 0, sizeof(*out));
}

uint64_t memstat_live_blocks(void)
{
    return 0;
}

bool memstat_live_reliable(void)
{
    return false; /* nothing is counted at all, so nothing can be trusted */
}

bool memstat_counting(void)
{
    return false;
}

#endif

#if defined(LOGAGENT_WRAP_MALLOC) && defined(LOGAGENT_ALLOC_FAULTS)
bool memstat_can_fail(void)
{
    return true;
}

void memstat_fail_nth(uint64_t n)
{
    g_fail_in = n;
}

void memstat_fail_size(size_t bytes)
{
    g_fail_size = bytes;
}

uint64_t memstat_failed(void)
{
    return g_failed;
}
#else
bool memstat_can_fail(void)
{
    return false;
}

void memstat_fail_nth(uint64_t n)
{
    (void)n;
}

void memstat_fail_size(size_t bytes)
{
    (void)bytes;
}

uint64_t memstat_failed(void)
{
    return 0;
}
#endif

bool memstat_heap_known(void)
{
    /* glibc's allocator has an arena or a mapping once anything was
     * allocated; a replacement allocator leaves both at zero. */
    memstat_heap h;
    memstat_heap_read(&h);
    return h.arena + h.mmapped != 0;
}

void memstat_heap_read(memstat_heap *out)
{
    memset(out, 0, sizeof(*out));
#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#  if __GLIBC_PREREQ(2, 33)
    /* Not mallinfo: its int fields truncate past 2 GB. */
    struct mallinfo2 mi = mallinfo2();
    out->in_use     = mi.uordblks;
    out->heap_free  = mi.fordblks;
    out->mmapped    = mi.hblkhd;
    out->releasable = mi.keepcost;
    out->arena      = mi.arena;
#  endif
#endif
}
