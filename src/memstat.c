/* memstat.c -- see memstat.h. */
#include "memstat.h"

#include <dirent.h>

#include <stdlib.h>
#include <string.h>

#if defined(__GLIBC__)
#  include <malloc.h>
#endif

/* Built only when the Makefile links with --wrap. Otherwise __real_malloc
 * and the other __real_ functions are undefined and the link fails. */
#if defined(LOGAGENT_WRAP_MALLOC)

/* Plain counters, not metrics, because they are incremented a few hundred
 * thousand times a second. The sampler publishes them once a second.
 *
 * They are not atomic, because only the loop's thread is counted. The
 * resolver thread (resolver.c) calls memstat_thread_uncounted(). Its blocks
 * are allocated in getaddrinfo and freed in freeaddrinfo. */
static uint64_t g_mallocs;
static uint64_t g_callocs;
static uint64_t g_reallocs;
static uint64_t g_frees;

/* Nesting depth of the wrappers. Only the outermost call is counted. In a
 * static link, calls between libc's own allocator functions also go through
 * --wrap (musl's calloc is malloc plus memset), and would count one block
 * twice.
 *
 * The depth is per thread, so that the resolver thread's depth never hides
 * the loop's calls. */
static _Thread_local unsigned g_depth;

/* Forced failures for the unit tests (see memstat.h). Only the outermost
 * call can fail, because only that call is counted. In the agent's build,
 * fails() compiles to nothing. */
#if defined(LOGAGENT_ALLOC_FAULTS)
static uint64_t g_fail_in;   /* allocations left before one fails, or 0 */
static size_t   g_fail_size; /* size of the next allocation to fail, or 0 */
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
 * --wrap requires these names, with external linkage. */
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
    /* A failed call allocated no block, so it is not counted. The same
     * applies below. */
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
    /* realloc does one of three things. realloc(nullptr, n) allocates a
     * block. realloc(p, 0) frees the block on glibc. musl returns a small live
     * block instead, but the agent never calls realloc(p, 0), because buf_grow
     * allocates at least 64 bytes and buf_compact calls buf_free. Any other
     * call resizes a block and creates none. It counts as one resize, even if
     * libc builds it from malloc and free. */
    if (n && fails(n))
        return nullptr;
    bool  outer = g_depth++ == 0;
    void *q     = __real_realloc(p, n);
    g_depth--;
    if (!outer)
        return q; /* only the outermost call is counted */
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
    /* free(nullptr) does nothing and is not counted. */
    bool outer = g_depth++ == 0;
    if (outer && p)
        g_frees++;
    __real_free(p);
    g_depth--;
}

/* glibc's strdup calls malloc inside libc, where --wrap does not reach. So
 * strdup and strndup are wrapped too, and each call counts as a malloc. */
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
    /* Resizes create no blocks. The result stops at zero, because the
     * counters are not atomic, and an inconsistent pair of reads must not show
     * as a huge number. */
    uint64_t made = g_mallocs + g_callocs;
    return made > g_frees ? made - g_frees : 0;
}

bool memstat_live_reliable(void)
{
    /* The result depends only on the link, so it is computed once. */
    static int answer = -1;
    if (answer >= 0)
        return answer == 1;

    uint64_t made_before  = g_mallocs + g_callocs;
    uint64_t freed_before = g_frees;

    /* opendir allocates and closedir frees, both inside libc. A static link
     * may count only one of the two calls. */
    DIR *d = opendir("/");
    if (d)
        closedir(d);

    uint64_t made  = (g_mallocs + g_callocs) - made_before;
    uint64_t freed = g_frees - freed_before;

    /* Equal counts mean both calls were counted, or neither. Both cases are
     * reliable. */
    answer = made == freed ? 1 : 0;
    return answer == 1;
}

bool memstat_counting(void)
{
    return true;
}

void memstat_thread_uncounted(void)
{
    /* Act as if the thread is always inside a wrapper, so that no call is
     * outermost and none is counted. */
    g_depth = 1;
}

#else /* the allocator is not wrapped */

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
    return false; /* nothing is counted, so the difference means nothing */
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
     * allocated. A replacement allocator leaves both at zero. */
    memstat_heap h;
    memstat_heap_read(&h);
    return h.arena + h.mmapped != 0;
}

void memstat_heap_read(memstat_heap *out)
{
    memset(out, 0, sizeof(*out));
#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#  if __GLIBC_PREREQ(2, 33)
    /* Use mallinfo2, not mallinfo, because mallinfo's int fields overflow
     * past 2 GB. */
    struct mallinfo2 mi = mallinfo2();
    out->in_use     = mi.uordblks;
    out->heap_free  = mi.fordblks;
    out->mmapped    = mi.hblkhd;
    out->releasable = mi.keepcost;
    out->arena      = mi.arena;
#  endif
#endif
}
