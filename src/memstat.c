/* memstat.c -- see memstat.h. */
#include "memstat.h"

#include <dirent.h>

#include <stdlib.h>
#include <string.h>

#if defined(__GLIBC__)
#  include <malloc.h>
#endif

/* The wrappers are only compiled when the link actually asks for them, which
 * the Makefile signals. Without it, __real_malloc and friends are undefined
 * symbols and the link fails -- so the flag and this file have to agree, and
 * this is where they do. */
#if defined(LOGAGENT_WRAP_MALLOC)

/* Plain counters rather than metrics.
 *
 * These are incremented on every allocation the agent makes, which at fifty
 * thousand lines a second is a few hundred thousand times a second. A relaxed
 * increment of a static is a store; going through the metric registry would be
 * a pointer chase per call, on the hottest path there is, to produce a number
 * that is only read once a second. They are published by the sampler instead.
 *
 * Not atomic, and correct anyway: logagent runs one event loop on one thread,
 * which is the assumption the rest of the tree is built on. The one other
 * thread there is -- the resolver's, resolver.c -- is not counted at all
 * (memstat_thread_uncounted): its blocks are made and freed by the C
 * library inside getaddrinfo and freeaddrinfo, and none of them outlives the
 * lookup or reaches the loop. */
static uint64_t g_mallocs;
static uint64_t g_callocs;
static uint64_t g_reallocs;
static uint64_t g_frees;

/* How deep we are inside our own wrappers.
 *
 * A libc is free to build one allocator call out of another, and on a static
 * link that inner call is a symbol reference like any other -- so --wrap
 * catches it too and the same block is counted twice. musl's calloc is
 * literally malloc plus a memset: one calloc(1, 2072) arrived here as a
 * malloc(2072) and a calloc(1, 2072) returning the same pointer, against a
 * single free. Every calloc, strdup and getaddrinfo the agent made added one
 * to a difference that never came back down -- which is what had
 * logagent_alloc_blocks_live at 141,000 while resident memory sat flat.
 *
 * So only the outermost entry counts. What an allocation is built out of is
 * the libc's business; the number wanted here is how many blocks the agent
 * asked for. Dynamically linked the inner call never reaches us and the depth
 * is always zero, so this changes nothing there.
 *
 * One per thread: a depth the resolver's thread left above zero while the
 * loop's own calls read it would leave the loop's allocations uncounted from
 * then on, and an increment of each thread's racing the other's could lose
 * one and do the same for good. */
static _Thread_local unsigned g_depth;

/* Allocation failures on demand, for the unit tests, which link a copy of
 * this file built with LOGAGENT_ALLOC_FAULTS: what the agent does when an
 * allocation fails is otherwise done nowhere but on a node out of memory. The
 * agent's own build has none of it -- fails() is false there and folds away.
 * Only the outermost call fails, as only it is counted. See memstat.h. */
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
 * These names are not ours to choose. `--wrap=malloc` makes the linker rewrite
 * every reference to malloc as __wrap_malloc and expose the original as
 * __real_malloc, so the double underscore is the interface, not a style
 * choice -- and they cannot be static either, because the linker resolves them
 * by symbol. Both checks are right everywhere else and stay on. */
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
    /* One the allocator refused made no block: counted, the live blocks
     * would be one too high for good, on the process that is out of memory
     * and has that number read. The same below. */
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
    /* Three functions wearing one name, and they have to be counted as the
     * three they are. realloc(nullptr, n) allocates. realloc(p, 0) frees on
     * glibc and returns nullptr, while musl -- which is what the shipping
     * image links -- frees p and returns a small live block instead, so the
     * count below is glibc's reading of it. Nothing in the tree asks:
     * buf_grow floors its size at 64 and buf_compact sends a want of zero to
     * buf_free precisely so that it cannot. Everything else resizes a block
     * that already exists, which creates nothing and destroys nothing -- so
     * counting it as an allocation makes the live-block count climb by one
     * per resize and report a leak the process does not have. */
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
    /* free(nullptr) is a no-op the standard guarantees, and counting it would
     * make the allocation/free difference look wrong wherever the code frees
     * unconditionally -- which is most places, deliberately. */
    bool outer = g_depth++ == 0;
    if (outer && p)
        g_frees++;
    __real_free(p);
    g_depth--;
}

/* strdup is wrapped as well as malloc because glibc's own strdup calls malloc
 * *inside* libc, where --wrap cannot reach: without this an agent whose
 * allocations are mostly strdup would report almost none of them. Counted as a
 * malloc, since that is what it is. */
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
    /* Resizes are absent on purpose: a realloc of an existing block creates
     * nothing. Saturating at zero because the counters are not atomic and a
     * torn pair would otherwise render as a very large number rather than as
     * the small error it is. */
    uint64_t made = g_mallocs + g_callocs;
    return made > g_frees ? made - g_frees : 0;
}

bool memstat_live_reliable(void)
{
    /* Asked once and remembered: it is a property of the link, which does not
     * change while the process runs. */
    static int answer = -1;
    if (answer >= 0)
        return answer == 1;

    uint64_t made_before  = g_mallocs + g_callocs;
    uint64_t freed_before = g_frees;

    /* opendir allocates and closedir releases, both inside libc: a pair whose
     * halves a static link may count one and not the other, which is where
     * phantom blocks come from. Any libc pair would do; this one is known to
     * have been uneven. */
    DIR *d = opendir("/");
    if (d)
        closedir(d);

    uint64_t made  = (g_mallocs + g_callocs) - made_before;
    uint64_t freed = g_frees - freed_before;

    /* Equal is the answer either way round: both halves counted, or neither.
     * Only a pair seen half-way through is a difference that drifts. */
    answer = made == freed ? 1 : 0;
    return answer == 1;
}

bool memstat_counting(void)
{
    return true;
}

void memstat_thread_uncounted(void)
{
    /* As if inside a wrapper already, for the life of the thread: only the
     * outermost call is counted, and none of this thread's is outermost. */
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
     * allocated. One standing in for it -- a sanitizer's, valgrind's, one
     * preloaded -- leaves glibc's with neither, and mallinfo2 with nothing
     * to say. */
    memstat_heap h;
    memstat_heap_read(&h);
    return h.arena + h.mmapped != 0;
}

void memstat_heap_read(memstat_heap *out)
{
    memset(out, 0, sizeof(*out));
#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#  if __GLIBC_PREREQ(2, 33)
    /* mallinfo2, not mallinfo: the older one returns int fields and silently
     * truncates past two gigabytes, which is a number this agent can reach on
     * a busy node and would then report as nonsense. */
    struct mallinfo2 mi = mallinfo2();
    out->in_use     = mi.uordblks;
    out->heap_free  = mi.fordblks;
    out->mmapped    = mi.hblkhd;
    out->releasable = mi.keepcost;
    out->arena      = mi.arena;
#  endif
#endif
}
