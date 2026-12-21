#include "memstat.h"

#include <dirent.h>

#include <stdlib.h>
#include <string.h>

#if defined(__GLIBC__)
#  include <malloc.h>
#endif

#if defined(LOGAGENT_WRAP_MALLOC)

static uint64_t g_mallocs;
static uint64_t g_callocs;
static uint64_t g_reallocs;
static uint64_t g_frees;

static _Thread_local unsigned g_depth;

#if defined(LOGAGENT_ALLOC_FAULTS)
static uint64_t g_fail_in;
static size_t   g_fail_size;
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

// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp,misc-use-internal-linkage)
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
    if (n && fails(n))
        return nullptr;
    bool  outer = g_depth++ == 0;
    void *q     = __real_realloc(p, n);
    g_depth--;
    if (!outer)
        return q;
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
    bool outer = g_depth++ == 0;
    if (outer && p)
        g_frees++;
    __real_free(p);
    g_depth--;
}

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
// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp,misc-use-internal-linkage)

void memstat_read(memstat_counts *out)
{
    out->mallocs  = g_mallocs;
    out->callocs  = g_callocs;
    out->reallocs = g_reallocs;
    out->frees    = g_frees;
}

uint64_t memstat_live_blocks(void)
{
    uint64_t made = g_mallocs + g_callocs;
    return made > g_frees ? made - g_frees : 0;
}

bool memstat_live_reliable(void)
{
    static int answer = -1;
    if (answer >= 0)
        return answer == 1;

    uint64_t made_before  = g_mallocs + g_callocs;
    uint64_t freed_before = g_frees;

    DIR *d = opendir("/");
    if (d)
        closedir(d);

    uint64_t made  = (g_mallocs + g_callocs) - made_before;
    uint64_t freed = g_frees - freed_before;

    answer = made == freed ? 1 : 0;
    return answer == 1;
}

bool memstat_counting(void)
{
    return true;
}

void memstat_thread_uncounted(void)
{
    g_depth = 1;
}

#else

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
    return false;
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

memstat_cgroup memstat_cgroup_parse(uint64_t current, const char *stat)
{
    static const char ACTIVE[] = "active_file ";
    static const char INACTIVE[] = "inactive_file ";
    uint64_t active = 0, inactive = 0;
    for (const char *p = stat; p && *p;) {
        if (strncmp(p, ACTIVE, sizeof(ACTIVE) - 1) == 0)
            active = strtoull(p + sizeof(ACTIVE) - 1, nullptr, 10);
        else if (strncmp(p, INACTIVE, sizeof(INACTIVE) - 1) == 0)
            inactive = strtoull(p + sizeof(INACTIVE) - 1, nullptr, 10);
        p = strchr(p, '\n');
        if (p)
            p++;
    }
    return (memstat_cgroup){
        .working_set = current > inactive ? current - inactive : 0,
        .active_file = active,
    };
}

bool memstat_heap_known(void)
{
    memstat_heap h;
    memstat_heap_read(&h);
    return h.arena + h.mmapped != 0;
}

void memstat_heap_read(memstat_heap *out)
{
    memset(out, 0, sizeof(*out));
#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#  if __GLIBC_PREREQ(2, 33)
    struct mallinfo2 mi = mallinfo2();
    out->in_use     = mi.uordblks;
    out->heap_free  = mi.fordblks;
    out->mmapped    = mi.hblkhd;
    out->releasable = mi.keepcost;
    out->arena      = mi.arena;
#  endif
#endif
}
