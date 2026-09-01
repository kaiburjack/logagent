#include "cpustat.h"

#include <errno.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "log.h"

/* C23 makes __has_include mandatory, so the outer defined() test is not there
 * for the compiler any more -- it is there for cppcheck, whose preprocessor
 * cannot evaluate __has_include and reports the whole directive as an error
 * the moment it has to try. The short-circuit keeps it out of that. */
#if defined(__linux__) && defined(__has_include)
#if __has_include(<linux/perf_event.h>) && __has_include(<sys/syscall.h>)
#define LOGAGENT_HAVE_PERF 1
#endif
#endif

#ifndef LOGAGENT_HAVE_PERF
#define LOGAGENT_HAVE_PERF 0
#endif

#if LOGAGENT_HAVE_PERF
#include <linux/perf_event.h>
#include <sys/syscall.h>
#endif

/* -1 until asked for, and -1 for ever after if it could not be had. */
static int g_perf_fd = -1;

uint64_t cpustat_cpu_ms(void)
{
    struct timespec ts;
    /* The process, not the thread and not the wall: this agent is one thread
     * today and the number should not quietly change meaning if it stops
     * being. */
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

void cpustat_init(bool want_instructions)
{
    if (!want_instructions)
        return;

#if LOGAGENT_HAVE_PERF
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_HARDWARE;
    attr.size = sizeof(attr);
    attr.config = PERF_COUNT_HW_INSTRUCTIONS;
    /* Ours only, and only what ran in user space. Counting the kernel's work
     * would make the number depend on how often the agent happened to be
     * interrupted, which is exactly the noise the counter is here to avoid --
     * and reading kernel events needs a privilege this process should not
     * have. */
    attr.exclude_kernel = 1;
    attr.exclude_hv     = 1;
    attr.inherit        = 1; /* and anything it ever spawns */

    /* pid 0, cpu -1: this process, wherever it is scheduled. */
    g_perf_fd = (int)syscall(__NR_perf_event_open, &attr, 0, -1, -1, 0UL);
    if (g_perf_fd < 0) {
        g_perf_fd = -1;
        /* Named, once, because a missing metric is otherwise a question with
         * no answer. ENOENT is a machine with no performance counters to read
         * -- most virtual ones -- and EPERM is a sandbox that will not let
         * this syscall through, which is the container default. Neither is
         * something to fix. */
        log_info("instructions: no counter (%s); "
                 "logagent_instructions_total will not be reported",
                 strerror(errno));
        return;
    }
    log_debug("instructions: counting");
#else
    log_info("instructions: this build has no perf_event support; "
             "logagent_instructions_total will not be reported");
#endif
}

bool cpustat_instructions(uint64_t *out)
{
    if (g_perf_fd < 0)
        return false;

    uint64_t v = 0;
    ssize_t  n = read(g_perf_fd, &v, sizeof(v));
    if (n != (ssize_t)sizeof(v))
        return false;
    *out = v;
    return true;
}

void cpustat_free(void)
{
    if (g_perf_fd >= 0)
        close(g_perf_fd);
    g_perf_fd = -1;
}
