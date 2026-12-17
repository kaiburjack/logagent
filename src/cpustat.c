#include "cpustat.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include "log.h"

/* The defined(__has_include) test is for cppcheck. Its preprocessor reports
 * __has_include as an error, and the short-circuit hides the call from it. */
#if defined(__linux__) && defined(__has_include)
#if __has_include(<sys/syscall.h>)
#define LOGAGENT_HAVE_PERF 1
#endif
#endif

#ifndef LOGAGENT_HAVE_PERF
#define LOGAGENT_HAVE_PERF 0
#endif

#if LOGAGENT_HAVE_PERF
#include <sys/syscall.h>
#endif

/* First version of the perf_event_open(2) attribute, with the same layout as
 * in <linux/perf_event.h>. Fields that stay zero are unnamed. */
struct perf_attr_v0 {
    uint32_t type;
    uint32_t size;
    uint64_t config;
    uint64_t : 64; /* sample_period */
    uint64_t : 64; /* sample_type */
    uint64_t : 64; /* read_format */
    uint64_t : 1;  /* disabled */
    uint64_t inherit : 1;
    uint64_t : 3; /* pinned, exclusive, exclude_user */
    uint64_t exclude_kernel : 1;
    uint64_t exclude_hv : 1;
    uint64_t : 57;
    uint64_t : 64; /* wakeup_events, bp_type */
    uint64_t : 64; /* config1 */
};
static_assert(sizeof(struct perf_attr_v0) == CPUSTAT_PERF_ATTR_SIZE);

enum { PERF_TYPE_HARDWARE = 0, PERF_COUNT_HW_INSTRUCTIONS = 1 };

void cpustat_instruction_attr(unsigned char out[CPUSTAT_PERF_ATTR_SIZE])
{
    struct perf_attr_v0 attr;
    /* An initializer does not set unnamed fields, so clear them first. */
    memset(&attr, 0, sizeof(attr));
    attr.type   = PERF_TYPE_HARDWARE;
    attr.size   = sizeof(attr);
    attr.config = PERF_COUNT_HW_INSTRUCTIONS;
    /* Count user space only. Counting kernel work would add noise from
     * interrupts, and it needs a privilege this process should not have. */
    attr.exclude_kernel = 1;
    attr.exclude_hv     = 1;
    attr.inherit        = 1; /* also count threads and processes it creates */
    memcpy(out, &attr, sizeof(attr));
}

/* The counter's fd. It is -1 before cpustat_init, and stays -1 if the
 * counter could not be opened. */
static int g_perf_fd = -1;

uint64_t cpustat_cpu_ms(void)
{
    struct timespec ts;
    /* Use the process clock, not the thread clock, so that time spent in
     * every thread is counted. */
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

bool cpustat_usage_read(cpustat_usage *out)
{
    *out = (cpustat_usage){ 0 };
    struct rusage ru;
    /* Count the whole process, as in cpustat_cpu_ms(). */
    if (getrusage(RUSAGE_SELF, &ru) != 0)
        return false;
    out->voluntary    = ru.ru_nvcsw > 0 ? (uint64_t)ru.ru_nvcsw : 0;
    out->involuntary  = ru.ru_nivcsw > 0 ? (uint64_t)ru.ru_nivcsw : 0;
    out->minor_faults = ru.ru_minflt > 0 ? (uint64_t)ru.ru_minflt : 0;
    out->major_faults = ru.ru_majflt > 0 ? (uint64_t)ru.ru_majflt : 0;
    return true;
}

/* Finds the line of `text` that starts with `key` and stores the number
 * after the key in *out. Returns false if no line starts with `key`, or if no
 * digit follows it. Keys end in a space, so no key is a prefix of another. */
static bool stat_line(const char *text, const char *key, uint64_t *out)
{
    size_t klen = strlen(key);
    for (const char *p = text; *p;) {
        if (strncmp(p, key, klen) == 0) {
            const char *digits = p + klen;
            if (*digits < '0' || *digits > '9')
                return false;
            *out = strtoull(digits, nullptr, 10);
            return true;
        }
        const char *end = strchr(p, '\n');
        if (!end)
            break;
        p = end + 1;
    }
    return false;
}

bool cpustat_throttle_parse(const char *text, cpustat_throttle *out)
{
    *out = (cpustat_throttle){ 0 };
    uint64_t usec  = 0;
    bool     found = stat_line(text, "nr_periods ", &out->periods);
    found          = stat_line(text, "nr_throttled ", &out->throttled_periods) || found;
    if (stat_line(text, "throttled_usec ", &usec)) {
        out->throttled_ms = usec / 1000u;
        found             = true;
    }
    return found;
}

void cpustat_init(bool want_instructions)
{
    if (!want_instructions)
        return;

#if LOGAGENT_HAVE_PERF
    alignas(uint64_t) unsigned char attr[CPUSTAT_PERF_ATTR_SIZE];
    cpustat_instruction_attr(attr);

    /* pid 0 and cpu -1: count this process on any CPU. */
    g_perf_fd = (int)syscall(__NR_perf_event_open, attr, 0, -1, -1, 0UL);
    if (g_perf_fd < 0) {
        g_perf_fd = -1;
        /* Log the reason once, so that a missing metric can be explained.
         * ENOENT means there is no PMU (most VMs). EPERM comes from the
         * container's default seccomp profile. Neither is an error. */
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
