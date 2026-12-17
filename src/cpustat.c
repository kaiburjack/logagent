#include "cpustat.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include "log.h"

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

struct perf_attr_v0 {
    uint32_t type;
    uint32_t size;
    uint64_t config;
    uint64_t : 64;
    uint64_t : 64;
    uint64_t : 64;
    uint64_t : 1;
    uint64_t inherit : 1;
    uint64_t : 3;
    uint64_t exclude_kernel : 1;
    uint64_t exclude_hv : 1;
    uint64_t : 57;
    uint64_t : 64;
    uint64_t : 64;
};
static_assert(sizeof(struct perf_attr_v0) == CPUSTAT_PERF_ATTR_SIZE);

enum { PERF_TYPE_HARDWARE = 0, PERF_COUNT_HW_INSTRUCTIONS = 1 };

void cpustat_instruction_attr(unsigned char out[CPUSTAT_PERF_ATTR_SIZE])
{
    struct perf_attr_v0 attr;
    memset(&attr, 0, sizeof(attr));
    attr.type   = PERF_TYPE_HARDWARE;
    attr.size   = sizeof(attr);
    attr.config = PERF_COUNT_HW_INSTRUCTIONS;
    attr.exclude_kernel = 1;
    attr.exclude_hv     = 1;
    attr.inherit        = 1;
    memcpy(out, &attr, sizeof(attr));
}

static int g_perf_fd = -1;

uint64_t cpustat_cpu_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

bool cpustat_usage_read(cpustat_usage *out)
{
    *out = (cpustat_usage){ 0 };
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0)
        return false;
    out->voluntary    = ru.ru_nvcsw > 0 ? (uint64_t)ru.ru_nvcsw : 0;
    out->involuntary  = ru.ru_nivcsw > 0 ? (uint64_t)ru.ru_nivcsw : 0;
    out->minor_faults = ru.ru_minflt > 0 ? (uint64_t)ru.ru_minflt : 0;
    out->major_faults = ru.ru_majflt > 0 ? (uint64_t)ru.ru_majflt : 0;
    return true;
}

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

    g_perf_fd = (int)syscall(__NR_perf_event_open, attr, 0, -1, -1, 0UL);
    if (g_perf_fd < 0) {
        g_perf_fd = -1;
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
