/* phase.h -- measures how much time the event loop spends in each phase.
 *
 * It needs no profiler, PMU or privileges, so it works on every node and its
 * numbers can be compared across releases. The loop runs one phase at a time,
 * so entering a phase ends the previous one. Each switch reads the clock once.
 *
 * Cost: clock_gettime is a vDSO call (about 14 ns). The loop calls it once per
 * loop turn or per 64 KB read, never per line. allocdrill shows no measurable
 * cost, so there is no option to turn it off. Timing each line would cost
 * about 8% (two reads of 29 ns against about 270 ns per line). Use callgrind
 * for that level of detail (see scripts/allocdrill.sh).
 *
 * It measures elapsed time, not CPU time. The two differ only by preemption,
 * because the loop blocks only in epoll_wait (PHASE_IDLE) and in getaddrinfo
 * (counted separately). Compare the total with logagent_cpu_ms_total.
 */
#ifndef LOGAGENT_PHASE_H
#define LOGAGENT_PHASE_H

#include <stdint.h>
#include <time.h>

typedef enum {
    /* Phases of the event loop itself. */
    PHASE_IDLE = 0, /* epoll_wait: waiting, so no CPU is used */
    PHASE_IO,       /* fd callbacks after a wakeup: sockets and their TLS */
    PHASE_TIMERS,   /* timer callbacks */
    PHASE_WORK,     /* the work function, before it switches to a phase below */

    /* Phases inside the agent's work function. The control plane's work
     * function stays in PHASE_WORK. */
    PHASE_WATCHER,  /* processing the bytes after they are read */
    PHASE_READ,     /* the read() call, and buffering its result */
    PHASE_SINKS,    /* encoding a batch, and running the client that sends it */
    PHASE_METADATA, /* the apiserver watch, or the control-plane client */
    PHASE_SCAN,     /* scanning the log tree again for deferred files */

    PHASE_COUNT
} phase;

/* Label values for the phases, in enum order. */
extern const char *const PHASE_NAMES[PHASE_COUNT];

/* Nanoseconds spent in each phase since the process started. These are
 * global so that phase_switch() can be inline on the loop's hottest path. */
extern uint64_t phase_ns[PHASE_COUNT];
extern phase    phase_current;
extern uint64_t phase_mark_ns;

static inline void phase_switch(phase p)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now = (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
    /* The first switch has no earlier mark, so it adds time to no phase. */
    if (phase_mark_ns)
        phase_ns[phase_current] += now - phase_mark_ns;
    phase_mark_ns = now;
    phase_current = p;
}

#endif /* LOGAGENT_PHASE_H */
