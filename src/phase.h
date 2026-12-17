/* phase.h -- where the event loop's time goes, per phase.
 *
 * Needs no profiler, PMU or privileges, so it works on every node and is
 * comparable across releases. The loop runs one phase at a time, so entering
 * a phase ends the previous one: one clock read per switch.
 *
 * Cost: clock_gettime is a vDSO call (about 14 ns), made once per loop turn
 * or per 64 KB read, never per line. allocdrill shows no measurable cost, so
 * there is no switch to turn it off. Timing per line would cost about 8% (two
 * reads of 29 ns against about 270 ns a line); use callgrind for that level
 * of detail (see scripts/allocdrill.sh).
 *
 * It measures elapsed time, not CPU time. The two match up to preemption,
 * since the loop blocks only in epoll_wait (PHASE_IDLE) and getaddrinfo
 * (counted separately). Compare the total with logagent_cpu_ms_total.
 */
#ifndef LOGAGENT_PHASE_H
#define LOGAGENT_PHASE_H

#include <stdint.h>
#include <time.h>

typedef enum {
    /* The event loop's own parts. */
    PHASE_IDLE = 0, /* epoll_wait: waiting, and therefore not CPU */
    PHASE_IO,       /* the fd callbacks it wakes -- sockets, and the TLS in them */
    PHASE_TIMERS,   /* timer callbacks */
    PHASE_WORK,     /* the work function, before it says what it is doing */

    /* What the agent's work function is doing. The control plane's work
     * function stays in PHASE_WORK. */
    PHASE_WATCHER,  /* everything done with the bytes once they are in hand */
    PHASE_READ,     /* the read() itself, and buffering what it returned */
    PHASE_SINKS,    /* encoding a batch, and driving the client that sends it */
    PHASE_METADATA, /* the apiserver watch, or the control-plane client */
    PHASE_SCAN,     /* re-walking the log tree for files held back */

    PHASE_COUNT
} phase;

/* The label values, in enum order. */
extern const char *const PHASE_NAMES[PHASE_COUNT];

/* Nanoseconds spent in each phase since start. Global so that phase_switch()
 * can be inline on the loop's hottest path. */
extern uint64_t phase_ns[PHASE_COUNT];
extern phase    phase_current;
extern uint64_t phase_mark_ns;

static inline void phase_switch(phase p)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now = (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
    /* The first switch has no earlier mark and attributes nothing. */
    if (phase_mark_ns)
        phase_ns[phase_current] += now - phase_mark_ns;
    phase_mark_ns = now;
    phase_current = p;
}

#endif /* LOGAGENT_PHASE_H */
