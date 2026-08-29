/* phase.h -- where the loop's time went, as numbers.
 *
 * A sampling profiler answers "which function" and needs a PMU, a privileged
 * pod, or an eBPF agent -- none of which a container with the default seccomp
 * profile has. This answers the coarser question, "which part of the loop",
 * and it needs nothing: it works on every node, it aggregates across a fleet,
 * and it is comparable between two releases, which a one-off flame graph is
 * not.
 *
 * The loop is one thread running one thing at a time, so the phases are
 * sequential by construction and there is nothing to nest. That is what makes
 * this cheap: the time since the last switch belongs to whatever was running,
 * so *entering* the next phase is the same act as leaving the previous one and
 * costs one clock read rather than two.
 *
 * WHAT IT COSTS, measured rather than assumed. clock_gettime(CLOCK_MONOTONIC)
 * is 14.4ns here -- it is a vDSO call, not a syscall -- and every boundary
 * below is crossed once per turn of the loop or once per 64KB read, never once
 * per line. A turn reads a whole byte budget and a read holds hundreds of
 * lines, so the clock reads amortise into nothing: allocdrill over 1.6 million
 * lines is 0.44 CPU seconds with this compiled in and 0.44 without, four runs
 * each way. That is below the drill's own resolution, which is why there is no
 * switch to turn this off -- a knob for a cost nobody can measure is a knob
 * that only ever gets set wrong.
 *
 * WHY IT STOPS HERE. The obvious next split is inside the watcher: what the
 * CRI envelope costs against what lifting fields and routing cost. That
 * boundary is crossed once per *line*, and the same drill says what that
 * costs: 0.48 CPU seconds against 0.44, four runs each way -- about eight per
 * cent, for one number on a dashboard. Two clock reads are 29ns and a line is
 * around 270ns, so this is arithmetic rather than bad luck, and a cheaper
 * clock would only move it: reading the counter register directly is a few
 * nanoseconds, still one per cent, and costs two architectures of inline
 * assembly.
 *
 * That granularity is callgrind's, and callgrind already has it: deterministic,
 * per function rather than per phase, and free because it is not running in
 * production. scripts/allocdrill.sh documents the recipe.
 *
 * WHAT IT MEASURES is elapsed time inside each phase, not CPU time. On this
 * agent the two are the same to within preemption, because the loop is
 * deliberately non-blocking everywhere except epoll_wait -- which is its own
 * phase -- and getaddrinfo, which has had its own counter since it was found
 * to be the one call that could stop everything. Compare the total against
 * logagent_cpu_ms_total to see how much of the wall clock was work.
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

    /* What the agent's work function is doing. The control plane has a work
     * function of its own that does not narrow, and stays in PHASE_WORK. */
    PHASE_WATCHER,  /* everything done with the bytes once they are in hand */
    PHASE_READ,     /* the read() itself, and buffering what it returned */
    PHASE_SINKS,    /* encoding a batch, and driving the client that sends it */
    PHASE_METADATA, /* the apiserver watch, or the control-plane client */
    PHASE_SCAN,     /* re-walking the log tree for files held back */

    PHASE_COUNT
} phase;

/* The label values, in enum order. */
extern const char *const PHASE_NAMES[PHASE_COUNT];

/* Nanoseconds attributed to each phase since the process started. Public
 * because the switch below is on the loop's hottest path and a function call
 * per transition is a cost this exists to measure, not to add. */
extern uint64_t phase_ns[PHASE_COUNT];
extern phase    phase_current;
extern uint64_t phase_mark_ns;

static inline void phase_switch(phase p)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now = (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
    /* Monotonic, so this cannot go backwards -- but the first switch happens
     * before any mark exists, and that one has nothing to attribute. */
    if (phase_mark_ns)
        phase_ns[phase_current] += now - phase_mark_ns;
    phase_mark_ns = now;
    phase_current = p;
}

#endif /* LOGAGENT_PHASE_H */
