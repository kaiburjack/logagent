#ifndef LOGAGENT_PHASE_H
#define LOGAGENT_PHASE_H

#include <stdint.h>
#include <time.h>

typedef enum {
    PHASE_IDLE = 0,
    PHASE_IO,
    PHASE_TIMERS,
    PHASE_WORK,

    PHASE_WATCHER,
    PHASE_READ,
    PHASE_SINKS,
    PHASE_METADATA,
    PHASE_SCAN,

    PHASE_COUNT
} phase;

extern const char *const PHASE_NAMES[PHASE_COUNT];

extern uint64_t phase_ns[PHASE_COUNT];
extern phase    phase_current;
extern uint64_t phase_mark_ns;

static inline void phase_switch(phase p)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now = (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
    if (phase_mark_ns)
        phase_ns[phase_current] += now - phase_mark_ns;
    phase_mark_ns = now;
    phase_current = p;
}

#endif
