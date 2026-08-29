#include "phase.h"

const char *const PHASE_NAMES[PHASE_COUNT] = {
    [PHASE_IDLE] = "idle",         [PHASE_IO] = "io",
    [PHASE_TIMERS] = "timers",     [PHASE_WORK] = "work",
    [PHASE_WATCHER] = "watcher",   [PHASE_READ] = "read",
    [PHASE_SINKS] = "sinks",
    [PHASE_METADATA] = "metadata", [PHASE_SCAN] = "scan",
};

uint64_t phase_ns[PHASE_COUNT];
phase    phase_current;
uint64_t phase_mark_ns;
