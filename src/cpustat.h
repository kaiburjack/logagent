/* cpustat.h -- what this process has spent, as opposed to what it holds.
 *
 * CPU time is always available. Divided by the records that went through, it
 * is the cost of a log line. It is per process, unlike the container
 * runtime's figure, and sits on the same page as the record counters.
 *
 * Instructions retired do not move with clock speed (busy neighbours, thermal
 * caps, instance types), so the profiling drills compare them; this is
 * callgrind's measurement without its slowdown. They come from the CPU's
 * performance counter via perf_event_open, self-monitoring, user space only.
 * Most VMs expose no PMU (ENOENT), and the Docker and containerd seccomp
 * defaults block the syscall (EPERM). Then the metric is absent, never zero:
 * zero would read as an agent that ran no instructions.
 */
#ifndef LOGAGENT_CPUSTAT_H
#define LOGAGENT_CPUSTAT_H

#include <stdint.h>

/* Opens the instruction counter if wanted and possible; logs once why not. */
void cpustat_init(bool want_instructions);

/* CPU milliseconds, user plus system, since the process started. Integer
 * metrics, so seconds would be too coarse for a few percent of a core. */
uint64_t cpustat_cpu_ms(void);

/* Instructions retired since the counter was opened. False when there is no
 * counter, the common case and not an error. */
bool cpustat_instructions(uint64_t *out);

/* The perf_event_open(2) attribute for the counter, in its first version
 * (PERF_ATTR_SIZE_VER0), which every kernel with the call accepts. Built here
 * because the static build's sysroot lacks <linux/perf_event.h>; the unit
 * test checks these bytes against that header where it exists. */
#define CPUSTAT_PERF_ATTR_SIZE 64
void cpustat_instruction_attr(unsigned char out[CPUSTAT_PERF_ATTR_SIZE]);

/* Kernel counts for the process since it started.
 *
 * A voluntary context switch is a wait (events, a lock, a page); it costs
 * more than the instructions around it, so per record it is the other half
 * of a log line's cost. An involuntary one is the scheduler taking the CPU:
 * a node with none to spare, or a CPU limit (see cpustat_throttle).
 *
 * A minor fault maps a page already in memory (heap growth, a first read). A
 * major fault reads from disk; with nothing mapped but the binary, that is
 * our own code evicted under memory pressure. */
typedef struct {
    uint64_t voluntary;
    uint64_t involuntary;
    uint64_t minor_faults;
    uint64_t major_faults;
} cpustat_usage;

/* False where the kernel would not say; `out` is then all zero. */
bool cpustat_usage_read(cpustat_usage *out);

/* What a CPU limit did, from cgroup v2's cpu.stat: enforcement periods,
 * those in which the quota ran out and the container was stopped, and the
 * total time stopped. Throttling 40 ms of every 100 makes the agent 40%
 * late without any gap long enough for loop_stalled_ms(). */
typedef struct {
    uint64_t periods;
    uint64_t throttled_periods;
    uint64_t throttled_ms;
} cpustat_throttle;

/* Parses the three from cpu.stat's text. False, `out` all zero, when none is
 * there (the root cgroup lacks the lines; no limit leaves them at zero). */
bool cpustat_throttle_parse(const char *text, cpustat_throttle *out);

void cpustat_free(void);

#endif /* LOGAGENT_CPUSTAT_H */
