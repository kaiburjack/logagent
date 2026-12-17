/* cpustat.h -- CPU usage of this process: CPU time, instructions, context
 * switches, page faults and CPU throttling. memstat.h covers memory.
 *
 * CPU time is always available. CPU time divided by the number of records
 * gives the cost of one log line. It covers this process only, unlike the
 * container runtime's figure, and it is on the same metrics page as the
 * record counters.
 *
 * The number of instructions retired does not change with clock speed (busy
 * neighbours, thermal limits, instance types), so the profiling drills
 * compare it. It is the same measurement as callgrind's, without the
 * slowdown. It comes from the CPU's performance counter through
 * perf_event_open. The process counts itself, in user space only. Most VMs
 * have no PMU (ENOENT), and the default seccomp profiles of Docker and
 * containerd block the syscall (EPERM). In those cases the metric is absent,
 * not zero, because zero would mean the agent ran no instructions.
 */
#ifndef LOGAGENT_CPUSTAT_H
#define LOGAGENT_CPUSTAT_H

#include <stdint.h>

/* Opens the instruction counter if want_instructions is set and the system
 * allows it. If the counter cannot be opened, logs the reason once. */
void cpustat_init(bool want_instructions);

/* Returns the CPU time in milliseconds, user plus system, since the process
 * started. Metrics are integers, so seconds would be too coarse to show a few
 * percent of a core. */
uint64_t cpustat_cpu_ms(void);

/* Stores the number of instructions retired since the counter was opened in
 * *out. Returns false if there is no counter. That is the common case and not
 * an error. */
bool cpustat_instructions(uint64_t *out);

/* Writes the perf_event_open(2) attribute for the counter to `out`. It uses
 * the first version of the struct (PERF_ATTR_SIZE_VER0), which every kernel
 * with this syscall accepts. The struct is built here because the static
 * build's sysroot has no <linux/perf_event.h>. The unit test compares these
 * bytes with that header where the header exists. */
#define CPUSTAT_PERF_ATTR_SIZE 64
void cpustat_instruction_attr(unsigned char out[CPUSTAT_PERF_ATTR_SIZE]);

/* Kernel counters for the process since it started.
 *
 * A voluntary context switch happens when the process waits (for events, a
 * lock or a page). A switch costs more than the instructions around it, so
 * switches per record are the other half of a log line's cost. An
 * involuntary switch happens when the scheduler takes the CPU away. The cause
 * is a node with no spare CPU, or a CPU limit (see cpustat_throttle).
 *
 * A minor fault maps a page that is already in memory (heap growth, a first
 * read). A major fault reads from disk. The only file the agent maps is its
 * binary, so a major fault means the agent's own code was evicted under
 * memory pressure. */
typedef struct {
    uint64_t voluntary;
    uint64_t involuntary;
    uint64_t minor_faults;
    uint64_t major_faults;
} cpustat_usage;

/* Reads the counters into `out`. Returns false if the kernel does not
 * provide them. `out` is then all zero. */
bool cpustat_usage_read(cpustat_usage *out);

/* Effects of a CPU limit, from cgroup v2's cpu.stat: the number of
 * enforcement periods, the number of periods in which the quota ran out and
 * the container was stopped, and the total time stopped. Throttling 40 ms of
 * every 100 ms slows the agent by 40%, but no single gap is long enough for
 * loop_stalled_ms() to count it. */
typedef struct {
    uint64_t periods;
    uint64_t throttled_periods;
    uint64_t throttled_ms;
} cpustat_throttle;

/* Parses the three values from the text of cpu.stat. Returns false, with
 * `out` all zero, if none of them is present. The root cgroup has none of
 * these lines. Without a CPU limit, the lines are present but zero. */
bool cpustat_throttle_parse(const char *text, cpustat_throttle *out);

void cpustat_free(void);

#endif /* LOGAGENT_CPUSTAT_H */
