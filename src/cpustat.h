/* cpustat.h -- what this process has spent, as opposed to what it is holding.
 *
 * Two numbers, answering different questions, and the second one is not always
 * there.
 *
 * **CPU time** is the one every deployment has. Divided by the records that
 * went through, it is the cost of a log line -- which is the number that
 * decides whether a change was worth making, and the one thing the agent could
 * not previously say about itself. The container runtime reports CPU for the
 * whole container; this is the process, and it is on the same page as the
 * record counters it has to be divided by.
 *
 * **Instructions retired** is the one the profiling drills compare, and the
 * reason this file exists. Wall clock and even CPU seconds move when the
 * machine's clock speed does -- a busy neighbour, a thermal cap, a different
 * instance type -- so two measurements of the same work disagree for reasons
 * that have nothing to do with the work. Instructions do not. That is why
 * callgrind counts them, and counting them on a running agent is the same
 * measurement without the fifty-times slowdown.
 *
 * It comes from the CPU's own performance counter, through perf_event_open,
 * self-monitoring and user-space only. Two things commonly refuse it, and both
 * are ordinary rather than faults:
 *
 *   - a virtual machine whose hypervisor does not expose a PMU, which is most
 *     of them -- the counter simply does not exist and the syscall says ENOENT;
 *   - a container runtime's seccomp profile, which blocks the syscall outright
 *     and says EPERM. The Docker and containerd defaults both do.
 *
 * So the metric is absent far more often than it is present, and absent is
 * what it must be: a counter pinned at zero reads as an agent that executed no
 * instructions, which is a lie a dashboard would believe.
 */
#ifndef LOGAGENT_CPUSTAT_H
#define LOGAGENT_CPUSTAT_H

#include <stdint.h>

/* Opens the instruction counter, if it was asked for and can be had. Says once
 * why it could not, because "the metric is missing" is otherwise a question
 * with no answer in the log. */
void cpustat_init(bool want_instructions);

/* Milliseconds of CPU, user and system together, since the process started.
 * Milliseconds and not seconds because a metric here is an integer, and a
 * second is far too coarse for an agent that should be using a few percent of
 * one core. */
uint64_t cpustat_cpu_ms(void);

/* Instructions retired since the counter was opened. False when there is no
 * counter, which is the common case and not an error. */
bool cpustat_instructions(uint64_t *out);

/* The attribute perf_event_open(2) is given for the counter: the first
 * version of the structure (PERF_ATTR_SIZE_VER0), which every kernel that
 * has the call accepts. It is built here rather than from
 * <linux/perf_event.h>, which the static build's sysroot does not have; the
 * unit test decodes these bytes on every build and holds them against that
 * header wherever there is one. */
#define CPUSTAT_PERF_ATTR_SIZE 64
void cpustat_instruction_attr(unsigned char out[CPUSTAT_PERF_ATTR_SIZE]);

void cpustat_free(void);

#endif /* LOGAGENT_CPUSTAT_H */
