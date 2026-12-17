/* test_cpustat.c -- tests for the CPU usage readings of this process.
 *
 * CPU time is always available and never goes backwards. Instruction counts
 * are available only where the machine has performance counters and the
 * sandbox allows reading them. On a virtual machine or in a container that is
 * usually not the case. So the tests check that both outcomes are safe, not
 * that instruction counts are available.
 */
#include "cpustat.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <sched.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#endif

#include "suites.h"
#include "test.h"

/* C23 makes __has_include mandatory. The defined() test is for cppcheck, as
 * in cpustat.c. */
#if defined(__linux__) && defined(__has_include)
#if __has_include(<linux/perf_event.h>)
#include <linux/perf_event.h>
#define KERNEL_PERF_HEADER 1
#endif
#endif

/* Does enough arithmetic that the counters have something to count, but not
 * so much that the test becomes slow. */
static uint64_t burn(void)
{
    uint64_t x = 1;
    for (uint64_t i = 1; i < 4000000; i++)
        x = (x * 31 + i) ^ (x >> 7);
    return x;
}

static void test_cpu_ms_goes_forwards(void)
{
    uint64_t before = cpustat_cpu_ms();
    CHECK(burn() != 0);
    uint64_t after = cpustat_cpu_ms();

    /* The value never goes backwards. That is the main rule for a counter,
     * because Prometheus treats a decrease as a restart. */
    CHECK(after >= before);
    /* Check that the value moved, because a constant, or the wall clock read
     * while nothing waits, would also pass the check above. It may not move
     * at once. A virtual machine's kernel can count the time a processor was
     * taken away from it as interrupt time, and charge a process nothing for
     * tens of milliseconds of its work. A clock that has still not moved
     * after seconds of work never moves. */
    for (int more = 0; more < 2000 && after == before; more++) {
        CHECK(burn() != 0);
        uint64_t now = cpustat_cpu_ms();
        CHECK(now >= after);
        after = now;
    }
    CHECK(after > before);
    /* It is process time, not wall time. A few million multiplications cost
     * some CPU time, and nothing here waits. */
    CHECK(after > 0);
}

/* Checks the perf_event_attr bytes that the counter is opened with: a
 * hardware event, the 64-byte size of the first version, the instructions
 * event, and the flags inherit, exclude_kernel and exclude_hv. The flags word
 * is checked only on little-endian machines, which put the first bit-field
 * member in the lowest bit. Where the kernel's header is available, the bytes
 * are also compared with the layout that the header gives for the same
 * request. */
static void test_the_attribute_is_the_kernels(void)
{
    unsigned char attr[CPUSTAT_PERF_ATTR_SIZE];
    cpustat_instruction_attr(attr);
    uint32_t type = 0, size = 0;
    uint64_t config = 0, flags = 0;
    memcpy(&type, attr, sizeof(type));
    memcpy(&size, attr + 4, sizeof(size));
    memcpy(&config, attr + 8, sizeof(config));
    memcpy(&flags, attr + 40, sizeof(flags));
    CHECK_U64(type, 0);
    CHECK_U64(size, 64);
    CHECK_U64(config, 1);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    CHECK_U64(flags, (1u << 1) | (1u << 5) | (1u << 6));
#endif

#ifdef KERNEL_PERF_HEADER
    struct perf_event_attr k;
    memset(&k, 0, sizeof(k));
    k.type           = PERF_TYPE_HARDWARE;
    k.size           = PERF_ATTR_SIZE_VER0;
    k.config         = PERF_COUNT_HW_INSTRUCTIONS;
    k.exclude_kernel = 1;
    k.exclude_hv     = 1;
    k.inherit        = 1;
    CHECK_U64(CPUSTAT_PERF_ATTR_SIZE, PERF_ATTR_SIZE_VER0);
    CHECK(memcmp(attr, &k, CPUSTAT_PERF_ATTR_SIZE) == 0);
#endif
}

/* Checks that without cpustat_init nothing is open, so cpustat_instructions
 * returns false instead of reading a file descriptor it does not have. */
static void test_instructions_absent_until_asked(void)
{
    uint64_t v = 0xdeadbeef;
    CHECK(!cpustat_instructions(&v));
    /* It also leaves the caller's variable unchanged. */
    CHECK_U64(v, 0xdeadbeef);
}

/* Checks both outcomes of requesting the counter. Usually the kernel refuses
 * it, and that must be safe. The metric is then never defined. If the kernel
 * grants it, that must be safe too, and the count must never go backwards.
 * The outcome depends on the machine, so the test covers both. */
static void test_instructions_either_way(void)
{
    cpustat_init(true);

    uint64_t a = 0, b = 0;
    if (!cpustat_instructions(&a)) {
        /* No counter. Every later read also returns false, instead of a
         * stale or uninitialised value. */
        CHECK(!cpustat_instructions(&b));
        cpustat_free();
        CHECK(!cpustat_instructions(&b));
        return;
    }

    CHECK(burn() != 0);
    CHECK(cpustat_instructions(&b));
    CHECK(b >= a);
    /* Something was counted. Four million iterations are more than zero
     * instructions on any machine that has a counter. */
    CHECK(b > 0);

    /* After cpustat_free it returns false, instead of reading a descriptor
     * that was closed. */
    cpustat_free();
    CHECK(!cpustat_instructions(&b));
}

/* Checks that the counter is not opened when it is not requested, even if
 * the machine supports it. */
static void test_instructions_can_be_declined(void)
{
    cpustat_init(false);
    uint64_t v = 0;
    CHECK(!cpustat_instructions(&v));
    cpustat_free();
}

/* Checks that the kernel's counts of context switches and page faults are
 * read and never go backwards. Each sleep is a voluntary switch, except one
 * that ends before the process leaves the CPU, so a hundred sleeps add well
 * over fifty. Memory touched for the first time causes minor faults, which
 * are served from memory. */
static void test_switches_and_faults_are_read(void)
{
    cpustat_usage before, after;
    CHECK(cpustat_usage_read(&before));

    for (unsigned i = 0; i < 100; i++) {
        struct timespec ts = { 0, 200000 };
        nanosleep(&ts, nullptr);
    }
    static constexpr size_t BYTES = 8u * 1024u * 1024u;
    char                   *fresh = malloc(BYTES);
    CHECK(fresh != nullptr);
    uint64_t sum = 0;
    for (size_t i = 0; fresh && i < BYTES; i += 1024) {
        fresh[i] = 1;
        sum += (unsigned char)fresh[i];
    }
    CHECK(sum != 0);
    free(fresh);

    CHECK(cpustat_usage_read(&after));
    CHECK(after.voluntary >= before.voluntary + 50);
    CHECK(after.involuntary >= before.involuntary);
    /* Eight megabytes are two thousand pages of 4 KiB, or four huge pages of
     * 2 MiB. Either way that is more than one fault. */
    CHECK(after.minor_faults >= before.minor_faults + 2);
    CHECK(after.major_faults >= before.major_faults);
}

/* Checks involuntary switches with two processes on one CPU. The scheduler
 * takes each process off the CPU to run the other, which is an involuntary
 * switch. */
static void test_a_contended_cpu_is_involuntary_switches(void)
{
#ifdef __linux__
    cpu_set_t was, one;
    int       cpu = sched_getcpu();
    CPU_ZERO(&one);
    if (cpu < 0 || sched_getaffinity(0, sizeof(was), &was) != 0) {
        printf("  (skipped: the CPU this runs on is not to be had)\n");
        return;
    }
    CPU_SET(cpu, &one);
    if (sched_setaffinity(0, sizeof(one), &one) != 0) {
        printf("  (skipped: cannot stay on one CPU)\n");
        return;
    }
    fflush(stdout);
    pid_t rival = fork();
    if (rival == 0) {
        /* The child inherits the CPU affinity. It exits when its parent
         * dies or after ten seconds, whichever comes first. */
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        time_t until = time(nullptr) + 10;
        while (time(nullptr) < until)
            for (volatile uint32_t n = 0; n < 1000000; n++)
                ;
        _exit(0);
    }
    CHECK(rival > 0);

    cpustat_usage   before, after = { 0 };
    struct timespec began, now;
    CHECK(cpustat_usage_read(&before));
    clock_gettime(CLOCK_MONOTONIC, &began);
    for (;;) {
        for (volatile uint32_t n = 0; n < 200000; n++)
            ;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (!cpustat_usage_read(&after) || after.involuntary >= before.involuntary + 3 ||
            now.tv_sec - began.tv_sec >= 5)
            break;
    }
    if (rival > 0) {
        kill(rival, SIGKILL);
        waitpid(rival, nullptr, 0);
    }
    CHECK(sched_setaffinity(0, sizeof(was), &was) == 0);
    CHECK(after.involuntary >= before.involuntary + 3);
#else
    printf("  (skipped: staying on one CPU is asked of Linux)\n");
#endif
}

/* Checks parsing of cpu.stat as the kernel writes it for a container with a
 * CPU limit, for one without, and for the root cgroup, which has no periods
 * to count. */
static void test_throttling_is_read_from_cpu_stat(void)
{
    cpustat_throttle t;
    CHECK(cpustat_throttle_parse("usage_usec 81234567\n"
                                 "user_usec 60000000\n"
                                 "system_usec 21234567\n"
                                 "core_sched.force_idle_usec 0\n"
                                 "nr_periods 4200\n"
                                 "nr_throttled 37\n"
                                 "throttled_usec 1234567\n"
                                 "nr_bursts 0\n"
                                 "burst_usec 0\n",
                                 &t));
    CHECK_U64(t.periods, 4200);
    CHECK_U64(t.throttled_periods, 37);
    CHECK_U64(t.throttled_ms, 1234);

    CHECK(cpustat_throttle_parse("usage_usec 5\nnr_periods 0\nnr_throttled 0\n"
                                 "throttled_usec 0\n",
                                 &t));
    CHECK_U64(t.periods, 0);
    CHECK_U64(t.throttled_periods, 0);
    CHECK_U64(t.throttled_ms, 0);

    /* Without these lines the parser returns false and clears the old
     * values. */
    t = (cpustat_throttle){ 1, 2, 3 };
    CHECK(!cpustat_throttle_parse("usage_usec 5\nuser_usec 3\nsystem_usec 2\n", &t));
    CHECK_U64(t.periods, 0);
    CHECK_U64(t.throttled_periods, 0);
    CHECK_U64(t.throttled_ms, 0);
    CHECK(!cpustat_throttle_parse("", &t));

    /* A key must be a whole word at the start of a line. One key is never
     * read as a shortened form of another, a key in the middle of a line
     * does not count, and a key without a number after it is ignored. */
    CHECK(cpustat_throttle_parse("x nr_periods 9\nnr_throttled 5\n", &t));
    CHECK_U64(t.periods, 0);
    CHECK_U64(t.throttled_periods, 5);
    CHECK(!cpustat_throttle_parse("nr_periods \nnr_throttled x\n", &t));
    /* The last line need not end in a newline. */
    CHECK(cpustat_throttle_parse("nr_periods 7", &t));
    CHECK_U64(t.periods, 7);
}

void suite_cpustat(void)
{
    test_run("cpustat/cpu-ms-goes-forwards", test_cpu_ms_goes_forwards);
    test_run("cpustat/instructions-absent-until-asked", test_instructions_absent_until_asked);
    test_run("cpustat/the-attribute-is-the-kernels", test_the_attribute_is_the_kernels);
    test_run("cpustat/instructions-can-be-declined", test_instructions_can_be_declined);
    test_run("cpustat/instructions-either-way", test_instructions_either_way);
    test_run("cpustat/switches-and-faults-are-read", test_switches_and_faults_are_read);
    test_run("cpustat/a-contended-cpu-is-involuntary-switches",
             test_a_contended_cpu_is_involuntary_switches);
    test_run("cpustat/throttling-is-read-from-cpu-stat", test_throttling_is_read_from_cpu_stat);
}
