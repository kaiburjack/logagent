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

#if defined(__linux__) && defined(__has_include)
#if __has_include(<linux/perf_event.h>)
#include <linux/perf_event.h>
#define KERNEL_PERF_HEADER 1
#endif
#endif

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

    CHECK(after >= before);
    for (int more = 0; more < 2000 && after == before; more++) {
        CHECK(burn() != 0);
        uint64_t now = cpustat_cpu_ms();
        CHECK(now >= after);
        after = now;
    }
    CHECK(after > before);
    CHECK(after > 0);
}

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

static void test_instructions_absent_until_asked(void)
{
    uint64_t v = 0xdeadbeef;
    CHECK(!cpustat_instructions(&v));
    CHECK_U64(v, 0xdeadbeef);
}

static void test_instructions_either_way(void)
{
    cpustat_init(true);

    uint64_t a = 0, b = 0;
    if (!cpustat_instructions(&a)) {
        CHECK(!cpustat_instructions(&b));
        cpustat_free();
        CHECK(!cpustat_instructions(&b));
        return;
    }

    CHECK(burn() != 0);
    CHECK(cpustat_instructions(&b));
    CHECK(b >= a);
    CHECK(b > 0);

    cpustat_free();
    CHECK(!cpustat_instructions(&b));
}

static void test_instructions_can_be_declined(void)
{
    cpustat_init(false);
    uint64_t v = 0;
    CHECK(!cpustat_instructions(&v));
    cpustat_free();
}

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
    CHECK(after.minor_faults >= before.minor_faults + 2);
    CHECK(after.major_faults >= before.major_faults);
}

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

    t = (cpustat_throttle){ 1, 2, 3 };
    CHECK(!cpustat_throttle_parse("usage_usec 5\nuser_usec 3\nsystem_usec 2\n", &t));
    CHECK_U64(t.periods, 0);
    CHECK_U64(t.throttled_periods, 0);
    CHECK_U64(t.throttled_ms, 0);
    CHECK(!cpustat_throttle_parse("", &t));

    CHECK(cpustat_throttle_parse("x nr_periods 9\nnr_throttled 5\n", &t));
    CHECK_U64(t.periods, 0);
    CHECK_U64(t.throttled_periods, 5);
    CHECK(!cpustat_throttle_parse("nr_periods \nnr_throttled x\n", &t));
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
