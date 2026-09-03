/* What this process has spent.
 *
 * CPU time is always there and always goes forwards. Instructions are there
 * only where the machine has performance counters and the sandbox allows them
 * to be read, which on a virtual machine or inside a container is usually not
 * -- so what is tested is that both answers are safe, not that the second one
 * arrives.
 */
#include "cpustat.h"
#include "suites.h"
#include "test.h"

/* Enough arithmetic to be sure the counters had something to count, without
 * being slow enough to notice. */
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

    /* Never backwards. That is the whole contract of a counter: Prometheus
     * reads a decrease as a restart. */
    CHECK(after >= before);
    /* And it moved: a constant, or the wall clock read while nothing waits,
     * would satisfy "not backwards" just as well. */
    CHECK(after > before);
    /* And it is process time, not wall time: a few million multiplications
     * cost something, and nothing here waits. */
    CHECK(after > 0);
}

/* Without cpustat_init nothing has been opened, so this must say no rather
 * than read a file descriptor it does not have. */
static void test_instructions_absent_until_asked(void)
{
    uint64_t v = 0xdeadbeef;
    CHECK(!cpustat_instructions(&v));
    /* And it left the caller's variable alone. */
    CHECK_U64(v, 0xdeadbeef);
}

/* Asked for and refused is the ordinary case, and it has to be safe: the
 * metric is simply never defined. Asked for and granted has to be safe too,
 * and monotonic. Which of the two happens here depends on the machine, so the
 * case covers both rather than assuming one. */
static void test_instructions_either_way(void)
{
    cpustat_init(true);

    uint64_t a = 0, b = 0;
    if (!cpustat_instructions(&a)) {
        /* No counter. Every later read says the same, rather than returning
         * a stale or uninitialised value. */
        CHECK(!cpustat_instructions(&b));
        cpustat_free();
        CHECK(!cpustat_instructions(&b));
        return;
    }

    CHECK(burn() != 0);
    CHECK(cpustat_instructions(&b));
    CHECK(b >= a);
    /* Something was counted: four million iterations is not zero instructions
     * on any machine that has a counter at all. */
    CHECK(b > 0);

    /* And once closed it says no, rather than reading a descriptor that has
     * been handed back to the kernel. */
    cpustat_free();
    CHECK(!cpustat_instructions(&b));
}

/* Not asked for means not opened, whatever the machine could have done. */
static void test_instructions_can_be_declined(void)
{
    cpustat_init(false);
    uint64_t v = 0;
    CHECK(!cpustat_instructions(&v));
    cpustat_free();
}

void suite_cpustat(void)
{
    test_run("cpustat/cpu-ms-goes-forwards", test_cpu_ms_goes_forwards);
    test_run("cpustat/instructions-absent-until-asked", test_instructions_absent_until_asked);
    test_run("cpustat/instructions-can-be-declined", test_instructions_can_be_declined);
    test_run("cpustat/instructions-either-way", test_instructions_either_way);
}
