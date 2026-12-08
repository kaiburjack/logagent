/* test.h -- a deliberately tiny assert harness.
 *
 * No framework, no registration macros, no forked test processes: a suite is a
 * function that calls test_run() for each case, and a case is a function full
 * of CHECK()s. Failures are reported and counted, never fatal, so one broken
 * parser does not hide the state of everything after it.
 */
#ifndef LOGAGENT_TEST_H
#define LOGAGENT_TEST_H

#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "util.h"

extern unsigned test_checks;
extern unsigned test_failures;

void test_run(const char *name, void (*fn)(void));

/* Runs only the cases whose name contains `substring`. nullptr runs everything. */
void test_filter(const char *substring);

/* Runs up to `jobs` cases at once, each in a child process, with output kept
 * in submission order. One -- the default -- runs them in process, which is
 * what a debugger wants. */
void test_set_jobs(unsigned jobs);

/* Runs `argv` -- this program again, asked for one part of the work -- as a
 * case of its own, in a process of its own once a job is free, its output
 * printed in submission order with every other case's. The program reports
 * with a "#counts <checks> <failures>" line, as a case run in a child does,
 * and exits 1 if any failed, 0 if none did; any other ending is a failure of
 * its own -- a crash, or what a sanitizer or valgrind found at its exit. */
void test_run_program(const char *name, char *const argv[]);

/* The processors there are to run on: what the affinity mask allows, and no
 * more than the CPU quota of this process's cgroup or of any cgroup above it
 * -- a container's CPU limit, which neither the mask nor sysconf() knows
 * about. scripts/cpus.sh answers the same for make and the scripts. */
unsigned test_cpus(void);

/* Called in each child before its case runs, with the case's index. The
 * integration suite uses it to give every case a port range of its own. */
void test_set_child_init(void (*fn)(unsigned index));
int  test_report(void);
[[gnu::format(printf, 3, 4)]] void test_failf(const char *file, int line, const char *fmt, ...);

/* Fixture building, where a failed append is not the thing under test.
 *
 * The buf mutators are [[nodiscard]], so that no error path in the agent can
 * quietly skip one -- which leaves a test that builds its input with them
 * owing an answer too. This is that answer: say so once, with the line that
 * did it, and let the case go on to fail on the input it did not get. Not
 * CHECK, because these appear in loops that run hundreds of times and a check
 * counted per byte appended tells nobody anything.
 */
#define MUST_OK(expr)                                                   \
    do {                                                                \
        if ((expr) != 0)                                                \
            test_failf(__FILE__, __LINE__, "%s failed", #expr);         \
    } while (0)

#define CHECK(cond)                                             \
    do {                                                        \
        test_checks++;                                          \
        if (!(cond))                                            \
            test_failf(__FILE__, __LINE__, "CHECK(%s)", #cond); \
    } while (0)

#define CHECK_U64(actual, expected)                                                    \
    do {                                                                               \
        test_checks++;                                                                 \
        uint64_t la_a_ = (uint64_t)(actual), la_e_ = (uint64_t)(expected);             \
        if (la_a_ != la_e_)                                                            \
            test_failf(__FILE__, __LINE__, "%s: got %" PRIu64 ", want %" PRIu64,       \
                       #actual, la_a_, la_e_);                                         \
    } while (0)

#define CHECK_STR(actual, expected)                                                    \
    do {                                                                               \
        test_checks++;                                                                 \
        const char *la_a_ = (actual), *la_e_ = (expected);                             \
        if (!la_a_ || strcmp(la_a_, la_e_) != 0)                                       \
            test_failf(__FILE__, __LINE__, "%s: got \"%s\", want \"%s\"", #actual,     \
                       la_a_ ? la_a_ : "(null)", la_e_);                               \
    } while (0)

/* Compares a possibly non-NUL-terminated region against a C string. */
#define CHECK_MEM(ptr, len, expected)                                                  \
    do {                                                                               \
        test_checks++;                                                                 \
        size_t      la_l_ = (size_t)(len);                                             \
        const char *la_e_ = (expected);                                                \
        size_t      la_el_ = strlen(la_e_);                                            \
        if (la_l_ != la_el_ || memcmp((ptr), la_e_, la_l_) != 0)                       \
            test_failf(__FILE__, __LINE__, "%s: got \"%.*s\" (%zu), want \"%s\"",      \
                       #ptr, (int)la_l_, (const char *)(ptr), la_l_, la_e_);           \
    } while (0)

/* The reference snappy decoder, which the compressor's fuzz target shares. */
#include "snappy_ref.h"

/* The same for src/deflate.c: a gzip member taken apart according to RFC 1952
 * and RFC 1951, not according to the encoder that wrote it. Handles the fixed
 * and stored block types, which are the two that encoder emits, and refuses a
 * dynamic one rather than pretending to read it.
 *
 * The CRC and the length in the trailer are both checked, so a stream that
 * inflates to the wrong bytes fails here rather than somewhere quieter. */
bool gzip_ref_uncompress(const char *in, size_t n, buf *out);

#endif /* LOGAGENT_TEST_H */
