/* test.h -- a small assert harness.
 *
 * There is no framework and there are no registration macros. A suite is a
 * function that calls test_run() for each case, and a case is a function with
 * CHECK()s. Failures are reported and counted, but never stop the run, so one
 * broken parser does not hide the results of the tests after it.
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

/* Runs up to `jobs` cases at once, each in a child process, and keeps the
 * output in submission order. 1, the default, runs them in this process,
 * which suits a debugger. */
void test_set_jobs(unsigned jobs);

/* Runs `argv` as a separate case in its own process, once a job slot is
 * free. `argv` is this program again, with arguments that select one part of
 * the work. Its output is printed in submission order with the other cases.
 * The program reports with a "#counts <checks> <failures>" line, as a case in
 * a child process does, and exits 1 if any check failed, 0 if none did. Any
 * other exit counts as a failure of its own, such as a crash or a finding of
 * a sanitizer or valgrind at exit. */
void test_run_program(const char *name, char *const argv[]);

/* Returns the number of CPUs available. That is the count the affinity mask
 * allows, but no more than the CPU quota of this process's cgroup or of any
 * cgroup above it. The quota is a container's CPU limit, which neither the
 * mask nor sysconf() reports. scripts/cpus.sh computes the same number for
 * make and the scripts. */
unsigned test_cpus(void);

/* Sets a function that each child calls before its case runs, with the
 * case's index. The integration suite uses it to give every case its own port
 * range. */
void test_set_child_init(void (*fn)(unsigned index));
int  test_report(void);
[[gnu::format(printf, 3, 4)]] void test_failf(const char *file, int line, const char *fmt, ...);

/* For building fixtures, where a failed append is not what the test checks.
 *
 * The buf mutators are [[nodiscard]], so that no error path in the agent can
 * silently ignore a failure. A test that builds its input with them must
 * handle the result too. MUST_OK reports a failure once, with its line, and
 * lets the case continue and fail on the incomplete input. It is not a CHECK,
 * because it is used in loops that run hundreds of times, and counting a
 * check per appended byte is not useful.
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

/* The reference snappy decoder. The compressor's fuzz target uses it too. */
#include "snappy_ref.h"

/* The reference gzip reader for src/deflate.c. It decodes a gzip member as
 * RFC 1952 and RFC 1951 define it, independent of the encoder that wrote it.
 * It handles the fixed and stored block types, which are the two that the
 * encoder writes, and refuses a dynamic block instead of guessing.
 *
 * It checks both the CRC and the length in the trailer, so a stream that
 * decompresses to the wrong bytes fails here and not in a less visible
 * place. */
bool gzip_ref_uncompress(const char *in, size_t n, buf *out);

#endif /* LOGAGENT_TEST_H */
