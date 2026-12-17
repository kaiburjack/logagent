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

void test_filter(const char *substring);

void test_set_jobs(unsigned jobs);

void test_run_program(const char *name, char *const argv[]);

unsigned test_cpus(void);

void test_set_child_init(void (*fn)(unsigned index));
int  test_report(void);
[[gnu::format(printf, 3, 4)]] void test_failf(const char *file, int line, const char *fmt, ...);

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

#include "snappy_ref.h"

bool gzip_ref_uncompress(const char *in, size_t n, buf *out);

#endif
