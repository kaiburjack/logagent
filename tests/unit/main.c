#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "deflate.h"
#include "log.h"
#include "lz4.h"
#include "metrics.h"
#include "mono.h"
#include "suites.h"
#include "test.h"

/* What the agent frees on its way out, freed the same way here. The registry
 * strdups a label value per series and holds it in a global table; anything a
 * suite registered is still there at exit, which memcheck and LeakSanitizer
 * report -- rightly, since the agent itself clears it on the way out. The same
 * for the logger's line buffer and the sinks' compressors. */
static void release_globals(void)
{
    metrics_reset();
    log_shutdown();
    gzip_shared_free();
    lz4_shared_free();
    stream_window_free();
    glob_cache_free();
}

/* How long a suite in a process of its own may run before SIGALRM ends it,
 * which the harness reports as what it died of. On the stopped clock a loop
 * whose every pass finds something to do never moves time on, so one waiting
 * for a deadline -- a livelock the kernel's clock would have ended as a
 * failure -- would hang the run instead. Far above what any suite takes,
 * under valgrind too. In-process (LOGAGENT_TEST_JOBS=1) there is none: that
 * is for a debugger, which stops a process for as long as it likes. */
static constexpr unsigned SUITE_LIMIT_S = 300;

/* Every suite runs on a clock that stands still (mono.h): a pass of the loop
 * that finds nothing to do moves it on by the wait rather than sleeping it,
 * so a backoff or a batch timeout is waited out in no time, and what a test
 * measures in time is what the code decided, whatever else the machine was
 * doing. A test that needs the kernel's clock asks for it with mono_real(). */
static bool stop_the_clock(void)
{
    if (mono_fake())
        return true;
    fprintf(stderr, "the clock cannot be stopped: this binary was linked with the agent's "
                    "mono.o rather than tests/mono_fake.o\n");
    return false;
}

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        void (*fn)(void);
    } suites[] = {
        { "util", suite_util },     { "metrics", suite_metrics }, { "cri", suite_cri },
        { "source", suite_source }, { "tailer", suite_tailer },
        { "watcher", suite_watcher },
        { "queue", suite_queue },   { "sink", suite_sink },
        { "lanes", suite_lanes },
        { "server", suite_server },
        { "loop", suite_loop },
        { "cacerts", suite_cacerts },
        { "conn", suite_conn },
        { "tlscrypto", suite_tlscrypto },
        { "yaml", suite_yaml },     { "json", suite_json },
        { "multiline", suite_multiline },
        { "parse", suite_parse },   { "route", suite_route },
        { "config", suite_config },   { "proto", suite_proto },
        { "snappy", suite_snappy },
        { "lz4", suite_lz4 },
        { "deflate", suite_deflate }, { "inflate", suite_inflate },
        { "text", suite_text },
        { "podcache", suite_podcache },
        { "docguard", suite_docguard },
        { "cpclient", suite_cpclient },
        { "overlay", suite_overlay },
        { "logconfig", suite_logconfig },
        { "lcstore", suite_lcstore },
        { "expr", suite_expr },
        { "edit", suite_edit },
        { "matching", suite_matching },
        { "redact", suite_redact },
        { "checkpoint", suite_checkpoint },
        { "es", suite_es },
        { "otlp", suite_otlp },
        { "httplog", suite_httplog },
        { "cpustat", suite_cpustat },
        { "sandbox", suite_sandbox },
    };

    /* One suite, asked for by the run below: its cases one after another in
     * this process, and the counts for the process that asked. */
    if (argc == 3 && strcmp(argv[1], "--suite") == 0) {
        /* Line by line, so that what a crash cuts short is still in the
         * output, in its place among stderr's lines. */
        setvbuf(stdout, nullptr, _IOLBF, 0);
        for (size_t i = 0; i < _Countof(suites); i++) {
            if (strcmp(suites[i].name, argv[2]) != 0)
                continue;
            printf("%s\n", suites[i].name);
            if (!stop_the_clock())
                return 2;
            alarm(SUITE_LIMIT_S);
            suites[i].fn();
            release_globals();
            printf("#counts %u %u\n", test_checks, test_failures);
            return test_failures ? 1 : 0;
        }
        fprintf(stderr, "no suite named %s\n", argv[2]);
        return 2;
    }

    /* A process a suite, this program started again for each, as many at once
     * as there are processors to run on (test_cpus()). Started afresh rather
     * than forked, so that each exits as this process does and what a
     * sanitizer or valgrind checks at the exit is checked for each; and side
     * by side, which under valgrind is half the time of one after another.
     * LOGAGENT_TEST_JOBS overrides the count; 1 runs every suite here, one
     * after another, which is what a debugger wants. */
    unsigned    jobs = test_cpus();
    const char *env  = getenv("LOGAGENT_TEST_JOBS");
    if (env && *env)
        jobs = (unsigned)strtoul(env, nullptr, 10);

    if (jobs > 1) {
        test_set_jobs(jobs);
        for (size_t i = 0; i < _Countof(suites); i++) {
            /* execv takes char *const[]; nothing writes to the strings. */
            char *const args[] = { argv[0], (char *)"--suite", (char *)suites[i].name, nullptr };
            test_run_program(suites[i].name, args);
        }
    } else {
        if (!stop_the_clock())
            return 2;
        for (size_t i = 0; i < _Countof(suites); i++) {
            printf("%s\n", suites[i].name);
            suites[i].fn();
        }
    }
    release_globals();
    return test_report();
}
