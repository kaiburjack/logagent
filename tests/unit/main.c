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

/* Frees the global state that the agent frees at exit, in the same way. The
 * metrics registry copies a label value per series and keeps it in a global
 * table. Anything a suite registered is still there at exit, and memcheck and
 * LeakSanitizer report it. That report is correct, because the agent itself
 * clears the table at exit. The same applies to the logger's line buffer and
 * the sinks' compressors. */
static void release_globals(void)
{
    metrics_reset();
    log_shutdown();
    gzip_shared_free();
    lz4_shared_free();
    stream_window_free();
    glob_cache_free();
}

/* How long a suite in its own process may run before SIGALRM ends it. The
 * harness reports the signal as the cause of death. On the stopped clock, a
 * loop that finds work on every pass never advances time. So a loop that
 * waits for a deadline would hang the run, where the kernel's clock would
 * have ended the livelock as a failure. The limit is far above what any suite
 * needs, under valgrind too. With LOGAGENT_TEST_JOBS=1 the suites run in this
 * process without a limit, because that mode is for a debugger, which may
 * stop the process for any length of time. */
static constexpr unsigned SUITE_LIMIT_S = 300;

/* Switches to the stopped clock (mono.h), on which every suite runs. A loop
 * pass that finds nothing to do advances the clock by its wait instead of
 * sleeping. So a backoff or a batch timeout passes in no time, and the times
 * a test measures depend only on the code, not on the machine's load. A test
 * that needs the kernel's clock gets it with mono_real(). Returns false, with
 * a message, if the binary was linked with the real clock. */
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

    /* Runs one suite, as requested by the parent run below. Its cases run one
     * after another in this process, and the counts are printed for the
     * parent. */
    if (argc == 3 && strcmp(argv[1], "--suite") == 0) {
        /* Line buffering, so that the output before a crash is kept, in its
         * place among the stderr lines. */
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

    /* Each suite runs in its own process, which runs this program again. As
     * many run at once as there are CPUs available (test_cpus()). The
     * processes are started fresh, not forked, so that each one exits as this
     * process does, and a sanitizer or valgrind runs its exit checks for each.
     * Running them in parallel takes half the time under valgrind.
     * LOGAGENT_TEST_JOBS overrides the count. With 1, every suite runs in this
     * process, one after another, which suits a debugger. */
    unsigned    jobs = test_cpus();
    const char *env  = getenv("LOGAGENT_TEST_JOBS");
    if (env && *env)
        jobs = (unsigned)strtoul(env, nullptr, 10);

    if (jobs > 1) {
        test_set_jobs(jobs);
        for (size_t i = 0; i < _Countof(suites); i++) {
            /* execv takes char *const[]. Nothing writes to the strings. */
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
