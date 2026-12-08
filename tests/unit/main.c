#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "deflate.h"
#include "log.h"
#include "lz4.h"
#include "metrics.h"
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
        { "tlscrypto", suite_tlscrypto },
        { "yaml", suite_yaml },     { "json", suite_json },
        { "multiline", suite_multiline },
        { "parse", suite_parse },   { "route", suite_route },
        { "config", suite_config },   { "proto", suite_proto },
        { "snappy", suite_snappy },
        { "lz4", suite_lz4 },
        { "deflate", suite_deflate }, { "text", suite_text },
        { "podcache", suite_podcache },
        { "overlay", suite_overlay },
        { "logconfig", suite_logconfig },
        { "lcstore", suite_lcstore },
        { "expr", suite_expr },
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
            suites[i].fn();
            release_globals();
            printf("#counts %u %u\n", test_checks, test_failures);
            return test_failures ? 1 : 0;
        }
        fprintf(stderr, "no suite named %s\n", argv[2]);
        return 2;
    }

    /* A process a suite, this program started again for each, as many at once
     * as there are processors to run on (test_cpus()). The suites are mostly
     * waiting -- for inotify, for a timer -- so run one after another they
     * are most of a minute of an idle machine, and run side by side what is
     * left is about the slowest of them. Started afresh rather than forked, so
     * that each exits as this process does and what a sanitizer or valgrind
     * checks at the exit is checked for each. LOGAGENT_TEST_JOBS overrides
     * the count; 1 runs every suite here, one after another, which is what a
     * debugger wants. */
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
        for (size_t i = 0; i < _Countof(suites); i++) {
            printf("%s\n", suites[i].name);
            suites[i].fn();
        }
    }
    release_globals();
    return test_report();
}
