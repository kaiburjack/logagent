#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "deflate.h"
#include "log.h"
#include "lz4.h"
#include "metrics.h"
#include "mono.h"
#include "suites.h"
#include "test.h"

static void release_globals(void)
{
    metrics_reset();
    log_shutdown();
    gzip_shared_free();
    lz4_shared_free();
    stream_window_free();
    glob_cache_free();
}

static constexpr unsigned SUITE_LIMIT_S = 300;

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
        { "events", suite_events },
        { "scan", suite_scan }, { "format", suite_format }, { "join", suite_join },
        { "patterns", suite_patterns },
        { "guard", suite_guard_regressions },
        { "parser_api", suite_parser_api }, { "parser_log", suite_parser_log },
        { "runtime_managed", suite_runtime_managed }, { "runtime_web", suite_runtime_web },
        { "runtime_infra", suite_runtime_infra },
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

    umask(022);
    if (argc == 3 && strcmp(argv[1], "--suite") == 0) {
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

    unsigned    jobs = test_cpus();
    const char *env  = getenv("LOGAGENT_TEST_JOBS");
    if (env && *env)
        jobs = (unsigned)strtoul(env, nullptr, 10);

    if (jobs > 1) {
        test_set_jobs(jobs);
        for (size_t i = 0; i < _Countof(suites); i++) {
            char *const args[] = { argv[0], (char *)"--suite", (char *)suites[i].name, nullptr };
            test_run_program(suites[i].name, args);
        }
    } else {
        for (size_t i = 0; i < _Countof(suites); i++) {
            printf("%s\n", suites[i].name);
            if (!stop_the_clock())
                return 2;
            suites[i].fn();
        }
    }
    release_globals();
    return test_report();
}
