#include <stdio.h>

#include "deflate.h"
#include "log.h"
#include "lz4.h"
#include "metrics.h"
#include "suites.h"
#include "test.h"

int main(void)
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

    for (size_t i = 0; i < _Countof(suites); i++) {
        printf("%s\n", suites[i].name);
        suites[i].fn();
    }
    /* The registry strdups a label value per series and holds it in a global
     * table. Anything a suite registered is still there at exit, which
     * memcheck reports -- rightly, since the agent itself clears it on the
     * way out. */
    metrics_reset();
    log_shutdown(); /* the logger's line buffer, same reasoning as above */
    gzip_shared_free(); /* the sinks' compressors, which the agent frees too */
    lz4_shared_free();
    stream_window_free();
    return test_report();
}
