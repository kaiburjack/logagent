#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "pipeline.h"
#include "suites.h"
#include "test.h"

#define CLOCK "2026-12-18T14:31:06.000Z"

// Each row is one expected record. Newlines in input are separate application
// writes. The next row must stop that group, even after CRI reassembly.
typedef struct {
    const char  *input;
    const char  *message; // nullptr keeps input verbatim
    log_severity severity;
    const char  *key;
    const char  *value;
} expected_event;

static void check_field(const record *rec, const char *key, const char *value)
{
    record_field_iter it;
    log_field f;
    record_fields_begin(rec, &it);
    while (record_field_next(&it, &f)) {
        if (f.key_len == strlen(key) && memcmp(f.key, key, f.key_len) == 0) {
            CHECK_MEM(f.val, f.val_len, value);
            return;
        }
    }
    test_failf(__FILE__, __LINE__, "missing field %s", key);
}

// Run each sequence both as whole CRI lines and as partial writes split
// inside tokens. Small reads also split CRI headers across tailer pumps.
static void replay(const char *text, const char *join, const expected_event *events,
                   size_t count, bool fragments)
{
    char yaml[512];
    int len = snprintf(yaml, sizeof(yaml),
                       "parse:\n"
                       "  text: { default: %s }\n"
                       "  multiline: { default: %s }\n"
                       "sinks:\n"
                       "  - { name: out, type: elasticsearch, index: logs, url: 'http://es:9200' }\n"
                       "routes:\n"
                       "  - { match: {}, sinks: [out] }\n", text, join);
    CHECK(len > 0 && (size_t)len < sizeof(yaml));
    if (len <= 0 || (size_t)len >= sizeof(yaml))
        return;
    char err[CONFIG_ERROR_MAX];
    config *cfg = config_parse(yaml, (size_t)len, err, sizeof(err));
    if (!cfg) {
        test_failf(__FILE__, __LINE__, "configuration failed: %s", err);
        return;
    }

    static const sink_vtable keeps = { .type = "keeps" };
    pipeline *pipe = pipeline_new();
    source *src = source_new("/var/log/pods/prod_api_uid/app/0.log", 1, 7, 64);
    sink out = { 0 };
    sink *sinks[] = { &out };
    tailer t = { 0 };
    buf input = { 0 };
    enum { MAX_EVENTS = 16 };
    size_t ends[MAX_EVENTS] = { 0 };
    uint32_t lines[MAX_EVENTS] = { 0 };
    bool initialized = sink_init(&out, "out", &keeps, 64, 1u << 20);
    CHECK(pipe && src && initialized && count <= MAX_EVENTS);
    if (!pipe || !src || !initialized || count > MAX_EVENTS)
        goto done;
    pipeline_configure(pipe, cfg, sinks, 1);
    CHECK(tailer_init(&t, 4096, 2048, 8192, pipeline_emit, pipe));
    tailer_set_multiline(&t, pipeline_multiline, pipe);

    for (size_t i = 0; i < count; i++) {
        const char *p = events[i].input;
        for (;;) {
            const char *nl = strchr(p, '\n');
            size_t n = nl ? (size_t)(nl - p) : strlen(p);
            if (fragments && n > 1) {
                size_t split = n / 2;
                MUST_OK(buf_printf(&input, CLOCK " stdout P %.*s\n", (int)split, p));
                p += split;
                n -= split;
            }
            MUST_OK(buf_printf(&input, CLOCK " stdout F %.*s\n", (int)n, p));
            lines[i]++;
            if (!nl)
                break;
            p = nl + 1;
        }
        ends[i] = input.len;
    }

    char path[] = "/tmp/logagent-test-events-XXXXXX";
    src->fd = mkstemp(path);
    CHECK(src->fd >= 0);
    if (src->fd < 0)
        goto done;
    unlink(path);
    CHECK(write(src->fd, input.p, input.len) == (ssize_t)input.len);
    bool blocked = false;
    while (tailer_pump(&t, src, fragments ? 31 : 8192, &blocked) && !blocked)
        ;
    CHECK(!blocked && tailer_flush_eof(&t, src));
    CHECK_U64(rqueue_len(&out.q), count);
    CHECK_U64(src->safe_offset, 0);
    uint64_t stamp = 0;
    CHECK(rfc3339_parse(CLOCK, sizeof(CLOCK) - 1, &stamp));
    for (size_t i = 0; i < count; i++) {
        unsigned before = test_failures;
        const expected_event *e = &events[i];
        record *rec = rqueue_pop(&out.q);
        CHECK(rec != nullptr);
        if (!rec)
            break;
        CHECK_MEM(rec->msg, rec->msg_len, e->message ? e->message : e->input);
        CHECK_U64(rec->severity, e->severity);
        CHECK_U64(rec->ts_ns, stamp);
        CHECK(rec->stream == LOG_STREAM_STDOUT && !rec->truncated);
        CHECK(rec->joined == (lines[i] > 1));
        CHECK(rec->reassembled == fragments);
        CHECK_U64(record_origin_of(rec).line_count, lines[i]);
        CHECK_U64(record_origin_of(rec).end_offset, ends[i]);
        if (e->key)
            check_field(rec, e->key, e->value);
        record_release(rec);
        CHECK_U64(src->safe_offset, ends[i]);
        if (test_failures != before)
            fprintf(stderr, "  %s/%s %s event %zu: %s\n", text, join,
                    fragments ? "fragmented" : "whole", i, e->input);
    }

done:
    buf_free(&input);
    tailer_free(&t);
    if (initialized)
        sink_destroy(&out);
    if (src)
        source_release(src);
    pipeline_free(pipe);
    config_free(cfg);
}

#define REPLAY(text, join, events)                                      \
    do {                                                               \
        replay(text, join, events, _Countof(events), false);           \
        replay(text, join, events, _Countof(events), true);            \
    } while (0)

static void test_proxy_switches(void)
{
    static const expected_event events[] = {
        { CLOCK "\terror\tads\treset\tid=a\r\n\tat dial.go:27\r\n    id=b reason=closed",
          "reset\r\n\tat dial.go:27\r\n    id=b reason=closed", LOG_SEV_ERROR, "id", "a" },
        { "method=GET path=\"/ready\" response_code=503\r", nullptr, LOG_SEV_ERROR, "path", "/ready" },
        { "[" CLOCK "] \"POST /ok HTTP/1.1\" 200\r", nullptr, LOG_SEV_INFO, "response_code", "200" },
        { "level=warn msg=\"not ready\" component=probe", "not ready", LOG_SEV_WARN, "component", "probe" },
        { CLOCK "\tinfo\tworker ready\n  with detail", "worker ready\n  with detail", .severity = LOG_SEV_INFO },
        { "{\"msg\":\"other\",\"level\":\"debug\",\"id\":17}", "other", LOG_SEV_DEBUG, "id", "17" },
        { CLOCK "\terror\tfailure\nreason=missing token\n\tmore",
          "failure\nreason=missing token\n\tmore", .severity = LOG_SEV_ERROR },
        { "method=HEAD path=/health response_code=404", nullptr, LOG_SEV_WARN, "method", "HEAD" },
    };
    REPLAY("istio", "auto", events);
    REPLAY("auto", "auto", events);
}

static void test_java_and_access(void)
{
    static const expected_event events[] = {
        { CLOCK " ERROR 1 --- [api] [worker] d.l.Handler : failed\n"
          "java.lang.IllegalArgumentException: bad\n\tat x.y(A.java:42)\n"
          "Caused by: java.io.IOException\n\t... 4 more",
          "failed\njava.lang.IllegalArgumentException: bad\n\tat x.y(A.java:42)\n"
          "Caused by: java.io.IOException\n\t... 4 more", LOG_SEV_ERROR, "thread", "worker" },
        { "127.0.0.1 - - [18/Dec/2026:14:31:06 +0000] \"GET /ok HTTP/1.1\" 200 4",
          nullptr, LOG_SEV_INFO, "path", "/ok" },
        { "[WARN] backend slow\n\tattempt 2", "backend slow\n\tattempt 2", .severity = LOG_SEV_WARN },
        { CLOCK "  INFO 1 --- [api] [worker] d.l.Handler : recovered",
          "recovered", LOG_SEV_INFO, "logger", "d.l.Handler" },
    };
    REPLAY("auto", "auto", events);
}

static void test_signal_and_console(void)
{
    static const expected_event events[] = {
        { "SIGSEGV: invalid memory address\nPC=0x465b01 m=0 sigcode=1 addr=0x0\n\n"
          "goroutine 1 [running]:\nmain.main()\n\t/main.go:4 +0x1d", .severity = LOG_SEV_FATAL },
        { "PC=0x1234 m=1 sigcode=0", nullptr, LOG_SEV_UNKNOWN, "PC", "0x1234" },
        { "[ERROR] upstream failed\n\tread timeout", "upstream failed\n\tread timeout", .severity = LOG_SEV_ERROR },
        { "method=GET path=/ready response_code=200", nullptr, LOG_SEV_INFO, "path", "/ready" },
        { "panic: broken\n\ngoroutine 3 [running]:\napp.run()\nexit status 2", .severity = LOG_SEV_FATAL },
        { "event=alive msg=ready level=info", "ready", LOG_SEV_INFO, "event", "alive" },
    };
    REPLAY("auto", "auto", events);
}

static void test_python_source_and_boundaries(void)
{
#define TRACE "Traceback (most recent call last):\n  File \"app.py\", line 8"
    static const expected_event events[] = {
        { TRACE "\n    {\"x\": v}\n          ^\nNameError: v\n\n"
          "The above exception was the direct cause of the following exception:\n\n"
          TRACE "\n    handle()\nValueError: invalid", .severity = LOG_SEV_ERROR },
        { TRACE "\n    raise ex\nTypeError: wrong type", .severity = LOG_SEV_ERROR },
        { TRACE "\n", .severity = LOG_SEV_UNKNOWN },
        { "    {\"msg\":\"unrelated\",\"level\":\"info\",\"x\":3}", "unrelated", LOG_SEV_INFO, "x", "3" },
        { TRACE "\n    return 1", .severity = LOG_SEV_UNKNOWN },
        { "    {\"msg\":\"after source\",\"level\":\"warn\"}", "after source", .severity = LOG_SEV_WARN },
    };
    REPLAY("none", "auto", events);
    REPLAY("none", "python", events);
#undef TRACE
}

static void test_klog_value_and_abort(void)
{
    static const expected_event events[] = {
        { "E1218 14:31:06.000000 1 auth.go:5] \"denied\" err=<\r\n"
          "\tbad user\r\n > detail=<\r\n\t{\"id\":11}\r\n > code=403\r",
          "denied", LOG_SEV_ERROR, "detail", "{\"id\":11}" },
        { "\t{\"msg\":\"independent\",\"level\":\"info\"}", "independent", .severity = LOG_SEV_INFO },
        { "E1218 14:31:06.000000 1 auth.go:5] \"incomplete\" err=<\n\tno end",
          "\"incomplete\" err=<\n\tno end", .severity = LOG_SEV_ERROR },
        { "I1218 14:31:06.000000 1 auth.go:7] \"allowed\" id=42", "allowed", LOG_SEV_INFO, "id", "42" },
    };
    REPLAY("klog", "auto", events);
    REPLAY("auto", "auto", events);
}

static void test_file_notices_are_not_tracebacks(void)
{
    static const expected_event events[] = {
        { "  File \"config\", line unknown", .severity = LOG_SEV_UNKNOWN },
        { "ServiceFailure: disconnected", .severity = LOG_SEV_UNKNOWN },
        { "  File \"config\", line 41abc", .severity = LOG_SEV_UNKNOWN },
        { "ServiceFailure: unavailable", .severity = LOG_SEV_UNKNOWN },
        { "  File \"app.py\", line 14, in run\r\n    fail()\r\nTypeError: bad value\r",
          .severity = LOG_SEV_ERROR },
    };
    REPLAY("none", "auto", events);
}

static void test_backend_changes(void)
{
#define PG "2026-12-18 14:31:06 UTC "
    static const expected_event events[] = {
        { PG "[41] ERROR:  insert failed\n" PG "[41] DETAIL:  duplicate key\n"
          PG "[41] STATEMENT:  insert\n  into t",
          "insert failed\nDETAIL:  duplicate key\nSTATEMENT:  insert\n  into t",
          LOG_SEV_ERROR, "pid", "41" },
        { PG "[42] HINT:  different session", "HINT:  different session", LOG_SEV_UNKNOWN, "pid", "42" },
        { PG "[42] LOG:  committed", "committed", LOG_SEV_INFO, "pid", "42" },
        { "  {\"msg\":\"outside\",\"status\":503}", "outside", LOG_SEV_ERROR, "status", "503" },
    };
    REPLAY("postgres", "postgres", events);
    REPLAY("auto", "auto", events);
#undef PG
}

static void test_node_closing_brace(void)
{
    static const expected_event events[] = {
        { "TypeError: bad input\n    at parse (/app.js:1:2)\n  code: 'EINVAL',\n}",
          .severity = LOG_SEV_ERROR },
        { "info: ready", "ready", .severity = LOG_SEV_INFO },
        { "Error: closed\n    at close (/db.js:1:1)", .severity = LOG_SEV_ERROR },
        { "GET /ok 200 1.2 ms - 42\r", nullptr, LOG_SEV_INFO, "bytes", "42" },
    };
    REPLAY("node", "node", events);
    REPLAY("node", "auto", events);
}

static void test_pattern_priority(void)
{
    static const expected_event events[] = {
        { "BEGIN 1\n{\"msg\":\"inside\"}\ntext\n  indented", .severity = LOG_SEV_UNKNOWN },
        { "BEGIN 2\r\nBEGINNING does not match\r", .severity = LOG_SEV_UNKNOWN },
        { "BEGIN 3", .severity = LOG_SEV_UNKNOWN },
    };
    REPLAY("none", "pattern, start: 'BEGIN [0-9]*', continuation: '  *'", events);
}

void suite_events(void)
{
    test_run("events/istio-access-and-diagnostics", test_proxy_switches);
    test_run("events/spring-stack-to-nginx-and-console", test_java_and_access);
    test_run("events/go-registers-and-access", test_signal_and_console);
    test_run("events/python-source-and-boundaries", test_python_source_and_boundaries);
    test_run("events/file-notices-are-not-tracebacks", test_file_notices_are_not_tracebacks);
    test_run("events/klog-complete-and-interrupted-blocks", test_klog_value_and_abort);
    test_run("events/postgres-backend-changes", test_backend_changes);
    test_run("events/node-property-block-ends", test_node_closing_brace);
    test_run("events/pattern-start-wins", test_pattern_priority);
}
