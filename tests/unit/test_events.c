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

static config *replay_settings(const char *parse)
{
    char yaml[8192];
    int len = snprintf(yaml, sizeof(yaml),
                       "%s\n"
                       "sinks:\n"
                       "  - { name: out, type: elasticsearch, index: logs, url: 'http://es:9200' }\n"
                       "routes:\n"
                       "  - { match: {}, sinks: [out] }\n", parse);
    CHECK(len > 0 && (size_t)len < sizeof(yaml));
    if (len <= 0 || (size_t)len >= sizeof(yaml))
        return nullptr;
    char err[CONFIG_ERROR_MAX];
    config *cfg = config_parse(yaml, (size_t)len, err, sizeof(err));
    if (!cfg)
        test_failf(__FILE__, __LINE__, "configuration failed: %s", err);
    return cfg;
}

// Run each sequence both as whole CRI lines and as partial writes split
// inside tokens. Small reads also split CRI headers across tailer pumps.
static void replay_config(const char *parse, const char *container, const expected_event *events,
                          size_t count, bool fragments)
{
    config *cfg = replay_settings(parse);
    if (!cfg)
        return;

    static const sink_vtable keeps = { .type = "keeps" };
    pipeline *pipe = pipeline_new();
    char pod_path[160];
    snprintf(pod_path, sizeof(pod_path), "/var/log/pods/prod_api_uid/%s/0.log", container);
    source *src = source_new(pod_path, 1, 7, 64);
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
        record_line_cache cache = { 0 };
        record_text msg = record_message_view(rec, &cache);
        CHECK_MEM(msg.p, msg.len, e->message ? e->message : e->input);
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
            fprintf(stderr, "  %s/%s %s event %zu: %s\n", parse, container,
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

static void replay(const char *text, const char *join, const expected_event *events,
                   size_t count, bool fragments)
{
    char parse[512];
    snprintf(parse, sizeof(parse), "parse:\n  text: { default: %s }\n"
             "  multiline: { default: %s }\n", text, join);
    replay_config(parse, "app", events, count, fragments);
    if (!strchr(join, ',')) {
        snprintf(parse, sizeof(parse), "parse:\n  text: { use: builtin.%s }\n"
                 "  multiline: { use: builtin.%s }\n", text, join);
        replay_config(parse, "app", events, count, fragments);
    }
}

#define REPLAY(text, join, events)                                      \
    do {                                                               \
        replay(text, join, events, _Countof(events), false);           \
        replay(text, join, events, _Countof(events), true);            \
    } while (0)

static void test_proxy_switches(void)
{
#define START "2026-12-18T14:31:05.927Z"
#define REQUEST "start_time=" START " method=GET path=\"/ready\" protocol=HTTP/1.1 response_code="
    static const expected_event events[] = {
        { CLOCK "\terror\tads\treset\tid=a\r\n\tat dial.go:27\r\n    id=b reason=closed",
          "reset\r\n\tat dial.go:27\r\n    id=b reason=closed", LOG_SEV_ERROR, "id", "a" },
        { REQUEST "200 response_flags=- response_code_details=\"via_upstream\""
          " connection_termination_details=\"-\" upstream_transport_failure_reason=\"-\""
          " bytes_received=0 bytes_sent=3 duration=73 upstream_service_time=72 x_forwarded_for=\"-\""
          " user_agent=\"demo \\\"client\\\"\" request_id=\"abc\" authority=\"demo:8080\""
          " upstream_host=\"192.0.2.1:8080\" upstream_cluster=\"inbound|8080||\""
          " upstream_local_address=\"127.0.0.6:35424\" downstream_local_address=\"192.0.2.1:8080\""
          " downstream_remote_address=\"192.0.2.2:55350\" requested_server_name=\"-\" route_name=\"default\"",
          nullptr, LOG_SEV_INFO, "user_agent", "demo \"client\"" },
        { REQUEST "404", nullptr, LOG_SEV_WARN, "start_time", START },
        { REQUEST "503\r", nullptr, LOG_SEV_ERROR, "path", "/ready" },
        { REQUEST "0 response_flags=DC", nullptr, LOG_SEV_UNKNOWN, "response_flags", "DC" },
        { "msg=\"GET /ready\" " REQUEST "503 level=debug", "GET /ready", LOG_SEV_DEBUG, "response_code", "503" },
        { "method=GET path=\"/ready\" response_code=503\r", nullptr, LOG_SEV_ERROR, "path", "/ready" },
        { "[" CLOCK "] \"POST /ok HTTP/1.1\" 200\r", nullptr, LOG_SEV_INFO, "response_code", "200" },
        { "level=warn msg=\"not ready\" component=probe", "not ready", LOG_SEV_WARN, "component", "probe" },
        { CLOCK "\tinfo\tworker ready\n  with detail", "worker ready\n  with detail", .severity = LOG_SEV_INFO },
        { "{\"msg\":\"other\",\"level\":\"debug\",\"id\":17}", "other", LOG_SEV_DEBUG, "id", "17" },
        { CLOCK "\terror\tfailure\nreason=missing token\n\tmore",
          "failure\nreason=missing token\n\tmore", .severity = LOG_SEV_ERROR },
        { "method=HEAD path=/health response_code=404", nullptr, LOG_SEV_WARN, "method", "HEAD" },
        { "2026/12/18 14:31:06 error: network error state=failed",
          "network error state=failed", LOG_SEV_ERROR, "state", "failed" },
    };
#undef REQUEST
#undef START
    REPLAY("istio", "auto", events);
    REPLAY("auto", "auto", events);

    // Replay the actual ConfigMap's parse section with the same test sink.
    static const unsigned char dev[] = {
#embed "../../deploy/dev/agent.yaml" suffix(, 0)
    };
    const char *p = strstr((const char *)dev, "\n    parse:\n");
    const char *end = p ? strstr(p, "\n    redact:\n") : nullptr;
    CHECK(end);
    if (!end)
        return;
    p += strlen("\n    ");
    char parse[4096];
    size_t n = (size_t)(end - p);
    CHECK(n < sizeof(parse));
    if (n >= sizeof(parse))
        return;
    memcpy(parse, p, n);
    parse[n] = '\0';
    config *cfg = replay_settings(parse);
    if (!cfg)
        return;
    char proxy[] = "istio-proxy", app[] = "logdemo";
    pod_identity id = { .container = proxy };
    const text_override *text = config_text_match(cfg, &id, nullptr);
    const multiline_rule *join = config_multiline_rule_for(cfg, &id);
    CHECK(text && text->program);
    CHECK(join && join->program);
    id.container = app;
    CHECK(!config_text_match(cfg, &id, nullptr));
    CHECK(!config_multiline_rule_for(cfg, &id));
    config_free(cfg);
    replay_config(parse, proxy, events, _Countof(events), false);
    replay_config(parse, proxy, events, _Countof(events), true);

    // Look like logfmt but miss the access rule. Each fallback must
    // project this record's values, including when a diagnostic just ended.
    static const expected_event fallback[] = {
        { CLOCK "\twarn\tpending\n  detail", "pending\n  detail", .severity = LOG_SEV_WARN },
        { "level=info msg=ready id=41 user=abc route=/x code=0", "ready", LOG_SEV_INFO, "id", "41" },
        { "level=warn msg=retry id=42 user=def route=/y code=1", "retry", LOG_SEV_WARN, "id", "42" },
        { "level=info msg=\"x y\" id=43 user=ghi route=/z code=2", "x y", LOG_SEV_INFO, "user", "ghi" },
        { "level=warn msg=\"a\\\"b\" id=44 user=jkl route=/x code=3", "a\"b", LOG_SEV_WARN, "route", "/x" },
        { "level=info msg=ready id=45 user=mno route=/y code=4\r", "ready", LOG_SEV_INFO, "code", "4" },
        { "method=GET path=\"/bad id\" protocol=HTTP/1.1 response_code=503 duration=1 host=api",
          nullptr, LOG_SEV_ERROR, "path", "/bad id" },
    };
    replay_config(parse, proxy, fallback, _Countof(fallback), false);
    replay_config(parse, proxy, fallback, _Countof(fallback), true);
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

// Use the documentation itself as the fixture. The examples must load and
// produce the documented records, even with partial writes and CRLF.
static void example(const char *marker, const char *container, const expected_event *rows, size_t n)
{
    static const unsigned char design[] = {
#embed "../../docs/parser-design.md" suffix(, 0)
    };
    const char *p = (const char *)design;
    while ((p = strstr(p, "```yaml\n"))) {
        p += 8;
        const char *end = strstr(p, "\n```");
        const char *hit = strstr(p, marker);
        if (!end || !hit)
            break;
        if (hit > end)
            continue;
        char parse[4096];
        size_t bytes = (size_t)(end - p);
        CHECK(bytes < sizeof(parse));
        if (bytes >= sizeof(parse))
            return;
        memcpy(parse, p, bytes);
        parse[bytes] = '\0';
        replay_config(parse, container, rows, n, false);
        replay_config(parse, container, rows, n, true);
        return;
    }
    test_failf(__FILE__, __LINE__, "missing YAML example: %s", marker);
}

static void test_documented_short_forms(void)
{
    static const expected_event simple[] = {
        { "[INFO] started", "started", .severity = LOG_SEV_INFO },
        { "[WARN] low", "low", .severity = LOG_SEV_WARN },
        { "[NONSENSE] missing", .severity = LOG_SEV_UNKNOWN },
        { "{\"msg\":\"first\",\"level\":\"debug\",\"id\":17}", "first", LOG_SEV_DEBUG, "id", "17" },
    };
    example("[{level}]", "app", simple, _Countof(simple));
    static const expected_event mixed[] = {
        { "APP ERROR checkout | failed\r\n\tat App()\nother", "failed\r\n\tat App()\nother",
          LOG_SEV_ERROR, "service", "checkout" },
        { "AUDIT ok", .severity = LOG_SEV_UNKNOWN },
        { "APP warn db | retry", "retry", LOG_SEV_WARN, "service", "db" },
        { "APP illegal x | invalid", .severity = LOG_SEV_UNKNOWN },
    };
    example("APP {level}", "app", mixed, _Countof(mixed));
    static const expected_event java[] = {
        { CLOCK " failed\n\tat Handler\nCaused by: closed\n  details", .severity = LOG_SEV_UNKNOWN },
        { "AUDIT ok", .severity = LOG_SEV_UNKNOWN },
        { "AUDIT another\r", .severity = LOG_SEV_UNKNOWN },
        { CLOCK " recovered", .severity = LOG_SEV_UNKNOWN },
    };
    example("mode: java", "api", java, _Countof(java));
    example("include: builtin.java", "api", java, _Countof(java));
}

static void test_documented_proxy(void)
{
    static const expected_event events[] = {
        { CLOCK "\terror\tupstream reset\n\tat dial.go:27", "upstream reset\n\tat dial.go:27",
          .severity = LOG_SEV_ERROR },
        { "start_time=" CLOCK " method=GET path=\"/ready\" response_code=503",
          nullptr, LOG_SEV_ERROR, "path", "/ready" },
        { "method=GET path=/missing response_code=404", nullptr, LOG_SEV_WARN, "method", "GET" },
        { "method=POST path=/ok response_code=204\r", nullptr, LOG_SEV_INFO, "response_code", "204" },
        { "method=HEAD path=/bad response_code=2xx", .severity = LOG_SEV_UNKNOWN },
        { "method=HEAD path=\"/bad response_code=500", .severity = LOG_SEV_UNKNOWN },
        { CLOCK "\twarn\tretrying\r\n  method=GET path=/ok response_code=200\r",
          "retrying\r\n  method=GET path=/ok response_code=200\r", .severity = LOG_SEV_WARN },
        { "{\"msg\":\"json wins\",\"level\":\"warn\",\"k\":\"x\"}", "json wins",
          LOG_SEV_WARN, "k", "x" },
    };
    example("use: proxy", "istio-proxy", events, _Countof(events));
}

static void test_documented_state(void)
{
    static const expected_event db[] = {
        { CLOCK " [091] ERROR:  conflict\n" CLOCK " [091] DETAIL:  locked\n"
          CLOCK " [091] HINT:  retry\n  at handler", "conflict\nlocked\nretry\n  at handler",
          LOG_SEV_ERROR, "pid", "091" },
        { CLOCK " [91] DETAIL:  other backend", "other backend", LOG_SEV_UNKNOWN, "pid", "91" },
        { CLOCK " [91] WARNING:  slow", "slow", LOG_SEV_WARN, "pid", "91" },
        { "foreign output", .severity = LOG_SEV_UNKNOWN },
    };
    example("use: db", "database", db, _Countof(db));
    static const expected_event report[] = {
        { "END REPORT", .severity = LOG_SEV_UNKNOWN },
        { "BEGIN REPORT\n{\"msg\":\"line\"}\nitem\nEND REPORT", .severity = LOG_SEV_UNKNOWN },
        { " tail", .severity = LOG_SEV_UNKNOWN },
        { "BEGIN REPORT\ninterrupted", .severity = LOG_SEV_UNKNOWN },
        { "BEGIN REPORT\r\nEND REPORT\r", .severity = LOG_SEV_UNKNOWN },
        { "after", .severity = LOG_SEV_UNKNOWN },
    };
    example("use: reports", "reporter", report, _Countof(report));
}

static void test_system_runtimes(void)
{
    static const unsigned char bytes[] = {
#embed "../../examples/runtime-systems.yaml" suffix(, 0)
    };
    const char *yaml = (const char *)bytes;
    static const expected_event android[] = {
        { "12-18 14:31:06.078  37  325 E Radio   : modem timeout", "modem timeout", LOG_SEV_ERROR, "tag", "Radio" },
        { "12-18 14:31:06.079  37  325 I Radio: connected", "connected", LOG_SEV_INFO, "thread_id", "325" },
    };
    static const expected_event rust[] = {
        { "[" CLOCK " WARN  db::pool] no slots", "no slots", LOG_SEV_WARN, "target", "db::pool" },
        { "thread 'main' (100) panicked at src/lib.rs:6:2:\nempty vector\nstack backtrace:\n   0: service::main",
          .severity = LOG_SEV_ERROR },
        { CLOCK "  INFO service::api: ready id=1", "ready id=1", LOG_SEV_INFO, "target", "service::api" },
        { CLOCK "  INFO request{id=2}: db::pool: ok", "db::pool: ok", LOG_SEV_INFO, "target", "request{id=2}" },
        { "[" CLOCK " BAD  target] keep", .severity = LOG_SEV_UNKNOWN },
    };
    static const expected_event cpp[] = {
        { "[2026-12-18 14:31:06.010] [queue] [warn] waiting", "waiting", LOG_SEV_WARN, "logger", "queue" },
        { "[2026-12-18 14:31:06.010] [info] started", "started", LOG_SEV_INFO, "local_time", "2026-12-18 14:31:06.010" },
        { "E20261218 14:31:06.123456  57 client.cc:153] reset", "reset", LOG_SEV_ERROR, "file", "client.cc" },
        { "I1218 14:31:06.123456  3 client.cc:154] retry", "retry", LOG_SEV_INFO, "line", "154" },
    };
    static const expected_event beam[] = {
        { "14:31:06.015 [info] ready", "ready", LOG_SEV_INFO, "local_time", "14:31:06.015" },
        { "14:31:06.015 req_id=abc [warning] stalled", "stalled", LOG_SEV_WARN, "metadata", "req_id=abc" },
        { CLOCK " error: failed", "failed", .severity = LOG_SEV_ERROR },
    };
    static const expected_event slog[] = {
        { "time=" CLOCK " level=WARN msg=\"no peers\" n=0", "no peers", LOG_SEV_WARN, "n", "0" },
        { "{\"time\":\"" CLOCK "\",\"level\":\"INFO\",\"msg\":\"ready\",\"n\":2}",
          "ready", LOG_SEV_INFO, "n", "2" },
    };
    for (unsigned f = 0; f < 2; f++) {
        replay_config(yaml, "android", android, _Countof(android), f != 0);
        replay_config(yaml, "rust", rust, _Countof(rust), f != 0);
        replay_config(yaml, "cpp", cpp, _Countof(cpp), f != 0);
        replay_config(yaml, "beam", beam, _Countof(beam), f != 0);
        replay_config(yaml, "slog", slog, _Countof(slog), f != 0);
    }
}

void suite_events(void)
{
    test_run("events/system-runtimes", test_system_runtimes);
    test_run("events/documented-short-forms", test_documented_short_forms);
    test_run("events/documented-proxy", test_documented_proxy);
    test_run("events/documented-state", test_documented_state);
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
