#include "parser_api.h"
#include "suites.h"
#include "test.h"

#define TIME "2024-02-29T11:22:33Z"
#define PG "2026-02-01 11:22:33.445 UTC "
#define PRIMARY PG "[42] ERROR:  bad query"
#define DETAIL PG "[42] DETAIL:  no rows"
#define TRACE "Traceback (most recent call last):"
#define FRAME "  File \"app.py\", line 42"
#define PROXY "192.0.2.1:42 [18/Dec/2026:03:04:05.001] f b/s "
#define ACCESS "192.0.2.2 - - [18/Dec/2026:03:04:05 +0000] \"GET / HTTP/1.1\" "

static void test_log_probes(void)
{
    static const struct {
        const char *name, *yes, *no;
    } cases[] = {
        { "leads_timestamp", "[2024-02-29] fine", "[2023-02-29] invalid" },
        { "leads_timestamp", "Feb  7 running", "Feb 32 running" },
        { "is_timestamp", "1700000000000", "0" },
        { "is_timestamp", TIME, TIME " ready" },
        { "is_rfc3339", TIME, "2023-02-29T11:22:33Z" },
        { "is_rfc3339", "2026-12-18T18:00:00.123+01:00", "1700000000" },
        { "is_severity", "cRiT", "criticality" },
        { "is_severity", "3", "8" },
        { "bracketed_level", "[ERR]\tbad", "[ERR]bad" },
        { "error_header", "11:22:33 ERROR failed", "11:22:33 INFO started" },
        { "error_header", "11:22:33 failed:", "11:22:33 failed" },
        { "python_context", "11:22:33 failed", "11:22:33 INFO started" },
        { "is_logfmt", " method=GET path=\"/ready now\"", "a=b" },
        { "is_logfmt", "a=1 b=2", "a=1 b=\"open" },
        { "logfmt_record", "_trace=7 code=204", " _trace=7 code=204" },
        { "logfmt_record", "a=1 b=2", "1=2 b=3" },
        { "is_object", " {\"ok\":true} ", "{ok:true}" },
        { "is_object", "{}", "{\"ok\":true" },
        { "is_map", "\t{ok: true}", " { }" },
        { "is_cri", TIME " stdout F line", TIME " output F line" },
        { "cri_partial", TIME " stderr P partial", TIME " stderr F full" },
        { "klog_header", "W1201 03:04:05.123456 listener.go:42] ready",
                         "W1201 03:04:05.123456 listener.go:x] ready" },
        { "nginx_access", ACCESS "200 123", ACCESS "200 123ms" },
        { "haproxy_access", PROXY "0/1/2 +53", PROXY "0/1/2 +" },
        { "haproxy_access", PROXY "0/0/1/2/3 503 12", PROXY "0/0/1/2/3 503" },
        { "envoy_access", "[" TIME "] \"GET / HTTP/2\" 200", "[" TIME "] [info] ready" },
        { "envoy_access", "[" TIME "] \"- - -\" 0 UF", "[" TIME "] \"- - -\" 2xx" },
        { "is_http_status", "100", "099" },
        { "is_http_status", "599", "600" },
        { "is_http_error", "400", "399" },
        { "is_http_error", "599", "4000" },
        { "is_http_server_error", "500", "499" },
        { "is_http_server_error", "503", "5xx" },
        { "postgres_header", DETAIL, PG "[42] DETAIL: one space" },
        { "postgres_primary", PRIMARY, DETAIL },
        { "postgres_part", DETAIL, PRIMARY },
        { "go_header", "panic: failed", "panicked: failed" },
        { "go_frame", "main.main()", "main.main(" },
        { "go_dump_within", "log\npanic: failed\ngoroutine 1", "log\npanic: failed\nnext" },
        { "node_header", "[13:00:00.123] WARN", "[13:00:00.12] WARN" },
        { "node_error", "RangeError [ERR_BAD]: invalid", "RangeError [ERR-BAD]: invalid" },
        { "v8_frame", "    at app.js:1", "at app.js:1" },
        { "pino_header", "[12:34:56.789] INFO", "[12:34:56.789] info" },
        { "python_header", TRACE, "Traceback" },
        { "python_file", FRAME, "  File \"app.py\", line x" },
        { "python_class", "requests.exceptions.HTTPError: timeout", "INFO: timeout" },
        { "python_exception", TRACE "\r\n" FRAME "\r\nTypeError: bad", TRACE "\n" FRAME },
    };
    for (unsigned i = 0; i < _Countof(cases); i++) {
        const parser_function *fn = parser_log_lookup(cases[i].name);
        CHECK(fn && fn->test && fn->signature == PARSER_TEXT);
        if (!fn || !fn->test || fn->signature != PARSER_TEXT)
            continue;
        // The byte following the slice is deliberately nonzero.
        for (unsigned k = 0; k < 2; k++) {
            const char *s = k ? cases[i].no : cases[i].yes;
            char text[256];
            size_t len = strlen(s);
            CHECK(len + 2 <= sizeof(text));
            if (len + 2 > sizeof(text))
                continue;
            memcpy(text, s, len);
            text[len] = '\r';
            text[len + 1] = 'x';
            for (size_t cr = 0; cr < 2; cr++) {
                pat_value v = { .s = text, .len = len + cr };
                test_checks++;
                if (fn->test(&v, nullptr) != (k == 0))
                    test_failf(__FILE__, __LINE__, "%s(%s) with %zu terminal CR", fn->name, s, cr);
            }
        }
        CHECK(!fn->test(&(pat_value){ .s = "" }, nullptr));
    }
    CHECK(!parser_log_lookup("postgres"));
    CHECK(!parser_log_lookup("Go_Frame"));
}

static void test_log_context(void)
{
    static const struct {
        const char *name, *first, *second;
        bool expected;
    } cases[] = {
        { "severity_at_least", "err", "warning", true },
        { "severity_at_least", "WARN\r", "warn", true },
        { "severity_at_least", "info", "warn", false },
        { "severity_at_least", "fatal", "nonsense", false },
        { "severity_at_least", "3", "error", true },
        { "severity_at_least", "50", "fatal", false },
        { "postgres_detail", PRIMARY "\r", DETAIL "\r", true },
        { "postgres_detail", PRIMARY, PG "[420] DETAIL:  other backend", false },
        { "postgres_detail", PRIMARY, PG "HINT:  no PID", true },
        { "postgres_detail", PRIMARY, PRIMARY, false },
        { "postgres_detail", "ordinary", DETAIL, false },
        { "go_registers", "SIGQUIT: quit", "PC=0xff m=1 sigcode=0", true },
        { "go_registers", "SIGQUIT: quit", "PC=0xff m=1", false },
        { "go_registers", "SIGQUIT: quit\nnext", "PC=0xff m=1 sigcode=0", false },
        { "python_continuation", TRACE, FRAME, true },
        { "python_continuation", TRACE "\nTypeError: bad", FRAME, false },
        { "python_continuation", TRACE "\n" FRAME, "    {\"a\":1}", true },
        { "python_continuation", TRACE, "    {\"a\":1}", false },
        { "python_continuation", TRACE, "", true },
    };
    for (unsigned i = 0; i < _Countof(cases); i++) {
        const parser_function *fn = parser_log_lookup(cases[i].name);
        CHECK(fn && fn->test && fn->signature == PARSER_PAIR);
        if (!fn || !fn->test || fn->signature != PARSER_PAIR)
            continue;
        pat_value a = { .s = cases[i].first, .len = strlen(cases[i].first) };
        pat_value b = { .s = cases[i].second, .len = strlen(cases[i].second) };
        test_checks++;
        if (fn->test(&a, &b) != cases[i].expected)
            test_failf(__FILE__, __LINE__, "%s(%s, %s)", fn->name, a.s, b.s);
    }
}

static void test_syslog_severity(void)
{
    const parser_function *fn = parser_log_lookup("syslog_severity");
    CHECK(fn && fn->slice && fn->signature == PARSER_TEXT);
    if (!fn || !fn->slice)
        return;
    static const char *const levels[] = {
        "CRITICAL", "CRITICAL", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG",
    };
    pat_value out;
    for (unsigned pri = 0; pri < 192; pri++) {
        char text[8];
        int n = snprintf(text, sizeof(text), "%u>", pri);
        pat_value input = { .s = text, .len = (size_t)n - 1 };
        bool ok = fn->slice(&input, nullptr, &out);
        CHECK(ok);
        if (ok)
            CHECK_MEM(out.s, out.len, levels[pri % 8]);
    }
    static const char *const invalid[] = { "", "-1", "00", "01", " 4", "1a", "192", "1000" };
    for (unsigned i = 0; i < _Countof(invalid); i++) {
        pat_value input = { .s = invalid[i], .len = strlen(invalid[i]) };
        CHECK(!fn->slice(&input, nullptr, &out));
    }
}

static void test_log_guards(void)
{
    static const char yaml[] =
        "version: 1\n"
        "patterns:\n"
        "  proxy:\n"
        "    scan: [{pairs: {as: kv}}]\n"
        "    require: 'is_http_error(kv.code) && severity_at_least(kv.level, \"warn\")'\n";
    arena mem, scratch;
    arena_init(&mem, 4096);
    arena_init(&scratch, 512);
    char err[512] = "";
    pat_builder builder = { .mem = &mem, .err = err, .errcap = sizeof(err), .path = "parse.library" };
    yaml_error error = { 0 };
    yaml_node *node = yaml_parse(&mem, yaml, strlen(yaml), &error);
    if (!node || !pat_library(&builder, node)) {
        test_failf(__FILE__, __LINE__, "invalid library: %s %s", error.msg, err);
        goto done;
    }
    yaml_node name = { .kind = YAML_SCALAR, .line = 1, .u.scalar = { "proxy", 5 } };
    const pattern *pat = pat_get(&builder, &name);
    CHECK(pat);
    if (!pat)
        goto done;
    static const char *const requests[] = {
        "code=503 level=ERROR", "code=200 level=ERROR", "code=404 level=INFO", "code=500",
    };
    for (unsigned i = 0; i < _Countof(requests); i++) {
        pat_match match;
        pat_context ctx = { .raw = requests[i], .len = strlen(requests[i]), .scratch = &scratch };
        CHECK(pat_run(pat, &ctx, &match) == (i == 0));
        arena_reset(&scratch);
    }
    const char *expr = "open && postgres_detail(head, raw)";
    yaml_node cond = { .kind = YAML_SCALAR, .line = 1, .u.scalar = { expr, strlen(expr) } };
    const pat_guard *g = pat_condition(&builder, &cond, nullptr);
    CHECK(g && pat_contextual(g));
    if (g) {
        pat_context ctx = { .raw = DETAIL, .len = strlen(DETAIL), .first = PRIMARY,
                            .first_len = strlen(PRIMARY), .open = true, .scratch = &scratch };
        size_t before = arena_bytes(&scratch);
        CHECK(pat_test(g, &ctx, nullptr));
        ctx.first = nullptr;
        ctx.first_len = 0;
        CHECK(!pat_test(g, &ctx, nullptr));
        CHECK_U64(arena_bytes(&scratch), before);
    }
done:
    arena_free(&scratch);
    arena_free(&mem);
}

void suite_parser_log(void)
{
    test_run("parser-log/syslog-priority", test_syslog_severity);
    test_run("parser-log/line-classifiers", test_log_probes);
    test_run("parser-log/context", test_log_context);
    test_run("parser-log/compiled-guards", test_log_guards);
}
