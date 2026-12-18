#include <string.h>

#include "multiline.h"
#include "suites.h"
#include "test.h"
#include "util.h"

static void classify_all(const multiline_rule *r, const char *const *lines, size_t count,
                         char *out)
{
    const char *first     = nullptr;
    size_t      first_len = 0;
    buf         group = { 0 };

    for (size_t i = 0; i < count; i++) {
        size_t           len = strlen(lines[i]);
        multiline_action a   = multiline_classify(r, first, first_len, lines[i], len);
        switch (a) {
        case ML_START:
            out[i]    = '[';
            first     = lines[i];
            first_len = len;
            if (r->mode == ML_PYTHON) {
                buf_reset(&group);
                CHECK(buf_append(&group, first, len) == 0);
            }
            break;
        case ML_CONTINUE:
            out[i] = '+';
            if (r->mode == ML_PYTHON) {
                CHECK(buf_putc(&group, '\n') == 0);
                CHECK(buf_append(&group, lines[i], len) == 0);
                first     = group.p;
                first_len = group.len;
            }
            break;
        case ML_END:
        case ML_SINGLE:
            out[i]    = a == ML_END ? ']' : '=';
            first     = nullptr;
            first_len = 0;
            break;
        }
    }
    buf_free(&group);
    out[count] = '\0';
}

#define CHECK_SHAPE(rule, lines, want)                            \
    do {                                                          \
        char shape_[64];                                          \
        classify_all((rule), (lines), _Countof(lines), shape_); \
        CHECK_STR(shape_, (want));                                \
    } while (0)

static void test_crlf_does_not_change_the_shape(void)
{
    static const char *const PY[] = {
        "Traceback (most recent call last):\r",
        "  File \"/app/t.py\", line 2, in <module>\r",
        "    1/0\r",
        "    ~^~\r",
        "ZeroDivisionError: division by zero\r",
        "\r",
        "During handling of the above exception, another exception occurred:\r",
        "\r",
        "Traceback (most recent call last):\r",
        "  File \"/app/t.py\", line 4, in <module>\r",
        "    raise ValueError(\"bad\")\r",
        "ValueError: bad\r",
        "serving on :8080\r",
    };
    multiline_rule py = { .mode = ML_PYTHON };
    CHECK_SHAPE(&py, PY, "[+++++++++++[");

    static const char *const NODE[] = {
        "Error: ENOENT: no such file or directory, open '/does-not-exist'\r",
        "    at Object.openSync (node:fs:560:18)\r",
        "    at process.processTimers (node:internal/timers:521:7) {\r",
        "  errno: -2,\r",
        "  code: 'ENOENT',\r",
        "  syscall: 'open',\r",
        "  path: '/does-not-exist'\r",
        "}\r",
        "handled hello 2 for customer cust-2\r",
    };
    multiline_rule node = { .mode = ML_NODE };
    CHECK_SHAPE(&node, NODE, "[++++++][");

    static const char *const GO[] = {
        "2026/08/21 09:00:00 http: panic serving 127.0.0.1:52134: boom\r",
        "goroutine 7 [running]:\r",
        "net/http.(*conn).serve.func1()\r",
        "\t/usr/local/go/src/net/http/server.go:1854 +0xbf\r",
        "panic({0x104d40, 0x11f950})\r",
        "\t/usr/local/go/src/runtime/panic.go:890 +0x263\r",
        "main.handler({0x11fca8?, 0xc000164000?}, 0x14?)\r",
        "\t/app/main.go:10 +0x2d\r",
        "2026/08/21 09:00:01 GET /ok 200\r",
    };
    multiline_rule go = { .mode = ML_GO };
    CHECK_SHAPE(&go, GO, "[+++++++[");

    static const char *const IND[] = { "first event\r", "  detail\r", "second event\r" };
    multiline_rule           ind    = { .mode = ML_INDENTED };
    CHECK_SHAPE(&ind, IND, "[+[");
}

static void test_none_never_joins(void)
{
    static const char *const LINES[] = { "a", "  indented", "b" };
    multiline_rule           r       = { .mode = ML_NONE };
    CHECK_SHAPE(&r, LINES, "[[[");
}

static void test_indented(void)
{
    static const char *const LINES[] = {
        "first event", "  detail", "\ttab detail", "second event", "  detail",
    };
    multiline_rule r = { .mode = ML_INDENTED };
    CHECK_SHAPE(&r, LINES, "[++[+");
}

static void test_java_stack_trace(void)
{
    static const char *const LINES[] = {
        "ERROR something failed",
        "java.lang.RuntimeException: boom",
        "\tat com.example.A.run(A.java:12)",
        "\tat com.example.B.go(B.java:44)",
        "Caused by: java.io.IOException: disk",
        "\tat com.example.C.read(C.java:9)",
        "... 23 more",
        "INFO recovered",
    };
    multiline_rule r = { .mode = ML_JAVA };
    CHECK_SHAPE(&r, LINES, "[[+++++[");
}

static void test_java_stack_trace_with_timestamps(void)
{
    static const char *const LINES[] = {
        "2026-08-22T10:24:14.660Z ERROR 1 --- [log-noise] LogNoise : order 110 failed",
        "java.lang.IllegalStateException: reservation failed for order 110",
        "\tat dev.logagent.logdemo.LogNoise.reserve(LogNoise.java:56)",
        "Caused by: java.lang.IllegalStateException: stock went negative",
        "\tat dev.logagent.logdemo.LogNoise.debitStock(LogNoise.java:61)",
        "... 2 common frames omitted",
        "2026-08-22T10:24:15.661Z  INFO 1 --- [log-noise] LogNoise : order 111 accepted",
    };
    multiline_rule r = { .mode = ML_JAVA };
    CHECK_SHAPE(&r, LINES, "[+++++[");
}

static void test_java_untimestamped_event_uses_indentation(void)
{
    static const char *const LINES[] = {
        "Exception in thread \"main\" java.lang.IllegalStateException: boom",
        "\tat com.example.A.run(A.java:12)",
        "some unrelated line",
    };
    multiline_rule r = { .mode = ML_JAVA };
    CHECK_SHAPE(&r, LINES, "[+[");
}

static void test_go_without_a_panic(void)
{
    static const char *const LINES[] = {
        "just a log line",
        "  an indented continuation",
        "another line",
        "main.something()",
    };
    multiline_rule r = { .mode = ML_GO };
    CHECK_SHAPE(&r, LINES, "[+[[");
}

static void test_go_two_panics(void)
{
    static const char *const LINES[] = {
        "panic: first",
        "",
        "goroutine 1 [running]:",
        "fatal error: second",
        "\t/app/main.go:9 +0x1d",
    };
    multiline_rule r = { .mode = ML_GO };
    CHECK_SHAPE(&r, LINES, "[++[+");
}

static void test_python_traceback(void)
{
    static const char *const LINES[] = {
        "Traceback (most recent call last):",
        "  File \"app.py\", line 3, in <module>",
        "    raise ValueError(\"boom\")",
        "ValueError: boom",
        "next line",
    };
    multiline_rule r = { .mode = ML_PYTHON };
    CHECK_SHAPE(&r, LINES, "[+++[");
}

static void test_python_chained_traceback(void)
{
    static const char *const LINES[] = {
        "Traceback (most recent call last):",
        "  File \"/app/t.py\", line 2, in <module>",
        "    1/0",
        "    ~^~",
        "ZeroDivisionError: division by zero",
        "",
        "During handling of the above exception, another exception occurred:",
        "",
        "Traceback (most recent call last):",
        "  File \"/app/t.py\", line 4, in <module>",
        "    raise ValueError(\"bad\")",
        "ValueError: bad",
        "serving on :8080",
    };
    multiline_rule r = { .mode = ML_PYTHON };
    CHECK_SHAPE(&r, LINES, "[+++++++++++[");
}

static void test_python_independent_tracebacks(void)
{
    static const char *const LINES[] = {
        "Traceback (most recent call last):",
        "  File \"client.py\", line 3",
        "requests.exceptions.HTTPError: 503",
        "Traceback (most recent call last):",
        "  File \"other.py\", line 7",
        "app.errors.DatabaseError: connection refused",
        "Traceback (most recent call last):",
        "  File \"driver.py\", line 3",
        "MyModule.OOPS: failed",
        "INFO:root:resumed",
    };
    multiline_rule r = { .mode = ML_PYTHON };
    CHECK_SHAPE(&r, LINES, "[++[++[++[");

    static const char *const AFTER[] = {
        "Traceback (most recent call last):\r",
        "  File \"app.py\", line 1\r",
        "  File \"client.py\", line 3\r",
        "requests.exceptions.HTTPError: 503\r",
        "\r",
        "  File \"other.py\", line 7\r",
        "SyntaxError: invalid syntax\r",
        "Ready\r",
        "Info: started\r",
    };
    CHECK_SHAPE(&r, AFTER, "[++++[+[[");

    static const char *const CODE[] = {
        "Traceback (most recent call last):",
        "  File \"app.py\", line 1",
        "    {\"foo\": \"bar\"}",
        "TypeError: invalid operand",
        "The above exception was the direct cause of the following exception:",
        "  \t\r",
        "Traceback (most recent call last):",
        "  File \"other.py\", line 7",
        "RuntimeError: failed",
        "    {\"msg\":\"independent\"}",
    };
    CHECK_SHAPE(&r, CODE, "[++++++++=");
}

static void test_python_levels_are_not_exceptions(void)
{
    static const char *const LINES[] = {
        "Traceback (most recent call last):",
        "  File \"app.py\", line 3, in <module>",
        "    raise ValueError(\"boom\")",
        "ValueError: boom",
        "INFO:root:request handled",
        "WARNING:root:slow",
        "INFO:     Started server process [1]",
    };
    multiline_rule r = { .mode = ML_PYTHON };
    CHECK_SHAPE(&r, LINES, "[+++[[[");
}

static void test_python_syntax_error_block(void)
{
    static const char *const LINES[] = {
        "unrelated startup message",
        "  File \"/app/t.py\", line 1",
        "    def f(:",
        "          ^",
        "SyntaxError: invalid syntax",
        "next line",
    };
    multiline_rule r = { .mode = ML_PYTHON };
    CHECK_SHAPE(&r, LINES, "[[+++[");
}

static void test_go_recovered_panic(void)
{
    static const char *const LINES[] = {
        "2026/08/21 09:00:00 http: panic serving 127.0.0.1:52134: boom",
        "goroutine 7 [running]:",
        "net/http.(*conn).serve.func1()",
        "\t/usr/local/go/src/net/http/server.go:1854 +0xbf",
        "panic({0x104d40, 0x11f950})",
        "\t/usr/local/go/src/runtime/panic.go:890 +0x263",
        "main.handler({0x11fca8?, 0xc000164000?}, 0x14?)",
        "\t/app/main.go:10 +0x2d",
        "2026/08/21 09:00:01 GET /ok 200",
    };
    multiline_rule r = { .mode = ML_GO };
    CHECK_SHAPE(&r, LINES, "[+++++++[");
}

static void test_go_sigquit_dump(void)
{
    static const char *const LINES[] = {
        "SIGQUIT: quit",
        "goroutine 1 [running]:",
        "main.main()",
        "\t/app/main.go:12 +0x1d",
    };
    multiline_rule r = { .mode = ML_GO };
    CHECK_SHAPE(&r, LINES, "[+++");
}

static void test_python_without_traceback(void)
{
    static const char *const LINES[] = { "plain line", "  continued", "another" };
    multiline_rule           r       = { .mode = ML_PYTHON };
    CHECK_SHAPE(&r, LINES, "[+[");
}

static void test_go_panic(void)
{
    static const char *const LINES[] = {
        "panic: runtime error: index out of range",
        "",
        "goroutine 1 [running]:",
        "main.main()",
        "\t/app/main.go:12 +0x1d",
        "exit status 2",
        "server listening",
    };
    multiline_rule r = { .mode = ML_GO };
    CHECK_SHAPE(&r, LINES, "[++++][");
}

static void test_go_evidence(void)
{
    CHECK(multiline_go_evidence("panic: boom", 11));
    const char *fe = "fatal error: concurrent map writes";
    CHECK(multiline_go_evidence(fe, strlen(fe)));
    CHECK(multiline_go_evidence("SIGQUIT: quit", 13));
    CHECK(multiline_go_evidence("SIGSEGV: segmentation violation", 31));
    CHECK(!multiline_go_evidence("SIGNAL: ready", 13));
    const char *sig = "[signal SIGSEGV: segmentation violation code=0x1 addr=0x0]";
    CHECK(multiline_go_evidence(sig, strlen(sig)));
    CHECK(multiline_go_evidence("runtime: out of memory", 22));

    CHECK(!multiline_go_evidence("goroutine 1 [running]:", 22));
    CHECK(!multiline_go_evidence("Error: boom", 11));
    const char *ts = "2026-08-25 10:00:00 panic in module";
    CHECK(!multiline_go_evidence(ts, strlen(ts)));
    const char *pr = "panicking prose without the colon";
    CHECK(!multiline_go_evidence(pr, strlen(pr)));
}

static void test_go_dump_within(void)
{
    const char *crash = "2026/08/25 10:00:00 starting\npanic: boom\n\ngoroutine 1 [running]:\n"
                        "main.main()";
    CHECK(multiline_go_dump_within(crash, strlen(crash)));
    const char *fatal = "ts=1 INFO up\nfatal error: all goroutines are asleep - deadlock!\n\n"
                        "goroutine 1 [chan receive]:";
    CHECK(multiline_go_dump_within(fatal, strlen(fatal)));

    const char *said = "2026/08/25 10:00:02 recovered\npanic: handled, carrying on";
    CHECK(!multiline_go_dump_within(said, strlen(said)));
    const char *back = "x\ngoroutine 7 [select]:\npanic: later";
    CHECK(!multiline_go_dump_within(back, strlen(back)));
    const char *head = "panic: boom\ngoroutine 1 [running]:";
    CHECK(!multiline_go_dump_within(head, strlen(head)));
    const char *word = "a\npanic: boom\ngoroutine leak suspected";
    CHECK(!multiline_go_dump_within(word, strlen(word)));
    CHECK(!multiline_go_dump_within("", 0));
}

static void test_postgres_mode(void)
{
    multiline_rule r = { .mode = ML_POSTGRES };
    const char *err = "2026-09-07 11:03:55.845 UTC [81] ERROR:  duplicate key value";
    const char *det = "2026-09-07 11:03:55.845 UTC [81] DETAIL:  Key (id)=(1) already exists.";
    const char *other = "2026-09-07 11:03:55.845 UTC [92] DETAIL:  another backend";
    const char *stm = "2026-09-07 11:03:55.845 UTC [81] STATEMENT:  insert into users values (1)";
    const char *log = "2026-09-07 11:03:55.846 UTC [81] LOG:  duration: 0.176 ms  statement: select 1";
    const char *tab = "\t from users";
    const char *pgp = "2026-09-07 11:05:10.946: main pid 166: DETAIL:  memcache blocks :64";
    const char *pro = "PostgreSQL init process complete; ready for start up.";
    CHECK(multiline_classify(&r, err, strlen(err), det, strlen(det)) == ML_CONTINUE);
    CHECK(multiline_classify(&r, err, strlen(err), other, strlen(other)) == ML_START);
    CHECK(multiline_classify(&r, err, strlen(err), stm, strlen(stm)) == ML_CONTINUE);
    CHECK(multiline_classify(&r, err, strlen(err), log, strlen(log)) == ML_START);
    CHECK(multiline_classify(&r, log, strlen(log), tab, strlen(tab)) == ML_CONTINUE);
    CHECK(multiline_classify(&r, log, strlen(log), pgp, strlen(pgp)) == ML_CONTINUE);
    CHECK(multiline_classify(&r, log, strlen(log), pro, strlen(pro)) == ML_START);
    CHECK(multiline_classify(&r, pro, strlen(pro), err, strlen(err)) == ML_START);
    CHECK(multiline_classify(&r, pro, strlen(pro), det, strlen(det)) == ML_START);

    CHECK(multiline_postgres_evidence(err, strlen(err)));
    CHECK(multiline_postgres_evidence(det, strlen(det)));
    CHECK(multiline_postgres_evidence(pgp, strlen(pgp)));
    CHECK(!multiline_postgres_evidence(pro, strlen(pro)));
    CHECK(!multiline_postgres_evidence(tab, strlen(tab)));
    const char *dated = "2026-09-07 11:03:55 hello: world";
    CHECK(!multiline_postgres_evidence(dated, strlen(dated)));
    const char *spring = "2026-08-24 09:55:33.242  INFO 1 --- [main] d.l.LogNoise : order accepted";
    CHECK(!multiline_postgres_evidence(spring, strlen(spring)));

    multiline_mode m;
    CHECK(multiline_mode_from_name("postgres", &m) && m == ML_POSTGRES);
}

static void test_timestamp_mode(void)
{
    static const char *const LINES[] = {
        "2026-08-21T09:00:00Z starting",
        "  continuation without a timestamp",
        "still no timestamp",
        "2026/08/21 09:00:01 next",
        "09:00:02 also next",
        "[2026-08-21 09:00:03] bracketed",
        "Aug 21 09:00:04 syslog style",
        "no timestamp here",
    };
    multiline_rule r = { .mode = ML_TIMESTAMP };
    CHECK_SHAPE(&r, LINES, "[++[[[[+");

    static const char *const DATES[] = {
        "2024-02-29 valid leap day", "2026-02-29 invalid leap day", "2026-01/03 mixed",
        "2026-12-123456 order", "2026-04-31 invalid date", "2026-00-01 no month",
        "May 2027 schedule", "Dec 32 no such day", "03:61:22 not a clock",
        "23:59:60 leap second", "24:00:01 invalid hour", "03:04:05678 identifier",
        "[2026/12/18 00:00:00] valid", "Jul  3 12:34:56 system log",
    };
    CHECK_SHAPE(&r, DATES, "[++++++++[++[[");
}

static void test_pattern_start(void)
{
    static const char *const LINES[] = {
        "2026-08-21 first", "  more", "trailing text", "2026-08-22 second",
    };
    multiline_rule r = {
        .mode  = ML_PATTERN,
        .start = "[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] *",
    };
    CHECK_SHAPE(&r, LINES, "[++[");
}

static void test_pattern_continuation(void)
{
    static const char *const LINES[] = { "event one", "> detail", "> more", "event two" };
    multiline_rule           r       = { .mode = ML_PATTERN, .cont = "> *" };
    CHECK_SHAPE(&r, LINES, "[++[");
}

static void test_start_wins_over_continuation(void)
{
    static const char *const LINES[] = { "BEGIN a", "> x", "BEGIN b" };
    multiline_rule           r       = { .mode = ML_PATTERN, .start = "BEGIN *", .cont = "> *" };
    CHECK_SHAPE(&r, LINES, "[+[");
}

static void test_no_open_group_always_starts(void)
{
    multiline_rule r = { .mode = ML_JAVA };
    CHECK(multiline_classify(&r, nullptr, 0, "\tat com.example.A", 17) == ML_START);
}

static void test_mode_names(void)
{
    multiline_mode m;
    CHECK(multiline_mode_from_name("java", &m) && m == ML_JAVA);
    CHECK(multiline_mode_from_name("none", &m) && m == ML_NONE);
    CHECK(multiline_mode_from_name("timestamp", &m) && m == ML_TIMESTAMP);
    CHECK(!multiline_mode_from_name("Java", &m));
    CHECK(!multiline_mode_from_name("regex", &m));
    CHECK(multiline_mode_from_name("python", &m) && m == ML_PYTHON);
    CHECK(multiline_mode_from_name("pattern", &m) && m == ML_PATTERN);

    multiline_rule off = { .mode = ML_NONE };
    multiline_rule on  = { .mode = ML_INDENTED };
    CHECK(!multiline_active(nullptr));
    CHECK(!multiline_active(&off));
    CHECK(multiline_active(&on));
}

static void test_node_mode(void)
{
    multiline_rule r = { .mode = ML_NODE };

    const char *head  = "Error: reservation failed for the current order";
    const char *frame = "    at u (.next/server/app/api/boom/route.js:1:618)";
    const char *prose = "handled hello 1 for customer cust-1";

    CHECK(multiline_classify(&r, nullptr, 0, head, strlen(head)) == ML_START);
    CHECK(multiline_classify(&r, head, strlen(head), frame, strlen(frame)) == ML_CONTINUE);
    CHECK(multiline_classify(&r, head, strlen(head), prose, strlen(prose)) == ML_START);

    const char *dump[] = {
        "Error: ENOENT: no such file or directory, open '/does-not-exist'",
        "    at Object.openSync (node:fs:560:18)",
        "    at process.processTimers (node:internal/timers:521:7) {",
        "  errno: -2,",
        "  code: 'ENOENT',",
        "  syscall: 'open',",
        "  path: '/does-not-exist'",
        "}",
        "handled hello 2 for customer cust-2",
    };
    CHECK_SHAPE(&r, dump, "[++++++][");

    const char *pino[] = {
        "[20:18:42.698] INFO (1): order accepted",
        "    order: 1999",
        "info: shipment 1999 scheduled",
        "  stray: indent",
        "}",
    };
    CHECK_SHAPE(&r, pino, "[+[[[");

    CHECK(multiline_node_evidence(head, strlen(head)));
    CHECK(multiline_node_evidence("TypeError: no", 13));
    CHECK(line_error_led("Error:", 6));
    CHECK(!line_error_led("Error", 5));
    char name[52];
    memset(name, 'A', sizeof(name));
    name[0] = ' ';
    memcpy(name + 43, "Error:", 6);
    CHECK(line_error_led(name, 49));
    memcpy(name + 44, "Error:", 6);
    CHECK(!line_error_led(name, 50));
    CHECK(multiline_node_evidence(frame, strlen(frame)));
    CHECK(!multiline_node_evidence(prose, strlen(prose)));

    const char *clock = "[20:18:42.698] INFO (1): order accepted";
    CHECK(multiline_node_evidence(clock, strlen(clock)));
    CHECK(!multiline_node_evidence("[Nest] 1  - LOG [App] started", 29));
    CHECK(!multiline_node_evidence("[20:18:42.698] info lower", 25));

    const char *coded = "TypeError [ERR_INVALID_ARG_TYPE]: The \"path\" argument must be a string";
    CHECK(multiline_node_evidence(coded, strlen(coded)));
    CHECK(!multiline_node_evidence("TypeError [not a code]: x", 25));

    const char *klog = "E0824 20:11:01.123456       1 aggregator.go:1] failed";
    CHECK(multiline_klog_evidence(klog, strlen(klog)));
    CHECK(!multiline_klog_evidence("Imports were fine today", 23));
    CHECK(!multiline_klog_evidence("I08 4 short", 11));
    CHECK(!multiline_klog_evidence("E1001 payment failed", 20));
    CHECK(!multiline_node_evidence("at the end of the day", 21));
}

static void test_json_line_is_never_a_continuation(void)
{
    multiline_rule ts = { .mode = ML_TIMESTAMP };
    const char    *head = "2026-08-30T17:22:02.029875Z\tinfo\tEnvoy proxy is ready";
    size_t         hlen = strlen(head);

    const char *acc = "{\"method\":\"GET\",\"path\":\"/ok\",\"status\":200}";
    CHECK(multiline_classify(&ts, head, hlen, acc, strlen(acc)) == ML_SINGLE);
    CHECK(multiline_classify(&ts, nullptr, 0, acc, strlen(acc)) == ML_SINGLE);

    const char *pad = "  {\"a\":1}  ";
    CHECK(multiline_classify(&ts, head, hlen, pad, strlen(pad)) == ML_SINGLE);
    const char *empty = " { \t }\r";
    CHECK(multiline_classify(&ts, head, hlen, empty, strlen(empty)) == ML_SINGLE);
    const char *map = "  {key: value}";
    CHECK(multiline_classify(&ts, head, hlen, map, strlen(map)) == ML_START);
    const char *detail = "  at location:1";
    CHECK(multiline_classify(&ts, map, strlen(map), detail, strlen(detail)) == ML_CONTINUE);

    const char *open = "{";
    CHECK(multiline_classify(&ts, head, hlen, open, 1) == ML_CONTINUE);
    const char *field = "  \"method\": \"GET\",";
    CHECK(multiline_classify(&ts, head, hlen, field, strlen(field)) == ML_CONTINUE);

    const char *plain = "    at com.example.Thing.run(Thing.java:42)";
    CHECK(multiline_classify(&ts, head, hlen, plain, strlen(plain)) == ML_CONTINUE);
}

void suite_multiline(void)
{
    test_run("multiline/json-line-never-continues", test_json_line_is_never_a_continuation);
    test_run("multiline/node-mode", test_node_mode);
    test_run("multiline/postgres-mode", test_postgres_mode);
    test_run("multiline/crlf-does-not-change-the-shape",
             test_crlf_does_not_change_the_shape);
    test_run("multiline/none", test_none_never_joins);
    test_run("multiline/indented", test_indented);
    test_run("multiline/java", test_java_stack_trace);
    test_run("multiline/python-chained", test_python_chained_traceback);
    test_run("multiline/python-independent", test_python_independent_tracebacks);
    test_run("multiline/python-syntax-error", test_python_syntax_error_block);
    test_run("multiline/python-levels-not-exceptions", test_python_levels_are_not_exceptions);
    test_run("multiline/go-recovered-panic", test_go_recovered_panic);
    test_run("multiline/go-sigquit", test_go_sigquit_dump);
    test_run("multiline/java-timestamped", test_java_stack_trace_with_timestamps);
    test_run("multiline/java-untimestamped", test_java_untimestamped_event_uses_indentation);
    test_run("multiline/python", test_python_traceback);
    test_run("multiline/python-plain", test_python_without_traceback);
    test_run("multiline/go", test_go_panic);
    test_run("multiline/go-plain", test_go_without_a_panic);
    test_run("multiline/go-two-panics", test_go_two_panics);
    test_run("multiline/go-evidence", test_go_evidence);
    test_run("multiline/go-dump-within", test_go_dump_within);
    test_run("multiline/timestamp", test_timestamp_mode);
    test_run("multiline/pattern-start", test_pattern_start);
    test_run("multiline/pattern-continuation", test_pattern_continuation);
    test_run("multiline/start-wins", test_start_wins_over_continuation);
    test_run("multiline/no-group-starts", test_no_open_group_always_starts);
    test_run("multiline/mode-names", test_mode_names);
}
