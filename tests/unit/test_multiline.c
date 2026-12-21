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

    static const char *const REPEATED[] = {
        "2024-02-29", "[2024-02-29 12:00:00]", "2024-02-2900 id", "2024-02-30",
        "2024-02-29T12:01:00Z", "2024/02/29", "<2024/02/29>", "2024/02/290",
        "2023/02/29", "2024/02-29", "2024/02/2", "2024/02/29 again",
    };
    CHECK_SHAPE(&r, REPEATED, "[[++[[[++++[");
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

typedef struct {
    multiline_mode   mode;
    const char      *group;
    const char      *line;
    multiline_action explicit_action;
    multiline_action auto_action;
} boundary_case;

// Auto has already selected a mode for the stream. Give both classifiers the
// same input, including the distinction between an empty group and no group.
static void check_boundaries(const boundary_case *cases, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        const boundary_case *c = &cases[i];
        multiline_rule r = { .mode = c->mode };
        size_t n = c->group ? strlen(c->group) : 0;
        size_t head = c->group ? strcspn(c->group, "\n") : 0;
        size_t len = strlen(c->line);
        multiline_action explicit_action = multiline_classify(&r, c->group, head, c->line, len);
        multiline_action auto_action =
            multiline_classify_auto(c->mode, c->group, head, n, c->line, len);
        // A blocked sink can cause the same boundary to be examined again.
        // Reuse each classifier's own memo on the retry.
        multiline_panic native = ML_PANIC_UNCHECKED, automatic = ML_PANIC_UNCHECKED;
        for (unsigned attempt = 0; attempt < 2; attempt++) {
            CHECK(multiline_classify_cached(&r, c->group, head, c->line, len, &native) ==
                  explicit_action);
            CHECK(multiline_classify_auto_cached(c->mode, c->group, head, n, c->line, len,
                                                 &automatic) == auto_action);
        }
        test_checks++;
        if (explicit_action != c->explicit_action || auto_action != c->auto_action)
            test_failf(__FILE__, __LINE__,
                       "case %zu, mode %d, group <%s>, line <%s>: explicit/auto %d/%d, want %d/%d",
                       i, (int)c->mode, c->group ? c->group : "(none)", c->line,
                       (int)explicit_action, (int)auto_action, (int)c->explicit_action,
                       (int)c->auto_action);
    }
}

static void test_stack_boundaries(void)
{
    static const char PANIC[] = "panic: out of bounds";
    static const char ERROR[] = "RangeError [ERR_OUT_OF_RANGE]: bad offset";
    static const boundary_case CASES[] = {
        { ML_GO, nullptr, "exit status 1", ML_START, ML_START },
        { ML_GO, PANIC, "exit status 1\r", ML_END, ML_END },
        { ML_GO, PANIC, "exit status", ML_CONTINUE, ML_CONTINUE },
        { ML_GO, PANIC, "SIGILL: illegal instruction", ML_START, ML_START },
        { ML_GO, PANIC, "[signal SIGFPE: divide by zero]", ML_CONTINUE, ML_CONTINUE },
        { ML_GO, "trace", "created by example.run in goroutine 8", ML_CONTINUE, ML_CONTINUE },
        { ML_GO, "trace", "created bytes", ML_START, ML_START },
        { ML_GO, "http: panic serving client", "main.run(\r", ML_START, ML_START },
        { ML_GO, "http: panic serving client", "main.run()\r", ML_CONTINUE, ML_CONTINUE },
        { ML_GO, "http: panic serving client", "_worker.run()", ML_CONTINUE, ML_CONTINUE },
        { ML_GO, "http: panic serving client", "1234.run()", ML_START, ML_START },
        { ML_GO, "http: panic serving client", "[test]()", ML_START, ML_START },
        { ML_GO, "request completed", "main.run()", ML_START, ML_START },
        { ML_NODE, nullptr, "}", ML_START, ML_START },
        { ML_NODE, ERROR, "}\r", ML_END, ML_END },
        { ML_NODE, ERROR, "  }", ML_CONTINUE, ML_CONTINUE },
        { ML_NODE, ERROR, "} trailing text", ML_START, ML_START },
        { ML_NODE, "RangeError [ERR-BAD]: invalid", "}", ML_START, ML_START },
        { ML_NODE, "console.trace", "\tat f (x:1:2)", ML_CONTINUE, ML_CONTINUE },
        { ML_NODE, "console.trace", "\tat ", ML_START, ML_START },
        { ML_NODE, "console.trace", "at f (x:1:2)", ML_START, ML_START },
        { ML_NODE, "[10:00:00.002] WARN", "\tport: 80", ML_CONTINUE, ML_CONTINUE },
        { ML_NODE, "[10:00:00.02] WARN", "\tport: 80", ML_START, ML_START },
        { ML_NODE, "[10:00:00,002] WARN", "\tport: 80", ML_START, ML_START },
        { ML_NODE, "[10:00:00.0x2] WARN", "\tport: 80", ML_START, ML_START },
        { ML_NODE, "[10:00:00.002] warn", "\tport: 80", ML_START, ML_START },
        { ML_NODE, "[10:00:00.002] WARN", "  {\"id\":1}", ML_SINGLE, ML_SINGLE },
        { ML_AUTO, "plain", "    detail", ML_START, ML_START },
        { ML_PATTERN, "plain", "    detail", ML_START, ML_START },
        { ML_NONE, "plain", "    detail", ML_START, ML_START },
        { ML_TIMESTAMP, nullptr, "", ML_START, ML_START },
        { ML_TIMESTAMP, "", "more", ML_CONTINUE, ML_CONTINUE },
        { ML_TIMESTAMP, ERROR, "}", ML_CONTINUE, ML_END },
        { ML_TIMESTAMP, ERROR, "recovered", ML_CONTINUE, ML_START },
        { ML_TIMESTAMP, ERROR, "  detail", ML_CONTINUE, ML_CONTINUE },
        { ML_TIMESTAMP, "12:01:02 [critical] failed", ERROR, ML_CONTINUE, ML_CONTINUE },
        { ML_TIMESTAMP, "12:01:02 [warn] failed", ERROR, ML_CONTINUE, ML_START },
        { ML_TIMESTAMP, "12:01:02 [2] started", ERROR, ML_CONTINUE, ML_START },
        { ML_TIMESTAMP, "12:01:02 failed:\r", ERROR, ML_CONTINUE, ML_CONTINUE },
        { ML_TIMESTAMP, "12:01:02 ERROR failed\n  details", ERROR, ML_CONTINUE, ML_START },
        { ML_TIMESTAMP, "12:01:02 ready", "May   ", ML_CONTINUE, ML_CONTINUE },
        { ML_TIMESTAMP, "12:01:02 ready", "Jun xx", ML_CONTINUE, ML_CONTINUE },
        { ML_TIMESTAMP, "12:01:02 ready", "Jun  1 ready", ML_START, ML_START },
        { ML_TIMESTAMP, "12:01:02 failed\n  File \"app.py\", line 2", "    {}",
          ML_SINGLE, ML_CONTINUE },
        { ML_TIMESTAMP, "12:01:02 failed\n  File \"app.py\", line 2\r", "    {\"k\":1}\r",
          ML_SINGLE, ML_CONTINUE },
        { ML_TIMESTAMP, "12:01:02 failed\n  File \"app.py\", line 2\n    code()", "    {}",
          ML_SINGLE, ML_SINGLE },
        { ML_TIMESTAMP, "12:01:02 failed\n  File \"app.py\", line 2\n    f()\n    ^~~",
          "TypeError: bad input", ML_CONTINUE, ML_CONTINUE },
        { ML_TIMESTAMP, "12:01:02 failed\nTraceback (most recent call last):",
          "TypeError: bad input", ML_CONTINUE, ML_CONTINUE },
        { ML_TIMESTAMP, "12:01:02 ready\n  File \"app.py\", line 2\nfinished",
          "TypeError: new failure", ML_CONTINUE, ML_START },
        { ML_GO, PANIC, ERROR, ML_CONTINUE, ML_START },
    };
    check_boundaries(CASES, _Countof(CASES));
}

static void test_auto_access_boundaries(void)
{
#define NGINX "192.0.2.1 - user [21/Dec/2026:03:04:05 +0000] \"GET / HTTP/1.1\" "
#define PROXY "haproxy[5]: 192.0.2.1:12 [21/Dec/2026:03:04:05.001] f b/s "
#define ENVOY "[2026-12-21T03:04:05.001Z] "
    static const char HEAD[] = "12:34:56 proxy started";
    static const boundary_case CASES[] = {
        { ML_TIMESTAMP, nullptr, NGINX "204 -", ML_START, ML_SINGLE },
        { ML_TIMESTAMP, HEAD, NGINX "200 1\r", ML_CONTINUE, ML_SINGLE },
        { ML_TIMESTAMP, HEAD, NGINX "20 1", ML_CONTINUE, ML_CONTINUE },
        { ML_TIMESTAMP, HEAD, NGINX "200 1ms", ML_CONTINUE, ML_CONTINUE },
        { ML_TIMESTAMP, HEAD, "\t" NGINX "200 1", ML_CONTINUE, ML_CONTINUE },
        { ML_GO, "panic: bad proxy", NGINX "400 32", ML_CONTINUE, ML_SINGLE },
        { ML_GO, "panic: bad proxy", PROXY "0/1/2 +53\r", ML_CONTINUE, ML_SINGLE },
        { ML_GO, "panic: bad proxy", "fe80::1:3 [21/Dec/2026:03:04:05.001] f b/s 0/1/2 4",
          ML_CONTINUE, ML_SINGLE },
        { ML_TIMESTAMP, HEAD, "::1:3 [21/Dec/2026:03:04:05.001] f b/s 0/1/2 4",
          ML_CONTINUE, ML_SINGLE },
        { ML_TIMESTAMP, HEAD, PROXY "0/0/1/2/3 502 1", ML_CONTINUE, ML_SINGLE },
        { ML_TIMESTAMP, HEAD, PROXY "0/0/1/2/3 -1 0", ML_CONTINUE, ML_SINGLE },
        { ML_TIMESTAMP, HEAD, PROXY "0/0/1/2/3 502", ML_CONTINUE, ML_CONTINUE },
        { ML_TIMESTAMP, HEAD, PROXY "0/1/2/3 502 1", ML_CONTINUE, ML_CONTINUE },
        { ML_TIMESTAMP, HEAD, ENVOY "\"GET / HTTP/2\" 200 -", ML_START, ML_SINGLE },
        { ML_TIMESTAMP, HEAD, "[2026-12-21t03:04:05z] \"GET / HTTP/2\" 200 -",
          ML_START, ML_SINGLE },
        { ML_GO, "panic: bad proxy", "[2026-12-21 03:04:05Z] \"GET / HTTP/2\" 200 -",
          ML_START, ML_SINGLE },
        { ML_TIMESTAMP, HEAD, "[2026-12-21 03:04:05Z][42][warning][config] details",
          ML_START, ML_START },
        { ML_TIMESTAMP, HEAD, ENVOY "\"GET /a\\\"b HTTP/2\" 404 -\r", ML_START, ML_SINGLE },
        { ML_TIMESTAMP, HEAD, ENVOY "\"-\" 000 UF", ML_START, ML_SINGLE },
        { ML_TIMESTAMP, HEAD, ENVOY "\"GET / HTTP/2\" 20 -", ML_START, ML_SINGLE },
        { ML_TIMESTAMP, HEAD, ENVOY "\"GET / HTTP/2\" \"500\"", ML_START, ML_SINGLE },
        { ML_TIMESTAMP, HEAD, ENVOY "\"GET / HTTP/2\" [500]", ML_START, ML_SINGLE },
        { ML_TIMESTAMP, HEAD, ENVOY "\"GET / HTTP/2 200 -", ML_START, ML_START },
        { ML_TIMESTAMP, HEAD, ENVOY "\"GET / HTTP/2\" 2xx -", ML_START, ML_START },
        { ML_TIMESTAMP, HEAD, ENVOY "[info] listener ready", ML_START, ML_START },
        { ML_INDENTED, nullptr, ENVOY "\"- - -\" 0 UF", ML_START, ML_SINGLE },
    };
#undef ENVOY
#undef PROXY
#undef NGINX
    check_boundaries(CASES, _Countof(CASES));
}

static void test_auto_klog_and_bracket_boundaries(void)
{
#define KLOG "W1201 03:04:05.123456 listener.go:42] "
    static const char BLOCK[] = KLOG "\"failed\" detail=<\r";
    static const char PANIC[] = "panic: timeout";
    static const boundary_case CASES[] = {
        { ML_INDENTED, BLOCK, "\t{}\r", ML_SINGLE, ML_CONTINUE },
        { ML_INDENTED, BLOCK, "  {}\r", ML_SINGLE, ML_SINGLE },
        { ML_INDENTED, KLOG "plain", "\t{}", ML_SINGLE, ML_SINGLE },
        { ML_INDENTED, "plain detail=<", "\t{}", ML_SINGLE, ML_SINGLE },
        { ML_INDENTED, BLOCK, " > extra=<\r", ML_CONTINUE, ML_CONTINUE },
        { ML_INDENTED, BLOCK, " > extra=2\r", ML_CONTINUE, ML_END },
        { ML_INDENTED, BLOCK, " >> not closed", ML_CONTINUE, ML_CONTINUE },
        { ML_INDENTED, BLOCK, "\t>", ML_CONTINUE, ML_CONTINUE },
        { ML_TIMESTAMP, BLOCK, "\t{a: 1}", ML_START, ML_CONTINUE },
        { ML_TIMESTAMP, BLOCK, " >\r", ML_CONTINUE, ML_END },
        { ML_TIMESTAMP, KLOG "ready", "listening", ML_CONTINUE, ML_START },
        { ML_GO, PANIC, KLOG "ready", ML_CONTINUE, ML_START },
        { ML_GO, PANIC, "W1201 03:04:05.123456 listener:42] ready", ML_CONTINUE, ML_CONTINUE },
        { ML_GO, PANIC, "W1201 03:04:05.123456 listener.go:x] ready", ML_CONTINUE, ML_CONTINUE },
        { ML_GO, PANIC, "[Err]\tlookup failed", ML_CONTINUE, ML_START },
        { ML_GO, PANIC, "[informational] running", ML_CONTINUE, ML_START },
        { ML_GO, PANIC, "[INFO]no separator", ML_CONTINUE, ML_CONTINUE },
        { ML_GO, PANIC, "[INFO", ML_CONTINUE, ML_CONTINUE },
        { ML_GO, PANIC, "[3] index", ML_CONTINUE, ML_CONTINUE },
        { ML_GO, PANIC, "[running] stack", ML_CONTINUE, ML_CONTINUE },
        { ML_GO, PANIC, "  [ERROR] quoted", ML_CONTINUE, ML_CONTINUE },
    };
#undef KLOG
    check_boundaries(CASES, _Countof(CASES));
}

static void test_postgres_prefix_boundaries(void)
{
#define STAMP "2026-12-01 03:04:05.123 UTC "
    static const char PG[] = STAMP "user=a,pid=42,db=d ERROR:  bad query";
    static const char POOL[] = "2026-12-01 03:04:05.124: main pid 10: LOG:  connection";
    static const boundary_case CASES[] = {
        { ML_TIMESTAMP, PG, STAMP "[42] HINT:  fix it", ML_START, ML_CONTINUE },
        { ML_TIMESTAMP, PG, STAMP "[420] HINT:  other", ML_START, ML_START },
        { ML_TIMESTAMP, PG, STAMP "[42] HINT: one space", ML_START, ML_START },
        { ML_TIMESTAMP, PG, STAMP "[42] NOTICE:  ready", ML_START, ML_START },
        { ML_TIMESTAMP, "03:04:05 service", STAMP "[42] QUERY:  select", ML_START, ML_START },
        { ML_POSTGRES, PG, STAMP "db=d,pid=42 CONTEXT:  f()", ML_CONTINUE, ML_CONTINUE },
        { ML_POSTGRES, PG, STAMP "db=d,pid=41 CONTEXT:  g()", ML_START, ML_START },
        { ML_POSTGRES, PG, STAMP "LOCATION:  q.c:7", ML_CONTINUE, ML_CONTINUE },
        { ML_POSTGRES, PG, STAMP "[42] BACKTRACE:  frame\r", ML_CONTINUE, ML_CONTINUE },
        { ML_POSTGRES, POOL, STAMP "main pid 10: DETAIL:  a", ML_CONTINUE, ML_CONTINUE },
        { ML_POSTGRES, POOL, STAMP "main pid 11: DETAIL:  b", ML_START, ML_START },
    };
#undef STAMP
    check_boundaries(CASES, _Countof(CASES));
}

static void test_python_trace_boundaries(void)
{
#define TRACE "Traceback (most recent call last):"
#define FRAME "  File \"client.py\", line 6"
#define FAILED TRACE "\r\n" FRAME "\r\napp.ClientError: timeout\r\n \t\r"
    // Auto tracks Python only while the traceback is open. The next line is
    // reconsidered under the stream's previous mode when continuation fails.
    static const struct {
        const char      *group;
        const char      *line;
        multiline_action action;
    } CASES[] = {
        { TRACE, "app.V2Error: failed", ML_CONTINUE },
        { TRACE, "io.driver.EOF", ML_CONTINUE },
        { TRACE, ".Error: failed", ML_START },
        { TRACE, "io..Error: failed", ML_START },
        { TRACE, "io.2Error: failed", ML_START },
        { TRACE, "io.error: failed", ML_START },
        { TRACE, "io.: empty class", ML_START },
        { TRACE, "    {}", ML_SINGLE },
        { TRACE "\n" FRAME, "    {}\r", ML_CONTINUE },
        { TRACE "\n" FRAME, "   {}", ML_SINGLE },
        { TRACE "\n" FRAME "\n", "    {}", ML_SINGLE },
        { TRACE "\n" FRAME "\n    code()", "    {}", ML_SINGLE },
        { FAILED, "SecondError: failed again", ML_START },
        { FAILED, FRAME, ML_START },
        { FAILED, TRACE, ML_START },
        { FAILED "\nThe above exception was the direct cause of the following exception:\n",
          TRACE, ML_CONTINUE },
    };
    multiline_rule r = { .mode = ML_PYTHON };
    for (size_t i = 0; i < _Countof(CASES); i++) {
        const char *group = CASES[i].group, *line = CASES[i].line;
        size_t n = strlen(group), len = strlen(line);
        multiline_action act = multiline_classify(&r, group, n, line, len);
        bool cont = multiline_python_continuation(group, n, line, len);
        test_checks++;
        if (act != CASES[i].action || cont != (CASES[i].action == ML_CONTINUE))
            test_failf(__FILE__, __LINE__, "Python case %zu <%s>: action %d, continues %d, want %d",
                       i, line, (int)act, cont, (int)CASES[i].action);
    }
    static const char PLAIN[] = "startup\nClientError: fail";
    CHECK(multiline_python_exception(FAILED, sizeof(FAILED) - 1));
    CHECK(!multiline_python_exception(TRACE, sizeof(TRACE) - 1));
    CHECK(!multiline_python_exception(TRACE "\n" FRAME, sizeof(TRACE "\n" FRAME) - 1));
    CHECK(!multiline_python_exception(PLAIN, sizeof(PLAIN) - 1));
    CHECK(!multiline_python_header(TRACE " continued", sizeof(TRACE " continued") - 1));
    CHECK(!multiline_python_header(FRAME, sizeof("  File \"client.py\", line") - 1));
    CHECK(!multiline_python_header(FRAME, sizeof("  File \"client.py\", line ") - 1));
    CHECK(multiline_python_header(FRAME, sizeof(FRAME) - 1));
    static const char QUOTED[] = "  File \"file\", line name.py\", line 123, in test\r";
    CHECK(multiline_python_header(QUOTED, sizeof(QUOTED) - 1));
#undef FAILED
#undef FRAME
#undef TRACE
}

static void test_go_register_adjacency(void)
{
    static const char SIGNAL[] = "SIGBUS: bus error";
    static const char REGS[] = "PC=0xab m=4 sigcode=2 addr=0x40";
    static const struct {
        const char *group;
        const char *line;
        bool        registers;
    } CASES[] = {
        { SIGNAL, REGS, true },
        { "intro\r\nSIGABRT: abort\r", REGS, true },
        { "SIGBUS: bus error\n", REGS, false },
        { "SIGBUS: bus error\n\tstack", REGS, false },
        { "SIGTERM: terminated", REGS, false },
        { "panic: failed", REGS, false },
        { "[signal SIGBUS: bus error]", REGS, false },
        { "", REGS, false },
        { SIGNAL, "PC=0xab m=4 addr=0x40", false },
        { SIGNAL, "PC=0xab sigcode=2 addr=0x40", false },
        { SIGNAL, "PC=10 m=4 sigcode=2", false },
    };
    for (size_t i = 0; i < _Countof(CASES); i++) {
        const char *g = CASES[i].group, *l = CASES[i].line;
        test_checks++;
        if (multiline_go_registers(g, strlen(g), l, strlen(l)) != CASES[i].registers)
            test_failf(__FILE__, __LINE__, "Go registers case %zu: <%s> after <%s>", i, l, g);
    }
}

static void test_explicit_format_overrides(void)
{
    static const char *const PATTERN[] = {
        "BEGIN\r", "{\"standalone\":true}", "  {}", "BEGIN", "BEGINNING", "",
    };
    multiline_rule pattern = { .mode = ML_PATTERN, .start = "BEGIN", .cont = "  *" };
    CHECK_SHAPE(&pattern, PATTERN, "[++[++");
    pattern.start = "";
    CHECK_SHAPE(&pattern, PATTERN, "[[+[[[");

    static const char *const JAVA[] = {
        "Exception", "Suppressed: detail", "Suppressed count", "Caused by process",
        "Caused by: nested", "  {}", "  new frame", "... 2 more",
    };
    multiline_rule java = { .mode = ML_JAVA };
    CHECK_SHAPE(&java, JAVA, "[+[[+=[+");
}

void suite_multiline(void)
{
    test_run("multiline/python-trace-boundaries", test_python_trace_boundaries);
    test_run("multiline/go-register-adjacency", test_go_register_adjacency);
    test_run("multiline/explicit-format-overrides", test_explicit_format_overrides);
    test_run("multiline/stack-boundaries", test_stack_boundaries);
    test_run("multiline/auto-access-boundaries", test_auto_access_boundaries);
    test_run("multiline/auto-klog-brackets", test_auto_klog_and_bracket_boundaries);
    test_run("multiline/postgres-prefixes", test_postgres_prefix_boundaries);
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
