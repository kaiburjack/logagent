#include <string.h>

#include "multiline.h"
#include "suites.h"
#include "test.h"
#include "util.h"

/* Feeds a whole log through a rule and renders the grouping as a compact
 * string: one character per line, '[' where a record starts, '+' where a line
 * continues one, and ']' where a line both continues and closes one. Reading
 * "[++]" is a great deal easier than reading four separate assertions. */
static void classify_all(const multiline_rule *r, const char *const *lines, size_t count,
                         char *out)
{
    const char *first     = nullptr;
    size_t      first_len = 0;

    for (size_t i = 0; i < count; i++) {
        size_t           len = strlen(lines[i]);
        multiline_action a   = multiline_classify(r, first, first_len, lines[i], len);
        switch (a) {
        case ML_START:
            out[i]    = '[';
            first     = lines[i];
            first_len = len;
            break;
        case ML_CONTINUE:
            out[i] = '+';
            break;
        case ML_END:
            out[i]    = ']';
            first     = nullptr; /* the group closed; the next line starts one */
            first_len = 0;
            break;
        }
    }
    out[count] = '\0';
}

#define CHECK_SHAPE(rule, lines, want)                            \
    do {                                                          \
        char shape_[64];                                          \
        classify_all((rule), (lines), _Countof(lines), shape_); \
        CHECK_STR(shape_, (want));                                \
    } while (0)

/* Every classifier is asked what shape a line has, and a CRLF writer leaves a
 * carriage return on the end of it. The bytes ship verbatim -- that is a
 * promise -- so the shape questions have to be asked without it: a Python
 * blank spacer arrives as "\r" and was not empty, a Node dump's closing brace
 * as "}\r" and was not one byte, a Go frame ending in ")\r" did not end in
 * ")". Each of those split one event into several records. The shapes here are
 * the ones the LF cases elsewhere in this file assert. */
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

    /* The indented mode reads the first byte and was never troubled by it. */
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
    /* Nothing here carries a timestamp, so there is no way to tell the
     * exception class line from a fresh log line and indentation decides:
     * "java.lang..." opens its own record. */
    CHECK_SHAPE(&r, LINES, "[[+++++[");
}

/* The same trace as a real framework prints it. Logback's default pattern --
 * Spring Boot's, and this is copied from its output -- leads with a timestamp,
 * which is enough to tell "this is a new event" from "this is the exception
 * that event is about". */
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

/* A line with no timestamp still starts a record when the event it would join
 * has none either -- the rule keys on the event being timestamped, not on the
 * mode being java. */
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

/* The permissive rule above applies inside a dump and nowhere else, so
 * ordinary Go logging is still one record per line. */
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

/* A dump that ends because the runtime kept going rather than because
 * "exit status" appeared: the next dump header starts a new record. */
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
    /* The exception line is not indented but is still part of the traceback;
     * the next real log line is what starts the following record. */
    CHECK_SHAPE(&r, LINES, "[+++[");
}

/* raise ... from, and an error inside an except block: CPython prints two
 * tracebacks joined by a sentence, and the whole thing is one event. */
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

/* A parse error in the executed file prints no Traceback header at all. */
/* The lines logging.basicConfig and uvicorn write open with a level in
 * capitals and a colon, which is not an exception line: the traceback ends
 * at ValueError, and each of them is a record of its own. */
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
        "  File \"/app/t.py\", line 1",
        "    def f(:",
        "          ^",
        "SyntaxError: invalid syntax",
        "next line",
    };
    multiline_rule r = { .mode = ML_PYTHON };
    CHECK_SHAPE(&r, LINES, "[+++[");
}

/* net/http recovers the panic and prints the dump after its own log line,
 * so the head is no dump header -- the frames still belong to it. */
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
    /* One panic, one record: the blank line and the unindented frame lines all
     * belong to it, and "exit status" is what closes it. */
    CHECK_SHAPE(&r, LINES, "[++++][");
}

/* The heads a Go runtime dump opens with are the evidence ML_AUTO locks a
 * stream to go joining on; continuation lines and other runtimes' heads are
 * not. */
static void test_go_evidence(void)
{
    CHECK(multiline_go_evidence("panic: boom", 11));
    const char *fe = "fatal error: concurrent map writes";
    CHECK(multiline_go_evidence(fe, strlen(fe)));
    CHECK(multiline_go_evidence("SIGQUIT: quit", 13));
    const char *sig = "[signal SIGSEGV: segmentation violation code=0x1 addr=0x0]";
    CHECK(multiline_go_evidence(sig, strlen(sig)));
    CHECK(multiline_go_evidence("runtime: out of memory", 22));

    /* A dump's continuation is not its head. */
    CHECK(!multiline_go_evidence("goroutine 1 [running]:", 22));
    /* Node's head is Node's evidence, not Go's. */
    CHECK(!multiline_go_evidence("Error: boom", 11));
    /* A timestamped mention of a panic is a log line about one. */
    const char *ts = "2026-08-25 10:00:00 panic in module";
    CHECK(!multiline_go_evidence(ts, strlen(ts)));
    /* The word alone, without its colon, is prose. */
    const char *pr = "panicking prose without the colon";
    CHECK(!multiline_go_evidence(pr, strlen(pr)));
}

/* A dump joined behind a line of its own: past the first line, a dump's
 * head and then a goroutine's. */
static void test_go_dump_within(void)
{
    const char *crash = "2026/08/25 10:00:00 starting\npanic: boom\n\ngoroutine 1 [running]:\n"
                        "main.main()";
    CHECK(multiline_go_dump_within(crash, strlen(crash)));
    const char *fatal = "ts=1 INFO up\nfatal error: all goroutines are asleep - deadlock!\n\n"
                        "goroutine 1 [chan receive]:";
    CHECK(multiline_go_dump_within(fatal, strlen(fatal)));

    /* A mention, joined, with no goroutine after it. */
    const char *said = "2026/08/25 10:00:02 recovered\npanic: handled, carrying on";
    CHECK(!multiline_go_dump_within(said, strlen(said)));
    /* A goroutine before the head is no dump of it. */
    const char *back = "x\ngoroutine 7 [select]:\npanic: later";
    CHECK(!multiline_go_dump_within(back, strlen(back)));
    /* The head on the first line is multiline_go_evidence's to say. */
    const char *head = "panic: boom\ngoroutine 1 [running]:";
    CHECK(!multiline_go_dump_within(head, strlen(head)));
    /* "goroutine" and no number. */
    const char *word = "a\npanic: boom\ngoroutine leak suspected";
    CHECK(!multiline_go_dump_within(word, strlen(word)));
    CHECK(!multiline_go_dump_within("", 0));
}

/* PostgreSQL writes an error's DETAIL, HINT and STATEMENT on lines of their
 * own, each with the prefix repeated, and continues a multi-line statement
 * tab-led. All of that is the message's; a severity-tagged line, or the
 * prose around a container's first start, is not. */
static void test_postgres_mode(void)
{
    multiline_rule r = { .mode = ML_POSTGRES };
    const char *err = "2026-09-07 11:03:55.845 UTC [81] ERROR:  duplicate key value";
    const char *det = "2026-09-07 11:03:55.845 UTC [81] DETAIL:  Key (id)=(1) already exists.";
    const char *stm = "2026-09-07 11:03:55.845 UTC [81] STATEMENT:  insert into users values (1)";
    const char *log = "2026-09-07 11:03:55.846 UTC [81] LOG:  duration: 0.176 ms  statement: select 1";
    const char *tab = "\t from users";
    const char *pgp = "2026-09-07 11:05:10.946: main pid 166: DETAIL:  memcache blocks :64";
    const char *pro = "PostgreSQL init process complete; ready for start up.";
    CHECK(multiline_classify(&r, err, strlen(err), det, strlen(det)) == ML_CONTINUE);
    CHECK(multiline_classify(&r, err, strlen(err), stm, strlen(stm)) == ML_CONTINUE);
    CHECK(multiline_classify(&r, err, strlen(err), log, strlen(log)) == ML_START);
    CHECK(multiline_classify(&r, log, strlen(log), tab, strlen(tab)) == ML_CONTINUE);
    CHECK(multiline_classify(&r, log, strlen(log), pgp, strlen(pgp)) == ML_CONTINUE);
    CHECK(multiline_classify(&r, log, strlen(log), pro, strlen(pro)) == ML_START);
    CHECK(multiline_classify(&r, pro, strlen(pro), err, strlen(err)) == ML_START);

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
    CHECK_STR(multiline_mode_name(ML_POSTGRES), "postgres");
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
}

/* Bracket expressions are what make "starts with an ISO date" expressible
 * without a regex engine. */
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
    /* Even a line that looks like a continuation opens a record when nothing
     * is being assembled: a file cannot begin in the middle of a stack trace. */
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

    CHECK_STR(multiline_mode_name(ML_PYTHON), "python");
    CHECK_STR(multiline_mode_name(ML_PATTERN), "pattern");

    multiline_rule off = { .mode = ML_NONE };
    multiline_rule on  = { .mode = ML_INDENTED };
    CHECK(!multiline_active(nullptr));
    CHECK(!multiline_active(&off));
    CHECK(multiline_active(&on));
}

/* The node mode's whole grammar: a V8 frame continues, everything else --
 * the Error line that heads a stack included -- starts. And the evidence
 * predicate that locks ML_AUTO onto it. */
static void test_node_mode(void)
{
    multiline_rule r = { .mode = ML_NODE };

    const char *head  = "Error: reservation failed for the current order";
    const char *frame = "    at u (.next/server/app/api/boom/route.js:1:618)";
    const char *prose = "handled hello 1 for customer cust-1";

    CHECK(multiline_classify(&r, nullptr, 0, head, strlen(head)) == ML_START);
    CHECK(multiline_classify(&r, head, strlen(head), frame, strlen(frame)) == ML_CONTINUE);
    CHECK(multiline_classify(&r, head, strlen(head), prose, strlen(prose)) == ML_START);

    /* console.error(err) where the error carries own properties: Node
     * appends the object literal after the frames, and the closing brace
     * closes the record. */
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

    /* pino-pretty's indented field lines belong to their head; a brace or
     * an indented line after a non-pino, non-Error head does not join. */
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
    /* "at" needs indentation: prose that begins with the word does not
     * continue anything. */
    CHECK(!multiline_node_evidence("at the end of the day", 21));
}

/* A JSON object on one line is a record, not a continuation.
 *
 * The stream that forces this is an Envoy sidecar's: timestamp-led operational
 * lines and JSON access logs down one pipe. auto locks on the first timestamp,
 * and without this every access log line after it -- opening with `{` -- reads
 * as a continuation of whatever came before. Nineteen at a time, in the wild.
 *
 * Pretty-printed JSON is deliberately not claimed: its brace is alone on the
 * line and its fields really are separate lines. */
static void test_json_line_is_never_a_continuation(void)
{
    multiline_rule ts = { .mode = ML_TIMESTAMP };
    const char    *head = "2026-08-30T17:22:02.029875Z\tinfo\tEnvoy proxy is ready";
    size_t         hlen = strlen(head);

    /* The compact object a logger writes: its own record. */
    const char *acc = "{\"method\":\"GET\",\"path\":\"/ok\",\"status\":200}";
    CHECK(multiline_classify(&ts, head, hlen, acc, strlen(acc)) == ML_START);

    /* Leading and trailing whitespace do not hide it. */
    const char *pad = "  {\"a\":1}  ";
    CHECK(multiline_classify(&ts, head, hlen, pad, strlen(pad)) == ML_START);

    /* A pretty-printed object's opening brace is not a whole object, so the
     * mode still decides -- and ML_TIMESTAMP calls an undated line a
     * continuation, which for those lines is right. */
    const char *open = "{";
    CHECK(multiline_classify(&ts, head, hlen, open, 1) == ML_CONTINUE);
    const char *field = "  \"method\": \"GET\",";
    CHECK(multiline_classify(&ts, head, hlen, field, strlen(field)) == ML_CONTINUE);

    /* And an ordinary undated line is still a continuation: the guard claims
     * JSON objects and nothing else. */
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
