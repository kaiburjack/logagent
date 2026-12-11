#include "multiline.h"

#include <string.h>

#include "text.h"
#include "util.h"

static bool starts_with(const char *s, size_t len, const char *prefix)
{
    size_t n = strlen(prefix);
    return len >= n && memcmp(s, prefix, n) == 0;
}

static bool is_indented(const char *s, size_t len)
{
    return len > 0 && (s[0] == ' ' || s[0] == '\t');
}

static bool is_digit(char c)
{
    return c >= '0' && c <= '9';
}

static bool digits(const char *s, size_t len, size_t off, size_t n)
{
    if (off + n > len)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!is_digit(s[off + i]))
            return false;
    return true;
}

/* Recognises the shapes a log line's leading timestamp actually takes:
 *
 *   2026-08-21T09:00:00   2026/08/21 09:00:00   09:00:00.123   Aug 21 09:00:00
 *
 * plus any of them wrapped in '[' or '<', which is how a good half of logging
 * libraries print them. */
static bool looks_like_timestamp(const char *s, size_t len)
{
    static const char months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";

    size_t off = 0;
    if (len > 0 && (s[0] == '[' || s[0] == '<'))
        off = 1;

    /* YYYY-MM-DD or YYYY/MM/DD */
    if (digits(s, len, off, 4) && off + 10 <= len && (s[off + 4] == '-' || s[off + 4] == '/') &&
        digits(s, len, off + 5, 2) && (s[off + 7] == '-' || s[off + 7] == '/') &&
        digits(s, len, off + 8, 2))
        return true;

    /* HH:MM:SS */
    if (digits(s, len, off, 2) && off + 8 <= len && s[off + 2] == ':' &&
        digits(s, len, off + 3, 2) && s[off + 5] == ':' && digits(s, len, off + 6, 2))
        return true;

    /* Syslog's "Aug 21 ..." -- month name, space, day. */
    if (off + 6 <= len && s[off + 3] == ' ') {
        for (const char *m = months; *m; m += 3) {
            if (memcmp(s + off, m, 3) != 0)
                continue;
            size_t d = off + 4;
            while (d < len && s[d] == ' ')
                d++;
            return digits(s, len, d, 1);
        }
    }
    return false;
}

/* --------------------------------------------------------- built-in rules -- */

static multiline_action classify_java(const char *first, size_t first_len, const char *line,
                                      size_t len)
{
    if (is_indented(line, len))
        return ML_CONTINUE;
    /* These three appear at column zero in real stack traces. */
    if (starts_with(line, len, "Caused by:") || starts_with(line, len, "Suppressed:") ||
        starts_with(line, len, "..."))
        return ML_CONTINUE;
    /* So does the line a trace opens with -- "java.lang.IllegalStateException:
     * boom", or "Exception in thread ..." -- which indentation alone therefore
     * splits from the log line that reported it. Real output, from a stock
     * Spring Boot application:
     *
     *   2026-08-22T10:24:14.660Z ERROR 1 --- [log-noise] LogNoise : order 110 failed
     *   java.lang.IllegalStateException: reservation failed for order 110
     *   	at dev.logagent.logdemo.LogNoise.reserve(LogNoise.java:56)
     *
     * When the event we are assembling opened with a timestamp we can do
     * better than indentation: Logback, Log4j and JUL all lead with one, and no
     * line of a stack trace ever does, so a line without one continues what
     * came before. When it did not -- a format with no leading timestamp, or a
     * banner before logging is configured -- there is nothing to key on and the
     * indentation rule stands. */
    if (looks_like_timestamp(first, first_len) && !looks_like_timestamp(line, len))
        return ML_CONTINUE;
    return ML_START;
}

/* The sentences that chain two tracebacks into one event. */
static bool python_chain_line(const char *s, size_t n)
{
    return starts_with(s, n, "During handling of the above exception") ||
           starts_with(s, n, "The above exception was the direct cause");
}

/* The exception line that closes a trace: a CamelCase, possibly qualified
 * name, then a colon or the end of the line -- "ValueError: bad",
 * "requests.exceptions.ConnectionError: refused", "KeyboardInterrupt". */
static bool python_exception_line(const char *s, size_t n)
{
    if (n == 0 || s[0] < 'A' || s[0] > 'Z')
        return false;
    /* A lowercase letter somewhere in the name is what tells ValueError from
     * "INFO:" and "WARNING:", the way logging.basicConfig and uvicorn open
     * every line: exception classes are CamelCase, levels are capitals. */
    bool   lower = false;
    size_t i = 0, stop = n < 64 ? n : 64;
    while (i < stop && ((s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z') ||
                        (s[i] >= '0' && s[i] <= '9') || s[i] == '_' || s[i] == '.')) {
        lower |= s[i] >= 'a' && s[i] <= 'z';
        i++;
    }
    if (!lower)
        return false;
    if (i == n)
        return true; /* bare, like KeyboardInterrupt */
    if (i == stop)
        return false; /* the token outruns any exception name */
    return s[i] == ':';
}

static multiline_action classify_python(const char *first, size_t first_len, const char *line,
                                        size_t len)
{
    /* A script-level SyntaxError prints no Traceback header; the indented
     * `File "..."` context line heads its group instead. */
    bool in_traceback = starts_with(first, first_len, "Traceback (most recent call last)") ||
                        starts_with(first, first_len, "  File \"");

    if (is_indented(line, len))
        return ML_CONTINUE;
    if (in_traceback) {
        /* One chained exception is one event: the blank spacers, the chain
         * sentence, the next Traceback header and the exception line itself
         * all stay -- the next real log line is what starts a record. */
        if (len == 0 || python_chain_line(line, len) ||
            starts_with(line, len, "Traceback (most recent call last)") ||
            python_exception_line(line, len))
            return ML_CONTINUE;
    }
    return ML_START;
}

/* The lines a Go runtime dump opens with. */
static bool go_dump_header(const char *s, size_t len)
{
    /* By the first byte, since this is asked of every line of a file whose
     * joining is not settled yet and nearly every line is none of them. */
    switch (len ? s[0] : 0) {
    case 'p':
        return starts_with(s, len, "panic:");
    case 'f':
        return starts_with(s, len, "fatal error:");
    case 'r':
        return starts_with(s, len, "runtime:");
    case '[':
        return starts_with(s, len, "[signal ");
    case 'S':
        return starts_with(s, len, "SIGQUIT:");
    default:
        return false;
    }
}

/* A column-zero stack frame's function line -- "main.handler({0x1, 0x2})",
 * "net/http.(*conn).serve.func1()" -- names a callable and closes on the
 * parenthesis. */
static bool go_frame_func(const char *s, size_t n)
{
    if (n < 4 || s[n - 1] != ')')
        return false;
    char c = s[0];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'))
        return false;
    return mem_find(s, '(', n) != nullptr;
}

static multiline_action classify_go(const char *first, size_t first_len, const char *line,
                                    size_t len)
{
    if (is_indented(line, len))
        return ML_CONTINUE;
    /* `go run` prints this after the dump, and nothing that follows belongs to
     * it -- so it closes the group rather than merely joining it. */
    if (starts_with(line, len, "exit status "))
        return ML_END;
    if (starts_with(line, len, "goroutine ") || starts_with(line, len, "created by ") ||
        starts_with(line, len, "[signal "))
        return ML_CONTINUE;

    /* Indentation alone is not enough to hold a dump together. Real output is
     *
     *   panic: runtime error: index out of range [5] with length 3
     *                                  <- an empty line
     *   goroutine 1 [running]:
     *   main.main()                    <- column zero
     *   \t/app/main.go:12 +0x1d        <- indented
     *
     * so a blank line and every second frame line would each open a record of
     * their own, and one panic would arrive as four. Once a dump has been
     * opened, keep going until another one starts. What ends it otherwise is
     * "exit status", or max_lines, max_bytes and flush_timeout -- which in a
     * container is what actually happens, because the process is now dead. */
    if (go_dump_header(first, first_len) && !go_dump_header(line, len))
        return ML_CONTINUE;
    /* net/http recovers a panic and reports it after its own log line --
     * "http: panic serving 127.0.0.1:52134: boom" -- so the head is no dump
     * header, but the column-zero frame functions below still belong to it. */
    if (go_frame_func(line, len) && memmem(first, first_len, "panic", 5) != nullptr)
        return ML_CONTINUE;
    return ML_START;
}

static multiline_action classify_pattern(const multiline_rule *r, const char *line, size_t len)
{
    if (r->start && *r->start)
        return glob_match_n(r->start, line, len) ? ML_START : ML_CONTINUE;
    if (r->cont && *r->cont)
        return glob_match_n(r->cont, line, len) ? ML_CONTINUE : ML_START;
    return ML_START;
}

/* pino-pretty heads a record with a bracketed console clock and an
 * upper-case level -- "[20:18:42.698] INFO (1): order accepted" -- and
 * prints the record's own fields indented beneath it. */
static bool node_clock_head(const char *s, size_t n)
{
    if (n < 16 || s[0] != '[' || s[13] != ']' || s[14] != ' ')
        return false;
    static const char shape[] = "dd:dd:dd.ddd";
    for (size_t i = 0; i < 12; i++) {
        char c = s[i + 1];
        if (shape[i] == 'd' ? (c < '0' || c > '9') : c != shape[i])
            return false;
    }
    return s[15] >= 'A' && s[15] <= 'Z';
}

/* The column-zero brace that closes the object literal Node appends to a
 * stack when the error carries own properties. */
static bool brace_close(const char *s, size_t n)
{
    return n == 1 && s[0] == '}';
}

/* ------------------------------------------------------------------ api -- */

/* A complete JSON object on one line: opens with `{` and closes with `}`.
 *
 * Both ends are required, and that is the whole precision of it. A logger
 * emits its object compact, on a single line; a pretty-printed one puts the
 * brace alone and its fields underneath, and that really is several lines
 * which should still join as they did. Only the compact form is claimed. */
static bool line_is_json_object(const char *s, size_t n)
{
    size_t a = 0;
    while (a < n && (s[a] == ' ' || s[a] == '\t'))
        a++;
    if (a >= n || s[a] != '{')
        return false; /* the common case leaves after one comparison */
    size_t b = n;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r'))
        b--;
    /* No length test: s[a] is already known to be '{', so a single-character
     * run compares that same byte against '}' and fails on its own. */
    return s[b - 1] == '}';
}

/* A line without the carriage return a CRLF writer leaves on it. The bytes
 * are shipped verbatim -- that is a promise this agent keeps, and the CRI
 * parser makes no exception for it -- but a classifier asking what shape a
 * line has must not see it: a blank spacer arrives as "\r" and is not empty,
 * a Node dump's closing brace arrives as "}\r" and is not one byte, and a Go
 * frame arrives ending in "\r" rather than ")". Each of those split one event
 * into several records, and the JSON test below already trimmed for the same
 * reason. Classification only; nothing here changes what is emitted. */
static size_t without_cr(const char *s, size_t n)
{
    return n && s[n - 1] == '\r' ? n - 1 : n;
}

multiline_action multiline_classify(const multiline_rule *r, const char *first, size_t first_len,
                                    const char *line, size_t len)
{
    if (!r || r->mode == ML_NONE || !first)
        return ML_START;

    len       = without_cr(line, len);
    first_len = without_cr(first, first_len);

    /* A line that is a whole JSON object stands alone, whatever the mode would
     * otherwise make of it.
     *
     * This is what a stream of mixed shapes does to auto. An Envoy sidecar
     * writes timestamp-led operational lines and JSON access logs down one
     * stream; auto locks on the first timestamp it sees, and every access log
     * line after it -- opening with `{` rather than a date -- reads as a
     * continuation. Nineteen of them arrived welded into a single record that
     * was no longer JSON, so nothing was lifted from it and it had no
     * severity. The alternative was naming the container in a rule, which
     * works and is one more thing to know.
     *
     * ML_PATTERN is left alone. A start or continuation expression is the one
     * case where somebody has said exactly what they meant, and a guess that
     * overrides it is worse than no guess. */
    if (r->mode != ML_PATTERN && line_is_json_object(line, len))
        return ML_START;

    switch (r->mode) {
    case ML_INDENTED:
        return is_indented(line, len) ? ML_CONTINUE : ML_START;
    case ML_JAVA:
        return classify_java(first, first_len, line, len);
    case ML_PYTHON:
        return classify_python(first, first_len, line, len);
    case ML_GO:
        return classify_go(first, first_len, line, len);
    case ML_TIMESTAMP:
        return looks_like_timestamp(line, len) ? ML_START : ML_CONTINUE;

    case ML_NODE:
        /* Frames continue whatever they follow. A group headed by an Error
         * line also owns the object literal Node appends when the error
         * carries own properties -- the indented `code: 'ENOENT',` lines
         * and the column-zero brace that closes both literal and record.
         * A pino-pretty head owns its indented field lines the same way.
         * Everything else -- the Error line that heads a stack included --
         * starts its own record. */
        if (line_v8_frame(line, len))
            return ML_CONTINUE;
        if (line_error_led(first, first_len)) {
            if (is_indented(line, len))
                return ML_CONTINUE;
            if (brace_close(line, len))
                return ML_END;
        }
        if (node_clock_head(first, first_len) && is_indented(line, len))
            return ML_CONTINUE;
        return ML_START;

    case ML_POSTGRES: {
        /* The parts of a message follow it on lines of their own, each
         * with the prefix repeated and a tag naming the part; a message
         * that spans lines continues them tab-led. A severity tag, or
         * anything that is not the format, is a record of its own -- the
         * initdb prose around a container's first start included. */
        if (is_indented(line, len))
            return ML_CONTINUE;
        bool part;
        if (text_postgres_head(line, len, &part) && part)
            return ML_CONTINUE;
        return ML_START;
    }

    case ML_AUTO:
        /* The tailer resolves ML_AUTO to a concrete mode before classifying;
         * reaching here means it did not, and starting a record is the
         * behaviour that loses nothing. */
        return ML_START;
    case ML_PATTERN:
        return classify_pattern(r, line, len);
    case ML_NONE:
        break;
    }
    return ML_START;
}

static const struct {
    const char    *name;
    multiline_mode mode;
} MODES[] = {
    { "none", ML_NONE },   { "indented", ML_INDENTED },   { "java", ML_JAVA },
    { "python", ML_PYTHON }, { "go", ML_GO },             { "timestamp", ML_TIMESTAMP },
    { "node", ML_NODE },
    { "postgres", ML_POSTGRES },
    { "auto", ML_AUTO },
    { "pattern", ML_PATTERN },
};

multiline_rule multiline_rule_defaults(void)
{
    multiline_rule r = { 0 };
    r.mode             = ML_NONE;
    r.flush_timeout_ms = 1000;
    r.max_lines        = 500;
    r.max_bytes        = 64u * 1024u;
    return r;
}

bool multiline_leads_timestamp(const char *line, size_t len)
{
    return looks_like_timestamp(line, len);
}

bool multiline_node_evidence(const char *line, size_t len)
{
    return line_error_led(line, len) || line_v8_frame(line, len) ||
           node_clock_head(line, len);
}

bool multiline_go_evidence(const char *line, size_t len)
{
    return go_dump_header(line, len);
}

bool multiline_go_dump_within(const char *msg, size_t len)
{
    const char *end    = msg + len;
    const char *p      = mem_find(msg, '\n', len);
    bool        header = false;
    while (p) {
        p++;
        size_t      n  = (size_t)(end - p);
        const char *nl = mem_find(p, '\n', n);
        size_t      ll = nl ? (size_t)(nl - p) : n;
        if (!header)
            header = go_dump_header(p, ll);
        else if (ll > 10 && starts_with(p, ll, "goroutine ") && p[10] >= '0' && p[10] <= '9')
            return true;
        p = nl;
    }
    return false;
}

bool multiline_klog_evidence(const char *line, size_t len)
{
    if (len < 6 ||
        (line[0] != 'I' && line[0] != 'W' && line[0] != 'E' && line[0] != 'F'))
        return false;
    for (size_t i = 1; i < 5; i++)
        if (line[i] < '0' || line[i] > '9')
            return false;
    return line[5] == ' ';
}

bool multiline_postgres_evidence(const char *line, size_t len)
{
    bool part;
    return text_postgres_head(line, len, &part);
}

bool multiline_mode_from_name(const char *name, multiline_mode *out)
{
    for (size_t i = 0; i < _Countof(MODES); i++) {
        if (strcmp(MODES[i].name, name) == 0) {
            *out = MODES[i].mode;
            return true;
        }
    }
    return false;
}

const char *multiline_mode_name(multiline_mode m)
{
    for (size_t i = 0; i < _Countof(MODES); i++)
        if (MODES[i].mode == m)
            return MODES[i].name;
    return "none";
}
