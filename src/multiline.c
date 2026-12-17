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

/* A leading timestamp, optionally after '[' or '<': 2026-08-21T09:00:00,
 * 2026/08/21 09:00:00, 09:00:00.123 or Aug 21 09:00:00. */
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

    /* Syslog's "Aug 21 ...": month name, space, day. */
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
    /* These appear at column zero in stack traces. */
    if (starts_with(line, len, "Caused by:") || starts_with(line, len, "Suppressed:") ||
        starts_with(line, len, "..."))
        return ML_CONTINUE;
    /* So does the exception line after the log line that reports it:
     *
     *   2026-08-22T10:24:14.660Z ERROR 1 --- [log-noise] LogNoise : order 110 failed
     *   java.lang.IllegalStateException: reservation failed for order 110
     *   	at dev.logagent.logdemo.LogNoise.reserve(LogNoise.java:56)
     *
     * Log lines start with a timestamp and trace lines never do, so in a
     * group that opened with one, a line without one continues it. */
    if (looks_like_timestamp(first, first_len) && !looks_like_timestamp(line, len))
        return ML_CONTINUE;
    return ML_START;
}

/* The sentences that chain two tracebacks. */
static bool python_chain_line(const char *s, size_t n)
{
    return starts_with(s, n, "During handling of the above exception") ||
           starts_with(s, n, "The above exception was the direct cause");
}

/* The exception line that ends a trace: a CamelCase, possibly qualified
 * name, then a colon or the end of the line ("ValueError: bad",
 * "requests.exceptions.ConnectionError: refused", "KeyboardInterrupt"). */
static bool python_exception_line(const char *s, size_t n)
{
    if (n == 0 || s[0] < 'A' || s[0] > 'Z')
        return false;
    /* A lowercase letter tells ValueError from the "INFO:" and "WARNING:"
     * that logging.basicConfig and uvicorn lines start with. */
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
    /* A script-level SyntaxError has no Traceback header; its group starts
     * with the indented `File "..."` line. */
    bool in_traceback = starts_with(first, first_len, "Traceback (most recent call last)") ||
                        starts_with(first, first_len, "  File \"");

    if (is_indented(line, len))
        return ML_CONTINUE;
    if (in_traceback) {
        /* A chained exception is one record: blank lines, the chain
         * sentence, the next header and the exception line continue it. */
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
    /* Switch on the first byte: this runs on every line of an undecided
     * file, and nearly none match. */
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

/* A column-zero frame function line: "main.handler({0x1, 0x2})",
 * "net/http.(*conn).serve.func1()". */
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
    /* `go run` prints this after the dump; it ends the group. */
    if (starts_with(line, len, "exit status "))
        return ML_END;
    if (starts_with(line, len, "goroutine ") || starts_with(line, len, "created by ") ||
        starts_with(line, len, "[signal "))
        return ML_CONTINUE;

    /* Indentation alone does not hold a dump together:
     *
     *   panic: runtime error: index out of range [5] with length 3
     *                                  <- an empty line
     *   goroutine 1 [running]:
     *   main.main()                    <- column zero
     *   \t/app/main.go:12 +0x1d        <- indented
     *
     * So every line continues an open dump until another dump starts,
     * "exit status", or a limit (usually the flush timeout). */
    if (go_dump_header(first, first_len) && !go_dump_header(line, len))
        return ML_CONTINUE;
    /* net/http reports a recovered panic as "http: panic serving
     * 127.0.0.1:52134: boom"; the frame function lines below belong to it. */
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

/* A pino-pretty head, "[20:18:42.698] INFO (1): order accepted"; its fields
 * follow indented. */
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

/* The column-zero brace closing the object Node prints after a stack when
 * the error has own properties. */
static bool brace_close(const char *s, size_t n)
{
    return n == 1 && s[0] == '}';
}

/* ------------------------------------------------------------------ api -- */

/* A complete JSON object on one line: starts with `{` and ends with `}`.
 * A pretty-printed object has a lone brace and still joins. */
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
    /* No length test needed: if b - 1 == a, the byte is '{', not '}'. */
    return s[b - 1] == '}';
}

/* The length without a trailing CR, for classification only; the shipped
 * bytes keep it. Otherwise "\r" is not blank, "}\r" is not a lone brace and
 * a Go frame does not end in ")". */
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

    /* A whole JSON object on one line always starts a record. An Envoy
     * sidecar mixes timestamp-led lines and JSON access logs in one stream;
     * after auto locks on a timestamp, the JSON lines would otherwise join.
     * ML_PATTERN is exempt: the user said exactly what they meant. */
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
        /* A V8 frame continues any group. An Error-led group also takes the
         * own-properties object (indented lines, then a closing brace that
         * ends the record); a pino-pretty head takes its indented fields.
         * Anything else starts a record. */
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
        /* Part lines (DETAIL, HINT, ...) and tab-led lines continue the
         * message. A severity tag, or any other line, starts a record. */
        if (is_indented(line, len))
            return ML_CONTINUE;
        bool part;
        if (text_postgres_head(line, len, &part) && part)
            return ML_CONTINUE;
        return ML_START;
    }

    case ML_AUTO:
        /* The tailer resolves ML_AUTO before classifying; if it did not,
         * starting a record is safe. */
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
