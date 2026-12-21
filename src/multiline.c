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

static int two(const char *s)
{
    return (s[0] - '0') * 10 + (s[1] - '0');
}

static bool looks_like_timestamp(const char *s, size_t len)
{
    size_t off = 0;
    if (len > 0 && (s[0] == '[' || s[0] == '<'))
        off = 1;

    if (off + 10 <= len && (s[off + 4] == '-' || s[off + 4] == '/') &&
        (off + 10 == len || !is_digit(s[off + 10]))) {
        static char date[10];
        if (memcmp(date, s + off, sizeof(date)) == 0)
            return true;
        if (s[off + 7] == s[off + 4] && digits(s, len, off, 4) && digits(s, len, off + 5, 2) &&
            digits(s, len, off + 8, 2)) {
            int month = two(s + off + 5), day = two(s + off + 8);
            if (month < 1 || month > 12 || day < 1 || day > 31 ||
                (day > 28 && day > days_in_month(two(s + off) * 100 + two(s + off + 2), month)))
                return false;
            memcpy(date, s + off, sizeof(date));
            return true;
        }
    }

    if (digits(s, len, off, 2) && off + 8 <= len && s[off + 2] == ':' &&
        digits(s, len, off + 3, 2) && s[off + 5] == ':' && digits(s, len, off + 6, 2))
        return two(s + off) <= 23 && two(s + off + 3) <= 59 && two(s + off + 6) <= 60 &&
               (off + 8 == len || !is_digit(s[off + 8]));

    if (off + 6 <= len && s[off + 3] == ' ' && text_month(s + off)) {
        size_t d = off + 4;
        while (d < len && s[d] == ' ')
            d++;
        if (d == len || !is_digit(s[d]))
            return false;
        int day = s[d++] - '0';
        if (d < len && is_digit(s[d]))
            day = day * 10 + s[d++] - '0';
        return day > 0 && day <= 31 && (d == len || !is_digit(s[d]));
    }
    return false;
}

static multiline_action classify_java(const char *first, size_t first_len, const char *line,
                                      size_t len)
{
    if (is_indented(line, len))
        return ML_CONTINUE;
    if (starts_with(line, len, "Caused by:") || starts_with(line, len, "Suppressed:") ||
        starts_with(line, len, "..."))
        return ML_CONTINUE;
    if (looks_like_timestamp(first, first_len) && !looks_like_timestamp(line, len))
        return ML_CONTINUE;
    return ML_START;
}

static bool python_chain_line(const char *s, size_t n)
{
    return starts_with(s, n, "During handling of the above exception") ||
           starts_with(s, n, "The above exception was the direct cause");
}

bool multiline_python_header(const char *line, size_t len)
{
    static const char TRACE[] = "Traceback (most recent call last):";
    if (len && line[len - 1] == '\r')
        len--;
    if (len == sizeof(TRACE) - 1 && starts_with(line, len, TRACE))
        return true;
    if (!starts_with(line, len, "  File \""))
        return false;
    // A standalone syntax-error frame can open a traceback. Require a line
    // number so an ordinary file notice cannot claim the following event.
    static const char MARK[] = "\", line ";
    const char *at = line + 8;
    const char *end = line + len;
    while ((at = memmem(at, (size_t)(end - at), MARK, sizeof(MARK) - 1))) {
        at += sizeof(MARK) - 1;
        if (at == end || !is_digit(*at))
            continue;
        while (at < end && is_digit(*at))
            at++;
        if (at == end || *at == ',')
            return true;
    }
    return false;
}

bool multiline_python_class(const char *s, size_t n)
{
    // Exceptions outside builtins are printed with their module name.
    // Test the class name, so "requests.exceptions.HTTPError" qualifies
    // while a logging level like "INFO:" does not.
    bool   lower = false;
    size_t name = 0;
    for (size_t i = 0; i < n && s[i] != ':'; i++) {
        char c = s[i];
        if (c == '.') {
            if (i == name)
                return false;
            name  = i + 1;
            lower = false;
        } else if (c >= 'a' && c <= 'z') {
            lower = true;
        } else if (!(c >= 'A' && c <= 'Z') && c != '_' && !(i > name && is_digit(c))) {
            return false;
        }
    }
    // A qualified exception class can be all capitals (e.g. driver.EOF).
    return (lower || name != 0) && name < n && s[name] >= 'A' && s[name] <= 'Z';
}

static size_t last_line_start(const char *s, size_t n)
{
    while (n && s[n - 1] != '\n')
        n--;
    return n;
}

static bool python_source(const char *group, size_t n, const char *line, size_t len)
{
    if (!starts_with(line, len, "    "))
        return false;
    size_t at = last_line_start(group, n);
    return starts_with(group + at, n - at, "  File \"");
}

// A class such as TypeError can end a traceback or start a console stack.
// Only walk back through the indented source and caret lines above it.
static bool follows_python_frame(const char *group, size_t n)
{
    while (n) {
        size_t at = last_line_start(group, n);
        if (starts_with(group + at, n - at, "  File \"") ||
            starts_with(group + at, n - at, "Traceback (most recent call last)"))
            return true;
        if (!at || !is_indented(group + at, n - at))
            break;
        n = at - 1;
    }
    return false;
}

static bool python_continues(const char *group, size_t n, bool new_traceback)
{
    while (n && (group[n - 1] == '\r' || group[n - 1] == '\n' ||
                 group[n - 1] == ' ' || group[n - 1] == '\t'))
        n--;
    size_t at = last_line_start(group, n);
    // A chain marker can introduce another traceback. An exception line
    // otherwise ends the trace, even if the next message looks like a class.
    return new_traceback ? python_chain_line(group + at, n - at)
                         : !multiline_python_class(group + at, n - at);
}

bool multiline_python_exception(const char *group, size_t n)
{
    if (!n || (group[0] != 'T' && group[0] != ' '))
        return false;
    const char *nl = mem_find(group, '\n', n);
    return nl && multiline_python_header(group, (size_t)(nl - group)) &&
           !python_continues(group, n, false);
}

static bool go_dump_header(const char *s, size_t len)
{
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
        return starts_with(s, len, "SIGQUIT:") || starts_with(s, len, "SIGSEGV:") ||
               starts_with(s, len, "SIGABRT:") || starts_with(s, len, "SIGBUS:") ||
               starts_with(s, len, "SIGILL:") || starts_with(s, len, "SIGFPE:");
    default:
        return false;
    }
}

bool multiline_go_frame(const char *s, size_t n)
{
    if (n < 4 || s[n - 1] != ')')
        return false;
    char c = s[0];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'))
        return false;
    return mem_find(s, '(', n) != nullptr;
}

bool multiline_go_registers(const char *group, size_t group_len, const char *line, size_t len)
{
    // The Go runtime prints these pairs directly below a signal header.
    if (!group_len || !starts_with(line, len, "PC=0x") || !memmem(line, len, " m=", 3) ||
        !memmem(line, len, " sigcode=", 9))
        return false;
    size_t at = last_line_start(group, group_len);
    return at < group_len && group[at] == 'S' && go_dump_header(group + at, group_len - at);
}

static multiline_action classify_go(const char *first, size_t first_len, const char *line,
                                    size_t len, multiline_panic *panic)
{
    if (is_indented(line, len))
        return ML_CONTINUE;
    if (starts_with(line, len, "exit status "))
        return ML_END;
    if (starts_with(line, len, "goroutine ") || starts_with(line, len, "created by ") ||
        starts_with(line, len, "[signal "))
        return ML_CONTINUE;

    if (go_dump_header(first, first_len) && !go_dump_header(line, len) &&
        !looks_like_timestamp(line, len))
        return ML_CONTINUE;
    if (!multiline_go_frame(line, len))
        return ML_START;
    // A logger can prefix the panic. Search the header once, even when
    // thousands of frames follow it and the joined buffer moves.
    if (*panic == ML_PANIC_UNCHECKED)
        *panic = memmem(first, first_len, "panic", 5) ? ML_PANIC_PRESENT : ML_PANIC_ABSENT;
    return *panic == ML_PANIC_PRESENT ? ML_CONTINUE : ML_START;
}

static multiline_action classify_pattern(const multiline_rule *r, const char *line, size_t len)
{
    if (r->boundary)
        return glob_plan_match(r->boundary, line, len) == (r->start && *r->start)
                   ? ML_START : ML_CONTINUE;
    if (r->start && *r->start)
        return glob_match_n(r->start, line, len) ? ML_START : ML_CONTINUE;
    if (r->cont && *r->cont)
        return glob_match_n(r->cont, line, len) ? ML_CONTINUE : ML_START;
    return ML_START;
}

bool multiline_pino_head(const char *s, size_t n)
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

static bool brace_close(const char *s, size_t n)
{
    return n == 1 && s[0] == '}';
}

bool multiline_object(const char *s, size_t n, multiline_action *action)
{
    size_t a = 0;
    while (a < n && (s[a] == ' ' || s[a] == '\t'))
        a++;
    if (a >= n || s[a] != '{')
        return false;
    size_t b = n;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r'))
        b--;
    if (s[b - 1] != '}')
        return false;
    if (action) {
        // A map like {key: value} starts a record but can have stack frames.
        // Only a quoted key or an empty object looks like standalone JSON.
        a++;
        while (a < b - 1 && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r'))
            a++;
        *action = a == b - 1 || s[a] == '"' ? ML_SINGLE : ML_START;
    }
    return true;
}

static size_t without_cr(const char *s, size_t n)
{
    return n && s[n - 1] == '\r' ? n - 1 : n;
}

bool multiline_python_continuation(const char *group, size_t n, const char *line, size_t len)
{
    len = without_cr(line, len);
    if (multiline_object(line, len, nullptr))
        return python_source(group, n, line, len);
    if (!len || python_chain_line(line, len))
        return true;
    if (is_indented(line, len) && !starts_with(line, len, "  File \""))
        return true;
    bool traceback = starts_with(line, len, "Traceback (most recent call last)");
    return (traceback || is_indented(line, len) || multiline_python_class(line, len)) &&
           python_continues(group, n, traceback);
}

multiline_action multiline_classify_cached(const multiline_rule *r, const char *first,
                                           size_t first_len, const char *line, size_t len,
                                           multiline_panic *panic)
{
    if (r && multiline_single(r, line, len))
        return ML_SINGLE;
    if (!r || r->mode == ML_NONE)
        return ML_START;

    len = without_cr(line, len);
    multiline_action object;
    if (r->mode != ML_PATTERN && multiline_object(line, len, &object)) {
        // A traceback can display a dictionary literal as source code.
        if (r->mode == ML_PYTHON && first && python_source(first, first_len, line, len))
            return ML_CONTINUE;
        return object;
    }
    if (!first)
        return ML_START;
    first_len = without_cr(first, first_len);

    switch (r->mode) {
    case ML_INDENTED:
        return is_indented(line, len) ? ML_CONTINUE : ML_START;
    case ML_JAVA:
        return classify_java(first, first_len, line, len);
    case ML_PYTHON:
        if (starts_with(first, first_len, "Traceback (most recent call last)") ||
            starts_with(first, first_len, "  File \""))
            return multiline_python_continuation(first, first_len, line, len) ? ML_CONTINUE : ML_START;
        return is_indented(line, len) && !starts_with(line, len, "  File \"") ? ML_CONTINUE : ML_START;
    case ML_GO:
        return classify_go(first, first_len, line, len, panic);
    case ML_TIMESTAMP:
        return looks_like_timestamp(line, len) ? ML_START : ML_CONTINUE;

    case ML_NODE:
        if (line_v8_frame(line, len))
            return ML_CONTINUE;
        if (line_error_led(first, first_len)) {
            if (is_indented(line, len))
                return ML_CONTINUE;
            if (brace_close(line, len))
                return ML_END;
        }
        if (multiline_pino_head(first, first_len) && is_indented(line, len))
            return ML_CONTINUE;
        return ML_START;

    case ML_POSTGRES:
        if (is_indented(line, len) || text_postgres_continuation(first, first_len, line, len))
            return ML_CONTINUE;
        return ML_START;

    case ML_AUTO:
        return ML_START;
    case ML_PATTERN:
        return classify_pattern(r, line, len);
    case ML_NONE:
        break;
    }
    return ML_START;
}

// A timestamped failure can introduce a stack with a bare exception class.
// Preserve that context while allowing a console stack after a startup notice.
bool multiline_introduces_error(const char *s, size_t n, bool python)
{
    if (!looks_like_timestamp(s, n))
        return false;
    n = without_cr(s, n);
    if (n && s[n - 1] == ':')
        return true;
    for (size_t i = 0; i < n && i < 96;) {
        while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '['))
            i++;
        size_t start = i;
        while (i < n && s[i] != ' ' && s[i] != '\t' && s[i] != ']')
            i++;
        // A PID or request count can look like a numeric syslog level.
        // Go's standard logger accepts a colon after a level name.
        size_t end = i;
        if (end > start && s[end - 1] == ':')
            end--;
        log_severity level;
        if (end > start && !is_digit(s[start]) && log_severity_parse(s + start, end - start, &level))
            return level >= LOG_SEV_ERROR;
        i++;
    }
    // Keep a timestamp with no explicit level alongside its Python traceback.
    return python;
}

bool multiline_bracketed_level(const char *line, size_t len)
{
    // CoreDNS uses [ERROR] and [INFO]. A Go dump can also contain
    // [signal ...] or a numeric index, neither of which starts a log.
    if (len < 6 || line[0] != '[')
        return false;
    size_t i = 1;
    while (i < len && i <= 13 &&
           ((line[i] >= 'A' && line[i] <= 'Z') || (line[i] >= 'a' && line[i] <= 'z')))
        i++;
    log_severity level;
    return i + 1 < len && line[i] == ']' && (line[i + 1] == ' ' || line[i + 1] == '\t') &&
           log_severity_parse(line + 1, i - 1, &level);
}

multiline_action multiline_classify_auto_cached(multiline_mode mode, const char *first,
                                                size_t first_len, size_t group_len,
                                                const char *line, size_t len, multiline_panic *panic)
{
    // The usual dated line needs no other format probes. PostgreSQL also
    // timestamps its continuation lines, with a space after the date.
    if (mode == ML_TIMESTAMP && len && is_digit(line[0]) && looks_like_timestamp(line, len)) {
        if (first && len > 10 && line[10] == ' ' &&
            text_postgres_continuation(first, first_len, line, len))
            return ML_CONTINUE;
        return ML_START;
    }

    // A klog block quotes each line with a tab, including JSON values.
    if (first && is_indented(line, len)) {
        size_t n = without_cr(first, first_len);
        if (n >= 2 && first[n - 1] == '<' && first[n - 2] == '=' && text_klog_header(first, n)) {
            if (line[0] == '\t')
                return ML_CONTINUE;
            size_t end = without_cr(line, len);
            if (end >= 2 && line[end - 2] == '=' && line[end - 1] == '<')
                return ML_CONTINUE;
            if (starts_with(line, len, " >") && (end == 2 || line[2] == ' '))
                return ML_END;
        }
    }

    if (len && line[0] == '[' && text_envoy_access(line, len))
        return ML_SINGLE;
    const multiline_rule rule = { .mode = mode };
    multiline_action act = multiline_classify_cached(&rule, first, first_len, line, len, panic);
    if (mode == ML_TIMESTAMP && first && act == ML_SINGLE &&
        python_source(first, group_len, line, len))
        return ML_CONTINUE;
    if (first && (mode == ML_TIMESTAMP || mode == ML_GO) && len &&
        (line[0] == 'T' || line[0] == ' ') && multiline_python_header(line, len) &&
        !multiline_introduces_error(first, first_len, true))
        return ML_START;
    if ((mode != ML_TIMESTAMP && mode != ML_GO) || (first && act != ML_CONTINUE) ||
        is_indented(line, len))
        return act;

    // Both modes otherwise absorb undated messages. Check for independent
    // records on a mixed stream without changing its saved mode.
    if (text_nginx_access(line, len) || text_haproxy_access(line, len))
        return ML_SINGLE;
    if (first && (multiline_bracketed_level(line, len) || text_klog_header(line, len) ||
                  text_klog_header(first, first_len)))
        return ML_START;
    if (first && line_error_led(first, first_len))
        return brace_close(line, without_cr(line, len)) ? ML_END : ML_START;
    if (first && line_error_led(line, len) && !follows_python_frame(first, group_len) &&
        !(first_len == group_len && multiline_introduces_error(first, first_len, false)))
        return ML_START;
    return act;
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
           multiline_pino_head(line, len);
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
    return text_klog_header(line, len);
}

bool multiline_postgres_evidence(const char *line, size_t len)
{
    bool part;
    return text_postgres_head(line, len, &part);
}

// Stable on-disk codes in the .voices sidecar.
uint8_t multiline_detect(const char *line, size_t len)
{
    if (multiline_node_evidence(line, len))
        return 2;
    if (multiline_postgres_evidence(line, len))
        return 5;
    if (multiline_leads_timestamp(line, len))
        return 1;
    if (multiline_klog_evidence(line, len))
        return 3;
    return multiline_go_evidence(line, len) ? 4 : 0;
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
