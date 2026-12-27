#include "parser_api.h"

#include <string.h>

#include "cri.h"
#include "multiline.h"
#include "text.h"

// The tailer removes LF. Keep the classifiers usable on CRLF input too,
// without modifying the span retained by the scanner or formatter.
static size_t line_len(const pat_value *a)
{
    return a->len && a->s[a->len - 1] == '\r' ? a->len - 1 : a->len;
}

// Adapt simple line predicates. Some native probes handle CR themselves.
#define LINE(name, probe, length)                                    \
    static bool name(const pat_value *a, const pat_value *b)         \
    {                                                               \
        (void)b;                                                    \
        return probe(a->s, length);                                 \
    }

LINE(leads_timestamp, multiline_leads_timestamp, line_len(a))
LINE(bracketed_level, multiline_bracketed_level, line_len(a))
LINE(klog_header, text_klog_header, line_len(a))
LINE(postgres_header, multiline_postgres_evidence, line_len(a))
LINE(nginx_access, text_nginx_access, a->len)
LINE(haproxy_access, text_haproxy_access, a->len)
LINE(envoy_access, text_envoy_access, a->len)
LINE(go_header, multiline_go_evidence, line_len(a))
LINE(go_frame, multiline_go_frame, line_len(a))
LINE(go_dump_within, multiline_go_dump_within, line_len(a))
LINE(node_header, multiline_node_evidence, line_len(a))
LINE(node_error, line_error_led, line_len(a))
LINE(v8_frame, line_v8_frame, line_len(a))
LINE(pino_header, multiline_pino_head, line_len(a))
LINE(python_header, multiline_python_header, a->len)
LINE(python_class, multiline_python_class, line_len(a))
LINE(python_exception, multiline_python_exception, a->len)

#undef LINE

static bool is_timestamp(const pat_value *a, const pat_value *b)
{
    (void)b;
    uint64_t ns;
    uint8_t  digits;
    return parse_ts_from_text(a->s, line_len(a), &ns, &digits);
}

static bool is_rfc3339(const pat_value *a, const pat_value *b)
{
    (void)b;
    uint64_t ns;
    return rfc3339_parse(a->s, line_len(a), &ns);
}

static bool is_severity(const pat_value *a, const pat_value *b)
{
    (void)b;
    log_severity level;
    return log_severity_parse(a->s, line_len(a), &level);
}

static bool severity_at_least(const pat_value *a, const pat_value *b)
{
    log_severity level, threshold;
    return log_severity_parse(a->s, line_len(a), &level) &&
           log_severity_parse(b->s, line_len(b), &threshold) && level >= threshold;
}

static bool syslog_severity(const pat_value *a, const pat_value *b, pat_value *out)
{
    (void)b;
    // Both syslog headers encode PRI as 8 * facility + severity.
    if (!a->len || a->len > 3 || (a->len > 1 && a->s[0] == '0'))
        return false;
    unsigned pri = 0;
    for (size_t i = 0; i < a->len; i++) {
        unsigned d = (unsigned)(a->s[i] - '0');
        if (d > 9)
            return false;
        pri = 10 * pri + d;
    }
    if (pri > 191)
        return false;
    // Use the same one-digit syslog mapping as a captured severity.
    char digit = (char)('0' + pri % 8);
    log_severity level;
    if (!log_severity_parse(&digit, 1, &level))
        return false;
    const char *name = log_severity_name(level);
    *out = (pat_value){ .s = name, .len = strlen(name) };
    return true;
}

static bool error_header(const pat_value *a, const pat_value *b)
{
    (void)b;
    return multiline_introduces_error(a->s, a->len, false);
}

static bool python_context(const pat_value *a, const pat_value *b)
{
    (void)b;
    return multiline_introduces_error(a->s, a->len, true);
}

static bool is_logfmt(const pat_value *a, const pat_value *b)
{
    (void)b;
    logfmt_scan scan;
    return text_scan_logfmt(a->s, a->len, &scan);
}

static bool logfmt_record(const pat_value *a, const pat_value *b)
{
    return text_logfmt_lead(a->s, a->len) && is_logfmt(a, b);
}

static bool is_object(const pat_value *a, const pat_value *b)
{
    (void)b;
    multiline_action action;
    return multiline_object(a->s, a->len, &action) && action == ML_SINGLE;
}

static bool is_map(const pat_value *a, const pat_value *b)
{
    (void)b;
    multiline_action action;
    return multiline_object(a->s, a->len, &action) && action == ML_START;
}

static bool is_cri(const pat_value *a, const pat_value *b)
{
    (void)b;
    cri_line line;
    return cri_parse(a->s, line_len(a), &line);
}

static bool cri_partial(const pat_value *a, const pat_value *b)
{
    (void)b;
    cri_line line;
    return cri_parse(a->s, line_len(a), &line) && line.partial;
}

static bool is_http_status(const pat_value *a, const pat_value *b)
{
    (void)b;
    return line_len(a) == 3 && a->s[0] >= '1' && a->s[0] <= '5' &&
           a->s[1] >= '0' && a->s[1] <= '9' && a->s[2] >= '0' && a->s[2] <= '9';
}

static bool is_http_error(const pat_value *a, const pat_value *b)
{
    return is_http_status(a, b) && a->s[0] >= '4';
}

static bool is_http_server_error(const pat_value *a, const pat_value *b)
{
    return is_http_status(a, b) && a->s[0] == '5';
}

static bool postgres_primary(const pat_value *a, const pat_value *b)
{
    (void)b;
    bool detail;
    return text_postgres_head(a->s, line_len(a), &detail) && !detail;
}

static bool postgres_part(const pat_value *a, const pat_value *b)
{
    (void)b;
    bool detail;
    return text_postgres_head(a->s, line_len(a), &detail) && detail;
}

static bool postgres_detail(const pat_value *a, const pat_value *b)
{
    return text_postgres_continuation(a->s, line_len(a), b->s, line_len(b));
}

static bool go_registers(const pat_value *a, const pat_value *b)
{
    return multiline_go_registers(a->s, line_len(a), b->s, line_len(b));
}

static bool python_file(const pat_value *a, const pat_value *b)
{
    return a->len && a->s[0] == ' ' && python_header(a, b);
}

static bool python_continuation(const pat_value *a, const pat_value *b)
{
    const multiline_rule rule = { .mode = ML_PYTHON };
    return multiline_classify(&rule, a->s, a->len, b->s, b->len) == ML_CONTINUE;
}

const parser_function *parser_log_lookup(const char *name)
{
#define ONE(fn) { .name = #fn, .signature = PARSER_TEXT, .test = (fn) }
#define TWO(fn) { .name = #fn, .signature = PARSER_PAIR, .test = (fn) }
    static const parser_function functions[] = {
        { .name = "syslog_severity", .signature = PARSER_TEXT, .slice = syslog_severity },
        ONE(leads_timestamp), ONE(is_timestamp), ONE(is_rfc3339), ONE(is_severity),
        TWO(severity_at_least), ONE(bracketed_level), ONE(error_header), ONE(python_context),
        ONE(is_logfmt), ONE(logfmt_record), ONE(is_object), ONE(is_map),
        ONE(is_cri), ONE(cri_partial), ONE(klog_header),
        ONE(nginx_access), ONE(haproxy_access), ONE(envoy_access),
        ONE(is_http_status), ONE(is_http_error), ONE(is_http_server_error),
        ONE(postgres_header), ONE(postgres_primary), ONE(postgres_part), TWO(postgres_detail),
        ONE(go_header), ONE(go_frame), TWO(go_registers), ONE(go_dump_within),
        ONE(node_header), ONE(node_error), ONE(v8_frame), ONE(pino_header),
        ONE(python_header), ONE(python_file), ONE(python_class), ONE(python_exception),
        TWO(python_continuation),
    };
#undef ONE
#undef TWO
    for (unsigned i = 0; i < _Countof(functions); i++)
        if (!strcmp(name, functions[i].name))
            return &functions[i];
    return nullptr;
}
