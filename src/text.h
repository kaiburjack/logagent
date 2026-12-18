#ifndef LOGAGENT_TEXT_H
#define LOGAGENT_TEXT_H

#include <stddef.h>

#include "parse.h"
#include "util.h"

typedef enum {
    TEXT_NONE = 0,
    TEXT_LOGFMT,
    TEXT_ISTIO,
    TEXT_ENVOY,
    TEXT_SPRING,
    TEXT_NGINX,
    TEXT_NEXTJS,
    TEXT_VARNISH,
    TEXT_KLOG,
    TEXT_NATS,
    TEXT_REDIS,
    TEXT_ZEROLOG,
    TEXT_HAPROXY,
    TEXT_NODE,
    TEXT_GO,
    TEXT_POSTGRES,
    TEXT_AUTO,
} text_mode;

bool text_mode_from_name(const char *name, text_mode *out);

int text_month(const char *s);

bool text_parse(text_mode mode, arena *scratch, const json_parse_config *cfg, const char *line,
                size_t len, parsed_line *out);

text_mode text_detect(arena *scratch, const json_parse_config *cfg, const char *line, size_t len,
                      parsed_line *out, text_mode hint);

// Probe one alternative in an editable ordered format program.
bool text_probe(text_mode mode, bool retry, arena *scratch, const json_parse_config *cfg,
                const char *line, size_t len, parsed_line *out);

bool text_postgres_head(const char *line, size_t len, bool *part);
bool text_postgres_continuation(const char *first, size_t first_len, const char *line, size_t len);
bool text_nginx_access(const char *line, size_t len);
bool text_haproxy_access(const char *line, size_t len);
bool text_envoy_access(const char *line, size_t len);
bool text_klog_header(const char *line, size_t len);

typedef struct {
    const char *s;
    size_t      len;
} text_token;

typedef struct {
    text_token key, val;
    bool       plain, esc;
} logfmt_pair;

// Borrowed slices of one line. A zero count means the normal parser must
// rescan (e.g. more pairs than fit here).
typedef struct logfmt_scan {
    size_t      count;
    logfmt_pair pairs[64];
} logfmt_scan;

bool text_scan_logfmt(const char *line, size_t len, logfmt_scan *scan);
unsigned text_scan_fields(const char *s, size_t len, log_field *fields, unsigned cap,
                          bool *plain);

static inline bool text_logfmt_lead(const char *line, size_t len)
{
    // Keep indented context in its group and skip timestamp-led lines.
    if (!len)
        return false;
    char c = line[0];
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static inline bool text_logfmt_record(const char *line, size_t len, logfmt_scan *scan)
{
    return text_logfmt_lead(line, len) && text_scan_logfmt(line, len, scan);
}

// Istio and Go accept a complete line of at least two pairs.
bool text_probe_logfmt_single(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out);

// One physical line. Pass nullptr when the tailer hasn't already scanned it.
bool text_parse_logfmt_scan(arena *scratch, const json_parse_config *cfg, const char *line,
                            size_t len, parsed_line *out, const logfmt_scan *scan);

// Apply the configured role lists to an already decoded map in input order.
bool text_project_logfmt(arena *scratch, const json_parse_config *cfg, const char *line,
                         size_t head, size_t len, parsed_line *out, const log_field *fields,
                         bool plain, size_t count);

#endif
