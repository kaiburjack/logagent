#ifndef LOGAGENT_MULTILINE_H
#define LOGAGENT_MULTILINE_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    ML_NONE = 0,
    ML_INDENTED,
    ML_JAVA,
    ML_PYTHON,
    ML_GO,
    ML_TIMESTAMP,
    ML_PATTERN,
    ML_NODE,
    ML_POSTGRES,
    ML_AUTO,
} multiline_mode;

typedef struct {
    multiline_mode mode;

    const char *start;
    const char *cont;

    uint64_t flush_timeout_ms;
    uint32_t max_lines;
    size_t   max_bytes;
} multiline_rule;

typedef enum {
    ML_START,
    ML_CONTINUE,
    ML_END,
} multiline_action;

multiline_action multiline_classify(const multiline_rule *r, const char *first, size_t first_len,
                                    const char *line, size_t len);

bool multiline_mode_from_name(const char *name, multiline_mode *out);

multiline_rule multiline_rule_defaults(void);

bool multiline_leads_timestamp(const char *line, size_t len);

bool multiline_node_evidence(const char *line, size_t len);

bool multiline_go_evidence(const char *line, size_t len);
bool multiline_go_dump_within(const char *msg, size_t len);

bool multiline_klog_evidence(const char *line, size_t len);

bool multiline_postgres_evidence(const char *line, size_t len);

static inline bool multiline_active(const multiline_rule *r)
{
    return r && r->mode != ML_NONE;
}

#endif
