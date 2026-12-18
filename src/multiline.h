#ifndef LOGAGENT_MULTILINE_H
#define LOGAGENT_MULTILINE_H

#include <stddef.h>
#include <stdint.h>

#include "util.h"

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
    const char *single;
    const glob_plan *single_plan;
    const glob_plan *boundary;
    const struct join_program *program;
    struct config *owner;
    const struct json_parse_config *json;
    uint64_t    pattern_hash;

    uint64_t flush_timeout_ms;
    uint32_t max_lines;
    size_t   max_bytes;
} multiline_rule;

typedef enum {
    ML_START,
    ML_CONTINUE,
    ML_END,
    ML_SINGLE,
} multiline_action;

// Keep this observation only while the same first line remains open.
typedef enum : uint8_t {
    ML_PANIC_UNCHECKED, ML_PANIC_ABSENT, ML_PANIC_PRESENT
} multiline_panic;

// Pass the whole open group for Python (a chained traceback needs its last
// non-blank line). All other modes only use the first line.
multiline_action multiline_classify_cached(const multiline_rule *r, const char *first,
                                           size_t first_len, const char *line, size_t len,
                                           multiline_panic *panic);

static inline multiline_action multiline_classify(const multiline_rule *r, const char *first,
                                                  size_t first_len, const char *line, size_t len)
{
    multiline_panic panic = ML_PANIC_UNCHECKED;
    return multiline_classify_cached(r, first, first_len, line, len, &panic);
}

// In auto mode first points to the full group. Most probes need just its header.
multiline_action multiline_classify_auto_cached(multiline_mode mode, const char *first,
                                                size_t first_len, size_t group_len,
                                                const char *line, size_t len, multiline_panic *panic);

static inline multiline_action multiline_classify_auto(multiline_mode mode, const char *first,
                                                       size_t first_len, size_t group_len,
                                                       const char *line, size_t len)
{
    multiline_panic panic = ML_PANIC_UNCHECKED;
    return multiline_classify_auto_cached(mode, first, first_len, group_len, line, len, &panic);
}

bool multiline_mode_from_name(const char *name, multiline_mode *out);

multiline_rule multiline_rule_defaults(void);

bool multiline_leads_timestamp(const char *line, size_t len);

bool multiline_node_evidence(const char *line, size_t len);

bool multiline_python_header(const char *line, size_t len);
bool multiline_python_exception(const char *group, size_t n);
bool multiline_python_continuation(const char *group, size_t n, const char *line, size_t len);

bool multiline_go_evidence(const char *line, size_t len);
bool multiline_go_registers(const char *group, size_t group_len, const char *line, size_t len);
bool multiline_go_dump_within(const char *msg, size_t len);

bool multiline_klog_evidence(const char *line, size_t len);

bool multiline_postgres_evidence(const char *line, size_t len);

bool multiline_python_class(const char *s, size_t n);
bool multiline_introduces_error(const char *s, size_t n, bool python);
bool multiline_bracketed_level(const char *line, size_t len);
bool multiline_go_frame(const char *s, size_t n);
bool multiline_pino_head(const char *s, size_t n);
bool multiline_object(const char *s, size_t n, multiline_action *action);
uint8_t multiline_detect(const char *line, size_t len);
static inline multiline_mode multiline_detected_mode(uint8_t code)
{
    static const multiline_mode MODES_BY_CODE[] = {
        ML_NONE, ML_TIMESTAMP, ML_NODE, ML_INDENTED, ML_GO, ML_POSTGRES,
    };
    return code < _Countof(MODES_BY_CODE) ? MODES_BY_CODE[code] : ML_NONE;
}

static inline bool multiline_single(const multiline_rule *r, const char *line, size_t len)
{
    if (!r->single)
        return false;
    if (len && line[len - 1] == '\r')
        len--;
    return r->single_plan ? glob_plan_match(r->single_plan, line, len)
                          : glob_match_n(r->single, line, len);
}

static inline bool multiline_active(const multiline_rule *r)
{
    return r && r->mode != ML_NONE;
}

#endif
