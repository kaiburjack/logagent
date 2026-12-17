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

bool text_postgres_head(const char *line, size_t len, bool *part);

#endif
