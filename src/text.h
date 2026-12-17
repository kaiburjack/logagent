/* text.h -- parsers for common log formats that are not JSON.
 *
 * Each parser fills the same parsed_line the JSON path fills, so severity,
 * routing on a field and structured metadata work the same for every format.
 *
 * No regex engine, on purpose: these are fixed shapes, and a pattern language
 * set from a ConfigMap would run in a hot loop.
 */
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
    /* Detect the format. Each line tries the parsers, most specific first,
     * and the winner is remembered per stream. A line tries the remembered
     * parser first and goes back through detection when it declines, since a
     * container can change format. A line nothing recognises ships as a
     * plain message. */
    TEXT_AUTO,
} text_mode;

bool        text_mode_from_name(const char *name, text_mode *out);
const char *text_mode_name(text_mode mode);

/* Parses one line into `out` as the JSON parser would: message, timestamp and
 * severity when the format has them, and lifted fields, within cfg's limits.
 * Returns false when the line does not have the mode's shape; it then ships
 * as a plain message. */
bool text_parse(text_mode mode, arena *scratch, const json_parse_config *cfg, const char *line,
                size_t len, parsed_line *out);

/* One TEXT_AUTO probe: tries the parsers, most specific first, fills `out`
 * and returns the mode that matched, or TEXT_NONE with `out` untouched.
 * `hint` (TEXT_NONE for none) is the stream's remembered mode. It is tried
 * first but under the same rules, so it can speed up the result, never
 * change it. */
text_mode text_detect(arena *scratch, const json_parse_config *cfg, const char *line, size_t len,
                      parsed_line *out, text_mode hint);

/* Writes every field name the access log parser can produce into `out` (at
 * most `cap`) and returns the count. Read from the parser's own tables so the
 * list cannot drift. */
uint32_t text_access_log_fields(const char **out, uint32_t cap);

/* Whether a line starts like a PostgreSQL or Pgpool-II line: a timestamp,
 * then within the log_line_prefix a tag followed by ":  ". If so, `*part` is
 * set when the tag is a part of the message above (DETAIL, HINT, STATEMENT,
 * ...) rather than a severity. The multiline joiner uses it, so the parser
 * and the joiner agree on the format. */
bool text_postgres_head(const char *line, size_t len, bool *part);

#endif /* LOGAGENT_TEXT_H */
