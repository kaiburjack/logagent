/* text.h -- parsing log lines that are not JSON.
 *
 * JSON logging is a choice somebody has to make, and plenty of workloads have
 * not made it -- including Istio's sidecar, whose access log is a positional
 * text line by default and whose own operational lines are tab-separated. A
 * log agent that can only read JSON leaves the interesting half of a mesh
 * unqueryable, or forces every mesh to be reconfigured.
 *
 * So: three parsers for formats that are common enough to be worth knowing by
 * name, filling exactly the same parsed_line the JSON path fills, so that
 * everything downstream -- severity, routing on a field, structured metadata
 * -- works the same way whatever the line looked like.
 *
 *   logfmt   key=value pairs anywhere in the line
 *   istio    the sidecar's own lines: <rfc3339> TAB <level> TAB <scope> TAB
 *            <message>, and Envoy access log lines, told apart per line
 *   envoy    Envoy's default access log line, positionally
 *
 * There is no regex engine here and there is not going to be one: these are
 * fixed shapes, and a pattern language that anybody with ConfigMap access can
 * point at a hot loop is a liability rather than a feature.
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
    /* Not a format: an instruction to find one. Lines are probed against
     * the parsers, most specific first, and the winner is remembered per
     * stream -- a memo, not a verdict, because a container can change its
     * voice at any time. Each line tries the remembered parser first (one
     * probe, the price a lock would pay) and goes back through detection
     * when that parser declines. A line nothing recognises ships as a
     * plain message. */
    TEXT_AUTO,
} text_mode;

bool        text_mode_from_name(const char *name, text_mode *out);
const char *text_mode_name(text_mode mode);

/* Parses one line. Returns false when the line does not have the shape the
 * mode expects, which leaves it to travel as a plain message -- the same
 * outcome as a line that is not JSON.
 *
 * `out` is filled exactly as the JSON parser fills it: message, timestamp when
 * the format carries one, severity when it says one, and lifted fields. The
 * limits in `cfg` -- max_fields, max_field_bytes -- apply here too.
 */
bool text_parse(text_mode mode, arena *scratch, const json_parse_config *cfg, const char *line,
                size_t len, parsed_line *out);

/* One probe for TEXT_AUTO: tries the parsers on this line, most specific
 * first, filling `out` and returning the mode that recognised it -- the
 * stream's next memo -- or TEXT_NONE with `out` untouched. `hint` is the
 * stream's current memo, tried before the chain under the chain's own
 * strictness: it may only accelerate the answer, never change it. Pass
 * TEXT_NONE for no hint. */
text_mode text_detect(arena *scratch, const json_parse_config *cfg, const char *line, size_t len,
                      parsed_line *out, text_mode hint);

/* Every field name the access log parser can produce, written into `out` and
 * returned as a count. Fixed, unlike the keys lifted out of JSON or logfmt,
 * which are whatever the application chose to log -- so this is the one part
 * of "which fields exist" that can be answered without reading any records,
 * and it is what the web interface offers for the field condition.
 *
 * Sourced from the parser's own tables rather than written out again, because
 * a list of field names that drifts from the parser is worse than no list. */
uint32_t text_access_log_fields(const char **out, uint32_t cap);

/* Whether a line opens the way PostgreSQL's and Pgpool-II's do -- the stamp,
 * then within log_line_prefix's reach a tag followed by a colon and two
 * spaces -- and, when it does, whether that tag names a part of the message
 * above it (DETAIL, HINT, STATEMENT, ...) rather than a severity. The
 * joiner's evidence and its continuation test, kept beside the parser so
 * the two cannot disagree about what the format looks like. */
bool text_postgres_head(const char *line, size_t len, bool *part);

#endif /* LOGAGENT_TEXT_H */
