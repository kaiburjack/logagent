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

#include <stdbool.h>
#include <stddef.h>

#include "parse.h"
#include "util.h"

typedef enum {
    TEXT_NONE = 0,
    TEXT_LOGFMT,
    TEXT_ISTIO,
    TEXT_ENVOY,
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

#endif /* LOGAGENT_TEXT_H */
