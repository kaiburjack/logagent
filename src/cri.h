/* cri.h -- the CRI container log line format.
 *
 * containerd writes one line per log entry:
 *
 *   2026-08-21T09:00:00.123456789Z stdout F the message
 *   |__________ RFC 3339 _________| |____| | |________|
 *                                   stream tag message
 *
 * The tag is F for a complete line and P for a partial one: the kubelet splits
 * anything longer than 16 KiB into several P records followed by a final F,
 * and reassembling those is not optional -- a stack trace or a long JSON line
 * arrives in pieces otherwise.
 *
 * The tag field is formally a comma-separated list whose first element is the
 * P/F indicator, so "F,foo" parses as a full line.
 */
#ifndef LOGAGENT_CRI_H
#define LOGAGENT_CRI_H

#include <stddef.h>
#include <stdint.h>

/* A byte wide: this sits in `record`, whose size is the agent's memory
 * budget in miniature. See log_severity in record.h. */
typedef enum : uint8_t {
    LOG_STREAM_STDOUT = 0,
    LOG_STREAM_STDERR = 1,
} log_stream;

const char *log_stream_name(log_stream stream);

typedef struct {
    uint64_t    ts_ns;
    log_stream  stream;
    bool        partial; /* 'P': the entry continues in the next line */
    const char *msg;     /* points into the caller's buffer, not a copy */
    size_t      msg_len;
} cri_line;

/* Parses one line with the trailing newline already removed. Returns false if
 * the line does not match the format, in which case *out is untouched; the
 * caller decides what to do with unparseable bytes (logagent ships them as-is
 * rather than dropping log data). */
bool cri_parse(const char *line, size_t len, cri_line *out);

#endif /* LOGAGENT_CRI_H */
