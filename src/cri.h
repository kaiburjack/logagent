/* cri.h -- parser for the CRI container log line format.
 *
 * containerd writes one line per log entry:
 *
 *   2026-08-21T09:00:00.123456789Z stdout F the message
 *   |__________ RFC 3339 _________| |____| | |________|
 *                                   stream tag message
 *
 * The tag is F for a complete line and P for a partial one. The kubelet
 * splits an entry over 16 KiB into P lines and a final F line, and the reader
 * must join them again. The tag is a comma-separated list whose first element
 * is P or F, so "F,foo" is a complete line. */
#ifndef LOGAGENT_CRI_H
#define LOGAGENT_CRI_H

#include <stddef.h>
#include <stdint.h>

/* One byte wide to keep `record` small. See log_severity in record.h. */
typedef enum : uint8_t {
    LOG_STREAM_STDOUT = 0,
    LOG_STREAM_STDERR = 1,
} log_stream;

const char *log_stream_name(log_stream stream);

typedef struct {
    uint64_t    ts_ns;
    log_stream  stream;
    bool        partial; /* tag 'P': the entry continues on the next line */
    const char *msg;     /* points into the caller's buffer, not a copy */
    size_t      msg_len;
} cri_line;

/* Parses one line, given without its newline, into *out. Returns false and
 * leaves *out unchanged if the line is not in this format. The caller then
 * sends the line as it is. */
bool cri_parse(const char *line, size_t len, cri_line *out);

#endif /* LOGAGENT_CRI_H */
