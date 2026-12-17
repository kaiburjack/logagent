#ifndef LOGAGENT_CRI_H
#define LOGAGENT_CRI_H

#include <stddef.h>
#include <stdint.h>

typedef enum : uint8_t {
    LOG_STREAM_STDOUT = 0,
    LOG_STREAM_STDERR = 1,
} log_stream;

const char *log_stream_name(log_stream stream);

typedef struct {
    uint64_t    ts_ns;
    log_stream  stream;
    bool        partial;
    const char *msg;
    size_t      msg_len;
} cri_line;

bool cri_parse(const char *line, size_t len, cri_line *out);

#endif
