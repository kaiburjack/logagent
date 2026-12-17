#ifndef LOGAGENT_SNAPPY_H
#define LOGAGENT_SNAPPY_H

#include <stddef.h>

#include "util.h"

size_t snappy_max_compressed_len(size_t n);

typedef struct {
    uint64_t total;
    size_t   at;
    unsigned width;
} snappy_stream;

int snappy_stream_begin(snappy_stream *ss, buf *out, size_t hint);
int snappy_stream_take(snappy_stream *ss, buf *out, buf *in);
int snappy_stream_end(snappy_stream *ss, buf *out, buf *in);

size_t snappy_stream_slack(size_t n, size_t between);

#endif
