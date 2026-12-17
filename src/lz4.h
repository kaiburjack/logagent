#ifndef LOGAGENT_LZ4_H
#define LOGAGENT_LZ4_H

#include <stddef.h>

#include "util.h"

typedef struct lz4_ctx lz4_ctx;

lz4_ctx *lz4_new(void);
void     lz4_free(lz4_ctx *ctx);

lz4_ctx *lz4_shared(void);
void     lz4_shared_free(void);
int      lz4_stream_begin(lz4_ctx *ctx, buf *out, size_t hint);
int      lz4_stream_feed(lz4_ctx *ctx, buf *out, const void *data, size_t n);
int      lz4_stream_end(lz4_ctx *ctx, buf *out);

buf *lz4_stream_room(lz4_ctx *ctx);
int  lz4_stream_take(lz4_ctx *ctx, buf *out);

size_t lz4_stream_slack(size_t n);

size_t lz4_rest(lz4_ctx *ctx);

#endif
