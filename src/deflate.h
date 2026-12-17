#ifndef LOGAGENT_DEFLATE_H
#define LOGAGENT_DEFLATE_H

#include <stddef.h>
#include <stdint.h>

#include "util.h"

typedef struct gzip_ctx gzip_ctx;

gzip_ctx *gzip_new(void);
void      gzip_free(gzip_ctx *ctx);

gzip_ctx *gzip_shared(void);
void      gzip_shared_free(void);

int gzip_stream_begin(gzip_ctx *ctx, buf *out, size_t hint);
int gzip_stream_feed(gzip_ctx *ctx, buf *out, const void *data, size_t n);
int gzip_stream_end(gzip_ctx *ctx, buf *out);

buf *gzip_stream_room(gzip_ctx *ctx);
int  gzip_stream_take(gzip_ctx *ctx, buf *out);

size_t gzip_stream_slack(size_t n);

size_t gzip_rest(gzip_ctx *ctx);

uint32_t gzip_crc32(const void *data, size_t n);

uint32_t gzip_crc32_more(uint32_t crc, const void *data, size_t n);

bool gzip_crc32_by(const char *way, const void *data, size_t n, uint32_t *out);

extern const uint16_t DEFLATE_LEN_BASE[29];
extern const uint8_t  DEFLATE_LEN_EXTRA[29];
extern const uint16_t DEFLATE_DIST_BASE[30];
extern const uint8_t  DEFLATE_DIST_EXTRA[30];

#endif
