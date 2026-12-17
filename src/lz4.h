/* lz4.h -- an LZ4 frame compressor, for OTLP/HTTP receivers that accept
 * Content-Encoding: lz4 (the OpenTelemetry Collector and Loki's OTLP
 * endpoint).
 *
 * On OTLP bodies LZ4 is two to three times faster than this tree's gzip for
 * 20 to 40% more bytes. OTLP names only gzip, so gzip stays the default.
 *
 * Frames (lz4_Frame_format.md) carry only the descriptor's checksum: the
 * content checksum is optional and would cost about as much as compressing.
 * lz4_compress() writes independent blocks of up to 4 MB, a stream linked
 * blocks of 64 KB. No decompressor (see snappy.h); tests/lz4_ref.c and the
 * real lz4 decode this output. */
#ifndef LOGAGENT_LZ4_H
#define LOGAGENT_LZ4_H

#include <stddef.h>

#include "util.h"

/* The largest frame for `n` input bytes: all blocks stored, plus framing. */
size_t lz4_max_compressed_len(size_t n);

/* Appends a frame holding in[0..n) to out. Returns 0, or -1 if the buffer
 * could not grow. */
int lz4_compress(buf *out, const char *in, size_t n);

/* One frame written in pieces, like gzip_stream_begin() (deflate.h): begin,
 * feed, end. Blocks are 64 KB and linked; the context keeps a 256 KB window
 * and the 32 KB match table, made at the first stream. `hint` (the expected
 * input size) sizes the part of the table a stream clears. */
typedef struct lz4_ctx lz4_ctx;

lz4_ctx *lz4_new(void);
void     lz4_free(lz4_ctx *ctx);

/* The process's shared context, like gzip_shared(); its stream window is
 * stream_window(). Freed by lz4_shared_free(); null if it could not be made. */
lz4_ctx *lz4_shared(void);
void     lz4_shared_free(void);
int      lz4_stream_begin(lz4_ctx *ctx, buf *out, size_t hint);
int      lz4_stream_feed(lz4_ctx *ctx, buf *out, const void *data, size_t n);
int      lz4_stream_end(lz4_ctx *ctx, buf *out);

/* Like gzip_stream_room(): the window, for an encoder to append input to;
 * lz4_stream_take() hands it over. Writing a block or more between takes
 * grows the window for the rest of the stream. */
buf *lz4_stream_room(lz4_ctx *ctx);
int  lz4_stream_take(lz4_ctx *ctx, buf *out);

/* Like gzip_stream_slack(), for a frame. */
size_t lz4_stream_slack(size_t n);

/* Like gzip_rest(). */
size_t lz4_rest(lz4_ctx *ctx);

#endif /* LOGAGENT_LZ4_H */
