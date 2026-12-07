/* lz4.h -- the LZ4 frame format's compressor, for an OTLP/HTTP receiver that
 * takes Content-Encoding: lz4: the OpenTelemetry Collector does, and so does
 * Loki's OTLP endpoint.
 *
 * Why it is here at all: an OTLP request repeats itself so heavily that the
 * compressor is most of what an OTLP sink costs, and on such bodies LZ4 is two
 * to three times quicker than this tree's gzip for a fifth to two fifths more
 * bytes on the wire. The OTLP specification names only gzip, so this is a
 * receiver's to accept and the sink's to be told: gzip stays the default.
 *
 * The frame (lz4_Frame_format.md): magic, a descriptor saying how the blocks
 * are made and no checksums but the descriptor's own, the blocks, an end
 * mark -- independent blocks of up to 4 MB from lz4_compress(), linked ones
 * of 64 KB from a stream. No content checksum: it is optional, the receiver
 * parses what comes out as protobuf, and xxHash over every byte would cost
 * about as much as the compression it is there to check. There is no decompressor, for the
 * reason snappy.h gives; tests/lz4_ref.c is one written from the format
 * description, and the real lz4 decodes what this writes too.
 */
#ifndef LOGAGENT_LZ4_H
#define LOGAGENT_LZ4_H

#include <stddef.h>

#include "util.h"

/* The most n bytes of input can take as a frame: every block stored as it is,
 * plus the framing. */
size_t lz4_max_compressed_len(size_t n);

/* Appends a frame holding in[0..n) to out. Returns 0, or -1 if the buffer
 * could not grow. */
int lz4_compress(buf *out, const char *in, size_t n);

/* One frame written a piece at a time, as its input is made: begin, feed any
 * number of pieces, end. Its blocks are linked -- each may name the 64 KB
 * before it -- and 64 KB each, so the input is never held whole: the stream
 * keeps a window of it, 256 KB, made at the first stream and kept with the
 * context with the match table's 32 KB. `hint` is about how much input is
 * coming, which sizes the part of the table a stream clears. Each returns 0,
 * or -1 if `out` or the window could not grow; `out` holds the frame once
 * lz4_stream_end() has returned 0. */
typedef struct lz4_ctx lz4_ctx;

lz4_ctx *lz4_new(void);
void     lz4_free(lz4_ctx *ctx);

/* The process's context, for the sinks, as gzip_shared() is gzip's: its
 * stream's window is stream_window(). Freed by lz4_shared_free(), on the way
 * out; null if it could not be made. */
lz4_ctx *lz4_shared(void);
void     lz4_shared_free(void);
int      lz4_stream_begin(lz4_ctx *ctx, buf *out, size_t hint);
int      lz4_stream_feed(lz4_ctx *ctx, buf *out, const void *data, size_t n);
int      lz4_stream_end(lz4_ctx *ctx, buf *out);

/* The input written where the stream reads it, rather than copied there: the
 * window itself, to append to -- an encoder's output buffer -- and then
 * lz4_stream_take() to give the stream what was appended. Until then it is
 * the caller's still, and may be cut back. lz4_stream_end() takes what is
 * left. The buffer is the same one for the life of the context, but its bytes
 * are the stream's to move between calls: a place in it is kept as an
 * offset, never a pointer. A block or more written between takes grows the
 * window for the rest of the stream. */
buf *lz4_stream_room(lz4_ctx *ctx);
int  lz4_stream_take(lz4_ctx *ctx, buf *out);

/* The most a stream over n bytes of input asks `out` for past what it has
 * written by its end: room a buffer kept for the next stream needs beyond the
 * frame itself. */
size_t lz4_stream_slack(size_t n);

/* Gives back the stream's window, for a sink with nothing to send, and says
 * how many bytes that was; the next stream makes it again. */
size_t lz4_rest(lz4_ctx *ctx);

#endif /* LOGAGENT_LZ4_H */
