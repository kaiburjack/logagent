/* snappy.h -- the raw block compressor, which is what Loki's push API wants.
 *
 * Not the framing format: Loki sets Content-Encoding: snappy and expects a
 * bare block -- a varint of the uncompressed length followed by literals and
 * back-references. There is no decompressor here because the agent only ever
 * writes; the round-trip is checked in the unit tests against an independent
 * decoder, and end to end against Loki itself.
 */
#ifndef LOGAGENT_SNAPPY_H
#define LOGAGENT_SNAPPY_H

#include <stddef.h>

#include "util.h"

/* Worst case for n bytes of input, which is the size of the preamble plus a
 * pure-literal encoding. Compression can expand incompressible data. */
size_t snappy_max_compressed_len(size_t n);

/* Appends the compressed form of in[0..n) to out. Returns 0, or -1 if the
 * buffer could not grow. */
int snappy_compress(buf *out, const char *in, size_t n);

/* The same block format written a piece at a time, as its input is made, in
 * the caller's own buffer: begin; write to `in`, the buffer an encoder writes
 * into anyway, and take; end. A take compresses what `in` holds once that is
 * 64 KB or more, and empties it -- until then it may be cut back -- so the
 * input is never held whole, and since snappy names nothing outside what it
 * compressed together, nothing is kept behind it either. `hint` is about how
 * long the input will be, which sizes the length the format begins with; a
 * hint of the wrong width costs a move of the output at the end, nothing
 * more. Each returns 0, or -1 if `out` could not grow; `out` holds the
 * compressed input once snappy_stream_end() has returned 0. */
typedef struct {
    uint64_t total; /* compressed so far */
    size_t   at;    /* where in `out` the length begins */
    unsigned width; /* the bytes held there for it */
} snappy_stream;

int snappy_stream_begin(snappy_stream *ss, buf *out, size_t hint);
int snappy_stream_take(snappy_stream *ss, buf *out, buf *in);
int snappy_stream_end(snappy_stream *ss, buf *out, buf *in);

/* The most a stream over n bytes asks `out` for past what it has written by
 * its end, when at most `between` bytes are written between takes: room a
 * buffer kept for the next stream needs beyond the output. */
size_t snappy_stream_slack(size_t n, size_t between);

#endif /* LOGAGENT_SNAPPY_H */
