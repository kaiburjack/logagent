/* snappy.h -- the raw snappy block compressor that Loki's push API expects.
 *
 * Not the framing format: Loki takes a bare block, a varint of the
 * uncompressed length followed by literals and back-references. There is no
 * decompressor; the agent only writes. The unit tests check the round trip
 * against an independent decoder.
 */
#ifndef LOGAGENT_SNAPPY_H
#define LOGAGENT_SNAPPY_H

#include <stddef.h>

#include "util.h"

/* Worst-case output for n bytes of input: the preamble plus all literals. */
size_t snappy_max_compressed_len(size_t n);

/* Appends the compressed form of in[0..n) to out. Returns 0, or -1 if the
 * buffer could not grow. */
int snappy_compress(buf *out, const char *in, size_t n);

/* The same format, written piece by piece from the caller's buffer `in`:
 * begin; then write to `in` and take, repeatedly; then end. A take compresses
 * and empties `in` once it holds 64 KB or more; until then the caller may
 * still cut it back. No history is kept between takes. `hint` is the expected
 * input length and sizes the leading length varint; a wrong guess costs one
 * move of the output at the end. Each returns 0, or -1 if `out` could not
 * grow; `out` is complete once snappy_stream_end() returns 0. */
typedef struct {
    uint64_t total; /* compressed so far */
    size_t   at;    /* where in `out` the length begins */
    unsigned width; /* bytes reserved there for it */
} snappy_stream;

int snappy_stream_begin(snappy_stream *ss, buf *out, size_t hint);
int snappy_stream_take(snappy_stream *ss, buf *out, buf *in);
int snappy_stream_end(snappy_stream *ss, buf *out, buf *in);

/* Room beyond its final output that a stream over n bytes may reserve in
 * `out`, when at most `between` bytes are written between takes. */
size_t snappy_stream_slack(size_t n, size_t between);

#endif /* LOGAGENT_SNAPPY_H */
