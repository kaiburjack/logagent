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

#endif /* LOGAGENT_SNAPPY_H */
