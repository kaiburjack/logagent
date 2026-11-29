/* lz4.h -- the LZ4 frame format's compressor, for an OTLP/HTTP receiver that
 * takes Content-Encoding: lz4: the OpenTelemetry Collector does, and so does
 * Loki's OTLP endpoint.
 *
 * Why it is here at all: an OTLP request repeats itself so heavily that the
 * compressor is most of what an OTLP sink costs, and on such bodies LZ4 is two
 * to three times quicker than this tree's gzip for a fifth to a third more
 * bytes on the wire. The OTLP specification names only gzip, so this is a
 * receiver's to accept and the sink's to be told: gzip stays the default.
 *
 * The frame (lz4_Frame_format.md): magic, a descriptor saying independent
 * blocks of up to 4 MB and no checksums but the descriptor's own, the blocks,
 * an end mark. No content checksum: it is optional, the receiver parses what
 * comes out as protobuf, and xxHash over every byte would cost about as much
 * as the compression it is there to check. There is no decompressor, for the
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

#endif /* LOGAGENT_LZ4_H */
