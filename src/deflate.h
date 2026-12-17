/* deflate.h -- just enough DEFLATE to gzip a request body.
 *
 * Compression only: fixed-Huffman blocks (RFC 1951 section 3.2.6) in a gzip
 * member (RFC 1952). Gzip because OTLP names no other encoding, and on OTLP's
 * repetitive protobuf snappy saves only a quarter as much. Fixed codes need
 * no tables; dynamic blocks would cost about 300 more lines for 10 to 25%
 * smaller output. */
#ifndef LOGAGENT_DEFLATE_H
#define LOGAGENT_DEFLATE_H

#include <stddef.h>
#include <stdint.h>

#include "util.h"

/* The match finder's tables (128 KB), allocated once per sink rather than per
 * batch. A call touches only what its input needs (a tenth for a 3 KB body).
 * Not thread-safe: a sink compresses one batch at a time on one thread. */
typedef struct gzip_ctx gzip_ctx;

gzip_ctx *gzip_new(void);
void      gzip_free(gzip_ctx *ctx);

/* The process's shared context, whose stream window is stream_window(), also
 * used by the other compressors. Sinks compress on one thread, one request at
 * a time, so one context serves them all. Made on the first call, freed by
 * gzip_shared_free(); null if it could not be made. */
gzip_ctx *gzip_shared(void);
void      gzip_shared_free(void);

/* One member written in pieces: begin, feed, end. The input is never held
 * whole, only a 128 KB window kept with the context. The member is the same
 * however the input is cut, while the input fits in that window. An empty
 * input gives a valid empty member, and members are independent. `hint` (the
 * expected input size) sizes the hash table. Each returns 0, or -1 if `out`
 * or the window could not grow. */
int gzip_stream_begin(gzip_ctx *ctx, buf *out, size_t hint);
int gzip_stream_feed(gzip_ctx *ctx, buf *out, const void *data, size_t n);
int gzip_stream_end(gzip_ctx *ctx, buf *out);

/* The window itself, for an encoder to write input into instead of copying:
 * append, then gzip_stream_take() hands the appended bytes to the stream.
 * Until then the caller may cut them back; gzip_stream_end() takes the rest.
 * The bytes move between calls, so keep offsets, not pointers. Writing more
 * than about 30 KB between takes grows the window, and gzip_stream_slack()
 * no longer bounds it. */
buf *gzip_stream_room(gzip_ctx *ctx);
int  gzip_stream_take(gzip_ctx *ctx, buf *out);

/* The most a stream over `n` input bytes needs in `out` beyond the member:
 * spare room to keep in a buffer reused for the next stream. */
size_t gzip_stream_slack(size_t n);

/* Frees the stream's window, for a sink with nothing to send, and returns its
 * size in bytes; the next stream makes it again. */
size_t gzip_rest(gzip_ctx *ctx);

/* The CRC-32 a member ends with, by the processor's instructions where it has
 * them, else by table. */
uint32_t gzip_crc32(const void *data, size_t n);

/* Continues a CRC over `data`: gzip_crc32_more(0, ...) is gzip_crc32(...), so
 * a member decoded in pieces is checked piece by piece (inflate.c). */
uint32_t gzip_crc32_more(uint32_t crc, const void *data, size_t n);

/* The CRC by the named way, for the tests: "tables", "crc32" (arm64's CRC
 * instruction), "pmull" (arm64 polynomial multiply), "pmull-eor3" (the same
 * with SHA3's three-way XOR) or "pclmulqdq" (x86-64 carry-less multiply).
 * False, writing nothing, when this machine or build lacks that way. */
bool gzip_crc32_by(const char *way, const void *data, size_t n, uint32_t *out);

/* The length and distance alphabets from RFC 1951 section 3.2.5: the base
 * value and the number of extra bits of length codes 257 to 285 and of
 * distance codes 0 to 29. deflate.c writes with them and inflate.c reads with
 * them. */
extern const uint16_t DEFLATE_LEN_BASE[29];
extern const uint8_t  DEFLATE_LEN_EXTRA[29];
extern const uint16_t DEFLATE_DIST_BASE[30];
extern const uint8_t  DEFLATE_DIST_EXTRA[30];

#endif /* LOGAGENT_DEFLATE_H */
