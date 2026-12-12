/* deflate.h -- just enough DEFLATE to gzip a request body.
 *
 * One direction only, and one block type: fixed-Huffman DEFLATE (RFC 1951
 * section 3.2.6) inside a gzip wrapper (RFC 1952). Nothing here decompresses,
 * because nothing the agent receives is compressed.
 *
 * WHY THIS EXISTS AT ALL, when src/snappy.c is already here. The OTLP sink
 * sends protobuf that repeats every attribute key on every record, and what
 * that costs is measurable: 647 bytes a record raw against 30 gzipped when
 * batches are full, and 450 against 147 on a quiet node whose batches close on
 * the timer with seven records in them. Snappy on the same bytes manages about
 * a quarter of what gzip does -- its matches are byte-aligned copies with no
 * entropy coding behind them, which is exactly the redundancy this payload is
 * made of. And snappy is not an option regardless: an OTLP receiver accepts
 * gzip, the specification names no other, and Loki's OTLP endpoint answers 400
 * to a snappy body.
 *
 * WHY FIXED HUFFMAN AND NOT DYNAMIC. Dynamic blocks carry their own code
 * tables, which is another three hundred lines to build, length-limit and
 * emit, for something in the range of ten to twenty-five per cent. Fixed
 * blocks need no tables at all: the codes are in the RFC. That is the trade
 * taken here, and it is a trade rather than a shortcut because the number it
 * is measured against is snappy's, not zlib's.
 *
 * The output is a complete gzip member, so it is what `Content-Encoding: gzip`
 * means and what `gunzip` reads.
 */
#ifndef LOGAGENT_DEFLATE_H
#define LOGAGENT_DEFLATE_H

#include <stddef.h>

#include "util.h"

/* The match finder's tables, which are the whole of a compressor's state.
 *
 * They are a hundred and twenty-eight kilobytes, and they are the reason this
 * is a handle rather than a bare function like snappy's: built per call they
 * would be an allocation, a free and a clear of all of it on every batch,
 * which on a small export is measurable against the compression itself. One
 * per sink, made once -- and of those kilobytes a call clears and touches
 * what its input calls for, about a tenth of them for a body of three
 * kilobytes, so a sink on a quiet node never has most of them resident.
 *
 * Not thread-safe, and it does not need to be: a sink is driven from one event
 * loop and compresses one batch at a time. */
typedef struct gzip_ctx gzip_ctx;

gzip_ctx *gzip_new(void);
void      gzip_free(gzip_ctx *ctx);

/* The process's context, for the sinks: its tables, and a stream's window in
 * stream_window(), which the other compressors use as well. A sink encodes
 * and compresses a request in one go on the one thread, so no two of them --
 * sinks, or lanes of one -- are ever in it at once, and one context serves
 * every gzip sink where one each would be a quarter of a megabyte each. Made
 * at the first call and freed by gzip_shared_free(), on the way out; null if
 * it could not be made. */
gzip_ctx *gzip_shared(void);
void      gzip_shared_free(void);

/* An upper bound on what gzip_compress() appends for `n` bytes of input.
 *
 * Fixed-Huffman codes every byte in eight or nine bits, so the stream can grow
 * -- a run of bytes above 143 costs nine bits each. The bound is that worst
 * case plus the gzip header, the trailer and the block header. */
size_t gzip_max_compressed_len(size_t n);

/* Appends one complete gzip member covering `in`. Returns 0, or -1 if the
 * buffer could not grow. An empty input is legal and produces a valid empty
 * member, which is what a receiver expects for an empty body rather than no
 * body at all.
 *
 * Calls are independent: nothing of one input is used to compress the next,
 * so every member stands alone and can be decompressed alone. */
int gzip_compress(gzip_ctx *ctx, buf *out, const char *in, size_t n);

/* One member written a piece at a time, as its input is made: begin, feed any
 * number of pieces, end. The member is the one gzip_compress() would write
 * for all the pieces as one input, byte for byte while the input is inside
 * the window, but the input is never held whole -- the stream keeps a window
 * of what it was given, 128 KB, made at the first stream and kept with the
 * context. `hint` is about how much input is coming, which sizes the match
 * table as gzip_compress() sizes it by the input's length. Each returns 0, or
 * -1 if `out` or the window could not grow; `out` holds the member once
 * gzip_stream_end() has returned 0. */
int gzip_stream_begin(gzip_ctx *ctx, buf *out, size_t hint);
int gzip_stream_feed(gzip_ctx *ctx, buf *out, const void *data, size_t n);
int gzip_stream_end(gzip_ctx *ctx, buf *out);

/* The input written where the stream reads it, rather than copied there: the
 * window itself, to append to -- an encoder's output buffer -- and then
 * gzip_stream_take() to give the stream what was appended. Until then it is
 * the caller's still, and may be cut back: a document that turned out to be
 * one not to send. gzip_stream_end() takes what is left. The buffer is the
 * same one for the life of the context, but its bytes are the stream's to
 * move between calls: a place in it is kept as an offset, never a pointer.
 * More than about thirty kilobytes written between takes grows the window
 * for the rest of the stream, and gzip_stream_slack() no longer bounds it. */
buf *gzip_stream_room(gzip_ctx *ctx);
int  gzip_stream_take(gzip_ctx *ctx, buf *out);

/* The most a stream over n bytes of input asks `out` for past what it has
 * written by its end: room a buffer kept for the next stream needs beyond the
 * member itself. */
size_t gzip_stream_slack(size_t n);

/* Gives back the stream's window, for a sink with nothing to send, and says
 * how many bytes that was; the next stream makes it again. */
size_t gzip_rest(gzip_ctx *ctx);

/* The checksum a member ends in. It is computed by the processor's own
 * instructions where it has them and from tables where it has not, so on any
 * one machine only one way ever runs: the others are reached through
 * gzip_crc32_by(), for the tests to hold every way a machine can take to the
 * others and to the RFC's own figures. */
uint32_t gzip_crc32(const void *data, size_t n);
uint32_t gzip_crc32_tables(const void *data, size_t n);

/* The checksum of what `crc` was the checksum of, followed by `data`:
 * gzip_crc32_more(0, ...) is gzip_crc32(...), and a member decoded in pieces
 * is checked piece by piece (inflate.c). */
uint32_t gzip_crc32_more(uint32_t crc, const void *data, size_t n);

/* Which of its ways gzip_crc32() goes on this machine for a body of any
 * size: "pmull-eor3" for arm64's polynomial multiplication with SHA3's
 * three-way addition, "pmull" for the multiplication alone, "crc32" for its
 * CRC instruction alone; "pclmulqdq" for x86-64's carry-less
 * multiplication; "tables" for none of them. */
const char *gzip_crc32_method(void);

/* The checksum by the way named, which may be any of the above: false, and
 * nothing written, when this machine or this build cannot go that way. */
bool gzip_crc32_by(const char *way, const void *data, size_t n, uint32_t *out);

#endif /* LOGAGENT_DEFLATE_H */
