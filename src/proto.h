/* proto.h -- just enough protobuf for the messages the agent exchanges.
 *
 * Encoding without generated code, and a reader for responses. The reader
 * takes bytes from the network: every length is checked against what is
 * left, and a malformed field ends the walk.
 *
 * A nested message is prefixed with its length, known only once it is
 * written: pb_begin() remembers where the child starts and pb_end() inserts
 * the varint. The child is the buffer's tail, so only its own bytes shift.
 */
#ifndef LOGAGENT_PROTO_H
#define LOGAGENT_PROTO_H

#include <stddef.h>
#include <stdint.h>

#include "util.h"

/* Wire types. I64 and I32 too: Struct holds every number as a double, and the
 * reader must recognise what it skips. */
static constexpr int PB_WIRE_VARINT = 0;
static constexpr int PB_WIRE_I64    = 1;
static constexpr int PB_WIRE_LEN    = 2;
static constexpr int PB_WIRE_I32    = 5;

/* Every function returns 0 on success and -1 if the buffer could not grow. */

/* The one-byte case is inline: most varints are a tag or a short length. */
int pb_varint_slow(buf *b, uint64_t v);

static inline int pb_varint(buf *b, uint64_t v)
{
    if (v < 0x80) {
        if (buf_reserve(b, 1) != 0)
            return -1;
        b->p[b->len++] = (char)v;
        return 0;
    }
    return pb_varint_slow(b, v);
}
int pb_tag(buf *b, uint32_t field, uint32_t wire);

int pb_uint64(buf *b, uint32_t field, uint64_t v);
int pb_int64(buf *b, uint32_t field, int64_t v);
int pb_int32(buf *b, uint32_t field, int32_t v);
int pb_bytes(buf *b, uint32_t field, const void *p, size_t n);
int pb_string(buf *b, uint32_t field, const char *s);
int pb_fixed64(buf *b, uint32_t field, uint64_t v);
/* A proto3 double: IEEE 754 binary64, little-endian. */
int pb_double(buf *b, uint32_t field, double v);

/* Nested message: everything appended between the two calls is its body.
 *
 *      size_t m;
 *      pb_begin(b, FIELD, &m);
 *      ... write the child ...
 *      pb_end(b, m);
 *
 * Calls nest if closed in the order opened. */
int pb_begin(buf *b, uint32_t field, size_t *marker);
int pb_end(buf *b, size_t marker);

/* The same with two length bytes reserved, for children of 128 to 16383
 * bytes such as a Cloud Logging entry (pb_begin would shift each: 8% of the
 * encoder, `make bench-proto`). A wrong guess costs one memmove. */
int pb_begin_big(buf *b, uint32_t field, size_t *marker);
int pb_end_big(buf *b, size_t marker);

/* A varint's size, and the varint written at p (which must have room),
 * returning its length: for callers that size a message before writing it. */
size_t pb_varint_size_wide(uint64_t v);
size_t pb_varint_put_wide(char *p, uint64_t v);

static inline size_t pb_varint_size(uint64_t v)
{
    return v < 0x80 ? 1 : pb_varint_size_wide(v);
}

static inline size_t pb_varint_put(char *p, uint64_t v)
{
    if (v < 0x80) {
        *p = (char)v;
        return 1;
    }
    return pb_varint_put_wide(p, v);
}

/* ------------------------------------------------------------- reading -- */

/* A cursor over an encoded message. `bad` latches: after a parse failure every
 * call declines, so a caller can check once at the end. */
typedef struct {
    const uint8_t *p;
    const uint8_t *end;
    bool           bad;
} pb_reader;

/* One field, tag and value read together, so a caller cannot desynchronise
 * the reader by forgetting to consume a value. */
typedef struct {
    uint32_t field;
    uint32_t wire;
    /* VARINT, I64 and I32 land here; a fixed-width value is zero-extended. */
    uint64_t varint;
    /* LEN: points into the buffer being read; valid as long as it is. */
    const void *data;
    size_t      len;
} pb_field;

void pb_read_init(pb_reader *r, const void *data, size_t len);

/* Reads the next field. False at the end of the message and on the first
 * thing that does not parse; pb_read_ok() tells the two apart. */
bool pb_read(pb_reader *r, pb_field *f);

/* Whether everything read so far parsed. */
static inline bool pb_read_ok(const pb_reader *r)
{
    return !r->bad;
}

#endif /* LOGAGENT_PROTO_H */
