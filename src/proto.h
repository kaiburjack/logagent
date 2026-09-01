/* proto.h -- just enough protobuf for the messages the agent exchanges.
 *
 * Mostly encoding: a Loki push request, and a Cloud Logging write over gRPC.
 * A few wire primitives and a way to nest messages is the whole of it, with
 * no generated code.
 *
 * There is also a reader, which exists for one job: the errors Cloud Logging
 * returns for the entries it refused arrive as a google.rpc.Status carrying a
 * WriteLogEntriesPartialErrors, and over gRPC there is no JSON to read them
 * out of. It parses bytes from the network, so it trusts nothing -- every
 * length is checked against what is left, and a malformed field ends the
 * walk rather than being stepped over.
 *
 * Nesting is the only part with any subtlety. A length-delimited field is
 * prefixed with its byte count, which is not known until the child has been
 * written -- so pb_begin() remembers where the child starts and pb_end()
 * inserts the varint in front of it. The child is always the tail of the
 * buffer at that moment, so the shift touches only the child's own bytes.
 */
#ifndef LOGAGENT_PROTO_H
#define LOGAGENT_PROTO_H

#include <stddef.h>
#include <stdint.h>

#include "util.h"

/* Wire types. The two the encoder mostly writes, plus the fixed-width pair,
 * which appear because google.protobuf.Struct holds every number as a double
 * and because a reader has to recognise what it is asked to skip. */
static constexpr int PB_WIRE_VARINT = 0;
static constexpr int PB_WIRE_I64    = 1;
static constexpr int PB_WIRE_LEN    = 2;
static constexpr int PB_WIRE_I32    = 5;

/* Every function returns 0 on success and -1 if the buffer could not grow. */

/* The general varint. Almost every value written by the push encoder is a
 * field tag or a short length, so the one-byte case is inline and only the
 * rest is a call: between them the two were a tenth of the Loki sink. */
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
/* IEEE 754 binary64, little-endian, which is what a proto3 `double` is on the
 * wire. Cloud Logging holds every jsonPayload number as one of these. */
int pb_double(buf *b, uint32_t field, double v);

/* Nested message. Everything appended between the two calls becomes the body:
 *
 *      size_t m;
 *      pb_begin(b, FIELD, &m);
 *      ... write the child ...
 *      pb_end(b, m);
 *
 * Calls nest, as long as they are closed in the order they were opened.
 */
int pb_begin(buf *b, uint32_t field, size_t *marker);
int pb_end(buf *b, size_t marker);

/* The same, for a child that is expected to need two length bytes rather than
 * one. Reserving one byte is right for the Loki push request, whose inner
 * messages are a label pair and a timestamp; a Cloud Logging entry and the
 * Struct inside it are a few hundred bytes each, so both would shift their
 * whole body forward every time. Measured at 8% of the encoder on a 397-byte
 * entry (`make bench-proto`), which is what this pair exists for.
 *
 * A body that turns out not to need two bytes is still written correctly --
 * the gap is closed, or opened further -- so a wrong guess costs a memmove and
 * nothing else. Guessing wrong in the other direction is what pb_begin does
 * every time here. */
int pb_begin_big(buf *b, uint32_t field, size_t *marker);
int pb_end_big(buf *b, size_t marker);

/* Bytes a varint will occupy, and the same value written at p -- which must
 * have room for it -- returning how many bytes it wrote. The writer is for
 * callers that size a whole message ahead and then lay it down with one
 * reserve and straight-line stores, instead of a framed append per field.
 *
 * Both are inline around a one-byte test. Nearly every varint the agent
 * writes is a length or a small field number under 128, and out of line that
 * case was a call and a return around a single store. The wide arm stays in
 * proto.c, where it belongs and where it is not in anybody's way. */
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

/* A cursor over an encoded message. `bad` latches: once something did not
 * parse, every later call declines, so a caller may walk a whole message and
 * ask once at the end whether any of it was real. */
typedef struct {
    const uint8_t *p;
    const uint8_t *end;
    bool           bad;
} pb_reader;

/* One field, tag and value together. Reading them in one step is deliberate:
 * a reader that hands back a tag and trusts the caller to consume the matching
 * value desynchronises the moment a caller forgets a case. */
typedef struct {
    uint32_t field;
    uint32_t wire;
    /* VARINT, I64 and I32 land here; a fixed-width value is zero-extended. */
    uint64_t varint;
    /* LEN lands here, pointing into the buffer being read -- no copy, and
     * valid only as long as that buffer is. */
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
