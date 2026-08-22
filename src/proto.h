/* proto.h -- just enough protobuf to write a Loki push request.
 *
 * Encoding only: the agent never parses protobuf, so there is no decoder here
 * and no generated code. Four wire primitives and a way to nest messages is
 * the whole of it.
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

/* Wire types. Only these two occur in the messages we write. */
#define PB_WIRE_VARINT 0
#define PB_WIRE_LEN    2

/* Every function returns 0 on success and -1 if the buffer could not grow. */

int pb_varint(buf *b, uint64_t v);
int pb_tag(buf *b, uint32_t field, uint32_t wire);

int pb_uint64(buf *b, uint32_t field, uint64_t v);
int pb_int64(buf *b, uint32_t field, int64_t v);
int pb_int32(buf *b, uint32_t field, int32_t v);
int pb_bytes(buf *b, uint32_t field, const void *p, size_t n);
int pb_string(buf *b, uint32_t field, const char *s);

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

/* Bytes a varint will occupy. Exposed for size estimation. */
size_t pb_varint_size(uint64_t v);

#endif /* LOGAGENT_PROTO_H */
