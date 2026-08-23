#include "proto.h"

#include <string.h>

size_t pb_varint_size(uint64_t v)
{
    size_t n = 1;
    while (v >= 0x80) {
        v >>= 7;
        n++;
    }
    return n;
}

/* Writes v at p, which must have room for pb_varint_size(v) bytes. */
static void varint_put(char *p, uint64_t v)
{
    while (v >= 0x80) {
        *p++ = (char)((v & 0x7f) | 0x80);
        v >>= 7;
    }
    *p = (char)v;
}

int pb_varint(buf *b, uint64_t v)
{
    /* One byte covers every field tag in the push request and most lengths,
     * and the general path below measures with one loop and then writes with
     * another. Between them the two were an eighth of the Loki sink's whole
     * profile, nearly all of it for values under 128. */
    if (v < 0x80) {
        if (buf_reserve(b, 1) != 0)
            return -1;
        b->p[b->len++] = (char)v;
        return 0;
    }

    size_t n = pb_varint_size(v);
    if (buf_reserve(b, n) != 0)
        return -1;
    varint_put(b->p + b->len, v);
    b->len += n;
    return 0;
}

int pb_tag(buf *b, uint32_t field, uint32_t wire)
{
    return pb_varint(b, ((uint64_t)field << 3) | wire);
}

int pb_uint64(buf *b, uint32_t field, uint64_t v)
{
    if (pb_tag(b, field, PB_WIRE_VARINT) != 0)
        return -1;
    return pb_varint(b, v);
}

/* proto3 sign-extends a negative int32/int64 to 64 bits, so both go through
 * the same cast. Timestamps before 1970 are the only way we would ever see
 * one, and they cost ten bytes rather than being wrong. */
int pb_int64(buf *b, uint32_t field, int64_t v)
{
    return pb_uint64(b, field, (uint64_t)v);
}

int pb_int32(buf *b, uint32_t field, int32_t v)
{
    return pb_uint64(b, field, (uint64_t)(int64_t)v);
}

int pb_bytes(buf *b, uint32_t field, const void *p, size_t n)
{
    if (pb_tag(b, field, PB_WIRE_LEN) != 0 || pb_varint(b, n) != 0)
        return -1;
    return buf_append(b, p, n);
}

int pb_string(buf *b, uint32_t field, const char *s)
{
    return pb_bytes(b, field, s, strlen(s));
}

int pb_begin(buf *b, uint32_t field, size_t *marker)
{
    if (pb_tag(b, field, PB_WIRE_LEN) != 0)
        return -1;
    *marker = b->len;
    return 0;
}

int pb_end(buf *b, size_t marker)
{
    size_t body = b->len - marker;
    size_t n    = pb_varint_size(body);

    if (buf_reserve(b, n) != 0)
        return -1;

    /* The child is the tail of the buffer, so this shifts only its own bytes:
     * the cost over a whole message is proportional to its size times the
     * nesting depth, which for a push request is three. */
    memmove(b->p + marker + n, b->p + marker, body);
    varint_put(b->p + marker, body);
    b->len += n;
    return 0;
}
