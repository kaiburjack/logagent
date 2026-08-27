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

size_t pb_varint_put(char *p, uint64_t v)
{
    char *at = p;
    while (v >= 0x80) {
        *at++ = (char)((v & 0x7f) | 0x80);
        v >>= 7;
    }
    *at = (char)v;
    return (size_t)(at - p) + 1;
}

/* Writes v at p, which must have room for pb_varint_size(v) bytes. */
static void varint_put(char *p, uint64_t v)
{
    (void)pb_varint_put(p, v);
}

int pb_varint_slow(buf *b, uint64_t v)
{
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
    /* One byte held back for the length. It covers any body under 128 bytes,
     * which is every structured-metadata pair and most entries, and pb_end()
     * can then fill it in place instead of shifting the child along. */
    if (buf_reserve(b, 1) != 0)
        return -1;
    *marker = b->len;
    b->len += 1;
    return 0;
}

int pb_end(buf *b, size_t marker)
{
    size_t body = b->len - marker - 1;
    size_t n    = pb_varint_size(body);

    if (n == 1) {
        b->p[marker] = (char)body;
        return 0;
    }

    /* The body outgrew the byte reserved for its length. The child is the tail
     * of the buffer, so this shifts only its own bytes, and the cost over a
     * whole message is its size times the nesting depth -- three, for a push
     * request -- which is what the reservation above avoids paying at all in
     * the common case. */
    if (buf_reserve(b, n - 1) != 0)
        return -1;
    memmove(b->p + marker + n, b->p + marker + 1, body);
    varint_put(b->p + marker, body);
    b->len += n - 1;
    return 0;
}
