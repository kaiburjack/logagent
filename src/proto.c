#include "proto.h"

#include <string.h>

/* Both wide arms are entered only with v >= 0x80; the inline callers in
 * proto.h have already dealt with everything smaller. */
size_t pb_varint_size_wide(uint64_t v)
{
    size_t n = 1;
    while (v >= 0x80) {
        v >>= 7;
        n++;
    }
    return n;
}

size_t pb_varint_put_wide(char *p, uint64_t v)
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

/* Moves the n bytes at p up by k: a length that outgrew the bytes held back
 * for it, making room below the body it describes.
 *
 * That is an overlapping move, and so memmove's by rights -- and not given to
 * it, because a C library may do one a byte at a time whenever source and
 * destination are not aligned alike. k is one to three, so here they never
 * are, and musl, which is what the release binary is linked against, then
 * spends four instructions on every byte of every stream body of every push.
 *
 * Top down, a block at a time, each block read whole before any of it is
 * written. What is written lands k above where it was read, which is above
 * everything not yet read, so nothing is overwritten before its turn. */
static void shift_up(char *p, size_t n, size_t k)
{
    char *top = p + n; /* one past what is still to be moved */
    while (top - p >= 64) {
        uint64_t w[8];
        top -= sizeof(w);
        memcpy(w, top, sizeof(w));
        memcpy(top + k, w, sizeof(w));
    }
    while (top - p >= 8) {
        uint64_t w;
        top -= sizeof(w);
        memcpy(&w, top, sizeof(w));
        memcpy(top + k, &w, sizeof(w));
    }
    while (top > p) {
        top--;
        top[k] = top[0];
    }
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
    shift_up(b->p + marker + 1, body, n - 1);
    varint_put(b->p + marker, body);
    b->len += n - 1;
    return 0;
}

int pb_fixed64(buf *b, uint32_t field, uint64_t v)
{
    if (pb_tag(b, field, PB_WIRE_I64) != 0 || buf_reserve(b, 8) != 0)
        return -1;
    char *p = b->p + b->len;
    for (unsigned i = 0; i < 8; i++)
        p[i] = (char)((v >> (i * 8)) & 0xff);
    b->len += 8;
    return 0;
}

int pb_double(buf *b, uint32_t field, double v)
{
    /* Through memcpy rather than a union or a cast: it is the one spelling
     * that is not an aliasing violation, and every compiler folds it to a
     * register move. */
    uint64_t bits;
    memcpy(&bits, &v, sizeof bits);
    return pb_fixed64(b, field, bits);
}

/* ------------------------------------------------------------- reading -- */

void pb_read_init(pb_reader *r, const void *data, size_t len)
{
    r->p   = data;
    r->end = r->p + len;
    r->bad = false;
}

static bool read_varint(pb_reader *r, uint64_t *out)
{
    uint64_t v     = 0;
    unsigned shift = 0;

    while (r->p < r->end) {
        uint8_t byte = *r->p++;
        /* Ten bytes is the most a 64-bit value can occupy; the tenth carries
         * one bit. An eleventh means the encoding is not one. */
        if (shift > 63) {
            r->bad = true;
            return false;
        }
        v |= (uint64_t)(byte & 0x7f) << shift;
        if (!(byte & 0x80)) {
            *out = v;
            return true;
        }
        shift += 7;
    }
    /* Ran off the end mid-varint. */
    r->bad = true;
    return false;
}

static uint64_t load_le(const uint8_t *p, unsigned n)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < n; i++)
        v |= (uint64_t)p[i] << (i * 8);
    return v;
}

bool pb_read(pb_reader *r, pb_field *f)
{
    if (r->bad || r->p >= r->end)
        return false;

    uint64_t tag;
    if (!read_varint(r, &tag))
        return false;

    memset(f, 0, sizeof *f);
    /* Field number zero does not exist, and accepting it would let a run of
     * zero bytes read as an endless message of empty fields. The ceiling is
     * the format's: 29 bits. Taken from the tag with a cast instead, a number
     * above 2^32 wraps and answers for whatever small field it lands on --
     * a status code, or an entry in a partial-failure list. */
    uint64_t field = tag >> 3;
    if (field == 0 || field > 536870911u) {
        r->bad = true;
        return false;
    }
    f->field = (uint32_t)field;
    f->wire  = (uint32_t)(tag & 7);

    switch (f->wire) {
    case PB_WIRE_VARINT:
        return read_varint(r, &f->varint);

    case PB_WIRE_I64:
        if ((size_t)(r->end - r->p) < 8)
            break;
        f->varint = load_le(r->p, 8);
        r->p += 8;
        return true;

    case PB_WIRE_LEN: {
        uint64_t n;
        if (!read_varint(r, &n))
            return false;
        /* The one check the whole reader exists for: a length is a claim made
         * by the sender, and this is where it stops being taken on trust. */
        if (n > (uint64_t)(r->end - r->p))
            break;
        f->data = r->p;
        f->len  = (size_t)n;
        r->p += n;
        return true;
    }

    case PB_WIRE_I32:
        if ((size_t)(r->end - r->p) < 4)
            break;
        f->varint = load_le(r->p, 4);
        r->p += 4;
        return true;

    default:
        /* 3 and 4 are the group markers, removed from the language before
         * proto3; 6 and 7 have never meant anything. */
        break;
    }

    r->bad = true;
    return false;
}

int pb_begin_big(buf *b, uint32_t field, size_t *marker)
{
    if (pb_tag(b, field, PB_WIRE_LEN) != 0 || buf_reserve(b, 2) != 0)
        return -1;
    *marker = b->len;
    b->len += 2;
    return 0;
}

int pb_end_big(buf *b, size_t marker)
{
    size_t body = b->len - marker - 2;
    size_t n    = pb_varint_size(body);

    if (n == 2) {
        /* What the reservation was for: 128 through 16383 bytes, written where
         * it stands with nothing moved. */
        b->p[marker]     = (char)(0x80 | (body & 0x7f));
        b->p[marker + 1] = (char)(body >> 7);
        return 0;
    }
    if (n == 1) {
        /* Smaller than expected. Close the gap -- one byte of the child moves,
         * which is the same shift pb_end() would have paid in reverse. */
        memmove(b->p + marker + 1, b->p + marker + 2, body);
        b->p[marker] = (char)body;
        b->len -= 1;
        return 0;
    }
    /* Larger than two bytes can say. Same argument as pb_end(): the child is
     * the tail of the buffer, so only its own bytes move. */
    if (buf_reserve(b, n - 2) != 0)
        return -1;
    shift_up(b->p + marker + 2, body, n - 2);
    varint_put(b->p + marker, body);
    b->len += n - 2;
    return 0;
}
