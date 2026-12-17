#ifndef LOGAGENT_PROTO_H
#define LOGAGENT_PROTO_H

#include <stddef.h>
#include <stdint.h>

#include "util.h"

static constexpr int PB_WIRE_VARINT = 0;
static constexpr int PB_WIRE_I64    = 1;
static constexpr int PB_WIRE_LEN    = 2;
static constexpr int PB_WIRE_I32    = 5;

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
int pb_double(buf *b, uint32_t field, double v);

int pb_begin(buf *b, uint32_t field, size_t *marker);
int pb_end(buf *b, size_t marker);

int pb_begin_big(buf *b, uint32_t field, size_t *marker);
int pb_end_big(buf *b, size_t marker);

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

typedef struct {
    const uint8_t *p;
    const uint8_t *end;
    bool           bad;
} pb_reader;

typedef struct {
    uint32_t field;
    uint32_t wire;
    uint64_t varint;
    const void *data;
    size_t      len;
} pb_field;

void pb_read_init(pb_reader *r, const void *data, size_t len);

bool pb_read(pb_reader *r, pb_field *f);

static inline bool pb_read_ok(const pb_reader *r)
{
    return !r->bad;
}

#endif
