#include "snappy_ref.h"

static bool copy_back(buf *out, size_t off, size_t len)
{
    if (off == 0 || off > out->len)
        return false;
    for (size_t i = 0; i < len; i++)
        if (buf_putc(out, out->p[out->len - off]) != 0)
            return false;
    return true;
}

bool snappy_ref_uncompress(const char *in, size_t n, buf *out)
{
    size_t   ip    = 0;
    uint64_t ulen  = 0;
    unsigned shift = 0;

    for (;;) {
        if (ip >= n || shift > 56)
            return false;
        unsigned char c = (unsigned char)in[ip++];
        ulen |= (uint64_t)(c & 0x7f) << shift;
        if (!(c & 0x80))
            break;
        shift += 7;
    }

    while (ip < n) {
        unsigned char tag = (unsigned char)in[ip++];
        size_t        len, off;

        switch (tag & 0x03) {
        case 0:
            len = tag >> 2;
            if (len >= 60) {
                size_t cnt = len - 59;
                if (ip + cnt > n)
                    return false;
                size_t v = 0;
                for (size_t i = 0; i < cnt; i++)
                    v |= (size_t)(unsigned char)in[ip + i] << (8 * i);
                ip += cnt;
                len = v;
            }
            len += 1;
            if (ip + len > n || buf_append(out, in + ip, len) != 0)
                return false;
            ip += len;
            break;

        case 1:
            if (ip + 1 > n)
                return false;
            len = 4 + ((tag >> 2) & 0x07);
            off = ((size_t)(tag >> 5) << 8) | (unsigned char)in[ip];
            ip += 1;
            if (!copy_back(out, off, len))
                return false;
            break;

        case 2:
            if (ip + 2 > n)
                return false;
            len = 1 + (tag >> 2);
            off = (size_t)(unsigned char)in[ip] | ((size_t)(unsigned char)in[ip + 1] << 8);
            ip += 2;
            if (!copy_back(out, off, len))
                return false;
            break;

        default:
            if (ip + 4 > n)
                return false;
            len = 1 + (tag >> 2);
            off = 0;
            for (size_t i = 0; i < 4; i++)
                off |= (size_t)(unsigned char)in[ip + i] << (8 * i);
            ip += 4;
            if (!copy_back(out, off, len))
                return false;
            break;
        }
    }

    return out->len == ulen;
}
