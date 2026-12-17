#ifndef LOGAGENT_INFLATE_H
#define LOGAGENT_INFLATE_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    GUNZIP_OK,
    GUNZIP_STOPPED,
    GUNZIP_TRUNCATED,
    GUNZIP_CORRUPT,
    GUNZIP_NOMEM,
} gunzip_status;

typedef bool gunzip_out(void *ud, const unsigned char *p, size_t n);

gunzip_status gunzip(const void *in, size_t n, gunzip_out *out, void *ud, uint64_t *produced);

const char *gunzip_status_name(gunzip_status s);

#endif
