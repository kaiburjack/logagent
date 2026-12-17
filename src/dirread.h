#ifndef LOGAGENT_DIRREAD_H
#define LOGAGENT_DIRREAD_H

#include <stddef.h>
#include <stdint.h>

enum { DIRREAD_BUF = 2048 };

typedef struct {
    int      fd;
    int      error;
    uint32_t pos;
    uint32_t end;
    alignas(8) unsigned char buf[DIRREAD_BUF];
} dirread;

bool dirread_open(dirread *d, const char *path);

const char *dirread_next(dirread *d, unsigned char *type);

void dirread_close(dirread *d);

#endif
