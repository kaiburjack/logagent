/* dirread.h -- reading a directory without an allocation.
 *
 * getdents64(2) into a buffer inside the reader, on the caller's stack.
 * opendir() allocates one per directory, and each scan opens every directory
 * of the pod log tree (about 200 on a node of 100 containers); musl may give
 * each block back to the kernel and fault it in again. */
#ifndef LOGAGENT_DIRREAD_H
#define LOGAGENT_DIRREAD_H

#include <stddef.h>
#include <stdint.h>

/* musl's directory buffer size: a pod or container directory fits in one
 * read; the root needs one read per twenty pods or so. */
enum { DIRREAD_BUF = 2048 };

typedef struct {
    int      fd;
    int      error; /* errno of a read that failed, 0 while none has */
    uint32_t pos;   /* the next entry, in buf */
    uint32_t end;   /* the end of what the last read put in buf */
    alignas(8) unsigned char buf[DIRREAD_BUF];
} dirread;

/* Opens the directory at `path`. False on failure, errno from open(2):
 * ENOENT when gone, ENOTDIR for a file. */
bool dirread_open(dirread *d, const char *path);

/* The next entry's name; its getdents64 type (DT_DIR, DT_REG, DT_UNKNOWN...)
 * goes to *type unless type is null. "." and ".." are returned too. nullptr
 * at the end and on a failed read; d->error tells which, and stays set. */
const char *dirread_next(dirread *d, unsigned char *type);

/* Back to the first entry. False, errno set, when the seek fails. */
bool dirread_rewind(dirread *d);

void dirread_close(dirread *d);

#endif /* LOGAGENT_DIRREAD_H */
