/* dirread.h -- reading a directory without an allocation.
 *
 * open(2), and getdents64(2) into a buffer the reader holds, which lives
 * where the reader does -- on the caller's stack. opendir() has libc
 * allocate that buffer instead and closedir() free it, and the watcher's
 * scan opens every directory of the pod log tree: two hundred of them a scan
 * on a node of a hundred containers, each a two-kilobyte block that musl's
 * allocator may hand back to the kernel at once and fault in again for the
 * next. */
#ifndef LOGAGENT_DIRREAD_H
#define LOGAGENT_DIRREAD_H

#include <stddef.h>
#include <stdint.h>

/* As large as musl's own directory buffer: a container's directory and a
 * pod's fit in one read, the tree's root takes a read for every twenty pods
 * or so. */
enum { DIRREAD_BUF = 2048 };

typedef struct {
    int      fd;
    int      error; /* errno of a read that failed, 0 while none has */
    uint32_t pos;   /* the next entry, in buf */
    uint32_t end;   /* the end of what the last read put in buf */
    alignas(8) unsigned char buf[DIRREAD_BUF];
} dirread;

/* Opens the directory at `path`. False, errno set as open(2) set it, when it
 * cannot -- ENOENT for one that is gone, ENOTDIR for a file. */
bool dirread_open(dirread *d, const char *path);

/* The next entry's name, and its type as getdents64 gives it (DT_DIR, DT_REG,
 * DT_UNKNOWN where the filesystem does not say...) in *type unless that is
 * null. "." and ".." are entries like any other. nullptr at the end, and
 * from a read that failed: d->error tells the two apart, and stays set. */
const char *dirread_next(dirread *d, unsigned char *type);

/* Back to the first entry. False, errno set, when the directory cannot be
 * sought. */
bool dirread_rewind(dirread *d);

void dirread_close(dirread *d);

#endif /* LOGAGENT_DIRREAD_H */
