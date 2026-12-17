/* dirread.h -- reads a directory without allocating memory.
 *
 * The reader calls getdents64(2) into a buffer inside the dirread struct,
 * which the caller keeps on its stack. opendir() allocates a buffer for each
 * directory, and each scan opens every directory of the pod log tree, about
 * 200 on a node with 100 containers. musl may return each freed buffer to the
 * kernel and then take a page fault to get it back. */
#ifndef LOGAGENT_DIRREAD_H
#define LOGAGENT_DIRREAD_H

#include <stddef.h>
#include <stdint.h>

/* The same buffer size musl uses for a directory. One read covers a pod or
 * container directory. The root directory needs about one read per twenty
 * pods. */
enum { DIRREAD_BUF = 2048 };

typedef struct {
    int      fd;
    int      error; /* errno of the failed read, 0 if no read failed */
    uint32_t pos;   /* offset of the next entry in buf */
    uint32_t end;   /* end of the data the last read put in buf */
    alignas(8) unsigned char buf[DIRREAD_BUF];
} dirread;

/* Opens the directory at `path`. Returns false on failure, with errno set by
 * open(2): ENOENT if the path does not exist, ENOTDIR if it is a file. */
bool dirread_open(dirread *d, const char *path);

/* Returns the name of the next entry, including "." and "..". Stores the
 * entry's getdents64 type (DT_DIR, DT_REG, DT_UNKNOWN...) in *type if type is
 * not null. Returns nullptr at the end of the directory and on a failed read.
 * d->error is 0 at the end and holds the errno after a failure. It stays set,
 * so later calls also return nullptr. */
const char *dirread_next(dirread *d, unsigned char *type);

void dirread_close(dirread *d);

#endif /* LOGAGENT_DIRREAD_H */
