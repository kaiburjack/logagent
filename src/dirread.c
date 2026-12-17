#include "dirread.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* getdents64(2) writes the kernel's linux_dirent64 records: an 8-byte inode,
 * an 8-byte offset, a 2-byte length, a 1-byte type, then the name. On our
 * 64-bit targets, struct dirent in both glibc and musl has the same layout.
 * This file uses its offsets, and the static_assert below checks them. Fields
 * are read with memcpy, so the alignment of an entry does not matter. */
static constexpr size_t RECLEN_AT = offsetof(struct dirent, d_reclen);
static constexpr size_t TYPE_AT   = offsetof(struct dirent, d_type);
static constexpr size_t NAME_AT   = offsetof(struct dirent, d_name);
static_assert(RECLEN_AT == 16 && TYPE_AT == 18 && NAME_AT == 19,
              "struct dirent is not the kernel's linux_dirent64");

bool dirread_open(dirread *d, const char *path)
{
    d->error = 0;
    d->pos   = 0;
    d->end   = 0;
    d->fd    = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return d->fd >= 0;
}

const char *dirread_next(dirread *d, unsigned char *type)
{
    if (d->pos >= d->end) {
        if (d->error)
            return nullptr;
        long n = syscall(SYS_getdents64, d->fd, d->buf, sizeof(d->buf));
        d->pos = 0;
        d->end = 0;
        if (n <= 0) {
            d->error = n < 0 ? errno : 0;
            return nullptr;
        }
        d->end = (uint32_t)n;
    }

    const unsigned char *e    = d->buf + d->pos;
    size_t               left = d->end - d->pos;
    unsigned short       reclen;
    memcpy(&reclen, e + RECLEN_AT, sizeof(reclen));
    /* Treat an entry the kernel would never write as a failed read. That is
     * an entry shorter than its header plus a terminator, one that runs past
     * the end of the read, or a name without a terminator. */
    if (left < NAME_AT + 1 || reclen < NAME_AT + 1 || reclen > left ||
        !memchr(e + NAME_AT, '\0', reclen - NAME_AT)) {
        d->error = EIO;
        d->pos   = d->end;
        return nullptr;
    }
    d->pos += reclen;
    if (type)
        *type = e[TYPE_AT];
    return (const char *)e + NAME_AT;
}

void dirread_close(dirread *d)
{
    if (d->fd >= 0)
        close(d->fd);
    d->fd = -1;
}
