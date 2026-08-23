#include "checkpoint.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "log.h"
#include "util.h"

#define CHECKPOINT_MAGIC "logagent-positions 1"

typedef struct {
    dev_t    dev;
    ino_t    ino;
    uint64_t offset;
    char    *path;
} cp_entry;

struct checkpoint {
    char     *path;
    cp_entry *entries;
    uint32_t  count;
    uint32_t  cap;
    bool      dirty;
    bool      existed; /* a position file was present at startup */
};

static cp_entry *find(const checkpoint *cp, dev_t dev, ino_t ino)
{
    for (uint32_t i = 0; i < cp->count; i++) {
        if (cp->entries[i].dev == dev && cp->entries[i].ino == ino)
            return &cp->entries[i];
    }
    return NULL;
}

static cp_entry *insert(checkpoint *cp, dev_t dev, ino_t ino, uint64_t offset, const char *path)
{
    if (cp->count == cp->cap) {
        uint32_t  cap = cp->cap ? cp->cap * 2 : 64;
        cp_entry *e   = realloc(cp->entries, (size_t)cap * sizeof(*e));
        if (!e)
            return NULL;
        cp->entries = e;
        cp->cap     = cap;
    }
    cp_entry *e = &cp->entries[cp->count];
    e->dev      = dev;
    e->ino      = ino;
    e->offset   = offset;
    e->path     = strdup(path);
    if (!e->path)
        return NULL;
    cp->count++;
    return e;
}

static void load(checkpoint *cp)
{
    FILE *f = fopen(cp->path, "re");
    if (!f) {
        if (errno != ENOENT)
            log_warn("checkpoint: cannot read %s: %s", cp->path, strerror(errno));
        /* Dirty so that the first flush creates the file even with nothing in
         * it. Its mere existence tells the next start that this node has been
         * collected before, which is what stops a crash from being mistaken
         * for a fresh install. */
        cp->dirty = true;
        return;
    }
    cp->existed = true;

    char line[4096];
    if (!fgets(line, sizeof(line), f) || strncmp(line, CHECKPOINT_MAGIC, strlen(CHECKPOINT_MAGIC)) != 0) {
        log_warn("checkpoint: %s is not a position file, ignoring it", cp->path);
        fclose(f);
        return;
    }

    unsigned skipped = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long dev, ino, off;
        int                path_pos = 0;
        if (sscanf(line, "%llu %llu %llu %n", &dev, &ino, &off, &path_pos) < 3 || path_pos == 0) {
            skipped++;
            continue;
        }
        char *path = line + path_pos;
        size_t plen = strlen(path);
        while (plen && (path[plen - 1] == '\n' || path[plen - 1] == '\r'))
            path[--plen] = '\0';
        if (plen == 0) {
            skipped++;
            continue;
        }
        if (!insert(cp, (dev_t)dev, (ino_t)ino, off, path))
            break;
    }
    fclose(f);

    if (skipped)
        log_warn("checkpoint: skipped %u malformed line(s) in %s", skipped, cp->path);
    log_info("checkpoint: loaded %u position(s) from %s", cp->count, cp->path);
}

checkpoint *checkpoint_open(const char *path)
{
    checkpoint *cp = calloc(1, sizeof(*cp));
    if (!cp)
        return NULL;
    cp->path = strdup(path);
    if (!cp->path) {
        free(cp);
        return NULL;
    }
    load(cp);
    return cp;
}

void checkpoint_close(checkpoint *cp)
{
    if (!cp)
        return;
    for (uint32_t i = 0; i < cp->count; i++)
        free(cp->entries[i].path);
    free(cp->entries);
    free(cp->path);
    free(cp);
}

bool checkpoint_lookup(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t *out_offset)
{
    const cp_entry *e = find(cp, dev, ino);
    if (!e)
        return false;
    *out_offset = e->offset;
    return true;
}

void checkpoint_update(checkpoint *cp, const source *src)
{
    cp_entry *e = find(cp, src->dev, src->ino);
    if (e && e->path && src->path && strcmp(e->path, src->path) != 0) {
        /* The inode is now reachable at a different name. checkpoint_gc()
         * identifies a stale entry by stat()ing its path, so an entry left
         * pointing at the old name is either collected while still live or
         * kept forever, depending on what took that name over. */
        char *dup = strdup(src->path);
        if (dup) {
            free(e->path);
            e->path   = dup;
            cp->dirty = true;
        }
    }
    if (!e) {
        if (!insert(cp, src->dev, src->ino, src->safe_offset, src->path))
            return;
        cp->dirty = true;
        return;
    }
    if (e->offset != src->safe_offset) {
        e->offset = src->safe_offset;
        cp->dirty = true;
    }
}

void checkpoint_forget(checkpoint *cp, dev_t dev, ino_t ino)
{
    for (uint32_t i = 0; i < cp->count; i++) {
        if (cp->entries[i].dev != dev || cp->entries[i].ino != ino)
            continue;
        free(cp->entries[i].path);
        cp->entries[i] = cp->entries[cp->count - 1];
        cp->count--;
        cp->dirty = true;
        return;
    }
}

void checkpoint_gc(checkpoint *cp)
{
    uint32_t removed = 0;
    for (uint32_t i = 0; i < cp->count;) {
        struct stat st;
        if (stat(cp->entries[i].path, &st) == 0 && st.st_dev == cp->entries[i].dev &&
            st.st_ino == cp->entries[i].ino) {
            i++;
            continue;
        }
        /* The inode is gone or the path now points somewhere else: this
         * position can never be useful again. */
        free(cp->entries[i].path);
        cp->entries[i] = cp->entries[cp->count - 1];
        cp->count--;
        removed++;
    }
    if (removed) {
        cp->dirty = true;
        log_debug("checkpoint: dropped %u stale position(s)", removed);
    }
}

/* fsync of the directory an entry was created or renamed in. Without it the
 * rename below is not durable: the file's own contents are on the disk, but the
 * directory entry pointing at them need not be, so a power cut can leave the
 * previous positions in place. The failure mode is replay rather than loss --
 * duplicate records after an unclean shutdown -- which is the one worth paying
 * one fsync per interval to avoid. */
static int fsync_parent(const char *path)
{
    char dir[PATH_MAX];
    str_copy(dir, sizeof(dir), path);

    char *slash = strrchr(dir, '/');
    if (!slash)
        str_copy(dir, sizeof(dir), ".");
    else if (slash == dir)
        dir[1] = '\0'; /* the file is directly under / */
    else
        *slash = '\0';

    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        log_warn("checkpoint: cannot open %s to sync it: %s", dir, strerror(errno));
        return -1;
    }
    int rc = fsync(fd);
    if (rc != 0)
        log_warn("checkpoint: fsync of %s failed: %s", dir, strerror(errno));
    close(fd);
    return rc;
}

int checkpoint_flush(checkpoint *cp)
{
    if (!cp->dirty)
        return 0;

    buf tmp_path = BUF_INIT;
    if (buf_printf(&tmp_path, "%s.tmp", cp->path) != 0)
        return -1;

    FILE *f = fopen(tmp_path.p, "we");
    if (!f) {
        log_error("checkpoint: cannot write %s: %s", tmp_path.p, strerror(errno));
        buf_free(&tmp_path);
        return -1;
    }

    int rc = 0;
    if (fprintf(f, "%s\n", CHECKPOINT_MAGIC) < 0)
        rc = -1;
    for (uint32_t i = 0; rc == 0 && i < cp->count; i++) {
        const cp_entry *e = &cp->entries[i];
        if (fprintf(f, "%llu %llu %llu %s\n", (unsigned long long)e->dev,
                    (unsigned long long)e->ino, (unsigned long long)e->offset, e->path) < 0)
            rc = -1;
    }

    /* fflush before fsync: the data has to reach the kernel before it can
     * reach the disk. */
    if (rc == 0 && (fflush(f) != 0 || fsync(fileno(f)) != 0))
        rc = -1;
    if (fclose(f) != 0)
        rc = -1;

    if (rc == 0 && rename(tmp_path.p, cp->path) != 0) {
        log_error("checkpoint: rename to %s failed: %s", cp->path, strerror(errno));
        rc = -1;
    }
    if (rc == 0)
        rc = fsync_parent(cp->path);
    if (rc != 0) {
        unlink(tmp_path.p);
    } else {
        cp->dirty = false;
        log_debug("checkpoint: wrote %u position(s) to %s", cp->count, cp->path);
    }

    buf_free(&tmp_path);
    return rc;
}

bool checkpoint_existed(const checkpoint *cp)
{
    return cp->existed;
}
