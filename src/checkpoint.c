#include "checkpoint.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dirread.h"
#include "inflate.h"
#include "join.h"
#include "log.h"
#include "metrics.h"
#include "source.h"
#include "util.h"

#define CHECKPOINT_MAGIC_PREFIX "logagent-positions "
#define CHECKPOINT_MAGIC        CHECKPOINT_MAGIC_PREFIX "2"
#define CHECKPOINT_COPIES       "copies"
#define CHECKPOINT_VOICES_MAGIC "logagent-voices 1"
#define CHECKPOINT_JOINS_MAGIC "logagent-joins 1"
#define CHECKPOINT_ENDS_MAGIC "logagent-ends 1"
#define CHECKPOINT_GUARDS_MAGIC "logagent-guards 3"
#define CHECKPOINT_GUARDS_MAGIC_2 "logagent-guards 2"
#define CHECKPOINT_GUARDS_MAGIC_1 "logagent-guards 1"

#define CHECKPOINT_SKIP     "skip "
static constexpr size_t CHECKPOINT_SKIP_LEN = sizeof(CHECKPOINT_SKIP) - 1;

#define CHECKPOINT_STOP     "stop "
static constexpr size_t CHECKPOINT_STOP_LEN = sizeof(CHECKPOINT_STOP) - 1;

#define CHECKPOINT_SEEN     "seen "
static constexpr size_t CHECKPOINT_SEEN_LEN = sizeof(CHECKPOINT_SEEN) - 1;

// A custom selector can change modes. Keep the last durable selection
// alongside a newer one until the position file itself has been replaced.
typedef struct {
    join_modes stable;
    join_modes next;
    uint64_t   stable_at;
} cp_join;

typedef struct {
    dev_t    dev;
    ino_t    ino;
    uint64_t birth;
    uint64_t offset;
    char    *path;
    uint64_t until;
    uint64_t resume;
    uint64_t seen;
    uint64_t voice_at[2];
    cp_join *join;
    uint64_t guard_at;
    uint64_t guard_hash;
    uint64_t guard_by;
    uint64_t prior_at;
    uint64_t prior_hash;
    uint64_t prior_by;
    uint32_t guard_cuts;
    uint8_t  voice[2];
    uint8_t  guard_len;
    uint8_t  prior_len;
    bool     skip;
    bool     retry_copy;
    bool     end_owed;
    bool     prior;
} cp_entry;

static constexpr unsigned WRITE_FAILED_UNREAD = FILE_ERR_CAUSES;

struct checkpoint {
    char     *path;
    cp_entry *entries;
    uint32_t  count;
    uint32_t  cap;
    bool      dirty;
    bool      urgent;
    bool      existed;
    bool      load_incomplete;
    bool      unknown;
    bool      gc_held;
    bool      voices_dirty;
    bool      joins_dirty;
    bool      joins_pending;
    bool      guards_dirty;
    bool      ends_dirty;
    uint64_t  ends_since;
    bool      collected;
    metric   *m_write_failures[FILE_ERR_CAUSES + 1];
    metric   *m_writes;
    metric   *m_write_ms;
    metric   *m_positions;
    metric   *m_stale;
    bool      unwritten;
    uint64_t  unwritten_since_ms;
    metric   *m_gone_files;
    metric   *m_gone_bytes;
    char     *dir;
    checkpoint_held_fn *held;
    void               *held_ud;
    bool      records_drained;
    bool      records_copies;
    bool      retry_copies;
};

static bool same_birth(uint64_t a, uint64_t b)
{
    return a == 0 || b == 0 || a == b;
}

static bool has_voice(const cp_entry *e)
{
    return e->voice[0] || e->voice[1];
}

static void drop_join(checkpoint *cp, cp_entry *e)
{
    if (e->join) {
        free(e->join);
        e->join = nullptr;
        cp->joins_dirty = true;
    }
}

static cp_entry *find(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth)
{
    for (uint32_t i = 0; i < cp->count; i++) {
        if (cp->entries[i].dev == dev && cp->entries[i].ino == ino &&
            same_birth(cp->entries[i].birth, birth))
            return &cp->entries[i];
    }
    if (birth == 0)
        return nullptr;
    for (uint32_t i = 0; i < cp->count; i++)
        if (cp->entries[i].ino == ino && cp->entries[i].birth == birth)
            return &cp->entries[i];
    return nullptr;
}

static void learn_birth(checkpoint *cp, cp_entry *e, uint64_t birth)
{
    if (e->birth == 0 && birth != 0) {
        e->birth  = birth;
        cp->dirty = true;
    }
}

static void learn_identity(checkpoint *cp, cp_entry *e, dev_t dev, uint64_t birth)
{
    bool learnt = (e->birth == 0 && birth != 0) || e->dev != dev;
    learn_birth(cp, e, birth);
    if (e->dev != dev) {
        e->dev    = dev;
        cp->dirty = true;
    }
    cp->voices_dirty |= learnt && has_voice(e);
    cp->joins_dirty |= learnt && e->join;
    cp->guards_dirty |= learnt && e->guard_len != 0;
    cp->ends_dirty |= learnt && e->end_owed;
}

static uint64_t guard_hash(const uint8_t *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 0x100000001b3ull;
    return h;
}

static bool owes(const cp_entry *e)
{
    return e->skip && e->until > e->offset;
}

static uint64_t undelivered(const cp_entry *e)
{
    if (e->skip)
        return owes(e) ? e->until - e->offset : 0;
    return e->seen > e->offset ? e->seen - e->offset : 0;
}

static cp_entry *insert(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset,
                        const char *path, bool skip)
{
    if (cp->count == cp->cap) {
        uint32_t  cap = cp->cap ? cp->cap * 2 : 64;
        cp_entry *e   = realloc(cp->entries, (size_t)cap * sizeof(*e));
        if (!e)
            return nullptr;
        cp->entries = e;
        cp->cap     = cap;
    }
    cp_entry *e = &cp->entries[cp->count];
    *e = (cp_entry){ .dev = dev, .ino = ino, .birth = birth, .offset = offset, .skip = skip,
                     .path = strdup(path) };
    if (!e->path)
        return nullptr;
    cp->count++;
    return e;
}

static int format_named(const char *digits)
{
    int format = 0;
    for (; *digits >= '0' && *digits <= '9'; digits++)
        format = format > (INT_MAX - 9) / 10 ? INT_MAX : format * 10 + (*digits - '0');
    return format;
}

static bool format_says(const char *digits, const char *word)
{
    size_t      len = strlen(word);
    const char *p   = digits;
    while (*p >= '0' && *p <= '9')
        p++;
    while (*p == ' ') {
        while (*p == ' ')
            p++;
        size_t n = strcspn(p, " \r\n");
        if (n == len && memcmp(p, word, len) == 0)
            return true;
        p += n;
    }
    return false;
}

static void load(checkpoint *cp)
{
    FILE *f = fopen(cp->path, "re");
    if (!f) {
        if (errno != ENOENT) {
            log_error("checkpoint: cannot read %s: %s; its positions are not loaded, every "
                      "file is read from its start, and the file will not be written over",
                      cp->path, strerror(errno));
            cp->existed         = true;
            cp->unknown         = true;
            cp->load_incomplete = true;
            return;
        }
        cp->dirty = true;
        return;
    }
    cp->existed = true;

    char line[4096];
    int  version = 0;
    if (fgets(line, sizeof(line), f) &&
        strncmp(line, CHECKPOINT_MAGIC_PREFIX, strlen(CHECKPOINT_MAGIC_PREFIX)) == 0)
        version = format_named(line + strlen(CHECKPOINT_MAGIC_PREFIX));
    cp->records_drained = version == 2;
    cp->records_copies  = version == 2 &&
                          format_says(line + strlen(CHECKPOINT_MAGIC_PREFIX), CHECKPOINT_COPIES);
    if (version > 2) {
        fclose(f);
        cp->unknown = true;
        buf aside = BUF_INIT, linking = BUF_INIT;
        bool named = buf_printf(&aside, "%s.v%d", cp->path, version) == 0 &&
                     buf_printf(&linking, "%s.tmp", aside.p) == 0;
        if (named)
            (void)unlink(linking.p);
        if (!named || link(cp->path, linking.p) != 0 || rename(linking.p, aside.p) != 0) {
            if (named)
                (void)unlink(linking.p);
            log_error("checkpoint: %s was written by a newer version (format %d) and could "
                      "not be set aside; its positions are not loaded, every file is read "
                      "from its start, and the file will not be written over",
                      cp->path, version);
            cp->load_incomplete = true;
        } else {
            (void)unlink(linking.p);
            log_error("checkpoint: %s was written by a newer version (format %d); it is kept "
                      "as %s, and every file is read from its start",
                      cp->path, version, aside.p);
            cp->dirty = true;
        }
        buf_free(&linking);
        buf_free(&aside);
        return;
    }
    if (version != 1 && version != 2) {
        log_warn("checkpoint: %s is not a position file; every file is read from its start, "
                 "and it is written over",
                 cp->path);
        cp->unknown = true;
        fclose(f);
        return;
    }

    unsigned skipped = 0;
    unsigned marks   = 0;
    unsigned stops   = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long dev, ino, off = 0, birth = 0, until = 0, resume = 0;
        int                path_pos = 0;
        int                got, want;
        if (strncmp(line, CHECKPOINT_SEEN, CHECKPOINT_SEEN_LEN) == 0) {
            unsigned long long size;
            if (sscanf(line + CHECKPOINT_SEEN_LEN, "%llu %llu %llu %llu", &dev, &ino, &birth,
                       &size) != 4) {
                skipped++;
                continue;
            }
            cp_entry *of = find(cp, (dev_t)dev, (ino_t)ino, birth);
            if (of && !of->skip)
                of->seen = size;
            continue;
        }
        bool               stop =
            version == 2 && strncmp(line, CHECKPOINT_STOP, CHECKPOINT_STOP_LEN) == 0;
        bool               mark = stop || strncmp(line, CHECKPOINT_SKIP, CHECKPOINT_SKIP_LEN) == 0;
        char              *rest = line + (stop   ? CHECKPOINT_STOP_LEN
                                          : mark ? CHECKPOINT_SKIP_LEN
                                                 : 0);

        if (stop) {
            want = 6;
            got  = sscanf(rest, "%llu %llu %llu %llu %llu %llu %n", &dev, &ino, &off, &until,
                          &resume, &birth, &path_pos);
        } else if (version == 1) {
            want = mark ? 2 : 3;
            if (mark)
                got = sscanf(rest, "%llu %llu %n", &dev, &ino, &path_pos);
            else
                got = sscanf(rest, "%llu %llu %llu %n", &dev, &ino, &off, &path_pos);
        } else {
            want = mark ? 3 : 4;
            if (mark)
                got = sscanf(rest, "%llu %llu %llu %n", &dev, &ino, &birth, &path_pos);
            else
                got = sscanf(rest, "%llu %llu %llu %llu %n", &dev, &ino, &off, &birth,
                             &path_pos);
        }
        if (got < want || path_pos == 0) {
            skipped++;
            continue;
        }
        char *path = rest + path_pos;
        size_t plen = strlen(path);
        while (plen && (path[plen - 1] == '\n' || path[plen - 1] == '\r'))
            path[--plen] = '\0';
        if (plen == 0) {
            skipped++;
            continue;
        }
        cp_entry *e = insert(cp, (dev_t)dev, (ino_t)ino, birth, off, path, mark);
        if (!e) {
            cp->load_incomplete = true;
            cp->unknown         = true;
            break;
        }
        e->until  = until;
        e->resume = resume;
        if (stop)
            stops++;
        else if (mark)
            marks++;
    }
    fclose(f);

    if (cp->load_incomplete)
        log_error("checkpoint: could not read all of %s (out of memory after %u entry(s)); "
                  "the positions past that point are not loaded and this file will not be "
                  "written over, so a restart with room can still read them",
                  cp->path, cp->count);
    if (skipped)
        log_warn("checkpoint: skipped %u malformed line(s) in %s", skipped, cp->path);
    if (stops)
        log_info("checkpoint: loaded %u position(s), %u skip mark(s) and %u stop(s) from %s",
                 cp->count - marks - stops, marks, stops, cp->path);
    else if (marks)
        log_info("checkpoint: loaded %u position(s) and %u skip mark(s) from %s",
                 cp->count - marks, marks, cp->path);
    else
        log_info("checkpoint: loaded %u position(s) from %s", cp->count, cp->path);
}

static void load_voices(checkpoint *cp);
static void load_joins(checkpoint *cp);
static void load_guards(checkpoint *cp);
static void load_ends(checkpoint *cp);

static void parent_dir(char *dir, size_t cap, const char *path);

static metric *plain_metric(const char *name, metric_kind kind, const char *help)
{
    return metrics_series(metrics_define(name, kind, help, nullptr), nullptr);
}

checkpoint *checkpoint_open(const char *path)
{
    checkpoint *cp = calloc(1, sizeof(*cp));
    if (!cp)
        return nullptr;
    cp->path = strdup(path);
    if (!cp->path) {
        free(cp);
        return nullptr;
    }
    metric_family *failures = metrics_define(
        "logagent_checkpoint_write_failures_total", METRIC_COUNTER,
        "Times the positions file, or a document kept beside it (pushed overrides, app config, pod "
        "metadata), could not be written, or read at startup, by cause. no_space: the volume or "
        "its quota is full. read_only: the volume is mounted read-only. permission: this user may "
        "not write the directory or a file in it. missing: the directory is gone. io: the disk "
        "returned an error. memory, descriptors: the process ran out of them. unread: the file "
        "could not be read in full at startup, so it is not overwritten. other: the log names the "
        "file and the error.",
        "cause");
    for (unsigned i = 0; i < FILE_ERR_CAUSES; i++)
        cp->m_write_failures[i] = metrics_series(failures, file_error_name((file_error)i));
    cp->m_write_failures[WRITE_FAILED_UNREAD] = metrics_series(failures, "unread");
    cp->m_writes   = plain_metric("logagent_checkpoint_writes_total", METRIC_COUNTER,
                           "Times the positions that had changed were written to disk, and all "
                           "of them were.");
    cp->m_write_ms = plain_metric("logagent_checkpoint_write_ms_total", METRIC_COUNTER,
                           "Milliseconds spent writing positions to disk, the sync included and "
                           "the writes that failed too: time in which the agent does nothing "
                           "else.");
    cp->m_positions = plain_metric("logagent_checkpoint_positions", METRIC_GAUGE,
                            "Positions held: one for each file being read, and for each file "
                            "read before that is remembered so that it is not read again.");
    cp->m_stale = plain_metric("logagent_checkpoint_stale_seconds", METRIC_GAUGE,
                        "Seconds since a write of the positions first left something unwritten, "
                        "with no complete write since: how long the file on disk has been "
                        "behind, which a restart now would read again. Zero while the last "
                        "write was complete.");
    cp->m_gone_files = plain_metric("logagent_files_gone_undelivered_total", METRIC_COUNTER,
                             "Log files the agent found gone at startup that held more than had "
                             "been delivered when the positions were last written, and are in no "
                             "rotated or compressed copy. They were deleted while no agent ran, "
                             "or under an agent that was killed before it delivered them.");
    cp->m_gone_bytes = plain_metric("logagent_bytes_gone_undelivered_total", METRIC_COUNTER,
                             "Bytes those files held past their position when it was last "
                             "written. They are lost, except what was delivered between that "
                             "write and the stop. Bytes written after that write are unknown and "
                             "not counted.");
    char dir[PATH_MAX];
    parent_dir(dir, sizeof(dir), path);
    cp->dir = strdup(dir);
    if (!cp->dir) {
        free(cp->path);
        free(cp);
        return nullptr;
    }
    load(cp);
    load_voices(cp);
    load_joins(cp);
    load_guards(cp);
    load_ends(cp);
    return cp;
}

static void write_failed(checkpoint *cp, int err)
{
    metric_inc(cp->m_write_failures[file_error_of(err)]);
}

void checkpoint_count_failure(checkpoint *cp, int err)
{
    if (cp)
        write_failed(cp, err);
}

void checkpoint_close(checkpoint *cp)
{
    if (!cp)
        return;
    for (uint32_t i = 0; i < cp->count; i++) {
        free(cp->entries[i].join);
        free(cp->entries[i].path);
    }
    free(cp->entries);
    free(cp->path);
    free(cp->dir);
    free(cp);
}

static bool is_copy_name(const char *name)
{
    size_t n = strlen(name);
    return n > 3 && strcmp(name + n - 3, ".gz") == 0;
}

static bool rotated_from(const char *recorded, const char *path)
{
    size_t n = strlen(recorded);
    return strncmp(recorded, path, n) == 0 && path[n] == '.' && !is_copy_name(path);
}

bool checkpoint_birth_confirmed(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth)
{
    const cp_entry *e = find(cp, dev, ino, birth);
    return e && e->birth != 0 && e->birth == birth;
}

checkpoint_kind checkpoint_find(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                const char *path, bool rotated, checkpoint_owed *out)
{
    const cp_entry *e = find(cp, dev, ino, birth);
    *out              = (checkpoint_owed){ 0 };
    if (!e || !path || (strcmp(e->path, path) != 0 && !(rotated && rotated_from(e->path, path))))
        return CHECKPOINT_NONE;
    *out = (checkpoint_owed){ .from = e->offset, .until = e->until, .resume = e->resume };
    return !e->skip ? CHECKPOINT_POSITION : owes(e) ? CHECKPOINT_OWES : CHECKPOINT_MARK;
}

bool checkpoint_update_position(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                uint64_t offset)
{
    cp_entry *e = find(cp, dev, ino, birth);
    if (!e || e->skip)
        return false;
    learn_identity(cp, e, dev, birth);
    if (e->offset != offset) {
        e->offset = offset;
        cp->dirty = true;
    }
    return true;
}

static void take_join(checkpoint *cp, cp_entry *e, const source *src)
{
    join_modes modes;
    if (!src->join || !join_snapshot(src, &modes)) {
        drop_join(cp, e);
        return;
    }
    if (!e->join) {
        e->join = calloc(1, sizeof(*e->join));
        if (!e->join) {
            write_failed(cp, ENOMEM);
            return;
        }
    }
    if (memcmp(&modes, &e->join->next, sizeof(modes)) != 0) {
        e->join->next = modes;
        cp->joins_dirty = true;
    }
}

static void take_voices(checkpoint *cp, cp_entry *e, const source *src)
{
    take_join(cp, e, src);
    for (int s = 0; s < 2; s++) {
        if (e->voice[s] != src->ml_auto[s] || e->voice_at[s] != src->ml_auto_at[s]) {
            e->voice[s]      = src->ml_auto[s];
            e->voice_at[s]   = src->ml_auto_at[s];
            cp->dirty        = true;
            cp->voices_dirty = true;
        }
    }
}

static void take_end(checkpoint *cp, cp_entry *e, const source *src)
{
    bool owed = source_owes_end(src) && !e->skip;
    if (e->end_owed != owed) {
        e->end_owed    = owed;
        cp->dirty      = true;
        cp->ends_dirty = true;
    }
}

static void drop_guard(checkpoint *cp, cp_entry *e)
{
    if (!e->guard_len)
        return;
    e->guard_len     = 0;
    cp->guards_dirty = true;
}

static void take_guard(checkpoint *cp, cp_entry *e, const source *src)
{
    // The first checkpoint after a cut may already know the file by its
    // rotated name. Replace its guard only once the new position is on disk.
    if (e->guard_len && e->guard_cuts != src->cuts) {
        if (!e->prior) {
            e->prior      = true;
            e->prior_at   = e->guard_at;
            e->prior_hash = e->guard_hash;
            e->prior_by   = e->guard_by;
            e->prior_len  = e->guard_len;
        }
        drop_guard(cp, e);
        cp->urgent = true;
    }
    if (e->guard_len || !src->guard_len)
        return;
    e->guard_at      = src->read_offset;
    e->guard_len     = src->guard_len;
    e->guard_hash    = guard_hash(src->guard, src->guard_len);
    e->guard_cuts    = src->cuts;
    e->guard_by      = now_real_ns();
    cp->guards_dirty = true;
}

bool checkpoint_update_kept(checkpoint *cp, const source *src)
{
    cp_entry *e = find(cp, src->dev, src->ino, src->birth_ns);
    if (!e || !checkpoint_update_position(cp, src->dev, src->ino, src->birth_ns, src->safe_offset))
        return false;
    take_guard(cp, e, src);
    take_voices(cp, e, src);
    take_end(cp, e, src);
    return true;
}

void checkpoint_take_guard(checkpoint *cp, const source *src)
{
    cp_entry *e = find(cp, src->dev, src->ino, src->birth_ns);
    if (e) {
        take_guard(cp, e, src);
        if (owes(e))
            take_join(cp, e, src);
    }
}

static void renamed(checkpoint *cp, cp_entry *e, char *path)
{
    free(e->path);
    e->path   = path;
    cp->dirty = true;
    cp->guards_dirty |= e->guard_len != 0;
    cp->voices_dirty |= has_voice(e);
    cp->ends_dirty |= e->end_owed;
    e->end_owed = false;
}

void checkpoint_moved(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path)
{
    cp_entry *e = find(cp, dev, ino, birth);
    if (!e || !path || (e->path && strcmp(e->path, path) == 0))
        return;
    char *dup = strdup(path);
    if (dup)
        renamed(cp, e, dup);
}

int checkpoint_guard_agrees(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, int fd,
                            uint64_t size)
{
    const cp_entry *e = find(cp, dev, ino, birth);
    if (!e || e->skip || !e->guard_len || size < e->guard_at)
        return -1;
    uint8_t held[SOURCE_GUARD];
    size_t  n   = e->guard_len <= sizeof(held) ? e->guard_len : sizeof(held);
    ssize_t got = pread(fd, held, n, (off_t)(e->guard_at - n));
    if (got != (ssize_t)n)
        return -1;
    return guard_hash(held, n) == e->guard_hash ? 1 : 0;
}

bool checkpoint_disowns(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, int fd,
                        uint64_t size, uint64_t *at)
{
    cp_entry *e = find(cp, dev, ino, birth);
    if (!e || e->skip || !e->guard_len)
        return false;
    if (size < e->guard_at) {
        if (e->offset == 0 || e->offset > size ||
            checkpoint_birth_confirmed(cp, dev, ino, birth))
            return false;
    } else if (checkpoint_guard_agrees(cp, dev, ino, birth, fd, size) != 0) {
        return false;
    }
    *at              = e->guard_at;
    drop_join(cp, e);
    e->offset        = 0;
    e->seen          = 0;
    e->guard_len     = 0;
    cp->dirty        = true;
    cp->guards_dirty = true;
    return true;
}

void checkpoint_forget(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth)
{
    cp_entry *e = find(cp, dev, ino, birth);
    if (!e)
        return;
    cp->voices_dirty |= has_voice(e);
    cp->guards_dirty |= e->guard_len != 0;
    cp->ends_dirty |= e->end_owed;
    drop_join(cp, e);
    free(e->path);
    *e = cp->entries[cp->count - 1];
    cp->count--;
    cp->dirty = true;
}

static void point_at(checkpoint *cp, cp_entry *e, const char *path)
{
    if (e->path && strcmp(e->path, path) == 0)
        return;
    char *dup = strdup(path);
    if (!dup)
        return;
    free(e->path);
    e->path   = dup;
    cp->dirty = true;
    drop_guard(cp, e);
}

void checkpoint_update(checkpoint *cp, const source *src)
{
    cp_entry *e = find(cp, src->dev, src->ino, src->birth_ns);
    if (e) {
        learn_identity(cp, e, src->dev, src->birth_ns);
        if (src->path)
            point_at(cp, e, src->path);
    }
    if (!e) {
        e = insert(cp, src->dev, src->ino, src->birth_ns, src->safe_offset, src->path, false);
        if (!e)
            return;
        cp->dirty = true;
    }
    take_guard(cp, e, src);
    take_voices(cp, e, src);
    if (e->skip) {
        e->skip   = false;
        e->until  = 0;
        e->resume = 0;
        e->offset = src->safe_offset;
        cp->dirty = true;
    } else if (e->offset != src->safe_offset) {
        e->offset = src->safe_offset;
        cp->dirty = true;
    }
    take_end(cp, e, src);
}

void checkpoint_seen(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t size)
{
    cp_entry *e = find(cp, dev, ino, birth);
    if (!e || e->seen == size)
        return;
    uint64_t was = undelivered(e);
    e->seen      = size;
    if (!e->skip && undelivered(e) != was)
        cp->dirty = true;
}

void checkpoint_hold(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset,
                     const char *path)
{
    if (!path || find(cp, dev, ino, birth))
        return;
    if (insert(cp, dev, ino, birth, offset, path, false))
        cp->dirty = true;
}

static cp_entry *decided(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path,
                         uint64_t offset, bool skip, bool *made)
{
    cp_entry *e = path ? find(cp, dev, ino, birth) : nullptr;
    *made       = path && !e;
    if (e) {
        learn_identity(cp, e, dev, birth);
        return e;
    }
    if (!*made)
        return nullptr;
    e = insert(cp, dev, ino, birth, offset, path, skip);
    if (e) {
        cp->dirty  = true;
        cp->urgent = true;
    }
    return e;
}

void checkpoint_skip(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path)
{
    bool      made;
    cp_entry *e = decided(cp, dev, ino, birth, path, 0, true, &made);
    if (!e || made)
        return;
    if (e->skip && !owes(e) && strcmp(e->path, path) == 0)
        return;

    drop_join(cp, e);
    point_at(cp, e, path);
    if (!e->skip || owes(e))
        cp->urgent = true;
    cp->ends_dirty |= e->end_owed;
    e->end_owed = false;
    e->skip   = true;
    e->offset = 0;
    e->until  = 0;
    e->resume = 0;
    e->seen   = 0;
    cp->dirty = true;
}

void checkpoint_cut(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset)
{
    cp_entry *e = find(cp, dev, ino, birth);
    if (!e || e->skip || e->offset <= offset)
        return;
    if (e->guard_at > offset)
        drop_guard(cp, e);
    drop_join(cp, e);
    e->offset  = offset;
    e->seen    = 0;
    cp->dirty  = true;
    cp->urgent = true;
}

void checkpoint_place(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset,
                      const char *path)
{
    bool      made;
    cp_entry *e = decided(cp, dev, ino, birth, path, offset, false, &made);
    if (!e || made)
        return;
    point_at(cp, e, path);
    if (e->skip) {
        e->skip    = false;
        e->until   = 0;
        e->resume  = 0;
        cp->urgent = true;
    } else if (e->offset == offset) {
        return;
    }
    drop_join(cp, e);
    e->offset = offset;
    e->seen   = 0;
    cp->dirty = true;
}

void checkpoint_stop(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path,
                     const checkpoint_owed *owed)
{
    if (!path)
        return;
    if (owed->until <= owed->from) {
        if (owed->resume)
            checkpoint_place(cp, dev, ino, birth, owed->resume, path);
        else
            checkpoint_skip(cp, dev, ino, birth, path);
        return;
    }
    bool      made;
    cp_entry *e = decided(cp, dev, ino, birth, path, owed->from, true, &made);
    if (e && made) {
        e->until  = owed->until;
        e->resume = owed->resume;
    }
    if (!e || made)
        return;
    if (!owes(e) || e->until != owed->until || e->resume != owed->resume)
        cp->urgent = true;
    else if (e->offset == owed->from && strcmp(e->path, path) == 0)
        return;
    point_at(cp, e, path);
    e->skip   = true;
    e->offset = owed->from;
    e->until  = owed->until;
    e->resume = owed->resume;
    e->seen   = 0;
    cp->dirty = true;
}

bool checkpoint_urgent(const checkpoint *cp)
{
    return cp->urgent;
}

static bool is_entrys(const cp_entry *e, const char *candidate, dev_t *dev, uint64_t *birth)
{
    struct stat st;
    if (stat(candidate, &st) != 0 || st.st_ino != e->ino)
        return false;
    uint64_t born = path_birth_ns(candidate);
    if (st.st_dev == e->dev ? !same_birth(e->birth, born) : e->birth == 0 || e->birth != born)
        return false;
    *dev   = st.st_dev;
    *birth = born;
    return true;
}

static char *rotated_name_of(const cp_entry *e, bool *unknown, dev_t *dev, uint64_t *birth)
{
    *unknown          = false;
    const char *slash = strrchr(e->path, '/');
    if (!slash)
        return nullptr;
    size_t dir_len  = (size_t)(slash - e->path);
    const char *base = slash + 1;
    size_t base_len  = strlen(base);

    char dir[PATH_MAX];
    if (dir_len == 0 || dir_len >= sizeof(dir))
        return nullptr;
    memcpy(dir, e->path, dir_len);
    dir[dir_len] = '\0';

    dirread d;
    if (!dirread_open(&d, dir)) {
        *unknown = errno != ENOENT && errno != ENOTDIR;
        return nullptr;
    }

    char       *found = nullptr;
    const char *name;
    while (!found && (name = dirread_next(&d, nullptr)) != nullptr) {
        if (strncmp(name, base, base_len) != 0 || name[base_len] != '.' || is_copy_name(name))
            continue;
        char candidate[PATH_MAX];
        if (snprintf(candidate, sizeof(candidate), "%s/%s", dir, name) >= (int)sizeof(candidate))
            continue;
        if (is_entrys(e, candidate, dev, birth))
            found = strdup(candidate);
    }
    if (!found && d.error && d.error != ENOENT)
        *unknown = true;
    dirread_close(&d);

    const char *dot = strstr(base, ".log.");
    if (!found && dot && !is_copy_name(base)) {
        char candidate[PATH_MAX];
        size_t keep = (size_t)(dot - e->path) + 4;
        if (keep < sizeof(candidate)) {
            memcpy(candidate, e->path, keep);
            candidate[keep] = '\0';
            if (is_entrys(e, candidate, dev, birth)) {
                found    = strdup(candidate);
                *unknown = false;
            }
        }
    }
    return found;
}

static bool tree_is_there(const char *root)
{
    dirread d;
    if (!dirread_open(&d, root))
        return false;
    bool        any = false;
    const char *name;
    while (!any && (name = dirread_next(&d, nullptr)) != nullptr)
        any = strcmp(name, ".") != 0 && strcmp(name, "..") != 0;
    dirread_close(&d);
    return any;
}

void checkpoint_set_held(checkpoint *cp, checkpoint_held_fn *fn, void *ud)
{
    cp->held    = fn;
    cp->held_ud = ud;
}

const char *checkpoint_dir(const checkpoint *cp)
{
    return cp->dir;
}

static bool was_owed(const cp_entry *e)
{
    return !e->skip || owes(e);
}

typedef struct {
    const cp_entry *e;
    uint64_t        at;
    uint64_t        past;
    unsigned char   guard[256];
    unsigned char   head[40];
    uint8_t         head_len;
    bool            head_full;
    bool            matched;
} copy_look;

static void look_at_heads(copy_look *l, const unsigned char *p, uint64_t start, uint64_t end)
{
    uint64_t stop = end < l->e->guard_at ? end : l->e->guard_at;
    uint64_t last = l->e->guard_at - 1;
    for (uint64_t i = start; i < stop;) {
        const unsigned char *q    = p + (i - start);
        size_t               left = (size_t)(stop - i);
        const unsigned char *nl   = memchr(q, '\n', left);
        size_t               to   = nl ? (size_t)(nl - q) : left;
        if (!l->head_full) {
            size_t room = sizeof(l->head) - l->head_len;
            size_t take = to < room ? to : room;
            memcpy(l->head + l->head_len, q, take);
            l->head_len = (uint8_t)(l->head_len + take);
            l->head_full = take == room && to > take;
        }
        if (!nl)
            return;
        i += to + 1;
        if (i - 1 < last) {
            l->head_len  = 0;
            l->head_full = false;
        }
    }
}

static bool look_at(void *ud, const unsigned char *p, size_t n)
{
    copy_look *l     = ud;
    uint64_t   start = l->at, end = l->at + n;
    l->at = end;
    if (!l->e)
        return end <= l->past;
    uint64_t from = l->e->guard_at - l->e->guard_len;
    if (end > from && start < l->e->guard_at) {
        uint64_t a = start > from ? start : from;
        uint64_t b = end < l->e->guard_at ? end : l->e->guard_at;
        memcpy(l->guard + (a - from), p + (a - start), (size_t)(b - a));
        if (end >= l->e->guard_at) {
            if (guard_hash(l->guard, l->e->guard_len) != l->e->guard_hash)
                return false;
            l->matched = true;
        }
    }
    if ((l->e->guard_by || l->e->birth) && start < l->e->guard_at)
        look_at_heads(l, p, start, end);
    return end < l->e->guard_at || end <= l->past;
}

static constexpr uint64_t GUARD_BY_SLACK_NS = 1000000000ull;

static bool written_apart_from_guard(const copy_look *l)
{
    if (!l->head_len)
        return false;
    const unsigned char *sp = memchr(l->head, ' ', l->head_len);
    uint64_t             t  = 0;
    if (!sp || !rfc3339_parse((const char *)l->head, (size_t)(sp - l->head), &t))
        return false;
    return (l->e->guard_by && t > l->e->guard_by + GUARD_BY_SLACK_NS) ||
           (l->e->birth && t + GUARD_BY_SLACK_NS < l->e->birth);
}

static bool last_member_size(int fd, struct stat *st, uint64_t *len)
{
    unsigned char tail[4];
    if (fstat(fd, st) != 0 || !S_ISREG(st->st_mode) || st->st_size < 18 ||
        pread(fd, tail, sizeof(tail), st->st_size - 4) != (ssize_t)sizeof(tail))
        return false;
    *len = (uint32_t)tail[0] | (uint32_t)tail[1] << 8 | (uint32_t)tail[2] << 16 |
           (uint32_t)tail[3] << 24;
    return true;
}

typedef enum { COPY_NOT, COPY_MORE, COPY_READ, COPY_RETRY } copy_is;

static copy_is probe_copy(int fd, struct stat *st, uint64_t past, const cp_entry *guard, bool exact)
{
    uint64_t last;
    if (!last_member_size(fd, st, &last))
        return COPY_NOT;
    if (!guard && last > past)
        return COPY_MORE;

    void *map = mmap(nullptr, (size_t)st->st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (map == MAP_FAILED)
        return errno == ENOMEM ? COPY_RETRY : COPY_NOT;
    (void)madvise(map, (size_t)st->st_size, MADV_SEQUENTIAL);
    copy_look l = { .e = guard, .past = last > past ? 0 : past };
    gunzip_status status = gunzip(map, (size_t)st->st_size, look_at, &l, nullptr);
    munmap(map, (size_t)st->st_size);
    if (status == GUNZIP_NOMEM)
        return COPY_RETRY;
    if (guard && (!l.matched || (!exact && written_apart_from_guard(&l))))
        return COPY_NOT;
    if (last > past || l.at > past)
        return COPY_MORE;
    return l.at == past ? COPY_READ : COPY_NOT;
}

static copy_is is_copy_of(const cp_entry *e, const char *path, bool exact, struct stat *st)
{
    if (e->guard_len == 0 && !exact)
        return COPY_NOT;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return COPY_NOT;
    uint64_t past = e->skip ? e->until : e->offset;
    copy_is is = probe_copy(fd, st, past, e->guard_len ? e : nullptr, exact);
    close(fd);
    return is == COPY_READ && owes(e) ? COPY_MORE : is;
}

typedef enum { FOLLOW_NOT, FOLLOW_MOVED, FOLLOW_GIVEN, FOLLOW_RETRY } followed;

static followed follow(checkpoint *cp, cp_entry *e, const char *found, const struct stat *st,
                       bool read);

static bool copy_named_by_another(const checkpoint *cp, const cp_entry *e, const char *copy)
{
    size_t len = strlen(copy) - 3;
    for (uint32_t j = 0; j < cp->count; j++) {
        const cp_entry *o = &cp->entries[j];
        if (o != e && o->path && strncmp(o->path, copy, len) == 0 && o->path[len] == '\0')
            return true;
    }
    return false;
}

typedef struct {
    char        path[PATH_MAX];
    struct stat st;
} its_copy;

static copy_is find_its_copy(const checkpoint *cp, uint32_t i, its_copy *c)
{
    const cp_entry *e     = &cp->entries[i];
    const char *slash = strrchr(e->path, '/');
    if (!slash || slash == e->path)
        return COPY_NOT;
    bool mark = !was_owed(e);
    const char *name = slash + 1;
    const char *dot  = strstr(name, ".log.");
    size_t      stem = dot ? (size_t)(dot - name) + 4 : strlen(name);
    if (stem < 4 || strncmp(name + stem - 4, ".log", 4) != 0)
        return COPY_NOT;

    char   dir[PATH_MAX];
    size_t dir_len = (size_t)(slash - e->path);
    if (dir_len >= sizeof(dir))
        return COPY_NOT;
    memcpy(dir, e->path, dir_len);
    dir[dir_len] = '\0';

    char *found = c->path;
    found[0]    = '\0';
    if (dot) {
        if (snprintf(found, sizeof(c->path), "%s.gz", e->path) >= (int)sizeof(c->path))
            return COPY_NOT;
        if (access(found, F_OK) == 0) {
            if (mark)
                return stat(found, &c->st) == 0 && S_ISREG(c->st.st_mode) ? COPY_READ : COPY_NOT;
            return is_copy_of(e, found, true, &c->st);
        }
        found[0] = '\0';
    }
    if (mark)
        return COPY_NOT;
    dirread d;
    if (!dirread_open(&d, dir))
        return COPY_NOT;
    copy_is     best = COPY_NOT;
    const char *n;
    while (best != COPY_READ && (n = dirread_next(&d, nullptr)) != nullptr) {
        size_t len = strlen(n);
        if (len < stem + 4 || strncmp(n, name, stem) != 0 || n[stem] != '.' ||
            strcmp(n + len - 3, ".gz") != 0)
            continue;
        char candidate[PATH_MAX];
        if (snprintf(candidate, sizeof(candidate), "%s/%s", dir, n) >= (int)sizeof(candidate))
            continue;
        if (copy_named_by_another(cp, e, candidate))
            continue;
        struct stat its;
        copy_is     is = is_copy_of(e, candidate, false, &its);
        if (is == COPY_RETRY) {
            best = COPY_RETRY;
            break;
        }
        if (is == COPY_NOT || (is == COPY_MORE && best != COPY_NOT))
            continue;
        memcpy(found, candidate, sizeof(c->path));
        c->st = its;
        best  = is;
    }
    dirread_close(&d);
    return best;
}

static followed followed_to_its_copy(checkpoint *cp, uint32_t i)
{
    its_copy c;
    copy_is is = find_its_copy(cp, i, &c);
    if (is == COPY_NOT)
        return FOLLOW_NOT;
    if (is == COPY_RETRY)
        return FOLLOW_RETRY;
    return follow(cp, &cp->entries[i], c.path, &c.st, is == COPY_READ);
}

bool checkpoint_copy_holds_rest(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth)
{
    const cp_entry *e = find(cp, dev, ino, birth);
    its_copy        c;
    return e && was_owed(e) && find_its_copy(cp, (uint32_t)(e - cp->entries), &c) == COPY_MORE;
}

bool checkpoint_leave_to_copy(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth)
{
    cp_entry *e = find(cp, dev, ino, birth);
    if (!e)
        return false;
    followed how = followed_to_its_copy(cp, (uint32_t)(e - cp->entries));
    if (how == FOLLOW_RETRY)
        return false;
    if (how == FOLLOW_MOVED) {
        cp->dirty = true;
        return true;
    }
    checkpoint_forget(cp, dev, ino, birth);
    return how == FOLLOW_GIVEN;
}

static void made_a_mark(checkpoint *cp, cp_entry *e)
{
    drop_join(cp, e);
    cp->voices_dirty |= has_voice(e);
    cp->guards_dirty |= e->guard_len != 0;
    e->skip      = true;
    e->offset    = 0;
    e->until     = 0;
    e->resume    = 0;
    e->seen      = 0;
    e->voice[0]  = 0;
    e->voice[1]  = 0;
    e->guard_len = 0;
    e->prior     = false;
    e->prior_len = 0;
}

static followed follow(checkpoint *cp, cp_entry *e, const char *found, const struct stat *st,
                       bool read)
{
    uint64_t  birth = path_birth_ns(found);
    cp_entry *there = find(cp, st->st_dev, st->st_ino, birth);
    if (there && there != e) {
        if (read || !there->skip || owes(there))
            return FOLLOW_NOT;
        log_info("checkpoint: %s is gone; what was not delivered of it is read from the "
                 "kubelet's compressed copy, %s",
                 e->path, found);
        cp->voices_dirty |= has_voice(e);
        cp->guards_dirty |= e->guard_len != 0;
        cp->ends_dirty |= e->end_owed;
        char *path = there->path;
        drop_join(cp, there);
        cp->joins_dirty |= e->join != nullptr;
        *there       = *e;
        e->join      = nullptr;
        there->path  = path;
        there->dev   = st->st_dev;
        there->ino   = st->st_ino;
        there->birth = birth;
        there->end_owed = false;
        e->end_owed  = false;
        e->guard_len = 0;
        e->voice[0]  = 0;
        e->voice[1]  = 0;
        cp->dirty    = true;
        return FOLLOW_GIVEN;
    }
    char *path = strdup(found);
    if (!path)
        return FOLLOW_RETRY;
    if (!read)
        log_info("checkpoint: %s is gone; what was not delivered of it is read from the "
                 "kubelet's compressed copy, %s",
                 e->path, found);
    else
        log_debug("checkpoint: %s is gone, and nothing of it is owed; its compressed copy, %s, "
                  "is marked as one no start reads",
                  e->path, found);
    free(e->path);
    e->path  = path;
    e->dev   = st->st_dev;
    e->ino   = st->st_ino;
    e->birth = birth;
    cp->dirty = true;
    cp->joins_dirty |= e->join != nullptr;
    cp->voices_dirty |= has_voice(e);
    cp->guards_dirty |= e->guard_len != 0;
    cp->ends_dirty |= e->end_owed;
    e->end_owed = false;
    if (read)
        made_a_mark(cp, e);
    return FOLLOW_MOVED;
}

static bool instance_of(const char *name, uint64_t *instance)
{
    const char *rest = source_log_instance(name, instance);
    return rest && (*rest == '\0' || *rest == '.');
}

static bool plain_file_there(const char *path)
{
    size_t len = strlen(path);
    char   plain[PATH_MAX];
    if (len < 4 || len - 3 >= sizeof(plain))
        return false;
    memcpy(plain, path, len - 3);
    plain[len - 3] = '\0';
    return access(plain, F_OK) == 0;
}

static void owe_copies_after(checkpoint *cp, const char *path)
{
    const char *slash = strrchr(path, '/');
    uint64_t    instance;
    if (!slash || slash == path || !instance_of(slash + 1, &instance))
        return;
    const char *name = slash + 1;
    char        dir[PATH_MAX];
    size_t      dir_len = (size_t)(slash - path);
    if (dir_len >= sizeof(dir))
        return;
    memcpy(dir, path, dir_len);
    dir[dir_len] = '\0';

    dirread d;
    if (!dirread_open(&d, dir))
        return;
    const char *n;
    while ((n = dirread_next(&d, nullptr)) != nullptr) {
        uint64_t of;
        if (!is_copy_name(n) || !instance_of(n, &of) || of < instance ||
            (of == instance && strcmp(n, name) <= 0))
            continue;
        char candidate[PATH_MAX];
        if (snprintf(candidate, sizeof(candidate), "%s/%s", dir, n) >= (int)sizeof(candidate))
            continue;
        struct stat st;
        if (stat(candidate, &st) != 0 || !S_ISREG(st.st_mode) || plain_file_there(candidate))
            continue;
        uint64_t birth = path_birth_ns(candidate);
        if (find(cp, st.st_dev, st.st_ino, birth))
            continue;
        if (!insert(cp, st.st_dev, st.st_ino, birth, 0, candidate, false))
            continue;
        cp->dirty = true;
        log_info("checkpoint: %s was written after %s, which had not been read to its end, "
                 "and is read from its first byte",
                 candidate, path);
    }
    dirread_close(&d);
}

static bool check_later_copies(checkpoint *cp, const cp_entry *e)
{
    if (e->skip || !is_copy_name(e->path))
        return true;
    int fd = open(e->path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return true;
    struct stat st;
    copy_is is = probe_copy(fd, &st, e->offset, nullptr, true);
    close(fd);
    if (is == COPY_MORE)
        owe_copies_after(cp, e->path);
    return is != COPY_RETRY;
}

void checkpoint_owe_later_copies(checkpoint *cp)
{
    uint32_t count = cp->count;
    for (uint32_t i = 0; i < count; i++) {
        if (!check_later_copies(cp, &cp->entries[i])) {
            cp->entries[i].retry_copy = true;
            cp->retry_copies = true;
        }
    }
}

static bool retry_copies_in(checkpoint *cp, const char *path)
{
    const char *slash = strrchr(path, '/');
    size_t dir = slash ? (size_t)(slash + 1 - path) : 0;
    uint32_t count = cp->count;
    bool pending = false;
    for (uint32_t i = 0; i < count; i++) {
        cp_entry *e = &cp->entries[i];
        if (!e->retry_copy)
            continue;
        if (strncmp(e->path, path, dir) != 0 || strchr(e->path + dir, '/')) {
            pending = true;
            continue;
        }
        if (!is_copy_name(e->path) && followed_to_its_copy(cp, i) == FOLLOW_RETRY)
            return false;
        if (!check_later_copies(cp, e))
            return false;
        cp->entries[i].retry_copy = false;
    }
    cp->retry_copies = pending;
    return true;
}

bool checkpoint_copy_found(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                           const char *path)
{
    if (cp->retry_copies && !retry_copies_in(cp, path))
        return false;
    size_t len = strlen(path);
    if (!is_copy_name(path) || len >= PATH_MAX || find(cp, dev, ino, birth))
        return true;
    if (plain_file_there(path))
        return true;
    char plain[PATH_MAX];
    memcpy(plain, path, len - 3);
    plain[len - 3] = '\0';
    for (uint32_t i = 0; i < cp->count; i++) {
        if (strcmp(cp->entries[i].path, plain) != 0)
            continue;
        followed how = followed_to_its_copy(cp, i);
        if (how == FOLLOW_RETRY)
            return false;
        if (how != FOLLOW_NOT) {
            cp->dirty = true;
            return true;
        }
        break;
    }
    bool unread = cp->unknown || cp->records_copies;
    if (!insert(cp, dev, ino, birth, 0, path, !unread))
        return false;
    cp->dirty = true;
    if (unread)
        log_info("checkpoint: %s was never read -- written, rotated and compressed while "
                 "nothing was reading -- and is read from its first byte",
                 path);
    else
        log_debug("checkpoint: %s was on the node before its positions could say whether it "
                  "was read; it is not read",
                  path);
    return true;
}

void checkpoint_gc(checkpoint *cp, const char *root)
{
    if (root && cp->count && !tree_is_there(root)) {
        if (!cp->gc_held) {
            cp->gc_held = true;
            log_warn("checkpoint: %s is missing, unreadable or empty; keeping all %u position(s) "
                     "rather than taking every file to be gone",
                     root, cp->count);
        }
        return;
    }
    cp->gc_held = false;

    bool     first   = !cp->collected;
    cp->collected    = true;
    uint32_t removed = 0, moved = 0;
    for (uint32_t i = 0; i < cp->count;) {
        struct stat st;
        bool        renumbered = false;
        int         found      = stat(cp->entries[i].path, &st);
        if (found != 0 && errno != ENOENT && errno != ENOTDIR) {
            i++;
            continue;
        }
        if (found == 0 && st.st_ino == cp->entries[i].ino) {
            uint64_t birth = path_birth_ns(cp->entries[i].path);
            bool     same  = st.st_dev == cp->entries[i].dev
                                 ? same_birth(cp->entries[i].birth, birth)
                                 : cp->entries[i].birth != 0 && cp->entries[i].birth == birth;
            if (same) {
                if (cp->entries[i].birth != 0)
                    learn_identity(cp, &cp->entries[i], st.st_dev, birth);
                i++;
                continue;
            }
            renumbered = st.st_dev != cp->entries[i].dev &&
                         (cp->entries[i].birth == 0 || birth == 0);
        }
        bool     unknown;
        dev_t    dev   = 0;
        uint64_t birth = 0;
        char    *to    = rotated_name_of(&cp->entries[i], &unknown, &dev, &birth);
        if (to) {
            renamed(cp, &cp->entries[i], to);
            if (cp->entries[i].birth != 0)
                learn_identity(cp, &cp->entries[i], dev, birth);
            moved++;
            i++;
            continue;
        }
        if (unknown) {
            i++;
            continue;
        }
        if (cp->held && cp->held(cp->held_ud, cp->entries[i].dev, cp->entries[i].ino,
                                 cp->entries[i].birth)) {
            i++;
            continue;
        }
        followed how = followed_to_its_copy(cp, i);
        if (how == FOLLOW_RETRY) {
            cp->entries[i].retry_copy = true;
            cp->retry_copies = true;
            i++;
            continue;
        }
        if (how == FOLLOW_MOVED) {
            moved++;
            i++;
            continue;
        }
        uint64_t lost =
            first && !renumbered && how == FOLLOW_NOT ? undelivered(&cp->entries[i]) : 0;
        if (lost) {
            log_warn("checkpoint: %s is gone, and so are %llu byte(s) of it that were not "
                     "delivered: it was that much longer than its position when the positions "
                     "were last written",
                     cp->entries[i].path, (unsigned long long)lost);
            metric_inc(cp->m_gone_files);
            metric_add(cp->m_gone_bytes, lost);
        }
        cp->voices_dirty |= has_voice(&cp->entries[i]);
        cp->guards_dirty |= cp->entries[i].guard_len != 0;
        cp->ends_dirty |= cp->entries[i].end_owed;
        drop_join(cp, &cp->entries[i]);
        free(cp->entries[i].path);
        cp->entries[i] = cp->entries[cp->count - 1];
        cp->count--;
        removed++;
    }
    if (cp->cap > 64 && cp->count <= cp->cap / 4) {
        uint32_t cap = cp->cap / 2;
        while (cap > 64 && cp->count <= cap / 4)
            cap /= 2;
        cp_entry *entries = realloc(cp->entries, (size_t)cap * sizeof(*entries));
        if (entries) {
            cp->entries = entries;
            cp->cap     = cap;
        }
    }
    if (removed || moved) {
        cp->dirty = true;
        log_debug("checkpoint: dropped %u stale entr(ies), followed %u to another name",
                  removed, moved);
    }
}

static void parent_dir(char *dir, size_t cap, const char *path)
{
    str_copy(dir, cap, path);
    char *slash = strrchr(dir, '/');
    if (!slash)
        str_copy(dir, cap, ".");
    else if (slash == dir)
        dir[1] = '\0';
    else
        *slash = '\0';
}

bool checkpoint_dir_usable(const char *path, char *err, size_t errcap)
{
    char dir[PATH_MAX];
    parent_dir(dir, sizeof(dir), path);

    struct stat st;
    int         e = 0;
    if (stat(dir, &st) != 0)
        e = errno;
    else if (!S_ISDIR(st.st_mode))
        e = ENOTDIR;
    if (e == 0 && access(dir, W_OK | X_OK) != 0)
        e = errno;
    if (e == 0)
        return true;
    snprintf(err, errcap, "%s: %s", dir, strerror(e));
    return false;
}

int checkpoint_lock_open(const char *path)
{
    buf name = BUF_INIT;
    if (buf_printf(&name, "%s.lock", path) != 0) {
        buf_free(&name);
        return -1;
    }
    int fd = open(name.p, O_RDWR | O_CREAT | O_CLOEXEC, 0o600);
    if (fd < 0)
        log_warn("checkpoint: cannot open %s: %s; nothing keeps a second agent off the "
                 "position file",
                 name.p, strerror(errno));
    buf_free(&name);
    return fd;
}

int checkpoint_lock_try(int fd)
{
    if (flock(fd, LOCK_EX | LOCK_NB) == 0)
        return 1;
    if (errno == EWOULDBLOCK || errno == EINTR)
        return 0;
    log_warn("checkpoint: cannot lock the position file: %s; nothing keeps a second agent "
             "off it",
             strerror(errno));
    return -1;
}

int checkpoint_fsync_parent(const char *path)
{
    char dir[PATH_MAX];
    parent_dir(dir, sizeof(dir), path);

    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        log_warn("cannot open %s to sync it: %s", dir, strerror(err));
        errno = err;
        return -1;
    }
    int rc  = fsync(fd);
    int err = rc != 0 ? errno : 0;
    if (rc != 0)
        log_warn("fsync of %s failed: %s", dir, strerror(err));
    close(fd);
    if (rc != 0)
        errno = err;
    return rc;
}

static bool write_beside(checkpoint *cp, const char *suffix, const char *magic,
                         bool (*line)(FILE *f, const cp_entry *e), const char *costs)
{
    buf  path = BUF_INIT, tmp = BUF_INIT;
    bool ok   = buf_printf(&path, "%s%s", cp->path, suffix) == 0 &&
              buf_printf(&tmp, "%s%s.tmp", cp->path, suffix) == 0;
    FILE *f   = ok ? fopen(tmp.p, "we") : nullptr;
    int   why = f ? 0 : errno;
    ok        = f != nullptr && fprintf(f, "%s\n", magic) >= 0;
    for (uint32_t i = 0; ok && i < cp->count; i++)
        ok = line(f, &cp->entries[i]);
    if (f) {
        if (ok && (fflush(f) != 0 || fsync(fileno(f)) != 0))
            ok = false;
        if (!ok && !why)
            why = errno;
        if (fclose(f) != 0)
            ok = false;
        if (ok && rename(tmp.p, path.p) != 0) {
            why = errno;
            ok  = false;
        }
        if (!ok)
            unlink(tmp.p);
    }
    if (ok && checkpoint_fsync_parent(path.p) != 0) {
        why = errno;
        ok  = false;
    }
    if (!ok) {
        log_error("checkpoint: cannot write %s: %s; %s", path.p ? path.p : cp->path,
                  why ? strerror(why) : "out of memory", costs);
        write_failed(cp, why);
    }
    buf_free(&path);
    buf_free(&tmp);
    return ok;
}

static bool voice_line(FILE *f, const cp_entry *e)
{
    return !has_voice(e) ||
           fprintf(f, "%llu %llu %llu %u %llu %u %llu\n", (unsigned long long)e->dev,
                   (unsigned long long)e->ino, (unsigned long long)e->birth, (unsigned)e->voice[0],
                   (unsigned long long)e->voice_at[0], (unsigned)e->voice[1],
                   (unsigned long long)e->voice_at[1]) >= 0;
}

static bool write_voices(checkpoint *cp)
{
    return write_beside(cp, ".voices", CHECKPOINT_VOICES_MAGIC, voice_line,
                        "a restart may group what it reads again differently");
}

static bool join_line(FILE *f, const cp_entry *e, const join_modes *m, uint64_t position)
{
    return fprintf(f, "%llu %llu %llu %llu %llu %llu %llu %llu %llu\n",
                   (unsigned long long)e->dev, (unsigned long long)e->ino,
                   (unsigned long long)e->birth, (unsigned long long)position,
                   (unsigned long long)m->plan, (unsigned long long)m->stream[0].name,
                   (unsigned long long)m->stream[0].end, (unsigned long long)m->stream[1].name,
                   (unsigned long long)m->stream[1].end) >= 0;
}

static bool join_lines(FILE *f, const cp_entry *e)
{
    const cp_join *j = e->join;
    if (!j)
        return true;
    if (j->stable_at && j->stable_at < e->offset &&
        memcmp(&j->stable, &j->next, sizeof(j->next)) != 0 &&
        !join_line(f, e, &j->stable, j->stable_at))
        return false;
    return join_line(f, e, &j->next, e->offset);
}

static bool end_line(FILE *f, const cp_entry *e)
{
    return !e->end_owed ||
           fprintf(f, "%llu %llu %llu\n", (unsigned long long)e->dev, (unsigned long long)e->ino,
                   (unsigned long long)e->birth) >= 0;
}

static bool write_ends(checkpoint *cp)
{
    char head[sizeof(CHECKPOINT_ENDS_MAGIC) + 40];
    if (cp->ends_since)
        snprintf(head, sizeof(head), CHECKPOINT_ENDS_MAGIC "\nsince %llu",
                 (unsigned long long)cp->ends_since);
    else
        snprintf(head, sizeof(head), CHECKPOINT_ENDS_MAGIC);
    return write_beside(cp, ".ends", head, end_line,
                        "a restart may not say how a container that ended meanwhile did");
}

static bool guard_line(FILE *f, const cp_entry *e)
{
    return !e->guard_len || !e->path ||
           fprintf(f, "%llu %llu %llu %llu %u %016llx %llu %s\n", (unsigned long long)e->dev,
                   (unsigned long long)e->ino, (unsigned long long)e->birth,
                   (unsigned long long)e->guard_at, (unsigned)e->guard_len,
                   (unsigned long long)e->guard_hash, (unsigned long long)e->guard_by,
                   e->path) >= 0;
}

static bool guard_line_on_disk(FILE *f, const cp_entry *e)
{
    if (!e->prior)
        return guard_line(f, e);
    cp_entry was   = *e;
    was.guard_at   = e->prior_at;
    was.guard_hash = e->prior_hash;
    was.guard_by   = e->prior_by;
    was.guard_len  = e->prior_len;
    return guard_line(f, &was);
}

static bool write_guards(checkpoint *cp, bool on_disk)
{
    return write_beside(cp, ".guards", CHECKPOINT_GUARDS_MAGIC,
                        on_disk ? guard_line_on_disk : guard_line,
                        "a restart cannot tell a file handed a recorded inode number from the "
                        "one recorded");
}

static bool drop_guards_file(checkpoint *cp);

static bool settle_priors(checkpoint *cp)
{
    bool any = false;
    for (uint32_t i = 0; i < cp->count; i++) {
        any                    = any || cp->entries[i].prior;
        cp->entries[i].prior   = false;
    }
    if (!any)
        return true;
    if (write_guards(cp, false) || drop_guards_file(cp)) {
        cp->guards_dirty = false;
        return true;
    }
    cp->guards_dirty = true;
    return false;
}

static void load_guards(checkpoint *cp)
{
    buf path = BUF_INIT;
    if (buf_printf(&path, "%s.guards", cp->path) != 0) {
        buf_free(&path);
        return;
    }
    FILE *f = fopen(path.p, "re");
    if (!f) {
        int err = errno;
        if (err != ENOENT) {
            log_warn("checkpoint: cannot read %s: %s", path.p, strerror(err));
            write_failed(cp, err);
        }
        buf_free(&path);
        return;
    }
    struct stat written;
    uint64_t    by = fstat(fileno(f), &written) == 0
                         ? (uint64_t)written.st_mtim.tv_sec * 1000000000ull +
                               (uint64_t)written.st_mtim.tv_nsec
                         : 0;
    static char line[PATH_MAX + 160];
    bool        ok = fgets(line, sizeof(line), f) != nullptr;
    bool        timed =
        ok && strncmp(line, CHECKPOINT_GUARDS_MAGIC "\n", sizeof(CHECKPOINT_GUARDS_MAGIC)) == 0;
    bool named = timed || (ok && strncmp(line, CHECKPOINT_GUARDS_MAGIC_2 "\n",
                                         sizeof(CHECKPOINT_GUARDS_MAGIC_2)) == 0);
    ok         = named || (ok && strncmp(line, CHECKPOINT_GUARDS_MAGIC_1 "\n",
                                         sizeof(CHECKPOINT_GUARDS_MAGIC_1)) == 0);
    while (named && fgets(line, sizeof(line), f)) {
        unsigned long long dev, ino, birth, at, hash, taken = by;
        unsigned           len;
        int                name = 0;
        bool               read =
            timed ? sscanf(line, "%llu %llu %llu %llu %u %llx %llu %n", &dev, &ino, &birth, &at,
                           &len, &hash, &taken, &name) == 7
                  : sscanf(line, "%llu %llu %llu %llu %u %llx %n", &dev, &ino, &birth, &at, &len,
                           &hash, &name) == 6;
        if (!read || name == 0 || len == 0 || len > SOURCE_GUARD || at < len)
            continue;
        size_t end = strlen(line);
        while (end && (line[end - 1] == '\n' || line[end - 1] == '\r'))
            line[--end] = '\0';
        cp_entry *e = find(cp, (dev_t)dev, (ino_t)ino, birth);
        if (!e || !e->path || strcmp(e->path, line + name) != 0)
            continue;
        e->guard_at   = at;
        e->guard_len  = (uint8_t)len;
        e->guard_hash = hash;
        e->guard_cuts = 0;
        e->guard_by   = taken;
    }
    if (!ok)
        log_warn("checkpoint: %s is not a guards file; files resume where their positions say "
                 "without it",
                 path.p);
    fclose(f);
    buf_free(&path);
}

static void load_voices(checkpoint *cp)
{
    buf path = BUF_INIT;
    if (buf_printf(&path, "%s.voices", cp->path) != 0) {
        buf_free(&path);
        return;
    }
    FILE *f = fopen(path.p, "re");
    if (!f) {
        int err = errno;
        if (err != ENOENT) {
            log_warn("checkpoint: cannot read %s: %s", path.p, strerror(err));
            write_failed(cp, err);
        }
        buf_free(&path);
        return;
    }
    char line[256];
    bool ok = fgets(line, sizeof(line), f) &&
              strncmp(line, CHECKPOINT_VOICES_MAGIC "\n", sizeof(CHECKPOINT_VOICES_MAGIC)) == 0;
    while (ok && fgets(line, sizeof(line), f)) {
        unsigned long long dev, ino, birth, voice[2], at[2];
        if (sscanf(line, "%llu %llu %llu %llu %llu %llu %llu", &dev, &ino, &birth,
                   &voice[0], &at[0], &voice[1], &at[1]) != 7)
            continue;
        cp_entry *e = find(cp, (dev_t)dev, (ino_t)ino, birth);
        if (!e)
            continue;
        // An unknown nonzero lock would prevent auto-detection on that stream.
        for (int s = 0; s < 2; s++) {
            e->voice[s]    = voice[s] <= SOURCE_ML_AUTO_MAX ? (uint8_t)voice[s] : 0;
            e->voice_at[s] = e->voice[s] ? at[s] : 0;
        }
    }
    if (!ok)
        log_warn("checkpoint: %s is not a voices file; multiline auto decides again where "
                 "files resume",
                 path.p);
    fclose(f);
    buf_free(&path);
}

static void load_joins(checkpoint *cp)
{
    buf path = BUF_INIT;
    if (buf_printf(&path, "%s.joins", cp->path) != 0) {
        buf_free(&path);
        return;
    }
    FILE *f = fopen(path.p, "re");
    if (!f) {
        int err = errno;
        if (err != ENOENT) {
            log_warn("checkpoint: cannot read %s: %s", path.p, strerror(err));
            write_failed(cp, err);
        }
        buf_free(&path);
        return;
    }
    char line[256];
    bool ok = fgets(line, sizeof(line), f) && strcmp(line, CHECKPOINT_JOINS_MAGIC "\n") == 0;
    while (ok && fgets(line, sizeof(line), f)) {
        unsigned long long dev, ino, birth, pos, plan, name[2], end[2];
        char tail;
        if (sscanf(line, "%llu %llu %llu %llu %llu %llu %llu %llu %llu%c", &dev, &ino, &birth,
                   &pos, &plan, &name[0], &end[0], &name[1], &end[1], &tail) != 10 ||
            tail != '\n' || !pos || !(name[0] || name[1]) || end[0] > pos || end[1] > pos ||
            (!name[0] != !end[0]) || (!name[1] != !end[1]))
            continue;
        cp_entry *e = find(cp, (dev_t)dev, (ino_t)ino, birth);
        if (!e || pos > e->offset || (e->join && e->join->stable_at > pos))
            continue;
        if (!e->join && !(e->join = malloc(sizeof(*e->join)))) {
            write_failed(cp, ENOMEM);
            break;
        }
        e->join->next = (join_modes){
            .plan = plan, .stream = { { name[0], end[0] }, { name[1], end[1] } },
        };
        e->join->stable = e->join->next;
        e->join->stable_at = pos;
    }
    if (!ok)
        log_warn("checkpoint: ignoring unrecognized join hints in %s", path.p);
    fclose(f);
    buf_free(&path);
}

static void load_ends(checkpoint *cp)
{
    buf path = BUF_INIT;
    if (buf_printf(&path, "%s.ends", cp->path) != 0) {
        buf_free(&path);
        return;
    }
    FILE *f = fopen(path.p, "re");
    if (!f) {
        int err = errno;
        if (err != ENOENT) {
            log_warn("checkpoint: cannot read %s: %s", path.p, strerror(err));
            write_failed(cp, err);
        }
        buf_free(&path);
        return;
    }
    char line[256];
    bool ok = fgets(line, sizeof(line), f) &&
              strncmp(line, CHECKPOINT_ENDS_MAGIC "\n", sizeof(CHECKPOINT_ENDS_MAGIC)) == 0;
    while (ok && fgets(line, sizeof(line), f)) {
        unsigned long long dev, ino, birth, since;
        if (sscanf(line, "since %llu", &since) == 1) {
            cp->ends_since = since;
            continue;
        }
        if (sscanf(line, "%llu %llu %llu", &dev, &ino, &birth) != 3)
            continue;
        cp_entry *e = find(cp, (dev_t)dev, (ino_t)ino, birth);
        if (e && !e->skip)
            e->end_owed = true;
    }
    if (!ok)
        log_warn("checkpoint: %s is not an ends file; a container that ended while the agent "
                 "was not running may go without the record of how",
                 path.p);
    fclose(f);
    buf_free(&path);
}

static bool drop_guards_file(checkpoint *cp)
{
    buf path = BUF_INIT;
    bool ok  = buf_printf(&path, "%s.guards", cp->path) == 0 &&
              (unlink(path.p) == 0 || errno == ENOENT);
    if (!ok) {
        int err = path.p ? errno : 0;
        log_error("checkpoint: cannot remove %s: %s; the positions wait until it is written",
                  path.p ? path.p : cp->path, err ? strerror(err) : "out of memory");
        write_failed(cp, err);
    }
    buf_free(&path);
    return ok;
}

static bool has_unwritten(const checkpoint *cp)
{
    return cp->dirty || cp->voices_dirty || cp->joins_dirty || cp->guards_dirty || cp->ends_dirty;
}

static int flush_changes(checkpoint *cp);

int checkpoint_flush(checkpoint *cp)
{
    cp->urgent = false;
    if (!has_unwritten(cp)) {
        cp->unwritten = false;
        return 0;
    }

    uint64_t began = now_mono_ms();
    int      rc    = flush_changes(cp);
    uint64_t ended = now_mono_ms();
    metric_add(cp->m_write_ms, ended > began ? ended - began : 0);
    bool behind = has_unwritten(cp);
    if (rc == 0 && !behind)
        metric_inc(cp->m_writes);
    if (!behind) {
        if (cp->joins_pending) {
            for (uint32_t i = 0; i < cp->count; i++) {
                cp_join *j = cp->entries[i].join;
                if (j) {
                    j->stable = j->next;
                    j->stable_at = cp->entries[i].offset;
                }
            }
            cp->joins_pending = false;
        }
        cp->unwritten = false;
    } else if (!cp->unwritten) {
        cp->unwritten          = true;
        cp->unwritten_since_ms = began;
    }
    return rc;
}

void checkpoint_sample_gauges(checkpoint *cp)
{
    uint64_t now = now_mono_ms();
    metric_set(cp->m_positions, cp->count);
    metric_set(cp->m_stale, cp->unwritten && now > cp->unwritten_since_ms
                                ? (now - cp->unwritten_since_ms) / 1000u
                                : 0);
}

static int flush_changes(checkpoint *cp)
{
    if (cp->load_incomplete) {
        metric_inc(cp->m_write_failures[WRITE_FAILED_UNREAD]);
        return -1;
    }

    if (cp->voices_dirty && write_voices(cp))
        cp->voices_dirty = false;
    else if (cp->voices_dirty)
        return -1;
    if (cp->joins_dirty) {
        if (!write_beside(cp, ".joins", CHECKPOINT_JOINS_MAGIC, join_lines,
                          "a restart may select a different multiline mode"))
            return -1;
        cp->joins_dirty = false;
        cp->joins_pending = true;
    }
    if (cp->ends_dirty && write_ends(cp))
        cp->ends_dirty = false;
    else if (cp->ends_dirty)
        return -1;
    if (cp->guards_dirty && write_guards(cp, true))
        cp->guards_dirty = false;
    else if (cp->guards_dirty && !drop_guards_file(cp))
        return -1;
    if (!cp->dirty)
        return settle_priors(cp) && !cp->guards_dirty ? 0 : -1;

    buf tmp_path = BUF_INIT;
    if (buf_printf(&tmp_path, "%s.tmp", cp->path) != 0) {
        log_error("checkpoint: cannot write %s: out of memory", cp->path);
        write_failed(cp, 0);
        buf_free(&tmp_path);
        return -1;
    }

    FILE *f = fopen(tmp_path.p, "we");
    if (!f) {
        int err = errno;
        log_error("checkpoint: cannot write %s: %s", tmp_path.p, strerror(err));
        write_failed(cp, err);
        buf_free(&tmp_path);
        return -1;
    }

    int rc  = 0;
    int why = 0;
    if (fprintf(f, "%s %s\n", CHECKPOINT_MAGIC, CHECKPOINT_COPIES) < 0) {
        why = errno;
        rc  = -1;
    }
    for (uint32_t i = 0; rc == 0 && i < cp->count; i++) {
        const cp_entry *e = &cp->entries[i];
        int             n;
        if (owes(e))
            n = fprintf(f, CHECKPOINT_STOP "%llu %llu %llu %llu %llu %llu %s\n",
                        (unsigned long long)e->dev, (unsigned long long)e->ino,
                        (unsigned long long)e->offset, (unsigned long long)e->until,
                        (unsigned long long)e->resume, (unsigned long long)e->birth, e->path);
        else if (e->skip)
            n = fprintf(f, CHECKPOINT_SKIP "%llu %llu %llu %s\n", (unsigned long long)e->dev,
                        (unsigned long long)e->ino, (unsigned long long)e->birth, e->path);
        else
            n = fprintf(f, "%llu %llu %llu %llu %s\n", (unsigned long long)e->dev,
                        (unsigned long long)e->ino, (unsigned long long)e->offset,
                        (unsigned long long)e->birth, e->path);
        if (n >= 0 && !e->skip && e->seen > e->offset)
            n = fprintf(f, CHECKPOINT_SEEN "%llu %llu %llu %llu\n", (unsigned long long)e->dev,
                        (unsigned long long)e->ino, (unsigned long long)e->birth,
                        (unsigned long long)e->seen);
        if (n < 0) {
            why = errno;
            rc  = -1;
        }
    }

    if (rc == 0 && (fflush(f) != 0 || fsync(fileno(f)) != 0)) {
        why = errno;
        rc  = -1;
    }
    if (fclose(f) != 0) {
        if (!why)
            why = errno;
        rc = -1;
    }
    if (rc != 0 && why)
        log_error("checkpoint: writing %s failed: %s", tmp_path.p, strerror(why));

    if (rc == 0 && rename(tmp_path.p, cp->path) != 0) {
        why = errno;
        log_error("checkpoint: rename to %s failed: %s", cp->path, strerror(why));
        rc = -1;
    }
    if (rc == 0 && (rc = checkpoint_fsync_parent(cp->path)) != 0)
        why = errno;
    if (rc != 0) {
        write_failed(cp, why);
        unlink(tmp_path.p);
    } else {
        cp->dirty = false;
        log_debug("checkpoint: wrote %u position(s) to %s", cp->count, cp->path);
        if (!settle_priors(cp))
            rc = -1;
    }

    buf_free(&tmp_path);
    return rc;
}

bool checkpoint_voices(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                       uint8_t lock[2], uint64_t at[2])
{
    const cp_entry *e = find(cp, dev, ino, birth);
    if (!e || !has_voice(e))
        return false;
    for (int s = 0; s < 2; s++) {
        lock[s] = e->voice[s];
        at[s]   = e->voice_at[s];
    }
    return true;
}

void checkpoint_recall_join(const checkpoint *cp, source *src)
{
    const cp_entry *e = find(cp, src->dev, src->ino, src->birth_ns);
    if (e && e->join)
        join_restore(src, &e->join->next);
}

bool checkpoint_owes_end(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth)
{
    const cp_entry *e = find(cp, dev, ino, birth);
    return e && e->end_owed && !e->skip;
}

void checkpoint_owe_no_ends(checkpoint *cp)
{
    for (uint32_t i = 0; i < cp->count; i++) {
        if (cp->entries[i].end_owed) {
            cp->entries[i].end_owed = false;
            cp->dirty               = true;
            cp->ends_dirty          = true;
        }
    }
    if (cp->ends_since) {
        cp->ends_since = 0;
        cp->ends_dirty = true;
    }
}

uint64_t checkpoint_ends_since(const checkpoint *cp)
{
    return cp->ends_since;
}

void checkpoint_ends_begin(checkpoint *cp, uint64_t now_ns)
{
    if (cp->ends_since || !now_ns)
        return;
    cp->ends_since = now_ns;
    cp->ends_dirty = true;
}

bool checkpoint_existed(const checkpoint *cp)
{
    return cp->existed;
}

bool checkpoint_unknown(const checkpoint *cp)
{
    return cp->unknown;
}

bool checkpoint_names_compressed(const checkpoint *cp)
{
    for (uint32_t i = 0; i < cp->count; i++)
        if (was_owed(&cp->entries[i]) && is_copy_name(cp->entries[i].path))
            return true;
    return false;
}

bool checkpoint_records_copies(const checkpoint *cp)
{
    return cp->records_copies;
}

bool checkpoint_records_drained(const checkpoint *cp)
{
    return cp->records_drained;
}
