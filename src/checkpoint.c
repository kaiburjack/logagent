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
#include "log.h"
#include "metrics.h"
#include "util.h"

/* Version 2 lines: `dev ino offset birth path`, `skip dev ino birth path`
 * for a mark, `stop dev ino from until resume birth path` for a stop. Version
 * 1 has no births and is still read, every birth unknown. A position whose
 * file was longer at the latest look is followed by
 * `seen dev ino birth size`. */
#define CHECKPOINT_MAGIC_PREFIX "logagent-positions "
#define CHECKPOINT_MAGIC        CHECKPOINT_MAGIC_PREFIX "2"
/* Words after the version number, ignored by versions that do not know them.
 * "copies": see checkpoint_records_copies(). */
#define CHECKPOINT_COPIES       "copies"
#define CHECKPOINT_VOICES_MAGIC "logagent-voices 1"
#define CHECKPOINT_ENDS_MAGIC "logagent-ends 1"
#define CHECKPOINT_GUARDS_MAGIC "logagent-guards 3"
/* No time per guard; each takes the file's mtime. */
#define CHECKPOINT_GUARDS_MAGIC_2 "logagent-guards 2"
/* Lines do not name their file, so may be another entry's now: not read. */
#define CHECKPOINT_GUARDS_MAGIC_1 "logagent-guards 1"

/* Stands where an offset would, for a skip mark. A word, not a sentinel
 * number, so an older agent skips the line as malformed. */
#define CHECKPOINT_SKIP     "skip "
static constexpr size_t CHECKPOINT_SKIP_LEN = sizeof(CHECKPOINT_SKIP) - 1;

/* Starts a stop's line (checkpoint_owed). An agent that knows no stops skips
 * it as malformed and reads that file from its start: a replay, not a loss. */
#define CHECKPOINT_STOP     "stop "
static constexpr size_t CHECKPOINT_STOP_LEN = sizeof(CHECKPOINT_STOP) - 1;

/* A line after a position: the file's size at the latest look, if past the
 * position (checkpoint_seen). A line of its own so an older agent skips it
 * and keeps the position; an extra number would be read as part of the path. */
#define CHECKPOINT_SEEN     "seen "
static constexpr size_t CHECKPOINT_SEEN_LEN = sizeof(CHECKPOINT_SEEN) - 1;

typedef struct {
    dev_t    dev;
    ino_t    ino;
    uint64_t birth; /* the file's creation time, or 0 for unknown */
    uint64_t offset; /* a position; for a stop, where what it owes begins */
    char    *path;
    bool     skip; /* a mark, not a position: adopt at the end of the file */
    /* A mark with [offset, until) still to deliver is a stop; it then resumes
     * at `resume`, or stays a mark if 0. See checkpoint_owed. */
    uint64_t until;
    uint64_t resume;
    /* File size at the latest look; not past the position: nothing more. */
    uint64_t seen;
    uint8_t  voice[2];    /* the source's ml_auto */
    uint64_t voice_at[2]; /* and its ml_auto_at */
    /* The end record is still to be delivered (source_owes_end). */
    bool     end_owed;
    /* Hash of the guard_len bytes read before guard_at. Taken once anything
     * is read, and again when void: the file was cut (guard_cuts: the
     * source's cut count then), or the entry moved to another name. See
     * checkpoint_disowns(). */
    uint64_t guard_at;
    uint64_t guard_hash;
    uint8_t  guard_len;
    uint32_t guard_cuts;
    /* Wall-clock ns by which the guard bytes were read (the guards file's
     * mtime if it has no times; 0 unknown). A line written later is not the
     * guarded one (is_copy_of()). */
    uint64_t guard_by;
    /* The guard from before a cut, written instead of the new one until the
     * positions after the cut are on disk (checkpoint_flush). */
    bool     prior;
    uint64_t prior_at;
    uint64_t prior_hash;
    uint64_t prior_by;
    uint8_t  prior_len;
} cp_entry;

/* The cause after the file_errors: see m_write_failures. */
static constexpr unsigned WRITE_FAILED_UNREAD = FILE_ERR_CAUSES;

struct checkpoint {
    char     *path;
    cp_entry *entries;
    uint32_t  count;
    uint32_t  cap;
    bool      dirty;
    bool      urgent;          /* see checkpoint_urgent() */
    bool      existed;         /* a position file was present at startup */
    bool      load_incomplete; /* the file could not be read to its end */
    /* see checkpoint_unknown() */
    bool      unknown;
    bool      gc_held;         /* the last collection was not done, and said so */
    bool      voices_dirty;    /* the voices file is not what the entries hold */
    bool      guards_dirty;    /* nor the guards file */
    bool      ends_dirty;      /* nor the ends file */
    uint64_t  ends_since;      /* checkpoint_ends_since() */
    /* A collection has run; only the first looks at what the previous run
     * left (checkpoint_gc). */
    bool      collected;
    /* By file_error, plus one for a file not fully read at start, which is
     * never overwritten. */
    metric   *m_write_failures[FILE_ERR_CAUSES + 1];
    /* Complete flushes, flush time, and checkpoint_sample_gauges()'s gauges. */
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
    /* checkpoint_records_drained(), checkpoint_records_copies() */
    bool      records_drained;
    bool      records_copies;
};

/* A freed inode number goes to the next file created (at the same path, the
 * next 0.log). The birth time tells them apart where both sides know it. */
static bool same_birth(uint64_t a, uint64_t b)
{
    return a == 0 || b == 0 || a == b;
}

static bool has_voice(const cp_entry *e)
{
    return e->voice[0] || e->voice[1];
}

/* By device, inode and birth; failing that, by inode and a known birth: a
 * disk can come back under another device number after a reboot, and the
 * entry then learns the new one (learn_identity). */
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

/* An entry without a birth takes the file's, so the number alone no longer
 * matches. */
static void learn_birth(checkpoint *cp, cp_entry *e, uint64_t birth)
{
    if (e->birth == 0 && birth != 0) {
        e->birth  = birth;
        cp->dirty = true;
    }
}

/* ... and a changed device number. */
static void learn_identity(checkpoint *cp, cp_entry *e, dev_t dev, uint64_t birth)
{
    bool learnt = (e->birth == 0 && birth != 0) || e->dev != dev;
    learn_birth(cp, e, birth);
    if (e->dev != dev) {
        e->dev    = dev;
        cp->dirty = true;
    }
    /* The files beside the positions name the entry the same way. */
    cp->voices_dirty |= learnt && has_voice(e);
    cp->guards_dirty |= learnt && e->guard_len != 0;
    cp->ends_dirty |= learnt && e->end_owed;
}

/* FNV-1a: what a guard is kept as. */
static uint64_t guard_hash(const uint8_t *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 0x100000001b3ull;
    return h;
}

/* A stop with something left to deliver. */
static bool owes(const cp_entry *e)
{
    return e->skip && e->until > e->offset;
}

/* Bytes known undelivered: a stop's rest, or what a position's file was seen
 * to hold past it. */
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
    e->dev      = dev;
    e->ino      = ino;
    e->birth    = birth;
    e->offset   = offset;
    e->skip     = skip;
    e->until    = 0;
    e->resume   = 0;
    e->seen     = 0;
    memset(e->voice, 0, sizeof(e->voice));
    memset(e->voice_at, 0, sizeof(e->voice_at));
    e->end_owed   = false;
    e->guard_at   = 0;
    e->guard_hash = 0;
    e->guard_len  = 0;
    e->guard_cuts = 0;
    e->guard_by   = 0;
    e->prior      = false;
    e->prior_len  = 0;
    e->path     = strdup(path);
    if (!e->path)
        return nullptr;
    cp->count++;
    return e;
}

/* The format number after the prefix; an overlong one reads as INT_MAX,
 * still newer than this build. */
static int format_named(const char *digits)
{
    int format = 0;
    for (; *digits >= '0' && *digits <= '9'; digits++)
        format = format > (INT_MAX - 9) / 10 ? INT_MAX : format * 10 + (*digits - '0');
    return format;
}

/* Whether `word` is among the words after the number on the format's line. */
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
            /* There but unreadable: the node was collected before. Taken as
             * new, every file would start at its end, skipping what was
             * written while the agent was down, and the first flush would
             * replace the positions. So read every file from the start (a
             * replay, not a loss) and leave the file alone. */
            log_error("checkpoint: cannot read %s: %s; its positions are not loaded, every "
                      "file is read from its start, and the file will not be written over",
                      cp->path, strerror(errno));
            cp->existed         = true;
            cp->unknown         = true;
            cp->load_incomplete = true;
            return;
        }
        /* Dirty, so the first flush creates the file even if empty: its
         * existence keeps a crash from looking like a fresh install. */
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
        /* From a newer version (a rollback): unreadable here, and needed when
         * rolled forward. Linked aside as <path>.v<N>, and this version
         * starts its own file, reading every log from its start (a replay,
         * not a skip). Linked, not renamed, so the original stays until this
         * start's first flush replaces it. */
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
            /* Of the position before it, if that was read. */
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
            /* Out of memory midway. Writing back what was read would lose
             * the rest for good, and those files would resend everything. */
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
static void load_guards(checkpoint *cp);
static void load_ends(checkpoint *cp);

static void parent_dir(char *dir, size_t cap, const char *path);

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
    cp->m_writes = metrics_series(
        metrics_define("logagent_checkpoint_writes_total", METRIC_COUNTER,
                       "Times the positions that had changed were written to disk, and all of "
                       "them were.",
                       nullptr),
        nullptr);
    cp->m_write_ms = metrics_series(
        metrics_define("logagent_checkpoint_write_ms_total", METRIC_COUNTER,
                       "Milliseconds spent writing positions to disk, the sync included and "
                       "the writes that failed too: time in which the agent does nothing else.",
                       nullptr),
        nullptr);
    cp->m_positions = metrics_series(
        metrics_define("logagent_checkpoint_positions", METRIC_GAUGE,
                       "Positions held: one for each file being read, and for each file read "
                       "before that is remembered so that it is not read again.",
                       nullptr),
        nullptr);
    cp->m_stale = metrics_series(
        metrics_define("logagent_checkpoint_stale_seconds", METRIC_GAUGE,
                       "Seconds since a write of the positions first left something unwritten, "
                       "with no complete write since: how long the file on disk has been behind, "
                       "which a restart now would read again. Zero while the last write was "
                       "complete.",
                       nullptr),
        nullptr);
    cp->m_gone_files = metrics_series(
        metrics_define("logagent_files_gone_undelivered_total", METRIC_COUNTER,
                       "Log files the agent found gone at startup that held more than had been "
                       "delivered when the positions were last written, and are in no rotated or "
                       "compressed copy. They were deleted while no agent ran, or under an agent "
                       "that was killed before it delivered them.",
                       nullptr),
        nullptr);
    cp->m_gone_bytes = metrics_series(
        metrics_define("logagent_bytes_gone_undelivered_total", METRIC_COUNTER,
                       "Bytes those files held past their position when it was last written. They "
                       "are lost, except what was delivered between that write and the stop. Bytes "
                       "written after that write are unknown and not counted.",
                       nullptr),
        nullptr);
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
    load_guards(cp);
    load_ends(cp);
    return cp;
}

/* A write that failed with `err`: an errno, or 0 for want of memory. */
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
    for (uint32_t i = 0; i < cp->count; i++)
        free(cp->entries[i].path);
    free(cp->entries);
    free(cp->path);
    free(cp->dir);
    free(cp);
}

bool checkpoint_lookup(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                       const char *path, uint64_t *out_offset)
{
    const cp_entry *e = find(cp, dev, ino, birth);
    if (!e || e->skip)
        return false;
    if (!e->path || !path || strcmp(e->path, path) != 0)
        return false; /* the number is reused, at another name: not this file */
    *out_offset = e->offset;
    return true;
}

static bool is_copy_name(const char *name)
{
    size_t n = strlen(name);
    return n > 3 && strcmp(name + n - 3, ".gz") == 0;
}

/* Whether `path` is `recorded` plus a rotation suffix: "0.log" matches
 * "0.log.20260821-120000", not "0.log2", "10.log" or a ".gz" copy, which is a
 * file of its own (without births, a copy can have a number the log had). */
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

bool checkpoint_lookup_rotated(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                               const char *path, uint64_t *out_offset)
{
    const cp_entry *e = find(cp, dev, ino, birth);
    if (!e || e->skip || !e->path || !path)
        return false;
    if (strcmp(e->path, path) != 0 && !rotated_from(e->path, path))
        return false;
    *out_offset = e->offset;
    return true;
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

/* Copies the source's multiline locks onto its entry. */
static void take_voices(checkpoint *cp, cp_entry *e, const source *src)
{
    for (int s = 0; s < 2; s++) {
        if (e->voice[s] != src->ml_auto[s] || e->voice_at[s] != src->ml_auto_at[s]) {
            e->voice[s]      = src->ml_auto[s];
            e->voice_at[s]   = src->ml_auto_at[s];
            cp->dirty        = true;
            cp->voices_dirty = true;
        }
    }
}

/* And whether its end record is due; never for a mark, which is not read. */
static void take_end(checkpoint *cp, cp_entry *e, const source *src)
{
    bool owed = source_owes_end(src) && !e->skip;
    if (e->end_owed != owed) {
        e->end_owed    = owed;
        cp->dirty      = true;
        cp->ends_dirty = true;
    }
}

/* Gives the entry the source's guard if it has none. An entry can predate
 * its file's reading, and a file rotated by then is updated as a kept one:
 * without this it would never get a guard, and its compressed copy could be
 * told only by name. */
static void take_guard(checkpoint *cp, cp_entry *e, const source *src)
{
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
    if (e)
        take_guard(cp, e, src);
}

/* The entry's file is now at the rotated name `path`, which the entry takes
 * ownership of. The side files name entries by path, so are rewritten. A
 * rotated file is not its instance's last, so it gets no end record. */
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
        /* Shorter than the guard: a lost tail, or another file; only births
         * can tell. Without them a position inside the file is not trusted.
         * One past the end is the start's to settle (initial_offset in
         * watcher.c). */
        if (e->offset == 0 || e->offset > size ||
            checkpoint_birth_confirmed(cp, dev, ino, birth))
            return false;
    } else if (checkpoint_guard_agrees(cp, dev, ino, birth, fd, size) != 0) {
        return false;
    }
    *at              = e->guard_at;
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
    free(e->path);
    *e = cp->entries[cp->count - 1];
    cp->count--;
    cp->dirty = true;
}

/* Drops what an entry's guard said, on disk too at the next write. */
static void drop_guard(checkpoint *cp, cp_entry *e)
{
    if (!e->guard_len)
        return;
    e->guard_len     = 0;
    cp->guards_dirty = true;
}

/* The entry is the file at `path` from now on. Its guard came from the old
 * name and could disown this file, so it is dropped; the next read takes a
 * new one (checkpoint_update). A failed copy leaves the entry as it was. */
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
        /* A new name: checkpoint_gc() stats the path, so the old one would
         * get a live entry collected, or a dead one kept forever. */
        if (src->path)
            point_at(cp, e, src->path);
    }
    if (!e) {
        e = insert(cp, src->dev, src->ino, src->birth_ns, src->safe_offset, src->path, false);
        if (!e)
            return;
        cp->dirty = true;
    }
    /* An appended file's bytes never change, so any guard identifies it,
     * until it is cut and rewritten. */
    if (e->guard_len && e->guard_cuts != src->cuts) {
        /* The positions on disk are still the old content's; keep its guard
         * with them until the positions after the cut are written (soon). */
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
    take_guard(cp, e, src);
    take_voices(cp, e, src);
    if (e->skip) {
        /* Read again: the mark has done its job; it is a position now. */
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
    /* Dirty only if the undelivered amount changed: a file delivered to its
     * end, the usual case, writes nothing. */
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

void checkpoint_skip(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path)
{
    if (!path)
        return;

    cp_entry *e = find(cp, dev, ino, birth);
    if (!e) {
        if (insert(cp, dev, ino, birth, 0, path, true)) {
            cp->dirty  = true;
            cp->urgent = true;
        }
        return;
    }
    learn_identity(cp, e, dev, birth);

    if (e->skip && !owes(e) && e->path && strcmp(e->path, path) == 0)
        return; /* already marked, and at this name: nothing to rewrite */

    /* A mark is matched on the name too, so it takes the latest. If the copy
     * fails, the mark does not match and the file is read from the start:
     * the safe side. */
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

bool checkpoint_skipped(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                        const char *path)
{
    const cp_entry *e = find(cp, dev, ino, birth);
    return e && e->skip && !owes(e) && e->path && path && strcmp(e->path, path) == 0;
}

bool checkpoint_skipped_rotated(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                const char *path)
{
    const cp_entry *e = find(cp, dev, ino, birth);
    return e && e->skip && !owes(e) && e->path && path &&
           (strcmp(e->path, path) == 0 || rotated_from(e->path, path));
}

void checkpoint_cut(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset)
{
    cp_entry *e = find(cp, dev, ino, birth);
    if (!e || e->skip || e->offset <= offset)
        return;
    if (e->guard_at > offset)
        drop_guard(cp, e);
    e->offset  = offset;
    e->seen    = 0; /* of the file before it was found shorter */
    cp->dirty  = true;
    cp->urgent = true;
}

void checkpoint_place(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset,
                      const char *path)
{
    if (!path)
        return;
    cp_entry *e = find(cp, dev, ino, birth);
    if (!e) {
        if (insert(cp, dev, ino, birth, offset, path, false)) {
            cp->dirty  = true;
            cp->urgent = true;
        }
        return;
    }
    learn_identity(cp, e, dev, birth);
    /* The name the position is looked up by, as for a mark. */
    point_at(cp, e, path);
    if (e->skip) {
        /* The lift is urgent too: a restart finding the mark would start at
         * the file's end, skipping everything written since. */
        e->skip    = false;
        e->until   = 0;
        e->resume  = 0;
        cp->urgent = true;
    } else if (e->offset == offset) {
        return;
    }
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
        /* Nothing to deliver: it is what it would become. */
        if (owed->resume)
            checkpoint_place(cp, dev, ino, birth, owed->resume, path);
        else
            checkpoint_skip(cp, dev, ino, birth, path);
        return;
    }
    cp_entry *e = find(cp, dev, ino, birth);
    if (!e) {
        e = insert(cp, dev, ino, birth, owed->from, path, true);
        if (!e)
            return;
        e->until   = owed->until;
        e->resume  = owed->resume;
        cp->dirty  = true;
        cp->urgent = true;
        return;
    }
    learn_identity(cp, e, dev, birth);
    /* `until` and `resume` are the decision (urgent); `from` is an ordinary
     * position. */
    if (!owes(e) || e->until != owed->until || e->resume != owed->resume)
        cp->urgent = true;
    else if (e->offset == owed->from && e->path && strcmp(e->path, path) == 0)
        return;
    /* The name it is checked against, as for a mark. */
    point_at(cp, e, path);
    e->skip   = true;
    e->offset = owed->from;
    e->until  = owed->until;
    e->resume = owed->resume;
    e->seen   = 0;
    cp->dirty = true;
}

bool checkpoint_owes(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path,
                     bool rotated, checkpoint_owed *out)
{
    const cp_entry *e = find(cp, dev, ino, birth);
    if (!e || !owes(e) || !e->path || !path)
        return false;
    if (strcmp(e->path, path) != 0 && !(rotated && rotated_from(e->path, path)))
        return false;
    *out = (checkpoint_owed){ .from = e->offset, .until = e->until, .resume = e->resume };
    return true;
}

bool checkpoint_urgent(const checkpoint *cp)
{
    return cp->urgent;
}

/* Whether the file at `candidate` is the entry's: same inode and birth (on a
 * renumbered device, a birth known on both sides). Sets its `dev` and
 * `birth`. */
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

/* Where an entry's inode went when its path stopped pointing at it: the
 * recorded name plus a rotation suffix, in the same directory (never a
 * compressed copy, a separate file). Also the reverse: a rotated name's entry
 * back at the old name, after a power cut undid the rename but not the
 * positions. Returns the new path, or nullptr if no sibling has the inode.
 * `unknown`: the directory exists but could not be read. Sets the found
 * file's `dev` and `birth`. */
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
    /* Read only part of the way, the file may be in the rest of it. */
    if (!found && d.error && d.error != ENOENT)
        *unknown = true;
    dirread_close(&d);

    /* "0.log.20261212-000000" back at "0.log"; never a copy. */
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

/* Whether the tree is visible and not empty; the agent's own pod is always
 * in the real one. */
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

/* Whether an entry had something to deliver: a position, or a stop with
 * something left; not a mark. */
static bool was_owed(const cp_entry *e)
{
    return !e->skip || owes(e);
}

/* Reading a candidate copy: the bytes before the guard's end, and the start
 * of the line the guard ends in (where a CRI line has its time). */
typedef struct {
    const cp_entry *e;
    uint64_t        at;
    uint64_t        need; /* how far it is decoded */
    unsigned char   guard[256];
    unsigned char   head[40];
    uint8_t         head_len;
    bool            head_full; /* the line goes on past `head` */
} copy_look;

/* Keeps the start of the line the guard's last byte is in. A newline as that
 * byte ends the line and starts none. */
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
    uint64_t   from  = l->e->guard_at - l->e->guard_len;
    uint64_t   start = l->at, end = l->at + n;
    if (l->e->guard_len && end > from && start < l->e->guard_at) {
        uint64_t a = start > from ? start : from;
        uint64_t b = end < l->e->guard_at ? end : l->e->guard_at;
        memcpy(l->guard + (a - from), p + (a - start), (size_t)(b - a));
    }
    if ((l->e->guard_by || l->e->birth) && start < l->e->guard_at)
        look_at_heads(l, p, start, end);
    l->at = end;
    return l->at < l->need;
}

/* How far a line's time may lie past the guard's time, or before the file's
 * birth, and still be the file's: runtimes stamp a line before writing it,
 * and file times use a coarser clock. */
static constexpr uint64_t GUARD_BY_SLACK_NS = 1000000000ull;

/* Whether the candidate's line at the guard is stamped after the guard was
 * taken (a later rotation) or before the file was made (an earlier one). */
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

/* Decoded length of the gzip file at `fd`, from its trailer (the last
 * member's; the kubelet writes one). */
static bool copy_length(int fd, struct stat *st, uint64_t *len)
{
    unsigned char tail[4];
    if (fstat(fd, st) != 0 || !S_ISREG(st->st_mode) || st->st_size < 18 ||
        pread(fd, tail, sizeof(tail), st->st_size - 4) != (ssize_t)sizeof(tail))
        return false;
    *len = (uint32_t)tail[0] | (uint32_t)tail[1] << 8 | (uint32_t)tail[2] << 16 |
           (uint32_t)tail[3] << 24;
    return true;
}

/* Whether the gzip file at `path` is `e`'s copy: no; yes, with something
 * left to deliver; or yes, read to its end. */
typedef enum { COPY_NOT, COPY_MORE, COPY_READ } copy_is;

/* It is the copy if it holds the guard's bytes (with no guard: is `exact`,
 * the copy of `e`'s rotated name) and is no shorter than the position. The
 * trailer gives the length, so only a long enough copy is decoded, and only
 * up to the guard.
 *
 * Two files can share 32 bytes at one offset, so a copy that is not `exact`
 * is also rejected if the guard's line was written after the guard was taken
 * (a later rotation: its start would be skipped) or before the file was made
 * (an earlier one: it would be re-read from the position). */
static copy_is is_copy_of(const cp_entry *e, const char *path, bool exact, struct stat *st)
{
    if (e->guard_len == 0 && !exact)
        return COPY_NOT;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return COPY_NOT;
    uint64_t len  = 0;
    uint64_t past = e->skip ? e->until : e->offset;
    bool     is   = copy_length(fd, st, &len) && len >= past;
    if (is && e->guard_len) {
        is        = false;
        void *map = mmap(nullptr, (size_t)st->st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (map != MAP_FAILED) {
            copy_look l = { .e = e, .need = e->guard_at };
            gunzip(map, (size_t)st->st_size, look_at, &l, nullptr);
            is = l.at >= e->guard_at && guard_hash(l.guard, e->guard_len) == e->guard_hash &&
                 (exact || !written_apart_from_guard(&l));
            munmap(map, (size_t)st->st_size);
        }
    }
    close(fd);
    return !is ? COPY_NOT : len > past || owes(e) ? COPY_MORE : COPY_READ;
}

/* For an entry whose file is gone: no copy; moved to the copy; or the copy's
 * mark took its state, and the caller drops it. */
typedef enum { FOLLOW_NOT, FOLLOW_MOVED, FOLLOW_GIVEN } followed;

static followed follow(checkpoint *cp, cp_entry *e, const char *found, const struct stat *st,
                       bool read);

/* Whether another entry is at the plain name of `copy`: then the copy is
 * that entry's, whatever bytes it shares with `e`'s. */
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

/* The compressed copy of an entry's file: path, stat, and whether the entry
 * read all of it. */
typedef struct {
    char        path[PATH_MAX];
    struct stat st;
    bool        read;
} its_copy;

static bool find_its_copy(const checkpoint *cp, uint32_t i, its_copy *c)
{
    const cp_entry *e     = &cp->entries[i];
    const char *slash = strrchr(e->path, '/');
    if (!slash || slash == e->path)
        return false;
    /* A mark wants nothing of its file, and nothing of the copy. */
    bool mark = !was_owed(e);
    const char *name = slash + 1;
    const char *dot  = strstr(name, ".log.");
    size_t      stem = dot ? (size_t)(dot - name) + 4 : strlen(name);
    if (stem < 4 || strncmp(name + stem - 4, ".log", 4) != 0)
        return false;

    char   dir[PATH_MAX];
    size_t dir_len = (size_t)(slash - e->path);
    if (dir_len >= sizeof(dir))
        return false;
    memcpy(dir, e->path, dir_len);
    dir[dir_len] = '\0';

    char *found = c->path;
    found[0]    = '\0';
    /* At a rotated name, "<that name>.gz" decides: the stamp is unique. */
    if (dot) {
        if (snprintf(found, sizeof(c->path), "%s.gz", e->path) >= (int)sizeof(c->path))
            return false;
        if (access(found, F_OK) == 0) {
            if (mark) {
                c->read = true;
                return stat(found, &c->st) == 0 && S_ISREG(c->st.st_mode);
            }
            copy_is is = is_copy_of(e, found, true, &c->st);
            c->read    = is == COPY_READ;
            return is != COPY_NOT;
        }
        found[0] = '\0';
    }
    /* A mark at the log's own name goes with its file; its copy is left to
     * the start that finds it, and to what its rules want then. */
    if (mark)
        return false;
    /* It rotated, then went: take the copy holding its guard bytes,
     * preferring one ending exactly at the position over a longer one. */
    dirread d;
    if (!dirread_open(&d, dir))
        return false;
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
        if (is == COPY_NOT || (is == COPY_MORE && best != COPY_NOT))
            continue;
        memcpy(found, candidate, sizeof(c->path));
        c->st = its;
        best  = is;
    }
    dirread_close(&d);
    c->read = best == COPY_READ;
    return best != COPY_NOT;
}

/* Moves a gone file's entry to its compressed copy: see checkpoint_gc(). */
static followed followed_to_its_copy(checkpoint *cp, uint32_t i)
{
    its_copy c;
    if (!find_its_copy(cp, i, &c))
        return FOLLOW_NOT;
    return follow(cp, &cp->entries[i], c.path, &c.st, c.read);
}

bool checkpoint_copy_holds_rest(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth)
{
    const cp_entry *e = find(cp, dev, ino, birth);
    its_copy        c;
    return e && was_owed(e) && find_its_copy(cp, (uint32_t)(e - cp->entries), &c) && !c.read;
}

bool checkpoint_leave_to_copy(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth)
{
    cp_entry *e = find(cp, dev, ino, birth);
    if (!e)
        return false;
    followed how = followed_to_its_copy(cp, (uint32_t)(e - cp->entries));
    if (how == FOLLOW_MOVED) {
        cp->dirty = true;
        return true;
    }
    checkpoint_forget(cp, dev, ino, birth);
    return how == FOLLOW_GIVEN;
}

/* Turns the entry into a plain mark. */
static void made_a_mark(checkpoint *cp, cp_entry *e)
{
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

/* Makes the entry the copy's: as is if the copy holds more, or as a mark if
 * the file was `read` to its end or unwanted, telling every start there is
 * nothing to read in it. */
static followed follow(checkpoint *cp, cp_entry *e, const char *found, const struct stat *st,
                       bool read)
{
    uint64_t  birth = path_birth_ns(found);
    cp_entry *there = find(cp, st->st_dev, st->st_ino, birth);
    if (there && there != e) {
        /* Another entry has the copy and keeps it, unless it is a mark and
         * this one has something to deliver, which is in the copy. Then the
         * mark takes this entry's state, and the caller drops this one. */
        if (read || !there->skip || owes(there))
            return FOLLOW_NOT;
        log_info("checkpoint: %s is gone; what was not delivered of it is read from the "
                 "kubelet's compressed copy, %s",
                 e->path, found);
        cp->voices_dirty |= has_voice(e);
        cp->guards_dirty |= e->guard_len != 0;
        cp->ends_dirty |= e->end_owed;
        char *path = there->path;
        *there       = *e;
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
        return FOLLOW_NOT;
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
    /* Rewrite the side files. A copy gets no end record. */
    cp->voices_dirty |= has_voice(e);
    cp->guards_dirty |= e->guard_len != 0;
    cp->ends_dirty |= e->end_owed;
    e->end_owed = false;
    if (read)
        made_a_mark(cp, e);
    return FOLLOW_MOVED;
}

/* The restart count a name of the kubelet's begins with -- "<N>.log",
 * "<N>.log.<stamp>", "<N>.log.<stamp>.gz" -- or false for another name. */
static bool instance_of(const char *name, uint64_t *instance)
{
    const char *p = name;
    uint64_t    n = 0;
    for (; *p >= '0' && *p <= '9'; p++) {
        if (n > (UINT64_MAX - 9) / 10)
            return false;
        n = n * 10 + (uint64_t)(*p - '0');
    }
    if (p == name || strncmp(p, ".log", 4) != 0 || (p[4] != '\0' && p[4] != '.'))
        return false;
    *instance = n;
    return true;
}

/* Whether the plain file of the copy at `path` still exists. The kubelet
 * writes the copy before removing the file; meanwhile the file's own entry
 * (or, without one, reading it as a rotation) accounts for it. */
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

/* Enters at byte 0 the copies the container wrote after `path` (a copy with
 * something left to deliver): later stamps or instances, unnamed, plain file
 * gone. */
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

void checkpoint_owe_later_copies(checkpoint *cp)
{
    /* Entries added here need no visit of their own. */
    uint32_t count = cp->count;
    for (uint32_t i = 0; i < count; i++) {
        const cp_entry *e = &cp->entries[i];
        if (e->skip || !is_copy_name(e->path))
            continue;
        int fd = open(e->path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0)
            continue;
        struct stat st;
        uint64_t    len   = 0;
        bool        owing = copy_length(fd, &st, &len) && len > e->offset;
        close(fd);
        if (!owing)
            continue;
        /* Copied: an entry made below can move the table. */
        char *path = strdup(e->path);
        if (path)
            owe_copies_after(cp, path);
        free(path);
    }
}

void checkpoint_copy_found(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                           const char *path)
{
    size_t len = strlen(path);
    if (!is_copy_name(path) || len >= PATH_MAX || find(cp, dev, ino, birth))
        return;
    /* The file's entry follows it into the copy when it goes. */
    if (plain_file_there(path))
        return;
    char plain[PATH_MAX];
    memcpy(plain, path, len - 3);
    plain[len - 3] = '\0';
    /* Gone, its entry still at its name: compressed after the start's
     * collection. The entry follows it here, as that collection would have. */
    for (uint32_t i = 0; i < cp->count; i++) {
        if (strcmp(cp->entries[i].path, plain) != 0)
            continue;
        if (followed_to_its_copy(cp, i) != FOLLOW_NOT) {
            cp->dirty = true;
            return;
        }
        break;
    }
    bool unread = cp->unknown || cp->records_copies;
    if (!insert(cp, dev, ino, birth, 0, path, !unread))
        return;
    cp->dirty = true;
    if (unread)
        log_info("checkpoint: %s was never read -- written, rotated and compressed while "
                 "nothing was reading -- and is read from its first byte",
                 path);
    else
        log_debug("checkpoint: %s was on the node before its positions could say whether it "
                  "was read; it is not read",
                  path);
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

    /* Only the first collection counts losses left by the previous run; this
     * run's are counted by the reader (watcher.c). */
    bool     first   = !cp->collected;
    cp->collected    = true;
    uint32_t removed = 0, moved = 0;
    for (uint32_t i = 0; i < cp->count;) {
        struct stat st;
        bool        renumbered = false;
        int         found      = stat(cp->entries[i].path, &st);
        if (found != 0 && errno != ENOENT && errno != ENOTDIR) {
            /* Not visible for an unrelated reason (permissions, descriptors):
             * keep the position. */
            i++;
            continue;
        }
        if (found == 0 && st.st_ino == cp->entries[i].ino) {
            /* Same number and name: the same file unless the number was
             * reused, which the birth tells (on a renumbered device, only
             * births known on both sides). */
            uint64_t birth = path_birth_ns(cp->entries[i].path);
            bool     same  = st.st_dev == cp->entries[i].dev
                                 ? same_birth(cp->entries[i].birth, birth)
                                 : cp->entries[i].birth != 0 && cp->entries[i].birth == birth;
            if (same) {
                /* Kept. Without a recorded birth this may be a later file;
                 * adopting its birth would confirm it either way
                 * (checkpoint_birth_confirmed), so the watcher records it
                 * once it has decided. */
                if (cp->entries[i].birth != 0)
                    learn_identity(cp, &cp->entries[i], st.st_dev, birth);
                i++;
                continue;
            }
            /* On a renumbered device without births to tell: read from byte
             * 0 as another file, and not counted as gone. */
            renumbered = st.st_dev != cp->entries[i].dev &&
                         (cp->entries[i].birth == 0 || birth == 0);
        }
        /* The path points elsewhere. An entry whose inode lives on under a
         * rotated name follows it: a position so a restart can drain it, a
         * mark because a rotated file with no entry is read from byte 0. */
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
        /* Gone by every name but still held by the watcher (open, or lines
         * unconfirmed): its reader has the entry. Matched by birth, as a freed
         * number soon goes to the next file read. */
        if (cp->held && cp->held(cp->held_ud, cp->entries[i].dev, cp->entries[i].ino,
                                 cp->entries[i].birth)) {
            i++;
            continue;
        }
        followed how = followed_to_its_copy(cp, i);
        if (how == FOLLOW_MOVED) {
            moved++;
            i++;
            continue;
        }
        /* Gone for good. What it held past the position is lost, unless a
         * copy's entry took it. */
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
        free(cp->entries[i].path);
        cp->entries[i] = cp->entries[cp->count - 1];
        cp->count--;
        removed++;
    }
    if (removed || moved) {
        cp->dirty = true;
        log_debug("checkpoint: dropped %u stale entr(ies), followed %u to another name",
                  removed, moved);
    }
}

/* The directory `path` is in: "." for a bare name, "/" for a name directly
 * under the root. */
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

/* Without the directory fsync a rename is not durable: a power cut can bring
 * back the previous positions, a replay worth one fsync per interval. */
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

/* Writes `<path><suffix>`: `magic`, then a line per entry from `line`. Older
 * versions ignore it. A failure is counted, logged with `costs`, and retried
 * at the next flush. */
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

/* The multiline locks, in `<path>.voices`, written on change and before the
 * positions: a lock is restored only if taken before the resume point, so
 * positions ahead of the locks would resume past a lock nothing restores. */
static bool write_voices(checkpoint *cp)
{
    return write_beside(cp, ".voices", CHECKPOINT_VOICES_MAGIC, voice_line,
                        "a restart may group what it reads again differently");
}

static bool end_line(FILE *f, const cp_entry *e)
{
    return !e->end_owed ||
           fprintf(f, "%llu %llu %llu\n", (unsigned long long)e->dev, (unsigned long long)e->ino,
                   (unsigned long long)e->birth) >= 0;
}

/* Files whose end record is due, in `<path>.ends`, written on change and
 * before the positions: a file whose position is its end is not reopened, so
 * without this its end record would never be made. */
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

/* A guard with its file's name, so it is read back onto that entry only. */
static bool guard_line(FILE *f, const cp_entry *e)
{
    return !e->guard_len || !e->path ||
           fprintf(f, "%llu %llu %llu %llu %u %016llx %llu %s\n", (unsigned long long)e->dev,
                   (unsigned long long)e->ino, (unsigned long long)e->birth,
                   (unsigned long long)e->guard_at, (unsigned)e->guard_len,
                   (unsigned long long)e->guard_hash, (unsigned long long)e->guard_by,
                   e->path) >= 0;
}

/* The guard matching the positions on disk: the pre-cut one while the
 * positions after the cut are not written yet. */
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

/* The guards, in `<path>.guards`, written before the positions: a departed
 * entry's guard must leave the disk before a position for the next file with
 * its number arrives. After a cut, the reverse: the old guard goes with the
 * old positions (`on_disk`) and the new one after the new positions, or a
 * restart in between would resume the new content at the old position. If
 * they cannot be written the file is removed (checkpoint_flush). */
static bool write_guards(checkpoint *cp, bool on_disk)
{
    return write_beside(cp, ".guards", CHECKPOINT_GUARDS_MAGIC,
                        on_disk ? guard_line_on_disk : guard_line,
                        "a restart cannot tell a file handed a recorded inode number from the "
                        "one recorded");
}

static bool drop_guards_file(checkpoint *cp);

/* Writes the post-cut guards once their positions are on disk. */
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
    /* Neither: pre-cut guards sit beside post-cut positions. Nothing is
     * prior now, so the next write is of the guards as they stand. */
    cp->guards_dirty = true;
    return false;
}

/* Reads the guards back onto the entries. A missing file or a bad line
 * leaves the entry without a guard. */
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
    /* The file's mtime: the time of a guard whose line has none. */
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
        /* Only the named entry's: a line may be left over for another file. */
        if (!e || !e->path || strcmp(e->path, line + name) != 0)
            continue;
        e->guard_at   = at;
        e->guard_len  = (uint8_t)len;
        e->guard_hash = hash;
        /* This run has seen no cut yet. */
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

/* Reads the multiline locks back onto the entries. A missing file or line
 * gives none; an unreadable file is counted, and locks are found again from
 * where each file resumes. */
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
        unsigned long long dev, ino, birth, at0, at1;
        unsigned           v0, v1;
        if (sscanf(line, "%llu %llu %llu %u %llu %u %llu", &dev, &ino, &birth, &v0, &at0, &v1,
                   &at1) != 7 ||
            v0 > UINT8_MAX || v1 > UINT8_MAX)
            continue;
        cp_entry *e = find(cp, (dev_t)dev, (ino_t)ino, birth);
        if (!e)
            continue;
        e->voice[0]    = (uint8_t)v0;
        e->voice_at[0] = at0;
        e->voice[1]    = (uint8_t)v1;
        e->voice_at[1] = at1;
    }
    if (!ok)
        log_warn("checkpoint: %s is not a voices file; multiline auto decides again where "
                 "files resume",
                 path.p);
    fclose(f);
    buf_free(&path);
}

/* Reads back which entries' end records are due; never a mark's. */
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

/* Removes the guards file when it could not be written: a stale guard could
 * disown the next file given a departed entry's number. False if it remains. */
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
    return cp->dirty || cp->voices_dirty || cp->guards_dirty || cp->ends_dirty;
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
    /* A failed step that is not retried leaves nothing to write, but the
     * write was not complete. */
    if (rc == 0 && !behind)
        metric_inc(cp->m_writes);
    if (!behind) {
        cp->unwritten = false;
    } else if (!cp->unwritten) {
        /* Since this flush began. */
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

/* Writes what has changed: 0 when all of it is on disk. */
static int flush_changes(checkpoint *cp)
{
    /* The load was incomplete, so writing would discard the rest; counted
     * as a failed write. The load logged why. */
    if (cp->load_incomplete) {
        metric_inc(cp->m_write_failures[WRITE_FAILED_UNREAD]);
        return -1;
    }

    /* No positions past a lock not yet on disk (write_voices). */
    if (cp->voices_dirty && write_voices(cp))
        cp->voices_dirty = false;
    else if (cp->voices_dirty)
        return -1; /* counted and logged by write_beside */
    /* Nor at a file's end without its end record (write_ends). */
    if (cp->ends_dirty && write_ends(cp))
        cp->ends_dirty = false;
    else if (cp->ends_dirty)
        return -1;
    if (cp->guards_dirty && write_guards(cp, true))
        cp->guards_dirty = false;
    else if (cp->guards_dirty && !drop_guards_file(cp))
        return -1; /* a guard left on disk must not meet the position after it */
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
    int why = 0; /* the errno of the step that failed */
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

    /* fflush, so the data reaches the kernel before fsync. */
    if (rc == 0 && (fflush(f) != 0 || fsync(fileno(f)) != 0)) {
        why = errno; /* a full disk arrives here, not at fopen */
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
        /* Counted, not only logged: the cost comes at the next restart. */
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
