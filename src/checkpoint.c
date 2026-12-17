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

/* Version 2 carries the file's birth time beside its inode: `dev ino offset
 * birth path`, `skip dev ino birth path` for a mark, and `stop dev ino from
 * until resume birth path` for a stop. Version 1, without it, is still read,
 * with every birth unknown. A position whose file was longer than it at the
 * latest look is followed by `seen dev ino birth size`. */
#define CHECKPOINT_MAGIC_PREFIX "logagent-positions "
#define CHECKPOINT_MAGIC        CHECKPOINT_MAGIC_PREFIX "2"
/* After the number, on its line: what else the file says of itself. A
 * version that does not know a word reads the number and nothing more.
 * "copies": every compressed copy that was read, or that nothing is wanted
 * of, has an entry here -- see checkpoint_records_copies(). */
#define CHECKPOINT_COPIES       "copies"
#define CHECKPOINT_VOICES_MAGIC "logagent-voices 1"
#define CHECKPOINT_ENDS_MAGIC "logagent-ends 1"
#define CHECKPOINT_GUARDS_MAGIC "logagent-guards 3"
/* Lines without the time each guard was taken: read, with the time the
 * file was written for every guard in it. */
#define CHECKPOINT_GUARDS_MAGIC_2 "logagent-guards 2"
/* Lines that do not name their file: what an entry was when they were
 * written says nothing about what it is now, and they are not read. */
#define CHECKPOINT_GUARDS_MAGIC_1 "logagent-guards 1"

/* What stands where an offset would, on the line of a file the rules were
 * discarding everything from. A word rather than a sentinel number: an older
 * agent reading this file counts the line as malformed and says so, where a
 * huge offset would look like a position and be acted on as one. */
#define CHECKPOINT_SKIP     "skip "
static constexpr size_t CHECKPOINT_SKIP_LEN = sizeof(CHECKPOINT_SKIP) - 1;

/* And on the line of a file the rules stopped while it still owed what was
 * read before (checkpoint_owed). Read by an agent that knows no stops, the
 * line is malformed and skipped, and that one file is read from its start:
 * what it owed arrives again with the rest, which is a replay and not a
 * loss. */
#define CHECKPOINT_STOP     "stop "
static constexpr size_t CHECKPOINT_STOP_LEN = sizeof(CHECKPOINT_STOP) - 1;

/* And on a line of its own after a position: how long the file was at the
 * latest look, where that is past the position (checkpoint_seen). A line of
 * its own, and not a number on the position's, because an agent that knows
 * no such line counts it as malformed, says so and reads the position
 * before it as it always did; a number more on that line it would take for
 * the start of the path, and read the file from its first byte. */
#define CHECKPOINT_SEEN     "seen "
static constexpr size_t CHECKPOINT_SEEN_LEN = sizeof(CHECKPOINT_SEEN) - 1;

typedef struct {
    dev_t    dev;
    ino_t    ino;
    uint64_t birth; /* the file's creation time, or 0 for unknown */
    uint64_t offset; /* a position; for a stop, where what it owes begins */
    char    *path;
    bool     skip; /* a mark, not a position: adopt at the end of the file */
    /* A mark that still owes [offset, until) is a stop, which resumes at
     * `resume` once that is delivered, or is a mark from then on when it is
     * 0. See checkpoint_owed. */
    uint64_t until;
    uint64_t resume;
    /* How long the file was at the latest look of a run that read it. Zero,
     * or no more than the position, says nothing was seen past it. */
    uint64_t seen;
    uint8_t  voice[2];    /* the source's ml_auto */
    uint64_t voice_at[2]; /* and its ml_auto_at */
    /* The record of how the file's container instance ended is still to be
     * delivered (source_owes_end). */
    bool     end_owed;
    /* What the file held before guard_at, as read there: guard_len bytes,
     * hashed. Taken from the first look that has read any, and again when
     * what it was taken from is gone: the file cut and read from its start
     * (guard_cuts, the source's count of that when it was taken), or the
     * entry following its number to another name. See checkpoint_disowns(). */
    uint64_t guard_at;
    uint64_t guard_hash;
    uint8_t  guard_len;
    uint32_t guard_cuts;
    /* By when the bytes of the guard had been read, on the wall clock, in
     * nanoseconds: when it was taken, as the guards file says, or when a
     * guards file that does not say was written. 0: not known. A line
     * written after it is not the one the guard was taken from
     * (is_copy_of()). */
    uint64_t guard_by;
    /* The guard taken before the file was cut, while the positions on disk
     * are still the ones it goes with: written in place of the new guard
     * until the next positions are (checkpoint_flush). prior_len 0: there
     * was none. */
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
    /* The file was there and its positions could not be had, or not all of
     * them: see checkpoint_unknown(). */
    bool      unknown;
    bool      gc_held;         /* the last collection was not done, and said so */
    bool      voices_dirty;    /* the voices file is not what the entries hold */
    bool      guards_dirty;    /* nor the guards file */
    bool      ends_dirty;      /* nor the ends file */
    uint64_t  ends_since;      /* checkpoint_ends_since() */
    /* A collection has been done: the first is the one that looks at what
     * the run before left (checkpoint_gc). */
    bool      collected;
    /* By cause: a file_error, and one more for a file that was not read in
     * full at the start and is not written over. */
    metric   *m_write_failures[FILE_ERR_CAUSES + 1];
    /* Flushes that left nothing unwritten, the time every flush took, and
     * what checkpoint_sample_gauges() says: the positions held, and since
     * when a flush has left something unwritten. */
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
    /* The file on disk was written by a version that records a rotated file
     * once it has been drained. Version 1 dropped those, so an entry missing
     * from such a file says nothing about whether the file was read. */
    bool      records_drained;
    /* And by one that keeps an entry on every compressed copy it has read:
     * checkpoint_records_copies(). */
    bool      records_copies;
};

/* The inode number is not an identity across a deletion: the filesystem
 * hands a freed number to the next file it creates, at the same path the
 * next 0.log. The birth time tells the two apart -- where it is known on
 * both sides. */
static bool same_birth(uint64_t a, uint64_t b)
{
    return a == 0 || b == 0 || a == b;
}

/* Nor is the device number an identity across a reboot: a disk can come back
 * under another one, and every position on it would then name no file, and
 * every file be read from its first byte. Where the birth is known on both
 * sides it says the file is the one recorded whatever the device is called
 * now, and the entry learns the number it goes by. */
static bool has_voice(const cp_entry *e)
{
    return e->voice[0] || e->voice[1];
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

/* An entry recorded before births were, met by a file that has one, takes
 * it: from here on the number alone no longer answers for the file. */
static void learn_birth(checkpoint *cp, cp_entry *e, uint64_t birth)
{
    if (e->birth == 0 && birth != 0) {
        e->birth  = birth;
        cp->dirty = true;
    }
}

/* ... and one found on a device under another number, that number. */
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

/* A stop that still owes: a mark with what was read before it unsent. */
static bool owes(const cp_entry *e)
{
    return e->skip && e->until > e->offset;
}

/* What the file held past what was delivered of it, as far as the entry
 * says: what a stop owes, or what a position's file was seen to hold past
 * it. */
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

/* The format a positions file says it is: the digits after the prefix. One
 * with more of them than a number holds is still a later format than this
 * build's, and is told as the largest there is. */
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
            /* There, and not readable: a node that has been collected before,
             * whose positions this start cannot have. Only a file that does
             * not exist says nothing was ever collected here -- read as that,
             * a permission somebody changed or a descriptor table that was
             * full for a moment starts every file at its end and skips what
             * was written while the agent was down, and the first flush then
             * replaces the positions a later start could have read. So the
             * files are read from the start, which is a replay and not a
             * loss, and the file is left as it is. */
            log_error("checkpoint: cannot read %s: %s; its positions are not loaded, every "
                      "file is read from its start, and the file will not be written over",
                      cp->path, strerror(errno));
            cp->existed         = true;
            cp->unknown         = true;
            cp->load_incomplete = true;
            return;
        }
        /* Dirty so that the first flush creates the file even with nothing in
         * it. Its mere existence tells the next start that this node has been
         * collected before, which is what stops a crash from being mistaken
         * for a fresh install. */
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
        /* Written by a version that knows more than this one: a roll back.
         * It cannot be read here and must not be written over -- it is what
         * the newer version finds its files by when it is rolled forward
         * again. Set aside under its own name, and this version starts a
         * file of its own, reading every log from its start: a replay, where
         * taking the node for a new one would skip what was written while
         * no agent ran. Set aside by a second name, so that the file stays
         * where it is until this start's own replaces it: a start that ends
         * before its first flush leaves the next one what it found, not a
         * node that looks as if it was never collected. */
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
            /* Of the position it follows, or of none: a line whose position
             * was not read says nothing. */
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
            /* Out of memory partway through. Every position past this point
             * is lost, and writing what was read back over the file would
             * make that permanent -- each of those files then resumes at
             * byte zero and ships its whole backlog again. */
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

/* Whether `path` is `recorded` with a rotation suffix on it: the same name up
 * to the recorded length, then a dot. "0.log" against "0.log.20260821-120000"
 * says yes; against "0.log2" or "10.log" it says no -- nor against
 * "0.log.20260821-120000.gz": the kubelet renames a log to rotate it, and
 * its compressed copy is a file of its own, never the log under another
 * name. Where births are not known, a copy can have a number the log had. */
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

/* Takes the source's voices onto its entry. */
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

/* And whether it still owes its file's end. A mark's file is not read: it
 * owes none. */
static void take_end(checkpoint *cp, cp_entry *e, const source *src)
{
    bool owed = source_owes_end(src) && !e->skip;
    if (e->end_owed != owed) {
        e->end_owed    = owed;
        cp->dirty      = true;
        cp->ends_dirty = true;
    }
}

/* The entry's guard, where it has none and the source has read something to
 * take one from. An entry is made before its file is read -- at the start's
 * first write, or for a file that waits behind an earlier one of its
 * container -- and a file that has rotated by the next write is updated as
 * a kept one from then on: without this it would never have a guard, and
 * its compressed copy could be told only by its name. */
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

/* The entry's file is at the rotated name `path` now, which the entry takes
 * and owns. The files beside the positions name it by the file it is about,
 * and are written again with the name. Under a rotated name it is not its
 * instance's last file, and owes no record of how that ended. */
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
        /* Shorter than where its guard was read: the file lost its tail, or
         * it is another. Only a birth on both sides says which; without
         * one, a position within the file and short of the guard -- taken
         * while the sinks had not caught up with the reading -- is not
         * believed. One past the file's end is the start's to settle
         * (initial_offset in watcher.c). */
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

/* The entry is the file at `path` from here on. Its guard was taken at the
 * other name: from another file handed the number, or from this one before
 * it was renamed -- and the next read takes one again (checkpoint_update),
 * where kept it could disown the file the entry names now. A failed copy
 * leaves the old name, and the entry as it was. */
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
        /* The inode is now reachable at a different name. checkpoint_gc()
         * identifies a stale entry by stat()ing its path, so an entry left
         * pointing at the old name is either collected while still live or
         * kept forever, depending on what took that name over. */
        if (src->path)
            point_at(cp, e, src->path);
    }
    if (!e) {
        e = insert(cp, src->dev, src->ino, src->birth_ns, src->safe_offset, src->path, false);
        if (!e)
            return;
        cp->dirty = true;
    }
    /* The bytes before any offset of a file that is only ever appended to
     * are what they were when they were read, and any one guard says what
     * the file is -- until it is cut and written again, when they are not
     * there any more. */
    if (e->guard_len && e->guard_cuts != src->cuts) {
        /* The positions on disk are still the old content's, and the guard
         * that tells it from the new is kept with them until the positions
         * that follow the cut are written; the cut is written soon. */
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
        /* Being read again is the end of the mark's usefulness: it has already
         * put this adoption at the file's end, and what it holds now is an
         * ordinary position like any other. */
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
    /* Written only where it is past the position, and so a change only
     * where that is: a file read and delivered to its end, which is most
     * files at most looks, moves nothing here. */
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

    /* The name is part of what a mark is checked against, so it has to be the
     * one the file was last seen at. A failed copy leaves the old name in
     * place, and a mark that does not match is simply not honoured -- the file
     * is read from the start instead, which is the safe half of the trade. */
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
        /* The lift: a decision as much as the mark was, and one a restart
         * that still found the mark would undo -- reading the file from
         * wherever it ends then, past everything written in between. */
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
        /* Owing nothing, it is what it comes to. */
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
    /* Where what it owes ends and where it goes on are the decision; where
     * the acknowledgements have got to is a position like any other. */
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

/* Whether the file at `candidate` is the entry's: its number, and its
 * birth -- on a device that now goes by another number the birth alone says
 * it, known on both sides. `dev` and `birth` are what it goes by. */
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

/* Where an entry's inode went when its path stopped pointing at it: the same
 * directory, under the recorded name with a rotation suffix. The kubelet
 * renames a log rather than copying it, so the inode is the same and the name
 * is the old one with a timestamp on the end -- and the compressed copy it
 * makes later is a file of its own, never where the log went. And the other way: a rotated
 * name's entry, met at the name before the rotation -- written down after
 * the rename, which a power cut then took back on a filesystem that put the
 * positions on disk first. Returns the new path, or nullptr when no sibling
 * carries the inode -- the file is gone, or was replaced by a copy, which is
 * not this file. `unknown` is set when that could not be found out: the
 * directory is there and could not be read. `dev` and `birth` are what the
 * file found goes by. */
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

/* Whether the tree can be seen and has anything in it. A node always has at
 * least the agent's own pod there, so an empty tree is one that is not the
 * tree. */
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

/* Whether an entry was owed when its file went: a position, or a stop that
 * owes. A mark owed nothing. */
static bool was_owed(const cp_entry *e)
{
    return !e->skip || owes(e);
}

/* Reading a candidate copy: the bytes before the guard's end, and whether
 * there is anything past the position; and the first bytes of the line the
 * guard ends in, where a CRI line has the time it was written. */
typedef struct {
    const cp_entry *e;
    uint64_t        at;
    uint64_t        need; /* how far it is decoded */
    unsigned char   guard[256];
    unsigned char   head[40];
    uint8_t         head_len;
    bool            head_full; /* the line goes on past `head` */
} copy_look;

/* The first bytes of each line before the guard's end, kept for the last
 * one: the line its last byte is in. A newline that is that byte ends the
 * line, and starts none. */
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

/* How much later than the guard's time, or earlier than the file's birth, a
 * line may say it was written and still be one of the file the guard was
 * taken from: the runtime stamps a line before it writes it, into the file
 * it has open then, and the kernel times files on a coarser clock. */
static constexpr uint64_t GUARD_BY_SLACK_NS = 1000000000ull;

/* Whether the line the guard ends in, as the candidate holds it, was
 * written when no line of the file the guard was taken from can have
 * been: after the guard was taken -- a later rotation -- or before the
 * file was made -- an earlier one. A CRI line's time, where it has one. */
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

/* How much the gzip file open at `fd` decodes to, from its trailer: the
 * length of its last member, which for the kubelet's one member is all of
 * it. */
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

/* What the gzip file at `path` is to the file `e` was about: not its copy,
 * its copy with something in it that `e` owes -- past a position, or up to
 * where the rules stopped the reading -- or its copy read to its end, with
 * nothing owed. */
typedef enum { COPY_NOT, COPY_MORE, COPY_READ } copy_is;

/* Its copy holds at the guard the bytes the guard was taken from -- or,
 * with no guard, is `exact`, the copy of the rotated name `e` was at -- and
 * is no shorter than the position. How long it is comes from its trailer,
 * which for the kubelet's one member is the whole file's length: a copy too
 * short is told from it without decoding a byte, and a guard is checked by
 * decoding as far as the guard and no further.
 *
 * Thirty-two bytes can be the same in two files at one offset: a container
 * that writes lines of one length ending alike. So a copy that is not
 * `exact` is not the file either where the line the guard ends in was
 * written after the guard was taken -- a later rotation of the container,
 * the case being one whose file and copy were deleted while the agent was
 * down, and whose position would otherwise have the later copy read from
 * there on, and nothing of it before -- or before the file was made: an
 * earlier rotation, which the directory may list first, and which would
 * be read again from the position while the file's own copy was read
 * whole. */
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

/* What became of an entry whose file is gone: nothing, for want of a copy;
 * it is the copy's entry now; or the copy had a mark, which has taken what
 * the entry said, and the entry is the caller's to drop. */
typedef enum { FOLLOW_NOT, FOLLOW_MOVED, FOLLOW_GIVEN } followed;

static followed follow(checkpoint *cp, cp_entry *e, const char *found, const struct stat *st,
                       bool read);

/* Whether an entry other than `e` is at the plain name the copy `copy` was
 * made from: the copy is that file's, by its name, whatever bytes it shares
 * with `e`'s, and that entry follows it there in its turn. */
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

/* The kubelet's compressed copy of the file an entry was about, where there
 * is one beside it: its path, what it is, and whether the entry has read
 * all of it (`read`). */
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
    /* At a rotated name, its own copy is "<that name>.gz", and decides: the
     * stamp in the name is the file's alone. */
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
    /* A mark at the log's own name goes with its file. Most have nothing a
     * copy could be told by; one with a guard, from a reading before the
     * rules turned the file away, leaves the copy to the start that finds
     * it, and to what its rules want of what was written since. */
    if (mark)
        return false;
    /* It rotated as well as went: whichever copy holds what its guard was
     * taken from. One that ends where the position is, before one that goes
     * on past it: the first is as long as the file was read, to the byte,
     * and the second only begins as it did. */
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

/* An entry whose file is gone, made the entry of the kubelet's compressed
 * copy of it when there is one beside it: see checkpoint_gc(). */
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

/* What a mark says, and nothing a position said. */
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

/* The entry made the copy's: with what it still owes of the file when
 * there is more in the copy, and as a mark when the file was `read` to its
 * end, or was one nothing is wanted of -- what says of the copy, for as
 * long as it is on the node, that no start has anything to read in it. */
static followed follow(checkpoint *cp, cp_entry *e, const char *found, const struct stat *st,
                       bool read)
{
    uint64_t  birth = path_birth_ns(found);
    cp_entry *there = find(cp, st->st_dev, st->st_ino, birth);
    if (there && there != e) {
        /* A copy another entry is on already. That one is its entry --
         * unless it is a mark and this one owes: a mark says only that
         * nothing was wanted of the copy when it was made, and what a
         * position still owes of the file is in there. The mark takes what
         * the position says, where it is; the position's own entry is the
         * caller's to drop. */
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
    /* The files beside the positions name it by the file it is about. A
     * copy is no instance's last file: it owes no end. */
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

/* Whether the file the copy at `path` was made from is still there: the
 * kubelet names the copy before it removes the file, and while the file is
 * there, what was read of it is its own entry's to say -- or, with none,
 * the file is read as a rotation no entry names. */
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

/* The copies in the directory of `path`, a copy that still owes, that its
 * container wrote after it -- later in the same instance, which the stamps
 * in the names order, or in any later instance -- and no entry names, of
 * files that are gone. */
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
    /* What is entered here owes from its first byte, and is later than the
     * copy that entered it: it adds no copy to look after. */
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
    /* Gone, and its entry still at its name: the start's collection found
     * the file, and the kubelet compressed it before this first look. The
     * entry follows it into the copy here, as that collection would have
     * had the kubelet been a moment sooner. */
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

    /* Only the first collection looks at what the run before left: a file
     * that goes while this run has it is counted by the reading that saw it
     * go (watcher.c), with what it held then. */
    bool     first   = !cp->collected;
    cp->collected    = true;
    uint32_t removed = 0, moved = 0;
    for (uint32_t i = 0; i < cp->count;) {
        struct stat st;
        bool        renumbered = false;
        int         found      = stat(cp->entries[i].path, &st);
        if (found != 0 && errno != ENOENT && errno != ENOTDIR) {
            /* Not gone: not to be seen, for a reason that says nothing
             * about the file -- a permission, a descriptor table that is
             * full. The position waits for a look that can tell. */
            i++;
            continue;
        }
        if (found == 0 && st.st_ino == cp->entries[i].ino) {
            /* The same number at the same name -- and the same file, unless
             * the number was freed and handed to a new one here in between,
             * which its birth says. On a device that now goes by another
             * number only a birth known on both sides can say it. */
            uint64_t birth = path_birth_ns(cp->entries[i].path);
            bool     same  = st.st_dev == cp->entries[i].dev
                                 ? same_birth(cp->entries[i].birth, birth)
                                 : cp->entries[i].birth != 0 && cp->entries[i].birth == birth;
            if (same) {
                /* Kept, as what it was recorded as. Without a birth on
                 * record the file here is the one recorded or a later one
                 * handed the number, which nothing seen here can tell, and
                 * the birth it has would vouch for whichever it is
                 * (checkpoint_birth_confirmed). The watcher records it once
                 * it has decided what the file is. */
                if (cp->entries[i].birth != 0)
                    learn_identity(cp, &cp->entries[i], st.st_dev, birth);
                i++;
                continue;
            }
            /* The number at the name, on a device under another number, and
             * no birth on both sides to say whether it is the file: read
             * from its first byte as another, and not known to be gone. */
            renumbered = st.st_dev != cp->entries[i].dev &&
                         (cp->entries[i].birth == 0 || birth == 0);
        }
        /* The path points somewhere else now. An entry whose inode lives on
         * under a rotated name follows it there, position and mark alike. A
         * position is a file the agent had not finished with when it rotated,
         * and what a restart drains it from. A mark is a file nothing was
         * wanted from, and has to stay on the record for as long as the file
         * does: a rotated file with no entry at all reads as one nobody ever
         * saw, and is owed from its first byte. The name it left behind
         * belongs to a new file with a number of its own, which this entry
         * does not answer for. */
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
        /* Gone by every name, and the watcher's still: what is read through
         * a descriptor is not gone, nor are the lines of a closed file that
         * a sink has not confirmed, and its reading has the entry. The file
         * born when this one was, that is: a number is freed with its file
         * and handed to the next one made, which at a log rotated every few
         * seconds is the next file read, and the reading of that one holds
         * nothing of the one before. */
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
        /* The inode is gone: this position can never be useful again. What
         * the file held past it went with the file -- or is the copy's
         * entry's to say, when that took it. */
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

/* fsync of the directory an entry was created or renamed in. Without it the
 * rename below is not durable: the file's own contents are on the disk, but the
 * directory entry pointing at them need not be, so a power cut can leave the
 * previous positions in place. The failure mode is replay rather than loss --
 * duplicate records after an unclean shutdown -- which is the one worth paying
 * one fsync per interval to avoid. */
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

/* A file beside the positions, `<path><suffix>`: `magic`, then a line for
 * each entry `line` writes one for. A version that does not know the file
 * reads the positions as it always did, and a roll back loses nothing but
 * what the file held. A failed write is counted, said with what it costs,
 * and tried again at the next flush. */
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

/* The voices, in `<path>.voices`. Written only when they changed, which is
 * about once in a file's life, and before the positions: a lock is restored
 * only where it was taken before the resume point, so a voices file ahead of
 * the positions says what the replay finds again, while positions ahead of
 * the voices would resume past a lock nothing restores. */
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

/* The files that still owe the record of how their container's instance
 * ended, in `<path>.ends`. Written when one starts or stops owing it, which
 * is twice in a file's life, and before the positions: a file is not opened
 * again once its position is its end, so a position there with no word of
 * what the file owes would be a record never made, while the word ahead of
 * the position has a restart make it again, as it reads again what was not
 * acknowledged. */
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

/* A guard and the name of the file it was taken from: read back, it is that
 * file's entry's, and no other's. */
static bool guard_line(FILE *f, const cp_entry *e)
{
    return !e->guard_len || !e->path ||
           fprintf(f, "%llu %llu %llu %llu %u %016llx %llu %s\n", (unsigned long long)e->dev,
                   (unsigned long long)e->ino, (unsigned long long)e->birth,
                   (unsigned long long)e->guard_at, (unsigned)e->guard_len,
                   (unsigned long long)e->guard_hash, (unsigned long long)e->guard_by,
                   e->path) >= 0;
}

/* The guard that goes with the positions on disk: the one taken before a cut
 * while the positions that follow the cut are not written yet. */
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

/* The guards, in `<path>.guards`: taken about once in a file's life, and
 * written then, and when an entry that had one goes -- before the positions,
 * so a guard that answered for a file the positions no longer name is gone
 * from disk before a position for the next file handed its number is on it.
 * A guard taken after a cut is the other way round: the positions on disk
 * are the old content's until the next are written, and the guard before
 * them is the one taken from the old content (`on_disk`); the new one goes
 * after them. Written first, a restart between the two found the new
 * content's guard beside the old content's position, which it vouched for,
 * and resumed the new content there. When they cannot be written the file
 * is removed instead (checkpoint_flush). */
static bool write_guards(checkpoint *cp, bool on_disk)
{
    return write_beside(cp, ".guards", CHECKPOINT_GUARDS_MAGIC,
                        on_disk ? guard_line_on_disk : guard_line,
                        "a restart cannot tell a file handed a recorded inode number from the "
                        "one recorded");
}

static bool drop_guards_file(checkpoint *cp);

/* The guards taken after a cut, once positions that go with them are on
 * disk. */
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
    /* Neither: the guards on disk are the ones from before the cut, beside
     * positions from after it. Nothing is marked prior any more, so the
     * write that is owed is of the guards as they stand, and it is. */
    cp->guards_dirty = true;
    return false;
}

/* Reads the guards back onto the entries the positions file gave. A file
 * that is not there, a line that names no entry or one that is not a guard,
 * says nothing: the entry resumes as one without a guard. */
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
    /* Every guard in it was taken before it was written: the time of a
     * guard whose line does not say its own. */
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
        /* The entry's own, or nobody's: a version that forgot its entries
         * and made them again left this line behind for another file. */
        if (!e || !e->path || strcmp(e->path, line + name) != 0)
            continue;
        e->guard_at   = at;
        e->guard_len  = (uint8_t)len;
        e->guard_hash = hash;
        /* Of the file as this run finds it, which has not been seen cut. */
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

/* Reads the voices back onto the entries the positions file gave. A file
 * that is not there, or a line that names no entry, says nothing; one that
 * cannot be read is counted, and the lock is then taken again from the line a
 * file resumes on, as for a file never seen. */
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

/* Reads back which entries owe their file's end. A file that is not there,
 * or a line that names no entry, says nothing; nor does a mark's. */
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

/* The guards file taken away, when it could not be written: one that says
 * what an entry that went said would disown the next file handed its number
 * at the next start, where without it every entry resumes as one without a
 * guard. False only when it is there still. */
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
    /* A write that failed in a step it does not take again has left nothing
     * to write, and was not one in which everything was. */
    if (rc == 0 && !behind)
        metric_inc(cp->m_writes);
    if (!behind) {
        cp->unwritten = false;
    } else if (!cp->unwritten) {
        /* From when this one began: what it should have written was owed
         * the disk by then. */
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
    /* What was loaded is not what the file holds, so writing it out would
     * discard the difference -- and the positions taken since are not kept,
     * which is a write that failed. The load said why, once. */
    if (cp->load_incomplete) {
        metric_inc(cp->m_write_failures[WRITE_FAILED_UNREAD]);
        return -1;
    }

    /* No positions past a lock the voices file does not hold (write_voices):
     * they wait for it, and a restart meanwhile reads again from where they
     * were -- what it reads is grouped as the first run grouped it. */
    if (cp->voices_dirty && write_voices(cp))
        cp->voices_dirty = false;
    else if (cp->voices_dirty)
        return -1; /* counted and said by write_beside */
    /* Nor a position at a file's end without the word that it owes its end
     * (write_ends). */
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

    /* fflush before fsync: the data has to reach the kernel before it can
     * reach the disk. */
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
        /* Counted, because the log line is all there otherwise is, and what
         * a positions file that cannot be written costs is paid at the next
         * restart, by whoever is not reading this log. */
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
