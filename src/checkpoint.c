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
#include "source.h"
#include "util.h"

/* Line formats in version 2:
 *   - a position: `dev ino offset birth path`;
 *   - a skip mark: `skip dev ino birth path`;
 *   - a stop: `stop dev ino from until resume birth path`.
 * If the file was longer than the position when last checked, the position
 * line is followed by `seen dev ino birth size`. Version 1 lines have no
 * birth time. The agent still reads them and treats every birth time as
 * unknown. */
#define CHECKPOINT_MAGIC_PREFIX "logagent-positions "
#define CHECKPOINT_MAGIC        CHECKPOINT_MAGIC_PREFIX "2"
/* Optional words after the version number on the first line. A version that
 * does not know a word ignores it. For "copies", see
 * checkpoint_records_copies(). */
#define CHECKPOINT_COPIES       "copies"
#define CHECKPOINT_VOICES_MAGIC "logagent-voices 1"
#define CHECKPOINT_ENDS_MAGIC "logagent-ends 1"
#define CHECKPOINT_GUARDS_MAGIC "logagent-guards 3"
/* This version has no time per guard. Each guard gets the file's mtime. */
#define CHECKPOINT_GUARDS_MAGIC_2 "logagent-guards 2"
/* Lines in this version do not name their file, so a line may now belong to
 * another entry. The agent does not read them. */
#define CHECKPOINT_GUARDS_MAGIC_1 "logagent-guards 1"

/* Starts the line of a skip mark, in place of an offset. It is a word, not a
 * special number, so that an older agent skips the line as malformed. */
#define CHECKPOINT_SKIP     "skip "
static constexpr size_t CHECKPOINT_SKIP_LEN = sizeof(CHECKPOINT_SKIP) - 1;

/* Starts the line of a stop (see checkpoint_owed). An older agent that does
 * not know stops skips the line as malformed and reads the file from its
 * start. That repeats lines but loses none. */
#define CHECKPOINT_STOP     "stop "
static constexpr size_t CHECKPOINT_STOP_LEN = sizeof(CHECKPOINT_STOP) - 1;

/* Starts the line that follows a position if the file was longer than the
 * position when last checked. The line holds that size (see checkpoint_seen).
 * It is a separate line so that an older agent skips it and keeps the
 * position. An extra number on the position line would be read as part of
 * the path. */
#define CHECKPOINT_SEEN     "seen "
static constexpr size_t CHECKPOINT_SEEN_LEN = sizeof(CHECKPOINT_SEEN) - 1;

typedef struct {
    dev_t    dev;
    ino_t    ino;
    uint64_t birth; /* the file's creation time, or 0 if unknown */
    uint64_t offset; /* the position, or a stop's first byte to deliver */
    char    *path;
    /* A skip mark, not a position. A restart starts the file at its end. */
    bool     skip;
    /* A skip mark with the bytes [offset, until) still to deliver is a stop.
     * After those bytes, reading resumes at `resume`, or the entry stays a
     * mark if `resume` is 0. See checkpoint_owed. */
    uint64_t until;
    uint64_t resume;
    /* The file's size when last checked. If it is not past the position, no
     * unread bytes are known. */
    uint64_t seen;
    uint8_t  voice[2];    /* the source's ml_auto */
    uint64_t voice_at[2]; /* the source's ml_auto_at */
    /* The end record is not yet delivered (see source_owes_end). */
    bool     end_owed;
    /* Hash of the guard_len bytes before offset guard_at. The entry takes a
     * guard once anything is read. It takes a new one after the guard is
     * dropped, which happens when the file was cut or the entry moved to
     * another name. guard_cuts is the source's cut count when the guard was
     * taken. See checkpoint_disowns(). */
    uint64_t guard_at;
    uint64_t guard_hash;
    uint8_t  guard_len;
    uint32_t guard_cuts;
    /* Wall-clock time in ns by which the guard bytes had been read. It is the
     * guards file's mtime if that file has no times, and 0 if unknown. A line
     * written later than this cannot be the guarded line (see is_copy_of()). */
    uint64_t guard_by;
    /* The guard from before a cut. checkpoint_flush writes it instead of the
     * new guard until the positions after the cut are on disk. */
    bool     prior;
    uint64_t prior_at;
    uint64_t prior_hash;
    uint64_t prior_by;
    uint8_t  prior_len;
} cp_entry;

/* The extra cause after the FILE_ERR_CAUSES causes of file_error. See
 * m_write_failures. */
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
    bool      gc_held;         /* the last collection was skipped and logged */
    bool      voices_dirty;    /* the voices file differs from the entries */
    bool      guards_dirty;    /* the guards file differs from the entries */
    bool      ends_dirty;      /* the ends file differs from the entries */
    uint64_t  ends_since;      /* checkpoint_ends_since() */
    /* A collection has run. Only the first collection checks the entries the
     * previous run left (see checkpoint_gc). */
    bool      collected;
    /* Write failures by file_error, plus one series for a file that was not
     * fully read at start and so is never overwritten. */
    metric   *m_write_failures[FILE_ERR_CAUSES + 1];
    /* Complete flushes, flush time, and the gauges that
     * checkpoint_sample_gauges() sets. */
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

/* The kernel gives a freed inode number to the next new file, often at the
 * same path (the next 0.log). The birth time tells the two files apart when
 * both birth times are known. A birth time of 0 (unknown) matches any. */
static bool same_birth(uint64_t a, uint64_t b)
{
    return a == 0 || b == 0 || a == b;
}

static bool has_voice(const cp_entry *e)
{
    return e->voice[0] || e->voice[1];
}

/* Returns the entry with this device, inode and birth time. If there is none
 * and the birth time is known, returns the entry with this inode and birth
 * time on any device, because a disk can get another device number after a
 * reboot. learn_identity() then stores the new device number. Returns
 * nullptr if no entry matches. */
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

/* Gives an entry without a birth time the file's birth time, so that the
 * inode number alone no longer matches it. */
static void learn_birth(checkpoint *cp, cp_entry *e, uint64_t birth)
{
    if (e->birth == 0 && birth != 0) {
        e->birth  = birth;
        cp->dirty = true;
    }
}

/* Like learn_birth(), and also stores the device number if it changed. */
static void learn_identity(checkpoint *cp, cp_entry *e, dev_t dev, uint64_t birth)
{
    bool learnt = (e->birth == 0 && birth != 0) || e->dev != dev;
    learn_birth(cp, e, birth);
    if (e->dev != dev) {
        e->dev    = dev;
        cp->dirty = true;
    }
    /* The voices, guards and ends files identify the entry by the same
     * fields, so they must be written again too. */
    cp->voices_dirty |= learnt && has_voice(e);
    cp->guards_dirty |= learnt && e->guard_len != 0;
    cp->ends_dirty |= learnt && e->end_owed;
}

/* Returns the FNV-1a hash of the bytes. A guard is stored as this hash. */
static uint64_t guard_hash(const uint8_t *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 0x100000001b3ull;
    return h;
}

/* Whether the entry is a stop with bytes left to deliver. */
static bool owes(const cp_entry *e)
{
    return e->skip && e->until > e->offset;
}

/* Returns the number of bytes known to be undelivered. For a stop, these are
 * the bytes it has left to deliver. For a position, these are the bytes the
 * file held past the position when last checked. */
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

/* Returns the format number that follows the prefix. A number too large for
 * an int returns INT_MAX, which still counts as newer than this build. */
static int format_named(const char *digits)
{
    int format = 0;
    for (; *digits >= '0' && *digits <= '9'; digits++)
        format = format > (INT_MAX - 9) / 10 ? INT_MAX : format * 10 + (*digits - '0');
    return format;
}

/* Whether `word` is one of the words after the format number on the first
 * line. */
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
            /* The file exists but cannot be read, so the agent ran on this
             * node before. If the agent treated the node as new, every file
             * would start at its end and skip the lines written while the
             * agent was down, and the first flush would replace the
             * positions. So read every file from its start, which repeats
             * lines but loses none, and never write over the file. */
            log_error("checkpoint: cannot read %s: %s; its positions are not loaded, every "
                      "file is read from its start, and the file will not be written over",
                      cp->path, strerror(errno));
            cp->existed         = true;
            cp->unknown         = true;
            cp->load_incomplete = true;
            return;
        }
        /* Mark the table dirty so that the first flush creates the file, even
         * if it is empty. Then a crash later does not look like a fresh
         * install. */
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
        /* A newer version wrote the file, so this is a rollback. This version
         * cannot read the file, but the newer version needs it when it is
         * rolled out again. Hard-link the file to <path>.v<N>, and start a
         * new file that reads every log from its start. That repeats lines
         * but skips none. The file is linked, not renamed, so the original
         * stays in place until the first flush replaces it. */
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
            /* The size belongs to the position line before it, if that line
             * was loaded. */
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
            /* Out of memory partway through. Writing back only the entries
             * read so far would lose the rest for good, and those files
             * would be sent again from their start. */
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

/* Defines a metric family with no labels and returns its only series. */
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
    load_guards(cp);
    load_ends(cp);
    return cp;
}

/* Counts a write that failed with `err`, an errno value, or 0 if memory ran
 * out. */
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

static bool is_copy_name(const char *name)
{
    size_t n = strlen(name);
    return n > 3 && strcmp(name + n - 3, ".gz") == 0;
}

/* Whether `path` is `recorded` plus a rotation suffix. "0.log" matches
 * "0.log.20260821-120000", but not "0.log2", "10.log" or a ".gz" copy. A
 * compressed copy is a separate file. Without birth times, a copy can have an
 * inode number that the log once had. */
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

/* Copies onto the entry whether the source's end record is still to be
 * delivered. Never for a mark, because a mark's file is not read. */
static void take_end(checkpoint *cp, cp_entry *e, const source *src)
{
    bool owed = source_owes_end(src) && !e->skip;
    if (e->end_owed != owed) {
        e->end_owed    = owed;
        cp->dirty      = true;
        cp->ends_dirty = true;
    }
}

/* Gives the entry the source's guard if the entry has none. An entry can
 * exist before its file is read. If the file rotates before that, the entry
 * is updated by checkpoint_update_kept(), not checkpoint_update(). Without
 * this function, such an entry would never get a guard, and its compressed
 * copy could be identified only by name. */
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

/* Records that the entry's file is now at the rotated name `path`, and takes
 * ownership of `path`. The voices, guards and ends files identify entries by
 * path, so they are written again. A rotated file is not the last file of its
 * container instance, so it gets no end record. */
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
        /* The file is shorter than the guard. Either it lost its tail or it
         * is another file, and only the birth times can tell which. Without
         * them, a position inside the file is not trusted. A position past
         * the end is left to initial_offset in watcher.c. */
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

/* Drops the entry's guard. The next write removes it from disk too. */
static void drop_guard(checkpoint *cp, cp_entry *e)
{
    if (!e->guard_len)
        return;
    e->guard_len     = 0;
    cp->guards_dirty = true;
}

/* Points the entry at the file at `path`. The entry's guard came from the old
 * name and could wrongly disown this file, so it is dropped. The next read
 * takes a new guard (see checkpoint_update). If copying `path` fails, the
 * entry stays as it was. */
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
        /* Store the file's current name. checkpoint_gc() checks the path
         * with stat, so an old name could get a live entry dropped, or a
         * dead one kept forever. */
        if (src->path)
            point_at(cp, e, src->path);
    }
    if (!e) {
        e = insert(cp, src->dev, src->ino, src->birth_ns, src->safe_offset, src->path, false);
        if (!e)
            return;
        cp->dirty = true;
    }
    /* Appends never change the bytes already in a file, so any guard
     * identifies the file until the file is cut and written again. */
    if (e->guard_len && e->guard_cuts != src->cuts) {
        /* The positions on disk still belong to the old content. Keep the
         * old guard with them until the positions after the cut are written.
         * That happens soon, because the table is marked urgent. */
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
        /* The file is read again, so the mark is no longer needed. The
         * entry becomes a position. */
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
    /* Mark the table dirty only if the undelivered amount changed. Then a
     * file delivered to its end, the usual case, causes no write. */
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

/* Returns the entry for this file. If there is none, adds one at `offset`
 * (a skip mark if `skip`), marks the table urgent so that it is written soon,
 * and sets *made.
 * Returns nullptr if `path` is null, or if there is no entry and none can
 * be added. */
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
        return; /* already a mark at this name, so nothing changes */

    /* A lookup matches a mark by its name too, so the mark takes the current
     * name. If copying the name fails, the mark does not match, and the file
     * is read from its start. That is the safe outcome. */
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
    e->offset  = offset;
    e->seen    = 0; /* the size from before the file was found shorter */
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
    /* A lookup matches the position by its name, as for a mark, so store the
     * current name. */
    point_at(cp, e, path);
    if (e->skip) {
        /* Removing the mark is urgent too. A restart that finds the mark
         * would start at the file's end and skip everything written since. */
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
        /* Nothing to deliver. Store what the stop would become afterwards: a
         * position at `resume` if set, else a skip mark. */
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
    /* A new `until` or `resume` changes what happens to the file, so it is
     * urgent. A new `from` is an ordinary position update. */
    if (!owes(e) || e->until != owed->until || e->resume != owed->resume)
        cp->urgent = true;
    else if (e->offset == owed->from && strcmp(e->path, path) == 0)
        return;
    /* A lookup matches the stop by its name, as for a mark, so store the
     * current name. */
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

/* Whether the file at `candidate` is the entry's file. It must have the same
 * inode and birth time. If the device number differs, both birth times must
 * be known and equal. On a match, sets *dev and *birth to the file's
 * values. */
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

/* Finds the entry's inode after the entry's path no longer points at it.
 * Looks in the same directory for the recorded name plus a rotation suffix,
 * but never at a compressed copy, which is a separate file. Also checks the
 * reverse case: an entry at a rotated name whose file is back at the old
 * name, because a power cut undid the rename but not the positions. Returns
 * the new path, or nullptr if no file there has the inode. Sets *unknown if
 * the directory exists but could not be read. Sets *dev and *birth to the
 * found file's values. */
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
    /* The read stopped partway, so the file may be in the unread part. */
    if (!found && d.error && d.error != ENOENT)
        *unknown = true;
    dirread_close(&d);

    /* The reverse case: "0.log.20261212-000000" back at "0.log". Never for a
     * compressed copy. */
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

/* Whether the tree can be read and is not empty. The real pod log tree is
 * never empty, because it always holds the agent's own pod. */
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

/* Whether the entry had something to deliver. True for a position and for a
 * stop with bytes left, false for a mark. */
static bool was_owed(const cp_entry *e)
{
    return !e->skip || owes(e);
}

/* State for decoding a candidate copy. It collects the guard bytes, which end
 * at guard_at, and the start of the line the guard ends in. That is where a
 * CRI line has its timestamp. */
typedef struct {
    const cp_entry *e;
    uint64_t        at;
    uint64_t        need; /* decode up to this offset */
    unsigned char   guard[256];
    unsigned char   head[40];
    uint8_t         head_len;
    bool            head_full; /* the line continues past `head` */
} copy_look;

/* Keeps the start of the line that holds the guard's last byte. If that byte
 * is a newline, it ends that line and starts no new one. */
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

/* How far a line's timestamp may be after the guard's time, or before the
 * file's birth time, and still belong to the file. The slack is needed
 * because runtimes stamp a line before they write it, and file times use a
 * coarser clock. */
static constexpr uint64_t GUARD_BY_SLACK_NS = 1000000000ull;

/* Whether the candidate's line at the guard has a timestamp after the guard
 * was taken, which means a later rotation, or before the file was created,
 * which means an earlier one. */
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

/* Reads the decoded length of the gzip file at `fd` from its trailer, and
 * fills *st. The trailer is the last member's, and the kubelet writes only
 * one member. Returns false if fstat or the read fails, or if the file is not
 * a regular file of at least 18 bytes. */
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

/* Result of is_copy_of(): the gzip file is not the entry's copy, it is the
 * copy and has something left to deliver, or it is the copy and was read to
 * its end. */
typedef enum { COPY_NOT, COPY_MORE, COPY_READ } copy_is;

/* Checks whether the gzip file at `path` is the copy of `e`'s file. It is if
 * it holds the guard's bytes and is no shorter than the position. If the
 * entry has no guard, it is only if `exact` is set, which means `path` is the
 * copy of `e`'s rotated name. The gzip trailer gives the length, so only a
 * copy that is long enough is decoded, and only up to the guard.
 *
 * Two files can share 32 bytes at the same offset. So a copy that is not
 * `exact` is also rejected if the guard's line was written after the guard
 * was taken, or before the file was created. Taking a later rotation would
 * skip its start. Taking an earlier one would read it again from the
 * position. */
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

/* Result of follow() for an entry whose file is gone: no copy was used, the
 * entry moved to the copy, or the copy's mark took over the entry's state and
 * the caller drops the entry. */
typedef enum { FOLLOW_NOT, FOLLOW_MOVED, FOLLOW_GIVEN } followed;

static followed follow(checkpoint *cp, cp_entry *e, const char *found, const struct stat *st,
                       bool read);

/* Whether another entry has the plain name of `copy`, which is `copy`
 * without ".gz". The copy then belongs to that entry, even if it shares
 * bytes with `e`'s file. */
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

/* The compressed copy of an entry's file: its path, its stat, and whether the
 * entry read all of it. */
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
    /* A mark needs nothing from its file, so it needs nothing from the copy
     * either. */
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
    /* For an entry at a rotated name, only "<that name>.gz" is checked,
     * because the time stamp in the name is unique. */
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
    /* A mark at the log's own name is dropped with its file. Its copy is
     * left to the next start that finds it, which applies the rules active
     * then. */
    if (mark)
        return false;
    /* The file rotated and was then removed. Take the copy that holds its
     * guard bytes. Prefer a copy that ends exactly at the position over a
     * longer one. */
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

/* Moves the entry of a removed file to its compressed copy. See
 * checkpoint_gc(). */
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

/* Turns the entry into a plain skip mark. */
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

/* Moves the entry to the copy at `found`. The entry stays as it is if the
 * copy holds more to deliver. If `read` is set, because the file was read to
 * its end or was not wanted, the entry becomes a mark, so that no later start
 * reads the copy. */
static followed follow(checkpoint *cp, cp_entry *e, const char *found, const struct stat *st,
                       bool read)
{
    uint64_t  birth = path_birth_ns(found);
    cp_entry *there = find(cp, st->st_dev, st->st_ino, birth);
    if (there && there != e) {
        /* Another entry already has the copy and keeps it. The exception is
         * a mark on the copy while this entry has something to deliver,
         * which is in the copy. Then the mark takes this entry's state, and
         * the caller drops this entry. */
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
    /* Write the voices, guards and ends files again. A copy gets no end
     * record. */
    cp->voices_dirty |= has_voice(e);
    cp->guards_dirty |= e->guard_len != 0;
    cp->ends_dirty |= e->end_owed;
    e->end_owed = false;
    if (read)
        made_a_mark(cp, e);
    return FOLLOW_MOVED;
}

/* Reads the restart count at the start of a kubelet log name into *instance.
 * The name must be "<N>.log", "<N>.log.<stamp>" or "<N>.log.<stamp>.gz".
 * Returns false for any other name. */
static bool instance_of(const char *name, uint64_t *instance)
{
    const char *rest = source_log_instance(name, instance);
    return rest && (*rest == '\0' || *rest == '.');
}

/* Whether the plain file of the copy at `path`, which is the name without
 * ".gz", still exists. The kubelet writes the copy before it removes the
 * file. Until then, the file's own entry covers the copy. If the file has no
 * entry, the agent reads it as a rotated file. */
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

/* Adds an entry at byte 0 for each copy the container wrote after `path`,
 * which is a copy with something left to deliver. A copy is added if it has a
 * later time stamp or restart count, has no entry yet, and its plain file is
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
    /* Entries added by this loop do not need to be checked themselves. */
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
        /* Copy the path, because adding an entry below can move the table. */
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
    /* The plain file is still there. Its entry moves to the copy when the
     * file is removed. */
    if (plain_file_there(path))
        return;
    char plain[PATH_MAX];
    memcpy(plain, path, len - 3);
    plain[len - 3] = '\0';
    /* If an entry still has the plain file's name, the file was compressed
     * and removed after this start's collection. Move the entry to the copy,
     * as that collection would have done. */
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

    /* Only the first collection counts losses left by the previous run. The
     * reader in watcher.c counts this run's losses. */
    bool     first   = !cp->collected;
    cp->collected    = true;
    uint32_t removed = 0, moved = 0;
    for (uint32_t i = 0; i < cp->count;) {
        struct stat st;
        bool        renumbered = false;
        int         found      = stat(cp->entries[i].path, &st);
        if (found != 0 && errno != ENOENT && errno != ENOTDIR) {
            /* stat failed for another reason, such as permissions or no
             * free descriptors. Keep the position. */
            i++;
            continue;
        }
        if (found == 0 && st.st_ino == cp->entries[i].ino) {
            /* Same inode and name. It is the same file unless the inode
             * number was reused, which the birth time shows. If the device
             * number changed, both birth times must be known. */
            uint64_t birth = path_birth_ns(cp->entries[i].path);
            bool     same  = st.st_dev == cp->entries[i].dev
                                 ? same_birth(cp->entries[i].birth, birth)
                                 : cp->entries[i].birth != 0 && cp->entries[i].birth == birth;
            if (same) {
                /* Keep the entry. Without a recorded birth time, this may
                 * be a later file. Storing the file's birth time here would
                 * make checkpoint_birth_confirmed() true either way, so the
                 * watcher stores it after it has decided. */
                if (cp->entries[i].birth != 0)
                    learn_identity(cp, &cp->entries[i], st.st_dev, birth);
                i++;
                continue;
            }
            /* The device number changed and a birth time is unknown, so the
             * file cannot be identified. It is read from byte 0 as another
             * file, and the entry's bytes are not counted as lost. */
            renumbered = st.st_dev != cp->entries[i].dev &&
                         (cp->entries[i].birth == 0 || birth == 0);
        }
        /* The path now points at another file or at nothing. If the inode
         * still exists under a rotated name, the entry moves there. A
         * position moves so that a restart can read the rest of the file. A
         * mark moves because a rotated file without an entry is read from
         * byte 0. */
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
        /* The file is gone by every name, but the watcher still holds it,
         * because it is open or has lines no sink has confirmed. Its reader
         * keeps the entry. The check matches the birth time too, because a
         * freed inode number soon goes to the next new file. */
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
        /* The file is gone for good. The bytes it held past the position are
         * lost, unless a copy's entry took them over. */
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

/* Writes the directory of `path` to `dir`: "." for a bare name, and "/" for
 * a name directly under the root. */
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

/* Without an fsync of the directory, a rename is not durable. A power cut
 * could bring back the previous positions, and lines would be sent again.
 * Avoiding that is worth one fsync per interval. */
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

/* Writes the file `<path><suffix>`: the `magic` line, then one line per entry
 * from `line`. Older versions ignore the file. A failure is counted, logged
 * with `costs` as its consequence, and retried at the next flush. Returns
 * true on success. */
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

/* Writes the multiline locks to `<path>.voices`. They are written when they
 * change, and before the positions. A restart restores a lock only if it was
 * taken before the resume point. If the positions were written ahead of the
 * locks, a restart could resume past a lock that is never restored. */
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

/* Writes the files whose end record is not yet delivered to `<path>.ends`.
 * The list is written when it changes, and before the positions. A restart
 * does not reopen a file whose position is at its end, so without this list
 * the file's end record would never be made. */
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

/* Writes a guard line with the file's name, so that the load applies it only
 * to that entry. */
static bool guard_line(FILE *f, const cp_entry *e)
{
    return !e->guard_len || !e->path ||
           fprintf(f, "%llu %llu %llu %llu %u %016llx %llu %s\n", (unsigned long long)e->dev,
                   (unsigned long long)e->ino, (unsigned long long)e->birth,
                   (unsigned long long)e->guard_at, (unsigned)e->guard_len,
                   (unsigned long long)e->guard_hash, (unsigned long long)e->guard_by,
                   e->path) >= 0;
}

/* Writes the guard that matches the positions on disk. Until the positions
 * after a cut are written, that is the guard from before the cut. */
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

/* Writes the guards to `<path>.guards`, before the positions. The guard of a
 * removed entry must be gone from disk before a position is written for the
 * next file with the same inode number. After a cut, the order is reversed.
 * The old guard stays with the old positions (`on_disk`), and the new guard
 * is written after the new positions. Otherwise a restart in between would
 * resume the new content at the old position. If the guards cannot be
 * written, checkpoint_flush removes the file. */
static bool write_guards(checkpoint *cp, bool on_disk)
{
    return write_beside(cp, ".guards", CHECKPOINT_GUARDS_MAGIC,
                        on_disk ? guard_line_on_disk : guard_line,
                        "a restart cannot tell a file handed a recorded inode number from the "
                        "one recorded");
}

static bool drop_guards_file(checkpoint *cp);

/* Writes the guards from after a cut, once their positions are on disk. */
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
    /* Both failed, so guards from before the cut are on disk next to
     * positions from after it. No entry has a prior guard now, so the next
     * write writes the current guards. */
    cp->guards_dirty = true;
    return false;
}

/* Reads the guards file and sets each entry's guard. A missing file or a bad
 * line leaves the entry without a guard. */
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
    /* The file's mtime is the time of each guard whose line has none. */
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
        /* Apply the line only to the entry with the same name. A line may be
         * left over from another file. */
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

/* Reads the voices file and sets each entry's multiline locks. A missing file
 * or line leaves the entry without locks. A file that cannot be read is
 * counted as a failure. Without locks, multiline auto detects them again from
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

/* Reads the ends file and marks the entries that still have an end record to
 * deliver. A mark never has one. */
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

/* Removes the guards file after it could not be written, because a stale
 * guard could disown the next file that gets a removed entry's inode number.
 * Returns false if the file is still there. */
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
    /* A failed step that is not retried leaves nothing marked as unwritten,
     * but the write was still not complete. */
    if (rc == 0 && !behind)
        metric_inc(cp->m_writes);
    if (!behind) {
        cp->unwritten = false;
    } else if (!cp->unwritten) {
        /* Count the time from when this flush began. */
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

/* Writes the parts that changed. Returns 0 if all of them are on disk. */
static int flush_changes(checkpoint *cp)
{
    /* The load was incomplete, so a write would discard the entries that
     * were not loaded. Count this as a failed write. The load logged why. */
    if (cp->load_incomplete) {
        metric_inc(cp->m_write_failures[WRITE_FAILED_UNREAD]);
        return -1;
    }

    /* Do not write positions past a lock that is not on disk yet (see
     * write_voices). */
    if (cp->voices_dirty && write_voices(cp))
        cp->voices_dirty = false;
    else if (cp->voices_dirty)
        return -1; /* counted and logged by write_beside */
    /* Do not write a position at a file's end before the file's end record
     * is on disk (see write_ends). */
    if (cp->ends_dirty && write_ends(cp))
        cp->ends_dirty = false;
    else if (cp->ends_dirty)
        return -1;
    if (cp->guards_dirty && write_guards(cp, true))
        cp->guards_dirty = false;
    else if (cp->guards_dirty && !drop_guards_file(cp))
        return -1; /* a stale guard must not stay on disk with new positions */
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

    /* fflush first, so that the data reaches the kernel before fsync. */
    if (rc == 0 && (fflush(f) != 0 || fsync(fileno(f)) != 0)) {
        why = errno; /* a full disk fails here, not at fopen */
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
        /* Count the failure, not only log it, because its cost shows only at
         * the next restart. */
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
