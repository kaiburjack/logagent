#include "watcher.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "dirread.h"
#include "inflate.h"
#include "log.h"
#include "metrics.h"
#include "util.h"

/* How many unreadable directories a scan records by name. See scan_missed(). */
enum { WATCHER_FAILED_DIRS = 8 };

/* A compressed copy that failed to decompress, for example because the disk
 * that holds the positions file is full. The copy is retried once a minute,
 * not at every scan, because retrying at every scan could fill the disk. */
typedef struct {
    dev_t      dev;
    ino_t      ino;
    uint64_t   at_ms;
    file_error cause;
} copy_failure;
enum { COPY_FAILURES_MAX = 64 };
static constexpr uint64_t COPY_RETRY_MS = 60000;

/* Structural changes anywhere in the tree trigger a rescan. */
static constexpr uint32_t DIR_WATCH_MASK =
    IN_CREATE | IN_MOVED_TO | IN_DELETE | IN_MOVED_FROM | IN_DELETE_SELF | IN_MOVE_SELF;
/* A tracked file only needs an event for new bytes. */
static constexpr uint32_t FILE_WATCH_MASK = IN_MODIFY;

/* The delay before a pass retries work that a full sink refused, such as a
 * multiline group or a last entry, when no other event triggers a pass. */
static constexpr int WATCHER_TICK_MS = 250;

/* After this many reads of the inotify queue in a row, each within
 * read_interval of the previous one, the writing counts as steady rather than
 * a burst. See on_inotify(). */
static constexpr unsigned WATCHER_HOLD_AFTER = 3;

/* Counter labels. reread_why is why a file is read again from byte zero
 * (read_again_from_start). rotated_from is where an unread rotated file is
 * read from. */
typedef enum { REREAD_ANOTHER_FILE, REREAD_NO_POSITIONS, REREAD_WHYS } reread_why;
typedef enum { ROTATED_PLAIN, ROTATED_COMPRESSED, ROTATED_FROMS } rotated_from;

typedef enum {
    WATCH_NONE = 0,
    WATCH_DIR,
    WATCH_FILE,
} watch_kind;

typedef struct {
    int     wd;
    uint8_t kind; /* watch_kind */
    /* WATCH_DIR: set when the latest scan watched the directory again. A
     * directory that a full-tree scan did not watch again is gone, and its
     * IN_IGNORED event was lost to a queue overflow. */
    bool    seen;
    source *src; /* WATCH_FILE: borrowed, never a reference */
} watch_entry;

/* A found file that is not read. Either it cannot be decided yet, because a
 * filter needs a pod label or annotation that the pod cache does not have or
 * the rules are not final, or a rule discarded it (`decided`). For an
 * undecided file, `offset` is where reading would start now: the end for a
 * file present at startup, byte zero for a new file. So deferring the file
 * loses nothing. */
typedef struct {
    dev_t    dev;
    ino_t    ino;
    /* The path is kept too, because a deferred file is not open. Its inode
     * can be reused by another container's log, which must not inherit this
     * offset. Other tables use only (dev, ino) as the key, because a source's
     * open descriptor keeps the inode in use. */
    char    *path;
    uint64_t offset;
    bool     seen;
    /* `offset` was saved by an earlier run. See tailer_resume. */
    bool     recorded;
    /* false: the file is waiting for a decision, and reading starts at
     * `offset`. true: a rule discarded the file (no route, or collect off).
     * Its checkpoint is deleted, and reading starts at the file's end at the
     * time it is adopted. */
    bool     decided;
    /* A rotated log. It gets the same decision as its live log
     * (adopt_rotated). */
    bool     rotated;
    /* Unread bytes when the file was last seen. They are counted as lost if
     * the file is deleted before it is read. */
    uint64_t owed;
    /* The file has a skip mark from an earlier run. Adoption replaces the mark
     * with a position at `offset`. */
    bool     marked;
} deferred;

/* A file closed after a failed read, with bytes left after the failure. A
 * later scan continues reading it. If the file is deleted first, those bytes
 * are counted as abandoned unread. */
typedef struct {
    dev_t    dev;
    ino_t    ino;
    char    *path;
    uint64_t unread;
    bool     seen;
} unread_left;

/* A container's file found by a scan, used for ordering. Files are ordered
 * by instance, then rotated files by stamp, then the live file. `at` is the
 * name's offset in the scan's name buffer. It breaks ties in directory
 * order. */
typedef struct {
    uint64_t instance;
    uint64_t when;
    size_t   at;
    bool     current;
} dir_file;

/* Why bytes of a deleted file were abandoned unread. This is the `cause`
 * label of logagent_deleted_bytes_abandoned_total. */
enum {
    ABANDONED_BUDGET,      /* over input.max_deleted_bytes */
    ABANDONED_READ_FAILED, /* after a failed read */
    ABANDONED_UNDECIDED,   /* deleted before a decision */
    ABANDONED_SHUTDOWN,    /* not sent when the agent stopped */
    ABANDONED_CAUSES
};

/* Why a watch could not be set. This is the `cause` label of
 * logagent_watch_errors_total. */
enum { WATCH_ERR_LIMIT, WATCH_ERR_MEMORY, WATCH_ERR_PERMISSION, WATCH_ERR_OTHER, WATCH_ERR_CAUSES };

struct watcher {
    evloop        *loop;
    watcher_config cfg;
    /* An owned copy that cfg.pods_dir points to. The original is in the
     * configuration's YAML arena, which a reload frees. */
    char          *pods_dir;
    checkpoint    *cp;
    tailer         t;

    int          inotify_fd;
    watch_entry *watches; /* sorted by watch descriptor (watch_find()) */
    size_t       watch_count;
    size_t       watch_cap;

    /* Counts and flags of the current scan. They are reset when a scan
     * starts, and the gauges report them when it ends. */
    struct {
        uint32_t filtered;
        uint32_t unrouted;
        uint32_t collect_off;
        uint32_t deferred;
        uint32_t limit_hits;
        uint32_t deferred_full;
        /* Compressed copies left unread because there is no room on the
         * disk that holds the positions file. */
        uint32_t copies_waiting;
        /* Log files the scan could not open, directories it could not
         * list, and watches it could not set, by cause. */
        uint32_t unopened[FILE_ERR_CAUSES];
        uint32_t unlisted[FILE_ERR_CAUSES];
        uint32_t unwatched[WATCH_ERR_CAUSES];
        /* The scan could not read part of the tree. Nothing under that part
         * is retired, because a file the scan did not see may still be
         * there. scan_failed_dir names up to WATCHER_FAILED_DIRS such
         * directories. With more, or when the root could not be read,
         * failed_all covers the whole tree. */
        bool incomplete;
        bool failed_all;
    } scan;
    char    *scan_failed_dir[WATCHER_FAILED_DIRS];
    unsigned scan_failed_dirs;
    /* Directories that the first scan could not list and that no scan has
     * listed since. The scan that lists one of them checks its compressed
     * copies (checkpoint_copy_found()). With more than WATCHER_FAILED_DIRS
     * such directories, or when the root could not be listed, unjudged_all
     * covers all directories. */
    char    *unjudged[WATCHER_FAILED_DIRS];
    unsigned unjudged_count;
    bool     unjudged_all;
    copy_failure copy_failed[COPY_FAILURES_MAX];
    uint32_t     copy_failed_count;
    /* Set after the waiting copies are logged, so that the message is logged
     * once while any copies are waiting. */
    bool         copies_waiting_said;
    /* Set while scan_container_dir() lists a directory for the first time
     * since the start. */
    bool     scan_first_look;

    source **sources;
    uint32_t count;
    uint32_t cap;

    deferred *deferred_files;
    uint32_t  deferred_count;
    uint32_t  deferred_rotated; /* how many of deferred_count are rotated */
    uint32_t  deferred_cap;
    /* Closed files with bytes left after a failed read. See unread_note(). */
    unread_left *unread_files;
    uint32_t     unread_count;
    uint32_t     unread_cap;
    uint32_t cursor; /* round-robin start, so no file can starve another */

    bool        rescan_pending;
    /* The pod cache generation at the last check for ended containers
     * (note_finished). Used with input.termination_records. */
    uint32_t    end_gen;
    bool        draining; /* see watcher_drain_begin() */
    /* Set when the last pass left a source unread because a full in-flight
     * ring or sink queue stopped it, or because an earlier file of its
     * container is not delivered yet. */
    bool        blocked;
    bool        initial_scan_done;
    /* Set after the warning about the file limit or the full deferred table.
     * Each warning is logged once while its condition lasts. A scan without
     * the condition clears the flag, so the warning is logged again the next
     * time. */
    bool        limit_warned;
    bool        deferred_full_warned;
    bool        open_error_warned; /* an open() failure that is not a rotation race */
    bool        self_warned;
    /* The latest instance in the container directory being scanned. */
    uint64_t    scan_latest;
    bool        scan_latest_known;
    /* The files of a container directory while a scan orders them. The
     * buffers are reused. */
    dir_file   *scan_files;
    uint32_t    scan_files_cap;
    buf         scan_names;
    loop_timer *scan_timer;
    /* Armed for the earliest pass that no event triggers (arm_due()). */
    loop_timer *due_timer;

    /* State for cfg.read_interval_ms (see on_inotify()): when the inotify
     * queue was last read, how many reads in a row came within the interval,
     * and whether hold_timer reads the queue instead (`holding`). */
    uint64_t    events_read_ms;
    unsigned    quick_looks;
    bool        holding;
    loop_timer *hold_timer;

    /* See watcher_set_stall(). */
    void (*stall)(void *ud);
    void *stall_ud;

    /* `adoptions` counts the files adopted so far, for source.adopted.
     * `order_by_name` orders files by name even where birth times exist
     * (watcher_order_by_name()). */
    uint64_t adoptions;
    bool     order_by_name;

    /* Files that the agent writes, from cfg.self_fds. They are never tailed. */
    struct {
        dev_t dev;
        ino_t ino;
    } self_files[_Countof(((watcher_config *)0)->self_fds)];
    unsigned self_file_count;

    struct {
        metric *files_open;
        metric *unread_bytes;
        metric *reread_files[REREAD_WHYS];
        metric *reread_bytes[REREAD_WHYS];
        metric *rotated_files[ROTATED_FROMS];
        metric *rotated_bytes[ROTATED_FROMS];
        metric *held_rotated;
        metric *deleted_held;
        metric *deleted_abandoned[ABANDONED_CAUSES];
        metric *files_discovered;
        metric *files_retired;
        metric *ends_said;
        metric *ends_unknown;
        metric *scans;
        metric *inotify_events;
        metric *inotify_overflows;
        metric *inotify_watches;
        metric *open_errors[FILE_ERR_CAUSES];
        metric *dir_errors[FILE_ERR_CAUSES];
        metric *watch_errors[WATCH_ERR_CAUSES];
        metric *limit_hits;
        metric *over_limit;
        metric *unopened[FILE_ERR_CAUSES];
        metric *unread; /* cause `read` of the same family */
        metric *unlisted[FILE_ERR_CAUSES];
        metric *unwatched[WATCH_ERR_CAUSES];
        metric *filtered;
        metric *deferred;
        metric *shrinks;
        metric *retired_by_filter;
    metric *retired_unrouted;
    metric *retired_collect;
    metric *unrouted;
    metric *collect_off;
    } m;
};

/* ------------------------------------------------------------- watches -- */

/* Returns the index of the first watch whose descriptor is not less than
 * `wd`. The watches are a sorted array, searched by bisection. Watch
 * descriptors only grow, so a table indexed by descriptor would grow by a few
 * hundred KB a day from rotations. The sorted array holds only live
 * watches. */
static size_t watch_lower_bound(const watcher *w, int wd)
{
    size_t lo = 0, hi = w->watch_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (w->watches[mid].wd < wd)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

static watch_entry *watch_find(const watcher *w, int wd)
{
    if (wd < 0)
        return nullptr;
    size_t at = watch_lower_bound(w, wd);
    return at < w->watch_count && w->watches[at].wd == wd ? &w->watches[at] : nullptr;
}

/* Returns the entry for wd, and creates it if it is missing. Returns nullptr
 * if wd is negative or memory runs out. inotify_add_watch() returns the same
 * descriptor for an inode that is already watched, so this function also
 * serves as a lookup. */
static watch_entry *watch_insert(watcher *w, int wd)
{
    if (wd < 0)
        return nullptr;
    size_t at = watch_lower_bound(w, wd);
    if (at < w->watch_count && w->watches[at].wd == wd)
        return &w->watches[at];
    if (w->watch_count == w->watch_cap) {
        size_t       cap = w->watch_cap ? w->watch_cap * 2 : 64;
        watch_entry *e   = realloc(w->watches, cap * sizeof(*e));
        if (!e)
            return nullptr;
        w->watches   = e;
        w->watch_cap = cap;
    }
    /* A new descriptor is nearly always the highest, so nothing moves. */
    if (at < w->watch_count)
        memmove(&w->watches[at + 1], &w->watches[at],
                (w->watch_count - at) * sizeof(*w->watches));
    w->watches[at] = (watch_entry){ .wd = wd };
    w->watch_count++;
    return &w->watches[at];
}

static void watch_erase(watcher *w, watch_entry *e)
{
    size_t at = (size_t)(e - w->watches);
    memmove(&w->watches[at], &w->watches[at + 1],
            (w->watch_count - at - 1) * sizeof(*w->watches));
    w->watch_count--;
}

/* Returns the cause label for a refused watch. ENOSPC does not mean a full
 * disk. It means that the user's fs.inotify.max_user_watches is used up. All
 * of that user's processes on the node share this limit. */
static unsigned watch_error_of(int err)
{
    switch (err) {
    case ENOSPC:
        return WATCH_ERR_LIMIT;
    case ENOMEM:
        return WATCH_ERR_MEMORY;
    case EACCES:
    case EPERM:
        return WATCH_ERR_PERMISSION;
    default:
        return WATCH_ERR_OTHER;
    }
}

/* Counts a refused watch under its cause, and among this scan's unset
 * watches (logagent_watches_unset). */
static void watch_refused(watcher *w, int err)
{
    const unsigned cause = watch_error_of(err);
    metric_inc(w->m.watch_errors[cause]);
    w->scan.unwatched[cause]++;
}

/* Count a log file that could not be opened, and a log directory that could
 * not be listed, in the same way. */
static void open_refused(watcher *w, int err)
{
    const file_error cause = file_error_of(err);
    metric_inc(w->m.open_errors[cause]);
    w->scan.unopened[cause]++;
}

static void list_refused(watcher *w, int err)
{
    const file_error cause = file_error_of(err);
    metric_inc(w->m.dir_errors[cause]);
    w->scan.unlisted[cause]++;
}

/* Sets an inotify watch on the directory at `path`, or on the file that `src`
 * reads. Returns the watch descriptor, or -1. inotify_add_watch is idempotent
 * per inode, so calling this again for a watched inode is harmless. A file is
 * watched through its descriptor (/proc/self/fd), not its path, because the
 * path may already point to the next file. Then two sources would share one
 * watch. Closing the first would leave the second unread until it rotates,
 * because only the watch clears `eof`. */
static int add_watch(watcher *w, const char *path, source *src)
{
    char via[48];
    if (src)
        snprintf(via, sizeof via, "/proc/self/fd/%d", src->fd);
    int wd = inotify_add_watch(w->inotify_fd, src ? via : path,
                               src ? FILE_WATCH_MASK : DIR_WATCH_MASK);
    if (wd < 0) {
        int err = errno;
        if (err != ENOENT) {
            log_warn("inotify: cannot watch %s: %s", path, strerror(err));
            watch_refused(w, err);
        }
        return -1;
    }
    watch_entry *e = watch_insert(w, wd);
    if (!e) {
        inotify_rm_watch(w->inotify_fd, wd);
        return -1;
    }
    /* inotify keeps one watch per inode. If another source already has this
     * descriptor, that source was watching this file and not its own. Clear
     * its descriptor, and the next scan sets its watch again. */
    if (src && e->src && e->src != src)
        e->src->wd = -1;
    e->kind = src ? WATCH_FILE : WATCH_DIR;
    e->seen = true;
    e->src  = src;
    return wd;
}

/* After a full-tree scan, drops the directory watches that the scan did not
 * set again. Their directories are gone, and the kernel has normally removed
 * those watches already. */
static void sweep_dir_watches(watcher *w)
{
    for (size_t i = 0; i < w->watch_count;) {
        watch_entry *e = &w->watches[i];
        if (e->kind != WATCH_DIR || e->seen) {
            i++;
            continue;
        }
        (void)inotify_rm_watch(w->inotify_fd, e->wd);
        watch_erase(w, e);
    }
}

static void drop_watch(watcher *w, int wd)
{
    if (wd < 0)
        return;
    watch_entry *e = watch_find(w, wd);
    if (e)
        watch_erase(w, e);
    inotify_rm_watch(w->inotify_fd, wd);
}

/* Drops the watch of `src`. If another source has taken over the watch, the
 * watch stays with that source. */
static void drop_file_watch(watcher *w, source *src)
{
    if (src->wd < 0)
        return;
    watch_entry *e = watch_find(w, src->wd);
    if (e && e->kind == WATCH_FILE && e->src != src) {
        src->wd = -1;
        return;
    }
    drop_watch(w, src->wd);
    src->wd = -1;
}

/* ------------------------------------------------------------ deferred -- */

static deferred *deferred_find(watcher *w, dev_t dev, ino_t ino, const char *path)
{
    for (uint32_t i = 0; i < w->deferred_count; i++) {
        const deferred *d = &w->deferred_files[i];
        if (d->dev == dev && d->ino == ino && d->path && strcmp(d->path, path) == 0)
            return &w->deferred_files[i];
    }
    return nullptr;
}

static deferred *deferred_add(watcher *w, dev_t dev, ino_t ino, const char *path,
                              uint64_t offset, bool recorded, bool decided, bool rotated)
{
    /* The table is bounded like open files. Live logs and rotated logs each
     * have their own limit of max_open_files, so that excluded pods cannot
     * grow the table without bound and rotated logs cannot push out live
     * logs. */
    uint32_t of_kind = rotated ? w->deferred_rotated : w->deferred_count - w->deferred_rotated;
    if (of_kind >= w->cfg.max_open_files)
        return nullptr;

    if (w->deferred_count == w->deferred_cap) {
        uint32_t  cap = w->deferred_cap ? w->deferred_cap * 2 : 32;
        deferred *d   = realloc(w->deferred_files, (size_t)cap * sizeof(*d));
        if (!d)
            return nullptr;
        w->deferred_files = d;
        w->deferred_cap   = cap;
    }
    char *copy = strdup(path);
    if (!copy)
        return nullptr;

    deferred *d = &w->deferred_files[w->deferred_count++];
    d->dev      = dev;
    d->ino      = ino;
    d->path     = copy;
    d->offset   = offset;
    d->seen     = true;
    d->recorded = recorded;
    d->decided  = decided;
    d->rotated  = rotated;
    d->owed     = 0;
    w->deferred_rotated += rotated;
    return d;
}

static void deferred_drop_at(watcher *w, uint32_t i)
{
    w->deferred_rotated -= w->deferred_files[i].rotated;
    free(w->deferred_files[i].path);
    w->deferred_files[i] = w->deferred_files[w->deferred_count - 1];
    w->deferred_count--;
}

static void deferred_remove(watcher *w, dev_t dev, ino_t ino)
{
    for (uint32_t i = 0; i < w->deferred_count; i++) {
        if (w->deferred_files[i].dev == dev && w->deferred_files[i].ino == ino) {
            deferred_drop_at(w, i);
            return;
        }
    }
}

/* Counts a file that is waiting for a decision while the deferred table is
 * full. The file is still not read, but a deletion before the decision is not
 * detected or counted. */
static void note_deferred_full(watcher *w, const char *path)
{
    w->scan.deferred_full++;
    if (!w->deferred_full_warned) {
        w->deferred_full_warned = true;
        log_warn("watcher: too many files waiting to be decided (their pods' metadata, or the "
                 "control plane's word on the rules); %s (and others) are held unread, and what "
                 "they hold is not counted if they are deleted before they are decided",
                 path);
    }
}

static bool scan_missed(const watcher *w, const char *path);
static bool went_on_past_the_stop(const source *src);


/* For a released file whose compressed copy holds the rest, removes the
 * incomplete last line from the pending buffer and moves the read offset back
 * to the start of that line. Reading the copy then sends the line whole. The
 * guard is read again at the new end. */
static void give_back_unended(source *src)
{
    const unsigned char *p = (const unsigned char *)src->pending.p;
    if (src->skipping || src->pending.len == 0 || p[src->pending.len - 1] == '\n')
        return; /* every line read so far is complete */
    size_t keep = src->pending.len - 1;
    while (keep > 0 && p[keep - 1] != '\n')
        keep--;
    uint64_t back    = src->pending.len - keep;
    src->pending.len = keep;
    src->read_offset -= back;
    src->guard_len = 0;
    if (src->read_offset >= SOURCE_GUARD &&
        pread(src->fd, src->guard, SOURCE_GUARD, (off_t)(src->read_offset - SOURCE_GUARD)) ==
            (ssize_t)SOURCE_GUARD)
        src->guard_len = SOURCE_GUARD;
}
static uint64_t deleted_held(const watcher *w);

/* Handles a rotated file that is waiting for a decision and that the kubelet
 * compressed and removed. Adds a position for the compressed copy at the
 * file's start offset. The copy is read once a decision is made, like any
 * copy that a position points to. Returns false if `d` is not rotated or has
 * no copy. */
static bool owed_to_copy(watcher *w, const deferred *d)
{
    char        gz[PATH_MAX];
    struct stat st;
    if (!d->rotated ||
        snprintf(gz, sizeof(gz), "%s.gz", d->path) >= (int)sizeof(gz) || stat(gz, &st) != 0 ||
        !S_ISREG(st.st_mode))
        return false;
    checkpoint_place(w->cp, st.st_dev, st.st_ino, path_birth_ns(gz), d->offset, gz);
    log_info("watcher: %s was compressed while it waited to be decided; %llu byte(s) owed of it "
             "are read from its copy, %s, once it is",
             d->path, (unsigned long long)d->owed, gz);
    return true;
}

/* Drops the deferred entries that the latest scan did not see, unless the
 * scan could not read their directory. For an undecided file, the unread bytes
 * are logged and counted as lost. A live log that was rotated is found again
 * under its new name (adopt_rotated). */
static void deferred_sweep(watcher *w)
{
    for (uint32_t i = 0; i < w->deferred_count;) {
        const deferred *d = &w->deferred_files[i];
        if (d->seen || scan_missed(w, d->path)) {
            i++;
            continue;
        }
        if (!d->decided && d->owed && owed_to_copy(w, d)) {
            deferred_drop_at(w, i);
            continue;
        }
        if (!d->decided && d->owed) {
            log_warn("watcher: %s was deleted while it waited to be decided, with %llu byte(s) "
                     "unread",
                     d->path, (unsigned long long)d->owed);
            metric_add(w->m.deleted_abandoned[ABANDONED_UNDECIDED], d->owed);
            /* So that a later start does not count it again. */
            checkpoint_seen(w->cp, d->dev, d->ino, 0, 0);
        }
        deferred_drop_at(w, i);
    }
}

/* Returns how many bytes of a stopped file of `size` bytes are not yet
 * delivered: the bytes from owed->from up to owed->until, and the bytes from
 * owed->resume to the end. */
static uint64_t stop_pending(const checkpoint_owed *owed, uint64_t size)
{
    uint64_t to = LA_MIN(owed->until, size);
    return (to > owed->from ? to - owed->from : 0) +
           (owed->resume && size > owed->resume ? size - owed->resume : 0);
}

/* Returns how many bytes between `from` and `size` are still to be read.
 * That is all of them, except for a file that is read only up to a stop
 * (adopt_owing()). For such a file, it counts the bytes up to the stop, plus
 * the bytes after the offset where the rules allowed reading to continue, if
 * they did. */
static uint64_t owed_between(const source *src, uint64_t from, uint64_t size)
{
    if (!src->forget_position)
        return size > from ? size - from : 0;
    uint64_t until = src->stop_at < size ? src->stop_at : size;
    uint64_t owed  = until > from ? until - from : 0;
    if (src->revive) {
        uint64_t resume = src->revive_at;
        if (resume < until)
            resume = until;
        if (resume < from)
            resume = from;
        if (size > resume)
            owed += size - resume;
    }
    return owed;
}

static void unread_note(watcher *w, const source *src, uint64_t unread)
{
    for (uint32_t i = 0; i < w->unread_count; i++) {
        if (w->unread_files[i].dev == src->dev && w->unread_files[i].ino == src->ino) {
            w->unread_files[i].unread = unread;
            return;
        }
    }
    if (w->unread_count >= w->cfg.max_open_files)
        return;
    if (w->unread_count == w->unread_cap) {
        uint32_t     cap = w->unread_cap ? w->unread_cap * 2 : 8;
        unread_left *u   = realloc(w->unread_files, (size_t)cap * sizeof(*u));
        if (!u)
            return;
        w->unread_files = u;
        w->unread_cap   = cap;
    }
    char *path = strdup(src->path);
    if (!path)
        return;
    w->unread_files[w->unread_count++] = (unread_left){
        .dev = src->dev, .ino = src->ino, .path = path, .unread = unread, .seen = true
    };
}

static void unread_seen(watcher *w, const struct stat *st)
{
    for (uint32_t i = 0; i < w->unread_count; i++)
        if (w->unread_files[i].dev == st->st_dev && w->unread_files[i].ino == st->st_ino)
            w->unread_files[i].seen = true;
}

static bool read_again(const watcher *w, const unread_left *u)
{
    for (uint32_t i = 0; i < w->count; i++)
        if (w->sources[i]->fd >= 0 && w->sources[i]->dev == u->dev &&
            w->sources[i]->ino == u->ino)
            return true;
    return false;
}

/* Runs after a scan. Drops the entries of files that are open again, and
 * counts the unread bytes of deleted files as lost. */
static void unread_sweep(watcher *w)
{
    for (uint32_t i = 0; i < w->unread_count;) {
        unread_left *u    = &w->unread_files[i];
        bool         gone = !u->seen && !scan_missed(w, u->path);
        if (!gone && !read_again(w, u)) {
            i++;
            continue;
        }
        if (gone) {
            log_warn("watcher: %s was deleted with %llu byte(s) past a read that failed", u->path,
                     (unsigned long long)u->unread);
            metric_add(w->m.deleted_abandoned[ABANDONED_READ_FAILED], u->unread);
            checkpoint_seen(w->cp, u->dev, u->ino, 0, 0); /* as in deferred_sweep() */
        }
        free(u->path);
        *u = w->unread_files[--w->unread_count];
    }
}

/* ------------------------------------------------------------- sources -- */

/* Returns the source for the file found at `at`, matched by device and inode,
 * or nullptr. A source that also matches `path`, if given, is preferred. A
 * retired source can outlive its file while its records drain, and its inode
 * can be reused by a file at another path. A closed source matches only if
 * the birth times are equal or one of them is unknown. With fast rotation,
 * the next log at the same path can get the same inode. If it were taken for
 * the closed file, it would never be opened. */
static source *find_source(watcher *w, const struct stat *st, const char *at, const char *path)
{
    source  *numeric = nullptr;
    uint64_t birth   = 0;
    bool     asked   = false;
    for (uint32_t i = 0; i < w->count; i++) {
        source *s = w->sources[i];
        if (s->dev != st->st_dev || s->ino != st->st_ino)
            continue;
        if (s->fd < 0 && s->birth_ns) {
            if (!asked) {
                birth = path_birth_ns(at);
                asked = true;
            }
            if (birth && birth != s->birth_ns)
                continue;
        }
        if (path && s->path && strcmp(s->path, path) == 0)
            return s;
        if (!numeric)
            numeric = s;
    }
    return numeric;
}

static bool push_source(watcher *w, source *src)
{
    if (w->count == w->cap) {
        uint32_t cap = w->cap ? w->cap * 2 : 32;
        source **s   = realloc(w->sources, (size_t)cap * sizeof(*s));
        if (!s)
            return false;
        w->sources = s;
        w->cap     = cap;
    }
    src->adopted           = ++w->adoptions;
    w->sources[w->count++] = src;
    return true;
}

/* Records the device and inode of the agent's own output files. Only regular
 * files count, because in a container stdout is a pipe to the runtime. */
static void resolve_self_files(watcher *w, const watcher_config *cfg)
{
    w->self_file_count = 0;
    for (unsigned i = 0; i < cfg->self_fd_count && i < _Countof(w->self_files); i++) {
        struct stat st;
        if (fstat(cfg->self_fds[i], &st) == 0 && S_ISREG(st.st_mode)) {
            w->self_files[w->self_file_count].dev = st.st_dev;
            w->self_files[w->self_file_count].ino = st.st_ino;
            w->self_file_count++;
        }
    }
}

static void remove_source_at(watcher *w, uint32_t idx)
{
    source *src = w->sources[idx];
    w->sources[idx] = w->sources[w->count - 1];
    w->count--;
    if (w->cursor >= w->count)
        w->cursor = 0;

    drop_file_watch(w, src);
    if (src->fd >= 0) {
        close(src->fd);
        src->fd = -1;
    }
    char who[SOURCE_DESCRIBE_MAX];
    log_debug("watcher: stopped tailing %s after %llu byte(s)",
              source_describe(src, who, sizeof who), (unsigned long long)src->read_offset);
    source_release(src);
    metric_inc(w->m.files_retired);
}

/* Counts a file that is read again from byte zero on a node that had
 * positions, by the reason its position could not be used. The bytes that
 * were already delivered from the file are sent again. */
static void read_again_from_start(watcher *w, reread_why why, uint64_t bytes)
{
    metric_inc(w->m.reread_files[why]);
    metric_add(w->m.reread_bytes[why], bytes);
}

/* Returns the offset where reading of a newly found file starts. Sets
 * *recorded if the offset is a position saved by an earlier run. */
static uint64_t initial_offset(watcher *w, const struct stat *st, uint64_t birth,
                               const char *path, checkpoint_kind kind, uint64_t offset,
                               bool *recorded)
{
    *recorded = false;
    if (kind == CHECKPOINT_POSITION) {
        if (offset > (uint64_t)st->st_size) {
            /* After a restart the file is shorter than its position. Most
             * often a crash lost the file's tail, because positions are
             * fsynced and appends are not. Everything before a position was
             * acknowledged, so reading resumes at the file's end, and
             * checkpoint_cut moves the position there now. There are two
             * exceptions: the guard shows that the bytes before it differ, or
             * there is no guard and the birth times do not confirm that it is
             * the same file. Then it may be a new file on a reused inode, and
             * it is read from byte zero. */
            uint64_t size   = (uint64_t)st->st_size;
            int      agrees = -1;
            int      fd     = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
            if (fd >= 0) {
                agrees = checkpoint_guard_agrees(w->cp, st->st_dev, st->st_ino, birth, fd, size);
                close(fd);
            }
            metric_inc(w->m.shrinks);
            if (agrees == 0 ||
                (agrees < 0 && !checkpoint_birth_confirmed(w->cp, st->st_dev, st->st_ino, birth))) {
                log_warn("checkpoint for %s is %llu byte(s) past its end and %s: reading it from "
                         "the start",
                         path, (unsigned long long)(offset - size),
                         agrees == 0 ? "what it holds before its guard is not what was read "
                                       "there"
                                     : "nothing says it is the same file");
                checkpoint_cut(w->cp, st->st_dev, st->st_ino, birth, 0);
                read_again_from_start(w, REREAD_ANOTHER_FILE, size);
                return 0;
            }
            log_warn("checkpoint for %s is %llu byte(s) past its end: that much was delivered "
                     "and is no longer in the file, resuming at %llu",
                     path, (unsigned long long)(offset - size), (unsigned long long)size);
            checkpoint_cut(w->cp, st->st_dev, st->st_ino, birth, size);
            return size;
        }
        *recorded = true;
        return offset;
    }

    /* A skip mark means that the rules discarded this file when it was last
     * seen. So reading starts at its end, not at byte zero with the backlog
     * that the rules discarded. */
    if (kind == CHECKPOINT_MARK) {
        log_info("watcher: reading %s again: the rules can deliver from it now, starting at its "
                 "end (%llu)",
                 path, (unsigned long long)st->st_size);
        /* Replace the mark with a position now, so that a later scan or start
         * resumes here and not at the file's end at that later time. */
        checkpoint_place(w->cp, st->st_dev, st->st_ino, birth, (uint64_t)st->st_size, path);
        return (uint64_t)st->st_size;
    }

    /* There is no checkpoint for this inode. On a first run, files that
     * already exist start at their end, so that installing the agent does not
     * send their old lines. With a position file, an unknown inode is a new
     * container or a file that was read before a crash. Both start at byte
     * zero, or lines would be lost. */
    if (!w->initial_scan_done && w->cfg.start_at_end && !checkpoint_existed(w->cp))
        return (uint64_t)st->st_size;
    /* If the positions file could not be read, count a file present at
     * startup as read again from the start (REREAD_NO_POSITIONS). */
    if (!w->initial_scan_done && checkpoint_unknown(w->cp))
        read_again_from_start(w, REREAD_NO_POSITIONS, (uint64_t)st->st_size);
    return 0;
}

/* Saves the offset where reading of a file that is not read yet will start,
 * for a later scan or the next start. Without it, a file first seen at its end
 * (start_position: end) would later be read from byte zero. */
static void hold_start(watcher *w, const struct stat *st, uint64_t birth, uint64_t offset,
                       const char *path)
{
    if (offset > 0)
        checkpoint_hold(w->cp, st->st_dev, st->st_ino, birth, offset, path);
}

/* Logs a warning if the source has no pod identity. Called after the watcher
 * has set every identity it can. */
static void warn_if_unidentified(const source *src)
{
    if (!src->pod.namespace_)
        log_warn("source: cannot derive pod identity from %s", src->path);
}

static void checkpoint_stopped(watcher *w, source *src);

/* Returns the input filter's result for the pod. Sets *unroutable, and
 * returns FILTER_ACCEPT without calling the filter, if the routes discard
 * every record from the pod. The routes are checked first because such a file
 * is not read regardless of the filter result, and the two cases are logged
 * differently. */
static filter_result verdict_of(const watcher *w, const pod_identity *pod, bool *unroutable)
{
    *unroutable = w->cfg.routes_nowhere && w->cfg.routes_nowhere(w->cfg.routes_nowhere_ud, pod);
    if (*unroutable || !w->cfg.accept)
        return FILTER_ACCEPT;
    return w->cfg.accept(w->cfg.accept_ud, pod);
}

/* Returns whether the rules discard every record from this container. */
static bool discarded(const watcher *w, const pod_identity *pod)
{
    bool unroutable;
    return verdict_of(w, pod, &unroutable) == FILTER_SUPPRESS || unroutable;
}

/* Called when a scan finds a file that a rule stopped and that still
 * delivers the records it read before the stop. If the rules allow the file
 * again, reading resumes at the file's current end once the records from
 * before the stop are acknowledged. If the rules stop it again, it stays
 * stopped. Either change is saved at once (checkpoint_stopped()). */
static void note_lift(watcher *w, source *src, const struct stat *st)
{
    if (discarded(w, &src->pod)) {
        if (src->revive) {
            src->revive = false;
            checkpoint_stopped(w, src);
        }
        return;
    }
    if (src->revive)
        return;
    src->revive    = true;
    src->revive_at = (uint64_t)st->st_size;
    log_info("watcher: the rules can deliver from %s again: reading it from %llu once what it "
             "sent before the stop is acknowledged",
             src->path, (unsigned long long)src->revive_at);
    checkpoint_stopped(w, src);
}

static void adopt_identity_of_the_log_it_was(source *src, const char *path);

/* Restores the choice that multiline auto made for each stream, if the line
 * that made the choice is before `offset`. If that line is at or after
 * `offset`, it is read again and makes the choice again. */
static void recall_voices(watcher *w, source *src, uint64_t offset)
{
    uint8_t  lock[2];
    uint64_t at[2];
    if (!checkpoint_voices(w->cp, src->dev, src->ino, src->birth_ns, lock, at))
        return;
    for (int s = 0; s < 2; s++) {
        if (lock[s] && at[s] < offset) {
            src->ml_auto[s]    = lock[s];
            src->ml_auto_at[s] = at[s];
        }
    }
}

/* Returns the offset to read a file from when it is opened at a saved
 * position. That is the position, or 0 if the position belongs to another
 * file that had the same inode and name (checkpoint_disowns). In that case it
 * also clears *recorded. */
static uint64_t vouched_offset(watcher *w, const source *src, uint64_t size, uint64_t offset,
                               bool *recorded)
{
    uint64_t at = 0;
    if (!*recorded ||
        !checkpoint_disowns(w->cp, src->dev, src->ino, src->birth_ns, src->fd, size, &at))
        return offset;
    if (size < at)
        log_warn("checkpoint for %s may have been taken from another file: it is shorter than "
                 "byte %llu, where the position's guard was read, and nothing says it is the "
                 "same file; reading it from the start",
                 src->path, (unsigned long long)at);
    else
        log_warn("checkpoint for %s was taken from another file: what it holds before byte "
                 "%llu is not what was read there, reading it from the start",
                 src->path, (unsigned long long)at);
    read_again_from_start(w, REREAD_ANOTHER_FILE, size);
    *recorded = false;
    return 0;
}

/* Opens the file a scan found at `path` and checks that it is still the
 * file the scan saw (`st`). A rotation between the stat and the open would
 * put the new file behind the descriptor. The next scan picks that file up.
 * Returns the descriptor, or -1. A failed open is logged and counted, and
 * sets *failed, unless the file is gone (ENOENT). That is the normal race
 * with rotation. With `once`, the warning is logged once per run of
 * failures, because hitting the descriptor limit with hundreds of logs would
 * log it for every file. */
static int open_found(watcher *w, const char *path, const struct stat *st, struct stat *opened,
                      bool once, bool *failed)
{
    *failed = false;
    int fd  = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        int err = errno;
        if (err == ENOENT)
            return -1;
        if (!once)
            log_warn("watcher: cannot open %s: %s", path, strerror(err));
        else if (!w->open_error_warned)
            log_warn("watcher: cannot open %s: %s (said once until one opens)", path,
                     strerror(err));
        w->open_error_warned |= once;
        open_refused(w, err);
        *failed = true;
        return -1;
    }
    if (once)
        w->open_error_warned = false;
    if (fstat(fd, opened) != 0 || opened->st_dev != st->st_dev || opened->st_ino != st->st_ino) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Creates a source on `fd` for the file a scan found at `path` (`st`). The
 * file has birth time `birth` and is `size` bytes long. Seeks the source to
 * `offset`, or to 0 if vouched_offset() finds the position belongs to
 * another file. Then adds the source to the list and sets an inotify watch.
 * With `rotated`, the source takes the pod identity of the log the file was
 * before rotation. With `undefer`, removes the file from the deferred table.
 * Returns nullptr, and closes `fd`, if the source cannot be created. */
static source *start_on(watcher *w, const char *path, const struct stat *st, int fd,
                        uint64_t birth, uint64_t size, uint64_t offset, bool recorded,
                        bool rotated, bool undefer)
{
    source *src = source_new(path, st->st_dev, st->st_ino, w->cfg.inflight_per_file);
    if (!src) {
        close(fd);
        return nullptr;
    }
    src->fd       = fd;
    src->seen     = true;
    src->birth_ns = birth;
    if (rotated)
        adopt_identity_of_the_log_it_was(src, path);
    warn_if_unidentified(src);
    if (undefer)
        deferred_remove(w, st->st_dev, st->st_ino);
    offset = vouched_offset(w, src, size, offset, &recorded);
    source_seek(src, offset);
    tailer_resume(src, recorded);
    if (recorded)
        recall_voices(w, src, offset);
    if (!push_source(w, src)) {
        source_release(src);
        return nullptr;
    }
    src->wd = add_watch(w, src->path, src);
    metric_inc(w->m.files_discovered);
    return src;
}

/* Opens a file a scan found and starts a source on it at `offset`. With
 * `rotated`, the file was found under a rotated name, and the source takes
 * the pod identity of the log file it was before rotation. */
static source *start_source(watcher *w, const char *path, const struct stat *st, uint64_t offset,
                            bool recorded, bool rotated, bool *failed)
{
    struct stat opened;
    int         fd = open_found(w, path, st, &opened, true, failed);
    return fd < 0 ? nullptr
                  : start_on(w, path, st, fd, file_birth_ns(fd), (uint64_t)opened.st_size, offset,
                             recorded, rotated, true);
}

/* Marks a source as retired and starts its idle time at `now`. A retired
 * source is read to its end and closed once idle. With `exclude`, it is not
 * read any further. */
static void retire(source *src, bool exclude, uint64_t now)
{
    src->retired = true;
    if (exclude)
        src->excluded = true;
    else
        src->maybe_more = true;
    src->idle_since_ms = now;
}

/* Counts a file that is not opened because of the file limit. Logs a warning
 * once, until a scan in which the limit is not hit. */
static void note_limit(watcher *w, const char *path)
{
    metric_inc(w->m.limit_hits);
    w->scan.limit_hits++;
    if (!w->limit_warned) {
        log_warn("watcher: at the %u file limit, not tracking %s (and others)",
                 w->cfg.max_open_files, path);
        w->limit_warned = true;
    }
}

/* Adopts a file whose entry is a stop with bytes not yet delivered
 * (checkpoint_owed). Those bytes were read before the stop and never
 * acknowledged. They are read again and routed by the current rules. After
 * that, the file gets a skip mark, or reading continues where the rules allow
 * it again. A rotated file never resumes after the stop, because nothing more
 * is written to it. */
static void adopt_owing(watcher *w, const char *path, const struct stat *st, uint64_t birth,
                        checkpoint_owed owed, bool rotated)
{
    uint64_t size = (uint64_t)st->st_size;
    /* If the file is shorter than the stop, a crash lost its tail. */
    owed.until  = LA_MIN(owed.until, size);
    owed.resume = LA_MIN(owed.resume, size);
    if (!rotated) {
        pod_identity id = { 0 };
        source_parse_path(path, &id);
        bool stopped = discarded(w, &id);
        pod_identity_free(&id);
        if (stopped) {
            owed.resume = 0;
        } else if (!owed.resume) {
            owed.resume = size;
            log_info("watcher: the rules can deliver from %s again: delivering what it owed from "
                     "before they stopped it, then reading it from %llu",
                     path, (unsigned long long)size);
        }
    }
    /* Save the decision to disk before anything is read under it. */
    checkpoint_stop(w->cp, st->st_dev, st->st_ino, birth, path, &owed);
    if (owed.from >= owed.until)
        return; /* the next scan adopts it at its position, or not at all */

    if (w->count >= w->cfg.max_open_files) {
        note_limit(w, path);
        return;
    }
    bool    failed;
    source *src = start_source(w, path, st, owed.from, true, rotated, &failed);
    if (!src)
        return;
    src->forget_position = true;
    src->stop_at         = owed.until;
    src->revive          = owed.resume != 0;
    src->revive_at       = owed.resume;
    if (rotated)
        retire(src, false, now_mono_ms());
    log_info("watcher: reading %llu byte(s) of %s again: read before the rules stopped it, and "
             "not acknowledged",
             (unsigned long long)(owed.until - owed.from), path);
}

/* Parses the instance number from a "<instance>.log" path. Returns false if
 * the name has another form. */
static bool instance_of(const char *path, uint64_t *instance)
{
    const char *slash = path ? strrchr(path, '/') : nullptr;
    uint64_t    n;
    const char *rest = path ? source_log_instance(slash ? slash + 1 : path, &n) : nullptr;
    if (!rest || *rest)
        return false;
    *instance = n;
    return true;
}

/* stamp_ns() converts a file timestamp to nanoseconds. now_file_ns() reads
 * the current time from the coarse clock that the filesystem uses, so that a
 * file created after the call never has an earlier timestamp. */
static uint64_t stamp_ns(const struct timespec *ts)
{
    return (uint64_t)ts->tv_sec * 1000000000u + (uint64_t)ts->tv_nsec;
}

static uint64_t now_file_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME_COARSE, &ts);
    return stamp_ns(&ts);
}

/* Returns whether, according to the pod cache, the container no longer
 * writes to `path`. That is the case when its pod ended, or when the instance
 * named by "<n>.log" terminated. */
static bool container_finished(const watcher *w, const pod_identity *pod, const char *path)
{
    if (!w->t.meta.finished || !pod->namespace_)
        return false;
    uint64_t instance = POD_INSTANCE_UNKNOWN;
    instance_of(path, &instance);
    return w->t.meta.finished(w->t.meta.ud, pod, instance);
}

/* Returns whether the file at path belongs to an earlier instance than the
 * latest file in its directory. Valid only while a scan walks that
 * directory. */
static bool outlived_at(const watcher *w, const char *path)
{
    uint64_t instance;
    return w->scan_latest_known && instance_of(path, &instance) && instance < w->scan_latest;
}

/* Returns whether nothing more will be written to the file at path. That is
 * the case when its container has a later instance, its instance terminated,
 * or its pod ended. */
static bool file_finished(const watcher *w, const char *path)
{
    if (outlived_at(w, path))
        return true;
    pod_identity id = { 0 };
    source_parse_path(path, &id);
    bool finished = container_finished(w, &id, path);
    pod_identity_free(&id);
    return finished;
}

static void adopt_file(watcher *w, const char *path, const struct stat *st)
{
    source *existing = find_source(w, st, path, path);

    /* (dev, ino) identifies a file only while it exists, so the path must
     * match too. The inode of a deleted rotated file can be reused by another
     * 0.log. */
    if (existing && existing->path && strcmp(existing->path, path) != 0)
        existing = nullptr;

    if (existing) {
        existing->seen = true;
        existing->outlived |= outlived_at(w, path);
        if (existing->forget_position)
            note_lift(w, existing, st);
        /* A retired source seen again at a live path was only missed for a
         * moment, so it is no longer retired. This does not apply if it is
         * excluded or closed, because then the file may be a new file on the
         * reused inode. */
        if (!existing->excluded && existing->fd >= 0) {
            existing->retired = false;
            existing->stamp   = 0;
        }

        /* Without a watch, nothing clears `eof`. Set the watch again, and
         * until then compare the size with the read offset. Do the same after
         * a failed read. */
        if (existing->fd >= 0 && (existing->wd < 0 || existing->read_failed)) {
            if (existing->wd < 0)
                existing->wd = add_watch(w, existing->path, existing);
            if ((uint64_t)st->st_size > existing->read_offset) {
                existing->maybe_more = true;
                existing->eof        = false;
            }
        }
        return;
    }

    for (unsigned k = 0; k < w->self_file_count; k++) {
        if (st->st_dev != w->self_files[k].dev || st->st_ino != w->self_files[k].ino)
            continue;
        if (!w->self_warned) {
            w->self_warned = true;
            log_warn("watcher: %s is my own output; not tailing it", path);
        }
        return;
    }

    /* Apply the filter before anything is opened. A path that cannot be
     * parsed matches no glob, so an include list excludes it. */
    filter_result verdict   = FILTER_ACCEPT;
    bool          unroutable = false;
    uint64_t      birth      = path_birth_ns(path);

    if (w->cfg.accept || w->cfg.routes_nowhere) {
        pod_identity id = { 0 };
        source_parse_path(path, &id);
        verdict = verdict_of(w, &id, &unroutable);
        pod_identity_free(&id);
    }

    /* A stop with bytes not yet delivered is read again first, once the
     * filter result is known, so that its records get the pod's metadata.
     * Until then the file stays deferred. */
    checkpoint_owed owed;
    checkpoint_kind kind =
        checkpoint_find(w->cp, st->st_dev, st->st_ino, birth, path, false, &owed);
    if (kind == CHECKPOINT_OWES) {
        if (verdict != FILTER_UNKNOWN) {
            /* The stop sets where reading starts, not the deferred entry. */
            deferred_remove(w, st->st_dev, st->st_ino);
            adopt_owing(w, path, st, birth, owed, false);
            return;
        }
        /* Keep the file in the deferred table like any other deferred file,
         * so that a deletion is counted and a decision applies to it at once
         * (watcher_deferred_count). */
        w->scan.deferred++;
        uint64_t  bytes = stop_pending(&owed, (uint64_t)st->st_size);
        deferred *d = deferred_find(w, st->st_dev, st->st_ino, path);
        if (!d)
            d = deferred_add(w, st->st_dev, st->st_ino, path, 0, false, false, false);
        if (d) {
            d->seen    = true;
            d->decided = false;
            d->owed    = bytes;
        } else {
            note_deferred_full(w, path);
        }
        return;
    }

    if (unroutable || verdict == FILTER_SUPPRESS) {
        if (unroutable)
            w->scan.unrouted++;
        else
            w->scan.collect_off++;
        /* Record that a rule skipped the file, so that if the rules change,
         * the file is read from its end and the discarded lines are not sent
         * again. */
        deferred *held = deferred_find(w, st->st_dev, st->st_ino, path);
        if (held) {
            held->seen    = true;
            held->decided = true;
        } else if (deferred_add(w, st->st_dev, st->st_ino, path, 0, false, true, false)) {
            if (unroutable)
                log_info("watcher: not reading %s: every record it could produce is discarded "
                         "by the rules",
                         path);
            else
                log_info("watcher: not reading %s: collection is turned off by the app "
                         "configuration",
                         path);
        }
        /* A skip mark replaces the position. If the position were kept, the
         * discarded lines would be sent once the rule is removed. If it were
         * deleted, a restart would send them from byte zero. */
        checkpoint_skip(w->cp, st->st_dev, st->st_ino, birth, path);
        return;
    }

    if (verdict == FILTER_REJECT) {
        w->scan.filtered++;
        deferred_remove(w, st->st_dev, st->st_ino);
        /* If the filter rejects the file at the node's first start, save its
         * start at its current end (start_position: end). Otherwise, once the
         * filter accepts it, a later scan would read it from byte zero. */
        if (!w->initial_scan_done && w->cfg.start_at_end && !checkpoint_existed(w->cp))
            hold_start(w, st, birth, (uint64_t)st->st_size, path);
        log_debug("watcher: %s excluded by a filter", path);
        return;
    }

    /* The offset where reading of this file would start if it were adopted
     * now. It is computed when the file is first seen and then kept, so that
     * deferring the file does not send an existing backlog. */
    deferred *pending  = deferred_find(w, st->st_dev, st->st_ino, path);
    uint64_t  offset;
    bool      recorded = false;
    if (pending && pending->decided) {
        /* Only lines from now on are wanted. A scan that cannot open the file
         * yet (file limit), or a restart, still starts it here. */
        offset            = (uint64_t)st->st_size;
        pending->decided  = false;
        pending->offset   = offset;
        pending->recorded = false;
        pending->seen     = true;
        if (verdict == FILTER_UNKNOWN) {
            /* Still undecided. Keep the file deferred with the mark in
             * place. */
            pending->marked = true;
        } else {
            log_info("watcher: reading %s again: the rules can deliver from it now, starting at "
                     "its end (%llu)",
                     path, (unsigned long long)offset);
            pending->marked = false;
            checkpoint_place(w->cp, st->st_dev, st->st_ino, birth, offset, path);
        }
    } else if (pending) {
        offset   = pending->offset;
        recorded = pending->recorded;
    } else if (verdict == FILTER_UNKNOWN && kind == CHECKPOINT_MARK) {
        /* The file has a skip mark and is still undecided. Keep it deferred
         * with the mark in place, so that a crash cannot leave a position for
         * a file whose records the rules discard. */
        offset = (uint64_t)st->st_size;
    } else {
        offset = initial_offset(w, st, birth, path, kind, owed.from, &recorded);
    }
    bool marked = !pending && verdict == FILTER_UNKNOWN && kind == CHECKPOINT_MARK;

    if (verdict == FILTER_UNKNOWN) {
        w->scan.deferred++;
        uint64_t unread = (uint64_t)st->st_size > offset ? (uint64_t)st->st_size - offset : 0;
        if (pending) {
            /* Its start offset is already set, when the file was first seen
             * or by the branch above for a file that a rule discarded. */
            pending->seen = true;
            pending->owed = unread;
        } else if ((pending = deferred_add(w, st->st_dev, st->st_ino, path, offset, recorded,
                                           false, false))) {
            pending->owed   = unread;
            pending->marked = marked;
            log_debug("watcher: %s waits to be decided -- its pod's metadata, or the control "
                      "plane's word on the rules -- before being tailed",
                      path);
            /* Save the start, so that a restart still finds it. */
            hold_start(w, st, birth, offset, path);
        } else {
            hold_start(w, st, birth, offset, path);
            note_deferred_full(w, path);
        }
        return;
    }

    /* The rules now route the file. Replace its skip mark with a position at
     * the offset where the file was when it was deferred. */
    if (pending && pending->marked) {
        log_info("watcher: reading %s again: the rules can deliver from it now, starting where it "
                 "was when it began to wait for them (%llu)",
                 path, (unsigned long long)offset);
        checkpoint_place(w->cp, st->st_dev, st->st_ino, birth, offset, path);
        pending->marked = false;
    }

    /* A finished file that was read to its end is not opened. Otherwise it
     * would hold a slot for as long as the kubelet keeps it, which is days for
     * a Job. A later scan opens it if it grows. The exception is a file that
     * still needs its termination record. That is a file whose record an
     * earlier run did not deliver, or a file that was never read and was
     * modified after input.termination_records was turned on (an instance
     * that could not start). */
    bool     owes_end = false;
    uint64_t instance;
    if (w->cfg.termination_records && instance_of(path, &instance))
        owes_end = checkpoint_owes_end(w->cp, st->st_dev, st->st_ino, birth) ||
                   (!recorded && stamp_ns(&st->st_mtim) >= checkpoint_ends_since(w->cp));
    if (offset >= (uint64_t)st->st_size && file_finished(w, path) && !owes_end) {
        if (!recorded)
            hold_start(w, st, birth, offset, path);
        return;
    }

    if (w->count >= w->cfg.max_open_files) {
        hold_start(w, st, birth, offset, path);
        note_limit(w, path);
        return;
    }

    bool    failed;
    source *src = start_source(w, path, st, offset, recorded, false, &failed);
    if (!src) {
        if (failed)
            hold_start(w, st, birth, offset, path);
        return;
    }
    src->outlived = outlived_at(w, path);
    src->end_owed = w->cfg.termination_records && instance_of(path, &instance);
    char who[SOURCE_DESCRIBE_MAX];
    log_debug("watcher: tailing %s from offset %llu (%s)", source_describe(src, who, sizeof who),
              (unsigned long long)offset, path);
}

/* ---------------------------------------------------------------- scan -- */

static bool entry_is_dir(const char *parent, const char *name, unsigned char type, char *path,
                         size_t path_cap)
{
    if (snprintf(path, path_cap, "%s/%s", parent, name) >= (int)path_cap)
        return false;
    if (type == DT_DIR)
        return true;
    if (type != DT_UNKNOWN && type != DT_LNK)
        return false;

    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool is_current_log(const char *name)
{
    /* Match only names that end in ".log". This excludes the kubelet's
     * rotated "0.log.20260821-120000" files and their compressed "*.gz"
     * copies. */
    size_t n = strlen(name);
    return n > 4 && memcmp(name + n - 4, ".log", 4) == 0;
}

/* Writes into `out` the name that a rotated file had before the kubelet
 * appended its timestamp. Returns false if the name has no such suffix. A
 * rotated file has the pod identity of its original log. source_parse_path
 * rejects rotated names on purpose. */
static bool unrotated_name(const char *path, char *out, size_t cap)
{
    /* Search only the file's own name, not the whole path. A pod may be
     * called x.log.y, and then the first ".log." in the path is in its
     * directory name. */
    const char *slash = strrchr(path, '/');
    const char *dot   = strstr(slash ? slash + 1 : path, ".log.");
    if (!dot)
        return false;
    size_t keep = (size_t)(dot - path) + 4;
    if (keep >= cap)
        return false;
    memcpy(out, path, keep);
    out[keep] = '\0';
    return true;
}

/* Gives a rotated file the pod identity of its original log. Without it, no
 * rule that names a namespace, pod or container routes its records, and Loki
 * drops them. */
static void adopt_identity_of_the_log_it_was(source *src, const char *path)
{
    if (src->pod.namespace_)
        return; /* the path parsed after all */
    char base[PATH_MAX];
    if (!unrotated_name(path, base, sizeof(base)))
        return;
    pod_identity id = { 0 };
    if (!source_parse_path(base, &id))
        return;
    pod_identity_free(&src->pod);
    src->pod = id;
}

/* Returns whether the name is a plain rotated log such as
 * "0.log.20260821-120000", with only digits and dashes after ".log.". The
 * exact form is checked, so that the kubelet's "0.log.<timestamp>.tmp" (a gzip
 * file being written) is never sent as log lines. */
static bool is_rotated_log(const char *name)
{
    const char *dot = strstr(name, ".log.");
    if (!dot || dot[5] == '\0')
        return false;
    for (const char *p = dot + 5; *p; p++)
        if (!((*p >= '0' && *p <= '9') || *p == '-'))
            return false;
    return true;
}

static uint64_t rotation_stamp(const char *path);

/* Returns the filter result for a rotated file's container, found from the
 * name of its original log. Sets *unroutable if the routes discard every
 * record (see verdict_of). */
static filter_result rotated_verdict(watcher *w, const char *path, bool *unroutable)
{
    char         base[PATH_MAX];
    pod_identity id = { 0 };
    if (unrotated_name(path, base, sizeof(base)))
        source_parse_path(base, &id);
    filter_result verdict = verdict_of(w, &id, unroutable);
    pod_identity_free(&id);
    return verdict;
}

/* Helper for adopt_rotated. Returns false if the file is being read or needs
 * nothing. Returns true if the file must stay deferred until the filter
 * result is known, and sets *owed_bytes to the bytes not yet delivered. */
static bool rotated_waits(watcher *w, const char *path, const struct stat *st,
                          uint64_t *owed_bytes)
{
    source *held = find_source(w, st, path, nullptr);
    if (held) {
        /* The file is already read through an open descriptor. Its rotated
         * name sets its order among the rotated files, and its position is
         * saved under this name from now on. */
        if (held->fd >= 0) {
            held->stamp = rotation_stamp(path);
            if (!held->compressed)
                checkpoint_moved(w->cp, held->dev, held->ino, held->birth_ns, path);
        }
        return false;
    }

    uint64_t birth = path_birth_ns(path);

    /* Handle a stop with bytes not yet delivered as for a live file. */
    checkpoint_owed owed;
    checkpoint_kind kind = checkpoint_find(w->cp, st->st_dev, st->st_ino, birth, path, true, &owed);
    if (kind == CHECKPOINT_OWES) {
        bool unroutable;
        if (rotated_verdict(w, path, &unroutable) != FILTER_UNKNOWN) {
            adopt_owing(w, path, st, birth, owed, true);
            return false;
        }
        *owed_bytes = stop_pending(&owed, (uint64_t)st->st_size);
        return true;
    }

    /* A skip mark instead of a position. Nothing in this file is to be
     * delivered. */
    if (kind == CHECKPOINT_MARK)
        return false;

    uint64_t offset = owed.from;
    bool     named  = kind == CHECKPOINT_POSITION;
    if (!named) {
        /* There is no entry. If the positions file records drained rotated
         * files, this file was never read, because the agent was down across
         * two rotations. Then it is read from the start. Otherwise (a new
         * node, or positions from an older version), reading it would send
         * every rotated file again, so it gets a skip mark. This applies only
         * at the first scan, and not when the positions file could not be
         * read. In that case sending the files again is the cost. */
        if (!w->initial_scan_done && !checkpoint_unknown(w->cp) &&
            (!checkpoint_existed(w->cp) || !checkpoint_records_drained(w->cp))) {
            checkpoint_skip(w->cp, st->st_dev, st->st_ino, birth, path);
            return false;
        }
    }
    bool no_positions = !named && !w->initial_scan_done && checkpoint_unknown(w->cp);
    /* Nothing to deliver. The collector drops the position together with the
     * file. */
    if (offset >= (uint64_t)st->st_size)
        return false;

    bool          unroutable;
    filter_result verdict = rotated_verdict(w, path, &unroutable);
    if (unroutable || verdict == FILTER_SUPPRESS) {
        checkpoint_skip(w->cp, st->st_dev, st->st_ino, birth, path);
        return false;
    }
    if (verdict == FILTER_UNKNOWN) {
        *owed_bytes = (uint64_t)st->st_size - offset;
        return true;
    }
    if (verdict != FILTER_ACCEPT)
        return false;

    if (!named)
        log_info("watcher: %s was never read -- rotated away while nothing was watching; "
                 "reading it from the start",
                 path);

    if (w->count >= w->cfg.max_open_files) {
        note_limit(w, path);
        return false;
    }

    bool        failed;
    struct stat opened;
    int         fd  = open_found(w, path, st, &opened, false, &failed);
    source     *src = fd < 0 ? nullptr
                             : start_on(w, path, st, fd, file_birth_ns(fd),
                                        (uint64_t)opened.st_size, offset, named, true, false);
    if (!src)
        return false;
    retire(src, false, now_mono_ms());
    offset        = src->read_offset;
    uint64_t left = (uint64_t)st->st_size > offset ? (uint64_t)st->st_size - offset : 0;
    metric_inc(w->m.rotated_files[ROTATED_PLAIN]);
    metric_add(w->m.rotated_bytes[ROTATED_PLAIN], left);
    if (no_positions)
        read_again_from_start(w, REREAD_NO_POSITIONS, (uint64_t)st->st_size);
    log_info("watcher: draining %s from offset %llu: it rotated with %llu byte(s) still owed",
             path, (unsigned long long)offset, (unsigned long long)left);
    return false;
}

/* Returns the deferred entry for a rotated log. That is its own entry, or the
 * entry of its live log under the old name (same inode). The name must match
 * too, because the inode may be reused. */
static deferred *deferred_find_rotated(watcher *w, const struct stat *st, const char *path)
{
    char base[PATH_MAX];
    bool has_base = unrotated_name(path, base, sizeof(base));
    for (uint32_t i = 0; i < w->deferred_count; i++) {
        deferred *d = &w->deferred_files[i];
        if (d->dev != st->st_dev || d->ino != st->st_ino || !d->path)
            continue;
        if (strcmp(d->path, path) == 0 || (has_base && strcmp(d->path, base) == 0))
            return d;
    }
    return nullptr;
}

/* Adopts a rotated file that has undelivered bytes, or no entry, as a retired
 * file. The file is read to its end, kept open for the linger time, and
 * closed. The filter and the rules are applied as for its 0.log. An excluded
 * file keeps its position, and a file whose records the rules discard gets a
 * skip mark. */
static void adopt_rotated(watcher *w, const char *path, const struct stat *st)
{
    uint64_t  owed = 0;
    bool      waits = rotated_waits(w, path, st, &owed);
    deferred *d     = deferred_find_rotated(w, st, path);
    if (!waits) {
        /* The file is being read, or has nothing to deliver. Nothing is lost
         * if it is deleted. */
        if (d && !d->decided)
            deferred_drop_at(w, (uint32_t)(d - w->deferred_files));
        return;
    }
    w->scan.deferred++;
    if (d && strcmp(d->path, path) != 0) {
        char *copy = strdup(path);
        if (!copy)
            return;
        free(d->path);
        d->path = copy;
        w->deferred_rotated += !d->rotated;
        d->rotated = true;
    }
    if (!d)
        d = deferred_add(w, st->st_dev, st->st_ino, path, 0, false, false, true);
    if (d) {
        d->seen    = true;
        d->decided = false;
        d->owed    = owed;
    }
}

/* --------------------------------------- the kubelet's compressed copies -- */

/* Returns whether the name is a compressed rotated log such as
 * "0.log.20260821-120000.gz". The kubelet compresses a rotated file at the
 * next rotation and deletes the plain file. A copy is read only for the bytes
 * after its position. checkpoint_gc() moves a position to the copy, or the
 * first scan after a start sets one at byte zero (checkpoint_copy_found). A
 * copy that was read, or is not wanted, keeps a skip mark. */
static bool is_compressed_rotation(const char *name)
{
    size_t n = strlen(name);
    char   stem[NAME_MAX + 1];
    if (n < 4 || n - 3 >= sizeof(stem) || strcmp(name + n - 3, ".gz") != 0)
        return false;
    memcpy(stem, name, n - 3);
    stem[n - 3] = '\0';
    return is_rotated_log(stem);
}

/* Far larger than any rotated file the kubelet makes. It limits how much one
 * decompressed copy can write to the disk that holds the positions. */
static constexpr uint64_t DECOMPRESSED_MAX = 4ull << 30;

typedef struct {
    int      fd;
    uint64_t at;
    int      err;
} decompressing;

static bool write_decompressed(void *ud, const unsigned char *p, size_t n)
{
    decompressing *d = ud;
    while (n) {
        ssize_t put = pwrite(d->fd, p, n, (off_t)d->at);
        if (put < 0) {
            if (errno == EINTR)
                continue;
            d->err = errno;
            return false;
        }
        p += put;
        n -= (size_t)put;
        d->at += (uint64_t)put;
    }
    return d->at < DECOMPRESSED_MAX;
}

/* Decompresses `gz` into an unlinked file next to the positions file (on the
 * node's disk, written only by the agent) and returns its descriptor. The
 * file is then read like a plain file. Returns -1 with *err set on failure, or
 * -1 with *err 0 when there is nothing to decompress. For a copy that is
 * damaged part way, the file holds the data decompressed up to the damage. */
static int decompressed_copy(watcher *w, int gz, const struct stat *st, const char *path,
                             int *err)
{
    *err            = 0;
    const char *dir = w->cp ? checkpoint_dir(w->cp) : nullptr;
    if (!dir || st->st_size <= 0)
        return -1;
    /* Without O_TMPFILE support, create a named file and unlink it at once. */
    int fd = open(dir, O_TMPFILE | O_RDWR | O_CLOEXEC, 0o600);
    if (fd < 0) {
        char tmp[PATH_MAX];
        if (snprintf(tmp, sizeof(tmp), "%s/.logagent-gunzip-XXXXXX", dir) >= (int)sizeof(tmp)) {
            *err = ENAMETOOLONG;
            return -1;
        }
        fd = mkostemp(tmp, O_CLOEXEC);
        if (fd < 0) {
            *err = errno;
            log_warn("watcher: cannot make a file in %s to decompress %s into: %s; trying again "
                     "in a minute",
                     dir, path, strerror(*err));
            return -1;
        }
        unlink(tmp);
    }
    void *map = mmap(nullptr, (size_t)st->st_size, PROT_READ, MAP_PRIVATE, gz, 0);
    if (map == MAP_FAILED) {
        *err = errno;
        log_warn("watcher: cannot map %s: %s; trying again in a minute", path, strerror(*err));
        close(fd);
        return -1;
    }
    decompressing d  = { .fd = fd };
    gunzip_status st_ = gunzip(map, (size_t)st->st_size, write_decompressed, &d, nullptr);
    munmap(map, (size_t)st->st_size);
    if (d.err) {
        *err = d.err;
        log_warn("watcher: cannot decompress %s into %s: %s; trying again in a minute", path, dir,
                 strerror(d.err));
        close(fd);
        return -1;
    }
    if (st_ != GUNZIP_OK)
        log_warn("watcher: %s is %s after %llu byte(s); reading what it holds up to there", path,
                 st_ == GUNZIP_STOPPED ? "too large" : gunzip_status_name(st_),
                 (unsigned long long)d.at);
    return fd;
}

/* Returns the decompressed length of `gz`, read from its trailer (the length
 * of the single member modulo 4 GiB). Never returns less than the file size,
 * because a smaller trailer value means the length is over 4 GiB. */
static uint64_t decoded_length(int gz, const struct stat *st)
{
    unsigned char tail[4];
    uint64_t      len = 0;
    if (st->st_size >= 18 &&
        pread(gz, tail, sizeof(tail), st->st_size - 4) == (ssize_t)sizeof(tail))
        len = (uint32_t)tail[0] | (uint32_t)tail[1] << 8 | (uint32_t)tail[2] << 16 |
              (uint32_t)tail[3] << 24;
    return len > (uint64_t)st->st_size ? len : (uint64_t)st->st_size;
}

/* Returns the size of the decompressed copies being read, which are stored
 * next to the positions file. */
static uint64_t decoded_held(const watcher *w)
{
    uint64_t    held = 0;
    struct stat st;
    for (uint32_t i = 0; i < w->count; i++) {
        const source *src = w->sources[i];
        if (src->compressed && src->fd >= 0 && fstat(src->fd, &st) == 0)
            held += (uint64_t)st.st_size;
    }
    return held;
}

/* Returns the failure of the last attempt to decompress the copy `st`, or
 * nullptr. */
static copy_failure *copy_failure_of(watcher *w, const struct stat *st)
{
    for (uint32_t i = 0; i < w->copy_failed_count; i++)
        if (w->copy_failed[i].dev == st->st_dev && w->copy_failed[i].ino == st->st_ino)
            return &w->copy_failed[i];
    return nullptr;
}

/* Records a failed attempt to decompress `st`. When the table is full, it
 * replaces the oldest entry. */
static void copy_failed(watcher *w, const struct stat *st, int err)
{
    copy_failure *f = copy_failure_of(w, st);
    if (!f && w->copy_failed_count < COPY_FAILURES_MAX)
        f = &w->copy_failed[w->copy_failed_count++];
    if (!f) {
        f = &w->copy_failed[0];
        for (uint32_t i = 1; i < w->copy_failed_count; i++)
            if (w->copy_failed[i].at_ms < f->at_ms)
                f = &w->copy_failed[i];
    }
    *f = (copy_failure){ .dev   = st->st_dev,
                         .ino   = st->st_ino,
                         .at_ms = now_mono_ms(),
                         .cause = file_error_of(err) };
    open_refused(w, err);
}

/* Clears the failure of the copy `st` after it decompressed. */
static void copy_decompressed(watcher *w, const struct stat *st)
{
    copy_failure *f = copy_failure_of(w, st);
    if (f)
        *f = w->copy_failed[--w->copy_failed_count];
}

/* Adopts a compressed rotated file that has an entry. The bytes after its
 * position are read from the decompressed data. The undelivered bytes of a
 * stop are handled as for a plain rotated file (adopt_owing()). */
static void adopt_compressed(watcher *w, const char *path, const struct stat *st)
{
    if (find_source(w, st, path, nullptr))
        return;
    uint64_t birth = path_birth_ns(path);
    /* At a directory's first scan, add an entry for a copy that has none. */
    if (w->scan_first_look)
        checkpoint_copy_found(w->cp, st->st_dev, st->st_ino, birth, path);
    checkpoint_owed owed;
    checkpoint_kind kind = checkpoint_find(w->cp, st->st_dev, st->st_ino, birth, path, true, &owed);
    bool            stopped = kind == CHECKPOINT_OWES;
    uint64_t        offset  = owed.from;
    if (!stopped && kind != CHECKPOINT_POSITION)
        return;

    bool          unroutable;
    filter_result verdict = rotated_verdict(w, path, &unroutable);
    if (stopped) {
        if (verdict == FILTER_UNKNOWN)
            return; /* the next scan checks again */
    } else if (unroutable || verdict == FILTER_SUPPRESS) {
        checkpoint_skip(w->cp, st->st_dev, st->st_ino, birth, path);
        return;
    } else if (verdict != FILTER_ACCEPT) {
        return; /* the next scan checks again */
    }
    if (w->count >= w->cfg.max_open_files) {
        note_limit(w, path);
        return;
    }
    const copy_failure *failed = copy_failure_of(w, st);
    if (failed && now_mono_ms() - failed->at_ms < COPY_RETRY_MS) {
        w->scan.unopened[failed->cause]++;
        return;
    }

    bool        open_failed;
    struct stat opened;
    int         gz = open_found(w, path, st, &opened, false, &open_failed);
    if (gz < 0)
        return;
    /* Decompressed copies plus deleted files kept open stay within
     * max_deleted_bytes. Above that, the copy is left for a later scan. One
     * copy is always read, regardless of its size. */
    uint64_t in_use = decoded_held(w);
    if (w->cfg.max_deleted_bytes && in_use &&
        in_use + deleted_held(w) + decoded_length(gz, &opened) > w->cfg.max_deleted_bytes) {
        close(gz);
        w->scan.copies_waiting++;
        return;
    }
    uint64_t born = file_birth_ns(gz);
    int      err;
    int      fd = decompressed_copy(w, gz, &opened, path, &err);
    close(gz);
    if (fd < 0 && err) {
        copy_failed(w, st, err);
        return;
    }
    copy_decompressed(w, st);
    struct stat plain;
    bool        decoded = fd >= 0 && fstat(fd, &plain) == 0;
    uint64_t    size    = decoded ? (uint64_t)plain.st_size : 0;
    if (stopped) {
        /* If the copy is shorter than the stop, only the bytes it has are
         * delivered. */
        owed.until  = LA_MIN(owed.until, size);
        owed.resume = LA_MIN(owed.resume, size);
    }
    /* There is nothing after the position, because the copy is empty or an
     * earlier run read it to its end. Give it a skip mark like a copy that was
     * read (checkpoint_source()), or every scan would decompress it again. A
     * stop with nothing to deliver is only saved. */
    if (opened.st_size == 0 || (decoded && !stopped && size <= offset)) {
        if (fd >= 0)
            close(fd);
        checkpoint_skip(w->cp, st->st_dev, st->st_ino, birth, path);
        return;
    }
    if (!decoded) {
        if (fd >= 0)
            close(fd);
        return;
    }
    if (stopped && owed.from >= owed.until) {
        close(fd);
        checkpoint_stop(w->cp, st->st_dev, st->st_ino, birth, path, &owed);
        return;
    }

    source *src = start_on(w, path, st, fd, born, size, offset, true, true, false);
    if (!src)
        return;
    src->compressed = true;
    retire(src, false, now_mono_ms());
    offset       = src->read_offset;
    uint64_t end = stopped ? owed.until : size;
    if (stopped) {
        src->forget_position = true;
        src->stop_at         = owed.until;
        src->revive          = owed.resume != 0;
        src->revive_at       = owed.resume;
    }
    uint64_t left = end > offset ? end - offset : 0;
    metric_inc(w->m.rotated_files[ROTATED_COMPRESSED]);
    metric_add(w->m.rotated_bytes[ROTATED_COMPRESSED], left);
    if (stopped)
        log_info("watcher: reading %llu byte(s) of %s again: read before the rules stopped the "
                 "file the kubelet compressed, and not acknowledged",
                 (unsigned long long)left, path);
    else
        log_info("watcher: draining %s from offset %llu: the kubelet compressed it with %llu "
                 "byte(s) still owed",
                 path, (unsigned long long)offset, (unsigned long long)left);
}

/* ------------------------------------------------- order in a container -- */

/* The agent sends a container's files in the order they were written.
 *
 * Loki permanently rejects an entry that is older than a stream's newest
 * entry by more than its out-of-order window (an hour by default). After an
 * outage, the backlog of an earlier file would be lost if it were read
 * together with a later file. So a file is not read while an earlier file has
 * unread bytes, an open group, or unacknowledged records. Unacknowledged
 * records matter because batches complete out of order.
 *
 * Files are ordered by instance number (N in N.log), then by birth time,
 * which a rename keeps. Without birth times, rotated files come first by
 * stamp, then the live file. Within an instance, compressed copies come
 * first and are ordered by stamp, not by birth time, because a copy is
 * created after the next file. A rotated
 * file that no scan saw under a rotated name comes after the stamped ones.
 * Ties are broken by adoption order. */

/* The sort key of a file among its container's files. */
typedef struct {
    source  *src;
    size_t   dir;      /* length of its directory, which is its container */
    bool     ranked;   /* a kubelet name, so the fields below are valid */
    uint64_t instance; /* the restart count the name begins with */
    bool     copy;     /* the kubelet's compressed copy of a rotation */
    unsigned kind;     /* 0 rotated, 1 rotated to a name no scan saw, 2 live */
    uint64_t when;     /* birth time, or else the rotation stamp in its name */
} file_place;

/* Returns the stamp of a rotated name (0.log.20260821-120000) as the number
 * 20260821120000. The kubelet's stamps have a fixed width, so the numbers sort
 * in time order. */
static uint64_t rotation_stamp(const char *path)
{
    const char *slash = strrchr(path, '/');
    const char *dot   = strstr(slash ? slash + 1 : path, ".log.");
    uint64_t    v     = 0;
    for (const char *p = dot ? dot + 5 : ""; *p; p++) {
        if (*p < '0' || *p > '9')
            continue;
        if (v > (UINT64_MAX - 9) / 10)
            return UINT64_MAX;
        v = v * 10 + (uint64_t)(*p - '0');
    }
    return v;
}

/* Fills in a file's sort key from its name. order_containers() replaces
 * `when` with the birth time where there are birth times. */
static void place_of(source *src, file_place *f)
{
    const char *slash = strrchr(src->path, '/');
    *f = (file_place){ .src = src, .dir = slash ? (size_t)(slash - src->path) : 0 };
    const char *rest = source_log_instance(slash ? slash + 1 : src->path, &f->instance);
    if (!rest)
        return;
    if (*rest == '.') {
        f->when = rotation_stamp(src->path);
        f->copy = src->compressed;
    } else if (*rest != '\0') {
        return;
    } else if (!src->retired) {
        f->kind = 2;
    } else {
        f->kind = src->stamp ? 0 : 1;
        f->when = src->stamp;
    }
    f->ranked = true;
}

static bool same_container(const file_place *a, const file_place *b)
{
    return a->dir == b->dir && memcmp(a->src->path, b->src->path, a->dir) == 0;
}

/* Sorts by container, and within a container the oldest file first. Ties are
 * broken by adoption order, so the order is total. */
static int place_cmp(const void *pa, const void *pb)
{
    const file_place *a = pa, *b = pb;
    int               c = memcmp(a->src->path, b->src->path, a->dir < b->dir ? a->dir : b->dir);
    if (c != 0)
        return c;
    if (a->dir != b->dir)
        return a->dir < b->dir ? -1 : 1;
    if (a->ranked != b->ranked)
        return a->ranked ? 1 : -1;
    if (!a->ranked)
        return 0;
    if (a->instance != b->instance)
        return a->instance < b->instance ? -1 : 1;
    if (a->copy != b->copy)
        return a->copy ? -1 : 1;
    if (a->kind != b->kind)
        return a->kind < b->kind ? -1 : 1;
    if (a->when != b->when)
        return a->when < b->when ? -1 : 1;
    if (a->src->adopted != b->src->adopted)
        return a->src->adopted < b->src->adopted ? -1 : 1;
    return 0;
}

/* Returns whether the source will produce nothing more: it is read to its
 * end, has no open group, and has nothing left to emit. A finished file's
 * incomplete last line is sent at the file's end after a wait
 * (tailer_flush_eof). Other incomplete bytes are sent at close. */
static bool spent(const source *src)
{
    if (src->fd < 0 || src->excluded)
        return !tailer_has_buffered(src);
    return src->eof && !src->maybe_more && !src->join_active && !tailer_last_line_open(src);
}

/* Returns whether a later file of the same container can no longer overtake
 * this source. That is the case when the source is spent and every record it
 * emitted is acknowledged. */
static bool delivered(const source *src)
{
    return spent(src) && source_inflight(src) == 0;
}

static void set_ahead(source *src, source *ahead)
{
    if (src->ahead == ahead)
        return;
    source_ref(ahead);
    source_release(src->ahead);
    src->ahead     = ahead;
    src->told_at   = 0;
    src->told_left = 0;
}

/* Marks the files that will not be written again. A file that just became
 * finished is read to its end once more, like a file that was just
 * superseded. */
static void note_finished(watcher *w)
{
    for (uint32_t i = 0; i < w->count; i++) {
        source *src      = w->sources[i];
        bool    finished = src->superseded || src->outlived ||
                        container_finished(w, &src->pod, src->path);
        if (finished && !src->finished && !src->retired && src->fd >= 0)
            src->maybe_more = true;
        src->finished = finished;
    }
}

/* Runs after a scan. Sets each file's `ahead`, which is the latest earlier
 * file of its container that still has something to deliver. Also sets
 * whether a later instance has started. */
static void order_containers(watcher *w)
{
    if (w->count == 0)
        return;
    file_place *by = malloc(w->count * sizeof(*by));
    if (!by)
        return; /* the old order stays until the next scan */

    /* Order by birth time if every ranked file has one. On a node, either all
     * files have one or none do. */
    bool by_birth = !w->order_by_name;
    for (uint32_t i = 0; i < w->count; i++) {
        place_of(w->sources[i], &by[i]);
        if (by[i].ranked && by[i].src->birth_ns == 0)
            by_birth = false;
    }
    for (uint32_t i = 0; by_birth && i < w->count; i++) {
        if (by[i].copy)
            continue;
        by[i].kind = 0;
        by[i].when = by[i].src->birth_ns;
    }
    qsort(by, w->count, sizeof(*by), place_cmp);

    for (uint32_t i = 0, end; i < w->count; i = end) {
        for (end = i + 1; end < w->count && same_container(&by[i], &by[end]); end++)
            ;
        uint64_t latest = by[end - 1].instance; /* ranked files sort last */
        source  *owing  = nullptr;              /* latest undelivered file */
        for (uint32_t k = i; k < end; k++) {
            source *src = by[k].src;
            if (!by[k].ranked) {
                set_ahead(src, nullptr);
                src->superseded = false;
                continue;
            }
            /* A file that was just superseded is read to its end once more.
             * The next instance is not read until this file is delivered, so
             * a last line that inotify has not reported yet must be read now.
             * If the earlier read failed, the new read fails again, and for a
             * superseded file that failure counts as the file's end. */
            bool superseded = by[k].instance < latest;
            if (superseded && !src->superseded && !src->retired && src->fd >= 0)
                src->maybe_more = true;
            src->superseded = superseded;
            set_ahead(src, owing);
            if (!delivered(src))
                owing = src;
        }
    }
    free(by);
    note_finished(w);
}

/* Returns whether reading src is delayed by a file that its container wrote
 * before it. Files that are delivered are skipped, because a file with
 * nothing left to deliver does not delay other files. */
static bool held_back(source *src)
{
    while (src->ahead && delivered(src->ahead))
        set_ahead(src, src->ahead->ahead);
    return src->ahead != nullptr;
}

/* Records a directory that the scan could not read for a reason other than
 * its absence, such as the descriptor limit, memory or permissions. Its files
 * were not seen, but they are not gone. */
static void scan_failed(watcher *w, const char *dir)
{
    int err = errno;
    if (!w->scan.incomplete)
        log_warn("watcher: cannot read %s: %s; retiring nothing under it this scan", dir,
                 strerror(err));
    list_refused(w, err);
    w->scan.incomplete = true;
    if (w->scan_failed_dirs < WATCHER_FAILED_DIRS &&
        (w->scan_failed_dir[w->scan_failed_dirs] = strdup(dir)) != nullptr)
        w->scan_failed_dirs++;
    else
        w->scan.failed_all = true;
}

/* Returns whether the last scan could not read the directory of this file.
 * Only the files of unreadable directories are kept. Stopping retirement for
 * the whole node would keep every deleted file open until the file limit
 * blocks new ones. */
static bool scan_missed(const watcher *w, const char *path)
{
    if (!w->scan.incomplete)
        return false;
    if (w->scan.failed_all)
        return true;
    for (unsigned i = 0; i < w->scan_failed_dirs; i++) {
        size_t n = strlen(w->scan_failed_dir[i]);
        if (strncmp(path, w->scan_failed_dir[i], n) == 0 && path[n] == '/')
            return true;
    }
    return false;
}

/* Returns whether `dir` is `in` or is under it. */
static bool dir_within(const char *dir, const char *in)
{
    size_t n = strlen(in);
    return strncmp(dir, in, n) == 0 && (dir[n] == '\0' || dir[n] == '/');
}

/* Returns whether a scan that lists `dir` is the first to list it since the
 * start. */
static bool first_look_at(const watcher *w, const char *dir)
{
    if (!w->initial_scan_done || w->unjudged_all)
        return true;
    for (unsigned i = 0; i < w->unjudged_count; i++)
        if (dir_within(dir, w->unjudged[i]))
            return true;
    return false;
}

/* Adds `dir` to `next`, the directories not yet listed since the start,
 * unless it is already there. Returns false if the list is full or memory
 * runs out. */
static bool keep_unjudged(char **next, unsigned *n, const char *dir)
{
    for (unsigned i = 0; i < *n; i++)
        if (strcmp(next[i], dir) == 0)
            return true;
    if (*n == WATCHER_FAILED_DIRS || (next[*n] = strdup(dir)) == nullptr)
        return false;
    (*n)++;
    return true;
}

/* Runs after a scan. Of the directories not yet listed since the start, keeps
 * those that this scan did not list either. At the first scan, these are the
 * directories it could not list. */
static void note_unjudged(watcher *w)
{
    bool every = !w->initial_scan_done || w->unjudged_all;
    if (!every && w->unjudged_count == 0)
        return;
    if (w->scan.failed_all) {
        /* It is unknown which directories were listed, so all of them still
         * count as not listed. */
        if (!w->initial_scan_done)
            w->unjudged_all = true;
        return;
    }
    char    *next[WATCHER_FAILED_DIRS];
    unsigned n    = 0;
    bool     kept = true;
    for (unsigned f = 0; f < w->scan_failed_dirs && kept; f++) {
        const char *failed = w->scan_failed_dir[f];
        if (every) {
            kept = keep_unjudged(next, &n, failed);
            continue;
        }
        /* A directory not yet listed inside a failed one, or a failed one
         * inside it. */
        for (unsigned u = 0; u < w->unjudged_count && kept; u++) {
            if (dir_within(w->unjudged[u], failed))
                kept = keep_unjudged(next, &n, w->unjudged[u]);
            else if (dir_within(failed, w->unjudged[u]))
                kept = keep_unjudged(next, &n, failed);
        }
    }
    for (unsigned u = 0; u < w->unjudged_count; u++)
        free(w->unjudged[u]);
    w->unjudged_count = 0;
    w->unjudged_all   = !kept;
    if (!kept) {
        for (unsigned i = 0; i < n; i++)
            free(next[i]);
        return;
    }
    memcpy(w->unjudged, next, n * sizeof(next[0]));
    w->unjudged_count = n;
}

/* Returns a file's sort key from its name. "<n>.log" is the live file of
 * instance n, and "<n>.log.<stamp>" is a rotated file. A name without an
 * instance sorts last. */
static dir_file rank_of(const char *name, bool current, size_t at)
{
    dir_file f = {
        .instance = UINT64_MAX,
        .when     = current ? UINT64_MAX : rotation_stamp(name),
        .at       = at,
        .current  = current,
    };
    source_log_instance(name, &f.instance);
    return f;
}

static int by_written(const void *pa, const void *pb)
{
    const dir_file *a = pa, *b = pb;
    if (a->instance != b->instance)
        return a->instance < b->instance ? -1 : 1;
    if (a->when != b->when)
        return a->when < b->when ? -1 : 1;
    return (a->at > b->at) - (a->at < b->at);
}

static bool grow_scan_files(watcher *w)
{
    if (w->scan_files_cap > UINT32_MAX / 2)
        return false;
    uint32_t  cap = w->scan_files_cap ? w->scan_files_cap * 2 : 8;
    dir_file *p   = realloc(w->scan_files, (size_t)cap * sizeof(*p));
    if (!p)
        return false;
    w->scan_files     = p;
    w->scan_files_cap = cap;
    return true;
}

static void adopt_named(watcher *w, const char *dir, const char *name, bool current)
{
    bool compressed = !current && is_compressed_rotation(name);
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path))
        return;

    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return;
    /* Under any name, this shows that a file closed with unread bytes is
     * still on the node. */
    unread_seen(w, &st);
    if (current)
        adopt_file(w, path, &st);
    else if (compressed)
        adopt_compressed(w, path, &st);
    else
        adopt_rotated(w, path, &st);
}

/* Called after a directory's last entry. If the listing failed part way, the
 * remaining entries were not seen (scan_failed()). ENOENT means that the
 * directory was removed while it was read. */
static void scan_read_out(watcher *w, const char *dir, const dirread *d)
{
    if (d->error && d->error != ENOENT) {
        errno = d->error;
        scan_failed(w, dir);
    }
}

static void scan_container_dir(watcher *w, const char *dir)
{
    dirread d;
    if (!dirread_open(&d, dir)) {
        if (errno != ENOENT)
            scan_failed(w, dir);
        return;
    }

    add_watch(w, dir, nullptr);

    /* Files are adopted in write order, so that at input.max_open_files the
     * earliest file with bytes to deliver gets the slot (order_containers).
     * The latest instance is recorded, so that files of earlier instances
     * count as finished (adopt_file). */
    const char *name;
    uint32_t    count      = 0;
    bool        sorted     = true;
    /* Compressed copies are listed while a position points to a copy to
     * read, and at the first listing of the directory, when copies without a
     * position are checked. */
    w->scan_first_look     = first_look_at(w, dir);
    bool        compressed = w->scan_first_look || checkpoint_names_compressed(w->cp);
    w->scan_names.len      = 0;
    w->scan_latest       = 0;
    w->scan_latest_known = false;
    while ((name = dirread_next(&d, nullptr)) != nullptr) {
        if (name[0] == '.')
            continue;
        bool current = is_current_log(name);
        if (!current && !is_rotated_log(name) && !(compressed && is_compressed_rotation(name)))
            continue;
        uint64_t instance;
        if (current && instance_of(name, &instance) &&
            (!w->scan_latest_known || instance > w->scan_latest)) {
            w->scan_latest       = instance;
            w->scan_latest_known = true;
        }
        if (!sorted)
            continue;
        size_t at = w->scan_names.len;
        if ((count == w->scan_files_cap && !grow_scan_files(w)) ||
            buf_append(&w->scan_names, name, strlen(name) + 1) != 0) {
            sorted = false;
            continue;
        }
        w->scan_files[count++] = rank_of(name, current, at);
    }
    scan_read_out(w, dir, &d);

    if (sorted) {
        /* With no names there is no array, and qsort must not get a null
         * array. */
        if (count > 1)
            qsort(w->scan_files, count, sizeof(*w->scan_files), by_written);
        for (uint32_t i = 0; i < count; i++)
            adopt_named(w, dir, w->scan_names.p + w->scan_files[i].at, w->scan_files[i].current);
    } else {
        /* There was no memory to sort the names. The directory counts as not
         * read in this scan, so nothing under it is retired, and the next
         * scan tries again. */
        errno = ENOMEM;
        scan_failed(w, dir);
    }
    w->scan_latest_known = false;
    w->scan_first_look   = false;
    dirread_close(&d);
}

/* Lists `dir`, sets a watch on it, and calls `each` for every subdirectory.
 * Returns 0, or the error of the open (*opened false) or of the listing. */
static int scan_subdirs(watcher *w, const char *dir, void (*each)(watcher *, const char *),
                        bool *opened)
{
    dirread d;
    *opened = dirread_open(&d, dir);
    if (!*opened)
        return errno;
    add_watch(w, dir, nullptr);
    const char   *name;
    unsigned char type;
    while ((name = dirread_next(&d, &type)) != nullptr) {
        if (name[0] == '.')
            continue;
        char path[PATH_MAX];
        if (entry_is_dir(dir, name, type, path, sizeof(path)))
            each(w, path);
    }
    int err = d.error;
    dirread_close(&d);
    return err;
}

/* Scans a pod directory. A pod directory that is removed while it is
 * listed belongs to a deleted pod, so that is not a failure. */
static void scan_pod_dir(watcher *w, const char *dir)
{
    bool opened;
    int  err = scan_subdirs(w, dir, scan_container_dir, &opened);
    if (err && err != ENOENT) {
        errno = err;
        scan_failed(w, dir);
    }
}

/* Stops a file that is being read when a rule now discards every record from
 * it. Reading stops at the current offset, and the stop is saved at once, so
 * that a restart reads again only the unacknowledged part. */
static void stop_by_rule(watcher *w, source *src)
{
    retire(src, true, now_mono_ms());
    src->forget_position = true;
    src->stop_at         = src->read_offset;
    src->revive          = false;
    checkpoint_stopped(w, src);
}

/* Writes the decisions that a restart needs at once, instead of at the next
 * interval. These are a file stopped by the rules, or a file allowed again.
 * Without them, a restart would lose lines or send them again. Such decisions
 * are rare, and a scan writes once. */
static void flush_decisions(watcher *w)
{
    if (checkpoint_urgent(w->cp))
        (void)checkpoint_flush(w->cp); /* a failure is counted and logged */
}

void watcher_scan(watcher *w)
{
    /* At shutdown no new files are adopted. See watcher_drain_begin(). */
    if (w->draining)
        return;
    metric_inc(w->m.scans);

    for (uint32_t i = 0; i < w->count; i++)
        w->sources[i]->seen = false;
    for (uint32_t i = 0; i < w->deferred_count; i++)
        w->deferred_files[i].seen = false;
    for (uint32_t i = 0; i < w->unread_count; i++)
        w->unread_files[i].seen = false;
    for (size_t i = 0; i < w->watch_count; i++)
        w->watches[i].seen = false;
    memset(&w->scan, 0, sizeof(w->scan));
    for (unsigned i = 0; i < w->scan_failed_dirs; i++)
        free(w->scan_failed_dir[i]);
    w->scan_failed_dirs = 0;

    /* Unlike a missing pod directory, a missing root means that every log on
     * the node is missing, so it counts as a failure. If the root is read only
     * part way, the pods after the failure are not seen. */
    bool opened;
    int  err = scan_subdirs(w, w->cfg.pods_dir, scan_pod_dir, &opened);
    if (err) {
        if (!opened)
            log_warn("watcher: cannot open %s: %s", w->cfg.pods_dir, strerror(err));
        else
            log_warn("watcher: cannot read %s: %s; retiring nothing this scan", w->cfg.pods_dir,
                     strerror(err));
        list_refused(w, err);
        w->scan.incomplete = true;
        w->scan.failed_all = true;
    }
    if (!w->scan.incomplete)
        sweep_dir_watches(w);

    /* A file that the scan did not find was renamed or deleted. Retire it, and
     * keep reading through its descriptor. Skip files in directories that the
     * scan could not read, or a whole unreadable directory would be closed and
     * reopened from checkpoints. */
    for (uint32_t i = 0; i < w->count; i++) {
        source *src = w->sources[i];
        if (src->seen || src->retired || scan_missed(w, src->path))
            continue;
        retire(src, false, now_mono_ms());
        char who[SOURCE_DESCRIBE_MAX];
        log_debug("watcher: %s rotated away at offset %llu, draining what is left (%s)",
                  source_describe(src, who, sizeof who), (unsigned long long)src->read_offset,
                  src->path);
    }

    /* A filter or rule can start to reject a file that is being read, for
     * example after an annotation edit, a pod cache update or a pushed
     * override. Such a file is retired. The check skips a stopped file, a file
     * that delivers the pending bytes of a stop (note_lift()), and a file that
     * the scan could not see. */
    if (w->cfg.accept || w->cfg.routes_nowhere) {
        for (uint32_t i = 0; i < w->count; i++) {
            source *src = w->sources[i];
            if (src->excluded || src->forget_position || src->fd < 0 ||
                (!src->seen && !src->retired))
                continue;

            bool          unroutable;
            filter_result v = verdict_of(w, &src->pod, &unroutable);
            if (unroutable || v == FILTER_SUPPRESS) {
                log_info(unroutable ? "watcher: every record from %s is discarded by the rules, "
                                      "stopping it"
                                    : "watcher: collection for %s is turned off by the app "
                                      "configuration, stopping it",
                         src->path);
                stop_by_rule(w, src);
                metric_inc(unroutable ? w->m.retired_unrouted : w->m.retired_collect);
                continue;
            }
            if (v != FILTER_REJECT)
                continue;
            log_info("watcher: %s no longer passes the input filter, stopping it", src->path);
            retire(src, true, now_mono_ms());
            metric_inc(w->m.retired_by_filter);
        }
    }

    /* Drop the deferred and unread entries of files that are gone, unless the
     * scan only missed them. */
    deferred_sweep(w);
    unread_sweep(w);

    order_containers(w);

    if (!w->scan.limit_hits)
        w->limit_warned = false;
    if (!w->scan.deferred_full)
        w->deferred_full_warned = false;
    if (w->scan.copies_waiting && !w->copies_waiting_said)
        log_info("watcher: %u compressed cop%s wait%s to be read: what the copies being read "
                 "decoded into, with the deleted files held open, is at input.max_deleted_bytes "
                 "(%llu)",
                 w->scan.copies_waiting, w->scan.copies_waiting == 1 ? "y" : "ies",
                 w->scan.copies_waiting == 1 ? "s" : "", (unsigned long long)w->cfg.max_deleted_bytes);
    w->copies_waiting_said = w->scan.copies_waiting != 0;
    flush_decisions(w);

    note_unjudged(w);
    w->initial_scan_done = true;
    metric_set(w->m.files_open, w->count);
    metric_set(w->m.filtered, w->scan.filtered);
    metric_set(w->m.unrouted, w->scan.unrouted);
    metric_set(w->m.collect_off, w->scan.collect_off);
    /* Count only undecided files, whose decision needs pod metadata or final
     * rules. A file that stays here shows a stuck filter. Files that the rules
     * discard have their own gauge. */
    metric_set(w->m.deferred, w->scan.deferred);

    /* These are gauges, valid until the next scan. A window over the counters
     * would read zero between scans that are far apart, while files stay
     * unread. */
    metric_set(w->m.over_limit, w->scan.limit_hits);
    for (unsigned c = 0; c < FILE_ERR_CAUSES; c++) {
        metric_set(w->m.unopened[c], w->scan.unopened[c]);
        metric_set(w->m.unlisted[c], w->scan.unlisted[c]);
    }
    for (unsigned c = 0; c < WATCH_ERR_CAUSES; c++)
        metric_set(w->m.unwatched[c], w->scan.unwatched[c]);
}

/* ------------------------------------------------------------- inotify -- */

static void handle_event(watcher *w, const struct inotify_event *e)
{
    metric_inc(w->m.inotify_events);

    /* The queue overflowed and events were lost (wd == -1). Any file may have
     * grown and any directory may have changed, so treat everything as
     * stale. */
    if (e->mask & IN_Q_OVERFLOW) {
        metric_inc(w->m.inotify_overflows);
        log_warn("inotify: the event queue overflowed; rescanning everything");
        w->rescan_pending = true;
        for (uint32_t i = 0; i < w->count; i++) {
            w->sources[i]->maybe_more = true;
            w->sources[i]->eof        = false;
        }
        return;
    }

    if (e->mask & (IN_IGNORED | IN_UNMOUNT)) {
        watch_entry *slot = watch_find(w, e->wd);
        if (slot) {
            if (slot->kind == WATCH_FILE && slot->src)
                slot->src->wd = -1;
            watch_erase(w, slot);
        }
        return;
    }

    const watch_entry *slot = watch_find(w, e->wd);
    if (!slot || slot->kind == WATCH_NONE)
        return;

    if (slot->kind == WATCH_FILE) {
        if (slot->src && (e->mask & IN_MODIFY)) {
            slot->src->maybe_more = true;
            slot->src->eof        = false;
        }
        return;
    }

    if (e->mask & DIR_WATCH_MASK)
        w->rescan_pending = true;
}

/* Reads everything the kernel has queued about files and acts on it. Returns
 * whether there was anything. */
static bool read_events(watcher *w)
{
    /* Aligned, because the packed inotify_event structs are read in place. */
    _Alignas(struct inotify_event) char buffer[8192];
    bool                                any = false;

    for (;;) {
        ssize_t n = read(w->inotify_fd, buffer, sizeof(buffer));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return any; /* EAGAIN: the queue is empty */
        }
        if (n == 0)
            return any;
        any = true;

        for (char *p = buffer; p < buffer + n;) {
            const struct inotify_event *e = (const struct inotify_event *)(void *)p;
            handle_event(w, e);
            p += sizeof(*e) + e->len;
        }

        /* The kernel fills the buffer with whole events while the next one
         * fits. So a read that left room for the largest event emptied the
         * queue. Skip the extra read, which would cost a system call per line
         * on a quiet node. */
        if ((size_t)n + sizeof(struct inotify_event) + NAME_MAX + 1 <= sizeof(buffer))
            return any;
    }
}

/* Called when something was written, created or renamed under the tree.
 *
 * Events are read at once, so occasional lines and short bursts are read
 * immediately. But when WATCHER_HOLD_AFTER reads in a row each come within
 * read_interval of the previous one, the writing is steady, and each line
 * would cost a wakeup, three system calls and a file switch. The descriptor
 * is then removed from the loop, because inotify would still wake the agent
 * on every write if it stayed. hold_timer then reads the queue once per
 * interval and finds runs of lines per file. An interval with nothing queued
 * ends the hold. So a line is read at most one interval late. Only the
 * reading of the event queue is postponed, and no lines are buffered. An
 * overflow rescans everything, so the interval is capped at a second. */
static void on_inotify(void *ud, uint32_t events)
{
    watcher *w   = ud;
    uint64_t now = loop_now_ms(w->loop);
    uint64_t gap = w->cfg.read_interval_ms;
    (void)events;

    (void)read_events(w);

    bool quick        = gap && w->events_read_ms && now - w->events_read_ms < gap;
    w->quick_looks    = quick ? w->quick_looks + 1 : 0;
    w->events_read_ms = now;

    if (w->quick_looks >= WATCHER_HOLD_AFTER && w->hold_timer &&
        loop_del_fd(w->loop, w->inotify_fd) == 0) {
        w->holding = true;
        loop_timer_set(w->loop, w->hold_timer, gap);
    }
}

/* Called when the interval ends. Reads the events queued during the
 * interval. */
static void on_hold_timer(void *ud)
{
    watcher *w = ud;
    if (!w->holding)
        return;

    bool     any = read_events(w);
    uint64_t gap = w->cfg.read_interval_ms;
    w->events_read_ms = loop_now_ms(w->loop);

    /* If files are still being written, read again after another interval.
     * Do the same if the descriptor cannot be added back to the loop, because
     * this timer is then the only way to detect writes. */
    if ((any && gap) ||
        loop_add_fd(w->loop, w->inotify_fd, EPOLLIN, on_inotify, w) != 0) {
        loop_timer_set(w->loop, w->hold_timer, gap ? gap : WATCHER_TICK_MS);
        return;
    }
    w->holding     = false;
    w->quick_looks = 0;
}

static void on_scan_timer(void *ud)
{
    watcher *w        = ud;
    w->rescan_pending = true;
}


/* ---------------------------------------------------------------- work -- */

/* Returns whether the file still needs its termination record. This applies
 * only to a live log that is read normally: not a compressed copy, not
 * excluded or stopped by a rule, and without a failed read. Its source is
 * kept until the record is emitted or can never be emitted. Its descriptor
 * is closed like that of any finished file. */
static bool end_awaited(const source *src)
{
    return src->end_owed && (src->end_gone || (src->finished && !src->retired)) &&
           !src->compressed && !src->excluded && !src->forget_position && !src->read_failed;
}

/* Arms the timer for the earliest deadline that no event triggers: a group's
 * flush timeout, a rotated file's linger, a retry after a full sink, or the
 * end of a status wait. All other work follows a write, a rename or a sink
 * response, which wake the loop anyway. With no deadline, the timer is off
 * and an idle node sleeps. */
static void arm_due(watcher *w, uint64_t now)
{
    uint64_t due = UINT64_MAX;
    for (uint32_t i = 0; i < w->count; i++) {
        const source *src = w->sources[i];
        if (src->join_active && src->join_deadline_ms < due)
            due = src->join_deadline_ms;
        if ((src->retired || src->finished) && src->fd >= 0 && !src->excluded && src->eof &&
            !src->maybe_more && src->idle_since_ms + w->cfg.rotated_linger_ms < due)
            due = src->idle_since_ms + w->cfg.rotated_linger_ms;
        if (src->fd < 0 && tailer_has_buffered(src) && now + WATCHER_TICK_MS < due)
            due = now + WATCHER_TICK_MS;
        /* The file still needs its termination record. Wake up when the
         * status wait ends, or soon to retry a full sink. */
        if (end_awaited(src) && spent(src) && !tailer_has_buffered(src)) {
            uint64_t at = src->end_wait_ms ? src->end_wait_ms + w->cfg.end_wait_ms
                                           : now + WATCHER_TICK_MS;
            if (at < due)
                due = at;
        }
    }
    if (due == UINT64_MAX) {
        loop_timer_disarm(w->loop, w->due_timer);
        return;
    }
    /* A deadline in the past is work that this pass could not do. Retry
     * after WATCHER_TICK_MS. */
    loop_timer_set(w->loop, w->due_timer, due > now ? due - now : WATCHER_TICK_MS);
}

/* Saves the file's size next to its position (checkpoint_seen). A start that
 * finds the file gone counts the part after the position as undelivered. The
 * fstat is skipped for a file that was read to its end and not written since.
 * A filtered file saves 0, because it is skipped on purpose. */
static void note_size(watcher *w, const source *src)
{
    uint64_t    size = 0;
    struct stat st;
    if (!src->excluded) {
        size = src->read_offset;
        if (!(src->eof && !src->maybe_more) && fstat(src->fd, &st) == 0 &&
            (uint64_t)st.st_size > size)
            size = (uint64_t)st.st_size;
    }
    checkpoint_seen(w->cp, src->dev, src->ino, src->birth_ns, size);
}

/* Updates the file's entry in the table that the position file is written
 * from.
 *
 * A rotated file's position follows the file while it has unacknowledged
 * bytes, so that a restart reads them from 0.log.<timestamp>. The entry is
 * also kept after the file is drained, because a later start takes a missing
 * entry to mean that a rotated file was never read.
 *
 * A deleted file's position stays at the last confirmed byte while anything
 * is undelivered. Then a start reads the rest from the compressed copy
 * (checkpoint_gc) or counts the loss. Once everything is delivered, the entry
 * is dropped at once. Otherwise pod churn would make every flush rewrite and
 * fsync dead entries.
 *
 * A copy's position becomes a skip mark once the copy is delivered. A decided
 * stop becomes a skip mark once nothing is left to deliver
 * (checkpoint_stopped()). A file excluded by a filter keeps its position, so
 * reading resumes there if the filter changes. */
static void checkpoint_source(watcher *w, source *src)
{
    if (src->forget_position) {
        checkpoint_stopped(w, src);
    } else if ((src->retired || src->finished) && !src->excluded && src->unlinked) {
        if (delivered(src)) {
            /* The file is gone and delivered. The entry now only marks the
             * compressed copy, if there is one, as read. This is done once,
             * with the current guard, which identifies the copy. A file that
             * has no entry yet gets one for this. */
            if (!src->left_to_copy) {
                src->left_to_copy = true;
                if (!checkpoint_update_kept(w->cp, src))
                    checkpoint_update(w->cp, src);
                (void)checkpoint_leave_to_copy(w->cp, src->dev, src->ino, src->birth_ns);
            }
        } else {
            (void)checkpoint_update_kept(w->cp, src);
            if (src->fd >= 0)
                note_size(w, src);
        }
    } else if (src->compressed && src->fd < 0 && !src->excluded && !src->read_failed &&
               delivered(src)) {
        /* A copy that was read to its end and delivered gets a skip mark
         * while it is on the node, so that no start reads it again. */
        checkpoint_skip(w->cp, src->dev, src->ino, src->birth_ns, src->path);
    } else if (src->fd < 0) {
        /* The file is closed and its entry is saved (reap()). From now on the
         * entry is only updated, never created. If it were created again after
         * the collector removed it, it would match the next file that gets
         * this inode at this name. */
        (void)checkpoint_update_kept(w->cp, src);
    } else if (src->retired && !src->excluded) {
        /* Keep the entry after the file is drained too, because adopt_rotated
         * reads a rotated file with no entry from byte zero. The birth time
         * distinguishes a reused inode. */
        if (!checkpoint_update_kept(w->cp, src))
            checkpoint_update(w->cp, src);
        note_size(w, src);
    } else {
        checkpoint_update(w->cp, src);
        note_size(w, src);
    }
}

/* Saves the entry for a file that the rules stopped. While anything read
 * before the stop is unacknowledged (in flight, buffered, or not yet read
 * again), the entry is a stop. It holds the bytes from the position to the
 * stop, which are still to be delivered, and the offset where reading
 * resumes if the rules allow it. After that, the entry becomes a position at
 * the resume offset, or a skip mark. */
static void checkpoint_stopped(watcher *w, source *src)
{
    bool done = src->fd < 0 && !tailer_has_buffered(src) && source_inflight(src) == 0;
    checkpoint_owed owed = {
        .from   = done ? src->stop_at : src->safe_offset,
        .until  = src->stop_at,
        .resume = src->revive ? src->revive_at : 0,
    };
    checkpoint_stop(w->cp, src->dev, src->ino, src->birth_ns, src->path, &owed);
    /* Save a guard, because a start that finds the file rotated and deleted
     * may have to read the pending bytes from a compressed copy. */
    checkpoint_take_guard(w->cp, src);
}

/* What happened to a file that a scan did not find at its name. */
typedef enum { GONE_NOT, GONE_ROTATED, GONE_DELETED } gone_how;

/* Returns whether the file was renamed or deleted, for the termination
 * record. After a rotation, the instance keeps writing to a new file. A
 * deleted log, removed with its pod, is the instance's last file. Deleted
 * means that no name and no link is left. A file still at its name was only
 * missed by the scan. */
static gone_how how_gone(source *src)
{
    if (src->end_gone)
        return GONE_DELETED;
    struct stat at;
    if (lstat(src->path, &at) == 0)
        return at.st_dev == src->dev && at.st_ino == src->ino ? GONE_NOT : GONE_ROTATED;
    if (errno != ENOENT)
        return GONE_NOT;
    if (src->fd >= 0 && !src->unlinked)
        return GONE_ROTATED;
    src->end_gone = true;
    return GONE_DELETED;
}

/* Emits the termination record (input.termination_records) once. This
 * happens when a finished file is read to its end, nothing is left to emit,
 * and the pod's status shows how the instance ended. The agent waits up to
 * end_wait_ms for an unknown status. If the status can never be known, no
 * record is emitted. */
static void say_end(watcher *w, source *src, uint64_t now)
{
    if (!src->end_owed)
        return;
    if (src->compressed || src->forget_position || (src->retired && src->excluded)) {
        src->end_owed = false; /* not the last file, or no longer read */
        return;
    }
    if (src->retired) {
        gone_how how = how_gone(src);
        if (how == GONE_ROTATED)
            src->end_owed = false;
        if (how != GONE_DELETED)
            return;
    }
    /* A later scan reads the bytes after a failed read, and the termination
     * record comes after them. A deleted file gets no later scan, so its
     * record is counted as unknown. */
    if (src->read_failed) {
        if (src->end_gone) {
            src->end_owed = false;
            metric_inc(w->m.ends_unknown);
        }
        return;
    }
    /* A deleted log gets no more writes, regardless of the pod's status. */
    if (!(src->finished || src->end_gone) || src->excluded || !spent(src) ||
        tailer_has_buffered(src))
        return;

    uint64_t        instance;
    pod_termination end;
    pod_end_known   known = POD_END_NEVER;
    if (instance_of(src->path, &instance) && w->t.meta.terminated && src->pod.namespace_)
        known = w->t.meta.terminated(w->t.meta.ud, &src->pod, instance, &end);
    if (known == POD_END_KNOWN) {
        if (!tailer_emit_end(&w->t, src, instance, &end)) {
            src->end_wait_ms = 0; /* full sink: retried at the next tick */
            return;
        }
        src->end_owed = false;
        src->end_sent = true;
        metric_inc(w->m.ends_said);
        return;
    }
    if (!src->end_wait_ms)
        src->end_wait_ms = now ? now : 1;
    if (known == POD_END_NEVER || now - src->end_wait_ms >= w->cfg.end_wait_ms) {
        char who[SOURCE_DESCRIBE_MAX];
        log_debug("watcher: %s: its pod's status %s how the instance ended; no record of it",
                  source_describe(src, who, sizeof(who)),
                  known == POD_END_NEVER ? "will not say" : "has not said in time");
        src->end_owed = false;
        metric_inc(w->m.ends_unknown);
    }
}

/* Closes drained retired and finished files, and frees the sources whose
 * records are all acknowledged. */
static void reap(watcher *w)
{
    uint64_t now = now_mono_ms();

    for (uint32_t i = 0; i < w->count;) {
        source *src = w->sources[i];

        /* A source that reads the pending bytes of a stop and has reached the
         * stop is stopped again. */
        if (src->forget_position && !src->excluded && src->read_offset >= src->stop_at)
            retire(src, true, now);

        /* A deleted file (no links) and a renamed file can only be
         * distinguished while the descriptor is open. For a compressed copy,
         * the link count of the decompressed file means nothing. Bytes after
         * the read offset are read before the file counts as drained. */
        struct stat st;
        bool        stat_ok = false;
        if ((src->retired || src->finished) && src->fd >= 0 && fstat(src->fd, &st) == 0) {
            stat_ok       = true;
            src->unlinked = st.st_nlink == 0 && !src->compressed;
            if (!src->excluded && !src->read_failed && (uint64_t)st.st_size > src->read_offset) {
                src->maybe_more = true;
                src->eof        = false;
            }
        }

        /* A drained retired file has no next entry to close its multiline
         * group, because that line starts the next file. So the group is
         * closed now and not at the timeout, which would also count a false
         * cut. A write that races the rename opens a new group, which a later
         * pass closes. The same applies to a file that gets no more writes,
         * because the next instance's file is not read until it is done. */
        if ((src->retired || src->finished) && src->fd >= 0 && src->eof && !src->maybe_more &&
            (src->join_active || tailer_last_line_open(src)))
            tailer_flush_eof(&w->t, src);
        say_end(w, src, now);

        /* `eof` means that the last read returned nothing, not that the file
         * is done. The writer may still write after the rename, and closing
         * the file drops the watch. So a retired file stays open until it has
         * been quiet for the linger time. `maybe_more` keeps it open in the
         * pass that retired it. An excluded file is not kept open. */
        bool quiet = src->excluded || (src->eof && !src->maybe_more &&
                                       now - src->idle_since_ms >= w->cfg.rotated_linger_ms);

        /* `pending` is not checked here, or a file that ends without a
         * newline would never close. tailer_flush() emits those bytes as a
         * truncated record. A finished file is also closed once it is quiet,
         * or it would hold its slot for as long as the kubelet keeps it. */
        if ((src->retired || src->finished) && quiet && src->fd >= 0) {
            /* A deleted file loses its bytes after a failed read, and they
             * are counted as abandoned unread. For a file still on the node, a
             * later scan continues reading it, or counts the bytes then if the
             * file was deleted in between. */
            uint64_t unread = src->read_failed && stat_ok && !src->excluded
                                  ? owed_between(src, src->read_offset, (uint64_t)st.st_size)
                                  : 0;
            if (unread) {
                char who[SOURCE_DESCRIBE_MAX];
                if (src->unlinked) {
                    log_warn("watcher: closing %s, deleted, with %llu byte(s) past a read that "
                             "failed",
                             source_describe(src, who, sizeof(who)), (unsigned long long)unread);
                    metric_add(w->m.deleted_abandoned[ABANDONED_READ_FAILED], unread);
                } else {
                    unread_note(w, src, unread);
                }
            }
            tailer_flush(&w->t, src);
            /* Once a decided stop is acknowledged, its position is dropped
             * (checkpoint_source()), so that no later adoption sends the
             * stopped part again. */
            checkpoint_source(w, src);
            drop_file_watch(w, src);
            close(src->fd);
            src->fd = -1;
        }

        /* A full sink queue can refuse the flush above. The file is closed,
         * so retry here until the last entry is emitted. */
        if (src->fd < 0 && tailer_has_buffered(src))
            tailer_flush(&w->t, src);

        /* Keep the source until every record is acknowledged, so that the
         * last checkpoint is exact, and until its termination record is
         * emitted or given up (say_end). */
        if (src->fd < 0 && !tailer_has_buffered(src) && source_inflight(src) == 0 &&
            !end_awaited(src)) {
            if (src->forget_position && src->revive) {
                /* The rules allowed the file again before its last records
                 * were acknowledged. Reading resumes where the file ended at
                 * that time. */
                checkpoint_stopped(w, src);
                deferred_remove(w, src->dev, src->ino);
            } else if (src->forget_position) {
                checkpoint_stopped(w, src);
                /* The decided deferred entry stays after the source is freed,
                 * and the skip mark stays after the process exits. So if the
                 * rules allow the file again, reading starts at its end. */
                deferred *held = deferred_find(w, src->dev, src->ino, src->path);
                if (held)
                    held->decided = true;
                else
                    (void)deferred_add(w, src->dev, src->ino, src->path, 0, false, true, false);
            } else {
                checkpoint_source(w, src);
            }
            remove_source_at(w, i);
            continue;
        }
        i++;
    }
    metric_set(w->m.files_open, w->count);
}

bool watcher_work(void *ud)
{
    watcher *w = ud;

    if (w->rescan_pending) {
        w->rescan_pending = false;
        watcher_scan(w);
    }
    if (w->count == 0)
        return false;

    /* Check the files whenever the pods change, so that a termination record
     * is emitted as soon as the status is known, not at the next scan. */
    if (w->cfg.termination_records && w->t.meta.generation) {
        uint32_t gen = w->t.meta.generation(w->t.meta.ud);
        if (gen != w->end_gen) {
            w->end_gen = gen;
            note_finished(w);
        }
    }

    /* A timeout closes a group when the container stops writing. During
     * shutdown this does not apply to a file written past the drain's end,
     * because the following bytes may continue the group, and the next start
     * reads the group whole. */
    uint64_t now = now_mono_ms();
    for (uint32_t i = 0; i < w->count; i++) {
        source *src = w->sources[i];
        if (src->join_active && !(src->drain_capped && went_on_past_the_stop(src)))
            tailer_flush_expired(&w->t, src, now);
    }

    size_t budget = w->cfg.iteration_budget;
    bool   more   = false;

    w->blocked = false;

    /* Count the files that have something to read. The room downstream is
     * shared among them. */
    uint32_t waiting = 0;
    for (uint32_t i = 0; i < w->count; i++) {
        source *src  = w->sources[i];
        bool    held = held_back(src);
        waiting += !held && !(src->fd < 0 || src->excluded || (src->eof && !src->maybe_more));
    }

    /* The first file read in this pass. The next pass starts after it. */
    uint32_t first = UINT32_MAX;

    for (uint32_t i = 0; i < w->count; i++) {
        uint32_t at  = (w->cursor + i) % w->count;
        source  *src = w->sources[at];
        if (src->fd < 0 || src->excluded || (src->eof && !src->maybe_more))
            continue;
        if (held_back(src)) {
            /* Delayed by an earlier file of its container. See below. */
            w->blocked = true;
            continue;
        }
        if (budget == 0) {
            more = true;
            break;
        }
        if (first == UINT32_MAX)
            first = at;

        /* Each source gets a slice, so that one busy container cannot use the
         * whole budget. The slice is also no larger than the source's share of
         * the room downstream (tailer_share()). */
        size_t slice = LA_MIN(budget, w->cfg.read_chunk * 4);
        size_t share = tailer_share(&w->t, src, waiting);
        if (waiting)
            waiting--;
        if (slice > share)
            slice = share;
        bool blocked = false;
        size_t n       = tailer_pump(&w->t, src, slice, &blocked);
        budget -= n;
        if (n > 0)
            src->idle_since_ms = now;

        if (blocked) {
            /* Backpressure. Do not retry in a loop. The sinks, which have not
             * run yet in this turn, make room, and agent_work() calls this
             * function again after them. */
            src->maybe_more = true;
            w->blocked      = true;
            continue;
        }
        if (n == slice)
            more = true;
    }

    /* w->count > 0 is always true here, but the analyzer cannot prove it
     * through &w->t. The cursor moves past the first file read, not by one
     * slot. Otherwise the same few files after it would get the room every
     * time. */
    if (w->count > 0)
        w->cursor = ((first != UINT32_MAX ? first : w->cursor) + 1) % w->count;
    reap(w);
    flush_decisions(w);

    /* Handle the files that are delayed by an earlier file of their
     * container. A file whose delay ended after this pass skipped it needs
     * another pass. Once the earlier file is spent, its last records may sit
     * in a batch that nothing else will fill. Then notify the sinks, and
     * notify them again whenever the earlier file's read offset or in-flight
     * count changes, because a sink applies a notice to one request only.
     * When those records are released, the next pass runs. */
    bool tell = false;
    for (uint32_t i = 0; i < w->count; i++) {
        source *src = w->sources[i];
        if (!src->ahead || src->fd < 0 || src->excluded || (src->eof && !src->maybe_more))
            continue;
        if (!held_back(src)) {
            more = true;
            continue;
        }
        const source *ahead = src->ahead;
        uint32_t      left  = source_inflight(ahead);
        if (spent(ahead) && (src->told_at != ahead->read_offset + 1 || src->told_left != left)) {
            src->told_at   = ahead->read_offset + 1;
            src->told_left = left;
            tell           = true;
            log_debug("watcher: %s waits for %s, which its container wrote before it", src->path,
                      ahead->path);
        }
    }
    if (tell && w->stall)
        w->stall(w->stall_ud);
    arm_due(w, now);
    return more;
}

/* ---------------------------------------------------------- public API -- */

bool watcher_reads_pod(const watcher *w, const char *uid)
{
    for (uint32_t i = 0; i < w->count; i++) {
        const char *have = w->sources[i]->pod.pod_uid;
        if (have && strcmp(have, uid) == 0)
            return true;
    }
    return false;
}

void watcher_order_by_name(watcher *w)
{
    w->order_by_name = true;
}

/* Returns the source with this device, inode and birth time `birth_ns`, or
 * nullptr. A birth time of 0 on either side matches by inode alone. */
static const source *source_of(const watcher *w, dev_t dev, ino_t ino, uint64_t birth_ns)
{
    for (uint32_t i = 0; i < w->count; i++) {
        const source *src = w->sources[i];
        if (src->dev == dev && src->ino == ino &&
            (!birth_ns || !src->birth_ns || src->birth_ns == birth_ns))
            return src;
    }
    return nullptr;
}

/* Callback for checkpoint_gc(). Returns whether a file that has no name left
 * still has a source here, with the same birth time. A closed file whose
 * source is kept for unacknowledged lines needs its position. If the
 * position moved to the compressed copy now, the copy would also be read in
 * this run, and the lines would be sent twice. */
static bool holds(void *ud, dev_t dev, ino_t ino, uint64_t birth_ns)
{
    return source_of(ud, dev, ino, birth_ns) != nullptr;
}

/* Defines a metric family with no labels and returns its only series. */
static metric *plain(const char *name, metric_kind kind, const char *help)
{
    return metrics_series(metrics_define(name, kind, help, nullptr), nullptr);
}

/* Creates one series of `f` for each of `n` label values and stores them in
 * `out`. The values come from `values`, or are the file error names if
 * `values` is null. */
static void labelled(metric **out, metric_family *f, const char *const *values, unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        out[i] = metrics_series(f, values ? values[i] : file_error_name((file_error)i));
}

watcher *watcher_new(evloop *loop, const watcher_config *cfg, checkpoint *cp, tailer_emit_fn emit,
                     void *emit_ud)
{
    watcher *w = calloc(1, sizeof(*w));
    if (!w)
        return nullptr;

    w->loop = loop;
    w->cfg  = *cfg;
    w->cp   = cp;
    /* With the setting off, clear the termination records that an earlier
     * run had not delivered yet. */
    if (!cfg->termination_records)
        checkpoint_owe_no_ends(cp);
    else
        checkpoint_ends_begin(cp, now_file_ns());

    w->pods_dir = strdup(cfg->pods_dir);
    if (!w->pods_dir) {
        free(w);
        return nullptr;
    }
    w->cfg.pods_dir = w->pods_dir;

    /* Do this before the first scan. */
    resolve_self_files(w, cfg);

    if (!tailer_init(&w->t, cfg->read_chunk, cfg->max_line_bytes, cfg->max_record_bytes, emit,
                     emit_ud)) {
        free(w->pods_dir);
        free(w);
        return nullptr;
    }
    tailer_set_workload_labels(&w->t, cfg->workload_metrics);
    if (cfg->pod_meta)
        tailer_set_pod_meta(&w->t, cfg->pod_meta, cfg->workload, cfg->workload_gen);

    w->inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (w->inotify_fd < 0) {
        log_error("inotify_init1 failed: %s", strerror(errno));
        tailer_free(&w->t);
        free(w->pods_dir);
        free(w);
        return nullptr;
    }
    if (loop_add_fd(loop, w->inotify_fd, EPOLLIN, on_inotify, w) != 0) {
        close(w->inotify_fd);
        tailer_free(&w->t);
        free(w->pods_dir);
        free(w);
        return nullptr;
    }

    w->m.files_open = plain("logagent_files_open", METRIC_GAUGE, "Log files currently tracked.");
    w->m.held_rotated = plain("logagent_files_held_after_rotation", METRIC_GAUGE,
                              "Rotated or deleted log files still held open because not "
                              "everything in them has been delivered; each keeps its bytes on "
                              "disk and counts against input.max_open_files.");
    w->m.deleted_held = plain("logagent_deleted_bytes_held", METRIC_GAUGE,
                              "Bytes of log files the kubelet has deleted that are still held "
                              "open, because not everything in them has been delivered.");
    static const char *const ABANDONED[ABANDONED_CAUSES] = {
        [ABANDONED_BUDGET] = "budget",
        [ABANDONED_READ_FAILED] = "read_failed",
        [ABANDONED_UNDECIDED] = "undecided",
        [ABANDONED_SHUTDOWN] = "shutdown",
    };
    labelled(w->m.deleted_abandoned,
             metrics_define(
                 "logagent_deleted_bytes_abandoned_total", METRIC_COUNTER,
                 "Bytes of deleted log files released unread, by cause. budget: deleted files "
                 "held open for a sink that accepts nothing exceeded input.max_deleted_bytes. "
                 "read_failed: reads of the file failed, and it was deleted with the rest unread. "
                 "undecided: it was deleted while waiting for what decides whether it is read "
                 "(its pod's metadata or the control plane's rules). shutdown: the agent stopped "
                 "before sending a deleted file in full, and no rotated copy has the rest.",
                 "cause"),
             ABANDONED, ABANDONED_CAUSES);
    w->m.unread_bytes = plain("logagent_unread_bytes", METRIC_GAUGE,
                              "Bytes written to the files being read that have not been read "
                              "yet: how far behind the agent is.");
    w->m.files_discovered = plain("logagent_files_discovered_total", METRIC_COUNTER,
                                  "Log files picked up since start.");
    w->m.files_retired = plain("logagent_files_retired_total", METRIC_COUNTER,
                               "Log files finished with and closed.");
    w->m.ends_said = plain("logagent_termination_records_total", METRIC_COUNTER,
                           "Records made at the end of a container instance's log of how the "
                           "instance ended (input.termination_records).");
    w->m.ends_unknown = plain("logagent_termination_records_unknown_total", METRIC_COUNTER,
                              "Logs of ended container instances that got no such record: the "
                              "pod's status did not say how the instance ended, in time or at "
                              "all.");
    w->m.scans = plain("logagent_scans_total", METRIC_COUNTER, "Full tree rescans.");
    w->m.inotify_events =
        plain("logagent_inotify_events_total", METRIC_COUNTER, "inotify events processed.");
    w->m.inotify_overflows =
        plain("logagent_inotify_overflows_total", METRIC_COUNTER,
              "Times the kernel's inotify event queue was full and dropped events. The agent "
              "then checks every file again, so nothing is missed, only read later. A count that "
              "keeps rising means the queue (fs.inotify.max_queued_events) is too short for what "
              "the node writes.");
    w->m.inotify_watches = plain("logagent_inotify_watches", METRIC_GAUGE,
                                 "inotify watches held: one for each directory of pod logs and "
                                 "one for each file being read. The kernel's limit, "
                                 "fs.inotify.max_user_watches, is on all of a user's processes "
                                 "together.");
    labelled(w->m.open_errors,
             metrics_define(
                 "logagent_file_open_errors_total", METRIC_COUNTER,
                 "Log files that could not be opened, by cause. permission: the file's mode or "
                 "owner, or a security profile, blocks the agent. descriptors: the process or the "
                 "node has no file descriptors left. memory: the kernel is out of memory. io: the "
                 "disk or file system returned an error. missing: a directory on the path is "
                 "gone. no_space, read_only and other cover the remaining file errors; the log "
                 "names the file and the error. For a compressed copy, each failed attempt to "
                 "decompress it beside the positions file counts, at most once a minute.",
                 "cause"),
             nullptr, FILE_ERR_CAUSES);
    labelled(w->m.dir_errors,
             metrics_define(
                 "logagent_dir_read_errors_total", METRIC_COUNTER,
                 "Pod log directories that could not be listed, by cause, counted once per scan "
                 "that fails. Nothing under the directory is found until it can be listed again; "
                 "for input.pods_dir itself, that is every log on the node. permission: the "
                 "directory's mode or owner, or a security profile, blocks the agent. missing: "
                 "input.pods_dir does not exist (a wrong path, or the host directory is not "
                 "mounted). descriptors: the process or the node has no file descriptors left. "
                 "memory: the kernel is out of memory. io: the disk or file system returned an "
                 "error. no_space, read_only and other cover the remaining file errors; the log "
                 "names the directory and the error.",
                 "cause"),
             nullptr, FILE_ERR_CAUSES);
    static const char *const WATCH_ERR[WATCH_ERR_CAUSES] = {
        [WATCH_ERR_LIMIT] = "limit",
        [WATCH_ERR_MEMORY] = "memory",
        [WATCH_ERR_PERMISSION] = "permission",
        [WATCH_ERR_OTHER] = "other",
    };
    labelled(w->m.watch_errors,
             metrics_define(
                 "logagent_watch_errors_total", METRIC_COUNTER,
                 "inotify watches that could not be set, by cause. limit: the user's "
                 "fs.inotify.max_user_watches is used up, by all processes of that user on the "
                 "node together. memory: the kernel is out of memory. permission: the directory "
                 "or file may not be read. other: the log names the path and the error.",
                 "cause"),
             WATCH_ERR, WATCH_ERR_CAUSES);
    w->m.limit_hits = plain("logagent_file_limit_hits_total", METRIC_COUNTER,
                            "Files skipped because the open-file limit was reached.");

    /* Gauges of what the last scan could not do. The counters above count
     * attempts. */
    w->m.over_limit = plain("logagent_files_over_limit", METRIC_GAUGE,
                            "Log files the last scan left unopened because "
                            "input.max_open_files were open: not read until others close.");
    metric_family *unopened = metrics_define(
        "logagent_files_unreadable", METRIC_GAUGE,
        "Log files that exist but are not being read, by cause: those the last scan could not "
        "open, and compressed copies that could not be decompressed, under the causes of "
        "logagent_file_open_errors_total; and under read, open files whose last read failed.",
        "cause");
    labelled(w->m.unopened, unopened, nullptr, FILE_ERR_CAUSES);
    w->m.unread = metrics_series(unopened, "read");
    labelled(w->m.unlisted,
             metrics_define(
                 "logagent_dirs_unreadable", METRIC_GAUGE,
                 "Pod log directories the last scan could not list, by cause. Nothing under such "
                 "a directory is found meanwhile; for input.pods_dir itself, that is every log on "
                 "the node. The causes are those of logagent_dir_read_errors_total.",
                 "cause"),
             nullptr, FILE_ERR_CAUSES);
    labelled(w->m.unwatched,
             metrics_define(
                 "logagent_watches_unset", METRIC_GAUGE,
                 "Directories and files the last scan could not set an inotify watch on, by "
                 "cause. They are read once every input.scan_interval instead of as they are "
                 "written. The causes are those of logagent_watch_errors_total.",
                 "cause"),
             WATCH_ERR, WATCH_ERR_CAUSES);

    w->m.filtered = plain("logagent_files_filtered", METRIC_GAUGE,
                          "Files not opened because input.include/exclude ruled them out.");
    w->m.deferred = plain("logagent_files_deferred", METRIC_GAUGE,
                          "Files held unread until something can decide about them: the pod "
                          "metadata a filter needs, or after a restart the control plane's "
                          "rules.");
    w->m.shrinks = plain("logagent_file_shrinks_total", METRIC_COUNTER,
                         "Files that came back from a restart shorter than the position "
                         "recorded from them, so the bytes now missing had already been "
                         "delivered.");
    static const char *const REREAD_WHY[REREAD_WHYS] = { "another_file", "no_positions" };
    labelled(w->m.reread_files,
             metrics_define(
                 "logagent_files_reread_total", METRIC_COUNTER,
                 "Files read from their first byte on a node that had positions, by why their "
                 "position was not used. another_file: the position was taken from another file "
                 "than the one found, or nothing shows it was not. no_positions: the positions "
                 "file could not be read at startup.",
                 "why"),
             REREAD_WHY, REREAD_WHYS);
    labelled(w->m.reread_bytes,
             metrics_define("logagent_reread_bytes_total", METRIC_COUNTER,
                            "Bytes those files held when they were found: what of it had been "
                            "delivered before is delivered again.",
                            "why"),
             REREAD_WHY, REREAD_WHYS);
    static const char *const ROTATED_FROM[ROTATED_FROMS] = { "plain", "compressed" };
    labelled(w->m.rotated_files,
             metrics_define(
                 "logagent_rotated_files_read_total", METRIC_COUNTER,
                 "Rotated log files found with undelivered bytes and no reader, then read. They "
                 "rotated while the agent was down, or while it could not keep them open. plain: "
                 "read under the rotated name. compressed: read from the kubelet's compressed "
                 "copy.",
                 "from"),
             ROTATED_FROM, ROTATED_FROMS);
    labelled(w->m.rotated_bytes,
             metrics_define("logagent_rotated_bytes_read_total", METRIC_COUNTER,
                            "Bytes those files held past their position when they were found.",
                            "from"),
             ROTATED_FROM, ROTATED_FROMS);
    w->m.unrouted = plain("logagent_files_unrouted", METRIC_GAUGE,
                          "Files not read because the rules discard every record they could "
                          "produce.");
    w->m.retired_unrouted =
        plain("logagent_files_retired_unrouted_total", METRIC_COUNTER,
              "Files stopped after a rule change left nothing they produce routable.");
    w->m.retired_by_filter =
        plain("logagent_files_retired_by_filter_total", METRIC_COUNTER,
              "Files that stopped being tailed because a filter began to exclude them.");
    w->m.collect_off = plain("logagent_files_collect_off", METRIC_GAUGE,
                             "Files not read because a pushed collect rule turns them off.");
    w->m.retired_collect = plain("logagent_files_retired_collect_total", METRIC_COUNTER,
                                 "Files stopped because a pushed collect rule turned them off.");

    watcher_scan(w);
    w->scan_timer =
        loop_timer_add(loop, cfg->scan_interval_ms, cfg->scan_interval_ms, on_scan_timer, w);
    w->due_timer = loop_timer_new(loop, nullptr, nullptr);
    /* Reads the queue while the descriptor is not in the loop. Without this
     * timer, on_inotify() never removes the descriptor from the loop. */
    w->hold_timer = loop_timer_new(loop, on_hold_timer, w);
    /* A file that is read here, or closed with unacknowledged lines, is not
     * gone. The collector of the positions table calls holds() before it
     * drops or moves an entry. */
    if (cp)
        checkpoint_set_held(cp, holds, w);
    return w;
}

void watcher_set_stall(watcher *w, void (*fn)(void *ud), void *ud)
{
    w->stall    = fn;
    w->stall_ud = ud;
}

void watcher_set_room(watcher *w, tailer_room_fn fn, void *ud)
{
    tailer_set_room(&w->t, fn, ud);
}

void watcher_set_multiline(watcher *w, tailer_rule_fn fn, void *ud)
{
    tailer_set_multiline(&w->t, fn, ud);
}

void watcher_free(watcher *w)
{
    if (!w)
        return;
    checkpoint_set_held(w->cp, nullptr, nullptr);
    for (unsigned i = 0; i < w->scan_failed_dirs; i++)
        free(w->scan_failed_dir[i]);
    for (unsigned i = 0; i < w->unjudged_count; i++)
        free(w->unjudged[i]);

    if (w->scan_timer)
        loop_timer_cancel(w->loop, w->scan_timer);
    if (w->due_timer)
        loop_timer_cancel(w->loop, w->due_timer);
    if (w->hold_timer)
        loop_timer_cancel(w->loop, w->hold_timer);
    while (w->count > 0)
        remove_source_at(w, w->count - 1);

    if (w->inotify_fd >= 0) {
        if (!w->holding) /* while holding, the descriptor is not in the loop */
            loop_del_fd(w->loop, w->inotify_fd);
        close(w->inotify_fd);
    }
    tailer_free(&w->t);
    free(w->watches);
    free(w->sources);
    for (uint32_t i = 0; i < w->deferred_count; i++)
        free(w->deferred_files[i].path);
    free(w->deferred_files);
    for (uint32_t i = 0; i < w->unread_count; i++)
        free(w->unread_files[i].path);
    free(w->unread_files);
    free(w->scan_files);
    buf_free(&w->scan_names);
    free(w->pods_dir);
    free(w);
}

/* Applies a changed input.termination_records. When it is turned off, no
 * file needs a record any more, in memory or on disk. When it is turned on,
 * every live log being read needs one. */
static void set_termination_records(watcher *w, bool on)
{
    w->cfg.termination_records = on;
    if (on)
        checkpoint_ends_begin(w->cp, now_file_ns());
    else
        checkpoint_owe_no_ends(w->cp);
    for (uint32_t i = 0; i < w->count; i++) {
        source  *src = w->sources[i];
        uint64_t instance;
        src->end_owed = on && src->fd >= 0 && !src->retired && !src->compressed &&
                        !src->end_sent && instance_of(src->path, &instance);
        src->end_sent &= on; /* when off, a record in flight is not needed */
        src->end_wait_ms = 0;
    }
}

void watcher_reconfigure(watcher *w, const watcher_config *cfg)
{
    if (cfg->termination_records != w->cfg.termination_records)
        set_termination_records(w, cfg->termination_records);
    w->cfg.end_wait_ms       = cfg->end_wait_ms;
    w->cfg.start_at_end      = cfg->start_at_end;
    w->cfg.max_open_files    = cfg->max_open_files;
    w->cfg.iteration_budget  = cfg->iteration_budget;
    w->cfg.rotated_linger_ms = cfg->rotated_linger_ms;
    w->cfg.max_deleted_bytes = cfg->max_deleted_bytes;
    w->cfg.workload_metrics  = cfg->workload_metrics;
    tailer_set_workload_labels(&w->t, cfg->workload_metrics);
    if (cfg->pod_meta)
        tailer_set_pod_meta(&w->t, cfg->pod_meta, cfg->workload, cfg->workload_gen);

    if (cfg->scan_interval_ms != w->cfg.scan_interval_ms) {
        w->cfg.scan_interval_ms = cfg->scan_interval_ms;
        if (w->scan_timer)
            loop_timer_cancel(w->loop, w->scan_timer);
        w->scan_timer = loop_timer_add(w->loop, cfg->scan_interval_ms, cfg->scan_interval_ms,
                                       on_scan_timer, w);
    }

    if (cfg->read_interval_ms != w->cfg.read_interval_ms) {
        w->cfg.read_interval_ms = cfg->read_interval_ms;
        /* While holding, read the queue now. The timer then uses the new
         * interval. */
        if (w->holding)
            loop_timer_set(w->loop, w->hold_timer, 0);
    }

    /* A reload can add a sink that writes to a file, or take one away. */
    resolve_self_files(w, cfg);

    /* Unless it is configured, this value is derived from the sinks' batch
     * sizes, so a reload that changes a sink can change it. Each file uses the
     * new value from its next record. */
    if (cfg->inflight_per_file != w->cfg.inflight_per_file) {
        w->cfg.inflight_per_file = cfg->inflight_per_file;
        for (uint32_t i = 0; i < w->count; i++)
            source_set_ring_max(w->sources[i], cfg->inflight_per_file);
    }
}

bool watcher_tails(const watcher *w, dev_t dev, ino_t ino, uint64_t birth_ns)
{
    return source_of(w, dev, ino, birth_ns) != nullptr;
}

static void deleted_within_budget(watcher *w);

void watcher_checkpoint(watcher *w)
{
    /* Do this first, so that a released file gets its final position in the
     * same pass (checkpoint_source()). */
    deleted_within_budget(w);
    for (uint32_t i = 0; i < w->count; i++) {
        checkpoint_source(w, w->sources[i]);
        /* This loop visits every file on a timer, so a quiet file can free
         * its ring here. */
        source_rest(w->sources[i]);
    }
    tailer_rest(&w->t);
    (void)checkpoint_flush(w->cp); /* a failure is counted and logged */
}

void watcher_drain_begin(watcher *w)
{
    w->draining = true;
    for (uint32_t i = 0; i < w->count; i++) {
        source     *src = w->sources[i];
        struct stat st;
        if (src->fd < 0 || src->excluded || fstat(src->fd, &st) != 0)
            continue;
        src->drain_to     = (uint64_t)st.st_size;
        src->drain_capped = true;
        if (src->drain_to > src->read_offset && !src->read_failed) {
            src->maybe_more = true;
            src->eof        = false;
        }
    }
}

/* Returns whether a file drained for shutdown has grown since the drain
 * began. */
static bool went_on_past_the_stop(const source *src)
{
    struct stat st;
    return src->fd >= 0 && fstat(src->fd, &st) == 0 && (uint64_t)st.st_size > src->drain_to;
}

bool watcher_drain_groups(const watcher *w, uint64_t until)
{
    /* A group that was read whole (its file read to the drain's end, and
     * nothing written since) is the container's last record. Its timeout
     * closes it as usual. A group whose timeout is after `until` is kept for
     * the next start. */
    for (uint32_t i = 0; i < w->count; i++) {
        const source *src = w->sources[i];
        if (src->join_active && src->drain_capped && src->fd >= 0 && !src->excluded &&
            !src->read_failed && src->read_offset >= src->drain_to &&
            src->join_deadline_ms <= until && !went_on_past_the_stop(src))
            return true;
    }
    return false;
}

uint64_t watcher_drain_left(const watcher *w)
{
    uint64_t left = 0;
    for (uint32_t i = 0; i < w->count; i++) {
        const source *src = w->sources[i];
        if (src->drain_capped && src->fd >= 0 && !src->excluded && !src->read_failed &&
            src->drain_to > src->read_offset)
            left += src->drain_to - src->read_offset;
    }
    return left;
}

void watcher_drain_end(watcher *w)
{
    for (uint32_t i = 0; i < w->count; i++) {
        source *src = w->sources[i];
        /* A file excluded by a filter has nothing to deliver, because the
         * next start continues reading it. A file stopped by a rule must still
         * deliver its bytes before the stop (owed_between). */
        if (src->excluded && !src->forget_position)
            continue;
        /* A compressed copy's bytes stay in the copy for the next start. */
        if (src->compressed)
            continue;
        uint64_t end = 0;
        if (src->fd >= 0) {
            struct stat st;
            if (fstat(src->fd, &st) != 0 || st.st_nlink != 0)
                continue;
            end = (uint64_t)st.st_size;
            /* The file is deleted, whether or not a scan noticed it. Its
             * position is final here, and later checkpoint writes do not
             * create it again (checkpoint_source()). */
            src->retired  = true;
            src->unlinked = true;
        } else if (src->unlinked) {
            /* The file was closed when it was found deleted. It ends at the
             * read offset. The rest was counted when the file was released. */
            end = src->read_offset;
        } else {
            continue;
        }
        uint64_t lost = owed_between(src, src->safe_offset, end);
        if (!lost)
            continue;
        /* The kubelet deletes a rotated log once it is compressed. Then the
         * position moves to the copy, and the next start reads the rest from
         * there. Without a copy the position is removed, and the loss is
         * counted here once. */
        if (checkpoint_update_position(w->cp, src->dev, src->ino, src->birth_ns,
                                                src->safe_offset) &&
            checkpoint_leave_to_copy(w->cp, src->dev, src->ino, src->birth_ns))
            continue;
        char     who[SOURCE_DESCRIBE_MAX];
        log_warn("shutdown: %s was deleted, and %llu byte(s) of it not sent go with it",
                 source_describe(src, who, sizeof(who)), (unsigned long long)lost);
        metric_add(w->m.deleted_abandoned[ABANDONED_SHUTDOWN], lost);
    }
}

uint32_t watcher_flush(watcher *w)
{
    uint32_t stuck = 0;
    for (uint32_t i = 0; i < w->count; i++) {
        if (!tailer_flush(&w->t, w->sources[i]))
            stuck++;
    }
    return stuck;
}

bool watcher_blocked(const watcher *w)
{
    return w->blocked;
}

uint32_t watcher_source_count(const watcher *w)
{
    return w->count;
}

uint64_t watcher_unread_bytes(const watcher *w)
{
    uint64_t unread = 0;
    for (uint32_t i = 0; i < w->count; i++) {
        const source *src = w->sources[i];
        /* Skip the files that the work loop skips, for the same reasons. */
        if (src->fd < 0 || src->excluded || (src->eof && !src->maybe_more))
            continue;
        /* Bytes read but not yet emitted count too, because a blocked source
         * keeps the rest of its chunk in its buffer. */
        unread += src->pending.len;
        struct stat st;
        if (fstat(src->fd, &st) == 0 && (uint64_t)st.st_size > src->read_offset)
            unread += (uint64_t)st.st_size - src->read_offset;
    }
    return unread;
}

/* Returns the size of a retired or finished file that is still open after
 * the kubelet deleted it, or 0 (reap() also detects deletion). The
 * decompressed file of a compressed copy belongs to the agent and is not a
 * deleted log, and the copy is still on the node. */
static uint64_t deleted_size(const source *src)
{
    struct stat st;
    if (!(src->retired || src->finished) || src->compressed || src->fd < 0 ||
        fstat(src->fd, &st) != 0 || st.st_nlink != 0)
        return 0;
    return (uint64_t)st.st_size;
}

/* Closes a deleted file that still has unread bytes, so that its disk space
 * is freed now and not when a sink comes back. The bytes already read are
 * still delivered. The saved size is the read offset, so the unread rest is
 * counted only here. reap() frees the source once it is done. */
static void let_go(watcher *w, source *src, uint64_t size)
{
    uint64_t unread = owed_between(src, src->read_offset, size);
    char     who[SOURCE_DESCRIBE_MAX];
    if (checkpoint_copy_holds_rest(w->cp, src->dev, src->ino, src->birth_ns)) {
        /* The compressed copy holds the unread bytes. They are read from the
         * copy once the rest is delivered. */
        give_back_unended(src);
        log_info("watcher: letting go of %s, deleted with %llu byte(s) unread, which its "
                 "compressed copy holds: the deleted files held open came to more than "
                 "input.max_deleted_bytes (%llu)",
                 source_describe(src, who, sizeof(who)), (unsigned long long)unread,
                 (unsigned long long)w->cfg.max_deleted_bytes);
    } else {
        log_warn("watcher: letting go of %s, deleted with %llu byte(s) unread: the deleted "
                 "files held open came to more than input.max_deleted_bytes (%llu)",
                 source_describe(src, who, sizeof(who)), (unsigned long long)unread,
                 (unsigned long long)w->cfg.max_deleted_bytes);
        metric_add(w->m.deleted_abandoned[ABANDONED_BUDGET], unread);
    }
    checkpoint_seen(w->cp, src->dev, src->ino, src->birth_ns, src->read_offset);
    src->unlinked = true;
    drop_file_watch(w, src);
    close(src->fd);
    src->fd = -1;
}

/* Returns the total size of deleted files that are still open. */
static uint64_t deleted_held(const watcher *w)
{
    uint64_t held = 0;
    for (uint32_t i = 0; i < w->count; i++)
        held += deleted_size(w->sources[i]);
    return held;
}

/* Closes the oldest deleted files until the open deleted files fit in
 * input.max_deleted_bytes. Runs on the checkpoint timer, not when the gauges
 * are read, because the disk fills whether or not anything scrapes the
 * metrics. */
static void deleted_within_budget(watcher *w)
{
    uint64_t held = deleted_held(w);
    while (w->cfg.max_deleted_bytes && held > w->cfg.max_deleted_bytes) {
        source  *oldest = nullptr;
        uint64_t size   = 0;
        for (uint32_t i = 0; i < w->count; i++) {
            uint64_t n = deleted_size(w->sources[i]);
            if (n && (!oldest || w->sources[i]->birth_ns < oldest->birth_ns)) {
                oldest = w->sources[i];
                size   = n;
            }
        }
        if (!oldest)
            break;
        let_go(w, oldest, size);
        held -= size;
    }
}

void watcher_sample_gauges(watcher *w)
{
    checkpoint_sample_gauges(w->cp);
    metric_set(w->m.inotify_watches, w->watch_count);
    metric_set(w->m.unread_bytes, watcher_unread_bytes(w));
    metric_set(w->m.deleted_held, deleted_held(w));
    /* Count the open files whose last read failed. A read can fail and
     * recover between scans, so this is sampled here. */
    uint32_t held = 0, unread = 0;
    for (uint32_t i = 0; i < w->count; i++) {
        held   += w->sources[i]->retired && w->sources[i]->fd >= 0;
        unread += w->sources[i]->read_failed && w->sources[i]->fd >= 0;
    }
    metric_set(w->m.held_rotated, held);
    metric_set(w->m.unread, unread);
}

/* The number of sweeps in a row in which no file belongs to a workload before
 * its series are retired. This is enough for one or two scrapes to see the
 * last counts of a removed container. */
static constexpr unsigned SERIES_GRACE_SWEEPS = 5;

void watcher_sweep_series(watcher *w)
{
    /* With the workload labels off, no series is kept, so the series created
     * while they were on are retired. */
    if (w->cfg.workload_metrics)
        for (uint32_t i = 0; i < w->count; i++) {
            const char *values[SOURCE_LABEL_COUNT];
            source_label_values(w->sources[i], values);
            metrics_keep(values, SOURCE_LABEL_COUNT);
        }
    size_t gone = metrics_sweep(SOURCE_LABEL_KEYS, SOURCE_LABEL_COUNT, SERIES_GRACE_SWEEPS);
    if (gone)
        log_debug("metrics: retired %zu series of workloads no longer on this node", gone);
}

uint32_t watcher_watches(const watcher *w)
{
    return (uint32_t)w->watch_count;
}

uint32_t watcher_deferred_count(const watcher *w)
{
    /* Count only undecided files. Files that the rules discard are already
     * decided, and the periodic scan checks the rules again. */
    uint32_t n = 0;
    for (uint32_t i = 0; i < w->deferred_count; i++)
        n += !w->deferred_files[i].decided;
    return n;
}
