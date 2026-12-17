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

/* Directories a scan remembers failing to read; see scan_missed(). */
enum { WATCHER_FAILED_DIRS = 8 };

/* A copy that failed to decompress (no room beside the positions, say):
 * retried once a minute, not at every scan, which could fill the disk. */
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
/* A tracked file only needs to say "there are new bytes". */
static constexpr uint32_t FILE_WATCH_MASK = IN_MODIFY;

/* How soon a pass returns for work a full sink refused (a multiline group or
 * a last entry) when nothing else brings it back. */
static constexpr int WATCHER_TICK_MS = 250;

/* This many reads of the inotify queue in a row, each within read_interval of
 * the last, mean steady writing rather than a burst; see on_inotify(). */
static constexpr unsigned WATCHER_HOLD_AFTER = 3;

/* Counter labels: why a file is reread from byte zero (read_again_from_start),
 * and where an unread rotated file is read from. */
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
    /* WATCH_DIR: the latest scan watched it again. One a full-tree scan did
     * not is gone, its IN_IGNORED lost to a queue overflow. */
    bool    seen;
    source *src; /* WATCH_FILE: borrowed, never a reference */
} watch_entry;

/* A found file that cannot be decided yet: a filter needs a pod label or
 * annotation the pod cache lacks. Its offset is where it would start now (end
 * if present at startup, byte zero if new), so deferring loses nothing. */
typedef struct {
    dev_t    dev;
    ino_t    ino;
    /* Also the path: a deferred file is not open, so its inode may pass to
     * another container's log, which must not inherit this offset. Other
     * tables key on (dev, ino) alone because a source's descriptor pins it. */
    char    *path;
    uint64_t offset;
    bool     seen;
    /* `offset` is a position an earlier run recorded; see tailer_resume. */
    bool     recorded;
    /* false: waiting for metadata; adoption starts at `offset`. true: a rule
     * discarded it (unroutable, or collect off); its checkpoint is deleted
     * and adoption starts at the file's end as it is then. */
    bool     decided;
    /* A rotated log, decided like its live one (adopt_rotated). */
    bool     rotated;
    /* Unread bytes when last seen, counted as lost if deleted meanwhile. */
    uint64_t owed;
    /* Waiting on a skip mark an earlier run wrote; adoption lifts it at
     * `offset`. */
    bool     marked;
} deferred;

/* A file closed with bytes past a failed read: a later scan reads on; if it
 * is deleted first, those bytes are counted as let go unread. */
typedef struct {
    dev_t    dev;
    ino_t    ino;
    char    *path;
    uint64_t unread;
    bool     seen;
} unread_left;

/* A container's file as a scan finds it, for ordering: by instance, then
 * rotations by stamp, then the live file. `at` is the name's offset in the
 * scan's name buffer and breaks ties in directory order. */
typedef struct {
    uint64_t instance;
    uint64_t when;
    size_t   at;
    bool     current;
} dir_file;

/* Why bytes of a deleted file were let go unread: the `cause` of
 * logagent_deleted_bytes_abandoned_total. */
enum {
    ABANDONED_BUDGET,      /* over input.max_deleted_bytes */
    ABANDONED_READ_FAILED, /* past a read that failed */
    ABANDONED_UNDECIDED,   /* deleted while it waited to be decided */
    ABANDONED_SHUTDOWN,    /* not sent when the agent stopped */
    ABANDONED_CAUSES
};

/* Why a watch could not be set: the `cause` of logagent_watch_errors_total. */
enum { WATCH_ERR_LIMIT, WATCH_ERR_MEMORY, WATCH_ERR_PERMISSION, WATCH_ERR_OTHER, WATCH_ERR_CAUSES };

struct watcher {
    evloop        *loop;
    watcher_config cfg;
    /* An owned copy, and cfg.pods_dir points at it: the original is in the
     * configuration's YAML arena, which a reload frees. */
    char          *pods_dir;
    checkpoint    *cp;
    tailer         t;

    int          inotify_fd;
    watch_entry *watches; /* sorted by watch descriptor; see watch_find() */
    size_t       watch_count;
    size_t       watch_cap;

    /* Parts of the tree the scan could not read; nothing under them is
     * retired. A few by name; past that, or if the root failed, all of it. */
    bool     scan_incomplete;
    bool     scan_failed_all;
    char    *scan_failed_dir[WATCHER_FAILED_DIRS];
    unsigned scan_failed_dirs;
    /* Directories the first scan could not list and none has since; the scan
     * that lists one judges its compressed copies (checkpoint_copy_found()).
     * Past a few, or when the root was not listed, all of them. */
    char    *unjudged[WATCHER_FAILED_DIRS];
    unsigned unjudged_count;
    bool     unjudged_all;
    copy_failure copy_failed[COPY_FAILURES_MAX];
    uint32_t     copy_failed_count;
    /* Copies the last scan left compressed for lack of room beside the
     * positions; logged once while there are some. */
    uint32_t     scan_copies_waiting;
    bool         copies_waiting_said;
    /* scan_container_dir() sees its directory for the first time. */
    bool     scan_first_look;

    source **sources;
    uint32_t count;
    uint32_t cap;

    deferred *deferred_files;
    uint32_t  deferred_count;
    uint32_t  deferred_rotated; /* of deferred_count, the rotated logs */
    uint32_t  deferred_cap;
    /* Closed files with bytes past a failed read; see unread_note(). */
    unread_left *unread_files;
    uint32_t     unread_count;
    uint32_t     unread_cap;
    uint32_t cursor; /* round-robin start, so no file can starve another */

    bool        rescan_pending;
    /* Pod cache generation when files were last checked for an ended
     * container (note_finished), with input.termination_records. */
    uint32_t    end_gen;
    bool        draining; /* see watcher_drain_begin() */
    /* A source stopped mid-read by a full in-flight ring or sink queue. */
    bool        blocked;
    bool        initial_scan_done;
    /* Logged once while it lasts (at the file limit; deferred table full),
     * and again after a scan that met none of it. */
    bool        limit_warned;
    bool        deferred_full_warned;
    bool        open_error_warned; /* an open() failure that is not a rotation race */
    bool        self_warned;
    uint32_t    scan_filtered;
    uint32_t    scan_unrouted;
    uint32_t    scan_collect_off;
    uint32_t    scan_deferred;
    uint32_t    scan_limit_hits;
    uint32_t    scan_deferred_full;
    /* By cause, what this scan could not do: open log files, list their
     * directories, set watches. Published as gauges when the scan ends. */
    uint32_t    scan_unopened[FILE_ERR_CAUSES];
    uint32_t    scan_unlisted[FILE_ERR_CAUSES];
    uint32_t    scan_unwatched[WATCH_ERR_CAUSES];
    /* The latest instance in the container directory being scanned. */
    uint64_t    scan_latest;
    bool        scan_latest_known;
    /* A container directory's files while a scan orders them; reused. */
    dir_file   *scan_files;
    uint32_t    scan_files_cap;
    buf         scan_names;
    loop_timer *scan_timer;
    /* Armed for the soonest due pass no event announces (arm_due()). */
    loop_timer *due_timer;

    /* For cfg.read_interval_ms (see on_inotify()): when the inotify queue was
     * last read, how many reads in a row came within the interval, and
     * whether it is read from hold_timer instead (`holding`). */
    uint64_t    events_read_ms;
    unsigned    quick_looks;
    bool        holding;
    loop_timer *hold_timer;

    /* See watcher_set_stall(). */
    void (*stall)(void *ud);
    void *stall_ud;

    /* Files adopted so far, for source.adopted; and whether files are ordered
     * by name even where birth times would do (watcher_order_by_name()). */
    uint64_t adoptions;
    bool     order_by_name;

    /* From cfg.self_fds: files the agent writes, never to be tailed. */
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
        metric *unread; /* the same family's cause `read` */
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

/* A sorted array, searched by bisection. Watch descriptors only grow, so a
 * table indexed by them would grow a few hundred KB a day of rotations; this
 * one holds only live watches. */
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

/* The entry for wd, created if missing. inotify_add_watch() returns the same
 * descriptor for an inode already watched, so this is also "find". */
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

/* Why the kernel refused a watch. ENOSPC is not disk: it is the user's
 * fs.inotify.max_user_watches, shared by all their processes on the node. */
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

/* A refused watch: counted under its cause, and among this scan's unset
 * watches (logagent_watches_unset). */
static void watch_refused(watcher *w, int err)
{
    const unsigned cause = watch_error_of(err);
    metric_inc(w->m.watch_errors[cause]);
    w->scan_unwatched[cause]++;
}

/* The same for a log file that could not be opened, and for a directory of
 * them that could not be listed. */
static void open_refused(watcher *w, int err)
{
    const file_error cause = file_error_of(err);
    metric_inc(w->m.open_errors[cause]);
    w->scan_unopened[cause]++;
}

static void list_refused(watcher *w, int err)
{
    const file_error cause = file_error_of(err);
    metric_inc(w->m.dir_errors[cause]);
    w->scan_unlisted[cause]++;
}

/* inotify_add_watch is idempotent per inode, so this doubles as "ensure". */
static int add_watch(watcher *w, const char *path, uint32_t mask, watch_kind kind, source *src)
{
    int wd = inotify_add_watch(w->inotify_fd, path, mask);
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
    e->kind = (uint8_t)kind;
    e->seen = true;
    e->src  = src;
    return wd;
}

/* After a full-tree scan, drops the directory watches it did not renew: their
 * directories are gone, and the kernel has normally dropped them already. */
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

/* Watched through the descriptor (/proc/self/fd), not the path: the path may
 * already name the successor file, and two sources would share one watch.
 * The first one's close would then leave the second unread until it
 * rotates, as only the watch clears `eof`. */
static int add_file_watch(watcher *w, source *src)
{
    char via[48];
    snprintf(via, sizeof via, "/proc/self/fd/%d", src->fd);
    int wd = inotify_add_watch(w->inotify_fd, via, FILE_WATCH_MASK);
    if (wd < 0) {
        int err = errno;
        if (err != ENOENT) {
            log_warn("inotify: cannot watch %s: %s", src->path, strerror(err));
            watch_refused(w, err);
        }
        return -1;
    }
    watch_entry *e = watch_insert(w, wd);
    if (!e) {
        inotify_rm_watch(w->inotify_fd, wd);
        return -1;
    }
    /* One mark per inode: a source already holding this descriptor was
     * watching this file, not its own, and is re-armed on the next scan. */
    if (e->src && e->src != src)
        e->src->wd = -1;
    e->kind = WATCH_FILE;
    e->seen = true;
    e->src  = src;
    return wd;
}

/* A watch since taken over by another source is left to it. */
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
    /* Bounded like open files, live and rotated logs each to the limit: so
     * excluded pods cannot grow it and rotations cannot crowd out live logs. */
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

/* A file waiting to be decided when the table is full: it is still held
 * unread, but a deletion before the decision is not seen or counted. */
static void note_deferred_full(watcher *w, const char *path)
{
    w->scan_deferred_full++;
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


/* Gives back the unended last line of a file let go whose compressed copy
 * holds the rest, so the copy's reading sends it whole. The guard is re-read
 * at the new end. */
static void give_back_unended(source *src)
{
    const unsigned char *p = (const unsigned char *)src->pending.p;
    if (src->skipping || src->pending.len == 0 || p[src->pending.len - 1] == '\n')
        return; /* every line read is ended */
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

/* A rotation waiting to be decided that the kubelet compressed and removed:
 * the copy is entered at the file's start offset and read once the rules
 * decide, like a copy a position names. */
static bool owed_to_copy(watcher *w, const deferred *d)
{
    char        gz[PATH_MAX];
    struct stat st;
    if (!w->cp || !d->rotated ||
        snprintf(gz, sizeof(gz), "%s.gz", d->path) >= (int)sizeof(gz) || stat(gz, &st) != 0 ||
        !S_ISREG(st.st_mode))
        return false;
    checkpoint_place(w->cp, st.st_dev, st.st_ino, path_birth_ns(gz), d->offset, gz);
    log_info("watcher: %s was compressed while it waited to be decided; %llu byte(s) owed of it "
             "are read from its copy, %s, once it is",
             d->path, (unsigned long long)d->owed, gz);
    return true;
}

/* Drops entries the latest scan did not see, unless it could not read their
 * directory; an undecided file's unread bytes are logged and counted as lost.
 * A rotated live log is found under its new name (adopt_rotated). */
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
            /* So a later start does not count it again. */
            checkpoint_seen(w->cp, d->dev, d->ino, 0, 0);
        }
        deferred_drop_at(w, i);
    }
}

/* The bytes from `from` to `size` still due to be read. All of them, except
 * for a file being read up to a stop (adopt_owing()): up to the stop, and
 * from where the rules let it continue, if they did. */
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

/* After a scan: drops entries read again, and counts those deleted as lost. */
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

/* The source for the file found at `at`, by device and inode. A match on
 * `path`, if given, wins: a retired source can outlive its file while its
 * records drain, and its inode can go to a file at another path. A closed
 * source matches only if birth times agree (or one is unknown): with fast
 * rotation the next log at the same path can get its inode, and taken for
 * the closed one it would never be opened. */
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

/* Our own output files, by device and inode. Only regular files: in a
 * container, stdout is a pipe to the runtime. */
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

/* Counts a file reread from byte zero on a node that had positions, by why
 * its position was unusable; what it already delivered is sent again. */
static void read_again_from_start(watcher *w, reread_why why, uint64_t bytes)
{
    metric_inc(w->m.reread_files[why]);
    metric_add(w->m.reread_bytes[why], bytes);
}

/* The offset a newly found file starts from. *recorded is set when it is a
 * position an earlier run recorded. */
static uint64_t initial_offset(watcher *w, const struct stat *st, uint64_t birth,
                               const char *path, bool *recorded)
{
    uint64_t offset;
    *recorded = false;
    if (checkpoint_lookup(w->cp, st->st_dev, st->st_ino, birth, path, &offset)) {
        if (offset > (uint64_t)st->st_size) {
            /* Shorter than its position after a restart: most often a tail
             * lost in a crash (positions are fsynced, appends are not). All
             * below a position was acknowledged, so it resumes at its end
             * (checkpoint_cut moves the position there now). Unless the guard
             * says the bytes before it differ, or with no guard birth times
             * do not confirm the same file: then it may be a new file on the
             * freed inode, read from byte zero. */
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

    /* A skip mark: the rules discarded this file when last seen, so it starts
     * at its end, not at byte zero with the backlog they refused. */
    if (checkpoint_skipped(w->cp, st->st_dev, st->st_ino, birth, path)) {
        log_info("watcher: reading %s again: the rules can deliver from it now, starting at its "
                 "end (%llu)",
                 path, (unsigned long long)st->st_size);
        /* The position replaces the mark now, so a later scan or start
         * resumes here, not at the file's end as of then. */
        checkpoint_place(w->cp, st->st_dev, st->st_ino, birth, (uint64_t)st->st_size, path);
        return (uint64_t)st->st_size;
    }

    /* No checkpoint for this inode. On a first run, files already present
     * start at their end, so installing the agent does not replay them. With
     * a position file, an unknown inode is a new container or a file read
     * before a crash: both start at byte zero, or lines would be lost. */
    if (!w->initial_scan_done && w->cfg.start_at_end && !checkpoint_existed(w->cp))
        return (uint64_t)st->st_size;
    /* Positions unreadable: count a file present at the start as named. */
    if (!w->initial_scan_done && checkpoint_unknown(w->cp))
        read_again_from_start(w, REREAD_NO_POSITIONS, (uint64_t)st->st_size);
    return 0;
}

/* Records where a file not followed yet is to start, for a later scan or the
 * next start. Otherwise a file first seen at its end (start_position: end)
 * would later be read from byte zero. */
static void hold_start(watcher *w, const struct stat *st, uint64_t birth, uint64_t offset,
                       const char *path)
{
    if (offset > 0)
        checkpoint_hold(w->cp, st->st_dev, st->st_ino, birth, offset, path);
}

/* Said once a source has every identity the watcher can give it. */
static void warn_if_unidentified(const source *src)
{
    if (!src->pod.namespace_)
        log_warn("source: cannot derive pod identity from %s", src->path);
}

static void checkpoint_stopped(watcher *w, source *src);

/* Whether the rules discard everything from this container. */
static bool discarded(const watcher *w, const pod_identity *pod)
{
    return (w->cfg.routes_nowhere && w->cfg.routes_nowhere(w->cfg.routes_nowhere_ud, pod)) ||
           (w->cfg.accept && w->cfg.accept(w->cfg.accept_ud, pod) == FILTER_SUPPRESS);
}

/* A scan meets a file a rule stopped that still delivers what it read before
 * the stop. If the rules allow it again, reading resumes at the file's
 * current end once the source lets go; if they stop it again, it stays
 * stopped. Either is recorded at once (checkpoint_stopped()). */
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

/* Restores multiline auto's choice per stream when the line that decided it
 * lies before `offset`; a line at or past it is read again and decides. */
static void recall_voices(watcher *w, source *src, uint64_t offset)
{
    uint8_t  lock[2];
    uint64_t at[2];
    if (!w->cp || !checkpoint_voices(w->cp, src->dev, src->ino, src->birth_ns, lock, at))
        return;
    for (int s = 0; s < 2; s++) {
        if (lock[s] && at[s] < offset) {
            src->ml_auto[s]    = lock[s];
            src->ml_auto_at[s] = at[s];
        }
    }
}

/* Where a file opened at a recorded position is read from: the position, or
 * byte zero when the position belongs to another file that got the same
 * inode at the same name (checkpoint_disowns). */
static uint64_t vouched_offset(watcher *w, const source *src, const struct stat *opened,
                               uint64_t offset, bool *recorded)
{
    uint64_t at = 0;
    if (!*recorded || !w->cp ||
        !checkpoint_disowns(w->cp, src->dev, src->ino, src->birth_ns, src->fd,
                            (uint64_t)opened->st_size, &at))
        return offset;
    if ((uint64_t)opened->st_size < at)
        log_warn("checkpoint for %s may have been taken from another file: it is shorter than "
                 "byte %llu, where the position's guard was read, and nothing says it is the "
                 "same file; reading it from the start",
                 src->path, (unsigned long long)at);
    else
        log_warn("checkpoint for %s was taken from another file: what it holds before byte "
                 "%llu is not what was read there, reading it from the start",
                 src->path, (unsigned long long)at);
    read_again_from_start(w, REREAD_ANOTHER_FILE, (uint64_t)opened->st_size);
    *recorded = false;
    return 0;
}

/* Opens a found file and starts a pushed, watched source at `offset`; with
 * `rotated`, under its log's identity. nullptr on failure; *failed is set
 * unless the file was simply gone (the rotation race). */
static source *start_source(watcher *w, const char *path, const struct stat *st, uint64_t offset,
                            bool recorded, bool rotated, bool *failed)
{
    *failed = false;
    int fd  = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        /* ENOENT is the rotation race. Other errors are logged once per run
         * of failures, so a descriptor limit does not flood the log. */
        int err = errno;
        if (err != ENOENT) {
            if (!w->open_error_warned) {
                w->open_error_warned = true;
                log_warn("watcher: cannot open %s: %s (said once until one opens)", path,
                         strerror(err));
            }
            open_refused(w, err);
            *failed = true;
        }
        return nullptr;
    }
    w->open_error_warned = false;

    /* A rotation between the scan's stat and this open put the successor
     * behind the descriptor: step back; the next scan finds it. */
    struct stat opened;
    if (fstat(fd, &opened) != 0 || opened.st_dev != st->st_dev || opened.st_ino != st->st_ino) {
        close(fd);
        return nullptr;
    }

    source *src = source_new(path, st->st_dev, st->st_ino, w->cfg.inflight_per_file);
    if (!src) {
        close(fd);
        return nullptr;
    }
    src->fd       = fd;
    src->seen     = true;
    src->birth_ns = file_birth_ns(fd);
    if (rotated)
        adopt_identity_of_the_log_it_was(src, path);
    warn_if_unidentified(src);

    deferred_remove(w, st->st_dev, st->st_ino);
    offset = vouched_offset(w, src, &opened, offset, &recorded);
    source_seek(src, offset);
    tailer_resume(src, recorded);
    if (recorded)
        recall_voices(w, src, offset);

    if (!push_source(w, src)) {
        source_release(src);
        return nullptr;
    }

    src->wd = add_file_watch(w, src);
    metric_inc(w->m.files_discovered);
    return src;
}

/* Logs once that the file limit holds files back, until a scan meets none. */
static void note_limit(watcher *w, const char *path)
{
    metric_inc(w->m.limit_hits);
    w->scan_limit_hits++;
    if (!w->limit_warned) {
        log_warn("watcher: at the %u file limit, not tracking %s (and others)",
                 w->cfg.max_open_files, path);
        w->limit_warned = true;
    }
}

/* A file whose entry is a stop with bytes still due (checkpoint_owed): read
 * before the stop, never acknowledged. Those bytes are read again and routed
 * by the current rules; then the file is marked, or read on where the rules
 * let it continue. A rotated file has no lift, as nothing more is written. */
static void adopt_owing(watcher *w, const char *path, const struct stat *st, uint64_t birth,
                        checkpoint_owed owed, bool rotated)
{
    uint64_t size = (uint64_t)st->st_size;
    /* Shorter than the stop: a crash lost the file's tail. */
    if (owed.until > size)
        owed.until = size;
    if (owed.resume > size)
        owed.resume = size;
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
    /* The decision is on disk before anything is read under it. */
    checkpoint_stop(w->cp, st->st_dev, st->st_ino, birth, path, &owed);
    if (owed.from >= owed.until)
        return; /* the next scan adopts it from its position, or not at all */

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
    if (rotated) {
        src->retired       = true;
        src->maybe_more    = true;
        src->idle_since_ms = now_mono_ms();
    }
    log_info("watcher: reading %llu byte(s) of %s again: read before the rules stopped it, and "
             "not acknowledged",
             (unsigned long long)(owed.until - owed.from), path);
}

/* The instance a current log's name says, "<n>.log": the kubelet's count of
 * its container's restarts. */
static bool log_instance(const char *name, uint64_t *out)
{
    const char *p = name;
    uint64_t    n = 0;
    if (*p < '0' || *p > '9')
        return false;
    for (; *p >= '0' && *p <= '9'; p++) {
        if (n > (UINT64_MAX - 9) / 10)
            return false;
        n = n * 10 + (uint64_t)(*p - '0');
    }
    if (strcmp(p, ".log") != 0)
        return false;
    *out = n;
    return true;
}

/* The instance from a "<instance>.log" path. */
static bool instance_of(const char *path, uint64_t *instance)
{
    const char *slash = path ? strrchr(path, '/') : nullptr;
    return path && log_instance(slash ? slash + 1 : path, instance);
}

/* A file's timestamp, and now on the filesystem's (coarse) clock, so a file
 * made after this read is never stamped before it. */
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

/* Whether the pod cache says the container writes to `path` no more: its pod
 * ended, or the instance its "<n>.log" names terminated. */
static bool container_finished(const watcher *w, const pod_identity *pod, const char *path)
{
    if (!w->t.meta.finished || !pod->namespace_)
        return false;
    const char *slash    = path ? strrchr(path, '/') : nullptr;
    uint64_t    instance = POD_INSTANCE_UNKNOWN;
    if (path && !log_instance(slash ? slash + 1 : path, &instance))
        instance = POD_INSTANCE_UNKNOWN;
    return w->t.meta.finished(w->t.meta.ud, pod, instance);
}

/* Whether the file at path is an earlier instance's than the latest file in
 * its directory. Known while a scan walks that directory. */
static bool outlived_at(const watcher *w, const char *path)
{
    const char *slash = strrchr(path, '/');
    uint64_t    instance;
    return w->scan_latest_known && log_instance(slash ? slash + 1 : path, &instance) &&
           instance < w->scan_latest;
}

/* Whether nothing will be written to the file at path again: its container
 * has a later instance, its instance has terminated, or its pod has ended. */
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

    /* (dev, ino) identifies a file only while it exists; the path is the
     * other half. A deleted rotation's inode can go to another 0.log. */
    if (existing && existing->path && strcmp(existing->path, path) != 0)
        existing = nullptr;

    if (existing) {
        existing->seen = true;
        existing->outlived |= outlived_at(w, path);
        if (existing->forget_position)
            note_lift(w, existing, st);
        /* A retired source seen again at a live path was a transient miss.
         * Not if filtered or closed: the file may be new on the freed inode. */
        if (!existing->excluded && existing->fd >= 0) {
            existing->retired = false;
            existing->stamp   = 0;
        }

        /* Without a watch nothing clears `eof`: re-arm it and meanwhile poll
         * size against read offset. Also after a failed read. */
        if (existing->fd >= 0 && (existing->wd < 0 || existing->read_failed)) {
            if (existing->wd < 0)
                existing->wd = add_file_watch(w, existing);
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

    /* Filtered before anything is opened. An unparsable path matches no
     * glob, so an include list excludes it. */
    filter_result verdict   = FILTER_ACCEPT;
    bool          unroutable = false;
    uint64_t      birth      = path_birth_ns(path);

    if (w->cfg.accept || w->cfg.routes_nowhere) {
        pod_identity id = { 0 };
        source_parse_path(path, &id);
        /* Asked first: a file whose records are all discarded is skipped
         * whatever the filter says, and the two get different log lines. */
        if (w->cfg.routes_nowhere)
            unroutable = w->cfg.routes_nowhere(w->cfg.routes_nowhere_ud, &id);
        if (!unroutable && w->cfg.accept)
            verdict = w->cfg.accept(w->cfg.accept_ud, &id);
        pod_identity_free(&id);
    }

    /* A stop with bytes due is read again first, once the rules can be asked,
     * so its records get the pod's metadata; until then it waits. */
    checkpoint_owed owed;
    if (checkpoint_owes(w->cp, st->st_dev, st->st_ino, birth, path, false, &owed)) {
        if (verdict != FILTER_UNKNOWN) {
            /* The stop decides its start, not the deferred entry. */
            deferred_remove(w, st->st_dev, st->st_ino);
            adopt_owing(w, path, st, birth, owed, false);
            return;
        }
        /* Waits in the table like any deferred file, so a deletion is counted
         * and a decision reaches it at once (watcher_deferred_count). */
        w->scan_deferred++;
        uint64_t size  = (uint64_t)st->st_size;
        uint64_t to    = owed.until < size ? owed.until : size;
        uint64_t bytes = to > owed.from ? to - owed.from : 0;
        if (owed.resume && size > owed.resume)
            bytes += size - owed.resume;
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
            w->scan_unrouted++;
        else
            w->scan_collect_off++;
        /* Remembered as skipped by a rule, so if the rules change the file is
         * picked up at its end rather than replaying what was discarded. */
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
        /* A mark replaces the position: kept, the position would replay the
         * discarded lines once the rule is lifted; dropped, a restart would
         * replay them from byte zero. */
        checkpoint_skip(w->cp, st->st_dev, st->st_ino, birth, path);
        return;
    }

    if (verdict == FILTER_REJECT) {
        w->scan_filtered++;
        deferred_remove(w, st->st_dev, st->st_ino);
        /* Rejected at a node's first start: hold its start at its current end
         * (start_position: end), or once the filter lets it in a later scan
         * would read it from byte zero. */
        if (!w->initial_scan_done && w->cfg.start_at_end && !checkpoint_existed(w->cp))
            hold_start(w, st, birth, (uint64_t)st->st_size, path);
        log_debug("watcher: %s excluded by a filter", path);
        return;
    }

    /* Where this file would start if adopted now: computed on first sight and
     * remembered, so deferring does not replay a pre-existing backlog. */
    deferred *pending  = deferred_find(w, st->st_dev, st->st_ino, path);
    uint64_t  offset;
    bool      recorded = false;
    if (pending && pending->decided) {
        /* Wanted from now on only: a scan that cannot open it yet (file
         * limit) or a restart still starts it here. */
        offset            = (uint64_t)st->st_size;
        pending->decided  = false;
        pending->offset   = offset;
        pending->recorded = false;
        pending->seen     = true;
        if (verdict == FILTER_UNKNOWN) {
            /* Still undecided: wait here with the mark in place. */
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
    } else if (verdict == FILTER_UNKNOWN &&
               checkpoint_skipped(w->cp, st->st_dev, st->st_ino, birth, path)) {
        /* A mark met while undecided: the file waits with it in place, so a
         * crash cannot leave a position where the rules discard. */
        offset = (uint64_t)st->st_size;
    } else {
        offset = initial_offset(w, st, birth, path, &recorded);
    }
    bool marked = !pending && verdict == FILTER_UNKNOWN &&
                  checkpoint_skipped(w->cp, st->st_dev, st->st_ino, birth, path);

    if (verdict == FILTER_UNKNOWN) {
        w->scan_deferred++;
        uint64_t unread = (uint64_t)st->st_size > offset ? (uint64_t)st->st_size - offset : 0;
        if (pending) {
            /* Its start is already set (first sight, or the lift above). */
            pending->seen = true;
            pending->owed = unread;
        } else if ((pending = deferred_add(w, st->st_dev, st->st_ino, path, offset, recorded,
                                           false, false))) {
            pending->owed   = unread;
            pending->marked = marked;
            log_debug("watcher: %s waits to be decided -- its pod's metadata, or the control "
                      "plane's word on the rules -- before being tailed",
                      path);
            /* Persisted, so a restart still finds its start. */
            hold_start(w, st, birth, offset, path);
        } else {
            hold_start(w, st, birth, offset, path);
            note_deferred_full(w, path);
        }
        return;
    }

    /* The rules deliver now: lift its mark, at where the wait began. */
    if (pending && pending->marked) {
        log_info("watcher: reading %s again: the rules can deliver from it now, starting where it "
                 "was when it began to wait for them (%llu)",
                 path, (unsigned long long)offset);
        checkpoint_place(w->cp, st->st_dev, st->st_ino, birth, offset, path);
        pending->marked = false;
    }

    /* A finished file read to its end is not opened, or it would hold a slot
     * as long as the kubelet keeps it (days, for a Job); a later scan opens it
     * if it grows. Unless it still needs its termination record: left due by
     * an earlier run, or never read and newer than the setting (an instance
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
    /* Exactly "<something>.log": this excludes the kubelet's rotated
     * "0.log.20260821-120000" and its compressed "*.gz" siblings. */
    size_t n = strlen(name);
    return n > 4 && memcmp(name + n - 4, ".log", 4) == 0;
}

/* The name a rotated file had before the kubelet appended its timestamp,
 * into `out`; false if it has none. A rotated file has the identity of the
 * log it was; source_parse_path refuses rotated names on purpose. */
static bool unrotated_name(const char *path, char *out, size_t cap)
{
    /* In the file's own name, not anywhere in the path: a pod may be called
     * x.log.y, and the first ".log." in the path is then in its directory. */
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

/* A rotated file inherits its log's pod identity; without it no rule naming a
 * namespace, pod or container routes its records, and Loki drops them. */
static void adopt_identity_of_the_log_it_was(source *src, const char *path)
{
    if (src->pod.namespace_)
        return; /* it parsed after all */
    char base[PATH_MAX];
    if (!unrotated_name(path, base, sizeof(base)))
        return;
    pod_identity id = { 0 };
    if (!source_parse_path(base, &id))
        return;
    pod_identity_free(&src->pod);
    src->pod = id;
}

/* A plain rotated log: "0.log.20260821-120000", only digits and dashes after
 * ".log.". Matched by shape, so the kubelet's "0.log.<timestamp>.tmp" (gzip
 * being written) is never shipped as log lines. */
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

/* The rules' verdict on a rotated file's container, by its log's name:
 * *unroutable when they discard all of it, else the input filter's. */
static filter_result rotated_verdict(watcher *w, const char *path, bool *unroutable)
{
    char         base[PATH_MAX];
    pod_identity id = { 0 };
    if (unrotated_name(path, base, sizeof(base)))
        source_parse_path(base, &id);
    *unroutable = w->cfg.routes_nowhere && w->cfg.routes_nowhere(w->cfg.routes_nowhere_ud, &id);
    filter_result verdict = FILTER_ACCEPT;
    if (!*unroutable && w->cfg.accept)
        verdict = w->cfg.accept(w->cfg.accept_ud, &id);
    pod_identity_free(&id);
    return verdict;
}

/* For adopt_rotated: false when the file is read or needs nothing, true when
 * it waits for the rules with *owed_bytes due. */
static bool rotated_waits(watcher *w, const char *path, const struct stat *st,
                          uint64_t *owed_bytes)
{
    source *held = find_source(w, st, path, nullptr);
    if (held) {
        /* Already read through a held descriptor; this rotated name sets its
         * place among the rotations and names its position from now on. */
        if (held->fd >= 0) {
            held->stamp = rotation_stamp(path);
            if (w->cp && !held->compressed)
                checkpoint_moved(w->cp, held->dev, held->ino, held->birth_ns, path);
        }
        return false;
    }

    uint64_t birth = path_birth_ns(path);

    /* A stop with bytes due: as for a live file. */
    checkpoint_owed owed;
    if (checkpoint_owes(w->cp, st->st_dev, st->st_ino, birth, path, true, &owed)) {
        bool unroutable;
        if (rotated_verdict(w, path, &unroutable) != FILTER_UNKNOWN) {
            adopt_owing(w, path, st, birth, owed, true);
            return false;
        }
        uint64_t size = (uint64_t)st->st_size;
        uint64_t to   = owed.until < size ? owed.until : size;
        *owed_bytes   = to > owed.from ? to - owed.from : 0;
        if (owed.resume && size > owed.resume)
            *owed_bytes += size - owed.resume;
        return true;
    }

    /* A mark in place of a position: nothing in this file is due. */
    if (checkpoint_skipped_rotated(w->cp, st->st_dev, st->st_ino, birth, path))
        return false;

    uint64_t offset;
    bool     named = checkpoint_lookup_rotated(w->cp, st->st_dev, st->st_ino, birth, path, &offset);
    if (!named) {
        /* No entry. If the positions record drained rotations, it was never
         * read (the agent was down across two rotations): read it from the
         * start. Otherwise (fresh node, older positions) reading would replay
         * every rotation, so it is marked. Only at the first scan, and not
         * when the positions were unusable (then a replay is the cost). */
        if (!w->initial_scan_done && !checkpoint_unknown(w->cp) &&
            (!checkpoint_existed(w->cp) || !checkpoint_records_drained(w->cp))) {
            checkpoint_skip(w->cp, st->st_dev, st->st_ino, birth, path);
            return false;
        }
        offset = 0;
    }
    bool no_positions = !named && !w->initial_scan_done && checkpoint_unknown(w->cp);
    if (offset >= (uint64_t)st->st_size)
        return false; /* nothing due; the collector drops the position with the file */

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

    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        int err = errno;
        if (err != ENOENT) {
            log_warn("watcher: cannot open %s: %s", path, strerror(err));
            open_refused(w, err);
        }
        return false;
    }
    struct stat opened;
    if (fstat(fd, &opened) != 0 || opened.st_dev != st->st_dev || opened.st_ino != st->st_ino) {
        close(fd);
        return false;
    }

    source *src = source_new(path, st->st_dev, st->st_ino, w->cfg.inflight_per_file);
    if (!src) {
        close(fd);
        return false;
    }
    src->fd       = fd;
    src->seen     = true;
    src->birth_ns = file_birth_ns(fd);
    adopt_identity_of_the_log_it_was(src, path);
    warn_if_unidentified(src);
    offset = vouched_offset(w, src, &opened, offset, &named);
    source_seek(src, offset);
    tailer_resume(src, named);
    if (named)
        recall_voices(w, src, offset);
    if (!push_source(w, src)) {
        source_release(src);
        return false;
    }
    src->wd            = add_file_watch(w, src);
    src->retired       = true;
    src->maybe_more    = true;
    src->idle_since_ms = now_mono_ms();
    metric_inc(w->m.files_discovered);
    uint64_t left = (uint64_t)st->st_size > offset ? (uint64_t)st->st_size - offset : 0;
    metric_inc(w->m.rotated_files[ROTATED_PLAIN]);
    metric_add(w->m.rotated_bytes[ROTATED_PLAIN], left);
    if (no_positions)
        read_again_from_start(w, REREAD_NO_POSITIONS, (uint64_t)st->st_size);
    log_info("watcher: draining %s from offset %llu: it rotated with %llu byte(s) still owed",
             path, (unsigned long long)offset, (unsigned long long)left);
    return false;
}

/* The deferred entry for a rotated log: its own, or its live log's under the
 * old name (same inode). Matched on name too, as the inode may be reused. */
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

/* A rotated file with undelivered bytes (or no entry) is adopted as a
 * retired file: read to its end, held for the linger, closed. Filters and
 * rules are asked as for its 0.log: an excluded one keeps its position; one
 * the rules discard gets a mark. */
static void adopt_rotated(watcher *w, const char *path, const struct stat *st)
{
    uint64_t  owed = 0;
    bool      waits = rotated_waits(w, path, st, &owed);
    deferred *d     = deferred_find_rotated(w, st, path);
    if (!waits) {
        /* Read, or nothing due: nothing is lost if it goes. */
        if (d && !d->decided)
            deferred_drop_at(w, (uint32_t)(d - w->deferred_files));
        return;
    }
    w->scan_deferred++;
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

/* "0.log.20260821-120000.gz": the kubelet compresses a rotation at the next
 * one and deletes the plain file. Read only for what a position on it says is
 * due: moved there by checkpoint_gc(), or set at byte zero by a start's first
 * scan (checkpoint_copy_found). A copy read or not wanted keeps a mark. */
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

/* Far past any rotation the kubelet makes, and a bound on what one copy can
 * put on the disk the positions are on. */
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

/* An unlinked file beside the positions (on the node's disk, written only by
 * the agent) holding what `gz` decodes to, read like a plain file. -1 on
 * failure with *err set, or 0 when there is nothing to decode. A copy damaged
 * part way yields what decodes up to there. */
static int decompressed_copy(watcher *w, int gz, const struct stat *st, const char *path,
                             int *err)
{
    *err            = 0;
    const char *dir = w->cp ? checkpoint_dir(w->cp) : nullptr;
    if (!dir || st->st_size <= 0)
        return -1;
    /* Without O_TMPFILE support, a named file unlinked at once. */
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

/* What `gz` decodes to, from its trailer (the one member's length mod 4 GiB),
 * but never less than the file: a smaller trailer means past 4 GiB. */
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

/* The bytes the copies being read decoded into, beside the positions. */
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

/* The failure the last attempt at the copy `st` met, if any. */
static copy_failure *copy_failure_of(watcher *w, const struct stat *st)
{
    for (uint32_t i = 0; i < w->copy_failed_count; i++)
        if (w->copy_failed[i].dev == st->st_dev && w->copy_failed[i].ino == st->st_ino)
            return &w->copy_failed[i];
    return nullptr;
}

/* Records a failed attempt at `st`, replacing the oldest when full. */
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

/* The copy `st` decompressed: clear its failure. */
static void copy_decompressed(watcher *w, const struct stat *st)
{
    copy_failure *f = copy_failure_of(w, st);
    if (f)
        *f = w->copy_failed[--w->copy_failed_count];
}

/* A compressed rotation an entry names: the bytes its position says are due
 * are read from what it decodes to. A stop's due bytes are handled as for a
 * plain rotation (adopt_owing()). */
static void adopt_compressed(watcher *w, const char *path, const struct stat *st)
{
    if (!w->cp || find_source(w, st, path, nullptr))
        return;
    uint64_t birth = path_birth_ns(path);
    /* At a directory's first scan, enter a copy the positions do not name. */
    if (w->scan_first_look)
        checkpoint_copy_found(w->cp, st->st_dev, st->st_ino, birth, path);
    uint64_t        offset = 0;
    checkpoint_owed owed;
    bool            stopped =
        checkpoint_owes(w->cp, st->st_dev, st->st_ino, birth, path, true, &owed);
    if (!stopped &&
        !checkpoint_lookup_rotated(w->cp, st->st_dev, st->st_ino, birth, path, &offset))
        return;

    bool          unroutable;
    filter_result verdict = rotated_verdict(w, path, &unroutable);
    if (stopped) {
        if (verdict == FILTER_UNKNOWN)
            return; /* the next scan asks again */
        offset = owed.from;
    } else if (unroutable || verdict == FILTER_SUPPRESS) {
        checkpoint_skip(w->cp, st->st_dev, st->st_ino, birth, path);
        return;
    } else if (verdict != FILTER_ACCEPT) {
        return; /* the next scan asks again */
    }
    if (w->count >= w->cfg.max_open_files) {
        note_limit(w, path);
        return;
    }
    const copy_failure *failed = copy_failure_of(w, st);
    if (failed && now_mono_ms() - failed->at_ms < COPY_RETRY_MS) {
        w->scan_unopened[failed->cause]++;
        return;
    }

    int gz = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (gz < 0) {
        int err = errno;
        if (err != ENOENT) {
            log_warn("watcher: cannot open %s: %s", path, strerror(err));
            open_refused(w, err);
        }
        return;
    }
    struct stat opened;
    if (fstat(gz, &opened) != 0 || opened.st_dev != st->st_dev || opened.st_ino != st->st_ino) {
        close(gz);
        return;
    }
    /* Decoded copies plus held deleted files stay within max_deleted_bytes;
     * past it the copy waits for a later scan. One is read whatever its size. */
    uint64_t in_use = decoded_held(w);
    if (w->cfg.max_deleted_bytes && in_use &&
        in_use + deleted_held(w) + decoded_length(gz, &opened) > w->cfg.max_deleted_bytes) {
        close(gz);
        w->scan_copies_waiting++;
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
        /* Shorter than the stop: what is there is all that is due. */
        if (owed.until > size)
            owed.until = size;
        if (owed.resume > size)
            owed.resume = size;
    }
    /* Nothing past the position (empty, or read to its end by an earlier
     * run): mark it like a read copy (checkpoint_source()), or every scan
     * would decompress it again. A stop with nothing due is just saved. */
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

    source *src = source_new(path, st->st_dev, st->st_ino, w->cfg.inflight_per_file);
    if (!src) {
        close(fd);
        return;
    }
    src->fd         = fd;
    src->seen       = true;
    src->birth_ns   = born;
    src->compressed = true;
    adopt_identity_of_the_log_it_was(src, path);
    warn_if_unidentified(src);
    bool named = true;
    offset     = vouched_offset(w, src, &plain, offset, &named);
    source_seek(src, offset);
    tailer_resume(src, named);
    if (named)
        recall_voices(w, src, offset);
    if (!push_source(w, src)) {
        source_release(src);
        return;
    }
    src->wd            = add_file_watch(w, src);
    src->retired       = true;
    src->maybe_more    = true;
    src->idle_since_ms = now_mono_ms();
    metric_inc(w->m.files_discovered);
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

/* A container's files go out in the order they were written.
 *
 * Loki refuses for good an entry further behind a stream's newest than its
 * out-of-order window (an hour by default), so after an outage an earlier
 * file's backlog read beside a later file would be lost. So a file is not
 * read while an earlier one has bytes unread, a group open, or records
 * unacknowledged (batches complete out of order).
 *
 * Order: instance number (N in N.log), then birth time (kept across renames).
 * Without birth times: rotations by stamp, then the live file. Compressed
 * copies come first by stamp (a copy is born after the next file); a rotated
 * file seen under no rotated name goes after the stamped ones. Ties go in
 * adoption order. */

/* Where a file stands among its container's files. */
typedef struct {
    source  *src;
    size_t   dir;      /* the length of its directory, which is its container */
    bool     ranked;   /* a name of the kubelet's, which the rest is read from */
    uint64_t instance; /* the restart count the name begins with */
    bool     copy;     /* the kubelet's compressed copy of a rotation */
    unsigned kind;     /* by name: 0 rotated, 1 rotated to a name no scan saw, 2 live */
    uint64_t when;     /* its birth time, or by name the stamp it was rotated at */
} file_place;

/* The stamp of a rotated name (0.log.20260821-120000) as 20260821120000.
 * The kubelet's stamps have a fixed width, so the numbers sort as times. */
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

/* A file's place by its name: order_containers() puts the birth times in
 * where there are any. */
static void place_of(source *src, file_place *f)
{
    const char *slash = strrchr(src->path, '/');
    const char *p     = slash ? slash + 1 : src->path;
    *f = (file_place){ .src = src, .dir = slash ? (size_t)(slash - src->path) : 0 };
    if (*p < '0' || *p > '9')
        return;
    for (; *p >= '0' && *p <= '9'; p++)
        f->instance = f->instance * 10 + (uint64_t)(*p - '0');
    if (strncmp(p, ".log", 4) != 0)
        return;
    if (p[4] == '.') {
        f->when = rotation_stamp(src->path);
        f->copy = src->compressed;
    } else if (p[4] != '\0') {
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

/* Container by container, each container's files oldest first. Ties go in
 * adoption order, so the order is total. */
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

/* Nothing more will come out of it: read to its end, no group open, nothing
 * left to hand over. A finished file's unended last line is waited for and
 * sent at its end (tailer_flush_eof); other unended bytes go at close. */
static bool spent(const source *src)
{
    if (src->fd < 0 || src->excluded)
        return !tailer_has_buffered(src);
    return src->eof && !src->maybe_more && !src->join_active && !tailer_last_line_open(src);
}

/* Nothing left that a later file of its container could overtake: spent,
 * and every record it gave acknowledged. */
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

/* Marks files that will not be written again. A newly finished file is read
 * once more to its end, as a newly superseded one is. */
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

/* After a scan: sets each file's `ahead` (the latest earlier file of its
 * container with anything due) and whether a later instance has started. */
static void order_containers(watcher *w)
{
    if (w->count == 0)
        return;
    file_place *by = malloc(w->count * sizeof(*by));
    if (!by)
        return; /* the order is kept as it was until the next scan */

    /* By birth time when every ranked file has one (all or none, per node). */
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
        uint64_t latest = by[end - 1].instance; /* the named sort last, by instance */
        source  *owing  = nullptr;              /* the latest earlier file still owing */
        for (uint32_t k = i; k < end; k++) {
            source *src = by[k].src;
            if (!by[k].ranked) {
                set_ahead(src, nullptr);
                src->superseded = false;
                continue;
            }
            /* A newly superseded file is read once more to its end: a last
             * line inotify has not reported yet is part of what the next
             * instance waits for, and a failed read fails again as its end. */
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

/* Whether src waits for the file its container wrote before it. Delivered
 * files are skipped: a file with nothing due holds nobody back. */
static bool held_back(source *src)
{
    while (src->ahead && delivered(src->ahead))
        set_ahead(src, src->ahead->ahead);
    return src->ahead != nullptr;
}

/* A directory the scan could not read for a reason other than its absence
 * (descriptors, memory, permissions). Its files were not seen, not gone. */
static void scan_failed(watcher *w, const char *dir)
{
    int err = errno;
    if (!w->scan_incomplete)
        log_warn("watcher: cannot read %s: %s; retiring nothing under it this scan", dir,
                 strerror(err));
    list_refused(w, err);
    w->scan_incomplete = true;
    if (w->scan_failed_dirs < WATCHER_FAILED_DIRS &&
        (w->scan_failed_dir[w->scan_failed_dirs] = strdup(dir)) != nullptr)
        w->scan_failed_dirs++;
    else
        w->scan_failed_all = true;
}

/* Whether the last scan could not read where this file is. Only the
 * unreadable directory's files are kept: stopping retirement node-wide would
 * keep every gone file open until the file limit blocks new ones. */
static bool scan_missed(const watcher *w, const char *path)
{
    if (!w->scan_incomplete)
        return false;
    if (w->scan_failed_all)
        return true;
    for (unsigned i = 0; i < w->scan_failed_dirs; i++) {
        size_t n = strlen(w->scan_failed_dir[i]);
        if (strncmp(path, w->scan_failed_dir[i], n) == 0 && path[n] == '/')
            return true;
    }
    return false;
}

/* Whether `dir` is `in`, or under it. */
static bool dir_within(const char *dir, const char *in)
{
    size_t n = strlen(in);
    return strncmp(dir, in, n) == 0 && (dir[n] == '\0' || dir[n] == '/');
}

/* Whether a scan listing `dir` is the first look at it since the start. */
static bool first_look_at(const watcher *w, const char *dir)
{
    if (!w->initial_scan_done || w->unjudged_all)
        return true;
    for (unsigned i = 0; i < w->unjudged_count; i++)
        if (dir_within(dir, w->unjudged[i]))
            return true;
    return false;
}

/* `dir`, kept among the directories still to be looked at first, once. */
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

/* After a scan: keeps, of the directories still awaiting a first look, those
 * it did not list (at the first scan, those it could not). */
static void note_unjudged(watcher *w)
{
    bool every = !w->initial_scan_done || w->unjudged_all;
    if (!every && w->unjudged_count == 0)
        return;
    if (w->scan_failed_all) {
        /* What was listed is unknown, so all are still awaited. */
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
        /* An awaited dir inside a failed one, or a failed one inside it. */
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

/* A file's rank by name: "<n>.log" is instance n's live file,
 * "<n>.log.<stamp>" a rotation. A name with no instance sorts last. */
static dir_file rank_of(const char *name, bool current, size_t at)
{
    dir_file f = {
        .instance = UINT64_MAX,
        .when     = current ? UINT64_MAX : rotation_stamp(name),
        .at       = at,
        .current  = current,
    };
    uint64_t    n = 0;
    const char *p = name;
    if (*p < '0' || *p > '9')
        return f;
    for (; *p >= '0' && *p <= '9'; p++) {
        if (n > (UINT64_MAX - 9) / 10)
            return f;
        n = n * 10 + (uint64_t)(*p - '0');
    }
    if (strncmp(p, ".log", 4) == 0)
        f.instance = n;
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
    /* Under any name: a file closed with bytes unread is still on the node. */
    unread_seen(w, &st);
    if (current)
        adopt_file(w, path, &st);
    else if (compressed)
        adopt_compressed(w, path, &st);
    else
        adopt_rotated(w, path, &st);
}

/* After a directory's last entry: a read that failed part way left the rest
 * unseen (scan_failed()). ENOENT is a directory removed while read. */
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

    add_watch(w, dir, DIR_WATCH_MASK, WATCH_DIR, nullptr);

    /* Files are taken in write order, so at input.max_open_files the earliest
     * with bytes due gets the slot (order_containers). The latest instance is
     * noted so earlier instances' files are known finished (adopt_file). */
    const char *name;
    uint32_t    count      = 0;
    bool        sorted     = true;
    /* Copies are listed while a position names one to read, and at the first
     * look at the directory, when copies with no position are judged. */
    w->scan_first_look     = first_look_at(w, dir);
    bool        compressed = w->cp && (w->scan_first_look ||
                                       checkpoint_names_compressed(w->cp));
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
        if (current && log_instance(name, &instance) &&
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
        /* Nothing to sort is no array at all, which qsort may not be given. */
        if (count > 1)
            qsort(w->scan_files, count, sizeof(*w->scan_files), by_written);
        for (uint32_t i = 0; i < count; i++)
            adopt_named(w, dir, w->scan_names.p + w->scan_files[i].at, w->scan_files[i].current);
    } else if (!dirread_rewind(&d)) {
        scan_failed(w, dir);
    } else {
        /* No memory to put them in order: in the order they are listed. */
        while ((name = dirread_next(&d, nullptr)) != nullptr) {
            bool current = is_current_log(name);
            if (name[0] != '.' && (current || is_rotated_log(name) ||
                                   (compressed && is_compressed_rotation(name))))
                adopt_named(w, dir, name, current);
        }
        scan_read_out(w, dir, &d);
    }
    w->scan_latest_known = false;
    w->scan_first_look   = false;
    dirread_close(&d);
}

static void scan_pod_dir(watcher *w, const char *dir)
{
    dirread d;
    if (!dirread_open(&d, dir)) {
        if (errno != ENOENT)
            scan_failed(w, dir);
        return;
    }

    add_watch(w, dir, DIR_WATCH_MASK, WATCH_DIR, nullptr);

    const char   *name;
    unsigned char type;
    while ((name = dirread_next(&d, &type)) != nullptr) {
        if (name[0] == '.')
            continue;
        char path[PATH_MAX];
        if (entry_is_dir(dir, name, type, path, sizeof(path)))
            scan_container_dir(w, path);
    }
    scan_read_out(w, dir, &d);
    dirread_close(&d);
}

/* A rule now discards everything from a file being read: stop where reading
 * is, saved at once so a restart rereads only the unacknowledged part. */
static void stop_by_rule(watcher *w, source *src)
{
    src->retired         = true;
    src->excluded        = true;
    src->forget_position = true;
    src->stop_at         = src->read_offset;
    src->revive          = false;
    src->idle_since_ms   = now_mono_ms();
    checkpoint_stopped(w, src);
}

/* Decisions a restart must find (a file stopped by the rules, or allowed
 * again) are written at once, not at the next interval, or a restart would
 * lose or replay lines. They are rare, and a scan writes once. */
static void flush_decisions(watcher *w)
{
    if (checkpoint_urgent(w->cp))
        (void)checkpoint_flush(w->cp); /* a failure counts itself and says why */
}

void watcher_scan(watcher *w)
{
    /* At shutdown nothing new is taken up: see watcher_drain_begin(). */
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
    w->scan_filtered      = 0;
    w->scan_unrouted      = 0;
    w->scan_collect_off   = 0;
    w->scan_deferred      = 0;
    w->scan_limit_hits    = 0;
    w->scan_deferred_full = 0;
    w->scan_copies_waiting = 0;
    memset(w->scan_unopened, 0, sizeof(w->scan_unopened));
    memset(w->scan_unlisted, 0, sizeof(w->scan_unlisted));
    memset(w->scan_unwatched, 0, sizeof(w->scan_unwatched));
    w->scan_incomplete    = false;
    w->scan_failed_all    = false;
    for (unsigned i = 0; i < w->scan_failed_dirs; i++)
        free(w->scan_failed_dir[i]);
    w->scan_failed_dirs = 0;

    dirread d;
    if (!dirread_open(&d, w->cfg.pods_dir)) {
        /* Unlike a missing pod directory, a missing root is every log on
         * the node, and is counted as a failure. */
        int err = errno;
        log_warn("watcher: cannot open %s: %s", w->cfg.pods_dir, strerror(err));
        list_refused(w, err);
        w->scan_incomplete = true;
        w->scan_failed_all = true;
    } else {
        add_watch(w, w->cfg.pods_dir, DIR_WATCH_MASK, WATCH_DIR, nullptr);
        const char   *name;
        unsigned char type;
        while ((name = dirread_next(&d, &type)) != nullptr) {
            if (name[0] == '.')
                continue;
            char path[PATH_MAX];
            if (entry_is_dir(w->cfg.pods_dir, name, type, path, sizeof(path)))
                scan_pod_dir(w, path);
        }
        /* The root read part way: every pod after the failure is unseen. */
        if (d.error) {
            log_warn("watcher: cannot read %s: %s; retiring nothing this scan", w->cfg.pods_dir,
                     strerror(d.error));
            list_refused(w, d.error);
            w->scan_incomplete = true;
            w->scan_failed_all = true;
        }
        dirread_close(&d);
    }
    if (!w->scan_incomplete)
        sweep_dir_watches(w);

    /* A file the scan did not find was renamed or deleted: retire it, reading
     * on through its descriptor. Not where the scan fell short, or a whole
     * unreadable directory would be closed and reopened from checkpoints. */
    for (uint32_t i = 0; i < w->count; i++) {
        source *src = w->sources[i];
        if (src->seen || src->retired || scan_missed(w, src->path))
            continue;
        src->retired       = true;
        src->maybe_more    = true;
        src->idle_since_ms = now_mono_ms();
        char who[SOURCE_DESCRIBE_MAX];
        log_debug("watcher: %s rotated away at offset %llu, draining what is left (%s)",
                  source_describe(src, who, sizeof who), (unsigned long long)src->read_offset,
                  src->path);
    }

    /* A filter or rule can start refusing a file being read (annotation
     * edited, pod cache caught up, pushed override): it is retired. Not asked
     * of a stopped file, one delivering a stop's due bytes (note_lift()), or
     * one the scan could not see. */
    if (w->cfg.accept || w->cfg.routes_nowhere) {
        for (uint32_t i = 0; i < w->count; i++) {
            source *src = w->sources[i];
            if (src->excluded || src->forget_position || src->fd < 0 ||
                (!src->seen && !src->retired))
                continue;

            if (w->cfg.routes_nowhere &&
                w->cfg.routes_nowhere(w->cfg.routes_nowhere_ud, &src->pod)) {
                log_info("watcher: every record from %s is discarded by the rules, stopping it",
                         src->path);
                stop_by_rule(w, src);
                metric_inc(w->m.retired_unrouted);
                continue;
            }

            filter_result v =
                w->cfg.accept ? w->cfg.accept(w->cfg.accept_ud, &src->pod) : FILTER_ACCEPT;
            if (v == FILTER_SUPPRESS) {
                log_info("watcher: collection for %s is turned off by the app configuration, "
                         "stopping it",
                         src->path);
                stop_by_rule(w, src);
                metric_inc(w->m.retired_collect);
                continue;
            }
            if (v != FILTER_REJECT)
                continue;
            log_info("watcher: %s no longer passes the input filter, stopping it", src->path);
            src->retired       = true;
            src->excluded      = true;
            src->idle_since_ms = now_mono_ms();
            metric_inc(w->m.retired_by_filter);
        }
    }

    /* Likewise deferred files, unless the scan merely missed them. */
    deferred_sweep(w);
    unread_sweep(w);

    order_containers(w);

    if (!w->scan_limit_hits)
        w->limit_warned = false;
    if (!w->scan_deferred_full)
        w->deferred_full_warned = false;
    if (w->scan_copies_waiting && !w->copies_waiting_said)
        log_info("watcher: %u compressed cop%s wait%s to be read: what the copies being read "
                 "decoded into, with the deleted files held open, is at input.max_deleted_bytes "
                 "(%llu)",
                 w->scan_copies_waiting, w->scan_copies_waiting == 1 ? "y" : "ies",
                 w->scan_copies_waiting == 1 ? "s" : "", (unsigned long long)w->cfg.max_deleted_bytes);
    w->copies_waiting_said = w->scan_copies_waiting != 0;
    flush_decisions(w);

    note_unjudged(w);
    w->initial_scan_done = true;
    metric_set(w->m.files_open, w->count);
    metric_set(w->m.filtered, w->scan_filtered);
    metric_set(w->m.unrouted, w->scan_unrouted);
    metric_set(w->m.collect_off, w->scan_collect_off);
    /* Only files waiting on pod metadata, which shows a stuck filter; files
     * the rules discard have their own gauge. */
    metric_set(w->m.deferred, w->scan_deferred);

    /* Gauges, valid until the next scan: a window over the counters would
     * read empty between scans far apart while files stay unread. */
    metric_set(w->m.over_limit, w->scan_limit_hits);
    for (unsigned c = 0; c < FILE_ERR_CAUSES; c++) {
        metric_set(w->m.unopened[c], w->scan_unopened[c]);
        metric_set(w->m.unlisted[c], w->scan_unlisted[c]);
    }
    for (unsigned c = 0; c < WATCH_ERR_CAUSES; c++)
        metric_set(w->m.unwatched[c], w->scan_unwatched[c]);
}

/* ------------------------------------------------------------- inotify -- */

static void handle_event(watcher *w, const struct inotify_event *e)
{
    metric_inc(w->m.inotify_events);

    /* The queue overflowed and events were lost (wd == -1): any file may
     * have grown and any directory changed, so treat everything as stale. */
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
    /* Aligned: the packed inotify_event structs are walked in place. */
    _Alignas(struct inotify_event) char buffer[8192];
    bool                                any = false;

    for (;;) {
        ssize_t n = read(w->inotify_fd, buffer, sizeof(buffer));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return any; /* EAGAIN: drained */
        }
        if (n == 0)
            return any;
        any = true;

        for (char *p = buffer; p < buffer + n;) {
            const struct inotify_event *e = (const struct inotify_event *)(void *)p;
            handle_event(w, e);
            p += sizeof(*e) + e->len;
        }

        /* Whole events fill the buffer while the next fits, so a read that
         * left room for the largest event emptied the queue; skip the extra
         * read (a system call per line on a quiet node). */
        if ((size_t)n + sizeof(struct inotify_event) + NAME_MAX + 1 <= sizeof(buffer))
            return any;
    }
}

/* Something was written, created or renamed under the tree.
 *
 * Events are read at once, so occasional lines and short bursts are read
 * immediately. But the WATCHER_HOLD_AFTER'th read in a row within
 * read_interval means steady writing, where each line costs a wakeup, three
 * system calls and a file switch. The descriptor is then removed from the
 * loop (left in it, inotify still wakes the agent on every write) and
 * hold_timer reads the queue once an interval, finding runs of lines per
 * file. An interval with nothing queued ends the hold. A line thus waits at
 * most the interval; only the queue is held, not the lines. An overflow
 * rescans everything, so the interval is capped at a second. */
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

/* The interval is up: read what was queued meanwhile. */
static void on_hold_timer(void *ud)
{
    watcher *w = ud;
    if (!w->holding)
        return;

    bool     any = read_events(w);
    uint64_t gap = w->cfg.read_interval_ms;
    w->events_read_ms = loop_now_ms(w->loop);

    /* Still being written: again in an interval. Also when polling cannot be
     * resumed, since this timer is then the only thing that notices writes. */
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

/* Whether the file still needs its termination record: a live log, read as
 * the rules have it. Its source is kept until the record is made or never
 * will be; its descriptor closes like any finished file's. */
static bool end_awaited(const source *src)
{
    return src->end_owed && (src->end_gone || (src->finished && !src->retired)) &&
           !src->compressed && !src->excluded && !src->forget_position && !src->read_failed;
}

/* Arms the timer for the soonest thing no event will bring: a group's flush
 * timeout, a rotated file's linger, a retry after a full sink, a status
 * wait. Everything else follows a write, rename or sink response, which wake
 * the loop anyway; with nothing due an idle node sleeps. */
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
        /* Awaiting its termination record: until the status wait ends, or to
         * retry a full sink. */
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
    /* A time already past is work this pass was turned away from. */
    loop_timer_set(w->loop, w->due_timer, due > now ? due - now : WATCHER_TICK_MS);
}

/* Records the file's size beside its position (checkpoint_seen), counted as
 * undelivered by a start that finds it gone. Skipped for a file read to its
 * end and unwritten since; 0 for a filtered file, skipped on purpose. */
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

/* Updates the file's entry in the table the position file is written from.
 * A rotated file's position follows it while it holds unacknowledged bytes,
 * so a restart drains them from 0.log.<timestamp>; it is kept once drained
 * too, as a missing entry tells a later start a rotation was never read.
 * A deleted file's position stays at the last confirmed byte while anything
 * is undelivered, so a start reads the rest from the compressed copy
 * (checkpoint_gc) or counts the loss; once delivered it is dropped at once,
 * or pod churn would make every flush rewrite and fsync dead entries. A
 * copy's position becomes a mark once delivered. A decided stop becomes a
 * skip mark once nothing is due (checkpoint_stopped()); a filter exclusion
 * keeps its position, so lifting the filter resumes it. */
static void checkpoint_source(watcher *w, source *src)
{
    if (src->forget_position) {
        checkpoint_stopped(w, src);
    } else if ((src->retired || src->finished) && !src->excluded && src->unlinked) {
        if (delivered(src)) {
            /* Gone and delivered: the entry now only marks the compressed
             * copy, if any, as read. Done once, with the current guard to find
             * the copy; a file that came and went gets an entry for it. */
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
        /* A copy read to its end and delivered: marked while it is on the
         * node, so no start reads it again. */
        checkpoint_skip(w->cp, src->dev, src->ino, src->birth_ns, src->path);
    } else if (src->fd < 0) {
        /* Closed and recorded (reap()): only updated from now on. Recreated
         * after collection, it would claim the next file given that inode at
         * that name. */
        (void)checkpoint_update_kept(w->cp, src);
    } else if (src->retired && !src->excluded) {
        /* Kept when drained too: a rotated file with no entry is read from
         * byte zero by adopt_rotated. Birth time tells a reused inode apart. */
        if (!checkpoint_update_kept(w->cp, src))
            checkpoint_update(w->cp, src);
        note_size(w, src);
    } else {
        checkpoint_update(w->cp, src);
        note_size(w, src);
    }
}

/* What a file the rules stopped leaves on disk: while anything read before
 * the stop is unacknowledged (in flight, buffered, or not yet reread), a
 * stop with the bytes from the position to the stop due and where reading
 * resumes if allowed; afterwards the resume point, or a mark. */
static void checkpoint_stopped(watcher *w, source *src)
{
    bool done = src->fd < 0 && !tailer_has_buffered(src) && source_inflight(src) == 0;
    checkpoint_owed owed = {
        .from   = done ? src->stop_at : src->safe_offset,
        .until  = src->stop_at,
        .resume = src->revive ? src->revive_at : 0,
    };
    checkpoint_stop(w->cp, src->dev, src->ino, src->birth_ns, src->path, &owed);
    /* A start that finds the file rotated and gone may have to read the due
     * bytes from a compressed copy. */
    checkpoint_take_guard(w->cp, src);
}

/* What became of a file a scan did not find at its name. */
typedef enum { GONE_NOT, GONE_ROTATED, GONE_DELETED } gone_how;

/* Renamed or deleted, for the termination record: a rotated log's instance
 * writes on in a new file, while a deleted log (a pod's, removed with it) is
 * the instance's last. Deleted means no name and no link left; a file still
 * at its name was just missed by the scan. */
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

/* Emits the termination record (input.termination_records) once, when a
 * finished file is read to its end with nothing left to hand over and the
 * pod's status says how the instance ended. An unknown status is waited for
 * up to end_wait_ms; one that never will be known means no record. */
static void say_end(watcher *w, source *src, uint64_t now)
{
    if (!src->end_owed)
        return;
    if (src->compressed || src->forget_position || (src->retired && src->excluded)) {
        src->end_owed = false; /* not its instance's last file, or not read on */
        return;
    }
    if (src->retired) {
        gone_how how = how_gone(src);
        if (how == GONE_ROTATED)
            src->end_owed = false;
        if (how != GONE_DELETED)
            return;
    }
    /* Bytes past a failed read are read by a later scan, and the record
     * follows them. A deleted file has no later scan. */
    if (src->read_failed) {
        if (src->end_gone) {
            src->end_owed = false;
            metric_inc(w->m.ends_unknown);
        }
        return;
    }
    /* A deleted log gets no more writes, whatever the pod's status says. */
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
            src->end_wait_ms = 0; /* a full sink: offered again at the next tick */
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

/* Retires drained sources, and frees those whose records are all
 * acknowledged. */
static void reap(watcher *w)
{
    uint64_t now = now_mono_ms();

    for (uint32_t i = 0; i < w->count;) {
        source *src = w->sources[i];

        /* Reading a stop's due bytes and read up to the stop: stop again. */
        if (src->forget_position && !src->excluded && src->read_offset >= src->stop_at) {
            src->retired       = true;
            src->excluded      = true;
            src->idle_since_ms = now;
        }

        /* Deleted (no links) and renamed can only be told apart while the
         * descriptor is open; a compressed copy's own file says nothing. Bytes
         * past the read offset are read before the file counts as drained. */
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
         * group (that line starts the successor), so the group closes now,
         * not at the timeout, which would also count a false cut. A write
         * racing the rename opens a new group, closed on a later pass. Same
         * for a file nothing more will be written to: the next instance's
         * file waits for it. */
        if ((src->retired || src->finished) && src->fd >= 0 && src->eof && !src->maybe_more &&
            (src->join_active || tailer_last_line_open(src)))
            tailer_flush_eof(&w->t, src);
        say_end(w, src, now);

        /* `eof` means the last read was empty, not that the file is done:
         * the writer may still write after the rename, and closing drops the
         * watch. So a retired file is held until quiet for the linger
         * (`maybe_more` keeps it open in the pass that retired it). An
         * excluded file is not held. */
        bool quiet = src->excluded || (src->eof && !src->maybe_more &&
                                       now - src->idle_since_ms >= w->cfg.rotated_linger_ms);

        /* `pending` is not part of this, or a file ending without a newline
         * would never close; tailer_flush() emits those bytes as a truncated
         * record. A finished file closes once quiet too, or it would hold its
         * slot as long as the kubelet keeps it. */
        if ((src->retired || src->finished) && quiet && src->fd >= 0) {
            /* A deleted file loses its bytes past a failed read, counted as
             * let go unread; one still on the node is read on by a later scan,
             * or counted then if deleted meanwhile. */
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
            /* A decided stop drops its position once acknowledged
             * (checkpoint_source()), so no adoption replays the stopped part. */
            checkpoint_source(w, src);
            drop_file_watch(w, src);
            close(src->fd);
            src->fd = -1;
        }

        /* A full sink queue can refuse the flush above; the file is closed,
         * so retry here until the last entry is handed over. */
        if (src->fd < 0 && tailer_has_buffered(src))
            tailer_flush(&w->t, src);

        /* Kept until every record is acknowledged, so the last checkpoint is
         * exact, and until its termination record is settled (say_end). */
        if (src->fd < 0 && !tailer_has_buffered(src) && source_inflight(src) == 0 &&
            !end_awaited(src)) {
            if (src->forget_position && src->revive) {
                /* Allowed again before its last records were acknowledged:
                 * reading resumes where the file ended then. */
                checkpoint_stopped(w, src);
                deferred_remove(w, src->dev, src->ino);
            } else if (src->forget_position) {
                checkpoint_stopped(w, src);
                /* The decided entry outlives the source (and the mark, the
                 * process), so a revival starts at the file's end. */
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

    /* Files are checked whenever the pods change, so a termination record is
     * made as soon as the status says so, not at the next scan. */
    if (w->cfg.termination_records && w->t.meta.generation) {
        uint32_t gen = w->t.meta.generation(w->t.meta.ud);
        if (gen != w->end_gen) {
            w->end_gen = gen;
            note_finished(w);
        }
    }

    /* A timeout closes a group when the container falls silent. Not during
     * shutdown on a file written past the drain's end: what follows may be
     * more of the group, and the next start reads it whole. */
    uint64_t now = now_mono_ms();
    for (uint32_t i = 0; i < w->count; i++) {
        source *src = w->sources[i];
        if (src->join_active && !(src->drain_capped && went_on_past_the_stop(src)))
            tailer_flush_expired(&w->t, src, now);
    }

    size_t budget = w->cfg.iteration_budget;
    bool   more   = false;

    w->blocked = false;

    /* How many files have something to read: what there is room for
     * downstream is shared among them. */
    uint32_t waiting = 0;
    for (uint32_t i = 0; i < w->count; i++) {
        source *src  = w->sources[i];
        bool    held = held_back(src);
        waiting += !held && !(src->fd < 0 || src->excluded || (src->eof && !src->maybe_more));
    }

    /* The first file read this pass; the next pass starts after it. */
    uint32_t first = UINT32_MAX;

    for (uint32_t i = 0; i < w->count; i++) {
        uint32_t at  = (w->cursor + i) % w->count;
        source  *src = w->sources[at];
        if (src->fd < 0 || src->excluded || (src->eof && !src->maybe_more))
            continue;
        if (held_back(src)) {
            /* Waiting for the file its container wrote before it; see below. */
            w->blocked = true;
            continue;
        }
        if (budget == 0) {
            more = true;
            break;
        }
        if (first == UINT32_MAX)
            first = at;

        /* A per-source slice, so one chatty container cannot use the whole
         * budget, and no more than its share downstream (tailer_share()). */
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
            /* Backpressure: do not spin; the sinks, not run yet this turn,
             * unblock it, and agent_work() asks again after them. */
            src->maybe_more = true;
            w->blocked      = true;
            continue;
        }
        if (n == slice)
            more = true;
    }

    /* w->count > 0 always holds here, but the analyzer cannot see it through
     * &w->t. The cursor moves past the first file read, not one slot, or the
     * same few files after it would get the room again and again. */
    if (w->count > 0)
        w->cursor = ((first != UINT32_MAX ? first : w->cursor) + 1) % w->count;
    reap(w);
    flush_decisions(w);

    /* Files waiting for an earlier file of their container. One whose wait
     * ended after it was passed over needs another pass. Once the earlier
     * file is spent, its last records may sit in a batch nothing will fill:
     * tell the sinks, again whenever its read offset or in-flight count
     * changes (a sink applies a notice to one request). Releasing those
     * records brings the next pass. */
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

/* The source with this device and inode born at `birth_ns`; a birth of 0 on
 * either side matches by number alone. */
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

/* For checkpoint_gc(): whether a file gone by every name is still held here
 * (same birth). A closed one kept for unconfirmed lines needs its position:
 * moved to the compressed copy now, the copy would be read in this run too
 * and the lines sent twice. */
static bool holds(void *ud, dev_t dev, ino_t ino, uint64_t birth_ns)
{
    return source_of(ud, dev, ino, birth_ns) != nullptr;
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
    /* With the setting off, ends an earlier run still had to record are not. */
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

    /* Before anything is scanned. */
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

    w->m.files_open =
        metrics_series(metrics_define("logagent_files_open", METRIC_GAUGE,
                                      "Log files currently tracked.", nullptr),
                       nullptr);
    w->m.held_rotated = metrics_series(
        metrics_define("logagent_files_held_after_rotation", METRIC_GAUGE,
                       "Rotated or deleted log files still held open because not everything "
                       "in them has been delivered; each keeps its bytes on disk and counts "
                       "against input.max_open_files.",
                       nullptr),
        nullptr);
    w->m.deleted_held = metrics_series(
        metrics_define("logagent_deleted_bytes_held", METRIC_GAUGE,
                       "Bytes of log files the kubelet has deleted that are still held open, "
                       "because not everything in them has been delivered.",
                       nullptr),
        nullptr);
    static const char *const ABANDONED[ABANDONED_CAUSES] = {
        [ABANDONED_BUDGET] = "budget",
        [ABANDONED_READ_FAILED] = "read_failed",
        [ABANDONED_UNDECIDED] = "undecided",
        [ABANDONED_SHUTDOWN] = "shutdown",
    };
    metric_family *abandoned = metrics_define(
        "logagent_deleted_bytes_abandoned_total", METRIC_COUNTER,
        "Bytes of deleted log files released unread, by cause. budget: deleted files held open for "
        "a sink that accepts nothing exceeded input.max_deleted_bytes. read_failed: reads of the "
        "file failed, and it was deleted with the rest unread. undecided: it was deleted while "
        "waiting for what decides whether it is read (its pod's metadata or the control plane's "
        "rules). shutdown: the agent stopped before sending a deleted file in full, and no rotated "
        "copy has the rest.",
        "cause");
    for (unsigned i = 0; i < ABANDONED_CAUSES; i++)
        w->m.deleted_abandoned[i] = metrics_series(abandoned, ABANDONED[i]);
    w->m.unread_bytes = metrics_series(
        metrics_define("logagent_unread_bytes", METRIC_GAUGE,
                       "Bytes written to the files being read that have not been read yet: how "
                       "far behind the agent is.",
                       nullptr),
        nullptr);
    w->m.files_discovered =
        metrics_series(metrics_define("logagent_files_discovered_total", METRIC_COUNTER,
                                      "Log files picked up since start.", nullptr),
                       nullptr);
    w->m.files_retired =
        metrics_series(metrics_define("logagent_files_retired_total", METRIC_COUNTER,
                                      "Log files finished with and closed.", nullptr),
                       nullptr);
    w->m.ends_said = metrics_series(
        metrics_define("logagent_termination_records_total", METRIC_COUNTER,
                       "Records made at the end of a container instance's log of how the "
                       "instance ended (input.termination_records).",
                       nullptr),
        nullptr);
    w->m.ends_unknown = metrics_series(
        metrics_define("logagent_termination_records_unknown_total", METRIC_COUNTER,
                       "Logs of ended container instances that got no such record: the pod's "
                       "status did not say how the instance ended, in time or at all.",
                       nullptr),
        nullptr);
    w->m.scans = metrics_series(
        metrics_define("logagent_scans_total", METRIC_COUNTER, "Full tree rescans.", nullptr),
        nullptr);
    w->m.inotify_events =
        metrics_series(metrics_define("logagent_inotify_events_total", METRIC_COUNTER,
                                      "inotify events processed.", nullptr),
                       nullptr);
    w->m.inotify_overflows = metrics_series(
        metrics_define("logagent_inotify_overflows_total", METRIC_COUNTER,
                       "Times the kernel's inotify event queue was full and dropped events. The "
                       "agent then checks every file again, so nothing is missed, only read later. "
                       "A count that keeps rising means the queue (fs.inotify.max_queued_events) "
                       "is too short for what the node writes.",
                       nullptr),
        nullptr);
    w->m.inotify_watches = metrics_series(
        metrics_define("logagent_inotify_watches", METRIC_GAUGE,
                       "inotify watches held: one for each directory of pod logs and one for "
                       "each file being read. The kernel's limit, fs.inotify.max_user_watches, "
                       "is on all of a user's processes together.",
                       nullptr),
        nullptr);
    metric_family *open_errors = metrics_define(
        "logagent_file_open_errors_total", METRIC_COUNTER,
        "Log files that could not be opened, by cause. permission: the file's mode or owner, or a "
        "security profile, blocks the agent. descriptors: the process or the node has no file "
        "descriptors left. memory: the kernel is out of memory. io: the disk or file system "
        "returned an error. missing: a directory on the path is gone. no_space, read_only and "
        "other cover the remaining file errors; the log names the file and the error. For a "
        "compressed copy, each failed attempt to decompress it beside the positions file counts, "
        "at most once a minute.",
        "cause");
    for (unsigned i = 0; i < FILE_ERR_CAUSES; i++)
        w->m.open_errors[i] = metrics_series(open_errors, file_error_name((file_error)i));
    metric_family *dir_errors = metrics_define(
        "logagent_dir_read_errors_total", METRIC_COUNTER,
        "Pod log directories that could not be listed, by cause, counted once per scan that fails. "
        "Nothing under the directory is found until it can be listed again; for input.pods_dir "
        "itself, that is every log on the node. permission: the directory's mode or owner, or a "
        "security profile, blocks the agent. missing: input.pods_dir does not exist (a wrong path, "
        "or the host directory is not mounted). descriptors: the process or the node has no file "
        "descriptors left. memory: the kernel is out of memory. io: the disk or file system "
        "returned an error. no_space, read_only and other cover the remaining file errors; the log "
        "names the directory and the error.",
        "cause");
    for (unsigned i = 0; i < FILE_ERR_CAUSES; i++)
        w->m.dir_errors[i] = metrics_series(dir_errors, file_error_name((file_error)i));
    static const char *const WATCH_ERR[WATCH_ERR_CAUSES] = {
        [WATCH_ERR_LIMIT] = "limit",
        [WATCH_ERR_MEMORY] = "memory",
        [WATCH_ERR_PERMISSION] = "permission",
        [WATCH_ERR_OTHER] = "other",
    };
    metric_family *watch_errors = metrics_define(
        "logagent_watch_errors_total", METRIC_COUNTER,
        "inotify watches that could not be set, by cause. limit: the user's "
        "fs.inotify.max_user_watches is used up, by all processes of that user on the node "
        "together. memory: the kernel is out of memory. permission: the directory or file may not "
        "be read. other: the log names the path and the error.",
        "cause");
    for (unsigned i = 0; i < WATCH_ERR_CAUSES; i++)
        w->m.watch_errors[i] = metrics_series(watch_errors, WATCH_ERR[i]);
    w->m.limit_hits = metrics_series(
        metrics_define("logagent_file_limit_hits_total", METRIC_COUNTER,
                       "Files skipped because the open-file limit was reached.", nullptr),
        nullptr);

    /* Gauges of what the last scan could not do; the counters count tries. */
    w->m.over_limit = metrics_series(
        metrics_define("logagent_files_over_limit", METRIC_GAUGE,
                       "Log files the last scan left unopened because input.max_open_files "
                       "were open: not read until others close.",
                       nullptr),
        nullptr);
    metric_family *unopened = metrics_define(
        "logagent_files_unreadable", METRIC_GAUGE,
        "Log files that exist but are not being read, by cause: those the last scan could not "
        "open, and compressed copies that could not be decompressed, under the causes of "
        "logagent_file_open_errors_total; and under read, open files whose last read failed.",
        "cause");
    for (unsigned i = 0; i < FILE_ERR_CAUSES; i++)
        w->m.unopened[i] = metrics_series(unopened, file_error_name((file_error)i));
    w->m.unread = metrics_series(unopened, "read");
    metric_family *unlisted = metrics_define(
        "logagent_dirs_unreadable", METRIC_GAUGE,
        "Pod log directories the last scan could not list, by cause. Nothing under such a "
        "directory is found meanwhile; for input.pods_dir itself, that is every log on the node. "
        "The causes are those of logagent_dir_read_errors_total.",
        "cause");
    for (unsigned i = 0; i < FILE_ERR_CAUSES; i++)
        w->m.unlisted[i] = metrics_series(unlisted, file_error_name((file_error)i));
    metric_family *unwatched = metrics_define(
        "logagent_watches_unset", METRIC_GAUGE,
        "Directories and files the last scan could not set an inotify watch on, by cause. They are "
        "read once every input.scan_interval instead of as they are written. The causes are those "
        "of logagent_watch_errors_total.",
        "cause");
    for (unsigned i = 0; i < WATCH_ERR_CAUSES; i++)
        w->m.unwatched[i] = metrics_series(unwatched, WATCH_ERR[i]);

    w->m.filtered = metrics_series(
        metrics_define("logagent_files_filtered", METRIC_GAUGE,
                       "Files not opened because input.include/exclude ruled them out.", nullptr),
        nullptr);
    w->m.deferred = metrics_series(
        metrics_define("logagent_files_deferred", METRIC_GAUGE,
                       "Files held unread until something can decide about them: the pod "
                       "metadata a filter needs, or after a restart the control plane's "
                       "rules.",
                       nullptr),
        nullptr);
    w->m.shrinks = metrics_series(
        metrics_define("logagent_file_shrinks_total", METRIC_COUNTER,
                       "Files that came back from a restart shorter than the position recorded "
                       "from them, so the bytes now missing had already been delivered.", nullptr),
        nullptr);
    static const char *const REREAD_WHY[REREAD_WHYS] = { "another_file", "no_positions" };
    metric_family *reread_files = metrics_define(
        "logagent_files_reread_total", METRIC_COUNTER,
        "Files read from their first byte on a node that had positions, by why their position was "
        "not used. another_file: the position was taken from another file than the one found, or "
        "nothing shows it was not. no_positions: the positions file could not be read at startup.",
        "why");
    metric_family *reread_bytes = metrics_define(
        "logagent_reread_bytes_total", METRIC_COUNTER,
        "Bytes those files held when they were found: what of it had been delivered before "
        "is delivered again.",
        "why");
    for (int i = 0; i < REREAD_WHYS; i++) {
        w->m.reread_files[i] = metrics_series(reread_files, REREAD_WHY[i]);
        w->m.reread_bytes[i] = metrics_series(reread_bytes, REREAD_WHY[i]);
    }
    static const char *const ROTATED_FROM[ROTATED_FROMS] = { "plain", "compressed" };
    metric_family *rotated_files = metrics_define(
        "logagent_rotated_files_read_total", METRIC_COUNTER,
        "Rotated log files found with undelivered bytes and no reader, then read. They rotated "
        "while the agent was down, or while it could not keep them open. plain: read under the "
        "rotated name. compressed: read from the kubelet's compressed copy.",
        "from");
    metric_family *rotated_bytes = metrics_define(
        "logagent_rotated_bytes_read_total", METRIC_COUNTER,
        "Bytes those files held past their position when they were found.", "from");
    for (int i = 0; i < ROTATED_FROMS; i++) {
        w->m.rotated_files[i] = metrics_series(rotated_files, ROTATED_FROM[i]);
        w->m.rotated_bytes[i] = metrics_series(rotated_bytes, ROTATED_FROM[i]);
    }
    w->m.unrouted = metrics_series(
        metrics_define("logagent_files_unrouted", METRIC_GAUGE,
                       "Files not read because the rules discard every record they could "
                       "produce.", nullptr),
        nullptr);
    w->m.retired_unrouted = metrics_series(
        metrics_define("logagent_files_retired_unrouted_total", METRIC_COUNTER,
                       "Files stopped after a rule change left nothing they produce routable.",
                       nullptr),
        nullptr);
    w->m.retired_by_filter = metrics_series(
        metrics_define("logagent_files_retired_by_filter_total", METRIC_COUNTER,
                       "Files that stopped being tailed because a filter began to exclude them.",
                       nullptr),
        nullptr);
    w->m.collect_off = metrics_series(
        metrics_define("logagent_files_collect_off", METRIC_GAUGE,
                       "Files not read because a pushed collect rule turns them off.", nullptr),
        nullptr);
    w->m.retired_collect = metrics_series(
        metrics_define("logagent_files_retired_collect_total", METRIC_COUNTER,
                       "Files stopped because a pushed collect rule turned them off.", nullptr),
        nullptr);

    watcher_scan(w);
    w->scan_timer =
        loop_timer_add(loop, cfg->scan_interval_ms, cfg->scan_interval_ms, on_scan_timer, w);
    w->due_timer = loop_timer_new(loop, nullptr, nullptr);
    /* Reads the queue while it is not polled; without it, on_inotify() never
     * stops polling. */
    w->hold_timer = loop_timer_new(loop, on_hold_timer, w);
    /* A file read here, or closed with unconfirmed lines, is not gone: the
     * positions' collection asks before dropping or moving its entry. */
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
    if (w->cp)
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
        if (!w->holding) /* while holding it is not in the loop */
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

/* Applies a changed input.termination_records: off, no file needs a record
 * any more, here or on disk; on, every live log being read needs one. */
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
        src->end_sent &= on; /* off, one on its way is not due either */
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
        /* Holding: read now; the timer then uses the new interval. */
        if (w->holding)
            loop_timer_set(w->loop, w->hold_timer, 0);
    }

    /* A reload can add a sink that writes to a file, or take one away. */
    resolve_self_files(w, cfg);

    /* Derived from the sinks' batches unless configured, so a reload that
     * changes a sink can change it; each file uses it from its next record. */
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
    /* First, so a file let go has its position settled in the same pass
     * (checkpoint_source()). */
    deleted_within_budget(w);
    for (uint32_t i = 0; i < w->count; i++) {
        checkpoint_source(w, w->sources[i]);
        /* Every file is visited here on a timer: a quiet one returns its ring. */
        source_rest(w->sources[i]);
    }
    tailer_rest(&w->t);
    (void)checkpoint_flush(w->cp); /* a failure counts itself and says why */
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

/* Whether a file drained for shutdown has grown since the drain began. */
static bool went_on_past_the_stop(const source *src)
{
    struct stat st;
    return src->fd >= 0 && fstat(src->fd, &st) == 0 && (uint64_t)st.st_size > src->drain_to;
}

bool watcher_drain_groups(const watcher *w, uint64_t until)
{
    /* A group read whole (its file read to the drain's end, nothing written
     * since) is the container's last record, closed by its timeout as usual;
     * one whose timeout falls after `until` is kept for the next start. */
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
        /* A filter's exclusion has nothing due (the next start reads on); a
         * rule's stop has its bytes before the stop due (owed_between). */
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
            /* Deleted, noticed by a scan or not: its position is settled
             * here, and later writes do not recreate it (checkpoint_source()). */
            src->retired  = true;
            src->unlinked = true;
        } else if (src->unlinked) {
            /* Closed when found deleted: it ends at what was read; the rest
             * was counted when it was let go. */
            end = src->read_offset;
        } else {
            continue;
        }
        uint64_t lost = owed_between(src, src->safe_offset, end);
        if (!lost)
            continue;
        /* A rotated log is deleted once compressed: the position moves to the
         * copy and the next start reads the rest from there. Without a copy
         * the position goes, and the loss is counted here once. */
        if (w->cp && checkpoint_update_position(w->cp, src->dev, src->ino, src->birth_ns,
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
        /* The files the work loop passes over, for the reasons it does. */
        if (src->fd < 0 || src->excluded || (src->eof && !src->maybe_more))
            continue;
        /* Bytes fetched but not handed on count too: a stopped tail holds
         * the rest of its chunk. */
        unread += src->pending.len;
        struct stat st;
        if (fstat(src->fd, &st) == 0 && (uint64_t)st.st_size > src->read_offset)
            unread += (uint64_t)st.st_size - src->read_offset;
    }
    return unread;
}

/* The size of a retired or finished file held open after the kubelet deleted
 * it, else 0 (reap() notices deletion too). A compressed copy's decoded file
 * is our own, not a deleted log, and the copy is still on the node. */
static uint64_t deleted_size(const source *src)
{
    struct stat st;
    if (!(src->retired || src->finished) || src->compressed || src->fd < 0 ||
        fstat(src->fd, &st) != 0 || st.st_nlink != 0)
        return 0;
    return (uint64_t)st.st_size;
}

/* Closes a deleted file with its unread bytes, freeing the disk now rather
 * than when a sink comes back. What was read is still delivered; its
 * position records a file no longer than what was read (the rest is counted
 * here only), and reap() frees it once done. */
static void let_go(watcher *w, source *src, uint64_t size)
{
    uint64_t unread = owed_between(src, src->read_offset, size);
    char     who[SOURCE_DESCRIBE_MAX];
    if (w->cp && checkpoint_copy_holds_rest(w->cp, src->dev, src->ino, src->birth_ns)) {
        /* The copy holds the unread bytes, read once the rest is delivered. */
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
    if (w->cp)
        checkpoint_seen(w->cp, src->dev, src->ino, src->birth_ns, src->read_offset);
    src->unlinked = true;
    drop_file_watch(w, src);
    close(src->fd);
    src->fd = -1;
}

/* The bytes of deleted files held open. */
static uint64_t deleted_held(const watcher *w)
{
    uint64_t held = 0;
    for (uint32_t i = 0; i < w->count; i++)
        held += deleted_size(w->sources[i]);
    return held;
}

/* Lets go of the oldest deleted files until what is held fits the budget.
 * Run on the checkpoint timer, not on a gauge read: the disk fills whether
 * or not anything scrapes. */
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
    if (w->cp)
        checkpoint_sample_gauges(w->cp);
    metric_set(w->m.inotify_watches, w->watch_count);
    metric_set(w->m.unread_bytes, watcher_unread_bytes(w));
    metric_set(w->m.deleted_held, deleted_held(w));
    /* Open files whose last read failed: a read can fail and recover between
     * scans, so this is sampled here. */
    uint32_t held = 0, unread = 0;
    for (uint32_t i = 0; i < w->count; i++) {
        held   += w->sources[i]->retired && w->sources[i]->fd >= 0;
        unread += w->sources[i]->read_failed && w->sources[i]->fd >= 0;
    }
    metric_set(w->m.held_rotated, held);
    metric_set(w->m.unread, unread);
}

/* Sweeps in a row a workload may go unnamed before its series are retired:
 * enough for a scrape or two to see a gone container's last counts. */
static constexpr unsigned SERIES_GRACE_SWEEPS = 5;

void watcher_sweep_series(watcher *w)
{
    /* With the workload dimension off nothing is kept, so the series made
     * while it was on are retired. */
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
    /* Only files waiting on pod metadata. Files the rules discard wait for
     * nothing; the periodic scan asks the rules again. */
    uint32_t n = 0;
    for (uint32_t i = 0; i < w->deferred_count; i++)
        n += !w->deferred_files[i].decided;
    return n;
}
