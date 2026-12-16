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

/* How many directories a scan remembers having failed to read; see
 * scan_missed(). */
enum { WATCHER_FAILED_DIRS = 8 };

/* A compressed copy the last attempt could not decompress -- no room for
 * it beside the positions, say. Tried again once a minute, and counted
 * unreadable under why meanwhile: at every scan, each attempt would decode
 * it again up to the failure, and with no room fill the disk each time. */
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

/* How soon a pass comes back for work that was turned away -- a multiline
 * group or a last entry a full sink would not take -- when nothing else will
 * bring it back. Everything else that is owed a pass at a time of its own is
 * owed it at that time: see arm_due(). */
static constexpr int WATCHER_TICK_MS = 250;

/* How many looks at the kernel's queue in a row, each inside read_interval of
 * the one before, say that the tree is being written steadily rather than in
 * a burst: see on_inotify(). */
static constexpr unsigned WATCHER_HOLD_AFTER = 3;

/* Why a file is read from its first byte on a node that had positions
 * (read_again_from_start), and where a rotated file nobody was reading is
 * read from: what two pairs of counters are labelled by. */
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
    /* WATCH_DIR: the latest scan watched it again. One that a scan of the
     * whole tree did not is gone, and the kernel's word of it -- IN_IGNORED --
     * was lost with a queue that overflowed. */
    bool    seen;
    source *src; /* WATCH_FILE: borrowed, never a reference */
} watch_entry;

/* A file we have found but cannot yet decide about, because a filter asks
 * about a pod label or annotation that the pod cache does not have.
 *
 * The offset is the point of the whole structure. Deferring costs nothing only
 * if adopting later starts where adopting now would have: a file that was
 * already on disk at startup must still begin at its end, and one that
 * appeared while we were running must still begin at byte zero -- even if the
 * decision to read it arrives minutes later. */
typedef struct {
    dev_t    dev;
    ino_t    ino;
    /* Also the path, because (dev, ino) alone is not an identity for a file
     * nobody has open. Every other table here is keyed on the pair and is safe
     * with it: a source holds a descriptor, which pins the inode until the
     * source is closed. A deferred file is deliberately *not* open -- that is
     * what deferring means -- so the moment its pod goes away the inode is
     * free to be handed to the next container's log, and a lookup on the pair
     * alone would hand that new file the old one's starting offset. */
    char    *path;
    uint64_t offset;
    bool     seen;
    /* `offset` is the position a run before this one recorded, as recorded:
     * see tailer_resume. */
    bool     recorded;
    /* Why it is being held back, which decides where it starts when it is
     * finally adopted.
     *
     * Waiting for metadata is a decision nobody has made yet, so it must be
     * lossless: the file starts where it would have started when it was first
     * seen, and `offset` is that point.
     *
     * Being discarded by a rule -- unroutable, or turned off by a pushed
     * collect rule -- is a decision that *was* made. Its lines were
     * explicitly not wanted, so there is no position worth resuming to:
     * `offset` means nothing for one of these, the recorded checkpoint is
     * deleted, and adoption starts at the end of the file as it is then. */
    bool     decided;
    /* A container's rotated log, waiting as its live one would: what the
     * rules make of the container decides it too (adopt_rotated). */
    bool     rotated;
    /* What the file held, when last seen, that its reading is owed: the
     * count of what is let go unread if it is deleted while it waits. */
    uint64_t owed;
    /* Waiting on a mark a run before this one wrote -- the rules discarded
     * everything from it then. The mark stays where it is until the file is
     * adopted, which lifts it, at `offset`; decided as discarded again, it
     * was never lifted. */
    bool     marked;
} deferred;

/* A file closed with bytes past a read that failed, still on the node: a
 * later scan finds it and reads on through a descriptor of its own. Deleted
 * before that, no scan finds it, and what it held past the failure is
 * counted then with what was let go of deleted files unread. */
typedef struct {
    dev_t    dev;
    ino_t    ino;
    char    *path;
    uint64_t unread;
    bool     seen;
} unread_left;

/* One of a container's files as a scan finds it, and where it falls in the
 * order the container wrote them: by instance, and within one its rotations
 * by their stamps before the live file. `at` is where its name starts in the
 * scan's name buffer, which keeps what nothing else tells apart in the order
 * the directory listed it. */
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
    /* cfg.pods_dir points into the configuration's YAML arena, and a reload
     * frees that arena while this watcher lives on -- nothing re-points it.
     * The watcher therefore owns its own copy and cfg.pods_dir is aimed at it,
     * the same convention checkpoint_open() uses for its path. */
    char          *pods_dir;
    checkpoint    *cp;
    tailer         t;

    int          inotify_fd;
    watch_entry *watches; /* sorted by watch descriptor; see watch_find() */
    size_t       watch_count;
    size_t       watch_cap;

    /* A scan that could not read part of the tree. Nothing under that part
     * is retired on its word: a file it did not see may well still be there.
     * The parts are remembered by name, a handful of them; past that, or
     * when it is the root that could not be read, it is the whole tree. */
    bool     scan_incomplete;
    bool     scan_failed_all;
    char    *scan_failed_dir[WATCHER_FAILED_DIRS];
    unsigned scan_failed_dirs;
    /* Where the start's first look at the kubelet's compressed copies is
     * still to be had: the directories no scan has listed since the start,
     * of those the first one could not. The scan that lists one judges the
     * copies in it as the first would have (checkpoint_copy_found()). A
     * handful by name; past that, or when the tree itself was not listed,
     * every directory the next scan lists. */
    char    *unjudged[WATCHER_FAILED_DIRS];
    unsigned unjudged_count;
    bool     unjudged_all;
    copy_failure copy_failed[COPY_FAILURES_MAX];
    uint32_t     copy_failed_count;
    /* Copies the last scan left compressed, for want of room beside the
     * positions; said once while there are some. */
    uint32_t     scan_copies_waiting;
    bool         copies_waiting_said;
    /* The directory scan_container_dir() is in is looked at for the first
     * time since the start. */
    bool     scan_first_look;

    source **sources;
    uint32_t count;
    uint32_t cap;

    deferred *deferred_files;
    uint32_t  deferred_count;
    uint32_t  deferred_rotated; /* of deferred_count, the rotated logs */
    uint32_t  deferred_cap;
    /* Files closed still on the node with bytes past a read that failed; see
     * unread_note(). */
    unread_left *unread_files;
    uint32_t     unread_count;
    uint32_t     unread_cap;
    uint32_t cursor; /* round-robin start, so no file can starve another */

    bool        rescan_pending;
    /* The pod cache's generation when the files were last asked whether
     * their container has ended (note_finished), with
     * input.termination_records. */
    uint32_t    end_gen;
    bool        draining; /* see watcher_drain_begin() */
    /* A source stopped mid-read because its in-flight ring or a sink queue was
     * full. It has more to give the moment those records are released. */
    bool        blocked;
    bool        initial_scan_done;
    /* Said once while it lasts: at the file limit, and with the table of
     * files waiting on metadata full. Each is said again once a scan has met
     * none of it -- the condition ended, and its coming back is news. */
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
    /* What a scan could not do, by cause: log files it could not open,
     * directories of them it could not list, watches it could not set.
     * Counted from one scan's start to the next, and said as gauges when
     * the scan is done. */
    uint32_t    scan_unopened[FILE_ERR_CAUSES];
    uint32_t    scan_unlisted[FILE_ERR_CAUSES];
    uint32_t    scan_unwatched[WATCH_ERR_CAUSES];
    /* While a scan walks a container's directory: the latest instance among
     * its files, which every earlier one is superseded by. */
    uint64_t    scan_latest;
    bool        scan_latest_known;
    /* A container directory's files while a scan puts them in order; kept
     * from one directory to the next. */
    dir_file   *scan_files;
    uint32_t    scan_files_cap;
    buf         scan_names;
    loop_timer *scan_timer;
    /* Armed for the soonest time a pass is owed that no event announces --
     * see arm_due() -- and not armed at all while there is none. */
    loop_timer *due_timer;

    /* cfg.read_interval_ms at work: when the kernel's queue of file events
     * was last read, how many times running it has been read again inside
     * the interval, and whether the agent has stopped listening to it --
     * `holding` -- and reads it from hold_timer instead. See on_inotify(). */
    uint64_t    events_read_ms;
    unsigned    quick_looks;
    bool        holding;
    loop_timer *hold_timer;

    /* See watcher_set_stall(). */
    void (*stall)(void *ud);
    void *stall_ud;

    /* How many files have been adopted, for source.adopted; and whether a
     * container's files are ordered by name even where birth times would do
     * (watcher_order_by_name()). */
    uint64_t adoptions;
    bool     order_by_name;

    /* Resolved from cfg.self_fds at startup: the files the agent writes to
     * itself, which must never be tailed no matter what the tree says. */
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

/* A sorted array, searched by bisection. The kernel hands out watch
 * descriptors cyclically for the life of the inotify instance -- every file
 * that appears on the node gets a higher number than the last -- so a table
 * indexed by descriptor would grow with the largest number ever issued rather
 * than with the watches alive: a few hundred kilobytes for every day of
 * rotations, never given back. This one is the size of what exists; an
 * insertion or removal is one memmove over a few thousand entries, at the
 * rate files come and go. */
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

/* The entry for wd, made if there is none. inotify_add_watch() answers with
 * the same descriptor for an inode already watched, so this doubles as
 * "find". */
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
    /* A new descriptor is nearly always the highest there is, and then the
     * entry goes at the end and nothing moves. */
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

/* Why the kernel refused a watch. Its ENOSPC is no disk: it is the user's
 * fs.inotify.max_user_watches used up, by every process of that user on the
 * node together. */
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

/* A watch the kernel refused: counted for good under its cause, and among
 * those this scan could not set, which logagent_watches_unset says when the
 * scan is done. */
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

/* The directory watches the scan just made did not renew: their directories
 * are gone. Only after a scan that saw the whole tree, which renews every one
 * that is not. The kernel let go of each when its directory went; the call
 * says so, and is made in case it did not. */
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

/* A file is watched through the descriptor being read, not through its
 * path: the path can move on to the successor file between the open and
 * this call, and a mark taken by name then lands on that file. Two sources
 * would share one descriptor, and the first one's close would take away the
 * watch the second relies on -- the only thing that clears `eof` for a live
 * file -- leaving it unread past its first end until it rotates. The kernel
 * follows /proc/self/fd to the inode the descriptor holds, whatever its name
 * is now and whether it still has one. */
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

/* The counterpart: a descriptor that has since been handed to another
 * source is theirs to drop. */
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
    /* Bounded by the same limit as open files: a cluster where every pod is
     * excluded must not be able to grow this without end. Live logs and
     * rotated ones each to the limit, so that a node's rotations waiting do
     * not turn away its live logs. */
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

/* A file that waits to be decided and finds the table full: it is held
 * unread all the same, its start where it would be, but a deletion before
 * it is decided is not seen, and what it held then not counted. */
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


/* A line begun and not ended at what was read of a file whose copy holds
 * the rest, let go of: given back, so that the reading of the copy, from
 * where this one ends, has it whole -- and not shipped cut short as the
 * last line of a file going away is. The guard is had again where the
 * reading now ends, from the file, still open. */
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

/* Drops entries that the latest scan did not see: the file is gone. Unless
 * the scan could not see where it is, which says nothing about the file --
 * and only that: one directory that cannot be read keeps its own entries,
 * and the rest go as they would. One that was waiting to be decided takes
 * what it was owed with it, unread, and that is said and counted; a live log
 * renamed by a rotation is not gone, but found under its new name and kept
 * (adopt_rotated). */
/* A rotation waiting to be decided that the kubelet compressed and then
 * removed: what it is owed is in the copy, which is entered at the offset
 * the file would have started at, and read from there once the rules can
 * say what to do with it -- as a start reads a copy a position names. */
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
            /* Counted, and not again by a start that meets its position
             * before that is collected. */
            checkpoint_seen(w->cp, d->dev, d->ino, 0, 0);
        }
        deferred_drop_at(w, i);
    }
}

/* What of a file from `from` to `size` its reading was owed. All of it, but
 * for a file delivering what a stop owed (adopt_owing()): up to the stop --
 * what lies past it the rules discarded -- and from where they let it go
 * on, if they did. */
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

/* After a scan: a file found again and opened is the reading's again; one no
 * scan finds, where the scan reached, was deleted. */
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

/* The source that is the file a look found at `at`, by its number.
 *
 * Path-preferring where `path` is given: a retired source can outlive its
 * file while its records drain, and the kernel is free to hand the inode
 * number to a new file at another path in the meantime. When both are
 * tracked, the one whose path matches is the file being scanned; a
 * numbers-only match is returned only when no path agrees, which is what
 * inode reuse looks like.
 *
 * A closed source -- read, and kept for the lines a sink has not confirmed
 * -- does not hold its number at all: the kubelet removes the file, and the
 * next one made is handed the number, which at a log rotated every few
 * seconds is the container's next log at the same path. The file found is
 * the closed one's only where it was born when that was. Taken for it, the
 * new file would wait unread for the sink, be rotated and compressed in its
 * turn, and never be opened. A birth not known, on either side, leaves the
 * number to say it. */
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

/* Our own output files, by device and inode. Only regular files matter: in a
 * container, stdout is a pipe to the runtime and cannot collide with anything
 * on disk. */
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

/* Picks the offset a newly discovered file should start from. *recorded is
 * set when that is the position a run before this one recorded, as it
 * recorded it. */
/* A file read from its first byte where the node had positions: counted,
 * with what it holds, by why its own could not be used. What of it was
 * delivered before is delivered again -- all of it at most, and none of it
 * when the file is another one than the position was taken from. */
static void read_again_from_start(watcher *w, reread_why why, uint64_t bytes)
{
    metric_inc(w->m.reread_files[why]);
    metric_add(w->m.reread_bytes[why], bytes);
}

static uint64_t initial_offset(watcher *w, const struct stat *st, uint64_t birth,
                               const char *path, bool *recorded)
{
    uint64_t offset;
    *recorded = false;
    if (checkpoint_lookup(w->cp, st->st_dev, st->st_ino, birth, path, &offset)) {
        if (offset > (uint64_t)st->st_size) {
            /* Shorter than the position taken from it, and it shrank while
             * nothing was watching: a file truncated under a running agent is
             * noticed by the tailer, which does start it over. Only a restart
             * arrives here, and it asks the file what it is.
             *
             * The kubelet never truncates a container log in place -- it
             * rotates by rename, and the renamed file keeps every byte it had
             * -- so at this inode a shorter file is most often one whose tail
             * never reached the disk. The position did: it is fsynced and
             * renamed into place, which the appends it describes are not, so
             * a machine that goes down uncleanly comes back with the file
             * behind the offset taken from it. Nothing below that offset is
             * owed to anybody -- an offset is only written once every sink
             * has acknowledged it -- and the file is resumed at its end
             * (checkpoint_cut puts the position there at once: a file read to
             * its end and written no more is not opened, and nothing else
             * would move it).
             *
             * The guard says which it is wherever it can: when the file is as
             * long as the offset it was taken at, the bytes before that are
             * the ones read there (the file lost its tail), or they are not
             * (it was cut in place and written again, or it is another file
             * handed the number at this name) and every byte of it is unread.
             * Where the guard cannot say, the birth time does: with it on both
             * sides this is the file, and it lost its tail. Without either,
             * the number and the name are all that matched -- and the
             * filesystem hands a freed number to the next file it makes,
             * which a rotation while the agent was down does at this very
             * name -- and the file is read from its first byte, the half of
             * that trade that loses nothing.
             *
             * What remains is a file cut in place while the agent was down
             * and written again to less than its guard's offset, with a birth
             * that matches: resumed at its end, what it was written is not
             * collected. That is bounded by one guard's offset, where a
             * replay is bounded by nothing and lands on every sink at once;
             * on the files the kubelet writes it does not arise. */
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

    /* A skip mark instead of a position: the rules were discarding everything
     * from this file when it was last seen, so the same answer the in-memory
     * deferral gives -- start at the end -- is the one that survived the
     * restart. Without it this would fall through to byte zero below and
     * deliver exactly the backlog the decision refused. */
    if (checkpoint_skipped(w->cp, st->st_dev, st->st_ino, birth, path)) {
        log_info("watcher: reading %s again: the rules can deliver from it now, starting at its "
                 "end (%llu)",
                 path, (unsigned long long)st->st_size);
        /* Where the lift found it is where it starts, followed now or not:
         * written in place of the mark, a later look -- or start -- meets
         * the position, and not the mark that would start it at its end as
         * of then, past everything written in between. */
        checkpoint_place(w->cp, st->st_dev, st->st_ino, birth, (uint64_t)st->st_size, path);
        return (uint64_t)st->st_size;
    }

    /* No checkpoint for this inode. On a genuinely first run, files already on
     * the node are skipped so that installing the agent does not replay the
     * whole rotation window.
     *
     * Once a position file exists, that reasoning no longer applies: an
     * unknown inode is either a new container or a file we were reading when
     * we were killed before checkpointing it. Both must be read from the
     * start, or a crash would silently swallow everything written while the
     * agent was down. */
    if (!w->initial_scan_done && w->cfg.start_at_end && !checkpoint_existed(w->cp))
        return (uint64_t)st->st_size;
    /* With positions that could not be had, a file on the node at the start
     * is one of those they named, as far as anyone can say. */
    if (!w->initial_scan_done && checkpoint_unknown(w->cp))
        read_again_from_start(w, REREAD_NO_POSITIONS, (uint64_t)st->st_size);
    return 0;
}

/* Where a file this look found and cannot follow yet is to start, written
 * down: the look that does follow it, or the next start, starts there too.
 * Kept only in memory, or nowhere, a file first seen at the end it is to
 * start from -- a first start with start_position: end -- is read from byte
 * zero when it is followed at last: the backlog that setting leaves alone,
 * read after all. */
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

/* A file a rule stopped, still delivering what it read before the stop, met
 * again by a scan. If the rules can deliver from it again, what is written
 * from now on is wanted: where the file ends now is where its reading resumes
 * once the source has let go, not wherever it ends by then -- which would
 * skip everything written in between, all of a sink outage's worth. If they
 * stop it again first, it stays stopped. Either way the positions file says
 * so at once (see checkpoint_stopped()). */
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

/* What multiline auto had settled on for each stream of a file the positions
 * know, taken back where the line that settled it lies before `offset`: the
 * reading resumes past it, and would otherwise settle on the line it resumes
 * on. Where it lies at or past `offset`, the reading meets that line again
 * and settles as the run before did. */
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
 * its first byte when the position is another file's (checkpoint_disowns) --
 * the filesystem handed this one the number at the same name, which without
 * birth times nothing else tells apart, and a longer one would be resumed
 * part of the way through what nobody read. */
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

/* Opens a file a scan found and starts a source on it at `offset`, pushed
 * and watched; one found under a rotated name, `rotated`, with the identity
 * of the log it was. Nullptr when it cannot be: a rotation between the
 * scan's stat and the open, no memory, or an open that failed -- *failed is
 * then set unless the file was simply gone, which is the rotation race. */
static source *start_source(watcher *w, const char *path, const struct stat *st, uint64_t offset,
                            bool recorded, bool rotated, bool *failed)
{
    *failed = false;
    int fd  = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        /* ENOENT is the ordinary rotation race between the scan and here, as
         * it is in adopt_rotated. The rest is said once per run of failures:
         * a descriptor limit reached with hundreds of container logs is one
         * warning per file per scan, which spends the log rate limit on the
         * symptom instead of the diagnosis. */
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

    /* A rotation between the scan's stat and this open puts the successor
     * file behind the descriptor: a source labelled with one inode reading
     * another, from an offset that belongs to the first -- and the next scan
     * adopting the successor a second time. The next scan finds what is here
     * now; this one steps back. */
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

/* Says once that the file limit holds files back, until a scan meets none
 * it does. */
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

/* A file whose entry is a stop that still owes (checkpoint_owed): read from
 * it before the rules stopped it, in a run before this one or in this one
 * before the source that read it let go, and never acknowledged. That much
 * is read again, whatever the rules now say of the file, and nothing past
 * it; and what is read is routed like any record read again after a
 * restart, by the routes in force -- a collection switched off holds none of
 * it back, a route that discards the container discards it, counted. Then
 * the file is what the rules make it: marked, or read on from where they let
 * it go on. A rotated file has no lift of its own to find: nothing is
 * written to it, and what it holds past the stop was written while the stop
 * was in force. */
static void adopt_owing(watcher *w, const char *path, const struct stat *st, uint64_t birth,
                        checkpoint_owed owed, bool rotated)
{
    uint64_t size = (uint64_t)st->st_size;
    /* Shorter than the stop: what is there of what it owed is all there is
     * -- the tail of a file a machine going down never wrote out. */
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
    /* What the rules decided is on disk before anything is read under it,
     * and a stop that turns out to owe nothing is what it comes to. */
    checkpoint_stop(w->cp, st->st_dev, st->st_ino, birth, path, &owed);
    if (owed.from >= owed.until)
        return; /* the next look adopts it from its position, or not at all */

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

/* The instance of its container that the file at `path` is the log of,
 * where its name says: "<instance>.log", the file the instance writes to
 * last. */
static bool instance_of(const char *path, uint64_t *instance)
{
    const char *slash = path ? strrchr(path, '/') : nullptr;
    return path && log_instance(slash ? slash + 1 : path, instance);
}

/* Whether the container writes no more, as far as the pod cache knows: its
 * pod has ended, or its instance has terminated. */
/* Whether the instance of a container the file at `path` is written by --
 * "<instance>.log"; not known for a rotated one -- writes no more. */
/* A file's stamp, and the time as the filesystem stamps files with it: the
 * kernel's coarse clock, so that a file made after it was read here is not
 * stamped before it. */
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

    /* A device and inode pair identifies a file only while that file exists.
     * The kubelet deletes rotated logs, and the filesystem is free to hand the
     * number straight back to the next container's 0.log -- at which point a
     * numeric match is a different file with a different pod, and adopting it
     * as the old one would resume at an offset that means nothing here and
     * attribute the lines to the wrong workload. The path is the other half of
     * the identity. */
    if (existing && existing->path && strcmp(existing->path, path) != 0)
        existing = nullptr;

    if (existing) {
        existing->seen = true;
        existing->outlived |= outlived_at(w, path);
        if (existing->forget_position)
            note_lift(w, existing, st);
        /* A retired source whose inode reappeared at a live path is simply
         * still in use (the same file was seen again after a transient miss).
         * One retired by the input filter is not: it was stopped, not missed.
         * Nor is one that has already been closed: its reading is over and
         * reap() is only waiting on its acknowledgements to let it go. Where
         * no birth says otherwise the file at this path may be a new one
         * that was handed the inode number -- which is only free because
         * the old file was closed -- and reviving a source that cannot read
         * it would leave it unread. It is left to finish, and the scan
         * after that adopts the file afresh. */
        if (!existing->excluded && existing->fd >= 0) {
            existing->retired = false;
            existing->stamp   = 0;
        }

        /* A file with no watch is invisible to inotify, and IN_MODIFY on its
         * own watch is the only thing that ever clears `eof` for a live file --
         * so without this it would be read once and then skipped forever. That
         * happens whenever inotify_add_watch() failed, which on a busy node
         * means max_user_watches, and whenever the watch was dropped
         * underneath us. Re-arm it here, and let the scan interval be the
         * polling fallback until it takes: comparing the fresh size against
         * what has been read is exactly the question IN_MODIFY answers. It is
         * the fallback, too, for a file whose last read failed, which may be
         * readable again with nothing more written to it. */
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

    /* The filter runs before anything is opened. A file whose path does not
     * parse is offered with empty identity fields, which no glob matches, so
     * an include list excludes it -- deliberately: you cannot ask for
     * "namespace: prod-*" and be handed files nobody can identify. */
    filter_result verdict   = FILTER_ACCEPT;
    bool          unroutable = false;
    uint64_t      birth      = path_birth_ns(path);

    if (w->cfg.accept || w->cfg.routes_nowhere) {
        pod_identity id = { 0 };
        source_parse_path(path, &id);
        /* Asked first, because a file whose every record the rules throw away
         * is uninteresting whatever the filter thinks of it -- and because the
         * two answers are different things to say in a log line. */
        if (w->cfg.routes_nowhere)
            unroutable = w->cfg.routes_nowhere(w->cfg.routes_nowhere_ud, &id);
        if (!unroutable && w->cfg.accept)
            verdict = w->cfg.accept(w->cfg.accept_ud, &id);
        pod_identity_free(&id);
    }

    /* A stop that still owes is read again before anything else is decided
     * -- once the rules can be asked, as for any file, so that what is read
     * is routed with what the pod's metadata says. Until then it waits, its
     * stop standing where a position would. */
    checkpoint_owed owed;
    if (checkpoint_owes(w->cp, st->st_dev, st->st_ino, birth, path, false, &owed)) {
        if (verdict != FILTER_UNKNOWN) {
            /* Its wait is over; where it starts is the stop's to say, and
             * not the entry's, which a look that does not start it now
             * would otherwise find next time. */
            deferred_remove(w, st->st_dev, st->st_ino);
            adopt_owing(w, path, st, birth, owed, false);
            return;
        }
        /* Waiting as every file waiting is, in the table: what it owes is
         * counted if it is deleted first, and the word on the rules looks at
         * it at once (watcher_deferred_count). */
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
        /* Remembered rather than forgotten, and remembered as "skipped by a
         * rule" -- so that if the rules change, this file is picked up at the
         * end rather than replaying what the rule was discarding. */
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
        /* And the position goes with it, replaced by a mark saying why.
         * Keeping the position would mean that lifting the rule replayed the
         * lines it had been discarding, which is the opposite of what asking
         * for them to be discarded meant; keeping nothing at all would mean a
         * restart reading the file from byte zero, which is that same replay
         * arriving by the other door. The mark is the deferral above, written
         * where it survives the process. */
        checkpoint_skip(w->cp, st->st_dev, st->st_ino, birth, path);
        return;
    }

    if (verdict == FILTER_REJECT) {
        w->scan_filtered++;
        deferred_remove(w, st->st_dev, st->st_ino);
        /* Turned away at a node's first start, the file starts where that
         * start would have started it once the filter lets it in: past what
         * was on the node before the agent (start_position: end), and not
         * past what was written since. Without the position held here a
         * later look would take it for a file that appeared after the first
         * start, and read it from its first byte. */
        if (!w->initial_scan_done && w->cfg.start_at_end && !checkpoint_existed(w->cp))
            hold_start(w, st, birth, (uint64_t)st->st_size, path);
        log_debug("watcher: %s excluded by a filter", path);
        return;
    }

    /* Where this file would start if it were adopted right now. Computed on
     * first sight and then remembered, so a deferred decision does not turn a
     * pre-existing file into a replay of its whole backlog. */
    deferred *pending  = deferred_find(w, st->st_dev, st->st_ino, path);
    uint64_t  offset;
    bool      recorded = false;
    if (pending && pending->decided) {
        /* Nothing from before this moment was wanted, so nothing from before
         * this moment is read -- and everything from it is, whenever the
         * file can be followed: a look that cannot open it now, at the file
         * limit say, or a start that comes before one that can, starts it
         * here and not at its end as of then. */
        offset            = (uint64_t)st->st_size;
        pending->decided  = false;
        pending->offset   = offset;
        pending->recorded = false;
        pending->seen     = true;
        if (verdict == FILTER_UNKNOWN) {
            /* Nothing is decided: it waits from here with its mark in place,
             * as below, and the mark is lifted when the rules deliver. */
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
        /* A mark, met while nothing is decided: the file waits with it in
         * place. Lifted now, a crash would leave a position where the
         * rules were discarding -- and the lift would be said for a file
         * that is not read. Where it starts once adopted is where the wait
         * began, as for any file that waits. */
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
            /* Where it is to start is already its own: what it was when it
             * was first seen, or where the rules let it go on (above). */
            pending->seen = true;
            pending->owed = unread;
        } else if ((pending = deferred_add(w, st->st_dev, st->st_ino, path, offset, recorded,
                                           false, false))) {
            pending->owed   = unread;
            pending->marked = marked;
            log_debug("watcher: %s waits to be decided -- its pod's metadata, or the control "
                      "plane's word on the rules -- before being tailed",
                      path);
            /* Where it is to start lives in this process only, and a file
             * that is still waiting when the agent restarts is then one no
             * position names on a node that has positions. */
            hold_start(w, st, birth, offset, path);
        } else {
            hold_start(w, st, birth, offset, path);
            note_deferred_full(w, path);
        }
        return;
    }

    /* The mark it waited on, lifted now that the rules deliver from it: at
     * where the wait began. */
    if (pending && pending->marked) {
        log_info("watcher: reading %s again: the rules can deliver from it now, starting where it "
                 "was when it began to wait for them (%llu)",
                 path, (unsigned long long)offset);
        checkpoint_place(w->cp, st->st_dev, st->st_ino, birth, offset, path);
        pending->marked = false;
    }

    /* Read to its end, and nothing will be written to it again: not opened,
     * as a rotated file read to its end is not. Held open it would take a
     * descriptor, a watch and one of input.max_open_files for as long as the
     * kubelet keeps it -- a finished Job's for days -- and a node's new
     * containers would wait for those. Should it grow all the same, a later
     * look finds it longer than where it was read to, and opens it. */
    /* Unless it still owes the record of how its instance ended: read and
     * acknowledged to its end by a run that stopped before that record was.
     * It is opened for it, and closed once it is made or will not be. */
    /* Or was never read and is as new as the setting: the empty log of an
     * instance that could not be started, found when its status already
     * says it ended. An older one is every silent init container the node
     * has, of which turning the setting on says nothing. */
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
 * written into `out`. False when the name does not carry one. The identity of
 * a rotated file is the identity of the log it was, and source_parse_path
 * refuses a rotated name on purpose -- so that nothing adopts one as a
 * current log -- which leaves this as the way to ask. */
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

/* The pod identity a rotated file inherits from the log it was. Without this
 * every record recovered from a rotated file shipped with no namespace, pod
 * or container: unroutable by any rule naming one, and dropped outright by a
 * Loki sink whose labels resolve to nothing. */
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

/* A rotated log that is still plain text: "0.log.20260821-120000", the log's
 * name and the kubelet's timestamp, digits and a dash and nothing after them.
 * The shape is asked for rather than the exceptions listed, because the
 * directory holds more than rotations. The kubelet compresses the previous
 * one into "0.log.<timestamp>.tmp" and renames that to ".gz" when it is
 * done, and the temporary file is a new inode no position names, appearing
 * under a name that says ".log." -- read as a rotation nobody ever saw, it
 * is gzip shipped as log lines. Once compressed, a rotation is a different
 * file with a different inode, and nothing the position file says can be
 * about it. */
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

/* A rotated file with bytes nobody has delivered: one the position file
 * names, with bytes past its position -- the agent was reading it when it
 * rotated and had not finished with it by the time it last wrote its
 * positions, because it was down for the rotation, or behind on the file, or
 * stopped with the tail still owed -- or one no entry names at all, written
 * and rotated away while nothing was watching. It is adopted as what it is,
 * a retired file: read from where it stands to its end, held for the linger,
 * and closed.
 *
 * What it is owed, it is owed as the container's log, so the container has
 * to be one that is read now. The filters and the rules are asked what they
 * are asked about a 0.log, and answer the same way: a container the input
 * filter excludes keeps its position and is left alone until the filter
 * lets it back in, and one whose records the rules discard trades its
 * position for a mark, because what the file holds was thrown away on
 * purpose and stays thrown away. */
static uint64_t rotation_stamp(const char *path);

/* What the rules make of a rotated file's container now, asked with the
 * name of the log it was: *unroutable when they discard all of it, and
 * otherwise what the input filter says. */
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

/* What adopt_rotated decided: the file is read, or needs nothing, or waits
 * for the rules with *owed_bytes of it owed. */
static bool rotated_waits(watcher *w, const char *path, const struct stat *st,
                          uint64_t *owed_bytes)
{
    source *held = find_source(w, st, path, nullptr);
    if (held) {
        /* Being drained through the descriptor already held -- which is what
         * makes the inode number this file's -- and this is the name it was
         * rotated to: its place among its container's rotations, and the
         * name its position is known by from here on. */
        if (held->fd >= 0) {
            held->stamp = rotation_stamp(path);
            if (w->cp && !held->compressed)
                checkpoint_moved(w->cp, held->dev, held->ino, held->birth_ns, path);
        }
        return false;
    }

    uint64_t birth = path_birth_ns(path);

    /* A stop that still owes: what was read before the rules stopped it is
     * read again, as for a live file -- and as for one, once the rules can
     * be asked. */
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

    /* A mark stands where a position would: nothing in this file is owed. */
    if (checkpoint_skipped_rotated(w->cp, st->st_dev, st->st_ino, birth, path))
        return false;

    uint64_t offset;
    bool     named = checkpoint_lookup_rotated(w->cp, st->st_dev, st->st_ino, birth, path, &offset);
    if (!named) {
        /* No entry for it at all. On a file written by a version that
         * records a drained rotation, that means this file was never read:
         * the agent was down across two rotations and this is the one in the
         * middle, whole and owed. Read it from the start.
         *
         * Only then. Without such a file -- a fresh node, or one whose
         * positions an older version wrote -- a missing entry also describes
         * a file that was read to its end, or one that was on the node
         * before anything collected here, and reading those would replay
         * every retained rotation on the node. They are left alone, and
         * marked: the positions file this start writes is one that makes a
         * missing entry mean "never read", and without the mark the next
         * start would find these files with no entry and take them for
         * exactly that.
         *
         * And only at the first look. What the positions file was when it
         * was loaded says nothing about a file that turns up afterwards:
         * that one was written, and rotated, on this process's watch --
         * its log was waiting on a pod's labels, or was one more than the
         * agent may have open, or rotated twice between two looks -- and
         * nobody has read a byte of it. Marked like the others, it would
         * stay unread for as long as the file is there, on any node whose
         * first agent is still its agent.
         *
         * Nor when the positions file was there and could not be used: it
         * says the node was collected before and nothing about which files
         * were read, and a replay is what that costs. */
        if (!w->initial_scan_done && !checkpoint_unknown(w->cp) &&
            (!checkpoint_existed(w->cp) || !checkpoint_records_drained(w->cp))) {
            checkpoint_skip(w->cp, st->st_dev, st->st_ino, birth, path);
            return false;
        }
        offset = 0;
    }
    bool no_positions = !named && !w->initial_scan_done && checkpoint_unknown(w->cp);
    if (offset >= (uint64_t)st->st_size)
        return false; /* nothing owed; the collector drops the position with the file */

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

/* The waiting table's entry for a rotated log: its own, or its live log's
 * from before the rotation -- the same inode, under the name it rotated from.
 * Matched on the name as well as the inode, as the table always is: an inode
 * nobody holds open is free to be some other container's file. */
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

static void adopt_rotated(watcher *w, const char *path, const struct stat *st)
{
    uint64_t  owed = 0;
    bool      waits = rotated_waits(w, path, st, &owed);
    deferred *d     = deferred_find_rotated(w, st, path);
    if (!waits) {
        /* Read, or owing nothing: nothing of it is let go if it goes. */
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

/* "0.log.20260821-120000.gz": a rotated log the kubelet compressed, at the
 * rotation after its own, deleting the plain file. Its own inode, and read
 * for what a position on it says is owed: one checkpoint_gc() moved onto it
 * from the file, or one the first look of a start gave it at its first byte
 * for having no entry at all (checkpoint_copy_found). A copy that was read,
 * or that nothing is wanted of, keeps a mark while it is on the node. */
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

/* An unlinked file beside the positions -- the one directory nothing but
 * the agent writes, and on the node's disk -- holding what the gzip file
 * open at `gz` decodes to: a plain file again, read like any other, gone
 * when its descriptor is closed. -1 when it cannot be made, with `err` the
 * error that kept it from being made, or 0 for a copy there is nothing to
 * make of. A copy damaged part of the way -- a power cut while the kubelet
 * wrote it -- holds what it decodes to up to there. */
static int decompressed_copy(watcher *w, int gz, const struct stat *st, const char *path,
                             int *err)
{
    *err            = 0;
    const char *dir = w->cp ? checkpoint_dir(w->cp) : nullptr;
    if (!dir || st->st_size <= 0)
        return -1;
    /* Where the filesystem cannot make a file with no name, one with a name
     * unlinked at once. */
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

/* What the gzip file open at `gz` decodes to, as its trailer says (the
 * length of its last member, which for the kubelet's one member is all of
 * it, modulo 4 GiB) -- and no less than the file: nothing decodes to less
 * than a tenth of it, and a trailer that says less is one past 4 GiB. */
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

/* The attempt at the copy `st` failed with `err`: in place of the oldest
 * failure when there is no room for one more. */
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

/* The copy `st` decompressed: no failure stands for it. */
static void copy_decompressed(watcher *w, const struct stat *st)
{
    copy_failure *f = copy_failure_of(w, st);
    if (f)
        *f = w->copy_failed[--w->copy_failed_count];
}

/* A compressed rotation an entry names: what a position says is owed is
 * read from what it decodes to, as from the plain file it was -- and what a
 * stop does, read before the rules stopped the file and never acknowledged,
 * as from a plain rotation (adopt_owing()): that much whatever the rules say
 * of the file now, once they can be asked what to route it by, and then
 * from where they let the reading go on, if they did. */
static void adopt_compressed(watcher *w, const char *path, const struct stat *st)
{
    if (!w->cp || find_source(w, st, path, nullptr))
        return;
    uint64_t birth = path_birth_ns(path);
    /* What the positions of the run before do not name, they say at this
     * look whether anybody read. */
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
    /* What the copies being read decoded into, with the deleted files held
     * open, is kept within input.max_deleted_bytes: past it, the copy waits
     * on the node, compressed, for a scan after one of those is done with.
     * One is read whatever its size, or none ever would be. */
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
        /* Shorter than the stop: what is there of what it owed is all
         * there is. */
        if (owed.until > size)
            owed.until = size;
        if (owed.resume > size)
            owed.resume = size;
    }
    /* Nothing past the position: a copy that holds nothing, or one read to
     * its end by a run that stopped while it still held it. Marked, as a
     * copy read to its end is (checkpoint_source()) -- a position on a copy
     * is what makes the looks list the copies, and this one would be
     * decompressed at every one of them for as long as it is on the node.
     * A stop with nothing left of what it owed is what it comes to: where
     * the rules let the reading go on, or a mark. */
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
 * One container writes several files over its life: each instance its own,
 * N.log after its restart count, and each of those rotated now and then to
 * N.log.<stamp>. They are all one stream to a destination that keys streams
 * on the workload -- Loki -- and Loki refuses for good an entry further
 * behind the newest of its stream than its out-of-order window, an hour by
 * default. Read side by side, what an earlier file still owes arrives behind
 * the first lines of the later one; that is harmless while the two are
 * seconds apart, and every line of the backlog lost once they are not: the
 * node was down, the agent was, and the container started again with its
 * old file still owing what it wrote before.
 *
 * So a file is not read while the one its container wrote before it still
 * owes anything: bytes not read, a multiline group not closed, records not
 * acknowledged. Read in order is not enough on its own -- batches in flight
 * at once can be answered out of it. The wait is short, the earlier file's
 * last batch in the common case, and a long one is a backlog that would be
 * lost without it.
 *
 * The order is the restart count each name begins with, and within an
 * instance when each file was created: its birth time, which a rename leaves
 * alone, so a file has the same place whatever name it is known by -- the
 * live one it was adopted at, the one it was rotated to, or none once the
 * kubelet has compressed it away. Where the filesystem keeps no birth times
 * the names have to do: the rotations by their stamps, then the live file.
 * The kubelet's compressed copies come first, by their stamps: it compresses
 * every rotation but the latest, and a copy is made when the next rotation
 * is, so its birth is later than that of the file written after it. A
 * file rotated while it was being read is known by the live name, and the
 * scan after the rotation finds it under the rotated one and keeps the
 * stamp; one whose rotated name no scan saw -- two rotations between two
 * looks -- goes after the stamped ones. What still ties goes in the order the
 * files were adopted. */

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

/* The stamp of a rotated name -- 0.log.20260821-120000 -- as a number, its
 * digits in order: 20260821120000. The kubelet's stamps are all of one
 * width, so the numbers are in the order of the times. */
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

/* Container by container, and each container's files oldest first. What
 * nothing else tells apart goes in the order it was adopted, so the order
 * is total: every file but the first of its container has one before it. */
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

/* Nothing more will come out of it: read to its end, no multiline group
 * open, nothing waiting to be handed over. A finished file's last line
 * that has no end is waited on: it goes out at the file's end, whole
 * (tailer_flush_eof). Other unterminated last bytes are not waited on while
 * the file is open: they are let go when it is closed. */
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

/* What will be written to no more. A file found finished is read once more
 * to whatever end it has, as one newly superseded is. */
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

/* After a scan: each file's `ahead`, the latest file of its container written
 * before it that still owes anything, and whether a later instance has
 * started. A scan is where files are found, and a file found after a later
 * one of its container -- the directory listed them the other way round, or
 * its pod's labels came late -- still goes first. */
static void order_containers(watcher *w)
{
    if (w->count == 0)
        return;
    file_place *by = malloc(w->count * sizeof(*by));
    if (!by)
        return; /* the order is kept as it was until the next scan */

    /* By birth time when every file with a place has one -- on a node that
     * is all of them or none, being one filesystem. */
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
            /* Newly superseded, a file is read once more to whatever end it
             * has: a last line inotify has not reported yet is part of what
             * the next instance waits for, and a read that failed before
             * fails again as the file's end. */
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

/* Whether src waits for the file its container wrote before it. Lets go of
 * that one once it has been delivered, and of the one before it the same
 * way: a file that owes nothing holds nobody back. */
static bool held_back(source *src)
{
    while (src->ahead && delivered(src->ahead))
        set_ahead(src, src->ahead->ahead);
    return src->ahead != nullptr;
}

/* A directory the scan could not read for a reason other than its absence:
 * out of descriptors, out of memory, a permission somebody changed. The files
 * under it were not seen, which is not the same as gone. */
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

/* Whether the last scan could not see where this file is, so that not having
 * seen the file says nothing about it. One directory that cannot be read --
 * a permission somebody changed on one pod -- is that pod's files held on
 * to, and not every file on the node: with retirement stopped for all of
 * them, each rotation and each deleted pod left a descriptor open until the
 * agent had as many as it may have and took no new file at all. */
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

/* After a scan: of the directories whose first look was still to be had,
 * those it did not list -- at the first scan, the ones it could not. */
static void note_unjudged(watcher *w)
{
    bool every = !w->initial_scan_done || w->unjudged_all;
    if (!every && w->unjudged_count == 0)
        return;
    if (w->scan_failed_all) {
        /* Not known what was listed: what was still to be looked at still
         * is. */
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
        /* One still to be looked at in what could not be read, or what
         * could not be read in one still to be looked at. */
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

/* Where a file falls among its container's, by its name: "<n>.log" is
 * instance n's live file, "<n>.log.<stamp>" one of its rotations. A name
 * that says no instance goes after those that do. */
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
    /* Whatever name it is found under: a file closed with bytes unread is
     * on the node still, renamed or not. */
    unread_seen(w, &st);
    if (current)
        adopt_file(w, path, &st);
    else if (compressed)
        adopt_compressed(w, path, &st);
    else
        adopt_rotated(w, path, &st);
}

/* After a directory's last entry: a read that failed part of the way through
 * left the rest of it unseen, which scan_failed() says. A directory removed
 * while it was read reads as ENOENT, and has nothing in it to miss. */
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

    /* The container's files are taken in the order it wrote them. At
     * input.max_open_files the earliest with something owed is given the
     * place there is, and the file after it is not read ahead of it: a later
     * file waits for an earlier one it has a source for (order_containers),
     * and is not opened before one it has none for. And the latest instance,
     * so that an earlier one's file read to its end is known for one nobody
     * will write to again (adopt_file). */
    const char *name;
    uint32_t    count      = 0;
    bool        sorted     = true;
    /* The copies are looked at while a position says one is to be read, and
     * at the first look at the directory, which is when the ones no
     * position names are judged. */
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

/* A rule now discards everything from a file being read: it stops where
 * the reading has got to. What was read before is on its way, and owed until
 * a sink has it -- on disk as a stop at once, so that a restart in between
 * reads that much again, and nothing the rule was there to stop. */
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

/* A decision a restart has to find on disk -- a file stopped by the rules,
 * or let go on with again -- is written at once rather than at the next
 * interval: a restart in between would read the file under the decision
 * before it, and lose what that one did not want or replay what it threw
 * away. Decisions are rare, and a scan that makes many writes once. */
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
        /* A pod's directory that is gone is a pod deleted. This one gone is
         * every log on the node, and is counted as what it is. */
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
        /* The tree itself, read only part of the way: every pod after the
         * failure is unseen. */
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

    /* Anything the scan did not find has been renamed or deleted. Keep reading
     * it -- the fd still refers to the original inode -- but stop expecting it
     * to reappear. Unless the scan fell short where the file is, in which
     * case not being found says nothing: a tree retired on one directory
     * that could not be read is every file in it closed after the linger and
     * reopened from its checkpoint. */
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

    /* A filter can start saying no about a file we are already reading: a pod
     * annotation is edited, or the pod cache finally learns about it. Retire
     * it rather than pretend the rule only applies to new files -- it drains
     * what it already has and then closes.
     *
     * Asked of every file still being read: the live ones this scan found,
     * and the rotated ones being read to their end, which are as much the
     * container's -- read on, they would ship what the rule is there to
     * stop, and a restart, asking the rules before it drains them, would
     * not. Not of a file already stopped, nor of one delivering what a stop
     * owed (it stops where that ends; note_lift() hears the rules for it),
     * nor of one the scan could not see. */
    if (w->cfg.accept || w->cfg.routes_nowhere) {
        for (uint32_t i = 0; i < w->count; i++) {
            source *src = w->sources[i];
            if (src->excluded || src->forget_position || src->fd < 0 ||
                (!src->seen && !src->retired))
                continue;

            /* The same two questions as at discovery, and for the same reason
             * they are asked again: a rule can start discarding everything
             * from a container while it is being read -- somebody pushes an
             * override -- and pretending the rule only applies to files
             * discovered later would leave the busiest ones running. */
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

    /* The same for a deferred file: dropping one the scan merely failed to
     * reach loses the offset it was recorded at, and with it its place. */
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
    /* Only the files actually waiting on pod metadata. The same table also
     * holds the ones the rules discard, which are not waiting for anything --
     * and this gauge is the one an operator watches to see whether a filter is
     * stuck, so counting both in it makes it say something that is not true.
     * scan_deferred is what the latest scan set aside for metadata; the
     * unrouted ones have a gauge of their own. */
    metric_set(w->m.deferred, w->scan_deferred);

    /* What this scan could not do, which is so until the next looks again.
     * The counters of the attempts rise as often as the scans come: a
     * window over one is empty between two scans far apart, with the files
     * as unread as before. */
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

    /* The kernel dropped events because the queue filled, and does not say
     * which. Any file may have grown without us being told, and any directory
     * may have gained a file, so the only safe reading is that everything is
     * stale. This arrives with wd == -1 and would otherwise fall out of the
     * lookup below as an unknown watch. */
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
    /* Aligned because the kernel hands back a packed stream of variable-length
     * inotify_event structs that we walk in place. */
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

        /* The kernel fills the buffer with whole events for as long as the
         * next one fits. A read that left room for the largest event there
         * is found the queue empty, and reading again to be told so is a
         * system call for every line a quiet node writes. Should one arrive
         * in between, the descriptor is readable and the loop comes back. */
        if ((size_t)n + sizeof(struct inotify_event) + NAME_MAX + 1 <= sizeof(buffer))
            return any;
    }
}

/* Something was written, or made, or renamed, under the tree.
 *
 * It is acted on at once: the events are read, the files they name are
 * marked, and the work function reads them on its way round. A container
 * that logs now and then is read the moment it does, and so are the few
 * lines of a burst.
 *
 * But a look that comes inside read_interval of the one before, for the
 * WATCHER_HOLD_AFTER'th time running, is not a burst. The tree is being
 * written steadily, and reading each line as it lands is a wakeup, three
 * system calls and a change of file for every one of them. So after this
 * look the agent stops listening -- the descriptor stays open and the kernel
 * goes on queueing -- and hold_timer reads the queue instead, once an
 * interval, each time finding a run of lines per file where there would
 * have been one. An interval that ends with nothing queued is the end of
 * the steady writing, and the agent listens again.
 *
 * Not listening means the descriptor is taken out of the loop altogether,
 * not left in it with nothing asked of it. An inotify queue wakes whoever
 * waits on it without saying what for, so a descriptor that is merely asked
 * for no events still has the kernel wake the sleeping agent for every
 * write, look, find nothing it may report and put it back to sleep -- a
 * dozen times an interval, where the point was to sleep through it.
 *
 * So a line waits to be read for at most the interval, and only while lines
 * are arriving faster than that. What is held is the kernel's queue, not the
 * lines: they are in their files either way, and a position is only ever
 * moved past what was read. The queue is bounded by the kernel, and one
 * that overflows says so in an event of its own, which rescans everything --
 * which is why the interval is held to a second. */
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

/* The interval is up: what was queued while the agent was not listening. */
static void on_hold_timer(void *ud)
{
    watcher *w = ud;
    if (!w->holding)
        return;

    bool     any = read_events(w);
    uint64_t gap = w->cfg.read_interval_ms;
    w->events_read_ms = loop_now_ms(w->loop);

    /* Still being written: the same again an interval from now. Also when
     * listening cannot be resumed, which leaves this timer as the only way
     * anything written is ever noticed. */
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

/* When the next pass is owed something no event will bring: a multiline
 * group's flush timeout, the end of a rotated file's linger, another try at a
 * last entry or a group that a full sink turned away. Everything else a pass
 * does -- reading, retiring, letting go of a drained file -- follows from a
 * write, a rename, an answer from a sink, each of which wakes the loop and
 * runs the pass anyway. So the timer is set for the soonest of these, and not
 * at all when there is none: a node with nothing joined and nothing rotating
 * sleeps until something happens. */
/* Whether the file is one whose end is still to be said: its container's
 * live log, read as the rules have it. A rotated file is not its instance's
 * last, a stop reads only what it owed, and a file the filter keeps out is
 * not read at all. Its source is kept until it is said, or will not be; its
 * descriptor is not, and the file is closed when any finished file is. */
static bool end_awaited(const source *src)
{
    return src->end_owed && (src->end_gone || (src->finished && !src->retired)) &&
           !src->compressed && !src->excluded && !src->forget_position && !src->read_failed;
}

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
        /* A file whose end is still to be said: until the wait for the pod's
         * status is over, or for another try at a sink that was full. */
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

/* Retires sources that are drained, and frees the ones whose records have all
 * been acknowledged. */

/* What a file's position means now, in the table the position file is written
 * from.
 *
 * A rotated file's position is kept while it still holds bytes nobody has
 * acknowledged, and follows the file: the source knows it by the name it was
 * adopted at, the table may already know it by the rotated one, and the
 * offset moves without the name. That is what lets a restart pick the file up
 * at 0.log.<timestamp> and drain what was owed from it, rather than lose the
 * tail of every file that rotated while the agent was down or behind. It is
 * kept once drained, too, because its absence from the table is what tells a
 * later start that a rotation was never read at all.
 *
 * A file that was deleted rather than rotated is the other case. While
 * anything of it is not delivered its position stays, at the last byte a
 * sink confirmed: the kubelet deletes a rotated log once it has compressed
 * it, and the position is what a start that finds the file gone goes by to
 * read the rest out of that copy (checkpoint_gc) -- or, where there is no
 * copy, to count what went with the file. Delivered, nothing can read from
 * it again, and its position is dropped at once. Left for the collector to
 * notice a minute later, a node with pod churn carries every pod that died
 * in that minute in its position file and rewrites and fsyncs all of it on
 * every flush. The link count tells the two apart while the descriptor is
 * still open.
 *
 * A compressed copy's position is the copy's, and what makes a start read
 * it: kept while the copy is read, and made a mark once all of it is
 * delivered -- a copy no entry names at all being one that nobody read,
 * which the next start reads whole.
 *
 * A decided stop takes its position with it, as a skip mark, once it owes
 * nothing (checkpoint_stopped()). A filter exclusion keeps it, because the
 * file is still there and a lifted filter resumes it. */
/* How long the file is at this look, written down beside its position
 * (checkpoint_seen): what a start that finds it gone counts as not
 * delivered. A file read to its end and not written since is as long as
 * what was read of it, and is not asked. Nothing is known of one a filter
 * keeps out: what it holds past its position is left there on purpose. */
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

static void checkpoint_source(watcher *w, source *src)
{
    if (src->forget_position) {
        checkpoint_stopped(w, src);
    } else if ((src->retired || src->finished) && !src->excluded && src->unlinked) {
        if (delivered(src)) {
            /* Gone, and nothing owed of it: nothing for its position to be
             * evidence about (below) -- but for the compressed copy the
             * kubelet left of it, which it marks as read where there is
             * one. Once: from then on the entry is the copy's, or there is
             * none. With the guard the reading has by now, which is what
             * tells the copy of a file never seen under its rotated name;
             * and for a file that came and went between two writes of the
             * positions, with an entry made for the purpose. */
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
        /* A copy read to its end and delivered: marked, for as long as it
         * is on the node, as one no start has anything to read in. */
        checkpoint_skip(w->cp, src->dev, src->ino, src->birth_ns, src->path);
    } else if (src->fd < 0) {
        /* Closed, and written down as it closed (reap()): from here its
         * entry is moved, and never made again. One that is not on the
         * record any more was collected because its file is gone -- written
         * back, under the name the file was read by and with the number it
         * had, it would answer for the next file the filesystem hands that
         * number to there, and start it where this one ended. */
        (void)checkpoint_update_kept(w->cp, src);
    } else if (src->retired && !src->excluded) {
        /* Kept even when it is drained, at the end it was drained to: its
         * absence is evidence. A rotated file with no entry is one nobody
         * has seen, which adopt_rotated reads from its first byte -- the
         * middle file of a container that rotated twice while the agent was
         * down. An entry answering for the next file handed the same inode
         * number is what the birth time in the identity settles. */
        if (!checkpoint_update_kept(w->cp, src))
            checkpoint_update(w->cp, src);
        note_size(w, src);
    } else {
        checkpoint_update(w->cp, src);
        note_size(w, src);
    }
}

/* What a file the rules stopped leaves on disk. While anything read before
 * the stop is not acknowledged -- in flight, still in the reader's hands, or
 * not yet read again after a restart -- a stop: from the position up to
 * where the reading stopped is owed, and where the reading goes on if the
 * rules have let it. Once nothing is, where it goes on, or a mark when it
 * does not. */
static void checkpoint_stopped(watcher *w, source *src)
{
    bool done = src->fd < 0 && !tailer_has_buffered(src) && source_inflight(src) == 0;
    checkpoint_owed owed = {
        .from   = done ? src->stop_at : src->safe_offset,
        .until  = src->stop_at,
        .resume = src->revive ? src->revive_at : 0,
    };
    checkpoint_stop(w->cp, src->dev, src->ino, src->birth_ns, src->path, &owed);
    /* What it owes may have to be found in a compressed copy, by a start
     * that finds the file rotated away and gone. */
    checkpoint_take_guard(w->cp, src);
}

/* What became of a file a look did not find at its name. */
typedef enum { GONE_NOT, GONE_ROTATED, GONE_DELETED } gone_how;

/* A file a look did not find was renamed or deleted, and for the record of
 * how its instance ended the two differ: the kubelet rotates a log by
 * renaming it and the instance writes on in a new file of that name, where
 * a log that is deleted -- a pod's, with the pod, within a second of its
 * containers' end -- is the last its instance wrote. Deleted is no name and
 * no link left. A rotated file the kubelet removed has left its name to the
 * file the runtime opened before that; and one still at its name was missed
 * by the look, and is neither. */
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

/* At the end of a file nothing will be written to again, the record of how
 * its container's instance ended (input.termination_records), once: when
 * the file is read to its end with nothing of it left to hand over -- open
 * still, or closed with its last bytes let go -- and the pod's status says
 * how. A status that has not said yet is waited for, for end_wait_ms; one
 * that never will -- it has moved on to later instances, or the pod is gone
 * -- is not, and the file then has no such record. Nothing later in the
 * container's log waits for it. */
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
    /* What the file holds past a read that failed is read by a later look,
     * and the record follows that. A deleted file has no later look. */
    if (src->read_failed) {
        if (src->end_gone) {
            src->end_owed = false;
            metric_inc(w->m.ends_unknown);
        }
        return;
    }
    /* A deleted log is written to no more, whatever its pod's status says
     * by now. */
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

static void reap(watcher *w)
{
    uint64_t now = now_mono_ms();

    for (uint32_t i = 0; i < w->count;) {
        source *src = w->sources[i];

        /* Delivering what a stop owed, and read to where the stop was: it
         * stops there, as it did then. */
        if (src->forget_position && !src->excluded && src->read_offset >= src->stop_at) {
            src->retired       = true;
            src->excluded      = true;
            src->idle_since_ms = now;
        }

        /* While the descriptor is still open, and so while the answer can
         * still be had: a file with no links left was deleted, and one with
         * links was renamed. After the close neither is knowable. A
         * compressed copy is read through a file of the agent's own that
         * never had a name, which says nothing about the copy. And what it
         * holds past the position -- bytes written after the last read came
         * back empty, whose event is not read yet, or the rest of a read the
         * disk cut short -- is read before the file counts as drained. */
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

        /* A retired file drained to its end has no next entry: the line that
         * would close its open multiline group starts the successor file
         * instead. The group is closed the moment the drain ends rather than
         * when the flush timeout expires -- its records are complete, so the
         * timeout would be a wait for something that cannot happen, and its
         * cut counter would claim a cut that never was. The linger below
         * still holds the *file* open: a write racing the rename appends
         * complete lines, which open a new group and are closed here again
         * on a later pass. A refused flush is retried the same way.
         *
         * So is a file nothing will be written to again: an earlier
         * instance's, once the next instance has one, or an ended pod's. A
         * container that died in the middle of a stack trace writes no more
         * of it, and the next instance's file waits for this one's end. */
        if ((src->retired || src->finished) && src->fd >= 0 && src->eof && !src->maybe_more &&
            (src->join_active || tailer_last_line_open(src)))
            tailer_flush_eof(&w->t, src);
        say_end(w, src, now);

        /* `eof` means the last read came back empty, which is not the same as
         * the file being finished: whoever holds the descriptor may write to
         * it after the rename, and closing here drops the inotify watch along
         * with the fd, so anything written afterwards is never seen.
         *
         * The sequence that loses records, and it takes a busy node to hit:
         * read five lines, the kubelet renames the file, read zero because the
         * writer has not flushed yet, close -- and then three lines land on an
         * inode nothing is watching and no scan will find again.
         *
         * So a retired file is held until it has been quiet for a while.
         * `maybe_more` on its own also stops it being closed in the same
         * iteration it was retired in, which is the narrower version of the
         * same race. */
        /* An excluded file is not waited on: there is nothing to be gained
         * by holding a descriptor open for records that must not be shipped. */
        bool quiet = src->excluded || (src->eof && !src->maybe_more &&
                                       now - src->idle_since_ms >= w->cfg.rotated_linger_ms);

        /* `pending` is deliberately not part of this condition. A file whose
         * last bytes carry no newline would otherwise never be closed at all,
         * leaking its descriptor, its watch and its slot for the life of the
         * process; tailer_flush() emits that residue as a truncated record, and
         * the retry below comes back for it if a sink queue refused it. */
        /* So is a file nothing will be written to again, once quiet: held,
         * it would keep its slot for as long as the kubelet keeps the file. */
        if ((src->retired || src->finished) && quiet && src->fd >= 0) {
            /* A deleted file a read failed on: what it held past the failure
             * goes with it, and is counted with what was let go of deleted
             * files unread. One still on the node is found again by a later
             * scan and read on from where it stopped -- or counted then, if
             * it was deleted meanwhile. */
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
            /* A decided stop takes its position with it once what it sent
             * before is acknowledged (checkpoint_source()); a position
             * recorded past that would hand the next adoption exactly the
             * window the decision suppressed. */
            checkpoint_source(w, src);
            drop_file_watch(w, src);
            close(src->fd);
            src->fd = -1;
        }

        /* The flush above can be refused when a sink queue is full. The file
         * is closed by then, so nothing else will come back for it: retry here
         * until the last entry has been handed over. */
        if (src->fd < 0 && tailer_has_buffered(src))
            tailer_flush(&w->t, src);

        /* Hold on until every record has been acknowledged, so the final
         * checkpoint for this inode reflects what actually shipped. */
        /* And until its end is said, or will not be (say_end). */
        if (src->fd < 0 && !tailer_has_buffered(src) && source_inflight(src) == 0 &&
            !end_awaited(src)) {
            if (src->forget_position && src->revive) {
                /* The rules can deliver from it again, and have since
                 * before its last records were acknowledged: reading
                 * resumes where the file ended when that was seen. */
                checkpoint_stopped(w, src);
                deferred_remove(w, src->dev, src->ino);
            } else if (src->forget_position) {
                checkpoint_stopped(w, src);
                /* The decided marker outlives the source, so revival starts
                 * at the file's end however the scans happen to fall around
                 * this removal. It outlives the process too, as the mark just
                 * written; this one is what answers before the next flush. */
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

    /* An instance that has ended is said at its file's end as soon as its
     * pod's status says so, and not at the next scan: the files are asked
     * whenever the pods changed. */
    if (w->cfg.termination_records && w->t.meta.generation) {
        uint32_t gen = w->t.meta.generation(w->t.meta.ud);
        if (gen != w->end_gen) {
            w->end_gen = gen;
            note_finished(w);
        }
    }

    /* A multiline group is normally closed by the next entry that starts one.
     * A container that falls silent right after a stack trace would leave it
     * buffered indefinitely, so a timeout closes it too -- but not at a stop
     * on a file that went on past where the stop reads it to: what follows
     * may be the group's next frames, and the next start reads it whole. */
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

    /* The first file this pass had anything to read from: the next pass
     * starts after it. */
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

        /* A per-source slice, so one very chatty container cannot consume the
         * whole iteration budget while others wait -- and no more of the room
         * downstream than this file's part of it, among the files still to
         * come in this pass: see tailer_share(). */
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
            /* Backpressure: a sink queue or the in-flight ring is full. Do not
             * ask the loop to spin here -- the sinks are what will unblock us,
             * and they have not run yet this turn. agent_work() asks again
             * afterwards, once it knows whether they released anything. */
            src->maybe_more = true;
            w->blocked      = true;
            continue;
        }
        if (n == slice)
            more = true;
    }

    /* w->count cannot be zero here -- the guard at the top returns early and
     * only reap(), below, ever shrinks it. The analyzer cannot see that:
     * tailer_flush_expired() takes &w->t, a pointer into this struct, so from
     * another translation unit it might have written anything. Checking costs
     * a predictable branch and turns an invariant a comment asserts into one
     * the compiler can see. */
    /* On from the file that went first, not from the slot the pass began
     * at: when there is room for a few files' shares and many files are
     * waiting, the ones that get them are the first few after the cursor,
     * and a cursor that steps a slot at a time spends most passes pointing
     * at files with nothing to read -- so the same few waiting files come
     * first again and again, and the ones behind them get what is left. */
    if (w->count > 0)
        w->cursor = ((first != UINT32_MAX ? first : w->cursor) + 1) % w->count;
    reap(w);
    flush_decisions(w);

    /* The files that wait for the one their container wrote before them, as
     * this pass leaves those. One whose wait has ended since it was passed
     * over -- that file read to its end with nothing left in flight, or
     * closed by reap() -- has nothing else coming to bring the pass that
     * reads it. And once that file is spent, its last records may be sitting
     * in a batch that waits to fill, and nothing more from this container
     * will come to fill it: the sinks are told. Once for what they then
     * hold of it -- and again if a write after the rename gave that file
     * more, and again when part of what it gave has been confirmed and part
     * has not: a sink takes being told as meant for the one request it then
     * sends, and what it holds of the file can be more than a request
     * carries. Told once, the rest would sit out batch_timeout in a batch
     * of its own with this file standing still behind it. The release of
     * those records is what brings the next pass, as it does for a full
     * ring. */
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

/* The file with this device and inode born at `birth_ns`, where it is one
 * here: a birth of 0, on either side, is one not known, and then the number
 * is all there is to go by. */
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

/* For checkpoint_gc(): whether a file gone by every name is this watcher's
 * still. Open, what is read through its descriptor is not gone. Closed and
 * kept for the lines a sink has not confirmed, its position is what a start
 * goes by to read those lines out of the kubelet's compressed copy: moved
 * to the copy by a collection meanwhile, the copy would be read from there
 * in this run too, and the lines sent twice. Either way it is the file born
 * when the entry's was: one that had the number before it is nothing here. */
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
    /* What a run with the setting on left owed is not owed with it off. */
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
        "Bytes of deleted log files let go unread, by cause. budget: the deleted files held "
        "open for a sink that takes nothing came to more than input.max_deleted_bytes. "
        "read_failed: reads of the file failed, and it was deleted with what was past them. "
        "undecided: it was deleted while it waited for what decides whether it is read, its "
        "pod's metadata or the control plane's rules. shutdown: the agent stopped with a "
        "deleted file not sent in full, and no rotated copy has the rest.",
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
                       "Times the kernel's queue of inotify events was full and it dropped "
                       "what did not fit. Every file is then looked at again, so nothing is "
                       "missed, only read later; a count that keeps rising is a queue "
                       "(fs.inotify.max_queued_events) too short for what the node writes.",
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
        "Log files that could not be opened, by cause. permission: the file's mode or owner, "
        "or a security profile, keeps the agent out. descriptors: the process or the node has "
        "no file descriptor left. memory: the kernel had none for it. io: the disk or its "
        "file system answered with an error. missing: a directory on the way is gone. "
        "no_space, read_only and other are the rest of what a file operation can fail with; "
        "the log names the file and the error. A compressed copy counts each attempt to "
        "decompress it beside the positions that failed, at most one a minute.",
        "cause");
    for (unsigned i = 0; i < FILE_ERR_CAUSES; i++)
        w->m.open_errors[i] = metrics_series(open_errors, file_error_name((file_error)i));
    metric_family *dir_errors = metrics_define(
        "logagent_dir_read_errors_total", METRIC_COUNTER,
        "Directories of pod logs that could not be listed, by cause, once for each scan that "
        "found one so. No file under it is found while that lasts, and with input.pods_dir "
        "itself that is every log on the node. permission: the directory's mode or owner, or "
        "a security profile, keeps the agent out. missing: input.pods_dir is not there -- the "
        "path is wrong, or the host's directory is not mounted. descriptors: the process or "
        "the node has no file descriptor left. memory: the kernel had none for it. io: the "
        "disk or its file system answered with an error. no_space, read_only and other are "
        "the rest of what a file operation can fail with; the log names the directory and "
        "the error.",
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
        "inotify watches that could not be established, by cause. limit: the user's "
        "fs.inotify.max_user_watches is used up, by every process of that user on the node "
        "together. memory: the kernel had none for it. permission: the directory or file may "
        "not be read. other: the log names the path and the error.",
        "cause");
    for (unsigned i = 0; i < WATCH_ERR_CAUSES; i++)
        w->m.watch_errors[i] = metrics_series(watch_errors, WATCH_ERR[i]);
    w->m.limit_hits = metrics_series(
        metrics_define("logagent_file_limit_hits_total", METRIC_COUNTER,
                       "Files skipped because the open-file limit was reached.", nullptr),
        nullptr);

    /* What the last scan could not do: the state the counters above count
     * the attempts at. */
    w->m.over_limit = metrics_series(
        metrics_define("logagent_files_over_limit", METRIC_GAUGE,
                       "Log files the last scan left unopened because input.max_open_files "
                       "were open: not read until others close.",
                       nullptr),
        nullptr);
    metric_family *unopened = metrics_define(
        "logagent_files_unreadable", METRIC_GAUGE,
        "Log files that are there and are not being read, by cause: those the last scan could "
        "not open, or as compressed copies decompress, under the causes of "
        "logagent_file_open_errors_total, and under read those "
        "that are open and whose last read failed.",
        "cause");
    for (unsigned i = 0; i < FILE_ERR_CAUSES; i++)
        w->m.unopened[i] = metrics_series(unopened, file_error_name((file_error)i));
    w->m.unread = metrics_series(unopened, "read");
    metric_family *unlisted = metrics_define(
        "logagent_dirs_unreadable", METRIC_GAUGE,
        "Directories of pod logs the last scan could not list, by cause: no file under one "
        "is found while that lasts, and with input.pods_dir itself that is every log on the "
        "node. The causes are those of logagent_dir_read_errors_total.",
        "cause");
    for (unsigned i = 0; i < FILE_ERR_CAUSES; i++)
        w->m.unlisted[i] = metrics_series(unlisted, file_error_name((file_error)i));
    metric_family *unwatched = metrics_define(
        "logagent_watches_unset", METRIC_GAUGE,
        "Directories and files the last scan could set no inotify watch on, by cause: they "
        "are read once every input.scan_interval and not as they are written. The causes "
        "are those of logagent_watch_errors_total.",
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
        "Files read from their first byte on a node that had positions, by why theirs was not "
        "used: another_file, it was taken from another file than the one found, or nothing "
        "says it was not; no_positions, the positions file could not be read at this start.",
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
        "Rotated log files found with bytes not delivered and no reader -- rotated while the "
        "agent was down, or while it could not have them open -- and read: plain, under the "
        "rotated name; compressed, from the kubelet's compressed copy.",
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
    /* Without this one there is nothing to read the queue while the agent is
     * not listening, and on_inotify() never stops listening. */
    w->hold_timer = loop_timer_new(loop, on_hold_timer, w);
    /* A file read here, or closed with lines of it a sink has not confirmed,
     * is not gone whatever became of its names: the positions' collection
     * asks before it drops an entry or moves it to a compressed copy. */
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
        if (!w->holding) /* while holding it is not in the loop to be taken out */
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

/* input.termination_records as it is now set: off, no file owes a record
 * any more, in this run or on disk; on, every container's live log that is
 * being read does from here. */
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
        src->end_sent &= on; /* off, one that is on its way is not owed either */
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
        /* A queue being held under the interval that was: read now, and
         * the timer decides what happens next under the one that is. */
        if (w->holding)
            loop_timer_set(w->loop, w->hold_timer, 0);
    }

    /* A reload can add a sink that writes to a file, or take one away. */
    resolve_self_files(w, cfg);

    /* What follows from the sinks' batches when the file does not say, so a
     * reload that changes a sink can move it: every file is held to the
     * new allowance from its next record. */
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
    /* First, so that a file let go has its position settled by the same
     * pass (see checkpoint_source()). */
    deleted_within_budget(w);
    for (uint32_t i = 0; i < w->count; i++) {
        checkpoint_source(w, w->sources[i]);
        /* The one place every file is visited on a timer, so it is also
         * where a file that has gone quiet hands back its ring. */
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

/* Whether a file the stop reads has grown since the stop began. */
static bool went_on_past_the_stop(const source *src)
{
    struct stat st;
    return src->fd >= 0 && fstat(src->fd, &st) == 0 && (uint64_t)st.st_size > src->drain_to;
}

bool watcher_drain_groups(const watcher *w, uint64_t until)
{
    /* A group read whole -- its file read to where the stop reads it, and no
     * further written -- is the container's last record, and its timeout
     * closes it as it would have; one whose timeout falls past the reading's
     * share of the stop is kept, and the next start reads it again. */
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
        /* A filter's exclusion owes nothing past its stop, and is read on by
         * the next start where the file is still there; a rule's stop owes
         * what it read before it (owed_between). */
        if (src->excluded && !src->forget_position)
            continue;
        /* A compressed copy's are in the copy still, for the next start. */
        if (src->compressed)
            continue;
        uint64_t end = 0;
        if (src->fd >= 0) {
            struct stat st;
            if (fstat(src->fd, &st) != 0 || st.st_nlink != 0)
                continue;
            end = (uint64_t)st.st_size;
            /* Deleted, whether or not a look has said so yet: its position
             * is settled here, and the positions written after this do not
             * make it again (checkpoint_source()). */
            src->retired  = true;
            src->unlinked = true;
        } else if (src->unlinked) {
            /* Closed when it was found deleted: what it holds is what was
             * read of it -- what was past that is counted where it was let
             * go of. */
            end = src->read_offset;
        } else {
            continue;
        }
        uint64_t lost = owed_between(src, src->safe_offset, end);
        if (!lost)
            continue;
        /* The kubelet deletes a rotated log once it has compressed it, and
         * what was not sent of such a file is in the copy: its position is
         * left on the copy, and the next start reads from there. One with
         * no copy takes its position with it, counted here and not again. */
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
        /* What has been fetched and not handed on is as unread as what is
         * still in the file: a tail that is stopped mid-chunk has the rest
         * of the chunk here. */
        unread += src->pending.len;
        struct stat st;
        if (fstat(src->fd, &st) == 0 && (uint64_t)st.st_size > src->read_offset)
            unread += (uint64_t)st.st_size - src->read_offset;
    }
    return unread;
}

/* The size of a file this agent holds open after the kubelet deleted it, or
 * zero for any other: one the scans retired, or one nothing will be written
 * to again, deleted before a scan looked (reap() asks it too). What a
 * compressed copy decodes into is a file of the agent's own, not a log the
 * kubelet deleted, and the copy is on the node still. */
static uint64_t deleted_size(const source *src)
{
    struct stat st;
    if (!(src->retired || src->finished) || src->compressed || src->fd < 0 ||
        fstat(src->fd, &st) != 0 || st.st_nlink != 0)
        return 0;
    return (uint64_t)st.st_size;
}

/* Closes a deleted file with what was not read of it: the bytes go back to
 * the disk now rather than when a sink comes back. What it gave already is
 * left to be delivered; its position stays until that is, written down as a
 * file no longer than what was read of it -- the rest is counted here, and
 * not again by a start that finds the position (see checkpoint_source()) --
 * and the reaper takes it once what it gave is done. */
static void let_go(watcher *w, source *src, uint64_t size)
{
    uint64_t unread = owed_between(src, src->read_offset, size);
    char     who[SOURCE_DESCRIBE_MAX];
    if (w->cp && checkpoint_copy_holds_rest(w->cp, src->dev, src->ino, src->birth_ns)) {
        /* What was not read is in the copy, read from there once what was
         * is delivered. */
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

/* Lets go of the oldest deleted files past the budget -- the earliest born,
 * whose lines are furthest behind -- until what is held fits. On the
 * checkpoint's timer rather than on a reading of the gauge: what the budget
 * guards is the node's disk, which fills whether or not anything scrapes,
 * and an outage long enough to need it can take the scraper down too. */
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
    /* And the files that are open and whose last read failed: a read fails
     * and works again between two scans, so this is looked at here. */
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
    /* With the workload dimension off nothing is named, and whatever series
     * it made while it was on are retired. */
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
    /* The files waiting on pod metadata. The table also holds the ones the
     * rules discard, which wait for nothing: the scan that asks the rules
     * again is the periodic one. */
    uint32_t n = 0;
    for (uint32_t i = 0; i < w->deferred_count; i++)
        n += !w->deferred_files[i].decided;
    return n;
}
