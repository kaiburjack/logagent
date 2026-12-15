/* watcher.h -- discovering and retiring container log files.
 *
 * Walks /var/log/pods/<ns>_<pod>_<uid>/<container>/<n>.log, keeps an inotify
 * watch on every directory in that tree (so new pods and new files show up
 * immediately) and on every tracked file (so writes wake the loop without
 * polling). A periodic full rescan is kept as a safety net, because a missed
 * inotify event would otherwise mean a container whose logs are never read.
 *
 * Rotated files (0.log.20260821-120000, or the .gz the kubelet leaves behind)
 * are deliberately ignored: the fd for the original inode stays open until we
 * have drained it, which covers rotation without ever reading a compressed
 * file.
 */
#ifndef LOGAGENT_WATCHER_H
#define LOGAGENT_WATCHER_H

#include <stdint.h>

#include "checkpoint.h"
#include "loop.h"
#include "route.h"
#include "tailer.h"

typedef struct {
    const char *pods_dir;
    bool        start_at_end;      /* pre-existing files with no checkpoint */
    uint32_t    max_open_files;
    /* The most bytes of files the kubelet has deleted that are kept open.
     *
     * A rotated file is held until everything in it has been delivered, and
     * while a sink is down that is for as long as the outage lasts. The
     * kubelet deletes rotations past its own budget all the same; one the
     * agent still has open keeps every byte on the disk, where nothing
     * accounts for it -- an outage of hours on a busy node is gigabytes of
     * logs the kubelet believes it removed, and a node in disk pressure
     * evicts pods. Past this, the oldest of those files is let go with
     * whatever was not read of it, counted and said. Zero holds them all. */
    size_t      max_deleted_bytes;
    uint32_t    inflight_per_file; /* in-flight ring size per source */
    uint64_t    scan_interval_ms;
    /* How often files that are being written steadily are read.
     *
     * A line written after a pause is read at once, and so are the lines
     * of a burst. Writing that keeps the agent looking again and again,
     * each time before this long has passed since the last, is steady
     * writing, and from then on what the kernel has to say about files is
     * collected once an interval rather than as it happens, until an
     * interval goes by in which nothing was written.
     *
     * Without it every line a container writes is a wakeup of its own: the
     * agent sleeps, wakes, reads one line from one file and sleeps again,
     * two thousand times a second for a container that writes two thousand
     * lines. With it that container costs fifty wakeups a second at the
     * default, each reading forty lines in a run, and the price is that a
     * line may wait this long to be read -- in front of a sink that will
     * hold it for a batch timeout anyway. Zero turns it off. */
    uint64_t    read_interval_ms;
    size_t      read_chunk;
    size_t      max_line_bytes;
    size_t      max_record_bytes;
    size_t      iteration_budget; /* bytes read per event-loop iteration */

    /* How long a rotated-away file is held open after it last produced
     * anything.
     *
     * Reaching the end of a file is not the same as nobody writing to it
     * again: the process that owns it still has the descriptor, and a line
     * written a moment after the kubelet renamed the file is an ordinary
     * thing rather than a strange one. Closing on the first empty read loses
     * exactly those lines and loses them permanently -- the rotated name is
     * not a *.log, so no later scan ever finds the file again.
     *
     * The cost of waiting is one descriptor and one inotify watch per rotated
     * file, for this long after it goes quiet. */
    uint64_t    rotated_linger_ms;
    /* input.termination_records: at the end of the log of a container
     * instance that has ended, a record of how it did, from its pod's
     * status. `end_wait_ms` is how long a file read to its end waits for a
     * status that has not said yet: the kubelet reports an exit within a
     * second or two, and a status that will never say is not waited for. */
    bool        termination_records;
    uint64_t    end_wait_ms;
    /* Label the tailer's counters with the application and container they
     * belong to. See enrich.workload_metrics. */
    bool        workload_metrics;

    /* The pod cache, for each file's application -- which the tailer needs
     * before the first byte is counted -- and for whether a file's pod has
     * ended, which the first scan already asks. nullptr when there is none.
     * `workload` says which labels carry the application, and `workload_gen`
     * changes when they do. */
    const pod_meta                *pod_meta;
    const struct label_fallbacks *workload;
    uint32_t                      workload_gen;

    /* Whether a discovered file should be tracked at all. Applied before the
     * file is opened, so an excluded container costs nothing: no descriptor,
     * no inotify watch, no reads. nullptr accepts everything.
     *
     * FILTER_UNKNOWN means the answer depends on pod metadata that has not
     * arrived: the file is set aside, along with the offset it would have
     * started from, and offered again on the next scan. */
    filter_result (*accept)(void *ud, const pod_identity *id);
    void *accept_ud;

    /* Whether the rules discard every record this file could produce, in which
     * case reading it is work with no possible output. Separate from `accept`
     * on purpose: they are the same decision to the tailer and completely
     * different answers to whoever is asking why a file is not being read, so
     * they get their own counter and their own log line. nullptr disables it,
     * which is what input.skip_unrouted false does.
     *
     * Consulted with `accept`, and re-asked on every scan -- a rule can start
     * or stop discarding everything while the agent is running. */
    bool (*routes_nowhere)(void *ud, const pod_identity *id);
    void *routes_nowhere_ud;

    /* Descriptors of files the agent itself writes to -- its own stdout and
     * stderr, and any sink writing to a local file. A log file that is also
     * one of these feeds itself: every record written lands back in the file
     * being read. They are compared by device and inode, so it does not matter
     * how the redirection was set up. Room for stdout and stderr, every sink,
     * and every sink a reload took away that is still delivering. */
    int      self_fds[2 + 2 * ROUTE_MAX_SINKS];
    unsigned self_fd_count;
} watcher_config;

typedef struct watcher watcher;

watcher *watcher_new(evloop *loop, const watcher_config *cfg, checkpoint *cp, tailer_emit_fn emit,
                     void *emit_ud);
void     watcher_free(watcher *w);

/* The event loop work function; returns true if more reading is pending. */
bool watcher_work(void *ud);

/* Full rescan of the tree. Called on a timer and after inotify reports a
 * structural change. */
void watcher_scan(watcher *w);

/* Lets go of the deleted files held past input.max_deleted_bytes, then copies
 * every source's safe offset into the checkpoint and writes it. */
void watcher_checkpoint(watcher *w);

/* Emits any half-assembled entries -- CRI partials and open multiline groups.
 * Returns the number of sources that still hold something, which is non-zero
 * when a sink queue was full; used on shutdown, where the caller drains the
 * sinks and calls again. */
uint32_t watcher_flush(watcher *w);

/* The shutdown's reading. No file is taken up from here on, and each open
 * one is read to its size as of this call and no further: what a container
 * wrote before the stop is sent by this process -- on a node that does not
 * come back, by nobody else -- and what it writes after waits for the next
 * start. watcher_drain_left() is what is still to read of that;
 * watcher_drain_groups() whether a multiline group read to there closes by
 * its timeout before `until`, which the reading waits for; and once the
 * sinks are done, watcher_drain_end() counts what deleted files still held
 * unsent, which no next start finds. */
void     watcher_drain_begin(watcher *w);
uint64_t watcher_drain_left(const watcher *w);
bool     watcher_drain_groups(const watcher *w, uint64_t until);
void     watcher_drain_end(watcher *w);

/* Installs the multiline rule resolver the tailer consults per line. */
void watcher_set_multiline(watcher *w, tailer_rule_fn fn, void *ud);

/* Where the watcher asks how much the emit path will take, so that a read is
 * sized to what can be delivered rather than to what a chunk holds. */
void watcher_set_room(watcher *w, tailer_room_fn fn, void *ud);

/* Who to tell that reading has stopped for a reason of the watcher's own: a
 * file waiting for the one its container wrote before it. The pipeline asks
 * the sinks to send what they hold, which is what lets that one finish. */
void watcher_set_stall(watcher *w, void (*fn)(void *ud), void *ud);

/* Orders each container's files by their names from the next scan on, as on
 * a filesystem that keeps no birth times. Exposed for the tests. */
void watcher_order_by_name(watcher *w);

/* Whether one of a pod's files is open here, by the pod's UID. */
bool watcher_reads_pod(const watcher *w, const char *uid);

/* Applies a reloaded configuration to a running watcher.
 *
 * Only the settings that can change under a live tree are read: how often to
 * scan, how long to hold a rotated file, how many files to keep open, how much
 * to read per iteration, where new files start, how many records a file may
 * have in flight, which files are the agent's own output, and whether the
 * counters carry workload labels. Everything else in watcher_config sizes
 * something that already exists -- the read buffer, the tree being scanned --
 * and config_reload_ok() refuses a change to it by name. */
void watcher_reconfigure(watcher *w, const watcher_config *cfg);

/* Whether the file with this device and inode, born at `birth_ns`, is one
 * being tailed, open or closed for now. The number alone does not say so: it
 * goes to the next file made once its file is gone. A birth of 0, on either
 * side, is one not known, and then the number is all there is to go by.
 *
 * The positions the watcher was made with ask it this before they drop the
 * entry of a file that is gone by every name, or move it to the kubelet's
 * compressed copy (checkpoint_set_held). */
bool watcher_tails(const watcher *w, dev_t dev, ino_t ino, uint64_t birth_ns);

/* Whether the last watcher_work() left a source with more to read, stopped
 * only by a full in-flight ring or a full sink queue. The caller drives the
 * sinks after the watcher, so it is the one that can tell whether the thing
 * that was in the way has since moved. */
bool watcher_blocked(const watcher *w);

uint32_t watcher_source_count(const watcher *w);

/* How far behind the reading is: the bytes that have been written to the
 * files being read and not yet turned into records -- those still in the
 * file, and those fetched from it that a full ring or a full queue has kept
 * from going further. A file that was read to its end and
 * has not been written to since is known to have none and is not asked
 * about, so a node at rest pays nothing for the answer; every other file
 * costs one fstat. Files that are deliberately not read -- filtered out,
 * routed nowhere -- do not count: nobody is behind on those. */
uint64_t watcher_unread_bytes(const watcher *w);

/* Sets the gauges the watcher keeps by looking rather than by counting, when
 * /metrics is read. A reading only: nothing it looks at changes. */
void watcher_sample_gauges(watcher *w);

/* Retires the metric series of workloads none of this node's files carry any
 * more: names each file's workload to the registry and sweeps. A minute
 * apart, a container's series outlast its last file by about five. */
void watcher_sweep_series(watcher *w);

/* How many files are held unread because a filter asked about a label the pod
 * cache could not answer. Zero almost always; when it is not, the answer they
 * are waiting for is worth acting on the moment it arrives. */
uint32_t watcher_deferred_count(const watcher *w);

/* The watches it holds, on directories and on files, for the tests: what the
 * kernel holds for it, once every directory gone has been told of. */
uint32_t watcher_watches(const watcher *w);

#endif /* LOGAGENT_WATCHER_H */
