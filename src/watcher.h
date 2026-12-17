/* watcher.h -- finds container log files and retires them.
 *
 * The watcher walks /var/log/pods/<ns>_<pod>_<uid>/<container>/<n>.log. It
 * sets an inotify watch on every directory, so that new pods and files are
 * found at once, and on every tracked file, so that writes wake the loop. A
 * periodic full rescan catches missed events.
 *
 * A rotated file is read to its end through the descriptor that is already
 * open. Rotated files on disk (0.log.<stamp>, and the kubelet's .gz copies)
 * are read only for bytes that the positions show were never delivered, for
 * example after the agent was down. */
#ifndef LOGAGENT_WATCHER_H
#define LOGAGENT_WATCHER_H

#include <stdint.h>

#include "checkpoint.h"
#include "loop.h"
#include "route.h"
#include "tailer.h"

typedef struct {
    const char *pods_dir;
    bool        start_at_end;      /* for existing files with no checkpoint */
    uint32_t    max_open_files;
    /* The most bytes of files deleted by the kubelet that the agent keeps
     * open. A rotated file stays open until it is delivered, so for a whole
     * sink outage. Its bytes stay on disk, but no file listing shows them.
     * On a busy node that can be gigabytes, and disk pressure evicts pods.
     * Above this limit, the agent closes the oldest file, and counts and
     * logs its unread bytes. Zero keeps all of them open. */
    size_t      max_deleted_bytes;
    uint32_t    inflight_per_file; /* in-flight ring size per source */
    uint64_t    scan_interval_ms;
    /* How often files that are written steadily are read. A line after a
     * pause, or a burst, is read at once. When events keep arriving within
     * this interval, they are collected once per interval until an interval
     * passes with no writes. A container that writes 2,000 lines a second
     * then costs 50 wakeups instead of 2,000, and a line is delayed by at most
     * this interval, before a sink that batches anyway. Zero turns this
     * off. */
    uint64_t    read_interval_ms;
    size_t      read_chunk;
    size_t      max_line_bytes;
    size_t      max_record_bytes;
    size_t      iteration_budget; /* bytes read per event-loop iteration */

    /* How long a rotated file stays open after its last read returned data.
     * The writer may append just after the kubelet renames the file, and the
     * rotated name is not a *.log name, so no scan would find those lines.
     * The cost is one descriptor and one watch per rotated file. */
    uint64_t    rotated_linger_ms;
    /* input.termination_records: at the end of an ended container instance's
     * log, emit a record of how the instance ended, taken from its pod
     * status. `end_wait_ms` is how long the agent waits for that status after
     * a file is read to its end. The kubelet reports an exit within a second
     * or two. */
    bool        termination_records;
    uint64_t    end_wait_ms;
    /* Label the tailer's counters by workload (enrich.workload_metrics). */
    bool        workload_metrics;

    /* The pod cache, or nullptr if there is none. The watcher uses it for
     * each file's application, which is needed before the file's first byte
     * is counted, and to check whether a file's pod has ended. `workload`
     * lists the labels that hold the application. `workload_gen` changes when
     * that list changes. */
    const pod_meta                *pod_meta;
    const struct label_fallbacks *workload;
    uint32_t                      workload_gen;

    /* Decides whether to track a found file. It is called before the file is
     * opened, so an excluded container costs nothing. nullptr accepts all
     * files. FILTER_UNKNOWN means that the pod metadata has not arrived yet.
     * Then the file is kept for the next scan, together with the offset where
     * reading would have started. */
    filter_result (*accept)(void *ud, const pod_identity *id);
    void *accept_ud;

    /* Returns whether the rules discard every record that this file could
     * produce, so that reading it would be wasted. It is separate from
     * `accept` so that it has its own counter and log line. It is called with
     * `accept` on every scan, because rules change at run time. nullptr
     * (input.skip_unrouted false) turns the check off. */
    bool (*routes_nowhere)(void *ud, const pod_identity *id);
    void *routes_nowhere_ud;

    /* Descriptors of files that the agent writes: stdout, stderr, file sinks,
     * and sinks that a reload removed but that still deliver. A log file with
     * the same device and inode as one of them would feed the agent's output
     * back into itself, so it is never tailed. */
    int      self_fds[2 + 2 * ROUTE_MAX_SINKS];
    unsigned self_fd_count;
} watcher_config;

typedef struct watcher watcher;

watcher *watcher_new(evloop *loop, const watcher_config *cfg, checkpoint *cp, tailer_emit_fn emit,
                     void *emit_ud);
void     watcher_free(watcher *w);

/* The event loop work function. Returns true if more reading is pending. */
bool watcher_work(void *ud);

/* Rescans the whole tree. Called on a timer and after inotify reports a
 * structural change. */
void watcher_scan(watcher *w);

/* Closes the deleted files that exceed input.max_deleted_bytes. Then copies
 * every source's safe offset into the checkpoint and writes it. */
void watcher_checkpoint(watcher *w);

/* Emits partly assembled entries (CRI partials, open multiline groups).
 * Returns how many sources still have buffered data because a sink queue was
 * full. At shutdown the caller drains the sinks and calls this function
 * again. */
uint32_t watcher_flush(watcher *w);

/* Reading during shutdown.
 *
 * watcher_drain_begin() stops adopting files and limits each open file to its
 * current size. The bytes written before the stop are sent now, because if
 * the node does not come back, nothing else sends them. The rest is sent at
 * the next start.
 *
 * watcher_drain_left() returns the bytes still to read.
 *
 * watcher_drain_groups() returns whether a multiline group read so far is
 * closed by its timeout before `until`.
 *
 * watcher_drain_end() is called after the sinks finish. It counts the unsent
 * bytes of deleted files. */
void     watcher_drain_begin(watcher *w);
uint64_t watcher_drain_left(const watcher *w);
bool     watcher_drain_groups(const watcher *w, uint64_t until);
void     watcher_drain_end(watcher *w);

/* Sets the function that the tailer calls for each line to find its
 * multiline rule. */
void watcher_set_multiline(watcher *w, tailer_rule_fn fn, void *ud);

/* Sets the function that returns how much the emit path can accept, so that
 * reads fit what can be delivered. */
void watcher_set_room(watcher *w, tailer_room_fn fn, void *ud);

/* Sets the function that is called when a file is delayed by an earlier file
 * of its container. The pipeline then makes the sinks send what they have
 * buffered. */
void watcher_set_stall(watcher *w, void (*fn)(void *ud), void *ud);

/* From the next scan on, orders files by name, as if there were no birth
 * times. For tests. */
void watcher_order_by_name(watcher *w);

/* Returns whether the watcher has a source for one of the files of the pod
 * with this UID. */
bool watcher_reads_pod(const watcher *w, const char *uid);

/* Applies a reloaded configuration: scan and read intervals, rotated linger,
 * open-file and deleted-bytes limits, read budget, start position, in-flight
 * records per file, the agent's own files, termination records, workload
 * labels and the pod cache. The other fields set the size of existing state,
 * such as the read buffer and the tree. config_reload_ok() rejects changes to
 * them. */
void watcher_reconfigure(watcher *w, const watcher_config *cfg);

/* Returns whether the file with this device, inode and birth time
 * `birth_ns` is being tailed, either open or closed with records not yet
 * acknowledged. Inodes are reused, so the birth time matters. A birth time of
 * 0 on either side matches by inode alone. The positions table checks
 * this before it drops a deleted file's entry or moves it to the kubelet's
 * compressed copy (checkpoint_set_held). */
bool watcher_tails(const watcher *w, dev_t dev, ino_t ino, uint64_t birth_ns);

/* Returns whether the last watcher_work() left a source unread because a
 * full in-flight ring or sink queue stopped it, or because an earlier file of
 * its container is not delivered yet. The caller runs the sinks next, and
 * then uses this to decide whether to run the watcher again. */
bool watcher_blocked(const watcher *w);

uint32_t watcher_source_count(const watcher *w);

/* Returns how far behind reading is: the bytes written to the files being
 * read that are not yet turned into records. These bytes are still in the
 * file, or were read and are kept in a buffer because a ring or queue is
 * full. A file read to its end and not written since is skipped, so an idle
 * node pays nothing. Other files cost one fstat each. Filtered and unrouted
 * files do not count. */
uint64_t watcher_unread_bytes(const watcher *w);

/* Sets the sampled gauges when /metrics is read. Changes nothing else. */
void watcher_sample_gauges(watcher *w);

/* Retires the metric series of workloads that no file on this node belongs
 * to. Passes each file's workload to the registry, then sweeps. Called once
 * a minute, so a container's series remain for about five minutes after its
 * last file. */
void watcher_sweep_series(watcher *w);

/* Returns the number of files not read because their decision needs pod
 * metadata that is not in the cache, or rules that are not final yet. This is
 * almost always zero. If it is not, the caller should scan again as soon as
 * metadata or rules change. */
uint32_t watcher_deferred_count(const watcher *w);

/* Returns the number of inotify watches on directories and files. For
 * tests. */
uint32_t watcher_watches(const watcher *w);

#endif /* LOGAGENT_WATCHER_H */
