/* watcher.h -- discovering and retiring container log files.
 *
 * Walks /var/log/pods/<ns>_<pod>_<uid>/<container>/<n>.log, with an inotify
 * watch on every directory (new pods and files show up at once) and every
 * tracked file (writes wake the loop). A periodic full rescan catches missed
 * events.
 *
 * A rotated file is drained through the descriptor already open. Rotations on
 * disk (0.log.<stamp>, and the kubelet's .gz copies) are read only for bytes
 * the positions say were never delivered, e.g. after the agent was down. */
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
    /* Most bytes of kubelet-deleted files kept open. A rotated file is held
     * until delivered, so through a whole sink outage, and its bytes stay on
     * disk unaccounted for: gigabytes on a busy node, and disk pressure
     * evicts pods. Past this, the oldest is let go with its unread bytes,
     * counted and logged. Zero holds them all. */
    size_t      max_deleted_bytes;
    uint32_t    inflight_per_file; /* in-flight ring size per source */
    uint64_t    scan_interval_ms;
    /* How often steadily written files are read. A line after a pause, or a
     * burst, is read at once; once events keep arriving within this interval,
     * they are collected once an interval until one passes with no writes.
     * A container writing 2,000 lines a second then costs 50 wakeups instead
     * of 2,000, and a line waits at most this long (before a sink that
     * batches anyway). Zero turns it off. */
    uint64_t    read_interval_ms;
    size_t      read_chunk;
    size_t      max_line_bytes;
    size_t      max_record_bytes;
    size_t      iteration_budget; /* bytes read per event-loop iteration */

    /* How long a rotated-away file stays open after it last produced
     * anything. The writer may append just after the kubelet renames it, and
     * the rotated name is not a *.log, so no scan would find those lines. The
     * cost is one descriptor and one watch per rotated file. */
    uint64_t    rotated_linger_ms;
    /* input.termination_records: at the end of an ended container instance's
     * log, a record of how it ended, from its pod status. `end_wait_ms` is
     * how long a file read to its end waits for that status (the kubelet
     * reports an exit within a second or two). */
    bool        termination_records;
    uint64_t    end_wait_ms;
    /* Label the tailer's counters by workload (enrich.workload_metrics). */
    bool        workload_metrics;

    /* The pod cache, for each file's application (needed before its first
     * byte is counted) and whether its pod has ended; nullptr when none.
     * `workload` names the labels that carry the application; `workload_gen`
     * changes when they do. */
    const pod_meta                *pod_meta;
    const struct label_fallbacks *workload;
    uint32_t                      workload_gen;

    /* Whether to track a found file, asked before it is opened, so an
     * excluded container costs nothing. nullptr accepts all. FILTER_UNKNOWN:
     * pod metadata has not arrived; the file waits for the next scan with
     * the offset it would have started from. */
    filter_result (*accept)(void *ud, const pod_identity *id);
    void *accept_ud;

    /* Whether the rules discard every record this file could produce, so
     * reading it is wasted. Kept apart from `accept` for its own counter and
     * log line. Asked with `accept` on every scan, as rules change at run
     * time. nullptr (input.skip_unrouted false) disables it. */
    bool (*routes_nowhere)(void *ud, const pod_identity *id);
    void *routes_nowhere_ud;

    /* Descriptors of files the agent writes (stdout, stderr, file sinks, and
     * sinks a reload removed that still deliver). A log file matching one by
     * device and inode would feed itself, so it is never tailed. */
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

/* Emits half-assembled entries (CRI partials, open multiline groups).
 * Returns how many sources still hold something (a sink queue was full); at
 * shutdown the caller drains the sinks and calls again. */
uint32_t watcher_flush(watcher *w);

/* Shutdown reading. watcher_drain_begin() stops adopting files and caps each
 * open file at its current size: what was written before the stop is sent
 * now (on a node that does not return, nobody else will), the rest at the
 * next start. watcher_drain_left() is the bytes still to read;
 * watcher_drain_groups() whether a multiline group read so far closes by its
 * timeout before `until`; watcher_drain_end(), after the sinks finish,
 * counts what deleted files still held unsent. */
void     watcher_drain_begin(watcher *w);
uint64_t watcher_drain_left(const watcher *w);
bool     watcher_drain_groups(const watcher *w, uint64_t until);
void     watcher_drain_end(watcher *w);

/* Installs the multiline rule resolver the tailer consults per line. */
void watcher_set_multiline(watcher *w, tailer_rule_fn fn, void *ud);

/* How much the emit path will take, so reads fit what can be delivered. */
void watcher_set_room(watcher *w, tailer_room_fn fn, void *ud);

/* Called when a file waits for an earlier file of its container; the
 * pipeline then asks the sinks to send what they hold. */
void watcher_set_stall(watcher *w, void (*fn)(void *ud), void *ud);

/* From the next scan, orders files by name, as without birth times. Tests. */
void watcher_order_by_name(watcher *w);

/* Whether one of a pod's files is open here, by the pod's UID. */
bool watcher_reads_pod(const watcher *w, const char *uid);

/* Applies a reloaded configuration: scan and read intervals, rotated linger,
 * open-file and deleted-bytes limits, read budget, start position, in-flight
 * records per file, the agent's own files, termination records, workload
 * labels and the pod cache. Other fields size existing state (read buffer,
 * tree); config_reload_ok() refuses changes to them. */
void watcher_reconfigure(watcher *w, const watcher_config *cfg);

/* Whether the file with this device and inode, born at `birth_ns`, is being
 * tailed (open, or closed awaiting acknowledgements). Inodes are reused, so
 * birth matters; 0 on either side matches by inode alone. The positions ask
 * before dropping a gone file's entry or moving it to the kubelet's
 * compressed copy (checkpoint_set_held). */
bool watcher_tails(const watcher *w, dev_t dev, ino_t ino, uint64_t birth_ns);

/* Whether the last watcher_work() left a source stopped only by a full
 * in-flight ring or sink queue. The caller runs the sinks next, so it can
 * tell whether that has cleared. */
bool watcher_blocked(const watcher *w);

uint32_t watcher_source_count(const watcher *w);

/* How far behind reading is: bytes written to the files being read but not
 * yet turned into records, in the file or fetched and held back by a full
 * ring or queue. A file read to its end and unwritten since is skipped, so
 * an idle node pays nothing; others cost one fstat. Filtered or unrouted
 * files do not count. */
uint64_t watcher_unread_bytes(const watcher *w);

/* Sets the sampled gauges when /metrics is read; changes nothing else. */
void watcher_sample_gauges(watcher *w);

/* Retires metric series of workloads no file on this node carries: names
 * each file's workload to the registry, then sweeps. Called once a minute,
 * so a container's series outlast its last file by about five minutes. */
void watcher_sweep_series(watcher *w);

/* Files held unread because a filter needs a label the pod cache lacks.
 * Almost always zero; otherwise worth acting on as soon as metadata comes. */
uint32_t watcher_deferred_count(const watcher *w);

/* Inotify watches held, on directories and files. For tests. */
uint32_t watcher_watches(const watcher *w);

#endif /* LOGAGENT_WATCHER_H */
