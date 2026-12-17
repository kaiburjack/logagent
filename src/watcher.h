#ifndef LOGAGENT_WATCHER_H
#define LOGAGENT_WATCHER_H

#include <stdint.h>

#include "checkpoint.h"
#include "loop.h"
#include "route.h"
#include "tailer.h"

typedef struct {
    const char *pods_dir;
    bool        start_at_end;
    uint32_t    max_open_files;
    size_t      max_deleted_bytes;
    uint32_t    inflight_per_file;
    uint64_t    scan_interval_ms;
    uint64_t    read_interval_ms;
    size_t      read_chunk;
    size_t      max_line_bytes;
    size_t      max_record_bytes;
    size_t      iteration_budget;

    uint64_t    rotated_linger_ms;
    bool        termination_records;
    uint64_t    end_wait_ms;
    bool        workload_metrics;

    const pod_meta                *pod_meta;
    const struct label_fallbacks *workload;
    uint32_t                      workload_gen;

    filter_result (*accept)(void *ud, const pod_identity *id);
    void *accept_ud;

    bool (*routes_nowhere)(void *ud, const pod_identity *id);
    void *routes_nowhere_ud;

    int      self_fds[2 + 2 * ROUTE_MAX_SINKS];
    unsigned self_fd_count;
} watcher_config;

typedef struct watcher watcher;

watcher *watcher_new(evloop *loop, const watcher_config *cfg, checkpoint *cp, tailer_emit_fn emit,
                     void *emit_ud);
void     watcher_free(watcher *w);

bool watcher_work(void *ud);

void watcher_scan(watcher *w);

void watcher_checkpoint(watcher *w);

uint32_t watcher_flush(watcher *w);

void     watcher_drain_begin(watcher *w);
uint64_t watcher_drain_left(const watcher *w);
bool     watcher_drain_groups(const watcher *w, uint64_t until);
void     watcher_drain_end(watcher *w);

void watcher_set_multiline(watcher *w, tailer_rule_fn fn, void *ud);

void watcher_set_room(watcher *w, tailer_room_fn fn, void *ud);

void watcher_set_stall(watcher *w, void (*fn)(void *ud), void *ud);

void watcher_order_by_name(watcher *w);

bool watcher_reads_pod(const watcher *w, const char *uid);

void watcher_reconfigure(watcher *w, const watcher_config *cfg);

bool watcher_tails(const watcher *w, dev_t dev, ino_t ino, uint64_t birth_ns);

bool watcher_blocked(const watcher *w);

uint32_t watcher_source_count(const watcher *w);

uint64_t watcher_unread_bytes(const watcher *w);

void watcher_sample_gauges(watcher *w);

void watcher_sweep_series(watcher *w);

uint32_t watcher_deferred_count(const watcher *w);

uint32_t watcher_watches(const watcher *w);

#endif
