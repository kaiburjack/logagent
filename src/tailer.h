#ifndef LOGAGENT_TAILER_H
#define LOGAGENT_TAILER_H

#include <stddef.h>
#include <stdint.h>

#include "cri.h"
#include "metrics.h"
#include "multiline.h"
#include "route.h"
#include "source.h"

typedef struct {
    source     *src;
    uint64_t    ts_ns;
    uint64_t    start_offset;
    uint64_t    end_offset;
    uint64_t    safe_end;
    log_stream  stream;
    const char *msg;
    size_t      msg_len;
    bool        truncated;
    bool        reassembled;
    bool        joined;
    bool        malformed;
    uint32_t    line_count;
    bool             made;
    log_severity     severity;
    const log_field *fields;
    uint32_t         field_count;
    const struct logfmt_scan *logfmt; // Valid only during the synchronous emit.
    const struct pat_match *captures; // Valid only during the synchronous emit.
    struct pat_pairs *pairs; // Whole-line map borrowed from the join scratch arena.
} entry;

typedef bool (*tailer_emit_fn)(void *ud, const entry *e);

typedef const multiline_rule *(*tailer_rule_fn)(void *ud, source *src);

typedef uint32_t (*tailer_room_fn)(void *ud);

enum {
    TM_LINES,
    TM_BYTES,
    TM_MALFORMED,
    TM_TRUNCATED,
    TM_FILE_TRUNCATIONS,
    TM_READ_ERRORS,
    TM_JOINED,
    TM_JOIN_LIMIT,
    TM_COUNT,
};

typedef struct {
    size_t         read_chunk;
    size_t         max_line_bytes;
    size_t         max_record_bytes;
    char          *chunk;
    source_fragment *fragment_spare;
    bool           chunk_read;
    bool           chunk_rested;
    tailer_emit_fn emit;
    void          *emit_ud;
    tailer_rule_fn rule;
    void          *rule_ud;
    tailer_room_fn room;
    void          *room_ud;
    uint64_t taken;
    arena    join_scratch;

    int      closing_pi;
    uint64_t closing_end;

    pod_meta    meta;

    label_fallbacks workload[WL_COUNT];
    char           *workload_names[WL_COUNT][WORKLOAD_MAX_LABELS];
    uint32_t        workload_cfg_gen;

    metric_family *fam[TM_COUNT];

    bool workload_labels;

    const source *memo_src;
    ino_t         memo_ino;
    uint32_t      memo_gen;
    uint32_t      memo_epoch;
    metric       *memo[TM_COUNT];
} tailer;

bool tailer_init(tailer *t, size_t read_chunk, size_t max_line_bytes, size_t max_record_bytes,
                 tailer_emit_fn emit, void *emit_ud);
void tailer_set_multiline(tailer *t, tailer_rule_fn fn, void *ud);

void tailer_set_room(tailer *t, tailer_room_fn fn, void *ud);

static constexpr uint32_t TAILER_SHARE_MIN = 64;

static constexpr uint32_t TAILER_MEAN_OVER = 2048;

size_t tailer_share(const tailer *t, const source *src, uint32_t among);

void tailer_set_workload_labels(tailer *t, bool on);

void tailer_set_pod_meta(tailer *t, const pod_meta *meta,
                         const struct label_fallbacks *workload, uint32_t cfg_gen);
void tailer_free(tailer *t);

void tailer_rest(tailer *t);

void tailer_resume(source *src, bool recorded);

size_t tailer_pump(tailer *t, source *src, size_t budget, bool *blocked);

bool tailer_flush_expired(tailer *t, source *src, uint64_t now_ms);
void tailer_refresh_group(tailer *t, source *src);

bool tailer_flush_eof(tailer *t, source *src);

bool tailer_emit_end(tailer *t, source *src, uint64_t instance, const pod_termination *end);

bool tailer_last_line_open(const source *src);

bool tailer_line_waits(const source *src);

bool tailer_flush(tailer *t, source *src);

bool tailer_has_buffered(const source *src);

#endif
