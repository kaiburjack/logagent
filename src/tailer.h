/* tailer.h -- turning bytes in a log file into records.
 *
 * The watcher gives it a byte budget, so one chatty container cannot hog the
 * loop. CRI P/F tags join physical lines into one entry per write; a
 * multiline rule joins those into one entry per event.
 *
 * Emission can be refused (a full sink queue, too many records in flight).
 * The tailer then stops and leaves everything as it was: the line stays
 * pending, both reassembly buffers roll back, the read offset stays. That is
 * the backpressure: the kubelet's log files become the buffer.
 *
 * Lines in an open multiline group are consumed before they are emitted. This
 * is safe: they lie past the end of every tracked record, so the safe offset
 * cannot pass them, and a crash re-reads the group from its first line.
 */
#ifndef LOGAGENT_TAILER_H
#define LOGAGENT_TAILER_H

#include <stddef.h>
#include <stdint.h>

#include "cri.h"
#include "metrics.h"
#include "multiline.h"
#include "route.h"
#include "source.h"

/* One assembled entry on its way into the pipeline. */
typedef struct {
    source     *src;
    uint64_t    ts_ns;
    uint64_t    start_offset; /* file offset of the entry's first byte */
    uint64_t    end_offset;   /* file offset just past the last byte of the entry */
    /* Where the checkpoint may advance on acknowledgement: end_offset, or
     * less while an earlier partial line on the other stream is still open.
     * Set on emit, tracked by the pipeline; end_offset stays the identity. */
    uint64_t    safe_end;
    log_stream  stream;
    const char *msg;
    size_t      msg_len;
    bool        truncated;   /* hit a size cap and was cut */
    bool        reassembled; /* rebuilt from CRI partial lines */
    bool        joined;      /* several physical lines joined by a multiline rule */
    bool        malformed;   /* raw bytes that failed CRI parsing */
    uint32_t    line_count;
    /* Made by the agent: how the container instance ended (tailer_emit_end).
     * Severity and fields are given; the message is not parsed or joined. It
     * ends one byte past the file, and its acknowledgement settles the end. */
    bool             made;
    log_severity     severity;
    const log_field *fields;
    uint32_t         field_count;
} entry;

/* Returns false to refuse the entry, which stops this source for now. */
typedef bool (*tailer_emit_fn)(void *ud, const entry *e);

/* Supplies the multiline rule for a file. Called once per line, so it should
 * cache; nullptr means no joining. */
typedef const multiline_rule *(*tailer_rule_fn)(void *ud, source *src);

/* How many more entries the emit path would accept now. The tailer sizes its
 * reads by it (see tailer_pump). Optional: unset means no limit. */
typedef uint32_t (*tailer_room_fn)(void *ud);

/* All families can carry the workload labels; series are resolved once per
 * file, not per line (tm() in tailer.c). */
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
    size_t         read_chunk;       /* bytes per read(2) */
    size_t         max_line_bytes;   /* a physical line longer than this is cut */
    size_t         max_record_bytes; /* a reassembled record longer than this is cut */
    char          *chunk;            /* read_chunk-sized scratch buffer; none while at rest */
    bool           chunk_read;       /* bytes came through it since tailer_rest() last looked */
    bool           chunk_rested;     /* and it had seen none the time before, either */
    tailer_emit_fn emit;
    void          *emit_ud;
    tailer_rule_fn rule;
    void          *rule_ud;
    tailer_room_fn room;
    void          *room_ud;
    /* Lines handed on for good; a read compares it to see if any were taken. */
    uint64_t taken;

    /* While a closing partial goes through deliver(): its stream (0 or 1,
     * else -1) and its entry's end. The fragment stays open meanwhile, so a
     * group flushed ahead of the entry is still bounded by its start; only
     * what ends where the entry does is not. */
    int      closing_pi;
    uint64_t closing_end;

    pod_meta    meta;

    /* Pod labels naming each workload dimension, deep-copied: a reload frees
     * the config's copy. `workload_names` owns what `workload` points to. */
    label_fallbacks workload[WL_COUNT];
    char           *workload_names[WL_COUNT][WORKLOAD_MAX_LABELS];
    /* Config generation of those names. Both callers of
     * source_resolve_workload must use the same counter, or they invalidate
     * each other's cache on every line. */
    uint32_t        workload_cfg_gen;

    metric_family *fam[TM_COUNT];

    bool workload_labels;

    /* Records come in runs from one file, so this nearly always hits. The
     * generation catches a relabelled pod, the inode a reused address. */
    const source *memo_src;
    ino_t         memo_ino;
    uint32_t      memo_gen;
    uint32_t      memo_epoch;
    metric       *memo[TM_COUNT];
} tailer;

bool tailer_init(tailer *t, size_t read_chunk, size_t max_line_bytes, size_t max_record_bytes,
                 tailer_emit_fn emit, void *emit_ud);
void tailer_set_multiline(tailer *t, tailer_rule_fn fn, void *ud);

/* Where to ask how much the emit path will take. */
void tailer_set_room(tailer *t, tailer_room_fn fn, void *ud);

/* A file's smallest share of a pass, in lines; less wastes a system call. */
static constexpr uint32_t TAILER_SHARE_MIN = 64;

/* Lines the mean line length is taken over, at most: reads follow what the
 * file has written lately. */
static constexpr uint32_t TAILER_MEAN_OVER = 2048;

/* The recent mean line length of this file, in bytes. */
size_t tailer_mean_line_bytes(const source *src);

/* Bytes of `src` to read in a pass where `among` files have data: an equal
 * share of the downstream room, at this file's mean line length. A lone file
 * is not limited. Without this the first file takes all the room, and every
 * busy file's ring grows to a thousand slots where ten would do; a hundred
 * files behind a slow sink is most of a megabyte of rings. */
size_t tailer_share(const tailer *t, const source *src, uint32_t among);

/* Whether to label this tailer's counters with the application and container
 * they belong to. See enrich.workload_metrics. */
void tailer_set_workload_labels(tailer *t, bool on);

/* The pod cache the tailer resolves each file's application from, and which
 * labels carry it. Without it the counters are labelled "unknown". */
void tailer_set_pod_meta(tailer *t, const pod_meta *meta,
                         const struct label_fallbacks *workload, uint32_t cfg_gen);
void tailer_free(tailer *t);

/* Called once per checkpoint interval. Frees the read buffer after two calls
 * in a row with no read through it; the next read makes it again. */
void tailer_rest(tailer *t);

/* Continues a file mid-way, after source_seek, as the earlier run would
 * have. `recorded`: the position is as an earlier run recorded it, so one
 * inside a line is the cut of an over-long line whose rest that run dropped;
 * it is dropped here too. A position set at the file's end is no cut. Also
 * reads back, from the bytes before the position, the last line's time (for
 * lines without one) and the guard (source.guard). */
void tailer_resume(source *src, bool recorded);

/* Reads and emits from one source, consuming at most `budget` bytes of file.
 * Returns the number of file bytes read. *blocked is set when it stopped
 * because emission was refused rather than because the file was drained. */
size_t tailer_pump(tailer *t, source *src, size_t budget, bool *blocked);

/* Emits a multiline group whose timeout has passed. True while a group is
 * still open (not due, or refused). Counts a cut only for a group of several
 * lines on a file that has not ended. */
bool tailer_flush_expired(tailer *t, source *src, uint64_t now_ms);

/* Closes the open group of an ended file (rotated, deleted, or its next
 * instance started) read to its end; the next entry is in another file, so
 * nothing counts as cut. A finished file's open fragments go too, whole:
 * they are its container's last line. A rotated file's partial residue stays,
 * since a write racing the rename can still complete it (hence the linger
 * before tailer_flush()). False when refused. */
bool tailer_flush_eof(tailer *t, source *src);

/* Emits, as its file's last record, how instance `instance` ended:
 * "container terminated: OOMKilled (exit code 137, restart 2)" with fields
 * event, reason (if any), exit_code, signal (if any) and restart_count; an
 * error on stderr for a non-zero exit or a signal. Timed at the end of the
 * second it finished in, after all its lines, and identical whenever made, so
 * a destination can drop a repeat. For a file read to its end with nothing
 * buffered; false when refused. */
bool tailer_emit_end(tailer *t, source *src, uint64_t instance, const pod_termination *end);

/* Whether a finished file ends in an open fragment, which tailer_flush_eof()
 * delivers whole. */
bool tailer_last_line_open(const source *src);

/* Flushes all half-assembled state as records when a file is retired, so its
 * last unterminated entry is not lost. True once nothing is left buffered. */
bool tailer_flush(tailer *t, source *src);

/* Whether anything is still held in one of the reassembly buffers. */
bool tailer_has_buffered(const source *src);

#endif /* LOGAGENT_TAILER_H */
