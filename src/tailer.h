/* tailer.h -- turning bytes in a log file into records.
 *
 * The tailer never decides *when* to run; the watcher hands it a byte budget
 * and it reads at most that much. That is what keeps one very chatty container
 * from monopolising the event loop.
 *
 * Two layers of reassembly happen here, and they nest:
 *
 *   physical lines  --CRI P/F tags-->  one entry per application write
 *                   --multiline rule-> one entry per logical event
 *
 * Emission can be refused. When the pipeline says no -- a sink queue is full,
 * or the source has too many records in flight -- the tailer stops mid-file
 * and leaves everything exactly as it was: the unconsumed line stays in the
 * pending buffer, both reassembly buffers are rolled back, and the read offset
 * does not move, so the next attempt starts over from the same byte. That
 * refusal *is* the backpressure mechanism: when sinks are behind, the
 * kubelet's own log files become the buffer.
 *
 * Lines held in a multiline group are a deliberate exception to "nothing is
 * consumed until it is emitted", and it is safe for a specific reason: a
 * group's bytes always sit *after* the end offset of every record that has
 * been tracked, so the safe offset can never advance past them. A crash
 * re-reads the group from its first line.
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
    /* How far the checkpoint may advance once this entry is acknowledged:
     * end_offset, unless a partial line on the other stream opened before it
     * and is still being assembled -- those bytes have been consumed from the
     * file and nothing has shipped them yet. Set by the tailer when it emits;
     * the pipeline tracks this, and the record keeps end_offset as its
     * identity. */
    uint64_t    safe_end;
    log_stream  stream;
    const char *msg;
    size_t      msg_len;
    bool        truncated;   /* hit a size cap and was cut */
    bool        reassembled; /* rebuilt from CRI partial lines */
    bool        joined;      /* several physical lines joined by a multiline rule */
    bool        malformed;   /* raw bytes that failed CRI parsing */
    uint32_t    line_count;
    /* Not read from the file: what the agent itself says at its end, of how
     * the container's instance ended (tailer_emit_end). Its severity and its
     * fields are given with it, and nothing in its message is parsed or
     * joined. It ends one byte past the file, which no line of it does, and
     * its acknowledgement settles the file's end. */
    bool             made;
    log_severity     severity;
    const log_field *fields;
    uint32_t         field_count;
} entry;

/* Returns false to refuse the entry, which stops this source for now. */
typedef bool (*tailer_emit_fn)(void *ud, const entry *e);

/* Supplies the multiline rule for a file. Called once per line, so the
 * implementation is expected to cache; returning nullptr means "no joining". */
typedef const multiline_rule *(*tailer_rule_fn)(void *ud, source *src);

/* How many more entries the emit path would accept right now. The tailer sizes
 * its reads against it -- see tailer_pump -- and knows nothing else about what
 * is downstream. Optional: unset means "as many as you like". */
typedef uint32_t (*tailer_room_fn)(void *ud);

/* Everything the tailer counts is about one container's log, so every family
 * can carry the workload labels. Which series to use is resolved once per file
 * rather than once per line; see tm() in tailer.c. */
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
    /* Lines that have gone where they will not come back from, ever: what a
     * read looks at to know whether anything it brought was taken. */
    uint64_t taken;

    /* Which stream's fragment the entry being delivered carries -- 0 or 1
     * while a closing partial is on its way through deliver(), -1 otherwise
     * -- and where that entry ends. The fragment stays open through the
     * delivery so that a group flushed in front of the entry, on either
     * stream, is still bounded by its start; only what ends where the entry
     * does -- the entry, or a group closed with it as its last line --
     * carries the fragment and is not. */
    int      closing_pi;
    uint64_t closing_end;

    pod_meta    meta;

    /* Which pod labels name each workload dimension. Copied, names and all:
     * the array lives inside the configuration struct and the names live in
     * its YAML arena, and a reload frees both while this tailer carries on.
     * `workload` points into `workload_names`, which is what owns them. */
    label_fallbacks workload[WL_COUNT];
    char           *workload_names[WL_COUNT][WORKLOAD_MAX_LABELS];
    /* The configuration generation those names came from, so that a source's
     * cached workload is re-resolved when a reload changes them. Both callers
     * of source_resolve_workload must key on the same counter or they would
     * invalidate each other's cache on every line. */
    uint32_t        workload_cfg_gen;

    metric_family *fam[TM_COUNT];

    bool workload_labels;

    /* The memo. Records arrive in runs from the same file, so this is a hit
     * essentially always; the generation catches a pod being relabelled and
     * the inode catches a source being replaced at the same address. */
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

/* The least a file's share of a pass is, in lines: below this a read is a
 * system call for a handful of lines. */
static constexpr uint32_t TAILER_SHARE_MIN = 64;

/* How many lines the mean line length of a file is taken over, at most:
 * what a read is sized by is what the file has been writing lately. */
static constexpr uint32_t TAILER_MEAN_OVER = 2048;

/* What a line of this file has been costing lately, in bytes. */
size_t tailer_mean_line_bytes(const source *src);

/* How many bytes of `src` to read in a pass that `among` files have something
 * to read in: an equal part of the records there is room for downstream, in
 * this file's own bytes to a line. One file on its own may take all of it,
 * and is not limited here at all.
 *
 * Without it the room goes to whichever file the pass reaches first, a queue
 * at a time: every busy file in turn has a thousand lines in flight where
 * ten each would have filled the same batches, and a file's in-flight ring
 * is as large as the most it has had in flight. On a node of a hundred busy
 * containers behind a sink that cannot keep up, that is most of a megabyte
 * of rings for nothing. Shared, a batch is made of every file's lines, each
 * file holds a few dozen, and no file waits a hundred turns for its own. */
size_t tailer_share(const tailer *t, const source *src, uint32_t among);

/* Whether to label this tailer's counters with the application and container
 * they belong to. See enrich.workload_metrics. */
void tailer_set_workload_labels(tailer *t, bool on);

/* The pod cache the tailer resolves each file's application from, and which
 * label carries it. Without this the counters are labelled "unknown". */
void tailer_set_pod_meta(tailer *t, const pod_meta *meta,
                         const struct label_fallbacks *workload, uint32_t cfg_gen);
void tailer_free(tailer *t);

/* Called once a checkpoint interval. The read buffer is returned when two
 * calls in a row find that nothing was read through it in between, and made
 * again by the next read. */
void tailer_rest(tailer *t);

/* Picks a file up part-way through, after source_seek, as the run that left
 * the position would have gone on. `recorded` says the position is the one
 * a run before this one recorded, as it recorded it. Such a position inside
 * a line is the cut of one longer than max_line_bytes, whose head was a
 * record and whose rest that run threw away once its newline was read: the
 * rest is thrown away here too, rather than read as a record of its own. A
 * position put at a file's end -- one shorter than its position, which lost
 * a tail it had already delivered, or one started at its end -- is no cut,
 * and what follows it is read. And a line with no time of its own takes the
 * time of the line before it, which that run knew and a fresh source does
 * not: both are read back from the bytes before the position, and so are
 * the bytes the next read finds again there (source.guard). */
void tailer_resume(source *src, bool recorded);

/* Reads and emits from one source, consuming at most `budget` bytes of file.
 * Returns the number of file bytes read. *blocked is set when it stopped
 * because emission was refused rather than because the file was drained. */
size_t tailer_pump(tailer *t, source *src, size_t budget, bool *blocked);

/* Emits a multiline group whose flush timeout has passed. Returns true when a
 * group is still open afterwards -- either because nothing was due or because
 * the emission was refused -- so the caller knows to come back. Counts a cut
 * only for a group of more than one line on a file that has not ended: a
 * group of one is a complete record the timeout severed nothing from. */
bool tailer_flush_expired(tailer *t, source *src, uint64_t now_ms);

/* Closes the open group of a file that has ended -- rotated away or deleted,
 * or its container's next instance started -- and been drained to its end.
 * The next entry, which is what normally closes a group, starts the
 * successor file instead, so there is nothing to wait for and nothing is
 * counted as cut. A finished file's open fragments go too, whole: its
 * container writes to it no more, and its last line, written as a partial
 * one when that output had no newline, ends there. A rotated file's
 * partial-line residue is left alone: a write racing the rename can still
 * complete it, which the linger before tailer_flush() allows for. Returns
 * false when the emission was refused, so the caller comes back. */
bool tailer_flush_eof(tailer *t, source *src);

/* Hands over the record of how the container's instance `instance` ended, as
 * the last record of its file: "container terminated: OOMKilled (exit code
 * 137, restart 2)", an error for an exit code that is not zero and on
 * stderr, with the fields `event` (container_terminated), `reason` where one
 * is given, `exit_code`, `signal` where one is given, and `restart_count`.
 * Its time is the end of the second the instance finished in, which the
 * status gives no fraction of: after every line written in it. The same
 * record whenever it is made, for a destination that tells a repeat by what
 * a record is. For a file read to its end with nothing buffered; false when
 * it was refused, to be offered again. */
bool tailer_emit_end(tailer *t, source *src, uint64_t instance, const pod_termination *end);

/* Whether a finished file holds its container's last line unended: a
 * fragment tailer_flush_eof() delivers whole. */
bool tailer_last_line_open(const source *src);

/* Flushes every kind of half-assembled state as records. Used when a file is
 * retired so a container's last, unterminated entry is not silently lost.
 * Returns true once nothing is left buffered. */
bool tailer_flush(tailer *t, source *src);

/* Whether anything is still held in one of the reassembly buffers. */
bool tailer_has_buffered(const source *src);

#endif /* LOGAGENT_TAILER_H */
