/* tailer.h -- turns the bytes of a log file into records.
 *
 * The watcher gives the tailer a byte budget, so that one busy container
 * cannot take over the loop. CRI P/F tags join physical lines into one entry
 * per write. A multiline rule joins those entries into one entry per event.
 *
 * The pipeline can refuse an entry, for example when a sink queue is full or
 * too many records are in flight. The tailer then stops and leaves its state
 * as it was: the line stays pending, both reassembly buffers are rolled back,
 * and the read offset does not move. This is the backpressure. The kubelet's
 * log files become the buffer.
 *
 * Lines in an open multiline group are consumed before they are emitted.
 * This is safe because they lie past the end of every tracked record. The
 * safe offset cannot pass them, so after a crash the group is read again from
 * its first line.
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
    /* How far the checkpoint may move when this entry is acknowledged:
     * end_offset, or less while a partial line that started earlier is still
     * open. Set by emit_entry() and tracked by the pipeline. end_offset stays
     * the entry's identity. */
    uint64_t    safe_end;
    log_stream  stream;
    const char *msg;
    size_t      msg_len;
    bool        truncated;   /* cut at a size limit */
    bool        reassembled; /* rebuilt from CRI partial lines */
    bool        joined;      /* several physical lines joined by a multiline rule */
    bool        malformed;   /* raw bytes that did not parse as CRI */
    uint32_t    line_count;
    /* The agent made this entry. It records how the container instance ended
     * (tailer_emit_end). Severity and fields are set, and the message is not
     * parsed or joined. The entry ends one byte past the end of the file. Its
     * acknowledgement marks the end record as delivered. */
    bool             made;
    log_severity     severity;
    const log_field *fields;
    uint32_t         field_count;
} entry;

/* Returns false to refuse the entry. The tailer then stops reading this
 * source for now. */
typedef bool (*tailer_emit_fn)(void *ud, const entry *e);

/* Returns the multiline rule for a file, or nullptr for no joining. It is
 * called once per line, so it should cache its result. */
typedef const multiline_rule *(*tailer_rule_fn)(void *ud, source *src);

/* Returns how many more entries the emit path would accept now. The tailer
 * sizes its reads by it (see tailer_pump). Optional. If it is not set, there
 * is no limit. */
typedef uint32_t (*tailer_room_fn)(void *ud);

/* The tailer's metric families. All of them can have the workload labels.
 * Series are looked up once per file, not per line (tm() in tailer.c). */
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
    char          *chunk;            /* read buffer, or nullptr while at rest */
    bool           chunk_read;       /* used since the last tailer_rest() */
    bool           chunk_rested;     /* unused at the last tailer_rest() */
    tailer_emit_fn emit;
    void          *emit_ud;
    tailer_rule_fn rule;
    void          *rule_ud;
    tailer_room_fn room;
    void          *room_ud;
    /* Count of lines taken for good. tailer_pump compares it before and
     * after a read to see whether any line was taken. */
    uint64_t taken;

    /* Set while deliver() handles the entry that closes a partial line: the
     * stream (0 or 1, else -1) and the entry's end offset. The fragment stays
     * open during the call, so a group flushed before the entry is still held
     * back by the fragment's start. Only the entry that ends at closing_end
     * is not held back. */
    int      closing_pi;
    uint64_t closing_end;

    pod_meta    meta;

    /* The pod labels for each workload dimension. They are deep copies,
     * because a reload frees the config's copy. `workload_names` owns the
     * strings that `workload` points to. */
    label_fallbacks workload[WL_COUNT];
    char           *workload_names[WL_COUNT][WORKLOAD_MAX_LABELS];
    /* Config generation of those names. Both callers of
     * source_resolve_workload must use the same counter, or each clears the
     * other's cache on every line. */
    uint32_t        workload_cfg_gen;

    metric_family *fam[TM_COUNT];

    bool workload_labels;

    /* A cache of the series for the last file. Records come in runs from
     * one file, so the cache nearly always hits. memo_gen detects a
     * relabelled pod, and memo_ino detects a reused address. */
    const source *memo_src;
    ino_t         memo_ino;
    uint32_t      memo_gen;
    uint32_t      memo_epoch;
    metric       *memo[TM_COUNT];
} tailer;

bool tailer_init(tailer *t, size_t read_chunk, size_t max_line_bytes, size_t max_record_bytes,
                 tailer_emit_fn emit, void *emit_ud);
void tailer_set_multiline(tailer *t, tailer_rule_fn fn, void *ud);

/* Sets the callback that reports how many entries the emit path will
 * accept. */
void tailer_set_room(tailer *t, tailer_room_fn fn, void *ud);

/* A file's smallest share of a pass, in lines. A smaller share would waste
 * a system call on too little data. */
static constexpr uint32_t TAILER_SHARE_MIN = 64;

/* The most lines the mean line length is taken over, so that read sizes
 * follow what the file has written recently. */
static constexpr uint32_t TAILER_MEAN_OVER = 2048;

/* Returns how many bytes of `src` to read in a pass where `among` files have
 * data: an equal share of the room downstream, at this file's mean line
 * length, and at least TAILER_SHARE_MIN lines. A file alone is not limited.
 * Without this, the first file takes all the room, and every busy file's ring
 * grows to a thousand slots where ten would be enough. For a hundred files
 * behind a slow sink, that is most of a megabyte of rings. */
size_t tailer_share(const tailer *t, const source *src, uint32_t among);

/* Sets whether this tailer's counters have labels for the application and
 * container they belong to. See enrich.workload_metrics. */
void tailer_set_workload_labels(tailer *t, bool on);

/* Sets the pod cache that the tailer reads each file's application from,
 * and the labels that hold it. Without it, the counters are labelled
 * "unknown". */
void tailer_set_pod_meta(tailer *t, const pod_meta *meta,
                         const struct label_fallbacks *workload, uint32_t cfg_gen);
void tailer_free(tailer *t);

/* Called once per checkpoint interval. Frees the read buffer if two calls in
 * a row find it unused. The next read allocates it again. */
void tailer_rest(tailer *t);

/* Prepares to continue a file from the middle, after source_seek, as the
 * earlier run would have. Set `recorded` if an earlier run saved the
 * position. A recorded position inside a line is then the cut of an
 * over-long line whose rest that run dropped, and the rest is dropped here
 * too. A position set at the file's end is not a cut. This function also
 * reads the bytes before the position to restore the last line's timestamp
 * (for lines without one) and the guard (source.guard). */
void tailer_resume(source *src, bool recorded);

/* Reads and emits records from one source, reading at most `budget` bytes
 * of the file. Returns the number of bytes read. Sets *blocked if it stopped
 * because an entry was refused or memory ran out, not because it reached the
 * end of the file. */
size_t tailer_pump(tailer *t, source *src, size_t budget, bool *blocked);

/* Emits the open multiline group if its timeout has passed. Returns true
 * while a group is still open (not due yet, or refused). Counts a cut only
 * for a group of several lines in a file that has not ended. */
bool tailer_flush_expired(tailer *t, source *src, uint64_t now_ms);

/* Emits the open group of a file that has ended (rotated, deleted, or its
 * next instance started) and is read to its end. The next entry is in
 * another file, so the group does not count as cut. A finished file's open
 * fragments are emitted too, as whole records, because they are its
 * container's last line. A rotated file's unfinished line stays, because a
 * write that races the rename can still complete it. This is why the watcher
 * calls tailer_flush() only after the linger time. Returns false if an
 * entry was refused or the in-flight ring is full. */
bool tailer_flush_eof(tailer *t, source *src);

/* Emits the record of how container instance `instance` ended, as the
 * file's last record. For example: "container terminated: OOMKilled (exit
 * code 137, restart 2)", with the fields event, reason (if any), exit_code,
 * signal (if any) and restart_count. The record is an error on stderr for a
 * non-zero exit code or a signal. Its timestamp is the end of the second the
 * container finished in, so it comes after all its lines. The record is the
 * same every time it is made, so a destination can drop a repeat. Call it
 * only for a file read to its end with nothing buffered. Returns false if the
 * record was refused. */
bool tailer_emit_end(tailer *t, source *src, uint64_t instance, const pod_termination *end);

/* Returns whether a finished file ends in an open fragment.
 * tailer_flush_eof() delivers such a fragment as a whole record. */
bool tailer_last_line_open(const source *src);

/* Emits the partly assembled lines and groups as records when the file is
 * going away (closed, excluded, or rotated and read to its end), so that its
 * last unterminated entry is not lost. A file paused by the input filter
 * emits its complete lines and its group, and drops the unfinished rest. That
 * rest is read again if the filter lets the file back in. A live file keeps
 * everything, and a restart reads it again from the checkpoint. Returns false
 * if an entry was refused or the in-flight ring is full. */
bool tailer_flush(tailer *t, source *src);

/* Returns whether anything is still held in the assembly buffers, or read
 * bytes still wait to be acknowledged (settle_owed). */
bool tailer_has_buffered(const source *src);

#endif /* LOGAGENT_TAILER_H */
