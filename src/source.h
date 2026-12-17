/* source.h -- one tracked container log file.
 *
 * Identified by (device, inode), not path: after a rotation the old inode
 * drains through the fd already held, even once unlinked, and the new file is
 * another source.
 *
 * Records leave in offset order but are acknowledged out of order (sinks
 * drain at different speeds), so each takes a slot in a ring:
 *
 *      head                              tail
 *       |                                 |
 *      [done][done][    ][done][    ][    ]
 *                    ^                 ^
 *                    |                 +-- next slot to hand out
 *                    +-- blocks the checkpoint from advancing
 *
 * The safe offset, the only thing written to the position file, is the end of
 * the longest fully acknowledged prefix. A restart replays from there: it can
 * duplicate but never lose.
 */
#ifndef LOGAGENT_SOURCE_H
#define LOGAGENT_SOURCE_H

#include <stdint.h>
#include <sys/types.h>

#include "cri.h"
#include "workload.h"
#include "multiline.h"
#include "util.h"

/* Kubernetes identity parsed from the log path. From source_parse_path the
 * four strings share one block headed by namespace_, which pod_identity_free
 * frees; identities of borrowed strings are never passed to it. */
typedef struct {
    char *namespace_;
    char *pod;
    char *pod_uid;
    char *container;
} pod_identity;

/* Enough for "namespace/pod/container" at the Kubernetes name limits, and for
 * the path we fall back to when the layout did not parse. */
static constexpr int SOURCE_DESCRIBE_MAX = 320;

/* Workload labels on per-container metrics: namespace, pod, container, app.
 * Off by default: `pod` changes every rollout and old series linger about
 * five minutes (watcher_sweep_series()). Instance and component churn too, so
 * they stay on records only. */
static constexpr int SOURCE_LABEL_COUNT = 4;

/* How many of the bytes before the read position a read finds again; see
 * source.guard. */
static constexpr unsigned SOURCE_GUARD = 32;

extern const char *const SOURCE_LABEL_KEYS[SOURCE_LABEL_COUNT];


/* One record in flight in one word: its end offset (62 bits) and two flags.
 * Every open file holds at least 64 slots; 8 bytes instead of a 16-byte
 * struct matters on a node of hundreds of containers. */
typedef uint64_t inflight_slot;
static constexpr uint64_t INFLIGHT_USED   = UINT64_C(1) << 63; /* taken by source_track */
static constexpr uint64_t INFLIGHT_DONE   = UINT64_C(1) << 62; /* acknowledged */
static constexpr uint64_t INFLIGHT_OFFSET = (UINT64_C(1) << 62) - 1;

typedef struct source source;

/* Metric series a file's lines can be counted in: the tailer's families
 * first, then the pipeline's. Each checks its own fit. */
static constexpr unsigned SOURCE_SERIES_TAILER   = 8;
static constexpr unsigned SOURCE_SERIES_PIPELINE = 48;
static constexpr unsigned SOURCE_SERIES          = SOURCE_SERIES_TAILER + SOURCE_SERIES_PIPELINE;

/* A table slot for a series the full registry could not give, so it is not
 * looked up again on every line. */
static constexpr uint16_t SOURCE_SERIES_NONE = UINT16_MAX;

/* Rules compiled for one file: a program (edit.h) of `steps` steps; one step
 * means nothing to run, none that it could not be made (the rules then run as
 * written). Valid for `tables` (0: none made) and, if `asked` the pod cache,
 * for `meta_gen` and `pod`; see source_program_stale(). `trial` is what the
 * program keeps of this file's records. */
struct cond_insn;
typedef struct {
    struct cond_insn *prog;
    uint64_t          pod;
    uint32_t          tables;
    uint32_t          meta_gen;
    bool              asked;
    uint16_t          steps;
    uint16_t          room;
    uint16_t          trial;
} source_program;

struct metric_family;
struct metric;

/* The series of `family` for this file: labels `lead` (a reason, a level,
 * both or neither) then the file's own. `slot` (< SOURCE_SERIES) is the
 * caller's number for it. The first call per slot looks it up by labels;
 * later ones use the file's table until the labels change or the file rests. */
struct metric *source_metric(source *src, unsigned slot, struct metric_family *family,
                             const char *const *lead, unsigned lead_count);

/* True the first time `who` (0 tailer, 1 pipeline) asks for the file's
 * current labels: it then makes all its series, zeros included, so counters
 * exist from the start. Once per file and label set. */
bool source_series_claim(source *src, unsigned who);

/* Fills `out` with this source's label values, in SOURCE_LABEL_KEYS order,
 * borrowed until the source is released or its application re-resolved. */
void source_label_values(const source *src, const char *out[SOURCE_LABEL_COUNT]);

/* Defined in route.h, which needs pod_identity from here. */
struct pod_meta;

/* Writes "namespace/pod/container" into buf and returns it, for log messages;
 * the path itself when the file is not in that layout. */
const char *source_describe(const source *src, char *out, size_t cap);

struct source {
    /* Freed once retired and unreferenced, so records keep raw pointers. */
    uint32_t refs;

    /* Process-unique, renewed whenever the workload strings below change.
     * Memos of what a source encodes to (Loki stream, identity prefix, metric
     * series) key on this, since addresses and inodes are reused. */
    uint32_t serial;

    /* identity */
    char        *path;
    dev_t        dev;
    ino_t        ino;
    uint64_t     birth_ns; /* when the file was created, or 0: see path_birth_ns */
    /* Deleted, not rotated: nothing can adopt it again, so its position is of
     * no use. A rotated file's position, by contrast, must be kept. */
    bool         unlinked;
    /* Its position was handed to the kubelet's compressed copy, or dropped
     * for lack of one; done once the file is gone and fully delivered
     * (watcher.c, checkpoint_source). */
    bool         left_to_copy;
    pod_identity pod;

    /* Each the first enrich.workload label the pod carries, from the pod
     * cache; nullptr before the apiserver has responded, or if it has none. */
    char    *workload[WL_COUNT];
    uint32_t workload_gen;     /* the pod-cache generation they were resolved at */
    uint32_t workload_cfg_gen; /* ... and the configuration generation */

    /* enrich.fields for every record: `field_count` "name\0value\0" pairs,
     * or nullptr. Values are clean UTF-8, cut to POD_FIELD_VALUE_MAX. Offsets
     * and lengths are kept so lookups measure no strings. */
    char    *fields;
    uint32_t field_count;
    uint32_t fields_len;
    uint32_t fields_gen;
    uint32_t fields_cfg_gen;
    uint16_t field_at[POD_FIELDS_MAX];
    uint16_t field_vlen[POD_FIELDS_MAX];
    uint8_t  field_nlen[POD_FIELDS_MAX];

    /* Series numbers (source_metric()) for `serial` and the registry epoch.
     * Per file, since containers' lines interleave; freed at rest. */
    uint16_t *series;
    uint32_t  series_serial;
    uint32_t  series_epoch;
    uint32_t  series_claimed[2]; /* see source_series_claim(): the serial, */
    uint32_t  series_claimed_epoch[2]; /* ... and the registry's epoch */

    /* A per-pod override of which sinks this file's records go to, from the
     * annotation named by enrich.sink_annotation. Resolved by the pipeline,
     * which is the only place that knows what the sink names mean. */
    uint32_t sink_override;
    bool     has_sink_override;
    uint32_t sink_gen;     /* pod-cache generation */
    uint32_t sink_cfg_gen; /* ... and configuration generation */
    /* What the annotation last said, if anything: the override holds indexes
     * a reload may move, and the names find them again once the pod is gone. */
    char *sink_choice;

    /* The routing table compiled for this file. When its one step sends every
     * record to one rule, route_rule is that rule's index, else
     * ROUTE_NO_RULE. See pipeline_route(). */
    source_program route;
    uint32_t       route_rule;

    /* The edit rules, when they depend on the pod; the rest are one program
     * for all files, the pipeline's. */
    source_program edit;

    /* A reference to the container's earlier file with records still to
     * deliver, or nullptr; this file is not read meanwhile (order_containers()
     * in watcher.c). `told_at`: its read offset + 1 when sinks were last asked
     * to flush for it, else 0; `told_left`: its unconfirmed records then. */
    struct source *ahead;
    uint64_t       told_at;
    uint32_t       told_left;
    /* Order among its container's files where births cannot tell: the
     * watcher's adoption count, and the numeric stamp of the rotated name
     * once a scan has seen it (else 0). */
    uint64_t       adopted;
    uint64_t       stamp;
    /* A later instance of its container has a file: nothing will be written
     * to this one again. */
    bool           superseded;
    /* A scan found a later instance's file that has no source yet (waiting at
     * input.max_open_files for this one's slot). */
    bool           outlived;
    /* Never written again (superseded, outlived, instance terminated, or pod
     * ended), so it is closed once read and delivered. */
    bool           finished;
    /* The end record (input.termination_records; say_end() in watcher.c) is
     * still to be made; `end_sent`: made, in flight. `end_wait_ms`: since
     * when the pod status is awaited for it, else 0. */
    bool           end_owed;
    bool           end_sent;
    /* Deleted, not renamed: no later file belongs to its instance, so this
     * file still gets the record (say_end). */
    bool           end_gone;
    uint64_t       end_wait_ms;

    /* io state */
    int      fd;
    uint64_t read_offset;
    /* The last guard_len bytes read, ending at read_offset. Each read must
     * find them again, or the file was cut in place (perhaps rewritten past
     * the position, which its size cannot show) and is read from its start. */
    uint8_t  guard[SOURCE_GUARD];
    uint8_t  guard_len;
    /* Times the file was found cut in place and re-read from the start; any
     * guard taken before is void (checkpoint_update). */
    uint32_t cuts;
    bool     read_failed; /* the last read failed; see tailer_pump */
    bool     maybe_more; /* inotify or a short read says there may be more */
    bool     retired;    /* path no longer resolves here: drain, then close */
    /* The path is the kubelet's compressed copy of a rotated log, and fd an
     * unlinked file of its decoded content. Offsets are the plain file's; a
     * restart reads the copy again (watcher.c, adopt_compressed). */
    bool     compressed;
    bool     eof;        /* drained to end of file */
    /* When a rotated file last had data: set when scans stop finding it, and
     * on every read that returns bytes. Only meaningful while `retired`. */
    uint64_t idle_since_ms;
    bool     seen;       /* found by the most recent scan */
    /* The input filter now rejects it. Not drained, which would ship what the
     * filter keeps out: read lines are sent, the file closed, its position
     * kept (paused() in tailer.c), and scans do not adopt it back. */
    bool     excluded;
    /* Stopped by a decision (unroutable, or a pushed collect rule): the
     * position dies too, or the unwanted lines replay when the rule lifts. It
     * goes once what was sent before is acknowledged (checkpoint_source()). */
    bool     forget_position;
    /* Stopped that way, and the rules allow delivery again while it still
     * waits on what it sent: reading resumes at `revive_at` (where the file
     * ended when that was seen) once this source has let go. */
    bool     revive;
    uint64_t revive_at;
    /* Where reading stops for such a source (or one restarted to deliver what
     * a stop left). Everything unacknowledged before it is still to deliver,
     * and is what the stop records (checkpoint_owed). */
    uint64_t stop_at;
    /* At shutdown: the file's size when the stop began, which it is read to
     * and no further (see watcher_drain_begin). Valid while `drain_capped`. */
    uint64_t drain_to;
    bool     drain_capped;

    /* line assembly: bytes read but not yet terminated by a newline */
    buf  pending;
    bool skipping; /* discarding the tail of an over-long line */

    /* CRI partial-line (P tag) reassembly per stream (0 stdout, 1 stderr):
     * the runtime copies the streams independently, so one stream's lines
     * land between the other's fragment and its close. */
    buf        partial[2];
    uint64_t   partial_ts_ns[2];
    uint64_t   partial_start[2]; /* file offset of the opening fragment */
    /* Just past the last fragment appended: the end, and so the identity, of
     * a record flushed from the fragments alone (see tailer_flush()). */
    uint64_t   partial_end[2];
    bool       partial_active[2];
    bool       partial_truncated[2];
    /* Where a file going away was read to, settled once its flushed
     * fragments and group are handed over. 0 when nothing is pending. */
    uint64_t   settle_owed;

    /* Multiline assembly: several physical entries making up one logical one.
     * The group's opening line sits at the front of `joined` and is what the
     * rule classifies subsequent lines against. */
    buf        joined;
    size_t     join_first_len;
    uint64_t   join_start_offset; /* where the group's first line begins in the file */
    uint64_t   join_ts_ns;
    uint64_t   join_end_offset;
    uint64_t   join_deadline_ms;
    log_stream join_stream;
    uint32_t   join_lines;
    bool       join_active;
    bool       join_truncated;
    bool       join_reassembled;

    /* TEXT_AUTO's memo per stream: the parser that last matched (a byte;
     * text.h cannot be included). A line it declines is detected again and
     * the memo moves. 0 is TEXT_NONE. */
    uint8_t text_memo[2];
    /* ML_AUTO's lock, by log_stream: 0 still looking, 1 ML_TIMESTAMP, 2
     * ML_NODE (Error line or V8 frame), 3 ML_INDENTED (klog), 4 ML_GO, 5
     * ML_POSTGRES (PostgreSQL or pgpool). Per stream, since nginx dates its
     * error log and not its access log. */
    uint8_t ml_auto[2];
    /* Where the line that set each lock began. A restart past it restores the
     * lock (checkpoint_voices) rather than guessing from where it resumes,
     * which could group differently and duplicate records. */
    uint64_t ml_auto_at[2];

    /* Owned by the configuration; `ml_gen` makes a reload re-resolve it. */
    const multiline_rule *ml_rule;
    uint32_t              ml_gen;
    /* And the LogConfig document and pod-cache generations: a pushed rule
     * may name a label, so a document swap or a relabelled pod re-resolves. */
    uint32_t ml_doc_gen;
    uint32_t ml_meta_gen;

    /* checkpoint accounting */
    inflight_slot *ring;
    uint32_t       ring_cap; /* power of two, grown towards ring_max on demand */
    /* input.inflight_per_file: the most held unacknowledged before reading
     * waits. Sized for the busiest file, so the ring starts far below it. */
    uint32_t       ring_max;
    /* The deepest the ring has run since it last drained; an empty ring's
     * capacity decays towards it (source_ack). */
    uint32_t       ring_hw;
    /* Nothing has been tracked since source_rest() last looked: see there. */
    bool           ring_rested;

    /* Running mean of bytes per line, to size reads to the ring's free room
     * (tailer_pump). */
    uint64_t       line_bytes;
    uint64_t       line_count;
    uint64_t       ring_head;
    uint64_t       ring_tail;
    uint64_t       safe_offset;
    /* The time on the last CRI line read from this file, for a line that has
     * none of its own; 0 until there has been one. */
    uint64_t       last_cri_ns;

    int wd; /* inotify watch of the containing directory */
};

/* Splits "/var/log/pods/<ns>_<pod>_<uid>/<container>/<restart>.log". False if
 * the path has another shape. The strings are one new block owned by the
 * caller, freed with pod_identity_free. */
bool source_parse_path(const char *path, pod_identity *out);

void pod_identity_free(pod_identity *id);

/* Parses the restart count at the start of a kubelet log name: "<n>.log",
 * "<n>.log.<stamp>" or "<n>.log.<stamp>.gz". Stores the count in *instance
 * and returns a pointer to the text after ".log". Returns nullptr, and leaves
 * *instance unchanged, if the name does not start with digits and ".log", or
 * if the count does not fit in 64 bits. */
const char *source_log_instance(const char *name, uint64_t *instance);

/* A file's first ring: a container writing a few hundred lines a second never
 * grows it, and a node of quiet containers spends kilobytes on rings. */
static constexpr unsigned SOURCE_RING_MIN = 64u;

/* ring_cap is rounded up to a power of two and bounds how many records may be
 * in flight from this file before it must stop being read. */
source *source_new(const char *path, dev_t dev, ino_t ino, uint32_t ring_cap);

/* Moves that bound, for a reload. Below what is in flight, the file is not
 * read until enough is acknowledged; the ring shrinks once drained. */
void source_set_ring_max(source *src, uint32_t ring_cap);
void    source_ref(source *src);
void    source_release(source *src);

/* Reserves the next in-flight slot. Returns false when the ring is full, which
 * is the signal to stop reading this file until acknowledgements catch up. */
bool source_track(source *src, uint64_t end_offset, uint64_t *out_seq);

/* Replaces the resolved application name. Copies; nullptr clears it. */
bool source_set_workload(source *src, workload_dim dim, const char *value);

/* Resolves `fields` (enrich.fields) once per metadata generation: the first
 * matching pod label, else annotation, else namespace label; empty values are
 * left out. A pod unknown to the cache keeps what it had of fields still
 * configured. */
struct pod_field;
void source_resolve_fields(source *src, const struct pod_meta *meta,
                           const struct pod_field *fields, uint32_t count, uint32_t cfg_gen);

/* The file's field number `i`, its name and its value with the length of
 * each; false past the last. */
static inline bool source_field_at(const source *src, uint32_t i, const char **name,
                                   size_t *name_len, const char **value, size_t *value_len)
{
    if (i >= src->field_count)
        return false;
    *name      = src->fields + src->field_at[i];
    *name_len  = src->field_nlen[i];
    *value     = *name + *name_len + 1;
    *value_len = src->field_vlen[i];
    return true;
}

/* The file's field of that name, or nullptr. */
static inline const char *source_field(const source *src, const char *name, size_t name_len)
{
    for (uint32_t i = 0; i < src->field_count; i++)
        if (src->field_nlen[i] == name_len &&
            memcmp(src->fields + src->field_at[i], name, name_len) == 0)
            return src->fields + src->field_at[i] + name_len + 1;
    return nullptr;
}

/* Resolves every workload dimension once per metadata generation; cheap per
 * read. `fallbacks` is enrich.workload by workload_dim. The tailer calls it
 * too, as it counts bytes before any record exists. */
void source_resolve_workload(source *src, const struct pod_meta *meta,
                             const label_fallbacks *fallbacks, uint32_t cfg_gen);

/* Whether a program must be remade: the rules (`tables`, never 0) changed,
 * or what the pod cache said of this pod did (pod_meta.changed ignores other
 * pods). After true, remake it and call source_program_made(). */
bool source_program_stale(const source *src, source_program *sp, const struct pod_meta *meta,
                          uint32_t tables);

/* The program has been made, from the rules source_program_stale() was last
 * asked about; `asked` is whether making it asked the pod cache anything. */
void source_program_made(const source *src, source_program *sp, const struct pod_meta *meta,
                         bool asked);

/* Marks a slot acknowledged and advances the safe offset over any completed
 * prefix. Safe to call in any order. */
void source_ack(source *src, uint64_t seq);

/* Once per checkpoint interval. A file with nothing in flight since the last
 * call frees its ring and empty buffers: source_ack's decay needs a record,
 * which a file gone quiet never sends. */
void source_rest(source *src);

/* Records currently in flight from this source. */
uint32_t source_inflight(const source *src);
bool     source_ring_full(const source *src);

/* Whether the record of how the instance ended is still to be delivered: not
 * made, or made and not acknowledged (it is the file's last record, so that
 * is when nothing is in flight). Kept for restarts by checkpoint_owes_end. */
static inline bool source_owes_end(const source *src)
{
    return src->end_owed || (src->end_sent && source_inflight(src) > 0);
}

/* Resets read position and line-assembly state, for truncation or for
 * resuming at a checkpointed offset. */
void source_seek(source *src, uint64_t offset);

#endif /* LOGAGENT_SOURCE_H */
