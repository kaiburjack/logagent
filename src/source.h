/* source.h -- one tracked container log file.
 *
 * A source is identified by (device, inode), not by path. After a rotation,
 * the agent reads the rest of the old inode through the fd it already holds,
 * even after the file is unlinked. The new file is a separate source.
 *
 * Records are sent in offset order but acknowledged out of order, because
 * sinks work at different speeds. So each record takes a slot in a ring:
 *
 *      head                  tail
 *       |                     |
 *      [    ][done][    ][    ]
 *       ^                     ^
 *       |                     +-- next slot to hand out
 *       +-- the oldest record still in flight
 *
 * source_ack() retires acknowledged slots from the head at once. The safe
 * offset is the end of the last record retired that way. It is the only
 * offset written to the position file. A restart reads again from there, so
 * it can send duplicates but never loses records.
 */
#ifndef LOGAGENT_SOURCE_H
#define LOGAGENT_SOURCE_H

#include <stdint.h>
#include <sys/types.h>

#include "cri.h"
#include "workload.h"
#include "multiline.h"
#include "util.h"

/* The Kubernetes identity parsed from a log path. source_parse_path puts the
 * four strings in one block that starts at namespace_, and pod_identity_free
 * frees that block. An identity made of borrowed strings is never passed to
 * pod_identity_free. */
typedef struct {
    char *namespace_;
    char *pod;
    char *pod_uid;
    char *container;
} pod_identity;

/* Buffer size for source_describe(). It holds "namespace/pod/container" at
 * the Kubernetes name limits, and the path that is written instead when the
 * path does not have the pod log layout. */
static constexpr int SOURCE_DESCRIBE_MAX = 320;

/* The number of workload labels on per-container metrics: namespace, pod,
 * container and app. These labels are off by default, because `pod` changes
 * on every rollout and old series stay for about five minutes
 * (watcher_sweep_series()). Instance and component also change often, so they
 * are only added to records. */
static constexpr int SOURCE_LABEL_COUNT = 4;

/* Each read also reads this many bytes before the read position and
 * compares them with the guard. See source.guard. */
static constexpr unsigned SOURCE_GUARD = 32;

extern const char *const SOURCE_LABEL_KEYS[SOURCE_LABEL_COUNT];


/* One in-flight record, packed into one word: its end offset (62 bits) and
 * two flags. A file's ring has at least 64 slots, so 8 bytes instead of a
 * 16-byte struct matters on a node with hundreds of containers. */
typedef uint64_t inflight_slot;
static constexpr uint64_t INFLIGHT_USED   = UINT64_C(1) << 63; /* taken by source_track */
static constexpr uint64_t INFLIGHT_DONE   = UINT64_C(1) << 62; /* acknowledged */
static constexpr uint64_t INFLIGHT_OFFSET = (UINT64_C(1) << 62) - 1;

typedef struct source source;

/* The number of metric series a file's lines can be counted in: the
 * tailer's families first, then the pipeline's. The tailer and the pipeline
 * each check that their families fit in their share. */
static constexpr unsigned SOURCE_SERIES_TAILER   = 8;
static constexpr unsigned SOURCE_SERIES_PIPELINE = 48;
static constexpr unsigned SOURCE_SERIES          = SOURCE_SERIES_TAILER + SOURCE_SERIES_PIPELINE;

/* Marks a table slot whose series the registry could not create because it
 * is full. The series is then not looked up again on every line. */
static constexpr uint16_t SOURCE_SERIES_NONE = UINT16_MAX;

/* Rules compiled for one file into a program (edit.h) of `steps` steps. One
 * step means there is nothing to run. Zero steps means the program could not
 * be built, and the rules are evaluated as written. `room` is the number of
 * steps allocated at `prog`. The program is valid for the rule tables of
 * generation `tables` (0: not built yet). If building it read the pod cache
 * (`asked`), it is also valid only for the cache generation `meta_gen` and
 * the pod's change value `pod`. See source_program_stale(). `trial` is state
 * the program keeps for this file from record to record. */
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

/* Returns the series of `family` for this file, or nullptr if it cannot be
 * created. Its labels are `lead` (a reason, a level, both or neither),
 * followed by the file's own labels. `slot` (< SOURCE_SERIES) is the caller's
 * number for this series. The first call for a slot looks the series up by
 * its labels. Later calls use the file's table until the labels change or the
 * file is at rest. */
struct metric *source_metric(source *src, unsigned slot, struct metric_family *family,
                             const char *const *lead, unsigned lead_count);

/* Returns true the first time `who` (0 for the tailer, 1 for the pipeline)
 * calls this for the file's current labels. The caller then creates all its
 * series at zero, so that the counters exist from the start. Returns true
 * once per file and label set. */
bool source_series_claim(source *src, unsigned who);

/* Fills `out` with this source's label values, in SOURCE_LABEL_KEYS order.
 * The strings are borrowed. They stay valid until the source is released or
 * its application is resolved again. */
void source_label_values(const source *src, const char *out[SOURCE_LABEL_COUNT]);

/* Defined in route.h. route.h uses pod_identity from this header, so this
 * header cannot include it. */
struct pod_meta;

/* Writes "namespace/pod/container" into `out` (`cap` bytes) and returns
 * `out`, for log messages. Writes the path instead if it does not have the
 * pod log layout. */
const char *source_describe(const source *src, char *out, size_t cap);

struct source {
    /* Reference count. The source is freed only when it is retired and no
     * reference is left, so records can keep raw pointers to it. */
    uint32_t refs;

    /* Unique within the process. It is renewed whenever the workload values
     * or the fields below change. Caches of a source's encoded form (Loki
     * stream, identity prefix, metric series) use it as their key, because
     * addresses and inodes are reused. */
    uint32_t serial;

    /* identity */
    char        *path;
    dev_t        dev;
    ino_t        ino;
    uint64_t     birth_ns; /* file creation time, or 0 (see path_birth_ns) */
    /* The file was deleted, not rotated. No scan can adopt it again, so its
     * position is no longer needed. A rotated file's position must be kept. */
    bool         unlinked;
    /* The file's position entry was moved to the kubelet's compressed copy,
     * or dropped because there is no copy. This is done once the file is gone
     * and fully delivered (watcher.c, checkpoint_source). */
    bool         left_to_copy;
    pod_identity pod;

    /* For each workload dimension, the value of the first enrich.workload
     * label the pod has, from the pod cache. nullptr before the apiserver has
     * responded, or if the pod has none of the labels. */
    char    *workload[WL_COUNT];
    uint32_t workload_gen;     /* pod-cache generation the values come from */
    uint32_t workload_cfg_gen; /* configuration generation they come from */

    /* The enrich.fields added to every record: `field_count` "name\0value\0"
     * pairs, or nullptr. Values are valid UTF-8, cut to POD_FIELD_VALUE_MAX
     * bytes. Offsets and lengths are stored so that lookups need no strlen. */
    char    *fields;
    uint32_t field_count;
    uint32_t fields_len;
    uint32_t fields_gen;
    uint32_t fields_cfg_gen;
    uint16_t field_at[POD_FIELDS_MAX];
    uint16_t field_vlen[POD_FIELDS_MAX];
    uint8_t  field_nlen[POD_FIELDS_MAX];

    /* Series numbers cached by source_metric(), valid for `serial` and the
     * registry epoch. Kept per file because lines of different containers
     * interleave. Freed when the file is at rest. */
    uint16_t *series;
    uint32_t  series_serial;
    uint32_t  series_epoch;
    uint32_t  series_claimed[2]; /* serial at each caller's last claim */
    uint32_t  series_claimed_epoch[2]; /* registry epoch at that claim */

    /* A per-pod override of the sinks this file's records go to, from the
     * annotation named by enrich.sink_annotation. The pipeline resolves it,
     * because only the pipeline knows the sink names. */
    uint32_t sink_override;
    bool     has_sink_override;
    uint32_t sink_gen;     /* pod-cache generation of the override */
    uint32_t sink_cfg_gen; /* configuration generation of the override */
    /* The annotation's last value, or nullptr. The override holds sink
     * indexes, which a reload may change. The names are kept so that the
     * sinks can be found again after the pod is gone. */
    char *sink_choice;

    /* The routing table compiled for this file. If the program has one step
     * that sends every record to one rule, route_rule is that rule's index.
     * Otherwise it is ROUTE_NO_RULE. See pipeline_route(). */
    source_program route;
    uint32_t       route_rule;

    /* The edit rules compiled for this file, if they depend on the pod.
     * Otherwise all files share one edit program, which the pipeline keeps. */
    source_program edit;

    /* A reference to the container's earlier file that still has records to
     * deliver, or nullptr. This file is not read until the earlier file is
     * delivered (order_containers() in watcher.c). `told_at` is the earlier
     * file's read offset + 1 when the sinks were last told to flush for it,
     * else 0. `told_left` is its number of unacknowledged records at that
     * time. */
    struct source *ahead;
    uint64_t       told_at;
    uint32_t       told_left;
    /* Used to order a container's files when birth times cannot.
     * `adopted` is the watcher's adoption count. `stamp` is the numeric stamp
     * of the rotated name once a scan has seen it, else 0. */
    uint64_t       adopted;
    uint64_t       stamp;
    /* A later instance of this container has a file, so nothing will be
     * written to this file again. */
    bool           superseded;
    /* A scan found a file of a later instance that has no source yet. That
     * file needs this file's slot, because input.max_open_files is
     * reached. */
    bool           outlived;
    /* The file will not be written again (superseded, outlived, instance
     * terminated, or pod ended). It is closed once it is read and
     * delivered. */
    bool           finished;
    /* `end_owed`: the end record (input.termination_records, say_end() in
     * watcher.c) is not made yet. `end_sent`: the end record is made and in
     * flight. `end_wait_ms`: when the agent started to wait for the pod
     * status it needs for the end record, else 0. */
    bool           end_owed;
    bool           end_sent;
    /* The file was deleted, not renamed. No later file belongs to its
     * instance, so this file still gets the end record (say_end). */
    bool           end_gone;
    uint64_t       end_wait_ms;

    /* I/O state */
    int      fd;
    uint64_t read_offset;
    /* The last guard_len bytes read, ending at read_offset. Each read reads
     * them again and compares. If they differ, the file was truncated in
     * place, and perhaps rewritten past the position, which its size does not
     * show. The file is then read from its start. */
    uint8_t  guard[SOURCE_GUARD];
    uint8_t  guard_len;
    /* How many times the file was found truncated in place and read again
     * from the start. A guard taken before a cut is no longer valid
     * (checkpoint_update). */
    uint32_t cuts;
    bool     read_failed; /* the last read failed (see tailer_pump) */
    bool     maybe_more; /* there may be more data to read */
    bool     retired;    /* rotated or deleted: read to the end, then close */
    /* The path is the kubelet's compressed copy of a rotated log, and fd is
     * an unlinked file with the decompressed content. Offsets are those of
     * the plain file. A restart reads the copy again (watcher.c,
     * adopt_compressed). */
    bool     compressed;
    bool     eof;        /* read to the end of the file */
    /* When a rotated file last had data. Set when scans stop finding the
     * file, and on every read that returns bytes. Only valid while `retired`
     * is set. */
    uint64_t idle_since_ms;
    bool     seen;       /* found by the most recent scan */
    /* The input filter now rejects this file. The file is not read to its
     * end, because that would send lines the filter excludes. Lines already
     * read are sent, the file is closed and its position is kept (paused() in
     * tailer.c). Scans do not adopt it again. */
    bool     excluded;
    /* The file was stopped by a rule decision (no route, or a pushed collect
     * rule). Its position is replaced by a skip mark, or the unwanted
     * lines would be read again when the rule is lifted. This is done once
     * the records sent before the stop are acknowledged
     * (checkpoint_source()). */
    bool     forget_position;
    /* The file was stopped that way, and the rules allowed delivery again
     * while its sent records were still unacknowledged. Reading resumes at
     * `revive_at`, where the file ended when the change was seen. It resumes
     * once this source is closed and all its records are acknowledged. */
    bool     revive;
    uint64_t revive_at;
    /* Where reading stops for such a source, or for one restarted to deliver
     * what a stop left. Everything unacknowledged before this offset must
     * still be delivered, and the stop records it (checkpoint_owed). */
    uint64_t stop_at;
    /* At shutdown, the file's size when the drain began. The file is read up
     * to this offset and no further (see watcher_drain_begin). Valid while
     * `drain_capped` is set. */
    uint64_t drain_to;
    bool     drain_capped;

    /* Line assembly: bytes read that no newline has ended yet. */
    buf  pending;
    bool skipping; /* discarding the rest of an over-long line */

    /* CRI partial-line (P tag) reassembly, per stream (0 stdout, 1 stderr).
     * The runtime copies the two streams independently, so lines of one
     * stream can come between a fragment of the other stream and its closing
     * line. */
    buf        partial[2];
    uint64_t   partial_ts_ns[2];
    uint64_t   partial_start[2]; /* file offset of the opening fragment */
    /* The offset just past the last appended fragment. It is the end offset,
     * and so the identity, of a record flushed from the fragments alone (see
     * tailer_flush()). */
    uint64_t   partial_end[2];
    bool       partial_active[2];
    bool       partial_truncated[2];
    /* An offset up to which read bytes are acknowledged without a record.
     * It is where a file that is going away was read to, or the end of a cut
     * line's dropped rest. The bytes are acknowledged once the flushed
     * fragments and group are handed over. 0 when nothing is pending. */
    uint64_t   settle_owed;

    /* Multiline assembly: several physical entries joined into one logical
     * entry. The group's first line is at the start of `joined`. The rule
     * classifies the following lines against it. */
    buf        joined;
    size_t     join_first_len;
    uint64_t   join_start_offset; /* file offset of the group's first line */
    uint64_t   join_ts_ns;
    uint64_t   join_end_offset;
    uint64_t   join_deadline_ms;
    log_stream join_stream;
    uint32_t   join_lines;
    bool       join_active;
    bool       join_truncated;
    bool       join_reassembled;

    /* TEXT_AUTO's cache per stream: the parser that matched last, stored as
     * a byte because text.h cannot be included here. If that parser rejects a
     * line, the format is detected again and the cache is updated. 0 is
     * TEXT_NONE. */
    uint8_t text_memo[2];
    /* The mode ML_AUTO has locked to, by log_stream: 0 not decided yet, 1
     * ML_TIMESTAMP, 2 ML_NODE (Error line or V8 frame), 3 ML_INDENTED (klog),
     * 4 ML_GO, 5 ML_POSTGRES (PostgreSQL or pgpool). Kept per stream because
     * nginx starts its error log lines with a timestamp but not its access
     * log lines. */
    uint8_t ml_auto[2];
    /* Where the line that set each lock begins. A restart that resumes past
     * this line restores the lock (checkpoint_voices) instead of detecting the
     * mode again from the resume point. Detecting it again could group lines
     * differently and duplicate records. */
    uint64_t ml_auto_at[2];

    /* Owned by the configuration. `ml_gen` makes a reload resolve the rule
     * again. */
    const multiline_rule *ml_rule;
    uint32_t              ml_gen;
    /* The LogConfig document and pod-cache generations. A pushed rule may
     * test a label, so a new document or a relabelled pod also makes the rule
     * resolve again. */
    uint32_t ml_doc_gen;
    uint32_t ml_meta_gen;

    /* Checkpoint accounting */
    inflight_slot *ring;
    uint32_t       ring_cap; /* power of two, grows up to ring_max as needed */
    /* input.inflight_per_file: the most unacknowledged records a file may
     * have before reading stops. It is sized for the busiest file, so the
     * ring starts far below it. */
    uint32_t       ring_max;
    /* The most records in flight since the ring was last empty. An empty
     * ring shrinks to twice this size (source_ack). */
    uint32_t       ring_hw;
    /* No record was tracked since the last source_rest() call. See
     * source_rest(). */
    bool           ring_rested;

    /* Running mean of bytes per line (line_bytes / line_count). It sizes
     * reads to the ring's free room (tailer_pump). */
    uint64_t       line_bytes;
    uint64_t       line_count;
    uint64_t       ring_head;
    uint64_t       ring_tail;
    uint64_t       safe_offset;
    /* The timestamp of the last CRI line read from this file, used for a
     * line that has no timestamp. 0 until a CRI line has been read. */
    uint64_t       last_cri_ns;

    int wd; /* inotify watch of the containing directory */
};

/* Splits "/var/log/pods/<ns>_<pod>_<uid>/<container>/<restart>.log" into
 * *out. Returns false if the path has another shape or memory runs out. The
 * strings are in one new block that the caller owns and frees with
 * pod_identity_free. */
bool source_parse_path(const char *path, pod_identity *out);

void pod_identity_free(pod_identity *id);

/* Parses the restart count at the start of a kubelet log name: "<n>.log",
 * "<n>.log.<stamp>" or "<n>.log.<stamp>.gz". Stores the count in *instance
 * and returns a pointer to the text after ".log". Returns nullptr, and leaves
 * *instance unchanged, if the name does not start with digits and ".log", or
 * if the count does not fit in 64 bits. */
const char *source_log_instance(const char *name, uint64_t *instance);

/* The size of a file's first ring. A container that writes a few hundred
 * lines a second never grows it, and a node of quiet containers spends only
 * kilobytes on rings. */
static constexpr unsigned SOURCE_RING_MIN = 64u;

/* Creates a source for the file at `path`, with one reference, or returns
 * nullptr if out of memory. ring_cap is rounded up to a power of two. It
 * limits how many records from this file may be in flight before reading
 * stops. */
source *source_new(const char *path, dev_t dev, ino_t ino, uint32_t ring_cap);

/* Changes that limit, for a reload. If the new limit is below the number in
 * flight, the file is not read until enough records are acknowledged. The
 * ring shrinks once it is empty. */
void source_set_ring_max(source *src, uint32_t ring_cap);
void    source_ref(source *src);
void    source_release(source *src);

/* Reserves the next in-flight slot for a record that ends at `end_offset`,
 * and stores its sequence number in *out_seq. Returns false when the ring is
 * full or cannot grow. The caller then stops reading this file until
 * acknowledgements catch up. */
bool source_track(source *src, uint64_t end_offset, uint64_t *out_seq);

/* Sets the resolved value of workload dimension `dim` to a copy of `value`.
 * nullptr clears it. Returns false if out of memory. */
bool source_set_workload(source *src, workload_dim dim, const char *value);

/* Resolves `fields` (enrich.fields) once per metadata generation. Each field
 * takes the first matching pod label, else pod annotation, else namespace
 * label. Fields with empty values are left out. If the cache does not know
 * the pod, the file keeps its current values of the fields that are still
 * configured. */
struct pod_field;
void source_resolve_fields(source *src, const struct pod_meta *meta,
                           const struct pod_field *fields, uint32_t count, uint32_t cfg_gen);

/* Returns the file's field number `i`: its name and value, with their
 * lengths. Returns false if `i` is past the last field. */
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

/* Returns the value of the file's field named `name`, or nullptr. */
static inline const char *source_field(const source *src, const char *name, size_t name_len)
{
    for (uint32_t i = 0; i < src->field_count; i++)
        if (src->field_nlen[i] == name_len &&
            memcmp(src->fields + src->field_at[i], name, name_len) == 0)
            return src->fields + src->field_at[i] + name_len + 1;
    return nullptr;
}

/* Resolves every workload dimension once per metadata generation, so the
 * call on each read is cheap. `fallbacks` is enrich.workload, indexed by
 * workload_dim. The tailer calls it too, because it counts bytes before any
 * record exists. */
void source_resolve_workload(source *src, const struct pod_meta *meta,
                             const label_fallbacks *fallbacks, uint32_t cfg_gen);

/* Returns whether a program must be rebuilt: the rules (`tables`, never 0)
 * changed, or the pod cache's data for this pod changed (pod_meta.changed
 * ignores other pods). After true, rebuild the program and call
 * source_program_made(). */
bool source_program_stale(const source *src, source_program *sp, const struct pod_meta *meta,
                          uint32_t tables);

/* Records that the program was built from the rules passed to the last
 * source_program_stale() call. `asked` is whether building it read anything
 * from the pod cache. */
void source_program_made(const source *src, source_program *sp, const struct pod_meta *meta,
                         bool asked);

/* Marks slot `seq` acknowledged and moves the safe offset over the
 * acknowledged records at the head. Slots can be acknowledged in any
 * order. */
void source_ack(source *src, uint64_t seq);

/* Called once per checkpoint interval. If nothing was in flight since the
 * last call, frees the file's ring, series table and empty buffers. This is
 * needed because source_ack shrinks the ring only when a record is
 * acknowledged, and a quiet file sends none. */
void source_rest(source *src);

/* Returns the number of records in flight from this source. */
uint32_t source_inflight(const source *src);
bool     source_ring_full(const source *src);

/* Returns whether the end record of the container instance is not yet
 * delivered: it is not made, or it is made and not acknowledged. The end
 * record is the file's last record, so it is acknowledged when nothing is in
 * flight. checkpoint_owes_end keeps this state across restarts. */
static inline bool source_owes_end(const source *src)
{
    return src->end_owed || (src->end_sent && source_inflight(src) > 0);
}

/* Resets the read position to `offset` and clears the line-assembly state,
 * after a truncation or to resume at a saved offset. */
void source_seek(source *src, uint64_t offset);

#endif /* LOGAGENT_SOURCE_H */
