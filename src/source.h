/* source.h -- one tracked container log file.
 *
 * A source is identified by (device, inode), not by path. That is what makes
 * rotation safe: when the kubelet renames 0.log out of the way and creates a
 * new one, the old inode keeps being drained through the fd we already hold
 * while the new inode becomes a separate source. A file that is unlinked while
 * we still have it open remains readable to the end, so nothing is lost as
 * long as we keep up.
 *
 * Each source also owns the accounting that makes at-least-once delivery work.
 * Records leave a source in increasing offset order but are acknowledged out
 * of order, because a record can be routed to two sinks that drain at
 * different speeds. So every record takes a slot in a small in-flight ring:
 *
 *      head                              tail
 *       |                                 |
 *      [done][done][    ][done][    ][    ]
 *                    ^                 ^
 *                    |                 +-- next slot to hand out
 *                    +-- blocks the checkpoint from advancing
 *
 * The safe offset -- the only thing ever written to the position file -- is
 * the end offset of the longest fully-acknowledged prefix. It advances by
 * popping done slots off the head. A restart therefore replays from the last
 * byte that every sink confirmed, which can duplicate but never lose.
 */
#ifndef LOGAGENT_SOURCE_H
#define LOGAGENT_SOURCE_H

#include <stdint.h>
#include <sys/types.h>

#include "cri.h"
#include "workload.h"
#include "multiline.h"
#include "util.h"

/* Kubernetes identity, parsed from the log file's path. When produced by
 * source_parse_path the four strings share one allocation that namespace_
 * heads and pod_identity_free returns; identities built out of borrowed
 * strings for matching are never passed to it. */
typedef struct {
    char *namespace_;
    char *pod;
    char *pod_uid;
    char *container;
} pod_identity;

/* Enough for "namespace/pod/container" at the Kubernetes name limits, and for
 * the path we fall back to when the layout did not parse. */
static constexpr int SOURCE_DESCRIBE_MAX = 320;

/* The labels that identify the workload a log file belongs to, for the metrics
 * that are about one container's log. Three come from the path and one from
 * the pod's labels; they are declared together so that the keys and the values
 * cannot drift apart.
 *
 * `pod` is the expensive one: a pod name changes on every rollout, and the
 * series of the old pod stay until about five minutes after its last file
 * leaves the node (watcher_sweep_series()), beside the new pod's. That is
 * part of why the whole set is off by default. */
/* namespace, pod, container, app.
 *
 * The other two workload dimensions are deliberately not here. Every label is
 * one more way for a family's series to multiply, and instance and component
 * are exactly the dimensions that a rollout churns. They travel on records,
 * where they cost nothing, and stay off the metrics unless somebody asks. */
static constexpr int SOURCE_LABEL_COUNT = 4;

/* How many of the bytes before the read position a read finds again; see
 * source.guard. */
static constexpr unsigned SOURCE_GUARD = 32;

extern const char *const SOURCE_LABEL_KEYS[SOURCE_LABEL_COUNT];


/* One record in flight: where it ends in its file, and two flags, in one
 * word. A file offset has sixty-two bits to itself and will not miss the
 * other two; as a struct of an offset and two bools the slot was sixteen
 * bytes, and every tailed file holds at least sixty-four of them for as long
 * as it is open -- on a node of a few hundred containers the rings were the
 * largest thing on the heap at rest. */
typedef uint64_t inflight_slot;
static constexpr uint64_t INFLIGHT_USED   = UINT64_C(1) << 63; /* taken by source_track */
static constexpr uint64_t INFLIGHT_DONE   = UINT64_C(1) << 62; /* acknowledged */
static constexpr uint64_t INFLIGHT_OFFSET = (UINT64_C(1) << 62) - 1;

typedef struct source source;

/* How many metric series a file's lines can be counted in: the tailer's
 * families first, then the pipeline's. Each of the two checks that what it
 * numbers fits its share. */
static constexpr unsigned SOURCE_SERIES_TAILER   = 8;
static constexpr unsigned SOURCE_SERIES_PIPELINE = 48;
static constexpr unsigned SOURCE_SERIES          = SOURCE_SERIES_TAILER + SOURCE_SERIES_PIPELINE;

/* What a table slot holds for a series that was looked for and is not to be
 * had -- the registry was full -- so that it is not looked for again on
 * every line. */
static constexpr uint16_t SOURCE_SERIES_NONE = UINT16_MAX;

/* How many routing rules a file remembers as the ones its records can match:
 * see route_rule below. A file in a table of a few dozen rules has one or
 * two -- a catch-all, behind a severity rule for its container -- and eight
 * bits say which of them match every record. */
static constexpr unsigned SOURCE_ROUTE_MEMO = 6;

struct metric_family;
struct metric;

/* The series of `family` that this file's lines are counted in: the one
 * labelled with `lead` -- a reason, a level, both or neither -- followed by
 * the file's own labels. `slot` is the caller's number for it, below
 * SOURCE_SERIES. The first call for a slot looks the series up by its
 * labels; the ones after it read its number from the file's table, until
 * the file's labels change or the file goes to rest. */
struct metric *source_metric(source *src, unsigned slot, struct metric_family *family,
                             const char *const *lead, unsigned lead_count);

/* True the first time `who` -- 0 the tailer, 1 the pipeline -- asks it for
 * the labels this file has now, and false after that. A file's series are
 * all made when its first line is counted, the ones still at zero included,
 * so that a counter exists from the moment its labels are known and a rate
 * over it has somewhere to start; this is how each of the two knows it has
 * that to do. The series themselves stay in the registry, so it is asked
 * once per file and set of labels, however often the table comes and goes. */
bool source_series_claim(source *src, unsigned who);

/* Fills `out` with this source's label values, in SOURCE_LABEL_KEYS order.
 * Values are borrowed from the source and stay valid until it is released or
 * its application is re-resolved. */
void source_label_values(const source *src, const char *out[SOURCE_LABEL_COUNT]);

/* Defined in route.h, which cannot be included here: it needs pod_identity
 * from this header. */
struct pod_meta;

/* Writes "namespace/pod/container" into buf and returns it, for log messages
 * that should name a workload rather than a path under /var/log/pods. Falls
 * back to the path itself when the file is not in that layout at all. */
const char *source_describe(const source *src, char *out, size_t cap);

struct source {
    /* Freed once the watcher has retired it and every outstanding record has
     * been released, so records can safely hold a raw pointer. */
    uint32_t refs;

    /* Process-unique, and moved on every change to the workload strings
     * below. The memos that cache what a source encodes to -- a Loki stream,
     * an identity prefix, a metric series -- key on this rather than on the
     * source's address, which the allocator reuses, or its inode, which the
     * filesystem reuses. */
    uint32_t serial;

    /* identity */
    char        *path;
    dev_t        dev;
    ino_t        ino;
    uint64_t     birth_ns; /* when the file was created, or 0: see path_birth_ns */
    /* The file had no name left when it was last looked at: deleted rather
     * than rotated. Nothing can ever adopt it again, so its position has no
     * consumer -- where a rotated file's absence from the table is evidence
     * and has to be kept. */
    bool         unlinked;
    pod_identity pod;

    /* The workload this file belongs to, in three parts: what the software is,
     * which deployment of it, and which piece of that. Each comes from the
     * first pod label that enrich.workload lists and the pod carries.
     *
     * Resolved from the pod cache rather than from the path, so every entry is
     * nullptr until the apiserver has been heard from -- and stays nullptr for a pod
     * that carries none of the labels for that dimension. Kept here rather
     * than on each record because it is three strings per file, not per
     * line. */
    char    *workload[WL_COUNT];
    uint32_t workload_gen;     /* the pod-cache generation they were resolved at */
    uint32_t workload_cfg_gen; /* ... and the configuration generation */

    /* What else of its pod every record of this file carries: the labels and
     * annotations enrich.fields names, as "name\0value\0" pairs in one
     * allocation -- `field_count` of them, `fields_len` bytes -- or nullptr
     * for none. A value is as it travels: cut to POD_FIELD_VALUE_MAX, and
     * UTF-8 with no control character in it. Resolved as the workload is,
     * and here rather than on each record for the same reason.
     *
     * Where each pair begins and how long its name and its value are is kept
     * beside them, so that finding one by name and walking them measure no
     * string: a sink does one or the other for every file its records
     * change to, and some for every record. */
    char    *fields;
    uint32_t field_count;
    uint32_t fields_len;
    uint32_t fields_gen;
    uint32_t fields_cfg_gen;
    uint16_t field_at[POD_FIELDS_MAX];
    uint16_t field_vlen[POD_FIELDS_MAX];
    uint8_t  field_nlen[POD_FIELDS_MAX];

    /* The metric series this file's lines are counted in, by number: see
     * source_metric(). They follow from the labels above, so the table is
     * good for the `serial` it was filled at, and for the registry it was
     * filled from.
     *
     * Per file, because a node's lines arrive interleaved -- one from this
     * container, the next from that -- and a memo of the last file alone has
     * every series looked up again, by its labels, for nearly every line. It
     * is made by the file's first line and given back when the file rests,
     * so a container that says nothing holds a pointer and no table. */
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

    /* Which rules of the pipeline's routing table one of this file's records
     * can match at all, by index in the order they are tried, and which of
     * them matches every record: what the file's path and its pod say, which
     * is the same for every line. A record is tried against these and no
     * others, and the first that always matches ends the list. When more
     * candidates are possible than there is room for, the table is walked as
     * a whole from route_resume. Good for the table generation and the
     * pod-cache generation it was made at; route_tables 0 is none made. See
     * route_for() in pipeline.c. */
    uint32_t route_tables;
    uint32_t route_meta_gen;
    uint32_t route_resume;
    uint16_t route_rule[SOURCE_ROUTE_MEMO];
    uint8_t  route_count;
    uint8_t  route_always; /* bit i: route_rule[i] matches every record */
    bool     route_more;

    /* The configuration's edit rules as this file's records meet them: a
     * program of edit_steps steps (edit.h), in a block of its own that is
     * kept for the next one made. One step is a program that does nothing,
     * and none is a program that could not be made -- the rules are then
     * applied as they are written. Good for the rules it was made from
     * (edit_tables; 0 is none made) and, where making it asked the pod
     * cache anything (edit_asked), for what the cache said of this pod
     * then: edit_meta_gen is the cache's generation when that was last
     * looked into, edit_pod the pod's own stamp. See source_edit_stale().
     * edit_trial is what edit_run() keeps of this file's records. */
    struct cond_insn *edit;
    uint64_t          edit_pod;
    uint32_t          edit_tables;
    uint32_t          edit_meta_gen;
    bool              edit_asked;
    uint16_t          edit_steps;
    uint16_t          edit_room;
    uint16_t          edit_trial;

    /* The file of the same container written before this one that still owes
     * something -- an earlier instance's log, or this one's rotation -- or
     * nullptr. While there is one, this file is not read. A reference, given
     * back with this source; see order_containers() in watcher.c. `told_at`
     * is that file's read offset, plus one, when the sinks were last asked to
     * send what they hold for it, and zero before they have been;
     * `told_left` is how many of its records were not confirmed then. */
    struct source *ahead;
    uint64_t       told_at;
    uint32_t       told_left;
    /* Its place among its container's files, where a birth time cannot give
     * one: the watcher's count of the files it has adopted, when it adopted
     * this one; and for a file rotated while it was being read, and so known
     * by the live name, the stamp of the name it was rotated to, as a number,
     * once a scan has seen it there -- zero until then. */
    uint64_t       adopted;
    uint64_t       stamp;
    /* A later instance of its container has a file: nothing will be written
     * to this one again. */
    bool           superseded;
    /* A scan found a later instance's file in its container's directory --
     * what `superseded` says, for a later file that has no source yet: at
     * input.max_open_files, it is waiting for this one's slot. */
    bool           outlived;
    /* Nothing will be written to it again, so once read and delivered it is
     * closed rather than held for as long as the kubelet keeps it: it is
     * superseded or outlived, its instance has terminated, or its pod has
     * ended. */
    bool           finished;
    /* The record of how its container's instance ended is still to be made
     * at its end (input.termination_records; say_end() in watcher.c), and
     * since when the pod's status is waited for there to say how -- zero
     * before it is. `end_sent`: the record was made, and is on its way. */
    bool           end_owed;
    bool           end_sent;
    /* The file was deleted, not renamed: no later file is its instance's,
     * and the record is still this one's to be followed by (say_end). */
    bool           end_gone;
    uint64_t       end_wait_ms;

    /* io state */
    int      fd;
    uint64_t read_offset;
    /* The last guard_len bytes read, which end at read_offset; 0 where they
     * are not known. Every read starts that much early and finds them
     * again, or the file was cut short in place -- and maybe written past
     * the position again since, which its size cannot say -- and is read
     * from its start. */
    uint8_t  guard[SOURCE_GUARD];
    uint8_t  guard_len;
    /* How many times this source found its file cut short in place and read
     * it again from its start: what it read before is no longer there, and
     * nor is anything a guard was taken from (checkpoint_update). */
    uint32_t cuts;
    bool     read_failed; /* the last read failed; see tailer_pump */
    bool     maybe_more; /* inotify or a short read says there may be more */
    bool     retired;    /* path no longer resolves here: drain, then close */
    /* The path is the kubelet's compressed copy of a rotated log, and the
     * descriptor an unlinked file holding what it decodes to: offsets are
     * the plain file's, and the copy, not the descriptor, is what a restart
     * reads again (watcher.c, adopt_compressed). */
    bool     compressed;
    bool     eof;        /* drained to end of file */
    /* When a rotated-away file last had anything to say: set when the scan
     * stops finding it, and again on every read that returns bytes. Only
     * meaningful while `retired`. */
    uint64_t idle_since_ms;
    bool     seen;       /* found by the most recent scan */
    /* The input filter has since said no about this file. It is not drained
     * like a rotated one: reading on would ship exactly the records the filter
     * exists to keep out. What is already buffered is flushed and the file is
     * closed, and a later scan will not adopt it back. */
    bool     excluded;
    /* Stopped by a *decision* -- unroutable, or a pushed collect rule -- so
     * the recorded position must die with the tail: the lines in the stopped
     * window were explicitly not wanted, and a kept checkpoint would replay
     * them the moment the rule lifts. A filter exclusion deliberately keeps
     * its position; this is the other model. It dies once what was sent
     * before the stop is acknowledged; until then it is where those records
     * begin (see checkpoint_source()). */
    bool     forget_position;
    /* Stopped that way, and the rules can deliver from it again while it
     * still waits on what it sent: reading resumes at `revive_at`, where the
     * file ended when that was seen, once the source has let go. */
    bool     revive;
    uint64_t revive_at;
    /* Where the reading stops, for a source stopped that way: the offset the
     * rules stopped it at, and for one started to deliver what a stop owed
     * after a restart, where that ends. Nothing past it is read. Everything
     * before it that no sink has acknowledged is owed, and is what the
     * positions file records the stop with (checkpoint_owed). */
    uint64_t stop_at;
    /* At shutdown: the file's size when the stop began, which it is read to
     * and no further (see watcher_drain_begin). Valid while `drain_capped`. */
    uint64_t drain_to;
    bool     drain_capped;

    /* line assembly: bytes read but not yet terminated by a newline */
    buf  pending;
    bool skipping; /* discarding the tail of an over-long line */

    /* CRI partial-line (P tag) reassembly, held per stream: the runtime
     * copies stdout and stderr independently, so one stream's complete
     * lines land between another's fragment and its close. Indexed 0 for
     * stdout, 1 for stderr. */
    buf        partial[2];
    uint64_t   partial_ts_ns[2];
    uint64_t   partial_start[2]; /* file offset of the opening fragment */
    /* Just past the last fragment appended: what a record flushed from the
     * fragments alone ends at, and so its identity (see tailer_flush()). */
    uint64_t   partial_end[2];
    bool       partial_active[2];
    bool       partial_truncated[2];
    /* Where a file going away was read to, owed a settlement once the
     * fragments flushed from it -- which end where their own pieces did --
     * and the group are handed over. 0 when nothing is owed. */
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

    /* The multiline rule for this file. Owned by the configuration, not by the
     * source; `ml_gen` is the configuration generation it was resolved from,
     * so a reload re-resolves it rather than leaving a dangling pointer. */
    /* TEXT_AUTO's memory: the parser that last recognised a line of this
     * stream, held as a byte because text.h cannot be included here
     * (record.h sits between them). Not a verdict -- a container can change
     * its voice at any time -- so a line the remembered parser declines goes
     * back through detection and the memo moves. On a stable stream that is
     * one parser probe per line, the same price a permanent lock paid; the
     * difference only shows on the line where the format actually changed.
     * Per stream, for the same reason ml_auto below is. 0 is TEXT_NONE. */
    uint8_t text_memo[2];
    /* ML_AUTO's lock: what this stream of this file has shown. 0 is still
     * looking; 1 is timestamp-led lines, joining like ML_TIMESTAMP; 2 is
     * Node-style output -- an Error line or a V8 frame -- joining like
     * ML_NODE so a stack stays one record; 3 a klog header, joining like
     * ML_INDENTED; 4 a Go runtime dump's head, like ML_GO; 5 a PostgreSQL
     * or pgpool line, like ML_POSTGRES so an error and its DETAIL stay
     * one record. Per stream, not per file, because
     * one container is two conversations: nginx dates its error log and
     * opens its access log with the client address, and a lock taken from
     * stderr must not glue stdout's lines together. Indexed by log_stream. */
    uint8_t ml_auto[2];
    /* Where the line that took each lock began. A restart resuming past it
     * takes the lock back from the positions' companion (checkpoint_voices)
     * rather than from the line it resumes on: a group head under one lock is
     * often evidence of another, and the replay would group what it reads
     * again otherwise -- duplicates, and in Elasticsearch an identity taken
     * by a record that never arrived. */
    uint64_t ml_auto_at[2];

    const multiline_rule *ml_rule;
    uint32_t              ml_gen;
    /* And the LogConfig document and pod-cache generations it was resolved
     * under: a pushed rule may name a label, so a document swap or a
     * relabelled pod must re-resolve just as a reload does. */
    uint32_t ml_doc_gen;
    uint32_t ml_meta_gen;

    /* checkpoint accounting */
    inflight_slot *ring;
    uint32_t       ring_cap; /* power of two, grown towards ring_max on demand */
    /* What input.inflight_per_file asked for: the most this file may ever hold
     * unacknowledged, and the point at which it is told to wait. The ring
     * starts far below it, because that setting is sized for the busiest file
     * on the node and every file would otherwise pay it. */
    uint32_t       ring_max;
    /* The deepest the ring has actually run since it last drained dry, which
     * is what an empty ring's capacity decays towards -- see source_ack. */
    uint32_t       ring_hw;
    /* Nothing has been tracked since source_rest() last looked: see there. */
    bool           ring_rested;

    /* What a line of this file weighs, as a running mean: the bytes the
     * tailer has read from it over the lines it made of them. It is how a
     * read is sized against the room left in the ring above -- see
     * tailer_pump -- and it is per file because line lengths are: a JSON
     * access log and a one-word health check are not the same read. */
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

/* Splits "/var/log/pods/<ns>_<pod>_<uid>/<container>/<restart>.log" into its
 * parts. Returns false if the path does not have that shape. The strings live
 * in one newly allocated block owned by the caller, who returns it with
 * pod_identity_free. */
bool source_parse_path(const char *path, pod_identity *out);
void pod_identity_free(pod_identity *id);

/* The ring a file's first record gives it. Enough that a container producing a few hundred
 * lines a second never grows it -- a loop iteration puts a couple of dozen in
 * flight -- and small enough that a node full of quiet containers spends
 * kilobytes rather than megabytes on rings nothing will fill. */
static constexpr unsigned SOURCE_RING_MIN = 64u;

/* ring_cap is rounded up to a power of two and bounds how many records may be
 * in flight from this file before it must stop being read. */
source *source_new(const char *path, dev_t dev, ino_t ino, uint32_t ring_cap);

/* Moves that bound, for a reload that changed input.inflight_per_file. Lower
 * than what is in flight now, the file is not read until enough of it is
 * acknowledged; the ring itself comes down to it once it has drained. */
void source_set_ring_max(source *src, uint32_t ring_cap);
void    source_ref(source *src);
void    source_release(source *src);

/* Reserves the next in-flight slot. Returns false when the ring is full, which
 * is the signal to stop reading this file until acknowledgements catch up. */
bool source_track(source *src, uint64_t end_offset, uint64_t *out_seq);

/* Replaces the resolved application name. Copies; nullptr clears it. */
bool source_set_workload(source *src, workload_dim dim, const char *value);

/* Resolves the application name from the pod cache, if it has moved on since
 * the last time. Cheap enough to call per read: it compares a generation
 * counter and does nothing in the common case.
 *
 * Called from the tailer rather than only from the pipeline because the tailer
 * counts bytes before the first record exists, and a byte counted under the
 * wrong application is a byte counted wrongly. */
/* Resolves `fields` -- the configuration's enrich.fields, `count` of them --
 * from the pod cache, at most once per metadata generation: for each, the
 * first of its labels the pod carries, failing those the first of its
 * annotations, and failing those the first of its namespace's labels. A
 * field the pod has nothing for, or an empty value for, is not among the
 * file's. A file whose pod the cache cannot answer for keeps what it was
 * told, of the fields the configuration still has. */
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

/* Resolves every dimension from the pod cache, at most once per metadata
 * generation. `fallbacks` is indexed by workload_dim; it is the config's
 * enrich.workload, passed as an opaque array so that source.c need not include
 * config.h. */
void source_resolve_workload(source *src, const struct pod_meta *meta,
                             const label_fallbacks *fallbacks, uint32_t cfg_gen);

/* Whether the file's edit program has to be made again: the rules are not
 * the ones it was made from (`tables`, never 0), or it was made of what the
 * pod cache said of the file's pod, and that has changed. Another pod's
 * change is not a reason, where the cache can tell the two apart
 * (pod_meta.changed); and a record that finds nothing changed asks the
 * cache for one number at most. After a true, make the program and say so
 * with source_edit_made(). */
bool source_edit_stale(source *src, const struct pod_meta *meta, uint32_t tables);

/* The program has been made, from the rules source_edit_stale() was last
 * asked about; `asked` is whether making it asked the pod cache anything. */
void source_edit_made(source *src, const struct pod_meta *meta, bool asked);

/* Marks a slot acknowledged and advances the safe offset over any completed
 * prefix. Safe to call in any order. */
void source_ack(source *src, uint64_t seq);

/* Called for every file once a checkpoint interval. A file with nothing in
 * flight, and nothing put in flight since the call before, is at rest: it
 * gives back its ring and its empty buffers, and has them made again by the
 * next record. The decay in source_ack needs one more record to come and go
 * before it acts, and a file that fell quiet after its burst never sends
 * one. A file with records moving through it is left exactly as it is. */
void source_rest(source *src);

/* Records currently in flight from this source. */
uint32_t source_inflight(const source *src);
bool     source_ring_full(const source *src);

/* Whether the record of how its container's instance ended is still to be
 * delivered: not made yet, or made and not acknowledged. It is the last
 * record of its file, so it is acknowledged when nothing of the file is in
 * flight. What the positions keep for a restart (checkpoint_owes_end). */
static inline bool source_owes_end(const source *src)
{
    return src->end_owed || (src->end_sent && source_inflight(src) > 0);
}

/* Resets read position and line-assembly state, for truncation or for
 * resuming at a checkpointed offset. */
void source_seek(source *src, uint64_t offset);

#endif /* LOGAGENT_SOURCE_H */
