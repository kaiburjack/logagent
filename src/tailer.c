#include "tailer.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include "log.h"
#include "phase.h"
#include "util.h"

/* How large a source's own buffer may stay once it is empty. It holds the
 * residue of a line between reads, which is bytes; past this it held a
 * chunk's worth while a sink was refusing, or an over-long line, and is
 * returned rather than kept for the life of the source. */
static constexpr size_t PENDING_KEEP = 4096;

bool tailer_init(tailer *t, size_t read_chunk, size_t max_line_bytes, size_t max_record_bytes,
                 tailer_emit_fn emit, void *emit_ud)
{
    memset(t, 0, sizeof(*t));
    t->closing_pi       = -1;
    t->read_chunk       = read_chunk;
    t->max_line_bytes   = max_line_bytes;
    t->max_record_bytes = max_record_bytes;
    t->emit             = emit;
    t->emit_ud          = emit_ud;

    const char *const *KEYS = SOURCE_LABEL_KEYS;

    t->fam[TM_LINES] = metrics_definev("logagent_lines_read_total", METRIC_COUNTER,
                                       "Log lines read from container log files.", KEYS, SOURCE_LABEL_COUNT);
    t->fam[TM_BYTES] = metrics_definev("logagent_bytes_read_total", METRIC_COUNTER,
                                       "Bytes read from container log files.", KEYS, SOURCE_LABEL_COUNT);
    t->fam[TM_MALFORMED] =
        metrics_definev("logagent_lines_malformed_total", METRIC_COUNTER,
                        "Lines that did not parse as the CRI log format.", KEYS, SOURCE_LABEL_COUNT);
    t->fam[TM_TRUNCATED] = metrics_definev("logagent_records_truncated_total", METRIC_COUNTER,
                                           "Records cut short by the size limit.", KEYS, SOURCE_LABEL_COUNT);
    t->fam[TM_FILE_TRUNCATIONS] =
        metrics_definev("logagent_file_truncations_total", METRIC_COUNTER,
                        "Times a tracked file shrank and reading restarted.", KEYS, SOURCE_LABEL_COUNT);
    t->fam[TM_READ_ERRORS] = metrics_definev("logagent_read_errors_total", METRIC_COUNTER,
                                             "Reads of a log file that failed.", KEYS,
                                             SOURCE_LABEL_COUNT);
    t->fam[TM_JOINED] =
        metrics_definev("logagent_multiline_joined_total", METRIC_COUNTER,
                        "Records assembled from more than one line.", KEYS, SOURCE_LABEL_COUNT);
    t->fam[TM_JOIN_LIMIT] =
        metrics_definev("logagent_multiline_cut_total", METRIC_COUNTER,
                        "Joined groups closed by a size, line or time limit rather than by "
                        "the next entry starting.",
                        KEYS, SOURCE_LABEL_COUNT);

    /* The series themselves are resolved by tailer_set_workload_labels(),
     * which the watcher calls with the configured answer. Registering them
     * here as well would leave an unlabelled zero series behind whenever the
     * labels turn out to be wanted. */
    return true;
}

static void workload_clear(tailer *t)
{
    for (unsigned d = 0; d < WL_COUNT; d++) {
        for (uint32_t i = 0; i < t->workload[d].count; i++) {
            free(t->workload_names[d][i]);
            t->workload_names[d][i] = nullptr;
            t->workload[d].labels[i] = nullptr;
        }
        t->workload[d].count = 0;
    }
}

void tailer_set_pod_meta(tailer *t, const pod_meta *meta,
                         const struct label_fallbacks *workload, uint32_t cfg_gen)
{
    t->meta             = *meta;
    t->workload_cfg_gen = cfg_gen;

    workload_clear(t);
    for (unsigned d = 0; workload && d < WL_COUNT; d++) {
        const label_fallbacks *f = &workload[d];
        for (uint32_t i = 0; i < f->count && i < WORKLOAD_MAX_LABELS; i++) {
            char *name = strdup(f->labels[i]);
            if (!name)
                break; /* a shorter list resolves less, which beats a dangling one */
            t->workload_names[d][t->workload[d].count]  = name;
            t->workload[d].labels[t->workload[d].count] = name;
            t->workload[d].count++;
        }
    }
    t->memo_src = nullptr;
}

void tailer_set_workload_labels(tailer *t, bool on)
{
    t->workload_labels = on;
    t->memo_src        = nullptr;
    for (unsigned i = 0; i < TM_COUNT; i++)
        t->memo[i] = on ? nullptr : metrics_series(t->fam[i], nullptr);
}

/* The series for one of this tailer's families, for the file `src` belongs to.
 * With the workload dimension off this is a plain array lookup; with it on it
 * is one too, except on the first line of each file. */
/* Takes a mutable source because it modifies one: resolving the application
 * name caches it. A const parameter here would be a promise the body breaks
 * one line later. */
static metric *tm(tailer *t, source *src, unsigned which)
{
    if (!t->workload_labels)
        return t->memo[which];

    source_resolve_workload(src, &t->meta, t->workload, t->workload_cfg_gen);

    /* The memo is the file in hand, and empties when the file changes. What
     * fills it again is the file's own table, a series at a time as each is
     * asked for: the lines of a node arrive one from this container and the
     * next from that, and looking every family up by its labels on each
     * change was most of what such a line cost. */
    if (t->memo_src != src || t->memo_ino != src->ino || t->memo_gen != src->serial ||
        t->memo_epoch != metrics_epoch()) {
        memset(t->memo, 0, sizeof(t->memo));
        t->memo_src   = src;
        t->memo_ino   = src->ino;
        t->memo_gen   = src->serial;
        t->memo_epoch = metrics_epoch();
        /* Every family's series for a file is made with its first line, so
         * that the ones a healthy container never moves are there at zero. */
        if (source_series_claim(src, 0))
            for (unsigned i = 0; i < TM_COUNT; i++)
                t->memo[i] = source_metric(src, i, t->fam[i], nullptr, 0);
    }
    if (!t->memo[which])
        t->memo[which] = source_metric(src, which, t->fam[which], nullptr, 0);
    return t->memo[which];
}

static_assert(TM_COUNT <= SOURCE_SERIES_TAILER, "the tailer's families outgrew their share of a file's table");

void tailer_set_room(tailer *t, tailer_room_fn fn, void *ud)
{
    t->room    = fn;
    t->room_ud = ud;
}

void tailer_set_multiline(tailer *t, tailer_rule_fn fn, void *ud)
{
    t->rule    = fn;
    t->rule_ud = ud;
}

void tailer_rest(tailer *t)
{
    if (t->chunk_read) {
        t->chunk_read   = false;
        t->chunk_rested = false;
        return;
    }
    if (!t->chunk_rested) {
        t->chunk_rested = true;
        return;
    }
    free(t->chunk);
    t->chunk = nullptr;
}

void tailer_free(tailer *t)
{
    workload_clear(t);
    free(t->chunk);
    t->chunk = nullptr;
}

bool tailer_last_line_open(const source *src)
{
    return src->finished && ((src->partial_active[0] && src->partial[0].len > 0) ||
                             (src->partial_active[1] && src->partial[1].len > 0));
}

bool tailer_has_buffered(const source *src)
{
    return src->join_active || (src->partial_active[0] && src->partial[0].len > 0) ||
           (src->partial_active[1] && src->partial[1].len > 0) || src->pending.len > 0 ||
           src->settle_owed != 0;
}

/* Applies the record size cap and hands the result to the pipeline. */
static bool emit_entry(tailer *t, entry *e)
{
    if (e->msg_len > t->max_record_bytes) {
        e->msg_len   = t->max_record_bytes;
        e->truncated = true;
    }
    if (e->line_count == 0)
        e->line_count = 1;

    /* What the checkpoint may advance to on this entry's acknowledgement. A
     * fragment on the other stream that opened before this entry ended is
     * still in a buffer here, consumed from the file and shipped by nothing;
     * an acknowledgement of this entry must not carry the position past its
     * first byte, or a restart in between resumes after it and the record it
     * belonged to arrives without its head. Multiline groups are closed on a
     * stream switch and never have this problem; partials are held across
     * one, because that is how the runtime interleaves them.
     *
     * The entry that closes a fragment carries it, so its own stream's start
     * does not hold it back -- but the fragment is still open here, because
     * delivering that entry can first flush a group, and that group ended
     * past the fragment and shipped none of it. On the other stream that is
     * an interloper's group; on its own, lines that are no CRI lines, which
     * a damaged or torn file holds. Either ends before the closing entry
     * does, and a group that carries the fragment ends where it does.
     *
     * A fragment that opened inside the entry -- a group the other stream
     * crossed -- holds it back to where the entry starts, not to where the
     * fragment does: a restart there would read the group's tail with no
     * head before it, and ship it as a record of its own. From the group's
     * start it reads the group again, whole, as the record delivered. */
    int self    = e->stream == LOG_STREAM_STDERR ? 1 : 0;
    e->safe_end = e->made ? e->start_offset : e->end_offset;
    for (int pi = 0; pi < 2; pi++) {
        if (pi == self && pi == t->closing_pi && e->end_offset == t->closing_end)
            continue;
        if (!e->src->partial_active[pi] || e->src->partial_start[pi] >= e->safe_end)
            continue;
        uint64_t at = e->src->partial_start[pi];
        if (at > e->start_offset)
            at = e->start_offset;
        e->safe_end = at;
    }

    /* Counted after the pipeline has taken it, not before. A refused entry is
     * presented again byte for byte, so counting on the way in turned a moment
     * of backpressure into a counter that climbed for as long as it lasted --
     * at whatever rate the loop retries. The pipeline learned this one layer
     * down; this is the same bug on the layer above. */
    if (!t->emit(t->emit_ud, e))
        return false;
    if (e->truncated)
        metric_inc(tm(t, e->src, TM_TRUNCATED));
    if (e->joined)
        metric_inc(tm(t, e->src, TM_JOINED));
    return true;
}

/* ---------------------------------------------------------- multiline -- */

static const multiline_rule *rule_for(tailer *t, source *src)
{
    return t->rule ? t->rule(t->rule_ud, src) : nullptr;
}

/* Emits the open group. On refusal the group is left exactly as it was, so the
 * caller can simply try again later. */
static bool flush_group(tailer *t, source *src)
{
    if (!src->join_active)
        return true;

    entry e = {
        .src          = src,
        .ts_ns        = src->join_ts_ns,
        .start_offset = src->join_start_offset,
        .end_offset   = src->join_end_offset,
        .stream      = src->join_stream,
        .msg         = src->joined.p,
        .msg_len     = src->joined.len,
        .truncated   = src->join_truncated,
        .reassembled = src->join_reassembled,
        .joined      = src->join_lines > 1,
        .line_count  = src->join_lines,
    };
    if (!emit_entry(t, &e))
        return false;

    src->join_active = false;
    src->join_lines  = 0;
    buf_reset(&src->joined);
    /* Keep room for twice the group just shipped and return the rest --
     * the loki sink's decay, for the same reason: a one-off giant trace
     * must not pin its high-water capacity for the life of the file. */
    buf_shrink(&src->joined, 2 * e.msg_len);
    return true;
}

static bool group_open(source *src, const entry *e)
{
    buf_reset(&src->joined);
    if (buf_append(&src->joined, e->msg, e->msg_len) != 0)
        return false;

    src->join_first_len    = e->msg_len;
    src->join_start_offset = e->start_offset;
    src->join_ts_ns        = e->ts_ns;
    src->join_end_offset  = e->end_offset;
    src->join_stream      = e->stream;
    src->join_lines       = 1;
    src->join_truncated   = e->truncated;
    src->join_reassembled = e->reassembled;
    src->join_active      = true;
    src->join_deadline_ms = now_mono_ms() + src->ml_rule->flush_timeout_ms;
    return true;
}

static bool group_append(tailer *t, source *src, const entry *e)
{
    const multiline_rule *r    = src->ml_rule;
    size_t                room = t->max_record_bytes > src->joined.len
                                     ? t->max_record_bytes - src->joined.len
                                     : 0;
    size_t len = e->msg_len;

    /* One separator plus the line, both bounded by whatever room is left. */
    if (room <= 1) {
        src->join_truncated = true;
        len                 = 0;
    } else if (len + 1 > room) {
        len                 = room - 1;
        src->join_truncated = true;
    }

    /* The separator counts against the room too. Appended unconditionally, a
     * group past max_record_bytes still grew by a byte per line -- bounded
     * only by the rule's own max_lines and max_bytes, which are validated
     * against nothing else and reach 64 MiB. */
    if (room > 1 && buf_putc(&src->joined, '\n') != 0)
        return false;
    if (len && buf_append(&src->joined, e->msg, len) != 0)
        return false;

    src->join_end_offset = e->end_offset;
    src->join_lines++;
    src->join_truncated |= e->truncated;
    src->join_reassembled |= e->reassembled;
    src->join_deadline_ms = now_mono_ms() + r->flush_timeout_ms;
    return true;
}

/* Opens a group on this entry, honouring the caps from the very first line:
 * max_lines of one, or an opening line already at max_bytes, closes the
 * group at exactly this line -- the append-side check never sees a group
 * of one. Closing a group of one is not a cut: the line inside is a complete
 * record and nothing was severed from it, so no counter moves here. A
 * refused flush leaves the group open for a later tick, or for the next
 * line, which ships it before anything else; the line itself is consumed
 * either way. */
static bool group_at_caps(const source *src, const multiline_rule *r)
{
    return (r->max_lines && src->join_lines >= r->max_lines) ||
           (r->max_bytes && src->joined.len >= r->max_bytes);
}

static bool group_open_capped(tailer *t, source *src, entry *e, const multiline_rule *r)
{
    if (!group_open(src, e))
        return emit_entry(t, e);
    /* Refused, the group is due at once: the timer tries again on its next
     * pass rather than a flush_timeout later. */
    if (group_at_caps(src, r) && !flush_group(t, src))
        src->join_deadline_ms = 0;
    return true;
}

/* The multiline layer. Returns false to refuse the entry, which means the
 * caller must present exactly this entry again later; every path below either
 * completes or leaves the group untouched. */
static bool deliver(tailer *t, source *src, entry *e)
{
    const multiline_rule *r = rule_for(t, src);

    /* ML_AUTO resolves against what this stream of this file has shown so
     * far. The lock is on the source and the stream, not the rule: the rule
     * object is shared between every file it matches, and within a file the
     * two streams are separate conversations -- one dating its lines says
     * nothing about the other. */
    multiline_mode mode = r ? r->mode : ML_NONE;
    if (mode == ML_AUTO) {
        uint8_t *lock = &src->ml_auto[e->stream == LOG_STREAM_STDERR ? 1 : 0];
        /* A line that opens with a brace is evidence of nothing: every test
         * below wants a letter, a digit, a bracket or leading space first.
         * A container that writes JSON never locks, so without this every
         * one of its lines would be put through all of them. */
        if (*lock == 0 && !e->malformed && !(e->msg_len && e->msg[0] == '{')) {
            /* Node's evidence first: a pino head opens with a bracketed
             * clock, which the timestamp test also takes, and the lock that
             * follows decides whether the Error line and the frames after
             * it are a record of their own or the tail of the line before. */
            if (multiline_node_evidence(e->msg, e->msg_len))
                *lock = 2;
            /* Before the timestamp test, which a PostgreSQL line also
             * passes: that lock would make every DETAIL a record. */
            else if (multiline_postgres_evidence(e->msg, e->msg_len))
                *lock = 5;
            else if (multiline_leads_timestamp(e->msg, e->msg_len))
                *lock = 1;
            else if (multiline_klog_evidence(e->msg, e->msg_len))
                *lock = 3;
            else if (multiline_go_evidence(e->msg, e->msg_len))
                *lock = 4;
            if (*lock)
                src->ml_auto_at[e->stream == LOG_STREAM_STDERR ? 1 : 0] = e->start_offset;
        }
        mode = *lock == 1   ? ML_TIMESTAMP
               : *lock == 2 ? ML_NODE
               : *lock == 3 ? ML_INDENTED
               : *lock == 4 ? ML_GO
               : *lock == 5 ? ML_POSTGRES
                            : ML_NONE;
    }

    if (mode == ML_NONE || !multiline_active(r)) {
        /* A reload can turn joining off for a file that has a group open. Every
         * other exit from this function closes the group first; falling through
         * without doing so strands those bytes in src->joined while this later
         * line is tracked at a higher offset -- and the checkpoint, which only
         * refuses to move backwards, then advances past content that never
         * shipped. */
        if (src->join_active && !flush_group(t, src))
            return false;
        return emit_entry(t, e);
    }
    src->ml_rule = r;

    /* stdout and stderr are separate conversations and must never be spliced
     * into one entry. */
    if (src->join_active && src->join_stream != e->stream) {
        if (!flush_group(t, src))
            return false;
    }

    /* The copy exists only for ML_AUTO's translated mode; every configured
     * mode passes the shared rule straight through, as it always did. This
     * runs once per line, which is why it is a branch and not a copy. */
    const multiline_rule *use = r;
    multiline_rule        eff;
    if (mode != r->mode) {
        eff      = *r;
        eff.mode = mode;
        use      = &eff;
    }
    /* An open group whose first line is empty has nothing in its buffer --
     * no allocation, if it never held anything -- and is still open: what
     * follows is classified against an empty first line, not against none. */
    const char *first = src->join_active ? (src->joined.len ? src->joined.p : "") : nullptr;
    multiline_action act = multiline_classify(use, first, src->join_first_len, e->msg, e->msg_len);

    if (act == ML_START) {
        if (!flush_group(t, src))
            return false;
        /* Out of memory here loses nothing: the group was already emitted and
         * the caller will re-present this line. */
        return group_open_capped(t, src, e, r);
    }

    if (!src->join_active)
        return group_open_capped(t, src, e, r);

    /* A group already at the rule's caps is one whose closing flush was
     * refused as it opened. It holds what the rule lets one record hold, so
     * it ships before this line, which opens the next group, as it would
     * have had the flush been taken. */
    if (group_at_caps(src, r)) {
        if (!flush_group(t, src))
            return false;
        return group_open_capped(t, src, e, r);
    }

    /* What one record may hold closes the group as the rule's own max_bytes
     * does: the line that would take it past input.max_record_bytes opens
     * the next group instead. Appended, it would be cut, and every line after
     * it, until the rule closed the group, consumed into a record with no
     * room left. */
    if (src->joined.len + 1 + e->msg_len > t->max_record_bytes) {
        if (!flush_group(t, src))
            return false;
        metric_inc(tm(t, src, TM_JOIN_LIMIT));
        return group_open_capped(t, src, e, r);
    }

    size_t   saved_len   = src->joined.len;
    uint32_t saved_lines = src->join_lines;
    uint64_t saved_end   = src->join_end_offset;
    bool     saved_trunc = src->join_truncated;
    bool     saved_reasm = src->join_reassembled;
    uint64_t saved_dl    = src->join_deadline_ms;

    if (!group_append(t, src, e)) {
        /* A failed append can leave its separator behind; the same restore
         * the refused flush gets keeps a retry from stacking them up. */
        src->joined.len       = saved_len;
        src->join_lines       = saved_lines;
        src->join_end_offset  = saved_end;
        src->join_truncated   = saved_trunc;
        src->join_reassembled = saved_reasm;
        src->join_deadline_ms = saved_dl;
        return false;
    }

    bool at_limit = group_at_caps(src, r);

    if (act == ML_END || at_limit) {
        if (!flush_group(t, src)) {
            /* Undo the append so the refused line is presented again exactly
             * once. */
            src->joined.len       = saved_len;
            src->join_lines       = saved_lines;
            src->join_end_offset  = saved_end;
            src->join_truncated   = saved_trunc;
            src->join_reassembled = saved_reasm;
            src->join_deadline_ms = saved_dl;
            return false;
        }
        /* After the flush, for the same reason as everything else here: the
         * block above restores every other piece of state on refusal. */
        if (at_limit && act != ML_END)
            metric_inc(tm(t, src, TM_JOIN_LIMIT));
    }
    return true;
}

bool tailer_flush_expired(tailer *t, source *src, uint64_t now_ms)
{
    if (!src->join_active)
        return false;
    if (now_ms < src->join_deadline_ms)
        return true;
    /* A line already read waits in `pending`, refused by a full sink: the
     * container did not fall silent, the sink did. That line ends the group
     * or goes on with it, as it would have, when the pump presents it again;
     * closed by the timeout first, a complete group counted as cut, and one
     * the line belonged to was split. A torn tail -- no line yet -- is a
     * container that did fall silent. */
    if (src->pending.len && mem_find(src->pending.p, '\n', src->pending.len))
        return true;
    /* The same for lines still in the file: written while the loop did not
     * run -- a resolver outage blocking it, a paused VM -- they are what the
     * timer finds past the deadline when the loop comes back, and the pass
     * reads them next. Only a file the pass will read waits. */
    if (src->fd >= 0 && !src->excluded && (src->maybe_more || !src->eof))
        return true;
    /* And for lines no event has said are there yet: the loop runs this pass
     * before it reads inotify, so after a stall in a callback -- a timer
     * waiting on the disk -- they are in the file with nothing set. The file
     * itself says so, longer than what was read of it. Not past where a
     * stop reads it to, which is all this run reads. */
    struct stat st;
    if (src->fd >= 0 && !src->excluded && !src->read_failed && fstat(src->fd, &st) == 0 &&
        (uint64_t)st.st_size > src->read_offset &&
        !(src->drain_capped && src->read_offset >= src->drain_to))
        return true;

    /* A cut is a join the timeout ended: a group of one line is a complete
     * record that merely had no successor yet, so shipping it severs nothing.
     * And a file that rotated away, or that nothing will write to again, and
     * drained holds a record whose successor starts the next file or none --
     * the watcher closes that group the moment the drain ends, so reaching
     * the deadline here means only that the emission was refused then.
     * Either way the file ended; no limit acted. */
    uint32_t lines      = src->join_lines;
    bool     file_ended = (src->retired || src->finished) && src->eof && !src->maybe_more;
    if (!flush_group(t, src))
        return true; /* refused: the group survives and we try again */
    if (lines > 1 && !file_ended)
        metric_inc(tm(t, src, TM_JOIN_LIMIT));
    return false;
}

/* --------------------------------------------------------------- lines -- */

/* Appends a fragment to the partial buffer, respecting the record size cap.
 * Returns false only on allocation failure. */
static bool partial_append(tailer *t, source *src, int pi, const char *msg, size_t len)
{
    /* A record cut short is its head and nothing after: a piece glued on past
     * a gap reads as if it followed the head, and what redaction goes by --
     * a key, a scheme, the opening of a token or a key block -- may be what
     * the gap took, leaving the secret behind it to ship as plain text. */
    if (src->partial_truncated[pi])
        return true;
    if (src->partial[pi].len >= t->max_record_bytes) {
        src->partial_truncated[pi] = true;
        return true;
    }
    size_t room = t->max_record_bytes - src->partial[pi].len;
    if (len > room) {
        len                        = room;
        src->partial_truncated[pi] = true;
    }
    return buf_append(&src->partial[pi], msg, len) == 0;
}

/* `cut` marks a line that the caller had to sever at the size limit, so the
 * record it produces is reported as truncated even though its message fits. */
/* One physical line has gone somewhere it will not come back from. Counted
 * here rather than on entry, because a refused line is presented again. */
static void count_line(tailer *t, source *src, bool malformed, size_t len)
{
    t->taken++;
    metric_inc(tm(t, src, TM_LINES));
    if (malformed)
        metric_inc(tm(t, src, TM_MALFORMED));

    /* Halved every couple of thousand lines, which keeps the mean one of
     * the last thousand or two: a container that changes what it logs --
     * access lines, then stack traces -- is sized by what it logs now. A
     * read sized by lines a quarter of the length is a read for every
     * quarter of a line; one sized by lines four times the length brings
     * four times what there is room for, and the rest is held. */
    src->line_bytes += len + 1; /* the newline it arrived with */
    src->line_count++;
    if (src->line_count >= TAILER_MEAN_OVER) {
        src->line_bytes >>= 1;
        src->line_count >>= 1;
    }
}

static size_t mean_line_bytes(const source *src);

size_t tailer_mean_line_bytes(const source *src)
{
    return mean_line_bytes(src);
}

/* What one line of this file has been costing, for sizing a read. Generous
 * before there is any evidence, and floored, so that a file of empty lines
 * cannot drive the read size to nothing. */
static size_t mean_line_bytes(const source *src)
{
    if (src->line_count == 0)
        return 256;
    size_t mean = (size_t)(src->line_bytes / src->line_count);
    return mean < 16 ? 16 : mean;
}

size_t tailer_share(const tailer *t, const source *src, uint32_t among)
{
    if (!t->room || among < 2)
        return SIZE_MAX;
    uint32_t lines = t->room(t->room_ud) / among;
    if (lines < TAILER_SHARE_MIN)
        lines = TAILER_SHARE_MIN;
    return (size_t)lines * mean_line_bytes(src);
}

/* How far back a resume looks for the line before its position: the
 * longest line a runtime writes -- containerd and CRI-O split at 16 KiB --
 * with its prefix. A neighbour further back than that is out of reach, and a
 * line with no time of its own after the position takes the clock's. */
static constexpr size_t RESUME_LOOKBACK = 16 * 1024 + 64;

void tailer_resume(source *src, bool recorded)
{
    uint64_t at = src->read_offset;
    if (at == 0 || src->fd < 0)
        return;
    /* And the byte before what is looked at, when there is one: whether the
     * first byte looked at begins a line. */
    size_t  want = at < RESUME_LOOKBACK ? (size_t)at : RESUME_LOOKBACK;
    size_t  pre  = at > want ? 1 : 0;
    char    window[RESUME_LOOKBACK + 1];
    ssize_t got  = pread(src->fd, window, want + pre, (off_t)(at - want - pre));
    if (got != (ssize_t)(want + pre)) {
        /* Shorter than its position, the file was cut since, and the read
         * that follows starts it again. A read that fails is said: the
         * position may be inside a line, and its rest is then sent as a
         * record of its own. So is one the disk cut short, which a file as
         * long as its position says it was. */
        int         err = errno;
        struct stat st;
        if (got < 0)
            log_warn("cannot read back from offset %llu in %s (%s); a line it is inside is "
                     "sent from there",
                     (unsigned long long)at, src->path, strerror(err));
        else if (fstat(src->fd, &st) == 0 && (uint64_t)st.st_size >= at)
            log_warn("reading back from offset %llu in %s came short of it; a line it is "
                     "inside is sent from there",
                     (unsigned long long)at, src->path);
        return;
    }
    const char *back = window + pre;

    if (recorded && back[want - 1] != '\n')
        src->skipping = true;
    size_t g = LA_MIN(want, (size_t)SOURCE_GUARD);
    memcpy(src->guard, back + want - g, g);
    src->guard_len = (uint8_t)g;

    /* The nearest line before the position with a time on it: the one the
     * position is inside, or the one it ends, and back from there. A line
     * starts after a newline, or at the file's first byte. */
    size_t end = back[want - 1] == '\n' ? want - 1 : want;
    for (;;) {
        size_t start = end;
        while (start > 0 && back[start - 1] != '\n')
            start--;
        bool     begins = start > 0 || !pre || window[0] == '\n';
        cri_line cl;
        if (begins && cri_parse(back + start, end - start, &cl)) {
            src->last_cri_ns = cl.ts_ns;
            break;
        }
        if (start == 0)
            break;
        end = start - 1;
    }
}

/* One physical line, `len` bytes of it at `line`, which began at file offset
 * `start` and was consumed up to `end_offset`: its newline, or where it was
 * cut. `cut` says it is the head of a longer line. */
static bool handle_line(tailer *t, source *src, const char *line, size_t len, uint64_t start,
                        uint64_t end_offset, bool cut)
{
    entry e = { .src = src, .start_offset = start, .end_offset = end_offset, .truncated = cut };

    cri_line cl;
    if (!cri_parse(line, len, &cl)) {
        /* Unparseable bytes are still somebody's log output, and are
         * shipped rather than dropped on the floor. They have no time of
         * their own and take their neighbour's -- the last line of this
         * file that had one -- which is near enough when they were written
         * and, unlike the clock, is the same however late and however often
         * the file is read: a backlog read days on is not stamped with
         * today, and a replay after a restart carries the entry under the
         * timestamp a destination that drops duplicates already has it
         * under. Only a file whose first line read is such a line has
         * nothing to go by but the clock. */
        e.ts_ns     = src->last_cri_ns ? src->last_cri_ns : now_real_ns();
        e.stream    = LOG_STREAM_STDOUT;
        e.msg       = line;
        e.msg_len   = len;
        /* Marked, so ML_AUTO never reads runtime-written bytes (the CRI
         * clock this line usually begins with) as the file's own voice. */
        e.malformed = true;
        if (!deliver(t, src, &e))
            return false;
        count_line(t, src, true, len);
        return true;
    }

    src->last_cri_ns = cl.ts_ns;
    int pi           = cl.stream == LOG_STREAM_STDERR ? 1 : 0;

    if (cl.partial) {
        if (!src->partial_active[pi]) {
            src->partial_active[pi]    = true;
            src->partial_ts_ns[pi]     = cl.ts_ns;
            src->partial_truncated[pi] = false;
            src->partial_start[pi]     = start;
            buf_reset(&src->partial[pi]);
        }
        src->partial_end[pi] = end_offset;
        if (!partial_append(t, src, pi, cl.msg, cl.msg_len))
            return false;
        /* A fragment the caller cut short ends the record's text where it
         * was cut: what follows it in the file is not what followed the
         * head. The flag survives to the emit. */
        src->partial_truncated[pi] |= cut;
        count_line(t, src, false, len);
        return true; /* not an entry until the closing F line */
    }

    if (src->partial_active[pi]) {
        /* Closing fragment. Append it, but be ready to undo that: if the
         * pipeline refuses the record we will see this exact line again. */
        size_t saved_len       = src->partial[pi].len;
        bool   saved_truncated = src->partial_truncated[pi];

        if (!partial_append(t, src, pi, cl.msg, cl.msg_len))
            return false;

        e.ts_ns        = src->partial_ts_ns[pi];
        e.start_offset = src->partial_start[pi];
        e.stream       = cl.stream;
        e.msg          = src->partial[pi].p;
        e.msg_len      = src->partial[pi].len;
        e.truncated    = src->partial_truncated[pi] || cut;
        e.reassembled  = true;

        /* Open through the emit: this entry carries the fragment, so its
         * start must not hold the checkpoint back, and emit_entry is told
         * which stream that is -- while a group the delivery flushes on the
         * other stream is still bounded by it. Closed once delivered. */
        t->closing_pi  = pi;
        t->closing_end = e.end_offset;
        bool taken     = deliver(t, src, &e);
        t->closing_pi  = -1;
        if (!taken) {
            src->partial[pi].len       = saved_len;
            src->partial_truncated[pi] = saved_truncated;
            return false;
        }
        src->partial_active[pi]    = false;
        src->partial_truncated[pi] = false;
        buf_reset(&src->partial[pi]);
        buf_shrink(&src->partial[pi], 2 * e.msg_len);
        count_line(t, src, false, len);
        return true;
    }

    e.ts_ns   = cl.ts_ns;
    e.stream  = cl.stream;
    e.msg     = cl.msg;
    e.msg_len = cl.msg_len;
    if (!deliver(t, src, &e))
        return false;
    count_line(t, src, false, len);
    return true;
}

/* Settles bytes that were read and will never be an entry: the rest of a
 * line that was cut at max_line_bytes. The record made from its head ends
 * where the cut was made, so its acknowledgement moves the position to the
 * middle of the line and no further; whatever comes next moves it on, but
 * when nothing does -- the last line of a file that went quiet, or of one
 * that rotated -- the position rests inside the line, and a restart reads
 * the discarded rest of it as lines of its own, where a rotated file is
 * taken for one with bytes still owed on every scan.
 *
 * An in-flight slot taken and released at once is how bytes dropped on
 * purpose are acknowledged everywhere else, and it keeps them in order
 * behind the record they follow. False when the ring has no room: the
 * caller leaves the span unconsumed and comes back. A fragment still open
 * on either stream holds the position back here as it does for an entry,
 * and so does a multiline group still open: the head of the cut line may be
 * in it, and its lines are consumed and shipped by nothing yet. */
static bool settle_discarded(source *src, uint64_t end)
{
    uint64_t safe = end;
    for (int pi = 0; pi < 2; pi++)
        if (src->partial_active[pi] && src->partial_start[pi] < safe)
            safe = src->partial_start[pi];
    if (src->join_active && src->join_start_offset < safe)
        safe = src->join_start_offset;
    uint64_t seq;
    if (!source_track(src, safe, &seq))
        return false;
    source_ack(src, seq);
    return true;
}

/* Converts a span of bytes into records: every complete line in base[0..len),
 * and the cut of an over-long one. `at` is the file offset of base[0], which
 * is what the checkpoint records. Returns false when emission was refused, in
 * which case nothing more was consumed and the caller must stop; either way
 * *done is the offset of the first byte not consumed -- the start of a line
 * that has not ended yet, or of the refused one, or len.
 *
 * A read cursor, rather than consuming each line off the front of a buffer.
 * buf_consume memmoves everything behind what it removes, so consuming per
 * line made one 64 KiB read of ordinary 100-byte lines do ~650 memmoves
 * averaging 32 KiB each: quadratic in the chunk size, on the hottest loop in
 * the agent.
 *
 * Nothing holds a pointer into the span across an iteration -- the emit path
 * is synchronous and record_new copies the bytes -- which is what lets the
 * span be the read chunk itself rather than a copy of it. */
static bool split_lines(tailer *t, source *src, const char *base, size_t len, uint64_t at,
                        size_t *done)
{
    size_t off = 0;
    bool   ok  = true;

    for (;;) {
        size_t remaining = len - off;
        if (remaining == 0)
            break;

        const char *p  = base + off;
        const char *nl = mem_find(p, '\n', remaining);
        if (!nl) {
            /* No newline yet. A line longer than the cap would otherwise grow
             * the buffer without bound, so cut it here and discard the rest of
             * the line when the newline eventually shows up. */
            if (!src->skipping && remaining > t->max_line_bytes) {
                if (!handle_line(t, src, p, t->max_line_bytes, at + off,
                                 at + off + t->max_line_bytes, true)) {
                    ok = false;
                    break;
                }
                src->skipping = true;
                off           = len;
            } else if (src->skipping) {
                off = len;
            }
            break;
        }

        size_t line_len = (size_t)(nl - p);
        size_t consumed = line_len + 1;

        if (src->skipping) {
            if (!settle_discarded(src, at + off + consumed)) {
                ok = false;
                break;
            }
            src->skipping = false;
            off += consumed;
            continue;
        }

        /* Longer than the cap and here whole, newline and all: the head is
         * the entry and the rest goes with it, ended where the line ends. It
         * is the same line as one whose newline came in a later read, and is
         * cut the same. */
        bool   cut  = line_len > t->max_line_bytes;
        size_t keep = cut ? t->max_line_bytes : line_len;
        if (!handle_line(t, src, p, keep, at + off, at + off + consumed, cut)) {
            ok = false;
            break;
        }
        off += consumed;
    }

    *done = off;
    return ok;
}

/* Converts what the source's own buffer holds into records: a line begun in
 * an earlier read and completed by the latest one, or what a refused line
 * left behind. Returns false when emission was refused, in which case nothing
 * was consumed and the caller must stop. */
static bool process_pending(tailer *t, source *src)
{
    size_t done;
    bool   ok = split_lines(t, src, src->pending.p, src->pending.len,
                            src->read_offset - src->pending.len, &done);
    if (done > 0)
        buf_consume(&src->pending, done);

    /* The working set is the residue of a line. A buffer that grew past that
     * held a chunk's worth while a sink was refusing, or one pathological
     * line -- a 4 MiB JSON blob on one line -- and is returned the moment it
     * is empty rather than kept for the life of the source. */
    buf_shrink(&src->pending, PENDING_KEEP);

    return ok;
}

/* Steps the source back over the last k bytes it read, so that the next read
 * brings them again: what could not be taken now is treated as not yet read
 * rather than held. */
static void unread(source *src, size_t k)
{
    if (k == 0)
        return;
    src->read_offset -= k;
    src->guard_len = 0; /* what ends there now was not kept */
}

/* The guard after `n` more bytes were read: the last of what it held, then
 * those. */
static void guard_after(source *src, const char *read, size_t n)
{
    if (n >= SOURCE_GUARD) {
        memcpy(src->guard, read + n - SOURCE_GUARD, SOURCE_GUARD);
        src->guard_len = SOURCE_GUARD;
        return;
    }
    size_t keep = LA_MIN((size_t)src->guard_len, SOURCE_GUARD - n);
    memmove(src->guard, src->guard + src->guard_len - keep, keep);
    memcpy(src->guard + keep, read, n);
    src->guard_len = (uint8_t)(keep + n);
}

/* What was read is no longer in the file: it was cut short in place, and
 * what is there now, if anything, is read from its start. Everything
 * buffered belongs to content that no longer exists. */
static void restart_cut_file(tailer *t, source *src)
{
    log_info("file truncated, restarting from the beginning: %s", src->path);
    metric_inc(tm(t, src, TM_FILE_TRUNCATIONS));
    source_seek(src, 0);
    src->cuts++;
}

/* Called when read(2) reports end of file: the only place where a shrinking
 * file can be noticed. */
static void handle_eof(tailer *t, source *src)
{
    src->eof        = true;
    src->maybe_more = false;

    struct stat st;
    if (fstat(src->fd, &st) != 0)
        return;

    if ((uint64_t)st.st_size < src->read_offset)
        restart_cut_file(t, src);
}

size_t tailer_pump(tailer *t, source *src, size_t budget, bool *blocked)
{
    size_t consumed     = 0;
    bool   went_through = false; /* a line was taken with no room reported */
    *blocked            = false;

    for (;;) {
        if (!process_pending(t, src)) {
            *blocked = true;
            return consumed;
        }
        if (consumed >= budget || src->fd < 0)
            return consumed;

        size_t want = LA_MIN(t->read_chunk, budget - consumed);

        /* And no more than this file has room to emit.
         *
         * A line the pipeline refuses stops the split where it is, and the
         * rest of the chunk it was read with waits in this source's own
         * buffer -- kept rather than seeked back over, because re-reading it
         * behind a slow sink doubled the reads. What that costs is a chunk
         * per backed-up file, and on a node tracking hundreds of them the
         * whole of it is resident at once: a hundred files at the default
         * read_chunk is six megabytes of remainders, and at 256 KB it is
         * twenty-five.
         *
         * Reading only what there is room for is what neither of those pays
         * for. The in-flight ring is the limit a refusal comes from, so a
         * read sized to the room left in it arrives with somewhere for every
         * line to go, and the remainder that would have been held is a
         * remainder that was never read.
         *
         * No room is floored at one line rather than skipped: the read is
         * how the refusal happens, and the refusal is how the pipeline learns
         * it has stopped reading and tells the sinks to flush what they have.
         * Declining to read at all here left a batch waiting out its timeout
         * with the queue full behind it -- "loki flushes when reading stalls"
         * in the integration suite is that, and it is a 44x difference in how
         * long a stalled push takes. One line's worth is enough to be told
         * no, and what it leaves behind is one line. */
        uint32_t held      = source_inflight(src);
        uint32_t ring_room = src->ring_max > held ? src->ring_max - held : 0;
        uint32_t room      = ring_room;
        /* The ring is only one of the two limits a refusal comes from. The
         * other is a sink queue with nothing left in it, and that one is
         * shared: on a node whose sink is behind, every file's ring has room
         * and every file is refused anyway, which is exactly the state where
         * a remainder per file is the whole of what the agent is holding. */
        bool     no_room = false;
        uint64_t taken   = t->taken;
        if (t->room) {
            uint32_t emit_room = t->room(t->room_ud);
            no_room            = emit_room == 0;
            if (emit_room < room)
                room = emit_room;
        }
        /* The floor, said once for both limits: one line, to be told no
         * with. Unless a line of this file has just gone through with no
         * room reported: then the sink that is full is not one this file's
         * lines go to -- two sinks, one of them down -- and a read a line
         * long for every line is sixty-four system calls where two bring
         * the same share. Never past the ring, which is this file's own
         * limit whatever the sinks say. */
        if (room == 0)
            room = went_through && ring_room ? LA_MIN(ring_room, TAILER_SHARE_MIN) : 1;
        size_t room_bytes = (size_t)room * mean_line_bytes(src);
        if (want > room_bytes)
            want = room_bytes;

        /* A file delivering what a stop owed is read to where the stop was
         * and no further: what lies past it was never wanted. */
        if (src->forget_position) {
            if (src->read_offset >= src->stop_at) {
                src->eof        = true;
                src->maybe_more = false;
                return consumed;
            }
            if ((uint64_t)want > src->stop_at - src->read_offset)
                want = (size_t)(src->stop_at - src->read_offset);
        }
        /* At shutdown, to where the file ended when the stop began: what
         * was written before it is sent now, what comes after waits for
         * the next start. */
        if (src->drain_capped) {
            if (src->read_offset >= src->drain_to) {
                src->eof        = true;
                src->maybe_more = false;
                return consumed;
            }
            if ((uint64_t)want > src->drain_to - src->read_offset)
                want = (size_t)(src->drain_to - src->read_offset);
        }

        /* The syscall alone. The copy into `pending` below is this agent's own
         * work rather than the kernel's, and belongs on the other side of the
         * line.
         *
         * errno is carried across the switch by hand: phase_switch reads the
         * clock, and clock_gettime is entitled to set errno whether or not it
         * fails. Reading errno after it -- which is what the EINTR check below
         * does -- is reading a value nothing promised, and the analyzer says
         * so. */
        /* The buffer every read goes through, made here rather than at
         * start: tailer_rest() returns it when nothing has been read for a
         * while, and a node where nothing is logging has no use for it. With
         * no memory for it the file waits, as it would on a full sink. */
        if (!t->chunk && !(t->chunk = malloc(t->read_chunk))) {
            *blocked = true;
            return consumed;
        }

        /* From a little before the position, for the bytes that were read
         * there: a file cut short in place and written again past the
         * position before this read is longer than the position, as if it
         * had only grown, and is told apart by what it holds. */
        size_t       g = src->guard_len;
        uint8_t      seen[SOURCE_GUARD];
        struct iovec iov[2] = { { seen, g }, { t->chunk, want } };
        phase_switch(PHASE_READ);
        ssize_t got = preadv(src->fd, g ? iov : iov + 1, g ? 2 : 1, (off_t)(src->read_offset - g));
        int     err = errno;
        phase_switch(PHASE_WATCHER);
        errno = err;
        if (got >= 0 && ((size_t)got < g || memcmp(seen, src->guard, g) != 0)) {
            restart_cut_file(t, src);
            continue;
        }
        ssize_t n = got < 0 ? got : got - (ssize_t)g;

        if (n < 0) {
            if (errno == EINTR)
                continue;
            metric_inc(tm(t, src, TM_READ_ERRORS));
            /* As far as this descriptor goes, this is the end. A file that
             * is still being written is asked again when it next changes,
             * and at every scan, which notices it has more than was read
             * when nothing more is written to it -- not at every pass of
             * the loop, which asked as often as the loop turned and said so
             * every time. Said once, until a read works.
             *
             * One that has been rotated away never changes again: left
             * unread and not at its end it is held open, its bytes on disk,
             * for the life of the process. It is closed at the position it
             * was read to, and a file that is still on the node then is
             * found by a later scan and read on from there. An earlier
             * instance's file never changes again either, once the next has
             * started; its end is where the next one's reading waits for it,
             * and this is that end. */
            src->maybe_more = false;
            src->eof        = true;
            if (src->retired || src->superseded)
                log_error("%s cannot be read to its end (%s); stopping at offset %llu",
                          src->path, strerror(errno), (unsigned long long)src->read_offset);
            else if (!src->read_failed)
                log_warn("read failed on %s: %s; trying again when it changes, and at every scan",
                         src->path, strerror(errno));
            src->read_failed = true;
            return consumed;
        }
        if (src->read_failed) {
            log_info("%s can be read again", src->path);
            src->read_failed = false;
        }
        if (n > 0)
            t->chunk_read = true;
        if (n == 0) {
            handle_eof(t, src);
            return consumed;
        }

        /* The chunk's lines are split where they were read, and only what did
         * not end in it -- the tail of a line, or a line begun in an earlier
         * read -- passes through the source's own buffer. So what a busy file
         * keeps between reads is the residue of a line, not a chunk: a copy
         * of every chunk, a read chunk or two per open file, is most of what
         * an agent would otherwise hold on a busy node. A line a sink refused
         * waits in that buffer with the rest of its chunk, and the buffer is
         * returned once it drains; only what the buffer cannot hold at all
         * is unread, the descriptor and the offset stepping back over it so
         * the next read brings it again. */
        size_t pos = 0;
        if (src->pending.len > 0) {
            /* A line begun earlier: complete it in the buffer, or when this
             * chunk has no newline either, keep gathering it there, where
             * split_lines cuts it at max_line_bytes like any other. */
            const char *nl = mem_find(t->chunk, '\n', (size_t)n);
            pos            = nl ? (size_t)(nl - t->chunk) + 1 : (size_t)n;
            if (buf_append(&src->pending, t->chunk, pos) != 0) {
                /* Out of memory: leave the read offset alone so these bytes
                 * are read again once there is room. */
                log_error("out of memory buffering %s", src->path);
                src->maybe_more = false;
                return consumed;
            }
        }

        uint64_t at = src->read_offset; /* of the chunk's first byte */
        src->eof    = false;
        guard_after(src, t->chunk, (size_t)n);
        consumed += (size_t)n;
        metric_add(tm(t, src, TM_BYTES), (uint64_t)n);

        if (pos > 0) {
            /* The buffer ends where the completed line does, and the offsets
             * process_pending records are taken from that end. */
            src->read_offset = at + pos;
            if (!process_pending(t, src)) {
                /* Refused: the line waits in the buffer, and the rest of the
                 * chunk joins it there. A sink that refuses is slow, and
                 * stepping back over the rest to read it again behind that
                 * sink doubled the reads under backpressure; the buffer is
                 * returned once it drains. What cannot be kept is unread. */
                src->read_offset = at + (uint64_t)n;
                if (buf_append(&src->pending, t->chunk + pos, (size_t)n - pos) != 0) {
                    log_error("out of memory buffering %s", src->path);
                    unread(src, (size_t)n - pos);
                }
                *blocked = true;
                return consumed;
            }
        }
        src->read_offset = at + (uint64_t)n;

        char who[SOURCE_DESCRIBE_MAX];
        log_debug("tailer: %s: read %zd byte(s), now at offset %llu",
                  source_describe(src, who, sizeof who), n, (unsigned long long)src->read_offset);

        size_t done;
        bool   ok   = split_lines(t, src, t->chunk + pos, (size_t)n - pos, at + pos, &done);
        size_t rest = (size_t)n - pos - done;
        /* What did not end in the chunk, or was refused and everything after
         * it, waits in the buffer. */
        if (rest > 0 && buf_append(&src->pending, t->chunk + pos + done, rest) != 0) {
            log_error("out of memory buffering %s", src->path);
            unread(src, rest);
            src->maybe_more = false;
            return consumed;
        }
        if (!ok) {
            *blocked = true;
            return consumed;
        }
        if (no_room && t->taken != taken)
            went_through = true;

        /* A read that came back with less than it was asked for stopped at
         * the end of the file. Asking again says the same with a read of
         * nothing and the size check that follows one -- two system calls,
         * for every line a container writes on its own, to learn what this
         * read already said. A file cut short in place is found, as it
         * always was, by the read that returns nothing: the next one. */
        if ((size_t)n < want) {
            src->eof        = true;
            src->maybe_more = false;
            return consumed;
        }
    }
}

/* Whether nothing more will ever be read from this file: it is closed, or
 * turned away, or rotated and read to its end. A rotated file that is still
 * being read is none of these -- the agent that starts next picks it up
 * where the position says, so what it has of an unfinished line is a line
 * whose rest is still in the file, exactly as for a live one. */
static bool going_away(const source *src)
{
    return src->fd < 0 || src->excluded || (src->retired && src->eof && !src->maybe_more);
}

/* Turned away by the input filter, which pauses a file rather than ending
 * it: its position is kept, and the reading resumes there when the filter
 * lets it back in. What it holds of a line or a record that has not ended
 * is read again then, whole, from that position -- which nothing emitted
 * has carried past its first byte -- rather than shipped cut short now,
 * with its rest a record of its own afterwards. */
static bool paused(const source *src)
{
    return src->excluded && !src->forget_position;
}

/* The fragments of lines that have not ended, each as the record it is.
 * The file is going away with an unterminated entry in it, and emitting
 * what there is loses less than discarding it -- cut short, unless the file
 * is finished: nothing will be written to it again, so its last line, which
 * a runtime writes as a partial one when the container's last output had no
 * newline, is all the line there will ever be, and whole.
 *
 * Each ends where its own last piece did: an end offset is a record's
 * identity -- the _id and the insertId are built from it -- and where the
 * file was read to is the end of its last line, on the other stream when
 * that line came after this fragment, and so another record's identity
 * already. The rest of what was read is settled once these and the group
 * are handed over (settle_owed). */
static bool flush_fragments(tailer *t, source *src)
{
    for (int pi = 0; pi < 2; pi++) {
        if (!src->partial_active[pi] || src->partial[pi].len == 0)
            continue;
        entry e = {
            .src          = src,
            .ts_ns        = src->partial_ts_ns[pi],
            .start_offset = src->partial_start[pi],
            .end_offset   = src->partial_end[pi],
            .stream       = pi ? LOG_STREAM_STDERR : LOG_STREAM_STDOUT,
            .msg          = src->partial[pi].p,
            .msg_len      = src->partial[pi].len,
            .truncated    = !src->finished || src->partial_truncated[pi],
            .reassembled  = true,
        };
        /* Open through the emit, as handle_line does: the entry carries the
         * fragment, so its own start must not bound what its acknowledgement
         * may settle, while the other stream's fragment still does. */
        t->closing_pi  = pi;
        t->closing_end = e.end_offset;
        bool taken     = deliver(t, src, &e);
        t->closing_pi  = -1;
        if (!taken)
            return false;
        src->partial_active[pi]    = false;
        src->partial_truncated[pi] = false;
        buf_reset(&src->partial[pi]);
        buf_shrink(&src->partial[pi], 2 * e.msg_len);
        /* Its bytes end where `pending` begins: on a live source at shutdown
         * the torn tail in `pending` is left to be re-read from the
         * checkpoint, and a position past it would checkpoint bytes nothing
         * ever shipped. */
        src->settle_owed = src->read_offset - src->pending.len;
    }
    return true;
}

bool tailer_flush(tailer *t, source *src)
{
    /* Bytes read with no newline after them. For a file that is going away the
     * newline is never coming, so emitting them truncated loses less than
     * holding them -- and holding them is worse than it sounds: the watcher
     * cannot close a source with anything left in `pending`, so the descriptor,
     * the inotify watch and the source itself would be kept for the life of the
     * process.
     *
     * Only for a file that is going away, though. watcher_flush() calls this on
     * every source at shutdown, including live ones, where the newline is
     * merely late: emitting there would cut a line in half across the restart,
     * shipping the first part now and the rest as its own record afterwards.
     * Left alone, the bytes are simply re-read from the checkpoint. The same
     * holds for an open group: a trace whose frames are not read yet. */
    if (going_away(src) && src->pending.len > 0) {
        /* Not only a torn tail: a line a sink refused waits here with the
         * rest of its chunk behind it, whole lines included, and an excluded
         * or closed file is never pumped again to split them. Complete
         * lines go out as themselves; what follows the last newline is the
         * residue. The tail of a line already cut at max_line_bytes is
         * consumed by the split and not emitted again. */
        if (!process_pending(t, src))
            return false;
        if (src->pending.len > 0 && !src->skipping && !paused(src)) {
            if (!handle_line(t, src, src->pending.p, src->pending.len,
                             src->read_offset - src->pending.len, src->read_offset, true))
                return false;
            buf_reset(&src->pending);
        }
    }
    if (going_away(src) && src->skipping && !paused(src)) {
        /* The rest of a line cut at max_line_bytes, thrown away as it was
         * read and settled by its newline -- which a file going away will
         * never have. Settled here, with whatever the fragments below leave
         * to settle, or the position rests at the cut and the file is owed
         * those bytes on every scan and after every restart. */
        src->skipping    = false;
        src->settle_owed = src->read_offset - src->pending.len;
    }

    /* On a live source at shutdown the fragments stay where the residue
     * does: no acknowledgement has carried the position past their first
     * byte (see emit_entry), so a restart re-reads the record whole.
     * Emitting them here would ship a truncated head now and the closing
     * fragment as a second record after the restart. */
    if (going_away(src) && !paused(src) && !flush_fragments(t, src))
        return false;
    /* No acknowledgement carries the position past a group's first line, so a
     * live file's group is read again whole after the restart, with whatever
     * the container wrote of it since. Shipped now, the head went out alone
     * and its frames as records of their own. */
    if (going_away(src) && !flush_group(t, src))
        return false;
    if (src->settle_owed) {
        if (!settle_discarded(src, src->settle_owed))
            return false;
        src->settle_owed = 0;
    }
    if (paused(src)) {
        /* Let go of only now: until the group above was handed over, the
         * fragments were what kept its acknowledgement from carrying the
         * position past them. */
        buf_reset(&src->pending);
        src->skipping = false;
        for (int pi = 0; pi < 2; pi++) {
            src->partial_active[pi]    = false;
            src->partial_truncated[pi] = false;
            buf_reset(&src->partial[pi]);
        }
    }
    return true;
}

bool tailer_emit_end(tailer *t, source *src, uint64_t instance, const pod_termination *end)
{
    char msg[192], code[16], sig[16], count[24];
    bool failed = end->exit_code != 0 || end->signal != 0;
    int  clen   = snprintf(code, sizeof(code), "%d", (int)end->exit_code);
    int  slen   = snprintf(sig, sizeof(sig), "%d", (int)end->signal);
    int  rlen   = snprintf(count, sizeof(count), "%llu", (unsigned long long)instance);
    int  mlen   = snprintf(msg, sizeof(msg), "container terminated%s%s (exit code %s%s%s, restart %s)",
                           end->reason[0] ? ": " : "", end->reason, code,
                           end->signal ? ", signal " : "", end->signal ? sig : "", count);
    if (mlen < 0 || (size_t)mlen >= sizeof(msg))
        mlen = (int)sizeof(msg) - 1;

    log_field f[5];
    uint32_t  n = 0;
#define FIELD(k, v, vlen) ((log_field){ (k), sizeof(k) - 1, (v), (uint32_t)(vlen) })
    f[n++] = FIELD("event", "container_terminated", sizeof("container_terminated") - 1);
    if (end->reason[0])
        f[n++] = FIELD("reason", end->reason, strlen(end->reason));
    f[n++] = FIELD("exit_code", code, clen);
    if (end->signal)
        f[n++] = FIELD("signal", sig, slen);
    f[n++] = FIELD("restart_count", count, rlen);
#undef FIELD

    entry e = {
        .src          = src,
        .ts_ns        = end->finished_s * UINT64_C(1000000000) + UINT64_C(999999999),
        .start_offset = src->read_offset,
        .end_offset   = src->read_offset + 1,
        .stream       = failed ? LOG_STREAM_STDERR : LOG_STREAM_STDOUT,
        .msg          = msg,
        .msg_len      = (size_t)mlen,
        .made         = true,
        .severity     = failed ? LOG_SEV_ERROR : LOG_SEV_INFO,
        .fields       = f,
        .field_count  = n,
    };
    return emit_entry(t, &e);
}

bool tailer_flush_eof(tailer *t, source *src)
{
    /* The group: it holds complete lines, so there is nothing a late write
     * could make more whole. A rotated file's torn residue in `pending` and
     * `partial` stays put: a write racing the rename can still complete it,
     * which is what the linger before tailer_flush() exists for. A finished
     * file's open fragments are its container's last line, which nothing
     * will complete: they go now, ahead of the next instance's lines, and
     * not cut. Into the group, should they continue it. */
    if (src->finished && !paused(src) && !flush_fragments(t, src))
        return false;
    if (!flush_group(t, src))
        return false;
    if (src->settle_owed) {
        if (!settle_discarded(src, src->settle_owed))
            return false;
        src->settle_owed = 0;
    }
    return true;
}
