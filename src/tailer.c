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

/* How large a source's empty pending buffer may stay. It normally holds a
 * line's residue; more means a chunk behind a refusing sink, or a huge line. */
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

    /* Series are made by tailer_set_workload_labels(); doing it here too
     * would leave an unlabelled zero series when labels are wanted. */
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

/* One family's series for `src`'s file: an array lookup, except on a file's
 * first line with workload labels on. `src` is not const: resolving the
 * application caches it there. */
static metric *tm(tailer *t, source *src, unsigned which)
{
    if (!t->workload_labels)
        return t->memo[which];

    source_resolve_workload(src, &t->meta, t->workload, t->workload_cfg_gen);

    /* The memo is for the file in hand; on a change it refills from the
     * file's own table as series are asked for, since lines of different
     * containers interleave and label lookups are costly. */
    if (t->memo_src != src || t->memo_ino != src->ino || t->memo_gen != src->serial ||
        t->memo_epoch != metrics_epoch()) {
        memset(t->memo, 0, sizeof(t->memo));
        t->memo_src   = src;
        t->memo_ino   = src->ino;
        t->memo_gen   = src->serial;
        t->memo_epoch = metrics_epoch();
        /* All series are made on a file's first line, so unused ones exist
         * at zero. */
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

    /* How far this entry's acknowledgement may move the checkpoint. An open
     * fragment (consumed, not shipped) holds it at the fragment's first byte,
     * or a restart would lose its record's head. One that opened inside the
     * entry (a group the other stream crossed) holds it at the entry's start,
     * so a restart re-reads the group whole rather than its tail alone.
     *
     * The entry that closes a fragment is not held back by it (closing_pi).
     * The fragment stays open until then because delivery may first flush a
     * group that ended earlier and shipped none of it. Groups close on a
     * stream switch; partials stay open across one, as runtimes interleave. */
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

    /* Counted once taken: a refused entry comes again, and counting earlier
     * would climb for as long as backpressure lasts. */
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
    /* Keep room for twice this group: a one-off giant trace must not pin
     * its capacity for the life of the file. */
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

    /* The separator counts against the room too, or a full group would still
     * grow a byte per line, up to the rule's own caps (as much as 64 MiB). */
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

static bool group_at_caps(const source *src, const multiline_rule *r)
{
    return (r->max_lines && src->join_lines >= r->max_lines) ||
           (r->max_bytes && src->joined.len >= r->max_bytes);
}

/* Opens a group on this entry with the caps applied from its first line:
 * max_lines of one, or a first line at max_bytes, closes it at once (the
 * append check never sees a group of one). That is no cut, so no counter
 * moves. A refused flush leaves the group open for the timer or the next
 * line; this line is consumed either way. */
static bool group_open_capped(tailer *t, source *src, entry *e, const multiline_rule *r)
{
    if (!group_open(src, e))
        return emit_entry(t, e);
    /* Refused: due at once, so the timer retries on its next pass. */
    if (group_at_caps(src, r) && !flush_group(t, src))
        src->join_deadline_ms = 0;
    return true;
}

/* The multiline layer. False refuses the entry, which the caller presents
 * again later; every path completes or leaves the group untouched. */
static bool deliver(tailer *t, source *src, entry *e)
{
    const multiline_rule *r = rule_for(t, src);

    /* ML_AUTO's lock is per file and stream, not on the rule, which every
     * matching file shares. */
    multiline_mode mode = r ? r->mode : ML_NONE;
    if (mode == ML_AUTO) {
        uint8_t *lock = &src->ml_auto[e->stream == LOG_STREAM_STDERR ? 1 : 0];
        /* A leading brace matches no test below; skipping it spares a JSON
         * container, which never locks, every test on every line. */
        if (*lock == 0 && !e->malformed && !(e->msg_len && e->msg[0] == '{')) {
            /* Node first: a pino head starts with a bracketed clock, which the
             * timestamp test also accepts. */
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
        /* A reload can turn joining off with a group open. Flush it first, or
         * this later line's acknowledgement moves the checkpoint past it. */
        if (src->join_active && !flush_group(t, src))
            return false;
        return emit_entry(t, e);
    }
    src->ml_rule = r;

    /* stdout and stderr are never joined into one entry. */
    if (src->join_active && src->join_stream != e->stream) {
        if (!flush_group(t, src))
            return false;
    }

    /* A copy only for ML_AUTO's resolved mode; this runs per line. */
    const multiline_rule *use = r;
    multiline_rule        eff;
    if (mode != r->mode) {
        eff      = *r;
        eff.mode = mode;
        use      = &eff;
    }
    /* An open group with an empty first line may have no buffer; it is still
     * open, and lines are classified against "". */
    const char *first = src->join_active ? (src->joined.len ? src->joined.p : "") : nullptr;
    multiline_action act = multiline_classify(use, first, src->join_first_len, e->msg, e->msg_len);

    if (act == ML_START) {
        if (!flush_group(t, src))
            return false;
        /* Out of memory here loses nothing: the line comes again. */
        return group_open_capped(t, src, e, r);
    }

    if (!src->join_active)
        return group_open_capped(t, src, e, r);

    /* At its caps: its closing flush was refused when it opened. It ships
     * first, and this line opens the next group. */
    if (group_at_caps(src, r)) {
        if (!flush_group(t, src))
            return false;
        return group_open_capped(t, src, e, r);
    }

    /* A line that would pass input.max_record_bytes opens the next group,
     * rather than being cut along with every line after it. */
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

    if (group_append(t, src, e)) {
        bool at_limit = group_at_caps(src, r);
        if (act != ML_END && !at_limit)
            return true;
        if (flush_group(t, src)) {
            /* Count the limit only after the flush succeeds. A refused
             * flush restores the state below, and the line comes back. */
            if (at_limit && act != ML_END)
                metric_inc(tm(t, src, TM_JOIN_LIMIT));
            return true;
        }
    }
    /* The append or the flush failed. Undo the append so that the line is
     * presented again exactly once. A failed append can leave its separator
     * behind, and each retry would add another one. */
    src->joined.len       = saved_len;
    src->join_lines       = saved_lines;
    src->join_end_offset  = saved_end;
    src->join_truncated   = saved_trunc;
    src->join_reassembled = saved_reasm;
    src->join_deadline_ms = saved_dl;
    return false;
}

bool tailer_flush_expired(tailer *t, source *src, uint64_t now_ms)
{
    if (!src->join_active)
        return false;
    if (now_ms < src->join_deadline_ms)
        return true;
    /* A complete line waiting in `pending` was refused by a full sink; the
     * container did not go quiet. Wait for it to end or extend the group, or
     * the timeout would split the group or count it cut. */
    if (src->pending.len && mem_find(src->pending.p, '\n', src->pending.len))
        return true;
    /* Likewise lines still in the file, written while the loop stalled (a
     * resolver outage, a paused VM): the pass reads them next. */
    if (src->fd >= 0 && !src->excluded && (src->maybe_more || !src->eof))
        return true;
    /* And lines no inotify event announced yet (this pass runs first, so a
     * stalled callback leaves them unflagged): the file is longer than what
     * was read. Not past where a stop's reading ends. */
    struct stat st;
    if (src->fd >= 0 && !src->excluded && !src->read_failed && fstat(src->fd, &st) == 0 &&
        (uint64_t)st.st_size > src->read_offset &&
        !(src->drain_capped && src->read_offset >= src->drain_to))
        return true;

    /* A cut is a join the timeout ended. A one-line group severs nothing; a
     * drained file that rotated or finished has its group closed by the
     * watcher at the drain, so here that emission was only refused. */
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
    /* A cut record is its head only. Text glued on past the gap could miss
     * redaction: the gap may hold what redaction keys on (a key name, a
     * scheme, a token's start), leaving the secret after it in plain text. */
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

/* One physical line taken for good. Counted here, not on entry, since a
 * refused line comes again. */
static void count_line(tailer *t, source *src, bool malformed, size_t len)
{
    t->taken++;
    metric_inc(tm(t, src, TM_LINES));
    if (malformed)
        metric_inc(tm(t, src, TM_MALFORMED));

    /* Halved every TAILER_MEAN_OVER lines, so the mean follows what the
     * container logs now: too small a mean means more reads, too large reads
     * more than there is room for. */
    src->line_bytes += len + 1; /* the newline it arrived with */
    src->line_count++;
    if (src->line_count >= TAILER_MEAN_OVER) {
        src->line_bytes >>= 1;
        src->line_count >>= 1;
    }
}

/* A line's recent cost, for sizing reads: 256 with no data yet, at least 16
 * so a file of empty lines cannot shrink reads to nothing. */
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

/* How far a resume looks back for the line before its position: the longest
 * line a runtime writes (containerd and CRI-O split at 16 KiB) plus prefix.
 * Past that, a following line without a time of its own takes the clock's. */
static constexpr size_t RESUME_LOOKBACK = 16 * 1024 + 64;

void tailer_resume(source *src, bool recorded)
{
    uint64_t at = src->read_offset;
    if (at == 0 || src->fd < 0)
        return;
    /* Plus the byte before, to see whether the window starts a line. */
    size_t  want = at < RESUME_LOOKBACK ? (size_t)at : RESUME_LOOKBACK;
    size_t  pre  = at > want ? 1 : 0;
    char    window[RESUME_LOOKBACK + 1];
    ssize_t got  = pread(src->fd, window, want + pre, (off_t)(at - want - pre));
    if (got != (ssize_t)(want + pre)) {
        /* Shorter than the position: cut, and the next read restarts it.
         * Otherwise warn: the position may be inside a line, whose rest is
         * then sent as a record of its own. */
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

    /* The nearest line with a time: the one the position is in or ends, then
     * back. A line starts after a newline or at the file's first byte. */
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

/* Delivers `e`, the record built from one stream's fragments, and clears
 * those fragments. Returns false if the pipeline refuses the record.
 *
 * t->closing_pi marks the stream for emit_entry during the delivery. The
 * record contains the fragment, so the fragment's start must not hold the
 * checkpoint back for this record. It still holds the checkpoint back for a
 * group on the other stream that the delivery flushes. The other stream's
 * fragment also still holds it back. */
static bool deliver_fragment(tailer *t, source *src, int pi, entry *e)
{
    t->closing_pi  = pi;
    t->closing_end = e->end_offset;
    bool taken     = deliver(t, src, e);
    t->closing_pi  = -1;
    if (!taken)
        return false;
    src->partial_active[pi]    = false;
    src->partial_truncated[pi] = false;
    buf_reset(&src->partial[pi]);
    buf_shrink(&src->partial[pi], 2 * e->msg_len);
    return true;
}

/* One physical line, `len` bytes at `line`, from file offset `start` and
 * consumed to `end_offset` (its newline, or the cut). `cut`: it is the head
 * of a longer line. */
static bool handle_line(tailer *t, source *src, const char *line, size_t len, uint64_t start,
                        uint64_t end_offset, bool cut)
{
    entry e = { .src = src, .start_offset = start, .end_offset = end_offset, .truncated = cut };

    cri_line cl;
    if (!cri_parse(line, len, &cl)) {
        /* Unparseable bytes are still log output, and are shipped. They take
         * the time of the file's last line with one: close to when written,
         * and the same however late or often the file is read, so a replay
         * dedupes downstream. The clock only if no line had a time yet. */
        e.ts_ns     = src->last_cri_ns ? src->last_cri_ns : now_real_ns();
        e.stream    = LOG_STREAM_STDOUT;
        e.msg       = line;
        e.msg_len   = len;
        /* Marked, so ML_AUTO never locks on runtime-written bytes (usually a
         * CRI clock). */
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
        /* A cut fragment ends the record's text: what follows in the file did
         * not follow the head. The flag lasts until the emit. */
        src->partial_truncated[pi] |= cut;
        count_line(t, src, false, len);
        return true; /* not an entry until the closing F line */
    }

    if (src->partial_active[pi]) {
        /* Closing fragment. Undone if refused: the line comes again. */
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
        if (!deliver_fragment(t, src, pi, &e)) {
            src->partial[pi].len       = saved_len;
            src->partial_truncated[pi] = saved_truncated;
            return false;
        }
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

/* Settles read bytes that will never be an entry: the rest of a line cut at
 * max_line_bytes. Otherwise, if nothing follows, the position rests mid-line:
 * a restart reads the rest as lines of its own, and a rotated file looks
 * undelivered on every scan. A slot tracked and acknowledged at once keeps
 * this in order behind the record before it. False when the ring is full;
 * the caller comes back. An open fragment or group holds the position back,
 * as for an entry: it may hold the cut line's head. */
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

/* Turns base[0..len) into records: every complete line, and the cut of an
 * over-long one. `at` is the file offset of base[0]. False when emission was
 * refused; the caller must stop. *done is the first byte not consumed (an
 * unended line, the refused one, or len). A cursor, since per-line
 * buf_consume is quadratic in the chunk size on the hottest loop. Nothing
 * keeps a pointer into the span (emit is synchronous, record_new copies), so
 * it can be the read chunk itself. */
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
            /* No newline yet: cut a line over the cap now and discard its
             * rest when the newline comes, so the buffer stays bounded. */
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

        /* Over the cap but whole: the head is the entry, ending where the
         * line ends, as if its newline had come in a later read. */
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

/* Turns the source's buffer into records (a line completed by the latest
 * read, or what a refused line left). False when refused; the caller stops. */
static bool process_pending(tailer *t, source *src)
{
    size_t done;
    bool   ok = split_lines(t, src, src->pending.p, src->pending.len,
                            src->read_offset - src->pending.len, &done);
    if (done > 0)
        buf_consume(&src->pending, done);

    /* Return a buffer grown past a line's residue as soon as it empties. */
    buf_shrink(&src->pending, PENDING_KEEP);

    return ok;
}

/* Steps back over the last k bytes read, so the next read brings them again:
 * what cannot be held now counts as unread. */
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

/* The file was cut in place: read it from its start, and drop all buffered
 * state of the old content. */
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

/* Limits a read so that it stops at `end`. Returns true, and marks the file
 * as read to its end, if the read offset is already at `end`. Otherwise
 * shortens *want so that the read does not go past `end`. */
static bool read_to(source *src, uint64_t end, size_t *want)
{
    if (src->read_offset >= end) {
        src->eof        = true;
        src->maybe_more = false;
        return true;
    }
    if ((uint64_t)*want > end - src->read_offset)
        *want = (size_t)(end - src->read_offset);
    return false;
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

        /* And no more than this file has room to emit. A refused line leaves
         * the rest of its chunk in the source's buffer (re-reading it would
         * double reads behind a slow sink): a chunk per backed-up file, six
         * megabytes for a hundred files at the default read_chunk. A read
         * sized to the ring's free room has a place for every line instead.
         *
         * No room still reads one line: the refusal is how the pipeline
         * learns reading stopped and tells sinks to flush. Not reading left
         * batches waiting out their timeout ("loki flushes when reading
         * stalls" in the integration suite; 44x slower). */
        uint32_t held      = source_inflight(src);
        uint32_t ring_room = src->ring_max > held ? src->ring_max - held : 0;
        uint32_t room      = ring_room;
        /* The other limit is a full sink queue, shared by all files: behind a
         * slow sink every ring has room and every file is refused anyway. */
        bool     no_room = false;
        uint64_t taken   = t->taken;
        if (t->room) {
            uint32_t emit_room = t->room(t->room_ud);
            no_room            = emit_room == 0;
            if (emit_room < room)
                room = emit_room;
        }
        /* The floor for both: one line, to be refused with. But if a line of
         * this file just went through with no room reported, the full sink is
         * not this file's (two sinks, one down): read a share rather than a
         * system call per line, never past the ring. */
        if (room == 0)
            room = went_through && ring_room ? LA_MIN(ring_room, TAILER_SHARE_MIN) : 1;
        size_t room_bytes = (size_t)room * mean_line_bytes(src);
        if (want > room_bytes)
            want = room_bytes;

        /* A file delivering what a stop left is read to the stop only. */
        if (src->forget_position && read_to(src, src->stop_at, &want))
            return consumed;
        /* At shutdown, to where the file ended when the stop began; later
         * lines wait for the next start. */
        if (src->drain_capped && read_to(src, src->drain_to, &want))
            return consumed;

        /* The read buffer is made here, as tailer_rest() frees it when idle.
         * Without memory the file waits, as on a full sink. */
        if (!t->chunk && !(t->chunk = malloc(t->read_chunk))) {
            *blocked = true;
            return consumed;
        }

        /* Read from just before the position to recheck the guard: a file
         * cut in place and rewritten past the position looks merely grown. */
        size_t       g = src->guard_len;
        uint8_t      seen[SOURCE_GUARD];
        struct iovec iov[2] = { { seen, g }, { t->chunk, want } };
        /* Only the syscall counts as PHASE_READ. errno is saved across the
         * switch, since clock_gettime inside it may set errno. */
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
            /* Treat it as the end. A live file is retried when it changes and
             * at every scan, not every loop pass; logged once until a read
             * works. A rotated or superseded file never changes again, so it
             * is closed at this offset rather than held open forever (a later
             * scan finds it if it is still there); for a superseded file this
             * is the end the next instance waits for. */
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

        /* Lines are split in the chunk; only what did not end in it (a line's
         * tail, or a line begun earlier) goes through the source's buffer, so
         * a busy file keeps a line's residue between reads, not a chunk. A
         * refused line waits there with the rest of its chunk; only what the
         * buffer cannot hold is unread. */
        size_t pos = 0;
        if (src->pending.len > 0) {
            /* A line begun earlier: complete or extend it in the buffer;
             * split_lines cuts it at max_line_bytes. */
            const char *nl = mem_find(t->chunk, '\n', (size_t)n);
            pos            = nl ? (size_t)(nl - t->chunk) + 1 : (size_t)n;
            if (buf_append(&src->pending, t->chunk, pos) != 0) {
                /* Out of memory: the offset stays, so these are read again. */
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
            /* process_pending takes offsets from where the buffer ends. */
            src->read_offset = at + pos;
            if (!process_pending(t, src)) {
                /* Refused: the rest of the chunk joins the line in the buffer.
                 * What cannot be kept is unread. */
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
        /* An unended line, or a refused one and all after it, waits there. */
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

        /* A short read reached end of file; asking again would cost two
         * system calls per line. A cut file is found by the next read. */
        if ((size_t)n < want) {
            src->eof        = true;
            src->maybe_more = false;
            return consumed;
        }
    }
}

/* Whether nothing more will be read from this file: closed, excluded, or
 * rotated and read to its end. A rotated file still being read is not: the
 * next agent continues from the position, as for a live file. */
static bool going_away(const source *src)
{
    return src->fd < 0 || src->excluded || (src->retired && src->eof && !src->maybe_more);
}

/* Excluded by the input filter, which pauses a file: the position is kept,
 * and reading resumes there if the filter lets it back in. Unfinished lines
 * and records are then re-read whole rather than shipped cut now. */
static bool paused(const source *src)
{
    return src->excluded && !src->forget_position;
}

/* Emits each open fragment as a record, as the file is going away: marked
 * cut, unless the file is finished and the fragment is its last line,
 * whole. Each ends at its own last piece: the end offset is the record's
 * identity (_id, insertId), and the read offset may be another record's.
 * The rest is settled after these and the group are handed over
 * (settle_owed). */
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
        if (!deliver_fragment(t, src, pi, &e))
            return false;
        /* Settle only up to `pending`: a torn tail there is left to be read
         * again, and settling past it would record bytes never shipped. */
        src->settle_owed = src->read_offset - src->pending.len;
    }
    return true;
}

/* Acknowledges the bytes read up to the offset in settle_owed, if one is
 * set. These bytes will never be part of an entry. flush_fragments() and a
 * cut line set the offset. Returns false if the in-flight ring has no room. */
static bool settle(source *src)
{
    if (src->settle_owed) {
        if (!settle_discarded(src, src->settle_owed))
            return false;
        src->settle_owed = 0;
    }
    return true;
}

bool tailer_flush(tailer *t, source *src)
{
    /* Bytes with no newline after them. For a file going away the newline
     * never comes, so they are emitted truncated; held, they would also keep
     * the source open for good (the watcher cannot close one with `pending`).
     *
     * Not for a live file: watcher_flush() calls this on every source at
     * shutdown, and emitting would split a merely late line across the
     * restart. Left alone it is re-read from the checkpoint; so is an open
     * group. */
    if (going_away(src) && src->pending.len > 0) {
        /* A refused line may wait here with whole lines behind it, and this
         * file is not pumped again: split them out first, then the residue.
         * The tail of a line already cut is consumed by the split. */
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
        /* The dropped rest of a cut line is settled by its newline, which
         * will not come: settle it here, or the position stays at the cut
         * and the file looks undelivered on every scan and restart. */
        src->skipping    = false;
        src->settle_owed = src->read_offset - src->pending.len;
    }

    /* A live source keeps its fragments at shutdown: no acknowledgement has
     * passed their first byte (emit_entry), so a restart re-reads the record
     * whole instead of shipping it in two parts. */
    if (going_away(src) && !paused(src) && !flush_fragments(t, src))
        return false;
    /* Likewise a live file's group is re-read whole after the restart. */
    if (going_away(src) && !flush_group(t, src))
        return false;
    if (!settle(src))
        return false;
    if (paused(src)) {
        /* Released only now: until the group was handed over, the fragments
         * kept its acknowledgement from moving the position past them. */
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
    /* The group holds complete lines, so a late write cannot change it. A
     * rotated file's residue in `pending` and `partial` stays, as a write
     * racing the rename may complete it (the linger before tailer_flush()).
     * A finished file's fragments are its last line: they go now, whole,
     * ahead of the next instance, into the group if they continue it. */
    if (src->finished && !paused(src) && !flush_fragments(t, src))
        return false;
    if (!flush_group(t, src))
        return false;
    return settle(src);
}
