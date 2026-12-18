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
#include "text.h"
#include "util.h"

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
                break;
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

static metric *tm(tailer *t, source *src, unsigned which)
{
    if (!t->workload_labels)
        return t->memo[which];

    source_resolve_workload(src, &t->meta, t->workload, t->workload_cfg_gen);

    if (t->memo_src != src || t->memo_ino != src->ino || t->memo_gen != src->serial ||
        t->memo_epoch != metrics_epoch()) {
        memset(t->memo, 0, sizeof(t->memo));
        t->memo_src   = src;
        t->memo_ino   = src->ino;
        t->memo_gen   = src->serial;
        t->memo_epoch = metrics_epoch();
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

static bool emit_entry(tailer *t, entry *e)
{
    if (e->msg_len > t->max_record_bytes) {
        e->msg_len   = t->max_record_bytes;
        e->truncated = true;
        e->logfmt    = nullptr;
    }
    if (e->line_count == 0)
        e->line_count = 1;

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

    if (!t->emit(t->emit_ud, e))
        return false;
    if (e->truncated)
        metric_inc(tm(t, e->src, TM_TRUNCATED));
    if (e->joined)
        metric_inc(tm(t, e->src, TM_JOINED));
    return true;
}

static const multiline_rule *rule_for(tailer *t, source *src)
{
    return t->rule ? t->rule(t->rule_ud, src) : nullptr;
}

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
    buf_shrink(&src->joined, 2 * e.msg_len);
    return true;
}

static constexpr uint64_t JOIN_DEADLINE_PENDING = UINT64_MAX;

static void arm_group_timer(source *src)
{
    if (src->join_active && src->join_deadline_ms == JOIN_DEADLINE_PENDING)
        src->join_deadline_ms = now_mono_ms() + src->ml_rule->flush_timeout_ms;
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
    src->join_deadline_ms = JOIN_DEADLINE_PENDING;
    return true;
}

static bool group_append(tailer *t, source *src, const entry *e)
{
    size_t room = t->max_record_bytes > src->joined.len ? t->max_record_bytes - src->joined.len : 0;
    size_t len = e->msg_len;

    if (room <= 1) {
        src->join_truncated = true;
        len                 = 0;
    } else if (len + 1 > room) {
        len                 = room - 1;
        src->join_truncated = true;
    }

    if (room > 1 && buf_putc(&src->joined, '\n') != 0)
        return false;
    if (len && buf_append(&src->joined, e->msg, len) != 0)
        return false;

    src->join_end_offset = e->end_offset;
    src->join_lines++;
    src->join_truncated |= e->truncated;
    src->join_reassembled |= e->reassembled;
    src->join_deadline_ms = JOIN_DEADLINE_PENDING;
    return true;
}

static bool group_at_caps(const source *src, const multiline_rule *r)
{
    return (r->max_lines && src->join_lines >= r->max_lines) ||
           (r->max_bytes && src->joined.len >= r->max_bytes);
}

static bool group_open_capped(tailer *t, source *src, entry *e, const multiline_rule *r)
{
    if (!group_open(src, e))
        return emit_entry(t, e);
    if (group_at_caps(src, r) && !flush_group(t, src))
        src->join_deadline_ms = 0;
    return true;
}

static bool deliver(tailer *t, source *src, entry *e)
{
    const multiline_rule *r = rule_for(t, src);

    multiline_mode mode = r ? r->mode : ML_NONE;
    if (mode == ML_AUTO) {
        uint8_t *lock = &src->ml_auto[e->stream == LOG_STREAM_STDERR ? 1 : 0];
        if (*lock == 0 && !e->malformed && !(e->msg_len && e->msg[0] == '{')) {
            if (multiline_node_evidence(e->msg, e->msg_len))
                *lock = 2;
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
        // Istio startup messages can establish timestamp joining before the
        // first logfmt access line. Flush and emit it without changing the lock.
        logfmt_scan scan;
        if (mode == ML_TIMESTAMP && !e->malformed &&
            text_logfmt_record(e->msg, e->msg_len, &scan)) {
            if (!flush_group(t, src))
                return false;
            entry single = *e;
            single.logfmt = &scan;
            return emit_entry(t, &single);
        }
    }

    if (mode == ML_NONE || !multiline_active(r)) {
        if (src->join_active && !flush_group(t, src))
            return false;
        return emit_entry(t, e);
    }
    src->ml_rule = r;

    if (src->join_active && src->join_stream != e->stream) {
        if (!flush_group(t, src))
            return false;
    }

    const multiline_rule *use = r;
    multiline_rule        eff;
    if (mode != r->mode) {
        eff      = *r;
        eff.mode = mode;
        use      = &eff;
    }
    const char *first = src->join_active ? (src->joined.len ? src->joined.p : "") : nullptr;
    multiline_action act = multiline_classify(use, first, src->join_first_len, e->msg, e->msg_len);

    if (act == ML_START) {
        if (!flush_group(t, src))
            return false;
        return group_open_capped(t, src, e, r);
    }

    if (!src->join_active)
        return group_open_capped(t, src, e, r);

    if (group_at_caps(src, r)) {
        if (!flush_group(t, src))
            return false;
        return group_open_capped(t, src, e, r);
    }

    size_t limit = r->max_bytes ? LA_MIN(r->max_bytes, t->max_record_bytes) : t->max_record_bytes;
    if (src->joined.len + 1 + e->msg_len > limit) {
        bool joined = src->join_lines > 1;
        if (!flush_group(t, src))
            return false;
        if (joined)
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
            if (at_limit && act != ML_END)
                metric_inc(tm(t, src, TM_JOIN_LIMIT));
            return true;
        }
    }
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
    if (src->pending.len && mem_find(src->pending.p, '\n', src->pending.len))
        return true;
    if (src->fd >= 0 && !src->excluded && (src->maybe_more || !src->eof))
        return true;
    struct stat st;
    if (src->fd >= 0 && !src->excluded && !src->read_failed && fstat(src->fd, &st) == 0 &&
        (uint64_t)st.st_size > src->read_offset &&
        !(src->drain_capped && src->read_offset >= src->drain_to))
        return true;

    uint32_t lines      = src->join_lines;
    bool     file_ended = (src->retired || src->finished) && src->eof && !src->maybe_more;
    if (!flush_group(t, src))
        return true;
    if (lines > 1 && !file_ended)
        metric_inc(tm(t, src, TM_JOIN_LIMIT));
    return false;
}

static bool partial_append(tailer *t, source *src, int pi, const char *msg, size_t len)
{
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

static void count_line(tailer *t, source *src, bool malformed, size_t len)
{
    t->taken++;
    if (malformed)
        metric_inc(tm(t, src, TM_MALFORMED));

    src->line_bytes += len + 1;
    src->line_count++;
    if (src->line_count >= TAILER_MEAN_OVER) {
        src->line_bytes >>= 1;
        src->line_count >>= 1;
    }
}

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

static constexpr size_t RESUME_LOOKBACK = 16 * 1024 + 64;

void tailer_resume(source *src, bool recorded)
{
    uint64_t at = src->read_offset;
    if (at == 0 || src->fd < 0)
        return;
    size_t  want = at < RESUME_LOOKBACK ? (size_t)at : RESUME_LOOKBACK;
    size_t  pre  = at > want ? 1 : 0;
    char    window[RESUME_LOOKBACK + 1];
    ssize_t got  = pread(src->fd, window, want + pre, (off_t)(at - want - pre));
    if (got != (ssize_t)(want + pre)) {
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

static bool handle_line(tailer *t, source *src, const char *line, size_t len, uint64_t start,
                        uint64_t end_offset, bool cut)
{
    entry e = { .src = src, .start_offset = start, .end_offset = end_offset, .truncated = cut };

    cri_line cl;
    if (!cri_parse(line, len, &cl)) {
        e.ts_ns     = src->last_cri_ns ? src->last_cri_ns : now_real_ns();
        e.stream    = LOG_STREAM_STDOUT;
        e.msg       = line;
        e.msg_len   = len;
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
            if (!cl.msg_len && !cut) {
                if (!settle_discarded(src, end_offset))
                    return false;
                count_line(t, src, false, len);
                return true;
            }
            src->partial_active[pi]    = true;
            src->partial_ts_ns[pi]     = cl.ts_ns;
            src->partial_truncated[pi] = false;
            src->partial_start[pi]     = start;
            buf_reset(&src->partial[pi]);
        }
        src->partial_end[pi] = end_offset;
        if (!partial_append(t, src, pi, cl.msg, cl.msg_len))
            return false;
        src->partial_truncated[pi] |= cut;
        count_line(t, src, false, len);
        return true;
    }

    if (src->partial_active[pi]) {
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

static bool split_lines(tailer *t, source *src, const char *base, size_t len, uint64_t at,
                        size_t *done)
{
    uint64_t before = t->taken;
    size_t   off    = 0;
    bool     ok     = true;

    for (;;) {
        size_t remaining = len - off;
        if (remaining == 0)
            break;

        const char *p  = base + off;
        const char *nl = mem_find(p, '\n', remaining);
        if (!nl) {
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

        bool   cut  = line_len > t->max_line_bytes;
        size_t keep = cut ? t->max_line_bytes : line_len;
        if (!handle_line(t, src, p, keep, at + off, at + off + consumed, cut)) {
            ok = false;
            break;
        }
        off += consumed;
    }

    arm_group_timer(src);
    if (t->taken != before)
        metric_add(tm(t, src, TM_LINES), t->taken - before);
    *done = off;
    return ok;
}

static bool process_pending(tailer *t, source *src)
{
    size_t done;
    bool   ok = split_lines(t, src, src->pending.p, src->pending.len,
                            src->read_offset - src->pending.len, &done);
    if (done > 0)
        buf_consume(&src->pending, done);

    buf_shrink(&src->pending, PENDING_KEEP);

    return ok;
}

static void unread(source *src, size_t k)
{
    if (k == 0)
        return;
    src->read_offset -= k;
    src->guard_len = 0;
}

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

static void restart_cut_file(tailer *t, source *src)
{
    log_info("file truncated, restarting from the beginning: %s", src->path);
    metric_inc(tm(t, src, TM_FILE_TRUNCATIONS));
    source_seek(src, 0);
    src->cuts++;
}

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
    bool   went_through = false;
    *blocked            = false;

    for (;;) {
        if (!process_pending(t, src)) {
            *blocked = true;
            return consumed;
        }
        if (consumed >= budget || src->fd < 0)
            return consumed;

        size_t want = LA_MIN(t->read_chunk, budget - consumed);

        uint32_t held      = source_inflight(src);
        uint32_t ring_room = src->ring_max > held ? src->ring_max - held : 0;
        uint32_t room      = ring_room;
        bool     no_room = false;
        uint64_t taken   = t->taken;
        if (t->room) {
            uint32_t emit_room = t->room(t->room_ud);
            no_room            = emit_room == 0;
            if (emit_room < room)
                room = emit_room;
        }
        if (room == 0)
            room = went_through && ring_room ? LA_MIN(ring_room, TAILER_SHARE_MIN) : 1;
        size_t room_bytes = (size_t)room * mean_line_bytes(src);
        if (want > room_bytes)
            want = room_bytes;

        if (src->forget_position && read_to(src, src->stop_at, &want))
            return consumed;
        if (src->drain_capped && read_to(src, src->drain_to, &want))
            return consumed;

        if (!t->chunk && !(t->chunk = malloc(t->read_chunk))) {
            *blocked = true;
            return consumed;
        }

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

        size_t pos = 0;
        if (src->pending.len > 0) {
            const char *nl = mem_find(t->chunk, '\n', (size_t)n);
            pos            = nl ? (size_t)(nl - t->chunk) + 1 : (size_t)n;
            if (buf_append(&src->pending, t->chunk, pos) != 0) {
                log_error("out of memory buffering %s", src->path);
                src->maybe_more = false;
                return consumed;
            }
        }

        uint64_t at = src->read_offset;
        src->eof    = false;
        guard_after(src, t->chunk, (size_t)n);
        consumed += (size_t)n;
        metric_add(tm(t, src, TM_BYTES), (uint64_t)n);

        if (pos > 0) {
            src->read_offset = at + pos;
            if (!process_pending(t, src)) {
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

        if ((size_t)n < want) {
            src->eof        = true;
            src->maybe_more = false;
            return consumed;
        }
    }
}

static bool going_away(const source *src)
{
    return src->fd < 0 || src->excluded || (src->retired && src->eof && !src->maybe_more);
}

static bool paused(const source *src)
{
    return src->excluded && !src->forget_position;
}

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
        arm_group_timer(src);
        src->settle_owed = src->read_offset - src->pending.len;
    }
    return true;
}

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
    if (going_away(src) && src->pending.len > 0) {
        if (!process_pending(t, src))
            return false;
        if (src->pending.len > 0 && !src->skipping && !paused(src)) {
            if (!handle_line(t, src, src->pending.p, src->pending.len,
                             src->read_offset - src->pending.len, src->read_offset, true))
                return false;
            arm_group_timer(src);
            metric_inc(tm(t, src, TM_LINES));
            buf_reset(&src->pending);
        }
    }
    if (going_away(src) && src->skipping && !paused(src)) {
        src->skipping    = false;
        src->settle_owed = src->read_offset - src->pending.len;
    }

    if (going_away(src) && !paused(src) && !flush_fragments(t, src))
        return false;
    if (going_away(src) && !flush_group(t, src))
        return false;
    if (!settle(src))
        return false;
    if (paused(src)) {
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
    if (src->finished && !paused(src) && !flush_fragments(t, src))
        return false;
    if (!flush_group(t, src))
        return false;
    return settle(src);
}
