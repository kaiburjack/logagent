#include "tailer.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "log.h"
#include "util.h"

bool tailer_init(tailer *t, size_t read_chunk, size_t max_line_bytes, size_t max_record_bytes,
                 tailer_emit_fn emit, void *emit_ud)
{
    memset(t, 0, sizeof(*t));
    t->read_chunk       = read_chunk;
    t->max_line_bytes   = max_line_bytes;
    t->max_record_bytes = max_record_bytes;
    t->emit             = emit;
    t->emit_ud          = emit_ud;

    t->chunk = malloc(read_chunk);
    if (!t->chunk)
        return false;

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
                                             "Failed read(2) calls.", KEYS, SOURCE_LABEL_COUNT);
    t->fam[TM_JOINED] =
        metrics_definev("logagent_multiline_joined_total", METRIC_COUNTER,
                        "Records assembled from more than one line.", KEYS, SOURCE_LABEL_COUNT);
    t->fam[TM_JOIN_LIMIT] =
        metrics_definev("logagent_multiline_cut_total", METRIC_COUNTER,
                        "Multiline groups closed by a size, line or time limit rather than by "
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
            t->workload_names[d][i] = NULL;
            t->workload[d].labels[i] = NULL;
        }
        t->workload[d].count = 0;
    }
}

void tailer_set_pod_meta(tailer *t, const pod_meta *meta,
                         const struct label_fallbacks *workload)
{
    t->meta = *meta;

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
    t->memo_src = NULL;
}

void tailer_set_workload_labels(tailer *t, bool on)
{
    t->workload_labels = on;
    t->memo_src        = NULL;
    for (unsigned i = 0; i < TM_COUNT; i++)
        t->memo[i] = on ? NULL : metrics_series(t->fam[i], NULL);
}

/* The series for one of this tailer's families, for the file `src` belongs to.
 * With the workload dimension off this is a plain array lookup; with it on it
 * is one too, except on the first line of each file. */
/* Takes a mutable source because it modifies one: resolving the application
 * name caches it. This used to say const and launder it through a uintptr_t at
 * the call below, which is a promise made in the signature and broken one line
 * later. */
static metric *tm(tailer *t, source *src, unsigned which)
{
    if (!t->workload_labels)
        return t->memo[which];

    source_resolve_workload(src, &t->meta, t->workload);

    if (t->memo_src != src || t->memo_ino != src->ino || t->memo_gen != src->workload_gen) {
        const char *values[SOURCE_LABEL_COUNT];
        source_label_values(src, values);
        for (unsigned i = 0; i < TM_COUNT; i++)
            t->memo[i] = metrics_seriesv(t->fam[i], values, SOURCE_LABEL_COUNT);
        t->memo_src = src;
        t->memo_ino = src->ino;
        t->memo_gen = src->workload_gen;
    }
    return t->memo[which];
}

void tailer_set_multiline(tailer *t, tailer_rule_fn fn, void *ud)
{
    t->rule    = fn;
    t->rule_ud = ud;
}

void tailer_free(tailer *t)
{
    workload_clear(t);
    free(t->chunk);
    t->chunk = NULL;
}

bool tailer_has_buffered(const source *src)
{
    return src->join_active || (src->partial_active && src->partial.len > 0) ||
           src->pending.len > 0;
}

/* Applies the record size cap and hands the result to the pipeline. */
static bool emit_entry(tailer *t, entry *e)
{
    if (e->msg_len > t->max_record_bytes) {
        e->msg_len   = t->max_record_bytes;
        e->truncated = true;
    }
    if (e->truncated)
        metric_inc(tm(t, e->src, TM_TRUNCATED));
    if (e->joined)
        metric_inc(tm(t, e->src, TM_JOINED));
    if (e->line_count == 0)
        e->line_count = 1;
    return t->emit(t->emit_ud, e);
}

/* ---------------------------------------------------------- multiline -- */

static const multiline_rule *rule_for(tailer *t, source *src)
{
    return t->rule ? t->rule(t->rule_ud, src) : NULL;
}

/* Emits the open group. On refusal the group is left exactly as it was, so the
 * caller can simply try again later. */
static bool flush_group(tailer *t, source *src)
{
    if (!src->join_active)
        return true;

    entry e = {
        .src         = src,
        .ts_ns       = src->join_ts_ns,
        .end_offset  = src->join_end_offset,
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
    return true;
}

static bool group_open(source *src, const entry *e)
{
    buf_reset(&src->joined);
    if (buf_append(&src->joined, e->msg, e->msg_len) != 0)
        return false;

    src->join_first_len   = e->msg_len;
    src->join_ts_ns       = e->ts_ns;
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

    if (buf_putc(&src->joined, '\n') != 0)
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

/* The multiline layer. Returns false to refuse the entry, which means the
 * caller must present exactly this entry again later; every path below either
 * completes or leaves the group untouched. */
static bool deliver(tailer *t, source *src, entry *e)
{
    const multiline_rule *r = rule_for(t, src);
    if (!multiline_active(r))
        return emit_entry(t, e);
    src->ml_rule = r;

    /* stdout and stderr are separate conversations and must never be spliced
     * into one entry. */
    if (src->join_active && src->join_stream != e->stream) {
        if (!flush_group(t, src))
            return false;
    }

    multiline_action act =
        multiline_classify(r, src->join_active ? src->joined.p : NULL, src->join_first_len,
                           e->msg, e->msg_len);

    if (act == ML_START) {
        if (!flush_group(t, src))
            return false;
        /* Out of memory here loses nothing: the group was already emitted and
         * the caller will re-present this line. */
        return group_open(src, e) ? true : emit_entry(t, e);
    }

    if (!src->join_active)
        return group_open(src, e) ? true : emit_entry(t, e);

    size_t   saved_len   = src->joined.len;
    uint32_t saved_lines = src->join_lines;
    uint64_t saved_end   = src->join_end_offset;
    bool     saved_trunc = src->join_truncated;
    bool     saved_reasm = src->join_reassembled;

    if (!group_append(t, src, e))
        return false;

    bool at_limit = (r->max_lines && src->join_lines >= r->max_lines) ||
                    (r->max_bytes && src->joined.len >= r->max_bytes);

    if (act == ML_END || at_limit) {
        if (at_limit && act != ML_END)
            metric_inc(tm(t, src, TM_JOIN_LIMIT));
        if (!flush_group(t, src)) {
            /* Undo the append so the refused line is presented again exactly
             * once. */
            src->joined.len       = saved_len;
            src->join_lines       = saved_lines;
            src->join_end_offset  = saved_end;
            src->join_truncated   = saved_trunc;
            src->join_reassembled = saved_reasm;
            return false;
        }
    }
    return true;
}

bool tailer_flush_expired(tailer *t, source *src, uint64_t now_ms)
{
    if (!src->join_active)
        return false;
    if (now_ms < src->join_deadline_ms)
        return true;

    if (!flush_group(t, src))
        return true; /* refused: the group survives and we try again */
    metric_inc(tm(t, src, TM_JOIN_LIMIT));
    return false;
}

/* --------------------------------------------------------------- lines -- */

/* Appends a fragment to the partial buffer, respecting the record size cap.
 * Returns false only on allocation failure. */
static bool partial_append(tailer *t, source *src, const char *msg, size_t len)
{
    if (src->partial.len >= t->max_record_bytes) {
        src->partial_truncated = true;
        return true;
    }
    size_t room = t->max_record_bytes - src->partial.len;
    if (len > room) {
        len                    = room;
        src->partial_truncated = true;
    }
    return buf_append(&src->partial, msg, len) == 0;
}

/* `cut` marks a line that the caller had to sever at the size limit, so the
 * record it produces is reported as truncated even though its message fits. */
static bool handle_line(tailer *t, source *src, const char *line, size_t len, uint64_t end_offset,
                        bool cut)
{
    metric_inc(tm(t, src, TM_LINES));

    entry e = { .src = src, .end_offset = end_offset, .truncated = cut };

    cri_line cl;
    if (!cri_parse(line, len, &cl)) {
        metric_inc(tm(t, src, TM_MALFORMED));
        /* Unparseable bytes are still somebody's log output. Ship them with
         * the current wall clock rather than dropping them on the floor. */
        e.ts_ns   = now_real_ns();
        e.stream  = LOG_STREAM_STDOUT;
        e.msg     = line;
        e.msg_len = len;
        return deliver(t, src, &e);
    }

    if (cl.partial) {
        if (!src->partial_active) {
            src->partial_active    = true;
            src->partial_ts_ns     = cl.ts_ns;
            src->partial_stream    = cl.stream;
            src->partial_truncated = false;
            buf_reset(&src->partial);
        }
        if (!partial_append(t, src, cl.msg, cl.msg_len))
            return false;
        return true; /* not an entry until the closing F line */
    }

    if (src->partial_active) {
        /* Closing fragment. Append it, but be ready to undo that: if the
         * pipeline refuses the record we will see this exact line again. */
        size_t saved_len       = src->partial.len;
        bool   saved_truncated = src->partial_truncated;

        if (!partial_append(t, src, cl.msg, cl.msg_len))
            return false;

        e.ts_ns       = src->partial_ts_ns;
        e.stream      = src->partial_stream;
        e.msg         = src->partial.p;
        e.msg_len     = src->partial.len;
        e.truncated   = src->partial_truncated || cut;
        e.reassembled = true;

        if (!deliver(t, src, &e)) {
            src->partial.len       = saved_len;
            src->partial_truncated = saved_truncated;
            return false;
        }
        src->partial_active    = false;
        src->partial_truncated = false;
        buf_reset(&src->partial);
        return true;
    }

    e.ts_ns   = cl.ts_ns;
    e.stream  = cl.stream;
    e.msg     = cl.msg;
    e.msg_len = cl.msg_len;
    return deliver(t, src, &e);
}

/* Converts buffered bytes into records. Returns false when emission was
 * refused, in which case nothing was consumed and the caller must stop. */
static bool process_pending(tailer *t, source *src)
{
    for (;;) {
        if (src->pending.len == 0)
            return true;

        const char *nl = memchr(src->pending.p, '\n', src->pending.len);
        if (!nl) {
            /* No newline yet. A line longer than the cap would otherwise grow
             * the buffer without bound, so cut it here and discard the rest of
             * the line when the newline eventually shows up. */
            if (!src->skipping && src->pending.len > t->max_line_bytes) {
                uint64_t end_offset =
                    src->read_offset - src->pending.len + t->max_line_bytes;
                if (!handle_line(t, src, src->pending.p, t->max_line_bytes, end_offset, true))
                    return false;
                src->skipping = true;
                buf_reset(&src->pending);
            } else if (src->skipping) {
                buf_reset(&src->pending);
            }
            return true;
        }

        size_t   line_len   = (size_t)(nl - src->pending.p);
        size_t   consumed   = line_len + 1;
        uint64_t end_offset = src->read_offset - src->pending.len + consumed;

        if (src->skipping) {
            src->skipping = false;
            buf_consume(&src->pending, consumed);
            continue;
        }

        if (!handle_line(t, src, src->pending.p, line_len, end_offset, false))
            return false;
        buf_consume(&src->pending, consumed);
    }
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

    if ((uint64_t)st.st_size < src->read_offset) {
        /* Someone truncated the file in place. Everything buffered belongs to
         * content that no longer exists. */
        log_info("file truncated, restarting from the beginning: %s", src->path);
        metric_inc(tm(t, src, TM_FILE_TRUNCATIONS));
        source_seek(src, 0);
    }
}

size_t tailer_pump(tailer *t, source *src, size_t budget, bool *blocked)
{
    size_t consumed = 0;
    *blocked        = false;

    for (;;) {
        if (!process_pending(t, src)) {
            *blocked = true;
            return consumed;
        }
        if (consumed >= budget || src->fd < 0)
            return consumed;

        size_t  want = LA_MIN(t->read_chunk, budget - consumed);
        ssize_t n    = read(src->fd, t->chunk, want);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            log_warn("read failed on %s: %s", src->path, strerror(errno));
            metric_inc(tm(t, src, TM_READ_ERRORS));
            src->maybe_more = false;
            return consumed;
        }
        if (n == 0) {
            handle_eof(t, src);
            return consumed;
        }

        if (buf_append(&src->pending, t->chunk, (size_t)n) != 0) {
            /* Out of memory: leave the read offset alone so these bytes are
             * read again once there is room. */
            log_error("out of memory buffering %s", src->path);
            if (lseek(src->fd, -(off_t)n, SEEK_CUR) < 0)
                log_error("lseek rollback failed on %s: %s", src->path, strerror(errno));
            src->maybe_more = false;
            return consumed;
        }

        src->read_offset += (uint64_t)n;
        src->eof = false;
        consumed += (size_t)n;
        metric_add(tm(t, src, TM_BYTES), (uint64_t)n);

        char who[SOURCE_DESCRIBE_MAX];
        log_debug("tailer: %s: read %zd byte(s), now at offset %llu",
                  source_describe(src, who, sizeof who), n, (unsigned long long)src->read_offset);
    }
}

bool tailer_flush(tailer *t, source *src)
{
    /* Bytes read with no newline after them. For a file that is going away the
     * newline is never coming, so emitting them truncated loses less than
     * holding them -- and holding them is worse than it sounds: the watcher
     * cannot close a source with anything left in `pending`, so the descriptor,
     * the inotify watch and the source itself would be kept for the life of the
     * process. */
    if (src->pending.len > 0) {
        if (src->skipping) {
            /* The tail of a line already emitted at max_line_bytes. */
            src->skipping = false;
            buf_reset(&src->pending);
        } else {
            if (!handle_line(t, src, src->pending.p, src->pending.len, src->read_offset, true))
                return false;
            buf_reset(&src->pending);
        }
    }

    if (src->partial_active && src->partial.len > 0) {
        /* The file is going away with an unterminated entry in it. Emitting
         * what we have loses less than discarding it. */
        entry e = {
            .src         = src,
            .ts_ns       = src->partial_ts_ns,
            .end_offset  = src->read_offset,
            .stream      = src->partial_stream,
            .msg         = src->partial.p,
            .msg_len     = src->partial.len,
            .truncated   = true,
            .reassembled = true,
        };
        if (!deliver(t, src, &e))
            return false;
        src->partial_active    = false;
        src->partial_truncated = false;
        buf_reset(&src->partial);
    }
    return flush_group(t, src);
}
