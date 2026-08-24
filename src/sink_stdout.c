/* sink_stdout.c -- newline-delimited JSON to stdout or a file.
 *
 * The development and test destination: it exercises the whole pipeline
 * (discovery, tailing, CRI parsing, routing, acknowledgement, checkpointing)
 * without any network, and its output is exactly what the integration harness
 * asserts against.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "sink.h"
#include "util.h"

/* How many records one tick will write before returning to the event loop, so
 * a large backlog cannot starve the sockets and timers. */
#define STDOUT_SINK_BATCH 1000

typedef struct {
    sink  base;
    FILE *out;
    bool  own_file;
    buf   line;
} stdout_sink;

static int append_field(buf *b, const char *key, const char *value)
{
    if (!value)
        return 0;
    if (buf_puts_lit(b, ",\"") != 0 || buf_puts(b, key) != 0 || buf_puts_lit(b, "\":\"") != 0)
        return -1;
    if (buf_append_json_escaped(b, value, strlen(value)) != 0)
        return -1;
    return buf_putc(b, '"');
}

static int format_record(buf *b, const record *r)
{
    char   ts[32];
    size_t ts_len = rfc3339_format(r->ts_ns, ts, sizeof(ts));

    buf_reset(b);
    if (buf_puts_lit(b, "{\"ts\":\"") != 0 || buf_append(b, ts, ts_len) != 0)
        return -1;
    if (buf_puts_lit(b, "\",\"stream\":\"") != 0 || buf_puts(b, log_stream_name(r->stream)) != 0 ||
        buf_putc(b, '"') != 0)
        return -1;

    if (append_field(b, "namespace", r->src->pod.namespace_) != 0 ||
        append_field(b, "pod", r->src->pod.pod) != 0 ||
        append_field(b, "container", r->src->pod.container) != 0 ||
        append_field(b, "pod_uid", r->src->pod.pod_uid) != 0 ||
        append_field(b, WORKLOAD_KEYS[WL_APP], r->src->workload[WL_APP]) != 0 ||
        append_field(b, WORKLOAD_KEYS[WL_INSTANCE], r->src->workload[WL_INSTANCE]) != 0 ||
        append_field(b, WORKLOAD_KEYS[WL_COMPONENT], r->src->workload[WL_COMPONENT]) != 0)
        return -1;

    if (r->severity != LOG_SEV_UNKNOWN &&
        append_field(b, "severity", log_severity_name(r->severity)) != 0)
        return -1;

    /* Only emitted when true: these are rare and the common line stays small. */
    if (r->truncated && buf_puts_lit(b, ",\"truncated\":true") != 0)
        return -1;
    if (r->reassembled && buf_puts_lit(b, ",\"reassembled\":true") != 0)
        return -1;
    if (r->joined && buf_printf(b, ",\"joined\":true,\"lines\":%u", r->line_count) != 0)
        return -1;

    if (r->field_count) {
        if (buf_puts_lit(b, ",\"fields\":{") != 0)
            return -1;

        record_field_iter it;
        log_field         f;
        bool              first = true;
        for (record_fields_begin(r, &it); record_field_next(&it, &f);) {
            if (!first && buf_putc(b, ',') != 0)
                return -1;
            first = false;
            if (buf_putc(b, '"') != 0 || buf_append_json_escaped(b, f.key, f.key_len) != 0 ||
                buf_puts_lit(b, "\":\"") != 0 ||
                buf_append_json_escaped(b, f.val, f.val_len) != 0 || buf_putc(b, '"') != 0)
                return -1;
        }
        if (buf_putc(b, '}') != 0)
            return -1;
    }

    if (buf_puts_lit(b, ",\"message\":\"") != 0)
        return -1;
    if (buf_append_json_escaped(b, r->msg, r->msg_len) != 0)
        return -1;
    return buf_puts_lit(b, "\"}\n");
}

static bool stdout_tick(sink *s, uint64_t now_ms)
{
    stdout_sink *ss = (stdout_sink *)s;
    (void)now_ms;

    unsigned written = 0;
    unsigned flushed = 0; /* the fwrite-successful subset of `written` */
    for (; written < STDOUT_SINK_BATCH; written++) {
        record *r = rqueue_pop(&s->q);
        if (!r)
            break;

        if (format_record(&ss->line, r) != 0) {
            metric_inc(s->m.errors);
            metric_inc(s->m.dropped);
            record_release(r);
            continue;
        }
        if (fwrite(ss->line.p, 1, ss->line.len, ss->out) != ss->line.len) {
            /* Nothing useful to retry against a broken stdout, and holding the
             * record would stall the checkpoint forever. */
            log_warn("sink %s: write failed: %s", s->name, strerror(errno));
            metric_inc(s->m.errors);
            metric_inc(s->m.dropped);
        } else {
            metric_inc(s->m.sent);
            flushed++;
        }
        record_release(r);
    }

    /* fwrite only reached stdio's buffer; this is the write. Its failure was
     * being discarded, so a full disk or a closed pipe was reported as records
     * sent. They are already released by now -- holding them to re-flush would
     * stall the checkpoint behind an output that is not coming back -- so the
     * honest thing is to correct the count and say so. */
    if (written && fflush(ss->out) != 0) {
        log_warn("sink %s: flush failed after %u record(s): %s", s->name, written,
                 strerror(errno));
        metric_inc(s->m.errors);
        /* Only the records counted sent were riding on this flush; the rest
         * were counted dropped at their own fwrite already. */
        metric_add(s->m.dropped, flushed);
        metric_sub(s->m.sent, flushed);
        clearerr(ss->out);
    }

    return !rqueue_empty(&s->q);
}

static void stdout_destroy(sink *s)
{
    stdout_sink *ss = (stdout_sink *)s;
    if (ss->out) {
        if (fflush(ss->out) != 0)
            log_warn("sink %s: final flush failed: %s", s->name, strerror(errno));
        if (ss->own_file)
            fclose(ss->out);
    }
    buf_free(&ss->line);
    free(ss);
}

static int stdout_local_fd(const sink *s)
{
    return fileno(((const stdout_sink *)s)->out);
}

static const sink_vtable STDOUT_VTABLE = {
    .type     = "stdout",
    .tick     = stdout_tick,
    .destroy  = stdout_destroy,
    .local_fd = stdout_local_fd,
};

sink *sink_stdout_new(const char *name, const char *path, uint32_t cap, uint64_t max_bytes)
{
    stdout_sink *ss = calloc(1, sizeof(*ss));
    if (!ss)
        return NULL;

    if (!path || strcmp(path, "-") == 0 || strcmp(path, "stdout") == 0) {
        ss->out      = stdout;
        ss->own_file = false;
    } else {
        ss->out = fopen(path, "ae"); /* append, close-on-exec */
        if (!ss->out) {
            log_error("sink %s: cannot open %s: %s", name, path, strerror(errno));
            free(ss);
            return NULL;
        }
        ss->own_file = true;
    }

    if (!sink_init(&ss->base, name, &STDOUT_VTABLE, cap, max_bytes)) {
        if (ss->own_file)
            fclose(ss->out);
        free(ss);
        return NULL;
    }
    return &ss->base;
}
