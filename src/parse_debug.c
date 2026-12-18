#include "parse_debug.h"

#include <sys/stat.h>
#include <unistd.h>

#include "json.h"
#include "pattern.h"
#include "pipeline.h"

// Print a complete, editable library. The reserved namespace is renamed
// consistently in definitions, references and includes.
bool parse_print_presets(FILE *out)
{
    static const char *const kinds[] = { "patterns", "formats", "joins" };
    fputs("parse:\n  library:\n    version: 1\n", out);
    for (size_t i = 0; i < _Countof(kinds); i++) {
        fprintf(out, "    %s:\n", kinds[i]);
        const char *p = pat_preset_yaml(kinds[i]);
        bool start = true;
        while (*p) {
            if (start && *p != '\n')
                fputs("      ", out);
            start = *p == '\n';
            if (!strncmp(p, "builtin.", 8)) {
                fputs("preset.", out);
                p += 8;
            } else {
                fputc(*p++, out);
            }
        }
        if (!start)
            fputc('\n', out);
    }
    return fflush(out) == 0 && !ferror(out);
}

typedef struct {
    FILE *out;
    pipeline *pipe;
    buf json;
    uint64_t end;
    const char *action;
} trace;

static bool emit_event(void *ud, const entry *e)
{
    trace *t = ud;
    parsed_line pl;
    uint64_t ts = pipeline_preview(t->pipe, e, &pl);
    if (e->end_offset == t->end)
        t->action = e->joined ? "end" : "single";
    buf *s = &t->json;
    buf_reset(s);
    if (buf_printf(s, "  emit stream=%s lines=%u end=%llu time_ns=%llu level=%s "
                   "matched=%d truncated=%d message=", log_stream_name(e->stream),
                   e->line_count, (unsigned long long)e->end_offset, (unsigned long long)ts,
                   log_severity_name(pl.severity), pl.matched, e->truncated) ||
        json_write_string(s, pl.msg, pl.msg_len))
        return false;
    for (uint32_t i = 0; i < pl.field_count; i++) {
        const log_field *f = &pl.fields[i];
        if (buf_putc(s, ' ') || json_write_string(s, f->key, f->key_len) ||
            buf_putc(s, '=') || json_write_string(s, f->val, f->val_len))
            return false;
    }
    if (fwrite(s->p, 1, s->len, t->out) != s->len || fputc('\n', t->out) == EOF)
        return false;
    source_settle_dropped(e->src, e->safe_end);
    return true;
}

static bool replay(trace *t, FILE *input, tailer *reader, source *src)
{
    // Use the physical record lengths as pump budgets. preadv in the tailer
    // sees the exact fixture, including partial, malformed and oversized rows.
    size_t line = 0, pending = 0;
    for (int c; (c = getc(input)) != EOF;) {
        pending++;
        if (c != '\n')
            continue;
        t->end += pending;
        t->action = nullptr;
        bool blocked;
        fprintf(t->out, "line %zu\n", ++line);
        if (tailer_pump(reader, src, pending, &blocked) != pending || blocked)
            return false;
        fprintf(t->out, "  %s\n", t->action ? t->action :
                !src->join_active || src->join_end_offset != t->end ? "partial" :
                src->join_lines > 1 ? "append" : "start");
        pending = 0;
    }
    bool blocked;
    if (ferror(input) || (pending && (tailer_pump(reader, src, pending, &blocked) != pending ||
                                       blocked)))
        return false;
    fputs("eof\n", t->out);
    return tailer_flush_eof(reader, src) && fflush(t->out) == 0 && !ferror(t->out);
}

bool parse_trace(const config *cfg, const char *path, const char *identity, FILE *out)
{
    FILE *input = fopen(path, "rb");
    if (!input) {
        perror(path);
        return false;
    }
    struct stat st;
    bool ok = false;
    trace t = { .out = out, .pipe = pipeline_new() };
    source *src = nullptr;
    tailer reader = { 0 };
    if (!t.pipe || fstat(fileno(input), &st) || !S_ISREG(st.st_mode))
        goto done;
    src = source_new(identity ? identity : path, st.st_dev, st.st_ino, 64);
    if (src && !src->pod.container) {
        if (identity) {
            fprintf(stderr, "expected a Kubernetes log path for --trace-source\n");
            goto done;
        }
        source_release(src);
        src = source_new("/var/log/pods/default_preview_uid/app/0.log", st.st_dev, st.st_ino, 64);
    }
    if (!src || !src->pod.container || (src->fd = dup(fileno(input))) < 0)
        goto done;
    pipeline_configure(t.pipe, cfg, nullptr, 0);
    if (!tailer_init(&reader, cfg->input.read_chunk, cfg->input.max_line_bytes,
                     cfg->input.max_record_bytes, emit_event, &t))
        goto done;
    tailer_set_multiline(&reader, pipeline_multiline, t.pipe);
    ok = replay(&t, input, &reader, src);
done:
    if (!ok)
        fprintf(stderr, "cannot trace %s (expected a readable regular file)\n", path);
    tailer_free(&reader);
    if (src)
        source_release(src);
    pipeline_free(t.pipe);
    buf_free(&t.json);
    fclose(input);
    return ok;
}
