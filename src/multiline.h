/* multiline.h -- joining the lines of one entry, such as a stack trace.
 *
 * No regex engine, on purpose (code size, backtracking): built-in rules for
 * the common runtimes, and shell-style globs with bracket expressions
 * ("[0-9][0-9][0-9][0-9]-*") for the rest.
 *
 * The rules are pure functions over one line. Buffering, the caps and the
 * flush timeout live in the tailer with the rest of the per-file state.
 */
#ifndef LOGAGENT_MULTILINE_H
#define LOGAGENT_MULTILINE_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    ML_NONE = 0,  /* every line is its own record */
    ML_INDENTED,  /* a line starting with whitespace continues the previous one */
    ML_JAVA,      /* "\tat ...", "Caused by:", "... 3 more" */
    ML_PYTHON,    /* "Traceback (most recent call last):" through the exception line */
    ML_GO,        /* "panic:" / "fatal error:" and the goroutine dump below it */
    ML_TIMESTAMP, /* a new record starts wherever a line starts with a date or time */
    ML_PATTERN,   /* caller-supplied globs */
    ML_NODE,      /* a V8 stack frame continues the record before it */
    ML_POSTGRES,  /* DETAIL/HINT/STATEMENT lines, and tab-led ones, continue the message above */
    /* Detect the mode. Lines ship singly until the file shows evidence,
     * then the stream locks: a timestamp-led line to ML_TIMESTAMP; an
     * Error-led line, V8 frame or pino-pretty clock head to ML_NODE; a klog
     * header to ML_INDENTED; a PostgreSQL or pgpool line to ML_POSTGRES; a
     * Go dump head ("panic:", "fatal error:") to ML_GO. A stream with none
     * of these, such as JSON, never joins. The lock is per file and stream
     * and lives in the tailer. */
    ML_AUTO,
} multiline_mode;

typedef struct {
    multiline_mode mode;

    /* ML_PATTERN globs. With `start`, a matching line begins a record and
     * any other continues one; `cont` is then ignored. With only `cont`, a
     * matching line continues and any other begins. */
    const char *start;
    const char *cont;

    /* Limits, enforced by the tailer: a group is flushed when any is
     * reached. */
    uint64_t flush_timeout_ms;
    uint32_t max_lines;
    size_t   max_bytes;
} multiline_rule;

typedef enum {
    ML_START,    /* this line begins a new record */
    ML_CONTINUE, /* append it to the open record */
    ML_END,      /* append it, then close the record */
} multiline_action;

/* Classifies one line against the open group. `first` is the group's first
 * line, or nullptr when none is open (then the result is ML_START). */
multiline_action multiline_classify(const multiline_rule *r, const char *first, size_t first_len,
                                    const char *line, size_t len);

bool        multiline_mode_from_name(const char *name, multiline_mode *out);
const char *multiline_mode_name(multiline_mode m);

/* The defaults for every rule: no joining, flush after one second, 500
 * lines, 64 KiB. */
multiline_rule multiline_rule_defaults(void);

/* Whether a line starts with what ML_TIMESTAMP calls a timestamp. For
 * ML_AUTO's per-file lock, which the tailer owns since rules are shared
 * between files. */
bool multiline_leads_timestamp(const char *line, size_t len);

/* ML_AUTO evidence for ML_NODE: a stack head, a V8 frame or a pino-pretty
 * clock head. */
bool multiline_node_evidence(const char *line, size_t len);

/* A line that opens a Go runtime dump ("panic:", "fatal error:",
 * "SIGQUIT:", ...): ML_AUTO evidence for ML_GO, and a record head that marks
 * the process dying. */
bool multiline_go_evidence(const char *line, size_t len);
/* Whether a joined record has a Go dump after its first line: a dump head
 * and, after it, a "goroutine N" line. "panic: x" alone may be prose. */
bool multiline_go_dump_within(const char *msg, size_t len);

/* A klog header ("E0824 20:11:01.123456 ..."): ML_AUTO evidence for
 * ML_INDENTED, for the tab-led detail klog writers add below a record. */
bool multiline_klog_evidence(const char *line, size_t len);

/* A PostgreSQL or Pgpool-II line (stamp and tag): ML_AUTO evidence for
 * ML_POSTGRES. */
bool multiline_postgres_evidence(const char *line, size_t len);

/* Whether the rule can join anything, so the tailer needs per-file state. */
static inline bool multiline_active(const multiline_rule *r)
{
    return r && r->mode != ML_NONE;
}

#endif /* LOGAGENT_MULTILINE_H */
