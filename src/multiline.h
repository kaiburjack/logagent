/* multiline.h -- joining the lines of one logical entry back together.
 *
 * A stack trace is one event that the runtime happened to write as forty
 * lines. Shipping it as forty records makes it forty rows in Loki, forty
 * entries in Cloud Logging, and unreadable in both.
 *
 * There is no regex engine here, on purpose: a regex engine is a large amount
 * of code with pathological backtracking cases, running once per log line on
 * every node in the cluster. Instead there are built-in rules for the runtimes
 * that produce stack traces, and shell-style glob patterns (which support
 * bracket expressions, so "[0-9][0-9][0-9][0-9]-*" recognises an ISO date
 * prefix) for everything else.
 *
 * The rules are pure functions over one line. All the buffering, the size and
 * line caps and the flush timeout live in the tailer, next to the rest of the
 * per-file assembly state, because the tailer is the one place that already
 * knows how to put a refused record back.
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
    /* Not a policy: an instruction to find one. Lines ship singly until the
     * file shows a timestamp-led line, and from then on it is ML_TIMESTAMP:
     * traces, banners and wrapped output join the timestamped line before
     * them. An Error-led line, a V8 frame or a pino-pretty clock head locks
     * the stream to ML_NODE, a klog header to ML_INDENTED, a PostgreSQL or
     * pgpool line to ML_POSTGRES, and the head of a Go runtime dump --
     * "panic:", "fatal error:" -- to ML_GO, the same way. A stream that shows none of these -- JSON, say -- never locks
     * and never joins, which is the safe answer. The lock is per file and
     * per stream, and lives with the tailer's source state. */
    ML_AUTO,
} multiline_mode;

typedef struct {
    multiline_mode mode;

    /* ML_PATTERN. If `start` is set, a line matching it begins a record and
     * everything else continues one. If only `cont` is set, a line matching it
     * continues and everything else begins. Setting both makes `start` win,
     * which is how you express "records start with a timestamp, except that
     * blank-ish lines never do". */
    const char *start;
    const char *cont;

    /* Guard rails, enforced by the tailer. A group is flushed when any of them
     * is reached, so a runaway process cannot turn a memory budget into a
     * single record. */
    uint64_t flush_timeout_ms;
    uint32_t max_lines;
    size_t   max_bytes;
} multiline_rule;

typedef enum {
    ML_START,    /* this line begins a new record */
    ML_CONTINUE, /* append it to the open record */
    ML_END,      /* append it, then close the record */
} multiline_action;

/* Classifies one line against the group currently being assembled. `first` is
 * that group's opening line, or nullptr when nothing is open -- in which case the
 * answer is always ML_START. */
multiline_action multiline_classify(const multiline_rule *r, const char *first, size_t first_len,
                                    const char *line, size_t len);

bool        multiline_mode_from_name(const char *name, multiline_mode *out);
const char *multiline_mode_name(multiline_mode m);

/* The guard rails a rule carries when nothing says otherwise: no joining,
 * flush after a second, five hundred lines, 64 KiB. One function rather than
 * two copies of four numbers, because the configured default and a pushed
 * document's rules must start from the same place. */
multiline_rule multiline_rule_defaults(void);

/* True when the rule can ever join anything, i.e. when the tailer needs to
 * carry per-file assembly state at all. */
/* Whether a line opens with something the ML_TIMESTAMP and ML_AUTO modes
 * would call a timestamp. Exported for ML_AUTO's per-file lock, which the
 * tailer owns because the rule object is shared between files. */
bool multiline_leads_timestamp(const char *line, size_t len);

/* Whether a line is the ML_AUTO evidence for Node-style joining: the head of
 * a stack, or a frame from one. */
bool multiline_node_evidence(const char *line, size_t len);

/* The lines a Go runtime dump opens with -- "panic:", "fatal error:",
 * "SIGQUIT:" -- the evidence on which ML_AUTO locks a stream to go joining,
 * and the head that marks a whole record as the process dying. */
bool multiline_go_evidence(const char *line, size_t len);
/* Whether a joined record carries a Go runtime's dump past its first line:
 * a line that opens one (see multiline_go_evidence) and, after it, a
 * goroutine's own header -- "panic: x" alone is a sentence a program may
 * write and go on. */
bool multiline_go_dump_within(const char *msg, size_t len);

/* A klog header -- "E0824 20:11:01.123456 ..." -- the evidence on which
 * ML_AUTO locks a file's stream to indented joining, for the tab-led
 * continuation detail klog writers append below a record. */
bool multiline_klog_evidence(const char *line, size_t len);

/* A PostgreSQL or Pgpool-II line -- the stamp and a tag -- the evidence on
 * which ML_AUTO locks a file's stream to postgres joining, so an error's
 * DETAIL, HINT and STATEMENT lines and a statement's tab-led continuation
 * ride behind the message they belong to. */
bool multiline_postgres_evidence(const char *line, size_t len);

static inline bool multiline_active(const multiline_rule *r)
{
    return r && r->mode != ML_NONE;
}

#endif /* LOGAGENT_MULTILINE_H */
