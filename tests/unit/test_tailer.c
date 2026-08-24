/* The tailer's line-assembly layer, driven end to end through real files:
 * CRI partial reassembly and its per-stream separation, the malformed-line
 * path, the multiline group caps, and what ML_AUTO may and may not lock on.
 * The classifier grammars themselves are test_multiline's subject; here it
 * is the state machine around them. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "multiline.h"
#include "source.h"
#include "tailer.h"
#include "test.h"

#define TS "2026-08-21T09:00:00.000000000Z"

enum { SINK_MAX = 64, SINK_MSG = 768 };

typedef struct {
    char msg[SINK_MAX][SINK_MSG];
    char stream[SINK_MAX]; /* 'o' or 'e' */
    bool truncated[SINK_MAX];
    bool reassembled[SINK_MAX];
    bool joined[SINK_MAX];
    int  n;
} sink;

static bool collect(void *ud, const entry *e)
{
    sink *s = ud;
    if (s->n >= SINK_MAX)
        return false;
    size_t l = e->msg_len < SINK_MSG - 1 ? e->msg_len : SINK_MSG - 1;
    memcpy(s->msg[s->n], e->msg, l);
    s->msg[s->n][l]      = '\0';
    s->stream[s->n]      = e->stream == LOG_STREAM_STDERR ? 'e' : 'o';
    s->truncated[s->n]   = e->truncated;
    s->reassembled[s->n] = e->reassembled;
    s->joined[s->n]      = e->joined;
    s->n++;
    return true;
}

static const multiline_rule *rule_ret(void *ud, source *src)
{
    (void)src;
    return ud;
}

/* Writes `content` to a scratch file and pumps it dry through `t`. */
static source *feed(tailer *t, const char *content)
{
    char path[] = "/tmp/logagent-test-tailer-XXXXXX";
    int  fd     = mkstemp(path);
    CHECK(fd >= 0);
    CHECK(write(fd, content, strlen(content)) == (ssize_t)strlen(content));
    close(fd);

    source *src = source_new("/var/log/pods/default_web-1_11111111-2222-3333-4444-555555555555/"
                             "app/0.log",
                             1, 2, 8);
    CHECK(src != NULL);
    src->fd = open(path, O_RDONLY);
    CHECK(src->fd >= 0);
    unlink(path);

    bool blocked = false;
    while (tailer_pump(t, src, 4096, &blocked) > 0)
        ;
    return src;
}

static void tailer_for(tailer *t, sink *s, const multiline_rule *r)
{
    memset(s, 0, sizeof(*s));
    CHECK(tailer_init(t, 4096, 256, 512, collect, s));
    if (r)
        tailer_set_multiline(t, rule_ret, (void *)(uintptr_t)r);
}

/* --- CRI partials ---------------------------------------------------- */

static void test_partial_reassembles_across_reads(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, NULL);
    source *src = feed(&t, TS " stdout P part-one \n" TS " stdout P part-two \n" TS
                           " stdout F part-three\n" TS " stdout F separate\n");
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "part-one part-two part-three");
    CHECK(s.reassembled[0]);
    CHECK_STR(s.msg[1], "separate");
    CHECK(!s.reassembled[1]);
    source_release(src);
    tailer_free(&t);
}

/* The runtime copies stdout and stderr independently, so another stream's
 * complete line lands between a fragment and its close. Each stream keeps
 * its own partial; nothing is spliced. */
static void test_partial_streams_stay_apart(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, NULL);
    source *src = feed(&t, TS " stdout P big-head \n" TS " stderr F interloper\n" TS
                           " stdout F big-tail\n");
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "interloper");
    CHECK(s.stream[0] == 'e');
    CHECK(!s.reassembled[0]);
    CHECK_STR(s.msg[1], "big-head big-tail");
    CHECK(s.stream[1] == 'o');
    CHECK(s.reassembled[1]);
    source_release(src);
    tailer_free(&t);
}

/* Two half-open partials at retirement: both are flushed, each on its own
 * stream, both marked truncated -- the file ended without their F lines. */
static void test_flush_emits_each_streams_partial(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, NULL);
    source *src = feed(&t, TS " stdout P out-half \n" TS " stderr P err-half \n");
    CHECK_U64((uint64_t)s.n, 0);
    CHECK(tailer_has_buffered(src));
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "out-half ");
    CHECK(s.stream[0] == 'o' && s.truncated[0] && s.reassembled[0]);
    CHECK_STR(s.msg[1], "err-half ");
    CHECK(s.stream[1] == 'e' && s.truncated[1] && s.reassembled[1]);
    source_release(src);
    tailer_free(&t);
}

/* A P fragment the reader had to cut at max_line_bytes leaves bytes missing
 * from the middle of the record; the flag must survive to the emit even
 * though the F line itself is whole. */
static void test_cut_fragment_marks_the_record(void)
{
    tailer t;
    sink   s;
    /* A line is cut only when it outgrows the buffer between reads, so the
     * read chunk must be smaller than the line: 128-byte reads, a 100-byte
     * line cap, and a ~360-byte P line. */
    memset(&s, 0, sizeof(s));
    CHECK(tailer_init(&t, 128, 100, 512, collect, &s));
    char big[321];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    char content[1024];
    snprintf(content, sizeof(content), TS " stdout P %s\n" TS " stdout F tail\n", big);
    source *src = feed(&t, content);
    CHECK_U64((uint64_t)s.n, 1);
    CHECK(s.truncated[0]);
    CHECK(s.reassembled[0]);
    source_release(src);
    tailer_free(&t);
}

/* --- ML_AUTO and the malformed path ---------------------------------- */

/* A torn line ships raw -- runtime bytes, CRI clock first. ML_AUTO must not
 * read that clock as the file's own voice and lock timestamp joining, or a
 * JSON file starts gluing its records together. */
static void test_malformed_line_never_locks_auto(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, TS " stdou\n" TS " stdout F {\"level\":\"info\",\"msg\":\"a\"}\n" TS
                           " stdout F {\"level\":\"info\",\"msg\":\"b\"}\n");
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK(!s.joined[0] && !s.joined[1] && !s.joined[2]);
    CHECK_STR(s.msg[1], "{\"level\":\"info\",\"msg\":\"a\"}");
    source_release(src);
    tailer_free(&t);
}

/* The stdout stream locks node joining on a pino clock head and joins its
 * indented field line; a klog header locks indented joining for the tab-led
 * continuation detail. Per stream, through the whole machine. */
static void test_auto_locks_node_and_klog(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, TS " stdout F [20:18:42.698] INFO (1): order accepted\n" TS
                           " stdout F     order: 1999\n" TS
                           " stderr F E0824 20:11:01.123456       1 x.go:1] boom\n" TS
                           " stderr F \tError updating detail\n" TS
                           " stdout F info: shipment 1999 scheduled\n");
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[0], "[20:18:42.698] INFO (1): order accepted\n    order: 1999");
    CHECK(s.joined[0] && s.stream[0] == 'o');
    CHECK_STR(s.msg[1], "E0824 20:11:01.123456       1 x.go:1] boom\n\tError updating detail");
    CHECK(s.joined[1] && s.stream[1] == 'e');
    CHECK_STR(s.msg[2], "info: shipment 1999 scheduled");
    source_release(src);
    tailer_free(&t);
}

/* console.error(err) with own properties: frames, the object literal, and
 * the closing brace arrive as one record; the brace closes it. */
static void test_node_error_dump_is_one_record(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_NODE;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, TS " stdout F Error: ENOENT: no such file, open '/x'\n" TS
                           " stdout F     at Object.openSync (node:fs:560:18) {\n" TS
                           " stdout F   errno: -2,\n" TS " stdout F   code: 'ENOENT'\n" TS
                           " stdout F }\n" TS " stdout F handled hello 2\n");
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "Error: ENOENT: no such file, open '/x'\n"
                        "    at Object.openSync (node:fs:560:18) {\n"
                        "  errno: -2,\n  code: 'ENOENT'\n}");
    CHECK(s.joined[0]);
    CHECK_STR(s.msg[1], "handled hello 2");
    source_release(src);
    tailer_free(&t);
}

/* --- group caps ------------------------------------------------------ */

/* max_lines: 1 means every group closes at its opening line; the cap holds
 * from the first line, not one line late. */
static void test_group_capped_at_its_first_line(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    r.max_lines      = 1;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src =
        feed(&t, TS " stdout F head\n" TS " stdout F   indented one\n" TS " stdout F tail\n");
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[0], "head");
    CHECK_STR(s.msg[1], "  indented one");
    CHECK_STR(s.msg[2], "tail");
    source_release(src);
    tailer_free(&t);
}

void suite_tailer(void)
{
    test_run("tailer/partial-reassembly", test_partial_reassembles_across_reads);
    test_run("tailer/partial-streams-apart", test_partial_streams_stay_apart);
    test_run("tailer/flush-both-partials", test_flush_emits_each_streams_partial);
    test_run("tailer/cut-fragment-flagged", test_cut_fragment_marks_the_record);
    test_run("tailer/malformed-never-locks", test_malformed_line_never_locks_auto);
    test_run("tailer/auto-node-and-klog", test_auto_locks_node_and_klog);
    test_run("tailer/node-dump-one-record", test_node_error_dump_is_one_record);
    test_run("tailer/cap-from-first-line", test_group_capped_at_its_first_line);
}
