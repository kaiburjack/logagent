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

#include "log.h"
#include "multiline.h"
#include "source.h"
#include "suites.h"
#include "tailer.h"
#include "test.h"

#define TS "2026-08-21T09:00:00.000000000Z"

enum { SINK_MAX = 64, SINK_MSG = 768 };

typedef struct {
    char msg[SINK_MAX][SINK_MSG];
    /* What the record actually measured, which is not what msg[] holds: the
     * copy above is cut to fit, and the caps are about the real length. */
    size_t msg_len[SINK_MAX];
    char stream[SINK_MAX]; /* 'o' or 'e' */
    bool truncated[SINK_MAX];
    bool reassembled[SINK_MAX];
    bool joined[SINK_MAX];
    uint64_t ts_ns[SINK_MAX];
    uint64_t end[SINK_MAX]; /* end_offset */
    uint64_t safe[SINK_MAX]; /* safe_end */
    int  n;
    int  refuse; /* refuse this many emits first, like a full queue */
} sink;

static bool collect(void *ud, const entry *e)
{
    sink *s = ud;
    if (s->refuse > 0) {
        s->refuse--;
        return false;
    }
    if (s->n >= SINK_MAX)
        return false;
    size_t l = e->msg_len < SINK_MSG - 1 ? e->msg_len : SINK_MSG - 1;
    memcpy(s->msg[s->n], e->msg, l);
    s->msg[s->n][l]      = '\0';
    s->msg_len[s->n]     = e->msg_len;
    s->stream[s->n]      = e->stream == LOG_STREAM_STDERR ? 'e' : 'o';
    s->truncated[s->n]   = e->truncated;
    s->reassembled[s->n] = e->reassembled;
    s->joined[s->n]      = e->joined;
    s->ts_ns[s->n]       = e->ts_ns;
    s->end[s->n]         = e->end_offset;
    s->safe[s->n]        = e->safe_end;
    s->n++;
    return true;
}

static const multiline_rule *rule_ret(void *ud, source *src)
{
    (void)src;
    return ud;
}

static void pump_dry(tailer *t, source *src)
{
    bool blocked = false;
    while (tailer_pump(t, src, 4096, &blocked) > 0)
        ;
}

/* Writes `content` to a scratch file; `path_out` (when given) receives the
 * file's name so a test can shrink or grow it later: an array of
 * sizeof(FEED_PATH). */
#define FEED_PATH "/tmp/logagent-test-tailer-XXXXXX"
static source *feed_file(tailer *t, const char *content, char *path_out)
{
    char path[] = FEED_PATH;
    int  fd     = mkstemp(path);
    CHECK(fd >= 0);
    CHECK(write(fd, content, strlen(content)) == (ssize_t)strlen(content));
    close(fd);

    source *src = source_new("/var/log/pods/default_web-1_11111111-2222-3333-4444-555555555555/"
                             "app/0.log",
                             1, 2, 8);
    CHECK(src != nullptr);
    src->fd = open(path, O_RDONLY);
    CHECK(src->fd >= 0);
    if (path_out)
        memcpy(path_out, path, sizeof(path));
    else
        unlink(path);

    pump_dry(t, src);
    return src;
}

/* Writes `content` to a scratch file and pumps it dry through `t`. */
static source *feed(tailer *t, const char *content)
{
    return feed_file(t, content, nullptr);
}

static void tailer_for(tailer *t, sink *s, const multiline_rule *r)
{
    memset(s, 0, sizeof(*s));
    CHECK(tailer_init(t, 4096, 256, 512, collect, s));
    if (r)
        tailer_set_multiline(t, rule_ret, (void *)(uintptr_t)r);
}

/* --- resuming part-way ------------------------------------------------ */

static uint64_t ns_of(const char *ts)
{
    char     line[96];
    cri_line cl = { 0 };
    int      n  = snprintf(line, sizeof(line), "%s stdout F x", ts);
    CHECK(cri_parse(line, (size_t)n, &cl));
    return cl.ts_ns;
}

typedef struct {
    bool     skipping;
    uint64_t last_cri_ns;
} resumed;

/* What a source over `content` positioned at `at` and resumed there knows. */
static resumed resume_at(const char *content, size_t len, uint64_t at, bool recorded)
{
    resumed r       = { 0 };
    char    path[]  = "/tmp/logagent-test-resume-XXXXXX";
    int     fd      = mkstemp(path);
    CHECK(fd >= 0);
    if (fd < 0)
        return r;
    CHECK(write(fd, content, len) == (ssize_t)len);
    close(fd);
    source *src = source_new("/var/log/pods/default_web-1_11111111-2222-3333-4444-555555555555/"
                             "app/0.log",
                             1, 2, 8);
    CHECK(src != nullptr);
    if (src) {
        src->fd = open(path, O_RDONLY);
        CHECK(src->fd >= 0);
        source_seek(src, at);
        tailer_resume(src, recorded);
        r.skipping    = src->skipping;
        r.last_cri_ns = src->last_cri_ns;
        source_release(src);
    }
    unlink(path);
    return r;
}

/* A resume that cannot read back from its position says so: it may be inside
 * a line, whose rest is then sent as a record of its own. */
static void test_resume_that_cannot_read_back_says_so(void)
{
    char log_path[] = "/tmp/logagent-test-resume-log-XXXXXX";
    int  log_fd     = mkstemp(log_path);
    CHECK(log_fd >= 0);
    if (log_fd < 0)
        return;
    source *src = source_new("/var/log/pods/default_web-1_11111111-2222-3333-4444-555555555555/"
                             "app/0.log",
                             1, 2, 8);
    CHECK(src != nullptr);
    if (src) {
        src->fd = open("/tmp", O_RDONLY | O_DIRECTORY); /* every read fails */
        CHECK(src->fd >= 0);
        source_seek(src, 100);
        log_level was        = log_get_level();
        int       stderr_was = dup(STDERR_FILENO);
        log_set_level(LOG_WARN);
        CHECK(dup2(log_fd, STDERR_FILENO) == STDERR_FILENO);
        tailer_resume(src, true);
        CHECK(dup2(stderr_was, STDERR_FILENO) == STDERR_FILENO);
        close(stderr_was);
        log_set_level(was);
        CHECK(!src->skipping);
        source_release(src);
    }
    char    said[1024] = { 0 };
    ssize_t n          = pread(log_fd, said, sizeof(said) - 1, 0);
    CHECK(n > 0 && strstr(said, "cannot read back from offset 100") != nullptr);
    close(log_fd);
    unlink(log_path);
}

/* What a resume reads back from before its position: whether it is inside a
 * line, and the time of the nearest line before it that has one -- the line
 * it ends, the line it is inside, or further back past a line with none. A
 * neighbour out of reach, or a position at byte zero, gives nothing. Only a
 * recorded position inside a line is a cut whose rest is thrown away: one
 * put at the end of a file that lost its tail is followed by what is
 * written next. */
static void test_resume_reads_back_its_neighbour(void)
{
    static const char T1[] = "2026-08-21T09:00:01.000000000Z";
    static const char T2[] = "2026-08-21T09:00:02.000000000Z";
    char              text[256];
    int n = snprintf(text, sizeof(text), "%s stdout F one\n%s stdout F two\nno time\n", T1, T2);
    size_t len = (size_t)n;
    size_t one = strlen(T1) + strlen(" stdout F one\n");
    /* Inside the second line's message, where a cut is. */
    size_t cut = one + strlen(T2) + strlen(" stdout F t");

    resumed r = resume_at(text, len, one, true); /* at a line's end */
    CHECK(!r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T1));

    r = resume_at(text, len, cut, true);
    CHECK(r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T2));

    /* The same place, not recorded there: the end of a file that lost the
     * rest of the line it had delivered. */
    r = resume_at(text, len, cut, false);
    CHECK(!r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T2));

    /* Inside its time, where nothing but a write racing the scan can be:
     * not a line yet, so the one before it answers. */
    r = resume_at(text, len, one + 10, true);
    CHECK(r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T1));

    r = resume_at(text, len, len, true); /* past a line with no time */
    CHECK(!r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T2));

    r = resume_at(text, len, 0, true);
    CHECK(!r.skipping);
    CHECK_U64(r.last_cri_ns, 0);

    /* One line longer than the look back: its start is out of reach, and
     * the bytes that are in reach are not a line. */
    size_t big   = 20 * 1024;
    char  *large = malloc(big);
    CHECK(large != nullptr);
    if (large) {
        int head = snprintf(large, big, "%s stdout F ", T1);
        memset(large + head, 'x', big - (size_t)head - 1);
        large[big - 1] = '\n';
        r              = resume_at(large, big, big, true);
        CHECK(!r.skipping);
        CHECK_U64(r.last_cri_ns, 0);
        free(large);
    }

    /* One line just as long as the look back, after another: it begins
     * where the look back does, which the byte before it says. */
    size_t span = 16 * 1024 + 64;
    size_t lead = strlen(T1) + strlen(" stdout F one\n");
    char  *two  = malloc(lead + span);
    CHECK(two != nullptr);
    if (two) {
        memcpy(two, T1, strlen(T1));
        memcpy(two + strlen(T1), " stdout F one\n", lead - strlen(T1));
        int head = snprintf(two + lead, span, "%s stdout F ", T2);
        memset(two + lead + head, 'y', span - (size_t)head - 1);
        two[lead + span - 1] = '\n';
        r                    = resume_at(two, lead + span, lead + span, true);
        CHECK(!r.skipping);
        CHECK_U64(r.last_cri_ns, ns_of(T2));
        free(two);
    }

    /* A file shorter than its position was cut since: nothing is read back,
     * and the read that follows starts it again. */
    r = resume_at(text, len, len + 100, true);
    CHECK(!r.skipping);
    CHECK_U64(r.last_cri_ns, 0);
}

/* --- CRI partials ---------------------------------------------------- */

static void test_partial_reassembles_across_reads(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);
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

/* A read that comes back with less than was asked for is the end of the
 * file, and the file is known to be at its end without being asked again:
 * one pass reads the lines and leaves it so. What is appended later is read
 * by the next pass, and a file cut short in place is still found by the read
 * that returns nothing. */
static void test_a_short_read_is_the_end(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);

    char path[] = "/tmp/logagent-test-short-XXXXXX";
    int  fd     = mkstemp(path);
    CHECK(fd >= 0);
    const char *two = TS " stdout F one\n" TS " stdout F two\n";
    CHECK(write(fd, two, strlen(two)) == (ssize_t)strlen(two));

    source *src = source_new("/var/log/pods/default_web-1_11111111-2222-3333-4444-555555555555/"
                             "app/0.log",
                             1, 2, 8);
    CHECK(src != nullptr);
    src->fd = open(path, O_RDONLY);
    CHECK(src->fd >= 0);
    src->maybe_more = true;

    bool blocked = false;
    CHECK(tailer_pump(&t, src, 4096, &blocked) == strlen(two));
    CHECK(!blocked);
    CHECK_U64((uint64_t)s.n, 2);
    CHECK(src->eof);
    CHECK(!src->maybe_more);

    /* More arrives; the file is not at its end any longer, and then is. */
    const char *third = TS " stdout F three\n";
    CHECK(write(fd, third, strlen(third)) == (ssize_t)strlen(third));
    src->maybe_more = true;
    CHECK(tailer_pump(&t, src, 4096, &blocked) == strlen(third));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "three");
    CHECK(src->eof);

    /* A read that fills what it asked for says nothing about the end: the
     * budget is one line's worth, and the line after it is still there. */
    const char *more = TS " stdout F four\n" TS " stdout F five\n";
    CHECK(write(fd, more, strlen(more)) == (ssize_t)strlen(more));
    src->maybe_more = true;
    size_t first = tailer_pump(&t, src, strlen(TS " stdout F four\n"), &blocked);
    CHECK_U64(first, strlen(TS " stdout F four\n"));
    CHECK(!src->eof);
    CHECK_U64((uint64_t)s.n, 4);
    pump_dry(&t, src);
    CHECK_U64((uint64_t)s.n, 5);
    CHECK(src->eof);

    /* Cut short in place: the next read returns nothing, and that is where
     * it is noticed. */
    CHECK(ftruncate(fd, 0) == 0);
    src->maybe_more = true;
    CHECK(tailer_pump(&t, src, 4096, &blocked) == 0);
    CHECK_U64(src->read_offset, 0);

    close(fd);
    unlink(path);
    source_release(src);
    tailer_free(&t);
}

/* The buffer every read goes through exists while files are being read and
 * not otherwise: it is made by the first read, kept while each checkpoint
 * interval sees bytes come through it, returned when two in a row see none,
 * and made again by the next read -- which reads exactly as the first did. */
static void test_read_buffer_rests_and_comes_back(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);
    CHECK(t.chunk == nullptr); /* nothing has been read yet */

    char    path[sizeof(FEED_PATH)];
    source *src = feed_file(&t, TS " stdout F one\n" TS " stdout F two\n", path);
    CHECK_U64((uint64_t)s.n, 2);
    CHECK(t.chunk != nullptr);

    /* Bytes came through since the last look: kept, and the count restarts. */
    tailer_rest(&t);
    CHECK(t.chunk != nullptr);
    /* A look that finds none only notes it. */
    tailer_rest(&t);
    CHECK(t.chunk != nullptr);
    /* The next one returns the buffer. */
    tailer_rest(&t);
    CHECK(t.chunk == nullptr);
    tailer_rest(&t); /* and again changes nothing */
    CHECK(t.chunk == nullptr);

    /* The file grows; reading it makes the buffer again. */
    int fd = open(path, O_WRONLY | O_APPEND);
    CHECK(fd >= 0);
    const char *more = TS " stdout F three\n";
    CHECK(write(fd, more, strlen(more)) == (ssize_t)strlen(more));
    close(fd);
    src->eof        = false;
    src->maybe_more = true;
    pump_dry(&t, src);
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "three");
    CHECK(t.chunk != nullptr);

    unlink(path);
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
    tailer_for(&t, &s, nullptr);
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
    tailer_for(&t, &s, nullptr);
    source *src = feed(&t, TS " stdout P out-half \n" TS " stderr P err-half \n");
    CHECK_U64((uint64_t)s.n, 0);
    CHECK(tailer_has_buffered(src));
    src->retired = true; /* the file is going away */
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "out-half ");
    CHECK(s.stream[0] == 'o' && s.truncated[0] && s.reassembled[0]);
    CHECK_STR(s.msg[1], "err-half ");
    CHECK(s.stream[1] == 'e' && s.truncated[1] && s.reassembled[1]);
    source_release(src);
    tailer_free(&t);
}

/* A file nothing will be written to again -- an earlier instance's, once
 * the next has one -- ends in a partial line when the container's last
 * output had no newline: containerd and CRI-O write it so at the exit.
 * Nothing will close it, and nothing cut it. At the file's end it is the
 * line it is, whole: not truncated, not counted as cut by the size limit. */
static void test_a_finished_files_partial_line_is_whole(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);
    source *src = feed(&t, TS " stdout F first\n" TS " stdout P last words\n");
    CHECK_U64((uint64_t)s.n, 1);
    src->finished = true;
    src->eof      = true;
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    if (s.n == 2) {
        CHECK_STR(s.msg[1], "last words");
        CHECK(!s.truncated[1]);
    }
    CHECK(!tailer_has_buffered(src));
    source_release(src);
    tailer_free(&t);

    /* And closed first -- the file let go of before its end was flushed --
     * the same. */
    tailer_for(&t, &s, nullptr);
    src = feed(&t, TS " stdout P last words\n");
    src->finished = true;
    close(src->fd);
    src->fd = -1;
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 1);
    if (s.n == 1) {
        CHECK_STR(s.msg[0], "last words");
        CHECK(!s.truncated[0]);
    }
    source_release(src);
    tailer_free(&t);
}

/* An open group on a file that is *not* going away -- the shutdown flush over
 * a live source -- stays open: the head of a trace whose frames are not read
 * yet. Shipped, it went out alone and the frames after the restart as a
 * record of their own; kept, the group goes on as if no flush had come. */
static void test_flush_keeps_a_live_files_group(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_TIMESTAMP;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    char        path[sizeof(FEED_PATH)];
    const char *head = TS " stdout F 2026-12-11T10:00:00Z ERROR boom\n";
    source     *src  = feed_file(&t, head, path);
    CHECK_U64((uint64_t)s.n, 0);
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 0);

    FILE *f = fopen(path, "ae");
    CHECK(f != nullptr);
    if (f) {
        fputs(TS " stdout F \tat a.B.c(B.java:1)\n" TS " stdout F 2026-12-11T10:00:01Z next\n", f);
        fclose(f);
    }
    pump_dry(&t, src);
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], "2026-12-11T10:00:00Z ERROR boom\n\tat a.B.c(B.java:1)");
    CHECK(s.joined[0]);
    unlink(path);
    source_release(src);
    tailer_free(&t);
}

/* The same two fragments on a file that is *not* going away -- the shutdown
 * flush over a live source -- stay where they are, like the torn residue in
 * `pending` does. Emitted, they would ship a truncated head now and the
 * closing fragment as a second, unmarked record after the restart; kept, the restart
 * re-reads the record whole, because no acknowledgement can have carried the
 * position past a fragment's first byte (see the safe_end case below). */
static void test_flush_keeps_a_live_files_partials(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);
    source *src = feed(&t, TS " stdout P out-half \n" TS " stderr P err-half \n");
    CHECK(tailer_has_buffered(src));
    CHECK(tailer_flush(&t, src)); /* nothing refused... */
    CHECK_U64((uint64_t)s.n, 0);  /* ...and nothing emitted */
    CHECK(tailer_has_buffered(src));
    source_release(src);
    tailer_free(&t);
}

/* An acknowledgement must not carry the position past an open fragment on
 * the other stream. Here stdout's P is followed by a complete stderr line:
 * that line's entry ends after the fragment, but what it may settle is
 * bounded by the fragment's first byte, or a crash between its
 * acknowledgement and stdout's F would resume after the fragment and ship
 * the record without its head. The closing F, which carries the fragment,
 * settles everything. */
static bool capture_safe_end(void *ud, const entry *e)
{
    uint64_t *seen = ud;
    seen[e->stream == LOG_STREAM_STDERR ? 1 : 0] = e->safe_end;
    seen[2 + (e->stream == LOG_STREAM_STDERR ? 1 : 0)] = e->end_offset;
    return true;
}

static void test_safe_end_stops_at_an_open_fragment(void)
{
    tailer   t;
    uint64_t seen[4] = { 0 };
    CHECK(tailer_init(&t, 4096, 256, 512, capture_safe_end, seen));

    const char *head = TS " stdout P big-head \n";
    const char *mid  = TS " stderr F interloper\n";
    source     *src  = feed(&t, TS " stdout F before\n");
    uint64_t    before_end = seen[2];
    CHECK_U64(seen[0], before_end); /* nothing open: its own end */
    source_release(src);

    src = feed(&t, TS " stdout P big-head \n" TS " stderr F interloper\n" TS
                   " stdout F big-tail\n");
    /* The interloper ends past the fragment; what it may settle is where
     * the fragment began, which is byte zero here. */
    CHECK_U64(seen[3], strlen(head) + strlen(mid));
    CHECK_U64(seen[1], 0);
    /* The reassembled record settles through its own end. */
    CHECK_U64(seen[0], seen[2]);
    CHECK(seen[2] > seen[3]);
    source_release(src);
    tailer_free(&t);
}

/* A group on the fragment's own stream -- a line that is no CRI line, which
 * the runtime never writes inside a fragment's run but a damaged or torn file
 * holds -- flushed from inside the delivery of the closing fragment. It ended
 * after the fragment began and shipped none of it, so it is bounded by the
 * fragment's start as the other stream's group is. Unbounded, its
 * acknowledgement settled the fragment's head before anything had shipped
 * it, and a restart in between read the closing piece alone. Both ways a
 * fragment closes: by its last piece, and by its file going away. */
static void test_safe_end_bounds_a_group_on_the_fragments_stream(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    const char *head = TS " stdout P a\n";
    char        text[256];
    snprintf(text, sizeof(text), "%sdamaged\n%s%s", head, TS " stdout F b\n", TS " stdout F next\n");
    source *src = feed(&t, text);
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "damaged");
    CHECK_U64(s.safe[0], 0);
    CHECK_STR(s.msg[1], "ab");
    CHECK_U64(s.safe[1], s.end[1]);
    source_release(src);
    tailer_free(&t);

    tailer_for(&t, &s, &r);
    snprintf(text, sizeof(text), "%storn", head);
    src = feed(&t, text);
    CHECK_U64((uint64_t)s.n, 0);
    src->retired = true;
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "torn");
    CHECK_U64(s.safe[0], 0);
    CHECK_STR(s.msg[1], "a");
    CHECK_U64(s.end[1], strlen(head));
    CHECK_U64(s.safe[1], strlen(head));
    source_release(src);
    tailer_free(&t);
}

/* The same interloper, but with a rule that keeps it open as a group until
 * the stream switches back: it is then flushed from inside the delivery of
 * the closing fragment. The fragment is still open at that moment, so the
 * group is bounded by its start exactly as the plain line above was. */
static void test_safe_end_bounds_a_group_flushed_by_the_close(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer   t;
    uint64_t seen[4] = { 0 };
    CHECK(tailer_init(&t, 4096, 256, 512, capture_safe_end, seen));
    tailer_set_multiline(&t, rule_ret, &r);

    const char *head = TS " stdout P big-head \n";
    const char *mid  = TS " stderr F interloper\n";
    source     *src  = feed(&t, TS " stdout P big-head \n" TS " stderr F interloper\n" TS
                                " stdout F big-tail\n");
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64(seen[3], strlen(head) + strlen(mid));
    CHECK_U64(seen[1], 0);
    CHECK_U64(seen[0], seen[2]);
    CHECK(seen[2] > seen[3]);
    source_release(src);
    tailer_free(&t);
}

/* A fragment flushed from a file that is going away carries itself: what its
 * acknowledgement may settle is its own end, not its own start. */
static void test_flushed_fragment_settles_itself(void)
{
    tailer   t;
    uint64_t seen[4] = { 0 };
    CHECK(tailer_init(&t, 4096, 256, 512, capture_safe_end, seen));
    source *src  = feed(&t, TS " stdout P head-only \n");
    src->retired = true;
    CHECK(tailer_flush(&t, src));
    CHECK(seen[2] > 0);
    CHECK_U64(seen[0], seen[2]);
    source_release(src);
    tailer_free(&t);
}

/* Collects, and settles what it collected at once, as an acknowledgement
 * would: the source's safe offset is then where a restart would resume. */
static bool collect_and_settle(void *ud, const entry *e)
{
    if (!collect(ud, e))
        return false;
    uint64_t seq;
    CHECK(source_track(e->src, e->safe_end, &seq));
    source_ack(e->src, seq);
    return true;
}

/* A record's end offset is its identity: Elasticsearch's _id and Cloud
 * Logging's insertId are built from it, and a second record under the same
 * one is taken for the first sent again and dropped. A fragment flushed from
 * a file going away -- a container that died part-way through a long line,
 * its last words on the other stream -- ends where its own last piece did,
 * not where the file does: there, the file's last line ends too. And the
 * position still reaches the end of what was read. */
static void test_a_flushed_fragment_has_an_identity_of_its_own(void)
{
    sink s;
    memset(&s, 0, sizeof(s));
    tailer t;
    CHECK(tailer_init(&t, 4096, 256, 512, collect_and_settle, &s));

    const char *head = TS " stdout P long-line-head \n";
    const char *last = TS " stderr F panic: the last words\n";
    char        both[256];
    snprintf(both, sizeof(both), "%s%s", head, last);
    source *src = feed(&t, both);
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], "panic: the last words");
    CHECK_U64(s.end[0], strlen(head) + strlen(last));

    src->retired = true;
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[1], "long-line-head ");
    CHECK_U64(s.end[1], strlen(head));
    CHECK(!tailer_has_buffered(src));
    CHECK_U64(src->safe_offset, strlen(head) + strlen(last));
    source_release(src);

    /* Both streams cut short: two fragments, two identities. */
    const char *out = TS " stdout P out-head \n";
    const char *err = TS " stderr P err-head \n";
    snprintf(both, sizeof(both), "%s%s", out, err);
    memset(&s, 0, sizeof(s));
    src = feed(&t, both);
    CHECK_U64((uint64_t)s.n, 0);
    src->retired = true;
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_U64(s.end[0], strlen(out));
    CHECK_U64(s.end[1], strlen(out) + strlen(err));
    CHECK_U64(src->safe_offset, strlen(out) + strlen(err));
    source_release(src);
    tailer_free(&t);
}

/* A pino head opens with a bracketed clock, which the timestamp test also
 * takes; the lock that follows decides whether an Error line and its frames
 * are a record of their own (Node) or the tail of the line before
 * (timestamp). Node's evidence is weighed first. */
static void test_auto_pino_head_locks_node(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, TS " stdout F [20:18:42.698] INFO (1): order accepted\n" TS
                           " stdout F Error: reservation failed\n" TS
                           " stdout F     at u (/app/route.js:1:618)\n" TS
                           " stdout F [20:18:43.001] INFO (1): next order\n");
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[0], "[20:18:42.698] INFO (1): order accepted");
    CHECK_STR(s.msg[1], "Error: reservation failed\n    at u (/app/route.js:1:618)");
    CHECK(s.joined[1]);
    CHECK_STR(s.msg[2], "[20:18:43.001] INFO (1): next order");
    source_release(src);
    tailer_free(&t);
}

/* A P fragment the reader had to cut at max_line_bytes ends the record's
 * text where it was cut; the flag must survive to the emit even though the
 * F line itself is whole, and the F line's text is not glued on after the
 * gap. */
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
    CHECK(strstr(s.msg[0], "tail") == nullptr);
    source_release(src);
    tailer_free(&t);
}

/* What redaction goes by can be in the gap a cut fragment leaves: here the
 * key, with its value going on in the closing piece. Glued on after the gap,
 * that value shipped as ordinary text; the record is its head alone. */
static void test_cut_fragment_ships_nothing_past_the_gap(void)
{
    tailer t;
    sink   s;
    memset(&s, 0, sizeof(s));
    CHECK(tailer_init(&t, 128, 100, 4096, collect, &s));
    char a[61];
    memset(a, 'a', sizeof(a) - 1);
    a[sizeof(a) - 1] = '\0';
    char content[512];
    snprintf(content, sizeof(content),
             TS " stdout P %s,\"password\":\"hunt\n" TS " stdout P more of the value\n" TS
                " stdout F er2\",\"user\":\"bob\"}\n",
             a);
    source *src = feed(&t, content);
    CHECK_U64((uint64_t)s.n, 1);
    CHECK(s.truncated[0]);
    CHECK(strstr(s.msg[0], "er2") == nullptr);
    CHECK(strstr(s.msg[0], "more of") == nullptr);
    CHECK(strncmp(s.msg[0], a, strlen(a)) == 0);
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

/* A line that is not CRI has no time of its own, and takes its neighbour's:
 * the last line of the file that had one. That is when it was written, near
 * enough, and it is the same however late and however often the file is
 * read. Only a file whose first line read is such a line has nothing to go
 * by but the clock. */
static void test_a_malformed_line_takes_its_neighbours_time(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);
    uint64_t before = now_real_ns();
    source  *src    = feed(&t, "torn before anything\n" TS " stdout F first\n"
                               "torn after it\n"
                               "2026-08-21T09:00:07.000000000Z stderr F second\n"
                               "and again\n");
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 5);
    CHECK_STR(s.msg[0], "torn before anything");
    CHECK(s.ts_ns[0] >= before && s.ts_ns[0] <= now_real_ns());
    CHECK_STR(s.msg[2], "torn after it");
    CHECK(s.ts_ns[1] != 0 && s.ts_ns[1] < before);
    CHECK_U64(s.ts_ns[2], s.ts_ns[1]);
    CHECK_U64(s.ts_ns[3], s.ts_ns[1] + UINT64_C(7000000000));
    CHECK_STR(s.msg[4], "and again");
    CHECK_U64(s.ts_ns[4], s.ts_ns[3]);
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
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[0], "[20:18:42.698] INFO (1): order accepted\n    order: 1999");
    CHECK(s.joined[0] && s.stream[0] == 'o');
    CHECK_STR(s.msg[1], "E0824 20:11:01.123456       1 x.go:1] boom\n\tError updating detail");
    CHECK(s.joined[1] && s.stream[1] == 'e');
    CHECK_STR(s.msg[2], "info: shipment 1999 scheduled");
    source_release(src);
    tailer_free(&t);
}

/* A stream that opens with a PostgreSQL line locks postgres joining, ahead
 * of the timestamp lock the same line would also take: the error's DETAIL
 * and STATEMENT ride behind it, a statement's tab-led lines behind theirs,
 * and the next severity-tagged line is its own record. */
static void test_auto_locks_postgres(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, TS " stderr F 2026-09-07 11:03:55.845 UTC [81] ERROR:  duplicate key "
                           "value violates unique constraint \"users_pkey\"\n" TS
                           " stderr F 2026-09-07 11:03:55.845 UTC [81] DETAIL:  Key (id)=(1) "
                           "already exists.\n" TS
                           " stderr F 2026-09-07 11:03:55.845 UTC [81] STATEMENT:  insert into "
                           "users values (1)\n" TS
                           " stderr F 2026-09-07 11:03:55.846 UTC [81] LOG:  duration: 0.176 ms  "
                           "statement: select 1\n" TS " stderr F \t from users\n" TS
                           " stderr F 2026-09-07 11:03:56.063 UTC [83] FATAL:  role \"nobody\" "
                           "does not exist\n");
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[0],
              "2026-09-07 11:03:55.845 UTC [81] ERROR:  duplicate key value violates unique "
              "constraint \"users_pkey\"\n"
              "2026-09-07 11:03:55.845 UTC [81] DETAIL:  Key (id)=(1) already exists.\n"
              "2026-09-07 11:03:55.845 UTC [81] STATEMENT:  insert into users values (1)");
    CHECK(s.joined[0]);
    CHECK_STR(s.msg[1], "2026-09-07 11:03:55.846 UTC [81] LOG:  duration: 0.176 ms  statement: "
                        "select 1\n\t from users");
    CHECK(s.joined[1]);
    CHECK_STR(s.msg[2], "2026-09-07 11:03:56.063 UTC [83] FATAL:  role \"nobody\" does not exist");
    CHECK(!s.joined[2]);
    source_release(src);
    tailer_free(&t);
}

/* A stream that opens a Go runtime dump locks go joining: the dump under
 * the panic head -- blank line, goroutine header, frames, the exit status
 * that closes it -- is one record, and the next column-zero line starts its
 * own. */
static void test_auto_locks_go_on_a_panic_head(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, TS " stderr F panic: runtime error: index out of range [5]\n" TS
                           " stderr F \n" TS " stderr F goroutine 1 [running]:\n" TS
                           " stderr F main.main()\n" TS " stderr F \t/app/main.go:12 +0x1d\n" TS
                           " stderr F exit status 2\n" TS " stderr F unrelated line\n");
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "panic: runtime error: index out of range [5]\n\n"
                        "goroutine 1 [running]:\nmain.main()\n\t/app/main.go:12 +0x1d\n"
                        "exit status 2");
    CHECK(s.joined[0]);
    CHECK_STR(s.msg[1], "unrelated line");
    source_release(src);
    tailer_free(&t);
}

/* First evidence wins: a stream that dated its lines keeps timestamp
 * joining, and a later panic joins the record before it the way every other
 * undated line does -- the dump still arrives whole, under that head. */
static void test_auto_timestamp_outranks_a_later_panic(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, TS " stderr F 2026/08/25 10:00:00 starting\n" TS
                           " stderr F panic: boom\n" TS " stderr F goroutine 1 [running]:\n" TS
                           " stderr F 2026/08/25 10:00:01 restarted\n");
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "2026/08/25 10:00:00 starting\npanic: boom\ngoroutine 1 [running]:");
    CHECK(s.joined[0]);
    CHECK_STR(s.msg[1], "2026/08/25 10:00:01 restarted");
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
    CHECK(tailer_flush_eof(&t, src));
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
 * from the first line, not one line late. And a group of one closed by its
 * cap is not a cut -- each line ships whole -- so the counter stays put. */
/* A line longer than max_line_bytes is cut wherever it is found. Whether its
 * newline has come yet is a matter of where a read happened to end: a long
 * line read whole in one go is the same line as one read in two, and shipping
 * it uncut because it fitted in a read made the cap a cap on reads. */
static void test_a_long_line_read_whole_is_cut(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr); /* lines of 256 at most, reads of 4096 */

    char text[2048];
    int  n = snprintf(text, sizeof(text), TS " stdout F ");
    memset(text + n, 'a', 1000);
    n += 1000;
    n += snprintf(text + n, sizeof(text) - (size_t)n, "\n" TS " stdout F next\n");
    source *src = feed(&t, text);

    CHECK_U64((uint64_t)s.n, 2);
    CHECK(s.truncated[0]);
    CHECK(s.msg_len[0] < 256);
    /* And it ends where the line does: acknowledged, the position is past
     * all of it, and nothing of its rest is read again as a line. */
    CHECK_U64(s.end[0], strlen(TS " stdout F ") + 1000 + 1);
    CHECK_STR(s.msg[1], "next");
    CHECK(!s.truncated[1]);
    source_release(src);
    tailer_free(&t);
}

/* An empty line opens a group as any other line does, and the lines that
 * continue it are classified against it. Its text is nothing -- which, for a
 * buffer that had never held anything, was no buffer at all, and the
 * classifier took a missing first line for "no group open": what followed
 * began a record of its own in a file's first group and joined it in any
 * later one. */
static void test_an_empty_first_line_is_a_group_like_any_other(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);

    /* As the file's first group, and again after another. */
    source *src = feed(&t, TS " stdout F \n" TS " stdout F   indented\n" TS " stdout F head\n" TS
                           " stdout F   cont\n" TS " stdout F \n" TS " stdout F   again\n" TS
                           " stdout F last\n");
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 4);
    CHECK_STR(s.msg[0], "\n  indented");
    CHECK_STR(s.msg[1], "head\n  cont");
    CHECK_STR(s.msg[2], "\n  again");
    CHECK_STR(s.msg[3], "last");
    source_release(src);
    tailer_free(&t);
}

/* The rest of a line cut at max_line_bytes is settled when its newline comes:
 * acknowledged, so that a restart does not read it as lines of its own. But
 * the cut head may have gone into a group that is still open, and settling
 * past that group's first line moves the position over lines nothing has
 * shipped yet -- a restart before the group's flush would lose them. The
 * position stays at the open group's start, as it does at an open fragment. */
static void test_a_discarded_tail_does_not_settle_past_an_open_group(void)
{
    multiline_rule r   = multiline_rule_defaults();
    r.mode             = ML_INDENTED;
    r.flush_timeout_ms = 60000;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);

    char text[1024];
    int  n = snprintf(text, sizeof(text), TS " stdout F head\n" TS " stdout F   ");
    memset(text + n, 'x', 300); /* the newline has not come yet */
    text[n + 300] = '\0';
    char    path[sizeof(FEED_PATH)];
    source *src = feed_file(&t, text, path);
    CHECK_U64((uint64_t)s.n, 0);

    char rest[64];
    memset(rest, 'x', 50);
    rest[50] = '\n';
    int fd   = open(path, O_WRONLY | O_APPEND);
    CHECK(fd >= 0);
    CHECK(write(fd, rest, 51) == 51);
    close(fd);
    pump_dry(&t, src);

    CHECK_U64((uint64_t)s.n, 0);      /* the group is still open */
    CHECK_U64(src->safe_offset, 0);   /* and its first line is still owed */

    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK(s.truncated[0]);
    unlink(path);
    source_release(src);
    tailer_free(&t);
}

static void test_group_capped_at_its_first_line(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    r.max_lines      = 1;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    tailer_set_workload_labels(&t, false);
    uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);
    source *src =
        feed(&t, TS " stdout F head\n" TS " stdout F   indented one\n" TS " stdout F tail\n");
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[0], "head");
    CHECK_STR(s.msg[1], "  indented one");
    CHECK_STR(s.msg[2], "tail");
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    source_release(src);
    tailer_free(&t);
}

/* input.max_record_bytes caps a joined record, and every line of the group
 * still ships.
 *
 * The configuration that reaches this is an ordinary one: a multiline rule
 * sized for long stack traces sits under a record cap sized for everything
 * else, so the group reaches max_record_bytes long before the rule's own
 * max_bytes would close it. The line that would take it past the cap closes
 * it, as max_bytes would, and opens the next group: the trace arrives in
 * records that each fit. Cut instead, the record lost the end of that line,
 * and every line after it until the rule closed the group was consumed into
 * a record with no room left. */
static void test_record_cap_holds_across_a_group(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    r.max_lines      = 1000;
    r.max_bytes      = 64u * 1024u; /* far past the harness's 512-byte record cap */
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    tailer_set_workload_labels(&t, false);
    uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);

    static char text[16384], want[4096];
    size_t      at = (size_t)snprintf(text, sizeof(text), "%s stdout F head\n", TS);
    size_t      wn = (size_t)snprintf(want, sizeof(want), "head");
    for (int i = 0; i < 200; i++) {
        at += (size_t)snprintf(text + at, sizeof(text) - at, "%s stdout F   line %03d\n", TS, i);
        wn += (size_t)snprintf(want + wn, sizeof(want) - wn, "\n  line %03d", i);
    }

    source *src = feed(&t, text);
    CHECK(tailer_flush_eof(&t, src));

    CHECK(s.n > 1);
    static char got[4096];
    size_t      gn = 0;
    for (int i = 0; i < s.n; i++) {
        CHECK(!s.truncated[i]);
        /* 512 is what tailer_for passes as max_record_bytes. */
        if (s.msg_len[i] > 512)
            test_failf(__FILE__, __LINE__, "a record of %zu bytes under a 512-byte cap",
                       s.msg_len[i]);
        gn += (size_t)snprintf(got + gn, sizeof(got) - gn, "%s%s", i ? "\n" : "", s.msg[i]);
    }
    /* Every line, in order, each once. */
    CHECK_STR(got, want);
    /* A limit ended each group but the last, which the flush closed. */
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts + (uint64_t)s.n - 1);

    source_release(src);
    tailer_free(&t);
}

/* --- backpressure: a refused entry is presented again, exactly once --- */

/* A refused line waits in the source's buffer with the rest of its chunk
 * behind it. A file excluded while it waits is never pumped again, so the
 * flush that closes it must split those lines itself rather than ship the
 * buffer as one record. */
static void test_flush_splits_a_refused_chunk(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);
    s.refuse = 1;

    char path[] = "/tmp/logagent-test-tailer-XXXXXX";
    int  fd     = mkstemp(path);
    CHECK(fd >= 0);
    const char *content = TS " stdout F one\n" TS " stdout F two\n" TS " stdout F three\n";
    CHECK(write(fd, content, strlen(content)) == (ssize_t)strlen(content));
    close(fd);

    source *src = source_new("/var/log/pods/default_web-1_11111111-2222-3333-4444-555555555555/"
                             "app/0.log",
                             1, 2, 8);
    CHECK(src != nullptr);
    src->fd = open(path, O_RDONLY);
    CHECK(src->fd >= 0);
    unlink(path);

    bool blocked = false;
    CHECK(tailer_pump(&t, src, 4096, &blocked) == strlen(content));
    CHECK(blocked);
    CHECK_U64((uint64_t)s.n, 0);
    CHECK_U64(src->pending.len, strlen(content));

    src->excluded = true;
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[0], "one");
    CHECK_STR(s.msg[1], "two");
    CHECK_STR(s.msg[2], "three");
    CHECK(!s.truncated[0] && !s.truncated[1] && !s.truncated[2]);
    CHECK_U64(src->pending.len, 0);
    source_release(src);
    tailer_free(&t);
}

static void test_refused_line_arrives_exactly_once(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);
    s.refuse    = 1;
    source *src = feed(&t, TS " stdout F only line\n");
    pump_dry(&t, src); /* the retry, now accepted */
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], "only line");
    source_release(src);
    tailer_free(&t);
}

/* A refused group flush rolls the just-appended closer back; the retry must
 * not stack a second copy of it into the record. */
static void test_refused_group_flush_keeps_the_join(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_NODE;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    s.refuse    = 1; /* hits the ML_END flush of the dump */
    source *src = feed(&t, TS " stdout F Error: boom\n" TS
                           " stdout F     at f (a.js:1:1)\n" TS " stdout F }\n" TS
                           " stdout F after\n");
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "Error: boom\n    at f (a.js:1:1)\n}");
    CHECK_STR(s.msg[1], "after");
    source_release(src);
    tailer_free(&t);
}

/* Same for a refused partial close: the F fragment's bytes must appear once
 * in the reassembled record, not once per retry. */
static void test_refused_partial_close_not_doubled(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);
    s.refuse    = 1;
    source *src = feed(&t, TS " stdout P big-head \n" TS " stdout F big-tail\n");
    pump_dry(&t, src);
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], "big-head big-tail");
    CHECK(s.reassembled[0]);
    source_release(src);
    tailer_free(&t);
}

/* The flush timer: not due, nothing happens; due but refused, the group
 * survives; due and accepted, the group ships. */
static void test_flush_expired_timing(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_NODE;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, TS " stdout F Error: waiting\n");
    CHECK_U64((uint64_t)s.n, 0);

    CHECK(tailer_flush_expired(&t, src, 0)); /* long before the deadline */
    CHECK_U64((uint64_t)s.n, 0);

    s.refuse = 1;
    CHECK(tailer_flush_expired(&t, src, UINT64_MAX / 2)); /* due, refused */
    CHECK_U64((uint64_t)s.n, 0);
    CHECK(tailer_has_buffered(src));

    CHECK(!tailer_flush_expired(&t, src, UINT64_MAX / 2)); /* due, accepted */
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], "Error: waiting");
    source_release(src);
    tailer_free(&t);
}

/* The timeout closing a group of one line ships a complete record and cuts
 * nothing; only a joined group -- more than one line -- counts. */
static void test_flush_expired_counts_only_joined_groups(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    tailer_set_workload_labels(&t, false);
    uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);

    source *src = feed(&t, TS " stdout F alone\n");
    CHECK(!tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK(!s.joined[0]);
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    source_release(src);

    src = feed(&t, TS " stdout F head\n" TS " stdout F   still going\n");
    CHECK(!tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK(s.joined[1]);
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts + 1);
    source_release(src);
    tailer_free(&t);
}

/* Lines written while the loop did not run -- a resolver outage blocking it,
 * a paused VM -- are what the timer finds past the deadline when it comes
 * back, still in the file: the inotify events of the stall say there is
 * more, and the pass reads it after the timer. The group waits for them;
 * closed by the timeout first, the trace shipped as its head, counted as
 * a cut, and its frames as a record of their own. */
static void test_flush_expired_waits_for_lines_still_in_the_file(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    tailer_set_workload_labels(&t, false);
    uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);

    char    path[sizeof(FEED_PATH)];
    source *src = feed_file(&t, TS " stdout F head\n", path);
    CHECK(src->join_active);
    int fd = open(path, O_WRONLY | O_APPEND);
    CHECK(fd >= 0);
    const char *more = TS " stdout F   frame\n";
    CHECK(write(fd, more, strlen(more)) == (ssize_t)strlen(more));
    close(fd);
    src->maybe_more = true; /* what the inotify handler says */

    CHECK(tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 0);
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], "head\n  frame");
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);

    /* Nothing more to read: the timeout closes the group it holds. */
    source_release(src);
    src = feed(&t, TS " stdout F alone\n" TS " stdout F   and its frame\n");
    CHECK(!tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[1], "alone\n  and its frame");
    source_release(src);
    unlink(path);
    tailer_free(&t);
}

/* The same with no event read yet: the loop runs the work pass before it
 * reads inotify, so after a stall -- a timer callback that waited on the
 * disk -- the frame is in the file and nothing has said so. The file says
 * so: it is longer than what was read of it. */
static void test_flush_expired_asks_the_file(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    tailer_set_workload_labels(&t, false);
    uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);

    char    path[sizeof(FEED_PATH)];
    source *src = feed_file(&t, TS " stdout F head\n", path);
    CHECK(src->join_active);
    CHECK(src->eof && !src->maybe_more);
    int fd = open(path, O_WRONLY | O_APPEND);
    CHECK(fd >= 0);
    const char *more = TS " stdout F   frame\n";
    CHECK(write(fd, more, strlen(more)) == (ssize_t)strlen(more));
    close(fd);

    CHECK(tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 0);
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], "head\n  frame");
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    source_release(src);
    unlink(path);
    tailer_free(&t);
}

/* max_lines 1 makes every line a record, refused or not. The flush that
 * closes the group as it opens is refused: the next line, a continuation,
 * ships that group first and opens its own, rather than joining it past
 * the cap. And the refused group is due at once, so the timer tries again
 * on its next pass. */
static void test_a_group_at_its_caps_takes_no_line(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    r.max_lines      = 1;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    tailer_set_workload_labels(&t, false);
    uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);

    s.refuse    = 1;
    source *src = feed(&t, TS " stdout F head\n" TS " stdout F   cont\n");
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "head");
    CHECK_STR(s.msg[1], "  cont");
    CHECK(!s.joined[0]);
    CHECK(!s.joined[1]);
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    source_release(src);

    s.refuse = 1;
    src      = feed(&t, TS " stdout F only\n");
    CHECK(src->join_active);
    CHECK(!tailer_flush_expired(&t, src, 0));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "only");
    source_release(src);
    tailer_free(&t);
}

/* The line that starts the next group was read, and refused: the sink is
 * full. A group whose next line is waiting has not timed out -- its
 * container did not fall silent, its sink did -- and closing it by the
 * timeout counted a cut for every open group of every outage longer than
 * flush_timeout, or split a group whose waiting line was more of it. It waits
 * for that line, which ends it as it would have. */
static void test_flush_expired_waits_for_a_line_already_read(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    tailer_set_workload_labels(&t, false);
    uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);

    s.refuse    = 1000;
    source *src = feed(&t, TS " stdout F head\n" TS " stdout F   one\n" TS " stdout F   two\n" TS
                           " stdout F next\n" TS " stdout F   more of next\n");
    CHECK_U64((uint64_t)s.n, 0);
    CHECK(src->join_active);

    /* Room again, past the deadline: the first to run is the timeout. */
    s.refuse = 0;
    CHECK(tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 0);
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));

    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "head\n  one\n  two");
    CHECK_STR(s.msg[1], "next\n  more of next");
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);

    /* A torn line is not one read: a container that stops mid-line has
     * fallen silent, and its group goes at the deadline. */
    source_release(src);
    src = feed(&t, TS " stdout F head\n" TS " stdout F   one\n" TS " stdout F tor");
    CHECK(src->pending.len > 0);
    CHECK(!tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "head\n  one");
    source_release(src);
    tailer_free(&t);
}

/* A file nothing will write to again -- its container has terminated, or
 * its pod has ended -- read to its end: a group the timeout closes ended with
 * the file, as one in a rotated-away file did, and is no cut. */
static void test_flush_expired_in_a_finished_file_is_no_cut(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    tailer_set_workload_labels(&t, false);
    uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);

    source *src = feed(&t, TS " stdout F head\n" TS " stdout F   last words\n");
    src->finished   = true;
    src->eof        = true;
    src->maybe_more = false;
    CHECK(!tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK(s.joined[0]);
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    source_release(src);
    tailer_free(&t);
}

/* A rotated-away file drained to its end: tailer_flush_eof ships the group at
 * once -- joined and whole -- and the cut counter stays put, because the
 * record ended with the file. A refused emission leaves the group for the
 * caller to come back to, like every other flush here. */
static void test_flush_eof_ships_the_group_without_a_cut(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    tailer_set_workload_labels(&t, false);
    uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);

    source *src = feed(&t, TS " stdout F head\n" TS " stdout F   under it\n");
    CHECK_U64((uint64_t)s.n, 0); /* the group is open, waiting */

    s.refuse = 1;
    CHECK(!tailer_flush_eof(&t, src)); /* refused: the group survives */
    CHECK(tailer_has_buffered(src));

    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK(s.joined[0]);
    CHECK_STR(s.msg[0], "head\n  under it");
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    source_release(src);
    tailer_free(&t);
}

/* The straggler path: the deadline passes on a file that rotated away and
 * drained -- the flush at drain time was refused -- and the timer ships the
 * joined group without counting a cut, because the file ending is not a
 * limit acting. */
static void test_flush_expired_on_a_finished_file(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    tailer_set_workload_labels(&t, false);
    uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);

    source *src = feed(&t, TS " stdout F head\n" TS " stdout F   under it\n");
    src->retired = true;
    CHECK(src->eof); /* feed() drains, so the file has ended */

    CHECK(!tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK(s.joined[0]);
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    source_release(src);
    tailer_free(&t);
}

/* A file that shrank was truncated in place; reading restarts from zero and
 * the content written after the truncation is not lost. */
static void test_shrunken_file_restarts(void)
{
    tailer t;
    sink   s;
    char   path[sizeof(FEED_PATH)];
    tailer_for(&t, &s, nullptr);
    source *src = feed_file(&t, TS " stdout F before one\n" TS " stdout F before two\n", path);
    CHECK_U64((uint64_t)s.n, 2);

    int fd = open(path, O_WRONLY | O_TRUNC);
    CHECK(fd >= 0);
    const char *fresh = TS " stdout F after truncation\n";
    CHECK(write(fd, fresh, strlen(fresh)) == (ssize_t)strlen(fresh));
    close(fd);
    unlink(path);

    pump_dry(&t, src); /* notices the shrink */
    pump_dry(&t, src); /* reads from the top */
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "after truncation");
    source_release(src);
    tailer_free(&t);
}

/* Lines are split from the read chunk where it was read; what a source keeps
 * between reads is the residue of a line, not the chunk. A file that fills
 * several chunks with whole lines therefore holds a buffer a few bytes wide,
 * every line arrives once and in order, and a line cut by a chunk boundary
 * arrives whole. */
static void test_busy_file_keeps_a_residue_not_a_chunk(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);

    /* Sixty lines of about a hundred bytes: six read chunks of 4096, with
     * boundaries falling inside lines. */
    buf content = BUF_INIT;
    for (int i = 0; i < 60; i++)
        MUST_OK(buf_printf(&content,
                           TS " stdout F line %02d: %s\n", i,
                           "0123456789012345678901234567890123456789012345678901234567890"));
    source *src = feed(&t, content.p);

    CHECK_U64((uint64_t)s.n, 60);
    for (int i = 0; i < s.n; i++) {
        char want[16];
        snprintf(want, sizeof want, "line %02d:", i);
        CHECK(strncmp(s.msg[i], want, strlen(want)) == 0);
        CHECK_U64(s.msg_len[i], 70);
    }

    /* Every line ended in a newline, so nothing is pending -- and the buffer
     * never grew to hold a chunk on the way through. */
    CHECK_U64(src->pending.len, 0);
    CHECK(src->pending.cap < 1024);

    buf_free(&content);
    source_release(src);
    tailer_free(&t);
}

void suite_tailer(void)
{
    test_run("tailer/read-buffer-rests-and-comes-back", test_read_buffer_rests_and_comes_back);
    test_run("tailer/resume-that-cannot-read-back-says-so",
             test_resume_that_cannot_read_back_says_so);
    test_run("tailer/a-short-read-is-the-end", test_a_short_read_is_the_end);
    test_run("tailer/busy-file-keeps-a-residue", test_busy_file_keeps_a_residue_not_a_chunk);
    test_run("tailer/partial-reassembly", test_partial_reassembles_across_reads);
    test_run("tailer/partial-streams-apart", test_partial_streams_stay_apart);
    test_run("tailer/flush-both-partials", test_flush_emits_each_streams_partial);
    test_run("tailer/a-finished-files-partial-line-is-whole",
             test_a_finished_files_partial_line_is_whole);
    test_run("tailer/flush-keeps-a-live-files-group", test_flush_keeps_a_live_files_group);
    test_run("tailer/safe-end-bounds-a-group-on-the-fragments-stream",
             test_safe_end_bounds_a_group_on_the_fragments_stream);
    test_run("tailer/flush-keeps-live-partials", test_flush_keeps_a_live_files_partials);
    test_run("tailer/safe-end-stops-at-a-fragment", test_safe_end_stops_at_an_open_fragment);
    test_run("tailer/safe-end-bounds-a-flushed-group",
             test_safe_end_bounds_a_group_flushed_by_the_close);
    test_run("tailer/flushed-fragment-settles-itself", test_flushed_fragment_settles_itself);
    test_run("tailer/a-flushed-fragment-has-an-identity-of-its-own",
             test_a_flushed_fragment_has_an_identity_of_its_own);
    test_run("tailer/flush-splits-a-refused-chunk", test_flush_splits_a_refused_chunk);
    test_run("tailer/flush-expired-waits-for-lines-still-in-the-file",
             test_flush_expired_waits_for_lines_still_in_the_file);
    test_run("tailer/flush-expired-asks-the-file", test_flush_expired_asks_the_file);
    test_run("tailer/a-group-at-its-caps-takes-no-line", test_a_group_at_its_caps_takes_no_line);
    test_run("tailer/auto-pino-head-locks-node", test_auto_pino_head_locks_node);
    test_run("tailer/cut-fragment-flagged", test_cut_fragment_marks_the_record);
    test_run("tailer/cut-fragment-ships-nothing-past-the-gap",
             test_cut_fragment_ships_nothing_past_the_gap);
    test_run("tailer/malformed-never-locks", test_malformed_line_never_locks_auto);
    test_run("tailer/a-malformed-line-takes-its-neighbours-time",
             test_a_malformed_line_takes_its_neighbours_time);
    test_run("tailer/auto-node-and-klog", test_auto_locks_node_and_klog);
    test_run("tailer/auto-postgres", test_auto_locks_postgres);
    test_run("tailer/auto-go-panic", test_auto_locks_go_on_a_panic_head);
    test_run("tailer/auto-timestamp-outranks-panic", test_auto_timestamp_outranks_a_later_panic);
    test_run("tailer/node-dump-one-record", test_node_error_dump_is_one_record);
    test_run("tailer/a-long-line-read-whole-is-cut", test_a_long_line_read_whole_is_cut);
    test_run("tailer/an-empty-first-line-is-a-group-like-any-other",
             test_an_empty_first_line_is_a_group_like_any_other);
    test_run("tailer/a-discarded-tail-does-not-settle-past-an-open-group",
             test_a_discarded_tail_does_not_settle_past_an_open_group);
    test_run("tailer/cap-from-first-line", test_group_capped_at_its_first_line);
    test_run("tailer/record-cap-holds-across-a-group", test_record_cap_holds_across_a_group);
    test_run("tailer/refused-line-once", test_refused_line_arrives_exactly_once);
    test_run("tailer/refused-flush-keeps-join", test_refused_group_flush_keeps_the_join);
    test_run("tailer/refused-partial-once", test_refused_partial_close_not_doubled);
    test_run("tailer/flush-expired-timing", test_flush_expired_timing);
    test_run("tailer/flush-expired-waits-for-a-line-already-read",
             test_flush_expired_waits_for_a_line_already_read);
    test_run("tailer/flush-expired-counts-joins-only", test_flush_expired_counts_only_joined_groups);
    test_run("tailer/flush-expired-in-a-finished-file-is-no-cut",
             test_flush_expired_in_a_finished_file_is_no_cut);
    test_run("tailer/flush-eof-not-a-cut", test_flush_eof_ships_the_group_without_a_cut);
    test_run("tailer/flush-expired-finished-file", test_flush_expired_on_a_finished_file);
    test_run("tailer/shrunken-file-restarts", test_shrunken_file_restarts);
    test_run("tailer/resume-reads-back-its-neighbour", test_resume_reads_back_its_neighbour);
}
