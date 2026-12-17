/* Tests for the tailer's line assembly, run end to end through real files.
 * They cover CRI partial reassembly and keeping the two streams apart,
 * malformed lines, the multiline group limits, and what ML_AUTO may lock on.
 * test_multiline tests the classifier grammars. These tests cover the state
 * machine around them. */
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
    /* The real message length. msg[] holds a copy cut to fit, and the limits
     * apply to the real length. */
    size_t msg_len[SINK_MAX];
    char stream[SINK_MAX]; /* 'o' or 'e' */
    bool truncated[SINK_MAX];
    bool reassembled[SINK_MAX];
    bool joined[SINK_MAX];
    uint64_t ts_ns[SINK_MAX];
    uint64_t end[SINK_MAX]; /* end_offset */
    uint64_t safe[SINK_MAX]; /* safe_end */
    int  n;
    int  refuse; /* refuses this many emits first, as a full queue does */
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

/* Writes `content` to a scratch file, opens it as a new source and pumps it
 * dry through `t`. If `path_out` is given, it receives the file's name, so
 * that the test can shrink or grow the file later. It must hold
 * sizeof(FEED_PATH) bytes. Without `path_out`, the file is deleted. */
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

/* Writes `content` to a scratch file and pumps it dry through `t`. The file
 * is deleted. */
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

/* --- resuming in the middle of a file --------------------------------- */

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

/* Returns the `skipping` flag and the last CRI time of a source over
 * `content`, after source_seek() to `at` and tailer_resume(). */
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

/* Checks that tailer_resume() logs a warning when it cannot read the bytes
 * before its position. The position may be inside a line, and the rest of
 * that line is then sent as a separate record. */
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

/* Checks what tailer_resume() reads from the bytes before its position. It
 * finds whether the position is inside a line, and the time of the nearest
 * line with a time. That is the line the position ends or is inside, or an
 * earlier one if those have no time. A line that starts before the look-back
 * window, or a position at byte 0, gives no time. Only a recorded position
 * inside a line marks a cut line whose rest is dropped. A position set at the
 * end of a file that lost its tail is no cut, and the bytes written there
 * next are read as usual. */
static void test_resume_reads_back_its_neighbour(void)
{
    static const char T1[] = "2026-08-21T09:00:01.000000000Z";
    static const char T2[] = "2026-08-21T09:00:02.000000000Z";
    char              text[256];
    int n = snprintf(text, sizeof(text), "%s stdout F one\n%s stdout F two\nno time\n", T1, T2);
    size_t len = (size_t)n;
    size_t one = strlen(T1) + strlen(" stdout F one\n");
    /* Inside the second line's message, where a cut can be. */
    size_t cut = one + strlen(T2) + strlen(" stdout F t");

    resumed r = resume_at(text, len, one, true); /* at a line's end */
    CHECK(!r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T1));

    r = resume_at(text, len, cut, true);
    CHECK(r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T2));

    /* The same position, but not a recorded one. It is the end of a file
     * that lost the rest of a line that was already delivered. */
    r = resume_at(text, len, cut, false);
    CHECK(!r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T2));

    /* Inside the second line's timestamp. Only a write that races the scan
     * can leave a position there. The bytes there are not a line yet, so the
     * time comes from the line before. */
    r = resume_at(text, len, one + 10, true);
    CHECK(r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T1));

    r = resume_at(text, len, len, true); /* past a line with no time */
    CHECK(!r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T2));

    r = resume_at(text, len, 0, true);
    CHECK(!r.skipping);
    CHECK_U64(r.last_cri_ns, 0);

    /* One line longer than the look-back window. Its start is out of reach,
     * and the bytes in reach are not a whole line. */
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

    /* A line exactly as long as the look-back window, after another line.
     * It starts where the window starts, and the newline in the byte before
     * the window shows that. */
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

    /* A file shorter than the position was truncated. Nothing is read back,
     * and the next read starts the file again. */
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

/* Checks that a short read marks the end of the file. A read that returns
 * fewer bytes than requested means the file is at its end, so no extra read
 * is needed to confirm it. One pass reads the lines and sets `eof`. Data
 * appended later is read by the next pass. A file truncated in place is
 * detected by the read that returns nothing. */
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

    /* More data arrives. The next pass reads it and reaches the end
     * again. */
    const char *third = TS " stdout F three\n";
    CHECK(write(fd, third, strlen(third)) == (ssize_t)strlen(third));
    src->maybe_more = true;
    CHECK(tailer_pump(&t, src, 4096, &blocked) == strlen(third));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "three");
    CHECK(src->eof);

    /* A read that returns all the bytes requested does not show the end.
     * The budget here is one line, and the next line is still unread. */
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

    /* The file is truncated in place. The next read returns nothing, and
     * that read detects the truncation. */
    CHECK(ftruncate(fd, 0) == 0);
    src->maybe_more = true;
    CHECK(tailer_pump(&t, src, 4096, &blocked) == 0);
    CHECK_U64(src->read_offset, 0);

    close(fd);
    unlink(path);
    source_release(src);
    tailer_free(&t);
}

/* Checks that the read buffer exists only while files are being read. The
 * first read allocates it. It is kept while bytes pass through it in each
 * checkpoint interval, and freed after two intervals in a row with none. The
 * next read allocates it again and reads the same way as the first. */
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

    /* Bytes were read since the last call, so the buffer is kept and the
     * count starts over. */
    tailer_rest(&t);
    CHECK(t.chunk != nullptr);
    /* A call that finds no reads only records that. */
    tailer_rest(&t);
    CHECK(t.chunk != nullptr);
    /* The next call frees the buffer. */
    tailer_rest(&t);
    CHECK(t.chunk == nullptr);
    tailer_rest(&t); /* another call changes nothing */
    CHECK(t.chunk == nullptr);

    /* The file grows. Reading it allocates the buffer again. */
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

/* The runtime copies stdout and stderr separately, so a complete line of one
 * stream can appear between a fragment of the other stream and its last
 * piece. Each stream keeps its own partial line, and lines of different
 * streams are never joined. */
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

/* Checks that retiring a file flushes the open partial line of each stream
 * as a record of that stream. Both are marked truncated, because the file
 * ended without their F lines. */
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

/* Checks the partial line at the end of a finished file. The file of an
 * earlier container instance gets no more writes once the next instance has
 * a file. It ends in a P line when the container's last output had no
 * newline, because containerd and CRI-O write it that way at exit. Nothing
 * will complete that line, and nothing cut it. So it ships as a whole line,
 * not marked truncated and not counted as cut by the size limit. */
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

    /* The same when the file was closed before its end was flushed. */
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

/* Checks that the shutdown flush keeps an open group on a file that is *not*
 * going away. The group may be the first line of a trace whose frames are not
 * read yet. If it were shipped, it would go out alone, and the frames would
 * arrive after the restart as a separate record. Kept, the group continues
 * as if no flush had happened. */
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

/* Checks that the shutdown flush keeps the two open fragments of a file that
 * is *not* going away, as it keeps an unfinished line in `pending`. If they
 * were emitted, a truncated first part would ship now, and the closing
 * fragment would ship after the restart as a second record without a mark.
 * Kept, the record is read again whole after the restart, because no
 * acknowledgement can move the position past a fragment's first byte (see
 * the safe_end tests below). */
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

/* Records the last entry of each stream: seen[0] and seen[1] get the
 * safe_end of stdout and stderr, seen[2] and seen[3] their end_offset. */
static bool capture_safe_end(void *ud, const entry *e)
{
    uint64_t *seen = ud;
    seen[e->stream == LOG_STREAM_STDERR ? 1 : 0] = e->safe_end;
    seen[2 + (e->stream == LOG_STREAM_STDERR ? 1 : 0)] = e->end_offset;
    return true;
}

/* Checks that an acknowledgement cannot move the position past an open
 * fragment on the other stream. Here stdout's P line is followed by a
 * complete stderr line. That line's entry ends after the fragment, but its
 * safe_end is the fragment's first byte. Otherwise a crash between its
 * acknowledgement and stdout's F line would resume after the fragment and
 * ship the record without its first part. The closing F line contains the
 * fragment, so its safe_end is its own end. */
static void test_safe_end_stops_at_an_open_fragment(void)
{
    tailer   t;
    uint64_t seen[4] = { 0 };
    CHECK(tailer_init(&t, 4096, 256, 512, capture_safe_end, seen));

    const char *head = TS " stdout P big-head \n";
    const char *mid  = TS " stderr F interloper\n";
    source     *src  = feed(&t, TS " stdout F before\n");
    uint64_t    before_end = seen[2];
    CHECK_U64(seen[0], before_end); /* no open fragment, so its own end */
    source_release(src);

    src = feed(&t, TS " stdout P big-head \n" TS " stderr F interloper\n" TS
                   " stdout F big-tail\n");
    /* The stderr line ends after the fragment, but its safe_end is where
     * the fragment starts, byte 0 here. */
    CHECK_U64(seen[3], strlen(head) + strlen(mid));
    CHECK_U64(seen[1], 0);
    /* The safe_end of the reassembled record is its own end. */
    CHECK_U64(seen[0], seen[2]);
    CHECK(seen[2] > seen[3]);
    source_release(src);
    tailer_free(&t);
}

/* Checks a group on the fragment's own stream that is flushed while the
 * closing fragment is delivered. The group is a line that is not in CRI
 * format. The runtime never writes one between a fragment's pieces, but a
 * damaged or torn file can contain one. The group ends after the fragment
 * starts and contains none of it, so its safe_end is the fragment's start,
 * as for a group on the other stream. Otherwise its acknowledgement would
 * move the position past the fragment's first part before anything shipped
 * it, and a restart at that point would read the closing piece alone. The
 * test covers both ways a fragment closes: by its last piece, and by its
 * file going away. */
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

/* The same stderr line, but with a rule that keeps it open as a group until
 * the stream switches back. The group is then flushed while the closing
 * fragment is delivered. The fragment is still open at that moment, so the
 * group's safe_end is the fragment's start, as for the single line in
 * test_safe_end_stops_at_an_open_fragment. */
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

/* Checks that a fragment flushed from a file that is going away has its own
 * end as safe_end, not its start, because the record contains the
 * fragment. */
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

/* Collects the entry and acknowledges it at once, up to its safe_end. The
 * source's safe offset is then where a restart would resume. */
static bool collect_and_settle(void *ud, const entry *e)
{
    if (!collect(ud, e))
        return false;
    uint64_t seq;
    CHECK(source_track(e->src, e->safe_end, &seq));
    source_ack(e->src, seq);
    return true;
}

/* Checks the end offset of a fragment flushed from a file that is going
 * away. Elasticsearch's _id and Cloud Logging's insertId are built from the
 * end offset, so a second record with the same end offset is dropped as a
 * duplicate. Here the container died in the middle of a long line and wrote
 * its last line on the other stream. The fragment's end offset is the end of
 * its own last piece, not the end of the file, where that last line ends.
 * The position still reaches the end of what was read. */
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

    /* Both streams end in a fragment. Each fragment gets its own end
     * offset. */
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

/* A pino line starts with a bracketed time, which the timestamp classifier
 * also accepts. The mode that ML_AUTO locks decides whether an Error line and
 * its frames form their own record (node) or join the line before
 * (timestamp). ML_AUTO checks for node first. */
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

/* Checks a P fragment that the reader cut at max_line_bytes. The record's
 * text ends at the cut. The record must still be marked truncated when it is
 * emitted, although the F line is whole, and the F line's text must not be
 * appended after the gap. */
static void test_cut_fragment_marks_the_record(void)
{
    tailer t;
    sink   s;
    /* 128-byte reads, a 100-byte line limit and a P line of about 360
     * bytes, so the line is cut and spans several reads. */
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

/* Checks that a record from a cut fragment ends at the cut. The gap can hold
 * what redaction matches on, here the key "password", while the value goes on
 * in the later pieces. If those pieces were appended after the gap, the value
 * would ship as ordinary text. So the record holds only the first part. */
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

/* --- ML_AUTO and malformed lines -------------------------------------- */

/* A torn line is shipped raw, so it starts with the runtime's CRI timestamp.
 * ML_AUTO must not take that timestamp as the application's format and lock
 * timestamp joining. Otherwise the records of a JSON file would be joined
 * together. */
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

/* Checks that a line that is not in CRI format gets the time of the last
 * earlier line in the file that has one. That time is close to when the line
 * was written, and it is the same however late and however often the file is
 * read. Only when such a line is the first line read from the file does it
 * get the current clock time. */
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

/* Checks that ML_AUTO locks a mode per stream. On stdout, a pino line locks
 * node joining, and the indented field line after it joins it. On stderr, a
 * klog header locks indented joining, and the tab-indented detail line joins
 * it. */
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

/* Checks that a stream starting with a PostgreSQL line locks postgres
 * joining, not timestamp joining, which the same line would also match. The
 * error's DETAIL and STATEMENT lines join the error, a statement's
 * tab-indented lines join the statement, and the next line with a severity
 * tag starts a new record. */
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

/* Checks that a stream starting with a Go panic locks go joining. The whole
 * dump after the panic line is one record: the blank line, the goroutine
 * header, the frames and the closing exit status. The next line that starts
 * in column zero starts a new record. */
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

/* Checks that the first match decides the mode. A stream whose first line
 * has a timestamp keeps timestamp joining. A later panic joins the record
 * before it, as every line without a timestamp does, so the dump still
 * arrives whole under that line. */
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

/* Checks the output of console.error(err) for an error with its own
 * properties. The frames, the object literal and the closing brace form one
 * record, and the brace ends it. */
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

/* --- group limits ---------------------------------------------------- */

/* Checks that a line longer than max_line_bytes is cut even when one read
 * returns all of it. Whether the newline is in the same read depends only on
 * where the read ends. If such a line were shipped whole, the limit would
 * apply to reads, not to lines. */
static void test_a_long_line_read_whole_is_cut(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr); /* 256-byte line limit, 4096-byte reads */

    char text[2048];
    int  n = snprintf(text, sizeof(text), TS " stdout F ");
    memset(text + n, 'a', 1000);
    n += 1000;
    n += snprintf(text + n, sizeof(text) - (size_t)n, "\n" TS " stdout F next\n");
    source *src = feed(&t, text);

    CHECK_U64((uint64_t)s.n, 2);
    CHECK(s.truncated[0]);
    CHECK(s.msg_len[0] < 256);
    /* The record's end offset is the end of the whole line. Once it is
     * acknowledged, the position is past the line, and its rest is not read
     * again as a new line. */
    CHECK_U64(s.end[0], strlen(TS " stdout F ") + 1000 + 1);
    CHECK_STR(s.msg[1], "next");
    CHECK(!s.truncated[1]);
    source_release(src);
    tailer_free(&t);
}

/* Checks that an empty line opens a group like any other line, and that the
 * next lines are classified against it. The group's text is empty. If the
 * buffer has never held anything, it has no memory, and the classifier must
 * not read that as "no group open". Otherwise the indented line after an
 * empty first line would start its own record in the file's first group, but
 * join the group in later ones. */
static void test_an_empty_first_line_is_a_group_like_any_other(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);

    /* An empty line as the file's first group, and again after another
     * group. */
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

/* Checks that the dropped rest of a cut line does not move the position past
 * an open group. The rest of a line cut at max_line_bytes is acknowledged
 * when its newline arrives, so that a restart does not read it as new lines.
 * But the first part of the cut line may be in a group that is still open.
 * Moving the position past the group's first line would skip lines that are
 * not shipped yet, and a restart before the group is flushed would lose them.
 * So the position stays at the open group's start, as it does at an open
 * fragment. */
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
    memset(text + n, 'x', 300); /* no newline yet */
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
    CHECK_U64(src->safe_offset, 0);   /* its first line is not shipped yet */

    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK(s.truncated[0]);
    unlink(path);
    source_release(src);
    tailer_free(&t);
}

/* Checks that max_lines: 1 closes every group at its first line. The limit
 * applies from the first line, not one line later. A one-line group closed
 * by the limit is not counted as a cut, because each line ships whole. */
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

/* Checks that input.max_record_bytes limits a joined record, and that every
 * line of the group still ships.
 *
 * This happens with an ordinary configuration. A multiline rule sized for
 * long stack traces runs under a record limit sized for everything else, so
 * the group reaches max_record_bytes long before the rule's max_bytes would
 * close it. The line that would take the group past the limit closes it, as
 * max_bytes would, and starts the next group. So the trace arrives in
 * records that each fit. If the record were cut instead, it would lose the
 * end of that line, and every later line until the rule closed the group
 * would go into a record with no room left. */
static void test_record_cap_holds_across_a_group(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    r.max_lines      = 1000;
    r.max_bytes      = 64u * 1024u; /* far above the 512-byte record limit */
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
        /* tailer_for() passes 512 as max_record_bytes. */
        if (s.msg_len[i] > 512)
            test_failf(__FILE__, __LINE__, "a record of %zu bytes under a 512-byte cap",
                       s.msg_len[i]);
        gn += (size_t)snprintf(got + gn, sizeof(got) - gn, "%s%s", i ? "\n" : "", s.msg[i]);
    }
    /* Every line arrives once, in order. */
    CHECK_STR(got, want);
    /* The limit closed every group except the last, which the flush
     * closed. */
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts + (uint64_t)s.n - 1);

    source_release(src);
    tailer_free(&t);
}

/* --- backpressure, where a refused entry is emitted again exactly once --- */

/* Checks that a flush splits a refused chunk into lines. A refused line stays
 * in the source's buffer, followed by the rest of its chunk. A file excluded
 * while the line is held there is never pumped again, so the flush that
 * closes it must split those lines itself, not ship the buffer as one
 * record. */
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

/* A refused group flush removes the closing line it just appended. The
 * retry must not add a second copy of that line to the record. */
static void test_refused_group_flush_keeps_the_join(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_NODE;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    s.refuse    = 1; /* refuses the ML_END flush of the dump */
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

/* The same for a refused partial close. The F fragment's bytes must appear
 * once in the reassembled record, not once per retry. */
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

/* Checks the flush timer. Before the deadline, nothing happens. After the
 * deadline, a refused flush keeps the group, and an accepted one ships it. */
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

/* Checks that a timeout counts a cut only for a joined group of more than
 * one line. A one-line group closed by the timeout is a complete record. */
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

/* Checks that the timeout keeps a group open while its lines are still in the
 * file. Lines can be written while the event loop is stalled, for example by
 * a resolver outage or a paused VM. When the loop runs again, the timer finds
 * the group past its deadline. The inotify events from the stall mark the
 * file as having more data, and the read pass runs after the timer. The group
 * stays open until those lines are read. If the timeout closed it first, the
 * trace would ship as its first line alone, counted as a cut, and its frames
 * as a separate record. */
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
    src->maybe_more = true; /* as the inotify handler sets it */

    CHECK(tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 0);
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], "head\n  frame");
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);

    /* With nothing more to read, the timeout closes the group. */
    source_release(src);
    src = feed(&t, TS " stdout F alone\n" TS " stdout F   and its frame\n");
    CHECK(!tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[1], "alone\n  and its frame");
    source_release(src);
    unlink(path);
    tailer_free(&t);
}

/* The same case before any inotify event is read. The loop runs the work
 * pass before it reads inotify. So after a stall, such as a timer callback
 * that waited on the disk, the frame is in the file and no event has reported
 * it yet. The tailer finds it because the file is longer than what was
 * read. */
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

/* Checks that a group at its limit takes no more lines. With max_lines 1,
 * every line is a record, even when a flush is refused. Here the flush that
 * closes the group at its first line is refused. The next line, an indented
 * continuation, ships that group first and opens its own, instead of joining
 * it past the limit. A refused group at its limit is due at once, so the
 * timer retries it on its next pass. */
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

/* Checks that the timeout does not close a group whose next line was already
 * read. Here that line was refused because the sink is full. The container
 * is still writing, and only the sink is blocked. Closing the group by the
 * timeout would count a cut for every open group in every sink outage longer
 * than flush_timeout, or split a group whose held line belongs to it. So the
 * group stays open until that line is emitted, which ends it as usual. */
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

    /* The sink has room again, and the deadline has passed. The timeout
     * runs first. */
    s.refuse = 0;
    CHECK(tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 0);
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));

    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "head\n  one\n  two");
    CHECK_STR(s.msg[1], "next\n  more of next");
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);

    /* A torn line does not count as a line already read. A container that
     * stops in the middle of a line has stopped writing, so its group is
     * closed at the deadline. */
    source_release(src);
    src = feed(&t, TS " stdout F head\n" TS " stdout F   one\n" TS " stdout F tor");
    CHECK(src->pending.len > 0);
    CHECK(!tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "head\n  one");
    source_release(src);
    tailer_free(&t);
}

/* Checks a file that nothing will write to again, because its container
 * terminated or its pod ended, and that is read to its end. A group the
 * timeout closes there ended with the file, as in a rotated file, so it is
 * not counted as a cut. */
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

/* Checks a rotated file read to its end. tailer_flush_eof() ships the joined
 * group at once and whole, and does not count a cut, because the record ended
 * with the file. A refused emit keeps the group for the caller to retry, as
 * every flush here does. */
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
    CHECK_U64((uint64_t)s.n, 0); /* the group is still open */

    s.refuse = 1;
    CHECK(!tailer_flush_eof(&t, src)); /* refused, so the group is kept */
    CHECK(tailer_has_buffered(src));

    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK(s.joined[0]);
    CHECK_STR(s.msg[0], "head\n  under it");
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    source_release(src);
    tailer_free(&t);
}

/* Checks a rotated file that was read to its end, but whose flush at that
 * time was refused. When the deadline passes, the timer ships the joined
 * group without counting a cut, because the end of the file is not a
 * limit. */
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
    CHECK(src->eof); /* feed() reads the file to its end */

    CHECK(!tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK(s.joined[0]);
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    source_release(src);
    tailer_free(&t);
}

/* Checks that reading restarts at offset 0 after a file shrinks, because it
 * was truncated in place, and that the content written after the truncation
 * is not lost. */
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

    pump_dry(&t, src); /* detects the shrink */
    pump_dry(&t, src); /* reads from offset 0 */
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "after truncation");
    source_release(src);
    tailer_free(&t);
}

/* Checks that lines are split directly from the read chunk, and that a
 * source keeps only the unfinished part of a line between reads, not the
 * chunk. A file that fills several chunks with whole lines therefore keeps a
 * small buffer. Every line arrives once and in order, and a line split by a
 * chunk boundary arrives whole. */
static void test_busy_file_keeps_a_residue_not_a_chunk(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);

    /* Sixty lines of 111 bytes each. Reads are limited to the room in the
     * source's 8-slot ring, so the file takes several reads, and the read
     * boundaries fall inside lines. */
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

    /* Every line ended with a newline, so nothing is pending. The buffer
     * never grew to the size of a read. */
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
