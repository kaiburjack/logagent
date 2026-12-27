#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "deflate.h"
#include "log.h"
#include "lz4.h"
#include "memstat.h"
#include "multiline.h"
#include "source.h"
#include "suites.h"
#include "tailer.h"
#include "test.h"

#define TS "2026-08-21T09:00:00.000000000Z"

enum { SINK_MAX = 64, SINK_MSG = 768 };

typedef struct {
    char msg[SINK_MAX][SINK_MSG];
    size_t msg_len[SINK_MAX];
    char stream[SINK_MAX];
    bool truncated[SINK_MAX];
    bool reassembled[SINK_MAX];
    bool joined[SINK_MAX];
    bool malformed[SINK_MAX];
    uint32_t lines[SINK_MAX];
    uint64_t ts_ns[SINK_MAX];
    uint64_t start[SINK_MAX];
    uint64_t end[SINK_MAX];
    uint64_t safe[SINK_MAX];
    int  n;
    int  refuse;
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
    s->malformed[s->n]   = e->malformed;
    s->lines[s->n]       = e->line_count;
    s->ts_ns[s->n]       = e->ts_ns;
    s->start[s->n]       = e->start_offset;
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
        src->fd = open("/tmp", O_RDONLY | O_DIRECTORY);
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

static void test_resume_reads_back_its_neighbour(void)
{
    static const char T1[] = "2026-08-21T09:00:01.000000000Z";
    static const char T2[] = "2026-08-21T09:00:02.000000000Z";
    char              text[256];
    int n = snprintf(text, sizeof(text), "%s stdout F one\n%s stdout F two\nno time\n", T1, T2);
    size_t len = (size_t)n;
    size_t one = strlen(T1) + strlen(" stdout F one\n");
    size_t cut = one + strlen(T2) + strlen(" stdout F t");

    resumed r = resume_at(text, len, one, true);
    CHECK(!r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T1));

    r = resume_at(text, len, cut, true);
    CHECK(r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T2));

    r = resume_at(text, len, cut, false);
    CHECK(!r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T2));

    r = resume_at(text, len, one + 10, true);
    CHECK(r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T1));

    r = resume_at(text, len, len, true);
    CHECK(!r.skipping);
    CHECK_U64(r.last_cri_ns, ns_of(T2));

    r = resume_at(text, len, 0, true);
    CHECK(!r.skipping);
    CHECK_U64(r.last_cri_ns, 0);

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

    r = resume_at(text, len, len + 100, true);
    CHECK(!r.skipping);
    CHECK_U64(r.last_cri_ns, 0);
}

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

static void test_only_finished_fragments_share_storage(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);
    t.max_line_bytes = t.max_record_bytes = 16384;
    char text[6001], line[6200];
    memset(text, 'x', sizeof(text) - 1);
    text[sizeof(text) - 1] = '\0';
    snprintf(line, sizeof(line), TS " stdout P %s\n" TS " stdout F tail\n", text);
    source *a = feed(&t, line);
    CHECK_U64(s.n, 1);
    CHECK_U64(s.msg_len[0], 6004);
    CHECK(!a->partial[0]);
    source_fragment *spare = t.fragment_spare;
    CHECK(spare != nullptr);

    // The failed emit must retain both the open fragment and its ownership.
    s.refuse = 2;
    snprintf(line, sizeof(line), TS " stderr P %s\n" TS " stderr F end\n", text);
    source *b = feed(&t, line);
    CHECK_U64(s.n, 1);
    CHECK(b->partial[1] == spare);
    if (b->partial[1])
        CHECK_MEM(b->partial[1]->msg.p, b->partial[1]->msg.len, text);
    CHECK(!t.fragment_spare);
    tailer_rest(&t);
    pump_dry(&t, b);
    CHECK_U64(s.n, 2);
    CHECK_U64(s.msg_len[1], 6003);
    CHECK(s.stream[1] == 'e' && s.reassembled[1]);
    CHECK(!b->partial[1]);
    CHECK(t.fragment_spare == spare);
    tailer_rest(&t);
    CHECK(!t.fragment_spare);
    source_release(a);
    source_release(b);
    tailer_free(&t);
}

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

    const char *third = TS " stdout F three\n";
    CHECK(write(fd, third, strlen(third)) == (ssize_t)strlen(third));
    src->maybe_more = true;
    CHECK(tailer_pump(&t, src, 4096, &blocked) == strlen(third));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "three");
    CHECK(src->eof);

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

    CHECK(ftruncate(fd, 0) == 0);
    src->maybe_more = true;
    CHECK(tailer_pump(&t, src, 4096, &blocked) == 0);
    CHECK_U64(src->read_offset, 0);

    close(fd);
    unlink(path);
    source_release(src);
    tailer_free(&t);
}

static void test_read_buffer_rests_and_comes_back(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);
    CHECK(t.chunk == nullptr);

    char    path[sizeof(FEED_PATH)];
    source *src = feed_file(&t, TS " stdout F one\n" TS " stdout F two\n", path);
    CHECK_U64((uint64_t)s.n, 2);
    CHECK(t.chunk != nullptr);

    tailer_rest(&t);
    CHECK(t.chunk != nullptr);
    tailer_rest(&t);
    CHECK(t.chunk != nullptr);
    tailer_rest(&t);
    CHECK(t.chunk == nullptr);
    tailer_rest(&t);
    CHECK(t.chunk == nullptr);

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

static bool collect_using_window(void *ud, const entry *e)
{
    buf *w = stream_window();
    CHECK(buf_putc(w, 'x') == 0);
    return collect(ud, e);
}

static void test_finished_streams_release_the_read_window(void)
{
    buf packed = BUF_INIT;
    for (unsigned i = 0; i < 2; i++) {
        buf_reset(&packed);
        if (i == 0) {
            gzip_ctx *g = gzip_shared();
            CHECK(g && gzip_stream_begin(g, &packed, 3) == 0);
            CHECK(g && gzip_stream_feed(g, &packed, "abc", 3) == 0);
            CHECK(g && gzip_stream_end(g, &packed) == 0);
        } else {
            lz4_ctx *z = lz4_shared();
            CHECK(z && lz4_stream_begin(z, &packed, 3) == 0);
            CHECK(z && lz4_stream_feed(z, &packed, "abc", 3) == 0);
            CHECK(z && lz4_stream_end(z, &packed) == 0);
        }
        buf *w = stream_window();
        CHECK(!w->len && w->cap >= 65536 && w->cap <= STREAM_WINDOW_KEEP);
        tailer t;
        sink   s;
        tailer_for(&t, &s, nullptr);
        t.read_chunk = 65536;
        source *src = feed(&t, TS " stdout F next\n");
        CHECK(!t.chunk);
        CHECK_STR(s.msg[0], "next");
        source_release(src);
        tailer_free(&t);
    }
    buf_free(&packed);
    stream_window_free();
}

static void test_read_borrows_an_empty_compression_window(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);
    stream_window_free();
    buf *w = stream_window();
    CHECK(buf_reserve(w, t.read_chunk) == 0);
    CHECK(buf_puts_lit(w, "in use") == 0);
    char    path[sizeof(FEED_PATH)];
    source *src = feed_file(&t, TS " stdout F one\n", path);
    CHECK(t.chunk != nullptr);
    CHECK_MEM(w->p, w->len, "in use");
    CHECK_STR(s.msg[0], "one");

    int fd = open(path, O_WRONLY | O_APPEND);
    CHECK(fd >= 0);
    unlink(path);
    const char *more = TS " stdout F two\n" TS " stdout F three\n";
    CHECK(write(fd, more, strlen(more)) == (ssize_t)strlen(more));
    buf_reset(w);
    char *storage = w->p;
    s.refuse = 1;
    bool blocked;
    CHECK_U64(tailer_pump(&t, src, 4096, &blocked), strlen(more));
    CHECK(blocked && !t.chunk && w->p == storage && !w->len);
    memset(w->p, '!', w->cap);
    pump_dry(&t, src);
    CHECK_STR(s.msg[1], "two");
    CHECK_STR(s.msg[2], "three");

    t.emit = collect_using_window;
    CHECK(write(fd, more, strlen(more)) == (ssize_t)strlen(more));
    close(fd);
    CHECK_U64(tailer_pump(&t, src, 4096, &blocked), strlen(more));
    CHECK(!blocked && !t.chunk);
    CHECK_MEM(w->p, w->len, "xx");
    CHECK_STR(s.msg[3], "two");
    CHECK_STR(s.msg[4], "three");
    stream_window_free();
    source_release(src);
    tailer_free(&t);
}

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

static void test_flush_emits_each_streams_partial(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);
    source *src = feed(&t, TS " stdout P out-half \n" TS " stderr P err-half \n");
    CHECK_U64((uint64_t)s.n, 0);
    CHECK(tailer_has_buffered(src));
    src->retired = true;
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "out-half ");
    CHECK(s.stream[0] == 'o' && s.truncated[0] && s.reassembled[0]);
    CHECK_STR(s.msg[1], "err-half ");
    CHECK(s.stream[1] == 'e' && s.truncated[1] && s.reassembled[1]);
    source_release(src);
    tailer_free(&t);
}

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

static void test_flush_keeps_a_live_files_partials(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);
    source *src = feed(&t, TS " stdout P out-half \n" TS " stderr P err-half \n");
    CHECK(tailer_has_buffered(src));
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 0);
    CHECK(tailer_has_buffered(src));
    source_release(src);
    tailer_free(&t);
}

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
    CHECK_U64(seen[0], before_end);
    source_release(src);

    src = feed(&t, TS " stdout P big-head \n" TS " stderr F interloper\n" TS
                   " stdout F big-tail\n");
    CHECK_U64(seen[3], strlen(head) + strlen(mid));
    CHECK_U64(seen[1], 0);
    CHECK_U64(seen[0], seen[2]);
    CHECK(seen[2] > seen[3]);
    source_release(src);
    tailer_free(&t);
}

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

static bool collect_and_settle(void *ud, const entry *e)
{
    if (!collect(ud, e))
        return false;
    uint64_t seq;
    CHECK(source_track(e->src, e->safe_end, &seq));
    source_ack(e->src, seq);
    return true;
}

static void test_empty_partial_does_not_hold_the_position(void)
{
    tailer t;
    sink   s = { 0 };
    CHECK(tailer_init(&t, 4096, 256, 512, collect_and_settle, &s));
    source *src = feed(&t, TS " stdout P \n");
    CHECK_U64((uint64_t)s.n, 0);
    CHECK_U64(src->safe_offset, src->read_offset);
    source_release(src);

    src = feed(&t, TS " stdout P \n" TS " stderr F first\n" TS " stderr F second\n");
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_U64(src->safe_offset, src->read_offset);
    CHECK(!tailer_has_buffered(src));
    source_release(src);

    src = feed(&t, TS " stderr P head\n" TS " stdout P \n");
    CHECK_U64(src->safe_offset, 0);
    src->finished = true;
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "head");
    CHECK_U64(src->safe_offset, src->read_offset);
    source_release(src);
    tailer_free(&t);
}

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

static void test_cut_fragment_marks_the_record(void)
{
    tailer t;
    sink   s;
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

static void test_buffered_head_keeps_cri_status(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, "broken\n" TS " stdout F   detail\n"
                           "single\n" TS " stdout F valid\n"
                           "  torn detail\n"
                           "last broken\n");
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[0], "broken\n  detail");
    CHECK(s.joined[0] && s.malformed[0]);
    CHECK_STR(s.msg[1], "single");
    CHECK(!s.joined[1] && s.malformed[1]);
    CHECK_STR(s.msg[2], "valid\n  torn detail");
    CHECK(s.joined[2] && !s.malformed[2]);

    r.mode = ML_TIMESTAMP;
    tailer_refresh_group(&t, src);
    s.refuse = 1;
    CHECK(tailer_flush_expired(&t, src, now_mono_ms()));
    CHECK(!tailer_flush_expired(&t, src, now_mono_ms()));
    CHECK_U64((uint64_t)s.n, 4);
    CHECK_STR(s.msg[3], "last broken");
    CHECK(!s.joined[3] && s.malformed[3]);
    source_release(src);
    tailer_free(&t);
}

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

static void test_a_torn_first_line_is_dated_by_its_file(void)
{
    static const uint64_t born   = UINT64_C(1787302800123456789);
    static const char     text[] = "torn by a crash\n" "torn as well\n" TS " stdout F whole\n";
    uint64_t              before = now_real_ns();
    for (int known = 0; known < 2; known++) {
        char   path[sizeof(FEED_PATH)];
        tailer t;
        sink   s;
        tailer_for(&t, &s, nullptr);
        source *src   = feed_file(&t, "", path);
        src->birth_ns = known ? born : 0;
        int fd        = open(path, O_WRONLY | O_APPEND);
        CHECK(fd >= 0);
        unlink(path);
        for (int round = 0; round < 2; round++) {
            CHECK(ftruncate(fd, 0) == 0);
            pump_dry(&t, src);
            CHECK_U64(src->read_offset, 0);
            CHECK(write(fd, text, sizeof(text) - 1) == (ssize_t)sizeof(text) - 1);
            pump_dry(&t, src);
            CHECK_U64((uint64_t)s.n, 3);
            CHECK(s.malformed[0] && s.malformed[1] && !s.malformed[2]);
            if (known && !round)
                CHECK_U64(s.ts_ns[0], born);
            else
                CHECK(s.ts_ns[0] >= before && s.ts_ns[0] <= now_real_ns());
            CHECK(s.ts_ns[1] >= before && s.ts_ns[1] <= now_real_ns());
            CHECK_U64(s.ts_ns[2], ns_of(TS));
            s.n = 0;
        }
        close(fd);
        source_release(src);
        tailer_free(&t);
    }
}

static void test_only_a_torn_first_line_takes_its_files_time(void)
{
    static const uint64_t born = UINT64_C(1787302800123456789);
    static const struct {
        const char *text;
        uint64_t    from;
        bool        by_file;
    } CASES[] = {
        { "torn by a crash\n", 0, true },
        { "torn by a crash\ntorn as well\n", 16, false },
        { "{\"log\":\"up\\n\",\"stream\":\"stdout\",\"time\":\"2026-08-21T09:00:01Z\"}\n", 0, false },
    };
    for (size_t i = 0; i < _Countof(CASES); i++) {
        char     path[sizeof(FEED_PATH)];
        tailer   t;
        sink     s;
        uint64_t before = now_real_ns();
        tailer_for(&t, &s, nullptr);
        source *src   = feed_file(&t, "", path);
        src->birth_ns = born;
        int fd        = open(path, O_WRONLY | O_APPEND);
        CHECK(fd >= 0);
        unlink(path);
        CHECK(write(fd, CASES[i].text, strlen(CASES[i].text)) == (ssize_t)strlen(CASES[i].text));
        close(fd);
        source_seek(src, CASES[i].from);
        tailer_resume(src, true);
        pump_dry(&t, src);
        CHECK_U64((uint64_t)s.n, 1);
        CHECK(s.malformed[0]);
        if (CASES[i].by_file)
            CHECK_U64(s.ts_ns[0], born);
        else
            CHECK(s.ts_ns[0] >= before && s.ts_ns[0] <= now_real_ns());
        source_release(src);
        tailer_free(&t);
    }
}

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

static void test_auto_timestamp_keeps_logfmt_separate(void)
{
    static const char LINES[] =
        TS " stdout F " TS "\tinfo\tproxy ready\n"
        TS " stdout F start_time=" TS " method=GET path=\"/a b\" response_code=200\n"
        TS " stdout F method=POST path=/b response_code=503\n"
        TS " stdout F " TS "\terror\trequest failed\n"
        TS " stdout F     trace=abc span=def\n"
        TS " stdout F reason=invalid user input\n"
        TS " stdout F reason=foo detail=\"unfinished string\n"
        TS " stdout F " TS "\tinfo\trecovered\n";
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, LINES);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 5);
    CHECK_STR(s.msg[0], TS "\tinfo\tproxy ready");
    CHECK_STR(s.msg[1], "start_time=" TS " method=GET path=\"/a b\" response_code=200");
    CHECK_STR(s.msg[2], "method=POST path=/b response_code=503");
    CHECK(!s.joined[0] && !s.joined[1] && !s.joined[2]);
    CHECK_STR(s.msg[3], TS "\terror\trequest failed\n    trace=abc span=def\n"
                        "reason=invalid user input\nreason=foo detail=\"unfinished string");
    CHECK(s.joined[3]);
    CHECK_STR(s.msg[4], TS "\tinfo\trecovered");
    source_release(src);
    tailer_free(&t);

    r.mode = ML_TIMESTAMP;
    tailer_for(&t, &s, &r);
    src = feed(&t, LINES);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK(s.joined[0] && s.joined[1]);
    source_release(src);
    tailer_free(&t);
}

static void test_auto_mixed_records_after_startup(void)
{
    const char *input =
        TS " stdout F " TS "\tinfo\tproxy ready\n"
        TS " stdout F method=GET path=\"/a\"\r\n"
        TS " stdout F method=GET path=\"/b\"\r\n"
        TS " stdout F {\"level\":\"error\",\"msg\":\"failed\"}\n"
        TS " stdout F shutdown notice\n"
        TS " stdout F E0824 10:00:01.000000       1 x.go:1] failed\n"
        TS " stdout F \tpermission denied\n"
        TS " stdout F I0824 10:00:02.000000       1 x.go:1] ready\n"
        TS " stdout F 10.0.0.1 - - [18/Dec/2026:14:31:07 +0000] \"GET /ok HTTP/1.1\" 200 1\n"
        TS " stdout F 10.0.0.1 - - [18/Dec/2026:14:31:08 +0000] \"GET /b HTTP/1.1\" 404 2\n"
        TS " stdout F " TS " ERROR boom\n"
        TS " stdout F \tat Foo.java:7\n";
    multiline_rule r = multiline_rule_defaults();
    r.mode = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    s.refuse = 1;
    source *src = feed(&t, input);
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 10);
    CHECK_STR(s.msg[1], "method=GET path=\"/a\"\r");
    CHECK_STR(s.msg[2], "method=GET path=\"/b\"\r");
    CHECK_STR(s.msg[3], "{\"level\":\"error\",\"msg\":\"failed\"}");
    CHECK_STR(s.msg[4], "shutdown notice");
    CHECK_STR(s.msg[5], "E0824 10:00:01.000000       1 x.go:1] failed\n\tpermission denied");
    CHECK_STR(s.msg[6], "I0824 10:00:02.000000       1 x.go:1] ready");
    CHECK(strstr(s.msg[7], "GET /ok") && !s.joined[7]);
    CHECK(strstr(s.msg[8], "GET /b") && !s.joined[8]);
    CHECK_STR(s.msg[9], TS " ERROR boom\n\tat Foo.java:7");
    source_release(src);
    tailer_free(&t);
}

static void test_auto_mixed_diagnostics(void)
{
    static const char *const INPUT =
        TS " stdout F E1001 payment failed\n"
        TS " stdout F " TS " ERROR unexpected\n"
        TS " stdout F java.lang.Exception: failure\n"
        TS " stdout F \tat f()\n"
        TS " stdout F 2026-09-07 11:03:55.845 UTC [81] ERROR:  bad key\n"
        TS " stdout F 2026-09-07 11:03:55.846 UTC [81] DETAIL:  why\n"
        TS " stdout F 2026-09-07 11:03:55.846 UTC [92] DETAIL:  another backend\n"
        TS " stdout F " TS " INFO started\n"
        TS " stdout F Error: failed\n"
        TS " stdout F     at log (/app.js:1:2)\n"
        TS " stdout F TypeError [ERR_INVALID_ARG_TYPE]: invalid argument\n"
        TS " stdout F     at log (/app.js:2:2)\n"
        TS " stderr F E0824 10:00:01.000000       1 x.go:1] \"failed\" err=<\r\n"
        TS " stderr F \t{\"reason\":\"forbidden\"}\r\n"
        TS " stderr F  >\r\n"
        TS " stderr F \t{\"msg\":\"independent\"}\n"
        TS " stderr F panic: boom\n"
        TS " stderr F goroutine 1 [running]:\n"
        TS " stderr F main.main()\n"
        TS " stderr F \t/app/main.go:9 +0x1d\n"
        TS " stderr F I0824 10:00:02.000000       1 x.go:1] ready\n";
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, INPUT);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 11);
    CHECK_STR(s.msg[0], "E1001 payment failed");
    CHECK_STR(s.msg[1], TS " ERROR unexpected\njava.lang.Exception: failure\n\tat f()");
    CHECK_STR(s.msg[2], "2026-09-07 11:03:55.845 UTC [81] ERROR:  bad key\n"
                        "2026-09-07 11:03:55.846 UTC [81] DETAIL:  why");
    CHECK_STR(s.msg[3], "2026-09-07 11:03:55.846 UTC [92] DETAIL:  another backend");
    CHECK_STR(s.msg[4], TS " INFO started");
    CHECK_STR(s.msg[5], "Error: failed\n    at log (/app.js:1:2)");
    CHECK_STR(s.msg[6], "TypeError [ERR_INVALID_ARG_TYPE]: invalid argument\n    at log (/app.js:2:2)");
    CHECK_STR(s.msg[7], "E0824 10:00:01.000000       1 x.go:1] \"failed\" err=<\r\n"
                        "\t{\"reason\":\"forbidden\"}\r\n >\r");
    CHECK_STR(s.msg[8], "\t{\"msg\":\"independent\"}");
    CHECK_STR(s.msg[9], "panic: boom\ngoroutine 1 [running]:\nmain.main()\n\t/app/main.go:9 +0x1d");
    CHECK_STR(s.msg[10], "I0824 10:00:02.000000       1 x.go:1] ready");
    source_release(src);
    tailer_free(&t);
}

static void test_auto_structured_boundaries(void)
{
    static const char INPUT[] =
        TS " stdout F " TS "\tinfo\tproxy ready\n"
        TS " stdout F [" TS "] \"GET /ok HTTP/1.1\" 200 - 0 42 17 10 \"-\" \"demo\" \"id\" \"host\" \"svc\"\n"
        TS " stdout F next plain line\n"
        TS " stdout F " TS " INFO started\n"
        TS " stdout F   first detail\n"
        TS " stdout F TypeError: wrong type\n"
        TS " stdout F     at log (/app.js:1:2)\n"
        TS " stdout F TypeError: another\n"
        TS " stdout F     at f (/app.js:2:2)\n"
        TS " stdout F recovered\n"
        TS " stdout F " TS " ERROR request failed\n"
        TS " stdout F Traceback (most recent call last):\n"
        TS " stdout F   File \"app.py\", line 7\n"
        TS " stdout F     {\"foo\": \"bar\"}\n"
        TS " stdout F     ^^^^^^^^^^^^^^\n"
        TS " stdout F TypeError: invalid operand\n"
        TS " stdout F E0824 10:00:01.000000       1 x.go:1] \"failed\" err=<\n"
        TS " stdout F \tpermission denied\n"
        TS " stdout F  > detail=<\n"
        TS " stdout F \t{\"error\":\"second value\"}\n"
        TS " stdout F  > key=test\n"
        TS " stderr F SIGSEGV: segmentation violation\n"
        TS " stderr F PC=0x465b01 m=0 sigcode=1 addr=0x0\n"
        TS " stderr F \n"
        TS " stderr F goroutine 1 [running]:\n"
        TS " stderr F main.main()\n"
        TS " stderr F \t/app/main.go:9 +0x1d\n";
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, INPUT);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 10);
    CHECK(strstr(s.msg[1], "GET /ok") && !s.joined[1]);
    CHECK_STR(s.msg[2], "next plain line");
    CHECK_STR(s.msg[3], TS " INFO started\n  first detail");
    CHECK_STR(s.msg[4], "TypeError: wrong type\n    at log (/app.js:1:2)");
    CHECK_STR(s.msg[5], "TypeError: another\n    at f (/app.js:2:2)");
    CHECK_STR(s.msg[6], "recovered");
    CHECK_STR(s.msg[7], TS " ERROR request failed\nTraceback (most recent call last):\n"
                        "  File \"app.py\", line 7\n    {\"foo\": \"bar\"}\n"
                        "    ^^^^^^^^^^^^^^\nTypeError: invalid operand");
    CHECK_STR(s.msg[8], "E0824 10:00:01.000000       1 x.go:1] \"failed\" err=<\n"
                        "\tpermission denied\n > detail=<\n\t{\"error\":\"second value\"}\n > key=test");
    CHECK_STR(s.msg[9], "SIGSEGV: segmentation violation\nPC=0x465b01 m=0 sigcode=1 addr=0x0\n"
                        "\ngoroutine 1 [running]:\nmain.main()\n\t/app/main.go:9 +0x1d");
    source_release(src);
    tailer_free(&t);
}

static void test_auto_python_tracebacks(void)
{
#define PY_TRACE TS " stdout F Traceback (most recent call last):\r\n" \
                 TS " stdout F   File \"app.py\", line 1\r\n"          \
                 TS " stdout F     1/0\r\n"                           \
                 TS " stdout F ZeroDivisionError: division by zero\r\n"
    static const char INPUT[] =
        TS " stdout F May 2027 schedule\n"
        TS " stdout F 2026-99-99-invalid prefix\n"
        TS " stdout F 24:88:95 identifier\n"
        PY_TRACE
        TS " stdout F \r\n"
        TS " stdout F During handling of the above exception, another exception occurred:\r\n"
        TS " stdout F \r\n"
        PY_TRACE
        TS " stdout F INFO:root:resumed\n"
        TS " stdout F " TS " ERROR request failed\n"
        PY_TRACE PY_TRACE
        TS " stdout F INFO:root:done\n"
        TS " stdout F " TS " ERROR java\n"
        TS " stdout F java.lang.IllegalArgumentException: bad\n"
        TS " stdout F \tat Thing.run(Thing.java:33)\n";
#undef PY_TRACE
    static const char TRACE[] = "Traceback (most recent call last):\r\n"
                                "  File \"app.py\", line 1\r\n    1/0\r\n"
                                "ZeroDivisionError: division by zero\r";
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    s.refuse = 1;
    source *src = feed(&t, INPUT);
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 9);
    CHECK_STR(s.msg[0], "May 2027 schedule");
    CHECK_STR(s.msg[1], "2026-99-99-invalid prefix");
    CHECK_STR(s.msg[2], "24:88:95 identifier");
    CHECK(strstr(s.msg[3], "During handling") && strstr(s.msg[3], TRACE) == s.msg[3] &&
          strstr(s.msg[3] + 1, TRACE));
    CHECK_STR(s.msg[4], "INFO:root:resumed");
    CHECK(strstr(s.msg[5], TS " ERROR request failed\n") == s.msg[5] && strstr(s.msg[5], TRACE));
    CHECK_STR(s.msg[6], TRACE);
    CHECK_STR(s.msg[7], "INFO:root:done");
    CHECK_STR(s.msg[8], TS " ERROR java\njava.lang.IllegalArgumentException: bad\n"
                        "\tat Thing.run(Thing.java:33)");
    CHECK_U64(s.safe[8], strlen(INPUT));
    source_release(src);
    tailer_free(&t);
}

static void test_auto_error_context_and_access_boundaries(void)
{
#define HAPROXY "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7/1/6 200 4 " \
                "- - ---- 1/1/0/0/0 0/0 \"GET /root HTTP/1.0\""
    const char *input =
        TS " stdout F " TS " ERROR assertion failed\n"
        TS " stdout F AssertionError: expected 1\n"
        TS " stdout F \tat org.test.Hi.run(Hi.java:1)\n"
        TS " stdout F 2026/12/18 14:31:06 job failed:\n"
        TS " stdout F Error: deadline exceeded\n"
        TS " stdout F Call stack:\n"
        TS " stdout F \tfoo.go:12\n"
        TS " stdout F " HAPROXY "\n"
        TS " stdout F " HAPROXY "\n"
        TS " stderr F I0824 10:00:02.000000 x.go:1] hello\n"
        TS " stderr F \tdetail\n";
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, input);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 5);
    CHECK_STR(s.msg[0], TS " ERROR assertion failed\nAssertionError: expected 1\n"
                        "\tat org.test.Hi.run(Hi.java:1)");
    CHECK_STR(s.msg[1], "2026/12/18 14:31:06 job failed:\nError: deadline exceeded\n"
                        "Call stack:\n\tfoo.go:12");
    CHECK_STR(s.msg[2], HAPROXY);
    CHECK_STR(s.msg[3], HAPROXY);
    CHECK_STR(s.msg[4], "I0824 10:00:02.000000 x.go:1] hello\n\tdetail");
#undef HAPROXY
    source_release(src);
    tailer_free(&t);
}

static void test_auto_bracketed_levels_after_go_dump(void)
{
#define KLOG "I0824 10:00:02.000000       1 x.go:1] starting"
#define DNS_ERROR "[ERROR] plugin/errors: upstream timeout"
#define DNS_INFO "[INFO] plugin/reload: Running configuration SHA512 = 1b22"
    const char *input = TS " stdout F " KLOG "\n"
                        TS " stdout F panic: bad handler\n"
                        TS " stdout F [signal SIGSEGV: segmentation violation]\n"
                        TS " stdout F goroutine 1 [running]:\n"
                        TS " stdout F main.main()\n"
                        TS " stdout F \t/app/main.go:12 +0x1d\n"
                        TS " stdout F " DNS_ERROR "\n"
                        TS " stdout F " DNS_INFO "\n"
                        TS " stderr F " TS " INFO ready\n"
                        TS " stderr F " DNS_ERROR "\n"
                        TS " stderr F \tresolver.go:2\n"
                        TS " stderr F " DNS_INFO "\n";
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, input);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 7);
    CHECK_STR(s.msg[0], KLOG);
    CHECK_STR(s.msg[1], "panic: bad handler\n[signal SIGSEGV: segmentation violation]\n"
                        "goroutine 1 [running]:\nmain.main()\n\t/app/main.go:12 +0x1d");
    CHECK_STR(s.msg[2], DNS_ERROR);
    CHECK_STR(s.msg[3], DNS_INFO);
    CHECK_STR(s.msg[4], TS " INFO ready");
    CHECK_STR(s.msg[5], DNS_ERROR "\n\tresolver.go:2");
    CHECK_STR(s.msg[6], DNS_INFO);
    source_release(src);
    tailer_free(&t);
#undef KLOG
#undef DNS_ERROR
#undef DNS_INFO
}

static void test_auto_timestamped_exception_context(void)
{
#define HEAD TS " stdout F 2026/12/18 14:31:06 "
#define STACK TS " stdout F Error: deadline exceeded\n" TS " stdout F \tfoo.go:12\n"
#define TRACE TS " stdout F Traceback (most recent call last):\n" \
              TS " stdout F   File \"app.py\", line 7\n"           \
              TS " stdout F RuntimeError: failed\n"
    const char *input = HEAD "ERROR: request failed\n" STACK
                        HEAD "INFO: started\n" STACK
                        HEAD "1 request complete\n" STACK
                        HEAD "INFO ready\n" TRACE
                        HEAD "ERROR: request failed\n" TRACE
                        HEAD "INFO: server ready\n"
                        TS " stdout F   File \"app.py\", line 2\n"
                        TS " stdout F SyntaxError: invalid syntax\n";
#undef TRACE
#undef STACK
#undef HEAD
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, input);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 10);
    CHECK_STR(s.msg[0], "2026/12/18 14:31:06 ERROR: request failed\n"
                        "Error: deadline exceeded\n\tfoo.go:12");
    CHECK_STR(s.msg[1], "2026/12/18 14:31:06 INFO: started");
    CHECK_STR(s.msg[2], "Error: deadline exceeded\n\tfoo.go:12");
    CHECK_STR(s.msg[3], "2026/12/18 14:31:06 1 request complete");
    CHECK_STR(s.msg[4], "Error: deadline exceeded\n\tfoo.go:12");
    CHECK_STR(s.msg[5], "2026/12/18 14:31:06 INFO ready");
    CHECK_STR(s.msg[6], "Traceback (most recent call last):\n  File \"app.py\", line 7\n"
                        "RuntimeError: failed");
    CHECK_STR(s.msg[7], "2026/12/18 14:31:06 ERROR: request failed\n"
                        "Traceback (most recent call last):\n  File \"app.py\", line 7\n"
                        "RuntimeError: failed");
    CHECK_STR(s.msg[8], "2026/12/18 14:31:06 INFO: server ready");
    CHECK_STR(s.msg[9], "  File \"app.py\", line 2\nSyntaxError: invalid syntax");
    source_release(src);
    tailer_free(&t);
}

static void test_reload_boundary_with_blocked_sink(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_PATTERN;
    r.start          = "NEXT*";
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    char path[sizeof(FEED_PATH)];
    source *src = feed_file(&t, TS " stdout F head\n", path);
    int fd = open(path, O_WRONLY | O_APPEND);
    unlink(path);
    CHECK(fd >= 0);
    r.mode = ML_TIMESTAMP;
    tailer_refresh_group(&t, src);
    s.refuse = 100;
    CHECK(tailer_flush_expired(&t, src, now_mono_ms()));
    const char *more = TS " stdout F NEXT request\n" TS " stdout F   frame\n";
    CHECK(write(fd, more, strlen(more)) == (ssize_t)strlen(more));
    close(fd);
    pump_dry(&t, src);
    CHECK_U64((uint64_t)s.n, 0);
    s.refuse = 0;
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "head");
    CHECK_STR(s.msg[1], "NEXT request\n  frame");
    source_release(src);
    tailer_free(&t);
}

static void test_auto_logfmt_retries_after_a_timestamp(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    s.refuse = 100;
    const char *input = TS " stdout F " TS "\tinfo\tproxy ready\n"
                        TS " stdout P method=GET path=\"/he\n"
                        TS " stdout F alth\" response_code=200\n";
    source *src = feed(&t, input);
    CHECK_U64((uint64_t)s.n, 0);
    CHECK(src->join_active);
    s.refuse = 0;
    pump_dry(&t, src);
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], TS "\tinfo\tproxy ready");
    CHECK_STR(s.msg[1], "method=GET path=\"/health\" response_code=200");
    CHECK(s.reassembled[1] && !s.joined[1]);
    CHECK_U64(s.safe[1], strlen(input));
    CHECK(!tailer_has_buffered(src));
    source_release(src);
    tailer_free(&t);
}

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

static void test_fragmented_line_scans_only_new_bytes(void)
{
    static const char first[] = TS " stdout P head-\n";
    static const char final[] = TS " stdout F ";
    static const char suffix[] = "\n" TS " stderr F second\nthird";
    char line[16 * 1024], path[sizeof(FEED_PATH)];
    memcpy(line, final, sizeof(final) - 1);
    memset(line + sizeof(final) - 1, 'x', sizeof(line) - (sizeof(final) - 1));

    tailer t;
    sink s = { 0 };
    CHECK(tailer_init(&t, 127, sizeof(line), sizeof(line), collect, &s));
    source *src = feed_file(&t, first, path);
    int fd = open(path, O_WRONLY | O_APPEND);
    CHECK(fd >= 0);
    unlink(path);
    CHECK(write(fd, line, sizeof(line)) == (ssize_t)sizeof(line));
    bool blocked;
    for (size_t n = 0; n < sizeof(line); n += 1024) {
        CHECK_U64(tailer_pump(&t, src, 1024, &blocked), 1024);
        CHECK(!blocked && src->pending_open && src->partial[0]);
        CHECK_U64(src->pending.len, n + 1024);
    }
    CHECK_U64(tailer_pump(&t, src, 4096, &blocked), 0);
    CHECK(!blocked && src->pending_open && !src->skipping && !s.n);
    CHECK_U64(src->safe_offset, 0);

    // The final newline and the next line arrive in one read. A refusal
    // must invalidate the fast path even though the last line is unfinished.
    s.refuse = 1;
    CHECK(write(fd, suffix, sizeof(suffix) - 1) == (ssize_t)sizeof(suffix) - 1);
    close(fd);
    CHECK_U64(tailer_pump(&t, src, 4096, &blocked), sizeof(suffix) - 1);
    CHECK(blocked && !src->pending_open && src->partial[0] && !s.n);
    CHECK_U64(tailer_pump(&t, src, 0, &blocked), 0);
    CHECK(!blocked && src->pending_open && !src->partial[0]);
    CHECK_U64((uint64_t)s.n, 2);
    CHECK(s.reassembled[0] && !s.truncated[0] && !strncmp(s.msg[0], "head-xxx", 8));
    CHECK_U64(s.msg_len[0], sizeof(line) - (sizeof(final) - 1) + 5);
    CHECK_U64(s.end[0], strlen(first) + sizeof(line) + 1);
    CHECK_STR(s.msg[1], "second");
    CHECK_MEM(src->pending.p, src->pending.len, "third");

    source_seek(src, s.end[0]);
    CHECK(!src->pending_open && !src->pending.len);
    pump_dry(&t, src);
    CHECK(src->pending_open);
    src->retired = true;
    CHECK(tailer_flush(&t, src));
    CHECK(!src->pending_open && !src->pending.len);
    CHECK_U64((uint64_t)s.n, 4);
    CHECK_STR(s.msg[2], "second");
    CHECK_STR(s.msg[3], "third");
    CHECK(s.truncated[3]);
    CHECK_U64(s.safe[3], src->read_offset);
    source_release(src);
    tailer_free(&t);
}

static void test_fragmented_line_crosses_cap_before_newline(void)
{
    char line[257], path[sizeof(FEED_PATH)];
    memset(line, 'x', sizeof(line) - 1);
    line[sizeof(line) - 1] = '\0';
    tailer t;
    sink s;
    tailer_for(&t, &s, nullptr);
    t.read_chunk = 23;
    source *src = feed_file(&t, line, path);
    CHECK(src->pending_open && !src->skipping && !s.n);
    int fd = open(path, O_WRONLY | O_APPEND);
    CHECK(fd >= 0);
    unlink(path);
    CHECK(write(fd, "more", 4) == 4);
    s.refuse = 1;
    bool blocked;
    CHECK_U64(tailer_pump(&t, src, 4096, &blocked), 4);
    CHECK(blocked && !src->pending_open && !src->skipping && !s.n);
    pump_dry(&t, src);
    CHECK(src->skipping && !src->pending_open && !src->pending.len);
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], line);
    CHECK(s.truncated[0]);
    CHECK(write(fd, "tail\nnext\n", 10) == 10);
    close(fd);
    pump_dry(&t, src);
    CHECK(!src->skipping && !src->pending.len);
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[1], "next");
    CHECK_U64(s.start[1], 256 + 4 + 5);
    CHECK_U64(s.safe[1], src->read_offset);
    source_release(src);
    tailer_free(&t);
}

static void test_a_long_line_read_whole_is_cut(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);

    char text[2048];
    int  n = snprintf(text, sizeof(text), TS " stdout F ");
    memset(text + n, 'a', 1000);
    n += 1000;
    n += snprintf(text + n, sizeof(text) - (size_t)n, "\n" TS " stdout F next\n");
    source *src = feed(&t, text);

    CHECK_U64((uint64_t)s.n, 2);
    CHECK(s.truncated[0]);
    CHECK(s.msg_len[0] < 256);
    CHECK_U64(s.end[0], 256);
    CHECK_U64(src->safe_offset, strlen(TS " stdout F ") + 1000 + 1);
    CHECK_STR(s.msg[1], "next");
    CHECK_U64(s.start[1], src->safe_offset);
    CHECK(!s.truncated[1]);
    source_release(src);
    tailer_free(&t);
}

static uint64_t feed_in_two_reads(tailer *t, sink *s, const char *text, size_t first)
{
    char path[sizeof(FEED_PATH)], head[4096];
    memcpy(head, text, first);
    head[first] = '\0';
    source *src = feed_file(t, head, path);
    int     fd  = open(path, O_WRONLY | O_APPEND);
    CHECK(fd >= 0);
    unlink(path);
    size_t rest = strlen(text) - first;
    CHECK(write(fd, text + first, rest) == (ssize_t)rest);
    close(fd);
    pump_dry(t, src);
    CHECK(!src->skipping && !src->pending.len);
    src->retired = true;
    CHECK(tailer_flush(t, src));
    CHECK(s->n > 0);
    uint64_t position = src->safe_offset;
    source_release(src);
    return position;
}

static void test_a_cut_line_has_one_identity(void)
{
    multiline_rule joined = multiline_rule_defaults();
    joined.mode           = ML_AUTO;
    char wide[701];
    memset(wide, 'w', sizeof(wide) - 1);
    wide[sizeof(wide) - 1] = '\0';
    const char *const HEADS[] = {
        TS " stdout F ",
        TS " stdout F before\n" "no timestamp at all ",
        TS " stdout P first part \n" TS " stdout F ",
        TS " stderr P other stream \n" TS " stdout F ",
        TS " stdout F java.lang.IllegalStateException: no\n" TS " stdout F \tat org.example.",
    };
    static sink whole, split;
    char        text[2048];
    for (size_t i = 0; i < _Countof(HEADS); i++) {
        for (int end = 0; end < 3; end++) {
            size_t n = (size_t)snprintf(text, sizeof(text), "%s%s%s\n" TS " stderr F last\n%s", HEADS[i],
                                        wide, end == 1 ? "\r" : "", end == 2 ? TS " stdout F next\n" : "");
            tailer t;
            tailer_for(&t, &whole, &joined);
            uint64_t position = feed_in_two_reads(&t, &whole, text, 0);
            tailer_free(&t);
            CHECK(whole.truncated[0] || whole.truncated[1]);
            for (size_t first = 1; first < n; first++) {
                tailer_for(&t, &split, &joined);
                CHECK_U64(feed_in_two_reads(&t, &split, text, first), position);
                tailer_free(&t);
                CHECK(split.n == whole.n);
                for (int k = 0; k < whole.n && k < split.n; k++) {
                    CHECK_STR(split.msg[k], whole.msg[k]);
                    CHECK_U64(split.start[k], whole.start[k]);
                    CHECK_U64(split.end[k], whole.end[k]);
                    CHECK_U64(split.ts_ns[k], whole.ts_ns[k]);
                    CHECK(split.truncated[k] == whole.truncated[k]);
                }
            }
        }
    }
}

static void test_an_empty_first_line_is_a_group_like_any_other(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);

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

static void test_a_discarded_tail_does_not_settle_past_an_open_group(void)
{
    multiline_rule r   = multiline_rule_defaults();
    r.mode             = ML_INDENTED;
    r.flush_timeout_ms = 60000;
    tailer t;
    sink   s = { 0 };
    CHECK(tailer_init(&t, 4096, 256, 512, collect_and_settle, &s));
    tailer_set_multiline(&t, rule_ret, &r);

    char text[1024];
    int  n = snprintf(text, sizeof(text), TS " stdout F head\n" TS " stdout F   ");
    memset(text + n, 'x', 300);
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

    CHECK_U64((uint64_t)s.n, 0);
    CHECK_U64(src->safe_offset, 0);

    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK(s.truncated[0]);
    CHECK_U64(src->safe_offset, src->read_offset);
    CHECK(!tailer_has_buffered(src));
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

static void test_multiline_byte_cap_splits_before_the_next_line(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    r.max_bytes      = 1024;
    tailer t;
    sink   s = { 0 };
    CHECK(tailer_init(&t, 4096, 4096, 4096, collect_and_settle, &s));
    tailer_set_multiline(&t, rule_ret, &r);
    char text[2048];
    snprintf(text, sizeof(text), TS " stdout F %0600d\n" TS " stdout F  %0600d\n", 1, 2);
    source *src = feed(&t, text);
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_U64(s.msg_len[0], 600);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_U64(s.msg_len[1], 601);
    CHECK(s.msg[0][599] == '1' && s.msg[1][600] == '2');
    CHECK(!s.truncated[0] && !s.truncated[1]);
    CHECK_U64(src->safe_offset, strlen(text));
    source_release(src);

    snprintf(text, sizeof(text), TS " stdout F %0600d\n" TS " stdout F  %0422d\n", 1, 2);
    src = feed(&t, text);
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_U64(s.msg_len[2], 1024);
    CHECK(s.joined[2] && !s.truncated[2]);
    CHECK_U64(src->safe_offset, strlen(text));
    source_release(src);
    tailer_free(&t);
}

static void test_record_cap_holds_across_a_group(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    r.max_lines      = 1000;
    r.max_bytes      = 64u * 1024u;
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
        if (s.msg_len[i] > 512)
            test_failf(__FILE__, __LINE__, "a record of %zu bytes under a 512-byte cap",
                       s.msg_len[i]);
        gn += (size_t)snprintf(got + gn, sizeof(got) - gn, "%s%s", i ? "\n" : "", s.msg[i]);
    }
    CHECK_STR(got, want);
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts + (uint64_t)s.n - 1);

    source_release(src);
    tailer_free(&t);
}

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
    pump_dry(&t, src);
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], "only line");
    source_release(src);
    tailer_free(&t);
}

static void test_refused_group_flush_keeps_the_join(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_NODE;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    s.refuse    = 1;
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

static void test_flush_expired_timing(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_NODE;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, TS " stdout F Error: waiting\n");
    CHECK_U64((uint64_t)s.n, 0);

    CHECK(tailer_flush_expired(&t, src, 0));
    CHECK_U64((uint64_t)s.n, 0);

    s.refuse = 1;
    CHECK(tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 0);
    CHECK(tailer_has_buffered(src));

    CHECK(!tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], "Error: waiting");
    source_release(src);
    tailer_free(&t);
}

static void test_chunk_counts_and_timer_under_backpressure(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    tailer_set_workload_labels(&t, true);
    s.refuse = 100;
    source *src = feed(&t, TS " stdout F first\n" TS " stdout F   frame\n" TS
                           " stdout P sec\n" TS " stdout F ond\nlast");
    uint64_t deadline = now_mono_ms() + r.flush_timeout_ms;
    CHECK_U64(src->join_deadline_ms, deadline);
    CHECK_U64(metric_get(t.memo[TM_LINES]), 3);
    mono_advance(10);
    r.flush_timeout_ms += 50;
    pump_dry(&t, src);
    CHECK_U64(src->join_deadline_ms, deadline);
    CHECK_U64(metric_get(t.memo[TM_LINES]), 3);
    s.refuse = 0;
    pump_dry(&t, src);
    CHECK_U64(src->join_deadline_ms, now_mono_ms() + r.flush_timeout_ms);
    CHECK_U64(metric_get(t.memo[TM_LINES]), 4);
    CHECK_STR(s.msg[0], "first\n  frame");
    close(src->fd);
    src->fd = -1;
    CHECK(tailer_flush(&t, src));
    CHECK_STR(s.msg[1], "second");
    CHECK_STR(s.msg[2], "last");
    CHECK_U64(metric_get(t.memo[TM_LINES]), 5);
    CHECK_U64(metric_get(t.memo[TM_MALFORMED]), 1);
    CHECK_U64(t.taken, 5);
    source_release(src);
    tailer_free(&t);
}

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
    src->maybe_more = true;

    CHECK(tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 0);
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], "head\n  frame");
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);

    source_release(src);
    src = feed(&t, TS " stdout F alone\n" TS " stdout F   and its frame\n");
    CHECK(!tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[1], "alone\n  and its frame");
    source_release(src);
    unlink(path);
    tailer_free(&t);
}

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

    s.refuse = 0;
    CHECK(tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 0);
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));

    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "head\n  one\n  two");
    CHECK_STR(s.msg[1], "next\n  more of next");
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);

    source_release(src);
    src = feed(&t, TS " stdout F head\n" TS " stdout F   one\n" TS " stdout F tor");
    CHECK(src->pending.len > 0);
    CHECK(!tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "head\n  one");
    source_release(src);
    tailer_free(&t);
}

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
    CHECK_U64((uint64_t)s.n, 0);

    s.refuse = 1;
    CHECK(!tailer_flush_eof(&t, src));
    CHECK(tailer_has_buffered(src));

    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK(s.joined[0]);
    CHECK_STR(s.msg[0], "head\n  under it");
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    source_release(src);
    tailer_free(&t);
}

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
    CHECK(src->eof);

    CHECK(!tailer_flush_expired(&t, src, UINT64_MAX / 2));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK(s.joined[0]);
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    source_release(src);
    tailer_free(&t);
}

static void test_truncation_resets_multiline_detection(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    char   path[sizeof(FEED_PATH)];
    tailer_for(&t, &s, &r);
    source *src = feed_file(&t, TS " stdout F plain\n" TS " stdout F 2026-08-21 old\n", path);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    const char *fresh = TS " stdout F one\n" TS " stdout F two\n";
    int fd = open(path, O_WRONLY | O_TRUNC);
    CHECK(fd >= 0);
    CHECK(write(fd, fresh, strlen(fresh)) == (ssize_t)strlen(fresh));
    close(fd);
    unlink(path);
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64(src->cuts, 1);
    CHECK_U64((uint64_t)s.n, 4);
    CHECK_STR(s.msg[2], "one");
    CHECK_STR(s.msg[3], "two");
    CHECK_U64(src->ml_auto_at[0], 0);
    source_release(src);
    tailer_free(&t);
}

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

    pump_dry(&t, src);
    pump_dry(&t, src);
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "after truncation");
    source_release(src);
    tailer_free(&t);
}

static void test_busy_file_keeps_a_residue_not_a_chunk(void)
{
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);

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

    CHECK_U64(src->pending.len, 0);
    CHECK(src->pending.cap < 1024);

    buf_free(&content);
    source_release(src);
    tailer_free(&t);
}

static void test_a_partial_frame_refreshes_the_deadline(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    char   path[sizeof(FEED_PATH)];
    tailer_for(&t, &s, &r);
    source *src = feed_file(&t, TS " stdout F " TS " ERROR failed\n", path);
    int     fd  = open(path, O_WRONLY | O_APPEND);
    CHECK(fd >= 0);
    unlink(path);
    uint64_t deadline = src->join_deadline_ms;
    mono_advance(500);
    const char *other = TS " stderr P progress\n";
    CHECK(write(fd, other, strlen(other)) == (ssize_t)strlen(other));
    pump_dry(&t, src);
    CHECK_U64(src->join_deadline_ms, deadline);
    mono_advance(300);
    const char *frame = TS " stdout P     at example.\n";
    CHECK(write(fd, frame, strlen(frame)) == (ssize_t)strlen(frame));
    pump_dry(&t, src);
    mono_advance(400);
    CHECK(tailer_flush_expired(&t, src, now_mono_ms()));
    CHECK_U64((uint64_t)s.n, 0);
    const char *end = TS " stdout F Foo.java:4\n";
    CHECK(write(fd, end, strlen(end)) == (ssize_t)strlen(end));
    close(fd);
    pump_dry(&t, src);
    mono_advance(r.flush_timeout_ms);
    CHECK(!tailer_flush_expired(&t, src, now_mono_ms()));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], TS " ERROR failed\n    at example.Foo.java:4");
    CHECK(s.joined[0] && s.reassembled[0]);
    source_release(src);
    tailer_free(&t);
}

static void test_last_fragments_preserve_the_open_trace(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    source *src = feed(&t, TS " stderr F " TS " ERROR crash\n"
                           TS " stderr P     at example.Foo\n"
                           TS " stdout P progress\n");
    src->finished = true;
    s.refuse      = 1;
    CHECK(!tailer_flush_eof(&t, src));
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], TS " ERROR crash\n    at example.Foo");
    CHECK_STR(s.msg[1], "progress");
    CHECK(s.stream[0] == 'e' && s.joined[0] && s.reassembled[0] && !s.truncated[0]);
    CHECK(s.stream[1] == 'o' && !s.joined[1] && s.reassembled[1] && !s.truncated[1]);
    CHECK(!tailer_has_buffered(src));
    source_release(src);
    tailer_free(&t);
}

static bool track_until_ack(void *ud, const entry *e)
{
    uint64_t seq;
    return !source_ring_full(e->src) && collect(ud, e) && source_track(e->src, e->safe_end, &seq);
}

static void test_malformed_line_during_partial(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s = { 0 };
    CHECK(tailer_init(&t, 4096, 256, 512, track_until_ack, &s));
    tailer_set_multiline(&t, rule_ret, &r);
    source *src = feed(&t, TS " stdout P   at foo\n" TS " stderr P progress\ndamaged\n");
    src->finished = true;
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[0], "damaged");
    CHECK_STR(s.msg[1], "  at foo");
    CHECK_STR(s.msg[2], "progress");
    source_ack(src, src->ring_head);
    CHECK_U64(src->safe_offset, 0);
    while (source_inflight(src))
        source_ack(src, src->ring_head);
    CHECK_U64(src->safe_offset, src->read_offset);
    source_release(src);
    tailer_free(&t);

    // The head fits, but the malformed line must wait for its ACK.
    s = (sink){ 0 };
    CHECK(tailer_init(&t, 4096, 256, 512, track_until_ack, &s));
    tailer_set_multiline(&t, rule_ret, &r);
    char path[sizeof(FEED_PATH)];
    const char *heads = TS " stdout F first\n" TS " stdout F second\n";
    src = feed_file(&t, heads, path);
    source_set_ring_max(src, 2);
    int fd = open(path, O_WRONLY | O_APPEND);
    unlink(path);
    CHECK(fd >= 0);
    const char *more = TS " stdout P   at foo\ndamaged\n" TS " stdout F .bar\n";
    CHECK(write(fd, more, strlen(more)) == (ssize_t)strlen(more));
    close(fd);
    pump_dry(&t, src);
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "first");
    CHECK_STR(s.msg[1], "second");
    CHECK(src->partial[0]);
    source_ack(src, src->ring_head);
    pump_dry(&t, src);
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "damaged");
    source_ack(src, src->ring_head);
    source_ack(src, src->ring_head);
    CHECK_U64(src->safe_offset, strlen(heads));
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 4);
    CHECK_STR(s.msg[3], "  at foo.bar");
    source_ack(src, src->ring_head);
    CHECK_U64(src->safe_offset, src->read_offset);
    source_release(src);
    tailer_free(&t);
}

static void test_a_finished_trace_needs_no_spare_ack_slot(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s = { 0 };
    CHECK(tailer_init(&t, 4096, 256, 512, track_until_ack, &s));
    tailer_set_multiline(&t, rule_ret, &r);
    source *src = feed(&t, TS " stdout F " TS " ERROR crash\n"
                           TS " stderr P progress\n"
                           TS " stdout F     at example.Foo\n");
    src->finished = true;
    source_set_ring_max(src, 2);
    CHECK(tailer_flush_eof(&t, src));
    CHECK(source_ring_full(src));
    CHECK_STR(s.msg[0], TS " ERROR crash\n    at example.Foo");
    source_ack(src, src->ring_head);
    CHECK_U64(src->safe_offset, 0);
    CHECK_STR(s.msg[1], "progress");
    CHECK(!tailer_has_buffered(src));
    CHECK_U64(src->safe_offset, 0);
    source_ack(src, src->ring_head);
    CHECK_U64(src->safe_offset, src->read_offset);
    source_release(src);
    tailer_free(&t);
}

static void test_a_cut_file_drains_its_group_before_restarting(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s;
    char   path[sizeof(FEED_PATH)];
    tailer_for(&t, &s, &r);
    source *src = feed_file(&t, TS " stdout F " TS " ERROR failed\n"
                                TS " stdout F     at example.Foo\n", path);
    CHECK_U64((uint64_t)s.n, 0);
    int fd = open(path, O_WRONLY | O_TRUNC);
    CHECK(fd >= 0);
    const char *fresh = TS " stdout F fresh\n";
    CHECK(write(fd, fresh, strlen(fresh)) == (ssize_t)strlen(fresh));
    close(fd);
    unlink(path);

    s.refuse     = 1;
    bool blocked = false;
    tailer_pump(&t, src, 4096, &blocked);
    CHECK(blocked && src->join_active);
    CHECK_U64(src->cuts, 0);
    pump_dry(&t, src);
    CHECK_U64(src->cuts, 1);
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], TS " ERROR failed\n    at example.Foo");
    CHECK_STR(s.msg[1], "fresh");
    CHECK(s.joined[0] && !s.truncated[0] && !s.joined[1]);
    CHECK(!tailer_has_buffered(src));
    source_release(src);
    tailer_free(&t);
}

static void test_empty_last_piece_at_the_exact_record_cap(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    tailer t;
    sink   s = { 0 };
    CHECK(tailer_init(&t, 4096, 1024, 1024, collect_and_settle, &s));
    tailer_set_multiline(&t, rule_ret, &r);
    char text[1400];
    snprintf(text, sizeof(text), TS " stdout F " TS " ERROR %0563d\n"
                                 TS " stdout F  %0421d\n" TS " stdout F \n", 1, 2);
    source *src = feed(&t, text);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_U64(s.msg_len[0], 1024);
    CHECK(s.joined[0] && !s.truncated[0]);
    CHECK_U64(src->safe_offset, strlen(text));
    source_release(src);

    snprintf(text, sizeof(text), TS " stdout P " TS " ERROR %0563d\n" TS " stdout P %0424d\n"
                                 TS " stdout F \n", 3, 4);
    src = feed(&t, text);
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_U64(s.msg_len[1], 1024);
    CHECK(s.reassembled[1] && !s.truncated[1]);
    CHECK(!tailer_has_buffered(src));
    CHECK_U64(src->safe_offset, strlen(text));
    source_release(src);
    tailer_free(&t);
}

// Keep the first read at EOF so the second write can race a reload, a
// deadline or a late ACK without relying on the size of the read buffer.
static void append_tail_input(const char *path, const char *input)
{
    int fd = open(path, O_WRONLY | O_APPEND);
    CHECK(fd >= 0);
    unlink(path);
    CHECK(write(fd, input, strlen(input)) == (ssize_t)strlen(input));
    close(fd);
}

static void test_fragment_allocation_retries_both_streams(void)
{
    if (!memstat_can_fail())
        return;
    tailer t;
    sink   s;
    tailer_for(&t, &s, nullptr);
    char path[sizeof(FEED_PATH)];
    source *src = feed_file(&t, TS " stdout P left\n", path);
    CHECK(src->partial[0] && !src->partial[1]);
    static const char rest[] = TS " stderr P right\n" TS " stderr F tail\n" TS " stdout F tail\n";
    append_tail_input(path, rest);
    uint64_t before = memstat_failed();
    bool blocked;
    memstat_fail_size(sizeof(source_fragment));
    size_t n = tailer_pump(&t, src, 4096, &blocked);
    memstat_fail_size(0);
    CHECK_U64(memstat_failed(), before + 1);
    CHECK_U64(n, sizeof(rest) - 1);
    CHECK(blocked && !s.n && src->partial[0] && !src->partial[1]);
    CHECK_MEM(src->pending.p, src->pending.len, rest);

    pump_dry(&t, src);
    CHECK_U64(s.n, 2);
    CHECK_STR(s.msg[0], "righttail");
    CHECK_STR(s.msg[1], "lefttail");
    CHECK_U64(s.safe[0], 0);
    CHECK_U64(s.safe[1], src->read_offset);
    CHECK(!src->partial[0] && !src->partial[1]);
    source_release(src);
    tailer_free(&t);
}

static void test_go_panic_cache_per_group(void)
{
    static const char head[] = TS " stderr F panic: warm\n" TS " stderr F exit status 2\n"
                               TS " stderr F cache panic\r\n";
    static const char frames[] =
        TS " stderr F main.main()\r\n" TS " stderr F main.run()\n"
        TS " stderr F next.fn()\n" TS " stderr F after.fn()\n"
        TS " stderr F retry panic\n" TS " stderr F app.next()\n"
        TS " stderr F no incident\n" TS " stderr F   panic\n" TS " stderr F handler()\n"
        TS " stderr F final panic\n" TS " stderr F app.last()\n";
    static const char *const groups[] = {
        "panic: warm\nexit status 2", "cache panic\r\nmain.main()\r\nmain.run()",
        "next.fn()", "after.fn()", "retry panic\napp.next()", "no incident\n  panic",
        "handler()", "final panic\napp.last()",
    };
    for (unsigned i = 0; i < 4; i++) {
        multiline_rule r = multiline_rule_defaults();
        r.mode = i & 1 ? ML_AUTO : ML_GO;
        // A line cap closes on append. The byte cap instead reopens the
        // group on the first frame that would exceed the available space.
        if (i & 2)
            r.max_lines = 3;
        else
            r.max_bytes = strlen(groups[1]) + 1;
        tailer t;
        sink s;
        tailer_for(&t, &s, &r);
        char path[sizeof(FEED_PATH)];
        source *src = feed_file(&t, head, path);
        CHECK(src->join_active && src->join_panic == ML_PANIC_UNCHECKED);
        append_tail_input(path, frames);
        pump_dry(&t, src);
        CHECK(src->join_active && src->join_panic == ML_PANIC_PRESENT);
        CHECK(tailer_flush_eof(&t, src));
        CHECK_U64((uint64_t)s.n, _Countof(groups));
        for (size_t j = 0; j < _Countof(groups); j++)
            CHECK_STR(s.msg[j], groups[j]);
        source_release(src);
        tailer_free(&t);
    }
}

static void test_reload_boundary_is_not_a_timeout(void)
{
    static const char input[] = TS " stdout F BEGIN first\n" TS " stdout F detail\n";
    for (int change = 0; change < 3; change++) {
        multiline_rule r = multiline_rule_defaults();
        r.mode           = ML_PATTERN;
        r.start          = "BEGIN*";
        r.pattern_hash   = 1;
        tailer t;
        sink   s;
        tailer_for(&t, &s, &r);
        tailer_set_workload_labels(&t, false);
        uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);
        source *src = feed(&t, input);
        CHECK(src->join_deadline_ms > now_mono_ms());
        if (change == 0) {
            r.mode = ML_INDENTED;
        } else if (change == 1) {
            r.start        = "NEXT*";
            r.pattern_hash = 2;
        } else {
            tailer_set_multiline(&t, nullptr, nullptr);
        }
        tailer_refresh_group(&t, src);
        s.refuse = 1;
        CHECK(tailer_flush_expired(&t, src, now_mono_ms()));
        CHECK_U64((uint64_t)s.n, 0);
        CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
        CHECK(!tailer_flush_expired(&t, src, now_mono_ms()));
        CHECK_U64((uint64_t)s.n, 1);
        CHECK_STR(s.msg[0], "BEGIN first\ndetail");
        CHECK_U64(s.lines[0], 2);
        CHECK_U64(s.safe[0], strlen(input));
        CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
        source_release(src);
        tailer_free(&t);
    }
}

static void test_reduced_cap_before_an_unread_frame(void)
{
    static const char head[] = TS " stdout F head\n" TS " stdout F   frame\n";
    static const char more[] = TS " stdout F   next\n";
    for (int cap = 0; cap < 3; cap++) {
        multiline_rule r = multiline_rule_defaults();
        r.mode           = ML_INDENTED;
        tailer t;
        sink   s;
        tailer_for(&t, &s, &r);
        tailer_set_workload_labels(&t, false);
        uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);
        char path[sizeof(FEED_PATH)];
        source *src = feed_file(&t, head, path);
        append_tail_input(path, more);
        if (cap == 0)
            r.max_lines = 2;
        else if (cap == 1)
            r.max_bytes = strlen("head\n  frame");
        else
            t.max_record_bytes = strlen("head\n  frame");
        tailer_refresh_group(&t, src);
        CHECK(tailer_flush_expired(&t, src, now_mono_ms()));
        s.refuse = 100;
        pump_dry(&t, src);
        CHECK_U64((uint64_t)s.n, 0);
        CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
        s.refuse = 0;
        pump_dry(&t, src);
        CHECK(tailer_flush_eof(&t, src));
        CHECK_U64((uint64_t)s.n, 2);
        CHECK_STR(s.msg[0], "head\n  frame");
        CHECK_STR(s.msg[1], "  next");
        CHECK(s.joined[0] && !s.joined[1]);
        CHECK(!s.truncated[0] && !s.truncated[1]);
        CHECK_U64(s.safe[0], strlen(head));
        CHECK_U64(s.start[1], strlen(head));
        CHECK_U64(s.safe[1], strlen(head) + strlen(more));
        CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts + 1);
        source_release(src);
        tailer_free(&t);
    }
}

static void test_reload_timeout_uses_the_last_fragment(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    tailer_set_workload_labels(&t, false);
    uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);
    char path[sizeof(FEED_PATH)];
    static const char head[] = TS " stderr F head\n" TS " stderr F   first\n";
    static const char frag[] = TS " stderr P   second\n";
    source *src = feed_file(&t, head, path);
    mono_advance(500);
    append_tail_input(path, frag);
    pump_dry(&t, src);
    uint64_t last = now_mono_ms();
    mono_advance(50);
    r.flush_timeout_ms = 2000;
    tailer_refresh_group(&t, src);
    CHECK(tailer_flush_expired(&t, src, last + 1000));
    r.flush_timeout_ms = 100;
    tailer_refresh_group(&t, src);
    CHECK(tailer_flush_expired(&t, src, last + 99));
    CHECK_U64((uint64_t)s.n, 0);
    s.refuse = 1;
    CHECK(tailer_flush_expired(&t, src, last + 100));
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    CHECK(!tailer_flush_expired(&t, src, last + 100));
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts + 1);
    CHECK_STR(s.msg[0], "head\n  first");
    CHECK_U64(s.safe[0], strlen(head));
    CHECK(src->partial[1]);
    src->finished = true;
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[1], "  second");
    CHECK(s.reassembled[1] && !s.joined[1] && !s.truncated[1]);
    CHECK_U64(s.start[1], strlen(head));
    CHECK_U64(s.safe[1], strlen(head) + strlen(frag));
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts + 1);
    source_release(src);
    tailer_free(&t);
}

static void test_refused_cap_rolls_back_the_fragment(void)
{
    static const char head[]  = TS " stdout F head\n";
    static const char input[] = TS " stdout F head\n" TS " stdout P   jo\n"
                                "2026-08-21T09:00:01.000000000Z stdout F ined\n";
    for (int cap = 0; cap < 3; cap++) {
        multiline_rule r = multiline_rule_defaults();
        r.mode           = ML_INDENTED;
        tailer t;
        sink   s;
        tailer_for(&t, &s, &r);
        if (cap == 0)
            r.max_lines = 2;
        else if (cap == 1)
            r.max_bytes = strlen("head\n  joined");
        else
            t.max_record_bytes = strlen("head\n  joined");
        tailer_set_workload_labels(&t, false);
        uint64_t cuts   = metric_get(t.memo[TM_JOIN_LIMIT]);
        uint64_t joined = metric_get(t.memo[TM_JOINED]);
        s.refuse = 100;
        source *src = feed(&t, input);
        CHECK_U64((uint64_t)s.n, 0);
        CHECK_U64(t.taken, 2);
        CHECK_MEM(src->joined.p, src->joined.len, "head");
        CHECK_U64(src->join_end_offset, strlen(head));
        CHECK_U64(src->join_lines, 1);
        CHECK(!src->join_reassembled && !src->join_truncated);
        CHECK(src->partial[0]);
        if (src->partial[0])
            CHECK_MEM(src->partial[0]->msg.p, src->partial[0]->msg.len, "  jo");
        CHECK(tailer_flush_expired(&t, src, UINT64_MAX / 2));
        CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
        CHECK_U64(metric_get(t.memo[TM_JOINED]), joined);
        s.refuse = 0;
        pump_dry(&t, src);
        CHECK(!tailer_has_buffered(src));
        CHECK_U64((uint64_t)s.n, 1);
        CHECK_STR(s.msg[0], "head\n  joined");
        CHECK_U64(s.lines[0], 2);
        CHECK(s.joined[0] && s.reassembled[0] && !s.truncated[0]);
        CHECK_U64(s.ts_ns[0], ns_of(TS));
        CHECK_U64(s.start[0], 0);
        CHECK_U64(s.end[0], strlen(input));
        CHECK_U64(s.safe[0], strlen(input));
        CHECK_U64(t.taken, 3);
        CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts + 1);
        CHECK_U64(metric_get(t.memo[TM_JOINED]), joined + 1);
        source_release(src);
        tailer_free(&t);
    }
}

static void test_end_marker_wins_over_the_line_cap(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_NODE;
    r.max_lines      = 3;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    tailer_set_workload_labels(&t, false);
    uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);
    static const char input[] = TS " stderr F Error: fail\n" TS " stderr F   code: 5\n"
                                TS " stderr P }\n" TS " stderr F \n";
    s.refuse = 100;
    source *src = feed(&t, input);
    CHECK_U64(src->join_lines, 2);
    CHECK_U64(t.taken, 3);
    s.refuse = 0;
    pump_dry(&t, src);
    CHECK(!tailer_has_buffered(src));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], "Error: fail\n  code: 5\n}");
    CHECK(s.joined[0] && s.reassembled[0] && !s.truncated[0]);
    CHECK_U64(s.lines[0], 3);
    CHECK_U64(s.safe[0], strlen(input));
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    source_release(src);
    tailer_free(&t);
}

static void test_retry_only_the_overflowing_frame(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    r.max_bytes      = 12;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    tailer_set_workload_labels(&t, false);
    uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);
    static const char head[]  = TS " stdout F head\n" TS " stdout F   one\n";
    static const char input[] = TS " stdout F head\n" TS " stdout F   one\n"
                                TS " stdout P   tw\n" TS " stdout F o\n" TS " stdout F   end\n";
    s.refuse = 100;
    source *src = feed(&t, input);
    CHECK_U64((uint64_t)s.n, 0);
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    CHECK_MEM(src->joined.p, src->joined.len, "head\n  one");
    s.refuse = 0;
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "head\n  one");
    CHECK_STR(s.msg[1], "  two\n  end");
    CHECK(s.joined[0] && !s.reassembled[0] && !s.truncated[0]);
    CHECK(s.joined[1] && s.reassembled[1] && !s.truncated[1]);
    CHECK_U64(s.safe[0], strlen(head));
    CHECK_U64(s.start[1], strlen(head));
    CHECK_U64(s.safe[1], strlen(input));
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts + 1);
    source_release(src);
    tailer_free(&t);
}

static void test_full_ring_after_flushing_the_previous_group(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s = { 0 };
    CHECK(tailer_init(&t, 4096, 256, 512, track_until_ack, &s));
    tailer_set_multiline(&t, rule_ret, &r);
    static const char head[] = TS " stdout F first\n" TS " stdout F second\n"
                               TS " stdout F   frame\n";
    static const char json[] = TS " stdout P {\"id\":\n" TS " stdout F 3}\n";
    char path[sizeof(FEED_PATH)];
    source *src = feed_file(&t, head, path);
    source_set_ring_max(src, 2);
    append_tail_input(path, json);
    pump_dry(&t, src);
    CHECK(source_ring_full(src));
    CHECK(!src->join_active && src->partial[0]);
    if (src->partial[0])
        CHECK_MEM(src->partial[0]->msg.p, src->partial[0]->msg.len, "{\"id\":");
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "first");
    CHECK_STR(s.msg[1], "second\n  frame");
    CHECK_U64(s.safe[1], strlen(head));
    source_ack(src, src->ring_head + 1);
    pump_dry(&t, src);
    CHECK_U64(src->safe_offset, 0);
    CHECK_U64((uint64_t)s.n, 2);
    source_ack(src, src->ring_head);
    CHECK_U64(src->safe_offset, strlen(head));
    pump_dry(&t, src);
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "{\"id\":3}");
    CHECK(s.reassembled[2] && !s.joined[2] && !s.truncated[2]);
    CHECK_U64(s.start[2], strlen(head));
    CHECK_U64(s.safe[2], strlen(head) + strlen(json));
    CHECK_U64(t.taken, 5);
    CHECK(!tailer_has_buffered(src));
    source_ack(src, src->ring_head);
    CHECK_U64(src->safe_offset, src->read_offset);
    source_release(src);
    tailer_free(&t);
}

static void test_crossed_groups_hold_the_checkpoint_until_both_streams_close(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s = { 0 };
    CHECK(tailer_init(&t, 4096, 256, 512, track_until_ack, &s));
    tailer_set_multiline(&t, rule_ret, &r);
    // Both switches close a group that encloses the other stream's first
    // fragment. No interior offset can reconstruct all three messages.
    static const char input[] = TS " stdout F head\n"
                                TS " stderr P sid\n"
                                TS " stdout F   frame\n"
                                TS " stderr F e\n"
                                TS " stdout P new\n"
                                TS " stderr F   detail\n"
                                TS " stdout F s\n";
    source *src = feed(&t, input);
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[0], "head\n  frame");
    CHECK_STR(s.msg[1], "side\n  detail");
    CHECK(s.stream[0] == 'o' && s.joined[0] && !s.reassembled[0]);
    CHECK(s.stream[1] == 'e' && s.joined[1] && s.reassembled[1]);
    CHECK_U64(s.start[1], strlen(TS " stdout F head\n"));
    CHECK_U64(s.safe[0], 0);
    CHECK_U64(s.safe[1], 0);
    source_ack(src, src->ring_head);
    source_ack(src, src->ring_head);
    CHECK_U64(src->safe_offset, 0);
    s.refuse = 1;
    CHECK(!tailer_flush_eof(&t, src));
    CHECK_U64(src->safe_offset, 0);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 3);
    CHECK_STR(s.msg[2], "news");
    CHECK(s.stream[2] == 'o' && !s.joined[2] && s.reassembled[2]);
    CHECK_U64(s.safe[2], strlen(input));
    CHECK_U64(src->safe_offset, 0);
    source_ack(src, src->ring_head);
    CHECK_U64(src->safe_offset, strlen(input));
    CHECK(!tailer_has_buffered(src));
    source_release(src);
    tailer_free(&t);
}

static void test_rotation_during_the_closing_fragment(void)
{
    static const char input[] = TS " stderr F head\n" TS " stderr P   fr\n"
                                TS " stderr F ame";
    for (int late = 0; late <= 1; late++) {
        multiline_rule r = multiline_rule_defaults();
        r.mode           = ML_INDENTED;
        tailer t;
        sink   s = { 0 };
        CHECK(tailer_init(&t, 4096, 256, 512, collect_and_settle, &s));
        tailer_set_multiline(&t, rule_ret, &r);
        tailer_set_workload_labels(&t, false);
        uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);
        char path[sizeof(FEED_PATH)];
        source *src = feed_file(&t, input, path);
        src->retired = true;
        CHECK(tailer_last_line_open(src));
        CHECK(tailer_flush_eof(&t, src));
        CHECK(tailer_flush_expired(&t, src, UINT64_MAX / 2));
        CHECK_U64((uint64_t)s.n, 0);
        CHECK_U64(src->safe_offset, 0);
        if (late) {
            append_tail_input(path, "\n");
            pump_dry(&t, src);
            CHECK(!tailer_last_line_open(src));
        } else {
            unlink(path);
        }
        s.refuse = 1;
        CHECK(!tailer_flush(&t, src));
        CHECK_U64(src->safe_offset, 0);
        CHECK(tailer_flush(&t, src));
        CHECK_U64((uint64_t)s.n, 1);
        CHECK_STR(s.msg[0], "head\n  frame");
        CHECK(s.joined[0] && s.reassembled[0] && s.truncated[0] == !late);
        CHECK_U64(s.lines[0], 2);
        CHECK_U64(t.taken, 3);
        CHECK_U64(src->safe_offset, strlen(input) + (size_t)late);
        CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
        CHECK(!tailer_has_buffered(src));
        source_release(src);
        tailer_free(&t);
    }
}

static void test_pause_resumes_at_the_first_unfinished_fragment(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s = { 0 };
    CHECK(tailer_init(&t, 4096, 256, 512, collect_and_settle, &s));
    tailer_set_multiline(&t, rule_ret, &r);
    static const char head[]  = TS " stdout F head\n" TS " stdout F   frame\n";
    static const char input[] = TS " stdout F head\n" TS " stdout F   frame\n"
                                TS " stderr P unfin\n" TS " stderr F ish";
    char path[sizeof(FEED_PATH)];
    source *src = feed_file(&t, input, path);
    src->excluded = true;
    s.refuse = 1;
    CHECK(!tailer_flush(&t, src));
    CHECK_U64(src->safe_offset, 0);
    CHECK(tailer_flush(&t, src));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], "head\n  frame");
    CHECK_U64(src->safe_offset, strlen(head));
    CHECK(!tailer_has_buffered(src));
    append_tail_input(path, "ed\n");
    src->excluded = false;
    source_seek(src, src->safe_offset);
    tailer_resume(src, true);
    pump_dry(&t, src);
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 2);
    CHECK_STR(s.msg[1], "unfinished");
    CHECK(s.stream[1] == 'e' && s.reassembled[1] && !s.truncated[1]);
    CHECK_U64(s.start[1], strlen(head));
    CHECK_U64(src->safe_offset, strlen(input) + 3);
    source_release(src);
    tailer_free(&t);
}

static void test_truncated_fragment_retries_once_at_the_record_cap(void)
{
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    tailer t;
    sink   s;
    tailer_for(&t, &s, &r);
    t.max_record_bytes = 8;
    tailer_set_workload_labels(&t, false);
    uint64_t cuts = metric_get(t.memo[TM_JOIN_LIMIT]);
    uint64_t truncated = metric_get(t.memo[TM_TRUNCATED]);
    static const char input[] = TS " stderr P abcdefg\n"
                                "2026-08-21T09:00:02.000000000Z stderr F hij\n";
    s.refuse = 1;
    source *src = feed(&t, input);
    CHECK_U64((uint64_t)s.n, 0);
    CHECK(!src->partial[1] && src->join_active);
    CHECK_U64(metric_get(t.memo[TM_TRUNCATED]), truncated);
    CHECK(!tailer_flush_expired(&t, src, 0));
    CHECK(tailer_flush_eof(&t, src));
    CHECK_U64((uint64_t)s.n, 1);
    CHECK_STR(s.msg[0], "abcdefgh");
    CHECK(s.truncated[0] && s.reassembled[0] && !s.joined[0]);
    CHECK_U64(s.ts_ns[0], ns_of(TS));
    CHECK_U64(s.lines[0], 1);
    CHECK_U64(s.safe[0], strlen(input));
    CHECK_U64(t.taken, 2);
    CHECK_U64(metric_get(t.memo[TM_TRUNCATED]), truncated + 1);
    CHECK_U64(metric_get(t.memo[TM_JOIN_LIMIT]), cuts);
    source_release(src);
    tailer_free(&t);
}

void suite_tailer(void)
{
    test_run("tailer/crossed-groups-hold-the-checkpoint",
             test_crossed_groups_hold_the_checkpoint_until_both_streams_close);
    test_run("tailer/rotation-during-the-closing-fragment",
             test_rotation_during_the_closing_fragment);
    test_run("tailer/pause-resumes-at-the-first-unfinished-fragment",
             test_pause_resumes_at_the_first_unfinished_fragment);
    test_run("tailer/truncated-fragment-retries-once-at-the-record-cap",
             test_truncated_fragment_retries_once_at_the_record_cap);
    test_run("tailer/refused-cap-rolls-back-the-fragment",
             test_refused_cap_rolls_back_the_fragment);
    test_run("tailer/end-marker-wins-over-the-line-cap", test_end_marker_wins_over_the_line_cap);
    test_run("tailer/retry-only-the-overflowing-frame", test_retry_only_the_overflowing_frame);
    test_run("tailer/full-ring-after-flushing-the-previous-group",
             test_full_ring_after_flushing_the_previous_group);
    test_run("tailer/reload-boundary-is-not-a-timeout", test_reload_boundary_is_not_a_timeout);
    test_run("tailer/reduced-cap-before-unread-frame", test_reduced_cap_before_an_unread_frame);
    test_run("tailer/reload-timeout-uses-the-last-fragment",
             test_reload_timeout_uses_the_last_fragment);
    test_run("tailer/read-buffer-rests-and-comes-back", test_read_buffer_rests_and_comes_back);
    test_run("tailer/finished-streams-release-the-read-window",
             test_finished_streams_release_the_read_window);
    test_run("tailer/read-borrows-an-empty-compression-window",
             test_read_borrows_an_empty_compression_window);
    test_run("tailer/resume-that-cannot-read-back-says-so",
             test_resume_that_cannot_read_back_says_so);
    test_run("tailer/a-short-read-is-the-end", test_a_short_read_is_the_end);
    test_run("tailer/busy-file-keeps-a-residue", test_busy_file_keeps_a_residue_not_a_chunk);
    test_run("tailer/partial-reassembly", test_partial_reassembles_across_reads);
    test_run("tailer/only-finished-fragments-share-storage",
             test_only_finished_fragments_share_storage);
    test_run("tailer/fragment-allocation-retries-both-streams",
             test_fragment_allocation_retries_both_streams);
    test_run("tailer/partial-streams-apart", test_partial_streams_stay_apart);
    test_run("tailer/empty-partial-position", test_empty_partial_does_not_hold_the_position);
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
    test_run("tailer/buffered-head-keeps-cri-status", test_buffered_head_keeps_cri_status);
    test_run("tailer/malformed-during-partial", test_malformed_line_during_partial);
    test_run("tailer/timestamped-exception-context", test_auto_timestamped_exception_context);
    test_run("tailer/bracketed-levels-after-go-dump", test_auto_bracketed_levels_after_go_dump);
    test_run("tailer/a-malformed-line-takes-its-neighbours-time",
             test_a_malformed_line_takes_its_neighbours_time);
    test_run("tailer/a-torn-first-line-is-dated-by-its-file",
             test_a_torn_first_line_is_dated_by_its_file);
    test_run("tailer/only-a-torn-first-line-takes-its-files-time",
             test_only_a_torn_first_line_takes_its_files_time);
    test_run("tailer/auto-node-and-klog", test_auto_locks_node_and_klog);
    test_run("tailer/auto-postgres", test_auto_locks_postgres);
    test_run("tailer/auto-go-panic", test_auto_locks_go_on_a_panic_head);
    test_run("tailer/go-panic-cache-per-group", test_go_panic_cache_per_group);
    test_run("tailer/auto-timestamp-outranks-panic", test_auto_timestamp_outranks_a_later_panic);
    test_run("tailer/auto-timestamp-logfmt", test_auto_timestamp_keeps_logfmt_separate);
    test_run("tailer/auto-mixed-records", test_auto_mixed_records_after_startup);
    test_run("tailer/auto-mixed-diagnostics", test_auto_mixed_diagnostics);
    test_run("tailer/auto-structured-boundaries", test_auto_structured_boundaries);
    test_run("tailer/auto-python-tracebacks", test_auto_python_tracebacks);
    test_run("tailer/auto-error-context-and-access", test_auto_error_context_and_access_boundaries);
    test_run("tailer/reload-boundary-with-blocked-sink", test_reload_boundary_with_blocked_sink);
    test_run("tailer/auto-logfmt-retry", test_auto_logfmt_retries_after_a_timestamp);
    test_run("tailer/node-dump-one-record", test_node_error_dump_is_one_record);
    test_run("tailer/fragmented-line-scans-only-new-bytes", test_fragmented_line_scans_only_new_bytes);
    test_run("tailer/fragmented-line-crosses-cap-before-newline",
             test_fragmented_line_crosses_cap_before_newline);
    test_run("tailer/a-long-line-read-whole-is-cut", test_a_long_line_read_whole_is_cut);
    test_run("tailer/a-cut-line-has-one-identity", test_a_cut_line_has_one_identity);
    test_run("tailer/an-empty-first-line-is-a-group-like-any-other",
             test_an_empty_first_line_is_a_group_like_any_other);
    test_run("tailer/a-discarded-tail-does-not-settle-past-an-open-group",
             test_a_discarded_tail_does_not_settle_past_an_open_group);
    test_run("tailer/cap-from-first-line", test_group_capped_at_its_first_line);
    test_run("tailer/multiline-byte-cap", test_multiline_byte_cap_splits_before_the_next_line);
    test_run("tailer/record-cap-holds-across-a-group", test_record_cap_holds_across_a_group);
    test_run("tailer/refused-line-once", test_refused_line_arrives_exactly_once);
    test_run("tailer/refused-flush-keeps-join", test_refused_group_flush_keeps_the_join);
    test_run("tailer/refused-partial-once", test_refused_partial_close_not_doubled);
    test_run("tailer/flush-expired-timing", test_flush_expired_timing);
    test_run("tailer/chunk-counts-and-timer-under-backpressure",
             test_chunk_counts_and_timer_under_backpressure);
    test_run("tailer/flush-expired-waits-for-a-line-already-read",
             test_flush_expired_waits_for_a_line_already_read);
    test_run("tailer/flush-expired-counts-joins-only", test_flush_expired_counts_only_joined_groups);
    test_run("tailer/flush-expired-in-a-finished-file-is-no-cut",
             test_flush_expired_in_a_finished_file_is_no_cut);
    test_run("tailer/flush-eof-not-a-cut", test_flush_eof_ships_the_group_without_a_cut);
    test_run("tailer/flush-expired-finished-file", test_flush_expired_on_a_finished_file);
    test_run("tailer/shrunken-file-restarts", test_shrunken_file_restarts);
    test_run("tailer/truncation-resets-multiline", test_truncation_resets_multiline_detection);
    test_run("tailer/resume-reads-back-its-neighbour", test_resume_reads_back_its_neighbour);
    test_run("tailer/a-partial-frame-refreshes-the-deadline",
             test_a_partial_frame_refreshes_the_deadline);
    test_run("tailer/last-fragments-preserve-the-open-trace",
             test_last_fragments_preserve_the_open_trace);
    test_run("tailer/a-finished-trace-needs-no-spare-ack-slot",
             test_a_finished_trace_needs_no_spare_ack_slot);
    test_run("tailer/a-cut-file-drains-its-group-before-restarting",
             test_a_cut_file_drains_its_group_before_restarting);
    test_run("tailer/empty-last-piece-at-the-exact-record-cap",
             test_empty_last_piece_at_the_exact_record_cap);
}
