#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "checkpoint.h"
#include "cp_query.h"
#include "deflate.h"
#include "dirread.h"
#include "log.h"
#include "loop.h"
#include "memstat.h"
#include "metrics.h"
#include "source.h"
#include "suites.h"
#include "test.h"
#include "tailer.h"
#include "util.h"
#include "watcher.h"

#if defined(__SANITIZE_ADDRESS__)
#  define TEST_LSAN 1
#elif defined(__has_feature)
#  if __has_feature(address_sanitizer)
#    define TEST_LSAN 1
#  endif
#endif
#if defined(TEST_LSAN)
#  include <sanitizer/lsan_interface.h>
#endif

static int watches_refused_with;

int                  __real_inotify_add_watch(int fd, const char *name, uint32_t mask);
[[maybe_unused]] int __wrap_inotify_add_watch(int fd, const char *name, uint32_t mask);

[[maybe_unused]] int __wrap_inotify_add_watch(int fd, const char *name, uint32_t mask)
{
    if (watches_refused_with != 0) {
        errno = watches_refused_with;
        return -1;
    }
    return __real_inotify_add_watch(fd, name, mask);
}

#define TS  "2026-08-21T09:00:00.000000000Z"
#define UID "11111111-2222-3333-4444-555555555555"

enum { SINK_MAX = 128, SINK_MSG = 256 };

typedef struct {
    char root[64];
    char pods[128];
    char positions[128];
    char log[320];

    evloop     *loop;
    checkpoint *cp;
    watcher    *w;

    char msg[SINK_MAX][SINK_MSG];
    char ns[SINK_MAX][64];
    char ctr[SINK_MAX][64];
    int  n;

    bool track;
    bool hold;
    uint64_t linger_ms;
    uint64_t read_interval_ms;
    bool filtered;
    bool workload;
    uint64_t max_deleted_bytes;
    uint32_t max_open_files;
    int room;
    bool uncounted;
    bool     ends;
    bool     meta;
    uint64_t end_wait_ms;
    int          made;
    log_severity made_severity;
    log_stream   made_stream;
    uint64_t     made_ts, made_end, made_safe;
    uint64_t     head_ts;
    char         made_fields[256];
    bool         made_src_live;
    source *last_src;
    struct {
        source  *src;
        uint64_t seq;
    } held[SINK_MAX];
    int nheld;
} env;

static bool collect(void *ud, const entry *e)
{
    env *v      = ud;
    v->last_src = e->src;
    if (v->uncounted) {
        v->n++;
        return true;
    }
    if (v->n >= SINK_MAX || (v->room && v->n >= v->room))
        return false;
    size_t l = e->msg_len < SINK_MSG - 1 ? e->msg_len : SINK_MSG - 1;
    memcpy(v->msg[v->n], e->msg, l);
    v->msg[v->n][l] = '\0';
    if (!e->made && !e->start_offset)
        v->head_ts = e->ts_ns;
    if (e->made) {
        v->made++;
        v->made_severity = e->severity;
        v->made_stream   = e->stream;
        v->made_ts       = e->ts_ns;
        v->made_end      = e->end_offset;
        v->made_safe     = e->safe_end;
        size_t at        = 0;
        v->made_fields[0] = '\0';
        for (uint32_t i = 0; i < e->field_count; i++) {
            int n = snprintf(v->made_fields + at, sizeof(v->made_fields) - at, "%s%.*s=%.*s",
                             i ? "," : "", (int)e->fields[i].key_len, e->fields[i].key,
                             (int)e->fields[i].val_len, e->fields[i].val);
            if (n < 0 || (size_t)n >= sizeof(v->made_fields) - at)
                break;
            at += (size_t)n;
        }
        size_t plen      = e->src->path ? strlen(e->src->path) : 0;
        v->made_src_live = plen > 4 && strcmp(e->src->path + plen - 4, ".log") == 0;
    }
    str_copy(v->ns[v->n], sizeof(v->ns[v->n]),
             e->src->pod.namespace_ ? e->src->pod.namespace_ : "");
    str_copy(v->ctr[v->n], sizeof(v->ctr[v->n]),
             e->src->pod.container ? e->src->pod.container : "");
    v->n++;

    if (v->track) {
        uint64_t seq;
        if (!source_track(e->src, e->safe_end, &seq))
            return false;
        if (v->hold && v->nheld < SINK_MAX) {
            v->held[v->nheld].src = e->src;
            v->held[v->nheld].seq = seq;
            v->nheld++;
        } else {
            source_ack(e->src, seq);
        }
    }
    return true;
}

static filter_result g_verdict;
static bool          g_unroutable;

static filter_result verdict_now(void *ud, const pod_identity *id)
{
    (void)ud;
    (void)id;
    return g_verdict;
}

static bool unroutable_now(void *ud, const pod_identity *id)
{
    (void)ud;
    (void)id;
    return g_unroutable;
}

static void ack_held(env *v)
{
    for (int i = 0; i < v->nheld; i++)
        source_ack(v->held[i].src, v->held[i].seq);
    v->nheld = 0;
}

static void ack_first(env *v, int n)
{
    if (n > v->nheld)
        n = v->nheld;
    for (int i = 0; i < n; i++)
        source_ack(v->held[i].src, v->held[i].seq);
    memmove(v->held, v->held + n, (size_t)(v->nheld - n) * sizeof(v->held[0]));
    v->nheld -= n;
}

static void rmtree(const char *path)
{
    DIR *d = opendir(path);
    if (d) {
        const struct dirent *de;
        while ((de = readdir(d)) != nullptr) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                continue;
            char child[512];
            if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name) >= (int)sizeof(child))
                continue;
            rmtree(child);
        }
        closedir(d);
        rmdir(path);
        return;
    }
    unlink(path);
}

static void make_log(const env *v, const char *container, char *out, size_t cap)
{
    char dir[288];
    snprintf(dir, sizeof(dir), "%s/default_web-1_" UID, v->pods);
    CHECK(mkdir(dir, 0o755) == 0 || errno == EEXIST);
    snprintf(dir, sizeof(dir), "%s/default_web-1_" UID "/%s", v->pods, container);
    CHECK(mkdir(dir, 0o755) == 0 || errno == EEXIST);
    snprintf(out, cap, "%s/0.log", dir);
}

static void env_init(env *v)
{
    memset(v, 0, sizeof(*v));
    str_copy(v->root, sizeof(v->root), "/tmp/logagent-test-watcher-XXXXXX");
    CHECK(mkdtemp(v->root) != nullptr);
    snprintf(v->pods, sizeof(v->pods), "%s/pods", v->root);
    CHECK(mkdir(v->pods, 0o755) == 0);
    snprintf(v->positions, sizeof(v->positions), "%s/positions", v->root);
    v->loop = loop_new();
    CHECK(v->loop != nullptr);
    make_log(v, "app", v->log, sizeof(v->log));
}

static uint64_t append_lines(const char *path, const char *prefix, int from, int to)
{
    FILE *f = fopen(path, "ae");
    CHECK(f != nullptr);
    if (f) {
        for (int i = from; i <= to; i++)
            fprintf(f, TS " stdout F %s-%d\n", prefix, i);
        fclose(f);
    }
    struct stat st;
    CHECK(stat(path, &st) == 0);
    return (uint64_t)st.st_size;
}

static uint64_t append_lines_now(const char *path, const char *prefix, int from, int to)
{
    FILE *f = fopen(path, "ae");
    CHECK(f != nullptr);
    if (f) {
        for (int i = from; i <= to; i++) {
            struct timespec now;
            clock_gettime(CLOCK_REALTIME, &now);
            struct tm tm;
            gmtime_r(&now.tv_sec, &tm);
            char stamp[32];
            strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%S", &tm);
            fprintf(f, "%s.%09ldZ stdout F %s-%d\n", stamp, now.tv_nsec, prefix, i);
        }
        fclose(f);
    }
    struct stat st;
    CHECK(stat(path, &st) == 0);
    return (uint64_t)st.st_size;
}

static void record_position(const env *v, const char *log, uint64_t offset)
{
    struct stat st;
    CHECK(stat(log, &st) == 0);

    struct stat pos;
    bool        fresh = stat(v->positions, &pos) != 0 || pos.st_size == 0;

    FILE *f = fopen(v->positions, "ae");
    CHECK(f != nullptr);
    if (!f)
        return;
    if (fresh)
        fprintf(f, "logagent-positions 1\n");
    fprintf(f, "%llu %llu %llu %s\n", (unsigned long long)st.st_dev,
            (unsigned long long)st.st_ino, (unsigned long long)offset, log);
    fclose(f);
}

static void record_born_position(const env *v, const char *log, uint64_t offset)
{
    struct stat st;
    CHECK(stat(log, &st) == 0);

    struct stat pos;
    bool        fresh = stat(v->positions, &pos) != 0 || pos.st_size == 0;

    FILE *f = fopen(v->positions, "ae");
    CHECK(f != nullptr);
    if (!f)
        return;
    if (fresh)
        fprintf(f, "logagent-positions 2\n");
    fprintf(f, "%llu %llu %llu %llu %s\n", (unsigned long long)st.st_dev,
            (unsigned long long)st.st_ino, (unsigned long long)offset,
            (unsigned long long)path_birth_ns(log), log);
    fclose(f);
}

static void record_nothing(const env *v)
{
    FILE *f = fopen(v->positions, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 1\n");
        fclose(f);
    }
}

static void record_nothing_v2(const env *v)
{
    FILE *f = fopen(v->positions, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 2\n");
        fclose(f);
    }
}

static const pod_meta *pods_meta(void);

static watcher_config env_cfg(const env *v, bool start_at_end)
{
    watcher_config cfg = {
        .pods_dir          = v->pods,
        .start_at_end      = start_at_end,
        .max_open_files    = v->max_open_files ? v->max_open_files : 32,
        .inflight_per_file = 64,
        .scan_interval_ms  = 60000,
        .read_chunk        = 4096,
        .max_line_bytes    = 8192,
        .max_record_bytes  = 16384,
        .iteration_budget  = 1u << 20,
        .rotated_linger_ms = v->linger_ms ? v->linger_ms : 60000,
        .read_interval_ms  = v->read_interval_ms,
        .workload_metrics  = v->workload,
        .max_deleted_bytes = v->max_deleted_bytes,
    };
    if (v->filtered) {
        cfg.accept         = verdict_now;
        cfg.routes_nowhere = unroutable_now;
    }
    if (v->ends || v->meta) {
        cfg.pod_meta            = pods_meta();
        cfg.termination_records = v->ends;
        cfg.end_wait_ms         = v->end_wait_ms ? v->end_wait_ms : 60000;
    }
    return cfg;
}

static void env_open(env *v, bool start_at_end)
{
    v->cp = checkpoint_open(v->positions);
    CHECK(v->cp != nullptr);

    watcher_config cfg = env_cfg(v, start_at_end);
    v->w = watcher_new(v->loop, &cfg, v->cp, collect, v);
    CHECK(v->w != nullptr);
}

static void env_restart(env *v, bool start_at_end)
{
    watcher_checkpoint(v->w);
    watcher_free(v->w);
    checkpoint_close(v->cp);
    env_open(v, start_at_end);
}

static void env_crash(env *v, bool start_at_end)
{
    watcher_free(v->w);
    checkpoint_close(v->cp);
    env_open(v, start_at_end);
}

static void env_crash_and_start(env *v)
{
    watcher_free(v->w);
    checkpoint_close(v->cp);
    v->nheld = 0;
    v->cp    = checkpoint_open(v->positions);
    CHECK(v->cp != nullptr);
    checkpoint_gc(v->cp, v->pods);
    checkpoint_owe_later_copies(v->cp);
    watcher_config cfg = env_cfg(v, false);
    v->w               = watcher_new(v->loop, &cfg, v->cp, collect, v);
    CHECK(v->w != nullptr);
}

static void compress_member(const char *path, bool append)
{
    char gz[512];
    CHECK(snprintf(gz, sizeof(gz), "%s.gz", path) < (int)sizeof(gz));
    char   text[8192];
    size_t len = 0;
    FILE  *in  = fopen(path, "re");
    CHECK(in != nullptr);
    if (in) {
        len = fread(text, 1, sizeof(text), in);
        CHECK(feof(in));
        fclose(in);
    }
    gzip_ctx *ctx = gzip_new();
    buf       out = BUF_INIT;
    CHECK(ctx != nullptr);
    if (ctx && gzip_stream_begin(ctx, &out, len) == 0 &&
        gzip_stream_feed(ctx, &out, text, len) == 0 && gzip_stream_end(ctx, &out) == 0) {
        FILE *f = fopen(gz, append ? "ae" : "we");
        CHECK(f != nullptr);
        if (f) {
            CHECK(fwrite(out.p, 1, out.len, f) == out.len);
            fclose(f);
        }
    } else {
        CHECK(false);
    }
    buf_free(&out);
    gzip_free(ctx);
    CHECK(unlink(path) == 0);
}

static void compress_away(const char *path)
{
    compress_member(path, false);
}

static void give_up_rights(void)
{
    if (getuid() == 0)
        CHECK(seteuid(65534) == 0);
}

static void take_rights_back(void)
{
    if (getuid() != 0)
        return;
    CHECK(seteuid(0) == 0);
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);
}

static bool make_with_number(const char *path, ino_t want)
{
    for (int tries = 0; tries < 4096; tries++) {
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o644);
        if (fd < 0)
            return false;
        struct stat st;
        bool        is = fstat(fd, &st) == 0 && st.st_ino == want;
        close(fd);
        if (is)
            return true;
        unlink(path);
    }
    return false;
}

static void set_max_open_files(env *v, uint32_t n)
{
    watcher_config cfg = env_cfg(v, false);
    cfg.max_open_files = n;
    watcher_reconfigure(v->w, &cfg);
}

static uint32_t room_left(void *ud);
static uint64_t gauge_now(const char *name);

static void append_raw(const char *path, const char *text)
{
    FILE *f = fopen(path, "ae");
    CHECK(f != nullptr);
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

static void pump(env *v)
{
    for (int round = 0; round < 8; round++) {
        loop_run_once(v->loop, 10);
        while (watcher_work(v->w))
            ;
    }
}

static void pass(env *v)
{
    loop_run_once(v->loop, 0);
    while (watcher_work(v->w))
        ;
}

static uint64_t passes_until(env *v, int want, uint64_t ms)
{
    uint64_t start = now_mono_ms();
    while (v->n < want && now_mono_ms() - start < ms) {
        loop_run_once(v->loop, 2);
        while (watcher_work(v->w))
            ;
    }
    return now_mono_ms() - start;
}

static void env_done(env *v)
{
    watcher_free(v->w);
    checkpoint_close(v->cp);
    loop_free(v->loop);
    rmtree(v->root);
}

static int count_message(const env *v, const char *msg)
{
    int n = 0;
    for (int i = 0; i < v->n; i++)
        if (strcmp(v->msg[i], msg) == 0)
            n++;
    return n;
}

static bool has_message(const env *v, const char *msg)
{
    return count_message(v, msg) > 0;
}

static int position_of(const env *v, const char *msg)
{
    for (int i = 0; i < v->n; i++)
        if (strcmp(v->msg[i], msg) == 0)
            return i;
    return -1;
}

static uint64_t rendered_total(const char *name)
{
    const size_t n = strlen(name);

    buf out = BUF_INIT;
    if (metrics_render(&out) != 0 || buf_putc(&out, '\0') != 0) {
        buf_free(&out);
        CHECK(false);
        return 0;
    }

    uint64_t v = 0;
    for (const char *p = out.p; p && *p;) {
        const char *eol = strchr(p, '\n');
        if (eol && strncmp(p, name, n) == 0 && (p[n] == ' ' || p[n] == '{')) {
            const char *val = eol;
            while (val > p && val[-1] != ' ')
                val--;
            v += strtoull(val, nullptr, 10);
        }
        p = eol ? eol + 1 : nullptr;
    }
    buf_free(&out);
    return v;
}

static const char *const ABANDONED_CAUSE[] = { "budget", "read_failed", "undecided", "shutdown" };
typedef struct {
    uint64_t by[sizeof(ABANDONED_CAUSE) / sizeof(ABANDONED_CAUSE[0])];
} abandoned_then;

static abandoned_then abandoned_now(void)
{
    abandoned_then t;
    for (size_t i = 0; i < sizeof(t.by) / sizeof(t.by[0]); i++)
        t.by[i] = metric_get(metrics_series(
            metrics_define("logagent_deleted_bytes_abandoned_total", METRIC_COUNTER, "", "cause"),
            ABANDONED_CAUSE[i]));
    return t;
}

static uint64_t abandoned_since(const abandoned_then *then, const char *cause)
{
    abandoned_then now  = abandoned_now();
    uint64_t       its  = 0;
    bool           else_ = false;
    for (size_t i = 0; i < sizeof(now.by) / sizeof(now.by[0]); i++) {
        if (strcmp(ABANDONED_CAUSE[i], cause) == 0)
            its = now.by[i] - then->by[i];
        else if (now.by[i] != then->by[i])
            else_ = true;
    }
    return else_ ? UINT64_MAX : its;
}

static uint64_t shrinks(void)
{
    return rendered_total("logagent_file_shrinks_total");
}

static uint64_t reread_files(void)
{
    return rendered_total("logagent_files_reread_total{why=\"another_file\"}");
}

static uint64_t reread_bytes(void)
{
    return rendered_total("logagent_reread_bytes_total{why=\"another_file\"}");
}

static void test_position_inside_the_file_reads_the_rest(void)
{
    env v;
    env_init(&v);

    uint64_t after_four = append_lines(v.log, "old", 1, 4);
    append_lines(v.log, "old", 5, 10);
    record_position(&v, v.log, after_four);

    env_open(&v, true);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 6);
    CHECK(!has_message(&v, "old-4"));
    CHECK(has_message(&v, "old-5"));
    CHECK(has_message(&v, "old-10"));

    env_done(&v);
}

static void test_position_at_the_end_replays_nothing(void)
{
    env v;
    env_init(&v);

    uint64_t size = append_lines(v.log, "old", 1, 10);
    record_position(&v, v.log, size);

    env_open(&v, true);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 0);

    append_lines(v.log, "fresh", 1, 2);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK(has_message(&v, "fresh-1"));

    env_done(&v);
}

static void test_a_position_past_the_end_without_a_birth_reads_from_the_start(void)
{
    env v;
    env_init(&v);

    uint64_t size = append_lines(v.log, "new", 1, 10);
    record_position(&v, v.log, size + 4096);

    env_open(&v, true);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 10);
    CHECK(has_message(&v, "new-1"));
    CHECK(has_message(&v, "new-10"));

    env_done(&v);
}

static void test_position_past_the_end_replays_nothing(void)
{
    env v;
    env_init(&v);

    uint64_t size = append_lines(v.log, "old", 1, 10);
    record_born_position(&v, v.log, size + 4096);

    env_open(&v, true);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 0);
    CHECK(!has_message(&v, "old-1"));
    CHECK(!has_message(&v, "old-10"));

    env_done(&v);
}

static void test_steady_writing_is_read_once_an_interval(void)
{
    env v;
    env_init(&v);
    v.read_interval_ms = 400;
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    for (int i = 1; i <= 4; i++) {
        append_lines(v.log, "burst", i, i);
        CHECK_U64(passes_until(&v, i, 300) < 300, 1);
        CHECK_U64((uint64_t)v.n, (uint64_t)i);
    }
    uint64_t held_at = now_mono_ms();

    append_lines(v.log, "steady", 1, 3);
    (void)passes_until(&v, 5, 100);
    CHECK_U64((uint64_t)v.n, 4);
    append_lines(v.log, "steady", 4, 6);
    pass(&v);
    CHECK_U64((uint64_t)v.n, 4);

    (void)passes_until(&v, 10, 2000);
    CHECK_U64((uint64_t)v.n, 10);
    CHECK(now_mono_ms() - held_at >= 350);
    CHECK_U64((uint64_t)count_message(&v, "steady-1"), 1);
    CHECK_U64((uint64_t)count_message(&v, "steady-6"), 1);

    uint64_t again_at = now_mono_ms();
    append_lines(v.log, "more", 1, 1);
    (void)passes_until(&v, 11, 100);
    CHECK_U64((uint64_t)v.n, 10);
    (void)passes_until(&v, 11, 2000);
    CHECK_U64((uint64_t)v.n, 11);
    CHECK(now_mono_ms() - again_at >= 250);

    (void)passes_until(&v, 99, 1000);
    CHECK_U64((uint64_t)v.n, 11);
    append_lines(v.log, "after", 1, 1);
    (void)passes_until(&v, 12, 1000);
    CHECK_U64((uint64_t)v.n, 12);
    append_lines(v.log, "after", 2, 2);
    CHECK(passes_until(&v, 13, 150) < 150);
    CHECK_U64((uint64_t)v.n, 13);

    env_done(&v);
}

static void test_without_an_interval_every_line_is_read_at_once(void)
{
    env v;
    env_init(&v);
    env_open(&v, false);
    pump(&v);

    for (int i = 1; i <= 12; i++) {
        append_lines(v.log, "line", i, i);
        CHECK(passes_until(&v, i, 300) < 300);
        CHECK_U64((uint64_t)v.n, (uint64_t)i);
    }
    env_done(&v);
}

static void test_freed_while_not_listening(void)
{
    env v;
    env_init(&v);
    v.read_interval_ms = 400;
    env_open(&v, false);
    pump(&v);
    for (int i = 1; i <= 4; i++) {
        append_lines(v.log, "burst", i, i);
        (void)passes_until(&v, i, 300);
    }
    CHECK_U64((uint64_t)v.n, 4);
    append_lines(v.log, "unread", 1, 1);
    pass(&v);
    CHECK_U64((uint64_t)v.n, 4);

    watcher_free(v.w);
    uint64_t until = now_mono_ms() + 500;
    while (now_mono_ms() < until)
        loop_run_once(v.loop, 20);
    checkpoint_close(v.cp);
    loop_free(v.loop);
    rmtree(v.root);
}

static void test_position_past_the_end_still_reads_what_comes_next(void)
{
    env v;
    env_init(&v);

    uint64_t size = append_lines(v.log, "old", 1, 10);
    record_born_position(&v, v.log, size + 4096);

    env_open(&v, true);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    append_lines(v.log, "fresh", 1, 3);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 3);
    CHECK_U64((uint64_t)count_message(&v, "fresh-1"), 1);
    CHECK_U64((uint64_t)count_message(&v, "fresh-3"), 1);
    CHECK(!has_message(&v, "old-10"));

    env_done(&v);
}

static void test_a_file_shrunk_to_nothing_replays_nothing(void)
{
    env v;
    env_init(&v);

    uint64_t size = append_lines(v.log, "old", 1, 10);
    record_born_position(&v, v.log, size);
    CHECK(truncate(v.log, 0) == 0);

    env_open(&v, true);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 0);

    append_lines(v.log, "fresh", 1, 2);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK(has_message(&v, "fresh-2"));

    env_done(&v);
}

static void test_a_shrink_is_counted(void)
{
    env v;
    env_init(&v);

    uint64_t size  = append_lines(v.log, "old", 1, 10);
    uint64_t before = shrinks();
    record_born_position(&v, v.log, size + 1);

    env_open(&v, true);
    pump(&v);

    CHECK_U64(shrinks() - before, 1);
    env_done(&v);
}

static void test_a_full_event_queue_is_counted_and_all_is_looked_at_again(void)
{
    unsigned long queue = 0;
    FILE         *limit = fopen("/proc/sys/fs/inotify/max_queued_events", "re");
    if (limit) {
        if (fscanf(limit, "%lu", &queue) != 1)
            queue = 0;
        fclose(limit);
    }
    if (queue == 0 || queue > 500000) {
        printf("  (skipped: fs.inotify.max_queued_events is %lu)\n", queue);
        return;
    }

    env v;
    env_init(&v);
    append_lines(v.log, "old", 1, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    uint64_t before = rendered_total("logagent_inotify_overflows_total");
    watcher_sample_gauges(v.w);
    uint64_t watches = rendered_total("logagent_inotify_watches");
    CHECK_U64(watches, 4);

    char churn[320];
    snprintf(churn, sizeof(churn), "%s/churn", v.pods);
    for (unsigned long i = 0; i < queue / 2 + 64; i++) {
        int fd = open(churn, O_CREAT | O_WRONLY | O_CLOEXEC, 0o600);
        if (fd >= 0)
            close(fd);
        unlink(churn);
    }
    append_lines(v.log, "new", 1, 3);

    pump(&v);
    CHECK_U64(rendered_total("logagent_inotify_overflows_total") - before, 1);
    CHECK_U64((uint64_t)v.n, 5);

    char other[320];
    make_log(&v, "sidecar", other, sizeof(other));
    append_lines(other, "side", 1, 1);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 6);
    watcher_sample_gauges(v.w);
    CHECK_U64(rendered_total("logagent_inotify_watches"), watches + 2);
    CHECK_U64(rendered_total("logagent_inotify_overflows_total") - before, 1);
    env_done(&v);
}

static void test_a_file_is_tailed_by_its_number_and_its_birth(void)
{
    env v;
    env_init(&v);
    append_lines(v.log, "old", 1, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    watcher_checkpoint(v.w);

    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    uint64_t born = path_birth_ns(v.log);
    CHECK(watcher_tails(v.w, st.st_dev, st.st_ino, born));
    CHECK(watcher_tails(v.w, st.st_dev, st.st_ino, 0));
    CHECK(!watcher_tails(v.w, st.st_dev, st.st_ino + 1, born));

    static const uint64_t MINUTE = UINT64_C(60000000000);
    uint64_t              off    = 0;
    if (born) {
        CHECK(!watcher_tails(v.w, st.st_dev, st.st_ino, born - MINUTE));
        CHECK(!watcher_tails(v.w, st.st_dev, st.st_ino, born + 1));

        for (unsigned i = 1; i <= 3; i++)
            checkpoint_place(v.cp, st.st_dev, st.st_ino, born - i * MINUTE, 4096 * i, v.log);
        checkpoint_gc(v.cp, nullptr);
        for (unsigned i = 1; i <= 3; i++)
            CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born - i * MINUTE, v.log, &off));
    } else {
        printf("  (the births not compared: none on this filesystem)\n");
    }
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));

    CHECK(unlink(v.log) == 0);
    checkpoint_gc(v.cp, nullptr);
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));

    watcher_free(v.w);
    v.w = nullptr;
    checkpoint_gc(v.cp, nullptr);
    CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));
    env_done(&v);
}

static void test_an_agreeing_position_is_not_counted(void)
{
    env v;
    env_init(&v);

    uint64_t size   = append_lines(v.log, "old", 1, 10);
    uint64_t before = shrinks();
    record_position(&v, v.log, size);

    env_open(&v, true);
    pump(&v);

    CHECK_U64(shrinks() - before, 0);
    env_done(&v);
}

static void test_the_resumed_position_is_written_back(void)
{
    env v;
    env_init(&v);

    uint64_t size = append_lines(v.log, "old", 1, 10);
    record_born_position(&v, v.log, size + 4096);

    env_open(&v, true);
    pump(&v);
    watcher_checkpoint(v.w);

    uint64_t first = shrinks();
    watcher_free(v.w);
    checkpoint_close(v.cp);

    env_open(&v, true);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 0);
    CHECK_U64(shrinks() - first, 0);

    env_done(&v);
}

static void next_instance(const env *v, char *out, size_t cap);

static void test_a_finished_file_found_short_is_put_at_its_end(void)
{
    env v;
    env_init(&v);

    uint64_t size = append_lines(v.log, "old", 1, 10);
    record_born_position(&v, v.log, size + 997);
    char next[320];
    next_instance(&v, next, sizeof(next));
    append_lines(next, "new", 1, 2);

    uint64_t before = shrinks();
    env_open(&v, true);
    pump(&v);
    for (int i = 0; i < 3; i++)
        watcher_scan(v.w);
    pump(&v);
    CHECK_U64(shrinks() - before, 1);
    CHECK_U64((uint64_t)count_message(&v, "new-2"), 1);
    CHECK(!has_message(&v, "old-10"));

    watcher_checkpoint(v.w);
    watcher_free(v.w);
    checkpoint_close(v.cp);
    v.n    = 0;
    before = shrinks();
    env_open(&v, true);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64(shrinks() - before, 0);

    append_lines(v.log, "late", 1, 2);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "late-1"), 1);
    CHECK_U64((uint64_t)count_message(&v, "late-2"), 1);
    env_done(&v);
}

static void test_a_short_file_written_past_its_old_end_is_read_once(void)
{
    env v;
    env_init(&v);
    v.track = true;

    uint64_t kept = append_lines(v.log, "old", 1, 8);
    append_lines(v.log, "old", 9, 10);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 10);
    watcher_checkpoint(v.w);
    watcher_free(v.w);
    checkpoint_close(v.cp);

    CHECK(truncate(v.log, (off_t)kept) == 0);
    v.n = 0;
    env_open(&v, true);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);
    append_lines(v.log, "new", 1, 5);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 5);
    watcher_checkpoint(v.w);
    watcher_free(v.w);
    checkpoint_close(v.cp);

    v.n = 0;
    env_open(&v, true);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);
    CHECK(!has_message(&v, "old-1"));
    env_done(&v);
}

static void test_a_file_rewritten_short_of_its_position_is_read_from_the_start(void)
{
    env v;
    env_init(&v);
    v.track = true;

    append_lines(v.log, "old", 1, 8);
    env_open(&v, false);
    pump(&v);
    watcher_checkpoint(v.w);
    append_lines(v.log, "old", 9, 10);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 10);
    watcher_checkpoint(v.w);
    watcher_free(v.w);
    checkpoint_close(v.cp);

    CHECK(truncate(v.log, 0) == 0);
    append_lines(v.log, "new", 1, 9);
    v.n = 0;
    env_open(&v, true);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "new-1"), 1);
    CHECK_U64((uint64_t)count_message(&v, "new-9"), 1);
    watcher_checkpoint(v.w);
    watcher_free(v.w);
    checkpoint_close(v.cp);

    v.n = 0;
    env_open(&v, true);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);
    env_done(&v);
}

static void test_a_shrink_leaves_other_files_alone(void)
{
    env v;
    env_init(&v);

    char other[320];
    make_log(&v, "sidecar", other, sizeof(other));

    uint64_t shrunk_size = append_lines(v.log, "old", 1, 10);
    record_born_position(&v, v.log, shrunk_size + 4096);

    uint64_t after_two = append_lines(other, "side", 1, 2);
    append_lines(other, "side", 3, 5);
    record_born_position(&v, other, after_two);

    env_open(&v, true);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 3);
    CHECK(has_message(&v, "side-3"));
    CHECK(has_message(&v, "side-5"));
    CHECK(!has_message(&v, "side-2"));
    CHECK(!has_message(&v, "old-1"));

    env_done(&v);
}

static void test_a_rotated_file_keeps_its_identity(void)
{
    env v;
    env_init(&v);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    append_lines(rotated, "missed", 1, 3);
    record_nothing_v2(&v);

    env_open(&v, true);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 3);
    CHECK(has_message(&v, "missed-1"));
    CHECK(has_message(&v, "missed-3"));
    for (int i = 0; i < v.n; i++) {
        CHECK_STR(v.ns[i], "default");
        CHECK_STR(v.ctr[i], "app");
    }

    env_done(&v);
}

static void test_a_positions_file_that_cannot_be_used_reads_rotated_files(void)
{
    static const char *const contents[] = { "logagent-positions 3\n1 2 3 4 5 /x/0.log\n",
                                            "garbage\n", nullptr };
    for (size_t c = 0; c < sizeof(contents) / sizeof(contents[0]); c++) {
        env v;
        env_init(&v);
        char rotated[400];
        snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
        append_lines(rotated, "missed", 1, 3);
        if (contents[c]) {
            FILE *f = fopen(v.positions, "we");
            CHECK(f != nullptr);
            if (f) {
                fputs(contents[c], f);
                fclose(f);
            }
        } else {
            CHECK(symlink(v.positions, v.positions) == 0);
        }

        env_open(&v, true);
        pump(&v);
        CHECK_U64((uint64_t)v.n, 3);
        CHECK(has_message(&v, "missed-1"));
        env_done(&v);
    }
}

static void test_the_kubelets_other_files_are_not_rotations(void)
{
    env v;
    env_init(&v);

    char tmp[400], gz[400], odd[400];
    snprintf(tmp, sizeof(tmp), "%s.20260821-120000.tmp", v.log);
    snprintf(gz, sizeof(gz), "%s.20260820-120000.gz", v.log);
    snprintf(odd, sizeof(odd), "%s.20260819-120000.bak", v.log);
    append_lines(tmp, "tmp", 1, 3);
    append_lines(gz, "gz", 1, 3);
    append_lines(odd, "odd", 1, 3);
    record_nothing_v2(&v);

    env_open(&v, true);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    append_lines(tmp, "tmp", 4, 6);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);
    CHECK_U64(watcher_source_count(v.w), 0);

    env_done(&v);
}

static bool rendered_has(const char *needle)
{
    buf  out = BUF_INIT;
    bool has = metrics_render(&out) == 0 && buf_putc(&out, '\0') == 0 && strstr(out.p, needle);
    buf_free(&out);
    return has;
}

static void test_a_gone_containers_series_are_retired(void)
{
    metrics_reset();
    env v;
    env_init(&v);
    v.linger_ms = 1;
    v.workload  = true;
    char side[320];
    make_log(&v, "sidecar", side, sizeof(side));
    append_lines(v.log, "app", 1, 3);
    append_lines(side, "side", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 6);
    CHECK(rendered_has("container=\"sidecar\""));
    CHECK(rendered_has("container=\"app\""));

    CHECK(unlink(side) == 0);
    for (int i = 0; i < 50 && watcher_source_count(v.w) > 1; i++) {
        watcher_scan(v.w);
        pump(&v);
    }
    CHECK_U64(watcher_source_count(v.w), 1);

    watcher_checkpoint(v.w);
    for (int i = 0; i < 5; i++)
        watcher_sweep_series(v.w);
    CHECK(!rendered_has("container=\"sidecar\""));
    CHECK(rendered_has("container=\"app\""));

    env_done(&v);
    metrics_reset();
}

static void forget_births(const env *v)
{
    FILE *f = fopen(v->positions, "re");
    CHECK(f != nullptr);
    if (!f)
        return;
    char   text[8192] = "", line[1024], out[1100];
    size_t used       = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long dev, ino, off, birth;
        int                pos = 0;
        const char        *rest = line;
        if (sscanf(line, "%llu %llu %llu %llu %n", &dev, &ino, &off, &birth, &pos) == 4 && pos) {
            snprintf(out, sizeof(out), "%llu %llu %llu 0 %s", dev, ino, off,
                     strchr(line, '/') ? strchr(line, '/') : "");
            rest = out;
        }
        used += str_copy(text + used, sizeof(text) - used, rest);
        CHECK(used < sizeof(text));
        if (used >= sizeof(text))
            break;
    }
    fclose(f);
    f = fopen(v->positions, "we");
    CHECK(f != nullptr);
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

static void write_over(const char *path, const char *prefix, int lines)
{
    int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    CHECK(fd >= 0);
    if (fd >= 0)
        close(fd);
    append_lines(path, prefix, 1, lines);
}

static void test_a_file_cut_while_read_keeps_its_own_guard(void)
{
    for (int births = 0; births < 2; births++) {
        env v;
        env_init(&v);
        v.track = true;
        append_lines(v.log, "first", 1, 3);
        env_open(&v, false);
        pump(&v);
        CHECK_U64((uint64_t)v.n, 3);
        watcher_checkpoint(v.w);

        write_over(v.log, "second", 5);
        pump(&v);
        CHECK_U64((uint64_t)v.n, 3 + 5);
        watcher_checkpoint(v.w);
        watcher_free(v.w);
        checkpoint_close(v.cp);
        if (!births)
            forget_births(&v);

        uint64_t before = shrinks();
        env_open(&v, false);
        pump(&v);
        CHECK_U64((uint64_t)v.n, 3 + 5);
        CHECK_U64(shrinks() - before, 0);
        env_done(&v);
    }
}

static void test_a_position_is_its_own_files(void)
{
    for (int births = 0; births < 2; births++) {
        env v;
        env_init(&v);
        v.track = true;
        append_lines(v.log, "first", 1, 3);
        env_open(&v, false);
        pump(&v);
        CHECK_U64((uint64_t)v.n, 3);
        watcher_checkpoint(v.w);
        watcher_free(v.w);
        checkpoint_close(v.cp);
        if (!births)
            forget_births(&v);

        uint64_t before = shrinks(), files = reread_files(), bytes = reread_bytes();
        write_over(v.log, "second", 5);
        struct stat written;
        CHECK(stat(v.log, &written) == 0);
        env_open(&v, false);
        pump(&v);
        CHECK(has_message(&v, "second-1"));
        CHECK(has_message(&v, "second-5"));
        CHECK_U64((uint64_t)v.n, 3 + 5);
        CHECK_U64(shrinks() - before, 0);
        CHECK_U64(reread_files() - files, 1);
        CHECK_U64(reread_bytes() - bytes, (uint64_t)written.st_size);

        env_restart(&v, false);
        pump(&v);
        CHECK_U64((uint64_t)v.n, 3 + 5);
        append_lines(v.log, "more", 1, 1);
        pump(&v);
        CHECK_U64((uint64_t)v.n, 3 + 5 + 1);
        CHECK_U64(shrinks() - before, 0);
        CHECK_U64(reread_files() - files, 1);
        env_done(&v);
    }

    env v;
    env_init(&v);
    v.track = true;
    append_lines(v.log, "kept", 1, 4);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 4);
    watcher_checkpoint(v.w);
    watcher_free(v.w);
    checkpoint_close(v.cp);
    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    CHECK(truncate(v.log, st.st_size - 10) == 0);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 4);
    env_done(&v);
}

static void test_a_rewritten_file_dates_its_first_line_anew(void)
{
    env v;
    env_init(&v);
    v.track = true;
    append_raw(v.log, "torn-1\n");
    append_lines(v.log, "first", 1, 3);
    uint64_t born = path_birth_ns(v.log);

    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 4);
    if (born)
        CHECK_U64(v.head_ts, born);
    watcher_checkpoint(v.w);
    watcher_free(v.w);
    checkpoint_close(v.cp);

    write_over(v.log, "", 0);
    append_raw(v.log, "torn-2\n");
    append_lines(v.log, "second", 1, 5);
    uint64_t before = now_real_ns();
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 4 + 6);
    CHECK(has_message(&v, "torn-2"));
    CHECK(v.head_ts >= before && v.head_ts <= now_real_ns());
    env_done(&v);
}

static void test_a_rotation_from_before_the_first_start_stays_unread(void)
{
    env v;
    env_init(&v);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    append_lines(rotated, "backlog", 1, 3);
    append_lines(v.log, "old", 1, 2);

    env_open(&v, true);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    env_restart(&v, true);
    CHECK(checkpoint_existed(v.cp));
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);
    CHECK(!has_message(&v, "backlog-1"));

    append_lines(v.log, "fresh", 1, 2);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK(has_message(&v, "fresh-2"));

    env_done(&v);
}

static void test_a_rotation_first_seen_later_was_never_read(void)
{
    env v;
    env_init(&v);

    append_lines(v.log, "old", 1, 2);
    env_open(&v, true);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    char dir[400], late[500];
    snprintf(dir, sizeof(dir), "%s/default_x.log.y_" UID, v.pods);
    CHECK(mkdir(dir, 0o755) == 0);
    snprintf(dir, sizeof(dir), "%s/default_x.log.y_" UID "/side", v.pods);
    CHECK(mkdir(dir, 0o755) == 0);
    snprintf(late, sizeof(late), "%s/0.log.20260821-130000", dir);
    append_lines(late, "missed", 1, 3);

    loop_run_once(v.loop, 50);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(has_message(&v, "missed-1") && has_message(&v, "missed-3"));
    for (int i = 0; i < v.n; i++) {
        CHECK_STR(v.ns[i], "default");
        CHECK_STR(v.ctr[i], "side");
    }
    env_done(&v);
}

static void test_an_unreadable_directory_holds_back_only_its_own(void)
{
    env v;
    env_init(&v);
    v.track = true;
    char other[320], hidden_dir[320];
    make_log(&v, "sidecar", other, sizeof(other));
    snprintf(hidden_dir, sizeof(hidden_dir), "%s/default_web-1_" UID "/sidecar", v.pods);
    append_lines(v.log, "app", 1, 3);
    append_lines(other, "side", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 6);

    metric *held = metrics_series(
        metrics_define("logagent_files_held_after_rotation", METRIC_GAUGE, "", nullptr), nullptr);
    watcher_sample_gauges(v.w);
    CHECK_U64(metric_get(held), 0);

    CHECK(unlink(v.log) == 0);
    CHECK(chmod(v.root, 0o755) == 0 && chmod(hidden_dir, 0) == 0);
    give_up_rights();
    watcher_scan(v.w);
    take_rights_back();
    CHECK(chmod(hidden_dir, 0o755) == 0);

    watcher_sample_gauges(v.w);
    CHECK_U64(metric_get(held), 1);

    v.n = 0;
    append_lines(other, "side", 4, 5);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK(has_message(&v, "side-5"));
    env_done(&v);
}

static void test_an_unreadable_directory_keeps_only_its_own_waiting(void)
{
    env v;
    env_init(&v);
    v.filtered   = true;
    g_verdict    = FILTER_UNKNOWN;
    g_unroutable = false;
    char other[320], hidden_dir[320];
    make_log(&v, "sidecar", other, sizeof(other));
    snprintf(hidden_dir, sizeof(hidden_dir), "%s/default_web-1_" UID "/sidecar", v.pods);
    append_lines(v.log, "app", 1, 3);
    append_lines(other, "side", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);
    CHECK_U64(watcher_deferred_count(v.w), 2);

    CHECK(unlink(v.log) == 0);
    CHECK(chmod(v.root, 0o755) == 0 && chmod(hidden_dir, 0) == 0);
    give_up_rights();
    watcher_scan(v.w);
    take_rights_back();
    CHECK(chmod(hidden_dir, 0o755) == 0);
    CHECK_U64(watcher_deferred_count(v.w), 1);

    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

static void test_a_waiting_rotation_compressed_is_read_from_its_copy(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.filtered   = true;
    g_verdict    = FILTER_UNKNOWN;
    g_unroutable = false;
    append_lines_now(v.log, "first", 1, 4);
    env_open(&v, false);
    pump(&v);
    CHECK_U64(watcher_deferred_count(v.w), 1);

    char rotated[PATH_MAX];
    snprintf(rotated, sizeof(rotated), "%s.20260821-130000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines_now(v.log, "second", 1, 2);
    watcher_scan(v.w);
    CHECK_U64(watcher_deferred_count(v.w), 2);

    abandoned_then then = abandoned_now();
    compress_away(rotated);
    watcher_scan(v.w);
    CHECK_U64(abandoned_since(&then, "undecided"), 0);

    g_verdict = FILTER_ACCEPT;
    for (int round = 0; round < 4; round++) {
        watcher_scan(v.w);
        pump(&v);
    }
    CHECK_U64((uint64_t)v.n, 6);
    static const char *const WANT[] = { "first-1", "first-2", "first-3",
                                        "first-4", "second-1", "second-2" };
    for (int k = 0; k < 6 && k < v.n; k++)
        CHECK_STR(v.msg[k], WANT[k]);
    CHECK_U64(abandoned_since(&then, "undecided"), 0);
    env_done(&v);
}

static void test_a_waiting_file_deleted_is_counted(void)
{
    env v;
    env_init(&v);
    v.filtered   = true;
    g_verdict    = FILTER_UNKNOWN;
    g_unroutable = false;
    append_lines(v.log, "first", 1, 4);
    env_open(&v, false);
    pump(&v);
    CHECK_U64(watcher_deferred_count(v.w), 1);

    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    uint64_t first = (uint64_t)st.st_size;
    char     rotated[PATH_MAX];
    snprintf(rotated, sizeof(rotated), "%s.20260821-130000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(v.log, "second", 1, 6);
    CHECK(stat(v.log, &st) == 0);
    uint64_t second = (uint64_t)st.st_size;
    uint64_t before = rendered_total("logagent_deleted_bytes_abandoned_total");
    abandoned_then then = abandoned_now();
    watcher_scan(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, 0);
    CHECK_U64(watcher_deferred_count(v.w), 2);

    CHECK(unlink(rotated) == 0);
    watcher_scan(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, first);
    CHECK_U64(watcher_deferred_count(v.w), 1);

    CHECK(unlink(v.log) == 0);
    watcher_scan(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, first + second);
    CHECK_U64(abandoned_since(&then, "undecided"), first + second);
    CHECK_U64(watcher_deferred_count(v.w), 0);
    CHECK_U64((uint64_t)v.n, 0);

    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

static void test_a_waiting_rotation_read_and_deleted_is_not_counted(void)
{
    env v;
    env_init(&v);
    v.filtered   = true;
    g_verdict    = FILTER_UNKNOWN;
    g_unroutable = false;
    append_lines(v.log, "first", 1, 4);
    env_open(&v, false);
    pump(&v);
    char rotated[PATH_MAX];
    snprintf(rotated, sizeof(rotated), "%s.20260821-130000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(v.log, "second", 1, 2);
    watcher_scan(v.w);
    CHECK_U64(watcher_deferred_count(v.w), 2);

    uint64_t before = rendered_total("logagent_deleted_bytes_abandoned_total");
    g_verdict       = FILTER_ACCEPT;
    pump(&v);
    CHECK_U64((uint64_t)v.n, 6);
    CHECK_U64(watcher_deferred_count(v.w), 0);
    CHECK(unlink(rotated) == 0);
    pump(&v);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, 0);
    env_done(&v);
}

static void test_a_discarded_file_is_not_waiting_on_metadata(void)
{
    env v;
    env_init(&v);
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = true;
    append_lines(v.log, "app", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);
    CHECK_U64(watcher_deferred_count(v.w), 0);

    g_unroutable = false;
    env_done(&v);
}

static void test_a_watcher_short_of_memory_frees_what_it_had(void)
{
    if (!memstat_can_fail())
        return;
    for (uint64_t k = 1; k < 4000; k++) {
        env v;
        env_init(&v);
        append_lines(v.log, "app", 1, 3);
        v.cp = checkpoint_open(v.positions);
        CHECK(v.cp != nullptr);
        watcher_config cfg    = env_cfg(&v, false);
        uint64_t       before = memstat_failed();
        memstat_fail_nth(k);
        v.w = watcher_new(v.loop, &cfg, v.cp, collect, &v);
        memstat_fail_nth(0);
        bool fired = memstat_failed() != before;
        env_done(&v);
#if defined(TEST_LSAN)
        test_checks++;
        if (__lsan_do_recoverable_leak_check())
            test_failf(__FILE__, __LINE__, "allocation %llu failing: a leak", (unsigned long long)k);
#endif
        if (!fired)
            break;
    }
}

static void test_a_directory_gone_unannounced_gives_its_watch_back(void)
{
    env v;
    env_init(&v);
    char other[320], side_dir[320];
    make_log(&v, "sidecar", other, sizeof(other));
    snprintf(side_dir, sizeof(side_dir), "%s/default_web-1_" UID "/sidecar", v.pods);
    append_lines(v.log, "app", 1, 2);
    append_lines(other, "side", 1, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 4);
    uint32_t held = watcher_watches(v.w);

    rmtree(side_dir);
    watcher_scan(v.w);
    CHECK_U64(watcher_watches(v.w), held - 1);

    watcher_scan(v.w);
    CHECK_U64(watcher_watches(v.w), held - 1);
    char next[400];
    snprintf(next, sizeof(next), "%s/default_web-1_" UID "/app/1.log", v.pods);
    append_lines(next, "next", 1, 2);
    pump(&v);
    CHECK(has_message(&v, "next-1"));
    CHECK(has_message(&v, "next-2"));
    env_done(&v);
}

static void test_a_filtered_containers_rotation_is_not_drained(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;

    append_lines(v.log, "kept", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    g_verdict = FILTER_REJECT;
    watcher_scan(v.w);
    pump(&v);

    append_lines(v.log, "excluded", 1, 3);
    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(!has_message(&v, "excluded-1"));

    g_verdict = FILTER_ACCEPT;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 6);
    CHECK(has_message(&v, "excluded-1"));
    CHECK(has_message(&v, "excluded-3"));
    CHECK_U64((uint64_t)count_message(&v, "kept-1"), 1);

    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

static void test_a_discarded_containers_rotation_stays_discarded(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    append_lines(v.log, "wanted", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    g_unroutable = true;
    watcher_scan(v.w);
    pump(&v);

    append_lines(v.log, "discarded", 1, 3);
    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    watcher_scan(v.w);
    pump(&v);
    watcher_checkpoint(v.w);
    checkpoint_gc(v.cp, nullptr);

    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    g_unroutable = false;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(!has_message(&v, "discarded-1"));
    CHECK_U64((uint64_t)count_message(&v, "wanted-1"), 1);

    env_done(&v);
}

static void test_a_stop_keeps_the_position_of_what_is_in_flight(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.hold       = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "in-flight", 1, 3);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    g_unroutable = true;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "discarded", 1, 2);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    g_unroutable = false;
    v.nheld      = 0;
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-1"), 2);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-3"), 2);
    CHECK(!has_message(&v, "discarded-1"));
    CHECK(!has_message(&v, "discarded-2"));
    ack_held(&v);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "after", 1, 1);
    pump(&v);
    CHECK(has_message(&v, "after-1"));

    env_done(&v);
}

static void test_a_rule_lifted_in_flight_reads_what_follows(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.hold       = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "in-flight", 1, 3);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    g_unroutable = true;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "discarded", 1, 2);
    pump(&v);

    g_unroutable = false;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "after", 1, 2);
    pump(&v);

    ack_held(&v);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "later", 1, 1);
    pump(&v);
    CHECK(has_message(&v, "after-1"));
    CHECK(has_message(&v, "after-2"));
    CHECK(has_message(&v, "later-1"));
    CHECK(!has_message(&v, "discarded-1"));
    CHECK_U64((uint64_t)count_message(&v, "in-flight-1"), 1);

    ack_held(&v);
    pump(&v);
    env_restart(&v, false);
    append_lines(v.log, "restarted", 1, 1);
    pump(&v);
    CHECK(has_message(&v, "restarted-1"));
    CHECK_U64((uint64_t)count_message(&v, "after-1"), 1);

    env_done(&v);
}

enum { STOP_COLLECT_OFF, STOP_UNROUTED, STOP_KINDS };

static void set_stop(int kind, bool on)
{
    if (kind == STOP_COLLECT_OFF)
        g_verdict = on ? FILTER_SUPPRESS : FILTER_ACCEPT;
    else
        g_unroutable = on;
}

static void test_what_a_stop_left_in_flight_is_read_again_under_the_rule(void)
{
    for (int kind = 0; kind < STOP_KINDS; kind++) {
        env v;
        env_init(&v);
        v.track      = true;
        v.hold       = true;
        v.filtered   = true;
        g_verdict    = FILTER_ACCEPT;
        g_unroutable = false;
        record_nothing_v2(&v);

        env_open(&v, false);
        append_lines(v.log, "in-flight", 1, 3);
        pump(&v);
        CHECK_U64((uint64_t)v.n, 3);

        set_stop(kind, true);
        watcher_scan(v.w);
        pump(&v);
        append_lines(v.log, "discarded", 1, 2);
        pump(&v);

        v.nheld = 0;
        env_restart(&v, false);
        pump(&v);
        CHECK_U64((uint64_t)count_message(&v, "in-flight-1"), 2);
        CHECK_U64((uint64_t)count_message(&v, "in-flight-3"), 2);
        CHECK(!has_message(&v, "discarded-1"));

        ack_held(&v);
        pump(&v);
        append_lines(v.log, "discarded", 3, 3);
        env_restart(&v, false);
        pump(&v);
        CHECK_U64((uint64_t)count_message(&v, "in-flight-1"), 2);
        CHECK(!has_message(&v, "discarded-3"));

        set_stop(kind, false);
        env_done(&v);
    }
}

static void test_what_a_stop_owes_waits_for_the_rules(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.hold       = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "in-flight", 1, 3);
    pump(&v);

    g_verdict = FILTER_SUPPRESS;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "discarded", 1, 2);

    v.nheld   = 0;
    g_verdict = FILTER_UNKNOWN;
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-1"), 1);
    env_crash(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-1"), 1);

    g_verdict = FILTER_SUPPRESS;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-1"), 2);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-3"), 2);
    CHECK(!has_message(&v, "discarded-1"));

    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

static void test_a_stop_waiting_for_the_rules_counts_its_deletion(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.hold       = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "in-flight", 1, 3);
    pump(&v);
    g_verdict = FILTER_SUPPRESS;
    watcher_scan(v.w);
    pump(&v);

    v.nheld   = 0;
    g_verdict = FILTER_UNKNOWN;
    env_restart(&v, false);
    pump(&v);
    CHECK_U64(watcher_deferred_count(v.w), 1);

    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    uint64_t before = rendered_total("logagent_deleted_bytes_abandoned_total");
    CHECK(unlink(v.log) == 0);
    watcher_scan(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before,
              (uint64_t)st.st_size);

    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

static void test_what_a_stop_left_in_flight_survives_a_kill(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.hold       = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "in-flight", 1, 3);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    g_verdict = FILTER_SUPPRESS;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "discarded", 1, 2);

    v.nheld = 0;
    env_crash(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-1"), 2);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-3"), 2);
    CHECK(!has_message(&v, "discarded-1"));

    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

static void test_a_lift_while_a_stop_is_owed_survives_a_kill(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.hold       = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "in-flight", 1, 2);
    pump(&v);

    g_unroutable = true;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "discarded", 1, 2);
    pump(&v);

    g_unroutable = false;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "after", 1, 2);

    v.nheld = 0;
    env_crash(&v, false);
    pump(&v);
    ack_held(&v);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-1"), 2);
    CHECK(!has_message(&v, "discarded-1"));
    CHECK(has_message(&v, "after-1"));
    CHECK(has_message(&v, "after-2"));

    env_done(&v);
}

static void test_a_stop_with_lines_in_hand_keeps_them(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.hold       = true;
    v.filtered   = true;
    v.room       = 2;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    watcher_set_room(v.w, room_left, &v);
    append_lines(v.log, "line", 1, 4);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK(v.last_src != nullptr && tailer_has_buffered(v.last_src));
    ack_held(&v);

    g_verdict = FILTER_SUPPRESS;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "discarded", 1, 1);

    v.room = 0;
    env_restart(&v, false);
    pump(&v);
    CHECK(has_message(&v, "line-3"));
    CHECK(has_message(&v, "line-4"));
    CHECK_U64((uint64_t)count_message(&v, "line-1"), 1);
    CHECK(!has_message(&v, "discarded-1"));

    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

static void test_a_lift_that_cannot_open_the_file_keeps_its_place(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "wanted", 1, 2);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    g_unroutable = true;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "discarded", 1, 2);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 0);

    set_max_open_files(&v, 0);
    g_unroutable = false;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "waiting", 1, 2);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    set_max_open_files(&v, 32);
    watcher_scan(v.w);
    pump(&v);
    CHECK(has_message(&v, "waiting-1"));
    CHECK(has_message(&v, "waiting-2"));
    CHECK(!has_message(&v, "discarded-1"));
    CHECK_U64((uint64_t)count_message(&v, "wanted-1"), 1);

    env_done(&v);
}

static void test_a_lift_that_cannot_open_the_file_survives_a_kill(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "wanted", 1, 2);
    pump(&v);

    g_unroutable = true;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "discarded", 1, 2);
    pump(&v);
    watcher_checkpoint(v.w);

    set_max_open_files(&v, 0);
    g_unroutable = false;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "waiting", 1, 2);
    pump(&v);

    env_crash(&v, false);
    pump(&v);
    CHECK(has_message(&v, "waiting-1"));
    CHECK(has_message(&v, "waiting-2"));
    CHECK(!has_message(&v, "discarded-1"));

    env_done(&v);
}

static void test_a_lift_survives_a_kill(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "wanted", 1, 2);
    pump(&v);

    g_unroutable = true;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "discarded", 1, 2);
    pump(&v);
    watcher_checkpoint(v.w);

    g_unroutable = false;
    watcher_scan(v.w);
    append_lines(v.log, "unread", 1, 2);

    env_crash(&v, false);
    pump(&v);
    CHECK(has_message(&v, "unread-1"));
    CHECK(has_message(&v, "unread-2"));
    CHECK(!has_message(&v, "discarded-1"));

    env_done(&v);
}

static void test_a_lift_right_after_a_stop_is_heard(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "wanted", 1, 2);
    pump(&v);

    g_unroutable = true;
    watcher_scan(v.w);
    g_unroutable = false;
    watcher_scan(v.w);
    append_lines(v.log, "after", 1, 2);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK(has_message(&v, "after-1"));
    CHECK(has_message(&v, "after-2"));
    CHECK_U64((uint64_t)count_message(&v, "wanted-1"), 1);

    env_done(&v);
}

static void test_a_draining_rotation_stops_under_a_rule(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "before", 1, 2);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    append_lines(v.log, "late", 1, 2);
    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    watcher_scan(v.w);
    g_unroutable = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK(!has_message(&v, "late-1"));
    CHECK(!has_message(&v, "late-2"));

    g_unroutable = false;
    env_done(&v);
}

static void test_a_file_kept_out_at_the_first_start_starts_at_its_end(void)
{
    env v;
    env_init(&v);
    v.filtered   = true;
    g_verdict    = FILTER_REJECT;
    g_unroutable = false;

    append_lines(v.log, "old", 1, 3);
    env_open(&v, true);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);
    append_lines(v.log, "between", 1, 1);
    pump(&v);

    g_verdict = FILTER_ACCEPT;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "new", 1, 1);
    pump(&v);
    CHECK(!has_message(&v, "old-1"));
    CHECK(!has_message(&v, "old-3"));
    CHECK(has_message(&v, "between-1"));
    CHECK(has_message(&v, "new-1"));

    env_done(&v);
}

static void test_a_rotated_stop_delivers_what_it_owed(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.hold       = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "in-flight", 1, 3);
    pump(&v);

    g_verdict = FILTER_SUPPRESS;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "discarded", 1, 2);
    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);

    v.nheld = 0;
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-1"), 2);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-3"), 2);
    CHECK(!has_message(&v, "discarded-1"));

    ack_held(&v);
    pump(&v);
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-1"), 2);
    CHECK(!has_message(&v, "discarded-1"));

    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

static void test_a_lift_acknowledged_just_before_a_stop_is_kept(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.hold       = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "in-flight", 1, 2);
    pump(&v);

    g_unroutable = true;
    watcher_scan(v.w);
    pump(&v);
    append_lines(v.log, "discarded", 1, 1);

    g_unroutable = false;
    watcher_scan(v.w);
    append_lines(v.log, "after", 1, 2);
    ack_held(&v);
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-1"), 1);
    CHECK(!has_message(&v, "discarded-1"));
    CHECK(has_message(&v, "after-1"));
    CHECK(has_message(&v, "after-2"));
    env_done(&v);
}

typedef struct {
    int       saved;
    char      path[64];
    log_level level;
} stderr_capture;

static void capture_begin(stderr_capture *c)
{
    c->level = log_get_level();
    log_set_level(LOG_WARN);
    struct timespec pause = { 0, 200 * 1000 * 1000 };
    nanosleep(&pause, nullptr);
    str_copy(c->path, sizeof(c->path), "/tmp/logagent-test-stderr-XXXXXX");
    int fd = mkstemp(c->path);
    CHECK(fd >= 0);
    c->saved = dup(STDERR_FILENO);
    CHECK(c->saved >= 0 && dup2(fd, STDERR_FILENO) == STDERR_FILENO);
    close(fd);
}

static void capture_end(stderr_capture *c)
{
    dup2(c->saved, STDERR_FILENO);
    close(c->saved);
    log_set_level(c->level);
}

static int captured(const stderr_capture *c, const char *needle)
{
    int   n = 0;
    FILE *f = fopen(c->path, "re");
    CHECK(f != nullptr);
    if (!f)
        return -1;
    char line[4096];
    while (fgets(line, sizeof(line), f))
        n += strstr(line, needle) != nullptr;
    fclose(f);
    return n;
}

static void test_the_file_limit_is_said_again_when_it_comes_back(void)
{
    env v;
    env_init(&v);
    char side[320], third[320], fourth[320];
    make_log(&v, "side", side, sizeof(side));
    make_log(&v, "third", third, sizeof(third));
    append_lines(v.log, "a", 1, 1);
    append_lines(side, "b", 1, 1);
    append_lines(third, "c", 1, 1);

    stderr_capture c;
    capture_begin(&c);
    v.max_open_files = 1;
    env_open(&v, false);
    watcher_scan(v.w);
    v.max_open_files = 0;
    set_max_open_files(&v, 32);
    watcher_scan(v.w);
    make_log(&v, "fourth", fourth, sizeof(fourth));
    append_lines(fourth, "d", 1, 1);
    set_max_open_files(&v, 3);
    watcher_scan(v.w);
    capture_end(&c);
    CHECK_U64((uint64_t)captured(&c, "file limit"), 2);
    unlink(c.path);
    env_done(&v);
}

static void test_both_limits_are_said(void)
{
    env v;
    env_init(&v);
    v.filtered   = true;
    g_verdict    = FILTER_UNKNOWN;
    g_unroutable = false;
    char side[320];
    make_log(&v, "side", side, sizeof(side));
    append_lines(v.log, "a", 1, 1);
    append_lines(side, "b", 1, 1);

    stderr_capture c;
    capture_begin(&c);
    v.max_open_files = 1;
    env_open(&v, false);
    g_verdict = FILTER_ACCEPT;
    watcher_scan(v.w);
    capture_end(&c);
    CHECK_U64((uint64_t)captured(&c, "waiting to be decided"), 1);
    CHECK_U64((uint64_t)captured(&c, "file limit"), 1);
    unlink(c.path);
    env_done(&v);
}

static void test_a_discarded_file_waits_with_its_mark(void)
{
    env v;
    env_init(&v);
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = true;
    append_lines(v.log, "discarded", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);
    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    uint64_t born = path_birth_ns(v.log);
    CHECK(checkpoint_skipped(v.cp, st.st_dev, st.st_ino, born, v.log));

    g_unroutable = false;
    g_verdict    = FILTER_UNKNOWN;
    stderr_capture c;
    capture_begin(&c);
    log_set_level(LOG_INFO);
    watcher_scan(v.w);
    pump(&v);
    capture_end(&c);
    CHECK_U64((uint64_t)captured(&c, "the rules can deliver from it now"), 0);
    unlink(c.path);
    CHECK(checkpoint_skipped(v.cp, st.st_dev, st.st_ino, born, v.log));
    CHECK_U64((uint64_t)v.n, 0);

    append_lines(v.log, "after", 1, 2);
    g_verdict = FILTER_ACCEPT;
    watcher_scan(v.w);
    pump(&v);
    CHECK(!has_message(&v, "discarded-1"));
    CHECK(has_message(&v, "after-1"));
    CHECK_U64((uint64_t)v.n, 2);
    CHECK(!checkpoint_skipped(v.cp, st.st_dev, st.st_ino, born, v.log));
    env_done(&v);
}

static void test_a_filter_stop_mid_line_keeps_the_line_whole(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "whole", 1, 1);
    append_raw(v.log, TS " stdout F head");
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);

    g_verdict = FILTER_REJECT;
    watcher_scan(v.w);
    pump(&v);
    append_raw(v.log, " and tail\n");
    pump(&v);

    g_verdict = FILTER_ACCEPT;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "head and tail"), 1);
    CHECK(!has_message(&v, "head"));
    CHECK_U64((uint64_t)count_message(&v, "whole-1"), 1);

    env_done(&v);
}

static void test_a_filter_stop_inside_a_split_record_keeps_it_whole(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    env_open(&v, false);
    append_lines(v.log, "whole", 1, 1);
    append_raw(v.log, TS " stdout P part-one\n");
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);

    g_verdict = FILTER_REJECT;
    watcher_scan(v.w);
    pump(&v);
    append_raw(v.log, TS " stdout F part-two\n");
    pump(&v);

    g_verdict = FILTER_ACCEPT;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "part-onepart-two"), 1);
    CHECK(!has_message(&v, "part-one"));
    CHECK(!has_message(&v, "part-two"));

    env_done(&v);
}

static void test_the_discarded_rest_of_a_long_line_is_settled(void)
{
    env v;
    env_init(&v);
    v.track = true;

    append_lines(v.log, "before", 1, 1);
    FILE *f = fopen(v.log, "ae");
    CHECK(f != nullptr);
    if (f) {
        fputs(TS " stdout F ", f);
        for (int i = 0; i < 20000; i++)
            fputc('x', f);
        fputc('\n', f);
        fclose(f);
    }

    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    watcher_checkpoint(v.w);
    uint64_t off = 0;
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, 0, v.log, &off));
    CHECK_U64(off, (uint64_t)st.st_size);

    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    env_done(&v);
}

static int open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d)
        return -1;
    int n = 0;
    while (readdir(d))
        n++;
    closedir(d);
    return n;
}

static void test_a_closed_rotated_files_position_waits_for_the_ack(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.linger_ms = 1;

    uint64_t end = append_lines(v.log, "old", 1, 5);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 5);
    int with_it_open = open_fds();

    struct stat st;
    CHECK(stat(v.log, &st) == 0);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(rotated, "late", 1, 3);
    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);

    for (int i = 0; i < 20 && open_fds() >= with_it_open; i++)
        pump(&v);
    CHECK(open_fds() < with_it_open);

    watcher_checkpoint(v.w);
    uint64_t off = 0;
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));
    CHECK_U64(off, end);

    ack_held(&v);
    pump(&v);
    watcher_checkpoint(v.w);
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));
    unlink(rotated);
    checkpoint_gc(v.cp, nullptr);
    CHECK(!checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));

    env_done(&v);
}

static void test_a_rotated_file_that_cannot_be_read_is_not_held(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.linger_ms = 1;

    append_lines(v.log, "old", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(v.last_src != nullptr);
    if (!v.last_src) {
        env_done(&v);
        return;
    }
    int with_it_open = open_fds();

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(rotated, "late", 1, 3);

    int dir = open(v.pods, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dir >= 0 && dup2(dir, v.last_src->fd) == v.last_src->fd);
    close(dir);

    watcher_scan(v.w);
    for (int i = 0; i < 20 && open_fds() >= with_it_open; i++)
        pump(&v);
    CHECK(open_fds() < with_it_open);
    CHECK_U64((uint64_t)v.n, 3);

    for (int i = 0; i < 20 && v.n < 6; i++) {
        watcher_scan(v.w);
        pump(&v);
    }
    CHECK_U64((uint64_t)v.n, 6);
    CHECK(has_message(&v, "late-3"));
    env_done(&v);
}

static void test_a_deleted_file_that_cannot_be_read_counts_what_it_held(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.linger_ms = 1;

    uint64_t read_to = append_lines(v.log, "old", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(v.last_src != nullptr);
    if (!v.last_src) {
        env_done(&v);
        return;
    }
    int with_it_open = open_fds();

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    uint64_t size = append_lines(rotated, "late", 1, 3);

    int wfd = open(rotated, O_WRONLY | O_CLOEXEC);
    CHECK(wfd >= 0 && dup2(wfd, v.last_src->fd) == v.last_src->fd);
    close(wfd);
    CHECK(unlink(rotated) == 0);

    uint64_t before = rendered_total("logagent_deleted_bytes_abandoned_total");
    abandoned_then then = abandoned_now();
    watcher_scan(v.w);
    for (int i = 0; i < 20 && open_fds() >= with_it_open; i++)
        pump(&v);
    CHECK(open_fds() < with_it_open);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, size - read_to);
    CHECK_U64(abandoned_since(&then, "read_failed"), size - read_to);
    env_done(&v);
}

static void test_a_closed_file_deleted_before_it_is_found_again_counts(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.linger_ms = 1;

    uint64_t read_to = append_lines(v.log, "old", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(v.last_src != nullptr);
    if (!v.last_src) {
        env_done(&v);
        return;
    }
    int with_it_open = open_fds();

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    uint64_t size = append_lines(rotated, "late", 1, 3);
    int      wfd  = open(rotated, O_WRONLY | O_CLOEXEC);
    CHECK(wfd >= 0 && dup2(wfd, v.last_src->fd) == v.last_src->fd);
    close(wfd);

    uint64_t before = rendered_total("logagent_deleted_bytes_abandoned_total");
    abandoned_then then = abandoned_now();
    watcher_scan(v.w);
    for (int i = 0; i < 20 && open_fds() >= with_it_open; i++)
        pump(&v);
    CHECK(open_fds() < with_it_open);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, 0);

    CHECK(unlink(rotated) == 0);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, size - read_to);
    CHECK_U64(abandoned_since(&then, "read_failed"), size - read_to);
    watcher_scan(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, size - read_to);
    env_done(&v);
}

static void test_a_closed_file_found_again_under_its_rotated_name_is_not_counted(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.linger_ms = 1;

    append_lines(v.log, "old", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(v.last_src != nullptr);
    if (!v.last_src) {
        env_done(&v);
        return;
    }
    int with_it_open = open_fds();

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(rotated, "late", 1, 3);
    int wfd = open(rotated, O_WRONLY | O_CLOEXEC);
    CHECK(wfd >= 0 && dup2(wfd, v.last_src->fd) == v.last_src->fd);
    close(wfd);

    uint64_t before = rendered_total("logagent_deleted_bytes_abandoned_total");
    watcher_scan(v.w);
    for (int i = 0; i < 20 && open_fds() >= with_it_open; i++)
        pump(&v);
    CHECK(open_fds() < with_it_open);

    for (int i = 0; i < 3; i++) {
        watcher_scan(v.w);
        for (int k = 0; k < 5; k++)
            pump(&v);
    }
    CHECK_U64((uint64_t)v.n, 6);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, 0);

    CHECK(unlink(rotated) == 0);
    for (int i = 0; i < 3; i++) {
        watcher_scan(v.w);
        for (int k = 0; k < 5; k++)
            pump(&v);
    }
    CHECK_U64((uint64_t)v.n, 6);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, 0);
    env_done(&v);
}

static void test_a_quiet_rotated_file_is_read_to_its_end_before_it_is_closed(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.linger_ms = 300;

    append_lines(v.log, "old", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    append_lines(rotated, "late", 1, 3);
    mono_advance(400);
    for (int i = 0; i < 20; i++)
        while (watcher_work(v.w))
            ;
    CHECK_U64((uint64_t)v.n, 6);
    CHECK(has_message(&v, "late-3"));
    env_done(&v);
}

static void test_a_finished_file_deleted_unannounced_counts_what_it_held(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.linger_ms = 300;

    append_lines(v.log, "old", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(v.last_src != nullptr);
    if (!v.last_src) {
        env_done(&v);
        return;
    }
    source  *old     = v.last_src;
    uint64_t read_to = old->read_offset;
    uint64_t size    = append_lines(v.log, "late", 1, 3);
    int      wfd     = open(v.log, O_WRONLY | O_CLOEXEC);
    CHECK(wfd >= 0 && dup2(wfd, old->fd) == old->fd);
    close(wfd);
    char next[400];
    snprintf(next, sizeof(next), "%.*s1.log", (int)(strlen(v.log) - strlen("0.log")), v.log);
    append_lines(next, "new", 1, 1);
    watcher_scan(v.w);
    pass(&v);
    CHECK(old->finished);
    CHECK(old->read_failed);
    int with_it_open = open_fds();

    uint64_t before = rendered_total("logagent_deleted_bytes_abandoned_total");
    CHECK(unlink(v.log) == 0);
    mono_advance(400);
    for (int i = 0; i < 20 && open_fds() >= with_it_open; i++)
        while (watcher_work(v.w))
            ;
    CHECK(open_fds() < with_it_open);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, size - read_to);
    env_done(&v);
}

static void test_a_live_file_that_cannot_be_read_is_tried_when_it_changes(void)
{
    env v;
    env_init(&v);
    v.track = true;

    append_lines(v.log, "old", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(v.last_src != nullptr);
    if (!v.last_src) {
        env_done(&v);
        return;
    }
    int fd   = v.last_src->fd;
    int real = dup(fd);
    CHECK(real >= 0);

    int dir = open(v.pods, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dir >= 0 && dup2(dir, fd) == fd);
    close(dir);

    uint64_t before = rendered_total("logagent_read_errors_total");
    append_lines(v.log, "new", 1, 3);
    pump(&v);
    uint64_t tried = rendered_total("logagent_read_errors_total") - before;
    CHECK(tried >= 1);
    for (int i = 0; i < 20; i++)
        pass(&v);
    CHECK_U64(rendered_total("logagent_read_errors_total") - before, tried);

    CHECK(real >= 0 && dup2(real, fd) == fd);
    close(real);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 6);
    CHECK(has_message(&v, "new-3"));
    env_done(&v);
}

static void test_unknown_inode_after_a_crash_reads_from_zero(void)
{
    env v;
    env_init(&v);

    append_lines(v.log, "old", 1, 10);
    record_nothing(&v);

    env_open(&v, true);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 10);
    CHECK(has_message(&v, "old-1"));
    CHECK(has_message(&v, "old-10"));

    env_done(&v);
}

static void test_a_closed_files_position_stays_while_a_sink_has_its_lines(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.linger_ms = 1;

    uint64_t end = append_lines(v.log, "old", 1, 5);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 5);
    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    uint64_t born = path_birth_ns(v.log);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(rotated, "late", 1, 3);
    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);

    struct timespec pause = { .tv_nsec = 20 * 1000 * 1000 };
    nanosleep(&pause, nullptr);
    pump(&v);
    watcher_checkpoint(v.w);
    uint64_t off = 0;
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, born, rotated, &off));
    CHECK_U64(off, end);

    compress_away(rotated);
    checkpoint_gc(v.cp, v.pods);
    off = 0;
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, born, rotated, &off));
    CHECK_U64(off, end);
    CHECK(!checkpoint_names_compressed(v.cp));
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);

    ack_held(&v);
    pump(&v);
    watcher_checkpoint(v.w);
    checkpoint_gc(v.cp, v.pods);
    CHECK(!checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, born, rotated, &off));
    CHECK(!checkpoint_names_compressed(v.cp));
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);
    CHECK_U64((uint64_t)count_message(&v, "late-1"), 1);

    env_done(&v);
}

static void test_a_deleted_files_position_stays_while_it_owes(void)
{
    env v;
    env_init(&v);
    v.track = true;

    uint64_t end = append_lines(v.log, "old", 1, 5);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 5);
    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    uint64_t born = path_birth_ns(v.log);
    watcher_checkpoint(v.w);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(rotated, "late", 1, 3);
    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);

    compress_away(rotated);
    pump(&v);
    watcher_checkpoint(v.w);
    uint64_t off = 0;
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, rotated, &off));
    CHECK_U64(off, end);

    v.hold = false;
    env_crash_and_start(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 11);
    CHECK_U64((uint64_t)count_message(&v, "late-1"), 2);
    CHECK_U64((uint64_t)count_message(&v, "late-3"), 2);
    CHECK_U64((uint64_t)count_message(&v, "old-5"), 1);

    env_done(&v);
}

static void test_a_deleted_files_position_goes_once_it_is_delivered(void)
{
    env v;
    env_init(&v);
    v.track = true;

    append_lines(v.log, "old", 1, 5);
    env_open(&v, false);
    pump(&v);
    watcher_checkpoint(v.w);
    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    uint64_t born = path_birth_ns(v.log);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(rotated, "late", 1, 3);
    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);
    CHECK(unlink(rotated) == 0);
    pump(&v);
    watcher_checkpoint(v.w);
    uint64_t off = 0;
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, rotated, &off));

    ack_held(&v);
    pump(&v);
    watcher_checkpoint(v.w);
    CHECK(!checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, born, rotated, &off));

    env_done(&v);
}

static void test_a_compressed_copys_position_stays_while_it_is_read(void)
{
    env v;
    env_init(&v);
    v.track             = true;
    v.linger_ms         = 1;
    v.max_deleted_bytes = 64;

    uint64_t end = append_lines(v.log, "old", 1, 5);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 5);
    watcher_checkpoint(v.w);

    char rotated[400], gz[420];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    snprintf(gz, sizeof(gz), "%s.gz", rotated);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(rotated, "late", 1, 3);
    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);
    compress_away(rotated);
    pump(&v);
    watcher_checkpoint(v.w);

    v.linger_ms = 60000;
    env_crash_and_start(&v);
    v.hold = true;
    watcher_scan(v.w);
    pass(&v);
    CHECK_U64((uint64_t)count_message(&v, "late-3"), 2);
    CHECK_U64((uint64_t)v.nheld, 3);
    if (v.nheld)
        CHECK(v.held[0].src->fd < 0);
    uint64_t abandoned = rendered_total("logagent_deleted_bytes_abandoned_total");
    watcher_checkpoint(v.w);
    struct stat gst;
    CHECK(stat(gz, &gst) == 0);
    uint64_t off = 0;
    CHECK(checkpoint_lookup_rotated(v.cp, gst.st_dev, gst.st_ino, path_birth_ns(gz), gz, &off));
    CHECK_U64(off, end);
    CHECK(checkpoint_names_compressed(v.cp));
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - abandoned, 0);
    watcher_sample_gauges(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_held"), 0);

    v.hold = false;
    env_crash_and_start(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "late-1"), 3);
    CHECK_U64((uint64_t)count_message(&v, "late-3"), 3);
    CHECK_U64((uint64_t)count_message(&v, "old-5"), 1);

    watcher_checkpoint(v.w);
    CHECK(!checkpoint_names_compressed(v.cp));
    int had = v.n;
    env_crash_and_start(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, (uint64_t)had);

    env_done(&v);
}

static void test_a_closed_copy_keeps_its_last_line_in_order(void)
{
    env v;
    env_init(&v);
    v.track = true;
    v.hold  = true;
    v.room  = 1;

    char rotated[400], gz[420];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    snprintf(gz, sizeof(gz), "%s.gz", rotated);
    append_raw(rotated, TS " stdout F first\n" TS " stdout P last-\n" TS " stdout F line");
    compress_away(rotated);
    record_position(&v, gz, 0);
    append_raw(v.log, TS " stdout F current\n");
    env_open(&v, false);
    pass(&v);
    CHECK_U64((uint64_t)v.n, 1);
    CHECK_STR(v.msg[0], "first");
    CHECK(v.nheld && v.held[0].src->fd < 0);

    ack_held(&v);
    watcher_checkpoint(v.w);
    CHECK(checkpoint_names_compressed(v.cp));
    watcher_scan(v.w);
    v.room = 0;
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK_STR(v.msg[1], "last-line");
    ack_held(&v);
    v.hold = false;
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK_STR(v.msg[2], "current");
    env_done(&v);
}

static void test_a_closed_copy_waits_for_a_new_selector(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.filtered   = true;
    v.room       = 1;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;

    char rotated[400], gz[420];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    snprintf(gz, sizeof(gz), "%s.gz", rotated);
    append_raw(rotated, TS " stdout F first\n" TS " stdout F last");
    compress_away(rotated);
    record_position(&v, gz, 0);
    env_open(&v, false);
    pass(&v);
    CHECK_U64((uint64_t)v.n, 1);
    CHECK_STR(v.msg[0], "first");

    g_verdict = FILTER_UNKNOWN;
    watcher_scan(v.w);
    v.room = 0;
    pump(&v);
    CHECK_U64(watcher_deferred_count(v.w), 1);
    CHECK_U64((uint64_t)v.n, 1);
    CHECK(checkpoint_names_compressed(v.cp));

    v.hold    = true;
    g_verdict = FILTER_ACCEPT;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64(watcher_deferred_count(v.w), 0);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK_STR(v.msg[1], "last");
    CHECK(v.nheld && v.held[0].src->fd < 0);

    g_verdict = FILTER_UNKNOWN;
    watcher_scan(v.w);
    CHECK_U64(watcher_deferred_count(v.w), 0);
    ack_held(&v);
    pump(&v);
    CHECK(!checkpoint_names_compressed(v.cp));
    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

static void start_on_a_long_copy(env *v)
{
    append_lines(v->log, "old", 1, 5);
    env_open(v, false);
    pump(v);
    CHECK_U64((uint64_t)v->n, 5);
    watcher_checkpoint(v->w);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v->log);
    CHECK(rename(v->log, rotated) == 0);
    append_lines(rotated, "late", 1, 100);
    v->hold = true;
    watcher_scan(v->w);
    pump(v);
    compress_away(rotated);
    pump(v);
    watcher_checkpoint(v->w);
    env_crash_and_start(v);
    v->n = 0;
}

static void test_a_copy_is_not_a_deleted_log(void)
{
    env v;
    env_init(&v);
    v.track             = true;
    v.max_deleted_bytes = 64;
    start_on_a_long_copy(&v);

    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK(v.n > 0 && count_message(&v, "late-100") == 0);
    CHECK(v.nheld && v.held[0].src->fd >= 0 && v.held[0].src->wd < 0);
    uint64_t abandoned = rendered_total("logagent_deleted_bytes_abandoned_total");
    watcher_checkpoint(v.w);
    watcher_sample_gauges(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - abandoned, 0);
    CHECK_U64(rendered_total("logagent_deleted_bytes_held"), 0);

    for (int i = 0; i < 20 && count_message(&v, "late-100") == 0; i++) {
        ack_held(&v);
        pump(&v);
    }
    CHECK_U64((uint64_t)count_message(&v, "late-1"), 1);
    CHECK_U64((uint64_t)count_message(&v, "late-100"), 1);
    watcher_sample_gauges(v.w);
    CHECK_U64(rendered_total("logagent_files_held_after_rotation"), 0);
    env_done(&v);
}

static void test_a_copy_that_cannot_be_read_is_read_again(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.linger_ms = 1;
    start_on_a_long_copy(&v);

    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK(v.n > 0 && count_message(&v, "late-100") == 0);
    CHECK(v.last_src != nullptr);
    if (!v.last_src) {
        env_done(&v);
        return;
    }

    char gone[400];
    snprintf(gone, sizeof(gone), "%s/gone", v.root);
    CHECK(mkdir(gone, 0o755) == 0);
    int dir = open(gone, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(rmdir(gone) == 0);
    CHECK(dir >= 0 && dup2(dir, v.last_src->fd) == v.last_src->fd);
    close(dir);

    uint64_t abandoned = rendered_total("logagent_deleted_bytes_abandoned_total");
    v.hold             = false;
    for (int i = 0; i < 40 && count_message(&v, "late-100") == 0; i++) {
        ack_held(&v);
        pump(&v);
        watcher_checkpoint(v.w);
        watcher_scan(v.w);
    }
    CHECK(count_message(&v, "late-100") >= 1);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - abandoned, 0);
    env_done(&v);
}

static void test_a_closed_file_is_not_the_next_file_of_its_number(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.linger_ms = 1;

    append_lines(v.log, "old", 1, 5);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 5);
    struct stat st;
    CHECK(stat(v.log, &st) == 0);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(rotated, "late", 1, 3);
    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);
    struct timespec pause = { .tv_nsec = 20 * 1000 * 1000 };
    nanosleep(&pause, nullptr);
    pump(&v);
    watcher_checkpoint(v.w);

    CHECK(unlink(rotated) == 0);
    if (!path_birth_ns(v.pods) || !make_with_number(v.log, st.st_ino)) {
        printf("  (skipped: no birth times here, or the number was not handed out again)\n");
        env_done(&v);
        return;
    }
    v.hold = false;
    append_lines(v.log, "new", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);

    char rotated2[400];
    snprintf(rotated2, sizeof(rotated2), "%s.20260821-120010", v.log);
    CHECK(rename(v.log, rotated2) == 0);
    append_lines(v.log, "third", 1, 1);
    watcher_scan(v.w);
    pump(&v);
    CHECK(unlink(rotated2) == 0);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);

    ack_held(&v);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 12);
    CHECK_U64((uint64_t)count_message(&v, "new-1"), 1);
    CHECK_U64((uint64_t)count_message(&v, "new-3"), 1);
    CHECK_U64((uint64_t)count_message(&v, "third-1"), 1);
    CHECK(position_of(&v, "new-3") < position_of(&v, "third-1"));

    env_done(&v);
}

static void test_a_file_not_read_yet_is_found_in_its_copy_by_its_name(void)
{
    env v;
    env_init(&v);
    v.track = true;
    v.hold  = true;

    append_lines(v.log, "first", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    char one[400], two[400];
    snprintf(one, sizeof(one), "%s.20260821-120000", v.log);
    snprintf(two, sizeof(two), "%s.20260821-120010", v.log);
    CHECK(rename(v.log, one) == 0);
    append_lines(v.log, "second", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    uint64_t born = path_birth_ns(v.log);
    watcher_checkpoint(v.w);
    uint64_t off = 1;
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));
    CHECK_U64(off, 0);
    int fd = open(v.log, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    CHECK(checkpoint_guard_agrees(v.cp, st.st_dev, st.st_ino, born, fd, (uint64_t)st.st_size) < 0);
    if (fd >= 0)
        close(fd);

    CHECK(rename(v.log, two) == 0);
    append_lines(v.log, "third", 1, 2);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, two, &off));
    CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));

    compress_away(one);
    compress_away(two);
    pump(&v);
    watcher_checkpoint(v.w);

    v.hold = false;
    env_crash_and_start(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3 + 3 + 3 + 2);
    CHECK_U64((uint64_t)count_message(&v, "first-3"), 2);
    CHECK_U64((uint64_t)count_message(&v, "second-1"), 1);
    CHECK_U64((uint64_t)count_message(&v, "second-3"), 1);
    CHECK_U64((uint64_t)count_message(&v, "third-2"), 1);
    CHECK(position_of(&v, "second-3") < position_of(&v, "third-1"));

    env_done(&v);
}

static void copies_judged_when_listed(bool tree)
{
    env v;
    env_init(&v);
    v.track = true;
    append_lines(v.log, "app", 1, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    watcher_checkpoint(v.w);
    watcher_free(v.w);
    checkpoint_close(v.cp);

    char side[320], side_dir[320], rotated[352];
    make_log(&v, "side", side, sizeof(side));
    snprintf(side_dir, sizeof(side_dir), "%s/default_web-1_" UID "/side", v.pods);
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", side);
    append_lines(rotated, "copy", 1, 3);
    compress_away(rotated);
    append_lines(side, "live", 1, 2);

    v.n  = 0;
    v.cp = checkpoint_open(v.positions);
    CHECK(v.cp != nullptr);
    const char *locked = tree ? v.pods : side_dir;
    CHECK(chmod(v.root, 0o755) == 0 && chmod(locked, 0) == 0);
    watcher_config cfg = env_cfg(&v, false);
    give_up_rights();
    v.w = watcher_new(v.loop, &cfg, v.cp, collect, &v);
    take_rights_back();
    CHECK(chmod(locked, 0o755) == 0);
    CHECK(v.w != nullptr);
    if (!v.w)
        return;
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    watcher_scan(v.w);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 5);
    static const char *const WANT[] = { "copy-1", "copy-2", "copy-3", "live-1", "live-2" };
    for (int i = 0; i < 5 && i < v.n; i++)
        CHECK_STR(v.msg[i], WANT[i]);
    env_done(&v);
}

static void test_copies_a_first_scan_could_not_list_are_judged_when_it_can(void)
{
    copies_judged_when_listed(false);
    copies_judged_when_listed(true);
}

static void test_copies_decompressed_at_a_start_stay_within_the_budget(void)
{
    env v;
    env_init(&v);
    v.track = true;
    append_lines(v.log, "app", 1, 1);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);
    watcher_checkpoint(v.w);
    watcher_free(v.w);
    checkpoint_close(v.cp);

    char side[320];
    make_log(&v, "side", side, sizeof(side));
    for (int c = 0; c < 6; c++) {
        char rotated[352];
        snprintf(rotated, sizeof(rotated), "%s.20260821-12%02d00", side, c);
        append_lines(rotated, "copy", 3 * c + 1, 3 * c + 3);
        compress_away(rotated);
    }
    v.n                 = 0;
    v.hold              = true;
    v.linger_ms         = 1;
    v.max_deleted_bytes = 1;
    env_open(&v, false);
    pump(&v);
    metric *open =
        metrics_series(metrics_define("logagent_files_open", METRIC_GAUGE, "", nullptr), nullptr);
    CHECK_U64(metric_get(open), 2);
    CHECK_U64((uint64_t)v.n, 3);

    for (int round = 0; round < 16 && v.n < 18; round++) {
        ack_held(&v);
        pump(&v);
        mono_advance(10);
        watcher_scan(v.w);
        pump(&v);
        CHECK(metric_get(open) <= 2);
    }
    CHECK_U64((uint64_t)v.n, 18);
    for (int k = 0; k < 18 && k < v.n; k++) {
        char want[16];
        snprintf(want, sizeof(want), "copy-%d", k + 1);
        CHECK_STR(v.msg[k], want);
    }
    env_done(&v);
}

static void test_all_members_of_a_copy_count_against_the_budget(void)
{
    env v;
    env_init(&v);
    v.track = true;
    char rotated[400], gz[420];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    snprintf(gz, sizeof(gz), "%s.gz", rotated);
    v.max_deleted_bytes = append_lines(rotated, "first", 1, 1);
    compress_away(rotated);
    record_position(&v, gz, 0);

    snprintf(rotated, sizeof(rotated), "%s.20260821-120100", v.log);
    snprintf(gz, sizeof(gz), "%s.gz", rotated);
    v.max_deleted_bytes += append_lines(rotated, "second", 1, 16);
    compress_away(rotated);
    append_lines(rotated, "second", 17, 18);
    compress_member(rotated, true);
    record_position(&v, gz, 0);

    env_open(&v, false);
    CHECK_U64(watcher_source_count(v.w), 1);
    watcher_sample_gauges(v.w);
    CHECK_U64(rendered_total("logagent_files_unreadable"), 0);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);
    CHECK_STR(v.msg[0], "first-1");
    CHECK(checkpoint_names_compressed(v.cp));

    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 19);
    CHECK_STR(v.msg[1], "second-1");
    CHECK_STR(v.msg[18], "second-18");
    CHECK(!checkpoint_names_compressed(v.cp));
    env_done(&v);
}

static void test_a_scan_waits_for_a_copy_it_cannot_match(void)
{
    if (!memstat_can_fail())
        return;
    env v;
    env_init(&v);
    v.track = true;
    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    record_position(&v, rotated, append_lines(rotated, "copy", 1, 1));
    compress_away(rotated);
    append_lines(rotated, "copy", 2, 2);
    compress_member(rotated, true);
    snprintf(rotated, sizeof(rotated), "%s.20260821-120100", v.log);
    append_lines(rotated, "copy", 3, 3);
    compress_away(rotated);

    v.cp = checkpoint_open(v.positions);
    CHECK(v.cp != nullptr);
    if (!v.cp) {
        env_done(&v);
        return;
    }
    uint64_t before = memstat_failed();
    memstat_fail_size(64 * 1024);
    checkpoint_gc(v.cp, v.pods);
    memstat_fail_size(0);
    CHECK_U64(memstat_failed() - before, 1);
    checkpoint_owe_later_copies(v.cp);

    watcher_config cfg = env_cfg(&v, false);
    memstat_fail_size(64 * 1024);
    v.w = watcher_new(v.loop, &cfg, v.cp, collect, &v);
    memstat_fail_size(0);
    CHECK(v.w != nullptr);
    CHECK_U64(memstat_failed() - before, 2);
    if (!v.w) {
        env_done(&v);
        return;
    }
    CHECK_U64(watcher_source_count(v.w), 0);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK_STR(v.msg[0], "copy-2");
    CHECK_STR(v.msg[1], "copy-3");
    env_done(&v);
}

static void test_a_copy_keeps_its_position_when_the_decoder_runs_out_of_memory(void)
{
    if (!memstat_can_fail())
        return;
    env v;
    env_init(&v);
    v.track = true;
    env_open(&v, false);

    char rotated[400], gz[420];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    snprintf(gz, sizeof(gz), "%s.gz", rotated);
    uint64_t offset = append_lines(rotated, "copy", 1, 1);
    append_lines(rotated, "copy", 2, 2);
    compress_away(rotated);
    struct stat st;
    CHECK(stat(gz, &st) == 0);
    checkpoint_place(v.cp, st.st_dev, st.st_ino, path_birth_ns(gz), offset, gz);

    uint64_t before = memstat_failed();
    memstat_fail_size(64 * 1024);
    watcher_scan(v.w);
    memstat_fail_size(0);
    CHECK_U64(memstat_failed() - before, 1);
    CHECK(checkpoint_names_compressed(v.cp));
    watcher_scan(v.w);
    CHECK_U64(watcher_source_count(v.w), 0);
    CHECK_U64(rendered_total("logagent_files_unreadable{cause=\"memory\"}"), 1);

    mono_advance(60000);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);
    CHECK_STR(v.msg[0], "copy-2");
    CHECK(!checkpoint_names_compressed(v.cp));
    CHECK_U64(rendered_total("logagent_files_unreadable{cause=\"memory\"}"), 0);
    env_done(&v);
}

static void test_a_copy_that_cannot_be_decompressed_waits_a_minute(void)
{
    env v;
    env_init(&v);
    v.track = true;
    append_lines(v.log, "app", 1, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    watcher_checkpoint(v.w);
    watcher_free(v.w);
    checkpoint_close(v.cp);

    char side[320], rotated[352];
    make_log(&v, "side", side, sizeof(side));
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", side);
    append_lines(rotated, "copy", 1, 3);
    compress_away(rotated);
    append_lines(side, "live", 1, 2);

    metric *unreadable = metrics_series(
        metrics_define("logagent_files_unreadable", METRIC_GAUGE, "", "cause"), "permission");
    metric *refused = metrics_series(
        metrics_define("logagent_file_open_errors_total", METRIC_COUNTER, "", "cause"),
        "permission");
    uint64_t refused_before = metric_get(refused);

    v.n  = 0;
    v.cp = checkpoint_open(v.positions);
    CHECK(v.cp != nullptr);
    CHECK(chmod(v.root, 0o555) == 0);
    watcher_config cfg = env_cfg(&v, false);
    give_up_rights();
    v.w = watcher_new(v.loop, &cfg, v.cp, collect, &v);
    uint64_t said = log_said_count(LOG_WARN) + log_suppressed_count();
    if (v.w) {
        watcher_scan(v.w);
        watcher_scan(v.w);
    }
    uint64_t said_again = log_said_count(LOG_WARN) + log_suppressed_count();
    take_rights_back();
    CHECK(chmod(v.root, 0o755) == 0);
    CHECK(v.w != nullptr);
    if (!v.w)
        return;
    CHECK_U64(said_again - said, 0);
    CHECK_U64(metric_get(refused) - refused_before, 1);
    CHECK_U64(metric_get(unreadable), 1);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    mono_advance(60000);
    watcher_scan(v.w);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64(metric_get(unreadable), 0);
    CHECK_U64((uint64_t)v.n, 5);
    static const char *const WANT[] = { "live-1", "live-2", "copy-1", "copy-2", "copy-3" };
    for (int k = 0; k < 5 && k < v.n; k++)
        CHECK_STR(v.msg[k], WANT[k]);
    env_done(&v);
}

static void test_a_rotation_compressed_as_a_start_looks_is_read_once(void)
{
    env v;
    env_init(&v);
    v.track = true;

    append_lines(v.log, "old", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    watcher_checkpoint(v.w);

    append_lines(v.log, "old", 4, 6);
    char one[400];
    snprintf(one, sizeof(one), "%s.20261216-100000", v.log);
    CHECK(rename(v.log, one) == 0);
    append_lines(v.log, "new", 1, 2);

    watcher_free(v.w);
    checkpoint_close(v.cp);
    v.nheld = 0;
    v.cp    = checkpoint_open(v.positions);
    CHECK(v.cp != nullptr);
    checkpoint_gc(v.cp, v.pods);
    checkpoint_owe_later_copies(v.cp);
    compress_away(one);
    watcher_config cfg = env_cfg(&v, false);
    v.w                = watcher_new(v.loop, &cfg, v.cp, collect, &v);
    CHECK(v.w != nullptr);
    watcher_scan(v.w);
    pump(&v);
    watcher_checkpoint(v.w);
    checkpoint_gc(v.cp, v.pods);
    watcher_scan(v.w);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 3 + 3 + 2);
    CHECK_U64((uint64_t)count_message(&v, "old-1"), 1);
    CHECK_U64((uint64_t)count_message(&v, "old-3"), 1);
    CHECK_U64((uint64_t)count_message(&v, "old-4"), 1);
    CHECK_U64((uint64_t)count_message(&v, "old-6"), 1);
    CHECK_U64((uint64_t)count_message(&v, "new-2"), 1);
    CHECK(position_of(&v, "old-6") < position_of(&v, "new-1"));

    env_done(&v);
}

static void test_a_rotated_files_position_takes_its_guard(void)
{
    env v;
    env_init(&v);
    v.track = true;

    env_open(&v, false);
    append_lines(v.log, "old", 1, 5);
    watcher_scan(v.w);
    watcher_checkpoint(v.w);
    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    uint64_t born = path_birth_ns(v.log);
    uint64_t off  = 1;
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));
    CHECK_U64(off, 0);

    pump(&v);
    CHECK_U64((uint64_t)v.n, 5);
    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    watcher_scan(v.w);
    pump(&v);
    watcher_checkpoint(v.w);

    int fd = open(rotated, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    CHECK_U64((uint64_t)checkpoint_guard_agrees(v.cp, st.st_dev, st.st_ino, born, fd,
                                                (uint64_t)st.st_size),
              1);
    if (fd >= 0)
        close(fd);

    append_lines(v.log, "new", 1, 5);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 10);
    watcher_checkpoint(v.w);
    struct stat st2;
    CHECK(stat(v.log, &st2) == 0);
    uint64_t born2 = path_birth_ns(v.log);
    char     rotated2[400];
    snprintf(rotated2, sizeof(rotated2), "%s.20260821-120010", v.log);
    CHECK(rename(v.log, rotated2) == 0);
    watcher_scan(v.w);
    pump(&v);
    watcher_checkpoint(v.w);

    env_crash(&v, false);
    fd = open(rotated, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    CHECK_U64((uint64_t)checkpoint_guard_agrees(v.cp, st.st_dev, st.st_ino, born, fd,
                                                (uint64_t)st.st_size),
              1);
    if (fd >= 0)
        close(fd);
    fd = open(rotated2, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    CHECK_U64((uint64_t)checkpoint_guard_agrees(v.cp, st2.st_dev, st2.st_ino, born2, fd,
                                                (uint64_t)st2.st_size),
              1);
    if (fd >= 0)
        close(fd);

    env_done(&v);
}

static void test_what_is_let_go_is_counted_once(void)
{
    env v;
    env_init(&v);
    v.track             = true;
    v.hold              = true;
    v.max_deleted_bytes = 64;

    uint64_t size = append_lines(v.log, "old", 1, 200);
    env_open(&v, false);
    pump(&v);
    watcher_checkpoint(v.w);

    CHECK(unlink(v.log) == 0);
    watcher_scan(v.w);
    pump(&v);
    uint64_t abandoned = rendered_total("logagent_deleted_bytes_abandoned_total");
    watcher_checkpoint(v.w);
    abandoned = rendered_total("logagent_deleted_bytes_abandoned_total") - abandoned;
    CHECK(abandoned > 0 && abandoned < size);

    uint64_t gone = rendered_total("logagent_bytes_gone_undelivered_total");
    env_crash_and_start(&v);
    CHECK_U64(rendered_total("logagent_bytes_gone_undelivered_total") - gone, size - abandoned);

    env_done(&v);
}

static void test_a_stopped_file_deleted_at_shutdown_is_counted_once(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.hold       = true;
    v.filtered   = true;
    v.room       = 2;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    uint64_t size = append_lines(v.log, "line", 1, 4);
    env_open(&v, false);
    watcher_set_room(v.w, room_left, &v);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    v.room    = 0;
    g_verdict = FILTER_SUPPRESS;
    watcher_scan(v.w);
    pump(&v);
    CHECK(unlink(v.log) == 0);
    watcher_scan(v.w);
    pump(&v);
    abandoned_then then = abandoned_now();
    watcher_drain_end(v.w);
    CHECK_U64(abandoned_since(&then, "shutdown"), 0);
    watcher_checkpoint(v.w);

    uint64_t gone = rendered_total("logagent_bytes_gone_undelivered_total");
    g_verdict     = FILTER_ACCEPT;
    env_crash_and_start(&v);
    CHECK_U64(rendered_total("logagent_bytes_gone_undelivered_total") - gone, size);
    env_done(&v);
}

static void test_a_deleted_rotation_let_go_is_read_from_its_copy(void)
{
    env v;
    env_init(&v);
    v.track             = true;
    v.hold              = true;
    v.room              = 1;
    v.linger_ms         = 1;
    v.max_deleted_bytes = 64;
    append_lines_now(v.log, "app", 1, 6);
    env_open(&v, false);
    watcher_set_room(v.w, room_left, &v);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);
    watcher_checkpoint(v.w);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    watcher_scan(v.w);
    pump(&v);
    compress_away(rotated);
    watcher_scan(v.w);
    pump(&v);
    abandoned_then then = abandoned_now();
    watcher_checkpoint(v.w);
    CHECK_U64(abandoned_since(&then, "budget"), 0);
    CHECK_U64(gauge_now("logagent_deleted_bytes_held"), 0);

    v.room = 64;
    for (int round = 0; round < 8 && v.n < 6; round++) {
        ack_held(&v);
        pump(&v);
        mono_advance(10);
        watcher_checkpoint(v.w);
        watcher_scan(v.w);
        pump(&v);
    }
    CHECK_U64((uint64_t)v.n, 6);
    for (int k = 0; k < 6 && k < v.n; k++) {
        char want[16];
        snprintf(want, sizeof(want), "app-%d", k + 1);
        CHECK_STR(v.msg[k], want);
    }
    CHECK_U64(abandoned_since(&then, "budget"), 0);
    env_done(&v);
}

static void test_a_stop_settles_a_file_deleted_unseen(void)
{
    env v;
    env_init(&v);
    v.track = true;
    v.hold  = true;

    append_lines(v.log, "old", 1, 50);
    env_open(&v, false);
    pump(&v);
    watcher_checkpoint(v.w);
    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    uint64_t born = path_birth_ns(v.log);
    uint64_t off  = 0;
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));

    CHECK(unlink(v.log) == 0);
    uint64_t       abandoned = rendered_total("logagent_deleted_bytes_abandoned_total");
    abandoned_then then      = abandoned_now();
    watcher_drain_end(v.w);
    CHECK(rendered_total("logagent_deleted_bytes_abandoned_total") > abandoned);
    CHECK_U64(abandoned_since(&then, "shutdown"),
              rendered_total("logagent_deleted_bytes_abandoned_total") - abandoned);
    watcher_checkpoint(v.w);
    CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));

    uint64_t gone = rendered_total("logagent_bytes_gone_undelivered_total");
    env_crash_and_start(&v);
    CHECK_U64(rendered_total("logagent_bytes_gone_undelivered_total") - gone, 0);
    env_done(&v);
}

static void test_a_closed_files_collected_position_stays_collected(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.linger_ms = 1;

    append_lines(v.log, "old", 1, 5);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 5);
    struct stat st;
    CHECK(stat(v.log, &st) == 0);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(rotated, "late", 1, 3);
    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);

    struct timespec pause = { .tv_nsec = 20 * 1000 * 1000 };
    nanosleep(&pause, nullptr);
    pump(&v);
    watcher_checkpoint(v.w);
    uint64_t off = 0;
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));

    CHECK(unlink(rotated) == 0);
    checkpoint_forget(v.cp, st.st_dev, st.st_ino, 0);
    CHECK(!checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));

    watcher_checkpoint(v.w);
    CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, 0, v.log, &off));
    ack_held(&v);
    pump(&v);
    watcher_checkpoint(v.w);
    CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, 0, v.log, &off));

    env_done(&v);
}

static void test_a_rotated_files_position_follows_the_file(void)
{
    env v;
    env_init(&v);
    v.track = true;

    uint64_t end = append_lines(v.log, "old", 1, 5);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 5);

    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    watcher_checkpoint(v.w);
    uint64_t off = 1;
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, 0, v.log, &off));
    CHECK_U64(off, end);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(rotated, "late", 1, 3);
    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);
    CHECK(has_message(&v, "late-3"));

    watcher_checkpoint(v.w);
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));
    CHECK_U64(off, end);

    v.hold = false;
    append_lines(v.log, "new", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);
    CHECK(!has_message(&v, "new-1"));

    ack_held(&v);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 11);
    CHECK(has_message(&v, "new-1"));
    CHECK(has_message(&v, "new-3"));
    watcher_checkpoint(v.w);
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));
    struct stat rst;
    CHECK(stat(rotated, &rst) == 0);
    CHECK_U64(off, (uint64_t)rst.st_size);

    unlink(rotated);
    checkpoint_gc(v.cp, nullptr);
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));
    watcher_scan(v.w);
    pump(&v);
    watcher_checkpoint(v.w);
    CHECK(!checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));
    CHECK_U64((uint64_t)v.n, 11);

    env_done(&v);
}

static void test_first_run_at_end_skips_the_backlog(void)
{
    env v;
    env_init(&v);

    append_lines(v.log, "old", 1, 10);

    env_open(&v, true);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 0);

    append_lines(v.log, "fresh", 1, 2);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    env_done(&v);
}

static void test_a_file_waiting_on_the_first_start_keeps_its_place(void)
{
    env v;
    env_init(&v);
    v.filtered   = true;
    g_verdict    = FILTER_UNKNOWN;
    g_unroutable = false;

    append_lines(v.log, "old", 1, 10);
    env_open(&v, true);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);
    append_lines(v.log, "new", 1, 2);

    env_restart(&v, true);
    g_verdict = FILTER_ACCEPT;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK(!has_message(&v, "old-1"));
    CHECK(!has_message(&v, "old-10"));
    CHECK(has_message(&v, "new-1"));
    CHECK(has_message(&v, "new-2"));

    env_done(&v);
}

static void test_first_run_at_beginning_reads_everything(void)
{
    env v;
    env_init(&v);

    append_lines(v.log, "old", 1, 10);

    env_open(&v, false);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 10);
    CHECK(has_message(&v, "old-1"));

    env_done(&v);
}

static uint32_t room_left(void *ud)
{
    const env *v = ud;
    return v->room > v->n ? (uint32_t)(v->room - v->n) : 0;
}

static uint64_t gauge_now(const char *name)
{
    return metric_get(metrics_series(metrics_define(name, METRIC_GAUGE, "", nullptr), nullptr));
}

static void test_a_finished_file_deleted_unannounced_is_a_deleted_file(void)
{
    env v;
    env_init(&v);
    v.track             = true;
    v.hold              = true;
    v.room              = 3;
    v.linger_ms         = 60000;
    v.max_deleted_bytes = 8 * 1024;

    char line[1100];
    memset(line, 'x', sizeof(line) - 1);
    line[sizeof(line) - 1] = '\0';
    uint64_t size = append_lines(v.log, line, 1, 20);
    env_open(&v, false);
    watcher_set_room(v.w, room_left, &v);
    pump(&v);
    CHECK(v.last_src != nullptr);
    if (!v.last_src) {
        env_done(&v);
        return;
    }
    source *old = v.last_src;
    char    next[400];
    snprintf(next, sizeof(next), "%.*s1.log", (int)(strlen(v.log) - strlen("0.log")), v.log);
    append_lines(next, "new", 1, 1);
    watcher_scan(v.w);
    CHECK(old->finished);
    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    int with_it_open = open_fds();

    CHECK(unlink(v.log) == 0);
    watcher_sample_gauges(v.w);
    CHECK_U64(gauge_now("logagent_deleted_bytes_held"), size);

    uint64_t abandoned = rendered_total("logagent_deleted_bytes_abandoned_total");
    watcher_checkpoint(v.w);
    CHECK(rendered_total("logagent_deleted_bytes_abandoned_total") > abandoned);
    CHECK(open_fds() < with_it_open);
    uint64_t off = 0;
    CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, 0, v.log, &off));
    env_done(&v);
}

static void test_a_stop_owed_counts_only_what_it_owed(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.hold       = true;
    v.linger_ms  = 300;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    record_nothing_v2(&v);

    char line[300];
    memset(line, 'o', sizeof(line) - 1);
    line[sizeof(line) - 1] = '\0';
    env_open(&v, false);
    uint64_t until = append_lines(v.log, line, 1, 40);
    pump(&v);

    g_verdict = FILTER_SUPPRESS;
    watcher_scan(v.w);
    pump(&v);
    uint64_t size = append_lines(v.log, "discarded", 1, 50);
    char     rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);

    v.nheld    = 0;
    v.last_src = nullptr;
    env_restart(&v, false);
    v.room = v.n + 3;
    watcher_set_room(v.w, room_left, &v);
    for (int i = 0; i < 20 && !v.last_src; i++)
        (void)watcher_work(v.w);
    CHECK(v.last_src != nullptr);
    if (!v.last_src) {
        g_verdict = FILTER_ACCEPT;
        env_done(&v);
        return;
    }
    source  *src     = v.last_src;
    uint64_t read_to = src->read_offset;
    CHECK(read_to < until);
    int wfd = open(rotated, O_WRONLY | O_CLOEXEC);
    CHECK(wfd >= 0 && dup2(wfd, src->fd) == src->fd);
    close(wfd);
    v.room = SINK_MAX;
    for (int i = 0; i < 5; i++)
        (void)watcher_work(v.w);
    CHECK(src->read_failed);

    uint64_t before = rendered_total("logagent_deleted_bytes_abandoned_total");
    abandoned_then then = abandoned_now();
    CHECK(unlink(rotated) == 0);
    mono_advance(400);
    for (int i = 0; i < 20; i++)
        while (watcher_work(v.w))
            ;
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, until - read_to);
    CHECK_U64(abandoned_since(&then, "read_failed"), until - read_to);
    CHECK(size > until);
    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

static void test_deleted_files_past_the_budget_are_let_go(void)
{
    env v;
    env_init(&v);
    v.track             = true;
    v.hold              = true;
    v.room              = 3;
    v.linger_ms         = 1;
    v.max_deleted_bytes = 48 * 1024;

    char second[320];
    make_log(&v, "second", second, sizeof(second));
    char kept[320];
    make_log(&v, "kept", kept, sizeof(kept));
    char line[1100];
    memset(line, 'x', sizeof(line) - 1);
    line[sizeof(line) - 1] = '\0';
    const char *files[] = { v.log, second, kept };
    append_lines(v.log, line, 1, 40);
    usleep(30 * 1000);
    append_lines(second, line, 1, 20);
    usleep(30 * 1000);
    append_lines(kept, line, 1, 60);
    env_open(&v, false);
    watcher_set_room(v.w, room_left, &v);
    pump(&v);
    int with_all_open = open_fds();

    char rotated[400];
    for (size_t f = 0; f < 2; f++) {
        snprintf(rotated, sizeof(rotated), "%s.20260821-120000", files[f]);
        CHECK(rename(files[f], rotated) == 0);
        CHECK(unlink(rotated) == 0);
    }
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", kept);
    CHECK(rename(kept, rotated) == 0);
    watcher_scan(v.w);
    pump(&v);

    uint64_t abandoned = rendered_total("logagent_deleted_bytes_abandoned_total");
    abandoned_then then = abandoned_now();
    watcher_checkpoint(v.w);
    watcher_sample_gauges(v.w);
    CHECK(rendered_total("logagent_deleted_bytes_abandoned_total") > abandoned);
    CHECK_U64(abandoned_since(&then, "budget"),
              rendered_total("logagent_deleted_bytes_abandoned_total") - abandoned);
    CHECK(gauge_now("logagent_deleted_bytes_held") > 20 * 1024);
    CHECK(gauge_now("logagent_deleted_bytes_held") < 24 * 1024);
    CHECK_U64((uint64_t)open_fds(), (uint64_t)with_all_open - 1);

    abandoned = rendered_total("logagent_deleted_bytes_abandoned_total");
    watcher_checkpoint(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total"), abandoned);

    v.max_deleted_bytes  = 8 * 1024;
    watcher_config fewer = env_cfg(&v, false);
    watcher_reconfigure(v.w, &fewer);
    watcher_checkpoint(v.w);
    watcher_sample_gauges(v.w);
    CHECK_U64(gauge_now("logagent_deleted_bytes_held"), 0);
    CHECK_U64((uint64_t)open_fds(), (uint64_t)with_all_open - 2);
    env_done(&v);
}

static void test_the_deleted_budget_holds_unscraped(void)
{
    env v;
    env_init(&v);
    v.track             = true;
    v.hold              = true;
    v.room              = 2;
    v.linger_ms         = 1;
    v.max_deleted_bytes = 16 * 1024;

    char second[320];
    make_log(&v, "second", second, sizeof(second));
    char line[1100];
    memset(line, 'x', sizeof(line) - 1);
    line[sizeof(line) - 1] = '\0';
    append_lines(v.log, line, 1, 30);
    usleep(30 * 1000);
    append_lines(second, line, 1, 10);
    env_open(&v, false);
    watcher_set_room(v.w, room_left, &v);
    pump(&v);
    int with_all_open = open_fds();

    const char *files[] = { v.log, second };
    char        rotated[400];
    for (size_t f = 0; f < 2; f++) {
        snprintf(rotated, sizeof(rotated), "%s.20260821-120000", files[f]);
        CHECK(rename(files[f], rotated) == 0);
        CHECK(unlink(rotated) == 0);
    }
    watcher_scan(v.w);
    pump(&v);

    uint64_t abandoned = rendered_total("logagent_deleted_bytes_abandoned_total");
    watcher_checkpoint(v.w);
    CHECK(rendered_total("logagent_deleted_bytes_abandoned_total") > abandoned);
    CHECK_U64((uint64_t)open_fds(), (uint64_t)with_all_open - 1);

    abandoned = rendered_total("logagent_deleted_bytes_abandoned_total");
    watcher_sample_gauges(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total"), abandoned);
    CHECK(gauge_now("logagent_deleted_bytes_held") > 8 * 1024);
    CHECK(gauge_now("logagent_deleted_bytes_held") < 12 * 1024);
    env_done(&v);
}

static int said_by(const env *v, const char *container)
{
    int n = 0;
    for (int i = 0; i < v->n; i++)
        n += strcmp(v->ctr[i], container) == 0;
    return n;
}

static void test_room_is_shared(void)
{
    env v;
    env_init(&v);
    v.track = true;
    char side[320], idle[320];
    make_log(&v, "sidecar", side, sizeof(side));
    make_log(&v, "idle", idle, sizeof(idle));

    append_lines(v.log, "app", 1, 8);
    append_lines(side, "side", 1, 8);
    append_lines(idle, "idle", 1, 8);
    env_open(&v, false);
    v.room = SINK_MAX;
    watcher_set_room(v.w, room_left, &v);
    pump(&v);
    CHECK_U64(v.n, 24);

    v.n = 0;
    append_lines(v.log, "app", 9, 128);
    append_lines(side, "side", 9, 128);
    loop_run_once(v.loop, 50);
    (void)watcher_work(v.w);
    CHECK_U64(v.n, SINK_MAX);
    int app = said_by(&v, "app"), sidecar = said_by(&v, "sidecar");
    CHECK(app >= 48 && app <= 80);
    CHECK(sidecar >= 48 && sidecar <= 80);
    CHECK_U64(said_by(&v, "idle"), 0);

    v.n = 0;
    while (watcher_work(v.w))
        ;
    v.n = 0;
    append_lines(v.log, "app", 129, 248);
    loop_run_once(v.loop, 50);
    (void)watcher_work(v.w);
    CHECK_U64(said_by(&v, "app"), 120);

    v.n = 0;
    while (watcher_work(v.w))
        ;
    v.n = 0;
    append_lines(v.log, "app", 249, 368);
    append_lines(side, "side", 129, 248);
    append_lines(idle, "idle", 9, 128);
    loop_run_once(v.loop, 50);
    (void)watcher_work(v.w);
    CHECK_U64(v.n, SINK_MAX);
    int got[3] = { said_by(&v, "app"), said_by(&v, "sidecar"), said_by(&v, "idle") };
    int least  = LA_MIN(got[0], LA_MIN(got[1], got[2]));
    CHECK(least <= 8);
    CHECK(got[0] + got[1] + got[2] - least >= 120);
    env_done(&v);
}

static void test_a_stop_leaves_a_half_read_rotation_whole(void)
{
    enum { LINES = 40 };
    env v;
    env_init(&v);
    v.track = true;

    append_lines(v.log, "line", 1, LINES);
    env_open(&v, false);
    v.room = 5;
    watcher_set_room(v.w, room_left, &v);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 5);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(v.log, "new", 1, 1);
    watcher_scan(v.w);

    v.room = 0;
    (void)watcher_flush(v.w);
    env_restart(&v, false);
    pump(&v);

    bool seen[LINES + 1] = { false };
    int  odd             = 0;
    bool fresh           = false;
    for (int i = 0; i < v.n; i++) {
        int  n    = 0;
        char tail = '\0';
        if (strcmp(v.msg[i], "new-1") == 0)
            fresh = true;
        else if (sscanf(v.msg[i], "line-%d%c", &n, &tail) == 1 && n >= 1 && n <= LINES)
            seen[n] = true;
        else
            odd++;
    }
    CHECK_U64((uint64_t)odd, 0);
    int missing = 0;
    for (int n = 1; n <= LINES; n++)
        missing += !seen[n];
    CHECK_U64((uint64_t)missing, 0);
    CHECK(fresh);
    env_done(&v);
}

static void test_waiting_files_take_turns(void)
{
    env v;
    env_init(&v);
    v.track = true;
    char        other[4][320];
    const char *name[4] = { "sidecar", "c", "d", "e" };
    for (int i = 0; i < 4; i++) {
        make_log(&v, name[i], other[i], sizeof(other[i]));
        append_lines(other[i], name[i], 1, 8);
    }
    append_lines(v.log, "app", 1, 8);
    env_open(&v, false);
    watcher_set_room(v.w, room_left, &v);
    v.room = SINK_MAX;
    pump(&v);
    CHECK_U64((uint64_t)v.n, 40);

    append_lines(v.log, "app", 9, 800);
    append_lines(other[0], "sidecar", 9, 800);
    loop_run_once(v.loop, 50);

    int first_app = 0, first_side = 0;
    for (int turn = 0; turn < 10; turn++) {
        v.n    = 0;
        v.room = 64;
        (void)watcher_work(v.w);
        int app = said_by(&v, "app"), side = said_by(&v, "sidecar");
        CHECK(app + side == 64);
        first_app += app > side;
        first_side += side > app;
    }
    CHECK_U64((uint64_t)(first_app + first_side), 10);
    CHECK(first_app - first_side <= 1 && first_side - first_app <= 1);
    env_done(&v);
}

static void test_turns_after_many_files_close_together(void)
{
    env v;
    env_init(&v);
    v.track = true;
    v.linger_ms = 1;
    char side[320], other[8][320];
    make_log(&v, "sidecar", side, sizeof(side));
    append_lines(side, "side", 1, 1);
    append_lines(v.log, "app", 1, 1);
    for (unsigned i = 0; i < _Countof(other); i++) {
        char name[16];
        snprintf(name, sizeof(name), "other-%u", i);
        make_log(&v, name, other[i], sizeof(other[i]));
        append_lines(other[i], "other", 1, 1);
    }
    env_open(&v, false);
    pass(&v);
    CHECK_U64(v.n, 10);
    for (int i = 0; i < 6; i++)
        CHECK(!watcher_work(v.w));
    for (unsigned i = 0; i < _Countof(other); i++)
        CHECK(unlink(other[i]) == 0);
    pass(&v);
    mono_advance(2);
    pass(&v);
    CHECK_U64(watcher_source_count(v.w), 2);

    // Both remaining files are ready, then just the blocked one needs a retry.
    append_lines(side, "side", 2, 2);
    append_lines(v.log, "app", 2, 2);
    v.room = 11;
    pass(&v);
    CHECK_U64(v.n, 11);
    CHECK(watcher_blocked(v.w));
    v.room = 0;
    CHECK(!watcher_work(v.w));
    CHECK(!watcher_blocked(v.w));
    CHECK_U64(v.n, 12);
    CHECK(has_message(&v, "app-2"));
    CHECK(has_message(&v, "side-2"));

    // Let each survivor wake up alone after the removal pass moved
    // sources. Then start a drain before processing the last notification.
    append_lines(side, "side", 3, 3);
    pass(&v);
    CHECK_U64(v.n, 13);
    CHECK_STR(v.msg[12], "side-3");
    append_lines(v.log, "app", 3, 3);
    pass(&v);
    CHECK_U64(v.n, 14);
    CHECK_STR(v.msg[13], "app-3");
    append_lines(side, "side", 4, 4);
    watcher_drain_begin(v.w);
    CHECK(!watcher_work(v.w));
    CHECK_U64(v.n, 15);
    CHECK_STR(v.msg[14], "side-4");
    watcher_drain_end(v.w);
    env_done(&v);
}

static void test_lines_waiting_for_room_are_left_at_a_stop(void)
{
    env v;
    env_init(&v);
    v.track = true;
    append_lines(v.log, "line", 1, 4);
    append_raw(v.log, TS " stdout F half a li");
    v.room = 2;
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    watcher_drain_begin(v.w);
    CHECK(watcher_drain_left(v.w) > 0);
    v.room = 3;
    (void)watcher_work(v.w);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(watcher_drain_left(v.w) > 0);
    v.room = 0;
    (void)watcher_work(v.w);
    CHECK_U64((uint64_t)v.n, 4);
    CHECK_U64(watcher_drain_left(v.w), 0);
    watcher_drain_end(v.w);
    env_done(&v);
}

static size_t mean_line(const source *src)
{
    return src->line_count ? (size_t)(src->line_bytes / src->line_count) : 0;
}

static void test_the_mean_line_is_a_recent_one(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.uncounted = true;

    append_lines(v.log, "s", 1, 3000);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3000);
    CHECK(v.last_src != nullptr);
    if (!v.last_src) {
        env_done(&v);
        return;
    }
    size_t shortly = mean_line(v.last_src);
    CHECK(shortly > 30 && shortly < 60);

    static char longer[401];
    memset(longer, 'x', sizeof(longer) - 1);
    append_lines(v.log, longer, 1, 2500);
    pump(&v);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 5500);
    CHECK(mean_line(v.last_src) > 350);
    env_done(&v);
}

static uint64_t reads_so_far(void)
{
    FILE *f = fopen("/proc/thread-self/io", "re");
    if (!f)
        return 0;
    char               line[128];
    unsigned long long n = 0;
    while (fgets(line, sizeof(line), f))
        if (sscanf(line, "syscr: %llu", &n) == 1)
            break;
    fclose(f);
    return n;
}

static uint32_t no_room(void *ud)
{
    (void)ud;
    return 0;
}

static void test_no_room_for_others_is_not_a_read_a_line(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.uncounted = true;

    append_lines(v.log, "line", 1, 8);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);

    watcher_set_room(v.w, no_room, &v);
    append_lines(v.log, "line", 9, 648);
    loop_run_once(v.loop, 50);
    uint64_t before = reads_so_far();
    while (watcher_work(v.w))
        ;
    uint64_t reads = reads_so_far() - before;
    CHECK_U64((uint64_t)v.n, 648);
    CHECK(before > 0);
    CHECK(reads < 200);
    env_done(&v);

    env held;
    env_init(&held);
    held.track = true;
    append_lines(held.log, "line", 1, 8);
    env_open(&held, false);
    pump(&held);
    held.hold = true;
    held.n    = 0;
    watcher_set_room(held.w, no_room, &held);
    append_lines(held.log, "line", 9, 300);
    loop_run_once(held.loop, 50);
    while (watcher_work(held.w))
        ;
    CHECK_U64((uint64_t)held.nheld, 64);
    CHECK(held.last_src != nullptr);
    if (held.last_src)
        CHECK(held.last_src->pending.len < 120);
    held.hold = false;
    ack_held(&held);
    env_done(&held);
}

static void test_how_far_behind(void)
{
    env v;
    env_init(&v);
    v.track = true;
    v.hold  = true;

    uint64_t first = append_lines(v.log, "line", 1, 64);
    uint64_t all   = append_lines(v.log, "line", 65, 100);
    env_open(&v, false);
    CHECK_U64(watcher_unread_bytes(v.w), all);

    pump(&v);
    CHECK_U64(v.nheld, 64);
    CHECK_U64(watcher_unread_bytes(v.w), all - first);

    uint64_t more = append_lines(v.log, "line", 101, 110);
    CHECK_U64(watcher_unread_bytes(v.w), more - first);

    metric *gauge = metrics_series(
        metrics_define("logagent_unread_bytes", METRIC_GAUGE, "", nullptr), nullptr);
    watcher_sample_gauges(v.w);
    CHECK_U64(metric_get(gauge), more - first);

    v.hold = false;
    ack_held(&v);
    v.n = 0;
    pump(&v);
    CHECK_U64(watcher_unread_bytes(v.w), 0);
    watcher_sample_gauges(v.w);
    CHECK_U64(metric_get(gauge), 0);

    uint64_t later = append_lines(v.log, "line", 111, 113);
    CHECK_U64(watcher_unread_bytes(v.w), 0);
    loop_run_once(v.loop, 50);
    CHECK_U64(watcher_unread_bytes(v.w), later - more);
    pump(&v);
    CHECK_U64(watcher_unread_bytes(v.w), 0);
    env_done(&v);

    env x;
    env_init(&x);
    x.filtered   = true;
    g_verdict    = FILTER_REJECT;
    g_unroutable = false;
    append_lines(x.log, "line", 1, 20);
    env_open(&x, false);
    pump(&x);
    CHECK_U64(x.n, 0);
    CHECK_U64(watcher_unread_bytes(x.w), 0);
    g_verdict = FILTER_ACCEPT;
    env_done(&x);
}

static void next_instance(const env *v, char *out, size_t cap)
{
    snprintf(out, cap, "%.*s1.log", (int)(strlen(v->log) - strlen("0.log")), v->log);
}

static int g_stalls;

static void count_stall(void *ud)
{
    (void)ud;
    g_stalls++;
}

static const multiline_rule *rule_of(void *ud, source *src)
{
    (void)src;
    return ud;
}

static void test_a_single_active_file_still_arms_its_group_timer(void)
{
    env v;
    env_init(&v);
    char side[320];
    make_log(&v, "sidecar", side, sizeof(side));
    append_raw(v.log, "");
    append_raw(side, "");
    env_open(&v, false);
    multiline_rule r   = multiline_rule_defaults();
    r.mode             = ML_INDENTED;
    r.flush_timeout_ms = 500;
    watcher_set_multiline(v.w, rule_of, &r);
    pass(&v);
    CHECK_U64(watcher_source_count(v.w), 2);

    // Alternate the only readable file, with unrelated turns between writes.
    for (int i = 0; i < 2; i++) {
        append_raw(i ? v.log : side, TS " stdout F failed\n" TS " stdout F   frame\n");
        pass(&v);
        CHECK_U64(v.n, i);
        uint64_t start = now_mono_ms();
        loop_run_once(v.loop, 1000);
        CHECK_U64(now_mono_ms() - start, r.flush_timeout_ms);
        CHECK(!watcher_work(v.w));
        CHECK_U64(v.n, i + 1);
        CHECK_STR(v.msg[i], "failed\n  frame");
        CHECK_STR(v.ctr[i], i ? "app" : "sidecar");
        CHECK(!watcher_work(v.w));
        CHECK(!watcher_blocked(v.w));
    }
    env_done(&v);
}

static void test_an_open_group_waits_for_a_new_selector(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.filtered   = true;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    append_raw(v.log, TS " stdout F failed\n" TS " stdout P   at main.\n");
    env_open(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    g_verdict = FILTER_UNKNOWN;
    watcher_scan(v.w);
    mono_advance(r.flush_timeout_ms + 1);
    pump(&v);
    append_raw(v.log, TS " stdout F trace\n" TS " stdout F next\n");
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64(watcher_deferred_count(v.w), 1);
    CHECK_U64((uint64_t)v.n, 0);

    g_verdict = FILTER_ACCEPT;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64(watcher_deferred_count(v.w), 0);
    CHECK_U64((uint64_t)v.n, 1);
    CHECK_STR(v.msg[0], "failed\n  at main.trace");
    env_done(&v);
}

static void test_a_new_selector_does_not_pin_a_drained_file(void)
{
    env v;
    env_init(&v);
    v.track          = true;
    v.filtered       = true;
    v.hold           = true;
    v.max_open_files = 1;
    v.linger_ms      = 1000;
    g_verdict        = FILTER_ACCEPT;
    g_unroutable     = false;
    append_lines(v.log, "old", 1, 1);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.nheld, 1);

    g_verdict = FILTER_UNKNOWN;
    CHECK(unlink(v.log) == 0);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64(watcher_deferred_count(v.w), 1);
    mono_advance(v.linger_ms);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 1);
    ack_held(&v);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 0);
    CHECK_U64(watcher_deferred_count(v.w), 0);
    CHECK_U64(gauge_now("logagent_files_deferred"), 0);

    g_verdict = FILTER_ACCEPT;
    v.hold    = false;
    append_lines(v.log, "new", 1, 1);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK_STR(v.msg[1], "new-1");
    env_done(&v);
}

static void late_write_while_waiting(bool replace)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.filtered   = true;
    v.linger_ms  = 1000;
    g_verdict    = FILTER_ACCEPT;
    g_unroutable = false;
    append_raw(v.log, TS " stdout F past\n");
    env_open(&v, false);
    pump(&v);
    int fd = open(v.log, O_WRONLY | O_APPEND);
    CHECK(fd >= 0);
    CHECK(unlink(v.log) == 0);
    g_verdict = FILTER_UNKNOWN;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 1);
    if (replace)
        CHECK(ftruncate(fd, 0) == 0);
    const char *late = TS " stdout F late\n";
    CHECK(write(fd, late, strlen(late)) == (ssize_t)strlen(late));
    close(fd);
    mono_advance(v.linger_ms);
    // Let the linger expire before inotify has reported the write.
    (void)watcher_work(v.w);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 1);
    CHECK_U64((uint64_t)v.n, 1);

    g_verdict = FILTER_ACCEPT;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK_STR(v.msg[1], "late");
    env_done(&v);
}

static void test_a_new_selector_keeps_late_writes_on_a_retired_file(void)
{
    late_write_while_waiting(false);
    late_write_while_waiting(true);
}

static void rotated_while_waiting(bool by_name)
{
    env v;
    env_init(&v);
    v.track = true;
    v.hold  = true;

    append_lines(v.log, "a", 1, 3);
    env_open(&v, false);
    if (by_name)
        watcher_order_by_name(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    char first[400], second[400];
    snprintf(first, sizeof(first), "%s.20260821-120000", v.log);
    snprintf(second, sizeof(second), "%s.20260821-120010", v.log);
    CHECK(rename(v.log, first) == 0);
    append_lines(v.log, "b", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    CHECK(rename(v.log, second) == 0);
    CHECK(unlink(first) == 0);
    append_lines(v.log, "c", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    ack_held(&v);
    pump(&v);
    CHECK(has_message(&v, "b-3"));
    CHECK(!has_message(&v, "c-1"));

    ack_held(&v);
    pump(&v);
    CHECK(has_message(&v, "c-3"));
    CHECK_U64((uint64_t)v.n, 9);
    env_done(&v);
}

static void test_a_file_rotated_while_it_waits_keeps_its_place(void)
{
    rotated_while_waiting(false);
}

static void test_by_name_a_file_rotated_while_it_waits_keeps_its_place(void)
{
    rotated_while_waiting(true);
}

static void test_a_rotation_found_by_its_name_keeps_its_place(void)
{
    env v;
    env_init(&v);
    v.track = true;
    v.hold  = true;

    append_lines(v.log, "a", 1, 3);
    if (path_birth_ns(v.log) == 0) {
        printf("    no birth times on this filesystem: skipped\n");
        env_done(&v);
        return;
    }
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    char first[400], second[400];
    snprintf(first, sizeof(first), "%s.20260821-120000", v.log);
    snprintf(second, sizeof(second), "%s.20260821-120010", v.log);
    CHECK(rename(v.log, first) == 0);
    append_lines(v.log, "b", 1, 3);
    usleep(20 * 1000);
    CHECK(rename(v.log, second) == 0);
    CHECK(unlink(first) == 0);
    append_lines(v.log, "c", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    ack_held(&v);
    pump(&v);
    CHECK(has_message(&v, "b-3"));
    CHECK(!has_message(&v, "c-1"));

    ack_held(&v);
    pump(&v);
    CHECK(has_message(&v, "c-3"));
    CHECK_U64((uint64_t)v.n, 9);
    env_done(&v);
}

static void test_a_wait_sets_no_timer(void)
{
    env v;
    env_init(&v);
    v.track = true;
    v.hold  = true;

    append_lines(v.log, "a", 1, 3);
    env_open(&v, false);
    pump(&v);
    char next[400];
    next_instance(&v, next, sizeof(next));
    append_lines(next, "b", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    uint64_t start = now_mono_ms();
    loop_run_once(v.loop, 600);
    CHECK(now_mono_ms() - start >= 500);
    CHECK_U64((uint64_t)v.n, 3);

    ack_held(&v);
    pump(&v);
    CHECK(has_message(&v, "b-3"));
    env_done(&v);
}

static void wait_ends_in_its_pass(int idle)
{
    env v;
    env_init(&v);
    v.track = true;
    v.hold  = true;

    append_lines(v.log, "a", 1, 3);
    env_open(&v, false);
    pump(&v);
    char next[400];
    next_instance(&v, next, sizeof(next));
    append_lines(next, "b", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    for (int i = 0; i < idle; i++)
        (void)watcher_work(v.w);
    append_lines(v.log, "a", 4, 4);
    loop_run_once(v.loop, 50);
    ack_held(&v);
    v.hold = false;

    while (watcher_work(v.w))
        ;
    CHECK(has_message(&v, "a-4"));
    CHECK(has_message(&v, "b-3"));
    CHECK_U64((uint64_t)v.n, 7);
    env_done(&v);
}

static void test_a_wait_ends_in_the_pass_that_ends_it(void)
{
    wait_ends_in_its_pass(0);
    wait_ends_in_its_pass(1);
}

static void test_a_dead_instances_open_group_is_closed_at_its_end(void)
{
    env v;
    env_init(&v);
    v.track = true;

    multiline_rule r   = multiline_rule_defaults();
    r.mode             = ML_INDENTED;
    r.flush_timeout_ms = 10000;

    FILE *f = fopen(v.log, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, TS " stdout F boom\n" TS " stdout F   at one\n" TS " stdout F   at two\n");
        fclose(f);
    }
    env_open(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    char next[400];
    next_instance(&v, next, sizeof(next));
    append_lines(next, "after", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(v.n > 0 && strncmp(v.msg[0], "boom", 4) == 0);
    CHECK(has_message(&v, "after-2"));
    env_done(&v);
}

static void test_a_rotation_waits_for_the_last_fragment(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.hold      = true;
    v.linger_ms = 1000;
    append_raw(v.log, TS " stdout P earlier\n");
    env_open(&v, false);
    pump(&v);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_raw(v.log, TS " stdout F later\n");
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    mono_advance(v.linger_ms);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);
    CHECK_STR(v.msg[0], "earlier");
    ack_held(&v);
    v.hold = false;
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK_STR(v.msg[1], "later");
    env_done(&v);
}

static void unfinished_frame(bool cut)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.linger_ms = 1000;
    multiline_rule r   = multiline_rule_defaults();
    r.mode             = ML_INDENTED;
    r.flush_timeout_ms = 500;
    append_raw(v.log, TS " stdout F before\n" TS " stdout F failed\n" TS " stdout P   at main.");
    if (cut) {
        char fill[8500];
        memset(fill, 'x', sizeof(fill) - 1);
        fill[sizeof(fill) - 1] = '\0';
        append_raw(v.log, fill);
    }
    // The F that completes the frame has no physical newline.
    append_raw(v.log, "\n" TS " stdout F tail");
    env_open(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);
    CHECK_STR(v.msg[0], "before");

    char next[400];
    next_instance(&v, next, sizeof(next));
    append_lines(next, "next", 1, 2);
    watcher_scan(v.w);
    pump(&v);
    mono_advance(600);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);

    // The sink refuses the completed trace until after the file closes.
    v.room = 1;
    mono_advance(500);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);
    v.room = 0;
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    if (cut)
        CHECK(strncmp(v.msg[1], "failed\n  at main.x", strlen("failed\n  at main.x")) == 0);
    else
        CHECK_STR(v.msg[1], "failed\n  at main.tail");
    CHECK(!has_message(&v, "tail"));
    CHECK_STR(v.msg[2], "next-1");
    env_done(&v);
}

static void test_a_final_frame_without_a_physical_newline(void)
{
    unfinished_frame(false);
    unfinished_frame(true);
}

static void test_a_rotation_keeps_a_trace_for_a_late_writer(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.linger_ms = 1000;
    multiline_rule r   = multiline_rule_defaults();
    r.mode             = ML_INDENTED;
    r.flush_timeout_ms = 500;
    append_raw(v.log, TS " stdout F failed\n" TS " stdout P   at main.\n");
    env_open(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    watcher_scan(v.w);
    pump(&v);
    mono_advance(600);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);
    append_raw(rotated, TS " stdout F tail\n");
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);
    CHECK_STR(v.msg[0], "failed\n  at main.tail");
    env_done(&v);
}

static void test_a_dead_instances_last_partial_line_goes_first(void)
{
    env v;
    env_init(&v);
    v.track = true;

    FILE *f = fopen(v.log, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, TS " stdout F first\n" TS " stdout P last words\n");
        fclose(f);
    }
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);

    char next[400];
    next_instance(&v, next, sizeof(next));
    append_lines(next, "next", 1, 2);
    watcher_scan(v.w);
    pump(&v);
    int last = -1, after = -1;
    for (int i = 0; i < v.n; i++) {
        if (last < 0 && strcmp(v.msg[i], "last words") == 0)
            last = i;
        if (after < 0 && strcmp(v.msg[i], "next-1") == 0)
            after = i;
    }
    CHECK(last >= 0);
    CHECK(after >= 0);
    CHECK(last < after);
    env_done(&v);
}

static void test_a_position_rests_outside_a_group_the_other_stream_crossed(void)
{
    env v;
    env_init(&v);
    v.track = true;
    v.hold  = true;

    multiline_rule r   = multiline_rule_defaults();
    r.mode             = ML_INDENTED;
    r.flush_timeout_ms = 10000;

    FILE *f = fopen(v.log, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, TS " stdout F boom\n" TS " stderr P half-\n" TS " stdout F   at one\n" TS
                      " stderr F rest\n" TS " stdout F next\n");
        fclose(f);
    }
    env_open(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);
    CHECK(has_message(&v, "boom\n  at one"));
    CHECK(has_message(&v, "half-rest"));
    for (int i = 0; i < v.nheld && i < v.n; i++)
        if (strcmp(v.msg[i], "boom\n  at one") == 0)
            source_ack(v.held[i].src, v.held[i].seq);
    v.nheld = 0;

    env_restart(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "  at one"), 0);
    CHECK(has_message(&v, "half-rest"));
    env_done(&v);
}

static void test_a_restart_keeps_crossing_groups_whole(void)
{
    env v;
    env_init(&v);
    v.track = true;
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    const char *before = TS " stdout F before\n";
    append_raw(v.log, before);
    append_raw(v.log, TS " stdout F " TS " ERROR boom\n"
                      TS " stderr P half-\n"
                      TS " stdout F   at one\n"
                      TS " stdout P pending\n"
                      TS " stderr F rest\n"
                      TS " stderr P \n");
    env_open(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);
    CHECK(has_message(&v, TS " ERROR boom\n  at one"));
    CHECK(has_message(&v, "half-rest"));
    CHECK_U64(v.last_src->safe_offset, strlen(before));

    env_restart(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    append_raw(v.log, TS " stdout F  line ends\n" TS " stdout F method=GET path=/ok\n");
    pump(&v);
    CHECK(!has_message(&v, "  at one"));
    CHECK_U64((uint64_t)count_message(&v, "before"), 1);
    CHECK(has_message(&v, "pending line ends"));
    CHECK_U64(v.last_src->safe_offset, v.last_src->read_offset);
    env_done(&v);
}

static void blocked_last_fragment(bool restart)
{
    env v;
    env_init(&v);
    v.track = true;
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    append_raw(v.log, TS " stdout F " TS " ERROR boom\n"
                      TS " stderr P progress\n"
                      TS " stdout F   at one\n"
                      TS " stdout F method=GET path=/ok\n"
                      TS " stdout P tail\n");
    env_open(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK_STR(v.msg[0], TS " ERROR boom\n  at one");

    // At EOF the earlier stderr fragment fits. Its end is inside the trace.
    v.room = 3;
    char next[400];
    next_instance(&v, next, sizeof(next));
    append_lines(next, "next", 1, 1);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK_STR(v.msg[2], "progress");
    CHECK_U64(v.last_src->safe_offset, 0);
    if (restart) {
        env_restart(&v, false);
        watcher_set_multiline(v.w, rule_of, &r);
    } else {
        mono_advance(r.flush_timeout_ms + 1);
    }
    v.room = 0;
    pump(&v);
    CHECK(!has_message(&v, "  at one"));
    CHECK_U64((uint64_t)count_message(&v, "tail"), 1);
    CHECK_U64((uint64_t)count_message(&v, "next-1"), 1);
    env_done(&v);
}

static void test_a_blocked_last_fragment_keeps_the_trace_whole(void)
{
    blocked_last_fragment(true);
    blocked_last_fragment(false);
}

static void test_a_later_fragment_does_not_extend_an_overlap(void)
{
    env v;
    env_init(&v);
    v.track = true;
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_INDENTED;
    const char *overlap = TS " stdout F boom\n"
                          TS " stderr P half-\n"
                          TS " stdout F   frame\n"
                          TS " stderr F rest\n";
    append_raw(v.log, overlap);
    append_raw(v.log, TS " stdout P next-\n" TS " stdout F line\n");
    env_open(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);
    CHECK(has_message(&v, "boom\n  frame"));
    CHECK(has_message(&v, "half-rest"));
    CHECK_U64(v.last_src->safe_offset, strlen(overlap));
    env_done(&v);
}

static void test_a_late_ack_for_a_trace_before_truncation(void)
{
    env v;
    env_init(&v);
    v.track = true;
    v.hold  = true;
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    append_raw(v.log, TS " stderr F " TS " ERROR boom\n" TS " stderr F     at example.Foo\n");
    env_open(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);
    watcher_checkpoint(v.w);
    CHECK_U64((uint64_t)v.n, 0);
    CHECK(truncate(v.log, 0) == 0);
    uint64_t fresh = append_lines(v.log, "new", 1, 1);
    pump(&v);
    CHECK_U64((uint64_t)v.nheld, 2);
    CHECK_STR(v.msg[0], TS " ERROR boom\n    at example.Foo");
    CHECK_STR(v.msg[1], "new-1");
    if (v.nheld == 2) {
        source_ack(v.held[0].src, v.held[0].seq);
        CHECK_U64(v.last_src->safe_offset, 0);
        source_ack(v.held[1].src, v.held[1].seq);
        CHECK_U64(v.last_src->safe_offset, fresh);
        v.nheld = 0;
    }

    env_restart(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    v.hold = false;
    append_lines(v.log, "new", 2, 4);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "new-1"), 1);
    CHECK_U64((uint64_t)count_message(&v, "new-2"), 1);
    CHECK_U64((uint64_t)count_message(&v, "new-4"), 1);
    env_done(&v);
}

static void blocked_truncation(bool periodic)
{
    env v;
    env_init(&v);
    v.track = true;
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    append_lines(v.log, "old", 1, 3);
    append_raw(v.log, TS " stderr F " TS " ERROR boom\n" TS " stderr F     at example.Foo\n");
    env_open(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    watcher_checkpoint(v.w);

    v.room = v.n;
    CHECK(truncate(v.log, 0) == 0);
    append_lines(v.log, "new", 1, 1);
    pump(&v);
    CHECK(watcher_blocked(v.w));
    CHECK(v.last_src && v.last_src->cut_pending);
    watcher_drain_begin(v.w);
    CHECK(watcher_drain_left(v.w) > 0);
    if (periodic)
        watcher_checkpoint(v.w);
    env_crash(&v, true);
    struct stat st;
    CHECK(stat(v.log, &st) == 0);
    uint64_t offset = UINT64_MAX;
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, 0, v.log, &offset));
    CHECK_U64(offset, 0);
    v.room = 0;
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "new-1"), 1);
    env_done(&v);
}

static void test_a_blocked_truncation_restarts_from_zero(void)
{
    blocked_truncation(false);
    blocked_truncation(true);
}

static void test_a_rotation_after_truncation_keeps_the_new_guard(void)
{
    env v;
    env_init(&v);
    v.track = true;
    multiline_rule r = multiline_rule_defaults();
    r.mode           = ML_AUTO;
    append_raw(v.log, TS " stdout F initial\n" TS " stdout F " TS " ERROR old\n"
                      TS " stdout F   frame before\n");
    env_open(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);
    watcher_checkpoint(v.w);
    CHECK(truncate(v.log, 0) == 0);
    append_raw(v.log, TS " stdout F " TS " ERROR replacement\n" TS " stdout F   frame after\n"
                      TS " stdout F method=GET path=/after\n");
    pump(&v);
    CHECK(has_message(&v, TS " ERROR old\n  frame before"));
    CHECK(has_message(&v, TS " ERROR replacement\n  frame after"));

    // The first checkpoint after the cut now knows this file by its rotated name.
    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    watcher_scan(v.w);
    pump(&v);
    watcher_checkpoint(v.w);
    append_lines(rotated, "late", 1, 1);
    env_crash(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, TS " ERROR replacement\n  frame after"), 1);
    CHECK_U64((uint64_t)count_message(&v, "method=GET path=/after"), 1);
    CHECK_U64((uint64_t)count_message(&v, "late-1"), 1);
    env_done(&v);
}

static void test_a_rotated_files_voice_is_kept(void)
{
    env v;
    env_init(&v);
    v.track = true;

    multiline_rule r   = multiline_rule_defaults();
    r.mode             = ML_AUTO;
    r.flush_timeout_ms = 10000;

    append_lines(v.log, "hello", 1, 1);
    env_open(&v, false);
    watcher_set_multiline(v.w, rule_of, &r);
    pump(&v);
    watcher_checkpoint(v.w);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(v.log, "next", 1, 1);
    watcher_scan(v.w);
    FILE *f = fopen(rotated, "ae");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, TS " stdout F Error: boom\n" TS " stdout F     at f (/app/x.js:1:1)\n" TS
                      " stdout F 2026-12-11T10:00:01.000Z info: request failed\n");
        fclose(f);
    }
    pump(&v);
    watcher_checkpoint(v.w);

    struct stat st;
    uint8_t     lock[2] = { 0, 0 };
    uint64_t    at[2]   = { 0, 0 };
    CHECK(stat(rotated, &st) == 0);
    CHECK(checkpoint_voices(v.cp, st.st_dev, st.st_ino, 0, lock, at));
    CHECK(lock[0] != 0);
    env_done(&v);
}

static void test_a_late_line_is_asked_for_too(void)
{
    env v;
    env_init(&v);
    v.track = true;
    v.hold  = true;

    append_lines(v.log, "a", 1, 3);
    env_open(&v, false);
    g_stalls = 0;
    watcher_set_stall(v.w, count_stall, nullptr);
    pump(&v);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(v.log, "b", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)g_stalls, 1);
    pump(&v);
    CHECK_U64((uint64_t)g_stalls, 1);

    append_lines(rotated, "late", 1, 1);
    pump(&v);
    CHECK(has_message(&v, "late-1"));
    CHECK_U64((uint64_t)g_stalls, 2);

    ack_held(&v);
    pump(&v);
    CHECK(has_message(&v, "b-3"));
    env_done(&v);
}

static void test_what_a_request_left_behind_is_asked_for_too(void)
{
    env v;
    env_init(&v);
    v.track = true;
    v.hold  = true;

    append_lines(v.log, "a", 1, 6);
    env_open(&v, false);
    g_stalls = 0;
    watcher_set_stall(v.w, count_stall, nullptr);
    pump(&v);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(v.log, "b", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)g_stalls, 1);

    ack_first(&v, 2);
    pump(&v);
    CHECK_U64((uint64_t)g_stalls, 2);
    CHECK(!has_message(&v, "b-1"));
    pump(&v);
    CHECK_U64((uint64_t)g_stalls, 2);

    ack_first(&v, 3);
    pump(&v);
    CHECK_U64((uint64_t)g_stalls, 3);
    CHECK(!has_message(&v, "b-1"));

    ack_held(&v);
    pump(&v);
    CHECK(has_message(&v, "b-3"));
    CHECK_U64((uint64_t)g_stalls, 3);
    env_done(&v);
}

static void told_in_its_pass(int idle)
{
    env v;
    env_init(&v);
    v.track = true;
    v.hold  = true;

    append_lines(v.log, "a", 1, 3);
    env_open(&v, false);
    watcher_set_stall(v.w, count_stall, nullptr);
    pump(&v);
    char next[400];
    next_instance(&v, next, sizeof(next));
    append_lines(next, "b", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    for (int i = 0; i < idle; i++)
        (void)watcher_work(v.w);
    append_lines(v.log, "a", 4, 4);
    loop_run_once(v.loop, 50);
    g_stalls = 0;
    while (watcher_work(v.w))
        ;
    CHECK(has_message(&v, "a-4"));
    CHECK_U64((uint64_t)g_stalls, 1);
    env_done(&v);
}

static void test_the_sinks_are_told_in_the_pass_that_spends_the_file(void)
{
    told_in_its_pass(0);
    told_in_its_pass(1);
}

static void test_an_earlier_instance_that_cannot_be_read_holds_nobody(void)
{
    env v;
    env_init(&v);
    v.track = true;

    append_lines(v.log, "a", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(v.last_src != nullptr);
    if (!v.last_src) {
        env_done(&v);
        return;
    }

    int dir = open(v.pods, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dir >= 0 && dup2(dir, v.last_src->fd) == v.last_src->fd);
    close(dir);
    append_lines(v.log, "a", 4, 5);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);

    char next[400];
    next_instance(&v, next, sizeof(next));
    append_lines(next, "b", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK(has_message(&v, "b-3"));
    CHECK_U64((uint64_t)v.n, 6);
    env_done(&v);
}

static void test_dirread_lists_every_entry_once(void)
{
    enum { FILES = 200 };
    char root[] = "/tmp/logagent-test-dirread-XXXXXX";
    CHECK(mkdtemp(root) != nullptr);
    char path[PATH_MAX];
    for (int i = 0; i < FILES; i++) {
        snprintf(path, sizeof(path),
                 "%s/%03d-a-name-as-long-as-a-pod-directorys-namespace_pod_uid", root, i);
        int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
        CHECK(fd >= 0);
        if (fd >= 0)
            close(fd);
    }
    snprintf(path, sizeof(path), "%s/sub", root);
    CHECK(mkdir(path, 0755) == 0);

    dirread d;
    CHECK(dirread_open(&d, root));
    bool          seen[FILES] = { false };
    int           files = 0, dots = 0, subs = 0, other = 0;
    const char   *name;
    unsigned char type;
    while ((name = dirread_next(&d, &type)) != nullptr) {
        int i;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
            dots++;
            CHECK(type == DT_DIR);
        } else if (strcmp(name, "sub") == 0) {
            subs++;
            CHECK(type == DT_DIR);
        } else if (sscanf(name, "%3d-", &i) == 1 && i >= 0 && i < FILES && !seen[i]) {
            seen[i] = true;
            files++;
            CHECK(type == DT_REG);
        } else {
            other++;
        }
    }
    CHECK_U64((uint64_t)files, FILES);
    CHECK_U64((uint64_t)dots, 2);
    CHECK_U64((uint64_t)subs, 1);
    CHECK_U64((uint64_t)other, 0);
    CHECK_U64((uint64_t)d.error, 0);
    CHECK(dirread_next(&d, nullptr) == nullptr);
    CHECK_U64((uint64_t)d.error, 0);
    dirread_close(&d);
    CHECK_U64((uint64_t)d.fd, (uint64_t)-1);

    for (int i = 0; i < FILES; i++) {
        snprintf(path, sizeof(path),
                 "%s/%03d-a-name-as-long-as-a-pod-directorys-namespace_pod_uid", root, i);
        unlink(path);
    }
    snprintf(path, sizeof(path), "%s/sub", root);
    rmdir(path);
    rmdir(root);
}

static void test_dirread_failures_say_why(void)
{
    char root[] = "/tmp/logagent-test-dirread-XXXXXX";
    CHECK(mkdtemp(root) != nullptr);
    char path[PATH_MAX];
    dirread d;

    snprintf(path, sizeof(path), "%s/absent", root);
    CHECK(!dirread_open(&d, path));
    CHECK_U64((uint64_t)errno, ENOENT);

    snprintf(path, sizeof(path), "%s/file", root);
    int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    CHECK(fd >= 0);
    if (fd >= 0)
        close(fd);
    CHECK(!dirread_open(&d, path));
    CHECK_U64((uint64_t)errno, ENOTDIR);
    unlink(path);

    snprintf(path, sizeof(path), "%s/gone", root);
    CHECK(mkdir(path, 0755) == 0);
    CHECK(dirread_open(&d, path));
    CHECK(rmdir(path) == 0);
    CHECK(dirread_next(&d, nullptr) == nullptr);
    CHECK_U64((uint64_t)d.error, ENOENT);
    CHECK(dirread_next(&d, nullptr) == nullptr);
    CHECK_U64((uint64_t)d.error, ENOENT);
    dirread_close(&d);

    CHECK(dirread_open(&d, root));
    CHECK(close(d.fd) == 0);
    CHECK(dirread_next(&d, nullptr) == nullptr);
    CHECK_U64((uint64_t)d.error, EBADF);
    d.fd = -1;
    dirread_close(&d);
    rmdir(root);
}

static constexpr uint64_t ENDED_S = 1787302805;

static struct {
    bool            ended;
    uint64_t        instance;
    pod_end_known   known;
    pod_termination end;
    uint32_t        gen;
} g_pods;

static bool pods_known(void *ud, const pod_identity *id)
{
    (void)ud;
    (void)id;
    return true;
}

static const char *pods_none(void *ud, const pod_identity *id, const char *key)
{
    (void)ud;
    (void)id;
    (void)key;
    return nullptr;
}

static uint32_t pods_generation(void *ud)
{
    (void)ud;
    return g_pods.gen;
}

static bool pods_finished(void *ud, const pod_identity *id, uint64_t instance)
{
    (void)ud;
    (void)id;
    return g_pods.ended && instance != POD_INSTANCE_UNKNOWN && instance <= g_pods.instance;
}

static pod_end_known pods_terminated(void *ud, const pod_identity *id, uint64_t instance,
                                     pod_termination *out)
{
    (void)ud;
    (void)id;
    if (instance != g_pods.instance)
        return POD_END_NEVER;
    if (g_pods.known == POD_END_KNOWN)
        *out = g_pods.end;
    return g_pods.known;
}

static const pod_meta g_meta = {
    .known      = pods_known,
    .label      = pods_none,
    .annotation = pods_none,
    .generation = pods_generation,
    .finished   = pods_finished,
    .terminated = pods_terminated,
};

static const pod_meta *pods_meta(void)
{
    return &g_meta;
}

static void pods_say(bool ended, pod_end_known known, int exit_code, int sig, const char *reason)
{
    g_pods.ended = ended;
    g_pods.known = known;
    g_pods.end   = (pod_termination){ .exit_code = exit_code, .signal = sig, .finished_s = ENDED_S };
    str_copy(g_pods.end.reason, sizeof(g_pods.end.reason), reason);
    g_pods.gen++;
}

static void pods_reset(void)
{
    uint32_t gen = g_pods.gen + 1;
    memset(&g_pods, 0, sizeof(g_pods));
    g_pods.gen = gen;
}

static uint64_t ends_said(void)
{
    return rendered_total("logagent_termination_records_total");
}

static uint64_t ends_unknown(void)
{
    return rendered_total("logagent_termination_records_unknown_total");
}

static void test_an_ended_instance_is_said_at_its_logs_end(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.ends      = true;
    v.linger_ms = 300;
    pods_reset();
    uint64_t said = ends_said();

    uint64_t size = append_lines(v.log, "line", 1, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK_U64((uint64_t)v.made, 0);

    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_STR(v.msg[2], "container terminated: OOMKilled (exit code 137, restart 0)");
    CHECK_STR(v.made_fields,
              "event=container_terminated,reason=OOMKilled,exit_code=137,restart_count=0");
    CHECK(v.made_severity == LOG_SEV_ERROR);
    CHECK(v.made_stream == LOG_STREAM_STDERR);
    CHECK_U64(v.made_ts, ENDED_S * UINT64_C(1000000000) + 999999999);
    CHECK_U64(v.made_end, size + 1);
    CHECK_U64(v.made_safe, size);

    mono_advance(400);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_U64(watcher_source_count(v.w), 0);
    CHECK_U64(ends_said() - said, 1);

    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    env_done(&v);
}

static void test_an_end_says_what_the_status_does(void)
{
    env v;
    env_init(&v);
    v.track = true;
    v.ends  = true;
    pods_reset();

    append_lines(v.log, "line", 1, 1);
    env_open(&v, false);
    pump(&v);
    pods_say(true, POD_END_KNOWN, 0, 0, "");
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_STR(v.msg[1], "container terminated (exit code 0, restart 0)");
    CHECK_STR(v.made_fields, "event=container_terminated,exit_code=0,restart_count=0");
    CHECK(v.made_severity == LOG_SEV_INFO);
    CHECK(v.made_stream == LOG_STREAM_STDOUT);
    env_done(&v);

    env_init(&v);
    v.track = true;
    v.ends  = true;
    pods_reset();
    append_lines(v.log, "line", 1, 1);
    env_open(&v, false);
    pump(&v);
    pods_say(true, POD_END_KNOWN, 143, 15, "Error");
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_STR(v.msg[1], "container terminated: Error (exit code 143, signal 15, restart 0)");
    CHECK_STR(v.made_fields,
              "event=container_terminated,reason=Error,exit_code=143,signal=15,restart_count=0");
    CHECK(v.made_severity == LOG_SEV_ERROR);
    env_done(&v);
}

static void test_an_end_is_owed_across_a_restart(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.ends      = true;
    v.linger_ms = 300;
    pods_reset();

    append_lines(v.log, "line", 1, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    v.hold = true;
    pods_say(true, POD_END_KNOWN, 1, 0, "Error");
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_U64((uint64_t)v.nheld, 1);
    v.nheld = 0;
    v.hold  = false;
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 2);
    CHECK_U64((uint64_t)v.n, 4);
    CHECK_STR(v.msg[3], "container terminated: Error (exit code 1, restart 0)");

    mono_advance(400);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 0);
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 2);
    env_done(&v);

    env_init(&v);
    v.track = true;
    v.ends  = true;
    pods_reset();
    append_lines(v.log, "line", 1, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    watcher_checkpoint(v.w);
    env_crash(&v, false);
    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_STR(v.msg[2], "container terminated: OOMKilled (exit code 137, restart 0)");
    env_done(&v);
}

static void test_no_end_is_said_unasked(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.meta      = true;
    v.linger_ms = 300;
    pods_reset();

    append_lines(v.log, "line", 1, 2);
    env_open(&v, false);
    pump(&v);
    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    pump(&v);
    mono_advance(400);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK_U64((uint64_t)v.made, 0);
    CHECK_U64(watcher_source_count(v.w), 0);
    watcher_checkpoint(v.w);
    char        ends[300];
    struct stat st;
    snprintf(ends, sizeof(ends), "%s.ends", v.positions);
    CHECK(stat(ends, &st) != 0);

    v.ends = true;
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK_U64((uint64_t)v.made, 0);
    env_done(&v);

    env_init(&v);
    v.track = true;
    v.ends  = true;
    pods_reset();
    append_lines(v.log, "line", 1, 2);
    env_open(&v, false);
    pump(&v);
    watcher_checkpoint(v.w);
    snprintf(ends, sizeof(ends), "%s.ends", v.positions);
    CHECK(stat(ends, &st) == 0);
    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    v.ends = false;
    v.meta = true;
    env_crash(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    CHECK_U64(watcher_source_count(v.w), 0);
    v.ends = true;
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    CHECK_U64((uint64_t)v.n, 2);
    env_done(&v);
}

static void test_a_reload_turns_ends_on_and_off(void)
{
    env v;
    env_init(&v);
    v.track = true;
    v.meta  = true;
    pods_reset();

    append_lines(v.log, "line", 1, 2);
    env_open(&v, false);
    pump(&v);
    watcher_config cfg = env_cfg(&v, false);
    cfg.termination_records = true;
    cfg.end_wait_ms         = 60000;
    watcher_reconfigure(v.w, &cfg);
    pods_say(true, POD_END_KNOWN, 2, 0, "Error");
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    env_done(&v);

    env_init(&v);
    v.track = true;
    v.ends  = true;
    pods_reset();
    append_lines(v.log, "line", 1, 2);
    env_open(&v, false);
    pump(&v);
    cfg                     = env_cfg(&v, false);
    cfg.termination_records = false;
    watcher_reconfigure(v.w, &cfg);
    pods_say(true, POD_END_KNOWN, 2, 0, "Error");
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    env_done(&v);

    env_init(&v);
    v.track = true;
    v.ends  = true;
    pods_reset();
    append_lines(v.log, "line", 1, 2);
    env_open(&v, false);
    pump(&v);
    v.hold = true;
    pods_say(true, POD_END_KNOWN, 2, 0, "Error");
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    cfg                     = env_cfg(&v, false);
    cfg.termination_records = false;
    watcher_reconfigure(v.w, &cfg);
    watcher_checkpoint(v.w);
    v.nheld = 0;
    v.hold  = false;
    env_crash(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    env_done(&v);
}

static void test_an_end_waits_for_the_status_and_not_for_ever(void)
{
    env v;
    env_init(&v);
    v.track       = true;
    v.ends        = true;
    v.linger_ms   = 300;
    v.end_wait_ms = 5000;
    pods_reset();
    uint64_t unknown = ends_unknown();

    append_lines(v.log, "line", 1, 2);
    env_open(&v, false);
    pump(&v);
    source *src = v.last_src;
    CHECK(src != nullptr);
    if (!src) {
        env_done(&v);
        return;
    }

    pods_say(true, POD_END_NOT_YET, 0, 0, "");
    pump(&v);
    mono_advance(400);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    CHECK_U64(watcher_source_count(v.w), 1);
    CHECK(src->fd < 0);
    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    mono_advance(400);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 0);
    CHECK_U64(ends_unknown() - unknown, 0);
    env_done(&v);

    env_init(&v);
    v.track       = true;
    v.ends        = true;
    v.linger_ms   = 300;
    v.end_wait_ms = 5000;
    pods_reset();
    append_lines(v.log, "line", 1, 2);
    env_open(&v, false);
    pump(&v);
    pods_say(true, POD_END_NOT_YET, 0, 0, "");
    pump(&v);
    mono_advance(4000);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 1);
    CHECK_U64(ends_unknown() - unknown, 0);
    mono_advance(1100);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    CHECK_U64(ends_unknown() - unknown, 1);
    mono_advance(400);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 0);
    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    env_done(&v);

    env_init(&v);
    v.track       = true;
    v.ends        = true;
    v.linger_ms   = 300;
    v.end_wait_ms = 5000;
    pods_reset();
    append_lines(v.log, "line", 1, 2);
    env_open(&v, false);
    pump(&v);
    pods_say(true, POD_END_NEVER, 0, 0, "");
    pump(&v);
    CHECK_U64(ends_unknown() - unknown, 2);
    mono_advance(400);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    CHECK_U64(watcher_source_count(v.w), 0);
    env_done(&v);
}

static void test_the_next_instance_does_not_wait_for_an_end(void)
{
    env v;
    env_init(&v);
    v.track       = true;
    v.ends        = true;
    v.linger_ms   = 300;
    v.end_wait_ms = 5000;
    pods_reset();

    append_lines(v.log, "old", 1, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    char next[400];
    snprintf(next, sizeof(next), "%.*s1.log", (int)(strlen(v.log) - strlen("0.log")), v.log);
    append_lines(next, "new", 1, 2);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 4);
    CHECK(has_message(&v, "new-2"));
    CHECK_U64((uint64_t)v.made, 0);

    pods_say(false, POD_END_KNOWN, 1, 0, "Error");
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_STR(v.msg[4], "container terminated: Error (exit code 1, restart 0)");
    append_lines(next, "new", 3, 3);
    pump(&v);
    CHECK(has_message(&v, "new-3"));
    CHECK_U64((uint64_t)v.made, 1);
    env_done(&v);
}

static void test_an_end_a_full_sink_refused_is_offered_again(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.ends      = true;
    v.linger_ms = 300;
    pods_reset();

    append_lines(v.log, "line", 1, 2);
    env_open(&v, false);
    pump(&v);
    v.room = 2;
    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    pump(&v);
    mono_advance(400);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    CHECK_U64(watcher_source_count(v.w), 1);
    v.room = 0;
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_U64((uint64_t)v.n, 3);
    env_done(&v);
}

static void test_an_end_follows_a_last_line_with_no_newline(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.ends      = true;
    v.linger_ms = 300;
    pods_reset();

    append_lines(v.log, "line", 1, 2);
    append_raw(v.log, TS " stdout F cut off in the mid");
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    source *src = v.last_src;

    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    mono_advance(400);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 4);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_STR(v.msg[2], "cut off in the mid");
    CHECK_STR(v.msg[3], "container terminated: OOMKilled (exit code 137, restart 0)");
    CHECK(src != nullptr);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 0);
    env_done(&v);
}

static void test_a_deleted_log_still_says_its_end(void)
{
    env v;
    env_init(&v);
    v.track       = true;
    v.ends        = true;
    v.linger_ms   = 300;
    v.end_wait_ms = 5000;
    pods_reset();

    append_lines(v.log, "line", 1, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK(unlink(v.log) == 0);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    pods_say(true, POD_END_KNOWN, 143, 15, "Error");
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK_STR(v.msg[2], "container terminated: Error (exit code 143, signal 15, restart 0)");
    mono_advance(400);
    pump(&v);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 0);
    env_done(&v);

    env_init(&v);
    v.track       = true;
    v.ends        = true;
    v.linger_ms   = 300;
    v.end_wait_ms = 5000;
    pods_reset();
    uint64_t unknown = ends_unknown();
    append_lines(v.log, "line", 1, 2);
    env_open(&v, false);
    pump(&v);
    source *src = v.last_src;
    pods_say(true, POD_END_NOT_YET, 0, 0, "");
    pump(&v);
    mono_advance(400);
    pump(&v);
    CHECK(src != nullptr && src->fd < 0);
    CHECK(unlink(v.log) == 0);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 1);
    CHECK_U64((uint64_t)v.made, 0);
    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_STR(v.msg[2], "container terminated: OOMKilled (exit code 137, restart 0)");
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 0);
    CHECK_U64(ends_unknown() - unknown, 0);
    env_done(&v);
}

static void touch_by(const char *path, long by)
{
    struct stat st;
    CHECK(stat(path, &st) == 0);
    struct timespec at[2] = { st.st_atim, st.st_mtim };
    at[1].tv_sec += by;
    CHECK(utimensat(AT_FDCWD, path, at, 0) == 0);
}

static void test_an_empty_log_found_ended_says_its_end(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.ends      = true;
    v.linger_ms = 300;
    pods_reset();

    append_raw(v.log, "");
    touch_by(v.log, -3600);
    pods_say(true, POD_END_KNOWN, 0, 0, "Completed");
    env_open(&v, false);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    CHECK_U64(watcher_source_count(v.w), 0);
    env_restart(&v, false);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    CHECK_U64(watcher_source_count(v.w), 0);

    char next[400];
    snprintf(next, sizeof(next), "%.*s1.log", (int)(strlen(v.log) - strlen("0.log")), v.log);
    g_pods.instance = 1;
    pods_say(true, POD_END_KNOWN, 128, 0, "StartError");
    append_raw(next, "");
    touch_by(next, 2);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_U64((uint64_t)v.n, 1);
    CHECK_STR(v.msg[0], "container terminated: StartError (exit code 128, restart 1)");
    mono_advance(400);
    pump(&v);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 0);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    env_restart(&v, false);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);

    watcher_checkpoint(v.w);
    watcher_free(v.w);
    checkpoint_close(v.cp);
    char third[400];
    snprintf(third, sizeof(third), "%.*s2.log", (int)(strlen(v.log) - strlen("0.log")), v.log);
    g_pods.instance = 2;
    pods_say(true, POD_END_KNOWN, 128, 0, "StartError");
    append_raw(third, "");
    touch_by(third, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 2);
    CHECK_STR(v.msg[1], "container terminated: StartError (exit code 128, restart 2)");
    env_done(&v);

    env_init(&v);
    v.track     = true;
    v.ends      = true;
    v.linger_ms = 300;
    pods_reset();
    append_lines(v.log, "line", 1, 1);
    env_open(&v, false);
    pump(&v);
    watcher_checkpoint(v.w);
    v.ends = false;
    env_restart(&v, false);
    pump(&v);
    snprintf(next, sizeof(next), "%.*s1.log", (int)(strlen(v.log) - strlen("0.log")), v.log);
    g_pods.instance = 1;
    pods_say(true, POD_END_KNOWN, 128, 0, "StartError");
    append_raw(next, "");
    watcher_scan(v.w);
    pump(&v);
    touch_by(next, -2);
    v.ends = true;
    env_restart(&v, false);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    env_done(&v);
}

static void test_no_end_ahead_of_what_a_failed_read_left(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.ends      = true;
    v.linger_ms = 300;
    pods_reset();

    append_lines(v.log, "old", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    source *src = v.last_src;
    CHECK(src != nullptr);
    if (!src) {
        env_done(&v);
        return;
    }
    append_lines(v.log, "late", 1, 3);
    int wfd = open(v.log, O_WRONLY | O_CLOEXEC);
    CHECK(wfd >= 0 && dup2(wfd, src->fd) == src->fd);
    close(wfd);
    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    pass(&v);
    pump(&v);
    CHECK(src->read_failed);
    CHECK_U64((uint64_t)v.made, 0);
    mono_advance(400);
    pump(&v);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 7);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK(has_message(&v, "late-3"));
    CHECK_STR(v.msg[6], "container terminated: OOMKilled (exit code 137, restart 0)");
    env_done(&v);
}

static int ends_listed(const env *v)
{
    char ends[160];
    snprintf(ends, sizeof(ends), "%s.ends", v->positions);
    FILE *f = fopen(ends, "re");
    if (!f)
        return -1;
    char               line[128];
    int                n = 0;
    unsigned long long a, b, c;
    while (fgets(line, sizeof(line), f))
        n += sscanf(line, "%llu %llu %llu", &a, &b, &c) == 3;
    fclose(f);
    return n;
}

static void test_a_position_under_a_rotated_name_owes_no_end(void)
{
    env v;
    env_init(&v);
    v.track = true;
    v.ends  = true;
    pods_reset();

    append_lines(v.log, "old", 1, 2);
    env_open(&v, false);
    pump(&v);
    watcher_checkpoint(v.w);
    CHECK_U64((uint64_t)ends_listed(&v), 1);
    watcher_free(v.w);
    checkpoint_close(v.cp);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    v.cp = checkpoint_open(v.positions);
    CHECK(v.cp != nullptr);
    if (v.cp) {
        checkpoint_gc(v.cp, nullptr);
        checkpoint_flush(v.cp);
        CHECK_U64((uint64_t)ends_listed(&v), 0);
        checkpoint_close(v.cp);
    }
    env_open(&v, false);
    env_done(&v);
}

static void test_previous_exit_on_a_reused_log(void)
{
    env v;
    env_init(&v);
    v.track = v.ends = true;
    v.linger_ms = 300;
    pods_reset();
    uint64_t said = ends_said();

    // A restarted sidecar still writes 0.log. The status for instance
    // zero describes its previous process, which exited at 09:00:05.
    const char *fresh = "2026-08-21T09:00:06.000000000Z stdout F live\n";
    append_raw(v.log, fresh);
    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    g_pods.end.previous = true;
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    CHECK(has_message(&v, "live"));
    mono_advance(400);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 1);
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    CHECK_U64((uint64_t)v.n, 1);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-090007", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_raw(v.log, "2026-08-21T09:00:07.500000000Z stdout P left\n");
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);
    append_raw(v.log, "2026-08-21T09:00:07.900000000Z stdout F right\n");
    pump(&v);
    CHECK(has_message(&v, "leftright"));
    CHECK_U64(ends_said() - said, 0);

    // The second containing the final line is a valid finish time.
    pods_say(true, POD_END_KNOWN, 0, 0, "Completed");
    g_pods.end.finished_s = ENDED_S + 2;
    g_pods.end.previous = true;
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(has_message(&v, "container terminated: Completed (exit code 0, restart 0)"));
    CHECK_U64(v.made_ts, (ENDED_S + 3) * UINT64_C(1000000000) - 1);
    mono_advance(400);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_U64((uint64_t)v.n, 3);
    env_done(&v);
}

static void test_reused_log_lifetime(void)
{
    env v;
    for (unsigned emit = 0; emit < 2; emit++) {
        env_init(&v);
        v.meta = v.track = true;
        v.ends = emit != 0;
        v.linger_ms = 300;
        pods_reset();
        append_raw(v.log, "2026-08-21T09:00:06.000000000Z stdout P left\n");
        env_open(&v, false);
        pump(&v);
        pods_say(true, POD_END_KNOWN, 1, 0, "Error");
        g_pods.end.previous = true;
        watcher_scan(v.w);
        pump(&v);
        mono_advance(400);
        pump(&v);
        CHECK_U64((uint64_t)v.n, 0);
        CHECK_U64(watcher_source_count(v.w), 1);
        append_raw(v.log, "2026-08-21T09:00:06.100000000Z stdout F right\n");
        pump(&v);
        CHECK(has_message(&v, "leftright"));
        CHECK(unlink(v.log) == 0);
        watcher_scan(v.w);
        pump(&v);
        CHECK_U64((uint64_t)v.made, 0);
        CHECK_U64((uint64_t)v.n, 1);
        env_done(&v);
    }

    env_init(&v);
    v.track = v.ends = true;
    pods_reset();
    append_raw(v.log, "");
    uint64_t birth = path_birth_ns(v.log) / UINT64_C(1000000000);
    if (birth > 1) {
        pods_say(true, POD_END_KNOWN, 1, 0, "Error");
        g_pods.end.previous = true;
        g_pods.end.finished_s = birth - 1;
    }
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    // A current exit still applies to an empty file, even if the
    // runtime creates the file after the container stops.
    pods_say(true, POD_END_KNOWN, 1, 0, "Error");
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    env_done(&v);
}

static void test_a_rotated_log_says_no_end(void)
{
    env v;
    env_init(&v);
    v.track     = true;
    v.ends      = true;
    v.linger_ms = 300;
    pods_reset();

    append_lines(v.log, "old", 1, 2);
    env_open(&v, false);
    pump(&v);
    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(v.log, "new", 1, 2);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 4);

    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    pump(&v);
    mono_advance(400);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_U64((uint64_t)v.n, 5);
    CHECK_STR(v.msg[4], "container terminated: OOMKilled (exit code 137, restart 0)");
    CHECK(v.last_src != nullptr && v.made_src_live);
    env_done(&v);
}

static uint64_t cause_now(const char *family, const char *cause)
{
    return metric_get(
        metrics_series(metrics_define(family, METRIC_COUNTER, "", "cause"), cause));
}

static void test_a_refusal_is_counted_under_its_cause(void)
{
    env v;
    env_init(&v);
    append_lines(v.log, "app", 1, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    char locked[320], rotated[352], shut_dir[320], shut[352];
    make_log(&v, "locked", locked, sizeof(locked));
    append_lines(locked, "locked", 1, 3);
    snprintf(rotated, sizeof(rotated), "%s.20260821-130000", locked);
    append_lines(rotated, "rotated", 1, 3);
    snprintf(shut_dir, sizeof(shut_dir), "%s/default_web-1_" UID "/shut", v.pods);
    make_log(&v, "shut", shut, sizeof(shut));
    append_lines(shut, "shut", 1, 3);

    const uint64_t open_permission = cause_now("logagent_file_open_errors_total", "permission");
    const uint64_t open_all        = rendered_total("logagent_file_open_errors_total");
    const uint64_t dir_permission  = cause_now("logagent_dir_read_errors_total", "permission");
    const uint64_t dir_all         = rendered_total("logagent_dir_read_errors_total");

    CHECK(chmod(v.root, 0o755) == 0 && chmod(locked, 0) == 0 && chmod(shut_dir, 0) == 0);
    CHECK(chmod(rotated, 0) == 0);
    give_up_rights();
    watcher_scan(v.w);
    take_rights_back();

    CHECK_U64(cause_now("logagent_file_open_errors_total", "permission") - open_permission, 2);
    CHECK_U64(rendered_total("logagent_file_open_errors_total") - open_all, 2);
    CHECK_U64(cause_now("logagent_dir_read_errors_total", "permission") - dir_permission, 1);
    CHECK_U64(rendered_total("logagent_dir_read_errors_total") - dir_all, 1);

    CHECK(chmod(locked, 0o644) == 0 && chmod(shut_dir, 0o755) == 0 && chmod(rotated, 0o644) == 0);
    v.n = 0;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 9);
    CHECK(has_message(&v, "locked-1") && has_message(&v, "shut-3") && has_message(&v, "rotated-2"));
    CHECK_U64(rendered_total("logagent_file_open_errors_total") - open_all, 2);
    CHECK_U64(rendered_total("logagent_dir_read_errors_total") - dir_all, 1);

    const uint64_t dir_missing = cause_now("logagent_dir_read_errors_total", "missing");
    char           away[160];
    snprintf(away, sizeof(away), "%s/away", v.root);
    CHECK(rename(v.pods, away) == 0);
    watcher_scan(v.w);
    CHECK_U64(cause_now("logagent_dir_read_errors_total", "missing") - dir_missing, 1);
    CHECK_U64(rendered_total("logagent_dir_read_errors_total") - dir_all, 2);
    CHECK(rename(away, v.pods) == 0);
    env_done(&v);
}

static void test_a_compressed_copy_refused_is_counted_under_its_cause(void)
{
    env v;
    env_init(&v);
    v.track = true;
    append_lines(v.log, "old", 1, 5);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 5);
    watcher_checkpoint(v.w);

    char rotated[400], gz[420];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    snprintf(gz, sizeof(gz), "%s.gz", rotated);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(rotated, "late", 1, 3);
    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);
    compress_away(rotated);
    pump(&v);
    watcher_checkpoint(v.w);

    v.hold = false;
    watcher_free(v.w);
    checkpoint_close(v.cp);
    v.nheld = 0;
    v.cp    = checkpoint_open(v.positions);
    CHECK(v.cp != nullptr);
    checkpoint_gc(v.cp, v.pods);
    checkpoint_owe_later_copies(v.cp);
    const uint64_t permission = cause_now("logagent_file_open_errors_total", "permission");
    const uint64_t all        = rendered_total("logagent_file_open_errors_total");
    CHECK(chmod(v.root, 0o755) == 0 && chmod(gz, 0) == 0);
    give_up_rights();
    watcher_config cfg = env_cfg(&v, false);
    v.w                = watcher_new(v.loop, &cfg, v.cp, collect, &v);
    take_rights_back();
    CHECK(v.w != nullptr);
    pump(&v);
    CHECK_U64(cause_now("logagent_file_open_errors_total", "permission") - permission, 1);
    CHECK_U64(rendered_total("logagent_file_open_errors_total") - all, 1);
    CHECK_U64((uint64_t)count_message(&v, "late-3"), 1);

    CHECK(chmod(gz, 0o644) == 0);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "late-3"), 2);
    CHECK_U64(rendered_total("logagent_file_open_errors_total") - all, 1);
    env_done(&v);
}

static void test_a_refused_watch_is_counted_under_its_cause(void)
{
    static const struct {
        int         err;
        const char *cause;
    } REFUSAL[] = { { ENOSPC, "limit" },
                    { ENOMEM, "memory" },
                    { EACCES, "permission" },
                    { EPERM, "permission" },
                    { EINVAL, "other" },
                    { ENOENT, nullptr } };
    env v;
    env_init(&v);
    append_lines(v.log, "app", 1, 1);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);

    for (size_t i = 0; i < sizeof(REFUSAL) / sizeof(REFUSAL[0]); i++) {
        char container[16], log[320], want[24];
        snprintf(container, sizeof(container), "late-%zu", i);
        make_log(&v, container, log, sizeof(log));
        append_lines(log, container, 1, 2);

        const char    *cause = REFUSAL[i].cause;
        const uint64_t its   = cause ? cause_now("logagent_watch_errors_total", cause) : 0;
        const uint64_t all   = rendered_total("logagent_watch_errors_total");
        watches_refused_with = REFUSAL[i].err;
        v.n                  = 0;
        watcher_scan(v.w);
        pump(&v);
        watches_refused_with = 0;

        const uint64_t counted = rendered_total("logagent_watch_errors_total") - all;
        if (cause) {
            CHECK(counted >= 1);
            CHECK_U64(cause_now("logagent_watch_errors_total", cause) - its, counted);
        } else {
            CHECK_U64(counted, 0);
        }
        CHECK_U64((uint64_t)v.n, 2);
        snprintf(want, sizeof(want), "%s-2", container);
        CHECK(has_message(&v, want));
    }
    env_done(&v);
}

static uint64_t state_now(const char *family, const char *cause)
{
    return metric_get(metrics_series(
        metrics_define(family, METRIC_GAUGE, "", cause ? "cause" : nullptr), cause));
}

static void scan_as_nobody(env *v)
{
    give_up_rights();
    watcher_scan(v->w);
    take_rights_back();
}

static void test_what_a_scan_could_not_open_is_said_until_one_can(void)
{
    env v;
    env_init(&v);
    append_lines(v.log, "app", 1, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK_U64(rendered_total("logagent_files_unreadable"), 0);
    CHECK_U64(rendered_total("logagent_dirs_unreadable"), 0);

    char locked[320], rotated[352], shut_dir[320], shut[352];
    make_log(&v, "locked", locked, sizeof(locked));
    append_lines(locked, "locked", 1, 3);
    snprintf(rotated, sizeof(rotated), "%s.20260821-130000", locked);
    append_lines(rotated, "rotated", 1, 3);
    snprintf(shut_dir, sizeof(shut_dir), "%s/default_web-1_" UID "/shut", v.pods);
    make_log(&v, "shut", shut, sizeof(shut));
    append_lines(shut, "shut", 1, 3);

    const uint64_t opens = rendered_total("logagent_file_open_errors_total");
    const uint64_t lists = rendered_total("logagent_dir_read_errors_total");
    CHECK(chmod(v.root, 0o755) == 0 && chmod(locked, 0) == 0 && chmod(shut_dir, 0) == 0);
    CHECK(chmod(rotated, 0) == 0);
    for (unsigned scan = 1; scan <= 3; scan++) {
        scan_as_nobody(&v);
        CHECK_U64(state_now("logagent_files_unreadable", "permission"), 2);
        CHECK_U64(rendered_total("logagent_files_unreadable"), 2);
        CHECK_U64(state_now("logagent_dirs_unreadable", "permission"), 1);
        CHECK_U64(rendered_total("logagent_dirs_unreadable"), 1);
        CHECK_U64(rendered_total("logagent_file_open_errors_total") - opens, 2 * scan);
        CHECK_U64(rendered_total("logagent_dir_read_errors_total") - lists, scan);
    }

    CHECK(chmod(rotated, 0o644) == 0);
    scan_as_nobody(&v);
    CHECK_U64(state_now("logagent_files_unreadable", "permission"), 1);
    CHECK_U64(state_now("logagent_dirs_unreadable", "permission"), 1);

    CHECK(chmod(locked, 0o644) == 0 && chmod(shut_dir, 0o755) == 0);
    v.n = 0;
    scan_as_nobody(&v);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 9);
    CHECK_U64(rendered_total("logagent_files_unreadable"), 0);
    CHECK_U64(rendered_total("logagent_dirs_unreadable"), 0);

    char away[160];
    snprintf(away, sizeof(away), "%s/away", v.root);
    CHECK(rename(v.pods, away) == 0);
    watcher_scan(v.w);
    CHECK_U64(state_now("logagent_dirs_unreadable", "missing"), 1);
    CHECK_U64(rendered_total("logagent_dirs_unreadable"), 1);
    CHECK_U64(rendered_total("logagent_files_unreadable"), 0);
    CHECK(rename(away, v.pods) == 0);
    watcher_scan(v.w);
    CHECK_U64(rendered_total("logagent_dirs_unreadable"), 0);
    env_done(&v);
}

static void test_watches_a_scan_could_not_set_are_said_until_one_can(void)
{
    env v;
    env_init(&v);
    append_lines(v.log, "app", 1, 1);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 1);
    CHECK_U64(rendered_total("logagent_watches_unset"), 0);

    char late[320];
    make_log(&v, "late", late, sizeof(late));
    append_lines(late, "late", 1, 2);

    uint64_t first = 0;
    for (unsigned scan = 1; scan <= 3; scan++) {
        const uint64_t attempts = rendered_total("logagent_watch_errors_total");
        watches_refused_with    = ENOSPC;
        watcher_scan(v.w);
        watches_refused_with = 0;
        pump(&v);
        const uint64_t unset = state_now("logagent_watches_unset", "limit");
        CHECK(unset >= 1);
        CHECK_U64(rendered_total("logagent_watches_unset"), unset);
        CHECK_U64(rendered_total("logagent_watch_errors_total") - attempts, unset);
        if (scan == 1)
            first = unset;
        else
            CHECK_U64(unset, first);
    }

    watches_refused_with = ENOMEM;
    watcher_scan(v.w);
    watches_refused_with = 0;
    CHECK_U64(state_now("logagent_watches_unset", "limit"), 0);
    CHECK_U64(state_now("logagent_watches_unset", "memory"), first);
    CHECK_U64(rendered_total("logagent_watches_unset"), first);

    watcher_scan(v.w);
    pump(&v);
    CHECK_U64(rendered_total("logagent_watches_unset"), 0);
    CHECK(has_message(&v, "late-2"));
    env_done(&v);
}

static void test_files_past_the_limit_are_said_until_none_is(void)
{
    env v;
    env_init(&v);
    char side[320], third[320];
    make_log(&v, "side", side, sizeof(side));
    make_log(&v, "third", third, sizeof(third));
    append_lines(v.log, "a", 1, 1);
    append_lines(side, "b", 1, 1);
    append_lines(third, "c", 1, 1);

    v.max_open_files = 1;
    env_open(&v, false);
    for (unsigned scan = 1; scan <= 3; scan++) {
        const uint64_t hits = rendered_total("logagent_file_limit_hits_total");
        watcher_scan(v.w);
        CHECK_U64(state_now("logagent_files_over_limit", nullptr), 2);
        CHECK_U64(rendered_total("logagent_file_limit_hits_total") - hits, 2);
    }

    v.max_open_files = 0;
    set_max_open_files(&v, 2);
    watcher_scan(v.w);
    CHECK_U64(state_now("logagent_files_over_limit", nullptr), 1);
    set_max_open_files(&v, 32);
    watcher_scan(v.w);
    CHECK_U64(state_now("logagent_files_over_limit", nullptr), 0);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    env_done(&v);
}

static void test_a_file_whose_read_failed_is_said_until_one_works(void)
{
    env v;
    env_init(&v);
    append_lines(v.log, "old", 1, 3);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    source *src = v.last_src;
    CHECK(src != nullptr);
    if (!src) {
        env_done(&v);
        return;
    }
    watcher_sample_gauges(v.w);
    CHECK_U64(state_now("logagent_files_unreadable", "read"), 0);

    int was = dup(src->fd);
    append_lines(v.log, "late", 1, 3);
    int wfd = open(v.log, O_WRONLY | O_CLOEXEC);
    CHECK(was >= 0 && wfd >= 0 && dup2(wfd, src->fd) == src->fd);
    close(wfd);
    pass(&v);
    pump(&v);
    CHECK(src->read_failed);
    watcher_sample_gauges(v.w);
    CHECK_U64(state_now("logagent_files_unreadable", "read"), 1);
    CHECK_U64(rendered_total("logagent_files_unreadable"), 1);

    watcher_scan(v.w);
    pump(&v);
    CHECK(src->read_failed);
    watcher_sample_gauges(v.w);
    CHECK_U64(state_now("logagent_files_unreadable", "read"), 1);

    CHECK(dup2(was, src->fd) == src->fd);
    close(was);
    watcher_scan(v.w);
    pump(&v);
    CHECK(!src->read_failed);
    CHECK(has_message(&v, "late-3"));
    watcher_sample_gauges(v.w);
    CHECK_U64(rendered_total("logagent_files_unreadable"), 0);
    env_done(&v);
}

static void test_every_cause_is_a_series_from_the_start(void)
{
    metrics_reset();
    env v;
    env_init(&v);
    env_open(&v, false);
    static const char *const OPEN[] = { "permission", "missing",   "descriptors", "no_space",
                                        "read_only",  "memory",    "io",          "other" };
    static const char *const WATCH[]     = { "limit", "memory", "permission", "other" };
    static const char *const ABANDONED[] = { "budget", "read_failed", "undecided", "shutdown" };
    char series[160];
    for (size_t i = 0; i < sizeof(OPEN) / sizeof(OPEN[0]); i++) {
        snprintf(series, sizeof(series), "logagent_file_open_errors_total{cause=\"%s\"} 0\n", OPEN[i]);
        CHECK(rendered_has(series));
        snprintf(series, sizeof(series), "logagent_dir_read_errors_total{cause=\"%s\"} 0\n", OPEN[i]);
        CHECK(rendered_has(series));
        snprintf(series, sizeof(series), "logagent_files_unreadable{cause=\"%s\"} 0\n", OPEN[i]);
        CHECK(rendered_has(series));
        snprintf(series, sizeof(series), "logagent_dirs_unreadable{cause=\"%s\"} 0\n", OPEN[i]);
        CHECK(rendered_has(series));
    }
    CHECK(rendered_has("logagent_files_unreadable{cause=\"read\"} 0\n"));
    CHECK(!rendered_has("logagent_dirs_unreadable{cause=\"read\"}"));
    CHECK(rendered_has("logagent_files_over_limit 0\n"));
    for (size_t i = 0; i < sizeof(WATCH) / sizeof(WATCH[0]); i++) {
        snprintf(series, sizeof(series), "logagent_watch_errors_total{cause=\"%s\"} 0\n", WATCH[i]);
        CHECK(rendered_has(series));
        snprintf(series, sizeof(series), "logagent_watches_unset{cause=\"%s\"} 0\n", WATCH[i]);
        CHECK(rendered_has(series));
    }
    for (size_t i = 0; i < sizeof(ABANDONED) / sizeof(ABANDONED[0]); i++) {
        snprintf(series, sizeof(series), "logagent_deleted_bytes_abandoned_total{cause=\"%s\"} 0\n",
                 ABANDONED[i]);
        CHECK(rendered_has(series));
    }
    CHECK(!rendered_has("logagent_file_open_errors_total 0"));
    env_done(&v);
    metrics_reset();
}

void suite_watcher(void)
{
    test_run("watcher/every-cause-is-a-series-from-the-start",
             test_every_cause_is_a_series_from_the_start);
    test_run("watcher/a-refusal-is-counted-under-its-cause",
             test_a_refusal_is_counted_under_its_cause);
    test_run("watcher/a-compressed-copy-refused-is-counted-under-its-cause",
             test_a_compressed_copy_refused_is_counted_under_its_cause);
    test_run("watcher/a-refused-watch-is-counted-under-its-cause",
             test_a_refused_watch_is_counted_under_its_cause);
    test_run("watcher/what-a-scan-could-not-open-is-said-until-one-can",
             test_what_a_scan_could_not_open_is_said_until_one_can);
    test_run("watcher/watches-a-scan-could-not-set-are-said-until-one-can",
             test_watches_a_scan_could_not_set_are_said_until_one_can);
    test_run("watcher/files-past-the-limit-are-said-until-none-is",
             test_files_past_the_limit_are_said_until_none_is);
    test_run("watcher/a-file-whose-read-failed-is-said-until-one-works",
             test_a_file_whose_read_failed_is_said_until_one_works);
    test_run("watcher/dirread-lists-every-entry-once", test_dirread_lists_every_entry_once);
    test_run("watcher/dirread-failures-say-why", test_dirread_failures_say_why);
    test_run("watcher/position-inside-reads-the-rest", test_position_inside_the_file_reads_the_rest);
    test_run("watcher/position-at-the-end-replays-nothing", test_position_at_the_end_replays_nothing);
    test_run("watcher/past-the-end-replays-nothing", test_position_past_the_end_replays_nothing);
    test_run("watcher/a-position-past-the-end-without-a-birth-reads-from-the-start",
             test_a_position_past_the_end_without_a_birth_reads_from_the_start);
    test_run("watcher/past-the-end-reads-what-comes-next",
             test_position_past_the_end_still_reads_what_comes_next);
    test_run("watcher/shrunk-to-nothing-replays-nothing", test_a_file_shrunk_to_nothing_replays_nothing);
    test_run("watcher/shrink-is-counted", test_a_shrink_is_counted);
    test_run("watcher/a-full-event-queue-is-counted-and-all-is-looked-at-again",
             test_a_full_event_queue_is_counted_and_all_is_looked_at_again);
    test_run("watcher/a-closed-files-position-stays-while-a-sink-has-its-lines",
             test_a_closed_files_position_stays_while_a_sink_has_its_lines);
    test_run("watcher/a-deleted-files-position-stays-while-it-owes",
             test_a_deleted_files_position_stays_while_it_owes);
    test_run("watcher/a-deleted-files-position-goes-once-it-is-delivered",
             test_a_deleted_files_position_goes_once_it_is_delivered);
    test_run("watcher/a-compressed-copys-position-stays-while-it-is-read",
             test_a_compressed_copys_position_stays_while_it_is_read);
    test_run("watcher/a-closed-copy-keeps-its-last-line-in-order",
             test_a_closed_copy_keeps_its_last_line_in_order);
    test_run("watcher/a-closed-copy-waits-for-a-new-selector",
             test_a_closed_copy_waits_for_a_new_selector);
    test_run("watcher/a-copy-is-not-a-deleted-log", test_a_copy_is_not_a_deleted_log);
    test_run("watcher/a-copy-that-cannot-be-read-is-read-again",
             test_a_copy_that_cannot_be_read_is_read_again);
    test_run("watcher/a-stop-settles-a-file-deleted-unseen",
             test_a_stop_settles_a_file_deleted_unseen);
    test_run("watcher/a-closed-file-is-not-the-next-file-of-its-number",
             test_a_closed_file_is_not_the_next_file_of_its_number);
    test_run("watcher/a-file-not-read-yet-is-found-in-its-copy-by-its-name",
             test_a_file_not_read_yet_is_found_in_its_copy_by_its_name);
    test_run("watcher/a-rotation-compressed-as-a-start-looks-is-read-once",
             test_a_rotation_compressed_as_a_start_looks_is_read_once);
    test_run("watcher/copies-a-first-scan-could-not-list-are-judged-when-it-can",
             test_copies_a_first_scan_could_not_list_are_judged_when_it_can);
    test_run("watcher/a-waiting-rotation-compressed-is-read-from-its-copy",
             test_a_waiting_rotation_compressed_is_read_from_its_copy);
    test_run("watcher/a-stopped-file-deleted-at-shutdown-is-counted-once",
             test_a_stopped_file_deleted_at_shutdown_is_counted_once);
    test_run("watcher/a-deleted-rotation-let-go-is-read-from-its-copy",
             test_a_deleted_rotation_let_go_is_read_from_its_copy);
    test_run("watcher/copies-decompressed-at-a-start-stay-within-the-budget",
             test_copies_decompressed_at_a_start_stay_within_the_budget);
    test_run("watcher/all-members-of-a-copy-count-against-the-budget",
             test_all_members_of_a_copy_count_against_the_budget);
    test_run("watcher/a-scan-waits-for-a-copy-it-cannot-match",
             test_a_scan_waits_for_a_copy_it_cannot_match);
    test_run("watcher/a-copy-keeps-its-position-when-the-decoder-runs-out-of-memory",
             test_a_copy_keeps_its_position_when_the_decoder_runs_out_of_memory);
    test_run("watcher/a-copy-that-cannot-be-decompressed-waits-a-minute",
             test_a_copy_that_cannot_be_decompressed_waits_a_minute);
    test_run("watcher/a-rotated-files-position-takes-its-guard",
             test_a_rotated_files_position_takes_its_guard);
    test_run("watcher/what-is-let-go-is-counted-once", test_what_is_let_go_is_counted_once);
    test_run("watcher/what-a-request-left-behind-is-asked-for-too",
             test_what_a_request_left_behind_is_asked_for_too);
    test_run("watcher/a-file-is-tailed-by-its-number-and-its-birth",
             test_a_file_is_tailed_by_its_number_and_its_birth);
    test_run("watcher/agreement-is-not-counted", test_an_agreeing_position_is_not_counted);
    test_run("watcher/resumed-position-written-back", test_the_resumed_position_is_written_back);
    test_run("watcher/a-short-file-written-past-its-old-end-is-read-once",
             test_a_short_file_written_past_its_old_end_is_read_once);
    test_run("watcher/a-stop-waiting-for-the-rules-counts-its-deletion",
             test_a_stop_waiting_for_the_rules_counts_its_deletion);
    test_run("watcher/a-file-rewritten-short-of-its-position-is-read-from-the-start",
             test_a_file_rewritten_short_of_its_position_is_read_from_the_start);
    test_run("watcher/a-finished-file-found-short-is-put-at-its-end",
             test_a_finished_file_found_short_is_put_at_its_end);
    test_run("watcher/an-ended-instance-is-said-at-its-logs-end",
             test_an_ended_instance_is_said_at_its_logs_end);
    test_run("watcher/previous-exit-on-a-reused-log", test_previous_exit_on_a_reused_log);
    test_run("watcher/reused-log-lifetime", test_reused_log_lifetime);
    test_run("watcher/an-end-says-what-the-status-does", test_an_end_says_what_the_status_does);
    test_run("watcher/an-end-is-owed-across-a-restart", test_an_end_is_owed_across_a_restart);
    test_run("watcher/no-end-is-said-unasked", test_no_end_is_said_unasked);
    test_run("watcher/a-reload-turns-ends-on-and-off", test_a_reload_turns_ends_on_and_off);
    test_run("watcher/an-end-waits-for-the-status-and-not-for-ever",
             test_an_end_waits_for_the_status_and_not_for_ever);
    test_run("watcher/the-next-instance-does-not-wait-for-an-end",
             test_the_next_instance_does_not_wait_for_an_end);
    test_run("watcher/an-end-a-full-sink-refused-is-offered-again",
             test_an_end_a_full_sink_refused_is_offered_again);
    test_run("watcher/an-end-follows-a-last-line-with-no-newline",
             test_an_end_follows_a_last_line_with_no_newline);
    test_run("watcher/a-deleted-log-still-says-its-end", test_a_deleted_log_still_says_its_end);
    test_run("watcher/an-empty-log-found-ended-says-its-end",
             test_an_empty_log_found_ended_says_its_end);
    test_run("watcher/no-end-ahead-of-what-a-failed-read-left",
             test_no_end_ahead_of_what_a_failed_read_left);
    test_run("watcher/a-rotated-log-says-no-end", test_a_rotated_log_says_no_end);
    test_run("watcher/a-position-under-a-rotated-name-owes-no-end",
             test_a_position_under_a_rotated_name_owes_no_end);
    test_run("watcher/shrink-leaves-others-alone", test_a_shrink_leaves_other_files_alone);
    test_run("watcher/unknown-inode-after-a-crash", test_unknown_inode_after_a_crash_reads_from_zero);
    test_run("watcher/first-run-at-end", test_first_run_at_end_skips_the_backlog);
    test_run("watcher/a-file-waiting-on-the-first-start-keeps-its-place",
             test_a_file_waiting_on_the_first_start_keeps_its_place);
    test_run("watcher/rotated-file-position-follows-the-file",
             test_a_rotated_files_position_follows_the_file);
    test_run("watcher/rotated-file-keeps-its-identity", test_a_rotated_file_keeps_its_identity);
    test_run("watcher/a-positions-file-that-cannot-be-used-reads-rotated-files",
             test_a_positions_file_that_cannot_be_used_reads_rotated_files);
    test_run("watcher/a-closed-files-collected-position-stays-collected",
             test_a_closed_files_collected_position_stays_collected);
    test_run("watcher/discarded-rest-of-a-long-line-is-settled",
             test_the_discarded_rest_of_a_long_line_is_settled);
    test_run("watcher/kubelet-temp-and-gz-are-not-rotations",
             test_the_kubelets_other_files_are_not_rotations);
    test_run("watcher/a-gone-containers-series-are-retired",
             test_a_gone_containers_series_are_retired);
    test_run("watcher/a-finished-file-deleted-unannounced-is-a-deleted-file",
             test_a_finished_file_deleted_unannounced_is_a_deleted_file);
    test_run("watcher/a-stop-owed-counts-only-what-it-owed", test_a_stop_owed_counts_only_what_it_owed);
    test_run("watcher/deleted-files-past-the-budget-are-let-go",
             test_deleted_files_past_the_budget_are_let_go);
    test_run("watcher/the-deleted-budget-holds-unscraped", test_the_deleted_budget_holds_unscraped);
    test_run("watcher/rotation-from-before-the-first-start",
             test_a_rotation_from_before_the_first_start_stays_unread);
    test_run("watcher/a-position-is-its-own-files", test_a_position_is_its_own_files);
    test_run("watcher/a-rewritten-file-dates-its-first-line-anew",
             test_a_rewritten_file_dates_its_first_line_anew);
    test_run("watcher/a-file-cut-while-read-keeps-its-own-guard",
             test_a_file_cut_while_read_keeps_its_own_guard);
    test_run("watcher/filtered-containers-rotation-is-not-drained",
             test_a_filtered_containers_rotation_is_not_drained);
    test_run("watcher/discarded-containers-rotation-stays-discarded",
             test_a_discarded_containers_rotation_stays_discarded);
    test_run("watcher/a-stop-keeps-the-position-of-what-is-in-flight",
             test_a_stop_keeps_the_position_of_what_is_in_flight);
    test_run("watcher/a-rule-lifted-in-flight-reads-what-follows",
             test_a_rule_lifted_in_flight_reads_what_follows);
    test_run("watcher/what-a-stop-owes-waits-for-the-rules",
             test_what_a_stop_owes_waits_for_the_rules);
    test_run("watcher/what-a-stop-left-in-flight-is-read-again-under-the-rule",
             test_what_a_stop_left_in_flight_is_read_again_under_the_rule);
    test_run("watcher/what-a-stop-left-in-flight-survives-a-kill",
             test_what_a_stop_left_in_flight_survives_a_kill);
    test_run("watcher/a-lift-while-a-stop-is-owed-survives-a-kill",
             test_a_lift_while_a_stop_is_owed_survives_a_kill);
    test_run("watcher/a-stop-with-lines-in-hand-keeps-them",
             test_a_stop_with_lines_in_hand_keeps_them);
    test_run("watcher/a-lift-that-cannot-open-the-file-keeps-its-place",
             test_a_lift_that_cannot_open_the_file_keeps_its_place);
    test_run("watcher/a-lift-that-cannot-open-the-file-survives-a-kill",
             test_a_lift_that_cannot_open_the_file_survives_a_kill);
    test_run("watcher/a-lift-survives-a-kill", test_a_lift_survives_a_kill);
    test_run("watcher/a-lift-right-after-a-stop-is-heard", test_a_lift_right_after_a_stop_is_heard);
    test_run("watcher/a-draining-rotation-stops-under-a-rule",
             test_a_draining_rotation_stops_under_a_rule);
    test_run("watcher/a-file-kept-out-at-the-first-start-starts-at-its-end",
             test_a_file_kept_out_at_the_first_start_starts_at_its_end);
    test_run("watcher/a-rotated-stop-delivers-what-it-owed",
             test_a_rotated_stop_delivers_what_it_owed);
    test_run("watcher/a-lift-acknowledged-just-before-a-stop-is-kept",
             test_a_lift_acknowledged_just_before_a_stop_is_kept);
    test_run("watcher/the-file-limit-is-said-again-when-it-comes-back",
             test_the_file_limit_is_said_again_when_it_comes_back);
    test_run("watcher/both-limits-are-said", test_both_limits_are_said);
    test_run("watcher/a-filter-stop-mid-line-keeps-the-line-whole",
             test_a_filter_stop_mid_line_keeps_the_line_whole);
    test_run("watcher/a-single-active-file-still-arms-its-group-timer",
             test_a_single_active_file_still_arms_its_group_timer);
    test_run("watcher/an-open-group-waits-for-a-new-selector",
             test_an_open_group_waits_for_a_new_selector);
    test_run("watcher/a-new-selector-does-not-pin-a-drained-file",
             test_a_new_selector_does_not_pin_a_drained_file);
    test_run("watcher/a-new-selector-keeps-late-writes-on-a-retired-file",
             test_a_new_selector_keeps_late_writes_on_a_retired_file);
    test_run("watcher/a-filter-stop-inside-a-split-record-keeps-it-whole",
             test_a_filter_stop_inside_a_split_record_keeps_it_whole);
    test_run("watcher/closed-rotated-position-waits-for-the-ack",
             test_a_closed_rotated_files_position_waits_for_the_ack);
    test_run("watcher/first-run-at-beginning", test_first_run_at_beginning_reads_everything);
    test_run("watcher/steady-writing-is-read-once-an-interval",
             test_steady_writing_is_read_once_an_interval);
    test_run("watcher/no-interval-reads-every-line-at-once",
             test_without_an_interval_every_line_is_read_at_once);
    test_run("watcher/freed-while-not-listening", test_freed_while_not_listening);
    test_run("watcher/a-rotation-first-seen-later-was-never-read",
             test_a_rotation_first_seen_later_was_never_read);
    test_run("watcher/a-directory-gone-unannounced-gives-its-watch-back",
             test_a_directory_gone_unannounced_gives_its_watch_back);
    test_run("watcher/a-watcher-short-of-memory-frees-what-it-had",
             test_a_watcher_short_of_memory_frees_what_it_had);
    test_run("watcher/a-deleted-file-that-cannot-be-read-counts-what-it-held",
             test_a_deleted_file_that_cannot_be_read_counts_what_it_held);
    test_run("watcher/a-closed-file-deleted-before-it-is-found-again-counts",
             test_a_closed_file_deleted_before_it_is_found_again_counts);
    test_run("watcher/a-closed-file-found-again-under-its-rotated-name-is-not-counted",
             test_a_closed_file_found_again_under_its_rotated_name_is_not_counted);
    test_run("watcher/a-finished-file-deleted-unannounced-counts-what-it-held",
             test_a_finished_file_deleted_unannounced_counts_what_it_held);
    test_run("watcher/a-quiet-rotated-file-is-read-to-its-end-before-it-is-closed",
             test_a_quiet_rotated_file_is_read_to_its_end_before_it_is_closed);
    test_run("watcher/an-unreadable-directory-keeps-only-its-own-waiting",
             test_an_unreadable_directory_keeps_only_its_own_waiting);
    test_run("watcher/a-waiting-file-deleted-is-counted", test_a_waiting_file_deleted_is_counted);
    test_run("watcher/a-waiting-rotation-read-and-deleted-is-not-counted",
             test_a_waiting_rotation_read_and_deleted_is_not_counted);
    test_run("watcher/a-discarded-file-is-not-waiting-on-metadata",
             test_a_discarded_file_is_not_waiting_on_metadata);
    test_run("watcher/a-discarded-file-waits-with-its-mark",
             test_a_discarded_file_waits_with_its_mark);
    test_run("watcher/an-unreadable-directory-holds-back-only-its-own",
             test_an_unreadable_directory_holds_back_only_its_own);
    test_run("watcher/a-rotated-file-that-cannot-be-read-is-not-held",
             test_a_rotated_file_that_cannot_be_read_is_not_held);
    test_run("watcher/a-live-file-that-cannot-be-read-is-tried-when-it-changes",
             test_a_live_file_that_cannot_be_read_is_tried_when_it_changes);
    test_run("watcher/how-far-behind", test_how_far_behind);
    test_run("watcher/room-is-shared", test_room_is_shared);
    test_run("watcher/lines-waiting-for-room-are-left-at-a-stop",
             test_lines_waiting_for_room_are_left_at_a_stop);
    test_run("watcher/turns-after-many-files-close-together",
             test_turns_after_many_files_close_together);
    test_run("watcher/a-stop-leaves-a-half-read-rotation-whole",
             test_a_stop_leaves_a_half_read_rotation_whole);
    test_run("watcher/waiting-files-take-turns", test_waiting_files_take_turns);
    test_run("watcher/the-mean-line-is-a-recent-one", test_the_mean_line_is_a_recent_one);
    test_run("watcher/no-room-for-others-is-not-a-read-a-line",
             test_no_room_for_others_is_not_a_read_a_line);
    test_run("watcher/a-file-rotated-while-it-waits-keeps-its-place",
             test_a_file_rotated_while_it_waits_keeps_its_place);
    test_run("watcher/by-name-a-file-rotated-while-it-waits-keeps-its-place",
             test_by_name_a_file_rotated_while_it_waits_keeps_its_place);
    test_run("watcher/a-rotation-found-by-its-name-keeps-its-place",
             test_a_rotation_found_by_its_name_keeps_its_place);
    test_run("watcher/a-wait-sets-no-timer", test_a_wait_sets_no_timer);
    test_run("watcher/a-wait-ends-in-the-pass-that-ends-it", test_a_wait_ends_in_the_pass_that_ends_it);
    test_run("watcher/a-dead-instances-open-group-is-closed-at-its-end",
             test_a_dead_instances_open_group_is_closed_at_its_end);
    test_run("watcher/a-rotation-waits-for-the-last-fragment",
             test_a_rotation_waits_for_the_last_fragment);
    test_run("watcher/a-final-frame-without-a-physical-newline",
             test_a_final_frame_without_a_physical_newline);
    test_run("watcher/a-rotation-keeps-a-trace-for-a-late-writer",
             test_a_rotation_keeps_a_trace_for_a_late_writer);
    test_run("watcher/a-dead-instances-last-partial-line-goes-first",
             test_a_dead_instances_last_partial_line_goes_first);
    test_run("watcher/a-rotated-files-voice-is-kept", test_a_rotated_files_voice_is_kept);
    test_run("watcher/a-position-rests-outside-a-group-the-other-stream-crossed",
             test_a_position_rests_outside_a_group_the_other_stream_crossed);
    test_run("watcher/a-restart-keeps-crossing-groups-whole",
             test_a_restart_keeps_crossing_groups_whole);
    test_run("watcher/a-blocked-last-fragment-keeps-the-trace-whole",
             test_a_blocked_last_fragment_keeps_the_trace_whole);
    test_run("watcher/a-later-fragment-does-not-extend-an-overlap",
             test_a_later_fragment_does_not_extend_an_overlap);
    test_run("watcher/a-late-ack-for-a-trace-before-truncation",
             test_a_late_ack_for_a_trace_before_truncation);
    test_run("watcher/a-blocked-truncation-restarts-from-zero",
             test_a_blocked_truncation_restarts_from_zero);
    test_run("watcher/a-rotation-after-truncation-keeps-the-new-guard",
             test_a_rotation_after_truncation_keeps_the_new_guard);
    test_run("watcher/a-late-line-is-asked-for-too", test_a_late_line_is_asked_for_too);
    test_run("watcher/the-sinks-are-told-in-the-pass-that-spends-the-file",
             test_the_sinks_are_told_in_the_pass_that_spends_the_file);
    test_run("watcher/an-earlier-instance-that-cannot-be-read-holds-nobody",
             test_an_earlier_instance_that_cannot_be_read_holds_nobody);
}
