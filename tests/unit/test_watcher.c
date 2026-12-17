/* Where a file starts being read from, driven through a real watcher over a
 * real tree.
 *
 * The interesting half is the disagreement: a recorded position that is not
 * inside the file it names. A position is only written once every sink has
 * acknowledged it, so everything below it has been delivered -- which is what
 * makes "the file is shorter than its position" answerable at all. The cases
 * below pin each answer, and the two that bracket the rule -- an in-place
 * truncation under a running agent, which does start over, and a first run
 * with no position file at all -- live in test_tailer.c and here respectively.
 */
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

/* A watch the kernel refuses cannot be had for the asking: its limit is the
 * user's, over every process on the node, and its permission is a security
 * policy's. So the suite stands before the C library's inotify_add_watch
 * and refuses with what a test names; otherwise it is the library's and
 * nothing else. The linker puts it there (--wrap, see the Makefile): a
 * definition under the library's own name is a second one in a static
 * link, where the library has the call in one object with the rest of
 * inotify. Nothing in the sources calls it by this name, which is what
 * maybe_unused says. */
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
    /* Who each record said it came from, which is what a routing rule and a
     * Loki stream label are made of. */
    char ns[SINK_MAX][64];
    char ctr[SINK_MAX][64];
    int  n;

    /* Off, an entry is captured and never acknowledged, which leaves every
     * position where the file was adopted -- what most of these cases want,
     * since they are about where reading starts. On, each entry takes an
     * in-flight slot the way the pipeline's does and is acknowledged at
     * once, or held until ack_held() when `hold` is set: a sink that has
     * the record but has not confirmed it yet. */
    bool track;
    bool hold;
    /* How long a retired file is held open after its last byte; the
     * watcher's default of a minute when zero. */
    uint64_t linger_ms;
    /* input.read_interval for the watcher; zero, the default here, reads
     * every line as it is written. */
    uint64_t read_interval_ms;
    /* Whether the watcher is given an input filter and a routing check to
     * ask: the two below, which answer for the one container there is. */
    bool filtered;
    /* enrich.workload_metrics. */
    bool workload;
    /* input.max_deleted_bytes; zero, the default here, keeps them all. */
    uint64_t max_deleted_bytes;
    /* input.max_open_files; zero is the 32 used here otherwise. */
    uint32_t max_open_files;
    /* How many entries there is room for downstream, all told; what
     * room_left() answers from, and past which collect() refuses. */
    int room;
    /* Count what arrives and keep only the first SINK_MAX of it, for a case
     * that reads thousands of lines and cares how, not what. */
    bool uncounted;
    /* input.termination_records, and how long a status is waited for (a
     * minute when zero); `meta`: the watcher is given the pods all the same. */
    bool     ends;
    bool     meta;
    uint64_t end_wait_ms;
    /* How many entries the watcher made of its own (entry.made), and the
     * last of them. */
    int          made;
    log_severity made_severity;
    log_stream   made_stream;
    uint64_t     made_ts, made_end, made_safe;
    char         made_fields[256];
    bool         made_src_live; /* its file was known by a live log's name */
    /* The file the last entry came from. */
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

/* What the input filter and the rules say about the container right now,
 * for the cases where they change their mind about one whose log has
 * rotated. */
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

/* The sinks catch up: everything held is acknowledged. */
static void ack_held(env *v)
{
    for (int i = 0; i < v->nheld; i++)
        source_ack(v->held[i].src, v->held[i].seq);
    v->nheld = 0;
}

/* The sink confirms the first `n` records it holds, and keeps the rest: a
 * request that carried less than the sink had. */
static void ack_first(env *v, int n)
{
    if (n > v->nheld)
        n = v->nheld;
    for (int i = 0; i < n; i++)
        source_ack(v->held[i].src, v->held[i].seq);
    memmove(v->held, v->held + n, (size_t)(v->nheld - n) * sizeof(v->held[0]));
    v->nheld -= n;
}

/* ------------------------------------------------------------- fixture -- */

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

/* The tree the watcher expects: <pods>/<ns>_<pod>_<uid>/<container>/0.log. */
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

/* Appends `count` CRI lines reading "<prefix>-<n>". Returns the file's size
 * afterwards, which is what a position is expressed in. */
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

/* append_lines(), each line stamped with the moment it is written, as a
 * runtime stamps it: what tells a compressed copy by the lines it holds. */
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

/* Writes a position file by hand: it is the only way to express a position
 * that disagrees with the file, which is the whole subject here. */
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

/* The same, as this version writes it: with the file's birth beside its
 * inode, which is what tells the file from a later one handed the number. */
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

/* A position file with nothing in it about this node's files: enough to say
 * "this node has been collected before", which is the thing start_position
 * turns on. */
static void record_nothing(const env *v)
{
    FILE *f = fopen(v->positions, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 1\n");
        fclose(f);
    }
}

/* The same, in the format this version writes: one that records a rotated
 * file after it has been drained, so a rotated file with no entry is one
 * nobody ever read. */
static void record_nothing_v2(const env *v)
{
    FILE *f = fopen(v->positions, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 2\n");
        fclose(f);
    }
}

/* The pods of the cases about how an instance ended: defined with them. */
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

/* The agent stops and comes back: the positions as it last wrote them, and a
 * new watcher over the same tree. */
static void env_restart(env *v, bool start_at_end)
{
    watcher_checkpoint(v->w);
    watcher_free(v->w);
    checkpoint_close(v->cp);
    env_open(v, start_at_end);
}

/* The agent is killed: what it had not yet written to its positions file is
 * gone with it, and a new watcher starts over the same tree with the
 * positions as they were last written. */
static void env_crash(env *v, bool start_at_end)
{
    watcher_free(v->w);
    checkpoint_close(v->cp);
    env_open(v, start_at_end);
}

/* The agent is killed and started: the positions as they were last written,
 * collected as a start collects them before it has a watcher -- the entries
 * of files that are gone dropped, or moved to the kubelet's compressed
 * copies where those hold what was not delivered -- and a new watcher over
 * the same tree. What a sink held went with the process. */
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

/* What the kubelet does with a rotated log at the rotation after its own:
 * "<path>.gz" written beside it, and the file removed. */
static void compress_away(const char *path)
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
    if (ctx && gzip_compress(ctx, &out, text, len) == 0) {
        FILE *f = fopen(gz, "we");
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

/* A new, empty file at `path` that the filesystem gave the inode number
 * `want`, which a file just deleted had: false where it hands that number to
 * none of the next few thousand files made. */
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

/* input.max_open_files for the running watcher, as a reload sets it. */
static void set_max_open_files(env *v, uint32_t n)
{
    watcher_config cfg = env_cfg(v, false);
    cfg.max_open_files = n;
    watcher_reconfigure(v->w, &cfg);
}

/* What there is room for downstream, from env.room: defined below. */
static uint32_t room_left(void *ud);
static uint64_t gauge_now(const char *name);

/* Appends `text` as it is: a line the runtime has not finished, say. */
static void append_raw(const char *path, const char *text)
{
    FILE *f = fopen(path, "ae");
    CHECK(f != nullptr);
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

/* One turn of what the agent does: let inotify report whatever was written,
 * then read until nothing is left. The loop wait is what makes an append
 * after the watcher started visible, exactly as it is in the agent. */
static void pump(env *v)
{
    for (int round = 0; round < 8; round++) {
        loop_run_once(v->loop, 10);
        while (watcher_work(v->w))
            ;
    }
}

/* One pass of the loop that waits for nothing, and whatever reading that
 * leaves to be done: the smallest step the agent takes. */
static void pass(env *v)
{
    loop_run_once(v->loop, 0);
    while (watcher_work(v->w))
        ;
}

/* Passes for as long as `ms`, or until `want` entries have been read. */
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

/* Where among what was read `msg` first is, or -1. */
static int position_of(const env *v, const char *msg)
{
    for (int i = 0; i < v->n; i++)
        if (strcmp(v->msg[i], msg) == 0)
            return i;
    return -1;
}

/* A counter's total, read out of the rendered exposition rather than looked
 * up: looking a family up is what creates it, and one created from here would
 * carry this file's help text into the agent's /metrics. Reading what is
 * exported also says the counter reaches an operator at all, which is the only
 * form of it anybody sees. Taken as a delta -- the registry is global and
 * outlives a case. */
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
        /* The HELP and TYPE lines carry the name too and start with '#', so
         * matching at the start of the line is enough to skip them. */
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

/* What was let go unread, by cause, as it stands; and what has been since
 * then, when all of it went under `cause` -- and something no test expects
 * when any of it went under another. */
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

/* Files read from their first byte because their position was another
 * file's, and what they held then. */
static uint64_t reread_files(void)
{
    return rendered_total("logagent_files_reread_total{why=\"another_file\"}");
}

static uint64_t reread_bytes(void)
{
    return rendered_total("logagent_reread_bytes_total{why=\"another_file\"}");
}

/* ---------------------------------------------------- agreeing positions -- */

static void test_position_inside_the_file_reads_the_rest(void)
{
    env v;
    env_init(&v);

    uint64_t after_four = append_lines(v.log, "old", 1, 4);
    append_lines(v.log, "old", 5, 10);
    record_position(&v, v.log, after_four);

    env_open(&v, true);
    pump(&v);

    /* Six lines are past the position and none of the first four are. */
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

    /* And what is written next still arrives: resuming at the end is a
     * starting point, not a decision to stop reading. */
    append_lines(v.log, "fresh", 1, 2);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK(has_message(&v, "fresh-1"));

    env_done(&v);
}

/* --------------------------------------------------- disagreeing positions -- */

/* A position past the end with no birth on record says nothing about whether
 * it is this file's: the number and the name are all that matched, and a
 * rotation while the agent was down hands both to a new 0.log. Its lines are
 * read from the first. */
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
    /* What an unclean shutdown leaves behind: the position outlived the bytes
     * it describes, because it was fsynced and they were not. All ten lines
     * were delivered before the position was written, so none of them is owed
     * to anybody. */
    record_born_position(&v, v.log, size + 4096);

    env_open(&v, true);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 0);
    CHECK(!has_message(&v, "old-1"));
    CHECK(!has_message(&v, "old-10"));

    env_done(&v);
}

/* input.read_interval. A line after a pause is read at once, and so are
 * the next few: a burst is not steady writing. The fourth look in a row
 * that comes inside the interval is, and from then on what is written waits
 * for the interval to be up, however many lines that is, and is read in one
 * go. An interval in which nothing is written ends it, and the line after
 * that is read at once again. */
static void test_steady_writing_is_read_once_an_interval(void)
{
    env v;
    env_init(&v);
    v.read_interval_ms = 400;
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    /* Four lines, a look after each, all inside one interval: each is read
     * by the pass that follows it. */
    for (int i = 1; i <= 4; i++) {
        append_lines(v.log, "burst", i, i);
        CHECK_U64(passes_until(&v, i, 300) < 300, 1);
        CHECK_U64((uint64_t)v.n, (uint64_t)i);
    }
    uint64_t held_at = now_mono_ms();

    /* Now the agent is not listening. What is written is not read by the
     * passes that follow, as many as fit in a quarter of the interval... */
    append_lines(v.log, "steady", 1, 3);
    (void)passes_until(&v, 5, 100);
    CHECK_U64((uint64_t)v.n, 4);
    append_lines(v.log, "steady", 4, 6);
    pass(&v);
    CHECK_U64((uint64_t)v.n, 4);

    /* ...and all of it is read when the interval is up, not before. */
    (void)passes_until(&v, 10, 2000);
    CHECK_U64((uint64_t)v.n, 10);
    CHECK(now_mono_ms() - held_at >= 350);
    CHECK_U64((uint64_t)count_message(&v, "steady-1"), 1);
    CHECK_U64((uint64_t)count_message(&v, "steady-6"), 1);

    /* It found something, so it goes on not listening for another interval. */
    uint64_t again_at = now_mono_ms();
    append_lines(v.log, "more", 1, 1);
    (void)passes_until(&v, 11, 100);
    CHECK_U64((uint64_t)v.n, 10);
    (void)passes_until(&v, 11, 2000);
    CHECK_U64((uint64_t)v.n, 11);
    CHECK(now_mono_ms() - again_at >= 250);

    /* An interval with nothing written, and one more for the look that
     * finds that out: the agent listens again. A line is read as it is
     * written, and so is the one written the moment that one has been read
     * -- which is the one a watcher still reading on its timer would leave
     * for a whole interval, having just looked. */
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

/* With the interval off there is no steady writing to speak of: every line
 * is read by the pass after it, however quickly they come. */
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

/* The watcher is freed while it is not listening: the descriptor is not in
 * the loop to be taken out of it, and the timer that would have read it is
 * not left to fire into a watcher that is gone. */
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
    CHECK_U64((uint64_t)v.n, 4); /* held */

    watcher_free(v.w);
    /* The loop outlives the watcher in the agent too, for the drain. */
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

    /* Zero is both the end of what survived and the start of the file, so the
     * two readings agree here and there is nothing to get wrong. */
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

/* More happened under the pods directory than the kernel's queue of events
 * holds: it drops what does not fit and says only that it did. That is
 * counted, everything is looked at again, and a line whose own event was
 * among the dropped is read all the same -- now, not at the next scan a
 * minute on. And the watches held are said: here the pods directory, the
 * pod's, the container's and the file, and two more for a second container. */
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

    /* Two events a turn, a create and a delete, and no two in a row alike
     * for the kernel to make one of; nothing reads them meanwhile. */
    char churn[320];
    snprintf(churn, sizeof(churn), "%s/churn", v.pods);
    for (unsigned long i = 0; i < queue / 2 + 64; i++) {
        int fd = open(churn, O_CREAT | O_WRONLY | O_CLOEXEC, 0o600);
        if (fd >= 0)
            close(fd);
        unlink(churn);
    }
    /* The queue is full: this line's event is not in it. */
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
    /* Nothing dropped since: the one overflow is still the only one. */
    CHECK_U64(rendered_total("logagent_inotify_overflows_total") - before, 1);
    env_done(&v);
}

/* What is tailed is a file, and its number is not it: the number is freed
 * with the file and handed to the next one made, which at a log rotated
 * every few seconds is the next one read. The positions' collection asks the
 * watcher whether a file gone by every name is still read, and a file that
 * had the number of one being read is not: kept for the number, one such
 * entry stays at every collection that finds the number being read. The file
 * that is read is kept, its last name gone or not. */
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
    /* A birth nobody knows says nothing against the number. */
    CHECK(watcher_tails(v.w, st.st_dev, st.st_ino, 0));
    CHECK(!watcher_tails(v.w, st.st_dev, st.st_ino + 1, born));

    static const uint64_t MINUTE = UINT64_C(60000000000);
    uint64_t              off    = 0;
    if (born) {
        CHECK(!watcher_tails(v.w, st.st_dev, st.st_ino, born - MINUTE));
        CHECK(!watcher_tails(v.w, st.st_dev, st.st_ino, born + 1));

        /* Three files had the number before this one, each read and gone. */
        for (unsigned i = 1; i <= 3; i++)
            checkpoint_place(v.cp, st.st_dev, st.st_ino, born - i * MINUTE, 4096 * i, v.log);
        checkpoint_gc(v.cp, nullptr);
        for (unsigned i = 1; i <= 3; i++)
            CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born - i * MINUTE, v.log, &off));
    } else {
        printf("  (the births not compared: none on this filesystem)\n");
    }
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));

    /* Its name goes, and nothing has been read since to notice: the entry
     * is the reading's, not the collection's. */
    CHECK(unlink(v.log) == 0);
    checkpoint_gc(v.cp, nullptr);
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));

    /* With the watcher gone nothing reads it, and nothing is asked. */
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

/* A shrink is noticed once. The position written after it is the end of what
 * survived, so a second restart on the same tree has nothing to decide -- and
 * the first restart's answer does not have to be reached twice to hold. */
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
    CHECK_U64(shrinks() - first, 0); /* the position and the file now agree */

    env_done(&v);
}

static void next_instance(const env *v, char *out, size_t cap);

/* A finished file found shorter than its position -- an earlier instance's,
 * whose tail a node that went down uncleanly never wrote to the disk -- is not
 * opened, being read to the end it has and written no more. Its position is
 * put at that end all the same: a scan after it, and a restart, have nothing
 * to decide. Left past the end, every scan said the shrink again and counted
 * it, every ten seconds for as long as the kubelet kept the file -- for a
 * DaemonSet's pod, for ever -- and the count operators read as the node
 * losing writes rose with it. And should the file grow after all, what it
 * grows by is read: the position it is checked against is its end, not a
 * point past it that the new lines stay below. */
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

    /* Written down, and a restart finds nothing to say. */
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

    /* Lines it gains after all, fewer bytes than were lost: read. */
    append_lines(v.log, "late", 1, 2);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "late-1"), 1);
    CHECK_U64((uint64_t)count_message(&v, "late-2"), 1);
    env_done(&v);
}

/* A file found shorter than its position, and written on past where it was
 * before: what it holds is read once. Its guard -- the bytes the run before
 * read just before the position it took -- was taken from the tail that
 * never reached the disk, and the file holds other bytes there once it is
 * that long again. Kept, the guard said at the next restart that the file
 * was another one, and every byte of it was read and sent again. */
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

    /* The node went down: its last two lines were in the page cache only. */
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

/* A file cut in place while the agent is down and written again, to more
 * than where its guard was taken and less than its position: what it holds
 * is all new. Its length says only that it is short, which a file that lost
 * its tail is too; the guard tells them apart, and this one is read from its
 * first byte -- once: its stale guard does not survive to disown it at the
 * next start and have it read again. */
static void test_a_file_rewritten_short_of_its_position_is_read_from_the_start(void)
{
    env v;
    env_init(&v);
    v.track = true;

    append_lines(v.log, "old", 1, 8);
    env_open(&v, false);
    pump(&v);
    watcher_checkpoint(v.w); /* the guard: at the end of the eighth line */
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

/* The shrunken file must not drag its neighbours back to the start with it:
 * the decision is per source, and a scan settles several at once. */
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

/* A rotated file nobody has a position for is one nobody read -- the middle
 * file of a two-rotation outage -- and it is read from the start. Its records
 * carry the identity of the log it was: source_parse_path refuses a rotated
 * name on purpose, so that nothing adopts one as a current log, and nothing
 * used to put the identity back. Those records shipped with no namespace, pod
 * or container: unroutable by any rule naming one, and dropped by a Loki sink
 * whose labels then resolve to nothing. */
static void test_a_rotated_file_keeps_its_identity(void)
{
    env v;
    env_init(&v);

    /* A file written and rotated away entirely while nothing was watching,
     * and a position file this version wrote, which is what makes a missing
     * entry mean "never read". */
    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    append_lines(rotated, "missed", 1, 3);
    record_nothing_v2(&v);

    env_open(&v, true); /* start_at_end, which a rotated file is not subject to */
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

/* A positions file this start cannot use -- a newer format after a roll
 * back, one that is not a positions file, one it cannot read -- says the
 * node was collected before and nothing about which rotated files were
 * read. Every file is read from its start then, the rotated ones too: a
 * replay, where marking them would skip what they hold past where they were
 * read to. */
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
            CHECK(symlink(v.positions, v.positions) == 0); /* ELOOP: there, unreadable */
        }

        env_open(&v, true);
        pump(&v);
        CHECK_U64((uint64_t)v.n, 3);
        CHECK(has_message(&v, "missed-1"));
        env_done(&v);
    }
}

/* The kubelet compresses the rotation before last into "<name>.tmp" and
 * renames that to ".gz" when it is done. Neither is a log: the temporary
 * file is a new inode no position names, under a name that says ".log.",
 * and read as a rotation nobody ever saw it is gzip shipped as log lines. */
static void test_the_kubelets_other_files_are_not_rotations(void)
{
    env v;
    env_init(&v);

    char tmp[400], gz[400], odd[400];
    snprintf(tmp, sizeof(tmp), "%s.20260821-120000.tmp", v.log);
    snprintf(gz, sizeof(gz), "%s.20260820-120000.gz", v.log);
    snprintf(odd, sizeof(odd), "%s.20260819-120000.bak", v.log);
    /* Lines the tailer would read happily, so a file that is adopted shows. */
    append_lines(tmp, "tmp", 1, 3);
    append_lines(gz, "gz", 1, 3);
    append_lines(odd, "odd", 1, 3);
    record_nothing_v2(&v); /* a missing entry means "never read" */

    env_open(&v, true);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    /* The temporary file grows while the kubelet writes it, and is renamed. */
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

/* The series of a container whose file is gone are retired by the sweeps, and
 * those of one still here are not -- though it has gone quiet and given its
 * table of them back: what keeps a workload's series is that a file of it is
 * still followed. */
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

    watcher_checkpoint(v.w); /* the app's file rests */
    for (int i = 0; i < 5; i++)
        watcher_sweep_series(v.w);
    CHECK(!rendered_has("container=\"sidecar\""));
    CHECK(rendered_has("container=\"app\""));

    env_done(&v);
    metrics_reset();
}

/* The positions file as a filesystem without birth times writes it: 0 in
 * every birth column. */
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

/* What the file at `path` holds is replaced, in place: the same inode. */
static void write_over(const char *path, const char *prefix, int lines)
{
    int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    CHECK(fd >= 0);
    if (fd >= 0)
        close(fd);
    append_lines(path, prefix, 1, lines);
}

/* A file cut short in place and written again while it is read -- `: >`,
 * copytruncate -- is read from its first byte again, and its entry's guard
 * is taken again from what is there now. Kept from the content before the
 * cut, the guard disowned the file at the next start, and everything read
 * of it since the cut was read and sent again. */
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

/* A position is the file's it was taken from, and what the file held where
 * it was read says which one that is. A file at the same name with the same
 * number and longer than the position -- handed both while the agent was
 * down, which without birth times nothing else tells apart, or the same
 * file cut and written again in place -- is read from its first byte:
 * resumed at the position, everything before it was never read by anyone.
 * And a file that is shorter than where its guard was taken says nothing:
 * that is the one whose tail an unclean stop lost, resumed where it ends. */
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

        /* Counted as what it is, with what the file holds: not a file
         * shorter than its position, which this one is not. */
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

        /* Restarted again, it is this file's position now, and its guard. */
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

    /* Shorter than its guard: what an unclean stop leaves. */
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

/* A rotation that was on the node before anything collected here is backlog,
 * and start_position: end leaves it alone -- on the first start and on every
 * start after it. The first one finds no position file and skips the file;
 * the positions it then writes are the kind that make a missing entry mean
 * "never read", so the file has to be on that record as settled, or the
 * second start ships it whole. */
static void test_a_rotation_from_before_the_first_start_stays_unread(void)
{
    env v;
    env_init(&v);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    append_lines(rotated, "backlog", 1, 3);
    append_lines(v.log, "old", 1, 2);

    env_open(&v, true); /* no position file: a fresh node */
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    env_restart(&v, true);
    CHECK(checkpoint_existed(v.cp));
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);
    CHECK(!has_message(&v, "backlog-1"));

    /* And what the container writes from here on is read as ever. */
    append_lines(v.log, "fresh", 1, 2);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK(has_message(&v, "fresh-2"));

    env_done(&v);
}

/* A container the input filter stops is not read while the filter says no,
 * and its log rotating changes nothing about that: the rotated file holds
 * bytes past the position the container was stopped at, which is what a
 * drain looks for, and they are exactly what the filter is there to keep
 * out. The position is kept, so the day the filter lets the container back
 * in, it resumes where it stopped. */
/* A rotated file that turns up after the agent's first look was never read,
 * whatever the positions file was when the agent started. On a fresh node --
 * no positions file, start at the end -- the rotations already there are
 * left alone, as above. But a log this agent was not reading when it rotated
 * -- it was waiting on a pod's labels, or was one file more than may be
 * open, or rotated twice between two looks -- is found for the first time
 * under its rotated name, with no position, and is owed from its first
 * byte. Taken for one of the old ones it was marked and never read, for as
 * long as the file was there.
 *
 * And it is read as the container's: a pod may have ".log." in its name,
 * and the rotated file's own name is where the rotation is looked for. */
static void test_a_rotation_first_seen_later_was_never_read(void)
{
    env v;
    env_init(&v);

    append_lines(v.log, "old", 1, 2);
    env_open(&v, true); /* no position file: a fresh node */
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

/* One directory that cannot be read holds back its own files, and no others.
 * Two containers are being read; one's log is deleted, and the other's
 * directory stops being readable -- a permission somebody changed. The scan
 * that follows does not see either file. The deleted one is retired, as it
 * would have been; the one behind the unreadable directory is kept, since
 * not seeing it says nothing. With a failed directory stopping retirement
 * for the whole tree, every rotation and every deleted pod on the node kept
 * its descriptor until the agent had as many files open as it may and took
 * no new one. */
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

    /* The suite runs as root, to whom no directory is unreadable: the scan
     * is made as somebody else. */
    CHECK(unlink(v.log) == 0);
    CHECK(chmod(v.root, 0o755) == 0 && chmod(hidden_dir, 0) == 0);
    CHECK(seteuid(65534) == 0);
    watcher_scan(v.w);
    CHECK(seteuid(0) == 0);
    /* A process that has changed who it is may no longer be traced, and
     * the leak check at exit is a tracer. */
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);
    CHECK(chmod(hidden_dir, 0o755) == 0);

    watcher_sample_gauges(v.w);
    CHECK_U64(metric_get(held), 1);

    /* And the one that was kept is still being read, where it was. */
    v.n = 0;
    append_lines(other, "side", 4, 5);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK(has_message(&v, "side-5"));
    env_done(&v);
}

/* The files waiting on pod metadata are let go of when they are deleted
 * while another directory cannot be read -- its own entries are kept, as
 * its files are. With one directory that could not be read stopping the
 * sweep for the whole tree, every deleted file that had waited stayed in the
 * table, until it was full and the next file waiting was turned away. */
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
    CHECK(seteuid(65534) == 0);
    watcher_scan(v.w);
    CHECK(seteuid(0) == 0);
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);
    CHECK(chmod(hidden_dir, 0o755) == 0);
    CHECK_U64(watcher_deferred_count(v.w), 1);

    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

/* A rotation waiting to be decided, compressed and deleted by the kubelet
 * meanwhile, is not let go unread: its copy holds what it is owed, read
 * once the file can be decided -- and nothing of it is counted abandoned. */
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

    /* Decided. */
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

/* A file waiting to be decided is owed whole from where it would start. The
 * kubelet does not wait with it: the live log rotates, the rotation still
 * waits, and the oldest rotation is deleted, as is a container's whole
 * directory with its pod. What a deleted file held past its start was never
 * read, and is counted and said like any other deleted file let go unread --
 * not dropped from the table without a word. */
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
    /* Renamed is not deleted. */
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, 0);
    CHECK_U64(watcher_deferred_count(v.w), 2);

    CHECK(unlink(rotated) == 0);
    watcher_scan(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, first);
    CHECK_U64(watcher_deferred_count(v.w), 1);

    CHECK(unlink(v.log) == 0);
    watcher_scan(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, first + second);
    /* Under its cause: it waited for what decides whether it is read. */
    CHECK_U64(abandoned_since(&then, "undecided"), first + second);
    CHECK_U64(watcher_deferred_count(v.w), 0);
    CHECK_U64((uint64_t)v.n, 0);

    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

/* A waiting rotation the rules let go is read, and then deleted as any read
 * file is: nothing is let go unread, and nothing is counted. */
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

/* What the rules discard is in the same table, and is waiting for nothing:
 * it is not counted as waiting on pod metadata, which is what has the agent
 * scan the whole tree each time the pod cache changes. */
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

/* A watcher made with any one of its allocations failing -- its own, or the
 * first scan's, which goes on without the file it could not take -- frees
 * everything it had when it goes; and one that could not be made at all
 * frees what it had taken before it gave up. Under a leak checker each is
 * checked; elsewhere each still has to come out whole. */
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

/* A directory gone with the kernel's word of it lost -- an inotify queue
 * that overflowed drops IN_IGNORED with everything else -- gives its watch
 * back at the next scan of the whole tree. Its entry stayed for as long as
 * the agent ran, one for every directory that went while the queue was full.
 * The directories still there keep theirs, and are still heard from. */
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

    /* Gone, and the scan runs before anything the kernel said of it is read. */
    rmtree(side_dir);
    watcher_scan(v.w);
    CHECK_U64(watcher_watches(v.w), held - 1);

    /* Nothing else is let go of: another scan keeps every watch there is,
     * and a file new in a directory still there is heard of at once, not
     * found by the periodic scan a minute on. */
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

/* A rule that discards everything a container writes takes the file's
 * position and leaves a mark, so that lifting the rule does not deliver the
 * backlog it was discarding. The mark has to hold when the file rotates
 * while the rule is in force: through the rename, through the collector's
 * pass over the table, and through a restart. Without it the rotated file
 * has no entry, reads as one nobody ever saw, and is shipped from its first
 * byte -- what was delivered before the rule a second time, and what the
 * rule discarded for the first. */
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

/* A rule that starts discarding everything from a container stops its file at
 * once, but what was read before the rule is on its way to a sink, under the
 * rules it was read by. Until a sink has it, the position stays where those
 * records begin: an agent that stops in between reads them again when it is
 * back, rather than skipping them under the rule's mark -- which loses them
 * whenever the rule is gone by then. */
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

    /* Down before the sink confirmed anything; back with the rule gone. What
     * was held belonged to the sources of the watcher that went. What the
     * rule discarded while it was in force stays discarded, and what is
     * written from the start on is read. */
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

/* The rule is lifted while the file it stopped still waits on a sink for
 * what it sent before. The file is read again from where it stood when the
 * rules could deliver from it again -- not from wherever it ends once the
 * sink has caught up, which would skip everything written in between: all
 * of a sink outage's worth. What the rule discarded stays discarded. */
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

    /* And a restart now resumes where the reading is, not at a mark. */
    ack_held(&v);
    pump(&v);
    env_restart(&v, false);
    append_lines(v.log, "restarted", 1, 1);
    pump(&v);
    CHECK(has_message(&v, "restarted-1"));
    CHECK_U64((uint64_t)count_message(&v, "after-1"), 1);

    env_done(&v);
}

/* The two ways the rules stop a file: collection switched off for its
 * container, and routes that discard all of it. */
enum { STOP_COLLECT_OFF, STOP_UNROUTED, STOP_KINDS };

static void set_stop(int kind, bool on)
{
    if (kind == STOP_COLLECT_OFF)
        g_verdict = on ? FILTER_SUPPRESS : FILTER_ACCEPT;
    else
        g_unroutable = on;
}

/* The same, with the rule still in force when the agent is back: what was
 * read before the rule is read again, once more, and nothing after it --
 * and once that is acknowledged the file is discarded as it was. The same
 * for either kind of stop; what becomes of the lines read again is the
 * routes' to say, as for any line read again after a restart: delivered
 * with collection switched off, discarded by a route that discards the
 * container. */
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

/* A file that still owes, met by a start that cannot yet ask the rules about
 * it -- the pod's metadata is not in: it waits, and what it owes is read
 * once the rules can be asked, its stop kept on disk all the while. */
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
    /* Killed while it waits: the stop is still what is on disk. */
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

/* A file that owes and waits for the rules at a start is in the waiting
 * table like any waiting file: deleted before the rules come -- its pod
 * deleted while the agent was down -- what it owed is counted and said, as
 * it is for a rotated file. Outside the table, it went without a count, and
 * the rules' arrival did not look at it until the next periodic scan. */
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

/* And with the agent killed rather than stopped, the moment the rule has
 * stopped the file: the stop is on disk before anything is done under it. */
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

/* Lifted while what the stop left is still on its way, and killed before it
 * arrives: back up, what was owed is delivered, what the rule discarded is
 * not, and what was written once it was lifted is -- the lift is on disk as
 * much as the stop. */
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

/* Stopped by a rule with lines read but still in hand -- refused by a full
 * queue -- and nothing in flight: those lines were read before the rule and
 * are owed as much as the ones a sink has. */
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

/* A rule is lifted while the file it stopped cannot be opened -- the agent
 * is at its file limit. What is written from the lift on is wanted, and is
 * read once the file can be: from where the lift found it, not from wherever
 * it ends by then. */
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

/* The same lift, and the agent killed before it could open the file: the
 * place the lift found is on disk, and the next start reads from it. */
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

/* A file the rules let go on with is followed from where the lift found it,
 * and the agent killed before it next writes its positions finds it there:
 * what was written since -- read by nobody yet -- is read. */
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

/* Stopped and lifted again before the pass that closes the file: the lift
 * is the rules' last word, and what is written after it is read. */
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

/* A rotated file still being read to its end is one of its container's
 * files like the live one: a rule that discards the container stops it too,
 * rather than shipping its tail -- which a restart, asking the rules before
 * draining it, would not. */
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

/* A node's first start with start_position: end, and a file the input
 * filter keeps out then. When the filter lets it in, it starts where the
 * first start would have started it: past what was on the node before the
 * agent, and not past what was written since. */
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

/* A file stopped with records still on their way, and rotated before the
 * agent stops: the next start finds it under its rotated name and delivers
 * what it owed from there, and nothing the rule discarded. */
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

    /* Delivered, it is marked under its rotated name: a later start reads
     * nothing of it. */
    ack_held(&v);
    pump(&v);
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-1"), 2);
    CHECK(!has_message(&v, "discarded-1"));

    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

/* Lifted while what the stop left is on its way, those records acknowledged,
 * and the agent stopped before the watcher has looked at the file again:
 * what the positions file says is the lift, and what was written from it on
 * is read after the restart -- not a mark that starts the file at its end
 * as of then. */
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

/* What the agent logs while a case runs, read back from its stderr. The
 * level is raised to warn and the limiter given a moment to refill, so that
 * what is counted is what the case said, not what the cases before it left
 * of the burst. */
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

/* How many lines of what was captured say `needle`. */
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

/* At the file limit the agent says so once, not at every scan -- and once
 * more when it is at the limit again after it was not: that is news. */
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

/* Waiting on metadata with no room left to wait, and then at the file
 * limit: two different things, each said. */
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

/* A file the rules discard, met again while the rules cannot be asked -- the
 * control plane's word on them gone, its pod not known: it waits with its
 * mark in place, and nothing says it is read again. Lifted then, the mark
 * was replaced on disk by a position for a file that was not read, and a
 * crash left a position where the rules were discarding. Once the rules
 * deliver from it, it is read from where the wait began. */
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

/* The input filter turns a file away in the middle of a line. Turned away
 * is paused, not discarded: when the filter lets it back in, the line is
 * read whole, once -- not its head now and its tail never. */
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

/* The same for a record the runtime split: its first part read, the filter
 * turns the file away, and the record arrives whole when it is let back in,
 * rather than as two. */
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

/* A line longer than max_line_bytes is cut: its head ships as a record and
 * the rest is discarded up to its newline. The record ends where the cut was
 * made, so its acknowledgement alone leaves the position in the middle of
 * the line -- and when the line is the last thing in the file, nothing else
 * moves it. The discarded rest is settled when its newline arrives, so the
 * position a restart resumes from is the start of whatever comes next. */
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
        for (int i = 0; i < 20000; i++) /* max_line_bytes here is 8192 */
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

    /* And a restart reads nothing of it again. */
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    env_done(&v);
}

/* Descriptors this process holds: what tells a file closed from one held. */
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

/* A rotated file is closed once it has been read to its end and left alone
 * for the linger, while a sink can still be holding its last records. The
 * periodic checkpoint then asks the closed file whether anything is still
 * owed on it, and the answer must come from what was read and not yet
 * acknowledged -- not from a descriptor that is no longer there. */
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

    /* Read to its end, past the linger, and closed -- with three records
     * still in the sink's hands. */
    for (int i = 0; i < 20 && open_fds() >= with_it_open; i++)
        pump(&v);
    CHECK(open_fds() < with_it_open);

    watcher_checkpoint(v.w);
    uint64_t off = 0;
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));
    CHECK_U64(off, end); /* kept, at the last byte a sink confirmed */

    /* Acknowledged. The position stays, at the end it was drained to, and is
     * collected with the file rather than dropped on the drain. */
    ack_held(&v);
    pump(&v);
    watcher_checkpoint(v.w);
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));
    unlink(rotated);
    checkpoint_gc(v.cp, nullptr);
    CHECK(!checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));

    env_done(&v);
}

/* A rotated file that cannot be read is not held. A file still being written
 * is asked again when it next changes; one that has been rotated away never
 * changes again, so a read that fails on it leaves it neither read nor at
 * its end -- open, its bytes on disk and its slot taken, for the life of the
 * process. It is closed instead, at the position it was read to: and being
 * still on the node, with that position, it is found again at a later look
 * and read on through a descriptor of its own. */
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

    /* From here the descriptor answers every read with an error, as a
     * directory's does. */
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

/* The same, deleted: closed with what it held past the failure, which no
 * later look can find, and that is counted with what was let go of deleted
 * files unread -- not only said in a line about the read. */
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

    /* From here every read fails, and fstat still says what the file is. */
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

/* A rotated file whose reads fail is closed once quiet, still on the node,
 * for a later scan to find and read on through a descriptor of its own.
 * Deleted before that scan, the bytes past the failure go with it: the scan
 * that does not find it says so and counts them, once. */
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

/* The same file found again by a scan, under the rotated name it has now:
 * not deleted, and not counted -- it is read on through a descriptor of its
 * own, to its end, and its deletion afterwards loses nothing. */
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

/* A rotated file read to its end, then written to by a writer that still
 * held it -- the event saying so not read yet when the linger runs out, on
 * a node whose loop is busy: what it holds past the position is read before
 * it is closed, not closed over. */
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
    mono_advance(400); /* past the linger */
    for (int i = 0; i < 20; i++)
        while (watcher_work(v.w)) /* the loop not run: no event read */
            ;
    CHECK_U64((uint64_t)v.n, 6);
    CHECK(has_message(&v, "late-3"));
    env_done(&v);
}

/* An earlier instance's file whose reads fail, deleted, and closed before
 * the event saying so is read -- inotify held on a busy node: it is a
 * deleted file all the same, and what it held past the failure is counted.
 * Only a file the scan had retired was asked whether it was deleted. */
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
    int with_it_open = open_fds(); /* its own and the next instance's */

    uint64_t before = rendered_total("logagent_deleted_bytes_abandoned_total");
    CHECK(unlink(v.log) == 0);
    mono_advance(400); /* past the linger */
    for (int i = 0; i < 20 && open_fds() >= with_it_open; i++)
        while (watcher_work(v.w)) /* the loop not run: no event read */
            ;
    CHECK(open_fds() < with_it_open);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, size - read_to);
    env_done(&v);
}

/* A file still being written whose reads fail -- a disk answering with
 * errors -- is tried again when it changes, and at every scan, which is what
 * notices that it can be read again when nothing more is written to it. Not
 * at every pass of the loop: that tried it, and said so, as often as the
 * loop turned for whatever else, for as long as the error lasted. */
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

    /* From here the descriptor answers every read with an error, as a
     * directory's does. */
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

    /* It can be read again, and nothing more is written: the scan finds
     * there is more than was read. */
    CHECK(real >= 0 && dup2(real, fd) == fd);
    close(real);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 6);
    CHECK(has_message(&v, "new-3"));
    env_done(&v);
}

/* ------------------------------------------------------- no position at all -- */

/* An inode nobody has a position for, on a node that has been collected
 * before, is either a new container or one we were reading when we were
 * killed. Both are read from the start -- the opposite trade to the shrink
 * above, and for the opposite reason: nothing here says these bytes went
 * anywhere. */
static void test_unknown_inode_after_a_crash_reads_from_zero(void)
{
    env v;
    env_init(&v);

    append_lines(v.log, "old", 1, 10);
    record_nothing(&v);

    env_open(&v, true); /* start_at_end, and it does not apply */
    pump(&v);

    CHECK_U64((uint64_t)v.n, 10);
    CHECK(has_message(&v, "old-1"));
    CHECK(has_message(&v, "old-10"));

    env_done(&v);
}

/* A rotated file a sink has not confirmed is held by its source after it is
 * read and closed, and the kubelet compresses it meanwhile. Its position
 * stays where it is for as long as the sink has those lines: moved to the
 * copy by the collection, the copy would be read from there in this run and
 * the lines sent twice. It goes once they are confirmed, the copy holding
 * nothing past it. */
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

    /* Quiet past its linger: closed, with the late lines still unconfirmed. */
    struct timespec pause = { .tv_nsec = 20 * 1000 * 1000 };
    nanosleep(&pause, nullptr);
    pump(&v);
    watcher_checkpoint(v.w);
    uint64_t off = 0;
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, born, rotated, &off));
    CHECK_U64(off, end);

    /* Compressed, and a collection: the position is the closed file's
     * still, and the copy is not read beside it. */
    compress_away(rotated);
    checkpoint_gc(v.cp, v.pods);
    off = 0;
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, born, rotated, &off));
    CHECK_U64(off, end);
    CHECK(!checkpoint_names_compressed(v.cp));
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);

    /* Confirmed: nothing of the file is anybody's, and the position goes. */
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

/* A rotated file the agent is behind on is read through its descriptor
 * after the kubelet has compressed it and removed it. Its position stays on
 * the record while anything of it is not delivered: killed then, the next
 * start finds the file gone, the copy beside where it was, and reads from
 * the position on out of the copy. */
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

    /* Rotated, three more lines behind the rename, and a sink that takes
     * them without confirming: open, and owing. */
    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(rotated, "late", 1, 3);
    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);

    /* The next rotation: compressed and removed. The positions written
     * after that still say where the file is delivered to. */
    compress_away(rotated);
    pump(&v);
    watcher_checkpoint(v.w);
    uint64_t off = 0;
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, rotated, &off));
    CHECK_U64(off, end);

    /* Killed. The start reads the late lines again, out of the copy, and
     * nothing that was confirmed. */
    v.hold = false;
    env_crash_and_start(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 11);
    CHECK_U64((uint64_t)count_message(&v, "late-1"), 2);
    CHECK_U64((uint64_t)count_message(&v, "late-3"), 2);
    CHECK_U64((uint64_t)count_message(&v, "old-5"), 1);

    /* Delivered, the file owes nothing, and its position has no reader. */
    env_done(&v);
}

/* Once everything of a deleted file is confirmed its position goes at the
 * next write, not at the next collection: nothing can read from it again,
 * and a node whose pods come and go would carry every pod that went in the
 * last minute through each write of its positions. */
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

/* A compressed copy is read through a file of the agent's own that has no
 * name. Its position is the copy's, and stays on the record while the copy
 * is read: a start that comes before the copy is delivered reads the rest of
 * it, where one whose position went with the first write would never open
 * the copy again. The nameless file is not a deleted log, and is not let go
 * as one. */
static void test_a_compressed_copys_position_stays_while_it_is_read(void)
{
    env v;
    env_init(&v);
    v.track             = true;
    v.linger_ms         = 1;
    v.max_deleted_bytes = 64; /* less than the copy holds */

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

    /* The first start opens the copy, and a sink takes its lines without
     * confirming them. */
    env_crash_and_start(&v);
    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "late-3"), 2);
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

    /* Killed again before a sink confirmed any of it: read again. */
    v.hold = false;
    env_crash_and_start(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "late-1"), 3);
    CHECK_U64((uint64_t)count_message(&v, "late-3"), 3);
    CHECK_U64((uint64_t)count_message(&v, "old-5"), 1);

    /* Delivered, and closed once it has been quiet: a copy no position
     * names owes nothing, and a third start reads nothing. */
    struct timespec pause = { .tv_nsec = 20 * 1000 * 1000 };
    nanosleep(&pause, nullptr);
    pump(&v);
    watcher_checkpoint(v.w);
    CHECK(!checkpoint_names_compressed(v.cp));
    int had = v.n;
    env_crash_and_start(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, (uint64_t)had);

    env_done(&v);
}

/* The tree of the cases about a compressed copy that is longer than a sink
 * takes at once: five lines delivered, then a hundred behind a rotation that
 * no sink confirmed, the file compressed and removed, the agent killed and
 * started. `late-1` is the first line the copy owes. */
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

/* What a compressed copy decodes into is a file of the agent's own, with no
 * name: it is not a log the kubelet deleted, is not counted as one, and is
 * not let go as one when the deleted files held come to more than
 * input.max_deleted_bytes -- the copy is on the node, and what was not read
 * of it is read. */
static void test_a_copy_is_not_a_deleted_log(void)
{
    env v;
    env_init(&v);
    v.track             = true;
    v.max_deleted_bytes = 64; /* far less than the copy holds */
    start_on_a_long_copy(&v);

    /* The sink takes what a file may have out at once, and confirms none
     * of it: the copy is open, with lines not read yet. */
    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK(v.n > 0 && count_message(&v, "late-100") == 0);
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
    env_done(&v);
}

/* A copy whose reading fails part of the way is closed at the position it
 * was read to, like a rotated file that cannot be read -- and like one that
 * is still on the node, which the copy is: its position stays, a later look
 * opens the copy again, and the rest is read. Nothing of it is counted as a
 * deleted file's. */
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

    /* From here the descriptor answers every read with an error, and has no
     * name: a directory that was removed. */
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

/* A file closed with lines a sink has not confirmed keeps its place among
 * the files until they are. Its number does not: that is free from the
 * moment the kubelet removes the file, and at a log rotated every few
 * seconds the next file of the container is handed it. That file is another
 * one, born later, and is read: taken for the closed one it would wait
 * unread for the sink, be rotated and compressed in its turn, and never be
 * opened at all. */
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

    /* Removed, and the container's next log has its number. */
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
    /* Not before the lines of the file before it: a container's files go
     * out in the order they were written. */
    CHECK_U64((uint64_t)v.n, 8);

    /* It rotates in its turn, a third file takes the name, and the kubelet
     * removes the second. */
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

    /* The sink confirms: each file's lines, once, in the files' order. */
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

/* A file nothing was read of yet -- it waits behind an earlier file of its
 * container, whose lines a sink has not confirmed -- has a position with
 * nothing in it to tell the file by: no byte read, no guard. When it rotates,
 * the scan that finds it under its rotated name writes that name down, and
 * the name is what a start goes by to find the kubelet's compressed copy of
 * it among the container's others: killed after the kubelet compressed both
 * files, the start reads each from its copy, in order, and the live file
 * after them. */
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

    /* The first file rotates; the second waits behind its three lines. */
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

    /* The second rotates as well, unread, and a third takes the name: its
     * position is at its rotated name from the scan that saw it there. */
    CHECK(rename(v.log, two) == 0);
    append_lines(v.log, "third", 1, 2);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, two, &off));
    CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));

    /* The kubelet compresses both, the positions are written, and the agent
     * is killed. */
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

/* A start whose first scan could not list a container's directory, or the
 * tree, judges the copies in it at the scan that first can, as that first
 * scan would have: one no position names, of a rotation compressed while no
 * agent ran, is read whole, before the file after it -- and not left to the
 * next start, by when the kubelet has deleted it. */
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

    /* While no agent ran: a container that rotated once, the rotation
     * compressed. */
    char side[320], side_dir[320], rotated[352];
    make_log(&v, "side", side, sizeof(side));
    snprintf(side_dir, sizeof(side_dir), "%s/default_web-1_" UID "/side", v.pods);
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", side);
    append_lines(rotated, "copy", 1, 3);
    compress_away(rotated);
    append_lines(side, "live", 1, 2);

    /* The start's first scan may not list that directory: made as somebody
     * else, as the suite runs as root. */
    v.n  = 0;
    v.cp = checkpoint_open(v.positions);
    CHECK(v.cp != nullptr);
    const char *locked = tree ? v.pods : side_dir;
    CHECK(chmod(v.root, 0o755) == 0 && chmod(locked, 0) == 0);
    watcher_config cfg = env_cfg(&v, false);
    CHECK(seteuid(65534) == 0);
    v.w = watcher_new(v.loop, &cfg, v.cp, collect, &v);
    CHECK(seteuid(0) == 0);
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);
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

/* A start after a long outage finds many copies no position names: what
 * they decode into beside the positions is kept within
 * input.max_deleted_bytes, with one read whatever its size -- here, one at
 * a time -- and the others wait on the node, compressed, until there is
 * room, then are read in their turn. */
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

/* A copy that cannot be decompressed -- no room beside the positions, or,
 * here, no permission to write there -- is tried again once a minute, not
 * at every scan, and is counted unreadable under why meanwhile; once it
 * can be, it is read. The container's file after it is read in the
 * meantime: its lines do not wait on the agent's disk. */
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

    /* Made as somebody else, who may not write beside the positions. */
    v.n  = 0;
    v.cp = checkpoint_open(v.positions);
    CHECK(v.cp != nullptr);
    CHECK(chmod(v.root, 0o755) == 0);
    watcher_config cfg = env_cfg(&v, false);
    CHECK(seteuid(65534) == 0);
    v.w = watcher_new(v.loop, &cfg, v.cp, collect, &v);
    uint64_t said = log_said_count(LOG_WARN) + log_suppressed_count();
    if (v.w) {
        watcher_scan(v.w);
        watcher_scan(v.w);
    }
    uint64_t said_again = log_said_count(LOG_WARN) + log_suppressed_count();
    CHECK(seteuid(0) == 0);
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);
    CHECK(v.w != nullptr);
    if (!v.w)
        return;
    CHECK_U64(said_again - said, 0);
    CHECK_U64(metric_get(refused) - refused_before, 1);
    CHECK_U64(metric_get(unreadable), 1);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    /* A minute on, and room for it. */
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

/* The kubelet compresses a rotation between a start's collection of the
 * positions and its first look at the files: the collection found the
 * rotation's file and kept its entry at the plain name, and the look finds
 * only the copy. The entry follows its file into the copy then, as the
 * collection would have had the kubelet been a moment sooner: what was
 * read of the file before the stop is not read again, and what was not is
 * read once -- also when the collection that runs once a minute looks
 * again. */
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

    /* The file grows and rotates, and the agent is killed before it looks. */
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
    /* Now, before the first look. */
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

/* A position made before anything was read of its file has no guard, and
 * takes one at the first write after something was -- also when the file
 * has rotated by then, and its position is only moved from there on. */
static void test_a_rotated_files_position_takes_its_guard(void)
{
    env v;
    env_init(&v);
    v.track = true;

    env_open(&v, false);
    append_lines(v.log, "old", 1, 5);
    watcher_scan(v.w);
    watcher_checkpoint(v.w); /* found, and nothing read of it yet */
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

    /* The next file's is taken while it is at the log's own name, and goes
     * with the position to the rotated name the next look finds it under. */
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

    /* Both are on disk, by the names the positions have now. */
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

/* A deleted file let go while a sink has lines of it: what was not read of
 * it is counted there. Its position stays for the lines the sink has, as the
 * position of a file no longer than what was read of it -- so a start after
 * a kill, finding the file in no copy, counts those lines' bytes and not the
 * rest a second time. */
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

    /* Deleted with its pod: no copy anywhere. Seen gone, then let go at the
     * positions' next write. */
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

/* A file the rules stopped while what was read of it before was not
 * acknowledged -- some of it still in the file's hands, for want of room --
 * deleted with its pod before the agent stops: the stop is written as it
 * stands, and the next start counts what it owed as gone -- once, and not
 * at the stop as well. */
static void test_a_stopped_file_deleted_at_shutdown_is_counted_once(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.hold       = true;
    v.filtered   = true;
    v.room       = 2; /* and the rest waits in the file's hands */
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

/* A rotation the kubelet compressed and deleted while a sink took next to
 * nothing, held past input.max_deleted_bytes and let go: what was not read
 * of it is in the copy, and is read from there once what was is delivered
 * -- nothing of it is counted abandoned. */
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

    /* Rotated, seen so, then compressed at the next rotation. */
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

    /* The sink takes everything again. */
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

/* A file deleted just before the stop, which no look has seen gone. The
 * stop counts what was not sent of it and lets its position go, and the
 * positions written after that do not make it again: the next start has
 * nothing of it to count a second time. */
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
    /* Under its cause: the agent stopped with it not sent. */
    CHECK_U64(abandoned_since(&then, "shutdown"),
              rendered_total("logagent_deleted_bytes_abandoned_total") - abandoned);
    watcher_checkpoint(v.w);
    CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));

    uint64_t gone = rendered_total("logagent_bytes_gone_undelivered_total");
    env_crash_and_start(&v);
    CHECK_U64(rendered_total("logagent_bytes_gone_undelivered_total") - gone, 0);
    env_done(&v);
}

/* A closed file's position that is not on the record is not made again:
 * under the name the file was read by, with the number it had, it would
 * answer for the next file the filesystem hands that number to there -- and
 * on a filesystem that keeps no birth times, start it where the gone one
 * ended. */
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

    /* Quiet past its linger: closed, with the late lines still unconfirmed. */
    struct timespec pause = { .tv_nsec = 20 * 1000 * 1000 };
    nanosleep(&pause, nullptr);
    pump(&v);
    watcher_checkpoint(v.w);
    uint64_t off = 0;
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));

    /* Compressed away, and off the record. */
    CHECK(unlink(rotated) == 0);
    checkpoint_forget(v.cp, st.st_dev, st.st_ino, 0);
    CHECK(!checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));

    /* The checkpoints that follow, while the sink holds the lines and once it
     * confirms them, write nothing back for it. */
    watcher_checkpoint(v.w);
    CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, 0, v.log, &off));
    ack_held(&v);
    pump(&v);
    watcher_checkpoint(v.w);
    CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, 0, v.log, &off));

    env_done(&v);
}

/* A rotated file's position follows the file for as long as it holds bytes
 * no sink has acknowledged, at the last acknowledged byte, and answers for
 * the file at its rotated name -- that is what a restart drains it from. Once
 * everything is acknowledged the position has no consumer and goes: left in
 * the table it would answer for the next file the filesystem gives the inode
 * number to, at the same path the next 0.log. Kept or not, the new 0.log is
 * another inode and is read from its first byte -- once the rotated file has
 * been delivered, since a container's files go out in the order they were
 * written. */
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
    CHECK_U64(off, end); /* acknowledged as it went */

    /* The kubelet rotates by rename, and the writer gets three more lines in
     * behind the rename. A sink takes them and has not confirmed them yet. */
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
    CHECK_U64(off, end); /* kept, at the last byte a sink confirmed */

    /* The new 0.log is not read while the late lines are unconfirmed: what
     * the rotated file holds goes first. */
    v.hold = false;
    append_lines(v.log, "new", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);
    CHECK(!has_message(&v, "new-1"));

    /* The sink confirms the late lines, and the new 0.log is read -- from
     * its first byte, whatever inode it got. The position stays, now at the
     * end of the rotated file: its absence is what tells a later start that a
     * rotation was never read at all, so a drained one has to be on the
     * record. It goes when the file does. */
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

    /* And the kubelet deletes it, as it eventually does. The file is still
     * open here, so a collection that comes first leaves the position to
     * the reading, which drops it once it has seen the file go. */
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
    /* No position file: nothing has ever collected here, so the backlog on the
     * node is not this agent's to deliver. */

    env_open(&v, true);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 0);

    append_lines(v.log, "fresh", 1, 2);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    env_done(&v);
}

/* A file still waiting on its pod's metadata when the agent first starts is
 * backlog like any other under start_position: end -- and stays backlog
 * across a restart that comes before the metadata does, when there is a
 * position file but nothing in memory to say where the file starts. What it
 * was given while it waited is read; what was there before is not. */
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

/* An earlier instance's file deleted before any scan looked -- inotify held
 * on a busy node -- is a deleted file held open all the same: its bytes are
 * held, the budget lets it go, and no position is left for it. */
static void test_a_finished_file_deleted_unannounced_is_a_deleted_file(void)
{
    env v;
    env_init(&v);
    v.track             = true;
    v.hold              = true; /* nothing is ever acknowledged */
    v.room              = 3;    /* and no more than three are taken */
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

/* A rotated file delivering what a stop owed, whose reads fail before the
 * stop, deleted: what is counted is what it owed, not what the rules
 * discarded past the stop. */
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
    uint64_t until = append_lines(v.log, line, 1, 40); /* some 12 KB: three reads */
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
    /* Three records taken, and the reading held there, one read in. */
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
    mono_advance(400); /* past the linger */
    for (int i = 0; i < 20; i++)
        while (watcher_work(v.w))
            ;
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, until - read_to);
    CHECK_U64(abandoned_since(&then, "read_failed"), until - read_to);
    CHECK(size > until);
    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

/* A sink that takes nothing holds every file it has not finished, the
 * kubelet's deleted ones too, and each keeps its bytes on the disk. Past
 * max_deleted_bytes the oldest deleted file is let go -- closed, its unread
 * bytes counted -- and the younger kept, until what is held fits; a rotated
 * file the kubelet has not deleted costs nothing and is kept whatever its
 * size. */
static void test_deleted_files_past_the_budget_are_let_go(void)
{
    env v;
    env_init(&v);
    v.track             = true;
    v.hold              = true; /* nothing is ever acknowledged */
    v.room              = 3;    /* and no more than three are taken */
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
    /* Born apart: a filesystem's birth clock can be as coarse as a tick. */
    append_lines(v.log, line, 1, 40); /* 44 KB, and the oldest */
    usleep(30 * 1000);
    append_lines(second, line, 1, 20); /* 22 KB */
    usleep(30 * 1000);
    append_lines(kept, line, 1, 60); /* 66 KB, and never deleted */
    env_open(&v, false);
    watcher_set_room(v.w, room_left, &v);
    pump(&v);
    int with_all_open = open_fds();

    /* Two of them rotated and deleted, the first before the second; the
     * third rotated only, and still on disk. */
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
    /* The oldest went, the second is what is held. */
    CHECK(gauge_now("logagent_deleted_bytes_held") > 20 * 1024);
    CHECK(gauge_now("logagent_deleted_bytes_held") < 24 * 1024);
    CHECK_U64((uint64_t)open_fds(), (uint64_t)with_all_open - 1);

    /* Under the budget nothing more goes. */
    abandoned = rendered_total("logagent_deleted_bytes_abandoned_total");
    watcher_checkpoint(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total"), abandoned);

    /* A smaller budget on a reload holds from the next look. */
    v.max_deleted_bytes  = 8 * 1024;
    watcher_config fewer = env_cfg(&v, false);
    watcher_reconfigure(v.w, &fewer);
    watcher_checkpoint(v.w);
    watcher_sample_gauges(v.w);
    CHECK_U64(gauge_now("logagent_deleted_bytes_held"), 0);
    CHECK_U64((uint64_t)open_fds(), (uint64_t)with_all_open - 2);
    env_done(&v);
}

/* The budget holds whether or not anything reads the metrics: a node whose
 * sink is down for hours may well have its scraper down too, or none, and
 * the files held open fill its disk all the same. The checkpoint pass --
 * the one that comes round on the agent's own timer -- is what lets go. */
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
    append_lines(v.log, line, 1, 30); /* 33 KB, and the older */
    usleep(30 * 1000);
    append_lines(second, line, 1, 10); /* 11 KB */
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

    /* And reading the gauge lets nothing more go: it is a reading. */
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

/* What there is room for downstream is shared among the files that have
 * something to read. Two containers each a hundred and twenty lines behind,
 * and room for a hundred and twenty-eight: each gets its half in the same
 * pass, where the file the pass reached first used to take all it had and
 * leave the other eight. A file on its own is not held to a share at all,
 * and a file with nothing to read is not counted among those sharing. */
static void test_room_is_shared(void)
{
    env v;
    env_init(&v);
    v.track = true;
    char side[320], idle[320];
    make_log(&v, "sidecar", side, sizeof(side));
    make_log(&v, "idle", idle, sizeof(idle));

    /* A few lines first, so that each file's line length is known: a share
     * is counted in lines and read in bytes. */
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

    /* One file with something to read has all the room there is. */
    v.n = 0;
    while (watcher_work(v.w))
        ;
    v.n = 0;
    append_lines(v.log, "app", 129, 248);
    loop_run_once(v.loop, 50);
    (void)watcher_work(v.w);
    CHECK_U64(said_by(&v, "app"), 120);

    /* A share is never a handful of lines: three files behind and room for
     * a hundred and twenty-eight is two reads of sixty-four, not three of
     * forty-odd, and the third file's turn is the next pass. */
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
    /* A share is lines counted in bytes, so near enough sixty-four: what the
     * first two leave over is a line or two for the third. */
    int got[3] = { said_by(&v, "app"), said_by(&v, "sidecar"), said_by(&v, "idle") };
    int least  = LA_MIN(got[0], LA_MIN(got[1], got[2]));
    CHECK(least <= 8);
    CHECK(got[0] + got[1] + got[2] - least >= 120);
    env_done(&v);
}

/* A stop does not cut a line in two in a rotated file that is not yet read
 * to its end. The file was read as far as there was room for, which ended in
 * the middle of a line as reads sized that way do; then it was rotated; then
 * the agent was stopped. The agent that starts next goes on from the
 * position, so the half line in hand is a line whose other half is still in
 * the file -- as for a live file -- and what arrives, before the stop and
 * after it, is whole lines only. Flushed as the end of a file that is going
 * away, the first half shipped as a record cut short and the second as one
 * that begins in the middle. */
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

    /* The stop: the sinks have room again for whatever is flushed. */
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

/* Files that are waiting take turns at going first. Five files, two of them
 * far behind, and room each pass for one file's share: the two are served
 * turn and turn about, wherever among the five they happen to sit. A pass
 * that began one slot on from where the last began -- rather than after the
 * file the last one served -- begins most passes at a file with nothing to
 * read, and the same waiting file is the first one after it most of the
 * time. */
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

/* What a read is sized by is what the file has been writing lately. Three
 * thousand short lines and then twenty-five hundred long ones: the mean the
 * next read is sized by is the long lines', not something between that the
 * file has not written for thousands of lines. */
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
    /* A long line with its envelope is some 450 bytes, a short one 45, and
     * the mean of all fifty-five hundred is 225. */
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

/* No room downstream is one line's worth of read, to be refused with. A file
 * whose line is taken all the same is not being refused -- the sink that is
 * full is not one its lines go to -- and it is read a share at a time after
 * that, not a line at a time: six hundred and forty lines in tens of reads,
 * where a read a line was six hundred and forty. */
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

    /* But never past what the file itself may have in flight. Sixty-four,
     * none of them acknowledged: the read that follows the sixty-fourth is
     * for one line, which is refused, and one line is what is left in hand
     * -- not a share's worth read into a file that is at its own limit. */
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

/* How far behind the reading is, in bytes of file. A file whose lines cannot
 * be taken -- sixty-four in flight and none acknowledged -- is behind by
 * everything after them, and by more as more is written; when the sinks
 * catch up it is behind by nothing. A file read to its end and not written
 * to since is not even asked about, and one that is not being read on
 * purpose is not behind at all. */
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

    /* The gauge is this number, when it is sampled. */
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

    /* Written to, and the watcher has not heard yet: at its end as far as
     * it knows, and so not asked about. Once it has heard, it is. */
    uint64_t later = append_lines(v.log, "line", 111, 113);
    CHECK_U64(watcher_unread_bytes(v.w), 0);
    loop_run_once(v.loop, 50);
    CHECK_U64(watcher_unread_bytes(v.w), later - more);
    pump(&v);
    CHECK_U64(watcher_unread_bytes(v.w), 0);
    env_done(&v);

    /* A container the filter turns away has a file with lines in it that
     * nobody is going to read. */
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

/* ------------------------------------------------- order in a container -- */

/* The file the container's next instance writes, after a restart: 1.log
 * beside 0.log. */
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

/* A sink is down. The file being read rotates with its records unconfirmed,
 * and the file the container goes on writing waits for it. Then that one
 * rotates too, and the first rotation is compressed away, leaving the first
 * file in the directory under no name at all. The three still go out in
 * the order they were written: each waits for the one before it, whichever
 * name it is known by now. By when the file was created -- or, on a
 * filesystem that keeps no birth times, by the stamp of the name it was
 * rotated to, which the scan after the rotation saw. */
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

    /* The first is delivered: the second is read, and the third waits on. */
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

/* The container rotates twice between two looks: the file being read is
 * renamed, the next one is written and renamed in its turn, and the first
 * rotation is compressed away. The middle file is found by its rotated name
 * and was never read; it still goes after the file written before it, and
 * the live file after both. Birth times are what can tell: the name of the
 * file written first is gone. */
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
    /* A birth time is as fine as the kernel's coarse clock; the kubelet's
     * rotations are seconds apart at the least. */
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

/* A file waiting for one whose records a sink has not confirmed sets no
 * timer of its own. The confirmation is what lets it go, and that brings a
 * pass with it; a timer would wake an idle agent four times a second for as
 * long as the sink is down. */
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

/* The file waited for is delivered in the pass that passes the waiting one
 * over: its last line is read and confirmed at once, and nothing is left in
 * flight to bring another pass. The waiting file is read before the pass is
 * done, whichever of the two the pass came to first: `idle` passes that read
 * nothing start the next one file further on. */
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
    loop_run_once(v.loop, 50); /* inotify reports the line; nothing reads it yet */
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

/* A container that died in the middle of a stack trace: its file ends in an
 * open multiline group. Once the next instance has a file, nothing will be
 * written to the old one again, so the group is closed at the end of it, as
 * a rotated file's is -- and the new instance is read now, not after the
 * flush timeout. (Its own last line waits for that, as any live file's
 * does: the next line could continue it.) */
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
    CHECK_U64((uint64_t)v.n, 0); /* open: the next line may be a frame of it */

    char next[400];
    next_instance(&v, next, sizeof(next));
    append_lines(next, "after", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3); /* the new file's last line is open in its turn */
    CHECK(v.n > 0 && strncmp(v.msg[0], "boom", 4) == 0);
    CHECK(has_message(&v, "after-2"));
    env_done(&v);
}

/* A container whose last output had no newline: the runtime writes it at
 * the exit as a partial line, and nothing closes it. Once the next instance
 * has a file, nothing will, and that line is the dead instance's last: it
 * goes out at once, ahead of the next instance's lines. Held for the
 * linger the old file is kept open for, it went out after them, cut. */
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

/* A group a fragment of the other stream opened inside is delivered before
 * that fragment closes, and its acknowledgement may not carry the position
 * past the fragment's first byte. Nor may it rest inside the group: a
 * restart there read the group's tail with no head before it, and shipped
 * it as a record of its own, after the whole trace was delivered. It rests
 * where the group starts, and a restart reads the trace again, whole. */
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
    /* The group's sink takes it; the fragment's has not yet. */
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

/* Multiline auto settles how a stream groups on the first line that shows it,
 * for the life of the file, and the positions keep it so that a restart goes
 * on grouping that way. A file the agent is behind on when it rotates settles
 * it while it drains under its rotated name: kept there too, or a restart
 * that resumes the drain decides again on the line it resumes on, and groups
 * what it reads again differently from what it delivered. */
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
    watcher_checkpoint(v.w); /* its entry, with no voice yet */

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

/* The sinks are told to send what they hold once the file waited for is
 * spent -- once a wait. A line written to that file after the rename, and
 * read after the sinks were told, is part of what the wait is for: they are
 * told again. */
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

/* A sink takes being told as meant for the one request it then sends, and
 * what it holds of the file waited for can be more than a request carries.
 * When part of that is confirmed and part is not, the rest is in the sink's
 * hand, in a batch nothing more will come to fill: the sinks are told again,
 * at each such step and not while nothing has moved. Told once, the rest
 * sits out batch_timeout and the file behind it is not read for as long. */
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

    /* A request went and was confirmed: two of the six. */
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

    /* The last of it: nothing waits, and nothing is asked. */
    ack_held(&v);
    pump(&v);
    CHECK(has_message(&v, "b-3"));
    CHECK_U64((uint64_t)g_stalls, 3);
    env_done(&v);
}

/* The sinks are told in the pass that spends the file waited for, whichever
 * of the two the pass came to first: `idle` passes that read nothing start
 * the next one file further on. */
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
    loop_run_once(v.loop, 50); /* inotify reports the line; nothing reads it yet */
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

/* An earlier instance's file that cannot be read holds nobody back. While
 * its container runs, a failed read is asked again when the file next
 * changes; once the next instance has a file, the old one never changes
 * again, and what could not be read of it is as read as it will ever be. */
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

    /* From here the descriptor answers every read with an error, as a
     * directory's does, and the container's last lines cannot be read. */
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

/* ------------------------------------------------------------- dirread -- */

/* Every entry once, across as many reads as the directory takes: two hundred
 * names of sixty bytes are twenty kilobytes of entries, ten times the
 * reader's buffer. With its type, and from the start again after a rewind. */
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
    for (int lap = 0; lap < 2; lap++) {
        if (lap == 0)
            CHECK(dirread_open(&d, root));
        else
            CHECK(dirread_rewind(&d));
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
            /* The second lap stops half way, for the rewind below. */
            if (lap == 1 && files == FILES / 2)
                break;
        }
        if (lap == 0) {
            CHECK_U64((uint64_t)files, FILES);
            CHECK_U64((uint64_t)dots, 2);
            CHECK_U64((uint64_t)subs, 1);
            CHECK_U64((uint64_t)other, 0);
            CHECK_U64((uint64_t)d.error, 0);
            /* The end stays the end. */
            CHECK(dirread_next(&d, nullptr) == nullptr);
            CHECK_U64((uint64_t)d.error, 0);
        } else {
            CHECK_U64((uint64_t)files, FILES / 2);
        }
    }
    /* And after a rewind part of the way through, the whole of it again. */
    CHECK(dirread_rewind(&d));
    int all = 0;
    while (dirread_next(&d, nullptr) != nullptr)
        all++;
    CHECK_U64((uint64_t)all, FILES + 3);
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

/* What cannot be opened says why as open(2) does, and a read that fails says
 * so in error rather than as an end: a directory removed while it was open
 * reads as ENOENT -- which the scan takes for a directory with nothing in it
 * -- and a descriptor that is not one any more as EBADF. Both stay. */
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

/* ---------------------------------------------- how an instance ended -- */

/* The second the instance below ended in: 2026-08-21T09:00:05Z, after the
 * lines' TS. */
static constexpr uint64_t ENDED_S = 1787302805;

/* The pods, as far as these cases need them: the one container there is,
 * whose instance `instance` -- and every one before it -- has ended when
 * `ended` says so, and what the status says of how. */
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

/* The status as of now, which the watcher is told of as the agent's is: by
 * the pods having changed. */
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

/* With input.termination_records, the log of a container instance that has
 * ended is followed by one record more: how the instance ended, as the pod's
 * status says. It is not a line of the file -- its severity and fields are
 * given with it -- and it is the same record whenever it is made: its time
 * is the end of the second the instance finished in, and it ends one byte
 * past the file, where no line does. Its acknowledgement settles the file's
 * end, and it is made once. */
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

    /* Killed for its memory: the status says so. */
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

    /* Once: whatever passes, however long, and a look at the tree. The file
     * is let go like any that is finished with. */
    mono_advance(400); /* past the linger */
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_U64(watcher_source_count(v.w), 0);
    CHECK_U64(ends_said() - said, 1);

    /* And a start after it finds it said. */
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    env_done(&v);
}

/* A clean exit is no error, and is said on stdout; a signal is named. */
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

/* A file is not opened again once it is read and acknowledged to its end and
 * nothing more will be written to it. So a start is told which files still
 * owe the record: an agent that stops with the record made and not
 * acknowledged makes it again, as it reads again what was not acknowledged;
 * so does one that was not running when the container ended. Acknowledged,
 * it is not made again. */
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

    /* The record is with a sink that has not confirmed it when the agent
     * stops. Every line has been: the position is the file's end. */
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
    CHECK_U64((uint64_t)v.n, 4); /* and no line read again */
    CHECK_STR(v.msg[3], "container terminated: Error (exit code 1, restart 0)");

    /* Confirmed this time. */
    mono_advance(400);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 0);
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 2);
    env_done(&v);

    /* The container ends while no agent runs: the one that was killed had
     * read its log to the end, and written that down. */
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

/* Off, which is the default, nothing is made and nothing is written down
 * about it; and turned on, the setting is about the files read from then
 * on: a log read to its end before is not opened for it. */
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

    /* Turned off, what was owed is not: a start with it off makes nothing,
     * and nor does a later one with it on again. */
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
    v.meta = true; /* the pods are known all the same: the file is not opened */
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

/* The setting is one a reload applies: on, the logs being read owe their
 * end from then; off, none does. */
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

    /* Turned off with a record made and not confirmed: that is not owed
     * either, to a start that has the setting on again. */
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

/* The status that says how an instance ended comes after the file's end,
 * by as long as the kubelet takes to report it: the file waits for it past
 * its linger -- closed like any finished file, and not let go -- for a time
 * and no longer, and not at all for a status that will never say. A file
 * that goes without is counted. */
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

    /* Ended, and how is not known yet. */
    pods_say(true, POD_END_NOT_YET, 0, 0, "");
    pump(&v);
    mono_advance(400); /* past the linger */
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    CHECK_U64(watcher_source_count(v.w), 1);
    CHECK(src->fd < 0); /* a descriptor is not what waits */
    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    mono_advance(400);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 0);
    CHECK_U64(ends_unknown() - unknown, 0);
    env_done(&v);

    /* Never said in time. */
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
    /* And not owed any more: a start does not open the file for it. */
    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    env_done(&v);

    /* A status that has moved on: not waited for. */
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

/* The next instance's log does not wait for the status of the one before:
 * its lines go out, and the record of how that one ended when it is known. */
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

    /* Restarted: the kubelet's next file is there before any status. */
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

/* A sink with no room turns the record away like any other; it is offered
 * again, and made once. */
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
    CHECK_U64(watcher_source_count(v.w), 1); /* not let go before it is said */
    v.room = 0;
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_U64((uint64_t)v.n, 3);
    env_done(&v);
}

/* A finished file whose last bytes have no newline lets them go when it is
 * closed, as a record cut short. The record of how the instance ended comes
 * after that one, and the file is closed and let go all the same. */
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
    CHECK_U64((uint64_t)v.made, 0); /* not ahead of what the file still holds */
    mono_advance(400);              /* past the linger */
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

/* A pod that is deleted takes its logs with it within a second of its
 * containers' end, sooner than its status reaches the agent: a log that is
 * deleted is its instance's last file still, as one rotated away is not,
 * and says how the instance ended -- read through the descriptor that is
 * open, or closed already and waiting for the status. */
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

/* The file's last change, moved by `by` seconds. */
static void touch_by(const char *path, long by)
{
    struct stat st;
    CHECK(stat(path, &st) == 0);
    struct timespec at[2] = { st.st_atim, st.st_mtim };
    at[1].tv_sec += by;
    CHECK(utimensat(AT_FDCWD, path, at, 0) == 0);
}

/* An instance that could not be started writes nothing, and its log can be
 * found when its status already says it ended: an empty file nothing will
 * be written to, which is not opened to be read. It is for its end, when it
 * was made since the setting came on -- and not when it is older, which is
 * every silent init container a node has: turning the setting on says
 * nothing of those, at the start it is turned on with or at a later one. */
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

    /* The next instance cannot be started, and its status says so before a
     * look finds its log. */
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
    CHECK_U64((uint64_t)v.made, 1); /* once */
    env_restart(&v, false);
    pump(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1); /* also by the next start */

    /* And one more, started and ended while no agent runs. */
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

    /* Turned off and on again, the setting is new: what was made while it
     * was off is as old as what was there before it ever was on. */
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

/* A read that fails leaves a file with more in it than was read, and with
 * nothing to hand over: the record of how the instance ended does not go
 * ahead of the lines a later look reads, and is made once, after them. */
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
    mono_advance(400); /* closed, and found again longer than it was read */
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

/* How many files the ends file says owe their record. */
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

/* A log rotated while no agent runs is found again under its rotated name,
 * and its position with it. Under that name it is not its instance's last
 * file: what was written down of it owing the record goes when the
 * position is found to be a rotated file's. */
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

/* A log the kubelet rotated away is not its instance's last file: the
 * record follows the file the instance was writing when it ended. */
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

/* One series of a counter that says its cause, as it stands. */
static uint64_t cause_now(const char *family, const char *cause)
{
    return metric_get(
        metrics_series(metrics_define(family, METRIC_COUNTER, "", "cause"), cause));
}

/* A log file that may not be opened, and a directory that may not be
 * listed, are counted under what the kernel said was wrong: a permission
 * here, and nothing under any other cause. The operator who reads the count
 * is told to look at the pod's security context, and not at the disk. A
 * directory that cannot be listed hides every file under it, and with the
 * tree's own directory that is every log on the node: it is counted, each
 * scan that finds it so. */
static void test_a_refusal_is_counted_under_its_cause(void)
{
    env v;
    env_init(&v);
    append_lines(v.log, "app", 1, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    /* Two files that may not be opened: the one being written, and one
     * rotated away unread. */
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

    /* The suite runs as root, whom no mode keeps out: the scan is made as
     * somebody else. */
    CHECK(chmod(v.root, 0o755) == 0 && chmod(locked, 0) == 0 && chmod(shut_dir, 0) == 0);
    CHECK(chmod(rotated, 0) == 0);
    CHECK(seteuid(65534) == 0);
    watcher_scan(v.w);
    CHECK(seteuid(0) == 0);
    /* A process that has changed who it is may no longer be traced, and
     * the leak check at exit is a tracer. */
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);

    CHECK_U64(cause_now("logagent_file_open_errors_total", "permission") - open_permission, 2);
    CHECK_U64(rendered_total("logagent_file_open_errors_total") - open_all, 2);
    CHECK_U64(cause_now("logagent_dir_read_errors_total", "permission") - dir_permission, 1);
    CHECK_U64(rendered_total("logagent_dir_read_errors_total") - dir_all, 1);

    /* Let in again, both are read from their start, and nothing more is
     * counted. */
    CHECK(chmod(locked, 0o644) == 0 && chmod(shut_dir, 0o755) == 0 && chmod(rotated, 0o644) == 0);
    v.n = 0;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 9);
    CHECK(has_message(&v, "locked-1") && has_message(&v, "shut-3") && has_message(&v, "rotated-2"));
    CHECK_U64(rendered_total("logagent_file_open_errors_total") - open_all, 2);
    CHECK_U64(rendered_total("logagent_dir_read_errors_total") - dir_all, 1);

    /* The tree's own directory, gone: a pod's directory that is gone is a
     * pod deleted, and this one is every log on the node. */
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

/* A compressed copy that a position names and that may not be opened is
 * counted the same way: what it owes is not read while that lasts, and is
 * read when it is let in. */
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

    /* Killed, and started as somebody the copy's mode keeps out: the suite
     * runs as root, whom none does. The positions are collected before
     * that, as a start collects them before it has a watcher. */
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
    CHECK(seteuid(65534) == 0);
    watcher_config cfg = env_cfg(&v, false);
    v.w                = watcher_new(v.loop, &cfg, v.cp, collect, &v);
    CHECK(seteuid(0) == 0);
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);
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

/* A watch the kernel refuses is counted under why it did: its limit, which
 * is the user's on the whole node, is not a permission and is not memory.
 * One it has no entry for -- the path is gone -- is nothing to count. And
 * a file without a watch is read all the same, by the scan. */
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

/* One series of a gauge that says its cause, as it stands; with no cause,
 * the one series of a gauge that has none. */
static uint64_t state_now(const char *family, const char *cause)
{
    return metric_get(metrics_series(
        metrics_define(family, METRIC_GAUGE, "", cause ? "cause" : nullptr), cause));
}

/* A scan made as somebody whom a mode keeps out: the suite runs as root,
 * whom none does. */
static void scan_as_nobody(env *v)
{
    CHECK(seteuid(65534) == 0);
    watcher_scan(v->w);
    CHECK(seteuid(0) == 0);
    /* A process that has changed who it is may no longer be traced, and
     * the leak check at exit is a tracer. */
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);
}

/* What a scan could not open or list is so until a scan can, and is said
 * as that: how many files and directories, under why. The counts of the
 * attempts rise with every scan and say nothing between two of them: read
 * over a window, files as shut as before were no trouble for as long as no
 * scan came. */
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

    /* One of the two files let in: one is left, and the directory. */
    CHECK(chmod(rotated, 0o644) == 0);
    scan_as_nobody(&v);
    CHECK_U64(state_now("logagent_files_unreadable", "permission"), 1);
    CHECK_U64(state_now("logagent_dirs_unreadable", "permission"), 1);

    /* All of them: nothing is. */
    CHECK(chmod(locked, 0o644) == 0 && chmod(shut_dir, 0o755) == 0);
    v.n = 0;
    scan_as_nobody(&v);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 9);
    CHECK_U64(rendered_total("logagent_files_unreadable"), 0);
    CHECK_U64(rendered_total("logagent_dirs_unreadable"), 0);

    /* The tree's own directory gone is one directory that cannot be
     * listed, for another reason, and back it is none. */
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

/* The same for a watch: as many as the last scan could not set, under why
 * the kernel refused them, until a scan sets them. */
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

    /* Refused for something else at the next scan, they are that. */
    watches_refused_with = ENOMEM;
    watcher_scan(v.w);
    watches_refused_with = 0;
    CHECK_U64(state_now("logagent_watches_unset", "limit"), 0);
    CHECK_U64(state_now("logagent_watches_unset", "memory"), first);
    CHECK_U64(rendered_total("logagent_watches_unset"), first);

    /* And set, none is. The file was read all the while. */
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64(rendered_total("logagent_watches_unset"), 0);
    CHECK(has_message(&v, "late-2"));
    env_done(&v);
}

/* And for the files past input.max_open_files: as many as the last scan
 * left unopened, until it leaves none. */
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

/* A file that is open and whose last read failed cannot be read either,
 * and is said with those that cannot be opened, under a cause of its own:
 * as the metrics are read, since a read fails and works again between two
 * scans, and for as long as none has worked. */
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

    /* The descriptor, swapped for one that may only be written. */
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

    /* A scan asks again, is failed again, and takes nothing back. */
    watcher_scan(v.w);
    pump(&v);
    CHECK(src->read_failed);
    watcher_sample_gauges(v.w);
    CHECK_U64(state_now("logagent_files_unreadable", "read"), 1);

    /* Readable again, it is read at the next scan, and is none. */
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

/* A rate over a cause begins before its first failure: every cause of a
 * file that cannot be opened, of a directory that cannot be listed, of a
 * watch that cannot be set and of bytes let go unread is a series from the
 * start, at zero. So is every cause of what a scan could not do, which an
 * alert reads as it stands. */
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
    test_run("watcher/a-dead-instances-last-partial-line-goes-first",
             test_a_dead_instances_last_partial_line_goes_first);
    test_run("watcher/a-rotated-files-voice-is-kept", test_a_rotated_files_voice_is_kept);
    test_run("watcher/a-position-rests-outside-a-group-the-other-stream-crossed",
             test_a_position_rests_outside_a_group_the_other_stream_crossed);
    test_run("watcher/a-late-line-is-asked-for-too", test_a_late_line_is_asked_for_too);
    test_run("watcher/the-sinks-are-told-in-the-pass-that-spends-the-file",
             test_the_sinks_are_told_in_the_pass_that_spends_the_file);
    test_run("watcher/an-earlier-instance-that-cannot-be-read-holds-nobody",
             test_an_earlier_instance_that_cannot_be_read_holds_nobody);
}
