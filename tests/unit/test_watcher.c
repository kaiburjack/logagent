/* Tests where the agent starts reading a file, with a real watcher on a real
 * directory tree.
 *
 * The main subject is a saved position that is not inside the file it names.
 * A position is saved only after every sink has acknowledged it, so every byte
 * before it was delivered. This is why the agent can decide what to do when a
 * file is shorter than its position. The tests below check each case. Two
 * related cases are tested elsewhere. A file truncated in place while the
 * agent runs is read again from the start, and test_tailer.c checks that. A
 * first run with no positions file is tested in this file.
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

/* Lets a test make inotify_add_watch fail. A test cannot make the kernel
 * refuse a watch on demand, because the watch limit is per user and covers
 * every process on the node, and the permission comes from a security policy.
 * So the suite wraps the C library's inotify_add_watch. If
 * watches_refused_with is not zero, the wrapper fails with that errno.
 * Otherwise it calls the library. The linker installs the wrapper (--wrap, see
 * the Makefile). A definition under the library's own name would be a
 * duplicate in a static link, because the library defines the call in one
 * object with the rest of inotify. No source calls the wrapper by this name,
 * so it is marked maybe_unused. */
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
    /* The namespace and container of each record's source. Routing rules and
     * Loki stream labels are built from these. */
    char ns[SINK_MAX][64];
    char ctr[SINK_MAX][64];
    int  n;

    /* If false, entries are captured and never acknowledged, so every
     * position stays where the watcher started the file. Most tests want
     * this, because they check where reading starts. If true, each entry takes
     * an in-flight slot as in the pipeline and is acknowledged at once. If
     * `hold` is also set, the entry stays unacknowledged until ack_held(),
     * like a sink that has the record but has not acknowledged it yet. */
    bool track;
    bool hold;
    /* How long a retired file stays open after its last byte. Zero means the
     * watcher's default of one minute. */
    uint64_t linger_ms;
    /* input.read_interval for the watcher. Zero, the default here, reads
     * every line as soon as it is written. */
    uint64_t read_interval_ms;
    /* Whether the watcher gets an input filter and a routing check. These
     * are verdict_now() and unroutable_now() below, which return one result
     * for the single container. */
    bool filtered;
    /* enrich.workload_metrics. */
    bool workload;
    /* input.max_deleted_bytes. Zero, the default here, keeps all deleted
     * files open. */
    uint64_t max_deleted_bytes;
    /* input.max_open_files. Zero means 32. */
    uint32_t max_open_files;
    /* Total number of entries the downstream side can take. room_left()
     * reports from it, and collect() refuses entries past it. Zero means no
     * limit. */
    int room;
    /* Only count the entries and store none of them, for a test that reads
     * thousands of lines and checks how they are read, not their content. */
    bool uncounted;
    /* input.termination_records, and the time limit for a pod status to
     * arrive (one minute if zero). If `meta` is set, the watcher gets the pod
     * cache even without termination records. */
    bool     ends;
    bool     meta;
    uint64_t end_wait_ms;
    /* Number of entries the watcher created itself (entry.made), and the
     * fields of the last one. */
    int          made;
    log_severity made_severity;
    log_stream   made_stream;
    uint64_t     made_ts, made_end, made_safe;
    char         made_fields[256];
    bool         made_src_live; /* its source path ends in .log */
    /* Source of the last entry. */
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

/* Current results of the input filter and the routing check for the
 * container. Tests change them to cover a filter or a rule that changes after
 * the container's log has rotated. */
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

/* Acknowledges every held entry, as when the sinks catch up. */
static void ack_held(env *v)
{
    for (int i = 0; i < v->nheld; i++)
        source_ack(v->held[i].src, v->held[i].seq);
    v->nheld = 0;
}

/* Acknowledges the first `n` held records and keeps the rest, as when a
 * sink's request carried only part of the records the sink held. */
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

/* Creates the directories for <pods>/default_web-1_<uid>/<container>/0.log,
 * the layout the watcher expects, and writes the log's path to `out`. */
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

/* Appends CRI lines with the messages "<prefix>-<from>" to "<prefix>-<to>".
 * Returns the file's size afterwards, because a position is a byte offset. */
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

/* Same as append_lines(), but stamps each line with the current time, as a
 * runtime does. The agent identifies a compressed copy by the timestamps of
 * its lines. */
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

/* Adds an entry to the positions file by hand, in format version 1. This is
 * the only way to create a position that does not match the file, which is
 * what these tests need. */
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

/* Same as record_position(), in the format this version writes. The entry
 * stores the file's birth time next to its inode, so that the agent can tell
 * the file from a later file that reuses the inode number. */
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

/* Writes a positions file with no entries. The file shows that the agent has
 * run on this node before, which is what start_position depends on. */
static void record_nothing(const env *v)
{
    FILE *f = fopen(v->positions, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 1\n");
        fclose(f);
    }
}

/* Same as record_nothing(), in the format this version writes. That format
 * keeps an entry for a rotated file after the file is read to its end, so a
 * rotated file without an entry was never read. */
static void record_nothing_v2(const env *v)
{
    FILE *f = fopen(v->positions, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 2\n");
        fclose(f);
    }
}

/* The pod cache for the termination record tests. Defined with those
 * tests. */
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

/* Simulates a clean restart of the agent. Writes the positions, then starts a
 * new watcher on the same tree. */
static void env_restart(env *v, bool start_at_end)
{
    watcher_checkpoint(v->w);
    watcher_free(v->w);
    checkpoint_close(v->cp);
    env_open(v, start_at_end);
}

/* Simulates a kill of the agent. Positions not yet written to the positions
 * file are lost. A new watcher starts on the same tree with the positions as
 * they were last written. */
static void env_crash(env *v, bool start_at_end)
{
    watcher_free(v->w);
    checkpoint_close(v->cp);
    env_open(v, start_at_end);
}

/* Simulates a kill and a new start of the agent. The positions file is
 * reopened as last written and cleaned up as a start does before it creates a
 * watcher. Entries of files that are gone are dropped, or moved to the
 * kubelet's compressed copies if those hold bytes not yet delivered. Then a
 * new watcher starts on the same tree. Records that a sink held are lost with
 * the process. */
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

/* Does what the kubelet does to a rotated log at the next rotation. Writes
 * "<path>.gz" next to it and removes the file. */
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
    if (ctx && gzip_stream_begin(ctx, &out, len) == 0 &&
        gzip_stream_feed(ctx, &out, text, len) == 0 && gzip_stream_end(ctx, &out) == 0) {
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

/* Creates an empty file at `path` with the inode number `want`, the number of
 * a file just deleted. Returns false if the filesystem does not reuse that
 * number within the next 4096 files created. */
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

/* Sets input.max_open_files on the running watcher, as a reload does. */
static void set_max_open_files(env *v, uint32_t n)
{
    watcher_config cfg = env_cfg(v, false);
    cfg.max_open_files = n;
    watcher_reconfigure(v->w, &cfg);
}

/* Returns the room left downstream, from env.room. Defined below. */
static uint32_t room_left(void *ud);
static uint64_t gauge_now(const char *name);

/* Appends `text` unchanged, for example a line the runtime has not
 * finished. */
static void append_raw(const char *path, const char *text)
{
    FILE *f = fopen(path, "ae");
    CHECK(f != nullptr);
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

/* Runs the event loop eight times and reads until nothing is left after each
 * run. The loop wait lets inotify report the writes, so an append made after
 * the watcher started is seen, as in the agent. */
static void pump(env *v)
{
    for (int round = 0; round < 8; round++) {
        loop_run_once(v->loop, 10);
        while (watcher_work(v->w))
            ;
    }
}

/* Runs one loop iteration without waiting, then reads until nothing is
 * left. This is the smallest step the agent takes. */
static void pass(env *v)
{
    loop_run_once(v->loop, 0);
    while (watcher_work(v->w))
        ;
}

/* Runs loop iterations until `want` entries have been read or `ms` has
 * passed. Returns the time taken in milliseconds. */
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

/* Returns the index of the first entry read with the message `msg`, or
 * -1. */
static int position_of(const env *v, const char *msg)
{
    for (int i = 0; i < v->n; i++)
        if (strcmp(v->msg[i], msg) == 0)
            return i;
    return -1;
}

/* Returns a counter's total, parsed from the rendered /metrics text instead
 * of looked up in the registry. A lookup creates the family if it is missing,
 * and a family created here would put this file's help text into the agent's
 * /metrics. Reading the rendered text also checks that the counter is
 * exported, which is the only way an operator sees it. Tests compare two
 * readings, because the registry is global and keeps its values between
 * tests. */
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
        /* The HELP and TYPE lines also contain the name, but they start with
         * '#'. Matching the name at the start of the line skips them. */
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

/* A snapshot of logagent_deleted_bytes_abandoned_total by cause.
 * abandoned_since() returns how much the count under `cause` grew since the
 * snapshot. It returns UINT64_MAX if the count under any other cause also
 * grew, which no test expects. */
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

/* The number of files read from their first byte because their saved
 * position belonged to another file, and the bytes those files held. */
static uint64_t reread_files(void)
{
    return rendered_total("logagent_files_reread_total{why=\"another_file\"}");
}

static uint64_t reread_bytes(void)
{
    return rendered_total("logagent_reread_bytes_total{why=\"another_file\"}");
}

/* --------------------------------------- positions that match the file -- */

static void test_position_inside_the_file_reads_the_rest(void)
{
    env v;
    env_init(&v);

    uint64_t after_four = append_lines(v.log, "old", 1, 4);
    append_lines(v.log, "old", 5, 10);
    record_position(&v, v.log, after_four);

    env_open(&v, true);
    pump(&v);

    /* The six lines after the position are read, and none of the first
     * four. */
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

    /* Lines written later are still read. Starting at the end does not stop
     * reading. */
    append_lines(v.log, "fresh", 1, 2);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK(has_message(&v, "fresh-1"));

    env_done(&v);
}

/* -------------------------------- positions that do not match the file -- */

/* Checks that a position past the end of the file, saved without a birth
 * time, makes the agent read the file from the start. Only the inode number
 * and the name match, and a rotation while the agent was down can give both
 * to a new 0.log. So the position may belong to another file. */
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
    /* An unclean shutdown can leave this state. The position survived but the
     * bytes it covers did not, because the position was fsynced and the log
     * was not. All ten lines were delivered before the position was written,
     * so none of them is pending. */
    record_born_position(&v, v.log, size + 4096);

    env_open(&v, true);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 0);
    CHECK(!has_message(&v, "old-1"));
    CHECK(!has_message(&v, "old-10"));

    env_done(&v);
}

/* Checks input.read_interval. A line written after a pause is read at once,
 * and so are the next few, because a short burst is not steady writing. The
 * fourth read in a row within one interval marks the file as steadily
 * written. From then on, new lines are delayed until the interval ends, and
 * then all of them are read together. An interval with no writes ends this,
 * and the next line is read at once again. */
static void test_steady_writing_is_read_once_an_interval(void)
{
    env v;
    env_init(&v);
    v.read_interval_ms = 400;
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    /* Four lines within one interval, with a pass after each. Each line is
     * read by the pass after it. */
    for (int i = 1; i <= 4; i++) {
        append_lines(v.log, "burst", i, i);
        CHECK_U64(passes_until(&v, i, 300) < 300, 1);
        CHECK_U64((uint64_t)v.n, (uint64_t)i);
    }
    uint64_t held_at = now_mono_ms();

    /* Now the agent reads the file only on its timer. New lines are not read
     * by the passes in the next quarter of the interval... */
    append_lines(v.log, "steady", 1, 3);
    (void)passes_until(&v, 5, 100);
    CHECK_U64((uint64_t)v.n, 4);
    append_lines(v.log, "steady", 4, 6);
    pass(&v);
    CHECK_U64((uint64_t)v.n, 4);

    /* ...and all of them are read when the interval ends, not before. */
    (void)passes_until(&v, 10, 2000);
    CHECK_U64((uint64_t)v.n, 10);
    CHECK(now_mono_ms() - held_at >= 350);
    CHECK_U64((uint64_t)count_message(&v, "steady-1"), 1);
    CHECK_U64((uint64_t)count_message(&v, "steady-6"), 1);

    /* The timer read found new lines, so the agent reads only on the timer
     * for another interval. */
    uint64_t again_at = now_mono_ms();
    append_lines(v.log, "more", 1, 1);
    (void)passes_until(&v, 11, 100);
    CHECK_U64((uint64_t)v.n, 10);
    (void)passes_until(&v, 11, 2000);
    CHECK_U64((uint64_t)v.n, 11);
    CHECK(now_mono_ms() - again_at >= 250);

    /* One interval with no writes, and one more for the timer read that finds
     * no new lines. Then the agent reads on each write again. A line is read
     * as soon as it is written. The next line, written right after the first
     * one is read, is also read at once. A watcher that still read on its
     * timer would leave that line unread for a whole interval, because it
     * has just read the file. */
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

/* Checks that with no read interval, every line is read by the pass after
 * it, however quickly the lines are written. */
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

/* Checks that a watcher can be freed while it reads a file only on its
 * timer. The file's descriptor is not in the loop then, so freeing must not
 * try to remove it. The timer that would have read the file must not fire
 * after the watcher is gone. */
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
    CHECK_U64((uint64_t)v.n, 4); /* delayed */

    watcher_free(v.w);
    /* In the agent, too, the loop runs after the watcher is freed, for the
     * drain. */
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

    /* Offset zero is both the end of the surviving bytes and the start of the
     * file, so both choices give the same result here. */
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

/* Checks the case where more events happen under the pods directory than the
 * kernel's inotify queue holds. The kernel drops the events that do not fit
 * and reports only an overflow. The agent counts the overflow and rescans
 * everything. A line whose event was dropped is read at once, not at the next
 * scan a minute later. The test also checks logagent_inotify_watches. There
 * are four watches here (the pods directory, the pod's directory, the
 * container's directory and the file), and two more for a second
 * container. */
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

    /* Each iteration makes two events, a create and a delete. No two events
     * in a row are equal, so the kernel cannot merge them. Nothing reads the
     * events meanwhile. */
    char churn[320];
    snprintf(churn, sizeof(churn), "%s/churn", v.pods);
    for (unsigned long i = 0; i < queue / 2 + 64; i++) {
        int fd = open(churn, O_CREAT | O_WRONLY | O_CLOEXEC, 0o600);
        if (fd >= 0)
            close(fd);
        unlink(churn);
    }
    /* The queue is full, so the event for this write is dropped. */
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
    /* No events were dropped since, so the overflow count is still 1. */
    CHECK_U64(rendered_total("logagent_inotify_overflows_total") - before, 1);
    env_done(&v);
}

/* Checks that the watcher identifies a tailed file by its inode number and
 * its birth time. The filesystem frees an inode number with its file and
 * gives it to the next file created. With a log rotated every few seconds,
 * that next file is the next one read. The positions cleanup (checkpoint_gc)
 * calls watcher_tails() for a file that has no name left. A file that only
 * had the same number as a file being read is not being read. If the number
 * alone counted, each cleanup would keep one such stale entry for as long as
 * the number is in use. The file being read keeps its entry, whether its last
 * name is gone or not. */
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
    /* A birth time of 0 (unknown) matches by inode number alone. */
    CHECK(watcher_tails(v.w, st.st_dev, st.st_ino, 0));
    CHECK(!watcher_tails(v.w, st.st_dev, st.st_ino + 1, born));

    static const uint64_t MINUTE = UINT64_C(60000000000);
    uint64_t              off    = 0;
    if (born) {
        CHECK(!watcher_tails(v.w, st.st_dev, st.st_ino, born - MINUTE));
        CHECK(!watcher_tails(v.w, st.st_dev, st.st_ino, born + 1));

        /* Three earlier files had this number. Each was read and is gone. */
        for (unsigned i = 1; i <= 3; i++)
            checkpoint_place(v.cp, st.st_dev, st.st_ino, born - i * MINUTE, 4096 * i, v.log);
        checkpoint_gc(v.cp, nullptr);
        for (unsigned i = 1; i <= 3; i++)
            CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born - i * MINUTE, v.log, &off));
    } else {
        printf("  (the births not compared: none on this filesystem)\n");
    }
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));

    /* The file's name is removed, and nothing has been read since. The
     * cleanup keeps the entry because the watcher still reads the file. */
    CHECK(unlink(v.log) == 0);
    checkpoint_gc(v.cp, nullptr);
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));

    /* With the watcher freed, nothing reads the file, so the cleanup drops
     * the entry. */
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

/* Checks that a shrink is detected only once. The position saved after it is
 * the end of the surviving bytes, so at a second restart on the same tree the
 * position matches the file. The first restart's decision does not have to be
 * made again. */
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
    CHECK_U64(shrinks() - first, 0); /* the position now matches the file */

    env_done(&v);
}

static void next_instance(const env *v, char *out, size_t cap);

/* Checks a finished file that is shorter than its position. This is the file
 * of an earlier container instance, and its tail never reached the disk
 * because the node went down uncleanly. The file is not opened, because it is
 * read to its end and gets no more writes. Its position is still moved to its
 * end, so a later scan or a restart finds nothing to decide. A position left
 * past the end would make every scan detect and count the shrink again, every
 * ten seconds for as long as the kubelet keeps the file. For a DaemonSet's
 * pod that is forever, and operators read that count as the node losing
 * writes. If the file grows after all, the new bytes are read, because the
 * position is its end and not a point past it that the new lines stay
 * below. */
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

    /* After the positions are saved, a restart detects no shrink. */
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

    /* Lines added later, fewer bytes than were lost, are read. */
    append_lines(v.log, "late", 1, 2);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "late-1"), 1);
    CHECK_U64((uint64_t)count_message(&v, "late-2"), 1);
    env_done(&v);
}

/* Checks that a file found shorter than its position, and then written past
 * its old end, is read once. The file's guard is the bytes that the previous
 * run read just before the saved position. That guard came from the tail that
 * never reached the disk, and once the file is that long again it holds other
 * bytes there. If the guard were kept, the next restart would decide that the
 * file is a different one, and would read and send every byte again. */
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

    /* The node went down while the last two lines were only in the page
     * cache. */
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

/* Checks a file truncated in place while the agent is down and then written
 * again, past the point where its guard was taken but short of its position.
 * All its content is new. Its length only shows that it is short, which is
 * also true of a file that lost its tail. The guard distinguishes the two,
 * and this file is read from its first byte. It is read only once, because the
 * stale guard is dropped and does not make the next start treat the file as
 * another file. */
static void test_a_file_rewritten_short_of_its_position_is_read_from_the_start(void)
{
    env v;
    env_init(&v);
    v.track = true;

    append_lines(v.log, "old", 1, 8);
    env_open(&v, false);
    pump(&v);
    watcher_checkpoint(v.w); /* guard at the end of the eighth line */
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

/* Checks that a shrunken file does not make other files restart from the
 * beginning. The decision is made per source, and one scan makes it for
 * several files at once. */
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

/* Checks that a rotated file without a position is read from the start, and
 * that its records keep the identity of the original log. A rotated file
 * without a position was never read, for example the middle file of an
 * outage that spanned two rotations. source_parse_path rejects a rotated name
 * on purpose, so that nothing treats it as a current log. So the watcher must
 * restore the namespace, pod and container. Without them, no rule that names
 * one would route the records, and a Loki sink would drop them because their
 * labels are empty. */
static void test_a_rotated_file_keeps_its_identity(void)
{
    env v;
    env_init(&v);

    /* A file written and rotated entirely while the agent was not running,
     * and a positions file in this version's format. In this format a missing
     * entry means that the file was never read. */
    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    append_lines(rotated, "missed", 1, 3);
    record_nothing_v2(&v);

    env_open(&v, true); /* start_at_end does not apply to rotated files */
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

/* Checks a positions file that the agent cannot use: a newer format after a
 * rollback, a file that is not a positions file, or a file the agent cannot
 * read. Such a file shows that the agent ran on this node before, but not
 * which rotated files were read. So every file is read from its start,
 * including rotated files. This replays some lines, but marking the rotated
 * files as read would skip the lines they hold after the point where they
 * were read. */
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
            CHECK(symlink(v.positions, v.positions) == 0); /* ELOOP: present but unreadable */
        }

        env_open(&v, true);
        pump(&v);
        CHECK_U64((uint64_t)v.n, 3);
        CHECK(has_message(&v, "missed-1"));
        env_done(&v);
    }
}

/* Checks that the kubelet's other files are not read as rotations. The
 * kubelet compresses an older rotated file into "<name>.tmp" and renames that
 * to ".gz" when done. Neither is a log. The temporary file is a new inode
 * that no position names, and its name contains ".log.". If it were read as
 * an unread rotation, its gzip data would be sent as log lines. */
static void test_the_kubelets_other_files_are_not_rotations(void)
{
    env v;
    env_init(&v);

    char tmp[400], gz[400], odd[400];
    snprintf(tmp, sizeof(tmp), "%s.20260821-120000.tmp", v.log);
    snprintf(gz, sizeof(gz), "%s.20260820-120000.gz", v.log);
    snprintf(odd, sizeof(odd), "%s.20260819-120000.bak", v.log);
    /* Valid CRI lines, so that any file the watcher starts reading shows up
     * in the output. */
    append_lines(tmp, "tmp", 1, 3);
    append_lines(gz, "gz", 1, 3);
    append_lines(odd, "odd", 1, 3);
    record_nothing_v2(&v); /* a missing entry means "never read" */

    env_open(&v, true);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    /* The temporary file grows while the kubelet writes it. A scan still does
     * not read it. */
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

/* Checks that the sweeps retire the metric series of a container whose file
 * is gone, and keep those of a container whose file is still there. This
 * holds even after that file is idle and its table of series is freed. A
 * workload keeps its series as long as one of its files is still followed. */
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

    watcher_checkpoint(v.w); /* the app's file is now idle */
    for (int i = 0; i < 5; i++)
        watcher_sweep_series(v.w);
    CHECK(!rendered_has("container=\"sidecar\""));
    CHECK(rendered_has("container=\"app\""));

    env_done(&v);
    metrics_reset();
}

/* Rewrites the positions file as it is on a filesystem without birth times,
 * with 0 in every birth column. */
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

/* Replaces the content of the file at `path` in place, keeping its inode,
 * with `lines` new lines. */
static void write_over(const char *path, const char *prefix, int lines)
{
    int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    CHECK(fd >= 0);
    if (fd >= 0)
        close(fd);
    append_lines(path, prefix, 1, lines);
}

/* Checks a file truncated in place and written again while it is read, as
 * with `: >` or copytruncate. The file is read again from its first byte, and
 * its entry's guard is taken again from the new content. A guard kept from
 * the content before the truncation would make the next start treat the file
 * as another file, and every line read since the truncation would be read
 * and sent again. */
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

/* Checks that a position applies only to the file it was taken from. The
 * bytes the file held just before the position identify that file. A file
 * with the same name and number that is longer than the position is read
 * from its first byte. It is either a new file that got both while the agent
 * was down (without birth times nothing else distinguishes them), or the same
 * file truncated and written again in place. If it were resumed at the
 * position, the bytes before the position would never be read. A file shorter
 * than the point where its guard was taken cannot be checked. That is the
 * file whose tail an unclean stop lost, and it is resumed at its end. */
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

        /* Counted as a reread caused by another file's position, with the
         * file's size in bytes. It is not counted as a shrink, because the
         * file is not shorter than its position. */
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

        /* After another restart, the position and its guard belong to this
         * file. */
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

    /* A file shorter than its guard, as an unclean stop leaves it. */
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

/* Checks that with start_position: end, a rotated file that was on the node
 * before the agent first ran stays unread, on the first start and on every
 * later start. Such a file is backlog. The first start finds no positions
 * file and skips the file. The positions file it then writes uses the format
 * where a missing entry means "never read". So the file must have an entry
 * that marks it as done, or the second start would send all of it. */
static void test_a_rotation_from_before_the_first_start_stays_unread(void)
{
    env v;
    env_init(&v);

    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    append_lines(rotated, "backlog", 1, 3);
    append_lines(v.log, "old", 1, 2);

    env_open(&v, true); /* no positions file: a new node */
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);

    env_restart(&v, true);
    CHECK(checkpoint_existed(v.cp));
    pump(&v);
    CHECK_U64((uint64_t)v.n, 0);
    CHECK(!has_message(&v, "backlog-1"));

    /* Lines the container writes from now on are read as usual. */
    append_lines(v.log, "fresh", 1, 2);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK(has_message(&v, "fresh-2"));

    env_done(&v);
}

/* Checks that a rotated file that appears after the agent's first scan is
 * read from its first byte, regardless of the positions file at start. On a
 * new node (no positions file, start at the end), the rotated files already
 * there are skipped, as in the test above. But a log the agent was not
 * reading when it rotated is first found under its rotated name, without a
 * position. For example, the agent was waiting for the pod's labels, the file
 * was over the open-file limit, or it rotated twice between two scans. None
 * of its lines were sent, so it is read from the start. If it were treated as
 * one of the old rotated files, it would be marked as read and never read for
 * as long as it exists.
 *
 * The records also get the container's identity. A pod name may contain
 * ".log.", so the watcher looks for the rotation suffix only in the file's
 * own name. */
static void test_a_rotation_first_seen_later_was_never_read(void)
{
    env v;
    env_init(&v);

    append_lines(v.log, "old", 1, 2);
    env_open(&v, true); /* no positions file: a new node */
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

/* Checks that a directory that cannot be read keeps only its own files open.
 * Two containers are being read. One container's log is deleted, and the
 * other's directory becomes unreadable, for example because someone changed
 * its permissions. The next scan sees neither file. The deleted file is
 * retired as usual. The file in the unreadable directory is kept, because a
 * failed directory read does not show that the file is gone. If one failed
 * directory stopped retirement for the whole tree, every rotated file and
 * every deleted pod on the node would keep its descriptor, until the agent
 * reached its open-file limit and could open no new file. */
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

    /* The suite runs as root, which can read any directory, so the scan runs
     * as another user. */
    CHECK(unlink(v.log) == 0);
    CHECK(chmod(v.root, 0o755) == 0 && chmod(hidden_dir, 0) == 0);
    CHECK(seteuid(65534) == 0);
    watcher_scan(v.w);
    CHECK(seteuid(0) == 0);
    /* A process that has changed its user ID can no longer be traced, and
     * the leak check at exit traces the process. */
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);
    CHECK(chmod(hidden_dir, 0o755) == 0);

    watcher_sample_gauges(v.w);
    CHECK_U64(metric_get(held), 1);

    /* The kept file is still read from where it was. */
    v.n = 0;
    append_lines(other, "side", 4, 5);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);
    CHECK(has_message(&v, "side-5"));
    env_done(&v);
}

/* Checks that deferred files (files delayed until pod metadata arrives) are
 * dropped when they are deleted, even while another directory cannot be
 * read. The unreadable directory keeps its own deferred entries, as it keeps
 * its open files. If one unreadable directory stopped the cleanup for the
 * whole tree, every deleted deferred file would stay in the table until the
 * table was full, and the next file to defer would be refused. */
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

/* Checks a deferred rotated file that the kubelet compresses and deletes
 * before the filter can decide it. The file is not dropped unread. Its
 * compressed copy holds the lines not yet sent, and they are read once the
 * filter decides. Nothing is counted as abandoned. */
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

    /* The filter now accepts the pod. */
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

/* Checks that a deferred file deleted before it was read is counted. A
 * deferred file must be read in full from its start position, but the
 * kubelet does not wait for that. The live log rotates while the rotated file
 * is still deferred, and the oldest rotated file is deleted, as is a
 * container's whole directory when its pod is deleted. The bytes a deleted
 * file held past its start were never read. They are counted and logged like
 * those of any other deleted file dropped unread, not silently removed from
 * the table. */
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
    /* A renamed file is not deleted. */
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, 0);
    CHECK_U64(watcher_deferred_count(v.w), 2);

    CHECK(unlink(rotated) == 0);
    watcher_scan(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, first);
    CHECK_U64(watcher_deferred_count(v.w), 1);

    CHECK(unlink(v.log) == 0);
    watcher_scan(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, first + second);
    /* Counted under the cause "undecided", because the file was deferred
     * until the filter could decide it. */
    CHECK_U64(abandoned_since(&then, "undecided"), first + second);
    CHECK_U64(watcher_deferred_count(v.w), 0);
    CHECK_U64((uint64_t)v.n, 0);

    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

/* Checks that a deferred rotated file is read once the filter accepts it,
 * and then deleted like any file that was read. Nothing is dropped unread, so
 * nothing is counted. */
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

/* Checks that a file the rules discard is not counted as deferred. Such a
 * file is kept in the same table, but it does not need pod metadata. The
 * deferred count makes the agent rescan the whole tree each time the pod
 * cache changes, so it counts only files that need pod metadata. */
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

/* Checks watcher_new() with each of its allocations failing in turn,
 * including those of the first scan, which continues without the file it
 * could not add. A watcher created this way frees everything when it is
 * freed. A watcher that could not be created frees what it allocated before
 * it failed. Under a leak checker each case is checked for leaks. Elsewhere
 * each case must still finish without a crash. */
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

/* Checks that the watch of a directory removed without an inotify event is
 * released at the next full scan. An overflowed inotify queue drops
 * IN_IGNORED along with the other events. Without the scan, the entry would
 * stay for as long as the agent runs, one for every directory removed while
 * the queue was full. The directories still there keep their watches and
 * still report events. */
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

    /* Remove the directory, and scan before any of its inotify events are
     * read. */
    rmtree(side_dir);
    watcher_scan(v.w);
    CHECK_U64(watcher_watches(v.w), held - 1);

    /* No other watch is released. Another scan keeps every remaining watch,
     * and a new file in a remaining directory is seen at once, not at the
     * periodic scan a minute later. */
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

/* Checks that a container that the input filter excludes is not read while
 * the filter excludes it, even after its log rotates. The rotated file holds
 * bytes past the position where reading stopped, and reading a rotated file
 * to its end would send them. Those bytes are exactly what the filter must
 * keep out. The position is kept, so when the filter accepts the container
 * again, reading resumes where it stopped. */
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

/* Checks that a rotated file of a discarded container stays discarded. When
 * a rule discards everything a container writes, the agent saves the file's
 * position and marks it, so that removing the rule does not deliver the
 * backlog the rule discarded. The mark must survive a rotation while the rule
 * is active: the rename, the cleanup pass over the positions table, and a
 * restart. Without the mark, the rotated file would have no entry and would
 * look like a file that was never read. It would be sent from its first byte,
 * so the lines delivered before the rule would be sent a second time, and the
 * lines the rule discarded would be sent too. */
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

/* Checks that a stop keeps the position of records still in flight. A rule
 * that starts discarding everything from a container stops reading its file
 * at once. But the records read before the rule are still on their way to a
 * sink, under the rules they were read with. Until a sink acknowledges them,
 * the position stays where those records begin. An agent that stops in
 * between reads them again after the restart, instead of skipping them
 * because of the rule's mark. Skipping them would lose them if the rule is
 * gone by then. */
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

    /* The agent stops before the sink acknowledges anything, and restarts
     * after the rule is removed. The held records belonged to the sources of
     * the old watcher. Lines the rule discarded while it was active stay
     * discarded, and lines written after the start are read. */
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

/* Checks a rule removed while the file it stopped still has records in
 * flight to a sink, sent before the rule. Reading resumes at the file's
 * position at the moment the rules allow delivery again. It does not resume
 * at the file's end once the sink has caught up, because that would skip
 * every line written in between, which can be a whole sink outage. Lines the
 * rule discarded stay discarded. */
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

    /* A restart now resumes at the current read position, not at the
     * mark. */
    ack_held(&v);
    pump(&v);
    env_restart(&v, false);
    append_lines(v.log, "restarted", 1, 1);
    pump(&v);
    CHECK(has_message(&v, "restarted-1"));
    CHECK_U64((uint64_t)count_message(&v, "after-1"), 1);

    env_done(&v);
}

/* The two ways the rules stop a file: collection turned off for its
 * container, and routes that discard all of its records. */
enum { STOP_COLLECT_OFF, STOP_UNROUTED, STOP_KINDS };

static void set_stop(int kind, bool on)
{
    if (kind == STOP_COLLECT_OFF)
        g_verdict = on ? FILTER_SUPPRESS : FILTER_ACCEPT;
    else
        g_unroutable = on;
}

/* Same as test_a_stop_keeps_the_position_of_what_is_in_flight, but the rule
 * is still active when the agent restarts. The lines read before the rule
 * are read once more, and nothing after them. Once those are acknowledged,
 * the file is discarded as before. This holds for both kinds of stop. The
 * routes decide what happens to the lines read again, as for any line read
 * again after a restart. With collection turned off they are delivered, and
 * a route that discards the container discards them. */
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

/* Checks a stopped file with lines not yet delivered, found at a start
 * before the rules can decide it because the pod's metadata has not arrived.
 * The file is deferred. Its undelivered lines are read once the rules can
 * decide, and its stop mark stays on disk until then. */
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
    /* The agent is killed while the file is deferred. The stop mark is still
     * on disk. */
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

/* Checks that a stopped file with undelivered lines, deferred at a start
 * until the rules can decide it, is in the deferred table like any deferred
 * file. If it is deleted before the rules can decide, for example because its
 * pod was deleted while the agent was down, its undelivered bytes are counted
 * and logged, as for a rotated file. A file outside the table would be
 * dropped without a count, and the arrival of the rules would not check it
 * until the next periodic scan. */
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

/* Same as above, but the agent is killed right after the rule stops the
 * file. The stop mark is on disk before the agent acts on the stop. */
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

/* Checks a rule removed while the records sent before the stop are still in
 * flight, with the agent killed before they arrive. After the restart, the
 * undelivered records are delivered, the lines the rule discarded are not,
 * and the lines written after the rule was removed are delivered. The removal
 * of the rule is saved to disk, as the stop is. */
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

/* Checks a file stopped by a rule while it has lines read but not yet
 * passed on, because a full queue refused them, and nothing in flight. Those
 * lines were read before the rule, so they must be delivered just like the
 * lines a sink already has. */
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

/* Checks a rule removed while the file it stopped cannot be opened, because
 * the agent is at its open-file limit. Lines written after the removal must
 * be delivered. They are read once the file can be opened, from the file's
 * position at the removal, not from the file's end at that later time. */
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

/* Same as above, but the agent is killed before it can open the file. The
 * position at the removal is on disk, and the next start reads from it. */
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

/* Checks that after a rule is removed, the file is read from its position at
 * the removal, and that this survives a kill before the next positions write.
 * The lines written since, which nothing has read yet, are read after the
 * restart. */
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

/* Checks a rule added and removed again before the pass that closes the
 * file. The removal is the latest rule change, so the lines written after it
 * are read. */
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

/* Checks that a rule that discards a container also stops a rotated file
 * that is still being read to its end. The rotated file belongs to the
 * container like the live file. A restart applies the rules before it reads
 * a rotated file to its end, so it would not send the tail either. */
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

/* Checks a file that the input filter excludes at a node's first start with
 * start_position: end. When the filter accepts the file, reading starts where
 * the first start would have started it. Lines that were on the node before
 * the agent are skipped, and lines written since are read. */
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

/* Checks a file stopped by a rule with records still in flight, and rotated
 * before the agent stops. The next start finds it under its rotated name and
 * delivers the undelivered lines from there, and none of the lines the rule
 * discarded. */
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

    /* Once delivered, the file is marked as done under its rotated name, so
     * a later start reads nothing from it. */
    ack_held(&v);
    pump(&v);
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "in-flight-1"), 2);
    CHECK(!has_message(&v, "discarded-1"));

    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

/* Checks a rule removed while records from before the stop are in flight.
 * Those records are then acknowledged, and the agent stops before the
 * watcher checks the file again. The positions file records the removal, so
 * the lines written after it are read after the restart. The old mark does
 * not make the file start at its end as of the restart. */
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

/* Captures what the agent logs to stderr while a test runs. capture_begin()
 * sets the level to warn and waits 200 ms so that the log rate limiter can
 * refill. The count then covers only this test's log lines, and is not cut
 * short by the burst that earlier tests used up. */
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

/* Returns the number of captured lines that contain `needle`. */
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

/* Checks that the agent logs reaching the open-file limit once, not at every
 * scan. It logs it again when it reaches the limit again after being below
 * it, because that is a new event. */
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

/* Checks that two limits are both logged: no room left for files deferred
 * until pod metadata arrives, and then the open-file limit. They are
 * different problems, so each one is logged. */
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

/* Checks a discarded file that is found again while the rules cannot decide
 * it, because the control plane's rules are gone and the pod is unknown. The
 * file is deferred with its mark kept on disk, and nothing logs that it is
 * read again. If the mark were removed at this point, the positions file
 * would hold a position for a file that was not read, and a crash would leave
 * a position where the rules were discarding. Once the rules allow delivery,
 * the file is read from where the deferral began. */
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

/* Checks a file that the input filter excludes in the middle of a line. An
 * excluded file is paused, not discarded. When the filter accepts it again,
 * the line is read whole and once, not its head now and its tail never. */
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

/* Same as above, for a record the runtime split. After its first part is
 * read, the filter excludes the file. When the filter accepts it again, the
 * record arrives whole, not as two records. */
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

/* Checks that the discarded rest of a long line moves the position. A line
 * longer than max_line_bytes is cut. Its head is sent as a record, and the
 * rest is discarded up to its newline. The record ends at the cut, so its
 * acknowledgement alone leaves the position in the middle of the line. When
 * the line is the last one in the file, nothing else moves the position. So
 * the discarded rest is acknowledged when its newline arrives, and a restart
 * resumes at the start of the next line. */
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

    /* A restart does not read the line again. */
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    env_done(&v);
}

/* Returns the number of open descriptors of this process, so that a test can
 * tell whether a file was closed. */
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

/* Checks the position of a closed rotated file whose last records are not
 * yet acknowledged. A rotated file is closed once it is read to its end and
 * unchanged for the linger time, while a sink may still hold its last
 * records. The periodic checkpoint then checks whether the closed file has
 * records not yet acknowledged. The result must come from the records read
 * and not yet acknowledged, not from a descriptor that no longer exists. */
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

    /* The file is read to its end and closed after the linger time, while the
     * sink still holds three records. */
    for (int i = 0; i < 20 && open_fds() >= with_it_open; i++)
        pump(&v);
    CHECK(open_fds() < with_it_open);

    watcher_checkpoint(v.w);
    uint64_t off = 0;
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));
    CHECK_U64(off, end); /* kept at the last byte a sink acknowledged */

    /* After the acknowledgement, the position stays at the end the file was
     * read to. The cleanup removes it with the file, not when reading
     * ends. */
    ack_held(&v);
    pump(&v);
    watcher_checkpoint(v.w);
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));
    unlink(rotated);
    checkpoint_gc(v.cp, nullptr);
    CHECK(!checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));

    env_done(&v);
}

/* Checks that a rotated file that cannot be read is not kept open. A file
 * still being written is read again when it next changes. A rotated file
 * never changes again, so after a failed read it would be neither read nor
 * at its end. It would stay open, with its bytes on disk and its slot in use,
 * for the life of the process. Instead it is closed at the position it was
 * read to. Because it is still on the node with that position, a later scan
 * finds it again and reads on through a new descriptor. */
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

    /* From here on every read of the descriptor fails, as a read of a
     * directory does. */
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

/* Same as above, but the file is also deleted. It is closed with bytes left
 * past the failed read, and no later scan can find them. Those bytes are
 * counted in logagent_deleted_bytes_abandoned_total, not only reported in the
 * log line about the read error. */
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

    /* From here on every read fails, but fstat still describes the same
     * file. */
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

/* A rotated file whose reads fail is closed once it is idle, while it is
 * still on the node, so that a later scan can find it and read on through a
 * new descriptor. Checks the case where the file is deleted before that
 * scan. The bytes past the failure are lost with it. The scan that does not
 * find the file logs this and counts those bytes, once. */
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

/* Same as above, but a scan finds the file again under its rotated name
 * before it is deleted. Nothing is counted. The file is read to its end
 * through a new descriptor, so deleting it afterwards loses nothing. */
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

/* Checks a rotated file that is read to its end and then written by a writer
 * that still has it open. On a busy node, the inotify event for that write
 * may not be read yet when the linger time ends. The new bytes past the
 * position are read before the file is closed, not lost. */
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
    mono_advance(400); /* past the linger time */
    for (int i = 0; i < 20; i++)
        while (watcher_work(v.w)) /* no event is read without the loop */
            ;
    CHECK_U64((uint64_t)v.n, 6);
    CHECK(has_message(&v, "late-3"));
    env_done(&v);
}

/* Checks a file of an earlier container instance whose reads fail, and which
 * is deleted and closed before the inotify event for the deletion is read, as
 * on a busy node. The file still counts as deleted, and the bytes past the
 * failed read are counted. The check for deletion covers finished files as
 * well as files the scan retired. */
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
    int with_it_open = open_fds(); /* this file's and the next instance's */

    uint64_t before = rendered_total("logagent_deleted_bytes_abandoned_total");
    CHECK(unlink(v.log) == 0);
    mono_advance(400); /* past the linger time */
    for (int i = 0; i < 20 && open_fds() >= with_it_open; i++)
        while (watcher_work(v.w)) /* no event is read without the loop */
            ;
    CHECK(open_fds() < with_it_open);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, size - read_to);
    env_done(&v);
}

/* Checks that a live file whose reads fail, for example because the disk
 * returns errors, is read again when it changes and at every scan. The scan
 * detects that the file can be read again when nothing more is written to
 * it. The file is not read again at every loop pass, because that would
 * retry and log the error on every pass, for as long as the error lasts. */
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

    /* From here on every read of the descriptor fails, as a read of a
     * directory does. */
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

    /* The file can be read again and nothing more is written. The scan
     * finds that the file holds more than was read. */
    CHECK(real >= 0 && dup2(real, fd) == fd);
    close(real);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 6);
    CHECK(has_message(&v, "new-3"));
    env_done(&v);
}

/* -------------------------------------- files without a saved position -- */

/* Checks that an inode without a position, on a node where the agent ran
 * before, is read from the start. The file is either a new container or one
 * the agent was reading when it was killed. In both cases nothing shows that
 * these bytes were delivered. This is the opposite choice to the shrink case
 * above, for the opposite reason. */
static void test_unknown_inode_after_a_crash_reads_from_zero(void)
{
    env v;
    env_init(&v);

    append_lines(v.log, "old", 1, 10);
    record_nothing(&v);

    env_open(&v, true); /* start_at_end does not apply here */
    pump(&v);

    CHECK_U64((uint64_t)v.n, 10);
    CHECK(has_message(&v, "old-1"));
    CHECK(has_message(&v, "old-10"));

    env_done(&v);
}

/* Checks a rotated file whose last lines a sink has not yet acknowledged. Its
 * source keeps the position after the file is read and closed, and the
 * kubelet compresses the file meanwhile. The position stays as long as the
 * sink holds those lines. If the cleanup moved it to the compressed copy,
 * this run would read the copy from there and send the lines twice. The
 * position is removed once the lines are acknowledged, because the copy then
 * holds nothing past it. */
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

    /* Idle past the linger time, the file is closed while the late lines are
     * still unacknowledged. */
    struct timespec pause = { .tv_nsec = 20 * 1000 * 1000 };
    nanosleep(&pause, nullptr);
    pump(&v);
    watcher_checkpoint(v.w);
    uint64_t off = 0;
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, born, rotated, &off));
    CHECK_U64(off, end);

    /* After compression and a cleanup, the position still belongs to the
     * closed file, and the copy is not read as well. */
    compress_away(rotated);
    checkpoint_gc(v.cp, v.pods);
    off = 0;
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, born, rotated, &off));
    CHECK_U64(off, end);
    CHECK(!checkpoint_names_compressed(v.cp));
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);

    /* Once the lines are acknowledged, nothing of the file is pending, and
     * the position is removed. */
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

/* Checks a rotated file that the agent is behind on. The agent reads it
 * through its open descriptor after the kubelet has compressed and removed
 * it. Its position stays in the positions file while any of its lines are not
 * delivered. If the agent is killed then, the next start finds the file gone
 * and the compressed copy in its place, and reads the copy from the position
 * on. */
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

    /* The file is rotated, three more lines are written after the rename,
     * and the sink takes them without acknowledging. The file is open with
     * lines not yet delivered. */
    char rotated[400];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", v.log);
    CHECK(rename(v.log, rotated) == 0);
    append_lines(rotated, "late", 1, 3);
    v.hold = true;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);

    /* At the next rotation the file is compressed and removed. The positions
     * written after that still hold the file's delivered position. */
    compress_away(rotated);
    pump(&v);
    watcher_checkpoint(v.w);
    uint64_t off = 0;
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, rotated, &off));
    CHECK_U64(off, end);

    /* The agent is killed. The start reads the late lines again from the
     * copy, and none of the acknowledged lines. */
    v.hold = false;
    env_crash_and_start(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 11);
    CHECK_U64((uint64_t)count_message(&v, "late-1"), 2);
    CHECK_U64((uint64_t)count_message(&v, "late-3"), 2);
    CHECK_U64((uint64_t)count_message(&v, "old-5"), 1);

    /* All lines are delivered now, and no source reads from the position. */
    env_done(&v);
}

/* Checks that once every line of a deleted file is acknowledged, its
 * position is removed at the next positions write, not at the next cleanup.
 * Nothing can read from the file again. On a node where pods come and go,
 * waiting for the cleanup would keep every pod deleted in the last minute in
 * each write of the positions file. */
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

/* Checks the position of a compressed copy while the copy is read. The agent
 * reads a compressed copy through a file of its own that has no name. The
 * position belongs to the copy and stays in the positions file while the
 * copy is read. So a start before the copy is delivered reads the rest of it.
 * If the position were removed at the first write, the next start would never
 * open the copy again. The nameless file is not a deleted log and is not
 * dropped as one. */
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
     * acknowledging them. */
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

    /* The agent is killed again before a sink acknowledges any of the
     * lines, so they are read again. */
    v.hold = false;
    env_crash_and_start(&v);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)count_message(&v, "late-1"), 3);
    CHECK_U64((uint64_t)count_message(&v, "late-3"), 3);
    CHECK_U64((uint64_t)count_message(&v, "old-5"), 1);

    /* The lines are delivered, and the copy is closed once it is idle. No
     * position names the copy, so nothing is pending, and a third start reads
     * nothing. */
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

/* Sets up the tests of a compressed copy that holds more than a sink takes at
 * once. Five lines are delivered. Then a hundred lines are written after a
 * rotation, and no sink acknowledges them. The file is compressed and
 * removed, and the agent is killed and started. `late-1` is the first
 * undelivered line in the copy. */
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

/* Checks that the agent's nameless file for a decoded compressed copy is not
 * treated as a log the kubelet deleted. It is not counted as one, and it is
 * not dropped when the deleted files held open exceed input.max_deleted_bytes.
 * The copy is still on the node, and its unread lines are read. */
static void test_a_copy_is_not_a_deleted_log(void)
{
    env v;
    env_init(&v);
    v.track             = true;
    v.max_deleted_bytes = 64; /* far less than the copy holds */
    start_on_a_long_copy(&v);

    /* The sink takes as many records as one file may have in flight, and
     * acknowledges none. The copy is open, with lines not read yet. */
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

/* Checks a compressed copy whose reads fail part of the way. Like a rotated
 * file that cannot be read, it is closed at the position it was read to. The
 * copy is still on the node, so its position stays, a later scan opens the
 * copy again, and the rest is read. None of it is counted as bytes of a
 * deleted file. */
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

    /* From here on every read of the descriptor fails, and the descriptor has
     * no name, because it is a removed directory. */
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

/* Checks that a closed file is not confused with the next file that gets its
 * inode number. A file closed with lines a sink has not acknowledged keeps
 * its source until they are acknowledged. Its inode number is free from the
 * moment the kubelet removes the file, and with a log rotated every few
 * seconds, the container's next file gets it. That file is a different file,
 * born later, and it is read. If it were taken for the closed file, it would
 * stay unread until the sink acknowledged, would be rotated and compressed in
 * turn, and would never be opened. */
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

    /* The file is removed, and the container's next log gets its inode
     * number. */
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
    /* The new file is not read before the previous file's lines are
     * acknowledged, because a container's files are sent in the order they
     * were written. */
    CHECK_U64((uint64_t)v.n, 8);

    /* The second file rotates in turn, a third file takes the name, and the
     * kubelet removes the second file. */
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

    /* The sink acknowledges. Each file's lines are read once, in the order of
     * the files. */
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

/* Checks a file that has not been read yet, because an earlier file of its
 * container has lines a sink has not acknowledged. The file's position holds
 * nothing that identifies the file: no byte read and no guard. When the file
 * rotates, the scan that finds it under its rotated name saves that name. A
 * start uses the name to find the kubelet's compressed copy of this file
 * among the container's other copies. If the agent is killed after the
 * kubelet compressed both files, the start reads each file from its copy, in
 * order, and then the live file. */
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

    /* The first file rotates. The second file is not read until the first
     * file's three lines are acknowledged. */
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

    /* The second file also rotates, unread, and a third file takes the name.
     * The scan that finds the second file under its rotated name moves its
     * position to that name. */
    CHECK(rename(v.log, two) == 0);
    append_lines(v.log, "third", 1, 2);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    CHECK(checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, two, &off));
    CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));

    /* The kubelet compresses both files, the positions are written, and the
     * agent is killed. */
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

/* Checks a start whose first scan cannot list a container's directory, or the
 * whole tree. The first scan that can list it handles the compressed copies
 * there as the first scan would have. A copy that no position names, from a
 * rotation compressed while no agent ran, is read whole, before the file
 * after it. It is not left to the next start, because by then the kubelet
 * may have deleted it. */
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

    /* While no agent ran, a container rotated once and the rotated file was
     * compressed. */
    char side[320], side_dir[320], rotated[352];
    make_log(&v, "side", side, sizeof(side));
    snprintf(side_dir, sizeof(side_dir), "%s/default_web-1_" UID "/side", v.pods);
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", side);
    append_lines(rotated, "copy", 1, 3);
    compress_away(rotated);
    append_lines(side, "live", 1, 2);

    /* The start's first scan cannot list that directory. The suite runs as
     * root, so the watcher is created as another user. */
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

/* Checks a start after a long outage that finds many compressed copies that
 * no position names. The decompressed data, stored next to the positions
 * file, is kept within input.max_deleted_bytes. One copy is always read,
 * regardless of its size, so here the copies are read one at a time. The other
 * copies stay compressed on the node until there is room, and are then read
 * in turn. */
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

/* Checks a compressed copy that cannot be decompressed, because there is no
 * room next to the positions file or, as here, no permission to write there.
 * The agent tries again once a minute, not at every scan, and counts the copy
 * in logagent_files_unreadable under its cause meanwhile. Once decompression
 * works, the copy is read. The container's next file is read in the
 * meantime, so a problem with the agent's disk does not delay its lines. */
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

    /* Create the watcher as another user, who cannot write next to the
     * positions file. */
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

    /* A minute later, with permission to write. */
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

/* Checks a rotated file that the kubelet compresses between a start's cleanup
 * of the positions and its first scan. The cleanup found the rotated file and
 * kept its entry under the uncompressed name, and the scan finds only the
 * compressed copy. The scan then moves the entry to the copy, as the cleanup
 * would have done if the kubelet had been a moment sooner. Lines read before
 * the stop are not read again, and lines not read are read once. This also
 * holds when the cleanup, which runs once a minute, checks again. */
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

    /* The file grows and rotates, and the agent is killed before it scans. */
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
    /* The kubelet compresses the file now, before the first scan. */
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

/* Checks that a position created before anything was read from its file gets
 * a guard at the first positions write after something is read. This also
 * holds when the file has rotated by then and its position is only moved
 * from there on. */
static void test_a_rotated_files_position_takes_its_guard(void)
{
    env v;
    env_init(&v);
    v.track = true;

    env_open(&v, false);
    append_lines(v.log, "old", 1, 5);
    watcher_scan(v.w);
    watcher_checkpoint(v.w); /* found, but nothing read yet */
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

    /* The next file's guard is taken while the file has the log's name. It
     * moves with the position to the rotated name that the next scan
     * finds. */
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

    /* Both guards are on disk, under the current names of the positions. */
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

/* Checks a deleted file that the agent closes while a sink still holds some
 * of its lines. The unread bytes are counted at that point. The position
 * stays for the lines the sink holds, as if the file ended where reading
 * stopped. So a start after a kill, which finds no copy of the file, counts
 * the bytes of those lines and does not count the rest a second time. */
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

    /* The file is deleted with its pod, so no copy exists. A scan finds it
     * gone, and the next positions write closes it, because it is over
     * input.max_deleted_bytes. */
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

/* Checks a file that the rules stopped while lines read before the stop were
 * not yet acknowledged, with some of them still buffered in the file's
 * source for lack of room. The file is deleted with its pod before the agent
 * stops. The stop is saved as it is, and the next start counts the
 * undelivered bytes as gone. They are counted once, and not also at the
 * stop. */
static void test_a_stopped_file_deleted_at_shutdown_is_counted_once(void)
{
    env v;
    env_init(&v);
    v.track      = true;
    v.hold       = true;
    v.filtered   = true;
    v.room       = 2; /* the rest stays buffered in the source */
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

/* Checks a rotated file that the kubelet compresses and deletes while a sink
 * takes almost nothing. The agent holds the file past input.max_deleted_bytes
 * and then closes it. The unread lines are in the compressed copy, and they
 * are read from there once the lines already read are delivered. Nothing is
 * counted as abandoned. */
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

    /* The file is rotated, a scan finds it rotated, and it is compressed at
     * the next rotation. */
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

    /* The sink takes all records again. */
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

/* Checks a file deleted just before the stop, before any scan finds it gone.
 * The stop counts the bytes not sent and removes the file's position. The
 * positions written after that do not add it again, so the next start has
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
    /* Counted under the cause "shutdown", because the agent stopped before
     * sending the bytes. */
    CHECK_U64(abandoned_since(&then, "shutdown"),
              rendered_total("logagent_deleted_bytes_abandoned_total") - abandoned);
    watcher_checkpoint(v.w);
    CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, born, v.log, &off));

    uint64_t gone = rendered_total("logagent_bytes_gone_undelivered_total");
    env_crash_and_start(&v);
    CHECK_U64(rendered_total("logagent_bytes_gone_undelivered_total") - gone, 0);
    env_done(&v);
}

/* Checks that the position of a closed file, once removed from the positions
 * table, is not added again. Under the file's old name and inode number, it
 * would apply to the next file that the filesystem gives that number at that
 * path. On a filesystem without birth times, that file would then start where
 * the removed file ended. */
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

    /* Idle past the linger time, the file is closed while the late lines are
     * still unacknowledged. */
    struct timespec pause = { .tv_nsec = 20 * 1000 * 1000 };
    nanosleep(&pause, nullptr);
    pump(&v);
    watcher_checkpoint(v.w);
    uint64_t off = 0;
    CHECK(checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));

    /* The file is compressed and removed, and its entry is removed from the
     * table. */
    CHECK(unlink(rotated) == 0);
    checkpoint_forget(v.cp, st.st_dev, st.st_ino, 0);
    CHECK(!checkpoint_lookup_rotated(v.cp, st.st_dev, st.st_ino, 0, rotated, &off));

    /* The positions writes that follow, while the sink holds the lines and
     * after it acknowledges them, do not add the entry back. */
    watcher_checkpoint(v.w);
    CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, 0, v.log, &off));
    ack_held(&v);
    pump(&v);
    watcher_checkpoint(v.w);
    CHECK(!checkpoint_lookup(v.cp, st.st_dev, st.st_ino, 0, v.log, &off));

    env_done(&v);
}

/* Checks that a rotated file's position follows the file. While the file
 * holds bytes that no sink has acknowledged, the position stays at the last
 * acknowledged byte under the rotated name, and a restart reads the file from
 * there. Once everything is acknowledged, the position moves to the end of
 * the file and stays until the file is deleted. The new 0.log is another
 * inode and is read from its first byte, but only after the rotated file is
 * delivered, because a container's files are sent in the order they were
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
    CHECK_U64(off, end); /* acknowledged as each line was read */

    /* The kubelet rotates by rename, and the writer writes three more lines
     * after the rename. A sink takes them and has not acknowledged them
     * yet. */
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
    CHECK_U64(off, end); /* kept at the last byte a sink acknowledged */

    /* The new 0.log is not read while the late lines are unacknowledged,
     * because the rotated file's lines are sent first. */
    v.hold = false;
    append_lines(v.log, "new", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 8);
    CHECK(!has_message(&v, "new-1"));

    /* The sink acknowledges the late lines, and the new 0.log is read from
     * its first byte, regardless of its inode. The position stays, now at the
     * end of the rotated file. A later start treats a rotated file without a
     * position as never read, so a file read to its end must keep its entry.
     * The entry is removed when the file is deleted. */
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

    /* The kubelet deletes the file. The file is still open here, so a
     * cleanup that runs first keeps the position. The watcher removes it once
     * it finds the file gone. */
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
    /* There is no positions file, so the agent never ran on this node, and
     * the backlog on the node is not the agent's to deliver. */

    env_open(&v, true);
    pump(&v);

    CHECK_U64((uint64_t)v.n, 0);

    append_lines(v.log, "fresh", 1, 2);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    env_done(&v);
}

/* Checks a file that is deferred for its pod's metadata when the agent first
 * starts. With start_position: end, its existing lines are backlog like any
 * other file's. They stay backlog across a restart that comes before the
 * metadata, when there is a positions file but nothing in memory records
 * where the file starts. Lines written while the file was deferred are read,
 * and the lines that were there before are not. */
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

/* Checks a file of an earlier container instance that is deleted before any
 * scan finds it gone, as when inotify events are delayed on a busy node. It
 * is still a deleted file held open. Its bytes count as held, the
 * input.max_deleted_bytes budget closes it, and no position is left for
 * it. */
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

/* Checks a rotated file that is delivering its lines from before a stop,
 * whose reads fail before the stop position, and which is then deleted. Only
 * the undelivered bytes before the stop are counted, not the bytes the rules
 * discarded after the stop. */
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
    uint64_t until = append_lines(v.log, line, 1, 40); /* about 12 KB, three reads */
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
    /* The sink takes three records, so reading stops after the first
     * read. */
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
    mono_advance(400); /* past the linger time */
    for (int i = 0; i < 20; i++)
        while (watcher_work(v.w))
            ;
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total") - before, until - read_to);
    CHECK_U64(abandoned_since(&then, "read_failed"), until - read_to);
    CHECK(size > until);
    g_verdict = FILTER_ACCEPT;
    env_done(&v);
}

/* Checks input.max_deleted_bytes. While a sink takes nothing, the agent keeps
 * open every file it has not finished, including files the kubelet deleted,
 * and each of those keeps its bytes on disk. Past max_deleted_bytes, deleted
 * files are closed oldest first, with their unread bytes counted, until the
 * held bytes fit. Newer files are kept. A rotated file the kubelet has not
 * deleted uses no extra disk space and is kept regardless of its size. */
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
    /* Create the files 30 ms apart, because a filesystem's birth time can be
     * as coarse as one clock tick. */
    append_lines(v.log, line, 1, 40); /* 44 KB, and the oldest */
    usleep(30 * 1000);
    append_lines(second, line, 1, 20); /* 22 KB */
    usleep(30 * 1000);
    append_lines(kept, line, 1, 60); /* 66 KB, and never deleted */
    env_open(&v, false);
    watcher_set_room(v.w, room_left, &v);
    pump(&v);
    int with_all_open = open_fds();

    /* Two files are rotated and deleted, the first before the second. The
     * third is only rotated and stays on disk. */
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
    /* The oldest file was closed, and the second is the one held. */
    CHECK(gauge_now("logagent_deleted_bytes_held") > 20 * 1024);
    CHECK(gauge_now("logagent_deleted_bytes_held") < 24 * 1024);
    CHECK_U64((uint64_t)open_fds(), (uint64_t)with_all_open - 1);

    /* Under the budget, no more files are closed. */
    abandoned = rendered_total("logagent_deleted_bytes_abandoned_total");
    watcher_checkpoint(v.w);
    CHECK_U64(rendered_total("logagent_deleted_bytes_abandoned_total"), abandoned);

    /* A smaller budget set by a reload applies from the next positions
     * write. */
    v.max_deleted_bytes  = 8 * 1024;
    watcher_config fewer = env_cfg(&v, false);
    watcher_reconfigure(v.w, &fewer);
    watcher_checkpoint(v.w);
    watcher_sample_gauges(v.w);
    CHECK_U64(gauge_now("logagent_deleted_bytes_held"), 0);
    CHECK_U64((uint64_t)open_fds(), (uint64_t)with_all_open - 2);
    env_done(&v);
}

/* Checks that input.max_deleted_bytes is enforced whether or not anything
 * reads the metrics. A node whose sink is down for hours may also have no
 * working scraper, and the files held open fill its disk all the same. The
 * checkpoint pass, which runs on the agent's own timer, closes the files. */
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

    /* Reading the gauge closes no more files, because it only reads. */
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

/* Checks that the room downstream is shared among the files that have lines
 * to read. Two containers are each 120 lines behind, with room for 128. Each
 * gets about half in the same pass, instead of the first file reached taking
 * all 120 and leaving 8 for the other. A file that is alone with lines to
 * read gets all the room, and a file with nothing to read does not count
 * among those sharing. */
static void test_room_is_shared(void)
{
    env v;
    env_init(&v);
    v.track = true;
    char side[320], idle[320];
    make_log(&v, "sidecar", side, sizeof(side));
    make_log(&v, "idle", idle, sizeof(idle));

    /* Write a few lines first, so that each file's line length is known. A
     * share is counted in lines but read in bytes. */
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

    /* A single file with lines to read gets all the room. */
    v.n = 0;
    while (watcher_work(v.w))
        ;
    v.n = 0;
    append_lines(v.log, "app", 129, 248);
    loop_run_once(v.loop, 50);
    (void)watcher_work(v.w);
    CHECK_U64(said_by(&v, "app"), 120);

    /* A share is never just a few lines. With three files behind and room
     * for 128, the pass makes two reads of 64, not three of about 43, and the
     * third file gets its turn in the next pass. */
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
    /* A share is a line count converted to bytes, so each read is close to
     * 64 lines. The first two leave a line or two for the third. */
    int got[3] = { said_by(&v, "app"), said_by(&v, "sidecar"), said_by(&v, "idle") };
    int least  = LA_MIN(got[0], LA_MIN(got[1], got[2]));
    CHECK(least <= 8);
    CHECK(got[0] + got[1] + got[2] - least >= 120);
    env_done(&v);
}

/* Checks that a stop does not split a line in a rotated file that is not yet
 * read to its end. The file is read as far as there is room, which ends in
 * the middle of a line, as reads sized that way do. Then it is rotated, and
 * then the agent stops. The next agent continues from the position, so the
 * half line already read is a line whose other half is still in the file, as
 * for a live file. Only whole lines arrive, before and after the stop. If the
 * half line were flushed as the end of a file that is going away, its first
 * half would be sent as a truncated record and its second half as a record
 * that starts in the middle. */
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

    /* The stop. The sinks have room again for anything flushed. */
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

/* Checks that files with lines to read take turns at going first. There are
 * five files, two of them far behind, and each pass has room for one file's
 * share. The two files alternate, wherever they are among the five. Each
 * pass starts after the file that the previous pass served. If a pass
 * instead started one slot after where the previous pass started, most
 * passes would start at a file with nothing to read, and the same file that
 * is behind would come first most of the time. */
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

/* Returns the source's mean line length. The next test checks that reads are
 * sized by the file's recent lines. After 3,000 short lines and then 2,500
 * long ones, the mean is the long lines' length, not a value between the two
 * that the file has not written for thousands of lines. */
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
    /* A long line with its CRI prefix is about 450 bytes, and a short one
     * about 45. The mean over all 5,500 lines is about 225. */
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

/* Checks that no room downstream does not lead to one read per line. With no
 * room, the agent reads one line's worth, so that the line can be refused. If
 * the line is accepted anyway, the file is not being refused, because the
 * full sink is not one its lines go to. After that the file is read a share
 * at a time, not a line at a time. So 640 lines take tens of reads, not
 * 640. */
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

    /* But reading never goes past what the file itself may have in flight.
     * With 64 records in flight and none acknowledged, the read after the
     * 64th is for one line, which is refused. So one line is left buffered,
     * not a share's worth read into a file that is at its own limit. */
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

/* Checks watcher_unread_bytes(), how far reading is behind in bytes of file.
 * A file whose lines cannot be taken, with 64 in flight and none
 * acknowledged, is behind by all the bytes after them, and by more as more is
 * written. When the sinks catch up, it is behind by zero. A file read to its
 * end and not written since is not checked at all, and a file that is
 * excluded on purpose is not behind. */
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

    /* The gauge reports this number when it is sampled. */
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

    /* The file is written, but the watcher has not received the inotify
     * event yet. To the watcher the file is still at its end, so it is not
     * checked. Once the event arrives, it is checked. */
    uint64_t later = append_lines(v.log, "line", 111, 113);
    CHECK_U64(watcher_unread_bytes(v.w), 0);
    loop_run_once(v.loop, 50);
    CHECK_U64(watcher_unread_bytes(v.w), later - more);
    pump(&v);
    CHECK_U64(watcher_unread_bytes(v.w), 0);
    env_done(&v);

    /* A container that the filter excludes has a file with lines that will
     * never be read. It does not count as behind. */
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

/* --------------------------------------- file order within a container -- */

/* Writes to `out` the path of the file that the container's next instance
 * writes after a restart: 1.log next to 0.log. */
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

/* A sink is down. The file being read rotates with its records
 * unacknowledged, and the file the container keeps writing is not read until
 * the first file is done. Then that file rotates too, and the first rotated
 * file is removed, as when the kubelet compresses it, so the first file has
 * no name left in the directory. The three files are still sent in the order
 * they were written. Each one is read only after the one before it,
 * regardless of its current name. The order comes from the file's creation
 * time or, on a filesystem without birth times, from the timestamp in the
 * rotated name that the scan after the rotation found. */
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

    /* The first file is delivered. The second is read, and the third is still
     * not read. */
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

/* Checks a container that rotates twice between two scans. The file being
 * read is renamed, the next file is written and renamed in turn, and the
 * first rotated file is removed, as when the kubelet compresses it. The
 * middle file is found by its rotated name and was never read. It is still
 * sent after the file written before it, and the live file after both. Only
 * birth times can show this order, because the name of the first file is
 * gone. */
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
    /* A birth time has the resolution of the kernel's coarse clock. The
     * kubelet's rotations are at least seconds apart. */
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

/* Checks that a file delayed until an earlier file's records are
 * acknowledged sets no timer of its own. The acknowledgement releases it, and
 * the acknowledgement triggers a pass. A timer would wake an idle agent four
 * times a second for as long as the sink is down. */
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

/* Checks that a delayed file is read in the same pass in which the earlier
 * file it is delayed for is delivered. In that pass the earlier file's last
 * line is read and acknowledged at once, so nothing is left in flight to
 * trigger another pass. The delayed file is read before the pass ends,
 * whichever of the two files the pass reaches first. `idle` passes that read
 * nothing make the next pass start one file further on. */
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
    loop_run_once(v.loop, 50); /* the line is reported but not read yet */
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

/* Checks a container that died in the middle of a stack trace, so its file
 * ends in an open multiline group. Once the next instance has a file, nothing
 * more is written to the old one, so the group is closed at its end, as for a
 * rotated file. The new instance's file is read now, not after the flush
 * timeout. The new file's own last line stays open until that timeout, as in
 * any live file, because the next line could continue it. */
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
    CHECK_U64((uint64_t)v.n, 0); /* still open for a continuation */

    char next[400];
    next_instance(&v, next, sizeof(next));
    append_lines(next, "after", 1, 3);
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3); /* the new file's last line is now open */
    CHECK(v.n > 0 && strncmp(v.msg[0], "boom", 4) == 0);
    CHECK(has_message(&v, "after-2"));
    env_done(&v);
}

/* Checks a container whose last output had no newline. The runtime writes it
 * at exit as a partial line, and nothing closes it. Once the next instance
 * has a file, nothing more is written to the old file, so that line is the
 * dead instance's last. It is sent at once, before the next instance's lines.
 * If it were kept for the old file's linger time, it would be sent after
 * them, truncated. */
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

/* Checks a multiline group with a partial line of the other stream inside
 * it. The group is delivered before that partial line is complete, and the
 * group's acknowledgement must not move the position past the partial line's
 * first byte. The position must not stop inside the group either, because a
 * restart there would read the group's tail without its head and send the
 * tail as a separate record, after the whole trace was delivered. The
 * position stays where the group starts, and a restart reads the whole trace
 * again. */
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
    /* The group's sink acknowledges it. The partial line's sink has not
     * yet. */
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

/* Checks that a rotated file's multiline grouping is saved. Multiline auto
 * decides how a stream groups lines at the first line that shows it, for the
 * life of the file. The positions file saves this decision, so that a restart
 * groups the same way. A file the agent is behind on when it rotates may make
 * the decision while it is read under its rotated name. The decision must be
 * saved there too. Otherwise a restart that resumes reading would decide
 * again at the line it resumes at, and could group the lines it reads again
 * differently from the lines it delivered. */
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
    watcher_checkpoint(v.w); /* the entry, with no grouping decided yet */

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

/* Checks the stall callback for a late line. Once the earlier file is read to
 * its end, the watcher calls the stall callback once, so that the sinks send
 * what they hold. A line written to that file after the rename, and read
 * after that call, must also be delivered before the next file can be read.
 * So the watcher calls the callback again. */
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

/* Checks that the stall callback is called again when a request leaves
 * records behind. A sink flushes only the one request it sends next, and it
 * may hold more records of the earlier file than one request carries. When
 * part of them is acknowledged and part is not, the rest stays in the sink,
 * in a batch that no new records will fill. So the watcher calls the callback
 * again at each such step, but not while nothing changes. If it called the
 * callback only once, the rest would stay unsent until batch_timeout, and the
 * next file would not be read for that long. */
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

    /* A request with two of the six records was sent and acknowledged. */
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

    /* The rest is acknowledged. No file is delayed any more, so the callback
     * is not called again. */
    ack_held(&v);
    pump(&v);
    CHECK(has_message(&v, "b-3"));
    CHECK_U64((uint64_t)g_stalls, 3);
    env_done(&v);
}

/* Checks that the stall callback is called in the pass that reads the
 * earlier file to its end, whichever of the two files the pass reaches first.
 * `idle` passes that read nothing make the next pass start one file further
 * on. */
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
    loop_run_once(v.loop, 50); /* the line is reported but not read yet */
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

/* Checks that a file of an earlier instance that cannot be read does not
 * delay the next file. While its container runs, a failed read is tried again
 * when the file next changes. Once the next instance has a file, the old one
 * never changes again, so the agent treats it as finished even though part
 * of it could not be read. */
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

    /* From here on every read of the descriptor fails, as a read of a
     * directory does, so the container's last lines cannot be read. */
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

/* Checks that every entry is listed once, with its type, across as many
 * reads as the directory takes. Two hundred names of sixty bytes are twenty
 * kilobytes of entries, ten times the reader's buffer. */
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
    /* After the end, further calls still return nullptr. */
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

/* Checks dirread's errors. A failed open sets errno as open(2) does. A failed
 * read sets d.error, so that it is not mistaken for the end of the
 * directory. A directory removed while open reads as ENOENT, which the scan
 * treats as an empty directory, and a closed descriptor reads as EBADF. Both
 * errors stay set on later calls. */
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

/* ------------------------------------------------- termination records -- */

/* The time the instance below ended, in seconds: 2026-08-21T09:00:05Z, which
 * is after the lines' TS. */
static constexpr uint64_t ENDED_S = 1787302805;

/* The pod cache, as far as these tests need it. It describes the single
 * container. If `ended` is set, instance `instance` and every instance before
 * it have ended. `known` and `end` give the termination status of instance
 * `instance`. */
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

/* Sets the current pod status, and increments the generation so that the
 * watcher sees the change, as in the agent. */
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

/* Checks input.termination_records. After the log of an ended container
 * instance, the agent adds one record that describes how the instance ended,
 * from the pod's status. It is not a line of the file, and it comes with its
 * own severity and fields. It is the same record whenever it is created. Its
 * time is the end of the second in which the instance finished, and its end
 * offset is one byte past the file, where no line ends. Its acknowledgement
 * marks the file's end as delivered, and it is created only once. */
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

    /* The status shows that the container was killed for using too much
     * memory. */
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

    /* The record is created once, however much time passes, and also after a
     * scan of the tree. The file is closed like any finished file. */
    mono_advance(400); /* past the linger time */
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_U64(watcher_source_count(v.w), 0);
    CHECK_U64(ends_said() - said, 1);

    /* A start after that finds the record already delivered. */
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 3);
    env_done(&v);
}

/* Checks the record's content. A clean exit has severity info and goes to
 * stdout. A signal is included in the message and the fields. */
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

/* Checks that a pending termination record survives a restart. A file is not
 * opened again once it is read and acknowledged to its end and nothing more
 * will be written to it. So the agent saves which files still need the
 * record, for the next start. An agent that stops after creating the record but
 * before its acknowledgement creates it again, as it reads again any lines
 * not acknowledged. So does an agent that was not running when the container
 * ended. Once the record is acknowledged, it is not created again. */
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

    /* When the agent stops, a sink has the record but has not acknowledged
     * it. Every line has been acknowledged, so the position is the file's
     * end. */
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
    CHECK_U64((uint64_t)v.n, 4); /* and no line is read again */
    CHECK_STR(v.msg[3], "container terminated: Error (exit code 1, restart 0)");

    /* This time the record is acknowledged. */
    mono_advance(400);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 0);
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 2);
    env_done(&v);

    /* The container ends while no agent runs. The agent that was killed had
     * read the log to its end and saved that position. */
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

/* Checks that no termination record is created unless
 * input.termination_records is on. When it is off, which is the default, no
 * record is created and nothing about records is saved. When it is turned on,
 * it applies to the files read from then on. A log read to its end before is
 * not opened again for a record. */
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

    /* When the setting is turned off, pending records are dropped. A start
     * with the setting off creates no record, and neither does a later start
     * with it on again. */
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
    v.meta = true; /* with the pod cache, the file is still not opened */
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

/* Checks that a reload applies input.termination_records. Turned on, the
 * logs being read get a termination record from then on. Turned off, no log
 * gets one. */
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

    /* Turned off while a record is created but not acknowledged. That record
     * is not pending either, for a start that has the setting on again. */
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

/* Checks how long the agent waits for a termination status. The status
 * arrives after the file's end, as late as the kubelet takes to report it.
 * The agent keeps the file's source past its linger time, with the file
 * closed like any finished file, for end_wait_ms and no longer. It does not
 * wait at all for a status that will never come. A file that never gets its
 * record is counted. */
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

    /* The instance has ended, but the status does not show how yet. */
    pods_say(true, POD_END_NOT_YET, 0, 0, "");
    pump(&v);
    mono_advance(400); /* past the linger time */
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    CHECK_U64(watcher_source_count(v.w), 1);
    CHECK(src->fd < 0); /* the file is closed while the agent waits */
    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    mono_advance(400);
    pump(&v);
    CHECK_U64(watcher_source_count(v.w), 0);
    CHECK_U64(ends_unknown() - unknown, 0);
    env_done(&v);

    /* The status does not arrive in time. */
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
    /* The record is no longer pending, so a start does not open the file for
     * it. */
    pods_say(true, POD_END_KNOWN, 137, 0, "OOMKilled");
    env_restart(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.made, 0);
    env_done(&v);

    /* A status that can no longer show how this instance ended. The agent
     * does not wait for it. */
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

/* Checks that the status of the previous instance does not delay the next
 * instance's log. Its lines are sent at once, and the previous instance's
 * termination record is sent when its status is known. */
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

    /* The container restarted, and its next file exists before any status
     * arrives. */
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

/* Checks that a sink with no room refuses the termination record like any
 * other record. The record is offered again, and created only once. */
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
    CHECK_U64(watcher_source_count(v.w), 1); /* kept until the record is sent */
    v.room = 0;
    pump(&v);
    CHECK_U64((uint64_t)v.made, 1);
    CHECK_U64((uint64_t)v.n, 3);
    env_done(&v);
}

/* Checks a finished file whose last bytes have no newline. When the file is
 * closed, those bytes are sent as a truncated record. The termination record
 * comes after that one, and the file is still closed and its source
 * removed. */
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
    CHECK_U64((uint64_t)v.made, 0); /* not before the file's last bytes */
    mono_advance(400);              /* past the linger time */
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

/* Checks that a deleted log still gets its termination record. A deleted
 * pod's logs are removed within a second of its containers' end, before its
 * status reaches the agent. A deleted log is still its instance's last file,
 * unlike a rotated one, so it gets the record. This holds while its
 * descriptor is still open, and also after the file was closed while the
 * agent waits for the status. */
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

/* Moves the file's modification time by `by` seconds. */
static void touch_by(const char *path, long by)
{
    struct stat st;
    CHECK(stat(path, &st) == 0);
    struct timespec at[2] = { st.st_atim, st.st_mtim };
    at[1].tv_sec += by;
    CHECK(utimensat(AT_FDCWD, path, at, 0) == 0);
}

/* Checks an empty log found after its status already shows that the
 * instance ended. An instance that could not be started writes nothing, so
 * its log is an empty file that will never be written, and it is not opened
 * for reading. It gets a termination record if it was created after the
 * setting was turned on. An older empty log, such as that of every silent
 * init container on a node, gets no record, neither at the start that turns
 * the setting on nor at a later start. */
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

    /* The next instance cannot be started, and its status shows that before
     * a scan finds its log. */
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
    CHECK_U64((uint64_t)v.made, 1); /* not again at the next start */

    /* One more instance starts and ends while no agent runs. */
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

    /* When the setting is turned off and on again, it counts as new. An empty
     * log created while it was off is treated like a log that existed before
     * the setting was first turned on. */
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

/* Checks a file whose read fails, so that it holds more than was read and
 * has nothing ready to pass on. The termination record is not sent before
 * the lines that a later scan reads. It is created once, after them. */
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
    mono_advance(400); /* closed, then found again with unread bytes */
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

/* Returns the number of files that the ends file lists as still needing
 * their termination record, or -1 if the file cannot be opened. */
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

/* Checks a log rotated while no agent runs. It is found again under its
 * rotated name, and its position moves with it. Under that name it is not
 * its instance's last file, so its entry in the ends file is removed when
 * the cleanup finds that the position belongs to a rotated file. */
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

/* Checks that a log the kubelet rotated is not its instance's last file. The
 * termination record follows the file the instance was writing when it
 * ended. */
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

/* Returns the current value of a counter's series for one cause. */
static uint64_t cause_now(const char *family, const char *cause)
{
    return metric_get(
        metrics_series(metrics_define(family, METRIC_COUNTER, "", "cause"), cause));
}

/* Checks that a log file that cannot be opened, and a directory that cannot
 * be listed, are counted under the cause from the kernel's error. Here that
 * cause is "permission", and nothing is counted under any other cause. An
 * operator who reads the count then checks the pod's security context, not
 * the disk. A directory that cannot be listed hides every file under it, and
 * for the pods directory itself that is every log on the node. It is counted
 * at each scan that finds it unreadable. */
static void test_a_refusal_is_counted_under_its_cause(void)
{
    env v;
    env_init(&v);
    append_lines(v.log, "app", 1, 2);
    env_open(&v, false);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 2);

    /* Two files that cannot be opened: the live file, and a rotated file
     * that was never read. */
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

    /* The suite runs as root, which no file mode blocks, so the scan runs as
     * another user. */
    CHECK(chmod(v.root, 0o755) == 0 && chmod(locked, 0) == 0 && chmod(shut_dir, 0) == 0);
    CHECK(chmod(rotated, 0) == 0);
    CHECK(seteuid(65534) == 0);
    watcher_scan(v.w);
    CHECK(seteuid(0) == 0);
    /* A process that has changed its user ID can no longer be traced, and
     * the leak check at exit traces the process. */
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);

    CHECK_U64(cause_now("logagent_file_open_errors_total", "permission") - open_permission, 2);
    CHECK_U64(rendered_total("logagent_file_open_errors_total") - open_all, 2);
    CHECK_U64(cause_now("logagent_dir_read_errors_total", "permission") - dir_permission, 1);
    CHECK_U64(rendered_total("logagent_dir_read_errors_total") - dir_all, 1);

    /* With access restored, all three files are read from their start, and
     * nothing more is counted. */
    CHECK(chmod(locked, 0o644) == 0 && chmod(shut_dir, 0o755) == 0 && chmod(rotated, 0o644) == 0);
    v.n = 0;
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 9);
    CHECK(has_message(&v, "locked-1") && has_message(&v, "shut-3") && has_message(&v, "rotated-2"));
    CHECK_U64(rendered_total("logagent_file_open_errors_total") - open_all, 2);
    CHECK_U64(rendered_total("logagent_dir_read_errors_total") - dir_all, 1);

    /* The pods directory itself is gone. A missing pod directory means a
     * deleted pod, but a missing pods directory hides every log on the node,
     * so it is counted under "missing". */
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

/* Checks that a compressed copy that a position names and that cannot be
 * opened is counted the same way. Its undelivered lines are not read while
 * access is denied, and are read once access is restored. */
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

    /* The agent is killed and started as a user that the copy's mode blocks,
     * because the suite runs as root, which no mode blocks. The positions are
     * cleaned up first, as a start does before it creates a watcher. */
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

/* Checks that a watch the kernel refuses is counted under the cause of the
 * error. The watch limit, which applies per user on the whole node, is
 * counted as "limit", not as permission or memory. ENOENT, because the path
 * is gone, is not counted. A file without a watch is still read by the
 * scan. */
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

/* Returns the current value of a gauge's series for one cause. With a null
 * cause, returns the single series of a gauge without a cause label. */
static uint64_t state_now(const char *family, const char *cause)
{
    return metric_get(metrics_series(
        metrics_define(family, METRIC_GAUGE, "", cause ? "cause" : nullptr), cause));
}

/* Runs a scan as an unprivileged user, whom file modes can block. The suite
 * runs as root, which no mode blocks. */
static void scan_as_nobody(env *v)
{
    CHECK(seteuid(65534) == 0);
    watcher_scan(v->w);
    CHECK(seteuid(0) == 0);
    /* A process that has changed its user ID can no longer be traced, and
     * the leak check at exit traces the process. */
    CHECK(prctl(PR_SET_DUMPABLE, 1) == 0);
}

/* Checks the logagent_files_unreadable and logagent_dirs_unreadable gauges.
 * They report how many files and directories the last scan could not open or
 * list, by cause, until a scan succeeds. The error counters grow with every
 * scan and do not change between scans. Read over a time window, they would
 * show no problem while no scan runs, even though the files are still
 * unreadable. */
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

    /* Access is restored to one of the two files. One file and the directory
     * are still unreadable. */
    CHECK(chmod(rotated, 0o644) == 0);
    scan_as_nobody(&v);
    CHECK_U64(state_now("logagent_files_unreadable", "permission"), 1);
    CHECK_U64(state_now("logagent_dirs_unreadable", "permission"), 1);

    /* Access is restored to all of them, so nothing is unreadable. */
    CHECK(chmod(locked, 0o644) == 0 && chmod(shut_dir, 0o755) == 0);
    v.n = 0;
    scan_as_nobody(&v);
    pump(&v);
    CHECK_U64((uint64_t)v.n, 9);
    CHECK_U64(rendered_total("logagent_files_unreadable"), 0);
    CHECK_U64(rendered_total("logagent_dirs_unreadable"), 0);

    /* A missing pods directory counts as one directory that cannot be
     * listed, with the cause "missing". Once it is back, the count is
     * zero. */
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

/* Same as above for watches. logagent_watches_unset reports how many watches
 * the last scan could not set, by the cause of the kernel's error, until a
 * scan sets them. */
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

    /* If the next scan fails with a different error, the watches are counted
     * under that cause. */
    watches_refused_with = ENOMEM;
    watcher_scan(v.w);
    watches_refused_with = 0;
    CHECK_U64(state_now("logagent_watches_unset", "limit"), 0);
    CHECK_U64(state_now("logagent_watches_unset", "memory"), first);
    CHECK_U64(rendered_total("logagent_watches_unset"), first);

    /* Once the watches are set, the count is zero. The file was read the
     * whole time. */
    watcher_scan(v.w);
    pump(&v);
    CHECK_U64(rendered_total("logagent_watches_unset"), 0);
    CHECK(has_message(&v, "late-2"));
    env_done(&v);
}

/* Same for files past input.max_open_files. logagent_files_over_limit
 * reports how many files the last scan left unopened, until a scan leaves
 * none. */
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

/* Checks that an open file whose last read failed is counted in
 * logagent_files_unreadable, under its own cause "read". The value is set
 * when the metrics are read, because a read can fail and work again between
 * two scans. The file is counted for as long as no read has worked. */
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

    /* Replace the descriptor with one that is open for writing only. */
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

    /* A scan tries again, the read fails again, and the count stays. */
    watcher_scan(v.w);
    pump(&v);
    CHECK(src->read_failed);
    watcher_sample_gauges(v.w);
    CHECK_U64(state_now("logagent_files_unreadable", "read"), 1);

    /* Once the file is readable again, the next scan reads it, and the count
     * is zero. */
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

/* Checks that every cause label exists as a series from the start, at zero,
 * so that a rate over a cause starts before the first failure. This covers
 * the causes of files that cannot be opened, directories that cannot be
 * listed, watches that cannot be set, and deleted bytes dropped unread. It
 * also covers every cause of the gauges for what a scan could not do, which
 * alerts read directly. */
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
