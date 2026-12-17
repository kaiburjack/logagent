/* test_checkpoint.c -- tests for the position file.
 *
 * The file holds three kinds of entry, and most tests here are about the
 * difference between them. A position means "resume here". A skip mark means
 * "nothing in this file is delivered, so start at the end". A stop means "this
 * much was read before the rules stopped the file, and it is not delivered
 * yet". The mark is needed because the watcher keeps its decision only in
 * memory, which is lost when the process exits. So every test below that
 * reopens the file checks the same thing: the decision survives a restart, and
 * the next start does not read the file from byte zero and deliver the backlog
 * that the rules rejected.
 */
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "checkpoint.h"
#include "cp_query.h"
#include "deflate.h"
#include "metrics.h"
#include "mono.h"
#include "source.h"
#include "suites.h"
#include "test.h"
#include "util.h"

#define PATH_A "/var/log/pods/prod_api-0_11111111-1111-1111-1111-111111111111/app/0.log"
#define PATH_B "/var/log/pods/prod_api-0_11111111-1111-1111-1111-111111111111/sidecar/0.log"

/* Writes a unique name for a scratch position file to `out`. The file does
 * not exist yet. scratch_done() removes it and its side files. */
static void scratch_path(char *out, size_t n)
{
    char tmpl[] = "/tmp/logagent-test-cp-XXXXXX";
    int  fd     = mkstemp(tmpl);
    CHECK(fd >= 0);
    close(fd);
    /* mkstemp created the file. Remove it and keep only the unique name,
     * because the checkpoint must open a missing file to behave like a first
     * run. */
    unlink(tmpl);
    snprintf(out, n, "%s", tmpl);
}

static void scratch_done(const char *path)
{
    char tmp[512];
    unlink(path);
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    unlink(tmp);
    snprintf(tmp, sizeof(tmp), "%s.voices", path);
    unlink(tmp);
    snprintf(tmp, sizeof(tmp), "%s.guards", path);
    unlink(tmp);
}

/* Returns a source with only the fields that checkpoint_update() reads. */
static source *src_at(const char *path, dev_t dev, ino_t ino, uint64_t safe)
{
    source *s = source_new(path, dev, ino, 8);
    CHECK(s != nullptr);
    if (s)
        s->safe_offset = safe;
    return s;
}

static void update_at(checkpoint *cp, const char *path, dev_t dev, ino_t ino, uint64_t safe)
{
    source *s = src_at(path, dev, ino, safe);
    if (!s)
        return;
    checkpoint_update(cp, s);
    source_release(s);
}

/* Returns the whole file as text, so that a test can check the exact format
 * of a line and not only what this build reads back. The buffer is static. */
static char *slurp(const char *path)
{
    FILE *f = fopen(path, "re");
    if (!f) {
        test_failf(__FILE__, __LINE__, "cannot read %s", path);
        return nullptr;
    }
    static char text[8192];
    size_t      n = fread(text, 1, sizeof(text) - 1, f);
    text[n]       = '\0';
    fclose(f);
    return text;
}

static unsigned line_count(const char *text)
{
    unsigned n = 0;
    if (!text)
        return 0;
    for (const char *p = text; *p; p++)
        if (*p == '\n')
            n++;
    return n;
}

/* ------------------------------------------------------------ positions -- */

/* Checks that the birth time distinguishes two files with the same inode
 * number. The filesystem gives a freed inode number to the next file it
 * creates, which at the same path is often the next 0.log. An unknown birth
 * time (0) on either side matches any birth time, so only the number is
 * compared. Version 1 files and filesystems without birth times give an
 * unknown birth time. */
static void test_birth_tells_a_reused_inode_apart(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    source *s = src_at(PATH_A, 64, 100, 4096);
    if (s) {
        s->birth_ns = 5;
        checkpoint_update(cp, s);
        source_release(s);
    }
    checkpoint_skip(cp, 64, 101, 7, PATH_B);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    uint64_t off = 0;
    CHECK(checkpoint_lookup(cp, 64, 100, 5, PATH_A, &off));
    CHECK_U64(off, 4096);
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK(!checkpoint_lookup(cp, 64, 100, 6, PATH_A, &off));
    CHECK(checkpoint_skipped(cp, 64, 101, 7, PATH_B));
    CHECK(checkpoint_skipped(cp, 64, 101, 0, PATH_B));
    CHECK(!checkpoint_skipped(cp, 64, 101, 8, PATH_B));
    /* An entry recorded with an unknown birth time takes the birth time of
     * the next update. */
    update_at(cp, PATH_B, 64, 102, 1);
    CHECK(checkpoint_update_position(cp, 64, 102, 9, 2));
    CHECK(!checkpoint_lookup(cp, 64, 102, 10, PATH_B, &off));
    CHECK(checkpoint_lookup(cp, 64, 102, 9, PATH_B, &off));
    CHECK_U64(off, 2);
    /* checkpoint_forget() matches the birth time the same way a lookup does. */
    checkpoint_forget(cp, 64, 100, 6);
    CHECK(checkpoint_lookup(cp, 64, 100, 5, PATH_A, &off));
    checkpoint_forget(cp, 64, 100, 5);
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    checkpoint_close(cp);
    scratch_done(path);
}

/* Replaces the content of the file at `path` with `text`. The inode stays the
 * same. */
static void write_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "we");
    CHECK(f != nullptr);
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

/* Opens the file at `path` and returns checkpoint_disowns() for it, called the
 * way a start calls it. */
static bool disowned(checkpoint *cp, const char *path, uint64_t *at)
{
    struct stat st;
    int         fd = open(path, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    if (fd < 0 || fstat(fd, &st) != 0) {
        if (fd >= 0)
            close(fd);
        return false;
    }
    bool d = checkpoint_disowns(cp, st.st_dev, st.st_ino, 0, fd, (uint64_t)st.st_size, at);
    close(fd);
    return d;
}

/* Checks that a guard identifies the file a position belongs to. A guard is a
 * copy of the bytes a run read just before an offset, stored beside the
 * positions. A file with the same bytes at that offset is the recorded file. A
 * file with other bytes there is not, so its entry restarts at 0 and takes its
 * next guard from the new file. A file shorter than both the guard's offset
 * and the position proves nothing. A dropped entry's guard is removed from
 * disk before a position for another file with the same inode number is
 * written. A guard left behind would disown that file at the next start, and
 * the file would be read again in full. */
static void test_a_guard_says_whose_position_it_is(void)
{
    char path[512];
    scratch_path(path, sizeof(path));
    char log[] = "/tmp/logagent-test-cp-log-XXXXXX";
    int  fd    = mkstemp(log);
    CHECK(fd >= 0);
    if (fd >= 0)
        close(fd);
    static const char ONE[] = "2026-12-11T10:00:00.000000001Z stdout F the first file\n";
    static const char TWO[] = "2026-12-11T11:00:00.000000002Z stdout F another file, longer\n";
    char twice[2 * sizeof(ONE)];
    snprintf(twice, sizeof(twice), "%s%s", ONE, ONE);
    write_file(log, ONE);
    struct stat st;
    CHECK(stat(log, &st) == 0);
    uint64_t len = sizeof(ONE) - 1;

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    source *s = src_at(log, st.st_dev, st.st_ino, len);
    if (s) {
        s->read_offset = len;
        memcpy(s->guard, ONE + len - SOURCE_GUARD, SOURCE_GUARD);
        s->guard_len = SOURCE_GUARD;
        checkpoint_update(cp, s);
        source_release(s);
    }
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    uint64_t at = 0, off = 0;
    CHECK(!disowned(cp, log, &at));

    /* The file is shorter than the guard's offset and the position, so the
     * guard proves nothing. A start handles a position past the end of the
     * file in another way. */
    write_file(log, "2026");
    CHECK(!disowned(cp, log, &at));

    write_file(log, TWO);
    CHECK(disowned(cp, log, &at));
    CHECK_U64(at, len);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, log, &off));
    CHECK_U64(off, 0);
    /* The restarted entry has no guard until a run reads the file again. */
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, log, &off));
    CHECK_U64(off, 0);
    write_file(log, twice);
    CHECK(!disowned(cp, log, &at));

    /* Takes a guard again, then drops the entry as if the file were deleted.
     * The next file with the same inode number is recorded without a guard,
     * and the old guard must not disown it. */
    write_file(log, TWO);
    s = src_at(log, st.st_dev, st.st_ino, sizeof(TWO) - 1);
    if (s) {
        s->read_offset = sizeof(TWO) - 1;
        memcpy(s->guard, TWO + sizeof(TWO) - 1 - SOURCE_GUARD, SOURCE_GUARD);
        s->guard_len = SOURCE_GUARD;
        checkpoint_update(cp, s);
        source_release(s);
    }
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_forget(cp, st.st_dev, st.st_ino, 0);
    update_at(cp, log, st.st_dev, st.st_ino, 4);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);
    write_file(log, twice);
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        CHECK(!disowned(cp, log, &at));
        CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, log, &off));
        CHECK_U64(off, 4);
        checkpoint_close(cp);
    }
    unlink(log);
    scratch_done(path);
}

/* Records a position for `log` as if a source had read `text` to its end. The
 * guard is the last bytes of `text`. */
static void update_read(checkpoint *cp, const char *log, dev_t dev, ino_t ino, const char *text)
{
    size_t  len = strlen(text);
    source *s   = src_at(log, dev, ino, len);
    if (!s)
        return;
    s->read_offset = len;
    memcpy(s->guard, text + len - SOURCE_GUARD, SOURCE_GUARD);
    s->guard_len = SOURCE_GUARD;
    checkpoint_update(cp, s);
    source_release(s);
}

static bool disowns_as(checkpoint *cp, const char *log, dev_t dev, ino_t ino)
{
    struct stat st;
    int         fd = open(log, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    if (fd < 0 || fstat(fd, &st) != 0) {
        if (fd >= 0)
            close(fd);
        return false;
    }
    uint64_t at = 0;
    bool     d  = checkpoint_disowns(cp, dev, ino, 0, fd, (uint64_t)st.st_size, &at);
    close(fd);
    return d;
}

/* Checks that, without birth times, a file shorter than its guard's offset is
 * disowned. The guard is taken at the read offset. The position is the offset
 * the sinks acknowledged, which can be lower. A file with the recorded inode
 * number and name that is shorter than the guard's offset but longer than the
 * position is either another file or the same file with its tail lost. Another
 * file can appear there after two rotations while the agent was down. Resuming
 * another file at the position would lose everything before it. Reading the
 * same file from the start only sends acknowledged lines again. */
static void test_a_file_short_of_its_guard_is_not_vouched_for(void)
{
    char path[512];
    scratch_path(path, sizeof(path));
    char a[] = "/tmp/logagent-test-cp-a-XXXXXX";
    int  fa  = mkstemp(a);
    CHECK(fa >= 0);
    if (fa >= 0)
        close(fa);
    char first[301], next[201];
    memset(first, 'f', sizeof(first) - 1);
    first[sizeof(first) - 1] = '\0';
    memset(next, 'x', sizeof(next) - 1);
    next[sizeof(next) - 1] = '\0';
    write_file(a, first);
    struct stat st;
    CHECK(stat(a, &st) == 0);

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    source *s = src_at(a, st.st_dev, st.st_ino, 100);
    if (s) {
        s->read_offset = 300;
        memcpy(s->guard, first + 300 - SOURCE_GUARD, SOURCE_GUARD);
        s->guard_len = SOURCE_GUARD;
        checkpoint_update(cp, s);
        source_release(s);
    }
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    write_file(a, next);
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        uint64_t off = 0;
        CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, a, &off));
        CHECK_U64(off, 100);
        CHECK(disowns_as(cp, a, st.st_dev, st.st_ino));
        checkpoint_close(cp);
    }
    unlink(a);
    scratch_done(path);
}

/* Checks that a guard taken after a cut is not written before its position.
 * When a file is truncated and written again while the agent runs, the agent
 * reads it from the start and takes a new guard from the new content. The
 * positions on disk belong to the old content until the next write. The agent
 * can restart before then, because the write failed or the node went down. A
 * new guard beside the old position would then match the new content, the new
 * content would resume at the old position, and the lines before it would
 * never be read. So the old guard stays on disk until the positions after the
 * cut are written, and it disowns the old position. */
static void test_a_guard_taken_after_a_cut_waits_for_its_position(void)
{
    char path[512], tmp[540];
    scratch_path(path, sizeof(path));
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    char a[] = "/tmp/logagent-test-cp-a-XXXXXX";
    int  fa  = mkstemp(a);
    CHECK(fa >= 0);
    if (fa >= 0)
        close(fa);
    char old_text[1201], new_text[1301];
    memset(old_text, 'o', sizeof(old_text) - 1);
    old_text[sizeof(old_text) - 1] = '\0';
    memset(new_text, 'n', sizeof(new_text) - 1);
    new_text[sizeof(new_text) - 1] = '\0';
    write_file(a, old_text);
    struct stat st;
    CHECK(stat(a, &st) == 0);

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    update_read(cp, a, st.st_dev, st.st_ino, old_text);
    CHECK_U64(checkpoint_flush(cp), 0);

    /* The file is truncated and written again. The agent reads it again from
     * the start and has read 40 bytes so far. */
    write_file(a, new_text);
    source *s = src_at(a, st.st_dev, st.st_ino, 40);
    if (s) {
        s->cuts        = 1;
        s->read_offset = 40;
        memcpy(s->guard, new_text + 40 - SOURCE_GUARD, SOURCE_GUARD);
        s->guard_len = SOURCE_GUARD;
        checkpoint_update(cp, s);
        source_release(s);
    }
    CHECK(mkdir(tmp, 0700) == 0); /* makes the positions write fail */
    CHECK(checkpoint_flush(cp) != 0);
    CHECK(rmdir(tmp) == 0);
    checkpoint_close(cp); /* stands for the agent being killed */

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        uint64_t off = 0;
        CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, a, &off));
        CHECK(off <= 40 || disowns_as(cp, a, st.st_dev, st.st_ino));
        checkpoint_close(cp);
    }

    /* Once the positions after the cut are written, the new guard is on disk
     * and matches the file. */
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        s = src_at(a, st.st_dev, st.st_ino, 40);
        if (s) {
            s->cuts        = 1;
            s->read_offset = 40;
            memcpy(s->guard, new_text + 40 - SOURCE_GUARD, SOURCE_GUARD);
            s->guard_len = SOURCE_GUARD;
            checkpoint_update(cp, s);
            source_release(s);
        }
        CHECK_U64(checkpoint_flush(cp), 0);
        checkpoint_close(cp);
    }
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        uint64_t off = 0;
        CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, a, &off));
        CHECK_U64(off, 40);
        CHECK(!disowns_as(cp, a, st.st_dev, st.st_ino));
        checkpoint_close(cp);
    }
    unlink(a);
    scratch_done(path);
}

static uint64_t unlabelled(const char *name, metric_kind kind);
static void     fresh_copy_texts(void);

/* Returns logagent_checkpoint_write_failures_total for one cause.
 * write_failures_in_all() returns the sum over all causes. */
static uint64_t write_failures(const char *cause)
{
    return metric_get(metrics_series(
        metrics_define("logagent_checkpoint_write_failures_total", METRIC_COUNTER, "", "cause"),
        cause));
}

static uint64_t write_failures_in_all(void)
{
    static const char *const CAUSE[] = { "permission", "missing",   "descriptors", "no_space", "read_only",
                                         "memory",     "io",        "other",       "unread" };
    uint64_t n = 0;
    for (size_t i = 0; i < sizeof(CAUSE) / sizeof(CAUSE[0]); i++)
        n += write_failures(CAUSE[i]);
    return n;
}

/* Checks that a guard that could not follow its positions to disk is written
 * again. The guard taken after a cut is written once its positions are on
 * disk. If the guards file can be neither written nor removed, the write
 * counts as failed and is retried. Until then, the positions on disk belong to
 * the new content and the guard beside them to the old content. That guard
 * disowns the file at a start, so everything read from it is read and sent
 * again. logagent_checkpoint_stale_seconds shows how long this lasts. */
static void test_a_guard_that_could_not_follow_its_positions_is_written_again(void)
{
    char path[512], tmp[540], guards[540];
    scratch_path(path, sizeof(path));
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    snprintf(guards, sizeof(guards), "%s.guards", path);
    char a[] = "/tmp/logagent-test-cp-a-XXXXXX";
    int  fa  = mkstemp(a);
    CHECK(fa >= 0);
    if (fa >= 0)
        close(fa);
    char old_text[1201], new_text[1301];
    memset(old_text, 'o', sizeof(old_text) - 1);
    old_text[sizeof(old_text) - 1] = '\0';
    memset(new_text, 'n', sizeof(new_text) - 1);
    new_text[sizeof(new_text) - 1] = '\0';
    write_file(a, old_text);
    struct stat st;
    CHECK(stat(a, &st) == 0);

    metrics_reset();
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    update_read(cp, a, st.st_dev, st.st_ino, old_text);
    CHECK_U64(checkpoint_flush(cp), 0);

    /* The file is truncated and written again, and the first write of the
     * positions after that fails. The old content's guard is on disk and
     * stays there. */
    write_file(a, new_text);
    source *s = src_at(a, st.st_dev, st.st_ino, 40);
    if (s) {
        s->cuts        = 1;
        s->read_offset = 40;
        memcpy(s->guard, new_text + 40 - SOURCE_GUARD, SOURCE_GUARD);
        s->guard_len = SOURCE_GUARD;
        checkpoint_update(cp, s);
        source_release(s);
    }
    CHECK(mkdir(tmp, 0o700) == 0);
    CHECK(checkpoint_flush(cp) != 0);
    CHECK(rmdir(tmp) == 0);

    /* Now the positions can be written but the guards cannot. A directory
     * takes the place of the guards file, and neither rename() nor unlink()
     * can remove it. */
    CHECK(unlink(guards) == 0);
    CHECK(mkdir(guards, 0o700) == 0);
    CHECK(checkpoint_flush(cp) != 0);
    checkpoint_sample_gauges(cp);
    mono_advance(60 * 1000);
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 60);
    CHECK(checkpoint_flush(cp) != 0); /* fails while the directory is there */

    /* The first write that succeeds stores the new content's guard. */
    CHECK(rmdir(guards) == 0);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 0);
    struct stat gs;
    CHECK(stat(guards, &gs) == 0 && S_ISREG(gs.st_mode));
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        uint64_t off = 0;
        CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, a, &off));
        CHECK_U64(off, 40);
        CHECK(!disowns_as(cp, a, st.st_dev, st.st_ino));
        checkpoint_close(cp);
    }
    metrics_reset();
    unlink(a);
    scratch_done(path);
}

/* Checks that a guard is taken again when an entry moves to a file at another
 * name. Without birth times, an entry can stay up to a minute after its file
 * is gone. In that time the filesystem can give the inode number to a new
 * file at another name. The entry is found by the number and moves to that
 * file, so its guard must also come from that file. A guard kept from the old
 * file would disown the new one at the next start, and everything read from
 * it would be read and sent again. */
static void test_a_guard_is_taken_again_at_another_name(void)
{
    char path[512];
    scratch_path(path, sizeof(path));
    char a[] = "/tmp/logagent-test-cp-a-XXXXXX";
    char b[] = "/tmp/logagent-test-cp-b-XXXXXX";
    int  fa = mkstemp(a), fb = mkstemp(b);
    CHECK(fa >= 0 && fb >= 0);
    if (fa >= 0)
        close(fa);
    if (fb >= 0)
        close(fb);
    static const char ONE[] = "2026-12-11T10:00:00.000000001Z stdout F the file that went\n";
    static const char TWO[] = "2026-12-11T11:00:00.000000002Z stdout F the next file, at another "
                              "name, longer than the first\n";
    write_file(a, ONE);
    write_file(b, TWO);
    struct stat st;
    CHECK(stat(a, &st) == 0);

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    update_read(cp, a, st.st_dev, st.st_ino, ONE);
    CHECK_U64(checkpoint_flush(cp), 0);
    /* The inode number now belongs to b. */
    update_read(cp, b, st.st_dev, st.st_ino, TWO);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        CHECK(!disowns_as(cp, b, st.st_dev, st.st_ino));
        checkpoint_close(cp);
    }
    unlink(a);
    unlink(b);
    scratch_done(path);
}

/* Checks that a guard on disk records the path of the file it was taken from.
 * If its entry now names another file, the guard does not apply to that file.
 * An older version could leave such a guard, because it dropped entries and
 * created them again while it ran. */
static void test_a_guard_on_disk_names_its_file(void)
{
    char path[512];
    scratch_path(path, sizeof(path));
    char a[] = "/tmp/logagent-test-cp-a-XXXXXX";
    int  fa  = mkstemp(a);
    CHECK(fa >= 0);
    if (fa >= 0)
        close(fa);
    static const char ONE[] = "2026-12-11T10:00:00.000000001Z stdout F the file it was taken from\n";
    static const char TWO[] = "2026-12-11T11:00:00.000000002Z stdout F the file there now, "
                              "longer than the first\n";
    write_file(a, ONE);
    struct stat st;
    CHECK(stat(a, &st) == 0);
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    update_read(cp, a, st.st_dev, st.st_ino, ONE);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    /* Rewrites the positions as the older version would leave them, with the
     * entry at another name. */
    const char *p = slurp(path);
    CHECK(p != nullptr && strstr(p, a) != nullptr);
    if (p && strstr(p, a)) {
        char  other[600];
        snprintf(other, sizeof(other), "%s-moved", a);
        char  moved[4096];
        char *at = strstr(p, a);
        snprintf(moved, sizeof(moved), "%.*s%s%s", (int)(at - p), p, other, at + strlen(a));
        write_file(path, moved);
        write_file(other, TWO);
        cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (cp) {
            CHECK(!disowns_as(cp, other, st.st_dev, st.st_ino));
            checkpoint_close(cp);
        }
        unlink(other);
    }
    unlink(a);
    scratch_done(path);
}

/* Checks that an unused guard is removed from disk even when the guards
 * cannot be written. Guards are removed before the positions that no longer
 * need them are written. A guard left behind would disown, at the next start,
 * the next file that gets its inode number. */
static void test_a_guard_that_cannot_be_written_is_not_left_behind(void)
{
    char path[512];
    scratch_path(path, sizeof(path));
    char a[] = "/tmp/logagent-test-cp-a-XXXXXX";
    int  fa  = mkstemp(a);
    CHECK(fa >= 0);
    if (fa >= 0)
        close(fa);
    static const char ONE[] = "2026-12-11T10:00:00.000000001Z stdout F the file it was taken from\n";
    write_file(a, ONE);
    struct stat st;
    CHECK(stat(a, &st) == 0);
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    update_read(cp, a, st.st_dev, st.st_ino, ONE);
    CHECK_U64(checkpoint_flush(cp), 0);

    char guards[600], tmp[620];
    snprintf(guards, sizeof(guards), "%s.guards", path);
    snprintf(tmp, sizeof(tmp), "%s.tmp", guards);
    CHECK(access(guards, F_OK) == 0);
    CHECK(mkdir(tmp, 0o700) == 0); /* makes the guards write fail */
    checkpoint_forget(cp, st.st_dev, st.st_ino, 0);
    update_at(cp, a, st.st_dev, st.st_ino, 4);
    (void)checkpoint_flush(cp);
    if (access(guards, F_OK) == 0) {
        /* If the guards file is still there, it holds only the magic line. */
        const char *g  = slurp(guards);
        const char *nl = g ? strchr(g, '\n') : nullptr;
        CHECK(nl != nullptr && nl[1] == '\0');
    }
    rmdir(tmp);
    checkpoint_close(cp);
    unlink(a);
    scratch_done(path);
}

/* Checks that checkpoint_gc() follows a rotation on a device with a new
 * number. The disk comes back with another device number, and a file on it
 * rotated while the agent was down. The birth time shows that the rotated file
 * is the recorded one, regardless of the device number. checkpoint_gc()
 * moves both the position and the mark to the rotated file, under the
 * device's new number. If the entries were dropped, the rotated file would be
 * read again from its first byte, and the marked file would be sent in full
 * although the rules discard it. */
static void test_gc_follows_a_rotation_on_a_renumbered_device(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    char dir[] = "/tmp/logagent-test-cp-dir-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    char current[600], rotated[600], marked[600], marked_rotated[600];
    snprintf(current, sizeof(current), "%s/0.log", dir);
    snprintf(rotated, sizeof(rotated), "%s/0.log.20261211-120000", dir);
    snprintf(marked, sizeof(marked), "%s/1.log", dir);
    snprintf(marked_rotated, sizeof(marked_rotated), "%s/1.log.20261211-120000", dir);
    FILE *f = fopen(current, "w");
    FILE *g = fopen(marked, "w");
    CHECK(f != nullptr && g != nullptr);
    if (f) {
        fputs("some bytes\n", f);
        fclose(f);
    }
    if (g)
        fclose(g);
    struct stat st, st_m;
    if (stat(current, &st) != 0 || stat(marked, &st_m) != 0) {
        test_failf(__FILE__, __LINE__, "cannot stat the scratch files");
        return;
    }
    uint64_t born = path_birth_ns(current), born_m = path_birth_ns(marked);
    if (born == 0 || born_m == 0) {
        /* Without birth times, a file on another device is another file, so
         * there is nothing to follow. */
        unlink(current);
        unlink(marked);
        rmdir(dir);
        scratch_done(path);
        return;
    }

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    source *s = src_at(current, st.st_dev + 7, st.st_ino, 4);
    if (s) {
        s->birth_ns = born;
        checkpoint_update(cp, s);
        source_release(s);
    }
    checkpoint_skip(cp, st_m.st_dev + 7, st_m.st_ino, born_m, marked);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    /* While the agent is down, both files rotate and new files take their
     * names. */
    CHECK(rename(current, rotated) == 0);
    CHECK(rename(marked, marked_rotated) == 0);
    f = fopen(current, "w");
    g = fopen(marked, "w");
    if (f)
        fclose(f);
    if (g)
        fclose(g);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_gc(cp, nullptr);
    uint64_t off = 0;
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, born, rotated, &off));
    CHECK_U64(off, 4);
    CHECK(checkpoint_skipped(cp, st_m.st_dev, st_m.st_ino, born_m, marked_rotated));
    /* The entries are written back under the device's new number. */

    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, born, rotated, &off));
        CHECK_U64(off, 4);
        CHECK(checkpoint_birth_confirmed(cp, st.st_dev, st.st_ino, born));
        checkpoint_close(cp);
    }
    unlink(current);
    unlink(marked);
    unlink(rotated);
    unlink(marked_rotated);
    rmdir(dir);
    scratch_done(path);
}

/* Checks that positions survive a disk that comes back with another device
 * number. The birth times show that its files are the ones the positions were
 * taken from. So the positions apply to them, checkpoint_gc() keeps them, and
 * they are written back under the device's new number. Without a birth time,
 * a file on another device is another file. */
static void test_a_renumbered_device_keeps_its_positions(void)
{
    char path[512];
    scratch_path(path, sizeof(path));
    char log[] = "/tmp/logagent-test-cp-log-XXXXXX";
    int  fd    = mkstemp(log);
    CHECK(fd >= 0);
    close(fd);
    struct stat st;
    CHECK(stat(log, &st) == 0);
    uint64_t born = path_birth_ns(log);
    CHECK(born != 0);
    /* Also records a file without a birth time. On another device number,
     * only its inode number and name are left, and they are not enough to
     * match it. */
    char unborn[] = "/tmp/logagent-test-cp-log-XXXXXX";
    fd            = mkstemp(unborn);
    CHECK(fd >= 0);
    close(fd);
    struct stat ust;
    CHECK(stat(unborn, &ust) == 0);

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    source *s = src_at(log, st.st_dev + 7, st.st_ino, 4096);
    if (s) {
        s->birth_ns = born;
        checkpoint_update(cp, s);
        source_release(s);
    }
    update_at(cp, PATH_A, 64, 100, 77); /* recorded without a birth time */
    update_at(cp, unborn, ust.st_dev + 7, ust.st_ino, 99);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    uint64_t off = 0;
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, born, log, &off));
    CHECK_U64(off, 4096);
    CHECK(checkpoint_birth_confirmed(cp, st.st_dev, st.st_ino, born));
    CHECK(!checkpoint_lookup(cp, st.st_dev, st.st_ino, born + 1, log, &off));
    CHECK(!checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, log, &off));
    CHECK(!checkpoint_lookup(cp, 65, 100, 0, PATH_A, &off));
    CHECK(!checkpoint_lookup(cp, 65, 100, 9, PATH_A, &off));
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK(!checkpoint_birth_confirmed(cp, 64, 100, 0));

    /* checkpoint_gc() finds the file at its path, under the device's new
     * number, and keeps its position. PATH_A names no existing file, so its
     * entry is dropped. */
    checkpoint_gc(cp, nullptr);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, born, log, &off));
    CHECK_U64(off, 4096);
    CHECK(!checkpoint_lookup(cp, ust.st_dev, ust.st_ino, path_birth_ns(unborn), unborn, &off));
    CHECK(!checkpoint_lookup(cp, ust.st_dev, ust.st_ino, 0, unborn, &off));
    CHECK(checkpoint_update_position(cp, st.st_dev, st.st_ino, born, 5000));
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    char want[128];
    snprintf(want, sizeof(want), "%llu %llu 5000 ", (unsigned long long)st.st_dev,
             (unsigned long long)st.st_ino);
    char *text = slurp(path);
    CHECK(text && strstr(text, want) != nullptr);
    unlink(log);
    unlink(unborn);
    scratch_done(path);
}

/* Writes `text` gzipped to `path`, as the kubelet compresses a rotated log. */
static void write_gz(const char *path, const char *text)
{
    gzip_ctx *ctx = gzip_new();
    buf       gz  = BUF_INIT;
    size_t    n   = strlen(text);
    CHECK(ctx != nullptr);
    if (ctx && gzip_stream_begin(ctx, &gz, n) == 0 && gzip_stream_feed(ctx, &gz, text, n) == 0 &&
        gzip_stream_end(ctx, &gz) == 0) {
        FILE *f = fopen(path, "we");
        CHECK(f != nullptr);
        if (f) {
            CHECK(fwrite(gz.p, 1, gz.len, f) == gz.len);
            fclose(f);
        }
    }
    buf_free(&gz);
    gzip_free(ctx);
}

static bool held_always(void *ud, dev_t dev, ino_t ino, uint64_t birth)
{
    (void)ud;
    (void)dev;
    (void)ino;
    (void)birth;
    return true;
}

/* Returns the number of entries, as the logagent_checkpoint_positions gauge
 * reports it. */
static uint64_t unlabelled_entries(checkpoint *cp)
{
    checkpoint_sample_gauges(cp);
    return unlabelled("logagent_checkpoint_positions", METRIC_GAUGE);
}

/* Checks that checkpoint_gc() moves the position of a deleted file to its
 * compressed copy. A rotated log was read part of the way. Then the kubelet
 * compressed it at the next rotation and deleted it, while the agent was down
 * or had closed the file. The position moves to the copy whose bytes before
 * the guard match the bytes read, not to the copy of another rotation beside
 * it. The offset stays the same and applies to the decompressed content. A
 * copy that holds nothing past the position does not get the entry, because
 * the file was read to its end and the position only recorded that. Without
 * any copy, the position is dropped. */
static void test_gc_follows_a_gone_file_into_its_compressed_copy(void)
{
    static const char TEXT[] = "2026-12-12T16:01:03.000000001Z stdout F {\"seq\":153880}\n"
                               "2026-12-12T16:01:03.000000002Z stdout F {\"seq\":153881}\n";
    static const char OTHER[] = "2026-12-12T15:59:56.000000001Z stdout F {\"seq\":127200}\n"
                                "2026-12-12T15:59:56.000000002Z stdout F {\"seq\":127201}\n";
    uint64_t half = (sizeof(TEXT) - 1) / 2;

    char dir[] = "/tmp/logagent-test-cp-gz-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    char log[600], gz[600], decoy[600], path[512];
    snprintf(log, sizeof(log), "%s/5.log.20261212-160116", dir);
    snprintf(gz, sizeof(gz), "%s.gz", log);
    snprintf(decoy, sizeof(decoy), "%s/5.log.20261212-155956.gz", dir);
    write_file(log, TEXT);
    struct stat st;
    CHECK(stat(log, &st) == 0);
    scratch_path(path, sizeof(path));

    for (int round = 0; round < 3; round++) {
        fresh_copy_texts();
        checkpoint *cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        source *s = src_at(log, st.st_dev, st.st_ino, half);
        if (s) {
            s->read_offset = half;
            memcpy(s->guard, TEXT + half - SOURCE_GUARD, SOURCE_GUARD);
            s->guard_len = SOURCE_GUARD;
            checkpoint_update(cp, s);
            source_release(s);
        }
        CHECK_U64(checkpoint_flush(cp), 0);
        checkpoint_close(cp);

        /* Acts as the kubelet: writes the compressed copy, then deletes the
         * plain file. */
        write_gz(decoy, OTHER);
        write_gz(gz, round == 1 ? "2026-12-12T16:01:03.000000001Z stdout F {" : TEXT);
        if (round == 2)
            unlink(gz);
        unlink(log);
        struct stat gst;
        bool        have_gz = stat(gz, &gst) == 0;

        cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        checkpoint_gc(cp, nullptr);
        uint64_t off = 0;
        if (round == 0) {
            CHECK(have_gz);
            CHECK(checkpoint_lookup_rotated(cp, gst.st_dev, gst.st_ino, path_birth_ns(gz), gz,
                                            &off));
            CHECK_U64(off, half);
            /* After a flush, the next start finds the same position. */
            CHECK_U64(checkpoint_flush(cp), 0);
            checkpoint_close(cp);
            cp = checkpoint_open(path);
            CHECK(cp != nullptr);
            if (!cp)
                return;
            checkpoint_gc(cp, nullptr);
            CHECK(checkpoint_lookup_rotated(cp, gst.st_dev, gst.st_ino, path_birth_ns(gz), gz,
                                            &off));
            CHECK_U64(off, half);
        } else {
            /* Round 1: the copy is no longer than the position. Round 2: there
             * is no copy. */
            CHECK(!have_gz || !checkpoint_lookup_rotated(cp, gst.st_dev, gst.st_ino,
                                                         path_birth_ns(gz), gz, &off));
            CHECK(!checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, log, &off));
        }
        checkpoint_close(cp);
        scratch_done(path);
        unlink(gz);
        unlink(decoy);
        write_file(log, TEXT);
        CHECK(stat(log, &st) == 0);
    }
    unlink(log);
    rmdir(dir);
}

/* Records an entry for `log` as if it were read up to offset `at` of `text`,
 * with the guard a read takes at that offset. */
static void read_as_far_as(checkpoint *cp, const char *log, const struct stat *st,
                           const char *text, uint64_t at)
{
    source *s = src_at(log, st->st_dev, st->st_ino, at);
    if (!s)
        return;
    s->birth_ns    = path_birth_ns(log);
    s->read_offset = at;
    memcpy(s->guard, text + at - SOURCE_GUARD, SOURCE_GUARD);
    s->guard_len = SOURCE_GUARD;
    checkpoint_update(cp, s);
    source_release(s);
}

/* Returns whether the file at `path` has a skip mark. */
static bool has_mark(const checkpoint *cp, const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 &&
           checkpoint_skipped_rotated(cp, st.st_dev, st.st_ino, path_birth_ns(path), path);
}

/* Returns the offset of the position for the file at `path`, or UINT64_MAX
 * if the file has no position. */
static uint64_t owed_from(const checkpoint *cp, const char *path)
{
    struct stat st;
    uint64_t    off = 0;
    if (stat(path, &st) != 0 ||
        !checkpoint_lookup_rotated(cp, st.st_dev, st.st_ino, path_birth_ns(path), path, &off))
        return UINT64_MAX;
    return off;
}

/* File contents for the copy tests. fresh_copy_texts() sets each line's
 * timestamp to the time a test writes them. A line is always written after
 * its file was created, so a copy whose line at a guard is older than that is
 * not the file's copy. */
static char COPY_TEXT[] = "2026-12-12T16:01:03.000000001Z stdout F {\"seq\":153880}\n"
                          "2026-12-12T16:01:03.000000002Z stdout F {\"seq\":153881}\n";
/* A rotation that starts like COPY_TEXT and has one more line. */
static char COPY_LONGER[] = "2026-12-12T16:01:03.000000001Z stdout F {\"seq\":153880}\n"
                            "2026-12-12T16:01:03.000000002Z stdout F {\"seq\":153881}\n"
                            "2026-12-12T16:01:03.000000003Z stdout F {\"seq\":153882}\n";

/* Sets the timestamp of every line in `text` to `stamp`. The last digit of
 * each timestamp is kept. */
static void stamp_lines(char *text, const char *stamp)
{
    for (char *line = text; *line; line = strchr(line, '\n') + 1)
        memcpy(line, stamp, 28);
}

/* Stamps COPY_TEXT and COPY_LONGER with the current time. They stay identical
 * up to the length of COPY_TEXT. */
static void fresh_copy_texts(void)
{
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    struct tm tm;
    gmtime_r(&now.tv_sec, &tm);
    char stamp[40];
    size_t n = strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%S", &tm);
    snprintf(stamp + n, sizeof(stamp) - n, ".%08ld", now.tv_nsec / 10);
    stamp_lines(COPY_TEXT, stamp);
    stamp_lines(COPY_LONGER, stamp);
}

/* Checks that a file read to its end leaves a skip mark on its compressed
 * copy. After the kubelet compresses and removes the file, its entry moves to
 * the copy as a mark. The mark records that the copy was read, for as long as
 * the copy is on the node. A start needs it, because a start treats a copy
 * with no entry as never read. Each round finds the copy in another way:
 *   0: by the rotated name in the entry.
 *   1: for an entry at the log's own name, by its guard among the copies.
 *      The copy that ends at the position is taken, not one that goes on
 *      past it.
 *   2: through checkpoint_leave_to_copy(), which the watcher calls for a file
 *      it read through its descriptor. */
static void test_a_file_read_to_its_end_marks_its_copy(void)
{
    uint64_t len = sizeof(COPY_TEXT) - 1;
    for (int round = 0; round < 3; round++) {
        fresh_copy_texts();
        char dir[] = "/tmp/logagent-test-cp-read-XXXXXX";
        CHECK(mkdtemp(dir) != nullptr);
        char log[600], gz[700], decoy[8][700], path[512];
        snprintf(log, sizeof(log), round == 1 ? "%s/5.log" : "%s/5.log.20261212-160116", dir);
        snprintf(gz, sizeof(gz), "%s/5.log.20261212-160116.gz", dir);
        write_file(log, COPY_TEXT);
        struct stat st;
        CHECK(stat(log, &st) == 0);
        scratch_path(path, sizeof(path));
        checkpoint *cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        read_as_far_as(cp, log, &st, COPY_TEXT, len);
        CHECK_U64(checkpoint_flush(cp), 0);
        if (round != 2) {
            checkpoint_close(cp);
            cp = nullptr;
        }

        /* Acts as the kubelet: writes the copies, then removes the file. */
        size_t decoys = round == 1 ? sizeof(decoy) / sizeof(decoy[0]) : 0;
        for (size_t i = 0; i < decoys; i++) {
            snprintf(decoy[i], sizeof(decoy[i]), "%s/5.log.20261212-15%02zu00.gz", dir, i);
            write_gz(decoy[i], COPY_LONGER);
        }
        write_gz(gz, COPY_TEXT);
        unlink(log);

        if (round == 2) {
            CHECK(checkpoint_leave_to_copy(cp, st.st_dev, st.st_ino, 0));
        } else {
            cp = checkpoint_open(path);
            CHECK(cp != nullptr);
            if (!cp)
                return;
            checkpoint_gc(cp, nullptr);
        }
        CHECK(has_mark(cp, gz));
        CHECK_U64(owed_from(cp, gz), UINT64_MAX);
        for (size_t i = 0; i < decoys; i++) {
            CHECK(!has_mark(cp, decoy[i]));
            CHECK_U64(owed_from(cp, decoy[i]), UINT64_MAX);
        }
        /* No entry needs a scan to look at compressed copies. */
        CHECK(!checkpoint_names_compressed(cp));
        CHECK_U64(unlabelled_entries(cp), 1);

        /* After a flush, the next start finds the same mark, and
         * checkpoint_copy_found() leaves it unchanged. */
        CHECK_U64(checkpoint_flush(cp), 0);
        checkpoint_close(cp);
        cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        checkpoint_gc(cp, nullptr);
        struct stat gst;
        CHECK(stat(gz, &gst) == 0);
        checkpoint_copy_found(cp, gst.st_dev, gst.st_ino, path_birth_ns(gz), gz);
        CHECK(has_mark(cp, gz));
        CHECK(!checkpoint_names_compressed(cp));

        /* The mark is dropped when the copy is removed. */
        unlink(gz);
        checkpoint_gc(cp, nullptr);
        CHECK_U64(unlabelled_entries(cp), 0);
        checkpoint_close(cp);
        for (size_t i = 0; i < decoys; i++)
            unlink(decoy[i]);
        rmdir(dir);
        scratch_done(path);
    }
}

/* Checks that a skip mark moves to the compressed copy only from a rotated
 * name. Nothing in the file was delivered, so nothing in its copy is either.
 * This works only when the mark is at the rotated name the file last had. A
 * mark at the log's own name is dropped with the file, because nothing shows
 * which copy belongs to the file. A guard from a read before the rules
 * rejected the file could show it (round 2). But the copy then also holds the
 * lines written since, and the start that finds the copy decides about those
 * with its own rules. */
static void test_a_mark_follows_its_file_into_the_copy(void)
{
    for (int round = 0; round < 3; round++) {
        fresh_copy_texts();
        char dir[] = "/tmp/logagent-test-cp-mark-XXXXXX";
        CHECK(mkdtemp(dir) != nullptr);
        char log[600], gz[700], path[512];
        snprintf(log, sizeof(log), round == 0 ? "%s/5.log.20261212-160116" : "%s/5.log", dir);
        snprintf(gz, sizeof(gz), "%s/5.log.20261212-160116.gz", dir);
        write_file(log, COPY_TEXT);
        struct stat st;
        CHECK(stat(log, &st) == 0);
        scratch_path(path, sizeof(path));
        checkpoint *cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        if (round == 2)
            read_as_far_as(cp, log, &st, COPY_TEXT, (sizeof(COPY_TEXT) - 1) / 2);
        checkpoint_skip(cp, st.st_dev, st.st_ino, path_birth_ns(log), log);
        CHECK_U64(unlabelled_entries(cp), 1);
        write_gz(gz, COPY_TEXT);
        unlink(log);

        checkpoint_gc(cp, nullptr);
        CHECK(has_mark(cp, gz) == (round == 0));
        CHECK_U64(owed_from(cp, gz), UINT64_MAX);
        CHECK_U64(unlabelled_entries(cp), round == 0 ? 1 : 0);
        CHECK(!checkpoint_names_compressed(cp));

        checkpoint_close(cp);
        unlink(gz);
        rmdir(dir);
        scratch_done(path);
    }
}

/* The tail of every line in the "alike" tests. All lines have the same length
 * and end the same way, so the guard's 32 bytes are the same at the same
 * offset in every rotation of the container. */
#define ALIKE " stdout F GET /healthz 200 from the kubelet probe\n"

/* Writes three lines of "<time>" ALIKE to `out`. The first line is stamped
 * `first`, the second `second`, and the third one second after `second`. A
 * guard taken at the end of the second line does not reach the third. Times
 * are wall-clock nanoseconds. */
static void alike_text(char *out, size_t cap, uint64_t first, uint64_t second)
{
    size_t         at      = 0;
    const uint64_t when[3] = { first, second, second + 1000000000ull };
    for (int i = 0; i < 3; i++) {
        time_t    sec = (time_t)(when[i] / 1000000000ull);
        struct tm tm;
        gmtime_r(&sec, &tm);
        at += strftime(out + at, cap - at, "%Y-%m-%dT%H:%M:%S", &tm);
        at += (size_t)snprintf(out + at, cap - at, ".%09lluZ" ALIKE,
                               (unsigned long long)(when[i] % 1000000000ull));
    }
}

/* Rewrites the guards file beside the positions at `path` in format 2, which
 * has no time per guard. Format 2 uses the file's modification time for every
 * guard, so this function sets that time to `written`. */
static void guards_as_format_2(const char *path, uint64_t written)
{
    char guards[600];
    snprintf(guards, sizeof(guards), "%s.guards", path);
    static char text[1 << 14], out[1 << 14];
    FILE       *f = fopen(guards, "re");
    CHECK(f != nullptr);
    size_t len = f ? fread(text, 1, sizeof(text) - 1, f) : 0;
    if (f)
        fclose(f);
    text[len] = '\0';
    size_t at  = (size_t)snprintf(out, sizeof(out), "logagent-guards 2\n");
    char  *line = strchr(text, '\n');
    while (line && *++line) {
        char *nl = strchr(line, '\n');
        if (nl)
            *nl = '\0';
        unsigned long long dev, ino, birth, guard_at, hash, by;
        unsigned           n;
        int                name = 0;
        if (sscanf(line, "%llu %llu %llu %llu %u %llx %llu %n", &dev, &ino, &birth, &guard_at, &n,
                   &hash, &by, &name) == 7 &&
            name)
            at += (size_t)snprintf(out + at, sizeof(out) - at, "%llu %llu %llu %llu %u %016llx %s\n",
                                   dev, ino, birth, guard_at, n, hash, line + name);
        line = nl;
    }
    f = fopen(guards, "we");
    CHECK(f != nullptr);
    if (f) {
        CHECK(fwrite(out, 1, at, f) == at);
        fclose(f);
    }
    struct timespec when[2] = {
        { .tv_sec = (time_t)(written / 1000000000ull), .tv_nsec = (long)(written % 1000000000ull) },
        { .tv_sec = (time_t)(written / 1000000000ull), .tv_nsec = (long)(written % 1000000000ull) },
    };
    CHECK(utimensat(AT_FDCWD, guards, when, 0) == 0);
}

/* Checks that a copy with the guard's bytes is not taken for the file when
 * its line times do not fit. Two files can have the same 32 bytes at the same
 * offset. A copy with the guard's bytes at the guard's offset is a later
 * rotation, not the file, if its line there was written after the guard was
 * taken. It is an earlier rotation if that line was written before the file
 * was created. The position moves to neither copy, and a start reads the copy
 * in full. This holds whether this run took the guard or loaded it. The
 * guards file records when each guard was taken, however much later the
 * guards file itself was written. A guards file in format 2 has no such
 * times, so its guards count as taken at the file's modification time. A copy
 * whose line was written between those times is the file. The copy at the
 * file's own rotated name is always its copy, regardless of its lines. */
static void test_a_later_copy_ending_alike_is_not_the_file(void)
{
    static const char OWN[] = "2026-12-12T16:01:03.000000001Z" ALIKE
                              "2026-12-12T16:01:04.000000001Z" ALIKE;
    uint64_t          day;
    CHECK(rfc3339_parse("2026-12-12T16:01:03Z", 20, &day));
    /* The guards file is written an hour after the guard was taken. */
    const uint64_t SEC = 1000000000ull, now = now_real_ns(), written = now + 3600 * SEC;
    /* The time of the copy's line at the guard is set relative to one of two
     * moments: when the guard was taken (TAKEN), or when the format 2 guards
     * file was written (WRITTEN_2). */
    enum { TAKEN, WRITTEN_2 };
    static constexpr int64_t YEAR_MS = 365ll * 24 * 3600 * 1000;
    static const struct {
        int64_t at_ms; /* offset from `from`, negative for before it */

        int     from;
        int     loaded; /* 0: taken by this run. 2, 3: loaded in that format */
        bool    exact, follows;
    } ROUNDS[] = {
        { YEAR_MS, TAKEN, 0, false, false },
        { 0, TAKEN, 0, false, true },
        /* A day before the guard was taken. The file was created at about
         * that moment, so the line is older than the file. */
        { -YEAR_MS / 365, TAKEN, 0, false, false },
        { 5 * 60 * 1000, TAKEN, 3, false, false },
        { 500, TAKEN, 3, false, true },
        { 5 * 60 * 1000, WRITTEN_2, 2, false, false },
        { 500, WRITTEN_2, 2, false, true },
        { YEAR_MS, TAKEN, 0, true, true },
    };
    uint64_t len = sizeof(OWN) - 1;
    for (size_t r = 0; r < sizeof(ROUNDS) / sizeof(ROUNDS[0]); r++) {
        char dir[] = "/tmp/logagent-test-cp-alike-XXXXXX";
        CHECK(mkdtemp(dir) != nullptr);
        char log[600], gz[700], path[512];
        snprintf(log, sizeof(log), ROUNDS[r].exact ? "%s/5.log.20261212-160116" : "%s/5.log",
                 dir);
        snprintf(gz, sizeof(gz), ROUNDS[r].exact ? "%s.gz" : "%s.20991212-160116.gz", log);
        write_file(log, OWN);
        struct stat st;
        CHECK(stat(log, &st) == 0);
        scratch_path(path, sizeof(path));
        checkpoint *cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        read_as_far_as(cp, log, &st, OWN, len);
        if (ROUNDS[r].loaded) {
            CHECK_U64(checkpoint_flush(cp), 0);
            checkpoint_close(cp);
            if (ROUNDS[r].loaded == 2) {
                guards_as_format_2(path, written);
            } else {
                char guards[600];
                snprintf(guards, sizeof(guards), "%s.guards", path);
                struct timespec when[2] = {
                    { .tv_sec = (time_t)(written / SEC), .tv_nsec = (long)(written % SEC) },
                    { .tv_sec = (time_t)(written / SEC), .tv_nsec = (long)(written % SEC) },
                };
                CHECK(utimensat(AT_FDCWD, guards, when, 0) == 0);
            }
            cp = checkpoint_open(path);
            CHECK(cp != nullptr);
            if (!cp)
                return;
        }
        uint64_t from  = ROUNDS[r].from == TAKEN ? now : written;
        uint64_t later = (uint64_t)((int64_t)from + ROUNDS[r].at_ms * 1000000);
        char     copy[512];
        alike_text(copy, sizeof(copy), day, later);
        write_gz(gz, copy);
        unlink(log);

        checkpoint_gc(cp, nullptr);
        CHECK_U64(owed_from(cp, gz), ROUNDS[r].follows ? len : UINT64_MAX);
        CHECK(!has_mark(cp, gz));
        CHECK_U64(unlabelled_entries(cp), ROUNDS[r].follows ? 1 : 0);

        checkpoint_close(cp);
        unlink(gz);
        rmdir(dir);
        scratch_done(path);
    }
}

/* Checks that an earlier copy with the same tail is not taken for the file. A
 * file at the log's own name was rotated and compressed while no agent ran.
 * Beside it is the copy of an earlier rotation that was read to its end, and
 * both end with the same bytes. The earlier copy's lines were written before
 * the file was created, so it is not the file's copy, in either order of the
 * directory listing. The earlier copy keeps its mark, and the file's
 * copy is read from the position. */
static void test_an_earlier_copy_ending_alike_is_not_the_file(void)
{
    uint64_t earlier;
    CHECK(rfc3339_parse("2026-12-12T15:49:01Z", 20, &earlier));
    const uint64_t now = now_real_ns();
    for (int round = 0; round < 2; round++) {
        char dir[] = "/tmp/logagent-test-cp-earlier-XXXXXX";
        CHECK(mkdtemp(dir) != nullptr);
        char old[600], old_gz[700], log[600], gz[700], path[512];
        snprintf(old, sizeof(old), "%s/5.log.20261212-155000", dir);
        snprintf(old_gz, sizeof(old_gz), "%s.gz", old);
        snprintf(log, sizeof(log), "%s/5.log", dir);
        snprintf(gz, sizeof(gz), "%s/5.log.20991212-160116.gz", dir);
        char old_text[512], text[512];
        alike_text(old_text, sizeof(old_text), earlier, earlier + 1000000000ull);
        alike_text(text, sizeof(text), now, now);
        uint64_t len = strlen(text), line = len / 3;
        scratch_path(path, sizeof(path));
        checkpoint *cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        /* The earlier rotation is read to its end, compressed and marked. */
        write_file(old, old_text);
        struct stat st;
        CHECK(stat(old, &st) == 0);
        read_as_far_as(cp, old, &st, old_text, len);
        write_file(log, text);
        CHECK(stat(log, &st) == 0);
        read_as_far_as(cp, log, &st, text, 2 * line);
        if (round == 1)
            write_gz(gz, text);
        write_gz(old_gz, old_text);
        unlink(old);
        checkpoint_gc(cp, nullptr);
        CHECK(has_mark(cp, old_gz));
        if (round == 0)
            write_gz(gz, text);
        unlink(log);

        checkpoint_gc(cp, nullptr);
        CHECK_U64(owed_from(cp, gz), 2 * line);
        CHECK(has_mark(cp, old_gz));
        CHECK_U64(owed_from(cp, old_gz), UINT64_MAX);

        checkpoint_close(cp);
        unlink(gz);
        unlink(old_gz);
        rmdir(dir);
        scratch_done(path);
    }
}

/* Checks that a rotation without a copy does not take a later copy that
 * another entry names. That copy belongs to the entry that names it, even if
 * it shares bytes with the gone file, and it is read from that entry's
 * position. The gone rotation's entry is dropped. That file was read to its
 * end, so logagent_files_gone_undelivered_total does not change. */
static void test_a_copy_named_by_its_entry_is_not_taken_by_another(void)
{
    static const char ONE[] = "2026-12-12T16:01:03.000000001Z" ALIKE
                              "2026-12-12T16:01:04.000000001Z" ALIKE;
    static const char TWO[] = "2026-12-12T16:02:03.000000001Z" ALIKE
                              "2026-12-12T16:02:04.000000001Z" ALIKE
                              "2026-12-12T16:02:05.000000001Z" ALIKE;
    char dir[] = "/tmp/logagent-test-cp-named-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    char one[600], two[600], gz[700], path[512];
    snprintf(one, sizeof(one), "%s/5.log.20261212-160116", dir);
    snprintf(two, sizeof(two), "%s/5.log.20261212-160210", dir);
    snprintf(gz, sizeof(gz), "%s.gz", two);
    write_file(one, ONE);
    write_file(two, TWO);
    struct stat st1, st2;
    CHECK(stat(one, &st1) == 0);
    CHECK(stat(two, &st2) == 0);
    scratch_path(path, sizeof(path));
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    uint64_t line = (sizeof(ONE) - 1) / 2;
    read_as_far_as(cp, one, &st1, ONE, 2 * line);
    read_as_far_as(cp, two, &st2, TWO, line);
    /* Both rotated files are deleted. Only the second has a compressed copy. */
    write_gz(gz, TWO);
    unlink(one);
    unlink(two);

    uint64_t gone = unlabelled("logagent_files_gone_undelivered_total", METRIC_COUNTER);
    checkpoint_gc(cp, nullptr);
    CHECK_U64(owed_from(cp, gz), line);
    CHECK_U64(unlabelled_entries(cp), 1);
    CHECK_U64(unlabelled("logagent_files_gone_undelivered_total", METRIC_COUNTER), gone);

    checkpoint_close(cp);
    unlink(gz);
    rmdir(dir);
    scratch_done(path);
}

/* Checks that a stop with bytes not yet delivered moves to the compressed
 * copy as a stop. This holds whether or not lines were written to the file
 * after the rules stopped it. The pending bytes were read before the stop,
 * and the copy holds them. */
static void test_a_stop_that_owes_is_no_copy_read_to_its_end(void)
{
    fresh_copy_texts();
    uint64_t len = sizeof(COPY_TEXT) - 1, half = len / 2;
    for (int round = 0; round < 2; round++) {
        char dir[] = "/tmp/logagent-test-cp-stopped-XXXXXX";
        CHECK(mkdtemp(dir) != nullptr);
        char log[600], gz[700], path[512];
        snprintf(log, sizeof(log), "%s/5.log.20261212-160116", dir);
        snprintf(gz, sizeof(gz), "%s.gz", log);
        const char *text = round == 0 ? COPY_TEXT : COPY_LONGER;
        write_file(log, text);
        struct stat st;
        CHECK(stat(log, &st) == 0);
        scratch_path(path, sizeof(path));
        checkpoint *cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        checkpoint_owed owed = { .from = half, .until = len };
        checkpoint_stop(cp, st.st_dev, st.st_ino, path_birth_ns(log), log, &owed);
        write_gz(gz, text);
        unlink(log);
        uint64_t gone = unlabelled("logagent_files_gone_undelivered_total", METRIC_COUNTER);

        checkpoint_gc(cp, nullptr);
        struct stat gst;
        CHECK(stat(gz, &gst) == 0);
        checkpoint_owed is = { 0 };
        CHECK(checkpoint_owes(cp, gst.st_dev, gst.st_ino, path_birth_ns(gz), gz, true, &is));
        CHECK_U64(is.from, half);
        CHECK_U64(is.until, len);
        CHECK(!has_mark(cp, gz));
        CHECK(checkpoint_names_compressed(cp));
        CHECK_U64(unlabelled_entries(cp), 1);
        CHECK_U64(unlabelled("logagent_files_gone_undelivered_total", METRIC_COUNTER), gone);

        checkpoint_close(cp);
        unlink(gz);
        rmdir(dir);
        scratch_done(path);
    }
}

/* Checks that a stop takes the source's guard, so that its copy can be found.
 * A stop is recorded when the rules change, which can happen before any
 * position for the file was written. checkpoint_take_guard() then gives it the
 * source's guard, and checkpoint_gc() finds the file's copy by that guard. If
 * nothing was read, there is no guard, and the stop is dropped with the
 * file. */
static void test_a_stop_takes_the_guard_its_copy_is_told_by(void)
{
    fresh_copy_texts();
    uint64_t len = sizeof(COPY_TEXT) - 1, half = len / 2;
    for (int round = 0; round < 2; round++) {
        char dir[] = "/tmp/logagent-test-cp-guarded-XXXXXX";
        CHECK(mkdtemp(dir) != nullptr);
        char log[600], gz[700], path[512];
        snprintf(log, sizeof(log), "%s/5.log", dir);
        snprintf(gz, sizeof(gz), "%s/5.log.20261212-160116.gz", dir);
        write_file(log, COPY_TEXT);
        struct stat st;
        CHECK(stat(log, &st) == 0);
        scratch_path(path, sizeof(path));
        checkpoint *cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        checkpoint_owed owed = { .from = half, .until = len };
        checkpoint_stop(cp, st.st_dev, st.st_ino, 0, log, &owed);
        source *s = src_at(log, st.st_dev, st.st_ino, len);
        CHECK(s != nullptr);
        if (s) {
            s->read_offset = len;
            if (round == 0) {
                memcpy(s->guard, COPY_TEXT + len - SOURCE_GUARD, SOURCE_GUARD);
                s->guard_len = SOURCE_GUARD;
            }
            checkpoint_take_guard(cp, s);
            /* A second call does not replace the guard the entry has. */
            s->read_offset = half;
            checkpoint_take_guard(cp, s);
            source_release(s);
        }
        /* The file grew after the stop, then rotated and was compressed. */
        write_gz(gz, COPY_LONGER);
        unlink(log);

        checkpoint_gc(cp, nullptr);
        struct stat gst;
        CHECK(stat(gz, &gst) == 0);
        checkpoint_owed is = { 0 };
        bool followed = checkpoint_owes(cp, gst.st_dev, gst.st_ino, path_birth_ns(gz), gz, true, &is);
        CHECK(followed == (round == 0));
        if (followed) {
            CHECK_U64(is.from, half);
            CHECK_U64(is.until, len);
        }
        CHECK_U64(unlabelled_entries(cp), round == 0 ? 1 : 0);

        checkpoint_close(cp);
        unlink(gz);
        rmdir(dir);
        scratch_done(path);
    }
}

/* Checks what checkpoint_copy_found() does at a start with a compressed copy
 * that no entry names. If the loaded positions record copies, the copy was
 * never read, so it is entered at its first byte. The same happens if the
 * positions could not be loaded, which means a replay. If the positions do
 * not record copies, because there are none yet or an older version wrote
 * them, the copy may have been read, so it is marked. The positions this
 * start writes do record copies, so without the mark the next start would
 * read the copy. Nothing is entered while the copy's plain file is still
 * beside it, for a copy that has an entry, or for a file that is not a
 * copy. */

static void test_a_copy_no_entry_names_is_judged_at_a_start(void)
{
    static const struct {
        const char *positions; /* positions file a start loads, or nullptr */
        bool        records, read;
    } CASES[] = {
        { nullptr, false, false },
        { "logagent-positions 2\n", false, false },
        { "logagent-positions 1\n", false, false },
        { "logagent-positions 2 copies\n", true, true },
        { "something that is no positions file\n", false, true },
    };
    for (size_t k = 0; k < sizeof(CASES) / sizeof(CASES[0]); k++) {
        fresh_copy_texts();
        char dir[] = "/tmp/logagent-test-cp-found-XXXXXX";
        CHECK(mkdtemp(dir) != nullptr);
        char plain[600], gz[700], later[700], path[512];
        snprintf(plain, sizeof(plain), "%s/5.log.20261212-160116", dir);
        snprintf(gz, sizeof(gz), "%s.gz", plain);
        snprintf(later, sizeof(later), "%s/5.log.20261212-170000.gz", dir);
        write_gz(gz, COPY_TEXT);
        struct stat gst;
        CHECK(stat(gz, &gst) == 0);
        uint64_t born = path_birth_ns(gz);

        scratch_path(path, sizeof(path));
        if (CASES[k].positions)
            write_file(path, CASES[k].positions);
        checkpoint *cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        CHECK(checkpoint_records_copies(cp) == CASES[k].records);
        checkpoint_gc(cp, nullptr);

        /* The kubelet has created the copy but not yet removed the plain
         * file. */
        write_file(plain, COPY_TEXT);
        checkpoint_copy_found(cp, gst.st_dev, gst.st_ino, born, gz);
        CHECK_U64(unlabelled_entries(cp), 0);
        unlink(plain);
        checkpoint_copy_found(cp, 1, 2, 3, plain);
        CHECK_U64(unlabelled_entries(cp), 0);

        checkpoint_copy_found(cp, gst.st_dev, gst.st_ino, born, gz);
        CHECK_U64(unlabelled_entries(cp), 1);
        CHECK(has_mark(cp, gz) == !CASES[k].read);
        CHECK_U64(owed_from(cp, gz), CASES[k].read ? 0 : UINT64_MAX);
        CHECK(checkpoint_names_compressed(cp) == CASES[k].read);
        if (CASES[k].read) {
            /* Once the copy has an entry, checkpoint_copy_found() keeps that
             * entry's offset. */
            checkpoint_place(cp, gst.st_dev, gst.st_ino, born, 7, gz);
            checkpoint_copy_found(cp, gst.st_dev, gst.st_ino, born, gz);
            CHECK_U64(owed_from(cp, gz), 7);
        }

        /* The positions this start writes record copies, in every case.
         * At the next start, a copy that no entry names was never read, and
         * the copy handled here keeps the entry it was given. */
        CHECK_U64(checkpoint_flush(cp), 0);
        checkpoint_close(cp);
        cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        CHECK(checkpoint_records_copies(cp));
        checkpoint_gc(cp, nullptr);
        write_gz(later, COPY_TEXT);
        struct stat lst;
        CHECK(stat(later, &lst) == 0);
        checkpoint_copy_found(cp, lst.st_dev, lst.st_ino, path_birth_ns(later), later);
        CHECK_U64(owed_from(cp, later), 0);
        checkpoint_copy_found(cp, gst.st_dev, gst.st_ino, born, gz);
        CHECK(has_mark(cp, gz) == !CASES[k].read);
        CHECK_U64(owed_from(cp, gz), CASES[k].read ? 7 : UINT64_MAX);
        CHECK_U64(unlabelled_entries(cp), 2);

        checkpoint_close(cp);
        unlink(gz);
        unlink(later);
        rmdir(dir);
        scratch_done(path);
    }
}

/* Checks how the words after the format number in the first line are read.
 * "copies" counts only as a whole word, anywhere among other words, and only
 * in format 2. A version that does not recognize a word reads only the
 * number, so this version writes the number first. A new file starts with
 * "logagent-positions 2 copies". */
static void test_the_format_line_says_what_the_file_records(void)
{
    static const struct {
        const char *line;
        bool        copies;
    } CASES[] = {
        { "logagent-positions 2 copies\n", true },
        { "logagent-positions 2 copies\r\n", true },
        { "logagent-positions 2 later copies\n", true },
        { "logagent-positions 2 copies later\n", true },
        { "logagent-positions 2  copies\n", true },
        { "logagent-positions 2\n", false },
        { "logagent-positions 2 copiesx\n", false },
        { "logagent-positions 2 xcopies\n", false },
        { "logagent-positions 2 copie\n", false },
        { "logagent-positions 2copies\n", false },
        { "logagent-positions 1 copies\n", false },
    };
    char path[512];
    for (size_t k = 0; k < sizeof(CASES) / sizeof(CASES[0]); k++) {
        scratch_path(path, sizeof(path));
        write_file(path, CASES[k].line);
        checkpoint *cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        if (checkpoint_records_copies(cp) != CASES[k].copies)
            fprintf(stderr, "       case %zu: %s", k, CASES[k].line);
        CHECK(checkpoint_records_copies(cp) == CASES[k].copies);
        CHECK(!checkpoint_unknown(cp));
        checkpoint_close(cp);
        scratch_done(path);
    }

    scratch_path(path, sizeof(path));
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(!checkpoint_records_copies(cp));
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);
    const char *text = slurp(path);
    CHECK(text != nullptr && strcmp(text, "logagent-positions 2 copies\n") == 0);
    scratch_done(path);
}

/* Checks that a mark on a copy is replaced by a position with bytes not yet
 * delivered. A mark on a copy means that nothing in it was wanted when the
 * mark was made. If the copy holds a file whose position still has bytes to
 * deliver, the position is more recent. The copy's entry takes the position's
 * offset, the position's own entry is dropped, and nothing is counted as gone
 * with the file. A position with nothing left to deliver leaves the mark
 * unchanged. This happens in checkpoint_gc() at a start (rounds 0 and 1), and
 * in checkpoint_leave_to_copy() (round 2), which the watcher calls for a file
 * it read through its descriptor. That call returns true, meaning the bytes
 * are in the copy. */
static void test_a_mark_on_a_copy_gives_way_to_what_is_owed(void)
{
    fresh_copy_texts();
    uint64_t len = sizeof(COPY_TEXT) - 1, half = len / 2;
    for (int round = 0; round < 3; round++) {
        char dir[] = "/tmp/logagent-test-cp-gives-XXXXXX";
        CHECK(mkdtemp(dir) != nullptr);
        char log[600], gz[700], path[512];
        snprintf(log, sizeof(log), "%s/5.log.20261212-160116", dir);
        snprintf(gz, sizeof(gz), "%s.gz", log);
        write_file(log, COPY_TEXT);
        struct stat st;
        CHECK(stat(log, &st) == 0);
        scratch_path(path, sizeof(path));
        checkpoint *cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        read_as_far_as(cp, log, &st, COPY_TEXT, round == 1 ? len : half);
        checkpoint_seen(cp, st.st_dev, st.st_ino, 0, len);
        write_gz(gz, COPY_TEXT);
        unlink(log);
        struct stat gst;
        CHECK(stat(gz, &gst) == 0);
        checkpoint_skip(cp, gst.st_dev, gst.st_ino, path_birth_ns(gz), gz);
        CHECK_U64(unlabelled_entries(cp), 2);
        CHECK_U64(checkpoint_flush(cp), 0);
        uint64_t gone = unlabelled("logagent_files_gone_undelivered_total", METRIC_COUNTER);
        if (round == 2) {
            CHECK(checkpoint_leave_to_copy(cp, st.st_dev, st.st_ino, 0));
        } else {
            checkpoint_close(cp);
            cp = checkpoint_open(path);
            CHECK(cp != nullptr);
            if (!cp)
                return;
            checkpoint_gc(cp, nullptr);
        }
        for (int look = 0; look < 2; look++) {
            CHECK_U64(unlabelled_entries(cp), 1);
            CHECK(has_mark(cp, gz) == (round == 1));
            CHECK_U64(owed_from(cp, gz), round == 1 ? UINT64_MAX : half);
            CHECK(checkpoint_names_compressed(cp) == (round != 1));
            CHECK_U64(unlabelled("logagent_files_gone_undelivered_total", METRIC_COUNTER), gone);
            if (look == 1)
                break;
            /* The result survives a flush and a restart. */
            CHECK_U64(checkpoint_flush(cp), 0);
            checkpoint_close(cp);
            cp = checkpoint_open(path);
            CHECK(cp != nullptr);
            if (!cp)
                return;
            checkpoint_gc(cp, nullptr);
        }
        checkpoint_close(cp);
        unlink(gz);
        rmdir(dir);
        scratch_done(path);
    }
}

/* Checks that checkpoint_gc() leaves the entry of a held file alone. A file
 * the agent still reads through its descriptor is not gone, even if it has no
 * name left. The reader moves or drops its entry. */
static void test_gc_leaves_a_held_file_alone(void)
{
    char dir[] = "/tmp/logagent-test-cp-held-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    char log[600], path[512];
    snprintf(log, sizeof(log), "%s/0.log.20261212-160116", dir);
    write_file(log, "2026-12-12T16:01:03.000000001Z stdout F held\n");
    struct stat st;
    CHECK(stat(log, &st) == 0);
    scratch_path(path, sizeof(path));
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_place(cp, st.st_dev, st.st_ino, path_birth_ns(log), 10, log);
    unlink(log);

    checkpoint_set_held(cp, held_always, nullptr);
    checkpoint_gc(cp, nullptr);
    uint64_t off = 0;
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, log, &off));
    CHECK_U64(off, 10);

    checkpoint_set_held(cp, nullptr, nullptr);
    checkpoint_gc(cp, nullptr);
    CHECK(!checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, log, &off));
    checkpoint_close(cp);
    scratch_done(path);
    rmdir(dir);
}

/* The file the agent reads under an inode number: the file with this birth
 * time, and not an earlier file that had the same number. */
typedef struct {
    dev_t    dev;
    ino_t    ino;
    uint64_t birth;
} read_file;

static bool held_if_born_then(void *ud, dev_t dev, ino_t ino, uint64_t birth)
{
    const read_file *r = ud;
    return r->dev == dev && r->ino == ino && (!r->birth || !birth || r->birth == birth);
}

/* Checks that checkpoint_gc() drops the entries of earlier files with the
 * inode number of a file being read. A freed inode number goes to the next
 * file created, and for a log rotated every few seconds that is the next
 * 0.log. Reading the current file does not hold the entries of earlier files
 * with its number. Otherwise every checkpoint_gc() that finds the number in
 * use would keep one more such entry, and the positions would grow for as
 * long as the agent runs. */
static void test_gc_drops_the_file_whose_number_a_new_one_has(void)
{
    char dir[] = "/tmp/logagent-test-cp-number-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    char log[600], path[512];
    snprintf(log, sizeof(log), "%s/0.log", dir);
    write_file(log, "2026-12-15T15:00:00.000000001Z stdout F the file that has the number now\n");
    struct stat st;
    CHECK(stat(log, &st) == 0);
    uint64_t born = path_birth_ns(log);
    if (!born) {
        printf("  (skipped: no birth time on this filesystem)\n");
        unlink(log);
        rmdir(dir);
        return;
    }
    scratch_path(path, sizeof(path));
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    /* Three earlier files had the number, a minute apart. Each was read to its
     * end and is gone. The file there now is being read. */
    static const uint64_t MINUTE = UINT64_C(60000000000);
    for (unsigned i = 3; i >= 1; i--)
        checkpoint_place(cp, st.st_dev, st.st_ino, born - i * MINUTE, 4096 * i, log);
    checkpoint_place(cp, st.st_dev, st.st_ino, born, 10, log);
    CHECK_U64(unlabelled_entries(cp), 4);

    read_file reading = { st.st_dev, st.st_ino, born };
    checkpoint_set_held(cp, held_if_born_then, &reading);
    checkpoint_gc(cp, nullptr);
    uint64_t off = 0;
    for (unsigned i = 3; i >= 1; i--)
        CHECK(!checkpoint_lookup(cp, st.st_dev, st.st_ino, born - i * MINUTE, log, &off));
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, born, log, &off));
    CHECK_U64(off, 10);
    CHECK_U64(unlabelled_entries(cp), 1);

    /* A file read through its descriptor after its last name is gone is still
     * held, matched by its inode number and birth time. */
    unlink(log);
    checkpoint_gc(cp, nullptr);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, born, log, &off));
    checkpoint_set_held(cp, nullptr, nullptr);
    checkpoint_gc(cp, nullptr);
    CHECK(!checkpoint_lookup(cp, st.st_dev, st.st_ino, born, log, &off));
    checkpoint_close(cp);
    scratch_done(path);
    rmdir(dir);
}

/* Returns the offset of the position for `path`, or UINT64_MAX if it has
 * none. */
static uint64_t entry_offset(const checkpoint *cp, const char *path)
{
    struct stat st;
    uint64_t    off = 0;
    if (stat(path, &st) != 0 || !checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, path, &off))
        return UINT64_MAX;
    return off;
}

/* Checks that checkpoint_owe_later_copies() enters later copies at their
 * first byte. These are the copies of a container that no entry names and
 * that were written after a copy with bytes not yet delivered. Later means a
 * later stamp in the same instance, or any later instance. These are left
 * unchanged: earlier copies, plain files, another container's copies, a copy
 * with its own entry, and a copy whose plain file is still beside it. The
 * last case is the kubelet between creating the copy and removing the file,
 * and the plain file is read as usual. A copy read to its end (round 1), or
 * one the rules stopped (round 2), enters nothing. */
static void test_later_copies_are_owed_from_their_first_byte(void)
{
    for (int round = 0; round < 3; round++) {
        char top[] = "/tmp/logagent-test-cp-later-XXXXXX";
        CHECK(mkdtemp(top) != nullptr);
        char dir[600], other_dir[600];
        snprintf(dir, sizeof(dir), "%s/app", top);
        snprintf(other_dir, sizeof(other_dir), "%s/sidecar", top);
        CHECK(mkdir(dir, 0o700) == 0 && mkdir(other_dir, 0o700) == 0);

        static const char TEXT[] = "2026-12-12T12:00:00.000000001Z stdout F a line of a rotation\n";
        char owing[700], earlier[700], later[700], known[700], next_instance[700];
        char plain[700], live[700], elsewhere[700], half[700], half_plain[700], path[512];
        snprintf(owing, sizeof(owing), "%s/0.log.20261212-120000.gz", dir);
        snprintf(earlier, sizeof(earlier), "%s/0.log.20261212-110000.gz", dir);
        snprintf(later, sizeof(later), "%s/0.log.20261212-130000.gz", dir);
        snprintf(known, sizeof(known), "%s/0.log.20261212-140000.gz", dir);
        snprintf(next_instance, sizeof(next_instance), "%s/1.log.20261212-100000.gz", dir);
        snprintf(plain, sizeof(plain), "%s/0.log.20261212-150000", dir);
        snprintf(live, sizeof(live), "%s/1.log", dir);
        snprintf(elsewhere, sizeof(elsewhere), "%s/0.log.20261212-130000.gz", other_dir);
        snprintf(half_plain, sizeof(half_plain), "%s/0.log.20261212-133000", dir);
        snprintf(half, sizeof(half), "%s.gz", half_plain);
        const char *copies[] = { owing, earlier, later, known, next_instance, elsewhere, half };
        for (size_t i = 0; i < sizeof(copies) / sizeof(copies[0]); i++)
            write_gz(copies[i], TEXT);
        write_file(plain, TEXT);
        write_file(live, TEXT);
        write_file(half_plain, TEXT);

        scratch_path(path, sizeof(path));
        checkpoint *cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        struct stat st;
        CHECK(stat(owing, &st) == 0);
        uint64_t len = sizeof(TEXT) - 1;
        if (round == 2) {
            checkpoint_owed owed = { .until = len };
            checkpoint_stop(cp, st.st_dev, st.st_ino, path_birth_ns(owing), owing, &owed);
        } else {
            checkpoint_place(cp, st.st_dev, st.st_ino, path_birth_ns(owing),
                             round == 0 ? 10 : len, owing);
        }
        /* A copy read to its end has its own entry, with nothing left to
         * deliver. */
        CHECK(stat(known, &st) == 0);
        checkpoint_place(cp, st.st_dev, st.st_ino, path_birth_ns(known), len, known);

        checkpoint_owe_later_copies(cp);
        bool owes = round == 0;
        CHECK(checkpoint_names_compressed(cp));
        CHECK_U64(entry_offset(cp, later), owes ? 0 : UINT64_MAX);
        CHECK_U64(entry_offset(cp, next_instance), owes ? 0 : UINT64_MAX);
        CHECK_U64(entry_offset(cp, known), len);
        CHECK_U64(entry_offset(cp, earlier), UINT64_MAX);
        CHECK_U64(entry_offset(cp, plain), UINT64_MAX);
        CHECK_U64(entry_offset(cp, live), UINT64_MAX);
        CHECK_U64(entry_offset(cp, elsewhere), UINT64_MAX);
        CHECK_U64(entry_offset(cp, half), UINT64_MAX);
        CHECK_U64(entry_offset(cp, half_plain), UINT64_MAX);

        /* A second call enters nothing more and leaves the entries
         * unchanged. */
        checkpoint_owe_later_copies(cp);
        CHECK_U64(entry_offset(cp, later), owes ? 0 : UINT64_MAX);
        CHECK(checkpoint_flush(cp) == 0);
        checkpoint_close(cp);

        /* After a flush, the next start finds the same entries. */
        cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (cp) {
            CHECK_U64(entry_offset(cp, later), owes ? 0 : UINT64_MAX);
            checkpoint_close(cp);
        }

        for (size_t i = 0; i < sizeof(copies) / sizeof(copies[0]); i++)
            unlink(copies[i]);
        unlink(plain);
        unlink(live);
        unlink(half_plain);
        rmdir(dir);
        rmdir(other_dir);
        rmdir(top);
        scratch_done(path);
    }
}

/* Checks that a compressed copy is never taken for the log under another
 * name. Without birth times, a file can get the inode number of a deleted
 * file. A position at the log's own name does not apply to a copy with its
 * number, and checkpoint_gc() does not move it there. A copy's entry is not
 * moved back to the log's own name when the live file there has its
 * number. */
static void test_a_copy_is_never_the_log_renamed(void)
{
    for (int round = 0; round < 3; round++) {
        fresh_copy_texts();
        char dir[] = "/tmp/logagent-test-cp-renamed-XXXXXX";
        CHECK(mkdtemp(dir) != nullptr);
        char log[600], gz[700], path[512];
        snprintf(log, sizeof(log), "%s/0.log", dir);
        snprintf(gz, sizeof(gz), "%s/0.log.20261212-160116.gz", dir);
        scratch_path(path, sizeof(path));
        checkpoint *cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        struct stat st;
        if (round < 2) {
            /* The log is gone and the copy has its inode number. */
            write_gz(gz, COPY_TEXT);
            CHECK(stat(gz, &st) == 0);
            checkpoint_place(cp, st.st_dev, st.st_ino, 0, 10, log);
            if (round == 0)
                CHECK_U64(owed_from(cp, gz), UINT64_MAX);
            else
                checkpoint_gc(cp, nullptr);
            CHECK_U64(owed_from(cp, gz), UINT64_MAX);
            CHECK(!has_mark(cp, gz));
        } else {
            /* The copy is gone and the live log has its inode number. */
            write_file(log, COPY_TEXT);
            CHECK(stat(log, &st) == 0);
            checkpoint_skip(cp, st.st_dev, st.st_ino, 0, gz);
            checkpoint_gc(cp, nullptr);
            CHECK(!has_mark(cp, log));
            CHECK_U64(entry_offset(cp, log), UINT64_MAX);
        }
        checkpoint_close(cp);
        unlink(gz);
        unlink(log);
        rmdir(dir);
        scratch_done(path);
    }
}

/* Checks that checkpoint_gc() follows a rotation that the filesystem lost.
 * The positions were written after the kubelet renamed 0.log to
 * 0.log.<stamp>, and then a power cut undid the rename. This happens on a
 * filesystem that does not write a rename in one directory to disk before a
 * write in another, or when the two directories are on different
 * filesystems. The file is at its old name again, with the inode number and
 * birth time its entry names, and checkpoint_gc() moves the entry back to it.
 * If the entry were dropped, the file would be read again from its first
 * byte. A different file at the old name does not get the entry. */
static void test_gc_follows_a_rotation_the_filesystem_lost(void)
{
    char dir[] = "/tmp/logagent-test-cp-rot-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    char log[600], rotated[600], other[600], path[512];
    snprintf(log, sizeof(log), "%s/0.log", dir);
    snprintf(rotated, sizeof(rotated), "%s/0.log.20261212-000000", dir);
    snprintf(other, sizeof(other), "%s/1.log", dir);
    FILE *f = fopen(log, "we");
    CHECK(f != nullptr);
    if (f) {
        fputs("0123456789abcdefghij", f);
        fclose(f);
    }
    f = fopen(other, "we");
    CHECK(f != nullptr);
    if (f)
        fclose(f);
    struct stat st, ost;
    CHECK(stat(log, &st) == 0);
    CHECK(stat(other, &ost) == 0);
    uint64_t born = path_birth_ns(log);

    scratch_path(path, sizeof(path));
    f = fopen(path, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 2\n%llu %llu 10 %llu %s\n", (unsigned long long)st.st_dev,
                (unsigned long long)st.st_ino, (unsigned long long)born, rotated);
        /* An entry with 1.log's inode number at a rotated name of 2.log.
         * 1.log is not that file. */
        fprintf(f, "%llu %llu 7 %llu %s/2.log.20261212-000000\n", (unsigned long long)ost.st_dev,
                (unsigned long long)ost.st_ino, (unsigned long long)path_birth_ns(other), dir);
        fclose(f);
    }
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        checkpoint_gc(cp, nullptr);
        uint64_t off = 0;
        CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, born, log, &off));
        CHECK_U64(off, 10);
        CHECK(!checkpoint_lookup(cp, ost.st_dev, ost.st_ino, path_birth_ns(other), other, &off));
        checkpoint_close(cp);
    }
    unlink(log);
    unlink(other);
    rmdir(dir);
    scratch_done(path);
}

/* Checks that checkpoint_gc() does not confirm the birth time of an entry
 * recorded without one. checkpoint_gc() finds a file with the entry's name
 * and inode number. It may be the recorded file, or a later file that got the
 * freed number, and checkpoint_gc() cannot determine which. So it keeps the
 * entry but does not confirm it, because the birth time it would store is
 * that of the file that is there now. The birth time is confirmed when a
 * reader records a position for the file. */
static void test_gc_does_not_vouch_for_an_unknown_birth(void)
{
    char path[512];
    scratch_path(path, sizeof(path));
    char log[] = "/tmp/logagent-test-cp-log-XXXXXX";
    int  fd    = mkstemp(log);
    CHECK(fd >= 0);
    if (fd < 0)
        return;
    close(fd);
    struct stat st;
    CHECK(stat(log, &st) == 0);
    uint64_t born = path_birth_ns(log);
    CHECK(born != 0);

    FILE *f = fopen(path, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 1\n%llu %llu 4096 %s\n", (unsigned long long)st.st_dev,
                (unsigned long long)st.st_ino, log);
        fclose(f);
    }
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        checkpoint_gc(cp, nullptr);
        uint64_t off = 0;
        CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, born, log, &off));
        CHECK_U64(off, 4096);
        CHECK(!checkpoint_birth_confirmed(cp, st.st_dev, st.st_ino, born));
        CHECK(checkpoint_update_position(cp, st.st_dev, st.st_ino, born, 4096));
        CHECK(checkpoint_birth_confirmed(cp, st.st_dev, st.st_ino, born));
        checkpoint_close(cp);
    }
    unlink(log);
    scratch_done(path);
}

/* Checks that checkpoint_hold() does not replace an existing entry. A hold is
 * only for a file the table has no entry for. A position or a mark already
 * sets where the file starts, so it stays unchanged, and the file keeps one
 * line in the positions file. */
static void test_a_hold_leaves_what_is_there(void)
{
    char path[512];
    scratch_path(path, sizeof(path));
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_skip(cp, 64, 101, 7, PATH_B);
    checkpoint_hold(cp, 64, 101, 7, 500, PATH_B);
    update_at(cp, PATH_A, 64, 100, 77);
    checkpoint_hold(cp, 64, 100, 0, 500, PATH_A);
    checkpoint_hold(cp, 64, 102, 9, 300, PATH_A ".new");
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    CHECK_U64(line_count(slurp(path)), 4); /* format line and one line per file */
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    uint64_t off = 0;
    CHECK(checkpoint_skipped(cp, 64, 101, 7, PATH_B));
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK_U64(off, 77);
    CHECK(checkpoint_lookup(cp, 64, 102, 9, PATH_A ".new", &off));
    CHECK_U64(off, 300);
    checkpoint_close(cp);
    scratch_done(path);
}

static uint64_t unlabelled(const char *name, metric_kind kind)
{
    return metric_get(metrics_series(metrics_define(name, kind, "", nullptr), nullptr));
}

/* Checks the metrics for writing the positions:
 * - logagent_checkpoint_writes_total counts a write once everything that
 *   changed is on disk.
 * - logagent_checkpoint_write_ms_total sums the time of every write,
 *   successful or not.
 * - logagent_checkpoint_positions is the number of entries.
 * - logagent_checkpoint_stale_seconds is how long writes have left something
 *   unwritten. It counts from the first write that did, and goes back to 0 at
 *   the first write that does not. */
static void test_writes_are_counted_and_timed_and_a_failing_one_ages(void)
{
    char path[512], tmp[540];
    scratch_path(path, sizeof(path));
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);

    metrics_reset();
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;

    /* A first run writes its file even when it is empty. After that, a flush
     * with no changes writes nothing. */
    CHECK_U64(unlabelled("logagent_checkpoint_writes_total", METRIC_COUNTER), 0);
    CHECK_U64(checkpoint_flush(cp), 0);
    struct stat st;
    CHECK(stat(path, &st) == 0);
    CHECK_U64(unlabelled("logagent_checkpoint_writes_total", METRIC_COUNTER), 1);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_writes_total", METRIC_COUNTER), 1);
    CHECK_U64(unlabelled("logagent_checkpoint_positions", METRIC_GAUGE), 0);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 0);

    update_at(cp, PATH_A, 64, 100, 4096);
    update_at(cp, PATH_B, 64, 101, 17);
    CHECK_U64(checkpoint_flush(cp), 0);
    CHECK_U64(checkpoint_flush(cp), 0); /* no changes since the last flush */
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_writes_total", METRIC_COUNTER), 2);
    CHECK_U64(unlabelled("logagent_checkpoint_positions", METRIC_GAUGE), 2);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 0);

    /* The temporary file is replaced by a pipe that no reader opens for 80
     * ms. Opening it blocks that long, and a pipe cannot be synced, so the
     * write fails. Its time is still counted. This part uses the real
     * monotonic clock, while the rest of the suite uses the fake one. */
    mono_real();
    CHECK(mkfifo(tmp, 0o600) == 0);
    pid_t reader = fork();
    if (reader == 0) {
        struct timespec wait = { 0, 80 * 1000 * 1000 };
        nanosleep(&wait, nullptr);
        int  fd = open(tmp, O_RDONLY | O_CLOEXEC);
        char taken[4096];
        while (fd >= 0 && read(fd, taken, sizeof(taken)) > 0)
            ;
        _exit(0);
    }
    CHECK(reader > 0);
    if (reader <= 0) {
        /* No process will open the pipe, so a write to it would block
         * forever. */
        unlink(tmp);
        metrics_reset();
        checkpoint_close(cp);
        scratch_done(path);
        return;
    }
    update_at(cp, PATH_A, 64, 100, 8192);
    uint64_t began = now_mono_ms();
    CHECK(checkpoint_flush(cp) != 0);
    uint64_t took   = now_mono_ms() - began;
    int      status = 0;
    CHECK(waitpid(reader, &status, 0) == reader);
    /* The earlier writes ran on the fake clock and added no time. So the
     * counted time is this write's alone. It matches the time measured here,
     * minus a little before and after the call. */
    uint64_t spent = unlabelled("logagent_checkpoint_write_ms_total", METRIC_COUNTER);
    CHECK(spent <= took && spent + 10 >= took);
    CHECK(took >= 20 && took < 60000);
    CHECK_U64(unlabelled("logagent_checkpoint_writes_total", METRIC_COUNTER), 2);
    CHECK_U64(write_failures_in_all(), 1);
    unlink(tmp);

    /* The next flush writes what the failed one did not. */
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_writes_total", METRIC_COUNTER), 3);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 0);

    /* A directory at the temporary name makes every write fail while it is
     * there. logagent_checkpoint_stale_seconds counts from the first failed
     * write. */
    CHECK(mono_fake());
    CHECK(mkdir(tmp, 0o700) == 0);
    update_at(cp, PATH_B, 64, 101, 34);
    CHECK(checkpoint_flush(cp) != 0);
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 0);
    mono_advance(90 * 1000);
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 90);
    CHECK(checkpoint_flush(cp) != 0);
    mono_advance(30 * 1000);
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 120);
    CHECK_U64(unlabelled("logagent_checkpoint_writes_total", METRIC_COUNTER), 3);

    CHECK(rmdir(tmp) == 0);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 0);
    CHECK_U64(unlabelled("logagent_checkpoint_writes_total", METRIC_COUNTER), 4);
    CHECK_U64(unlabelled("logagent_checkpoint_positions", METRIC_GAUGE), 2);

    metrics_reset();
    checkpoint_close(cp);
    scratch_done(path);
}

static void test_roundtrip(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    /* No file on disk means the agent never ran on this node. */
    CHECK(!checkpoint_existed(cp));

    update_at(cp, PATH_A, 64, 100, 4096);
    update_at(cp, PATH_B, 64, 101, 17);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(checkpoint_existed(cp));

    uint64_t off = 0;
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK_U64(off, 4096);
    CHECK(checkpoint_lookup(cp, 64, 101, 0, PATH_B, &off));
    CHECK_U64(off, 17);
    /* An inode that was never recorded, and the same inode on another
     * device, have no position. */
    CHECK(!checkpoint_lookup(cp, 64, 999, 0, PATH_A, &off));
    CHECK(!checkpoint_lookup(cp, 65, 100, 0, PATH_A, &off));

    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that a voices file that could not be written is written at the next
 * flush, even if no position changed since. The voices file holds the
 * multiline auto lock of each stream. A lock is set once in a file's life,
 * and the positions are already past the line that set it. The voices file
 * is written before the positions, so that a positions file is never past a
 * lock that the voices file lacks. */
static void test_a_failed_voices_write_is_written_at_the_next_flush(void)
{
    char path[512], tmp[540];
    scratch_path(path, sizeof(path));
    snprintf(tmp, sizeof(tmp), "%s.voices.tmp", path);
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(mkdir(tmp, 0700) == 0); /* makes the voices write fail */
    source *a = src_at(PATH_A, 64, 100, 500);
    if (a) {
        a->ml_auto[0]    = 2;
        a->ml_auto_at[0] = 10;
        checkpoint_update(cp, a);
        source_release(a);
    }
    (void)checkpoint_flush(cp);
    CHECK(rmdir(tmp) == 0);
    (void)checkpoint_flush(cp); /* nothing else changed */
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        uint8_t  lock[2] = { 0 };
        uint64_t at[2]   = { 0 };
        uint64_t off     = 0;
        CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
        CHECK_U64(off, 500);
        CHECK(checkpoint_voices(cp, 64, 100, 0, lock, at));
        CHECK_U64(lock[0], 2);
        checkpoint_close(cp);
    }
    unlink(path);
    char voices[540];
    snprintf(voices, sizeof(voices), "%s.voices", path);
    unlink(voices);
}

/* Checks that a failed voices write also delays the positions. A restart
 * between the failed flush and the next one finds the positions from before
 * the lock. It does not find positions past a lock that no file holds. From
 * such a position, the restart would read on, have to detect the multiline
 * format again, and could group the lines differently than the first run
 * did. */
static void test_a_failed_voices_write_holds_the_positions_back(void)
{
    char path[512], tmp[540];
    scratch_path(path, sizeof(path));
    snprintf(tmp, sizeof(tmp), "%s.voices.tmp", path);
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    source *a = src_at(PATH_A, 64, 100, 100);
    if (a) {
        checkpoint_update(cp, a);
        source_release(a);
    }
    CHECK(checkpoint_flush(cp) == 0);
    CHECK(mkdir(tmp, 0700) == 0); /* makes the voices write fail */
    a = src_at(PATH_A, 64, 100, 500);
    if (a) {
        a->ml_auto[0]    = 2;
        a->ml_auto_at[0] = 10;
        checkpoint_update(cp, a);
        source_release(a);
    }
    CHECK(checkpoint_flush(cp) != 0);
    checkpoint_close(cp); /* stands for the agent being killed */
    CHECK(rmdir(tmp) == 0);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        uint8_t  lock[2] = { 0 };
        uint64_t at[2]   = { 0 };
        uint64_t off     = 0;
        CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
        CHECK(off == 100 || checkpoint_voices(cp, 64, 100, 0, lock, at));
        checkpoint_close(cp);
    }
    unlink(path);
    char voices[540];
    snprintf(voices, sizeof(voices), "%s.voices", path);
    unlink(voices);
}

/* Checks that the voices file is written before the positions. Here a flush
 * is killed in the middle by a file size limit that the positions file
 * exceeds and the voices file does not. The voices file is already written at
 * that point. So a positions file is past the line that set a lock only after
 * the voices file has the lock. If the voices file were written after the
 * positions, a crash between the two would leave positions past a lock that
 * no file holds. The restart would then read on from there and have to
 * detect the multiline format again. */
static void test_voices_are_written_before_the_positions(void)
{
    char path[512], voices[540];
    scratch_path(path, sizeof(path));
    snprintf(voices, sizeof(voices), "%s.voices", path);
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    source *a = src_at(PATH_A, 64, 100, 500);
    if (a) {
        a->ml_auto[0]    = 2;
        a->ml_auto_at[0] = 10;
        checkpoint_update(cp, a);
        source_release(a);
    }
    /* Adds enough positions to fill several kilobytes, and one lock. */
    for (int k = 0; k < 64; k++) {
        char p[160];
        snprintf(p, sizeof(p),
                 "/var/log/pods/prod_api-%d_11111111-1111-1111-1111-%012d/app/0.log", k, k);
        source *b = src_at(p, 64, (ino_t)(1000 + k), 77);
        if (b) {
            checkpoint_update(cp, b);
            source_release(b);
        }
    }

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        struct rlimit none = { 0, 0 }, small = { 1024, 1024 };
        (void)setrlimit(RLIMIT_CORE, &none);
        (void)setrlimit(RLIMIT_FSIZE, &small);
        signal(SIGXFSZ, SIG_DFL);
        (void)checkpoint_flush(cp);
        _exit(0);
    }
    int status = 0;
    if (pid > 0)
        (void)waitpid(pid, &status, 0);
    /* The flush must be killed in the middle, or the test proves nothing. */
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGXFSZ);
    struct stat st;
    CHECK(stat(path, &st) != 0); /* no positions file */
    char *held = nullptr;
    FILE *f    = fopen(voices, "re");
    if (f) {
        static char text[4096];
        size_t      n = fread(text, 1, sizeof(text) - 1, f);
        text[n]       = '\0';
        held          = text;
        fclose(f);
    }
    CHECK(held && strstr(held, " 100 ") != nullptr); /* the lock is on disk */
    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that multiline auto locks are saved and loaded with the positions.
 * For each stream, the lock and the offset of the line that set it come back
 * after a restart. They are dropped with the position, so the next file with
 * the same inode number does not get a forgotten file's locks. A voices file
 * in an unknown format is ignored. */
static void test_voices_come_back(void)
{
    char path[512];
    scratch_path(path, sizeof(path));
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    source *a = src_at(PATH_A, 64, 100, 4096);
    source *b = src_at(PATH_B, 64, 101, 17);
    if (a && b) {
        a->ml_auto[0]    = 2;
        a->ml_auto_at[0] = 300;
        a->ml_auto[1]    = 1;
        a->ml_auto_at[1] = 0;
        checkpoint_update(cp, a);
        checkpoint_update(cp, b);
    }
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        uint8_t  lock[2] = { 0 };
        uint64_t at[2]   = { 0 };
        CHECK(checkpoint_voices(cp, 64, 100, 0, lock, at));
        CHECK_U64(lock[0], 2);
        CHECK_U64(at[0], 300);
        CHECK_U64(lock[1], 1);
        CHECK_U64(at[1], 0);
        /* A file with no lock has no voices entry. */
        CHECK(!checkpoint_voices(cp, 64, 101, 0, lock, at));

        /* The file is forgotten, and a file with no lock gets the same inode.
         * The voices file must not give it the first file's locks. */
        checkpoint_forget(cp, 64, 100, 0);
        update_at(cp, PATH_A, 64, 100, 5);
        CHECK_U64(checkpoint_flush(cp), 0);
        checkpoint_close(cp);
    }
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        uint8_t  lock[2];
        uint64_t at[2];
        CHECK(!checkpoint_voices(cp, 64, 100, 0, lock, at));
        checkpoint_close(cp);
    }

    char voices[512];
    snprintf(voices, sizeof(voices), "%s.voices", path);
    FILE *f = fopen(voices, "we");
    CHECK(f != nullptr);
    if (f) {
        fputs("not a voices file\n64 101 0 2 0 0 0\n", f);
        fclose(f);
    }
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        uint8_t  lock[2];
        uint64_t at[2];
        CHECK(!checkpoint_voices(cp, 64, 101, 0, lock, at));
        checkpoint_close(cp);
    }
    if (a)
        source_release(a);
    if (b)
        source_release(b);
    scratch_done(path);
}

/* Checks that a flush with no entries still creates the file. The next start
 * uses the file's existence to distinguish a restart after a crash from a
 * fresh install. */
static void test_empty_file_is_written(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(checkpoint_existed(cp));
    checkpoint_close(cp);
    scratch_done(path);
}

/* ----------------------------------------------------------- skip marks -- */

static void test_skip_survives_a_reload(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_skip(cp, 64, 100, 0, PATH_A);
    CHECK_U64(checkpoint_flush(cp), 0);

    /* In the same process, a mark is not returned as a position. */
    uint64_t off = 12345;
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK(checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    checkpoint_close(cp);

    /* The same holds after a restart, which is why the mark is written to
     * disk. */
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK(checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that a mark replaces the file's position. Keeping the offset would
 * resume in the middle of lines that the rule discards. */
static void test_skip_replaces_a_position(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    update_at(cp, PATH_A, 64, 100, 900);
    update_at(cp, PATH_B, 64, 101, 900);
    checkpoint_skip(cp, 64, 100, 0, PATH_A);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    uint64_t off = 0;
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK(checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    /* The other file's position is unchanged. */
    CHECK(checkpoint_lookup(cp, 64, 101, 0, PATH_B, &off));
    CHECK_U64(off, 900);
    CHECK(!checkpoint_skipped(cp, 64, 101, 0, PATH_B));
    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that a mark matches on the path as well as the device and inode. A
 * marked file is not open, so nothing keeps its inode number in use. The
 * number can go to the next container's log, and the mark must not apply to
 * that log. Matching on device and inode alone would start the new file at
 * its end and silently drop everything already in it. */
static void test_skip_is_matched_on_the_path(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_skip(cp, 64, 100, 0, PATH_A);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    CHECK(!checkpoint_skipped(cp, 64, 100, 0, PATH_B));
    CHECK(!checkpoint_skipped(cp, 64, 100, 0, nullptr));
    /* The right name with another inode or device does not match. */
    CHECK(!checkpoint_skipped(cp, 64, 101, 0, PATH_A));
    CHECK(!checkpoint_skipped(cp, 65, 100, 0, PATH_A));
    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that a mark moves to the new name of its inode. The file was renamed
 * while it was marked, by a rotation the agent was not reading. If the mark
 * kept the old name, it would no longer match the file. */
static void test_skip_follows_a_rename(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_skip(cp, 64, 100, 0, PATH_A);
    checkpoint_skip(cp, 64, 100, 0, PATH_B);
    CHECK_U64(checkpoint_flush(cp), 0);

    CHECK(checkpoint_skipped(cp, 64, 100, 0, PATH_B));
    CHECK(!checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    /* The file has one entry, not two. */
    CHECK_U64(line_count(slurp(path)), 2); /* the format line and one mark */
    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that marking a file again does not add entries. A scan marks the
 * file again at every interval while the rule is active, and the file must
 * not grow. */
static void test_skip_is_idempotent(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    for (int i = 0; i < 5; i++)
        checkpoint_skip(cp, 64, 100, 0, PATH_A);
    CHECK_U64(checkpoint_flush(cp), 0);
    CHECK_U64(line_count(slurp(path)), 2);
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that an update replaces a mark with a position. Once reading
 * resumes, the mark is no longer needed. If it stayed, every later restart
 * would jump to the end of the file. */
static void test_update_clears_a_mark(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_skip(cp, 64, 100, 0, PATH_A);
    update_at(cp, PATH_A, 64, 100, 500);

    uint64_t off = 0;
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK_U64(off, 500);
    CHECK(!checkpoint_skipped(cp, 64, 100, 0, PATH_A));

    /* A later update still moves the position. This guards against an early
     * return in the code that replaces the mark. */
    update_at(cp, PATH_A, 64, 100, 700);
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK_U64(off, 700);

    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK_U64(off, 700);
    CHECK(!checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    checkpoint_close(cp);
    scratch_done(path);
}

/* ---------------------------------------------------------- the format -- */

/* Checks the format of a mark line. A mark starts with the word "skip" where
 * a position has a number. An older agent then treats the line as malformed
 * and ignores it, so it reads the file from the start, which is safe. It does
 * not read "skip" as an offset to seek to. */
static void test_mark_is_spelled_with_a_word(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    update_at(cp, PATH_B, 64, 101, 42);
    checkpoint_skip(cp, 64, 100, 0, PATH_A);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    const char *text = slurp(path);
    CHECK(text != nullptr);
    if (text) {
        CHECK(strstr(text, "skip 64 100 0 " PATH_A "\n") != nullptr);
        CHECK(strstr(text, "64 101 42 0 " PATH_B "\n") != nullptr);
        CHECK(strncmp(text, "logagent-positions 2 copies\n", 28) == 0);
        CHECK_U64(line_count(text), 3);
    }
    checkpoint_close(nullptr); /* checks that closing nullptr does nothing */
    scratch_done(path);
}

/* Checks that a positions file written by a version without marks still
 * loads. */
static void test_reads_a_file_without_marks(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    FILE *f = fopen(path, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 1\n");
        fprintf(f, "64 100 4096 %s\n", PATH_A);
        fclose(f);
    }

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    uint64_t off = 0;
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK_U64(off, 4096);
    CHECK(!checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that a truncated or corrupt mark line is ignored and the rest of the
 * file still loads. */
static void test_malformed_marks_are_skipped(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    FILE *f = fopen(path, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 1\n");
        fprintf(f, "skip\n");             /* no fields */
        fprintf(f, "skip 64\n");          /* no inode */
        fprintf(f, "skip 64 100\n");      /* no path */
        fprintf(f, "skip 64 100 \n");     /* empty path */
        fprintf(f, "skipping 64 100 x\n") /* not the keyword */;
        fprintf(f, "skip 64 100 %s\n", PATH_A); /* a valid mark */
        fprintf(f, "64 101 42 %s\n", PATH_B);   /* a valid position */
        fclose(f);
    }

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    uint64_t off = 0;
    CHECK(checkpoint_lookup(cp, 64, 101, 0, PATH_B, &off));
    CHECK_U64(off, 42);

    /* Writing the file again drops the invalid lines and keeps the valid
     * entries. */
    checkpoint_skip(cp, 64, 102, 0, PATH_B);
    CHECK_U64(checkpoint_flush(cp), 0);
    CHECK_U64(line_count(slurp(path)), 4); /* format, mark, position, mark */
    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that a stop survives a restart. A stop line starts with the word
 * "stop" and holds the range not yet delivered and the offset where reading
 * resumes. It loads back as a stop. It is not a mark, which would start the
 * file at its end, and not a position. */
static void test_a_stop_survives_a_reload(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_stop(cp, 64, 100, 0, PATH_A, &(checkpoint_owed){ .from = 10, .until = 50 });
    checkpoint_stop(cp, 64, 101, 0, PATH_B,
                    &(checkpoint_owed){ .from = 20, .until = 30, .resume = 70 });
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    const char *text = slurp(path);
    CHECK(text != nullptr);
    if (text) {
        CHECK(strstr(text, "stop 64 100 10 50 0 0 " PATH_A "\n") != nullptr);
        CHECK(strstr(text, "stop 64 101 20 30 70 0 " PATH_B "\n") != nullptr);
    }

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_owed owed = { 0 };
    CHECK(checkpoint_owes(cp, 64, 100, 0, PATH_A, false, &owed));
    CHECK_U64(owed.from, 10);
    CHECK_U64(owed.until, 50);
    CHECK_U64(owed.resume, 0);
    CHECK(checkpoint_owes(cp, 64, 101, 0, PATH_B, false, &owed));
    CHECK_U64(owed.resume, 70);
    uint64_t off = 0;
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK(!checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    /* A stop matches on the path, like a mark. With `rotated` set, it also
     * matches the name the file had before the rotation. */
    CHECK(!checkpoint_owes(cp, 64, 100, 0, PATH_B, false, &owed));
    CHECK(!checkpoint_owes(cp, 64, 100, 0, PATH_A ".20260821-120000", false, &owed));
    CHECK(checkpoint_owes(cp, 64, 100, 0, PATH_A ".20260821-120000", true, &owed));
    CHECK(!checkpoint_skipped_rotated(cp, 64, 100, 0, PATH_A ".20260821-120000"));
    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that a stop with nothing left to deliver becomes a mark, or a
 * position at `resume` if that is set. Also checks that checkpoint_place()
 * replaces a mark or a stop with a position. */

static void test_a_stop_owing_nothing_is_what_it_comes_to(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_stop(cp, 64, 100, 0, PATH_A, &(checkpoint_owed){ .from = 50, .until = 50 });
    CHECK(checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    checkpoint_stop(cp, 64, 101, 0, PATH_B,
                    &(checkpoint_owed){ .from = 50, .until = 50, .resume = 90 });
    uint64_t off = 0;
    CHECK(checkpoint_lookup(cp, 64, 101, 0, PATH_B, &off));
    CHECK_U64(off, 90);

    checkpoint_place(cp, 64, 100, 0, 77, PATH_A);
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK_U64(off, 77);
    CHECK(!checkpoint_skipped(cp, 64, 100, 0, PATH_A));

    checkpoint_stop(cp, 64, 100, 0, PATH_A, &(checkpoint_owed){ .from = 77, .until = 99 });
    checkpoint_place(cp, 64, 100, 0, 120, PATH_A);
    checkpoint_owed owed;
    CHECK(!checkpoint_owes(cp, 64, 100, 0, PATH_A, false, &owed));
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK_U64(off, 120);
    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks which changes make checkpoint_urgent() true. A decision is urgent,
 * and the watcher writes it at once. Decisions are a mark, a stop, a lift (a
 * position placed over a mark or a stop), and a change of where a stop
 * resumes. A new acknowledged offset or a moved position is not urgent. Any
 * flush clears the flag, even one that cannot write, so that a failing disk
 * is not retried on every pass. */
static void test_decisions_are_urgent(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(!checkpoint_urgent(cp));
    update_at(cp, PATH_B, 64, 101, 42);
    CHECK(!checkpoint_urgent(cp));

    checkpoint_skip(cp, 64, 100, 0, PATH_A);
    CHECK(checkpoint_urgent(cp));
    CHECK_U64(checkpoint_flush(cp), 0);
    CHECK(!checkpoint_urgent(cp));
    checkpoint_skip(cp, 64, 100, 0, PATH_A);
    CHECK(!checkpoint_urgent(cp));

    checkpoint_stop(cp, 64, 101, 0, PATH_B, &(checkpoint_owed){ .from = 42, .until = 80 });
    CHECK(checkpoint_urgent(cp));
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_stop(cp, 64, 101, 0, PATH_B, &(checkpoint_owed){ .from = 60, .until = 80 });
    CHECK(!checkpoint_urgent(cp));
    checkpoint_stop(cp, 64, 101, 0, PATH_B,
                    &(checkpoint_owed){ .from = 60, .until = 80, .resume = 95 });
    CHECK(checkpoint_urgent(cp));
    CHECK_U64(checkpoint_flush(cp), 0);

    checkpoint_place(cp, 64, 100, 0, 300, PATH_A);
    CHECK(checkpoint_urgent(cp));
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_place(cp, 64, 100, 0, 310, PATH_A);
    CHECK(!checkpoint_urgent(cp));
    checkpoint_close(cp);
    scratch_done(path);

    /* A flush that cannot write also clears the flag. */
    cp = checkpoint_open("/nonexistent-logagent-dir/positions");
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_skip(cp, 64, 100, 0, PATH_A);
    CHECK(checkpoint_urgent(cp));
    CHECK(checkpoint_flush(cp) != 0);
    CHECK(!checkpoint_urgent(cp));
    checkpoint_close(cp);
}

/* Checks that a stop line with a missing field is ignored like any malformed
 * line. A version 1 file has no stops, so a "stop" line in it is ignored
 * too. */
static void test_malformed_stops_are_skipped(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    FILE *f = fopen(path, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 2\n");
        fprintf(f, "stop 64 100 10 50 0 %s\n", PATH_A); /* no birth time */
        fprintf(f, "stop 64 101 10 50 0 0 \n");          /* empty path */
        fprintf(f, "stop 64 102 10 50 0 0 %s\n", PATH_B); /* a valid stop */
        fclose(f);
    }
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_owed owed;
    CHECK(checkpoint_owes(cp, 64, 102, 0, PATH_B, false, &owed));
    CHECK_U64(owed.until, 50);
    CHECK(!checkpoint_owes(cp, 64, 100, 0, PATH_A, false, &owed));
    checkpoint_close(cp);
    scratch_done(path);

    scratch_path(path, sizeof(path));
    f = fopen(path, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 1\n");
        fprintf(f, "stop 64 100 10 50 0 0 %s\n", PATH_A);
        fprintf(f, "64 101 42 %s\n", PATH_B);
        fclose(f);
    }
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(!checkpoint_owes(cp, 64, 100, 0, PATH_A, false, &owed));
    uint64_t off = 0;
    CHECK(checkpoint_lookup(cp, 64, 101, 0, PATH_B, &off));
    CHECK_U64(off, 42);
    checkpoint_close(cp);
    scratch_done(path);
}

/* ------------------------------------------------------------------ gc -- */

/* Checks that checkpoint_gc() drops marks like positions. A mark stays only
 * while its file exists, so a node that runs many excluded containers does
 * not grow the positions file without limit. */
static void test_gc_collects_marks(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    /* Two real files, so that stat() finds them. */
    char kept[] = "/tmp/logagent-test-cp-kept-XXXXXX";
    char gone[] = "/tmp/logagent-test-cp-gone-XXXXXX";
    int  fd_k   = mkstemp(kept);
    int  fd_g   = mkstemp(gone);
    CHECK(fd_k >= 0 && fd_g >= 0);
    close(fd_k);
    close(fd_g);

    struct stat st_k, st_g;
    if (stat(kept, &st_k) != 0 || stat(gone, &st_g) != 0) {
        test_failf(__FILE__, __LINE__, "cannot stat the scratch files");
        return;
    }

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_skip(cp, st_k.st_dev, st_k.st_ino, 0, kept);
    checkpoint_skip(cp, st_g.st_dev, st_g.st_ino, 0, gone);

    checkpoint_gc(cp, nullptr);
    CHECK(checkpoint_skipped(cp, st_k.st_dev, st_k.st_ino, 0, kept));
    CHECK(checkpoint_skipped(cp, st_g.st_dev, st_g.st_ino, 0, gone));

    /* The container and its log are deleted. */
    unlink(gone);
    checkpoint_gc(cp, nullptr);
    CHECK(checkpoint_skipped(cp, st_k.st_dev, st_k.st_ino, 0, kept));
    CHECK(!checkpoint_skipped(cp, st_g.st_dev, st_g.st_ino, 0, gone));

    CHECK_U64(checkpoint_flush(cp), 0);
    CHECK_U64(line_count(slurp(path)), 2);
    checkpoint_close(cp);

    unlink(kept);
    scratch_done(path);
}

/* Checks that a position matches on the path as well as the inode. An inode
 * number identifies a file only while the file exists. The position applies
 * to the recorded file at its name and to nothing else. The next file that
 * gets the number at another name starts as an unknown file. */
static void test_lookup_is_matched_on_the_path(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    update_at(cp, PATH_A, 64, 100, 4096);

    uint64_t off = 0;
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK_U64(off, 4096);
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_B, &off));
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, nullptr, &off));

    /* An update at the other name takes over the entry. Each inode has one
     * position, under its current name. */
    update_at(cp, PATH_B, 64, 100, 7);
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_B, &off));
    CHECK_U64(off, 7);
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that a position matches the rotated name of its file. The kubelet
 * rotates by renaming, so a rotated file is the same inode under the old name
 * plus a suffix. The position applies to the file at that name.
 * checkpoint_update_position() moves the offset without changing the name,
 * because the source that calls it identifies the file by the name it was
 * first opened at. */

static void test_lookup_follows_a_rotated_name(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    update_at(cp, PATH_A, 64, 100, 4096);

    uint64_t off = 0;
    CHECK(checkpoint_lookup_rotated(cp, 64, 100, 0, PATH_A ".20260821-120000", &off));
    CHECK_U64(off, 4096);
    CHECK(checkpoint_lookup_rotated(cp, 64, 100, 0, PATH_A, &off));
    /* The suffix must start with a dot, and the inode must match. */
    CHECK(!checkpoint_lookup_rotated(cp, 64, 100, 0, PATH_A "2", &off));
    CHECK(!checkpoint_lookup_rotated(cp, 64, 101, 0, PATH_A ".20260821-120000", &off));

    CHECK(checkpoint_update_position(cp, 64, 100, 0, 8192));
    CHECK(checkpoint_lookup_rotated(cp, 64, 100, 0, PATH_A ".20260821-120000", &off));
    CHECK_U64(off, 8192);
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off)); /* still found under its name */
    CHECK(!checkpoint_update_position(cp, 64, 999, 0, 1));  /* no entry, so nothing moves */

    /* A skip mark is not a position under either name. */
    checkpoint_skip(cp, 64, 100, 0, PATH_A);
    CHECK(!checkpoint_lookup_rotated(cp, 64, 100, 0, PATH_A ".20260821-120000", &off));
    CHECK(!checkpoint_update_position(cp, 64, 100, 0, 1));

    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that checkpoint_gc() moves an entry to its file's rotated name
 * instead of dropping it with the old name. The entry is written under the
 * new name so that a restart finds it there, and it is dropped once the file
 * is gone. A skip mark moves the same way. The mark means that nothing in the
 * file is to be delivered, and a rotated file with no entry would count as
 * never seen. The old name now belongs to a new file, and the mark does not
 * apply to it. */
static void test_gc_follows_a_rotation(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    char dir[] = "/tmp/logagent-test-cp-dir-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    char current[600], rotated[600], marked[600], marked_rotated[600];
    snprintf(current, sizeof(current), "%s/0.log", dir);
    snprintf(rotated, sizeof(rotated), "%s/0.log.20260821-120000", dir);
    snprintf(marked, sizeof(marked), "%s/1.log", dir);
    snprintf(marked_rotated, sizeof(marked_rotated), "%s/1.log.20260821-120000", dir);

    FILE *f = fopen(current, "w");
    FILE *g = fopen(marked, "w");
    CHECK(f != nullptr && g != nullptr);
    if (f) {
        fputs("some bytes\n", f);
        fclose(f);
    }
    if (g)
        fclose(g);
    struct stat st, st_m;
    if (stat(current, &st) != 0 || stat(marked, &st_m) != 0) {
        test_failf(__FILE__, __LINE__, "cannot stat the scratch files");
        return;
    }

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    update_at(cp, current, st.st_dev, st.st_ino, 4);
    checkpoint_skip(cp, st_m.st_dev, st_m.st_ino, 0, marked);
    CHECK(rename(current, rotated) == 0);
    CHECK(rename(marked, marked_rotated) == 0);

    /* Before checkpoint_gc() runs, the entry under the old name already
     * matches the rotated name. */
    uint64_t off = 0;
    CHECK(checkpoint_lookup_rotated(cp, st.st_dev, st.st_ino, 0, rotated, &off));
    CHECK_U64(off, 4);

    checkpoint_gc(cp, nullptr);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, rotated, &off));
    CHECK_U64(off, 4);
    CHECK(!checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, current, &off));
    CHECK(!checkpoint_skipped(cp, st_m.st_dev, st_m.st_ino, 0, marked));
    CHECK(checkpoint_skipped_rotated(cp, st_m.st_dev, st_m.st_ino, 0, marked_rotated));
    /* A mark is not a position under either name. */
    CHECK(!checkpoint_lookup_rotated(cp, st_m.st_dev, st_m.st_ino, 0, marked_rotated, &off));

    /* On disk the entries are under the new names, where the next start
     * looks. */
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, rotated, &off));
        CHECK_U64(off, 4);
        CHECK(checkpoint_skipped_rotated(cp, st_m.st_dev, st_m.st_ino, 0, marked_rotated));

        /* When the kubelet finally deletes the files, their entries are
         * dropped. */
        unlink(rotated);
        unlink(marked_rotated);
        checkpoint_gc(cp, nullptr);
        CHECK(!checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, rotated, &off));
        CHECK(!checkpoint_skipped_rotated(cp, st_m.st_dev, st_m.st_ino, 0, marked_rotated));
        checkpoint_close(cp);
    }

    unlink(marked_rotated);
    rmdir(dir);
    scratch_done(path);
}

/* Checks that a mark matches its file under the recorded name, and under that
 * name with a rotation suffix before checkpoint_gc() renames the entry. It
 * matches no other file with the same inode number. */
static void test_a_mark_answers_for_the_rotated_name(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_skip(cp, 64, 100, 0, PATH_A);
    update_at(cp, PATH_B, 64, 101, 17);

    CHECK(checkpoint_skipped_rotated(cp, 64, 100, 0, PATH_A));
    CHECK(checkpoint_skipped_rotated(cp, 64, 100, 0, PATH_A ".20260821-120000"));
    CHECK(!checkpoint_skipped_rotated(cp, 64, 100, 0, PATH_A "2"));
    CHECK(!checkpoint_skipped_rotated(cp, 64, 100, 0, PATH_B ".20260821-120000"));
    /* A position is not a mark. */
    CHECK(!checkpoint_skipped_rotated(cp, 64, 101, 0, PATH_B ".20260821-120000"));
    CHECK(!checkpoint_skipped_rotated(cp, 64, 999, 0, PATH_A));

    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that a positions file that exists but cannot be opened is not taken
 * for a first run. Only a missing file means the agent never ran on this
 * node. A file that exists but cannot be opened, because of a changed
 * permission or a full descriptor table, holds positions this start cannot
 * load. If it were taken for a first run, every log would start at its end,
 * and the lines written while the agent was down would be skipped. The first
 * flush would also overwrite, with an empty table, positions that a later
 * start could read. */
static void test_an_unreadable_file_is_not_a_first_run(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    /* A symlink to itself exists but cannot be opened by any user. */
    CHECK(symlink(path, path) == 0);

    metrics_reset();
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(checkpoint_existed(cp));

    /* Every flush that leaves the file unchanged did not save the positions,
     * so it counts as a failed write with the cause "unread". */
    update_at(cp, PATH_A, 64, 100, 4096);
    CHECK(checkpoint_flush(cp) != 0);
    CHECK(checkpoint_flush(cp) != 0);
    CHECK_U64(write_failures("unread"), 2);
    CHECK_U64(write_failures_in_all(), 2);
    metrics_reset();
    struct stat st;
    CHECK(lstat(path, &st) == 0 && S_ISLNK(st.st_mode)); /* left unchanged */
    checkpoint_close(cp);

    /* A missing file still means a first run. */
    unlink(path);
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        CHECK(!checkpoint_existed(cp));
        CHECK_U64(checkpoint_flush(cp), 0);
        checkpoint_close(cp);
    }
    scratch_done(path);
}

/* Checks that checkpoint_forget() drops a position, also across a restart.
 * Nothing more is read from a drained file. A position left behind would
 * apply to the next file that gets the inode number at that path. */
static void test_forget_drops_a_position(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    update_at(cp, PATH_A, 64, 100, 4096);
    update_at(cp, PATH_B, 64, 101, 17);
    checkpoint_forget(cp, 64, 100, 0);
    checkpoint_forget(cp, 64, 999, 0); /* no entry, so nothing changes */

    uint64_t off = 0;
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK(checkpoint_lookup(cp, 64, 101, 0, PATH_B, &off));
    CHECK_U64(off, 17);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK(checkpoint_lookup(cp, 64, 101, 0, PATH_B, &off));
    CHECK_U64(off, 17);
    CHECK_U64(line_count(slurp(path)), 2); /* format line and the remaining entry */
    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that checkpoint_gc() keeps every entry when it cannot see the log
 * tree. The tree can be missing, for example a volume that was not mounted or
 * a mistyped path. It can also be empty, which never happens on a real node.
 * If the entries were dropped, the agent would write an empty positions file
 * within its first second. The next start, with the tree back, would then
 * treat every file as never read. When the tree is visible, a missing file
 * counts as gone. */
static void test_gc_does_not_take_unseen_for_gone(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    char root[] = "/tmp/logagent-test-cp-root-XXXXXX";
    CHECK(mkdtemp(root) != nullptr);
    char pod[600], ctr[700], file[800], away[600];
    snprintf(pod, sizeof(pod), "%s/ns_pod_uid", root);
    snprintf(ctr, sizeof(ctr), "%s/app", pod);
    snprintf(file, sizeof(file), "%s/0.log", ctr);
    snprintf(away, sizeof(away), "%s.away", root);
    CHECK(mkdir(pod, 0o755) == 0 && mkdir(ctr, 0o755) == 0);
    FILE *f = fopen(file, "w");
    CHECK(f != nullptr);
    if (f) {
        fputs("some bytes\n", f);
        fclose(f);
    }
    struct stat st;
    if (stat(file, &st) != 0) {
        test_failf(__FILE__, __LINE__, "cannot stat the scratch file");
        return;
    }

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    update_at(cp, file, st.st_dev, st.st_ino, 4);
    uint64_t off = 0;

    /* The tree is missing. */
    CHECK(rename(root, away) == 0);
    checkpoint_gc(cp, root);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, file, &off));
    CHECK_U64(off, 4);

    /* The tree exists but is empty. */
    CHECK(mkdir(root, 0o755) == 0);
    checkpoint_gc(cp, root);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, file, &off));
    CHECK(rmdir(root) == 0);

    /* The tree and the file are back. */
    CHECK(rename(away, root) == 0);
    checkpoint_gc(cp, root);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, file, &off));

    /* The file is deleted, so its entry is dropped. */
    CHECK(unlink(file) == 0);
    checkpoint_gc(cp, root);
    CHECK(!checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, file, &off));

    checkpoint_close(cp);
    rmdir(ctr);
    rmdir(pod);
    rmdir(root);
    unlink(path);
}

/* Checks checkpoint_dir_usable(). The directory must exist, be a directory,
 * and allow new files. On failure, the error message names the path and the
 * reason. */
static void test_the_directory_must_be_usable(void)
{
    char dir[] = "/tmp/logagent-test-cpdir-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    char path[96], err[256] = "", want[160];

    snprintf(path, sizeof(path), "%s/positions", dir);
    CHECK(checkpoint_dir_usable(path, err, sizeof(err)));

    snprintf(path, sizeof(path), "%s/missing/positions", dir);
    CHECK(!checkpoint_dir_usable(path, err, sizeof(err)));
    snprintf(want, sizeof(want), "%s/missing: No such file or directory", dir);
    CHECK_STR(err, want);

    char file[64];
    snprintf(file, sizeof(file), "%s/file", dir);
    FILE *f = fopen(file, "w");
    CHECK(f != nullptr);
    if (f)
        fclose(f);
    snprintf(path, sizeof(path), "%s/positions", file);
    CHECK(!checkpoint_dir_usable(path, err, sizeof(err)));
    snprintf(want, sizeof(want), "%s: Not a directory", file);
    CHECK_STR(err, want);

    unlink(file);
    rmdir(dir);
}

/* Checks that a failed positions write is counted in a metric, not only
 * logged. Its cost shows only at the next restart, when lines are sent again,
 * and an operator who does not read the log must still be able to see it. */
static void test_a_failed_write_is_counted(void)
{
    metrics_reset();
    checkpoint *cp = checkpoint_open("/tmp/logagent-test-no-such-directory/positions");
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(checkpoint_flush(cp) != 0);
    CHECK(checkpoint_flush(cp) != 0);
    CHECK_U64(write_failures("missing"), 2);
    CHECK_U64(write_failures_in_all(), 2);
    checkpoint_close(cp);
    metrics_reset();
}

/* ----------------------------------------------------- seen file sizes -- */

static uint64_t counted(const char *name)
{
    return metric_get(metrics_series(metrics_define(name, METRIC_COUNTER, "", nullptr), nullptr));
}

static ino_t inode_of(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 ? st.st_ino : 0;
}

/* Checks the "seen" line for a file longer than its position. The size of
 * such a file is written on its own line after its position. A file whose
 * position is at its end gets no such line, which is the case for most files
 * most of the time. The line is loaded back, and is removed once the position
 * reaches the size that was seen. Every write renames a new file over the old
 * one, so a changed inode number shows that a write happened. */
static void test_a_file_longer_than_its_position_says_how_long(void)
{
    char path[512];
    scratch_path(path, sizeof(path));
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    update_at(cp, PATH_A, 64, 100, 4096);
    update_at(cp, PATH_B, 64, 101, 17);
    checkpoint_seen(cp, 64, 100, 0, 5000);
    checkpoint_seen(cp, 64, 101, 0, 17); /* read and delivered to its end */
    checkpoint_seen(cp, 64, 999, 0, 1);  /* no entry for this inode */
    CHECK_U64(checkpoint_flush(cp), 0);
    const char *text = slurp(path);
    CHECK(text && strstr(text, "64 100 4096 0 " PATH_A "\nseen 64 100 0 5000\n"));
    CHECK(text && strstr(text, "64 101 17 0 " PATH_B "\n"));
    CHECK(text && !strstr(text, "seen 64 101"));
    CHECK_U64(line_count(text), 4);

    /* A checkpoint_seen() call that changes nothing on disk causes no
     * write. */
    ino_t was = inode_of(path);
    checkpoint_seen(cp, 64, 100, 0, 5000);
    checkpoint_seen(cp, 64, 101, 0, 12);
    CHECK_U64(checkpoint_flush(cp), 0);
    CHECK(inode_of(path) == was);
    /* A call that changes the size causes a write, even though no position
     * moved. This covers a file that grows while none of it is delivered. */
    checkpoint_seen(cp, 64, 100, 0, 6000);
    CHECK_U64(checkpoint_flush(cp), 0);
    CHECK(inode_of(path) != was);
    text = slurp(path);
    CHECK(text && strstr(text, "seen 64 100 0 6000\n"));
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    uint64_t off = 0;
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK_U64(off, 4096);
    CHECK(checkpoint_lookup(cp, 64, 101, 0, PATH_B, &off));
    CHECK_U64(off, 17);
    update_at(cp, PATH_B, 64, 101, 18);
    CHECK_U64(checkpoint_flush(cp), 0);
    text = slurp(path);
    CHECK(text && strstr(text, "64 100 4096 0 " PATH_A "\nseen 64 100 0 6000\n"));

    /* The position reaches the size that was seen. */
    update_at(cp, PATH_A, 64, 100, 6000);
    CHECK_U64(checkpoint_flush(cp), 0);
    text = slurp(path);
    CHECK(text && !strstr(text, "seen "));
    CHECK_U64(line_count(text), 3);

    /* A position moved by checkpoint_cut() or replaced by a mark drops the
     * size seen before. */
    checkpoint_seen(cp, 64, 100, 0, 9000);
    checkpoint_cut(cp, 64, 100, 0, 100);
    checkpoint_seen(cp, 64, 101, 0, 9000);
    checkpoint_skip(cp, 64, 101, 0, PATH_B);
    CHECK_U64(checkpoint_flush(cp), 0);
    text = slurp(path);
    CHECK(text && !strstr(text, "seen "));
    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that a "seen" line is ignored if it names no position, names a
 * mark, or is malformed. The positions around it still load. */
static void test_a_size_without_its_position_says_nothing(void)
{
    char path[512];
    scratch_path(path, sizeof(path));
    write_file(path, "logagent-positions 2\n"
                     "seen 64 100 0 5000\n" /* before its position, so it matches nothing */

                     "64 100 4096 0 " PATH_A "\n"
                     "seen 64 777 0 5000\n"
                     "seen 64 100 0\n"
                     "seen sixty-four\n"
                     "skip 64 101 0 " PATH_B "\n"
                     "seen 64 101 0 900\n");
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    uint64_t off = 0;
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK_U64(off, 4096);
    CHECK(checkpoint_skipped(cp, 64, 101, 0, PATH_B));
    update_at(cp, "/var/log/pods/x/app/0.log", 64, 102, 1);
    CHECK_U64(checkpoint_flush(cp), 0);
    const char *text = slurp(path);
    CHECK(text && !strstr(text, "seen "));
    CHECK_U64(line_count(text), 4);
    checkpoint_close(cp);
    scratch_done(path);
}

/* Checks that a file deleted with bytes not yet delivered is counted. A start
 * cannot check a deleted file for lines that were not delivered. So the
 * previous run wrote down the file's size, and the first checkpoint_gc()
 * counts the bytes past the position. For a stop, it counts the range not yet
 * delivered. Nothing is counted for a file never seen longer than its
 * position, a file read to its end, a mark, or a file that still exists. A
 * file deleted later is not counted here either, because the running agent
 * counts it when it is deleted. */
static void test_a_file_gone_with_bytes_not_delivered_is_counted(void)
{
    metrics_reset();
    char dir[] = "/tmp/logagent-test-cp-gone-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    char path[512], log[6][600];
    scratch_path(path, sizeof(path));
    struct stat st[6];
    uint64_t    born[6];
    for (int i = 0; i < 6; i++) {
        snprintf(log[i], sizeof(log[i]), "%s/%d.log", dir, i);
        write_file(log[i], "2026-12-12T16:01:03.000000001Z stdout F a line of some length\n");
        CHECK(stat(log[i], &st[i]) == 0);
        born[i] = path_birth_ns(log[i]);
    }
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    for (int i = 0; i < 6; i++)
        checkpoint_place(cp, st[i].st_dev, st[i].st_ino, born[i], 10, log[i]);
    checkpoint_seen(cp, st[0].st_dev, st[0].st_ino, born[0], 50);
    checkpoint_seen(cp, st[2].st_dev, st[2].st_ino, born[2], 10);
    checkpoint_stop(cp, st[3].st_dev, st[3].st_ino, born[3], log[3],
                    &(checkpoint_owed){ .from = 10, .until = 30 });
    checkpoint_skip(cp, st[4].st_dev, st[4].st_ino, born[4], log[4]);
    checkpoint_seen(cp, st[5].st_dev, st[5].st_ino, born[5], 50);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);
    CHECK_U64(counted("logagent_files_gone_undelivered_total"), 0);

    for (int i = 0; i < 5; i++)
        unlink(log[i]);
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_gc(cp, nullptr);
    CHECK_U64(counted("logagent_files_gone_undelivered_total"), 2);
    CHECK_U64(counted("logagent_bytes_gone_undelivered_total"), 40 + 20);
    uint64_t off = 0;
    CHECK(!checkpoint_lookup(cp, st[0].st_dev, st[0].st_ino, born[0], log[0], &off));
    CHECK(checkpoint_lookup(cp, st[5].st_dev, st[5].st_ino, born[5], log[5], &off));
    CHECK_U64(off, 10);

    unlink(log[5]);
    checkpoint_gc(cp, nullptr);
    CHECK(!checkpoint_lookup(cp, st[5].st_dev, st[5].st_ino, born[5], log[5], &off));
    CHECK_U64(counted("logagent_files_gone_undelivered_total"), 2);
    CHECK_U64(counted("logagent_bytes_gone_undelivered_total"), 60);

    /* Nothing is counted twice, because the counted entries are not in the
     * file the next start loads. */
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_gc(cp, nullptr);
    CHECK_U64(counted("logagent_files_gone_undelivered_total"), 2);
    checkpoint_close(cp);
    scratch_done(path);
    rmdir(dir);
    metrics_reset();
}

/* Checks that a file on a renumbered device is not counted as gone. The file
 * has the recorded name and inode number, but the device number differs, and
 * no birth time shows whether it is the recorded file. It is read from its
 * first byte as another file. So the recorded file is not counted as gone,
 * regardless of the size recorded for it. */
static void test_a_file_on_a_renumbered_device_is_not_called_gone(void)
{
    metrics_reset();
    char dir[] = "/tmp/logagent-test-cp-renum-XXXXXX";
    CHECK(mkdtemp(dir) != nullptr);
    char path[512], log[600], text[1024];
    scratch_path(path, sizeof(path));
    snprintf(log, sizeof(log), "%s/0.log", dir);
    write_file(log, "2026-12-12T16:01:03.000000001Z stdout F a line of some length\n");
    struct stat st;
    CHECK(stat(log, &st) == 0);
    unsigned long long other = (unsigned long long)st.st_dev + 1;
    unsigned long long ino   = (unsigned long long)st.st_ino;
    snprintf(text, sizeof(text), "logagent-positions 1\n%llu %llu 10 %s\nseen %llu %llu 0 50\n",
             other, ino, log, other, ino);
    write_file(path, text);

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    checkpoint_gc(cp, nullptr);
    uint64_t off = 0;
    CHECK(!checkpoint_lookup(cp, (dev_t)other, st.st_ino, 0, log, &off));
    CHECK_U64(counted("logagent_files_gone_undelivered_total"), 0);
    CHECK_U64(counted("logagent_bytes_gone_undelivered_total"), 0);
    checkpoint_close(cp);
    unlink(log);
    rmdir(dir);
    scratch_done(path);
    metrics_reset();
}

/* Checks that a positions file from a newer version is kept under another
 * name, not treated as empty and overwritten. The newer version needs that
 * file to find its positions when a rollback is rolled forward again. This
 * version cannot read the file, but its presence shows that the agent ran on
 * this node before. So this version reads files from the start, not from the
 * end. */
static void test_a_newer_file_is_set_aside(void)
{
    char path[512], aside[540];
    scratch_path(path, sizeof(path));
    snprintf(aside, sizeof(aside), "%s.v3", path);
    static const char newer[] = "logagent-positions 3\n1 2 3 4 5 /var/log/pods/x/app/0.log\n";
    FILE *f = fopen(path, "w");
    CHECK(f != nullptr);
    if (f) {
        fputs(newer, f);
        fclose(f);
    }

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(checkpoint_existed(cp));
    const char *kept = slurp(aside);
    CHECK(kept != nullptr && strcmp(kept, newer) == 0);

    /* This version writes its own file next to the kept one. */
    CHECK(checkpoint_flush(cp) == 0);
    const char *own = slurp(path);
    CHECK(own != nullptr && strncmp(own, "logagent-positions 2 copies\n", 28) == 0);
    kept = slurp(aside);
    CHECK(kept != nullptr && strcmp(kept, newer) == 0);

    checkpoint_close(cp);
    unlink(path);
    unlink(aside);
}

/* Checks that a format number too large to parse still marks a newer version.
 * The number must not be cut to 32 bits. Here that would give 2, and the file
 * would be read as this version's own file and overwritten. */
static void test_a_file_of_a_format_past_counting_is_a_newer_one(void)
{
    char path[512], aside[540];
    scratch_path(path, sizeof(path));
    snprintf(aside, sizeof(aside), "%s.v2147483647", path);
    static const char newer[] =
        "logagent-positions 4294967298\n1 2 3 4 5 /var/log/pods/x/app/0.log\n";
    FILE *f = fopen(path, "w");
    CHECK(f != nullptr);
    if (f) {
        fputs(newer, f);
        fclose(f);
    }

    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(checkpoint_existed(cp));
    const char *kept = slurp(aside);
    CHECK(kept != nullptr && strcmp(kept, newer) == 0);
    CHECK(checkpoint_flush(cp) == 0);
    const char *own = slurp(path);
    CHECK(own != nullptr && strncmp(own, "logagent-positions 2 copies\n", 28) == 0);

    checkpoint_close(cp);
    unlink(path);
    unlink(aside);
}

/* Checks that a newer file survives a start that writes nothing. The newer
 * file gets a second name, and the original stays in place until this
 * start's first write replaces it. A start can exit before its first flush,
 * for example when a sink cannot be created or a probe kills it during the
 * grace period. The next start then finds the same files, not a node that
 * looks as if the agent never ran there. */
static void test_a_newer_file_outlives_a_start_that_writes_nothing(void)
{
    fresh_copy_texts();
    char path[512], aside[540];
    scratch_path(path, sizeof(path));
    snprintf(aside, sizeof(aside), "%s.v3", path);
    static const char newer[] = "logagent-positions 3\n1 2 3 4 5 /var/log/pods/x/app/0.log\n";
    FILE *f = fopen(path, "w");
    CHECK(f != nullptr);
    if (f) {
        fputs(newer, f);
        fclose(f);
    }

    checkpoint *died = checkpoint_open(path); /* never flushes */

    CHECK(died != nullptr);
    checkpoint *next = checkpoint_open(path);
    CHECK(next != nullptr);
    if (!died || !next) {
        checkpoint_close(died);
        checkpoint_close(next);
        return;
    }
    CHECK(checkpoint_existed(next));
    const char *kept = slurp(aside);
    CHECK(kept != nullptr && strcmp(kept, newer) == 0);

    CHECK(checkpoint_flush(next) == 0);
    const char *own = slurp(path);
    CHECK(own != nullptr && strncmp(own, "logagent-positions 2 copies\n", 28) == 0);
    kept = slurp(aside);
    CHECK(kept != nullptr && strcmp(kept, newer) == 0);

    checkpoint_close(died);
    checkpoint_close(next);
    unlink(path);
    unlink(aside);
}

void suite_checkpoint(void)
{
    test_run("checkpoint/a-newer-file-outlives-a-start-that-writes-nothing",
             test_a_newer_file_outlives_a_start_that_writes_nothing);
    test_run("checkpoint/a-newer-file-is-set-aside", test_a_newer_file_is_set_aside);
    test_run("checkpoint/a-format-past-counting-is-a-newer-one",
             test_a_file_of_a_format_past_counting_is_a_newer_one);
    test_run("checkpoint/a-file-longer-than-its-position-says-how-long",
             test_a_file_longer_than_its_position_says_how_long);
    test_run("checkpoint/a-size-without-its-position-says-nothing",
             test_a_size_without_its_position_says_nothing);
    test_run("checkpoint/a-file-gone-with-bytes-not-delivered-is-counted",
             test_a_file_gone_with_bytes_not_delivered_is_counted);
    test_run("checkpoint/a-file-on-a-renumbered-device-is-not-called-gone",
             test_a_file_on_a_renumbered_device_is_not_called_gone);
    test_run("checkpoint/gc-does-not-take-unseen-for-gone", test_gc_does_not_take_unseen_for_gone);
    test_run("checkpoint/a-failed-write-is-counted", test_a_failed_write_is_counted);
    test_run("checkpoint/the-directory-must-be-usable", test_the_directory_must_be_usable);
    test_run("checkpoint/roundtrip", test_roundtrip);
    test_run("checkpoint/writes-are-counted-and-timed-and-a-failing-one-ages",
             test_writes_are_counted_and_timed_and_a_failing_one_ages);
    test_run("checkpoint/voices-come-back", test_voices_come_back);
    test_run("checkpoint/a-failed-voices-write-is-written-at-the-next-flush",
             test_a_failed_voices_write_is_written_at_the_next_flush);
    test_run("checkpoint/a-file-short-of-its-guard-is-not-vouched-for",
             test_a_file_short_of_its_guard_is_not_vouched_for);
    test_run("checkpoint/a-guard-taken-after-a-cut-waits-for-its-position",
             test_a_guard_taken_after_a_cut_waits_for_its_position);
    test_run("checkpoint/a-guard-that-could-not-follow-its-positions-is-written-again",
             test_a_guard_that_could_not_follow_its_positions_is_written_again);
    test_run("checkpoint/a-failed-voices-write-holds-the-positions-back",
             test_a_failed_voices_write_holds_the_positions_back);
    test_run("checkpoint/voices-are-written-before-the-positions",
             test_voices_are_written_before_the_positions);
    test_run("checkpoint/unreadable_file_is_not_a_first_run",
             test_an_unreadable_file_is_not_a_first_run);
    test_run("checkpoint/mark_answers_for_the_rotated_name",
             test_a_mark_answers_for_the_rotated_name);
    test_run("checkpoint/empty_file_is_written", test_empty_file_is_written);
    test_run("checkpoint/skip_survives_a_reload", test_skip_survives_a_reload);
    test_run("checkpoint/a-stop-survives-a-reload", test_a_stop_survives_a_reload);
    test_run("checkpoint/a-stop-owing-nothing-is-what-it-comes-to",
             test_a_stop_owing_nothing_is_what_it_comes_to);
    test_run("checkpoint/decisions-are-urgent", test_decisions_are_urgent);
    test_run("checkpoint/malformed-stops-are-skipped", test_malformed_stops_are_skipped);
    test_run("checkpoint/skip_replaces_a_position", test_skip_replaces_a_position);
    test_run("checkpoint/skip_is_matched_on_the_path", test_skip_is_matched_on_the_path);
    test_run("checkpoint/skip_follows_a_rename", test_skip_follows_a_rename);
    test_run("checkpoint/skip_is_idempotent", test_skip_is_idempotent);
    test_run("checkpoint/update_clears_a_mark", test_update_clears_a_mark);
    test_run("checkpoint/mark_is_spelled_with_a_word", test_mark_is_spelled_with_a_word);
    test_run("checkpoint/reads_a_file_without_marks", test_reads_a_file_without_marks);
    test_run("checkpoint/malformed_marks_are_skipped", test_malformed_marks_are_skipped);
    test_run("checkpoint/gc_collects_marks", test_gc_collects_marks);
    test_run("checkpoint/lookup_is_matched_on_the_path", test_lookup_is_matched_on_the_path);
    test_run("checkpoint/lookup_follows_a_rotated_name", test_lookup_follows_a_rotated_name);
    test_run("checkpoint/gc_follows_a_rotation", test_gc_follows_a_rotation);
    test_run("checkpoint/gc-follows-a-rotation-on-a-renumbered-device",
             test_gc_follows_a_rotation_on_a_renumbered_device);
    test_run("checkpoint/a-guard-says-whose-position-it-is", test_a_guard_says_whose_position_it_is);
    test_run("checkpoint/a-guard-is-taken-again-at-another-name",
             test_a_guard_is_taken_again_at_another_name);
    test_run("checkpoint/a-guard-on-disk-names-its-file", test_a_guard_on_disk_names_its_file);
    test_run("checkpoint/a-guard-that-cannot-be-written-is-not-left-behind",
             test_a_guard_that_cannot_be_written_is_not_left_behind);
    test_run("checkpoint/forget_drops_a_position", test_forget_drops_a_position);
    test_run("checkpoint/birth_tells_a_reused_inode_apart", test_birth_tells_a_reused_inode_apart);
    test_run("checkpoint/a-renumbered-device-keeps-its-positions",
             test_a_renumbered_device_keeps_its_positions);
    test_run("checkpoint/a-hold-leaves-what-is-there", test_a_hold_leaves_what_is_there);
    test_run("checkpoint/gc-follows-a-gone-file-into-its-compressed-copy",
             test_gc_follows_a_gone_file_into_its_compressed_copy);
    test_run("checkpoint/gc-leaves-a-held-file-alone", test_gc_leaves_a_held_file_alone);
    test_run("checkpoint/gc-drops-the-file-whose-number-a-new-one-has",
             test_gc_drops_the_file_whose_number_a_new_one_has);
    test_run("checkpoint/a-file-read-to-its-end-marks-its-copy",
             test_a_file_read_to_its_end_marks_its_copy);
    test_run("checkpoint/a-mark-follows-its-file-into-the-copy",
             test_a_mark_follows_its_file_into_the_copy);
    test_run("checkpoint/a-copy-no-entry-names-is-judged-at-a-start",
             test_a_copy_no_entry_names_is_judged_at_a_start);
    test_run("checkpoint/the-format-line-says-what-the-file-records",
             test_the_format_line_says_what_the_file_records);
    test_run("checkpoint/a-stop-that-owes-is-no-copy-read-to-its-end",
             test_a_stop_that_owes_is_no_copy_read_to_its_end);
    test_run("checkpoint/a-later-copy-ending-alike-is-not-the-file",
             test_a_later_copy_ending_alike_is_not_the_file);
    test_run("checkpoint/a-copy-is-never-the-log-renamed", test_a_copy_is_never_the_log_renamed);
    test_run("checkpoint/an-earlier-copy-ending-alike-is-not-the-file",
             test_an_earlier_copy_ending_alike_is_not_the_file);
    test_run("checkpoint/a-copy-named-by-its-entry-is-not-taken-by-another",
             test_a_copy_named_by_its_entry_is_not_taken_by_another);
    test_run("checkpoint/a-stop-takes-the-guard-its-copy-is-told-by",
             test_a_stop_takes_the_guard_its_copy_is_told_by);
    test_run("checkpoint/a-mark-on-a-copy-gives-way-to-what-is-owed",
             test_a_mark_on_a_copy_gives_way_to_what_is_owed);
    test_run("checkpoint/later-copies-are-owed-from-their-first-byte",
             test_later_copies_are_owed_from_their_first_byte);
    test_run("checkpoint/gc-follows-a-rotation-the-filesystem-lost",
             test_gc_follows_a_rotation_the_filesystem_lost);
    test_run("checkpoint/gc-does-not-vouch-for-an-unknown-birth",
             test_gc_does_not_vouch_for_an_unknown_birth);
}
