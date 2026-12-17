/* test_checkpoint.c -- the position file.
 *
 * Three kinds of entry live in it and the difference is the point of most of
 * what follows: a position says "resume here", a skip mark says "there is
 * nothing here worth resuming to, start at the end", and a stop says "this
 * much was read before the rules stopped the file, and is owed". The mark exists because
 * the watcher's own memory of that decision dies with the process, so every
 * case below that reopens the file is asking the same question -- does the
 * decision survive a restart, or does the next start read the file from byte
 * zero and deliver exactly the backlog the decision refused.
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

/* A scratch position file, removed by scratch_done(). */
static void scratch_path(char *out, size_t n)
{
    char tmpl[] = "/tmp/logagent-test-cp-XXXXXX";
    int  fd     = mkstemp(tmpl);
    CHECK(fd >= 0);
    close(fd);
    /* mkstemp created it; the checkpoint must open a *missing* file to behave
     * like a first run, so the name is taken and the file is not. */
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

/* A source carrying just what checkpoint_update() reads out of one. */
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

/* The whole file as text, so a case can assert on how a line is spelled and
 * not merely on what this build reads back. */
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

/* The filesystem hands a freed inode number to the next file it creates, at
 * the same path the next 0.log. The birth time tells that file from the one
 * before it; an unknown birth on either side, as a version 1 file or a
 * filesystem without them gives, matches as the number alone did. */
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
    /* A recorded unknown learns the birth it is next met with. */
    update_at(cp, PATH_B, 64, 102, 1);
    CHECK(checkpoint_update_position(cp, 64, 102, 9, 2));
    CHECK(!checkpoint_lookup(cp, 64, 102, 10, PATH_B, &off));
    CHECK(checkpoint_lookup(cp, 64, 102, 9, PATH_B, &off));
    CHECK_U64(off, 2);
    /* Forgetting is as exact as looking up. */
    checkpoint_forget(cp, 64, 100, 6);
    CHECK(checkpoint_lookup(cp, 64, 100, 5, PATH_A, &off));
    checkpoint_forget(cp, 64, 100, 5);
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    checkpoint_close(cp);
    scratch_done(path);
}

/* `text`, in place of what the file at `path` holds: the same inode. */
static void write_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "we");
    CHECK(f != nullptr);
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

/* Whether the entry for the file at `path` disowns it, as a start asks. */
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

/* A guard is the bytes a run read before an offset, kept beside the
 * positions: a file that holds them there is the one recorded, and one that
 * holds others is not -- its entry starts over at 0, and takes the next guard
 * from it. A file not as long as the guard's offset or the position says
 * nothing. The guard
 * goes from disk with its entry, before a position for another file handed
 * the number is written: left behind, it would disown that file at the next
 * start and replay it whole. */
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

    /* Shorter than the guard's offset and the position: nothing to say
     * here -- the start settles a position past the end. */
    write_file(log, "2026");
    CHECK(!disowned(cp, log, &at));

    write_file(log, TWO);
    CHECK(disowned(cp, log, &at));
    CHECK_U64(at, len);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, log, &off));
    CHECK_U64(off, 0);
    /* Started over, it has no guard until a run reads the file again. */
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

    /* A guard taken again, and its entry gone: the file is deleted, and the
     * next file handed the number is recorded without a guard yet. */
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

/* A source for `log` that has read `text` to its end, its guard the last of it. */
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

/* A guard is taken where the reading is, and the position is where the
 * sinks have acknowledged up to, which can be short of it. Without birth
 * times, a file at the recorded number and name that is shorter than the
 * guard's offset and longer than the position is another one -- two
 * rotations while the agent was down, and the number handed on -- or the
 * file with its tail lost. Resumed at the position, the other file lost
 * everything before it; read from the start, the same file sends again what
 * was acknowledged. */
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

/* A file cut in place and written again while the agent runs is read from
 * its start, and the guard taken from the new content goes with positions
 * in it. The positions on disk are the old content's until the next are
 * written -- and a restart before then, the positions write failing or the
 * node going down, found the new guard beside the old position: it vouched
 * for it, and the new content was resumed there, everything before it never
 * read. The old guard stays on disk until the positions after the cut are,
 * and disowns the old position. */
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

    /* Cut and written again; read again from the start, 40 bytes so far. */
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
    CHECK(mkdir(tmp, 0700) == 0); /* the positions cannot be written */
    CHECK(checkpoint_flush(cp) != 0);
    CHECK(rmdir(tmp) == 0);
    checkpoint_close(cp); /* and the agent is killed */

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        uint64_t off = 0;
        CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, a, &off));
        CHECK(off <= 40 || disowns_as(cp, a, st.st_dev, st.st_ino));
        checkpoint_close(cp);
    }

    /* And once the positions after the cut are written, the new guard is
     * the one on disk: it vouches for them. */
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

/* Writes that failed, under one cause and under any. */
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

/* The guard taken after a cut goes to disk once the positions that go with
 * it are there. Where it cannot -- the guards file neither written nor
 * removed -- that is a write that failed, and it is made again. Until it
 * is, the positions on disk are the new content's and the guard beside
 * them the old content's, which disowns the file at a start and has all
 * that was read of it read and sent again; the gauge of positions waiting
 * says for how long. */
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

    /* Cut and written again, and the first write of the positions after it
     * fails: the old content's guard is on disk, and stays. */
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

    /* Now the positions can be written and the guards cannot: a directory
     * is where their file was, which no rename replaces and no unlink
     * removes. */
    CHECK(unlink(guards) == 0);
    CHECK(mkdir(guards, 0o700) == 0);
    CHECK(checkpoint_flush(cp) != 0);
    checkpoint_sample_gauges(cp);
    mono_advance(60 * 1000);
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 60);
    CHECK(checkpoint_flush(cp) != 0); /* and again, for as long as it is so */

    /* The first write that can be made puts the new content's guard there. */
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

/* Without birth times an entry outlives its file by up to a minute, and the
 * filesystem hands its number to the next file it makes, at another name.
 * Found by the number, the entry follows that file -- and its guard has to
 * be that file's too: kept from the file before, it disowned the new one at
 * the next start, and everything read of it was read and sent again. */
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
    /* The number is b's now. */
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

/* A guard on disk names the file it was taken from. One whose entry is now
 * another file's -- left by a version that forgot and made its entries
 * again while it ran -- says nothing about that file. */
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

    /* The positions as the other version left them: the entry is a file at
     * another name now. */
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

/* The guards go from disk before the positions that no longer need them are
 * written: a guard left behind disowns the next file handed its number at
 * the next start. When the guards cannot be written, the old ones are taken
 * away all the same. */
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
    CHECK(mkdir(tmp, 0o700) == 0); /* the guards cannot be written */
    checkpoint_forget(cp, st.st_dev, st.st_ino, 0);
    update_at(cp, a, st.st_dev, st.st_ino, 4);
    (void)checkpoint_flush(cp);
    if (access(guards, F_OK) == 0) {
        /* There, it holds no guard: the magic line alone. */
        const char *g  = slurp(guards);
        const char *nl = g ? strchr(g, '\n') : nullptr;
        CHECK(nl != nullptr && nl[1] == '\0');
    }
    rmdir(tmp);
    checkpoint_close(cp);
    unlink(a);
    scratch_done(path);
}

/* A disk that comes back under another device number, with a file on it that
 * rotated while the agent was down: the birth says the rotated file is the
 * one recorded, whatever the device is called now, and the collector follows
 * it there -- position and mark alike -- under the device's new number.
 * Dropped, the position read the rotated file again from its first byte, and
 * the mark shipped the whole of a file the rules discarded. */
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
        /* Without births another device is another file: nothing to follow. */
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

    /* Down: both rotate, and new files take the names. */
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
    /* Written back under the number the device goes by now. */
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

/* A disk that comes back under another device number: its files are the ones
 * the positions were taken from, which their births say, and the positions
 * answer for them, survive the collector, and are written back under the
 * number the device goes by now. Without a birth to say so, another device
 * is another file. */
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
    /* And one recorded before births were: under another device number the
     * number and the name are all it has, and they are not enough. */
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
    update_at(cp, PATH_A, 64, 100, 77); /* no birth on record */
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

    /* The collector finds the file where it was, under the device's new
     * number, and keeps its position; PATH_A names nothing and goes. */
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

/* A rotation the filesystem did not keep: the positions were written after
 * the kubelet renamed 0.log to 0.log.<stamp>, and a power cut took the
 * rename back -- a filesystem that does not put a rename in one directory
 * on disk before a write in another, or the two directories on two
 * filesystems. The file is at its old name again, with the number and birth
 * its entry names, and the collector follows it there. Dropped, the file
 * was read again from its first byte. Another file at that name is not
 * this one. */
/* `text` gzipped into `path`, as the kubelet compresses a rotation. */
static void write_gz(const char *path, const char *text)
{
    gzip_ctx *ctx = gzip_new();
    buf       gz  = BUF_INIT;
    CHECK(ctx != nullptr);
    if (ctx && gzip_compress(ctx, &gz, text, strlen(text)) == 0) {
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

/* The entries the positions hold, as the gauge says them. */
static uint64_t unlabelled_entries(checkpoint *cp)
{
    checkpoint_sample_gauges(cp);
    return unlabelled("logagent_checkpoint_positions", METRIC_GAUGE);
}

/* A rotated log read part of the way, then compressed by the kubelet at the
 * next rotation and deleted, while the agent was down or had let go of it:
 * its position follows it into the copy whose bytes before the guard are the
 * ones read -- not into the copy of another rotation beside it -- and stays
 * where it was, in what the copy decodes to. A copy that holds nothing past
 * the position is not followed: the file was read to its end, and its
 * position was kept as evidence of that. With no copy at all the position
 * goes. */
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

        /* The kubelet: the copy, then the plain file deleted. */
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
            /* Written down so, and found so by the next start. */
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
            /* Round 1: a copy as long as the position at most. Round 2: none. */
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

/* An entry for `log`, read as far as `at` of `text`, with the guard a
 * reading takes there. */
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

/* Whether the file at `path` has a mark. */
static bool has_mark(const checkpoint *cp, const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 &&
           checkpoint_skipped_rotated(cp, st.st_dev, st.st_ino, path_birth_ns(path), path);
}

/* Where the position on the file at `path` says its reading goes on, or
 * UINT64_MAX when it has none. */
static uint64_t owed_from(const checkpoint *cp, const char *path)
{
    struct stat st;
    uint64_t    off = 0;
    if (stat(path, &st) != 0 ||
        !checkpoint_lookup_rotated(cp, st.st_dev, st.st_ino, path_birth_ns(path), path, &off))
        return UINT64_MAX;
    return off;
}

/* Their lines stamped with the moment a case writes them, by
 * fresh_copy_texts(): a line is written after the file it is in was made,
 * and a copy whose line at a guard says otherwise is not that file's. */
static char COPY_TEXT[] = "2026-12-12T16:01:03.000000001Z stdout F {\"seq\":153880}\n"
                          "2026-12-12T16:01:03.000000002Z stdout F {\"seq\":153881}\n";
/* A rotation that began as that one did, and went on. */
static char COPY_LONGER[] = "2026-12-12T16:01:03.000000001Z stdout F {\"seq\":153880}\n"
                            "2026-12-12T16:01:03.000000002Z stdout F {\"seq\":153881}\n"
                            "2026-12-12T16:01:03.000000003Z stdout F {\"seq\":153882}\n";

/* Every line's stamp in `text` made `stamp`, but for its last digit. */
static void stamp_lines(char *text, const char *stamp)
{
    for (char *line = text; *line; line = strchr(line, '\n') + 1)
        memcpy(line, stamp, 28);
}

/* COPY_TEXT and COPY_LONGER stamped now, alike as far as the first goes. */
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

/* A file read to its end, then compressed by the kubelet and removed: its
 * entry follows it into the copy as a mark, which says of the copy, for as
 * long as it is on the node, that it was read -- what a start goes by, for
 * which a copy no entry names is one nobody read. Found by the rotated name
 * the entry had; or, for an entry at the log's own name, by its guard among
 * the copies, the one that ends where the position is and none that goes on
 * past it; and by the watcher's own asking about a file it read through its
 * descriptor. */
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

        /* The kubelet: the copies, then the file removed. */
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
        /* Nothing a scan has to look at copies for. */
        CHECK(!checkpoint_names_compressed(cp));
        CHECK_U64(unlabelled_entries(cp), 1);

        /* Written down so, found so by the next start, and left as it is by
         * that start's look at the copy. */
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

        /* And gone with the copy. */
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

/* A mark follows its file into the copy as well: nothing was wanted of the
 * file, and nothing is of what the kubelet made of it. At the rotated name
 * it was last seen at, that is. At the log's own name the mark goes with the
 * file: nothing says which copy is its file's -- or a guard does, from a
 * reading before the rules turned the file away, and then the copy holds
 * what was written to it since, which is for the start that finds it and
 * its rules to say. */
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

/* Lines of one length that end alike: the guard's thirty-two bytes are the
 * same at the same offset in every rotation of the container. */
#define ALIKE " stdout F GET /healthz 200 from the kubelet probe\n"

/* "<time>" ALIKE three times, the first two lines at `first` and the
 * third, the one a guard taken at the second's end does not reach, a second
 * later; times in nanoseconds on the wall clock. */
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

/* The guards file beside the positions at `path` as the format before the
 * one with each guard's time wrote it: the file's time is every guard's. */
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

/* Thirty-two bytes can be the same in two files at one offset. A copy that
 * holds them where the guard does, but whose line there was written after
 * the guard was taken, is a later rotation and not the file; one whose line
 * there was written before the file was made is an earlier one. The
 * position follows into neither, and the copy is left for a start to read
 * whole. Whether the guard was taken by this run or loaded: the guards file
 * says when each was taken, however much later the file was written -- and
 * one written by the version before, which did not say, is taken at the
 * file's time. A copy whose line was written in between is the file, as it
 * was; and the copy at the file's own rotated name is its copy whatever its
 * lines say. */
static void test_a_later_copy_ending_alike_is_not_the_file(void)
{
    static const char OWN[] = "2026-12-12T16:01:03.000000001Z" ALIKE
                              "2026-12-12T16:01:04.000000001Z" ALIKE;
    uint64_t          day;
    CHECK(rfc3339_parse("2026-12-12T16:01:03Z", 20, &day));
    /* The guards file written an hour after the guard was taken. */
    const uint64_t SEC = 1000000000ull, now = now_real_ns(), written = now + 3600 * SEC;
    /* What the line a guard ends in says of when it was written, in a
     * copy: from the moment the guard was taken, or the guards file of
     * the version before written. */
    enum { TAKEN, WRITTEN_2 };
    static constexpr int64_t YEAR_MS = 365ll * 24 * 3600 * 1000;
    static const struct {
        int64_t at_ms; /* after the moment, or before it */
        int     from;
        int     loaded; /* 0: this run's guard; 2 or 3: that guards format's */
        bool    exact, follows;
    } ROUNDS[] = {
        { YEAR_MS, TAKEN, 0, false, false },
        { 0, TAKEN, 0, false, true },
        /* A day before the file was made: it was, as the guard was taken. */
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

/* A file at the log's own name whose rotation was compressed while no
 * agent ran, beside the copy of an earlier rotation read to its end, both
 * ending alike: the earlier copy's lines were written before the file was
 * made, and it is not the file's, in whichever order the directory lists
 * the two. It stays a mark; the file's copy is read from the position. */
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
        /* The earlier rotation read to its end, compressed and marked. */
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

/* A rotation whose own copy is gone does not take a later one that its own
 * entry names: that copy is its file's by its name, whatever bytes it has
 * in common with the gone one's, and is read from that entry's position.
 * The gone one's are counted gone. */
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
    /* Both rotations' files gone; the first's copy as well. */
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

/* A stop that still owes follows its file into the copy as the stop it
 * is, whether or not anything was written to the file after the rules
 * stopped it: what it owes was read before they did, and is in the copy. */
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

/* A stop is made by a decision, which may come before any position of its
 * file was written: it takes the guard of the reading then, and its file's
 * copy is told by it. With nothing read to take one from, the stop goes
 * with the file. */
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
            /* Once: the entry keeps the guard it has. */
            s->read_offset = half;
            checkpoint_take_guard(cp, s);
            source_release(s);
        }
        /* The file went on after the stop, rotated, and was compressed. */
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

/* What the first look of a start makes of a compressed copy no entry names.
 * Where the positions it loaded record copies, nobody read it: it is
 * entered at its first byte. So it is where they could not be loaded, which
 * is a replay. Where they do not record copies -- none yet, or an older
 * version's -- it may have been read, and is marked: what this start writes
 * does record them, and the start after would otherwise read it. Not while
 * its file is still beside it, not a copy that has an entry, and nothing
 * that is no copy. */
static void test_a_copy_no_entry_names_is_judged_at_a_start(void)
{
    static const struct {
        const char *positions; /* as the start finds them; nullptr for none */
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

        /* The kubelet has named the copy and not yet removed the file. */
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
            /* Read some way: the entry it has is the one that says. */
            checkpoint_place(cp, gst.st_dev, gst.st_ino, born, 7, gz);
            checkpoint_copy_found(cp, gst.st_dev, gst.st_ino, born, gz);
            CHECK_U64(owed_from(cp, gz), 7);
        }

        /* Whatever this start found, what it writes records copies: at the
         * start after, a copy no entry names is one nobody read, and the
         * one judged here is as it was left. */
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

/* What a positions file says of itself after its format's number: a word
 * among others, whole, and only of a format that has it. A version that
 * does not know a word reads the number, which is what this one writes
 * first. */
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

/* A mark on a copy says that nothing was wanted of it when the mark was
 * made. A position whose file went into that copy with bytes not delivered
 * says what is: the mark takes what the position holds, the position's own
 * entry goes, and nothing is counted as gone with the file. A position that
 * owes nothing leaves the mark as it is. At a start's collection, and when
 * the watcher asks about a file it read through its descriptor, which is
 * told that the bytes are in the copy. */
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
            /* And written so. */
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

/* A file the agent still reads through its descriptor is not gone, whatever
 * its names: its entry is the reading's to move and to drop. */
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

/* What the agent reads under a number: the file born then, and no other
 * that had the number before it. */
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

/* A freed number goes to the next file made, and at a log that is rotated
 * every few seconds that is the next 0.log. The entry of the file that had
 * the number before is not held by the reading of the one that has it now:
 * held by it, one such entry is kept at every collection that finds the
 * number being read, and the positions grow by them for as long as the
 * agent runs. */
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
    /* Three files had the number before, a minute apart, each read to its
     * end and gone; and the one there now is being read. */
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

    /* A file read through its descriptor after its last name went is held
     * as before: by its number and its birth. */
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

/* The offset `path`'s entry has, or UINT64_MAX when it has none. */
static uint64_t entry_offset(const checkpoint *cp, const char *path)
{
    struct stat st;
    uint64_t    off = 0;
    if (stat(path, &st) != 0 || !checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, path, &off))
        return UINT64_MAX;
    return off;
}

/* Copies a container wrote after a copy that still owes, which no entry
 * names, are entered at their first byte: later in the instance by their
 * stamps, and of any later instance. Earlier copies, plain files, another
 * container's, a copy with an entry of its own and one whose file is still
 * beside it -- the kubelet between naming the copy and removing the file,
 * which is read as it is -- are left as they are; a copy read to its end,
 * or one the rules stopped, enters nothing. */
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
        /* Read to its end: an entry of its own, which owes nothing. */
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

        /* Again: nothing more, and what was entered is where it was. */
        checkpoint_owe_later_copies(cp);
        CHECK_U64(entry_offset(cp, later), owes ? 0 : UINT64_MAX);
        CHECK(checkpoint_flush(cp) == 0);
        checkpoint_close(cp);

        /* Written down: a start after this one finds them entered. */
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

/* Where births are not known, a file can have the number a gone one had,
 * and a copy is no other name of a log: a position at the log's own name
 * is not the copy's that has its number, nor follows it there; and a copy's
 * entry is not taken back to the log's own name when the live file there
 * has its number. */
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
            /* The log gone, and its number the copy's. */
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
            /* The copy gone, and its number the live log's. */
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
        /* 1.log's number, at a rotated name of 2.log: 1.log is not it. */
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

/* An entry recorded without a birth, met by the collector at its name with
 * its number: the file there is the one recorded, or a later one the
 * filesystem gave the freed number to, and nothing the collector sees says
 * which. It keeps the entry and does not vouch for it: the birth it would
 * take is whichever file's is there. Whoever reads the file and records a
 * position for it says what the file is. */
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

/* A hold is for a file the table knows nothing of. One it does know -- a
 * position, a mark -- already says where the file starts, and is left as it
 * is: one line for the file, saying what it said. */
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

    CHECK_U64(line_count(slurp(path)), 4); /* the header and one line each */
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

/* What writing the positions costs and whether it is keeping up are said:
 * a write is counted when everything that had changed is on disk, the time
 * of every write is summed whether it succeeded or not, the positions held
 * are a gauge, and so is for how long a write has left something unwritten
 * -- from the first that did, and back to zero at the first that does not. */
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

    /* A first run writes its file, empty as it is; after that, nothing
     * changed is nothing written. */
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
    CHECK_U64(checkpoint_flush(cp), 0); /* and nothing since */
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_writes_total", METRIC_COUNTER), 2);
    CHECK_U64(unlabelled("logagent_checkpoint_positions", METRIC_GAUGE), 2);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 0);

    /* The name the write goes to first is a pipe that nobody opens for
     * eighty milliseconds: opening it waits that long, and a pipe cannot be
     * synced, so the write fails. Its time is counted all the same -- by
     * the kernel's clock, which the suite otherwise runs without. */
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
        /* Nobody will open the pipe, and a write to it would wait for ever. */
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
    /* The writes before this one were on the stopped clock and took none of
     * it: what is counted is this one's, as long as it was seen to take
     * here, less the little either side of it. */
    uint64_t spent = unlabelled("logagent_checkpoint_write_ms_total", METRIC_COUNTER);
    CHECK(spent <= took && spent + 10 >= took);
    CHECK(took >= 20 && took < 60000);
    CHECK_U64(unlabelled("logagent_checkpoint_writes_total", METRIC_COUNTER), 2);
    CHECK_U64(write_failures_in_all(), 1);
    unlink(tmp);

    /* The next one writes what that one did not. */
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_writes_total", METRIC_COUNTER), 3);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 0);

    /* A directory in the way of that name: every write fails while it is
     * there, and what is on disk is as old as the first that did. */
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
    /* Nothing on disk: this node has never been collected. */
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
    /* An inode nobody recorded, and the same inode on another device. */
    CHECK(!checkpoint_lookup(cp, 64, 999, 0, PATH_A, &off));
    CHECK(!checkpoint_lookup(cp, 65, 100, 0, PATH_A, &off));

    checkpoint_close(cp);
    scratch_done(path);
}

/* A voices file that could not be written is written at the next flush,
 * whether or not a position moved since: the lock it holds is taken once in
 * a file's life, and the positions already stand past the line that took
 * it. And it is written before them, so that no positions file stands past
 * a lock the voices file does not have. */
static void test_a_failed_voices_write_is_written_at_the_next_flush(void)
{
    char path[512], tmp[540];
    scratch_path(path, sizeof(path));
    snprintf(tmp, sizeof(tmp), "%s.voices.tmp", path);
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(mkdir(tmp, 0700) == 0); /* the voices file cannot be written */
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

/* A voices file that cannot be written holds the positions back with it: a
 * restart between the failed flush and the next one finds the positions as
 * they were before the lock, not past a lock no file holds -- which would
 * read on with the voice to learn again, and group what it reads again
 * otherwise than the first run did. */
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
    CHECK(mkdir(tmp, 0700) == 0); /* the voices file cannot be written */
    a = src_at(PATH_A, 64, 100, 500);
    if (a) {
        a->ml_auto[0]    = 2;
        a->ml_auto_at[0] = 10;
        checkpoint_update(cp, a);
        source_release(a);
    }
    CHECK(checkpoint_flush(cp) != 0);
    checkpoint_close(cp); /* and the agent is killed */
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

/* The voices are written before the positions. A flush that dies in the
 * middle -- here by a file size limit the positions file is past and the
 * voices file is not -- has written the voices: a positions file stands
 * past the line that took a lock only once the voices file has it. Written
 * after the positions, a crash between the two left positions past a lock
 * no file held, and the restart read on from there with the voice to learn
 * again. */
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
    /* Positions to fill several kilobytes; one voice. */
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
    /* Killed in the middle of it, or the case proves nothing. */
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGXFSZ);
    struct stat st;
    CHECK(stat(path, &st) != 0); /* no positions */
    char *held = nullptr;
    FILE *f    = fopen(voices, "re");
    if (f) {
        static char text[4096];
        size_t      n = fread(text, 1, sizeof(text) - 1, f);
        text[n]       = '\0';
        held          = text;
        fclose(f);
    }
    CHECK(held && strstr(held, " 100 ") != nullptr); /* and the voice */
    checkpoint_close(cp);
    scratch_done(path);
}

/* What multiline auto settled on for each stream, and where, comes back with
 * the positions -- and goes with them: a file forgotten takes its voices
 * along, rather than lending them to the next file to get its inode. A
 * voices file that is not one says nothing. */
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
        /* Nothing settled: nothing to say. */
        CHECK(!checkpoint_voices(cp, 64, 101, 0, lock, at));

        /* Forgotten, and the inode taken again by a file that settled on
         * nothing: the voices file must not hand it the first one's. */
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

/* An empty flush still creates the file: its existence is what tells the next
 * start that a crash is not a fresh install. */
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

    /* In this process already: a mark is not a position. */
    uint64_t off = 12345;
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK(checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    checkpoint_close(cp);

    /* And after a restart, which is the whole reason it is written down. */
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK(checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    checkpoint_close(cp);
    scratch_done(path);
}

/* The mark replaces whatever position was there: keeping the offset would
 * resume in the middle of what the rule was discarding. */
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
    /* Its neighbour is untouched. */
    CHECK(checkpoint_lookup(cp, 64, 101, 0, PATH_B, &off));
    CHECK_U64(off, 900);
    CHECK(!checkpoint_skipped(cp, 64, 101, 0, PATH_B));
    checkpoint_close(cp);
    scratch_done(path);
}

/* A marked file is not open, so nothing pins its inode: the number can be
 * handed to the next container's log, and the mark must not be honoured for
 * it. Answering on the pair alone would start that new file at its end and
 * silently swallow everything already in it. */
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
    /* Right name, wrong file. */
    CHECK(!checkpoint_skipped(cp, 64, 101, 0, PATH_A));
    CHECK(!checkpoint_skipped(cp, 65, 100, 0, PATH_A));
    checkpoint_close(cp);
    scratch_done(path);
}

/* The inode reached a new name while it was marked -- a rotation the agent was
 * not reading through. The mark follows the name, or it stops answering. */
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
    /* One entry, not two. */
    CHECK_U64(line_count(slurp(path)), 2); /* magic + one mark */
    checkpoint_close(cp);
    scratch_done(path);
}

/* Marking twice is what a scan does every interval while the rule stands. It
 * must not grow the file. */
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

/* Reading resumes: the mark has done its work and becomes an ordinary
 * position, or every later restart would keep jumping to the end. */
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

    /* And a later update still moves it, which the early return in the mark
     * branch could plausibly have broken. */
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

/* A mark is spelled with a word where a position spells a number, so an older
 * agent counts the line as malformed and ignores it -- reading the file from
 * the start, which is the safe answer -- rather than reading "skip" as an
 * offset it should seek to. */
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
    checkpoint_close(nullptr); /* a no-op, and proof it is one */
    scratch_done(path);
}

/* Positions written by a build that had never heard of marks still load. */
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

/* A truncated or corrupt mark is a line to ignore, not a reason to lose the
 * rest of the file. */
static void test_malformed_marks_are_skipped(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    FILE *f = fopen(path, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 1\n");
        fprintf(f, "skip\n");             /* nothing at all */
        fprintf(f, "skip 64\n");          /* no inode */
        fprintf(f, "skip 64 100\n");      /* no path */
        fprintf(f, "skip 64 100 \n");     /* empty path */
        fprintf(f, "skipping 64 100 x\n") /* not the keyword */;
        fprintf(f, "skip 64 100 %s\n", PATH_A); /* the good one */
        fprintf(f, "64 101 42 %s\n", PATH_B);   /* and an ordinary position */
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

    /* Rewriting drops the noise and keeps the two real entries. */
    checkpoint_skip(cp, 64, 102, 0, PATH_B);
    CHECK_U64(checkpoint_flush(cp), 0);
    CHECK_U64(line_count(slurp(path)), 4); /* magic + mark + position + mark */
    checkpoint_close(cp);
    scratch_done(path);
}

/* A stop is written down with what it owes and where the reading goes on,
 * spelled with a word, and read back as itself: neither a mark -- it is not
 * adopted at the end of the file -- nor a position. */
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
    /* Matched on the path, as a mark is -- or on the name it had before a
     * rotation, when asked about one. */
    CHECK(!checkpoint_owes(cp, 64, 100, 0, PATH_B, false, &owed));
    CHECK(!checkpoint_owes(cp, 64, 100, 0, PATH_A ".20260821-120000", false, &owed));
    CHECK(checkpoint_owes(cp, 64, 100, 0, PATH_A ".20260821-120000", true, &owed));
    CHECK(!checkpoint_skipped_rotated(cp, 64, 100, 0, PATH_A ".20260821-120000"));
    checkpoint_close(cp);
    scratch_done(path);
}

/* A stop that owes nothing is what it comes to: a mark, or a position where
 * the reading goes on. And a position replaces a mark or a stop alike. */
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

/* A decision -- a mark, a stop, a lift, or where a stop goes on -- is
 * urgent: the watcher writes it at once. Where the acknowledgements have
 * got to is not, nor a position moving. Any flush clears it, one that
 * cannot write too, so that a failing disk is not asked again on every
 * pass. */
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

    /* A flush that cannot write clears it as well. */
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

/* A stop with a field missing is a line to ignore like any malformed one,
 * and a version 1 file has no stops to read: the word there is not one. */
static void test_malformed_stops_are_skipped(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    FILE *f = fopen(path, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 2\n");
        fprintf(f, "stop 64 100 10 50 0 %s\n", PATH_A); /* no birth */
        fprintf(f, "stop 64 101 10 50 0 0 \n");          /* empty path */
        fprintf(f, "stop 64 102 10 50 0 0 %s\n", PATH_B); /* the good one */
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

/* Marks are collected like positions: the file they name is what keeps them
 * alive, so a node that churns through excluded containers does not grow a
 * position file without end. */
static void test_gc_collects_marks(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    /* Two real files, so stat() has something to agree with. */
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

    /* The container is deleted and its log with it. */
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

/* An inode number is only an identity while its file exists. The position
 * recorded for the file that had the number answers for that file at its
 * name and for nothing else: the next file the filesystem gives the number
 * to, at another name, starts as the unknown file it is. */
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

    /* Being read at the other name takes the entry over: one inode, one
     * position, at the name it is now known by. */
    update_at(cp, PATH_B, 64, 100, 7);
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_B, &off));
    CHECK_U64(off, 7);
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    checkpoint_close(cp);
    scratch_done(path);
}

/* A rotated file is the same inode under the old name with a suffix -- the
 * kubelet renames rather than copies -- and its position answers for it at
 * that name. The position moves without the name, because the source that
 * moves it knows the file by the name it was adopted at. */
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
    /* A suffix has to start at a dot, and the inode has to agree. */
    CHECK(!checkpoint_lookup_rotated(cp, 64, 100, 0, PATH_A "2", &off));
    CHECK(!checkpoint_lookup_rotated(cp, 64, 101, 0, PATH_A ".20260821-120000", &off));

    CHECK(checkpoint_update_position(cp, 64, 100, 0, 8192));
    CHECK(checkpoint_lookup_rotated(cp, 64, 100, 0, PATH_A ".20260821-120000", &off));
    CHECK_U64(off, 8192);
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off)); /* still known by its name */
    CHECK(!checkpoint_update_position(cp, 64, 999, 0, 1));  /* nothing recorded: nothing moved */

    /* A skip mark is not a position, at either name. */
    checkpoint_skip(cp, 64, 100, 0, PATH_A);
    CHECK(!checkpoint_lookup_rotated(cp, 64, 100, 0, PATH_A ".20260821-120000", &off));
    CHECK(!checkpoint_update_position(cp, 64, 100, 0, 1));

    checkpoint_close(cp);
    scratch_done(path);
}

/* The collector follows an inode to its rotated name rather than dropping the
 * entry with the name, writes it out under the new name so a restart finds
 * it there, and drops it once the file itself is gone. A skip mark follows
 * the same way: it says nothing in the file is owed, and a rotated file with
 * no entry at all reads as one nobody ever saw. The name it left belongs to
 * a new file, which the mark does not answer for. */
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

    /* Before the collector has looked, the old name answers for the rotated
     * one on its own. */
    uint64_t off = 0;
    CHECK(checkpoint_lookup_rotated(cp, st.st_dev, st.st_ino, 0, rotated, &off));
    CHECK_U64(off, 4);

    checkpoint_gc(cp, nullptr);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, rotated, &off));
    CHECK_U64(off, 4);
    CHECK(!checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, current, &off));
    CHECK(!checkpoint_skipped(cp, st_m.st_dev, st_m.st_ino, 0, marked));
    CHECK(checkpoint_skipped_rotated(cp, st_m.st_dev, st_m.st_ino, 0, marked_rotated));
    /* A mark is not a position, under either name. */
    CHECK(!checkpoint_lookup_rotated(cp, st_m.st_dev, st_m.st_ino, 0, marked_rotated, &off));

    /* Under the new name on disk, which is where the next start looks. */
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, rotated, &off));
        CHECK_U64(off, 4);
        CHECK(checkpoint_skipped_rotated(cp, st_m.st_dev, st_m.st_ino, 0, marked_rotated));

        /* The kubelet deletes them in the end, and the entries go with them. */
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

/* A mark answers for its file under the name it was recorded at and under
 * that name with a rotation suffix, before the collector has renamed it --
 * and for no other file that happens to carry the number. */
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

/* Only a file that is not there says this node was never collected. One that
 * is there and cannot be opened -- a permission somebody changed, a
 * descriptor table that was full -- holds positions this start cannot have:
 * taken for a first run, every log would start at its end and what was
 * written while the agent was down would be skipped, and the first flush
 * would write an empty table over the positions a later start could read. */
static void test_an_unreadable_file_is_not_a_first_run(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    /* A link to itself: there, and impossible to open, whoever asks. */
    CHECK(symlink(path, path) == 0);

    metrics_reset();
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(checkpoint_existed(cp));

    /* And every checkpoint that leaves it so is one whose positions were
     * not kept: counted as a write that failed, which is what it costs. */
    update_at(cp, PATH_A, 64, 100, 4096);
    CHECK(checkpoint_flush(cp) != 0);
    CHECK(checkpoint_flush(cp) != 0);
    CHECK_U64(write_failures("unread"), 2);
    CHECK_U64(write_failures_in_all(), 2);
    metrics_reset();
    struct stat st;
    CHECK(lstat(path, &st) == 0 && S_ISLNK(st.st_mode)); /* left as it was */
    checkpoint_close(cp);

    /* A file that does not exist is still the first run it always was. */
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

/* A drained file's position is dropped, and stays dropped across a restart:
 * nothing more will be read from it, and left behind it would answer for the
 * next file to be given the inode number at that path. */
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
    checkpoint_forget(cp, 64, 999, 0); /* nothing there: nothing happens */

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
    CHECK_U64(line_count(slurp(path)), 2); /* magic + the one that stayed */
    checkpoint_close(cp);
    scratch_done(path);
}

/* The collector does not take "I cannot see it" for "it is gone". The tree
 * the positions are about is missing -- a volume that was not mounted, a
 * path that was mistyped -- or is there and empty, which on a node it never
 * is: every position is kept. Collected, the agent wrote an empty positions
 * file within its first second, and the next start, with the tree back, found
 * that none of its files had ever been read. With the tree in sight, a file
 * that is gone is believed to be. */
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

    /* Not there at all. */
    CHECK(rename(root, away) == 0);
    checkpoint_gc(cp, root);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, file, &off));
    CHECK_U64(off, 4);

    /* There, and nothing in it. */
    CHECK(mkdir(root, 0o755) == 0);
    checkpoint_gc(cp, root);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, file, &off));
    CHECK(rmdir(root) == 0);

    /* Back, and the file with it. */
    CHECK(rename(away, root) == 0);
    checkpoint_gc(cp, root);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, file, &off));

    /* And then really gone. */
    CHECK(unlink(file) == 0);
    checkpoint_gc(cp, root);
    CHECK(!checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, file, &off));

    checkpoint_close(cp);
    rmdir(ctr);
    rmdir(pod);
    rmdir(root);
    unlink(path);
}

/* The directory has to be there, be one, and take new files; the answer
 * names it and says which of those it is not. */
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

/* A positions file that cannot be written is counted, not only logged: what
 * it costs is paid at the next restart, by whoever was not reading the log. */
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

/* -------------------------------------------- how long a file was seen -- */

static uint64_t counted(const char *name)
{
    return metric_get(metrics_series(metrics_define(name, METRIC_COUNTER, "", nullptr), nullptr));
}

static ino_t inode_of(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 ? st.st_ino : 0;
}

/* A file longer than what was delivered of it is written down with how
 * long, on a line of its own after its position's, and one that is not says
 * nothing: most files at most looks. The line is read back, and goes once
 * the position has come to where the file was seen to end. Every write is a
 * rename over the file, so the file's number says whether one was made. */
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
    checkpoint_seen(cp, 64, 999, 0, 1);  /* nobody's */
    CHECK_U64(checkpoint_flush(cp), 0);
    const char *text = slurp(path);
    CHECK(text && strstr(text, "64 100 4096 0 " PATH_A "\nseen 64 100 0 5000\n"));
    CHECK(text && strstr(text, "64 101 17 0 " PATH_B "\n"));
    CHECK(text && !strstr(text, "seen 64 101"));
    CHECK_U64(line_count(text), 4);

    /* A look that changes nothing that is written writes nothing ... */
    ino_t was = inode_of(path);
    checkpoint_seen(cp, 64, 100, 0, 5000);
    checkpoint_seen(cp, 64, 101, 0, 12);
    CHECK_U64(checkpoint_flush(cp), 0);
    CHECK(inode_of(path) == was);
    /* ... and one that does is written, though no position moved: a file
     * that grows while nothing of it is delivered. */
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

    /* Delivered to where it was seen to end. */
    update_at(cp, PATH_A, 64, 100, 6000);
    CHECK_U64(checkpoint_flush(cp), 0);
    text = slurp(path);
    CHECK(text && !strstr(text, "seen "));
    CHECK_U64(line_count(text), 3);

    /* And a position put somewhere else says nothing of the file as it was
     * seen before. */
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

/* A size that names no position, or a mark, or is not one, says nothing,
 * and the positions around it are read. */
static void test_a_size_without_its_position_says_nothing(void)
{
    char path[512];
    scratch_path(path, sizeof(path));
    write_file(path, "logagent-positions 2\n"
                     "seen 64 100 0 5000\n" /* before its position: nobody's yet */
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

/* What a start cannot ask a file that is gone: whether it held more than was
 * delivered of it. The run before wrote down how long it was, and the first
 * collection counts what that leaves past the position -- for a stop, what
 * it owed. A file never seen longer than its position, one read to its end,
 * a mark and a file that is there count nothing; and neither does a file
 * that goes later, which the run that has it counts as it goes. */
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

    /* Nor is anything counted twice: what was counted is not on the record
     * the next start reads. */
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

/* A file at its name with its number, on a device that goes by another
 * number, and no birth to say whether it is the one recorded: read from its
 * first byte as another file -- and so not known to be gone, whatever the
 * record says the one before it held. */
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

/* A positions file written by a newer version is set aside, not read as
 * nothing and written over. It is what that version finds its files by when
 * the roll back is rolled forward again; and this version, which cannot
 * read it, knows from its being there that the node has been collected
 * before, and reads from the start rather than from the end. */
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

    /* And it writes its own, beside it. */
    CHECK(checkpoint_flush(cp) == 0);
    const char *own = slurp(path);
    CHECK(own != nullptr && strncmp(own, "logagent-positions 2 copies\n", 28) == 0);
    kept = slurp(aside);
    CHECK(kept != nullptr && strcmp(kept, newer) == 0);

    checkpoint_close(cp);
    unlink(path);
    unlink(aside);
}

/* However its format is numbered: a number too long to be told is still
 * that of a later version, not whatever is left of it in thirty-two bits --
 * 2, for the one here, which would be read as this version's own file and
 * written over. */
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

/* Set aside, the newer file stays where it is until this start's own file
 * replaces it. A start that ends before its first flush -- a sink that cannot
 * be built, a probe that kills it in the grace -- leaves the next one what it
 * found, not a node that looks as if it was never collected. */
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

    checkpoint *died = checkpoint_open(path); /* and never flushes */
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
