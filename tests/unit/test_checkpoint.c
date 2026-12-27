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
#include "memstat.h"
#include "metrics.h"
#include "mono.h"
#include "source.h"
#include "suites.h"
#include "test.h"
#include "util.h"

#define PATH_A "/var/log/pods/prod_api-0_11111111-1111-1111-1111-111111111111/app/0.log"
#define PATH_B "/var/log/pods/prod_api-0_11111111-1111-1111-1111-111111111111/sidecar/0.log"

static void scratch_path(char *out, size_t n)
{
    char tmpl[] = "/tmp/logagent-test-cp-XXXXXX";
    int  fd     = mkstemp(tmpl);
    CHECK(fd >= 0);
    close(fd);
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
    update_at(cp, PATH_B, 64, 102, 1);
    CHECK(checkpoint_update_position(cp, 64, 102, 9, 2));
    CHECK(!checkpoint_lookup(cp, 64, 102, 10, PATH_B, &off));
    CHECK(checkpoint_lookup(cp, 64, 102, 9, PATH_B, &off));
    CHECK_U64(off, 2);
    checkpoint_forget(cp, 64, 100, 6);
    CHECK(checkpoint_lookup(cp, 64, 100, 5, PATH_A, &off));
    checkpoint_forget(cp, 64, 100, 5);
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    checkpoint_close(cp);
    scratch_done(path);
}

static void write_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "we");
    CHECK(f != nullptr);
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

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

    write_file(log, "2026");
    CHECK(!disowned(cp, log, &at));

    write_file(log, TWO);
    CHECK(disowned(cp, log, &at));
    CHECK_U64(at, len);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, log, &off));
    CHECK_U64(off, 0);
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
    CHECK(mkdir(tmp, 0700) == 0);
    CHECK(checkpoint_flush(cp) != 0);
    CHECK(rmdir(tmp) == 0);
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        uint64_t off = 0;
        CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, a, &off));
        CHECK(off <= 40 || disowns_as(cp, a, st.st_dev, st.st_ino));
        checkpoint_close(cp);
    }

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

    CHECK(unlink(guards) == 0);
    CHECK(mkdir(guards, 0o700) == 0);
    CHECK(checkpoint_flush(cp) != 0);
    checkpoint_sample_gauges(cp);
    mono_advance(60 * 1000);
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 60);
    CHECK(checkpoint_flush(cp) != 0);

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
    CHECK(mkdir(tmp, 0o700) == 0);
    checkpoint_forget(cp, st.st_dev, st.st_ino, 0);
    update_at(cp, a, st.st_dev, st.st_ino, 4);
    (void)checkpoint_flush(cp);
    if (access(guards, F_OK) == 0) {
        const char *g  = slurp(guards);
        const char *nl = g ? strchr(g, '\n') : nullptr;
        CHECK(nl != nullptr && nl[1] == '\0');
    }
    rmdir(tmp);
    checkpoint_close(cp);
    unlink(a);
    scratch_done(path);
}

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
    update_at(cp, PATH_A, 64, 100, 77);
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

static void write_gz_member(const char *path, const char *text, bool append)
{
    gzip_ctx *ctx = gzip_new();
    buf       gz  = BUF_INIT;
    size_t    n   = strlen(text);
    CHECK(ctx != nullptr);
    if (ctx && gzip_stream_begin(ctx, &gz, n) == 0 && gzip_stream_feed(ctx, &gz, text, n) == 0 &&
        gzip_stream_end(ctx, &gz) == 0) {
        FILE *f = fopen(path, append ? "ae" : "we");
        CHECK(f != nullptr);
        if (f) {
            CHECK(fwrite(gz.p, 1, gz.len, f) == gz.len);
            fclose(f);
        }
    }
    buf_free(&gz);
    gzip_free(ctx);
}

static void write_gz(const char *path, const char *text)
{
    write_gz_member(path, text, false);
}

static bool held_always(void *ud, dev_t dev, ino_t ino, uint64_t birth)
{
    (void)ud;
    (void)dev;
    (void)ino;
    (void)birth;
    return true;
}

static uint64_t unlabelled_entries(checkpoint *cp)
{
    checkpoint_sample_gauges(cp);
    return unlabelled("logagent_checkpoint_positions", METRIC_GAUGE);
}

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

static bool has_mark(const checkpoint *cp, const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 &&
           checkpoint_skipped_rotated(cp, st.st_dev, st.st_ino, path_birth_ns(path), path);
}

static uint64_t owed_from(const checkpoint *cp, const char *path)
{
    struct stat st;
    uint64_t    off = 0;
    if (stat(path, &st) != 0 ||
        !checkpoint_lookup_rotated(cp, st.st_dev, st.st_ino, path_birth_ns(path), path, &off))
        return UINT64_MAX;
    return off;
}

static char COPY_TEXT[] = "2026-12-12T16:01:03.000000001Z stdout F {\"seq\":153880}\n"
                          "2026-12-12T16:01:03.000000002Z stdout F {\"seq\":153881}\n";
static char COPY_LONGER[] = "2026-12-12T16:01:03.000000001Z stdout F {\"seq\":153880}\n"
                            "2026-12-12T16:01:03.000000002Z stdout F {\"seq\":153881}\n"
                            "2026-12-12T16:01:03.000000003Z stdout F {\"seq\":153882}\n";

static void stamp_lines(char *text, const char *stamp)
{
    for (char *line = text; *line; line = strchr(line, '\n') + 1)
        memcpy(line, stamp, 28);
}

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

static void test_a_copy_with_multiple_members(void)
{
    enum { EQUAL, RENAMED, UNGUARDED, EMPTY_END, SPLIT_GUARD };
    size_t len = sizeof(COPY_TEXT) - 1;
    for (int i = EQUAL; i <= SPLIT_GUARD; i++) {
        fresh_copy_texts();
        bool done = i == EMPTY_END || i == SPLIT_GUARD;
        char dir[] = "/tmp/logagent-test-cp-members-XXXXXX";
        CHECK(mkdtemp(dir) != nullptr);
        char log[600], gz[600], later[600], path[512];
        snprintf(log, sizeof(log), i == RENAMED ? "%s/5.log" : "%s/5.log.20261212-160116", dir);
        snprintf(gz, sizeof(gz), "%s/5.log.20261212-160116.gz", dir);
        snprintf(later, sizeof(later), "%s/5.log.20261212-162000.gz", dir);
        write_file(log, COPY_TEXT);
        struct stat st;
        CHECK(stat(log, &st) == 0);
        scratch_path(path, sizeof(path));
        checkpoint *cp = checkpoint_open(path);
        CHECK(cp != nullptr);
        if (!cp)
            return;
        if (i == UNGUARDED)
            checkpoint_place(cp, st.st_dev, st.st_ino, path_birth_ns(log), len, log);
        else
            read_as_far_as(cp, log, &st, COPY_TEXT, len);
        if (i == SPLIT_GUARD) {
            char first[sizeof(COPY_TEXT)];
            memcpy(first, COPY_TEXT, len - 8);
            first[len - 8] = '\0';
            write_gz(gz, first);
            write_gz_member(gz, COPY_TEXT + len - 8, true);
        } else {
            write_gz(gz, COPY_TEXT);
            const char *last = i == EQUAL ? COPY_TEXT : COPY_LONGER + len;
            write_gz_member(gz, done ? "" : last, true);
        }
        CHECK(unlink(log) == 0);
        CHECK(checkpoint_copy_holds_rest(cp, st.st_dev, st.st_ino, 0) == !done);
        if (i == RENAMED && memstat_can_fail()) {
            memstat_fail_size(64 * 1024);
            checkpoint_gc(cp, nullptr);
            memstat_fail_size(0);
            CHECK_U64(owed_from(cp, gz), UINT64_MAX);
            CHECK(stat(gz, &st) == 0);
            CHECK(checkpoint_copy_found(cp, st.st_dev, st.st_ino, path_birth_ns(gz), gz));
        }
        checkpoint_gc(cp, nullptr);
        CHECK(has_mark(cp, gz) == done);
        CHECK_U64(owed_from(cp, gz), done ? UINT64_MAX : len);
        write_gz(later, COPY_TEXT);
        if (i == EQUAL && memstat_can_fail()) {
            memstat_fail_size(64 * 1024);
            checkpoint_owe_later_copies(cp);
            memstat_fail_size(0);
            CHECK_U64(owed_from(cp, later), UINT64_MAX);
            CHECK(stat(later, &st) == 0);
            CHECK(checkpoint_copy_found(cp, st.st_dev, st.st_ino, path_birth_ns(later), later));
            CHECK_U64(owed_from(cp, later), 0);
        }
        checkpoint_owe_later_copies(cp);
        CHECK_U64(owed_from(cp, later), done ? UINT64_MAX : 0);
        checkpoint_close(cp);
        scratch_done(path);
        unlink(later);
        unlink(gz);
        rmdir(dir);
    }
}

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
        CHECK(!checkpoint_names_compressed(cp));
        CHECK_U64(unlabelled_entries(cp), 1);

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

#define ALIKE " stdout F GET /healthz 200 from the kubelet probe\n"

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

static void test_a_later_copy_ending_alike_is_not_the_file(void)
{
    static const char OWN[] = "2026-12-12T16:01:03.000000001Z" ALIKE
                              "2026-12-12T16:01:04.000000001Z" ALIKE;
    uint64_t          day;
    CHECK(rfc3339_parse("2026-12-12T16:01:03Z", 20, &day));
    const uint64_t SEC = 1000000000ull, now = now_real_ns(), written = now + 3600 * SEC;
    enum { TAKEN, WRITTEN_2 };
    static constexpr int64_t YEAR_MS = 365ll * 24 * 3600 * 1000;
    static const struct {
        int64_t at_ms;

        int     from;
        int     loaded;
        bool    exact, follows;
    } ROUNDS[] = {
        { YEAR_MS, TAKEN, 0, false, false },
        { 0, TAKEN, 0, false, true },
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
            s->read_offset = half;
            checkpoint_take_guard(cp, s);
            source_release(s);
        }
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

static void test_a_copy_no_entry_names_is_judged_at_a_start(void)
{
    static const struct {
        const char *positions;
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
            checkpoint_place(cp, gst.st_dev, gst.st_ino, born, 7, gz);
            checkpoint_copy_found(cp, gst.st_dev, gst.st_ino, born, gz);
            CHECK_U64(owed_from(cp, gz), 7);
        }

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

static void test_gc_shrinks_then_regrows(void)
{
    char path[512], log[544];
    scratch_path(path, sizeof(path));
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    read_file keep = { .dev = 1, .ino = 200 };
    checkpoint_set_held(cp, held_if_born_then, &keep);
    for (unsigned round = 0; round < 2; round++) {
        for (unsigned i = 1; i <= 256; i++) {
            snprintf(log, sizeof(log), "%s/%u.log", path, i);
            checkpoint_place(cp, 1, i, 0, i + 10, log);
        }
        memstat_counts before, after;
        memstat_read(&before);
        checkpoint_gc(cp, nullptr);
        memstat_read(&after);
        if (memstat_counting())
            CHECK_U64(after.reallocs, before.reallocs + 1);
        uint64_t off = 0;
        CHECK(!checkpoint_lookup(cp, 1, 256, 0, log, &off));
        snprintf(log, sizeof(log), "%s/200.log", path);
        CHECK(checkpoint_lookup(cp, 1, 200, 0, log, &off));
        CHECK_U64(off, 210);
    }
    checkpoint_close(cp);
    scratch_done(path);
}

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

static uint64_t entry_offset(const checkpoint *cp, const char *path)
{
    struct stat st;
    uint64_t    off = 0;
    if (stat(path, &st) != 0 || !checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, path, &off))
        return UINT64_MAX;
    return off;
}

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

        checkpoint_owe_later_copies(cp);
        CHECK_U64(entry_offset(cp, later), owes ? 0 : UINT64_MAX);
        CHECK(checkpoint_flush(cp) == 0);
        checkpoint_close(cp);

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

    CHECK_U64(line_count(slurp(path)), 4);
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
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_writes_total", METRIC_COUNTER), 2);
    CHECK_U64(unlabelled("logagent_checkpoint_positions", METRIC_GAUGE), 2);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 0);

    mono_real();
    CHECK(mkfifo(tmp, 0o600) == 0);
    uint64_t forked = now_mono_ms();
    pid_t    reader = fork();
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
    uint64_t spent = unlabelled("logagent_checkpoint_write_ms_total", METRIC_COUNTER);
    CHECK(spent <= took && spent + 10 >= took);
    CHECK(began + took - forked >= 80 && took < 60000);
    CHECK_U64(unlabelled("logagent_checkpoint_writes_total", METRIC_COUNTER), 2);
    CHECK_U64(write_failures_in_all(), 1);
    unlink(tmp);

    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_sample_gauges(cp);
    CHECK_U64(unlabelled("logagent_checkpoint_writes_total", METRIC_COUNTER), 3);
    CHECK_U64(unlabelled("logagent_checkpoint_stale_seconds", METRIC_GAUGE), 0);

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
    CHECK(!checkpoint_lookup(cp, 64, 999, 0, PATH_A, &off));
    CHECK(!checkpoint_lookup(cp, 65, 100, 0, PATH_A, &off));

    checkpoint_close(cp);
    scratch_done(path);
}

static void test_a_failed_voices_write_is_written_at_the_next_flush(void)
{
    char path[512], tmp[540];
    scratch_path(path, sizeof(path));
    snprintf(tmp, sizeof(tmp), "%s.voices.tmp", path);
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(mkdir(tmp, 0700) == 0);
    source *a = src_at(PATH_A, 64, 100, 500);
    if (a) {
        a->ml_auto[0]    = 2;
        a->ml_auto_at[0] = 10;
        checkpoint_update(cp, a);
        source_release(a);
    }
    (void)checkpoint_flush(cp);
    CHECK(rmdir(tmp) == 0);
    (void)checkpoint_flush(cp);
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
    CHECK(mkdir(tmp, 0700) == 0);
    a = src_at(PATH_A, 64, 100, 500);
    if (a) {
        a->ml_auto[0]    = 2;
        a->ml_auto_at[0] = 10;
        checkpoint_update(cp, a);
        source_release(a);
    }
    CHECK(checkpoint_flush(cp) != 0);
    checkpoint_close(cp);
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
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGXFSZ);
    struct stat st;
    CHECK(stat(path, &st) != 0);
    char *held = nullptr;
    FILE *f    = fopen(voices, "re");
    if (f) {
        static char text[4096];
        size_t      n = fread(text, 1, sizeof(text) - 1, f);
        text[n]       = '\0';
        held          = text;
        fclose(f);
    }
    CHECK(held && strstr(held, " 100 ") != nullptr);
    checkpoint_close(cp);
    scratch_done(path);
}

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
        CHECK(!checkpoint_voices(cp, 64, 101, 0, lock, at));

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

static void test_unknown_voices_only_reset_the_affected_stream(void)
{
    char path[512], voices[540];
    scratch_path(path, sizeof(path));
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    update_at(cp, PATH_A, 64, 100, 100);
    update_at(cp, PATH_B, 64, 101, 100);
    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);

    snprintf(voices, sizeof(voices), "%s.voices", path);
    FILE *f = fopen(voices, "we");
    CHECK(f != nullptr);
    if (f) {
        fputs("logagent-voices 1\n"
              "64 100 0 6 10 5 20\n"
              "64 101 0 1 30 256 40\n", f);
        fclose(f);
    }

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        uint8_t  lock[2] = { 0 };
        uint64_t at[2]   = { 0 };
        CHECK(checkpoint_voices(cp, 64, 100, 0, lock, at));
        CHECK_U64(lock[0], 0);
        CHECK_U64(at[0], 0);
        CHECK_U64(lock[1], 5);
        CHECK_U64(at[1], 20);
        CHECK(checkpoint_voices(cp, 64, 101, 0, lock, at));
        CHECK_U64(lock[0], 1);
        CHECK_U64(at[0], 30);
        CHECK_U64(lock[1], 0);
        CHECK_U64(at[1], 0);
        checkpoint_close(cp);
    }
    scratch_done(path);
}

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

    uint64_t off = 12345;
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK(checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    checkpoint_close(cp);

    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK(checkpoint_skipped(cp, 64, 100, 0, PATH_A));
    checkpoint_close(cp);
    scratch_done(path);
}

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
    CHECK(checkpoint_lookup(cp, 64, 101, 0, PATH_B, &off));
    CHECK_U64(off, 900);
    CHECK(!checkpoint_skipped(cp, 64, 101, 0, PATH_B));
    checkpoint_close(cp);
    scratch_done(path);
}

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
    CHECK(!checkpoint_skipped(cp, 64, 101, 0, PATH_A));
    CHECK(!checkpoint_skipped(cp, 65, 100, 0, PATH_A));
    checkpoint_close(cp);
    scratch_done(path);
}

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
    CHECK_U64(line_count(slurp(path)), 2);
    checkpoint_close(cp);
    scratch_done(path);
}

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
    checkpoint_close(nullptr);
    scratch_done(path);
}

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

static void test_malformed_marks_are_skipped(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    FILE *f = fopen(path, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 1\n");
        fprintf(f, "skip\n");
        fprintf(f, "skip 64\n");
        fprintf(f, "skip 64 100\n");
        fprintf(f, "skip 64 100 \n");
        fprintf(f, "skipping 64 100 x\n");
        fprintf(f, "skip 64 100 %s\n", PATH_A);
        fprintf(f, "64 101 42 %s\n", PATH_B);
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

    checkpoint_skip(cp, 64, 102, 0, PATH_B);
    CHECK_U64(checkpoint_flush(cp), 0);
    CHECK_U64(line_count(slurp(path)), 4);
    checkpoint_close(cp);
    scratch_done(path);
}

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
    CHECK(!checkpoint_owes(cp, 64, 100, 0, PATH_B, false, &owed));
    CHECK(!checkpoint_owes(cp, 64, 100, 0, PATH_A ".20260821-120000", false, &owed));
    CHECK(checkpoint_owes(cp, 64, 100, 0, PATH_A ".20260821-120000", true, &owed));
    CHECK(!checkpoint_skipped_rotated(cp, 64, 100, 0, PATH_A ".20260821-120000"));
    checkpoint_close(cp);
    scratch_done(path);
}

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

static void test_malformed_stops_are_skipped(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    FILE *f = fopen(path, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 2\n");
        fprintf(f, "stop 64 100 10 50 0 %s\n", PATH_A);
        fprintf(f, "stop 64 101 10 50 0 0 \n");
        fprintf(f, "stop 64 102 10 50 0 0 %s\n", PATH_B);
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

static void test_gc_collects_marks(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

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

    update_at(cp, PATH_B, 64, 100, 7);
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_B, &off));
    CHECK_U64(off, 7);
    CHECK(!checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    checkpoint_close(cp);
    scratch_done(path);
}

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
    CHECK(!checkpoint_lookup_rotated(cp, 64, 100, 0, PATH_A "2", &off));
    CHECK(!checkpoint_lookup_rotated(cp, 64, 101, 0, PATH_A ".20260821-120000", &off));

    CHECK(checkpoint_update_position(cp, 64, 100, 0, 8192));
    CHECK(checkpoint_lookup_rotated(cp, 64, 100, 0, PATH_A ".20260821-120000", &off));
    CHECK_U64(off, 8192);
    CHECK(checkpoint_lookup(cp, 64, 100, 0, PATH_A, &off));
    CHECK(!checkpoint_update_position(cp, 64, 999, 0, 1));

    checkpoint_skip(cp, 64, 100, 0, PATH_A);
    CHECK(!checkpoint_lookup_rotated(cp, 64, 100, 0, PATH_A ".20260821-120000", &off));
    CHECK(!checkpoint_update_position(cp, 64, 100, 0, 1));

    checkpoint_close(cp);
    scratch_done(path);
}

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

    uint64_t off = 0;
    CHECK(checkpoint_lookup_rotated(cp, st.st_dev, st.st_ino, 0, rotated, &off));
    CHECK_U64(off, 4);

    checkpoint_gc(cp, nullptr);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, rotated, &off));
    CHECK_U64(off, 4);
    CHECK(!checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, current, &off));
    CHECK(!checkpoint_skipped(cp, st_m.st_dev, st_m.st_ino, 0, marked));
    CHECK(checkpoint_skipped_rotated(cp, st_m.st_dev, st_m.st_ino, 0, marked_rotated));
    CHECK(!checkpoint_lookup_rotated(cp, st_m.st_dev, st_m.st_ino, 0, marked_rotated, &off));

    CHECK_U64(checkpoint_flush(cp), 0);
    checkpoint_close(cp);
    cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (cp) {
        CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, rotated, &off));
        CHECK_U64(off, 4);
        CHECK(checkpoint_skipped_rotated(cp, st_m.st_dev, st_m.st_ino, 0, marked_rotated));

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
    CHECK(!checkpoint_skipped_rotated(cp, 64, 101, 0, PATH_B ".20260821-120000"));
    CHECK(!checkpoint_skipped_rotated(cp, 64, 999, 0, PATH_A));

    checkpoint_close(cp);
    scratch_done(path);
}

static void test_an_unreadable_file_is_not_a_first_run(void)
{
    char path[512];
    scratch_path(path, sizeof(path));

    CHECK(symlink(path, path) == 0);

    metrics_reset();
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp)
        return;
    CHECK(checkpoint_existed(cp));

    update_at(cp, PATH_A, 64, 100, 4096);
    CHECK(checkpoint_flush(cp) != 0);
    CHECK(checkpoint_flush(cp) != 0);
    CHECK_U64(write_failures("unread"), 2);
    CHECK_U64(write_failures_in_all(), 2);
    metrics_reset();
    struct stat st;
    CHECK(lstat(path, &st) == 0 && S_ISLNK(st.st_mode));
    checkpoint_close(cp);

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
    checkpoint_forget(cp, 64, 999, 0);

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
    CHECK_U64(line_count(slurp(path)), 2);
    checkpoint_close(cp);
    scratch_done(path);
}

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

    CHECK(rename(root, away) == 0);
    checkpoint_gc(cp, root);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, file, &off));
    CHECK_U64(off, 4);

    CHECK(mkdir(root, 0o755) == 0);
    checkpoint_gc(cp, root);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, file, &off));
    CHECK(rmdir(root) == 0);

    CHECK(rename(away, root) == 0);
    checkpoint_gc(cp, root);
    CHECK(checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, file, &off));

    CHECK(unlink(file) == 0);
    checkpoint_gc(cp, root);
    CHECK(!checkpoint_lookup(cp, st.st_dev, st.st_ino, 0, file, &off));

    checkpoint_close(cp);
    rmdir(ctr);
    rmdir(pod);
    rmdir(root);
    unlink(path);
}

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

static uint64_t counted(const char *name)
{
    return metric_get(metrics_series(metrics_define(name, METRIC_COUNTER, "", nullptr), nullptr));
}

static ino_t inode_of(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 ? st.st_ino : 0;
}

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
    checkpoint_seen(cp, 64, 101, 0, 17);
    checkpoint_seen(cp, 64, 999, 0, 1);
    CHECK_U64(checkpoint_flush(cp), 0);
    const char *text = slurp(path);
    CHECK(text && strstr(text, "64 100 4096 0 " PATH_A "\nseen 64 100 0 5000\n"));
    CHECK(text && strstr(text, "64 101 17 0 " PATH_B "\n"));
    CHECK(text && !strstr(text, "seen 64 101"));
    CHECK_U64(line_count(text), 4);

    ino_t was = inode_of(path);
    checkpoint_seen(cp, 64, 100, 0, 5000);
    checkpoint_seen(cp, 64, 101, 0, 12);
    CHECK_U64(checkpoint_flush(cp), 0);
    CHECK(inode_of(path) == was);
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

    update_at(cp, PATH_A, 64, 100, 6000);
    CHECK_U64(checkpoint_flush(cp), 0);
    text = slurp(path);
    CHECK(text && !strstr(text, "seen "));
    CHECK_U64(line_count(text), 3);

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

static void test_a_size_without_its_position_says_nothing(void)
{
    char path[512];
    scratch_path(path, sizeof(path));
    write_file(path, "logagent-positions 2\n"
                     "seen 64 100 0 5000\n"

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

    CHECK(checkpoint_flush(cp) == 0);
    const char *own = slurp(path);
    CHECK(own != nullptr && strncmp(own, "logagent-positions 2 copies\n", 28) == 0);
    kept = slurp(aside);
    CHECK(kept != nullptr && strcmp(kept, newer) == 0);

    checkpoint_close(cp);
    unlink(path);
    unlink(aside);
}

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

static void test_a_newer_file_outlives_a_start_that_writes_nothing(void)
{
    fresh_copy_texts();
    char path[512], aside[540], linking[548];
    scratch_path(path, sizeof(path));
    snprintf(aside, sizeof(aside), "%s.v3", path);
    snprintf(linking, sizeof(linking), "%s.tmp", aside);
    static const char newer[] = "logagent-positions 3\n1 2 3 4 5 /var/log/pods/x/app/0.log\n";
    FILE *f = fopen(path, "w");
    CHECK(f != nullptr);
    if (f) {
        fputs(newer, f);
        fclose(f);
    }

    checkpoint *died = checkpoint_open(path);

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
    CHECK(access(linking, F_OK) != 0);

    CHECK(checkpoint_flush(next) == 0);
    const char *own = slurp(path);
    CHECK(own != nullptr && strncmp(own, "logagent-positions 2 copies\n", 28) == 0);
    kept = slurp(aside);
    CHECK(kept != nullptr && strcmp(kept, newer) == 0);

    checkpoint_close(died);
    checkpoint_close(next);
    unlink(path);
    unlink(aside);
    unlink(linking);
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
    test_run("checkpoint/unknown-voices-only-reset-the-affected-stream",
             test_unknown_voices_only_reset_the_affected_stream);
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
    test_run("checkpoint/gc-shrinks-then-regrows", test_gc_shrinks_then_regrows);
    test_run("checkpoint/gc-drops-the-file-whose-number-a-new-one-has",
             test_gc_drops_the_file_whose_number_a_new_one_has);
    test_run("checkpoint/a-file-read-to-its-end-marks-its-copy",
             test_a_file_read_to_its_end_marks_its_copy);
    test_run("checkpoint/a-copy-with-multiple-members", test_a_copy_with_multiple_members);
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
