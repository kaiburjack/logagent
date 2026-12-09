/* Integration scenarios: the real binary, real files, real rotation.
 *
 * Every scenario builds a throwaway /var/log/pods tree, runs logagent against
 * it with the stdout sink pointed at a file, manipulates the tree the way a
 * kubelet would, and then asserts on what came out the far end.
 *
 *   build/itest build/logagent
 */
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <limits.h>
#include <netdb.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "itlib.h"
#include "grpc.h"
#include "loop.h"
#include "lz4_ref.h"
#include "proto.h"
#include "test.h"
#include "util.h"

static const char *g_binary;

/* Ports are handed out by incrementing a counter, which only works while there
 * is one counter. Each case run in a child of its own gets a range wide
 * enough for the handful of listeners it opens -- the agent's telemetry port
 * and up to a few stubs -- and the cases run beside it have the ranges on
 * either side. Run in process, one case at a time, there is one counter and
 * no range (g_port_end 0).
 *
 * And only while there is one runner. A second one beside it -- a filtered
 * run while a long one is going -- numbers its cases from 0 too, and case for
 * case the two would take the same ports: whichever binds second fails, the
 * checks of one read the other's agent, and a stub counts the other's
 * requests. So a runner first claims a slot of ports by listening on the
 * slot's own port, and a runner that finds it held takes the next slot. Both
 * are below the kernel's ephemeral ports, 32768 up, which any outgoing
 * connection may be given. */
enum { PORTS_PER_CASE = 16 };
static const struct {
    int claim; /* listened on by the runner that holds the slot */
    int first;
    int end;
} PORT_SLOTS[] = {
    { 19999, 20000, 32768 },
    { 19998, 13000, 19990 },
};
static int g_slot_first = 20000;
static int g_slot_end   = 32768;
static int g_next_port  = 20000;
static int g_port_end;

/* The socket stays open for the life of the runner and is never closed:
 * the process ending releases it, however it ends. Close-on-exec, so an
 * agent started by a case does not hold the slot past the runner. */
static bool claim_port_slot(void)
{
    for (size_t i = 0; i < _Countof(PORT_SLOTS); i++) {
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0)
            return false;
        struct sockaddr_in at = {
            .sin_family      = AF_INET,
            .sin_port        = htons((uint16_t)PORT_SLOTS[i].claim),
            .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        };
        if (bind(fd, (struct sockaddr *)&at, sizeof(at)) == 0 && listen(fd, 1) == 0) {
            g_slot_first = PORT_SLOTS[i].first;
            g_slot_end   = PORT_SLOTS[i].end;
            g_next_port  = g_slot_first;
            return true;
        }
        close(fd);
    }
    return false;
}

static void seed_ports(unsigned index)
{
    g_next_port = g_slot_first + (int)index * PORTS_PER_CASE;
    g_port_end  = g_next_port + PORTS_PER_CASE;
}

/* The next port of the case's range. One past it is the next case's, which
 * is running at the same moment: whichever of the two binds second fails,
 * and an agent that cannot bind its port exits while the checks go on
 * reading the other one's metrics. So a case that wants more is a failure
 * of its own, named where it asked -- and so is one past the slot's end,
 * which is the claims or the other slot. */
static int next_port_at(const char *file, int line)
{
    if (g_next_port >= g_slot_end)
        test_failf(file, line, "this runner's ports end at %d: a run of this many cases "
                   "beside another runner needs a filter", g_slot_end);
    else if (g_port_end && g_next_port >= g_port_end)
        test_failf(file, line, "a case has %d ports, and this is one more: it is another case's",
                   (int)PORTS_PER_CASE);
    return g_next_port++;
}
#define next_port() next_port_at(__FILE__, __LINE__)

#define UID_A "1f2e3d4c-5b6a-7890-abcd-ef0123456789"
#define UID_B "2a3b4c5d-6e7f-8091-a2b3-c4d5e6f70819"
#define UID_C "3c4d5e6f-7081-92a3-b4c5-d6e7f8091a2b"
#define TS    "2026-08-21T09:00:00.000000000Z"

typedef struct {
    char    root[256]; /* short enough that the joins below provably fit */
    char    pods[PATH_MAX];
    char    positions[PATH_MAX];
    char    out[PATH_MAX];
    char    errlog[PATH_MAX];
    char    config[PATH_MAX];
    char    addr[64];
    int     port;
    it_proc proc;
    unsigned failures_before; /* test_failures when it was made: see env_done */
} env;

static void env_init(env *e)
{
    memset(e, 0, sizeof(*e));
    e->failures_before = test_failures;

    char *tmp = it_tmpdir();
    if (!tmp) {
        fprintf(stderr, "cannot create a temporary directory\n");
        exit(1);
    }
    snprintf(e->root, sizeof(e->root), "%s", tmp);
    free(tmp);

    snprintf(e->pods, sizeof(e->pods), "%s/pods", e->root);
    snprintf(e->positions, sizeof(e->positions), "%s/positions", e->root);
    snprintf(e->out, sizeof(e->out), "%s/out.ndjson", e->root);
    snprintf(e->errlog, sizeof(e->errlog), "%s/agent.err", e->root);
    /* Its own directory: the agent watches the config's *directory* for
     * ConfigMap-style atomic swaps, so sharing one with the output and the
     * position file would mean a reload on every write. */
    char confdir[320];
    snprintf(confdir, sizeof(confdir), "%s/conf", e->root);
    it_mkdirs(confdir);
    snprintf(e->config, sizeof(e->config), "%s/config.yaml", confdir);
    it_mkdirs(e->pods);
}

/* Writes a configuration file. Scenarios build one with printf because every
 * path in it is a temporary directory decided at run time. */
LA_PRINTF(2, 3) static void env_config(env *e, const char *fmt, ...);

static void env_config(env *e, const char *fmt, ...)
{
    char    text[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof(text), fmt, ap);
    va_end(ap);

    FILE *f = fopen(e->config, "w");
    if (!f) {
        test_failf(__FILE__, __LINE__, "cannot write %s", e->config);
        return;
    }
    fputs(text, f);

    /* Appended to every scenario's configuration. Several cases end with a
     * sink holding a batch it cannot deliver -- that is what they are testing
     * -- and each would otherwise spend the production drain budget finding
     * that out on the way down. */
    if (!strstr(text, "shutdown:"))
        fputs("shutdown: { drain_timeout: 200ms }\n", f);
    fclose(f);
}

/* The level the agent logs at. Warnings, unless a scenario is about something
 * the agent only says at a finer one -- which sets this for its own start and
 * puts it back. */
static const char *g_agent_level = "warn";

/* Starts the agent against the configuration file. Only the settings a
 * scenario cannot know in advance are still passed as flags. */
static void env_start_config(env *e)
{
    e->port = next_port();
    snprintf(e->addr, sizeof(e->addr), "127.0.0.1:%d", e->port);

    char *const argv[] = {
        (char *)g_binary, (char *)"-c", e->config,     (char *)"-d", e->pods,
        (char *)"-p",     e->positions, (char *)"-a",  e->addr,      (char *)"-l",
        (char *)g_agent_level, nullptr,
    };
    if (it_spawn(&e->proc, argv, e->errlog) != 0) {
        test_failf(__FILE__, __LINE__, "cannot start %s", g_binary);
        return;
    }
    if (!it_wait_port(e->port, 5000))
        test_failf(__FILE__, __LINE__, "agent did not come up on %s", e->addr);
    else if (!it_port_is_pids(e->port, e->proc.pid))
        test_failf(__FILE__, __LINE__, "%s answers, but not from this agent", e->addr);
}

static void env_start(env *e, const char *begin)
{
    e->port = next_port();
    snprintf(e->addr, sizeof(e->addr), "127.0.0.1:%d", e->port);

    char *const argv[] = {
        (char *)g_binary, (char *)"-d", e->pods,  (char *)"-p", e->positions,
        (char *)"-o",     e->out,       (char *)"-b", (char *)begin, (char *)"-a",
        e->addr,          (char *)"-l", (char *)"warn", nullptr,
    };
    if (it_spawn(&e->proc, argv, e->errlog) != 0) {
        test_failf(__FILE__, __LINE__, "cannot start %s", g_binary);
        return;
    }
    /* The listener opens only after the first directory scan, so this also
     * guarantees existing files have had their starting offset decided. */
    if (!it_wait_port(e->port, 5000))
        test_failf(__FILE__, __LINE__, "agent did not come up on %s", e->addr);
    else if (!it_port_is_pids(e->port, e->proc.pid))
        test_failf(__FILE__, __LINE__, "%s answers, but not from this agent", e->addr);
}

/* Graceful stop: the agent flushes, drains its queues and writes positions. */
static void env_stop(env *e)
{
    if (e->proc.pid <= 0)
        return;
    it_signal(&e->proc, SIGTERM);
    int rc = it_wait(&e->proc, 10000);
    if (rc != 0) {
        it_kill(&e->proc);
        test_failf(__FILE__, __LINE__, "agent exited with %d, not 0", rc);
    }
}

/* A scenario that failed says what its agent said last, which is where the
 * reason for a failure usually is -- and on a CI runner, the only place it
 * ever is. LOGAGENT_ITEST_KEEP=1 keeps its directory as well, configuration,
 * positions, output and all, and names it. */
static void env_done(env *e)
{
    it_kill(&e->proc);
    if (test_failures != e->failures_before) {
        it_lines l    = it_read_lines(e->errlog);
        size_t   from = l.count > 40 ? l.count - 40 : 0;
        if (from)
            fprintf(stderr, "       agent: (%zu lines before these)\n", from);
        for (size_t i = from; i < l.count; i++)
            fprintf(stderr, "       agent: %s\n", l.line[i]);
        it_free_lines(&l);
        const char *keep = getenv("LOGAGENT_ITEST_KEEP");
        if (keep && *keep && strcmp(keep, "0") != 0) {
            fprintf(stderr, "       kept: %s\n", e->root);
            return;
        }
    }
    it_rmtree(e->root);
}

/* Dumps the agent's own stderr; called when a scenario fails. */
static void show_agent_log(env *e)
{
    it_lines l = it_read_lines(e->errlog);
    for (size_t i = 0; i < l.count && i < 20; i++)
        fprintf(stderr, "       agent: %s\n", l.line[i]);
    it_free_lines(&l);
}

/* Polls the agent's own log for a line containing `needle`. What a sink says
 * about a failure is part of its contract: the assertion is that somebody
 * reading the log at warning level -- which is the level these agents run at
 * -- learns what happened, not merely that something did. */
static bool agent_logged(env *e, const char *needle, int timeout_ms)
{
    for (int waited = 0;; waited += 100) {
        it_lines l     = it_read_lines(e->errlog);
        bool     found = false;
        for (size_t i = 0; i < l.count && !found; i++)
            found = strstr(l.line[i], needle) != nullptr;
        it_free_lines(&l);
        if (found)
            return true;
        if (waited >= timeout_ms) {
            fprintf(stderr, "       expected the agent to log: %s\n", needle);
            show_agent_log(e);
            return false;
        }
        usleep(100 * 1000);
    }
}

/* That no line of the agent's log so far contains `needle`. */
static bool agent_never_logged(env *e, const char *needle)
{
    it_lines l     = it_read_lines(e->errlog);
    bool     found = false;
    for (size_t i = 0; i < l.count && !found; i++)
        found = strstr(l.line[i], needle) != nullptr;
    it_free_lines(&l);
    if (found) {
        fprintf(stderr, "       expected the agent not to log: %s\n", needle);
        show_agent_log(e);
    }
    return !found;
}

static bool expect_lines(env *e, size_t want, int timeout_ms)
{
    if (it_wait_lines(e->out, want, timeout_ms))
        return true;
    test_failf(__FILE__, __LINE__, "expected %zu record(s), got %zu", want,
               it_count_lines(e->out));

    /* What did arrive, by message. A count on its own says a case failed; the
     * messages say which record is missing, which is the difference between
     * "the agent is slow" and "the agent lost the lines written to the
     * rotated inode". The agent's own log is usually empty here -- these cases
     * run it at warn, and a healthy agent has nothing to say at warn -- so
     * without this a flake prints a number and nothing else. */
    it_lines l = it_read_lines(e->out);
    fprintf(stderr, "       arrived (%zu):", l.count);
    for (size_t i = 0; i < l.count && i < 40; i++) {
        char *m = it_json_str(l.line[i], "message");
        fprintf(stderr, " %s", m ? m : "?");
        free(m);
    }
    fputc('\n', stderr);
    it_free_lines(&l);

    show_agent_log(e);
    return false;
}

/* True if any output line carries exactly this message. */
static bool has_message(const it_lines *l, const char *msg)
{
    for (size_t i = 0; i < l->count; i++) {
        char *m = it_json_str(l->line[i], "message");
        bool  hit = m && strcmp(m, msg) == 0;
        free(m);
        if (hit)
            return true;
    }
    return false;
}

/* Output lines containing a substring. The access log scenarios identify a
 * record by its path rather than by an exact message, because the message is
 * the whole access log line. */
static size_t count_containing(const it_lines *l, const char *needle)
{
    size_t n = 0;
    for (size_t i = 0; i < l->count; i++)
        if (strstr(l->line[i], needle))
            n++;
    return n;
}

/* How many lines of a file say something. */
static size_t count_lines_saying(const char *path, const char *what)
{
    it_lines l = it_read_lines(path);
    size_t   n = 0;
    for (size_t i = 0; i < l.count; i++)
        n += strstr(l.line[i], what) != nullptr;
    it_free_lines(&l);
    return n;
}

static size_t count_message(const it_lines *l, const char *msg)
{
    size_t n = 0;
    for (size_t i = 0; i < l->count; i++) {
        char *m = it_json_str(l->line[i], "message");
        if (m && strcmp(m, msg) == 0)
            n++;
        free(m);
    }
    return n;
}

/* Occurrences of `needle` in `hay`, for assertions about a request body where
 * the question is how many times something appears rather than whether it
 * does at all. Overlaps are not counted; nothing here has any. */
static size_t count_substr(const char *hay, const char *needle)
{
    size_t n   = 0;
    size_t len = strlen(needle);
    if (len == 0)
        return 0;
    for (const char *p = strstr(hay, needle); p; p = strstr(p + len, needle))
        n++;
    return n;
}

static void append_numbered(const char *path, const char *prefix, int from, int to)
{
    for (int i = from; i <= to; i++) {
        char msg[64];
        snprintf(msg, sizeof(msg), "%s-%d", prefix, i);
        it_append_cri(path, TS, "stdout", "F", msg);
    }
}

/* ------------------------------------------------------------ scenarios -- */

static void scenario_tails_new_and_existing_pods(void)
{
    env e;
    env_init(&e);

    char *a = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    append_numbered(a, "before", 1, 2); /* written before the agent exists */

    env_start(&e, "end");

    append_numbered(a, "after", 1, 5);

    /* A pod that appears only after the agent is running must be discovered
     * through inotify, not by waiting for the next periodic scan. */
    char *b = it_make_container_dir(e.root, "prod", "api-2", UID_B, "server", "0.log");
    append_numbered(b, "newpod", 1, 3);

    if (expect_lines(&e, 8, 8000)) {
        it_wait_settled(e.out, 300, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 8);

        /* Starting at the end means the pre-existing lines are not replayed. */
        CHECK(!has_message(&l, "before-1"));
        CHECK(!has_message(&l, "before-2"));
        CHECK(has_message(&l, "after-1"));
        CHECK(has_message(&l, "after-5"));
        CHECK(has_message(&l, "newpod-3"));

        /* Metadata comes from the path alone. */
        for (size_t i = 0; i < l.count; i++) {
            char *msg = it_json_str(l.line[i], "message");
            char *ns  = it_json_str(l.line[i], "namespace");
            char *pod = it_json_str(l.line[i], "pod");
            char *ctr = it_json_str(l.line[i], "container");
            char *uid = it_json_str(l.line[i], "pod_uid");
            char *st  = it_json_str(l.line[i], "stream");

            if (msg && strncmp(msg, "newpod", 6) == 0) {
                CHECK_STR(ns, "prod");
                CHECK_STR(pod, "api-2");
                CHECK_STR(ctr, "server");
                CHECK_STR(uid, UID_B);
            } else {
                CHECK_STR(ns, "default");
                CHECK_STR(pod, "web-1");
                CHECK_STR(ctr, "app");
                CHECK_STR(uid, UID_A);
            }
            CHECK_STR(st, "stdout");
            free(msg); free(ns); free(pod); free(ctr); free(uid); free(st);
        }
        it_free_lines(&l);
    }

    env_stop(&e);
    free(a);
    free(b);
    env_done(&e);
}

static void scenario_start_from_beginning(void)
{
    env e;
    env_init(&e);

    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    append_numbered(p, "existing", 1, 3);

    env_start(&e, "start");

    if (expect_lines(&e, 3, 8000)) {
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "existing-1"));
        CHECK(has_message(&l, "existing-3"));
        it_free_lines(&l);
    }

    env_stop(&e);
    free(p);
    env_done(&e);
}

static void scenario_stream_and_stderr(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    env_start(&e, "end");

    it_append_cri(p, TS, "stdout", "F", "to stdout");
    it_append_cri(p, TS, "stderr", "F", "to stderr");

    if (expect_lines(&e, 2, 8000)) {
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        char *s0 = it_json_str(l.line[0], "stream");
        char *s1 = it_json_str(l.line[1], "stream");
        CHECK_STR(s0, "stdout");
        CHECK_STR(s1, "stderr");
        free(s0);
        free(s1);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(p);
    env_done(&e);
}

static void scenario_partial_reassembly(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    env_start(&e, "end");

    /* The kubelet splits anything over 16 KiB into P fragments closed by an F. */
    it_append_cri(p, TS, "stdout", "P", "part-one ");
    it_append_cri(p, TS, "stdout", "P", "part-two ");
    it_append_cri(p, TS, "stdout", "F", "part-three");
    /* A normal line after the reassembled one must be unaffected. */
    it_append_cri(p, TS, "stdout", "F", "separate");

    if (expect_lines(&e, 2, 8000)) {
        it_wait_settled(e.out, 300, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2); /* three fragments became one record */

        char *m0 = it_json_str(l.line[0], "message");
        CHECK_STR(m0, "part-one part-two part-three");
        CHECK(it_json_true(l.line[0], "reassembled"));
        free(m0);

        char *m1 = it_json_str(l.line[1], "message");
        CHECK_STR(m1, "separate");
        CHECK(!it_json_true(l.line[1], "reassembled"));
        free(m1);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(p);
    env_done(&e);
}

/* containerd copies each stream with its own goroutine, so another stream's
 * complete line can land between a P fragment and its F. The held partial
 * belongs to its stream alone. */
static void scenario_partial_streams_interleaved(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    env_start(&e, "end");

    it_append_cri(p, TS, "stdout", "P", "big-head ");
    it_append_cri(p, TS, "stderr", "F", "interloper");
    it_append_cri(p, TS, "stdout", "F", "big-tail");

    if (expect_lines(&e, 2, 8000)) {
        it_wait_settled(e.out, 300, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);

        char *m0 = it_json_str(l.line[0], "message");
        char *s0 = it_json_str(l.line[0], "stream");
        CHECK_STR(m0, "interloper");
        CHECK_STR(s0, "stderr");
        CHECK(!it_json_true(l.line[0], "reassembled"));
        free(m0);
        free(s0);

        char *m1 = it_json_str(l.line[1], "message");
        char *s1 = it_json_str(l.line[1], "stream");
        CHECK_STR(m1, "big-head big-tail");
        CHECK_STR(s1, "stdout");
        CHECK(it_json_true(l.line[1], "reassembled"));
        free(m1);
        free(s1);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(p);
    env_done(&e);
}

static void scenario_rotation(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    env_start(&e, "end");

    append_numbered(p, "pre", 1, 5);
    if (!expect_lines(&e, 5, 8000))
        goto out;

    /* What the kubelet does: rename the current file aside, then start a new
     * one at the same path. The rotated name is deliberately not a "*.log". */
    char rotated[PATH_MAX];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", p);
    CHECK(rename(p, rotated) == 0);

    /* Lines written to the rotated inode after the rename must still arrive:
     * the agent is holding that fd. */
    append_numbered(rotated, "rotated", 1, 3);
    append_numbered(p, "post", 1, 4);

    if (expect_lines(&e, 12, 8000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "pre-5"));
        CHECK(has_message(&l, "rotated-3"));
        CHECK(has_message(&l, "post-1"));
        CHECK(has_message(&l, "post-4"));
        /* Nothing should be delivered twice across the rotation. */
        CHECK_U64(count_message(&l, "pre-1"), 1);
        CHECK_U64(count_message(&l, "post-4"), 1);
        it_free_lines(&l);
    }

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

/* The narrow version of the rotation case, made deterministic.
 *
 * The agent is given time to read the renamed file to its end and to notice
 * that the scan no longer finds it, and only then is the rotated inode written
 * to. That is the sequence a busy node produces by accident -- the kubelet
 * renames, the agent reads zero because the writer has not flushed, and the
 * writer flushes a moment later -- and before the linger it cost those lines
 * permanently: closing the file drops the inotify watch with it, and the
 * rotated name is not a *.log for any later scan to find.
 */
static void scenario_rotation_late_write(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    env_start(&e, "end");

    append_numbered(p, "pre", 1, 3);
    if (!expect_lines(&e, 3, 8000))
        goto out;

    char rotated[PATH_MAX];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", p);
    CHECK(rename(p, rotated) == 0);

    /* Long enough for a scan to run, find the file gone, retire it, and read
     * it to EOF -- everything that used to happen before the close. */
    it_wait_settled(e.out, 400, 3000);
    it_sleep_ms(500);

    /* Now write, to the inode the agent is holding and to nothing else. */
    append_numbered(rotated, "late", 1, 4);

    if (expect_lines(&e, 7, 8000)) {
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "late-1"));
        CHECK(has_message(&l, "late-4"));
        CHECK_U64(count_message(&l, "late-1"), 1);
        it_free_lines(&l);
    }

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

static void scenario_truncation(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    env_start(&e, "end");

    append_numbered(p, "old", 1, 5);
    if (!expect_lines(&e, 5, 8000))
        goto out;

    /* Truncating in place is what a `> file` does. The agent has to notice
     * that the file is now shorter than its read offset and start over. */
    CHECK(it_truncate(p, 0) == 0);
    it_sleep_ms(400);
    append_numbered(p, "fresh", 1, 3);

    if (expect_lines(&e, 8, 8000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 8);
        CHECK(has_message(&l, "fresh-1"));
        CHECK(has_message(&l, "fresh-3"));
        CHECK_U64(count_message(&l, "old-1"), 1); /* not replayed */
        it_free_lines(&l);
    }

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

/* The same, when the file has been written past where the agent was reading
 * before it reads again -- a writer faster than one read, or an agent held
 * back by a sink, which is when somebody clearing a node's disk does it. Its
 * size never says so: by the time anyone looks it is longer than the
 * position again. What was read before the position is no longer there,
 * which does. Read on from the old position, the new lines before it were
 * never read, and the first one after it was torn in two. */
static void scenario_truncated_and_regrown_between_reads(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    env_start(&e, "end");

    append_numbered(p, "old", 1, 5);
    if (!expect_lines(&e, 5, 8000))
        goto out;

    /* Nothing is read in between: the agent is stopped. */
    CHECK(kill(e.proc.pid, SIGSTOP) == 0);
    CHECK(it_truncate(p, 0) == 0);
    append_numbered(p, "fresh", 1, 12); /* longer than the five were */
    CHECK(kill(e.proc.pid, SIGCONT) == 0);

    if (expect_lines(&e, 17, 8000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 17);
        for (int i = 1; i <= 12; i++) {
            char msg[32];
            snprintf(msg, sizeof(msg), "fresh-%d", i);
            CHECK_U64(count_message(&l, msg), 1);
        }
        CHECK_U64(count_message(&l, "old-1"), 1); /* not replayed */
        it_free_lines(&l);
    }
    unsigned long long cut = 0;
    CHECK(it_metric(e.port, "logagent_file_truncations_total", &cut));
    CHECK_U64(cut, 1);

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

static void scenario_unlinked_file_is_drained(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    env_start(&e, "end");

    append_numbered(p, "early", 1, 3);
    if (!expect_lines(&e, 3, 8000))
        goto out;

    /* Write and immediately unlink. The directory entry is gone but the inode
     * is not: our open fd keeps it alive, so these lines are still readable. */
    append_numbered(p, "late", 1, 4);
    CHECK(unlink(p) == 0);

    if (expect_lines(&e, 7, 8000)) {
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "late-1"));
        CHECK(has_message(&l, "late-4"));
        it_free_lines(&l);
    }

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

/* A file that rotates while the agent is down keeps the tail it was owed. The
 * position follows the inode to its rotated name, the restart adopts the
 * rotated file and drains it, and once drained the position goes -- so the
 * restart after that replays nothing. */
/* Down long enough for two rotations. The file in the middle -- written
 * whole, rotated away, and never opened -- used to be skipped entirely: its
 * position was dropped the moment the agent finished with its predecessor,
 * and a rotated file with no position was indistinguishable from one already
 * read. Up to a whole rotation of a container's logs, silently. */
static void scenario_restart_reads_a_file_rotated_twice_while_down(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");

    env_start(&e, "end");
    append_numbered(p, "first", 1, 3);
    if (!expect_lines(&e, 3, 8000))
        goto out;
    /* Drained to its end and acknowledged, so the old build dropped its
     * position here. */
    env_stop(&e);

    /* Rotation one: what the agent read becomes .t1, and a new 0.log starts.
     * Rotation two: that new file -- which the agent never opened -- becomes
     * .t2, and a third 0.log starts. */
    char t1[PATH_MAX], t2[PATH_MAX];
    snprintf(t1, sizeof(t1), "%s.20260821-120000", p);
    CHECK(rename(p, t1) == 0);
    append_numbered(p, "missed", 1, 4);
    snprintf(t2, sizeof(t2), "%s.20260821-130000", p);
    CHECK(rename(p, t2) == 0);
    append_numbered(p, "current", 1, 2);

    env_start(&e, "end");
    if (expect_lines(&e, 9, 12000)) {
        it_wait_settled(e.out, 500, 3000);
        it_lines l = it_read_lines(e.out);
        /* The four nobody had read, and the two in the file that took over. */
        CHECK(has_message(&l, "missed-1"));
        CHECK(has_message(&l, "missed-4"));
        CHECK(has_message(&l, "current-1"));
        CHECK(has_message(&l, "current-2"));
        /* And nothing twice: the first file was read to its end before the
         * agent stopped, and its position says so. */
        CHECK_U64(count_message(&l, "first-1"), 1);
        CHECK_U64(count_message(&l, "first-3"), 1);
        CHECK_U64(count_message(&l, "missed-1"), 1);
        CHECK_U64(l.count, 9);
        it_free_lines(&l);
    }

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

static void scenario_restart_drains_a_file_rotated_while_down(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");

    env_start(&e, "end");
    append_numbered(p, "pre", 1, 5);
    if (!expect_lines(&e, 5, 8000))
        goto out;
    env_stop(&e); /* the position names the end of what was read */

    /* While it is down: the container writes on, the kubelet rotates, and
     * the successor file starts at the old name. */
    append_numbered(p, "rotated", 1, 3);
    char rotated[PATH_MAX];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", p);
    CHECK(rename(p, rotated) == 0);
    append_numbered(p, "post", 1, 2);

    env_start(&e, "end");
    if (expect_lines(&e, 10, 10000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 10);
        CHECK(has_message(&l, "rotated-1"));
        CHECK(has_message(&l, "rotated-3"));
        CHECK(has_message(&l, "post-1"));
        CHECK(has_message(&l, "post-2"));
        CHECK_U64(count_message(&l, "pre-5"), 1);
        it_free_lines(&l);
    }
    /* The rotated file is the pod's log by another name, and its records go
     * out as the pod's: nothing about it is worth a warning. */
    CHECK(agent_never_logged(&e, "cannot derive pod identity"));

    /* Drained, closed, and its position dropped: the next restart finds
     * nothing owed on the rotated file and resumes the successor exactly. */
    env_stop(&e);
    append_numbered(p, "later", 1, 1);
    env_start(&e, "end");
    if (expect_lines(&e, 11, 8000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 11);
        CHECK(has_message(&l, "later-1"));
        it_free_lines(&l);
    }

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

static void scenario_clean_restart_resumes_exactly(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");

    env_start(&e, "end");
    append_numbered(p, "first", 1, 10);
    if (!expect_lines(&e, 10, 8000))
        goto out;
    env_stop(&e); /* flushes, drains, writes positions */

    CHECK(it_file_size(e.positions) > 0);

    /* Lines written while the agent is down must not be missed. */
    append_numbered(p, "gap", 1, 3);

    env_start(&e, "end");
    append_numbered(p, "second", 1, 5);

    if (expect_lines(&e, 18, 8000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);
        /* A clean shutdown checkpoints everything it delivered, so the restart
         * replays nothing and skips nothing. */
        CHECK_U64(l.count, 18);
        CHECK_U64(count_message(&l, "first-1"), 1);
        CHECK_U64(count_message(&l, "first-10"), 1);
        CHECK(has_message(&l, "gap-1"));
        CHECK(has_message(&l, "gap-3"));
        CHECK(has_message(&l, "second-5"));
        it_free_lines(&l);
    }

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

/* Crashes and rotations together, which is where the position file's rules
 * meet each other: a file read to its end and kept on the record, a file
 * rotated away with a tail still owed, and a file written and rotated
 * entirely while nothing was watching -- with an unclean stop before each, so
 * no shutdown ever gets to write a final position. Every line has to arrive.
 * Duplicates are the direction this errs in and are allowed; a line that
 * appears nowhere is the failure. */
static void scenario_crashes_across_rotations_lose_nothing(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");

    /* Read to the end of the first file, then killed with no flush. */
    env_start(&e, "end");
    append_numbered(p, "first", 1, 4);
    if (!expect_lines(&e, 4, 8000))
        goto out;
    it_kill(&e.proc);

    /* While it is down: the rest of that file, a rotation, and a new file. */
    append_numbered(p, "owed", 1, 3);
    char t1[PATH_MAX];
    snprintf(t1, sizeof(t1), "%s.20260821-120000", p);
    CHECK(rename(p, t1) == 0);
    append_numbered(p, "second", 1, 3);

    env_start(&e, "end");
    if (!it_wait_lines(e.out, 10, 12000))
        test_failf(__FILE__, __LINE__, "after the first crash: %zu record(s)",
                   it_count_lines(e.out));
    it_kill(&e.proc);

    /* And again, with the file it was reading rotated away behind it and a
     * third one taking the name. The middle file here is one it had read
     * part of; the one before it, one it never opened at all. */
    append_numbered(p, "more", 1, 3);
    char t2[PATH_MAX];
    snprintf(t2, sizeof(t2), "%s.20260821-130000", p);
    CHECK(rename(p, t2) == 0);
    append_numbered(p, "third", 1, 3);

    env_start(&e, "end");
    if (it_wait_lines(e.out, 16, 15000)) {
        it_wait_settled(e.out, 600, 4000);
        it_lines l = it_read_lines(e.out);
        static const struct {
            const char *prefix;
            int         n;
        } BATCHES[] = {
            { "first", 4 }, { "owed", 3 }, { "second", 3 }, { "more", 3 }, { "third", 3 },
        };
        for (size_t b = 0; b < _Countof(BATCHES); b++) {
            for (int i = 1; i <= BATCHES[b].n; i++) {
                char msg[64];
                snprintf(msg, sizeof(msg), "%s-%d", BATCHES[b].prefix, i);
                if (!has_message(&l, msg))
                    test_failf(__FILE__, __LINE__, "%s never arrived", msg);
            }
        }
        it_free_lines(&l);
    } else {
        test_failf(__FILE__, __LINE__, "after the second crash: %zu record(s)",
                   it_count_lines(e.out));
    }

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

static void scenario_crash_restart_loses_nothing(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");

    env_start(&e, "end");
    append_numbered(p, "pre", 1, 10);
    if (!expect_lines(&e, 10, 8000))
        goto out;

    it_kill(&e.proc); /* SIGKILL: no flush, no final checkpoint */

    append_numbered(p, "during", 1, 3);
    env_start(&e, "end");
    append_numbered(p, "post", 1, 5);

    if (expect_lines(&e, 18, 10000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);

        /* At-least-once: duplicates are allowed after a crash, losses are not. */
        for (int i = 1; i <= 10; i++) {
            char msg[32];
            snprintf(msg, sizeof(msg), "pre-%d", i);
            CHECK(has_message(&l, msg));
        }
        for (int i = 1; i <= 3; i++) {
            char msg[32];
            snprintf(msg, sizeof(msg), "during-%d", i);
            CHECK(has_message(&l, msg));
        }
        for (int i = 1; i <= 5; i++) {
            char msg[32];
            snprintf(msg, sizeof(msg), "post-%d", i);
            CHECK(has_message(&l, msg));
        }
        it_free_lines(&l);
    }

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

/* A machine that goes down uncleanly comes back with the tail of a log file
 * missing: the kubelet's appends were still in the page cache, where the
 * position taken from them was fsynced and renamed into place. So the file
 * ends up behind its own position.
 *
 * Everything below that position has been delivered -- an offset is only
 * written once every sink has acknowledged it -- so the whole of what survived
 * is already out, and reading it again ships all of it a second time. */
static void scenario_lost_tail_is_not_replayed(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");

    env_start(&e, "end");
    append_numbered(p, "pre", 1, 10);
    if (!expect_lines(&e, 10, 8000))
        goto out;
    env_stop(&e); /* the position now names the end of the file */

    size_t whole = it_file_size(p);
    CHECK(whole > 40);
    /* Mid-line on purpose: what a lost write leaves behind is a byte count,
     * not a whole number of records. */
    CHECK(it_truncate(p, (off_t)(whole - 40)) == 0);

    env_start(&e, "end");
    append_numbered(p, "post", 1, 5);

    if (expect_lines(&e, 15, 8000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 15);
        /* Once each, not twice. */
        for (int i = 1; i <= 10; i++) {
            char msg[32];
            snprintf(msg, sizeof(msg), "pre-%d", i);
            CHECK_U64(count_message(&l, msg), 1);
        }
        CHECK(has_message(&l, "post-1"));
        CHECK(has_message(&l, "post-5"));
        it_free_lines(&l);
    }

    /* Counted, and said out loud: a node that loses writes is worth knowing
     * about even when nothing is owed to a sink because of it. */
    unsigned long long shrinks = 0;
    CHECK(it_metric(e.port, "logagent_file_shrinks_total", &shrinks));
    CHECK_U64(shrinks, 1);

    it_lines log  = it_read_lines(e.errlog);
    bool     said = false;
    for (size_t i = 0; i < log.count; i++)
        if (strstr(log.line[i], "past its end") && strstr(log.line[i], "app/0.log"))
            said = true;
    CHECK(said);
    it_free_lines(&log);

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

/* The price of the rule above, pinned rather than discovered. A log truncated
 * in place under a running agent starts over -- scenario_truncation. One
 * truncated while the agent is down looks exactly like one that lost its tail,
 * and is resumed at the end of what is there, so whatever was written between
 * the truncation and the first scan is never read.
 *
 * That is the half of the trade worth taking: it is bounded by one file's
 * length, where a replay is bounded by nothing and lands on every sink. */
static void scenario_truncated_while_down_resumes_at_the_end(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");

    env_start(&e, "end");
    append_numbered(p, "pre", 1, 10);
    if (!expect_lines(&e, 10, 8000))
        goto out;
    env_stop(&e);

    CHECK(it_truncate(p, 0) == 0);
    append_numbered(p, "missed", 1, 3); /* written while nothing was watching */

    env_start(&e, "end");
    append_numbered(p, "after", 1, 4);

    if (expect_lines(&e, 14, 8000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 14);
        CHECK_U64(count_message(&l, "pre-1"), 1);
        CHECK_U64(count_message(&l, "pre-10"), 1);
        CHECK(!has_message(&l, "missed-1"));
        CHECK(!has_message(&l, "missed-3"));
        CHECK(has_message(&l, "after-1"));
        CHECK(has_message(&l, "after-4"));
        it_free_lines(&l);
    }

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

/* A position recorded before births were, and a file at its name with its
 * number that is shorter than it: nothing says this is the file the position
 * was taken from -- the filesystem hands a freed number to the next file it
 * makes, which a rotation while the agent was down does at this very name --
 * so it is read from its start, as unread. The collector that runs at
 * startup met the file first, took the birth it found for the one on record,
 * and so vouched for the position: the file was resumed at its end, and
 * everything in it was lost. */
static void scenario_a_position_without_a_birth_is_not_vouched_for(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    append_numbered(p, "new", 1, 3);
    struct stat st;
    CHECK(stat(p, &st) == 0);
    FILE *f = fopen(e.positions, "we");
    CHECK(f != nullptr);
    if (f) {
        fprintf(f, "logagent-positions 1\n%llu %llu %llu %s\n", (unsigned long long)st.st_dev,
                (unsigned long long)st.st_ino, (unsigned long long)st.st_size + 4096, p);
        fclose(f);
    }

    env_start(&e, "end");
    if (expect_lines(&e, 3, 8000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 3);
        CHECK(has_message(&l, "new-1"));
        CHECK(has_message(&l, "new-3"));
        it_free_lines(&l);
    }
    env_stop(&e);
    free(p);
    env_done(&e);
}

/* A positions file that is there and cannot be read is left as it is for as
 * long as the agent runs: it holds the positions a later start can still
 * read. So nothing this run delivers is kept, and a restart sends it again --
 * the failure the write-failure count is for, counted at every checkpoint
 * that could not write. The reason is said once, when the file is read. Every
 * checkpoint said "flush failed" and nothing more, and the count stayed at
 * zero. */
static void scenario_unreadable_positions_are_counted(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    CHECK(symlink(e.positions, e.positions) == 0); /* there, and never opens */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "checkpoint:\n"
               "  interval: 100ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);
    it_append_cri(p, TS, "stdout", "F", "one");
    if (expect_lines(&e, 1, 8000)) {
        it_sleep_ms(1000);
        unsigned long long failed = 0;
        CHECK(it_metric(e.port, "logagent_checkpoint_write_failures_total", &failed));
        CHECK(failed >= 2);
        CHECK_U64(count_lines_saying(e.errlog, "its positions are not loaded"), 1);
        CHECK_U64(count_lines_saying(e.errlog, "flush failed"), 0);
    }
    struct stat st;
    CHECK(lstat(e.positions, &st) == 0 && S_ISLNK(st.st_mode));
    env_stop(&e);
    free(p);
    env_done(&e);
}

static void scenario_malformed_lines_still_ship(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    env_start(&e, "end");

    it_append(p, "this is not a CRI line at all\n", 30);
    it_append_cri(p, TS, "stdout", "F", "well formed");
    it_append(p, "2026-08-21T09:00:00Z stdout\n", 28); /* truncated CRI line */

    if (expect_lines(&e, 3, 8000)) {
        it_wait_settled(e.out, 300, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 3);
        /* Unparseable bytes are shipped verbatim rather than dropped. */
        CHECK(has_message(&l, "this is not a CRI line at all"));
        CHECK(has_message(&l, "well formed"));
        CHECK(has_message(&l, "2026-08-21T09:00:00Z stdout"));
        it_free_lines(&l);
    }

    env_stop(&e);
    free(p);
    env_done(&e);
}

static void scenario_binary_and_utf8_payloads(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    env_start(&e, "end");

    it_append_cri(p, TS, "stdout", "F", "quote\" backslash\\ tab\there");
    it_append_cri(p, TS, "stdout", "F", "caf\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x98\x80");
    it_append_cri(p, TS, "stdout", "F", "invalid \xFF\xFE bytes");

    if (expect_lines(&e, 3, 8000)) {
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 3);

        char *m0 = it_json_str(l.line[0], "message");
        CHECK_STR(m0, "quote\" backslash\\ tab\there");
        free(m0);

        char *m1 = it_json_str(l.line[1], "message");
        CHECK_STR(m1, "caf\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x98\x80");
        free(m1);

        /* Invalid UTF-8 must not produce an unparseable output line. */
        char *m2 = it_json_str(l.line[2], "message");
        CHECK(m2 && strstr(m2, "\xEF\xBF\xBD") != nullptr);
        CHECK(m2 && strstr(m2, "bytes") != nullptr);
        free(m2);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(p);
    env_done(&e);
}

static void scenario_overlong_line_is_cut(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    env_start(&e, "end");

    /* Longer than the 256 KiB line cap, with no newline until the very end. */
    size_t big_len = 300u * 1024u;
    char  *big     = malloc(big_len);
    CHECK(big != nullptr);
    if (big) {
        memset(big, 'A', big_len);
        it_append(p, TS " stdout F ", strlen(TS " stdout F "));
        it_append(p, big, big_len);
        it_append(p, "TAIL\n", 5);
        free(big);
    }
    /* A normal line after it proves the reader recovered. */
    it_append_cri(p, TS, "stdout", "F", "after the monster");

    if (expect_lines(&e, 2, 10000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        CHECK(it_json_true(l.line[0], "truncated"));

        char *m0 = it_json_str(l.line[0], "message");
        CHECK(m0 && strlen(m0) < 300u * 1024u); /* it really was cut */
        CHECK(m0 && strlen(m0) > 200u * 1024u);
        CHECK(m0 && strstr(m0, "TAIL") == nullptr); /* the tail was discarded */
        free(m0);

        char *m1 = it_json_str(l.line[1], "message");
        CHECK_STR(m1, "after the monster");
        free(m1);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(p);
    env_done(&e);
}

static void scenario_many_containers(void)
{
    env e;
    env_init(&e);
    env_start(&e, "end");

    /* Twenty files being written concurrently: the round-robin reader must not
     * starve any of them. */
    enum { N = 20 };
    char *paths[N];
    for (int i = 0; i < N; i++) {
        char pod[32], ctr[32];
        snprintf(pod, sizeof(pod), "pod-%d", i);
        snprintf(ctr, sizeof(ctr), "c%d", i);
        paths[i] = it_make_container_dir(e.root, "bulk", pod, UID_A, ctr, "0.log");
    }
    for (int round = 1; round <= 10; round++) {
        for (int i = 0; i < N; i++) {
            char msg[64];
            snprintf(msg, sizeof(msg), "p%d-r%d", i, round);
            it_append_cri(paths[i], TS, "stdout", "F", msg);
        }
    }

    if (expect_lines(&e, N * 10, 15000)) {
        it_wait_settled(e.out, 500, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, N * 10);
        /* Spot-check the first and last of each file. */
        for (int i = 0; i < N; i++) {
            char first[64], last[64];
            snprintf(first, sizeof(first), "p%d-r1", i);
            snprintf(last, sizeof(last), "p%d-r10", i);
            CHECK(has_message(&l, first));
            CHECK(has_message(&l, last));
        }
        it_free_lines(&l);
    }

    env_stop(&e);
    for (int i = 0; i < N; i++)
        free(paths[i]);
    env_done(&e);
}


/* ------------------------------------------------- M2: config and processing -- */

/* Counts output records whose "container" field is exactly `name`. */
static size_t count_container(const it_lines *l, const char *name)
{
    size_t n = 0;
    for (size_t i = 0; i < l->count; i++) {
        char *c = it_json_str(l->line[i], "container");
        if (c && strcmp(c, name) == 0)
            n++;
        free(c);
    }
    return n;
}

/* The first output line whose message equals `msg`, or nullptr. */
static const char *find_message(const it_lines *l, const char *msg)
{
    for (size_t i = 0; i < l->count; i++) {
        char *m  = it_json_str(l->line[i], "message");
        bool  hit = m && strcmp(m, msg) == 0;
        free(m);
        if (hit)
            return l->line[i];
    }
    return nullptr;
}

/* A restart reads on as the run that left the position would have. The
 * position can rest inside a line: the head of one longer than
 * max_line_bytes is a record, its acknowledgement moves the position to the
 * cut, and the rest is thrown away once its newline is read. Stopped before
 * that, the agent came back and shipped the rest of the line as a record of
 * its own. And a line with no time of its own takes the time of the line
 * before it, which the run before knew and a fresh start did not: it was
 * stamped with the clock, so a destination that drops repeats took a replay
 * of it for a new record. */
static void scenario_restart_inside_a_cut_line(void)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  max_line_bytes: 1024\n"
               "  max_record_bytes: 1024\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "before");
    /* Longer than the cap, and its newline not written yet. */
    static char head[1600];
    int         n = snprintf(head, sizeof(head), "2026-08-21T09:00:05.000000000Z stdout F ");
    memset(head + n, 'x', sizeof(head) - (size_t)n);
    CHECK(it_append(log, head, sizeof(head)) == 0);
    CHECK(expect_lines(&e, 2, 8000));
    env_stop(&e);

    static const char rest[] = "yyyyyyyyyyyyyyyy the rest of the long line\n"
                               "no time of its own\n";
    CHECK(it_append(log, rest, sizeof(rest) - 1) == 0);
    it_append_cri(log, "2026-08-21T09:00:09.000000000Z", "stdout", "F", "after");
    env_start_config(&e);

    if (expect_lines(&e, 4, 8000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 4);
        for (size_t i = 0; i < l.count; i++)
            CHECK(strstr(l.line[i], "the rest of the long line") == nullptr);
        const char *own = find_message(&l, "no time of its own");
        CHECK(own != nullptr);
        if (own) {
            char *ts = it_json_str(own, "ts");
            CHECK(ts && strncmp(ts, "2026-08-21T09:00:05", 19) == 0);
            free(ts);
        }
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

static void scenario_config_file_routes(void)
{
    env e;
    env_init(&e);

    char *keep = it_make_container_dir(e.root, "prod", "web", UID_A, "app", "0.log");
    char *drop = it_make_container_dir(e.root, "prod", "web", UID_A, "noisy", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - match: { container: noisy }\n"
               "    action: drop\n"
               "  - match: {}\n"
               "    sinks: [file]\n",
               e.out);
    env_start_config(&e);

    it_append_cri(keep, TS, "stdout", "F", "kept-1");
    it_append_cri(drop, TS, "stdout", "F", "dropped-1");
    it_append_cri(drop, TS, "stdout", "F", "dropped-2");
    it_append_cri(keep, TS, "stdout", "F", "kept-2");

    if (expect_lines(&e, 2, 5000)) {
        it_wait_settled(e.out, 300, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        CHECK(has_message(&l, "kept-1"));
        CHECK(has_message(&l, "kept-2"));
        CHECK(!has_message(&l, "dropped-1"));
        CHECK_U64(count_container(&l, "noisy"), 0);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(keep);
    free(drop);
    env_done(&e);
}

/* An excluded container is never opened at all, so its lines cannot appear
 * even after the agent has been running for a while. */
static void scenario_input_filters(void)
{
    env e;
    env_init(&e);

    char *app  = it_make_container_dir(e.root, "prod", "web", UID_A, "app", "0.log");
    char *mesh = it_make_container_dir(e.root, "prod", "web", UID_A, "istio-proxy", "0.log");
    char *sys  = it_make_container_dir(e.root, "kube-system", "dns", UID_B, "coredns", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  include:\n"
               "    - { namespace: \"prod*\" }\n"
               "  exclude:\n"
               "    - { container: istio-proxy }\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(app, TS, "stdout", "F", "included");
    it_append_cri(mesh, TS, "stdout", "F", "excluded-by-container");
    it_append_cri(sys, TS, "stdout", "F", "excluded-by-namespace");

    if (expect_lines(&e, 1, 5000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 1);
        CHECK(has_message(&l, "included"));
        CHECK_U64(count_container(&l, "istio-proxy"), 0);
        CHECK_U64(count_container(&l, "coredns"), 0);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(app);
    free(mesh);
    free(sys);
    env_done(&e);
}

static void scenario_multiline_java(void)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "svc", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  multiline:\n"
               "    default: java\n"
               "    flush_timeout: 300ms\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "java.lang.RuntimeException: boom");
    it_append_cri(log, TS, "stdout", "F", "\tat com.example.A.run(A.java:12)");
    it_append_cri(log, TS, "stdout", "F", "\tat com.example.B.go(B.java:44)");
    it_append_cri(log, TS, "stdout", "F", "after the trace");

    /* The trace is closed by the line that follows it; that line is closed by
     * the flush timeout. */
    if (expect_lines(&e, 2, 5000)) {
        it_wait_settled(e.out, 600, 4000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);

        const char *joined = find_message(
            &l, "java.lang.RuntimeException: boom\n\tat com.example.A.run(A.java:12)\n\tat "
                "com.example.B.go(B.java:44)");
        CHECK(joined != nullptr);
        if (joined) {
            CHECK(it_json_true(joined, "joined"));
            char *n = it_json_str(joined, "lines");
            /* "lines" is a number, so it is not a JSON string; look for it raw. */
            free(n);
            CHECK(strstr(joined, "\"lines\":3") != nullptr);
        }

        const char *single = find_message(&l, "after the trace");
        CHECK(single != nullptr);
        if (single)
            CHECK(!it_json_true(single, "joined"));

        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A group that nothing follows must still be shipped, on the flush timeout. */
static void scenario_multiline_flush_timeout(void)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "svc", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  multiline: { default: indented, flush_timeout: 300ms }\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "event");
    it_append_cri(log, TS, "stdout", "F", "  detail");

    if (expect_lines(&e, 1, 5000)) {
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 1);
        CHECK(has_message(&l, "event\n  detail"));
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

static unsigned long long minor_faults(pid_t pid);
static bool               malloc_is_glibcs(pid_t pid);

/* A push of the size of the recent ones finds its buffers where they left
 * them. Each buffer a push returns is mapped again by the next push and
 * faulted in a page at a time, so pushes of one size, one sink at a time, cost
 * the agent no new pages from the third on -- with a quiet pod's line in each
 * batch after the busy pod's, and the same pod's lone line pushed on its own
 * between two batches. The compressed copy keeps the worst case its
 * compressor reserves, which a body that compresses well leaves mostly
 * unwritten; OTLP's run of one group's records keeps the batch's largest
 * group, not its last; and no buffer gives up its room to the small push in
 * between.
 *
 * The batch is cut by count, at the quiet pod's line, and that line is
 * written once the agent has read all of the busy pod's: the quiet pod's
 * group is the batch's last however long the reading takes. The timer, a
 * second, is what sends the lone line, and no batch of the busy pod's
 * waits that long for the line that completes it. */
static void retention_for(const char *type, const char *path, const char *extra, const char *reply)
{
    enum { LINES = 2000, WIDTH = 240 };
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 200));
    if (reply)
        it_stub_set_reply(&stub, reply);

    char *log   = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *quiet = it_make_container_dir(e.root, "prod", "cron-0", UID_B, "job", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  inflight_per_file: 4096\n"
               "sinks:\n"
               "  - name: s\n"
               "    type: %s\n"
               "    url: \"http://127.0.0.1:%d%s\"\n"
               "    batch_entries: %d\n"
               "    batch_bytes: 8MB\n"
               "    batch_timeout: 1s\n"
               "%s"
               "routes:\n"
               "  - { match: {}, sinks: [s] }\n",
               type, port, path, LINES + 1, extra);
    env_start_config(&e);

    /* Half of each line random, half repeated: about two to one, which is
     * what log lines do and what leaves the reserve mostly unwritten. */
    size_t             cap  = (size_t)LINES * (sizeof(TS) + 16 + WIDTH);
    char              *text = malloc(cap);
    static uint32_t    x    = 0x2545f491u;
    unsigned long long faults[7]   = { 0 };
    unsigned long long sent_before = 0;
    CHECK(text != nullptr);
    for (unsigned push = 1; text && push <= 6; push++) {
        if (push == 6)
            sent_before = it_stub_body_bytes(&stub);
        size_t len = 0;
        for (int i = 0; i < LINES; i++) {
            len += (size_t)snprintf(text + len, cap - len, "%s stdout F ", TS);
            for (size_t k = 0; k < WIDTH; k++) {
                x           = x * 1103515245u + 12345u;
                text[len++] = k < WIDTH / 2 ? (char)('!' + (x >> 16) % 90u) : (char)('a' + k % 26);
            }
            text[len++] = '\n';
        }
        CHECK(it_append(log, text, len) == 0);
        /* Read after the busy pod's lines, into the same batch: its group
         * is the batch's last. Each push reads the busy pod's lines and
         * the quiet pod's two. */
        CHECK(it_wait_metric(e.port, "logagent_lines_read_total",
                             (unsigned long long)push * (LINES + 2) - 2, 10000));
        it_append_cri(quiet, TS, "stdout", "F", "tick");
        CHECK(it_stub_wait_requests(&stub, 2 * push - 1, 10000));
        CHECK_U64(it_stub_requests(&stub), 2 * push - 1);
        /* And the quiet pod's next line in a push of its own. */
        it_append_cri(quiet, TS, "stdout", "F", "tock");
        CHECK(it_stub_wait_requests(&stub, 2 * push, 10000));
        it_sleep_ms(100); /* past the push's completion and the release after it */
        faults[push] = minor_faults(e.proc.pid);
    }
    free(text);
    /* A buffer returned after each push costs every page the next one
     * writes: three pushes, three compressed bodies of faults. The bar is one
     * body, which leaves room for a growth that happens once -- the scratch
     * arena taking another block, twenty pages or so -- and is still a third
     * of what the least of the failures it is for costs.
     *
     * Counted where the agent's malloc is glibc's, as in the dev build. musl's
     * -- the static binary's -- unmaps a group of slots once all of them are
     * free, so there each wave of records, one block a line, is faulted in
     * again by the next wave whatever the sinks keep, and the count says
     * more about the records than about the buffers this is about. */
    unsigned long long pages = (it_stub_body_bytes(&stub) - sent_before) /
                               (unsigned long long)sysconf(_SC_PAGESIZE);
    unsigned long long late  = faults[6] - faults[3];
    if (!malloc_is_glibcs(e.proc.pid))
        fprintf(stderr, "    %s: not counted, the agent's malloc is not glibc's\n", type);
    else if (pages < 16 || late > pages)
        test_failf(__FILE__, __LINE__,
                   "%s: the last three pushes faulted in %llu pages, one compressed push is %llu",
                   type, late, pages);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    free(quiet);
    env_done(&e);
}

static void scenario_a_push_keeps_its_room(void)
{
    retention_for("loki", "/loki/api/v1/push", "", nullptr);
    retention_for("otlp", "", "    compression: gzip\n", nullptr);
    retention_for("elasticsearch", "", "    index: logs\n    compression: gzip\n",
                  "{\"took\":3,\"errors\":false}");
}

static unsigned long long voluntary_switches(pid_t pid);

/* A node with nothing to say costs the agent nothing: no pass of the loop
 * comes round on a clock while nothing is joined, rotating or being asked
 * for. The group below is closed by its own timeout -- which is the timer
 * that runs because it is owed -- and then the agent sleeps until the
 * checkpoint or a write, a scrape, a probe. The checkpoint is a minute out
 * here: the one after the group's acknowledgement writes the positions, and
 * that write's waits on the disk are half a dozen switches of their own, at
 * a moment set by when the agent started rather than by anything idle. */
static void scenario_an_idle_agent_sleeps(void)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "svc", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  multiline: { default: indented, flush_timeout: 300ms }\n"
               "checkpoint: { interval: 60s }\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "event");
    it_append_cri(log, TS, "stdout", "F", "  detail");
    if (expect_lines(&e, 1, 5000)) {
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "event\n  detail"));
        it_free_lines(&l);

        /* Past the startup checkpoint and the probe that saw the port open,
         * and past the read interval's last look. */
        it_sleep_ms(1500);
        unsigned long long before = voluntary_switches(e.proc.pid);
        it_sleep_ms(3000);
        unsigned long long after = voluntary_switches(e.proc.pid);
        CHECK(after >= before);
        /* A clock at 250ms and a sampler at a second were fifteen. */
        if (after - before > 3)
            test_failf(__FILE__, __LINE__, "an idle agent was woken %llu times in 3s",
                       after - before);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* Splitting a stack trace across CRI partial lines must not change the result:
 * the two layers of reassembly have to compose. */
static void scenario_multiline_over_cri_partials(void)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "svc", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  multiline: { default: indented, flush_timeout: 300ms }\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    env_start_config(&e);

    /* One logical entry arriving as two CRI fragments, then a continuation. */
    it_append_cri(log, TS, "stdout", "P", "ev");
    it_append_cri(log, TS, "stdout", "F", "ent");
    it_append_cri(log, TS, "stdout", "F", "  detail");

    if (expect_lines(&e, 1, 5000)) {
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 1);
        CHECK(has_message(&l, "event\n  detail"));
        const char *rec = find_message(&l, "event\n  detail");
        if (rec) {
            CHECK(it_json_true(rec, "joined"));
            CHECK(it_json_true(rec, "reassembled"));
        }
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A time read out of a line is believed from a day before when the runtime
 * says the line was written to five minutes after, and only then. "t": 3 is
 * the third second of 1970 to the parser, a date four days on is nobody's
 * write time: both records carry the runtime's stamp instead, the member goes
 * back on them as the field it was, and they are counted, as are twenty-five
 * hours on and an hour and eleven minutes on -- the second is a zone written
 * wrong, which Loki would refuse as too new. A minute on and twenty-three and
 * a half hours back are inside the window and are the records' times. */
static void scenario_json_an_implausible_time_is_not_believed(void)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "svc", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"t\":3,\"msg\":\"epoch\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"time\":\"2026-08-21T10:11:12Z\",\"msg\":\"near\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"ts\":\"2026-08-25T09:00:00Z\",\"msg\":\"days\"}");
    it_append_cri(log, TS, "stdout", "F",
                  "{\"time\":\"2026-08-20T09:30:00Z\",\"msg\":\"yesterday\"}");
    it_append_cri(log, TS, "stdout", "F",
                  "{\"time\":\"2026-08-22T10:00:00Z\",\"msg\":\"tomorrow\"}");
    it_append_cri(log, TS, "stdout", "F",
                  "{\"time\":\"2026-08-21T09:01:00Z\",\"msg\":\"a minute on\"}");

    if (expect_lines(&e, 6, 5000)) {
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 6);
        static const struct {
            const char *msg, *ts, *field;
        } want[] = {
            { "epoch", "2026-08-21T09:00:00", "\"t\":\"3\"" },
            { "near", "2026-08-21T09:00:00", "\"time\":\"2026-08-21T10:11:12Z\"" },
            { "days", "2026-08-21T09:00:00", "\"ts\":\"2026-08-25T09:00:00Z\"" },
            { "yesterday", "2026-08-20T09:30:00", nullptr },
            { "tomorrow", "2026-08-21T09:00:00", "\"time\":\"2026-08-22T10:00:00Z\"" },
            { "a minute on", "2026-08-21T09:01:00", nullptr },
        };
        for (size_t i = 0; i < _Countof(want); i++) {
            const char *rec = find_message(&l, want[i].msg);
            CHECK(rec != nullptr);
            if (!rec)
                continue;
            char *ts = it_json_str(rec, "ts");
            CHECK(ts != nullptr && strncmp(ts, want[i].ts, 19) == 0);
            if (ts && strncmp(ts, want[i].ts, 19) != 0)
                test_failf(__FILE__, __LINE__, "%s: ts %s, want %s", want[i].msg, ts, want[i].ts);
            free(ts);
            if (want[i].field)
                CHECK(strstr(rec, want[i].field) != nullptr);
            else
                CHECK(strstr(rec, "\"fields\"") == nullptr);
        }
        it_free_lines(&l);
    }
    unsigned long long restamped = 0;
    CHECK(it_metric(e.port, "logagent_records_restamped_total", &restamped));
    CHECK_U64(restamped, 4);

    env_stop(&e);
    free(log);
    env_done(&e);
}

static void scenario_json_lifting(void)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "svc", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    env_start_config(&e);

    /* The CRI timestamp says 09:00:00; the payload says 08:58:12, when it was
     * written, and wins. */
    it_append_cri(log, TS, "stdout", "F",
                  "{\"time\":\"2026-08-21T08:58:12Z\",\"level\":\"error\",\"msg\":\"disk full\","
                  "\"disk\":\"/dev/sda\",\"pct\":97}");
    it_append_cri(log, TS, "stdout", "F", "not json at all");

    if (expect_lines(&e, 2, 5000)) {
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);

        const char *rec = find_message(&l, "disk full");
        CHECK(rec != nullptr);
        if (rec) {
            char *sev = it_json_str(rec, "severity");
            CHECK_STR(sev, "ERROR");
            free(sev);

            char *ts = it_json_str(rec, "ts");
            CHECK(ts != nullptr);
            if (ts)
                CHECK(strncmp(ts, "2026-08-21T08:58:12", 19) == 0);
            free(ts);

            CHECK(strstr(rec, "\"disk\":\"/dev/sda\"") != nullptr);
            CHECK(strstr(rec, "\"pct\":\"97\"") != nullptr);
        }

        /* A line that is not JSON keeps its text, its CRI timestamp, and has
         * no severity at all -- guessing one would be worse than none. */
        const char *plain = find_message(&l, "not json at all");
        CHECK(plain != nullptr);
        if (plain) {
            CHECK(strstr(plain, "\"severity\"") == nullptr);
            char *ts = it_json_str(plain, "ts");
            if (ts)
                CHECK(strncmp(ts, "2026-08-21T09:00:00", 19) == 0);
            free(ts);
        }

        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* SIGHUP swaps the routing rules without losing file positions. */
static void scenario_reload_changes_routing(void)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "svc", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "before-reload");
    if (!expect_lines(&e, 1, 5000)) {
        env_stop(&e);
        free(log);
        env_done(&e);
        return;
    }

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: { container: app }, action: drop }\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    it_signal(&e.proc, SIGHUP);
    it_sleep_ms(500);

    it_append_cri(log, TS, "stdout", "F", "after-reload");
    it_wait_settled(e.out, 600, 4000);

    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 1);
    CHECK(has_message(&l, "before-reload"));
    CHECK(!has_message(&l, "after-reload"));
    it_free_lines(&l);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* The value of one "Name:\tvalue" line of /proc/<pid>/status, or -1. */
static long proc_status_field(pid_t pid, const char *name)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    char *text = it_read_file(path);
    if (!text)
        return -1;
    long        v = -1;
    const char *at;
    size_t      n = strlen(name);
    for (at = text; (at = strstr(at, name)) != nullptr; at += n) {
        if ((at == text || at[-1] == '\n') && at[n] == ':') {
            v = strtol(at + n + 1, nullptr, 10);
            break;
        }
    }
    free(text);
    return v;
}

/* The sandbox, laid out the way a DaemonSet mounts things: the logs, the
 * position file and the configuration each in a directory of its own. What
 * the agent does after startup -- read new lines, write positions, reload,
 * report its memory -- has to keep working with only the policy's paths
 * reachable, and the process has to be in both layers. */
static void scenario_sandbox_in_force(void)
{
    env e;
    env_init(&e);
    char state[320];
    snprintf(state, sizeof(state), "%s/state", e.root);
    it_mkdirs(state);
    snprintf(e.positions, sizeof(e.positions), "%s/positions", state);
    char *log = it_make_container_dir(e.root, "prod", "svc", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "checkpoint: { interval: 200ms }\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    const char *level = g_agent_level;
    g_agent_level     = "info";
    env_start_config(&e);
    g_agent_level = level;

    /* The builder this runs in offers both layers; a kernel without
     * Landlock still gets the filter. */
    bool landlock = syscall(444 /* landlock_create_ruleset */, nullptr, 0, 1u) > 0;
    CHECK(agent_logged(&e, "sandbox: ", 3000));
    char *said = it_read_file(e.errlog);
    CHECK(said && strstr(said, landlock ? "sandbox: landlock:v" : "sandbox: seccomp"));
    CHECK(said && strstr(said, landlock ? "+seccomp" : "sandbox: seccomp"));
    free(said);
    CHECK(proc_status_field(e.proc.pid, "NoNewPrivs") == 1);
    CHECK(proc_status_field(e.proc.pid, "Seccomp") == 2);

    it_append_cri(log, TS, "stdout", "F", "before-reload");
    bool ok = expect_lines(&e, 1, 5000);

    /* Positions are written beside the position file, and only there. */
    it_sleep_ms(500);
    CHECK(it_file_size(e.positions) > 0);

    /* Memory is still reported: the pseudo-files are held, not reopened. */
    unsigned long long rss = 0;
    CHECK(it_metric(e.port, "logagent_resident_memory_bytes", &rss));
    CHECK(rss > 0);

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "checkpoint: { interval: 200ms }\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: { container: app }, action: drop }\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    it_signal(&e.proc, SIGHUP);
    CHECK(agent_logged(&e, "configuration reloaded", 3000));
    it_append_cri(log, TS, "stdout", "F", "after-reload");
    it_wait_settled(e.out, 600, 4000);

    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 1);
    CHECK(has_message(&l, "before-reload"));
    CHECK(!has_message(&l, "after-reload"));
    it_free_lines(&l);

    env_stop(&e);

    /* Nothing the policy refused along the way, the final positions
     * included. Only what the agent said once the sandbox was in force
     * counts: before it, the instruction counter is probed, and under a
     * container runtime's default seccomp profile -- Docker's, podman's,
     * containerd's RuntimeDefault -- that probe is answered "Operation not
     * permitted", which is the runtime's refusal and not this policy's. */
    said = it_read_file(e.errlog);
    const char *since = said ? strstr(said, landlock ? "sandbox: landlock:v" : "sandbox: seccomp")
                             : nullptr;
    CHECK(since && !strstr(since, "Permission denied"));
    CHECK(since && !strstr(since, "Operation not permitted"));
    free(said);
    if (!ok)
        show_agent_log(&e);
    free(log);
    env_done(&e);
}

/* The positions are kept in the directory of checkpoint.path, so an agent
 * without a directory it can write in there stops before anything else, in
 * one line naming the directory, why it cannot be used, and what it is for:
 * not after a failed write, and not with the sandbox refusing a path that
 * is not there. Whether such a directory exists is a property of the node,
 * not of the configuration, which the check (-t) still accepts. */
static void scenario_no_directory_for_the_positions(void)
{
    env e;
    env_init(&e);
    char file[320];
    snprintf(file, sizeof(file), "%s/a-file", e.root);
    CHECK(it_write_file(file, "") == 0);
    char locked[320];
    snprintf(locked, sizeof(locked), "%s/locked", e.root);
    it_mkdirs(locked);
    CHECK(chmod(locked, 0o500) == 0);

    /* Root may write in a directory whatever its mode says. */
    const char *cases[][2] = {
        { "missing", "No such file or directory" },
        { "a-file", "Not a directory" },
        { "locked", "Permission denied" },
    };
    size_t n = geteuid() == 0 ? 2 : 3;
    for (size_t i = 0; i < n; i++) {
        char dir[320], positions[352];
        snprintf(dir, sizeof(dir), "%s/%s", e.root, cases[i][0]);
        snprintf(positions, sizeof(positions), "%s/positions", dir);
        env_config(&e,
                   "checkpoint: { path: %s }\n"
                   "sinks:\n"
                   "  - { name: file, type: stdout, path: %s }\n"
                   "routes:\n"
                   "  - { match: {}, sinks: [file] }\n",
                   positions, e.out);
        snprintf(e.errlog, sizeof(e.errlog), "%s/agent-%zu.err", e.root, i);
        e.port = next_port();
        snprintf(e.addr, sizeof(e.addr), "127.0.0.1:%d", e.port);
        char *const argv[] = {
            (char *)g_binary, (char *)"-c", e.config, (char *)"-d", e.pods,
            (char *)"-a",     e.addr,       nullptr,
        };
        CHECK(it_spawn(&e.proc, argv, e.errlog) == 0);
        int rc = it_wait(&e.proc, 5000);
        if (rc < 0)
            it_kill(&e.proc);
        CHECK(rc == 1);

        char want[1024];
        snprintf(want, sizeof(want),
                 "checkpoint: %s: %s; checkpoint.path %s needs a directory the agent can "
                 "write in",
                 dir, cases[i][1], positions);
        char *said = it_read_file(e.errlog);
        if (!said || !strstr(said, want))
            fprintf(stderr, "    wanted: %s\n    agent said:\n%s\n", want, said ? said : "");
        CHECK(said && strstr(said, want));
        CHECK(said && !strstr(said, "cannot write"));
        CHECK(said && !strstr(said, "sandbox:"));
        free(said);

        char *const check_argv[] = { (char *)g_binary, (char *)"-t", (char *)"-c", e.config,
                                     nullptr };
        it_proc     checker;
        CHECK(it_spawn(&checker, check_argv, e.errlog) == 0);
        CHECK(it_wait(&checker, 5000) == 0);
        it_kill(&checker);
    }
    CHECK(chmod(locked, 0o700) == 0);
    env_done(&e);
}

/* A broken configuration must never take a running agent down with it. */
static void scenario_reload_rejects_bad_config(void)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "svc", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "one");
    expect_lines(&e, 1, 5000);

    /* Not valid YAML, and it names a setting that does not exist. */
    env_config(&e, "input:\n\tpods_dir: /nope\nnonsense: true\n");
    it_signal(&e.proc, SIGHUP);
    it_sleep_ms(500);

    it_append_cri(log, TS, "stdout", "F", "two");
    if (expect_lines(&e, 2, 5000)) {
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "one"));
        CHECK(has_message(&l, "two"));
        it_free_lines(&l);
    }

    /* Changes a reload cannot apply are refused the same way. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  read_chunk: 128KB\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    it_signal(&e.proc, SIGHUP);
    it_sleep_ms(500);

    it_append_cri(log, TS, "stdout", "F", "three");
    if (expect_lines(&e, 3, 5000)) {
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "three"));
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A sink pointed at a file inside the log tree must not tail its own output.
 * Without the guard this is not duplicate data, it is an unbounded loop: every
 * record written becomes a line to read becomes another record. */
static void scenario_does_not_tail_its_own_output(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "svc", UID_A, "app", "0.log");
    /* The output file is itself a plausible container log inside the tree. */
    char *self = it_make_container_dir(e.root, "prod", "agent", UID_B, "logagent", "0.log");
    snprintf(e.out, sizeof(e.out), "%s", self);

    env_start(&e, "beginning");

    it_append_cri(log, TS, "stdout", "F", "real-1");
    it_append_cri(log, TS, "stdout", "F", "real-2");
    it_append_cri(log, TS, "stdout", "F", "real-3");

    if (expect_lines(&e, 3, 5000)) {
        /* Give any feedback loop plenty of time to run away. */
        it_wait_settled(e.out, 1000, 5000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 3);
        CHECK_U64(count_message(&l, "real-1"), 1);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    free(self);
    env_done(&e);
}

/* -c on a file that does not parse must fail loudly at startup rather than
 * silently running on defaults. */
static void scenario_bad_config_refuses_to_start(void)
{
    env e;
    env_init(&e);

    env_config(&e, "routes:\n  - { match: {}, sinks: [ghost] }\n");

    e.port = next_port();
    snprintf(e.addr, sizeof(e.addr), "127.0.0.1:%d", e.port);
    char *const argv[] = {
        (char *)g_binary, (char *)"-c", e.config, (char *)"-d", e.pods,
        (char *)"-p",     e.positions,  (char *)"-a", e.addr,  nullptr,
    };
    CHECK(it_spawn(&e.proc, argv, e.errlog) == 0);
    CHECK(it_wait(&e.proc, 5000) == 1);

    it_lines l    = it_read_lines(e.errlog);
    bool     said = false;
    for (size_t i = 0; i < l.count; i++)
        if (strstr(l.line[i], "ghost"))
            said = true;
    CHECK(said);
    it_free_lines(&l);

    /* And the same file fails the -t check with a non-zero status. */
    char *const check_argv[] = { (char *)g_binary, (char *)"-t", (char *)"-c", e.config, nullptr };
    it_proc     checker;
    CHECK(it_spawn(&checker, check_argv, e.errlog) == 0);
    CHECK(it_wait(&checker, 5000) == 1);
    it_kill(&checker);

    env_done(&e);
}


/* A filter that asks about a pod label cannot be answered until the apiserver
 * watch exists. The file is therefore set aside rather than guessed at -- and
 * the agent says so, because a filter that silently collects nothing is the
 * kind of thing people spend an afternoon on. */
static void scenario_metadata_filter_defers(void)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "svc", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  include:\n"
               "    - { label: \"logging=enabled\" }\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "should not be collected yet");
    it_sleep_ms(1200);

    CHECK_U64(it_count_lines(e.out), 0);

    /* The metric that explains why, and a warning that says it in words. */
    it_lines l    = it_read_lines(e.errlog);
    bool     said = false;
    for (size_t i = 0; i < l.count; i++)
        if (strstr(l.line[i], "labels or annotations"))
            said = true;
    CHECK(said);
    it_free_lines(&l);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* -t on a configuration that is fine reports so and exits zero. */
static void scenario_config_check_accepts_good_config(void)
{
    env e;
    env_init(&e);

    env_config(&e,
               "input:\n"
               "  exclude:\n"
               "    - { container: istio-proxy }\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: { namespace: kube-system }, action: drop }\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);

    char *const argv[] = { (char *)g_binary, (char *)"-t", (char *)"-c", e.config, nullptr };
    it_proc     checker;
    CHECK(it_spawn(&checker, argv, e.errlog) == 0);
    CHECK(it_wait(&checker, 5000) == 0);
    it_kill(&checker);

    env_done(&e);
}


/* ------------------------------------------------------------ the Loki sink --
 *
 * These drive the sink against a stub server rather than a real Loki, because
 * what is under test is what the agent does when the far end misbehaves --
 * says 503, says 400, or accepts the request and goes silent. A real server
 * will not do any of those on request. What a real server *is* needed for is
 * the wire format, and that is scripts/loki-check.sh.
 */

static void loki_config(env *e, int stub_port, const char *extra)
{
    env_config(e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_timeout: 100ms\n"
               "%s"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               stub_port, extra);
}

static void write_lines(const char *log, int n, const char *msg)
{
    for (int i = 0; i < n; i++)
        it_append_cri(log, TS, "stdout", "F", msg);
}

/* The same lines in one write, for a load that has to arrive as one while
 * the agent is reading. Line by line, the writer is this harness, slowed by
 * a sanitizer and the rest of the suite beside it, and the agent keeps up
 * with what trickles in on fewer lanes than the load would need. And for a
 * scenario that counts the requests its lines make: written one by one, a
 * pause in the writer longer than the batch timeout ships them in two. */
static void write_lines_stamped(const char *log, const char *ts, int n, const char *msg)
{
    int len = snprintf(nullptr, 0, "%s stdout F %s\n", ts, msg);
    CHECK(len > 0 && n > 0);
    if (len <= 0 || n <= 0)
        return;
    size_t size = (size_t)len * (size_t)n;
    char  *all  = malloc(size + 1);
    CHECK(all != nullptr);
    if (!all)
        return;
    snprintf(all, (size_t)len + 1, "%s stdout F %s\n", ts, msg);
    for (int i = 1; i < n; i++)
        memcpy(all + (size_t)i * (size_t)len, all, (size_t)len);
    CHECK(it_append(log, all, size) == 0);
    free(all);
}

static void write_lines_at_once(const char *log, int n, const char *msg)
{
    write_lines_stamped(log, TS, n, msg);
}

/* A CRI line of any length; it_append_cri() stops at 64 KB. */
static void append_long_cri(const char *path, const char *msg, size_t len)
{
    static const char head[] = TS " stdout F ";
    size_t            hlen   = sizeof(head) - 1;
    char             *line   = malloc(hlen + len + 1);
    CHECK(line != nullptr);
    if (!line)
        return;
    memcpy(line, head, hlen);
    memcpy(line + hlen, msg, len);
    line[hlen + len] = '\n';
    CHECK(it_append(path, line, hlen + len + 1) == 0);
    free(line);
}

static size_t times_in(const char *hay, const char *needle)
{
    size_t n = 0, step = strlen(needle);
    for (const char *at = hay; (at = strstr(at, needle)) != nullptr; at += step)
        n++;
    return n;
}

/* How many lines of the agent's log say this. */
static size_t lines_saying(const env *e, const char *what)
{
    it_lines l = it_read_lines(e->errlog);
    size_t   n = 0;
    for (size_t i = 0; i < l.count; i++)
        n += strstr(l.line[i], what) != nullptr;
    it_free_lines(&l);
    return n;
}

/* Waits for the agent to say something, reading only its log: a scenario
 * about what the agent does with nobody asking must not ask. */
static bool wait_said(const env *e, const char *what, int timeout_ms)
{
    for (int waited = 0;; waited += 50) {
        if (lines_saying(e, what) > 0)
            return true;
        if (waited >= timeout_ms)
            return false;
        it_sleep_ms(50);
    }
}

static bool agent_said(const env *e, const char *one, const char *other)
{
    it_lines l    = it_read_lines(e->errlog);
    bool     said = false;
    for (size_t i = 0; i < l.count; i++)
        said |= strstr(l.line[i], one) != nullptr && strstr(l.line[i], other) != nullptr;
    it_free_lines(&l);
    return said;
}

/* n lines of `len` bytes that do not compress: each is a fresh run of a
 * generator over the printable alphabet, so a push of them weighs on the
 * wire about what it weighs decoded -- which is what a stub that judges a
 * request by its Content-Length needs in order to stand in for a Loki that
 * judges the decoded message. */
static void write_noisy_lines(const char *log, int n, size_t len)
{
    static char     line[65536];
    static uint32_t x = 0x9e3779b9u;
    if (len >= sizeof(line))
        len = sizeof(line) - 1;
    for (int i = 0; i < n; i++) {
        for (size_t k = 0; k < len; k++) {
            x       = x * 1103515245u + 12345u;
            line[k] = (char)('!' + (x >> 16) % 90u);
        }
        line[len] = '\0';
        it_append_cri(log, TS, "stdout", "F", line);
    }
}

/* A file the way a mounted Secret arrives: written whole, replaced in place. */
static void write_secret(const char *path, const char *text)
{
    CHECK(it_write_file(path, text) == 0);
}

/* The happy path through the real sink: records leave the queue, get batched,
 * encoded, posted, and are only counted as sent once the server has said so. */
static void scenario_loki_delivers(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "");
    env_start_config(&e);

    write_lines(log, 5, "hello from the loki sink");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 5, 5000));
    CHECK(it_stub_requests(&stub) >= 1);
    CHECK(it_stub_body_bytes(&stub) > 0);

    /* The printf|nc diagnostic shape the telemetry server documents. */
    int   status = 0;
    char *resp   = it_http_raw(e.port, "GET /healthz\n\n", 14, &status);
    CHECK_U64(status, 200);
    free(resp);

    unsigned long long dropped = 0;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A server closes a kept connection once it has been idle long enough --
 * nginx after 75 s, a cloud load balancer after 60 -- and the agent's next
 * request can cross the close on the wire: it goes out on a connection the
 * server has let go of, and the connection ends before any answer. That is
 * not the destination failing, and the request goes again at once on a
 * fresh connection, with nothing counted as an error and no backoff waited
 * out. Counted as a failure, a quiet spell ended in a false error and a push
 * held back for the first retry's wait. */
static void scenario_loki_resends_at_once_when_a_kept_connection_was_closed(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    it_stub_drop_kept(&stub, 1);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "");
    env_start_config(&e);

    write_lines(log, 2, "first, on a new connection");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 2, 5000));
    CHECK_U64(it_stub_connections(&stub), 1);

    write_lines(log, 2, "second, on the kept one");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 4, 5000));
    CHECK_U64(it_stub_kept_dropped(&stub), 1);
    CHECK_U64(it_stub_connections(&stub), 2);
    unsigned long long errors = 99, retries = 99;
    CHECK(it_metric(e.port, "logagent_sink_errors_total{sink=\"loki\"}", &errors));
    CHECK_U64(errors, 0);
    CHECK(it_metric(e.port, "logagent_loki_retries_total{sink=\"loki\"}", &retries));
    CHECK_U64(retries, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* Whether the resolver gives localhost as ::1 and then 127.0.0.1, as glibc
 * and musl do where IPv6 is configured: the case where a server listening on
 * IPv4 alone refuses the first address a name has. */
static bool localhost_is_v6_first(void)
{
    struct addrinfo hints = { .ai_family   = AF_UNSPEC,
                              .ai_socktype = SOCK_STREAM,
                              .ai_protocol = IPPROTO_TCP,
                              .ai_flags    = AI_ADDRCONFIG };
    struct addrinfo *res  = nullptr;
    if (getaddrinfo("localhost", "80", &hints, &res) != 0 || !res)
        return false;
    bool yes = res->ai_family == AF_INET6 && res->ai_next && res->ai_next->ai_family == AF_INET;
    freeaddrinfo(res);
    return yes;
}

/* A name has every address the resolver gives it, and a connection refused at
 * one goes on to the next in the same attempt. localhost is ::1 and then
 * 127.0.0.1, and the stub listens on IPv4 alone, which is any server bound to
 * 0.0.0.0: asked of the first address only, a sink at localhost connected to
 * nothing for as long as the agent ran -- the answer was remembered for a
 * minute, and asked again, put ::1 first again. Where the resolver gives
 * localhost one address there is nothing to move on to, and this shows only
 * delivery. */
static void scenario_loki_reaches_a_name_past_an_address_that_refuses(void)
{
    env e;
    env_init(&e);
    if (!localhost_is_v6_first())
        fprintf(stderr, "    (localhost is not ::1 then 127.0.0.1 here: delivery only)\n");

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://localhost:%d/loki/api/v1/push\"\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);
    write_lines(log, 5, "to a name with two addresses");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 5, 8000));
    unsigned long long errors = 0;
    CHECK(it_metric(e.port, "logagent_sink_errors_total{sink=\"loki\"}", &errors));
    CHECK_U64(errors, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* An interim response is not the answer. A middlebox that says 100 Continue
 * before the real 204 must not turn one delivery into a retry loop or a
 * duplicate. */
static void scenario_loki_interim_response(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, IT_STUB_INTERIM));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "");
    env_start_config(&e);

    write_lines_at_once(log, 5, "delivered once through the interim response");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 5, 8000));

    unsigned long long dropped = 0, retries = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped);
    it_metric(e.port, "logagent_loki_retries_total{sink=\"loki\"}", &retries);
    CHECK_U64(dropped, 0);
    CHECK_U64(retries, 0);
    CHECK_U64(it_stub_requests(&stub), 1); /* one push, one answer, no echo */

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* The server refuses the upload from its headers alone and never reads the
 * body. Its verdict still counts: the batch is dropped as permanent rather
 * than retried against a peer that will never listen, and the next batch
 * ships as soon as the server relents. */
static void scenario_loki_early_rejection(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, IT_STUB_EARLY));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "");
    env_start_config(&e);

    write_lines(log, 3, "refused before the body was read");

    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", 3, 8000));
    unsigned long long sent = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", &sent);
    CHECK_U64(sent, 0);

    it_stub_respond(&stub, 204);
    write_lines(log, 2, "and the next batch goes through");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 2, 8000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* 503 is the server saying "not now". The batch is kept, retried with
 * backoff, and delivered when the server comes back -- nothing is dropped and
 * nothing is duplicated into the counter. */
static void scenario_loki_retries_5xx(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 503));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "");
    env_start_config(&e);

    write_lines(log, 3, "this has to survive a 503");

    /* Wait for the retry rather than for a length of time: the point of the
     * case is that a second attempt happens, and polling for it says so a
     * second sooner than a sleep picked to be safely longer than the backoff.
     * This case is on the critical path of the whole suite.
     *
     * The stub's request count, not the retries metric: the metric is bumped
     * when a retry is scheduled, and waiting on it lets the assertions below
     * run before the request it counts has arrived. */
    CHECK(it_stub_wait_requests(&stub, 2, 5000));

    unsigned long long sent = 0, dropped = 0, retries = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", &sent);
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped);
    it_metric(e.port, "logagent_loki_retries_total{sink=\"loki\"}", &retries);

    CHECK_U64(sent, 0);    /* nothing may be reported as delivered */
    CHECK_U64(dropped, 0); /* and nothing may be thrown away */
    CHECK(retries >= 1);
    CHECK(it_stub_requests(&stub) >= 2); /* it really did try again */

    it_stub_respond(&stub, 204);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 3, 15000));

    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* 400 is the server saying "never". Retrying would fail identically forever
 * and block everything behind it, so the batch is dropped and counted -- and
 * the agent carries on with the next one, saying so once a minute however
 * many there are. */
static void scenario_loki_drops_4xx(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 400));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "    batch_entries: 5\n");
    env_start_config(&e);

    write_lines(log, 3, "this one is unacceptable");
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", 3, 5000));
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\",reason=\"rejected\"}", 3,
                         5000));

    unsigned long long sent = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", &sent);
    CHECK_U64(sent, 0);

    /* A backlog Loki will not take is refused a push at a time, and said
     * once: one line for the minute, not one for every push. */
    write_lines(log, 60, "so is this backlog");
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\",reason=\"rejected\"}",
                         63, 10000));
    CHECK_U64(lines_saying(&e, "Loki refused some or all"), 1);

    /* Still alive, still reading, and the next batch goes through. */
    it_stub_respond(&stub, 204);
    write_lines(log, 2, "this one is fine");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 2, 5000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* Loki's 400s say which refusal they are, and the agent's line says what to
 * change: "timestamp too new" is a clock that is ahead, or logs that carry
 * future timestamps, not anything about the batch. */
static void scenario_loki_says_what_a_refusal_means(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 400));
    it_stub_set_reply(&stub, "entry for stream '{app=\"api\"}' has timestamp too new: "
                             "2027-01-01T00:00:00Z");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "    batch_entries: 5\n");
    env_start_config(&e);

    write_lines(log, 1, "from a node whose clock runs ahead");
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\",reason=\"rejected\"}", 1,
                         5000));
    CHECK(agent_said(&e, "Loki refused", "this node's clock is ahead of Loki's"));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A sink that says nothing holds a file the kubelet has deleted for as long
 * as it says nothing, and the file keeps its bytes on the node's disk. Past
 * input.max_deleted_bytes the agent lets it go: the bytes it had not read
 * are counted, the gauge of what is held falls back, and it says so -- on
 * its own clock, the checkpoint's, with nothing reading its metrics: the
 * outage that fills a disk can take the scraper with it. */
static void scenario_a_deleted_file_past_the_budget_is_let_go(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, IT_STUB_HANG));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char  line[1024];
    memset(line, 'y', sizeof(line) - 1);
    line[sizeof(line) - 1] = '\0';
    write_lines(log, 200, line);
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 200ms\n"
               "  max_deleted_bytes: 64KB\n"
               "checkpoint: { interval: 500ms }\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    queue_records: 16\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_backpressure_total{reason=\"sink_queue_full\"}", 1,
                         10000));

    char rotated[600];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", log);
    CHECK(rename(log, rotated) == 0);
    CHECK(unlink(rotated) == 0);

    CHECK(wait_said(&e, "deleted with", 5000));
    CHECK(it_wait_metric(e.port, "logagent_deleted_bytes_abandoned_total", 64 * 1024, 10000));
    CHECK(it_wait_metric_below(e.port, "logagent_deleted_bytes_held", 1, 5000));
    CHECK_U64(lines_saying(&e, "deleted with"), 1);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* The backpressure story end to end: a sink that accepts the request and then
 * says nothing at all. The queue fills, the pipeline starts refusing, the
 * tailer stops reading, and memory stops growing -- the unread bytes stay in
 * the file, which is the one buffer on the node that is already sized and
 * already rotated. When a server comes back, everything arrives. */
static void scenario_loki_backpressure(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, IT_STUB_HANG));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port,
                "    queue_records: 16\n"
                "    batch_entries: 8\n");
    env_start_config(&e);

    write_lines(log, 300, "a line that has nowhere to go just yet");

    CHECK(it_wait_metric(e.port, "logagent_backpressure_total{reason=\"sink_queue_full\"}", 1, 8000));

    /* The queue is bounded, so the records held in memory are too: far fewer
     * than were written, however many are waiting on disk. */
    unsigned long long live = 0, dropped = 0;
    CHECK(it_metric(e.port, "logagent_records_live", &live));
    CHECK(live <= 64);
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped));
    CHECK_U64(dropped, 0);

    /* Bring a server back. Killing the stub resets the connection under the
     * in-flight request, which is exactly what a restarted Loki looks like. */
    it_stub_stop(&stub);
    it_stub stub2;
    CHECK(it_stub_start(&stub2, port, e.root, 204));

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 300, 30000));
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub2);
    free(log);
    env_done(&e);
}


/* A batch that can never fill must not wait out its timeout.
 *
 * Only so many records can be in flight at once -- inflight_per_file slots per
 * file -- so a batch_entries above that number is unreachable by definition.
 * Waiting for it anyway means one push per batch_timeout however much data is
 * queued, which measured 44x slower than it should be before the pipeline
 * started telling the sinks when it had stopped reading.
 *
 * The timeout here is twenty seconds and the test expects delivery in three.
 */
static void scenario_loki_flushes_when_stalled(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  inflight_per_file: 64\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_entries: 5000\n"
               "    batch_timeout: 20s\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    write_lines(log, 500, "a batch of five thousand will never happen here");

    /* Six batches of 64 inside three seconds. Without the stall signal the
     * first batch alone would still be waiting when this expires.
     *
     * Not all 500: once the file is exhausted nothing refuses anything, so the
     * last partial batch does wait out its timeout. That is what a batch
     * timeout is for, and twenty seconds of it is what this configuration
     * asked for. */
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 384, 3000));

    /* Which necessarily took several pushes, since only 64 can be outstanding. */
    unsigned long long pushes = 0;
    CHECK(it_metric(e.port, "logagent_loki_pushes_total{sink=\"loki\"}", &pushes));
    CHECK(pushes >= 5);

    /* And the agent said so when it started: a batch one container can never
     * fill is allowed, and is not what anybody meant. */
    it_lines said = it_read_lines(e.errlog);
    bool     warned = false;
    for (size_t i = 0; i < said.count; i++)
        if (strstr(said.line[i], "inflight_per_file is 64") &&
            strstr(said.line[i], "batch_entries is 5000"))
            warned = true;
    CHECK(warned);
    it_free_lines(&said);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}



/* --------------------------------------------------------- elasticsearch -- */

/* The stub answers every bulk request the way a healthy Elasticsearch does.
 * It has to be told to: the default reply is a plain-text placeholder, and a
 * bulk response that cannot be parsed is one the sink will not settle records
 * from -- which is the correct behaviour and a hung test. */
static void es_stub_start(it_stub *s, int port, const env *e, int status)
{
    CHECK(it_stub_start(s, port, e->root, status));
    it_stub_set_reply(s, "{\"took\":3,\"errors\":false}");
}

/* The index and the batching are part of `extra` rather than fixed here: a
 * YAML map cannot carry the same key twice, and the cases below disagree about
 * both. ES_DEFAULTS is what a case says when it has no opinion. */
/* A batch cut by its count rather than its timer, for a case that reads
 * records it wrote one at a time out of a single request: with a short timer
 * a slow runner reads the first before the rest are written, and sends it on
 * its own. */
#define BATCH_OF(n) "    batch_entries: " #n "\n    batch_timeout: 30s\n"

#define ES_DEFAULTS "    index: logs-k8s\n    batch_timeout: 100ms\n"

static void es_config(env *e, int stub_port, const char *extra)
{
    env_config(e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: es\n"
               "    type: elasticsearch\n"
               "    url: \"http://127.0.0.1:%d\"\n"
               "%s"
               "routes:\n"
               "  - { match: {}, sinks: [es] }\n",
               stub_port, extra);
}

/* gzip on the bulk request.
 *
 * Off by default on this sink -- see the note in sink_es_new -- so what is
 * asserted is that asking for it changes the wire and nothing else: the header
 * says gzip, the body really is a gzip member, and inflating it gives back the
 * same NDJSON the uncompressed path would have sent. */
static void scenario_es_gzip(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS "    compression: gzip\n");
    env_start_config(&e);

    /* In one write, so that one read takes them into one batch: a line at a
     * time, a slow runner can read the first before the rest are there and
     * the timer sends it alone, and the last request is not all of them. */
    write_lines_at_once(log, 5, "compress this document");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 5, 10000));

    char enc[64];
    CHECK(it_stub_last_header(&stub, "Content-Encoding", enc, sizeof(enc)));
    CHECK_STR(enc, "gzip");
    char ctype[64];
    CHECK(it_stub_last_header(&stub, "Content-Type", ctype, sizeof(ctype)));
    CHECK_STR(ctype, "application/x-ndjson");

    static char raw[256 * 1024];
    size_t      n = it_stub_last_body(&stub, raw, sizeof(raw));
    CHECK(n > 0);
    CHECK(n > 2 && (unsigned char)raw[0] == 0x1f && (unsigned char)raw[1] == 0x8b);

    /* Inflated with the decoder written from the RFC, then read as the NDJSON
     * it has to be: the sink is only right if both halves are. */
    buf out = BUF_INIT;
    CHECK(gzip_ref_uncompress(raw, n, &out));
    if (out.len) {
        CHECK(buf_putc(&out, '\0') == 0);
        CHECK(strstr(out.p, "compress this document") != nullptr);
        CHECK(strstr(out.p, "\"create\"") != nullptr);
        /* One action line and one document per record, so ten newlines. */
        unsigned lines = 0;
        for (size_t i = 0; i + 1 < out.len; i++)
            if (out.p[i] == '\n')
                lines++;
        CHECK_U64(lines, 10);
        /* And it really was smaller than what it stands for. */
        CHECK(n < out.len);
    }
    buf_free(&out);

    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* The happy path: records leave the queue, become NDJSON, and are only counted
 * as sent once the response has said which of them landed. */
static void scenario_es_delivers(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    write_lines(log, 5, "hello from the es sink");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 5, 5000));
    CHECK(it_stub_requests(&stub) >= 1);

    /* NDJSON, and said to be: Elasticsearch refuses a bulk body sent as
     * anything else, and it is the one header this sink cannot get wrong. */
    char ctype[64] = "";
    CHECK(it_stub_last_header(&stub, "Content-Type", ctype, sizeof(ctype)));
    CHECK_STR(ctype, "application/x-ndjson");
    /* Nothing configured a credential, so nothing should be claiming one. */
    char auth[64] = "";
    CHECK(!it_stub_last_header(&stub, "Authorization", auth, sizeof(auth)));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&stub, body, sizeof(body)) > 0);
    /* create, not index: it is the only action a data stream takes, and on a
     * plain index with no _id the two do the same thing. */
    CHECK(strstr(body, "{\"create\":{\"_index\":\"logs-k8s\",\"_id\":\"") != nullptr);
    /* Nobody told this agent its node's name, and the id names one all the
     * same: the host's own. */
    CHECK(strstr(body, "\"_id\":\"-") == nullptr);
    CHECK(strstr(body, "\"message\":\"hello from the es sink\"") != nullptr);
    /* The line's own time, to the nanosecond and the Z, and closed: it is
     * rendered straight into the document. */
    CHECK(strstr(body, ",\"@timestamp\":\"" TS "\",") != nullptr);

    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* The field names are ECS, because that is the whole reason to send to
 * Elasticsearch rather than anywhere else: Kibana's index templates and its
 * dashboards are written against these spellings and no others. */
static void scenario_es_ecs_fields(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    it_append_cri(log, TS, "stderr", "F",
                  "{\"level\":\"warn\",\"msg\":\"disk filling up\",\"free_pct\":7}");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&stub, body, sizeof(body)) > 0);

    CHECK(strstr(body, "\"@timestamp\":\"2026-") != nullptr);
    /* "warn" is what the application wrote; ECS spells the level in lower
     * case and calls that one warning. */
    CHECK(strstr(body, "\"log.level\":\"warning\"") != nullptr);
    CHECK(strstr(body, "\"stream\":\"stderr\"") != nullptr);
    CHECK(strstr(body, "\"kubernetes.namespace\":\"prod\"") != nullptr);
    CHECK(strstr(body, "\"kubernetes.pod.name\":\"api-0\"") != nullptr);
    CHECK(strstr(body, "\"kubernetes.container.name\":\"app\"") != nullptr);
    /* Both spellings of the container, because generic dashboards read the
     * short one and the Kubernetes ones read the other. */
    CHECK(strstr(body, "\"container.name\":\"app\"") != nullptr);
    CHECK(strstr(body, "\"message\":\"disk filling up\"") != nullptr);

    /* A lifted field nobody asked for by name goes under labels, and goes as
     * a string: the first document to carry a field decides its mapping for
     * the life of the index, and a number that arrives as text later is a
     * mapper_parsing_exception rather than a coercion. */
    CHECK(strstr(body, "\"labels.free_pct\":\"7\"") != nullptr);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* One request, two indices. The action line carries the name, so a template
 * that splits by namespace costs nothing on the wire -- which is the reason
 * this sink has no grouping pass and the Loki one does. */
static void scenario_es_index_template(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *a = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *b = it_make_container_dir(e.root, "demo", "web-0", UID_B, "web", "0.log");
    /* The batch goes when it is full and not before, so all four documents
     * are in one request and the assertion below is about one body. */
    es_config(&e, port,
              "    index: \"logs-k8s-%{namespace}\"\n"
              "    batch_entries: 4\n"
              "    batch_timeout: 30s\n");
    env_start_config(&e);

    write_lines(a, 2, "from prod");
    write_lines(b, 2, "from demo");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 4, 10000));
    CHECK_U64(it_stub_requests(&stub), 1);

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&stub, body, sizeof(body)) > 0);
    CHECK(strstr(body, "\"_index\":\"logs-k8s-prod\"") != nullptr);
    CHECK(strstr(body, "\"_index\":\"logs-k8s-demo\"") != nullptr);

    env_stop(&e);
    it_stub_stop(&stub);
    free(a);
    free(b);
    env_done(&e);
}

/* label_fields promotes a lifted field to the top level, where an index
 * template can give it a type. Everything else stays under labels. */
static void scenario_es_label_fields(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS "    label_fields: [response_code]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"served\",\"response_code\":\"503\",\"note\":\"kept\","
                  "\"absent\":null}");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&stub, body, sizeof(body)) > 0);
    CHECK(strstr(body, "\"response_code\":\"503\"") != nullptr);
    /* Promoted means promoted, not copied: one place to query it from. */
    CHECK(strstr(body, "\"labels.response_code\"") == nullptr);
    CHECK(strstr(body, "\"labels.note\":\"kept\"") != nullptr);

    /* Not lifted at all by default, so the document does not carry the name.
     * On a real access log that is fifty-three of eighty-nine fields. */
    CHECK(strstr(body, "\"labels.absent\"") == nullptr);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* THE scenario this sink exists for. _bulk answers 200 and then refuses part
 * of the batch with 429, which is Elasticsearch asking for less load rather
 * than an outage. What landed is settled; what was refused is held and sent
 * again -- alone. Retrying the whole batch would duplicate the two that
 * succeeded, and dropping it would lose the one that was only deferred. */
static void scenario_es_retries_only_the_rejected(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    /* Item order is request order -- the API guarantees it, and that
     * correspondence is what lets a response settle records one at a time. */
    it_stub_set_reply(&stub,
                      "{\"took\":4,\"errors\":true,\"items\":["
                      "{\"create\":{\"status\":201}},"
                      "{\"create\":{\"status\":429,\"error\":{\"type\":"
                      "\"es_rejected_execution_exception\"}}},"
                      "{\"create\":{\"status\":201}}]}");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    /* Three per batch and no timeout worth waiting for, so the first request
     * holds exactly the three documents the reply above describes. */
    es_config(&e, port,
              "    index: logs-k8s\n    batch_entries: 3\n    batch_timeout: 30s\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "alpha");
    it_append_cri(log, TS, "stdout", "F", "bravo");
    it_append_cri(log, TS, "stdout", "F", "charlie");

    CHECK(it_wait_metric(e.port, "logagent_es_items_rejected_total{sink=\"es\"}", 1, 10000));

    unsigned long long sent = 0, dropped = 0;
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", &sent));
    CHECK_U64(sent, 2);
    /* Refused for load is not lost. That distinction is the whole reason
     * these are two different counters. */
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    /* The server relents, and the one document it deferred goes again. */
    it_stub_set_reply(&stub, "{\"took\":1,\"errors\":false}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 3, 15000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&stub, body, sizeof(body)) > 0);
    CHECK(strstr(body, "bravo") != nullptr);
    CHECK(strstr(body, "alpha") == nullptr);
    CHECK(strstr(body, "charlie") == nullptr);

    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    /* And nothing is still being held. Settling a batch one document at a time
     * means releasing some references and keeping others, out of an array that
     * is compacted in place -- a slip either way is a record released twice or
     * one never released at all, and only the second of those is quiet. */
    CHECK(it_wait_metric_below(e.port, "logagent_records_live", 1, 5000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* How many documents in a captured _bulk body carry an id. */
static size_t es_id_count(const char *body)
{
    size_t n = 0;
    for (const char *at = body; (at = strstr(at, "\"_id\":\"")) != nullptr; at += 7)
        n++;
    return n;
}

/* The id of the document whose message is `message`: the one on the action
 * line just before it. Found by the record, not by its place in the request:
 * records of different files arrive in the order the agent read the files,
 * and that is the directory's order, which differs from one filesystem to
 * the next. Empty when there is no such document or it has no id. */
static void es_id_of(const char *body, const char *message, char out[160])
{
    out[0] = '\0';
    char needle[96];
    snprintf(needle, sizeof(needle), "\"message\":\"%s\"", message);
    const char *doc = strstr(body, needle);
    if (!doc)
        return;
    while (doc > body && doc[-1] != '\n')
        doc--;
    if (doc == body)
        return;
    const char *action = doc - 1;
    while (action > body && action[-1] != '\n')
        action--;
    const char *id = strstr(action, "\"_id\":\"");
    if (!id || id >= doc)
        return;
    id += 7;
    const char *end = strchr(id, '"');
    if (!end || end >= doc)
        return;
    snprintf(out, 160, "%.*s", (int)(end - id), id);
}

/* Every document says which document it is: an id made from where its record
 * is -- the node, the file, the offset -- so that the same record sent again
 * is the same document and not a second copy. A request whose answer never
 * arrives is the ordinary way that happens: the cluster indexed it, a proxy
 * answered 504, and the batch goes again. With ids of the cluster's own
 * choosing that is every document twice. */
static void scenario_es_documents_carry_their_own_id(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 504);

    char *log   = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *other = it_make_container_dir(e.root, "prod", "api-1", UID_B, "app", "0.log");
    es_config(&e, port, "    index: logs-k8s\n" BATCH_OF(3));
    setenv("NODE_NAME", "it-node", 1);
    env_start_config(&e);
    unsetenv("NODE_NAME");

    it_append_cri(log, TS, "stdout", "F", "alpha");
    it_append_cri(log, TS, "stdout", "F", "bravo");
    it_append_cri(other, TS, "stdout", "F", "charlie");
    CHECK(it_stub_wait_requests(&stub, 2, 15000));

    static const char *const records[3] = { "alpha", "bravo", "charlie" };
    static char              body[64 * 1024];
    char                     first[3][160], again[3][160];
    CHECK(it_stub_last_body(&stub, body, sizeof(body)) > 0);
    CHECK_U64(es_id_count(body), 3);
    for (int i = 0; i < 3; i++)
        es_id_of(body, records[i], first[i]);
    /* Three records, three ids, and each one names the node. */
    CHECK(strcmp(first[0], first[1]) != 0 && strcmp(first[0], first[2]) != 0 &&
          strcmp(first[1], first[2]) != 0);
    for (int i = 0; i < 3; i++)
        CHECK(strncmp(first[i], "it-node-", 8) == 0);
    /* And the file: its inode is in the id of each of its records, and in
     * no other's. */
    struct stat st_log, st_other;
    CHECK(stat(log, &st_log) == 0 && stat(other, &st_other) == 0);
    char of_log[40], of_other[40];
    snprintf(of_log, sizeof(of_log), "-%llx-", (unsigned long long)st_log.st_ino);
    snprintf(of_other, sizeof(of_other), "-%llx-", (unsigned long long)st_other.st_ino);
    CHECK(strstr(first[0], of_log) != nullptr && strstr(first[1], of_log) != nullptr);
    CHECK(strstr(first[2], of_other) != nullptr && strstr(first[2], of_log) == nullptr);

    /* Sent again, they are the same three. */
    unsigned before = it_stub_requests(&stub);
    it_stub_respond(&stub, 200);
    it_stub_set_reply(&stub, "{\"took\":1,\"errors\":false}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 3, 20000));
    CHECK(it_stub_requests(&stub) > before);
    CHECK(it_stub_last_body(&stub, body, sizeof(body)) > 0);
    CHECK_U64(es_id_count(body), 3);
    for (int i = 0; i < 3; i++) {
        es_id_of(body, records[i], again[i]);
        CHECK_STR(again[i], first[i]);
    }

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    free(other);
    env_done(&e);
}

/* And a cluster that would rather choose them is left to: document_ids: false
 * writes none. */
static void scenario_es_document_ids_can_be_turned_off(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);
    it_stub_set_reply(&stub, "{\"took\":1,\"errors\":false}");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS "    document_ids: false\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "alpha");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&stub, body, sizeof(body)) > 0);
    CHECK(strstr(body, "{\"create\":{\"_index\":\"logs-k8s\"}}\n") != nullptr);
    CHECK(strstr(body, "\"_id\"") == nullptr);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A document answered with a fault -- a node that left with the request in
 * its hands answers 500 for the ones it held -- is held and sent again, as
 * the same status for the whole request would be. Dropped on the spot, a
 * rolling restart of the cluster was a few documents lost at every node
 * that went. */
static void scenario_es_holds_a_document_refused_by_a_fault(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);
    it_stub_bulk_rule(&stub, 500, "node_disconnected_exception", "bravo");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "alpha");
    it_append_cri(log, TS, "stdout", "F", "bravo");
    it_append_cri(log, TS, "stdout", "F", "charlie");

    CHECK(it_wait_metric(e.port, "logagent_es_items_rejected_total{sink=\"es\"}", 1, 10000));
    unsigned long long sent = 0, dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", &sent));
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped));
    CHECK_U64(sent, 2);
    CHECK_U64(dropped, 0);

    /* The node is back. */
    it_stub_bulk_rule(&stub, 0, "", "");
    it_stub_set_reply(&stub, "{\"took\":1,\"errors\":false}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 3, 15000));
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* One namespace whose index the role does not cover is not what every other
 * namespace on the node waits behind. Its documents are refused, one by one,
 * in a request the others of which are taken; they are held, and the others
 * go on being delivered beside them -- these and the ones that follow.
 * Held alone and sent again alone, as a document refused for load is, they
 * were all the sink did from then on: nothing new was taken, the queue
 * filled, and every file on the node stopped being read. When the role is
 * granted, what was held arrives. */
static void scenario_es_a_forbidden_index_does_not_hold_the_others(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);
    it_stub_bulk_rule(&stub, 403, "security_exception", "\"_index\":\"logs-k8s-dev\"");

    char *prod = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *dev  = it_make_container_dir(e.root, "dev", "try-0", UID_B, "app", "0.log");
    es_config(&e, port, "    index: \"logs-k8s-%{namespace}\"\n    batch_timeout: 100ms\n");
    env_start_config(&e);

    it_append_cri(prod, TS, "stdout", "F", "prod one");
    it_append_cri(dev, TS, "stdout", "F", "dev one");
    it_append_cri(dev, TS, "stdout", "F", "dev two");
    it_append_cri(prod, TS, "stdout", "F", "prod two");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 2, 10000));

    /* What follows is delivered, more than once over, with the two still
     * held and nothing lost -- and at the pace it would be without them:
     * a batch's wait each time, not a backoff that doubles. */
    uint64_t began = now_mono_ms();
    for (int round = 0; round < 3; round++) {
        write_lines(prod, 5, "prod and more");
        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}",
                             2 + 5 * (unsigned long long)(round + 1), 10000));
    }
    CHECK(now_mono_ms() - began < 3000);
    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped));
    CHECK_U64(dropped, 0);
    /* Said, with the reason Elasticsearch gave -- of however many of the two
     * the first request that was refused happened to carry. */
    CHECK(agent_said(&e, "for a privilege", "security_exception"));

    /* The role is granted. */
    it_stub_bulk_rule(&stub, 0, "", "");
    it_stub_set_reply(&stub, "{\"took\":1,\"errors\":false}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 19, 15000));
    CHECK(it_wait_metric_below(e.port, "logagent_records_live", 1, 5000));
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(prod);
    free(dev);
    env_done(&e);
}

/* The same with several batches in flight. A lane that holds documents
 * refused for a privilege, others having been taken beside them, is not a
 * destination refusing batches: the other lanes go on being handed them,
 * and what the held lane is handed goes out beside what it holds. Counted as
 * retrying, it stopped every lane: nothing was handed out, the held
 * documents went again alone, were refused again, and the queue and then
 * every file on the node waited for as long as they were held -- five
 * minutes, until they were given up. When the role is granted, what was
 * held arrives. */
static void scenario_es_a_forbidden_index_does_not_hold_the_other_lanes(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start_mode(&stub, port, e.root, 200, IT_STUB_PARALLEL));
    it_stub_set_reply(&stub, "{\"took\":3,\"errors\":false}");
    it_stub_bulk_rule(&stub, 403, "security_exception", "\"_index\":\"logs-k8s-dev\"");

    char *prod = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *dev  = it_make_container_dir(e.root, "dev", "try-0", UID_B, "app", "0.log");
    es_config(&e, port,
              "    index: \"logs-k8s-%{namespace}\"\n    batch_timeout: 100ms\n"
              "    batches_in_flight: 4\n");
    env_start_config(&e);

    it_append_cri(prod, TS, "stdout", "F", "prod one");
    it_append_cri(dev, TS, "stdout", "F", "dev one");
    it_append_cri(dev, TS, "stdout", "F", "dev two");
    it_append_cri(prod, TS, "stdout", "F", "prod two");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 2, 10000));

    /* And the dev namespace goes on logging: every batch may carry some of
     * it, and every lane come to hold some. */
    uint64_t began = now_mono_ms();
    for (int round = 0; round < 6; round++) {
        it_append_cri(dev, TS, "stdout", "F", "dev more");
        write_lines(prod, 5, "prod and more");
        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}",
                             2 + 5 * (unsigned long long)(round + 1), 10000));
    }
    CHECK(now_mono_ms() - began < 6000);
    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped));
    CHECK_U64(dropped, 0);

    /* The role is granted: the eight held arrive. */
    it_stub_bulk_rule(&stub, 0, "", "");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 40, 20000));
    CHECK(it_wait_metric_below(e.port, "logagent_records_live", 1, 5000));
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(prod);
    free(dev);
    env_done(&e);
}

/* The same when the first thing the sink sees is the forbidden namespace on
 * its own: nothing was taken in that request, so nothing yet says the
 * credential works -- and the attempts that follow take new documents with
 * them, which is how it comes to be said. */
static void scenario_es_a_forbidden_index_seen_first_does_not_hold_the_others(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);
    it_stub_bulk_rule(&stub, 403, "security_exception", "\"_index\":\"logs-k8s-dev\"");

    char *prod = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *dev  = it_make_container_dir(e.root, "dev", "try-0", UID_B, "app", "0.log");
    es_config(&e, port, "    index: \"logs-k8s-%{namespace}\"\n    batch_timeout: 100ms\n");
    env_start_config(&e);

    it_append_cri(dev, TS, "stdout", "F", "dev one");
    CHECK(it_wait_metric(e.port, "logagent_es_items_rejected_total{sink=\"es\"}", 1, 10000));

    write_lines(prod, 4, "prod, after");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 4, 20000));
    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(prod);
    free(dev);
    env_done(&e);
}

/* A request something on the way calls too large is not its documents'
 * fault: a proxy, an ingress or the cluster's own limit takes less than this
 * sink sends. The same documents go again in requests half the size, and
 * half again, until they are taken -- all of them. Dropped as a refusal of
 * the batch, every batch after it was dropped the same way. */
static void scenario_es_halves_a_request_called_too_large(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);
    it_stub_set_reply(&stub, "{\"took\":1,\"errors\":false}");
    /* Forty documents are some thirty kilobytes; ten thousand bytes is
     * about a quarter of them. */
    it_stub_max_body(&stub, 10000, 413);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 40, "a line that is one of forty in a request something calls too large");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 40, 20000));
    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped));
    CHECK_U64(dropped, 0);
    CHECK(agent_said(&e, "refused as too large", "HTTP 413"));

    /* And what was learned is kept: the next forty are not refused at all. */
    size_t refusals = lines_saying(&e, "refused as too large");
    CHECK(refusals >= 1);
    unsigned long long split = 0;
    CHECK(it_metric(e.port, "logagent_sink_requests_split_total{sink=\"es\"}", &split));
    CHECK_U64(split, refusals);
    write_lines(log, 40, "a line that is one of forty in a request something calls too large");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 80, 20000));
    CHECK_U64(lines_saying(&e, "refused as too large"), refusals);
    CHECK(it_metric(e.port, "logagent_sink_requests_split_total{sink=\"es\"}", &split));
    CHECK_U64(split, refusals);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A document that is too large on its own is the one thing a 413 is the
 * document's fault for, and is dropped as that -- named, and the ones after
 * it delivered. */
static void scenario_es_drops_a_document_too_large_alone(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);
    it_stub_set_reply(&stub, "{\"took\":1,\"errors\":false}");
    it_stub_max_body(&stub, 6000, 413);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    static char big[9000];
    memset(big, 'x', sizeof(big) - 1);
    it_append_cri(log, TS, "stdout", "F", "before it");
    it_append_cri(log, TS, "stdout", "F", big);
    it_append_cri(log, TS, "stdout", "F", "after it");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 2, 20000));
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"es\",reason=\"too_large\"}", 1,
                         10000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* The last request the ES stub took, inflated when it was gzipped. */
static bool es_last_ndjson(const it_stub *stub, bool gzipped, buf *out)
{
    static char raw[2 * 1024 * 1024];
    size_t      n = it_stub_last_body(stub, raw, sizeof(raw));
    buf_reset(out);
    if (n == 0)
        return false;
    if (gzipped)
        return gzip_ref_uncompress(raw, n, out) && buf_putc(out, '\0') == 0;
    return buf_append(out, raw, n) == 0 && buf_putc(out, '\0') == 0;
}

/* A document past the sink's own limit -- a line of control bytes, which JSON
 * spells in six characters each -- is cut to fit and says so, gzipped or not:
 * as much of the line as the limit leaves, to within a few kilobytes, with
 * log.truncated, between the documents either side of it in one request.
 * Compressing, it is measured before it goes into the stream, which cannot
 * give back what it has taken. */
static void es_cuts_a_document_past_its_limit(const char *compression)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);
    it_stub_set_reply(&stub, "{\"took\":1,\"errors\":false}");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *ctl = malloc(200000);
    CHECK(ctl != nullptr);
    if (ctl) {
        memset(ctl, 1, 200000);
        it_append_cri(log, TS, "stdout", "F", "before it");
        append_long_cri(log, ctl, 200000);
        it_append_cri(log, TS, "stdout", "F", "after it");
        free(ctl);
    }
    char extra[160];
    snprintf(extra, sizeof(extra),
             "    index: logs-k8s\n    batch_timeout: 1s\n    compression: %s\n", compression);
    es_config(&e, port, extra);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 3, 20000));
    unsigned long long dropped = 1, cut = 0, bulks = 0;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped));
    CHECK_U64(dropped, 0);
    CHECK(it_metric(e.port, "logagent_es_documents_cut_total{sink=\"es\"}", &cut));
    CHECK_U64(cut, 1);
    CHECK(agent_said(&e, "cut to fit", "the limit is"));
    CHECK(it_metric(e.port, "logagent_es_bulks_total{sink=\"es\"}", &bulks));
    CHECK_U64(bulks, 1);

    buf body = BUF_INIT;
    CHECK(es_last_ndjson(&stub, strcmp(compression, "gzip") == 0, &body));
    if (body.len) {
        CHECK(strstr(body.p, "before it") != nullptr);
        CHECK(strstr(body.p, "after it") != nullptr);
        CHECK(strstr(body.p, "\"log.truncated\":\"true\"") != nullptr);
        size_t ones = 0;
        for (const char *p = body.p; (p = strstr(p, "\\u0001")) != nullptr; p += 6)
            ones++;
        CHECK(ones * 6 > (1u << 20) - 4096);
        CHECK(ones * 6 < (1u << 20));
        unsigned lines = 0;
        for (size_t i = 0; i < body.len; i++)
            lines += body.p[i] == '\n';
        CHECK_U64(lines, 6);
    }
    buf_free(&body);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

static void scenario_es_cuts_a_document_past_its_limit_gzip(void)
{
    es_cuts_a_document_past_its_limit("gzip");
}

static void scenario_es_cuts_a_document_past_its_limit_none(void)
{
    es_cuts_a_document_past_its_limit("none");
}

/* A cut document is counted and named once, when it is settled, however many
 * times a refused request has encoded it again. */
static void scenario_es_counts_a_cut_document_once(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 503);
    it_stub_set_reply(&stub, "{\"took\":1,\"errors\":false}");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *ctl = malloc(200000);
    CHECK(ctl != nullptr);
    if (ctl) {
        memset(ctl, 1, 200000);
        append_long_cri(log, ctl, 200000);
        free(ctl);
    }
    es_config(&e, port, "    index: logs-k8s\n    batch_timeout: 100ms\n");
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_es_retries_total{sink=\"es\"}", 2, 15000));
    it_stub_respond(&stub, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 1, 15000));

    unsigned long long cut = 0;
    CHECK(it_metric(e.port, "logagent_es_documents_cut_total{sink=\"es\"}", &cut));
    CHECK_U64(cut, 1);
    it_lines l    = it_read_lines(e.errlog);
    unsigned said = 0;
    for (size_t i = 0; i < l.count; i++)
        said += strstr(l.line[i], "cut to fit") != nullptr;
    it_free_lines(&l);
    CHECK_U64(said, 1);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A bulk request several times the gzip stream's window, which slides under
 * it: every document arrives, once, in the order it was written. */
static void scenario_es_gzips_a_large_request(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);
    it_stub_set_reply(&stub, "{\"took\":1,\"errors\":false}");

    enum { LINES = 1000 };
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    for (int i = 0; i < LINES; i++) {
        char msg[200];
        snprintf(msg, sizeof(msg),
                 "line %04d of a request several times the window, the same words over and "
                 "over so that it compresses, and the number so that it is told apart",
                 i);
        it_append_cri(log, TS, "stdout", "F", msg);
    }
    es_config(&e, port,
              "    index: logs-k8s\n    batch_timeout: 2s\n    batch_entries: 1000\n"
              "    compression: gzip\n");
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", LINES, 20000));
    unsigned long long bulks = 0;
    CHECK(it_metric(e.port, "logagent_es_bulks_total{sink=\"es\"}", &bulks));
    CHECK_U64(bulks, 1);

    buf body = BUF_INIT;
    CHECK(es_last_ndjson(&stub, true, &body));
    CHECK(body.len > 4 * 128 * 1024);
    if (body.len) {
        const char *at      = body.p;
        unsigned    missing = 0;
        for (int i = 0; i < LINES; i++) {
            char want[16];
            snprintf(want, sizeof(want), "line %04d ", i);
            const char *hit = strstr(at, want);
            if (!hit) {
                missing++;
                continue;
            }
            at = hit + strlen(want);
        }
        CHECK_U64(missing, 0);
    }
    buf_free(&body);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* The other half of a partial success: a document Elasticsearch will never
 * accept. A mapping conflict is exactly as wrong next time, so retrying it
 * would wedge the sink behind one bad line -- it is dropped, counted and
 * named, and the rest of the batch is delivered. */
static void scenario_es_drops_a_rejected_document(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    it_stub_set_reply(&stub,
                      "{\"took\":4,\"errors\":true,\"items\":["
                      "{\"create\":{\"status\":201}},"
                      "{\"create\":{\"status\":400,\"error\":{\"type\":"
                      "\"document_parsing_exception\"}}},"
                      "{\"create\":{\"status\":201}}]}");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port,
              "    index: logs-k8s\n    batch_entries: 3\n    batch_timeout: 30s\n");
    env_start_config(&e);

    write_lines(log, 3, "one of these has nowhere to go");

    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", 1, 10000));
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"es\",reason=\"rejected\"}", 1,
                         5000));

    unsigned long long sent = 0, rejected = 0;
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", &sent));
    CHECK_U64(sent, 2);
    it_metric(e.port, "logagent_es_items_rejected_total{sink=\"es\"}", &rejected);
    CHECK_U64(rejected, 0);
    /* And the batch is finished with: nothing is sent a second time, and
     * nothing is still held -- a dropped document has to be released like a
     * delivered one. */
    CHECK_U64(it_stub_requests(&stub), 1);
    CHECK(it_wait_metric_below(e.port, "logagent_records_live", 1, 5000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A 5xx is the server having a bad day and says nothing about the batch, so
 * the batch waits and goes again. */
static void scenario_es_retries_5xx(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 503);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    write_lines(log, 3, "this will not land the first time");

    CHECK(it_wait_metric(e.port, "logagent_es_retries_total{sink=\"es\"}", 1, 10000));

    unsigned long long sent = 0, dropped = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", &sent);
    CHECK_U64(sent, 0);
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    /* Nothing was dropped while it failed, and everything arrives once it
     * stops failing. */
    it_stub_respond(&stub, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 3, 15000));
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A 3xx is not a 4xx: it says nothing about the batch and everything about
 * the url. The batch is held, and the retry line names where the server
 * pointed. */
static void scenario_es_holds_a_redirect(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 307);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    write_lines(log, 2, "sent to the old address");
    CHECK(it_stub_wait_requests(&stub, 2, 15000));

    char want[160];
    snprintf(want, sizeof(want), "HTTP 307, a redirect to http://127.0.0.1:%d/elsewhere", port);
    CHECK(agent_logged(&e, want, 5000));

    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped));
    CHECK_U64(dropped, 0);

    it_stub_respond(&stub, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 2, 20000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A verdict that arrives while the request is still being sent leaves a
 * connection with half a request on it, and it is not used again.
 *
 * Twelve megabytes of bulk, a server that says 503 off the headers and then
 * neither reads on nor hangs up: the batch is kept and tried again, as a 503
 * asks. The second attempt goes over a connection of its own and is taken.
 * Sent down the one the first half-request is still sitting on, it failed
 * before a byte moved -- the transport holds the arguments of the write that
 * blocked, and refuses a different one -- and the batch needed a third
 * attempt for no fault of the server's or its own. */
static void scenario_es_half_sent_request_is_not_reused(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, IT_STUB_EARLY_HELD);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: es\n"
               "    type: elasticsearch\n"
               "    url: \"http://127.0.0.1:%d\"\n"
               "    index: logs-k8s\n"
               "    queue_bytes: 64MB\n"
               "    batch_entries: 100000\n"
               "    batch_bytes: 32MB\n"
               "    batch_timeout: 1s\n"
               "    timeout: 10s\n"
               "routes:\n"
               "  - { match: {}, sinks: [es] }\n",
               port);
    env_start_config(&e);

    static char line[60000];
    memset(line, 'z', sizeof(line) - 1);
    line[sizeof(line) - 1] = '\0';
    write_lines(log, 200, line);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 200, 40000));
    unsigned long long retries = 0;
    CHECK(it_metric(e.port, "logagent_es_retries_total{sink=\"es\"}", &retries));
    CHECK_U64(retries, 1);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* The request timeout bounds the server's silence, not the whole exchange. A
 * batch that takes longer than the timeout to upload -- because the link is
 * slow, not the server -- keeps going for as long as bytes keep moving.
 * Measured from the start of the request it was cut off mid-upload on every
 * attempt, and a batch too large for the timeout was never delivered. */
static void scenario_es_upload_outlasts_the_timeout(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, IT_STUB_SLOW);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    /* One batch, whole: what the file may have in flight is set past the
     * record count, so that the upload is not split into several that each
     * fit inside the timeout. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  inflight_per_file: 1024\n"
               "sinks:\n"
               "  - name: es\n"
               "    type: elasticsearch\n"
               "    url: \"http://127.0.0.1:%d\"\n"
               "    index: logs-k8s\n"
               "    queue_bytes: 64MB\n"
               "    batch_entries: 100000\n"
               "    batch_bytes: 32MB\n"
               "    batch_timeout: 2s\n"
               "    timeout: 2s\n"
               "routes:\n"
               "  - { match: {}, sinks: [es] }\n",
               port);
    env_start_config(&e);

    /* Four hundred lines of sixty kilobytes: twenty-four megabytes, which
     * the stub takes at about six a second. The client's kernel swallows the
     * first few megabytes without blocking, so this is well past that: the
     * agent's own writes are still going three seconds in, against a
     * two-second timeout, with never more than ten milliseconds of quiet --
     * and once the last write lands, what the kernel still holds drains in
     * well under the two seconds the reply then has to arrive in. */
    static char line[60000];
    memset(line, 'y', sizeof(line) - 1);
    line[sizeof(line) - 1] = '\0';
    write_lines(log, 400, line);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 400, 40000));
    unsigned long long retries = 1;
    CHECK(it_metric(e.port, "logagent_es_retries_total{sink=\"es\"}", &retries));
    CHECK_U64(retries, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A 200 whose body is not a bulk response settles nothing and the batch goes
 * again -- and the log says what the body was, because that is the whole
 * clue. A proxy answering in Elasticsearch's place is recognisable from the
 * first line of what it sent back and from nothing else. */
static void scenario_es_names_an_unreadable_response(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);
    it_stub_set_reply(&stub, "<html><body>not elasticsearch</body></html>");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    write_lines(log, 2, "answered by something else");
    CHECK(it_wait_metric(e.port, "logagent_es_retries_total{sink=\"es\"}", 1, 10000));
    CHECK(agent_logged(&e, "is not a bulk response", 5000));
    CHECK(agent_logged(&e, "<html><body>not elasticsearch", 5000));

    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped));
    CHECK_U64(dropped, 0);

    it_stub_set_reply(&stub, "{\"took\":3,\"errors\":false}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 2, 20000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A 4xx about the request itself will fail the same way for as long as the
 * agent runs. The batch is dropped rather than retried for ever, and counted
 * so that it is not a silent loss. */
static void scenario_es_drops_4xx(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 400);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    write_lines(log, 2, "the server does not want this");

    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", 2, 10000));

    unsigned long long sent = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", &sent);
    CHECK_U64(sent, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* Basic auth, from a file, because the password belongs in a Secret and not
 * in the ConfigMap beside the routing rules. */
static void scenario_es_basic_auth(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char pwfile[512];
    snprintf(pwfile, sizeof(pwfile), "%s/espw", e.root);
    FILE *f = fopen(pwfile, "w");
    CHECK(f != nullptr);
    if (f) {
        /* With the trailing newline a Secret mounted from YAML tends to
         * carry, which must not become part of the password. */
        fputs("s3cr3t\n", f);
        fclose(f);
    }

    char extra[768];
    snprintf(extra, sizeof(extra),
             ES_DEFAULTS "    username: elastic\n    password_file: %s\n", pwfile);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, extra);
    env_start_config(&e);

    write_lines(log, 1, "authenticated");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 1, 10000));

    char auth[256] = "";
    CHECK(it_stub_last_header(&stub, "Authorization", auth, sizeof(auth)));
    /* base64("elastic:s3cr3t"), which is the whole of what basic auth is. */
    CHECK_STR(auth, "Basic ZWxhc3RpYzpzM2NyM3Q=");

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* An API key travels as Elastic already encoded it: a file read and a header,
 * with nothing for this agent to get wrong in between. */
static void scenario_es_api_key(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char keyfile[512];
    snprintf(keyfile, sizeof(keyfile), "%s/eskey", e.root);
    FILE *f = fopen(keyfile, "w");
    CHECK(f != nullptr);
    if (f) {
        fputs("VnVhQ2ZHY0JDZGJrUW05WEZXalI6dVAwX1JPWDN\n", f);
        fclose(f);
    }

    char extra[768];
    snprintf(extra, sizeof(extra), ES_DEFAULTS "    api_key_file: %s\n", keyfile);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, extra);
    env_start_config(&e);

    write_lines(log, 1, "keyed");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 1, 10000));

    char auth[256] = "";
    CHECK(it_stub_last_header(&stub, "Authorization", auth, sizeof(auth)));
    CHECK_STR(auth, "ApiKey VnVhQ2ZHY0JDZGJrUW05WEZXalI6dVAwX1JPWDN");

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* An api key file with more than one line -- a comment after it, a stray
 * second line -- yields its first line and nothing else. A value carrying a
 * line break is refused by the HTTP layer as header injection, and the sink
 * would then retry, for ever, a request it can never start. */
static void scenario_es_api_key_is_one_line(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char keyfile[512];
    snprintf(keyfile, sizeof(keyfile), "%s/eskey", e.root);
    FILE *f = fopen(keyfile, "w");
    CHECK(f != nullptr);
    if (f) {
        fputs("VnVhQ2ZHY0JDZGJrUW05WEZXalI6dVAwX1JPWDN\r\n# rotated 2026-08-21\n", f);
        fclose(f);
    }

    char extra[768];
    snprintf(extra, sizeof(extra), ES_DEFAULTS "    api_key_file: %s\n", keyfile);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, extra);
    env_start_config(&e);

    write_lines(log, 1, "keyed");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 1, 10000));

    char auth[256] = "";
    CHECK(it_stub_last_header(&stub, "Authorization", auth, sizeof(auth)));
    CHECK_STR(auth, "ApiKey VnVhQ2ZHY0JDZGJrUW05WEZXalI6dVAwX1JPWDN");

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A 200 whose items cannot be lined up with the batch settles nothing. The
 * documents go again -- which can duplicate, and is the at-least-once
 * contract -- rather than being released on the strength of a response we
 * could not read. */
static void scenario_es_unreadable_response_is_not_a_verdict(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);
    it_stub_set_reply(&stub, "{\"took\":1,\"errors\":true,\"items\":[]}");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    write_lines(log, 2, "the answer does not name these");

    CHECK(it_wait_metric(e.port, "logagent_es_retries_total{sink=\"es\"}", 1, 10000));

    unsigned long long sent = 0, dropped = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", &sent);
    CHECK_U64(sent, 0);
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    it_stub_set_reply(&stub, "{\"took\":1,\"errors\":false}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 2, 15000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* NDJSON is newline-delimited, which makes the framing hostage to every byte
 * of every log line: one unescaped newline inside a document and the server
 * reads the rest of it as a fresh action line. So the bytes that break it are
 * fed in on purpose -- a raw newline lifted out of a JSON payload, a control
 * character, a quote, a backslash, and a byte that is not UTF-8 at all. */
static void scenario_es_hostile_bytes(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, "    index: logs-k8s\n    batch_entries: 2\n    batch_timeout: 30s\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "a quote \" a backslash \\ and a bad \xff byte");
    /* Escaped in the log line, real by the time the sink sees it: the JSON
     * lifter decodes them, so the message genuinely contains a newline and a
     * control character. The dotted key is the other half -- a dot in a field
     * name is a nesting instruction to Elasticsearch, not a character. */
    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"line one\\nline two\",\"a.b\":\"dotted\",\"c\":\"x\\u0001y\","
                  "\"a.bc\":\"4\",\"user.name\":\"9\",\"kube.pod.name.x\":\"15\","
                  "\"zz.response.status_cd\":\"21\",\"ok-key_9\":\"8\",\"abc\\u00e9\":\"5\"}");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 2, 10000));

    static char body[64 * 1024];
    size_t      n = it_stub_last_body(&stub, body, sizeof(body));
    CHECK(n > 0);

    /* Two documents, so four lines and not one more: this is the assertion
     * the whole case exists for. */
    size_t newlines = 0;
    for (size_t i = 0; i < n; i++)
        if (body[i] == '\n')
            newlines++;
    CHECK_U64(newlines, 4);
    CHECK(n > 0 && body[n - 1] == '\n');

    /* The newline travelled as an escape, which is why the count above holds. */
    CHECK(strstr(body, "line one\\nline two") != nullptr);
    CHECK(strstr(body, "\\u0001") != nullptr);
    CHECK(strstr(body, "\\\"") != nullptr);
    /* A byte that is not UTF-8 becomes the replacement character rather than
     * being passed through: Elasticsearch rejects a document it cannot decode,
     * and it rejects the whole request along with it. */
    CHECK(strstr(body, "\xef\xbf\xbd") != nullptr);
    /* And the dot in the key is gone, so "a" cannot become an object here and
     * a string somewhere else. */
    CHECK(strstr(body, "\"labels.a_b\":\"dotted\"") != nullptr);
    /* At every length, a dot or a byte past ASCII anywhere in a name is
     * folded, and a dash is kept. */
    CHECK(strstr(body, "\"labels.a_bc\":\"4\"") != nullptr);
    CHECK(strstr(body, "\"labels.user_name\":\"9\"") != nullptr);
    CHECK(strstr(body, "\"labels.kube_pod_name_x\":\"15\"") != nullptr);
    CHECK(strstr(body, "\"labels.zz_response_status_cd\":\"21\"") != nullptr);
    CHECK(strstr(body, "\"labels.ok-key_9\":\"8\"") != nullptr);
    CHECK(strstr(body, "\"labels.abc__\":\"5\"") != nullptr);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* The request line: filter_path is what keeps a thousand-document response
 * small enough to read, and pipeline is how a cluster runs its own enrichment
 * over what arrives. Both are query parameters, so both are assertable. */
static void scenario_es_request_path(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS "    pipeline: \"my enrich\"\n");
    env_start_config(&e);

    write_lines(log, 1, "piped");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 1, 10000));

    char path[512] = "";
    CHECK(it_stub_last_path(&stub, path, sizeof(path)));
    CHECK(strncmp(path, "/_bulk?", 7) == 0);
    /* Without this the response carries every field of every item, which is
     * the difference between thirty bytes a document and a hundred and fifty. */
    CHECK(strstr(path, "filter_path=took,errors,items.*.status,items.*.error.type") != nullptr);
    /* Escaped, because a pipeline name is not obliged to be URL-safe and a
     * space would otherwise end the query. */
    CHECK(strstr(path, "pipeline=my%20enrich") != nullptr);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A placeholder whose value the agent does not have. Pods without an `app`
 * label are ordinary, and an index name is required, so the name says so
 * rather than the record being dropped for it. */
static void scenario_es_index_placeholder_is_unknown(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    /* Nothing is enriching anything here, so the workload labels are absent --
     * which is also what every record looks like before the apiserver has
     * been heard from. */
    es_config(&e, port, "    index: \"logs-%{app}\"\n    batch_timeout: 100ms\n");
    env_start_config(&e);

    write_lines(log, 2, "no app label anywhere");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 2, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&stub, body, sizeof(body)) > 0);
    CHECK(strstr(body, "\"_index\":\"logs-unknown\"") != nullptr);

    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* An access log, in ECS's own fields. This is what makes Kibana render the
 * line as a request rather than as prose, and it is the one place in the
 * document where values are not strings. */
static void scenario_es_http_request(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS "    label_fields: [response_code]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"served\",\"method\":\"GET\",\"path\":\"/healthz\","
                  "\"protocol\":\"HTTP/1.1\",\"response_code\":\"503\","
                  "\"bytes_received\":\"0\",\"bytes_sent\":\"1234\",\"duration_ms\":\"42\","
                  "\"user_agent\":\"curl/8.4.0\",\"remote_addr\":\"10.244.2.7\","
                  "\"referer\":\"http://example.test/\"}");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&stub, body, sizeof(body)) > 0);

    CHECK(strstr(body, "\"http.request.method\":\"GET\"") != nullptr);
    CHECK(strstr(body, "\"url.original\":\"/healthz\"") != nullptr);
    /* ECS spells the version without the scheme an access log writes. */
    CHECK(strstr(body, "\"http.version\":\"1.1\"") != nullptr);
    CHECK(strstr(body, "\"user_agent.original\":\"curl/8.4.0\"") != nullptr);
    CHECK(strstr(body, "\"http.request.referrer\":\"http://example.test/\"") != nullptr);
    /* It is an address, so it may be an ip. */
    CHECK(strstr(body, "\"client.ip\":\"10.244.2.7\"") != nullptr);

    /* Numbers, not the text of numbers: ECS types these, and a status that
     * arrived as a string could not answer "give me the 5xx". */
    CHECK(strstr(body, "\"http.response.status_code\":503") != nullptr);
    CHECK(strstr(body, "\"http.request.body.bytes\":0") != nullptr);
    CHECK(strstr(body, "\"http.response.body.bytes\":1234") != nullptr);
    /* ECS measures a duration in nanoseconds; the log line said milliseconds. */
    CHECK(strstr(body, "\"event.duration\":42000000") != nullptr);

    /* Said once. A field that became part of the request is not also an
     * ordinary label. */
    CHECK(strstr(body, "\"labels.method\"") == nullptr);
    CHECK(strstr(body, "\"labels.user_agent\"") == nullptr);
    CHECK(strstr(body, "\"labels.duration_ms\"") == nullptr);
    /* Unless it was asked for by name, which is a request to have it where it
     * was asked for -- and does not take it out of the request. */
    CHECK(strstr(body, "\"response_code\":\"503\"") != nullptr);

    /* And the message is still the message. */
    CHECK(strstr(body, "\"message\":\"served\"") != nullptr);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* The gate, from the outside. Plenty of ordinary logging carries a duration
 * and a size; without a method or a status it is not a request, and inventing
 * one would put prose into fields Kibana renders as a request. */
static void scenario_es_http_request_not_invented(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"cache warmed\",\"duration\":\"1500\",\"bytes\":\"99\"}");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&stub, body, sizeof(body)) > 0);

    CHECK(strstr(body, "\"http.") == nullptr);
    CHECK(strstr(body, "\"url.") == nullptr);
    CHECK(strstr(body, "\"event.duration\"") == nullptr);
    /* They are ordinary fields, which is what they were. */
    CHECK(strstr(body, "\"labels.duration\":\"1500\"") != nullptr);
    CHECK(strstr(body, "\"labels.bytes\":\"99\"") != nullptr);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* ECS types client.ip as an ip, and Elasticsearch refuses the whole document
 * when a field typed that way is not one. What comes out of a log line is as
 * often an address with a port on it, or a hostname, so it is checked -- and
 * what fails goes to client.address, which is ECS's own answer for exactly
 * this. */
static void scenario_es_client_address(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, "    index: logs-k8s\n    batch_entries: 3\n    batch_timeout: 30s\n");
    env_start_config(&e);

    /* An address with a port, which is what a proxy tends to log. */
    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"a\",\"status\":\"200\",\"remote_addr\":\"10.0.0.1:53124\"}");
    /* A name, which nginx logs when it has been asked to resolve. */
    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"b\",\"status\":\"200\",\"remote_addr\":\"gateway.internal\"}");
    /* And one that really is an address, in the harder of the two spellings. */
    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"c\",\"status\":\"200\",\"remote_addr\":\"2001:db8::1\"}");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 3, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&stub, body, sizeof(body)) > 0);

    CHECK(strstr(body, "\"client.address\":\"10.0.0.1:53124\"") != nullptr);
    CHECK(strstr(body, "\"client.address\":\"gateway.internal\"") != nullptr);
    CHECK(strstr(body, "\"client.ip\":\"2001:db8::1\"") != nullptr);
    /* Neither of the first two is claimed to be an address it is not. */
    CHECK(strstr(body, "\"client.ip\":\"10.0.0.1:53124\"") == nullptr);
    CHECK(strstr(body, "\"client.ip\":\"gateway.internal\"") == nullptr);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* Everything a record knows about itself has to arrive somewhere.
 *
 * Three of those are things the agent had to *do* to produce the entry, and
 * they are the ones easiest to leave out because they are rare: a line cut at
 * the size cap, an entry rebuilt from CRI partial writes, and several physical
 * lines joined into one. The names are the Loki sink's, so a query written
 * against one reads the same against the other -- and the joined one is a
 * count, because "how many lines" is the part somebody asks. */
static void scenario_es_record_flags(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port,
              "    index: logs-k8s\n"
              "    batch_entries: 3\n"
              "    batch_timeout: 30s\n");
    /* A cap low enough that the line below runs into it, and a java rule so
     * the stack trace becomes one entry. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  max_line_bytes: 1024\n"
               "  max_record_bytes: 1024\n"
               "parse:\n"
               "  multiline:\n"
               "    rules:\n"
               "      - { match: {}, mode: java }\n"
               "sinks:\n"
               "  - name: es\n"
               "    type: elasticsearch\n"
               "    url: \"http://127.0.0.1:%d\"\n"
               "    index: logs-k8s\n"
               "    batch_entries: 3\n"
               "    batch_timeout: 30s\n"
               "routes:\n"
               "  - { match: {}, sinks: [es] }\n",
               port);
    env_start_config(&e);

    /* One: rebuilt out of two CRI writes. 'P' says the line continues. */
    it_append_cri(log, TS, "stdout", "P", "the first half of a line ");
    it_append_cri(log, TS, "stdout", "F", "and the second");

    /* Two: longer than the cap, so it arrives cut. */
    char big[2048];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    it_append_cri(log, TS, "stdout", "F", big);

    /* Three: a stack trace, which is four physical lines and one event. */
    it_append_cri(log, TS, "stdout", "F", "java.lang.IllegalStateException: boom");
    it_append_cri(log, TS, "stdout", "F", "\tat com.example.Service.handle(Service.java:42)");
    it_append_cri(log, TS, "stdout", "F", "\tat com.example.Main.main(Main.java:7)");
    it_append_cri(log, TS, "stdout", "F", "Caused by: java.io.IOException: nope");
    /* A line that is not part of it, which is what closes the group. */
    it_append_cri(log, TS, "stdout", "F", "after the trace");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 3, 10000));

    static char body[128 * 1024];
    CHECK(it_stub_last_body(&stub, body, sizeof(body)) > 0);

    CHECK(strstr(body, "\"log.reassembled\":\"true\"") != nullptr);
    CHECK(strstr(body, "\"log.truncated\":\"true\"") != nullptr);
    /* The count, not a flag. */
    CHECK(strstr(body, "\"log.joined_lines\":\"4\"") != nullptr);
    CHECK(strstr(body, "\"labels.joined\"") == nullptr);
    /* And not under labels, which is where a log line's own fields go: a name
     * of ours in that space is a name an application can collide with. */
    CHECK(strstr(body, "\"labels.truncated\"") == nullptr);

    /* And the reassembled entry really is both halves. */
    CHECK(strstr(body, "the first half of a line and the second") != nullptr);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A log line whose JSON repeats a key, and one whose keys collide once the
 * dots in them are folded.
 *
 * Both lift as two fields of the same name, and two fields of the same name is
 * a document Elasticsearch refuses -- the whole document, not the field. The
 * first value stands and the repeat is dropped, which is what every JSON
 * reader does with an ambiguous object and is a great deal better than losing
 * the line. */
static void scenario_es_duplicate_keys(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, "    index: logs-k8s\n    batch_entries: 2\n    batch_timeout: 30s\n");
    env_start_config(&e);

    /* The same key twice, which the JSON parser keeps both of. */
    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"m\",\"dup\":\"first\",\"dup\":\"second\"}");
    /* Two keys that are different until a dot becomes an underscore. */
    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"n\",\"a.b\":\"dotted\",\"a_b\":\"scored\"}");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 2, 10000));

    static char body[64 * 1024];
    size_t      n = it_stub_last_body(&stub, body, sizeof(body));
    CHECK(n > 0);

    /* One of each, and it is the first. */
    CHECK(strstr(body, "\"labels.dup\":\"first\"") != nullptr);
    CHECK(strstr(body, "\"labels.dup\":\"second\"") == nullptr);
    CHECK(strstr(body, "\"labels.a_b\":\"dotted\"") != nullptr);
    CHECK(strstr(body, "\"labels.a_b\":\"scored\"") == nullptr);

    /* Counted the only way that matters: exactly one occurrence of the name in
     * the document, which is the thing Elasticsearch was refusing over. */
    unsigned dups = 0;
    for (const char *p = body; (p = strstr(p, "\"labels.a_b\"")) != nullptr; p++)
        dups++;
    CHECK_U64(dups, 1);

    /* And still two documents, both delivered. */
    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* Where the loop's time went.
 *
 * The phases are sequential -- one thread doing one thing at a time -- so they
 * sum to the wall clock, and that is the property worth asserting: a phase
 * that double-counted, or one nobody ever switched away from, would break it
 * long before anybody noticed a number looked odd on a dashboard. */
static void scenario_phase_accounting(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    write_lines(log, 50, "something for every phase to do");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 50, 10000));

    /* The phase counters are gauges sampled once a second, so waiting for the
     * records to arrive is not waiting for them to have been read. */
    CHECK(it_wait_metric(e.port, "logagent_phase_ms_total{phase=\"idle\"}", 1, 5000));

    /* Every phase is exported, whether or not it has done anything: an absent
     * series and a zero are different answers, and only one of them is true. */
    static const char *const PHASES[] = { "idle",    "io",    "timers",   "work",
                                          "watcher", "read",  "sinks",    "metadata",
                                          "scan" };
    unsigned long long total = 0, idle = 0, watcher = 0, sinks = 0;
    for (size_t i = 0; i < _Countof(PHASES); i++) {
        char name[128];
        snprintf(name, sizeof(name), "logagent_phase_ms_total{phase=\"%s\"}", PHASES[i]);
        unsigned long long v = 0;
        if (!it_metric(e.port, name, &v))
            test_failf(__FILE__, __LINE__, "no phase series for %s", PHASES[i]);
        total += v;
        if (strcmp(PHASES[i], "idle") == 0)
            idle = v;
        if (strcmp(PHASES[i], "watcher") == 0)
            watcher = v;
        if (strcmp(PHASES[i], "sinks") == 0)
            sinks = v;
    }

    /* The sum is the wall clock, so it cannot exceed how long the agent has
     * been up -- give or take the second the gauges are sampled on. */
    unsigned long long uptime = 0;
    CHECK(it_metric(e.port, "logagent_uptime_seconds", &uptime));
    CHECK(total <= (uptime + 2) * 1000);

    /* An agent with fifty lines to ship spends nearly all of its time waiting,
     * which is the number that says the budget is not being spent. */
    CHECK(idle > 0);
    CHECK(idle * 2 > total);

    /* And the two phases that did the work are a sliver of the wall clock,
     * which is the whole point. Not "greater than zero": the gauges are whole
     * milliseconds and fifty lines do not amount to one, so both legitimately
     * read zero here. The loop above is what proves they exist at all. */
    CHECK(watcher + sinks < idle);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A credential file that cannot be read is not a reason to stop sending one.
 *
 * The file is a Secret, and Kubernetes updates one by swapping the `..data`
 * symlink underneath it -- so a read that catches the swap fails for a moment
 * through nobody's fault. Since the re-read runs on every rejection, treating
 * that as "no credential" would turn one unlucky moment into a sink sending no
 * Authorization header at all, whose next rejection is then certain. */
static void scenario_es_credential_survives_an_unreadable_file(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char pwfile[512];
    snprintf(pwfile, sizeof(pwfile), "%s/espw", e.root);
    FILE *f = fopen(pwfile, "w");
    CHECK(f != nullptr);
    if (f) {
        fputs("s3cr3t\n", f);
        fclose(f);
    }

    char extra[768];
    snprintf(extra, sizeof(extra),
             ES_DEFAULTS "    username: elastic\n    password_file: %s\n", pwfile);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, extra);
    env_start_config(&e);

    write_lines(log, 1, "with a credential");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 1, 10000));

    static const char *const AUTH = "Basic ZWxhc3RpYzpzM2NyM3Q=";
    char                     seen[256] = "";
    CHECK(it_stub_last_header(&stub, "Authorization", seen, sizeof(seen)));
    CHECK_STR(seen, AUTH);

    /* The file goes away, and the server starts refusing -- which is what
     * makes the sink re-read it. */
    CHECK(unlink(pwfile) == 0);
    it_stub_respond(&stub, 401);
    write_lines(log, 1, "while the secret is being swapped");

    CHECK(it_wait_metric(e.port, "logagent_es_retries_total{sink=\"es\"}", 2, 15000));

    /* Still sending the credential it had, not nothing. */
    seen[0] = '\0';
    CHECK(it_stub_last_header(&stub, "Authorization", seen, sizeof(seen)));
    CHECK_STR(seen, AUTH);

    /* And nothing was thrown away over it. */
    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    /* The swap finishes; the sink was never in a state it could not recover
     * from. */
    f = fopen(pwfile, "w");
    CHECK(f != nullptr);
    if (f) {
        fputs("s3cr3t\n", f);
        fclose(f);
    }
    it_stub_respond(&stub, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 2, 20000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* --------------------------------------------- elasticsearch, unreachable -- */

/* Everything below is one question asked nine ways: what happens to a node's
 * logs while Elasticsearch is not there.
 *
 * The answer this agent gives is always the same, and it is the reason the
 * retry loop has no attempt limit. Failed batches are kept and re-sent for
 * ever; the sink's queue fills; the pipeline starts refusing records; the
 * tailer stops reading; and the kubelet's own log files -- already sized,
 * already rotated, and not our memory -- become the buffer. Nothing is
 * dropped, nothing is unbounded, and the checkpoint does not move past a
 * record nobody has acknowledged, so a restart in the middle of an outage
 * replays rather than skips.
 *
 * So every case here asserts the same two numbers whatever it does to the
 * server: dropped stays zero, and everything arrives once it comes back. */

/* Nothing listening at all -- the address is right and there is no server, the
 * shape of an Elasticsearch that has not been deployed yet or a Service with
 * no endpoints. */
static void scenario_es_connection_refused(void)
{
    env e;
    env_init(&e);

    /* A port from this child's range that nothing is bound to. */
    int port = next_port();

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    write_lines(log, 4, "there is nobody there");

    CHECK(it_wait_metric(e.port, "logagent_es_retries_total{sink=\"es\"}", 2, 10000));

    unsigned long long sent = 0, dropped = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", &sent);
    CHECK_U64(sent, 0);
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    /* And the agent is otherwise fine: a sink that cannot reach anything is
     * not a reason to fail a health check, because the records are safe. */
    int   status = 0;
    char *resp   = it_http_raw(e.port, "GET /healthz\n\n", 14, &status);
    CHECK_U64(status, 200);
    free(resp);

    /* Deploy it. */
    it_stub stub;
    es_stub_start(&stub, port, &e, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 4, 20000));
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A connection that is accepted and then closed without an answer: a node
 * evicted mid-request, or something in the path deciding the connection has
 * had its turn. The request never got a verdict, so it may safely go again. */
static void scenario_es_connection_reset(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, IT_STUB_RESET);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    write_lines(log, 3, "cut off mid-sentence");

    CHECK(it_wait_metric(e.port, "logagent_es_retries_total{sink=\"es\"}", 1, 10000));

    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    it_stub_respond(&stub, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 3, 20000));
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A server that takes the request and never answers -- an overloaded cluster
 * with a full write queue, which is the failure that looks least like one.
 * The agent has to give up on its own, or the sink stops for ever on a socket
 * nobody will ever write to. */
static void scenario_es_request_timeout(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, IT_STUB_HANG);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS "    timeout: 500ms\n");
    env_start_config(&e);

    write_lines(log, 2, "into the void");

    /* The stub holds the connection and answers nothing, and being a single
     * forked child it will not accept a second one either -- so the proof the
     * agent gave up on its own is the retry counter moving, not another
     * request arriving. */
    CHECK(it_stub_wait_requests(&stub, 1, 10000));
    CHECK(it_wait_metric(e.port, "logagent_es_retries_total{sink=\"es\"}", 1, 10000));

    /* Given up on, not given up. */
    unsigned long long dropped = 0, sent = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    it_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", &sent);
    CHECK_U64(dropped, 0);
    CHECK_U64(sent, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A host that does not resolve. The name is in a ConfigMap, so this is a typo
 * or a Service that has not been created -- and it must look like every other
 * outage rather than like a reason to drop anything. */
static void scenario_es_unresolvable_host(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    /* .invalid is reserved precisely so that it never resolves. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: es\n"
               "    type: elasticsearch\n"
               "    url: \"http://elasticsearch.no-such-cluster.invalid:9200\"\n"
               "    index: logs-k8s\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [es] }\n");
    env_start_config(&e);

    write_lines(log, 2, "addressed to nowhere");

    CHECK(it_wait_metric(e.port, "logagent_es_retries_total{sink=\"es\"}", 1, 15000));

    /* The attempts that follow inside the window do not ask the resolver
     * again: a failed lookup is remembered, so a resolver that is down --
     * the lookup that blocks the whole agent for its full timeout -- costs
     * one stall per window rather than one per reconnect. */
    CHECK(it_wait_metric(e.port, "logagent_dns_lookups_total{result=\"negative\"}", 1, 10000));

    unsigned long long dropped = 0, sent = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    it_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", &sent);
    CHECK_U64(dropped, 0);
    CHECK_U64(sent, 0);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* Elasticsearch restarts underneath a working sink: some documents delivered,
 * then the server goes away entirely, then a different process answers on the
 * same address. Everything written during the gap arrives afterwards. */
static void scenario_es_server_restarts(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    write_lines(log, 2, "before the restart");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 2, 10000));

    /* Gone. Killing the stub resets whatever connection the sink was holding,
     * which is what a rolling restart looks like from this end. */
    it_stub_stop(&stub);
    write_lines(log, 3, "during the outage");

    CHECK(it_wait_metric(e.port, "logagent_es_retries_total{sink=\"es\"}", 1, 15000));
    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    it_stub stub2;
    es_stub_start(&stub2, port, &e, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 5, 25000));
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub2);
    free(log);
    env_done(&e);
}

/* An outage under load. Three hundred lines against a server that answers
 * nothing: the queue fills, the pipeline refuses, the tailer stops, and what
 * is held in memory stays bounded by the queue rather than by how much was
 * written. Then the server comes back and all three hundred arrive. */
static void scenario_es_backpressure(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, IT_STUB_HANG);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS "    queue_records: 16\n    batch_entries: 8\n");
    env_start_config(&e);

    write_lines(log, 300, "a line that has nowhere to go just yet");

    CHECK(it_wait_metric(e.port, "logagent_backpressure_total{reason=\"sink_queue_full\"}", 1,
                         10000));

    /* The queue is bounded, so what is in memory is too: far fewer records
     * than were written, however many are waiting on disk. */
    unsigned long long live = 0, dropped = 0;
    CHECK(it_metric(e.port, "logagent_records_live", &live));
    CHECK(live <= 64);
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    it_stub_stop(&stub);
    it_stub stub2;
    es_stub_start(&stub2, port, &e, 200);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 300, 40000));
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub2);
    free(log);
    env_done(&e);
}

/* The case the whole design is for: the agent is restarted in the middle of an
 * outage.
 *
 * Two documents are delivered first, so there is a real checkpoint to be
 * wrong about. Then the server goes away, three more lines are written and
 * acknowledged by nobody, and the agent is stopped. The checkpoint must not
 * have moved past them -- and start_position is `end`, so if it had, those
 * three lines would be gone for good rather than merely late. */
static void scenario_es_restart_during_an_outage(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: end\n"
               "sinks:\n"
               "  - name: es\n"
               "    type: elasticsearch\n"
               "    url: \"http://127.0.0.1:%d\"\n"
               "    index: logs-k8s\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [es] }\n",
               port);
    env_start_config(&e);

    write_lines(log, 2, "acknowledged before the outage");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 2, 10000));

    it_stub_stop(&stub);
    it_append_cri(log, TS, "stdout", "F", "stranded one");
    it_append_cri(log, TS, "stdout", "F", "stranded two");
    it_append_cri(log, TS, "stdout", "F", "stranded three");
    CHECK(it_wait_metric(e.port, "logagent_es_retries_total{sink=\"es\"}", 1, 15000));

    /* A clean stop with a batch still in hand: the drain gives up on it, and
     * the position written is the end of what was acknowledged and not one
     * byte further. */
    env_stop(&e);

    it_stub stub2;
    es_stub_start(&stub2, port, &e, 200);
    env_start_config(&e);

    /* A fresh process, so the counter starts at zero: three is exactly the
     * three that were stranded. */
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 3, 20000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&stub2, body, sizeof(body)) > 0);
    CHECK(strstr(body, "stranded") != nullptr);

    /* And not the two that were already acknowledged: a clean shutdown
     * checkpoints exactly, where a crash is only obliged not to lose. */
    it_sleep_ms(500);
    unsigned long long sent = 0, dropped = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", &sent);
    CHECK_U64(sent, 3);
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub2);
    free(log);
    env_done(&e);
}

/* An Elasticsearch nobody can reach must not take the other destination down
 * with it. The sinks have separate queues and separate ticks; only a queue
 * that actually fills turns into backpressure, and this stays under that. */
static void scenario_es_outage_does_not_stall_another_sink(void)
{
    env e;
    env_init(&e);

    int   dead = next_port(); /* nothing will ever answer here */
    char *log  = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: es\n"
               "    type: elasticsearch\n"
               "    url: \"http://127.0.0.1:%d\"\n"
               "    index: logs-k8s\n"
               "    batch_timeout: 100ms\n"
               "    queue_records: 4096\n"
               "  - { name: out, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [es, out] }\n",
               dead, e.out);
    env_start_config(&e);

    write_lines(log, 20, "this still gets written down");

    /* The file sink delivers everything while the network one is stuck. */
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"out\"}", 20, 10000));

    unsigned long long sent = 0, dropped = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", &sent);
    CHECK_U64(sent, 0);
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A credential that is wrong, and then is not.
 *
 * 401 is not permanent here: the usual cause is a rotated Secret, and the file
 * is re-read on every rejection rather than once, so the correction is picked
 * up without a rollout. A reload that latched until the next success would
 * mean the fix was never seen -- there is no next success. */
static void scenario_es_credential_is_reread(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 401);

    char pwfile[512];
    snprintf(pwfile, sizeof(pwfile), "%s/espw", e.root);
    FILE *f = fopen(pwfile, "w");
    CHECK(f != nullptr);
    if (f) {
        fputs("wrong\n", f);
        fclose(f);
    }

    char extra[768];
    snprintf(extra, sizeof(extra),
             ES_DEFAULTS "    username: elastic\n    password_file: %s\n", pwfile);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, extra);
    env_start_config(&e);

    write_lines(log, 1, "let me in");

    CHECK(it_wait_metric(e.port, "logagent_es_retries_total{sink=\"es\"}", 2, 15000));
    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", &dropped);
    /* Refused, not rejected: a 401 does not throw the batch away. */
    CHECK_U64(dropped, 0);

    /* Rotate the Secret, and keep refusing: the reload happens when a
     * rejection arrives, so the corrected value reaches the wire on the
     * attempt after the next 401 rather than on the next attempt. */
    f = fopen(pwfile, "w");
    CHECK(f != nullptr);
    if (f) {
        fputs("s3cr3t\n", f);
        fclose(f);
    }

    /* base64("elastic:s3cr3t"). Polled rather than counted off the retry
     * metric: what is under test is that the new value reaches the server at
     * all, and which attempt carries it is a detail of the backoff. */
    static const char *const ROTATED = "Basic ZWxhc3RpYzpzM2NyM3Q=";
    char                     auth[256] = "";
    bool                     in_use    = false;
    for (int i = 0; i < 80 && !in_use; i++) {
        if (it_stub_last_header(&stub, "Authorization", auth, sizeof(auth)) &&
            strcmp(auth, ROTATED) == 0)
            in_use = true;
        else
            it_sleep_ms(250);
    }
    CHECK(in_use);

    /* And with the right credential it goes through, without the agent having
     * been restarted at any point. */
    it_stub_respond(&stub, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", 1, 30000));
    CHECK(it_stub_last_header(&stub, "Authorization", auth, sizeof(auth)));
    CHECK_STR(auth, ROTATED);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A server that refuses the body off the headers, which is what something in
 * front of Elasticsearch does when the request is larger than it will pass.
 * That is a fact about the request and will be just as true next time, so the
 * batch is dropped and counted rather than retried for ever. */
static void scenario_es_early_rejection(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, IT_STUB_EARLY);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    write_lines(log, 2, "too much, apparently");

    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"es\"}", 2, 10000));

    unsigned long long sent = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", &sent);
    CHECK_U64(sent, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* ------------------------------------------------------ cloud logging -- */

/* Two stubs: one pretending to be the GCE metadata server, one pretending to
 * be logging.googleapis.com. Between them they cover everything the sink does
 * that a real Google project would otherwise be needed for -- and unlike a
 * real project they can be made to fail on demand, which is the half that
 * matters. */
typedef struct {
    it_stub meta;
    it_stub api;
    char    meta_dir[512];
    char    api_dir[512];
    int     meta_port;
    int     api_port;
} gcp_stubs;

static void gcp_stubs_start(gcp_stubs *g, env *e, int api_status)
{
    snprintf(g->meta_dir, sizeof(g->meta_dir), "%s/metastub", e->root);
    snprintf(g->api_dir, sizeof(g->api_dir), "%s/apistub", e->root);
    CHECK(it_mkdirs(g->meta_dir) == 0);
    CHECK(it_mkdirs(g->api_dir) == 0);

    g->meta_port = next_port();
    g->api_port  = next_port();
    CHECK(it_stub_start_mode(&g->meta, g->meta_port, g->meta_dir, 200, IT_STUB_METADATA));
    CHECK(it_stub_start(&g->api, g->api_port, g->api_dir, api_status));
}

static void gcp_stubs_stop(gcp_stubs *g)
{
    it_stub_stop(&g->meta);
    it_stub_stop(&g->api);
}

static void gcp_config_batch(env *e, const gcp_stubs *g, const char *batch, const char *extra)
{
    env_config(e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "%s"
               "%s"
               "routes:\n"
               "  - { match: {}, sinks: [gcp] }\n",
               g->api_port, g->meta_port, batch, extra);
}

static void gcp_config(env *e, const gcp_stubs *g, const char *extra)
{
    gcp_config_batch(e, g, "    batch_timeout: 100ms\n", extra);
}

/* The whole shape of one write: the identity Cloud Logging needs, which the
 * request states for the entries that share it and an entry states for
 * itself where it differs. Here there is one container, so the request says
 * all of it. */
static void scenario_gcp_delivers(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    write_lines(log, 4, "hello from the cloud logging sink");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 4, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    /* The request envelope. */
    CHECK(strstr(body, "\"partialSuccess\":true") != nullptr);
    CHECK(strstr(body, "\"entries\":[") != nullptr);

    /* Identity: the project comes from the metadata server, the rest of the
     * resource from the log file's own path. */
    CHECK(strstr(body, "\"logName\":\"projects/it-project/logs/stdout\"") != nullptr);
    CHECK(strstr(body, "\"type\":\"k8s_container\"") != nullptr);
    CHECK(strstr(body, "\"project_id\":\"it-project\"") != nullptr);
    CHECK(strstr(body, "\"cluster_name\":\"it-cluster\"") != nullptr);
    CHECK(strstr(body, "\"location\":\"europe-west3\"") != nullptr);
    CHECK(strstr(body, "\"namespace_name\":\"prod\"") != nullptr);
    CHECK(strstr(body, "\"pod_name\":\"api-0\"") != nullptr);
    CHECK(strstr(body, "\"container_name\":\"app\"") != nullptr);

    CHECK(strstr(body, "\"insertId\":") != nullptr);
    CHECK(strstr(body, "\"textPayload\":\"hello from the cloud logging sink\"") != nullptr);

    /* The insertId opens with the node and the file's inode in hex: the
     * identity a resent line is recognised by. */
    struct stat st;
    CHECK(stat(log, &st) == 0);
    char id_head[96];
    snprintf(id_head, sizeof(id_head), "\"insertId\":\"it-node-%llx-", (unsigned long long)st.st_ino);
    CHECK(strstr(body, id_head) != nullptr);

    /* And it got there having asked for a token exactly once: the facts and
     * the credential are fetched, not fetched per batch. */
    CHECK_U64(it_stub_tokens_issued(&g.meta), 1);

    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* An access log arrives as a request, not as prose: the fields the parsers
 * lift become Cloud Logging's own httpRequest, where the log viewer renders
 * them and `httpRequest.status` is a query. What maps moves out of the
 * payload rather than being said twice -- the raw line is still the message,
 * so nothing is lost -- and what does not map stays a field. */
static void scenario_gcp_http_request(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "istio-proxy", "0.log");
    gcp_config(&e, &g, "parse:\n  text:\n    default: envoy\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "[2026-08-22T13:21:06.564Z] \"GET /boom HTTP/1.1\" 503 UF via_upstream - "
                  "\"-\" 12 34 147 0 \"-\" \"curl/8.14.1\" \"req-1\" \"logdemo:8080\" "
                  "\"10.244.0.26:8080\" inbound|8080|| 127.0.0.6:42005 10.244.0.26:8080 "
                  "10.244.0.27:57110 outbound_.8080_._.logdemo.demo.svc.cluster.local default");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    /* The request, in Cloud Logging's own shape. */
    CHECK(strstr(body, "\"httpRequest\":{") != nullptr);
    CHECK(strstr(body, "\"requestMethod\":\"GET\"") != nullptr);
    CHECK(strstr(body, "\"requestUrl\":\"/boom\"") != nullptr);
    CHECK(strstr(body, "\"protocol\":\"HTTP/1.1\"") != nullptr);
    CHECK(strstr(body, "\"userAgent\":\"curl/8.14.1\"") != nullptr);
    /* A bare number, because status is an int32. */
    CHECK(strstr(body, "\"status\":503") != nullptr);
    /* Sizes are int64, which proto3 JSON writes as strings. */
    CHECK(strstr(body, "\"requestSize\":\"12\"") != nullptr);
    CHECK(strstr(body, "\"responseSize\":\"34\"") != nullptr);
    /* Envoy's milliseconds, as the Duration the API asks for. */
    CHECK(strstr(body, "\"latency\":\"0.147s\"") != nullptr);

    /* Mapped fields left the payload; the ones with no home in httpRequest
     * stayed, and the message is still the whole line. */
    CHECK(strstr(body, "\"response_code\"") == nullptr);
    CHECK(strstr(body, "\"user_agent\"") == nullptr);
    CHECK(strstr(body, "\"response_flags\":\"UF\"") != nullptr);
    CHECK(strstr(body, "\"message\":\"[2026-08-22T13:21:06.564Z] ") != nullptr);

    /* The node, under the name a managed cluster uses for it. */
    CHECK(strstr(body, "\"compute.googleapis.com/resource_name\":\"it-node\"") != nullptr);

    /* A 5xx access log is an error, which is severity rather than payload. */
    CHECK(strstr(body, "\"severity\":\"ERROR\"") != nullptr);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* label_fields promotes a lifted field into the entry's labels, which Cloud
 * Logging indexes and jsonPayload is not. A field can be both a label and
 * part of the request -- asking for response_code indexed and having it as
 * httpRequest.status are two different answers to two different questions --
 * and either way it leaves the payload rather than being said a third time. */
static void scenario_gcp_label_fields(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "    label_fields: [response_code, tenant]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"served\",\"response_code\":\"503\",\"tenant\":\"acme\","
                  "\"note\":\"kept\"}");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    /* Indexed, beside the labels the file already contributes. */
    CHECK(strstr(body, "\"response_code\":\"503\"") != nullptr);
    CHECK(strstr(body, "\"tenant\":\"acme\"") != nullptr);
    CHECK(strstr(body, "\"compute.googleapis.com/resource_name\":\"it-node\"") != nullptr);

    /* A status is still a status: the same field is the request's, as a
     * number, and the severity that follows from it. */
    CHECK(strstr(body, "\"status\":503") != nullptr);
    CHECK(strstr(body, "\"severity\":\"ERROR\"") != nullptr);

    /* What was not asked for stays an ordinary payload field, and the
     * promoted ones are not repeated there. */
    CHECK(strstr(body, "\"note\":\"kept\"") != nullptr);
    CHECK(strstr(body, "\"jsonPayload\":{\"message\":\"served\"") != nullptr);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* A value that plainly is a number goes out as one, so that a filter can
 * compare it instead of matching its text. The rules are deliberately narrow,
 * and the cases that stay strings are the point of the test: an identifier
 * with a leading zero, something too long to survive being a double, and
 * anything wearing a unit. */
static void scenario_gcp_numeric_payload_fields(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"m\",\"code\":503,\"took\":31.25,\"below\":-2,\"zero\":0,"
                  "\"ok\":true,\"off\":false,\"absent\":null,"
                  "\"order\":\"007\",\"trace\":\"12345678901234567890\","
                  "\"dur\":\"31.2ms\",\"sci\":\"1e5\",\"ver\":\"1.2.3\","
                  "\"spelled\":\"null\"}");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    /* Compared, not matched. */
    CHECK(strstr(body, "\"code\":503") != nullptr);
    CHECK(strstr(body, "\"took\":31.25") != nullptr);
    CHECK(strstr(body, "\"below\":-2") != nullptr);
    CHECK(strstr(body, "\"zero\":0") != nullptr);
    CHECK(strstr(body, "\"ok\":true") != nullptr);
    CHECK(strstr(body, "\"off\":false") != nullptr);

    /* A null is not lifted at all by default -- parse.json.lift_nulls is off,
     * because a line saying it has nothing costs the same to carry as one
     * saying something. So the key is absent, not null and not "null". */
    CHECK(strstr(body, "\"absent\"") == nullptr);

    /* A string that merely spells it is a string and survives, because the
     * decision is made at the lift where the type is still known. */
    CHECK(strstr(body, "\"spelled\":\"null\"") != nullptr);

    /* Left alone, each for its own reason: a leading zero is an identifier,
     * twenty digits do not survive a double, and a unit is not a number. */
    CHECK(strstr(body, "\"order\":\"007\"") != nullptr);
    CHECK(strstr(body, "\"trace\":\"12345678901234567890\"") != nullptr);
    CHECK(strstr(body, "\"dur\":\"31.2ms\"") != nullptr);
    CHECK(strstr(body, "\"sci\":\"1e5\"") != nullptr);
    CHECK(strstr(body, "\"ver\":\"1.2.3\"") != nullptr);

    /* The server took it, which is the part a hand-built JSON number can get
     * wrong in a way no assertion above would notice. */
    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* Two keys that are different bytes and the same name once written.
 *
 * A byte that does not decode goes out as U+FFFD, on either transport, so
 * "caf\xE9" and "caf\xE8" -- Latin-1 where UTF-8 was expected, or plain
 * garbage -- are two fields to the lifter and one name in the payload. That
 * is the repeated map key the API answers with 400 for the whole request,
 * and one such line would cost every entry batched with it. The first one is
 * kept, the rule everywhere else.
 *
 * The pairs are of every length the scan for such a byte takes differently:
 * under four bytes, four to seven, and eight or more with the byte in the
 * first word, in a later one and in the last. */
static void scenario_gcp_payload_keys_that_sanitise_alike(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"hi\",\"caf\xE9\":1,\"keep\":\"x\",\"caf\xE8\":2,"
                  "\"caf\xEF\xBF\xBD\":3,\"\xE9\":4,\"\xE8\":5,\"zz\xE9\":6,\"zz\xE8\":7,"
                  "\"x\xE9zzzzzzzzz\":8,\"x\xE8zzzzzzzzz\":9,\"long-name\xE9zzzzzzzzzz\":10,"
                  "\"long-name\xE8zzzzzzzzzz\":11,\"a-much-longer-name-\xE9\":12,"
                  "\"a-much-longer-name-\xE8\":13}");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    /* Once, whichever bytes the line spelled it with -- and the first. */
    CHECK_U64(count_substr(body, "\"caf\xEF\xBF\xBD\":"), 1);
    CHECK(strstr(body, "\"caf\xEF\xBF\xBD\":1") != nullptr);
    CHECK(strstr(body, "\"keep\":\"x\"") != nullptr);
    static const struct {
        const char *name, *first;
    } PAIRS[] = {
        { "\"\xEF\xBF\xBD\":", "\"\xEF\xBF\xBD\":4" },
        { "\"zz\xEF\xBF\xBD\":", "\"zz\xEF\xBF\xBD\":6" },
        { "\"x\xEF\xBF\xBDzzzzzzzzz\":", "\"x\xEF\xBF\xBDzzzzzzzzz\":8" },
        { "\"long-name\xEF\xBF\xBDzzzzzzzzzz\":", "\"long-name\xEF\xBF\xBDzzzzzzzzzz\":10" },
        { "\"a-much-longer-name-\xEF\xBF\xBD\":", "\"a-much-longer-name-\xEF\xBF\xBD\":12" },
    };
    for (size_t i = 0; i < _Countof(PAIRS); i++) {
        CHECK_U64(count_substr(body, PAIRS[i].name), 1);
        CHECK(strstr(body, PAIRS[i].first) != nullptr);
    }

    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* A line that says the same key twice.
 *
 * A logged command line is the ordinary case: `--source=a --source=b` is two
 * perfectly good logfmt pairs with one key. The payload Cloud Logging wants is
 * a protobuf Struct, whose fields are a map, and its parser refuses a repeated
 * key with 400 "Repeated map key" -- failing the whole request rather than the
 * entry that caused it, and permanently, since 400 is not retried. One such
 * line takes an entire batch with it.
 *
 * The first field wins, which is the rule the JSON lifter has always applied;
 * this pins that the text parser now applies it too. */
static void scenario_gcp_duplicate_payload_keys(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    /* Its own configuration rather than gcp_config's, for the one thing that
     * block cannot carry: a parse section, since the text parser is off by
     * default and logfmt is the format that produces the repeat. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  text:\n"
               "    default: logfmt\n"
               "sinks:\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [gcp] }\n",
               g.api_port, g.meta_port);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "msg=starting --source=a keep=x --source=b trip=1 trip=2 trip=3");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    /* Once each, whatever the line said. Repeated in a Struct is what the API
     * refuses, so this is the assertion the whole change exists for. */
    CHECK_U64(count_substr(body, "\"--source\":"), 1);
    CHECK_U64(count_substr(body, "\"trip\":"), 1);

    /* And it is the first one that survived. */
    CHECK(strstr(body, "\"--source\":\"a\"") != nullptr);
    CHECK(strstr(body, "\"--source\":\"b\"") == nullptr);
    CHECK(strstr(body, "\"trip\":1") != nullptr);

    /* The field that was not repeated is untouched. */
    CHECK(strstr(body, "\"keep\":\"x\"") != nullptr);

    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* parse.json.lift_nulls, turned on.
 *
 * Off -- the default, asserted in "sends numbers as numbers" above -- a null is
 * never lifted, so no sink sees one and half of an Envoy access log's bytes do
 * not exist. On, it is lifted as the four characters "null" and the sink says
 * what it can of it: a Struct holds a real null, so Cloud Logging gets one.
 *
 * The flag reaches the sink rather than being re-derived there, because only
 * the lift knows the difference between a null and a string that spells one.
 * With it off, those four bytes can only be a string -- which is why the
 * `spelled` field below stays quoted in the default case and this one. */
static void scenario_gcp_lift_nulls(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  json:\n"
               "    lift_nulls: true\n"
               "sinks:\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [gcp] }\n",
               g.api_port, g.meta_port);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"m\",\"absent\":null,\"kept\":\"x\"}");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    /* Present, and a null rather than the text of one. */
    CHECK(strstr(body, "\"absent\":null") != nullptr);
    CHECK(strstr(body, "\"absent\":\"null\"") == nullptr);
    CHECK(strstr(body, "\"kept\":\"x\"") != nullptr);

    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* A promoted label is a string even when it looks like a number: Cloud
 * Logging's labels are a map of strings, and a bare number there is a
 * malformed entry rather than a cleverer one. */
static void scenario_gcp_labels_stay_strings(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "    label_fields: [code]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"m\",\"code\":503,\"other\":7}");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    CHECK(strstr(body, "\"code\":\"503\"") != nullptr);  /* the label, quoted */
    CHECK(strstr(body, "\"code\":503") == nullptr);      /* and nowhere bare */
    CHECK(strstr(body, "\"other\":7") != nullptr);       /* the payload, bare */

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* Severity is what the record says, and Cloud Logging's vocabulary is not
 * ours: it has no TRACE, so the lowest thing it does have is what a trace
 * line becomes. A record nobody gave a level keeps none -- an absent
 * severity reads as DEFAULT there, which is the truth, where INFO would be
 * an invention. */
static void scenario_gcp_severity_vocabulary(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config_batch(&e, &g, BATCH_OF(2), "");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"trace\",\"msg\":\"down here\"}");
    it_append_cri(log, TS, "stdout", "F", "just prose, no level anywhere");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 2, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    /* TRACE has no Cloud Logging spelling; DEBUG is the floor. */
    CHECK(strstr(body, "\"severity\":\"DEBUG\"") != nullptr);
    CHECK(strstr(body, "\"severity\":\"TRACE\"") == nullptr);

    /* Exactly one entry carries a severity: the prose line carries none. */
    const char *at = strstr(body, "\"severity\":");
    CHECK(at != nullptr);
    CHECK(at && strstr(at + 1, "\"severity\":") == nullptr);
    CHECK(strstr(body, "just prose, no level anywhere") != nullptr);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* An entry the server would refuse on size is cut to fit here, labelled as
 * cut, and sent. Escaping is what gets this one there: control bytes become
 * six characters each, so a line well inside max_line_bytes encodes past the
 * API's ceiling. What is cut is measured in what the message encodes to, so
 * nearly all of the 256 KB an entry may be is used -- cut by the bytes it is
 * over, as if a byte were a character, this line would lose all of itself.
 * The rest of the batch is unaffected: one enormous line does not cost its
 * neighbours their delivery, and is not itself the price. */
static void scenario_gcp_cuts_an_oversized_entry_to_fit(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config_batch(&e, &g, BATCH_OF(3), "");
    env_start_config(&e);

    /* 60 KB of control bytes, six characters each once escaped: past the
     * 256 KB an entry may be, while the raw line is far inside the 256 KB a
     * line may be. */
    static char huge[60 * 1024];
    memset(huge, '\a', sizeof(huge) - 1);
    huge[sizeof(huge) - 1] = '\0';

    it_append_cri(log, TS, "stdout", "F", "before the big one");
    it_append_cri(log, TS, "stdout", "F", huge);
    it_append_cri(log, TS, "stdout", "F", "after the big one");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 3, 10000));
    CHECK(it_wait_metric(e.port, "logagent_gcp_entries_cut_total{sink=\"gcp\"}", 1, 5000));
    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\",reason=\"too_large\"}",
                    &dropped));
    CHECK_U64(dropped, 0);

    static char body[512 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);
    CHECK(strstr(body, "before the big one") != nullptr);
    CHECK(strstr(body, "after the big one") != nullptr);

    /* Inside the limit, and within a kilobyte of it. */
    size_t kept = times_in(body, "\\u0007");
    CHECK(kept * 6 <= 256 * 1024);
    CHECK(kept * 6 > 255 * 1024);
    /* It says it was cut, and it is the only one that does. */
    CHECK_U64(times_in(body, "\"truncated\":\"true\""), 1);

    /* And the agent said which one it was. */
    CHECK(agent_said(&e, "sent with", "prod/api-0/app"));

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* When the message cannot give up what the entry is over by, the largest
 * lifted field is left out, whole: a JSON line whose bulk is one member that
 * is not its message arrives with its message, its other members and the
 * label that says it was cut. A lifted value is a kilobyte at most unless
 * parse.json.max_field_bytes says otherwise, which here it does. */
static void scenario_gcp_leaves_out_a_field_too_large_to_send(void)
{
    /* Wherever the field would have gone: into the payload, or -- named in
     * label_fields -- among the entry's labels. */
    for (int as_label = 0; as_label < 2; as_label++) {
        env e;
        env_init(&e);

        gcp_stubs g;
        gcp_stubs_start(&g, &e, 200);

        char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
        env_config(&e,
                   "input:\n"
                   "  start_position: beginning\n"
                   "  max_line_bytes: 1MB\n"
                   "  max_record_bytes: 1MB\n"
                   "parse:\n"
                   "  json:\n"
                   "    max_field_bytes: 512KB\n"
                   "sinks:\n"
                   "  - name: gcp\n"
                   "    type: cloud_logging\n"
                   "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
                   "    metadata_endpoint: \"127.0.0.1:%d\"\n"
                   "    batch_timeout: 100ms\n"
                   "%s"
                   "routes:\n"
                   "  - { match: {}, sinks: [gcp] }\n",
                   g.api_port, g.meta_port, as_label ? "    label_fields: [blob]\n" : "");
        env_start_config(&e);

        enum { BLOB = 290000 };
        static char line[BLOB + 128];
        size_t n = (size_t)snprintf(line, sizeof(line), "{\"msg\":\"small one\",\"blob\":\"");
        memset(line + n, 'b', BLOB);
        n += BLOB;
        n += (size_t)snprintf(line + n, sizeof(line) - n, "\",\"keep\":\"yes\"}");
        append_long_cri(log, line, n);

        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));
        CHECK(it_wait_metric(e.port, "logagent_gcp_entries_cut_total{sink=\"gcp\"}", 1, 5000));

        static char body[512 * 1024];
        CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);
        CHECK(strstr(body, "small one") != nullptr);
        CHECK(strstr(body, "\"keep\":\"yes\"") != nullptr);
        CHECK(strstr(body, "bbbbbbbb") == nullptr);
        CHECK(strstr(body, "\"truncated\":\"true\"") != nullptr);
        CHECK(agent_said(&e, "1 field(s) left out", "prod/api-0/app"));

        env_stop(&e);
        gcp_stubs_stop(&g);
        free(log);
        env_done(&e);
    }
}

/* What nothing makes fit is dropped here, and named, rather than refused
 * there for the whole batch to learn of. A request whose path alone is past
 * the limit is such an entry: the path is the httpRequest's, which is neither
 * the message nor a field of the payload. Its neighbour arrives. */
static void scenario_gcp_drops_what_cannot_be_made_to_fit(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  max_line_bytes: 1MB\n"
               "  max_record_bytes: 1MB\n"
               "parse:\n"
               "  json:\n"
               "    max_field_bytes: 512KB\n"
               "sinks:\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [gcp] }\n",
               g.api_port, g.meta_port);
    env_start_config(&e);

    enum { PATH = 300000 };
    static char line[PATH + 128];
    size_t      n =
        (size_t)snprintf(line, sizeof(line), "{\"method\":\"GET\",\"status\":200,\"path\":\"/");
    memset(line + n, 'p', PATH);
    n += PATH;
    n += (size_t)snprintf(line + n, sizeof(line) - n, "\"}");
    append_long_cri(log, line, n);
    it_append_cri(log, TS, "stdout", "F", "the one after");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\",reason=\"too_large\"}", 1,
                         5000));
    unsigned long long cut = 1;
    CHECK(it_metric(e.port, "logagent_gcp_entries_cut_total{sink=\"gcp\"}", &cut));
    CHECK_U64(cut, 0);

    static char body[512 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);
    CHECK(strstr(body, "the one after") != nullptr);
    CHECK(agent_said(&e, "dropping a", "prod/api-0/app"));

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* One entry of a captured request, found by its message and copied out: from
 * the "{\"timestamp\"" that opens it to the one that opens the next. */
static bool gcp_entry_with(const char *entries, const char *msg, char *out, size_t cap)
{
    const char *at = strstr(entries, msg);
    if (!at)
        return false;
    const char *open = nullptr;
    for (const char *p = entries; (p = strstr(p, "{\"timestamp\"")) != nullptr && p < at; p++)
        open = p;
    if (!open)
        return false;
    const char *end = strstr(at, "{\"timestamp\"");
    size_t      n   = end ? (size_t)(end - open) : strlen(open);
    if (n >= cap)
        return false;
    memcpy(out, open, n);
    out[n] = '\0';
    return true;
}

/* One container, logging on its own, fills whole batches. A file may have
 * only input.inflight_per_file lines unacknowledged, and that is the most of
 * it one request can carry: at a default below the batch size, a container
 * that was most of a node's traffic was sent a ring at a time -- 256 lines a
 * round trip where the sink would have taken a thousand -- and read no
 * faster than that. Three thousand lines from one container are three or
 * four requests here; they were twelve. */
static void scenario_gcp_one_container_fills_a_batch(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 3000, "one of three thousand");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "    batch_timeout: 10s\n"
               "routes:\n"
               "  - { match: {}, sinks: [gcp] }\n",
               g.api_port, g.meta_port);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 3000, 10000));
    CHECK(it_stub_requests(&g.api) <= 5);

    /* Nothing was said at startup about batches that cannot fill: with the
     * defaults there is nothing to say. */
    it_lines said = it_read_lines(e.errlog);
    for (size_t i = 0; i < said.count; i++)
        CHECK(strstr(said.line[i], "inflight_per_file") == nullptr);
    it_free_lines(&said);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* The Cloud Logging stubs with an API that holds several requests at once
 * and counts the entries it takes: each entry of a REST body opens with its
 * timestamp. */
static void gcp_stubs_start_parallel(gcp_stubs *g, env *e, int api_status, int answer_after_ms)
{
    snprintf(g->meta_dir, sizeof(g->meta_dir), "%s/metastub", e->root);
    snprintf(g->api_dir, sizeof(g->api_dir), "%s/apistub", e->root);
    CHECK(it_mkdirs(g->meta_dir) == 0);
    CHECK(it_mkdirs(g->api_dir) == 0);

    g->meta_port = next_port();
    g->api_port  = next_port();
    CHECK(it_stub_start_mode(&g->meta, g->meta_port, g->meta_dir, 200, IT_STUB_METADATA));
    CHECK(it_stub_start_mode(&g->api, g->api_port, g->api_dir, api_status, IT_STUB_PARALLEL));
    it_stub_answer_after(&g->api, answer_after_ms);
    it_stub_count(&g->api, "{\"timestamp\":\"");
}

static void gcp_lanes_config(env *e, const gcp_stubs *g, unsigned in_flight, const char *extra)
{
    env_config(e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "    batches_in_flight: %u\n"
               "%s"
               "routes:\n"
               "  - { match: {}, sinks: [gcp] }\n",
               g->api_port, g->meta_port, in_flight,
               *extra ? extra : "    batch_timeout: 10s\n");
}

/* Several batches in flight. A sink has one request out at a time, so behind
 * a destination that takes a hundred and fifty milliseconds to answer it
 * delivers a batch for each of those and no more, however fast the lines
 * come. With batches_in_flight: 4 the destination is seen holding four
 * requests at once -- from one container on its own, because what a file may
 * have in flight follows what the sink can carry -- and every line arrives
 * exactly once, in eight requests of a thousand. */
static void scenario_several_batches_in_flight(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start_parallel(&g, &e, 200, 150);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 8000, "one of eight thousand");

    gcp_lanes_config(&e, &g, 4, "");
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 8000, 15000));
    CHECK_U64(it_stub_most_at_once(&g.api), 4);
    CHECK_U64(it_stub_requests(&g.api), 8);
    CHECK_U64(it_stub_counted(&g.api), 8000);
    /* One set of credentials for all four: the metadata server was asked
     * for a token once, and no lane sat on a batch waiting for its own. */
    CHECK_U64(it_stub_tokens_issued(&g.meta), 1);

    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\",reason=\"rejected\"}",
                    &dropped));
    CHECK_U64(dropped, 0);

    /* Nothing to say at startup: the allowance was not set, so it is what
     * the sink can have in flight. And the first batch may be read before
     * the first token is, which is said once; no lane opened later sits on
     * a batch waiting for a token of its own. */
    it_lines said     = it_read_lines(e.errlog);
    unsigned held_for = 0;
    for (size_t i = 0; i < said.count; i++) {
        CHECK(strstr(said.line[i], "inflight_per_file") == nullptr);
        held_for += strstr(said.line[i], "until there is an access token") != nullptr;
    }
    CHECK(held_for <= 1);
    it_free_lines(&said);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* A batch larger than the destination takes. Cloud Logging takes a thousand
 * entries a request whatever the sink is told, and a sink told five thousand
 * with four batches in flight is four requests of a thousand out at once --
 * not four lanes holding five thousand each and sending them a thousand at
 * a time, with a wait between. Eight thousand lines are eight requests, and
 * they are done in well under the second a held-back tail would wait. */
static void scenario_batch_larger_than_the_destination_takes(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start_parallel(&g, &e, 200, 100);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 8000, "one of eight thousand");

    gcp_lanes_config(&e, &g, 4, "    batch_entries: 5000\n    batch_timeout: 10s\n");
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 8000, 5000));
    CHECK_U64(it_stub_most_at_once(&g.api), 4);
    CHECK_U64(it_stub_requests(&g.api), 8);
    CHECK_U64(it_stub_counted(&g.api), 8000);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* The telemetry listener answers a probe with every one of its slots taken
 * by connections that say nothing. It is open to every pod in the cluster
 * and has sixteen slots; a peer that opens sixteen connections and sends
 * nothing held all of them for the ten seconds each is allowed, the probe's
 * connection found no slot and was closed unanswered, and three of those
 * are a healthy agent restarted by its kubelet. The one that has waited
 * longest without asking for anything makes way -- for a probe, and for the
 * next silent connection too, so that holding the listener takes opening
 * connections faster than a probe can send a line. */
static void scenario_silent_connections_do_not_keep_a_probe_out(void)
{
    enum { SILENT = 24 };
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_start(&e, "end");

    int fds[SILENT];
    for (int i = 0; i < SILENT; i++) {
        fds[i] = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fds[i] >= 0);
        struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons((uint16_t)e.port) };
        to.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
        CHECK(connect(fds[i], (struct sockaddr *)&to, sizeof(to)) == 0);
        /* Half of them half a request: still nothing that can be answered. */
        if (i % 2)
            CHECK(write(fds[i], "GET /hea", 8) == 8);
    }
    it_sleep_ms(100);

    for (int probe = 0; probe < 3; probe++) {
        char *answer = it_http_get(e.port, "/healthz");
        CHECK(answer != nullptr && strstr(answer, " 200 ") != nullptr);
        free(answer);
    }
    unsigned long long up = 0;
    CHECK(it_metric(e.port, "logagent_uptime_seconds", &up));

    for (int i = 0; i < SILENT; i++)
        close(fds[i]);
    env_stop(&e);
    free(log);
    env_done(&e);
}

/* What the agent is allowed to tail and what the kernel lets the process
 * open are two numbers, and a container runtime's default for the second can
 * be the smaller. Started with fewer descriptors than input.max_open_files
 * needs and allowed more, the agent takes them; allowed fewer than it needs,
 * it says at startup how many files that leaves -- rather than at the open()
 * that fails, on a file that is then not read. */
static void scenario_descriptors_are_asked_for(void)
{
    struct rlimit was;
    CHECK(getrlimit(RLIMIT_NOFILE, &was) == 0);

    for (int round = 0; round < 2; round++) {
        env e;
        env_init(&e);
        char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
        write_lines(log, 3, "a line");
        env_config(&e,
                   "input:\n"
                   "  start_position: beginning\n"
                   "  max_open_files: 512\n"
                   "sinks:\n"
                   "  - { name: out, type: stdout, path: \"%s\" }\n"
                   "routes:\n"
                   "  - { match: {}, sinks: [out] }\n",
                   e.out);

        it_next_spawn_nofile(128, round ? 300 : (unsigned long)was.rlim_max);
        env_start_config(&e);
        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"out\"}", 3, 5000));

        char limits[64];
        snprintf(limits, sizeof(limits), "/proc/%d/limits", (int)e.proc.pid);
        unsigned long long soft  = 0;
        it_lines           lines = it_read_lines(limits);
        for (size_t i = 0; i < lines.count; i++)
            (void)sscanf(lines.line[i], "Max open files %llu", &soft);
        it_free_lines(&lines);
        CHECK_U64(soft, round ? 300 : 512 + 256);

        bool     warned = false;
        it_lines said   = it_read_lines(e.errlog);
        for (size_t i = 0; i < said.count; i++)
            warned |= strstr(said.line[i], "may have only 300 descriptors") != nullptr &&
                      strstr(said.line[i], "about 44 log files") != nullptr;
        it_free_lines(&said);
        CHECK(warned == (round == 1));

        env_stop(&e);
        free(log);
        env_done(&e);
    }
}

/* A sink that writes each record as it gets it has no batch for a file to
 * fail to fill, and an agent with a small allowance and nothing but such a
 * sink has nothing to be told about one. */
static void scenario_no_batch_warning_for_stdout(void)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 20, "to a file");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  inflight_per_file: 64\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"out\"}", 20, 5000));

    it_lines said = it_read_lines(e.errlog);
    for (size_t i = 0; i < said.count; i++)
        CHECK(strstr(said.line[i], "inflight_per_file") == nullptr);
    it_free_lines(&said);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* The setting is a ceiling, and a node that is not in a hurry is nowhere
 * near it: lines that come a few hundred at a time, each lot answered before
 * the next, go down one connection, one request at a time, with sixteen
 * allowed. */
static void scenario_batches_in_flight_is_a_ceiling(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start_parallel(&g, &e, 200, 20);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 300, "the first lot");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "    batch_timeout: 100ms\n"
               "    batches_in_flight: 16\n"
               "routes:\n"
               "  - { match: {}, sinks: [gcp] }\n",
               g.api_port, g.meta_port);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 300, 10000));
    for (int lot = 2; lot <= 5; lot++) {
        write_lines(log, 300, "another lot");
        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}",
                             300ull * (unsigned)lot, 10000));
    }
    CHECK_U64(it_stub_counted(&g.api), 1500);
    CHECK_U64(it_stub_most_at_once(&g.api), 1);
    CHECK_U64(it_stub_connections(&g.api), 1);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* A lane is opened when the load asks for it, which may be long after the
 * agent read the configuration it started with -- and a reload has freed
 * that one. The lanes opened after a reload are made from the configuration
 * there is now: they deliver, to the same place, and the agent is still
 * standing. */
static void scenario_lanes_opened_after_a_reload(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start_parallel(&g, &e, 200, 150);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 100, "before the reload");

    static const char *const shape =
        "input:\n"
        "  start_position: beginning\n"
        "  read_interval: %s\n"
        "sinks:\n"
        "  - name: gcp\n"
        "    type: cloud_logging\n"
        "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
        "    metadata_endpoint: \"127.0.0.1:%d\"\n"
        "    batch_timeout: 100ms\n"
        "    batches_in_flight: 4\n"
        "routes:\n"
        "  - { match: {}, sinks: [gcp] }\n";
    env_config(&e, shape, "20ms", g.api_port, g.meta_port);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 100, 10000));
    CHECK_U64(it_stub_connections(&g.api), 1);

    env_config(&e, shape, "30ms", g.api_port, g.meta_port);
    it_signal(&e.proc, SIGHUP);
    CHECK(it_wait_metric(e.port, "logagent_config_reloads_total{outcome=\"applied\"}", 1, 5000));

    /* Four lanes' worth is what one file may have in flight, and reading it
     * takes some five reads 30 ms apart: answered in 150 ms, the first lane
     * could be free again before the fourth was needed, on a runner slow
     * enough. Answered in a second, four are open at once on any. */
    it_stub_answer_after(&g.api, 1000);
    write_lines_at_once(log, 8000, "after the reload");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 8100, 15000));
    CHECK_U64(it_stub_counted(&g.api), 8100);
    CHECK_U64(it_stub_most_at_once(&g.api), 4);
    CHECK_U64(it_stub_connections(&g.api), 4);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* The same writing with the allowance set below what the sink can carry: the
 * agent says at startup what that means, and the destination never holds
 * more than the allowance lets one container send. */
static void scenario_batches_in_flight_past_the_allowance(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start_parallel(&g, &e, 200, 150);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 6000, "one of six thousand");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  inflight_per_file: 2000\n"
               "sinks:\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "    batch_timeout: 10s\n"
               "    batches_in_flight: 4\n"
               "routes:\n"
               "  - { match: {}, sinks: [gcp] }\n",
               g.api_port, g.meta_port);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 6000, 15000));
    CHECK_U64(it_stub_most_at_once(&g.api), 2);
    CHECK_U64(it_stub_counted(&g.api), 6000);
    /* Whole batches, though two thousand is held as 2048: the odd lines are
     * the head of the next batch, not a request of their own. */
    CHECK_U64(it_stub_requests(&g.api), 6);

    it_lines said   = it_read_lines(e.errlog);
    bool     warned = false;
    for (size_t i = 0; i < said.count; i++)
        if (strstr(said.line[i], "batches_in_flight is 4") &&
            strstr(said.line[i], "inflight_per_file is 2000") &&
            strstr(said.line[i], "has 2 of those batches in flight"))
            warned = true;
    CHECK(warned);
    it_free_lines(&said);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* An outage behind several batches in flight, which is the case that must
 * not cost what the setting allows. The destination starts refusing while
 * the node is quiet; a thousand lines are a batch, it is refused, and it is
 * held and tried again. Then eighteen thousand more lines are written. No
 * lane is opened for them and nothing more is sent: the destination never
 * has more than the one request to refuse, the queue fills behind it, and
 * the agent stops reading with the queue and that one batch in memory -- for
 * as long as the outage lasts, and it says how far behind that leaves it.
 * When the destination answers again the lanes open, everything is
 * delivered once, and the agent holds nothing. */
static void scenario_an_outage_behind_several_batches(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start_parallel(&g, &e, 200, 50);

    char       *log[3];
    const char *uid[3] = { UID_A, UID_B, UID_C };
    const char *pod[3] = { "api-0", "api-1", "api-2" };
    for (int i = 0; i < 3; i++)
        log[i] = it_make_container_dir(e.root, "prod", pod[i], uid[i], "app", "0.log");
    write_lines(log[0], 1000, "while all is well");

    /* Every batch is cut by count, a thousand lines. One the timeout cut
     * would leave the rest of its lines to go on a second lane at the next
     * timeout, which on a slow runner comes before the first answer has been
     * read: two batches out, and rightly, the refusal not yet known. */
    gcp_lanes_config(&e, &g, 4, "    batch_timeout: 30s\n");
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1000, 10000));

    it_stub_respond(&g.api, 503);
    write_lines(log[0], 1000, "the batch that is refused");
    CHECK(it_wait_metric(e.port, "logagent_gcp_retries_total{sink=\"gcp\"}", 1, 10000));

    for (int i = 0; i < 3; i++)
        write_lines(log[i], 6000, "written into the outage");
    CHECK(it_wait_metric(e.port, "logagent_backpressure_total{reason=\"sink_queue_full\"}", 1,
                         10000));

    /* What is held is the batch being tried again, its thousand lines, and
     * behind it a queue as deep as a batch: 1023 records in 1024 slots. */
    unsigned long long read_then = 0, read_now = 0, live = 0, queued = 0, sent = 0;
    CHECK(it_metric(e.port, "logagent_lines_read_total", &read_then));
    CHECK_U64(read_then, 1000 + 1000 + 1023);
    it_sleep_ms(1500);
    CHECK(it_metric(e.port, "logagent_lines_read_total", &read_now));
    CHECK_U64(read_now, read_then);
    CHECK(it_metric(e.port, "logagent_sink_queue_records{sink=\"gcp\"}", &queued));
    CHECK_U64(queued, 1023);
    CHECK(it_metric(e.port, "logagent_records_live", &live));
    CHECK_U64(live, read_then - 1000);
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent));
    CHECK_U64(sent, 1000);
    /* One request at a time, all of them the same batch. */
    CHECK_U64(it_stub_most_at_once(&g.api), 1);
    CHECK_U64(it_stub_counted(&g.api), 1000);

    /* How far behind: nearly sixteen thousand lines of some seventy bytes
     * are still in the files, and one batch is out. */
    unsigned long long unread = 0, out = 0;
    CHECK(it_metric(e.port, "logagent_unread_bytes", &unread));
    CHECK(unread > 900000 && unread < 1400000);
    CHECK(it_metric(e.port, "logagent_sink_batches_in_flight{sink=\"gcp\"}", &out));
    CHECK_U64(out, 1);

    it_stub_respond(&g.api, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 20000, 30000));
    CHECK_U64(it_stub_counted(&g.api), 20000);
    CHECK(it_stub_most_at_once(&g.api) >= 2);
    CHECK(it_stub_most_at_once(&g.api) <= 4);

    CHECK(it_wait_metric_below(e.port, "logagent_unread_bytes", 1, 5000));
    CHECK(it_wait_metric_below(e.port, "logagent_records_live", 1, 5000));
    CHECK(it_wait_metric_below(e.port, "logagent_sink_queue_records{sink=\"gcp\"}", 1, 5000));
    unsigned long long held = 1, dropped = 1;
    CHECK(it_metric(e.port, "logagent_records_live_bytes", &held));
    CHECK_U64(held, 0);
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\",reason=\"rejected\"}",
                    &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    gcp_stubs_stop(&g);
    for (int i = 0; i < 3; i++)
        free(log[i]);
    env_done(&e);
}

/* The outage again, through each of the other sinks: every one of them has
 * to say when it is trying a batch again, and has to stop saying it when the
 * batch has gone, or the lanes in front of it either pile batches into an
 * outage or never hand out another. The destination answers, then refuses
 * everything, then answers again; a batch is refused, twelve thousand lines
 * are written behind it, and the agent sends that one batch over and over
 * and reads no further than its queue. Afterwards all of it is delivered,
 * several requests at a time.
 *
 * Every batch is cut by count, a thousand lines, as in the case above: one
 * the timeout cut would leave the rest of its lines to go on a second lane
 * before the refusal was known. */
static void outage_behind_lanes(const char *type, const char *url_path, const char *extra,
                                int ok_status, const char *ok_body, const char *retries)
{
    env e;
    env_init(&e);

    char stubdir[320];
    snprintf(stubdir, sizeof(stubdir), "%s/stub", e.root);
    CHECK(it_mkdirs(stubdir) == 0);
    int     port = next_port();
    it_stub stub;
    CHECK(it_stub_start_mode(&stub, port, stubdir, ok_status, IT_STUB_PARALLEL));
    it_stub_answer_after(&stub, 50);
    if (ok_body)
        it_stub_set_reply(&stub, ok_body);

    char       *log[3];
    const char *uid[3] = { UID_A, UID_B, UID_C };
    const char *pod[3] = { "api-0", "api-1", "api-2" };
    for (int i = 0; i < 3; i++)
        log[i] = it_make_container_dir(e.root, "prod", pod[i], uid[i], "app", "0.log");
    write_lines(log[0], 1000, "while all is well");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: out\n"
               "    type: %s\n"
               "    url: \"http://127.0.0.1:%d%s\"\n"
               "    batch_entries: 1000\n"
               "    batch_timeout: 30s\n"
               "    batches_in_flight: 4\n"
               "%s"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               type, port, url_path, extra);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"out\"}", 1000, 10000));

    it_stub_respond(&stub, 503);
    write_lines(log[0], 1000, "the batch that is refused");
    CHECK(it_wait_metric(e.port, retries, 1, 10000));

    for (int i = 0; i < 3; i++)
        write_lines(log[i], 4000, "written into the outage");
    CHECK(it_wait_metric(e.port, "logagent_backpressure_total{reason=\"sink_queue_full\"}", 1,
                         10000));

    /* What is held is the batch being tried again, its thousand lines, and
     * a full queue behind it, 1023, and nothing more. */
    unsigned long long read_then = 0, read_now = 0, sent = 0;
    CHECK(it_metric(e.port, "logagent_lines_read_total", &read_then));
    if (read_then != 1000 + 1000 + 1023)
        test_failf(__FILE__, __LINE__,
                   "%llu lines read into an outage, where the batch and the queue are 3023",
                   read_then);
    test_checks++;
    it_sleep_ms(1500);
    CHECK(it_metric(e.port, "logagent_lines_read_total", &read_now));
    CHECK_U64(read_now, read_then);
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"out\"}", &sent));
    CHECK_U64(sent, 1000);
    CHECK_U64(it_stub_most_at_once(&stub), 1);

    it_stub_respond(&stub, ok_status);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"out\"}", 14000, 30000));
    CHECK(it_stub_most_at_once(&stub) >= 2);
    CHECK(it_stub_most_at_once(&stub) <= 4);
    CHECK(it_wait_metric_below(e.port, "logagent_records_live", 1, 5000));
    CHECK(it_wait_metric_below(e.port, "logagent_unread_bytes", 1, 5000));
    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"out\",reason=\"rejected\"}",
                    &dropped));
    CHECK_U64(dropped, 0);

    /* And a batch afterwards still goes: the sink has not been left
     * believing something is being retried, which would hand out nothing. */
    write_lines(log[1], 1000, "after it all");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"out\"}", 15000, 5000));

    env_stop(&e);
    it_stub_stop(&stub);
    for (int i = 0; i < 3; i++)
        free(log[i]);
    env_done(&e);
}

static void scenario_loki_outage_behind_lanes(void)
{
    outage_behind_lanes("loki", "/loki/api/v1/push", "", 204, nullptr,
                        "logagent_loki_retries_total{sink=\"out\"}");
}

static void scenario_es_outage_behind_lanes(void)
{
    outage_behind_lanes("elasticsearch", "", "    index: logs-k8s\n", 200,
                        "{\"took\":1,\"errors\":false}",
                        "logagent_es_retries_total{sink=\"out\"}");
}

static void scenario_otlp_outage_behind_lanes(void)
{
    outage_behind_lanes("otlp", "", "", 200, "(nothing)",
                        "logagent_otlp_retries_total{sink=\"out\"}");
}

/* Killed with several batches in flight, the oldest of them unanswered.
 *
 * The first request is held for five seconds while the lanes beside it are
 * answered in eighty milliseconds: three thousand lines that were read later
 * are acknowledged while the first thousand are not, and the position is
 * written to disk ten times a second throughout. The file is read no
 * further than its allowance past that first line -- which is the other
 * thing seen here: one batch that takes long holds its own file back. Then
 * the agent is killed outright. What is on disk must not be past the first
 * line nobody confirmed, and the agent that starts next, from that position,
 * delivers every line: none is missing from what the destination took in
 * the two runs together. Lines taken twice are the price of a kill and are
 * not counted against it. */
static void scenario_killed_with_batches_in_flight(void)
{
    enum { LINES = 9000 };
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start_parallel(&g, &e, 200, 80);
    it_stub_first_takes(&g.api, 5000);
    it_stub_keep(&g.api);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    for (int i = 0; i < LINES; i++) {
        char msg[48];
        snprintf(msg, sizeof(msg), "kill-line-%05d", i);
        it_append_cri(log, TS, "stdout", "F", msg);
    }

    gcp_lanes_config(&e, &g, 4, "    batch_timeout: 10s\ncheckpoint: { interval: 100ms }\n");
    env_start_config(&e);

    /* The three thousand after the first thousand, which are still out. */
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 3000, 4000));
    it_sleep_ms(400);
    /* 4,000 asked for is 4,096 held: that far and no further, with nine
     * thousand lines in the file and three lanes with nothing to send. */
    unsigned long long read = 0, sent = 0;
    CHECK(it_metric(e.port, "logagent_lines_read_total", &read));
    CHECK_U64(read, 4096);
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent));
    CHECK_U64(sent, 3000);
    it_kill(&e.proc);

    size_t len  = 0;
    char  *kept = it_stub_kept(&g.api, &len);
    CHECK(kept != nullptr);
    /* The premise: the first line was not among what had been taken. */
    CHECK(kept && strstr(kept, "kill-line-00000") == nullptr);
    CHECK(kept && strstr(kept, "kill-line-03999") != nullptr);
    free(kept);

    it_stub_first_takes(&g.api, 0);
    env_start_config(&e);
    /* It cannot know what the first run delivered, only where it may start:
     * wait for it to have nothing left, rather than for a count. */
    unsigned long long unread = 1, live = 1;
    for (int tries = 0; tries < 200; tries++) {
        it_sleep_ms(100);
        if (it_metric(e.port, "logagent_unread_bytes", &unread) &&
            it_metric(e.port, "logagent_records_live", &live) && unread == 0 && live == 0 &&
            tries > 15)
            break;
    }
    CHECK_U64(unread, 0);
    CHECK_U64(live, 0);
    env_stop(&e);

    kept = it_stub_kept(&g.api, &len);
    CHECK(kept != nullptr);
    static unsigned char seen[LINES];
    memset(seen, 0, sizeof(seen));
    unsigned taken = 0;
    for (const char *p = kept; p && (p = strstr(p, "kill-line-")) != nullptr; p += 10) {
        unsigned long n = strtoul(p + 10, nullptr, 10);
        if (n < LINES) {
            seen[n] = 1;
            taken++;
        }
    }
    unsigned missing = 0;
    for (int i = 0; i < LINES; i++)
        missing += !seen[i];
    CHECK_U64(missing, 0);
    /* And the kill did cost something, or this was not the case it claims. */
    CHECK(taken > LINES);
    free(kept);

    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* Stopping with several batches in flight. Two and a half thousand lines,
 * into a queue deep enough that reading never has to stop, are two batches
 * at once and five hundred that wait ten seconds for more: the stop sends
 * those too, and waits for the answer before it goes. */
static void scenario_a_stop_drains_every_lane(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start_parallel(&g, &e, 200, 50);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 2500, "one of two and a half thousand");

    gcp_lanes_config(&e, &g, 3,
                     "    batch_timeout: 10s\n"
                     "    queue_records: 4096\n"
                     "shutdown: { drain_timeout: 5s }\n");
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 2000, 10000));
    it_sleep_ms(300);
    CHECK_U64(it_stub_counted(&g.api), 2000);

    env_stop(&e);
    CHECK_U64(it_stub_counted(&g.api), 2500);
    CHECK_U64(it_stub_requests(&g.api), 3);

    /* And it knows: a second start has nothing to send. */
    env_start_config(&e);
    it_sleep_ms(500);
    CHECK_U64(it_stub_counted(&g.api), 2500);
    env_stop(&e);

    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* Lanes are not a Cloud Logging matter: a Loki sink told to keep three
 * pushes in flight delivers everything it is given, through a queue that
 * drains. */
static void scenario_loki_several_batches_in_flight(void)
{
    env e;
    env_init(&e);

    char stubdir[320];
    snprintf(stubdir, sizeof(stubdir), "%s/stub", e.root);
    CHECK(it_mkdirs(stubdir) == 0);
    int     port = next_port();
    it_stub loki;
    CHECK(it_stub_start_mode(&loki, port, stubdir, 204, IT_STUB_PARALLEL));
    it_stub_answer_after(&loki, 100);

    char *a = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *b = it_make_container_dir(e.root, "prod", "api-1", UID_B, "app", "0.log");
    write_lines(a, 2500, "from the first");
    write_lines(b, 2500, "from the second");

    /* Ten batches of five hundred, cut by count: a timer that no batch
     * reaches, so that none goes short while the reading waits on the
     * answers to the three in flight. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_entries: 500\n"
               "    batch_timeout: 30s\n"
               "    batches_in_flight: 3\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 5000, 15000));
    CHECK_U64(it_stub_most_at_once(&loki), 3);
    CHECK_U64(it_stub_requests(&loki), 10);
    CHECK(it_wait_metric_below(e.port, "logagent_sink_queue_records{sink=\"loki\"}", 1, 5000));
    CHECK(it_wait_metric_below(e.port, "logagent_records_live", 1, 5000));

    env_stop(&e);
    it_stub_stop(&loki);
    free(a);
    free(b);
    env_done(&e);
}

/* What the entries of a request share is said once, by the request.
 *
 * Three containers in one batch of nine. Six entries are the second
 * container's, so its resource is the request's; six went to stderr, so that
 * log is the request's; and the node, which is every entry's, is the
 * request's label. An entry then says only what the request does not say for
 * it: five say nothing, one says its log (the busy container, on stdout), one
 * its resource (another container, on stderr), and two say both. What the API
 * keeps for an entry is its own where it has one and the request's where it
 * does not -- so each of the nine is stored as it would have been had it said
 * everything itself. */
static void scenario_gcp_says_once_what_entries_share(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *quiet = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *busy  = it_make_container_dir(e.root, "prod", "web-1", UID_B, "app", "0.log");
    char *third = it_make_container_dir(e.root, "prod", "db-2", UID_C, "app", "0.log");

    it_append_cri(quiet, TS, "stdout", "F", "quiet on stdout");
    for (int i = 0; i < 5; i++)
        it_append_cri(busy, TS, "stderr", "F", "busy on stderr");
    it_append_cri(busy, TS, "stdout", "F", "busy on stdout");
    it_append_cri(third, TS, "stderr", "F", "third on stderr");
    it_append_cri(third, TS, "stdout", "F", "third on stdout");

    /* One request, of all nine: the batch closes on its count, and nothing
     * else closes it first. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "    batch_entries: 9\n"
               "    batch_timeout: 30s\n"
               "routes:\n"
               "  - { match: {}, sinks: [gcp] }\n",
               g.api_port, g.meta_port);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 9, 10000));

    static char body[64 * 1024];
    static char entry[8 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);
    CHECK_U64(count_substr(body, "\"insertId\":"), 9);

    char *entries = strstr(body, "\"entries\":[");
    CHECK(entries != nullptr);
    if (entries) {
        /* The request: everything before its entries. */
        *entries = '\0';
        CHECK(strstr(body, "\"logName\":\"projects/it-project/logs/stderr\"") != nullptr);
        CHECK(strstr(body, "\"pod_name\":\"web-1\"") != nullptr);
        CHECK(strstr(body, "\"project_id\":\"it-project\"") != nullptr);
        CHECK(strstr(body, "\"labels\":{\"compute.googleapis.com/resource_name\":\"it-node\"}") !=
              nullptr);
        CHECK_U64(count_substr(body, "\"resource\":"), 1);

        /* The entries, counted: nothing of the request's is said again. */
        entries++;
        CHECK_U64(count_substr(entries, "\"pod_name\":\"web-1\""), 0);
        CHECK_U64(count_substr(entries, "logs/stderr"), 0);
        CHECK_U64(count_substr(entries, "\"pod_name\":\"api-0\""), 1);
        CHECK_U64(count_substr(entries, "\"pod_name\":\"db-2\""), 2);
        CHECK_U64(count_substr(entries, "\"resource\":"), 3);
        CHECK_U64(count_substr(entries, "\"logName\":\"projects/it-project/logs/stdout\""), 3);
        /* Three resources, each with the labels a resource has -- and no
         * entry with labels of its own, the node least of all. */
        CHECK_U64(count_substr(entries, "\"labels\":"), 3);
        CHECK_U64(count_substr(entries, "resource_name"), 0);
        CHECK_U64(count_substr(entries, "busy on stderr"), 5);

        /* And one by one: which entry says what. */
        CHECK(gcp_entry_with(entries, "busy on stderr", entry, sizeof(entry)));
        CHECK(strstr(entry, "\"logName\"") == nullptr);
        CHECK(strstr(entry, "\"resource\"") == nullptr);

        CHECK(gcp_entry_with(entries, "busy on stdout", entry, sizeof(entry)));
        CHECK(strstr(entry, "\"logName\":\"projects/it-project/logs/stdout\"") != nullptr);
        CHECK(strstr(entry, "\"resource\"") == nullptr);

        CHECK(gcp_entry_with(entries, "third on stderr", entry, sizeof(entry)));
        CHECK(strstr(entry, "\"logName\"") == nullptr);
        CHECK(strstr(entry, "\"pod_name\":\"db-2\"") != nullptr);

        CHECK(gcp_entry_with(entries, "third on stdout", entry, sizeof(entry)));
        CHECK(strstr(entry, "\"logName\":\"projects/it-project/logs/stdout\"") != nullptr);
        CHECK(strstr(entry, "\"pod_name\":\"db-2\"") != nullptr);

        CHECK(gcp_entry_with(entries, "quiet on stdout", entry, sizeof(entry)));
        CHECK(strstr(entry, "\"logName\":\"projects/it-project/logs/stdout\"") != nullptr);
        CHECK(strstr(entry, "\"pod_name\":\"api-0\"") != nullptr);
    }

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(quiet);
    free(busy);
    free(third);
    env_done(&e);
}

/* An entry is held to the API's size limit as the entry the server stores,
 * which includes what it left for the request to say. Two lines from one
 * container, so both are described by the request and write neither their
 * log nor their resource: one whose stored size is inside the limit, and one
 * three hundred bytes longer, whose written size is inside it and whose
 * stored size is not. The first is sent as it is; the second is cut to fit
 * and says so, rather than being refused there. */
static void scenario_gcp_size_limit_counts_what_the_request_says(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config_batch(&e, &g, BATCH_OF(4), "");
    env_start_config(&e);

    /* 43,000 control bytes are 258,000 once escaped; the tail of letters
     * places the entry. With 3,589 of them the entry is stored at about
     * 261,990 bytes, some 150 short of the 262,144 allowed. With 3,889 it is
     * written at about 262,000 -- still short -- and stored at about 262,290. */
    static char fits[43000 + 3589 + 1];
    static char over[43000 + 3889 + 1];
    memset(fits, '\a', 43000);
    memset(fits + 43000, 'f', sizeof(fits) - 43000 - 1);
    memset(over, '\a', 43000);
    memset(over + 43000, 'o', sizeof(over) - 43000 - 1);

    it_append_cri(log, TS, "stdout", "F", "before the big ones");
    it_append_cri(log, TS, "stdout", "F", fits);
    it_append_cri(log, TS, "stdout", "F", over);
    it_append_cri(log, TS, "stdout", "F", "after the big ones");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 4, 10000));

    unsigned long long cut = 0, dropped = 1;
    it_sleep_ms(300);
    CHECK(it_metric(e.port, "logagent_gcp_entries_cut_total{sink=\"gcp\"}", &cut));
    CHECK_U64(cut, 1);
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\",reason=\"too_large\"}",
                    &dropped));
    CHECK_U64(dropped, 0);

    /* The one that was cut is the one that was over: every 'f' is there. */
    static char body[1024 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);
    CHECK_U64(times_in(body, "f") >= 3589, 1);
    CHECK_U64(times_in(body, "\"truncated\":\"true\""), 1);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* Two numbers in every entry are written by this sink's own hand, a digit
 * pair at a time: the nine digits after the second in the timestamp, and the
 * record's offset in its file, which is what the insertId ends in. Both are
 * read back here against what went in -- fractions with zeros at the front,
 * in the middle and nowhere, and offsets of every length from two digits to
 * seven. The offsets come from lines the route drops, which move the file
 * along without adding to what is sent; each kept line is waited for before
 * the next is written, so the request it arrived in is the last one. */
static void scenario_gcp_writes_its_numbers_digit_for_digit(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {message: \"keep*\"}, sinks: [gcp] }\n",
               g.api_port, g.meta_port);
    env_start_config(&e);

    static const char *const STAMP[] = {
        "2026-08-21T09:00:00.000000001Z", "2026-08-21T09:00:00.100000000Z",
        "2026-08-21T09:00:00.999999999Z", "2026-08-21T09:00:00.012345678Z",
        "2026-08-21T09:00:01.000000000Z", "2026-08-21T09:00:01.123456789Z",
        "2026-08-21T09:00:01.000001000Z", "2026-08-21T09:00:01.909090909Z",
    };
    /* How far into the file each kept line starts, at least. */
    static const unsigned long long FROM[] = { 0, 60, 100, 1000, 10000, 100000, 1000000, 1000100 };
    static_assert(_Countof(STAMP) == _Countof(FROM));

    static char filler[901];
    memset(filler, 'x', sizeof(filler) - 1);
    /* "<stamp> stdout F " in front of the message and a newline behind it. */
    const size_t       frame = strlen(TS) + strlen(" stdout F ") + 1;
    unsigned long long at    = 0;
    for (size_t i = 0; i < _Countof(STAMP); i++) {
        while (at < FROM[i]) {
            /* A short one when a long one would overshoot by a digit. */
            const char *pad = FROM[i] - at > 2000 ? filler : "x";
            it_append_cri(log, TS, "stdout", "F", pad);
            at += frame + strlen(pad);
        }
        it_append_cri(log, STAMP[i], "stdout", "F", "keep this one");
        at += frame + strlen("keep this one");
        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", i + 1, 20000));

        static char body[64 * 1024];
        CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

        /* The newest entry is the last one in the request. */
        const char *ts = nullptr;
        for (const char *q = body; (q = strstr(q, "\"timestamp\":\"")) != nullptr; q++)
            ts = q;
        char want[96];
        snprintf(want, sizeof(want), "\"timestamp\":\"%s\"", STAMP[i]);
        CHECK(ts != nullptr && strncmp(ts, want, strlen(want)) == 0);
        if (!ts)
            break;

        const char *id  = strstr(ts, "\"insertId\":\"");
        const char *end = id ? strchr(id + strlen("\"insertId\":\""), '"') : nullptr;
        CHECK(end != nullptr);
        if (!end)
            break;
        /* The offset is everything after the last dash. */
        const char *dash = end;
        while (dash > id && dash[-1] != '-')
            dash--;
        snprintf(want, sizeof(want), "%llu", at);
        CHECK((size_t)(end - dash) == strlen(want) && strncmp(dash, want, strlen(want)) == 0);
    }

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* Whether a process has glibc's libc mapped: the dev build, not the static
 * one. */
/* Whether the agent's malloc is glibc's own: glibc is mapped, and the agent is
 * not an AddressSanitizer build, whose allocator stands in for it and holds
 * freed blocks in quarantine rather than handing them out again. `make ASAN=1
 * itest` builds this harness with the agent's flags, so the harness's own
 * build says which one the agent is. */
#if defined(__SANITIZE_ADDRESS__)
#define ITEST_SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define ITEST_SANITIZED 1
#endif
#endif
#ifndef ITEST_SANITIZED
#define ITEST_SANITIZED 0
#endif

static bool malloc_is_glibcs(pid_t pid)
{
    if (ITEST_SANITIZED)
        return false;
    char path[64], line[512];
    snprintf(path, sizeof(path), "/proc/%d/maps", (int)pid);
    FILE *f = fopen(path, "re");
    bool  found = false;
    if (!f)
        return false;
    while (!found && fgets(line, sizeof(line), f))
        found = strstr(line, "/libc.so.6") != nullptr;
    fclose(f);
    return found;
}

/* The agent's minor page faults so far: each one is a page it touched for the
 * first time since the kernel gave it -- or gave it again. */
static unsigned long long minor_faults(pid_t pid)
{
    char path[64], text[1024];
    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    FILE *f = fopen(path, "re");
    if (!f)
        return 0;
    size_t n = fread(text, 1, sizeof(text) - 1, f);
    fclose(f);
    text[n] = '\0';
    /* After the name in parentheses, which may hold anything, the fields are
     * state, ppid, pgrp, session, tty, tpgid, flags and then minflt. */
    const char        *p      = strrchr(text, ')');
    unsigned long long faults = 0;
    if (!p || sscanf(p + 1, " %*c %*d %*d %*d %*d %*d %*u %llu", &faults) != 1)
        return 0;
    return faults;
}

/* How many times a process has gone to sleep of its own accord: the
 * kernel's count, which is every wait the event loop came back from and
 * every one it was woken inside and went back to. */
static unsigned long long voluntary_switches(pid_t pid)
{
    char path[64], line[256];
    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    FILE              *f = fopen(path, "re");
    unsigned long long n = 0;
    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f))
        if (sscanf(line, "voluntary_ctxt_switches: %llu", &n) == 1)
            break;
    fclose(f);
    return n;
}

/* input.read_interval, end to end. A container that goes on writing is read
 * once an interval rather than once a line: after the few lines that are
 * read at once, four hundred more are written to ten files, and while that
 * goes on the agent reads none of them and -- the point of it -- is not
 * woken by them either. Its sleeps are counted by the kernel, and a
 * descriptor merely asked for no events has it woken again and again by
 * writing it is not going to read. Then the interval is taken away by a reload: what was being held is
 * read at once rather than when the old interval would have been up,
 * nothing is lost or out of order, and the same writing is read line by line
 * from then on. */
static void scenario_steady_writing_is_read_at_intervals(void)
{
    enum { OTHERS = 9, BEATS = 40 };
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *others[OTHERS];
    int   fds[OTHERS + 1];
    for (int k = 0; k < OTHERS; k++) {
        char pod[32];
        snprintf(pod, sizeof(pod), "web-%d", k);
        others[k] = it_make_container_dir(e.root, "prod", pod, UID_B, "app", "0.log");
    }
    /* There before the agent is, and empty: each line of the burst below is
     * then one change to a file already watched, and one look. Made by the
     * first line's own write, the file's appearing and the line's arriving
     * are two things to be told about, and an agent quick enough to be woken
     * between them has had its look for the first line twice -- and decides
     * the writing is steady a line early, with the fourth line still to
     * come and a second to wait for it. */
    CHECK(it_append(log, "", 0) == 0);
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  read_interval: 1s\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    env_start_config(&e);

    /* A burst, each line seen before the next is written: these are read as
     * they land, and the last of them is what tells the agent the writing
     * is steady. */
    char msg[160];
    for (int i = 1; i <= 4; i++) {
        snprintf(msg, sizeof(msg), "burst %d", i);
        it_append_cri(log, TS, "stdout", "F", msg);
        CHECK(it_wait_metric(e.port, "logagent_lines_read_total", (unsigned long long)i, 800));
    }

    /* Then ten containers, written the way a runtime writes them: each file
     * held open, a write() to a line, all ten on one beat, forty beats five
     * milliseconds apart. Four hundred changes to be told about, none of
     * which the kernel can fold into the one before it, inside a quarter of
     * the interval. */
    fds[0] = open(log, O_WRONLY | O_APPEND);
    CHECK(fds[0] >= 0);
    for (int k = 0; k < OTHERS; k++) {
        fds[k + 1] = open(others[k], O_WRONLY | O_APPEND | O_CREAT, 0o644);
        CHECK(fds[k + 1] >= 0);
    }
    for (int beat = 1; beat <= BEATS; beat++) {
        for (int k = 0; k <= OTHERS; k++) {
            int n = k == 0 ? snprintf(msg, sizeof(msg), TS " stdout F steady %d\n", beat)
                           : snprintf(msg, sizeof(msg), TS " stdout F another container\n");
            CHECK(write(fds[k], msg, (size_t)n) == n);
        }
        it_sleep_ms(5);
    }
    for (int k = 0; k <= OTHERS; k++)
        close(fds[k]);

    unsigned long long read = 0;
    CHECK(it_metric(e.port, "logagent_lines_read_total", &read));
    CHECK_U64(read, 4);

    /* The interval goes while they are held: they are read now. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  read_interval: 0\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    it_signal(&e.proc, SIGHUP);
    const unsigned long long all = 4 + (unsigned long long)BEATS * (OTHERS + 1);
    CHECK(it_wait_metric(e.port, "logagent_lines_read_total", all, 450));

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"file\"}", all, 3000));
    it_wait_settled(e.out, 300, 2000);
    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, all);
    /* The first container's lines in the order they were written, the
     * others' among them. */
    size_t mine = 0, theirs = 0;
    for (size_t i = 0; i < l.count; i++) {
        char *m = it_json_str(l.line[i], "message");
        if (m && strcmp(m, "another container") == 0) {
            theirs++;
        } else {
            mine++;
            if (mine <= 4)
                snprintf(msg, sizeof(msg), "burst %zu", mine);
            else
                snprintf(msg, sizeof(msg), "steady %zu", mine - 4);
            CHECK(m != nullptr && strcmp(m, msg) == 0);
        }
        free(m);
    }
    CHECK_U64(mine, 4 + BEATS);
    CHECK_U64(theirs, (uint64_t)BEATS * OTHERS);
    it_free_lines(&l);

    /* And with no interval the same steady writing is read as it lands: a
     * line is never still unread two hundred milliseconds after it was
     * written. */
    for (int i = 1; i <= 8; i++) {
        snprintf(msg, sizeof(msg), "live %d", i);
        it_append_cri(log, TS, "stdout", "F", msg);
        CHECK(it_wait_metric(e.port, "logagent_lines_read_total", all + (unsigned long long)i, 200));
    }

    env_stop(&e);
    free(log);
    for (int k = 0; k < OTHERS; k++)
        free(others[k]);
    env_done(&e);
}

/* What the interval is for, counted. Ten containers written on a five
 * millisecond beat for a second -- two thousand lines, and as many changes
 * for the kernel to report -- with the agent looking every fifty
 * milliseconds. It sleeps about once for each look. Left listening it is
 * woken some two hundred times, once a beat; and a descriptor left in the
 * loop with no events asked of it is worse than either, because each look
 * empties the queue and the writes that follow wake the agent to find
 * nothing it may report. The kernel keeps the count. */
static void scenario_steady_writing_does_not_wake_the_agent(void)
{
    enum { FILES = 10, BEATS = 200 };
    env e;
    env_init(&e);

    char *logs[FILES];
    int   fds[FILES];
    for (int k = 0; k < FILES; k++) {
        char pod[32];
        snprintf(pod, sizeof(pod), "web-%d", k);
        logs[k] = it_make_container_dir(e.root, "prod", pod, UID_A, "app", "0.log");
        fds[k]  = open(logs[k], O_WRONLY | O_APPEND | O_CREAT, 0o644);
        CHECK(fds[k] >= 0);
    }
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  read_interval: 50ms\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    env_start_config(&e);

    char               msg[160];
    unsigned long long written = 0, slept = 0;
    for (int beat = 0; beat < 20 + BEATS; beat++) {
        /* The first twenty beats are for the agent to see that this is
         * steady; the count starts after them. */
        if (beat == 20)
            slept = voluntary_switches(e.proc.pid);
        for (int k = 0; k < FILES; k++) {
            int n = snprintf(msg, sizeof(msg), TS " stdout F beat %d of container %d\n", beat, k);
            CHECK(write(fds[k], msg, (size_t)n) == n);
            written++;
        }
        it_sleep_ms(5);
    }
    slept = voluntary_switches(e.proc.pid) - slept;
    /* Twenty looks and a few timers come to under thirty; the two ways of
     * getting it wrong come to two hundred and to five hundred. */
    CHECK(slept < 80);

    for (int k = 0; k < FILES; k++)
        close(fds[k]);
    CHECK(it_wait_metric(e.port, "logagent_lines_read_total", written, 3000));
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"file\"}", written, 3000));

    env_stop(&e);
    for (int k = 0; k < FILES; k++)
        free(logs[k]);
    env_done(&e);
}

/* Lines that arrive one from this container and the next from that are each
 * counted for their own container. It is how lines arrive on a node, and it
 * is the case in which everything remembered about "the file in hand" is
 * wrong for the next line: the series a line is counted in come from what
 * its own file remembers, and the two files' never cross. */
static void scenario_interleaved_files_are_counted_apart(void)
{
    env e;
    env_init(&e);

    char *a = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *b = it_make_container_dir(e.root, "prod", "web-1", UID_B, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  workload_metrics: true\n"
               "parse:\n"
               "  json: { enabled: true }\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    env_start_config(&e);

    /* Seven rounds, each line waited for before the other file's is written:
     * every line is a change of file. The first container logs at info and,
     * every other round, a second line at error; the second logs at warn. */
    unsigned a_lines = 0, a_errors = 0, b_lines = 0;
    for (unsigned round = 0; round < 7; round++) {
        it_append_cri(a, TS, "stdout", "F", "{\"level\":\"info\",\"msg\":\"from the first\"}");
        a_lines++;
        if (round % 2 == 0) {
            it_append_cri(a, TS, "stderr", "F", "{\"level\":\"error\",\"msg\":\"first, failing\"}");
            a_lines++;
            a_errors++;
        }
        CHECK(it_wait_metric(e.port, "logagent_lines_read_total{pod=\"api-0\"}", a_lines, 5000));
        it_append_cri(b, TS, "stdout", "F", "{\"level\":\"warn\",\"msg\":\"from the second\"}");
        b_lines++;
        CHECK(it_wait_metric(e.port, "logagent_lines_read_total{pod=\"web-1\"}", b_lines, 5000));
    }
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"file\"}", a_lines + b_lines, 5000));

    unsigned long long v = 0;
    CHECK(it_metric(e.port, "logagent_lines_read_total{pod=\"api-0\"}", &v));
    CHECK_U64(v, a_lines);
    CHECK(it_metric(e.port, "logagent_lines_read_total{pod=\"web-1\"}", &v));
    CHECK_U64(v, b_lines);
    CHECK(it_metric(e.port, "logagent_records_emitted_total{level=\"info\",pod=\"api-0\"}", &v));
    CHECK_U64(v, a_lines - a_errors);
    CHECK(it_metric(e.port, "logagent_records_emitted_total{level=\"error\",pod=\"api-0\"}", &v));
    CHECK_U64(v, a_errors);
    CHECK(it_metric(e.port, "logagent_records_emitted_total{level=\"warn\",pod=\"web-1\"}", &v));
    CHECK_U64(v, b_lines);
    /* Nothing of one container's under the other's name. */
    v = 99;
    it_metric(e.port, "logagent_records_emitted_total{level=\"warn\",pod=\"api-0\"}", &v);
    CHECK(v == 0 || v == 99);
    v = 99;
    it_metric(e.port, "logagent_records_emitted_total{level=\"error\",pod=\"web-1\"}", &v);
    CHECK(v == 0 || v == 99);
    CHECK(it_metric(e.port, "logagent_json_parsed_total{pod=\"web-1\"}", &v));
    CHECK_U64(v, b_lines);

    env_stop(&e);
    free(a);
    free(b);
    env_done(&e);
}

/* A file that says nothing for two checkpoint intervals gives back its ring
 * and its empty buffers, and the tailer its read buffer; the next line makes
 * them again. Two things have to hold across that: what comes after the quiet
 * is read and delivered as it was before, and half a record that was waiting
 * when the quiet began is still there to be finished -- a CRI partial is held
 * in one of those buffers, which is not empty and so is not given back. */
static void scenario_a_quiet_file_is_read_again(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "checkpoint:\n"
               "  interval: 200ms\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: %s }\n"
               "routes:\n"
               "  - { match: {}, sinks: [file] }\n",
               e.out);
    env_start_config(&e);

    write_lines(log, 3, "before the quiet");
    it_append_cri(log, TS, "stdout", "P", "half a li");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"file\"}", 3, 5000));

    /* Several checkpoint intervals with nothing new. */
    it_sleep_ms(1500);

    it_append_cri(log, TS, "stdout", "F", "ne");
    write_lines(log, 2, "after the quiet");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"file\"}", 6, 5000));

    it_wait_settled(e.out, 300, 2000);
    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 6);
    CHECK(has_message(&l, "before the quiet"));
    CHECK(has_message(&l, "half a line"));
    CHECK(has_message(&l, "after the quiet"));
    it_free_lines(&l);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A sink keeps room for its next batch, and gives it back when there turns
 * out to be no next batch: five seconds with nothing to send and the buffers
 * are freed, which the agent says at debug level and nowhere else. What
 * matters as much is what comes after -- the next record finds no buffer and
 * has to be delivered all the same, by both of the sinks a node is likely to
 * run. */
static void scenario_a_quiet_sink_returns_its_batch_buffers(void)
{
    env e;
    env_init(&e);

    it_stub loki;
    int     loki_port = next_port();
    CHECK(it_stub_start(&loki, loki_port, e.root, 204));
    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_timeout: 100ms\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki, gcp] }\n",
               loki_port, g.api_port, g.meta_port);
    g_agent_level = "debug";
    env_start_config(&e);
    g_agent_level = "warn";

    write_lines(log, 3, "before the quiet");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 3, 10000));
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 3, 10000));

    CHECK(agent_logged(&e, "sink loki: nothing to send; returning", 12000));
    CHECK(agent_logged(&e, "sink gcp: nothing to send; returning", 12000));

    unsigned pushes = it_stub_requests(&loki);
    write_lines(log, 2, "after the quiet");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 5, 10000));
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 5, 10000));
    CHECK(it_stub_requests(&loki) > pushes);
    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);
    CHECK(strstr(body, "after the quiet") != nullptr);

    env_stop(&e);
    gcp_stubs_stop(&g);
    it_stub_stop(&loki);
    free(log);
    env_done(&e);
}

/* The metrics page is written straight into the connection it is sent on,
 * behind a head whose length field is filled in afterwards. What a client
 * has to be able to rely on: the length is the page's length, a number and
 * nothing else on its line, and a HEAD gets the same head with no page. */
static void scenario_metrics_page_says_how_long_it_is(void)
{
    env e;
    env_init(&e);
    env_start(&e, "end");

    static const char GET[]  = "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    static const char HEAD[] = "HEAD /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";

    for (int head = 0; head <= 1; head++) {
        int   status = 0;
        char *resp   = it_http_raw(e.port, head ? HEAD : GET, strlen(head ? HEAD : GET), &status);
        CHECK(resp != nullptr);
        if (!resp)
            continue;
        CHECK_U64((uint64_t)status, 200);

        const char *page = strstr(resp, "\r\n\r\n");
        const char *len  = strstr(resp, "Content-Length:");
        CHECK(page != nullptr && len != nullptr && len < page);
        if (page && len && len < page) {
            page += 4;
            len += strlen("Content-Length:");
            char              *end  = nullptr;
            unsigned long long said = strtoull(len, &end, 10);
            /* Digits, then nothing but blanks to the end of the line. */
            CHECK(end != len);
            while (*end == ' ')
                end++;
            CHECK(end[0] == '\r' && end[1] == '\n');
            CHECK(said > 100);
            if (head) {
                CHECK_U64(strlen(page), 0);
            } else {
                CHECK_U64(strlen(page), said);
                CHECK(strncmp(page, "# HELP ", 7) == 0);
                CHECK(strstr(page, "logagent_") != nullptr);
            }
        }
        free(resp);
    }

    env_stop(&e);
    env_done(&e);
}

/* insertId exists so that a record delivered twice is stored once, which only
 * works if the second copy carries the identifier the first one did. It is
 * built from the node, the file's inode and creation time, the seek
 * generation and the record's end offset -- none of which a restart changes
 * -- so replaying the same file from the start produces the same
 * identifiers. A counter would not: it starts again. */
static void scenario_gcp_insert_id_survives_a_restart(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "replay me");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    static char first[64 * 1024];
    CHECK(it_stub_last_body(&g.api, first, sizeof(first)) > 0);
    char *id_at = strstr(first, "\"insertId\":\"");
    CHECK(id_at != nullptr);
    /* And within what the API takes: past 128 characters Cloud Logging
     * refuses the entry, which this sink reads as a permanent 4xx. */
    if (id_at) {
        const char *from = id_at + strlen("\"insertId\":\"");
        const char *to   = strchr(from, '"');
        CHECK(to != nullptr);
        if (to)
            CHECK((size_t)(to - from) <= 128);
    }
    char id[192];
    id[0] = '\0';
    if (id_at) {
        id_at += strlen("\"insertId\":\"");
        char *end = strchr(id_at, '"');
        CHECK(end != nullptr);
        if (end && (size_t)(end - id_at) < sizeof(id)) {
            memcpy(id, id_at, (size_t)(end - id_at));
            id[end - id_at] = '\0';
        }
    }
    CHECK(id[0] != '\0');

    env_stop(&e);

    /* Forget where we were: the same bytes are read again, as they would be
     * after a restart that lost its checkpoint. */
    unlink(e.positions);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    static char second[64 * 1024];
    CHECK(it_stub_last_body(&g.api, second, sizeof(second)) > 0);
    CHECK(strstr(second, "replay me") != nullptr);
    if (id[0])
        CHECK(strstr(second, id) != nullptr);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* A label the record cannot supply is not a label. An absent field and an
 * empty one both mean there is nothing to index, and an entry that says
 * "tenant":"" is an index entry bought for nothing. */
static void scenario_gcp_label_fields_absent_and_empty(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config_batch(&e, &g, BATCH_OF(2), "    label_fields: [tenant]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"no tenant here\",\"other\":\"x\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"empty tenant\",\"tenant\":\"\"}");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 2, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    /* Neither entry gained a tenant label. The node is the only label there
     * is, and the request says it once: no entry has labels of its own. */
    CHECK(strstr(body, "\"labels\":{\"compute.googleapis.com/resource_name\":\"it-node\"}") !=
          nullptr);
    const char *entries = strstr(body, "\"entries\":[");
    CHECK(entries != nullptr);
    CHECK_U64(count_substr(entries ? entries : "", "\"labels\":"), 0);

    /* The empty one is still a field, because a payload records what the
     * application wrote. Only the index is spared it. */
    CHECK(strstr(body, "\"tenant\":\"\"") != nullptr);
    CHECK(strstr(body, "no tenant here") != nullptr);
    CHECK(strstr(body, "empty tenant") != nullptr);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* Log lines are arbitrary bytes and the request is JSON, so everything that
 * would end the string early has to be escaped -- and bytes that are not
 * valid UTF-8 have to become something that is, because the API refuses a
 * request it cannot decode. The entry still arrives, and the server still
 * accepts it. */
static void scenario_gcp_escapes_hostile_bytes(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    /* A quote, a backslash, a tab, and a byte that is no UTF-8 sequence. */
    it_append_cri(log, TS, "stdout", "F", "say \"hi\" \\ here\tand \xC3\x28 there");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    CHECK(strstr(body, "say \\\"hi\\\" \\\\ here\\t") != nullptr);
    /* The undecodable byte became the replacement character rather than
     * travelling as itself. */
    CHECK(strstr(body, "\xEF\xBF\xBD") != nullptr);

    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* An ordinary application line is not an access log, however much it looks
 * like one field at a time: without a method or a status there is no request
 * to describe, and a duration that is not whole milliseconds is not a
 * latency. Both stay ordinary fields. */
static void scenario_gcp_http_request_not_invented(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "parse:\n  text:\n    default: logfmt\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "level=info msg=\"completed chunk\" duration=31.2ms user_agent=internal");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    CHECK(strstr(body, "\"httpRequest\"") == nullptr);
    CHECK(strstr(body, "\"duration\":\"31.2ms\"") != nullptr);
    CHECK(strstr(body, "\"user_agent\":\"internal\"") != nullptr);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* stderr goes to its own log, and a JSON line becomes a jsonPayload with the
 * severity Cloud Logging spells its own way. */
/* partialSuccess means a 200 can still be a partial loss.
 *
 * The sink asks for it, so an entry the server dislikes -- too large, a
 * timestamp too far in the future -- is refused on its own while the rest of
 * the write succeeds. The refusals come back inside the 200, under
 * error.details[].logEntryErrors, keyed by each entry's index.
 *
 * Counting the whole batch as sent makes the sink's own metrics claim a
 * delivery that did not happen, and "dropped" is the number anyone looks at to
 * decide whether anything was lost. */
static void scenario_gcp_partial_success_counts_refusals(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    /* Two of the four refused, in the shape the API uses. */
    it_stub_set_reply(&g.api,
                      "{\"error\":{\"code\":3,\"message\":\"some entries could not be written\","
                      "\"details\":[{\"@type\":\"type.googleapis.com/"
                      "google.logging.v2.WriteLogEntriesPartialErrors\","
                      "\"logEntryErrors\":{\"1\":{\"code\":3,\"message\":\"too large\"},"
                      "\"2\":{\"code\":3,\"message\":\"bad ts\"}}}]}}");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    write_lines_at_once(log, 4, "two of these will be refused");

    /* Two delivered, two lost -- and the batch is still released, because a
     * refused entry would only be refused again. */
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", 2, 10000));
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\",reason=\"rejected\"}", 2,
                         5000));

    unsigned long long sent = 0;
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent));
    CHECK_U64(sent, 2);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* The same report with the status the API actually sends it under: a
 * partial failure comes back as one refused entry's status, 400, and lists
 * the rest as written. That is two delivered and two lost, not four lost. */
static void scenario_gcp_partial_success_under_a_400(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 400);
    it_stub_set_reply(&g.api,
                      "{\"error\":{\"code\":3,\"message\":\"some entries could not be written\","
                      "\"details\":[{\"@type\":\"type.googleapis.com/"
                      "google.logging.v2.WriteLogEntriesPartialErrors\","
                      "\"logEntryErrors\":{\"1\":{\"code\":3,\"message\":\"too large\"},"
                      "\"2\":{\"code\":3,\"message\":\"bad ts\"}}}]}}");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    write_lines_at_once(log, 4, "two of these will be refused");

    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", 2, 10000));
    unsigned long long sent = 0;
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent));
    CHECK_U64(sent, 2);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* A partial failure wears the status of one refused entry, and that need not
 * be 400. Under a 403 it is still a write of everything not listed: taken
 * for a credential to be renewed, the batch was sent again, written again
 * and answered again, for as long as the agent ran. */
static void scenario_gcp_partial_success_under_a_403(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 403);
    it_stub_set_reply(&g.api,
                      "{\"error\":{\"code\":7,\"message\":\"some entries could not be written\","
                      "\"details\":[{\"@type\":\"type.googleapis.com/"
                      "google.logging.v2.WriteLogEntriesPartialErrors\","
                      "\"logEntryErrors\":{\"1\":{\"code\":7,\"message\":\"not this log\"},"
                      "\"2\":{\"code\":7,\"message\":\"nor this one\"}}}]}}");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    write_lines_at_once(log, 4, "two of these will be refused");

    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", 2, 10000));
    unsigned long long sent = 0;
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent));
    CHECK_U64(sent, 2);
    it_sleep_ms(600);
    CHECK(it_stub_requests(&g.api) == 1); /* settled, not sent again */

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* The list of refused entries may be long: a batch is up to a thousand, and
 * each one refused is named, with a sentence. Six hundred of eight hundred
 * here, in three hundred kilobytes of answer, and the two hundred that were
 * written are counted as written. An answer past what the sink reads is one
 * it cannot count from. */
static void scenario_gcp_counts_a_long_list_of_refusals(void)
{
    enum { SENT = 800, REFUSED = 600, SENTENCE = 440 };
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 400);

    buf reply = BUF_INIT;
    CHECK(buf_puts(&reply, "{\"error\":{\"code\":3,\"message\":\"some entries could not be "
                           "written\",\"details\":[{\"@type\":\"type.googleapis.com/"
                           "google.logging.v2.WriteLogEntriesPartialErrors\","
                           "\"logEntryErrors\":{") == 0);
    static char sentence[SENTENCE + 1];
    memset(sentence, 'w', SENTENCE);
    for (int i = 0; i < REFUSED; i++)
        CHECK(buf_printf(&reply, "%s\"%d\":{\"code\":3,\"message\":\"%s\"}", i ? "," : "", i + 1,
                         sentence) == 0);
    CHECK(buf_puts(&reply, "}}]}}") == 0 && buf_putc(&reply, '\0') == 0);
    CHECK(reply.len > 256 * 1024 && reply.len < 500 * 1024);
    it_stub_set_reply(&g.api, reply.p);

    /* Written before the agent starts, so that they are one batch. */
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines_at_once(log, SENT, "partly refused");
    gcp_config(&e, &g, "    batch_entries: 1000\n");
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", REFUSED, 15000));
    it_sleep_ms(300);
    unsigned long long sent = 0, dropped = 0;
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent));
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped));
    CHECK_U64(sent, SENT - REFUSED);
    CHECK_U64(dropped, REFUSED);
    CHECK(it_stub_requests(&g.api) == 1);

    buf_free(&reply);
    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* A call that was cut short or collided with another on its way says nothing
 * about the entries: 499 and 409 are held and sent again, as a 503 is. */
static void scenario_gcp_retries_a_409_and_a_499(void)
{
    static const int STATUS[] = { 409, 499 };
    for (size_t i = 0; i < _Countof(STATUS); i++) {
        env e;
        env_init(&e);

        gcp_stubs g;
        gcp_stubs_start(&g, &e, STATUS[i]);

        char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
        gcp_config(&e, &g, "");
        env_start_config(&e);

        write_lines(log, 3, "this has to survive it");
        CHECK(it_stub_wait_requests(&g.api, 2, 10000));

        unsigned long long sent = 1, dropped = 1;
        CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent));
        CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped));
        CHECK_U64(sent, 0);
        CHECK_U64(dropped, 0);

        it_stub_respond(&g.api, 200);
        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 3, 20000));

        env_stop(&e);
        gcp_stubs_stop(&g);
        free(log);
        env_done(&e);
    }
}

/* An answer too long to read is still an answer. A 400 whose body is past
 * what the sink will take in settles the batch -- as refused, which the
 * status says and the unread list would have said entry by entry -- where a
 * failed transfer to be tried again was the same batch, the same 400 and
 * the same body for as long as the agent ran, with everything behind it
 * waiting. The lines written afterwards are what shows the sink moved on. */
static void scenario_gcp_settles_an_answer_too_long_to_read(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 400);
    it_stub_reply_bytes(&g.api, 3u * 1024 * 1024 / 2);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    write_lines_at_once(log, 3, "refused, at length");
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\",reason=\"rejected\"}", 3,
                         10000));
    it_sleep_ms(600);
    CHECK(it_stub_requests(&g.api) == 1);
    CHECK(agent_said(&e, "not read in full", "HTTP 400"));

    /* And a 200 as long. It took the request -- under partialSuccess a
     * refusal comes back with a refused entry's status, never a 2xx -- and
     * sent again, what it took would be written twice: written, once. */
    it_stub_respond(&g.api, 200);
    write_lines_at_once(log, 3, "taken, at length");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 3, 10000));
    it_sleep_ms(600);
    CHECK(it_stub_requests(&g.api) == 2);
    unsigned long long refused = 0;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\",reason=\"rejected\"}",
                    &refused));
    CHECK_U64(refused, 3);
    CHECK(agent_said(&e, "not read in full", "counted as written"));

    it_stub_reply_bytes(&g.api, 0);
    write_lines_at_once(log, 2, "and after it");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 5, 10000));

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* The same answer to the other sinks: a status, and a body longer than the
 * sink reads. A refusal is still a refusal -- sent again, it would be refused
 * again, for ever, and every file behind it unread -- and a success is still
 * a success, which sent again is stored twice. Only what the body said is
 * lost. */
static void scenario_loki_settles_an_answer_too_long_to_read(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 400));
    it_stub_reply_bytes(&stub, 96u * 1024);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "");
    env_start_config(&e);

    write_lines_at_once(log, 3, "refused, at length");
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\",reason=\"rejected\"}",
                         3, 10000));
    it_sleep_ms(600);
    CHECK_U64(it_stub_requests(&stub), 1);
    CHECK(agent_said(&e, "Loki refused", "HTTP 400"));

    it_stub_respond(&stub, 200);
    write_lines_at_once(log, 2, "taken, at length");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 2, 10000));
    it_sleep_ms(600);
    CHECK_U64(it_stub_requests(&stub), 2);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* An answer cut short after its head is an answer all the same: its status
 * is in hand. Taken for no answer, a push went again -- one the server had
 * taken was stored twice, and one it refused was refused for ever. Cut each
 * way the client tells apart: a body shorter than its length, a chunk never
 * finished, a reset where a close would have ended the body, and a server
 * that stops part way and says nothing more until the deadline. */
static void scenario_loki_settles_an_answer_cut_short(void)
{
    static const it_cut CUTS[] = { IT_CUT_CLOSE, IT_CUT_CHUNKED, IT_CUT_RESET, IT_CUT_HOLD };

    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 200));
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "    timeout: 1s\n");
    env_start_config(&e);

    unsigned long long sent = 0, refused = 0, requests = 0;
    for (size_t i = 0; i < _Countof(CUTS); i++) {
        it_stub_cut_answer(&stub, CUTS[i]);
        it_stub_respond(&stub, 200);
        write_lines_at_once(log, 2, "taken, cut short");
        sent += 2;
        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", sent, 10000));
        it_sleep_ms(400);
        CHECK_U64(it_stub_requests(&stub), ++requests);

        it_stub_respond(&stub, 400);
        write_lines_at_once(log, 3, "refused, cut short");
        refused += 3;
        CHECK(it_wait_metric(e.port,
                             "logagent_sink_dropped_total{sink=\"loki\",reason=\"rejected\"}",
                             refused, 10000));
        it_sleep_ms(400);
        CHECK_U64(it_stub_requests(&stub), ++requests);
    }
    CHECK(agent_said(&e, "not read in full", "HTTP 400"));
    CHECK(it_wait_metric_below(e.port, "logagent_records_live", 1, 5000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* And to Elasticsearch, whose refusal is read off its status. */
static void scenario_es_settles_a_refusal_cut_short(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 400));
    it_stub_cut_answer(&stub, IT_CUT_CLOSE);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, ES_DEFAULTS);
    env_start_config(&e);

    write_lines_at_once(log, 3, "refused, cut short");
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"es\",reason=\"rejected\"}", 3,
                         15000));
    it_sleep_ms(600);
    CHECK_U64(it_stub_requests(&stub), 1);
    CHECK(agent_said(&e, "Elasticsearch rejected", "not read in full"));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

static void scenario_es_settles_a_refusal_too_long_to_read(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 400));
    it_stub_reply_bytes(&stub, 9u * 1024 * 1024);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    es_config(&e, port, "    index: logs-k8s\n    batch_timeout: 100ms\n");
    env_start_config(&e);

    write_lines_at_once(log, 3, "refused, at length");
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"es\",reason=\"rejected\"}", 3,
                         15000));
    it_sleep_ms(600);
    CHECK_U64(it_stub_requests(&stub), 1);
    CHECK(agent_said(&e, "Elasticsearch rejected", "HTTP 400"));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

static void scenario_gcp_json_and_severity(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    it_append_cri(log, TS, "stderr", "F",
                  "{\"level\":\"warn\",\"msg\":\"disk filling up\",\"free_pct\":7}");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    CHECK(strstr(body, "\"logName\":\"projects/it-project/logs/stderr\"") != nullptr);
    /* "warn" is what the application wrote; WARNING is what the API calls it. */
    CHECK(strstr(body, "\"severity\":\"WARNING\"") != nullptr);
    CHECK(strstr(body, "\"jsonPayload\":{\"message\":\"disk filling up\"") != nullptr);
    /* A number, not the text of one: the application wrote 7 and a filter
     * asking for less than ten has to be able to find it. */
    CHECK(strstr(body, "\"free_pct\":7") != nullptr);
    CHECK(strstr(body, "\"textPayload\"") == nullptr);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* What the agent had to do to produce the entry, as labels.
 *
 * A stack trace that arrived as four lines, a line cut at the size cap, and an
 * entry rebuilt from two CRI partial writes are all facts about the entry
 * rather than about the application, and Cloud Logging's labels are where a
 * fact about the entry goes. The names are the ones the Loki and Elasticsearch
 * sinks use, so the question reads the same wherever it is asked. */
static void scenario_gcp_record_markers(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  max_line_bytes: 1024\n"
               "  max_record_bytes: 1024\n"
               "parse:\n"
               "  multiline:\n"
               "    rules:\n"
               "      - { match: {}, mode: java }\n"
               "sinks:\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "    batch_entries: 3\n"
               "    batch_timeout: 30s\n"
               "routes:\n"
               "  - { match: {}, sinks: [gcp] }\n",
               g.api_port, g.meta_port);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "P", "the first half of a line ");
    it_append_cri(log, TS, "stdout", "F", "and the second");

    char big[2048];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    it_append_cri(log, TS, "stdout", "F", big);

    it_append_cri(log, TS, "stdout", "F", "java.lang.IllegalStateException: boom");
    it_append_cri(log, TS, "stdout", "F", "\tat com.example.Service.handle(Service.java:42)");
    it_append_cri(log, TS, "stdout", "F", "\tat com.example.Main.main(Main.java:7)");
    it_append_cri(log, TS, "stdout", "F", "Caused by: java.io.IOException: nope");
    it_append_cri(log, TS, "stdout", "F", "after the trace");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 3, 10000));

    static char body[128 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    CHECK(strstr(body, "\"reassembled\":\"true\"") != nullptr);
    CHECK(strstr(body, "\"truncated\":\"true\"") != nullptr);
    /* The count, not a flag. */
    CHECK(strstr(body, "\"joined_lines\":\"4\"") != nullptr);
    /* And an entry that needed none of them says none of them: a label is
     * billed volume on every entry that carries one. */
    CHECK(strstr(body, "\"joined\":") == nullptr);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* No credentials, no writing -- and no dropping either. The records wait, and
 * they go the moment the metadata server starts answering. This is the failure
 * that matters most: it is what happens on a cluster where Workload Identity
 * has not been set up yet. */
static void scenario_gcp_waits_for_credentials(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);
    it_stub_respond(&g.meta, 500);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    write_lines(log, 3, "written while the metadata server is broken");
    it_sleep_ms(1200);

    unsigned long long sent = 0, dropped = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent);
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped);
    CHECK_U64(sent, 0);
    CHECK_U64(dropped, 0);
    CHECK_U64(it_stub_requests(&g.api), 0); /* nothing was sent unauthenticated */

    it_stub_respond(&g.meta, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 3, 20000));

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* Tokens expire. The sink keeps working across the refresh, and the refresh
 * happens because the metadata client asked for it -- not because a record
 * arrived and reminded it. */
static void scenario_gcp_refreshes_token(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);
    it_stub_token_ttl(&g.meta, 1); /* refreshed at 80% of a second */

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    write_lines(log, 1, "first, before any refresh");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));
    /* The token the first write went with -- and on a runner slow enough to
     * take 800 ms over it, the refresh after it already. */
    unsigned issued = it_stub_tokens_issued(&g.meta);
    CHECK(issued >= 1 && issued <= 2);

    /* Nothing is written while this waits: the refresh has to be driven by the
     * sink's own timer, not by traffic. Polled rather than slept through, so
     * the case takes as long as the refresh does and not a second longer. */
    for (int waited = 0; waited < 8000 && it_stub_tokens_issued(&g.meta) <= issued; waited += 50)
        it_sleep_ms(50);
    CHECK(it_stub_tokens_issued(&g.meta) > issued);

    write_lines(log, 1, "second, after the refresh");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 2, 10000));

    unsigned long long errors = 0;
    it_metric(e.port, "logagent_sink_errors_total{sink=\"gcp\"}", &errors);
    CHECK_U64(errors, 0);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* 503 is "not now": the batch is kept and re-sent until it lands. */
static void scenario_gcp_retries_5xx(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 503);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    write_lines(log, 3, "this has to survive a 503");
    CHECK(it_stub_wait_requests(&g.api, 2, 10000));

    unsigned long long sent = 0, dropped = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent);
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped);
    CHECK_U64(sent, 0);
    CHECK_U64(dropped, 0);

    it_stub_respond(&g.api, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 3, 20000));

    unsigned long long retries = 0;
    CHECK(it_metric(e.port, "logagent_gcp_retries_total{sink=\"gcp\"}", &retries));
    CHECK(retries >= 1);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* A write that keeps failing says so, and says why, at a level an operator
 * sees. This sink used to retry in silence: a Cloud Logging outage was a
 * rising retry counter and nothing in the log above debug level. */
static void scenario_gcp_says_why_it_retries(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 503);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    write_lines(log, 3, "this has to survive a 503");
    CHECK(it_stub_wait_requests(&g.api, 2, 10000));
    CHECK(agent_logged(&e, "sink gcp: attempt 1 for 3 entr(ies) failed (HTTP 503: stub says 503)",
                       5000));

    it_stub_respond(&g.api, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 3, 20000));

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* A redirect is held like an outage and the log names where the server
 * pointed, as the other sinks do. */
static void scenario_gcp_holds_a_redirect(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 301);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    write_lines(log, 2, "sent to the old address");
    CHECK(it_stub_wait_requests(&g.api, 2, 10000));

    char want[160];
    snprintf(want, sizeof(want), "HTTP 301, a redirect to http://127.0.0.1:%d/elsewhere",
             g.api_port);
    CHECK(agent_logged(&e, want, 5000));

    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped));
    CHECK_U64(dropped, 0);

    it_stub_respond(&g.api, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 2, 20000));

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* 400 is "never": retrying would fail identically until the agent is
 * restarted, so the batch is dropped, counted and explained. */
static void scenario_gcp_drops_4xx(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 400);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    write_lines(log, 2, "this one is not coming back");

    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", 2, 10000));

    unsigned long long sent = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent);
    CHECK_U64(sent, 0);

    /* Dropped, not retried: one request, not a stream of them. */
    it_sleep_ms(600);
    CHECK(it_stub_requests(&g.api) <= 2);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* 401 is not permanent the way 400 is: tokens expire and bindings get edited,
 * so the batch is kept and tried again rather than thrown away. */
static void scenario_gcp_retries_401(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 401);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    write_lines(log, 2, "the binding was missing for a moment");
    CHECK(it_stub_wait_requests(&g.api, 2, 10000));

    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped);
    CHECK_U64(dropped, 0);

    it_stub_respond(&g.api, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 2, 20000));

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* Configured identity wins over the metadata server, which is what makes the
 * sink usable from a cluster that is not GKE. */
static void scenario_gcp_config_overrides_metadata(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g,
               "    project: my-project\n"
               "    cluster: my-cluster\n"
               "    location: us-central1\n");
    env_start_config(&e);

    write_lines(log, 1, "from somewhere that is not gke");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);
    CHECK(strstr(body, "\"logName\":\"projects/my-project/logs/stdout\"") != nullptr);
    CHECK(strstr(body, "\"cluster_name\":\"my-cluster\"") != nullptr);
    CHECK(strstr(body, "\"location\":\"us-central1\"") != nullptr);
    CHECK(strstr(body, "it-project") == nullptr);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}


/* ------------------------------------------------------------- parsing -- */

/* A helper for the scenarios below: one container, the stdout sink pointed at
 * a file, and whatever parse settings the scenario is about. */
static char *parse_env(env *e, const char *parse_block)
{
    char *log = it_make_container_dir(e->root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(e,
               "input:\n"
               "  start_position: beginning\n"
               "%s"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               parse_block, e->out);
    return log;
}

/* lift_fields off keeps the derived severity -- which is cheap and useful --
 * but stops the payload's own keys from travelling with every record. */
static void scenario_json_lift_fields_off(void)
{
    env e;
    env_init(&e);

    char *log = parse_env(&e, "parse:\n  json:\n    enabled: true\n    lift_fields: false\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"level\":\"error\",\"msg\":\"boom\",\"request_id\":\"abc\"}");
    /* A time not believed is not put back as a field either: there are none. */
    it_append_cri(log, TS, "stdout", "F", "{\"t\":3,\"msg\":\"epoch\"}");

    if (expect_lines(&e, 2, 5000)) {
        it_lines l = it_read_lines(e.out);
        char    *sev = it_json_str(l.line[0], "severity");
        char    *msg = it_json_str(l.line[0], "message");
        /* The severity names are Cloud Logging's vocabulary throughout, which
         * is also close enough to what everything else expects. */
        CHECK_STR(sev ? sev : "", "ERROR");
        CHECK_STR(msg ? msg : "", "boom");
        CHECK(strstr(l.line[0], "request_id") == nullptr);
        free(sev);
        free(msg);
        CHECK(l.count == 2 && strstr(l.line[1], "\"fields\"") == nullptr);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* Applications do not agree on what the keys are called, so the names are
 * configuration rather than a guess. */
static void scenario_json_custom_keys(void)
{
    env e;
    env_init(&e);

    char *log = parse_env(&e,
                          "parse:\n"
                          "  json:\n"
                          "    enabled: true\n"
                          "    severity_keys: [sev]\n"
                          "    message_keys: [text]\n"
                          "    time_keys: [at]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"sev\":\"warn\",\"text\":\"disk filling\","
                  "\"at\":\"2026-08-21T03:04:05.000000000Z\"}");

    if (expect_lines(&e, 1, 5000)) {
        it_lines l   = it_read_lines(e.out);
        char    *sev = it_json_str(l.line[0], "severity");
        char    *msg = it_json_str(l.line[0], "message");
        char    *ts  = it_json_str(l.line[0], "ts");
        CHECK_STR(sev ? sev : "", "WARNING");
        CHECK_STR(msg ? msg : "", "disk filling");
        /* The payload's own timestamp wins over the runtime's: the application
         * knows when the event happened, the runtime knows when it was
         * written down -- within a day of each other, which these are. */
        CHECK(ts && strncmp(ts, "2026-08-21T03:04:05", 19) == 0);
        free(sev);
        free(msg);
        free(ts);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A log line is not a place to accept unbounded structure: a payload with a
 * thousand keys would otherwise cost a thousand allocations per record. */
static void scenario_json_field_caps(void)
{
    env e;
    env_init(&e);

    char *log = parse_env(&e,
                          "parse:\n"
                          "  json:\n"
                          "    enabled: true\n"
                          "    max_fields: 3\n"
                          "    max_field_bytes: 16\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"m\",\"a\":1,\"b\":2,\"c\":3,\"d\":4,\"e\":5,"
                  "\"long\":\"0123456789abcdef0123456789abcdef\"}");

    if (expect_lines(&e, 1, 5000)) {
        /* Three fields kept, not six. Which three is not worth pinning down;
         * that the cap held is. */
        unsigned long long lifted = 0;
        CHECK(it_metric(e.port, "logagent_fields_lifted_total", &lifted));
        CHECK_U64(lifted, 3);

        it_lines l = it_read_lines(e.out);
        /* And nothing long enough to have been kept whole. */
        CHECK(strstr(l.line[0], "0123456789abcdef0123456789abcdef") == nullptr);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* Not everything that starts with a brace is JSON, and a line that is not
 * JSON is a message rather than an error. */
static void scenario_json_invalid_passes_through(void)
{
    env e;
    env_init(&e);

    char *log = parse_env(&e, "parse:\n  json:\n    enabled: true\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{not json at all");
    it_append_cri(log, TS, "stdout", "F", "[1,2,3]");
    it_append_cri(log, TS, "stdout", "F", "\"just a string\"");
    it_append_cri(log, TS, "stdout", "F", "plain text");

    if (expect_lines(&e, 4, 5000)) {
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "{not json at all"));
        CHECK(has_message(&l, "[1,2,3]"));
        CHECK(has_message(&l, "plain text"));
        it_free_lines(&l);
    }

    unsigned long long malformed = 0;
    it_metric(e.port, "logagent_lines_malformed_total", &malformed);
    CHECK_U64(malformed, 0); /* a non-JSON line is not a malformed CRI line */

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* Severity is written a dozen ways. The ones that matter are the ones real
 * libraries emit: words, syslog numbers, and Cloud Logging's own scale. */
static void scenario_json_severity_spellings(void)
{
    env e;
    env_init(&e);

    char *log = parse_env(&e, "parse:\n  json:\n    enabled: true\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"WARNING\",\"msg\":\"a\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"err\",\"msg\":\"b\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"level\":3,\"msg\":\"c\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"panic\",\"msg\":\"d\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"chartreuse\",\"msg\":\"e\"}");

    if (expect_lines(&e, 5, 5000)) {
        it_lines l = it_read_lines(e.out);
        unsigned seen = 0;
        for (size_t i = 0; i < l.count; i++) {
            char *m = it_json_str(l.line[i], "message");
            char *s = it_json_str(l.line[i], "severity");
            if (m && strcmp(m, "a") == 0) {
                CHECK_STR(s ? s : "", "WARNING");
                seen++;
            }
            if (m && strcmp(m, "b") == 0) {
                CHECK_STR(s ? s : "", "ERROR");
                seen++;
            }
            if (m && strcmp(m, "c") == 0) {
                CHECK_STR(s ? s : "", "ERROR"); /* syslog 3 */
                seen++;
            }
            if (m && strcmp(m, "d") == 0) {
                CHECK_STR(s ? s : "", "CRITICAL");
                seen++;
            }
            /* A word nobody uses means "no severity", not "info". */
            if (m && strcmp(m, "e") == 0) {
                CHECK(s == nullptr);
                seen++;
            }
            free(m);
            free(s);
        }
        /* All five guards fired: a message that stopped being lifted would
         * match none of them and skip every check above. */
        CHECK_U64(seen, 5);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* ----------------------------------------------------------- multiline -- */

static char *multiline_env(env *e, const char *ml)
{
    char *log = it_make_container_dir(e->root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  multiline:\n"
               "%s"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               ml, e->out);
    return log;
}

static void scenario_multiline_indented(void)
{
    env e;
    env_init(&e);

    char *log = multiline_env(&e, "    default: indented\n    flush_timeout: 300ms\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "event one");
    it_append_cri(log, TS, "stdout", "F", "  detail a");
    it_append_cri(log, TS, "stdout", "F", "  detail b");
    it_append_cri(log, TS, "stdout", "F", "event two");

    if (expect_lines(&e, 2, 5000)) {
        it_wait_settled(e.out, 500, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        char *m = it_json_str(l.line[0], "message");
        CHECK(m && strstr(m, "detail a") && strstr(m, "detail b"));
        free(m);
        CHECK(it_json_true(l.line[0], "joined"));
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

static void scenario_multiline_python(void)
{
    env e;
    env_init(&e);

    char *log = multiline_env(&e, "    default: python\n    flush_timeout: 300ms\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "Traceback (most recent call last):");
    it_append_cri(log, TS, "stdout", "F", "  File \"app.py\", line 3, in <module>");
    it_append_cri(log, TS, "stdout", "F", "    raise ValueError(\"boom\")");
    it_append_cri(log, TS, "stdout", "F", "ValueError: boom");
    it_append_cri(log, TS, "stdout", "F", "carrying on");

    if (expect_lines(&e, 2, 5000)) {
        it_wait_settled(e.out, 500, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        char *m = it_json_str(l.line[0], "message");
        /* The exception line is unindented but still part of the traceback,
         * and it is the line anybody actually reads. */
        CHECK(m && strstr(m, "ValueError: boom"));
        free(m);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

static void scenario_multiline_go(void)
{
    env e;
    env_init(&e);

    char *log = multiline_env(&e, "    default: go\n    flush_timeout: 300ms\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "panic: runtime error: index out of range");
    it_append_cri(log, TS, "stdout", "F", "");
    it_append_cri(log, TS, "stdout", "F", "goroutine 1 [running]:");
    it_append_cri(log, TS, "stdout", "F", "main.main()");
    it_append_cri(log, TS, "stdout", "F", "\t/src/main.go:12 +0x1d");
    it_append_cri(log, TS, "stdout", "F", "exit status 2");
    it_append_cri(log, TS, "stdout", "F", "next event");

    if (expect_lines(&e, 2, 5000)) {
        it_wait_settled(e.out, 500, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        char *m = it_json_str(l.line[0], "message");
        /* The whole dump, in one record: blank line, goroutine header, both
         * halves of the frame, and the exit line that closed it. */
        CHECK(m && strstr(m, "goroutine 1"));
        CHECK(m && strstr(m, "main.main()"));
        CHECK(m && strstr(m, "main.go:12"));
        CHECK(m && strstr(m, "exit status 2"));
        free(m);
        CHECK(has_message(&l, "next event"));
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

static void scenario_multiline_timestamp_mode(void)
{
    env e;
    env_init(&e);

    char *log = multiline_env(&e, "    default: timestamp\n    flush_timeout: 300ms\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "2026-08-21 09:00:00 starting up");
    it_append_cri(log, TS, "stdout", "F", "  continued, no timestamp");
    it_append_cri(log, TS, "stdout", "F", "and this one has none either");
    it_append_cri(log, TS, "stdout", "F", "2026-08-21 09:00:01 second event");

    if (expect_lines(&e, 2, 5000)) {
        it_wait_settled(e.out, 500, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        char *m = it_json_str(l.line[0], "message");
        CHECK(m && strstr(m, "and this one has none either"));
        free(m);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

static void scenario_multiline_pattern_mode(void)
{
    env e;
    env_init(&e);

    char *log = multiline_env(&e,
                              "    default: pattern\n"
                              "    start: \"BEGIN *\"\n"
                              "    flush_timeout: 300ms\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "BEGIN first");
    it_append_cri(log, TS, "stdout", "F", "middle");
    it_append_cri(log, TS, "stdout", "F", "BEGIN second");
    it_append_cri(log, TS, "stdout", "F", "tail");

    if (expect_lines(&e, 2, 5000)) {
        it_wait_settled(e.out, 500, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        /* Where the groups were cut, not merely how many: a boundary off by
         * one line also gives two records. */
        CHECK(has_message(&l, "BEGIN first\nmiddle"));
        CHECK(has_message(&l, "BEGIN second\ntail"));
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A group that never ends is a memory leak with a scheduler. max_lines is the
 * cut-off, and the cut is counted so that it can be noticed. */
static void scenario_multiline_max_lines(void)
{
    env e;
    env_init(&e);

    char *log = multiline_env(&e,
                              "    default: indented\n"
                              "    max_lines: 4\n"
                              "    flush_timeout: 300ms\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "start");
    for (int i = 0; i < 10; i++)
        it_append_cri(log, TS, "stdout", "F", "  more and more");

    if (expect_lines(&e, 2, 5000)) {
        it_wait_settled(e.out, 500, 3000);
        unsigned long long cut = 0;
        CHECK(it_metric(e.port, "logagent_multiline_cut_total", &cut));
        CHECK(cut >= 2);

        it_lines l = it_read_lines(e.out);
        for (size_t i = 0; i < l.count; i++) {
            char *m = it_json_str(l.line[i], "message");
            if (m) {
                /* Four lines each, never more. */
                size_t nl = 0;
                for (const char *p = m; *p; p++)
                    nl += (*p == '\n');
                CHECK(nl <= 3);
            }
            free(m);
        }
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* ------------------------------------------------------------- redaction -- */

/* A config with a redact section, one container, stdout sink. The section
 * body is passed in so each case reads as its own policy. */
static char *redact_env(env *e, const char *redact)
{
    char *log = it_make_container_dir(e->root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(e,
               "input:\n"
               "  start_position: beginning\n"
               "%s"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               redact, e->out);
    return log;
}

/* True when any byte sequence in the file matches `needle` -- the leak
 * check, deliberately over the raw output rather than any parsed field. */
static bool output_contains(env *e, const char *needle)
{
    bool     found = false;
    it_lines l     = it_read_lines(e->out);
    for (size_t i = 0; i < l.count; i++)
        if (strstr(l.line[i], needle))
            found = true;
    it_free_lines(&l);
    return found;
}

static void scenario_redact_masks_a_pair(void)
{
    env e;
    env_init(&e);
    char *log = redact_env(&e, "redact:\n  keys: [password]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "login ok password=hunter2 user=bob");

    if (expect_lines(&e, 1, 5000)) {
        it_wait_settled(e.out, 500, 3000);
        CHECK(!output_contains(&e, "hunter2"));
        CHECK(output_contains(&e, "[REDACTED]"));
        CHECK(it_wait_metric(e.port, "logagent_redactions_total", 1, 3000));
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A reload that changes the keys changes what is masked, from the next line
 * of a file the agent was already reading. The pipeline keeps a file's rule,
 * and the form of it the scanner works from, between records; both belong to
 * the configuration they were resolved in and go when it does. */
static void scenario_redact_follows_a_reload(void)
{
    env e;
    env_init(&e);
    char *log = redact_env(&e, "redact:\n  keys: [password]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "first password=hunter2 token=opensesame");
    if (expect_lines(&e, 1, 5000)) {
        it_wait_settled(e.out, 300, 3000);
        CHECK(!output_contains(&e, "hunter2"));
        CHECK(output_contains(&e, "token=opensesame"));

        /* The same file, the other key. */
        free(redact_env(&e, "redact:\n  keys: [token]\n"));
        it_signal(&e.proc, SIGHUP);
        it_sleep_ms(500);

        it_append_cri(log, TS, "stdout", "F", "second password=swordfish token=abracadabra");
        if (expect_lines(&e, 2, 5000)) {
            it_wait_settled(e.out, 300, 3000);
            CHECK(output_contains(&e, "second password=swordfish token=[REDACTED]"));
            CHECK(!output_contains(&e, "abracadabra"));
        }
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* The JSON lifter pulls api_key out of the object and the sinks serialise
 * the lifted field -- so the field, not only the message, must be masked. */
static void scenario_redact_lifted_field(void)
{
    env e;
    env_init(&e);
    char *log = redact_env(&e,
                           "parse:\n"
                           "  json: { enabled: true }\n"
                           "redact:\n"
                           "  keys: [api_key]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"level\":\"info\",\"msg\":\"rotate\",\"api_key\":\"sk-treasure123\"}");

    if (expect_lines(&e, 1, 5000)) {
        it_wait_settled(e.out, 500, 3000);
        CHECK(!output_contains(&e, "sk-treasure123"));
        CHECK(output_contains(&e, "[REDACTED]"));
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

static void scenario_redact_shapes_in_text(void)
{
    env e;
    env_init(&e);
    char *log = redact_env(&e, "redact:\n  shapes: [bearer, jwt]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "peer sent Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.fakesig and left");

    if (expect_lines(&e, 1, 5000)) {
        it_wait_settled(e.out, 500, 3000);
        CHECK(!output_contains(&e, "eyJhbGciOiJIUzI1NiJ9"));
        CHECK(output_contains(&e, "Bearer [REDACTED]"));
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* An override with empty lists is the opt-out: the vault container's lines
 * pass untouched while the same pair is masked everywhere else. */
static void scenario_redact_per_workload_optout(void)
{
    env e;
    env_init(&e);
    char *app = redact_env(&e,
                           "redact:\n"
                           "  keys: [password]\n"
                           "  rules:\n"
                           "    - match: { container: vault }\n"
                           "      keys: []\n");
    char *vault = it_make_container_dir(e.root, "sec", "vault-0", UID_B, "vault", "0.log");
    env_start_config(&e);

    it_append_cri(app, TS, "stdout", "F", "app says password=hunter2");
    it_append_cri(vault, TS, "stdout", "F", "vault says password=hunter2");

    if (expect_lines(&e, 2, 8000)) {
        it_wait_settled(e.out, 500, 3000);
        it_lines l      = it_read_lines(e.out);
        size_t   masked = 0, kept = 0;
        for (size_t i = 0; i < l.count; i++) {
            if (strstr(l.line[i], "[REDACTED]"))
                masked++;
            if (strstr(l.line[i], "hunter2"))
                kept++;
        }
        CHECK_U64(masked, 1);
        CHECK_U64(kept, 1);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(app);
    free(vault);
    env_done(&e);
}

/* A JSON access log carries a status and no level; the record's severity
 * comes from the lifted field, by the same map the text access parsers use.
 * An explicit level beside the status still wins. */
static void scenario_severity_from_lifted_status(void)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  json: { enabled: true }\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"GET /boom\",\"response_code\":500}");
    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"GET /ok\",\"level\":\"info\",\"response_code\":500}");

    if (expect_lines(&e, 2, 5000)) {
        it_wait_settled(e.out, 500, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        for (size_t i = 0; i < l.count; i++) {
            char *m   = it_json_str(l.line[i], "message");
            char *sev = it_json_str(l.line[i], "severity");
            if (m && strstr(m, "boom"))
                CHECK(sev && strcmp(sev, "ERROR") == 0);
            if (m && strstr(m, "/ok"))
                CHECK(sev && strcmp(sev, "INFO") == 0);
            free(m);
            free(sev);
        }
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A PEM block arrives as many physical lines; the joiner reassembles it and
 * the masking sees one record, so the whole block becomes one mask. */
static void scenario_redact_pem_across_join(void)
{
    env e;
    env_init(&e);
    char *log = redact_env(&e,
                           "parse:\n"
                           "  multiline:\n"
                           "    default: timestamp\n"
                           "    flush_timeout: 300ms\n"
                           "redact:\n"
                           "  shapes: [pem]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "2026-08-21 09:00:00 dumping the key");
    it_append_cri(log, TS, "stdout", "F", "-----BEGIN RSA PRIVATE KEY-----");
    it_append_cri(log, TS, "stdout", "F", "MIIfakekeybody");
    it_append_cri(log, TS, "stdout", "F", "-----END RSA PRIVATE KEY-----");
    it_append_cri(log, TS, "stdout", "F", "2026-08-21 09:00:01 done");

    if (expect_lines(&e, 2, 5000)) {
        it_wait_settled(e.out, 500, 3000);
        CHECK(!output_contains(&e, "MIIfakekeybody"));
        CHECK(output_contains(&e, "[REDACTED]"));
        CHECK(output_contains(&e, "done"));
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A rotated file's last group closes when the drain reaches end of file, not
 * when the flush timeout expires: the successor line lives in the next file,
 * so there is nothing to wait for and nothing to count as cut. The timeout
 * here is deliberately far beyond the waits below -- the record arriving at
 * all proves it was the drain, not the timer, that shipped it. */
static void scenario_rotation_closes_the_last_group(void)
{
    env e;
    env_init(&e);

    char *log = multiline_env(&e, "    default: timestamp\n    flush_timeout: 60s\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "2026-08-21 09:00:00 first");
    it_append_cri(log, TS, "stdout", "F", "2026-08-21 09:00:01 second");
    /* "second" closes "first" and stays open, waiting for a successor. */
    if (!expect_lines(&e, 1, 8000))
        goto out;

    char rotated[PATH_MAX];
    snprintf(rotated, sizeof(rotated), "%s.20260821-090002", log);
    CHECK(rename(log, rotated) == 0);
    it_append_cri(log, TS, "stdout", "F", "2026-08-21 09:00:03 third");

    /* "second"'s successor is "third" -- in the next file. Only the drain
     * reaching the rotated file's end can ship "second" before the 60s
     * timer would. */
    if (expect_lines(&e, 2, 8000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "2026-08-21 09:00:01 second"));
        it_free_lines(&l);

        unsigned long long cut = 0;
        CHECK(it_metric(e.port, "logagent_multiline_cut_total", &cut));
        CHECK_U64(cut, 0);
    }

out:
    env_stop(&e);
    free(log);
    env_done(&e);
}

/* Different containers, different languages: the rule list picks per file. */
static void scenario_multiline_per_container_rules(void)
{
    env e;
    env_init(&e);

    char *java = it_make_container_dir(e.root, "prod", "api-0", UID_A, "jvm", "0.log");
    char *py   = it_make_container_dir(e.root, "prod", "api-0", UID_A, "py", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  multiline:\n"
               "    default: none\n"
               "    flush_timeout: 300ms\n"
               "    rules:\n"
               "      - { match: { container: jvm }, mode: java }\n"
               "      - { match: { container: py }, mode: python }\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(java, TS, "stdout", "F", "java.lang.RuntimeException: boom");
    it_append_cri(java, TS, "stdout", "F", "\tat com.example.A.run(A.java:12)");

    it_append_cri(py, TS, "stdout", "F", "Traceback (most recent call last):");
    it_append_cri(py, TS, "stdout", "F", "  File \"a.py\", line 1");
    it_append_cri(py, TS, "stdout", "F", "ValueError: no");

    if (expect_lines(&e, 2, 6000)) {
        it_wait_settled(e.out, 600, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        bool saw_java = false, saw_py = false;
        for (size_t i = 0; i < l.count; i++) {
            char *m = it_json_str(l.line[i], "message");
            if (m && strstr(m, "A.java:12"))
                saw_java = true;
            if (m && strstr(m, "ValueError: no"))
                saw_py = true;
            free(m);
        }
        CHECK(saw_java);
        CHECK(saw_py);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(java);
    free(py);
    env_done(&e);
}


/* ------------------------------------------------------------- routing -- */

/* A table with no catch-all is allowed, and a record that matches nothing is
 * dropped -- deliberately, and counted, because silently keeping it would mean
 * an unbounded queue nobody asked for. */
static void scenario_route_no_match_drops(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: { namespace: somewhere-else }, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    write_lines(log, 3, "nothing wants this");

    CHECK(it_wait_metric(e.port,
                         "logagent_records_dropped_total{reason=\"no_matching_route\"}", 3,
                         5000));
    CHECK_U64(it_count_lines(e.out), 0);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* One record, two destinations, two independent queues -- and the record is
 * only forgotten once both have taken it. */
static void scenario_route_fans_out(void)
{
    env e;
    env_init(&e);

    char second[PATH_MAX];
    snprintf(second, sizeof(second), "%s/second.ndjson", e.root);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: a, type: stdout, path: \"%s\" }\n"
               "  - { name: b, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [a, b] }\n",
               e.out, second);
    env_start_config(&e);

    write_lines(log, 4, "to both of you");

    CHECK(expect_lines(&e, 4, 5000));
    CHECK(it_wait_lines(second, 4, 5000));
    CHECK_U64(it_count_lines(second), 4);

    unsigned long long sa = 0, sb = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"a\"}", &sa);
    it_metric(e.port, "logagent_sink_sent_total{sink=\"b\"}", &sb);
    CHECK_U64(sa, 4);
    CHECK_U64(sb, 4);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* stderr is where the interesting half of a container's output usually is, so
 * routing on the stream is a first-class thing rather than a filter. */
static void scenario_route_by_stream(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: { stream: stderr }, sinks: [out] }\n"
               "  - { match: {}, action: drop }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "ignored");
    it_append_cri(log, TS, "stderr", "F", "kept");
    it_append_cri(log, TS, "stdout", "F", "also ignored");

    if (expect_lines(&e, 1, 5000)) {
        it_wait_settled(e.out, 400, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 1);
        CHECK(has_message(&l, "kept"));
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* min_severity is evaluated after JSON lifting, which is the only order that
 * makes sense: the severity is in the payload, not the path. */
static void scenario_route_by_severity(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  json: { enabled: true }\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: { min_severity: warn }, sinks: [out] }\n"
               "  - { match: {}, action: drop }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"info\",\"msg\":\"quiet\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"warn\",\"msg\":\"loud\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"error\",\"msg\":\"louder\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"debug\",\"msg\":\"quieter\"}");

    if (expect_lines(&e, 2, 5000)) {
        it_wait_settled(e.out, 400, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        CHECK(has_message(&l, "loud"));
        CHECK(has_message(&l, "louder"));
        CHECK(!has_message(&l, "quiet"));
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* First match wins, so a drop rule above a catch-all is how you exclude
 * something -- and a rule below one is dead code. */
static void scenario_route_first_match_wins(void)
{
    env e;
    env_init(&e);

    char *noisy = it_make_container_dir(e.root, "prod", "api-0", UID_A, "noisy", "0.log");
    char *quiet = it_make_container_dir(e.root, "prod", "api-0", UID_A, "quiet", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  # Off, so that this case observes the drop counters rather than the\n"
               "  # optimisation that stops a fully discarded file being read at all.\n"
               "  skip_unrouted: false\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: { container: noisy }, action: drop }\n"
               "  - { match: {}, sinks: [out] }\n"
               "  - { match: { container: noisy }, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    write_lines(noisy, 3, "from the noisy one");
    write_lines(quiet, 2, "from the quiet one");

    if (expect_lines(&e, 2, 5000)) {
        it_wait_settled(e.out, 400, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        CHECK_U64(count_message(&l, "from the quiet one"), 2);
        CHECK_U64(count_message(&l, "from the noisy one"), 0);
        it_free_lines(&l);
    }

    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_records_dropped_total{reason=\"routing_rule\"}", &dropped);
    CHECK_U64(dropped, 3);

    env_stop(&e);
    free(noisy);
    free(quiet);
    env_done(&e);
}

/* ------------------------------------------------------- sink failures -- */

/* A server that accepts the request and then says nothing is worse than one
 * that refuses: without a deadline of our own the batch would wait forever. */
static void scenario_loki_request_timeout(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, IT_STUB_HANG));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "    timeout: 500ms\n");
    env_start_config(&e);

    write_lines(log, 2, "into the void");

    /* The stub holds the connection and answers nothing, and being a single
     * forked child it will not accept a second one either -- so the proof that
     * the agent gave up on its own is the retry counter moving, not another
     * request arriving. */
    CHECK(it_stub_wait_requests(&stub, 1, 10000));
    CHECK(it_wait_metric(e.port, "logagent_loki_retries_total{sink=\"loki\"}", 1, 10000));

    /* Given up on, not given up: the records are still in hand. */
    unsigned long long dropped = 0, sent = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped);
    it_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", &sent);
    CHECK_U64(dropped, 0);
    CHECK_U64(sent, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A connection that dies mid-request is not a verdict, so the batch is sent
 * again -- on a new connection, since the old one is gone. */
static void scenario_loki_connection_reset(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, IT_STUB_RESET));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "");
    env_start_config(&e);

    write_lines(log, 2, "the socket keeps dying");
    CHECK(it_stub_wait_requests(&stub, 2, 10000));

    it_stub_respond(&stub, 204);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 2, 20000));

    unsigned long long dropped = 0;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* One destination being down must not stop another from working: the queues
 * are per sink precisely so that a stalled Loki does not stall everything. */
static void scenario_one_sink_stalled_other_flows(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 503));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: file, type: stdout, path: \"%s\" }\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [file, loki] }\n",
               e.out, port);
    env_start_config(&e);

    write_lines(log, 5, "the file sink does not care");

    CHECK(expect_lines(&e, 5, 8000));
    CHECK(it_stub_wait_requests(&stub, 1, 8000));

    unsigned long long loki_sent = 0;
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", &loki_sent));
    CHECK_U64(loki_sent, 0);

    it_stub_respond(&stub, 204);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 5, 20000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}


/* --------------------------------------------------------------- input -- */

/* A line longer than one read is assembled across reads. read_chunk is a
 * throughput knob, not a limit on what a line may be. */
static void scenario_read_chunk_smaller_than_a_line(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  read_chunk: 1KB\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    char big[9000];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    it_append_cri(log, TS, "stdout", "F", big);
    it_append_cri(log, TS, "stdout", "F", "after the big one");

    if (expect_lines(&e, 2, 6000)) {
        it_lines l = it_read_lines(e.out);
        char    *m = it_json_str(l.line[0], "message");
        CHECK(m && strlen(m) == sizeof(big) - 1);
        free(m);
        CHECK(has_message(&l, "after the big one"));
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* Descriptors are a fixed resource on a node with hundreds of containers, so
 * the number held open is a configured ceiling and hitting it is counted
 * rather than being a surprise later. */
static void scenario_max_open_files(void)
{
    env e;
    env_init(&e);

    char *logs[6];
    for (int i = 0; i < 6; i++) {
        char pod[32];
        snprintf(pod, sizeof(pod), "api-%d", i);
        logs[i] = it_make_container_dir(e.root, "prod", pod, UID_A, "app", "0.log");
        write_lines(logs[i], 2, "hello");
    }

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  max_open_files: 3\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_file_limit_hits_total", 1, 6000));

    unsigned long long open = 0;
    CHECK(it_metric(e.port, "logagent_files_open", &open));
    CHECK(open <= 3);

    env_stop(&e);
    for (int i = 0; i < 6; i++)
        free(logs[i]);
    env_done(&e);
}

/* On a node never collected before, start_position: end leaves alone what is
 * already in the files -- all of them, the ones the first look could not open
 * too: more than input.max_open_files, or a descriptor table that was full.
 * Such a file is followed from a later look, and was read from byte zero
 * then: the backlog the setting exists to leave alone, shipped after all.
 * Where it starts is decided at the first look, and written down. */
static void scenario_start_at_end_holds_for_files_opened_later(void)
{
    env e;
    env_init(&e);
    char *a = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *b = it_make_container_dir(e.root, "prod", "api-1", UID_B, "app", "0.log");
    write_lines(a, 3, "before");
    write_lines(b, 3, "before");
    env_config(&e,
               "input:\n"
               "  start_position: end\n"
               "  max_open_files: 1\n"
               "  scan_interval: 200ms\n"
               "  rotated_linger: 100ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_file_limit_hits_total", 1, 6000));

    /* The one left out is named; the other one goes, and its slot with it. */
    const char *left = nullptr;
    it_lines    log  = it_read_lines(e.errlog);
    for (size_t i = 0; i < log.count && !left; i++)
        if (strstr(log.line[i], "not tracking"))
            left = strstr(log.line[i], "api-0_") ? a : strstr(log.line[i], "api-1_") ? b : nullptr;
    it_free_lines(&log);
    CHECK(left != nullptr);
    if (!left)
        goto out;
    CHECK(unlink(left == a ? b : a) == 0);
    CHECK(it_wait_metric(e.port, "logagent_files_discovered_total", 2, 8000));

    it_append_cri(left, TS, "stdout", "F", "after");
    if (expect_lines(&e, 1, 8000)) {
        it_wait_settled(e.out, 400, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 1);
        CHECK(has_message(&l, "after"));
        it_free_lines(&l);
    }

out:
    env_stop(&e);
    free(a);
    free(b);
    env_done(&e);
}

/* A joined group is bounded by bytes as well as by lines, and a record that
 * hit the ceiling says so rather than pretending to be complete. */
static void scenario_max_record_bytes(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  max_line_bytes: 1KB\n"
               "  max_record_bytes: 2KB\n"
               "parse:\n"
               "  multiline:\n"
               "    default: indented\n"
               "    flush_timeout: 300ms\n"
               "    max_bytes: 8KB\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    /* Enough continuation lines to pass max_record_bytes well before the
     * multiline cap: it is the record ceiling that has to bind here, or the
     * case is about the multiline cap under another name. */
    it_append_cri(log, TS, "stdout", "F", "start of something long");
    for (int i = 0; i < 100; i++)
        it_append_cri(log, TS, "stdout", "F", "  a continuation line of about forty characters");

    if (expect_lines(&e, 1, 6000)) {
        it_wait_settled(e.out, 500, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK(l.count > 0);
        for (size_t i = 0; i < l.count; i++) {
            char *m = it_json_str(l.line[i], "message");
            if (m)
                CHECK(strlen(m) <= 2048);
            free(m);
        }
        /* And the record that hit the ceiling says so, rather than arriving
         * looking like a complete one. */
        if (l.count)
            CHECK(it_json_true(l.line[0], "truncated"));
        it_free_lines(&l);
    }

    unsigned long long cut = 0;
    it_metric(e.port, "logagent_multiline_cut_total", &cut);
    CHECK(cut >= 1);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* The agent's own log is skipped by default. It can be asked for anyway, which
 * is safe only because the sink here is not the one being read. */
static void scenario_collect_self_on(void)
{
    env e;
    env_init(&e);

    /* A container log that looks like ours: same namespace and pod as the
     * Downward API values passed below. */
    char *mine = it_make_container_dir(e.root, "logagent-ns", "logagent-pod", UID_A, "agent",
                                       "0.log");
    write_lines(mine, 2, "pretending to be my own output");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  collect_self: true\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);

    setenv("POD_NAMESPACE", "logagent-ns", 1);
    setenv("POD_NAME", "logagent-pod", 1);
    env_start_config(&e);

    CHECK(expect_lines(&e, 2, 6000));
    unsigned long long skipped = 0;
    CHECK(it_metric(e.port, "logagent_self_logs_skipped_total", &skipped));
    CHECK_U64(skipped, 0);

    env_stop(&e);
    unsetenv("POD_NAMESPACE");
    unsetenv("POD_NAME");
    free(mine);
    env_done(&e);
}

/* And with the default, the same file is left alone -- by identity, before a
 * descriptor is ever opened. */
static void scenario_collect_self_off(void)
{
    env e;
    env_init(&e);

    char *mine = it_make_container_dir(e.root, "logagent-ns", "logagent-pod", UID_A, "agent",
                                       "0.log");
    char *other = it_make_container_dir(e.root, "prod", "api-0", UID_B, "app", "0.log");
    write_lines(mine, 2, "my own output");
    write_lines(other, 2, "somebody else's output");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);

    setenv("POD_NAMESPACE", "logagent-ns", 1);
    setenv("POD_NAME", "logagent-pod", 1);
    env_start_config(&e);

    if (expect_lines(&e, 2, 6000)) {
        it_wait_settled(e.out, 400, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        CHECK(!has_message(&l, "my own output"));
        it_free_lines(&l);
    }
    CHECK(it_wait_metric(e.port, "logagent_self_logs_skipped_total", 1, 3000));

    env_stop(&e);
    unsetenv("POD_NAMESPACE");
    unsetenv("POD_NAME");
    free(mine);
    free(other);
    env_done(&e);
}

/* A file sink pointed inside the log tree is the unbounded version of the same
 * mistake -- every record written becomes a line to read -- and is caught by
 * device and inode rather than by anything the configuration says. */
static void scenario_file_sink_inside_the_tree(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char  sink_path[PATH_MAX];
    snprintf(sink_path, sizeof(sink_path), "%s/pods/sink_out_0-x_%s/agent/0.log", e.root,
             UID_B);

    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/pods/sink_out_0-x_%s/agent", e.root, UID_B);
    CHECK(it_mkdirs(dir) == 0);

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               sink_path);
    env_start_config(&e);

    write_lines(log, 3, "one round trip only");

    CHECK(it_wait_lines(sink_path, 3, 6000));
    it_wait_settled(sink_path, 600, 3000);

    /* Three in, three out. If the sink's own file were being tailed this would
     * grow without bound instead. */
    CHECK_U64(it_count_lines(sink_path), 3);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* /var/log/pods holds directories the agent did not put there. Anything that
 * is not <ns>_<pod>_<uid>/<container>/<n>.log is not ours to read. */
static void scenario_ignores_foreign_paths(void)
{
    env e;
    env_init(&e);

    char junk[PATH_MAX];
    snprintf(junk, sizeof(junk), "%s/pods/not-a-pod-directory", e.root);
    CHECK(it_mkdirs(junk) == 0);

    char stray[PATH_MAX];
    snprintf(stray, sizeof(stray), "%s/pods/not-a-pod-directory/random.log", e.root);
    it_append(stray, "hello\n", 6);

    char shallow[PATH_MAX];
    snprintf(shallow, sizeof(shallow), "%s/pods/prod_api-0_%s", e.root, UID_A);
    CHECK(it_mkdirs(shallow) == 0);
    char shallow_log[PATH_MAX];
    snprintf(shallow_log, sizeof(shallow_log), "%s/pods/prod_api-0_%s/0.log", e.root,
             UID_A);
    it_append(shallow_log, "also not ours\n", 14);

    char *real = it_make_container_dir(e.root, "prod", "api-1", UID_B, "app", "0.log");
    write_lines(real, 2, "the only real one");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    if (expect_lines(&e, 2, 6000)) {
        it_wait_settled(e.out, 400, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        CHECK_U64(count_message(&l, "the only real one"), 2);
        it_free_lines(&l);
    }

    unsigned long long open = 0;
    it_metric(e.port, "logagent_files_open", &open);
    CHECK_U64(open, 1);

    env_stop(&e);
    free(real);
    env_done(&e);
}

/* ---------------------------------------------------------- checkpoint -- */

/* The offset recorded for the first tracked file. The file itself existing
 * proves nothing -- a known file with nothing acknowledged is written with an
 * offset of zero, which is the honest answer. */
static unsigned long long position_offset(const char *path)
{
    it_lines           l   = it_read_lines(path);
    unsigned long long off = 0;
    if (l.count >= 2) {
        unsigned long long dev, ino;
        if (sscanf(l.line[1], "%llu %llu %llu", &dev, &ino, &off) != 3)
            off = 0;
    }
    it_free_lines(&l);
    return off;
}

/* Whether the position file holds a skip mark for any file: the record that
 * the rules were discarding everything a file could produce, kept so that the
 * next start adopts it at its end instead of replaying it from byte zero. */
static bool positions_have_mark(const char *path)
{
    it_lines l     = it_read_lines(path);
    bool     found = false;
    for (size_t i = 1; i < l.count; i++) /* line 0 is the magic */
        if (strncmp(l.line[i], "skip ", 5) == 0)
            found = true;
    it_free_lines(&l);
    return found;
}

static bool wait_for_mark(const char *path, int timeout_ms)
{
    for (int waited = 0; waited < timeout_ms; waited += 50) {
        if (positions_have_mark(path))
            return true;
        it_sleep_ms(50);
    }
    return false;
}

/* Positions reach disk while the agent runs, not only when it stops: a kill
 * -9 must not cost more than the interval. */
static void scenario_checkpoint_written_periodically(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "checkpoint:\n"
               "  interval: 200ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    write_lines(log, 3, "checkpoint me");
    CHECK(expect_lines(&e, 3, 6000));

    /* Written before any shutdown has happened, and carrying the position
     * rather than merely existing: a file holding a magic line and an offset
     * of zero is the same replay on restart that having no file at all is. */
    unsigned long long off = 0;
    for (int waited = 0; waited < 4000 && off == 0; waited += 100) {
        off = position_offset(e.positions);
        if (off == 0)
            it_sleep_ms(100);
    }
    CHECK(off > 0);
    CHECK_U64(off, (unsigned long long)it_file_size(log));

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A positions file that cannot be understood is not a reason to refuse to
 * start: it is a reason to start as if there were none. */
static void scenario_corrupt_positions_file(void)
{
    env e;
    env_init(&e);

    it_append(e.positions, "this is not a positions file\n\x01\x02\x03\n", 34);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 3, "still shipped");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    CHECK(expect_lines(&e, 3, 6000));

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* Offsets are only safe to write once every sink has acknowledged them, so a
 * sink that never answers must hold the checkpoint back. Otherwise a restart
 * would skip exactly the records that were lost. */
static void scenario_checkpoint_waits_for_acknowledgement(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 503));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "checkpoint:\n"
               "  interval: 200ms\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    write_lines(log, 3, "not acknowledged by anyone");
    CHECK(it_stub_wait_requests(&stub, 1, 8000));
    it_sleep_ms(300);

    /* Nothing acknowledged, so the safe offset has not moved off zero. */
    CHECK_U64(position_offset(e.positions), 0);

    it_stub_respond(&stub, 204);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 3, 20000));
    for (int waited = 0; waited < 4000 && position_offset(e.positions) == 0; waited += 50)
        it_sleep_ms(50);
    CHECK(position_offset(e.positions) > 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* ------------------------------------------------------------ telemetry -- */

static void scenario_health_endpoints(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    char *healthz = it_http_get(e.port, "/healthz");
    CHECK(healthz != nullptr);
    if (healthz)
        CHECK(strstr(healthz, "200") != nullptr);
    free(healthz);

    char *readyz = it_http_get(e.port, "/readyz");
    CHECK(readyz != nullptr);
    if (readyz)
        CHECK(strstr(readyz, "200") != nullptr);
    free(readyz);

    /* Something that does not exist is a 404, not a crash and not a 200. */
    char *nope = it_http_get(e.port, "/nope");
    CHECK(nope != nullptr);
    if (nope)
        CHECK(strstr(nope, "404") != nullptr);
    free(nope);

    env_stop(&e);
    free(log);
    env_done(&e);
}


/* A peer that keeps sending bytes but never finishes a request head. Bytes
 * arriving are not the same thing as a request arriving, and only the second
 * is progress: the connection table is a fixed number of slots shared with
 * every real client, and a peer that can refresh the idle deadline one byte at
 * a time holds a slot for the whole request budget without ever asking for
 * anything. Reaped on the idle deadline instead, which is all the time a
 * request head has ever needed. */
static void scenario_a_dribbling_peer_does_not_hold_its_slot(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    int fd = it_dial(e.port);
    CHECK(fd >= 0);
    if (fd >= 0) {
        /* A byte every second, which under a deadline that any byte refreshes
         * would keep this alive until the 30s request budget ran out. The
         * budget here stops well short of that, so a pass means the idle
         * deadline is what reaped it. */
        int took = it_dribble_until_closed(fd, 1000, 20000);
        CHECK(took >= 0);
        CHECK(took < 20000);
        close(fd);
    }

    /* And the listener is still a listener: reaping the dribbler is not the
     * same as having stopped answering. */
    char *healthz = it_http_get(e.port, "/healthz");
    CHECK(healthz && strstr(healthz, "200") != nullptr);
    free(healthz);

    env_stop(&e);
    free(log);
    env_done(&e);
}


/* -------------------------------------------------------------- reload -- */

/* Sinks cannot be added to a running agent: a sink is an open file or a
 * connection with a batch part-way through it, and the routing table refers to
 * them by index. The reload is refused, by name, and the agent carries on with
 * what it had. */
static void scenario_reload_refuses_a_new_sink(void)
{
    env e;
    env_init(&e);

    char second[PATH_MAX];
    snprintf(second, sizeof(second), "%s/second.ndjson", e.root);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: a, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [a] }\n",
               e.out);
    env_start_config(&e);

    write_lines(log, 2, "before the reload");
    CHECK(expect_lines(&e, 2, 6000));

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: a, type: stdout, path: \"%s\" }\n"
               "  - { name: b, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [a, b] }\n",
               e.out, second);
    it_signal(&e.proc, SIGHUP);
    CHECK(it_wait_metric(e.port, "logagent_config_reloads_total{outcome=\"rejected\"}", 1, 5000));

    /* Still running, still delivering, and the sink that does not exist has
     * not been conjured into existence. */
    write_lines(log, 2, "after the refusal");
    CHECK(it_wait_lines(e.out, 4, 6000));
    CHECK_U64(it_count_lines(second), 0);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* Nor can a sink's settings change under it. What matters is that this is
 * refused out loud rather than accepted and ignored: a batch_bytes that looks
 * applied but is not is worse than one that was rejected. */
static void scenario_reload_refuses_a_sink_setting(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "    batch_bytes: 1MB\n");
    env_start_config(&e);

    write_lines(log, 2, "before");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 2, 8000));

    loki_config(&e, port, "    batch_bytes: 2MB\n");
    it_signal(&e.proc, SIGHUP);
    CHECK(it_wait_metric(e.port, "logagent_config_reloads_total{outcome=\"rejected\"}", 1, 5000));

    write_lines(log, 2, "after");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 4, 8000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* What a reload is for: the routing table, the filters and the parse settings,
 * swapped under a running agent without losing a file position. */
static void scenario_reload_changes_parsing(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  json: { enabled: false }\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"error\",\"msg\":\"first\"}");
    CHECK(expect_lines(&e, 1, 6000));

    it_lines l = it_read_lines(e.out);
    char    *m = it_json_str(l.line[0], "message");
    /* Not parsed: the whole payload is the message. */
    CHECK(m && strstr(m, "\"level\""));
    free(m);
    it_free_lines(&l);

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  json: { enabled: true }\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    it_signal(&e.proc, SIGHUP);
    CHECK(it_wait_metric(e.port, "logagent_config_reloads_total{outcome=\"applied\"}", 1, 5000));

    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"error\",\"msg\":\"second\"}");
    CHECK(it_wait_lines(e.out, 2, 6000));

    l = it_read_lines(e.out);
    CHECK(has_message(&l, "second"));
    char *sev = it_json_str(l.line[1], "severity");
    CHECK_STR(sev ? sev : "", "ERROR");
    free(sev);
    it_free_lines(&l);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* Flags win over the file and keep winning across reloads, which is what
 * somebody debugging with -d or -l expects. Changing the same setting in the
 * file therefore changes nothing at all -- and the reload still applies,
 * because as far as the running configuration is concerned nothing moved. */
static void scenario_overrides_survive_a_reload(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  pods_dir: %s\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: a, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [a] }\n",
               e.pods, e.out);
    env_start_config(&e);

    write_lines(log, 1, "before");
    CHECK(expect_lines(&e, 1, 6000));

    char elsewhere[PATH_MAX];
    snprintf(elsewhere, sizeof(elsewhere), "%s/other-pods", e.root);
    it_mkdirs(elsewhere);

    env_config(&e,
               "input:\n"
               "  pods_dir: %s\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: a, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [a] }\n",
               elsewhere, e.out);
    it_signal(&e.proc, SIGHUP);
    /* Waited for, not slept through: a handler that returned without reading
     * anything leaves the flag winning by default, so a sleep here cannot
     * tell "the override was honoured" from "the reload never happened". */
    CHECK(it_wait_metric(e.port, "logagent_config_reloads_total{outcome=\"applied\"}", 1, 8000));

    /* Still reading the tree the flag named, not the one the file now names. */
    write_lines(log, 1, "after");
    CHECK(it_wait_lines(e.out, 2, 6000));

    /* Rejected, and counted as such -- not silently ignored. */
    unsigned long long rejected = 0;
    CHECK(it_metric(e.port, "logagent_config_reloads_total{outcome=\"rejected\"}", &rejected));
    CHECK_U64(rejected, 0);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A setting that is fixed for the life of the process -- the read buffer is
 * allocated once and the tailer holds it -- is refused rather than pretended
 * at, and the refusal says which setting it was. */
static void scenario_reload_refuses_restart_only_setting(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  read_chunk: 64KB\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    write_lines(log, 1, "before");
    CHECK(expect_lines(&e, 1, 6000));

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  read_chunk: 32KB\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    it_signal(&e.proc, SIGHUP);
    CHECK(it_wait_metric(e.port, "logagent_config_reloads_total{outcome=\"rejected\"}", 1, 5000));

    write_lines(log, 1, "after");
    CHECK(it_wait_lines(e.out, 2, 6000));

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* How Kubernetes actually updates a ConfigMap: the file is a symlink into a
 * ..data symlink, and the update is an atomic rename of that. Watching the
 * file itself would miss it, which is why the directory is watched. */
static void scenario_reload_on_configmap_swap(void)
{
    env e;
    env_init(&e);

    char cfgdir[PATH_MAX], v1[PATH_MAX], v2[PATH_MAX], data[PATH_MAX], tmp[PATH_MAX];
    snprintf(cfgdir, sizeof(cfgdir), "%s/cm", e.root);
    snprintf(v1, sizeof(v1), "%s/cm/..data_1", e.root);
    snprintf(v2, sizeof(v2), "%s/cm/..data_2", e.root);
    snprintf(data, sizeof(data), "%s/cm/..data", e.root);
    snprintf(tmp, sizeof(tmp), "%s/cm/..data_tmp", e.root);
    CHECK(it_mkdirs(v1) == 0);
    CHECK(it_mkdirs(v2) == 0);

    char second[PATH_MAX];
    snprintf(second, sizeof(second), "%s/second.ndjson", e.root);

    char body[PATH_MAX + 512];
    snprintf(body, sizeof(body),
             "input:\n"
             "  start_position: beginning\n"
             "sinks:\n"
             "  - { name: a, type: stdout, path: \"%s\" }\n"
             "routes:\n"
             "  - { match: {}, sinks: [a] }\n",
             e.out);
    char p1[PATH_MAX];
    snprintf(p1, sizeof(p1), "%.*s/config.yaml", (int)(sizeof(p1) - 32), v1);
    it_append(p1, body, strlen(body));

    /* Version two drops everything instead, which is a routing change and so
     * something a reload can actually apply. */
    snprintf(body, sizeof(body),
             "input:\n"
             "  start_position: beginning\n"
             "sinks:\n"
             "  - { name: a, type: stdout, path: \"%s\" }\n"
             "routes:\n"
             "  - { match: {}, action: drop }\n",
             e.out);
    char p2[PATH_MAX];
    snprintf(p2, sizeof(p2), "%.*s/config.yaml", (int)(sizeof(p2) - 32), v2);
    it_append(p2, body, strlen(body));

    CHECK(symlink("..data_1", data) == 0);

    char linked[PATH_MAX];
    snprintf(linked, sizeof(linked), "%s/cm/config.yaml", e.root);
    CHECK(symlink("..data/config.yaml", linked) == 0);

    snprintf(e.config, sizeof(e.config), "%s", linked);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_start_config(&e);

    write_lines(log, 1, "version one");
    CHECK(expect_lines(&e, 1, 6000));

    /* The atomic swap kubelet performs: a new symlink, renamed over the old. */
    CHECK(symlink("..data_2", tmp) == 0);
    CHECK(rename(tmp, data) == 0);

    CHECK(it_wait_metric(e.port, "logagent_config_reloads_total{outcome=\"applied\"}", 1, 8000));

    write_lines(log, 1, "version two");
    it_wait_settled(e.out, 600, 3000);

    /* The swapped-in configuration drops everything, so the second line never
     * arrives -- and the first one, from before the swap, still did. */
    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 1);
    CHECK(has_message(&l, "version one"));
    CHECK(!has_message(&l, "version two"));
    it_free_lines(&l);
    (void)second;

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* ----------------------------------------------------------- shutdown -- */

/* A network sink holding a batch when SIGTERM arrives has to be given the
 * chance to finish: the event loop keeps turning during the drain, or those
 * records would be replayed after the restart. */
static void scenario_shutdown_drains_a_network_sink(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    /* A batch timeout long enough that nothing would be sent on its own before
     * the stop, so anything that arrives arrived because of the drain. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_timeout: 30s\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    write_lines(log, 5, "still in the batch when the signal arrives");
    it_sleep_ms(700);
    CHECK_U64(it_stub_requests(&stub), 0);

    env_stop(&e); /* asserts a clean exit code of its own */

    CHECK(it_stub_requests(&stub) >= 1);
    CHECK(position_offset(e.positions) > 0);

    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* SIGINT is the same story from a terminal. */
static void scenario_sigint_stops_cleanly(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    write_lines(log, 3, "interrupt me");
    CHECK(expect_lines(&e, 3, 6000));

    it_signal(&e.proc, SIGINT);
    int rc = it_wait(&e.proc, 10000);
    CHECK_U64((unsigned long long)rc, 0);
    CHECK(position_offset(e.positions) > 0);

    free(log);
    env_done(&e);
}

/* ---------------------------------------------------------------- cri -- */

/* The runtime's timestamps are not guaranteed to be ordered -- two writers,
 * one file -- and an agent that assumed they were would drop or reorder. */
static void scenario_cri_unordered_timestamps(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, "2026-08-21T09:00:05.000000000Z", "stdout", "F", "later");
    it_append_cri(log, "2026-08-21T09:00:01.000000000Z", "stdout", "F", "earlier");
    it_append_cri(log, "2026-08-21T09:00:03.000000000Z", "stdout", "F", "middle");

    if (expect_lines(&e, 3, 6000)) {
        it_lines l = it_read_lines(e.out);
        /* File order is preserved: the agent ships what it read, in the order
         * it read it, and lets the timestamps say what they say. */
        char *m0 = it_json_str(l.line[0], "message");
        char *m1 = it_json_str(l.line[1], "message");
        CHECK_STR(m0 ? m0 : "", "later");
        CHECK_STR(m1 ? m1 : "", "earlier");
        free(m0);
        free(m1);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A tag that is neither P nor F is not something to guess about. */
static void scenario_cri_unknown_tag(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "X", "a tag nobody defines");
    it_append_cri(log, TS, "stdout", "F", "a normal one");

    CHECK(it_wait_lines(e.out, 1, 6000));
    it_wait_settled(e.out, 400, 2000);

    it_lines l = it_read_lines(e.out);
    /* Two records: the well-formed one, and the unknown tag shipped as the
     * raw bytes it is. Reading the tag as F would put its text through as a
     * parsed message; dropping it would lose the line. Neither happens --
     * the record carries the whole line, timestamp and tag included. */
    CHECK_U64(l.count, 2);
    CHECK(has_message(&l, "a normal one"));
    CHECK(!has_message(&l, "a tag nobody defines"));
    bool raw = false;
    for (size_t i = 0; i < l.count; i++) {
        char *m = it_json_str(l.line[i], "message");
        if (m && strstr(m, "stdout X a tag nobody defines"))
            raw = true;
        free(m);
    }
    CHECK(raw);
    unsigned long long malformed = 0;
    CHECK(it_metric(e.port, "logagent_lines_malformed_total", &malformed));
    CHECK(malformed >= 1);
    it_free_lines(&l);

    env_stop(&e);
    free(log);
    env_done(&e);
}


/* ---------------------------------------------------------- enrichment -- */

/* A pod list holding exactly the pod whose log the scenarios below write to,
 * so that what comes out can be attributed to the label rather than to luck. */
#define POD_LIST(app_value)                                                                   \
    "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},\"items\":[{"              \
    "\"metadata\":{\"uid\":\"" UID_A "\",\"namespace\":\"prod\",\"name\":\"api-0\","           \
    "\"resourceVersion\":\"1\",\"labels\":{\"app\":\"" app_value "\",\"tier\":\"backend\"},"   \
    "\"annotations\":{\"logagent.dev/note\":\"hello\"}}}]}"

/* What a metric reads now, or 0 when the agent does not export it. */
static unsigned long long metric_now(int port, const char *name)
{
    unsigned long long v = 0;
    it_metric(port, name, &v);
    return v;
}

/* The projected service-account token, as a file the test owns. An empty
 * setting is refused by the configuration binder -- deliberately -- so the way
 * to have a token is to have one. */
static void write_token(env *e, char *out, size_t cap)
{
    snprintf(out, cap, "%s/sa-token", e->root);
    it_write_file(out, "test-token\n");
}

static void k8s_config_for(env *e, int port, const char *extra)
{
    char token[PATH_MAX];
    write_token(e, token, sizeof(token));

    env_config(e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  workload_metrics: true\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               /* The production grace waits two seconds for a pod list before
                * reading anything. These cases either have a stub that answers
                * at once or one that never will, so there is nothing to wait
                * for. */
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "    resync: 1s\n"
               "%s"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, extra, e->out);
}

/* The point of the whole exercise: a record carries the application's name,
 * which lives only in the apiserver and nowhere in the log file's path. */
static void scenario_k8s_app_label_on_records(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, POD_LIST("checkout"));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    k8s_config_for(&e, port, "");
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    write_lines(log, 2, "enriched, one hopes");

    if (expect_lines(&e, 2, 8000)) {
        it_lines l   = it_read_lines(e.out);
        char    *app = it_json_str(l.line[0], "app");
        CHECK_STR(app ? app : "", "checkout");
        free(app);
        it_free_lines(&l);
    }

    /* And the same name labels the counters themselves, alongside the
     * container -- not a parallel set of per-application ones. */
    unsigned long long records = 0, bytes = 0;
    CHECK(it_metric(e.port,
                    "logagent_records_emitted_total{namespace=\"prod\",pod=\"api-0\","
                    "container=\"app\",app=\"checkout\"}",
                    &records));
    CHECK(records >= 2);
    /* The read side too: the tailer counts bytes before the first record
     * exists, so it has to resolve the workload for itself. */
    CHECK(it_metric(e.port,
                    "logagent_bytes_read_total{namespace=\"prod\",pod=\"api-0\","
                    "container=\"app\",app=\"checkout\"}",
                    &bytes));
    CHECK(bytes > 0);

    unsigned long long pods = 0;
    it_metric(e.port, "logagent_k8s_pods", &pods);
    CHECK_U64(pods, 1);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* Labels are what routing rules were always able to ask about; until now
 * nothing could answer. */
static void scenario_k8s_routing_on_a_label(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, POD_LIST("checkout"));

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               /* The production grace waits two seconds for a pod list before
                * reading anything. These cases either have a stub that answers
                * at once or one that never will, so there is nothing to wait
                * for. */
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: { label: \"app=checkout\" }, sinks: [out] }\n"
               "  - { match: {}, action: drop }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    write_lines(log, 2, "matched by a label");
    CHECK(expect_lines(&e, 2, 8000));

    /* An annotation the pod actually carries, from the same cache. */
    /* The series is created on the first such drop, so its absence is the
     * proof: reading it and comparing to zero would also pass when the
     * family was renamed out from under the query. */
    unsigned long long dropped = 0;
    CHECK(!it_metric(e.port, "logagent_records_dropped_total{reason=\"routing_rule\"}", &dropped));

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* A node's pods: `ended` that have ended, each with a directory under the pod
 * log tree as the kubelet keeps it until the pod is deleted, then the running
 * ones asked for -- the agent's own, UID_B, which holds the address the agent
 * subscribes to a control plane from, and UID_A, prod/api-0, labelled
 * app=checkout. */
static const char *pods_of_the_node(const env *e, int ended, bool agent, bool checkout)
{
    static char list[8192];
    size_t      n = (size_t)snprintf(list, sizeof(list),
                                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"%d\"},"
                                     "\"items\":[",
                                     checkout ? 3 : 2);
    for (int i = 0; i < ended; i++) {
        char uid[40], name[16];
        snprintf(uid, sizeof(uid), "0000000%d-0000-4000-8000-000000000000", i);
        snprintf(name, sizeof(name), "job-%d", i);
        free(it_make_container_dir(e->root, "batch", name, uid, "main", "0.log"));
        n += (size_t)snprintf(list + n, sizeof(list) - n,
                              "{\"metadata\":{\"uid\":\"%s\",\"namespace\":\"batch\",\"name\":\"%s\","
                              "\"resourceVersion\":\"1\",\"labels\":{\"app\":\"job\"}},"
                              "\"spec\":{\"nodeName\":\"test-node\"},"
                              "\"status\":{\"phase\":\"%s\"}},",
                              uid, name, i % 2 ? "Failed" : "Succeeded");
    }
    if (agent)
        n += (size_t)snprintf(list + n, sizeof(list) - n,
                              "{\"metadata\":{\"uid\":\"" UID_B "\",\"namespace\":\"logagent\","
                              "\"name\":\"agent-0\",\"resourceVersion\":\"1\","
                              "\"labels\":{\"app\":\"logagent\"}},"
                              "\"spec\":{\"nodeName\":\"test-node\"},"
                              "\"status\":{\"phase\":\"Running\",\"podIP\":\"127.0.0.1\"}},");
    if (checkout)
        n += (size_t)snprintf(list + n, sizeof(list) - n,
                              "{\"metadata\":{\"uid\":\"" UID_A "\",\"namespace\":\"prod\","
                              "\"name\":\"api-0\",\"resourceVersion\":\"2\","
                              "\"labels\":{\"app\":\"checkout\"}},"
                              "\"spec\":{\"nodeName\":\"test-node\"},"
                              "\"status\":{\"phase\":\"Running\",\"podIP\":\"10.0.0.9\"}},");
    snprintf(list + n - 1, sizeof(list) - n + 1, "]}");
    return list;
}

/* Pods that have ended stay in the apiserver for as long as nobody deletes
 * them -- a finished Job's, for days -- and do not take the places of live
 * ones. Counted as pods they would fill enrich.kubernetes.max_pods, and a live
 * pod past them would be refused its labels: its lines would go where an
 * unlabelled pod's go. */
static void scenario_k8s_ended_pods_leave_room_for_live_ones(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, pods_of_the_node(&e, 8, false, true));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char  token[PATH_MAX], rest[PATH_MAX];
    write_token(&e, token, sizeof(token));
    snprintf(rest, sizeof(rest), "%s/rest.out", e.root);
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "    max_pods: 8\n"
               "sinks:\n"
               "  - { name: checkout, type: stdout, path: \"%s\" }\n"
               "  - { name: rest, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: { label: \"app=checkout\" }, sinks: [checkout] }\n"
               "  - { match: {}, sinks: [rest] }\n",
               port, token, e.out, rest);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    write_lines(log, 2, "a live pod");
    CHECK(expect_lines(&e, 2, 8000));
    it_wait_settled(e.out, 400, 3000);
    CHECK_U64(it_count_lines(e.out), 2);
    CHECK_U64(it_count_lines(rest), 0);
    /* The running pod, and seven of the eight that had ended. */
    CHECK_U64(metric_now(e.port, "logagent_k8s_pods"), 8);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

static int cp_start(env *e, it_proc *proc, int api_port, int *telemetry_port,
                    const char *cp_extra);

/* The same through a control plane, which keeps the ended pods -- an agent
 * that was down while one ran and ended learns of it from nobody else -- and
 * says which have ended: an agent not told takes them for running pods, and
 * none of them makes way. The agent's cache is full -- its own pod and seven
 * that have ended -- when the running one arrives, and that pod's file waits
 * on its label meanwhile, so the lines come through only if the running pod
 * is taken in. */
static void scenario_cp_ended_pods_leave_room_for_live_ones(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, api_port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, pods_of_the_node(&e, 7, true, false));
    it_stub_set_watch(&api, "");

    it_proc cp  = { 0 };
    int     tel = 0;
    int     fan = cp_start(&e, &cp, api_port, &tel, "");
    if (fan < 0) {
        it_stub_stop(&api);
        env_done(&e);
        return;
    }
    CHECK(it_wait_metric(tel, "logagent_cp_pods", 8, 8000));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  include:\n"
               "    - { label: \"app=checkout\" }\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    source: control_plane\n"
               "    startup_grace: 200ms\n"
               "    max_pods: 8\n"
               "    control_plane:\n"
               "      endpoint: \"127.0.0.1:%d\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               fan, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_cp_client_synced", 1, 8000));
    CHECK(it_wait_metric(e.port, "logagent_k8s_pods", 8, 8000));
    write_lines(log, 2, "a live pod");
    CHECK(it_wait_metric(e.port, "logagent_files_deferred", 1, 8000));
    CHECK_U64(it_count_lines(e.out), 0);

    it_stub_set_pods(&api, pods_of_the_node(&e, 7, true, true));
    CHECK(it_wait_metric(tel, "logagent_cp_pods", 9, 8000));
    CHECK(expect_lines(&e, 2, 10000));
    CHECK(it_wait_metric_below(e.port, "logagent_files_deferred", 1, 5000));
    CHECK_U64(metric_now(e.port, "logagent_k8s_pods"), 8);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_kill(&cp);
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* A deleted pod's last lines go where the rest of its lines went. The
 * apiserver forgets a pod before the agent has read all it wrote -- the agent
 * was behind, or a sink was down -- and its file is still there to drain. The
 * cache letting go of the pod must not change what the rules say about those
 * lines: a route the pod's labels chose goes on being chosen. */
static void scenario_k8s_a_deleted_pod_keeps_its_routes(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, POD_LIST("checkout"));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char  token[PATH_MAX], rest[PATH_MAX];
    write_token(&e, token, sizeof(token));
    snprintf(rest, sizeof(rest), "%s/rest.out", e.root);
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "    resync: 1s\n"
               "sinks:\n"
               "  - { name: checkout, type: stdout, path: \"%s\" }\n"
               "  - { name: rest, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: { label: \"app=checkout\" }, sinks: [checkout] }\n"
               "  - { match: {}, sinks: [rest] }\n",
               port, token, e.out, rest);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_pods", 1, 8000));
    write_lines(log, 2, "while it ran");
    CHECK(expect_lines(&e, 2, 8000));

    /* Deleted: the watch says so, and every list from now on agrees. */
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"3\"},"
                     "\"items\":[]}");
    it_stub_set_watch(&api,
                      "{\"type\":\"DELETED\",\"object\":{\"metadata\":{\"uid\":\"" UID_A
                      "\",\"namespace\":\"prod\",\"name\":\"api-0\","
                      "\"resourceVersion\":\"2\",\"labels\":{\"app\":\"checkout\","
                      "\"tier\":\"backend\"}}}}\n");
    CHECK(it_wait_metric_below(e.port, "logagent_k8s_pods", 1, 10000));

    /* What it wrote that the agent had not read when it went. */
    write_lines(log, 3, "its last words");
    CHECK(expect_lines(&e, 5, 8000));
    it_wait_settled(e.out, 400, 3000);
    CHECK_U64(it_count_lines(e.out), 5);
    CHECK_U64(it_count_lines(rest), 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* Waits for a file to hold some text: for a case that must not act before
 * the agent has written something down. */
static bool wait_file_holds(const char *path, const char *what, int timeout_ms)
{
    for (int waited = 0;; waited += 50) {
        char *text = it_read_file(path);
        bool  has  = text && strstr(text, what);
        free(text);
        if (has)
            return true;
        if (waited >= timeout_ms)
            return false;
        it_sleep_ms(50);
    }
}

/* And across a crash. A pod deleted while the agent was down -- or before it
 * had read all the pod wrote, and then the agent died -- is in no list the
 * agent starts from again. What it knew of the pod is written down beside
 * the positions, and the rest of the pod's files is decided by that: read at
 * all, where a filter asks for a label, and routed where the labels sent the
 * lines before. */
static void scenario_k8s_a_pod_deleted_across_a_crash_keeps_its_labels(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, POD_LIST("checkout"));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char  token[PATH_MAX], rest[PATH_MAX], remembered[PATH_MAX + 8];
    write_token(&e, token, sizeof(token));
    snprintf(rest, sizeof(rest), "%s/rest.out", e.root);
    snprintf(remembered, sizeof(remembered), "%s.pods", e.positions);
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  include:\n"
               "    - { label: \"app=checkout\" }\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "    resync: 1s\n"
               "sinks:\n"
               "  - { name: checkout, type: stdout, path: \"%s\" }\n"
               "  - { name: rest, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: { label: \"app=checkout\" }, sinks: [checkout] }\n"
               "  - { match: {}, sinks: [rest] }\n",
               port, token, e.out, rest);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_pods", 1, 8000));
    write_lines(log, 2, "before the crash");
    CHECK(expect_lines(&e, 2, 8000));
    /* A pod the agent dies before writing down is one it never knew. */
    CHECK(wait_file_holds(remembered, UID_A, 5000));

    it_kill(&e.proc); /* SIGKILL: nothing more is written */
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"3\"},"
                     "\"items\":[]}");
    write_lines(log, 3, "after the crash");
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    bool all = false;
    for (int i = 0; i < 80 && !all; i++) {
        all = count_lines_saying(e.out, "after the crash") >= 3;
        if (!all)
            it_sleep_ms(100);
    }
    CHECK(all);
    it_wait_settled(e.out, 400, 3000);
    CHECK_U64(count_lines_saying(e.out, "after the crash"), 3);
    CHECK_U64(it_count_lines(rest), 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* Labels change while the agent runs -- a deployment is relabelled, a pod is
 * replaced -- and the watch is what makes that visible without polling. */
static void scenario_k8s_watch_updates_the_label(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, POD_LIST("checkout"));
    it_stub_set_watch(&api,
                      "{\"type\":\"MODIFIED\",\"object\":{\"metadata\":{\"uid\":\"" UID_A
                      "\",\"namespace\":\"prod\",\"name\":\"api-0\","
                      "\"resourceVersion\":\"2\",\"labels\":{\"app\":\"payments\"}}}}\n");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    k8s_config_for(&e, port, "");
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_events_total", 1, 10000));

    write_lines(log, 1, "after the relabel");
    if (expect_lines(&e, 1, 8000)) {
        it_lines l   = it_read_lines(e.out);
        char    *app = it_json_str(l.line[l.count - 1], "app");
        CHECK_STR(app ? app : "", "payments");
        free(app);
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* An apiserver that is not there is not a reason to stop shipping logs. The
 * records go without the label, which is the whole point of enrichment being
 * an enhancement rather than a dependency. */
static void scenario_k8s_unavailable_degrades(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 500, IT_STUB_APISERVER));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    k8s_config_for(&e, port, "");
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    write_lines(log, 3, "shipped regardless");
    CHECK(expect_lines(&e, 3, 8000));

    it_lines l = it_read_lines(e.out);
    CHECK(l.count > 0);
    if (l.count) {
        char *app = it_json_str(l.line[0], "app");
        CHECK(app == nullptr); /* not "unknown", not empty: simply absent */
        free(app);
    }
    it_free_lines(&l);

    CHECK(it_wait_metric(e.port, "logagent_k8s_errors_total", 1, 8000));

    /* And they are attributed to "unknown" rather than to nothing at all --
     * the container is known from the path even when the pod is not. */
    unsigned long long records = 0;
    it_metric(e.port,
              "logagent_records_emitted_total{namespace=\"prod\",pod=\"api-0\","
              "container=\"app\",app=\"unknown\"}",
              &records);
    CHECK(records >= 3);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* The apiserver closes watches on its own schedule, so re-establishing one is
 * the normal case rather than an error path. */
static void scenario_k8s_rewatches(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, POD_LIST("checkout"));
    it_stub_set_watch(&api, ""); /* accept the watch, then hang up */

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    k8s_config_for(&e, port, "");
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    /* Three watches means two of them were re-established after the far end
     * closed, without anything counting as a failure. They are paced rather
     * than immediate -- see K8S_REWATCH_MIN_MS -- so this takes about a
     * second, and the budget is generous enough for a sanitiser build. */
    for (int waited = 0; waited < 25000 && it_stub_watches(&api) < 3; waited += 100)
        it_sleep_ms(100);
    CHECK(it_stub_watches(&api) >= 3);

    /* A watch ending is not a failure. Insisting on zero errors would be
     * insisting on a race being won every time -- the stub closes and
     * re-accepts, and a connection that arrives in between is refused. What
     * has to hold is that closing a watch is not *itself* counted as one. */
    unsigned long long errors = 0;
    it_metric(e.port, "logagent_k8s_errors_total", &errors);
    CHECK(errors < it_stub_watches(&api));

    /* And enrichment still works throughout. */
    write_lines(log, 1, "still labelled");
    if (expect_lines(&e, 1, 8000)) {
        it_lines l   = it_read_lines(e.out);
        char    *app = it_json_str(l.line[0], "app");
        CHECK_STR(app ? app : "", "checkout");
        free(app);
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* A watch the apiserver refuses while it still serves the list: a role that
 * grants `list` and not `watch`, or an apiserver shedding its long requests.
 * The list succeeding is not recovery, and must not put the next attempt
 * back at the floor -- that is a full list and a refused watch every second
 * for as long as it lasts. The backoff climbs across them instead: one, two,
 * four seconds, so the fourth watch is seven seconds out. */
static void scenario_k8s_refused_watch_backs_off(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, POD_LIST("checkout"));
    it_stub_refuse_watch(&api, 403);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    k8s_config_for(&e, port, "");
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    /* The first watch, and then five and a half seconds of whatever follows.
     * With the delays doubling there is room for two more in that -- the
     * jitter puts the third no later than 3.75 s and the fourth no earlier
     * than 5.25 s after the third's earliest moment, so three is the count.
     * At the floor there would be five or more. A slow build makes fewer,
     * never more, so the ceiling is what is asserted. */
    for (int waited = 0; waited < 15000 && it_stub_watches(&api) < 1; waited += 50)
        it_sleep_ms(50);
    CHECK(it_stub_watches(&api) >= 1);
    it_sleep_ms(5500);
    unsigned watches = it_stub_watches(&api);
    CHECK(watches >= 2); /* it does keep trying */
    CHECK(watches <= 4);

    /* The list half still works, and what it brought is in use. */
    write_lines(log, 1, "still labelled");
    if (expect_lines(&e, 1, 8000)) {
        it_lines l   = it_read_lines(e.out);
        char    *app = it_json_str(l.line[0], "app");
        CHECK_STR(app ? app : "", "checkout");
        free(app);
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* A watch the apiserver expires the moment it is opened -- an HTTP 410, or a
 * 200 whose first event is an ERROR with code 410 -- after a list that
 * answers. Relisting is the documented recovery, and a watch that worked for
 * a while before it expired is relisted at once. One that never delivered
 * anything is a strike, as a refused watch is: relisting at once from there
 * is a full list a few milliseconds, for as long as the apiserver keeps
 * doing it, aimed at the control plane. So the relists back off -- one, two,
 * four seconds -- and in five and a half seconds there are a handful. */
static void expiring_watch_case(bool as_event)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, POD_LIST("checkout"));
    if (as_event)
        it_stub_set_watch(&api, "{\"type\":\"ERROR\",\"object\":{\"kind\":\"Status\","
                                "\"apiVersion\":\"v1\",\"metadata\":{},\"status\":\"Failure\","
                                "\"reason\":\"Expired\",\"code\":410}}\n");
    else
        it_stub_refuse_watch(&api, 410);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    k8s_config_for(&e, port, "");
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    for (int waited = 0; waited < 15000 && it_stub_watches(&api) < 1; waited += 50)
        it_sleep_ms(50);
    CHECK(it_stub_watches(&api) >= 1);
    it_sleep_ms(5500);
    unsigned long long lists = metric_now(e.port, "logagent_k8s_lists_total");
    CHECK(lists >= 2); /* it does relist */
    if (lists > 6)
        test_failf(__FILE__, __LINE__, "%llu lists in five and a half seconds", lists);
    test_checks++;

    /* And what the lists bring is in use throughout. */
    write_lines(log, 1, "still labelled");
    if (expect_lines(&e, 1, 8000)) {
        it_lines l   = it_read_lines(e.out);
        char    *app = it_json_str(l.line[0], "app");
        CHECK_STR(app ? app : "", "checkout");
        free(app);
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

static void scenario_k8s_a_watch_refused_as_expired_relists_with_a_backoff(void)
{
    expiring_watch_case(false);
}

static void scenario_k8s_a_watch_that_expires_at_once_relists_with_a_backoff(void)
{
    expiring_watch_case(true);
}

/* And a node of them, which an agent lists in one response from the
 * apiserver's watch cache -- the read that costs etcd nothing, and the one
 * that cannot be paged: it ignores `limit`. Past eight megabytes it is listed
 * as the control plane lists, a page at a time from a consistent read, and
 * the page is halved until it fits. */
static void scenario_k8s_lists_a_node_of_fat_pods_in_pages(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    /* A hundred and ten of these are ten megabytes, a hundred nine. */
    it_stub_set_fat_pods(&api, 110, 90 * 1024);

    k8s_config_for(&e, port, "");
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_pods", 110, 20000));

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    env_done(&e);
}

/* A resync is a list made while a watch is working. One that fails -- the
 * apiserver failing its lists for a while and not its watches -- is a resync
 * that did not happen, and nothing more: the watch is taken up again from
 * where it was and the next resync is tried after a backoff. Backing off with
 * no watch at all would leave the cache as it was at the last good list for
 * as long as the lists keep failing, with every change in the meantime
 * delivered to nobody. */
static void scenario_k8s_a_failed_resync_keeps_the_watch(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, POD_LIST("checkout"));
    it_stub_set_watch(&api, ""); /* accept the watch, then hang up */

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    k8s_config_for(&e, port, "");
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 10000));
    for (int waited = 0; waited < 10000 && it_stub_watches(&api) < 1; waited += 50)
        it_sleep_ms(50);

    /* The lists fail from here on; a resync comes within the second. */
    it_stub_refuse_lists(&api, 500);
    CHECK(it_wait_metric(e.port, "logagent_k8s_errors_total", 1, 8000));

    /* A change, which only a watch can bring now. */
    it_stub_set_watch(&api, "{\"type\":\"MODIFIED\",\"object\":{\"metadata\":{\"uid\":\"" UID_A
                            "\",\"namespace\":\"prod\",\"name\":\"api-0\","
                            "\"resourceVersion\":\"2\",\"labels\":{\"app\":\"payments\"}}}}\n");
    CHECK(it_wait_metric(e.port, "logagent_k8s_events_total", 1, 8000));

    write_lines(log, 1, "after the relabel");
    if (expect_lines(&e, 1, 8000)) {
        it_lines l   = it_read_lines(e.out);
        char    *app = it_json_str(l.line[0], "app");
        CHECK_STR(app ? app : "", "payments");
        free(app);
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* Which label names the application is configuration, because the convention
 * is not universal: the recommended label set spells it differently. */
static void scenario_k8s_custom_app_label(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                     "\"items\":[{\"metadata\":{\"uid\":\"" UID_A
                     "\",\"namespace\":\"prod\",\"name\":\"api-0\",\"resourceVersion\":\"1\","
                     "\"labels\":{\"app\":\"wrong\","
                     "\"app.kubernetes.io/name\":\"right\"}}}]}");

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  app_label: app.kubernetes.io/name\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               /* The production grace waits two seconds for a pod list before
                * reading anything. These cases either have a stub that answers
                * at once or one that never will, so there is nothing to wait
                * for. */
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    write_lines(log, 1, "labelled the other way");

    if (expect_lines(&e, 1, 8000)) {
        it_lines l   = it_read_lines(e.out);
        char    *app = it_json_str(l.line[0], "app");
        CHECK_STR(app ? app : "", "right");
        free(app);
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}


/* No "app" label anywhere on the pod, and no app_label setting either: the
 * default list has to reach past the first name and find the one this pod
 * actually carries. Before the fallbacks, a pod following the recommended
 * label set had no application name at all -- not on its records, not on its
 * metrics -- and nothing said so.
 */
static void scenario_k8s_app_label_fallback(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    /* Two pods: one on the recommended labels, one on kube-system's older
     * convention. Neither carries "app", and both have to be named. */
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                     "\"items\":[{\"metadata\":{\"uid\":\"" UID_A
                     "\",\"namespace\":\"prod\",\"name\":\"api-0\",\"resourceVersion\":\"1\","
                     "\"labels\":{\"app.kubernetes.io/name\":\"recommended\"}}},"
                     "{\"metadata\":{\"uid\":\"" UID_B
                     "\",\"namespace\":\"prod\",\"name\":\"dns-0\",\"resourceVersion\":\"1\","
                     "\"labels\":{\"k8s-app\":\"kube-dns\"}}}]}");

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *a = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *b = it_make_container_dir(e.root, "prod", "dns-0", UID_B, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               /* Deliberately no app_label: the default list is under test. */
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    write_lines(a, 1, "from the recommended one");
    write_lines(b, 1, "from the old one");

    if (expect_lines(&e, 2, 8000)) {
        it_lines l    = it_read_lines(e.out);
        bool     seen_recommended = false, seen_old = false;
        for (size_t i = 0; i < l.count; i++) {
            char *app = it_json_str(l.line[i], "app");
            if (app && strcmp(app, "recommended") == 0)
                seen_recommended = true;
            if (app && strcmp(app, "kube-dns") == 0)
                seen_old = true;
            free(app);
        }
        CHECK(seen_recommended);
        CHECK(seen_old);
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(a);
    free(b);
    env_done(&e);
}

/* A pod carrying "app" as well must still be named by it: the fallbacks are a
 * fallback, and reordering what a cluster already resolves to would rename
 * every workload in it. */
static void scenario_k8s_app_label_first_wins(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                     "\"items\":[{\"metadata\":{\"uid\":\"" UID_A
                     "\",\"namespace\":\"prod\",\"name\":\"api-0\",\"resourceVersion\":\"1\","
                     "\"labels\":{\"app\":\"first\","
                     "\"app.kubernetes.io/name\":\"second\"}}}]}");

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    write_lines(log, 1, "carries both");

    if (expect_lines(&e, 1, 8000)) {
        it_lines l   = it_read_lines(e.out);
        char    *app = it_json_str(l.line[0], "app");
        CHECK_STR(app ? app : "", "first");
        free(app);
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}


/* A static pod: the kubelet names its log directory after the hash of the
 * manifest it was created from, and the apiserver gives the mirror pod a UID
 * of its own. The two never match.
 *
 * That is every pod in a node's control plane -- etcd, the apiserver, the
 * scheduler, the controller manager -- so a cache that can only be asked by
 * UID silently knows nothing about any of them: no labels, no annotations, no
 * application name, and nothing for a filter or a route to match on. Found by
 * looking at what a real cluster resolved to, where four control-plane pods
 * were shipping as app="unknown".
 */
/* ------------------------------------------------------ control plane -- */

/* The same pod as POD_LIST, plus the two fields the fan-out needs: which node
 * it is on, and its address. Both processes here live on the loopback, so the
 * subscribing agent's peer address is 127.0.0.1 -- and the pod that claims
 * that address is what tells the control plane which node the subscriber is.
 * That is the mechanism under test as much as the labels are: an agent does
 * not get to say which node's pods it would like. */
#define CP_POD_LIST(app_value)                                                                     \
    "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},\"items\":[{"                  \
    "\"metadata\":{\"uid\":\"" UID_A "\",\"namespace\":\"prod\",\"name\":\"api-0\","               \
    "\"resourceVersion\":\"7\",\"labels\":{\"app\":\"" app_value "\",\"tier\":\"backend\"},"       \
    "\"annotations\":{\"logagent.dev/note\":\"hello\"}},"                                          \
    "\"spec\":{\"nodeName\":\"test-node\"},\"status\":{\"podIP\":\"127.0.0.1\"}}]}"

/* Starts a logagent in --control-plane mode against the stub apiserver.
 * Returns the port its fan-out listens on. */
/* A control plane whose agents subscribe on `fan`: two of them started in
 * turn on the same port are two replicas behind one Service. */
static int cp_start_at(env *e, it_proc *proc, int api_port, int *telemetry_port,
                       const char *cp_extra, int fan)
{
    char token[PATH_MAX];
    write_token(e, token, sizeof(token));

    int tel = next_port();

    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/cp.yaml", e->root);
    FILE *f = fopen(path, "we");
    CHECK(f != nullptr);
    if (!f)
        return -1;
    /* Sinks and routes are ignored in this mode -- it never reads a log -- but
     * they are still bound and validated, which is deliberate: one ConfigMap
     * serves both roles, so a typo should fail on the Deployment too. */
    fprintf(f,
            "enrich:\n"
            "  kubernetes:\n"
            "    enabled: true\n"
            "    plaintext: true\n"
            "    endpoint: \"127.0.0.1:%d\"\n"
            "    token_file: \"%s\"\n"
            "    resync: 1s\n"
            "control_plane:\n"
            "  listen: \"127.0.0.1:%d\"\n"
            "  keepalive: 1s\n"
            "%s"
            "sinks:\n"
            "  - { name: out, type: stdout, path: \"%s/cp-out.ndjson\" }\n"
            "routes:\n"
            "  - { match: {}, sinks: [out] }\n"
            "shutdown: { drain_timeout: 200ms }\n",
            api_port, token, fan, cp_extra, e->root);
    fclose(f);

    char addr[64];
    snprintf(addr, sizeof(addr), "127.0.0.1:%d", tel);

    char *const argv[] = {
        (char *)g_binary, (char *)"--control-plane", (char *)"-c", path,
        (char *)"-a",     addr,                      (char *)"-l", (char *)"warn",
        nullptr,
    };
    if (it_spawn(proc, argv, e->errlog) != 0) {
        test_failf(__FILE__, __LINE__, "cannot start the control plane");
        return -1;
    }
    if (!it_wait_port(tel, 5000)) {
        test_failf(__FILE__, __LINE__, "control plane did not come up");
        return -1;
    }
    if (!it_port_is_pids(tel, proc->pid)) {
        test_failf(__FILE__, __LINE__, "port %d answers, but not from this control plane", tel);
        return -1;
    }
    *telemetry_port = tel;
    return fan;
}

static int cp_start(env *e, it_proc *proc, int api_port, int *telemetry_port,
                    const char *cp_extra)
{
    return cp_start_at(e, proc, api_port, telemetry_port, cp_extra, next_port());
}

/* Pods fat enough that a page of a hundred is more than a response may be:
 * two megabytes, for the control plane's paginated list. The page is halved
 * until it fits, and the whole cluster is listed -- where asking for the same
 * page again would be a list that fails, the same way, for ever. */
static void scenario_cp_lists_fat_pods_in_smaller_pages(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, api_port, dir, 200, IT_STUB_APISERVER));
    /* A hundred of these are three megabytes; fifty are one and a half. */
    it_stub_set_fat_pods(&api, 130, 30 * 1024);

    it_proc cp  = { 0 };
    int     tel = 0;
    if (cp_start(&e, &cp, api_port, &tel, "") < 0) {
        it_stub_stop(&api);
        env_done(&e);
        return;
    }
    CHECK(it_wait_metric(tel, "logagent_cp_pods", 130, 15000));

    it_kill(&cp);
    it_stub_stop(&api);
    env_done(&e);
}

#define CP_PAGE(rv, cont, uid, name, label)                                                     \
    "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"" rv "\"" cont "},\"items\":[{"     \
    "\"metadata\":{\"uid\":\"" uid "\",\"namespace\":\"prod\",\"name\":\"" name "\","             \
    "\"resourceVersion\":\"90\",\"labels\":{\"app\":\"" label "\"}},"                             \
    "\"spec\":{\"nodeName\":\"node-a\"},\"status\":{\"podIP\":\"10.0.0." name "\"}}]}"

/* A resync whose first page is answered and whose second is not. The first
 * page moved the version the client holds to the snapshot it came from, and
 * resuming the watch from there would skip whatever changed between where
 * the watch stood and that snapshot -- for the pods on the page that never
 * arrived, nothing would ever bring it. The watch is resumed from where it
 * was when the resync began, and the change comes. */
static void scenario_cp_a_resync_failing_part_way_resumes_the_watch_where_it_was(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, api_port, dir, 200, IT_STUB_APISERVER));
    it_stub_watch_by_version(&api);
    it_stub_set_pods(&api, CP_PAGE("100", ",\"continue\":\"t1\"", UID_A, "1", "first"));
    it_stub_set_pods_next(&api, CP_PAGE("100", "", UID_B, "2", "second"));
    it_stub_set_watch(&api, "");

    it_proc cp  = { 0 };
    int     tel = 0;
    if (cp_start(&e, &cp, api_port, &tel, "") < 0) {
        it_stub_stop(&api);
        env_done(&e);
        return;
    }
    CHECK(it_wait_metric(tel, "logagent_cp_pods", 2, 8000));

    /* From now on the first page is a newer snapshot and the second fails. */
    it_stub_set_pods(&api, CP_PAGE("110", ",\"continue\":\"t1\"", UID_A, "1", "first"));
    it_stub_refuse_continued_lists(&api, 500);
    CHECK(it_wait_metric(tel, "logagent_k8s_errors_total", 1, 8000));

    /* A change between the two versions, to the pod on the second page. */
    it_stub_set_watch(&api, "{\"type\":\"MODIFIED\",\"object\":{\"metadata\":{\"uid\":\"" UID_B
                            "\",\"namespace\":\"prod\",\"name\":\"2\",\"resourceVersion\":\"105\","
                            "\"labels\":{\"app\":\"changed\"}},\"spec\":{\"nodeName\":\"node-a\"},"
                            "\"status\":{\"podIP\":\"10.0.0.2\"}}}\n");
    CHECK(it_wait_metric(tel, "logagent_k8s_events_total", 1, 8000));

    it_kill(&cp);
    it_stub_stop(&api);
    env_done(&e);
}

/* An agent that never speaks to the apiserver at all, fed by a control plane
 * that does. The label has to arrive by the same route and mean the same
 * thing, or the whole point of the split is lost. */

/* ------------------------------------------------- overrides and the page -- */

/* Two pods on the node, so a rule that names one has something to not match. */
#define CP_TWO_PODS                                                                                \
    "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"9\"},\"items\":["                     \
    "{\"metadata\":{\"uid\":\"" UID_A "\",\"namespace\":\"prod\",\"name\":\"api-0\","                \
    "\"resourceVersion\":\"9\",\"labels\":{\"app\":\"checkout\"}},"                                 \
    "\"spec\":{\"nodeName\":\"test-node\"},\"status\":{\"podIP\":\"127.0.0.1\"}},"                   \
    "{\"metadata\":{\"uid\":\"" UID_B "\",\"namespace\":\"prod\",\"name\":\"noisy-0\","              \
    "\"resourceVersion\":\"9\",\"labels\":{\"app\":\"noisy\"}},"                                    \
    "\"spec\":{\"nodeName\":\"test-node\"},\"status\":{\"podIP\":\"127.0.0.2\"}}]}"

/* Brings up a stub apiserver and a control plane with an override store and a
 * web interface, then an agent subscribed to it. Returns the UI's port, or -1.
 */
typedef struct {
    it_stub api;
    it_proc cp;
    int     api_port;
    int     tel;
    int     fan;
    int     ui;
    /* More of control_plane.ui, set before the start: lines indented four. */
    const char *ui_extra;
} cp_env;

static bool cp_env_start_full(env *e, cp_env *ce, const char *seed_overrides, const char *poll,
                              const char *seed_logconfigs)
{
    char dir[PATH_MAX];

    ce->api_port = next_port();
    snprintf(dir, sizeof(dir), "%s/apistub", e->root);
    CHECK(it_mkdirs(dir) == 0);
    if (!it_stub_start_mode(&ce->api, ce->api_port, dir, 200, IT_STUB_APISERVER))
        return false;
    it_stub_set_pods(&ce->api, CP_TWO_PODS);
    it_stub_set_configmap(&ce->api, seed_overrides);
    if (seed_logconfigs)
        it_stub_set_logconfigs(&ce->api, seed_logconfigs);

    ce->ui = next_port();
    char extra[1024];
    snprintf(extra, sizeof(extra),
             "  ui:\n"
             "    listen: \"127.0.0.1:%d\"\n"
             "%s"
             "  overrides:\n"
             "    configmap: logagent-overrides\n"
             "    key: overrides.yaml\n"
             "    poll: %s\n"
             /* A fast relist when LogConfigs are in play, because the stub's
              * watch stream ends immediately and a changed LIST is the only
              * way a scenario changes the resources mid-run. */
             "%s",
             ce->ui, ce->ui_extra ? ce->ui_extra : "", poll,
             seed_logconfigs ? "  logconfigs:\n    resync: 1s\n" : "");

    setenv("POD_NAMESPACE", "logagent-ns", 1);
    ce->fan = cp_start(e, &ce->cp, ce->api_port, &ce->tel, extra);
    if (ce->fan < 0) {
        it_stub_stop(&ce->api);
        return false;
    }
    if (!it_wait_port(ce->ui, 5000)) {
        test_failf(__FILE__, __LINE__, "the web interface did not come up");
        return false;
    }
    if (!it_port_is_pids(ce->ui, ce->cp.pid)) {
        test_failf(__FILE__, __LINE__, "port %d answers, but not from this control plane", ce->ui);
        return false;
    }
    /* The page's port listens from the start and the pod list is one read of
     * three: neither says the override document is in. /readyz does -- the
     * pod list and both documents -- and a scenario that asks the page what
     * the rules are before then is told, truthfully, that there are none. */
    if (!it_wait_ready(ce->tel, 8000)) {
        test_failf(__FILE__, __LINE__, "the control plane did not become ready");
        return false;
    }
    return it_wait_metric(ce->tel, "logagent_k8s_lists_total", 1, 8000);
}

static bool cp_env_start(env *e, cp_env *ce, const char *seed_overrides, const char *poll)
{
    return cp_env_start_full(e, ce, seed_overrides, poll, nullptr);
}

static void cp_env_stop(cp_env *ce)
{
    it_kill(&ce->cp);
    it_stub_stop(&ce->api);
    unsetenv("POD_NAMESPACE");
}

/* A token file with something after its first line -- a second token, a
 * comment somebody added by hand. The first line is the token, for every
 * client of the apiserver: the override store took the whole file, carried
 * the line break into its Authorization header, had every request refused
 * by the HTTP client before it was sent, and kept the control plane out of
 * readiness for ever without a line in the log. */
static void scenario_cp_reads_the_first_line_of_its_token(void)
{
    env e;
    env_init(&e);
    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce, "overrides: []\n", "1s")) {
        env_done(&e);
        return;
    }
    char token[PATH_MAX];
    snprintf(token, sizeof(token), "%s/sa-token", e.root);
    CHECK(it_write_file(token, "test-token\nan afterthought\n") == 0);

    unsigned long long reads  = metric_now(ce.tel, "logagent_cp_override_reads_total");
    unsigned long long errors = metric_now(ce.tel, "logagent_cp_override_errors_total");
    CHECK(it_wait_metric(ce.tel, "logagent_cp_override_reads_total", reads + 2, 8000));
    CHECK_U64(metric_now(ce.tel, "logagent_cp_override_errors_total"), errors);
    CHECK(it_wait_ready(ce.tel, 2000));

    /* And a token that cannot be used is said in the log, once for the
     * spell of it however many polls it lasts. (Its end is said too, at
     * info, which is below what this control plane logs.) */
    CHECK(it_write_file(token, "\n") == 0);
    CHECK(it_wait_metric(ce.tel, "logagent_cp_override_errors_total", errors + 3, 8000));
    CHECK(it_write_file(token, "test-token\n") == 0);
    reads = metric_now(ce.tel, "logagent_cp_override_reads_total");
    CHECK(it_wait_metric(ce.tel, "logagent_cp_override_reads_total", reads + 1, 8000));
    char *log = it_read_file(e.errlog);
    CHECK(log != nullptr);
    if (log) {
        CHECK_U64(times_in(log, "overrides: cannot read the service-account token"), 1);
        free(log);
    }

    cp_env_stop(&ce);
    env_done(&e);
}

/* The agent for these: subscribed, two containers, everything to one sink. */
static void cp_agent_config(env *e, int fan)
{
    env_config(e,
               "input:\n"
               "  start_position: beginning\n"
               "  # Off: these cases are about an override reaching the agent and\n"
               "  # deciding routing, which is only observable while the file is read.\n"
               "  skip_unrouted: false\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    source: control_plane\n"
               "    startup_grace: 2s\n"
               "    control_plane:\n"
               "      endpoint: \"127.0.0.1:%d\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               fan, e->out);
}

/* A rule in the ConfigMap before anything started reaches the agent with its
 * first snapshot, and decides where records go from the first line. */
static void scenario_override_from_the_configmap(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {pod: noisy-0}\n"
                      "    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }

    char *keep = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *drop = it_make_container_dir(e.root, "prod", "noisy-0", UID_B, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_cp_client_synced", 1, 8000));
    /* The rule arrived with the subscription, before any file was read. */
    CHECK(it_wait_metric(e.port, "logagent_overlay_rules", 1, 8000));

    write_lines(keep, 2, "kept by the configured route");
    write_lines(drop, 2, "dropped by the override");

    if (expect_lines(&e, 2, 8000)) {
        it_wait_settled(e.out, 400, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        CHECK(has_message(&l, "kept by the configured route"));
        CHECK(!has_message(&l, "dropped by the override"));
        it_free_lines(&l);
    }

    /* And it is visible as an override having done something, rather than as a
     * rule that is merely present. */
    unsigned long long matched = 0;
    CHECK(it_metric(e.port, "logagent_overlay_matched_total", &matched));
    CHECK(matched >= 2);

    env_stop(&e);
    unsetenv("NODE_NAME");
    cp_env_stop(&ce);
    free(keep);
    free(drop);
    env_done(&e);
}

/* A route that reads the record's content: everything whose message matches
 * the glob is dropped, and everything else from the very same file ships. */
static void scenario_route_by_message(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {message: \"*heartbeat*\"}\n"
                      "    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }

    char *f = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_cp_client_synced", 1, 8000));
    CHECK(it_wait_metric(e.port, "logagent_overlay_rules", 1, 8000));

    write_lines(f, 2, "order accepted by the api");
    write_lines(f, 2, "heartbeat from the balancer");
    write_lines(f, 1, "and a trailing heartbeat, dropped too");

    if (expect_lines(&e, 2, 8000)) {
        it_wait_settled(e.out, 400, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        CHECK(has_message(&l, "order accepted by the api"));
        CHECK(!has_message(&l, "heartbeat from the balancer"));
        it_free_lines(&l);
    }

    unsigned long long matched = 0;
    CHECK(it_metric(e.port, "logagent_overlay_matched_total", &matched));
    CHECK(matched >= 3);

    env_stop(&e);
    unsetenv("NODE_NAME");
    cp_env_stop(&ce);
    free(f);
    env_done(&e);
}

/* Saving through the page writes the ConfigMap and pushes it to the agents
 * already connected -- which is the whole feature in one scenario. */
static void scenario_override_saved_through_the_page(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce, nullptr, "1s")) {
        env_done(&e);
        return;
    }

    char *keep = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *drop = it_make_container_dir(e.root, "prod", "noisy-0", UID_B, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_cp_client_synced", 1, 8000));

    /* Nothing overridden yet: both containers ship. */
    write_lines(keep, 1, "before the change");
    write_lines(drop, 1, "before the change too");
    CHECK(expect_lines(&e, 2, 8000));

    /* The ConfigMap does not exist yet, so this is the create path as well. */
    int   status = 0;
    char *resp   = it_http_send(ce.ui, "PUT", "/api/overrides",
                                "overrides:\n"
                                "  - match: {pod: noisy-0}\n"
                                "    action: drop\n",
                                &status);
    CHECK_U64(status, 200);
    free(resp);

    /* Stored. The page's view and the cluster's state are the same object. */
    char held[4096] = { 0 };
    it_stub_configmap(&ce.api, held, sizeof(held));
    CHECK(strstr(held, "noisy-0") != nullptr);

    /* And pushed, without the agent reconnecting. */
    CHECK(it_wait_metric(e.port, "logagent_overlay_rules", 1, 8000));

    write_lines(keep, 1, "after the change");
    write_lines(drop, 1, "after the change too");
    CHECK(expect_lines(&e, 3, 8000));
    it_wait_settled(e.out, 400, 2000);
    it_lines l = it_read_lines(e.out);
    CHECK(has_message(&l, "after the change"));
    CHECK(!has_message(&l, "after the change too"));
    it_free_lines(&l);

    env_stop(&e);
    unsetenv("NODE_NAME");
    cp_env_stop(&ce);
    free(keep);
    free(drop);
    env_done(&e);
}

/* A save changes the one key and leaves the rest of the ConfigMap alone.
 * The object is the operator's: a chart puts its ownership labels on it,
 * another key can live beside this one, and a save that replaced the object
 * with one rebuilt from a name and a key would delete all of it. So an
 * existing object is patched -- with its version, so that a second editor
 * is still refused. */
static void scenario_override_save_patches_the_configmap(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {pod: noisy-0}\n"
                      "    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }

    int   status = 0;
    char *resp   = it_http_send(ce.ui, "PUT", "/api/overrides",
                                "overrides:\n"
                                "  - match: {pod: api-0}\n"
                                "    action: drop\n",
                                &status);
    CHECK_U64(status, 200);
    free(resp);

    char held[4096] = { 0 };
    it_stub_configmap(&ce.api, held, sizeof(held));
    CHECK(strstr(held, "api-0") != nullptr);
    CHECK(!it_stub_configmap_replaced(&ce.api));

    cp_env_stop(&ce);
    env_done(&e);
}

/* The store reads the ConfigMap on its own schedule, and a save that arrives
 * while one of those reads is in flight is the operator's save all the same:
 * it waits for the read and goes out after it. The window is a millisecond
 * against a healthy apiserver and most of the poll against a slow one --
 * which is the day somebody wants an override in a hurry, and "try again" is
 * the wrong thing to tell them. */
static void scenario_override_save_waits_for_the_stores_read(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {pod: api-0}\n"
                      "    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }

    /* From here every poll's read takes most of a second to be answered. The
     * count moving says one has just arrived at the apiserver, so the store
     * is waiting for it now and for a good while yet. */
    it_stub_configmap_read_pause(&ce.api, 700);
    unsigned before  = it_stub_configmap_reads(&ce.api);
    bool     reading = false;
    for (int i = 0; i < 500 && !reading; i++) {
        reading = it_stub_configmap_reads(&ce.api) > before;
        if (!reading)
            it_sleep_ms(10);
    }
    CHECK(reading);

    int   status = 0;
    char *resp   = it_http_send(ce.ui, "PUT", "/api/overrides",
                                "overrides:\n"
                                "  - match: {pod: noisy-0}\n"
                                "    action: drop\n",
                                &status);
    CHECK_U64(status, 200);
    free(resp);

    char held[4096] = { 0 };
    it_stub_configmap(&ce.api, held, sizeof(held));
    CHECK(strstr(held, "noisy-0") != nullptr);

    /* And it was a patch against the version that read brought back, not a
     * blind one: the page shows what was saved. */
    it_stub_configmap_read_pause(&ce.api, 0);
    char *body = it_http_get(ce.ui, "/api/state");
    CHECK(body != nullptr);
    if (body) {
        CHECK(strstr(body, "noisy-0") != nullptr);
        free(body);
    }

    cp_env_stop(&ce);
    env_done(&e);
}

/* The override document's version as the page is given it. */
static bool overrides_version(int ui, char *out, size_t cap)
{
    char *body = it_http_get(ui, "/api/state");
    bool  ok   = false;
    if (body) {
        const char *o = strstr(body, "\"overrides\":{");
        const char *v = o ? strstr(o, "\"resourceVersion\":\"") : nullptr;
        if (v) {
            v += strlen("\"resourceVersion\":\"");
            const char *end = strchr(v, '"');
            if (end && (size_t)(end - v) < cap) {
                memcpy(out, v, (size_t)(end - v));
                out[end - v] = '\0';
                ok           = true;
            }
        }
        free(body);
    }
    return ok;
}

/* A save the way the page makes one: with the version its editor was filled
 * from, in If-Match. `if_match` is the header's whole value. Caller frees. */
static char *save_if_match(int ui, const char *if_match, const char *doc, int *status)
{
    char req[2048];
    int  n = snprintf(req, sizeof(req),
                      "PUT /api/overrides HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
                      "Content-Type: application/yaml\r\nIf-Match: %s\r\nContent-Length: %zu\r\n\r\n%s",
                      if_match, strlen(doc), doc);
    return it_http_raw(ui, req, (size_t)n, status);
}

/* Two people with the page open. The second one's edit was begun on a
 * document the first has since replaced, and by the time it is saved the
 * store's poll has taken the replacement on -- so the store, asked to write,
 * holds the current version and the apiserver has nothing to object to. Only
 * the version the page names says the edit was made without the other one in
 * view, and a save that names a version no longer held is refused. */
static void scenario_override_save_names_the_version_it_edited(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {pod: api-0}\n"
                      "    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }

    /* What an open page holds. */
    char first[32] = { 0 };
    CHECK(overrides_version(ce.ui, first, sizeof(first)));
    CHECK(first[0] != '\0');

    /* Somebody else changes the object, and the poll takes it on. */
    it_stub_set_configmap(&ce.api, "overrides:\n"
                                   "  - match: {pod: noisy-0}\n"
                                   "    action: drop\n");
    char now[32]  = { 0 };
    bool moved    = false;
    for (int i = 0; i < 80 && !moved; i++) {
        moved = overrides_version(ce.ui, now, sizeof(now)) && strcmp(now, first) != 0;
        if (!moved)
            it_sleep_ms(100);
    }
    CHECK(moved);

    /* The open page saves what it had been editing all along. */
    char quoted[40];
    snprintf(quoted, sizeof(quoted), "\"%s\"", first);
    int   status = 0;
    char *resp   = save_if_match(ce.ui, quoted,
                                 "overrides:\n"
                                 "  - match: {namespace: prod}\n"
                                 "    action: drop\n",
                                 &status);
    CHECK_U64(status, 409);
    CHECK(resp && strstr(resp, "somebody else changed the overrides first") != nullptr);
    free(resp);
    char held[4096] = { 0 };
    it_stub_configmap(&ce.api, held, sizeof(held));
    CHECK(strstr(held, "noisy-0") != nullptr);
    CHECK(strstr(held, "namespace: prod") == nullptr);

    /* Reloaded, the same edit is an edit of the current document, and the
     * answer says which version it produced -- the one the next save names. */
    snprintf(quoted, sizeof(quoted), "\"%s\"", now);
    resp = save_if_match(ce.ui, quoted,
                         "overrides:\n"
                         "  - match: {namespace: prod}\n"
                         "    action: drop\n",
                         &status);
    CHECK_U64(status, 200);
    char after[32] = { 0 };
    CHECK(overrides_version(ce.ui, after, sizeof(after)));
    CHECK(strcmp(after, now) != 0);
    char expect[64];
    snprintf(expect, sizeof(expect), "\"resourceVersion\":\"%s\"", after);
    CHECK(resp && strstr(resp, expect) != nullptr);
    free(resp);
    memset(held, 0, sizeof(held));
    it_stub_configmap(&ce.api, held, sizeof(held));
    CHECK(strstr(held, "namespace: prod") != nullptr);

    /* A version outside quotes is not something the page sends, and is not
     * guessed at: a save that was meant to be conditional must not go through
     * as an unconditional one. */
    resp = save_if_match(ce.ui, after, "overrides: []\n", &status);
    CHECK_U64(status, 400);
    free(resp);
    /* And a version no object could carry is simply not the one held. */
    resp = save_if_match(ce.ui, "\"0123456789012345678901234567890123456789\"", "overrides: []\n",
                         &status);
    CHECK_U64(status, 409);
    free(resp);
    memset(held, 0, sizeof(held));
    it_stub_configmap(&ce.api, held, sizeof(held));
    CHECK(strstr(held, "namespace: prod") != nullptr);

    cp_env_stop(&ce);
    env_done(&e);
}

/* A ConfigMap deleted by hand while the page holds an empty document. The
 * store learns of the deletion from its poll -- a 404 -- and has to forget
 * the version it held with the text, or every later save is a patch of an
 * object that is not there, refused with a 404, for ever. */
static void scenario_override_save_survives_a_deleted_configmap(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {pod: noisy-0}\n"
                      "    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }

    /* Clear everything: the store now holds a version and no text. */
    int   status = 0;
    char *resp   = it_http_send(ce.ui, "PUT", "/api/overrides", "", &status);
    CHECK_U64(status, 200);
    free(resp);

    /* Somebody tidies up. The next poll answers 404. */
    it_stub_set_configmap(&ce.api, nullptr);
    usleep(2500 * 1000);

    /* And the next save creates the object again rather than updating one
     * that is not there. */
    resp = it_http_send(ce.ui, "PUT", "/api/overrides",
                        "overrides:\n"
                        "  - match: {pod: noisy-0}\n"
                        "    action: drop\n",
                        &status);
    CHECK_U64(status, 200);
    free(resp);
    char held[4096] = { 0 };
    it_stub_configmap(&ce.api, held, sizeof(held));
    CHECK(strstr(held, "noisy-0") != nullptr);

    cp_env_stop(&ce);
    env_done(&e);
}

/* The header block has a cap of its own on a listener that takes bodies. A
 * peer that never sends the blank line is refused at that cap, not held for
 * the body budget's worth of header bytes until the idle deadline. */
static void scenario_ui_refuses_an_endless_header_block(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce, nullptr, "1s")) {
        env_done(&e);
        return;
    }

    static char req[16 * 1024];
    size_t n = (size_t)snprintf(req, sizeof(req), "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: ");
    memset(req + n, 'x', 9000);
    n += 9000;
    memcpy(req + n, "\r\n", 2); /* and no blank line: the headers never end */
    n += 2;

    int   status = 0;
    char *resp   = it_http_raw(ce.ui, req, n, &status);
    CHECK_U64(status, 431);
    free(resp);

    cp_env_stop(&ce);
    env_done(&e);
}

/* The listener's framing of a request that mixes line endings. The request
 * line ends at its own newline, not at the first carriage return anywhere;
 * and a bare-LF head ends at its own blank line, not at a CRLFCRLF inside the
 * body -- which would have the server wait for bytes that never come. */
static void scenario_listener_frames_mixed_line_endings(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce, nullptr, "1s")) {
        env_done(&e);
        return;
    }

    /* A bare-LF request line followed by CRLF headers. */
    const char *mixed  = "GET /healthz\nHost: 127.0.0.1\r\n\r\n";
    int         status = 0;
    char       *resp   = it_http_raw(ce.tel, mixed, strlen(mixed), &status);
    CHECK_U64(status, 200);
    free(resp);

    /* A bare-LF head whose body contains CRLFCRLF: a verdict, not a wait. */
    const char *lf = "PUT /api/overrides HTTP/1.1\nHost: 127.0.0.1\nContent-Length: 20\n\n"
                     "abcdefgh\r\n\r\nxxxxxxxx";
    status = 0;
    resp   = it_http_raw(ce.ui, lf, strlen(lf), &status);
    CHECK(status == 400 || status == 200);
    free(resp);

    cp_env_stop(&ce);
    env_done(&e);
}

/* A document that would shadow every configured route is refused before it is
 * stored, so the ConfigMap only ever holds something the fleet can run. */
static void scenario_override_refuses_a_catchall(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {pod: noisy-0}\n"
                      "    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }

    int   status = 0;
    char *resp   = it_http_send(ce.ui, "PUT", "/api/overrides",
                                "overrides:\n"
                                "  - match: {}\n"
                                "    action: drop\n",
                                &status);
    CHECK_U64(status, 400);
    CHECK(resp && strstr(resp, "shadow") != nullptr);
    free(resp);

    /* Refused means unchanged, not partly applied. */
    char held[4096] = { 0 };
    it_stub_configmap(&ce.api, held, sizeof(held));
    CHECK(strstr(held, "noisy-0") != nullptr);

    /* Nonsense is refused the same way, and says where. */
    resp = it_http_send(ce.ui, "PUT", "/api/overrides", "overrides: [oops\n", &status);
    CHECK_U64(status, 400);
    free(resp);

    /* Checking is the same verdict without the write. */
    resp = it_http_send(ce.ui, "POST", "/api/validate",
                        "overrides:\n"
                        "  - match: {namespace: prod}\n"
                        "    action: drop\n",
                        &status);
    CHECK_U64(status, 200);
    free(resp);

    cp_env_stop(&ce);
    env_done(&e);
}

/* Somebody else saved first. The second writer is told, rather than winning
 * silently -- two operators with the page open is the ordinary case. */
static void scenario_override_conflict_is_reported(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    /* A long poll, so the control plane keeps holding the version it read at
     * startup while the object moves underneath it. */
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {pod: noisy-0}\n"
                      "    action: drop\n",
                      "290s")) {
        env_done(&e);
        return;
    }

    /* The other writer. */
    it_stub_set_configmap(&ce.api,
                          "overrides:\n"
                          "  - match: {pod: other-0}\n"
                          "    action: drop\n");

    int   status = 0;
    char *resp   = it_http_send(ce.ui, "PUT", "/api/overrides",
                                "overrides:\n"
                                "  - match: {pod: mine-0}\n"
                                "    action: drop\n",
                                &status);
    CHECK_U64(status, 409);
    CHECK(resp && strstr(resp, "somebody else") != nullptr);
    free(resp);

    /* The other writer's document is still the one that stands. */
    char held[4096] = { 0 };
    it_stub_configmap(&ce.api, held, sizeof(held));
    CHECK(strstr(held, "other-0") != nullptr);
    CHECK(strstr(held, "mine-0") == nullptr);

    cp_env_stop(&ce);
    env_done(&e);
}

/* A write the apiserver stored and then described in a way we cannot read. The
 * object did change, so the old document is no longer what the ConfigMap
 * holds -- but it is still what this replica serves and what it has pushed to
 * every agent. Reporting that as saved would leave the operator believing the
 * fleet had been told, with nothing anywhere saying otherwise. */
static void scenario_override_write_with_an_unreadable_echo_is_not_a_save(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    /* A long poll, so nothing re-reads behind our back and settles it. */
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {pod: noisy-0}\n"
                      "    action: drop\n",
                      "290s")) {
        env_done(&e);
        return;
    }

    it_stub_configmap_echo_unreadable(&ce.api, true);

    int   status = 0;
    char *resp   = it_http_send(ce.ui, "PUT", "/api/overrides",
                                "overrides:\n"
                                "  - match: {pod: mine-0}\n"
                                "    action: drop\n",
                                &status);
    CHECK(status != 200);
    CHECK(resp && strstr(resp, "not a JSON object") != nullptr);
    free(resp);

    /* The object itself did land: the write reached the apiserver, and what
     * this replica serves is settled by reading it again -- which is why the
     * answer above is "could not confirm" and not "refused". */
    char held[4096] = { 0 };
    it_stub_configmap(&ce.api, held, sizeof(held));
    CHECK(strstr(held, "mine-0") != nullptr);

    cp_env_stop(&ce);
    env_done(&e);
}

/* A node that restarts while the control plane is unreachable comes back doing
 * what it was told to do. Reverting to the ConfigMap would turn a workload's
 * logs back on with nobody having asked for it, and nothing would report it. */
static void scenario_agent_remembers_overrides_across_a_restart(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {pod: noisy-0}\n"
                      "    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }

    char *keep = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *drop = it_make_container_dir(e.root, "prod", "noisy-0", UID_B, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_overlay_rules", 1, 8000));
    env_stop(&e);

    /* The control plane is gone before the agent comes back, so nothing can
     * tell it anything -- what it does now is what it remembered. */
    cp_env_stop(&ce);

    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_overlay_rules", 1, 8000));

    write_lines(keep, 2, "still kept");
    write_lines(drop, 2, "still dropped");
    if (expect_lines(&e, 2, 8000)) {
        it_wait_settled(e.out, 400, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "still kept"));
        CHECK(!has_message(&l, "still dropped"));
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(keep);
    free(drop);
    env_done(&e);
}

/* An override document remembered as the text alone, with no version beside
 * it, is recalled as it always was: what the agent applies at startup is the
 * rules, and the first document from the control plane replaces them. */
static void scenario_agent_recalls_overrides_remembered_without_a_version(void)
{
    env e;
    env_init(&e);

    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s.overrides", e.positions);
    static const char doc[] = "overrides:\n"
                              "  - match: {pod: noisy-0}\n"
                              "    action: drop\n";
    CHECK(it_write_file(path, doc) == 0);

    /* No control plane answers: what the agent runs is what it recalled. */
    cp_agent_config(&e, next_port());
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_overlay_rules", 1, 8000));

    env_stop(&e);
    unsetenv("NODE_NAME");
    env_done(&e);
}

/* A document this agent cannot apply must leave the rules it is running alone.
 * Dropping them would start shipping what an operator said not to, on the
 * strength of a message the agent could not read. */
static void scenario_agent_keeps_rules_it_can_still_run(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {pod: noisy-0}\n"
                      "    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }

    char *keep = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *drop = it_make_container_dir(e.root, "prod", "noisy-0", UID_B, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_overlay_rules", 1, 8000));

    /* The page refuses a sink no agent has -- it knows what they reported. */
    int   status = 0;
    char *resp   = it_http_send(ce.ui, "PUT", "/api/overrides",
                                "overrides:\n"
                                "  - match: {pod: api-0}\n"
                                "    sinks: [nowhere]\n",
                                &status);
    CHECK_U64(status, 400);
    CHECK(resp && strstr(resp, "not configured") != nullptr);
    free(resp);

    /* So the document that reaches a node and cannot be run there arrives the
     * other way: somebody edits the ConfigMap directly. Nothing validates that
     * against the fleet, which is exactly why the agent has to have an answer
     * for it. */
    it_stub_set_configmap(&ce.api,
                          "overrides:\n"
                          "  - match: {pod: api-0}\n"
                          "    sinks: [nowhere]\n");

    CHECK(it_wait_metric(e.port, "logagent_overlay_errors_total", 1, 8000));

    /* The previous rule is still the one in force. */
    unsigned long long rules = 0;
    CHECK(it_metric(e.port, "logagent_overlay_rules", &rules));
    CHECK_U64(rules, 1);

    write_lines(keep, 2, "kept as before");
    write_lines(drop, 2, "dropped as before");
    if (expect_lines(&e, 2, 8000)) {
        it_wait_settled(e.out, 400, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "kept as before"));
        CHECK(!has_message(&l, "dropped as before"));
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    cp_env_stop(&ce);
    free(keep);
    free(drop);
    env_done(&e);
}

/* Clearing the overrides has to reach the fleet as surely as setting them, and
 * an empty document is how it is said. */
static void scenario_override_can_be_cleared(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {pod: noisy-0}\n"
                      "    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }

    char *drop = it_make_container_dir(e.root, "prod", "noisy-0", UID_B, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_overlay_rules", 1, 8000));

    write_lines(drop, 1, "dropped while the rule stands");
    /* Dropped before the rule goes, and seen to be: a record is routed by
     * the rules in force when it is read, and a line written under the rule
     * and read after the clear is shipped, as it should be. */
    CHECK(it_wait_metric(e.port, "logagent_records_dropped_total{reason=\"routing_rule\"}", 1,
                         8000));

    int   status = 0;
    char *resp   = it_http_send(ce.ui, "PUT", "/api/overrides", "", &status);
    CHECK_U64(status, 200);
    free(resp);

    /* Back to zero rules, pushed to the agent that is already connected. */
    CHECK(it_wait_metric(e.port, "logagent_cp_client_synced", 1, 8000));
    unsigned long long rules = 1;
    for (int i = 0; i < 80; i++) {
        if (it_metric(e.port, "logagent_overlay_rules", &rules) && rules == 0)
            break;
        it_sleep_ms(100);
    }
    CHECK_U64(rules, 0);

    write_lines(drop, 1, "shipped once the rule is gone");
    if (expect_lines(&e, 1, 8000)) {
        it_wait_settled(e.out, 400, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "shipped once the rule is gone"));
        CHECK(!has_message(&l, "dropped while the rule stands"));
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    cp_env_stop(&ce);
    free(drop);
    env_done(&e);
}

/* A Content-Length that cannot be trusted must not be read as "there is no
 * body". An empty override document is a legitimate one that means "clear
 * every rule", so treating a malformed request as an empty one is how a header
 * nobody parsed correctly turns into the fleet's logging changing. */
static void scenario_override_refuses_a_bad_length(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {pod: noisy-0}\n"
                      "    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }

    static const char DOUBLED[] =
        "PUT /api/overrides HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Content-Length: 0\r\n"
        "Content-Length: 34\r\n"
        "\r\n"
        "overrides:\n  - match: {}\n    x: 1\n";

    int   status = 0;
    char *resp   = it_http_raw(ce.ui, DOUBLED, sizeof(DOUBLED) - 1, &status);
    CHECK_U64(status, 400);
    free(resp);

    /* A non-numeric one is the same answer. */
    static const char JUNK[] =
        "PUT /api/overrides HTTP/1.1\r\nHost: h\r\nContent-Length: 12x\r\n\r\n";
    resp = it_http_raw(ce.ui, JUNK, sizeof(JUNK) - 1, &status);
    CHECK_U64(status, 400);
    free(resp);

    /* No length at all on a body-carrying method: 411, not "saved nothing".
     * A body read as absent would be an empty document, and an empty document
     * clears every rule. */
    static const char NOLEN[] = "PUT /api/overrides HTTP/1.1\r\nHost: h\r\n\r\n";
    resp = it_http_raw(ce.ui, NOLEN, sizeof(NOLEN) - 1, &status);
    CHECK_U64(status, 411);
    free(resp);

    /* A chunked body would be read the same way; refused instead. */
    static const char CHUNKED[] =
        "PUT /api/overrides HTTP/1.1\r\n"
        "Host: h\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "0\r\n\r\n";
    resp = it_http_raw(ce.ui, CHUNKED, sizeof(CHUNKED) - 1, &status);
    CHECK_U64(status, 400);
    free(resp);

    /* Refused means the rule that was there is still there. */
    char held[4096] = { 0 };
    it_stub_configmap(&ce.api, held, sizeof(held));
    CHECK(strstr(held, "noisy-0") != nullptr);

    cp_env_stop(&ce);
    env_done(&e);
}


/* The same override rule at two priorities, against a configured table with
 * something in front of it. Nothing else about the run changes, so the only
 * thing that can explain the difference is where the rule was placed.
 *
 *   configured 100:  pod api-0        -> out
 *   configured 200:  everything       -> out
 *
 * An override that drops namespace `prod` sits either in front of both (0) or
 * between them (150). At 150 the first configured rule still claims api-0 and
 * only the other pod is dropped, which is the whole point of being able to say
 * where a rule goes.
 */
static void scenario_override_priority_places_the_rule(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce, nullptr, "1s")) {
        env_done(&e);
        return;
    }

    char *keep = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *drop = it_make_container_dir(e.root, "prod", "noisy-0", UID_B, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    source: control_plane\n"
               "    startup_grace: 2s\n"
               "    control_plane:\n"
               "      endpoint: \"127.0.0.1:%d\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {pod: api-0}, sinks: [out] }\n"
               "  - { match: {}, sinks: [out] }\n",
               ce.fan, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_cp_client_synced", 1, 8000));

    /* Between the two configured rules. */
    int   status = 0;
    char *resp   = it_http_send(ce.ui, "PUT", "/api/overrides",
                                "overrides:\n"
                                "  - match: {namespace: prod}\n"
                                "    priority: 150\n"
                                "    action: drop\n",
                                &status);
    CHECK_U64(status, 200);
    free(resp);
    CHECK(it_wait_metric(e.port, "logagent_overlay_rules", 1, 8000));

    write_lines(keep, 2, "claimed by the first configured rule");
    write_lines(drop, 2, "reaches the override");
    if (expect_lines(&e, 2, 8000)) {
        it_wait_settled(e.out, 400, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        CHECK(has_message(&l, "claimed by the first configured rule"));
        CHECK(!has_message(&l, "reaches the override"));
        it_free_lines(&l);
    }

    /* The same rule in front of everything takes both. The second rule
     * matches nothing and is there so the rules gauge moving from one to two
     * says the new document is in force before anything gets written. */
    resp = it_http_send(ce.ui, "PUT", "/api/overrides",
                        "overrides:\n"
                        "  - match: {namespace: prod}\n"
                        "    action: drop\n"
                        "  - match: {namespace: nowhere}\n"
                        "    action: drop\n",
                        &status);
    CHECK_U64(status, 200);
    free(resp);
    CHECK(it_wait_metric(e.port, "logagent_overlay_rules", 2, 8000));

    write_lines(keep, 2, "now taken by the override too");
    write_lines(drop, 2, "still dropped");
    it_wait_settled(e.out, 600, 3000);
    it_lines l = it_read_lines(e.out);
    CHECK(!has_message(&l, "now taken by the override too"));
    CHECK(!has_message(&l, "still dropped"));
    it_free_lines(&l);

    env_stop(&e);
    unsetenv("NODE_NAME");
    cp_env_stop(&ce);
    free(keep);
    free(drop);
    env_done(&e);
}


/* An expression pushed as an override, deciding per record. The point is that
 * one rule can say something a match block cannot: either of two things. */
static void scenario_override_expression(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce, nullptr, "1s")) {
        env_done(&e);
        return;
    }

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_cp_client_synced", 1, 8000));

    /* Drop anything that is either a server error or explicitly marked noisy.
     * Neither half can be written as a match block on its own. */
    int   status = 0;
    char *resp   = it_http_send(ce.ui, "PUT", "/api/overrides",
                                "overrides:\n"
                                "  - match:\n"
                                "      namespace: prod\n"
                                "      where: \"response_code >= 500 || noise = yes\"\n"
                                "    action: drop\n",
                                &status);
    CHECK_U64(status, 200);
    free(resp);
    CHECK(it_wait_metric(e.port, "logagent_overlay_rules", 1, 8000));

    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"a\",\"response_code\":503}");
    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"b\",\"noise\":\"yes\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"c\",\"response_code\":200}");

    if (expect_lines(&e, 1, 8000)) {
        it_wait_settled(e.out, 500, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 1);
        CHECK(has_message(&l, "c"));
        CHECK(!has_message(&l, "a"));
        CHECK(!has_message(&l, "b"));
        it_free_lines(&l);
    }

    /* A malformed expression is refused where it is written, not on the node. */
    resp = it_http_send(ce.ui, "PUT", "/api/overrides",
                        "overrides:\n"
                        "  - match: {namespace: prod, where: \"severity >= notasev\"}\n"
                        "    action: drop\n",
                        &status);
    CHECK_U64(status, 400);
    CHECK(resp && strstr(resp, "not a severity") != nullptr);
    free(resp);

    env_stop(&e);
    unsetenv("NODE_NAME");
    cp_env_stop(&ce);
    free(log);
    env_done(&e);
}

/* The page itself: served whole, and reporting what this replica knows. */
/* The state document is the operator's whole view: the override text, each
 * rule described back in words, the cluster totals and the LogConfig list.
 * Every one of those sections has to be present and carry what was saved. */
/* The control plane's LIST has to paginate, and the reason is not tidiness.
 *
 * resourceVersion=0 is served from the apiserver's watch cache, and that path
 * ignores `limit` and returns no continue token: it answers with the whole
 * collection. For one node's slice that is exactly what is wanted. For the
 * whole cluster it is a single response holding every pod there is -- at the
 * 11 KB of JSON a pod actually weighs, twelve thousand pods is 133 MB, which
 * is past max_response_bytes and would be refused outright.
 *
 * So the control plane asks for a consistent read instead and walks pages.
 * The stub answers the two the way an apiserver does, which is what lets this
 * tell the difference: if the control plane went back to the cache path it
 * would be handed the one-pod body below and would never ask for a second
 * page, and would end up knowing about one pod instead of two.
 */
/* An apiserver that stops answering has to be visible for as long as it lasts,
 * not once at the start.
 *
 * The failure this comes from: the control plane lost the apiserver for half
 * an hour, retried correctly the whole time, and said so exactly once --
 * because the log is deliberately loud the first time and quiet afterwards, an
 * apiserver being unreachable being a thing that lasts. That is the right
 * logging policy and it was the whole signal, so what the fleet actually
 * showed was a pod cache frozen at a snapshot from before, agents enriching
 * from it, and nothing anywhere saying the enrichment had stopped being true.
 * Every pod created in that half hour arrived with no labels at all.
 *
 * cpclient.c already had the answer for the other half of the same problem --
 * a gauge counting seconds since the last good exchange, which stays wrong for
 * as long as the thing is wrong. This is that gauge for the apiserver side,
 * and this case is what says it moves.
 */
/* And what restart_when_stale changes.
 *
 * /healthz is not /readyz: not ready takes a replica out of the Service and
 * leaves it running, not healthy has the kubelet destroy and replace it. The
 * one state that earns the second answer is a control plane whose network
 * namespace can no longer reach the apiserver while every other pod on the
 * same node still can -- watched happening, and cured by a restart every time,
 * because the replacement gets a different address.
 *
 * It is off unless asked for, which the case above pins. This one pins the
 * other half: asked for, it answers.
 */
static void scenario_cp_restarts_when_stale(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    CHECK(it_stub_start_mode(&api, api_port, e.root, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, POD_LIST("checkout"));

    it_proc cp;
    int     tel = 0;
    int     fan = cp_start(&e, &cp, api_port, &tel, "  restart_when_stale: 4s\n");
    CHECK(fan > 0);

    /* The first list has to be in before the apiserver is taken away, or
     * what is being watched go stale is an empty cache. cp_start waits for
     * the telemetry port and no further. */
    CHECK(it_wait_metric(tel, "logagent_cp_pods", 1, 8000));

    int   status = 0;
    char *health = it_http_send(tel, "GET", "/healthz", nullptr, &status);
    CHECK(health != nullptr);
    CHECK_U64((uint64_t)status, 200);
    free(health);

    /* The apiserver goes away. cp_start sets resync: 1s, so the relists start
     * failing immediately and nothing moves the mark. */
    it_stub_respond(&api, 500);
    CHECK(it_wait_metric(tel, "logagent_k8s_stale_seconds", 5, 20000));

    /* Past the limit, /healthz says so -- which is the kubelet's cue and
     * nothing else. The process keeps running and keeps serving: it is being
     * asked to be replaced, not choosing to stop. */
    bool refused = false;
    for (int waited = 0; waited < 15000 && !refused; waited += 250) {
        free(it_http_send(tel, "GET", "/healthz", nullptr, &status));
        refused = status == 503;
        if (!refused)
            it_sleep_ms(250);
    }
    CHECK(refused);

    /* Still answering /metrics while it says it is unhealthy: a replica the
     * kubelet has not got round to yet is still the one the fleet is talking
     * to, and it has a cache to serve. */
    unsigned long long pods = 0;
    CHECK(it_metric(tel, "logagent_cp_pods", &pods));
    CHECK_U64(pods, 1);

    /* And it heals rather than latching: an apiserver that comes back before
     * the kubelet acts leaves a replica that is fine, not one waiting to die. */
    it_stub_respond(&api, 200);
    bool recovered = false;
    for (int waited = 0; waited < 20000 && !recovered; waited += 250) {
        free(it_http_send(tel, "GET", "/healthz", nullptr, &status));
        recovered = status == 200;
        if (!recovered)
            it_sleep_ms(250);
    }
    CHECK(recovered);

    it_kill(&cp);
    it_stub_stop(&api);
    env_done(&e);
}

static void scenario_k8s_staleness_is_visible(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    CHECK(it_stub_start_mode(&api, api_port, e.root, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, POD_LIST("checkout"));

    it_proc cp;
    int     tel = 0;
    int     fan = cp_start(&e, &cp, api_port, &tel, "");
    CHECK(fan > 0);

    /* Healthy: it has just listed, so nothing is stale. The list is waited
     * for here -- cp_start waits for the telemetry port and no further -- or
     * the apiserver below could stop answering before it had answered once. */
    CHECK(it_wait_metric(tel, "logagent_cp_pods", 1, 8000));
    unsigned long long stale = 999;
    CHECK(it_metric(tel, "logagent_k8s_stale_seconds", &stale));
    CHECK_U64(stale, 0);

    /* The apiserver stops answering. cp_start configures resync: 1s, so the
     * next relist is a second away and every one after it fails. */
    it_stub_respond(&api, 500);

    /* It climbs, and it keeps climbing -- which is the part a counter of
     * failed requests cannot say. */
    CHECK(it_wait_metric(tel, "logagent_k8s_stale_seconds", 3, 15000));
    CHECK(it_wait_metric(tel, "logagent_k8s_stale_seconds", 6, 15000));

    /* And the cache is still serving what it last knew, rather than having
     * thrown it away: stale is not empty. */
    unsigned long long pods = 0;
    CHECK(it_metric(tel, "logagent_cp_pods", &pods));
    CHECK_U64(pods, 1);

    /* And /healthz stays 200 through all of it, because nothing asked for
     * anything else. Restarting a replica that is merely stale is a worse
     * answer than a stale one -- it has not listed, so it fails /readyz, and
     * a fleet that was enriching from an old cache is left with no control
     * plane to subscribe to at all. */
    int   status = 0;
    char *health = it_http_send(tel, "GET", "/healthz", nullptr, &status);
    CHECK(health != nullptr);
    CHECK_U64((uint64_t)status, 200);
    free(health);

    /* Recovery puts it back to nothing, so an alert on it clears by itself. */
    it_stub_respond(&api, 200);
    CHECK(it_wait_metric_below(tel, "logagent_k8s_stale_seconds", 2, 15000));

    it_kill(&cp);
    it_stub_stop(&api);
    env_done(&e);
}

static void scenario_cp_list_paginates(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    CHECK(it_stub_start_mode(&api, api_port, e.root, 200, IT_STUB_APISERVER));

    /* Page one, and a token that says there is more. */
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"9\","
                     "\"continue\":\"page-two-please\"},\"items\":[{"
                     "\"metadata\":{\"uid\":\"" UID_A "\",\"namespace\":\"prod\","
                     "\"name\":\"api-0\",\"resourceVersion\":\"9\"},"
                     "\"spec\":{\"nodeName\":\"node-a\"}}]}");

    /* Page two, and the end of it. */
    it_stub_set_pods_next(&api,
                          "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"9\"},"
                          "\"items\":[{"
                          "\"metadata\":{\"uid\":\"" UID_B "\",\"namespace\":\"prod\","
                          "\"name\":\"api-1\",\"resourceVersion\":\"9\"},"
                          "\"spec\":{\"nodeName\":\"node-b\"}}]}");

    /* What the cache path would have answered: one pod and no way to ask for
     * more, which is the shape that makes a cluster-wide list unbounded. */
    it_stub_set_pods_cached(&api,
                            "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"9\"},"
                            "\"items\":[{"
                            "\"metadata\":{\"uid\":\"" UID_A "\",\"namespace\":\"prod\","
                            "\"name\":\"api-0\",\"resourceVersion\":\"9\"},"
                            "\"spec\":{\"nodeName\":\"node-a\"}}]}");

    it_proc cp;
    int     tel = 0;
    int     fan = cp_start(&e, &cp, api_port, &tel, "");
    CHECK(fan > 0);

    /* Both pages, or the second one never happened. */
    CHECK(it_wait_metric(tel, "logagent_cp_pods", 2, 10000));

    it_kill(&cp);
    it_stub_stop(&api);
    env_done(&e);
}

/* A walk that is abandoned partway starts again from the beginning, and what
 * its pages counted must not be added to the walk that replaces it. The two
 * counters behind that are what tells an operator whether the pod cache
 * refused anything: added together across a failure they report pods that
 * were never dropped, and name a ceiling that never turned one away. */
static void scenario_cp_a_failed_page_does_not_inflate_the_next_list(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    CHECK(it_stub_start_mode(&api, api_port, e.root, 200, IT_STUB_APISERVER));

    /* Page one, and a token that says there is more. */
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"9\","
                     "\"continue\":\"page-two-please\"},\"items\":[{"
                     "\"metadata\":{\"uid\":\"" UID_A "\",\"namespace\":\"prod\","
                     "\"name\":\"api-0\",\"resourceVersion\":\"9\"},"
                     "\"spec\":{\"nodeName\":\"node-a\"}}]}");

    /* And a second page that cannot be read, so the walk is given up with the
     * first page already counted. */
    it_stub_set_pods_next(&api, "this is not a PodList");

    it_proc cp;
    int     tel = 0;
    int     fan = cp_start(&e, &cp, api_port, &tel, "");
    CHECK(fan > 0);

    CHECK(agent_logged(&e, "the response was not JSON", 10000));

    /* Now let the next walk finish. */
    it_stub_set_pods_next(&api,
                          "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"9\"},"
                          "\"items\":[{"
                          "\"metadata\":{\"uid\":\"" UID_B "\",\"namespace\":\"prod\","
                          "\"name\":\"api-1\",\"resourceVersion\":\"9\"},"
                          "\"spec\":{\"nodeName\":\"node-b\"}}]}");

    CHECK(it_wait_metric(tel, "logagent_cp_pods", 2, 15000));
    /* The watch is started after the list has had its say, so by the time one
     * has been served the log holds everything that list wrote. */
    CHECK(it_wait_metric(tel, "logagent_k8s_watches_total", 1, 10000));

    it_lines l     = it_read_lines(e.errlog);
    bool     blamed = false;
    for (size_t i = 0; i < l.count; i++)
        if (strstr(l.line[i], "the cache took")) {
            blamed = true;
            fprintf(stderr, "       agent: %s\n", l.line[i]);
        }
    it_free_lines(&l);
    CHECK(!blamed);

    it_kill(&cp);
    it_stub_stop(&api);
    env_done(&e);
}

static void scenario_cp_ui_state_describes_the_rules(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {pod: noisy-0, stream: stderr}\n"
                      "    action: drop\n"
                      "  - match: {message: \"*heartbeat*\"}\n"
                      "    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }

    char *body = it_http_get(ce.ui, "/api/state");
    CHECK(body != nullptr);
    if (body) {
        CHECK(strstr(body, " 200 ") != nullptr);
        CHECK(strstr(body, "\"overrides\":{\"text\":") != nullptr);
        CHECK(strstr(body, "\"rules\":[") != nullptr);
        CHECK(strstr(body, "noisy-0") != nullptr);
        CHECK(strstr(body, "*heartbeat*") != nullptr);
        CHECK(strstr(body, "\"cluster\":{\"pods\":") != nullptr);
        free(body);
    }

    /* The page itself, so a browser gets something rather than a 404. */
    char *page = it_http_get(ce.ui, "/");
    CHECK(page != nullptr);
    if (page) {
        CHECK(strstr(page, " 200 ") != nullptr);
        CHECK(strstr(page, "<") != nullptr);
        /* Its escaper is used in attribute position -- the datalist options and
         * the sink checkboxes are `value='...'` -- and a sink name is whatever
         * a subscriber's query string said it was. textContent -> innerHTML is
         * the text-node serialisation and leaves quotes alone, so the escaper
         * has to take them itself or such a name closes the attribute and
         * everything after it is markup. */
        CHECK(strstr(page, "&#39;") != nullptr);
        CHECK(strstr(page, "&quot;") != nullptr);
        free(page);
    }

    char *missing = it_http_get(ce.ui, "/api/nope");
    CHECK(missing != nullptr);
    if (missing) {
        CHECK(strstr(missing, " 404 ") != nullptr);
        free(missing);
    }

    cp_env_stop(&ce);
    env_done(&e);
}

/* The state as the page serves it to a request naming `host` -- with the UI's
 * port after it when `port` -- and the status it was given. */
static int ui_state_for_host(const cp_env *ce, const char *host, bool port)
{
    char req[512];
    int  n = port ? snprintf(req, sizeof(req),
                             "GET /api/state HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n",
                             host, ce->ui)
                  : snprintf(req, sizeof(req),
                             "GET /api/state HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
                             host);
    int   status = 0;
    char *resp   = it_http_raw(ce->ui, req, (size_t)n, &status);
    CHECK(resp != nullptr);
    /* What the state holds is the override document: only an answer has it. */
    if (resp)
        CHECK((strstr(resp, "noisy-0") != nullptr) == (status == 200));
    free(resp);
    return status;
}

/* The page answers to the names a browser on the operator's machine reaches
 * it by: localhost and an address, in any case, with a port or without. A
 * request for any other host is a page elsewhere reaching the port through
 * the operator's browser, by a name of its own resolved to 127.0.0.1 -- DNS
 * rebinding. It is refused, and can neither read the state nor save a
 * document; a Service's name is refused as well, a name in .local being
 * anybody's on the operator's network to answer for. */
static void scenario_cp_ui_answers_only_to_its_own_hosts(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce, "overrides:\n  - match: {pod: noisy-0}\n    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }

    CHECK_U64(ui_state_for_host(&ce, "localhost", true), 200);
    CHECK_U64(ui_state_for_host(&ce, "127.0.0.1", true), 200);
    CHECK_U64(ui_state_for_host(&ce, "[::1]", true), 200);
    CHECK_U64(ui_state_for_host(&ce, "LocalHost.", false), 200);
    CHECK_U64(ui_state_for_host(&ce, "rebound.example", true), 403);
    CHECK_U64(ui_state_for_host(&ce, "127.0.0.1.rebound.example", true), 403);
    CHECK_U64(ui_state_for_host(&ce, "logagent-control-plane.logagent-ns.svc.cluster.local", true),
              403);

    static const char doc[] = "overrides:\n  - match: {pod: everything-0}\n    action: drop\n";
    char              req[512];
    int               n = snprintf(req, sizeof(req),
                                   "PUT /api/overrides HTTP/1.1\r\nHost: rebound.example:%d\r\n"
                                   "Connection: close\r\nContent-Type: application/yaml\r\n"
                                   "Content-Length: %zu\r\n\r\n%s",
                                   ce.ui, sizeof(doc) - 1, doc);
    int   status = 0;
    char *resp   = it_http_raw(ce.ui, req, (size_t)n, &status);
    CHECK_U64(status, 403);
    free(resp);
    char held[4096] = { 0 };
    it_stub_configmap(&ce.api, held, sizeof(held));
    CHECK(strstr(held, "everything-0") == nullptr);
    CHECK(it_wait_metric(ce.tel, "logagent_cp_ui_foreign_hosts_total", 4, 2000));

    cp_env_stop(&ce);
    env_done(&e);
}

/* A proxy in front of the page reaches it by a name of its own, which
 * control_plane.ui.hosts lists: that name is answered, in any case, and the
 * rest of the world's still are not. */
static void scenario_cp_ui_answers_to_the_hosts_listed(void)
{
    env e;
    env_init(&e);

    cp_env ce   = { 0 };
    ce.ui_extra = "    hosts: [logs.example.com]\n";
    if (!cp_env_start(&e, &ce, "overrides:\n  - match: {pod: noisy-0}\n    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }
    CHECK_U64(ui_state_for_host(&ce, "Logs.Example.Com", true), 200);
    CHECK_U64(ui_state_for_host(&ce, "logs.example.com", false), 200);
    CHECK_U64(ui_state_for_host(&ce, "localhost", true), 200);
    CHECK_U64(ui_state_for_host(&ce, "rebound.example", true), 403);

    cp_env_stop(&ce);
    env_done(&e);
}

/* /api/validate answers without storing anything; /api/overrides corrects
 * the verbs. The refusal wording is part of the interface. */
static void scenario_cp_ui_validate_verdicts(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce, nullptr, "1s")) {
        env_done(&e);
        return;
    }

    int   status = 0;
    char *good   = it_http_send(ce.ui, "POST", "/api/validate",
                                "overrides:\n  - match: {pod: api-0}\n    action: drop\n",
                                &status);
    CHECK(good != nullptr);
    CHECK_U64((uint64_t)status, 200);
    if (good) {
        CHECK(strstr(good, "rule(s)") != nullptr);
        free(good);
    }

    char *bad = it_http_send(ce.ui, "POST", "/api/validate",
                             "overrides:\n  - match: {pod: api-0}\n    action: explode\n",
                             &status);
    CHECK(bad != nullptr);
    CHECK_U64((uint64_t)status, 400);
    if (bad) {
        CHECK(strstr(bad, "error") != nullptr);
        free(bad);
    }

    char *wrong_verb = it_http_send(ce.ui, "GET", "/api/overrides", nullptr, &status);
    CHECK(wrong_verb != nullptr);
    CHECK_U64((uint64_t)status, 405);
    free(wrong_verb);

    cp_env_stop(&ce);
    env_done(&e);
}

/* The explain trail walks a pod's records through the merged table and says
 * which rule decides them and why. */
static void scenario_cp_ui_explains_a_pod(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce,
                      "overrides:\n"
                      "  - match: {pod: api-0}\n"
                      "    action: drop\n",
                      "1s")) {
        env_done(&e);
        return;
    }

    /* The full trail needs the DaemonSet's ConfigMap, which the stub
     * apiserver cannot serve beside the overrides one yet; what must hold
     * regardless is the honest answer -- the pods it knows, and that the
     * table is not known rather than a confident walk of a table it never
     * saw. */
    int   status = 0;
    char *body =
        it_http_send(ce.ui, "POST", "/api/explain?ns=prod&pod=api-0&container=app", "", &status);
    CHECK(body != nullptr);
    CHECK_U64((uint64_t)status, 200);
    if (body) {
        CHECK(strstr(body, "\"tableKnown\":false") != nullptr);
        CHECK(strstr(body, "\"pods\":") != nullptr);
        free(body);
    }

    char *wrong_verb = it_http_send(ce.ui, "GET", "/api/explain", nullptr, &status);
    CHECK(wrong_verb != nullptr);
    CHECK_U64((uint64_t)status, 405);
    free(wrong_verb);

    cp_env_stop(&ce);
    env_done(&e);
}

static void scenario_page_reports_the_fleet(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start(&e, &ce, nullptr, "1s")) {
        env_done(&e);
        return;
    }

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_cp_client_synced", 1, 8000));

    char *page = it_http_get(ce.ui, "/");
    CHECK(page && strstr(page, "logagent control plane") != nullptr);
    /* Self-contained: a control plane may have no route off the cluster. */
    CHECK(page && strstr(page, "http://") == nullptr);
    CHECK(page && strstr(page, "https://") == nullptr);
    free(page);

    char *state = it_http_get(ce.ui, "/api/state");
    CHECK(state != nullptr);
    if (state) {
        /* The node it learned from the connection, and the sink names the
         * agent reported -- neither of which this process is configured with. */
        CHECK(strstr(state, "test-node") != nullptr);
        CHECK(strstr(state, "\"out\"") != nullptr);
        CHECK(strstr(state, "\"prod\"") != nullptr);
        CHECK(strstr(state, "\"app\"") != nullptr); /* a label key, for the picker */
        free(state);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    cp_env_stop(&ce);
    free(log);
    env_done(&e);
}


/* A container every rule discards is not read at all -- no descriptor, no
 * parse, no copy. The saving is the whole cost of a chatty sidecar nobody
 * collects, and it comes from proving the rules cannot deliver anything rather
 * than from being told twice.
 */
static void scenario_unrouted_container_is_not_read(void)
{
    env e;
    env_init(&e);

    char *kept    = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *ignored = it_make_container_dir(e.root, "prod", "api-0", UID_A, "istio-proxy", "0.log");
    write_lines(kept, 2, "collected");
    write_lines(ignored, 2, "nobody wants this");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {container: istio-proxy}, action: drop }\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    CHECK(expect_lines(&e, 2, 6000));
    it_wait_settled(e.out, 400, 2000);
    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 2);
    CHECK(!has_message(&l, "nobody wants this"));
    it_free_lines(&l);

    /* Counted, and separately from the input filter: "not read" has two very
     * different explanations and an operator needs to know which. */
    CHECK(it_wait_metric(e.port, "logagent_files_unrouted", 1, 6000));
    unsigned long long open = 0, filtered = 0;
    CHECK(it_metric(e.port, "logagent_files_open", &open));
    CHECK_U64(open, 1); /* the sidecar's descriptor was never taken */
    it_metric(e.port, "logagent_files_filtered", &filtered);
    CHECK_U64(filtered, 0);

    env_stop(&e);
    free(kept);
    free(ignored);
    env_done(&e);
}

/* And it is a proof, not a guess: a rule that only discards *some* records
 * leaves the file being read, because the rest of them still ship. */
static void scenario_partial_drop_still_reads(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "istio-proxy", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {container: istio-proxy, min_severity: error}, action: drop }\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    write_lines(log, 2, "an ordinary line");
    CHECK(expect_lines(&e, 2, 6000));

    unsigned long long unrouted = 99;
    CHECK(it_metric(e.port, "logagent_files_unrouted", &unrouted));
    CHECK_U64(unrouted, 0);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A rule change that makes a container interesting again brings its file back.
 * Without that the optimisation would be a one-way door. */
static void scenario_unrouted_container_comes_back(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "istio-proxy", "0.log");
    write_lines(log, 2, "before the change");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 300ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {container: istio-proxy}, action: drop }\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_files_unrouted", 1, 6000));

    /* Drop the rule and reload. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 300ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    it_signal(&e.proc, SIGHUP);

    /* Wait for the file to be picked up before writing, so that what this
     * asserts is the resume point rather than a race with the scan. */
    CHECK(it_wait_metric(e.port, "logagent_files_open", 1, 8000));

    /* Read again, and from the end of the file as it is now -- not from where
     * it stood when the rule took effect. The lines produced while the rule
     * discarded them were explicitly not wanted, so lifting it must not
     * deliver a backlog of exactly those. */
    write_lines(log, 2, "after the change");
    CHECK(expect_lines(&e, 2, 8000));
    it_wait_settled(e.out, 500, 3000);
    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 2);
    CHECK(has_message(&l, "after the change"));
    CHECK(!has_message(&l, "before the change"));
    it_free_lines(&l);

    unsigned long long unrouted = 99;
    CHECK(it_metric(e.port, "logagent_files_unrouted", &unrouted));
    CHECK_U64(unrouted, 0);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* The same promise across a restart, which is the harder half of it.
 *
 * "Re-matching starts at the end" is held in memory while the agent runs, and
 * that memory dies with the process -- so without a mark in the position file
 * a restart meets an inode it has no record of and, under `start_position:
 * beginning`, reads it from byte zero: the entire backlog the rule existed to
 * discard, delivered by the one door the decision did not cover. */
static void scenario_unrouted_container_survives_a_restart(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "istio-proxy", "0.log");
    write_lines(log, 3, "before the rule was written");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 300ms\n"
               "checkpoint:\n"
               "  interval: 200ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {container: istio-proxy}, action: drop }\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_files_unrouted", 1, 6000));

    /* On disk while the agent is still running: the mark is written by the
     * ordinary checkpoint interval, so it is already there when the process
     * ends without warning. */
    CHECK(wait_for_mark(e.positions, 6000));
    env_stop(&e);
    CHECK(positions_have_mark(e.positions));

    /* Lines written while nothing was running are still lines the rule said
     * to throw away. */
    write_lines(log, 3, "while stopped");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 300ms\n"
               "checkpoint:\n"
               "  interval: 200ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_files_open", 1, 8000));

    write_lines(log, 2, "after the restart");
    CHECK(expect_lines(&e, 2, 8000));
    it_wait_settled(e.out, 500, 3000);
    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 2);
    CHECK(has_message(&l, "after the restart"));
    CHECK(!has_message(&l, "before the rule was written"));
    CHECK(!has_message(&l, "while stopped"));
    it_free_lines(&l);

    /* Reading it again turned the mark back into an ordinary position. */
    CHECK(!positions_have_mark(e.positions));

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* The other way a file gets marked: it was open and being read when the rules
 * changed under it, so the decision arrives at a live source rather than at a
 * scan. SIGKILL then stands in for the node going away -- there is no clean
 * shutdown to write anything, and the mark has to have reached disk already. */
static void scenario_retired_container_survives_a_kill(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "istio-proxy", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 300ms\n"
               "checkpoint:\n"
               "  interval: 200ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);
    write_lines(log, 2, "collected");
    CHECK(expect_lines(&e, 2, 8000));

    /* Now the rule arrives, and the file it applies to is already open. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 300ms\n"
               "checkpoint:\n"
               "  interval: 200ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {container: istio-proxy}, action: drop }\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    it_signal(&e.proc, SIGHUP);
    CHECK(it_wait_metric(e.port, "logagent_files_unrouted", 1, 8000));
    CHECK(wait_for_mark(e.positions, 6000));

    write_lines(log, 3, "discarded by the rule");
    it_kill(&e.proc); /* no flush, no final checkpoint */

    /* Restart with the rule lifted again. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 300ms\n"
               "checkpoint:\n"
               "  interval: 200ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_files_open", 1, 8000));

    write_lines(log, 2, "after the kill");
    CHECK(expect_lines(&e, 4, 8000)); /* the two from before, plus these */
    it_wait_settled(e.out, 500, 3000);
    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 4);
    CHECK_U64(count_message(&l, "collected"), 2);
    CHECK_U64(count_message(&l, "after the kill"), 2);
    CHECK(!has_message(&l, "discarded by the rule"));
    it_free_lines(&l);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A rule that discards only *some* of a file's lines proves nothing about the
 * file, and must leave every one of these mechanisms alone: the file is read,
 * the records are dropped one at a time after parsing, and what the position
 * file holds is an ordinary offset. No mark, so a restart resumes exactly
 * where it was -- neither jumping to the end, which would lose the lines
 * written while it was down, nor starting over. */
static void scenario_partial_drop_keeps_its_position(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

    /* A message glob varies from record to record, so the rule "could apply"
     * and the proof never settles -- unlike the container match above, which
     * is decided by the path alone. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 300ms\n"
               "checkpoint:\n"
               "  interval: 200ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {message: \"*noisy*\"}, action: drop }\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    write_lines(log, 3, "noisy chatter nobody wants");
    write_lines(log, 2, "kept");
    CHECK(expect_lines(&e, 2, 8000));

    /* The file is open and counted, not skipped. */
    unsigned long long unrouted = 99;
    CHECK(it_metric(e.port, "logagent_files_unrouted", &unrouted));
    CHECK_U64(unrouted, 0);
    CHECK(it_wait_metric(e.port, "logagent_files_open", 1, 4000));

    /* And its position is a position. */
    for (int waited = 0; waited < 4000 && position_offset(e.positions) == 0; waited += 50)
        it_sleep_ms(50);
    CHECK(position_offset(e.positions) > 0);
    CHECK(!positions_have_mark(e.positions));

    env_stop(&e);
    CHECK(!positions_have_mark(e.positions));

    /* Lines written while it is down are collected on the way back, because
     * this file never lost its resume point. */
    write_lines(log, 1, "noisy while stopped");
    write_lines(log, 2, "kept while stopped");

    env_start_config(&e);
    write_lines(log, 1, "kept after");
    CHECK(expect_lines(&e, 5, 8000));
    it_wait_settled(e.out, 500, 3000);
    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 5);
    CHECK_U64(count_message(&l, "kept"), 2);
    CHECK_U64(count_message(&l, "kept while stopped"), 2);
    CHECK_U64(count_message(&l, "kept after"), 1);
    CHECK(!has_message(&l, "noisy chatter nobody wants"));
    CHECK(!has_message(&l, "noisy while stopped"));
    it_free_lines(&l);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A pod that asked to ship nowhere is the same proof by another route, and the
 * one that saves the most: today such a pod is read in full and discarded. */
static void scenario_sinks_none_is_not_read(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, api_port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"7\"},\"items\":["
                     "{\"metadata\":{\"uid\":\"" UID_A "\",\"namespace\":\"prod\","
                     "\"name\":\"api-0\",\"resourceVersion\":\"7\","
                     "\"annotations\":{\"logagent.dev/sinks\":\"none\"}},"
                     "\"spec\":{\"nodeName\":\"test-node\"}}]}");

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 2, "asked to go nowhere");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "    startup_grace: 3s\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               api_port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_files_unrouted", 1, 8000));
    unsigned long long open = 99;
    CHECK(it_metric(e.port, "logagent_files_open", &open));
    CHECK_U64(open, 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}


/* A rule that delivers only *some* records must never be read as "never
 * applies", however it says so. An expression is the case that gets this
 * wrong: severity, stream and fields are properties of a record, and asking a
 * rule about them with no record in hand answers about an empty one.
 *
 *   1. container x, where severity >= error  -> out
 *   2. container x                           -> drop
 *
 * Rule 1 can deliver, so the file has to be read. Deciding rule 1 against a
 * record that does not exist makes it look inapplicable, and rule 2 then
 * "proves" the file is worthless -- silently, and only for the errors somebody
 * most wanted. */
static void scenario_unrouted_respects_record_scope(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: { container: app, where: \"severity >= error\" }, sinks: [out] }\n"
               "  - { match: { container: app }, action: drop }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"info\",\"msg\":\"routine\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"error\",\"msg\":\"it broke\"}");

    if (expect_lines(&e, 1, 8000)) {
        it_wait_settled(e.out, 400, 2000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 1);
        CHECK(has_message(&l, "it broke"));
        CHECK(!has_message(&l, "routine"));
        it_free_lines(&l);
    }

    unsigned long long unrouted = 99;
    CHECK(it_metric(e.port, "logagent_files_unrouted", &unrouted));
    CHECK_U64(unrouted, 0);

    env_stop(&e);
    free(log);
    env_done(&e);
}


/* ------------------------------------------------ matching, end to end -- */

/* An expression deciding routing per record, with an "either" that no match
 * block can express. */
static void scenario_route_by_expression(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char  other[PATH_MAX];
    snprintf(other, sizeof(other), "%s/other.ndjson", e.root);

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "  - { name: other, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - match:\n"
               "      where: \"severity >= error || response_code >= 500\"\n"
               "    sinks: [other]\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out, other);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"info\",\"msg\":\"routine\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"error\",\"msg\":\"broke\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"info\",\"response_code\":503,\"msg\":\"bad gateway\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"info\",\"response_code\":200,\"msg\":\"fine\"}");

    CHECK(expect_lines(&e, 2, 8000));
    it_wait_settled(e.out, 500, 3000);
    it_wait_settled(other, 500, 3000);

    it_lines ord = it_read_lines(e.out);
    CHECK_U64(ord.count, 2);
    CHECK(has_message(&ord, "routine"));
    CHECK(has_message(&ord, "fine"));
    it_free_lines(&ord);

    it_lines sev = it_read_lines(other);
    CHECK_U64(sev.count, 2);
    CHECK(has_message(&sev, "broke"));
    CHECK(has_message(&sev, "bad gateway"));
    it_free_lines(&sev);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* An expression in an input filter, which is the case that has to *wait*:
 * routing never blocks on enrichment, a filter always does, and the expression
 * has to carry that difference through. */
static void scenario_filter_by_expression_defers(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    /* A stub that never answers, so the pod cache stays empty and every
     * question about a label is undecidable. */
    CHECK(it_stub_start_mode(&api, port, dir, IT_STUB_HANG, IT_STUB_APISERVER));

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 3, "held back");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 300ms\n"
               "  include:\n"
               "    - { where: \"label.collect = true || namespace = infra\" }\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    /* Deferred, not collected and not discarded: the offset it would have
     * started from is remembered, which is what makes waiting free. */
    CHECK(it_wait_metric(e.port, "logagent_files_deferred", 1, 8000));
    it_wait_settled(e.out, 400, 2000);
    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 0);
    it_free_lines(&l);

    unsigned long long open = 99;
    CHECK(it_metric(e.port, "logagent_files_open", &open));
    CHECK_U64(open, 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* The same filter, once the cache can answer: the other half of the "either"
 * carries it, and the file is read from where it would have been read all
 * along rather than from wherever it had grown to. */
static void scenario_filter_by_expression_admits(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},\"items\":["
                     "{\"metadata\":{\"uid\":\"" UID_A "\",\"namespace\":\"prod\","
                     "\"name\":\"api-0\",\"resourceVersion\":\"1\","
                     "\"labels\":{\"collect\":\"true\"}}}]}");

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 3, "collected after all");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 300ms\n"
               "  include:\n"
               "    - { where: \"label.collect = true || namespace = infra\" }\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 2s\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(expect_lines(&e, 3, 8000));
    it_wait_settled(e.out, 400, 2000);
    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 3);
    CHECK(has_message(&l, "collected after all"));
    it_free_lines(&l);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* An expression a filter may not use is refused at load time rather than
 * silently never matching. */
static void scenario_filter_refuses_record_scope(void)
{
    env e;
    env_init(&e);

    env_config(&e,
               "input:\n"
               "  include:\n"
               "    - { where: \"severity >= error\" }\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);

    char *const argv[] = { (char *)g_binary, (char *)"-t", (char *)"-c", e.config, nullptr };
    it_proc     proc   = { 0 };
    CHECK(it_spawn(&proc, argv, e.errlog) == 0);
    CHECK_U64((unsigned long long)it_wait(&proc, 5000), 1);

    it_lines l = it_read_lines(e.errlog);
    bool     said = false;
    for (size_t i = 0; i < l.count; i++) {
        if (strstr(l.line[i], "before any record exists"))
            said = true;
    }
    CHECK(said);
    it_free_lines(&l);

    env_done(&e);
}

/* Negated conditions and absence, through the real parser and the real sink.
 * "everything except the successful requests" must not quietly exclude the
 * lines that never were requests. */
static void scenario_negated_field_includes_absent(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: { field: \"response_code!=2*\" }, sinks: [out] }\n"
               "  - { match: {}, action: drop }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"response_code\":200,\"msg\":\"ok\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"response_code\":503,\"msg\":\"broke\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"not a request at all\"}");

    CHECK(expect_lines(&e, 2, 8000));
    it_wait_settled(e.out, 500, 3000);
    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 2);
    CHECK(has_message(&l, "broke"));
    CHECK(has_message(&l, "not a request at all"));
    CHECK(!has_message(&l, "ok"));
    it_free_lines(&l);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* Routing on an annotation, and the three-valued rule that routing never
 * waits: while the cache is empty the metadata rule simply does not match and
 * the record falls through rather than being held. */
static void scenario_route_on_annotation_never_waits(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, IT_STUB_HANG, IT_STUB_APISERVER));

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 2, "shipped anyway");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: { annotation: \"never/arrives=yes\" }, action: drop }\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(expect_lines(&e, 2, 8000));

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* Priority placing a rule between two configured ones, in the file rather than
 * over the wire -- the same order, reached a different way. */
static void scenario_priority_in_a_reload(void)
{
    env e;
    env_init(&e);

    char *api   = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *noisy = it_make_container_dir(e.root, "prod", "noisy-0", UID_B, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  skip_unrouted: false\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {pod: api-0}, sinks: [out] }\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    write_lines(api, 1, "from api");
    write_lines(noisy, 1, "from noisy");
    CHECK(expect_lines(&e, 2, 8000));

    /* A rule inserted between them: api-0 is still claimed first, noisy-0 now
     * reaches the drop. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  skip_unrouted: false\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {pod: api-0}, sinks: [out] }\n"
               "  - { match: {namespace: prod}, action: drop }\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    it_signal(&e.proc, SIGHUP);
    CHECK(it_wait_metric(e.port, "logagent_config_reloads_total{outcome=\"applied\"}", 1, 8000));

    write_lines(api, 1, "from api again");
    write_lines(noisy, 1, "from noisy again");
    CHECK(expect_lines(&e, 3, 8000));
    it_wait_settled(e.out, 500, 3000);
    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 3);
    CHECK(has_message(&l, "from api again"));
    CHECK(!has_message(&l, "from noisy again"));
    it_free_lines(&l);

    env_stop(&e);
    free(api);
    free(noisy);
    env_done(&e);
}


/* A file can be held back for two quite different reasons, and it can move
 * between them while the agent runs. Waiting for metadata must stay lossless;
 * being discarded by a rule must not. Getting the transition wrong replays a
 * backlog or loses a window, and neither says anything at the time.
 *
 * Here the pod cache never answers, so a label filter defers -- and a drop
 * rule covering the same container says the file is worthless anyway. The
 * stronger answer wins, and the file is not read. */
static void scenario_deferred_then_unroutable(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, IT_STUB_HANG, IT_STUB_APISERVER));

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 2, "neither collected nor waited for");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 300ms\n"
               "  include:\n"
               "    - { label: \"collect=true\" }\n"
               "enrich:\n"
               "  sink_annotation: \"\"\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {container: app}, action: drop }\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    /* Counted as unroutable rather than deferred: there is nothing to wait
     * for when the answer cannot change what happens to the records -- and
     * with no pod able to name its own destinations, the table's drop is
     * that answer whatever the pod turns out to carry. */
    CHECK(it_wait_metric(e.port, "logagent_files_unrouted", 1, 8000));
    unsigned long long deferred = 99, open = 99;
    CHECK(it_metric(e.port, "logagent_files_deferred", &deferred));
    CHECK_U64(deferred, 0);
    CHECK(it_metric(e.port, "logagent_files_open", &open));
    CHECK_U64(open, 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* The same file and the same drop, with pods able to name their own
 * destinations (enrich.sink_annotation, on by default): the pod's
 * annotation could send its records somewhere the table does not, so
 * the drop proves nothing until the cache can say. The file waits for
 * the pod, its position kept, rather than being stopped under a mark. */
static void scenario_deferred_while_an_annotation_could_route_it(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, IT_STUB_HANG, IT_STUB_APISERVER));

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 2, "waited for");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 300ms\n"
               "  include:\n"
               "    - { label: \"collect=true\" }\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {container: app}, action: drop }\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_files_deferred", 1, 8000));
    /* Two scans past it, and still waiting rather than decided. */
    it_sleep_ms(700);
    unsigned long long unrouted = 99, deferred = 99, open = 99;
    CHECK(it_metric(e.port, "logagent_files_unrouted", &unrouted));
    CHECK_U64(unrouted, 0);
    CHECK(it_metric(e.port, "logagent_files_deferred", &deferred));
    CHECK_U64(deferred, 1);
    CHECK(it_metric(e.port, "logagent_files_open", &open));
    CHECK_U64(open, 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* The other order: a file being read normally, then a reload makes the rules
 * discard everything from it. It has to stop, and the counter has to say which
 * of the two reasons stopped it. */
static void scenario_live_file_becomes_unroutable(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 300ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    write_lines(log, 2, "while it is still wanted");
    CHECK(expect_lines(&e, 2, 8000));
    CHECK(it_wait_metric(e.port, "logagent_files_open", 1, 6000));

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 300ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {container: app}, action: drop }\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    it_signal(&e.proc, SIGHUP);

    CHECK(it_wait_metric(e.port, "logagent_files_retired_unrouted_total", 1, 8000));
    CHECK(it_wait_metric(e.port, "logagent_files_unrouted", 1, 8000));

    /* And the filter counter stayed still: the two reasons are not the same
     * answer to "why is this file not being read". */
    unsigned long long by_filter = 99;
    CHECK(it_metric(e.port, "logagent_files_retired_by_filter_total", &by_filter));
    CHECK_U64(by_filter, 0);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* An input filter and the rules both saying no. The file is not read either
 * way; what matters is that the two are counted apart, because they are two
 * different mistakes to have made. */
static void scenario_filtered_and_unroutable_are_counted_apart(void)
{
    env e;
    env_init(&e);

    char *excluded = it_make_container_dir(e.root, "prod", "api-0", UID_A, "excluded", "0.log");
    char *dropped  = it_make_container_dir(e.root, "prod", "api-0", UID_A, "dropped", "0.log");
    char *kept     = it_make_container_dir(e.root, "prod", "api-0", UID_A, "kept", "0.log");
    write_lines(excluded, 1, "never opened, by filter");
    write_lines(dropped, 1, "never opened, by rule");
    write_lines(kept, 1, "collected");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  exclude:\n"
               "    - { container: excluded }\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {container: dropped}, action: drop }\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    CHECK(expect_lines(&e, 1, 8000));
    it_wait_settled(e.out, 500, 3000);
    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 1);
    CHECK(has_message(&l, "collected"));
    it_free_lines(&l);

    unsigned long long filtered = 0, unrouted = 0, open = 0;
    CHECK(it_metric(e.port, "logagent_files_filtered", &filtered));
    CHECK_U64(filtered, 1);
    CHECK(it_metric(e.port, "logagent_files_unrouted", &unrouted));
    CHECK_U64(unrouted, 1);
    CHECK(it_metric(e.port, "logagent_files_open", &open));
    CHECK_U64(open, 1);

    env_stop(&e);
    free(excluded);
    free(dropped);
    free(kept);
    env_done(&e);
}

/* The same match language chooses a text parser, and it is restricted to the
 * path because the tailer consults it per line and cannot wait for anything. */
static void scenario_text_rule_selected_by_match(void)
{
    env e;
    env_init(&e);

    char *proxy = it_make_container_dir(e.root, "prod", "api-0", UID_A, "istio-proxy", "0.log");
    char *app   = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  text:\n"
               "    default: none\n"
               "    rules:\n"
               "      - { match: { container: istio-proxy }, mode: logfmt }\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(proxy, TS, "stdout", "F", "level=warn msg=\"lifted here\" code=503");
    it_append_cri(app, TS, "stdout", "F", "level=warn msg=\"not lifted\" code=503");
    CHECK(expect_lines(&e, 2, 8000));
    it_wait_settled(e.out, 500, 3000);

    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 2);
    /* Only the container the rule names had its fields lifted, so only that
     * one carries a severity taken from the line. */
    bool proxy_has_sev = false, app_has_sev = false;
    for (size_t i = 0; i < l.count; i++) {
        char *ctr = it_json_str(l.line[i], "container");
        char *sev = it_json_str(l.line[i], "severity");
        if (ctr && strcmp(ctr, "istio-proxy") == 0 && sev)
            proxy_has_sev = true;
        if (ctr && strcmp(ctr, "app") == 0 && sev)
            app_has_sev = true;
        free(ctr);
        free(sev);
    }
    CHECK(proxy_has_sev);
    CHECK(!app_has_sev);
    it_free_lines(&l);

    env_stop(&e);
    free(proxy);
    free(app);
    env_done(&e);
}

/* A multiline rule is stricter still: it may only look at path components,
 * because it is chosen per line from the tailer. Anything else is refused at
 * load time rather than silently never matching. */
static void scenario_multiline_rule_refuses_metadata(void)
{
    env e;
    env_init(&e);

    env_config(&e,
               "parse:\n"
               "  multiline:\n"
               "    rules:\n"
               "      - { match: { label: \"app=x\" }, mode: java }\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);

    char *const argv[] = { (char *)g_binary, (char *)"-t", (char *)"-c", e.config, nullptr };
    it_proc     proc   = { 0 };
    CHECK(it_spawn(&proc, argv, e.errlog) == 0);
    CHECK_U64((unsigned long long)it_wait(&proc, 5000), 1);

    it_lines l    = it_read_lines(e.errlog);
    bool     said = false;
    for (size_t i = 0; i < l.count; i++)
        if (strstr(l.line[i], "cannot match on a label"))
            said = true;
    CHECK(said);
    it_free_lines(&l);

    env_done(&e);
}

/* Routing on a label, once the cache can answer -- the path that only works
 * because enrichment landed before the record was routed. */
static void scenario_route_by_label(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},\"items\":["
                     "{\"metadata\":{\"uid\":\"" UID_A "\",\"namespace\":\"prod\","
                     "\"name\":\"api-0\",\"resourceVersion\":\"1\","
                     "\"labels\":{\"tier\":\"debug\"}}},"
                     "{\"metadata\":{\"uid\":\"" UID_B "\",\"namespace\":\"prod\","
                     "\"name\":\"web-0\",\"resourceVersion\":\"1\","
                     "\"labels\":{\"tier\":\"prod\"}}}]}");

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *debug = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *prod  = it_make_container_dir(e.root, "prod", "web-0", UID_B, "app", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 2s\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: { label: \"tier=debug\" }, action: drop }\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    write_lines(debug, 2, "debug tier");
    write_lines(prod, 2, "prod tier");

    CHECK(expect_lines(&e, 2, 8000));
    it_wait_settled(e.out, 500, 3000);
    it_lines l = it_read_lines(e.out);
    CHECK_U64(l.count, 2);
    CHECK(has_message(&l, "prod tier"));
    CHECK(!has_message(&l, "debug tier"));
    it_free_lines(&l);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(debug);
    free(prod);
    env_done(&e);
}

/* Two sinks, three rules, and every branch of the table exercised at once --
 * the shape a real configuration has, where an ordering mistake shows up as
 * one workload's records in the wrong place rather than as an error. */
static void scenario_full_table_fans_correctly(void)
{
    env e;
    env_init(&e);

    char cheap[PATH_MAX], dear[PATH_MAX];
    snprintf(cheap, sizeof(cheap), "%s/cheap.ndjson", e.root);
    snprintf(dear, sizeof(dear), "%s/dear.ndjson", e.root);

    char *app   = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *proxy = it_make_container_dir(e.root, "prod", "api-0", UID_A, "istio-proxy", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  skip_unrouted: false\n"
               "sinks:\n"
               "  - { name: cheap, type: stdout, path: \"%s\" }\n"
               "  - { name: dear, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: { container: istio-proxy, field: \"response_code!=5*\" }, action: drop }\n"
               "  - { match: { min_severity: error }, sinks: [cheap, dear] }\n"
               "  - { match: {}, sinks: [cheap] }\n",
               cheap, dear);
    (void)e.out;
    env_start_config(&e);

    /* Sidecar: only the 5xx survives the first rule, and its status derives
     * an error severity -- a 503 with no level is still an error -- so it
     * matches the severity rule and fans to both sinks. */
    it_append_cri(proxy, TS, "stdout", "F", "{\"response_code\":200,\"msg\":\"proxy ok\"}");
    it_append_cri(proxy, TS, "stdout", "F", "{\"response_code\":503,\"msg\":\"proxy bad\"}");
    /* Application: an error goes to both, anything else to cheap. */
    it_append_cri(app, TS, "stdout", "F", "{\"level\":\"error\",\"msg\":\"app broke\"}");
    it_append_cri(app, TS, "stdout", "F", "{\"level\":\"info\",\"msg\":\"app fine\"}");

    it_wait_settled(cheap, 600, 6000);
    it_wait_settled(dear, 600, 6000);

    it_lines c = it_read_lines(cheap);
    CHECK_U64(c.count, 3);
    CHECK(has_message(&c, "proxy bad"));
    CHECK(has_message(&c, "app broke"));
    CHECK(has_message(&c, "app fine"));
    CHECK(!has_message(&c, "proxy ok"));
    it_free_lines(&c);

    it_lines d = it_read_lines(dear);
    CHECK_U64(d.count, 2);
    CHECK(has_message(&d, "app broke"));
    CHECK(has_message(&d, "proxy bad"));
    it_free_lines(&d);

    env_stop(&e);
    free(app);
    free(proxy);
    env_done(&e);
}

static void scenario_control_plane_end_to_end(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, api_port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, CP_POD_LIST("checkout"));

    it_proc cp  = { 0 };
    int     tel = 0;
    int     fan = cp_start(&e, &cp, api_port, &tel, "");
    if (fan < 0) {
        it_stub_stop(&api);
        env_done(&e);
        return;
    }

    /* Nothing is served before the control plane's own list lands. */
    CHECK(it_wait_metric(tel, "logagent_k8s_lists_total", 1, 8000));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  workload_metrics: true\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    source: control_plane\n"
               "    startup_grace: 2s\n"
               "    control_plane:\n"
               "      endpoint: \"127.0.0.1:%d\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               fan, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    /* Subscribed, and holding a complete snapshot. */
    CHECK(it_wait_metric(e.port, "logagent_cp_client_synced", 1, 8000));

    write_lines(log, 2, "enriched from a control plane");
    if (expect_lines(&e, 2, 8000)) {
        it_lines l   = it_read_lines(e.out);
        char    *app = it_json_str(l.line[0], "app");
        CHECK_STR(app ? app : "", "checkout");
        free(app);
        it_free_lines(&l);
    }

    /* The counters carry it too, which means the tailer resolved it before
     * the first record existed -- the same requirement as the direct path. */
    unsigned long long records = 0;
    CHECK(it_metric(e.port,
                    "logagent_records_emitted_total{namespace=\"prod\",pod=\"api-0\","
                    "container=\"app\",app=\"checkout\"}",
                    &records));
    CHECK(records >= 2);

    /* One pod, delivered over the wire rather than listed locally. */
    unsigned long long pods = 0;
    it_metric(e.port, "logagent_k8s_pods", &pods);
    CHECK_U64(pods, 1);

    /* And the agent never went near the apiserver: the stub saw exactly the
     * one client, the control plane. */
    unsigned long long lists = 0;
    CHECK(!it_metric(e.port, "logagent_k8s_lists_total", &lists));

    /* The control plane counted a subscriber. */
    unsigned long long subs = 0;
    CHECK(it_metric(tel, "logagent_cp_subscribers", &subs));
    CHECK_U64(subs, 1);

    /* And it says nothing only an agent could mean: it holds no records and
     * applies no pushed documents, so those families are absent from its
     * exposition rather than zero for ever. */
    unsigned long long ghost = 0;
    CHECK(!it_metric(tel, "logagent_records_live", &ghost));
    CHECK(!it_metric(tel, "logagent_records_live_bytes", &ghost));
    CHECK(!it_metric(tel, "logagent_overlay_rules", &ghost));
    CHECK(!it_metric(tel, "logagent_logconfig_rules", &ghost));
    CHECK(!it_metric(tel, "logagent_logconfig_errors_total", &ghost));
    CHECK(!it_metric(tel, "logagent_overlay_errors_total", &ghost));

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_kill(&cp);
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* A file deferred on a label the cache could not answer is adopted as soon as
 * the answer arrives -- not on the next tree scan.
 *
 * The scan interval here is thirty seconds, far longer than the test waits, so
 * a pass means the watcher was told rather than that it looked. Before, the
 * only thing that reconsidered a deferred file was the periodic scan, so a
 * filter on a pod label could hold a container's logs for a full interval
 * after everything needed to decide had been in memory. */
static void scenario_metadata_arrival_wakes_deferred_files(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    /* Nothing known at first: the cache lists, and the pod is not in it. */
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                           "\"items\":[]}");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    /* Not k8s_config_for: this case needs an include rule and a scan interval
     * long enough for the result to mean something, so the config is written
     * out in full here. */
    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 30s\n"
               "  include:\n"
               "    - { label: \"app=checkout\" }\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "    resync: 1s\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "held until the label is known");

    /* Deferred: the pod is not in the cache, so the include rule cannot be
     * evaluated and guessing either way would be wrong. */
    CHECK(it_wait_metric(e.port, "logagent_files_deferred", 1, 8000));
    CHECK_U64(it_count_lines(e.out), 0);

    /* Now the apiserver knows about it. The next relist fills the cache, and
     * the file must be picked up long before the thirty-second scan. */
    it_stub_set_pods(&api, POD_LIST("checkout"));

    CHECK(expect_lines(&e, 1, 10000));
    CHECK(it_wait_metric_below(e.port, "logagent_files_deferred", 1, 5000));

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* A file that shrinks while it waits on pod metadata is still read.
 *
 * The starting offset is decided the moment a file is first seen and then
 * remembered, so that deferring costs nothing -- a file already on disk still
 * begins at its end however late the decision arrives. The file goes on living
 * in the meantime, and it can be truncated: the remembered offset is then past
 * the end of it, and starting there would read nothing until the file grew
 * back through it.
 *
 * What catches that is the tailer's own truncation check, which notices that
 * the file is smaller than where it is reading and seeks back to the start.
 * This pins the two mechanisms working together, which neither one's own tests
 * cover. */
static void scenario_deferred_file_that_shrank_starts_over(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    /* Nothing known yet, so the label filter cannot be decided. */
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                           "\"items\":[]}");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

    /* Already substantial when the agent first sees it, and start_position:
     * end means the remembered offset is that size. */
    for (int i = 0; i < 40; i++)
        it_append_cri(log, TS, "stdout", "F", "backlog nobody asked for");

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));
    env_config(&e,
               "input:\n"
               "  start_position: end\n"
               "  include:\n"
               "    - { label: \"app=checkout\" }\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "    resync: 1s\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_files_deferred", 1, 8000));

    /* Replaced by something much shorter while it waits. */
    CHECK(it_truncate(log, 0) == 0);
    it_append_cri(log, TS, "stdout", "F", "the only line that matters");

    /* Now the pod is known, the filter passes, and the file is adopted. */
    it_stub_set_pods(&api, POD_LIST("checkout"));

    CHECK(expect_lines(&e, 1, 10000));
    it_lines l = it_read_lines(e.out);
    CHECK(has_message(&l, "the only line that matters"));
    it_free_lines(&l);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* An agent that has never reached a control plane must not report itself
 * freshly in touch with one.
 *
 * logagent_cp_client_stale_seconds is the gauge this arrangement is meant to be
 * alerted on, because serving stale pod metadata for ever while looking
 * perfectly healthy is the failure it introduces: records keep shipping, no
 * error is counted, and the labels are quietly wrong. Counting from the first
 * frame received means the worst case of all -- never having received one --
 * reads as nought seconds, which is the reading of a healthy agent. It counts
 * from startup instead. */
static void scenario_cp_client_staleness_counts_from_startup(void)
{
    env e;
    env_init(&e);

    /* A port with nothing behind it: the subscription can never be made. */
    int dead = next_port();

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    source: control_plane\n"
               "    startup_grace: 200ms\n"
               "    control_plane:\n"
               "      endpoint: \"127.0.0.1:%d\"\n"
               "      reconnect_min: 100ms\n"
               "      reconnect_max: 1s\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               dead, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    /* Records still ship, because enrichment is an enhancement. */
    write_lines(log, 2, "shipped without a control plane");
    CHECK(expect_lines(&e, 2, 8000));

    /* And the agent says how long it has been out of touch. */
    CHECK(it_wait_metric(e.port, "logagent_cp_client_stale_seconds", 2, 8000));

    unsigned long long synced = 1;
    CHECK(it_metric(e.port, "logagent_cp_client_synced", &synced));
    CHECK_U64(synced, 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    env_done(&e);
}

/* control_plane.subscriber_buffer bounds what has not drained, not what is
 * sent -- so a node whose whole slice is several times the buffer subscribes
 * perfectly well.
 *
 * This is worth pinning because the opposite is the intuitive reading, and
 * acting on it means sizing the buffer against the largest node in the cluster
 * and multiplying that by max_subscribers. Each write goes to the socket
 * immediately; only the part the kernel would not take is held, so the cap is
 * reached when a peer stops reading and not before. */
static void scenario_cp_snapshot_larger_than_the_buffer(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, api_port, dir, 200, IT_STUB_APISERVER));

    /* Sixty pods on the node, each padded so the slice is comfortably past the
     * smallest buffer the configuration will accept. */
    static char pods[200 * 1024];
    static char pad[2000];
    memset(pad, 'x', sizeof(pad) - 1);
    pad[sizeof(pad) - 1] = '\0';

    size_t at = (size_t)snprintf(pods, sizeof(pods),
                                 "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                                 "\"items\":[");
    for (int i = 0; i < 60; i++) {
        at += (size_t)snprintf(pods + at, sizeof(pods) - at,
                               "%s{\"metadata\":{\"uid\":\"%08x-0000-0000-0000-000000000000\","
                               "\"namespace\":\"prod\",\"name\":\"pod-%d\","
                               "\"resourceVersion\":\"1\",\"annotations\":{\"pad\":\"%s\"}},"
                               "\"spec\":{\"nodeName\":\"test-node\"},"
                               "\"status\":{\"podIP\":\"127.0.0.1\"}}",
                               i ? "," : "", (unsigned)(i + 1), i, pad);
        CHECK(at < sizeof(pods));
    }
    snprintf(pods + at, sizeof(pods) - at, "]}");
    it_stub_set_pods(&api, pods);

    it_proc cp  = { 0 };
    int     tel = 0;
    int     fan = cp_start(&e, &cp, api_port, &tel, "  subscriber_buffer: 64KB\n");
    if (fan < 0) {
        it_stub_stop(&api);
        env_done(&e);
        return;
    }
    CHECK(it_wait_metric(tel, "logagent_k8s_lists_total", 1, 8000));

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    source: control_plane\n"
               "    startup_grace: 200ms\n"
               "    control_plane:\n"
               "      endpoint: \"127.0.0.1:%d\"\n"
               "      reconnect_min: 100ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               fan, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    /* Sixty pods and about 130 KB of frames, through a 64 KB buffer. */
    CHECK(it_wait_metric(e.port, "logagent_cp_client_synced", 1, 10000));

    unsigned long long pods_seen = 0, drops = 0;
    CHECK(it_metric(e.port, "logagent_k8s_pods", &pods_seen));
    CHECK_U64(pods_seen, 60);

    CHECK(it_metric(tel, "logagent_cp_subscriber_drops_total", &drops));
    CHECK_U64(drops, 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_kill(&cp);
    it_stub_stop(&api);
    env_done(&e);
}

/* A document larger than a subscriber's whole buffer can be sent to nobody,
 * and the two sizes are set in different places: the buffer goes down to
 * 64 KB, an override document up to four times that. The control plane says
 * so, by the setting's name -- and does not hang up over it, because the
 * document is the first thing every subscription is sent: dropped there,
 * no agent would ever reach its snapshot, and the whole fleet would be
 * without its pods for the sake of a document none of them could have. */
static void scenario_cp_document_larger_than_the_buffer(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, api_port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, CP_TWO_PODS);

    /* One rule and ninety kilobytes of commentary: a valid document, past
     * the smallest buffer the configuration accepts. */
    static char doc[100 * 1024];
    size_t      at = (size_t)snprintf(doc, sizeof(doc),
                                      "overrides:\n  - match: {pod: noisy-0}\n    action: drop\n");
    for (int i = 0; i < 90; i++) {
        doc[at++] = '#';
        memset(doc + at, 'x', 1000);
        at += 1000;
        doc[at++] = '\n';
    }
    doc[at] = '\0';
    it_stub_set_configmap(&api, doc);

    setenv("POD_NAMESPACE", "logagent-ns", 1);
    it_proc cp  = { 0 };
    int     tel = 0;
    int     fan = cp_start(&e, &cp, api_port, &tel,
                           "  subscriber_buffer: 64KB\n"
                           "  overrides:\n"
                           "    configmap: logagent-overrides\n"
                           "    key: overrides.yaml\n"
                           "    poll: 1s\n");
    if (fan < 0) {
        unsetenv("POD_NAMESPACE");
        it_stub_stop(&api);
        env_done(&e);
        return;
    }
    CHECK(it_wait_metric(tel, "logagent_k8s_lists_total", 1, 8000));

    cp_agent_config(&e, fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    /* The snapshot arrives, the document or not. */
    CHECK(it_wait_metric(e.port, "logagent_cp_client_synced", 1, 10000));
    unsigned long long drops = 99;
    CHECK(it_metric(tel, "logagent_cp_subscriber_drops_total", &drops));
    CHECK_U64(drops, 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    unsetenv("POD_NAMESPACE");
    it_kill(&cp);
    it_stub_stop(&api);
    env_done(&e);
}

/* A frame longer than an agent reads is not sent either, whatever room a
 * subscriber's buffer has. An agent gives up a subscription on a frame past
 * a megabyte, and a buffer raised past that let through an override
 * document every agent refused -- and with it each subscription, on every
 * attempt, the document being the first thing each is sent. Two hundred
 * kilobytes of control characters in a comment make such a document: each
 * escapes to six bytes in a frame. */
static void scenario_cp_document_longer_than_an_agent_reads(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, api_port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, CP_TWO_PODS);

    static char doc[210 * 1024];
    size_t      at = (size_t)snprintf(doc, sizeof(doc),
                                      "overrides:\n  - match: {pod: noisy-0}\n    action: drop\n");
    for (int i = 0; i < 200; i++) {
        doc[at++] = '#';
        memset(doc + at, '\x01', 1000);
        at += 1000;
        doc[at++] = '\n';
    }
    doc[at] = '\0';
    it_stub_set_configmap(&api, doc);

    setenv("POD_NAMESPACE", "logagent-ns", 1);
    it_proc cp  = { 0 };
    int     tel = 0;
    int     fan = cp_start(&e, &cp, api_port, &tel,
                           "  subscriber_buffer: 4MB\n"
                           "  overrides:\n"
                           "    configmap: logagent-overrides\n"
                           "    key: overrides.yaml\n"
                           "    poll: 1s\n");
    if (fan < 0) {
        unsetenv("POD_NAMESPACE");
        it_stub_stop(&api);
        env_done(&e);
        return;
    }
    CHECK(it_wait_metric(tel, "logagent_k8s_lists_total", 1, 8000));

    cp_agent_config(&e, fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    /* The snapshot arrives -- after the control plane's refusals while it
     * reads what it serves -- and the subscription it came on stays. */
    CHECK(it_wait_metric(e.port, "logagent_cp_client_synced", 1, 10000));
    unsigned long long failures = metric_now(e.port, "logagent_cp_client_failures_total");
    unsigned long long connects = metric_now(e.port, "logagent_cp_client_connects_total");
    CHECK(wait_said(&e, "an agent reads a frame of at most", 5000));
    it_sleep_ms(1500);
    CHECK_U64(metric_now(e.port, "logagent_cp_client_failures_total"), failures);
    CHECK_U64(metric_now(e.port, "logagent_cp_client_connects_total"), connects);
    CHECK_U64(metric_now(e.port, "logagent_overlay_rules"), 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    unsetenv("POD_NAMESPACE");
    it_kill(&cp);
    it_stub_stop(&api);
    env_done(&e);
}

/* A subscription the control plane accepts and then ends before SYNCED is
 * not a clean close, and is counted as the failure it is. Treated as clean, it
 * would be resubscribed at the floor for ever, with nothing counted and
 * nothing said above debug. A plain HTTP stub is that control plane: it answers 200
 * with something that is not a snapshot, and closes. */
static void scenario_cp_client_counts_a_stream_without_a_snapshot(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/cpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    source: control_plane\n"
               "    startup_grace: 200ms\n"
               "    control_plane:\n"
               "      endpoint: \"127.0.0.1:%d\"\n"
               "      reconnect_min: 100ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               port, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_cp_client_failures_total", 2, 8000));
    unsigned long long synced = 1;
    CHECK(it_metric(e.port, "logagent_cp_client_synced", &synced));
    CHECK_U64(synced, 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&stub);
    env_done(&e);
}

/* SIGHUP must not be fatal to a control plane.
 *
 * The signal is handled in both roles, but a reload reconfigures parts a
 * control plane never builds -- the first of them a pipeline that is nullptr. One
 * signal, and the process is gone; and a container that dies on a signal
 * somebody sends by hand, or a config-reloader sidecar sends on a schedule,
 * takes every subscription in the cluster with it. */
/* One LogConfig, three moving parts: the control plane compiles it, the
 * fan-out delivers it, and the agent routes by it -- records from the
 * selected pod land in the sink the resource named, everything else keeps
 * the configured path. */
#define LC_LIST_APP(sink)                                                                          \
    "{\"kind\":\"LogConfigList\",\"metadata\":{\"resourceVersion\":\"60\"},\"items\":["            \
    "{\"metadata\":{\"uid\":\"lc-app\",\"namespace\":\"prod\",\"name\":\"api\","                 \
    "\"resourceVersion\":\"61\",\"generation\":1},"                                                \
    "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"checkout\"}},"                             \
    "\"routes\":[{\"sinks\":[\"" sink "\"]}]}}]}"

/* The agent side of these cases: two sinks, the interesting one being e->out
 * so the existing line helpers read it, and the configured catch-all going
 * elsewhere. A record in e->out therefore proves a LogConfig rule routed it. */
static void lc_agent_config(env *e, int fan, const char *other)
{
    env_config(e,
               "input:\n"
               "  start_position: beginning\n"
               "  skip_unrouted: false\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    source: control_plane\n"
               "    startup_grace: 2s\n"
               "    control_plane:\n"
               "      endpoint: \"127.0.0.1:%d\"\n"
               "sinks:\n"
               "  - { name: alt, type: stdout, path: \"%s\" }\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               fan, e->out, other);
}

#define LC_LIST_AT(rv, items)                                                                      \
    "{\"kind\":\"LogConfigList\",\"metadata\":{\"resourceVersion\":\"" rv "\"},\"items\":[" items "]}"
#define LC_APP_ROUTES(routes)                                                                      \
    "{\"metadata\":{\"uid\":\"lc-app\",\"namespace\":\"prod\",\"name\":\"api\","                 \
    "\"resourceVersion\":\"61\",\"generation\":1},"                                                \
    "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"checkout\"}},\"routes\":[" routes "]}}"

/* An apiserver stub for one control-plane replica: the pods, the override
 * ConfigMap and the LogConfigs it has read, at the versions given. */
static void replica_api(env *e, it_stub *api, int port, const char *name, const char *overrides,
                        unsigned long cm_version, const char *logconfigs)
{
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/%s", e->root, name);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(api, CP_TWO_PODS);
    it_stub_set_configmap(api, overrides);
    it_stub_set_configmap_version(api, cm_version);
    it_stub_set_logconfigs(api, logconfigs);
}

#define REPLICA_CONFIG                                                                             \
    "  overrides:\n"                                                                               \
    "    configmap: logagent-overrides\n"                                                          \
    "    key: overrides.yaml\n"                                                                    \
    "    poll: 1s\n"                                                                               \
    "  logconfigs:\n"                                                                              \
    "    resync: 1s\n"

/* Two replicas of the control plane are not at the same point in what the
 * apiserver has told them, and an agent reconnects to whichever the Service
 * picks. Here it leaves one that has read the override ConfigMap and the
 * LogConfigs at version 70 for one that is still at 50 -- with neither the
 * override nor the LogConfig rule yet. The documents say which version they
 * are, and an older one than the agent applied is not applied: it keeps the
 * rules it has. A newer one, when the lagging replica catches up, is. */
static void scenario_cp_an_older_document_does_not_roll_an_agent_back(void)
{
    env e;
    env_init(&e);

    it_stub ahead, behind;
    int     api_ahead = next_port(), api_behind = next_port();
    replica_api(&e, &ahead, api_ahead, "ahead",
                "overrides:\n  - match: {pod: noisy-0}\n    action: drop\n", 70,
                LC_LIST_AT("70", LC_APP_ROUTES("{\"sinks\":[\"alt\"]}")));
    replica_api(&e, &behind, api_behind, "behind", "", 50, LC_LIST_AT("50", ""));

    setenv("POD_NAMESPACE", "logagent-ns", 1);
    int     fan = next_port();
    it_proc cp  = { 0 };
    int     tel = 0;
    if (cp_start_at(&e, &cp, api_ahead, &tel, REPLICA_CONFIG, fan) < 0)
        goto out;
    CHECK(it_wait_ready(tel, 8000));

    char other[PATH_MAX];
    snprintf(other, sizeof(other), "%s/other.ndjson", e.root);
    lc_agent_config(&e, fan, other);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"routes\"}", 1, 8000));
    CHECK(it_wait_metric(e.port, "logagent_overlay_rules", 1, 8000));
    unsigned long long connects = metric_now(e.port, "logagent_cp_client_connects_total");

    /* The Service sends it to the replica behind. */
    it_kill(&cp);
    if (cp_start_at(&e, &cp, api_behind, &tel, REPLICA_CONFIG, fan) < 0)
        goto out;
    CHECK(it_wait_metric(e.port, "logagent_cp_client_connects_total", connects + 1, 15000));
    CHECK(it_wait_metric(e.port, "logagent_cp_client_documents_ignored_total", 2, 8000));
    CHECK_U64(metric_now(e.port, "logagent_logconfig_rules{section=\"routes\"}"), 1);
    CHECK_U64(metric_now(e.port, "logagent_overlay_rules"), 1);

    /* It catches up, past where the agent is: two rules now, applied. */
    it_stub_set_logconfigs(&behind, LC_LIST_AT("80", LC_APP_ROUTES(
                                                         "{\"match\":{\"container\":\"sidecar\"},"
                                                         "\"action\":\"drop\"},"
                                                         "{\"sinks\":[\"alt\"]}")));
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"routes\"}", 2, 10000));

    /* And the CRD is uninstalled. The empty document that says so is stamped
     * with the version the last list reached -- the one the agent holds --
     * and an equal version is applied: it is the same point in the
     * apiserver's history, seen by the same replica. */
    it_stub_set_logconfigs(&behind, "");
    bool emptied = false;
    for (int i = 0; i < 150 && !emptied; i++) {
        emptied = metric_now(e.port, "logagent_logconfig_rules{section=\"routes\"}") == 0;
        if (!emptied)
            it_sleep_ms(100);
    }
    CHECK(emptied);

out:
    env_stop(&e);
    unsetenv("NODE_NAME");
    unsetenv("POD_NAMESPACE");
    it_kill(&cp);
    it_stub_stop(&ahead);
    it_stub_stop(&behind);
    env_done(&e);
}

/* What an agent remembers, it remembers at the version it was told. Stopped
 * while one replica had told it the override and the LogConfig rule at
 * version 70, it starts again to find the Service sending it to a replica
 * still at 50, with neither. The documents it recalled are the ones in
 * force, and that replica's are older: it keeps the rules it had, as an
 * agent that had only reconnected would. When the replica catches up, its
 * documents are applied. */
static void scenario_cp_a_restart_onto_a_replica_behind_keeps_its_rules(void)
{
    env e;
    env_init(&e);

    it_stub ahead, behind;
    int     api_ahead = next_port(), api_behind = next_port();
    replica_api(&e, &ahead, api_ahead, "ahead",
                "overrides:\n  - match: {pod: noisy-0}\n    action: drop\n", 70,
                LC_LIST_AT("70", LC_APP_ROUTES("{\"sinks\":[\"alt\"]}")));
    replica_api(&e, &behind, api_behind, "behind", "", 50, LC_LIST_AT("50", ""));

    setenv("POD_NAMESPACE", "logagent-ns", 1);
    int     fan = next_port();
    it_proc cp  = { 0 };
    int     tel = 0;
    if (cp_start_at(&e, &cp, api_ahead, &tel, REPLICA_CONFIG, fan) < 0)
        goto out;
    CHECK(it_wait_ready(tel, 8000));

    char other[PATH_MAX];
    snprintf(other, sizeof(other), "%s/other.ndjson", e.root);
    lc_agent_config(&e, fan, other);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"routes\"}", 1, 8000));
    CHECK(it_wait_metric(e.port, "logagent_overlay_rules", 1, 8000));
    env_stop(&e);

    /* Started again, the Service sends it to the replica behind. */
    it_kill(&cp);
    if (cp_start_at(&e, &cp, api_behind, &tel, REPLICA_CONFIG, fan) < 0)
        goto out;
    CHECK(it_wait_ready(tel, 8000));
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_cp_client_documents_ignored_total", 2, 8000));
    CHECK_U64(metric_now(e.port, "logagent_logconfig_rules{section=\"routes\"}"), 1);
    CHECK_U64(metric_now(e.port, "logagent_overlay_rules"), 1);

    /* It catches up, past where the agent is: two rules now, applied. */
    it_stub_set_logconfigs(&behind, LC_LIST_AT("80", LC_APP_ROUTES(
                                                         "{\"match\":{\"container\":\"sidecar\"},"
                                                         "\"action\":\"drop\"},"
                                                         "{\"sinks\":[\"alt\"]}")));
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"routes\"}", 2, 10000));

out:
    env_stop(&e);
    unsetenv("NODE_NAME");
    unsetenv("POD_NAMESPACE");
    it_kill(&cp);
    it_stub_stop(&ahead);
    it_stub_stop(&behind);
    env_done(&e);
}

static void scenario_logconfig_routes_by_label(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start_full(&e, &ce, nullptr, "1s", LC_LIST_APP("alt"))) {
        env_done(&e);
        return;
    }

    char other[PATH_MAX];
    snprintf(other, sizeof(other), "%s/other.ndjson", e.root);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    lc_agent_config(&e, ce.fan, other);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    /* The document arrived with the first frames and the routes are held. */
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"routes\"}", 1, 8000));

    write_lines(log, 2, "steered by a LogConfig");
    if (expect_lines(&e, 2, 8000)) {
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "steered by a LogConfig"));
        it_free_lines(&l);
    }
    /* By the resource's rule, not the configured table. */
    unsigned long long matched = 0;
    CHECK(it_metric(e.port, "logagent_logconfig_matched_total", &matched));
    CHECK(matched >= 2);
    CHECK_U64(it_count_lines(other), 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    cp_env_stop(&ce);
    env_done(&e);
}

/* At the same priority the operators' override outranks the resource: the
 * emergency lever stays an emergency lever, whatever a team deploys. */
static void scenario_ui_override_beats_logconfig(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start_full(&e, &ce,
                           "overrides:\n"
                           "  - match: {namespace: prod}\n"
                           "    priority: 40\n"
                           "    sinks: [alt]\n",
                           "1s", LC_LIST_APP("out"))) {
        env_done(&e);
        return;
    }

    char other[PATH_MAX];
    snprintf(other, sizeof(other), "%s/other.ndjson", e.root);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    lc_agent_config(&e, ce.fan, other);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"routes\"}", 1, 8000));
    CHECK(it_wait_metric(e.port, "logagent_overlay_rules", 1, 8000));

    /* The LogConfig says "out" (the other file); the override says "alt"
     * (e.out). Both sit at priority 40 for the same records. */
    write_lines(log, 2, "the override wins the tie");
    if (expect_lines(&e, 2, 8000)) {
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "the override wins the tie"));
        it_free_lines(&l);
    }
    unsigned long long v = 0;
    CHECK(it_metric(e.port, "logagent_overlay_matched_total", &v));
    CHECK(v >= 2);
    v = 99;
    it_metric(e.port, "logagent_logconfig_matched_total", &v);
    CHECK_U64(v, 0);
    CHECK_U64(it_count_lines(other), 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    cp_env_stop(&ce);
    env_done(&e);
}

/* A reboot while the control plane is down comes back doing what the fleet
 * was told, not what the ConfigMap alone says. A namespace default rather
 * than a selector on purpose: the pod cache is empty until the control plane
 * returns, a label rule is undecidable then, and routing never waits -- so
 * only a rule the path can answer shows the remembered document working. */
#define LC_LIST_NS(sink)                                                                           \
    "{\"kind\":\"LogConfigList\",\"metadata\":{\"resourceVersion\":\"60\"},\"items\":["            \
    "{\"metadata\":{\"uid\":\"lc-ns\",\"namespace\":\"prod\",\"name\":\"default\","              \
    "\"resourceVersion\":\"61\",\"generation\":1},"                                                \
    "\"spec\":{\"routes\":[{\"sinks\":[\"" sink "\"]}]}}]}"

static void scenario_agent_remembers_logconfig_across_a_restart(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start_full(&e, &ce, nullptr, "1s", LC_LIST_NS("alt"))) {
        env_done(&e);
        return;
    }

    char other[PATH_MAX];
    snprintf(other, sizeof(other), "%s/other.ndjson", e.root);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    lc_agent_config(&e, ce.fan, other);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"routes\"}", 1, 8000));
    env_stop(&e);

    /* Nothing can tell it anything now. */
    cp_env_stop(&ce);

    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"routes\"}", 1, 8000));

    write_lines(log, 2, "remembered across the restart");
    if (expect_lines(&e, 2, 8000)) {
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "remembered across the restart"));
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    env_done(&e);
}

/* The application's own LogConfig, at version `app_rv` and routing to
 * `app_sink`, and the namespace's default. */
#define LC_LIST_APP_AND_NS(rv, app_rv, app_sink)                                                   \
    LC_LIST_AT(rv, "{\"metadata\":{\"uid\":\"lc-app\",\"namespace\":\"prod\",\"name\":\"api\","  \
                   "\"resourceVersion\":\"" app_rv "\",\"generation\":" app_rv "},"                  \
                   "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"checkout\"}},"               \
                   "\"routes\":[{\"sinks\":[\"" app_sink "\"]}]}},"                                    \
                   "{\"metadata\":{\"uid\":\"lc-ns\",\"namespace\":\"prod\",\"name\":\"default\"," \
                   "\"resourceVersion\":\"62\",\"generation\":1},"                                 \
                   "\"spec\":{\"routes\":[{\"sinks\":[\"alt\"]}]}}")

/* A LogConfig naming a sink this agent lacks -- a typo, with a control plane
 * that has no agent_config to check the name against -- is left out on the
 * agent, and only it: every other resource in the document is in force.
 * Refused whole, the document froze every team's LogConfigs on every node,
 * and a node starting afresh ran with none of them. Here the application's
 * own rule goes, and its records fall to the namespace's default, as they
 * would if the control plane had rejected the resource itself. When the
 * typo is put right, the resource is back. */
static void scenario_logconfig_unknown_sink_left_out(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start_full(&e, &ce, nullptr, "1s", LC_LIST_APP_AND_NS("60", "61", "nowhere"))) {
        env_done(&e);
        return;
    }

    char other[PATH_MAX];
    snprintf(other, sizeof(other), "%s/other.ndjson", e.root);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    lc_agent_config(&e, ce.fan, other);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"routes\"}", 1, 8000));
    CHECK(it_wait_metric(e.port, "logagent_logconfig_resources_left_out", 1, 2000));
    unsigned long long errors = 99;
    CHECK(it_metric(e.port, "logagent_logconfig_errors_total", &errors));
    CHECK_U64(errors, 0);
    CHECK(agent_said(&e, "LogConfig prod/api names sink", "nowhere"));
    CHECK(agent_said(&e, "LogConfig prod/api names sink", "left out"));

    /* The namespace's default routes the application's records. */
    write_lines(log, 2, "by the namespace default");
    if (expect_lines(&e, 2, 8000)) {
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "by the namespace default"));
        it_free_lines(&l);
    }
    CHECK_U64(it_count_lines(other), 0);

    /* Put right: both resources are in force, nothing is left out. */
    it_stub_set_logconfigs(&ce.api, LC_LIST_APP_AND_NS("70", "71", "alt"));
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"routes\"}", 2, 8000));
    CHECK(it_wait_metric_below(e.port, "logagent_logconfig_resources_left_out", 1, 2000));

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    cp_env_stop(&ce);
    env_done(&e);
}

/* Deleting the resources pushes the empty document, and the empty document
 * reverts everything: routing falls back to the configured table without a
 * restart anywhere. */
static void scenario_logconfig_cleared_reverts(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start_full(&e, &ce, nullptr, "1s", LC_LIST_APP("alt"))) {
        env_done(&e);
        return;
    }

    char other[PATH_MAX];
    snprintf(other, sizeof(other), "%s/other.ndjson", e.root);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    lc_agent_config(&e, ce.fan, other);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"routes\"}", 1, 8000));

    /* The resource is deleted: the next relist finds nothing, the control
     * plane compiles the empty document and pushes it. */
    it_stub_set_logconfigs(&ce.api,
                           "{\"kind\":\"LogConfigList\","
                           "\"metadata\":{\"resourceVersion\":\"70\"},\"items\":[]}");

    /* Gone from the agent: the gauge drops to zero... */
    bool cleared = false;
    for (int i = 0; i < 100 && !cleared; i++) {
        unsigned long long rules = 99;
        it_metric(e.port, "logagent_logconfig_rules{section=\"routes\"}", &rules);
        cleared = rules == 0;
        if (!cleared)
            it_sleep_ms(100);
    }
    CHECK(cleared);

    /* ...and records take the configured path again. */
    write_lines(log, 2, "back on the configured table");
    CHECK(it_wait_lines(other, 2, 8000));

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    cp_env_stop(&ce);
    env_done(&e);
}

/* collect: false stops a live file mid-tail, discards its position, and a
 * cleared document revives it at its end: the window's lines were explicitly
 * not wanted, so lifting the rule must not replay them. */
static void scenario_logconfig_collect_off_stops_reading(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    /* Present but empty, so the collect rule can arrive mid-run. */
    if (!cp_env_start_full(&e, &ce, nullptr, "1s",
                           "{\"kind\":\"LogConfigList\","
                           "\"metadata\":{\"resourceVersion\":\"50\"},\"items\":[]}")) {
        env_done(&e);
        return;
    }

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    write_lines(log, 2, "before the rule");
    CHECK(expect_lines(&e, 2, 8000));

    /* The resource appears: a namespace default turning the app container
     * off. The watch delivers it, the control plane compiles and pushes it,
     * and the agent's scan poke retires the live file. */
    it_stub_set_logconfigs(&ce.api,
                           "{\"kind\":\"LogConfigList\","
                           "\"metadata\":{\"resourceVersion\":\"51\"},\"items\":["
                           "{\"metadata\":{\"uid\":\"lc-off\",\"namespace\":\"prod\","
                           "\"name\":\"default\",\"resourceVersion\":\"52\",\"generation\":1},"
                           "\"spec\":{\"collect\":{\"exclude\":[\"app\"]}}}]}");
    it_stub_set_logconfig_watch(&ce.api,
                                "{\"type\":\"ADDED\",\"object\":"
                                "{\"metadata\":{\"uid\":\"lc-off\",\"namespace\":\"prod\","
                                "\"name\":\"default\",\"resourceVersion\":\"52\",\"generation\":1},"
                                "\"spec\":{\"collect\":{\"exclude\":[\"app\"]}}}}\n");
    CHECK(it_wait_metric(e.port, "logagent_files_retired_collect_total", 1, 10000));
    CHECK(it_wait_metric_below(e.port, "logagent_logconfig_rules{section=\"routes\"}", 1,
                               8000));

    /* Written into the suppressed window: explicitly unwanted. */
    write_lines(log, 2, "while turned off");
    it_wait_settled(e.out, 400, 3000);
    CHECK_U64(it_count_lines(e.out), 2);

    /* The resource is deleted; the file comes back at its end. */
    it_stub_set_logconfigs(&ce.api,
                           "{\"kind\":\"LogConfigList\","
                           "\"metadata\":{\"resourceVersion\":\"60\"},\"items\":[]}");
    it_stub_set_logconfig_watch(&ce.api,
                                "{\"type\":\"DELETED\",\"object\":"
                                "{\"metadata\":{\"uid\":\"lc-off\",\"namespace\":\"prod\","
                                "\"name\":\"default\",\"resourceVersion\":\"60\",\"generation\":1},"
                                "\"spec\":{\"collect\":{\"exclude\":[\"app\"]}}}}\n");
    bool revived = false;
    for (int i = 0; i < 100 && !revived; i++) {
        write_lines(log, 1, "after the rule lifted");
        revived = it_wait_lines(e.out, 3, 200);
    }
    CHECK(revived);

    it_wait_settled(e.out, 400, 3000);
    it_lines l = it_read_lines(e.out);
    CHECK(has_message(&l, "before the rule"));
    CHECK(!has_message(&l, "while turned off"));
    CHECK(has_message(&l, "after the rule lifted"));
    it_free_lines(&l);

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    cp_env_stop(&ce);
    env_done(&e);
}

/* collect: true from a resource re-includes what the ConfigMap excludes --
 * the one direction an exclude list can never express. */
static void scenario_logconfig_collect_on_reincludes(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start_full(&e, &ce, nullptr, "1s",
                           "{\"kind\":\"LogConfigList\","
                           "\"metadata\":{\"resourceVersion\":\"50\"},\"items\":["
                           "{\"metadata\":{\"uid\":\"lc-on\",\"namespace\":\"prod\","
                           "\"name\":\"default\",\"resourceVersion\":\"51\",\"generation\":1},"
                           "\"spec\":{\"collect\":{\"default\":true}}}]}")) {
        env_done(&e);
        return;
    }

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  exclude:\n"
               "    - container: app\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    source: control_plane\n"
               "    startup_grace: 2s\n"
               "    control_plane:\n"
               "      endpoint: \"127.0.0.1:%d\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               ce.fan, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    /* Without the resource this file would never be opened. */
    write_lines(log, 2, "re-included by the resource");
    CHECK(expect_lines(&e, 2, 8000));

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    cp_env_stop(&ce);
    env_done(&e);
}

/* A label-conditioned collect rule for a pod the cache does not know defers
 * the file -- losslessly -- until metadata arrives and the rule can answer. */

static void scenario_logconfig_collect_defers_on_labels(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start_full(&e, &ce, nullptr, "1s",
                           "{\"kind\":\"LogConfigList\","
                           "\"metadata\":{\"resourceVersion\":\"50\"},\"items\":["
                           "{\"metadata\":{\"uid\":\"lc-sel\",\"namespace\":\"prod\","
                           "\"name\":\"quiet\",\"resourceVersion\":\"51\",\"generation\":1},"
                           "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"checkout\"}},"
                           "\"collect\":{\"default\":false}}}]}")) {
        env_done(&e);
        return;
    }

    /* ghost-0 is not in the pod list: the collect rule's selector cannot be
     * answered for it, so its file must wait rather than guess. (api-0 is
     * what lets the agent subscribe at all -- the control plane maps the
     * connection to a node by peer address.) */
    char *log = it_make_container_dir(e.root, "prod", "ghost-0", UID_C, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    write_lines(log, 2, "written while unknown");
    CHECK(it_wait_metric(e.port, "logagent_files_deferred", 1, 8000));
    it_wait_settled(e.out, 400, 2000);
    CHECK_U64(it_count_lines(e.out), 0);

    /* The pod appears, with a label the selector does not match: the rule
     * answers "not this one", the configured filter accepts, and the file is
     * read from where it was first seen -- nothing lost to the wait. */
    it_stub_set_pods(&ce.api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"90\"},\"items\":["
                     "{\"metadata\":{\"uid\":\"" UID_A "\",\"namespace\":\"prod\","
                     "\"name\":\"api-0\",\"resourceVersion\":\"90\","
                     "\"labels\":{\"app\":\"checkout\"}},"
                     "\"spec\":{\"nodeName\":\"test-node\"},\"status\":{\"podIP\":\"127.0.0.1\"}},"
                     "{\"metadata\":{\"uid\":\"" UID_C "\",\"namespace\":\"prod\","
                     "\"name\":\"ghost-0\",\"resourceVersion\":\"90\","
                     "\"labels\":{\"app\":\"other\"}},"
                     "\"spec\":{\"nodeName\":\"test-node\"},\"status\":{\"podIP\":\"127.0.0.3\"}}]}");

    CHECK(expect_lines(&e, 2, 10000));
    it_lines l = it_read_lines(e.out);
    CHECK(has_message(&l, "written while unknown"));
    it_free_lines(&l);

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    cp_env_stop(&ce);
    env_done(&e);
}

/* A pushed `collect: true` overrules the configured filters, and that is
 * all it overrules. Which rule the container is joined and parsed by is a
 * separate question, and one a label can decide: a namespace default that
 * wants everything read, beside a resource that joins traces for the pods
 * its selector names. For a pod the cache does not know yet that question
 * has no answer, and the file waits for one the way any accepted file does
 * -- read at once, its first records are joined by the wrong rule, which is
 * the one mistake about a file that cannot be taken back. */
static void scenario_logconfig_collect_on_still_waits_for_its_rules(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start_full(&e, &ce, nullptr, "1s",
                           "{\"kind\":\"LogConfigList\","
                           "\"metadata\":{\"resourceVersion\":\"50\"},\"items\":["
                           "{\"metadata\":{\"uid\":\"lc-on\",\"namespace\":\"prod\","
                           "\"name\":\"default\",\"resourceVersion\":\"51\",\"generation\":1},"
                           "\"spec\":{\"collect\":{\"default\":true}}},"
                           "{\"metadata\":{\"uid\":\"lc-ml\",\"namespace\":\"prod\","
                           "\"name\":\"checkout\",\"resourceVersion\":\"52\",\"generation\":1},"
                           "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"checkout\"}},"
                           "\"multiline\":[{\"container\":\"app\",\"mode\":\"java\"}]}}]}")) {
        env_done(&e);
        return;
    }

    /* ghost-0 is not in the pod list, so whether the selector names it is
     * not yet knowable. */
    char *log = it_make_container_dir(e.root, "prod", "ghost-0", UID_C, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"multiline\"}", 1, 8000));

    write_lines(log, 2, "written while unknown");
    CHECK(it_wait_metric(e.port, "logagent_files_deferred", 1, 8000));
    it_wait_settled(e.out, 400, 2000);
    CHECK_U64(it_count_lines(e.out), 0);

    /* The pod appears, with a label the selector does not match: no joining
     * rule is its, the collect rule still wants it, and it is read from
     * where it was first seen. */
    it_stub_set_pods(&ce.api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"90\"},\"items\":["
                     "{\"metadata\":{\"uid\":\"" UID_A "\",\"namespace\":\"prod\","
                     "\"name\":\"api-0\",\"resourceVersion\":\"90\","
                     "\"labels\":{\"app\":\"checkout\"}},"
                     "\"spec\":{\"nodeName\":\"test-node\"},\"status\":{\"podIP\":\"127.0.0.1\"}},"
                     "{\"metadata\":{\"uid\":\"" UID_C "\",\"namespace\":\"prod\","
                     "\"name\":\"ghost-0\",\"resourceVersion\":\"90\","
                     "\"labels\":{\"app\":\"other\"}},"
                     "\"spec\":{\"nodeName\":\"test-node\"},\"status\":{\"podIP\":\"127.0.0.3\"}}]}");

    CHECK(expect_lines(&e, 2, 10000));
    it_lines l = it_read_lines(e.out);
    CHECK(has_message(&l, "written while unknown"));
    it_free_lines(&l);

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    cp_env_stop(&ce);
    env_done(&e);
}

/* A label-selected multiline rule joins a trace for exactly the pods the
 * selector names, and clearing the resource takes the joining away again --
 * per-app parsing, with the resolution living where the pod cache does. */
static void scenario_logconfig_multiline_by_label(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start_full(&e, &ce, nullptr, "1s",
                           "{\"kind\":\"LogConfigList\","
                           "\"metadata\":{\"resourceVersion\":\"50\"},\"items\":["
                           "{\"metadata\":{\"uid\":\"lc-ml\",\"namespace\":\"prod\","
                           "\"name\":\"checkout\",\"resourceVersion\":\"51\",\"generation\":1},"
                           "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"checkout\"}},"
                           "\"multiline\":[{\"container\":\"app\",\"mode\":\"java\"}]}}]}")) {
        env_done(&e);
        return;
    }

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"multiline\"}", 1, 8000));

    it_append_cri(log, TS, "stdout", "F", "java.lang.RuntimeException: boom");
    it_append_cri(log, TS, "stdout", "F", "\tat com.example.A.run(A.java:12)");
    it_append_cri(log, TS, "stdout", "F", "after the trace");

    if (expect_lines(&e, 2, 8000)) {
        it_wait_settled(e.out, 600, 4000);
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l,
                          "java.lang.RuntimeException: boom\n\tat com.example.A.run(A.java:12)"));
        it_free_lines(&l);
    }

    /* The resource is deleted: the next trace arrives line by line, because
     * the join rule left with the document. */
    it_stub_set_logconfigs(&ce.api,
                           "{\"kind\":\"LogConfigList\","
                           "\"metadata\":{\"resourceVersion\":\"60\"},\"items\":[]}");
    it_stub_set_logconfig_watch(&ce.api,
                                "{\"type\":\"DELETED\",\"object\":"
                                "{\"metadata\":{\"uid\":\"lc-ml\",\"namespace\":\"prod\","
                                "\"name\":\"checkout\",\"resourceVersion\":\"60\",\"generation\":1},"
                                "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"checkout\"}},"
                                "\"multiline\":[{\"container\":\"app\",\"mode\":\"java\"}]}}}\n");
    bool cleared = false;
    for (int i = 0; i < 100 && !cleared; i++) {
        unsigned long long rules = 99;
        it_metric(e.port, "logagent_logconfig_rules{section=\"multiline\"}", &rules);
        cleared = rules == 0;
        if (!cleared)
            it_sleep_ms(100);
    }
    CHECK(cleared);

    it_append_cri(log, TS, "stdout", "F", "java.lang.IllegalStateException: again");
    it_append_cri(log, TS, "stdout", "F", "\tat com.example.C.run(C.java:9)");
    if (expect_lines(&e, 4, 8000)) {
        it_wait_settled(e.out, 600, 4000);
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "java.lang.IllegalStateException: again"));
        CHECK(has_message(&l, "\tat com.example.C.run(C.java:9)"));
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    cp_env_stop(&ce);
    env_done(&e);
}

/* A parser choice from a resource: logfmt lines become fields for the
 * container the rule names, and only there. */
static void scenario_logconfig_text_by_match(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start_full(&e, &ce, nullptr, "1s",
                           "{\"kind\":\"LogConfigList\","
                           "\"metadata\":{\"resourceVersion\":\"50\"},\"items\":["
                           "{\"metadata\":{\"uid\":\"lc-tx\",\"namespace\":\"prod\","
                           "\"name\":\"default\",\"resourceVersion\":\"51\",\"generation\":1},"
                           "\"spec\":{\"parser\":[{\"container\":\"app\","
                           "\"mode\":\"logfmt\"}]}}]}")) {
        env_done(&e);
        return;
    }

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"text\"}", 1, 8000));

    write_lines(log, 2, "level=warn path=/checkout status=503");
    CHECK(expect_lines(&e, 2, 8000));
    CHECK(it_wait_metric(e.port, "logagent_text_parsed_total", 2, 8000));
    /* The parsed severity is a metric dimension: these two records are warn
     * records, and can be summed as such. */
    CHECK(it_wait_metric(e.port, "logagent_records_emitted_total{level=\"warn\"}", 2, 8000));
    unsigned long long other = 0;
    it_metric(e.port, "logagent_records_emitted_total{level=\"error\"}", &other);
    CHECK_U64(other, 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    cp_env_stop(&ce);
    env_done(&e);
}

/* Nobody names a format anywhere: one cluster-default resource says "auto"
 * for parsing and joining, and a Spring-shaped file gets its severity read
 * and its trace joined -- the probe locking the parser, the timestamp lock
 * arming the joiner, both per file. */
static void scenario_logconfig_auto_detects_formats(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start_full(&e, &ce, nullptr, "1s",
                           "{\"kind\":\"LogConfigList\","
                           "\"metadata\":{\"resourceVersion\":\"50\"},\"items\":["
                           "{\"metadata\":{\"uid\":\"lc-auto\",\"namespace\":\"logagent-ns\","
                           "\"name\":\"default\",\"resourceVersion\":\"51\",\"generation\":1},"
                           "\"spec\":{\"multiline\":[{\"mode\":\"auto\"}],"
                           "\"parser\":[{\"mode\":\"auto\"}]}}]}")) {
        env_done(&e);
        return;
    }

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"multiline\"}", 1, 8000));
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"text\"}", 1, 8000));

    it_append_cri(log, TS, "stdout", "F",
                  "2026-08-24T10:11:33.100Z  WARN 1 --- [main] d.l.Noise : queue deep");
    it_append_cri(log, TS, "stdout", "F",
                  "2026-08-24T10:11:34.100Z ERROR 1 --- [main] d.l.Noise : boom");
    it_append_cri(log, TS, "stdout", "F", "java.lang.RuntimeException: no");
    it_append_cri(log, TS, "stdout", "F", "\tat d.l.Noise.go(Noise.java:9)");
    it_append_cri(log, TS, "stdout", "F",
                  "2026-08-24T10:11:35.100Z  INFO 1 --- [main] d.l.Noise : after");

    if (expect_lines(&e, 3, 8000)) {
        it_wait_settled(e.out, 600, 4000);
        it_lines l = it_read_lines(e.out);
        /* The trace joined behind the message that raised it... */
        CHECK(has_message(&l, "boom\njava.lang.RuntimeException: no\n"
                              "\tat d.l.Noise.go(Noise.java:9)"));
        it_free_lines(&l);
    }
    /* ...and the severities were read without anyone naming a format. */
    CHECK(it_wait_metric(e.port, "logagent_records_emitted_total{level=\"warn\"}", 1, 8000));
    CHECK(it_wait_metric(e.port, "logagent_records_emitted_total{level=\"error\"}", 1, 8000));

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    cp_env_stop(&ce);
    env_done(&e);
}

/* One container, two conversations: nginx dates its error log (stderr) and
 * opens its access log (stdout) with the client address. The ML_AUTO lock is
 * per stream because of exactly this file -- a lock taken from stderr must
 * not turn stdout's undated access lines into 1-second clumps. */
static void scenario_auto_locks_streams_apart(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start_full(&e, &ce, nullptr, "1s",
                           "{\"kind\":\"LogConfigList\","
                           "\"metadata\":{\"resourceVersion\":\"50\"},\"items\":["
                           "{\"metadata\":{\"uid\":\"lc-auto\",\"namespace\":\"logagent-ns\","
                           "\"name\":\"default\",\"resourceVersion\":\"51\",\"generation\":1},"
                           "\"spec\":{\"multiline\":[{\"mode\":\"auto\"}],"
                           "\"parser\":[{\"mode\":\"auto\"}]}}]}")) {
        env_done(&e);
        return;
    }

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"multiline\"}", 1, 8000));

    /* stderr locks timestamp-joining for itself... */
    it_append_cri(log, TS, "stderr", "F",
                  "2026/08/24 10:49:01 [error] 44#44: *8 open() \"/x\" failed, client: 10.0.0.9");
    /* ...and stdout's access lines, arriving back to back, must each stay a
     * record of their own rather than continuing one another. */
    it_append_cri(log, TS, "stdout", "F",
                  "10.0.0.9 - - [24/Aug/2026:10:49:01 +0000] \"GET /a HTTP/1.1\" 200 5 \"-\" \"x\"");
    it_append_cri(log, TS, "stdout", "F",
                  "10.0.0.9 - - [24/Aug/2026:10:49:01 +0000] \"GET /b HTTP/1.1\" 404 5 \"-\" \"x\"");
    it_append_cri(log, TS, "stdout", "F",
                  "10.0.0.9 - - [24/Aug/2026:10:49:01 +0000] \"GET /c HTTP/1.1\" 200 5 \"-\" \"x\"");

    if (expect_lines(&e, 4, 8000)) {
        it_wait_settled(e.out, 600, 4000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 4);
        size_t glued = 0;
        for (size_t i = 0; i < l.count; i++) {
            char *m = it_json_str(l.line[i], "message");
            if (m && strstr(m, "\n"))
                glued++;
            free(m);
        }
        CHECK_U64(glued, 0);
        it_free_lines(&l);
    }
    /* Both parsers found their formats: the 404 access line is a warning,
     * the error-log line an error, with nobody naming nginx anywhere. */
    CHECK(it_wait_metric(e.port, "logagent_records_emitted_total{level=\"warn\"}", 1, 8000));
    CHECK(it_wait_metric(e.port, "logagent_records_emitted_total{level=\"error\"}", 1, 8000));

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    cp_env_stop(&ce);
    env_done(&e);
}

/* A Node console under auto: nothing is timestamp-led, so the joiner's
 * second lock -- Error lines and V8 frames -- is what keeps a stack one
 * record, while the app's stdout prose never locks and ships line by line. */
static void scenario_auto_joins_node_stacks(void)
{
    env e;
    env_init(&e);

    cp_env ce = { 0 };
    if (!cp_env_start_full(&e, &ce, nullptr, "1s",
                           "{\"kind\":\"LogConfigList\","
                           "\"metadata\":{\"resourceVersion\":\"50\"},\"items\":["
                           "{\"metadata\":{\"uid\":\"lc-auto\",\"namespace\":\"logagent-ns\","
                           "\"name\":\"default\",\"resourceVersion\":\"51\",\"generation\":1},"
                           "\"spec\":{\"multiline\":[{\"mode\":\"auto\"}],"
                           "\"parser\":[{\"mode\":\"auto\"}]}}]}")) {
        env_done(&e);
        return;
    }

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    cp_agent_config(&e, ce.fan);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_logconfig_rules{section=\"multiline\"}", 1, 8000));

    it_append_cri(log, TS, "stdout", "F", "handled hello 1 for customer cust-1");
    it_append_cri(log, TS, "stderr", "F", "Error: reservation failed for the current order");
    it_append_cri(log, TS, "stderr", "F",
                  "    at u (.next/server/app/api/boom/route.js:1:618)");
    it_append_cri(log, TS, "stderr", "F",
                  "    at r (.next/server/app/api/boom/route.js:1:702)");
    it_append_cri(log, TS, "stdout", "F", "handled hello 2 for customer cust-2");

    if (expect_lines(&e, 3, 8000)) {
        it_wait_settled(e.out, 600, 4000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 3);
        CHECK(has_message(&l, "Error: reservation failed for the current order\n"
                              "    at u (.next/server/app/api/boom/route.js:1:618)\n"
                              "    at r (.next/server/app/api/boom/route.js:1:702)"));
        CHECK(has_message(&l, "handled hello 1 for customer cust-1"));
        CHECK(has_message(&l, "handled hello 2 for customer cust-2"));
        it_free_lines(&l);
    }
    /* The joined stack parsed as the error it says it is. */
    CHECK(it_wait_metric(e.port, "logagent_records_emitted_total{level=\"error\"}", 1, 8000));

    env_stop(&e);
    unsetenv("NODE_NAME");
    free(log);
    cp_env_stop(&ce);
    env_done(&e);
}

/* A container that changes its voice mid-stream: Go's standard logger, then
 * Envoy access lines, then the standard logger again. The memo is not a
 * verdict -- every line ends up read by its own format, whatever the line
 * before it was. */
static void scenario_auto_re_detects_a_changed_voice(void)
{
    env e;
    env_init(&e);
    char *log = parse_env(&e, "parse:\n  text:\n    default: auto\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "2026/08/25 14:07:21 INFO GOMEMLIMIT is already set, skipping "
                  "package=github.com/KimMachineGun/automemlimit/memlimit "
                  "GOMEMLIMIT=1073741824");
    it_append_cri(log, TS, "stdout", "F",
                  "[2026-08-25T13:53:33.644Z] \"GET /boom HTTP/1.1\" 500 - via_upstream - "
                  "\"-\" 0 5 30 30 \"-\" \"oha/1.15.0\" "
                  "\"43250c38-af5d-4f06-937d-cc8a3673b6b3\" \"logdemo:8080\" "
                  "\"10.244.0.41:8080\" inbound|8080|| 127.0.0.6:41129 10.244.0.41:8080 "
                  "10.244.0.12:34012 - default");
    it_append_cri(log, TS, "stdout", "F",
                  "[2026-08-25T13:53:33.654Z] \"GET /ok HTTP/1.1\" 200 - via_upstream - "
                  "\"-\" 0 3 20 20 \"-\" \"oha/1.15.0\" "
                  "\"6c10e158-e78c-4f06-937d-cc8a3673b6b3\" \"logdemo:8080\" "
                  "\"10.244.0.41:8080\" inbound|8080|| 127.0.0.6:47123 10.244.0.41:8080 "
                  "10.244.0.12:34020 - default");
    it_append_cri(log, TS, "stdout", "F", "2026/08/25 14:07:22 WARN retrying istiod dial");

    if (expect_lines(&e, 4, 8000)) {
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 4);
        int info = 0, warn = 0, err = 0, bare = 0;
        for (size_t i = 0; i < l.count; i++) {
            char *s = it_json_str(l.line[i], "severity");
            if (!s)
                bare++;
            else if (strcmp(s, "INFO") == 0)
                info++;
            else if (strcmp(s, "WARNING") == 0)
                warn++;
            else if (strcmp(s, "ERROR") == 0)
                err++;
            free(s);
        }
        CHECK_U64((uint64_t)info, 2);
        CHECK_U64((uint64_t)warn, 1);
        CHECK_U64((uint64_t)err, 1);
        CHECK_U64((uint64_t)bare, 0);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* Bare prose is not a state: a line nobody recognises ships as a message
 * and moves nothing, so the logfmt line after "   Hello!" parses as logfmt
 * exactly as it would have without the interruption -- in both orders, as
 * many times as it happens. */
static void scenario_prose_between_voices_changes_nothing(void)
{
    env e;
    env_init(&e);
    char *log = parse_env(&e, "parse:\n  text:\n    default: auto\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "   Hello!");
    it_append_cri(log, TS, "stdout", "F", "level=info msg=\"first structured\" component=a");
    it_append_cri(log, TS, "stdout", "F", "just some words again");
    it_append_cri(log, TS, "stdout", "F", "level=warn msg=\"still structured\" component=a");

    if (expect_lines(&e, 4, 8000)) {
        it_lines l = it_read_lines(e.out);
        unsigned seen = 0;
        CHECK_U64(l.count, 4);
        for (size_t i = 0; i < l.count; i++) {
            char *m = it_json_str(l.line[i], "message");
            char *s = it_json_str(l.line[i], "severity");
            /* The prose keeps its bytes and gains no severity... */
            if (m && strcmp(m, "   Hello!") == 0) {
                CHECK(s == nullptr);
                seen++;
            }
            if (m && strcmp(m, "just some words again") == 0) {
                CHECK(s == nullptr);
                seen++;
            }
            /* ...and the structured lines around it stay structured. */
            if (m && strcmp(m, "first structured") == 0) {
                CHECK_STR(s ? s : "", "INFO");
                seen++;
            }
            if (m && strcmp(m, "still structured") == 0) {
                CHECK_STR(s ? s : "", "WARNING");
                seen++;
            }
            free(m);
            free(s);
        }
        /* Every guard above fired. Without this the case passes when the
         * message never matched -- a parser that put the whole raw line in
         * `message` skips all four and reports ok. */
        CHECK_U64(seen, 4);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* The istio sidecar's opening bars: a fresh file begins with one Go-standard
 * line on stderr before Envoy's access log ever speaks on stdout. The
 * banner must not decide the file -- the access lines carry the severity
 * their status implies from the very first one. This exact shape once
 * shipped six minutes of a sidecar's access logs with no severity at all. */
static void scenario_sidecar_banner_does_not_capture_the_file(void)
{
    env e;
    env_init(&e);
    char *log = parse_env(&e, "parse:\n  text:\n    default: auto\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stderr", "F",
                  "2026/08/25 14:07:21 INFO GOMEMLIMIT is already set, skipping "
                  "package=github.com/KimMachineGun/automemlimit/memlimit "
                  "GOMEMLIMIT=1073741824");
    it_append_cri(log, TS, "stdout", "F",
                  "2026-08-25T14:07:21.210225Z\tinfo\tFLAG: --concurrency=\"0\"");
    it_append_cri(log, TS, "stdout", "F",
                  "[2026-08-25T13:53:33.644Z] \"GET /boom HTTP/1.1\" 500 - via_upstream - "
                  "\"-\" 0 5 30 30 \"-\" \"oha/1.15.0\" "
                  "\"43250c38-af5d-4f06-937d-cc8a3673b6b3\" \"logdemo:8080\" "
                  "\"10.244.0.41:8080\" inbound|8080|| 127.0.0.6:41129 10.244.0.41:8080 "
                  "10.244.0.12:34012 - default");
    it_append_cri(log, TS, "stdout", "F",
                  "[2026-08-25T13:53:33.654Z] \"GET /ok HTTP/1.1\" 200 - via_upstream - "
                  "\"-\" 0 3 20 20 \"-\" \"oha/1.15.0\" "
                  "\"6c10e158-e78c-4f06-937d-cc8a3673b6b3\" \"logdemo:8080\" "
                  "\"10.244.0.41:8080\" inbound|8080|| 127.0.0.6:47123 10.244.0.41:8080 "
                  "10.244.0.12:34020 - default");

    if (expect_lines(&e, 4, 8000)) {
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 4);
        int with = 0, err = 0;
        for (size_t i = 0; i < l.count; i++) {
            char *s = it_json_str(l.line[i], "severity");
            if (s)
                with++;
            if (s && strcmp(s, "ERROR") == 0)
                err++;
            free(s);
        }
        /* Every record carries a severity -- the regression was all four
         * shipping bare. */
        CHECK_U64((uint64_t)with, 4);
        CHECK_U64((uint64_t)err, 1);
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A Go runtime dump under auto: the panic head locks go joining, the dump
 * arrives as one record, and a crash is fatal by its own admission. */
static void scenario_go_panic_is_one_fatal_record(void)
{
    env e;
    env_init(&e);
    char *log = parse_env(&e, "parse:\n"
                              "  text:\n"
                              "    default: auto\n"
                              "  multiline:\n"
                              "    default: auto\n"
                              "    flush_timeout: 300ms\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stderr", "F", "panic: runtime error: index out of range [5]");
    it_append_cri(log, TS, "stderr", "F", "");
    it_append_cri(log, TS, "stderr", "F", "goroutine 1 [running]:");
    it_append_cri(log, TS, "stderr", "F", "main.main()");
    it_append_cri(log, TS, "stderr", "F", "\t/app/main.go:12 +0x1d");

    if (expect_lines(&e, 1, 8000)) {
        it_wait_settled(e.out, 600, 4000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 1);
        CHECK(has_message(&l, "panic: runtime error: index out of range [5]\n\n"
                              "goroutine 1 [running]:\nmain.main()\n\t/app/main.go:12 +0x1d"));
        if (l.count == 1) {
            char *s = it_json_str(l.line[0], "severity");
            CHECK_STR(s ? s : "", "CRITICAL");
            free(s);
        }
        it_free_lines(&l);
    }
    CHECK(it_wait_metric(e.port, "logagent_records_emitted_total{level=\"fatal\"}", 1, 8000));

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* The LogConfig CRD is simply not installed: 404 on the LIST. That is a
 * working cluster -- the control plane becomes ready, serves pods, and says
 * so on a gauge rather than climbing an error backoff. */
static void scenario_logconfig_crd_absent(void)
{
    env    e;
    cp_env ce;
    env_init(&e);
    if (!cp_env_start(&e, &ce, nullptr, "1s")) {
        env_done(&e);
        return;
    }

    /* Readiness includes the LogConfig document, and adopted-absent counts:
     * "the cluster has no such API" is an answer. */
    bool ready = false;
    for (int i = 0; i < 80 && !ready; i++) {
        char *r = it_http_get(ce.tel, "/readyz");
        ready   = r && strstr(r, "200") != nullptr;
        free(r);
        if (!ready)
            it_sleep_ms(100);
    }
    CHECK(ready);

    unsigned long long v = 99;
    CHECK(it_metric(ce.tel, "logagent_cp_logconfig_available", &v));
    CHECK_U64(v, 0);
    v = 99;
    CHECK(it_metric(ce.tel, "logagent_cp_logconfigs", &v));
    CHECK_U64(v, 0);
    /* And none of this counted as an apiserver failure. */
    v = 99;
    it_metric(ce.tel, "logagent_cp_logconfig_errors_total", &v);
    CHECK_U64(v, 0);

    cp_env_stop(&ce);
    env_done(&e);
}

#define LC_LIST_ONE                                                                                \
    "{\"kind\":\"LogConfigList\",\"metadata\":{\"resourceVersion\":\"60\"},\"items\":["            \
    "{\"metadata\":{\"uid\":\"lc-one\",\"namespace\":\"prod\",\"name\":\"default\","             \
    "\"resourceVersion\":\"51\",\"generation\":1},"                                                \
    "\"spec\":{\"routes\":[{\"match\":{\"minSeverity\":\"error\"},\"sinks\":[\"loki\"]}]}}]}"

/* A control plane holding one LogConfig, for the cases about what happens to
 * it when the apiserver stops agreeing. Returns the telemetry port, or 0. */
static int cp_holding_one_logconfig(env *e, it_stub *api, it_proc *cp)
{
    int  api_port = next_port();
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e->root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(api, api_port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(api, CP_TWO_PODS);
    it_stub_set_logconfigs(api, LC_LIST_ONE);

    /* The control plane's own namespace is the cluster tier's, and without
     * one it does not watch LogConfigs at all. */
    setenv("POD_NAMESPACE", "logagent-ns", 1);
    int tel = 0;
    /* Relisted every second, so that what the apiserver says next is heard
     * within the second. */
    int fan = cp_start(e, cp, api_port, &tel, "  logconfigs:\n    resync: 1s\n");
    unsetenv("POD_NAMESPACE");
    if (fan < 0)
        return 0;
    CHECK(it_wait_metric(tel, "logagent_cp_logconfigs", 1, 8000));
    return tel;
}

/* A LogConfig list refused with a 403 after it has been answered: a role
 * that lost the verb in a rollout, an authorization webhook that failed for
 * a moment. What the control plane holds is what it was last told, and it
 * keeps holding it -- every agent's parsers and routes stay as they were --
 * while the staleness gauge climbs, which is what says something is wrong.
 * Adopting the empty set instead would strip every application of its
 * configuration for as long as the refusal lasted, and on the strength of
 * an answer that says nothing about what exists. */
static void scenario_cp_a_refused_logconfig_list_keeps_what_is_held(void)
{
    env e;
    env_init(&e);
    it_stub api;
    it_proc cp  = { 0 };
    int     tel = cp_holding_one_logconfig(&e, &api, &cp);
    if (!tel) {
        it_stub_stop(&api);
        env_done(&e);
        return;
    }

    unsigned before = it_stub_logconfig_lists(&api);
    it_stub_refuse_logconfig_list(&api, 403);
    for (int waited = 0; waited < 15000 && it_stub_logconfig_lists(&api) < before + 3; waited += 50)
        it_sleep_ms(50);
    CHECK(it_stub_logconfig_lists(&api) >= before + 3); /* refused, and asked again */

    CHECK_U64(metric_now(tel, "logagent_cp_logconfigs"), 1);
    CHECK_U64(metric_now(tel, "logagent_cp_logconfig_available"), 1);
    CHECK(metric_now(tel, "logagent_cp_logconfig_stale_seconds") >= 2);
    CHECK(metric_now(tel, "logagent_cp_logconfig_errors_total") >= 1);

    /* And once the list is answered again, it is the truth again. */
    it_stub_refuse_logconfig_list(&api, 0);
    bool fresh = false;
    for (int i = 0; i < 100 && !fresh; i++) {
        fresh = metric_now(tel, "logagent_cp_logconfig_stale_seconds") <= 1;
        if (!fresh)
            it_sleep_ms(100);
    }
    CHECK(fresh);
    CHECK_U64(metric_now(tel, "logagent_cp_logconfigs"), 1);

    it_kill(&cp);
    it_stub_stop(&api);
    env_done(&e);
}

/* A control plane started while the apiserver refuses the LogConfig list for
 * a moment -- a 404 while it registers its CRDs again after a restart of its
 * own, a 403 while an authorization webhook comes up -- and answers it a few
 * seconds later. The refusal is asked again before it is believed, and the
 * control plane is not ready meanwhile. Believing the first, it was ready at
 * once with a document holding none of the cluster's LogConfigs, handed that
 * to every agent that subscribed, and looked again five minutes later. */
static void scenario_cp_a_refused_first_logconfig_list_is_asked_again(void)
{
    static const int refusals[] = { 404, 403 };
    for (size_t r = 0; r < _Countof(refusals); r++) {
        env e;
        env_init(&e);
        it_stub api;
        int     api_port = next_port();
        char    dir[PATH_MAX];
        snprintf(dir, sizeof(dir), "%s/apistub", e.root);
        CHECK(it_mkdirs(dir) == 0);
        CHECK(it_stub_start_mode(&api, api_port, dir, 200, IT_STUB_APISERVER));
        it_stub_set_pods(&api, CP_TWO_PODS);
        it_stub_set_logconfigs(&api, LC_LIST_ONE);
        it_stub_refuse_logconfig_list(&api, refusals[r]);

        setenv("POD_NAMESPACE", "logagent-ns", 1);
        it_proc cp  = { 0 };
        int     tel = 0;
        int     fan = cp_start(&e, &cp, api_port, &tel, "  logconfigs:\n    resync: 1s\n");
        unsetenv("POD_NAMESPACE");
        if (fan < 0) {
            it_stub_stop(&api);
            env_done(&e);
            return;
        }

        /* Refused twice, and not ready for it. */
        for (int waited = 0; waited < 10000 && it_stub_logconfig_lists(&api) < 2; waited += 20)
            it_sleep_ms(20);
        CHECK(it_stub_logconfig_lists(&api) >= 2);
        char *ready = it_http_get(tel, "/readyz");
        CHECK(ready && strstr(ready, "200") == nullptr);
        free(ready);
        CHECK_U64(metric_now(tel, "logagent_cp_logconfig_errors_total"), 0);

        /* The refusal is over, and the LogConfig is there. */
        it_stub_refuse_logconfig_list(&api, 0);
        CHECK(it_wait_metric(tel, "logagent_cp_logconfigs", 1, 8000));
        CHECK_U64(metric_now(tel, "logagent_cp_logconfig_available"), 1);

        it_kill(&cp);
        it_stub_stop(&api);
        env_done(&e);
    }
}

/* The same list answered 404 after it has been answered with resources. That
 * is what an uninstalled CRD looks like -- and also what an apiserver says for
 * a moment while it restarts and has not yet registered the CRDs it serves.
 * The first does not need to be believed at once and the second must not be,
 * so a 404 is believed when it has persisted: three answers in a row, which
 * the error backoff spreads over two seconds and more. Then the empty set is
 * adopted, as it would have been had the CRD never been there. */
static void scenario_cp_a_logconfig_404_is_believed_when_it_persists(void)
{
    env e;
    env_init(&e);
    it_stub api;
    it_proc cp  = { 0 };
    int     tel = cp_holding_one_logconfig(&e, &api, &cp);
    if (!tel) {
        it_stub_stop(&api);
        env_done(&e);
        return;
    }

    unsigned before = it_stub_logconfig_lists(&api);
    it_stub_set_logconfigs(&api, ""); /* an unseeded list is a 404 */
    for (int waited = 0; waited < 10000 && it_stub_logconfig_lists(&api) < before + 1; waited += 20)
        it_sleep_ms(20);
    CHECK(it_stub_logconfig_lists(&api) >= before + 1);
    /* The first 404 is in, and changes nothing -- as seen past the store's
     * debounce, and before a third 404 could have come: the retries are a
     * second and two apart, a quarter either way. */
    it_sleep_ms(700);
    CHECK_U64(metric_now(tel, "logagent_cp_logconfigs"), 1);
    CHECK_U64(metric_now(tel, "logagent_cp_logconfig_available"), 1);

    bool gone = false;
    for (int i = 0; i < 200 && !gone; i++) {
        gone = metric_now(tel, "logagent_cp_logconfigs") == 0;
        if (!gone)
            it_sleep_ms(100);
    }
    CHECK(gone);
    CHECK_U64(metric_now(tel, "logagent_cp_logconfig_available"), 0);
    /* Three answers at least, and none of the waiting was taken for a cluster
     * without the CRD. */
    CHECK(it_stub_logconfig_lists(&api) >= before + 3);

    it_kill(&cp);
    it_stub_stop(&api);
    env_done(&e);
}

/* Two resources, one broken: the broken one is skipped with its reason
 * written to its status, the valid one compiles, and the metrics say which
 * is which. Per-resource failure is the whole safety story here. */
#define LC_LIST_TWO                                                                                \
    "{\"kind\":\"LogConfigList\",\"metadata\":{\"resourceVersion\":\"50\"},\"items\":["            \
    "{\"metadata\":{\"uid\":\"lc-good\",\"namespace\":\"prod\",\"name\":\"default\","            \
    "\"resourceVersion\":\"41\",\"generation\":1},"                                                \
    "\"spec\":{\"routes\":[{\"match\":{\"minSeverity\":\"error\"},\"sinks\":[\"loki\"]}]}},"       \
    "{\"metadata\":{\"uid\":\"lc-bad\",\"namespace\":\"logagent-ns\",\"name\":\"sneaky\","       \
    "\"resourceVersion\":\"42\",\"generation\":1},"                                                \
    "\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"x\"}},"                                    \
    "\"routes\":[{\"action\":\"drop\"}]}}]}"

static void scenario_logconfig_compiles_and_writes_status(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, api_port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, CP_TWO_PODS);
    it_stub_set_logconfigs(&api, LC_LIST_TWO);

    setenv("POD_NAMESPACE", "logagent-ns", 1);
    it_proc cp  = { 0 };
    int     tel = 0;
    int     fan = cp_start(&e, &cp, api_port, &tel, "");
    unsetenv("POD_NAMESPACE");
    if (fan < 0) {
        it_stub_stop(&api);
        env_done(&e);
        return;
    }

    CHECK(it_wait_metric(tel, "logagent_cp_logconfigs", 2, 8000));
    CHECK(it_wait_metric(tel, "logagent_cp_logconfigs_rejected", 1, 8000));
    CHECK(it_wait_metric(tel, "logagent_cp_logconfig_available", 1, 8000));
    CHECK(it_wait_metric(tel, "logagent_cp_logconfig_generation", 1, 8000));

    /* Both resources get their verdict written -- Accepted is a verdict too. */
    bool wrote = false;
    for (int i = 0; i < 80 && !wrote; i++) {
        wrote = it_stub_logconfig_statuses(&api) >= 2;
        if (!wrote)
            it_sleep_ms(100);
    }
    CHECK(wrote);
    CHECK(it_wait_metric(tel, "logagent_cp_logconfig_status_writes_total", 2, 8000));

    char captured[8192] = { 0 };
    it_stub_logconfig_status_body(&api, captured, sizeof(captured));
    CHECK(strstr(captured, "SelectorInControlPlaneNamespace") != nullptr);
    CHECK(strstr(captured, "\"accepted\":\"True\"") != nullptr);
    CHECK(strstr(captured, "\"tier\":\"namespace\"") != nullptr);

    it_kill(&cp);
    it_stub_stop(&api);
    env_done(&e);
}

static void scenario_cp_survives_sighup(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, api_port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api, CP_POD_LIST("checkout"));

    it_proc cp  = { 0 };
    int     tel = 0;
    int     fan = cp_start(&e, &cp, api_port, &tel, "");
    if (fan < 0) {
        it_stub_stop(&api);
        env_done(&e);
        return;
    }
    CHECK(it_wait_metric(tel, "logagent_k8s_lists_total", 1, 8000));

    it_signal(&cp, SIGHUP);
    it_sleep_ms(400);

    /* Still there, and still holding the cluster. */
    unsigned long long pods = 0;
    CHECK(it_metric(tel, "logagent_cp_pods", &pods));
    CHECK_U64(pods, 1);

    /* And it goes down on a signal that does mean go down. */
    it_signal(&cp, SIGTERM);
    int rc = it_wait(&cp, 10000);
    CHECK_U64(rc, 0);
    cp.pid = -1;

    it_stub_stop(&api);
    env_done(&e);
}

static void scenario_k8s_static_pod(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));

    /* The apiserver reports the mirror pod's UID. The log directory below is
     * named with the manifest hash instead -- 32 hex characters and no dashes,
     * which is what a kubelet writes for a static pod. */
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                     "\"items\":[{\"metadata\":{\"uid\":\"" UID_A
                     "\",\"namespace\":\"kube-system\",\"name\":\"etcd-node-1\","
                     "\"resourceVersion\":\"1\","
                     "\"labels\":{\"component\":\"etcd\",\"tier\":\"control-plane\"},"
                     "\"annotations\":{\"logagent.dev/sinks\":\"out\"}}}]}");

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *log = it_make_container_dir(e.root, "kube-system", "etcd-node-1",
                                      "5f9c0824dcf81b0c9646a94e83c1ec64", "etcd", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    write_lines(log, 1, "static pods have identities too");

    if (expect_lines(&e, 1, 8000)) {
        it_lines l   = it_read_lines(e.out);
        /* "component" is the last resort in the app list, and for a control
         * plane pod it is the only name there is. */
        char *app = it_json_str(l.line[0], "app");
        CHECK_STR(app ? app : "", "etcd");
        free(app);
        /* And the same lookup carries the component dimension. */
        char *comp = it_json_str(l.line[0], "component");
        CHECK_STR(comp ? comp : "", "etcd");
        free(comp);
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* The release and the piece of it, beside the application, from the labels
 * Kubernetes recommends for exactly this. One name cannot say that a cluster
 * runs two Prometheuses and that this line came from the alert manager of the
 * second one. */
static void scenario_k8s_workload_dimensions(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                     "\"items\":[{\"metadata\":{\"uid\":\"" UID_A
                     "\",\"namespace\":\"prod\",\"name\":\"api-0\",\"resourceVersion\":\"1\","
                     "\"labels\":{\"app.kubernetes.io/name\":\"prometheus\","
                     "\"app.kubernetes.io/instance\":\"prometheus-prod\","
                     "\"app.kubernetes.io/component\":\"alertmanager\"}}}]}");

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    write_lines(log, 1, "which prometheus, and which half of it");

    if (expect_lines(&e, 1, 8000)) {
        it_lines l = it_read_lines(e.out);
        struct {
            const char *key, *want;
        } EXPECT[] = {
            { "app", "prometheus" },
            { "instance", "prometheus-prod" },
            { "component", "alertmanager" },
        };
        for (size_t i = 0; i < _Countof(EXPECT); i++) {
            char *got = it_json_str(l.line[0], EXPECT[i].key);
            CHECK_STR(got ? got : "", EXPECT[i].want);
            free(got);
        }
        it_free_lines(&l);
    }

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}


/* ------------------------------------------------- routing on content -- */

/* The use case this exists for, written the way an operator would write it:
 * a high-volume sidecar whose logs all go to the cheap destination, except the
 * ones that are actually interesting, which go to both.
 *
 * "loki" and "gcp" here are two files, because what is under test is the
 * routing decision and not the wire format of either sink. */
static void scenario_route_istio_by_response_code(void)
{
    env e;
    env_init(&e);

    char gcp[PATH_MAX];
    snprintf(gcp, sizeof(gcp), "%s/gcp.ndjson", e.root);

    char *proxy = it_make_container_dir(e.root, "prod", "api-0", UID_A, "istio-proxy", "0.log");
    char *app   = it_make_container_dir(e.root, "prod", "api-0", UID_A, "server", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  json: { enabled: true }\n"
               "sinks:\n"
               "  - { name: loki, type: stdout, path: \"%s\" }\n"
               "  - { name: gcp, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - match: { container: istio-proxy, field: \"response_code!=2*\" }\n"
               "    sinks: [loki, gcp]\n"
               "  - match: { container: istio-proxy }\n"
               "    sinks: [loki]\n"
               "  - match: {}\n"
               "    sinks: [loki, gcp]\n",
               e.out, gcp);
    env_start_config(&e);

    it_append_cri(proxy, TS, "stdout", "F",
                  "{\"msg\":\"ok-1\",\"response_code\":200,\"path\":\"/healthz\"}");
    it_append_cri(proxy, TS, "stdout", "F",
                  "{\"msg\":\"ok-2\",\"response_code\":204,\"path\":\"/\"}");
    it_append_cri(proxy, TS, "stdout", "F",
                  "{\"msg\":\"bad-1\",\"response_code\":503,\"path\":\"/api\"}");
    it_append_cri(proxy, TS, "stdout", "F",
                  "{\"msg\":\"bad-2\",\"response_code\":404,\"path\":\"/missing\"}");
    /* A proxy line with no response code at all: not a 2xx, so it counts as
     * interesting rather than being silently swallowed. */
    it_append_cri(proxy, TS, "stdout", "F", "{\"msg\":\"no-code\",\"event\":\"shutdown\"}");
    it_append_cri(app, TS, "stdout", "F", "{\"msg\":\"from-the-app\"}");

    CHECK(expect_lines(&e, 6, 8000));
    CHECK(it_wait_lines(gcp, 4, 8000));
    it_wait_settled(gcp, 600, 3000);

    it_lines all = it_read_lines(e.out);
    it_lines few = it_read_lines(gcp);

    /* Everything reached the cheap destination. */
    CHECK_U64(all.count, 6);

    /* Only the interesting ones reached the expensive one. */
    CHECK_U64(few.count, 4);
    CHECK(has_message(&few, "bad-1"));
    CHECK(has_message(&few, "bad-2"));
    CHECK(has_message(&few, "no-code"));
    CHECK(has_message(&few, "from-the-app"));
    CHECK(!has_message(&few, "ok-1"));
    CHECK(!has_message(&few, "ok-2"));

    it_free_lines(&all);
    it_free_lines(&few);

    env_stop(&e);
    free(proxy);
    free(app);
    env_done(&e);
}

/* The positive form of the same condition. */
static void scenario_route_by_field_value(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  json: { enabled: true }\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: { field: \"tenant=acme\" }, sinks: [out] }\n"
               "  - { match: { field: \"debug\" }, action: drop }\n"
               "  - { match: {}, action: drop }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"kept\",\"tenant\":\"acme\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"other\",\"tenant\":\"globex\"}");
    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"dropped\",\"debug\":\"true\"}");
    it_append_cri(log, TS, "stdout", "F", "plain text, no fields at all");

    if (expect_lines(&e, 1, 8000)) {
        it_wait_settled(e.out, 600, 3000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 1);
        CHECK(has_message(&l, "kept"));
        it_free_lines(&l);
    }

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A pod can name its own destinations, which is the point: the routing table
 * is cluster-wide and the knowledge of what a workload's logs are worth is
 * not. */
static void scenario_pod_annotation_overrides_sinks(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                     "\"items\":[{\"metadata\":{\"uid\":\"" UID_A
                     "\",\"namespace\":\"prod\",\"name\":\"api-0\",\"resourceVersion\":\"1\","
                     "\"labels\":{\"app\":\"checkout\"},"
                     "\"annotations\":{\"logagent.dev/sinks\":\"cheap\"}}}]}");

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char expensive[PATH_MAX];
    snprintf(expensive, sizeof(expensive), "%s/expensive.ndjson", e.root);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               /* The production grace waits two seconds for a pod list before
                * reading anything. These cases either have a stub that answers
                * at once or one that never will, so there is nothing to wait
                * for. */
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: cheap, type: stdout, path: \"%s\" }\n"
               "  - { name: expensive, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [cheap, expensive] }\n",
               port, token, e.out, expensive);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    write_lines(log, 3, "only where the pod asked");

    CHECK(expect_lines(&e, 3, 8000));
    it_wait_settled(e.out, 600, 3000);

    /* The route said both; the pod said one. */
    CHECK_U64(it_count_lines(expensive), 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* A typo in the annotation is a typo, not a request to ship nowhere. A value
 * naming only sinks that do not exist leaves the table in charge -- and says
 * so, because a workload whose logs quietly stopped is the failure this
 * exists to prevent. */
static void scenario_pod_annotation_typo_routes_by_the_table(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                     "\"items\":[{\"metadata\":{\"uid\":\"" UID_A
                     "\",\"namespace\":\"prod\",\"name\":\"api-0\",\"resourceVersion\":\"1\","
                     "\"labels\":{\"app\":\"checkout\"},"
                     "\"annotations\":{\"logagent.dev/sinks\":\"cheep\"}}}]}");

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char expensive[PATH_MAX];
    snprintf(expensive, sizeof(expensive), "%s/expensive.ndjson", e.root);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: cheap, type: stdout, path: \"%s\" }\n"
               "  - { name: expensive, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [cheap] }\n",
               port, token, e.out, expensive);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    write_lines(log, 3, "where the table says");

    /* The table's answer, not silence. */
    CHECK(expect_lines(&e, 3, 8000));
    it_wait_settled(e.out, 600, 3000);
    CHECK_U64(it_count_lines(expensive), 0);
    CHECK(agent_logged(&e, "names no configured sink; routing by the table", 5000));

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* The annotation stands in for the table's whole verdict, a drop rule
 * included. Consulting the table first and letting its drop win would make
 * "override whatever the table decided" true only for rules that deliver. */
static void scenario_pod_annotation_beats_a_drop_rule(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                     "\"items\":[{\"metadata\":{\"uid\":\"" UID_A
                     "\",\"namespace\":\"prod\",\"name\":\"api-0\",\"resourceVersion\":\"1\","
                     "\"labels\":{\"app\":\"checkout\"},"
                     "\"annotations\":{\"logagent.dev/sinks\":\"cheap\"}}}]}");

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char expensive[PATH_MAX];
    snprintf(expensive, sizeof(expensive), "%s/expensive.ndjson", e.root);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: cheap, type: stdout, path: \"%s\" }\n"
               "  - { name: expensive, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {container: app}, action: drop }\n"
               "  - { match: {}, sinks: [expensive] }\n",
               port, token, e.out, expensive);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    write_lines(log, 3, "the pod's answer, not the table's");

    CHECK(expect_lines(&e, 3, 8000));
    it_wait_settled(e.out, 600, 3000);
    CHECK_U64(it_count_lines(expensive), 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

/* And a pod can ask for nothing at all, which is how a workload opts out
 * without anybody editing the cluster's routing table. */
/* Setting enrich.sink_annotation to the empty string is the documented way to
 * turn the mechanism off, and it is not on the reload refusal list -- so it has
 * to reach files that are already open. A source that resolved an override
 * before the reload would otherwise keep routing by it for the life of the
 * file, which is the "accepted and then ignored" outcome the reference says
 * cannot exist. */
static void scenario_reload_disables_pod_annotation(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                     "\"items\":[{\"metadata\":{\"uid\":\"" UID_A
                     "\",\"namespace\":\"prod\",\"name\":\"api-0\",\"resourceVersion\":\"1\","
                     "\"labels\":{\"app\":\"checkout\"},"
                     "\"annotations\":{\"logagent.dev/sinks\":\"cheap\"}}}]}");

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char expensive[PATH_MAX];
    snprintf(expensive, sizeof(expensive), "%s/expensive.ndjson", e.root);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

#define ANN_CONFIG(annotation_line)                                                                \
    "input:\n"                                                                                     \
    "  start_position: beginning\n"                                                                \
    "enrich:\n" annotation_line                                                                    \
    "  kubernetes:\n"                                                                              \
    "    enabled: true\n"                                                                          \
    "    plaintext: true\n"                                                                        \
    "    startup_grace: 200ms\n"                                                                   \
    "    endpoint: \"127.0.0.1:%d\"\n"                                                             \
    "    token_file: \"%s\"\n"                                                                     \
    "sinks:\n"                                                                                     \
    "  - { name: cheap, type: stdout, path: \"%s\" }\n"                                            \
    "  - { name: expensive, type: stdout, path: \"%s\" }\n"                                        \
    "routes:\n"                                                                                    \
    "  - { match: {}, sinks: [cheap, expensive] }\n"

    env_config(&e, ANN_CONFIG(""), port, token, e.out, expensive);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    it_append_cri(log, TS, "stdout", "F", "while the annotation is honoured");
    CHECK(expect_lines(&e, 1, 8000));
    it_wait_settled(e.out, 600, 3000);
    CHECK_U64(it_count_lines(expensive), 0); /* the pod asked for cheap only */

    /* Off, on a file that is already open and has already resolved. */
    env_config(&e, ANN_CONFIG("  sink_annotation: \"\"\n"), port, token, e.out, expensive);
    it_signal(&e.proc, SIGHUP);
    CHECK(it_wait_metric(e.port, "logagent_config_reloads_total{outcome=\"applied\"}", 1, 8000));

    it_append_cri(log, TS, "stdout", "F", "after the mechanism is off");
    CHECK(expect_lines(&e, 2, 8000));
    /* Wait for the sink itself: the two flush independently, so cheap having
     * the line says nothing about expensive, and settling on a file that does
     * not exist yet settles instantly at empty. */
    CHECK(it_wait_lines(expensive, 1, 8000));
    it_wait_settled(expensive, 600, 3000);

    /* The routing table said both, and nothing overrides it any more. */
    it_lines l = it_read_lines(expensive);
    CHECK(has_message(&l, "after the mechanism is off"));
    CHECK(!has_message(&l, "while the annotation is honoured"));
    it_free_lines(&l);

#undef ANN_CONFIG

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}

static void scenario_pod_annotation_none_drops(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                     "\"items\":[{\"metadata\":{\"uid\":\"" UID_A
                     "\",\"namespace\":\"prod\",\"name\":\"api-0\",\"resourceVersion\":\"1\","
                     "\"annotations\":{\"logagent.dev/sinks\":\"none\"}}}]}");

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  # Off: this case is about the annotation reaching the routing\n"
               "  # decision, which is only observable while the file is read.\n"
               "  skip_unrouted: false\n"
               "enrich:\n"
               "  kubernetes:\n"
               "    enabled: true\n"
               "    plaintext: true\n"
               /* The production grace waits two seconds for a pod list before
                * reading anything. These cases either have a stub that answers
                * at once or one that never will, so there is nothing to wait
                * for. */
               "    startup_grace: 200ms\n"
               "    endpoint: \"127.0.0.1:%d\"\n"
               "    token_file: \"%s\"\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               port, token, e.out);
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    write_lines(log, 3, "nowhere at all");

    /* Unlabelled: this configuration did not ask for workload metrics. */
    CHECK(it_wait_metric(e.port, "logagent_records_dropped_total{reason=\"routing_rule\"}", 3,
                         8000));
    CHECK_U64(it_count_lines(e.out), 0);

    env_stop(&e);
    unsetenv("NODE_NAME");
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}


/* The same split as scenario_route_istio_by_response_code, but the access log
 * is Envoy's own text format rather than JSON -- which is what a mesh writes
 * unless somebody reconfigures it to suit the log agent. */
static void scenario_route_istio_text_access_log(void)
{
    env e;
    env_init(&e);

    char gcp[PATH_MAX];
    snprintf(gcp, sizeof(gcp), "%s/gcp.ndjson", e.root);

    char *proxy = it_make_container_dir(e.root, "prod", "api-0", UID_A, "istio-proxy", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  json: { enabled: true }\n"
               "  text:\n"
               "    rules:\n"
               "      - { match: { container: istio-proxy }, mode: istio }\n"
               "sinks:\n"
               "  - { name: loki, type: stdout, path: \"%s\" }\n"
               "  - { name: gcp, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - match: { container: istio-proxy, field: \"response_code!=2*\" }\n"
               "    sinks: [loki, gcp]\n"
               "  - match: { container: istio-proxy }\n"
               "    sinks: [loki]\n",
               e.out, gcp);
    env_start_config(&e);

    it_append_cri(proxy, TS, "stdout", "F",
                  "[2026-08-22T13:21:06.558Z] \"GET /ok HTTP/1.1\" 200 - via_upstream - \"-\" "
                  "0 3 0 0 \"-\" \"curl/8.14.1\" \"id-1\" \"logdemo:8080\" "
                  "\"10.244.0.26:8080\" inbound|8080|| 127.0.0.6:1 10.244.0.26:8080 "
                  "10.244.0.27:2 - default");
    it_append_cri(proxy, TS, "stdout", "F",
                  "[2026-08-22T13:21:06.564Z] \"GET /boom HTTP/1.1\" 500 - via_upstream - "
                  "\"-\" 0 5 0 0 \"-\" \"curl/8.14.1\" \"id-2\" \"logdemo:8080\" "
                  "\"10.244.0.26:8080\" inbound|8080|| 127.0.0.6:1 10.244.0.26:8080 "
                  "10.244.0.27:2 - default");
    /* And one of the sidecar's own lines, which is a different format again. */
    it_append_cri(proxy, TS, "stdout", "F",
                  "2026-08-22T13:20:12.346879Z\twarn\tads\tsomething odd");

    CHECK(expect_lines(&e, 3, 8000));
    CHECK(it_wait_lines(gcp, 2, 8000));
    it_wait_settled(gcp, 600, 3000);

    it_lines few = it_read_lines(gcp);
    CHECK_U64(few.count, 2);

    /* The 500 went to both, with the severity its status code implies. */
    bool saw_error = false, saw_warn = false;
    for (size_t i = 0; i < few.count; i++) {
        char *sev = it_json_str(few.line[i], "severity");
        if (sev && strcmp(sev, "ERROR") == 0)
            saw_error = true;
        if (sev && strcmp(sev, "WARNING") == 0)
            saw_warn = true;
        free(sev);
    }
    CHECK(saw_error); /* the 500 access log */
    CHECK(saw_warn);  /* the sidecar's own warn line, which has no status code */
    it_free_lines(&few);

    env_stop(&e);
    free(proxy);
    env_done(&e);
}


/* Whatever the parsers make of a line, the line still ships. Every parser is
 * allowed to decline -- that is what "not JSON" and "not logfmt" mean -- and
 * what is left at the end is a log line, which is a message. */
static void scenario_unparseable_lines_still_ship(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  json: { enabled: true }\n"
               "  text: { default: logfmt }\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    /* Neither JSON nor logfmt nor anything else with a name. */
    it_append_cri(log, TS, "stdout", "F", "a plain sentence with no structure at all");
    it_append_cri(log, TS, "stdout", "F", "{not quite json");
    it_append_cri(log, TS, "stdout", "F", "===============");
    it_append_cri(log, TS, "stdout", "F", "  ");

    if (expect_lines(&e, 4, 8000)) {
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 4);
        CHECK(has_message(&l, "a plain sentence with no structure at all"));
        CHECK(has_message(&l, "{not quite json"));
        CHECK(has_message(&l, "==============="));
        it_free_lines(&l);
    }

    /* The series is created on the first such drop, so its absence is the
     * proof: reading it and comparing to zero would also pass when the
     * family was renamed out from under the query. */
    unsigned long long dropped = 0;
    CHECK(!it_metric(e.port, "logagent_records_dropped_total{reason=\"routing_rule\"}", &dropped));

    env_stop(&e);
    free(log);
    env_done(&e);
}


/* Two overlapping intentions, expressed in one ordered table:
 *
 *   - every sidecar in the cluster: 5xx to both destinations, the rest to the
 *     cheap one only;
 *   - the ingress sidecars: everything to both, whatever the status.
 *
 * First match wins, so the exception goes above the rule it is an exception
 * to. A table where the general rule came first would make the specific one
 * dead code, which is the failure mode ordered rules trade for.
 */
static void scenario_route_istio_ingress_exception(void)
{
    env e;
    env_init(&e);

    char gcp[PATH_MAX];
    snprintf(gcp, sizeof(gcp), "%s/gcp.ndjson", e.root);

    char *mesh    = it_make_container_dir(e.root, "prod", "api-0", UID_A, "istio-proxy", "0.log");
    char *ingress = it_make_container_dir(e.root, "istio-ingress", "gw-0", UID_B, "istio-proxy",
                                          "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "parse:\n"
               "  json: { enabled: true }\n"
               "  text:\n"
               "    rules:\n"
               "      - { match: { container: istio-proxy }, mode: istio }\n"
               "sinks:\n"
               "  - { name: loki, type: stdout, path: \"%s\" }\n"
               "  - { name: gcp, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - match: { namespace: istio-ingress, container: istio-proxy }\n"
               "    sinks: [loki, gcp]\n"
               "  - match: { container: istio-proxy, field: \"response_code=5*\" }\n"
               "    sinks: [loki, gcp]\n"
               "  - match: { container: istio-proxy }\n"
               "    sinks: [loki]\n"
               "  - match: {}\n"
               "    sinks: [loki, gcp]\n",
               e.out, gcp);
    env_start_config(&e);

    /* Envoy's own text format, as a mesh writes it with no reconfiguration --
     * the path is what each line is identified by below. */
#define ACCESS(path_, code_)                                                                  \
    "[2026-08-22T13:21:06.558Z] \"GET " path_ " HTTP/1.1\" " code_ " - via_upstream - "        \
    "\"-\" 0 3 0 0 \"-\" \"curl/8.14.1\" \"id\" \"logdemo:8080\" \"10.244.0.26:8080\" "         \
    "inbound|8080|| 127.0.0.6:1 10.244.0.26:8080 10.244.0.27:2 - default"

    it_append_cri(mesh, TS, "stdout", "F", ACCESS("/mesh-200", "200"));
    it_append_cri(mesh, TS, "stdout", "F", ACCESS("/mesh-404", "404"));
    it_append_cri(mesh, TS, "stdout", "F", ACCESS("/mesh-503", "503"));
    it_append_cri(ingress, TS, "stdout", "F", ACCESS("/gw-200", "200"));
    it_append_cri(ingress, TS, "stdout", "F", ACCESS("/gw-500", "500"));
#undef ACCESS

    CHECK(expect_lines(&e, 5, 8000));
    CHECK(it_wait_lines(gcp, 3, 8000));
    it_wait_settled(gcp, 600, 3000);

    it_lines all = it_read_lines(e.out);
    it_lines few = it_read_lines(gcp);

    /* Everything is in Loki, 5xx included. */
    CHECK_U64(all.count, 5);

    /* Cloud Logging has the mesh's 5xx and both of the gateway's lines -- and
     * not the mesh's 200 or its 404. */
    CHECK_U64(few.count, 3);
    CHECK(count_containing(&few, "/mesh-503") == 1);
    CHECK(count_containing(&few, "/gw-200") == 1);
    CHECK(count_containing(&few, "/gw-500") == 1);
    CHECK(count_containing(&few, "/mesh-200") == 0);
    CHECK(count_containing(&few, "/mesh-404") == 0);

    /* And the severity each status implies came through with them. */
    CHECK(count_containing(&few, "\"severity\":\"ERROR\"") == 2);

    it_free_lines(&all);
    it_free_lines(&few);

    env_stop(&e);
    free(mesh);
    free(ingress);
    env_done(&e);
}


/* A container's last bytes with no newline after them.
 *
 * The newline is never coming: the file has been rotated away and whoever was
 * writing to it has gone. Those bytes are still a log line and they still ship
 * -- and, less obviously, the source has to be closable with them in it. The
 * close gate used to require an empty line buffer, so a file that ended
 * mid-line kept its descriptor, its inotify watch and its slot in the source
 * table for the life of the process. */
static void scenario_rotation_without_a_final_newline(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    env_start(&e, "beginning");

    it_append_cri(p, TS, "stdout", "F", "complete-line");
    if (!expect_lines(&e, 1, 8000))
        goto out;

    /* No trailing newline: a CRI record that stops half way. */
    char partial[256];
    int  n = snprintf(partial, sizeof(partial), "%s stdout F truncated-tail", TS);
    CHECK(it_append(p, partial, (size_t)n) == 0);

    char rotated[PATH_MAX];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", p);
    CHECK(rename(p, rotated) == 0);

    /* The scan finds it gone, the linger expires, and what is left is emitted
     * rather than held. */
    if (expect_lines(&e, 2, 15000)) {
        it_lines l = it_read_lines(e.out);
        CHECK(has_message(&l, "truncated-tail"));
        it_free_lines(&l);
    }

    /* And the file is actually let go of, which is the half that leaked. */
    CHECK(it_wait_metric_below(e.port, "logagent_files_open", 1, 8000));

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

/* The same, when the last line is longer than max_line_bytes: its head is a
 * record, and the rest is thrown away as it is read and settled by its
 * newline -- which a file rotated away will never have. Settled when the file
 * goes, or the position rests at the cut and the rotated file is owed those
 * bytes on every scan: adopted, read, let go, adopted again. */
static void scenario_rotation_ending_inside_a_cut_line(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  max_line_bytes: 1024\n"
               "  max_record_bytes: 1024\n"
               "  scan_interval: 200ms\n"
               "  rotated_linger: 200ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(p, TS, "stdout", "F", "complete-line");
    static char head[1600];
    int         n = snprintf(head, sizeof(head), "%s stdout F ", TS);
    memset(head + n, 'x', sizeof(head) - (size_t)n);
    CHECK(it_append(p, head, sizeof(head)) == 0);
    if (!expect_lines(&e, 2, 8000))
        goto out;

    char rotated[PATH_MAX];
    snprintf(rotated, sizeof(rotated), "%s.20260821-120000", p);
    CHECK(rename(p, rotated) == 0);
    CHECK(it_wait_metric_below(e.port, "logagent_files_open", 1, 8000));

    /* Let go, and not taken up again scan after scan. */
    unsigned long long found = 0, later = 0;
    CHECK(it_metric(e.port, "logagent_files_discovered_total", &found));
    it_sleep_ms(1500);
    CHECK(it_metric(e.port, "logagent_files_discovered_total", &later));
    CHECK_U64(later, found);

    /* Nor by a restart: it owes nothing. */
    env_stop(&e);
    env_start_config(&e);
    it_sleep_ms(1000);
    CHECK(it_metric(e.port, "logagent_files_discovered_total", &later));
    CHECK_U64(later, 0);
    CHECK_U64(it_count_lines(e.out), 2);

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

/* A record whose stream labels do not fit is dropped, once, and the sink keeps
 * going.
 *
 * Both "the stream table is full" and "these labels are too long" used to be
 * the same -1 from stream_index_for(), and loki_tick() retried both. The first
 * clears when the batch goes out; the second never clears, so the record sat at
 * the head of the queue for ever -- the queue filled, the tailer stopped, and
 * because the record was never acknowledged the checkpoint never advanced, so
 * restarting read the same line and wedged again. */
static void scenario_loki_label_set_too_long(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port,
                "    label_fields: [f1, f2, f3, f4]\n"
                "parse:\n"
                "  json: { enabled: true }\n");
    env_start_config(&e);

    /* Four fields, each capped at 127 bytes of value inside build_labels, is
     * over the 512-byte label budget however short the keys are. */
    char big[128];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';

    char line[1024];
    snprintf(line, sizeof(line),
             "{\"msg\":\"oversized\",\"f1\":\"%s\",\"f2\":\"%s\",\"f3\":\"%s\",\"f4\":\"%s\"}",
             big, big, big, big);

    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"before\"}");
    it_append_cri(log, TS, "stdout", "F", line);
    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"after\"}");

    /* The two that can be labelled arrive; the one that cannot is counted as
     * dropped rather than blocking the two behind it. */
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 2, 8000));
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", 1, 8000));

    /* And the sink is still working afterwards, which is the part that used to
     * be permanently untrue. */
    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"later\"}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 3, 8000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* An exclusion that arrives while a container is logging stops it.
 *
 * A file that starts failing the filter used to be marked retired and then read
 * on regardless -- the read gate never looked at why it was retired -- so a
 * container that kept writing kept shipping and the exclusion did nothing at
 * all for as long as it stayed busy. */
static void scenario_filter_stops_a_live_file(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 200ms\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    append_numbered(log, "kept", 1, 3);
    if (!expect_lines(&e, 3, 8000))
        goto out;

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 200ms\n"
               "  exclude:\n"
               "    - { container: app }\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    it_signal(&e.proc, SIGHUP);
    CHECK(it_wait_metric(e.port, "logagent_config_reloads_total{outcome=\"applied\"}", 1, 5000));
    CHECK(it_wait_metric(e.port, "logagent_files_retired_by_filter_total", 1, 8000));
    CHECK(it_wait_metric_below(e.port, "logagent_files_open", 1, 8000));

    /* The container carries on logging. Nothing from here should ship. */
    append_numbered(log, "excluded", 1, 4);
    it_wait_settled(e.out, 400, 3000);

    {
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 3);
        CHECK(!has_message(&l, "excluded-1"));
        CHECK(!has_message(&l, "excluded-4"));
        it_free_lines(&l);
    }

out:
    env_stop(&e);
    free(log);
    env_done(&e);
}

/* A reload frees the whole of the old configuration -- the struct and the arena
 * every string in it lives in -- and long-lived components had kept pointers
 * into both: the watcher's pods_dir, the tailer's enrich.workload list, and the
 * Loki sink's label_fields. Nothing re-pointed them and nothing noticed, since
 * freed bytes read correctly until the allocator hands them out again.
 *
 * So this keeps tailing across a reload with every one of those in use. It
 * passes either way on a normal build; under ASan it is the whole test. */
/* One format string, used four times: env_config() takes a printf format and
 * -Wformat=2 wants a literal at every call site. */
#define RELOAD_CFG \
    "input:\n" \
    "  start_position: beginning\n" \
    "  scan_interval: 200ms\n" \
    "parse:\n" \
    "  json: { enabled: true }\n" \
    "enrich:\n" \
    "  workload_metrics: true\n" \
    "  kubernetes:\n" \
    "    enabled: true\n" \
    "    plaintext: true\n" \
    "    startup_grace: 200ms\n" \
    "    endpoint: \"127.0.0.1:%d\"\n" \
    "    token_file: \"%s\"\n" \
    "  workload:\n" \
    "    app:       [app, app.kubernetes.io/name]\n" \
    "    instance:  [app.kubernetes.io/instance]\n" \
    "    component: [app.kubernetes.io/component]\n" \
    "sinks:\n" \
    "  - name: loki\n" \
    "    type: loki\n" \
    "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n" \
    "    batch_timeout: 100ms\n" \
    "    label_fields: [tier]\n" \
    "  - { name: out, type: stdout, path: \"%s\" }\n" \
    "routes:\n" \
    "  - { match: {}, sinks: [loki, out] }\n" \
    "telemetry: { log_level: %s }\n"

/* A reload frees the whole of the old configuration -- the struct and the arena
 * every string in it lives in -- and three long-lived components had kept
 * pointers into them: the watcher's pods_dir, the tailer's enrich.workload
 * list, and the Loki sink's label_fields. Nothing re-pointed any of them, and
 * nothing noticed, because freed bytes go on reading correctly right up until
 * the allocator hands them to somebody else.
 *
 * So this keeps tailing across two reloads with all three in use, and picks up
 * a container that appears *after* the reload -- a source whose workload has
 * never been resolved, which is what makes the tailer walk that list rather
 * than take the generation short-circuit. It passes either way on a normal
 * build; under ASan it is the whole test. */
static void scenario_reload_keeps_borrowed_config_alive(void)
{
    env e;
    env_init(&e);

    it_stub api;
    int     api_port = next_port();
    char    dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/apistub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&api, api_port, dir, 200, IT_STUB_APISERVER));
    it_stub_set_pods(&api,
                     "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                     "\"items\":[{\"metadata\":{\"uid\":\"" UID_A
                     "\",\"namespace\":\"prod\",\"name\":\"api-0\",\"resourceVersion\":\"1\","
                     "\"labels\":{\"app.kubernetes.io/name\":\"prometheus\","
                     "\"app.kubernetes.io/instance\":\"prometheus-prod\","
                     "\"app.kubernetes.io/component\":\"alertmanager\"}}}]}");

    it_stub loki;
    int     loki_port = next_port();
    CHECK(it_stub_start(&loki, loki_port, e.root, 204));

    char token[PATH_MAX];
    write_token(&e, token, sizeof(token));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

    env_config(&e, RELOAD_CFG, api_port, token, loki_port, e.out, "warn");
    setenv("NODE_NAME", "test-node", 1);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_k8s_lists_total", 1, 8000));
    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"before\",\"tier\":\"web\"}");
    if (!expect_lines(&e, 1, 8000))
        goto out;

    /* Same settings, different log level: accepted, and the old arena freed. */
    env_config(&e, RELOAD_CFG, api_port, token, loki_port, e.out, "info");
    it_signal(&e.proc, SIGHUP);
    CHECK(it_wait_metric(e.port, "logagent_config_reloads_total{outcome=\"applied\"}", 1, 5000));

    /* A container that did not exist when the configuration was loaded. Its
     * workload has never been resolved, so the tailer reads enrich.workload
     * for it -- the label names, out of the arena that has just been freed. */
    char *side = it_make_container_dir(e.root, "prod", "api-0", UID_A, "sidecar", "0.log");
    it_append_cri(side, TS, "stdout", "F", "{\"msg\":\"after\",\"tier\":\"web\"}");
    if (!expect_lines(&e, 2, 10000))
        goto out2;

    /* And it resolved to the right thing, not merely without crashing. */
    {
        it_lines l   = it_read_lines(e.out);
        char    *app = it_json_str(l.line[1], "app");
        char    *ins = it_json_str(l.line[1], "instance");
        char    *cmp = it_json_str(l.line[1], "component");
        CHECK_STR(app ? app : "", "prometheus");
        CHECK_STR(ins ? ins : "", "prometheus-prod");
        CHECK_STR(cmp ? cmp : "", "alertmanager");
        free(app);
        free(ins);
        free(cmp);
        it_free_lines(&l);
    }

    /* A second reload, so the arena that was live at the first one goes too,
     * and the watcher keeps scanning pods_dir across both. */
    env_config(&e, RELOAD_CFG, api_port, token, loki_port, e.out, "warn");
    it_signal(&e.proc, SIGHUP);
    CHECK(it_wait_metric(e.port, "logagent_config_reloads_total{outcome=\"applied\"}", 2, 5000));

    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"later\",\"tier\":\"web\"}");
    CHECK(expect_lines(&e, 3, 10000));

    /* The Loki sink built a stream label out of label_fields on every one of
     * those, which is the third borrowed pointer. */
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 3, 8000));

out2:
    free(side);
out:
    env_stop(&e);
    it_stub_stop(&loki);
    it_stub_stop(&api);
    free(log);
    env_done(&e);
}


/* ------------------------------------------------- round-2 regressions -- */

/* A line the *text* parser recognised is not a line that parsed as JSON.
 *
 * parsed_line.matched is a single flag and both parsers set it, and the JSON
 * counter read it after the text parser had already run. So every logfmt line,
 * every Istio line and every Envoy access log was reported as a lifted JSON
 * object: an istio-proxy sidecar that emits no JSON at all showed a steady
 * rate on the "lines lifted as JSON" panel, which is how this was found. */
static void scenario_text_parsed_is_not_json_parsed(void)
{
    env e;
    env_init(&e);

    char *json_log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *text_log =
        it_make_container_dir(e.root, "prod", "api-0", UID_A, "istio-proxy", "0.log");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 200ms\n"
               "enrich:\n"
               "  workload_metrics: true\n"
               "parse:\n"
               "  json: { enabled: true }\n"
               "  text: { default: logfmt }\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"%s\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n",
               e.out);
    env_start_config(&e);

    it_append_cri(json_log, TS, "stdout", "F", "{\"msg\":\"a real json object\"}");
    /* request_id on the end because time, level and msg are consumed as the
     * timestamp, the severity and the message: without a fourth pair there is
     * nothing left for the field counter to see. */
    it_append_cri(text_log, TS, "stdout", "F",
                  "time=2026-08-21T09:00:00Z level=info msg=\"not json at all\" "
                  "request_id=abc123");

    if (!expect_lines(&e, 2, 10000))
        goto out;

#define JSON_OF(ctr)                                                                  \
    "logagent_json_parsed_total{namespace=\"prod\",pod=\"api-0\",container=\"" ctr     \
    "\",app=\"unknown\"}"
#define TEXT_OF(ctr)                                                                  \
    "logagent_text_parsed_total{namespace=\"prod\",pod=\"api-0\",container=\"" ctr     \
    "\",app=\"unknown\"}"

    /* Each container counted once, under the parser that actually read it. */
    CHECK(it_wait_metric(e.port, JSON_OF("app"), 1, 8000));
    CHECK(it_wait_metric(e.port, TEXT_OF("istio-proxy"), 1, 8000));

    /* And not under the other one, which is the half that was wrong. A series
     * that does not exist at all is the best possible answer here. */
    unsigned long long v = 0;
    if (it_metric(e.port, JSON_OF("istio-proxy"), &v))
        CHECK_U64(v, 0);
    v = 0;
    if (it_metric(e.port, TEXT_OF("app"), &v))
        CHECK_U64(v, 0);

    /* Fields are fields whoever lifted them, so that counter sees both. */
    CHECK(it_wait_metric(e.port,
                         "logagent_fields_lifted_total{namespace=\"prod\",pod=\"api-0\","
                         "container=\"istio-proxy\",app=\"unknown\"}",
                         1, 8000));
#undef JSON_OF
#undef TEXT_OF

out:
    env_stop(&e);
    free(json_log);
    free(text_log);
    env_done(&e);
}

/* A line whose newline has not arrived yet is not a record.
 *
 * tailer_flush() emits whatever is left in `pending` as a truncated record,
 * which is right for a file that has been rotated away: the newline is never
 * coming, and holding the bytes keeps the descriptor, the inotify watch and
 * the source itself for the life of the process. But watcher_flush() calls it
 * for every source at shutdown, live ones included, where the newline is
 * merely late -- so a container writing at the moment SIGTERM arrived had one
 * log line arrive as two, the first half now and the rest after the restart.
 * Left alone the bytes are simply re-read from the checkpoint. */
static void scenario_shutdown_keeps_a_half_written_line(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");

    env_start(&e, "beginning");
    it_append_cri(p, TS, "stdout", "F", "complete-line");
    if (!expect_lines(&e, 1, 8000))
        goto out;

    /* Half a CRI record, and the file is still very much alive. */
    char partial[256];
    int  n = snprintf(partial, sizeof(partial), "%s stdout F second-line-first", TS);
    CHECK(it_append(p, partial, (size_t)n) == 0);
    it_wait_settled(e.out, 500, 4000);

    env_stop(&e); /* graceful: flush, drain, write positions */

    /* Still one record. The half line stayed a half line. */
    CHECK_U64(it_count_lines(e.out), 1);

    /* The writer finishes its line while the agent is down. */
    CHECK(it_append(p, "-and-second-half\n", 17) == 0);

    env_start(&e, "beginning");
    if (expect_lines(&e, 2, 10000)) {
        it_wait_settled(e.out, 400, 4000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        /* Whole, once, and not as two halves. */
        CHECK_U64(count_message(&l, "second-line-first-and-second-half"), 1);
        CHECK(!has_message(&l, "second-line-first"));
        it_free_lines(&l);
    }

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

/* Backpressure must not inflate the counters.
 *
 * A refused entry is presented again, byte for byte, until it is taken. The
 * per-line counters were incremented on the way in, so a sink that was briefly
 * full turned one log line into as many "lines read" as the loop managed
 * retries -- and how many that was depended on how fast the machine was, which
 * is the worst kind of wrong number.
 *
 * The assertion is an identity rather than a threshold, so it does not depend
 * on timing at all: with one physical line per record, every line the tailer
 * counts as read is a record the pipeline emitted. Every retry that counted
 * itself breaks that equality and nothing else does. */
static void scenario_backpressure_does_not_recount(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    /* Reads the request and never answers, so the queue fills and stays full
     * while the tailer is told no, over and over. */
    CHECK(it_stub_start(&stub, port, e.root, IT_STUB_HANG));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  scan_interval: 200ms\n"
               "buffer: { max_records: 16 }\n"
               "enrich:\n"
               "  workload_metrics: true\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

#define WL "namespace=\"prod\",pod=\"api-0\",container=\"app\",app=\"unknown\""

    append_numbered(log, "bp", 1, 40);

    /* Each append wakes the watcher, which offers the same stuck line again.
     * Before the fix every one of those was another "line read".
     *
     * The writing comes first and the waiting after, because a source the
     * pipeline has refused is retried when something happens to its file, not
     * on a timer: waiting for a count of refusals before giving the agent a
     * reason to retry is waiting for the writes that produce them. */
    for (int i = 0; i < 60; i++) {
        char msg[64];
        snprintf(msg, sizeof(msg), "more-%d", i);
        it_append_cri(log, TS, "stdout", "F", msg);
        it_sleep_ms(20);
    }

    /* Now it is measurably stuck, and has been told no many more times than
     * there are records it could have accepted. */
    CHECK(it_wait_metric(e.port, "logagent_backpressure_total{reason=\"sink_queue_full\"," WL "}",
                         5, 15000));
    it_sleep_ms(1000);

    unsigned long long lines = 0, emitted = 0;
    CHECK(it_metric(e.port, "logagent_lines_read_total{" WL "}", &lines));
    CHECK(it_metric(e.port, "logagent_records_emitted_total{" WL "}", &emitted));
    CHECK(lines > 0);
    CHECK_U64(lines, emitted);

    /* And never more lines than were written, which is the number the panel
     * was showing wrong. */
    CHECK(lines <= 100);
#undef WL

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* Many lines in one read, which is the loop the agent spends its life in.
 *
 * process_pending() used to consume each line off the front of the buffer, and
 * buf_consume memmoves everything behind what it removes -- so one 64 KiB read
 * of ordinary short lines did hundreds of memmoves averaging half the chunk.
 * It reads with a cursor and compacts once now, and the offsets it hands the
 * checkpoint are arrived at differently as a result. This is the case that
 * says the arithmetic still lands on the right byte: every line, once, in
 * order, and a checkpoint that resumes exactly. */
static void scenario_one_read_many_lines(void)
{
    env e;
    env_init(&e);
    char *p = it_make_container_dir(e.root, "default", "web-1", UID_A, "app", "0.log");

    /* Written before the agent starts, so the first reads are as full as the
     * chunk size allows rather than one line per inotify wakeup. */
    const int FIRST = 4000;
    append_numbered(p, "bulk", 1, FIRST);

    env_start(&e, "beginning");
    if (!expect_lines(&e, (size_t)FIRST, 25000))
        goto out;

    it_wait_settled(e.out, 500, 5000);
    {
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, (uint64_t)FIRST);
        CHECK_U64(count_message(&l, "bulk-1"), 1);
        CHECK_U64(count_message(&l, "bulk-2000"), 1);
        CHECK_U64(count_message(&l, "bulk-4000"), 1);

        /* Order is the file's order, which is what the cursor arithmetic has
         * to preserve for the checkpoint to stay monotonic. */
        char *a = it_json_str(l.line[0], "message");
        char *z = it_json_str(l.line[l.count - 1], "message");
        CHECK_STR(a ? a : "", "bulk-1");
        CHECK_STR(z ? z : "", "bulk-4000");
        free(a);
        free(z);
        it_free_lines(&l);
    }

    env_stop(&e);

    /* And the offset written down is the end of the last line rather than
     * somewhere inside it: the restart replays nothing and skips nothing. */
    append_numbered(p, "after", 1, 5);
    env_start(&e, "beginning");
    if (expect_lines(&e, (size_t)FIRST + 5, 15000)) {
        it_wait_settled(e.out, 400, 5000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, (uint64_t)(FIRST + 5));
        CHECK_U64(count_message(&l, "bulk-4000"), 1);
        CHECK_U64(count_message(&l, "after-1"), 1);
        CHECK_U64(count_message(&l, "after-5"), 1);
        it_free_lines(&l);
    }

out:
    env_stop(&e);
    free(p);
    env_done(&e);
}

/* A record whose every configured label resolved to nothing is dropped, not
 * pushed as the stream "{}".
 *
 * Loki refuses an empty label set, and it refuses it with a 4xx -- which the
 * sink correctly treats as permanent and therefore drops the whole batch for,
 * taking every well-labelled record beside it. One record that cannot be
 * labelled should cost one record. Here the sink indexes only `app`, and
 * nothing has told the agent what the application is. */
/* Every structured-metadata key of every Loki push, read back off the wire.
 *
 * Loki validates these as label names and refuses the whole push if one is
 * malformed -- so a key that reaches it unfolded does not lose one record, it
 * wedges a batch that will fail the same way for as long as it is retried. A
 * key that is already a label name is sent from the record's own bytes and one
 * that is not is folded into a copy, and the two paths have to agree about
 * which is which; that is what this walks.
 */
static bool loki_metadata_keys(const char *body, size_t len, buf *keys)
{
    buf plain = BUF_INIT;
    if (!snappy_ref_uncompress(body, len, &plain)) {
        buf_free(&plain);
        return false;
    }

    /* PushRequest{streams=1} / StreamAdapter{entries=2} /
     * EntryAdapter{structuredMetadata=3} / LabelPairAdapter{name=1}. */
    pb_reader top;
    pb_read_init(&top, plain.p, plain.len);
    pb_field f;
    while (pb_read(&top, &f)) {
        if (f.field != 1 || f.wire != PB_WIRE_LEN)
            continue;
        pb_reader stream;
        pb_read_init(&stream, f.data, f.len);
        pb_field sf;
        while (pb_read(&stream, &sf)) {
            if (sf.field != 2 || sf.wire != PB_WIRE_LEN)
                continue;
            pb_reader entry;
            pb_read_init(&entry, sf.data, sf.len);
            pb_field ef;
            while (pb_read(&entry, &ef)) {
                if (ef.field != 3 || ef.wire != PB_WIRE_LEN)
                    continue;
                pb_reader pair;
                pb_read_init(&pair, ef.data, ef.len);
                pb_field pf;
                while (pb_read(&pair, &pf)) {
                    if (pf.field != 1 || pf.wire != PB_WIRE_LEN)
                        continue;
                    MUST_OK(buf_append(keys, pf.data, pf.len));
                    MUST_OK(buf_putc(keys, '\n'));
                }
                if (!pb_read_ok(&pair))
                    goto bad;
            }
            if (!pb_read_ok(&entry))
                goto bad;
        }
        if (!pb_read_ok(&stream))
            goto bad;
    }
    if (!pb_read_ok(&top))
        goto bad;
    buf_free(&plain);
    return true;
bad:
    buf_free(&plain);
    return false;
}

/* True when keys -- newline separated, as loki_metadata_keys writes them --
 * holds want as a whole line. */
static bool has_key(const buf *keys, const char *want)
{
    size_t wl = strlen(want);
    for (size_t i = 0; i < keys->len;) {
        size_t j = i;
        while (j < keys->len && keys->p[j] != '\n')
            j++;
        if (j - i == wl && memcmp(keys->p + i, want, wl) == 0)
            return true;
        i = j + 1;
    }
    return false;
}

/* The label set of every stream in a Loki push, one per line, read back off
 * the wire: PushRequest{streams=1} / StreamAdapter{labels=1}. */
static bool loki_stream_labels(const char *body, size_t len, buf *labels)
{
    buf plain = BUF_INIT;
    if (!snappy_ref_uncompress(body, len, &plain)) {
        buf_free(&plain);
        return false;
    }
    pb_reader top;
    pb_read_init(&top, plain.p, plain.len);
    pb_field f;
    bool     ok = true;
    while (pb_read(&top, &f)) {
        if (f.field != 1 || f.wire != PB_WIRE_LEN)
            continue;
        pb_reader stream;
        pb_read_init(&stream, f.data, f.len);
        pb_field sf;
        while (pb_read(&stream, &sf)) {
            if (sf.field != 1 || sf.wire != PB_WIRE_LEN)
                continue;
            MUST_OK(buf_append(labels, sf.data, sf.len));
            MUST_OK(buf_putc(labels, '\n'));
        }
        ok = ok && pb_read_ok(&stream);
    }
    ok = ok && pb_read_ok(&top);
    MUST_OK(buf_putc(labels, '\0'));
    buf_free(&plain);
    return ok;
}

/* Every entry of a push as "labels<TAB>line<NEWLINE>", NUL-terminated. */
static bool loki_lines_by_stream(const char *body, size_t len, buf *out)
{
    buf plain = BUF_INIT;
    if (!snappy_ref_uncompress(body, len, &plain)) {
        buf_free(&plain);
        return false;
    }
    pb_reader top;
    pb_read_init(&top, plain.p, plain.len);
    pb_field f;
    bool     ok = true;
    while (pb_read(&top, &f)) {
        if (f.field != 1 || f.wire != PB_WIRE_LEN)
            continue;
        pb_field labels = { 0 }, sf;
        pb_reader stream;
        pb_read_init(&stream, f.data, f.len);
        while (pb_read(&stream, &sf))
            if (sf.field == 1 && sf.wire == PB_WIRE_LEN)
                labels = sf;
        pb_read_init(&stream, f.data, f.len);
        while (pb_read(&stream, &sf)) {
            if (sf.field != 2 || sf.wire != PB_WIRE_LEN)
                continue;
            pb_reader entry;
            pb_read_init(&entry, sf.data, sf.len);
            pb_field ef;
            while (pb_read(&entry, &ef)) {
                if (ef.field != 2 || ef.wire != PB_WIRE_LEN)
                    continue;
                MUST_OK(buf_append(out, labels.data, labels.len));
                MUST_OK(buf_putc(out, '\t'));
                MUST_OK(buf_append(out, ef.data, ef.len));
                MUST_OK(buf_putc(out, '\n'));
            }
            ok = ok && pb_read_ok(&entry);
        }
        ok = ok && pb_read_ok(&stream);
    }
    ok = ok && pb_read_ok(&top);
    MUST_OK(buf_putc(out, '\0'));
    buf_free(&plain);
    return ok;
}

/* One stream far larger than the piece the sink encodes a stream in
 * (LOKI_PIECE, 16 KB): it goes as several StreamAdapters with the same
 * labels, in one push, every entry in the order it was written. The push is
 * written into the compressor as it is encoded, and a stream is never held
 * whole. */
static void scenario_loki_a_large_stream_goes_in_pieces(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    enum { LINES = 600 };
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    for (int i = 0; i < LINES; i++) {
        char msg[200];
        snprintf(msg, sizeof(msg),
                 "line %04d of a stream several pieces long, the same words over and over so "
                 "that it compresses",
                 i);
        it_append_cri(log, TS, "stdout", "F", msg);
    }
    loki_config(&e, port, "");
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", LINES, 15000));
    unsigned long long pushes = 0;
    it_metric(e.port, "logagent_loki_pushes_total{sink=\"loki\"}", &pushes);
    CHECK_U64(pushes, 1);

    static char body[1024 * 1024];
    size_t      blen = it_stub_last_body(&stub, body, sizeof(body));
    CHECK(blen > 0);

    buf labels = BUF_INIT;
    CHECK(loki_stream_labels(body, blen, &labels));
    unsigned    adapters = 0, differ = 0;
    const char *first    = labels.p;
    size_t      first_len = first ? strcspn(first, "\n") : 0;
    for (const char *at = labels.p; at && *at;) {
        size_t n = strcspn(at, "\n");
        adapters++;
        differ += n != first_len || memcmp(at, first, n) != 0;
        at += n + (at[n] == '\n');
    }
    CHECK(adapters >= 4);
    CHECK_U64(differ, 0);

    buf by = BUF_INIT;
    CHECK(loki_lines_by_stream(body, blen, &by));
    unsigned missing = 0;
    for (const char *at = by.p; at && missing == 0;) {
        for (int i = 0; i < LINES; i++) {
            char want[24];
            snprintf(want, sizeof(want), "\tline %04d ", i);
            const char *hit = strstr(at, want);
            if (!hit) {
                missing++;
                continue;
            }
            at = hit + strlen(want);
        }
        break;
    }
    CHECK_U64(missing, 0);

    buf_free(&labels);
    buf_free(&by);
    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A day before TS: what an earlier instance of a container wrote before the
 * node it ran on went down. */
#define TS_EARLIER "2026-08-20T09:00:00.000000000Z"

/* What a Loki stub took, in the order it took it, every kept body decoded:
 * how many lines said `old` and how many `fresh`, and how many of the `old`
 * ones came after the first `fresh` one -- each an entry Loki refuses as too
 * far behind, once the two are further apart than its out-of-order window. */
static unsigned loki_old_after_new(const it_stub *stub, const char *old, const char *fresh,
                                   unsigned *olds, unsigned *news)
{
    unsigned late     = 0;
    bool     seen_new = false;
    *olds = *news = 0;
    for (unsigned n = 0;; n++) {
        size_t len  = 0;
        char  *body = it_stub_kept_body(stub, n, &len);
        if (!body)
            break;
        buf by = BUF_INIT;
        CHECK(loki_lines_by_stream(body, len, &by));
        /* "labels<TAB>line<NEWLINE>", one an entry. */
        for (const char *at = by.p; at && *at;) {
            const char *tab = strchr(at, '\t');
            const char *nl  = tab ? strchr(tab, '\n') : nullptr;
            if (!nl)
                break;
            size_t span = (size_t)(nl - tab);
            if (memmem(tab, span, fresh, strlen(fresh))) {
                seen_new = true;
                (*news)++;
            } else if (memmem(tab, span, old, strlen(old))) {
                (*olds)++;
                late += seen_new;
            }
            at = nl + 1;
        }
        buf_free(&by);
        free(body);
    }
    return late;
}

/* The container's log directory with its next instance's file beside the
 * first: 0.log and 1.log, the names the kubelet gives them. */
static char *next_instance(const char *first)
{
    size_t len = strlen(first);
    CHECK(len > 5 && strcmp(first + len - 5, "0.log") == 0);
    char *next = strdup(first);
    CHECK(next != nullptr);
    if (next)
        next[len - 5] = '1';
    return next;
}

/* A container's next instance writes a file of its own, 1.log beside 0.log,
 * and both are one Loki stream. What the earlier instance still owed when
 * the agent last stopped -- the node was down, say -- is older than anything
 * in the new file by however long that lasted, and Loki refuses for good an
 * entry further behind the newest of its stream than its out-of-order
 * window. Read side by side, the backlog arrives behind the new instance's
 * first lines, and every line of it is refused. A container's files go out
 * in the order they were written: the earlier one read to its end and
 * delivered before the next is read at all.
 *
 * The earlier file ends in a partial batch, and a held file is a stop like a
 * full queue: the sinks are told, and that batch goes at once rather than
 * after its batch_timeout. */
static void scenario_loki_a_containers_earlier_instance_goes_first(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));
    it_stub_keep(&stub);

    enum { OLD = 1250, NEW = 100 };
    char *before = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *after  = next_instance(before);
    write_lines_stamped(before, TS_EARLIER, OLD, "old: written by the instance before");
    write_lines_stamped(after, TS, NEW, "new: written by the instance after");

    /* A small read, so that the two files are read in many slices and,
     * side by side, are interleaved whichever the directory lists first. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  read_chunk: 1024\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_entries: 500\n"
               "    batch_timeout: 30s\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", OLD, 10000));
    CHECK(it_wait_metric(e.port, "logagent_lines_read_total", OLD + NEW, 10000));
    env_stop(&e);

    unsigned olds = 0, news = 0;
    CHECK_U64(loki_old_after_new(&stub, "old: ", "new: ", &olds, &news), 0);
    CHECK_U64(olds, OLD);
    CHECK_U64(news, NEW);

    it_stub_stop(&stub);
    free(before);
    free(after);
    env_done(&e);
}

/* The same with four batches out at once and a destination slow to answer
 * the first of them. Read in order is not enough when batches can be
 * answered out of it: the next file waits for the earlier one's last record
 * to be acknowledged, not merely read.
 *
 * The in-flight ring is made to hold the whole earlier file, so that it is
 * read to its end while its first batch is still out. The ring the sinks
 * would size holds less, and a full ring stops the reading behind that
 * batch -- which keeps the order here whether the wait is for the records
 * or only for the reading. */
static void scenario_loki_an_earlier_instance_is_delivered_before_the_next_is_read(void)
{
    env e;
    env_init(&e);

    char stubdir[320];
    snprintf(stubdir, sizeof(stubdir), "%s/stub", e.root);
    CHECK(it_mkdirs(stubdir) == 0);
    int     port = next_port();
    it_stub stub;
    CHECK(it_stub_start_mode(&stub, port, stubdir, 204, IT_STUB_PARALLEL));
    it_stub_answer_after(&stub, 50);
    it_stub_first_takes(&stub, 1500);
    it_stub_keep(&stub);

    enum { OLD = 3000, NEW = 100 };
    char *before = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *after  = next_instance(before);
    write_lines_stamped(before, TS_EARLIER, OLD, "old: written by the instance before");
    write_lines_stamped(after, TS, NEW, "new: written by the instance after");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  read_chunk: 1024\n"
               "  inflight_per_file: 8192\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_entries: 500\n"
               "    batch_timeout: 100ms\n"
               "    batches_in_flight: 4\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", OLD + NEW, 20000));

    unsigned olds = 0, news = 0;
    CHECK_U64(loki_old_after_new(&stub, "old: ", "new: ", &olds, &news), 0);
    CHECK_U64(olds, OLD);
    CHECK_U64(news, NEW);

    env_stop(&e);
    it_stub_stop(&stub);
    free(before);
    free(after);
    env_done(&e);
}

/* A field that is a label, in a file most of whose lines do not have it.
 * The stream of the line before is the stream of this one only while
 * neither carries the field: a line that has it goes to the stream its
 * value names, the line after it that has none goes back, and two values
 * are two streams -- whichever of them a run of plain lines stands between. */
static void scenario_loki_a_label_field_among_lines_that_have_none(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "    label_fields: [who]\n");
    env_start_config(&e);

    static const char *const lines[] = {
        "{\"msg\":\"plain one\"}",          "{\"msg\":\"plain two\"}",
        "{\"msg\":\"ann one\",\"who\":\"ann\"}", "{\"msg\":\"plain three\"}",
        "{\"msg\":\"bob one\",\"who\":\"bob\"}", "{\"msg\":\"ann two\",\"who\":\"ann\"}",
        "{\"msg\":\"plain four\"}",         "{\"msg\":\"nobody\",\"who\":null}",
        "{\"msg\":\"plain five\"}",
    };
    /* In one write, so that they are one read and one push. */
    static char all[4096];
    size_t      alen = 0;
    for (size_t i = 0; i < _Countof(lines); i++)
        alen += (size_t)snprintf(all + alen, sizeof(all) - alen, TS " stdout F %s\n", lines[i]);
    CHECK(it_append(log, all, alen) == 0);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", _Countof(lines), 10000));
    unsigned long long pushes = 0;
    it_metric(e.port, "logagent_loki_pushes_total{sink=\"loki\"}", &pushes);
    CHECK_U64(pushes, 1);

    static char body[65536];
    size_t      blen = it_stub_last_body(&stub, body, sizeof(body));
    CHECK(blen > 0);
    buf by = BUF_INIT;
    CHECK(loki_lines_by_stream(body, blen, &by));
    static const struct {
        const char *who, *line;
    } want[] = {
        { nullptr, "plain one" }, { nullptr, "plain two" },  { "ann", "ann one" },
        { nullptr, "plain three" }, { "bob", "bob one" },    { "ann", "ann two" },
        { nullptr, "plain four" }, { nullptr, "nobody" },    { nullptr, "plain five" },
    };
    for (size_t i = 0; i < _Countof(want) && by.p; i++) {
        /* The entry's line, and the labels of the stream it is in. */
        char needle[64];
        snprintf(needle, sizeof(needle), "\t%s\n", want[i].line);
        const char *at = strstr(by.p, needle);
        CHECK(at != nullptr);
        if (!at)
            continue;
        const char *row = at;
        while (row > by.p && row[-1] != '\n')
            row--;
        char who[32] = "";
        if (want[i].who)
            snprintf(who, sizeof(who), "who=\"%s\"", want[i].who);
        bool has_who = memmem(row, (size_t)(at - row), "who=", 4) != nullptr;
        if (want[i].who)
            CHECK(memmem(row, (size_t)(at - row), who, strlen(who)) != nullptr);
        else
            CHECK(!has_who);
    }
    buf_free(&by);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A label value holding U+FFFD. It is well-formed UTF-8, and the parser Loki
 * reads a stream's labels with refuses it all the same: it decodes a rune
 * at a time and takes that one for a decoding failure wherever it meets it,
 * which is a 400 for the push and a batch dropped for one value. The JSON
 * lifter writes exactly that rune for a lone surrogate -- a string cut in
 * the middle of an emoji -- so it folds to '_' with the bytes that do not
 * decode at all. */
static void scenario_loki_label_value_with_a_replacement_character(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "    label_fields: [who]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"hi\",\"who\":\"ab\\ud83dcd\"}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 1, 5000));

    char   body[65536];
    size_t blen = it_stub_last_body(&stub, body, sizeof(body));
    CHECK(blen > 0);

    buf labels = BUF_INIT;
    CHECK(loki_stream_labels(body, blen, &labels));
    CHECK(labels.p && strstr(labels.p, "who=\"ab_cd\"") != nullptr);
    CHECK(labels.p && strstr(labels.p, "\xEF\xBF\xBD") == nullptr);
    buf_free(&labels);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* Loki is sent no name without a letter or a digit in it. Such a name is in
 * the label alphabet -- "_" is -- and Loki refuses the whole push that
 * carries one, with a 500, for as long as it is sent: every file on the
 * node unread behind one line. A JSON member called "_" is one; so is a key
 * of punctuation, which folds to underscores, and a key that is one digit,
 * which may not begin a name. The record arrives, with the names it has
 * that are names. */
static void scenario_loki_is_sent_no_name_without_a_letter_or_digit(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"level\":\"info\",\"msg\":\"names\",\"_\":1,\"__\":2,\"-\":3,\"+.\":4,"
                  "\"9\":5,\"_x\":6,\"x_\":7,\"_9\":8,\"kept\":9}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 1, 5000));

    char   body[65536];
    size_t blen = it_stub_last_body(&stub, body, sizeof(body));
    CHECK(blen > 0);
    buf keys = BUF_INIT;
    CHECK(loki_metadata_keys(body, blen, &keys));

    CHECK(has_key(&keys, "kept"));
    CHECK(has_key(&keys, "_x"));
    CHECK(has_key(&keys, "x_"));
    CHECK(has_key(&keys, "_9"));
    CHECK(!has_key(&keys, "_"));
    CHECK(!has_key(&keys, "__"));
    /* And none at all that is underscores alone, whatever it was folded
     * from. */
    int bare = 0;
    for (size_t i = 0; i < keys.len;) {
        size_t j = i;
        bool   says = false;
        for (; j < keys.len && keys.p[j] != '\n'; j++)
            says |= keys.p[j] != '_';
        bare += j > i && !says;
        i = j + 1;
    }
    CHECK_U64((uint64_t)bare, 0);

    buf_free(&keys);
    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A push Loki calls invalid is not sent for ever. Loki answers such a push
 * with a 500 and a sentence, and would answer it the same way every time:
 * taken for an outage it was held, and everything read after it behind it.
 * It is dropped as refused -- with Loki's sentence in the agent's log, which
 * is otherwise in Loki's and nowhere else -- and what is written afterwards
 * arrives. */
static void scenario_loki_a_push_called_invalid_is_not_sent_for_ever(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 500));
    it_stub_set_reply(&stub,
                      "normalization for label name \"_\" resulted in invalid name \"_\"\n");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "");
    env_start_config(&e);

    write_lines_at_once(log, 3, "in a push Loki will not have");
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\",reason=\"rejected\"}",
                         3, 10000));
    it_sleep_ms(600);
    CHECK(it_stub_requests(&stub) == 1);
    CHECK(agent_said(&e, "Loki refused", "normalization for label name"));

    it_stub_respond(&stub, 204);
    write_lines_at_once(log, 2, "and after it");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 2, 10000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* An attempt that failed says what the server said, and not only its status:
 * "HTTP 500" is an outage and "HTTP 500: <a sentence>" may be a request that
 * will never be taken, and the sentence is what tells them apart. */
static void scenario_loki_a_failed_attempt_says_what_the_server_said(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 503));
    it_stub_set_reply(&stub, "ingester is not ready: waiting for 15s after being ready\nmore\n");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "");
    env_start_config(&e);

    write_lines(log, 2, "held for a moment");
    CHECK(it_stub_wait_requests(&stub, 2, 10000));
    CHECK(agent_said(&e, "attempt 1 for 2 record(s) failed",
                     "(HTTP 503: ingester is not ready: waiting for 15s after being ready)"));

    it_stub_respond(&stub, 204);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 2, 15000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

static void scenario_loki_structured_metadata_keys(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "");
    env_start_config(&e);

    /* One line carrying every shape a lifted key can have: already a label
     * name, punctuation in the middle, a leading digit -- legal anywhere else
     * in a name but not at the front -- and the two lengths that straddle the
     * folding buffer, 127 bytes fitting whole and 128 losing its last byte.
     * "level" and "msg" are deliberately not among them: those are consumed
     * as the severity and the message and never become metadata. */
    char k127[128], k128[129];
    memset(k127, 'k', 127);
    k127[127] = '\0';
    memset(k128, 'j', 128);
    k128[128] = '\0';

    char line[640];
    int  n = snprintf(line, sizeof(line),
                      "{\"level\":\"info\",\"msg\":\"keys\",\"response_code\":200,"
                      "\"resp-code\":1,\"9lives\":2,\"a b\":3,\"absent\":null,"
                      "\"abcd-\":6,\"user.name.x\":7,\"q234567890123456-\":8,"
                      "\"q23456789012345.x\":9,\"Ok_Name42\":10,"
                      "\"%s\":4,\"%s\":5}",
                      k127, k128);
    CHECK(n > 0 && (size_t)n < sizeof(line));
    it_append_cri(log, TS, "stdout", "F", line);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 1, 5000));

    char   body[65536];
    size_t blen = it_stub_last_body(&stub, body, sizeof(body));
    CHECK(blen > 0);

    buf keys = BUF_INIT;
    CHECK(loki_metadata_keys(body, blen, &keys));

    /* Untouched, and so written straight from the record's own bytes. */
    CHECK(has_key(&keys, "response_code"));
    CHECK(has_key(&keys, "severity")); /* the agent's own, never folded */

    /* Folded: the hyphen and the space become underscores, and a leading
     * digit does too because a label name may not start with one. */
    CHECK(has_key(&keys, "resp_code"));
    CHECK(has_key(&keys, "_lives"));
    CHECK(has_key(&keys, "a_b"));
    CHECK(!has_key(&keys, "resp-code"));
    CHECK(!has_key(&keys, "9lives"));
    /* Past the first byte a name of eight bytes or more is asked about a
     * word at a time, the last word overlapping the one before: a byte to
     * fold at either end of a word, or only in the last, is found, and so is
     * one in a rest too short for a word. */
    CHECK(has_key(&keys, "abcd_"));
    CHECK(has_key(&keys, "user_name_x"));
    CHECK(has_key(&keys, "q234567890123456_"));
    CHECK(has_key(&keys, "q23456789012345_x"));
    CHECK(has_key(&keys, "Ok_Name42"));
    CHECK(!has_key(&keys, "abcd-"));
    CHECK(!has_key(&keys, "user.name.x"));

    /* A null is left out rather than sent as the text of one. Structured
     * metadata is a string map, so "null" there would be a real, queryable
     * value -- the same reason this sink leaves an unknown label out instead
     * of sending it empty. */
    CHECK(!has_key(&keys, "absent"));

    /* 127 bytes is the longest key that survives whole. 128 is one past, and
     * comes out a byte shorter -- every one of its bytes is legal, so length
     * alone is what sends it down the folding path. */
    char want128[128];
    memset(want128, 'j', 127);
    want128[127] = '\0';
    CHECK(has_key(&keys, k127));
    CHECK(has_key(&keys, want128));
    CHECK(!has_key(&keys, k128));

    /* Nothing malformed got through: every key is a label name. */
    for (size_t i = 0; i < keys.len; i++) {
        char c = keys.p[i];
        if (c == '\n')
            continue;
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' ||
                  (c >= '0' && c <= '9');
        CHECK(ok);
    }

    buf_free(&keys);
    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

static void scenario_loki_unlabellable_record(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_timeout: 100ms\n"
               "    labels: [app]\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    write_lines(log, 3, "nobody knows what app this is");

    /* Counted and dropped, one at a time. */
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", 3, 10000));
    CHECK(it_wait_metric(e.port,
                         "logagent_sink_dropped_total{sink=\"loki\",reason=\"labels_too_long\"}", 3,
                         5000));

    unsigned long long sent = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", &sent);
    CHECK_U64(sent, 0);

    /* And the sink is not wedged: none of these sat at the head of the queue
     * waiting for a stream slot that was never going to clear. */
    unsigned long long depth = 1;
    CHECK(it_metric(e.port, "logagent_sink_queue_records{sink=\"loki\"}", &depth));
    CHECK_U64(depth, 0);

    /* Nothing was posted at all, which is the point: an empty label set never
     * reached the server to be refused there. */
    CHECK_U64(it_stub_requests(&stub), 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* Loki refuses a push larger than its gRPC message limit -- 4 MiB by default
 * -- on every attempt, and a batch is never split on retry. So the sink stops
 * admitting records before a push could reach that size, whatever batch_bytes
 * says: five megabytes of records under an eight-megabyte batch_bytes go as
 * several pushes rather than as one that would never land. */
static void scenario_loki_batch_closes_at_the_push_ceiling(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    /* The per-file ring is raised past the record count, so that nothing but
     * the ceiling can split the batch: at its default of 256 the tailer
     * would be held at 256 unacknowledged records and the pushes would be
     * that size whatever the sink did. */
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  inflight_per_file: 4096\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_entries: 100000\n"
               "    batch_bytes: 8MB\n"
               "    batch_timeout: 2s\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    /* Twelve hundred lines of four kilobytes: under batch_bytes, under
     * batch_entries, and past what one push may carry. */
    static char line[4096];
    memset(line, 'x', sizeof(line) - 1);
    line[sizeof(line) - 1] = '\0';
    write_lines(log, 1200, line);

    CHECK(it_stub_wait_requests(&stub, 2, 15000));
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 1200, 20000));

    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped));
    CHECK_U64(dropped, 0);
    /* Three pushes: the ceiling closed two of them and the timeout the tail.
     * Without the ceiling it is one push of everything, or two if the
     * timeout happened to land mid-read. */
    CHECK(it_stub_requests(&stub) >= 3);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* The ceiling follows Loki's own limit, which is a setting there too. Raised
 * to match a Loki that takes larger messages, the same records go as the one
 * push that batch_bytes and batch_entries would have made of them. */
static void scenario_loki_push_ceiling_is_configurable(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  inflight_per_file: 4096\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_entries: 100000\n"
               "    batch_bytes: 8MB\n"
               "    max_push_bytes: 8MB\n"
               "    batch_timeout: 2s\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    /* The same twelve hundred lines of four kilobytes that the default
     * ceiling splits three ways. */
    static char line[4096];
    memset(line, 'x', sizeof(line) - 1);
    line[sizeof(line) - 1] = '\0';
    write_lines_at_once(log, 1200, line);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 1200, 20000));
    CHECK_U64(it_stub_requests(&stub), 1);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* Loki's own refusal of a push over its message limit names the limit, and
 * the sink reads it: the ceiling moves under it, the batch in hand is re-cut
 * into pushes that fit, and every record lands. The configured ceiling is
 * where it starts, not where it is held. */
static void scenario_loki_recuts_a_push_loki_calls_too_large(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));
    /* A Loki taking a megabyte and a half: everything the agent is about to
     * send in one push is three times that. */
    it_stub_max_body(&stub, 1536 * 1024, 500);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  inflight_per_file: 4096\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_entries: 100000\n"
               "    batch_bytes: 8MB\n"
               "    max_push_bytes: 8MB\n"
               "    batch_timeout: 2s\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    write_noisy_lines(log, 1200, 4096);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 1200, 30000));
    CHECK(agent_logged(&e, "larger than it accepts (HTTP 500; it takes 1572864 bytes)", 5000));
    CHECK(agent_logged(&e, "max_push_bytes lowered from 8388608 to 1179648", 5000));

    unsigned long long dropped = 1, ceiling = 0;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped));
    CHECK_U64(dropped, 0);
    CHECK(it_metric(e.port, "logagent_loki_max_push_bytes{sink=\"loki\"}", &ceiling));
    CHECK_U64(ceiling, 1179648);
    /* The setting it started from stays where it was, so that a dashboard can
     * draw the gap rather than know the number. */
    unsigned long long configured = 0;
    CHECK(it_metric(e.port, "logagent_loki_configured_push_bytes{sink=\"loki\"}", &configured));
    CHECK_U64(configured, 8388608);
    /* One refusal, then at least four pushes under the new ceiling. */
    CHECK(it_stub_requests(&stub) >= 5);
    unsigned long long split = 0;
    CHECK(it_metric(e.port, "logagent_sink_requests_split_total{sink=\"loki\"}", &split));
    CHECK_U64(split, 1);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A 413 says a push was too large and nothing about how large is allowed, so
 * the ceiling halves from the push's own size until one fits: two refusals
 * here, and still nothing lost. */
static void scenario_loki_halves_a_push_a_413_does_not_size(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));
    it_stub_max_body(&stub, 1536 * 1024, 413);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  inflight_per_file: 4096\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_entries: 100000\n"
               "    batch_bytes: 8MB\n"
               "    max_push_bytes: 8MB\n"
               "    batch_timeout: 2s\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    write_noisy_lines(log, 1200, 4096);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 1200, 30000));
    CHECK(agent_logged(&e, "larger than it accepts (HTTP 413)", 5000));

    unsigned long long dropped = 1, ceiling = 8u << 20;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped));
    CHECK_U64(dropped, 0);
    CHECK(it_metric(e.port, "logagent_loki_max_push_bytes{sink=\"loki\"}", &ceiling));
    CHECK(ceiling < 1536 * 1024);
    /* Two refusals -- four megabytes, then two -- and the pushes that fit. */
    CHECK(it_stub_requests(&stub) >= 6);
    unsigned long long split = 0;
    CHECK(it_metric(e.port, "logagent_sink_requests_split_total{sink=\"loki\"}", &split));
    CHECK_U64(split, lines_saying(&e, "re-cut to fit"));
    CHECK(split >= 2);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A 413 from a proxy that later stops sending them: the ceiling it lowered
 * climbs back, doubling every few seconds of accepted pushes, until it is
 * where the setting put it. Left where the refusals put it, every record
 * larger than that would be dropped without ever being tried. */
static void scenario_loki_ceiling_climbs_back_after_a_413(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));
    it_stub_max_body(&stub, 1536 * 1024, 413);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  inflight_per_file: 4096\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_entries: 100000\n"
               "    batch_bytes: 8MB\n"
               "    max_push_bytes: 8MB\n"
               "    batch_timeout: 500ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    write_noisy_lines(log, 1200, 4096);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 1200, 30000));
    CHECK(agent_logged(&e, "larger than it accepts (HTTP 413)", 5000));
    unsigned long long ceiling = 8u << 20;
    CHECK(it_metric(e.port, "logagent_loki_max_push_bytes{sink=\"loki\"}", &ceiling));
    CHECK(ceiling < 1536 * 1024);

    /* The proxy is fixed. Pushes go on being accepted, and the ceiling is
     * back at the setting within a few climbs. */
    it_stub_max_body(&stub, 64u << 20, 413);
    unsigned long long sent = 0;
    for (int i = 0; i < 40 && ceiling < (8u << 20); i++) {
        write_lines(log, 20, "after the storm");
        it_sleep_ms(1000);
        CHECK(it_metric(e.port, "logagent_loki_max_push_bytes{sink=\"loki\"}", &ceiling));
    }
    CHECK_U64(ceiling, 8u << 20);

    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped));
    CHECK_U64(dropped, 0);
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", &sent));
    CHECK(sent > 1200);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* An answer whose headers are longer than the agent reads is an answer all
 * the same, and its status line is in hand. Taken for no answer, the same
 * push went again for as long as the server answered that way: one it had
 * taken, again and again, and one it refused, for ever. */
static void scenario_loki_an_answer_with_headers_too_long(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));
    it_stub_header_bytes(&stub, 100 * 1024);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "");
    write_lines(log, 3, "answered at length");
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 3, 10000));
    it_sleep_ms(300);
    CHECK_U64(it_stub_requests(&stub), 1);

    it_stub_respond(&stub, 400);
    write_lines(log, 2, "refused at length");
    CHECK(it_wait_metric(e.port,
                         "logagent_sink_dropped_total{sink=\"loki\",reason=\"rejected\"}", 2,
                         10000));
    it_sleep_ms(300);
    CHECK_U64(it_stub_requests(&stub), 2);
    CHECK(it_wait_metric_below(e.port, "logagent_records_live", 1, 5000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A record larger than max_push_bytes goes in a push of its own. The setting
 * is where the ceiling starts, and set low it costs smaller pushes and
 * nothing more: a record over it is Loki's to refuse, and this Loki takes a
 * hundred kilobytes. */
static void scenario_loki_sends_a_record_past_the_setting_alone(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    loki_config(&e, port, "    max_push_bytes: 64KB\n");
    env_start_config(&e);

    /* Random, so that compressed it is still as large as it is. */
    enum { BIG = 100000 };
    char *big = malloc(BIG);
    CHECK(big != nullptr);
    if (big) {
        uint32_t x = 0x2545f491u;
        for (size_t i = 0; i < BIG; i++) {
            x      = x * 1103515245u + 12345u;
            big[i] = (char)('!' + (x >> 16) % 90u);
        }
        it_append_cri(log, TS, "stdout", "F", "before it");
        append_long_cri(log, big, BIG);
        it_append_cri(log, TS, "stdout", "F", "after it");
        free(big);
    }

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 3, 20000));
    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped));
    CHECK_U64(dropped, 0);
    CHECK(it_stub_body_bytes(&stub) >= BIG);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A record Loki will not take on its own is the one thing re-cutting cannot
 * help, and it is dropped and counted rather than held in front of everything
 * behind it. */
static void scenario_loki_drops_a_record_too_large_alone(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 204));
    it_stub_max_body(&stub, 8 * 1024, 500);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    /* Sixty kilobytes that no push under eight can carry, then three lines
     * that any push can. */
    write_noisy_lines(log, 1, 60000);
    write_lines(log, 3, "small enough");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 3, 20000));
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", 1, 5000));
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\",reason=\"too_large\"}", 1,
                         5000));
    CHECK(agent_logged(&e, "that no push can carry", 5000));

    unsigned long long depth = 1;
    CHECK(it_metric(e.port, "logagent_sink_queue_records{sink=\"loki\"}", &depth));
    CHECK_U64(depth, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A refused credential is held, not dropped. Loki itself has no credential
 * to refuse: a 401 is a missing tenant header, or whatever sits in front of
 * it saying no, and what fixes either is a configuration change -- after
 * which the records should still be here. */
static void scenario_loki_holds_a_401(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 401));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    write_lines(log, 2, "not welcome yet");
    CHECK(it_stub_wait_requests(&stub, 2, 15000));
    CHECK(agent_logged(&e, "Loki refused the request with HTTP 401", 5000));

    unsigned long long dropped = 1, sent = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped));
    CHECK_U64(dropped, 0);
    it_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", &sent);
    CHECK_U64(sent, 0);

    it_stub_respond(&stub, 204);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 2, 20000));
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A redirect is about the url, not the batch. The batch is held like an
 * outage, and the log names where the server pointed -- which is what the url
 * in the configuration should have said, and the whole of what an operator
 * needs to know. */
static void scenario_loki_holds_a_redirect(void)
{
    env e;
    env_init(&e);

    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 301));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_timeout: 100ms\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki] }\n",
               port);
    env_start_config(&e);

    write_lines(log, 2, "sent to the old address");
    CHECK(it_stub_wait_requests(&stub, 2, 15000));

    char want[160];
    snprintf(want, sizeof(want), "HTTP 301, a redirect to http://127.0.0.1:%d/elsewhere", port);
    CHECK(agent_logged(&e, want, 5000));

    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"loki\"}", &dropped));
    CHECK_U64(dropped, 0);

    it_stub_respond(&stub, 204);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", 2, 20000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* An output that cannot be written must not be reported as delivered.
 *
 * fwrite only reaches stdio's buffer; fflush is the write, and its result was
 * being discarded -- so a full disk or a closed pipe counted every record as
 * sent. /dev/full is the one device that reproduces this on demand: it accepts
 * the open, takes the bytes, and fails the flush with ENOSPC every time. */
static void scenario_stdout_sink_flush_failure(void)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - { name: out, type: stdout, path: \"/dev/full\" }\n"
               "routes:\n"
               "  - { match: {}, sinks: [out] }\n");
    env_start_config(&e);

    write_lines(log, 5, "this is never going to land");

    /* Counted as dropped, and the "sent" taken back rather than left standing
     * beside it claiming the opposite. */
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"out\"}", 5, 10000));
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"out\",reason=\"unwritable\"}", 5,
                         5000));

    unsigned long long sent = 0;
    it_metric(e.port, "logagent_sink_sent_total{sink=\"out\"}", &sent);
    CHECK_U64(sent, 0);

    unsigned long long errors = 0;
    CHECK(it_metric(e.port, "logagent_sink_errors_total{sink=\"out\"}", &errors));
    CHECK(errors > 0);

    /* The records are still released, so the file does not wedge behind an
     * output that is not coming back: reading carries on to the end. */
    CHECK(it_wait_metric(e.port, "logagent_lines_read_total", 5, 8000));
    unsigned long long depth = 1;
    CHECK(it_metric(e.port, "logagent_sink_queue_records{sink=\"out\"}", &depth));
    CHECK_U64(depth, 0);

    env_stop(&e);
    free(log);
    env_done(&e);
}

/* Turning multiline off must close whatever group is open.
 *
 * Every other exit from the join path flushes the group first. The one that
 * did not was the reload: a rule that stops applying fell straight through to
 * emitting the current line on its own, stranding the lines already in
 * `joined` -- and because that later line is tracked at a higher offset, the
 * checkpoint, which only ever refuses to move backwards, then advanced past
 * content that never shipped. Those lines were gone, silently, and only for a
 * file that happened to be mid-stack-trace when the reload arrived. */
static void scenario_reload_off_flushes_an_open_group(void)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

#define ML_CFG                                        \
    "input:\n"                                        \
    "  start_position: beginning\n"                   \
    "  scan_interval: 200ms\n"                        \
    "parse:\n"                                        \
    "  multiline:\n"                                  \
    "    default: %s\n"                               \
    "    flush_timeout: 30s\n"                        \
    "sinks:\n"                                        \
    "  - { name: out, type: stdout, path: \"%s\" }\n" \
    "routes:\n"                                       \
    "  - { match: {}, sinks: [out] }\n"

    env_config(&e, ML_CFG, "indented", e.out);
    env_start_config(&e);

    /* An open group: the first line starts it, the indented ones join it, and
     * with a 30s flush timeout nothing closes it on its own. */
    it_append_cri(log, TS, "stdout", "F", "event one");
    it_append_cri(log, TS, "stdout", "F", "  detail a");
    it_append_cri(log, TS, "stdout", "F", "  detail b");
    it_wait_settled(e.out, 600, 4000);
    CHECK_U64(it_count_lines(e.out), 0); /* still being assembled */

    /* The reload turns joining off while that group is open. */
    env_config(&e, ML_CFG, "none", e.out);
    it_signal(&e.proc, SIGHUP);
    CHECK(it_wait_metric(e.port, "logagent_config_reloads_total{outcome=\"applied\"}", 1, 8000));

    /* The next line is what reaches the now-inactive rule. */
    it_append_cri(log, TS, "stdout", "F", "event two");

    if (expect_lines(&e, 2, 10000)) {
        it_wait_settled(e.out, 500, 4000);
        it_lines l = it_read_lines(e.out);
        CHECK_U64(l.count, 2);
        /* The group came out whole rather than being abandoned. */
        char *first = it_json_str(l.line[0], "message");
        CHECK(first && strstr(first, "event one") != nullptr);
        CHECK(first && strstr(first, "detail a") != nullptr);
        CHECK(first && strstr(first, "detail b") != nullptr);
        free(first);
        CHECK(has_message(&l, "event two"));
        it_free_lines(&l);
    }
#undef ML_CFG

    env_stop(&e);
    free(log);
    env_done(&e);
}


/* --------------------------------------------- Cloud Logging over gRPC -- */


/* The same sink, the same entries, the other transport.
 *
 * The REST scenarios above assert on the JSON text the stub captured. These
 * assert on the protobuf it captured, with the reader the sink itself uses to
 * read Google's error details -- which is why the helpers below exist and why
 * they are this small: a field number and a wire type is all an assertion
 * needs, and anything more would be a second decoder to keep honest.
 */

/* The first field with this number at the top level of a message. When there
 * is none, `out` is an empty field rather than whatever the caller's stack
 * held: a scenario whose CHECK on this has just failed goes on to read it,
 * and must read nothing instead of somewhere. */
static bool pb_first(const void *data, size_t len, uint32_t field, pb_field *out)
{
    pb_reader r;
    pb_field  f;

    memset(out, 0, sizeof(*out));
    out->data = "";
    pb_read_init(&r, data, len);
    while (pb_read(&r, &f)) {
        if (f.field == field) {
            *out = f;
            return true;
        }
    }
    return false;
}

#if LOGAGENT_HAVE_H2
/* One entry of a map<string, X>, found by key. `out` is the value field. */
static bool pb_map_find(const void *data, size_t len, uint32_t field, const char *key,
                        pb_field *out)
{
    pb_reader r;
    pb_field  f;
    size_t    klen = strlen(key);

    memset(out, 0, sizeof(*out));
    out->data = "";
    pb_read_init(&r, data, len);
    while (pb_read(&r, &f)) {
        if (f.field != field || f.wire != PB_WIRE_LEN)
            continue;
        pb_field k, v;
        if (!pb_first(f.data, f.len, 1, &k) || k.len != klen ||
            memcmp(k.data, key, klen) != 0)
            continue;
        if (pb_first(f.data, f.len, 2, &v)) {
            *out = v;
            return true;
        }
        /* A map value that is the type's default is left out by proto3, and
         * an absent value is an empty one. */
        memset(out, 0, sizeof(*out));
        out->wire = PB_WIRE_LEN;
        out->data = "";
        return true;
    }
    return false;
}
#endif

static bool pb_str_is(const pb_field *f, const char *want)
{
    return f->wire == PB_WIRE_LEN && f->len == strlen(want) &&
           memcmp(f->data, want, f->len) == 0;
}

#if LOGAGENT_HAVE_H2
/* Bit-exact, and deliberately so. Every value compared here is one a double
 * represents exactly, and a tolerance would hide the failure this is looking
 * for -- a number that arrived through the wrong wire type, or not at all. */
static bool pb_double_is(const pb_field *f, double want)
{
    double got = 0;
    memcpy(&got, &f->varint, sizeof(got));
    return memcmp(&got, &want, sizeof(got)) == 0;
}
#endif

/* The request the stub last captured. Static because it is up to nine
 * megabytes in production and a scenario's stack is not. */
static char  g_pb_body[512 * 1024];
static size_t g_pb_len;

#if LOGAGENT_HAVE_H2
static bool grpc_last_request(const it_stub *api)
{
    g_pb_len = it_stub_last_body(api, g_pb_body, sizeof(g_pb_body));
    return g_pb_len > 0;
}

/* Entry `n` of the captured WriteLogEntriesRequest. */
static bool grpc_entry(unsigned n, pb_field *out)
{
    pb_reader r;
    pb_field  f;
    unsigned  seen = 0;

    memset(out, 0, sizeof(*out));
    out->data = "";
    pb_read_init(&r, g_pb_body, g_pb_len);
    while (pb_read(&r, &f)) {
        if (f.field != 4 || f.wire != PB_WIRE_LEN)
            continue;
        if (seen++ == n) {
            *out = f;
            return true;
        }
    }
    return false;
}

/* An entry as the API stores it. The request carries a log name, a resource
 * and labels beside its entries, and an entry without its own has the
 * request's -- labels key by key. These read one the way the server does, so
 * a scenario asserts on what the entry says rather than on which of the two
 * places the sink wrote it; the scenarios that care about the place read the
 * fields themselves. */
static bool grpc_entry_log_name(const pb_field *entry, pb_field *out)
{
    return pb_first(entry->data, entry->len, 12, out) || pb_first(g_pb_body, g_pb_len, 1, out);
}

static bool grpc_entry_resource(const pb_field *entry, pb_field *out)
{
    return pb_first(entry->data, entry->len, 8, out) || pb_first(g_pb_body, g_pb_len, 2, out);
}

static bool grpc_entry_label(const pb_field *entry, const char *key, pb_field *out)
{
    return pb_map_find(entry->data, entry->len, 11, key, out) ||
           pb_map_find(g_pb_body, g_pb_len, 3, key, out);
}

typedef struct {
    gcp_stubs g;   /* only .meta is used; the API stub speaks gRPC */
    it_stub   api;
    char      api_dir[512];
    int       api_port;
} grpc_gcp;

static void grpc_gcp_start(grpc_gcp *gg, env *e)
{
    snprintf(gg->g.meta_dir, sizeof(gg->g.meta_dir), "%s/metastub", e->root);
    snprintf(gg->api_dir, sizeof(gg->api_dir), "%s/grpcapi", e->root);
    CHECK(it_mkdirs(gg->g.meta_dir) == 0);
    CHECK(it_mkdirs(gg->api_dir) == 0);

    gg->g.meta_port = next_port();
    gg->api_port    = next_port();
    CHECK(it_stub_start_mode(&gg->g.meta, gg->g.meta_port, gg->g.meta_dir, 200,
                             IT_STUB_METADATA));
    CHECK(it_stub_start_mode(&gg->api, gg->api_port, gg->api_dir, 200, IT_STUB_GRPC));
    it_stub_grpc_reply(&gg->api, 0, nullptr, 0);
}

static void grpc_gcp_stop(grpc_gcp *gg)
{
    it_stub_stop(&gg->g.meta);
    it_stub_stop(&gg->api);
}

static void grpc_gcp_config_batch(env *e, const grpc_gcp *gg, const char *batch,
                                  const char *extra)
{
    env_config(e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    transport: grpc\n"
               "    url: \"http://127.0.0.1:%d\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "%s"
               "%s"
               "routes:\n"
               "  - { match: {}, sinks: [gcp] }\n",
               gg->api_port, gg->g.meta_port, batch, extra);
}

static void grpc_gcp_config(env *e, const grpc_gcp *gg, const char *extra)
{
    grpc_gcp_config_batch(e, gg, "    batch_timeout: 100ms\n", extra);
}

#endif /* LOGAGENT_HAVE_H2 */

static const char FORTY_TOO_LARGE[] =
    "a line that is one of forty in a request something calls too large";

/* A request that something on the way calls too large is not its entries'
 * fault: an egress proxy with a megabyte's patience stands before an API
 * that takes ten. The same entries go again in requests of half the weight,
 * and half again, until they are taken -- all of them, over either
 * transport -- and the weight is remembered, so the next batch is not
 * refused all over again. Over REST the batch was dropped as refused; over
 * gRPC the proxy's 413, which reads as UNKNOWN, was sent again for as long
 * as the agent ran, and nothing behind it was ever sent. */
static void gcp_halves_a_request_called_too_large(env *e, it_stub *api, unsigned long long limit)
{
    /* Forty entries are some 7.7 KB of JSON and 5 KB of protobuf, whose
     * entries are some 125 bytes each. Each limit is well clear of the sizes
     * the halving passes through -- twenty entries refused, ten taken -- so
     * that it is two refusals wherever the run: the digits of an insertId,
     * an inode, an offset, move an entry's size by a few bytes. */
    it_stub_max_body(api, limit, 413);
    char *log = it_make_container_dir(e->root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines_at_once(log, 40, FORTY_TOO_LARGE);
    env_start_config(e);

    CHECK(it_wait_metric(e->port, "logagent_sink_sent_total{sink=\"gcp\"}", 40, 20000));
    unsigned long long dropped = 1, split = 0;
    CHECK(it_metric(e->port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped));
    CHECK_U64(dropped, 0);
    size_t refusals = lines_saying(e, "refused as too large");
    CHECK(refusals >= 2);
    CHECK(it_metric(e->port, "logagent_sink_requests_split_total{sink=\"gcp\"}", &split));
    CHECK_U64(split, refusals);

    /* The next forty go in requests that fit. Forgotten, the weight would be
     * found again by as many refusals as the first forty took; remembered,
     * there are none -- or one, on a runner slow enough that the ceiling has
     * begun to climb back (see the scenario after this one). */
    write_lines_at_once(log, 40, FORTY_TOO_LARGE);
    CHECK(it_wait_metric(e->port, "logagent_sink_sent_total{sink=\"gcp\"}", 80, 20000));
    CHECK(lines_saying(e, "refused as too large") <= refusals + 1);
    CHECK(it_wait_metric_below(e->port, "logagent_records_live", 1, 5000));

    env_stop(e);
    free(log);
}

/* An entry refused as too large on its own is too large itself: it is
 * dropped, counted as too large, and the entries beside it are written. */
static void gcp_drops_an_entry_too_large_alone(env *e, it_stub *api)
{
    it_stub_max_body(api, 2500, 413);
    char *log = it_make_container_dir(e->root, "prod", "api-0", UID_A, "app", "0.log");
    static char big[4001];
    memset(big, 'x', sizeof(big) - 1);
    it_append_cri(log, TS, "stdout", "F", "before it");
    it_append_cri(log, TS, "stdout", "F", big);
    it_append_cri(log, TS, "stdout", "F", "after it");
    env_start_config(e);

    CHECK(it_wait_metric(e->port, "logagent_sink_sent_total{sink=\"gcp\"}", 2, 20000));
    CHECK(it_wait_metric(e->port, "logagent_sink_dropped_total{sink=\"gcp\",reason=\"too_large\"}",
                         1, 10000));
    unsigned long long rejected = 1;
    CHECK(it_metric(e->port, "logagent_sink_dropped_total{sink=\"gcp\",reason=\"rejected\"}",
                    &rejected));
    CHECK_U64(rejected, 0);
    CHECK(agent_said(e, "too large on its own", "prod/api-0/app"));
    CHECK(it_wait_metric_below(e->port, "logagent_records_live", 1, 5000));

    env_stop(e);
    free(log);
}

/* A 413 cut short is a 413: the request goes again in halves. Taken for no
 * answer, the same request went again, for ever. Every answer is cut, the
 * 200s that take the halves too, which are written once. */
static void scenario_gcp_halves_a_request_cut_short(void)
{
    env e;
    env_init(&e);
    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);
    it_stub_cut_answer(&g.api, IT_CUT_RESET);
    gcp_config(&e, &g, "");
    gcp_halves_a_request_called_too_large(&e, &g.api, 2500);
    CHECK(agent_said(&e, "refused as too large", "not read in full"));
    gcp_stubs_stop(&g);
    env_done(&e);
}

static void scenario_gcp_halves_a_request_called_too_large(void)
{
    env e;
    env_init(&e);
    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);
    gcp_config(&e, &g, "");
    gcp_halves_a_request_called_too_large(&e, &g.api, 2500);
    gcp_stubs_stop(&g);
    env_done(&e);
}

static void scenario_gcp_drops_an_entry_too_large_alone(void)
{
    env e;
    env_init(&e);
    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);
    gcp_config(&e, &g, "");
    gcp_drops_an_entry_too_large_alone(&e, &g.api);
    gcp_stubs_stop(&g);
    env_done(&e);
}

#if LOGAGENT_HAVE_H2
static void scenario_grpc_gcp_halves_a_request_called_too_large(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);
    grpc_gcp_config(&e, &gg, "");
    gcp_halves_a_request_called_too_large(&e, &gg.api, 1500);
    grpc_gcp_stop(&gg);
    env_done(&e);
}

static void scenario_grpc_gcp_drops_an_entry_too_large_alone(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);
    grpc_gcp_config(&e, &gg, "");
    gcp_drops_an_entry_too_large_alone(&e, &gg.api);
    grpc_gcp_stop(&gg);
    env_done(&e);
}
#endif

/* A 413 from a proxy that later stops sending them: the ceiling it lowered
 * climbs back, doubling every few seconds of requests taken, until it is
 * where it started. Left where the refusals put it, every batch after a
 * passing storm of them would go in requests of a few records for the life
 * of the process. `api` stands in for the proxy, taking `limit` bytes; the
 * agent is configured, with one sink named `sink`, and not yet started. */
static void ceiling_climbs_back_after_a_413(env *e, it_stub *api, const char *sink,
                                            unsigned long long limit)
{
    char sent_name[128], dropped_name[128];
    snprintf(sent_name, sizeof(sent_name), "logagent_sink_sent_total{sink=\"%s\"}", sink);
    snprintf(dropped_name, sizeof(dropped_name), "logagent_sink_dropped_total{sink=\"%s\"}",
             sink);
    it_stub_max_body(api, limit, 413);
    char *log = it_make_container_dir(e->root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines_at_once(log, 40, FORTY_TOO_LARGE);
    /* The climb is said at info. */
    g_agent_level = "info";
    env_start_config(e);
    g_agent_level = "warn";
    CHECK(it_wait_metric(e->port, sent_name, 40, 20000));
    CHECK(lines_saying(e, "refused as too large") >= 2);

    /* What forty take while the ceiling is down. */
    unsigned before = it_stub_requests(api);
    write_lines_at_once(log, 40, FORTY_TOO_LARGE);
    CHECK(it_wait_metric(e->port, sent_name, 80, 20000));
    unsigned low = it_stub_requests(api) - before;
    CHECK(low >= 3);

    /* The proxy is fixed. Requests go on being taken, and the ceiling
     * doubles back, twice in some ten seconds. */
    it_stub_max_body(api, 0, 413);
    unsigned long long sent  = 80;
    bool               taken = true;
    for (int i = 0; i < 40 && taken && lines_saying(e, "back up to") < 2; i++) {
        write_lines(log, 5, "after the storm");
        sent += 5;
        taken = it_wait_metric(e->port, sent_name, sent, 10000);
        it_sleep_ms(500);
    }
    CHECK(taken);
    CHECK(lines_saying(e, "back up to") >= 2);

    /* And forty go in fewer requests than they did. */
    before = it_stub_requests(api);
    write_lines_at_once(log, 40, FORTY_TOO_LARGE);
    sent += 40;
    CHECK(it_wait_metric(e->port, sent_name, sent, 20000));
    CHECK(it_stub_requests(api) - before < low);

    unsigned long long dropped = 1;
    CHECK(it_metric(e->port, dropped_name, &dropped));
    CHECK_U64(dropped, 0);

    env_stop(e);
    free(log);
}

static void scenario_gcp_ceiling_climbs_back_after_a_413(void)
{
    env e;
    env_init(&e);
    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);
    gcp_config(&e, &g, "");
    ceiling_climbs_back_after_a_413(&e, &g.api, "gcp", 2500);
    gcp_stubs_stop(&g);
    env_done(&e);
}

/* What an application written for Cloud Logging's own agent says about
 * itself, in the members Google documents for structured logging: its trace,
 * its span, whether the trace is sampled, where in its source the line was
 * written, the operation it belongs to and the labels it wants to be found
 * by. Each becomes the entry's own field and leaves the payload; the
 * application's labels join the agent's, and do not restate one of them. */
#define SPECIAL_LINE                                                                      \
    "{\"message\":\"paid\","                                                              \
    "\"logging.googleapis.com/trace\":\"0af7651916cd43dd8448eb211c80319c\","              \
    "\"logging.googleapis.com/spanId\":\"b7ad6b7169203331\","                             \
    "\"logging.googleapis.com/trace_sampled\":true,"                                      \
    "\"logging.googleapis.com/sourceLocation\":"                                          \
    "{\"file\":\"pay.go\",\"line\":42,\"function\":\"pay.Charge\"},"                      \
    "\"logging.googleapis.com/operation\":"                                               \
    "{\"id\":\"op-7\",\"producer\":\"checkout\",\"first\":true},"                         \
    "\"logging.googleapis.com/labels\":"                                                  \
    "{\"tenant\":\"acme\",\"tier\":\"gold\",\"tenant\":\"twice\"},"                       \
    "\"tier\":\"from-the-field\",\"order\":\"A-1234\"}"

/* An application's labels whose names are different bytes and one name once
 * written: a byte that does not decode goes out as U+FFFD, so "k\xE9" and
 * "k\xE8" are one key in the entry's labels, and so is a key that spells
 * U+FFFD outright -- the repeated map key the API answers with 400 for the
 * whole request. The first is kept, as of two spelled the same.
 *
 * Given as an object, the member is lifted as JSON written out again, bytes
 * already replaced; given as a string that holds the object -- a logger
 * that encodes twice -- its text is the line's own bytes. */
static void scenario_gcp_application_labels_that_sanitise_alike(void)
{
    env e;
    env_init(&e);
    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"message\":\"m\",\"logging.googleapis.com/labels\":\"{\\\"k\xE9\\\":\\\"first\\\","
                  "\\\"k\xE8\\\":\\\"second\\\",\\\"k\xEF\xBF\xBD\\\":\\\"third\\\","
                  "\\\"long-name-\xE9zzzz\\\":\\\"a\\\",\\\"long-name-\xE8zzzz\\\":\\\"b\\\","
                  "\\\"other\\\":\\\"kept\\\"}\"}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);
    /* The entry's labels alone: the object that holds the last of them. */
    char *other  = strstr(body, "\"other\":\"kept\"");
    char *labels = nullptr;
    for (char *p = body; other && (p = strstr(p, "\"labels\":{")) != nullptr && p < other; p++)
        labels = p;
    char *const end = labels ? strchr(labels, '}') : nullptr;
    CHECK(labels != nullptr && end != nullptr);
    if (labels && end) {
        *end = '\0';
        CHECK_U64(count_substr(labels, "\"k\xEF\xBF\xBD\":"), 1);
        CHECK(strstr(labels, "\"k\xEF\xBF\xBD\":\"first\"") != nullptr);
        CHECK_U64(count_substr(labels, "\"long-name-\xEF\xBF\xBDzzzz\":"), 1);
        CHECK(strstr(labels, "\"long-name-\xEF\xBF\xBDzzzz\":\"a\"") != nullptr);
        CHECK(strstr(labels, "\"other\":\"kept\"") != nullptr);
    }

    unsigned long long dropped = 0;
    it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped);
    CHECK_U64(dropped, 0);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

static void scenario_gcp_lifts_structured_logging_members(void)
{
    env e;
    env_init(&e);
    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    gcp_config(&e, &g, "    label_fields: [tier]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", SPECIAL_LINE);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));
    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    /* The id alone opens no trace: it is named the way the API names one. */
    CHECK(strstr(body, "\"trace\":\"projects/it-project/traces/"
                       "0af7651916cd43dd8448eb211c80319c\"") != nullptr);
    CHECK(strstr(body, "\"spanId\":\"b7ad6b7169203331\"") != nullptr);
    CHECK(strstr(body, "\"traceSampled\":true") != nullptr);
    CHECK(strstr(body, "\"sourceLocation\":{\"file\":\"pay.go\",\"line\":\"42\","
                       "\"function\":\"pay.Charge\"}") != nullptr);
    CHECK(strstr(body, "\"operation\":{\"id\":\"op-7\",\"producer\":\"checkout\","
                       "\"first\":true}") != nullptr);
    /* Its labels beside the agent's: the first of a repeat, and not the one
     * label_fields already gave the entry. */
    CHECK(strstr(body, "\"tenant\":\"acme\"") != nullptr);
    CHECK_U64(count_substr(body, "\"tenant\":"), 1);
    CHECK(strstr(body, "\"tier\":\"from-the-field\"") != nullptr);
    CHECK_U64(count_substr(body, "\"tier\":"), 1);
    /* And none of it in the payload twice, under its long name. */
    CHECK(strstr(body, "logging.googleapis.com/") == nullptr);
    CHECK(strstr(body, "\"order\":\"A-1234\"") != nullptr);
    CHECK(strstr(body, "\"message\":\"paid\"") != nullptr);

    /* A member that is not the shape its name promises stays a field, and a
     * trace already named in full is left as it was written. */
    it_append_cri(log, TS, "stdout", "F",
                  "{\"message\":\"odd\","
                  "\"logging.googleapis.com/trace\":\"projects/other/traces/abc\","
                  "\"logging.googleapis.com/trace_sampled\":\"maybe\","
                  "\"logging.googleapis.com/sourceLocation\":\"somewhere\"}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 2, 10000));
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);
    CHECK(strstr(body, "\"trace\":\"projects/other/traces/abc\"") != nullptr);
    CHECK(strstr(body, "\"logging.googleapis.com/trace_sampled\":\"maybe\"") != nullptr);
    CHECK(strstr(body, "\"logging.googleapis.com/sourceLocation\":\"somewhere\"") != nullptr);
    CHECK(strstr(body, "\"traceSampled\"") == nullptr);
    CHECK(strstr(body, "\"sourceLocation\":{") == nullptr);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

#if LOGAGENT_HAVE_H2
/* The same over gRPC, where each is a field of the LogEntry message by its
 * number: operation 15, trace 22, source_location 23, span_id 27,
 * trace_sampled 30. */
static void scenario_gcp_grpc_lifts_structured_logging_members(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    grpc_gcp_config(&e, &gg, "    label_fields: [tier]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", SPECIAL_LINE);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    CHECK(grpc_last_request(&gg.api));
    pb_field entry, f, m;
    CHECK(grpc_entry(0, &entry));
    CHECK(pb_first(entry.data, entry.len, 22, &f) &&
          pb_str_is(&f, "projects/it-project/traces/0af7651916cd43dd8448eb211c80319c"));
    CHECK(pb_first(entry.data, entry.len, 27, &f) && pb_str_is(&f, "b7ad6b7169203331"));
    CHECK(pb_first(entry.data, entry.len, 30, &f) && f.wire == PB_WIRE_VARINT && f.varint == 1);

    CHECK(pb_first(entry.data, entry.len, 23, &f));
    CHECK(pb_first(f.data, f.len, 1, &m) && pb_str_is(&m, "pay.go"));
    CHECK(pb_first(f.data, f.len, 2, &m) && m.wire == PB_WIRE_VARINT && m.varint == 42);
    CHECK(pb_first(f.data, f.len, 3, &m) && pb_str_is(&m, "pay.Charge"));

    CHECK(pb_first(entry.data, entry.len, 15, &f));
    CHECK(pb_first(f.data, f.len, 1, &m) && pb_str_is(&m, "op-7"));
    CHECK(pb_first(f.data, f.len, 2, &m) && pb_str_is(&m, "checkout"));
    CHECK(pb_first(f.data, f.len, 3, &m) && m.wire == PB_WIRE_VARINT && m.varint == 1);
    CHECK(!pb_first(f.data, f.len, 4, &m));

    CHECK(grpc_entry_label(&entry, "tenant", &f) && pb_str_is(&f, "acme"));
    CHECK(grpc_entry_label(&entry, "tier", &f) && pb_str_is(&f, "from-the-field"));

    /* The payload keeps what is not one of them, and none of them. */
    CHECK(pb_first(entry.data, entry.len, 6, &f));
    CHECK(memmem(f.data, f.len, "logging.googleapis.com/", 23) == nullptr);
    CHECK(memmem(f.data, f.len, "A-1234", 6) != nullptr);

    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

/* A line as long as a line may be is an entry longer than an entry may be:
 * the two limits are the same figure, and the entry has an envelope. It
 * arrives, short by what it was over, with the label that says so -- here
 * over gRPC, where the message is a field of the entry and the label an
 * entry of its map. The line is under max_line_bytes, so nothing upstream
 * marked it: the label is the sink's own. */
static void scenario_gcp_grpc_cuts_a_line_at_the_limit(void)
{
    /* As text, and as a JSON line whose message is nearly all of it: the
     * message is then a member of the payload's struct, beside the others. */
    for (int as_json = 0; as_json < 2; as_json++) {
        env e;
        env_init(&e);

        grpc_gcp gg;
        grpc_gcp_start(&gg, &e);

        char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
        grpc_gcp_config(&e, &gg, "");
        env_start_config(&e);

        enum { LONG = 262000 };
        static char line[LONG];
        memset(line, 'x', sizeof(line));
        if (as_json) {
            static const char head[] = "{\"kept\":\"yes\",\"msg\":\"";
            memcpy(line, head, sizeof(head) - 1);
            memcpy(line + sizeof(line) - 2, "\"}", 2);
        }
        append_long_cri(log, line, sizeof(line));

        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));
        CHECK(it_wait_metric(e.port, "logagent_gcp_entries_cut_total{sink=\"gcp\"}", 1, 5000));
        unsigned long long dropped = 1;
        CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\",reason=\"too_large\"}",
                        &dropped));
        CHECK_U64(dropped, 0);

        CHECK(grpc_last_request(&gg.api));
        pb_field entry, payload, mark;
        CHECK(grpc_entry(0, &entry));
        CHECK(entry.len <= 256 * 1024);
        /* text_payload is 3 and json_payload 6; either way it is nearly all
         * of the entry, and nearly all of what an entry may be. */
        CHECK(pb_first(entry.data, entry.len, as_json ? 6 : 3, &payload));
        CHECK(payload.len < LONG && payload.len > 255 * 1024);
        CHECK(grpc_entry_label(&entry, "truncated", &mark) && pb_str_is(&mark, "true"));

        env_stop(&e);
        grpc_gcp_stop(&gg);
        free(log);
        env_done(&e);
    }
}

#endif /* LOGAGENT_HAVE_H2 */

/* ------------------------------------------------------------ otlp sink -- */

/* An ExportLogsServiceRequest, taken apart far enough to assert on. The field
 * numbers are otlpwire.h's, restated rather than included, because a test that
 * reads the same constants the encoder wrote is a test of neither. */
#define OT_RESOURCE_LOGS 1
#define OT_RESOURCE      1
#define OT_SCOPE_LOGS    2
#define OT_RES_ATTRS     1
#define OT_SCOPE         1
#define OT_LOG_RECORDS   2
#define OT_TIME          1
#define OT_SEVNUM        2
#define OT_SEVTEXT       3
#define OT_BODY          5
#define OT_ATTRS         6
#define OT_TRACE_ID      9
#define OT_SPAN_ID       10
#define OT_KEY           1
#define OT_VALUE         2
#define OT_STRING_VALUE  1

/* An attribute's string value, by key, out of a run of KeyValue fields. */
static bool ot_attr(const void *data, size_t len, uint32_t field, const char *key,
                    pb_field *out)
{
    pb_reader r;
    pb_field  kv;
    pb_read_init(&r, data, len);
    while (pb_read(&r, &kv)) {
        if (kv.field != field || kv.wire != PB_WIRE_LEN)
            continue;
        pb_field k, v, sv;
        if (!pb_first(kv.data, kv.len, OT_KEY, &k) || !pb_str_is(&k, key))
            continue;
        if (!pb_first(kv.data, kv.len, OT_VALUE, &v))
            return false;
        if (!pb_first(v.data, v.len, OT_STRING_VALUE, &sv))
            return false;
        *out = sv;
        return true;
    }
    return false;
}

/* Group `n` of the captured request, and its Resource and ScopeLogs. */
static bool ot_group(unsigned n, pb_field *resource, pb_field *scope_logs)
{
    pb_reader r;
    pb_field  g;
    unsigned  seen = 0;
    pb_read_init(&r, g_pb_body, g_pb_len);
    while (pb_read(&r, &g)) {
        if (g.field != OT_RESOURCE_LOGS || g.wire != PB_WIRE_LEN)
            continue;
        if (seen++ != n)
            continue;
        return pb_first(g.data, g.len, OT_RESOURCE, resource) &&
               pb_first(g.data, g.len, OT_SCOPE_LOGS, scope_logs);
    }
    return false;
}

static unsigned ot_group_count(void)
{
    pb_reader r;
    pb_field  g;
    unsigned  n = 0;
    pb_read_init(&r, g_pb_body, g_pb_len);
    while (pb_read(&r, &g))
        if (g.field == OT_RESOURCE_LOGS)
            n++;
    return n;
}

static bool ot_record(const pb_field *scope_logs, unsigned n, pb_field *out)
{
    pb_reader r;
    pb_field  rec;
    unsigned  seen = 0;
    pb_read_init(&r, scope_logs->data, scope_logs->len);
    while (pb_read(&r, &rec)) {
        if (rec.field != OT_LOG_RECORDS || rec.wire != PB_WIRE_LEN)
            continue;
        if (seen++ == n) {
            *out = rec;
            return true;
        }
    }
    return false;
}

static unsigned ot_record_count(const pb_field *scope_logs)
{
    pb_reader r;
    pb_field  rec;
    unsigned  n = 0;
    pb_read_init(&r, scope_logs->data, scope_logs->len);
    while (pb_read(&r, &rec))
        if (rec.field == OT_LOG_RECORDS)
            n++;
    return n;
}

/* The captured request, ungzipped when the sink gzipped it. Every scenario
 * goes through here so that "what was on the wire" and "what it meant" stay
 * one question. */
static bool ot_last_request(const it_stub *api, bool expect_gzip)
{
    static char raw[256 * 1024];
    size_t      n = it_stub_last_body(api, raw, sizeof(raw));
    if (n == 0)
        return false;

    bool looks_gzipped = n > 2 && (unsigned char)raw[0] == 0x1f && (unsigned char)raw[1] == 0x8b;
    if (expect_gzip != looks_gzipped) {
        test_failf(__FILE__, __LINE__, "expected the body %s be gzipped; it %s",
                   expect_gzip ? "to" : "not to", looks_gzipped ? "was" : "was not");
        return false;
    }
    if (!looks_gzipped) {
        memcpy(g_pb_body, raw, n);
        g_pb_len = n;
        return true;
    }

    buf out = BUF_INIT;
    if (!gzip_ref_uncompress(raw, n, &out)) {
        test_failf(__FILE__, __LINE__, "the captured body is not a readable gzip member");
        buf_free(&out);
        return false;
    }
    if (out.len > sizeof(g_pb_body)) {
        buf_free(&out);
        return false;
    }
    memcpy(g_pb_body, out.p, out.len);
    g_pb_len = out.len;
    buf_free(&out);
    return true;
}

/* The captured request, decoded from an LZ4 frame by the reference decoder. */
static bool ot_last_request_lz4(const it_stub *api)
{
    static char raw[256 * 1024];
    size_t      n = it_stub_last_body(api, raw, sizeof(raw));
    if (n == 0)
        return false;
    buf out = BUF_INIT;
    if (!lz4_ref_uncompress(raw, n, &out)) {
        test_failf(__FILE__, __LINE__, "the captured body is not a readable LZ4 frame");
        buf_free(&out);
        return false;
    }
    bool fits = out.len <= sizeof(g_pb_body);
    if (fits) {
        memcpy(g_pb_body, out.p, out.len);
        g_pb_len = out.len;
    }
    buf_free(&out);
    return fits;
}

/* The batching lives in `extra` rather than here, for the reason es_config
 * gives: a YAML map cannot carry the same key twice, and the cases below
 * disagree about how long a batch should wait. OTLP_DEFAULTS is what a case
 * says when it has no opinion. */
#define OTLP_DEFAULTS "    batch_timeout: 100ms\n"

static void otlp_config(env *e, int stub_port, const char *extra)
{
    env_config(e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: otlp\n"
               "    type: otlp\n"
               "    url: \"http://127.0.0.1:%d\"\n"
               "%s"
               "routes:\n"
               "  - { match: {}, sinks: [otlp] }\n",
               stub_port, extra);
}

/* Every sink says a refused push once a minute, however many it drops: a
 * destination that refuses a backlog push by push, with the line each sink
 * writes for it said once and the rest counted. */
typedef enum { REFUSAL_ES, REFUSAL_OTLP, REFUSAL_GCP } refusal_sink;

static void refusal_case(refusal_sink which)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

    it_stub     stub;
    gcp_stubs   g;
    const char *name, *says;
    if (which == REFUSAL_GCP) {
        gcp_stubs_start(&g, &e, 400);
        gcp_config(&e, &g, "    batch_entries: 5\n");
        name = "gcp";
        says = "Cloud Logging rejected";
    } else {
        char dir[320];
        snprintf(dir, sizeof(dir), "%s/stub", e.root);
        CHECK(it_mkdirs(dir) == 0);
        int port = next_port();
        CHECK(it_stub_start(&stub, port, dir, 400));
        if (which == REFUSAL_ES) {
            es_config(&e, port, ES_DEFAULTS "    batch_entries: 5\n");
            name = "es";
            says = "Elasticsearch rejected";
        } else {
            otlp_config(&e, port, "    batch_entries: 5\n    batch_timeout: 100ms\n");
            name = "otlp";
            says = "the receiver refused";
        }
    }
    env_start_config(&e);
    write_lines(log, 40, "refused");

    char dropped[96];
    snprintf(dropped, sizeof(dropped), "logagent_sink_dropped_total{sink=\"%s\",reason=\"rejected\"}",
             name);
    CHECK(it_wait_metric(e.port, dropped, 40, 15000));
    CHECK_U64(lines_saying(&e, says), 1);

    env_stop(&e);
    if (which == REFUSAL_GCP)
        gcp_stubs_stop(&g);
    else
        it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

static void scenario_refusals_es(void)
{
    refusal_case(REFUSAL_ES);
}
static void scenario_refusals_otlp(void)
{
    refusal_case(REFUSAL_OTLP);
}
static void scenario_refusals_gcp(void)
{
    refusal_case(REFUSAL_GCP);
}

/* logagent_sink_delay_seconds through an outage, for each sink, since each
 * holds the batch it keeps sending in its own way: the gauge climbs while the
 * destination refuses, and falls to zero once it takes what it was sent. */
typedef enum { DELAY_LOKI, DELAY_ES, DELAY_OTLP, DELAY_GCP, DELAY_LANES } delay_sink;

static void delay_case(delay_sink which)
{
    env e;
    env_init(&e);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

    it_stub     stub;
    gcp_stubs   g;
    it_stub    *dest = &stub;
    const char *name = "loki";
    int         ok   = 204;
    if (which == DELAY_GCP) {
        gcp_stubs_start(&g, &e, 503);
        gcp_config(&e, &g, "");
        dest = &g.api;
        name = "gcp";
        ok   = 200;
    } else {
        char dir[320];
        snprintf(dir, sizeof(dir), "%s/stub", e.root);
        CHECK(it_mkdirs(dir) == 0);
        int port = next_port();
        CHECK(it_stub_start(&stub, port, dir, 503));
        switch (which) {
        case DELAY_ES:
            it_stub_set_reply(&stub, "{\"took\":3,\"errors\":false}");
            es_config(&e, port, ES_DEFAULTS);
            name = "es";
            ok   = 200;
            break;
        case DELAY_OTLP:
            otlp_config(&e, port, "    batch_timeout: 100ms\n    compression: none\n");
            name = "otlp";
            ok   = 200;
            break;
        case DELAY_LANES:
            loki_config(&e, port, "    batches_in_flight: 2\n");
            break;
        default:
            loki_config(&e, port, "");
            break;
        }
    }
    env_start_config(&e);
    write_lines(log, 5, "waiting");

    char gauge[96];
    snprintf(gauge, sizeof(gauge), "logagent_sink_delay_seconds{sink=\"%s\"}", name);
    CHECK(it_wait_metric(e.port, gauge, 3, 15000));
    /* Seconds since these five were read, and not since the clock began. */
    unsigned long long waited = 0;
    CHECK(it_metric(e.port, gauge, &waited) && waited < 60);
    it_stub_respond(dest, ok);
    char sent[96];
    snprintf(sent, sizeof(sent), "logagent_sink_sent_total{sink=\"%s\"}", name);
    CHECK(it_wait_metric(e.port, sent, 5, 30000));
    CHECK(it_wait_metric_below(e.port, gauge, 1, 5000));

    env_stop(&e);
    if (which == DELAY_GCP)
        gcp_stubs_stop(&g);
    else
        it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

static void scenario_delay_loki(void)
{
    delay_case(DELAY_LOKI);
}
static void scenario_delay_lanes(void)
{
    delay_case(DELAY_LANES);
}
static void scenario_delay_es(void)
{
    delay_case(DELAY_ES);
}
static void scenario_delay_otlp(void)
{
    delay_case(DELAY_OTLP);
}
static void scenario_delay_gcp(void)
{
    delay_case(DELAY_GCP);
}

/* The happy path over OTLP/HTTP, and the shape of the message: one group for
 * one file, the semantic-convention names where they belong, and the body. */
static void scenario_otlp_delivers(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port, OTLP_DEFAULTS "    compression: none\n");
    env_start_config(&e);

    /* In one write, so that one read takes them into one batch: a line at a
     * time, a slow runner can read the first before the rest are there and
     * the timer sends it alone, and the last request is not all of them. */
    write_lines_at_once(log, 3, "hello otlp");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 3, 10000));

    char ctype[64];
    CHECK(it_stub_last_header(&stub, "Content-Type", ctype, sizeof(ctype)));
    CHECK_STR(ctype, "application/x-protobuf");
    char enc[64];
    CHECK(!it_stub_last_header(&stub, "Content-Encoding", enc, sizeof(enc)));

    char path[128];
    CHECK(it_stub_last_path(&stub, path, sizeof(path)));
    CHECK_STR(path, "/v1/logs");

    CHECK(ot_last_request(&stub, false));
    CHECK_U64(ot_group_count(), 1);

    pb_field resource, scope_logs, f;
    CHECK(ot_group(0, &resource, &scope_logs));
    CHECK_U64(ot_record_count(&scope_logs), 3);

    /* Resource: what is true of the file, written once for all three. */
    CHECK(ot_attr(resource.data, resource.len, OT_RES_ATTRS, "k8s.namespace.name", &f));
    CHECK(pb_str_is(&f, "prod"));
    CHECK(ot_attr(resource.data, resource.len, OT_RES_ATTRS, "k8s.pod.name", &f));
    CHECK(pb_str_is(&f, "api-0"));
    CHECK(ot_attr(resource.data, resource.len, OT_RES_ATTRS, "k8s.pod.uid", &f));
    CHECK(pb_str_is(&f, UID_A));
    CHECK(ot_attr(resource.data, resource.len, OT_RES_ATTRS, "k8s.container.name", &f));
    CHECK(pb_str_is(&f, "app"));
    /* service.name falls back to the container when no app label resolved,
     * because a record without one lands under "unknown_service". */
    CHECK(ot_attr(resource.data, resource.len, OT_RES_ATTRS, "service.name", &f));
    CHECK(pb_str_is(&f, "app"));

    /* The scope names the agent that produced the records. */
    pb_field scope;
    CHECK(pb_first(scope_logs.data, scope_logs.len, OT_SCOPE, &scope));
    CHECK(pb_first(scope.data, scope.len, 1, &f));
    CHECK(pb_str_is(&f, "logagent"));

    pb_field rec;
    CHECK(ot_record(&scope_logs, 0, &rec));
    CHECK(pb_first(rec.data, rec.len, OT_BODY, &f));
    pb_field sv;
    CHECK(pb_first(f.data, f.len, OT_STRING_VALUE, &sv));
    CHECK(pb_str_is(&sv, "hello otlp"));

    /* log.iostream and log.file.path are record attributes and not resource
     * ones -- two streams of one container share a Resource. */
    CHECK(ot_attr(rec.data, rec.len, OT_ATTRS, "log.iostream", &f));
    CHECK(pb_str_is(&f, "stdout"));
    CHECK(ot_attr(rec.data, rec.len, OT_ATTRS, "log.file.path", &f));
    CHECK(!ot_attr(resource.data, resource.len, OT_RES_ATTRS, "log.iostream", &f));

    /* A timestamp is a fixed64 of nanoseconds, not a string. */
    CHECK(pb_first(rec.data, rec.len, OT_TIME, &f));
    CHECK(f.wire == PB_WIRE_I64);
    CHECK(f.varint > 0);

    /* An unparsed line has no severity, and OTLP says so with UNSPECIFIED
     * rather than with a level nobody chose -- so the field is absent. */
    CHECK(!pb_first(rec.data, rec.len, OT_SEVNUM, &f));
    CHECK(!pb_first(rec.data, rec.len, OT_SEVTEXT, &f));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* Two files in one batch are two ResourceLogs, not two copies of everything:
 * that grouping is the whole reason this sink holds a per-group linked list. */
static void scenario_otlp_groups_by_source(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));

    char *a = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *b = it_make_container_dir(e.root, "demo", "web-0", UID_B, "web", "0.log");
    otlp_config(&e, port, BATCH_OF(4) "    compression: none\n");
    env_start_config(&e);

    write_lines(a, 2, "from api");
    write_lines(b, 2, "from web");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 4, 10000));

    CHECK(ot_last_request(&stub, false));
    /* Both files in one request means two groups; four would mean the records
     * interleaved and each started its own. */
    CHECK_U64(ot_group_count(), 2);

    unsigned total = 0;
    for (unsigned g = 0; g < ot_group_count(); g++) {
        pb_field resource, scope_logs;
        CHECK(ot_group(g, &resource, &scope_logs));
        total += ot_record_count(&scope_logs);
    }
    CHECK_U64(total, 4);

    env_stop(&e);
    it_stub_stop(&stub);
    free(a);
    free(b);
}

/* The text of a record's body, or false. */
static bool ot_body(const pb_field *rec, pb_field *text)
{
    pb_field any;
    return pb_first(rec->data, rec->len, OT_BODY, &any) &&
           pb_first(any.data, any.len, OT_STRING_VALUE, text);
}

/* Every record says which stream it was written to and which file it was read
 * from, and says it of itself. The two are the same bytes for a run of
 * records and are encoded once for the run -- so a run that ends, at the
 * other stream or at the next file, has to be noticed. */
static void scenario_otlp_each_record_names_its_own_stream_and_file(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));

    char *a = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *b = it_make_container_dir(e.root, "demo", "web-0", UID_B, "web", "0.log");
    otlp_config(&e, port, "    batch_timeout: 1s\n    compression: none\n");
    env_start_config(&e);

    static const struct {
        int         file;
        const char *stream, *msg;
    } lines[] = {
        /* Each file begins and ends on stdout, so that whichever is read
         * first, the run that ends with it ends by the file alone. */
        { 0, "stdout", "api one" }, { 0, "stderr", "api two" },  { 0, "stdout", "api three" },
        { 1, "stdout", "web one" }, { 1, "stderr", "web two" },  { 1, "stderr", "web three" },
        { 1, "stdout", "web four" },
    };
    for (size_t i = 0; i < _Countof(lines); i++)
        CHECK(it_append_cri(lines[i].file ? b : a, TS, lines[i].stream, "F", lines[i].msg) == 0);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", _Countof(lines),
                         10000));

    CHECK(ot_last_request(&stub, false));
    CHECK_U64(ot_group_count(), 2);
    unsigned seen = 0;
    for (unsigned g = 0; g < ot_group_count(); g++) {
        pb_field resource, scope_logs;
        CHECK(ot_group(g, &resource, &scope_logs));
        for (unsigned n = 0; n < ot_record_count(&scope_logs); n++) {
            pb_field rec, text, f;
            CHECK(ot_record(&scope_logs, n, &rec));
            CHECK(ot_body(&rec, &text));
            for (size_t i = 0; i < _Countof(lines); i++) {
                if (!pb_str_is(&text, lines[i].msg))
                    continue;
                seen++;
                CHECK(ot_attr(rec.data, rec.len, OT_ATTRS, "log.iostream", &f));
                CHECK(pb_str_is(&f, lines[i].stream));
                CHECK(ot_attr(rec.data, rec.len, OT_ATTRS, "log.file.path", &f));
                const char *want = lines[i].file ? b : a;
                size_t      wlen = strlen(want);
                /* The agent's path for the file ends as the test's does. */
                const char *tail = lines[i].file ? "/web/0.log" : "/app/0.log";
                size_t      tlen = strlen(tail);
                CHECK(wlen >= tlen && memcmp(want + wlen - tlen, tail, tlen) == 0);
                CHECK(f.len >= tlen && memcmp((const char *)f.data + f.len - tlen, tail, tlen) == 0);
            }
        }
    }
    CHECK_U64(seen, _Countof(lines));

    env_stop(&e);
    it_stub_stop(&stub);
    free(a);
    free(b);
}

/* Text that is not UTF-8 is repaired wherever in it the bad byte stands. The
 * check reads eight bytes at a look where it can, and a byte in any of the
 * eight places is one it has to see -- as is one behind characters that are
 * more than a byte long, where it goes back to looking a byte at a time. */
static void scenario_otlp_repairs_a_bad_byte_wherever_it_stands(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port, BATCH_OF(73) "    compression: none\n");
    env_start_config(&e);

    /* Every place: the check looks at whole words and then, once, at the
     * last eight bytes; and a line of fewer than eight is two looks that
     * overlap. Each is a place for a bad byte to go unseen. */
    enum { PLACES = 26, SHORT = 9, SHORTS = SHORT * (SHORT + 1) / 2 };
    static const char base[] = "Abcdefgh Ijklmnop Qrstuvwx";
    static_assert(sizeof(base) - 1 == PLACES, "a bad byte at every place of the line");
    for (int at = 0; at < PLACES; at++) {
        char msg[sizeof(base)];
        memcpy(msg, base, sizeof(base));
        msg[at] = '\xff';
        CHECK(it_append_cri(log, TS, "stdout", "F", msg) == 0);
    }
    CHECK(it_append_cri(log, TS, "stdout", "F", "h\xc3\xa9llo w\xc3\xb6rld, twelve more \xff!") == 0);
    CHECK(it_append_cri(log, TS, "stdout", "F", "h\xc3\xa9llo w\xc3\xb6rld, and nothing wrong") == 0);
    /* And lines of one byte to nine, the bad byte at each place of each. */
    for (int n = 1; n <= SHORT; n++) {
        for (int at = 0; at < n; at++) {
            char msg[SHORT + 1];
            memcpy(msg, "Zyxwvutsr", (size_t)n);
            msg[at] = '\xff';
            msg[n]  = '\0';
            CHECK(it_append_cri(log, TS, "stdout", "F", msg) == 0);
        }
    }
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", PLACES + 2 + SHORTS, 10000));

    CHECK(ot_last_request(&stub, false));
    pb_field resource, scope_logs;
    CHECK(ot_group(0, &resource, &scope_logs));
    CHECK_U64(ot_record_count(&scope_logs), PLACES + 2 + SHORTS);
    for (unsigned at = 0; at < PLACES; at++) {
        pb_field rec, text;
        CHECK(ot_record(&scope_logs, at, &rec));
        CHECK(ot_body(&rec, &text));
        char   want[sizeof(base) + 2];
        size_t n = 0;
        memcpy(want, base, at);
        n += at;
        memcpy(want + n, "\xEF\xBF\xBD", 3);
        n += 3;
        memcpy(want + n, base + at + 1, sizeof(base) - 1 - at - 1);
        n += sizeof(base) - 1 - at - 1;
        want[n] = '\0';
        /* Not the body itself: what failed to be repaired is not text. */
        if (!pb_str_is(&text, want))
            test_failf(__FILE__, __LINE__, "a bad byte at %u: a body of %zu byte(s), want %zu", at,
                       (size_t)text.len, n);
        test_checks++;
    }
    pb_field rec, text;
    CHECK(ot_record(&scope_logs, PLACES, &rec));
    CHECK(ot_body(&rec, &text));
    CHECK(pb_str_is(&text, "h\xc3\xa9llo w\xc3\xb6rld, twelve more \xEF\xBF\xBD!"));
    CHECK(ot_record(&scope_logs, PLACES + 1, &rec));
    CHECK(ot_body(&rec, &text));
    CHECK(pb_str_is(&text, "h\xc3\xa9llo w\xc3\xb6rld, and nothing wrong"));
    unsigned nth = PLACES + 2;
    for (unsigned n = 1; n <= SHORT; n++) {
        for (unsigned at = 0; at < n; at++, nth++) {
            static const char letters[] = "Zyxwvutsr";
            char              want[SHORT + 3];
            memcpy(want, letters, at);
            memcpy(want + at, "\xEF\xBF\xBD", 3);
            memcpy(want + at + 3, &letters[at + 1], n - at - 1);
            want[n + 2] = '\0';
            CHECK(ot_record(&scope_logs, nth, &rec));
            CHECK(ot_body(&rec, &text));
            if (!pb_str_is(&text, want))
                test_failf(__FILE__, __LINE__, "a line of %u with a bad byte at %u: a body of %zu byte(s)",
                           n, at, (size_t)text.len);
            test_checks++;
        }
    }

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* gzip on the wire, and the same message underneath it. */
static void scenario_otlp_gzip(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port, OTLP_DEFAULTS); /* gzip is the default */
    env_start_config(&e);

    /* In one write, so that one read takes them into one batch: a line at a
     * time, a slow runner can read the first before the rest are there and
     * the timer sends it alone, and the last request is not all of them. */
    write_lines_at_once(log, 5, "compress me");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 5, 10000));

    char enc[64];
    CHECK(it_stub_last_header(&stub, "Content-Encoding", enc, sizeof(enc)));
    CHECK_STR(enc, "gzip");

    /* Inflated with the reference decoder, then read as protobuf: the sink is
     * only correct if both halves are. */
    CHECK(ot_last_request(&stub, true));
    pb_field resource, scope_logs, f;
    CHECK(ot_group(0, &resource, &scope_logs));
    CHECK_U64(ot_record_count(&scope_logs), 5);
    CHECK(ot_attr(resource.data, resource.len, OT_RES_ATTRS, "k8s.pod.name", &f));
    CHECK(pb_str_is(&f, "api-0"));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* lz4 when asked, said in the header, and the same message underneath it. */
static void scenario_otlp_lz4(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port, OTLP_DEFAULTS "    compression: lz4\n");
    env_start_config(&e);

    /* In one write, so that one read takes them into one batch: a line at a
     * time, a slow runner can read the first before the rest are there and
     * the timer sends it alone, and the last request is not all of them. */
    write_lines_at_once(log, 5, "compress me faster");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 5, 10000));

    char enc[64];
    CHECK(it_stub_last_header(&stub, "Content-Encoding", enc, sizeof(enc)));
    CHECK_STR(enc, "lz4");

    CHECK(ot_last_request_lz4(&stub));
    pb_field resource, scope_logs, f;
    CHECK(ot_group(0, &resource, &scope_logs));
    CHECK_U64(ot_record_count(&scope_logs), 5);
    CHECK(ot_attr(resource.data, resource.len, OT_RES_ATTRS, "k8s.pod.name", &f));
    CHECK(pb_str_is(&f, "api-0"));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* One pod's batch far larger than the piece the sink encodes a group in
 * (OTLP_PIECE_*, 24 to 48 KB): it goes as several ResourceLogs, each with the
 * pod's Resource and the records in the order they were written, in one
 * request -- gzip, lz4 or as it is. The request is compressed as it is
 * encoded, and a group is never held whole. */
static void otlp_big_group(const char *compression)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));

    enum { LINES = 1000 };
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    for (int i = 0; i < LINES; i++) {
        char msg[160];
        snprintf(msg, sizeof(msg), "line %04d of a pod that logs a great deal, the same words over "
                                   "and over, so that it compresses",
                 i);
        it_append_cri(log, TS, "stdout", "F", msg);
    }
    char extra[160];
    snprintf(extra, sizeof(extra),
             "    batch_timeout: 2s\n    batch_entries: %d\n    compression: %s\n", LINES,
             compression);
    otlp_config(&e, port, extra);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", LINES, 15000));
    CHECK(it_wait_metric(e.port, "logagent_otlp_exports_total{sink=\"otlp\"}", 1, 5000));
    CHECK(!it_wait_metric(e.port, "logagent_otlp_exports_total{sink=\"otlp\"}", 2, 300));

    bool read = strcmp(compression, "lz4") == 0 ? ot_last_request_lz4(&stub)
                                                : ot_last_request(&stub, strcmp(compression, "gzip") == 0);
    CHECK(read);
    if (read) {
        unsigned groups = ot_group_count(), seen = 0, out_of_order = 0, foreign = 0;
        /* A quarter of a megabyte of records is several pieces at any
         * codec's size. */
        CHECK(groups >= 4);
        for (unsigned g = 0; g < groups; g++) {
            pb_field resource, scope_logs, f, rec, text;
            CHECK(ot_group(g, &resource, &scope_logs));
            if (!ot_attr(resource.data, resource.len, OT_RES_ATTRS, "k8s.pod.name", &f) ||
                !pb_str_is(&f, "api-0"))
                foreign++;
            unsigned n = ot_record_count(&scope_logs);
            CHECK(n > 0);
            for (unsigned i = 0; i < n; i++, seen++) {
                char want[16];
                snprintf(want, sizeof(want), "line %04u ", seen);
                if (!ot_record(&scope_logs, i, &rec) || !ot_body(&rec, &text) ||
                    text.len < strlen(want) || memcmp(text.data, want, strlen(want)) != 0)
                    out_of_order++;
            }
        }
        CHECK_U64(seen, LINES);
        CHECK_U64(out_of_order, 0);
        CHECK_U64(foreign, 0);
    }

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

static void scenario_otlp_big_group_gzip(void)
{
    otlp_big_group("gzip");
}

static void scenario_otlp_big_group_lz4(void)
{
    otlp_big_group("lz4");
}

static void scenario_otlp_big_group_none(void)
{
    otlp_big_group("none");
}

/* Three sinks in one agent -- Loki, Elasticsearch gzipped and OTLP in lz4 --
 * every one of whose requests is written into the one stream window the
 * process has (stream_window()), and is several of that window long. Each is
 * encoded and compressed in one go, so they take turns with it; each request
 * still reads back as every line, once, in order. */
static void scenario_sinks_share_one_stream_window(void)
{
    env e;
    env_init(&e);

    char dirs[3][512];
    it_stub stubs[3];
    int     ports[3];
    for (int i = 0; i < 3; i++) {
        ports[i] = next_port();
        snprintf(dirs[i], sizeof(dirs[i]), "%s/stub%d", e.root, i);
        CHECK(it_mkdirs(dirs[i]) == 0);
        CHECK(it_stub_start(&stubs[i], ports[i], dirs[i], i == 0 ? 204 : 200));
    }
    it_stub_set_reply(&stubs[1], "{\"took\":1,\"errors\":false}");

    enum { LINES = 1000 };
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    for (int i = 0; i < LINES; i++) {
        char msg[200];
        snprintf(msg, sizeof(msg),
                 "line %04d of three requests sharing a window, the same words over and over "
                 "so that it compresses",
                 i);
        it_append_cri(log, TS, "stdout", "F", msg);
    }
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: loki\n"
               "    type: loki\n"
               "    url: \"http://127.0.0.1:%d/loki/api/v1/push\"\n"
               "    batch_timeout: 2s\n"
               "    batch_entries: 1000\n"
               "  - name: es\n"
               "    type: elasticsearch\n"
               "    url: \"http://127.0.0.1:%d\"\n"
               "    index: logs-k8s\n"
               "    batch_timeout: 2s\n"
               "    batch_entries: 1000\n"
               "    compression: gzip\n"
               "  - name: otlp\n"
               "    type: otlp\n"
               "    url: \"http://127.0.0.1:%d\"\n"
               "    batch_timeout: 2s\n"
               "    batch_entries: 1000\n"
               "    compression: lz4\n"
               "routes:\n"
               "  - { match: {}, sinks: [loki, es, otlp] }\n",
               ports[0], ports[1], ports[2]);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"loki\"}", LINES, 20000));
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"es\"}", LINES, 20000));
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", LINES, 20000));
    unsigned long long n = 0;
    CHECK(it_metric(e.port, "logagent_loki_pushes_total{sink=\"loki\"}", &n));
    CHECK_U64(n, 1);
    CHECK(it_metric(e.port, "logagent_es_bulks_total{sink=\"es\"}", &n));
    CHECK_U64(n, 1);
    CHECK(it_metric(e.port, "logagent_otlp_exports_total{sink=\"otlp\"}", &n));
    CHECK_U64(n, 1);

    /* Every line once, in order, in what each of them sent. */
    buf texts[3] = { BUF_INIT, BUF_INIT, BUF_INIT };
    static char body[1024 * 1024];
    size_t      blen = it_stub_last_body(&stubs[0], body, sizeof(body));
    CHECK(blen > 0 && loki_lines_by_stream(body, blen, &texts[0]));
    CHECK(es_last_ndjson(&stubs[1], true, &texts[1]));
    if (ot_last_request_lz4(&stubs[2])) {
        for (unsigned g = 0; g < ot_group_count(); g++) {
            pb_field resource, scope_logs, rec, text;
            if (!ot_group(g, &resource, &scope_logs))
                continue;
            for (unsigned i = 0; i < ot_record_count(&scope_logs); i++)
                if (ot_record(&scope_logs, i, &rec) && ot_body(&rec, &text)) {
                    CHECK_U64(buf_append(&texts[2], text.data, text.len), 0);
                    CHECK_U64(buf_putc(&texts[2], '\n'), 0);
                }
        }
        CHECK_U64(buf_putc(&texts[2], '\0'), 0);
    } else {
        CHECK(false);
    }
    for (int t = 0; t < 3; t++) {
        unsigned    missing = 0;
        const char *at      = texts[t].p;
        for (int i = 0; at && i < LINES; i++) {
            char want[16];
            snprintf(want, sizeof(want), "line %04d ", i);
            const char *hit = strstr(at, want);
            if (!hit) {
                missing++;
                continue;
            }
            at = hit + strlen(want);
        }
        if (missing)
            test_failf(__FILE__, __LINE__, "sink %d's request is missing %u line(s)", t, missing);
        buf_free(&texts[t]);
    }

    env_stop(&e);
    for (int i = 0; i < 3; i++)
        it_stub_stop(&stubs[i]);
    free(log);
    env_done(&e);
}

/* A lifted trace id becomes the typed field, which is what makes a log line
 * clickable from a trace. One that is not a trace id stays an attribute. */
static void scenario_otlp_trace_ids(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    if (!it_stub_start(&stub, port, dir, 200)) {
        test_failf(__FILE__, __LINE__, "stub would not start on port %d (dir %s): %s", port,
                   dir, strerror(errno));
        env_stop(&e);
        return;
    }

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port, "    batch_timeout: 1s\n    compression: none\n");
    env_start_config(&e);

    static const char LINES[] =
        "2026-01-01T00:00:00.000000000Z stdout F "
        "{\"message\":\"good\",\"trace_id\":\"4bf92f3577b34da6a3ce929d0e0e4736\","
        "\"span_id\":\"00f067aa0ba902b7\"}\n"
        "2026-01-01T00:00:01.000000000Z stdout F "
        "{\"message\":\"short\",\"trace_id\":\"4bf92f\"}\n"
        "2026-01-01T00:00:02.000000000Z stdout F "
        "{\"message\":\"zeroes\",\"trace_id\":\"00000000000000000000000000000000\"}\n"
        "2026-01-01T00:00:03.000000000Z stdout F "
        "{\"message\":\"others\",\"trade_id\":\"4bf92f3577b34da6a3ce929d0e0e4736\","
        "\"spam_id\":\"00f067aa0ba902b7\"}\n";
    it_append(log, LINES, sizeof(LINES) - 1);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 4, 10000));

    pb_field resource, scope_logs, rec, f;
    if (!ot_last_request(&stub, false) || !ot_group(0, &resource, &scope_logs)) {
        test_failf(__FILE__, __LINE__, "no request to read");
        env_stop(&e);
        it_stub_stop(&stub);
        free(log);
        return;
    }

    CHECK_U64(ot_record_count(&scope_logs), 4);

    /* The good one: sixteen bytes and eight bytes, in the typed fields, and
     * gone from the attributes. */
    CHECK(ot_record(&scope_logs, 0, &rec));
    /* No level in these lines, so still nothing claimed about severity. */
    CHECK(!pb_first(rec.data, rec.len, OT_SEVNUM, &f));
    CHECK(pb_first(rec.data, rec.len, OT_TRACE_ID, &f));
    CHECK_U64(f.len, 16);
    CHECK(((const unsigned char *)f.data)[0] == 0x4b);
    CHECK(pb_first(rec.data, rec.len, OT_SPAN_ID, &f));
    CHECK_U64(f.len, 8);
    CHECK(!ot_attr(rec.data, rec.len, OT_ATTRS, "trace_id", &f));

    /* Too short to be one: kept as an attribute rather than dropped or sent
     * as a broken link. */
    CHECK(ot_record(&scope_logs, 1, &rec));
    CHECK(!pb_first(rec.data, rec.len, OT_TRACE_ID, &f));
    CHECK(ot_attr(rec.data, rec.len, OT_ATTRS, "trace_id", &f));
    CHECK(pb_str_is(&f, "4bf92f"));

    /* All zeroes means "unset" in OTLP, so it is not an id either. */
    CHECK(ot_record(&scope_logs, 2, &rec));
    CHECK(!pb_first(rec.data, rec.len, OT_TRACE_ID, &f));
    CHECK(ot_attr(rec.data, rec.len, OT_ATTRS, "trace_id", &f));

    /* Ids by the look of them, under names as long as the names an id goes
     * by and no more than that: attributes. */
    CHECK(ot_record(&scope_logs, 3, &rec));
    CHECK(!pb_first(rec.data, rec.len, OT_TRACE_ID, &f));
    CHECK(!pb_first(rec.data, rec.len, OT_SPAN_ID, &f));
    CHECK(ot_attr(rec.data, rec.len, OT_ATTRS, "trade_id", &f));
    CHECK(pb_str_is(&f, "4bf92f3577b34da6a3ce929d0e0e4736"));
    CHECK(ot_attr(rec.data, rec.len, OT_ATTRS, "spam_id", &f));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* body: message sends the text only when a parser named one, so a line lifted
 * entirely into fields does not travel twice -- and only entirely: a line
 * whose fields hold less than it does keeps its text. */
static void scenario_otlp_body_message(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port, "    batch_timeout: 1s\n    compression: none\n    body: message\n");
    env_start_config(&e);

    static const char LINES[] =
        "2026-01-01T00:00:00.000000000Z stdout F {\"message\":\"named\",\"a\":\"1\"}\n"
        "2026-01-01T00:00:01.000000000Z stdout F {\"status\":\"200\",\"method\":\"GET\"}\n"
        "2026-01-01T00:00:02.000000000Z stdout F not json at all\n"
        "2026-01-01T00:00:03.000000000Z stdout F {\"status\":\"200\",\"status\":\"503\"}\n";
    it_append(log, LINES, sizeof(LINES) - 1);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 4, 10000));

    pb_field resource, scope_logs, rec, f, sv;
    if (!ot_last_request(&stub, false) || !ot_group(0, &resource, &scope_logs)) {
        test_failf(__FILE__, __LINE__, "no request to read");
        env_stop(&e);
        it_stub_stop(&stub);
        free(log);
        return;
    }

    /* All four in one request, or the indices below mean nothing. */
    CHECK_U64(ot_record_count(&scope_logs), 4);

    /* A parser named this one. */
    CHECK(ot_record(&scope_logs, 0, &rec));
    CHECK(pb_first(rec.data, rec.len, OT_BODY, &f));
    CHECK(pb_first(f.data, f.len, OT_STRING_VALUE, &sv));
    CHECK(pb_str_is(&sv, "named"));

    /* This one lifted into fields and named no message, so the body is left
     * out rather than repeating them. */
    CHECK(ot_record(&scope_logs, 1, &rec));
    CHECK(!pb_first(rec.data, rec.len, OT_BODY, &f));
    CHECK(ot_attr(rec.data, rec.len, OT_ATTRS, "status", &f));
    CHECK(pb_str_is(&f, "200"));

    /* Nothing recognised this one, so its text is the only thing it has and
     * it still arrives. Dropping it here would turn "send less" into "lose
     * the record", which is the difference between this and body: none. */
    CHECK(ot_record(&scope_logs, 2, &rec));
    CHECK(pb_first(rec.data, rec.len, OT_BODY, &f));
    CHECK(pb_first(f.data, f.len, OT_STRING_VALUE, &sv));
    CHECK(pb_str_is(&sv, "not json at all"));

    /* Lifted, named no message -- and its fields are not all of it: the
     * second status is in no attribute, so the line is where it still is. */
    CHECK(ot_record(&scope_logs, 3, &rec));
    CHECK(pb_first(rec.data, rec.len, OT_BODY, &f));
    CHECK(pb_first(f.data, f.len, OT_STRING_VALUE, &sv));
    CHECK(pb_str_is(&sv, "{\"status\":\"200\",\"status\":\"503\"}"));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* A partial success is final: the refused records are counted as dropped and
 * the request is not sent again. */
static void scenario_otlp_settles_an_answer_too_long_to_read(void)
{
    for (int grpc = 0; grpc < 2; grpc++) {
        env e;
        env_init(&e);
        it_stub stub;
        int     port = next_port();
        char    dir[512];
        snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
        CHECK(it_mkdirs(dir) == 0);
        if (grpc) {
            CHECK(it_stub_start_mode(&stub, port, dir, 200, IT_STUB_GRPC));
            it_stub_grpc_reply(&stub, 3, nullptr, 0); /* INVALID_ARGUMENT */
        } else {
            CHECK(it_stub_start(&stub, port, dir, 400));
        }
        it_stub_reply_bytes(&stub, 96u * 1024);

        char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
        otlp_config(&e, port, grpc ? OTLP_DEFAULTS "    transport: grpc\n" : OTLP_DEFAULTS);
        env_start_config(&e);

        write_lines_at_once(log, 3, "refused, at length");
        CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\",reason=\"rejected\"}",
                             3, 15000));
        it_sleep_ms(600);
        CHECK_U64(it_stub_requests(&stub), 1);

        /* Taken: whatever the receiver said about it in all those bytes --
         * a partial success, perhaps -- the batch is in, and is not sent
         * twice. */
        if (grpc)
            it_stub_grpc_reply(&stub, 0, nullptr, 0);
        else
            it_stub_respond(&stub, 200);
        write_lines_at_once(log, 2, "taken, at length");
        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 2, 15000));
        it_sleep_ms(600);
        CHECK_U64(it_stub_requests(&stub), 2);
        CHECK(agent_said(&e, "not read in full", "2 record"));

        env_stop(&e);
        it_stub_stop(&stub);
        free(log);
        env_done(&e);
    }
}

#if LOGAGENT_HAVE_H2
/* A server may answer a call before it has all of it, and hang up without
 * reading the rest: what it said is whole, and is the verdict. Taken for no
 * answer -- the stream, half open for the request still going out, never
 * closed -- the call went again: a batch the server had taken, twice, and
 * one it refused, for ever. Sixty lines of 2 KB that do not compress are
 * longer than the 64 KB the stub lets the agent send unanswered. */
static void scenario_otlp_grpc_takes_an_answer_given_early(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start_mode(&stub, port, e.root, 200, IT_STUB_GRPC));
    it_stub_grpc_early(&stub, true);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_noisy_lines(log, 60, 2048);
    otlp_config(&e, port, OTLP_DEFAULTS "    transport: grpc\n    compression: none\n");
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 60, 15000));
    it_sleep_ms(600);
    CHECK_U64(it_stub_requests(&stub), 1);

    it_stub_grpc_reply(&stub, 3, nullptr, 0); /* INVALID_ARGUMENT */
    write_noisy_lines(log, 60, 2048);
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\",reason=\"rejected\"}",
                         60, 15000));
    unsigned long long requests = it_stub_requests(&stub);
    it_sleep_ms(1500);
    CHECK_U64(it_stub_requests(&stub), requests);
    CHECK(it_wait_metric_below(e.port, "logagent_records_live", 1, 5000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}
#endif

/* The same to the OTLP sink: a 2xx cut short took the batch, which is
 * delivered once, and a 4xx refused it. */
static void scenario_otlp_settles_an_answer_cut_short(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 200));
    it_stub_cut_answer(&stub, IT_CUT_RESET);
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port, OTLP_DEFAULTS);
    env_start_config(&e);

    write_lines_at_once(log, 2, "taken, cut short");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 2, 15000));
    it_sleep_ms(600);
    CHECK_U64(it_stub_requests(&stub), 1);
    CHECK(agent_said(&e, "not read in full", "2 record"));

    it_stub_respond(&stub, 400);
    write_lines_at_once(log, 3, "refused, cut short");
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\",reason=\"rejected\"}",
                         3, 15000));
    it_sleep_ms(600);
    CHECK_U64(it_stub_requests(&stub), 2);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

static void scenario_otlp_partial_success(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));

    /* ExportLogsServiceResponse{ partial_success{ rejected=2, msg } }, by
     * hand: 0a LEN 08 02 12 LEN "..." */
    static const char MSG[] = "two were refused";
    char              reply[64];
    size_t            n     = 0;
    reply[n++]              = 0x0a;
    reply[n++]              = (char)(2 + 2 + sizeof(MSG) - 1);
    reply[n++]              = 0x08;
    reply[n++]              = 0x02;
    reply[n++]              = 0x12;
    reply[n++]              = (char)(sizeof(MSG) - 1);
    memcpy(reply + n, MSG, sizeof(MSG) - 1);
    n += sizeof(MSG) - 1;
    reply[n] = '\0'; /* no NUL appears in the bytes above, so this is a string */
    it_stub_set_reply(&stub, reply);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port, "    batch_timeout: 1s\n    compression: none\n");
    env_start_config(&e);

    write_lines_at_once(log, 5, "partly refused");

    /* Three of five delivered, two dropped, and no second attempt: the
     * specification says a partial success must not be retried. */
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\"}", 2, 10000));
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\",reason=\"rejected\"}", 2,
                         5000));
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 3, 10000));
    CHECK(it_wait_metric(e.port, "logagent_otlp_records_rejected_total{sink=\"otlp\"}", 2,
                         10000));
    unsigned long long retries = 1;
    CHECK(it_metric(e.port, "logagent_otlp_retries_total{sink=\"otlp\"}", &retries));
    CHECK_U64(retries, 0);
    CHECK_U64(it_stub_requests(&stub), 1);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* The same over gRPC, where the partial success is the response message: it
 * arrives between the headers and the trailers that say OK, and reading it is
 * the only way the refused records are counted rather than taken for sent. */
static void scenario_otlp_grpc_partial_success(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpgrpc", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&stub, port, dir, 200, IT_STUB_GRPC));

    /* ExportLogsServiceResponse{ partial_success{ rejected=2, msg } }. */
    static const char MSG[] = "two were refused";
    char              reply[64];
    size_t            n     = 0;
    reply[n++]              = 0x0a;
    reply[n++]              = (char)(2 + 2 + sizeof(MSG) - 1);
    reply[n++]              = 0x08;
    reply[n++]              = 0x02;
    reply[n++]              = 0x12;
    reply[n++]              = (char)(sizeof(MSG) - 1);
    memcpy(reply + n, MSG, sizeof(MSG) - 1);
    n += sizeof(MSG) - 1;
    reply[n] = '\0';
    it_stub_set_reply(&stub, reply);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port, OTLP_DEFAULTS "    transport: grpc\n    compression: none\n");
    env_start_config(&e);

    write_lines_at_once(log, 5, "partly refused");
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\",reason=\"rejected\"}", 2,
                         15000));
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 3, 10000));
    CHECK(it_wait_metric(e.port, "logagent_otlp_records_rejected_total{sink=\"otlp\"}", 2,
                         10000));
    CHECK(agent_said(&e, "refused 2 of 5", "two were refused"));
    unsigned long long retries = 1;
    CHECK(it_metric(e.port, "logagent_otlp_retries_total{sink=\"otlp\"}", &retries));
    CHECK_U64(retries, 0);
    CHECK_U64(it_stub_requests(&stub), 1);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A server that has the whole call and never answers it, but pings.
 *
 * `timeout` is the server's silence after the last byte of the call it took.
 * A PING is not an answer to anything, and the acknowledgement the client
 * owes it is the client's own write, not the server taking more of the call:
 * counted as progress, it kept the call -- and the sink's one lane -- waiting
 * for as long as the server kept pinging, while the queue filled and reading
 * stopped. */
static void scenario_otlp_grpc_pings_are_not_an_answer(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpgrpc", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&stub, port, dir, 200, IT_STUB_GRPC));
    it_stub_grpc_hold_pinging(&stub, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port,
                OTLP_DEFAULTS "    transport: grpc\n    compression: none\n    timeout: 1s\n");
    env_start_config(&e);

    write_lines_at_once(log, 3, "held while pinged");
    CHECK(it_wait_metric(e.port, "logagent_sink_errors_total{sink=\"otlp\"}", 1, 8000));
    CHECK(wait_said(&e, "no response within 1000ms", 2000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* The OTLP specification names four retryable codes and calls the rest
 * permanent -- 400 in particular, which will not become parseable. */
static void scenario_otlp_status_policy(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 400));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port, OTLP_DEFAULTS "    compression: none\n");
    env_start_config(&e);

    write_lines(log, 2, "refused");
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\"}", 2, 10000));
    unsigned long long retries = 1;
    CHECK(it_metric(e.port, "logagent_otlp_retries_total{sink=\"otlp\"}", &retries));
    CHECK_U64(retries, 0);

    /* 503 is one of the four, so the same records are tried again and land.
     * The wait is on the stub's request count rather than on the retry
     * counter: how many attempts fit before the status changes is a race, and
     * what matters is that the records survived it. */
    unsigned before = it_stub_requests(&stub);
    it_stub_respond(&stub, 503);
    write_lines(log, 2, "later");
    CHECK(it_stub_wait_requests(&stub, before + 2, 15000));
    it_stub_respond(&stub, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 2, 20000));
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\"}", 2, 5000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* A refused credential is held whichever setting the headers came from. With
 * `headers` in the ConfigMap there is no file to re-read, and the batch used
 * to be dropped on the specification's word that 401 is permanent -- so a
 * vendor whose auth service hiccupped threw away every batch for as long as
 * it did. The batch is right; only the header is not. */
static void scenario_otlp_holds_a_401_with_literal_headers(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 401));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port,
                OTLP_DEFAULTS "    compression: none\n"
                              "    headers:\n"
                              "      x-api-key: literal-and-wrong-for-a-moment\n");
    env_start_config(&e);

    write_lines(log, 2, "not welcome yet");
    CHECK(it_stub_wait_requests(&stub, 2, 15000));
    CHECK(agent_logged(&e, "refused our credentials (HTTP 401: stub says 401)", 5000));

    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\"}", &dropped));
    CHECK_U64(dropped, 0);

    it_stub_respond(&stub, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 2, 20000));
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* A redirect is not on the specification's list and is not a verdict on the
 * batch at all: an ingress that answers http with "go to https" is a url
 * problem, and the batch waits for it to be fixed rather than being dropped.
 * The log names where the receiver pointed. */
static void scenario_otlp_holds_a_redirect(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 302));

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port, OTLP_DEFAULTS "    compression: none\n");
    env_start_config(&e);

    write_lines(log, 2, "sent to the old address");
    CHECK(it_stub_wait_requests(&stub, 2, 15000));

    char want[160];
    snprintf(want, sizeof(want), "HTTP 302, a redirect to http://127.0.0.1:%d/elsewhere", port);
    CHECK(agent_logged(&e, want, 5000));

    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\"}", &dropped));
    CHECK_U64(dropped, 0);

    it_stub_respond(&stub, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 2, 20000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* Headers from the ConfigMap and from a Secret both reach the wire, and the
 * Secret is re-read when the receiver refuses the credential. */
static void scenario_otlp_headers(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512], secret[600];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));

    snprintf(secret, sizeof(secret), "%s/otlp-headers", e.root);
    write_secret(secret, "x-honeycomb-team: hcaik_first\n# a comment\n\n");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char  extra[900];
    snprintf(extra, sizeof(extra),
             OTLP_DEFAULTS
             "    compression: none\n"
             "    header_file: %s\n"
             "    headers:\n"
             "      x-scope-orgid: tenant-a\n",
             secret);
    otlp_config(&e, port, extra);
    env_start_config(&e);

    write_lines(log, 1, "with headers");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 1, 10000));

    char v[128];
    CHECK(it_stub_last_header(&stub, "x-scope-orgid", v, sizeof(v)));
    CHECK_STR(v, "tenant-a");
    CHECK(it_stub_last_header(&stub, "x-honeycomb-team", v, sizeof(v)));
    CHECK_STR(v, "hcaik_first");

    /* Rotate the Secret and refuse once: the sink re-reads rather than
     * dropping, because the credential on disk is already the new one. */
    write_secret(secret, "x-honeycomb-team: hcaik_second\n");
    unsigned before = it_stub_requests(&stub);
    it_stub_respond(&stub, 401);
    write_lines(log, 1, "after rotation");
    CHECK(it_stub_wait_requests(&stub, before + 2, 15000));
    it_stub_respond(&stub, 200);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 2, 20000));
    CHECK(it_stub_last_header(&stub, "x-honeycomb-team", v, sizeof(v)));
    CHECK_STR(v, "hcaik_second");
    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* A header line as long as a real credential. A bearer token from an identity
 * provider runs to kilobytes, and the file is read a line at a time: taken in
 * pieces, the header goes out cut short and the rest of the token is read as
 * a second line that is not "Name: value" -- a 401 on every push, and a
 * complaint about a malformed line the file does not contain. */
static void scenario_otlp_header_longer_than_a_buffer(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512], secret[600];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));

    /* Two and a half kilobytes of token, and a short header after it that
     * has to arrive as itself. */
    static char token[2501];
    for (size_t i = 0; i < sizeof(token) - 1; i++)
        token[i] = (char)('a' + (int)(i % 26));
    token[sizeof(token) - 1] = '\0';
    static char text[3000];
    snprintf(text, sizeof(text), "authorization: Bearer %s\nx-after: still-here\n", token);
    snprintf(secret, sizeof(secret), "%s/otlp-headers", e.root);
    write_secret(secret, text);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char  extra[900];
    snprintf(extra, sizeof(extra), OTLP_DEFAULTS "    compression: none\n    header_file: %s\n",
             secret);
    otlp_config(&e, port, extra);
    env_start_config(&e);

    write_lines(log, 1, "with a long credential");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 1, 10000));

    static char v[3000];
    CHECK(it_stub_last_header(&stub, "authorization", v, sizeof(v)));
    CHECK_U64(strlen(v), strlen("Bearer ") + sizeof(token) - 1);
    CHECK(strncmp(v, "Bearer ", 7) == 0 && strcmp(v + 7, token) == 0);
    CHECK(it_stub_last_header(&stub, "x-after", v, sizeof(v)));
    CHECK_STR(v, "still-here");

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A request that the receiver, or something in front of it, calls too large
 * is not its records' fault: an ingress with a megabyte's patience stands
 * before a collector that would take four. The same records go again in
 * requests of half the weight, and half again, until they are taken -- all
 * of them, in both transports -- and the weight is remembered, so the next
 * batch is not refused at all. Dropped as a refusal of the batch, every
 * batch of that size after it was dropped the same way. */
static void scenario_otlp_halves_a_request_called_too_large(void)
{
    for (int grpc = 0; grpc < 2; grpc++) {
#if !LOGAGENT_HAVE_H2
        if (grpc)
            break;
#endif
        env e;
        env_init(&e);
        it_stub stub;
        int     port = next_port();
        char    dir[512];
        snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
        CHECK(it_mkdirs(dir) == 0);
        CHECK(it_stub_start_mode(&stub, port, dir, 200, grpc ? IT_STUB_GRPC : IT_STUB_HTTP));
        if (grpc)
            it_stub_grpc_reply(&stub, 0, nullptr, 0);
        /* Forty records are some six kilobytes on the wire. */
        it_stub_max_body(&stub, 2500, 413);

        char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
        write_lines(log, 40, "a line that is one of forty in a request something calls too large");
        otlp_config(&e, port,
                    grpc ? OTLP_DEFAULTS "    compression: none\n    transport: grpc\n"
                         : OTLP_DEFAULTS "    compression: none\n");
        env_start_config(&e);

        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 40, 20000));
        unsigned long long dropped = 1;
        CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\"}", &dropped));
        CHECK_U64(dropped, 0);
        size_t refusals = lines_saying(&e, "refused as too large");
        CHECK(refusals >= 1);
        unsigned long long split = 0;
        CHECK(it_metric(e.port, "logagent_sink_requests_split_total{sink=\"otlp\"}", &split));
        CHECK_U64(split, refusals);

        write_lines(log, 40, "a line that is one of forty in a request something calls too large");
        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 80, 20000));
        CHECK_U64(lines_saying(&e, "refused as too large"), refusals);
        CHECK(it_wait_metric_below(e.port, "logagent_records_live", 1, 5000));

        env_stop(&e);
        it_stub_stop(&stub);
        free(log);
        env_done(&e);
    }
}

/* An access token longer than the Authorization header holds is said to be
 * that, and is not sent. Over gRPC it was cut to fit and sent: a token that
 * is not the one the metadata server gave, refused as UNAUTHENTICATED, a
 * fresh one fetched and cut the same way, for as long as the agent ran --
 * with a log advising a look at Workload Identity, which is right. */
static void gcp_says_a_token_too_long(env *e, it_stub *meta, it_stub *api)
{
    it_stub_token_pad(meta, 3000);
    char *log = it_make_container_dir(e->root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines(log, 3, "behind a token too long");
    env_start_config(e);
    CHECK(agent_logged(e, "does not fit the Authorization header", 10000));
    it_sleep_ms(300);
    CHECK_U64(it_stub_requests(api), 0);
    unsigned long long sent = 1;
    CHECK(it_metric(e->port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent));
    CHECK_U64(sent, 0);
    env_stop(e);
    free(log);
}

static void scenario_gcp_says_a_token_too_long(void)
{
    env e;
    env_init(&e);
    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);
    gcp_config(&e, &g, "");
    gcp_says_a_token_too_long(&e, &g.meta, &g.api);
    gcp_stubs_stop(&g);
    env_done(&e);
}

#if LOGAGENT_HAVE_H2
static void scenario_grpc_gcp_says_a_token_too_long(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);
    grpc_gcp_config(&e, &gg, "");
    gcp_says_a_token_too_long(&e, &gg.g.meta, &gg.api);
    grpc_gcp_stop(&gg);
    env_done(&e);
}
#endif

/* The same climb for the two sinks that halved a request and held every
 * request after it to half its size for the life of the process. Forty
 * documents are some thirty kilobytes, forty OTLP records some six. */
static void scenario_es_ceiling_climbs_back_after_a_413(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    es_stub_start(&stub, port, &e, 200);
    es_config(&e, port, ES_DEFAULTS);
    ceiling_climbs_back_after_a_413(&e, &stub, "es", 10000);
    it_stub_stop(&stub);
    env_done(&e);
}

static void scenario_otlp_ceiling_climbs_back_after_a_413(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));
    otlp_config(&e, port, OTLP_DEFAULTS "    compression: none\n");
    ceiling_climbs_back_after_a_413(&e, &stub, "otlp", 2500);
    it_stub_stop(&stub);
    env_done(&e);
}

/* What a request called too large set aside is still nobody's: stopped with
 * part of the batch waiting and another part unanswered, the agent has
 * delivered none of it, and the agent that starts next reads all of it
 * again. Two files, twenty lines each, so that one of them is wholly among
 * what waits: released at the stop, its records were acknowledged -- its
 * position written to its end -- without one of them having reached
 * anything, and the next agent did not read it. */
static void scenario_otlp_a_stop_does_not_acknowledge_what_waits(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    /* A request past the limit is refused for its size; one within it is
     * never answered. */
    CHECK(it_stub_start(&stub, port, dir, IT_STUB_HANG));
    it_stub_max_body(&stub, 2500, 413);

    char *one = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *two = it_make_container_dir(e.root, "prod", "api-1", UID_B, "app", "0.log");
    write_lines(one, 20, "a line that is one of forty in a request something calls too large");
    write_lines(two, 20, "a line that is one of forty in a request something calls too large");
    otlp_config(&e, port, OTLP_DEFAULTS "    compression: none\n    timeout: 2s\n");

    /* Forty are refused, and so are twenty; ten go, and are not answered,
     * with thirty waiting behind them. */
    env_start_config(&e);
    CHECK(it_stub_wait_requests(&stub, 3, 10000));
    it_sleep_ms(200);
    unsigned long long sent = 1;
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", &sent));
    CHECK_U64(sent, 0);
    CHECK(lines_saying(&e, "refused as too large") >= 1);
    it_signal(&e.proc, SIGTERM);
    CHECK(it_wait(&e.proc, 15000) == 0);

    /* The next agent, and a receiver that answers: all forty. */
    it_stub_stop(&stub);
    CHECK(it_stub_start(&stub, port, dir, 200));
    it_stub_max_body(&stub, 0, 413);
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 40, 20000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(one);
    free(two);
    env_done(&e);
}

/* What waited goes before what came after it. Eighty numbered lines from one
 * container and a batch of forty: the first forty are refused for their
 * size and wait, with the next forty already in the queue behind them. They
 * arrive in the order they were written -- the half of a refused batch that
 * was set aside is not overtaken by lines that were read after it. */
static void scenario_otlp_what_waited_goes_first(void)
{
    enum { LINES = 80 };
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));
    it_stub_max_body(&stub, 2500, 413);
    it_stub_keep(&stub);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    for (int i = 1; i <= LINES; i++) {
        char msg[96];
        snprintf(msg, sizeof(msg), "numbered line n=%03d, one of eighty written in this order", i);
        it_append_cri(log, TS, "stdout", "F", msg);
    }
    otlp_config(&e, port,
                OTLP_DEFAULTS "    compression: none\n    batch_entries: 40\n");
    env_start_config(&e);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", LINES, 20000));
    CHECK(lines_saying(&e, "refused as too large") >= 1);

    size_t len  = 0;
    char  *kept = it_stub_kept(&stub, &len);
    CHECK(kept != nullptr);
    int out_of_order = 0, seen = 0;
    if (kept) {
        const char *last = kept;
        for (int i = 1; i <= LINES; i++) {
            char needle[16];
            snprintf(needle, sizeof(needle), "n=%03d,", i);
            const char *at = memmem(kept, len, needle, strlen(needle));
            if (!at)
                continue;
            seen++;
            out_of_order += at < last;
            last = at;
        }
    }
    CHECK_U64((uint64_t)seen, LINES);
    CHECK_U64((uint64_t)out_of_order, 0);
    free(kept);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A record that is too large on its own is the one thing such an answer is
 * the record's fault for. It is dropped as that, and named; the ones taken
 * with it are delivered. */
static void scenario_otlp_drops_a_record_too_large_alone(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpstub", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start(&stub, port, dir, 200));
    it_stub_max_body(&stub, 4000, 413);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    static char big[9000];
    memset(big, 'x', sizeof(big) - 1);
    it_append_cri(log, TS, "stdout", "F", "before it");
    it_append_cri(log, TS, "stdout", "F", big);
    it_append_cri(log, TS, "stdout", "F", "after it");
    otlp_config(&e, port, OTLP_DEFAULTS "    compression: none\n");
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 2, 20000));
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\",reason=\"too_large\"}",
                         1, 10000));
    CHECK(agent_said(&e, "too large on its own", "prod"));
    CHECK(it_wait_metric_below(e.port, "logagent_records_live", 1, 5000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

/* A record heavier than a batch of them is still lighter than a request,
 * and goes whole. One heavier on its own than a request may be -- a line of
 * text past it, and one of bytes that are not UTF-8, which a repair writes
 * three for each -- goes cut to fit and marked as cut. Neither is dropped.
 * Lines this long need the input's caps raised past their defaults. */
static void scenario_otlp_sends_a_record_heavier_than_a_batch(void)
{
    enum { MIB = 1024 * 1024 };
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    CHECK(it_stub_start(&stub, port, e.root, 200));
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  max_line_bytes: 8MB\n"
               "  max_record_bytes: 8MB\n"
               "sinks:\n"
               "  - name: otlp\n"
               "    type: otlp\n"
               "    url: \"http://127.0.0.1:%d\"\n" OTLP_DEFAULTS "    compression: none\n"
               "routes:\n"
               "  - { match: {}, sinks: [otlp] }\n",
               port);
    env_start_config(&e);

    static char line[5 * MIB + 1];
    memset(line, 'x', 2 * MIB);
    line[2 * MIB] = '\0';
    it_append_cri(log, TS, "stdout", "F", line);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 1, 15000));
    CHECK(it_stub_body_bytes(&stub) > 2u * MIB);
    unsigned long long cut = 1;
    CHECK(it_metric(e.port, "logagent_otlp_records_cut_total{sink=\"otlp\"}", &cut));
    CHECK_U64(cut, 0);

    static const struct {
        char   fill;
        size_t len;
    } HEAVY[] = { { 'y', 5 * MIB }, { (char)0xff, 3 * MIB / 2 } };
    for (size_t i = 0; i < _Countof(HEAVY); i++) {
        unsigned long long before = it_stub_body_bytes(&stub);
        memset(line, HEAVY[i].fill, HEAVY[i].len);
        line[HEAVY[i].len] = '\0';
        it_append_cri(log, TS, "stdout", "F", line);
        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 2 + i, 15000));
        unsigned long long took = it_stub_body_bytes(&stub) - before;
        CHECK(took > 2u * MIB && took <= 3u * MIB);
        CHECK(it_wait_metric(e.port, "logagent_otlp_records_cut_total{sink=\"otlp\"}", 1 + i,
                             5000));
    }
    CHECK(agent_said(&e, "cut to fit", "prod/api-0/app"));
    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\"}", &dropped));
    CHECK_U64(dropped, 0);
    CHECK(it_wait_metric_below(e.port, "logagent_records_live", 1, 5000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
    env_done(&e);
}

#if LOGAGENT_HAVE_H2
/* The same message over OTLP/gRPC, gzipped -- which gRPC declares in its own
 * frame rather than in a Content-Encoding header. Both halves are asserted:
 * the header the server routes on, and the flag byte in the five-byte prefix
 * that tells it the message is compressed. */
static void scenario_otlp_grpc_gzip(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpgrpc", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&stub, port, dir, 200, IT_STUB_GRPC));
    it_stub_grpc_reply(&stub, 0, nullptr, 0);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port, OTLP_DEFAULTS "    transport: grpc\n");
    env_start_config(&e);

    /* In one write, so that one read takes them into one batch: a line at a
     * time, a slow runner can read the first before the rest are there and
     * the timer sends it alone, and the last request is not all of them. */
    write_lines_at_once(log, 4, "over grpc");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 4, 15000));

    char v[128];
    CHECK(it_stub_last_header(&stub, "grpc-encoding", v, sizeof(v)));
    CHECK_STR(v, "gzip");
    CHECK(it_stub_last_header(&stub, ":path", v, sizeof(v)));
    CHECK_STR(v, "/opentelemetry.proto.collector.logs.v1.LogsService/Export");
    CHECK(it_stub_last_header(&stub, "content-type", v, sizeof(v)));
    CHECK_STR(v, "application/grpc");
    /* The frame's first byte has to agree with the header, or a receiver reads
     * a gzip member as protobuf. */
    CHECK(it_stub_last_header(&stub, "x-grpc-compressed-flag", v, sizeof(v)));
    CHECK_STR(v, "1");

    CHECK(ot_last_request(&stub, true));
    pb_field resource, scope_logs, f;
    CHECK(ot_group(0, &resource, &scope_logs));
    CHECK_U64(ot_record_count(&scope_logs), 4);
    CHECK(ot_attr(resource.data, resource.len, OT_RES_ATTRS, "k8s.pod.name", &f));
    CHECK(pb_str_is(&f, "api-0"));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* And uncompressed over gRPC, so the flag and the header are proved to follow
 * the setting rather than being always on. */
static void scenario_otlp_grpc_plain(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpgrpc", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&stub, port, dir, 200, IT_STUB_GRPC));
    it_stub_grpc_reply(&stub, 0, nullptr, 0);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port, OTLP_DEFAULTS "    transport: grpc\n    compression: none\n");
    env_start_config(&e);

    /* In one write, so that one read takes them into one batch: a line at a
     * time, a slow runner can read the first before the rest are there and
     * the timer sends it alone, and the last request is not all of them. */
    write_lines_at_once(log, 2, "plain grpc");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 2, 15000));

    char v[128];
    CHECK(!it_stub_last_header(&stub, "grpc-encoding", v, sizeof(v)));
    CHECK(it_stub_last_header(&stub, "x-grpc-compressed-flag", v, sizeof(v)));
    CHECK_STR(v, "0");

    CHECK(ot_last_request(&stub, false));
    pb_field resource, scope_logs;
    CHECK(ot_group(0, &resource, &scope_logs));
    CHECK_U64(ot_record_count(&scope_logs), 2);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* Headers reach the wire over gRPC too.
 *
 * gRPC metadata is HTTP/2 headers and nothing more, so a sink that sent them
 * on one transport and not the other would hand a vendor no credential at all
 * -- from a configuration that reads correctly and a 401 that names nothing.
 * That is what this asserts, and it is what an earlier version got wrong. */
static void scenario_otlp_grpc_headers(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512], secret[600];
    snprintf(dir, sizeof(dir), "%s/otlpgrpc", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&stub, port, dir, 200, IT_STUB_GRPC));
    it_stub_grpc_reply(&stub, 0, nullptr, 0);

    snprintf(secret, sizeof(secret), "%s/otlp-grpc-headers", e.root);
    write_secret(secret, "x-honeycomb-team: hcaik_grpc_first\n");

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char  extra[900];
    snprintf(extra, sizeof(extra),
             OTLP_DEFAULTS
             "    transport: grpc\n"
             "    header_file: %s\n"
             "    headers:\n"
             "      x-scope-orgid: tenant-grpc\n",
             secret);
    otlp_config(&e, port, extra);
    env_start_config(&e);

    write_lines(log, 1, "grpc with headers");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 1, 15000));

    char v[128];
    CHECK(it_stub_last_header(&stub, "x-scope-orgid", v, sizeof(v)));
    CHECK_STR(v, "tenant-grpc");
    CHECK(it_stub_last_header(&stub, "x-honeycomb-team", v, sizeof(v)));
    CHECK_STR(v, "hcaik_grpc_first");

    /* A rotated Secret reaches the next call: the client borrows the list
     * rather than copying it, so re-reading is all it takes. */
    write_secret(secret, "x-honeycomb-team: hcaik_grpc_second\n");
    unsigned before = it_stub_requests(&stub);
    it_stub_grpc_reply(&stub, 16, nullptr, 0); /* UNAUTHENTICATED */
    write_lines(log, 1, "after rotation");
    CHECK(it_stub_wait_requests(&stub, before + 2, 20000));
    it_stub_grpc_reply(&stub, 0, nullptr, 0);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 2, 25000));
    CHECK(it_stub_last_header(&stub, "x-honeycomb-team", v, sizeof(v)));
    CHECK_STR(v, "hcaik_grpc_second");

    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* A gRPC status the specification does not list is permanent, and one it does
 * is tried again. This is the set otlp_grpc_retryable() answers, checked where
 * it actually decides something. */
static void scenario_otlp_grpc_status_policy(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpgrpc", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&stub, port, dir, 200, IT_STUB_GRPC));

    /* INVALID_ARGUMENT: not on OTLP's list, so the batch is dropped. */
    it_stub_grpc_reply(&stub, 3, nullptr, 0);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port, OTLP_DEFAULTS "    transport: grpc\n");
    env_start_config(&e);

    write_lines(log, 2, "refused");
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\"}", 2, 15000));
    unsigned long long retries = 1;
    CHECK(it_metric(e.port, "logagent_otlp_retries_total{sink=\"otlp\"}", &retries));
    CHECK_U64(retries, 0);

    /* UNAVAILABLE is on it, so the same records come back. */
    unsigned before = it_stub_requests(&stub);
    it_stub_grpc_reply(&stub, 14, nullptr, 0);
    write_lines(log, 2, "later");
    CHECK(it_stub_wait_requests(&stub, before + 2, 20000));
    it_stub_grpc_reply(&stub, 0, nullptr, 0);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 2, 25000));

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}

/* A stream that ends with no grpc-status is not an answer: the receiver did
 * not say the batch was bad, something between here and it ended the call.
 * The batch is held and sent again -- it is not on OTLP's list of statuses
 * to drop for, because it is not a status. */
static void scenario_otlp_grpc_holds_a_batch_that_got_no_status(void)
{
    for (int trailers_only = 0; trailers_only < 2; trailers_only++) {
        env e;
        env_init(&e);
        it_stub stub;
        int     port = next_port();
        char    dir[512];
        snprintf(dir, sizeof(dir), "%s/otlpgrpc", e.root);
        CHECK(it_mkdirs(dir) == 0);
        CHECK(it_stub_start_mode(&stub, port, dir, 200, IT_STUB_GRPC));
        it_stub_grpc_trailers_only(&stub, trailers_only != 0);
        it_stub_grpc_reply(&stub, -1, nullptr, 0);

        char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
        otlp_config(&e, port, OTLP_DEFAULTS "    transport: grpc\n");
        env_start_config(&e);

        write_lines(log, 2, "nobody said no");
        CHECK(it_stub_wait_requests(&stub, 2, 20000));
        unsigned long long dropped = 1;
        CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\"}", &dropped));
        CHECK_U64(dropped, 0);

        it_stub_grpc_reply(&stub, 0, nullptr, 0);
        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 2, 25000));

        env_stop(&e);
        it_stub_stop(&stub);
        free(log);
        env_done(&e);
    }
}

/* UNAUTHENTICATED with literal headers: held and retried, as over HTTP.
 * There is no Secret to re-read, and that used to be the difference between
 * holding the batch and losing it. */
static void scenario_otlp_grpc_holds_unauthenticated_with_literal_headers(void)
{
    env e;
    env_init(&e);
    it_stub stub;
    int     port = next_port();
    char    dir[512];
    snprintf(dir, sizeof(dir), "%s/otlpgrpc", e.root);
    CHECK(it_mkdirs(dir) == 0);
    CHECK(it_stub_start_mode(&stub, port, dir, 200, IT_STUB_GRPC));
    it_stub_grpc_reply(&stub, 16, nullptr, 0);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    otlp_config(&e, port,
                OTLP_DEFAULTS "    transport: grpc\n"
                              "    headers:\n"
                              "      x-api-key: literal-and-wrong-for-a-moment\n");
    env_start_config(&e);

    write_lines(log, 2, "not welcome yet");
    CHECK(it_stub_wait_requests(&stub, 2, 20000));
    CHECK(agent_logged(&e, "refused our credentials (UNAUTHENTICATED", 5000));

    unsigned long long dropped = 1;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\"}", &dropped));
    CHECK_U64(dropped, 0);

    it_stub_grpc_reply(&stub, 0, nullptr, 0);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"otlp\"}", 2, 25000));
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"otlp\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    it_stub_stop(&stub);
    free(log);
}
#endif /* LOGAGENT_HAVE_H2 */

#if LOGAGENT_HAVE_H2
/* The whole shape of one write, in protobuf: the request says
 * partial_success, and every entry carries the identity Cloud Logging needs to
 * file it -- which is the same list the REST scenario asserts, differently
 * spelled. */
static void scenario_grpc_gcp_delivers(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    grpc_gcp_config(&e, &gg, "");
    env_start_config(&e);

    write_lines(log, 4, "over grpc");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 4, 10000));

    CHECK(grpc_last_request(&gg.api));

    pb_field partial;
    CHECK(pb_first(g_pb_body, g_pb_len, 5, &partial));
    CHECK_U64(partial.varint, 1);

    pb_field entry;
    CHECK(grpc_entry(0, &entry));

    pb_field f;
    CHECK(grpc_entry_log_name(&entry, &f));
    CHECK(pb_str_is(&f, "projects/it-project/logs/stdout"));

    pb_field resource;
    CHECK(grpc_entry_resource(&entry, &resource));
    CHECK(pb_first(resource.data, resource.len, 1, &f));
    CHECK(pb_str_is(&f, "k8s_container"));

    /* All six resource labels, from the metadata stub and the file's path. */
    CHECK(pb_map_find(resource.data, resource.len, 2, "project_id", &f));
    CHECK(pb_str_is(&f, "it-project"));
    CHECK(pb_map_find(resource.data, resource.len, 2, "cluster_name", &f));
    CHECK(pb_str_is(&f, "it-cluster"));
    CHECK(pb_map_find(resource.data, resource.len, 2, "location", &f));
    CHECK(pb_str_is(&f, "europe-west3"));
    CHECK(pb_map_find(resource.data, resource.len, 2, "namespace_name", &f));
    CHECK(pb_str_is(&f, "prod"));
    CHECK(pb_map_find(resource.data, resource.len, 2, "pod_name", &f));
    CHECK(pb_str_is(&f, "api-0"));
    CHECK(pb_map_find(resource.data, resource.len, 2, "container_name", &f));
    CHECK(pb_str_is(&f, "app"));

    /* A timestamp with seconds in it, an insertId, and the line as text. */
    pb_field ts;
    CHECK(pb_first(entry.data, entry.len, 9, &ts));
    CHECK(pb_first(ts.data, ts.len, 1, &f));
    CHECK(f.varint > 1700000000ull); /* a real epoch second, not zero */

    CHECK(pb_first(entry.data, entry.len, 4, &f)); /* insert_id */
    CHECK(f.len > 0);

    CHECK(pb_first(entry.data, entry.len, 3, &f)); /* text_payload */
    CHECK(pb_str_is(&f, "over grpc"));

    /* The node, under the name GKE's own agent uses. */
    CHECK(grpc_entry_label(&entry, "compute.googleapis.com/resource_name", &f));
    CHECK(pb_str_is(&f, "it-node"));

    unsigned long long dropped = 99;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped));
    CHECK_U64(dropped, 0);

    /* One token, fetched once, not per batch. */
    CHECK_U64(it_stub_tokens_issued(&gg.g.meta), 1);

    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

/* The same batch as "cloud logging says once what its entries share", over
 * the other transport: the request's own log_name, resource and labels are
 * fields 1, 2 and 3, and an entry's are 12, 8 and 11. */
/* A sink that may have several batches in flight is the same sink in front
 * of the other transport: what it is handed goes out over gRPC, when its
 * time is up and when it fills, and a stop sends what is left. One lane, as
 * the load here never asks for a second -- the stub answers one connection
 * at a time, so a second would be the test's own doing. */
static void scenario_grpc_gcp_behind_lanes(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    grpc_gcp_config(&e, &gg, "    batches_in_flight: 4\n");
    env_start_config(&e);

    write_lines(log, 40, "over grpc, behind lanes");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 40, 10000));
    write_lines(log, 1000, "a whole batch");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1040, 10000));

    CHECK(grpc_last_request(&gg.api));
    pb_field entry;
    CHECK(grpc_entry(0, &entry));
    pb_field f;
    CHECK(grpc_entry_log_name(&entry, &f));
    CHECK(pb_str_is(&f, "projects/it-project/logs/stdout"));
    CHECK_U64(it_stub_connections(&gg.api), 1);

    unsigned long long out = 9;
    CHECK(it_metric(e.port, "logagent_sink_batches_in_flight{sink=\"gcp\"}", &out));
    CHECK(out <= 1);

    unsigned before = it_stub_requests(&gg.api);
    write_lines(log, 7, "left when it stops");
    /* Read, which a stop does not do: what it sends is what was read. They
     * come behind a thousand lines written in one go, so they are read when
     * the interval is next up and not the moment they are written. */
    CHECK(it_wait_metric(e.port, "logagent_lines_read_total", 1047, 5000));
    env_stop(&e);
    CHECK(it_stub_requests(&gg.api) > before);

    /* Nothing was left unsent by the stop, or these seven would be sent by
     * the agent that starts now. */
    env_start_config(&e);
    it_sleep_ms(500);
    unsigned long long again = 9;
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &again));
    CHECK_U64(again, 0);

    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

static void scenario_grpc_gcp_says_once_what_entries_share(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);

    char *quiet = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    char *busy  = it_make_container_dir(e.root, "prod", "web-1", UID_B, "app", "0.log");
    char *third = it_make_container_dir(e.root, "prod", "db-2", UID_C, "app", "0.log");

    it_append_cri(quiet, TS, "stdout", "F", "quiet on stdout");
    for (int i = 0; i < 5; i++)
        it_append_cri(busy, TS, "stderr", "F", "busy on stderr");
    it_append_cri(busy, TS, "stdout", "F", "busy on stdout");
    it_append_cri(third, TS, "stderr", "F", "third on stderr");
    it_append_cri(third, TS, "stdout", "F", "third on stdout");

    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "sinks:\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    transport: grpc\n"
               "    url: \"http://127.0.0.1:%d\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "    batch_entries: 9\n"
               "    batch_timeout: 30s\n"
               "routes:\n"
               "  - { match: {}, sinks: [gcp] }\n",
               gg.api_port, gg.g.meta_port);
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 9, 10000));
    CHECK(grpc_last_request(&gg.api));

    /* The request. */
    pb_field f, resource;
    CHECK(pb_first(g_pb_body, g_pb_len, 1, &f));
    CHECK(pb_str_is(&f, "projects/it-project/logs/stderr"));
    CHECK(pb_first(g_pb_body, g_pb_len, 2, &resource));
    CHECK(pb_first(resource.data, resource.len, 1, &f));
    CHECK(pb_str_is(&f, "k8s_container"));
    CHECK(pb_map_find(resource.data, resource.len, 2, "pod_name", &f));
    CHECK(pb_str_is(&f, "web-1"));
    CHECK(pb_map_find(g_pb_body, g_pb_len, 3, "compute.googleapis.com/resource_name", &f));
    CHECK(pb_str_is(&f, "it-node"));

    /* The entries. For each: whether it says its own log and its own
     * resource, and what it says once the request's is read into it. */
    static const struct {
        const char *text, *pod, *log;
        bool        own_name, own_resource;
        unsigned    times;
    } WANT[] = {
        { "busy on stderr", "web-1", "projects/it-project/logs/stderr", false, false, 5 },
        { "busy on stdout", "web-1", "projects/it-project/logs/stdout", true, false, 1 },
        { "third on stderr", "db-2", "projects/it-project/logs/stderr", false, true, 1 },
        { "third on stdout", "db-2", "projects/it-project/logs/stdout", true, true, 1 },
        { "quiet on stdout", "api-0", "projects/it-project/logs/stdout", true, true, 1 },
    };
    unsigned seen[sizeof(WANT) / sizeof(WANT[0])] = { 0 };
    unsigned total = 0, with_node = 0, own_labels = 0;

    pb_field entry;
    for (unsigned i = 0; grpc_entry(i, &entry); i++, total++) {
        pb_field text, name, pod;
        CHECK(pb_first(entry.data, entry.len, 3, &text));
        own_labels += pb_first(entry.data, entry.len, 11, &f);
        with_node  += grpc_entry_label(&entry, "compute.googleapis.com/resource_name", &f);

        for (size_t w = 0; w < sizeof(WANT) / sizeof(WANT[0]); w++) {
            if (!pb_str_is(&text, WANT[w].text))
                continue;
            seen[w]++;
            CHECK(pb_first(entry.data, entry.len, 12, &f) == WANT[w].own_name);
            CHECK(pb_first(entry.data, entry.len, 8, &f) == WANT[w].own_resource);
            CHECK(grpc_entry_log_name(&entry, &name));
            CHECK(pb_str_is(&name, WANT[w].log));
            CHECK(grpc_entry_resource(&entry, &resource));
            CHECK(pb_map_find(resource.data, resource.len, 2, "pod_name", &pod));
            CHECK(pb_str_is(&pod, WANT[w].pod));
        }
    }
    CHECK_U64(total, 9);
    for (size_t w = 0; w < sizeof(WANT) / sizeof(WANT[0]); w++)
        CHECK_U64(seen[w], WANT[w].times);
    CHECK_U64(own_labels, 0);
    CHECK_U64(with_node, 9);

    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(quiet);
    free(busy);
    free(third);
    env_done(&e);
}

/* Severity is an enum on the wire, not the word it is over REST. The numbers
 * are spaced a hundred apart, and getting one wrong files an error as an
 * info. */
static void scenario_grpc_gcp_severity(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    grpc_gcp_config(&e, &gg, "");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"level\":\"error\",\"msg\":\"it broke\"}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    CHECK(grpc_last_request(&gg.api));
    pb_field entry, f;
    CHECK(grpc_entry(0, &entry));
    CHECK(pb_first(entry.data, entry.len, 10, &f)); /* severity */
    CHECK_U64(f.varint, 500);                       /* ERROR */

    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

/* A number stays a number -- as an IEEE 754 double, which is what a
 * google.protobuf.Value holds -- and the counterexamples stay strings. This is
 * the same rule the REST path applies; what differs is that here it decides
 * between two wire types rather than between quoted and unquoted text. */
static void scenario_grpc_gcp_numbers(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    grpc_gcp_config(&e, &gg, "");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"m\",\"free_pct\":7,\"healthy\":true,\"node_id\":\"007\","
                  "\"ratio\":0.25,\"absent\":null}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    CHECK(grpc_last_request(&gg.api));
    pb_field entry, payload, v;
    CHECK(grpc_entry(0, &entry));
    CHECK(pb_first(entry.data, entry.len, 6, &payload)); /* json_payload, a Struct */

    /* Struct.fields is a map<string, Value>; a Value is a oneof, so which
     * field number is set is the whole assertion. */
    CHECK(pb_map_find(payload.data, payload.len, 1, "free_pct", &v));
    pb_field kind;
    CHECK(pb_first(v.data, v.len, 2, &kind)); /* number_value */
    CHECK(pb_double_is(&kind, 7.0));

    CHECK(pb_map_find(payload.data, payload.len, 1, "ratio", &v));
    CHECK(pb_first(v.data, v.len, 2, &kind));
    CHECK(pb_double_is(&kind, 0.25));

    CHECK(pb_map_find(payload.data, payload.len, 1, "healthy", &v));
    CHECK(pb_first(v.data, v.len, 4, &kind)); /* bool_value */
    CHECK_U64(kind.varint, 1);

    /* Not lifted at all: parse.json.lift_nulls is off by default. */
    CHECK(!pb_map_find(payload.data, payload.len, 1, "absent", &v));

    /* A leading zero is an identifier, not a number. */
    CHECK(pb_map_find(payload.data, payload.len, 1, "node_id", &v));
    CHECK(pb_first(v.data, v.len, 3, &kind)); /* string_value */
    CHECK(pb_str_is(&kind, "007"));

    /* And the message is a field of the payload, not a second copy. */
    CHECK(pb_map_find(payload.data, payload.len, 1, "message", &v));
    CHECK(pb_first(v.data, v.len, 3, &kind));
    CHECK(pb_str_is(&kind, "m"));

    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

/* An access log becomes an HttpRequest, where the sizes are real int64s and
 * the latency is a Duration -- both of which the REST path has to spell as
 * text because that is what proto3's JSON mapping does. */
static void scenario_grpc_gcp_http_request(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);

    char *log = it_make_container_dir(e.root, "prod", "gw-0", UID_A, "istio-proxy", "0.log");
    grpc_gcp_config(&e, &gg, "");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"access\",\"method\":\"GET\",\"path\":\"/api/items\","
                  "\"response_code\":\"404\",\"duration\":\"1500\","
                  "\"bytes_sent\":\"321\",\"protocol\":\"HTTP/1.1\"}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    CHECK(grpc_last_request(&gg.api));
    pb_field entry, hr, f;
    CHECK(grpc_entry(0, &entry));
    CHECK(pb_first(entry.data, entry.len, 7, &hr)); /* http_request */

    CHECK(pb_first(hr.data, hr.len, 1, &f));
    CHECK(pb_str_is(&f, "GET"));
    CHECK(pb_first(hr.data, hr.len, 2, &f));
    CHECK(pb_str_is(&f, "/api/items"));
    CHECK(pb_first(hr.data, hr.len, 15, &f));
    CHECK(pb_str_is(&f, "HTTP/1.1"));

    /* status is an int32 and response_size an int64: numbers, not text. */
    CHECK(pb_first(hr.data, hr.len, 4, &f));
    CHECK_U64(f.varint, 404);
    CHECK(pb_first(hr.data, hr.len, 5, &f));
    CHECK_U64(f.varint, 321);

    /* 1500ms is one second and half a billion nanoseconds. */
    pb_field latency;
    CHECK(pb_first(hr.data, hr.len, 14, &latency));
    CHECK(pb_first(latency.data, latency.len, 1, &f));
    CHECK_U64(f.varint, 1);
    CHECK(pb_first(latency.data, latency.len, 2, &f));
    CHECK_U64(f.varint, 500000000);

    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

/* label_fields still promotes a field into the indexed space, and labels are
 * still a map of strings there -- a number promoted to a label is the text it
 * was, because that is what the type is. */
static void scenario_grpc_gcp_label_fields(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    grpc_gcp_config(&e, &gg, "    label_fields: [tenant]\n");
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "F", "{\"msg\":\"m\",\"tenant\":\"acme\",\"n\":5}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 1, 10000));

    CHECK(grpc_last_request(&gg.api));
    pb_field entry, f;
    CHECK(grpc_entry(0, &entry));
    CHECK(pb_map_find(entry.data, entry.len, 11, "tenant", &f));
    CHECK(pb_str_is(&f, "acme"));

    /* Promoted out of the payload rather than repeated into both. */
    pb_field payload, v;
    CHECK(pb_first(entry.data, entry.len, 6, &payload));
    CHECK(!pb_map_find(payload.data, payload.len, 1, "tenant", &v));
    CHECK(pb_map_find(payload.data, payload.len, 1, "n", &v));

    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

/* The same three markers, over the transport that spells them differently.
 *
 * Two encoders that disagreed about what an entry says would be two products,
 * so both read one list -- and this is the case that would notice if only one
 * of them had been changed. */
static void scenario_grpc_gcp_record_markers(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    env_config(&e,
               "input:\n"
               "  start_position: beginning\n"
               "  max_line_bytes: 1024\n"
               "  max_record_bytes: 1024\n"
               "parse:\n"
               "  multiline:\n"
               "    rules:\n"
               "      - { match: {}, mode: java }\n"
               "sinks:\n"
               "  - name: gcp\n"
               "    type: cloud_logging\n"
               "    transport: grpc\n"
               "    url: \"http://127.0.0.1:%d\"\n"
               "    metadata_endpoint: \"127.0.0.1:%d\"\n"
               "    batch_entries: 3\n"
               "    batch_timeout: 30s\n"
               "routes:\n"
               "  - { match: {}, sinks: [gcp] }\n",
               gg.api_port, gg.g.meta_port);
    env_start_config(&e);

    it_append_cri(log, TS, "stdout", "P", "the first half of a line ");
    it_append_cri(log, TS, "stdout", "F", "and the second");

    char big[2048];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    it_append_cri(log, TS, "stdout", "F", big);

    it_append_cri(log, TS, "stdout", "F", "java.lang.IllegalStateException: boom");
    it_append_cri(log, TS, "stdout", "F", "\tat com.example.Service.handle(Service.java:42)");
    it_append_cri(log, TS, "stdout", "F", "\tat com.example.Main.main(Main.java:7)");
    it_append_cri(log, TS, "stdout", "F", "Caused by: java.io.IOException: nope");
    it_append_cri(log, TS, "stdout", "F", "after the trace");

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 3, 10000));
    CHECK(grpc_last_request(&gg.api));

    /* Entry 0 was rebuilt from two CRI writes, entry 1 was cut at the cap, and
     * entry 2 is four lines of stack trace. Read out of the labels map by
     * name, which is field 11 of a LogEntry. */
    pb_field entry, f;
    CHECK(grpc_entry(0, &entry));
    CHECK(pb_map_find(entry.data, entry.len, 11, "reassembled", &f));
    CHECK(pb_str_is(&f, "true"));

    CHECK(grpc_entry(1, &entry));
    CHECK(pb_map_find(entry.data, entry.len, 11, "truncated", &f));
    CHECK(pb_str_is(&f, "true"));

    CHECK(grpc_entry(2, &entry));
    CHECK(pb_map_find(entry.data, entry.len, 11, "joined_lines", &f));
    CHECK(pb_str_is(&f, "4"));
    /* And nothing it did not need. */
    CHECK(!pb_map_find(entry.data, entry.len, 11, "truncated", &f));

    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

/* partialSuccess over gRPC: the call comes back INVALID_ARGUMENT with the
 * refused entries in the status details, and everything else was written. A
 * client that read only the status would throw the whole batch away. */
static void scenario_grpc_gcp_partial_success(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);

    buf detail = BUF_INIT;
    pb_int32(&detail, 1, 3);
    pb_string(&detail, 2, "some entries could not be written");
    size_t any;
    pb_begin(&detail, 3, &any);
    pb_string(&detail, 1,
              "type.googleapis.com/google.logging.v2.WriteLogEntriesPartialErrors");
    size_t val;
    pb_begin(&detail, 2, &val);
    for (int i = 1; i <= 2; i++) {
        size_t ent;
        pb_begin(&detail, 1, &ent);
        pb_int32(&detail, 1, i);
        pb_end(&detail, ent);
    }
    pb_end(&detail, val);
    pb_end(&detail, any);
    it_stub_grpc_reply(&gg.api, GRPC_INVALID_ARGUMENT, detail.p, detail.len);

    /* The refusals name entries by their place in the request, so the four
     * go out in one: cut by count, and written at once. */
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    grpc_gcp_config_batch(&e, &gg, BATCH_OF(4), "");
    env_start_config(&e);

    write_lines_at_once(log, 4, "partly refused");
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", 2, 10000));

    unsigned long long sent = 0;
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent));
    CHECK_U64(sent, 2);

    buf_free(&detail);
    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

/* UNAUTHENTICATED is not permanent: the token is dropped, a fresh one fetched,
 * and the batch tried again. Nothing is lost while that happens. */
static void scenario_grpc_gcp_refreshes_token(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);

    it_stub_grpc_reply(&gg.api, GRPC_UNAUTHENTICATED, nullptr, 0);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    grpc_gcp_config(&e, &gg, "");
    env_start_config(&e);

    write_lines(log, 2, "needs a token");
    CHECK(it_stub_wait_requests(&gg.api, 2, 10000));

    /* Refused, retried, and nothing thrown away. */
    unsigned long long dropped = 99;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped));
    CHECK_U64(dropped, 0);
    /* And a second token was asked for, which is the point of invalidating it:
     * without that every retry re-sends the one the server just refused. */
    CHECK(it_stub_tokens_issued(&gg.g.meta) >= 2);

    it_stub_grpc_reply(&gg.api, 0, nullptr, 0);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 2, 20000));

    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

/* A code that cannot heal ends the batch; a code that can is tried again. The
 * two are the whole of the delivery policy, and getting them the wrong way
 * round is either a permanent loop or a silent loss. */
static void scenario_grpc_gcp_drops_and_retries(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);

    /* NOT_FOUND: the project does not exist. Nothing about resending helps. */
    it_stub_grpc_reply(&gg.api, GRPC_NOT_FOUND, nullptr, 0);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    grpc_gcp_config(&e, &gg, "");
    env_start_config(&e);

    write_lines(log, 2, "nowhere to put it");
    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", 2, 10000));
    it_sleep_ms(600);
    CHECK(it_stub_requests(&gg.api) <= 2); /* dropped, not retried in a loop */

    /* UNAVAILABLE is the other half: held, retried, and delivered when the
     * server comes back. */
    it_stub_grpc_reply(&gg.api, GRPC_UNAVAILABLE, nullptr, 0);
    write_lines(log, 2, "come back later");
    CHECK(it_wait_metric(e.port, "logagent_gcp_retries_total{sink=\"gcp\"}", 1, 10000));

    it_stub_grpc_reply(&gg.api, 0, nullptr, 0);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 2, 20000));

    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

/* CANCELLED and ABORTED are about the call and not the entries -- a proxy
 * that let go of the stream, a backend going down under it -- and what they
 * were said of is held and sent again. */
static void scenario_grpc_gcp_holds_what_was_cut_short(void)
{
    static const int CODE[] = { 1 /* CANCELLED */, 10 /* ABORTED */ };
    for (size_t i = 0; i < _Countof(CODE); i++) {
        env e;
        env_init(&e);
        grpc_gcp gg;
        grpc_gcp_start(&gg, &e);
        it_stub_grpc_reply(&gg.api, CODE[i], nullptr, 0);

        char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
        grpc_gcp_config(&e, &gg, "");
        env_start_config(&e);

        write_lines(log, 2, "come back later");
        CHECK(it_wait_metric(e.port, "logagent_gcp_retries_total{sink=\"gcp\"}", 1, 10000));
        unsigned long long dropped = 1;
        CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped));
        CHECK_U64(dropped, 0);

        it_stub_grpc_reply(&gg.api, 0, nullptr, 0);
        CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 2, 20000));

        env_stop(&e);
        grpc_gcp_stop(&gg);
        free(log);
        env_done(&e);
    }
}

/* The list of refused entries may be long: a batch is up to a thousand, and
 * each one refused is named. Six hundred of eight hundred, here -- some
 * thirty kilobytes of status details -- and the two hundred that were
 * written are counted as written. With room for eight kilobytes of details
 * the list was not read, and a batch refused in part was counted as refused
 * whole. */
static void scenario_grpc_gcp_counts_a_long_list_of_refusals(void)
{
    enum { SENT = 800, REFUSED = 600 };
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);

    buf detail = BUF_INIT;
    pb_int32(&detail, 1, 3);
    pb_string(&detail, 2, "some entries could not be written");
    size_t any;
    pb_begin_big(&detail, 3, &any);
    pb_string(&detail, 1, "type.googleapis.com/google.logging.v2.WriteLogEntriesPartialErrors");
    size_t val;
    pb_begin_big(&detail, 2, &val);
    for (int i = 0; i < REFUSED; i++) {
        size_t ent, st;
        pb_begin(&detail, 1, &ent);
        pb_int32(&detail, 1, i + 1);
        pb_begin(&detail, 2, &st);
        pb_int32(&detail, 1, 3);
        pb_string(&detail, 2, "an entry the service would not take");
        pb_end(&detail, st);
        pb_end(&detail, ent);
    }
    pb_end_big(&detail, val);
    pb_end_big(&detail, any);
    CHECK(detail.len > 24 * 1024 && detail.len < 47 * 1024);
    it_stub_grpc_reply(&gg.api, GRPC_INVALID_ARGUMENT, detail.p, detail.len);

    /* Written before the agent starts, so that they are one batch. */
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines_at_once(log, SENT, "partly refused");
    grpc_gcp_config(&e, &gg, "    batch_entries: 1000\n");
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", REFUSED, 15000));
    it_sleep_ms(300);
    unsigned long long sent = 0, dropped = 0;
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent));
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped));
    CHECK_U64(sent, SENT - REFUSED);
    CHECK_U64(dropped, REFUSED);
    CHECK(it_stub_requests(&gg.api) == 1);

    buf_free(&detail);
    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

/* A thousand refusals, each with a message as long as one that quotes what it
 * refused: some two hundred kilobytes of status details, which is one trailer
 * field three times the 64 KiB an HTTP/2 decoder takes by default, sent in
 * more CONTINUATION frames than it takes by default. The answer is read: the
 * refused are counted as refused and the rest as written, the batch goes
 * once, and what comes after it goes too. An answer that cannot be read is
 * no verdict, and the batch would go again, be refused again in the same
 * words, and hold everything behind it for as long as the agent ran. */
static void scenario_grpc_gcp_reads_refusals_longer_than_a_header_field(void)
{
    enum { SENT = 1000, REFUSED = 950 };
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);

    char why[256];
    snprintf(why, sizeof(why),
             "the entry's label \"app.kubernetes.io/%0160d\" is longer than a label key may be",
             0);
    buf detail = BUF_INIT;
    pb_int32(&detail, 1, 3);
    pb_string(&detail, 2, "some entries could not be written");
    size_t any;
    pb_begin_big(&detail, 3, &any);
    pb_string(&detail, 1, "type.googleapis.com/google.logging.v2.WriteLogEntriesPartialErrors");
    size_t val;
    pb_begin_big(&detail, 2, &val);
    for (int i = 0; i < REFUSED; i++) {
        size_t ent, st;
        pb_begin_big(&detail, 1, &ent);
        pb_int32(&detail, 1, i + 1);
        pb_begin_big(&detail, 2, &st);
        pb_int32(&detail, 1, 3);
        pb_string(&detail, 2, why);
        pb_end_big(&detail, st);
        pb_end_big(&detail, ent);
    }
    pb_end_big(&detail, val);
    pb_end_big(&detail, any);
    CHECK(detail.len > 192 * 1024 && detail.len < 256 * 1024);
    it_stub_grpc_reply(&gg.api, GRPC_INVALID_ARGUMENT, detail.p, detail.len);

    /* Written before the agent starts, so that they are one batch. */
    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines_at_once(log, SENT, "partly refused");
    grpc_gcp_config(&e, &gg, "    batch_entries: 1000\n");
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", REFUSED, 15000));
    it_sleep_ms(1500);
    unsigned long long sent = 0, dropped = 0;
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent));
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped));
    CHECK_U64(sent, SENT - REFUSED);
    CHECK_U64(dropped, REFUSED);
    CHECK_U64(it_stub_requests(&gg.api), 1);

    it_stub_grpc_reply(&gg.api, GRPC_OK, nullptr, 0);
    it_append_cri(log, "2026-08-21T09:00:09.000000000Z", "stdout", "F", "after");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", SENT - REFUSED + 1,
                         10000));

    buf_free(&detail);
    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

/* A header longer than the agent decodes is an answer it cannot read, and the
 * log says so -- rather than that the connection was closed, which is what
 * the server does once the agent has refused its headers, and which sends an
 * operator looking for a network fault. The batch is held, not counted, and
 * goes once the answers can be read. */
static void scenario_grpc_gcp_says_when_headers_are_too_long_to_read(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);
    it_stub_grpc_long_header(&gg.api, 1024 * 1024 + 4096);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    write_lines_at_once(log, 10, "held");
    grpc_gcp_config(&e, &gg, "");
    env_start_config(&e);

    CHECK(wait_said(&e, "the server's headers could not be decoded", 15000));
    CHECK(lines_saying(&e, "the connection was closed before the response finished") == 0);
    unsigned long long sent = 0, dropped = 0;
    CHECK(it_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", &sent));
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped));
    CHECK_U64(sent, 0);
    CHECK_U64(dropped, 0);

    it_stub_grpc_long_header(&gg.api, 0);
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 10, 15000));
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped));
    CHECK_U64(dropped, 0);

    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

/* Bytes that are no UTF-8 sequence, which a log line is entirely free to
 * contain. Over REST they are escaped; here they would be a proto3 string that
 * is not valid UTF-8, and Cloud Logging refuses such a request whole -- at the
 * parse stage, before partial_success applies, so one bad byte would drop
 * every entry batched with it. They become U+FFFD instead, which is what the
 * JSON path has always done with them. */
static void scenario_grpc_gcp_hostile_bytes(void)
{
    env e;
    env_init(&e);
    grpc_gcp gg;
    grpc_gcp_start(&gg, &e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");
    grpc_gcp_config_batch(&e, &gg, BATCH_OF(2), "");
    env_start_config(&e);

    /* In the message, and in a lifted field's key and value: all three are
     * proto3 strings, and all three come out of the line. */
    it_append_cri(log, TS, "stdout", "F", "plain \xC3\x28 text");
    it_append_cri(log, TS, "stdout", "F",
                  "{\"msg\":\"fields \xE0\x80 here\",\"ke\xF5y\":\"va\xC3\x28lue\"}");
    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 2, 10000));

    unsigned long long dropped = 99;
    CHECK(it_metric(e.port, "logagent_sink_dropped_total{sink=\"gcp\"}", &dropped));
    CHECK_U64(dropped, 0);

    CHECK(grpc_last_request(&gg.api));

    /* The first entry's payload is the line with the bad byte replaced. */
    pb_field entry, f;
    CHECK(grpc_entry(0, &entry));
    CHECK(pb_first(entry.data, entry.len, 3, &f)); /* text_payload */
    CHECK(pb_str_is(&f, "plain \xEF\xBF\xBD( text"));

    /* And the second's key and value, in the Struct. */
    pb_field payload, v, kind;
    CHECK(grpc_entry(1, &entry));
    CHECK(pb_first(entry.data, entry.len, 6, &payload));
    CHECK(pb_map_find(payload.data, payload.len, 1, "message", &v));
    CHECK(pb_first(v.data, v.len, 3, &kind));
    CHECK(pb_str_is(&kind, "fields \xEF\xBF\xBD\xEF\xBF\xBD here"));
    CHECK(pb_map_find(payload.data, payload.len, 1, "ke\xEF\xBF\xBDy", &v));
    CHECK(pb_first(v.data, v.len, 3, &kind));
    CHECK(pb_str_is(&kind, "va\xEF\xBF\xBD(lue"));

    env_stop(&e);
    grpc_gcp_stop(&gg);
    free(log);
    env_done(&e);
}

#endif /* LOGAGENT_HAVE_H2 */

/* What the two transports actually cost.
 *
 * The gRPC path exists because it is the API's native shape, not because
 * anybody measured it -- so this measures it. Three runs over the *same*
 * twenty thousand lines, written to disk before the agent starts so the
 * generator is not part of what is being timed: one delivering to a file, one
 * over REST, one over gRPC. Everything before the sink -- the tailing, the
 * parse, the routing -- is identical in all three, so the difference from the
 * baseline is the transport and nothing else.
 *
 * TLS is off in all three, because both stubs are plaintext: what this
 * compares is encoding and framing, not crypto, which is the same either way.
 *
 * It asserts only the thing that would be a defect -- protobuf must not be
 * larger than the JSON it replaces -- and prints the rest, because a number
 * that moves with the machine is a measurement, not a test. At this size the
 * REST sink's own cost is below the noise floor and the sink-only line does
 * not print; raise CMP_LINES to see it.
 *
 * One number here is about the stub rather than about Google: the wakeup count
 * is driven by the peer's flow-control window, and the stub advertises
 * nghttp2's default of 64 KB. A server that offers a larger one costs fewer
 * round trips for the same batch.
 */
#if LOGAGENT_HAVE_H2

#define CMP_LINES 20000

/* The agent's CPU, in microseconds, taken where it can be taken exactly.
 *
 * /proc/<pid>/stat counts in clock ticks -- ten milliseconds here -- which is
 * coarser than the thing being measured and would let a real difference hide
 * inside one tick. wait4() reports the child's rusage at microsecond
 * resolution, so the agent is stopped and reaped here rather than by
 * env_stop(), and the pid is cleared so that nothing waits for it twice. */
static uint64_t g_last_switches;

static uint64_t stop_and_measure_cpu_us(env *e)
{
    if (e->proc.pid <= 0)
        return 0;

    kill(e->proc.pid, SIGTERM);

    int           st;
    struct rusage ru;
    memset(&ru, 0, sizeof(ru));
    /* Polled rather than blocking: an agent that ignored the signal would
     * otherwise hang the suite rather than fail it. */
    pid_t got = 0;
    for (int waited = 0; waited < 10000; waited += 20) {
        got = wait4(e->proc.pid, &st, WNOHANG, &ru);
        if (got != 0)
            break;
        it_sleep_ms(20);
    }
    if (got == 0) {
        kill(e->proc.pid, SIGKILL);
        got = wait4(e->proc.pid, &st, 0, &ru);
    }
    if (got < 0)
        return 0;
    e->proc.pid = 0;
    /* Voluntary switches are the loop blocking in epoll_wait and being woken:
     * a count of round trips, which tells a per-byte cost apart from a
     * per-wakeup one. */
    g_last_switches = (uint64_t)ru.ru_nvcsw + (uint64_t)ru.ru_nivcsw;

    return (uint64_t)ru.ru_utime.tv_sec * 1000000u + (uint64_t)ru.ru_utime.tv_usec +
           (uint64_t)ru.ru_stime.tv_sec * 1000000u + (uint64_t)ru.ru_stime.tv_usec;
}

typedef struct {
    uint64_t cpu_us;
    uint64_t wire_bytes;
    uint64_t entries;
    uint64_t writes;
    uint64_t switches;
} cmp_result;

/* One run: the same lines, one sink configuration. */
static void cmp_run(const char *sink_yaml, const char *metric, cmp_result *out,
                    const grpc_gcp *gg, const gcp_stubs *rest)
{
    env e;
    env_init(&e);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

    /* Written before the agent exists, so the whole file is backlog and the
     * run is dominated by the work under test rather than by a generator. */
    for (int i = 0; i < CMP_LINES; i++) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "{\"msg\":\"handled request for /api/v1/items\",\"method\":\"GET\","
                 "\"path\":\"/api/v1/items/%d\",\"response_code\":\"200\","
                 "\"duration\":\"%d\",\"user_id\":\"u-88127%02d\","
                 "\"region\":\"europe-west3\",\"upstream\":\"items.prod.svc:8080\"}",
                 i, i % 400, i % 100);
        it_append_cri(log, TS, "stdout", "F", msg);
    }

    /* A configuration with no sinks at all cannot be spelled -- a route has
     * to name one -- so the null case is a drop rule instead, which is the
     * pipeline doing everything up to the point of delivery and then not
     * delivering. */
    if (sink_yaml[0] == '\0')
        env_config(&e,
                   "input:\n"
                   "  start_position: beginning\n"
                   /* Without this the file is never opened at all: a rule that
                    * provably discards everything is proof the watcher acts
                    * on, which is the right behaviour and measures nothing.
                    * Here the point is to read and discard. */
                   "  skip_unrouted: false\n"
                   "sinks:\n"
                   "  - { name: out, type: stdout, path: \"/dev/null\" }\n"
                   "routes:\n"
                   "  - { match: {}, action: drop }\n");
    else
        env_config(&e,
                   "input:\n"
                   "  start_position: beginning\n"
                   "sinks:\n"
                   "%s"
                   "routes:\n"
                   "  - { match: {}, sinks: [out] }\n",
                   sink_yaml);
    env_start_config(&e);

    memset(out, 0, sizeof(*out));
    if (!it_wait_metric(e.port, metric, CMP_LINES, 120000)) {
        unsigned long long got = 0;
        it_metric(e.port, metric, &got);
        test_failf(__FILE__, __LINE__, "only %llu of %d delivered", got, CMP_LINES);
        goto out;
    }

    unsigned long long v = 0;
    if (it_metric(e.port, "logagent_gcp_sent_bytes_total{sink=\"out\"}", &v))
        out->wire_bytes = v;
    v = 0;
    if (it_metric(e.port, "logagent_gcp_writes_total{sink=\"out\"}", &v))
        out->writes = v;
    out->entries = CMP_LINES;
    /* Last, because it ends the process the reading comes from. */
    out->cpu_us   = stop_and_measure_cpu_us(&e);
    out->switches = g_last_switches;

out:
    env_stop(&e);
    free(log);
    env_done(&e);
    (void)gg;
    (void)rest;
}

static void scenario_transport_comparison(void)
{
    env holder;
    env_init(&holder);

    grpc_gcp  gg;
    gcp_stubs rest;
    grpc_gcp_start(&gg, &holder);
    snprintf(rest.meta_dir, sizeof(rest.meta_dir), "%s/restmeta", holder.root);
    snprintf(rest.api_dir, sizeof(rest.api_dir), "%s/restapi", holder.root);
    CHECK(it_mkdirs(rest.meta_dir) == 0);
    CHECK(it_mkdirs(rest.api_dir) == 0);
    rest.meta_port = next_port();
    rest.api_port  = next_port();
    CHECK(it_stub_start_mode(&rest.meta, rest.meta_port, rest.meta_dir, 200, IT_STUB_METADATA));
    CHECK(it_stub_start(&rest.api, rest.api_port, rest.api_dir, 200));

    char base_yaml[512], rest_yaml[512], grpc_yaml[512];
    snprintf(base_yaml, sizeof(base_yaml),
             "  - { name: out, type: stdout, path: \"%s\" }\n", holder.out);
    snprintf(rest_yaml, sizeof(rest_yaml),
             "  - name: out\n"
             "    type: cloud_logging\n"
             "    url: \"http://127.0.0.1:%d/v2/entries:write\"\n"
             "    metadata_endpoint: \"127.0.0.1:%d\"\n"
             "    batch_timeout: 200ms\n",
             rest.api_port, rest.meta_port);
    snprintf(grpc_yaml, sizeof(grpc_yaml),
             "  - name: out\n"
             "    type: cloud_logging\n"
             "    transport: grpc\n"
             "    url: \"http://127.0.0.1:%d\"\n"
             "    metadata_endpoint: \"127.0.0.1:%d\"\n"
             "    batch_timeout: 200ms\n",
             gg.api_port, gg.g.meta_port);

    cmp_result none = { 0 }, base = { 0 }, r = { 0 }, g = { 0 };
    /* Everything except a sink: the pipeline's own cost, which is what the
     * three below have to be measured against. Subtracting the file sink
     * instead would subtract a second JSON encoder and a write syscall, and
     * report the difference between two sinks as the cost of one. */
    cmp_run("", "logagent_records_dropped_total", &none, &gg, &rest);
    cmp_run(base_yaml, "logagent_sink_sent_total{sink=\"out\"}", &base, &gg, &rest);
    cmp_run(rest_yaml, "logagent_sink_sent_total{sink=\"out\"}", &r, &gg, &rest);
    cmp_run(grpc_yaml, "logagent_sink_sent_total{sink=\"out\"}", &g, &gg, &rest);

    fprintf(stderr,
            "\n       transport comparison over %d identical records\n"
            "         %-8s %8s CPU  %14s\n"
            "         %-8s %7.1f ms    %14s\n"
            "         %-8s %7.1f ms    %8.1f bytes/entry\n"
            "         %-8s %7.1f ms    %8.1f bytes/entry\n"
            "         %-8s %7.1f ms    %8.1f bytes/entry\n",
            CMP_LINES, "", "total", "on the wire", "none", (double)none.cpu_us / 1000.0, "-",
            "file", (double)base.cpu_us / 1000.0, 0.0, "rest", (double)r.cpu_us / 1000.0,
            r.entries ? (double)r.wire_bytes / (double)r.entries : 0.0, "grpc",
            (double)g.cpu_us / 1000.0,
            g.entries ? (double)g.wire_bytes / (double)g.entries : 0.0);

    fprintf(stderr,
            "         requests: rest %llu, grpc %llu    wakeups: file %llu, rest %llu, "
            "grpc %llu\n",
            (unsigned long long)r.writes, (unsigned long long)g.writes,
            (unsigned long long)base.switches, (unsigned long long)r.switches,
            (unsigned long long)g.switches);
    if (r.cpu_us > none.cpu_us && g.cpu_us > none.cpu_us && base.cpu_us > none.cpu_us)
        fprintf(stderr,
                "         sink only: file %.2f us/entry, rest %.2f us/entry, "
                "grpc %.2f us/entry\n",
                (double)(base.cpu_us - none.cpu_us) / CMP_LINES,
                (double)(r.cpu_us - none.cpu_us) / CMP_LINES,
                (double)(g.cpu_us - none.cpu_us) / CMP_LINES);

    /* The one thing that would be a defect rather than a datum. */
    CHECK(g.wire_bytes > 0 && r.wire_bytes > 0);
    CHECK(g.wire_bytes <= r.wire_bytes);

    grpc_gcp_stop(&gg);
    it_stub_stop(&rest.meta);
    it_stub_stop(&rest.api);
    env_done(&holder);
}

#endif /* LOGAGENT_HAVE_H2 */

/* The timestamp is rendered once a second and the fraction filled in per
 * record, which is worth about three percent of the agent -- and would be
 * worth nothing at all if it ever handed one record another's second. Three
 * records: two inside one second, one after it, and a fourth back at the
 * start, because a memo that only ever moves forward is not a memo. */
static void scenario_gcp_timestamps_across_seconds(void)
{
    env e;
    env_init(&e);

    gcp_stubs g;
    gcp_stubs_start(&g, &e, 200);

    char *log = it_make_container_dir(e.root, "prod", "api-0", UID_A, "app", "0.log");

    /* Written before the agent starts, so all four are read together and the
     * one body the stub keeps is the one with all of them in it. */
    it_append_cri(log, "2026-08-21T09:00:00.000000001Z", "stdout", "F", "one");
    it_append_cri(log, "2026-08-21T09:00:00.999999999Z", "stdout", "F", "two");
    it_append_cri(log, "2026-08-21T09:00:01.500000000Z", "stdout", "F", "three");
    it_append_cri(log, "2026-08-21T09:00:00.250000000Z", "stdout", "F", "four");

    gcp_config(&e, &g, "");
    env_start_config(&e);

    CHECK(it_wait_metric(e.port, "logagent_sink_sent_total{sink=\"gcp\"}", 4, 10000));

    static char body[64 * 1024];
    CHECK(it_stub_last_body(&g.api, body, sizeof(body)) > 0);

    /* Each one exact, including the nine digits: a fraction written into a
     * remembered second is the one thing this could get subtly wrong. */
    CHECK(strstr(body, "\"timestamp\":\"2026-08-21T09:00:00.000000001Z\"") != nullptr);
    CHECK(strstr(body, "\"timestamp\":\"2026-08-21T09:00:00.999999999Z\"") != nullptr);
    CHECK(strstr(body, "\"timestamp\":\"2026-08-21T09:00:01.500000000Z\"") != nullptr);
    CHECK(strstr(body, "\"timestamp\":\"2026-08-21T09:00:00.250000000Z\"") != nullptr);

    env_stop(&e);
    gcp_stubs_stop(&g);
    free(log);
    env_done(&e);
}

/* ------------------------------------------------------------------ gRPC -- */

#if LOGAGENT_HAVE_H2

/* The gRPC client, driven directly rather than through an agent.
 *
 * Everything else in this file spawns the binary and watches what comes out
 * the far end, which is the right shape for behaviour and the wrong one for a
 * transport: a batch that arrives proves the framing worked, but a batch that
 * does not tells you nothing about which of five layers dropped it. These run
 * the client in this process against the stub, so a failure names the layer.
 */

typedef struct {
    bool     fired;
    bool     ok;
    int      code;
    char     message[256];
    size_t   body_len;
    size_t   details_len;
    uint64_t retry_after_ms;
    char     error[192];
} grpc_result;

static void grpc_capture(void *ud, const grpc_response *r)
{
    grpc_result *out = ud;
    out->fired       = true;
    out->ok          = r->ok;
    out->code        = r->code;
    out->body_len    = r->body_len;
    out->details_len = r->details_len;
    out->retry_after_ms = r->retry_after_ms;
    snprintf(out->message, sizeof(out->message), "%s", r->message ? r->message : "");
    snprintf(out->error, sizeof(out->error), "%s", r->error ? r->error : "");
}

/* Runs the loop until the call answers or the deadline passes. */
static bool grpc_pump(evloop *l, grpc_client *gc, grpc_result *res, int timeout_ms)
{
    for (int waited = 0; waited < timeout_ms && !res->fired; waited += 20) {
        loop_run_once(l, 20);
        grpc_tick(gc, loop_now_ms(l));
    }
    return res->fired;
}

/* One request message, encoded, so the stub has something recognisable to
 * capture: field 1 is a string, which is what every message here starts with. */
static size_t grpc_test_message(char *out, size_t cap, const char *text)
{
    buf b = BUF_INIT;
    pb_string(&b, 1, text);
    size_t n = b.len < cap ? b.len : cap;
    memcpy(out, b.p, n);
    buf_free(&b);
    return n;
}

typedef struct {
    it_stub  stub;
    evloop  *loop;
    grpc_client *gc;
    char     dir[PATH_MAX];
} grpc_env;

static bool grpc_env_start(grpc_env *g, env *e)
{
    memset(g, 0, sizeof(*g));
    snprintf(g->dir, sizeof(g->dir), "%s/grpcstub", e->root);
    if (it_mkdirs(g->dir) != 0)
        return false;

    int port = next_port();
    if (!it_stub_start_mode(&g->stub, port, g->dir, 200, IT_STUB_GRPC))
        return false;

    g->loop = loop_new();
    CHECK(g->loop != nullptr);
    if (!g->loop)
        return false;

    const grpc_config cfg = {
        .host               = "127.0.0.1",
        .port               = (uint16_t)port,
        .tls                = false,
        .connect_timeout_ms = 4000,
        .request_timeout_ms = 6000,
    };
    g->gc = grpc_new(g->loop, &cfg);
    CHECK(g->gc != nullptr);
    return g->gc != nullptr;
}

static void grpc_env_stop(grpc_env *g)
{
    grpc_free(g->gc);
    loop_free(g->loop);
    it_stub_stop(&g->stub);
}

/* The whole round trip: a request with a body, a response with a message and
 * trailers, and OK read out of the trailer rather than out of :status. */
static void scenario_grpc_round_trip(void)
{
    env e;
    env_init(&e);
    grpc_env g;
    if (!grpc_env_start(&g, &e))
        goto out;

    it_stub_grpc_reply(&g.stub, 0, nullptr, 0);

    char   msg[64];
    size_t n = grpc_test_message(msg, sizeof(msg), "hello grpc");

    grpc_result res = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", "a-token", msg, n, grpc_capture, &res));
    CHECK(grpc_pump(g.loop, g.gc, &res, 8000));

    CHECK(res.ok);
    CHECK_U64(res.code, GRPC_OK);
    /* The stub answers with an empty WriteLogEntriesResponse: five bytes of
     * frame header and no message, so the body the client hands back is
     * empty and the framing is what proved it arrived. */
    CHECK_U64(res.body_len, 0);

    /* And the stub saw the message, with the five-byte prefix stripped. */
    static char got[256];
    size_t      got_len = it_stub_last_body(&g.stub, got, sizeof(got));
    CHECK_U64(got_len, n);
    if (got_len == n)
        CHECK_MEM(got, n, msg);

    grpc_env_stop(&g);
out:
    env_done(&e);
}

/* A status that is not OK, arriving after the body, with details attached.
 * This is the shape Cloud Logging uses to say which entries it refused. */
static void scenario_grpc_status_with_details(void)
{
    env e;
    env_init(&e);
    grpc_env g;
    if (!grpc_env_start(&g, &e))
        goto out;

    /* A google.rpc.Status carrying a WriteLogEntriesPartialErrors with two
     * entries in it, built the way the server builds it. */
    buf detail = BUF_INIT;
    pb_int32(&detail, 1, 3);
    pb_string(&detail, 2, "some entries could not be written");
    size_t any;
    pb_begin(&detail, 3, &any);
    pb_string(&detail, 1,
              "type.googleapis.com/google.logging.v2.WriteLogEntriesPartialErrors");
    size_t val;
    pb_begin(&detail, 2, &val);
    for (int i = 1; i <= 2; i++) {
        size_t ent;
        pb_begin(&detail, 1, &ent);
        pb_int32(&detail, 1, i);
        pb_end(&detail, ent);
    }
    pb_end(&detail, val);
    pb_end(&detail, any);

    it_stub_grpc_reply(&g.stub, GRPC_INVALID_ARGUMENT, detail.p, detail.len);

    char        msg[64];
    size_t      n   = grpc_test_message(msg, sizeof(msg), "entries");
    grpc_result res = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &res));
    CHECK(grpc_pump(g.loop, g.gc, &res, 8000));

    /* A refused call still reached a verdict: ok is about the transport. */
    CHECK(res.ok);
    CHECK_U64(res.code, GRPC_INVALID_ARGUMENT);
    CHECK_STR(res.message, "the stub said so");
    CHECK_U64(res.details_len, detail.len);

    buf_free(&detail);
    grpc_env_stop(&g);
out:
    env_done(&e);
}

/* Trailers-Only: one HEADERS frame, no body, the status in it. A server sends
 * this when it refuses the call outright, and a client that only looked for
 * trailers after a body would wait forever. */
static void scenario_grpc_trailers_only(void)
{
    env e;
    env_init(&e);
    grpc_env g;
    if (!grpc_env_start(&g, &e))
        goto out;

    it_stub_grpc_trailers_only(&g.stub, true);
    it_stub_grpc_reply(&g.stub, GRPC_UNAUTHENTICATED, nullptr, 0);

    char        msg[64];
    size_t      n   = grpc_test_message(msg, sizeof(msg), "no token");
    grpc_result res = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &res));
    CHECK(grpc_pump(g.loop, g.gc, &res, 8000));

    CHECK(res.ok);
    CHECK_U64(res.code, GRPC_UNAUTHENTICATED);
    CHECK_U64(res.body_len, 0);
    CHECK(grpc_code_is_auth(res.code));
    CHECK(grpc_code_retryable(res.code));

    grpc_env_stop(&g);
out:
    env_done(&e);
}

/* An HTTP status that is not 200 means the call never reached the service --
 * a proxy or a load balancer answered. There is no gRPC status to read, so the
 * client has to make one up, and which one it makes up decides whether the
 * batch is retried or thrown away. */
static void scenario_grpc_http_status_is_translated(void)
{
    env e;
    env_init(&e);
    grpc_env g;
    if (!grpc_env_start(&g, &e))
        goto out;

    const struct {
        int http;
        int want;
    } CASES[] = {
        { 503, GRPC_UNAVAILABLE },  { 429, GRPC_UNAVAILABLE },
        { 401, GRPC_UNAUTHENTICATED }, { 403, GRPC_PERMISSION_DENIED },
        { 404, GRPC_UNIMPLEMENTED }, { 418, GRPC_UNKNOWN },
    };

    for (size_t i = 0; i < _Countof(CASES); i++) {
        it_stub_respond(&g.stub, CASES[i].http);

        char        msg[64];
        size_t      n   = grpc_test_message(msg, sizeof(msg), "proxied");
        grpc_result res = { 0 };
        CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &res));
        CHECK(grpc_pump(g.loop, g.gc, &res, 8000));
        CHECK(res.ok);
        CHECK_U64(res.code, CASES[i].want);
    }

    grpc_env_stop(&g);
out:
    env_done(&e);
}

/* A connection that dies mid-call is not a verdict. The distinction is the
 * whole contract: `ok` false means the request may be sent again, and a client
 * that reported this as a failed RPC would have the sink throw the batch away. */
static void scenario_grpc_reset_is_not_a_verdict(void)
{
    env e;
    env_init(&e);
    grpc_env g;
    if (!grpc_env_start(&g, &e))
        goto out;

    it_stub_respond(&g.stub, IT_STUB_RESET);

    char        msg[64];
    size_t      n   = grpc_test_message(msg, sizeof(msg), "dropped");
    grpc_result res = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &res));
    CHECK(grpc_pump(g.loop, g.gc, &res, 8000));

    CHECK(!res.ok);
    CHECK(res.error[0] != '\0');

    /* And the client recovers: the next call opens a fresh connection. */
    it_stub_respond(&g.stub, 200);
    it_stub_grpc_reply(&g.stub, 0, nullptr, 0);
    grpc_result again = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &again));
    CHECK(grpc_pump(g.loop, g.gc, &again, 8000));
    CHECK(again.ok);
    CHECK_U64(again.code, GRPC_OK);

    grpc_env_stop(&g);
out:
    env_done(&e);
}

/* RESOURCE_EXHAUSTED with google.rpc.RetryInfo attached is the server saying
 * when to come back -- and for OTLP the difference between a batch retried
 * and a batch dropped for good. It arrives as retry_after_ms, the way a
 * pushback trailer does. */
static void scenario_grpc_retry_info_is_a_delay(void)
{
    env e;
    env_init(&e);
    grpc_env g;
    if (!grpc_env_start(&g, &e))
        goto out;

    /* Status{code, message, details: [Any{RetryInfo{retry_delay: 5.5s}}]} */
    buf detail = BUF_INIT;
    pb_int32(&detail, 1, GRPC_RESOURCE_EXHAUSTED);
    pb_string(&detail, 2, "slow down");
    size_t any;
    pb_begin(&detail, 3, &any);
    pb_string(&detail, 1, "type.googleapis.com/google.rpc.RetryInfo");
    size_t val;
    pb_begin(&detail, 2, &val);
    size_t dur;
    pb_begin(&detail, 1, &dur);
    pb_int32(&detail, 1, 5);         /* seconds */
    pb_int32(&detail, 2, 500000000); /* nanos */
    pb_end(&detail, dur);
    pb_end(&detail, val);
    pb_end(&detail, any);
    it_stub_grpc_reply(&g.stub, GRPC_RESOURCE_EXHAUSTED, detail.p, detail.len);

    char        msg[64];
    size_t      n   = grpc_test_message(msg, sizeof(msg), "too many");
    grpc_result res = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &res));
    CHECK(grpc_pump(g.loop, g.gc, &res, 8000));
    CHECK(res.ok);
    CHECK_U64(res.code, GRPC_RESOURCE_EXHAUSTED);
    CHECK_U64(res.retry_after_ms, 5500);

    /* Without it, the same status says nothing about waiting. */
    it_stub_grpc_reply(&g.stub, GRPC_RESOURCE_EXHAUSTED, nullptr, 0);
    grpc_result bare = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &bare));
    CHECK(grpc_pump(g.loop, g.gc, &bare, 8000));
    CHECK(bare.ok);
    CHECK_U64(bare.retry_after_ms, 0);

    buf_free(&detail);
    grpc_env_stop(&g);
out:
    env_done(&e);
}

/* grpc-retry-pushback-ms is taken at its word up to an hour, the ceiling
 * Retry-After already has. Past that it is a number nobody meant, and one
 * near 2^64 would wrap the sinks' deadline arithmetic into an immediate
 * retry. */
static void scenario_grpc_pushback_is_capped(void)
{
    env e;
    env_init(&e);
    grpc_env g;
    if (!grpc_env_start(&g, &e))
        goto out;

    it_stub_grpc_reply(&g.stub, GRPC_UNAVAILABLE, nullptr, 0);
    it_stub_grpc_pushback(&g.stub, "250");

    char        msg[64];
    size_t      n   = grpc_test_message(msg, sizeof(msg), "later");
    grpc_result res = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &res));
    CHECK(grpc_pump(g.loop, g.gc, &res, 8000));
    CHECK(res.ok);
    CHECK_U64(res.code, GRPC_UNAVAILABLE);
    CHECK_U64(res.retry_after_ms, 250);

    it_stub_grpc_pushback(&g.stub, "10000000000000"); /* three centuries */
    grpc_result far = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &far));
    CHECK(grpc_pump(g.loop, g.gc, &far, 8000));
    CHECK(far.ok);
    CHECK_U64(far.retry_after_ms, 3600u * 1000u);

    grpc_env_stop(&g);
out:
    env_done(&e);
}

/* A stream the server refuses with RST_STREAM ends inside the client's own
 * receive callback, with nothing decided: a verdict of "not decided", the
 * connection dropped, and the next call going through on a fresh one. */
static void scenario_grpc_refused_stream_is_survived(void)
{
    env e;
    env_init(&e);
    grpc_env g;
    if (!grpc_env_start(&g, &e))
        goto out;

    it_stub_grpc_reset_stream(&g.stub, true);

    char        msg[64];
    size_t      n   = grpc_test_message(msg, sizeof(msg), "refused");
    grpc_result res = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &res));
    CHECK(grpc_pump(g.loop, g.gc, &res, 8000));
    CHECK(!res.ok);
    CHECK(strstr(res.error, "REFUSED_STREAM") != nullptr);

    it_stub_grpc_reset_stream(&g.stub, false);
    it_stub_grpc_reply(&g.stub, 0, nullptr, 0);
    grpc_result again = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &again));
    CHECK(grpc_pump(g.loop, g.gc, &again, 8000));
    CHECK(again.ok);
    CHECK_U64(again.code, GRPC_OK);

    grpc_env_stop(&g);
out:
    env_done(&e);
}

/* A server that reads the request and answers nothing. The request deadline is
 * the only thing that ends this, and h2_tick is what enforces it. */
static void scenario_grpc_times_out(void)
{
    env e;
    env_init(&e);
    grpc_env g;
    if (!grpc_env_start(&g, &e))
        goto out;

    it_stub_respond(&g.stub, IT_STUB_HANG);

    /* A deadline of its own, so the case does not take six seconds. */
    grpc_free(g.gc);
    const grpc_config cfg = {
        .host               = "127.0.0.1",
        .port               = (uint16_t)g.stub.port,
        .connect_timeout_ms = 2000,
        .request_timeout_ms = 700,
    };
    g.gc = grpc_new(g.loop, &cfg);
    CHECK(g.gc != nullptr);
    if (!g.gc)
        goto stop;

    char        msg[64];
    size_t      n   = grpc_test_message(msg, sizeof(msg), "silence");
    grpc_result res = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &res));
    CHECK(grpc_pump(g.loop, g.gc, &res, 6000));
    CHECK(!res.ok);
    CHECK(strstr(res.error, "no response") != nullptr);

stop:
    grpc_env_stop(&g);
out:
    env_done(&e);
}

/* A body larger than one HTTP/2 frame and larger than the connection's initial
 * flow-control window, which is the case that is entirely nghttp2's to get
 * right and entirely ours to drive correctly: the DATA frames only go out as
 * the peer's WINDOW_UPDATEs allow, and the sender must not re-serialize what
 * it already handed to a write that blocked. */
static void scenario_grpc_large_body(void)
{
    env e;
    env_init(&e);
    grpc_env g;
    if (!grpc_env_start(&g, &e))
        goto out;

    it_stub_grpc_reply(&g.stub, 0, nullptr, 0);

    /* Past the 16 KB default frame size and past the 64 KB default connection
     * window, several times over -- which is what makes the flow control and
     * the pinned-write rule matter rather than being theoretical. */
    buf big = BUF_INIT;
    while (big.len < 300u * 1024u)
        pb_string(&big, 1, "a hundred bytes of padding to make this message worth framing, "
                           "repeated until it is large");
    CHECK(big.len > 300u * 1024u);

    grpc_result res = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, big.p, big.len, grpc_capture, &res));
    CHECK(grpc_pump(g.loop, g.gc, &res, 15000));
    CHECK(res.ok);
    CHECK_U64(res.code, GRPC_OK);

    /* The stub counts what it received, which is how "all of it arrived" is
     * checked without keeping 300 KB to compare against. */
    CHECK_U64(it_stub_body_bytes(&g.stub), big.len);

    buf_free(&big);
    grpc_env_stop(&g);
out:
    env_done(&e);
}

/* The connection is kept and reused. Three calls, one connection: HTTP/2 has
 * no reason to reconnect, and a client that did would pay a handshake per
 * batch against an endpoint that is being written to continuously. */
/* A proxy in front of the receiver adds its own response headers, and the
 * trailers that carry grpc-status arrive behind all of them. A client whose
 * header table fills up first loses the verdict and reports INTERNAL -- which
 * the OTLP sink reads as permanent, so a batch the server accepted is dropped
 * for a header count. The verdict takes the last slot instead. */
static void scenario_grpc_verdict_survives_a_crowded_header_block(void)
{
    env e;
    env_init(&e);
    grpc_env g;
    if (!grpc_env_start(&g, &e))
        goto out;

    it_stub_grpc_reply(&g.stub, 0, nullptr, 0);
    it_stub_grpc_header_pad(&g.stub, 90); /* past any fixed table */

    char        msg[64];
    size_t      n   = grpc_test_message(msg, sizeof(msg), "crowded");
    grpc_result res = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &res));
    CHECK(grpc_pump(g.loop, g.gc, &res, 8000));
    CHECK(res.ok);
    CHECK_U64(res.code, GRPC_OK);

    /* And a refusal is still read as the refusal it is, not as INTERNAL. */
    it_stub_grpc_reply(&g.stub, 8 /* RESOURCE_EXHAUSTED */, nullptr, 0);
    grpc_result res2 = { 0 };
    CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &res2));
    CHECK(grpc_pump(g.loop, g.gc, &res2, 8000));
    CHECK(res2.ok);
    CHECK_U64(res2.code, 8);

    it_stub_grpc_header_pad(&g.stub, 0);
    grpc_env_stop(&g);
out:
    env_done(&e);
}

static void scenario_grpc_reuses_the_connection(void)
{
    env e;
    env_init(&e);
    grpc_env g;
    if (!grpc_env_start(&g, &e))
        goto out;

    it_stub_grpc_reply(&g.stub, 0, nullptr, 0);

    char   msg[64];
    size_t n = grpc_test_message(msg, sizeof(msg), "again");

    for (int i = 0; i < 3; i++) {
        grpc_result res = { 0 };
        CHECK(grpc_call(g.gc, "/test.Service/Method", nullptr, msg, n, grpc_capture, &res));
        CHECK(grpc_pump(g.loop, g.gc, &res, 8000));
        CHECK(res.ok);
        CHECK_U64(res.code, GRPC_OK);
    }
    CHECK_U64(it_stub_requests(&g.stub), 3);
    /* On one connection. Counting answered streams cannot say that: a client
     * that opened a fresh connection for each call answers three too. */
    CHECK_U64(it_stub_connections(&g.stub), 1);

    grpc_env_stop(&g);
out:
    env_done(&e);
}

#endif /* LOGAGENT_HAVE_H2 */

/* The binary under test, copied into a directory of its own under /tmp and
 * run from there. Executing a file on a FUSE mount -- the repository shared
 * into the dev builder over virtiofs -- drops the pages of it that every
 * running copy has mapped, so with cases starting agents all the time, every
 * agent running would be faulting its own code back in all the time: delays
 * no deadline here allows for, and page faults that the cases counting them
 * would take for the agent's. A file on a local filesystem is what a node
 * runs anyway, from an image layer. Run where it is if it cannot be copied. */
static char g_copy_dir[64];
static char g_copy[96];

static const char *private_copy(const char *binary)
{
    snprintf(g_copy_dir, sizeof(g_copy_dir), "/tmp/logagent-itest-XXXXXX");
    if (!mkdtemp(g_copy_dir)) {
        fprintf(stderr, "itest: no directory for a copy of %s (%s); running it where it is\n",
                binary, strerror(errno));
        g_copy_dir[0] = '\0';
        return binary;
    }
    snprintf(g_copy, sizeof(g_copy), "%s/logagent", g_copy_dir);
    int  in  = open(binary, O_RDONLY | O_CLOEXEC);
    int  out = in >= 0 ? open(g_copy, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o755) : -1;
    bool ok  = in >= 0 && out >= 0;
    char chunk[65536];
    while (ok) {
        ssize_t n = read(in, chunk, sizeof(chunk));
        if (n == 0)
            break;
        ok = n > 0 && write(out, chunk, (size_t)n) == n;
    }
    int saved = errno;
    if (in >= 0)
        close(in);
    if (out >= 0 && close(out) != 0)
        ok = false;
    if (!ok) {
        fprintf(stderr, "itest: cannot copy %s to %s (%s); running it where it is\n", binary,
                g_copy, strerror(saved));
        unlink(g_copy);
        rmdir(g_copy_dir);
        g_copy_dir[0] = '\0';
        return binary;
    }
    return g_copy;
}

static void remove_copy(void)
{
    if (!g_copy_dir[0])
        return;
    unlink(g_copy);
    rmdir(g_copy_dir);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <path-to-logagent>\n", argv[0]);
        return 2;
    }
    g_binary = private_copy(argv[1]);
    if (argc > 2)
        test_filter(argv[2]);
    if (!claim_port_slot()) {
        fprintf(stderr, "%s: ports %d and %d are held: two runners are going here already, "
                        "and a third would share their ports\n",
                argv[0], PORT_SLOTS[0].claim, PORT_SLOTS[1].claim);
        return 2;
    }

    /* These cases are almost entirely waiting -- for an agent to come up, for
     * a batch timeout, for a file to settle -- so running them one at a time
     * is minutes of an idle machine. Each gets a process and a port range of
     * its own; the temporary directories were always separate.
     *
     * Well past the processor count on purpose: these processes sleep, they
     * do not compute, and the wall clock keeps falling until the longest
     * single case is all that is left.
     *
     * Not further past it than ITEST_JOBS_PER_CPU, though, and never more
     * than ITEST_JOBS_MAX: beyond that the machine is contended enough that
     * cases with real deadlines in them -- rotation, batch timeouts -- start
     * failing on timing rather than on behaviour, and a suite that is fast and
     * occasionally wrong is worse than one that is slower and right. The
     * processors are the ones there are to run on (test_cpus()), so a CI
     * runner with four gets fewer than a workstation. LOGAGENT_ITEST_JOBS
     * overrides it. */
    constexpr unsigned ITEST_JOBS_PER_CPU = 8;
    constexpr unsigned ITEST_JOBS_MAX     = 48;
    unsigned           jobs               = test_cpus() * ITEST_JOBS_PER_CPU;
    if (jobs > ITEST_JOBS_MAX)
        jobs = ITEST_JOBS_MAX;
    const char *jobs_env = getenv("LOGAGENT_ITEST_JOBS");
    if (jobs_env && *jobs_env)
        jobs = (unsigned)strtoul(jobs_env, nullptr, 10);
    test_set_jobs(jobs);
    test_set_child_init(seed_ports);

    if (g_slot_first == PORT_SLOTS[0].first)
        printf("integration\n");
    else
        printf("integration (ports from %d: another runner has %d up)\n", g_slot_first,
               PORT_SLOTS[0].first);
    test_run("tails new and existing pods", scenario_tails_new_and_existing_pods);
    test_run("start from beginning", scenario_start_from_beginning);
    test_run("stdout and stderr streams", scenario_stream_and_stderr);
    test_run("CRI partial reassembly", scenario_partial_reassembly);
    test_run("CRI partials keep their streams", scenario_partial_streams_interleaved);
    test_run("rotation", scenario_rotation);
    test_run("rotation late write", scenario_rotation_late_write);
    test_run("rotation without a final newline", scenario_rotation_without_a_final_newline);
    test_run("rotation ending inside a cut line", scenario_rotation_ending_inside_a_cut_line);
    test_run("restart drains a file rotated while down",
             scenario_restart_drains_a_file_rotated_while_down);
    test_run("restart reads a file rotated twice while down",
             scenario_restart_reads_a_file_rotated_twice_while_down);
    test_run("loki a large stream goes in pieces", scenario_loki_a_large_stream_goes_in_pieces);
    test_run("loki a container's earlier instance goes first",
             scenario_loki_a_containers_earlier_instance_goes_first);
    test_run("loki an earlier instance is delivered before the next is read",
             scenario_loki_an_earlier_instance_is_delivered_before_the_next_is_read);
    test_run("loki label set too long", scenario_loki_label_set_too_long);
    test_run("filter stops a live file", scenario_filter_stops_a_live_file);
    test_run("reload keeps borrowed config alive", scenario_reload_keeps_borrowed_config_alive);
    test_run("text parsed is not json parsed", scenario_text_parsed_is_not_json_parsed);
    test_run("shutdown keeps a half-written line",
             scenario_shutdown_keeps_a_half_written_line);
    test_run("backpressure does not recount", scenario_backpressure_does_not_recount);
    test_run("one read, many lines", scenario_one_read_many_lines);
    test_run("loki drops an unlabellable record", scenario_loki_unlabellable_record);
    test_run("loki batch closes at the push ceiling", scenario_loki_batch_closes_at_the_push_ceiling);
    test_run("loki push ceiling is configurable", scenario_loki_push_ceiling_is_configurable);
    test_run("loki re-cuts a push loki calls too large",
             scenario_loki_recuts_a_push_loki_calls_too_large);
    test_run("loki sends a record past the setting alone",
             scenario_loki_sends_a_record_past_the_setting_alone);
    test_run("loki halves a push a 413 does not size",
             scenario_loki_halves_a_push_a_413_does_not_size);
    test_run("loki ceiling climbs back after a 413", scenario_loki_ceiling_climbs_back_after_a_413);
    test_run("loki an answer with headers too long", scenario_loki_an_answer_with_headers_too_long);
    test_run("loki drops a record too large alone", scenario_loki_drops_a_record_too_large_alone);
    test_run("loki holds a 401", scenario_loki_holds_a_401);
    test_run("loki holds a redirect", scenario_loki_holds_a_redirect);
    test_run("loki structured metadata keys", scenario_loki_structured_metadata_keys);
    test_run("loki is sent no name without a letter or digit",
             scenario_loki_is_sent_no_name_without_a_letter_or_digit);
    test_run("loki a push called invalid is not sent for ever",
             scenario_loki_a_push_called_invalid_is_not_sent_for_ever);
    test_run("loki a failed attempt says what the server said",
             scenario_loki_a_failed_attempt_says_what_the_server_said);
    test_run("loki label value with a replacement character",
             scenario_loki_label_value_with_a_replacement_character);
    test_run("loki sink: a label field among lines that have none",
             scenario_loki_a_label_field_among_lines_that_have_none);
    test_run("stdout sink flush failure", scenario_stdout_sink_flush_failure);
    test_run("reload off flushes an open group", scenario_reload_off_flushes_an_open_group);
    test_run("truncation", scenario_truncation);
    test_run("truncated and regrown between reads", scenario_truncated_and_regrown_between_reads);
    test_run("unlinked file is drained", scenario_unlinked_file_is_drained);
    test_run("clean restart resumes exactly", scenario_clean_restart_resumes_exactly);
    test_run("crash restart loses nothing", scenario_crash_restart_loses_nothing);
    test_run("a restart inside a cut line", scenario_restart_inside_a_cut_line);
    test_run("crashes across rotations lose nothing",
             scenario_crashes_across_rotations_lose_nothing);
    test_run("lost tail is not replayed", scenario_lost_tail_is_not_replayed);
    test_run("truncated while down resumes at the end",
             scenario_truncated_while_down_resumes_at_the_end);
    test_run("a position without a birth is not vouched for",
             scenario_a_position_without_a_birth_is_not_vouched_for);
    test_run("unreadable positions are counted", scenario_unreadable_positions_are_counted);
    test_run("malformed lines still ship", scenario_malformed_lines_still_ship);
    test_run("binary and UTF-8 payloads", scenario_binary_and_utf8_payloads);
    test_run("overlong line is cut", scenario_overlong_line_is_cut);
    test_run("many containers at once", scenario_many_containers);

    test_run("config file drives routing", scenario_config_file_routes);
    test_run("input filters skip containers", scenario_input_filters);
    test_run("multiline joins a java trace", scenario_multiline_java);
    test_run("multiline flush timeout", scenario_multiline_flush_timeout);
    test_run("an idle agent sleeps", scenario_an_idle_agent_sleeps);
    test_run("a push keeps its room", scenario_a_push_keeps_its_room);
    test_run("multiline over CRI partials", scenario_multiline_over_cri_partials);
    test_run("JSON fields are lifted", scenario_json_lifting);
    test_run("JSON: an implausible time is not believed",
             scenario_json_an_implausible_time_is_not_believed);
    test_run("json lift_fields off", scenario_json_lift_fields_off);
    test_run("json custom keys", scenario_json_custom_keys);
    test_run("json field caps", scenario_json_field_caps);
    test_run("json invalid passes through", scenario_json_invalid_passes_through);
    test_run("unparseable lines still ship", scenario_unparseable_lines_still_ship);
    test_run("json severity spellings", scenario_json_severity_spellings);
    test_run("multiline indented", scenario_multiline_indented);
    test_run("multiline python", scenario_multiline_python);
    test_run("multiline go", scenario_multiline_go);
    test_run("multiline timestamp mode", scenario_multiline_timestamp_mode);
    test_run("multiline pattern mode", scenario_multiline_pattern_mode);
    test_run("multiline max_lines cuts", scenario_multiline_max_lines);
    test_run("rotation closes the last group", scenario_rotation_closes_the_last_group);
    test_run("multiline per-container rules", scenario_multiline_per_container_rules);
    test_run("redact masks a pair", scenario_redact_masks_a_pair);
    test_run("redact follows a reload", scenario_redact_follows_a_reload);
    test_run("redact masks a lifted field", scenario_redact_lifted_field);
    test_run("redact masks shapes in text", scenario_redact_shapes_in_text);
    test_run("redact per-workload opt-out", scenario_redact_per_workload_optout);
    test_run("redact masks a joined pem block", scenario_redact_pem_across_join);
    test_run("severity from a lifted status", scenario_severity_from_lifted_status);
    test_run("SIGHUP reload changes routing", scenario_reload_changes_routing);
    test_run("reload rejects a bad config", scenario_reload_rejects_bad_config);
    test_run("the sandbox is in force and the agent works in it", scenario_sandbox_in_force);
    test_run("without a directory it can write its positions in, the agent stops at once",
             scenario_no_directory_for_the_positions);
    test_run("does not tail its own output", scenario_does_not_tail_its_own_output);
    test_run("bad config refuses to start", scenario_bad_config_refuses_to_start);
    test_run("metadata filter defers files", scenario_metadata_filter_defers);
    test_run("config check accepts a good config",
             scenario_config_check_accepts_good_config);
    test_run("loki sink delivers", scenario_loki_delivers);
    test_run("loki sink resends at once when a kept connection was closed",
             scenario_loki_resends_at_once_when_a_kept_connection_was_closed);
    test_run("loki sink reaches a name past an address that refuses",
             scenario_loki_reaches_a_name_past_an_address_that_refuses);
    test_run("otlp sink delivers", scenario_otlp_delivers);
    test_run("otlp halves a request called too large",
             scenario_otlp_halves_a_request_called_too_large);
    test_run("otlp drops a record too large alone", scenario_otlp_drops_a_record_too_large_alone);
    test_run("otlp sends a record heavier than a batch",
             scenario_otlp_sends_a_record_heavier_than_a_batch);
    test_run("otlp ceiling climbs back after a 413",
             scenario_otlp_ceiling_climbs_back_after_a_413);
    test_run("otlp a stop does not acknowledge what waits",
             scenario_otlp_a_stop_does_not_acknowledge_what_waits);
    test_run("otlp what waited goes first", scenario_otlp_what_waited_goes_first);
    test_run("otlp sink groups by source", scenario_otlp_groups_by_source);
    test_run("otlp sink: each record names its own stream and file",
             scenario_otlp_each_record_names_its_own_stream_and_file);
    test_run("otlp sink repairs a bad byte wherever it stands",
             scenario_otlp_repairs_a_bad_byte_wherever_it_stands);
    test_run("otlp sink gzips", scenario_otlp_gzip);
    test_run("otlp sink lz4", scenario_otlp_lz4);
    test_run("otlp sink big group, gzip", scenario_otlp_big_group_gzip);
    test_run("otlp sink big group, lz4", scenario_otlp_big_group_lz4);
    test_run("otlp sink big group, none", scenario_otlp_big_group_none);
    test_run("sinks share one stream window", scenario_sinks_share_one_stream_window);
    test_run("otlp sink promotes trace ids", scenario_otlp_trace_ids);
    test_run("otlp sink body message", scenario_otlp_body_message);
    test_run("cloud logging lifts the structured-logging members",
             scenario_gcp_lifts_structured_logging_members);
    test_run("cloud logging application labels that sanitise alike",
             scenario_gcp_application_labels_that_sanitise_alike);
    test_run("cloud logging halves a request called too large",
             scenario_gcp_halves_a_request_called_too_large);
    test_run("cloud logging halves a request cut short", scenario_gcp_halves_a_request_cut_short);
    test_run("cloud logging drops an entry too large alone",
             scenario_gcp_drops_an_entry_too_large_alone);
    test_run("cloud logging ceiling climbs back after a 413",
             scenario_gcp_ceiling_climbs_back_after_a_413);
    test_run("cloud logging says a token too long", scenario_gcp_says_a_token_too_long);
    test_run("sink delay: loki", scenario_delay_loki);
    test_run("sink delay: loki in lanes", scenario_delay_lanes);
    test_run("sink delay: elasticsearch", scenario_delay_es);
    test_run("sink delay: otlp", scenario_delay_otlp);
    test_run("sink delay: cloud logging", scenario_delay_gcp);
    test_run("refusals said once a minute: elasticsearch", scenario_refusals_es);
    test_run("refusals said once a minute: otlp", scenario_refusals_otlp);
    test_run("refusals said once a minute: cloud logging", scenario_refusals_gcp);
    test_run("otlp sink partial success", scenario_otlp_partial_success);
    test_run("otlp sink status policy", scenario_otlp_status_policy);
    test_run("otlp sink holds a 401 with literal headers",
             scenario_otlp_holds_a_401_with_literal_headers);
    test_run("otlp sink holds a redirect", scenario_otlp_holds_a_redirect);
    test_run("otlp sink headers", scenario_otlp_headers);
    test_run("otlp sink header longer than a buffer", scenario_otlp_header_longer_than_a_buffer);
    test_run("es sink delivers", scenario_es_delivers);
    test_run("es sink gzips", scenario_es_gzip);
    test_run("es sink names ecs fields", scenario_es_ecs_fields);
    test_run("es sink resolves an index template", scenario_es_index_template);
    test_run("es sink promotes label_fields", scenario_es_label_fields);
    test_run("es sink retries only the rejected items",
                 scenario_es_retries_only_the_rejected);
    test_run("es documents carry their own id", scenario_es_documents_carry_their_own_id);
    test_run("es document ids can be turned off", scenario_es_document_ids_can_be_turned_off);
    test_run("es holds a document refused by a fault",
             scenario_es_holds_a_document_refused_by_a_fault);
    test_run("es a forbidden index does not hold the others",
             scenario_es_a_forbidden_index_does_not_hold_the_others);
    test_run("es a forbidden index does not hold the other lanes",
             scenario_es_a_forbidden_index_does_not_hold_the_other_lanes);
    test_run("es a forbidden index seen first does not hold the others",
             scenario_es_a_forbidden_index_seen_first_does_not_hold_the_others);
    test_run("es halves a request called too large",
             scenario_es_halves_a_request_called_too_large);
    test_run("es ceiling climbs back after a 413", scenario_es_ceiling_climbs_back_after_a_413);
    test_run("es drops a document too large alone",
             scenario_es_drops_a_document_too_large_alone);
    test_run("es cuts a document past its limit, gzip",
             scenario_es_cuts_a_document_past_its_limit_gzip);
    test_run("es cuts a document past its limit, none",
             scenario_es_cuts_a_document_past_its_limit_none);
    test_run("es counts a cut document once", scenario_es_counts_a_cut_document_once);
    test_run("es gzips a large request", scenario_es_gzips_a_large_request);
    test_run("es sink drops a rejected document", scenario_es_drops_a_rejected_document);
    test_run("es sink retries a 5xx", scenario_es_retries_5xx);
    test_run("es sink holds a redirect", scenario_es_holds_a_redirect);
    test_run("es sink upload outlasts the timeout", scenario_es_upload_outlasts_the_timeout);
    test_run("elasticsearch: a half-sent request's connection is not reused",
             scenario_es_half_sent_request_is_not_reused);
    test_run("es sink names an unreadable response", scenario_es_names_an_unreadable_response);
    test_run("es sink drops a 4xx", scenario_es_drops_4xx);
    test_run("es sink sends basic auth", scenario_es_basic_auth);
    test_run("es sink sends an api key", scenario_es_api_key);
    test_run("es api key is one line", scenario_es_api_key_is_one_line);
    test_run("es sink does not settle on an unreadable response",
                 scenario_es_unreadable_response_is_not_a_verdict);
    test_run("es sink retries a connection refused", scenario_es_connection_refused);
    test_run("es sink survives a connection reset", scenario_es_connection_reset);
    test_run("es sink request timeout is enforced", scenario_es_request_timeout);
    test_run("es sink retries an unresolvable host", scenario_es_unresolvable_host);
    test_run("es sink survives elasticsearch restarting", scenario_es_server_restarts);
    test_run("es sink backpressure holds and recovers", scenario_es_backpressure);
    test_run("es sink restart during an outage loses nothing",
             scenario_es_restart_during_an_outage);
    test_run("an elasticsearch outage does not stall another sink",
             scenario_es_outage_does_not_stall_another_sink);
    test_run("es sink re-reads a rotated credential", scenario_es_credential_is_reread);
    test_run("es sink keeps a credential it cannot re-read",
             scenario_es_credential_survives_an_unreadable_file);
    test_run("es sink respects an early rejection", scenario_es_early_rejection);
    test_run("es sink escapes hostile bytes", scenario_es_hostile_bytes);
    test_run("es sink builds its request path", scenario_es_request_path);
    test_run("es sink names an absent placeholder", scenario_es_index_placeholder_is_unknown);
    test_run("es sink records what it had to do", scenario_es_record_flags);
    test_run("es sink writes no name twice", scenario_es_duplicate_keys);
    test_run("phase accounting adds up", scenario_phase_accounting);
    test_run("es sink maps an access log to ecs http fields", scenario_es_http_request);
    test_run("es sink does not invent an http request", scenario_es_http_request_not_invented);
    test_run("es sink checks a client address before calling it an ip",
             scenario_es_client_address);
    test_run("loki retries a 5xx", scenario_loki_retries_5xx);
    test_run("loki survives an interim response", scenario_loki_interim_response);
    test_run("loki respects an early rejection", scenario_loki_early_rejection);
    test_run("loki drops a 4xx", scenario_loki_drops_4xx);
    test_run("loki says what a refusal means", scenario_loki_says_what_a_refusal_means);
    test_run("a deleted file past the budget is let go",
             scenario_a_deleted_file_past_the_budget_is_let_go);
    test_run("loki backpressure holds and recovers", scenario_loki_backpressure);
    test_run("loki flushes when reading stalls", scenario_loki_flushes_when_stalled);
    test_run("route with no match drops", scenario_route_no_match_drops);
    test_run("route fans out to two sinks", scenario_route_fans_out);
    test_run("route by stream", scenario_route_by_stream);
    test_run("route by severity", scenario_route_by_severity);
    test_run("route first match wins", scenario_route_first_match_wins);
    test_run("loki request timeout is enforced", scenario_loki_request_timeout);
    test_run("loki survives a connection reset", scenario_loki_connection_reset);
    test_run("one stalled sink does not stall another", scenario_one_sink_stalled_other_flows);
    test_run("read_chunk smaller than a line", scenario_read_chunk_smaller_than_a_line);
    test_run("max_open_files is a ceiling", scenario_max_open_files);
    test_run("start at end holds for files opened later",
             scenario_start_at_end_holds_for_files_opened_later);
    test_run("max_record_bytes bounds a join", scenario_max_record_bytes);
    test_run("collect_self on", scenario_collect_self_on);
    test_run("collect_self off skips by identity", scenario_collect_self_off);
    test_run("file sink inside the tree is skipped", scenario_file_sink_inside_the_tree);
    test_run("foreign paths are ignored", scenario_ignores_foreign_paths);
    test_run("checkpoint is written periodically", scenario_checkpoint_written_periodically);
    test_run("corrupt positions file is survivable", scenario_corrupt_positions_file);
    test_run("checkpoint waits for acknowledgement",
             scenario_checkpoint_waits_for_acknowledgement);
    test_run("health endpoints answer", scenario_health_endpoints);
    test_run("a dribbling peer does not hold its slot",
             scenario_a_dribbling_peer_does_not_hold_its_slot);
    test_run("reload refuses a new sink", scenario_reload_refuses_a_new_sink);
    test_run("reload refuses a sink setting change", scenario_reload_refuses_a_sink_setting);
    test_run("reload changes parsing in place", scenario_reload_changes_parsing);
    test_run("command-line overrides survive a reload", scenario_overrides_survive_a_reload);
    test_run("reload refuses a restart-only setting",
             scenario_reload_refuses_restart_only_setting);
    test_run("reload on a configmap swap", scenario_reload_on_configmap_swap);
    test_run("shutdown drains a network sink", scenario_shutdown_drains_a_network_sink);
    test_run("SIGINT stops cleanly", scenario_sigint_stops_cleanly);
    test_run("cri keeps file order", scenario_cri_unordered_timestamps);
    test_run("cri unknown tag", scenario_cri_unknown_tag);
    test_run("k8s app label reaches records", scenario_k8s_app_label_on_records);
    test_run("k8s routing on a pod label", scenario_k8s_routing_on_a_label);
    test_run("k8s watch updates the label", scenario_k8s_watch_updates_the_label);
    test_run("k8s: a deleted pod keeps its routes", scenario_k8s_a_deleted_pod_keeps_its_routes);
    test_run("k8s: ended pods leave room for live ones",
             scenario_k8s_ended_pods_leave_room_for_live_ones);
    test_run("cp: ended pods leave room for live ones",
             scenario_cp_ended_pods_leave_room_for_live_ones);
    test_run("k8s: a pod deleted across a crash keeps its labels",
             scenario_k8s_a_pod_deleted_across_a_crash_keeps_its_labels);
    test_run("k8s unavailable degrades gracefully", scenario_k8s_unavailable_degrades);
    test_run("k8s re-establishes the watch", scenario_k8s_rewatches);
    test_run("k8s backs off a refused watch", scenario_k8s_refused_watch_backs_off);
    test_run("k8s: a watch refused as expired relists with a backoff",
             scenario_k8s_a_watch_refused_as_expired_relists_with_a_backoff);
    test_run("k8s: a watch that expires at once relists with a backoff",
             scenario_k8s_a_watch_that_expires_at_once_relists_with_a_backoff);
    test_run("k8s: a failed resync keeps the watch", scenario_k8s_a_failed_resync_keeps_the_watch);
    test_run("cp: lists fat pods in smaller pages", scenario_cp_lists_fat_pods_in_smaller_pages);
    test_run("cp: a resync failing part way resumes the watch where it was",
             scenario_cp_a_resync_failing_part_way_resumes_the_watch_where_it_was);
    test_run("cp: reads the first line of its token", scenario_cp_reads_the_first_line_of_its_token);
    test_run("k8s: lists a node of fat pods in pages", scenario_k8s_lists_a_node_of_fat_pods_in_pages);
    test_run("k8s custom app label", scenario_k8s_custom_app_label);
    test_run("k8s app label fallbacks", scenario_k8s_app_label_fallback);
    test_run("k8s app label first wins", scenario_k8s_app_label_first_wins);
    test_run("k8s static pod identity", scenario_k8s_static_pod);
    test_run("unrouted container is not read", scenario_unrouted_container_is_not_read);
    test_run("partial drop still reads", scenario_partial_drop_still_reads);
    test_run("unrouted respects record scope", scenario_unrouted_respects_record_scope);
    test_run("unrouted container comes back", scenario_unrouted_container_comes_back);
    test_run("unrouted container survives a restart", scenario_unrouted_container_survives_a_restart);
    test_run("retired container survives a kill", scenario_retired_container_survives_a_kill);
    test_run("partial drop keeps its position", scenario_partial_drop_keeps_its_position);
    test_run("sinks none is not read", scenario_sinks_none_is_not_read);
    test_run("control plane end to end", scenario_control_plane_end_to_end);
    test_run("override from the configmap", scenario_override_from_the_configmap);
    test_run("route by message", scenario_route_by_message);
    test_run("override saved through the page", scenario_override_saved_through_the_page);
    test_run("override save patches the configmap", scenario_override_save_patches_the_configmap);
    test_run("override refuses a catch-all", scenario_override_refuses_a_catchall);
    test_run("override save waits for the store's read",
             scenario_override_save_waits_for_the_stores_read);
    test_run("override save names the version it edited",
             scenario_override_save_names_the_version_it_edited);
    test_run("override save survives a deleted configmap",
             scenario_override_save_survives_a_deleted_configmap);
    test_run("ui refuses an endless header block", scenario_ui_refuses_an_endless_header_block);
    test_run("listener frames mixed line endings", scenario_listener_frames_mixed_line_endings);
    test_run("override conflict is reported", scenario_override_conflict_is_reported);
    test_run("override write with an unreadable echo is not a save",
             scenario_override_write_with_an_unreadable_echo_is_not_a_save);
    test_run("agent remembers overrides across a restart",
             scenario_agent_remembers_overrides_across_a_restart);
    test_run("agent recalls overrides remembered without a version",
             scenario_agent_recalls_overrides_remembered_without_a_version);
    test_run("agent keeps rules it can still run", scenario_agent_keeps_rules_it_can_still_run);
    test_run("override can be cleared", scenario_override_can_be_cleared);
    test_run("override refuses a bad content-length", scenario_override_refuses_a_bad_length);
    test_run("override priority places the rule", scenario_override_priority_places_the_rule);
    test_run("override expression", scenario_override_expression);
    test_run("page reports the fleet", scenario_page_reports_the_fleet);
    test_run("k8s staleness is visible", scenario_k8s_staleness_is_visible);
    test_run("cp restarts when stale", scenario_cp_restarts_when_stale);
    test_run("cp list paginates", scenario_cp_list_paginates);
    test_run("cp a failed page does not inflate the next list",
             scenario_cp_a_failed_page_does_not_inflate_the_next_list);
    test_run("ui state describes the rules", scenario_cp_ui_state_describes_the_rules);
    test_run("ui answers only to its own hosts", scenario_cp_ui_answers_only_to_its_own_hosts);
    test_run("ui answers to the hosts listed", scenario_cp_ui_answers_to_the_hosts_listed);
    test_run("ui validate verdicts", scenario_cp_ui_validate_verdicts);
    test_run("ui explains a pod", scenario_cp_ui_explains_a_pod);
    test_run("control plane survives SIGHUP", scenario_cp_survives_sighup);
    test_run("logconfig crd absent", scenario_logconfig_crd_absent);
    test_run("cp: a refused logconfig list keeps what is held",
             scenario_cp_a_refused_logconfig_list_keeps_what_is_held);
    test_run("cp: a refused first logconfig list is asked again",
             scenario_cp_a_refused_first_logconfig_list_is_asked_again);
    test_run("cp: a logconfig 404 is believed when it persists",
             scenario_cp_a_logconfig_404_is_believed_when_it_persists);
    test_run("logconfig compiles and writes status", scenario_logconfig_compiles_and_writes_status);
    test_run("logconfig routes by label", scenario_logconfig_routes_by_label);
    test_run("cp: an older document does not roll an agent back",
             scenario_cp_an_older_document_does_not_roll_an_agent_back);
    test_run("cp a restart onto a replica behind keeps its rules",
             scenario_cp_a_restart_onto_a_replica_behind_keeps_its_rules);
    test_run("ui override beats a logconfig rule", scenario_ui_override_beats_logconfig);
    test_run("agent remembers the logconfig document",
             scenario_agent_remembers_logconfig_across_a_restart);
    test_run("logconfig naming an unknown sink is left out alone",
             scenario_logconfig_unknown_sink_left_out);
    test_run("logconfig cleared reverts routing", scenario_logconfig_cleared_reverts);
    test_run("logconfig collect off stops reading", scenario_logconfig_collect_off_stops_reading);
    test_run("logconfig collect on re-includes", scenario_logconfig_collect_on_reincludes);
    test_run("logconfig collect defers on labels", scenario_logconfig_collect_defers_on_labels);
    test_run("logconfig collect on still waits for its rules",
             scenario_logconfig_collect_on_still_waits_for_its_rules);
    test_run("logconfig multiline by label", scenario_logconfig_multiline_by_label);
    test_run("logconfig text by match", scenario_logconfig_text_by_match);
    test_run("logconfig auto detects formats", scenario_logconfig_auto_detects_formats);
    test_run("auto locks streams apart", scenario_auto_locks_streams_apart);
    test_run("auto joins node stacks", scenario_auto_joins_node_stacks);
    test_run("auto re-detects a changed voice", scenario_auto_re_detects_a_changed_voice);
    test_run("prose between voices changes nothing",
             scenario_prose_between_voices_changes_nothing);
    test_run("sidecar banner does not capture the file",
             scenario_sidecar_banner_does_not_capture_the_file);
    test_run("go panic is one fatal record", scenario_go_panic_is_one_fatal_record);
    test_run("control plane client staleness counts from startup",
             scenario_cp_client_staleness_counts_from_startup);
    test_run("control plane document larger than the buffer",
             scenario_cp_document_larger_than_the_buffer);
    test_run("cp document longer than an agent reads",
             scenario_cp_document_longer_than_an_agent_reads);
    test_run("control plane snapshot larger than the buffer",
             scenario_cp_snapshot_larger_than_the_buffer);
    test_run("control plane client counts a stream without a snapshot",
             scenario_cp_client_counts_a_stream_without_a_snapshot);
    test_run("metadata arrival wakes deferred files",
             scenario_metadata_arrival_wakes_deferred_files);
    test_run("deferred file that shrank starts over",
             scenario_deferred_file_that_shrank_starts_over);
    test_run("k8s workload dimensions", scenario_k8s_workload_dimensions);
    test_run("route istio by response code", scenario_route_istio_by_response_code);
    test_run("route istio from a text access log",
             scenario_route_istio_text_access_log);
    test_run("route istio ingress exception",
             scenario_route_istio_ingress_exception);
    test_run("route by a lifted field", scenario_route_by_field_value);
    test_run("route by expression", scenario_route_by_expression);
    test_run("filter by expression defers", scenario_filter_by_expression_defers);
    test_run("filter by expression admits", scenario_filter_by_expression_admits);
    test_run("filter refuses record scope", scenario_filter_refuses_record_scope);
    test_run("negated field includes absent", scenario_negated_field_includes_absent);
    test_run("route on annotation never waits", scenario_route_on_annotation_never_waits);
    test_run("priority in a reload", scenario_priority_in_a_reload);
    test_run("deferred then unroutable", scenario_deferred_then_unroutable);
    test_run("deferred while an annotation could route it",
             scenario_deferred_while_an_annotation_could_route_it);
    test_run("live file becomes unroutable", scenario_live_file_becomes_unroutable);
    test_run("filtered and unrouted counted apart",
             scenario_filtered_and_unroutable_are_counted_apart);
    test_run("text rule selected by match", scenario_text_rule_selected_by_match);
    test_run("multiline rule refuses metadata", scenario_multiline_rule_refuses_metadata);
    test_run("route by label", scenario_route_by_label);
    test_run("full table fans correctly", scenario_full_table_fans_correctly);
    test_run("pod annotation overrides sinks", scenario_pod_annotation_overrides_sinks);
    test_run("pod annotation typo routes by the table",
             scenario_pod_annotation_typo_routes_by_the_table);
    test_run("pod annotation beats a drop rule", scenario_pod_annotation_beats_a_drop_rule);
    test_run("pod annotation none drops", scenario_pod_annotation_none_drops);
    test_run("reload disables pod annotation", scenario_reload_disables_pod_annotation);
    test_run("cloud logging delivers", scenario_gcp_delivers);
    test_run("cloud logging partial success counts refusals",
             scenario_gcp_partial_success_counts_refusals);
    test_run("gcp partial success under a 400", scenario_gcp_partial_success_under_a_400);
    test_run("cloud logging lifts json and maps severity", scenario_gcp_json_and_severity);
    test_run("cloud logging maps an access log to httpRequest", scenario_gcp_http_request);
    test_run("cloud logging does not invent an httpRequest",
             scenario_gcp_http_request_not_invented);
    test_run("cloud logging indexes label_fields", scenario_gcp_label_fields);
    test_run("cloud logging severity vocabulary", scenario_gcp_severity_vocabulary);
    test_run("cloud logging records what it had to do", scenario_gcp_record_markers);
    test_run("cloud logging cuts an oversized entry to fit",
             scenario_gcp_cuts_an_oversized_entry_to_fit);
    test_run("cloud logging leaves out a field too large to send",
             scenario_gcp_leaves_out_a_field_too_large_to_send);
    test_run("cloud logging drops what cannot be made to fit",
             scenario_gcp_drops_what_cannot_be_made_to_fit);
    test_run("cloud logging partial success under a 403",
             scenario_gcp_partial_success_under_a_403);
    test_run("cloud logging retries a 409 and a 499", scenario_gcp_retries_a_409_and_a_499);
    test_run("cloud logging counts a long list of refusals",
             scenario_gcp_counts_a_long_list_of_refusals);
    test_run("cloud logging settles an answer too long to read",
             scenario_gcp_settles_an_answer_too_long_to_read);
    test_run("loki settles an answer too long to read",
             scenario_loki_settles_an_answer_too_long_to_read);
    test_run("es sink settles a refusal too long to read",
             scenario_es_settles_a_refusal_too_long_to_read);
    test_run("otlp settles an answer too long to read",
             scenario_otlp_settles_an_answer_too_long_to_read);
    test_run("loki settles an answer cut short", scenario_loki_settles_an_answer_cut_short);
    test_run("otlp settles an answer cut short", scenario_otlp_settles_an_answer_cut_short);
#if LOGAGENT_HAVE_H2
    test_run("otlp over grpc takes an answer given early",
             scenario_otlp_grpc_takes_an_answer_given_early);
#endif
    test_run("es sink settles a refusal cut short", scenario_es_settles_a_refusal_cut_short);
    test_run("cloud logging writes its numbers digit for digit",
             scenario_gcp_writes_its_numbers_digit_for_digit);
    test_run("cloud logging says once what its entries share",
             scenario_gcp_says_once_what_entries_share);
    test_run("cloud logging: one container fills a batch",
             scenario_gcp_one_container_fills_a_batch);
    test_run("several batches in flight", scenario_several_batches_in_flight);
    test_run("batches in flight is a ceiling", scenario_batches_in_flight_is_a_ceiling);
    test_run("a batch larger than the destination takes",
             scenario_batch_larger_than_the_destination_takes);
    test_run("no batch warning for a stdout sink", scenario_no_batch_warning_for_stdout);
    test_run("descriptors are asked for", scenario_descriptors_are_asked_for);
    test_run("silent connections do not keep a probe out",
             scenario_silent_connections_do_not_keep_a_probe_out);
    test_run("lanes opened after a reload", scenario_lanes_opened_after_a_reload);
    test_run("batches in flight past what a file may have in flight",
             scenario_batches_in_flight_past_the_allowance);
    test_run("an outage behind several batches in flight",
             scenario_an_outage_behind_several_batches);
    test_run("a stop drains every lane", scenario_a_stop_drains_every_lane);
    test_run("killed with several batches in flight", scenario_killed_with_batches_in_flight);
    test_run("loki: an outage behind several batches in flight",
             scenario_loki_outage_behind_lanes);
    test_run("elasticsearch: an outage behind several batches in flight",
             scenario_es_outage_behind_lanes);
    test_run("otlp: an outage behind several batches in flight",
             scenario_otlp_outage_behind_lanes);
    test_run("loki: several batches in flight", scenario_loki_several_batches_in_flight);
    test_run("cloud logging size limit counts what the request says",
             scenario_gcp_size_limit_counts_what_the_request_says);
    test_run("a quiet file is read again", scenario_a_quiet_file_is_read_again);
    test_run("interleaved files are counted apart", scenario_interleaved_files_are_counted_apart);
    test_run("steady writing is read at intervals", scenario_steady_writing_is_read_at_intervals);
    test_run("steady writing does not wake the agent",
             scenario_steady_writing_does_not_wake_the_agent);
    test_run("a quiet sink returns its batch buffers",
             scenario_a_quiet_sink_returns_its_batch_buffers);
    test_run("metrics page says how long it is", scenario_metrics_page_says_how_long_it_is);
    test_run("cloud logging insertId survives a restart",
             scenario_gcp_insert_id_survives_a_restart);
    test_run("cloud logging label_fields absent and empty",
             scenario_gcp_label_fields_absent_and_empty);
    test_run("cloud logging escapes hostile bytes", scenario_gcp_escapes_hostile_bytes);
    test_run("cloud logging timestamps across seconds", scenario_gcp_timestamps_across_seconds);
    test_run("cloud logging sends numbers as numbers",
             scenario_gcp_numeric_payload_fields);
    test_run("cloud logging duplicate payload keys", scenario_gcp_duplicate_payload_keys);
    test_run("cloud logging payload keys that sanitise alike",
             scenario_gcp_payload_keys_that_sanitise_alike);
    test_run("cloud logging lift_nulls", scenario_gcp_lift_nulls);
    test_run("cloud logging labels stay strings", scenario_gcp_labels_stay_strings);
    test_run("cloud logging waits for credentials", scenario_gcp_waits_for_credentials);
    test_run("cloud logging refreshes its token", scenario_gcp_refreshes_token);
    test_run("cloud logging retries a 5xx", scenario_gcp_retries_5xx);
    test_run("cloud logging says why it retries", scenario_gcp_says_why_it_retries);
    test_run("cloud logging holds a redirect", scenario_gcp_holds_a_redirect);
    test_run("cloud logging drops a 4xx", scenario_gcp_drops_4xx);
    test_run("cloud logging retries a 401", scenario_gcp_retries_401);
    test_run("cloud logging config overrides metadata", scenario_gcp_config_overrides_metadata);
#if LOGAGENT_HAVE_H2
    test_run("otlp over grpc gzipped", scenario_otlp_grpc_gzip);
    test_run("otlp over grpc plain", scenario_otlp_grpc_plain);
    test_run("otlp over grpc headers", scenario_otlp_grpc_headers);
    test_run("otlp over grpc status policy", scenario_otlp_grpc_status_policy);
    test_run("otlp over grpc counts a partial success", scenario_otlp_grpc_partial_success);
    test_run("otlp over grpc: pings are not an answer", scenario_otlp_grpc_pings_are_not_an_answer);
    test_run("otlp over grpc holds a batch that got no status",
             scenario_otlp_grpc_holds_a_batch_that_got_no_status);
    test_run("otlp over grpc holds unauthenticated with literal headers",
             scenario_otlp_grpc_holds_unauthenticated_with_literal_headers);
    test_run("cloud logging over grpc delivers", scenario_grpc_gcp_delivers);
    test_run("cloud logging over grpc behind lanes", scenario_grpc_gcp_behind_lanes);
    test_run("cloud logging over grpc says once what its entries share",
             scenario_grpc_gcp_says_once_what_entries_share);
    test_run("cloud logging over grpc severity", scenario_grpc_gcp_severity);
    test_run("cloud logging over grpc numbers", scenario_grpc_gcp_numbers);
    test_run("cloud logging over grpc httpRequest", scenario_grpc_gcp_http_request);
    test_run("cloud logging over grpc label_fields", scenario_grpc_gcp_label_fields);
    test_run("cloud logging over grpc records what it had to do",
             scenario_grpc_gcp_record_markers);
    test_run("cloud logging over grpc hostile bytes", scenario_grpc_gcp_hostile_bytes);
    test_run("cloud logging over grpc lifts the structured-logging members",
             scenario_gcp_grpc_lifts_structured_logging_members);
    test_run("cloud logging over grpc partial success", scenario_grpc_gcp_partial_success);
    test_run("cloud logging over grpc halves a request called too large",
             scenario_grpc_gcp_halves_a_request_called_too_large);
    test_run("cloud logging over grpc drops an entry too large alone",
             scenario_grpc_gcp_drops_an_entry_too_large_alone);
    test_run("cloud logging over grpc says a token too long",
             scenario_grpc_gcp_says_a_token_too_long);
    test_run("cloud logging over grpc refreshes the token", scenario_grpc_gcp_refreshes_token);
    test_run("cloud logging over grpc drops and retries", scenario_grpc_gcp_drops_and_retries);
    test_run("cloud logging over grpc cuts a line at the limit",
             scenario_gcp_grpc_cuts_a_line_at_the_limit);
    test_run("cloud logging over grpc holds what was cut short",
             scenario_grpc_gcp_holds_what_was_cut_short);
    test_run("cloud logging over grpc counts a long list of refusals",
             scenario_grpc_gcp_counts_a_long_list_of_refusals);
    test_run("cloud logging over grpc reads refusals longer than a header field",
             scenario_grpc_gcp_reads_refusals_longer_than_a_header_field);
    test_run("cloud logging over grpc says when headers are too long to read",
             scenario_grpc_gcp_says_when_headers_are_too_long_to_read);
    test_run("transport comparison", scenario_transport_comparison);
    test_run("grpc round trip", scenario_grpc_round_trip);
    test_run("grpc status with details", scenario_grpc_status_with_details);
    test_run("grpc trailers only", scenario_grpc_trailers_only);
    test_run("grpc http status is translated", scenario_grpc_http_status_is_translated);
    test_run("grpc reset is not a verdict", scenario_grpc_reset_is_not_a_verdict);
    test_run("grpc RetryInfo is a delay", scenario_grpc_retry_info_is_a_delay);
    test_run("grpc pushback is capped", scenario_grpc_pushback_is_capped);
    test_run("grpc refused stream is survived", scenario_grpc_refused_stream_is_survived);
    test_run("grpc times out", scenario_grpc_times_out);
    test_run("grpc large body", scenario_grpc_large_body);
    test_run("grpc verdict survives a crowded header block",
             scenario_grpc_verdict_survives_a_crowded_header_block);
    test_run("grpc reuses the connection", scenario_grpc_reuses_the_connection);
#endif

    int rc = test_report();
    remove_copy();
    return rc;
}
