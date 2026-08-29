#include "test.h"

#include <errno.h>
#include <time.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

unsigned test_checks;
unsigned test_failures;

static const char *g_case = "(none)";
static unsigned    g_case_failures;

void test_failf(const char *file, int line, const char *fmt, ...)
{
    test_failures++;
    g_case_failures++;

    const char *base = strrchr(file, '/');
    fprintf(stderr, "  FAIL %s (%s:%d): ", g_case, base ? base + 1 : file, line);

    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

static const char *g_filter;

void test_filter(const char *substring)
{
    g_filter = substring;
}

/* ------------------------------------------------------------ parallel --
 *
 * The integration cases spend almost all of their time waiting: for an agent
 * to come up, for a file to be written, for a batch timeout to expire. Run one
 * after another that is minutes of a machine doing nothing, so each case is
 * run in a child of its own and several are in flight at once.
 *
 * Output stays in submission order regardless of which child finishes first: a
 * child writes to a file, and the parent prints those files in the order the
 * cases were submitted. A test suite whose output order depends on scheduling
 * is a test suite nobody can diff.
 *
 * Unit cases are cheap and share no external state worth isolating, so they
 * stay in-process: the default is one job.
 */
#define TEST_MAX_JOBS 256

static unsigned g_jobs = 1;
static void (*g_child_init)(unsigned index);
static unsigned g_case_index;

typedef struct {
    pid_t pid;
    char  path[64];
    int   status;
    bool  reaped;
} pending;

static pending  g_pending[TEST_MAX_JOBS];
static unsigned g_pending_count;

void test_set_jobs(unsigned jobs)
{
    g_jobs = jobs < 1 ? 1 : (jobs > TEST_MAX_JOBS ? TEST_MAX_JOBS : jobs);
}

void test_set_child_init(void (*fn)(unsigned index))
{
    g_child_init = fn;
}

/* Waits for whichever child finishes next and marks its slot. Reaping in
 * completion order rather than in submission order is what keeps one slow case
 * from idling the whole pool behind it; the *printing* stays in order, which
 * is the part anybody reading the output cares about. */
static bool reap_one(void)
{
    int   status = 0;
    pid_t pid    = waitpid(-1, &status, 0);
    if (pid <= 0)
        return false;

    for (unsigned i = 0; i < g_pending_count; i++) {
        if (g_pending[i].pid == pid) {
            g_pending[i].status = status;
            g_pending[i].reaped = true;
            return true;
        }
    }
    return true; /* somebody else's child; keep waiting for ours */
}

/* Prints one finished child's output and folds its counters into ours. The
 * counts arrive as a trailing line the child writes and the parent strips. */
static void collect(pending *p)
{
    while (!p->reaped) {
        if (!reap_one())
            break;
    }
    int status = p->status;

    FILE *f = fopen(p->path, "r");
    if (f) {
        char line[4096];
        while (fgets(line, sizeof(line), f)) {
            unsigned checks = 0, failures = 0;
            if (sscanf(line, "#counts %u %u", &checks, &failures) == 2) {
                test_checks += checks;
                test_failures += failures;
                continue;
            }
            fputs(line, stdout);
        }
        fclose(f);
    }
    unlink(p->path);

    /* A child that died without reporting still counts as a failure, or a
     * crashing case would pass by saying nothing. */
    if (!WIFEXITED(status) || WEXITSTATUS(status) > 1) {
        printf("  FAIL (the case died: signal %d, exit %d)\n",
               WIFSIGNALED(status) ? WTERMSIG(status) : 0,
               WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        test_failures++;
    }
}

/* Milliseconds, for the "ok" line. A case that takes seconds is worth seeing
 * without anybody having to go looking for it: the slow ones are where a suite
 * that used to run in a minute came from. */
static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static void run_inline(const char *name, void (*fn)(void))
{
    g_case          = name;
    g_case_failures = 0;

    uint64_t started = now_ms();
    fn();
    uint64_t took = now_ms() - started;

    if (g_case_failures == 0) {
        if (took >= 100)
            printf("  ok   %s (%llums)\n", name, (unsigned long long)took);
        else
            printf("  ok   %s\n", name);
    }
    g_case = "(none)";
}

void test_run(const char *name, void (*fn)(void))
{
    /* With ninety-odd scenarios, running the one that is failing beats reading
     * past the ninety that are not. */
    if (g_filter && !strstr(name, g_filter))
        return;

    unsigned index = g_case_index++;

    if (g_jobs <= 1) {
        run_inline(name, fn);
        return;
    }

    /* At capacity: wait for *a* child to finish, then print from the head for
     * as long as the head is one of the finished ones. A slow case delays its
     * own output and nothing else. */
    if (g_pending_count == g_jobs) {
        reap_one();
        while (g_pending_count > 0 && g_pending[0].reaped) {
            collect(&g_pending[0]);
            memmove(&g_pending[0], &g_pending[1], (g_pending_count - 1) * sizeof(g_pending[0]));
            g_pending_count--;
        }
        /* Still full: the oldest is genuinely still running, so wait for it. */
        if (g_pending_count == g_jobs) {
            collect(&g_pending[0]);
            memmove(&g_pending[0], &g_pending[1], (g_pending_count - 1) * sizeof(g_pending[0]));
            g_pending_count--;
        }
    }

    pending *slot = &g_pending[g_pending_count];
    slot->reaped  = false;
    slot->status  = 0;
    snprintf(slot->path, sizeof(slot->path), "/tmp/logagent-case-%d-%u", (int)getpid(), index);

    /* Empty the parent's stdio buffer first. A child inherits it, and the
     * freopen below flushes it -- into the child's own output file, once per
     * child, which is how every finished case ends up printed again by
     * whoever forks next. */
    fflush(NULL);

    pid_t pid = fork();
    if (pid < 0) {
        run_inline(name, fn); /* no children available: still run the case */
        return;
    }
    if (pid == 0) {
        /* Everything the case prints goes to its own file, stderr included, so
         * that a failure message stays next to the case that produced it. */
        FILE *out = freopen(slot->path, "w", stdout);
        if (out)
            dup2(fileno(stdout), fileno(stderr));
        setvbuf(stdout, NULL, _IOLBF, 0);

        test_checks   = 0;
        test_failures = 0;
        if (g_child_init)
            g_child_init(index);

        run_inline(name, fn);

        printf("#counts %u %u\n", test_checks, test_failures);
        fflush(NULL);
        /* _exit, never exit: the child must not run atexit handlers that
         * belong to the parent's view of the world. */
        _exit(test_failures ? 1 : 0);
    }

    slot->pid = pid;
    g_pending_count++;
}

int test_report(void)
{
    while (g_pending_count > 0) {
        collect(&g_pending[0]);
        memmove(&g_pending[0], &g_pending[1], (g_pending_count - 1) * sizeof(g_pending[0]));
        g_pending_count--;
    }

    printf("\n%u checks, %u failures\n", test_checks, test_failures);
    return test_failures == 0 ? 0 : 1;
}

/* -------------------------------------------------------- snappy ref --
 *
 * An independent decompressor, written from the format description rather
 * than from src/snappy.c. That independence is the point in test_snappy.c,
 * where a round trip through a decoder derived from the encoder would agree
 * with it about any shared misunderstanding. Loki's own Go decoder is the
 * other half of that check and runs in the integration pass.
 *
 * It lives here rather than in either suite because both link this file: the
 * integration scenarios need it too, since a Loki push is snappy over the
 * wire and there is no reading what was sent without undoing that first. */

static bool copy_back(buf *out, size_t off, size_t len)
{
    if (off == 0 || off > out->len)
        return false;
    /* One byte at a time on purpose: offsets smaller than the length are
     * legal and mean the output repeats what it just produced. */
    for (size_t i = 0; i < len; i++)
        if (buf_putc(out, out->p[out->len - off]) != 0)
            return false;
    return true;
}

bool snappy_ref_uncompress(const char *in, size_t n, buf *out)
{
    size_t   ip    = 0;
    uint64_t ulen  = 0;
    unsigned shift = 0;

    for (;;) {
        if (ip >= n || shift > 56)
            return false;
        unsigned char c = (unsigned char)in[ip++];
        ulen |= (uint64_t)(c & 0x7f) << shift;
        if (!(c & 0x80))
            break;
        shift += 7;
    }

    while (ip < n) {
        unsigned char tag = (unsigned char)in[ip++];
        size_t        len, off;

        switch (tag & 0x03) {
        case 0: /* literal */
            len = tag >> 2;
            if (len >= 60) {
                size_t cnt = len - 59; /* 1..4 length bytes follow */
                if (ip + cnt > n)
                    return false;
                size_t v = 0;
                for (size_t i = 0; i < cnt; i++)
                    v |= (size_t)(unsigned char)in[ip + i] << (8 * i);
                ip += cnt;
                len = v;
            }
            len += 1;
            if (ip + len > n || buf_append(out, in + ip, len) != 0)
                return false;
            ip += len;
            break;

        case 1: /* copy, 3-bit length, 11-bit offset */
            if (ip + 1 > n)
                return false;
            len = 4 + ((tag >> 2) & 0x07);
            off = ((size_t)(tag >> 5) << 8) | (unsigned char)in[ip];
            ip += 1;
            if (!copy_back(out, off, len))
                return false;
            break;

        case 2: /* copy, 6-bit length, 16-bit offset */
            if (ip + 2 > n)
                return false;
            len = 1 + (tag >> 2);
            off = (size_t)(unsigned char)in[ip] | ((size_t)(unsigned char)in[ip + 1] << 8);
            ip += 2;
            if (!copy_back(out, off, len))
                return false;
            break;

        default: /* copy, 6-bit length, 32-bit offset */
            if (ip + 4 > n)
                return false;
            len = 1 + (tag >> 2);
            off = 0;
            for (size_t i = 0; i < 4; i++)
                off |= (size_t)(unsigned char)in[ip + i] << (8 * i);
            ip += 4;
            if (!copy_back(out, off, len))
                return false;
            break;
        }
    }

    return out->len == ulen;
}
