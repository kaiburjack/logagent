#include "test.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <time.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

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
 * The integration cases spend almost all their time waiting: for an agent to
 * start, for a file to be written, for a batch timeout to expire. Run one after
 * another, they would leave the machine idle for minutes. So each case runs in
 * its own child process, and several run at once.
 *
 * Output stays in submission order, whichever child finishes first. A child
 * writes to a file, and the parent prints those files in the order the cases
 * were submitted. Output whose order depends on scheduling cannot be diffed.
 *
 * The unit suites run one process per suite. The test binary is started again
 * for each suite (test_run_program) instead of forked, so that a sanitizer or
 * valgrind runs its exit checks for each one. Within a suite the cases run
 * one after another in that process.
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

/* Every case that was started and not yet printed, in submission order. This
 * includes running cases, and finished cases that wait for an earlier case to
 * finish. Only running cases use a job slot. A finished case behind a slow
 * one is printed later, but it releases its job slot at once. If it kept the
 * slot until printed, one 20-second case at the head would leave every other
 * slot idle. */
static pending *g_pending;
static unsigned g_pending_count;
static unsigned g_pending_cap;
static unsigned g_running;

void test_set_jobs(unsigned jobs)
{
    g_jobs = jobs < 1 ? 1 : (jobs > TEST_MAX_JOBS ? TEST_MAX_JOBS : jobs);
}

void test_set_child_init(void (*fn)(unsigned index))
{
    g_child_init = fn;
}

unsigned test_cpus(void)
{
    long     online = sysconf(_SC_NPROCESSORS_ONLN);
    unsigned n      = online > 0 ? (unsigned)online : 1;
#ifdef __linux__
    cpu_set_t set;
    if (sched_getaffinity(0, sizeof(set), &set) == 0 && CPU_COUNT(&set) > 0)
        n = (unsigned)CPU_COUNT(&set);

    /* Check the cgroup of this process, and each cgroup above it up to the
     * root that this process can see. cgroup v2 only. */
    char  dir[PATH_MAX] = "/sys/fs/cgroup";
    FILE *f             = fopen("/proc/self/cgroup", "re");
    if (f) {
        char line[PATH_MAX];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "0::", 3) != 0)
                continue;
            line[strcspn(line, "\n")] = '\0';
            size_t len = strlen(dir);
            snprintf(dir + len, sizeof(dir) - len, "%s", line + 3);
            break;
        }
        fclose(f);
    }
    for (;;) {
        size_t len = strlen(dir);
        while (len > 1 && dir[len - 1] == '/')
            dir[--len] = '\0';
        char quota_file[PATH_MAX + 16];
        snprintf(quota_file, sizeof(quota_file), "%s/cpu.max", dir);
        FILE *q = fopen(quota_file, "re");
        if (q) {
            /* A level without a quota contains "max 100000", which does not
             * parse as two numbers. */
            unsigned long long quota = 0, period = 0;
            if (fscanf(q, "%llu %llu", &quota, &period) == 2 && period > 0) {
                unsigned long long limit = (quota + period - 1) / period;
                if (limit >= 1 && limit < n)
                    n = (unsigned)limit;
            }
            fclose(q);
        }
        char *slash = strrchr(dir, '/');
        if (strcmp(dir, "/sys/fs/cgroup") == 0 || !slash || slash == dir)
            break;
        *slash = '\0';
    }
#endif
    return n;
}

/* Waits for whichever child finishes next and marks its entry. */
static bool reap_one(void)
{
    int   status = 0;
    pid_t pid    = waitpid(-1, &status, 0);
    if (pid <= 0)
        return false;

    for (unsigned i = 0; i < g_pending_count; i++) {
        if (g_pending[i].pid == pid && !g_pending[i].reaped) {
            g_pending[i].status = status;
            g_pending[i].reaped = true;
            g_running--;
            return true;
        }
    }
    return true; /* not a case's child. The caller keeps waiting. */
}

/* Prints the output of one finished child and adds its counters to this
 * process's counters. The child writes the counts as its last line, and the
 * parent removes that line from the output. */
static void collect(pending *p)
{
    while (!p->reaped) {
        if (!reap_one())
            break;
    }
    int status = p->status;

    bool     reported = false;
    unsigned failed   = 0;
    FILE    *f        = fopen(p->path, "r");
    if (f) {
        char line[4096];
        while (fgets(line, sizeof(line), f)) {
            unsigned checks = 0, failures = 0;
            if (sscanf(line, "#counts %u %u", &checks, &failures) == 2) {
                test_checks += checks;
                test_failures += failures;
                failed += failures;
                reported = true;
                continue;
            }
            fputs(line, stdout);
        }
        fclose(f);
    }
    unlink(p->path);

    /* A case that ended without reporting counts as a failure. Otherwise a
     * case that crashed would pass silently. A case whose exit status does
     * not match its failed checks also counts as a failure. Then a sanitizer
     * or valgrind failed it at exit, and its findings are in the output
     * above. */
    if (WIFSIGNALED(status)) {
        printf("  FAIL (the case was killed by signal %d, %s)\n", WTERMSIG(status),
               strsignal(WTERMSIG(status)));
        test_failures++;
    } else if (!reported) {
        printf("  FAIL (the case exited %d without reporting its checks)\n",
               WEXITSTATUS(status));
        test_failures++;
    } else if (WEXITSTATUS(status) != (failed ? 1 : 0)) {
        printf("  FAIL (the case exited %d after %u failed check(s))\n", WEXITSTATUS(status),
               failed);
        test_failures++;
    }
}

/* Prints the finished cases at the head of the queue, in order, up to the
 * first case that is still running. */
static void print_finished(void)
{
    unsigned n = 0;
    while (n < g_pending_count && g_pending[n].reaped)
        collect(&g_pending[n++]);
    memmove(g_pending, g_pending + n, (g_pending_count - n) * sizeof(*g_pending));
    g_pending_count -= n;
}

/* Waits until a job slot is free, then returns the queue entry for the next
 * case. Returns nullptr if there is no memory for the entry. test_run then
 * runs the case in this process. */
static pending *next_slot(void)
{
    while (g_running >= g_jobs) {
        if (!reap_one())
            break;
        print_finished();
    }
    if (g_pending_count == g_pending_cap) {
        unsigned cap  = g_pending_cap ? g_pending_cap * 2 : 64;
        pending *grow = realloc(g_pending, cap * sizeof(*grow));
        if (!grow)
            return nullptr;
        g_pending     = grow;
        g_pending_cap = cap;
    }
    pending *slot = &g_pending[g_pending_count];
    slot->reaped  = false;
    slot->status  = 0;
    snprintf(slot->path, sizeof(slot->path), "/tmp/logagent-case-%d-%u", (int)getpid(),
             g_case_index - 1);

    /* Flush the parent's stdio buffers first. A child inherits them and
     * writes them out again when it reopens stdout, so unflushed output of
     * the parent would appear once more for every forked child. */
    fflush(nullptr);
    return slot;
}

static void mark_running(pending *slot, pid_t pid)
{
    slot->pid = pid;
    g_pending_count++;
    g_running++;
}

/* Returns monotonic milliseconds, for the "ok" line. A case that takes
 * seconds should be visible without searching for it, because slow cases are
 * what makes a suite that used to take a minute grow longer. */
static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* Makes a case's process die with the runner. Otherwise a run that is cut
 * short (^C, a cancelled CI job) would leave its cases running, and the
 * processes they started would hold the ports and files that the next run's
 * cases get. Linux only. The unit suites also run on macOS, where a case
 * starts no processes. */
static void die_with_runner(pid_t runner)
{
#ifdef __linux__
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != runner)
        _exit(2);
#else
    (void)runner;
#endif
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
    /* With about ninety scenarios, it is easier to run only the failing one
     * than to read past the ninety that pass. */
    if (g_filter && !strstr(name, g_filter))
        return;

    unsigned index = g_case_index++;

    if (g_jobs <= 1) {
        run_inline(name, fn);
        return;
    }

    pending *slot   = next_slot();
    pid_t    runner = getpid();
    pid_t    pid    = slot ? fork() : -1;
    if (pid < 0) {
        run_inline(name, fn); /* no child process, so run the case here */
        return;
    }
    if (pid == 0) {
        die_with_runner(runner);
        /* Everything the case prints, stderr included, goes to its own file,
         * so that a failure message stays next to the case that produced it. */
        FILE *out = freopen(slot->path, "w", stdout);
        if (out)
            dup2(fileno(stdout), fileno(stderr));
        setvbuf(stdout, nullptr, _IOLBF, 0);

        test_checks   = 0;
        test_failures = 0;
        if (g_child_init)
            g_child_init(index);

        run_inline(name, fn);

        printf("#counts %u %u\n", test_checks, test_failures);
        fflush(nullptr);
        /* Use _exit, never exit, because the child must not run the parent's
         * atexit handlers. */
        _exit(test_failures ? 1 : 0);
    }

    mark_running(slot, pid);
}

void test_run_program(const char *name, char *const argv[])
{
    if (g_filter && !strstr(name, g_filter))
        return;
    g_case_index++;

    pending *slot   = next_slot();
    pid_t    runner = getpid();
    pid_t    pid    = slot ? fork() : -1;
    if (pid < 0) {
        printf("  FAIL %s: no process to run it in (%s)\n", name, strerror(errno));
        test_failures++;
        return;
    }
    if (pid == 0) {
        die_with_runner(runner);
        int out = open(slot->path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0o600);
        if (out < 0 || dup2(out, STDOUT_FILENO) < 0 || dup2(out, STDERR_FILENO) < 0)
            _exit(2);
        if (out > STDERR_FILENO)
            close(out);
        if (strchr(argv[0], '/'))
            execv(argv[0], argv);
        else
            execvp(argv[0], argv);
        dprintf(STDOUT_FILENO, "  FAIL %s: cannot run %s: %s\n", name, argv[0], strerror(errno));
        _exit(2);
    }
    mark_running(slot, pid);
}

int test_report(void)
{
    for (unsigned i = 0; i < g_pending_count; i++)
        collect(&g_pending[i]);
    g_pending_count = 0;
    free(g_pending);
    g_pending     = nullptr;
    g_pending_cap = 0;

    printf("\n%u checks, %u failures\n", test_checks, test_failures);
    return test_failures == 0 ? 0 : 1;
}

/* ------------------------------------------------------------ gzip, read --
 *
 * A gzip reader written from RFC 1952 (the wrapper) and RFC 1951 (the
 * stream), not from src/deflate.c. An encoder checked only against its own
 * decoder proves only that the two agree, not that either one is correct.
 */

typedef struct {
    const unsigned char *p;
    size_t               n;
    size_t               pos;  /* byte offset */
    unsigned             bit;  /* bit offset within that byte, from the low end */
    bool                 bad;
} bitr;

/* DEFLATE fills bytes from the least significant bit up. */
static unsigned br_bit(bitr *r)
{
    if (r->pos >= r->n) {
        r->bad = true;
        return 0;
    }
    unsigned v = (r->p[r->pos] >> r->bit) & 1u;
    if (++r->bit == 8) {
        r->bit = 0;
        r->pos++;
    }
    return v;
}

static unsigned br_bits(bitr *r, unsigned count)
{
    unsigned v = 0;
    for (unsigned i = 0; i < count; i++)
        v |= br_bit(r) << i;
    return v;
}

/* A Huffman code is stored most significant bit first. It is the only part of
 * the stream that is read in that order. */
static unsigned br_code(bitr *r, unsigned count)
{
    unsigned v = 0;
    for (unsigned i = 0; i < count; i++)
        v = (v << 1) | br_bit(r);
    return v;
}

static const uint16_t REF_LEN_BASE[29]  = { 3,  4,  5,  6,  7,  8,  9,  10,  11,  13,
                                            15, 17, 19, 23, 27, 31, 35, 43,  51,  59,
                                            67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const uint8_t  REF_LEN_EXTRA[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                            2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const uint16_t REF_DIST_BASE[30] = { 1,    2,    3,    4,    5,    7,     9,     13,
                                            17,   25,   33,   49,   65,   97,    129,   193,
                                            257,  385,  513,  769,  1025, 1537,  2049,  3073,
                                            4097, 6145, 8193, 12289, 16385, 24577 };
static const uint8_t  REF_DIST_EXTRA[30] = { 0, 0, 0,  0,  1,  1,  2,  2,  3,  3,
                                             4, 4, 5,  5,  6,  6,  7,  7,  8,  8,
                                             9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

/* Decodes one symbol of the fixed literal/length alphabet of RFC 1951 section
 * 3.2.6. It uses the code ranges, not a built table, because the RFC states
 * the ranges, and this decoder exists to restate the RFC. Returns -1 for an
 * invalid code. */
static int ref_fixed_symbol(bitr *r)
{
    unsigned v = br_code(r, 7);
    if (v <= 0x17)
        return (int)(256 + v);

    v = (v << 1) | br_bit(r); /* eight bits now */
    if (v >= 0x30 && v <= 0xBF)
        return (int)(v - 0x30);
    if (v >= 0xC0 && v <= 0xC7)
        return (int)(280 + (v - 0xC0));

    v = (v << 1) | br_bit(r); /* nine bits now */
    if (v >= 0x190 && v <= 0x1FF)
        return (int)(144 + (v - 0x190));
    return -1;
}

static uint32_t ref_crc32(const unsigned char *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++)
            c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
    }
    return c ^ 0xFFFFFFFFu;
}

bool gzip_ref_uncompress(const char *in, size_t n, buf *out)
{
    const unsigned char *p = (const unsigned char *)in;

    if (n < 18) /* a header and a trailer, with nothing between them */
        return false;
    if (p[0] != 0x1f || p[1] != 0x8b || p[2] != 8)
        return false;
    if (p[3] != 0) /* the encoder sets no FLG bits, so none are accepted */
        return false;

    bitr r = { .p = p, .n = n - 8, .pos = 10, .bit = 0, .bad = false };

    for (;;) {
        unsigned final = br_bit(&r);
        unsigned type  = br_bits(&r, 2);
        if (r.bad)
            return false;

        if (type == 0) {
            if (r.bit)
                r.pos++;
            r.bit = 0;
            if (r.pos + 4 > r.n)
                return false;
            unsigned len  = (unsigned)r.p[r.pos] | ((unsigned)r.p[r.pos + 1] << 8);
            unsigned nlen = (unsigned)r.p[r.pos + 2] | ((unsigned)r.p[r.pos + 3] << 8);
            if ((len ^ 0xffffu) != nlen)
                return false;
            r.pos += 4;
            if (r.pos + len > r.n)
                return false;
            if (buf_append(out, r.p + r.pos, len) != 0)
                return false;
            r.pos += len;
        } else if (type == 1) {
            for (;;) {
                int sym = ref_fixed_symbol(&r);
                if (sym < 0 || r.bad)
                    return false;
                if (sym == 256)
                    break;
                if (sym < 256) {
                    if (buf_putc(out, (char)sym) != 0)
                        return false;
                    continue;
                }
                unsigned ls = (unsigned)sym - 257;
                if (ls >= 29)
                    return false;
                unsigned len = REF_LEN_BASE[ls] + br_bits(&r, REF_LEN_EXTRA[ls]);

                unsigned ds = br_code(&r, 5);
                if (ds >= 30 || r.bad)
                    return false;
                unsigned dist = REF_DIST_BASE[ds] + br_bits(&r, REF_DIST_EXTRA[ds]);
                if (r.bad || dist == 0 || dist > out->len)
                    return false;
                for (unsigned i = 0; i < len; i++)
                    if (buf_putc(out, out->p[out->len - dist]) != 0)
                        return false;
            }
        } else {
            return false; /* dynamic, or the reserved type */
        }
        if (final)
            break;
    }

    uint32_t crc = (uint32_t)p[n - 8] | ((uint32_t)p[n - 7] << 8) | ((uint32_t)p[n - 6] << 16) |
                   ((uint32_t)p[n - 5] << 24);
    uint32_t isize = (uint32_t)p[n - 4] | ((uint32_t)p[n - 3] << 8) |
                     ((uint32_t)p[n - 2] << 16) | ((uint32_t)p[n - 1] << 24);

    if (isize != (uint32_t)(out->len & 0xffffffffu))
        return false;
    return crc == ref_crc32((const unsigned char *)out->p, out->len);
}
