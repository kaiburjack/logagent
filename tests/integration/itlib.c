#include "itlib.h"
#include "test.h"

#if LOGAGENT_HAVE_H2
#include <nghttp2/nghttp2.h>
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <arpa/inet.h>
#include <sys/prctl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

void it_sleep_ms(int ms)
{
    struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, nullptr);
}

long long it_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000L;
}

/* Waiting for something to grow.
 *
 * The suite runs its cases concurrently, dozens of agents at a time, so a
 * deadline that is comfortable on an idle machine is marginal on a loaded one:
 * the case that flaked was a rotation waiting eight seconds for records that
 * arrived in nine. Multiplying every deadline fixes that and makes every real
 * failure cost the multiple -- forty seconds to be told a count was wrong.
 *
 * So the deadline measures the wrong thing. What separates "slow" from
 * "stuck" is not how long we have waited but whether anything is still
 * arriving: an agent under load delivers late, an agent that is broken
 * delivers nothing more at all. These helpers give the caller's timeout to
 * each *stall* and restart it whenever the count moves, which is unbounded
 * patience for a loaded machine and a prompt answer for a real failure.
 *
 * IT_WAIT_CEILING_MS bounds the pathological case where something delivers one
 * record at a time forever.
 *
 * The value the caller passes is a plain millisecond figure again;
 * LOGAGENT_ITEST_TIMEOUT_SCALE still stretches it for a machine slower than
 * the ones this was written on. */
#define IT_WAIT_CEILING_MS 60000

static int scaled(int timeout_ms)
{
    static int scale;
    if (scale == 0) {
        const char *env = getenv("LOGAGENT_ITEST_TIMEOUT_SCALE");
        scale           = env && *env ? atoi(env) : 1;
        if (scale < 1)
            scale = 1;
    }
    return timeout_ms * scale;
}

/* Polls `probe` until it reports `want` or better, giving up only once
 * `stall_ms` have passed with no change at all. */
static bool wait_for_progress(unsigned long long (*probe)(const void *ud), const void *ud,
                              unsigned long long want, int stall_ms)
{
    stall_ms = scaled(stall_ms);

    unsigned long long last    = probe(ud);
    int                stalled = 0;
    for (int waited = 0; waited <= IT_WAIT_CEILING_MS; waited += 20) {
        unsigned long long now = probe(ud);
        if (now >= want)
            return true;
        if (now != last) {
            last    = now;
            stalled = 0;
        } else if (stalled >= stall_ms) {
            return false;
        }
        it_sleep_ms(20);
        stalled += 20;
    }
    return false;
}

/* Not progress-sensitive: a listening socket has no partial state to observe,
 * so this is the one wait that is just a deadline. */
bool it_wait_port(int port, int timeout_ms)
{
    timeout_ms = scaled(timeout_ms);

    struct sockaddr_in addr = { 0 };
    addr.sin_family         = AF_INET;
    addr.sin_port           = htons((uint16_t)port);
    addr.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);

    for (int waited = 0; waited <= timeout_ms; waited += 20) {
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd >= 0) {
            bool up = connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0;
            close(fd);
            if (up)
                return true;
        }
        it_sleep_ms(20);
    }
    return false;
}

/* Adds the inodes of the sockets listening on `port` in one of the kernel's
 * TCP tables, whose lines read
 *   sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode
 * with the port in hex after the address's colon and LISTEN as state 0A. */
static void listen_inodes(const char *table, int port, unsigned long *inodes, size_t cap,
                          size_t *n)
{
    FILE *f = fopen(table, "r");
    if (!f)
        return;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char          local[128];
        unsigned      st    = 0;
        unsigned long inode = 0;
        if (sscanf(line, " %*d: %127s %*s %x %*s %*s %*s %*s %*s %lu", local, &st, &inode) != 3)
            continue; /* the header */
        const char *colon = strrchr(local, ':');
        if (st == 0x0A && colon && strtol(colon + 1, nullptr, 16) == port && *n < cap)
            inodes[(*n)++] = inode;
    }
    fclose(f);
}

bool it_port_is_pids(int port, pid_t pid)
{
    unsigned long inodes[8];
    size_t        n = 0;
    listen_inodes("/proc/net/tcp", port, inodes, _Countof(inodes), &n);
    listen_inodes("/proc/net/tcp6", port, inodes, _Countof(inodes), &n);
    if (n == 0 || pid <= 0)
        return false;

    char dir[64];
    snprintf(dir, sizeof(dir), "/proc/%d/fd", (int)pid);
    DIR *d = opendir(dir);
    if (!d)
        return false;
    bool           own = false;
    struct dirent *de;
    while (!own && (de = readdir(d)) != nullptr) {
        char link[128], target[64];
        snprintf(link, sizeof(link), "%s/%s", dir, de->d_name);
        ssize_t len = readlink(link, target, sizeof(target) - 1);
        if (len <= 0)
            continue;
        target[len]       = '\0';
        unsigned long ino = 0;
        if (sscanf(target, "socket:[%lu]", &ino) == 1)
            for (size_t i = 0; i < n; i++)
                own = own || ino == inodes[i];
    }
    closedir(d);
    return own;
}

/* ------------------------------------------------------------ scratch -- */

char *it_tmpdir(void)
{
    const char *base = getenv("TMPDIR");
    if (!base || !*base)
        base = "/tmp";

    char *tmpl = malloc(strlen(base) + 32);
    if (!tmpl)
        return nullptr;
    sprintf(tmpl, "%s/logagent-it-XXXXXX", base);
    if (!mkdtemp(tmpl)) {
        free(tmpl);
        return nullptr;
    }
    return tmpl;
}

int it_mkdirs(const char *path)
{
    char tmp[PATH_MAX];
    if (snprintf(tmp, sizeof(tmp), "%s", path) >= (int)sizeof(tmp))
        return -1;

    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(tmp, 0o755) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    if (mkdir(tmp, 0o755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

void it_rmtree(const char *path)
{
    DIR *d = opendir(path);
    if (!d) {
        unlink(path);
        return;
    }

    const struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        char child[PATH_MAX];
        if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name) >= (int)sizeof(child))
            continue;

        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode))
            it_rmtree(child);
        else
            unlink(child);
    }
    closedir(d);
    rmdir(path);
}

char *it_make_container_dir(const char *root, const char *ns, const char *pod, const char *uid,
                            const char *container, const char *filename)
{
    char dir[PATH_MAX];
    if (snprintf(dir, sizeof(dir), "%s/pods/%s_%s_%s/%s", root, ns, pod, uid, container) >=
        (int)sizeof(dir))
        return nullptr;
    if (it_mkdirs(dir) != 0)
        return nullptr;

    char *path = malloc(PATH_MAX);
    if (!path)
        return nullptr;
    if (snprintf(path, PATH_MAX, "%s/%s", dir, filename) >= PATH_MAX) {
        free(path);
        return nullptr;
    }
    return path;
}

/* --------------------------------------------------------------- files -- */

int it_append(const char *path, const void *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0o644);
    if (fd < 0)
        return -1;

    const char *p    = data;
    size_t      left = len;
    while (left) {
        ssize_t n = write(fd, p, left);
        if (n <= 0) {
            if (n < 0 && errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        p += n;
        left -= (size_t)n;
    }
    close(fd);
    return 0;
}

int it_truncate(const char *path, off_t len)
{
    return truncate(path, len);
}

size_t it_file_size(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 ? (size_t)st.st_size : 0;
}

char *it_read_file(const char *path)
{
    FILE *f = fopen(path, "re");
    if (!f)
        return nullptr;
    size_t cap = 4096, len = 0;
    char  *p   = malloc(cap);
    for (size_t n; p && (n = fread(p + len, 1, cap - len - 1, f)) > 0;) {
        len += n;
        if (cap - len < 2) {
            char *q = realloc(p, cap * 2);
            if (!q) {
                free(p);
                p = nullptr;
                break;
            }
            p = q;
            cap *= 2;
        }
    }
    fclose(f);
    if (p)
        p[len] = '\0';
    return p;
}

/* Written beside and renamed over, never truncated and filled where it is.
 * Each file a case and its stubs pass between them, and each Secret or token
 * a case hands the agent, is read by another process while it is rewritten,
 * and a reader that came between fopen("w")'s truncate and its fill found an
 * empty file: a count of nothing, a status nobody chose, a credential that
 * cannot be used. A rename is seen whole or not at all -- as the swap of
 * `..data` that updates a mounted Secret is. */
static int replace_file(const char *path, const void *data, size_t len)
{
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%d", path, (int)getpid());
    FILE *f = fopen(tmp, "we");
    if (!f)
        return -1;
    bool wrote = len == 0 || fwrite(data, 1, len, f) == len;
    if (fclose(f) != 0 || !wrote || rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return -1;
    }
    return 0;
}

int it_write_file(const char *path, const char *text)
{
    return replace_file(path, text, strlen(text));
}

int it_append_cri(const char *path, const char *ts, const char *stream, const char *tag,
                  const char *msg)
{
    /* Whole, however long: cut to the buffer, a line lost its newline and
     * ran on into the next one written. */
    const char *at = ts ? ts : "2026-08-21T09:00:00.000000000Z";
    char        line[65536];
    int         n = snprintf(line, sizeof(line), "%s %s %s %s\n", at, stream, tag, msg);
    if (n < 0)
        return -1;
    if ((size_t)n < sizeof(line))
        return it_append(path, line, (size_t)n);
    char *big = malloc((size_t)n + 1);
    if (!big)
        return -1;
    snprintf(big, (size_t)n + 1, "%s %s %s %s\n", at, stream, tag, msg);
    int rc = it_append(path, big, (size_t)n);
    free(big);
    return rc;
}

/* ------------------------------------------------------------- process -- */

static bool          g_spawn_nofile;
static struct rlimit g_spawn_nofile_is;

void it_next_spawn_nofile(unsigned long soft, unsigned long hard)
{
    g_spawn_nofile    = true;
    g_spawn_nofile_is = (struct rlimit){ .rlim_cur = soft, .rlim_max = hard };
}

/* What a case starts dies with the case: an agent or a stub left behind by
 * a case that was killed holds its port, and the case given that port next
 * -- in this run, or the next one -- finds it answering. (Each case's own
 * process dies with the runner in turn; see tests/harness.c.) */
static bool die_with_case(pid_t parent)
{
    return prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == parent;
}

int it_spawn(it_proc *p, char *const argv[], const char *stderr_path)
{
    p->stderr_path = stderr_path ? strdup(stderr_path) : nullptr;

    bool limited   = g_spawn_nofile;
    g_spawn_nofile = false;

    pid_t parent = getpid();
    pid_t pid    = fork();
    if (pid < 0)
        return -1;

    if (pid == 0) {
        if (!die_with_case(parent))
            _exit(126);
        if (limited && setrlimit(RLIMIT_NOFILE, &g_spawn_nofile_is) != 0)
            _exit(126);
        if (stderr_path) {
            /* Appending: an agent and a control plane share one log, and
             * each of them written at an offset of its own wrote over the
             * other's lines, or after a run of NULs where the start of the
             * other truncated the file -- a line a case then could not
             * find. */
            int fd = open(stderr_path, O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0o644);
            if (fd >= 0) {
                dup2(fd, STDERR_FILENO);
                close(fd);
            }
        }
        execv(argv[0], argv);
        _exit(127);
    }

    p->pid = pid;
    return 0;
}

int it_signal(const it_proc *p, int sig)
{
    return p->pid > 0 ? kill(p->pid, sig) : -1;
}

int it_wait(it_proc *p, int timeout_ms)
{
    if (p->pid <= 0)
        return -1;

    for (int waited = 0; waited <= timeout_ms; waited += 10) {
        int   status = 0;
        pid_t rc     = waitpid(p->pid, &status, WNOHANG);
        if (rc == p->pid) {
            p->pid = 0;
            free(p->stderr_path);
            p->stderr_path = nullptr;
            if (WIFEXITED(status))
                return WEXITSTATUS(status);
            return 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
        }
        if (rc < 0) {
            p->pid = 0;
            return -1;
        }
        it_sleep_ms(10);
    }
    return -1;
}

void it_kill(it_proc *p)
{
    if (p->pid <= 0)
        return;
    kill(p->pid, SIGKILL);
    int status = 0;
    waitpid(p->pid, &status, 0);
    p->pid = 0;
    free(p->stderr_path);
    p->stderr_path = nullptr;
}

/* --------------------------------------------------------------- output -- */

size_t it_count_lines(const char *path)
{
    FILE *f = fopen(path, "re");
    if (!f)
        return 0;

    size_t n = 0;
    int    c;
    while ((c = fgetc(f)) != EOF) {
        if (c == '\n')
            n++;
    }
    fclose(f);
    return n;
}

it_lines it_read_lines(const char *path)
{
    it_lines out = { nullptr, 0 };
    FILE    *f   = fopen(path, "re");
    if (!f)
        return out;

    size_t cap = 64;
    out.line   = malloc(cap * sizeof(*out.line));
    if (!out.line) {
        fclose(f);
        return out;
    }

    char  *line = nullptr;
    size_t n    = 0;
    while (getline(&line, &n, f) > 0) {
        size_t len = strlen(line);
        while (len && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        if (len == 0)
            continue;
        if (out.count == cap) {
            cap *= 2;
            char **grown = realloc(out.line, cap * sizeof(*out.line));
            if (!grown)
                break;
            out.line = grown;
        }
        out.line[out.count++] = strdup(line);
    }
    free(line);
    fclose(f);
    return out;
}

void it_free_lines(it_lines *l)
{
    for (size_t i = 0; i < l->count; i++)
        free(l->line[i]);
    free(l->line);
    l->line  = nullptr;
    l->count = 0;
}

static unsigned long long probe_lines(const void *ud)
{
    return it_count_lines((const char *)ud);
}

bool it_wait_lines(const char *path, size_t want, int timeout_ms)
{
    return wait_for_progress(probe_lines, path, want, timeout_ms);
}

void it_wait_settled(const char *path, int quiet_ms, int timeout_ms)
{
    timeout_ms = scaled(timeout_ms);

    size_t last  = it_count_lines(path);
    int    quiet = 0;
    for (int waited = 0; waited <= timeout_ms; waited += 20) {
        it_sleep_ms(20);
        size_t now = it_count_lines(path);
        if (now == last) {
            quiet += 20;
            if (quiet >= quiet_ms)
                return;
        } else {
            quiet = 0;
            last  = now;
        }
    }
}

/* A deliberately small JSON reader: the agent's own writer produced these
 * lines, so it only has to handle what that writer emits. */
char *it_json_str(const char *line, const char *key)
{
    char pattern[64];
    if (snprintf(pattern, sizeof(pattern), "\"%s\":\"", key) >= (int)sizeof(pattern))
        return nullptr;

    const char *start = strstr(line, pattern);
    if (!start)
        return nullptr;
    start += strlen(pattern);

    size_t cap = strlen(start) + 1;
    char  *out = malloc(cap);
    if (!out)
        return nullptr;

    size_t o = 0;
    for (const char *p = start; *p; p++) {
        if (*p == '"')
            break;
        if (*p != '\\') {
            out[o++] = *p;
            continue;
        }
        p++;
        switch (*p) {
        case 'n':  out[o++] = '\n'; break;
        case 't':  out[o++] = '\t'; break;
        case 'r':  out[o++] = '\r'; break;
        case 'b':  out[o++] = '\b'; break;
        case 'f':  out[o++] = '\f'; break;
        case '"':  out[o++] = '"';  break;
        case '\\': out[o++] = '\\'; break;
        case 'u': {
            unsigned v = 0;
            if (sscanf(p + 1, "%4x", &v) == 1) {
                out[o++] = (char)v; /* only control characters appear here */
                p += 4;
            }
            break;
        }
        case '\0': p--; break;
        default:   out[o++] = *p; break;
        }
    }
    out[o] = '\0';
    return out;
}

bool it_json_true(const char *line, const char *key)
{
    char pattern[64];
    if (snprintf(pattern, sizeof(pattern), "\"%s\":true", key) >= (int)sizeof(pattern))
        return false;
    return strstr(line, pattern) != nullptr;
}


/* -------------------------------------------------------------- metrics -- */

/* A blocking one-shot GET. The agent's telemetry server closes after each
 * HTTP/1.0 request, so reading to EOF is the whole response. */
static char *http_get(int port, const char *path)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return nullptr;

    struct sockaddr_in addr = { 0 };
    addr.sin_family         = AF_INET;
    addr.sin_port           = htons((uint16_t)port);
    addr.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return nullptr;
    }

    char req[256];
    int  n = snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\n\r\n", path);
    if (write(fd, req, (size_t)n) != n) {
        close(fd);
        return nullptr;
    }

    size_t cap = 65536, len = 0;
    char  *buf = malloc(cap);
    if (!buf) {
        close(fd);
        return nullptr;
    }
    for (;;) {
        if (len + 4096 > cap) {
            cap *= 2;
            char *bigger = realloc(buf, cap);
            if (!bigger) {
                free(buf);
                close(fd);
                return nullptr;
            }
            buf = bigger;
        }
        ssize_t r = read(fd, buf + len, 4096);
        if (r <= 0)
            break;
        len += (size_t)r;
    }
    buf[len] = '\0';
    close(fd);
    return buf;
}

char *it_http_get(int port, const char *path)
{
    return http_get(port, path);
}

char *it_http_raw(int port, const char *request, size_t len, int *out_status)
{
    if (out_status)
        *out_status = 0;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return nullptr;

    struct sockaddr_in addr = { 0 };
    addr.sin_family         = AF_INET;
    addr.sin_port           = htons((uint16_t)port);
    addr.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return nullptr;
    }
    if (write(fd, request, len) != (ssize_t)len) {
        close(fd);
        return nullptr;
    }

    size_t cap = 65536, have = 0;
    char  *buf = malloc(cap);
    if (!buf) {
        close(fd);
        return nullptr;
    }
    for (;;) {
        if (have + 4096 > cap) {
            cap *= 2;
            char *bigger = realloc(buf, cap);
            if (!bigger) {
                free(buf);
                close(fd);
                return nullptr;
            }
            buf = bigger;
        }
        ssize_t r = read(fd, buf + have, 4096);
        if (r <= 0)
            break;
        have += (size_t)r;
    }
    buf[have] = '\0';
    close(fd);

    if (out_status && have > 12 && strncmp(buf, "HTTP/1.", 7) == 0)
        *out_status = atoi(buf + 9);
    return buf;
}

int it_dial(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;

    struct sockaddr_in addr = { 0 };
    addr.sin_family         = AF_INET;
    addr.sin_port           = htons((uint16_t)port);
    addr.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int it_dribble_until_closed(int fd, int gap_ms, int budget_ms)
{
    for (int waited = 0; waited < budget_ms; waited += gap_ms) {
        /* One byte of a request line that is never going to be finished. A
         * write to a socket the far end has closed fails, or is answered by a
         * reset that the next read reports -- either way the close is here. */
        if (write(fd, "G", 1) != 1)
            return waited;

        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, gap_ms) > 0) {
            char    b[64];
            ssize_t n = read(fd, b, sizeof(b));
            if (n <= 0)
                return waited;
        }
    }
    return -1;
}

char *it_http_send(int port, const char *method, const char *path, const char *body,
                   int *out_status)
{
    if (out_status)
        *out_status = 0;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return nullptr;

    struct sockaddr_in addr = { 0 };
    addr.sin_family         = AF_INET;
    addr.sin_port           = htons((uint16_t)port);
    addr.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return nullptr;
    }

    size_t blen = body ? strlen(body) : 0;
    char   head[512];
    int    n = snprintf(head, sizeof(head),
                        "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/yaml\r\n"
                        "Content-Length: %zu\r\n\r\n",
                        method, path, blen);
    if (write(fd, head, (size_t)n) != n || (blen && write(fd, body, blen) != (ssize_t)blen)) {
        close(fd);
        return nullptr;
    }

    size_t cap = 65536, len = 0;
    char  *buf = malloc(cap);
    if (!buf) {
        close(fd);
        return nullptr;
    }
    for (;;) {
        if (len + 4096 > cap) {
            cap *= 2;
            char *bigger = realloc(buf, cap);
            if (!bigger) {
                free(buf);
                close(fd);
                return nullptr;
            }
            buf = bigger;
        }
        ssize_t r = read(fd, buf + len, 4096);
        if (r <= 0)
            break;
        len += (size_t)r;
    }
    buf[len] = '\0';
    close(fd);

    if (out_status && len > 12 && strncmp(buf, "HTTP/1.", 7) == 0)
        *out_status = atoi(buf + 9);
    return buf;
}

/* Whether one queried label pair -- `key="value"`, `plen` bytes, not
 * NUL-terminated -- appears in a series' label section, at a pair boundary so
 * `app="x"` cannot match `myapp="x"`. */
static bool label_pair_present(const char *labels, size_t llen, const char *pair, size_t plen)
{
    if (plen > llen)
        return false;
    for (size_t i = 0; i + plen <= llen; i++) {
        if (memcmp(labels + i, pair, plen) != 0)
            continue;
        if (i == 0 || labels[i - 1] == '{' || labels[i - 1] == ',')
            return true;
    }
    return false;
}

bool it_metric(int port, const char *name, unsigned long long *out)
{
    char *body = http_get(port, "/metrics");
    if (!body)
        return false;
    /* A scrape that was refused or cut short says nothing: read off half a
     * line, "logagent_files_open 1" would be a 0, which is the very answer a
     * wait for a gauge to come back down is waiting for. So only an answer
     * that is a 200, and only its lines that end, are read. */
    if (strncmp(body, "HTTP/1.", 7) != 0 || atoi(body + 9) != 200) {
        free(body);
        return false;
    }

    /* The queried name splits into a family and the label pairs it insists
     * on. Matching is by subset -- every queried pair must appear, extra
     * labels on the series are fine -- and matches are summed. That is what
     * lets a family grow a label without breaking every test that never
     * asked about it, and it makes an unlabelled query mean the family
     * total, which is what those queries meant all along. */
    const char *brace = strchr(name, '{');
    size_t      flen  = brace ? (size_t)(brace - name) : strlen(name);

    bool               found = false;
    unsigned long long sum   = 0;
    for (char *line = body; *line;) {
        char *nl = strchr(line, '\n');
        if (!nl)
            break;
        *nl = '\0';

        if (strncmp(line, name, flen) == 0 && (line[flen] == ' ' || line[flen] == '{')) {
            const char *val = nullptr;
            if (line[flen] == ' ') {
                if (!brace)
                    val = line + flen + 1;
            } else {
                const char *close = strchr(line + flen, '}');
                if (close && close[1] == ' ') {
                    bool ok = true;
                    if (brace) {
                        /* Walk the queried pairs. */
                        const char *q = brace + 1;
                        while (ok && *q && *q != '}') {
                            const char *end = strchr(q, '"');
                            end             = end ? strchr(end + 1, '"') : nullptr;
                            if (!end) {
                                ok = false;
                                break;
                            }
                            ok = label_pair_present(line + flen,
                                                    (size_t)(close + 1 - (line + flen)), q,
                                                    (size_t)(end + 1 - q));
                            q  = end + 1;
                            if (*q == ',')
                                q++;
                        }
                    }
                    if (ok)
                        val = close + 2;
                }
            }
            if (val) {
                sum += strtoull(val, nullptr, 10);
                found = true;
            }
        }
        line = nl + 1;
    }
    if (found)
        *out = sum;
    free(body);
    return found;
}

typedef struct {
    int         port;
    const char *name;
} metric_probe;

static unsigned long long probe_metric(const void *ud)
{
    const metric_probe *mp = ud;
    unsigned long long  v;
    return it_metric(mp->port, mp->name, &v) ? v : 0;
}

bool it_wait_metric(int port, const char *name, unsigned long long want, int timeout_ms)
{
    /* A want of zero is satisfied by every reading, including the zero an
     * unreachable agent produces -- probe_metric cannot tell an absent series
     * from a dead process. Waiting for a gauge to come back down is what
     * it_wait_metric_below is for; asking for it here is a check that cannot
     * fail, so it fails instead. */
    if (want == 0) {
        fprintf(stderr, "it_wait_metric(%s, 0) cannot fail; use it_wait_metric_below\n", name);
        return false;
    }
    metric_probe mp = { .port = port, .name = name };
    return wait_for_progress(probe_metric, &mp, want, timeout_ms);
}

static unsigned long long probe_ready(const void *ud)
{
    const int *port = ud;
    char      *r    = http_get(*port, "/readyz");
    bool       yes  = r && strncmp(r, "HTTP/1.", 7) == 0 && atoi(r + 9) == 200;
    free(r);
    return yes ? 1 : 0;
}

bool it_wait_ready(int port, int timeout_ms)
{
    return wait_for_progress(probe_ready, &port, 1, timeout_ms);
}

bool it_wait_metric_below(int port, const char *name, unsigned long long want, int timeout_ms)
{
    for (int waited = 0; waited < timeout_ms; waited += 100) {
        unsigned long long v = 0;
        if (it_metric(port, name, &v) && v < want)
            return true;
        it_sleep_ms(100);
    }
    return false;
}

/* ------------------------------------------------------------ stub sink -- */

static int stub_read_status(const it_stub *s)
{
    FILE *f = fopen(s->ctl, "r");
    if (!f)
        return 204;
    int status = 204;
    if (fscanf(f, "%d", &status) != 1)
        status = 204;
    fclose(f);
    return status;
}

/* The control file holds "<status> <token-ttl-seconds>". */
static int stub_read_ttl(const it_stub *s)
{
    FILE *f = fopen(s->ctl, "r");
    if (!f)
        return 3600;
    int status = 0, ttl = 3600;
    if (fscanf(f, "%d %d", &status, &ttl) != 2)
        ttl = 3600;
    fclose(f);
    return ttl > 0 ? ttl : 3600;
}

static void stub_save_body(const it_stub *s, const char *body, size_t len)
{
    (void)replace_file(s->body, body, len);
}

static void stub_file(const it_stub *s, const char *what, char *out, size_t cap)
{
    snprintf(out, cap, "%s/stub.%s", s->dir, what);
}

/* One of the stub's files, replaced whole (see replace_file): the stub reads
 * what the case sets while the case may be setting it, and the case reads
 * what the stub counted while the stub may be counting. */
static void stub_write_file(const it_stub *s, const char *what, const char *text)
{
    char path[600];
    stub_file(s, what, path, sizeof(path));
    const char *t = text ? text : "";
    (void)replace_file(path, t, strlen(t));
}

static void stub_write_u64(const it_stub *s, const char *what, unsigned long v);
static unsigned long stub_read_count(const it_stub *s, const char *what);
static bool stub_header_of(const it_stub *s, const char *what, const char *name, char *out,
                           size_t cap);

/* A body taken while it_stub_keep() is on: appended to stub.kept, which a
 * case searches whole, and written alone to stub.kept.<n>, numbered in the
 * order the bodies were taken, for a case that has to take each apart --
 * a compressed one, say. */
static void stub_keep(const it_stub *s, const char *body, size_t len, const char *headers)
{
    char path[600];
    if (headers) {
        /* And the headers it came under, by the same number. */
        char hwhat[32];
        snprintf(hwhat, sizeof(hwhat), "kepthdr.%lu", stub_read_count(s, "keptn"));
        stub_file(s, hwhat, path, sizeof(path));
        (void)replace_file(path, headers, strlen(headers));
    }
    stub_file(s, "kept", path, sizeof(path));
    FILE *f = fopen(path, "a");
    if (f) {
        fwrite(body, 1, len, f);
        fputc('\n', f);
        fclose(f);
    }
    unsigned long n = stub_read_count(s, "keptn");
    char          what[32];
    snprintf(what, sizeof(what), "kept.%lu", n);
    stub_file(s, what, path, sizeof(path));
    (void)replace_file(path, body, len);
    stub_write_u64(s, "keptn", n + 1);
}

/* The header block of the request just read, so a case can ask what was sent
 * without the stub having to understand it. */
static void stub_save_headers(const it_stub *s, const char *head)
{
    stub_write_file(s, "headers", head);
}

/* Reads one of the apiserver bodies the test set. Returns 0 when there is
 * none, which for a LIST means "no pods" rather than an error. */
/* The stored `data` block, wrapped in the object a client expects back. */
#define CM_SHAPE                                                                                   \
    "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"logagent-overrides\","      \
    "\"namespace\":\"logagent-ns\",\"resourceVersion\":\"%lu\"},%s}"

static size_t stub_read_file(const it_stub *s, const char *what, char *out, size_t cap)
{
    char path[600];
    stub_file(s, what, path, sizeof(path));
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    size_t n = fread(out, 1, cap - 1, f);
    fclose(f);
    out[n] = '\0';
    return n;
}

static unsigned long stub_read_u64(const it_stub *s, const char *what)
{
    char text[64];
    if (!stub_read_file(s, what, text, sizeof(text)))
        return 1;
    return strtoul(text, nullptr, 10);
}

static void stub_write_u64(const it_stub *s, const char *what, unsigned long v)
{
    char text[32];
    snprintf(text, sizeof(text), "%lu", v);
    stub_write_file(s, what, text);
}

/* Like stub_read_u64, but a missing file is zero: for counters that start at
 * nothing rather than versions that start at one. */
static unsigned long stub_read_count(const it_stub *s, const char *what)
{
    char text[64];
    if (!stub_read_file(s, what, text, sizeof(text)))
        return 0;
    return strtoul(text, nullptr, 10);
}

static void stub_append_file(const it_stub *s, const char *what, const char *text)
{
    char path[600];
    stub_file(s, what, path, sizeof(path));
    FILE *f = fopen(path, "a");
    if (!f)
        return;
    fputs(text, f);
    fputc('\n', f);
    fclose(f);
}

static void stub_note(const it_stub *s, unsigned long long body_bytes, int status)
{
    FILE *f = fopen(s->log, "a");
    if (!f)
        return;
    fprintf(f, "%llu %d\n", body_bytes, status);
    fclose(f);
}

/* Reads one request and returns its body length, or -1 on a closed
 * connection. Keep-alive means several of these per accepted socket. */
/* What the child needs out of one request: enough to route a metadata reply,
 * and the body so the parent can assert on what was sent. */
typedef struct {
    char   method[12];
    char   path[512];
    /* The whole header block, verbatim and terminated, so a case can assert
     * on a header the stub itself has no opinion about -- a Content-Type, an
     * Authorization. Truncated rather than grown: a request whose headers do
     * not fit in four kilobytes is not one any sink here sends. */
    char   headers[4096];
    bool   metadata_flavor;
    long   body_len;
    size_t body_have; /* what fitted in the capture buffer */
} stub_req;

static long long stub_mono_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000LL + ts.tv_nsec / 1000L;
}

/* `pace_us` is the time between body reads past the first, for the slow
 * stub: with it the upload is taken at a rate the scenario controls. The
 * pace is kept by the clock -- a read is due every `pace_us` from the first,
 * and one that comes late, the stub having been kept off the processor, is
 * followed at once by those that came due meanwhile. Paused before every
 * read instead, a starved stub takes the body at a fraction of the rate, and
 * what the client's kernel still holds after its last write takes longer to
 * drain than the timeout such a scenario sets. */
static bool stub_read_request(int fd, stub_req *req, char *bodybuf, size_t bodycap,
                              unsigned pace_us)
{
    char   head[8192];
    size_t len = 0;
    size_t end = 0;

    memset(req, 0, sizeof(*req));

    while (end == 0) {
        if (len + 1 >= sizeof(head))
            return false;
        ssize_t r = read(fd, head + len, sizeof(head) - len - 1);
        if (r <= 0)
            return false;
        size_t from = len >= 3 ? len - 3 : 0;
        len += (size_t)r;
        head[len] = '\0';
        for (size_t i = from; i + 3 < len; i++)
            if (memcmp(head + i, "\r\n\r\n", 4) == 0) {
                end = i + 4;
                break;
            }
    }

    /* "METHOD /path HTTP/1.1" */
    const char *sp = strchr(head, ' ');
    if (sp && (size_t)(sp - head) < sizeof(req->method)) {
        memcpy(req->method, head, (size_t)(sp - head));
        req->method[sp - head] = '\0';
    }
    if (sp) {
        const char *sp2 = strchr(sp + 1, ' ');
        size_t      n   = sp2 ? (size_t)(sp2 - sp - 1) : 0;
        if (n && n < sizeof(req->path)) {
            memcpy(req->path, sp + 1, n);
            req->path[n] = '\0';
        }
    }

    size_t hlen = end < sizeof(req->headers) ? end : sizeof(req->headers) - 1;
    memcpy(req->headers, head, hlen);
    req->headers[hlen] = '\0';

    /* The metadata server refuses to answer without this header, and so does
     * the stub: forgetting it is exactly the bug worth catching. */
    req->metadata_flavor = strcasestr(head, "metadata-flavor: google") != nullptr;

    const char *cl = strcasestr(head, "content-length:");
    if (cl)
        req->body_len = strtol(cl + 15, nullptr, 10);

    size_t have = len - end;
    if (have > (size_t)req->body_len)
        have = (size_t)req->body_len;
    if (bodycap) {
        size_t take = have < bodycap - 1 ? have : bodycap - 1;
        memcpy(bodybuf, head + end, take);
        req->body_have = take;
    }

    long long paced_from = pace_us ? stub_mono_us() : 0;
    long long paced_nth  = 0;
    while (have < (size_t)req->body_len) {
        char   chunkbuf[65536];
        size_t chunk = (size_t)req->body_len - have;
        if (chunk > sizeof(chunkbuf))
            chunk = sizeof(chunkbuf);
        if (pace_us) {
            long long due = paced_from + ++paced_nth * (long long)pace_us;
            long long now = stub_mono_us();
            if (now < due)
                usleep((useconds_t)(due - now));
        }
        ssize_t r = read(fd, chunkbuf, chunk);
        if (r <= 0)
            return false;
        if (bodycap && req->body_have + 1 < bodycap) {
            size_t room = bodycap - 1 - req->body_have;
            size_t take = (size_t)r < room ? (size_t)r : room;
            memcpy(bodybuf + req->body_have, chunkbuf, take);
            req->body_have += take;
        }
        have += (size_t)r;
    }
    if (bodycap)
        bodybuf[req->body_have] = '\0';
    return true;
}

static const char *stub_reason(int status)
{
    switch (status) {
    case 200: return "OK";
    case 204: return "No Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 307: return "Temporary Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 413: return "Payload Too Large";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    default:  return "Something";
    }
}

static bool write_whole(int fd, const char *p, size_t n)
{
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w <= 0)
            return false;
        p += w;
        n -= (size_t)w;
    }
    return true;
}

/* `resp`, a head, with a header of `pad` bytes after its status line; the
 * end of the head follows a moment after the rest, so a client has read past
 * any limit of its own before it sees one. */
static bool write_padded_head(int fd, const char *resp, size_t n, unsigned long pad)
{
    size_t first = 0;
    while (first + 1 < n && !(resp[first] == '\r' && resp[first + 1] == '\n'))
        first++;
    first += 2;
    if (first > n || !write_whole(fd, resp, first) || !write_whole(fd, "X-Pad: ", 7))
        return false;
    static char filler[4096];
    memset(filler, 'p', sizeof(filler));
    while (pad) {
        size_t k = pad < sizeof(filler) ? pad : sizeof(filler);
        if (!write_whole(fd, filler, k))
            return false;
        pad -= k;
    }
    usleep(200 * 1000);
    return write_whole(fd, "\r\n", 2) && write_whole(fd, resp + first, n - first);
}

/* An answer cut short after its head and a hundred bytes of its body
 * (it_stub_cut_answer). The caller closes `fd` after it, which for
 * IT_CUT_RESET resets the connection. */
static void stub_cut_answer(int fd, int status, it_cut how)
{
    char head[256];
    int  n;
    if (how == IT_CUT_CHUNKED)
        n = snprintf(head, sizeof(head),
                     "HTTP/1.1 %d %s\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
                     "1000\r\n",
                     status, stub_reason(status));
    else if (how == IT_CUT_RESET)
        n = snprintf(head, sizeof(head),
                     "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n",
                     status, stub_reason(status));
    else
        n = snprintf(head, sizeof(head),
                     "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Type: text/plain\r\n"
                     "Content-Length: 4096\r\n\r\n",
                     status, stub_reason(status));
    char part[100];
    memset(part, 'c', sizeof(part));
    if (!write_whole(fd, head, (size_t)n) || !write_whole(fd, part, sizeof(part)))
        return;
    if (how == IT_CUT_HOLD) {
        /* Until the client gives up on the rest, which its deadline makes
         * it do. */
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        char          drain[512];
        while (poll(&pfd, 1, 60000) > 0 && read(fd, drain, sizeof(drain)) > 0) {
        }
        return;
    }
    /* What was sent is read before the connection ends under it. */
    usleep(200 * 1000);
    if (how == IT_CUT_RESET) {
        struct linger lg = { .l_onoff = 1, .l_linger = 0 };
        setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
    }
}

/* The metadata server's answers. Values are fixed because the tests assert on
 * them; the token changes each time so a refresh is visible. */
static int stub_metadata_body(const it_stub *s, const char *path, unsigned token_no, char *out,
                              size_t cap)
{
    static const struct {
        const char *path;
        const char *body;
    } FACTS[] = {
        { "/computeMetadata/v1/project/project-id", "it-project" },
        { "/computeMetadata/v1/instance/attributes/cluster-name", "it-cluster" },
        { "/computeMetadata/v1/instance/attributes/cluster-location", "europe-west3" },
        { "/computeMetadata/v1/instance/name", "it-node" },
        { "/computeMetadata/v1/instance/zone", "projects/424242/zones/europe-west3-a" },
    };

    for (size_t i = 0; i < _Countof(FACTS); i++)
        if (strcmp(path, FACTS[i].path) == 0)
            return snprintf(out, cap, "%s", FACTS[i].body);

    if (strcmp(path, "/computeMetadata/v1/instance/service-accounts/default/token") == 0) {
        static char   pad[8192];
        unsigned long n = stub_read_count(s, "tokenpad");
        if (n >= sizeof(pad))
            n = sizeof(pad) - 1;
        memset(pad, 'x', n);
        pad[n] = '\0';
        unsigned long broken = stub_read_count(s, "tokenbreak");
        return snprintf(out, cap,
                        "{\"access_token\":\"it-token-%u%s%s\",\"expires_in\":%d,"
                        "\"token_type\":\"Bearer\"}",
                        token_no, pad, broken && token_no >= broken ? "\\r\\nX-Injected: 1" : "",
                        stub_read_ttl(s));
    }

    return -1; /* 404 */
}

/* One connection at a time, one request per connection. Every response says
 * Connection: close, and deliberately: the serve loop below is serial, and a
 * client that held an idle keep-alive connection between polls -- which is
 * what http.c does -- would own the stub while every other client waited in
 * the listen backlog. Three clients share this stub in control-plane
 * scenarios (the pod watch, the override store, the LogConfig watch);
 * closing per request is what lets them take turns. */

/* --------------------------------------------------------------- gRPC -- */

/* How the parent tells the child what to answer: "<grpc-status> <trailers
 * only>", written by it_stub_grpc_reply and re-read per request so a scenario
 * can change it mid-run. */
static void grpc_read_reply(const it_stub *s, int *code, bool *trailers_only)
{
    char   text[64];
    size_t n = stub_read_file(s, "grpc", text, sizeof(text));

    *code          = 0;
    *trailers_only = false;
    if (n == 0)
        return;

    int c = 0, t = 0;
    if (sscanf(text, "%d %d", &c, &t) >= 1) {
        *code          = c;
        *trailers_only = t != 0;
    }
}

#if LOGAGENT_HAVE_H2

/* A gRPC server, from the same nghttp2 the agent links. It exists because
 * every other stub in this file is a printf of a protocol that happens to be
 * text, and HTTP/2 is not: a hand-written frame stream would be a second
 * implementation of the thing under test, agreeing with the client's bugs.
 *
 * It answers one call per connection and closes, like the HTTP stub above and
 * for the same reason -- the accept loop is serial.
 */

typedef struct {
    it_stub *s;
    int32_t  stream_id;
    char    *msg;      /* the request message, prefix stripped */
    size_t   cap;
    size_t   len;
    bool     overflow; /* more arrived than there was room for */
    size_t   seen;     /* bytes of DATA, including the five-byte prefix */
    bool     answered;
    bool     bad_frame; /* it_stub_grpc_bad_frame: the call is answered with one */
    /* The request headers, in the same "Name: value" shape the HTTP stub
     * captures, so it_stub_last_header() reads either mode. HPACK means they
     * arrive decoded one at a time rather than as a block to save whole. */
    char     hdrs[4096];
    size_t   hdrs_len;
    /* The names of those that arrived never-indexed, one per line. */
    char     noindex[1024];
    size_t   noindex_len;
    /* The first byte of the five-byte frame prefix: whether gRPC says this
     * message is compressed. Stripped from the body, so a scenario that wants
     * it has to be given it. */
    unsigned char flag;
    bool          have_flag;
    /* The response message still to send, for a scenario that asked for a
     * long one (it_stub_reply_bytes): its prefix first, then filler. */
    unsigned long long reply_left;
    bool               reply_prefixed;
    /* Or the message a scenario set (it_stub_set_reply), prefix and all, and
     * how much of it has gone. */
    const uint8_t *reply;
    size_t         reply_len, reply_off;
    /* The answer's trailers, which end its stream: sent from the read
     * callback that ends the message (grpc_end_message), because submitted
     * ahead of it nghttp2 sends them first, and the stream ends with no
     * message at all. The values they point to live here, or in
     * grpc_answer's static details buffer. */
    nghttp2_nv trailers[5];
    size_t     trailer_count;
    char       code_text[16];
    char       pushback[64];
    /* it_stub_grpc_early: answered on the message's first piece, and hung
     * up on once the answer is out. */
    bool early;
    bool hang_up;
} grpc_conn;

static int grpc_on_header(nghttp2_session *sess, const nghttp2_frame *frame,
                          const uint8_t *name, size_t namelen, const uint8_t *value,
                          size_t valuelen, uint8_t flags, void *ud)
{
    (void)sess;
    (void)frame;
    grpc_conn *gc = ud;

    if ((flags & NGHTTP2_NV_FLAG_NO_INDEX) && gc->noindex_len + namelen + 2 < sizeof(gc->noindex)) {
        memcpy(gc->noindex + gc->noindex_len, name, namelen);
        gc->noindex_len += namelen;
        gc->noindex[gc->noindex_len++] = '\n';
        gc->noindex[gc->noindex_len]   = '\0';
    }

    size_t need = namelen + 2 + valuelen + 2;
    if (gc->hdrs_len + need >= sizeof(gc->hdrs))
        return 0; /* a header block past the capture is not a test failure */
    memcpy(gc->hdrs + gc->hdrs_len, name, namelen);
    gc->hdrs_len += namelen;
    gc->hdrs[gc->hdrs_len++] = ':';
    gc->hdrs[gc->hdrs_len++] = ' ';
    memcpy(gc->hdrs + gc->hdrs_len, value, valuelen);
    gc->hdrs_len += valuelen;
    gc->hdrs[gc->hdrs_len++] = '\r';
    gc->hdrs[gc->hdrs_len++] = '\n';
    gc->hdrs[gc->hdrs_len]   = '\0';
    return 0;
}

/* How many filler response headers to send ahead of the trailers, so that a
 * scenario can push grpc-status past a client's header table. */
static int stub_grpc_pad(const it_stub *s)
{
    char   text[32];
    size_t n = stub_read_file(s, "grpcpad", text, sizeof(text));
    return n ? atoi(text) : 0;
}

static size_t stub_grpc_long(const it_stub *s)
{
    char   text[32];
    size_t n = stub_read_file(s, "grpclong", text, sizeof(text));
    size_t v = n ? (size_t)strtoull(text, nullptr, 10) : 0;
    return v > IT_GRPC_LONG_HEADER_MAX ? IT_GRPC_LONG_HEADER_MAX : v;
}

/* EOF but not END_STREAM: the trailers end the stream, and they go now,
 * behind the message. */
static void grpc_end_message(nghttp2_session *sess, int32_t stream_id, grpc_conn *gc,
                             uint32_t *data_flags)
{
    *data_flags |= NGHTTP2_DATA_FLAG_EOF | NGHTTP2_DATA_FLAG_NO_END_STREAM;
    nghttp2_submit_trailer(sess, stream_id, gc->trailers, gc->trailer_count);
}

static nghttp2_ssize grpc_body_read(nghttp2_session *sess, int32_t stream_id, uint8_t *out,
                                    size_t length, uint32_t *data_flags,
                                    nghttp2_data_source *source, void *ud)
{
    (void)ud;

    /* A message of the length a scenario asked for and no content to speak
     * of, for a case about an answer longer than its reader will take. */
    grpc_conn *gc = source->ptr;
    if ((gc->reply_left || !gc->reply_prefixed) && stub_read_count(gc->s, "replybytes")) {
        size_t n = 0;
        if (!gc->reply_prefixed) {
            if (length < 5)
                return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            unsigned long long want = stub_read_count(gc->s, "replybytes");
            out[0] = 0;
            out[1] = (uint8_t)(want >> 24);
            out[2] = (uint8_t)(want >> 16);
            out[3] = (uint8_t)(want >> 8);
            out[4] = (uint8_t)want;
            gc->reply_prefixed = true;
            gc->reply_left     = want;
            n                  = 5;
        }
        size_t put = length - n < gc->reply_left ? length - n : (size_t)gc->reply_left;
        memset(out + n, 'x', put);
        gc->reply_left -= put;
        if (gc->reply_left == 0)
            grpc_end_message(sess, stream_id, gc, data_flags);
        return (nghttp2_ssize)(n + put);
    }

    /* The message the scenario set, or one WriteLogEntriesResponse, which has
     * no fields: five bytes of frame header and a zero-length message. */
    size_t put = gc->reply_len - gc->reply_off < length ? gc->reply_len - gc->reply_off : length;
    memcpy(out, gc->reply + gc->reply_off, put);
    gc->reply_off += put;
    if (gc->reply_off == gc->reply_len)
        grpc_end_message(sess, stream_id, gc, data_flags);
    return (nghttp2_ssize)put;
}

/* Standard base64 with padding, for grpc-status-details-bin. */
static size_t grpc_b64(char *out, size_t cap, const unsigned char *in, size_t n)
{
    static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t            o   = 0;

    for (size_t i = 0; i < n; i += 3) {
        uint32_t v    = (uint32_t)in[i] << 16;
        size_t   have = 1;
        if (i + 1 < n) {
            v |= (uint32_t)in[i + 1] << 8;
            have = 2;
        }
        if (i + 2 < n) {
            v |= in[i + 2];
            have = 3;
        }
        if (o + 4 >= cap)
            break;
        out[o++] = A[(v >> 18) & 0x3f];
        out[o++] = A[(v >> 12) & 0x3f];
        out[o++] = have > 1 ? A[(v >> 6) & 0x3f] : '=';
        out[o++] = have > 2 ? A[v & 0x3f] : '=';
    }
    out[o] = '\0';
    return o;
}

#define GRPC_NV(n, v)                                                                              \
    {                                                                                              \
        (uint8_t *)(n), (uint8_t *)(v), strlen(n), strlen(v), NGHTTP2_NV_FLAG_NONE                  \
    }

static void grpc_answer(nghttp2_session *sess, grpc_conn *gc, int32_t stream_id)
{
    if (gc->answered)
        return;
    gc->answered = true;

    /* Held: the call is never answered, and the serving loop pings. */
    if (stub_read_count(gc->s, "pingms"))
        return;
    /* Or the serving loop breaks the protocol instead. */
    if (stub_read_count(gc->s, "badframe")) {
        gc->bad_frame = true;
        return;
    }

    int  http = stub_read_status(gc->s);
    int  code = 0;
    bool trailers_only = false;
    grpc_read_reply(gc->s, &code, &trailers_only);

    /* A message past the limit a scenario set is answered as a proxy in
     * front of the service would: with its HTTP status and nothing else. */
    unsigned long maxbody = stub_read_count(gc->s, "maxbody");
    if (maxbody && gc->seen >= 5 && gc->seen - 5 > maxbody)
        http = (int)stub_read_count(gc->s, "maxstatus");

    /* What arrived, not what fitted: the capture buffer is bounded and a
     * scenario that pushes a batch through this still wants the byte count to
     * be the truth. */
    stub_note(gc->s, (unsigned long long)(gc->seen >= 5 ? gc->seen - 5 : 0),
              http == 0 ? 200 : http);
    stub_save_body(gc->s, gc->msg, gc->len);
    /* The compressed flag joins the headers rather than getting a file of its
     * own: it is one more thing the request said about itself, and a scenario
     * asking about it is asking the same kind of question. */
    if (gc->have_flag && gc->hdrs_len + 32 < sizeof(gc->hdrs))
        gc->hdrs_len += (size_t)snprintf(gc->hdrs + gc->hdrs_len,
                                         sizeof(gc->hdrs) - gc->hdrs_len,
                                         "x-grpc-compressed-flag: %u\r\n", gc->flag);
    stub_write_file(gc->s, "headers", gc->hdrs);
    stub_write_file(gc->s, "noindex", gc->noindex_len ? gc->noindex : "");
    /* Cleared here rather than when the next request's HEADERS frame lands,
     * because by then its own headers have already been captured. */
    gc->hdrs_len    = 0;
    gc->noindex_len = 0;
    gc->hdrs[0]  = '\0';

    char http_status[8];
    snprintf(http_status, sizeof(http_status), "%d", http == 0 ? 200 : http);
    char *code_text = gc->code_text;
    snprintf(code_text, sizeof(gc->code_text), "%d", code);

    /* As much as a scenario may set (it_stub_grpc_reply), and its base64. */
    static unsigned char raw[IT_GRPC_DETAILS_MAX + 1];
    static char          details[(IT_GRPC_DETAILS_MAX + 2) / 3 * 4 + 8];
    details[0]     = '\0';
    size_t raw_len = stub_read_file(gc->s, "details", (char *)raw, sizeof(raw));
    if (raw_len)
        grpc_b64(details, sizeof(details), raw, raw_len);

    /* Refused outright: the stream is reset with nothing said, which is how a
     * server that has sent GOAWAY treats a stream it will not take. */
    char rst[8] = "";
    if (stub_read_file(gc->s, "rst", rst, sizeof(rst)) && (rst[0] == '1' || rst[0] == '2')) {
        nghttp2_submit_rst_stream(sess, NGHTTP2_FLAG_NONE, stream_id,
                                  rst[0] == '1' ? NGHTTP2_REFUSED_STREAM : NGHTTP2_NO_ERROR);
        return;
    }

    char *pushback = gc->pushback;
    pushback[0]    = '\0';
    size_t pn      = stub_read_file(gc->s, "pushback", pushback, sizeof(gc->pushback));
    while (pn > 0 && (pushback[pn - 1] == '\n' || pushback[pn - 1] == '\r'))
        pushback[--pn] = '\0';

    /* A non-200 never carries a gRPC status: the call did not reach the
     * service, and the client is required to make one up from the HTTP status
     * alone. Sending one here would test the wrong path. */
    if (http != 0 && http != 200) {
        const nghttp2_nv nva[] = { GRPC_NV(":status", http_status) };
        nghttp2_submit_response2(sess, stream_id, nva, 1, nullptr);
        return;
    }

    if (trailers_only) {
        nghttp2_nv nva[4] = {
            GRPC_NV(":status", "200"),
            GRPC_NV("content-type", "application/grpc"),
            GRPC_NV("grpc-status", code_text),
        };
        /* A status below zero is a scenario asking for none to be sent. */
        size_t n = code < 0 ? 2 : 3;
        if (details[0])
            nva[n++] = (nghttp2_nv)GRPC_NV("grpc-status-details-bin", details);
        nghttp2_submit_response2(sess, stream_id, nva, n, nullptr);
        return;
    }

    /* Enough response headers to fill any client's table, when a scenario
     * asks: a proxy in front of a receiver adds its own, and the trailers
     * that carry grpc-status arrive after all of them. */
    enum { GRPC_PAD_MAX = 96 };
    nghttp2_nv head[3 + GRPC_PAD_MAX];
    char       pad_names[GRPC_PAD_MAX][24];
    head[0]     = (nghttp2_nv)GRPC_NV(":status", "200");
    head[1]     = (nghttp2_nv)GRPC_NV("content-type", "application/grpc");
    size_t nh   = 2;
    int    pads = stub_grpc_pad(gc->s);
    for (int i = 0; i < pads && nh < 2 + GRPC_PAD_MAX; i++, nh++) {
        snprintf(pad_names[i], sizeof(pad_names[i]), "x-filler-%03d", i);
        head[nh] = (nghttp2_nv)GRPC_NV(pad_names[i], "y");
    }
    /* it_stub_grpc_long_header: '~' is thirteen bits in HPACK's Huffman code,
     * so nghttp2 sends the value as it is and its length on the wire is the
     * length asked for. */
    size_t longn = stub_grpc_long(gc->s);
    if (longn) {
        static char longv[IT_GRPC_LONG_HEADER_MAX + 1];
        memset(longv, '~', longn);
        longv[longn] = '\0';
        head[nh++]   = (nghttp2_nv)GRPC_NV("x-long", longv);
    }
    nghttp2_nv *trailers = gc->trailers;
    trailers[0]          = code < 0 ? (nghttp2_nv)GRPC_NV("x-status", "none was sent")
                                    : (nghttp2_nv)GRPC_NV("grpc-status", code_text);
    size_t nt = 1;
    if (code > 0)
        trailers[nt++] = (nghttp2_nv)GRPC_NV("grpc-message", "the stub said so");
    if (details[0])
        trailers[nt++] = (nghttp2_nv)GRPC_NV("grpc-status-details-bin", details);
    if (pushback[0])
        trailers[nt++] = (nghttp2_nv)GRPC_NV("grpc-retry-pushback-ms", pushback);
    gc->trailer_count = nt;

    /* The message, framed: what a scenario set, or nothing at all. */
    static uint8_t message[5 + 64 * 1024];
    size_t mlen = stub_read_file(gc->s, "reply", (char *)message + 5, sizeof(message) - 5);
    message[0]  = 0;
    message[1]  = (uint8_t)(mlen >> 24);
    message[2]  = (uint8_t)(mlen >> 16);
    message[3]  = (uint8_t)(mlen >> 8);
    message[4]  = (uint8_t)mlen;
    gc->reply          = message;
    gc->reply_len      = 5 + mlen;
    gc->reply_off      = 0;
    gc->reply_left     = 0;
    gc->reply_prefixed = false;
    const nghttp2_data_provider2 prd = { .source = { .ptr = gc }, .read_callback = grpc_body_read };
    nghttp2_submit_response2(sess, stream_id, head, nh, &prd);
}

static int grpc_on_data(nghttp2_session *sess, uint8_t flags, int32_t stream_id,
                        const uint8_t *data, size_t len, void *ud)
{
    (void)sess;
    (void)flags;
    (void)stream_id;
    grpc_conn *gc = ud;

    /* Drop the five-byte frame header so what a scenario asserts on is the
     * protobuf message, the way it asserts on JSON in the HTTP stub. */
    size_t skip = 0;
    if (gc->seen < 5) {
        if (gc->seen == 0 && len > 0) {
            gc->flag      = data[0];
            gc->have_flag = true;
        }
        skip = 5 - gc->seen;
        if (skip > len)
            skip = len;
    }
    gc->seen += len;
    data += skip;
    len -= skip;

    if (gc->len + len > gc->cap) {
        gc->overflow = true;
        len          = gc->cap - gc->len;
    }
    memcpy(gc->msg + gc->len, data, len);
    gc->len += len;
    return 0;
}

static int grpc_on_frame_recv(nghttp2_session *sess, const nghttp2_frame *frame, void *ud)
{
    grpc_conn *gc = ud;

    if (frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
        /* HTTP/2 connections are long-lived and the agent keeps one for the
         * life of the sink, so this serves call after call on the same socket
         * -- which is also the only way a scenario can prove it is reused. */
        gc->stream_id = frame->hd.stream_id;
        gc->len       = 0;
        gc->seen      = 0;
        gc->overflow  = false;
        gc->answered  = false;
        gc->have_flag = false;
        /* The headers are deliberately NOT cleared here. nghttp2 delivers each
         * one to on_header as it is decoded, which is *before* this fires for
         * the frame they came in -- so clearing here would throw away exactly
         * what was just captured. They are cleared once they have been
         * written out, at the end of grpc_answer(). */
    }

    if ((frame->hd.type == NGHTTP2_DATA || frame->hd.type == NGHTTP2_HEADERS) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM))
        grpc_answer(sess, gc, frame->hd.stream_id);
    else if (gc->early && frame->hd.type == NGHTTP2_DATA && !gc->answered) {
        grpc_answer(sess, gc, frame->hd.stream_id);
        gc->hang_up = true;
    }

    return 0;
}

/* Serves one gRPC call on `fd`, then returns. */
static void stub_serve_grpc(it_stub *s, int fd, char *body, size_t bodycap)
{
    nghttp2_session_callbacks *cbs = nullptr;
    if (nghttp2_session_callbacks_new(&cbs) != 0)
        return;
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, grpc_on_data);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, grpc_on_frame_recv);
    nghttp2_session_callbacks_set_on_header_callback(cbs, grpc_on_header);

    grpc_conn gc = { .s         = s,
                     .stream_id = -1,
                     .msg       = body,
                     .cap       = bodycap,
                     .early     = stub_read_count(s, "grpcearly") != 0 };

    /* Early, the window stays what it starts as: the client has 64 KB to
     * send and then waits, part way through a longer request. And trailers as
     * long as the details a scenario may set: nghttp2 sends no header block
     * past 64 KB unless told it may. */
    nghttp2_option *opt = nullptr;
    if (nghttp2_option_new(&opt) == 0) {
        if (gc.early)
            nghttp2_option_set_no_auto_window_update(opt, 1);
        nghttp2_option_set_max_send_header_block_length(opt, 2 * IT_GRPC_DETAILS_MAX +
                                                                 IT_GRPC_LONG_HEADER_MAX);
    }
    nghttp2_session *sess = nullptr;
    int              rv   = nghttp2_session_server_new2(&sess, cbs, &gc, opt);
    nghttp2_option_del(opt);
    nghttp2_session_callbacks_del(cbs);
    if (rv != 0)
        return;

    const nghttp2_settings_entry iv[] = {
        { NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 4 },
    };
    nghttp2_submit_settings(sess, NGHTTP2_FLAG_NONE, iv, 1);

    for (;;) {
        /* Everything nghttp2 wants to say, said. */
        for (;;) {
            const uint8_t *out = nullptr;
            nghttp2_ssize  n   = nghttp2_session_mem_send2(sess, &out);
            if (n <= 0)
                break;
            size_t off = 0;
            while (off < (size_t)n) {
                ssize_t w = write(fd, out + off, (size_t)n - off);
                if (w <= 0)
                    goto done;
                off += (size_t)w;
            }
        }

        if (!nghttp2_session_want_read(sess) && !nghttp2_session_want_write(sess))
            break;

        if (gc.bad_frame) {
            /* WINDOW_UPDATE on stream 0 with an increment of 0: length 4,
             * type 8, no flags. A connection error, which the client ends
             * the session for; then whatever it sends is read and thrown
             * away, the connection open, until it hangs up. */
            static const uint8_t frame[13] = { 0, 0, 4, 8 };
            if (write(fd, frame, sizeof(frame)) != (ssize_t)sizeof(frame))
                break;
            struct pollfd pfd = { .fd = fd, .events = POLLIN };
            uint8_t       drain[8192];
            while (poll(&pfd, 1, 30000) > 0 && read(fd, drain, sizeof(drain)) > 0) {
            }
            break;
        }

        if (gc.hang_up) {
            /* The answer is out. A FIN, and what the client still sends is
             * read and thrown away until it hangs up too. */
            shutdown(fd, SHUT_WR);
            struct pollfd pfd = { .fd = fd, .events = POLLIN };
            uint8_t       drain[8192];
            while (poll(&pfd, 1, 5000) > 0 && read(fd, drain, sizeof(drain)) > 0) {
            }
            break;
        }

        /* A PING whenever the client has been quiet for the interval. */
        unsigned long ping_ms = stub_read_count(s, "pingms");
        if (ping_ms) {
            struct pollfd pfd = { .fd = fd, .events = POLLIN };
            int           pr  = poll(&pfd, 1, (int)ping_ms);
            if (pr < 0 && errno != EINTR)
                break;
            if (pr == 0)
                nghttp2_submit_ping(sess, NGHTTP2_FLAG_NONE, nullptr);
            if (pr <= 0)
                continue;
        }

        uint8_t in[8192];
        ssize_t r = read(fd, in, sizeof(in));
        if (r <= 0)
            break;
        if (nghttp2_session_mem_recv2(sess, in, (size_t)r) < 0)
            break;
    }

done:
    nghttp2_session_del(sess);
}

#endif /* LOGAGENT_HAVE_H2 */

/* ---- IT_STUB_PARALLEL ----------------------------------------------------- */

typedef struct {
    int      fd;
    char    *buf;
    size_t   have, cap;
    size_t   head;      /* bytes of request line and headers, once they are in */
    size_t   need;      /* head plus Content-Length */
    bool     held;      /* a whole request, waiting for its answer */
    uint64_t answer_ms; /* when it gets one */
} par_conn;

static uint64_t par_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void par_close(par_conn *c)
{
    close(c->fd);
    free(c->buf);
    *c = (par_conn){ .fd = -1 };
}

/* Whether the bytes so far are a whole request; sets head and need on the
 * way. Only what the agent's own client sends: a Content-Length, no chunks. */
static bool par_whole(par_conn *c)
{
    if (!c->head) {
        if (c->have < 4)
            return false;
        const char *end = memmem(c->buf, c->have, "\r\n\r\n", 4);
        if (!end)
            return false;
        c->head = (size_t)(end - c->buf) + 4;
        c->need = c->head;
        for (const char *p = c->buf; p < end;) {
            const char *eol = memmem(p, (size_t)(end - p) + 2, "\r\n", 2);
            if (!eol)
                break;
            if ((size_t)(eol - p) > 15 && strncasecmp(p, "Content-Length:", 15) == 0)
                c->need = c->head + (size_t)strtoul(p + 15, nullptr, 10);
            p = eol + 2;
        }
    }
    return c->have >= c->need;
}

static unsigned long par_occurrences(const char *body, size_t len, const char *needle)
{
    size_t        nlen = strlen(needle);
    unsigned long n    = 0;
    if (!nlen)
        return 0;
    for (const char *p = body, *end = body + len;
         (p = memmem(p, (size_t)(end - p), needle, nlen)) != nullptr; p += nlen)
        n++;
    return n;
}

static int stub_bulk_reply(const it_stub *s, const char *body, size_t len, char *out, size_t cap);

static void par_answer(const it_stub *s, par_conn *c)
{
    int status = stub_read_status(s);
    if (status == IT_STUB_HANG) {
        /* Never: held until the client gives up or the scenario ends. */
        c->answer_ms = UINT64_MAX;
        return;
    }
    const char *body  = c->buf + c->head;
    size_t      blen  = c->need - c->head;
    bool        taken = status >= 200 && status < 300;

    stub_note(s, (unsigned long long)blen, status);
    stub_save_body(s, body, blen);
    if (taken && stub_read_count(s, "keep"))
        stub_keep(s, body, blen, nullptr);
    if (taken) {
        char needle[128];
        if (stub_read_file(s, "needle", needle, sizeof(needle)))
            stub_write_u64(s, "counted",
                           stub_read_count(s, "counted") + par_occurrences(body, blen, needle));
    }

    /* A _bulk answer document by document, when a scenario set a rule
     * (it_stub_bulk_rule); what it_stub_set_reply() gave, for a destination
     * whose yes has a shape; "{}" otherwise, and nothing with a 204. */
    static char text[512 * 1024];
    text[0] = '\0';
    if (status == 200 && stub_bulk_reply(s, body, blen, text, sizeof(text)) > 0) {
        /* answered document by document */
    } else if (status == 200) {
        if (!stub_read_file(s, "reply", text, 512))
            snprintf(text, sizeof(text), "{}");
        else if (strcmp(text, "(nothing)") == 0)
            text[0] = '\0';
    } else if (!taken) {
        snprintf(text, sizeof(text), "stub says %d", status);
    }
    static char resp[sizeof(text) + 256];
    /* One write, so that nothing here waits on the client acknowledging the
     * first half of an answer. */
    int n = snprintf(resp, sizeof(resp),
                     "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n\r\n%s", status,
                     taken ? "OK" : "No", status == 200 ? "application/json" : "text/plain",
                     strlen(text), text);
    if (write(c->fd, resp, (size_t)n) != n) {
        par_close(c);
        return;
    }
    /* The connection is kept, and what the client had already sent behind
     * this request, if anything, is the start of its next one. */
    memmove(c->buf, c->buf + c->need, c->have - c->need);
    c->have -= c->need;
    c->head = c->need = 0;
    c->held           = false;
}

static void stub_serve_parallel(const it_stub *s, int lfd)
{
    enum { PAR_MAX = 32 };
    par_conn conn[PAR_MAX];
    for (int i = 0; i < PAR_MAX; i++)
        conn[i] = (par_conn){ .fd = -1 };
    unsigned most = 0;
    unsigned seen = 0; /* whole requests received */

    for (;;) {
        struct pollfd pfd[PAR_MAX + 1];
        int           who[PAR_MAX + 1];
        int           n    = 0;
        uint64_t      now  = par_now_ms();
        int           wait = 1000;
        unsigned      held = 0;

        pfd[n]   = (struct pollfd){ .fd = lfd, .events = POLLIN };
        who[n++] = -1;
        for (int i = 0; i < PAR_MAX; i++) {
            par_conn *c = &conn[i];
            if (c->fd < 0)
                continue;
            if (c->held) {
                held++;
                if (c->answer_ms != UINT64_MAX) {
                    uint64_t left = c->answer_ms > now ? c->answer_ms - now : 0;
                    if (left < (uint64_t)wait)
                        wait = (int)left;
                }
            }
            /* Watched while held too: a client that gives up and hangs up
             * is no longer being held. */
            pfd[n]   = (struct pollfd){ .fd = c->fd, .events = POLLIN };
            who[n++] = i;
        }
        if (held > most) {
            most = held;
            stub_write_u64(s, "atonce", most);
        }

        if (poll(pfd, (nfds_t)n, wait) < 0 && errno != EINTR)
            _exit(1);
        now = par_now_ms();

        for (int k = 0; k < n; k++) {
            if (!(pfd[k].revents & (POLLIN | POLLHUP | POLLERR)))
                continue;
            if (who[k] < 0) {
                int fd = accept(lfd, nullptr, nullptr);
                if (fd < 0)
                    continue;
                int on = 1;
                setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
                stub_write_u64(s, "conns", stub_read_count(s, "conns") + 1);
                int slot = 0;
                while (slot < PAR_MAX && conn[slot].fd >= 0)
                    slot++;
                if (slot == PAR_MAX)
                    close(fd);
                else
                    conn[slot] = (par_conn){ .fd = fd };
                continue;
            }
            par_conn *c = &conn[who[k]];
            if (c->have == c->cap) {
                size_t cap = c->cap ? c->cap * 2 : 64 * 1024;
                char  *p   = realloc(c->buf, cap);
                if (!p) {
                    par_close(c);
                    continue;
                }
                c->buf = p;
                c->cap = cap;
            }
            ssize_t r = read(c->fd, c->buf + c->have, c->cap - c->have);
            if (r <= 0) {
                par_close(c);
                continue;
            }
            c->have += (size_t)r;
        }

        for (int i = 0; i < PAR_MAX; i++) {
            par_conn *c = &conn[i];
            if (c->fd < 0)
                continue;
            if (!c->held && par_whole(c)) {
                unsigned long first = seen++ ? 0 : stub_read_count(s, "firstms");
                c->held             = true;
                c->answer_ms        = now + (first ? first : stub_read_count(s, "delay"));
            }
            if (c->held && c->answer_ms <= now)
                par_answer(s, c);
        }
    }
}

/* A _bulk answer made from the request and the rule a scenario set; see
 * it_stub_bulk_rule(). Its length, or 0 when no rule is in force. */
static int stub_bulk_reply(const it_stub *s, const char *body, size_t len, char *out, size_t cap)
{
    char   rule[512];
    size_t rn = stub_read_file(s, "bulkrule", rule, sizeof(rule) - 1);
    rule[rn]  = '\0';
    int  status = 0;
    char type[128] = "", needle[256] = "";
    if (rn == 0 || sscanf(rule, "%d %127s %255[^\n]", &status, type, needle) < 3 || status == 0)
        return 0;

    size_t      n     = (size_t)snprintf(out, cap, "{\"took\":1,\"errors\":true,\"items\":[");
    const char *p     = body;
    const char *end   = body + len;
    bool        first = true;
    while (p < end && n + 160 < cap) {
        const char *action_end = memchr(p, '\n', (size_t)(end - p));
        if (!action_end)
            break;
        const char *doc     = action_end + 1;
        const char *doc_end = doc < end ? memchr(doc, '\n', (size_t)(end - doc)) : nullptr;
        if (!doc_end)
            doc_end = end;
        bool hit = memmem(p, (size_t)(doc_end - p), needle, strlen(needle)) != nullptr;
        if (hit)
            n += (size_t)snprintf(out + n, cap - n,
                                  "%s{\"create\":{\"status\":%d,\"error\":{\"type\":\"%s\"}}}",
                                  first ? "" : ",", status, type);
        else
            n += (size_t)snprintf(out + n, cap - n, "%s{\"create\":{\"status\":201}}",
                                  first ? "" : ",");
        first = false;
        p     = doc_end < end ? doc_end + 1 : end;
    }
    n += (size_t)snprintf(out + n, cap - n, "]}");
    return (int)n;
}

static void stub_serve(it_stub *s, int lfd)
{
    /* A client that timed out and hung up must surface as a failed write,
     * not as the death of the apiserver every other client still needs. */
    signal(SIGPIPE, SIG_IGN);

    if (s->mode == IT_STUB_PARALLEL) {
        stub_serve_parallel(s, lfd);
        return;
    }

    /* Past the largest request a scenario makes on purpose: a document at
     * the Elasticsearch sink's limit of a mebibyte with its neighbours
     * beside it. */
    static char body[2 * 1024 * 1024];
    unsigned    tokens  = 0;
    unsigned    watches = 0;

    for (;;) {
        int fd = accept(lfd, nullptr, nullptr);
        if (fd < 0) {
            if (errno == EINTR)
                continue;
            _exit(1);
        }

#if LOGAGENT_HAVE_H2
        if (s->mode == IT_STUB_GRPC) {
            /* Accepted connections, which is what tells a reused one from a
             * client that reconnects for every call. The request counter
             * cannot: it counts answered streams, and a reconnecting client
             * answers just as many. */
            stub_write_u64(s, "conns", stub_read_count(s, "conns") + 1);
            int st = stub_read_status(s);
            if (st == IT_STUB_RESET) {
                close(fd);
                continue;
            }
            if (st == IT_STUB_HANG) {
                for (;;)
                    pause();
            }
            stub_serve_grpc(s, fd, body, sizeof(body));
            close(fd);
            continue;
        }
#endif

        if (s->mode == IT_STUB_HTTP)
            stub_write_u64(s, "conns", stub_read_count(s, "conns") + 1);
        unsigned answered_here = 0;
        /* Whether the last answer left the connection open. One that said
         * Connection: close is the client's to close, and is no kept
         * connection whichever side ends it. */
        bool kept_open = false;
        for (;;) {
            int pre = stub_read_status(s);

            /* The early behavior answers from the headers alone and never
             * drains the body -- the client is still sending when the
             * verdict lands, which is the shape under test. */
            if (pre == IT_STUB_EARLY_HELD) {
                char   hdr[4096];
                size_t have = 0;
                while (have < sizeof(hdr) - 1) {
                    ssize_t r = read(fd, hdr + have, sizeof(hdr) - 1 - have);
                    if (r <= 0)
                        break;
                    have += (size_t)r;
                    hdr[have] = '\0';
                    if (strstr(hdr, "\r\n\r\n"))
                        break;
                }
                stub_note(s, 0, 503);
                const char *r503 = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";
                (void)!write(fd, r503, strlen(r503));
                /* From here on it answers. */
                it_stub_respond(s, 200);
                /* Held, unread, for as long as the client keeps it: the next
                 * connection is not accepted until this one is let go. */
                struct pollfd held = { .fd = fd, .events = POLLRDHUP };
                (void)poll(&held, 1, 15000);
                break;
            }

            if (pre == IT_STUB_EARLY) {
                char   hdr[4096];
                size_t have = 0;
                while (have < sizeof(hdr) - 1) {
                    ssize_t r = read(fd, hdr + have, sizeof(hdr) - 1 - have);
                    if (r <= 0)
                        break;
                    have += (size_t)r;
                    hdr[have] = '\0';
                    if (strstr(hdr, "\r\n\r\n"))
                        break;
                }
                stub_note(s, 0, 413);
                const char *r413 = "HTTP/1.1 413 Content Too Large\r\nConnection: close\r\n"
                                   "Content-Length: 0\r\n\r\n";
                (void)!write(fd, r413, strlen(r413));
                break;
            }

            /* A kept connection waits for its next request, for the client
             * to close it, or for the stub's own idle close: see
             * it_stub_keep_conns(). */
            unsigned long idle = s->mode == IT_STUB_HTTP && answered_here > 0 && kept_open
                                     ? stub_read_count(s, "keepconns")
                                     : 0;
            if (idle) {
                struct pollfd kept = { .fd = fd, .events = POLLIN };
                int           pr   = poll(&kept, 1, (int)idle);
                char          peek;
                if (pr == 0) {
                    stub_write_u64(s, "serverclosed", stub_read_count(s, "serverclosed") + 1);
                    break;
                }
                if (pr > 0 && recv(fd, &peek, 1, MSG_PEEK) <= 0) {
                    stub_write_u64(s, "clientclosed", stub_read_count(s, "clientclosed") + 1);
                    break;
                }
            }

            stub_req req;
            if (!stub_read_request(fd, &req, body, sizeof(body), pre == IT_STUB_SLOW ? 10000 : 0))
                break;
            kept_open = false;

            /* A kept connection closed as the next request crossed it: see
             * it_stub_drop_kept(). */
            unsigned long drop = s->mode == IT_STUB_HTTP ? stub_read_count(s, "dropkept") : 0;
            if (answered_here++ > 0 && drop > 0) {
                stub_write_u64(s, "dropkept", drop - 1);
                stub_write_u64(s, "keptdropped", stub_read_count(s, "keptdropped") + 1);
                break;
            }

            int status = stub_read_status(s);
            if (status == IT_STUB_SLOW)
                status = 200; /* taken slowly, and then taken */

            /* A body past what the stub was told to take, refused the way
             * Loki refuses a push over its message limit. Read as counts,
             * because a stub that was never told a limit has no file, and
             * that must mean no limit rather than a limit of one byte. */
            char          refusal[200] = "";
            unsigned long maxbody      = stub_read_count(s, "maxbody");
            if (maxbody && req.body_len > (long)maxbody) {
                status = (int)stub_read_count(s, "maxstatus");
                if (status == 500)
                    snprintf(refusal, sizeof(refusal),
                             "rpc error: code = ResourceExhausted desc = grpc: received message "
                             "larger than max (%ld vs. %lu)",
                             req.body_len, maxbody);
                else
                    snprintf(refusal, sizeof(refusal), "stub says %d", status);
            }
            stub_note(s, (unsigned long long)req.body_len, status);
            stub_save_body(s, body, req.body_have);
            stub_save_headers(s, req.headers);
            /* The same record of what was taken that the parallel stub
             * keeps, for a scenario about the order things arrive in. */
            if (status >= 200 && status < 300 && stub_read_count(s, "keep"))
                stub_keep(s, body, req.body_have < sizeof(body) ? req.body_have : sizeof(body),
                          req.headers);

            if (status == IT_STUB_INTERIM) {
                /* RFC 9110: an interim response is not the answer. */
                const char *cont = "HTTP/1.1 100 Continue\r\n\r\n";
                if (write(fd, cont, strlen(cont)) != (ssize_t)strlen(cont))
                    break;
                status = 204;
            }
            if (status == IT_STUB_RESET)
                break;
            if (status == IT_STUB_HANG) {
                /* Hold the connection open and answer nothing, which is what
                 * makes the agent's own request timeout the thing under
                 * test. The parent kills us when the scenario is done. */
                for (;;)
                    pause();
            }

            char resp[8192];
            int  n;

            if (s->mode == IT_STUB_APISERVER && strstr(req.path, "/configmaps")) {
                /* Room for a document whose every byte escapes to six -- and
                 * the object round it, which `payload` is the larger by. */
                static char payload[2 * 1024 * 1024 + 1024];
                static char stored[2 * 1024 * 1024];
                size_t      have = stub_read_file(s, "configmap", stored, sizeof(stored));
                /* `body` is a static buffer reused across requests, so what is
                 * past this request's own bytes belongs to an earlier one. */
                body[req.body_have < sizeof(body) ? req.body_have : sizeof(body) - 1] = '\0';
                unsigned long rv = stub_read_u64(s, "cmrv");

                if (strcmp(req.method, "GET") == 0) {
                    /* Counted on arrival and answered after the pause, so a
                     * test that sees the count move knows the other side has
                     * a read in flight for as long as the pause lasts. */
                    stub_write_u64(s, "cmreads", stub_read_count(s, "cmreads") + 1);
                    unsigned long pause_ms = stub_read_count(s, "cmpause");
                    if (pause_ms)
                        usleep((useconds_t)(pause_ms * 1000));
                    if (!have) {
                        n = snprintf(resp, sizeof(resp),
                                     "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Type: text/plain\r\n"
                                     "Content-Length: 9\r\n\r\nnot found");
                        if (write(fd, resp, (size_t)n) != n)
                            break;
                        continue;
                    }
                    int plen = snprintf(payload, sizeof(payload), CM_SHAPE, rv, stored);
                    n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n"
                                 "Content-Length: %d\r\n\r\n",
                                 plen);
                    if (write(fd, resp, (size_t)n) != n)
                        break;
                    if (write(fd, payload, (size_t)plen) != plen)
                        break;
                    continue;
                }

                /* A PUT names an object that has to exist; only a POST makes
                 * one. Answering the PUT with a creation would hide the case
                 * where a client keeps a version for an object somebody
                 * deleted underneath it. */
                bool replaces = strcmp(req.method, "PUT") == 0;
                bool patches  = strcmp(req.method, "PATCH") == 0;
                if (!have && (replaces || patches)) {
                    n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Type: text/plain\r\n"
                                 "Content-Length: 9\r\n\r\nnot found");
                    if (write(fd, resp, (size_t)n) != n)
                        break;
                    continue;
                }

                /* A patch has to say which kind it is: the apiserver takes
                 * three, and a plain JSON body is none of them. */
                if (patches && !strstr(req.headers, "application/merge-patch+json")) {
                    n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 415 Unsupported Media Type\r\nConnection: close\r\n"
                                 "Content-Type: text/plain\r\nContent-Length: 11\r\n\r\nunsupported");
                    if (write(fd, resp, (size_t)n) != n)
                        break;
                    continue;
                }
                /* A write. The version the client sent has to be the one we
                 * hold, or this is the second of two edits and the first one
                 * is about to be lost -- which is exactly the case an operator
                 * has to be told about rather than have decided for them. */
                if (have) {
                    /* What the object held besides the one key survives a
                     * patch and does not survive a replacement. The stub
                     * keeps only the data block, so it keeps that fact
                     * instead. */
                    stub_write_u64(s, "cmreplaced", replaces ? 1 : 0);

                    char want[64];
                    snprintf(want, sizeof(want), "\"resourceVersion\":\"%lu\"", rv);
                    if (!strstr(body, want)) {
                        n = snprintf(resp, sizeof(resp),
                                     "HTTP/1.1 409 Conflict\r\nConnection: close\r\nContent-Type: text/plain\r\n"
                                     "Content-Length: 8\r\n\r\nconflict");
                        if (write(fd, resp, (size_t)n) != n)
                            break;
                        continue;
                    }
                }

                /* Everything from "data": onward, minus the object's closing
                 * brace: the stub keeps the data block and owns the version,
                 * which is what a real apiserver does. */
                const char *data = strstr(body, "\"data\":");
                if (data) {
                    size_t dlen = strlen(data);
                    while (dlen && data[dlen - 1] != '}')
                        dlen--;
                    if (dlen)
                        dlen--; /* drop the object's own closing brace */
                    if (dlen >= sizeof(stored))
                        dlen = sizeof(stored) - 1;
                    memcpy(stored, data, dlen);
                    stored[dlen] = '\0';
                    stub_write_file(s, "configmap", stored);
                    stub_write_u64(s, "cmrv", ++rv);
                }

                int plen = snprintf(payload, sizeof(payload), CM_SHAPE, rv, stored);
                if (stub_read_count(s, "cmecho"))
                    plen = snprintf(payload, sizeof(payload), "not an object at all");
                n = snprintf(resp, sizeof(resp),
                             "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n"
                             "Content-Length: %d\r\n\r\n",
                             plen);
                if (write(fd, resp, (size_t)n) != n)
                    break;
                if (write(fd, payload, (size_t)plen) != plen)
                    break;
                continue;
            }

            /* The LogConfig API. Before the generic branch, which keys only
             * on watch=1 and would answer a LogConfig LIST with the pod
             * list. An unseeded LIST is a 404 -- the CRD-not-installed case,
             * which the control plane must treat as a working cluster. */
            if (s->mode == IT_STUB_APISERVER && strstr(req.path, "/apis/logagent.dev/")) {
                static char payload[256 * 1024];

                if (strstr(req.path, "/status")) {
                    /* A status patch: captured for the scenario to assert
                     * on, answered with the empty object a client needs --
                     * or refused, when the scenario says so. */
                    body[req.body_have < sizeof(body) ? req.body_have : sizeof(body) - 1] = '\0';
                    stub_append_file(s, "lcstatus", body);
                    stub_write_u64(s, "lcstatuses", stub_read_count(s, "lcstatuses") + 1);
                    unsigned long refuse = stub_read_count(s, "lcstatusrefuse");
                    if (refuse) {
                        n = snprintf(resp, sizeof(resp),
                                     "HTTP/1.1 %lu %s\r\nConnection: close\r\n"
                                     "Content-Type: text/plain\r\nContent-Length: 9\r\n\r\nstub says",
                                     refuse, stub_reason((int)refuse));
                        if (write(fd, resp, (size_t)n) != n)
                            break;
                        continue;
                    }
                    n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n"
                                 "Content-Length: 2\r\n\r\n{}");
                    if (write(fd, resp, (size_t)n) != n)
                        break;
                    continue;
                }

                bool          is_watch = strstr(req.path, "watch=1") != nullptr;
                unsigned long lcwrefuse =
                    is_watch ? stub_read_count(s, "lcwatchstatus") : 0;
                if (lcwrefuse) {
                    int rlen = snprintf(payload, sizeof(payload), "stub says %lu", lcwrefuse);
                    n        = snprintf(resp, sizeof(resp),
                                        "HTTP/1.1 %lu %s\r\nConnection: close\r\n"
                                        "Content-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s",
                                        lcwrefuse, stub_reason((int)lcwrefuse), rlen, payload);
                    if (write(fd, resp, (size_t)n) != n)
                        break;
                    continue;
                }
                if (is_watch) {
                    /* Consumed on delivery: the client rewatches within
                     * 250ms of this stream closing, and an event replayed
                     * onto the next stream would re-create what a DELETED
                     * just removed. One watch, one delivery, like the real
                     * thing -- and the rename is the atomic take, so a test
                     * writing a new event in this very moment lands in a
                     * fresh lcwatch instead of being erased by a
                     * read-then-truncate. */
                    char wpath[600], taken[640];
                    stub_file(s, "lcwatch", wpath, sizeof(wpath));
                    snprintf(taken, sizeof(taken), "%s.taken", wpath);
                    size_t plen = 0;
                    if (rename(wpath, taken) == 0) {
                        FILE *tf = fopen(taken, "r");
                        if (tf) {
                            plen = fread(payload, 1, sizeof(payload) - 1, tf);
                            fclose(tf);
                        }
                        payload[plen] = '\0';
                        (void)unlink(taken);
                    }
                    stub_write_u64(s, "lcwatches", stub_read_count(s, "lcwatches") + 1);
                    n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n");
                    if (write(fd, resp, (size_t)n) != n)
                        break;
                    if (plen && write(fd, payload, plen) != (ssize_t)plen)
                        break;
                    break; /* close, as a real apiserver eventually does */
                }

                unsigned long lcnth = stub_read_count(s, "lclists") + 1;
                stub_write_u64(s, "lclists", lcnth);
                /* Held, when the case says so, until it lets go. Counted
                 * first, which is how the case knows the client is here:
                 * it has taken every answer before this one and can take
                 * none after it for as long as the case looks at it. */
                while (stub_read_count(s, "lclisthold") == lcnth)
                    usleep(10000);
                unsigned long lcrefuse = stub_read_count(s, "lcliststatus");
                unsigned long lcfirst  = stub_read_count(s, "lclistfirst");
                if (lcfirst && lcnth > lcfirst)
                    lcrefuse = 0;
                if (lcrefuse) {
                    int rlen = snprintf(payload, sizeof(payload), "stub says %lu", lcrefuse);
                    n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 %lu %s\r\nConnection: close\r\n"
                                 "Content-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s",
                                 lcrefuse, stub_reason((int)lcrefuse), rlen, payload);
                    if (write(fd, resp, (size_t)n) != n)
                        break;
                    continue;
                }
                size_t plen = stub_read_file(s, "logconfigs", payload, sizeof(payload));
                if (plen == 0) {
                    n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Type: text/plain\r\n"
                                 "Content-Length: 9\r\n\r\nnot found");
                    if (write(fd, resp, (size_t)n) != n)
                        break;
                    continue;
                }
                n = snprintf(resp, sizeof(resp),
                             "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n"
                             "Content-Length: %zu\r\n\r\n",
                             plen);
                if (write(fd, resp, (size_t)n) != n)
                    break;
                if (write(fd, payload, plen) != (ssize_t)plen)
                    break;
                continue;
            }

            /* The namespaces. Before the generic branch, which would answer
             * with the pods; a ConfigMap's path has this one in it and is
             * taken above. A LIST is what the case gave, or no namespace
             * at all; a watch is a stream that ends at once, so a change
             * to the list is seen at the client's next resync. */
            if (s->mode == IT_STUB_APISERVER &&
                (strcmp(req.path, "/api/v1/namespaces") == 0 ||
                 strncmp(req.path, "/api/v1/namespaces?", 19) == 0)) {
                static char   payload[64 * 1024];
                bool          is_watch = strstr(req.path, "watch=1") != nullptr;
                unsigned long refuse   = stub_read_count(s, "nsstatus");
                if (refuse) {
                    int rlen = snprintf(payload, sizeof(payload), "stub says %lu", refuse);
                    n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 %lu %s\r\nConnection: close\r\n"
                                 "Content-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s",
                                 refuse, stub_reason((int)refuse), rlen, payload);
                    if (write(fd, resp, (size_t)n) != n)
                        break;
                    continue;
                }
                if (is_watch) {
                    n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 200 OK\r\nConnection: close\r\n"
                                 "Content-Type: application/json\r\n\r\n");
                    if (write(fd, resp, (size_t)n) != n)
                        break;
                    break;
                }
                size_t plen = stub_read_file(s, "namespaces", payload, sizeof(payload));
                if (plen == 0)
                    plen = (size_t)snprintf(
                        payload, sizeof(payload),
                        "{\"kind\":\"NamespaceList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                        "\"items\":[]}");
                stub_write_u64(s, "nslists", stub_read_count(s, "nslists") + 1);
                n = snprintf(resp, sizeof(resp),
                             "HTTP/1.1 200 OK\r\nConnection: close\r\n"
                             "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n",
                             plen);
                if (write(fd, resp, (size_t)n) != n)
                    break;
                if (write(fd, payload, plen) != (ssize_t)plen)
                    break;
                continue;
            }

            if (s->mode == IT_STUB_APISERVER) {
                static char payload[256 * 1024];
                bool        is_watch = strstr(req.path, "watch=1") != nullptr;

                if (status != 200) {
                    int plen = snprintf(payload, sizeof(payload), "stub says %d", status);
                    n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Type: text/plain\r\n"
                                 "Content-Length: %d\r\n\r\n%s",
                                 status, stub_reason(status), plen, payload);
                    if (write(fd, resp, (size_t)n) != n)
                        break;
                    continue;
                }

                /* Which page, the way the apiserver decides it.
                 *
                 * resourceVersion=0 is served from its watch cache, and that
                 * path ignores `limit` and returns no continue token -- the
                 * whole collection, every time. A consistent read honours
                 * both. A test that could not tell those apart could not tell
                 * whether the control plane is paginating at all, which is
                 * the only thing standing between it and a hundred-megabyte
                 * response on a large cluster.
                 *
                 * Each falls back to "pods" when the case has not set it, so
                 * a scenario that does not care about paging sets one body
                 * and sees it whatever is asked for. */
                const char *which = "pods";
                if (is_watch)
                    which = "watch";
                else if (strstr(req.path, "resourceVersion=0"))
                    which = "podsrv0";
                else if (strstr(req.path, "continue="))
                    which = "pods2";

                size_t plen = stub_read_file(s, which, payload, sizeof(payload));
                if (!is_watch && plen == 0 && strcmp(which, "pods") != 0)
                    plen = stub_read_file(s, "pods", payload, sizeof(payload));
                if (!is_watch && plen == 0)
                    plen = (size_t)snprintf(
                        payload, sizeof(payload),
                        "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                        "\"items\":[]}");

                /* Fat pods, made up page by page: "fatpods" of them with an
                 * annotation of "fatbytes" each, a consistent read honouring
                 * `limit` and `continue` and the watch-cache read
                 * (resourceVersion=0) answering with all of them, as the
                 * apiserver does. */
                unsigned long fat = is_watch ? 0 : stub_read_count(s, "fatpods");
                if (fat) {
                    unsigned long fatbytes = stub_read_count(s, "fatbytes");
                    unsigned long from = 0, limit = fat;
                    const char   *c    = strstr(req.path, "continue=o");
                    if (c)
                        from = strtoul(c + 10, nullptr, 10);
                    const char *l = strstr(req.path, "limit=");
                    if (l && !strstr(req.path, "resourceVersion=0"))
                        limit = strtoul(l + 6, nullptr, 10);
                    if (limit == 0)
                        limit = fat;
                    unsigned long to = from + limit < fat ? from + limit : fat;
                    size_t        cap = (to - from + 1) * (fatbytes + 512) + 512;
                    char         *big = malloc(cap);
                    char         *pad = malloc(fatbytes + 1);
                    if (!big || !pad) {
                        free(big);
                        free(pad);
                        break;
                    }
                    memset(pad, 'x', fatbytes);
                    pad[fatbytes] = '\0';
                    size_t blen   = 0;
                    blen += (size_t)snprintf(big + blen, cap - blen,
                                             "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":"
                                             "\"7\"%s",
                                             to < fat ? ",\"continue\":\"o" : "}");
                    if (to < fat)
                        blen += (size_t)snprintf(big + blen, cap - blen, "%lu\"}", to);
                    blen += (size_t)snprintf(big + blen, cap - blen, ",\"items\":[");
                    for (unsigned long i = from; i < to; i++)
                        blen += (size_t)snprintf(
                            big + blen, cap - blen,
                            "%s{\"metadata\":{\"uid\":\"%08lu-0000-0000-0000-0000000000fa\","
                            "\"namespace\":\"prod\",\"name\":\"fat-%lu\",\"resourceVersion\":\"7\","
                            "\"labels\":{\"app\":\"fat\"},\"annotations\":{\"note\":\"%s\"}},"
                            "\"spec\":{\"nodeName\":\"test-node\"},"
                            "\"status\":{\"podIP\":\"10.0.%lu.%lu\"}}",
                            i > from ? "," : "", i, i, pad, i / 250, i % 250 + 1);
                    blen += (size_t)snprintf(big + blen, cap - blen, "]}");
                    n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n"
                                 "Content-Length: %zu\r\n\r\n",
                                 blen);
                    bool sent = write(fd, resp, (size_t)n) == n;
                    for (size_t off = 0; sent && off < blen;) {
                        ssize_t w = write(fd, big + off, blen - off);
                        if (w <= 0)
                            sent = false;
                        else
                            off += (size_t)w;
                    }
                    free(big);
                    free(pad);
                    if (!sent)
                        break;
                    continue;
                }

                unsigned long refuse = stub_read_count(s, is_watch ? "watchstatus" : "liststatus");
                if (!refuse && !is_watch && strstr(req.path, "continue="))
                    refuse = stub_read_count(s, "contstatus");
                if (refuse) {
                    /* One verb served and the other not: a role that grants
                     * list and not watch, or a list the apiserver fails while
                     * its watches go on. A refused watch is counted like any
                     * other watch request, because how often one is made is
                     * what a case about this is measuring. */
                    if (is_watch) {
                        watches++;
                        stub_write_u64(s, "watches", watches);
                    }
                    int rlen = snprintf(payload, sizeof(payload), "stub says %lu", refuse);
                    n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 %lu %s\r\nConnection: close\r\n"
                                 "Content-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s",
                                 refuse, stub_reason((int)refuse), rlen, payload);
                    if (write(fd, resp, (size_t)n) != n)
                        break;
                    continue;
                }

                if (is_watch && stub_read_count(s, "watchbyrv")) {
                    /* As the apiserver does: what happened after the version
                     * the watch asks to start from, and nothing before. */
                    const char   *rv   = strstr(req.path, "resourceVersion=");
                    unsigned long from = rv ? strtoul(rv + 16, nullptr, 10) : 0;
                    size_t        keep = 0;
                    for (size_t at = 0; at < plen;) {
                        const char *nl  = memchr(payload + at, '\n', plen - at);
                        size_t      end = nl ? (size_t)(nl - payload) + 1 : plen;
                        const char *v   = strstr(payload + at, "\"resourceVersion\":\"");
                        unsigned long ev =
                            v && (size_t)(v - payload) < end ? strtoul(v + 19, nullptr, 10) : 0;
                        if (ev > from) {
                            memmove(payload + keep, payload + at, end - at);
                            keep += end - at;
                        }
                        at = end;
                    }
                    plen = keep;
                }
                if (is_watch) {
                    watches++;
                    stub_write_u64(s, "watches", watches);
                    /* No Content-Length: a watch is a stream that ends when the
                     * connection does, which is exactly what the agent has to
                     * cope with. */
                    n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n");
                    if (write(fd, resp, (size_t)n) != n)
                        break;
                    if (plen && write(fd, payload, plen) != (ssize_t)plen)
                        break;
                    break; /* close, as a real apiserver eventually does */
                }

                n = snprintf(resp, sizeof(resp),
                             "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n"
                             "Content-Length: %zu\r\n\r\n",
                             plen);
                if (write(fd, resp, (size_t)n) != n)
                    break;
                if (write(fd, payload, plen) != (ssize_t)plen)
                    break;
                continue;
            }

            if (s->mode == IT_STUB_METADATA) {
                static char payload[12 * 1024];
                int         plen = -1;
                const char *ctype = "text/plain";

                if (!req.metadata_flavor) {
                    /* What the real server does, and the reason the header
                     * exists: a request that did not mean to reach it gets
                     * nothing. */
                    status = 403;
                } else if (status == 200) {
                    bool is_token =
                        strcmp(req.path,
                               "/computeMetadata/v1/instance/service-accounts/default/token") == 0;
                    if (is_token) {
                        tokens++;
                        stub_write_u64(s, "tokens", tokens);
                        ctype = "application/json";
                    }
                    plen = stub_metadata_body(s, req.path, tokens, payload, sizeof(payload));
                    if (plen < 0)
                        status = 404;
                }

                if (plen < 0)
                    plen = snprintf(payload, sizeof(payload), "stub says %d", status);
                n = snprintf(resp, sizeof(resp),
                             "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Type: %s\r\n"
                             "Content-Length: %d\r\n\r\n%s",
                             status, stub_reason(status), ctype, plen, payload);
            } else if (status == 204 || status == 304) {
                /* Kept while a drop is armed, so that there is a kept
                 * connection for it to happen to (it_stub_drop_kept), and
                 * while the stub keeps connections as a server does
                 * (it_stub_keep_conns). */
                unsigned long kept_ms =
                    s->mode == IT_STUB_HTTP ? stub_read_count(s, "keepconns") : 0;
                bool keep =
                    s->mode == IT_STUB_HTTP && (stub_read_count(s, "dropkept") > 0 || kept_ms);
                kept_open = keep;
                char said[64] = "";
                if (kept_ms && stub_read_count(s, "katimeout"))
                    snprintf(said, sizeof(said), "Keep-Alive: timeout=%lu\r\n", kept_ms / 1000);
                n = snprintf(resp, sizeof(resp),
                             "HTTP/1.1 %d %s\r\n%s%sContent-Length: 0\r\n\r\n", status,
                             stub_reason(status), keep ? "" : "Connection: close\r\n", said);
            } else if (stub_read_count(s, "cut") > 0) {
                /* However it ends, the connection is done with. */
                stub_cut_answer(fd, status, (it_cut)stub_read_count(s, "cut"));
                break;
            } else if (stub_read_count(s, "replybytes") > 0) {
                /* A body of a stated length and no content to speak of. The
                 * client may well hang up on reading the length, which is
                 * the case being made. */
                unsigned long want = stub_read_count(s, "replybytes");
                n = snprintf(resp, sizeof(resp),
                             "HTTP/1.1 %d %s\r\nConnection: close\r\n"
                             "Content-Type: application/json\r\nContent-Length: %lu\r\n\r\n",
                             status, stub_reason(status), want);
                if (write(fd, resp, (size_t)n) != n)
                    break;
                static char filler[65536];
                memset(filler, 'x', sizeof(filler));
                while (want) {
                    ssize_t w = write(fd, filler, want < sizeof(filler) ? want : sizeof(filler));
                    if (w <= 0)
                        break;
                    want -= (size_t)w;
                }
                break;
            } else {
                /* Whatever the case asked to be answered with, or the
                 * placeholder. As long as a case makes it: the head goes
                 * into `resp` and the body beside it, in one write. */
                static char msg[512 * 1024];
                const char *ctype = "application/json";
                int         mlen;
                if (!refusal[0] && status == 200 &&
                    (mlen = stub_bulk_reply(s, body, req.body_have < sizeof(body) ? req.body_have
                                                                                   : sizeof(body),
                                            msg, sizeof(msg))) > 0) {
                    /* answered document by document */
                } else if (refusal[0]) {
                    mlen  = snprintf(msg, sizeof(msg), "%s", refusal);
                    ctype = "text/plain";
                } else if ((mlen = (int)stub_read_file(s, "reply", msg, sizeof(msg))) <= 0) {
                    mlen  = snprintf(msg, sizeof(msg), "stub says %d", status);
                    ctype = "text/plain";
                }
                /* A redirect says where to, as a real one does: that is the
                 * half of it the agent is expected to repeat in its log. */
                char location[128] = "";
                if (status >= 300 && status < 400)
                    snprintf(location, sizeof(location),
                             "Location: http://127.0.0.1:%d/elsewhere\r\n", s->port);
                /* And a refusal says when to come back, if it was told to. */
                unsigned long after = s->mode == IT_STUB_HTTP && (status == 429 || status == 503)
                                          ? stub_read_count(s, "retryafter")
                                          : 0;
                if (after)
                    snprintf(location, sizeof(location), "Retry-After: %lu\r\n", after);
                if (mlen >= (int)sizeof(msg))
                    mlen = (int)sizeof(msg) - 1;
                n = snprintf(resp, sizeof(resp),
                             "HTTP/1.1 %d %s\r\nConnection: close\r\n%sContent-Type: %s\r\n"
                             "Content-Length: %d\r\n\r\n",
                             status, stub_reason(status), location, ctype, mlen);
                unsigned long pad = stub_read_count(s, "headerbytes");
                if (pad) {
                    if (!write_padded_head(fd, resp, (size_t)n, pad) ||
                        !write_whole(fd, msg, (size_t)mlen))
                        break;
                    continue;
                }
                struct iovec out[2] = { { resp, (size_t)n }, { msg, (size_t)mlen } };
                ssize_t      sent   = writev(fd, out, 2);
                size_t       all    = (size_t)n + (size_t)mlen;
                /* A long body does not go in one piece; the rest follows. */
                while (sent > 0 && (size_t)sent < all) {
                    size_t  done = (size_t)sent;
                    ssize_t w    = done < (size_t)n
                                       ? write(fd, resp + done, (size_t)n - done)
                                       : write(fd, msg + (done - (size_t)n), all - done);
                    if (w <= 0)
                        break;
                    sent += w;
                }
                if (sent < 0 || (size_t)sent != all)
                    break;
                continue;
            }
            unsigned long pad = s->mode == IT_STUB_HTTP ? stub_read_count(s, "headerbytes") : 0;
            if (pad ? !write_padded_head(fd, resp, (size_t)n, pad)
                    : write(fd, resp, (size_t)n) != n)
                break;
        }
        close(fd);
    }
}

/* ------------------------------------------------------ what it reads -- */

/* Which of the stub's modes read which setting. A scenario that sets one its
 * stub never reads configures something that never happens, and its checks
 * can pass all the same -- as every gRPC scenario's did while the gRPC stub
 * sent no response message at all. So setting one is a failure of its own. */
#define MODE(m)   (1u << (m))
#define FAMILY    (MODE(IT_STUB_HTTP) | MODE(IT_STUB_METADATA) | MODE(IT_STUB_APISERVER))
#define APISERVER MODE(IT_STUB_APISERVER)
static const struct {
    const char *what;
    unsigned    modes;
} READS[] = {
    { "reply", MODE(IT_STUB_HTTP) | MODE(IT_STUB_GRPC) | MODE(IT_STUB_PARALLEL) },
    { "replybytes", MODE(IT_STUB_HTTP) | MODE(IT_STUB_GRPC) },
    { "bulkrule", MODE(IT_STUB_HTTP) | MODE(IT_STUB_PARALLEL) },
    { "maxbody", FAMILY | MODE(IT_STUB_GRPC) },
    { "headerbytes", MODE(IT_STUB_HTTP) },
    { "cut", MODE(IT_STUB_HTTP) },
    { "dropkept", MODE(IT_STUB_HTTP) },
    { "keepconns", MODE(IT_STUB_HTTP) },
    { "katimeout", MODE(IT_STUB_HTTP) },
    { "retryafter", MODE(IT_STUB_HTTP) },
    { "keep", FAMILY | MODE(IT_STUB_PARALLEL) },
    { "delay", MODE(IT_STUB_PARALLEL) },
    { "firstms", MODE(IT_STUB_PARALLEL) },
    { "needle", MODE(IT_STUB_PARALLEL) },
    { "grpc", MODE(IT_STUB_GRPC) },
    { "pushback", MODE(IT_STUB_GRPC) },
    { "rst", MODE(IT_STUB_GRPC) },
    { "grpcpad", MODE(IT_STUB_GRPC) },
    { "grpclong", MODE(IT_STUB_GRPC) },
    { "pingms", MODE(IT_STUB_GRPC) },
    { "badframe", MODE(IT_STUB_GRPC) },
    { "grpcearly", MODE(IT_STUB_GRPC) },
    { "ttl", MODE(IT_STUB_METADATA) },
    { "tokenpad", MODE(IT_STUB_METADATA) },
    { "pods", APISERVER },
    { "pods2", APISERVER },
    { "podsrv0", APISERVER },
    { "watch", APISERVER },
    { "configmap", APISERVER },
    { "cmecho", APISERVER },
    { "cmpause", APISERVER },
    { "watchstatus", APISERVER },
    { "liststatus", APISERVER },
    { "contstatus", APISERVER },
    { "fatpods", APISERVER },
    { "watchbyrv", APISERVER },
    { "logconfigs", APISERVER },
    { "namespaces", APISERVER },
    { "nsstatus", APISERVER },
    { "lcliststatus", APISERVER },
    { "lclistfirst", APISERVER },
    { "lclisthold", APISERVER },
    { "lcwatchstatus", APISERVER },
    { "lcwatch", APISERVER },
};

static const char *mode_name(it_stub_mode m)
{
    switch (m) {
    case IT_STUB_HTTP: return "HTTP";
    case IT_STUB_METADATA: return "metadata";
    case IT_STUB_APISERVER: return "apiserver";
    case IT_STUB_GRPC: return "gRPC";
    case IT_STUB_PARALLEL: return "parallel";
    }
    return "unknown";
}

static void stub_reads(const it_stub *s, const char *what)
{
    for (size_t i = 0; i < _Countof(READS); i++)
        if (strcmp(READS[i].what, what) == 0) {
            if (!(READS[i].modes & MODE(s->mode)))
                test_failf(__FILE__, __LINE__,
                           "the %s stub on port %d does not read \"%s\": what it was told "
                           "will never happen",
                           mode_name(s->mode), s->port, what);
            return;
        }
    test_failf(__FILE__, __LINE__, "\"%s\" is not in the stub's table of settings", what);
}

/* The statuses that are behaviours rather than numbers, by the modes that
 * have them: the HTTP family reads all of them, the gRPC stub hangs and
 * resets, the parallel one hangs. IT_STUB_SLOW and IT_STUB_EARLY_HELD only as
 * the status a stub is started with, since they shape its listening socket. */
static void stub_answers(const it_stub *s, int status)
{
    if (status > 0)
        return;
    unsigned modes = FAMILY;
    if (status == IT_STUB_HANG)
        modes |= MODE(IT_STUB_GRPC) | MODE(IT_STUB_PARALLEL);
    if (status == IT_STUB_RESET)
        modes |= MODE(IT_STUB_GRPC);
    if (!(modes & MODE(s->mode)))
        test_failf(__FILE__, __LINE__, "the %s stub on port %d has no behaviour for status %d",
                   mode_name(s->mode), s->port, status);
    if ((status == IT_STUB_SLOW || status == IT_STUB_EARLY_HELD) && s->pid > 0)
        test_failf(__FILE__, __LINE__,
                   "status %d on the stub on port %d: only as the status it is started with",
                   status, s->port);
}

void it_stub_bulk_rule(const it_stub *s, int status, const char *type, const char *needle)
{
    stub_reads(s, "bulkrule");
    char text[512];
    snprintf(text, sizeof(text), "%d %s %s\n", status, type && *type ? type : "none",
             needle ? needle : "");
    stub_write_file(s, "bulkrule", text);
}

void it_stub_reply_bytes(const it_stub *s, unsigned long long n)
{
    stub_reads(s, "replybytes");
    stub_write_u64(s, "replybytes", n);
}

bool it_stub_start(it_stub *s, int port, const char *dir, int status)
{
    return it_stub_start_mode(s, port, dir, status, IT_STUB_HTTP);
}

void it_stub_cut_answer(it_stub *s, it_cut how)
{
    stub_reads(s, "cut");
    stub_write_u64(s, "cut", (unsigned long)how);
}

void it_stub_header_bytes(it_stub *s, unsigned long bytes)
{
    stub_reads(s, "headerbytes");
    stub_write_u64(s, "headerbytes", bytes);
}

void it_stub_drop_kept(it_stub *s, unsigned long n)
{
    stub_reads(s, "dropkept");
    stub_write_u64(s, "dropkept", n);
}

unsigned it_stub_kept_dropped(const it_stub *s)
{
    return (unsigned)stub_read_count(s, "keptdropped");
}

void it_stub_keep_conns(it_stub *s, unsigned long idle_ms, bool say)
{
    stub_reads(s, "keepconns");
    stub_reads(s, "katimeout");
    stub_write_u64(s, "katimeout", say ? 1 : 0);
    stub_write_u64(s, "keepconns", idle_ms);
}

void it_stub_retry_after(it_stub *s, unsigned long seconds)
{
    stub_reads(s, "retryafter");
    stub_write_u64(s, "retryafter", seconds);
}

unsigned it_stub_client_closed(const it_stub *s)
{
    return (unsigned)stub_read_count(s, "clientclosed");
}

unsigned it_stub_server_closed(const it_stub *s)
{
    return (unsigned)stub_read_count(s, "serverclosed");
}

void it_stub_max_body(it_stub *s, unsigned long long bytes, int status)
{
    stub_reads(s, "maxbody");
    stub_write_u64(s, "maxstatus", (unsigned long)status);
    stub_write_u64(s, "maxbody", (unsigned long)bytes);
}

bool it_stub_start_mode(it_stub *s, int port, const char *dir, int status, it_stub_mode mode)
{
    memset(s, 0, sizeof(*s));
    s->port = port;
    s->mode = mode;
    snprintf(s->dir, sizeof(s->dir), "%s", dir);
    snprintf(s->ctl, sizeof(s->ctl), "%s/stub.ctl", dir);
    snprintf(s->log, sizeof(s->log), "%s/stub.log", dir);
    snprintf(s->body, sizeof(s->body), "%s/stub.body", dir);

    s->ttl = 3600;
    it_stub_respond(s, status);
    unlink(s->log);
    unlink(s->body);
    /* The headers of the last request, like its body: a stub started in a
     * directory that already holds one would otherwise answer questions about
     * somebody else's run -- and the assertion most likely to be fooled is the
     * negative one, "this request carried no Authorization". */
    char headers[600];
    stub_file(s, "headers", headers, sizeof(headers));
    unlink(headers);
    /* And what a parallel stub keeps, for the same reason. */
    for (const char *const *what = (const char *const[]){ "delay", "atonce", "needle", "counted",
                                                          "conns", "firstms", "keep", "kept",
                                                          "keptn", "reply", "dropkept",
                                                          "keptdropped", "keepconns",
                                                          "katimeout", "clientclosed",
                                                          "serverclosed", "retryafter",
                                                          "tokenbreak", "lcstatusrefuse",
                                                          nullptr };
         *what; what++) {
        char path[600];
        stub_file(s, *what, path, sizeof(path));
        unlink(path);
    }
    for (unsigned long n = 0;; n++) {
        char what[32], path[600];
        snprintf(what, sizeof(what), "kept.%lu", n);
        stub_file(s, what, path, sizeof(path));
        if (unlink(path) != 0)
            break;
    }

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0)
        return false;
    int on = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (status == IT_STUB_SLOW || status == IT_STUB_EARLY_HELD) {
        /* The window the accepted sockets inherit. Small, so the client is
         * held to the pace the stub reads at rather than parking the whole
         * upload in the kernel and returning at once. */
        int rcv = 16 * 1024;
        setsockopt(lfd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
    }

    struct sockaddr_in addr = { 0 };
    addr.sin_family         = AF_INET;
    addr.sin_port           = htons((uint16_t)port);
    addr.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 8) != 0) {
        close(lfd);
        return false;
    }

    pid_t parent = getpid();
    s->pid       = fork();
    if (s->pid < 0) {
        close(lfd);
        return false;
    }
    if (s->pid == 0) {
        /* _exit, never exit: the child must not flush the test runner's
         * buffered output a second time. */
        if (die_with_case(parent))
            stub_serve(s, lfd);
        _exit(0);
    }
    close(lfd);
    return true;
}

void it_stub_grpc_early(it_stub *s, bool on)
{
    stub_reads(s, "grpcearly");
    stub_write_u64(s, "grpcearly", on ? 1 : 0);
}

void it_stub_grpc_reply(it_stub *s, int grpc_status, const void *details, size_t details_len)
{
    if (details_len > IT_GRPC_DETAILS_MAX)
        test_failf(__FILE__, __LINE__,
                   "%zu bytes of status details: the stub sends at most IT_GRPC_DETAILS_MAX, %u",
                   details_len, (unsigned)IT_GRPC_DETAILS_MAX);
    stub_reads(s, "grpc");
    char text[64];
    /* The trailers-only flag lives in the same file, and is preserved by
     * reading it back first: a scenario sets the two independently. */
    int  code = 0;
    bool only = false;
    grpc_read_reply(s, &code, &only);
    snprintf(text, sizeof(text), "%d %d\n", grpc_status, only ? 1 : 0);
    stub_write_file(s, "grpc", text);

    if (details && details_len) {
        char path[600];
        snprintf(path, sizeof(path), "%s/stub.details", s->dir);
        (void)replace_file(path, details, details_len);
    } else {
        char path[600];
        snprintf(path, sizeof(path), "%s/stub.details", s->dir);
        unlink(path);
    }
}

void it_stub_grpc_pushback(it_stub *s, const char *ms_text)
{
    stub_reads(s, "pushback");
    stub_write_file(s, "pushback", ms_text ? ms_text : "");
}

void it_stub_grpc_reset_stream(it_stub *s, bool yes)
{
    stub_reads(s, "rst");
    stub_write_file(s, "rst", yes ? "1" : "0");
}

void it_stub_grpc_end_unanswered(it_stub *s, bool yes)
{
    stub_reads(s, "rst");
    stub_write_file(s, "rst", yes ? "2" : "0");
}

void it_stub_grpc_bad_frame(it_stub *s, bool yes)
{
    stub_reads(s, "badframe");
    stub_write_u64(s, "badframe", yes ? 1 : 0);
}

void it_stub_grpc_hold_pinging(it_stub *s, int every_ms)
{
    stub_reads(s, "pingms");
    char text[32];
    snprintf(text, sizeof(text), "%d\n", every_ms);
    stub_write_file(s, "pingms", text);
}

void it_stub_grpc_long_header(it_stub *s, size_t bytes)
{
    if (bytes > IT_GRPC_LONG_HEADER_MAX)
        test_failf(__FILE__, __LINE__, "a %zu-byte header: the stub sends at most %zu", bytes,
                   IT_GRPC_LONG_HEADER_MAX);
    stub_reads(s, "grpclong");
    char text[32];
    snprintf(text, sizeof(text), "%zu\n", bytes);
    stub_write_file(s, "grpclong", text);
}

void it_stub_grpc_header_pad(it_stub *s, int headers)
{
    stub_reads(s, "grpcpad");
    char text[32];
    snprintf(text, sizeof(text), "%d\n", headers);
    stub_write_file(s, "grpcpad", text);
}

void it_stub_grpc_trailers_only(it_stub *s, bool yes)
{
    stub_reads(s, "grpc");
    int  code = 0;
    bool only = false;
    grpc_read_reply(s, &code, &only);

    char text[64];
    snprintf(text, sizeof(text), "%d %d\n", code, yes ? 1 : 0);
    stub_write_file(s, "grpc", text);
}

void it_stub_respond(it_stub *s, int status)
{
    stub_answers(s, status);
    char text[32];
    snprintf(text, sizeof(text), "%d %d\n", status, s->ttl > 0 ? s->ttl : 3600);
    (void)replace_file(s->ctl, text, strlen(text));
    s->status = status;
}

void it_stub_token_pad(it_stub *s, unsigned bytes)
{
    stub_reads(s, "tokenpad");
    stub_write_u64(s, "tokenpad", bytes);
}

void it_stub_token_ttl(it_stub *s, int seconds)
{
    stub_reads(s, "ttl");
    s->ttl = seconds;
    it_stub_respond(s, s->status);
}

void it_stub_token_break(it_stub *s, unsigned from)
{
    stub_write_u64(s, "tokenbreak", from);
}

/* One header out of the most recent request, by name, with the surrounding
 * whitespace trimmed. False when the request did not carry it -- which is a
 * thing worth asserting in its own right. */
bool it_stub_last_never_indexed(const it_stub *s, const char *name)
{
    char   list[1024];
    size_t n = stub_read_file(s, "noindex", list, sizeof(list));
    if (n >= sizeof(list))
        n = sizeof(list) - 1;
    list[n]       = '\0';
    size_t nlen   = strlen(name);
    for (const char *line = list; *line;) {
        const char *eol = strchr(line, '\n');
        size_t      len = eol ? (size_t)(eol - line) : strlen(line);
        if (len == nlen && memcmp(line, name, nlen) == 0)
            return true;
        if (!eol)
            break;
        line = eol + 1;
    }
    return false;
}

bool it_stub_last_header(const it_stub *s, const char *name, char *out, size_t cap)
{
    return stub_header_of(s, "headers", name, out, cap);
}

bool it_stub_kept_header(const it_stub *s, unsigned n, const char *name, char *out, size_t cap)
{
    char what[32];
    snprintf(what, sizeof(what), "kepthdr.%u", n);
    return stub_header_of(s, what, name, out, cap);
}

/* One header out of a header block the stub wrote down as `what`. */
static bool stub_header_of(const it_stub *s, const char *what, const char *name, char *out,
                           size_t cap)
{
    if (cap == 0)
        return false; /* nowhere to put an answer, not even a terminator */
    out[0] = '\0';

    char head[4096];
    if (stub_read_file(s, what, head, sizeof(head)) == 0)
        return false;

    size_t nlen = strlen(name);
    for (const char *line = head; line && *line;) {
        const char *eol = strstr(line, "\r\n");
        size_t      len = eol ? (size_t)(eol - line) : strlen(line);
        if (len > nlen && line[nlen] == ':' && strncasecmp(line, name, nlen) == 0) {
            const char *v    = line + nlen + 1;
            size_t      vlen = len - nlen - 1;
            while (vlen && (*v == ' ' || *v == '\t')) {
                v++;
                vlen--;
            }
            /* Both ends, which is what the header above promises. A value with
             * a trailing space would otherwise fail a string comparison
             * against two things that look identical in the output. */
            while (vlen && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t'))
                vlen--;
            if (vlen >= cap)
                vlen = cap - 1;
            memcpy(out, v, vlen);
            out[vlen] = '\0';
            return true;
        }
        line = eol ? eol + 2 : nullptr;
    }
    return false;
}

/* The path of the most recent request, query string included. */
bool it_stub_last_path(const it_stub *s, char *out, size_t cap)
{
    if (cap)
        out[0] = '\0';

    char head[4096];
    if (stub_read_file(s, "headers", head, sizeof(head)) == 0)
        return false;

    /* "METHOD /path?query HTTP/1.1" */
    const char *sp = strchr(head, ' ');
    if (!sp)
        return false;
    const char *end = strchr(sp + 1, ' ');
    if (!end)
        return false;
    size_t n = (size_t)(end - sp - 1);
    if (n == 0 || n >= cap)
        return false;
    memcpy(out, sp + 1, n);
    out[n] = '\0';
    return true;
}

size_t it_stub_last_body(const it_stub *s, char *out, size_t cap)
{
    if (!cap)
        return 0;
    out[0] = '\0';

    FILE *f = fopen(s->body, "r");
    if (!f)
        return 0;
    size_t n = fread(out, 1, cap - 1, f);
    fclose(f);
    out[n] = '\0';
    return n;
}

/* Seeds or clears the ConfigMap. Stored in the same shape a write leaves
 * behind -- the `data` block -- so that seeding and saving converge on one
 * representation and a test cannot pass against a shape the code never
 * produces. */
void it_stub_set_configmap(it_stub *s, const char *overrides_yaml)
{
    stub_reads(s, "configmap");
    if (!overrides_yaml) {
        char path[600];
        stub_file(s, "configmap", path, sizeof(path));
        (void)unlink(path);
        stub_write_u64(s, "cmrv", stub_read_u64(s, "cmrv") + 1);
        return;
    }

    /* Escaped whole, whatever it holds and however long: cut to a buffer, a
     * document lost its end and still read as one, and a control character
     * written as it is made a ConfigMap no JSON parser takes. */
    size_t len   = strlen(overrides_yaml);
    size_t cap   = 64 + 6 * len;
    char  *block = malloc(cap);
    if (!block) {
        fprintf(stderr, "it_stub_set_configmap: out of memory\n");
        abort();
    }
    size_t n = (size_t)snprintf(block, cap, "\"data\":{\"overrides.yaml\":\"");
    for (const unsigned char *p = (const unsigned char *)overrides_yaml; *p; p++) {
        switch (*p) {
        case '"':  n += (size_t)snprintf(block + n, cap - n, "\\\""); break;
        case '\\': n += (size_t)snprintf(block + n, cap - n, "\\\\"); break;
        case '\n': n += (size_t)snprintf(block + n, cap - n, "\\n"); break;
        case '\r': n += (size_t)snprintf(block + n, cap - n, "\\r"); break;
        case '\t': n += (size_t)snprintf(block + n, cap - n, "\\t"); break;
        default:
            if (*p < 0x20)
                n += (size_t)snprintf(block + n, cap - n, "\\u%04x", (unsigned)*p);
            else
                block[n++] = (char)*p;
            break;
        }
    }
    snprintf(block + n, cap - n, "\"}");
    stub_write_file(s, "configmap", block);
    free(block);
    stub_write_u64(s, "cmrv", stub_read_u64(s, "cmrv") + 1);
}

void it_stub_set_configmap_version(it_stub *s, unsigned long rv)
{
    stub_reads(s, "configmap");
    stub_write_u64(s, "cmrv", rv);
}

size_t it_stub_configmap(const it_stub *s, char *out, size_t cap)
{
    return stub_read_file(s, "configmap", out, cap);
}

void it_stub_configmap_echo_unreadable(const it_stub *s, bool yes)
{
    stub_reads(s, "cmecho");
    stub_write_u64(s, "cmecho", yes ? 1 : 0);
}

void it_stub_configmap_read_pause(const it_stub *s, int ms)
{
    stub_reads(s, "cmpause");
    stub_write_u64(s, "cmpause", (unsigned long)ms);
}

unsigned it_stub_configmap_reads(const it_stub *s)
{
    return (unsigned)stub_read_count(s, "cmreads");
}

void it_stub_set_reply(const it_stub *s, const char *json)
{
    stub_reads(s, "reply");
    stub_write_file(s, "reply", json);
}

void it_stub_set_pods_next(const it_stub *s, const char *json)
{
    stub_reads(s, "pods2");
    stub_write_file(s, "pods2", json);
}

void it_stub_set_pods_cached(const it_stub *s, const char *json)
{
    stub_reads(s, "podsrv0");
    stub_write_file(s, "podsrv0", json);
}

void it_stub_set_pods(const it_stub *s, const char *json)
{
    stub_reads(s, "pods");
    stub_write_file(s, "pods", json);
}

void it_stub_set_watch(const it_stub *s, const char *ndjson)
{
    stub_reads(s, "watch");
    stub_write_file(s, "watch", ndjson);
}

bool it_stub_configmap_replaced(const it_stub *s)
{
    return stub_read_count(s, "cmreplaced") != 0;
}

void it_stub_refuse_watch(const it_stub *s, int status)
{
    stub_reads(s, "watchstatus");
    stub_write_u64(s, "watchstatus", (unsigned long)status);
}

void it_stub_set_fat_pods(const it_stub *s, unsigned count, unsigned annotation_bytes)
{
    stub_reads(s, "fatpods");
    stub_write_u64(s, "fatbytes", annotation_bytes);
    stub_write_u64(s, "fatpods", count);
}

void it_stub_refuse_continued_lists(const it_stub *s, int status)
{
    stub_reads(s, "contstatus");
    stub_write_u64(s, "contstatus", (unsigned long)status);
}

void it_stub_watch_by_version(const it_stub *s)
{
    stub_reads(s, "watchbyrv");
    stub_write_u64(s, "watchbyrv", 1);
}

void it_stub_refuse_lists(const it_stub *s, int status)
{
    stub_reads(s, "liststatus");
    stub_write_u64(s, "liststatus", (unsigned long)status);
}

void it_stub_refuse_logconfig_list(const it_stub *s, int status)
{
    stub_reads(s, "lcliststatus");
    stub_write_u64(s, "lcliststatus", (unsigned long)status);
}

void it_stub_refuse_first_logconfig_lists(const it_stub *s, int status, unsigned times)
{
    stub_reads(s, "lcliststatus");
    stub_reads(s, "lclistfirst");
    stub_write_u64(s, "lclistfirst", times);
    stub_write_u64(s, "lcliststatus", (unsigned long)status);
}

void it_stub_hold_logconfig_list(const it_stub *s, unsigned nth)
{
    stub_reads(s, "lclisthold");
    stub_write_u64(s, "lclisthold", nth);
}

void it_stub_refuse_logconfigs(const it_stub *s, int status)
{
    stub_reads(s, "lcliststatus");
    stub_reads(s, "lcwatchstatus");
    stub_write_u64(s, "lcwatchstatus", (unsigned long)status);
    stub_write_u64(s, "lcliststatus", (unsigned long)status);
}

unsigned it_stub_logconfig_lists(const it_stub *s)
{
    return (unsigned)stub_read_count(s, "lclists");
}

void it_stub_set_namespaces(const it_stub *s, const char *json)
{
    stub_reads(s, "namespaces");
    stub_write_file(s, "namespaces", json);
}

void it_stub_refuse_namespaces(const it_stub *s, int status)
{
    stub_reads(s, "nsstatus");
    stub_write_u64(s, "nsstatus", (unsigned long)status);
}

unsigned it_stub_namespace_lists(const it_stub *s)
{
    return (unsigned)stub_read_count(s, "nslists");
}

void it_stub_set_logconfigs(const it_stub *s, const char *json)
{
    stub_reads(s, "logconfigs");
    stub_write_file(s, "logconfigs", json);
}

void it_stub_set_logconfig_watch(const it_stub *s, const char *ndjson)
{
    stub_reads(s, "lcwatch");
    stub_write_file(s, "lcwatch", ndjson);
}

unsigned it_stub_logconfig_statuses(const it_stub *s)
{
    return (unsigned)stub_read_count(s, "lcstatuses");
}

void it_stub_logconfig_status_refuse(const it_stub *s, int status)
{
    stub_write_u64(s, "lcstatusrefuse", (unsigned long long)status);
}

size_t it_stub_logconfig_status_body(const it_stub *s, char *out, size_t cap)
{
    return stub_read_file(s, "lcstatus", out, cap);
}

unsigned it_stub_connections(const it_stub *s)
{
    return (unsigned)stub_read_count(s, "conns");
}

unsigned it_stub_watches(const it_stub *s)
{
    return (unsigned)stub_read_count(s, "watches");
}

unsigned it_stub_tokens_issued(const it_stub *s)
{
    return (unsigned)stub_read_count(s, "tokens");
}

static void stub_totals(const it_stub *s, unsigned *count, unsigned long long *bytes)
{
    *count = 0;
    *bytes = 0;

    FILE *f = fopen(s->log, "r");
    if (!f)
        return;
    unsigned long long b;
    int                st;
    while (fscanf(f, "%llu %d", &b, &st) == 2) {
        (*count)++;
        *bytes += b;
    }
    fclose(f);
}

void it_stub_answer_after(const it_stub *s, int ms)
{
    stub_reads(s, "delay");
    stub_write_u64(s, "delay", (unsigned long)ms);
}

void it_stub_first_takes(const it_stub *s, int ms)
{
    stub_reads(s, "firstms");
    stub_write_u64(s, "firstms", (unsigned long)ms);
}

void it_stub_keep(const it_stub *s)
{
    stub_reads(s, "keep");
    stub_write_u64(s, "keep", 1);
}

static char *stub_read_kept(const it_stub *s, const char *what, size_t *len);

char *it_stub_kept(const it_stub *s, size_t *len)
{
    return stub_read_kept(s, "kept", len);
}

char *it_stub_kept_body(const it_stub *s, unsigned n, size_t *len)
{
    char what[32];
    snprintf(what, sizeof(what), "kept.%u", n);
    return stub_read_kept(s, what, len);
}

static char *stub_read_kept(const it_stub *s, const char *what, size_t *len)
{
    char path[600];
    stub_file(s, what, path, sizeof(path));
    *len    = 0;
    FILE *f = fopen(path, "rb");
    if (!f)
        return nullptr;
    char *all = nullptr;
    if (fseek(f, 0, SEEK_END) == 0) {
        long size = ftell(f);
        rewind(f);
        if (size >= 0 && (all = malloc((size_t)size + 1)) != nullptr) {
            *len      = fread(all, 1, (size_t)size, f);
            all[*len] = '\0';
        }
    }
    fclose(f);
    return all;
}

unsigned it_stub_most_at_once(const it_stub *s)
{
    return (unsigned)stub_read_count(s, "atonce");
}

void it_stub_count(const it_stub *s, const char *needle)
{
    stub_reads(s, "needle");
    stub_write_file(s, "needle", needle);
}

unsigned long it_stub_counted(const it_stub *s)
{
    return stub_read_count(s, "counted");
}

unsigned it_stub_requests(const it_stub *s)
{
    unsigned           count;
    unsigned long long bytes;
    stub_totals(s, &count, &bytes);
    return count;
}

unsigned long long it_stub_body_bytes(const it_stub *s)
{
    unsigned           count;
    unsigned long long bytes;
    stub_totals(s, &count, &bytes);
    return bytes;
}

static unsigned long long probe_stub_requests(const void *ud)
{
    return it_stub_requests((const it_stub *)ud);
}

bool it_stub_wait_requests(const it_stub *s, unsigned want, int timeout_ms)
{
    return wait_for_progress(probe_stub_requests, s, want, timeout_ms);
}

void it_stub_stop(it_stub *s)
{
    if (s->pid <= 0)
        return;
    kill(s->pid, SIGKILL);
    waitpid(s->pid, nullptr, 0);
    s->pid = 0;
}
