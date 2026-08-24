#include "itlib.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

void it_sleep_ms(int ms)
{
    struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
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

/* ------------------------------------------------------------ scratch -- */

char *it_tmpdir(void)
{
    const char *base = getenv("TMPDIR");
    if (!base || !*base)
        base = "/tmp";

    char *tmpl = malloc(strlen(base) + 32);
    if (!tmpl)
        return NULL;
    sprintf(tmpl, "%s/logagent-it-XXXXXX", base);
    if (!mkdtemp(tmpl)) {
        free(tmpl);
        return NULL;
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
        if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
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
    while ((de = readdir(d)) != NULL) {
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
        return NULL;
    if (it_mkdirs(dir) != 0)
        return NULL;

    char *path = malloc(PATH_MAX);
    if (!path)
        return NULL;
    if (snprintf(path, PATH_MAX, "%s/%s", dir, filename) >= PATH_MAX) {
        free(path);
        return NULL;
    }
    return path;
}

/* --------------------------------------------------------------- files -- */

int it_append(const char *path, const void *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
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

int it_append_cri(const char *path, const char *ts, const char *stream, const char *tag,
                  const char *msg)
{
    char   line[65536];
    size_t n = (size_t)snprintf(line, sizeof(line), "%s %s %s %s\n",
                                ts ? ts : "2026-08-21T09:00:00.000000000Z", stream, tag, msg);
    if (n >= sizeof(line))
        n = sizeof(line) - 1;
    return it_append(path, line, n);
}

/* ------------------------------------------------------------- process -- */

int it_spawn(it_proc *p, char *const argv[], const char *stderr_path)
{
    p->stderr_path = stderr_path ? strdup(stderr_path) : NULL;

    pid_t pid = fork();
    if (pid < 0)
        return -1;

    if (pid == 0) {
        if (stderr_path) {
            int fd = open(stderr_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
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
            p->stderr_path = NULL;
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
    p->stderr_path = NULL;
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
    it_lines out = { NULL, 0 };
    FILE    *f   = fopen(path, "re");
    if (!f)
        return out;

    size_t cap = 64;
    out.line   = malloc(cap * sizeof(*out.line));
    if (!out.line) {
        fclose(f);
        return out;
    }

    char  *line = NULL;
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
    l->line  = NULL;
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
        return NULL;

    const char *start = strstr(line, pattern);
    if (!start)
        return NULL;
    start += strlen(pattern);

    size_t cap = strlen(start) + 1;
    char  *out = malloc(cap);
    if (!out)
        return NULL;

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
    return strstr(line, pattern) != NULL;
}


/* -------------------------------------------------------------- metrics -- */

/* A blocking one-shot GET. The agent's telemetry server closes after each
 * HTTP/1.0 request, so reading to EOF is the whole response. */
static char *http_get(int port, const char *path)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return NULL;

    struct sockaddr_in addr = { 0 };
    addr.sin_family         = AF_INET;
    addr.sin_port           = htons((uint16_t)port);
    addr.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return NULL;
    }

    char req[256];
    int  n = snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\n\r\n", path);
    if (write(fd, req, (size_t)n) != n) {
        close(fd);
        return NULL;
    }

    size_t cap = 65536, len = 0;
    char  *buf = malloc(cap);
    if (!buf) {
        close(fd);
        return NULL;
    }
    for (;;) {
        if (len + 4096 > cap) {
            cap *= 2;
            char *bigger = realloc(buf, cap);
            if (!bigger) {
                free(buf);
                close(fd);
                return NULL;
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
        return NULL;

    struct sockaddr_in addr = { 0 };
    addr.sin_family         = AF_INET;
    addr.sin_port           = htons((uint16_t)port);
    addr.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return NULL;
    }
    if (write(fd, request, len) != (ssize_t)len) {
        close(fd);
        return NULL;
    }

    size_t cap = 65536, have = 0;
    char  *buf = malloc(cap);
    if (!buf) {
        close(fd);
        return NULL;
    }
    for (;;) {
        if (have + 4096 > cap) {
            cap *= 2;
            char *bigger = realloc(buf, cap);
            if (!bigger) {
                free(buf);
                close(fd);
                return NULL;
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

char *it_http_send(int port, const char *method, const char *path, const char *body,
                   int *out_status)
{
    if (out_status)
        *out_status = 0;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return NULL;

    struct sockaddr_in addr = { 0 };
    addr.sin_family         = AF_INET;
    addr.sin_port           = htons((uint16_t)port);
    addr.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return NULL;
    }

    size_t blen = body ? strlen(body) : 0;
    char   head[512];
    int    n = snprintf(head, sizeof(head),
                        "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/yaml\r\n"
                        "Content-Length: %zu\r\n\r\n",
                        method, path, blen);
    if (write(fd, head, (size_t)n) != n || (blen && write(fd, body, blen) != (ssize_t)blen)) {
        close(fd);
        return NULL;
    }

    size_t cap = 65536, len = 0;
    char  *buf = malloc(cap);
    if (!buf) {
        close(fd);
        return NULL;
    }
    for (;;) {
        if (len + 4096 > cap) {
            cap *= 2;
            char *bigger = realloc(buf, cap);
            if (!bigger) {
                free(buf);
                close(fd);
                return NULL;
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
    for (char *line = body; line && *line;) {
        char *nl = strchr(line, '\n');
        if (nl)
            *nl = '\0';

        if (strncmp(line, name, flen) == 0 && (line[flen] == ' ' || line[flen] == '{')) {
            const char *val = NULL;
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
                            end             = end ? strchr(end + 1, '"') : NULL;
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
                sum += strtoull(val, NULL, 10);
                found = true;
            }
        }
        line = nl ? nl + 1 : NULL;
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
    metric_probe mp = { .port = port, .name = name };
    return wait_for_progress(probe_metric, &mp, want, timeout_ms);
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
    FILE *f = fopen(s->body, "w");
    if (!f)
        return;
    fwrite(body, 1, len, f);
    fclose(f);
}

static void stub_file(const it_stub *s, const char *what, char *out, size_t cap)
{
    snprintf(out, cap, "%s/stub.%s", s->dir, what);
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

/* Defined below, beside the rest of the parent-side helpers. */
static void stub_write_file(const it_stub *s, const char *what, const char *text);

static unsigned long stub_read_u64(const it_stub *s, const char *what)
{
    char buf[64];
    if (!stub_read_file(s, what, buf, sizeof(buf)))
        return 1;
    return strtoul(buf, NULL, 10);
}

static void stub_write_u64(const it_stub *s, const char *what, unsigned long v)
{
    char buf[32];
    snprintf(buf, sizeof(buf), "%lu", v);
    stub_write_file(s, what, buf);
}

/* Like stub_read_u64, but a missing file is zero: for counters that start at
 * nothing rather than versions that start at one. */
static unsigned long stub_read_count(const it_stub *s, const char *what)
{
    char buf[64];
    if (!stub_read_file(s, what, buf, sizeof(buf)))
        return 0;
    return strtoul(buf, NULL, 10);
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

static void stub_note_watch(const it_stub *s, unsigned count)
{
    char path[600];
    stub_file(s, "watches", path, sizeof(path));
    FILE *f = fopen(path, "w");
    if (!f)
        return;
    fprintf(f, "%u\n", count);
    fclose(f);
}

static void stub_note_token(const it_stub *s, unsigned count)
{
    char path[600];
    snprintf(path, sizeof(path), "%s/stub.tokens", s->dir);
    FILE *f = fopen(path, "w");
    if (!f)
        return;
    fprintf(f, "%u\n", count);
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
    bool   metadata_flavor;
    long   body_len;
    size_t body_have; /* what fitted in the capture buffer */
} stub_req;

static bool stub_read_request(int fd, stub_req *req, char *bodybuf, size_t bodycap)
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

    /* The metadata server refuses to answer without this header, and so does
     * the stub: forgetting it is exactly the bug worth catching. */
    req->metadata_flavor = strcasestr(head, "metadata-flavor: google") != NULL;

    const char *cl = strcasestr(head, "content-length:");
    if (cl)
        req->body_len = strtol(cl + 15, NULL, 10);

    size_t have = len - end;
    if (have > (size_t)req->body_len)
        have = (size_t)req->body_len;
    if (bodycap) {
        size_t take = have < bodycap - 1 ? have : bodycap - 1;
        memcpy(bodybuf, head + end, take);
        req->body_have = take;
    }

    while (have < (size_t)req->body_len) {
        char   chunkbuf[8192];
        size_t chunk = (size_t)req->body_len - have;
        if (chunk > sizeof(chunkbuf))
            chunk = sizeof(chunkbuf);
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
    case 400: return "Bad Request";
    case 413: return "Payload Too Large";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    default:  return "Something";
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

    for (size_t i = 0; i < sizeof(FACTS) / sizeof(FACTS[0]); i++)
        if (strcmp(path, FACTS[i].path) == 0)
            return snprintf(out, cap, "%s", FACTS[i].body);

    if (strcmp(path, "/computeMetadata/v1/instance/service-accounts/default/token") == 0)
        return snprintf(out, cap,
                        "{\"access_token\":\"it-token-%u\",\"expires_in\":%d,"
                        "\"token_type\":\"Bearer\"}",
                        token_no, stub_read_ttl(s));

    return -1; /* 404 */
}

/* One connection at a time, one request per connection. Every response says
 * Connection: close, and deliberately: the serve loop below is serial, and a
 * client that held an idle keep-alive connection between polls -- which is
 * what http.c does -- would own the stub while every other client waited in
 * the listen backlog. Three clients share this stub in control-plane
 * scenarios (the pod watch, the override store, the LogConfig watch);
 * closing per request is what lets them take turns. */
static void stub_serve(it_stub *s, int lfd)
{
    /* A client that timed out and hung up must surface as a failed write,
     * not as the death of the apiserver every other client still needs. */
    signal(SIGPIPE, SIG_IGN);

    static char body[256 * 1024];
    unsigned    tokens  = 0;
    unsigned    watches = 0;

    for (;;) {
        int fd = accept(lfd, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR)
                continue;
            _exit(1);
        }

        for (;;) {
            /* The early behavior answers from the headers alone and never
             * drains the body -- the client is still sending when the
             * verdict lands, which is the shape under test. */
            if (stub_read_status(s) == IT_STUB_EARLY) {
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

            stub_req req;
            if (!stub_read_request(fd, &req, body, sizeof(body)))
                break;

            int status = stub_read_status(s);
            stub_note(s, (unsigned long long)req.body_len, status);
            stub_save_body(s, body, req.body_have);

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

            char resp[1024];
            int  n;

            if (s->mode == IT_STUB_APISERVER && strstr(req.path, "/configmaps")) {
                static char payload[256 * 1024];
                static char stored[256 * 1024];
                size_t      have = stub_read_file(s, "configmap", stored, sizeof(stored));
                /* `body` is a static buffer reused across requests, so what is
                 * past this request's own bytes belongs to an earlier one. */
                body[req.body_have < sizeof(body) ? req.body_have : sizeof(body) - 1] = '\0';
                unsigned long rv = stub_read_u64(s, "cmrv");

                if (strcmp(req.method, "GET") == 0) {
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

                /* A write. The version the client sent has to be the one we
                 * hold, or this is the second of two edits and the first one
                 * is about to be lost -- which is exactly the case an operator
                 * has to be told about rather than have decided for them. */
                if (have) {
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
                     * on, answered with the empty object a client needs. */
                    body[req.body_have < sizeof(body) ? req.body_have : sizeof(body) - 1] = '\0';
                    stub_append_file(s, "lcstatus", body);
                    stub_write_u64(s, "lcstatuses", stub_read_count(s, "lcstatuses") + 1);
                    n = snprintf(resp, sizeof(resp),
                                 "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n"
                                 "Content-Length: 2\r\n\r\n{}");
                    if (write(fd, resp, (size_t)n) != n)
                        break;
                    continue;
                }

                bool is_watch = strstr(req.path, "watch=1") != NULL;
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

            if (s->mode == IT_STUB_APISERVER) {
                static char payload[256 * 1024];
                bool        is_watch = strstr(req.path, "watch=1") != NULL;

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

                size_t plen =
                    stub_read_file(s, is_watch ? "watch" : "pods", payload, sizeof(payload));
                if (!is_watch && plen == 0)
                    plen = (size_t)snprintf(
                        payload, sizeof(payload),
                        "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"1\"},"
                        "\"items\":[]}");

                if (is_watch) {
                    watches++;
                    stub_note_watch(s, watches);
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
                char        payload[512];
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
                        stub_note_token(s, tokens);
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
                n = snprintf(resp, sizeof(resp), "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                             status, stub_reason(status));
            } else {
                /* Whatever the case asked to be answered with, or the
                 * placeholder. Sized to fit inside `resp` along with its
                 * headers, so a reply that would not fit is truncated here
                 * rather than producing a Content-Length that lies. */
                char        msg[512];
                const char *ctype = "application/json";
                int         mlen  = (int)stub_read_file(s, "reply", msg, sizeof(msg));
                if (mlen <= 0) {
                    mlen  = snprintf(msg, sizeof(msg), "stub says %d", status);
                    ctype = "text/plain";
                }
                n = snprintf(resp, sizeof(resp),
                             "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Type: %s\r\n"
                             "Content-Length: %d\r\n\r\n%s",
                             status, stub_reason(status), ctype, mlen, msg);
            }
            if (write(fd, resp, (size_t)n) != n)
                break;
        }
        close(fd);
    }
}

bool it_stub_start(it_stub *s, int port, const char *dir, int status)
{
    return it_stub_start_mode(s, port, dir, status, IT_STUB_HTTP);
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

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0)
        return false;
    int on = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

    struct sockaddr_in addr = { 0 };
    addr.sin_family         = AF_INET;
    addr.sin_port           = htons((uint16_t)port);
    addr.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 8) != 0) {
        close(lfd);
        return false;
    }

    s->pid = fork();
    if (s->pid < 0) {
        close(lfd);
        return false;
    }
    if (s->pid == 0) {
        /* _exit, never exit: the child must not flush the test runner's
         * buffered output a second time. */
        stub_serve(s, lfd);
        _exit(0);
    }
    close(lfd);
    return true;
}

void it_stub_respond(it_stub *s, int status)
{
    FILE *f = fopen(s->ctl, "w");
    if (!f)
        return;
    fprintf(f, "%d %d\n", status, s->ttl > 0 ? s->ttl : 3600);
    fclose(f);
    s->status = status;
}

void it_stub_token_ttl(it_stub *s, int seconds)
{
    s->ttl = seconds;
    it_stub_respond(s, s->status);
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

static void stub_write_file(const it_stub *s, const char *what, const char *text)
{
    char path[600], tmp[640];
    stub_file(s, what, path, sizeof(path));
    /* Written beside and renamed over: the stub process reads these while
     * the test writes them, and fopen("w")'s truncate-then-fill window would
     * hand it half a document. */
    snprintf(tmp, sizeof(tmp), "%s.tmp.%d", path, (int)getpid());
    FILE *f = fopen(tmp, "w");
    if (!f)
        return;
    if (text)
        fputs(text, f);
    if (fclose(f) != 0 || rename(tmp, path) != 0)
        (void)unlink(tmp);
}

/* Seeds or clears the ConfigMap. Stored in the same shape a write leaves
 * behind -- the `data` block -- so that seeding and saving converge on one
 * representation and a test cannot pass against a shape the code never
 * produces. */
void it_stub_set_configmap(it_stub *s, const char *overrides_yaml)
{
    if (!overrides_yaml) {
        char path[600];
        stub_file(s, "configmap", path, sizeof(path));
        (void)unlink(path);
        stub_write_u64(s, "cmrv", stub_read_u64(s, "cmrv") + 1);
        return;
    }

    char   block[128 * 1024];
    size_t n = (size_t)snprintf(block, sizeof(block), "\"data\":{\"overrides.yaml\":\"");
    for (const char *p = overrides_yaml; *p && n + 8 < sizeof(block); p++) {
        switch (*p) {
        case '"':  n += (size_t)snprintf(block + n, sizeof(block) - n, "\\\""); break;
        case '\\': n += (size_t)snprintf(block + n, sizeof(block) - n, "\\\\"); break;
        case '\n': n += (size_t)snprintf(block + n, sizeof(block) - n, "\\n"); break;
        case '\r': n += (size_t)snprintf(block + n, sizeof(block) - n, "\\r"); break;
        case '\t': n += (size_t)snprintf(block + n, sizeof(block) - n, "\\t"); break;
        default:   block[n++] = *p; break;
        }
    }
    snprintf(block + n, sizeof(block) - n, "\"}");
    stub_write_file(s, "configmap", block);
    stub_write_u64(s, "cmrv", stub_read_u64(s, "cmrv") + 1);
}

size_t it_stub_configmap(const it_stub *s, char *out, size_t cap)
{
    return stub_read_file(s, "configmap", out, cap);
}

void it_stub_set_reply(const it_stub *s, const char *json)
{
    stub_write_file(s, "reply", json);
}

void it_stub_set_pods(const it_stub *s, const char *json)
{
    stub_write_file(s, "pods", json);
}

void it_stub_set_watch(const it_stub *s, const char *ndjson)
{
    stub_write_file(s, "watch", ndjson);
}

void it_stub_set_logconfigs(const it_stub *s, const char *json)
{
    stub_write_file(s, "logconfigs", json);
}

void it_stub_set_logconfig_watch(const it_stub *s, const char *ndjson)
{
    stub_write_file(s, "lcwatch", ndjson);
}

unsigned it_stub_logconfig_statuses(const it_stub *s)
{
    return (unsigned)stub_read_count(s, "lcstatuses");
}

size_t it_stub_logconfig_status_body(const it_stub *s, char *out, size_t cap)
{
    return stub_read_file(s, "lcstatus", out, cap);
}

unsigned it_stub_watches(const it_stub *s)
{
    char path[600];
    stub_file(s, "watches", path, sizeof(path));
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    unsigned n = 0;
    if (fscanf(f, "%u", &n) != 1)
        n = 0;
    fclose(f);
    return n;
}

unsigned it_stub_tokens_issued(const it_stub *s)
{
    char path[600];
    snprintf(path, sizeof(path), "%s/stub.tokens", s->dir);
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    unsigned n = 0;
    if (fscanf(f, "%u", &n) != 1)
        n = 0;
    fclose(f);
    return n;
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
    waitpid(s->pid, NULL, 0);
    s->pid = 0;
}
