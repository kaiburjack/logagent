#include "resolver.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

#include "memstat.h"
#include "mono.h"
#include "util.h"

typedef struct {
    char                 host[RESOLVER_HOST_MAX];
    uint16_t             port;
    resolver_fn         *fn;
    resolver_release_fn *release;
} request;

/* Shared with the thread, under g_mu. */
static pthread_mutex_t g_mu   = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_work = PTHREAD_COND_INITIALIZER;
static request         g_req[RESOLVER_PENDING_MAX];
static unsigned        g_req_head, g_req_count;
static resolver_answer g_ans[RESOLVER_PENDING_MAX];
static unsigned        g_ans_head, g_ans_count;
static bool            g_stop;
static bool            g_busy; /* inside a lookup */

/* The loop's alone. */
static evloop           *g_loop;
static resolver_done_fn *g_done;
static pthread_t         g_thread;
static bool              g_running;
static int               g_wake[2] = { -1, -1 };
static unsigned          g_pending; /* asked and not yet handed to g_done */

/* The thread's stack: getaddrinfo and the C library's DNS code under it keep
 * a few kilobytes of buffers there; a sanitizer's frames are larger. Only
 * what is touched is resident. */
static constexpr size_t STACK = 512u * 1024u;

static void lookup(const request *rq, resolver_answer *out)
{
    memset(out, 0, sizeof(*out));
    str_copy(out->host, sizeof(out->host), rq->host);
    out->port = rq->port;

    char service[8];
    snprintf(service, sizeof(service), "%u", (unsigned)rq->port);
    struct addrinfo hints = {
        .ai_family   = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
        .ai_protocol = IPPROTO_TCP,
        .ai_flags    = AI_ADDRCONFIG,
    };
    struct addrinfo *res     = nullptr;
    uint64_t         started = now_mono_ms();
    errno                    = 0;
    out->rc                  = rq->fn(rq->host, service, &hints, &res);
    out->sys_errno           = errno;
    out->spent_ms            = now_mono_ms() - started;
    for (const struct addrinfo *a = res; a && out->count < RESOLVER_ADDRS_MAX; a = a->ai_next) {
        if ((a->ai_family != AF_INET && a->ai_family != AF_INET6) ||
            a->ai_addrlen > sizeof(out->addr[0].addr))
            continue;
        memcpy(&out->addr[out->count].addr, a->ai_addr, a->ai_addrlen);
        out->addr[out->count].len = (socklen_t)a->ai_addrlen;
        out->count++;
    }
    if (res)
        rq->release(res);
}

static void *run(void *arg)
{
    (void)arg;
    memstat_thread_uncounted();
    for (;;) {
        pthread_mutex_lock(&g_mu);
        while (!g_stop && !g_req_count)
            pthread_cond_wait(&g_work, &g_mu);
        if (g_stop) {
            pthread_mutex_unlock(&g_mu);
            return nullptr;
        }
        request rq = g_req[g_req_head];
        g_req_head = (g_req_head + 1) % RESOLVER_PENDING_MAX;
        g_req_count--;
        g_busy = true;
        pthread_mutex_unlock(&g_mu);

        resolver_answer a;
        lookup(&rq, &a);

        pthread_mutex_lock(&g_mu);
        g_busy = false;
        /* There is room: an answer is made only for a request taken, and the
         * loop has no more than RESOLVER_PENDING_MAX of those out. */
        g_ans[(g_ans_head + g_ans_count) % RESOLVER_PENDING_MAX] = a;
        g_ans_count++;
        bool stop = g_stop;
        pthread_mutex_unlock(&g_mu);
        if (stop)
            return nullptr;
        /* A full pipe has bytes in it already, and the loop takes every
         * answer there is each time it reads. */
        unsigned char one = 1;
        ssize_t       n;
        do
            n = write(g_wake[1], &one, 1);
        while (n < 0 && errno == EINTR);
    }
}

static void on_wake(void *ud, uint32_t events)
{
    (void)ud;
    (void)events;
    unsigned char drain[64];
    while (read(g_wake[0], drain, sizeof(drain)) > 0)
        ;
    for (;;) {
        resolver_answer a;
        pthread_mutex_lock(&g_mu);
        bool have = g_ans_count > 0;
        if (have) {
            a          = g_ans[g_ans_head];
            g_ans_head = (g_ans_head + 1) % RESOLVER_PENDING_MAX;
            g_ans_count--;
        }
        pthread_mutex_unlock(&g_mu);
        if (!have)
            return;
        g_pending--;
        g_done(&a);
    }
}

static bool nonblocking(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    return fl >= 0 && fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0 &&
           fcntl(fd, F_SETFD, FD_CLOEXEC) == 0;
}

bool resolver_start(evloop *loop, resolver_done_fn *done)
{
    if (g_running)
        return true;
    if (pipe(g_wake) != 0)
        return false;
    int err = 0;
    if (!nonblocking(g_wake[0]) || !nonblocking(g_wake[1]) ||
        loop_add_fd(loop, g_wake[0], EPOLLIN, on_wake, nullptr) != 0) {
        err = errno;
        goto fail;
    }
    g_loop      = loop;
    g_done      = done;
    g_stop      = false;
    g_req_count = g_ans_count = 0;
    g_pending                 = 0;

    /* Every signal blocked from its first instruction: the loop takes them
     * through a signalfd, which sees only what no thread lets through. */
    pthread_attr_t attr;
    sigset_t       all, was;
    sigfillset(&all);
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, STACK);
    pthread_sigmask(SIG_SETMASK, &all, &was);
    err = pthread_create(&g_thread, &attr, run, nullptr);
    pthread_sigmask(SIG_SETMASK, &was, nullptr);
    pthread_attr_destroy(&attr);
    if (err) {
        loop_del_fd(loop, g_wake[0]);
        goto fail;
    }
    g_running = true;
    return true;

fail:
    close(g_wake[0]);
    close(g_wake[1]);
    g_wake[0] = g_wake[1] = -1;
    errno                 = err;
    return false;
}

bool resolver_running(void)
{
    return g_running;
}

bool resolver_ask(const char *host, uint16_t port, resolver_fn *fn, resolver_release_fn *release)
{
    if (!g_running || g_pending >= RESOLVER_PENDING_MAX)
        return false;
    request rq = { .port = port, .fn = fn, .release = release };
    str_copy(rq.host, sizeof(rq.host), host);
    pthread_mutex_lock(&g_mu);
    g_req[(g_req_head + g_req_count) % RESOLVER_PENDING_MAX] = rq;
    g_req_count++;
    pthread_cond_signal(&g_work);
    pthread_mutex_unlock(&g_mu);
    g_pending++;
    return true;
}

void resolver_stop(void)
{
    if (!g_running)
        return;
    pthread_mutex_lock(&g_mu);
    g_stop    = true;
    bool busy = g_busy;
    pthread_cond_signal(&g_work);
    pthread_mutex_unlock(&g_mu);
    /* Inside getaddrinfo it stays for as long as the resolver takes, and is
     * left to end with the process; it finds the stop when it comes out, and
     * writes nothing more. Otherwise it is on its way out now. */
    if (busy)
        pthread_detach(g_thread);
    else
        pthread_join(g_thread, nullptr);
    loop_del_fd(g_loop, g_wake[0]);
    close(g_wake[0]);
    close(g_wake[1]);
    g_wake[0] = g_wake[1] = -1;
    g_running             = false;
}
