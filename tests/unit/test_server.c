/* test_server.c -- the listener when every slot is taken.
 *
 * It is open to every pod, it has a fixed number of slots, and the kubelet's
 * probes are answered from it. What these hold it to: a connection that has
 * asked for nothing gives way to a newcomer, the oldest first; so does one
 * whose peer has stopped reading its answer, the longest stuck first; and a
 * connection that is being served -- a stream somebody is subscribed to --
 * never does.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "keepalive.h"
#include "loop.h"
#include "metrics.h"
#include "mono.h"
#include "server.h"
#include "suites.h"
#include "test.h"
#include "util.h"

static http_conn *g_stream;
static bool       g_stream_closed;

static void stream_closed(void *ud)
{
    (void)ud;
    g_stream_closed = true;
    g_stream        = nullptr;
}

static http_route_result on_stream(void *ud, const http_request *req, http_conn *c)
{
    (void)ud;
    (void)req;
    if (http_stream_begin(c, "text/plain") != 0)
        return HTTP_ROUTE_DONE;
    g_stream = c;
    http_conn_on_close(c, stream_closed, nullptr);
    return HTTP_ROUTE_STREAM;
}

/* An answer larger than the socket buffers between the two ends can be:
 * net.ipv4.tcp_wmem caps a send buffer at four megabytes. */
enum { BIG = 6 << 20 };
static http_route_result on_big(void *ud, const http_request *req, http_conn *c)
{
    (void)ud;
    (void)req;
    static char body[BIG];
    memset(body, 'x', sizeof(body));
    (void)http_respond(c, 200, "OK", "text/plain", body, sizeof(body), false);
    return HTTP_ROUTE_DONE;
}

static void turn(evloop *l, int passes)
{
    for (int i = 0; i < passes; i++)
        (void)loop_run_once(l, 5);
}

static int dial_with(int port, const char *say, int rcvbuf)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    if (rcvbuf) {
        /* A small window, and a small segment announced: the kernel sizes
         * the far end's send buffer by the segment, and loopback's is so
         * large that a megabyte would otherwise go into the buffer whole. */
        int mss = 536;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
        (void)setsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &mss, sizeof(mss));
    }
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    to.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&to, sizeof(to)) != 0) {
        close(fd);
        return -1;
    }
    if (say && write(fd, say, strlen(say)) != (ssize_t)strlen(say)) {
        close(fd);
        return -1;
    }
    (void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    return fd;
}

static int dial(int port, const char *say)
{
    return dial_with(port, say, 0);
}

/* Everything the peer has sent so far, without waiting for more. */
static size_t heard(int fd, char *out, size_t cap)
{
    size_t have = 0;
    for (;;) {
        ssize_t n = read(fd, out + have, cap - 1 - have);
        if (n <= 0)
            break;
        have += (size_t)n;
    }
    out[have] = '\0';
    return have;
}

/* Whether the peer has hung up: a read of nothing, not a read that would
 * block. */
static bool hung_up(int fd)
{
    char    c;
    ssize_t n = recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
    return n == 0;
}

/* Whether the server ended this connection before all of a BIG answer was
 * sent: what the kernels still held arrives, and then the end. One that is
 * still being answered stops arriving once the kernels have handed over what
 * they hold -- the loop is not turned here -- and does not end. */
static bool cut_short(int fd)
{
    static char sink[1 << 16];
    size_t      got = 0;
    for (;;) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, 1000) <= 0)
            return false;
        ssize_t n = read(fd, sink, sizeof(sink));
        if (n == 0)
            return got < BIG;
        if (n < 0 && errno == ECONNRESET)
            return true;
        if (n < 0 && errno != EAGAIN && errno != EINTR)
            return false;
        if (n > 0)
            got += (size_t)n;
    }
}

/* Whether the server has ended the connection: the end of the stream, or a
 * reset, which is what a close sends when what the peer said was not read. */
static bool ended(int fd)
{
    char    c;
    ssize_t n = recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
    return n == 0 || (n < 0 && errno == ECONNRESET);
}

/* The socket the server accepted for the connection `fd` dialled: the
 * descriptor in this process whose peer is where `fd` is. */
static int accepted_for(int fd)
{
    struct sockaddr_in mine = { 0 };
    socklen_t          ml   = sizeof(mine);
    if (getsockname(fd, (struct sockaddr *)&mine, &ml) != 0)
        return -1;
    for (int cand = 3; cand < 4096; cand++) {
        struct sockaddr_in peer = { 0 };
        socklen_t          pl   = sizeof(peer);
        if (cand != fd && getpeername(cand, (struct sockaddr *)&peer, &pl) == 0 &&
            pl == sizeof(peer) && peer.sin_port == mine.sin_port &&
            peer.sin_addr.s_addr == mine.sin_addr.s_addr)
            return cand;
    }
    return -1;
}

/* A peer that goes without a word -- a node that loses power, a partition
 * -- is found out within about a minute: every accepted connection is
 * probed when quiet, and what is sent on it may go unacknowledged for that
 * long and no longer. Left to the kernel's defaults it is two hours of
 * quiet, or a quarter of an hour of retransmitting what a subscription
 * writes, with the slot held all the while. */
static void test_a_vanished_peer_is_found_out(void)
{
    metrics_reset();
    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    int  port = 21000 + (int)((getpid() + 7) % 2000);
    char listen[32];
    snprintf(listen, sizeof(listen), "127.0.0.1:%d", port);
    const http_route   routes[] = { { "/stream", on_stream, nullptr } };
    http_server_config cfg      = { .listen      = listen,
                                    .max_conns   = 4,
                                    .routes      = routes,
                                    .route_count = _Countof(routes),
                                    .what        = "a test",
                                    .name        = "test" };
    http_server       *srv      = http_server_start_cfg(l, &cfg);
    CHECK(srv != nullptr);
    if (!srv) {
        loop_free(l);
        return;
    }

    int fd = dial(port, "GET /stream HTTP/1.1\r\n\r\n");
    turn(l, 4);
    CHECK(fd >= 0);
    int at = fd >= 0 ? accepted_for(fd) : -1;
    CHECK(at >= 0);
    if (at >= 0) {
        int       on = 0, idle = 0, every = 0, probes = 0;
        unsigned  unacked = 0;
        socklen_t n       = sizeof(int);
        CHECK(getsockopt(at, SOL_SOCKET, SO_KEEPALIVE, &on, &n) == 0);
        CHECK(on == 1);
        n = sizeof(int);
        CHECK(getsockopt(at, IPPROTO_TCP, TCP_KEEPIDLE, &idle, &n) == 0);
        CHECK_U64((uint64_t)idle, (uint64_t)KEEPALIVE_IDLE_S);
        n = sizeof(int);
        CHECK(getsockopt(at, IPPROTO_TCP, TCP_KEEPINTVL, &every, &n) == 0);
        CHECK_U64((uint64_t)every, (uint64_t)KEEPALIVE_EVERY_S);
        n = sizeof(int);
        CHECK(getsockopt(at, IPPROTO_TCP, TCP_KEEPCNT, &probes, &n) == 0);
        CHECK_U64((uint64_t)probes, (uint64_t)KEEPALIVE_PROBES);
        n = sizeof(unacked);
        CHECK(getsockopt(at, IPPROTO_TCP, TCP_USER_TIMEOUT, &unacked, &n) == 0);
        CHECK_U64(unacked, (uint64_t)KEEPALIVE_DEAD_S * 1000);
    }

    if (fd >= 0)
        close(fd);
    turn(l, 4);
    http_server_stop(srv);
    loop_free(l);
}

/* What the listener named "test" counted under `reason`, as a scrape reads
 * it. */
static unsigned long long closed_for(const char *reason)
{
    buf  page = BUF_INIT;
    char want[128];
    snprintf(want, sizeof(want), "listener=\"test\",reason=\"%s\"} ", reason);
    unsigned long long n = ~0ULL;
    if (metrics_render(&page) == 0 && buf_putc(&page, '\0') == 0) {
        const char *at = strstr(page.p, want);
        if (at)
            n = strtoull(at + strlen(want), nullptr, 10);
    }
    buf_free(&page);
    return n;
}

static void test_a_full_listener(void)
{
    enum { SLOTS = 8, SILENT = SLOTS - 1 };
    metrics_reset();
    g_stream        = nullptr;
    g_stream_closed = false;

    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    int  port = 21000 + (int)(getpid() % 2000);
    char listen[32];
    snprintf(listen, sizeof(listen), "127.0.0.1:%d", port);
    const http_route routes[] = { { "/stream", on_stream, nullptr } };
    http_server_config cfg = { .listen      = listen,
                               .max_conns   = SLOTS,
                               .routes      = routes,
                               .route_count = _Countof(routes),
                               .what        = "a test",
                               .name        = "test" };
    http_server *srv = http_server_start_cfg(l, &cfg);
    CHECK(srv != nullptr);
    if (!srv) {
        loop_free(l);
        return;
    }

    /* The one being served, first: the oldest connection there is from here
     * on. */
    int subscriber = dial(port, "GET /stream HTTP/1.1\r\n\r\n");
    turn(l, 4);
    CHECK(subscriber >= 0);
    CHECK(g_stream != nullptr);

    /* Then as many as fill the table, saying nothing. */
    int silent[SILENT + 6];
    for (int i = 0; i < SILENT; i++) {
        silent[i] = dial(port, i % 2 ? "GET /met" : nullptr);
        CHECK(silent[i] >= 0);
        turn(l, 2);
    }
    for (int i = 0; i < SILENT; i++)
        CHECK(!hung_up(silent[i]));

    /* A probe is answered, and it is the oldest silent connection that made
     * way for it. */
    int  probe = dial(port, "GET /healthz HTTP/1.1\r\n\r\n");
    char said[512];
    turn(l, 6);
    CHECK(probe >= 0 && heard(probe, said, sizeof(said)) > 0 && strstr(said, " 200 ") != nullptr);
    CHECK(hung_up(silent[0]));
    CHECK(!hung_up(silent[1]));
    CHECK_U64(closed_for("silent"), 1);

    /* Six more who say nothing, one after another: each turns out the silent
     * one before it, and never the one being served. */
    for (int i = SILENT; i < SILENT + 6; i++) {
        silent[i] = dial(port, nullptr);
        CHECK(silent[i] >= 0);
        turn(l, 2);
    }
    CHECK(!g_stream_closed);
    CHECK(g_stream != nullptr && http_stream_write(g_stream, "still here\n", 11));
    turn(l, 6);
    CHECK(heard(subscriber, said, sizeof(said)) > 0 && strstr(said, "still here") != nullptr);
    /* The first of the six took the probe's slot; the other five each made
     * a silent one go. Nothing else was cut short or turned away. */
    CHECK_U64(closed_for("silent"), 6);
    CHECK_U64(closed_for("unread"), 0);
    CHECK_U64(closed_for("turned_away"), 0);
    CHECK_U64(closed_for("deadline"), 0);
    CHECK_U64(closed_for("stalled"), 0);

    for (int i = 0; i < SILENT + 6; i++)
        if (silent[i] >= 0)
            close(silent[i]);
    close(probe);
    close(subscriber);
    turn(l, 4);
    http_server_stop(srv);
    loop_free(l);
    metrics_reset();
}

/* A probe whose request is in its socket, with a burst of connections
 * queued behind it: the listener takes the whole queue before it reads any
 * of them, and with the table full the probe, accepted in the same
 * millisecond as the rest and not yet read, looked as silent as they did --
 * and was turned out by one of them. It has asked; it is answered, and the
 * ones that said nothing make way. */
static void test_a_probe_queued_before_a_burst(void)
{
    enum { SLOTS = 8, BURST = 2 * SLOTS };
    metrics_reset();
    g_stream = nullptr;
    g_stream_closed    = false;

    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    int  port = 21000 + (int)((getpid() + 11) % 2000);
    char listen[32];
    snprintf(listen, sizeof(listen), "127.0.0.1:%d", port);
    http_server_config cfg = { .listen    = listen,
                               .max_conns = SLOTS,
                               .what      = "a test",
                               .name      = "test" };
    http_server       *srv = http_server_start_cfg(l, &cfg);
    CHECK(srv != nullptr);
    if (!srv) {
        loop_free(l);
        return;
    }

    /* Everything dialled, and the probe's request written, before the loop
     * turns once. */
    int probe = dial(port, "GET /healthz HTTP/1.1\r\n\r\n");
    int burst[BURST];
    for (int i = 0; i < BURST; i++)
        burst[i] = dial(port, nullptr);
    turn(l, 8);

    char said[512];
    CHECK(probe >= 0 && heard(probe, said, sizeof(said)) > 0 && strstr(said, " 200 ") != nullptr);
    /* The probe's slot was never the one given up. */
    CHECK(closed_for("silent") >= BURST + 1 - SLOTS);

    for (int i = 0; i < BURST; i++)
        if (burst[i] >= 0)
            close(burst[i]);
    if (probe >= 0)
        close(probe);
    turn(l, 4);
    http_server_stop(srv);
    loop_free(l);
    metrics_reset();
}

/* Peers that asked and then stopped reading -- a scraper that hangs, or
 * anybody on the pod network who wants the probes to fail: each answer is
 * larger than the socket buffers, so every one of them is still being
 * written when the table is full. Not one of them is silent, and they held
 * their slots until the idle deadline, ten seconds, and came back: the
 * kubelet's probe found no slot, three times in a row, and had a healthy
 * agent restarted. The one stuck longest makes way, as a silent one does. */
static void test_peers_that_stop_reading(void)
{
    enum { SLOTS = 6, STUCK = SLOTS - 1 };
    metrics_reset();
    g_stream = nullptr;
    g_stream_closed    = false;

    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    int  port = 23000 + (int)(getpid() % 2000);
    char listen[32];
    snprintf(listen, sizeof(listen), "127.0.0.1:%d", port);
    const http_route routes[] = { { "/stream", on_stream, nullptr },
                                  { "/big", on_big, nullptr } };
    http_server_config cfg = { .listen      = listen,
                               .max_conns   = SLOTS,
                               .routes      = routes,
                               .route_count = _Countof(routes),
                               .what        = "a test",
                               .name        = "test" };
    http_server *srv = http_server_start_cfg(l, &cfg);
    CHECK(srv != nullptr);
    if (!srv) {
        loop_free(l);
        return;
    }

    int subscriber = dial(port, "GET /stream HTTP/1.1\r\n\r\n");
    turn(l, 4);
    CHECK(subscriber >= 0 && g_stream != nullptr);

    int stuck[STUCK + 3];
    for (int i = 0; i < STUCK; i++) {
        stuck[i] = dial_with(port, "GET /big HTTP/1.1\r\n\r\n", 1024);
        CHECK(stuck[i] >= 0);
        turn(l, 4);
    }
    for (int i = 0; i < STUCK; i++)
        CHECK(!hung_up(stuck[i]));

    /* A probe is answered, and the first of them made way for it. */
    int  probe = dial(port, "GET /healthz HTTP/1.1\r\n\r\n");
    char said[512];
    turn(l, 6);
    CHECK(probe >= 0 && heard(probe, said, sizeof(said)) > 0 && strstr(said, " 200 ") != nullptr);
    CHECK(cut_short(stuck[0]));
    CHECK_U64(closed_for("unread"), 1);

    /* More of them, one after another: the first takes the probe's slot,
     * the next two each turn out the one stuck longest -- and never the
     * subscriber. */
    for (int i = STUCK; i < STUCK + 3; i++) {
        stuck[i] = dial_with(port, "GET /big HTTP/1.1\r\n\r\n", 1024);
        CHECK(stuck[i] >= 0);
        turn(l, 4);
    }
    CHECK(cut_short(stuck[1]));
    CHECK(cut_short(stuck[2]));
    CHECK_U64(closed_for("unread"), 3);
    CHECK_U64(closed_for("silent"), 0);
    CHECK(!g_stream_closed);
    CHECK(g_stream != nullptr && http_stream_write(g_stream, "still here\n", 11));
    turn(l, 4);
    CHECK(heard(subscriber, said, sizeof(said)) > 0 && strstr(said, "still here") != nullptr);

    for (int i = 0; i < STUCK + 3; i++)
        if (stuck[i] >= 0)
            close(stuck[i]);
    close(probe);
    close(subscriber);
    turn(l, 4);
    http_server_stop(srv);
    loop_free(l);
    metrics_reset();
}

/* The rest of what the listener ends unanswered, each counted: a newcomer
 * when every slot is being served, a connection past its deadline, and a
 * stream whose peer has stopped reading it. */
static void test_what_is_ended_unanswered(void)
{
    enum { SLOTS = 3 };
    metrics_reset();
    g_stream        = nullptr;
    g_stream_closed = false;

    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    int  port = 25000 + (int)(getpid() % 2000);
    char listen[32];
    snprintf(listen, sizeof(listen), "127.0.0.1:%d", port);
    const http_route routes[] = { { "/stream", on_stream, nullptr } };
    http_server_config cfg = { .listen      = listen,
                               .max_conns   = SLOTS,
                               .routes      = routes,
                               .route_count = _Countof(routes),
                               .what        = "a test",
                               .name        = "test" };
    http_server *srv = http_server_start_cfg(l, &cfg);
    CHECK(srv != nullptr);
    if (!srv) {
        loop_free(l);
        return;
    }

    /* Every slot served: a stream read by nobody, and two more streams. */
    int subscriber = dial_with(port, "GET /stream HTTP/1.1\r\n\r\n", 1024);
    turn(l, 4);
    http_conn *stream = g_stream;
    int        third  = dial(port, "GET /stream HTTP/1.1\r\n\r\n");
    turn(l, 4);
    int other = dial(port, "GET /stream HTTP/1.1\r\n\r\n");
    turn(l, 4);
    CHECK(subscriber >= 0 && third >= 0 && other >= 0 && stream != nullptr);

    /* A newcomer finds none, and is closed unanswered. */
    int late = dial(port, "GET /healthz HTTP/1.1\r\n\r\n");
    turn(l, 4);
    CHECK(late >= 0 && ended(late));
    CHECK_U64(closed_for("turned_away"), 1);

    /* The third stream's peer goes, and a request that never finishes its
     * head takes the slot. */
    close(third);
    turn(l, 4);
    int waiting = dial(port, "GET /met");
    turn(l, 4);
    CHECK(waiting >= 0 && !hung_up(waiting));

    /* The first stream is written to until its peer's window is full. */
    static char chunk[64 * 1024];
    memset(chunk, 'y', sizeof(chunk));
    for (int i = 0; i < 64 && stream && http_stream_write(stream, chunk, sizeof(chunk)); i++)
        turn(l, 1);

    /* Past the request deadline, the request has not been finished; past
     * the stall deadline, the stream has not drained. The other stream,
     * drained, stays. */
    mono_advance(61000);
    turn(l, 8);
    CHECK(hung_up(waiting));
    CHECK_U64(closed_for("deadline"), 1);
    CHECK_U64(closed_for("stalled"), 1);
    CHECK(!hung_up(other));
    CHECK_U64(closed_for("silent"), 0);
    CHECK_U64(closed_for("unread"), 0);

    close(late);
    close(subscriber);
    close(waiting);
    close(other);
    turn(l, 4);
    http_server_stop(srv);
    loop_free(l);
    metrics_reset();
}

/* What a request head may be: ended by a blank line, bare or not, within
 * 8 KB, and asking with GET or HEAD. Anything else is answered and closed. */
static void test_request_heads(void)
{
    metrics_reset();
    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    int  port = 25000 + (int)(getpid() % 2000);
    char listen[32];
    snprintf(listen, sizeof(listen), "127.0.0.1:%d", port);
    http_server_config cfg = { .listen = listen, .max_conns = 8, .what = "a test", .name = "test" };
    http_server       *srv = http_server_start_cfg(l, &cfg);
    CHECK(srv != nullptr);
    if (!srv) {
        loop_free(l);
        return;
    }

    /* One head just within the cap, one past it that never ends. */
    static char fits[8192], endless[9100];
    const char *open = "GET /healthz HTTP/1.1\r\nX-Pad: ";
    size_t      o    = strlen(open);
    memcpy(fits, open, o);
    memset(fits + o, 'a', 8000);
    memcpy(fits + o + 8000, "\r\n\r\n", 5);
    memcpy(endless, open, o);
    memset(endless + o, 'a', 9000);
    endless[o + 9000] = '\0';

    const struct {
        const char *say;
        const char *want;
    } cases[] = {
        { "GET /healthz HTTP/1.1\r\n\r\n", "HTTP/1.1 200 " },
        { "GET /healthz HTTP/1.1\nHost: x\n\n", "HTTP/1.1 200 " },
        { "HEAD /healthz HTTP/1.1\r\n\r\n", "HTTP/1.1 200 " },
        { "GET /nowhere HTTP/1.1\r\n\r\n", "HTTP/1.1 404 " },
        { "POST /healthz HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi", "HTTP/1.1 405 " },
        { "GET\r\n\r\n", "HTTP/1.1 400 " },
        { fits, "HTTP/1.1 200 " },
        { endless, "HTTP/1.1 431 " },
    };
    for (size_t i = 0; i < _Countof(cases); i++) {
        int fd = dial(port, cases[i].say);
        CHECK(fd >= 0);
        if (fd < 0)
            continue;
        turn(l, 8);
        char got[4096];
        (void)heard(fd, got, sizeof(got));
        bool as_wanted = strncmp(got, cases[i].want, strlen(cases[i].want)) == 0;
        CHECK(as_wanted);
        if (!as_wanted)
            fprintf(stderr, "    case %zu: want %s, got %.40s\n", i, cases[i].want, got);
        CHECK(ended(fd));
        close(fd);
    }

    http_server_stop(srv);
    loop_free(l);
    metrics_reset();
}

void suite_server(void)
{
    test_run("server/a-full-listener", test_a_full_listener);
    test_run("server/a-probe-queued-before-a-burst", test_a_probe_queued_before_a_burst);
    test_run("server/peers-that-stop-reading", test_peers_that_stop_reading);
    test_run("server/what-is-ended-unanswered", test_what_is_ended_unanswered);
    test_run("server/a-vanished-peer-is-found-out", test_a_vanished_peer_is_found_out);
    test_run("server/request-heads", test_request_heads);
}
