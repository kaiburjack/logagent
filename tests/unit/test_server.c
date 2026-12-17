/* test_server.c -- tests for the HTTP server, mostly for when every slot is
 * taken.
 *
 * Every pod can reach the listener, it has a fixed number of slots, and the
 * kubelet's probes go to it. These tests check three rules. A connection that
 * has sent no request is closed to make room for a new one, the oldest first.
 * A connection whose client stopped reading its response is also closed to
 * make room, the one stuck longest first. A connection that is being served,
 * such as a stream with a subscriber, is never closed to make room.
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

/* A response larger than the socket buffers between the two ends can hold.
 * net.ipv4.tcp_wmem limits a send buffer to four megabytes. */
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
        /* Use a small receive window and announce a small segment size. The
         * kernel sizes the other end's send buffer by the segment size, and
         * the loopback segment is so large that a megabyte would otherwise
         * fit into the buffer whole. */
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

/* Reads everything the server has sent so far, without waiting for more.
 * Returns the number of bytes read. */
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

/* Returns whether the server has closed the connection. A peek shows that as
 * a read of 0 bytes, not as a read that would block. */
static bool hung_up(int fd)
{
    char    c;
    ssize_t n = recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
    return n == 0;
}

/* Returns whether the server closed this connection before it sent the whole
 * BIG response. In that case the bytes still in the kernel buffers arrive,
 * and then the end of the stream. For a connection that is still being
 * served, the bytes stop once the kernel buffers are empty, because this
 * function does not run the loop, and the stream does not end. */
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

/* Returns whether the server has closed the connection. That shows as the end
 * of the stream, or as a reset, which a close sends when the server did not
 * read all the bytes the client sent. */
static bool ended(int fd)
{
    char    c;
    ssize_t n = recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
    return n == 0 || (n < 0 && errno == ECONNRESET);
}

/* Returns the socket that the server accepted for the connection `fd`
 * opened. It is the descriptor in this process whose peer address is the
 * local address of `fd`. Returns -1 if there is none. */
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

/* Checks that a client that disappears without closing (a node loses power,
 * a network partition) is detected within about a minute. Every accepted
 * connection gets keepalive probes when idle, and data sent on it may stay
 * unacknowledged for that long and no longer. With the kernel's defaults
 * detection would take two hours of idle time, or 15 minutes of
 * retransmitting what a subscription writes, and the slot would stay taken
 * the whole time. */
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

/* Returns the closed-connection count of the listener "test" for `reason`,
 * read from the rendered metrics page as a scrape reads it. Returns ~0 if the
 * series is missing. */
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

    /* Open the stream first, so that it is the oldest connection from now
     * on. */
    int subscriber = dial(port, "GET /stream HTTP/1.1\r\n\r\n");
    turn(l, 4);
    CHECK(subscriber >= 0);
    CHECK(g_stream != nullptr);

    /* Fill the other slots with connections that send no complete request. */
    int silent[SILENT + 6];
    for (int i = 0; i < SILENT; i++) {
        silent[i] = dial(port, i % 2 ? "GET /met" : nullptr);
        CHECK(silent[i] >= 0);
        turn(l, 2);
    }
    for (int i = 0; i < SILENT; i++)
        CHECK(!hung_up(silent[i]));

    /* A probe gets a response, and the oldest silent connection is closed to
     * make room for it. */
    int  probe = dial(port, "GET /healthz HTTP/1.1\r\n\r\n");
    char said[512];
    turn(l, 6);
    CHECK(probe >= 0 && heard(probe, said, sizeof(said)) > 0 && strstr(said, " 200 ") != nullptr);
    CHECK(hung_up(silent[0]));
    CHECK(!hung_up(silent[1]));
    CHECK_U64(closed_for("silent"), 1);

    /* Open six more silent connections, one after another. Each one that
     * finds no free slot closes the oldest silent connection, never the
     * stream. */
    for (int i = SILENT; i < SILENT + 6; i++) {
        silent[i] = dial(port, nullptr);
        CHECK(silent[i] >= 0);
        turn(l, 2);
    }
    CHECK(!g_stream_closed);
    CHECK(g_stream != nullptr && http_stream_write(g_stream, "still here\n", 11));
    turn(l, 6);
    CHECK(heard(subscriber, said, sizeof(said)) > 0 && strstr(said, "still here") != nullptr);
    /* The first of the six took the probe's free slot. The other five each
     * closed a silent one. No other connection was closed early or
     * refused. */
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

/* Checks a probe whose request is already in its socket, with a burst of
 * connections queued behind it. The listener accepts the whole queue before
 * it reads from any of them. With every slot taken, the probe is accepted in
 * the same millisecond as the rest and is not read yet, so it can look as
 * silent as they are. The probe has sent a request, so it must get a
 * response, and silent connections must be closed to make room instead. */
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

    /* Open every connection and write the probe's request before the loop
     * runs once. */
    int probe = dial(port, "GET /healthz HTTP/1.1\r\n\r\n");
    int burst[BURST];
    for (int i = 0; i < BURST; i++)
        burst[i] = dial(port, nullptr);
    turn(l, 8);

    char said[512];
    CHECK(probe >= 0 && heard(probe, said, sizeof(said)) > 0 && strstr(said, " 200 ") != nullptr);
    /* Only silent connections were closed to make room, never the probe. */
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

/* Checks clients that send a request and then stop reading, such as a
 * scraper that hangs, or anyone on the pod network who wants the probes to
 * fail. Each response is larger than the socket buffers, so every response is
 * still being written when all slots are taken. None of these connections is
 * silent. If they kept their slots until the idle deadline (ten seconds) and
 * then reconnected, the kubelet's probe would find no slot three times in a
 * row and restart a healthy agent. So the connection stuck longest is closed
 * to make room, as a silent one is. */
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

    /* A probe gets a response, and the first stuck connection is closed to
     * make room for it. */
    int  probe = dial(port, "GET /healthz HTTP/1.1\r\n\r\n");
    char said[512];
    turn(l, 6);
    CHECK(probe >= 0 && heard(probe, said, sizeof(said)) > 0 && strstr(said, " 200 ") != nullptr);
    CHECK(cut_short(stuck[0]));
    CHECK_U64(closed_for("unread"), 1);

    /* Open three more, one after another. The first takes the probe's free
     * slot. The next two each close the connection stuck longest, and never
     * the subscriber. */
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

/* Checks the other cases where the listener closes a connection without a
 * response, and that each one is counted: a new connection when every slot
 * is being served, a connection past its deadline, and a stream whose client
 * stopped reading. */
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

    /* Fill every slot with a stream: one that nobody reads, and two more. */
    int subscriber = dial_with(port, "GET /stream HTTP/1.1\r\n\r\n", 1024);
    turn(l, 4);
    http_conn *stream = g_stream;
    int        third  = dial(port, "GET /stream HTTP/1.1\r\n\r\n");
    turn(l, 4);
    int other = dial(port, "GET /stream HTTP/1.1\r\n\r\n");
    turn(l, 4);
    CHECK(subscriber >= 0 && third >= 0 && other >= 0 && stream != nullptr);

    /* A new connection finds no slot and is closed without a response. */
    int late = dial(port, "GET /healthz HTTP/1.1\r\n\r\n");
    turn(l, 4);
    CHECK(late >= 0 && ended(late));
    CHECK_U64(closed_for("turned_away"), 1);

    /* The third stream's client closes, and a request that never finishes
     * its head takes the slot. */
    close(third);
    turn(l, 4);
    int waiting = dial(port, "GET /met");
    turn(l, 4);
    CHECK(waiting >= 0 && !hung_up(waiting));

    /* Write to the first stream until its client's receive window is full. */
    static char chunk[64 * 1024];
    memset(chunk, 'y', sizeof(chunk));
    for (int i = 0; i < 64 && stream && http_stream_write(stream, chunk, sizeof(chunk)); i++)
        turn(l, 1);

    /* Move past the request deadline, with the request still unfinished, and
     * past the stall deadline, with the stream still not drained. Both are
     * closed. The other stream has drained and stays open. */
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

/* Checks which request heads the server accepts. A head must end with a blank
 * line (CRLF or bare LF), fit in 8 KB, and use GET or HEAD. Every case gets a
 * response with the expected status, and then the server closes the
 * connection. */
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

    /* One head just within the limit, and one past it that never ends. */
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
