/* test_server.c -- the listener when every slot is taken.
 *
 * It is open to every pod, it has a fixed number of slots, and the kubelet's
 * probes are answered from it. What these hold it to: a connection that has
 * asked for nothing gives way to a newcomer, the oldest first; so does one
 * whose peer has stopped reading its answer, the longest stuck first; and a
 * connection that is being served -- a stream somebody is subscribed to, a
 * request a handler has taken to answer later -- never does.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "loop.h"
#include "metrics.h"
#include "server.h"
#include "suites.h"
#include "test.h"
#include "util.h"

static http_conn *g_stream;
static http_conn *g_later;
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

static http_route_result on_later(void *ud, const http_request *req, http_conn *c)
{
    (void)ud;
    (void)req;
    http_conn_defer(c);
    g_later = c;
    return HTTP_ROUTE_DONE;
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

static void test_a_full_listener(void)
{
    enum { SLOTS = 8, SILENT = SLOTS - 2 };
    metrics_reset();
    g_stream = g_later = nullptr;
    g_stream_closed    = false;

    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    int  port = 21000 + (int)(getpid() % 2000);
    char listen[32];
    snprintf(listen, sizeof(listen), "127.0.0.1:%d", port);
    const http_route routes[] = { { "/stream", on_stream, nullptr },
                                  { "/later", on_later, nullptr } };
    http_server_config cfg = { .listen      = listen,
                               .max_conns   = SLOTS,
                               .routes      = routes,
                               .route_count = _Countof(routes),
                               .what        = "a test" };
    http_server *srv = http_server_start_cfg(l, &cfg);
    CHECK(srv != nullptr);
    if (!srv) {
        loop_free(l);
        return;
    }

    /* The two that are being served, first: the oldest connections there
     * are from here on. */
    int subscriber = dial(port, "GET /stream HTTP/1.1\r\n\r\n");
    turn(l, 4);
    int waiting = dial(port, "GET /later HTTP/1.1\r\n\r\n");
    turn(l, 4);
    CHECK(subscriber >= 0 && waiting >= 0);
    CHECK(g_stream != nullptr && g_later != nullptr);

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

    /* Six more who say nothing, one after another: each turns out the silent
     * one before it, and never the two that are being served. */
    for (int i = SILENT; i < SILENT + 6; i++) {
        silent[i] = dial(port, nullptr);
        CHECK(silent[i] >= 0);
        turn(l, 2);
    }
    CHECK(!g_stream_closed);
    CHECK(g_stream != nullptr && http_stream_write(g_stream, "still here\n", 11));
    CHECK(http_respond_late(g_later, 200, "OK", "text/plain", "at last\n", 8) == 0);
    turn(l, 6);
    CHECK(heard(subscriber, said, sizeof(said)) > 0 && strstr(said, "still here") != nullptr);
    CHECK(heard(waiting, said, sizeof(said)) > 0 && strstr(said, "at last") != nullptr);

    for (int i = 0; i < SILENT + 6; i++)
        if (silent[i] >= 0)
            close(silent[i]);
    close(probe);
    close(subscriber);
    close(waiting);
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
    g_stream = g_later = nullptr;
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
                               .what        = "a test" };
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

void suite_server(void)
{
    test_run("server/a-full-listener", test_a_full_listener);
    test_run("server/peers-that-stop-reading", test_peers_that_stop_reading);
}
