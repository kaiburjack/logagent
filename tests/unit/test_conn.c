/* test_conn.c -- what every connection the agent opens is set up with.
 *
 * The connection under test is opened to a listener that never accepts: the
 * kernel completes the handshake from its backlog, which is all a question
 * about the socket's own settings needs.
 */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <stdatomic.h>
#include <time.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "conn.h"
#include "grpc.h"
#include "http.h"
#include "loop.h"
#include "metrics.h"
#include "mono.h"
#include "suites.h"
#include "test.h"

static void on_conn(void *ud)
{
    (void)ud;
}

/* The socket of this process whose other end is `peer`, or -1: the one
 * conn.c opened, which it keeps to itself. */
static int socket_to(const struct sockaddr_in *peer)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d)
        return -1;
    int            found = -1;
    struct dirent *ent;
    while ((ent = readdir(d)) != nullptr) {
        char *end = nullptr;
        long  fd  = strtol(ent->d_name, &end, 10);
        if (!end || *end || end == ent->d_name)
            continue;
        struct sockaddr_in p;
        socklen_t          pl = sizeof(p);
        if (getpeername((int)fd, (struct sockaddr *)&p, &pl) == 0 && p.sin_family == AF_INET &&
            p.sin_port == peer->sin_port && p.sin_addr.s_addr == peer->sin_addr.s_addr)
            found = (int)fd;
    }
    closedir(d);
    return found;
}

static int sockopt(int fd, int level, int name)
{
    int       v  = -1;
    socklen_t vl = sizeof(v);
    return getsockopt(fd, level, name, &v, &vl) == 0 ? v : -1;
}

/* A NAT or a load balancer forgets a connection that has been quiet for some
 * minutes and tells neither end, and the kernel's own keepalive starts
 * probing after two hours: a request after a quiet spell went to nothing and
 * waited out its timeout. Every connection is probed from half a minute of
 * quiet, which keeps it in their tables, and one whose other end is gone is
 * found dead within a minute. */
static void test_a_quiet_connection_is_probed(void)
{
    int                l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t          al = sizeof(a);
    CHECK(l >= 0);
    if (l < 0)
        return;
    CHECK(bind(l, (struct sockaddr *)&a, sizeof(a)) == 0);
    CHECK(listen(l, 4) == 0);
    CHECK(getsockname(l, (struct sockaddr *)&a, &al) == 0);

    evloop     *loop = loop_new();
    conn_config cfg  = { .host = "127.0.0.1", .port = ntohs(a.sin_port), .connect_timeout_ms = 5000 };
    conn       *c    = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(c != nullptr);
    if (c) {
        CHECK(conn_open(c) == 0);
        for (int i = 0; i < 100 && conn_state_of(c) == CONN_CONNECTING; i++)
            loop_run_once(loop, 10);
        CHECK(conn_state_of(c) == CONN_READY);

        int fd = socket_to(&a);
        CHECK(fd >= 0);
        if (fd >= 0) {
            CHECK_U64(sockopt(fd, SOL_SOCKET, SO_KEEPALIVE), 1);
            CHECK_U64(sockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE), 30);
            CHECK_U64(sockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL), 10);
            CHECK_U64(sockopt(fd, IPPROTO_TCP, TCP_KEEPCNT), 3);
            CHECK_U64(sockopt(fd, IPPROTO_TCP, TCP_NODELAY), 1);
        }
        conn_free(c);
    }
    if (loop)
        loop_free(loop);
    close(l);
}

/* What the name the next test asks for resolves to, numerically. */
static const char *g_moved_to = "127.0.0.2";

static int resolve_moved(const char *host, const char *service, const struct addrinfo *hints,
                         struct addrinfo **res)
{
    if (strcmp(host, "moved.conn.test") != 0)
        return EAI_NONAME;
    struct addrinfo h = *hints;
    h.ai_flags        = AI_NUMERICHOST;
    return getaddrinfo(g_moved_to, service, &h, res);
}

/* A listener at addr:port, port 0 for any; -1 if it cannot be made. */
static int listen_at(const char *addr, uint16_t *port)
{
    int                l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(*port) };
    socklen_t          al = sizeof(a);
    if (l < 0 || inet_pton(AF_INET, addr, &a.sin_addr) != 1 ||
        bind(l, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(l, 4) != 0 ||
        getsockname(l, (struct sockaddr *)&a, &al) != 0) {
        if (l >= 0)
            close(l);
        return -1;
    }
    *port = ntohs(a.sin_port);
    return l;
}

static conn_state settle(evloop *loop, conn *c)
{
    for (int i = 0; i < 200 && conn_state_of(c) == CONN_CONNECTING; i++)
        loop_run_once(loop, 10);
    return conn_state_of(c);
}

/* A name that moved to another address while a connection to the old one
 * still stands: the old address refuses every new connection, and the name
 * is asked again once it has -- not served from the cache for as long as
 * that one connection lasts, with every new one refused. */
static void test_a_name_is_asked_again_past_a_live_connection(void)
{
    uint16_t port = 0;
    int      old_l = listen_at("127.0.0.2", &port);
    int      new_l = old_l >= 0 ? listen_at("127.0.0.3", &port) : -1;
    if (old_l < 0 || new_l < 0) {
        printf("  (skipped: cannot listen on 127.0.0.2 and 127.0.0.3)\n");
        if (old_l >= 0)
            close(old_l);
        return;
    }
    conn_set_resolver(resolve_moved, nullptr);
    g_moved_to = "127.0.0.2";

    evloop     *loop = loop_new();
    conn_config cfg  = { .host = "moved.conn.test", .port = port, .connect_timeout_ms = 5000 };
    conn       *live = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    conn       *next = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(live && next);
    if (live && next) {
        CHECK(conn_open(live) == 0);
        CHECK(settle(loop, live) == CONN_READY);
        /* Taken off the backlog, so that it outlives its listener. */
        int held = accept(old_l, nullptr, nullptr);
        CHECK(held >= 0);
        close(old_l);
        old_l = -1;

        /* The name moves; the answer the cache holds grows old. The clock
         * runs on from ten minutes ahead. */
        g_moved_to = "127.0.0.3";
        CHECK(mono_fake());
        mono_advance(10 * 60 * 1000);
        mono_real();

        /* The old address refuses... */
        (void)conn_open(next);
        CHECK(settle(loop, next) == CONN_FAILED);
        conn_close(next);
        /* ...and the next connection goes where the name is now. */
        (void)conn_open(next);
        CHECK(settle(loop, next) == CONN_READY);
        CHECK(conn_state_of(live) == CONN_READY);
        if (held >= 0)
            close(held);
    }
    conn_free(next);
    conn_free(live);
    if (loop)
        loop_free(loop);
    conn_set_resolver(nullptr, nullptr);
    if (old_l >= 0)
        close(old_l);
    close(new_l);
}

/* Whether the next test's resolver is answering. */
static bool g_dns_down = false;

static int resolve_flaky(const char *host, const char *service, const struct addrinfo *hints,
                         struct addrinfo **res)
{
    if (strcmp(host, "flaky.conn.test") != 0)
        return EAI_NONAME;
    if (g_dns_down)
        return EAI_AGAIN;
    struct addrinfo h = *hints;
    h.ai_flags        = AI_NUMERICHOST;
    return getaddrinfo("127.0.0.2", service, &h, res);
}

/* A listener at 127.0.0.2:port, port 0 for any, that a later one may take
 * the place of while connections still stand on the port: Linux lets the
 * port be bound again only when every socket on it allows it, the
 * connections accepted from this one included. */
static int listen_reusable(uint16_t *port)
{
    int                l  = socket(AF_INET, SOCK_STREAM, 0);
    int                on = 1;
    struct sockaddr_in a  = { .sin_family = AF_INET, .sin_port = htons(*port) };
    socklen_t          al = sizeof(a);
    if (l < 0 || setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0 ||
        inet_pton(AF_INET, "127.0.0.2", &a.sin_addr) != 1 ||
        bind(l, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(l, 4) != 0 ||
        getsockname(l, (struct sockaddr *)&a, &al) != 0) {
        if (l >= 0)
            close(l);
        return -1;
    }
    *port = ntohs(a.sin_port);
    return l;
}

/* The cluster's DNS down -- kube-dns restarting -- just when a destination
 * that is serving had one connection refused: the name was doubted, asked
 * again, and the failed answer threw away the address the standing
 * connections were using. Every new connection was refused "cannot resolve"
 * for as long as DNS was down, each attempt blocking the loop on the
 * resolver. The address is kept, and the name asked again later. */
static void test_a_resolver_failure_keeps_a_live_name(void)
{
    uint16_t port = 0;
    int      l    = listen_reusable(&port);
    if (l < 0) {
        printf("  (skipped: cannot listen on 127.0.0.2)\n");
        return;
    }
    conn_set_resolver(resolve_flaky, nullptr);
    g_dns_down = false;

    evloop     *loop = loop_new();
    conn_config cfg  = { .host = "flaky.conn.test", .port = port, .connect_timeout_ms = 5000 };
    conn       *live = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    conn       *next = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(live && next);
    if (live && next) {
        CHECK(conn_open(live) == 0);
        CHECK(settle(loop, live) == CONN_READY);
        int held = accept(l, nullptr, nullptr);
        CHECK(held >= 0);

        /* One refusal -- the server busy for a moment -- doubts the name. */
        close(l);
        (void)conn_open(next);
        CHECK(settle(loop, next) == CONN_FAILED);
        conn_close(next);
        l = listen_reusable(&port);
        CHECK(l >= 0);

        /* DNS goes down, and the doubt's window passes. */
        g_dns_down = true;
        CHECK(mono_fake());
        mono_advance(11 * 1000);
        mono_real();
        (void)conn_open(next);
        CHECK(settle(loop, next) == CONN_READY);
        conn_close(next);
        CHECK(conn_state_of(live) == CONN_READY);
        if (held >= 0)
            close(held);
    }
    conn_free(next);
    conn_free(live);
    if (loop)
        loop_free(loop);
    conn_set_resolver(nullptr, nullptr);
    g_dns_down = false;
    if (l >= 0)
        close(l);
}

/* "twins.conn.test" is two addresses, 127.0.0.2 and 127.0.0.3, in that
 * order: a list built here, which only its own release can free. */
typedef struct {
    struct addrinfo    ai; /* first: the node is freed through it */
    struct sockaddr_in sin;
} twin_node;

static void release_twins(struct addrinfo *ai)
{
    while (ai) {
        struct addrinfo *next = ai->ai_next;
        free(ai);
        ai = next;
    }
}

static int resolve_twins(const char *host, const char *service, const struct addrinfo *hints,
                         struct addrinfo **res)
{
    (void)hints;
    if (strcmp(host, "twins.conn.test") != 0)
        return EAI_NONAME;
    static const char *const at[] = { "127.0.0.2", "127.0.0.3" };
    struct addrinfo          *head = nullptr, **tail = &head;
    for (size_t i = 0; i < _Countof(at); i++) {
        twin_node *n = calloc(1, sizeof(*n));
        if (!n) {
            release_twins(head);
            return EAI_MEMORY;
        }
        n->sin.sin_family  = AF_INET;
        n->sin.sin_port    = htons((uint16_t)atoi(service));
        (void)inet_pton(AF_INET, at[i], &n->sin.sin_addr);
        n->ai.ai_family    = AF_INET;
        n->ai.ai_socktype  = SOCK_STREAM;
        n->ai.ai_protocol  = IPPROTO_TCP;
        n->ai.ai_addr      = (struct sockaddr *)&n->sin;
        n->ai.ai_addrlen   = sizeof(n->sin);
        *tail              = &n->ai;
        tail               = &n->ai.ai_next;
    }
    *res = head;
    return 0;
}

/* Runs the loop until the connection is up or has failed, with its timer. */
static conn_state settle_all(evloop *loop, conn *c, int closer)
{
    for (int i = 0; i < 400; i++) {
        conn_state st = conn_state_of(c);
        if (st == CONN_READY || st == CONN_FAILED)
            return st;
        /* A peer that is no TLS server: it takes the connection and hangs up. */
        int fd = accept(closer, nullptr, nullptr);
        if (fd >= 0)
            close(fd);
        loop_run_once(loop, 10);
        conn_tick(c, now_mono_ms());
    }
    return conn_state_of(c);
}

/* A connection the listener has waiting, taken and let go: whether there was one. */
static bool reached(int l)
{
    int fd = accept(l, nullptr, nullptr);
    if (fd < 0)
        return false;
    close(fd);
    return true;
}

/* A name with two addresses, the first of which takes TCP and fails TLS --
 * a node whose certificate expired, a proxy that speaks plain HTTP there.
 * The handshake's failure is the address's: the next attempt goes to the
 * second address, and one that times out in the handshake there sends the
 * one after back to the first. Counted only for a refused or timed-out
 * connect, every attempt went to the first address for ever, the second
 * never dialled. */
static void test_a_failed_handshake_moves_on_to_the_next_address(void)
{
    if (!conn_tls_available()) {
        printf("  (skipped: a build without TLS)\n");
        return;
    }
    uint16_t port   = 0;
    int      first  = listen_at("127.0.0.2", &port);
    int      second = first >= 0 ? listen_at("127.0.0.3", &port) : -1;
    if (first < 0 || second < 0) {
        printf("  (skipped: cannot listen on 127.0.0.2 and 127.0.0.3 on one port)\n");
        if (first >= 0)
            close(first);
        return;
    }
    CHECK(fcntl(first, F_SETFL, O_NONBLOCK) == 0);
    CHECK(fcntl(second, F_SETFL, O_NONBLOCK) == 0);
    conn_set_resolver(resolve_twins, release_twins);

    evloop     *loop = loop_new();
    conn_config cfg  = { .host               = "twins.conn.test",
                         .port               = port,
                         .tls                = true,
                         .insecure           = true,
                         .connect_timeout_ms = 300 };
    conn       *c    = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(c != nullptr);
    if (c) {
        /* The first address hangs up in the handshake. */
        (void)conn_open(c);
        CHECK(settle_all(loop, c, first) == CONN_FAILED);
        CHECK(strstr(conn_error(c), "at 127.0.0.2 (address 1 of 2)") != nullptr);
        conn_close(c);
        CHECK(!reached(second));

        /* The next attempt goes to the second, which never answers the
         * handshake: out of time there. */
        (void)conn_open(c);
        CHECK(settle_all(loop, c, -1) == CONN_FAILED);
        CHECK(reached(second));
        CHECK(!reached(first));
        CHECK(strstr(conn_error(c), "TLS handshake") != nullptr);
        /* Counted in this attempt's order, which starts where the last left off. */
        CHECK(strstr(conn_error(c), "at 127.0.0.3 (address 1 of 2)") != nullptr);
        conn_close(c);

        /* And the one after that is back at the first. */
        (void)conn_open(c);
        CHECK(settle_all(loop, c, first) == CONN_FAILED);
        CHECK(strstr(conn_error(c), "at 127.0.0.2 (address 1 of 2)") != nullptr);
        CHECK(!reached(second));
        conn_close(c);
    }
    conn_free(c);
    if (loop)
        loop_free(loop);
    conn_set_resolver(nullptr, nullptr);
    close(first);
    close(second);
    /* The handshakes set up the process's crypto, which the agent gives back
     * at exit; so does this case, which is a process of its own. */
    conn_crypto_free();
}

/* A server that takes connections and answers each request on them with a
 * 204, served between turns of the client's loop. One request at a time. */
typedef struct {
    int      l;
    int      fd[8];
    size_t   have[8];
    char     in[8][4096];
    unsigned accepted;
    unsigned answered;
} mini_server;

static void mini_serve(mini_server *m)
{
    int fd;
    while ((fd = accept(m->l, nullptr, nullptr)) >= 0) {
        m->accepted++;
        (void)fcntl(fd, F_SETFL, O_NONBLOCK);
        bool kept = false;
        for (size_t i = 0; i < 8 && !kept; i++)
            if (m->fd[i] < 0) {
                m->fd[i]   = fd;
                m->have[i] = 0;
                kept       = true;
            }
        if (!kept)
            close(fd);
    }
    for (size_t i = 0; i < 8; i++) {
        if (m->fd[i] < 0)
            continue;
        ssize_t r = recv(m->fd[i], m->in[i] + m->have[i], sizeof(m->in[i]) - 1 - m->have[i], 0);
        if (r == 0) {
            close(m->fd[i]);
            m->fd[i] = -1;
            continue;
        }
        if (r < 0)
            continue;
        m->have[i] += (size_t)r;
        m->in[i][m->have[i]] = '\0';
        const char *end = strstr(m->in[i], "\r\n\r\n");
        const char *cl  = strstr(m->in[i], "Content-Length: ");
        if (!end || !cl)
            continue;
        size_t want = (size_t)(end + 4 - m->in[i]) + strtoul(cl + 16, nullptr, 10);
        if (m->have[i] < want)
            continue;
        static const char ok[] = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
        (void)send(m->fd[i], ok, sizeof(ok) - 1, MSG_NOSIGNAL);
        m->have[i] = 0;
        m->answered++;
    }
}

static void mini_stop(mini_server *m)
{
    for (size_t i = 0; i < 8; i++)
        if (m->fd[i] >= 0)
            close(m->fd[i]);
    close(m->l);
}

typedef struct {
    bool done;
    int  status;
    char error[256];
} answer;

static void on_answer(void *ud, const http_response *r)
{
    answer *a = ud;
    a->done   = true;
    a->status = r->ok ? r->status : -1;
    snprintf(a->error, sizeof(a->error), "%s", r->ok || !r->error ? "" : r->error);
}

/* The same name with two addresses, through an HTTP client whose request
 * deadline comes before the connection's own -- a sink whose `timeout` is
 * under the ten seconds it gives a connect and a handshake. Neither address
 * answers the handshake. The request's deadline ends the attempt, and it is
 * the address's failure as much as the connection's own deadline would have
 * made it: the next request goes to the second address, and the error says
 * what did not finish. Ended as a request that went unanswered instead,
 * nothing told the addresses, and every request went back to the first --
 * for as long as the name kept answering with it, past every re-resolve. */
static void test_a_request_deadline_in_the_handshake_moves_on(void)
{
    if (!conn_tls_available()) {
        printf("  (skipped: a build without TLS)\n");
        return;
    }
    uint16_t port   = 0;
    int      first  = listen_at("127.0.0.2", &port);
    int      second = first >= 0 ? listen_at("127.0.0.3", &port) : -1;
    if (first < 0 || second < 0) {
        printf("  (skipped: cannot listen on 127.0.0.2 and 127.0.0.3 on one port)\n");
        if (first >= 0)
            close(first);
        return;
    }
    CHECK(fcntl(first, F_SETFL, O_NONBLOCK) == 0);
    CHECK(fcntl(second, F_SETFL, O_NONBLOCK) == 0);
    conn_set_resolver(resolve_twins, release_twins);

    evloop     *loop = loop_new();
    http_config cfg  = { .host               = "twins.conn.test",
                         .port               = port,
                         .tls                = true,
                         .insecure           = true,
                         .connect_timeout_ms = 10000,
                         .request_timeout_ms = 300 };
    http_client *hc  = loop ? http_new(loop, &cfg) : nullptr;
    CHECK(hc != nullptr);
    for (int round = 0; hc && round < 2; round++) {
        answer a = { 0 };
        CHECK(http_request(hc, "GET", "/", nullptr, 0, nullptr, 0, on_answer, &a));
        for (int k = 0; k < 400 && !a.done; k++) {
            loop_run_once(loop, 10);
            http_tick(hc, now_mono_ms());
        }
        CHECK(a.done);
        CHECK(a.status == -1);
        CHECK(strstr(a.error, "TLS handshake") != nullptr);
        CHECK(strstr(a.error, round == 0 ? "at 127.0.0.2" : "at 127.0.0.3") != nullptr);
    }
    CHECK(reached(first));
    CHECK(reached(second));
    CHECK(!reached(first));
    if (hc)
        http_free(hc);
    if (loop)
        loop_free(loop);
    conn_set_resolver(nullptr, nullptr);
    close(first);
    close(second);
    conn_crypto_free();
}

static void on_call_answer(void *ud, const grpc_response *r)
{
    answer *a = ud;
    a->done   = true;
    a->status = r->ok ? r->code : -1;
    snprintf(a->error, sizeof(a->error), "%s", r->ok || !r->error ? "" : r->error);
}

/* And through a gRPC client, whose calls go over HTTP/2: the same two
 * addresses, the same deadline before the connection's own, and the same
 * outcome -- the address's failure, said as the step that did not finish,
 * and the next call at the second address. */
static void test_a_call_deadline_in_the_handshake_moves_on(void)
{
    if (!conn_tls_available() || !grpc_available()) {
        printf("  (skipped: a build without TLS or HTTP/2)\n");
        return;
    }
    uint16_t port   = 0;
    int      first  = listen_at("127.0.0.2", &port);
    int      second = first >= 0 ? listen_at("127.0.0.3", &port) : -1;
    if (first < 0 || second < 0) {
        printf("  (skipped: cannot listen on 127.0.0.2 and 127.0.0.3 on one port)\n");
        if (first >= 0)
            close(first);
        return;
    }
    CHECK(fcntl(first, F_SETFL, O_NONBLOCK) == 0);
    CHECK(fcntl(second, F_SETFL, O_NONBLOCK) == 0);
    conn_set_resolver(resolve_twins, release_twins);

    evloop     *loop = loop_new();
    grpc_config cfg  = { .host               = "twins.conn.test",
                         .port               = port,
                         .tls                = true,
                         .insecure           = true,
                         .connect_timeout_ms = 10000,
                         .request_timeout_ms = 300,
                         .max_response_bytes = 4096 };
    grpc_client *gc  = loop ? grpc_new(loop, &cfg) : nullptr;
    CHECK(gc != nullptr);
    for (int round = 0; gc && round < 2; round++) {
        answer a = { 0 };
        CHECK(grpc_call(gc, "/twins.Test/Call", nullptr, "", 0, on_call_answer, &a));
        for (int k = 0; k < 400 && !a.done; k++) {
            loop_run_once(loop, 10);
            grpc_tick(gc, now_mono_ms());
        }
        CHECK(a.done);
        CHECK(a.status == -1);
        CHECK(strstr(a.error, "TLS handshake") != nullptr);
        CHECK(strstr(a.error, round == 0 ? "at 127.0.0.2" : "at 127.0.0.3") != nullptr);
    }
    CHECK(reached(first));
    CHECK(reached(second));
    CHECK(!reached(first));
    if (gc)
        grpc_free(gc);
    if (loop)
        loop_free(loop);
    conn_set_resolver(nullptr, nullptr);
    close(first);
    close(second);
    conn_crypto_free();
}

/* `n` requests in turn from a client of its own; the connections the server
 * took for them. */
static unsigned requests_over(mini_server *m, uint16_t port, int n)
{
    unsigned     before = m->accepted;
    evloop      *loop   = loop_new();
    http_config  cfg    = { .host = "127.0.0.1", .port = port, .request_timeout_ms = 5000 };
    http_client *hc     = loop ? http_new(loop, &cfg) : nullptr;
    CHECK(hc != nullptr);
    static const char body[600] = { 0 };
    for (int i = 0; hc && i < n; i++) {
        answer a = { 0 };
        CHECK(http_request(hc, "POST", "/", nullptr, 0, body, sizeof(body), on_answer, &a));
        for (int k = 0; k < 500 && !a.done; k++) {
            loop_run_once(loop, 2);
            mini_serve(m);
        }
        CHECK(a.done);
        CHECK_U64((uint64_t)a.status, 204);
    }
    if (hc)
        http_free(hc);
    if (loop)
        loop_free(loop);
    return m->accepted - before;
}

/* A connection that has carried enough is let go once its answer is in, and
 * the next request goes on a new one: before a TLS 1.3 peer asks to renew
 * the keys, which the TLS library cannot do (conn_worn). Below that, one
 * connection takes every request. */
static void test_a_worn_connection_is_let_go_between_requests(void)
{
    mini_server m = { .l = -1 };
    for (size_t i = 0; i < 8; i++)
        m.fd[i] = -1;
    uint16_t port = 0;
    m.l           = listen_at("127.0.0.1", &port);
    CHECK(m.l >= 0);
    if (m.l < 0)
        return;
    (void)fcntl(m.l, F_SETFL, O_NONBLOCK);

    CHECK_U64(requests_over(&m, port, 3), 1);
    /* A request and its answer are some 700 bytes: worn after each. */
    conn_set_wear_limit(700);
    CHECK_U64(requests_over(&m, port, 3), 3);
    conn_set_wear_limit(0);
    mini_stop(&m);
}

/* The agent is frozen -- SIGSTOP, a cgroup freeze, a node starved of CPU --
 * after a request went out, and the answer comes in meanwhile. On the first
 * turn after, the request's deadline is judged before the loop reads the
 * socket: the request failed with the answer unread, and the batch went
 * again, a duplicate wherever the destination does not drop one. The
 * deadline is put off once for what the socket holds, and the answer is
 * read. */
static void test_an_answer_that_came_during_a_freeze_is_read(void)
{
    mini_server m = { .l = -1 };
    for (size_t i = 0; i < 8; i++)
        m.fd[i] = -1;
    uint16_t port = 0;
    m.l           = listen_at("127.0.0.1", &port);
    CHECK(m.l >= 0);
    if (m.l < 0)
        return;
    (void)fcntl(m.l, F_SETFL, O_NONBLOCK);

    evloop      *loop = loop_new();
    http_config  cfg  = { .host = "127.0.0.1", .port = port, .request_timeout_ms = 1000 };
    http_client *hc   = loop ? http_new(loop, &cfg) : nullptr;
    CHECK(hc != nullptr);
    if (hc) {
        static const char body[64] = { 0 };
        answer            a        = { 0 };
        CHECK(http_request(hc, "POST", "/", nullptr, 0, body, sizeof(body), on_answer, &a));
        /* Sent, and answered by the server -- but not read by the client. */
        for (int k = 0; k < 500 && m.answered == 0 && !a.done; k++) {
            loop_run_once(loop, 2);
            mini_serve(&m);
        }
        CHECK_U64(m.answered, 1);
        CHECK(!a.done);
        /* The freeze: the deadline is long past on the first look after. */
        http_tick(hc, now_mono_ms() + 5000);
        for (int k = 0; k < 100 && !a.done; k++)
            loop_run_once(loop, 2);
        CHECK(a.done);
        CHECK_U64((uint64_t)a.status, 204);
        CHECK_U64(m.accepted, 1);
        http_free(hc);
    }
    if (loop)
        loop_free(loop);
    mini_stop(&m);
}

typedef struct {
    answer a;
    char   got[256];
    size_t len;
} streamed;

static bool on_streamed(void *ud, const char *data, size_t len)
{
    streamed *s = ud;
    if (len > sizeof(s->got) - s->len)
        return false;
    memcpy(s->got + s->len, data, len);
    s->len += len;
    return true;
}

static void on_streamed_done(void *ud, const http_response *r)
{
    streamed *s = ud;
    on_answer(&s->a, r);
}

/* A streamed body goes to its reader one read at a time, so the cap holds
 * each chunk to it alone. It does not add the chunks that came ahead of it
 * in the same read, which the reader has by the time any more arrives.
 * Counted together, a chunk under the cap was refused when a short one
 * arrived in the same read, and taken when the read ended between them:
 * whether a watch failed depended on how the network split the bytes. A
 * chunk over the cap is refused either way. Sent in one write, both chunks
 * arrive in one read. */
static void test_a_streamed_chunk_is_held_to_the_cap_alone(void)
{
    char xs[65];
    memset(xs, 'x', sizeof(xs));
    for (unsigned over = 0; over < 2; over++) {
        uint16_t port = 0;
        int      l    = listen_at("127.0.0.1", &port);
        CHECK(l >= 0);
        if (l < 0)
            return;
        (void)fcntl(l, F_SETFL, O_NONBLOCK);
        evloop      *loop = loop_new();
        http_config  cfg  = { .host               = "127.0.0.1",
                              .port               = port,
                              .request_timeout_ms = 1000,
                              .max_response_bytes = 64 };
        http_client *hc   = loop ? http_new(loop, &cfg) : nullptr;
        CHECK(hc != nullptr);
        streamed s  = { 0 };
        int      fd = -1;
        if (hc) {
            CHECK(http_request_stream(hc, "GET", "/", nullptr, 0, nullptr, 0, on_streamed,
                                      on_streamed_done, &s));
            char   req[1024];
            size_t have = 0;
            bool   asked = false;
            for (int k = 0; k < 500 && !asked && !s.a.done; k++) {
                loop_run_once(loop, 2);
                if (fd < 0 && (fd = accept(l, nullptr, nullptr)) >= 0)
                    (void)fcntl(fd, F_SETFL, O_NONBLOCK);
                if (fd < 0)
                    continue;
                ssize_t r = recv(fd, req + have, sizeof(req) - 1 - have, 0);
                if (r > 0) {
                    have += (size_t)r;
                    req[have] = '\0';
                    asked     = strstr(req, "\r\n\r\n") != nullptr;
                }
            }
            CHECK(asked);
            /* 10 bytes, then 60 (under the cap of 64) or 65 (over it). */
            unsigned big = over ? 65 : 60;
            char     resp[512];
            int      n   = snprintf(resp, sizeof(resp),
                                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                                           "a\r\n0123456789\r\n%x\r\n%.*s\r\n0\r\n\r\n",
                                    big, (int)big, xs);
            CHECK(n > 0 && (size_t)n < sizeof(resp));
            if (fd >= 0 && n > 0)
                CHECK(send(fd, resp, (size_t)n, MSG_NOSIGNAL) == n);
            for (int k = 0; k < 500 && !s.a.done; k++)
                loop_run_once(loop, 2);
            CHECK(s.a.done);
            if (over) {
                CHECK_U64((uint64_t)(int64_t)s.a.status, (uint64_t)(int64_t)-1);
                CHECK_STR(s.a.error, "response body too large");
            } else {
                CHECK_U64((uint64_t)s.a.status, 200);
                CHECK_STR(s.a.error, "");
                CHECK_U64(s.len, 70);
                CHECK(s.len == 70 && memcmp(s.got, "0123456789", 10) == 0 &&
                      memcmp(s.got + 10, xs, 60) == 0);
            }
            http_free(hc);
        }
        if (fd >= 0)
            close(fd);
        if (loop)
            loop_free(loop);
        close(l);
    }
}

/* The same for a connect the kernel finished while the agent was frozen:
 * not timed out, and the address not marked failed. */
static void test_a_connect_that_finished_during_a_freeze_is_kept(void)
{
    uint16_t port = 0;
    int      l    = listen_at("127.0.0.1", &port);
    CHECK(l >= 0);
    if (l < 0)
        return;
    evloop     *loop = loop_new();
    conn_config cfg  = { .host = "127.0.0.1", .port = port, .connect_timeout_ms = 1000 };
    conn       *c    = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(c != nullptr);
    if (c) {
        int rc = conn_open(c);
        CHECK(rc == 0);
        CHECK(conn_state_of(c) == CONN_CONNECTING);
        if (conn_state_of(c) == CONN_CONNECTING) {
            /* Loopback: the kernel has it done at once. */
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 20L * 1000 * 1000 };
            nanosleep(&ts, nullptr);
            conn_tick(c, now_mono_ms() + 5000);
            CHECK(conn_state_of(c) != CONN_FAILED);
            CHECK(settle(loop, c) == CONN_READY);
        }
        conn_free(c);
    }
    if (loop)
        loop_free(loop);
    close(l);
}

/* A resolver that takes its time, as one that gets no answer does -- ten
 * seconds a name in a pod -- and counts how often it is asked. */
static atomic_int g_slow_asked;

static int resolve_slow(const char *host, const char *service, const struct addrinfo *hints,
                        struct addrinfo **res)
{
    atomic_fetch_add(&g_slow_asked, 1);
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 400L * 1000 * 1000 };
    nanosleep(&ts, nullptr);
    if (strcmp(host, "slow.conn.test") != 0)
        return EAI_NONAME;
    struct addrinfo h = *hints;
    h.ai_flags        = AI_NUMERICHOST;
    return getaddrinfo("127.0.0.1", service, &h, res);
}

static void note_time(void *ud)
{
    *(uint64_t *)ud = now_mono_ms();
}

/* A node comes up before the cluster's DNS answers, and every name the agent
 * sends to is a lookup that waits out the resolver's timeout. Made on the
 * loop, each was that long of nothing read, nothing sent and no probe
 * answered, and the kubelet restarted an agent that was only waiting. The
 * lookup is the resolver thread's: conn_open returns at once, the loop
 * turns while it is out, and two connections to one name wait on one
 * lookup. */
static void test_a_lookup_does_not_hold_the_loop(void)
{
    uint16_t port = 0;
    int      l    = listen_at("127.0.0.1", &port);
    CHECK(l >= 0);
    if (l < 0)
        return;
    conn_set_resolver(resolve_slow, nullptr);
    atomic_store(&g_slow_asked, 0);

    evloop *loop = loop_new();
    CHECK(loop && conn_resolver_start(loop));
    conn_config cfg = { .host = "slow.conn.test", .port = port, .connect_timeout_ms = 5000 };
    conn       *a   = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    conn       *b   = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(a && b);
    if (a && b) {
        uint64_t fired = 0;
        uint64_t t0    = now_mono_ms();
        loop_timer_add(loop, 50, 0, note_time, &fired);
        CHECK(conn_open(a) == 0);
        CHECK(conn_open(b) == 0);
        CHECK(now_mono_ms() - t0 < 200);
        for (int i = 0; i < 300 && (conn_state_of(a) == CONN_CONNECTING ||
                                    conn_state_of(b) == CONN_CONNECTING);
             i++)
            loop_run_once(loop, 10);
        CHECK(fired != 0 && fired - t0 < 300);
        CHECK(conn_state_of(a) == CONN_READY);
        CHECK(conn_state_of(b) == CONN_READY);
        CHECK_U64((uint64_t)atomic_load(&g_slow_asked), 1);
    }
    conn_free(a);
    conn_free(b);
    conn_resolver_stop();
    if (loop)
        loop_free(loop);
    conn_set_resolver(nullptr, nullptr);
    close(l);
}

/* A lookup that outlasts the connect timeout fails the attempt at the
 * deadline, as a connect would, and goes on: its answer is in the cache for
 * the next attempt, which connects without asking again. */
static void test_a_slow_lookup_fails_at_the_deadline_and_is_kept(void)
{
    uint16_t port = 0;
    int      l    = listen_at("127.0.0.1", &port);
    CHECK(l >= 0);
    if (l < 0)
        return;
    conn_set_resolver(resolve_slow, nullptr);
    atomic_store(&g_slow_asked, 0);

    evloop *loop = loop_new();
    CHECK(loop && conn_resolver_start(loop));
    conn_config cfg = { .host = "slow.conn.test", .port = port, .connect_timeout_ms = 100 };
    conn       *c   = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(c != nullptr);
    if (c) {
        uint64_t t0 = now_mono_ms();
        CHECK(conn_open(c) == 0);
        while (conn_state_of(c) == CONN_CONNECTING && now_mono_ms() - t0 < 2000) {
            loop_run_once(loop, 10);
            conn_tick(c, now_mono_ms());
        }
        CHECK(conn_state_of(c) == CONN_FAILED);
        CHECK(now_mono_ms() - t0 < 300);
        CHECK(strstr(conn_error(c), "resolving slow.conn.test timed out") != nullptr);

        /* The answer comes in after all. */
        while (now_mono_ms() - t0 < 800)
            loop_run_once(loop, 10);
        conn_close(c);
        CHECK(conn_open(c) == 0);
        CHECK(settle(loop, c) == CONN_READY);
        CHECK_U64((uint64_t)atomic_load(&g_slow_asked), 1);
    }
    conn_free(c);
    conn_resolver_stop();
    if (loop)
        loop_free(loop);
    conn_set_resolver(nullptr, nullptr);
    close(l);
}

/* A lookup that fails on this machine -- out of memory or descriptors --
 * says nothing about the name and is not remembered: the connections waiting
 * on it fail with it, and the next attempt asks again. */
static int resolve_local_failure(const char *host, const char *service,
                                 const struct addrinfo *hints, struct addrinfo **res)
{
    (void)host;
    (void)service;
    (void)hints;
    (void)res;
    atomic_fetch_add(&g_slow_asked, 1);
    errno = EMFILE;
    return EAI_SYSTEM;
}

static void test_a_lookup_failing_here_fails_its_waiters_and_is_asked_again(void)
{
    conn_set_resolver(resolve_local_failure, nullptr);
    atomic_store(&g_slow_asked, 0);
    evloop *loop = loop_new();
    CHECK(loop && conn_resolver_start(loop));
    conn_config cfg = { .host = "local.conn.test", .port = 9, .connect_timeout_ms = 5000 };
    conn       *a   = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    conn       *b   = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(a && b);
    if (a && b) {
        CHECK(conn_open(a) == 0);
        CHECK(conn_open(b) == 0);
        for (int i = 0; i < 200 && (conn_state_of(a) == CONN_CONNECTING ||
                                    conn_state_of(b) == CONN_CONNECTING);
             i++)
            loop_run_once(loop, 10);
        CHECK(conn_state_of(a) == CONN_FAILED);
        CHECK(conn_state_of(b) == CONN_FAILED);
        CHECK(strstr(conn_error(a), "cannot resolve local.conn.test") != nullptr);
        CHECK_U64((uint64_t)atomic_load(&g_slow_asked), 1);
        conn_close(a);
        CHECK(conn_open(a) == 0);
        CHECK(settle(loop, a) == CONN_FAILED);
        CHECK_U64((uint64_t)atomic_load(&g_slow_asked), 2);
    }
    conn_free(a);
    conn_free(b);
    conn_resolver_stop();
    if (loop)
        loop_free(loop);
    conn_set_resolver(nullptr, nullptr);
}

/* What one series reads in the exposition, UINT64_MAX when it is not there. */
static uint64_t series_value(const char *series)
{
    uint64_t v   = UINT64_MAX;
    buf      out = BUF_INIT;
    if (metrics_render(&out) == 0 && buf_putc(&out, '\0') == 0) {
        size_t n = strlen(series);
        for (const char *p = out.p; (p = strstr(p, series)) != nullptr; p += n)
            if ((p == out.p || p[-1] == '\n') && p[n] == ' ') {
                v = strtoull(p + n + 1, nullptr, 10);
                break;
            }
    }
    buf_free(&out);
    return v;
}

/* A peer's series are there for as long as a connection is for it, open or
 * not, and go once none has been for a while: a reload that points a sink
 * at another host does not leave the old host's in the registry for good. */
static void test_a_peer_nothing_connects_to_gives_its_series_back(void)
{
    static const char GONE[]  = "logagent_connections_total{peer=\"old.conn.test:9001\",result=\"opened\"}";
    static const char GONE2[] = "logagent_connect_ms_total{peer=\"old.conn.test:9001\",step=\"connect\"}";
    static const char KEPT[]  = "logagent_connections_total{peer=\"kept.conn.test:9002\",result=\"failed\"}";
    static const char TWICE[] = "logagent_connections_total{peer=\"twice.conn.test:9003\",result=\"opened\"}";

    metrics_reset();
    evloop     *loop  = loop_new();
    conn_config gone  = { .host = "old.conn.test", .port = 9001, .connect_timeout_ms = 2000 };
    conn_config kept  = { .host = "kept.conn.test", .port = 9002, .connect_timeout_ms = 2000 };
    conn_config twice = { .host = "twice.conn.test", .port = 9003, .connect_timeout_ms = 2000 };
    conn       *a     = loop ? conn_new(loop, &gone, on_conn, nullptr) : nullptr;
    conn       *b     = loop ? conn_new(loop, &kept, on_conn, nullptr) : nullptr;
    conn       *c1    = loop ? conn_new(loop, &twice, on_conn, nullptr) : nullptr;
    conn       *c2    = loop ? conn_new(loop, &twice, on_conn, nullptr) : nullptr;
    CHECK(a && b && c1 && c2);
    if (a && b && c1 && c2) {
        uint64_t held = metrics_series_held();
        CHECK_U64(series_value(GONE), 0);
        CHECK_U64(series_value(KEPT), 0);

        /* All four are for somebody: sweeping takes nothing, however often. */
        for (unsigned i = 0; i < 4; i++)
            CHECK_U64(conn_sweep_series(2), 0);
        CHECK_U64(metrics_series_held(), held);

        /* One goes, and one of the two on a peer: the first peer's three
         * series are given back at the second sweep that finds it gone, and
         * the peer that still has a connection keeps its own. */
        conn_free(a);
        conn_free(c1);
        a = c1 = nullptr;
        CHECK_U64(conn_sweep_series(2), 0);
        CHECK_U64(series_value(GONE), 0);
        CHECK_U64(conn_sweep_series(2), 3);
        CHECK_U64(series_value(GONE), UINT64_MAX);
        CHECK_U64(series_value(GONE2), UINT64_MAX);
        CHECK_U64(series_value(TWICE), 0);
        CHECK_U64(metrics_series_held(), held - 3);

        /* What stayed still counts where it did: a name that does not
         * resolve is an attempt of the kept peer's that failed. */
        conn_set_resolver(resolve_twins, release_twins);
        CHECK(conn_open(b) == -1);
        conn_set_resolver(nullptr, nullptr);
        CHECK_U64(series_value(KEPT), 1);
        for (unsigned i = 0; i < 4; i++)
            CHECK_U64(conn_sweep_series(2), 0);
        CHECK_U64(series_value(KEPT), 1);
    }
    conn_free(a);
    conn_free(b);
    conn_free(c1);
    conn_free(c2);
    /* And with nobody left, all of it goes. */
    CHECK_U64(conn_sweep_series(1), 6);
    CHECK_U64(series_value(KEPT), UINT64_MAX);
    if (loop)
        loop_free(loop);
    metrics_reset();
}

/* An attempt to connect is counted once, when it ends, under its peer and
 * by how: opened or failed. An address that refuses is not the attempt's
 * end while there is another to try, an attempt its owner closes is
 * neither, and the time of one that opened is summed -- the handshake's
 * apart, for a peer that has one. */
static void test_attempts_are_counted_by_how_they_end(void)
{
    uint16_t port = 0;
    int      l    = listen_at("127.0.0.3", &port);
    if (l < 0) {
        printf("  (skipped: cannot listen on 127.0.0.3)\n");
        return;
    }
    conn_set_resolver(resolve_twins, release_twins);
    char opened[128], failed[128], connect_ms[128], tls_ms[128];
    snprintf(opened, sizeof(opened),
             "logagent_connections_total{peer=\"twins.conn.test:%u\",result=\"opened\"}", port);
    snprintf(failed, sizeof(failed),
             "logagent_connections_total{peer=\"twins.conn.test:%u\",result=\"failed\"}", port);
    snprintf(connect_ms, sizeof(connect_ms),
             "logagent_connect_ms_total{peer=\"twins.conn.test:%u\",step=\"connect\"}", port);
    snprintf(tls_ms, sizeof(tls_ms),
             "logagent_connect_ms_total{peer=\"twins.conn.test:%u\",step=\"tls\"}", port);

    evloop     *loop = loop_new();
    conn_config cfg  = { .host = "twins.conn.test", .port = port, .connect_timeout_ms = 2000 };
    conn       *c    = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(c != nullptr);
    if (c) {
        /* There from the start, for a rate to begin from; and no handshake
         * to time for a peer spoken to in the clear. */
        CHECK_U64(series_value(opened), 0);
        CHECK_U64(series_value(failed), 0);
        CHECK_U64(series_value(connect_ms), 0);
        CHECK_U64(series_value(tls_ms), UINT64_MAX);

        /* Nothing listens at the first address and the second takes it:
         * one attempt, which opened, forty milliseconds after it began. The
         * clock is the stopped one until the attempts are over: what is
         * counted is what passed here, and not what the machine took. */
        CHECK(mono_fake());
        (void)conn_open(c);
        mono_advance(40);
        CHECK(settle_all(loop, c, -1) == CONN_READY);
        CHECK_U64(series_value(opened), 1);
        CHECK_U64(series_value(failed), 0);
        CHECK_U64(series_value(connect_ms), 40);

        /* Closed and opened again is another, with its own time; closing is
         * not failing. */
        conn_close(c);
        (void)conn_open(c);
        mono_advance(5);
        CHECK(settle_all(loop, c, -1) == CONN_READY);
        CHECK_U64(series_value(opened), 2);
        CHECK_U64(series_value(failed), 0);
        CHECK_U64(series_value(connect_ms), 45);

        /* One its owner closes while it connects is neither. */
        conn_close(c);
        if (conn_open(c) == 0 && conn_state_of(c) == CONN_CONNECTING) {
            mono_advance(7);
            conn_close(c);
        } else {
            CHECK(conn_state_of(c) == CONN_CONNECTING);
        }
        CHECK_U64(series_value(opened), 2);
        CHECK_U64(series_value(failed), 0);

        /* Nothing listens at either address: one attempt failed, not two. */
        close(l);
        l = -1;
        (void)conn_open(c);
        mono_advance(30);
        CHECK(settle_all(loop, c, -1) == CONN_FAILED);
        mono_real();
        CHECK_U64(series_value(opened), 2);
        CHECK_U64(series_value(failed), 1);
        /* And neither what failed nor what was given up has its time among
         * those that opened. */
        CHECK_U64(series_value(connect_ms), 45);
        conn_close(c);
        CHECK_U64(series_value(failed), 1);
    }
    conn_free(c);

    /* A name that does not resolve is an attempt that failed, each time. */
    char        lost[128];
    conn_config nowhere = { .host = "nowhere.conn.test", .port = port, .connect_timeout_ms = 2000 };
    conn       *n       = loop ? conn_new(loop, &nowhere, on_conn, nullptr) : nullptr;
    snprintf(lost, sizeof(lost),
             "logagent_connections_total{peer=\"nowhere.conn.test:%u\",result=\"failed\"}", port);
    CHECK(n != nullptr);
    if (n) {
        CHECK(conn_open(n) == -1);
        CHECK_U64(series_value(lost), 1);
        CHECK(conn_open(n) == -1);
        CHECK_U64(series_value(lost), 2);
    }
    conn_free(n);
    conn_set_resolver(nullptr, nullptr);

    /* An address the kernel will not connect to at all, which TCP to a
     * multicast group is: the failure is there as conn_open() returns, with
     * no event to come, and it is the attempt's. */
    char        at_once[128];
    conn_config group = { .host = "224.0.0.1", .port = port, .connect_timeout_ms = 2000 };
    conn       *g     = loop ? conn_new(loop, &group, on_conn, nullptr) : nullptr;
    snprintf(at_once, sizeof(at_once),
             "logagent_connections_total{peer=\"224.0.0.1:%u\",result=\"failed\"}", port);
    CHECK(g != nullptr);
    if (g) {
        CHECK(conn_open(g) == -1);
        CHECK(conn_state_of(g) == CONN_FAILED);
        CHECK_U64(series_value(at_once), 1);
        /* Told once: nothing that looks at it afterwards counts it again. */
        conn_tick(g, now_mono_ms() + 5000);
        CHECK(!conn_give_up(g, 1));
        loop_run_once(loop, 0);
        CHECK_U64(series_value(at_once), 1);
    }
    conn_free(g);

    /* A peer spoken to over TLS has the handshake's step from the start,
     * and a handshake it hangs up in is the attempt's failure. */
    uint16_t tport = 0;
    int      tl    = conn_tls_available() ? listen_at("127.0.0.2", &tport) : -1;
    if (tl >= 0) {
        CHECK(fcntl(tl, F_SETFL, O_NONBLOCK) == 0);
        char        t_failed[128], t_opened[128], t_tls[128];
        conn_config secure = { .host               = "127.0.0.2",
                               .port               = tport,
                               .tls                = true,
                               .insecure           = true,
                               .connect_timeout_ms = 2000 };
        conn       *t      = loop ? conn_new(loop, &secure, on_conn, nullptr) : nullptr;
        snprintf(t_failed, sizeof(t_failed),
                 "logagent_connections_total{peer=\"127.0.0.2:%u\",result=\"failed\"}", tport);
        snprintf(t_opened, sizeof(t_opened),
                 "logagent_connections_total{peer=\"127.0.0.2:%u\",result=\"opened\"}", tport);
        snprintf(t_tls, sizeof(t_tls),
                 "logagent_connect_ms_total{peer=\"127.0.0.2:%u\",step=\"tls\"}", tport);
        CHECK(t != nullptr);
        if (t) {
            CHECK_U64(series_value(t_tls), 0);
            (void)conn_open(t);
            CHECK(settle_all(loop, t, tl) == CONN_FAILED);
            CHECK_U64(series_value(t_failed), 1);
            CHECK_U64(series_value(t_opened), 0);
            CHECK_U64(series_value(t_tls), 0);
        }
        conn_free(t);
        close(tl);
        conn_crypto_free();
    } else {
        printf("  (the TLS part skipped: a build without TLS, or no listener on 127.0.0.2)\n");
    }

    if (loop)
        loop_free(loop);
    if (l >= 0)
        close(l);
}

/* A request to the apiserver or to a control plane that failed is counted
 * under what there is to do about it. With no answer, that is how far the
 * attempt came. With one, a 401 is the credential, a 403 what its role may
 * do, a 404 a resource that is not served and a 409 a refusal to wait out --
 * each its own cause, where a sink's `auth` has the first two as one --
 * and a 2xx that is counted as a failure is an answer that could not be
 * used. */
static void test_a_failed_request_has_its_cause(void)
{
    static const struct {
        net_failure where;
        const char *cause;
    } NET[] = {
        { NET_FAIL_RESOLVE, "resolve" },       { NET_FAIL_CONNECT, "connect" },
        { NET_FAIL_TLS, "tls" },               { NET_FAIL_TIMEOUT, "timeout" },
        { NET_FAIL_CONNECTION, "connection" }, { NET_FAIL_ANSWER, "answer" },
        { NET_FAIL_LOCAL, "local" },           { NET_FAIL_NONE, "local" },
    };
    for (size_t i = 0; i < sizeof(NET) / sizeof(NET[0]); i++)
        CHECK_STR(api_error_name(api_error_of_net(NET[i].where)), NET[i].cause);

    static const struct {
        int         status;
        const char *cause;
    } STATUS[] = {
        { 401, "unauthorized" }, { 403, "forbidden" }, { 404, "not_found" }, { 409, "conflict" },
        { 429, "throttled" },    { 500, "server" },    { 503, "server" },    { 599, "server" },
        { 400, "rejected" },     { 410, "rejected" },  { 301, "rejected" },  { 200, "answer" },
        { 204, "answer" },
    };
    for (size_t i = 0; i < sizeof(STATUS) / sizeof(STATUS[0]); i++)
        CHECK_STR(api_error_name(api_error_of_status(STATUS[i].status)), STATUS[i].cause);

    /* A response is one or the other: no answer, or the status of the
     * answer it had -- and an answer cut short is still that answer. */
    http_response none = { .ok = false, .failure = NET_FAIL_CONNECT, .status = 403 };
    CHECK_STR(api_error_name(api_error_of(&none)), "connect");
    http_response refused = { .ok = true, .status = 403 };
    CHECK_STR(api_error_name(api_error_of(&refused)), "forbidden");
    http_response cut = { .ok = false, .unread = true, .failure = NET_FAIL_CONNECTION, .status = 401 };
    CHECK_STR(api_error_name(api_error_of(&cut)), "unauthorized");

    for (unsigned i = 0; i < API_ERR_CAUSES; i++) {
        const char *name = api_error_name((api_error)i);
        CHECK(name != nullptr && *name != '\0');
        for (unsigned j = 0; j < i; j++)
            CHECK(strcmp(name, api_error_name((api_error)j)) != 0);
    }
    CHECK_STR(api_error_name(API_ERR_CAUSES), "local");
}

void suite_conn(void)
{
    test_run("conn/a-failed-request-has-its-cause", test_a_failed_request_has_its_cause);
    test_run("conn/a-quiet-connection-is-probed", test_a_quiet_connection_is_probed);
    test_run("conn/a-name-is-asked-again-past-a-live-connection",
             test_a_name_is_asked_again_past_a_live_connection);
    test_run("conn/a-resolver-failure-keeps-a-live-name", test_a_resolver_failure_keeps_a_live_name);
    test_run("conn/a-failed-handshake-moves-on-to-the-next-address",
             test_a_failed_handshake_moves_on_to_the_next_address);
    test_run("conn/a-request-deadline-in-the-handshake-moves-on",
             test_a_request_deadline_in_the_handshake_moves_on);
    test_run("conn/a-call-deadline-in-the-handshake-moves-on",
             test_a_call_deadline_in_the_handshake_moves_on);
    test_run("conn/a-worn-connection-is-let-go-between-requests",
             test_a_worn_connection_is_let_go_between_requests);
    test_run("conn/an-answer-that-came-during-a-freeze-is-read",
             test_an_answer_that_came_during_a_freeze_is_read);
    test_run("conn/a-streamed-chunk-is-held-to-the-cap-alone",
             test_a_streamed_chunk_is_held_to_the_cap_alone);
    test_run("conn/a-connect-that-finished-during-a-freeze-is-kept",
             test_a_connect_that_finished_during_a_freeze_is_kept);
    test_run("conn/attempts-are-counted-by-how-they-end",
             test_attempts_are_counted_by_how_they_end);
    test_run("conn/a-peer-nothing-connects-to-gives-its-series-back",
             test_a_peer_nothing_connects_to_gives_its_series_back);
    test_run("conn/a-lookup-does-not-hold-the-loop", test_a_lookup_does_not_hold_the_loop);
    test_run("conn/a-slow-lookup-fails-at-the-deadline-and-is-kept",
             test_a_slow_lookup_fails_at_the_deadline_and_is_kept);
    test_run("conn/a-lookup-failing-here-fails-its-waiters-and-is-asked-again",
             test_a_lookup_failing_here_fails_its_waiters_and_is_asked_again);
}
