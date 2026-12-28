#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <stdatomic.h>
#include <time.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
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
        int held = accept(old_l, nullptr, nullptr);
        CHECK(held >= 0);
        close(old_l);
        old_l = -1;

        g_moved_to = "127.0.0.3";
        CHECK(mono_fake());
        mono_advance(10 * 60 * 1000);
        mono_real();

        (void)conn_open(next);
        CHECK(settle(loop, next) == CONN_FAILED);
        conn_close(next);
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

static bool g_dns_down = false;
static bool g_dns_gone = false;

static int resolve_flaky(const char *host, const char *service, const struct addrinfo *hints,
                         struct addrinfo **res)
{
    if (g_dns_gone || strcmp(host, "flaky.conn.test") != 0)
        return EAI_NONAME;
    if (g_dns_down)
        return EAI_AGAIN;
    struct addrinfo h = *hints;
    h.ai_flags        = AI_NUMERICHOST;
    return getaddrinfo("127.0.0.2", service, &h, res);
}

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

        close(l);
        (void)conn_open(next);
        CHECK(settle(loop, next) == CONN_FAILED);
        conn_close(next);
        l = listen_reusable(&port);
        CHECK(l >= 0);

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

typedef struct {
    struct addrinfo    ai;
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
    if (!strstr(host, ".twins.conn.test"))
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

static conn_state settle_all(evloop *loop, conn *c, int closer)
{
    for (int i = 0; i < 400; i++) {
        conn_state st = conn_state_of(c);
        if (st == CONN_READY || st == CONN_FAILED)
            return st;
        int fd = accept(closer, nullptr, nullptr);
        if (fd >= 0)
            close(fd);
        loop_run_once(loop, 10);
        conn_tick(c, now_mono_ms());
    }
    return conn_state_of(c);
}

static bool reached(int l)
{
    int fd = accept(l, nullptr, nullptr);
    if (fd < 0)
        return false;
    close(fd);
    return true;
}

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
    conn_config cfg  = { .host               = "handshake.twins.conn.test",
                         .port               = port,
                         .tls                = true,
                         .insecure           = true,
                         .connect_timeout_ms = 300 };
    conn       *c    = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(c != nullptr);
    if (c) {
        (void)conn_open(c);
        CHECK(settle_all(loop, c, first) == CONN_FAILED);
        CHECK(strstr(conn_error(c), "at 127.0.0.2 (address 1 of 2)") != nullptr);
        conn_close(c);
        CHECK(!reached(second));

        (void)conn_open(c);
        CHECK(settle_all(loop, c, -1) == CONN_FAILED);
        CHECK(reached(second));
        CHECK(!reached(first));
        CHECK(strstr(conn_error(c), "TLS handshake") != nullptr);
        CHECK(strstr(conn_error(c), "at 127.0.0.3 (address 1 of 2)") != nullptr);
        conn_close(c);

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
    conn_crypto_free();
}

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
    http_config cfg  = { .host               = "request.twins.conn.test",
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
    grpc_config cfg  = { .host               = "call.twins.conn.test",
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
    conn_set_wear_limit(700);
    CHECK_U64(requests_over(&m, port, 3), 3);
    conn_set_wear_limit(0);
    mini_stop(&m);
}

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
        for (int k = 0; k < 500 && m.answered == 0 && !a.done; k++) {
            loop_run_once(loop, 2);
            mini_serve(&m);
        }
        CHECK_U64(m.answered, 1);
        CHECK(!a.done);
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

typedef struct {
    bool done;
    bool unread;
    int  status;
    char body[32];
} begun;

static void on_begun(void *ud, const http_response *r)
{
    begun *b  = ud;
    b->done   = true;
    b->unread = !r->ok && r->unread;
    b->status = r->status;
    snprintf(b->body, sizeof(b->body), "%.*s", (int)r->body_len, r->body ? r->body : "");
}

static bool on_part(void *ud, const char *p, size_t n)
{
    (void)ud;
    (void)p;
    (void)n;
    return true;
}

static bool read_request(evloop *loop, int l, int *fd)
{
    char   req[1024];
    size_t have = 0;
    for (int k = 0; k < 500; k++) {
        loop_run_once(loop, 2);
        if (*fd < 0 && (*fd = accept(l, nullptr, nullptr)) >= 0)
            (void)fcntl(*fd, F_SETFL, O_NONBLOCK);
        ssize_t r = *fd < 0 ? 0 : recv(*fd, req + have, sizeof(req) - 1 - have, 0);
        if (r <= 0)
            continue;
        have += (size_t)r;
        req[have] = '\0';
        if (strstr(req, "\r\n\r\n"))
            return true;
    }
    return false;
}

static void test_an_answer_not_read_in_full_shows_how_it_begins(void)
{
#define PAGE "<html>as long as it takes to pass the sixty-four bytes this client reads"
    static char header[70000];
    memset(header, 'h', sizeof(header) - 1);
    static const struct {
        const char *head;
        const char *body;
        const char *begins;
        bool        streamed;
    } ANSWERS[] = {
        { "Content-Length: 100000\r\n\r\n", PAGE, "<html>as", false },
        { "Content-Length: 60\r\n\r\n", "<html>cut short", "<html>cut", false },
        { "\r\n", PAGE, "<html>as", false },
        { "Transfer-Encoding: chunked\r\n\r\n", "ffff\r\n" PAGE, "<html>as", false },
        { "Transfer-Encoding: chunked\r\n\r\nffff\r\n", PAGE, "<html>as", false },
        { "Transfer-Encoding: chunked\r\n\r\n", "6\r\n<html>\r\nffff\r\nas", "<html>", false },
        { "Transfer-Encoding: chunked\r\n\r\n", "20\r\n<html>cut short", "<html>cut", false },
        { "Transfer-Encoding: chunked\r\n\r\n", "20\r\n<html>cut short", "", true },
        { "X-Long: ", header, "", false },
    };
#undef PAGE
    for (size_t i = 0; i < _Countof(ANSWERS); i++) {
        uint16_t port = 0;
        int      l    = listen_at("127.0.0.1", &port);
        CHECK(l >= 0);
        if (l < 0)
            return;
        (void)fcntl(l, F_SETFL, O_NONBLOCK);
        evloop      *loop = loop_new();
        http_config  cfg  = { .host               = "127.0.0.1",
                              .port               = port,
                              .request_timeout_ms = 5000,
                              .max_response_bytes = 64 };
        http_client *hc   = loop ? http_new(loop, &cfg) : nullptr;
        CHECK(hc != nullptr);
        int fd = -1;
        if (hc) {
            begun b = { 0 };
            if (ANSWERS[i].streamed)
                CHECK(http_request_stream(hc, "GET", "/", nullptr, 0, nullptr, 0, on_part, on_begun,
                                          &b));
            else
                CHECK(http_request(hc, "GET", "/", nullptr, 0, nullptr, 0, on_begun, &b));
            CHECK(read_request(loop, l, &fd));
            char head[128];
            int  n = snprintf(head, sizeof(head), "HTTP/1.1 200 OK\r\n%s", ANSWERS[i].head);
            CHECK(send(fd, head, (size_t)n, MSG_NOSIGNAL) == n);
            for (int k = 0; k < 20; k++)
                loop_run_once(loop, 1);
            const char *body = ANSWERS[i].body;
            for (int k = 0; k < 500 && *body && !b.done; k++) {
                ssize_t w = send(fd, body, strlen(body), MSG_NOSIGNAL);
                body += w > 0 ? w : 0;
                loop_run_once(loop, 1);
            }
            shutdown(fd, SHUT_WR);
            for (int k = 0; k < 500 && !b.done; k++)
                loop_run_once(loop, 2);
            CHECK(b.done);
            CHECK(b.unread == !ANSWERS[i].streamed);
            CHECK_U64((uint64_t)b.status, ANSWERS[i].streamed ? 0 : 200);
            size_t n_begins = strlen(ANSWERS[i].begins);
            if (n_begins ? strncmp(b.body, ANSWERS[i].begins, n_begins) != 0 : b.body[0] != '\0')
                test_failf(__FILE__, __LINE__, "answer %zu begins \"%s\"", i, b.body);
            http_free(hc);
        }
        if (fd >= 0)
            close(fd);
        if (loop)
            loop_free(loop);
        close(l);
    }
}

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

static atomic_int  g_slow_asked;
static atomic_bool g_answer_held;

static int resolve_slow(const char *host, const char *service, const struct addrinfo *hints,
                        struct addrinfo **res)
{
    atomic_fetch_add(&g_slow_asked, 1);
    for (int i = 0; i < 20000 && atomic_load(&g_answer_held); i++) {
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000L * 1000 };
        nanosleep(&ts, nullptr);
    }
    if (!strstr(host, ".slow.conn.test"))
        return EAI_NONAME;
    struct addrinfo h = *hints;
    h.ai_flags        = AI_NUMERICHOST;
    return getaddrinfo("127.0.0.1", service, &h, res);
}

static void note_fired(void *ud)
{
    *(bool *)ud = true;
}

static void test_a_lookup_does_not_hold_the_loop(void)
{
    uint16_t port = 0;
    int      l    = listen_at("127.0.0.1", &port);
    CHECK(l >= 0);
    if (l < 0)
        return;
    conn_set_resolver(resolve_slow, nullptr);
    atomic_store(&g_slow_asked, 0);
    atomic_store(&g_answer_held, true);

    evloop *loop = loop_new();
    CHECK(loop && conn_resolver_start(loop));
    conn_config cfg = { .host = "held.slow.conn.test", .port = port, .connect_timeout_ms = 60000 };
    conn       *a   = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    conn       *b   = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(a && b);
    if (a && b) {
        bool fired = false;
        loop_timer_add(loop, 5, 0, note_fired, &fired);
        CHECK(conn_open(a) == 0);
        CHECK(conn_open(b) == 0);
        for (int i = 0; i < 1000 && !fired; i++)
            loop_run_once(loop, 10);
        CHECK(fired);
        CHECK(conn_state_of(a) == CONN_CONNECTING);
        CHECK(conn_state_of(b) == CONN_CONNECTING);
        atomic_store(&g_answer_held, false);
        for (int i = 0; i < 1000 && (conn_state_of(a) == CONN_CONNECTING ||
                                     conn_state_of(b) == CONN_CONNECTING);
             i++)
            loop_run_once(loop, 10);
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

static void test_a_slow_lookup_fails_at_the_deadline_and_is_kept(void)
{
    uint16_t port = 0;
    int      l    = listen_at("127.0.0.1", &port);
    CHECK(l >= 0);
    if (l < 0)
        return;
    conn_set_resolver(resolve_slow, nullptr);
    atomic_store(&g_slow_asked, 0);
    atomic_store(&g_answer_held, true);

    evloop *loop = loop_new();
    CHECK(loop && conn_resolver_start(loop));
    conn_config cfg  = { .host = "late.slow.conn.test", .port = port, .connect_timeout_ms = 60000 };
    conn_config next = { .host = "next.conn.test", .port = port, .connect_timeout_ms = 60000 };
    conn       *c    = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    conn       *d    = loop ? conn_new(loop, &next, on_conn, nullptr) : nullptr;
    CHECK(c && d);
    if (c && d) {
        uint64_t before = now_mono_ms();
        CHECK(conn_open(c) == 0);
        conn_tick(c, before + cfg.connect_timeout_ms - 1);
        CHECK(conn_state_of(c) == CONN_CONNECTING);
        conn_hurry(true);
        conn_tick(c, before + cfg.connect_timeout_ms - 1);
        CHECK(conn_state_of(c) == CONN_CONNECTING);
        conn_hurry(false);
        conn_tick(c, now_mono_ms() + cfg.connect_timeout_ms);
        CHECK(conn_state_of(c) == CONN_FAILED);
        CHECK(strstr(conn_error(c), "resolving late.slow.conn.test timed out") != nullptr);

        CHECK(conn_open(d) == 0);
        atomic_store(&g_answer_held, false);
        CHECK(settle(loop, d) == CONN_FAILED);
        CHECK_U64((uint64_t)atomic_load(&g_slow_asked), 2);
        conn_close(c);
        CHECK(conn_open(c) == 0);
        CHECK(settle(loop, c) == CONN_READY);
        CHECK_U64((uint64_t)atomic_load(&g_slow_asked), 2);
    }
    atomic_store(&g_answer_held, false);
    conn_free(c);
    conn_free(d);
    conn_resolver_stop();
    if (loop)
        loop_free(loop);
    conn_set_resolver(nullptr, nullptr);
    close(l);
}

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

static atomic_uint g_flaky_asked;

static int resolve_flaky_counted(const char *host, const char *service,
                                 const struct addrinfo *hints, struct addrinfo **res)
{
    atomic_fetch_add(&g_flaky_asked, 1);
    return resolve_flaky(host, service, hints, res);
}

static void test_hurry_forgets_failed_lookups(void)
{
    uint16_t port = 0;
    int      l    = listen_reusable(&port);
    if (l < 0) {
        printf("  (skipped: cannot listen on 127.0.0.2)\n");
        return;
    }
    conn_set_resolver(resolve_flaky_counted, nullptr);
    atomic_store(&g_flaky_asked, 0);
    g_dns_down = true;

    evloop     *loop = loop_new();
    conn_config cfg  = { .host = "flaky.conn.test", .port = port, .connect_timeout_ms = 5000 };
    conn       *c    = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(c != nullptr);
    if (c) {
        for (int i = 0; i < 3; i++) {
            (void)conn_open(c);
            CHECK(settle(loop, c) == CONN_FAILED);
            conn_close(c);
        }
        CHECK_U64((uint64_t)atomic_load(&g_flaky_asked), 1);

        conn_hurry(true);
        for (int i = 0; i < 3; i++) {
            (void)conn_open(c);
            CHECK(settle(loop, c) == CONN_FAILED);
            conn_close(c);
        }
        CHECK_U64((uint64_t)atomic_load(&g_flaky_asked), 4);

        g_dns_down = false;
        for (int i = 0; i < 3; i++) {
            (void)conn_open(c);
            CHECK(settle(loop, c) == CONN_READY);
            conn_close(c);
        }
        CHECK_U64((uint64_t)atomic_load(&g_flaky_asked), 5);
        g_dns_down = true;
        conn_hurry(true);
        (void)conn_open(c);
        CHECK(settle(loop, c) == CONN_READY);
        conn_close(c);
        CHECK_U64((uint64_t)atomic_load(&g_flaky_asked), 5);
        g_dns_down = false;

        close(l);
        (void)conn_open(c);
        CHECK(settle(loop, c) == CONN_FAILED);
        conn_close(c);
        CHECK_U64((uint64_t)atomic_load(&g_flaky_asked), 5);
        l = listen_reusable(&port);
        CHECK(l >= 0);
        (void)conn_open(c);
        CHECK(settle(loop, c) == CONN_READY);
        conn_close(c);
        CHECK_U64((uint64_t)atomic_load(&g_flaky_asked), 6);

        conn_hurry(false);
        close(l);
        l = -1;
        for (int i = 0; i < 2; i++) {
            (void)conn_open(c);
            CHECK(settle(loop, c) == CONN_FAILED);
            conn_close(c);
        }
        CHECK_U64((uint64_t)atomic_load(&g_flaky_asked), 6);
        conn_hurry(true);
        conn_hurry(false);
        (void)conn_open(c);
        CHECK(settle(loop, c) == CONN_FAILED);
        CHECK_U64((uint64_t)atomic_load(&g_flaky_asked), 7);
    }
    conn_free(c);
    if (loop)
        loop_free(loop);
    conn_set_resolver(nullptr, nullptr);
    g_dns_down = false;
    if (l >= 0)
        close(l);
}

static void test_hurry_keeps_known_addresses_when_a_lookup_fails(void)
{
    uint16_t port = 0;
    int      l    = listen_reusable(&port);
    if (l < 0) {
        printf("  (skipped: cannot listen on 127.0.0.2)\n");
        return;
    }
    conn_set_resolver(resolve_flaky_counted, nullptr);
    atomic_store(&g_flaky_asked, 0);
    g_dns_down = false;
    conn_hurry(true);
    conn_hurry(false);

    evloop     *loop = loop_new();
    conn_config cfg  = { .host = "flaky.conn.test", .port = port, .connect_timeout_ms = 5000 };
    conn       *c    = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(c != nullptr);
    if (c) {
        CHECK(mono_fake());
        (void)conn_open(c);
        CHECK(settle(loop, c) == CONN_READY);
        conn_close(c);

        conn_hurry(true);
        g_dns_down = true;
        for (int i = 0; i < 3; i++) {
            close(l);
            (void)conn_open(c);
            CHECK(settle(loop, c) == CONN_FAILED);
            CHECK(conn_failure(c) == NET_FAIL_CONNECT);
            conn_close(c);
            l = listen_reusable(&port);
            CHECK(l >= 0);
            (void)conn_open(c);
            CHECK(settle(loop, c) == CONN_READY);
            conn_close(c);
        }

        mono_advance(61 * 1000);
        uint64_t before = (uint64_t)atomic_load(&g_flaky_asked);
        (void)conn_open(c);
        CHECK(settle(loop, c) == CONN_READY);
        conn_close(c);
        CHECK_U64((uint64_t)atomic_load(&g_flaky_asked), before + 1);

        g_dns_gone = true;
        mono_advance(61 * 1000);
        for (int i = 0; i < 2; i++) {
            (void)conn_open(c);
            CHECK(settle(loop, c) == CONN_FAILED);
            CHECK(conn_failure(c) == NET_FAIL_RESOLVE);
            conn_close(c);
        }
        g_dns_gone = false;
        (void)conn_open(c);
        CHECK(settle(loop, c) == CONN_FAILED);
        conn_close(c);

        g_dns_down = false;
        (void)conn_open(c);
        CHECK(settle(loop, c) == CONN_READY);
        conn_close(c);
        conn_hurry(false);
        g_dns_down = true;
        mono_advance(61 * 1000);
        (void)conn_open(c);
        CHECK(settle(loop, c) == CONN_FAILED);
        CHECK(conn_failure(c) == NET_FAIL_RESOLVE);
        mono_real();
    }
    conn_free(c);
    if (loop)
        loop_free(loop);
    conn_set_resolver(nullptr, nullptr);
    g_dns_down = false;
    if (l >= 0)
        close(l);
}

static void test_hurry_does_not_wait_for_a_hanging_lookup(void)
{
    uint16_t port = 0;
    int      l    = listen_at("127.0.0.1", &port);
    CHECK(l >= 0);
    if (l < 0)
        return;
    conn_set_resolver(resolve_slow, nullptr);
    atomic_store(&g_slow_asked, 0);
    atomic_store(&g_answer_held, false);

    evloop *loop = loop_new();
    CHECK(loop && conn_resolver_start(loop));
    conn_config known = {
        .host = "known.slow.conn.test", .port = port, .connect_timeout_ms = 10000
    };
    conn_config fresh = {
        .host = "fresh.slow.conn.test", .port = port, .connect_timeout_ms = 10000
    };
    conn       *a     = loop ? conn_new(loop, &known, on_conn, nullptr) : nullptr;
    conn       *b     = loop ? conn_new(loop, &fresh, on_conn, nullptr) : nullptr;
    CHECK(a && b);
    if (a && b) {
        CHECK(conn_open(a) == 0);
        CHECK(settle(loop, a) == CONN_READY);
        conn_close(a);

        CHECK(mono_fake());
        mono_advance(61 * 1000);
        atomic_store(&g_answer_held, true);
        uint64_t t = now_mono_ms();
        CHECK(conn_open(b) == 0);
        CHECK(conn_open(a) == 0);
        conn_tick(a, t + 9999);
        for (int i = 0; i < 5; i++)
            loop_run_once(loop, 10);
        CHECK(conn_state_of(a) == CONN_CONNECTING);

        conn_hurry(true);
        conn_tick(a, t + 499);
        for (int i = 0; i < 5; i++)
            loop_run_once(loop, 10);
        CHECK(conn_state_of(a) == CONN_CONNECTING);
        conn_tick(a, t + 500);
        conn_tick(b, t + 500);
        CHECK(settle(loop, a) == CONN_READY);
        CHECK(conn_state_of(b) == CONN_CONNECTING);

        close(l);
        conn_close(a);
        CHECK(conn_open(a) == 0);
        conn_tick(a, now_mono_ms() + 500);
        CHECK(settle(loop, a) == CONN_FAILED);
        CHECK(conn_failure(a) == NET_FAIL_CONNECT);
        conn_hurry(false);
        mono_real();
        atomic_store(&g_answer_held, false);
        CHECK(settle(loop, b) == CONN_FAILED);
        CHECK(conn_failure(b) == NET_FAIL_CONNECT);
        l = -1;
    }
    atomic_store(&g_answer_held, false);
    conn_free(a);
    conn_free(b);
    conn_resolver_stop();
    if (loop)
        loop_free(loop);
    conn_set_resolver(nullptr, nullptr);
    if (l >= 0)
        close(l);
}

static size_t fill_backlog(int l, uint16_t port, int *held, size_t most)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    size_t             n = 0;
    if (listen(l, 0) != 0 || inet_pton(AF_INET, "127.0.0.2", &a.sin_addr) != 1)
        return 0;
    while (n < most) {
        held[n] = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (held[n] < 0)
            break;
        (void)connect(held[n], (struct sockaddr *)&a, sizeof(a));
        struct pollfd p = { .fd = held[n++], .events = POLLOUT };
        if (poll(&p, 1, 100) == 0)
            break;
    }
    return n;
}

static void test_hurry_gives_a_hanging_connect_up_sooner(void)
{
    uint16_t port = 0;
    int      l    = listen_at("127.0.0.2", &port);
    if (l < 0) {
        printf("  (skipped: cannot listen on 127.0.0.2)\n");
        return;
    }
    int    held[8];
    size_t n = fill_backlog(l, port, held, _Countof(held));
    CHECK(n > 0 && n < _Countof(held));

    evloop     *loop  = loop_new();
    conn_config slow  = { .host = "127.0.0.2", .port = port, .connect_timeout_ms = 10000 };
    conn_config quick = { .host = "127.0.0.2", .port = port, .connect_timeout_ms = 1500 };
    conn       *a     = loop ? conn_new(loop, &slow, on_conn, nullptr) : nullptr;
    conn       *b     = loop ? conn_new(loop, &quick, on_conn, nullptr) : nullptr;
    CHECK(a && b);
    if (a && b) {
        CHECK(mono_fake());
        uint64_t t = now_mono_ms();
        CHECK(conn_open(a) == 0);
        conn_tick(a, t + 9999);
        CHECK(conn_state_of(a) == CONN_CONNECTING);

        conn_hurry(true);
        conn_tick(a, t + 1999);
        CHECK(conn_state_of(a) == CONN_CONNECTING);
        conn_tick(a, t + 7300);
        CHECK(conn_state_of(a) == CONN_FAILED);
        CHECK(conn_failure(a) == NET_FAIL_CONNECT);
        CHECK(strstr(conn_error(a), "timed out after 7300ms") != nullptr);

        t = now_mono_ms();
        CHECK(conn_open(a) == 0);
        CHECK(conn_open(b) == 0);
        conn_tick(b, t + 1499);
        CHECK(conn_state_of(b) == CONN_CONNECTING);
        conn_tick(b, t + 1500);
        CHECK(conn_state_of(b) == CONN_FAILED);
        CHECK(strstr(conn_error(b), "timed out after 1500ms") != nullptr);
        conn_tick(a, t + 1999);
        CHECK(conn_state_of(a) == CONN_CONNECTING);
        conn_tick(a, t + 2000);
        CHECK(conn_state_of(a) == CONN_FAILED);
        CHECK(strstr(conn_error(a), "timed out after 2000ms") != nullptr);

        conn_hurry(false);
        t = now_mono_ms();
        CHECK(conn_open(a) == 0);
        conn_tick(a, t + 9999);
        CHECK(conn_state_of(a) == CONN_CONNECTING);
        conn_tick(a, t + 10000);
        CHECK(conn_state_of(a) == CONN_FAILED);
        CHECK(strstr(conn_error(a), "timed out after 10000ms") != nullptr);
        mono_real();
    }
    conn_free(a);
    conn_free(b);
    if (loop)
        loop_free(loop);
    for (size_t i = 0; i < n; i++)
        close(held[i]);
    close(l);
}

static void test_hurry_gives_a_hanging_handshake_up_once(void)
{
    if (!conn_tls_available()) {
        printf("  (skipped: a build without TLS)\n");
        return;
    }
    uint16_t port = 0;
    int      l    = listen_at("127.0.0.2", &port);
    if (l < 0) {
        printf("  (skipped: cannot listen on 127.0.0.2)\n");
        return;
    }
    int    held[8];
    size_t n = fill_backlog(l, port, held, _Countof(held));
    CHECK(n > 0 && n < _Countof(held));

    evloop     *loop = loop_new();
    conn_config cfg  = { .host               = "127.0.0.2",
                         .port               = port,
                         .tls                = true,
                         .insecure           = true,
                         .connect_timeout_ms = 10000 };
    conn       *c    = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(c != nullptr);
    if (c) {
        CHECK(mono_fake());
        uint64_t t = now_mono_ms();
        conn_hurry(true);
        CHECK(conn_open(c) == 0);
        conn_tick(c, t + 2000);
        CHECK(conn_state_of(c) == CONN_FAILED);
        CHECK(conn_failure(c) == NET_FAIL_CONNECT);
        conn_hurry(false);
        CHECK(listen(l, 64) == 0);

        CHECK(conn_open(c) == 0);
        CHECK(settle(loop, c) == CONN_HANDSHAKING);
        conn_tick(c, t + 9999);
        CHECK(conn_state_of(c) == CONN_HANDSHAKING);
        conn_hurry(true);
        conn_tick(c, t + 1999);
        CHECK(conn_state_of(c) == CONN_HANDSHAKING);
        conn_tick(c, t + 2000);
        CHECK(conn_state_of(c) == CONN_FAILED);
        CHECK(conn_failure(c) == NET_FAIL_TLS);
        CHECK(strstr(conn_error(c), "timed out after 2000ms") != nullptr);

        CHECK(conn_open(c) == 0);
        CHECK(settle(loop, c) == CONN_HANDSHAKING);
        conn_tick(c, t + 9999);
        CHECK(conn_state_of(c) == CONN_HANDSHAKING);
        conn_tick(c, t + 10000);
        CHECK(conn_state_of(c) == CONN_FAILED);
        CHECK(strstr(conn_error(c), "timed out after 10000ms") != nullptr);
        conn_hurry(false);
        mono_real();
    }
    conn_free(c);
    if (loop)
        loop_free(loop);
    for (size_t i = 0; i < n; i++)
        close(held[i]);
    close(l);
    conn_crypto_free();
}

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

        for (unsigned i = 0; i < 4; i++)
            CHECK_U64(conn_sweep_series(2), 0);
        CHECK_U64(metrics_series_held(), held);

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
    CHECK_U64(conn_sweep_series(1), 6);
    CHECK_U64(series_value(KEPT), UINT64_MAX);
    if (loop)
        loop_free(loop);
    metrics_reset();
}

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
             "logagent_connections_total{peer=\"counted.twins.conn.test:%u\",result=\"opened\"}", port);
    snprintf(failed, sizeof(failed),
             "logagent_connections_total{peer=\"counted.twins.conn.test:%u\",result=\"failed\"}", port);
    snprintf(connect_ms, sizeof(connect_ms),
             "logagent_connect_ms_total{peer=\"counted.twins.conn.test:%u\",step=\"connect\"}", port);
    snprintf(tls_ms, sizeof(tls_ms),
             "logagent_connect_ms_total{peer=\"counted.twins.conn.test:%u\",step=\"tls\"}", port);

    evloop     *loop = loop_new();
    conn_config cfg  = { .host = "counted.twins.conn.test", .port = port, .connect_timeout_ms = 2000 };
    conn       *c    = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(series_value(opened), 0);
        CHECK_U64(series_value(failed), 0);
        CHECK_U64(series_value(connect_ms), 0);
        CHECK_U64(series_value(tls_ms), UINT64_MAX);

        CHECK(mono_fake());
        (void)conn_open(c);
        mono_advance(40);
        CHECK(settle_all(loop, c, -1) == CONN_READY);
        CHECK_U64(series_value(opened), 1);
        CHECK_U64(series_value(failed), 0);
        CHECK_U64(series_value(connect_ms), 40);

        conn_close(c);
        (void)conn_open(c);
        mono_advance(5);
        CHECK(settle_all(loop, c, -1) == CONN_READY);
        CHECK_U64(series_value(opened), 2);
        CHECK_U64(series_value(failed), 0);
        CHECK_U64(series_value(connect_ms), 45);

        conn_close(c);
        if (conn_open(c) == 0 && conn_state_of(c) == CONN_CONNECTING) {
            mono_advance(7);
            conn_close(c);
        } else {
            CHECK(conn_state_of(c) == CONN_CONNECTING);
        }
        CHECK_U64(series_value(opened), 2);
        CHECK_U64(series_value(failed), 0);

        close(l);
        l = -1;
        (void)conn_open(c);
        mono_advance(30);
        CHECK(settle_all(loop, c, -1) == CONN_FAILED);
        mono_real();
        CHECK_U64(series_value(opened), 2);
        CHECK_U64(series_value(failed), 1);
        CHECK_U64(series_value(connect_ms), 45);
        conn_close(c);
        CHECK_U64(series_value(failed), 1);
    }
    conn_free(c);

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
        conn_tick(g, now_mono_ms() + 5000);
        CHECK(!conn_give_up(g, 1));
        loop_run_once(loop, 0);
        CHECK_U64(series_value(at_once), 1);
    }
    conn_free(g);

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
    test_run("conn/an-answer-not-read-in-full-shows-how-it-begins",
             test_an_answer_not_read_in_full_shows_how_it_begins);
    test_run("conn/a-connect-that-finished-during-a-freeze-is-kept",
             test_a_connect_that_finished_during_a_freeze_is_kept);
    test_run("conn/attempts-are-counted-by-how-they-end",
             test_attempts_are_counted_by_how_they_end);
    test_run("conn/a-peer-nothing-connects-to-gives-its-series-back",
             test_a_peer_nothing_connects_to_gives_its_series_back);
    test_run("conn/a-lookup-does-not-hold-the-loop", test_a_lookup_does_not_hold_the_loop);
    test_run("conn/hurry-forgets-failed-lookups", test_hurry_forgets_failed_lookups);
    test_run("conn/hurry-keeps-known-addresses-when-a-lookup-fails",
             test_hurry_keeps_known_addresses_when_a_lookup_fails);
    test_run("conn/hurry-does-not-wait-for-a-hanging-lookup",
             test_hurry_does_not_wait_for_a_hanging_lookup);
    test_run("conn/hurry-gives-a-hanging-connect-up-sooner",
             test_hurry_gives_a_hanging_connect_up_sooner);
    test_run("conn/hurry-gives-a-hanging-handshake-up-once",
             test_hurry_gives_a_hanging_handshake_up_once);
    test_run("conn/a-slow-lookup-fails-at-the-deadline-and-is-kept",
             test_a_slow_lookup_fails_at_the_deadline_and_is_kept);
    test_run("conn/a-lookup-failing-here-fails-its-waiters-and-is-asked-again",
             test_a_lookup_failing_here_fails_its_waiters_and_is_asked_again);
}
