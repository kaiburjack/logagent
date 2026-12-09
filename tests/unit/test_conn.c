/* test_conn.c -- what every connection the agent opens is set up with.
 *
 * The connection under test is opened to a listener that never accepts: the
 * kernel completes the handshake from its backlog, which is all a question
 * about the socket's own settings needs.
 */
#include <arpa/inet.h>
#include <dirent.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "conn.h"
#include "loop.h"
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

void suite_conn(void)
{
    test_run("conn/a-quiet-connection-is-probed", test_a_quiet_connection_is_probed);
}
