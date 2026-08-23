#include "server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "log.h"
#include "metrics.h"
#include "util.h"

#define HTTP_DEFAULT_CONNS   16
#define HTTP_MAX_REQUEST     8192
#define HTTP_DEFAULT_IDLE_MS 10000
/* The whole of one request, however busy it looks. The idle deadline alone can
 * be pushed out for ever by a peer that sends a byte every few seconds, and the
 * listener is unauthenticated: sixteen such peers take every slot, and then
 * /metrics stops answering and the readiness probe fails with the agent itself
 * perfectly healthy.
 *
 * A streaming connection is exempt -- being held open is the entire point of
 * one -- and is bounded by the stall deadline instead. */
#define HTTP_DEFAULT_REQUEST_MS 30000
#define HTTP_DEFAULT_STALL_MS   60000
#define HTTP_DEFAULT_STREAM_MAX (1u << 20)
#define HTTP_REAP_MS            5000

struct http_conn {
    http_server *srv;
    int          fd;
    buf          in;
    buf          out;
    size_t       sent;
    uint64_t     deadline_ms;      /* idle: pushed out by actual progress */
    uint64_t     hard_deadline_ms; /* absolute: stamped once, at accept */
    uint64_t     stall_since_ms;   /* when `out` last stopped draining, or 0 */
    bool         in_use;
    bool         streaming;
    char         peer[INET6_ADDRSTRLEN];

    void (*on_close)(void *ud);
    void *on_close_ud;
};

struct http_server {
    evloop            *loop;
    int                listen_fd;
    http_server_config cfg;
    loop_timer        *reaper;
    bool               listen_paused; /* descriptors ran out; see on_accept */
    http_conn         *conns;
    uint32_t           conn_cap;
};

/* ------------------------------------------------------------ listening -- */

static int listen_socket(const char *addr)
{
    char host[128];
    const char *port = NULL;

    if (addr[0] == '[') { /* [::1]:9550 */
        const char *end = strstr(addr, "]:");
        if (!end) {
            log_error("server: malformed listen address %s", addr);
            return -1;
        }
        size_t hlen = (size_t)(end - addr - 1);
        if (hlen >= sizeof(host)) {
            log_error("server: listen host too long");
            return -1;
        }
        memcpy(host, addr + 1, hlen);
        host[hlen] = '\0';
        port       = end + 2;
    } else {
        const char *colon = strrchr(addr, ':');
        if (!colon) {
            log_error("server: listen address %s has no port", addr);
            return -1;
        }
        size_t hlen = (size_t)(colon - addr);
        if (hlen >= sizeof(host)) {
            log_error("server: listen host too long");
            return -1;
        }
        memcpy(host, addr, hlen);
        host[hlen] = '\0';
        port       = colon + 1;
    }
    if (*port == '\0') {
        log_error("server: listen address %s has an empty port", addr);
        return -1;
    }

    struct addrinfo hints = {
        .ai_family   = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
        /* NUMERICHOST keeps getaddrinfo from ever touching DNS, which would
         * block the one thread the whole agent runs on. */
        .ai_flags = AI_PASSIVE | AI_NUMERICHOST | AI_NUMERICSERV,
    };
    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host[0] ? host : NULL, port, &hints, &res);
    if (rc != 0) {
        log_error("server: cannot resolve listen address %s: %s", addr, gai_strerror(rc));
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0)
            continue;

        int one = 1;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (ai->ai_family == AF_INET6) /* also accept IPv4-mapped clients */
            (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &(int){ 0 }, sizeof(int));

        /* The backlog has to hold a reconnect storm: every subscriber comes
         * back at once when a control-plane replica restarts, and a SYN dropped
         * here costs a second before the client retries. */
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 512) == 0)
            break;

        log_error("server: bind/listen on %s failed: %s", addr, strerror(errno));
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

/* ---------------------------------------------------------- connections -- */

static void conn_close(http_conn *c)
{
    if (!c->in_use)
        return;
    /* Cleared before the callback: it is allowed to do anything except close
     * this connection again, and it will often be detaching a subscriber. */
    void (*on_close)(void *) = c->on_close;
    void *ud                 = c->on_close_ud;
    c->on_close              = NULL;
    c->on_close_ud           = NULL;

    loop_del_fd(c->srv->loop, c->fd);
    close(c->fd);
    buf_free(&c->in);
    buf_free(&c->out);
    c->fd        = -1;
    c->sent      = 0;
    c->in_use    = false;
    c->streaming = false;

    if (on_close)
        on_close(ud);
}

void http_conn_close(http_conn *c)
{
    conn_close(c);
}

void http_conn_on_close(http_conn *c, void (*fn)(void *ud), void *ud)
{
    c->on_close    = fn;
    c->on_close_ud = ud;
}

static int respond_buf(buf *out, int status, const char *reason, const char *content_type,
                       const char *body, size_t body_len, bool head_only)
{
    if (buf_printf(out,
                   "HTTP/1.1 %d %s\r\n"
                   "Content-Type: %s\r\n"
                   "Content-Length: %zu\r\n"
                   "Connection: close\r\n"
                   "\r\n",
                   status, reason, content_type, body_len) != 0)
        return -1;
    if (!head_only && body_len)
        return buf_append(out, body, body_len);
    return 0;
}

int http_respond(http_conn *c, int status, const char *reason, const char *content_type,
                 const char *body, size_t body_len, bool head_only)
{
    return respond_buf(&c->out, status, reason, content_type, body, body_len, head_only);
}

int http_stream_begin(http_conn *c, const char *content_type)
{
    if (buf_printf(&c->out,
                   "HTTP/1.1 200 OK\r\n"
                   "Content-Type: %s\r\n"
                   "Cache-Control: no-store\r\n"
                   "Connection: close\r\n"
                   "\r\n",
                   content_type) != 0)
        return -1;
    c->streaming = true;
    return 0;
}

static void conn_flush(http_conn *c);

bool http_stream_write(http_conn *c, const void *p, size_t n)
{
    if (!c->in_use || !c->streaming)
        return false;

    size_t max = c->srv->cfg.max_stream_bytes;
    if (c->out.len - c->sent + n > max)
        return false; /* too far behind: the caller drops it and it resynchronises */

    if (buf_append(&c->out, p, n) != 0)
        return false;
    conn_flush(c);
    return c->in_use;
}

/* ------------------------------------------------------------- requests -- */

/* Builds the response for a complete request already sitting in c->in. */
static void handle_request(http_conn *c, bool *streaming)
{
    const http_server_config *cfg = &c->srv->cfg;
    const char               *req = c->in.p;
    size_t                    len = c->in.len;

    const char *line_end = memchr(req, '\r', len);
    if (!line_end)
        line_end = req + len;

    const char *sp1 = memchr(req, ' ', (size_t)(line_end - req));
    if (!sp1) {
        (void)respond_buf(&c->out, 400, "Bad Request", "text/plain", "bad request\n", 12, false);
        return;
    }
    size_t method_len = (size_t)(sp1 - req);
    bool   is_get     = method_len == 3 && memcmp(req, "GET", 3) == 0;
    bool   is_head    = method_len == 4 && memcmp(req, "HEAD", 4) == 0;

    const char *path_start = sp1 + 1;
    const char *sp2        = memchr(path_start, ' ', (size_t)(line_end - path_start));
    const char *path_end   = sp2 ? sp2 : line_end;

    const char *query     = NULL;
    size_t      query_len = 0;
    const char *q         = memchr(path_start, '?', (size_t)(path_end - path_start));
    if (q) {
        query     = q + 1;
        query_len = (size_t)(path_end - query);
        path_end  = q;
    }

    size_t path_len = (size_t)(path_end - path_start);
    /* Long enough for any path this serves. A truncated one simply will not
     * match a route and gets a 404, which is the right answer for it. */
    char path[256];
    if (path_len >= sizeof(path))
        path_len = sizeof(path) - 1;
    memcpy(path, path_start, path_len);
    path[path_len] = '\0';

    if (!is_get && !is_head) {
        (void)respond_buf(&c->out, 405, "Method Not Allowed", "text/plain", "method not allowed\n",
                          19, false);
        return;
    }

    if (strcmp(path, "/metrics") == 0) {
        buf body = BUF_INIT;
        if (metrics_render(&body) != 0) {
            buf_free(&body);
            (void)respond_buf(&c->out, 500, "Internal Server Error", "text/plain",
                              "render failed\n", 14, is_head);
            return;
        }
        (void)respond_buf(&c->out, 200, "OK", "text/plain; version=0.0.4; charset=utf-8", body.p,
                          body.len, is_head);
        buf_free(&body);
        return;
    }

    if (strcmp(path, "/healthz") == 0) {
        (void)respond_buf(&c->out, 200, "OK", "text/plain", "ok\n", 3, is_head);
        return;
    }

    if (strcmp(path, "/readyz") == 0) {
        bool ready = cfg->ready ? cfg->ready(cfg->ready_ud) : true;
        if (ready)
            (void)respond_buf(&c->out, 200, "OK", "text/plain", "ok\n", 3, is_head);
        else
            (void)respond_buf(&c->out, 503, "Service Unavailable", "text/plain", "not ready\n", 10,
                              is_head);
        return;
    }

    for (size_t i = 0; i < cfg->route_count; i++) {
        if (strcmp(path, cfg->routes[i].path) != 0)
            continue;

        /* The header block, for a handler that needs one -- an Authorization
         * line, in practice. Borrowed, unterminated, gone when we return. */
        const char *hdrs     = NULL;
        size_t      hdrs_len = 0;
        const char *eol      = memchr(c->in.p, '\n', c->in.len);
        if (eol) {
            hdrs     = eol + 1;
            hdrs_len = c->in.len - (size_t)(hdrs - c->in.p);
        }

        http_request r = {
            .path        = path,
            .query       = query,
            .query_len   = query_len,
            .headers     = hdrs,
            .headers_len = hdrs_len,
            .head_only   = is_head,
            .peer        = c->peer,
        };
        if (cfg->routes[i].fn(cfg->routes[i].ud, &r, c) == HTTP_ROUTE_STREAM)
            *streaming = true;
        return;
    }

    (void)respond_buf(&c->out, 404, "Not Found", "text/plain", "not found\n", 10, is_head);
}

static void conn_flush(http_conn *c)
{
    while (c->sent < c->out.len) {
        ssize_t n = write(c->fd, c->out.p + c->sent, c->out.len - c->sent);
        if (n > 0) {
            c->sent += (size_t)n;
            c->deadline_ms = loop_now_ms(c->srv->loop) + c->srv->cfg.idle_ms;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && errno_would_block(errno)) {
            if (c->stall_since_ms == 0)
                c->stall_since_ms = loop_now_ms(c->srv->loop);
            loop_mod_fd(c->srv->loop, c->fd, EPOLLOUT);
            return;
        }
        conn_close(c);
        return;
    }

    c->stall_since_ms = 0;

    if (!c->streaming) {
        conn_close(c); /* Connection: close */
        return;
    }

    /* A streaming connection is only just getting started. Drop what has been
     * sent so the buffer does not grow for the life of the subscription, and
     * go back to waiting for the peer to hang up. */
    buf_consume(&c->out, c->sent);
    c->sent = 0;
    loop_mod_fd(c->srv->loop, c->fd, EPOLLIN);
}

static void conn_event(void *ud, uint32_t events)
{
    http_conn *c = ud;

    if (events & (EPOLLERR | EPOLLHUP)) {
        conn_close(c);
        return;
    }

    if (events & EPOLLOUT) {
        conn_flush(c);
        return;
    }

    char    tmp[2048];
    ssize_t n = read(c->fd, tmp, sizeof(tmp));
    if (n == 0) {
        conn_close(c);
        return;
    }
    if (n < 0) {
        if (errno_would_block(errno) || errno == EINTR)
            return;
        conn_close(c);
        return;
    }

    /* A subscriber says nothing after its request. Anything it does say is
     * ignored rather than parsed as a second request -- there is no keep-alive
     * here and never was. */
    if (c->streaming)
        return;

    if (buf_append(&c->in, tmp, (size_t)n) != 0) {
        conn_close(c);
        return;
    }
    /* Bytes actually arrived, so this peer is making progress rather than
     * merely being readable. Only that pushes the idle deadline out. */
    c->deadline_ms = loop_now_ms(c->srv->loop) + c->srv->cfg.idle_ms;

    if (c->in.len > HTTP_MAX_REQUEST) {
        (void)respond_buf(&c->out, 431, "Request Header Fields Too Large", "text/plain",
                          "request too large\n", 18, false);
        conn_flush(c);
        return;
    }

    /* Wait for the end of the headers; we never read a body. */
    if (c->in.len < 4 || !memmem(c->in.p, c->in.len, "\r\n\r\n", 4)) {
        /* Tolerate bare-LF request lines from things like `printf | nc`. */
        if (!memmem(c->in.p, c->in.len, "\n\n", 2))
            return;
    }

    bool streaming = false;
    handle_request(c, &streaming);
    if (streaming) {
        /* The request buffer is dead weight for the life of a subscription,
         * and the handler borrowed from it only for the length of the call. */
        buf_free(&c->in);
    }
    conn_flush(c);
}

static void on_accept(void *ud, uint32_t events)
{
    http_server *srv = ud;
    if (events & (EPOLLERR | EPOLLHUP))
        return;

    for (;;) {
        /* Zeroed rather than merely passed in: accept4 fills this on success
         * for the socket types we use, but nothing in the API promises it, and
         * ss_family is read below. AF_UNSPEC then simply leaves the peer
         * unknown, which the caller already has to handle. */
        struct sockaddr_storage sa   = { 0 };
        socklen_t               slen = sizeof(sa);
        int fd = accept4(srv->listen_fd, (struct sockaddr *)&sa, &slen,
                         SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR)
                continue;
            /* Out of descriptors. The listener is level-triggered and the
             * connection is still queued, so returning here means epoll_wait
             * reports it again immediately, for ever: the loop stops sleeping
             * and burns a core without accepting anything. Stop watching the
             * listener and let the reaper put it back -- by then a connection
             * will have timed out, or the agent will have closed a log file. */
            if (errno == EMFILE || errno == ENFILE) {
                if (!srv->listen_paused) {
                    srv->listen_paused = true;
                    loop_mod_fd(srv->loop, srv->listen_fd, 0);
                    log_warn("server: out of file descriptors; not accepting for now (%s)",
                             strerror(errno));
                }
                return;
            }
            if (!errno_would_block(errno))
                log_warn("server: accept failed: %s", strerror(errno));
            return;
        }

        http_conn *c = NULL;
        for (uint32_t i = 0; i < srv->conn_cap; i++) {
            if (!srv->conns[i].in_use) {
                c = &srv->conns[i];
                break;
            }
        }
        if (!c) {
            /* Shedding is the right answer here: a scrape that cannot get a
             * slot retries, and the agent's real work keeps its memory. */
            close(fd);
            continue;
        }

        c->srv       = srv;
        c->fd        = fd;
        c->in        = (buf)BUF_INIT;
        c->out       = (buf)BUF_INIT;
        c->sent      = 0;
        c->streaming = false;
        c->on_close  = NULL;
        c->stall_since_ms   = 0;
        c->deadline_ms      = loop_now_ms(srv->loop) + srv->cfg.idle_ms;
        c->hard_deadline_ms = loop_now_ms(srv->loop) + srv->cfg.request_ms;
        c->in_use           = true;

        c->peer[0] = '\0';
        if (sa.ss_family == AF_INET) {
            (void)inet_ntop(AF_INET, &((struct sockaddr_in *)&sa)->sin_addr, c->peer,
                            sizeof(c->peer));
        } else if (sa.ss_family == AF_INET6) {
            (void)inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&sa)->sin6_addr, c->peer,
                            sizeof(c->peer));
            /* A v4 client on a dual-stack listener arrives as ::ffff:10.0.0.1.
             * Pod IPs are written the other way, so strip the prefix rather
             * than make every comparison know about it. */
            if (strncmp(c->peer, "::ffff:", 7) == 0)
                memmove(c->peer, c->peer + 7, strlen(c->peer + 7) + 1);
        }

        if (loop_add_fd(srv->loop, fd, EPOLLIN, conn_event, c) != 0) {
            close(fd);
            c->in_use = false;
        }
    }
}

static void reap_idle(void *ud)
{
    http_server *srv = ud;
    uint64_t     now = loop_now_ms(srv->loop);
    for (uint32_t i = 0; i < srv->conn_cap; i++) {
        http_conn *c = &srv->conns[i];
        if (!c->in_use)
            continue;

        if (c->streaming) {
            /* Neither deadline applies: being held open is the point, and a
             * healthy subscriber never sends anything, so the read side is
             * always idle. What is bounded is how long its output may sit
             * undrained -- that catches a peer that has stopped reading, and
             * it is what stops the buffer growing. */
            if (c->stall_since_ms && now - c->stall_since_ms >= srv->cfg.stall_ms) {
                log_debug("server: dropping a stalled stream to %s", c->peer);
                conn_close(c);
            }
            continue;
        }

        if (now >= c->deadline_ms || now >= c->hard_deadline_ms)
            conn_close(c);
    }

    /* Whatever exhausted the descriptor table has had a few seconds and a
     * round of reaping to resolve itself. Try again; if it has not, the next
     * accept pauses the listener once more. */
    if (srv->listen_paused) {
        srv->listen_paused = false;
        loop_mod_fd(srv->loop, srv->listen_fd, EPOLLIN);
        log_info("server: accepting connections again");
    }
}

/* ---------------------------------------------------------- public API -- */

http_server *http_server_start_cfg(evloop *loop, const http_server_config *cfg)
{
    http_server *srv = calloc(1, sizeof(*srv));
    if (!srv)
        return NULL;

    srv->loop = loop;
    srv->cfg  = *cfg;
    if (!srv->cfg.max_conns)
        srv->cfg.max_conns = HTTP_DEFAULT_CONNS;
    if (!srv->cfg.idle_ms)
        srv->cfg.idle_ms = HTTP_DEFAULT_IDLE_MS;
    if (!srv->cfg.request_ms)
        srv->cfg.request_ms = HTTP_DEFAULT_REQUEST_MS;
    if (!srv->cfg.stall_ms)
        srv->cfg.stall_ms = HTTP_DEFAULT_STALL_MS;
    if (!srv->cfg.max_stream_bytes)
        srv->cfg.max_stream_bytes = HTTP_DEFAULT_STREAM_MAX;

    srv->conn_cap = srv->cfg.max_conns;
    srv->conns    = calloc(srv->conn_cap, sizeof(*srv->conns));
    if (!srv->conns) {
        free(srv);
        return NULL;
    }

    srv->listen_fd = listen_socket(cfg->listen);
    if (srv->listen_fd < 0) {
        free(srv->conns);
        free(srv);
        return NULL;
    }

    if (loop_add_fd(loop, srv->listen_fd, EPOLLIN, on_accept, srv) != 0) {
        close(srv->listen_fd);
        free(srv->conns);
        free(srv);
        return NULL;
    }

    srv->reaper = loop_timer_add(loop, HTTP_REAP_MS, HTTP_REAP_MS, reap_idle, srv);
    log_info("serving %s on %s", cfg->what ? cfg->what : "HTTP", cfg->listen);
    return srv;
}

http_server *http_server_start(evloop *loop, const char *listen_addr, http_ready_fn ready,
                               void *ready_ud)
{
    http_server_config cfg = {
        .listen   = listen_addr,
        .ready    = ready,
        .ready_ud = ready_ud,
        .what     = "/metrics, /healthz and /readyz",
    };
    return http_server_start_cfg(loop, &cfg);
}

void http_server_stop(http_server *srv)
{
    if (!srv)
        return;
    for (uint32_t i = 0; i < srv->conn_cap; i++)
        conn_close(&srv->conns[i]);
    if (srv->reaper)
        loop_timer_cancel(srv->loop, srv->reaper);
    if (srv->listen_fd >= 0) {
        loop_del_fd(srv->loop, srv->listen_fd);
        close(srv->listen_fd);
    }
    free(srv->conns);
    free(srv);
}
