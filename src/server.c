#include "server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "keepalive.h"
#include "log.h"
#include "metrics.h"
#include "util.h"

static constexpr int HTTP_DEFAULT_CONNS   = 16;
static constexpr int HTTP_MAX_REQUEST     = 8192;
static constexpr int HTTP_DEFAULT_IDLE_MS = 10000;
/* A deadline on the whole request: a peer sending a byte every few seconds
 * pushes the idle deadline out for ever (server.h says why slots matter). A
 * stream is exempt and bounded by the stall deadline instead. */
static constexpr int HTTP_DEFAULT_REQUEST_MS      = 30000;
static constexpr int HTTP_DEFAULT_STALL_MS        = 60000;
static constexpr unsigned HTTP_DEFAULT_STREAM_MAX = 1u << 20;
static constexpr int HTTP_REAP_MS                 = 5000;

/* Why a connection was closed before its response, or refused before it was
 * read: logagent_server_connections_closed_total{reason}. One closed after
 * its response, or by its peer, is not counted. */
typedef enum {
    CLOSED_SILENT,      /* closed for a newcomer: it had sent no request */
    CLOSED_UNREAD,      /* closed for a newcomer: its peer was not reading */
    CLOSED_TURNED_AWAY, /* a newcomer, when every slot was busy */
    CLOSED_DEADLINE,    /* its request or response was not done in time */
    CLOSED_STALLED,     /* a stream its peer stopped reading */
    CLOSED_REASONS,
} closed_reason;

static const char *const CLOSED_NAMES[CLOSED_REASONS] = {
    [CLOSED_SILENT] = "silent",       [CLOSED_UNREAD] = "unread",
    [CLOSED_TURNED_AWAY] = "turned_away", [CLOSED_DEADLINE] = "deadline",
    [CLOSED_STALLED] = "stalled",
};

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
    /* Armed while there is a connection or a paused listener. */
    bool               reaper_armed;
    bool               listen_paused; /* descriptors ran out; see on_accept */
    http_conn         *conns;
    uint32_t           conn_cap;
    metric            *m_closed[CLOSED_REASONS];
};

/* ------------------------------------------------------------ listening -- */

static int listen_socket(const char *addr)
{
    char host[128];
    const char *port = nullptr;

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
        /* Numeric only: DNS would block the agent's one thread. */
        .ai_flags = AI_PASSIVE | AI_NUMERICHOST | AI_NUMERICSERV,
    };
    struct addrinfo *res = nullptr;
    int rc = getaddrinfo(host[0] ? host : nullptr, port, &hints, &res);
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

        /* A backlog for every subscriber reconnecting when a control-plane
         * replica restarts; a dropped SYN costs the client a second. */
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
    /* Cleared first: the callback may do anything but close this again. */
    void (*on_close)(void *) = c->on_close;
    void *ud                 = c->on_close_ud;
    c->on_close              = nullptr;
    c->on_close_ud           = nullptr;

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
    /* Nothing here may be cached, framed by another site or sniffed as
     * another type. */
    if (buf_printf(out,
                   "HTTP/1.1 %d %s\r\n"
                   "Content-Type: %s\r\n"
                   "Content-Length: %zu\r\n"
                   "Cache-Control: no-store\r\n"
                   "X-Content-Type-Options: nosniff\r\n"
                   "X-Frame-Options: DENY\r\n"
                   "Content-Security-Policy: frame-ancestors 'none'\r\n"
                   "Connection: close\r\n"
                   "\r\n",
                   status, reason, content_type, body_len) != 0)
        return -1;
    if (!head_only && body_len)
        return buf_append(out, body, body_len);
    return 0;
}

/* The head of a 200 whose body is then written into `out` behind it, length
 * unknown: the digits get a blank field that respond_written() fills in, and
 * blanks left after the number are trailing whitespace, which HTTP readers
 * drop. For /metrics (about 150 bytes a series, half a megabyte for 200
 * containers), so a scrape does not render into a second buffer and copy. */
static constexpr size_t LENGTH_FIELD = 20; /* the digits of any size_t */

static int respond_open(buf *out, const char *content_type, size_t *length_at, size_t *body_at)
{
    if (buf_printf(out,
                   "HTTP/1.1 200 OK\r\n"
                   "Content-Type: %s\r\n"
                   "Content-Length: ",
                   content_type) != 0)
        return -1;
    *length_at = out->len;
    if (buf_printf(out,
                   "%*s\r\n"
                   "Cache-Control: no-store\r\n"
                   "Connection: close\r\n"
                   "\r\n",
                   (int)LENGTH_FIELD, "") != 0)
        return -1;
    *body_at = out->len;
    return 0;
}

static void respond_written(buf *out, size_t length_at, size_t body_at, bool head_only)
{
    char digits[LENGTH_FIELD + 1];
    int  n = snprintf(digits, sizeof(digits), "%zu", out->len - body_at);
    memcpy(out->p + length_at, digits, (size_t)n);
    if (head_only)
        out->len = body_at; /* a HEAD says how long the page is and sends none of it */
}

int http_respond(http_conn *c, int status, const char *reason, const char *content_type,
                 const char *body, size_t body_len, bool head_only)
{
    if (!c->in_use)
        return -1; /* closed by the handler itself; a reply would leak into the slot */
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

/* Capacity a stream's buffer keeps between frames; a pod frame is a few KiB. */
static constexpr size_t SERVER_STREAM_KEEP = 64u * 1024u;

static void conn_flush(http_conn *c);

bool http_request_header(const http_request *r, const char *name, const char **out,
                         size_t *out_len)
{
    size_t      nlen = strlen(name);
    const char *p    = r->headers;
    size_t      left = r->headers_len;

    while (p && left) {
        const char *eol = memchr(p, '\n', left);
        size_t      len = eol ? (size_t)(eol - p) : left;
        size_t      l   = len;
        while (l && (p[l - 1] == '\r'))
            l--;
        if (l == 0)
            break; /* the blank line: what follows is the body, not a header */

        if (l > nlen && p[nlen] == ':' && strncasecmp(p, name, nlen) == 0) {
            const char *v = p + nlen + 1;
            size_t      vl = l - nlen - 1;
            while (vl && (*v == ' ' || *v == '\t')) {
                v++;
                vl--;
            }
            *out     = v;
            *out_len = vl;
            return true;
        }

        if (!eol)
            break;
        left -= len + 1;
        p = eol + 1;
    }
    return false;
}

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

static void handle_request(http_conn *c, bool *streaming)
{
    const http_server_config *cfg = &c->srv->cfg;
    const char               *req = c->in.p;
    size_t                    len = c->in.len;

    /* The newline ends the line, a CR before it stripped. Searching for a CR
     * instead would run past a bare-LF line into a later header. */
    const char *line_end = memchr(req, '\n', len);
    if (!line_end)
        line_end = req + len;
    if (line_end > req && line_end[-1] == '\r')
        line_end--;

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

    const char *query     = nullptr;
    size_t      query_len = 0;
    const char *q         = memchr(path_start, '?', (size_t)(path_end - path_start));
    if (q) {
        query     = q + 1;
        query_len = (size_t)(path_end - query);
        path_end  = q;
    }

    size_t path_len = (size_t)(path_end - path_start);
    /* Long enough for any route; a truncated path matches none: 404. */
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
        if (cfg->sample)
            cfg->sample(cfg->sample_ud);
        /* Rendered where it is sent from: see respond_open. */
        size_t mark = c->out.len, length_at = 0, page_at = 0;
        if (respond_open(&c->out, "text/plain; version=0.0.4; charset=utf-8", &length_at,
                         &page_at) != 0 ||
            metrics_render(&c->out) != 0) {
            c->out.len = mark; /* none of a page that stopped half way */
            (void)respond_buf(&c->out, 500, "Internal Server Error", "text/plain",
                              "render failed\n", 14, is_head);
            return;
        }
        respond_written(&c->out, length_at, page_at, is_head);
        return;
    }

    if (strcmp(path, "/healthz") == 0) {
        bool live = cfg->live ? cfg->live(cfg->live_ud) : true;
        if (live)
            (void)respond_buf(&c->out, 200, "OK", "text/plain", "ok\n", 3, is_head);
        else
            (void)respond_buf(&c->out, 503, "Service Unavailable", "text/plain",
                              "not healthy\n", 12, is_head);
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

        /* The header block, for a handler that reads one (Authorization). */
        const char *hdrs     = nullptr;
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
            /* Drop what was sent, or a slow stream keeps every byte it sent
             * until its first full drain, beyond the cap on unsent bytes. */
            if (c->streaming && c->sent > 0) {
                buf_consume(&c->out, c->sent);
                c->sent = 0;
                buf_compact(&c->out, SERVER_STREAM_KEEP);
            }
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

    /* A stream stays open: drop what was sent, give back the room of a large
     * frame (a rules document, up to a megabyte, goes to every subscriber at
     * once), and wait for the peer to hang up. */
    buf_consume(&c->out, c->sent);
    c->sent = 0;
    buf_compact(&c->out, SERVER_STREAM_KEEP);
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

    /* A subscriber sends nothing after its request; anything it does send is
     * ignored (no keep-alive, and its request buffer is freed). */
    if (c->streaming)
        return;

    if (buf_append(&c->in, tmp, (size_t)n) != 0) {
        conn_close(c);
        return;
    }
    /* The end of the headers; bare LF too, as `printf | nc` sends. */
    const char *crlf = memmem(c->in.p, c->in.len, "\r\n\r\n", 4);
    const char *lf   = memmem(c->in.p, c->in.len, "\n\n", 2);
    const char *end  = crlf && (!lf || crlf < lf) ? crlf : lf;
    if (!end && c->in.len <= HTTP_MAX_REQUEST)
        return; /* headers are not complete yet */
    if (!end || c->in.len > HTTP_MAX_REQUEST) {
        (void)respond_buf(&c->out, 431, "Request Header Fields Too Large", "text/plain",
                          "request too large\n", 18, false);
        conn_flush(c);
        return;
    }

    /* Only a complete request head pushes the idle deadline out, so a peer
     * trickling bytes cannot hold a slot for the whole request deadline. */
    c->deadline_ms = loop_now_ms(c->srv->loop) + c->srv->cfg.idle_ms;

    bool streaming = false;
    handle_request(c, &streaming);
    if (streaming) {
        /* A stream needs no request buffer; the handler borrowed it only
         * for the call. */
        buf_free(&c->in);
    }
    conn_flush(c);
}

static http_conn *oldest_silent(http_server *srv);
static http_conn *longest_unread(http_server *srv);

/* Arms the reaper unless armed: re-armed on every accept, it would never fire
 * on a busy listener. */
static void reaper_wanted(http_server *srv)
{
    if (srv->reaper_armed || !srv->reaper)
        return;
    loop_timer_set(srv->loop, srv->reaper, HTTP_REAP_MS);
    srv->reaper_armed = true;
}

/* Closes a vanished peer (a node lost power, a partition) within about a
 * minute, not after the kernel's quarter hour of retransmits: keepalive
 * probes while idle (keepalive.h), and the same limit on unacknowledged
 * writes. A stream of keepalive frames alone never fills its buffer to look
 * stalled, and would otherwise hold its slot that long. */
static void probe_the_peer(int fd)
{
    keepalive_on(fd);
    unsigned unacked_ms = (unsigned)KEEPALIVE_DEAD_S * 1000u;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &unacked_ms, sizeof(unacked_ms));
}

static void on_accept(void *ud, uint32_t events)
{
    http_server *srv = ud;
    if (events & (EPOLLERR | EPOLLHUP))
        return;

    for (;;) {
        /* Zeroed: nothing promises accept4 fills it, and ss_family is read
         * below. AF_UNSPEC leaves the peer unknown. */
        struct sockaddr_storage sa   = { 0 };
        socklen_t               slen = sizeof(sa);
        int fd = accept4(srv->listen_fd, (struct sockaddr *)&sa, &slen,
                         SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR)
                continue;
            /* Out of descriptors. The listener is level-triggered and the
             * connection stays queued, so epoll would report it at once, for
             * ever, and burn a core. Pause the listener; the reaper resumes it
             * a few seconds later. */
            if (errno == EMFILE || errno == ENFILE) {
                if (!srv->listen_paused) {
                    srv->listen_paused = true;
                    loop_mod_fd(srv->loop, srv->listen_fd, 0);
                    log_warn("server: out of file descriptors; not accepting for now (%s)",
                             strerror(errno));
                }
                reaper_wanted(srv);
                return;
            }
            if (!errno_would_block(errno))
                log_warn("server: accept failed: %s", strerror(errno));
            return;
        }

        http_conn *c = nullptr;
        for (uint32_t i = 0; i < srv->conn_cap; i++) {
            if (!srv->conns[i].in_use) {
                c = &srv->conns[i];
                break;
            }
        }
        if (!c) {
            /* Every slot is taken: close the oldest that has sent no request.
             * The listener is open to every pod, and silent connections could
             * otherwise hold every slot until the kubelet's probe fails three
             * times and restarts a healthy agent. A probe or a scrape sends
             * its request at once. */
            c = oldest_silent(srv);
            if (c) {
                log_debug("server: full; closing a connection from %s that has asked for nothing",
                          c->peer);
                metric_inc(srv->m_closed[CLOSED_SILENT]);
                conn_close(c);
            } else if ((c = longest_unread(srv))) {
                /* Else the one whose response has waited longest on a peer
                 * that is not reading it, such as a hung scraper. */
                log_debug("server: full; closing a connection from %s that is not reading its "
                          "answer",
                          c->peer);
                metric_inc(srv->m_closed[CLOSED_UNREAD]);
                conn_close(c);
            }
        }
        if (!c) {
            /* Every slot holds a request or a stream: shed the newcomer. A
             * scrape retries, and the agent's real work keeps its memory. */
            metric_inc(srv->m_closed[CLOSED_TURNED_AWAY]);
            close(fd);
            continue;
        }

        probe_the_peer(fd);
        c->srv       = srv;
        c->fd        = fd;
        c->in        = (buf)BUF_INIT;
        c->out       = (buf)BUF_INIT;
        c->sent      = 0;
        c->streaming = false;
        c->on_close  = nullptr;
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
            /* A v4 client on a dual-stack listener arrives as ::ffff:10.0.0.1;
             * strip the prefix so it compares equal to a pod IP. */
            if (strncmp(c->peer, "::ffff:", 7) == 0)
                memmove(c->peer, c->peer + 7, strlen(c->peer + 7) + 1);
        }

        if (loop_add_fd(srv->loop, fd, EPOLLIN, conn_event, c) != 0) {
            close(fd);
            c->in_use = false;
            continue;
        }
        reaper_wanted(srv);
    }
}

/* Whether the peer has sent bytes not read yet. The listener accepts all it
 * has queued before reading any, so a connection from the same burst may hold
 * a probe's whole request. A peer that hung up has none. */
static bool has_unread(int fd)
{
    char    b;
    ssize_t n = recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
    return n > 0;
}

/* The connection accepted longest ago that has not sent a whole request: not
 * being answered, not a stream, no request waiting to be read. Nullptr if
 * none. */
static http_conn *oldest_silent(http_server *srv)
{
    http_conn *oldest = nullptr;
    for (uint32_t i = 0; i < srv->conn_cap; i++) {
        http_conn *c = &srv->conns[i];
        if (!c->in_use || c->streaming || c->out.len)
            continue;
        if ((!oldest || c->hard_deadline_ms < oldest->hard_deadline_ms) && !has_unread(c->fd))
            oldest = c;
    }
    return oldest;
}

/* The non-stream connection whose peer has gone longest without reading its
 * response (by when it last took a byte). Nullptr if none. */
static http_conn *longest_unread(http_server *srv)
{
    http_conn *oldest = nullptr;
    for (uint32_t i = 0; i < srv->conn_cap; i++) {
        http_conn *c = &srv->conns[i];
        if (!c->in_use || c->streaming || !c->out.len || !c->stall_since_ms)
            continue;
        if (!oldest || c->deadline_ms < oldest->deadline_ms)
            oldest = c;
    }
    return oldest;
}

static void reap_idle(void *ud)
{
    http_server *srv = ud;
    uint64_t     now = loop_now_ms(srv->loop);
    srv->reaper_armed = false;
    for (uint32_t i = 0; i < srv->conn_cap; i++) {
        http_conn *c = &srv->conns[i];
        if (!c->in_use)
            continue;

        if (c->streaming) {
            /* No deadline applies to a stream; stall_ms does (server.h). */
            if (c->stall_since_ms && now - c->stall_since_ms >= srv->cfg.stall_ms) {
                log_debug("server: dropping a stalled stream to %s", c->peer);
                metric_inc(srv->m_closed[CLOSED_STALLED]);
                conn_close(c);
            }
            continue;
        }

        if (now >= c->deadline_ms || now >= c->hard_deadline_ms) {
            metric_inc(srv->m_closed[CLOSED_DEADLINE]);
            conn_close(c);
        }
    }

    /* Retry after a few seconds and a round of reaping; if descriptors are
     * still short, the next accept pauses the listener again. */
    if (srv->listen_paused) {
        srv->listen_paused = false;
        loop_mod_fd(srv->loop, srv->listen_fd, EPOLLIN);
        log_info("server: accepting connections again");
    }

    for (uint32_t i = 0; i < srv->conn_cap; i++) {
        if (srv->conns[i].in_use) {
            reaper_wanted(srv);
            break;
        }
    }
}

/* ---------------------------------------------------------- public API -- */

http_server *http_server_start_cfg(evloop *loop, const http_server_config *cfg)
{
    http_server *srv = calloc(1, sizeof(*srv));
    if (!srv)
        return nullptr;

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

    /* Every reason at zero from the start, so a rate begins before the first
     * close. A kubelet probe that failed while the telemetry listener was
     * shedding connections shows here. */
    metric_family *closed = metrics_definev(
        "logagent_server_connections_closed_total", METRIC_COUNTER,
        "Connections a listener ended before answering them, or turned away.",
        (const char *[]){ "listener", "reason" }, 2);
    for (unsigned i = 0; i < CLOSED_REASONS; i++) {
        const char *values[2] = { srv->cfg.name ? srv->cfg.name : "http", CLOSED_NAMES[i] };
        srv->m_closed[i]      = metrics_seriesv(closed, values, 2);
    }

    srv->conn_cap = srv->cfg.max_conns;
    srv->conns    = calloc(srv->conn_cap, sizeof(*srv->conns));
    if (!srv->conns) {
        free(srv);
        return nullptr;
    }

    srv->listen_fd = listen_socket(cfg->listen);
    if (srv->listen_fd < 0) {
        free(srv->conns);
        free(srv);
        return nullptr;
    }

    if (loop_add_fd(loop, srv->listen_fd, EPOLLIN, on_accept, srv) != 0) {
        close(srv->listen_fd);
        free(srv->conns);
        free(srv);
        return nullptr;
    }

    srv->reaper = loop_timer_new(loop, reap_idle, srv);
    if (!srv->reaper) {
        /* Without it no deadline holds, no stalled stream is dropped, and a
         * listener paused on EMFILE never resumes. */
        log_error("cannot serve %s on %s: no timer slot for the reaper",
                  cfg->what ? cfg->what : "HTTP", cfg->listen);
        http_server_stop(srv);
        return nullptr;
    }
    log_info("serving %s on %s", cfg->what ? cfg->what : "HTTP", cfg->listen);
    return srv;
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
