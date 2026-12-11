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
/* The whole of one request, however busy it looks. The idle deadline alone can
 * be pushed out for ever by a peer that sends a byte every few seconds, and the
 * listener is unauthenticated: sixteen such peers take every slot, and then
 * /metrics stops answering and the readiness probe fails with the agent itself
 * perfectly healthy.
 *
 * A streaming connection is exempt -- being held open is the entire point of
 * one -- and is bounded by the stall deadline instead. */
static constexpr int HTTP_DEFAULT_REQUEST_MS      = 30000;
static constexpr int HTTP_DEFAULT_STALL_MS        = 60000;
static constexpr unsigned HTTP_DEFAULT_STREAM_MAX = 1u << 20;
static constexpr int HTTP_REAP_MS                 = 5000;

/* Why a connection was ended before it had been answered, or turned away
 * before it was read: logagent_server_connections_closed_total{reason}. One
 * that is answered and closed, or whose peer hangs up, is not counted. */
typedef enum {
    CLOSED_SILENT,      /* made way for a newcomer: it had asked for nothing */
    CLOSED_UNREAD,      /* made way for a newcomer: its peer was not reading */
    CLOSED_TURNED_AWAY, /* a newcomer, when every slot was being served */
    CLOSED_DEADLINE,    /* its request or its answer was not done in time */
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
    /* The handler took the connection over and will answer later, from a
     * callback. Neither framed-and-closed nor streaming: there is nothing to
     * send yet, and the flush that follows every request must not read that as
     * "drained, so close". Cleared by http_respond_late. */
    bool         deferred;
    char         peer[INET6_ADDRSTRLEN];

    void (*on_close)(void *ud);
    void *on_close_ud;
};

struct http_server {
    evloop            *loop;
    int                listen_fd;
    http_server_config cfg;
    loop_timer        *reaper;
    /* The reaper runs while there is something for it to reap or put back:
     * a connection, or a listener paused for want of descriptors. */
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
        /* NUMERICHOST keeps getaddrinfo from ever touching DNS, which would
         * block the one thread the whole agent runs on. */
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
    c->deferred  = false;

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
    /* Nothing this server returns is ever worth reusing: metrics, readiness and
     * the web interface's state are all "as of now", and the page itself is
     * built into the binary, so a browser holding a copy shows the previous
     * version's interface against this version's control plane after an
     * upgrade -- with no reason to suspect it. The streaming path already says
     * this; saying it once here covers the rest.
     *
     * And nothing is to be shown inside another site's page, or read as a
     * type other than the one it says: the web interface's buttons, framed
     * invisibly under a page elsewhere while somebody has the port
     * forwarded, are clicks that save. */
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

/* The head of a 200 whose body is about to be written into `out` behind it,
 * and whose length is therefore not known yet: the digits get a field of
 * their own width, blank for now, and respond_written() fills it in. The
 * blanks that are left after the number are trailing whitespace in a field
 * value, which a reader of HTTP drops.
 *
 * For the one response that is large: the metrics page is a hundred and
 * fifty bytes a series, half a megabyte on a node of two hundred containers,
 * and rendered into a buffer of its own and then copied here it would be
 * that twice over for every scrape. */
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

/* What a subscription's output buffer keeps between frames: a pod's is a
 * few KiB. */
static constexpr size_t SERVER_STREAM_KEEP = 64u * 1024u;

static void conn_flush(http_conn *c);

void http_conn_defer(http_conn *c)
{
    if (c->in_use && !c->streaming) {
        c->deferred = true;
        /* A deferred connection exchanges nothing while it waits, so the
         * idle deadline would reap it first; the request deadline is the one
         * the contract promises it. */
        c->deadline_ms = c->hard_deadline_ms;
    }
}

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

int http_respond_late(http_conn *c, int status, const char *reason, const char *content_type,
                      const char *body, size_t body_len)
{
    if (!c->in_use || c->streaming)
        return -1;
    if (respond_buf(&c->out, status, reason, content_type, body, body_len, false) != 0)
        return -1;
    /* From here it is an ordinary framed response again, so the flush below
     * closes on drain -- which is the framing this response just declared. */
    c->deferred = false;
    /* Not streaming, so the flush closes on drain -- which is the framing this
     * response declared. */
    conn_flush(c);
    return 0;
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

typedef enum {
    CL_ABSENT, /* no body, which is what a GET looks like */
    CL_OK,
    CL_BAD, /* malformed, or given twice with any values at all */
} content_length_result;

/* Whether the header block carries a header of this name (lowercase, colon
 * included). The value is not read: the one caller refuses such requests
 * whatever it says. */
static bool has_header(const char *p, size_t len, const char *name)
{
    size_t      nlen = strlen(name);
    const char *line = memchr(p, '\n', len);
    if (!line)
        return false;
    line++;
    while ((size_t)(line - p) < len) {
        const char *eol = memchr(line, '\n', len - (size_t)(line - p));
        size_t      l   = eol ? (size_t)(eol - line) : len - (size_t)(line - p);
        while (l && line[l - 1] == '\r')
            l--;
        if (l == 0)
            break; /* the blank line: end of the headers */
        if (l > nlen && strncasecmp(line, name, nlen) == 0)
            return true;
        if (!eol)
            break;
        line = eol + 1;
    }
    return false;
}

/* Whether the request line's method is one whose handlers read a body. */
static bool method_takes_body(const char *p, size_t len)
{
    return (len >= 4 && memcmp(p, "PUT ", 4) == 0) || (len >= 5 && memcmp(p, "POST ", 5) == 0);
}

/* Reads Content-Length out of a header block.
 *
 * Malformed and repeated are refused rather than guessed at, and refusing has
 * to be distinguishable from absent: read as "no body" instead, a save of a
 * document would arrive as a save of nothing -- and nothing is a valid
 * override document that means "clear every rule". Answering 400 is the only
 * reading that cannot quietly do something drastic. */
static content_length_result content_length(const char *p, size_t len, size_t *out)
{
    static const char NAME[] = "content-length:";
    size_t            found  = 0;
    bool              have   = false;

    const char *line = memchr(p, '\n', len);
    if (!line)
        return CL_ABSENT;
    line++;

    while ((size_t)(line - p) < len) {
        const char *eol = memchr(line, '\n', len - (size_t)(line - p));
        size_t      l   = eol ? (size_t)(eol - line) : len - (size_t)(line - p);
        while (l && (line[l - 1] == '\r'))
            l--;
        if (l == 0)
            break; /* the blank line: end of the headers */

        if (l > sizeof(NAME) - 1 && strncasecmp(line, NAME, sizeof(NAME) - 1) == 0) {
            const char *v  = line + sizeof(NAME) - 1;
            size_t      vl = l - (sizeof(NAME) - 1);
            while (vl && (*v == ' ' || *v == '\t')) {
                v++;
                vl--;
            }
            if (vl == 0 || vl > 19 || have)
                return CL_BAD;
            size_t n = 0;
            for (size_t i = 0; i < vl; i++) {
                if (v[i] < '0' || v[i] > '9')
                    return CL_BAD;
                n = n * 10 + (size_t)(v[i] - '0');
            }
            found = n;
            have  = true;
        }

        if (!eol)
            break;
        line = eol + 1;
    }

    if (!have)
        return CL_ABSENT;
    *out = found;
    return CL_OK;
}

/* Builds the response for a complete request already sitting in c->in.
 * `body_at` is where the headers ended; anything past it is the body. */
static void handle_request(http_conn *c, size_t body_at, size_t body_len, bool *streaming)
{
    const http_server_config *cfg = &c->srv->cfg;
    const char               *req = c->in.p;
    size_t                    len = c->in.len;

    /* The newline ends the line; a CR before it is stripped. Looking for the
     * CR first found one in a later header of a request whose own line ended
     * bare, and read two lines as the request line. */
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
    bool   is_write   = cfg->max_body_bytes &&
                      ((method_len == 3 && memcmp(req, "PUT", 3) == 0) ||
                       (method_len == 4 && memcmp(req, "POST", 4) == 0) ||
                       (method_len == 6 && memcmp(req, "DELETE", 6) == 0));

    char method[8];
    size_t mlen = method_len < sizeof(method) ? method_len : sizeof(method) - 1;
    memcpy(method, req, mlen);
    method[mlen] = '\0';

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
    /* Long enough for any path this serves. A truncated one simply will not
     * match a route and gets a 404, which is the right answer for it. */
    char path[256];
    if (path_len >= sizeof(path))
        path_len = sizeof(path) - 1;
    memcpy(path, path_start, path_len);
    path[path_len] = '\0';

    if (!is_get && !is_head && !is_write) {
        (void)respond_buf(&c->out, 405, "Method Not Allowed", "text/plain", "method not allowed\n",
                          19, false);
        return;
    }

    /* The built-ins below answer GET and HEAD and nothing else. A PUT to
     * /metrics reaching the route table would be a 404, which reads as "no
     * such page" when the truth is "not that way". */
    if (is_write && (strcmp(path, "/metrics") == 0 || strcmp(path, "/healthz") == 0 ||
                     strcmp(path, "/readyz") == 0)) {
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

        /* The header block, for a handler that needs one -- an Authorization
         * line, in practice. Borrowed, unterminated, gone when we return. */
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
            .method      = method,
            .body        = body_len ? c->in.p + body_at : "",
            .body_len    = body_len,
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
            /* What went out is gone. A subscription that drains slowly
             * would otherwise keep every byte it ever sent until the first
             * full drain, on top of the cap on what it still owes. */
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

    if (c->deferred)
        return; /* the answer has not been decided yet */

    if (!c->streaming) {
        conn_close(c); /* Connection: close */
        return;
    }

    /* A streaming connection is only just getting started. Drop what has been
     * sent so the buffer does not grow for the life of the subscription, and
     * go back to waiting for the peer to hang up. Nor does it keep the room
     * the largest frame took: a rules document is up to a megabyte, and it
     * goes to every subscriber at once. */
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

    /* A subscriber says nothing after its request, and neither does a client
     * waiting for a deferred answer. Anything either does say is ignored
     * rather than parsed as a second request -- there is no keep-alive here
     * and never was, and both have had their request buffer released. */
    if (c->streaming || c->deferred)
        return;

    if (buf_append(&c->in, tmp, (size_t)n) != 0) {
        conn_close(c);
        return;
    }
    /* Where the headers end, and therefore where a body would start. The
     * bare-LF form is tolerated because things like `printf | nc` produce it
     * and a diagnostic that only works from a real client is half a
     * diagnostic. */
    size_t      body_at = 0;
    const char *crlf    = memmem(c->in.p, c->in.len, "\r\n\r\n", 4);
    const char *lf      = memmem(c->in.p, c->in.len, "\n\n", 2);
    /* Whichever comes first: a bare-LF head whose body happens to contain
     * CRLFCRLF ends at its own blank line, not inside the body. */
    const char *end = crlf && (!lf || crlf < lf) ? crlf : lf;
    if (end) {
        body_at = (size_t)(end - c->in.p) + (end == crlf ? 4 : 2);
    } else if (c->in.len <= HTTP_MAX_REQUEST) {
        return; /* headers are not complete yet */
    }

    /* The headers have a cap of their own, whether or not the blank line
     * has arrived. Measured against the whole request budget instead, a
     * listener that takes bodies would let a peer that never sends the blank
     * line hold the body's worth of header bytes per connection. */
    if (!end || body_at > HTTP_MAX_REQUEST ||
        c->in.len > HTTP_MAX_REQUEST + c->srv->cfg.max_body_bytes) {
        (void)respond_buf(&c->out, 431, "Request Header Fields Too Large", "text/plain",
                          "request too large\n", 18, false);
        conn_flush(c);
        return;
    }

    /* A complete request head is what counts as progress, and only that
     * pushes the idle deadline out -- a body arriving in pieces keeps
     * refreshing it here, because the head is still in the buffer on every
     * later read. Bytes alone are not progress: a peer that dribbles one at a
     * time and never sends the blank line would otherwise hold a connection
     * slot for the whole request budget without ever asking for anything, and
     * the slot table is shared with every real client. */
    c->deadline_ms = loop_now_ms(c->srv->loop) + c->srv->cfg.idle_ms;

    /* A declared body has to be here in full before the handler runs: a
     * handler that saw half a document would parse half a document. */
    size_t body_len = 0;
    if (c->srv->cfg.max_body_bytes) {
        /* Nothing here decodes chunked transfer, and reading such a request
         * as body-less would quietly act on an empty document. */
        if (has_header(c->in.p, body_at, "transfer-encoding:")) {
            (void)respond_buf(&c->out, 400, "Bad Request", "text/plain",
                              "chunked bodies are not supported; send a Content-Length\n", 56,
                              false);
            conn_flush(c);
            return;
        }
        size_t                want = 0;
        content_length_result cl   = content_length(c->in.p, body_at, &want);
        if (cl == CL_ABSENT && method_takes_body(c->in.p, body_at)) {
            /* An empty body is a *valid* document -- it means "clear every
             * rule" -- so a body-carrying method that declared no length is
             * refused rather than read as having saved nothing. */
            (void)respond_buf(&c->out, 411, "Length Required", "text/plain",
                              "a body-carrying method needs a Content-Length\n", 46, false);
            conn_flush(c);
            return;
        }
        if (cl == CL_BAD) {
            (void)respond_buf(&c->out, 400, "Bad Request", "text/plain",
                              "bad Content-Length\n", 19, false);
            conn_flush(c);
            return;
        }
        if (cl == CL_OK) {
            if (want > c->srv->cfg.max_body_bytes) {
                (void)respond_buf(&c->out, 413, "Content Too Large", "text/plain",
                                  "request body too large\n", 23, false);
                conn_flush(c);
                return;
            }
            if (c->in.len - body_at < want)
                return; /* more to come */
            body_len = want;
        }
    }

    bool streaming = false;
    handle_request(c, body_at, body_len, &streaming);
    if (streaming) {
        /* The request buffer is dead weight for the life of a subscription,
         * and the handler borrowed from it only for the length of the call. */
        buf_free(&c->in);
    }
    conn_flush(c);
}

static http_conn *oldest_silent(http_server *srv);
static http_conn *longest_unread(http_server *srv);

/* Arms the reaper unless it already is: set again on every accept, it would
 * never come round on a listener that is asked often enough. */
static void reaper_wanted(http_server *srv)
{
    if (srv->reaper_armed || !srv->reaper)
        return;
    loop_timer_set(srv->loop, srv->reaper, HTTP_REAP_MS);
    srv->reaper_armed = true;
}

/* A peer that goes without a word -- a node that loses power, a partition
 * -- is found out and its connection closed within about a minute, not
 * when the kernel gives up retransmitting a quarter of an hour later. Quiet,
 * the connection is probed as a client's is (keepalive.h); written to, what is
 * sent on it may go unacknowledged for as long as the probes would take,
 * and no longer. A subscription that carries only keepalive frames never
 * fills its buffer to look stuck, and would hold its slot all that time. */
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
            /* Every slot is taken. The one that has waited longest without
             * having asked for anything makes way: the listener is open to
             * every pod, and a peer that opens connections and says nothing
             * would otherwise hold all of them for the ten seconds each is
             * allowed, again and again -- and the kubelet's probe is one more
             * connection that finds no slot, three times, and has a healthy
             * agent restarted. A probe, or a scrape, asks at once; whoever
             * has not is who is turned out. */
            c = oldest_silent(srv);
            if (c) {
                log_debug("server: full; closing a connection from %s that has asked for nothing",
                          c->peer);
                metric_inc(srv->m_closed[CLOSED_SILENT]);
                conn_close(c);
            } else if ((c = longest_unread(srv))) {
                /* And failing that, the one whose answer has waited longest
                 * on a peer that does not read it: a scraper that hangs, or
                 * a peer that asks for /metrics and never reads, to hold
                 * the slot until the idle deadline and then come back. */
                log_debug("server: full; closing a connection from %s that is not reading its "
                          "answer",
                          c->peer);
                metric_inc(srv->m_closed[CLOSED_UNREAD]);
                conn_close(c);
            }
        }
        if (!c) {
            /* All of them are being answered or held as streams. Shedding is
             * the right answer then: a scrape that cannot get a slot retries,
             * and the agent's real work keeps its memory. */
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
            /* A v4 client on a dual-stack listener arrives as ::ffff:10.0.0.1.
             * Pod IPs are written the other way, so strip the prefix rather
             * than make every comparison know about it. */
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

/* Whether the peer has sent bytes that have not been read yet. The listener
 * takes everything queued on it before any of it is read, so a connection
 * from the same pass as a burst behind it has had no turn yet -- and a
 * probe's whole request may be waiting in it. A peer that has hung up has
 * nothing to say. */
static bool has_unread(int fd)
{
    char    b;
    ssize_t n = recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
    return n > 0;
}

/* The connection that was accepted longest ago and has not yet sent a whole
 * request: not one being answered, not one a handler has taken over, not a
 * stream, and not one whose request is waiting to be read. Nullptr when
 * there is none. */
static http_conn *oldest_silent(http_server *srv)
{
    http_conn *oldest = nullptr;
    for (uint32_t i = 0; i < srv->conn_cap; i++) {
        http_conn *c = &srv->conns[i];
        if (!c->in_use || c->streaming || c->deferred || c->out.len)
            continue;
        if ((!oldest || c->hard_deadline_ms < oldest->hard_deadline_ms) && !has_unread(c->fd))
            oldest = c;
    }
    return oldest;
}

/* The connection whose answer has waited longest on a peer that is not
 * reading it -- by when it last took a byte -- and is not a stream or one a
 * handler has taken over. Nullptr when there is none. */
static http_conn *longest_unread(http_server *srv)
{
    http_conn *oldest = nullptr;
    for (uint32_t i = 0; i < srv->conn_cap; i++) {
        http_conn *c = &srv->conns[i];
        if (!c->in_use || c->streaming || c->deferred || !c->out.len || !c->stall_since_ms)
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
            /* Neither deadline applies: being held open is the point, and a
             * healthy subscriber never sends anything, so the read side is
             * always idle. What is bounded is how long its output may sit
             * undrained -- that catches a peer that has stopped reading, and
             * it is what stops the buffer growing. */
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

    /* Whatever exhausted the descriptor table has had a few seconds and a
     * round of reaping to resolve itself. Try again; if it has not, the next
     * accept pauses the listener once more. */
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

    /* Every reason from the start, at zero, so that a rate over one begins
     * before the first connection it counts. The kubelet's probes come
     * through the telemetry listener: a probe that failed while it was
     * turning connections away or making way for them shows here. */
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
        /* Without it no deadline is enforced, no stalled stream is dropped,
         * and a listener paused on EMFILE never resumes: not a server. */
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
