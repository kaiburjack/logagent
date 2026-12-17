#include "http.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "log.h"
#include "util.h"

static constexpr unsigned HTTP_MAX_HEAD_BYTES   = 64u * 1024u;
static constexpr unsigned HTTP_DEFAULT_MAX_RESP = 256u * 1024u;
static constexpr unsigned HTTP_DEFAULT_TIMEOUT  = 30000u;
static constexpr unsigned HTTP_READ_CHUNK       = 8192u;

/* What the per-request buffers keep between exchanges. They grow to the
 * largest response and are only reset, so without this a pod list (megabytes
 * on a busy node, once per resync) would stay allocated for the process's
 * life. Big enough that ordinary traffic never reallocates. */
static constexpr unsigned HTTP_KEEP_BYTES = 64u * 1024u;

typedef enum {
    HP_IDLE = 0,
    HP_CONNECTING,
    HP_SENDING,
    HP_RECEIVING,
} http_phase;

typedef enum {
    BODY_NONE = 0,   /* 204, 304, 1xx */
    BODY_LENGTH,     /* Content-Length */
    BODY_CHUNKED,    /* Transfer-Encoding: chunked */
    BODY_UNTIL_CLOSE /* neither, so the connection end delimits it */
} body_framing;

struct http_client {
    evloop *loop;
    conn   *c;

    char     host[256];
    uint16_t port;
    uint32_t request_timeout_ms;
    size_t   max_response_bytes;
    /* answered: the response's head was read whole, or the status line of
     * one too long to read. too_long: its body is past the limit. */
    bool     answered;
    bool     too_long;

    http_phase phase;

    /* Request. head is ours; body is borrowed from the caller. */
    buf         head;
    const char *body;
    size_t      body_len;
    size_t      sent;

    /* Response. */
    buf          in;
    size_t       head_end;
    size_t       scan_pos; /* how far the head scan has looked */
    int          status;
    body_framing framing;
    size_t       content_length;
    size_t       streamed; /* body bytes handed to on_chunk so far */
    bool         close_after;
    uint64_t     retry_after_ms;
    char         location[256];
    /* The server's Keep-Alive idle timeout in ms; UINT32_MAX when unsaid. */
    uint32_t     server_idle_ms;
    buf          out_body;
    size_t       chunk_pos;

    uint64_t      deadline_ms;
    bool          late_look; /* the deadline was put off once (conn_has_news) */
    http_done_fn  done;
    http_chunk_fn on_chunk; /* set for a streaming request; see http.h */
    void         *ud;
    char         err[192];
    net_failure  err_why; /* of what a parser said in err */
    /* Sent on a kept connection and not yet resent: see resend_fresh(). */
    bool          reused;

    /* Closes a kept connection unused for idle_timeout_ms, or sooner if the
     * server keeps them for less: the client always closes first (see
     * CONN_IDLE_TIMEOUT_MS). Armed when a request leaves the connection kept,
     * disarmed by the next request or a disconnect. Absent with no loop. */
    loop_timer *idle_timer;
    uint32_t    idle_timeout_ms;

    /* Bumped by every request. A completion callback may start the next
     * request while the old one's frames are still unwinding; they compare
     * this with the value they captured and stop if it changed. */
    uint32_t seq;
};

static void try_send(http_client *hc);
static void try_recv(http_client *hc);

/* ------------------------------------------------------------ completion -- */

static void reset_request(http_client *hc)
{
    hc->phase    = HP_IDLE;
    hc->done     = nullptr;
    hc->ud       = nullptr;
    hc->on_chunk = nullptr;
    hc->body     = nullptr;
    hc->body_len = 0;
    hc->sent     = 0;
    if (hc->c)
        conn_want_write(hc->c, false);
}

/* Set for the client's own limit, or short of the server's if that is sooner:
 * by a tenth or a second, whichever is more (the server's clock started first
 * and the loop may run late), or by half when the server keeps connections
 * under two seconds. A server that keeps none gets them closed at once. */
static void idle_arm(http_client *hc)
{
    if (!hc->idle_timer || conn_state_of(hc->c) != CONN_READY)
        return;

    uint32_t ms = hc->idle_timeout_ms;
    if (hc->server_idle_ms != UINT32_MAX) {
        uint32_t said   = hc->server_idle_ms;
        uint32_t margin = said / 10 > 1000 ? said / 10 : 1000;
        uint32_t before = said >= 2000 ? said - margin : said / 2;
        if (before < ms)
            ms = before;
    }
    if (ms == 0) {
        http_disconnect(hc);
        return;
    }
    loop_timer_set(hc->loop, hc->idle_timer, ms);
}

static void on_idle(void *ud)
{
    http_client *hc = ud;
    if (hc->phase != HP_IDLE || conn_state_of(hc->c) != CONN_READY)
        return;
    log_debug("http: closing the connection to %s, unused since its last request", hc->host);
    conn_close_notify(hc->c);
    http_disconnect(hc);
}

static void finish(http_client *hc, const http_response *r)
{
    http_done_fn done = hc->done;
    void        *ud   = hc->ud;

    /* A response before the request was all sent (a 413 or 429 off the
     * headers) leaves half a request on the connection and a pending write
     * in the transport: reused, it would fail the next request. */
    if (hc->sent < hc->head.len + hc->body_len)
        hc->close_after = true;
    /* Also close one that has carried enough to need new keys (conn_worn). */
    if (conn_worn(hc->c))
        hc->close_after = true;

    reset_request(hc);
    if (hc->close_after)
        http_disconnect(hc);
    else
        idle_arm(hc);

    /* Last: it may start the next request. */
    if (done)
        done(ud, r);
}

static void finish_error(http_client *hc, net_failure why, const char *what)
{
    if (what != hc->err) /* callers pass hc->err itself for parse failures */
        str_copy(hc->err, sizeof(hc->err), what);
    log_debug("http: %s://%s request failed: %s", conn_is_tls(hc->c) ? "https" : "http", hc->host,
              hc->err);

    /* Never reuse a failed connection: how much the server saw is unknown. */
    hc->close_after = true;

    /* A response whose head was read is still a response, whatever became of
     * the rest (http_response.unread). Not a stream's: its reader has that. */
    bool          unread = hc->answered && !hc->on_chunk;
    http_response r      = { .ok       = false,
                             .error    = hc->err,
                             .failure  = why,
                             .status   = unread ? hc->status : 0,
                             .unread   = unread,
                             .too_long = unread && hc->too_long };
    finish(hc, &r);
}

/* The connection failed, and says where. */
static void finish_conn_error(http_client *hc)
{
    net_failure why = conn_failure(hc->c);
    finish_error(hc, why != NET_FAIL_NONE ? why : NET_FAIL_CONNECTION, conn_error(hc->c));
}

/* For a request sent on a kept connection that closed before any response:
 * the server's idle timeout closed it as the request crossed. That is not a
 * destination failure, so the request goes once more, at once, on a new
 * connection, as HTTP clients do; the caller's retry would resend it anyway.
 * True when resent; false means the request has failed. */
static bool resend_fresh(http_client *hc)
{
    if (!hc->reused || hc->in.len > 0 || hc->answered)
        return false;
    hc->reused = false;
    log_debug("http: %s let a kept connection go as a request went out on it; sending it again "
              "on a new one",
              hc->host);
    conn_close(hc->c);
    hc->sent        = 0;
    hc->phase       = HP_CONNECTING;
    hc->deadline_ms = now_mono_ms() + hc->request_timeout_ms;
    hc->late_look   = false;
    if (conn_open(hc->c) != 0)
        finish_conn_error(hc);
    return true;
}

static void finish_ok(http_client *hc)
{
    http_response r = {
        .ok             = true,
        .status         = hc->status,
        .body           = hc->out_body.len ? hc->out_body.p : "",
        .body_len       = hc->out_body.len,
        .retry_after_ms = hc->retry_after_ms,
        .location       = hc->location[0] ? hc->location : nullptr,
    };
    finish(hc, &r);
}

const http_response *http_response_heard(const http_response *r, http_response *out, char *text,
                                         size_t cap)
{
    if (r->ok || !r->unread)
        return r;
    snprintf(text, cap, "an answer not read in full (%s)", r->error ? r->error : "unread");
    *out          = *r;
    out->ok       = true;
    out->error    = nullptr;
    out->body     = text;
    out->body_len = strlen(text);
    return out;
}

const char *http_response_reason(const http_response *r, char *out, size_t cap)
{
    if (!r->ok && !r->unread)
        return r->error ? r->error : "no response";
    if (!r->ok) {
        snprintf(out, cap, "HTTP %d and an answer not read in full (%s)", r->status,
                 r->error ? r->error : "unread");
        return out;
    }
    if (r->status >= 300 && r->status < 400) {
        snprintf(out, cap, "HTTP %d, a redirect to %s; the url in the configuration should name "
                 "where this server sends it",
                 r->status, r->location ? r->location : "somewhere it did not say");
        return out;
    }
    /* And the body's first line: it tells an outage ("HTTP 500") from a push
     * never taken ("HTTP 500: normalization for label name ..."). */
    int n = snprintf(out, cap, "HTTP %d", r->status);
    if (n > 0 && (size_t)n + 4 < cap && r->body && r->body_len) {
        size_t at   = (size_t)n;
        size_t room = cap - at - 1 < 162 ? cap - at - 1 : 162;
        size_t put  = 0;
        out[at++]   = ':';
        out[at++]   = ' ';
        for (size_t i = 0; i < r->body_len && put + 2 < room; i++) {
            unsigned char c = (unsigned char)r->body[i];
            if (c == '\n' || c == '\r')
                break;
            out[at + put++] = c < 0x20 || c == 0x7f ? ' ' : (char)c;
        }
        if (put == 0)
            at -= 2;
        out[at + put] = '\0';
    }
    return out;
}

/* --------------------------------------------------------------- sending -- */

static void try_send(http_client *hc)
{
    size_t total = hc->head.len + hc->body_len;

    while (hc->sent < total) {
        const void *p;
        size_t      n;
        if (hc->sent < hc->head.len) {
            p = hc->head.p + hc->sent;
            n = hc->head.len - hc->sent;
        } else {
            size_t off = hc->sent - hc->head.len;
            p          = hc->body + off;
            n          = hc->body_len - off;
        }

        ssize_t w = conn_write(hc->c, p, n);
        if (w == CONN_AGAIN) {
            /* The retry passes the same arguments, as conn requires. */
            conn_want_write(hc->c, true);
            return;
        }
        if (w < 0) {
            if (hc->in.len) {
                /* The peer responded (an early 413, say), then refused the
                 * rest of the upload: its response beats our write error. */
                hc->phase = HP_RECEIVING;
                try_recv(hc);
                return;
            }
            if (!resend_fresh(hc))
                finish_conn_error(hc);
            return;
        }
        hc->sent += (size_t)w;
        /* The deadline counts from the last byte the server took: a large
         * batch on a slow link goes on while it moves, but a server that
         * stops reading, or is slow to respond, still fails it. From the
         * start, it would cap the batch size, which nothing shrinks to fit. */
        hc->deadline_ms = now_mono_ms() + hc->request_timeout_ms;
        hc->late_look   = false;
    }

    conn_want_write(hc->c, false);
    hc->phase = HP_RECEIVING;
}

/* -------------------------------------------------------------- receiving -- */

static bool header_is(const char *line, size_t len, const char *name, const char **value,
                      size_t *value_len)
{
    size_t nlen = strlen(name);
    if (len < nlen + 1 || strncasecmp(line, name, nlen) != 0 || line[nlen] != ':')
        return false;

    const char *v   = line + nlen + 1;
    const char *end = line + len;
    while (v < end && (*v == ' ' || *v == '\t'))
        v++;
    while (end > v && (end[-1] == ' ' || end[-1] == '\t'))
        end--;
    *value     = v;
    *value_len = (size_t)(end - v);
    return true;
}

static bool contains_token(const char *v, size_t len, const char *token)
{
    size_t tlen = strlen(token);
    for (size_t i = 0; i + tlen <= len; i++)
        if (strncasecmp(v + i, token, tlen) == 0)
            return true;
    return false;
}

static bool parse_u64(const char *s, size_t len, uint64_t *out)
{
    if (len == 0)
        return false;
    uint64_t v = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        if (v > (UINT64_MAX - (uint64_t)(s[i] - '0')) / 10)
            return false;
        v = v * 10 + (uint64_t)(s[i] - '0');
    }
    *out = v;
    return true;
}

/* For a head too long to read whole: if its first line is a final status
 * line, takes the status and marks the response unread. */
static void head_status(http_client *hc)
{
    const char *p      = hc->in.p;
    uint64_t    status = 0;
    if (hc->in.len >= 12 && strncmp(p, "HTTP/1.", 7) == 0 && p[8] == ' ' &&
        parse_u64(p + 9, 3, &status) && status >= 200) {
        hc->status   = (int)status;
        hc->answered = true;
    }
}

/* The timeout parameter of a Keep-Alive header ("timeout=5, max=100"), in
 * seconds: how long the server keeps an idle connection open. */
static bool keep_alive_timeout(const char *v, size_t len, uint64_t *secs)
{
    for (size_t i = 0; i + 8 < len; i++) {
        bool starts = i == 0 || v[i - 1] == ',' || v[i - 1] == ' ' || v[i - 1] == '\t';
        if (!starts || strncasecmp(v + i, "timeout=", 8) != 0)
            continue;
        const char *d = v + i + 8;
        size_t      n = 0;
        while (i + 8 + n < len && d[n] >= '0' && d[n] <= '9')
            n++;
        return n > 0 && n <= 10 && parse_u64(d, n, secs);
    }
    return false;
}

/* Returns false on a malformed head. */
static bool parse_head(http_client *hc)
{
    const char *p   = hc->in.p;
    size_t      end = hc->head_end;

    /* HTTP/1.x SP status SP reason */
    if (end < 12 || strncmp(p, "HTTP/1.", 7) != 0) {
        str_copy(hc->err, sizeof(hc->err), "not an HTTP response");
        return false;
    }
    hc->close_after = (p[7] == '0'); /* HTTP/1.0 closes unless it says otherwise */

    uint64_t status = 0;
    if (p[8] != ' ' || !parse_u64(p + 9, 3, &status)) {
        str_copy(hc->err, sizeof(hc->err), "malformed status line");
        return false;
    }
    hc->status         = (int)status;
    hc->framing        = BODY_UNTIL_CLOSE;
    hc->content_length = 0;
    hc->server_idle_ms = UINT32_MAX;

    bool   have_length = false;
    size_t i           = 0;
    while (i < end && p[i] != '\n')
        i++;
    i++; /* past the status line */

    while (i < end) {
        size_t line_end = i;
        while (line_end < end && p[line_end] != '\r' && p[line_end] != '\n')
            line_end++;
        size_t len = line_end - i;
        if (len == 0)
            break; /* the blank line */

        const char *v;
        size_t      vlen;
        uint64_t    num;

        if (header_is(p + i, len, "content-length", &v, &vlen)) {
            /* A bad or conflicting length is a framing error, not a guess:
             * reading to the close would wait out the deadline, and the wrong
             * length would take part of the next response as this body. */
            if (!parse_u64(v, vlen, &num) || (have_length && (size_t)num != hc->content_length)) {
                str_copy(hc->err, sizeof(hc->err), "malformed Content-Length");
                return false;
            }
            hc->content_length = (size_t)num;
            have_length        = true;
        } else if (header_is(p + i, len, "transfer-encoding", &v, &vlen)) {
            if (contains_token(v, vlen, "chunked"))
                hc->framing = BODY_CHUNKED;
        } else if (header_is(p + i, len, "connection", &v, &vlen)) {
            if (contains_token(v, vlen, "close"))
                hc->close_after = true;
            else if (contains_token(v, vlen, "keep-alive"))
                hc->close_after = false;
        } else if (header_is(p + i, len, "keep-alive", &v, &vlen)) {
            if (keep_alive_timeout(v, vlen, &num))
                hc->server_idle_ms = num > 3600 ? 3600u * 1000u : (uint32_t)num * 1000u;
        } else if (header_is(p + i, len, "retry-after", &v, &vlen)) {
            /* Seconds only; an HTTP-date falls back to our backoff. */
            if (parse_u64(v, vlen, &num) && num <= 3600)
                hc->retry_after_ms = num * 1000;
        } else if (header_is(p + i, len, "location", &v, &vlen)) {
            /* Cut, not refused: it is for a log line. Control bytes become
             * spaces, as in the OTLP reader's copy of a receiver's message. */
            size_t n = vlen < sizeof(hc->location) - 1 ? vlen : sizeof(hc->location) - 1;
            for (size_t k = 0; k < n; k++) {
                unsigned char c = (unsigned char)v[k];
                hc->location[k] = (c < 0x20 || c == 0x7f) ? ' ' : (char)c;
            }
            hc->location[n] = '\0';
        }

        i = line_end;
        while (i < end && (p[i] == '\r' || p[i] == '\n'))
            i++;
    }

    if (hc->status == 204 || hc->status == 304)
        hc->framing = BODY_NONE;
    else if (hc->framing != BODY_CHUNKED && have_length)
        hc->framing = BODY_LENGTH;

    if (hc->framing == BODY_UNTIL_CLOSE)
        hc->close_after = true;

    if (hc->framing == BODY_LENGTH && hc->content_length > hc->max_response_bytes) {
        snprintf(hc->err, sizeof(hc->err), "response body of %zu bytes exceeds the %zu-byte limit",
                 hc->content_length, hc->max_response_bytes);
        hc->answered = true;
        hc->too_long = true;
        return false;
    }

    hc->chunk_pos = hc->head_end;
    return true;
}

/* Decodes as much of the chunked body as has arrived. Sets *complete when the
 * terminating zero-length chunk and its trailers have been seen. */
static bool decode_chunked(http_client *hc, bool *complete)
{
    const char *p = hc->in.p;
    size_t      n = hc->in.len;

    for (;;) {
        /* size line */
        size_t nl = hc->chunk_pos;
        while (nl < n && p[nl] != '\n')
            nl++;
        if (nl >= n)
            return true; /* need more */

        uint64_t size = 0;
        size_t   i    = hc->chunk_pos;
        bool     any  = false;
        for (; i < nl; i++) {
            int d;
            if (p[i] >= '0' && p[i] <= '9')
                d = p[i] - '0';
            else if (p[i] >= 'a' && p[i] <= 'f')
                d = p[i] - 'a' + 10;
            else if (p[i] >= 'A' && p[i] <= 'F')
                d = p[i] - 'A' + 10;
            else
                break;
            if (size > (UINT64_MAX >> 4))
                return false;
            size = (size << 4) | (uint64_t)d;
            any  = true;
        }
        if (!any) {
            str_copy(hc->err, sizeof(hc->err), "malformed chunk size");
            return false;
        }

        size_t data = nl + 1;
        if (size == 0) {
            /* Trailers, then a blank line. */
            size_t j = data;
            for (;;) {
                size_t e = j;
                while (e < n && p[e] != '\n')
                    e++;
                if (e >= n)
                    return true; /* need more */
                size_t len = e - j;
                if (len && p[e - 1] == '\r')
                    len--;
                j = e + 1;
                if (len == 0) {
                    hc->chunk_pos = j;
                    *complete     = true;
                    return true;
                }
            }
        }

        /* Checked before any arithmetic: a size near 2^64 would wrap the sum.
         * The cap counts what the client holds: all of a whole body, only
         * the chunk itself of a streamed one, whose earlier chunks go to the
         * reader first. Else the result would depend on how reads split. */
        size_t held = hc->on_chunk ? 0 : hc->out_body.len;
        if (held > hc->max_response_bytes || size > hc->max_response_bytes - held) {
            str_copy(hc->err, sizeof(hc->err), "response body too large");
            hc->too_long = true;
            return false;
        }
        if (data + size + 2 > n)
            return true; /* need more */
        if (buf_append(&hc->out_body, p + data, (size_t)size) != 0) {
            str_copy(hc->err, sizeof(hc->err), "out of memory");
            hc->err_why = NET_FAIL_LOCAL;
            return false;
        }
        hc->chunk_pos = data + (size_t)size + 2;
    }
}

/* Hands the body received so far to a streaming caller and forgets it, so
 * that a response with no end does not grow a buffer with no bound. */
static bool drain_to_caller(http_client *hc)
{
    size_t have = hc->in.len - hc->head_end;

    /* Only what the framing says is body: bytes after a whole body, or after
     * a 204's head, are not part of this response. */
    if (hc->framing == BODY_NONE) {
        have = 0;
    } else if (hc->framing == BODY_LENGTH) {
        size_t left = hc->streamed < hc->content_length ? hc->content_length - hc->streamed : 0;
        if (have > left)
            have = left;
    }
    if (have == 0)
        return true;

    /* The callback may start another request, so the length is trimmed
     * before it. The capacity only after, as the bytes handed over are still
     * in it, and only if the request is the same: a new one owns hc->in. */
    uint32_t seq = hc->seq;
    hc->in.len   = hc->head_end;
    hc->streamed += have;
    if (!hc->on_chunk(hc->ud, hc->in.p + hc->head_end, have))
        return false;
    if (hc->seq == seq && hc->phase == HP_RECEIVING)
        buf_compact(&hc->in, HTTP_KEEP_BYTES);
    return true;
}

/* Decides whether the response is complete, and completes it if so. */
static void try_complete(http_client *hc, bool at_eof)
{
    size_t have = hc->in.len - hc->head_end;

    if (hc->on_chunk) {
        /* Chunked framing is decoded first so the reader gets the payload,
         * not the chunk headers. */
        if (hc->framing == BODY_CHUNKED) {
            bool complete = false;
            if (!decode_chunked(hc, &complete)) {
                finish_error(hc, hc->err_why, hc->err[0] ? hc->err : "malformed chunked body");
                return;
            }
            /* decode_chunked appends to out_body; hand that over instead. */
            uint32_t seq = hc->seq;
            if (hc->out_body.len && !hc->on_chunk(hc->ud, hc->out_body.p, hc->out_body.len)) {
                finish_error(hc, NET_FAIL_LOCAL, "the response was abandoned by its reader");
                return;
            }
            /* The reader may abandon the request inside the callback (a watch
             * ERROR event does); then nothing below applies. */
            if (hc->seq != seq || hc->phase != HP_RECEIVING)
                return;
            buf_reset(&hc->out_body);

            /* Drop what was decoded and handed over, or a watch's hc->in would
             * keep every byte the apiserver sent. What stays is the tail of a
             * chunk not yet complete. */
            if (hc->chunk_pos > hc->head_end) {
                size_t keep = hc->in.len - hc->chunk_pos;
                memmove(hc->in.p + hc->head_end, hc->in.p + hc->chunk_pos, keep);
                hc->in.len    = hc->head_end + keep;
                hc->chunk_pos = hc->head_end;
            }

            /* And give back capacity. http_tick()'s idle trim never reaches a
             * stream: a watch never goes idle, and the list before it starts
             * the watch from its own callback. Otherwise both buffers would
             * keep the largest list page (about a megabyte on the control
             * plane) for the life of the process. */
            buf_compact(&hc->in, HTTP_KEEP_BYTES);
            buf_shrink(&hc->out_body, HTTP_KEEP_BYTES);

            if (complete)
                finish_ok(hc);
            else if (at_eof)
                finish_error(hc, NET_FAIL_CONNECTION, "connection closed inside a chunked body");
            return;
        }

        uint32_t seq = hc->seq;
        if (!drain_to_caller(hc)) {
            finish_error(hc, NET_FAIL_LOCAL, "the response was abandoned by its reader");
            return;
        }
        if (hc->seq != seq || hc->phase != HP_RECEIVING)
            return;
        /* A framed body is complete when the framing says so. A refused watch
         * (401, 403) comes with a Content-Length on a keep-alive connection;
         * waiting for the close would report it as a timeout minutes later. */
        if (hc->framing == BODY_NONE ||
            (hc->framing == BODY_LENGTH && hc->streamed >= hc->content_length)) {
            finish_ok(hc);
            return;
        }
        /* A close ends a body of undeclared length; short of a declared
         * length, it is a lost connection. */
        if (at_eof) {
            if (hc->framing == BODY_LENGTH)
                finish_error(hc, NET_FAIL_CONNECTION,
                             "connection closed before the response body was complete");
            else
                finish_ok(hc);
        }
        return;
    }

    switch (hc->framing) {
    case BODY_NONE:
        finish_ok(hc);
        return;

    case BODY_LENGTH:
        if (have < hc->content_length) {
            if (at_eof)
                finish_error(hc, NET_FAIL_CONNECTION,
                             "connection closed before the response body was complete");
            return;
        }
        if (buf_append(&hc->out_body, hc->in.p + hc->head_end, hc->content_length) != 0) {
            finish_error(hc, NET_FAIL_LOCAL, "out of memory");
            return;
        }
        finish_ok(hc);
        return;

    case BODY_CHUNKED: {
        bool complete = false;
        if (!decode_chunked(hc, &complete)) {
            finish_error(hc, hc->err_why, hc->err[0] ? hc->err : "malformed chunked body");
            return;
        }
        if (complete)
            finish_ok(hc);
        else if (at_eof)
            finish_error(hc, NET_FAIL_CONNECTION, "connection closed inside a chunked body");
        return;
    }

    case BODY_UNTIL_CLOSE:
        if (!at_eof)
            return;
        if (buf_append(&hc->out_body, hc->in.p + hc->head_end, have) != 0) {
            finish_error(hc, NET_FAIL_LOCAL, "out of memory");
            return;
        }
        finish_ok(hc);
        return;
    }
}

/* Parses what is already buffered: finds the head, skips interim (1xx)
 * responses, lets try_complete finish a whole response, and holds an
 * incomplete body to the cap. Returns false when the request finished,
 * failed or was replaced; the caller must stop. Buffered bytes come first:
 * they may have arrived during the send, or follow a skipped interim
 * response, and no read event will announce them. */
static bool process_buffered(http_client *hc, uint32_t seq)
{
    for (;;) {
        if (!hc->head_end) {
            /* Find the blank line, from a little before where the last scan
             * stopped so a terminator split across reads is found. */
            size_t from = hc->scan_pos > 3 ? hc->scan_pos - 3 : 0;
            for (size_t i = from; i + 3 < hc->in.len; i++) {
                if (memcmp(hc->in.p + i, "\r\n\r\n", 4) == 0) {
                    hc->head_end = i + 4;
                    break;
                }
            }
            hc->scan_pos = hc->in.len;
            if (!hc->head_end) {
                if (hc->in.len > HTTP_MAX_HEAD_BYTES) {
                    /* A response (unread), not none: a caller would resend
                     * for ever to a server that always does this. */
                    head_status(hc);
                    finish_error(hc, NET_FAIL_ANSWER, "response headers too large");
                    return false;
                }
                return true; /* need more bytes */
            }
            if (!parse_head(hc)) {
                finish_error(hc, hc->err_why, hc->err);
                return false;
            }
            if (hc->status / 100 == 1) {
                /* Interim (RFC 9110): skip it and read the next response,
                 * which is the real one. */
                memmove(hc->in.p, hc->in.p + hc->head_end, hc->in.len - hc->head_end);
                hc->in.len -= hc->head_end;
                hc->head_end       = 0;
                hc->scan_pos       = 0;
                hc->status         = 0;
                hc->framing        = BODY_NONE;
                hc->content_length = 0;
                hc->close_after    = false;
                hc->retry_after_ms = 0;
                hc->location[0]    = '\0';
                hc->chunk_pos      = 0;
                continue;
            }
            hc->answered = true;
        }

        try_complete(hc, false);
        if (hc->seq != seq || hc->phase != HP_RECEIVING)
            return false; /* completed, or failed, or a new request took over */

        /* Only an incomplete body is held to the cap; stray bytes after a
         * whole one do not count. A chunked body counts as decoded bytes plus
         * those not yet decoded, so the framing of decoded chunks is not
         * charged against a body just under the cap. */
        size_t held = hc->framing == BODY_CHUNKED
                          ? hc->out_body.len + (hc->in.len - hc->chunk_pos)
                          : hc->in.len - hc->head_end;
        if (held > hc->max_response_bytes) {
            hc->too_long = true;
            finish_error(hc, NET_FAIL_ANSWER, "response body too large");
            return false;
        }
        return true;
    }
}

static void try_recv(http_client *hc)
{
    uint32_t seq = hc->seq;
    for (;;) {
        if (!process_buffered(hc, seq))
            return;

        if (buf_reserve(&hc->in, HTTP_READ_CHUNK) != 0) {
            finish_error(hc, NET_FAIL_LOCAL, "out of memory");
            return;
        }

        ssize_t r = conn_read(hc->c, hc->in.p + hc->in.len, HTTP_READ_CHUNK);
        if (r == CONN_AGAIN)
            return;
        if (r == CONN_EOF) {
            if (hc->head_end)
                try_complete(hc, true);
            else if (!resend_fresh(hc))
                finish_error(hc, NET_FAIL_CONNECTION,
                             "connection closed before any response arrived");
            return;
        }
        if (r < 0) {
            if (!resend_fresh(hc))
                finish_conn_error(hc);
            return;
        }
        hc->in.len += (size_t)r;

        /* A stream's deadline is an idle deadline (http.h). Then loop: a TLS
         * record can hold more than one read asked for, and epoll does not
         * report bytes already decrypted. Read until CONN_AGAIN. */
        if (hc->on_chunk) {
            hc->deadline_ms = now_mono_ms() + hc->request_timeout_ms;
            hc->late_look   = false;
        }
    }
}

/* ----------------------------------------------------------------- events -- */

/* The peer may respond before the request is all sent (an early 413), and an
 * unread byte keeps a level-triggered epoll busy while the send blocks.
 * Buffer what arrives; try_recv parses it when the send completes, or when
 * the peer gives up on the upload: a read here or a write in try_send fails. */
static void absorb_early(http_client *hc)
{
    for (;;) {
        if (hc->in.len > HTTP_MAX_HEAD_BYTES + hc->max_response_bytes) {
            finish_error(hc, NET_FAIL_ANSWER,
                         "the peer flooded the connection before the request was sent");
            return;
        }
        if (buf_reserve(&hc->in, HTTP_READ_CHUNK) != 0) {
            finish_error(hc, NET_FAIL_LOCAL, "out of memory");
            return;
        }
        ssize_t r = conn_read(hc->c, hc->in.p + hc->in.len, HTTP_READ_CHUNK);
        if (r == CONN_AGAIN)
            return;
        if (r == CONN_EOF) {
            /* The upload cannot finish; what was received is the response. */
            hc->phase = HP_RECEIVING;
            try_recv(hc);
            return;
        }
        if (r < 0) {
            if (hc->in.len) {
                /* It responded, then reset the connection by closing with
                 * the upload unread. The response stands. */
                hc->phase = HP_RECEIVING;
                try_recv(hc);
                return;
            }
            if (!resend_fresh(hc))
                finish_conn_error(hc);
            return;
        }
        hc->in.len += (size_t)r;
    }
}

static void send_then_receive(http_client *hc)
{
    uint32_t seq = hc->seq;

    /* Part of the request is out: read first. A response and the reset
     * behind it arrive together; a write first would fail on the reset and
     * lose the unread response, so a final refusal would look like a
     * transport error and be sent again. */
    if (hc->sent > 0 && hc->phase == HP_SENDING) {
        absorb_early(hc);
        if (hc->seq != seq || hc->phase != HP_SENDING)
            return;
    }

    try_send(hc);
    if (hc->seq != seq)
        return;
    if (hc->phase == HP_RECEIVING)
        try_recv(hc);
    else if (hc->phase == HP_SENDING)
        absorb_early(hc);
}

static void on_conn_event(void *ud)
{
    http_client *hc = ud;

    switch (hc->phase) {
    case HP_CONNECTING:
        if (conn_state_of(hc->c) == CONN_FAILED) {
            finish_conn_error(hc);
            return;
        }
        if (conn_state_of(hc->c) != CONN_READY)
            return;
        hc->phase = HP_SENDING;
        send_then_receive(hc);
        return;

    case HP_SENDING:
        send_then_receive(hc);
        return;

    case HP_RECEIVING:
        try_recv(hc);
        return;

    case HP_IDLE: {
        /* Nothing should arrive between requests. Data or a hangup leaves the
         * connection in an unknown state, and an unread hangup spins a
         * level-triggered epoll. Drop it; the next request reconnects. */
        char    scratch[512];
        ssize_t r = conn_read(hc->c, scratch, sizeof(scratch));
        if (r == CONN_AGAIN && conn_state_of(hc->c) == CONN_READY)
            return;
        log_debug("http: dropping an idle connection to %s that became readable", hc->host);
        http_disconnect(hc);
        return;
    }
    }
}

/* -------------------------------------------------------------- lifecycle -- */

http_client *http_new(evloop *l, const http_config *cfg)
{
    http_client *hc = calloc(1, sizeof(*hc));
    if (!hc)
        return nullptr;

    hc->loop = l;
    str_copy(hc->host, sizeof(hc->host), cfg->host ? cfg->host : "");
    hc->port               = cfg->port;
    hc->request_timeout_ms = cfg->request_timeout_ms ? cfg->request_timeout_ms
                                                     : HTTP_DEFAULT_TIMEOUT;
    hc->max_response_bytes = cfg->max_response_bytes ? cfg->max_response_bytes
                                                     : HTTP_DEFAULT_MAX_RESP;
    hc->idle_timeout_ms    = cfg->idle_timeout_ms ? cfg->idle_timeout_ms : CONN_IDLE_TIMEOUT_MS;
    hc->server_idle_ms     = UINT32_MAX;

    conn_config cc = {
        .host               = hc->host,
        .port               = cfg->port,
        .tls                = cfg->tls,
        .ca_file            = cfg->ca_file,
        .ca_pem             = cfg->ca_pem,
        .insecure           = cfg->insecure,
        .connect_timeout_ms = cfg->connect_timeout_ms,
    };
    hc->c = conn_new(l, &cc, on_conn_event, hc);
    if (!hc->c) {
        free(hc);
        return nullptr;
    }
    if (l && !(hc->idle_timer = loop_timer_new(l, on_idle, hc))) {
        conn_free(hc->c);
        free(hc);
        return nullptr;
    }
    return hc;
}

void http_free(http_client *hc)
{
    if (!hc)
        return;
    if (hc->idle_timer)
        loop_timer_cancel(hc->loop, hc->idle_timer);
    conn_free(hc->c);
    buf_free(&hc->head);
    buf_free(&hc->in);
    buf_free(&hc->out_body);
    free(hc);
}

void http_disconnect(http_client *hc)
{
    if (hc->c)
        conn_close(hc->c);
    hc->close_after = false;
    if (hc->idle_timer)
        loop_timer_disarm(hc->loop, hc->idle_timer);

    /* A request in flight is abandoned without calling done(): the one
     * caller that drops a live request does so from its own chunk callback
     * (an expired watch) and must not be re-entered. It is still cleared, or
     * the client would refuse new requests until the deadline; bumping seq
     * tells the unwinding frames to leave this client alone. */
    if (hc->phase != HP_IDLE) {
        hc->seq++;
        reset_request(hc);
    }
}

static bool request(http_client *hc, const char *method, const char *path,
                    const http_header *headers, size_t header_count,
                    const void *body, size_t body_len, http_chunk_fn on_chunk,
                    http_done_fn done, void *ud)
{
    if (hc->phase != HP_IDLE)
        return false;

    buf_reset(&hc->head);
    buf_reset(&hc->in);
    buf_reset(&hc->out_body);
    hc->head_end       = 0;
    hc->scan_pos       = 0;
    hc->status         = 0;
    hc->answered       = false;
    hc->too_long       = false;
    hc->framing        = BODY_NONE;
    hc->content_length = 0;
    hc->close_after    = false;
    hc->retry_after_ms = 0;
    hc->location[0]    = '\0';
    hc->chunk_pos      = 0;
    hc->streamed       = 0;
    hc->err[0]         = '\0';
    hc->err_why        = NET_FAIL_ANSWER;

    /* An IPv6 literal goes back into the brackets the URL parser removed. */
    bool v6 = strchr(hc->host, ':') != nullptr;
    if (buf_printf(&hc->head, "%s %s HTTP/1.1\r\n", method, path) != 0 ||
        buf_printf(&hc->head, v6 ? "Host: [%s]:%u\r\n" : "Host: %s:%u\r\n", hc->host,
                   (unsigned)hc->port) != 0 ||
        buf_puts(&hc->head, "User-Agent: logagent/" LOGAGENT_VERSION "\r\n") != 0)
        return false;

    for (size_t i = 0; i < header_count; i++) {
        /* A CR or LF would inject another header line. The metadata
         * server's token is the one value not from our config; refuse it. */
        if (strpbrk(headers[i].name, "\r\n") || strpbrk(headers[i].value, "\r\n"))
            return false;
        if (buf_printf(&hc->head, "%s: %s\r\n", headers[i].name, headers[i].value) != 0)
            return false;
    }

    if (buf_printf(&hc->head, "Content-Length: %zu\r\n\r\n", body_len) != 0)
        return false;

    /* Only now: a request refused above leaves the idle timer running. */
    if (hc->idle_timer)
        loop_timer_disarm(hc->loop, hc->idle_timer);

    hc->body     = body;
    hc->body_len = body_len;
    hc->sent     = 0;
    hc->done     = done;
    hc->on_chunk = on_chunk;
    hc->ud       = ud;
    hc->deadline_ms = now_mono_ms() + hc->request_timeout_ms;
    hc->late_look   = false;

    hc->seq++;

    conn_state st = conn_state_of(hc->c);
    hc->reused    = st == CONN_READY;
    if (st == CONN_READY) {
        hc->phase = HP_SENDING;
        send_then_receive(hc);
        return true;
    }

    hc->phase = HP_CONNECTING;
    if (st != CONN_CLOSED)
        conn_close(hc->c);
    if (conn_open(hc->c) != 0) {
        finish_conn_error(hc);
        return true; /* done() was called with the failure */
    }
    return true;
}

/* ------------------------------------------------------------------ urls -- */

bool http_parse_url(const char *url, bool *tls, char *host, size_t hostcap, uint16_t *port,
                    char *path, size_t pathcap)
{
    const char *p = url;

    if (strncmp(p, "http://", 7) == 0) {
        *tls  = false;
        *port = 80;
        p += 7;
    } else if (strncmp(p, "https://", 8) == 0) {
        *tls  = true;
        *port = 443;
        p += 8;
    } else {
        return false;
    }

    const char *host_start = p;
    const char *host_end;
    if (*p == '[') { /* [::1]:3100 */
        host_start = p + 1;
        host_end   = strchr(p, ']');
        if (!host_end)
            return false;
        p = host_end + 1;
    } else {
        while (*p && *p != ':' && *p != '/')
            p++;
        host_end = p;
    }
    if (host_end == host_start || (size_t)(host_end - host_start) >= hostcap)
        return false;
    memcpy(host, host_start, (size_t)(host_end - host_start));
    host[host_end - host_start] = '\0';

    if (*p == ':') {
        p++;
        unsigned v = 0;
        if (*p < '0' || *p > '9')
            return false;
        while (*p >= '0' && *p <= '9') {
            v = v * 10 + (unsigned)(*p - '0');
            if (v > 65535)
                return false;
            p++;
        }
        if (v == 0)
            return false;
        *port = (uint16_t)v;
    }

    if (*p == '\0')
        p = "/";
    if (*p != '/')
        return false;
    if (strlen(p) >= pathcap)
        return false;
    str_copy(path, pathcap, p);
    return true;
}

void http_tick(http_client *hc, uint64_t now_ms)
{
    if (!hc->c)
        return;

    conn_tick(hc->c, now_ms);
    if (hc->phase == HP_IDLE) {
        /* Give back what the last response needed. Not at the start of the
         * next request: a callback may start one while still reading these
         * buffers (see drain_to_caller). Between requests nothing points into
         * them. */
        buf_reset(&hc->head);
        buf_reset(&hc->in);
        buf_reset(&hc->out_body);
        buf_shrink(&hc->head, HTTP_KEEP_BYTES);
        buf_shrink(&hc->in, HTTP_KEEP_BYTES);
        buf_shrink(&hc->out_body, HTTP_KEEP_BYTES);
        return;
    }

    if (now_ms >= hc->deadline_ms) {
        /* Data that arrived while the process was stopped is not read yet:
         * put off once, for the loop to read it (conn_has_news). */
        if (!hc->late_look && conn_has_news(hc->c)) {
            hc->late_look   = true;
            hc->deadline_ms = now_ms + hc->request_timeout_ms;
            return;
        }
        if (hc->phase == HP_SENDING && hc->in.len) {
            /* The peer responded early, then neither read the upload nor
             * hung up. Its response stands if complete. */
            uint32_t seq = hc->seq;
            hc->phase    = HP_RECEIVING;
            try_recv(hc);
            if (hc->seq != seq || hc->phase != HP_RECEIVING)
                return;
        }
        /* Still connecting or in the handshake: fail it as the connection's
         * own deadline would, so the next attempt tries the next address. */
        if (hc->phase == HP_CONNECTING && conn_give_up(hc->c, hc->request_timeout_ms)) {
            finish_conn_error(hc);
            return;
        }
        char msg[96];
        snprintf(msg, sizeof(msg),
                 hc->answered ? "the response was not complete within %ums"
                              : "no response within %ums",
                 hc->request_timeout_ms);
        finish_error(hc, NET_FAIL_TIMEOUT, msg);
    }
}

bool http_request(http_client *hc, const char *method, const char *path,
                  const http_header *headers, size_t header_count, const void *body,
                  size_t body_len, http_done_fn done, void *ud)
{
    return request(hc, method, path, headers, header_count, body, body_len, nullptr, done, ud);
}

bool http_request_stream(http_client *hc, const char *method, const char *path,
                         const http_header *headers, size_t header_count, const void *body,
                         size_t body_len, http_chunk_fn on_chunk, http_done_fn done, void *ud)
{
    return request(hc, method, path, headers, header_count, body, body_len, on_chunk, done, ud);
}
