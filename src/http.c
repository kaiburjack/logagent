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

/* The capacity each per-request buffer keeps between requests. The buffers
 * grow to fit the largest response and are otherwise only reset. Without this
 * limit, a pod list (megabytes on a busy node, once per resync) would stay
 * allocated for the life of the process. 64 KiB is large enough that ordinary
 * traffic never reallocates. */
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
    BODY_UNTIL_CLOSE /* neither, so the body ends when the connection closes */
} body_framing;

struct http_client {
    evloop *loop;
    conn   *c;

    char     host[256];
    uint16_t port;
    uint32_t request_timeout_ms;
    size_t   max_response_bytes;
    /* answered is set when the whole response head was read, or when the head
     * was too long but its status line was read. too_long is set when the
     * body exceeds max_response_bytes. */
    bool     answered;
    bool     too_long;

    http_phase phase;

    /* Request. The client owns head. body is borrowed from the caller. */
    buf         head;
    const char *body;
    size_t      body_len;
    size_t      sent;

    /* Response. */
    buf          in;
    size_t       head_end;
    size_t       scan_pos; /* where the search for the head's end stopped */
    int          status;
    body_framing framing;
    size_t       content_length;
    size_t       streamed; /* body bytes passed to on_chunk so far */
    bool         close_after;
    uint64_t     retry_after_ms;
    char         location[256];
    /* The server's Keep-Alive idle timeout in ms, or UINT32_MAX if not sent. */
    uint32_t     server_idle_ms;
    buf          out_body;
    size_t       chunk_pos;

    uint64_t      deadline_ms;
    bool          late_look; /* deadline extended once (conn_has_news) */
    http_done_fn  done;
    http_chunk_fn on_chunk; /* set for a streaming request (see http.h) */
    void         *ud;
    char         err[192];
    net_failure  err_why; /* the failure kind for the message in err */
    /* The request was sent on a kept connection and has not been resent yet.
     * See resend_fresh(). */
    bool          reused;

    /* Closes a kept connection after idle_timeout_ms without use, or sooner
     * if the server keeps idle connections for less time. The client always
     * closes first (see CONN_IDLE_TIMEOUT_MS). Armed when a request ends and
     * the connection stays open. Disarmed by the next request or a
     * disconnect. nullptr when the client has no loop. */
    loop_timer *idle_timer;
    uint32_t    idle_timeout_ms;

    /* Incremented by every request. A completion callback may start the next
     * request while the stack frames of the old one are still unwinding.
     * Those frames compare seq with the value they saved, and return if it
     * changed. */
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

/* Arms the idle timer. It uses the client's own limit, or a time before the
 * server's limit if that is sooner. The margin before the server's limit is a
 * tenth of it or one second, whichever is larger, because the server's clock
 * started first and the loop may run late. If the server keeps idle
 * connections for less than two seconds, the timer uses half of the server's
 * limit. If the server keeps them for no time at all, the connection is closed
 * at once. */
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

    /* If the response arrived before the whole request was sent (a 413 or
     * 429 based on the headers), part of the request is still on the
     * connection, and the transport has a pending write. Reusing the
     * connection would fail the next request, so close it. */
    if (hc->sent < hc->head.len + hc->body_len)
        hc->close_after = true;
    /* Also close a connection that has carried enough data to need new keys
     * (see conn_worn). */
    if (conn_worn(hc->c))
        hc->close_after = true;

    reset_request(hc);
    if (hc->close_after)
        http_disconnect(hc);
    else
        idle_arm(hc);

    /* Call done() last, because it may start the next request. */
    if (done)
        done(ud, r);
}

static void finish_error(http_client *hc, net_failure why, const char *what)
{
    if (what != hc->err) /* parse failures pass hc->err itself */
        str_copy(hc->err, sizeof(hc->err), what);
    log_debug("http: %s://%s request failed: %s", conn_is_tls(hc->c) ? "https" : "http", hc->host,
              hc->err);

    /* Never reuse a failed connection, because it is unknown how much of the
     * request the server received. */
    hc->close_after = true;

    /* If the response head was read, report the response as unread, no matter
     * what happened to the rest (see http_response.unread). A stream is
     * excluded, because its reader already received the body that arrived. */
    bool          unread = hc->answered && !hc->on_chunk;
    http_response r      = { .ok       = false,
                             .error    = hc->err,
                             .failure  = why,
                             .status   = unread ? hc->status : 0,
                             .unread   = unread,
                             .too_long = unread && hc->too_long };
    finish(hc, &r);
}

/* Fails the request with the connection's own error message and failure
 * kind. */
static void finish_conn_error(http_client *hc)
{
    net_failure why = conn_failure(hc->c);
    finish_error(hc, why != NET_FAIL_NONE ? why : NET_FAIL_CONNECTION, conn_error(hc->c));
}

/* Resends the request on a new connection if it was sent on a kept
 * connection that closed before any response arrived. In that case the
 * server's idle timeout closed the connection while the request was on its
 * way. This is not a failure of the destination, so the request is sent once
 * more, at once, as other HTTP clients do. The caller's retry would resend it
 * anyway. Returns true when the request was resent. Returns false when it was
 * not, and the caller must then fail the request. */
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
    /* Add the body's first line, which distinguishes an outage ("HTTP 500")
     * from a rejected push ("HTTP 500: normalization for label name ..."). */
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
            /* The next call passes the same pointer and length, as conn
             * requires. */
            conn_want_write(hc->c, true);
            return;
        }
        if (w < 0) {
            if (hc->in.len) {
                /* The server responded (an early 413, for example) and then
                 * refused the rest of the upload. Its response takes
                 * precedence over the write error. */
                hc->phase = HP_RECEIVING;
                try_recv(hc);
                return;
            }
            if (!resend_fresh(hc))
                finish_conn_error(hc);
            return;
        }
        hc->sent += (size_t)w;
        /* The deadline counts from the last byte the server accepted. A
         * large batch on a slow link continues while it makes progress, but
         * a server that stops reading, or is slow to respond, still fails the
         * request. A deadline from the start of the request would limit the
         * batch size, and nothing shrinks a batch to fit it. */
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

/* Called when the response head is too long to read. If its first line is a
 * final status line, saves the status and sets answered, so that the response
 * is reported as unread. */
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

/* Reads the timeout parameter of a Keep-Alive header ("timeout=5, max=100")
 * into *secs. The value is how many seconds the server keeps an idle
 * connection open. Returns false if the parameter is missing or invalid. */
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

/* Parses the response head. Returns false, with the reason in hc->err, if the
 * head is malformed or the declared body length exceeds max_response_bytes. */
static bool parse_head(http_client *hc)
{
    const char *p   = hc->in.p;
    size_t      end = hc->head_end;

    /* HTTP/1.x SP status SP reason */
    if (end < 12 || strncmp(p, "HTTP/1.", 7) != 0) {
        str_copy(hc->err, sizeof(hc->err), "not an HTTP response");
        return false;
    }
    hc->close_after = (p[7] == '0'); /* HTTP/1.0 defaults to close */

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
            /* A bad or conflicting length is a framing error. The client does
             * not guess, because reading until the close would wait for the
             * deadline, and a wrong length would read part of the next
             * response as this body. */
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
            /* Seconds only. With an HTTP-date the caller uses its backoff. */
            if (parse_u64(v, vlen, &num) && num <= 3600)
                hc->retry_after_ms = num * 1000;
        } else if (header_is(p + i, len, "location", &v, &vlen)) {
            /* Truncated, not rejected, because it is only used in a log line.
             * Control bytes become spaces, as in the OTLP reader's copy of a
             * receiver's message. */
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

/* Decodes as much of the chunked body as has arrived and appends it to
 * out_body. Sets *complete after the final zero-length chunk and its trailers.
 * Returns false if the framing is malformed or the body is too large. */
static bool decode_chunked(http_client *hc, bool *complete)
{
    const char *p = hc->in.p;
    size_t      n = hc->in.len;

    for (;;) {
        /* chunk size line */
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

        /* Check the size before any arithmetic, because a size near 2^64
         * would overflow the sum. The limit applies to what the client holds.
         * For a whole body, that is all of it. For a streamed body, it is only
         * this chunk, because earlier chunks were already passed to the
         * reader. Counting them would make the result depend on how the reads
         * were split. */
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

/* Passes the body received so far to the streaming caller and drops it from
 * the buffer, so that a response without an end does not grow the buffer
 * without limit. Returns false if the caller abandoned the request. */
static bool drain_to_caller(http_client *hc)
{
    size_t have = hc->in.len - hc->head_end;

    /* Pass only the bytes that the framing defines as body. Bytes after a
     * complete body, or after a 204's head, are not part of this response. */
    if (hc->framing == BODY_NONE) {
        have = 0;
    } else if (hc->framing == BODY_LENGTH) {
        size_t left = hc->streamed < hc->content_length ? hc->content_length - hc->streamed : 0;
        if (have > left)
            have = left;
    }
    if (have == 0)
        return true;

    /* The callback may start another request, so trim the length before the
     * call. Shrink the capacity only after the call, because the bytes passed
     * to it are still in the buffer. Shrink it only if the request did not
     * change, because a new request owns hc->in. */
    uint32_t seq = hc->seq;
    hc->in.len   = hc->head_end;
    hc->streamed += have;
    if (!hc->on_chunk(hc->ud, hc->in.p + hc->head_end, have))
        return false;
    if (hc->seq == seq && hc->phase == HP_RECEIVING)
        buf_compact(&hc->in, HTTP_KEEP_BYTES);
    return true;
}

/* Checks whether the response is complete, and finishes the request if so. */
static void try_complete(http_client *hc, bool at_eof)
{
    size_t have = hc->in.len - hc->head_end;

    if (hc->on_chunk) {
        /* Decode chunked framing first, so that the reader gets the payload
         * without the chunk headers. */
        if (hc->framing == BODY_CHUNKED) {
            bool complete = false;
            if (!decode_chunked(hc, &complete)) {
                finish_error(hc, hc->err_why, hc->err[0] ? hc->err : "malformed chunked body");
                return;
            }
            /* decode_chunked appends to out_body. Pass that to the reader. */
            uint32_t seq = hc->seq;
            if (hc->out_body.len && !hc->on_chunk(hc->ud, hc->out_body.p, hc->out_body.len)) {
                finish_error(hc, NET_FAIL_LOCAL, "the response was abandoned by its reader");
                return;
            }
            /* The reader may abandon the request inside the callback (a watch
             * ERROR event does). In that case stop here. */
            if (hc->seq != seq || hc->phase != HP_RECEIVING)
                return;
            buf_reset(&hc->out_body);

            /* Remove the bytes that were decoded and passed on. Otherwise a
             * watch's hc->in would keep every byte the apiserver sent. Only
             * the received part of an incomplete chunk stays. */
            if (hc->chunk_pos > hc->head_end) {
                size_t keep = hc->in.len - hc->chunk_pos;
                memmove(hc->in.p + hc->head_end, hc->in.p + hc->chunk_pos, keep);
                hc->in.len    = hc->head_end + keep;
                hc->chunk_pos = hc->head_end;
            }

            /* Also release capacity here. The trim in http_tick() runs only
             * while the client is idle, and that never happens for a stream.
             * A watch never goes idle, and the list request before it starts
             * the watch from its own callback. Without this, both buffers
             * would keep the size of the largest list page (about a megabyte
             * on the control plane) for the life of the process. */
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
        /* With no body or a Content-Length, the response is complete as soon
         * as the framing says so. A refused watch (401, 403) has a
         * Content-Length on a keep-alive connection. Waiting for the close
         * would report it as a timeout minutes later. */
        if (hc->framing == BODY_NONE ||
            (hc->framing == BODY_LENGTH && hc->streamed >= hc->content_length)) {
            finish_ok(hc);
            return;
        }
        /* A close ends a body without a declared length. A close before the
         * declared length has arrived means the connection was lost. */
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

/* Parses the bytes already in the buffer. Finds the head, skips interim (1xx)
 * responses, lets try_complete finish a whole response, and enforces
 * max_response_bytes on an incomplete body. Returns false when the request
 * finished, failed or was replaced, and the caller must then stop. Buffered
 * bytes are parsed before any new read, because they may have arrived during
 * the send or after a skipped interim response, and no read event will
 * report them. */
static bool process_buffered(http_client *hc, uint32_t seq)
{
    for (;;) {
        if (!hc->head_end) {
            /* Search for the blank line. Start 3 bytes before where the last
             * search stopped, so that a terminator split across reads is
             * found. */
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
                    /* Report a response (unread), not a missing one.
                     * Otherwise a caller would resend forever to a server
                     * that always sends such a head. */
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
                /* An interim response (RFC 9110). Skip it and read the next
                 * response, which is the final one. */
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
            return false; /* completed, failed, or replaced by a new request */

        /* The limit applies only to an incomplete body. Extra bytes after a
         * complete body do not count. A chunked body counts as the decoded
         * bytes plus the bytes not yet decoded, so that the framing of decoded
         * chunks does not count against a body just under the limit. */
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

        /* A stream's deadline is an idle deadline (see http.h), so restart
         * it. Then read again until CONN_AGAIN, because a TLS record can hold
         * more than one read requested, and epoll does not report bytes that
         * are already decrypted. */
        if (hc->on_chunk) {
            hc->deadline_ms = now_mono_ms() + hc->request_timeout_ms;
            hc->late_look   = false;
        }
    }
}

/* ----------------------------------------------------------------- events -- */

/* Reads and buffers bytes that arrive while the request is still being sent.
 * The server may respond before the whole request is sent (an early 413), and
 * an unread byte keeps a level-triggered epoll busy while the send blocks.
 * try_recv parses the buffered bytes when the send completes, or when the
 * server stops accepting the upload, which makes a read here or a write in
 * try_send fail. */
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
            /* The upload cannot finish. The bytes received are the response. */
            hc->phase = HP_RECEIVING;
            try_recv(hc);
            return;
        }
        if (r < 0) {
            if (hc->in.len) {
                /* The server responded, then reset the connection because it
                 * closed with the upload unread. Use the response. */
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

    /* Part of the request was sent, so read first. A response and the reset
     * after it arrive together. Writing first would fail on the reset and lose
     * the unread response. A final refusal would then look like a transport
     * error, and the request would be sent again. */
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
         * connection in an unknown state, and an unread hangup makes a
         * level-triggered epoll spin. Close the connection. The next request
         * reconnects. */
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

    /* A request in flight is abandoned without calling done(). The only
     * caller that drops a live request does so from its own chunk callback
     * (an expired watch), and that callback must not be re-entered. The
     * request state is still cleared, or the client would refuse new requests
     * until the deadline. seq is incremented, so the unwinding stack frames
     * see the change and do not touch this client. */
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

    /* Put an IPv6 literal back in the brackets that the URL parser removed. */
    bool v6 = strchr(hc->host, ':') != nullptr;
    if (buf_printf(&hc->head, "%s %s HTTP/1.1\r\n", method, path) != 0 ||
        buf_printf(&hc->head, v6 ? "Host: [%s]:%u\r\n" : "Host: %s:%u\r\n", hc->host,
                   (unsigned)hc->port) != 0 ||
        buf_puts(&hc->head, "User-Agent: logagent/" LOGAGENT_VERSION "\r\n") != 0)
        return false;

    for (size_t i = 0; i < header_count; i++) {
        /* A CR or LF would add another header line, so refuse the request.
         * The metadata server's token is the only value that does not come
         * from the configuration. */
        if (strpbrk(headers[i].name, "\r\n") || strpbrk(headers[i].value, "\r\n"))
            return false;
        if (buf_printf(&hc->head, "%s: %s\r\n", headers[i].name, headers[i].value) != 0)
            return false;
    }

    if (buf_printf(&hc->head, "Content-Length: %zu\r\n\r\n", body_len) != 0)
        return false;

    /* Disarm the idle timer only now, so that a request refused above leaves
     * it running. */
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
        /* Release the memory the last response needed. This is not done at
         * the start of the next request, because a callback may start one
         * while it still reads these buffers (see drain_to_caller). Between
         * requests nothing points into them. */
        buf_reset(&hc->head);
        buf_reset(&hc->in);
        buf_reset(&hc->out_body);
        buf_shrink(&hc->head, HTTP_KEEP_BYTES);
        buf_shrink(&hc->in, HTTP_KEEP_BYTES);
        buf_shrink(&hc->out_body, HTTP_KEEP_BYTES);
        return;
    }

    if (now_ms >= hc->deadline_ms) {
        /* Data that arrived while the process was stopped may not be read
         * yet. Extend the deadline once so that the loop can read it (see
         * conn_has_news). */
        if (!hc->late_look && conn_has_news(hc->c)) {
            hc->late_look   = true;
            hc->deadline_ms = now_ms + hc->request_timeout_ms;
            return;
        }
        if (hc->phase == HP_SENDING && hc->in.len) {
            /* The server responded early, then neither read the upload nor
             * closed the connection. Use its response if it is complete. */
            uint32_t seq = hc->seq;
            hc->phase    = HP_RECEIVING;
            try_recv(hc);
            if (hc->seq != seq || hc->phase != HP_RECEIVING)
                return;
        }
        /* Still connecting, or still in the handshake. Fail the request as the
         * connection's own deadline would, so that the next attempt tries the
         * next address. */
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
