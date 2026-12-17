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

/* What the per-request buffers are allowed to keep between exchanges.
 *
 * They grow to fit the largest response this client has ever handled and are
 * only reset, so without this a client settles at its high-water mark for the
 * life of the process. That is fine for a Loki push, whose response is a
 * status line; it is not fine for a pod list, which is megabytes on a busy
 * node and tens of them cluster-wide -- memory held for a request that happens
 * once every resync period.
 *
 * Big enough that ordinary traffic never reallocates, small enough that one
 * large response does not become a permanent cost. */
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
    /* The response in hand is an answer: its head was read whole, or the
     * status line of one too long to read. too_long: its body is past the
     * limit. */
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
    /* What the response's Keep-Alive header says the server keeps an idle
     * connection for, in ms; UINT32_MAX when it says nothing. */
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
    /* The request in hand went out on a connection kept from an earlier
     * one, and has not been sent again for it: see resend_fresh(). */
    bool          reused;

    /* Closes a kept connection that has gone unused for idle_timeout_ms, or
     * for less when the server said it keeps them for less -- the client is
     * always the side that ends one (CONN_IDLE_TIMEOUT_MS says why). Armed
     * when a request leaves its connection kept, disarmed by the next
     * request and by every disconnect. Absent for a client with no loop. */
    loop_timer *idle_timer;
    uint32_t    idle_timeout_ms;

    /* Bumped by every http_request(). A completion callback is allowed to
     * start the next request, which means the stack frames of the request
     * that just finished are still unwinding while a new one is in flight;
     * they compare this against the value they captured and get out of the
     * way rather than driving somebody else's request. */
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

/* Set for whichever comes first: the client's own limit, or short of what
 * the server said. Short by a second or a tenth, whichever is more -- the
 * server's clock started before the response reached the client, and the
 * loop may be late by a slice of work -- and by half for a server that keeps
 * connections for under two seconds. One that keeps them for none gets them
 * closed at once. */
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

    /* A verdict that arrived before the request was all sent -- a 413 or a
     * 429 off the headers -- leaves a connection with half a request on it,
     * and a write the transport still holds the arguments of. Kept, the next
     * request's first write is refused as a different write retried, and
     * that request fails for no fault of its own. */
    if (hc->sent < hc->head.len + hc->body_len)
        hc->close_after = true;
    /* And one that has carried enough goes before its peer asks for new
     * keys (conn_worn). */
    if (conn_worn(hc->c))
        hc->close_after = true;

    reset_request(hc);
    if (hc->close_after)
        http_disconnect(hc);
    else
        idle_arm(hc);

    /* Called last: it is allowed to start the next request, which resets
     * everything above. */
    if (done)
        done(ud, r);
}

static void finish_error(http_client *hc, net_failure why, const char *what)
{
    if (what != hc->err) /* callers pass hc->err itself for parse failures */
        str_copy(hc->err, sizeof(hc->err), what);
    log_debug("http: %s://%s request failed: %s", conn_is_tls(hc->c) ? "https" : "http", hc->host,
              hc->err);

    /* A failed connection is never reused: whatever state it is in, we do not
     * know how much of the request the server saw. */
    hc->close_after = true;

    /* An answer whose head is in hand is an answer, whatever became of the
     * rest of it (http_response.unread). Not a stream's: its body is its
     * reader's, who has had what came of it. */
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

/* A request that went out on a connection kept from an earlier one and lost
 * it before any of an answer arrived: the server let the connection go --
 * its idle timeout -- as the request crossed the close on the wire. That is
 * not the destination failing, and the request goes again at once on a new
 * connection, once, as HTTP clients send it; counted as a failure, a quiet
 * spell ended in a false error and the wait before the first retry. Whatever
 * the server made of the first copy, that retry would have sent it again
 * too. True when it is sent again; a request on a fresh connection, or with
 * any of an answer in hand, has failed. */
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
    /* And what the server said, as far as its first line goes: "HTTP 500"
     * is an outage and "HTTP 500: normalization for label name ..." is a
     * push that will never be taken, and only the second half tells them
     * apart -- which is otherwise in the server's log and nowhere else. */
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
            /* The next attempt passes exactly these arguments again, which is
             * what conn requires after a would-block. */
            conn_want_write(hc->c, true);
            return;
        }
        if (w < 0) {
            if (hc->in.len) {
                /* The peer refused the rest of the upload but said something
                 * first -- an early 413 is exactly this shape. Its verdict
                 * beats our write error. */
                hc->phase = HP_RECEIVING;
                try_recv(hc);
                return;
            }
            if (!resend_fresh(hc))
                finish_conn_error(hc);
            return;
        }
        hc->sent += (size_t)w;
        /* The deadline counts from the last byte the server took, not from
         * the moment the request was handed over. It is a timeout on the
         * server's silence: a large batch over a slow link keeps going for
         * as long as it keeps moving, and a server that stops reading, or
         * takes longer than the timeout to answer once it has everything,
         * still fails the attempt. Measured from the start it would be a
         * bound on the batch size instead, and one nothing shrinks a batch
         * to fit. */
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

/* The status of a head too long to read whole, from its first line, which
 * is in hand: an answer not read in full (http_response.unread), when that
 * line is a status line and not an interim one. Otherwise there is no
 * answer to speak of. */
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

/* Returns false on a malformed head. */
/* The timeout parameter of a Keep-Alive header -- "timeout=5, max=100" --
 * in seconds: how long the server keeps an idle connection open. The digits
 * after "timeout=" where a parameter starts. */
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
            /* A length that does not parse, or a second one that disagrees,
             * is a framing error and not a guess: read-until-close on a
             * keep-alive server would wait out the deadline, and the wrong
             * one of two lengths would take part of the next response as
             * this one's body. */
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
            /* Seconds only. The HTTP-date form is legal but nobody sends it,
             * and guessing wrong is worse than falling back to our backoff. */
            if (parse_u64(v, vlen, &num) && num <= 3600)
                hc->retry_after_ms = num * 1000;
        } else if (header_is(p + i, len, "location", &v, &vlen)) {
            /* Cut rather than refused: it goes into a log line, where the
             * first two hundred bytes of a url say everything an operator
             * needs. Replacing the byte that ends a log line is the same
             * rule the OTLP response reader applies to a receiver's message. */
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

        /* Against the cap before any arithmetic on it: a size near 2^64
         * wraps the sum below, and would slip past the cap into an
         * allocation failure reported as running out of memory.
         *
         * The cap counts what the client holds of the body. A whole body is
         * held entire. A streamed one goes to its reader after every read,
         * so what it holds is the chunk alone: the chunks decoded ahead of
         * it in the same read are handed over before any more can arrive.
         * Counted with them, the verdict on a chunk would depend on where
         * the network split the reads. */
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

    /* As much of it as the framing says is body, and no more. What follows a
     * body that is already whole belongs to whatever the peer said next, and
     * a 204 has no body at all -- so on either the caller would be handed
     * bytes that are not its response, and how many of them would depend on
     * which of them happened to land in the same read as the head. */
    if (hc->framing == BODY_NONE) {
        have = 0;
    } else if (hc->framing == BODY_LENGTH) {
        size_t left = hc->streamed < hc->content_length ? hc->content_length - hc->streamed : 0;
        if (have > left)
            have = left;
    }
    if (have == 0)
        return true;

    /* The callback may start another request -- it is allowed to give up on
     * this one -- so the buffer is trimmed before the call, not after. Its
     * capacity has to wait until after, because the bytes being handed over
     * are still in it, and then only if this is still the same request: a
     * callback that started another one has already given hc->in to it. */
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
        /* A streaming body ends when the connection does, whatever the framing
         * said -- and for a watch it is not supposed to end at all. Chunked
         * framing is decoded first so the caller sees the payload, not the
         * chunk headers. */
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
            /* The reader is allowed to give up on this request from inside the
             * callback, and does: an ERROR event on a watch drops the
             * connection there and then. Everything below belongs to a request
             * that is no longer running. */
            if (hc->seq != seq || hc->phase != HP_RECEIVING)
                return;
            buf_reset(&hc->out_body);

            /* Forget what has been decoded and handed over. A watch is a
             * response that is not supposed to end, so without this hc->in
             * holds every byte the apiserver has ever sent -- the identity
             * path trims in drain_to_caller() for exactly this reason, and
             * chunked framing took a different route past it. What is left is
             * the tail of a chunk that has not arrived in full yet. */
            if (hc->chunk_pos > hc->head_end) {
                size_t keep = hc->in.len - hc->chunk_pos;
                memmove(hc->in.p + hc->head_end, hc->in.p + hc->chunk_pos, keep);
                hc->in.len    = hc->head_end + keep;
                hc->chunk_pos = hc->head_end;
            }

            /* And give back the capacity as well as the length.
             *
             * The idle trim in http_tick() cannot reach a stream: a watch
             * never becomes idle, and the request before it on this
             * connection does not either, because its completion callback
             * starts the watch from inside itself. So on the control plane,
             * where a cluster-wide pod list runs on the same client the watch
             * then takes over, both of these were left holding what the
             * largest page of that list needed -- about a megabyte each, for
             * the life of the process, to carry watch events of a few
             * kilobytes. */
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
        /* A framed body is complete when the framing says so, whether or not
         * the connection goes on. A watch the apiserver refuses -- 401 with an
         * expired token, 403 from a role that may list but not watch -- comes
         * back with a Content-Length on a keep-alive connection, and waiting
         * for the close here would turn that verdict into an idle timeout
         * five minutes later, reported as one. */
        if (hc->framing == BODY_NONE ||
            (hc->framing == BODY_LENGTH && hc->streamed >= hc->content_length)) {
            finish_ok(hc);
            return;
        }
        /* A close is the end of a body whose length nobody declared; one
         * that fell short of a declared length is the connection going away
         * under the response, as it is on the other paths. */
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

/* Parses whatever is already buffered: locates the head, discards interim
 * (1xx) responses, lets try_complete finish a whole response, and holds an
 * incomplete body to the cap. Returns false when the request finished,
 * failed, or was taken over -- the caller must stop. Buffered-first matters:
 * bytes can arrive while the request body is still going out, and the
 * discard of an interim response can leave the real one already sitting in
 * the buffer, where no read event will ever announce it. */
static bool process_buffered(http_client *hc, uint32_t seq)
{
    for (;;) {
        if (!hc->head_end) {
            /* Locating the blank line. Resume a little before where the last
             * scan stopped so a terminator split across reads is found. */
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
                    /* Not for no answer, which a caller sends again: a server
                     * that answers every request this way would have the same
                     * one sent for ever, taken or refused. */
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
                /* Interim. RFC 9110: skip it and read the next response.
                 * Completing here would hand the caller a verdict the server
                 * never gave -- and re-send a request it already answered. */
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

        /* Only an *incomplete* body is held to the cap: a response that is
         * already whole was delivered, however many stray bytes follow it. A
         * chunked body is measured as what has been decoded plus what has
         * not been yet, not as the raw bytes, which carry the framing too:
         * a body just under the cap would be refused for its chunk sizes. */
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

        /* A streaming request's deadline is an *idle* deadline -- see http.h.
         * A watch that is working is silent for minutes at a time between
         * events, so what has to be detected is a peer that has stopped
         * saying anything at all, not one that is taking a long time to
         * finish. Every byte received pushes it out again. A non-streaming
         * request keeps the absolute deadline it was given.
         *
         * Then loop: a TLS record can hold more application data than one
         * read asked for, and epoll will not tell us about bytes already
         * decrypted. Read until CONN_AGAIN. */
        if (hc->on_chunk) {
            hc->deadline_ms = now_mono_ms() + hc->request_timeout_ms;
            hc->late_look   = false;
        }
    }
}

/* ----------------------------------------------------------------- events -- */

/* The peer is allowed to answer before the request is fully sent -- an early
 * 413 is exactly that -- and one unread byte keeps a level-triggered epoll
 * hot for ever while the send blocks on a peer that has stopped reading.
 * Buffer whatever arrives; try_recv parses it the moment the send completes,
 * and when the peer gives up on the upload first: here, where the read
 * that follows its answer fails, or in try_send, where the write does. */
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
            /* The upload will never finish; whatever was said is the verdict. */
            hc->phase = HP_RECEIVING;
            try_recv(hc);
            return;
        }
        if (r < 0) {
            if (hc->in.len) {
                /* It answered and then reset the connection, which is what
                 * closing with the rest of the upload unread does. The
                 * answer is the verdict; the reset is how it hung up. */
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

    /* Part of the request is out and the peer has had a chance to say
     * something about it: read first. An answer and the reset behind it
     * arrive together, and a write tried first fails on the reset and takes
     * the connection down with the answer still unread in the kernel -- so
     * a refusal for good is reported as a transport error, and the caller
     * sends the same request again. */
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
        /* Nothing should arrive between requests. Anything that does -- data
         * or a hangup -- leaves the connection in a state we cannot reason
         * about, and an unread hangup spins a level-triggered epoll forever.
         * Drop it; the next request opens a fresh connection. */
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

    /* Dropping the socket abandons whatever was travelling over it. The
     * caller asked for that, so there is no completion to report -- but the
     * request still has to be cleared, or the client stays in a phase that
     * refuses every later request and only the deadline gets it out.
     *
     * done() is deliberately not called. The one caller that drops a live
     * request does so from inside its own chunk callback (the apiserver
     * reporting an expired watch), and calling back into it from here would
     * re-enter a request it has already given up on. Bumping seq is what
     * tells those unwinding frames to stop touching this client. */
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

    /* An IPv6 literal goes back into its brackets: the URL parser took them
     * off, and Host is "host:port" only when the host carries no colon of
     * its own. */
    bool v6 = strchr(hc->host, ':') != nullptr;
    if (buf_printf(&hc->head, "%s %s HTTP/1.1\r\n", method, path) != 0 ||
        buf_printf(&hc->head, v6 ? "Host: [%s]:%u\r\n" : "Host: %s:%u\r\n", hc->host,
                   (unsigned)hc->port) != 0 ||
        buf_puts(&hc->head, "User-Agent: logagent/" LOGAGENT_VERSION "\r\n") != 0)
        return false;

    for (size_t i = 0; i < header_count; i++) {
        /* A CR or LF inside a name or value would end the header line early
         * and start another -- header injection. The one header source that
         * is not our own config is the metadata server's token; refuse
         * rather than forward whatever it said. */
        if (strpbrk(headers[i].name, "\r\n") || strpbrk(headers[i].value, "\r\n"))
            return false;
        if (buf_printf(&hc->head, "%s: %s\r\n", headers[i].name, headers[i].value) != 0)
            return false;
    }

    if (buf_printf(&hc->head, "Content-Length: %zu\r\n\r\n", body_len) != 0)
        return false;

    /* Only now: a request refused above leaves an idle connection idle, and
     * its timer is what closes it before the server does. */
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
        /* Give back what the last response needed.
         *
         * Not at the start of the next request, which is where it belongs
         * until you notice that a callback is allowed to start one from inside
         * itself -- see http_chunk_fn, and drain_to_caller, which trims before
         * calling for exactly that reason. The bytes such a callback is still
         * reading live in these buffers, so freeing them there would pull the
         * response out from under the code reading it. Here, between requests,
         * nothing that could be pointing into them is on the stack. */
        buf_reset(&hc->head);
        buf_reset(&hc->in);
        buf_reset(&hc->out_body);
        buf_shrink(&hc->head, HTTP_KEEP_BYTES);
        buf_shrink(&hc->in, HTTP_KEEP_BYTES);
        buf_shrink(&hc->out_body, HTTP_KEEP_BYTES);
        return;
    }

    if (now_ms >= hc->deadline_ms) {
        /* What came while the process was not running is read after this
         * is judged: put off once, for the loop to read it (conn.h). */
        if (!hc->late_look && conn_has_news(hc->c)) {
            hc->late_look   = true;
            hc->deadline_ms = now_ms + hc->request_timeout_ms;
            return;
        }
        if (hc->phase == HP_SENDING && hc->in.len) {
            /* The peer answered early and then neither read the rest of the
             * upload nor hung up. What it said is the verdict, if it is all
             * there; the deadline only ends the wait for it to finish
             * listening. */
            uint32_t seq = hc->seq;
            hc->phase    = HP_RECEIVING;
            try_recv(hc);
            if (hc->seq != seq || hc->phase != HP_RECEIVING)
                return;
        }
        /* Still connecting, or in the handshake: the address's failure, as
         * the connection's own deadline would have made it -- which a
         * request deadline shorter than that one always comes before. Ended
         * as a request that went unanswered, the next attempt went back to
         * the same address, however many others the name has. */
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
