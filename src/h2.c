#include "h2.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "log.h"
#include "util.h"

#if LOGAGENT_HAVE_H2

#include <nghttp2/nghttp2.h>

#include "conn.h"
#include "h2limits.h"

static constexpr int H2_ERR_MAX = 256;
/* Long enough for conn's own host ceiling plus ":65535". conn keeps that
 * ceiling to itself, so this is a separate number that has to be at least as
 * large -- an authority is only ever built from a host conn already accepted. */
static constexpr int H2_AUTHORITY_MAX         = 288;
static constexpr int H2_MAX_HEADERS           = 64; /* response headers and trailers together */
/* Of those, the slots kept back for the headers that carry the call's answer;
 * see header_is_the_verdict. One per name, so they cannot crowd each other
 * out either. */
static constexpr int H2_VERDICT_SLOTS         = 4;
/* The most a request may carry: what grpc.c builds at its fullest -- eight of
 * its own plus GRPC_MAX_METADATA -- and the two pseudo-headers added here. */
static constexpr int H2_MAX_REQ_HEADERS       = 32;
static constexpr int H2_MAX_BODY_SEGS         = 4;
/* The CONTINUATION frames one header block may take: enough for a field of
 * H2_MAX_FIELD_BYTES in frames of 16 KiB -- the frame size this client
 * leaves at its default -- and the rest of the block beside it. nghttp2's own
 * is 8, a block of 144 KiB. */
static constexpr size_t H2_MAX_CONTINUATIONS = H2_MAX_FIELD_BYTES / 16384 + 16;
static constexpr int H2_READ_CHUNK            = 8192;
static constexpr int H2_DEFAULT_TIMEOUT       = 30000;
static constexpr unsigned H2_DEFAULT_MAX_RESP = 256u * 1024u;
/* Buffers are trimmed back to this while idle, so a single large batch does
 * not keep its working set for the life of the process. */
static constexpr unsigned H2_KEEP_BYTES = 16u * 1024u;

/* Offered by ALPN and required. Static, because mbedTLS keeps the array by
 * pointer for the life of the TLS configuration -- conn_config says so. */
static const char *const H2_ALPN[] = { "h2", nullptr };

/* A header held as offsets rather than pointers: the text they name lives in a
 * buf that moves as it grows, and a pointer taken before the next append would
 * be a use-after-realloc. They become pointers once, at completion, when
 * nothing more will be appended. */
typedef struct {
    uint32_t name_off;
    uint32_t value_off;
    bool     sensitive; /* request headers only: see h2_header */
} hdr_slot;

typedef enum {
    HP_IDLE = 0,  /* nothing in flight */
    HP_CONNECTING, /* a request is waiting for the connection */
    HP_ACTIVE      /* submitted; waiting for the stream to close */
} h2_phase;

struct h2_client {
    evloop *loop;
    conn   *c;

    nghttp2_session *sess;

    uint32_t request_timeout_ms;
    size_t   max_response_bytes;
    char     authority[H2_AUTHORITY_MAX]; /* host:port, for :authority */
    char     scheme[8];

    h2_phase phase;
    int32_t  stream_id;
    uint64_t deadline_ms;
    bool     late_look; /* the deadline was put off once (conn_has_news) */

    /* Bumped by every request and by h2_disconnect(). A done callback is
     * allowed to start the next request, so every frame that unwinds after
     * one compares this before touching anything. Same device as http.c. */
    uint32_t seq;

    /* Outbound: nghttp2's own serialized bytes, written straight to the
     * conn. The library says the block it hands back stays valid until the
     * next mem_send2, and nothing here calls that again until this one has
     * been written in full -- so there is no second copy of a batch, and the
     * pointer conn_write pins after a CONN_AGAIN (conn.h, note 1) is the same
     * one on every retry because it is not ours to move. */
    const uint8_t *out;
    size_t         out_len;
    size_t         out_sent;
    /* Whether that block carries the request's body. Only its bytes taken
     * by the server move the deadline: the rest is the connection's own
     * upkeep -- acknowledgements of the server's PINGs and SETTINGS, window
     * updates for what it sends -- which a server can make the client write
     * as often as it likes without ever answering the call. body_read sets
     * `body_served` while nghttp2 builds the block it is about to hand back. */
    bool out_is_body;
    bool body_served;

    /* The request: headers copied (submission may be deferred until the
     * connection is up, and the caller's array is a stack local), body
     * borrowed (it is a whole encoded batch, and copying it would undo the
     * point of the sink's retry). */
    buf      req_text;
    hdr_slot req_hdr[H2_MAX_REQ_HEADERS];
    uint32_t req_hdr_count;
    h2_slice body[H2_MAX_BODY_SEGS];
    uint32_t body_segs;
    uint32_t body_seg;  /* the piece being read from */
    size_t   body_off;  /* how far into it */
    size_t   body_len;  /* the total, for deciding there is a body at all */

    /* Inbound. */
    buf       in;
    buf       hdr_text;
    hdr_slot  hdr[H2_MAX_HEADERS];
    uint32_t  hdr_count;
    h2_header view[H2_MAX_HEADERS];
    int       status;
    bool      overflowed;
    /* The stream ended inside an nghttp2 callback; settled once the library
     * call that ran it has returned -- see settle_if_closed(). */
    bool      closed;
    uint32_t  close_code;
    /* The error the agent's own RST_STREAM or GOAWAY carried, sent by nghttp2
     * because of something the server sent: the client never ends a stream
     * or a connection for any other reason. Whatever the transport says
     * after it -- the server hanging up, mostly -- is the consequence. */
    uint32_t  refused_code;
    /* The server's half of the stream has ended: its answer is all here,
     * though the stream stays open while the request is still going out. */
    bool      answered;

    h2_done_fn done;
    void      *ud;
    char       err[H2_ERR_MAX];

    /* Ends a session that has had no stream for idle_timeout_ms: the client
     * is always the side that ends one (CONN_IDLE_TIMEOUT_MS says why).
     * Armed when a request leaves the session up, disarmed by the next
     * request and by every disconnect. Absent for a client with no loop. */
    loop_timer *idle_timer;
    uint32_t    idle_timeout_ms;
};

/* ------------------------------------------------------------ completion -- */

static void materialize(h2_client *hc)
{
    for (uint32_t i = 0; i < hc->hdr_count; i++) {
        hc->view[i].name  = hc->hdr_text.p + hc->hdr[i].name_off;
        hc->view[i].value = hc->hdr_text.p + hc->hdr[i].value_off;
    }
}

/* Hands the caller one verdict and forgets the request. Called exactly once
 * per accepted request, from wherever the stream ends. */
static void finish(h2_client *hc, bool ok, const char *error, net_failure why)
{
    if (hc->phase == HP_IDLE)
        return;

    h2_done_fn done = hc->done;
    void      *ud   = hc->ud;

    hc->phase     = HP_IDLE;
    hc->stream_id = -1;
    hc->done      = nullptr;
    hc->body_segs = 0;
    hc->body_len  = 0;

    materialize(hc);

    /* Before the callback, which may start the next request and disarm it. */
    if (hc->idle_timer && hc->sess && conn_state_of(hc->c) == CONN_READY)
        loop_timer_set(hc->loop, hc->idle_timer, hc->idle_timeout_ms);

    bool        cut = ok && hc->overflowed;
    h2_response r   = {
        .ok           = ok,
        .status       = hc->status,
        .body         = hc->in.len && !cut ? hc->in.p : "",
        .body_len     = cut ? 0 : hc->in.len,
        .error        = error,
        .failure      = why,
        .oversize     = cut,
        .headers      = hc->view,
        .header_count = hc->hdr_count,
    };
    if (done)
        done(ud, &r);
}

LA_PRINTF(3, 4) static void finish_error(h2_client *hc, net_failure why, const char *fmt, ...);

static void finish_error(h2_client *hc, net_failure why, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(hc->err, sizeof(hc->err), fmt, ap);
    va_end(ap);

    if (hc->refused_code == NGHTTP2_COMPRESSION_ERROR)
        snprintf(hc->err, sizeof(hc->err),
                 "the server's headers could not be decoded -- a field longer than %u KiB, the "
                 "most the agent reads, or not HPACK at all -- and the agent ended the connection",
                 (unsigned)(H2_MAX_FIELD_BYTES / 1024));
    else if (hc->refused_code != NGHTTP2_NO_ERROR)
        snprintf(hc->err, sizeof(hc->err),
                 "the server broke HTTP/2 (%s) and the agent ended the connection",
                 nghttp2_http2_strerror(hc->refused_code));
    if (hc->refused_code != NGHTTP2_NO_ERROR)
        why = NET_FAIL_ANSWER;

    /* Whatever ended the connection, an answer that was already whole is the
     * verdict. A server may answer before it has the whole request and hang
     * up without reading the rest; taken for no answer, a request it took
     * would go again and be stored twice, and one it refused go for ever. */
    bool answered = hc->answered && hc->phase == HP_ACTIVE;
    if (answered)
        log_debug("h2: %s after the whole answer", hc->err);

    /* The session's state is unknown after a transport failure and a half-read
     * frame stream cannot be resumed, so the connection goes with the request.
     * Dropped before the callback, so a request started from inside it opens a
     * fresh one rather than inheriting this. */
    h2_disconnect(hc);
    finish(hc, answered, answered ? nullptr : hc->err, answered ? NET_FAIL_NONE : why);
}

/* The connection failed, and says where. */
static void finish_conn_error(h2_client *hc)
{
    net_failure why = conn_failure(hc->c);
    finish_error(hc, why != NET_FAIL_NONE ? why : NET_FAIL_CONNECTION, "%s", conn_error(hc->c));
}

/* The verdict a closed stream reached, delivered once nghttp2 is not on the
 * stack. on_stream_close() only records it: it runs inside mem_recv2 or
 * mem_send2, and the library goes on using the session after the callback
 * returns -- closing the stream's bookkeeping, walking the stream list on a
 * GOAWAY. Tearing the session down from in there -- which finish_error()
 * does -- would be a use-after-free on every RST_STREAM and every GOAWAY that
 * refuses the active stream. Deferring it also makes true what the done callback is
 * promised: that it may start the next request, which would otherwise re-enter
 * mem_recv2 from inside its own callback.
 *
 * True when a verdict was delivered; the caller re-checks seq and the session
 * before touching either. */
static bool settle_if_closed(h2_client *hc)
{
    if (!hc->closed)
        return false;
    hc->closed = false;
    if (hc->phase != HP_ACTIVE)
        return false;

    if (hc->close_code != NGHTTP2_NO_ERROR) {
        /* REFUSED_STREAM in particular means the server never looked at it --
         * a GOAWAY landed first -- which is exactly the case the caller may
         * safely resend, and false here is how that is said. */
        finish_error(hc, NET_FAIL_CONNECTION, "stream reset by %s",
                     nghttp2_http2_strerror(hc->close_code));
        return true;
    }
    /* NO_ERROR ends a stream whose answer is whole. Before any of it, the
     * server answered nothing and may never have read the request: no
     * verdict, as for any other reset. */
    if (!hc->status) {
        finish_error(hc, NET_FAIL_CONNECTION, "the server ended the stream without an answer");
        return true;
    }
    finish(hc, true, nullptr, NET_FAIL_NONE);
    return true;
}

/* ------------------------------------------------------------- callbacks -- */

/* Whether dropping this one would throw away the answer rather than a detail.
 * Trailers arrive last, so a peer or proxy that sends enough headers pushes
 * grpc-status off the end -- and a call with no grpc-status is reported
 * INTERNAL, which the OTLP sink treats as permanent. A batch the server
 * accepted is then dropped for a header count. */
static bool header_is_the_verdict(const uint8_t *name, size_t namelen)
{
    static const char *const KEEP[] = { "grpc-status", "grpc-message", "grpc-status-details-bin",
                                        ":status" };
    for (size_t i = 0; i < _Countof(KEEP); i++)
        if (namelen == strlen(KEEP[i]) && memcmp(name, KEEP[i], namelen) == 0)
            return true;
    return false;
}

static int store_header(h2_client *hc, const uint8_t *name, size_t namelen, const uint8_t *value,
                        size_t valuelen)
{
    /* The last few slots are the verdict's. Everything else stops short of
     * them, so a peer that fills the table with its own headers cannot push
     * grpc-status and its companions off the end -- there are exactly as many
     * reserved slots as there are names that carry an answer. */
    size_t cap = header_is_the_verdict(name, namelen) ? (size_t)H2_MAX_HEADERS
                                                      : (size_t)H2_MAX_HEADERS - H2_VERDICT_SLOTS;
    if (hc->hdr_count >= cap)
        return 0;

    size_t   name_off  = hc->hdr_text.len;
    if (buf_append(&hc->hdr_text, name, namelen) != 0 || buf_putc(&hc->hdr_text, '\0') != 0)
        return -1;
    size_t   value_off = hc->hdr_text.len;
    if (buf_append(&hc->hdr_text, value, valuelen) != 0 || buf_putc(&hc->hdr_text, '\0') != 0)
        return -1;

    hc->hdr[hc->hdr_count].name_off  = (uint32_t)name_off;
    hc->hdr[hc->hdr_count].value_off = (uint32_t)value_off;
    hc->hdr_count++;
    return 0;
}

static int on_header(nghttp2_session *s, const nghttp2_frame *frame, const uint8_t *name,
                     size_t namelen, const uint8_t *value, size_t valuelen, uint8_t flags,
                     void *ud)
{
    (void)s;
    (void)flags;
    h2_client *hc = ud;

    if (frame->hd.stream_id != hc->stream_id)
        return 0;

    if (namelen == 7 && memcmp(name, ":status", 7) == 0) {
        int st = 0;
        for (size_t i = 0; i < valuelen && value[i] >= '0' && value[i] <= '9'; i++)
            st = st * 10 + (value[i] - '0');
        hc->status = st;
    }
    return store_header(hc, name, namelen, value, valuelen) == 0
               ? 0
               : NGHTTP2_ERR_CALLBACK_FAILURE;
}

static int on_data_chunk(nghttp2_session *s, uint8_t flags, int32_t stream_id,
                         const uint8_t *data, size_t len, void *ud)
{
    (void)s;
    (void)flags;
    h2_client *hc = ud;

    if (stream_id != hc->stream_id)
        return 0;

    if (hc->overflowed || hc->in.len + len > hc->max_response_bytes) {
        /* Longer than this client keeps. The rest is let go, not the stream:
         * what decides a gRPC call is in the trailers behind the message,
         * and a stream reset here leaves a verdict that was given unheard --
         * a refusal sent again for ever, an acceptance stored twice. What is
         * let go is bounded all the same: the deadline counts from the last
         * byte the server took, not the last it sent. */
        hc->overflowed = true;
        return 0;
    }
    return buf_append(&hc->in, data, len) == 0 ? 0 : NGHTTP2_ERR_CALLBACK_FAILURE;
}

/* What nghttp2 said for the agent about what the server sent (refused_code). */
static int on_frame_send(nghttp2_session *s, const nghttp2_frame *frame, void *ud)
{
    (void)s;
    h2_client *hc   = ud;
    uint32_t   code = NGHTTP2_NO_ERROR;
    if (frame->hd.type == NGHTTP2_RST_STREAM && frame->hd.stream_id == hc->stream_id)
        code = frame->rst_stream.error_code;
    else if (frame->hd.type == NGHTTP2_GOAWAY)
        code = frame->goaway.error_code;
    if (hc->refused_code == NGHTTP2_NO_ERROR)
        hc->refused_code = code;
    return 0;
}

/* The end of the server's half of the stream (finish_error). */
static int on_frame_recv(nghttp2_session *s, const nghttp2_frame *frame, void *ud)
{
    (void)s;
    h2_client *hc = ud;
    if (frame->hd.stream_id == hc->stream_id && hc->phase == HP_ACTIVE &&
        (frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM))
        hc->answered = true;
    return 0;
}

static int on_stream_close(nghttp2_session *s, int32_t stream_id, uint32_t error_code, void *ud)
{
    (void)s;
    h2_client *hc = ud;

    if (stream_id != hc->stream_id || hc->phase != HP_ACTIVE)
        return 0;

    /* Recorded, not settled: the library is still using the session. */
    hc->closed     = true;
    hc->close_code = error_code;
    return 0;
}

static nghttp2_ssize body_read(nghttp2_session *s, int32_t stream_id, uint8_t *out, size_t length,
                               uint32_t *data_flags, nghttp2_data_source *src, void *ud)
{
    (void)s;
    (void)stream_id;
    (void)src;
    h2_client *hc   = ud;
    hc->body_served = true;

    /* Fills as much of nghttp2's frame buffer as the pieces have left. The
     * copy is into the frame it is about to send, so it happens once per
     * 16 KB of batch and never duplicates the batch itself. */
    size_t written = 0;
    while (written < length && hc->body_seg < hc->body_segs) {
        const h2_slice *seg  = &hc->body[hc->body_seg];
        size_t          left = seg->len - hc->body_off;
        size_t          n    = length - written;
        if (n > left)
            n = left;
        if (n) {
            memcpy(out + written, seg->p + hc->body_off, n);
            written += n;
            hc->body_off += n;
        }
        if (hc->body_off == seg->len) {
            hc->body_seg++;
            hc->body_off = 0;
        }
    }
    if (hc->body_seg >= hc->body_segs)
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)written;
}

/* --------------------------------------------------------------- session -- */

static bool session_start(h2_client *hc)
{
    nghttp2_session_callbacks *cbs = nullptr;
    if (nghttp2_session_callbacks_new(&cbs) != 0) {
        finish_error(hc, NET_FAIL_LOCAL, "http/2: out of memory");
        return false;
    }
    nghttp2_session_callbacks_set_on_header_callback(cbs, on_header);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, on_data_chunk);
    nghttp2_session_callbacks_set_on_stream_close_callback(cbs, on_stream_close);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, on_frame_recv);
    nghttp2_session_callbacks_set_on_frame_send_callback(cbs, on_frame_send);

    nghttp2_option *opt = nullptr;
    if (nghttp2_option_new(&opt) != 0) {
        nghttp2_session_callbacks_del(cbs);
        finish_error(hc, NET_FAIL_LOCAL, "http/2: out of memory");
        return false;
    }
    nghttp2_option_set_max_continuations(opt, H2_MAX_CONTINUATIONS);

    hc->refused_code = NGHTTP2_NO_ERROR;
    int rv           = nghttp2_session_client_new2(&hc->sess, cbs, hc, opt);
    nghttp2_option_del(opt);
    nghttp2_session_callbacks_del(cbs);
    if (rv != 0) {
        hc->sess = nullptr;
        finish_error(hc, NET_FAIL_LOCAL, "http/2: %s", nghttp2_strerror(rv));
        return false;
    }

    /* One stream at a time is the whole design, and saying so lets the server
     * size its own bookkeeping accordingly. The window is raised from the
     * 64 KB default because a verdict arrives in one burst and a client that
     * has to WINDOW_UPDATE its way through it pays a round trip to say so;
     * push is refused because there is nothing here to push to. */
    const nghttp2_settings_entry iv[] = {
        { NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 1 },
        { NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 1u << 20 },
        { NGHTTP2_SETTINGS_ENABLE_PUSH, 0 },
    };
    rv = nghttp2_submit_settings(hc->sess, NGHTTP2_FLAG_NONE, iv, _Countof(iv));
    if (rv != 0) {
        finish_error(hc, NET_FAIL_LOCAL, "http/2 settings: %s", nghttp2_strerror(rv));
        return false;
    }
    return true;
}

static void session_stop(h2_client *hc)
{
    if (hc->sess) {
        nghttp2_session_del(hc->sess);
        hc->sess = nullptr;
    }
}

/* ------------------------------------------------------------------ pump -- */

/* Returns false when the request has been settled and the caller must not
 * touch this client again on this pass. */
static bool pump_send(h2_client *hc, uint32_t seq)
{
    for (;;) {
        /* Only ask for the next block once this one is gone: asking earlier
         * would invalidate the bytes a blocked write is still pointing at. */
        if (hc->out_sent == hc->out_len) {
            hc->body_served     = false;
            const uint8_t *data = nullptr;
            nghttp2_ssize  n    = nghttp2_session_mem_send2(hc->sess, &data);
            if (n < 0) {
                finish_error(hc, NET_FAIL_LOCAL, "http/2: %s", nghttp2_strerror((int)n));
                return false;
            }
            /* Taken before settling: nghttp2 counts the block as sent, and
             * a done callback that starts the next request from inside the
             * settle would otherwise leave it -- a PING or SETTINGS
             * acknowledgement, a WINDOW_UPDATE -- unwritten for good. A
             * nested pump finds out_sent short of out_len and writes it
             * first. Serialising our own RST_STREAM closes the stream from
             * inside this call, and the block may then belong to a session
             * the verdict tore down, which h2_disconnect() forgets. */
            hc->out         = data;
            hc->out_len     = (size_t)n;
            hc->out_sent    = 0;
            hc->out_is_body = hc->body_served;
            if (settle_if_closed(hc) && (hc->seq != seq || !hc->sess))
                return false;
            if (n == 0) {
                hc->out      = nullptr;
                hc->out_len  = 0;
                hc->out_sent = 0;
                conn_want_write(hc->c, false);
                return true;
            }
            hc->out      = data;
            hc->out_len  = (size_t)n;
            hc->out_sent = 0;
        }

        ssize_t w = conn_write(hc->c, hc->out + hc->out_sent, hc->out_len - hc->out_sent);
        if (w == CONN_AGAIN) {
            conn_want_write(hc->c, true);
            return true;
        }
        if (w < 0) {
            finish_conn_error(hc);
            return false;
        }
        hc->out_sent += (size_t)w;
        /* The deadline counts from the last byte of the body the server
         * took, as the HTTP/1.1 client's does: a timeout on the server's
         * silence rather than on the whole exchange, so a large batch over a
         * slow link is not cut off mid-upload on every attempt. */
        if (hc->out_is_body) {
            hc->deadline_ms = now_mono_ms() + hc->request_timeout_ms;
            hc->late_look   = false;
        }
        if (hc->seq != seq)
            return false;
    }
}

static bool pump_recv(h2_client *hc, uint32_t seq)
{
    uint8_t chunk[H2_READ_CHUNK];
    for (;;) {
        ssize_t n = conn_read(hc->c, chunk, sizeof chunk);
        if (n == CONN_AGAIN)
            return true;
        if (n == CONN_EOF) {
            finish_error(hc, NET_FAIL_CONNECTION,
                         "the connection was closed before the response finished");
            return false;
        }
        if (n < 0) {
            finish_conn_error(hc);
            return false;
        }

        nghttp2_ssize rv = nghttp2_session_mem_recv2(hc->sess, chunk, (size_t)n);
        if (rv < 0) {
            /* Frames that are not HTTP/2, or more of them than a peer may
             * send: not an answer. */
            finish_error(hc, (int)rv == NGHTTP2_ERR_NOMEM ? NET_FAIL_LOCAL : NET_FAIL_ANSWER,
                         "http/2: %s", nghttp2_strerror((int)rv));
            return false;
        }
        /* The stream may have ended in there. Settling it may hand the done
         * callback a new request, after which nothing here is ours. */
        if (settle_if_closed(hc) && (hc->seq != seq || !hc->sess))
            return false;
        /* An idle session keeps reading: what arrived may have been a PING
         * or a SETTINGS, whose acknowledgement pump_send() then writes. Left
         * unread until the next request, a server that pings its idle
         * connections and expects an answer closes them. */
    }
}

/* Both ways, then whether the session is over: one the server broke the
 * protocol on, nghttp2 ends with a GOAWAY of its own and then neither reads
 * nor writes, and the call on it will never be answered -- failed now, not
 * at its deadline. */
static void pump(h2_client *hc, uint32_t seq)
{
    if (!pump_recv(hc, seq) || !pump_send(hc, seq) || hc->seq != seq || !hc->sess)
        return;
    if (nghttp2_session_want_read(hc->sess) || nghttp2_session_want_write(hc->sess))
        return;
    if (hc->phase == HP_ACTIVE)
        finish_error(hc, NET_FAIL_CONNECTION, "http/2: the session ended with the call on it");
    else
        h2_disconnect(hc);
}

static bool submit(h2_client *hc)
{
    nghttp2_nv nva[H2_MAX_REQ_HEADERS];

    for (uint32_t i = 0; i < hc->req_hdr_count; i++) {
        char  *name  = hc->req_text.p + hc->req_hdr[i].name_off;
        char  *value = hc->req_text.p + hc->req_hdr[i].value_off;
        nva[i].name  = (uint8_t *)name;
        nva[i].value = (uint8_t *)value;
        nva[i].namelen  = strlen(name);
        nva[i].valuelen = strlen(value);
        /* A credential is exactly what HPACK's never-indexed flag is for:
         * without it the credential is copied into a compression table that
         * outlives the request and is shared with every later one. The name
         * as the caller spelled it: nghttp2 lower-cases it after this. */
        nva[i].flags = (hc->req_hdr[i].sensitive || strcasecmp(name, "authorization") == 0)
                           ? NGHTTP2_NV_FLAG_NO_INDEX
                           : NGHTTP2_NV_FLAG_NONE;
    }

    nghttp2_data_provider2 prd = {
        .source        = { .ptr = hc },
        .read_callback = body_read,
    };

    hc->body_seg = 0;
    hc->body_off = 0;
    int32_t sid  = nghttp2_submit_request2(hc->sess, nullptr, nva, hc->req_hdr_count,
                                           hc->body_len ? &prd : nullptr, hc);
    if (sid < 0) {
        finish_error(hc, NET_FAIL_LOCAL, "http/2 submit: %s", nghttp2_strerror(sid));
        return false;
    }
    hc->stream_id = sid;
    hc->phase     = HP_ACTIVE;
    return true;
}

static void on_conn_event(void *ud)
{
    h2_client *hc  = ud;
    uint32_t   seq = hc->seq;

    if (conn_state_of(hc->c) == CONN_FAILED) {
        finish_conn_error(hc);
        return;
    }
    if (conn_state_of(hc->c) != CONN_READY)
        return;

    if (!hc->sess && !session_start(hc))
        return;
    if (hc->phase == HP_CONNECTING && !submit(hc))
        return;

    pump(hc, seq);
}

/* A GOAWAY first, so the server reads the end as one rather than as a lost
 * connection, then the connection goes whether or not it got out. */
static void end_session(h2_client *hc)
{
    if (nghttp2_session_terminate_session(hc->sess, NGHTTP2_NO_ERROR) == 0)
        (void)pump_send(hc, hc->seq);
    conn_close_notify(hc->c);
    h2_disconnect(hc);
}

static void on_idle(void *ud)
{
    h2_client *hc = ud;
    if (hc->phase != HP_IDLE || !hc->sess || conn_state_of(hc->c) != CONN_READY)
        return;
    log_debug("h2: ending the session with %s, unused since its last request", hc->authority);
    end_session(hc);
}

/* ------------------------------------------------------------------- API -- */

bool h2_available(void)
{
    return true;
}

h2_client *h2_new(evloop *l, const h2_config *cfg)
{
    h2_client *hc = calloc(1, sizeof(*hc));
    if (!hc)
        return nullptr;

    hc->loop               = l;
    hc->stream_id          = -1;
    hc->request_timeout_ms = cfg->request_timeout_ms ? cfg->request_timeout_ms : H2_DEFAULT_TIMEOUT;
    hc->max_response_bytes = cfg->max_response_bytes ? cfg->max_response_bytes
                                                     : H2_DEFAULT_MAX_RESP;
    hc->idle_timeout_ms    = cfg->idle_timeout_ms ? cfg->idle_timeout_ms : CONN_IDLE_TIMEOUT_MS;

    str_copy(hc->scheme, sizeof(hc->scheme), cfg->tls ? "https" : "http");
    /* The port is left out when it is the scheme's own, which is what RFC 9113
     * says an authority should look like and, more to the point, what servers
     * route on: Google's gRPC frontend answers 404 to a request whose
     * :authority says "logging.googleapis.com:443", because that is a
     * different name than the one its services are registered under. The
     * HTTP/1.1 client's Host header has always carried the port and has always
     * been accepted, which is why this only shows up here. */
    bool        default_port = cfg->port == (cfg->tls ? 443 : 80);
    const char *host         = cfg->host ? cfg->host : "";
    /* An IPv6 literal goes back into the brackets the URL parser took off. */
    bool v6 = strchr(host, ':') != nullptr;
    if (default_port)
        snprintf(hc->authority, sizeof(hc->authority), v6 ? "[%s]" : "%s", host);
    else
        snprintf(hc->authority, sizeof(hc->authority), v6 ? "[%s]:%u" : "%s:%u", host,
                 (unsigned)cfg->port);

    const conn_config cc = {
        .host               = cfg->host,
        .port               = cfg->port,
        .tls                = cfg->tls,
        .ca_file            = cfg->ca_file,
        .ca_pem             = cfg->ca_pem,
        .insecure           = cfg->insecure,
        .alpn               = cfg->tls ? H2_ALPN : nullptr,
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

void h2_free(h2_client *hc)
{
    if (!hc)
        return;
    if (hc->idle_timer)
        loop_timer_cancel(hc->loop, hc->idle_timer);
    session_stop(hc);
    conn_free(hc->c);
    buf_free(&hc->in);
    buf_free(&hc->hdr_text);
    buf_free(&hc->req_text);
    free(hc);
}

void h2_disconnect(h2_client *hc)
{
    /* Order matters: the pending block belongs to the session, so it stops
     * being a valid pointer the moment the session is gone. */
    session_stop(hc);
    hc->out      = nullptr;
    hc->out_len  = 0;
    hc->out_sent = 0;
    conn_close(hc->c);
    if (hc->idle_timer)
        loop_timer_disarm(hc->loop, hc->idle_timer);
    hc->seq++;
}

static bool add_req_header(h2_client *hc, const char *name, const char *value, bool sensitive)
{
    if (hc->req_hdr_count >= H2_MAX_REQ_HEADERS)
        return false;
    /* Nothing here may contain a NUL or a newline: nghttp2 rejects malformed
     * names and values itself, but the copy below is NUL-terminated and a name
     * carrying one would be silently truncated rather than refused. */
    size_t name_off = hc->req_text.len;
    if (buf_append(&hc->req_text, name, strlen(name)) != 0 || buf_putc(&hc->req_text, '\0') != 0)
        return false;
    size_t value_off = hc->req_text.len;
    if (buf_append(&hc->req_text, value, strlen(value)) != 0 || buf_putc(&hc->req_text, '\0') != 0)
        return false;

    hc->req_hdr[hc->req_hdr_count].name_off  = (uint32_t)name_off;
    hc->req_hdr[hc->req_hdr_count].value_off = (uint32_t)value_off;
    hc->req_hdr[hc->req_hdr_count].sensitive = sensitive;
    hc->req_hdr_count++;
    return true;
}

static bool has_header(const h2_header *hdrs, uint32_t nh, const char *name)
{
    for (uint32_t i = 0; i < nh; i++)
        if (strcmp(hdrs[i].name, name) == 0)
            return true;
    return false;
}

bool h2_idle(const h2_client *hc)
{
    return hc->phase == HP_IDLE;
}

bool h2_request(h2_client *hc, const h2_header *headers, uint32_t nh, const h2_slice *body,
                uint32_t nseg, h2_done_fn done, void *ud)
{
    if (hc->phase != HP_IDLE || nseg > H2_MAX_BODY_SEGS)
        return false;

    hc->seq++;
    hc->status     = 0;
    hc->overflowed = false;
    hc->closed     = false;
    hc->answered   = false;
    hc->hdr_count  = 0;
    hc->req_hdr_count = 0;
    buf_reset(&hc->in);
    buf_reset(&hc->hdr_text);
    buf_reset(&hc->req_text);

    /* Pseudo-headers must precede the rest, which is why the two the caller
     * usually leaves to us are added first and the caller's own follow. */
    if (!has_header(headers, nh, ":scheme") && !add_req_header(hc, ":scheme", hc->scheme, false))
        return false;
    if (!has_header(headers, nh, ":authority") &&
        !add_req_header(hc, ":authority", hc->authority, false))
        return false;
    for (uint32_t i = 0; i < nh; i++) {
        if (headers[i].name[0] != ':')
            continue;
        if (!add_req_header(hc, headers[i].name, headers[i].value, headers[i].sensitive))
            return false;
    }
    for (uint32_t i = 0; i < nh; i++) {
        if (headers[i].name[0] == ':')
            continue;
        if (!add_req_header(hc, headers[i].name, headers[i].value, headers[i].sensitive))
            return false;
    }

    /* Only now: a request refused above leaves an idle connection idle, and
     * its timer is what closes it before the server does. */
    if (hc->idle_timer)
        loop_timer_disarm(hc->loop, hc->idle_timer);

    hc->body_segs = nseg;
    hc->body_len  = 0;
    hc->body_seg  = 0;
    hc->body_off  = 0;
    for (uint32_t i = 0; i < nseg; i++) {
        hc->body[i] = body[i];
        hc->body_len += body[i].len;
    }
    hc->done      = done;
    hc->ud        = ud;
    hc->deadline_ms = now_mono_ms() + hc->request_timeout_ms;
    hc->late_look   = false;

    /* A peer that sent GOAWAY will refuse the next stream, and nghttp2 knows
     * it before we ask. Without this the batch is submitted, refused, reported
     * as a failure and retried on a fresh connection -- which works, and costs
     * an error line and a round trip for something that was never in doubt.
     * Google closes long-lived connections on its own schedule, so this is a
     * routine event rather than a rare one. */
    if (hc->sess && !nghttp2_session_check_request_allowed(hc->sess))
        h2_disconnect(hc);
    /* And one that has carried enough goes before its peer asks for new
     * keys (conn_worn). */
    if (hc->sess && conn_state_of(hc->c) == CONN_READY && conn_worn(hc->c)) {
        log_debug("h2: ending the session with %s, which has carried enough", hc->authority);
        end_session(hc);
    }

    if (conn_state_of(hc->c) == CONN_READY && hc->sess) {
        hc->phase = HP_ACTIVE;
        if (!submit(hc))
            return true; /* done() has already fired with the failure */
        pump(hc, hc->seq);
        return true;
    }

    hc->phase = HP_CONNECTING;
    if (conn_state_of(hc->c) != CONN_CONNECTING && conn_state_of(hc->c) != CONN_HANDSHAKING &&
        conn_open(hc->c) != 0) {
        finish_conn_error(hc);
        return true;
    }
    return true;
}

uint64_t h2_tick(h2_client *hc, uint64_t now_ms)
{
    conn_tick(hc->c, now_ms);

    if (hc->phase == HP_IDLE) {
        /* Trimmed here rather than at the start of the next request, because
         * the caller may still be reading the response these hold. */
        buf_reset(&hc->in);
        buf_reset(&hc->hdr_text);
        buf_shrink(&hc->in, H2_KEEP_BYTES);
        buf_shrink(&hc->hdr_text, H2_KEEP_BYTES);
        return 60000;
    }

    if (now_ms >= hc->deadline_ms && !hc->late_look && conn_has_news(hc->c)) {
        /* What came while the process was not running is read after this
         * is judged: put off once, for the loop to read it (conn.h). */
        hc->late_look   = true;
        hc->deadline_ms = now_ms + hc->request_timeout_ms;
    }
    if (now_ms >= hc->deadline_ms) {
        /* Still connecting, or in the handshake: the address's failure, as
         * the connection's own deadline would have made it, so that the
         * next attempt starts at the name's next address (conn.h). */
        if (hc->phase == HP_CONNECTING && conn_give_up(hc->c, hc->request_timeout_ms)) {
            finish_conn_error(hc);
            return 60000;
        }
        finish_error(hc, NET_FAIL_TIMEOUT, "no response within %ums", hc->request_timeout_ms);
        return 60000;
    }
    return hc->deadline_ms - now_ms;
}

const char *h2_header_last(const h2_response *r, const char *name)
{
    const char *found = nullptr;
    for (uint32_t i = 0; i < r->header_count; i++)
        if (strcmp(r->headers[i].name, name) == 0)
            found = r->headers[i].value;
    return found;
}

#else /* !LOGAGENT_HAVE_H2 */

bool h2_available(void)
{
    return false;
}

h2_client *h2_new(evloop *l, const h2_config *cfg)
{
    (void)l;
    (void)cfg;
    return nullptr;
}

void h2_free(h2_client *hc)
{
    (void)hc;
}

bool h2_idle(const h2_client *hc)
{
    (void)hc;
    return false;
}

bool h2_request(h2_client *hc, const h2_header *headers, uint32_t nh, const h2_slice *body,
                uint32_t nseg, h2_done_fn done, void *ud)
{
    (void)hc;
    (void)headers;
    (void)nh;
    (void)body;
    (void)nseg;
    (void)done;
    (void)ud;
    return false;
}

uint64_t h2_tick(h2_client *hc, uint64_t now_ms)
{
    (void)hc;
    (void)now_ms;
    return 60000;
}

void h2_disconnect(h2_client *hc)
{
    (void)hc;
}

const char *h2_header_last(const h2_response *r, const char *name)
{
    (void)r;
    (void)name;
    return nullptr;
}

#endif /* LOGAGENT_HAVE_H2 */
