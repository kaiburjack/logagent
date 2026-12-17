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
/* conn's host ceiling plus ":65535"; must stay at least that large. */
static constexpr int H2_AUTHORITY_MAX         = 288;
static constexpr int H2_MAX_HEADERS           = 64; /* response headers and trailers together */
/* Of those, reserved for the result's headers (header_is_the_verdict). */
static constexpr int H2_VERDICT_SLOTS         = 4;
/* grpc.c's fullest request (8 + GRPC_MAX_METADATA) plus two pseudo-headers. */
static constexpr int H2_MAX_REQ_HEADERS       = 32;
static constexpr int H2_MAX_BODY_SEGS         = 4;
/* Enough for one H2_MAX_FIELD_BYTES field in 16 KiB frames; nghttp2's is 8. */
static constexpr size_t H2_MAX_CONTINUATIONS = H2_MAX_FIELD_BYTES / 16384 + 16;
static constexpr int H2_READ_CHUNK            = 8192;
static constexpr int H2_DEFAULT_TIMEOUT       = 30000;
static constexpr unsigned H2_DEFAULT_MAX_RESP = 256u * 1024u;
/* Idle buffers are trimmed to this, so one large batch does not hold memory. */
static constexpr unsigned H2_KEEP_BYTES = 16u * 1024u;

/* Offered by ALPN and required. Static: mbedTLS keeps the pointer. */
static const char *const H2_ALPN[] = { "h2", nullptr };

/* Offsets into a buf that moves as it grows; see materialize(). */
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

    /* Bumped by every request and by h2_disconnect(). A done callback may
     * start the next request, so code that unwinds after one checks this. */
    uint32_t seq;

    /* Outbound: nghttp2's serialized block, written straight to the conn.
     * Valid until the next mem_send2, which waits until it is fully written,
     * so a write pinned after CONN_AGAIN (conn.h) sees the same pointer. */
    const uint8_t *out;
    size_t         out_len;
    size_t         out_sent;
    /* Whether that block carries request body. Only body bytes move the
     * deadline: a server can make the client send acks forever without
     * responding. body_read sets body_served. */
    bool out_is_body;
    bool body_served;

    /* The request: headers copied (submission may wait for the connection,
     * and the caller's array is a stack local); body borrowed. */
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
    /* Ended in a callback; settle_if_closed() delivers it afterwards. */
    bool      closed;
    uint32_t  close_code;
    /* Error code of the RST_STREAM or GOAWAY nghttp2 sent over something the
     * server sent; later transport errors are its consequence. */
    uint32_t  refused_code;
    /* The server's half has ended: its response is complete. */
    bool      answered;

    h2_done_fn done;
    void      *ud;
    char       err[H2_ERR_MAX];

    /* Ends a session with no stream for idle_timeout_ms; the client always
     * ends it (CONN_IDLE_TIMEOUT_MS). Null without a loop. */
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

/* Hands over the result; exactly once per accepted request. */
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

    /* A complete response is the result however the connection ended (a
     * server may respond, then hang up without reading the rest). Else an
     * accepted batch is stored twice and a rejected one resent forever. */
    bool answered = hc->answered && hc->phase == HP_ACTIVE;
    if (answered)
        log_debug("h2: %s after the whole answer", hc->err);

    /* A half-read frame stream cannot be resumed, so the connection goes too,
     * before the callback, so a request started from it opens a new one. */
    h2_disconnect(hc);
    finish(hc, answered, answered ? nullptr : hc->err, answered ? NET_FAIL_NONE : why);
}

/* The connection failed, and says where. */
static void finish_conn_error(h2_client *hc)
{
    net_failure why = conn_failure(hc->c);
    finish_error(hc, why != NET_FAIL_NONE ? why : NET_FAIL_CONNECTION, "%s", conn_error(hc->c));
}

/* Delivers a closed stream's result once nghttp2 is off the stack:
 * on_stream_close() only records it, since tearing the session down inside a
 * callback would be a use-after-free on every RST_STREAM and refusing GOAWAY.
 * It also lets the done callback start a request without re-entering
 * mem_recv2. True when a result was delivered; the caller then re-checks seq
 * and the session. */
static bool settle_if_closed(h2_client *hc)
{
    if (!hc->closed)
        return false;
    hc->closed = false;
    if (hc->phase != HP_ACTIVE)
        return false;

    if (hc->close_code != NGHTTP2_NO_ERROR) {
        /* REFUSED_STREAM means the server never looked at it (a GOAWAY came
         * first): exactly what the caller may safely resend, so ok is false. */
        finish_error(hc, NET_FAIL_CONNECTION, "stream reset by %s",
                     nghttp2_http2_strerror(hc->close_code));
        return true;
    }
    /* NO_ERROR before any response: the server may never have read the
     * request, so no result, as for a reset. */
    if (!hc->status) {
        finish_error(hc, NET_FAIL_CONNECTION, "the server ended the stream without an answer");
        return true;
    }
    finish(hc, true, nullptr, NET_FAIL_NONE);
    return true;
}

/* ------------------------------------------------------------- callbacks -- */

/* Whether this header carries the call's result. Trailers arrive last, so
 * other headers could push grpc-status out, and without it the call is
 * INTERNAL, permanent to the OTLP sink: an accepted batch would be dropped. */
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
    /* The last H2_VERDICT_SLOTS slots are reserved for those names. */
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
        /* Over the limit: drop the data, not the stream, since the gRPC
         * result is in the trailers after it. Bounded: the deadline counts
         * from the last byte the server took. */
        hc->overflowed = true;
        return 0;
    }
    return buf_append(&hc->in, data, len) == 0 ? 0 : NGHTTP2_ERR_CALLBACK_FAILURE;
}

/* Records the code of the agent's own RST_STREAM or GOAWAY (refused_code). */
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

/* Marks the end of the server's half of the stream (answered). */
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

    /* Copies into the frame being built; the batch is never duplicated. */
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

    /* One stream at a time; a 1 MiB window so a response needs no
     * WINDOW_UPDATE round trip; no push. */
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

/* False when the request was settled and the caller must not touch this
 * client again on this pass. */
static bool pump_send(h2_client *hc, uint32_t seq)
{
    for (;;) {
        /* Ask for the next block only once this one is written: asking
         * invalidates the bytes a blocked write still points at. */
        if (hc->out_sent == hc->out_len) {
            hc->body_served     = false;
            const uint8_t *data = nullptr;
            nghttp2_ssize  n    = nghttp2_session_mem_send2(hc->sess, &data);
            if (n < 0) {
                finish_error(hc, NET_FAIL_LOCAL, "http/2: %s", nghttp2_strerror((int)n));
                return false;
            }
            /* Stored before settling (our RST_STREAM closes the stream in
             * this call): nghttp2 counts the block as sent, and a request
             * started from the done callback runs a nested pump that must
             * write it first. h2_disconnect() forgets it with the session. */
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
        /* The deadline counts from the last body byte the server took: it
         * times the server's silence, not a slow upload. */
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
            /* Not HTTP/2, or more frames than a peer may send. */
            finish_error(hc, (int)rv == NGHTTP2_ERR_NOMEM ? NET_FAIL_LOCAL : NET_FAIL_ANSWER,
                         "http/2: %s", nghttp2_strerror((int)rv));
            return false;
        }
        /* The stream may have ended in there. Settling it may start a new
         * request from the done callback, after which nothing here is ours. */
        if (settle_if_closed(hc) && (hc->seq != seq || !hc->sess))
            return false;
        /* An idle session keeps reading, so PINGs and SETTINGS get their
         * acks; servers close idle connections whose pings go unanswered. */
    }
}

/* Reads, writes, then fails the active call at once if nghttp2 ended the
 * session after a protocol error. */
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
        /* Credentials go never-indexed, so HPACK's table keeps no copy.
         * Matched as the caller spelled it; nghttp2 lower-cases later. */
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

/* A GOAWAY first, so the server sees a clean end. */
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
    /* The port is left out when it is the scheme's default (RFC 9113). Google's
     * gRPC frontend responds 404 to "logging.googleapis.com:443". */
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
    /* The pending block belongs to the session: drop both together. */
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
    /* Callers must not pass a NUL or a newline: nghttp2 refuses malformed
     * fields, but this copy is NUL-terminated, so a NUL truncates silently. */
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

    /* Pseudo-headers must come first: the two added here, then the caller's. */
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

    /* Only now: a refused request leaves an idle connection idle, and its
     * timer still closes it before the server does. */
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

    /* After a GOAWAY the peer refuses new streams: reconnect now rather than
     * fail and retry. Google closes long-lived connections routinely. */
    if (hc->sess && !nghttp2_session_check_request_allowed(hc->sess))
        h2_disconnect(hc);
    /* A worn session ends before the peer asks for new keys (conn_worn). */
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
        /* Trimmed here, not at the next request: the caller may still be
         * reading the response these hold. */
        buf_reset(&hc->in);
        buf_reset(&hc->hdr_text);
        buf_shrink(&hc->in, H2_KEEP_BYTES);
        buf_shrink(&hc->hdr_text, H2_KEEP_BYTES);
        return 60000;
    }

    if (now_ms >= hc->deadline_ms && !hc->late_look && conn_has_news(hc->c)) {
        /* Data that arrived while the process was stopped is read after this
         * check: put the deadline off once so the loop reads it (conn.h). */
        hc->late_look   = true;
        hc->deadline_ms = now_ms + hc->request_timeout_ms;
    }
    if (now_ms >= hc->deadline_ms) {
        /* Still connecting or in the handshake: fail the address as conn's
         * own deadline would, so the next attempt uses the next address. */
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
