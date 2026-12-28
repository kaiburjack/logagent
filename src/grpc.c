#include "grpc.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "h2limits.h"
#include "inflate.h"
#include "log.h"
#include "proto.h"
#include "util.h"

bool grpc_status_parse(const char *text, int *code)
{
    int         n = 0;
    const char *p = text;
    for (; *p >= '0' && *p <= '9'; p++) {
        n = n * 10 + (*p - '0');
        if (n > 999)
            return false;
    }
    if (p == text || *p != '\0')
        return false;
    *code = n;
    return true;
}

const char *grpc_code_name(int code)
{
    switch (code) {
    case GRPC_OK:                  return "OK";
    case 1:                        return "CANCELLED";
    case GRPC_UNKNOWN:             return "UNKNOWN";
    case GRPC_INVALID_ARGUMENT:    return "INVALID_ARGUMENT";
    case GRPC_DEADLINE_EXCEEDED:   return "DEADLINE_EXCEEDED";
    case GRPC_NOT_FOUND:           return "NOT_FOUND";
    case 6:                        return "ALREADY_EXISTS";
    case GRPC_PERMISSION_DENIED:   return "PERMISSION_DENIED";
    case GRPC_RESOURCE_EXHAUSTED:  return "RESOURCE_EXHAUSTED";
    case GRPC_FAILED_PRECONDITION: return "FAILED_PRECONDITION";
    case 10:                       return "ABORTED";
    case GRPC_OUT_OF_RANGE:        return "OUT_OF_RANGE";
    case GRPC_UNIMPLEMENTED:       return "UNIMPLEMENTED";
    case GRPC_INTERNAL:            return "INTERNAL";
    case GRPC_UNAVAILABLE:         return "UNAVAILABLE";
    case 15:                       return "DATA_LOSS";
    case GRPC_UNAUTHENTICATED:     return "UNAUTHENTICATED";
    default:                       break;
    }
    static char other[16];
    snprintf(other, sizeof(other), "CODE_%d", code);
    return other;
}

bool grpc_code_retryable(int code)
{
    switch (code) {
    case GRPC_UNAVAILABLE:
    case GRPC_DEADLINE_EXCEEDED:
    case GRPC_RESOURCE_EXHAUSTED:
    case GRPC_INTERNAL:
    case GRPC_UNKNOWN:
    case GRPC_UNAUTHENTICATED:
    case GRPC_PERMISSION_DENIED:
    case GRPC_CANCELLED:
    case GRPC_ABORTED:
        return true;
    default:
        return false;
    }
}

bool grpc_code_is_auth(int code)
{
    return code == GRPC_UNAUTHENTICATED || code == GRPC_PERMISSION_DENIED;
}

bool grpc_response_too_large(const grpc_response *r)
{
    static const char *const EXHAUSTED[] = {
        "larger than max",
        "larger than configured max",
        "byte http.MaxBytesReader limit",
        "exceeds maximum",
        "exceeds the maximum configured message size",
        "decompresses to a size larger than",
        "exceeded while decompressing message",
        "too large",
    };
    if (!r->ok)
        return false;
    if (r->http_status == 413)
        return true;
    if (r->retry_named || !r->message)
        return false;
    if (r->code == GRPC_OUT_OF_RANGE)
        return strstr(r->message, "message length too large") != nullptr;
    if (r->code != GRPC_RESOURCE_EXHAUSTED)
        return false;
    for (size_t i = 0; i < _Countof(EXHAUSTED); i++)
        if (strstr(r->message, EXHAUSTED[i]))
            return true;
    return false;
}

const char *grpc_response_reason(const grpc_response *r, char *out, size_t cap)
{
    if (!r->ok)
        return r->error ? r->error : "no response";
    snprintf(out, cap, "%s%s%s", grpc_code_name(r->code), r->message && r->message[0] ? ": " : "",
             r->message ? r->message : "");
    return out;
}

#if LOGAGENT_HAVE_H2

#include <nghttp2/nghttp2.h>

static constexpr int GRPC_PREFIX_LEN = 5;

static constexpr int GRPC_MSG_MAX     = 512;
static constexpr size_t GRPC_DETAILS_MAX = (size_t)H2_MAX_FIELD_BYTES * 8 / 5 / 4 * 3 + 3;
static constexpr int GRPC_AUTH_MAX    = 2304;

static constexpr uint64_t GRPC_PUSHBACK_MAX_MS = 3600u * 1000u;

static constexpr uint32_t PB_STATUS_DETAILS   = 3;
static constexpr uint32_t PB_ANY_TYPE_URL     = 1;
static constexpr uint32_t PB_ANY_VALUE        = 2;
static constexpr uint32_t PB_RETRYINFO_DELAY  = 1;
static constexpr uint32_t PB_DURATION_SECONDS = 1;
static constexpr uint32_t PB_DURATION_NANOS   = 2;

static constexpr int H2_ERR_MAX = 256;
static constexpr int H2_AUTHORITY_MAX         = 288;
static constexpr int H2_MAX_HEADERS           = 64;
static constexpr int H2_VERDICT_SLOTS         = 4;
static constexpr int H2_MAX_REQ_HEADERS       = 32;
static constexpr size_t H2_MAX_CONTINUATIONS = H2_MAX_FIELD_BYTES / 16384 + 16;
static constexpr int H2_READ_CHUNK            = 8192;
static constexpr int H2_DEFAULT_TIMEOUT       = 30000;
static constexpr unsigned H2_DEFAULT_MAX_RESP = 256u * 1024u;
static constexpr unsigned H2_KEEP_BYTES = 16u * 1024u;

static const char *const H2_ALPN[] = { "h2", nullptr };

static const char *const READ[] = { "grpc-status", "grpc-message", "grpc-status-details-bin",
                                    ":status", "grpc-retry-pushback-ms" };
enum { RH_STATUS, RH_MESSAGE, RH_DETAILS, RH_HTTP, RH_PUSHBACK, RH_COUNT };

typedef struct {
    uint32_t name_off;
    uint32_t value_off;
    bool     sensitive;
} hdr_slot;

typedef enum {
    HP_IDLE = 0,
    HP_CONNECTING,
    HP_ACTIVE
} h2_phase;

struct grpc_client {
    evloop *loop;
    conn   *c;

    nghttp2_session *sess;

    uint32_t request_timeout_ms;
    size_t   max_response_bytes;
    char     authority[H2_AUTHORITY_MAX];
    bool     tls;

    h2_phase phase;
    int32_t  stream_id;
    uint64_t deadline_ms;
    bool     late_look;

    uint32_t seq;

    const uint8_t *out;
    size_t         out_len;
    size_t         out_sent;
    bool out_is_body;
    bool body_served;

    buf         req_text;
    hdr_slot    req_hdr[H2_MAX_REQ_HEADERS];
    uint32_t    req_hdr_count;
    char        prefix[GRPC_PREFIX_LEN];
    const char *msg;
    size_t      msg_len;
    size_t      body_off;
    char        auth[GRPC_AUTH_MAX];

    buf      in;
    buf      hdr_text;
    uint32_t hdr_count;
    uint32_t found[RH_COUNT];
    int      status;
    bool     overflowed;
    bool     closed;
    uint32_t close_code;
    uint32_t refused_code;
    bool     answered;

    grpc_done_fn done;
    void        *ud;
    char         err[H2_ERR_MAX];
    char         message[GRPC_MSG_MAX];
    unsigned char *details;
    size_t         details_len;

    char encoding[32];

    const grpc_md *md;
    size_t         md_count;

    loop_timer *idle_timer;
    uint32_t    idle_timeout_ms;
};

static void disconnect(grpc_client *gc);

static bool type_url_is(const void *p, size_t n, const char *suffix)
{
    size_t w = strlen(suffix);
    return n >= w && memcmp((const char *)p + n - w, suffix, w) == 0;
}

static uint64_t duration_ms(const pb_field *duration)
{
    int64_t   secs = 0, nanos = 0;
    pb_reader r;
    pb_field  f;
    pb_read_init(&r, duration->data, duration->len);
    while (pb_read(&r, &f)) {
        if (f.wire != PB_WIRE_VARINT)
            continue;
        if (f.field == PB_DURATION_SECONDS)
            secs = (int64_t)f.varint;
        else if (f.field == PB_DURATION_NANOS)
            nanos = (int64_t)f.varint;
    }
    if (secs < 0 || nanos < 0 || nanos > 999999999)
        return 0;
    if ((uint64_t)secs >= GRPC_PUSHBACK_MAX_MS / 1000)
        return GRPC_PUSHBACK_MAX_MS;
    return (uint64_t)secs * 1000 + (uint64_t)nanos / 1000000;
}

static bool retry_info(const void *details, size_t len, uint64_t *delay_ms)
{
    bool      found = false;
    pb_reader st;
    pb_field  f;
    pb_read_init(&st, details, len);
    while (!found && pb_read(&st, &f)) {
        if (f.field != PB_STATUS_DETAILS || f.wire != PB_WIRE_LEN)
            continue;

        pb_reader any;
        pb_field  af;
        pb_read_init(&any, f.data, f.len);
        while (pb_read(&any, &af)) {
            if (af.field == PB_ANY_TYPE_URL && af.wire == PB_WIRE_LEN) {
                found = type_url_is(af.data, af.len, "/google.rpc.RetryInfo");
            } else if (af.field == PB_ANY_VALUE && af.wire == PB_WIRE_LEN && found) {
                pb_reader ri;
                pb_field  rf;
                pb_read_init(&ri, af.data, af.len);
                while (pb_read(&ri, &rf))
                    if (rf.field == PB_RETRYINFO_DELAY && rf.wire == PB_WIRE_LEN)
                        *delay_ms = duration_ms(&rf);
            }
        }
    }
    return found;
}

static void percent_decode(char *dst, size_t cap, const char *src)
{
    static const char HEX[] = "0123456789abcdefABCDEF";
    size_t            out   = 0;

    for (const char *p = src; *p && out + 1 < cap; p++) {
        const char *hi = p[0] == '%' && p[1] && p[2] ? strchr(HEX, p[1]) : nullptr;
        const char *lo = hi ? strchr(HEX, p[2]) : nullptr;
        if (hi && lo) {
            unsigned h = (unsigned)(hi - HEX), l = (unsigned)(lo - HEX);
            h          = h > 15 ? h - 6 : h;
            l          = l > 15 ? l - 6 : l;
            dst[out++] = (char)((h << 4) | l);
            p += 2;
            continue;
        }
        dst[out++] = *p;
    }
    dst[out] = '\0';
}

static int status_from_http(int http)
{
    switch (http) {
    case 400:
        return GRPC_INTERNAL;
    case 401:
        return GRPC_UNAUTHENTICATED;
    case 403:
        return GRPC_PERMISSION_DENIED;
    case 404:
        return GRPC_UNIMPLEMENTED;
    case 408:
    case 429:
    case 502:
    case 503:
    case 504:
        return GRPC_UNAVAILABLE;
    default:
        return GRPC_UNKNOWN;
    }
}

static const char *header(const grpc_client *gc, int which)
{
    return gc->found[which] ? gc->hdr_text.p + gc->found[which] - 1 : nullptr;
}

typedef struct {
    buf    message;
    size_t max;
} unpacked;

static bool keep_unpacked(void *ud, const unsigned char *p, size_t n)
{
    unpacked *u = ud;
    return n <= u->max - u->message.len && buf_append(&u->message, p, n) == 0;
}

static const char *read_message(const grpc_client *gc, grpc_response *r, unpacked *u)
{
    if (gc->overflowed)
        return "too long to read";
    if (gc->in.len < GRPC_PREFIX_LEN)
        return "cut short";
    const unsigned char *p   = (const unsigned char *)gc->in.p;
    uint32_t             len = ((uint32_t)p[1] << 24) | ((uint32_t)p[2] << 16) |
                   ((uint32_t)p[3] << 8) | (uint32_t)p[4];
    if (len > gc->in.len - GRPC_PREFIX_LEN)
        return "cut short";
    if (p[0] == 0 || len == 0) {
        r->body     = gc->in.p + GRPC_PREFIX_LEN;
        r->body_len = len;
        return nullptr;
    }

    gunzip_status st = gunzip(p + GRPC_PREFIX_LEN, len, keep_unpacked, u, nullptr);
    if (st == GUNZIP_STOPPED)
        return "too long to read";
    if (st != GUNZIP_OK)
        return "compressed, and could not be unpacked";
    if (u->message.len) {
        r->body     = u->message.p;
        r->body_len = u->message.len;
    }
    return nullptr;
}

static void answer(grpc_client *gc, grpc_response *r, unpacked *u)
{
    r->http_status = gc->status;

    const char *status   = header(gc, RH_STATUS);
    const char *msg      = header(gc, RH_MESSAGE);
    const char *pushback = header(gc, RH_PUSHBACK);
    const char *details  = header(gc, RH_DETAILS);
    if (gc->status != 200) {
        r->code = status_from_http(gc->status);
        snprintf(gc->message, sizeof(gc->message), "HTTP %d", gc->status);
        r->message = gc->message;
    } else if (!status || !grpc_status_parse(status, &r->code)) {
        if (status)
            snprintf(gc->message, sizeof(gc->message), "the server sent grpc-status \"%.40s\"",
                     status);
        else
            str_copy(gc->message, sizeof(gc->message), "the server sent no grpc-status");
        r->ok      = false;
        r->error   = gc->message;
        r->failure = NET_FAIL_ANSWER;
        return;
    } else if (msg) {
        percent_decode(gc->message, sizeof(gc->message), msg);
        r->message = gc->message;
    }

    if (pushback) {
        uint64_t ms = 0;
        bool     ok = *pushback != '\0';
        for (const char *p = pushback; *p; p++) {
            if (*p < '0' || *p > '9' || ms > (UINT64_MAX - 9) / 10) {
                ok = false;
                break;
            }
            ms = ms * 10 + (uint64_t)(*p - '0');
        }
        if (ok) {
            r->retry_named    = true;
            r->retry_after_ms = ms > GRPC_PUSHBACK_MAX_MS ? GRPC_PUSHBACK_MAX_MS : ms;
        }
    }

    if (details && details[0]) {
        size_t  text = strlen(details);
        size_t  room = text / 4 * 3 + 3;
        ssize_t n    = -1;
        if (room <= GRPC_DETAILS_MAX && (gc->details = malloc(room)) != nullptr)
            n = base64_decode(gc->details, room, details, text);
        if (n > 0) {
            gc->details_len = (size_t)n;
            r->details      = gc->details;
            r->details_len  = gc->details_len;
            uint64_t ms = 0;
            if (retry_info(r->details, r->details_len, &ms)) {
                r->retry_named = true;
                if (r->retry_after_ms == 0)
                    r->retry_after_ms = ms;
            }
        } else {
            r->details_lost = true;
            log_debug("grpc: could not keep grpc-status-details-bin (%zu bytes)", text);
        }
    }

    r->unread = read_message(gc, r, u);
}

static void finish(grpc_client *gc, bool ok, const char *error, net_failure why)
{
    if (gc->phase == HP_IDLE)
        return;

    grpc_done_fn done = gc->done;
    void        *ud   = gc->ud;

    gc->phase     = HP_IDLE;
    gc->stream_id = -1;
    gc->done      = nullptr;
    gc->msg       = nullptr;
    gc->msg_len   = 0;
    gc->body_off  = GRPC_PREFIX_LEN;

    if (gc->idle_timer && gc->sess && conn_state_of(gc->c) == CONN_READY)
        loop_timer_set(gc->loop, gc->idle_timer, gc->idle_timeout_ms);

    grpc_response r = { .ok = ok, .error = error, .failure = why, .message = "", .body = "" };
    unpacked      u = { .message = BUF_INIT, .max = gc->max_response_bytes };
    if (ok)
        answer(gc, &r, &u);
    if (done)
        done(ud, &r);
    buf_free(&u.message);
}

LA_PRINTF(3, 4) static void finish_error(grpc_client *gc, net_failure why, const char *fmt, ...);

static void finish_error(grpc_client *gc, net_failure why, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(gc->err, sizeof(gc->err), fmt, ap);
    va_end(ap);

    if (gc->refused_code == NGHTTP2_COMPRESSION_ERROR)
        snprintf(gc->err, sizeof(gc->err),
                 "the server's headers could not be decoded -- a field longer than %u KiB, the "
                 "most the agent reads, or not HPACK at all -- and the agent ended the connection",
                 (unsigned)(H2_MAX_FIELD_BYTES / 1024));
    else if (gc->refused_code != NGHTTP2_NO_ERROR)
        snprintf(gc->err, sizeof(gc->err),
                 "the server broke HTTP/2 (%s) and the agent ended the connection",
                 nghttp2_http2_strerror(gc->refused_code));
    if (gc->refused_code != NGHTTP2_NO_ERROR)
        why = NET_FAIL_ANSWER;

    bool answered = gc->answered && gc->phase == HP_ACTIVE;
    if (answered)
        log_debug("h2: %s after the whole answer", gc->err);

    disconnect(gc);
    finish(gc, answered, answered ? nullptr : gc->err, answered ? NET_FAIL_NONE : why);
}

static void finish_conn_error(grpc_client *gc)
{
    net_failure why = conn_failure(gc->c);
    finish_error(gc, why != NET_FAIL_NONE ? why : NET_FAIL_CONNECTION, "%s", conn_error(gc->c));
}

static bool settle_if_closed(grpc_client *gc)
{
    if (!gc->closed)
        return false;
    gc->closed = false;
    if (gc->phase != HP_ACTIVE)
        return false;

    if (gc->close_code != NGHTTP2_NO_ERROR) {
        finish_error(gc, NET_FAIL_CONNECTION, "stream reset by %s",
                     nghttp2_http2_strerror(gc->close_code));
        return true;
    }
    if (!gc->status) {
        finish_error(gc, NET_FAIL_CONNECTION, "the server ended the stream without an answer");
        return true;
    }
    finish(gc, true, nullptr, NET_FAIL_NONE);
    return true;
}

static int on_header(nghttp2_session *s, const nghttp2_frame *frame, const uint8_t *name,
                     size_t namelen, const uint8_t *value, size_t valuelen, uint8_t flags,
                     void *ud)
{
    (void)s;
    (void)flags;
    grpc_client *gc = ud;

    if (frame->hd.stream_id != gc->stream_id)
        return 0;

    if (namelen == 7 && memcmp(name, ":status", 7) == 0) {
        int st = 0;
        for (size_t i = 0; i < valuelen && value[i] >= '0' && value[i] <= '9'; i++)
            st = st * 10 + (value[i] - '0');
        gc->status = st;
    }

    int k = 0;
    while (k < RH_COUNT && !(namelen == strlen(READ[k]) && memcmp(name, READ[k], namelen) == 0))
        k++;
    if (gc->hdr_count >= (k < H2_VERDICT_SLOTS ? (uint32_t)H2_MAX_HEADERS
                                                : (uint32_t)(H2_MAX_HEADERS - H2_VERDICT_SLOTS)))
        return 0;
    gc->hdr_count++;
    if (k == RH_COUNT)
        return 0;
    size_t off = gc->hdr_text.len;
    if (buf_append(&gc->hdr_text, value, valuelen) != 0 || buf_putc(&gc->hdr_text, '\0') != 0)
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    gc->found[k] = (uint32_t)off + 1;
    return 0;
}

static int on_data_chunk(nghttp2_session *s, uint8_t flags, int32_t stream_id,
                         const uint8_t *data, size_t len, void *ud)
{
    (void)s;
    (void)flags;
    grpc_client *gc = ud;

    if (stream_id != gc->stream_id)
        return 0;

    if (gc->overflowed || gc->in.len + len > gc->max_response_bytes) {
        gc->overflowed = true;
        return 0;
    }
    return buf_append(&gc->in, data, len) == 0 ? 0 : NGHTTP2_ERR_CALLBACK_FAILURE;
}

static int on_frame_send(nghttp2_session *s, const nghttp2_frame *frame, void *ud)
{
    (void)s;
    grpc_client *gc   = ud;
    uint32_t     code = NGHTTP2_NO_ERROR;
    if (frame->hd.type == NGHTTP2_RST_STREAM && frame->hd.stream_id == gc->stream_id)
        code = frame->rst_stream.error_code;
    else if (frame->hd.type == NGHTTP2_GOAWAY)
        code = frame->goaway.error_code;
    if (gc->refused_code == NGHTTP2_NO_ERROR)
        gc->refused_code = code;
    return 0;
}

static int on_frame_recv(nghttp2_session *s, const nghttp2_frame *frame, void *ud)
{
    (void)s;
    grpc_client *gc = ud;
    if (frame->hd.stream_id == gc->stream_id && gc->phase == HP_ACTIVE &&
        (frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM))
        gc->answered = true;
    return 0;
}

static int on_stream_close(nghttp2_session *s, int32_t stream_id, uint32_t error_code, void *ud)
{
    (void)s;
    grpc_client *gc = ud;

    if (stream_id != gc->stream_id || gc->phase != HP_ACTIVE)
        return 0;

    gc->closed     = true;
    gc->close_code = error_code;
    return 0;
}

static nghttp2_ssize body_read(nghttp2_session *s, int32_t stream_id, uint8_t *out, size_t length,
                               uint32_t *data_flags, nghttp2_data_source *src, void *ud)
{
    (void)s;
    (void)stream_id;
    (void)src;
    grpc_client *gc = ud;
    gc->body_served = true;

    size_t total   = GRPC_PREFIX_LEN + gc->msg_len;
    size_t written = 0;
    while (written < length && gc->body_off < total) {
        bool        head = gc->body_off < GRPC_PREFIX_LEN;
        const char *from = head ? gc->prefix + gc->body_off
                                : gc->msg + (gc->body_off - GRPC_PREFIX_LEN);
        size_t      n    = (head ? GRPC_PREFIX_LEN : total) - gc->body_off;
        if (n > length - written)
            n = length - written;
        memcpy(out + written, from, n);
        written += n;
        gc->body_off += n;
    }
    if (gc->body_off >= total)
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)written;
}

static bool session_start(grpc_client *gc)
{
    nghttp2_session_callbacks *cbs = nullptr;
    if (nghttp2_session_callbacks_new(&cbs) != 0) {
        finish_error(gc, NET_FAIL_LOCAL, "http/2: out of memory");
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
        finish_error(gc, NET_FAIL_LOCAL, "http/2: out of memory");
        return false;
    }
    nghttp2_option_set_max_continuations(opt, H2_MAX_CONTINUATIONS);

    gc->refused_code = NGHTTP2_NO_ERROR;
    int rv           = nghttp2_session_client_new2(&gc->sess, cbs, gc, opt);
    nghttp2_option_del(opt);
    nghttp2_session_callbacks_del(cbs);
    if (rv != 0) {
        gc->sess = nullptr;
        finish_error(gc, NET_FAIL_LOCAL, "http/2: %s", nghttp2_strerror(rv));
        return false;
    }

    const nghttp2_settings_entry iv[] = {
        { NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 1 },
        { NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 1u << 20 },
        { NGHTTP2_SETTINGS_ENABLE_PUSH, 0 },
    };
    rv = nghttp2_submit_settings(gc->sess, NGHTTP2_FLAG_NONE, iv, _Countof(iv));
    if (rv != 0) {
        finish_error(gc, NET_FAIL_LOCAL, "http/2 settings: %s", nghttp2_strerror(rv));
        return false;
    }
    return true;
}

static bool pump_send(grpc_client *gc, uint32_t seq)
{
    for (;;) {
        if (gc->out_sent == gc->out_len) {
            gc->body_served     = false;
            const uint8_t *data = nullptr;
            nghttp2_ssize  n    = nghttp2_session_mem_send2(gc->sess, &data);
            if (n < 0) {
                finish_error(gc, NET_FAIL_LOCAL, "http/2: %s", nghttp2_strerror((int)n));
                return false;
            }
            gc->out         = data;
            gc->out_len     = (size_t)n;
            gc->out_sent    = 0;
            gc->out_is_body = gc->body_served;
            if (settle_if_closed(gc) && (gc->seq != seq || !gc->sess))
                return false;
            if (n == 0) {
                gc->out      = nullptr;
                gc->out_len  = 0;
                gc->out_sent = 0;
                conn_want_write(gc->c, false);
                return true;
            }
            gc->out      = data;
            gc->out_len  = (size_t)n;
            gc->out_sent = 0;
        }

        ssize_t w = conn_write(gc->c, gc->out + gc->out_sent, gc->out_len - gc->out_sent);
        if (w == CONN_AGAIN) {
            conn_want_write(gc->c, true);
            return true;
        }
        if (w < 0) {
            finish_conn_error(gc);
            return false;
        }
        gc->out_sent += (size_t)w;
        if (gc->out_is_body) {
            gc->deadline_ms = now_mono_ms() + gc->request_timeout_ms;
            gc->late_look   = false;
        }
        if (gc->seq != seq)
            return false;
    }
}

static bool pump_recv(grpc_client *gc, uint32_t seq)
{
    uint8_t chunk[H2_READ_CHUNK];
    for (;;) {
        ssize_t n = conn_read(gc->c, chunk, sizeof chunk);
        if (n == CONN_AGAIN)
            return true;
        if (n == CONN_EOF) {
            finish_error(gc, NET_FAIL_CONNECTION,
                         "the connection was closed before the response finished");
            return false;
        }
        if (n < 0) {
            finish_conn_error(gc);
            return false;
        }

        nghttp2_ssize rv = nghttp2_session_mem_recv2(gc->sess, chunk, (size_t)n);
        if (rv < 0) {
            finish_error(gc, (int)rv == NGHTTP2_ERR_NOMEM ? NET_FAIL_LOCAL : NET_FAIL_ANSWER,
                         "http/2: %s", nghttp2_strerror((int)rv));
            return false;
        }
        if (settle_if_closed(gc) && (gc->seq != seq || !gc->sess))
            return false;
    }
}

static void pump(grpc_client *gc, uint32_t seq)
{
    if (!pump_recv(gc, seq) || !pump_send(gc, seq) || gc->seq != seq || !gc->sess)
        return;
    if (nghttp2_session_want_read(gc->sess) || nghttp2_session_want_write(gc->sess))
        return;
    if (gc->phase == HP_ACTIVE)
        finish_error(gc, NET_FAIL_CONNECTION, "http/2: the session ended with the call on it");
    else
        disconnect(gc);
}

static bool submit(grpc_client *gc)
{
    nghttp2_nv nva[H2_MAX_REQ_HEADERS];

    for (uint32_t i = 0; i < gc->req_hdr_count; i++) {
        char *name  = gc->req_text.p + gc->req_hdr[i].name_off;
        char *value = gc->req_text.p + gc->req_hdr[i].value_off;
        nva[i] = (nghttp2_nv){ .name     = (uint8_t *)name,
                               .value    = (uint8_t *)value,
                               .namelen  = strlen(name),
                               .valuelen = strlen(value),
                               .flags    = gc->req_hdr[i].sensitive ? NGHTTP2_NV_FLAG_NO_INDEX
                                                                    : NGHTTP2_NV_FLAG_NONE };
    }

    nghttp2_data_provider2 prd = {
        .source        = { .ptr = gc },
        .read_callback = body_read,
    };

    gc->body_off = 0;
    int32_t sid  = nghttp2_submit_request2(gc->sess, nullptr, nva, gc->req_hdr_count, &prd, gc);
    if (sid < 0) {
        finish_error(gc, NET_FAIL_LOCAL, "http/2 submit: %s", nghttp2_strerror(sid));
        return false;
    }
    gc->stream_id = sid;
    gc->phase     = HP_ACTIVE;
    return true;
}

static void on_conn_event(void *ud)
{
    grpc_client *gc  = ud;
    uint32_t     seq = gc->seq;

    if (conn_state_of(gc->c) == CONN_FAILED) {
        finish_conn_error(gc);
        return;
    }
    if (conn_state_of(gc->c) != CONN_READY)
        return;

    if (!gc->sess && !session_start(gc))
        return;
    if (gc->phase == HP_CONNECTING && !submit(gc))
        return;

    pump(gc, seq);
}

static void end_session(grpc_client *gc)
{
    if (nghttp2_session_terminate_session(gc->sess, NGHTTP2_NO_ERROR) == 0)
        (void)pump_send(gc, gc->seq);
    conn_close_notify(gc->c);
    disconnect(gc);
}

static void on_idle(void *ud)
{
    grpc_client *gc = ud;
    if (gc->phase != HP_IDLE || !gc->sess || conn_state_of(gc->c) != CONN_READY)
        return;
    log_debug("h2: ending the session with %s, unused since its last request", gc->authority);
    end_session(gc);
}

static void disconnect(grpc_client *gc)
{
    if (gc->sess) {
        nghttp2_session_del(gc->sess);
        gc->sess = nullptr;
    }
    gc->out      = nullptr;
    gc->out_len  = 0;
    gc->out_sent = 0;
    conn_close(gc->c);
    if (gc->idle_timer)
        loop_timer_disarm(gc->loop, gc->idle_timer);
    gc->seq++;
}

static bool add_header(grpc_client *gc, const char *name, const char *value, bool sensitive)
{
    size_t name_off  = gc->req_text.len;
    size_t value_off = name_off + strlen(name) + 1;
    if (gc->req_hdr_count >= H2_MAX_REQ_HEADERS ||
        buf_append(&gc->req_text, name, value_off - name_off) != 0 ||
        buf_append(&gc->req_text, value, strlen(value) + 1) != 0)
        return false;
    gc->req_hdr[gc->req_hdr_count++] =
        (hdr_slot){ (uint32_t)name_off, (uint32_t)value_off, sensitive };
    return true;
}

bool grpc_available(void)
{
    return true;
}

grpc_client *grpc_new(evloop *l, const grpc_config *cfg)
{
    grpc_client *gc = calloc(1, sizeof(*gc));
    if (!gc)
        return nullptr;

    gc->loop               = l;
    gc->stream_id          = -1;
    gc->tls                = cfg->tls;
    gc->request_timeout_ms = cfg->request_timeout_ms ? cfg->request_timeout_ms : H2_DEFAULT_TIMEOUT;
    gc->max_response_bytes = cfg->max_response_bytes ? cfg->max_response_bytes
                                                     : H2_DEFAULT_MAX_RESP;
    gc->idle_timeout_ms    = cfg->idle_timeout_ms ? cfg->idle_timeout_ms : CONN_IDLE_TIMEOUT_MS;
    bool        default_port = cfg->port == (cfg->tls ? 443 : 80);
    const char *host         = cfg->host ? cfg->host : "";
    bool v6 = strchr(host, ':') != nullptr;
    if (default_port)
        snprintf(gc->authority, sizeof(gc->authority), v6 ? "[%s]" : "%s", host);
    else
        snprintf(gc->authority, sizeof(gc->authority), v6 ? "[%s]:%u" : "%s:%u", host,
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
    gc->c = conn_new(l, &cc, on_conn_event, gc);
    if (!gc->c) {
        free(gc);
        return nullptr;
    }
    if (l && !(gc->idle_timer = loop_timer_new(l, on_idle, gc))) {
        conn_free(gc->c);
        free(gc);
        return nullptr;
    }
    return gc;
}

void grpc_free(grpc_client *gc)
{
    if (!gc)
        return;
    if (gc->idle_timer)
        loop_timer_cancel(gc->loop, gc->idle_timer);
    if (gc->sess)
        nghttp2_session_del(gc->sess);
    conn_free(gc->c);
    buf_free(&gc->in);
    buf_free(&gc->hdr_text);
    buf_free(&gc->req_text);
    free(gc->details);
    free(gc);
}

void grpc_set_metadata(grpc_client *gc, const grpc_md *md, size_t count)
{
    gc->md       = md;
    gc->md_count = count > GRPC_MAX_METADATA ? GRPC_MAX_METADATA : count;
}

void grpc_set_encoding(grpc_client *gc, const char *enc)
{
    if (!enc || strcmp(enc, "identity") == 0)
        gc->encoding[0] = '\0';
    else
        str_copy(gc->encoding, sizeof(gc->encoding), enc);
}

uint64_t grpc_tick(grpc_client *gc, uint64_t now_ms)
{
    conn_tick(gc->c, now_ms);

    if (gc->phase == HP_IDLE) {
        buf_reset(&gc->in);
        buf_reset(&gc->hdr_text);
        buf_shrink(&gc->in, H2_KEEP_BYTES);
        buf_shrink(&gc->hdr_text, H2_KEEP_BYTES);
        return 60000;
    }

    if (now_ms >= gc->deadline_ms && !gc->late_look && conn_has_news(gc->c)) {
        gc->late_look   = true;
        gc->deadline_ms = now_ms + gc->request_timeout_ms;
    }
    if (now_ms >= gc->deadline_ms) {
        if (gc->phase == HP_CONNECTING && conn_give_up(gc->c, gc->request_timeout_ms)) {
            finish_conn_error(gc);
            return 60000;
        }
        finish_error(gc, NET_FAIL_TIMEOUT, "no response within %ums", gc->request_timeout_ms);
        return 60000;
    }
    return gc->deadline_ms - now_ms;
}

bool grpc_call(grpc_client *gc, const char *method, const char *bearer, const char *msg,
               size_t msg_len, grpc_done_fn done, void *ud)
{
    if (msg_len > 0xffffffffu || gc->phase != HP_IDLE)
        return false;

    free(gc->details);
    gc->details     = nullptr;
    gc->details_len = 0;

    if (bearer) {
        int an = snprintf(gc->auth, sizeof(gc->auth), "Bearer %s", bearer);
        if (an < 0 || (size_t)an >= sizeof(gc->auth))
            return false;
    }

    gc->seq++;
    gc->status        = 0;
    gc->overflowed    = false;
    gc->closed        = false;
    gc->answered      = false;
    gc->hdr_count     = 0;
    gc->req_hdr_count = 0;
    memset(gc->found, 0, sizeof(gc->found));
    buf_reset(&gc->in);
    buf_reset(&gc->hdr_text);
    buf_reset(&gc->req_text);

    bool ok = add_header(gc, ":scheme", gc->tls ? "https" : "http", false) &&
              add_header(gc, ":authority", gc->authority, false) &&
              add_header(gc, ":method", "POST", false) && add_header(gc, ":path", method, false) &&
              add_header(gc, "content-type", "application/grpc", false) &&
              add_header(gc, "te", "trailers", false) &&
              add_header(gc, "grpc-accept-encoding", "identity", false) &&
              (!gc->encoding[0] || add_header(gc, "grpc-encoding", gc->encoding, false));
    for (size_t i = 0; ok && i < gc->md_count; i++)
        ok = add_header(gc, gc->md[i].name, gc->md[i].value, true);
    ok = ok && add_header(gc, "user-agent", "logagent/" LOGAGENT_VERSION " grpc-c/0", false) &&
         (!bearer || add_header(gc, "authorization", gc->auth, true));
    if (!ok)
        return false;

    if (gc->idle_timer)
        loop_timer_disarm(gc->loop, gc->idle_timer);

    gc->prefix[0]   = gc->encoding[0] ? 1 : 0;
    gc->prefix[1]   = (char)((msg_len >> 24) & 0xff);
    gc->prefix[2]   = (char)((msg_len >> 16) & 0xff);
    gc->prefix[3]   = (char)((msg_len >> 8) & 0xff);
    gc->prefix[4]   = (char)(msg_len & 0xff);
    gc->msg         = msg;
    gc->msg_len     = msg_len;
    gc->body_off    = 0;
    gc->done        = done;
    gc->ud          = ud;
    gc->message[0]  = '\0';
    gc->deadline_ms = now_mono_ms() + gc->request_timeout_ms;
    gc->late_look   = false;

    if (gc->sess && !nghttp2_session_check_request_allowed(gc->sess))
        disconnect(gc);
    if (gc->sess && conn_state_of(gc->c) == CONN_READY && conn_worn(gc->c)) {
        log_debug("h2: ending the session with %s, which has carried enough", gc->authority);
        end_session(gc);
    }

    if (conn_state_of(gc->c) == CONN_READY && gc->sess) {
        gc->phase = HP_ACTIVE;
        if (submit(gc))
            pump(gc, gc->seq);
        return true;
    }

    gc->phase = HP_CONNECTING;
    if (conn_state_of(gc->c) != CONN_CONNECTING && conn_state_of(gc->c) != CONN_HANDSHAKING &&
        conn_open(gc->c) != 0)
        finish_conn_error(gc);
    return true;
}

#else

bool grpc_available(void)
{
    return false;
}

grpc_client *grpc_new(evloop *l, const grpc_config *cfg)
{
    (void)l;
    (void)cfg;
    return nullptr;
}

void grpc_free(grpc_client *gc)
{
    (void)gc;
}

void grpc_set_metadata(grpc_client *gc, const grpc_md *md, size_t count)
{
    (void)gc;
    (void)md;
    (void)count;
}

void grpc_set_encoding(grpc_client *gc, const char *enc)
{
    (void)gc;
    (void)enc;
}

uint64_t grpc_tick(grpc_client *gc, uint64_t now_ms)
{
    (void)gc;
    (void)now_ms;
    return 60000;
}

bool grpc_call(grpc_client *gc, const char *method, const char *bearer, const char *msg,
               size_t msg_len, grpc_done_fn done, void *ud)
{
    (void)gc;
    (void)method;
    (void)bearer;
    (void)msg;
    (void)msg_len;
    (void)done;
    (void)ud;
    return false;
}

#endif
