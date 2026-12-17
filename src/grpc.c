#include "grpc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "h2.h"
#include "h2limits.h"
#include "log.h"
#include "proto.h"
#include "util.h"

/* Before each message: a compressed-flag byte, a big-endian 32-bit length. */
static constexpr int GRPC_PREFIX_LEN = 5;

static constexpr int GRPC_MSG_MAX     = 512; /* of grpc-message we keep */
/* Decoded status details we keep: the longest header value h2 delivers,
 * base64-decoded. A Cloud Logging response that rejects some of a thousand
 * entries names each here, and an unreadable list counts all as rejected. */
static constexpr size_t GRPC_DETAILS_MAX = (size_t)H2_MAX_FIELD_BYTES * 8 / 5 / 4 * 3 + 3;
static constexpr int GRPC_AUTH_MAX    = 2304; /* "Bearer " plus a Google access token */

/* The longest delay a server may ask for, as http.c caps Retry-After. A value
 * near 2^64 would wrap the sinks' deadline arithmetic into a tight loop. */
static constexpr uint64_t GRPC_PUSHBACK_MAX_MS = 3600u * 1000u;

/* google.rpc.Status, Any, RetryInfo and Duration, by field number. */
static constexpr uint32_t PB_STATUS_DETAILS   = 3;
static constexpr uint32_t PB_ANY_TYPE_URL     = 1;
static constexpr uint32_t PB_ANY_VALUE        = 2;
static constexpr uint32_t PB_RETRYINFO_DELAY  = 1;
static constexpr uint32_t PB_DURATION_SECONDS = 1;
static constexpr uint32_t PB_DURATION_NANOS   = 2;

struct grpc_client {
    h2_client *h2;

    char auth[GRPC_AUTH_MAX];
    char prefix[GRPC_PREFIX_LEN];

    char message[GRPC_MSG_MAX];
    /* Allocated only for a response with details; freed by the next call. */
    unsigned char *details;
    size_t         details_len;

    grpc_done_fn done;
    void        *ud;

    /* What the caller's messages are compressed with; empty for identity. */
    char encoding[32];

    /* Borrowed; see grpc_set_metadata(). */
    const grpc_md *md;
    size_t         md_count;
};

/* ------------------------------------------------------------- decoding -- */

static bool type_url_is(const void *p, size_t n, const char *suffix)
{
    size_t w = strlen(suffix);
    return n >= w && memcmp((const char *)p + n - w, suffix, w) == 0;
}

/* RetryInfo's retry_delay from a google.rpc.Status, in ms; 0 when absent, so
 * a zero delay is returned as 1. */
static uint64_t retry_info_ms(const void *details, size_t len)
{
    pb_reader st;
    pb_field  f;
    pb_read_init(&st, details, len);
    while (pb_read(&st, &f)) {
        if (f.field != PB_STATUS_DETAILS || f.wire != PB_WIRE_LEN)
            continue;

        pb_reader any;
        pb_field  af;
        bool      is_retry = false;
        pb_read_init(&any, f.data, f.len);
        while (pb_read(&any, &af)) {
            if (af.field == PB_ANY_TYPE_URL && af.wire == PB_WIRE_LEN) {
                is_retry = type_url_is(af.data, af.len, "/google.rpc.RetryInfo");
            } else if (af.field == PB_ANY_VALUE && af.wire == PB_WIRE_LEN && is_retry) {
                pb_reader ri;
                pb_field  rf;
                pb_read_init(&ri, af.data, af.len);
                while (pb_read(&ri, &rf)) {
                    if (rf.field != PB_RETRYINFO_DELAY || rf.wire != PB_WIRE_LEN)
                        continue;
                    uint64_t  secs = 0, nanos = 0;
                    pb_reader du;
                    pb_field  df;
                    pb_read_init(&du, rf.data, rf.len);
                    while (pb_read(&du, &df)) {
                        if (df.wire != PB_WIRE_VARINT)
                            continue;
                        if (df.field == PB_DURATION_SECONDS)
                            secs = df.varint;
                        else if (df.field == PB_DURATION_NANOS)
                            nanos = df.varint;
                    }
                    /* Signed: a negative one arrives huge, so is capped. */
                    if (secs >= GRPC_PUSHBACK_MAX_MS / 1000 || nanos > 999999999u)
                        return GRPC_PUSHBACK_MAX_MS;
                    uint64_t ms = secs * 1000 + nanos / 1000000;
                    return ms ? ms : 1;
                }
            }
        }
    }
    return 0;
}

bool grpc_status_parse(const char *text, int *code)
{
    int         n = 0;
    const char *p = text;
    for (; *p >= '0' && *p <= '9'; p++) {
        n = n * 10 + (*p - '0');
        if (n > 999)
            return false; /* no such status */
    }
    if (p == text || *p != '\0')
        return false;
    *code = n;
    return true;
}

/* grpc-message is percent-encoded; anything that is not a valid escape is
 * kept literally, since the text only goes to a log line. */
static void percent_decode(char *dst, size_t cap, const char *src)
{
    static const char HEX[] = "0123456789abcdefABCDEF";
    size_t            out   = 0;

    for (const char *p = src; *p && out + 1 < cap; p++) {
        /* strchr also finds the terminator, hence the check for both bytes. */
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

/* The gRPC status a non-200 HTTP status maps to, as the protocol requires. */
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
    /* 408 is not in gRPC's table: a proxy timing out a slow request, which
     * reached nothing behind it. */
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
    /* Unknown code. Static, since the caller prints it at once. */
    static char other[16];
    snprintf(other, sizeof(other), "CODE_%d", code);
    return other;
}

bool grpc_code_retryable(int code)
{
    switch (code) {
    case GRPC_UNAVAILABLE:        /* the backend is not there right now */
    case GRPC_DEADLINE_EXCEEDED:  /* it did not finish in time */
    case GRPC_RESOURCE_EXHAUSTED: /* a quota, which refills */
    case GRPC_INTERNAL:           /* Google's own transient failures wear this */
    case GRPC_UNKNOWN:            /* including a stream that died without a status */
    case GRPC_UNAUTHENTICATED:    /* after a fresh token */
    case GRPC_PERMISSION_DENIED:  /* IAM changes propagate; this can heal */
    case GRPC_CANCELLED:          /* cut short on the way: a proxy, a backend going down */
    case GRPC_ABORTED:            /* a collision the service expects to clear */
        return true;
    default:
        /* INVALID_ARGUMENT, NOT_FOUND, FAILED_PRECONDITION, OUT_OF_RANGE,
         * UNIMPLEMENTED: the same bytes would be rejected forever. */
        return false;
    }
}

bool grpc_code_is_auth(int code)
{
    return code == GRPC_UNAUTHENTICATED || code == GRPC_PERMISSION_DENIED;
}

bool grpc_response_too_large(const grpc_response *r)
{
    if (!r->ok)
        return false;
    if (r->http_status == 413)
        return true;
    if (r->code != GRPC_RESOURCE_EXHAUSTED || r->retry_after_ms || !r->message)
        return false;
    return strstr(r->message, "larger than max") != nullptr ||
           strstr(r->message, "exceeds maximum") != nullptr ||
           strstr(r->message, "too large") != nullptr;
}

const char *grpc_response_reason(const grpc_response *r, char *out, size_t cap)
{
    if (!r->ok)
        return r->error ? r->error : "no response";
    snprintf(out, cap, "%s%s%s", grpc_code_name(r->code), r->message && r->message[0] ? ": " : "",
             r->message ? r->message : "");
    return out;
}

/* ------------------------------------------------------------ responses -- */

static void on_h2_done(void *ud, const h2_response *hr)
{
    grpc_client *gc = ud;

    grpc_done_fn done = gc->done;
    void        *cbud = gc->ud;
    gc->done          = nullptr;

    grpc_response r = { .message = "", .body = "", .body_len = 0 };

    if (!hr->ok) {
        r.ok      = false;
        r.error   = hr->error;
        r.failure = hr->failure;
        if (done)
            done(cbud, &r);
        return;
    }

    r.ok          = true;
    r.http_status = hr->status;

    const char *status = h2_header_last(hr, "grpc-status");
    if (hr->status != 200) {
        /* Something in front of the service responded (a proxy, a load
         * balancer, an auth layer); the HTTP status says more. */
        r.code = status_from_http(hr->status);
        snprintf(gc->message, sizeof(gc->message), "HTTP %d", hr->status);
        r.message = gc->message;
    } else if (!status || !grpc_status_parse(status, &r.code)) {
        /* 200 without a valid grpc-status, which the protocol requires: not
         * gRPC, or a stream cut before its trailers. Neither success nor
         * rejection: no result, so it may be resent. */
        if (status)
            snprintf(gc->message, sizeof(gc->message), "the server sent grpc-status \"%.40s\"",
                     status);
        else
            str_copy(gc->message, sizeof(gc->message), "the server sent no grpc-status");
        r.ok      = false;
        r.error   = gc->message;
        r.failure = NET_FAIL_ANSWER;
        if (done)
            done(cbud, &r);
        return;
    } else {
        const char *msg = h2_header_last(hr, "grpc-message");
        if (msg) {
            percent_decode(gc->message, sizeof(gc->message), msg);
            r.message = gc->message;
        }
    }

    const char *pushback = h2_header_last(hr, "grpc-retry-pushback-ms");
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
        if (ok)
            r.retry_after_ms = ms > GRPC_PUSHBACK_MAX_MS ? GRPC_PUSHBACK_MAX_MS : ms;
    }

    const char *details = h2_header_last(hr, "grpc-status-details-bin");
    if (details && details[0]) {
        size_t  text = strlen(details);
        size_t  room = text / 4 * 3 + 3;
        ssize_t n    = -1;
        if (room <= GRPC_DETAILS_MAX && (gc->details = malloc(room)) != nullptr)
            n = base64_decode(gc->details, room, details, text);
        if (n > 0) {
            gc->details_len = (size_t)n;
            r.details       = gc->details;
            r.details_len   = gc->details_len;
            if (r.retry_after_ms == 0)
                r.retry_after_ms = retry_info_ms(r.details, r.details_len);
        } else {
            /* Not fatal: the status is the result and the details only add
             * to it, but the caller is told they were lost. */
            r.details_lost = true;
            log_debug("grpc: could not keep grpc-status-details-bin (%zu bytes)", text);
        }
    }

    /* An empty body is normal: WriteLogEntriesResponse has no fields, and a
     * failed call sends no message. */
    r.oversize = hr->oversize;
    if (hr->body_len >= GRPC_PREFIX_LEN) {
        const unsigned char *p   = (const unsigned char *)hr->body;
        uint32_t             len = ((uint32_t)p[1] << 24) | ((uint32_t)p[2] << 16) |
                       ((uint32_t)p[3] << 8) | (uint32_t)p[4];
        if (p[0] == 0 && (size_t)len + GRPC_PREFIX_LEN <= hr->body_len) {
            r.body     = hr->body + GRPC_PREFIX_LEN;
            r.body_len = len;
        }
        /* p[0] == 1 (compressed) is invalid: the request accepts identity
         * only. Such a body is left empty rather than passed on as protobuf. */
    }

    if (done)
        done(cbud, &r);
}

/* ------------------------------------------------------------------- API -- */

bool grpc_available(void)
{
    return h2_available();
}

grpc_client *grpc_new(evloop *l, const grpc_config *cfg)
{
    if (!h2_available())
        return nullptr;

    grpc_client *gc = calloc(1, sizeof(*gc));
    if (!gc)
        return nullptr;

    const h2_config hc = {
        .host               = cfg->host,
        .port               = cfg->port,
        .tls                = cfg->tls,
        .ca_file            = cfg->ca_file,
        .ca_pem             = cfg->ca_pem,
        .insecure           = cfg->insecure,
        .connect_timeout_ms = cfg->connect_timeout_ms,
        .request_timeout_ms = cfg->request_timeout_ms,
        .idle_timeout_ms    = cfg->idle_timeout_ms,
        .max_response_bytes = cfg->max_response_bytes,
    };
    gc->h2 = h2_new(l, &hc);
    if (!gc->h2) {
        free(gc);
        return nullptr;
    }
    return gc;
}

void grpc_free(grpc_client *gc)
{
    if (!gc)
        return;
    h2_free(gc->h2);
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
    return h2_tick(gc->h2, now_ms);
}

bool grpc_call(grpc_client *gc, const char *method, const char *bearer, const char *msg,
               size_t msg_len, grpc_done_fn done, void *ud)
{
    /* 4 GiB is the format's limit; past it the length would be truncated. */
    if (msg_len > 0xffffffffu)
        return false;

    /* A call in flight borrows the prefix and callback: refuse first. */
    if (!h2_idle(gc->h2))
        return false;

    /* The last response's details were valid only during its callback. */
    free(gc->details);
    gc->details     = nullptr;
    gc->details_len = 0;

    /* The caller compressed the buffer (grpc_set_encoding()). */
    gc->prefix[0] = gc->encoding[0] ? 1 : 0;
    gc->prefix[1] = (char)((msg_len >> 24) & 0xff);
    gc->prefix[2] = (char)((msg_len >> 16) & 0xff);
    gc->prefix[3] = (char)((msg_len >> 8) & 0xff);
    gc->prefix[4] = (char)(msg_len & 0xff);

    /* At most eight headers of our own, plus the caller's metadata. */
    h2_header hdrs[8 + GRPC_MAX_METADATA];
    uint32_t  nh = 0;

    hdrs[nh++] = (h2_header){ .name = ":method", .value = "POST" };
    hdrs[nh++] = (h2_header){ .name = ":path", .value = method };
    /* Not "application/grpc+proto": Google's API frontend routes on the exact
     * string and responds HTTP 404 to the suffixed one. */
    hdrs[nh++] = (h2_header){ .name = "content-type", .value = "application/grpc" };
    /* Required: a proxy that cannot carry trailers must refuse the request
     * rather than lose its status. */
    hdrs[nh++] = (h2_header){ .name = "te", .value = "trailers" };
    /* Responses must come uncompressed: nothing here decompresses them. */
    hdrs[nh++] = (h2_header){ .name = "grpc-accept-encoding", .value = "identity" };
    if (gc->encoding[0])
        hdrs[nh++] = (h2_header){ .name = "grpc-encoding", .value = gc->encoding };
    for (size_t i = 0; i < gc->md_count; i++)
        hdrs[nh++] = (h2_header){ .name      = gc->md[i].name,
                                  .value     = gc->md[i].value,
                                  .sensitive = true };
    hdrs[nh++] = (h2_header){ .name  = "user-agent",
                              .value = "logagent/" LOGAGENT_VERSION " grpc-c/0" };

    if (bearer) {
        /* A truncated token must not be sent. */
        int an = snprintf(gc->auth, sizeof(gc->auth), "Bearer %s", bearer);
        if (an < 0 || (size_t)an >= sizeof(gc->auth))
            return false;
        hdrs[nh++] = (h2_header){ .name = "authorization", .value = gc->auth, .sensitive = true };
    }

    const h2_slice body[] = {
        { gc->prefix, GRPC_PREFIX_LEN },
        { msg, msg_len },
    };

    gc->done        = done;
    gc->ud          = ud;
    gc->details_len = 0;
    gc->message[0]  = '\0';

    if (!h2_request(gc->h2, hdrs, nh, body, msg_len ? 2 : 1, on_h2_done, gc)) {
        gc->done = nullptr;
        return false;
    }
    return true;
}
