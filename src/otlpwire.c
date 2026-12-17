#include "otlpwire.h"

#include <string.h>

#include "grpc.h"
#include "proto.h"
#include "util.h"

/* ------------------------------------------------------------ severity -- */

/* The specification's mapping appendix, in this agent's enum order. NOTICE,
 * which OTLP lacks, goes to INFO2, where the appendix puts syslog's. */
static const uint32_t SEVERITY[] = {
    [LOG_SEV_UNKNOWN] = OTLP_SEVERITY_UNSPECIFIED,
    [LOG_SEV_TRACE]   = OTLP_SEVERITY_TRACE,
    [LOG_SEV_DEBUG]   = OTLP_SEVERITY_DEBUG,
    [LOG_SEV_INFO]    = OTLP_SEVERITY_INFO,
    [LOG_SEV_NOTICE]  = OTLP_SEVERITY_INFO2,
    [LOG_SEV_WARN]    = OTLP_SEVERITY_WARN,
    [LOG_SEV_ERROR]   = OTLP_SEVERITY_ERROR,
    [LOG_SEV_FATAL]   = OTLP_SEVERITY_FATAL,
};

uint32_t otlp_severity_number(log_severity s)
{
    /* Out of range is a bug elsewhere; UNSPECIFIED says "not known". */
    if ((unsigned)s >= _Countof(SEVERITY))
        return OTLP_SEVERITY_UNSPECIFIED;
    return SEVERITY[s];
}

/* ------------------------------------------------------------- statuses -- */

bool otlp_http_retryable(int status)
{
    /* The specification's four, and 408. Not 500: OTLP treats it as permanent,
     * since a receiver has three codes for "come back later". 408 comes from a
     * proxy when the request arrived too slowly, so none of it was received. */
    return status == 408 || status == 429 || status == 502 || status == 503 || status == 504;
}

bool otlp_grpc_retryable(int code, bool throttled)
{
    switch (code) {
    case GRPC_CANCELLED:         /* the stream went away mid-call */
    case GRPC_DEADLINE_EXCEEDED: /* it did not finish in time */
    case GRPC_ABORTED:           /* a conflict the receiver expects to clear */
    case GRPC_OUT_OF_RANGE:      /* listed by OTLP, unlike everywhere else */
    case GRPC_UNAVAILABLE:       /* the receiver is not there right now */
    case GRPC_DATA_LOSS:
        return true;
    case GRPC_RESOURCE_EXHAUSTED:
        /* With a retry delay this is backpressure and clears; without one the
         * request is too large, which the same bytes cannot fix. */
        return throttled;
    default:
        /* INVALID_ARGUMENT, UNIMPLEMENTED, UNAUTHENTICATED, PERMISSION_DENIED,
         * INTERNAL, UNKNOWN: not listed by the specification. */
        return false;
    }
}

/* ------------------------------------------------------------ trace ids -- */

static int hex_nibble(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

bool otlp_hex_id(const char *s, size_t len, uint8_t *out, size_t want)
{
    if (!s || len != want * 2)
        return false;

    /* OR-ing every byte detects an all-zero id at no extra cost. */
    unsigned char seen = 0;
    for (size_t i = 0; i < want; i++) {
        int hi = hex_nibble((unsigned char)s[i * 2]);
        int lo = hex_nibble((unsigned char)s[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return false;
        out[i] = (uint8_t)((unsigned)hi << 4 | (unsigned)lo);
        seen |= out[i];
    }
    return seen != 0;
}

/* ------------------------------------------------------------- response -- */

bool otlp_response_read(const void *body, size_t len, otlp_result *out)
{
    memset(out, 0, sizeof(*out));

    /* A 204, or an empty message from a receiver with nothing to report. */
    if (len == 0)
        return true;

    pb_reader top;
    pb_field  f;
    pb_read_init(&top, body, len);

    while (pb_read(&top, &f)) {
        if (f.field != OTLP_F_PARTIAL_SUCCESS || f.wire != PB_WIRE_LEN)
            continue; /* a field this agent does not read; the value is consumed */

        pb_reader ps;
        pb_field  g;
        pb_read_init(&ps, f.data, f.len);
        while (pb_read(&ps, &g)) {
            if (g.field == OTLP_F_REJECTED_RECORDS && g.wire == PB_WIRE_VARINT) {
                out->rejected = g.varint;
            } else if (g.field == OTLP_F_ERROR_MESSAGE && g.wire == PB_WIRE_LEN) {
                size_t n = g.len < sizeof(out->message) - 1 ? g.len : sizeof(out->message) - 1;
                memcpy(out->message, g.data, n);
                out->message[n] = '\0';
                /* It goes into a log line, so no control bytes. */
                for (size_t i = 0; i < n; i++) {
                    unsigned char c = (unsigned char)out->message[i];
                    if (c < 0x20 || c == 0x7f)
                        out->message[i] = ' ';
                }
            }
        }
        if (!pb_read_ok(&ps))
            goto bad;
    }
    if (!pb_read_ok(&top))
        goto bad;
    return true;

bad:
    /* No partial result from bytes that stopped making sense part-way. */
    memset(out, 0, sizeof(*out));
    return false;
}

/* ------------------------------------------------------------- encoding -- */

/* Tags of length-delimited fields; size and store use the same varint code. */
static size_t tag_size(uint32_t field)
{
    return pb_varint_size(((uint64_t)field << 3) | PB_WIRE_LEN);
}

static size_t put_tag(char *p, uint32_t field)
{
    return pb_varint_put(p, ((uint64_t)field << 3) | PB_WIRE_LEN);
}

/* tag, length, body -- the shape every one of these fields has. */
static size_t field_size(uint32_t field, size_t body)
{
    return tag_size(field) + pb_varint_size(body) + body;
}

static char *put_header(char *p, uint32_t field, size_t body)
{
    p += put_tag(p, field);
    p += pb_varint_put(p, body);
    return p;
}

/* memcpy(p, nullptr, 0) is undefined, and empty runs are routine. */
static char *put_run(char *p, const char *src, size_t len)
{
    mem_copy(p, src, len);
    return p + len;
}

int otlp_put_kv(buf *b, uint32_t field, const char *key, size_t klen, const char *val,
                size_t vlen)
{
    /* An empty value is still written: AnyValue is a oneof, and leaving it out
     * would mean "no value" rather than the empty string. */
    /* Fast path: all four lengths (kv, the largest, is both strings plus six
     * framing bytes) and every tag fit in one byte, so it is plain stores. */
    if (field < 16 && klen + vlen <= 127 - 6) {
        size_t any = 2 + vlen, kv = 2 + klen + 2 + any, all = 2 + kv;
        if (buf_reserve(b, all) != 0)
            return -1;
        char *p = b->p + b->len;
        p[0]    = (char)((field << 3) | PB_WIRE_LEN);
        p[1]    = (char)kv;
        p[2]    = (char)((OTLP_F_KEY << 3) | PB_WIRE_LEN);
        p[3]    = (char)klen;
        mem_copy(p + 4, key, klen);
        p += 4 + klen;
        p[0] = (char)((OTLP_F_VALUE << 3) | PB_WIRE_LEN);
        p[1] = (char)any;
        p[2] = (char)((OTLP_F_STRING_VALUE << 3) | PB_WIRE_LEN);
        p[3] = (char)vlen;
        mem_copy(p + 4, val, vlen);
        b->len += all;
        return 0;
    }

    size_t any = field_size(OTLP_F_STRING_VALUE, vlen);
    size_t kv  = field_size(OTLP_F_KEY, klen) + field_size(OTLP_F_VALUE, any);
    size_t all = field_size(field, kv);

    if (buf_reserve(b, all) != 0)
        return -1;

    /* Sizes and stores use the same helpers, so they cannot disagree. */
    char *p = b->p + b->len;
    p       = put_header(p, field, kv);
    p       = put_header(p, OTLP_F_KEY, klen);
    p       = put_run(p, key, klen);
    p       = put_header(p, OTLP_F_VALUE, any);
    p       = put_header(p, OTLP_F_STRING_VALUE, vlen);
    put_run(p, val, vlen);

    b->len += all;
    return 0;
}

int otlp_put_any_string(buf *b, uint32_t field, const char *val, size_t vlen)
{
    size_t any = field_size(OTLP_F_STRING_VALUE, vlen);
    size_t all = field_size(field, any);

    if (buf_reserve(b, all) != 0)
        return -1;

    char *p = b->p + b->len;
    p       = put_header(p, field, any);
    p       = put_header(p, OTLP_F_STRING_VALUE, vlen);
    put_run(p, val, vlen);

    b->len += all;
    return 0;
}

int otlp_put_scope(buf *b, const char *name, const char *version)
{
    if (pb_string(b, OTLP_F_SCOPE_NAME, name) != 0)
        return -1;
    /* An unversioned scope is legal; an empty version string is noise. */
    if (version && *version && pb_string(b, OTLP_F_SCOPE_VERSION, version) != 0)
        return -1;
    return 0;
}

/* The lengths of a ResourceLogs around records_len bytes of records: its two
 * nested messages', the whole field's, and what comes before the records. */
typedef struct {
    size_t scope_logs, res_logs, all, head;
} group_size;

static group_size group_size_of(size_t scope_len, size_t resource_len, size_t records_len)
{
    group_size z;
    z.scope_logs = field_size(OTLP_F_SCOPE, scope_len) + records_len;
    z.res_logs   = field_size(OTLP_F_RESOURCE, resource_len) +
                 field_size(OTLP_F_SCOPE_LOGS, z.scope_logs);
    z.all  = field_size(OTLP_F_RESOURCE_LOGS, z.res_logs);
    z.head = z.all - records_len;
    return z;
}

static char *put_group_head(char *p, const group_size *z, const char *scope, size_t scope_len,
                            const char *resource, size_t resource_len)
{
    p = put_header(p, OTLP_F_RESOURCE_LOGS, z->res_logs);

    p = put_header(p, OTLP_F_RESOURCE, resource_len);
    p = put_run(p, resource, resource_len);

    p = put_header(p, OTLP_F_SCOPE_LOGS, z->scope_logs);
    p = put_header(p, OTLP_F_SCOPE, scope_len);
    return put_run(p, scope, scope_len);
}

int otlp_put_group(buf *out, const char *scope, size_t scope_len, const char *resource,
                   size_t resource_len, const char *records, size_t records_len)
{
    group_size z = group_size_of(scope_len, resource_len, records_len);
    if (buf_reserve(out, z.all) != 0)
        return -1;
    char *p = put_group_head(out->p + out->len, &z, scope, scope_len, resource, resource_len);
    /* The records are already OTLP_F_LOG_RECORDS fields: the body's tail. */
    put_run(p, records, records_len);
    out->len += z.all;
    return 0;
}

size_t otlp_group_head_size(size_t scope_len, size_t resource_len, size_t records_len)
{
    return group_size_of(scope_len, resource_len, records_len).head;
}

void otlp_group_head_write(char *at, const char *scope, size_t scope_len, const char *resource,
                           size_t resource_len, size_t records_len)
{
    group_size z = group_size_of(scope_len, resource_len, records_len);
    put_group_head(at, &z, scope, scope_len, resource, resource_len);
}
