#include "otlpwire.h"

#include <string.h>

#include "grpc.h"
#include "proto.h"
#include "util.h"

/* ------------------------------------------------------------ severity -- */

/* The specification's own mapping appendix, in this agent's enum order.
 *
 * OTLP's scale has four steps per level -- INFO, INFO2, INFO3, INFO4 -- so
 * that systems with more levels than the usual six have somewhere to put
 * them. This agent has eight severities and needs two of the in-between
 * steps: NOTICE, which OTLP has no name for and the appendix maps syslog's to
 * INFO2. Everything else lands on a level's base step. */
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
    /* A severity from outside the enum is a bug elsewhere, and answering
     * UNSPECIFIED is the honest reading of it: the agent does not know. */
    if ((unsigned)s >= _Countof(SEVERITY))
        return OTLP_SEVERITY_UNSPECIFIED;
    return SEVERITY[s];
}

/* ------------------------------------------------------------- statuses -- */

bool otlp_http_retryable(int status)
{
    /* The four the specification names, and 408. Notably not 500: OTLP
     * treats a plain Internal Server Error as permanent, on the grounds that a
     * receiver which meant "come back later" has three codes to say it with.
     * 408 is no receiver's: a proxy in front of one says it when the request
     * came too slowly to be read, and nothing of it reached the receiver. */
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
        /* Two different things wear this code. With a retry delay attached it
         * is backpressure and will clear; without one it is "your request is
         * larger than I accept", which the same bytes cannot fix. */
        return throttled;
    default:
        /* INVALID_ARGUMENT, UNIMPLEMENTED, UNAUTHENTICATED, PERMISSION_DENIED,
         * INTERNAL, UNKNOWN: the specification lists none of them, and the
         * batch would be refused the same way for as long as it was sent. */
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

    /* Every byte is OR-ed together on the way past, so that "was any of it
     * non-zero" costs nothing over the decode it is already doing. */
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

    /* No body at all. A 204 has none by definition, and a receiver with
     * nothing to report sends an empty message rather than an absent one --
     * both mean the same thing and both arrive here. */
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
                /* It goes into a log line, so it cannot carry the bytes that
                 * would end one. A receiver is not expected to send these; a
                 * receiver is not what we are defending against. */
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
    /* Nothing half-read: a caller that gets false must not act on a count that
     * came out of bytes which stopped making sense part-way through. */
    memset(out, 0, sizeof(*out));
    return false;
}

/* ------------------------------------------------------------- encoding -- */

/* Every field written here is length-delimited, so a tag is the field number
 * shifted up three with the wire type in the low bits. All of OTLP's numbers
 * on this path are under 16, which is one byte -- but the size and the store
 * agree by construction rather than by that happening to be true. */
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

/* memcpy(p, nullptr, 0) is undefined, and an empty run reaches here routinely --
 * a group whose resource resolved to nothing, a scope with no version. */
static char *put_run(char *p, const char *src, size_t len)
{
    mem_copy(p, src, len);
    return p + len;
}

int otlp_put_kv(buf *b, uint32_t field, const char *key, size_t klen, const char *val,
                size_t vlen)
{
    /* An empty value is still written as a string. AnyValue is a oneof, so
     * leaving it out would say "this attribute has no value at all", which is
     * a different thing from an attribute whose value is the empty string. */
    /* Nearly every pair is short enough that each of its four lengths is one
     * byte -- the outer one, kv, is the largest, at the two names and six
     * framing bytes -- and every tag here is one byte too: then it is stores,
     * with nothing to size. */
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

    /* The size above and the stores below go through the same two helpers, so
     * the two cannot drift into disagreeing: there is no second expression of
     * the arithmetic to get wrong. */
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
    /* The log records are already a run of OTLP_F_LOG_RECORDS fields, so they
     * are the tail of the ScopeLogs body with nothing to wrap them in. */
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
