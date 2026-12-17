/* sink_gcp.c -- batches records and writes them to Google Cloud Logging, over
 * REST (JSON) or gRPC.
 *
 * Every entry must name its log and the Kubernetes object that produced it;
 * Cloud Logging infers neither. The resource labels come from the metadata
 * server.
 *   - Sending needs a token (gcemeta), which expires; without one the sink
 *     waits and the queue fills.
 *   - insertId makes a replayed record a duplicate that Cloud Logging drops
 *     (see build_insert_id()).
 *   - partialSuccess is on, so one bad entry (too large, a bad timestamp)
 *     does not fail the whole request.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cacerts.h"
#include "gcemeta.h"
#include "grpc.h"
#include "http.h"
#include "httplog.h"
#include "json.h"
#include "log.h"
#include "proto.h"
#include "sink.h"
#include "source.h"
#include "util.h"

#define GCP_HOST     "logging.googleapis.com"
#define GCP_PATH     "/v2/entries:write"
#define GCP_URL      "https://" GCP_HOST GCP_PATH

static constexpr unsigned GCP_BACKOFF_BASE = 500u;
static constexpr unsigned GCP_BACKOFF_MAX  = 60000u;
static constexpr int GCP_COMPLAIN_EVERY    = 10;

/* The gRPC method: the same API and entries, encoded as protobuf. */
#define GCP_GRPC_METHOD "/google.logging.v2.LoggingServiceV2/WriteLogEntries"

/* Field numbers from the published protos; a wrong one fails silently.
 * google/logging/v2/{logging,log_entry}.proto,
 * google/logging/type/http_request.proto, google/api/monitored_resource.proto,
 * google/protobuf/{timestamp,duration,struct}.proto. */
static constexpr int PB_WRITE_LOG_NAME        = 1;
static constexpr int PB_WRITE_RESOURCE        = 2;
static constexpr int PB_WRITE_LABELS          = 3;
static constexpr int PB_WRITE_ENTRIES         = 4;
static constexpr int PB_WRITE_PARTIAL_SUCCESS = 5;

static constexpr int PB_ENTRY_INSERT_ID    = 4;
static constexpr int PB_ENTRY_TEXT_PAYLOAD = 3;
static constexpr int PB_ENTRY_JSON_PAYLOAD = 6;
static constexpr int PB_ENTRY_HTTP_REQUEST = 7;
static constexpr int PB_ENTRY_RESOURCE     = 8;
static constexpr int PB_ENTRY_TIMESTAMP    = 9;
static constexpr int PB_ENTRY_SEVERITY     = 10;
static constexpr int PB_ENTRY_LABELS       = 11;
static constexpr int PB_ENTRY_LOG_NAME     = 12;
static constexpr int PB_ENTRY_OPERATION       = 15;
static constexpr int PB_ENTRY_TRACE           = 22;
static constexpr int PB_ENTRY_SOURCE_LOCATION = 23;
static constexpr int PB_ENTRY_SPAN_ID         = 27;
static constexpr int PB_ENTRY_TRACE_SAMPLED   = 30;

static constexpr int PB_RESOURCE_TYPE   = 1;
static constexpr int PB_RESOURCE_LABELS = 2;

/* Both Timestamp and Duration, which have the same shape. */
static constexpr int PB_TIME_SECONDS = 1;
static constexpr int PB_TIME_NANOS   = 2;

static constexpr int PB_MAP_KEY   = 1;
static constexpr int PB_MAP_VALUE = 2;

static constexpr int PB_STRUCT_FIELDS = 1;
/* google.protobuf.Value's arms. NullValue's only enumerator is zero, so an
 * explicit null is the varint field set to 0, not left out. */
static constexpr int PB_VALUE_NULL   = 1;
static constexpr int PB_VALUE_NUMBER = 2;
static constexpr int PB_VALUE_STRING = 3;
static constexpr int PB_VALUE_BOOL   = 4;

static constexpr int PB_HTTPLOG_METHOD    = 1;
static constexpr int PB_HTTPLOG_URL       = 2;
static constexpr int PB_HTTPLOG_REQ_SIZE  = 3;
static constexpr int PB_HTTPLOG_STATUS    = 4;
static constexpr int PB_HTTPLOG_RESP_SIZE = 5;
static constexpr int PB_HTTPLOG_UA        = 6;
static constexpr int PB_HTTPLOG_REMOTE_IP = 7;
static constexpr int PB_HTTPLOG_REFERER   = 8;
static constexpr int PB_HR_LATENCY        = 14;
static constexpr int PB_HTTPLOG_PROTOCOL  = 15;

/* The API's limits: 10 MB and 1000 entries per request. Batch limits are
 * clamped below both: a request over them is refused whole. */
static constexpr int GCP_MAX_ENTRIES      = CLOUD_LOGGING_MAX_ENTRIES;
static constexpr unsigned GCP_MAX_REQUEST = CLOUD_LOGGING_MAX_REQUEST;

/* The server rejects entries over 256 KB. input.max_record_bytes defaults to
 * that, but JSON escaping can double a line of control characters. */
static constexpr unsigned GCP_MAX_ENTRY = 256u * 1024;

/* The longest response read: a kilobyte of refusal for each of 1000 entries. */
static constexpr unsigned GCP_MAX_RESPONSE = 1024u * 1024;

/* Encoding stops adding entries at this size; only one more entry (at most
 * GCP_MAX_ENTRY) and separators can follow, so the limit is never passed. */
static constexpr unsigned GCP_SOFT_CEILING = GCP_MAX_REQUEST - GCP_MAX_ENTRY - 64u * 1024;
/* Unsigned: the ceiling must not wrap, or batches would stop closing. */
static_assert(GCP_MAX_REQUEST > GCP_MAX_ENTRY + 64u * 1024,
              "GCP_SOFT_CEILING would wrap: the request cap must exceed the "
              "entry cap plus its margin");

static constexpr int GCP_TOKEN_WAIT_MS = 250;

/* The node's label: the one GKE's own agent uses, so "everything from this
 * node" is the same query as on a managed cluster. */
#define GCP_NODE_LABEL "compute.googleapis.com/resource_name"

/* The table pick_lead() counts a batch's files in: more slots than a node has
 * containers, so each file finds its own within a few probes. */
static constexpr unsigned LEAD_SLOTS  = 128;
static constexpr unsigned LEAD_PROBES = 8;

typedef enum {
    GCP_IDLE = 0,
    GCP_INFLIGHT,
    GCP_BACKOFF,
} gcp_state;

/* REST (JSON) or gRPC (protobuf, as Google's own clients use). Only the wire
 * differs: what an entry says is decided once for both. */
typedef enum {
    GCP_TRANSPORT_REST = 0,
    GCP_TRANSPORT_GRPC,
} gcp_transport;

/* How to re-encode an entry over the size limit (fit_entry()); zero: none. */
typedef struct {
    bool       cut;      /* the entry is being made to fit, and says so */
    size_t     msg_len;  /* how much of the message is sent */
    field_mask left_out; /* lifted fields that are not sent */
    unsigned   fields_out;
} gcp_fit;

typedef struct {
    sink         base;
    evloop      *loop;
    gcp_transport transport;
    /* Exactly one is set; a reload cannot change `transport`. */
    http_client *http;
    grpc_client *grpc;
    gcemeta     *meta;
    bool         own_meta;

    char path[256];
    char node[256];

    /* Overrides for the metadata server's facts, for use outside GKE. */
    char *cfg_project;
    char *cfg_cluster;
    char *cfg_location;

    uint32_t batch_entries;
    uint64_t batch_bytes;
    uint64_t batch_timeout_ms;

    gcp_state state;

    record **recs;
    uint32_t rec_count; /* records held in recs[]: encoded prefix + carry */
    uint32_t enc_count; /* how many of them the current body encodes */
    /* What the last entry encoded left out of its labels (fields_cut). */
    uint32_t entry_cuts;
    /* What each encoded entry left out, by position; counted when its request
     * settles, since retries, splits and fitting encode entries again. */
    uint8_t *fcut;
    /* The body size limit, and after a too-large refusal the entry limit for
     * the next request (else 0): see too_large(). */
    sink_ceiling ceiling;
    uint32_t     enc_limit;
    uint64_t rec_bytes;
    uint64_t first_added_ms;
    bool     flush_now;

    buf        body; /* the encoded request; borrowed by the transport in flight */
    buf_recent sent; /* body's length in the last requests */
    char       auth[2304];

    uint32_t    attempt;
    uint64_t    sent_at;
    uint64_t    next_try_ms;
    uint64_t    batch_started_ms;
    loop_timer *timer;

    bool     waiting_for_token; /* so the wait is logged once, not every tick */
    uint64_t token_serial;      /* which token the batch in flight was signed with */

    /* The log name and resource for the current file and stream, rendered
     * once per file. id_name_len splits the two, so an entry can leave out
     * whichever the request says (encode_said_once). The facts are part of
     * the key: the resource needs them, and they may arrive later. */
    buf              id_memo;
    size_t           id_name_len;
    /* The sink-wide parts of the log name and resource (project, location,
     * cluster), rendered once per metadata response, so a change of file
     * renders only the file's own values. */
    buf              name_head;
    buf              res_head;
    const gce_facts *head_facts;
    bool             head_ready;
    /* The file's constant label pairs (the workload), without braces:
     * label_fields adds the record's own values to the same object. */
    buf              lbl_memo;
    /* For a lifted object's members while encoding: see special_members(). */
    arena            scratch;

    /* Set by encode_batch: the lead file and stream, whose resource and log
     * the request says once. said_once_labels is the request's label bytes;
     * unsaid is what the last entry left to the request, which still counts
     * against the entry's size limit: the server stores the full entry. */
    const source    *lead_src;
    bool             lead_stderr;
    size_t           said_once_labels;
    size_t           unsaid;
    /* "<node>-<inode>-<birth>-": an insertId without its stamp and offset. */
    char             iid_prefix[128];
    size_t           iid_prefix_len;
    const source    *iid_src;
    ino_t            iid_ino;
    uint64_t         iid_birth;
    const gce_facts *iid_facts;

    const source    *id_src;
    ino_t            id_ino;
    uint32_t         id_serial;
    log_stream       id_stream;
    const gce_facts *id_facts;

    /* Lifted fields sent as labels, which Cloud Logging indexes. */
    char    *label_fields[SINK_MAX_LABEL_FIELDS];
    /* Measured once: label_field_mask() runs per field of every record. */
    size_t   label_field_lens[SINK_MAX_LABEL_FIELDS];
    uint32_t label_field_count;

    metric *m_writes;
    metric *m_retries;
    metric *m_bytes;
    /* parse.json.lift_nulls. Only then is a lifted "null" a null the line
     * stated; otherwise it is a string, and sending a null would invent one. */
    bool    lift_nulls;

    gcp_fit fit;
    /* Encoded bytes of the last entry's message, for fit_entry(). */
    size_t  msg_enc;
    metric *m_cut;
} gcp_sink;

/* How much of the message the entry carries: all, unless being fitted. */
static size_t msg_sent(const gcp_sink *gs, const record *r)
{
    return gs->fit.cut ? utf8_cut(r->msg, r->msg_len, gs->fit.msg_len) : r->msg_len;
}

static bool is_grpc(const gcp_sink *gs)
{
    return gs->transport == GCP_TRANSPORT_GRPC;
}

/* ------------------------------------------------------------ identity -- */

static const char *or_empty(const char *s)
{
    return s ? s : "";
}

/* Config wins over the metadata server; a plain VM has no GKE facts. */
static const char *project_of(const gcp_sink *gs)
{
    const gce_facts *f = gcemeta_facts(gs->meta);
    if (gs->cfg_project)
        return gs->cfg_project;
    return f ? f->project_id : nullptr;
}

static const char *cluster_of(const gcp_sink *gs)
{
    const gce_facts *f = gcemeta_facts(gs->meta);
    if (gs->cfg_cluster)
        return gs->cfg_cluster;
    return f ? f->cluster_name : nullptr;
}

/* The cluster's location (region or zone), else the instance's zone: right
 * for a zonal cluster, the closest guess for a regional one. */
static const char *location_of(const gcp_sink *gs)
{
    const gce_facts *f = gcemeta_facts(gs->meta);
    if (gs->cfg_location)
        return gs->cfg_location;
    if (f && f->cluster_location)
        return f->cluster_location;
    return f ? f->zone : nullptr;
}

static const char *node_of(const gcp_sink *gs)
{
    const gce_facts *f = gcemeta_facts(gs->meta);
    if (gs->node[0])
        return gs->node;
    return f && f->instance_name ? f->instance_name : "";
}

/* log_severity_name() uses Cloud Logging's names, except TRACE, which becomes
 * DEBUG. An unknown severity is left out: the server assumes DEFAULT. */
static const char *gcp_severity(log_severity s)
{
    if (s == LOG_SEV_UNKNOWN)
        return nullptr;
    if (s == LOG_SEV_TRACE)
        return "DEBUG";
    return log_severity_name(s);
}

/* The same as the enum's wire number, a hundred apart, hence a table. Zero is
 * DEFAULT, which an absent field means, so an unknown severity is left out. */
static int gcp_severity_value(log_severity s)
{
    switch (s) {
    /* TRACE rounds to DEBUG, as in gcp_severity(). */
    case LOG_SEV_TRACE:
    case LOG_SEV_DEBUG:  return 100;
    case LOG_SEV_INFO:   return 200;
    case LOG_SEV_NOTICE: return 300;
    case LOG_SEV_WARN:   return 400;
    case LOG_SEV_ERROR:  return 500;
    case LOG_SEV_FATAL:  return 600; /* CRITICAL */
    case LOG_SEV_UNKNOWN:
    default:             return 0;
    }
}

/* ------------------------------------------------------------- encoding -- */

static int put_str(buf *b, const char *s)
{
    return buf_puts(b, s);
}

static int put_json_str(buf *b, const char *s, size_t len)
{
    if (buf_putc(b, '"') != 0 || buf_append_json_escaped(b, s, len) != 0)
        return -1;
    return buf_putc(b, '"');
}

static int put_kv(buf *b, const char *key, const char *val)
{
    if (buf_puts_lit(b, "\"") != 0 || put_str(b, key) != 0 || buf_puts_lit(b, "\":") != 0)
        return -1;
    return put_json_str(b, val, strlen(val));
}

static bool heads_ready(gcp_sink *gs);

/* The resource as a JSON member, comma first: the shared head, then this
 * file's three labels. */
static int encode_resource(gcp_sink *gs, buf *b, const record *r)
{
    const pod_identity *id = &r->src->pod;

    if (!heads_ready(gs) || buf_append(b, gs->res_head.p, gs->res_head.len) != 0)
        return -1;
    if (buf_puts_lit(b, ",") != 0 || put_kv(b, "namespace_name", or_empty(id->namespace_)) != 0)
        return -1;
    if (buf_puts_lit(b, ",") != 0 || put_kv(b, "pod_name", or_empty(id->pod)) != 0)
        return -1;
    if (buf_puts_lit(b, ",") != 0 || put_kv(b, "container_name", or_empty(id->container)) != 0)
        return -1;
    return buf_puts_lit(b, "}}");
}

/* ---------------------------------------------------------- httpRequest -- */

static int put_hr_field(buf *b, bool *any, const char *key, size_t key_len, const httplog_val *v)
{
    if (!v->v)
        return 0;
    if ((*any && buf_putc(b, ',') != 0) || buf_putc(b, '"') != 0 ||
        buf_append(b, key, key_len) != 0 || buf_puts_lit(b, "\":") != 0)
        return -1;
    *any = true;
    return put_json_str(b, v->v, v->len);
}
/* The key is a literal, so its length is a constant. Presence is checked at
 * the call: most fields are absent, and a call costs its prologue. */
#define put_hr_str(b, any, key, val)                                                      \
    ((val)->v ? put_hr_field((b), (any), "" key, sizeof(key) - 1, (val)) : 0)

static int encode_http_request(buf *b, const httplog_val *slot)
{
    bool any = false;

    if (buf_puts_lit(b, "\"httpRequest\":{") != 0)
        return -1;
    if (put_hr_str(b, &any, "requestMethod", &slot[HTTPLOG_METHOD]) != 0 ||
        put_hr_str(b, &any, "requestUrl", &slot[HTTPLOG_URL]) != 0 ||
        put_hr_str(b, &any, "protocol", &slot[HTTPLOG_PROTOCOL]) != 0 ||
        put_hr_str(b, &any, "userAgent", &slot[HTTPLOG_UA]) != 0 ||
        put_hr_str(b, &any, "remoteIp", &slot[HTTPLOG_REMOTE_IP]) != 0 ||
        put_hr_str(b, &any, "referer", &slot[HTTPLOG_REFERER]) != 0)
        return -1;

    /* status is an int32, bare; the sizes are int64, strings in proto3 JSON. */
    if (slot[HTTPLOG_STATUS].v) {
        if ((any && buf_putc(b, ',') != 0) || buf_puts_lit(b, "\"status\":") != 0 ||
            buf_append(b, slot[HTTPLOG_STATUS].v, slot[HTTPLOG_STATUS].len) != 0)
            return -1;
        any = true;
    }
    if (put_hr_str(b, &any, "requestSize", &slot[HTTPLOG_REQ_SIZE]) != 0 ||
        put_hr_str(b, &any, "responseSize", &slot[HTTPLOG_RESP_SIZE]) != 0)
        return -1;

    /* A Duration, which the API writes as seconds with a fraction. */
    if (slot[HTTPLOG_LATENCY_MS].v) {
        char     num[24];
        uint64_t ms = 0;
        for (uint32_t i = 0; i < slot[HTTPLOG_LATENCY_MS].len; i++)
            ms = ms * 10 + (uint64_t)(slot[HTTPLOG_LATENCY_MS].v[i] - '0');
        size_t n = u64_decimal(num, ms / 1000);
        num[n++] = '.';
        uint64_t rem = ms % 1000;
        num[n++]     = (char)('0' + (rem / 100));
        num[n++]     = (char)('0' + ((rem / 10) % 10));
        num[n++]     = (char)('0' + (rem % 10));
        num[n++]     = 's';
        if ((any && buf_putc(b, ',') != 0) || buf_puts_lit(b, "\"latency\":\"") != 0 ||
            buf_append(b, num, n) != 0 || buf_puts_lit(b, "\"") != 0)
            return -1;
    }
    return buf_puts_lit(b, "}");
}

/* Whether a lifted value can go as a JSON number, so that
 * `jsonPayload.duration > 1000` compares numerically. Narrow, since a wrong
 * guess changes the value: no leading zero ("007" is an identifier), at most
 * fifteen integer digits (Cloud Logging stores a double, and a trace id would
 * come back changed), no exponent, suffix or plus ("1e5", "31.2ms"). */
static bool numeric_value(const char *s, uint32_t n)
{
    if (n == 0 || n > 24)
        return false;

    uint32_t i = 0;
    if (s[0] == '-' && ++i == n)
        return false;

    uint32_t start = i;
    while (i < n && s[i] >= '0' && s[i] <= '9')
        i++;
    uint32_t digits = i - start;
    if (digits == 0 || digits > 15)
        return false;
    if (digits > 1 && s[start] == '0')
        return false;

    if (i == n)
        return true;
    if (s[i++] != '.')
        return false;

    uint32_t frac = i;
    while (i < n && s[i] >= '0' && s[i] <= '9')
        i++;
    return i > frac && i == n;
}

/* A lifted value as JSON: a number, boolean or (with lift_nulls) null when it
 * plainly is one, else a string. For payload values only: labels are strings,
 * and the message is text. */
static int put_field_value(buf *b, const char *v, uint32_t n, bool lift_nulls)
{
    if ((n == 4 && memcmp(v, "true", 4) == 0) || (n == 5 && memcmp(v, "false", 5) == 0) ||
        (lift_nulls && log_field_is_null(v, n)) || numeric_value(v, n))
        return buf_append(b, v, n);
    return put_json_str(b, v, n);
}

/* The indices of the fields sent as labels, left out of the payload. */
static field_mask label_field_mask(const gcp_sink *gs, const record *r)
{
    record_field_iter it;
    log_field         f;
    field_mask        mask = { { 0 } };
    unsigned          idx  = 0;

    if (gs->label_field_count == 0)
        return mask;

    /* Which label names have been taken, by their index in label_fields. */
    field_mask taken = { 0 };
    for (record_fields_begin(r, &it); record_field_next(&it, &f); idx++) {
        if (idx >= PARSE_MAX_FIELDS)
            break;
        if (f.val_len == 0)
            continue; /* an empty label says nothing and costs an index entry */
        if (f.key_len == 0)
            continue; /* as the other sinks do: a nameless label is no label */
        for (uint32_t k = 0; k < gs->label_field_count; k++) {
            size_t n = gs->label_field_lens[k];
            if (f.key_len != n || memcmp(f.key, gs->label_fields[k], n) != 0)
                continue;
            /* Not one of the file's pod fields: after a reload a name can be
             * both, and then the pod's value is the label and the line's
             * stays in the payload. */
            if (r->src->field_count && source_field(r->src, f.key, f.key_len))
                break;
            /* Only the first of a repeated key, as Loki and Elasticsearch do:
             * a repeated map key is a 4xx, which would lose the batch. */
            if (!field_mask_get(taken, k)) {
                field_mask_set(&taken, k);
                field_mask_set(&mask, idx);
            }
            break;
        }
    }
    return mask;
}

/* Labels for what the agent did to the entry, only when it did any: every
 * label is billed on every entry. Names as in the Loki and Elasticsearch
 * sinks; joined_lines is a count, since its presence already says "joined".
 * Used by both encoders. */
static constexpr int GCP_MAX_MARKERS = 3;

typedef struct {
    const char *key;
    char        val[16];
} gcp_marker;

static unsigned entry_markers(const record *r, bool cut, gcp_marker *out)
{
    unsigned n = 0;
    if (r->truncated || cut) {
        out[n].key = RECORD_MARK_TRUNCATED;
        str_copy(out[n].val, sizeof(out[n].val), "true");
        n++;
    }
    if (r->reassembled) {
        out[n].key = RECORD_MARK_REASSEMBLED;
        str_copy(out[n].val, sizeof(out[n].val), "true");
        n++;
    }
    if (r->joined) {
        out[n].key = RECORD_MARK_JOINED;
        snprintf(out[n].val, sizeof(out[n].val), "%u", r->line_count);
        n++;
    }
    return n;
}

/* ------------------------------------------- structured-logging members -- */

/* JSON line members that Cloud Logging's own agents lift into the entry, by
 * the names Google documents for structured logging:
 *
 *      logging.googleapis.com/trace           trace
 *      logging.googleapis.com/spanId          spanId
 *      logging.googleapis.com/trace_sampled   traceSampled
 *      logging.googleapis.com/sourceLocation  sourceLocation {file, line, function}
 *      logging.googleapis.com/operation       operation {id, producer, first, last}
 *      logging.googleapis.com/labels          labels, beside the agent's own
 *
 * GKE applications rely on these for trace links and label search. A member
 * of the wrong shape (not an object, not true or false, cut at
 * max_field_bytes) stays in the payload. insertId is not lifted: ours is what
 * makes a replay a duplicate. */
#define GCP_SPECIAL "logging.googleapis.com/"

typedef enum {
    SP_TRACE,
    SP_SPAN,
    SP_SAMPLED,
    SP_LOCATION,
    SP_OPERATION,
    SP_LABELS,
    SP_COUNT
} gcp_special_kind;

typedef struct {
    const char *val[SP_COUNT];
    uint32_t    len[SP_COUNT];
    field_mask  consumed;
} gcp_special;

static bool special_shape(gcp_special_kind k, const char *v, uint32_t n)
{
    if (n == 0)
        return false;
    switch (k) {
    case SP_TRACE:
    case SP_SPAN:
        return v[0] != '{' && v[0] != '[';
    case SP_SAMPLED:
        return (n == 4 && memcmp(v, "true", 4) == 0) || (n == 5 && memcmp(v, "false", 5) == 0);
    default:
        /* A cut lifted object ends in the cut marker, not a brace. */
        return v[0] == '{' && v[n - 1] == '}';
    }
}

static void special_fields(const gcp_sink *gs, const record *r, gcp_special *sp)
{
    static const struct {
        const char *name;
        uint32_t    len;
    } NAMES[SP_COUNT] = {
        [SP_TRACE] = { "trace", 5 },         [SP_SPAN] = { "spanId", 6 },
        [SP_SAMPLED] = { "trace_sampled", 13 }, [SP_LOCATION] = { "sourceLocation", 14 },
        [SP_OPERATION] = { "operation", 9 }, [SP_LABELS] = { "labels", 6 },
    };
    static constexpr uint32_t PREFIX = sizeof(GCP_SPECIAL) - 1;

    record_field_iter it;
    log_field         f;
    unsigned          idx = 0;
    for (record_fields_begin(r, &it); record_field_next(&it, &f); idx++) {
        if (idx >= PARSE_MAX_FIELDS)
            break;
        /* One byte rules out nearly every field. */
        if (f.key_len <= PREFIX || f.key[0] != 'l' || memcmp(f.key, GCP_SPECIAL, PREFIX) != 0)
            continue;
        if (gs->fit.cut && field_mask_get(gs->fit.left_out, idx))
            continue;
        for (unsigned k = 0; k < SP_COUNT; k++) {
            if (f.key_len - PREFIX != NAMES[k].len ||
                memcmp(f.key + PREFIX, NAMES[k].name, NAMES[k].len) != 0)
                continue;
            if (!sp->val[k] && special_shape((gcp_special_kind)k, f.val, f.val_len)) {
                sp->val[k] = f.val;
                sp->len[k] = f.val_len;
                field_mask_set(&sp->consumed, idx);
            }
            break;
        }
    }
}

/* Reads the members named in `want` from a lifted object into the scratch
 * arena; absent, null or nested ones get no text. False if malformed. */
static bool special_members(gcp_sink *gs, const char *text, size_t len, const char *const *want,
                            unsigned n, json_scalar *out)
{
    json_scan sc;
    arena_reset(&gs->scratch);
    memset(out, 0, n * sizeof(*out));
    if (!json_scan_begin(&sc, &gs->scratch, text, len))
        return false;
    const char *key;
    size_t      klen;
    json_scalar v;
    int         rc;
    while ((rc = json_scan_next(&sc, &key, &klen, &v)) > 0)
        for (unsigned i = 0; i < n; i++)
            if (!out[i].s && v.s && v.kind != JSON_NULL && klen == strlen(want[i]) &&
                memcmp(key, want[i], klen) == 0)
                out[i] = v;
    return rc == 0;
}

/* The trace as the API names it: projects/<project>/traces/<id>. A bare id,
 * as applications often write, opens no trace. */
static size_t special_trace(const gcp_sink *gs, const gcp_special *sp, char *out, size_t cap)
{
    const gce_facts *f = gcemeta_facts(gs->meta);
    const char      *v = sp->val[SP_TRACE];
    uint32_t         n = sp->len[SP_TRACE];
    if ((n > 9 && memcmp(v, "projects/", 9) == 0) || !f || !f->project_id)
        return 0;
    int w = snprintf(out, cap, "projects/%s/traces/%.*s", f->project_id, (int)n, v);
    return w > 0 && (size_t)w < cap ? (size_t)w : 0;
}

static bool all_digits(const json_scalar *v)
{
    if (!v->s || v->len == 0 || v->len > 18)
        return false;
    for (size_t i = 0; i < v->len; i++)
        if (v->s[i] < '0' || v->s[i] > '9')
            return false;
    return true;
}

static bool says_true(const json_scalar *v)
{
    return v->s && v->len == 4 && memcmp(v->s, "true", 4) == 0;
}

static const char *const LOCATION_KEYS[]  = { "file", "line", "function" };
static const char *const OPERATION_KEYS[] = { "id", "producer", "first", "last" };

/* `"key":` and the value as a JSON string, comma first if not the first. */
static int put_member(buf *b, bool *any, const char *key, const json_scalar *v)
{
    if (!v->s)
        return 0;
    if ((*any && buf_putc(b, ',') != 0) || buf_putc(b, '"') != 0 || buf_puts(b, key) != 0 ||
        buf_puts_lit(b, "\":") != 0)
        return -1;
    *any = true;
    return put_json_str(b, v->s, v->len);
}

static int encode_special(gcp_sink *gs, buf *b, const gcp_special *sp)
{
    if (sp->val[SP_TRACE]) {
        char   full[512];
        size_t n = special_trace(gs, sp, full, sizeof(full));
        if (buf_puts_lit(b, ",\"trace\":") != 0 ||
            (n ? put_json_str(b, full, n)
               : put_json_str(b, sp->val[SP_TRACE], sp->len[SP_TRACE])) != 0)
            return -1;
    }
    if (sp->val[SP_SPAN] && (buf_puts_lit(b, ",\"spanId\":") != 0 ||
                             put_json_str(b, sp->val[SP_SPAN], sp->len[SP_SPAN]) != 0))
        return -1;
    if (sp->val[SP_SAMPLED] && (buf_puts_lit(b, ",\"traceSampled\":") != 0 ||
                                buf_append(b, sp->val[SP_SAMPLED], sp->len[SP_SAMPLED]) != 0))
        return -1;

    json_scalar m[4];
    if (sp->val[SP_LOCATION] && special_members(gs, sp->val[SP_LOCATION], sp->len[SP_LOCATION],
                                                LOCATION_KEYS, 3, m)) {
        bool any = false;
        /* line is an int64, which proto3's JSON spells as a string. */
        if (!all_digits(&m[1]))
            m[1].s = nullptr;
        if (buf_puts_lit(b, ",\"sourceLocation\":{") != 0 ||
            put_member(b, &any, "file", &m[0]) != 0 || put_member(b, &any, "line", &m[1]) != 0 ||
            put_member(b, &any, "function", &m[2]) != 0 || buf_putc(b, '}') != 0)
            return -1;
    }
    if (sp->val[SP_OPERATION] &&
        special_members(gs, sp->val[SP_OPERATION], sp->len[SP_OPERATION], OPERATION_KEYS, 4, m)) {
        bool any = false;
        if (buf_puts_lit(b, ",\"operation\":{") != 0 || put_member(b, &any, "id", &m[0]) != 0 ||
            put_member(b, &any, "producer", &m[1]) != 0)
            return -1;
        if (says_true(&m[2])) {
            if (buf_puts(b, any ? ",\"first\":true" : "\"first\":true") != 0)
                return -1;
            any = true;
        }
        if (says_true(&m[3]) && buf_puts(b, any ? ",\"last\":true" : "\"last\":true") != 0)
            return -1;
        if (buf_putc(b, '}') != 0)
            return -1;
    }
    return 0;
}

/* The application's own labels, beside the agent's. The API refuses a whole
 * request with a repeated key, so the agent's labels keep their values, and
 * of two equal application labels the first is kept. */
static constexpr unsigned GCP_APP_LABELS = 32;
static constexpr size_t   GCP_LABEL_KEY  = 512;

static int pb_map_entry(buf *b, uint32_t field, const char *k, size_t klen, const char *v,
                        size_t vlen);

static bool label_taken(const gcp_sink *gs, const record *r, field_mask mask, const char *key,
                        size_t klen)
{
    for (unsigned d = 0; d < WL_COUNT; d++)
        if (r->src->workload[d] && strlen(WORKLOAD_KEYS[d]) == klen &&
            memcmp(WORKLOAD_KEYS[d], key, klen) == 0)
            return true;
    if (source_field(r->src, key, klen))
        return true;
    gcp_marker mk[GCP_MAX_MARKERS];
    unsigned   nmk = entry_markers(r, gs->fit.cut, mk);
    for (unsigned i = 0; i < nmk; i++)
        if (strlen(mk[i].key) == klen && memcmp(mk[i].key, key, klen) == 0)
            return true;
    if (field_mask_any(mask)) {
        record_field_iter it;
        log_field         f;
        unsigned          idx = 0;
        for (record_fields_begin(r, &it); record_field_next(&it, &f); idx++)
            if (field_mask_get(mask, idx) && f.key_len == klen && memcmp(f.key, key, klen) == 0)
                return true;
    }
    return false;
}

static bool same_name_as_sent(const char *a, size_t an, const char *b, size_t bn);

/* Writes them as JSON pairs into the caller's open object, or as protobuf map
 * entries. Equal means written alike: "k\xE9" and "k\xE8" both go out as "k"
 * and U+FFFD. */
static int encode_app_labels(gcp_sink *gs, buf *b, const record *r, field_mask mask,
                             const gcp_special *sp, bool *any, bool pb)
{
    json_scan sc;
    arena_reset(&gs->scratch);
    if (!json_scan_begin(&sc, &gs->scratch, sp->val[SP_LABELS], sp->len[SP_LABELS]))
        return 0;

    struct {
        const char *k;
        size_t      len;
    } seen[GCP_APP_LABELS];
    unsigned    n = 0;
    const char *key;
    size_t      klen;
    json_scalar v;
    while (json_scan_next(&sc, &key, &klen, &v) > 0) {
        if (!v.s || v.kind == JSON_NULL || klen == 0 || label_taken(gs, r, mask, key, klen))
            continue;
        /* Past what an entry may carry: left out, and counted. */
        if (n == GCP_APP_LABELS || klen > GCP_LABEL_KEY) {
            gs->entry_cuts++;
            continue;
        }
        bool again = false;
        for (unsigned i = 0; i < n && !again; i++)
            again = same_name_as_sent(seen[i].k, seen[i].len, key, klen);
        if (again)
            continue;
        seen[n].k   = key;
        seen[n].len = klen;
        n++;
        if (pb) {
            if (pb_map_entry(b, PB_ENTRY_LABELS, key, klen, v.s, v.len) != 0)
                return -1;
            continue;
        }
        if ((*any && buf_putc(b, ',') != 0) || put_json_str(b, key, klen) != 0 ||
            buf_putc(b, ':') != 0 || put_json_str(b, v.s, v.len) != 0)
            return -1;
        *any = true;
    }
    return 0;
}

/* The entry's labels: the file's from the memo, the agent's markers, and the
 * record's own. Nothing if there are none. */
static int encode_labels(gcp_sink *gs, buf *b, const record *r, field_mask mask,
                         const gcp_special *sp)
{
    record_field_iter it;
    log_field         f;
    unsigned          idx = 0;

    gcp_marker mk[GCP_MAX_MARKERS];
    unsigned   nmk = entry_markers(r, gs->fit.cut, mk);

    if (gs->lbl_memo.len == 0 && !field_mask_any(mask) && nmk == 0 && !sp->val[SP_LABELS])
        return 0;

    if (buf_puts_lit(b, ",\"labels\":{") != 0)
        return -1;
    bool any = false;
    if (gs->lbl_memo.len) {
        if (buf_append(b, gs->lbl_memo.p, gs->lbl_memo.len) != 0)
            return -1;
        any = true;
    }
    for (unsigned i = 0; i < nmk; i++) {
        if (any && buf_puts_lit(b, ",") != 0)
            return -1;
        if (put_json_str(b, mk[i].key, strlen(mk[i].key)) != 0 || buf_puts_lit(b, ":") != 0 ||
            put_json_str(b, mk[i].val, strlen(mk[i].val)) != 0)
            return -1;
        any = true;
    }
    for (record_fields_begin(r, &it); record_field_next(&it, &f); idx++) {
        if (!field_mask_get(mask, idx))
            continue;
        if (any && buf_puts_lit(b, ",") != 0)
            return -1;
        if (put_json_str(b, f.key, f.key_len) != 0 || buf_puts_lit(b, ":") != 0 ||
            put_json_str(b, f.val, f.val_len) != 0)
            return -1;
        any = true;
    }
    if (sp->val[SP_LABELS] && encode_app_labels(gs, b, r, mask, sp, &any, false) != 0)
        return -1;
    return buf_puts_lit(b, "}");
}

/* Whether two names are written alike: both transports write U+FFFD for an
 * undecodable byte (the JSON escaper and put_text_pb). */
static bool same_name_as_sent(const char *a, size_t an, const char *b, size_t bn)
{
    static const unsigned char REPLACEMENT[] = "\xEF\xBF\xBD";
    const unsigned char       *p = (const unsigned char *)a;
    const unsigned char       *q = (const unsigned char *)b;
    size_t                     i = 0, j = 0;

    while (i < an && j < bn) {
        size_t               sa = utf8_seq_len(p + i, an - i);
        size_t               sb = utf8_seq_len(q + j, bn - j);
        const unsigned char *ua = sa ? p + i : REPLACEMENT;
        const unsigned char *ub = sb ? q + j : REPLACEMENT;
        size_t               la = sa ? sa : 3, lb = sb ? sb : 3;
        if (la != lb || memcmp(ua, ub, la) != 0)
            return false;
        i += sa ? sa : 1;
        j += sb ? sb : 1;
    }
    return i == an && j == bn;
}

/* Whether any byte is past ASCII. A word at a time, the last word overlapping
 * the one before; under eight bytes, as two overlapping halves. */
static inline bool past_ascii(const char *s, size_t n)
{
    if (n >= sizeof(uint64_t)) {
        uint64_t v;
        for (size_t i = 0; n - i > sizeof(v); i += sizeof(v)) {
            memcpy(&v, s + i, sizeof(v));
            if (v & SWAR_HIGHS)
                return true;
        }
        memcpy(&v, s + (n - sizeof(v)), sizeof(v));
        return (v & SWAR_HIGHS) != 0;
    }
    if (n >= sizeof(uint32_t)) {
        uint32_t a, b;
        memcpy(&a, s, sizeof(a));
        memcpy(&b, s + (n - sizeof(b)), sizeof(b));
        return ((a | b) & 0x80808080u) != 0;
    }
    unsigned char any = 0;
    for (size_t i = 0; i < n; i++)
        any |= (unsigned char)s[i];
    return any >= 0x80;
}

/* Whether an earlier payload field has the name field `idx` would be written
 * as: "caf\xE9" and "caf\xE8" both become "caf" and U+FFFD, and a repeated
 * Struct key fails the whole request. The first wins, as at the lift. Only
 * names past ASCII can collide, so most records pay one scan per key. */
static bool name_already_sent(const record *r, field_mask consumed, unsigned idx,
                              const log_field *f)
{
    if (!past_ascii(f->key, f->key_len))
        return false;
    record_field_iter it;
    log_field         e;
    unsigned          i = 0;
    for (record_fields_begin(r, &it); i < idx && record_field_next(&it, &e); i++) {
        if (field_mask_get(consumed, i) || e.key_len == 0 || !past_ascii(e.key, e.key_len))
            continue;
        if (same_name_as_sent(e.key, e.key_len, f->key, f->key_len))
            return true;
    }
    return false;
}

/* Lifted fields make a jsonPayload, which Cloud Logging indexes; otherwise a
 * textPayload. Fields httpRequest carries (`consumed`) are left out: the raw
 * line is still the message. */
static int encode_payload(gcp_sink *gs, buf *b, const record *r, field_mask consumed)
{
    record_field_iter it;
    log_field         f;
    unsigned          idx        = 0;
    bool              left       = false;
    bool              lift_nulls = gs->lift_nulls;

    for (record_fields_begin(r, &it); record_field_next(&it, &f); idx++) {
        if (field_mask_get(consumed, idx))
            continue;
        left = true;
        break;
    }

    size_t at = b->len + (left ? sizeof("\"jsonPayload\":{\"message\":") - 1
                               : sizeof("\"textPayload\":") - 1);
    if (!left) {
        if (buf_puts_lit(b, "\"textPayload\":") != 0 ||
            put_json_str(b, r->msg, msg_sent(gs, r)) != 0)
            return -1;
        gs->msg_enc = b->len - at;
        return 0;
    }

    if (buf_puts_lit(b, "\"jsonPayload\":{\"message\":") != 0)
        return -1;
    if (put_json_str(b, r->msg, msg_sent(gs, r)) != 0)
        return -1;
    gs->msg_enc = b->len - at;

    idx = 0;
    for (record_fields_begin(r, &it); record_field_next(&it, &f); idx++) {
        if (field_mask_get(consumed, idx))
            continue;
        if (f.key_len == 0)
            continue; /* unqueryable, and dropped by every other sink */
        /* r->msg is the message; a later key of that name would replace it. */
        if (f.key_len == 7 && memcmp(f.key, "message", 7) == 0)
            continue;
        /* Checked here so only a name that could collide costs a call. */
        if (past_ascii(f.key, f.key_len) && name_already_sent(r, consumed, idx, &f))
            continue;
        if (buf_puts_lit(b, ",") != 0 || put_json_str(b, f.key, f.key_len) != 0)
            return -1;
        if (buf_puts_lit(b, ":") != 0 ||
            put_field_value(b, f.val, f.val_len, lift_nulls) != 0)
            return -1;
    }
    return buf_puts_lit(b, "}");
}

/* The insertId, stable across restarts and transports, so a replayed record
 * is a duplicate Cloud Logging drops.
 *
 * The API caps it at 128 characters; the numbers take at most 60 (inode,
 * birth time and stamp in hex, offset in decimal), so the node name is cut
 * to 48, enough to tell nodes apart.
 *
 * The birth time is there because a freed inode number is reused by the
 * next file at the same path, whose records would otherwise share ids with
 * the old file's. 0 where the filesystem has none. */
static size_t build_insert_id(gcp_sink *gs, char *id, size_t cap, const record *r)
{
    (void)cap; /* 128, and the bound above is what keeps it true */

    /* The facts pointer is part of the key: the node name may arrive from the
     * metadata server later, and an id built before must not outlive that. */
    const gce_facts *f = gcemeta_facts(gs->meta);
    if (gs->iid_src != r->src || gs->iid_ino != r->src->ino ||
        gs->iid_birth != r->src->birth_ns || gs->iid_facts != f) {
        const char *node = node_of(gs);
        size_t      n    = strlen(node);
        if (n > 48)
            n = 48;
        memcpy(gs->iid_prefix, node, n);
        gs->iid_prefix[n++] = '-';
        n += hex64_put(gs->iid_prefix + n, (uint64_t)r->src->ino);
        gs->iid_prefix[n++] = '-';
        n += hex64_put(gs->iid_prefix + n, r->src->birth_ns);
        gs->iid_prefix[n++] = '-';

        gs->iid_prefix_len = n;
        gs->iid_src        = r->src;
        gs->iid_ino        = r->src->ino;
        gs->iid_birth      = r->src->birth_ns;
        gs->iid_facts      = f;
    }

    /* Then the record: its first line's stamp and end offset (as sink_es.c). */
    size_t n = gs->iid_prefix_len;
    memcpy(id, gs->iid_prefix, n);
    n += hex64_put(id + n, r->stamp);
    id[n++] = '-';
    return n + u64_decimal(id + n, (uint64_t)r->end_offset);
}

static int encode_insert_id(gcp_sink *gs, buf *b, const record *r)
{
    char   id[128];
    size_t n = build_insert_id(gs, id, sizeof(id), r);

    if (buf_puts_lit(b, "\"insertId\":") != 0)
        return -1;
    return put_json_str(b, id, n);
}

/* Defined below; the protobuf encoders here use the memo it fills. */
static bool entry_prefix(gcp_sink *gs, buf *b, const record *r);

/* ------------------------------------------------------ encoding: proto -- */

/* The protobuf twin of the JSON encoders, field for field, kept apart because
 * the shapes differ (an int64 is a string or a varint, a Duration "1.500s"
 * or {seconds, nanos}). What to send is decided once, for both. */

/* A proto3 `string` must be valid UTF-8: one bad byte gets the whole request
 * refused, with no details for partial_success. A bad byte becomes U+FFFD,
 * as on the JSON path. Only a line with a byte past 0x7f is validated, and
 * only a malformed one is rewritten. */
static int put_text_pb(buf *b, uint32_t field, const char *s, uint32_t n)
{
    const unsigned char *p = (const unsigned char *)s;
    uint32_t             i = 0;

    while (i < n && p[i] < 0x80)
        i++;
    if (i == n)
        return pb_bytes(b, field, s, n); /* ASCII, which is almost every line */

    for (uint32_t j = i; j < n;) {
        size_t seq = utf8_seq_len(p + j, n - j);
        if (seq == 0)
            goto rewrite;
        j += (uint32_t)seq;
    }
    return pb_bytes(b, field, s, n); /* not ASCII, but valid: still no copy */

rewrite:;
    size_t m;
    if (pb_begin(b, field, &m) != 0)
        return -1;
    for (uint32_t k = 0; k < n;) {
        if (p[k] < 0x80) {
            uint32_t run = k;
            while (run < n && p[run] < 0x80)
                run++;
            if (buf_append(b, p + k, run - k) != 0)
                return -1;
            k = run;
            continue;
        }
        size_t seq = utf8_seq_len(p + k, n - k);
        if (seq == 0) {
            if (buf_append(b, "\xEF\xBF\xBD", 3) != 0)
                return -1;
            k++;
            continue;
        }
        if (buf_append(b, p + k, seq) != 0)
            return -1;
        k += (uint32_t)seq;
    }
    return pb_end(b, m);
}

/* One map<string,string> entry. Protobuf writes a map as repeated key/value
 * messages, so the label memo can be a plain run of bytes. */
static int pb_map_entry(buf *b, uint32_t field, const char *k, size_t klen, const char *v,
                        size_t vlen)
{
    size_t m;
    if (pb_begin(b, field, &m) != 0)
        return -1;
    if (put_text_pb(b, PB_MAP_KEY, k, (uint32_t)klen) != 0)
        return -1;
    if (put_text_pb(b, PB_MAP_VALUE, v, (uint32_t)vlen) != 0)
        return -1;
    return pb_end(b, m);
}

static int pb_map_entry_str(buf *b, uint32_t field, const char *k, const char *v)
{
    return pb_map_entry(b, field, k, strlen(k), v, strlen(v));
}

/* A Timestamp or a Duration: the same two fields. */
static int encode_time_pb(buf *b, uint32_t field, uint64_t seconds, uint32_t nanos)
{
    size_t m;
    if (pb_begin(b, field, &m) != 0)
        return -1;
    if (pb_int64(b, PB_TIME_SECONDS, (int64_t)seconds) != 0)
        return -1;
    /* Zero nanos is the default, which proto3 leaves out. */
    if (nanos && pb_int32(b, PB_TIME_NANOS, (int32_t)nanos) != 0)
        return -1;
    return pb_end(b, m);
}

static int encode_resource_pb(gcp_sink *gs, buf *b, uint32_t field, const record *r)
{
    const pod_identity *id = &r->src->pod;
    size_t              m;

    if (pb_begin(b, field, &m) != 0)
        return -1;
    /* All six labels, empty when unknown: a resource missing one groups apart.
     * The head has the type and first three; the file the last three. */
    if (!heads_ready(gs) || buf_append(b, gs->res_head.p, gs->res_head.len) != 0)
        return -1;
    if (pb_map_entry_str(b, PB_RESOURCE_LABELS, "namespace_name", or_empty(id->namespace_)) != 0 ||
        pb_map_entry_str(b, PB_RESOURCE_LABELS, "pod_name", or_empty(id->pod)) != 0 ||
        pb_map_entry_str(b, PB_RESOURCE_LABELS, "container_name", or_empty(id->container)) != 0)
        return -1;
    return pb_end(b, m);
}

static int put_hr_bytes(buf *b, uint32_t field, const httplog_val *v)
{
    if (!v->v)
        return 0;
    return put_text_pb(b, field, v->v, v->len);
}

static int encode_http_request_pb(buf *b, const httplog_val *slot)
{
    size_t m;
    if (pb_begin(b, PB_ENTRY_HTTP_REQUEST, &m) != 0)
        return -1;

    if (put_hr_bytes(b, PB_HTTPLOG_METHOD, &slot[HTTPLOG_METHOD]) != 0 ||
        put_hr_bytes(b, PB_HTTPLOG_URL, &slot[HTTPLOG_URL]) != 0 ||
        put_hr_bytes(b, PB_HTTPLOG_PROTOCOL, &slot[HTTPLOG_PROTOCOL]) != 0 ||
        put_hr_bytes(b, PB_HTTPLOG_UA, &slot[HTTPLOG_UA]) != 0 ||
        put_hr_bytes(b, PB_HTTPLOG_REMOTE_IP, &slot[HTTPLOG_REMOTE_IP]) != 0 ||
        put_hr_bytes(b, PB_HTTPLOG_REFERER, &slot[HTTPLOG_REFERER]) != 0)
        return -1;

    /* Numbers here; over REST a bare int and two strings (proto3 JSON writes
     * int64 as a string). */
    if (slot[HTTPLOG_STATUS].v &&
        pb_int32(b, PB_HTTPLOG_STATUS, (int32_t)httplog_number(&slot[HTTPLOG_STATUS])) != 0)
        return -1;
    if (slot[HTTPLOG_REQ_SIZE].v &&
        pb_int64(b, PB_HTTPLOG_REQ_SIZE, (int64_t)httplog_number(&slot[HTTPLOG_REQ_SIZE])) != 0)
        return -1;
    if (slot[HTTPLOG_RESP_SIZE].v &&
        pb_int64(b, PB_HTTPLOG_RESP_SIZE, (int64_t)httplog_number(&slot[HTTPLOG_RESP_SIZE])) != 0)
        return -1;

    if (slot[HTTPLOG_LATENCY_MS].v) {
        uint64_t ms = httplog_number(&slot[HTTPLOG_LATENCY_MS]);
        if (encode_time_pb(b, PB_HR_LATENCY, ms / 1000, (uint32_t)((ms % 1000) * 1000000u)) != 0)
            return -1;
    }
    return pb_end(b, m);
}

/* A google.protobuf.Value, a oneof: the selected member is written even when
 * it holds its default, so `false` and `0` survive. */
static int encode_value_pb(buf *b, uint32_t field, const char *v, uint32_t n, bool lift_nulls)
{
    size_t m;
    if (pb_begin(b, field, &m) != 0)
        return -1;

    if (lift_nulls && log_field_is_null(v, n)) {
        /* As on the JSON path: a null the source stated. */
        if (pb_uint64(b, PB_VALUE_NULL, 0) != 0)
            return -1;
    } else if (n == 4 && memcmp(v, "true", 4) == 0) {
        if (pb_uint64(b, PB_VALUE_BOOL, 1) != 0)
            return -1;
    } else if (n == 5 && memcmp(v, "false", 5) == 0) {
        if (pb_uint64(b, PB_VALUE_BOOL, 0) != 0)
            return -1;
    } else if (numeric_value(v, n)) {
        /* numeric_value caps the length well below this: the copy is safe. */
        char tmp[32];
        memcpy(tmp, v, n);
        tmp[n] = '\0';
        if (pb_double(b, PB_VALUE_NUMBER, strtod(tmp, nullptr)) != 0)
            return -1;
    } else if (put_text_pb(b, PB_VALUE_STRING, v, n) != 0) {
        return -1;
    }
    return pb_end(b, m);
}

/* A Struct entry whose value is always text: the message. A message reading
 * "200" or "null" is those characters, as the REST encoder writes it. */
static int encode_text_field_pb(buf *b, const char *k, uint32_t klen, const char *v, uint32_t n)
{
    size_t m, val;
    if (pb_begin(b, PB_STRUCT_FIELDS, &m) != 0)
        return -1;
    if (put_text_pb(b, PB_MAP_KEY, k, klen) != 0)
        return -1;
    if (pb_begin(b, PB_MAP_VALUE, &val) != 0)
        return -1;
    if (put_text_pb(b, PB_VALUE_STRING, v, n) != 0)
        return -1;
    if (pb_end(b, val) != 0)
        return -1;
    return pb_end(b, m);
}

/* One entry of Struct's map<string, Value>. */
static int encode_struct_field_pb(buf *b, const char *k, uint32_t klen, const char *v,
                                 uint32_t n, bool lift_nulls)
{
    size_t m;
    if (pb_begin(b, PB_STRUCT_FIELDS, &m) != 0)
        return -1;
    if (put_text_pb(b, PB_MAP_KEY, k, klen) != 0)
        return -1;
    if (encode_value_pb(b, PB_MAP_VALUE, v, n, lift_nulls) != 0)
        return -1;
    return pb_end(b, m);
}

static int encode_special_pb(gcp_sink *gs, buf *b, const gcp_special *sp)
{
    if (sp->val[SP_TRACE]) {
        char   full[512];
        size_t n = special_trace(gs, sp, full, sizeof(full));
        if ((n ? put_text_pb(b, PB_ENTRY_TRACE, full, (uint32_t)n)
               : put_text_pb(b, PB_ENTRY_TRACE, sp->val[SP_TRACE], sp->len[SP_TRACE])) != 0)
            return -1;
    }
    if (sp->val[SP_SPAN] &&
        put_text_pb(b, PB_ENTRY_SPAN_ID, sp->val[SP_SPAN], sp->len[SP_SPAN]) != 0)
        return -1;
    /* False is the default, and proto3 leaves a default out. */
    if (sp->val[SP_SAMPLED] && sp->len[SP_SAMPLED] == 4 &&
        pb_uint64(b, PB_ENTRY_TRACE_SAMPLED, 1) != 0)
        return -1;

    json_scalar m[4];
    size_t      at;
    if (sp->val[SP_LOCATION] && special_members(gs, sp->val[SP_LOCATION], sp->len[SP_LOCATION],
                                                LOCATION_KEYS, 3, m)) {
        if (pb_begin(b, PB_ENTRY_SOURCE_LOCATION, &at) != 0)
            return -1;
        if (m[0].s && put_text_pb(b, 1, m[0].s, (uint32_t)m[0].len) != 0)
            return -1;
        if (all_digits(&m[1])) {
            int64_t line = 0;
            for (size_t i = 0; i < m[1].len; i++)
                line = line * 10 + (m[1].s[i] - '0');
            if (line && pb_int64(b, 2, line) != 0)
                return -1;
        }
        if (m[2].s && put_text_pb(b, 3, m[2].s, (uint32_t)m[2].len) != 0)
            return -1;
        if (pb_end(b, at) != 0)
            return -1;
    }
    if (sp->val[SP_OPERATION] &&
        special_members(gs, sp->val[SP_OPERATION], sp->len[SP_OPERATION], OPERATION_KEYS, 4, m)) {
        if (pb_begin(b, PB_ENTRY_OPERATION, &at) != 0)
            return -1;
        if (m[0].s && put_text_pb(b, 1, m[0].s, (uint32_t)m[0].len) != 0)
            return -1;
        if (m[1].s && put_text_pb(b, 2, m[1].s, (uint32_t)m[1].len) != 0)
            return -1;
        if (says_true(&m[2]) && pb_uint64(b, 3, 1) != 0)
            return -1;
        if (says_true(&m[3]) && pb_uint64(b, 4, 1) != 0)
            return -1;
        if (pb_end(b, at) != 0)
            return -1;
    }
    return 0;
}

static int encode_labels_pb(gcp_sink *gs, buf *b, const record *r, field_mask mask,
                            const gcp_special *sp)
{
    /* The memo is already complete map entries, so it goes in verbatim. */
    if (gs->lbl_memo.len && buf_append(b, gs->lbl_memo.p, gs->lbl_memo.len) != 0)
        return -1;

    gcp_marker mk[GCP_MAX_MARKERS];
    unsigned   nmk = entry_markers(r, gs->fit.cut, mk);
    for (unsigned i = 0; i < nmk; i++)
        if (pb_map_entry_str(b, PB_ENTRY_LABELS, mk[i].key, mk[i].val) != 0)
            return -1;

    if (field_mask_any(mask)) {
        record_field_iter it;
        log_field         f;
        unsigned          idx = 0;
        for (record_fields_begin(r, &it); record_field_next(&it, &f); idx++) {
            if (!field_mask_get(mask, idx))
                continue;
            if (pb_map_entry(b, PB_ENTRY_LABELS, f.key, f.key_len, f.val, f.val_len) != 0)
                return -1;
        }
    }
    if (sp->val[SP_LABELS])
        return encode_app_labels(gs, b, r, mask, sp, nullptr, true);
    return 0;
}

static int encode_payload_pb(gcp_sink *gs, buf *b, const record *r, field_mask consumed)
{
    record_field_iter it;
    log_field         f;
    unsigned          idx        = 0;
    bool              left       = false;
    bool              lift_nulls = gs->lift_nulls;

    for (record_fields_begin(r, &it); record_field_next(&it, &f); idx++) {
        if (field_mask_get(consumed, idx))
            continue;
        left = true;
        break;
    }

    size_t at = b->len;
    if (!left) {
        if (put_text_pb(b, PB_ENTRY_TEXT_PAYLOAD, r->msg, (uint32_t)msg_sent(gs, r)) != 0)
            return -1;
        gs->msg_enc = b->len - at;
        return 0;
    }

    /* The payload and the entry are the only parts reliably past 127 bytes. */
    size_t m;
    if (pb_begin_big(b, PB_ENTRY_JSON_PAYLOAD, &m) != 0)
        return -1;
    at = b->len;
    if (encode_text_field_pb(b, "message", 7, r->msg, (uint32_t)msg_sent(gs, r)) != 0)
        return -1;
    gs->msg_enc = b->len - at;

    idx = 0;
    for (record_fields_begin(r, &it); record_field_next(&it, &f); idx++) {
        if (field_mask_get(consumed, idx))
            continue;
        if (f.key_len == 0)
            continue;
        /* As on the JSON path: the message is already there. */
        if (f.key_len == 7 && memcmp(f.key, "message", 7) == 0)
            continue;
        /* Checked here so only a name that could collide costs a call. */
        if (past_ascii(f.key, f.key_len) && name_already_sent(r, consumed, idx, &f))
            continue;
        if (encode_struct_field_pb(b, f.key, f.key_len, f.val, f.val_len, lift_nulls) != 0)
            return -1;
    }
    return pb_end_big(b, m);
}

static int encode_insert_id_pb(gcp_sink *gs, buf *b, const record *r)
{
    char   id[128];
    size_t n = build_insert_id(gs, id, sizeof(id), r);
    /* The node name comes from outside; a bad byte would cost the batch. */
    return put_text_pb(b, PB_ENTRY_INSERT_ID, id, (uint32_t)n);
}

static int encode_entry_pb(gcp_sink *gs, buf *b, const record *r)
{
    size_t m;
    if (pb_begin_big(b, PB_WRITE_ENTRIES, &m) != 0)
        return -1;

    /* The log name and resource from the per-file memo, as on the JSON path. */
    if (!entry_prefix(gs, b, r))
        return -1;

    if (encode_time_pb(b, PB_ENTRY_TIMESTAMP, r->ts_ns / 1000000000u,
                       (uint32_t)(r->ts_ns % 1000000000u)) != 0)
        return -1;
    if (encode_insert_id_pb(gs, b, r) != 0)
        return -1;

    int sev = gcp_severity_value(r->severity);
    if (sev && pb_int32(b, PB_ENTRY_SEVERITY, sev) != 0)
        return -1;

    httplog_val   slot[HTTPLOG_COUNT] = { { 0 } };
    field_mask consumed = httplog_slots(r, slot);
    if (field_mask_any(consumed) && encode_http_request_pb(b, slot) != 0)
        return -1;

    gcp_special sp = { 0 };
    special_fields(gs, r, &sp);
    if (field_mask_any(sp.consumed) && encode_special_pb(gs, b, &sp) != 0)
        return -1;

    field_mask labelled = field_mask_without(label_field_mask(gs, r), sp.consumed);
    field_mask elsewhere = field_mask_or(field_mask_or(consumed, labelled), sp.consumed);
    if (gs->fit.cut) {
        labelled  = field_mask_without(labelled, gs->fit.left_out);
        elsewhere = field_mask_or(elsewhere, gs->fit.left_out);
    }
    if (encode_labels_pb(gs, b, r, labelled, &sp) != 0)
        return -1;

    if (encode_payload_pb(gs, b, r, elsewhere) != 0)
        return -1;
    return pb_end_big(b, m);
}

/* Renders name_head and res_head for the current facts, unless done. */
static bool heads_ready(gcp_sink *gs)
{
    const gce_facts *f = gcemeta_facts(gs->meta);
    if (gs->head_ready && gs->head_facts == f)
        return true;

    const char *project = or_empty(project_of(gs));
    gs->head_ready      = false;
    buf_reset(&gs->name_head);
    buf_reset(&gs->res_head);

    if (is_grpc(gs)) {
        /* The name's bytes, and the resource's type and first three labels as
         * complete fields, to which the file's three are appended. */
        if (buf_puts_lit(&gs->name_head, "projects/") != 0 ||
            buf_puts(&gs->name_head, project) != 0 || buf_puts_lit(&gs->name_head, "/logs/") != 0)
            return false;
        if (pb_string(&gs->res_head, PB_RESOURCE_TYPE, "k8s_container") != 0 ||
            pb_map_entry_str(&gs->res_head, PB_RESOURCE_LABELS, "project_id", project) != 0 ||
            pb_map_entry_str(&gs->res_head, PB_RESOURCE_LABELS, "location",
                             or_empty(location_of(gs))) != 0 ||
            pb_map_entry_str(&gs->res_head, PB_RESOURCE_LABELS, "cluster_name",
                             or_empty(cluster_of(gs))) != 0)
            return false;
    } else {
        /* Both as JSON members cut where the file's part begins, comma
         * first. Only the project needs escaping. */
        if (buf_puts_lit(&gs->name_head, ",\"logName\":\"projects/") != 0 ||
            buf_append_json_escaped(&gs->name_head, project, strlen(project)) != 0 ||
            buf_puts_lit(&gs->name_head, "/logs/") != 0)
            return false;
        if (buf_puts_lit(&gs->res_head,
                         ",\"resource\":{\"type\":\"k8s_container\",\"labels\":{") != 0 ||
            put_kv(&gs->res_head, "project_id", project) != 0 ||
            buf_puts_lit(&gs->res_head, ",") != 0 ||
            put_kv(&gs->res_head, "location", or_empty(location_of(gs))) != 0 ||
            buf_puts_lit(&gs->res_head, ",") != 0 ||
            put_kv(&gs->res_head, "cluster_name", or_empty(cluster_of(gs))) != 0)
            return false;
    }
    gs->head_facts = f;
    gs->head_ready = true;
    return true;
}

/* One log per stream, so "show me stderr" is a query. Written as a JSON
 * member, comma first, or as protobuf field `field`. */
static int put_log_name(gcp_sink *gs, buf *b, uint32_t field, bool is_stderr)
{
    const char *stream = is_stderr ? "stderr" : "stdout";

    if (!heads_ready(gs))
        return -1;
    if (is_grpc(gs)) {
        size_t m;
        if (pb_begin(b, field, &m) != 0 ||
            buf_append(b, gs->name_head.p, gs->name_head.len) != 0 || buf_append(b, stream, 6) != 0)
            return -1;
        return pb_end(b, m);
    }
    if (buf_append(b, gs->name_head.p, gs->name_head.len) != 0 || buf_append(b, stream, 6) != 0)
        return -1;
    return buf_puts_lit(b, "\"");
}

/* An entry's log name and resource, built once per file and stream, minus
 * what the request already says. Each is complete in itself, so either can
 * be left out. The workload labels go into lbl_memo on the same key. */
static bool entry_prefix(gcp_sink *gs, buf *b, const record *r)
{
    const gce_facts *f = gcemeta_facts(gs->meta);

    if (gs->id_src != r->src || gs->id_ino != r->src->ino ||
        gs->id_serial != r->src->serial || gs->id_stream != r->stream ||
        gs->id_facts != f) {
        gs->id_src      = nullptr; /* poisoned until the build below succeeds */
        gs->id_memo.len = 0;

        if (put_log_name(gs, &gs->id_memo, PB_ENTRY_LOG_NAME, r->stream == LOG_STREAM_STDERR) != 0)
            return false;
        gs->id_name_len = gs->id_memo.len;
        if ((is_grpc(gs) ? encode_resource_pb(gs, &gs->id_memo, PB_ENTRY_RESOURCE, r)
                         : encode_resource(gs, &gs->id_memo, r)) != 0)
            return false;

        /* The workload and pod fields (enrich.fields) as entry labels, since
         * k8s_container's label set is fixed; the request carries the node.
         * JSON gets pairs only: the record's label_fields go in the same
         * object, whose writer owns the braces. */
        const char *fname, *fval;
        size_t      nlen, vlen;
        gs->lbl_memo.len = 0;
        if (is_grpc(gs)) {
            /* Complete map entries, which concatenate. */
            for (unsigned d = 0; d < WL_COUNT; d++) {
                if (!r->src->workload[d])
                    continue;
                if (pb_map_entry_str(&gs->lbl_memo, PB_ENTRY_LABELS, WORKLOAD_KEYS[d],
                                     r->src->workload[d]) != 0)
                    return false;
            }
            for (uint32_t n = 0; source_field_at(r->src, n, &fname, &nlen, &fval, &vlen); n++)
                if (pb_map_entry(&gs->lbl_memo, PB_ENTRY_LABELS, fname, nlen, fval, vlen) != 0)
                    return false;
        } else {
            bool any = false;
            for (unsigned d = 0; d < WL_COUNT; d++) {
                if (!r->src->workload[d])
                    continue;
                if ((any && buf_puts_lit(&gs->lbl_memo, ",") != 0) ||
                    put_kv(&gs->lbl_memo, WORKLOAD_KEYS[d], r->src->workload[d]) != 0)
                    return false;
                any = true;
            }
            for (uint32_t n = 0; source_field_at(r->src, n, &fname, &nlen, &fval, &vlen); n++) {
                /* A field's name is plain: it goes between its quotes as it is. */
                if ((any && buf_puts_lit(&gs->lbl_memo, ",") != 0) ||
                    buf_putc(&gs->lbl_memo, '"') != 0 ||
                    buf_append(&gs->lbl_memo, fname, nlen) != 0 ||
                    buf_puts_lit(&gs->lbl_memo, "\":") != 0 ||
                    put_json_str(&gs->lbl_memo, fval, vlen) != 0)
                    return false;
                any = true;
            }
        }

        gs->id_src    = r->src;
        gs->id_ino    = r->src->ino;
        gs->id_serial = r->src->serial;
        gs->id_stream = r->stream;
        gs->id_facts  = f;
    }

    /* Leave out what the request says for this entry; it still counts
     * against the entry's size. */
    bool   own_name     = (r->stream == LOG_STREAM_STDERR) != gs->lead_stderr;
    bool   own_resource = r->src != gs->lead_src;
    size_t from         = own_name ? 0 : gs->id_name_len;
    size_t to           = own_resource ? gs->id_memo.len : gs->id_name_len;

    gs->unsaid = gs->id_memo.len - (to - from) + gs->said_once_labels;
    return to == from || buf_append(b, gs->id_memo.p + from, to - from) == 0;
}

static int encode_entry(gcp_sink *gs, buf *b, const record *r)
{
    char ts[40];

    size_t ts_len = rfc3339_format(r->ts_ns, ts, sizeof(ts));

    /* Every entry has a timestamp, so it leads; it needs no escaping. */
    if (buf_puts_lit(b, "{\"timestamp\":\"") != 0 || buf_append(b, ts, ts_len) != 0 ||
        buf_puts_lit(b, "\"") != 0)
        return -1;
    /* Log name and resource, unless the request says them for this entry. */
    if (!entry_prefix(gs, b, r))
        return -1;
    if (buf_puts_lit(b, ",") != 0 || encode_insert_id(gs, b, r) != 0)
        return -1;

    /* Our level names need no escaping. */
    const char *sev = gcp_severity(r->severity);
    if (sev && (buf_puts_lit(b, ",\"severity\":\"") != 0 || buf_puts(b, sev) != 0 ||
                buf_puts_lit(b, "\"") != 0))
        return -1;

    /* An access log goes as a request, not as a bag of strings. */
    httplog_val   slot[HTTPLOG_COUNT] = { { 0 } };
    field_mask consumed = httplog_slots(r, slot);
    if (field_mask_any(consumed) &&
        (buf_puts_lit(b, ",") != 0 || encode_http_request(b, slot) != 0))
        return -1;

    /* Trace, source location and labels, as Cloud Logging's own agent lifts. */
    gcp_special sp = { 0 };
    special_fields(gs, r, &sp);
    if (field_mask_any(sp.consumed) && encode_special(gs, b, &sp) != 0)
        return -1;

    /* A label_fields field may also be in httpRequest: both are wanted. */
    field_mask labelled  = field_mask_without(label_field_mask(gs, r), sp.consumed);
    field_mask elsewhere = field_mask_or(field_mask_or(consumed, labelled), sp.consumed);
    if (gs->fit.cut) {
        labelled  = field_mask_without(labelled, gs->fit.left_out);
        elsewhere = field_mask_or(elsewhere, gs->fit.left_out);
    }
    if (encode_labels(gs, b, r, labelled, &sp) != 0)
        return -1;

    if (buf_puts_lit(b, ",") != 0 || encode_payload(gs, b, r, elsewhere) != 0)
        return -1;
    return buf_puts_lit(b, "}");
}


/* A file in pick_lead()'s table: one of its records, and its count. */
typedef struct {
    const record *first;
    uint32_t      count;
} lead_slot;

static void lead_count(lead_slot *slot, const record *first, uint32_t n, const lead_slot **best)
{
    size_t at = (size_t)(((uint64_t)(uintptr_t)first->src * UINT64_C(0x9E3779B97F4A7C15)) >> 57);

    static_assert(LEAD_SLOTS == 128, "lead_count takes the top seven bits of its hash");
    for (unsigned probe = 0; probe < LEAD_PROBES; probe++, at = (at + 1) % LEAD_SLOTS) {
        lead_slot *s = &slot[at];
        if (s->first && s->first->src != first->src)
            continue;
        s->first  = first;
        s->count += n;
        /* Strictly more: the first counted wins a tie, so output is stable. */
        if (!*best || s->count > (*best)->count)
            *best = s;
        return;
    }
    /* No slot nearby: uncounted. Any file's resource is still correct. */
}

/* Finds the file most held records came from, and their commoner stream.
 * Returns one record of that file, or nullptr for an empty batch. Records
 * come in runs per file: a comparison per record, a lookup per run. */
static const record *pick_lead(gcp_sink *gs)
{
    lead_slot        slot[LEAD_SLOTS] = { 0 };
    const lead_slot *best             = nullptr;
    const record    *head             = nullptr;
    uint32_t         run              = 0;
    uint32_t         on_stderr        = 0;

    for (uint32_t i = 0; i < gs->rec_count; i++) {
        const record *r = gs->recs[i];
        on_stderr += r->stream == LOG_STREAM_STDERR;
        if (head && r->src == head->src) {
            run++;
            continue;
        }
        if (head)
            lead_count(slot, head, run, &best);
        head = r;
        run  = 1;
    }
    if (head)
        lead_count(slot, head, run, &best);

    gs->lead_src    = best ? best->first->src : nullptr;
    gs->lead_stderr = on_stderr > gs->rec_count - on_stderr;
    return best ? best->first : nullptr;
}

/* What the request says once: entries.write applies its log name, resource
 * and labels to every entry without its own. A batch is mostly one or two
 * busy containers, so the request names the busiest file's resource, the
 * commoner stream's log and the node label. */
static bool encode_said_once(gcp_sink *gs, const record *lead)
{
    buf        *b    = &gs->body;
    const char *node = node_of(gs);
    size_t      labels_at;

    if (put_log_name(gs, b, PB_WRITE_LOG_NAME, gs->lead_stderr) != 0)
        return false;

    if (is_grpc(gs)) {
        if (lead && encode_resource_pb(gs, b, PB_WRITE_RESOURCE, lead) != 0)
            return false;
        labels_at = b->len;
        if (*node && pb_map_entry_str(b, PB_WRITE_LABELS, GCP_NODE_LABEL, node) != 0)
            return false;
    } else {
        if (lead && encode_resource(gs, b, lead) != 0)
            return false;
        labels_at = b->len;
        if (*node && (buf_puts_lit(b, ",\"labels\":{") != 0 ||
                      put_kv(b, GCP_NODE_LABEL, node) != 0 || buf_puts_lit(b, "}") != 0))
            return false;
    }
    gs->said_once_labels = b->len - labels_at;
    return true;
}

/* An encode gave up partway: `[0, written)` holds compacted survivors and
 * `[from, rec_count)` is unvisited. Gathers each live record once, so the
 * caller's batch_release frees exactly those. */
static bool encode_gave_up(gcp_sink *gs, uint32_t written, uint32_t from)
{
    for (uint32_t j = from; j < gs->rec_count; j++)
        gs->recs[written++] = gs->recs[j];
    gs->rec_count = written;
    gs->enc_count = 0;
    return false;
}

/* One entry onto the body, with a JSON comma before all but the first. */
static int encode_one(gcp_sink *gs, const record *r, bool first)
{
    gs->entry_cuts = 0;
    if (is_grpc(gs))
        return encode_entry_pb(gs, &gs->body, r);
    if (!first && buf_puts_lit(&gs->body, ",") != 0)
        return -1;
    return encode_entry(gs, &gs->body, r);
}

/* Leaves out the largest field still sent; returns its length, or 0. */
static uint32_t leave_out_largest(gcp_sink *gs, const record *r)
{
    record_field_iter it;
    log_field         f;
    unsigned          idx = 0, at = 0;
    uint32_t          most = 0;
    for (record_fields_begin(r, &it); record_field_next(&it, &f); idx++) {
        if (idx >= PARSE_MAX_FIELDS || f.val_len <= most ||
            field_mask_get(gs->fit.left_out, idx))
            continue;
        most = f.val_len;
        at   = idx;
    }
    if (!most)
        return 0;
    field_mask_set(&gs->fit.left_out, at);
    gs->fit.fields_out++;
    return most;
}

/* Makes an entry over the API's limit fit, marked as cut. Common for a line at
 * input.max_line_bytes: the envelope puts it over the same limit.
 *
 * The message gives way if it encoded to more than the excess, keeping the
 * share the excess leaves (in encoded bytes). Otherwise lifted fields go,
 * largest first and each whole (a cut value may no longer parse), then the
 * message for the rest. Each round encodes again and measures.
 *
 * Returns 1 when it fits, 0 when nothing made it fit, -1 when out of memory. */
static int fit_entry(gcp_sink *gs, const record *r, size_t before, bool first, size_t *entry_len)
{
    enum { ROUNDS = 8 };
    /* Room for the new cut mark and for rounding the share. */
    static constexpr size_t MARK = 128;
    size_t was = *entry_len;
    int    rc  = 0;

    gs->fit = (gcp_fit){ .cut = true, .msg_len = r->msg_len };
    for (int round = 0; round < ROUNDS && *entry_len > GCP_MAX_ENTRY; round++) {
        size_t over = *entry_len - GCP_MAX_ENTRY + MARK;
        if (!gs->fit.msg_len || gs->msg_enc <= over) {
            size_t   saved = 0;
            uint32_t one;
            while (saved < over && (one = leave_out_largest(gs, r)) != 0)
                saved += one;
            if (!saved && !gs->fit.msg_len)
                break; /* nothing is left that could give way */
            over = saved < over ? over - saved : 0;
        }
        if (over && gs->fit.msg_len) {
            uint64_t share = gs->msg_enc > over
                                 ? (uint64_t)gs->fit.msg_len * (gs->msg_enc - over) / gs->msg_enc
                                 : 0;
            gs->fit.msg_len = utf8_cut(r->msg, r->msg_len, (size_t)share);
        }
        gs->body.len = before;
        if (encode_one(gs, r, first) != 0) {
            rc = -1;
            break;
        }
        *entry_len = gs->body.len - before + gs->unsaid;
    }
    if (rc == 0 && *entry_len <= GCP_MAX_ENTRY) {
        rc = 1;
        metric_inc(gs->m_cut);
        log_warn("sink %s: an entry from %s/%s/%s is %zu bytes and the limit is %u; sent with "
                 "%zu of its message's %zu bytes and %u field(s) left out",
                 gs->base.name, or_empty(r->src->pod.namespace_), or_empty(r->src->pod.pod),
                 or_empty(r->src->pod.container), was, GCP_MAX_ENTRY,
                 utf8_cut(r->msg, r->msg_len, gs->fit.msg_len), (size_t)r->msg_len,
                 gs->fit.fields_out);
    }
    gs->fit = (gcp_fit){ 0 };
    return rc;
}

static bool encode_batch(gcp_sink *gs)
{
    buf_reset(&gs->body);
    /* partialSuccess first in both encodings: one bad entry must not fail the
     * whole request, since retryable failures are retried forever. */
    if (is_grpc(gs)) {
        if (pb_uint64(&gs->body, PB_WRITE_PARTIAL_SUCCESS, 1) != 0)
            return false;
    } else if (buf_puts_lit(&gs->body, "{\"partialSuccess\":true") != 0) {
        return false;
    }
    /* Then what the entries share, ahead of the entries that rely on it. */
    if (!encode_said_once(gs, pick_lead(gs)))
        return false;
    if (!is_grpc(gs) && buf_puts_lit(&gs->body, ",\"entries\":[") != 0)
        return false;

    uint32_t written    = 0;
    uint32_t carry_from = gs->rec_count;
    for (uint32_t i = 0; i < gs->rec_count; i++) {
        size_t before = gs->body.len;

        /* Room is judged on the *encoded* body. What does not fit leads the
         * next batch. The room is GCP_SOFT_CEILING, or less while something
         * on the way refuses large requests. */
        if (written && (gs->body.len >= gs->ceiling.bytes ||
                        (gs->enc_limit && written >= gs->enc_limit))) {
            carry_from = i;
            break;
        }

        if (encode_one(gs, gs->recs[i], written == 0) != 0)
            return encode_gave_up(gs, written, i);

        /* Fit or drop an oversized entry here, where it can be named, rather
         * than spend a round trip. Its size includes what the request says. */
        size_t entry_len = gs->body.len - before + gs->unsaid;
        int    fits      = entry_len <= GCP_MAX_ENTRY
                               ? 1
                               : fit_entry(gs, gs->recs[i], before, written == 0, &entry_len);
        if (fits < 0)
            return encode_gave_up(gs, written, i);
        if (!fits) {
            log_warn("sink %s: dropping a %zu-byte entry from %s/%s/%s; the limit is %u",
                     gs->base.name, entry_len,
                     or_empty(gs->recs[i]->src->pod.namespace_),
                     or_empty(gs->recs[i]->src->pod.pod),
                     or_empty(gs->recs[i]->src->pod.container), GCP_MAX_ENTRY);
            sink_dropped(&gs->base, SINK_DROP_TOO_LARGE, 1);
            gs->body.len = before;
            /* Released here: left in the batch, a 2xx would count it as sent,
             * and its slot would hold the checkpoint for ever. */
            record_release(gs->recs[i]);
            continue;
        }
        gs->fcut[written] = gs->entry_cuts < UINT8_MAX ? (uint8_t)gs->entry_cuts : UINT8_MAX;
        /* Compact in place; enc_count is what a response settles. */
        gs->recs[written++] = gs->recs[i];
    }
    uint32_t held = written;
    for (uint32_t j = carry_from; j < gs->rec_count; j++)
        gs->recs[held++] = gs->recs[j];
    gs->enc_count = written;
    gs->rec_count = held;
    /* rec_bytes describes what is held, encoded and carried alike. */
    gs->rec_bytes = 0;
    for (uint32_t j = 0; j < held; j++)
        gs->rec_bytes += record_footprint(gs->recs[j]);

    if (is_grpc(gs))
        return true; /* nothing to close: the entries are top-level fields */
    return buf_puts_lit(&gs->body, "]}") == 0;
}

/* ------------------------------------------------------------- sending -- */

static void arm_timer(gcp_sink *gs, uint64_t delay_ms)
{
    loop_timer_set(gs->loop, gs->timer, delay_ms);
}

static void batch_release(gcp_sink *gs)
{
    for (uint32_t i = 0; i < gs->rec_count; i++)
        record_release(gs->recs[i]);
    gs->rec_count = 0;
    gs->enc_count = 0;
    gs->enc_limit = 0;
    gs->rec_bytes = 0;
    buf_reset(&gs->body);
}

/* Releases the records a response covered (the encoded prefix) and moves the
 * carried tail to the front to lead the next batch. */
static void batch_settled(gcp_sink *gs)
{
    for (uint32_t i = 0; i < gs->enc_count; i++) {
        metric_add(gs->base.m.fields_cut, gs->fcut[i]);
        record_release(gs->recs[i]);
    }
    uint32_t carry = gs->rec_count - gs->enc_count;
    memmove(gs->recs, gs->recs + gs->enc_count, carry * sizeof(*gs->recs));
    gs->rec_count = carry;
    gs->enc_count = 0;
    gs->enc_limit = 0;
    gs->rec_bytes = 0;
    for (uint32_t i = 0; i < carry; i++)
        gs->rec_bytes += record_footprint(gs->recs[i]);
    /* Keep room for recent requests and return the rest, so a backlog's large
     * batch does not pin its capacity (see buf_recent). */
    size_t keep = 2 * buf_recent_most(&gs->sent, gs->body.len);
    buf_reset(&gs->body);
    buf_shrink(&gs->body, keep);
}

static void gcp_done(void *ud, const http_response *r);

static void grpc_done(void *ud, const grpc_response *r);

static void send_batch(gcp_sink *gs, const char *token)
{
    gs->token_serial = gcemeta_token_serial(gs->meta);

    gs->state     = GCP_INFLIGHT;
    gs->sent_at   = sink_attempt_started(&gs->base);
    gs->flush_now = false;
    log_debug("sink %s: writing %u entr(ies), %zu byte(s)", gs->base.name, gs->enc_count,
              gs->body.len);
    /* Keep waking: the transport's tick enforces the deadline. */
    arm_timer(gs, 1000);

    /* A token cut short would be refused, refetched and cut again, and the
     * log would blame a good credential. The gRPC transport's header buffer
     * is as large and refuses such a token too. */
    int an = snprintf(gs->auth, sizeof(gs->auth), "Bearer %s", token);
    if (an < 0 || (size_t)an >= sizeof(gs->auth)) {
        log_error("sink %s: the access token (%zu bytes) does not fit the Authorization "
                  "header (%zu)",
                  gs->base.name, strlen(token), sizeof(gs->auth) - sizeof("Bearer "));
        sink_attempt_unsent(&gs->base);
        if (is_grpc(gs)) {
            grpc_response failed = { .ok      = false,
                                     .error   = "the access token does not fit",
                                     .failure = NET_FAIL_LOCAL };
            grpc_done(gs, &failed);
        } else {
            http_response failed = { .ok      = false,
                                     .error   = "the access token does not fit",
                                     .failure = NET_FAIL_LOCAL };
            gcp_done(gs, &failed);
        }
        return;
    }

    if (is_grpc(gs)) {
        if (!grpc_call(gs->grpc, GCP_GRPC_METHOD, token, gs->body.p, gs->body.len, grpc_done,
                       gs)) {
            log_warn("sink %s: could not start the write", gs->base.name);
            sink_attempt_unsent(&gs->base);
            grpc_response failed = { .ok      = false,
                                     .error   = "the call could not be started",
                                     .failure = NET_FAIL_LOCAL };
            grpc_done(gs, &failed);
        }
        return;
    }

    http_header hdrs[2] = {
        { "Content-Type", "application/json; charset=utf-8" },
        { "Authorization", gs->auth },
    };

    if (!http_request(gs->http, "POST", gs->path, hdrs, 2, gs->body.p, gs->body.len, gcp_done,
                      gs)) {
        log_warn("sink %s: could not start the write", gs->base.name);
        sink_attempt_unsent(&gs->base);
        http_response failed = { .ok      = false,
                                 .error   = "the request could not be started",
                                 .failure = NET_FAIL_LOCAL };
        gcp_done(gs, &failed);
    }
}

/* `why` goes in the log, so an outage is more than a rising counter. Logged
 * on the first attempt and every tenth, as in the other sinks. */
static void schedule_retry(gcp_sink *gs, uint64_t now_ms, uint64_t retry_after_ms,
                           const char *why)
{
    gs->attempt++;
    metric_inc(gs->m_retries);

    uint64_t delay = retry_after_ms;
    if (delay == 0) {
        unsigned shift = gs->attempt - 1 > 6 ? 6 : gs->attempt - 1;
        delay          = (uint64_t)GCP_BACKOFF_BASE << shift;
        if (delay > GCP_BACKOFF_MAX)
            delay = GCP_BACKOFF_MAX;
    }

    gs->state       = GCP_BACKOFF;
    gs->next_try_ms = now_ms + delay;
    arm_timer(gs, delay);

    if (gs->attempt == 1 || gs->attempt % GCP_COMPLAIN_EVERY == 0)
        log_warn("sink %s: attempt %u for %u entr(ies) failed (%s), retrying in %" PRIu64
                 "ms (stuck for %" PRIu64 "s)",
                 gs->base.name, gs->attempt, gs->enc_count, why, delay,
                 (now_ms - gs->batch_started_ms) / 1000);
    else
        log_debug("sink %s: attempt %u for %u entr(ies) failed (%s), retrying in %" PRIu64 "ms",
                  gs->base.name, gs->attempt, gs->enc_count, why, delay);
}

/* Cloud Logging's errors are JSON naming what it objected to. */
static bool body_mentions(const http_response *r, const char *needle)
{
    size_t nlen = strlen(needle);
    if (!r->body || r->body_len < nlen)
        return false;
    for (size_t i = 0; i + nlen <= r->body_len; i++)
        if (memcmp(r->body + i, needle, nlen) == 0)
            return true;
    return false;
}

static const char *rejection_hint(const gcp_sink *gs, const http_response *r)
{
    if (r->status == 401)
        return " (the access token was refused; check Workload Identity on this pod's "
               "service account)";
    if (r->status == 403)
        return " (this service account is missing roles/logging.logWriter)";
    if (r->status == 404)
        return " (no such project; check the sink's project setting)";
    if (r->status != 400)
        return "";

    if (body_mentions(r, "logName"))
        return gs->cfg_project || gcemeta_facts(gs->meta)
                   ? " (the log name was rejected; check the project)"
                   : " (the project is not known yet -- is the metadata server reachable?)";
    if (body_mentions(r, "resource"))
        return " (the k8s_container resource was rejected; cluster or location may be empty)";
    if (body_mentions(r, "timestamp"))
        return " (a timestamp was rejected; Cloud Logging refuses entries far in the future)";
    return "";
}

/* How many entries Cloud Logging refused in a write it otherwise took: the
 * members of error.details[].logEntryErrors, keyed by entry index. */
static uint32_t partial_failures(const http_response *r)
{
    arena a;
    arena_init(&a, 16 * 1024);

    uint32_t          refused = 0;
    const json_value *doc     = json_parse_object(&a, r->body, r->body_len);
    const json_value *details = json_object_get(json_object_get(doc, "error"), "details");
    if (details && details->kind == JSON_ARRAY) {
        for (uint32_t i = 0; i < details->u.arr.count; i++) {
            const json_value *e = json_object_get(details->u.arr.items[i], "logEntryErrors");
            if (e && e->kind == JSON_OBJECT) {
                refused = e->u.obj.count;
                break;
            }
        }
    }

    arena_free(&a);
    return refused;
}

/* Whether the same bytes would get the same response. Not 408, 429 (the
 * moment), 401, 403 (the credential), 499, 409 (CANCELLED, ABORTED). */
static bool status_is_final(int status)
{
    return status >= 400 && status < 500 && status != 401 && status != 403 && status != 408 &&
           status != 409 && status != 429 && status != 499;
}

/* A 413 for several entries is about the request: no request nears the API's
 * 10 MB, so something on the way takes less. The entries go again in
 * requests of half the entries and bytes (see sink_ceiling). A single entry
 * refused is too large itself and is dropped, so nothing is resent forever. */
static void too_large(gcp_sink *gs, uint64_t now, const char *why)
{
    if (gs->enc_count < 2) {
        /* Logged like a refusal, at most once a minute: behind a proxy that
         * refuses everything, this is every entry. */
        char who[SOURCE_DESCRIBE_MAX];
        sink_refused(&gs->base, loop_now_ms(gs->loop), gs->enc_count,
                     "sink %s: an entry from %s was refused as too large on its own (%s); it "
                     "is dropped",
                     gs->base.name, source_describe(gs->recs[0]->src, who, sizeof who), why);
        sink_dropped(&gs->base, SINK_DROP_TOO_LARGE, gs->enc_count);
        batch_settled(gs);
    } else {
        sink_ceiling_refused(&gs->ceiling, gs->body.len, now);
        metric_inc(gs->base.m.split);
        log_warn("sink %s: a request of %zu bytes and %u entr(ies) was refused as too large "
                 "(%s); they go again in requests of at most %" PRIu64 " bytes",
                 gs->base.name, gs->body.len, gs->enc_count, why, gs->ceiling.bytes);
        gs->enc_limit = gs->enc_count / 2;
        /* Nothing is encoded now: every entry held goes again, cut anew. */
        gs->enc_count = 0;
        buf_reset(&gs->body);
    }
    gs->state   = GCP_IDLE;
    gs->attempt = 0;
    arm_timer(gs, 1);
}

static void gcp_done(void *ud, const http_response *r)
{
    gcp_sink *gs  = ud;
    uint64_t  now = now_mono_ms();
    sink_attempt_done(&gs->base, now);

    /* A 2xx not read in full still took the request (partialSuccess refusals
     * are never 2xx); resending would write the entries twice. */
    bool taken_unread = !r->ok && r->unread && r->status >= 200 && r->status < 300;
    if (taken_unread) {
        char said[384];
        log_warn("sink %s: Cloud Logging took %u entr(ies) with %s; all are counted as written",
                 gs->base.name, gs->enc_count, http_response_reason(r, said, sizeof(said)));
        metric_add(gs->base.m.unverified, gs->enc_count);
    }

    if ((r->ok || taken_unread) && r->status >= 200 && r->status < 300) {
        /* A 200 may describe refused entries; they would be refused again, so
         * count them as dropped and log it. */
        uint32_t refused = 0;
        if (!taken_unread && r->body_len > 2 && body_mentions(r, "error")) {
            refused = partial_failures(r);
            if (refused > gs->enc_count)
                refused = gs->enc_count;
            log_warn("sink %s: Cloud Logging accepted the write but refused %u of %u entr(ies): "
                     "%.*s",
                     gs->base.name, refused, gs->enc_count,
                     (int)(r->body_len > 400 ? 400 : r->body_len), r->body);
        }

        sink_count_sent(&gs->base, gs->enc_count - refused);
        if (refused)
            sink_dropped(&gs->base, SINK_DROP_REJECTED, refused);
        metric_inc(gs->m_writes);
        metric_add(gs->m_bytes, gs->body.len);
        log_debug("sink %s: Cloud Logging took %u entr(ies) with HTTP %d after %llums",
                  gs->base.name, gs->enc_count - refused, r->status,
                  (unsigned long long)(now - gs->sent_at));

        if (gs->attempt)
            log_info("sink %s: recovered after %u attempt(s), %u entr(ies) written",
                     gs->base.name, gs->attempt, gs->enc_count - refused);

        sink_ceiling_taken(&gs->ceiling, gs->base.name, now);
        batch_settled(gs);
        gs->state   = GCP_IDLE;
        gs->attempt = 0;
        return;
    }

    sink_failed(&gs->base, r->ok ? sink_error_of_status(r->status) : sink_error_of_net(r->failure));

    char        reason[384];
    const char *why = http_response_reason(r, reason, sizeof(reason));

    /* With partialSuccess the API writes what it can and answers with the
     * status of one refused entry, listing all of them under logEntryErrors.
     * The rest was delivered; resending would write it twice. A list naming
     * no entry, or all of them, means the batch was refused. */
    if (r->ok && r->status >= 400 && r->status < 500 && r->body_len > 2 &&
        body_mentions(r, "logEntryErrors")) {
        uint32_t refused = partial_failures(r);
        if (refused && refused < gs->enc_count) {
            log_warn("sink %s: Cloud Logging wrote the batch but refused %u of %u entr(ies): "
                     "%.*s",
                     gs->base.name, refused, gs->enc_count,
                     (int)(r->body_len > 400 ? 400 : r->body_len), r->body);
            sink_count_sent(&gs->base, gs->enc_count - refused);
            sink_dropped(&gs->base, SINK_DROP_REJECTED, refused);
            metric_inc(gs->m_writes);
            metric_add(gs->m_bytes, gs->body.len);
            sink_ceiling_taken(&gs->ceiling, gs->base.name, now);
            batch_settled(gs);
            gs->state   = GCP_IDLE;
            gs->attempt = 0;
            return;
        }
    }

    /* By the status, whether or not the body could be read. */
    if ((r->ok || r->unread) && r->status == 413) {
        too_large(gs, now, why);
        return;
    }

    /* 401 and 403 are not final: tokens expire and bindings change. Drop the
     * cached token so the retry fetches a fresh one. */
    if (r->ok && (r->status == 401 || r->status == 403)) {
        /* Once per batch, at warn: the hint names the missing role, and a
         * retry loop logged only at debug looks like a hang. */
        if (gs->attempt == 0)
            log_warn("sink %s: Cloud Logging refused the credential with HTTP %d%s; fetching "
                     "a fresh token and retrying",
                     gs->base.name, r->status, rejection_hint(gs, r));
        gcemeta_invalidate_token(gs->meta, gs->token_serial);
    }

    bool permanent = r->ok && status_is_final(r->status);
    /* A refusal not read in full is still final; which entries is unknown,
     * so all are counted as refused. */
    bool unread = !r->ok && r->unread && status_is_final(r->status);

    if (permanent || unread) {
        int n = (int)(r->body_len > 400 ? 400 : r->body_len);
        if (unread)
            sink_refused(&gs->base, loop_now_ms(gs->loop), gs->enc_count,
                         "sink %s: Cloud Logging rejected entr(ies) of a batch of %u with %s; all "
                         "%u are counted as refused",
                         gs->base.name, gs->enc_count, why, gs->enc_count);
        else
            sink_refused(&gs->base, loop_now_ms(gs->loop), gs->enc_count,
                         "sink %s: Cloud Logging rejected %u entr(ies) with HTTP %d%s: %.*s",
                         gs->base.name, gs->enc_count, r->status, rejection_hint(gs, r), n,
                         r->body);
        sink_dropped(&gs->base, SINK_DROP_REJECTED, gs->enc_count);
        batch_settled(gs);
        gs->state   = GCP_IDLE;
        gs->attempt = 0;
        return;
    }

    /* A 3xx lands here too: it is about the url, not the batch, and the
     * reason names where the server pointed. */
    schedule_retry(gs, now, r->retry_after_ms, why);
}

/* ----------------------------------------------------------------- tick -- */

/* Keeps the earliest wake-up. The token must be refreshed even when the sink
 * is idle, or a node quiet for an hour wakes with expired credentials. */
static void want_wake(uint64_t *wake, uint64_t delay_ms)
{
    if (delay_ms < *wake)
        *wake = delay_ms;
}

/* ------------------------------------------------------- gRPC responses -- */

/* The Status detail type this sink reads, matched on its last component: the
 * "type.googleapis.com/" host is only a convention. */
#define GCP_PARTIAL_TYPE "/google.logging.v2.WriteLogEntriesPartialErrors"

static constexpr int PB_STATUS_DETAILS = 3;
static constexpr int PB_ANY_TYPE_URL   = 1;
static constexpr int PB_ANY_VALUE      = 2;
static constexpr int PB_PARTIAL_ERRORS = 1;

static bool type_url_is(const void *p, size_t n, const char *suffix)
{
    size_t w = strlen(suffix);
    return n >= w && memcmp((const char *)p + n - w, suffix, w) == 0;
}

/* How many entries a google.rpc.Status refused: a count, as on the JSON path;
 * a refused entry is refused for good. */
static uint32_t partial_failures_pb(const void *details, size_t len)
{
    pb_reader r;
    pb_field  f;
    uint32_t  refused = 0;

    pb_read_init(&r, details, len);
    while (pb_read(&r, &f)) {
        if (f.field != PB_STATUS_DETAILS || f.wire != PB_WIRE_LEN)
            continue;

        pb_reader any;
        pb_field  af;
        bool      is_partial = false;
        pb_read_init(&any, f.data, f.len);
        while (pb_read(&any, &af)) {
            if (af.field == PB_ANY_TYPE_URL && af.wire == PB_WIRE_LEN) {
                is_partial = type_url_is(af.data, af.len, GCP_PARTIAL_TYPE);
            } else if (af.field == PB_ANY_VALUE && af.wire == PB_WIRE_LEN && is_partial) {
                pb_reader errs;
                pb_field  ef;
                pb_read_init(&errs, af.data, af.len);
                while (pb_read(&errs, &ef))
                    if (ef.field == PB_PARTIAL_ERRORS && ef.wire == PB_WIRE_LEN)
                        refused++;
            }
        }
    }
    return refused;
}

/* rejection_hint() for gRPC codes, which are coarser (PERMISSION_DENIED covers
 * both 403 and 404), so the hints say less. */
static const char *grpc_rejection_hint(int code)
{
    switch (code) {
    case GRPC_UNAUTHENTICATED:
        return " (the access token was refused; check Workload Identity on this pod's "
               "service account)";
    case GRPC_PERMISSION_DENIED:
        return " (this service account needs roles/logging.logWriter, and the project must "
               "exist)";
    case GRPC_INVALID_ARGUMENT:
        return " (the entries were rejected as malformed; the resource labels or the "
               "timestamps are the usual cause)";
    case GRPC_RESOURCE_EXHAUSTED:
        return " (a quota; lowering batch_bytes or the ingest rate is what helps)";
    case GRPC_UNIMPLEMENTED:
        return " (the endpoint does not offer this method; check the url)";
    default:
        return "";
    }
}

static void grpc_done(void *ud, const grpc_response *r)
{
    gcp_sink *gs  = ud;
    uint64_t  now = now_mono_ms();
    sink_attempt_done(&gs->base, now);

    if (r->ok && r->code == GRPC_OK) {
        sink_count_sent(&gs->base, gs->enc_count);
        metric_inc(gs->m_writes);
        metric_add(gs->m_bytes, gs->body.len);
        log_debug("sink %s: Cloud Logging took %u entr(ies) after %llums", gs->base.name,
                  gs->enc_count, (unsigned long long)(now - gs->sent_at));
        if (gs->attempt)
            log_info("sink %s: recovered after %u attempt(s), %u entr(ies) written",
                     gs->base.name, gs->attempt, gs->enc_count);

        sink_ceiling_taken(&gs->ceiling, gs->base.name, now);
        batch_settled(gs);
        gs->state   = GCP_IDLE;
        gs->attempt = 0;
        return;
    }

    sink_failed(&gs->base, r->ok ? sink_error_of_grpc(r->code) : sink_error_of_net(r->failure));

    /* partialSuccess over gRPC is an error status (usually INVALID_ARGUMENT,
     * that of one refused entry) naming the refused entries in its details;
     * the rest was written. Under another status, a list naming every entry
     * is left to what the status means. */
    if (r->ok && r->code != GRPC_OK && r->details) {
        uint32_t refused = partial_failures_pb(r->details, r->details_len);
        if (refused > gs->enc_count)
            refused = gs->enc_count;
        if (refused && (refused < gs->enc_count || r->code == GRPC_INVALID_ARGUMENT)) {
            log_warn("sink %s: Cloud Logging wrote the batch but refused %u of %u entr(ies): %s",
                     gs->base.name, refused, gs->enc_count, r->message);
            sink_count_sent(&gs->base, gs->enc_count - refused);
            sink_dropped(&gs->base, SINK_DROP_REJECTED, refused);
            metric_inc(gs->m_writes);
            metric_add(gs->m_bytes, gs->body.len);
            sink_ceiling_taken(&gs->ceiling, gs->base.name, now);
            batch_settled(gs);
            gs->state   = GCP_IDLE;
            gs->attempt = 0;
            return;
        }
    }

    /* A proxy's 413 arrives as UNKNOWN, which would be retried for ever, and
     * a server's own limit as RESOURCE_EXHAUSTED: see too_large(). */
    if (grpc_response_too_large(r)) {
        char said[384];
        too_large(gs, now, grpc_response_reason(r, said, sizeof(said)));
        return;
    }

    /* As on the REST path: drop the refused token, which stays cached. */
    if (r->ok && grpc_code_is_auth(r->code))
        gcemeta_invalidate_token(gs->meta, gs->token_serial);

    bool permanent = r->ok && !grpc_code_retryable(r->code);

    if (permanent) {
        sink_refused(&gs->base, loop_now_ms(gs->loop), gs->enc_count,
                     "sink %s: Cloud Logging refused %u entr(ies) with %s: %s%s%s", gs->base.name,
                     gs->enc_count, grpc_code_name(r->code), r->message,
                     grpc_rejection_hint(r->code),
                     r->details_lost ? " (it said which, in more than could be read: all are "
                                       "counted as refused)"
                                     : "");
        sink_dropped(&gs->base, SINK_DROP_REJECTED, gs->enc_count);
        batch_settled(gs);
        gs->state   = GCP_IDLE;
        gs->attempt = 0;
        return;
    }

    char reason[384];
    schedule_retry(gs, now, r->retry_after_ms, grpc_response_reason(r, reason, sizeof(reason)));
}

/* A batch only a token can send: logged once; gcp_waits() reports it. */
static void hold_for_token(gcp_sink *gs)
{
    if (gs->waiting_for_token)
        return;
    const char *why = gcemeta_error(gs->meta);
    log_warn("sink %s: holding %u record(s) until there is an access token%s%s", gs->base.name,
             gs->rec_count, why ? ": " : "", why ? why : "");
    gs->waiting_for_token = true;
}

static void token_arrived(gcp_sink *gs)
{
    if (!gs->waiting_for_token)
        return;
    log_info("sink %s: an access token arrived; resuming", gs->base.name);
    gs->waiting_for_token = false;
}

static bool gcp_tick(sink *s, uint64_t now_ms)
{
    gcp_sink *gs   = (gcp_sink *)s;
    uint64_t  wake = 60000;

    if (gs->own_meta)
        want_wake(&wake, gcemeta_tick(gs->meta, now_ms));
    if (is_grpc(gs))
        want_wake(&wake, grpc_tick(gs->grpc, now_ms));
    else
        http_tick(gs->http, now_ms);

    if (gs->state == GCP_INFLIGHT) {
        /* Keep waking: the transport's tick enforces the deadline. */
        arm_timer(gs, 1000);
        return false;
    }

    const char *token = gcemeta_token(gs->meta);

    if (gs->state == GCP_BACKOFF) {
        if (now_ms < gs->next_try_ms) {
            want_wake(&wake, gs->next_try_ms - now_ms);
        } else if (!token) {
            /* Backoff over, no token: now waiting for the token. */
            hold_for_token(gs);
            want_wake(&wake, GCP_TOKEN_WAIT_MS);
        } else {
            token_arrived(gs);
            send_batch(gs, token);
            return false;
        }
        arm_timer(gs, wake);
        return false;
    }

    while (gs->rec_count < gs->batch_entries && gs->rec_bytes < gs->batch_bytes) {
        record *r = rqueue_peek(&s->q);
        if (!r)
            break;
        if (gs->rec_count == 0)
            gs->first_added_ms = now_ms;
        gs->recs[gs->rec_count++] = rqueue_pop(&s->q);
        gs->rec_bytes += record_footprint(r);
    }

    if (gs->rec_count == 0) {
        /* The requested flush is done. Cleared here, not per batch, so a
         * shutdown needing several batches does not wait out batch_timeout. */
        gs->flush_now = false;
        if (gs->body.cap) {
            uint64_t left = sink_rest_left(s, now_ms);
            if (left) {
                want_wake(&wake, left);
            } else {
                log_debug("sink %s: nothing to send; returning the %zu-byte batch buffer",
                          s->name, gs->body.cap);
                buf_free(&gs->body);
            }
        }
        arm_timer(gs, wake);
        return false;
    }
    sink_stirred(s);

    /* A batch cut anew after a refusal for size was due already. */
    bool full = gs->rec_count >= gs->batch_entries || gs->rec_bytes >= gs->batch_bytes ||
                gs->flush_now || gs->enc_limit;
    if (!full && now_ms - gs->first_added_ms < gs->batch_timeout_ms) {
        want_wake(&wake, gs->batch_timeout_ms - (now_ms - gs->first_added_ms));
        arm_timer(gs, wake);
        return false;
    }

    /* Everything below needs credentials. Holding the batch turns a down
     * metadata server into backpressure instead of data loss. */
    if (!token || !project_of(gs)) {
        hold_for_token(gs);
        want_wake(&wake, GCP_TOKEN_WAIT_MS);
        arm_timer(gs, wake);
        return false;
    }
    token_arrived(gs);

    if (!encode_batch(gs)) {
        log_error("sink %s: could not encode %u record(s); dropping them", s->name, gs->rec_count);
        sink_failed(s, SINK_ERR_LOCAL);
        sink_dropped(s, SINK_DROP_UNENCODABLE, gs->rec_count);
        batch_release(gs);
        arm_timer(gs, wake);
        return false;
    }
    if (gs->enc_count == 0) {
        /* Every entry was dropped for size; there is nothing to write. */
        buf_reset(&gs->body);
        arm_timer(gs, wake);
        return false;
    }
    if (gs->body.len > GCP_MAX_REQUEST) {
        log_error("sink %s: a batch encoded to %zu bytes, past the API's ceiling; "
                  "lower batch_bytes or batch_entries",
                  s->name, gs->body.len);
        sink_failed(s, SINK_ERR_LOCAL);
        /* The carried records were not in this body; they lead the next. */
        sink_dropped(s, SINK_DROP_TOO_LARGE, gs->enc_count);
        memset(gs->fcut, 0, gs->enc_count); /* never sent: nothing went cut */
        batch_settled(gs);
        arm_timer(gs, wake);
        return false;
    }

    gs->attempt          = 0;
    gs->batch_started_ms = now_ms;
    send_batch(gs, token);
    return false;
}

/* ------------------------------------------------------------ lifecycle -- */

static void gcp_put_down(sink *s)
{
    gcp_sink *gs = (gcp_sink *)s;
    sink_put_down(s, gs->recs, gs->rec_count, "in flight");
    gs->rec_count = 0;
}

static void gcp_destroy(sink *s)
{
    gcp_sink *gs = (gcp_sink *)s;

    if (gs->timer)
        loop_timer_cancel(gs->loop, gs->timer);
    http_free(gs->http);
    grpc_free(gs->grpc);
    if (gs->own_meta)
        gcemeta_free(gs->meta);
    free(gs->recs);
    free(gs->fcut);
    free(gs->cfg_project);
    free(gs->cfg_cluster);
    free(gs->cfg_location);
    buf_free(&gs->body);
    buf_free(&gs->id_memo);
    buf_free(&gs->lbl_memo);
    arena_free(&gs->scratch);
    buf_free(&gs->name_head);
    buf_free(&gs->res_head);
    for (uint32_t i = 0; i < gs->label_field_count; i++)
        free(gs->label_fields[i]);
    free(gs);
}

static void gcp_flush(sink *s)
{
    ((gcp_sink *)s)->flush_now = true;
}

static bool gcp_quiet(const sink *s)
{
    const gcp_sink *gs = (const gcp_sink *)s;
    return gs->rec_count == 0 && rqueue_empty(&s->q);
}

/* A batch held for want of a token is not being taken, like a refused one. */
static bool gcp_retrying(const sink *s)
{
    const gcp_sink *gs = (const gcp_sink *)s;
    return gs->rec_count > 0 && (gs->attempt > 0 || gs->waiting_for_token);
}

/* A failed batch with no token to retry with waits for the token. */
static unsigned gcp_waits(const sink *s)
{
    const gcp_sink *gs = (const gcp_sink *)s;
    if (gs->rec_count == 0)
        return SINK_WAIT_NOTHING;
    if (gs->waiting_for_token)
        return SINK_WAIT_TOKEN;
    if (gs->attempt > 0)
        return sink_wait_failed(s);
    return gs->state == GCP_INFLIGHT ? SINK_WAIT_REQUEST : SINK_WAIT_BATCH;
}

/* A lane shares the first's metadata client (its own would stall the first
 * batch on six metadata requests and count as retrying, which stops every
 * lane) and starts from the first's ceiling. */
static void gcp_adopt(sink *s, sink *first)
{
    gcp_sink *gs = (gcp_sink *)s;
    if (gs->own_meta)
        gcemeta_free(gs->meta);
    gs->meta     = ((gcp_sink *)first)->meta;
    gs->own_meta = false;
    gs->ceiling  = ((gcp_sink *)first)->ceiling;
}

/* The batch is in queue order: its first record is the oldest. */
static bool gcp_oldest(const sink *s, uint32_t *read_ms)
{
    const gcp_sink *gs = (const gcp_sink *)s;
    if (gs->rec_count == 0)
        return false;
    *read_ms = gs->recs[0]->read_ms;
    return true;
}

static const sink_vtable GCP_VTABLE = {
    .type     = "cloud_logging",
    .tick     = gcp_tick,
    .put_down = gcp_put_down,
    .destroy  = gcp_destroy,
    .quiet    = gcp_quiet,
    .flush    = gcp_flush,
    .retrying = gcp_retrying,
    .waits    = gcp_waits,
    .oldest   = gcp_oldest,
    .adopt    = gcp_adopt,
};

sink *sink_gcp_new(const sink_config *sc, evloop *l, const char *node)
{
    char     host[256], path[512];
    bool     tls  = true;
    uint16_t port = 443;

    /* `url` exists so tests can point the sink at a stub. */
    const char *url = sc->url && *sc->url ? sc->url : GCP_URL;
    if (!http_parse_url(url, &tls, host, sizeof(host), &port, path, sizeof(path))) {
        log_error("sink %s: \"%s\" is not a usable url", sc->name, url);
        return nullptr;
    }
    if (tls && !conn_tls_available()) {
        log_error("sink %s: %s needs TLS, which this build does not have", sc->name, url);
        return nullptr;
    }

    gcp_sink *gs = calloc(1, sizeof(*gs));
    if (!gs)
        return nullptr;
    arena_init(&gs->scratch, 1024);


    gs->loop             = l;
    gs->transport        = sc->grpc ? GCP_TRANSPORT_GRPC : GCP_TRANSPORT_REST;
    /* Both limits are clamped by testing the input, not the result: a ternary
     * makes cppcheck flag the comparison as always true. */
    gs->batch_entries    = sc->batch_entries;
    if (gs->batch_entries > GCP_MAX_ENTRIES) {
        gs->batch_entries = GCP_MAX_ENTRIES;
        log_info("sink %s: batch_entries lowered to the Cloud Logging limit of %u",
                 sc->name, (unsigned)GCP_MAX_ENTRIES);
    }
    /* The API refuses a request over GCP_MAX_REQUEST, so a larger batch_bytes
     * could only fail; half leaves room for the JSON framing. */
    gs->batch_bytes      = sc->batch_bytes;
    if (gs->batch_bytes > GCP_MAX_REQUEST / 2) {
        gs->batch_bytes = GCP_MAX_REQUEST / 2;
        log_info("sink %s: batch_bytes lowered to %u, half the Cloud Logging request limit",
                 sc->name, (unsigned)(GCP_MAX_REQUEST / 2));
    }
    gs->batch_timeout_ms = sc->batch_timeout_ms;
    sink_ceiling_init(&gs->ceiling, GCP_SOFT_CEILING);
    str_copy(gs->path, sizeof(gs->path), path);
    str_copy(gs->node, sizeof(gs->node), node ? node : "");

    if ((sc->project && !(gs->cfg_project = strdup(sc->project))) ||
        (sc->cluster && !(gs->cfg_cluster = strdup(sc->cluster))) ||
        (sc->location && !(gs->cfg_location = strdup(sc->location))))
        goto fail;

    /* No more than the array holds, whatever the count says. */
    for (uint32_t i = 0; i < sc->label_field_count && i < _Countof(gs->label_fields); i++) {
        if (!(gs->label_fields[gs->label_field_count] = strdup(sc->label_fields[i])))
            goto fail;
        gs->label_field_lens[gs->label_field_count] = strlen(sc->label_fields[i]);
        gs->label_field_count++;
    }

    gs->recs = calloc(gs->batch_entries, sizeof(*gs->recs));
    gs->fcut = calloc(gs->batch_entries, sizeof(*gs->fcut));
    if (!gs->recs || !gs->fcut)
        goto fail;

    if (is_grpc(gs)) {
        const grpc_config gcfg = {
            .host               = host,
            .port               = port,
            .tls                = tls,
            .ca_file            = sc->ca_file,
            .ca_pem             = sc->ca_file ? nullptr : LOGAGENT_GOOGLE_CA_PEM,
            .insecure           = sc->insecure,
            .connect_timeout_ms = 10000,
            .request_timeout_ms = (uint32_t)sc->timeout_ms,
            .idle_timeout_ms    = (uint32_t)sc->idle_timeout_ms,
            .max_response_bytes = GCP_MAX_RESPONSE,
        };
        gs->grpc = grpc_new(l, &gcfg);
        if (!gs->grpc) {
            log_error("sink %s: this build cannot speak HTTP/2", sc->name);
            goto fail;
        }
    } else {
        http_config hcfg = {
            .host               = host,
            .port               = port,
            .tls                = tls,
            .ca_file            = sc->ca_file,
            /* Compiled-in anchors: a FROM scratch image has no /etc/ssl. */
            .ca_pem             = sc->ca_file ? nullptr : LOGAGENT_GOOGLE_CA_PEM,
            .insecure           = sc->insecure,
            .connect_timeout_ms = 10000,
            .request_timeout_ms = (uint32_t)sc->timeout_ms,
            .idle_timeout_ms    = (uint32_t)sc->idle_timeout_ms,
            .max_response_bytes = GCP_MAX_RESPONSE,
        };
        gs->http = http_new(l, &hcfg);
        if (!gs->http)
            goto fail;
    }

    gs->meta = gcemeta_new(l, sc->metadata_endpoint);
    if (!gs->meta)
        goto fail;
    gs->own_meta = true;

    gs->timer = loop_timer_new(l, nullptr, nullptr);
    if (!gs->timer)
        goto fail;

    if (!sink_init(&gs->base, sc->name, &GCP_VTABLE, sc->queue_records, sc->queue_bytes))
        goto fail;

    gs->lift_nulls = sc->lift_nulls;
    gs->m_writes = metrics_series(
        metrics_define("logagent_gcp_writes_total", METRIC_COUNTER,
                       "entries:write requests Cloud Logging accepted.", "sink"),
        gs->base.name);
    gs->m_retries = metrics_series(
        metrics_define("logagent_gcp_retries_total", METRIC_COUNTER,
                       "Write attempts that will be tried again.", "sink"),
        gs->base.name);
    gs->m_bytes = metrics_series(
        metrics_define("logagent_gcp_sent_bytes_total", METRIC_COUNTER,
                       "Request bytes accepted by Cloud Logging.", "sink"),
        gs->base.name);
    gs->m_cut = metrics_series(
        metrics_define("logagent_gcp_entries_cut_total", METRIC_COUNTER,
                       "Entries sent with part of their message or a field left out, to fit "
                       "the 256 KB the API allows an entry.",
                       "sink"),
        gs->base.name);

    log_info("sink %s: writing to %s%s", sc->name, url, tls ? "" : " (plain HTTP)");
    return &gs->base;

fail:
    if (gs->timer)
        loop_timer_cancel(l, gs->timer);
    if (gs->own_meta)
        gcemeta_free(gs->meta);
    http_free(gs->http);
    grpc_free(gs->grpc);
    free(gs->recs);
    free(gs->fcut);
    free(gs->cfg_project);
    free(gs->cfg_cluster);
    free(gs->cfg_location);
    for (uint32_t i = 0; i < gs->label_field_count; i++)
        free(gs->label_fields[i]);
    free(gs);
    return nullptr;
}
