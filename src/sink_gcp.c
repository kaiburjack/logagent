/* sink_gcp.c -- batches records and writes them to Google Cloud Logging.
 *
 * The API is a plain JSON POST to logging.googleapis.com/v2/entries:write, so
 * unlike the Loki sink there is no wire format to get right. What there is
 * instead is identity: every entry has to say which log it belongs to and
 * which Kubernetes object produced it, and Cloud Logging will not infer either.
 *
 *      queue ──> batch ──> {"entries":[ {logName, resource, timestamp,
 *                                        severity, insertId, payload}, ... ]}
 *                             │                    ↓
 *                             │            Bearer <token>  ──> POST (TLS)
 *                             └── resource labels from the metadata server
 *
 * Three things follow from that:
 *
 *   - A token is needed before anything can be sent, and it expires. gcemeta
 *     fetches and refreshes it; this sink asks for one each time it wants to
 *     send and simply waits if there is not one yet. Waiting is safe -- the
 *     queue fills, the pipeline refuses, the tailer stops -- and it is the only
 *     honest answer while credentials are missing.
 *
 *   - insertId is what makes at-least-once delivery survivable. It is derived
 *     from the node, the file's inode and the record's end offset, so a record
 *     replayed after a restart carries the same identifier and Cloud Logging
 *     discards the duplicate. That is why it is a byte offset and not a
 *     counter: a counter restarts, a file position does not.
 *
 *   - partialSuccess is on. One entry the server dislikes -- too large, a bad
 *     timestamp -- would otherwise fail the whole request, forever, since we
 *     retry retryable failures indefinitely. With it, the rest of the batch
 *     lands and the rejection is reported.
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

/* The gRPC endpoint. The same service, the same project, the same entries --
 * the difference is entirely in how they are spelled on the wire. */
#define GCP_GRPC_METHOD "/google.logging.v2.LoggingServiceV2/WriteLogEntries"

/* Field numbers, read off the published protos rather than remembered. Wrong
 * numbers do not fail loudly: the server decodes some other field, or none,
 * and the entry arrives missing whatever this got wrong -- which is why they
 * are gathered here where they can be checked against the source in one look.
 *
 * google/logging/v2/logging.proto, google/logging/v2/log_entry.proto,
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
/* google.protobuf.Value's arms. null_value is first and carries the single
 * NullValue enumerator, whose value is zero -- so an explicit null is a
 * varint field set to 0 rather than an absent one. */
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

/* The API's own ceilings, from the Cloud Logging quota documentation: 10 MB
 * per request and 1000 entries. The configured batch limits are clamped to
 * something below both, because a request that exceeds them is rejected whole
 * and there is nothing useful to do about it at that point. */
static constexpr int GCP_MAX_ENTRIES      = CLOUD_LOGGING_MAX_ENTRIES;
static constexpr unsigned GCP_MAX_REQUEST = CLOUD_LOGGING_MAX_REQUEST;

/* Entries above 256 KB are rejected by the server. Ours cannot normally get
 * there -- input.max_record_bytes defaults to the same figure -- but JSON
 * escaping can double a line of control characters, so it is checked. */
static constexpr unsigned GCP_MAX_ENTRY = 256u * 1024;

/* The longest answer that is read. A write that refuses entries names each
 * of them, with a sentence, and a batch is up to a thousand: a megabyte is
 * every one of them refused with a kilobyte of reason. */
static constexpr unsigned GCP_MAX_RESPONSE = 1024u * 1024;

/* Encoding stops adding entries once the body reaches this, so a batch can
 * never encode past the request ceiling: what can still follow is one entry
 * (capped at GCP_MAX_ENTRY) plus separators. */
static constexpr unsigned GCP_SOFT_CEILING = GCP_MAX_REQUEST - GCP_MAX_ENTRY - 64u * 1024;
/* See the ES sink: unsigned, so an entry cap that outgrows the request cap
 * wraps the ceiling rather than going negative, and the batch stops closing. */
static_assert(GCP_MAX_REQUEST > GCP_MAX_ENTRY + 64u * 1024,
              "GCP_SOFT_CEILING would wrap: the request cap must exceed the "
              "entry cap plus its margin");

static constexpr int GCP_TOKEN_WAIT_MS = 250;

/* The label the node goes under: the name GKE's own agent uses, so that
 * "everything from this node" is the same query here as it is for a managed
 * cluster. It is in the insertId too, but that is an identity rather than
 * something anybody can filter on. */
#define GCP_NODE_LABEL "compute.googleapis.com/resource_name"

/* The table pick_lead() counts a batch's files in. More slots than a node
 * has containers, so that each file finds its own within a few steps. */
static constexpr unsigned LEAD_SLOTS  = 128;
static constexpr unsigned LEAD_PROBES = 8;

typedef enum {
    GCP_IDLE = 0,
    GCP_INFLIGHT,
    GCP_BACKOFF,
} gcp_state;

/* Which spelling of the same API this sink speaks. REST is the JSON POST the
 * sink was built on; gRPC is the transport Google's own clients use, where the
 * entries are protobuf and the verdict arrives in a trailer.
 *
 * The difference stops at the wire. Every decision about what an entry says --
 * which fields become an httpRequest, which values are numbers, what the
 * insertId is built from -- is made once and shared, because two encoders that
 * disagreed about that would be two products. */
typedef enum {
    GCP_TRANSPORT_REST = 0,
    GCP_TRANSPORT_GRPC,
} gcp_transport;

/* How an entry that is over the API's size limit as it stands is encoded
 * again; see fit_entry(). All zero, it asks for nothing. */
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
    /* Exactly one of these is non-nullptr, decided at construction and never
     * changed: `transport` is on the list of settings a reload refuses. */
    http_client *http;
    grpc_client *grpc;
    gcemeta     *meta;
    bool         own_meta;

    char path[256];
    char node[256];

    /* Overrides for what the metadata server would otherwise supply. They
     * exist so this sink can run outside GKE -- and so it can be tested at
     * all -- rather than as tuning. */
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
    /* What each encoded entry left out, by place: counted when its request
     * settles, since retries, splits and fitting encode an entry again. */
    uint8_t *fcut;
    /* What requests are held to, in bytes of body, and after a request was
     * refused as too large, in entries for the next one as well, or 0: see
     * too_large(). */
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

    /* What an entry says that depends only on the sink's configuration, the
     * record's file and its stream: the log name and the monitored resource.
     * Six escaped values and a dozen key literals, rendered once per file and
     * copied per record -- the trick the Loki sink plays with its identity
     * metadata.
     *
     * The log name comes first and the resource after it, each complete in
     * itself, and id_name_len is where the one ends and the other begins:
     * an entry leaves out whichever of the two the request has already said
     * for it (see encode_said_once).
     *
     * The facts pointer is part of the key because the resource carries the
     * project, cluster and location, and those arrive from the metadata
     * server after the sink already exists. */
    buf              id_memo;
    size_t           id_name_len;
    /* The parts of a log name and of a resource that are the sink's and not
     * the file's -- the project, and with it the location and the cluster --
     * in the transport's spelling, rendered once for each answer the metadata
     * server has given. A file's memo starts from these, so a change of file
     * renders the three values that are the file's and copies the rest: the
     * lines of a node arrive one from this container and the next from that,
     * and the memo above is made again for nearly every one of them. */
    buf              name_head;
    buf              res_head;
    const gce_facts *head_facts;
    bool             head_ready;
    /* The label pairs that are constant for the file, without their braces:
     * the workload. They are kept apart from id_memo because label_fields
     * puts a record's own values in the same object, so the braces cannot be
     * written until the record is in hand. */
    buf              lbl_memo;
    /* Where a lifted object's members are read into while an entry is being
     * encoded: see special_members(). */
    arena            scratch;

    /* What the request being encoded says once, for every entry that does not
     * say otherwise: the resource of the file most of the batch came from, and
     * the log of the stream most of it was written to. Set by encode_batch
     * for the length of one encoding, and only ever compared against.
     *
     * said_once_labels is the size of the labels the request carries, and
     * unsaid what the entry just encoded left to the request, in bytes: an
     * entry is held to the API's size limit as if it had said everything
     * itself, because that is the entry the server stores. */
    const source    *lead_src;
    bool             lead_stderr;
    size_t           said_once_labels;
    size_t           unsaid;
    /* "<node>-<inode>-<seekgen>-": everything of an insertId except the byte
     * offset that makes it unique. The node name alone is up to 72 bytes
     * copied per record for a value that changes when the metadata server
     * answers and never again. */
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

    /* Lifted fields the operator wants indexed. Cloud Logging indexes
     * labels.* and leaves jsonPayload to a custom index nobody has
     * configured, so this is the same lever the Loki sink's label_fields
     * is, aimed at the same problem. */
    char    *label_fields[SINK_MAX_LABEL_FIELDS];
    /* Measured once here rather than on every comparison. label_field_mask()
     * runs the list against every field of every record, so a strlen() inside
     * it measures a constant that cannot change a hundred thousand times a
     * second -- the reason WORKLOAD_KEY_LENS exists, and what the
     * Elasticsearch sink already does with label_field_lens. */
    size_t   label_field_lens[SINK_MAX_LABEL_FIELDS];
    uint32_t label_field_count;

    metric *m_writes;
    metric *m_retries;
    metric *m_bytes;
    /* parse.json.lift_nulls. A lifted "null" is a null the line stated
     * only when nulls are lifted at all; otherwise it is a string that
     * spells one, and rendering it as a null would invent it. */
    bool    lift_nulls;

    gcp_fit fit;
    /* How many bytes of body the message took in the entry encoded last:
     * what fit_entry() measures a cut by. */
    size_t  msg_enc;
    metric *m_cut;
} gcp_sink;

/* How much of a record's message its entry carries: all of it, unless the
 * entry is being made to fit. */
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

/* Config wins over the metadata server: an operator who says which cluster
 * this is knows something we cannot ask about, and on a plain Compute Engine
 * instance there is nothing to ask. */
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

/* Cloud Logging's k8s_container resource calls this "location", and it is the
 * cluster's location -- a region for a regional cluster, a zone for a zonal
 * one. The instance's zone is the fallback, which is right for a zonal cluster
 * and wrong-but-closest for a regional one. */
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

/* The severity enum was named after Cloud Logging's own vocabulary, so
 * log_severity_name() is already the right answer -- with two exceptions.
 * TRACE is not one of its levels, and DEBUG is the honest rounding. An unknown
 * severity is left out of the entry rather than sent as DEFAULT: that is what
 * the server assumes for an absent one, and a line that never said how
 * important it was should not be made to. */
static const char *gcp_severity(log_severity s)
{
    if (s == LOG_SEV_UNKNOWN)
        return nullptr;
    if (s == LOG_SEV_TRACE)
        return "DEBUG";
    return log_severity_name(s);
}

/* The same vocabulary as a number, which is what the enum is on the wire.
 * The values are not consecutive -- they are spaced a hundred apart so that
 * levels can be inserted between them -- so this is a table rather than an
 * offset. Zero means DEFAULT, which is what an absent field already means, so
 * an unknown severity is left out rather than sent. */
static int gcp_severity_value(log_severity s)
{
    switch (s) {
    /* TRACE is not one of Cloud Logging's levels and DEBUG is the honest
     * rounding, which is the same call gcp_severity() makes above. */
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

/* The resource as a JSON member, its comma in front: the head that is the
 * same for every file, then the three labels that are this one's. */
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

/* The inode and the birth time in an insertId are hex rather than decimal:
 * each is an identity rather than something to read, hex is four bits a
 * character instead of just over three, and the insertId has a budget. */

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
/* The key is always a literal, whose length the compiler knows; measured at
 * run time it is a strlen for every field of every access-log line. Whether
 * the field is there at all is asked here, at the call: most of an entry's
 * are not, and a call that returns at once still pays its whole prologue. */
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

    /* status is an int32 and goes bare; the two sizes are int64, which
     * proto3's JSON mapping writes as strings -- which is also how they
     * arrived. */
    if (slot[HTTPLOG_STATUS].v) {
        if ((any && buf_putc(b, ',') != 0) || buf_puts_lit(b, "\"status\":") != 0 ||
            buf_append(b, slot[HTTPLOG_STATUS].v, slot[HTTPLOG_STATUS].len) != 0)
            return -1;
        any = true;
    }
    if (put_hr_str(b, &any, "requestSize", &slot[HTTPLOG_REQ_SIZE]) != 0 ||
        put_hr_str(b, &any, "responseSize", &slot[HTTPLOG_RESP_SIZE]) != 0)
        return -1;

    /* A Duration, which the API spells in seconds with a fractional part. */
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

/* Whether a lifted value can travel as a JSON number rather than as a string,
 * so that `jsonPayload.duration > 1000` compares rather than matches text.
 * Everything arrives here as bytes -- the parsers lift text, because a log
 * line is text -- so this decides by shape, and decides narrowly:
 *
 *   - a leading zero keeps it a string. "007" is an identifier, and JSON has
 *     no way to write it as a number anyway.
 *   - more than fifteen integer digits keeps it a string. Cloud Logging holds
 *     a JSON number as a double, and past that a trace id would come back a
 *     different number than it went in as. Silently wrong beats loudly wrong
 *     nowhere, so it stays exact as text.
 *   - no exponent, no suffix, no leading plus: "1e5" and "31.2ms" are both
 *     text as far as this is concerned.
 *
 * The cost of being wrong in the permissive direction is a value that reads
 * differently than it was written, which is why every rule above errs toward
 * leaving it alone. */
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

/* A lifted value as JSON: a number or a boolean when it plainly is one, and
 * a string otherwise. Only payload values get this -- labels are a map of
 * strings by definition, and the message is always text. */
/* `null` belongs with `true` and `false` rather than with the strings.
 *
 * A JSON null is lifted as the four bytes "null", the same way a boolean is
 * lifted as "true" -- the field store keeps text and not types. Both are then
 * recognised back on the way out, and null was the one that was not, so a
 * field the source said was null arrived quoted: "accept_ranges":"null",
 * which is a string that happens to spell it. An Envoy access log is mostly
 * absent headers, so most of its fields were arriving that way.
 *
 * The same trade as the numbers above and made for the same reason: a string
 * whose text is exactly "null" becomes a null, which is what any other reader
 * of that line would also conclude. */
static int put_field_value(buf *b, const char *v, uint32_t n, bool lift_nulls)
{
    if ((n == 4 && memcmp(v, "true", 4) == 0) || (n == 5 && memcmp(v, "false", 5) == 0) ||
        (lift_nulls && log_field_is_null(v, n)) || numeric_value(v, n))
        return buf_append(b, v, n);
    return put_json_str(b, v, n);
}

/* Which of the record's fields the operator asked to have indexed. Returns a
 * mask of their indices, so the payload can leave them out the same way it
 * leaves out what httpRequest already carries. */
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
            /* Not one the file says already. The configuration has no name
             * as both a field of the pod's and a label field, but a record
             * read under one configuration is sent under the next, and its
             * file says what it said until it writes again: the pod's is
             * the label then, and the line's stays in the payload. */
            if (r->src->field_count && source_field(r->src, f.key, f.key_len))
                break;
            /* Only the first of a repeated key, which is the one Loki and
             * Elasticsearch keep. Marking every one writes the name twice
             * into a map: last wins where that is accepted at all, and the
             * protobuf JSON parser refuses it outright -- a 4xx this sink
             * reads as permanent, so one duplicated key loses the batch. */
            if (!field_mask_get(taken, k)) {
                field_mask_set(&taken, k);
                field_mask_set(&mask, idx);
            }
            break;
        }
    }
    return mask;
}

/* What the agent had to do to produce this entry, as label pairs.
 *
 * Only when it did any of it: these are rare, and every label on a Cloud
 * Logging entry is billed volume on every entry that carries one. The names
 * are the ones the Loki and Elasticsearch sinks use, so that "which of these
 * was truncated" is the same question wherever it is asked -- and joined_lines
 * is a count rather than a flag, because its presence already says the entry
 * was joined and the number is the part somebody wants.
 *
 * One list, read by both encoders below. Two copies of it would be two
 * products, which is the same reason httplog_slots and numeric_value are shared.
 */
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

/* The entry's labels: what is constant for the file, from the memo, what the
 * agent had to do to this record, and whatever the record contributes.
 * Nothing at all if there is none of it. */
/* ------------------------------------------- structured-logging members -- */

/* The members of a JSON line that Cloud Logging's own agents lift into the
 * entry itself, under the names Google documents for structured logging:
 *
 *      logging.googleapis.com/trace           trace
 *      logging.googleapis.com/spanId          spanId
 *      logging.googleapis.com/trace_sampled   traceSampled
 *      logging.googleapis.com/sourceLocation  sourceLocation {file, line, function}
 *      logging.googleapis.com/operation       operation {id, producer, first, last}
 *      logging.googleapis.com/labels          labels, beside the agent's own
 *
 * An application written for GKE's agent writes them and expects its entries
 * to open their trace and to be found by their labels. Left in the payload
 * they are strings under a long key, and nothing links to anything.
 *
 * A member that is not the shape its name promises -- a sourceLocation that
 * is not an object, a trace_sampled that is neither true nor false, a value
 * cut at max_field_bytes -- stays in the payload as the field it is. insertId
 * is not among them: the agent's own is what makes a replay a duplicate. */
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
        /* A lifted object is its text, whole: one that was cut ends in the
         * cut marker and not in its brace. */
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
        /* One byte settles it for nearly every field there is. */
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

/* The members of a lifted object named in `want`, each as the scanner read
 * it; one that is absent, null or itself nested is left with no text. False
 * when the text is not a well-formed object. What it hands back lives in the
 * sink's scratch arena until the next call. */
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

/* The trace as the API names one: projects/<project>/traces/<id>. An
 * application that knows only the id writes only the id, and an id on its
 * own opens no trace. */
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

/* `"key":` and the value as a JSON string, comma first when something came
 * before it in its object. */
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
        if (buf_puts_lit(b, ",\"sourceLocation\":{") != 0 || put_member(b, &any, "file", &m[0]) != 0 ||
            put_member(b, &any, "line", &m[1]) != 0 ||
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

/* The application's own labels, which go in the entry's map beside the
 * agent's. A map holds a key once, and the API refuses a request that
 * writes one twice -- the whole request, not the entry -- so a label of the
 * agent's is not the application's to restate: the workload's, a marker's
 * and a label_fields name each keep the value the agent gave them, and of two
 * of the application's own the first is the one kept. */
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

/* Writes them: JSON pairs into an object the caller has open, or complete
 * protobuf map entries.
 *
 * Two of them are the same label when they are written alike, not only when
 * their bytes are: a member given as a string that holds the object -- a
 * logger that encodes twice -- keeps the line's own bytes, and "k\xE9" and
 * "k\xE8" both go out as "k" and U+FFFD. The agent's own names, which they
 * are checked against first, are ASCII and are written as they are. */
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

/* Whether two names are one name once they are written. Both transports
 * put U+FFFD where a byte does not decode -- the JSON escaper and
 * put_text_pb -- so two keys that differ only in such bytes go out spelled
 * alike, and so does a key that says U+FFFD outright beside one that merely
 * decodes to it. */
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

/* A word at a time, the last word overlapping the one before it when the
 * length is not a multiple, and a name under eight bytes -- most of them --
 * as two overlapping halves: a byte looked at twice is still the same byte. */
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

/* Whether an earlier field of this record already went into the payload
 * under the name the one at `idx` would be written as.
 *
 * The lift keeps one field per name and compares the bytes as they were
 * read, where "caf\xE9" and "caf\xE8" are two names. Written, they are
 * both "caf" and U+FFFD -- and a payload is a Struct, whose fields are a
 * map: the API refuses a repeated key with 400, for the whole request and
 * not for the entry that carried it, so one line with two such keys costs
 * every entry in its batch. The first one wins, as it does at the lift.
 *
 * Only a name with a byte past ASCII can meet another this way: everything
 * below 0x80 is written as it is or escaped one-to-one. So the ordinary
 * record pays one scan of each key and nothing else. */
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

/* A record with fields lifted out of a JSON payload becomes a jsonPayload, so
 * that Cloud Logging indexes them and the log viewer shows them as fields
 * rather than as one long string. Everything else is a textPayload.
 *
 * `consumed` names the fields httpRequest already carries. They are left out
 * rather than repeated: the raw line is still the message, so nothing is
 * lost, and an access log entry is not paid for twice on a billed API. */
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
        /* The message was lifted into r->msg already; a field of the same name
         * would silently replace it, since a later key wins in JSON. */
        if (f.key_len == 7 && memcmp(f.key, "message", 7) == 0)
            continue;
        /* Asked here whether the name is plain ASCII, which settles it for
         * nearly every field there is, so that only a name that could
         * collide costs a call. */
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

/* Stable across restarts, unique within a node: the same record replayed from
 * the same checkpoint produces the same identifier, which is exactly what
 * Cloud Logging deduplicates on. */
/* The API caps insertId at 128 characters. The four numbers need at most 60
 * between them -- the two identity numbers and the stamp in hex, the offset in
 * decimal -- so the node name is what gets trimmed, and it only has to
 * separate nodes, which the first 48 characters of a Kubernetes node name do.
 *
 * The file's creation time is one of them because the inode number is not an
 * identity on its own: the filesystem hands a freed number to the next file
 * at the same path, and two records at the same offset of two such files
 * would otherwise carry the same identifier -- which is Cloud Logging being
 * asked to treat the second as a duplicate of the first and drop it. It is
 * the same discriminator the position file uses, and 0 where the filesystem
 * does not report one, which is the behaviour without it.
 *
 * Shared by both encoders on purpose: the identifier is what Cloud Logging
 * deduplicates on, so the same record must produce the same one whichever
 * transport carried it. A batch replayed after a transport change would
 * otherwise arrive twice. */
static size_t build_insert_id(gcp_sink *gs, char *id, size_t cap, const record *r)
{
    (void)cap; /* 128, and the bound above is what keeps it true */

    /* The facts pointer is part of the key for the same reason it is part of
     * the entry memo's: the node name arrives from the metadata server after
     * the sink already exists, and an id built before it must not outlive it. */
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

    /* Then which record: the runtime's time on its first line, and where it
     * ends -- see the _id in sink_es.c. */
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

/* Defined below, and used by the protobuf encoders here: the memo it fills is
 * the one thing both spellings share, so one of the two has to be forward
 * declared and this is the smaller half. */
static bool entry_prefix(gcp_sink *gs, buf *b, const record *r);

/* ------------------------------------------------------ encoding: proto -- */

/* Everything below is the twin of the JSON above, entry field for entry field.
 * The two are kept side by side rather than one being generated from the other
 * because they are genuinely different shapes -- an int64 is a string in one
 * and a varint in the other, a Duration is "1.500s" here and {seconds, nanos}
 * there -- and a layer that hid that would be hiding the only thing that
 * differs. What is *not* duplicated is every decision about what to send:
 * httplog_slots, label_field_mask, numeric_value and the insertId are called from
 * both. */

/* A proto3 `string` has to be valid UTF-8, and Cloud Logging enforces it at
 * the parse stage: a request carrying one undecodable byte comes back
 * INVALID_ARGUMENT with "Invalid request message" and no details at all, so
 * partial_success cannot save the rest and the whole batch is refused. One
 * container writing a Latin-1 byte would take out every batch it landed in.
 * Verified against the API -- the same request differing only in that byte
 * gets grpc-status 0.
 *
 * So an undecodable byte becomes U+FFFD, which is exactly what the JSON path
 * has always done (buf_append_json_escaped): both transports send the same
 * text, and a log line stays shippable whatever bytes are in it.
 *
 * The cost is a scan for a byte above 0x7f and nothing more. Only a line that
 * has one validates its sequences, and only a line that is genuinely malformed
 * is rewritten -- which is the same shape, and the same reasoning, as the
 * escaper's run-finding loop. */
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

/* One map<string,string> entry: protobuf spells a map as a repeated message of
 * key and value, so the field number is repeated per pair rather than opening
 * an object the way JSON does. Which is also why the label memo below is a
 * plain run of bytes that can be appended anywhere. */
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

/* A Timestamp or a Duration -- the same two fields, and the reason the
 * timestamp no longer costs an RFC 3339 rendering per record. */
static int encode_time_pb(buf *b, uint32_t field, uint64_t seconds, uint32_t nanos)
{
    size_t m;
    if (pb_begin(b, field, &m) != 0)
        return -1;
    if (pb_int64(b, PB_TIME_SECONDS, (int64_t)seconds) != 0)
        return -1;
    /* Zero nanos is the default and proto3 leaves defaults out; writing it
     * anyway would be legal and would cost two bytes on every whole second. */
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
    /* All six labels, always, and empty when unknown: k8s_container has
     * exactly this label set, and a resource missing one of them is a
     * different resource as far as the log viewer's grouping is concerned.
     * The type and the first three are the head; the last three the file's. */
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

    /* The three that stop being text. Over REST these are a bare int and two
     * strings, because that is what proto3's JSON mapping does with an int64;
     * here they are what they always were. */
    if (slot[HTTPLOG_STATUS].v && pb_int32(b, PB_HTTPLOG_STATUS, (int32_t)httplog_number(&slot[HTTPLOG_STATUS])) != 0)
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

/* A google.protobuf.Value, which is a oneof: exactly one of the six fields is
 * set, and it is set even when it holds the type's default -- a oneof member
 * is written whenever it is the one selected, which is how `false` and `0`
 * survive a round trip that would otherwise drop them. */
static int encode_value_pb(buf *b, uint32_t field, const char *v, uint32_t n, bool lift_nulls)
{
    size_t m;
    if (pb_begin(b, field, &m) != 0)
        return -1;

    if (lift_nulls && log_field_is_null(v, n)) {
        /* Same reasoning as the JSON path: null is a value the source stated,
         * not a string spelling it. */
        if (pb_uint64(b, PB_VALUE_NULL, 0) != 0)
            return -1;
    } else if (n == 4 && memcmp(v, "true", 4) == 0) {
        if (pb_uint64(b, PB_VALUE_BOOL, 1) != 0)
            return -1;
    } else if (n == 5 && memcmp(v, "false", 5) == 0) {
        if (pb_uint64(b, PB_VALUE_BOOL, 0) != 0)
            return -1;
    } else if (numeric_value(v, n)) {
        /* numeric_value caps the text well below this, and the cap is what
         * makes the copy safe rather than a bound nobody enforces. */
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

/* One entry of Struct's map<string, Value>. */
/* One entry whose value is text whatever it spells: the message. A message
 * reading "200" or "null" is those characters, and the REST encoder writes
 * it so; a value that went through encode_value_pb would arrive typed on
 * one transport and not the other. */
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
    /* The memo is already a run of complete map entries, so it goes in
     * verbatim -- no braces to own, which is the one place protobuf is simpler
     * than the JSON it replaces. */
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

    /* An entry's payload and the entry itself are the two children that are
     * reliably past 127 bytes; everything smaller keeps the one-byte form. */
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
        /* Same reason as the JSON path: a map with the key twice is a map
         * whose value depends on which one the server keeps. */
        if (f.key_len == 7 && memcmp(f.key, "message", 7) == 0)
            continue;
        /* Asked here whether the name is plain ASCII, which settles it for
         * nearly every field there is, so that only a name that could
         * collide costs a call. */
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
    /* Digits and a node name, so this is ASCII in every case anybody has seen
     * -- but the node name comes from the environment, and the whole batch is
     * what an invalid byte costs. The scan is over a hundred bytes. */
    return put_text_pb(b, PB_ENTRY_INSERT_ID, id, (uint32_t)n);
}

static int encode_entry_pb(gcp_sink *gs, buf *b, const record *r)
{
    size_t m;
    if (pb_begin_big(b, PB_WRITE_ENTRIES, &m) != 0)
        return -1;

    /* The log name and the resource, from the same per-file memo the JSON
     * path uses -- holding protobuf rather than JSON, rebuilt on the same
     * key, and left out on the same terms. */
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

/* Renders name_head and res_head for the facts the metadata server has given
 * now, unless they are already for those. */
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
        /* The name's bytes, to go inside whichever field asks for them; and
         * the resource's type and first three labels, complete fields that
         * the last three are appended to. */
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
        /* Both as JSON members cut off where the file's part begins, each
         * with its comma in front. The project is escaped as any value is;
         * the words around it have nothing in them to escape. */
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

/* One log per stream, which is what makes "show me stderr" a query rather
 * than a filter. The id is a bare word, so nothing in it needs escaping.
 * Written as a JSON member with its comma in front, or as protobuf field
 * `field`. */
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

/* The part of an entry that is the same for every line of one file and
 * stream -- its log and its resource -- built once per file and copied
 * thereafter, less whatever the request has already said for this entry.
 *
 * Each of the two is complete in itself: a JSON member with its comma in
 * front, or a protobuf field. So either can be left out without the other
 * noticing, and the entry's remaining members follow with commas of their
 * own. The workload labels are rendered on the same key, into lbl_memo. */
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

        /* The workload, as entry labels. Not part of the monitored resource:
         * k8s_container has a fixed label set and none of these are in it, so
         * they go where user-defined facts go and stay queryable as
         * labels.app, labels.instance and labels.component.
         *
         * The node is not among them. It is the same for every entry this
         * agent writes, so the request carries it once and the API adds it to
         * each of them.
         *
         * Pairs only: whoever writes the object owns the braces, because a
         * record's own label_fields go inside the same one. */
        /* And the pod's own fields (enrich.fields), which are the same kind
         * of fact: labels.version beside labels.app. */
        const char *fname, *fval;
        size_t      nlen, vlen;
        gs->lbl_memo.len = 0;
        if (is_grpc(gs)) {
            /* Complete map entries, which concatenate: protobuf has no object
             * to open, so the "whoever writes the object owns the braces" rule
             * above simply does not arise here. */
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

    /* The log unless the request names this entry's, the resource unless the
     * request's is this entry's file. What is left out is still counted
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

    /* The timestamp leads because every entry has one: what follows may or
     * may not be there, and each member brings its own comma.
     *
     * Appended rather than escaped: this is digits, dashes, colons, a dot and
     * a Z, and running an escaper over thirty bytes that provably contain
     * nothing to escape is thirty comparisons for a known answer. */
    if (buf_puts_lit(b, "{\"timestamp\":\"") != 0 || buf_append(b, ts, ts_len) != 0 ||
        buf_puts_lit(b, "\"") != 0)
        return -1;
    /* The log name and the resource, from the per-file memo -- whichever of
     * them the request has not said for this entry. */
    if (!entry_prefix(gs, b, r))
        return -1;
    if (buf_puts_lit(b, ",") != 0 || encode_insert_id(gs, b, r) != 0)
        return -1;

    /* A level's name is a word of ours in capitals, with nothing in it to
     * escape, so it goes between its quotes as it is. */
    const char *sev = gcp_severity(r->severity);
    if (sev && (buf_puts_lit(b, ",\"severity\":\"") != 0 || buf_puts(b, sev) != 0 ||
                buf_puts_lit(b, "\"") != 0))
        return -1;

    /* An access log says what it is: give Cloud Logging the request rather
     * than a bag of strings that happen to describe one. */
    httplog_val   slot[HTTPLOG_COUNT] = { { 0 } };
    field_mask consumed = httplog_slots(r, slot);
    if (field_mask_any(consumed) && (buf_puts_lit(b, ",") != 0 || encode_http_request(b, slot) != 0))
        return -1;

    /* A field named in label_fields is indexed rather than merely present.
     * It may also be part of the request above -- asking for response_code
     * as a label and having it as httpRequest.status are both true, and
     * neither is the other's answer. */
    /* And what an application written for Cloud Logging's own agent says
     * about itself: its trace, where in its source the line was written, the
     * labels it wants to be found by. */
    gcp_special sp = { 0 };
    special_fields(gs, r, &sp);
    if (field_mask_any(sp.consumed) && encode_special(gs, b, &sp) != 0)
        return -1;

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


/* A file in pick_lead()'s table: one of its records, to know it by, and how
 * many of the batch are its. */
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
        /* Strictly more, so that of two files with as many the one counted
         * first leads: the same batch always encodes to the same bytes. */
        if (!*best || s->count > (*best)->count)
            *best = s;
        return;
    }
    /* No slot near its place: a batch drawn from more files than the table
     * was sized for. This one goes uncounted, which can cost the request a
     * better choice of lead and nothing else -- any file's resource is a
     * correct thing for the request to say. */
}

/* Which file most of the held records came from, and which stream most of
 * them were written to. Returns one record of that file, or nullptr for an
 * empty batch.
 *
 * Records arrive in runs -- the tailer reads one file for a while and then
 * the next -- so this is a comparison per record and a table lookup per run. */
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

/* What the request says once.
 *
 * entries.write takes a log name, a resource and labels beside its entries,
 * and gives each to every entry that does not carry its own: the log name
 * and the resource whole, the labels key by key, an entry's own value for a
 * key standing. It is how Google's own clients send a batch, and the entry
 * that is stored is the same entry either way.
 *
 * On a node, most of what an entry says is what its neighbours say too. The
 * node label is the same on every entry, the log is one of two, and the
 * resource -- two hundred bytes of project, cluster, namespace, pod and
 * container -- is the same for every line of a file. A batch is mostly one
 * or two busy containers, so the request names the busiest file's resource
 * and the commoner stream's log, and only the entries that differ say so. */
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

/* An encode gave up partway through the batch.
 *
 * By this point the array is in three states at once: `[0, written)` holds the
 * survivors already compacted down, entries dropped for being oversized have
 * been released and left behind, and `[from, rec_count)` has not been looked
 * at. Compaction means the same record can sit in two slots at once, so
 * handing the caller the original count would release some of them twice and
 * the released ones a second time.
 *
 * Gather what is still live, exactly once each, and say how many there are.
 * The caller's batch_release then lets go of precisely those. */
static bool encode_gave_up(gcp_sink *gs, uint32_t written, uint32_t from)
{
    for (uint32_t j = from; j < gs->rec_count; j++)
        gs->recs[written++] = gs->recs[j];
    gs->rec_count = written;
    gs->enc_count = 0;
    return false;
}

/* One entry onto the body, with the comma JSON wants before every entry but
 * the first. */
static int encode_one(gcp_sink *gs, const record *r, bool first)
{
    gs->entry_cuts = 0;
    if (is_grpc(gs))
        return encode_entry_pb(gs, &gs->body, r);
    if (!first && buf_puts_lit(&gs->body, ",") != 0)
        return -1;
    return encode_entry(gs, &gs->body, r);
}

/* The largest lifted field still being sent is left out. How long it was, or
 * nothing when there is none. */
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

/* An entry that is over the API's limit as it stands is made to fit, and
 * marked as cut the way a line over input.max_line_bytes is. A line at
 * input.max_line_bytes is the ordinary case: the limit a line is read to and
 * the limit an entry may be are the same figure, so every such line is over
 * by its envelope, and a container that writes one is a container whose
 * longest lines are exactly the ones that never arrive.
 *
 * What gives way is whatever loses least. The message, when it took more
 * bytes than the entry is over by: it keeps the share of itself those bytes
 * leave, measured in what it encoded to and not in what it is, since a
 * control byte is six characters of JSON. Otherwise lifted fields, the
 * largest first and each one whole -- a value cut in the middle is a number
 * or an object that no longer is one -- until they hold what the entry is
 * over by, and the message for whatever they do not. Each round encodes the
 * entry again and measures it, so an estimate that fell short -- the escapes
 * were all at the front, the field was said in the request and not in the
 * payload -- is corrected by the next.
 *
 * 1 when it fits now, 0 when nothing made it fit -- what is left is an
 * entry whose labels or request are too large on their own -- and -1 when
 * there was no memory to encode it with. */
static int fit_entry(gcp_sink *gs, const record *r, size_t before, bool first, size_t *entry_len)
{
    enum { ROUNDS = 8 };
    /* The mark that says it was cut, which the entry as it stood did not
     * carry, and the rounding of the share. */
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
    /* partialSuccess first in both spellings, for the same reason: one entry
     * the server dislikes must not fail the whole request, since a retryable
     * failure is retried forever. Protobuf does not care about field order,
     * and putting it here keeps the two encoders readable side by side. */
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

        /* Room is judged on the *encoded* body: raw bytes say little about
         * escaped size, where one control byte becomes six. Whatever does
         * not fit this request is not dropped -- it stays held and leads
         * the next batch. The room is GCP_SOFT_CEILING, or less while
         * something on the way refuses requests that large. */
        if (written && (gs->body.len >= gs->ceiling.bytes ||
                        (gs->enc_limit && written >= gs->enc_limit))) {
            carry_from = i;
            break;
        }

        if (encode_one(gs, gs->recs[i], written == 0) != 0)
            return encode_gave_up(gs, written, i);

        /* An entry the server would reject on size is made to fit, and one
         * that cannot be is dropped here, where we can say which one it
         * was. Sending it would cost the whole batch a round trip to learn
         * the same thing. Its size is what it wrote plus what it left for
         * the request to say. */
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
            /* Released here rather than left in the batch. Leaving it counted
             * it a second time -- as sent -- when the response came back 2xx,
             * and held its in-flight slot for ever, so the checkpoint could
             * never pass bytes we had deliberately decided to discard. */
            record_release(gs->recs[i]);
            continue;
        }
        gs->fcut[written] = gs->entry_cuts < UINT8_MAX ? (uint8_t)gs->entry_cuts : UINT8_MAX;
        /* Compact in place: the encoded survivors sit at the front, and
         * enc_count is what a response settles. */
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

/* Settles the records a response covered -- the encoded prefix -- releasing
 * them and moving the carried tail up front to lead the next batch. */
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
    /* Room for the recent requests, and the rest returned: a smaller
     * request in between does not take the room the next one needs, and one
     * large batch -- a backlog drained after an outage -- does not pin its
     * capacity for the life of the process, as the other sinks' bodies do
     * not (see buf_recent). */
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
    /* While the request is out, keep waking up: the transport's tick is what
     * enforces the deadline against a server that says nothing at all. */
    arm_timer(gs, 1000);

    /* Over either transport. Sent cut short a token is refused as a wrong
     * one, a fresh one is fetched and cut the same way, and the log advises
     * checking a credential that is right. The gRPC transport builds its
     * header in a buffer as large, and refuses a token it would cut. */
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

/* `why` is what the attempt came back with, on the line an operator reads:
 * without it an outage is a rising retry counter and nothing else. The
 * cadence is the other sinks' -- the first attempt and every tenth -- so a
 * long outage is a line every few minutes, not a line a second. */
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

/* Cloud Logging's errors are JSON and its message says what it objected to.
 * Turning that into a sentence about what to change is worth the lines: the
 * difference between "this service account cannot write logs" and "this
 * project does not exist" is otherwise a careful read of a 400. */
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

/* How many entries Cloud Logging refused out of a write it otherwise
 * accepted. With partialSuccess the API answers 200 and lists what it would
 * not take under error.details[].logEntryErrors, keyed by each entry's index
 * in the request -- so the number of members is the number refused. */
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

/* Whether a status is the last word on a request: the same bytes would get
 * the same answer. Not the ones that are about the moment (408, 429), about
 * the credential (401, 403), or about a call cut short or collided with on
 * its way (499, 409 -- the HTTP faces of CANCELLED and ABORTED), none of
 * which says anything about the entries. */
static bool status_is_final(int status)
{
    return status >= 400 && status < 500 && status != 401 && status != 403 && status != 408 &&
           status != 409 && status != 429 && status != 499;
}

/* Too large is about the request and not about any entry in it, as long as
 * there is more than one. The API takes ten megabytes and no request comes
 * near that (see GCP_SOFT_CEILING), so it is something on the way -- a
 * proxy, an egress gateway -- that takes less than this sink sends. The
 * entries go again at once, in requests of half the entries and half the
 * bytes, and the bytes are remembered: see sink_ceiling. An entry refused on
 * its own is too large itself, and is dropped; it says nothing about how
 * large a request the way takes. Every refusal shortens the request or ends
 * it, so even a proxy that refuses everything costs a refused request an
 * entry and never a batch sent for ever. */
static void too_large(gcp_sink *gs, uint64_t now, const char *why)
{
    if (gs->enc_count < 2) {
        /* Said like a refusal, at most once a minute: behind a proxy that
         * refuses everything this is every entry. */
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

    /* A 2xx not read in full took the request: under partialSuccess a
     * refusal comes back with the status of an entry it refused, never a 2xx
     * (see below), and sent again what was taken would be written twice. */
    bool taken_unread = !r->ok && r->unread && r->status >= 200 && r->status < 300;
    if (taken_unread) {
        char said[384];
        log_warn("sink %s: Cloud Logging took %u entr(ies) with %s; all are counted as written",
                 gs->base.name, gs->enc_count, http_response_reason(r, said, sizeof(said)));
        metric_add(gs->base.m.unverified, gs->enc_count);
    }

    if ((r->ok || taken_unread) && r->status >= 200 && r->status < 300) {
        /* With partialSuccess the server answers 200 and describes what it
         * refused. Those entries are gone -- they would be refused again -- so
         * the only useful thing is to say so, and to say it in the place that
         * is watched. Counting them as sent makes the sink's own metrics claim
         * a delivery that did not happen, and "dropped" is the number an
         * operator looks at to decide whether anything was lost. */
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
     * status of one entry it would not take, listing the rest under
     * error.details[].logEntryErrors. That is a delivery of everything not
     * listed, and is counted as one, whichever status the one entry had --
     * sent again, the batch would be written again and answered again.
     * Only a body naming no entry, or every entry, is the batch refused. */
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

    /* Read off the status, whether or not the body that came with it could
     * be read. */
    if ((r->ok || r->unread) && r->status == 413) {
        too_large(gs, now, why);
        return;
    }

    /* 401 and 403 are not permanent the way a malformed request is: a token
     * expires, and Workload Identity bindings are edited while the agent runs.
     * They go back in the queue behind a fresh token -- which has to be asked
     * for. Cloud Logging has just told us this token is not accepted, and it
     * is cached until its own expiry, so without this every retry re-sends the
     * rejected one and the sink fails for the rest of the token's lifetime. */
    if (r->ok && (r->status == 401 || r->status == 403)) {
        /* Once per batch, at a level an operator sees: the hint names the
         * missing role, and a retry loop that only ever says so at debug
         * looks like a hang. */
        if (gs->attempt == 0)
            log_warn("sink %s: Cloud Logging refused the credential with HTTP %d%s; fetching "
                     "a fresh token and retrying",
                     gs->base.name, r->status, rejection_hint(gs, r));
        gcemeta_invalidate_token(gs->meta, gs->token_serial);
    }

    bool permanent = r->ok && status_is_final(r->status);
    /* A refusal not read in full is still a refusal. What it lost is which
     * entries were refused -- of one too long to read, the list of them is
     * what made it that long, so it named nearly all -- and sent again the
     * batch would be refused again. It is settled as refused. */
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

    /* A 3xx lands here too: it is about the url and not the batch, and the
     * reason names where the server pointed. */
    schedule_retry(gs, now, r->retry_after_ms, why);
}

/* ----------------------------------------------------------------- tick -- */

/* The next wake-up is the earliest of everything that wants one. Collecting it
 * in one place matters because the token has to be refreshed even when this
 * sink is completely idle: a node whose containers go quiet for an hour would
 * otherwise wake up with expired credentials and no reason to have noticed. */
static void want_wake(uint64_t *wake, uint64_t delay_ms)
{
    if (delay_ms < *wake)
        *wake = delay_ms;
}

/* ------------------------------------------------------- gRPC responses -- */

/* The type this sink knows how to read out of a Status. Matched on the last
 * component: the "type.googleapis.com/" prefix is a convention, not part of
 * the identity, and a server is free to use another host. */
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

/* How many entries the server refused, out of a google.rpc.Status.
 *
 * The same answer the JSON path gets, from the same information: a count, not
 * a list. The indices are in there -- log_entry_errors is keyed by them -- but
 * the sink has no use for which ones, because a refused entry is refused for
 * good and there is nothing to do with its identity except say the number. */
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

/* The same advice as rejection_hint, against codes rather than HTTP statuses.
 * The codes are coarser -- PERMISSION_DENIED covers what 403 and 404 said
 * separately -- so the message says less and says it honestly. */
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

    /* partialSuccess over gRPC is not a success: the call comes back
     * INVALID_ARGUMENT with the entries it refused named in the details, and
     * everything else in the batch was written. Without the details this is
     * indistinguishable from a batch that was rejected whole -- so a refusal
     * we can count is a partial success, and one we cannot is a drop.
     *
     * INVALID_ARGUMENT is the usual one and not the only one: the status is
     * that of one refused entry. Under any other, a list that names fewer
     * entries than were sent is still a write of the rest; one that names
     * them all is left to what the status itself means. */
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

    /* A proxy's 413 reads as UNKNOWN, which would be sent again for as long
     * as the agent ran, and a server's own limit as RESOURCE_EXHAUSTED, a
     * quota's code: see too_large(). */
    if (grpc_response_too_large(r)) {
        char said[384];
        too_large(gs, now, grpc_response_reason(r, said, sizeof(said)));
        return;
    }

    /* Same reasoning as the REST path: the token is cached until its own
     * expiry, so without this every retry re-sends the one just refused. */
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

/* A batch that only a token can send: logged once, and from here what the
 * sink waits for (gcp_waits). */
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
        /* Keep waking while the request is out: the transport's tick enforces
         * the deadline even against a server that says nothing at all. */
        arm_timer(gs, 1000);
        return false;
    }

    const char *token = gcemeta_token(gs->meta);

    if (gs->state == GCP_BACKOFF) {
        if (now_ms < gs->next_try_ms) {
            want_wake(&wake, gs->next_try_ms - now_ms);
        } else if (!token) {
            /* The backoff is over and only a token can send the batch: it
             * waits for the token now, not for the failure before. */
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
        /* Nothing left to take: the flush that was asked for has happened.
         * Clearing this in batch_release meant a shutdown needing more than one
         * batch sat out a full batch_timeout waiting for the second, having
         * already been told not to wait. The Loki sink carries the same rule --
         * the two sinks must not disagree about what this flag means. */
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

    /* Everything below needs credentials. Holding the batch rather than
     * dropping it is what turns "the metadata server is down" into
     * backpressure instead of data loss. */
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
        /* Only the encoded entries were in this body; the carry it held back
         * leads the next batch rather than being dropped with a request it
         * was never part of. */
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

/* A batch held for want of an access token is one the destination is not
 * taking, as much as one it has refused. */
static bool gcp_retrying(const sink *s)
{
    const gcp_sink *gs = (const gcp_sink *)s;
    return gs->rec_count > 0 && (gs->attempt > 0 || gs->waiting_for_token);
}

/* The token before a failure: a batch that failed and now has no token to
 * go again with is waiting for the token. */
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

/* One of several: the first one's metadata client, which has the project's
 * facts and a token already. With one of its own a lane opened under load
 * would hold its first batch for six requests to the metadata server, say
 * so at warn, and be counted as retrying -- which stops every lane -- each
 * time one is opened. And what the first has learned of the ceiling: a lane
 * that started from the top would be refused to learn it again. */
static void gcp_adopt(sink *s, sink *first)
{
    gcp_sink *gs = (gcp_sink *)s;
    if (gs->own_meta)
        gcemeta_free(gs->meta);
    gs->meta     = ((gcp_sink *)first)->meta;
    gs->own_meta = false;
    gs->ceiling  = ((gcp_sink *)first)->ceiling;
}

/* The batch is in the order its records left the queue: its first is the
 * oldest. */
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

    /* The endpoint is fixed in practice; `url` exists so the sink can be
     * pointed at a stub, which is the only way to test any of this without a
     * Google project. */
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
    /* Both limits are clamped the same shape, testing the input rather than
     * comparing the result back against it: the ternary form told cppcheck
     * that the comparison below it was always true, and an analyzer that has
     * to be argued with is one nobody reads. */
    gs->batch_entries    = sc->batch_entries;
    if (gs->batch_entries > GCP_MAX_ENTRIES) {
        gs->batch_entries = GCP_MAX_ENTRIES;
        log_info("sink %s: batch_entries lowered to the Cloud Logging limit of %u",
                 sc->name, (unsigned)GCP_MAX_ENTRIES);
    }
    /* Clamped, as this file's header has always said both limits were. The
     * API refuses a request over GCP_MAX_REQUEST, so a batch_bytes above it
     * describes a batch that can only ever fail; half leaves room for the JSON
     * framing around the entries. */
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
            /* No ca_file means the anchors compiled into the binary: there is
             * no /etc/ssl in a FROM scratch image to fall back on. */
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
