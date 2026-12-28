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

#define GCP_GRPC_METHOD "/google.logging.v2.LoggingServiceV2/WriteLogEntries"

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

static constexpr int PB_TIME_SECONDS = 1;
static constexpr int PB_TIME_NANOS   = 2;

static constexpr int PB_MAP_KEY   = 1;
static constexpr int PB_MAP_VALUE = 2;

static constexpr int PB_STRUCT_FIELDS = 1;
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

static constexpr int GCP_MAX_ENTRIES      = CLOUD_LOGGING_MAX_ENTRIES;
static constexpr unsigned GCP_MAX_REQUEST = CLOUD_LOGGING_MAX_REQUEST;

static constexpr unsigned GCP_MAX_ENTRY = 256u * 1024;

static constexpr unsigned GCP_MAX_RESPONSE = 1024u * 1024;

static constexpr unsigned GCP_SOFT_CEILING = GCP_MAX_REQUEST - GCP_MAX_ENTRY - 64u * 1024;
static_assert(GCP_MAX_REQUEST > GCP_MAX_ENTRY + 64u * 1024,
              "GCP_SOFT_CEILING would wrap: the request cap must exceed the "
              "entry cap plus its margin");

static constexpr int GCP_TOKEN_WAIT_MS = 250;

static constexpr size_t INSERT_ID_NODE_MAX   = 48;
static constexpr size_t INSERT_ID_PREFIX_MAX = INSERT_ID_NODE_MAX + 3 + 2 * 16;
static constexpr size_t INSERT_ID_MAX        = INSERT_ID_PREFIX_MAX + RECORD_ID_SUFFIX_MAX;

#define GCP_NODE_LABEL "compute.googleapis.com/resource_name"

static constexpr unsigned LEAD_SLOTS  = 128;
static constexpr unsigned LEAD_PROBES = 8;

typedef enum {
    GCP_TRANSPORT_REST = 0,
    GCP_TRANSPORT_GRPC,
} gcp_transport;

typedef struct {
    bool       cut;
    size_t     msg_len;
    field_mask left_out;
    unsigned   fields_out;
} gcp_fit;

typedef struct {
    netsink ns;
    gcp_transport transport;
    gcemeta     *meta;
    bool         own_meta;

    char path[256];
    char node[256];

    char *cfg_project;
    char *cfg_cluster;
    char *cfg_location;

    uint32_t enc_count;
    uint32_t entry_cuts;
    uint8_t *fcut;
    sink_ceiling ceiling;
    uint32_t     enc_limit;

    buf        body;
    buf_recent sent;
    char       auth[2304];

    bool     waiting_for_token;
    uint64_t token_serial;

    buf              id_memo;
    size_t           id_name_len;
    buf              name_head;
    buf              res_head;
    const gce_facts *head_facts;
    bool             head_ready;
    buf              lbl_memo;
    arena            scratch;

    const source    *lead_src;
    bool             lead_stderr;
    size_t           said_once_labels;
    size_t           unsaid;
    char             iid_prefix[INSERT_ID_PREFIX_MAX];
    size_t           iid_prefix_len;
    const source    *iid_src;
    ino_t            iid_ino;
    uint64_t         iid_birth;
    const gce_facts *iid_facts;

    sink_memo        id;
    const gce_facts *id_facts;

    char    *label_fields[SINK_MAX_LABEL_FIELDS];
    size_t   label_field_lens[SINK_MAX_LABEL_FIELDS];
    uint32_t label_field_count;

    metric *m_writes;
    metric *m_bytes;
    bool    lift_nulls;

    gcp_fit fit;
    size_t  msg_enc;
    metric *m_cut;
} gcp_sink;

static bool is_grpc(const gcp_sink *gs)
{
    return gs->transport == GCP_TRANSPORT_GRPC;
}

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

static const char *gcp_severity(log_severity s)
{
    if (s == LOG_SEV_UNKNOWN)
        return nullptr;
    if (s == LOG_SEV_TRACE)
        return "DEBUG";
    return log_severity_name(s);
}

static int gcp_severity_value(log_severity s)
{
    switch (s) {
    case LOG_SEV_TRACE:
    case LOG_SEV_DEBUG:  return 100;
    case LOG_SEV_INFO:   return 200;
    case LOG_SEV_NOTICE: return 300;
    case LOG_SEV_WARN:   return 400;
    case LOG_SEV_ERROR:  return 500;
    case LOG_SEV_FATAL:  return 600;
    case LOG_SEV_UNKNOWN:
    default:             return 0;
    }
}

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

static int encode_resource(gcp_sink *gs, buf *b, const record *r)
{
    const pod_identity *id = &r->src->pod;

    if (!heads_ready(gs) || buf_append(b, gs->res_head.p, gs->res_head.len) != 0)
        return -1;
    if (buf_puts_lit(b, ",") != 0 ||
        put_kv(b, "namespace_name", sink_or_empty(id->namespace_)) != 0)
        return -1;
    if (buf_puts_lit(b, ",") != 0 || put_kv(b, "pod_name", sink_or_empty(id->pod)) != 0)
        return -1;
    if (buf_puts_lit(b, ",") != 0 ||
        put_kv(b, "container_name", sink_or_empty(id->container)) != 0)
        return -1;
    return buf_puts_lit(b, "}}");
}

static int put_member_n(buf *b, bool *any, const char *key, size_t key_len, const char *val,
                        size_t len)
{
    if (!val)
        return 0;
    if ((*any && buf_putc(b, ',') != 0) || buf_putc(b, '"') != 0 ||
        buf_append(b, key, key_len) != 0 || buf_puts_lit(b, "\":") != 0)
        return -1;
    *any = true;
    return put_json_str(b, val, len);
}
#define put_hr_str(b, any, key, val)                                                      \
    ((val)->v ? put_member_n((b), (any), "" key, sizeof(key) - 1, (val)->v, (val)->len) : 0)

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

    if (slot[HTTPLOG_STATUS].v) {
        if ((any && buf_putc(b, ',') != 0) || buf_puts_lit(b, "\"status\":") != 0 ||
            buf_append(b, slot[HTTPLOG_STATUS].v, slot[HTTPLOG_STATUS].len) != 0)
            return -1;
        any = true;
    }
    if (put_hr_str(b, &any, "requestSize", &slot[HTTPLOG_REQ_SIZE]) != 0 ||
        put_hr_str(b, &any, "responseSize", &slot[HTTPLOG_RESP_SIZE]) != 0)
        return -1;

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

static int put_field_value(buf *b, const char *v, uint32_t n, bool lift_nulls)
{
    if ((n == 4 && memcmp(v, "true", 4) == 0) || (n == 5 && memcmp(v, "false", 5) == 0) ||
        (lift_nulls && log_field_is_null(v, n)) || numeric_value(v, n))
        return buf_append(b, v, n);
    return put_json_str(b, v, n);
}

static field_mask label_field_mask(const gcp_sink *gs, const record *r)
{
    record_field_iter it;
    log_field         f;
    field_mask        mask = { { 0 } };
    unsigned          idx  = 0;

    if (gs->label_field_count == 0)
        return mask;

    field_mask taken = { 0 };
    for (record_fields_begin(r, &it); record_field_next(&it, &f); idx++) {
        if (idx >= PARSE_MAX_FIELDS)
            break;
        if (f.val_len == 0 || (gs->lift_nulls && log_field_is_null(f.val, f.val_len)))
            continue;
        if (f.key_len == 0)
            continue;
        for (uint32_t k = 0; k < gs->label_field_count; k++) {
            size_t n = gs->label_field_lens[k];
            if (f.key_len != n || memcmp(f.key, gs->label_fields[k], n) != 0)
                continue;
            if (r->src->field_count && source_field(r->src, f.key, f.key_len))
                break;
            if (!field_mask_get(taken, k)) {
                field_mask_set(&taken, k);
                field_mask_set(&mask, idx);
            }
            break;
        }
    }
    return mask;
}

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
        snprintf(out[n].val, sizeof(out[n].val), "%u", record_origin_of(r).line_count);
        n++;
    }
    return n;
}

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

static bool special_shape(gcp_sink *gs, gcp_special_kind k, const char *v, uint32_t n)
{
    if (n == 0 || (gs->lift_nulls && log_field_is_null(v, n)))
        return false;
    switch (k) {
    case SP_TRACE:
    case SP_SPAN:
        return v[0] != '{' && v[0] != '[' &&
               !(n >= CUT_MARKER_LEN && memcmp(v + n - CUT_MARKER_LEN, CUT_MARKER,
                                              CUT_MARKER_LEN) == 0);
    case SP_SAMPLED:
        return (n == 4 && memcmp(v, "true", 4) == 0) || (n == 5 && memcmp(v, "false", 5) == 0);
    default:
        if (v[0] != '{' || v[n - 1] != '}')
            return false;
        arena_reset(&gs->scratch);
        json_scan sc;
        if (!json_scan_begin(&sc, &gs->scratch, v, n))
            return false;
        json_scan_member members[4];
        uint32_t         count;
        int              rc;
        do {
            rc = json_scan_batch(&sc, members, _Countof(members), &count);
        } while (rc > 0);
        return rc == 0;
    }
}

static void special_fields(gcp_sink *gs, const record *r, gcp_special *sp)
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
        if (f.key_len <= PREFIX || f.key[0] != 'l' || memcmp(f.key, GCP_SPECIAL, PREFIX) != 0)
            continue;
        if (gs->fit.cut && field_mask_get(gs->fit.left_out, idx))
            continue;
        for (unsigned k = 0; k < SP_COUNT; k++) {
            if (f.key_len - PREFIX != NAMES[k].len ||
                memcmp(f.key + PREFIX, NAMES[k].name, NAMES[k].len) != 0)
                continue;
            if (!sp->val[k] && special_shape(gs, (gcp_special_kind)k, f.val, f.val_len)) {
                sp->val[k] = f.val;
                sp->len[k] = f.val_len;
                field_mask_set(&sp->consumed, idx);
            }
            break;
        }
    }
}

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

static size_t special_trace(const gcp_sink *gs, const gcp_special *sp, char *out, size_t cap)
{
    const char *project = project_of(gs);
    const char *v       = sp->val[SP_TRACE];
    uint32_t    n       = sp->len[SP_TRACE];
    if ((n > 9 && memcmp(v, "projects/", 9) == 0) || !project)
        return 0;
    int w = snprintf(out, cap, "projects/%s/traces/%.*s", project, (int)n, v);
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

static int put_member(buf *b, bool *any, const char *key, const json_scalar *v)
{
    return put_member_n(b, any, key, strlen(key), v->s, v->len);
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

static constexpr unsigned GCP_APP_LABELS = 32;
static constexpr size_t   GCP_LABEL_KEY  = 512;

static int pb_map_entry(buf *b, uint32_t field, const char *k, size_t klen, const char *v,
                        size_t vlen);

static bool label_taken(const gcp_sink *gs, const record *r, field_mask mask, const char *key,
                        size_t klen)
{
    if (klen == sizeof(GCP_NODE_LABEL) - 1 && memcmp(key, GCP_NODE_LABEL, klen) == 0)
        return true;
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

[[gnu::noinline]] static bool name_already_sent(gcp_sink *gs, const record *r, field_mask consumed,
                                                unsigned idx, const log_field *f)
{
    record_field_iter it;
    log_field         e;
    unsigned          i = 0;
    for (record_fields_begin(r, &it); i < idx && record_field_next(&it, &e); i++) {
        if (field_mask_get(consumed, i) ||
            !same_name_as_sent(e.key, e.key_len, f->key, f->key_len))
            continue;
        gs->entry_cuts++;
        return true;
    }
    return false;
}

[[gnu::noinline]] static bool second_message(gcp_sink *gs, const record *r, field_mask consumed,
                                             unsigned idx, log_field *f)
{
    if (name_already_sent(gs, r, consumed, idx, f))
        return false;
    f->key     = "_message";
    f->key_len = 8;
    return !name_already_sent(gs, r, consumed, r->field_count, f);
}

[[gnu::always_inline]] static inline bool payload_field(gcp_sink *gs, const record *r,
                                                        field_mask consumed, unsigned idx,
                                                        uint64_t *names, log_field *f)
{
    if (field_mask_get(consumed, idx) || f->key_len == 0)
        return false;
    if (f->key_len == 7 && memcmp(f->key, "message", 7) == 0)
        return second_message(gs, r, consumed, idx, f);
    if (r->keys_plain)
        return true;
    uint64_t bit   = r->shared_keys ? 0 : key_bloom_bit(f->key, f->key_len);
    bool     maybe = (*names & bit) || !text_ascii(f->key, f->key_len);
    *names |= bit;
    return !maybe || !name_already_sent(gs, r, consumed, idx, f);
}

static int encode_payload(gcp_sink *gs, buf *b, const record *r, record_text msg,
                          field_mask consumed)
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
            put_json_str(b, msg.p, msg.len) != 0)
            return -1;
        gs->msg_enc = b->len - at;
        return 0;
    }

    if (buf_puts_lit(b, "\"jsonPayload\":{\"message\":") != 0)
        return -1;
    if (put_json_str(b, msg.p, msg.len) != 0)
        return -1;
    gs->msg_enc = b->len - at;

    uint64_t names = 0;
    idx            = 0;
    for (record_fields_begin(r, &it); record_field_next(&it, &f); idx++) {
        if (!payload_field(gs, r, consumed, idx, &names, &f))
            continue;
        if (buf_puts_lit(b, ",") != 0 || put_json_str(b, f.key, f.key_len) != 0)
            return -1;
        if (buf_puts_lit(b, ":") != 0 ||
            put_field_value(b, f.val, f.val_len, lift_nulls) != 0)
            return -1;
    }
    return buf_puts_lit(b, "}");
}

static size_t build_insert_id(gcp_sink *gs, char id[static INSERT_ID_MAX], const record *r)
{
    const gce_facts *f = gcemeta_facts(gs->meta);
    if (gs->iid_src != r->src || gs->iid_ino != r->src->ino ||
        gs->iid_birth != r->src->birth_ns || gs->iid_facts != f) {
        const char *node = node_of(gs);
        size_t      n    = strlen(node);
        if (n > INSERT_ID_NODE_MAX)
            n = INSERT_ID_NODE_MAX;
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

    size_t n = gs->iid_prefix_len;
    memcpy(id, gs->iid_prefix, n);
    return n + record_write_id_suffix(id + n, r);
}

static int encode_insert_id(gcp_sink *gs, buf *b, const record *r)
{
    char   id[INSERT_ID_MAX];
    size_t n = build_insert_id(gs, id, r);

    if (buf_puts_lit(b, "\"insertId\":") != 0)
        return -1;
    return put_json_str(b, id, n);
}

static bool entry_prefix(gcp_sink *gs, buf *b, const record *r);

static int put_text_pb(buf *b, uint32_t field, const char *s, uint32_t n)
{
    if (utf8_valid(s, n))
        return pb_bytes(b, field, s, n);
    size_t m;
    if (pb_begin(b, field, &m) != 0 || buf_append_utf8_fixed(b, s, n) != 0)
        return -1;
    return pb_end(b, m);
}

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

static int encode_time_pb(buf *b, uint32_t field, uint64_t seconds, uint32_t nanos)
{
    size_t m;
    if (pb_begin(b, field, &m) != 0)
        return -1;
    if (pb_int64(b, PB_TIME_SECONDS, (int64_t)seconds) != 0)
        return -1;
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
    if (!heads_ready(gs) || buf_append(b, gs->res_head.p, gs->res_head.len) != 0)
        return -1;
    if (pb_map_entry_str(b, PB_RESOURCE_LABELS, "namespace_name",
                         sink_or_empty(id->namespace_)) != 0 ||
        pb_map_entry_str(b, PB_RESOURCE_LABELS, "pod_name", sink_or_empty(id->pod)) != 0 ||
        pb_map_entry_str(b, PB_RESOURCE_LABELS, "container_name",
                         sink_or_empty(id->container)) != 0)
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

static int encode_value_pb(buf *b, uint32_t field, const char *v, uint32_t n, bool lift_nulls)
{
    size_t m;
    if (pb_begin(b, field, &m) != 0)
        return -1;

    if (lift_nulls && log_field_is_null(v, n)) {
        if (pb_uint64(b, PB_VALUE_NULL, 0) != 0)
            return -1;
    } else if (n == 4 && memcmp(v, "true", 4) == 0) {
        if (pb_uint64(b, PB_VALUE_BOOL, 1) != 0)
            return -1;
    } else if (n == 5 && memcmp(v, "false", 5) == 0) {
        if (pb_uint64(b, PB_VALUE_BOOL, 0) != 0)
            return -1;
    } else if (numeric_value(v, n)) {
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

static int encode_payload_pb(gcp_sink *gs, buf *b, const record *r, record_text msg,
                             field_mask consumed)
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
        if (put_text_pb(b, PB_ENTRY_TEXT_PAYLOAD, msg.p, (uint32_t)msg.len) != 0)
            return -1;
        gs->msg_enc = b->len - at;
        return 0;
    }

    size_t m;
    if (pb_begin_big(b, PB_ENTRY_JSON_PAYLOAD, &m) != 0)
        return -1;
    at = b->len;
    if (encode_text_field_pb(b, "message", 7, msg.p, (uint32_t)msg.len) != 0)
        return -1;
    gs->msg_enc = b->len - at;

    uint64_t names = 0;
    idx            = 0;
    for (record_fields_begin(r, &it); record_field_next(&it, &f); idx++) {
        if (!payload_field(gs, r, consumed, idx, &names, &f))
            continue;
        if (encode_struct_field_pb(b, f.key, f.key_len, f.val, f.val_len, lift_nulls) != 0)
            return -1;
    }
    return pb_end_big(b, m);
}

static int encode_insert_id_pb(gcp_sink *gs, buf *b, const record *r)
{
    char   id[INSERT_ID_MAX];
    size_t n = build_insert_id(gs, id, r);
    return put_text_pb(b, PB_ENTRY_INSERT_ID, id, (uint32_t)n);
}

static int encode_entry_pb(gcp_sink *gs, buf *b, const record *r, record_text msg)
{
    size_t m;
    if (pb_begin_big(b, PB_WRITE_ENTRIES, &m) != 0)
        return -1;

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
    field_mask consumed = httplog_slots(r, slot, gs->lift_nulls, UINT64_MAX);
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

    if (encode_payload_pb(gs, b, r, msg, elsewhere) != 0)
        return -1;
    return pb_end_big(b, m);
}

static bool heads_ready(gcp_sink *gs)
{
    const gce_facts *f = gcemeta_facts(gs->meta);
    if (gs->head_ready && gs->head_facts == f)
        return true;

    const char *project = sink_or_empty(project_of(gs));
    gs->head_ready      = false;
    buf_reset(&gs->name_head);
    buf_reset(&gs->res_head);

    if (is_grpc(gs)) {
        if (buf_puts_lit(&gs->name_head, "projects/") != 0 ||
            buf_puts(&gs->name_head, project) != 0 || buf_puts_lit(&gs->name_head, "/logs/") != 0)
            return false;
        if (pb_string(&gs->res_head, PB_RESOURCE_TYPE, "k8s_container") != 0 ||
            pb_map_entry_str(&gs->res_head, PB_RESOURCE_LABELS, "project_id", project) != 0 ||
            pb_map_entry_str(&gs->res_head, PB_RESOURCE_LABELS, "location",
                             sink_or_empty(location_of(gs))) != 0 ||
            pb_map_entry_str(&gs->res_head, PB_RESOURCE_LABELS, "cluster_name",
                             sink_or_empty(cluster_of(gs))) != 0)
            return false;
    } else {
        if (buf_puts_lit(&gs->name_head, ",\"logName\":\"projects/") != 0 ||
            buf_append_json_escaped(&gs->name_head, project, strlen(project)) != 0 ||
            buf_puts_lit(&gs->name_head, "/logs/") != 0)
            return false;
        if (buf_puts_lit(&gs->res_head,
                         ",\"resource\":{\"type\":\"k8s_container\",\"labels\":{") != 0 ||
            put_kv(&gs->res_head, "project_id", project) != 0 ||
            buf_puts_lit(&gs->res_head, ",") != 0 ||
            put_kv(&gs->res_head, "location", sink_or_empty(location_of(gs))) != 0 ||
            buf_puts_lit(&gs->res_head, ",") != 0 ||
            put_kv(&gs->res_head, "cluster_name", sink_or_empty(cluster_of(gs))) != 0)
            return false;
    }
    gs->head_facts = f;
    gs->head_ready = true;
    return true;
}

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

static bool entry_prefix(gcp_sink *gs, buf *b, const record *r)
{
    const gce_facts *f = gcemeta_facts(gs->meta);

    if (!sink_memo_holds(&gs->id, r) || gs->id_facts != f) {
        gs->id.src      = nullptr;
        gs->id_memo.len = 0;

        if (put_log_name(gs, &gs->id_memo, PB_ENTRY_LOG_NAME, r->stream == LOG_STREAM_STDERR) != 0)
            return false;
        gs->id_name_len = gs->id_memo.len;
        if ((is_grpc(gs) ? encode_resource_pb(gs, &gs->id_memo, PB_ENTRY_RESOURCE, r)
                         : encode_resource(gs, &gs->id_memo, r)) != 0)
            return false;

        const char *fname, *fval;
        size_t      nlen, vlen;
        gs->lbl_memo.len = 0;
        if (is_grpc(gs)) {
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
                if ((any && buf_puts_lit(&gs->lbl_memo, ",") != 0) ||
                    buf_putc(&gs->lbl_memo, '"') != 0 ||
                    buf_append(&gs->lbl_memo, fname, nlen) != 0 ||
                    buf_puts_lit(&gs->lbl_memo, "\":") != 0 ||
                    put_json_str(&gs->lbl_memo, fval, vlen) != 0)
                    return false;
                any = true;
            }
        }

        sink_memo_set(&gs->id, r);
        gs->id_facts = f;
    }

    bool   own_name     = (r->stream == LOG_STREAM_STDERR) != gs->lead_stderr;
    bool   own_resource = r->src != gs->lead_src;
    size_t from         = own_name ? 0 : gs->id_name_len;
    size_t to           = own_resource ? gs->id_memo.len : gs->id_name_len;

    gs->unsaid = gs->id_memo.len - (to - from) + gs->said_once_labels;
    return to == from || buf_append(b, gs->id_memo.p + from, to - from) == 0;
}

static int encode_entry(gcp_sink *gs, buf *b, const record *r, record_text msg)
{
    char ts[40];

    size_t ts_len = rfc3339_format(r->ts_ns, ts, sizeof(ts));

    if (buf_puts_lit(b, "{\"timestamp\":\"") != 0 || buf_append(b, ts, ts_len) != 0 ||
        buf_puts_lit(b, "\"") != 0)
        return -1;
    if (!entry_prefix(gs, b, r))
        return -1;
    if (buf_puts_lit(b, ",") != 0 || encode_insert_id(gs, b, r) != 0)
        return -1;

    const char *sev = gcp_severity(r->severity);
    if (sev && (buf_puts_lit(b, ",\"severity\":\"") != 0 || buf_puts(b, sev) != 0 ||
                buf_puts_lit(b, "\"") != 0))
        return -1;

    httplog_val   slot[HTTPLOG_COUNT] = { { 0 } };
    field_mask consumed = httplog_slots(r, slot, gs->lift_nulls, UINT64_MAX);
    if (field_mask_any(consumed) &&
        (buf_puts_lit(b, ",") != 0 || encode_http_request(b, slot) != 0))
        return -1;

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

    if (buf_puts_lit(b, ",") != 0 || encode_payload(gs, b, r, msg, elsewhere) != 0)
        return -1;
    return buf_puts_lit(b, "}");
}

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
        if (!*best || s->count > (*best)->count)
            *best = s;
        return;
    }
}

static const record *pick_lead(gcp_sink *gs)
{
    lead_slot        slot[LEAD_SLOTS] = { 0 };
    const lead_slot *best             = nullptr;
    const record    *head             = nullptr;
    uint32_t         run              = 0;
    uint32_t         on_stderr        = 0;

    for (uint32_t i = 0; i < gs->ns.rec_count; i++) {
        const record *r = gs->ns.recs[i];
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
    gs->lead_stderr = on_stderr > gs->ns.rec_count - on_stderr;
    return best ? best->first : nullptr;
}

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

static bool encode_gave_up(gcp_sink *gs, uint32_t written, uint32_t from)
{
    netsink_carry(&gs->ns, written, from, nullptr);
    gs->enc_count = 0;
    return false;
}

static int encode_one(gcp_sink *gs, const record *r, record_text msg, bool first)
{
    gs->entry_cuts = 0;
    if (gs->fit.cut)
        msg.len = utf8_cut(msg.p, msg.len, gs->fit.msg_len);
    if (is_grpc(gs))
        return encode_entry_pb(gs, &gs->body, r, msg);
    if (!first && buf_puts_lit(&gs->body, ",") != 0)
        return -1;
    return encode_entry(gs, &gs->body, r, msg);
}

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

static int fit_entry(gcp_sink *gs, const record *r, record_text msg, size_t before, bool first,
                     size_t *entry_len)
{
    enum { ROUNDS = 8 };
    static constexpr size_t MARK = 128;
    size_t was = *entry_len;
    int    rc  = 0;

    gs->fit = (gcp_fit){ .cut = true, .msg_len = msg.len };
    for (int round = 0; round < ROUNDS && *entry_len > GCP_MAX_ENTRY; round++) {
        size_t over = *entry_len - GCP_MAX_ENTRY + MARK;
        if (!gs->fit.msg_len || gs->msg_enc <= over) {
            size_t   saved = 0;
            uint32_t one;
            while (saved < over && (one = leave_out_largest(gs, r)) != 0)
                saved += one;
            if (!saved && !gs->fit.msg_len)
                break;
            over = saved < over ? over - saved : 0;
        }
        if (over && gs->fit.msg_len) {
            uint64_t share = gs->msg_enc > over
                                 ? (uint64_t)gs->fit.msg_len * (gs->msg_enc - over) / gs->msg_enc
                                 : 0;
            gs->fit.msg_len = utf8_cut(msg.p, msg.len, (size_t)share);
        }
        gs->body.len = before;
        if (encode_one(gs, r, msg, first) != 0) {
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
                 gs->ns.base.name, sink_or_empty(r->src->pod.namespace_),
                 sink_or_empty(r->src->pod.pod), sink_or_empty(r->src->pod.container), was,
                 GCP_MAX_ENTRY,
                 utf8_cut(msg.p, msg.len, gs->fit.msg_len), msg.len,
                 gs->fit.fields_out);
    }
    gs->fit = (gcp_fit){ 0 };
    return rc;
}

static bool encode_batch(gcp_sink *gs)
{
    buf_reset(&gs->body);
    if (is_grpc(gs)) {
        if (pb_uint64(&gs->body, PB_WRITE_PARTIAL_SUCCESS, 1) != 0)
            return false;
    } else if (buf_puts_lit(&gs->body, "{\"partialSuccess\":true") != 0) {
        return false;
    }
    if (!encode_said_once(gs, pick_lead(gs)))
        return false;
    if (!is_grpc(gs) && buf_puts_lit(&gs->body, ",\"entries\":[") != 0)
        return false;

    record_line_cache cache;
    cache.layout = nullptr;
    uint32_t written    = 0;
    uint32_t carry_from = gs->ns.rec_count;
    for (uint32_t i = 0; i < gs->ns.rec_count; i++) {
        size_t before = gs->body.len;

        if (written && (gs->body.len >= gs->ceiling.bytes ||
                        (gs->enc_limit && written >= gs->enc_limit))) {
            carry_from = i;
            break;
        }

        const record *r   = gs->ns.recs[i];
        record_text   msg = record_message_view(r, &cache);
        if (encode_one(gs, r, msg, written == 0) != 0)
            return encode_gave_up(gs, written, i);

        size_t entry_len = gs->body.len - before + gs->unsaid;
        int    fits      = entry_len <= GCP_MAX_ENTRY
                               ? 1
                               : fit_entry(gs, r, msg, before, written == 0, &entry_len);
        if (fits < 0)
            return encode_gave_up(gs, written, i);
        if (!fits) {
            log_warn("sink %s: dropping a %zu-byte entry from %s/%s/%s; the limit is %u",
                     gs->ns.base.name, entry_len,
                     sink_or_empty(gs->ns.recs[i]->src->pod.namespace_),
                     sink_or_empty(gs->ns.recs[i]->src->pod.pod),
                     sink_or_empty(gs->ns.recs[i]->src->pod.container), GCP_MAX_ENTRY);
            sink_dropped(&gs->ns.base, SINK_DROP_TOO_LARGE, 1);
            gs->body.len = before;
            cache.layout = nullptr;
            record_release(gs->ns.recs[i]);
            continue;
        }
        gs->fcut[written] = gs->entry_cuts < UINT8_MAX ? (uint8_t)gs->entry_cuts : UINT8_MAX;
        gs->ns.recs[written++] = gs->ns.recs[i];
    }
    netsink_carry(&gs->ns, written, carry_from, nullptr);
    netsink_recount(&gs->ns);
    gs->enc_count = written;

    if (is_grpc(gs))
        return true;
    return buf_puts_lit(&gs->body, "]}") == 0;
}

static void batch_release(gcp_sink *gs)
{
    for (uint32_t i = 0; i < gs->ns.rec_count; i++)
        record_release(gs->ns.recs[i]);
    gs->ns.rec_count = 0;
    gs->enc_count    = 0;
    gs->enc_limit    = 0;
    gs->ns.rec_bytes = 0;
    buf_reset(&gs->body);
}

static void batch_settled(gcp_sink *gs)
{
    for (uint32_t i = 0; i < gs->enc_count; i++) {
        metric_add(gs->ns.base.m.fields_cut, gs->fcut[i]);
        record_release(gs->ns.recs[i]);
    }
    netsink_carry(&gs->ns, 0, gs->enc_count, nullptr);
    netsink_recount(&gs->ns);
    gs->enc_count = 0;
    gs->enc_limit = 0;
    size_t keep = 2 * buf_recent_most(&gs->sent, gs->body.len);
    buf_reset(&gs->body);
    buf_shrink(&gs->body, keep);
}

static void gcp_done(void *ud, const http_response *r);

static void grpc_done(void *ud, const grpc_response *r);

static void send_batch(gcp_sink *gs, const char *token)
{
    gs->token_serial = gcemeta_token_serial(gs->meta);

    netsink_sending(&gs->ns);
    gs->ns.flush_now = false;
    log_debug("sink %s: writing %u entr(ies), %zu byte(s)", gs->ns.base.name, gs->enc_count,
              gs->body.len);

    int an = snprintf(gs->auth, sizeof(gs->auth), "Bearer %s", token);
    if (an < 0 || (size_t)an >= sizeof(gs->auth)) {
        log_error("sink %s: the access token (%zu bytes) does not fit the Authorization "
                  "header (%zu)",
                  gs->ns.base.name, strlen(token), sizeof(gs->auth) - sizeof("Bearer "));
        sink_attempt_unsent(&gs->ns.base);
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
        netsink_call(&gs->ns, GCP_GRPC_METHOD, token, gs->body.p, gs->body.len, grpc_done);
        return;
    }

    http_header hdrs[2] = {
        { "Content-Type", "application/json; charset=utf-8" },
        { "Authorization", gs->auth },
    };
    netsink_post(&gs->ns, gs->path, hdrs, 2, gs->body.p, gs->body.len, gcp_done);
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

    if (netsink_mentions(r, "logName", false))
        return gs->cfg_project || gcemeta_facts(gs->meta)
                   ? " (the log name was rejected; check the project)"
                   : " (the project is not known yet -- is the metadata server reachable?)";
    if (netsink_mentions(r, "resource", false))
        return " (the k8s_container resource was rejected; cluster or location may be empty)";
    if (netsink_mentions(r, "timestamp", false))
        return " (a timestamp was rejected; Cloud Logging refuses entries far in the future)";
    return "";
}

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

static bool status_is_final(int status)
{
    return status >= 400 && status < 500 && status != 401 && status != 403 && status != 408 &&
           status != 409 && status != 429 && status != 499;
}

static void too_large(gcp_sink *gs, uint64_t now, const char *why)
{
    if (gs->enc_count < 2) {
        char who[SOURCE_DESCRIBE_MAX];
        sink_refused(&gs->ns.base, loop_now_ms(gs->ns.loop), gs->enc_count,
                     "sink %s: an entry from %s was refused as too large on its own (%s); it "
                     "is dropped",
                     gs->ns.base.name, source_describe(gs->ns.recs[0]->src, who, sizeof who), why);
        sink_dropped(&gs->ns.base, SINK_DROP_TOO_LARGE, gs->enc_count);
        batch_settled(gs);
    } else {
        sink_ceiling_refused(&gs->ceiling, gs->body.len, now);
        metric_inc(gs->ns.base.m.split);
        log_warn("sink %s: a request of %zu bytes and %u entr(ies) was refused as too large "
                 "(%s); they go again in requests of at most %" PRIu64 " bytes",
                 gs->ns.base.name, gs->body.len, gs->enc_count, why, gs->ceiling.bytes);
        gs->enc_limit = gs->enc_count / 2;
        gs->enc_count = 0;
        buf_reset(&gs->body);
    }
    netsink_idle(&gs->ns);
    netsink_arm(&gs->ns, 1);
}

static void gcp_done(void *ud, const http_response *r)
{
    gcp_sink *gs  = ud;
    uint64_t  now = now_mono_ms();
    sink_attempt_done(&gs->ns.base, now);

    if (netsink_web_page(&gs->ns, now, r, gs->enc_count))
        return;

    bool taken_unread = !r->ok && r->unread && r->status >= 200 && r->status < 300;
    if ((r->ok || taken_unread) && r->status >= 200 && r->status < 300) {
        if (taken_unread || (r->body_len && netsink_body_opens(r) != '{'))
            netsink_unverified(&gs->ns, r, gs->enc_count);
        else
            gs->ns.unverified_said = false;

        uint32_t refused = 0;
        if (!taken_unread && r->body_len > 2 && netsink_mentions(r, "error", false)) {
            refused = partial_failures(r);
            if (refused > gs->enc_count)
                refused = gs->enc_count;
            log_warn("sink %s: Cloud Logging accepted the write but refused %u of %u entr(ies): "
                     "%.*s",
                     gs->ns.base.name, refused, gs->enc_count,
                     (int)(r->body_len > 400 ? 400 : r->body_len), r->body);
        }

        sink_count_sent(&gs->ns.base, gs->enc_count - refused);
        if (refused)
            sink_dropped(&gs->ns.base, SINK_DROP_REJECTED, refused);
        metric_inc(gs->m_writes);
        metric_add(gs->m_bytes, gs->body.len);
        log_debug("sink %s: Cloud Logging took %u entr(ies) with HTTP %d after %llums",
                  gs->ns.base.name, gs->enc_count - refused, r->status,
                  (unsigned long long)(now - gs->ns.sent_at));

        netsink_recovered(&gs->ns, gs->enc_count - refused);

        sink_ceiling_taken(&gs->ceiling, gs->ns.base.name, now);
        batch_settled(gs);
        netsink_idle(&gs->ns);
        return;
    }

    sink_failed(&gs->ns.base,
                r->ok ? sink_error_of_status(r->status) : sink_error_of_net(r->failure));

    char        reason[384];
    const char *why = http_response_reason(r, reason, sizeof(reason));

    if (r->ok && r->status >= 400 && r->status < 500 && r->body_len > 2 &&
        netsink_mentions(r, "logEntryErrors", false)) {
        uint32_t refused = partial_failures(r);
        if (refused && refused < gs->enc_count) {
            log_warn("sink %s: Cloud Logging wrote the batch but refused %u of %u entr(ies): "
                     "%.*s",
                     gs->ns.base.name, refused, gs->enc_count,
                     (int)(r->body_len > 400 ? 400 : r->body_len), r->body);
            sink_count_sent(&gs->ns.base, gs->enc_count - refused);
            sink_dropped(&gs->ns.base, SINK_DROP_REJECTED, refused);
            metric_inc(gs->m_writes);
            metric_add(gs->m_bytes, gs->body.len);
            sink_ceiling_taken(&gs->ceiling, gs->ns.base.name, now);
            batch_settled(gs);
            netsink_idle(&gs->ns);
            return;
        }
    }

    if ((r->ok || r->unread) && r->status == 413) {
        too_large(gs, now, why);
        return;
    }

    if (r->ok && (r->status == 401 || r->status == 403)) {
        if (gs->ns.attempt == 0)
            log_warn("sink %s: Cloud Logging refused the credential with HTTP %d%s; fetching "
                     "a fresh token and retrying",
                     gs->ns.base.name, r->status, rejection_hint(gs, r));
        gcemeta_invalidate_token(gs->meta, gs->token_serial);
    }

    bool permanent = r->ok && status_is_final(r->status);
    bool unread = !r->ok && r->unread && status_is_final(r->status);

    if (permanent || unread) {
        int n = (int)(r->body_len > 400 ? 400 : r->body_len);
        if (unread)
            sink_refused(&gs->ns.base, loop_now_ms(gs->ns.loop), gs->enc_count,
                         "sink %s: Cloud Logging rejected entr(ies) of a batch of %u with %s; all "
                         "%u are counted as refused",
                         gs->ns.base.name, gs->enc_count, why, gs->enc_count);
        else
            sink_refused(&gs->ns.base, loop_now_ms(gs->ns.loop), gs->enc_count,
                         "sink %s: Cloud Logging rejected %u entr(ies) with HTTP %d%s: %.*s",
                         gs->ns.base.name, gs->enc_count, r->status, rejection_hint(gs, r), n,
                         r->body);
        sink_dropped(&gs->ns.base, SINK_DROP_REJECTED, gs->enc_count);
        batch_settled(gs);
        netsink_idle(&gs->ns);
        return;
    }

    netsink_retry(&gs->ns, now, r->retry_after_ms, why, gs->enc_count);
}

static void want_wake(uint64_t *wake, uint64_t delay_ms)
{
    if (delay_ms < *wake)
        *wake = delay_ms;
}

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
    sink_attempt_done(&gs->ns.base, now);

    if (r->ok && r->code == GRPC_OK) {
        sink_count_sent(&gs->ns.base, gs->enc_count);
        metric_inc(gs->m_writes);
        metric_add(gs->m_bytes, gs->body.len);
        log_debug("sink %s: Cloud Logging took %u entr(ies) after %llums", gs->ns.base.name,
                  gs->enc_count, (unsigned long long)(now - gs->ns.sent_at));
        netsink_recovered(&gs->ns, gs->enc_count);

        sink_ceiling_taken(&gs->ceiling, gs->ns.base.name, now);
        batch_settled(gs);
        netsink_idle(&gs->ns);
        return;
    }

    sink_failed(&gs->ns.base, r->ok ? sink_error_of_grpc(r->code) : sink_error_of_net(r->failure));

    if (r->ok && r->code != GRPC_OK && r->details) {
        uint32_t refused = partial_failures_pb(r->details, r->details_len);
        if (refused > gs->enc_count)
            refused = gs->enc_count;
        if (refused && (refused < gs->enc_count || r->code == GRPC_INVALID_ARGUMENT)) {
            log_warn("sink %s: Cloud Logging wrote the batch but refused %u of %u entr(ies): %s",
                     gs->ns.base.name, refused, gs->enc_count, r->message);
            sink_count_sent(&gs->ns.base, gs->enc_count - refused);
            sink_dropped(&gs->ns.base, SINK_DROP_REJECTED, refused);
            metric_inc(gs->m_writes);
            metric_add(gs->m_bytes, gs->body.len);
            sink_ceiling_taken(&gs->ceiling, gs->ns.base.name, now);
            batch_settled(gs);
            netsink_idle(&gs->ns);
            return;
        }
    }

    if (grpc_response_too_large(r)) {
        char said[384];
        too_large(gs, now, grpc_response_reason(r, said, sizeof(said)));
        return;
    }

    if (r->ok && grpc_code_is_auth(r->code))
        gcemeta_invalidate_token(gs->meta, gs->token_serial);

    bool permanent = r->ok && !grpc_code_retryable(r->code);

    if (permanent) {
        sink_refused(&gs->ns.base, loop_now_ms(gs->ns.loop), gs->enc_count,
                     "sink %s: Cloud Logging refused %u entr(ies) with %s: %s%s%s",
                     gs->ns.base.name, gs->enc_count, grpc_code_name(r->code), r->message,
                     grpc_rejection_hint(r->code),
                     r->details_lost ? " (it said which, in more than could be read: all are "
                                       "counted as refused)"
                                     : "");
        sink_dropped(&gs->ns.base, SINK_DROP_REJECTED, gs->enc_count);
        batch_settled(gs);
        netsink_idle(&gs->ns);
        return;
    }

    char reason[384];
    netsink_retry(&gs->ns, now, netsink_named_pause(r),
                  grpc_response_reason(r, reason, sizeof(reason)), gs->enc_count);
}

static void hold_for_token(gcp_sink *gs)
{
    if (gs->waiting_for_token)
        return;
    const char *why = gcemeta_error(gs->meta);
    log_warn("sink %s: holding %u record(s) until there is an access token%s%s", gs->ns.base.name,
             gs->ns.rec_count, why ? ": " : "", why ? why : "");
    gs->waiting_for_token = true;
}

static void token_arrived(gcp_sink *gs)
{
    if (!gs->waiting_for_token)
        return;
    log_info("sink %s: an access token arrived; resuming", gs->ns.base.name);
    gs->waiting_for_token = false;
}

static bool gcp_tick(sink *s, uint64_t now_ms)
{
    gcp_sink *gs   = (gcp_sink *)s;
    uint64_t  wake = 60000;

    if (gs->own_meta)
        want_wake(&wake, gcemeta_tick(gs->meta, now_ms));
    want_wake(&wake, netsink_tick_transport(&gs->ns, now_ms));
    if (gs->ns.state == NETSINK_INFLIGHT) {
        netsink_arm(&gs->ns, 1000);
        return false;
    }

    const char *token = gcemeta_token(gs->meta);

    if (gs->ns.state == NETSINK_BACKOFF) {
        if (now_ms < gs->ns.next_try_ms) {
            want_wake(&wake, gs->ns.next_try_ms - now_ms);
        } else if (!token) {
            hold_for_token(gs);
            want_wake(&wake, GCP_TOKEN_WAIT_MS);
        } else {
            token_arrived(gs);
            send_batch(gs, token);
            return false;
        }
        netsink_arm(&gs->ns, wake);
        return false;
    }

    netsink_take(&gs->ns, now_ms);
    if (gs->ns.rec_count == 0) {
        gs->ns.flush_now = false;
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
        netsink_arm(&gs->ns, wake);
        return false;
    }
    if (!netsink_due(&gs->ns, now_ms, gs->enc_limit != 0, wake))
        return false;

    if (!token || !project_of(gs)) {
        hold_for_token(gs);
        want_wake(&wake, GCP_TOKEN_WAIT_MS);
        netsink_arm(&gs->ns, wake);
        return false;
    }
    token_arrived(gs);

    if (!encode_batch(gs)) {
        log_error("sink %s: could not encode %u record(s); dropping them", s->name,
                  gs->ns.rec_count);
        sink_failed(s, SINK_ERR_LOCAL);
        sink_dropped(s, SINK_DROP_UNENCODABLE, gs->ns.rec_count);
        batch_release(gs);
        netsink_arm(&gs->ns, wake);
        return false;
    }
    if (gs->enc_count == 0) {
        buf_reset(&gs->body);
        netsink_arm(&gs->ns, wake);
        return false;
    }
    if (gs->body.len > GCP_MAX_REQUEST) {
        log_error("sink %s: a batch encoded to %zu bytes, past the API's ceiling; "
                  "lower batch_bytes or batch_entries",
                  s->name, gs->body.len);
        sink_failed(s, SINK_ERR_LOCAL);
        sink_dropped(s, SINK_DROP_TOO_LARGE, gs->enc_count);
        memset(gs->fcut, 0, gs->enc_count);
        batch_settled(gs);
        netsink_arm(&gs->ns, wake);
        return false;
    }

    netsink_begin(&gs->ns, now_ms);
    send_batch(gs, token);
    return false;
}

static void gcp_hurry(sink *s)
{
    gcp_sink *gs = (gcp_sink *)s;
    if (gs->own_meta)
        gcemeta_hurry(gs->meta);
    netsink_hurry(s);
}

static void gcp_free(gcp_sink *gs)
{
    netsink_free(&gs->ns);
    if (gs->own_meta)
        gcemeta_free(gs->meta);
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

static void gcp_destroy(sink *s)
{
    gcp_free((gcp_sink *)s);
}

static bool gcp_quiet(const sink *s)
{
    const gcp_sink *gs = (const gcp_sink *)s;
    return gs->ns.rec_count == 0 && rqueue_empty(&s->q);
}

static bool gcp_retrying(const sink *s)
{
    const gcp_sink *gs = (const gcp_sink *)s;
    return netsink_retrying(s) || (gs->ns.rec_count > 0 && gs->waiting_for_token);
}

static unsigned gcp_waits(const sink *s)
{
    const gcp_sink *gs = (const gcp_sink *)s;
    if (gs->ns.rec_count > 0 && gs->waiting_for_token)
        return SINK_WAIT_TOKEN;
    return netsink_waits(s);
}

static void gcp_adopt(sink *s, sink *first)
{
    gcp_sink *gs = (gcp_sink *)s;
    if (gs->own_meta)
        gcemeta_free(gs->meta);
    gs->meta     = ((gcp_sink *)first)->meta;
    gs->own_meta = false;
    gs->ceiling  = ((gcp_sink *)first)->ceiling;
}

static const sink_vtable GCP_VTABLE = {
    .type     = "cloud_logging",
    .tick     = gcp_tick,
    .put_down = netsink_put_down,
    .destroy  = gcp_destroy,
    .quiet    = gcp_quiet,
    .flush    = netsink_flush,
    .hurry    = gcp_hurry,
    .retrying = gcp_retrying,
    .waits    = gcp_waits,
    .oldest   = netsink_oldest,
    .adopt    = gcp_adopt,
};

static const netsink_kind GCP_KIND = {
    .request        = "write",
    .items          = "entr(ies)",
    .taken          = "written",
    .h2             = "HTTP/2",
    .backoff_max_ms = 60000,
    .jitter         = false,
};

sink *sink_gcp_new(const sink_config *sc, evloop *l, const char *node)
{
    const char *url = sc->url && *sc->url ? sc->url : GCP_URL;
    netsink_url u;
    if (!netsink_parse_url(&u, sc->name, url, "", nullptr))
        return nullptr;

    gcp_sink *gs = calloc(1, sizeof(*gs));
    if (!gs)
        return nullptr;
    arena_init(&gs->scratch, 1024);
    netsink_init(&gs->ns, &GCP_KIND, l, sc);

    gs->transport = sc->grpc ? GCP_TRANSPORT_GRPC : GCP_TRANSPORT_REST;
    if (gs->ns.batch_entries > GCP_MAX_ENTRIES) {
        gs->ns.batch_entries = GCP_MAX_ENTRIES;
        log_info("sink %s: batch_entries lowered to the Cloud Logging limit of %u",
                 sc->name, (unsigned)GCP_MAX_ENTRIES);
    }
    if (gs->ns.batch_bytes > GCP_MAX_REQUEST / 2) {
        gs->ns.batch_bytes = GCP_MAX_REQUEST / 2;
        log_info("sink %s: batch_bytes lowered to %u, half the Cloud Logging request limit",
                 sc->name, (unsigned)(GCP_MAX_REQUEST / 2));
    }
    sink_ceiling_init(&gs->ceiling, GCP_SOFT_CEILING);
    str_copy(gs->path, sizeof(gs->path), u.path);
    str_copy(gs->node, sizeof(gs->node), node ? node : "");

    if ((sc->project && !(gs->cfg_project = strdup(sc->project))) ||
        (sc->cluster && !(gs->cfg_cluster = strdup(sc->cluster))) ||
        (sc->location && !(gs->cfg_location = strdup(sc->location))))
        goto fail;

    for (uint32_t i = 0; i < sc->label_field_count && i < _Countof(gs->label_fields); i++) {
        if (!(gs->label_fields[gs->label_field_count] = strdup(sc->label_fields[i])))
            goto fail;
        gs->label_field_lens[gs->label_field_count] = strlen(sc->label_fields[i]);
        gs->label_field_count++;
    }

    gs->ns.recs = calloc(gs->ns.batch_entries, sizeof(*gs->ns.recs));
    gs->fcut    = calloc(gs->ns.batch_entries, sizeof(*gs->fcut));
    if (!gs->ns.recs || !gs->fcut)
        goto fail;

    if (!netsink_open(&gs->ns, sc, &u, GCP_MAX_RESPONSE,
                      sc->ca_file ? nullptr : LOGAGENT_GOOGLE_CA_PEM, is_grpc(gs)))
        goto fail;

    gs->meta = gcemeta_new(l, sc->metadata_endpoint, sc->cluster, sc->location);
    if (!gs->meta)
        goto fail;
    gs->own_meta = true;

    if (!sink_init(&gs->ns.base, sc->name, &GCP_VTABLE, sc->queue_records, sc->queue_bytes))
        goto fail;

    gs->lift_nulls = sc->lift_nulls;
    gs->m_writes = metrics_series(
        metrics_define("logagent_gcp_writes_total", METRIC_COUNTER,
                       "entries:write requests Cloud Logging accepted.", "sink"),
        gs->ns.base.name);
    gs->ns.m_retries = metrics_series(
        metrics_define("logagent_gcp_retries_total", METRIC_COUNTER,
                       "Write attempts that will be tried again.", "sink"),
        gs->ns.base.name);
    gs->m_bytes = metrics_series(
        metrics_define("logagent_gcp_sent_bytes_total", METRIC_COUNTER,
                       "Request bytes accepted by Cloud Logging.", "sink"),
        gs->ns.base.name);
    gs->m_cut = metrics_series(
        metrics_define("logagent_gcp_entries_cut_total", METRIC_COUNTER,
                       "Entries sent with part of their message or a field left out, to fit "
                       "the 256 KB the API allows an entry.",
                       "sink"),
        gs->ns.base.name);

    log_info("sink %s: writing to %s%s", sc->name, url, u.tls ? "" : " (plain HTTP)");
    return &gs->ns.base;

fail:
    gcp_free(gs);
    return nullptr;
}
