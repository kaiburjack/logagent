/* sink_otlp.c -- OpenTelemetry logs, over OTLP/HTTP or OTLP/gRPC.
 *
 *   records --> group by source --> ResourceLogs --> protobuf --> http or grpc
 *                     |                  |
 *                     |                  +-- Resource: k8s.*, service.*
 *                     +-- one group per (file, workload generation)
 *
 * OTLP reaches collectors and most vendors. Both transports carry the same
 * ExportLogsServiceRequest (HTTP: POST /v1/logs; gRPC: LogsService/Export).
 * HTTP is the default as every build has it; gRPC needs nghttp2 (config.c).
 *
 * As in the Loki sink, records are grouped (here by Resource: recs[] in
 * arrival order, next[] linking each group, resolved before the pop), and the
 * state machine, backoff and flush are the same. A batch is settled whole: a
 * partial success gives only a count and must not be retried. The receiver
 * limits request size (4 MiB by default), so admission stops on an estimate
 * of the encoded size.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cri.h"
#include "deflate.h"
#include "lz4.h"
#include "grpc.h"
#include "http.h"
#include "log.h"
#include "loop.h"
#include "metrics.h"
#include "otlpwire.h"
#include "proto.h"
#include "record.h"
#include "sink.h"
#include "source.h"
#include "util.h"
#include "workload.h"

/* Groups per batch (each costs a Resource on the wire); then it goes early. */
static constexpr int OTLP_MAX_GROUPS = 64;

/* Under the receiver's default 4 MiB, with room for estimate error. A record
 * heavier than this goes alone, its body cut to fit (body_that_fits). */
static constexpr unsigned OTLP_MAX_REQUEST = 3u * 1024 * 1024;

/* A response is a count and a sentence; anything larger is not worth it. */
static constexpr unsigned OTLP_MAX_RESPONSE = 64u * 1024;

static constexpr unsigned OTLP_BACKOFF_BASE = 500u;
static constexpr unsigned OTLP_BACKOFF_MAX  = 30000u;
static constexpr int OTLP_COMPLAIN_EVERY    = 10;

/* Longest header file line; no receiver takes a header past 16 KB. */
static constexpr size_t OTLP_HEADER_LINE_MAX = 16u * 1024u;

/* Attribute values are cut to this, on a UTF-8 boundary. */
static constexpr int OTLP_ATTR_MAX = 1024;

/* The Resource attributes are workload.h's OTLP_RES_*. */

/* Record attributes. log.file.path and log.iostream are record attributes per
 * the conventions: two streams of one container share a Resource. */
#define A_LOG_FILE    "log.file.path"
#define A_LOG_STREAM  "log.iostream"
#define A_LOG_RECORD_ "log.record."

/* The field names read as trace and span ids: Istio writes one spelling, the
 * W3C header the other. Stored with lengths so none is measured per field. */
typedef struct {
    const char *name;
    size_t      len;
} key_name;
#define KEY_NAME(s) { "" s, sizeof(s) - 1 }
static const key_name TRACE_KEYS[] = { KEY_NAME("trace_id"), KEY_NAME("traceId") };
static const key_name SPAN_KEYS[]  = { KEY_NAME("span_id"), KEY_NAME("spanId") };

typedef enum {
    OTLP_IDLE = 0, /* accumulating */
    OTLP_INFLIGHT, /* an export is waiting for its result */
    OTLP_BACKOFF,  /* an export failed; the same payload goes again later */
} otlp_state;

typedef struct {
    /* What makes records share a Resource. The serial is process-unique and
     * changes when what the source encodes to changes (a reused source
     * struct, a pod relabelled mid-batch). */
    const source *src;
    uint32_t      serial;
    int           head, tail; /* indices into recs[], linked through next[] */
    uint64_t      est;        /* what its records were admitted at, together */
} otlp_group;

typedef struct {
    sink         base;
    evloop      *loop;
    http_client *http;
    grpc_client *grpc;

    char  path[512]; /* /v1/logs, or the gRPC method */
    char  node[256];
    char *cluster;
    bool  use_grpc;

    /* Owned copies: a reload frees the config's YAML arena. */
    char    *header_names[SINK_MAX_HEADERS];
    char    *header_values[SINK_MAX_HEADERS];
    uint32_t header_count;
    char    *header_file;
    /* Read from header_file, one "Name: value" line each. Kept apart from the
     * literals above so a re-read replaces only what came from the Secret. */
    char    *secret_names[SINK_MAX_HEADERS];
    char    *secret_values[SINK_MAX_HEADERS];
    uint32_t secret_count;
    bool     secret_complained;
    bool     auth_complained; /* the credential warning is once per outage */
    bool     unreadable_said; /* a response could not be read, until one can */

    /* Literal and Secret headers as one list for the gRPC client, rebuilt
     * when either changes: grpc_set_metadata keeps the pointer. */
    grpc_md  grpc_meta[2 * SINK_MAX_HEADERS];
    uint32_t grpc_meta_count;

    char    *attr_names[SINK_MAX_RESOURCE_ATTRS];
    char    *attr_values[SINK_MAX_RESOURCE_ATTRS];
    uint32_t attr_count;

    sink_body_mode body_mode;
    bool           lift_nulls;
    uint32_t       batch_entries;
    uint64_t       batch_bytes;
    uint64_t       batch_timeout_ms;

    otlp_state state;

    record   **recs;
    int       *next;
    /* Whether each record's text needs repair; decided at admission. */
    bool      *repair;
    /* How much of each record's body goes; SIZE_MAX: all (body_that_fits). */
    size_t    *keep;
    /* Fields each record had cut at the last encode, counted when the batch
     * is settled; `enc_cuts` is the encoder's running tally. */
    uint8_t   *fcut;
    uint32_t   enc_cuts;
    uint32_t   rec_count;
    uint64_t   rec_bytes;
    /* The expected encoded size; admission stops on this, not rec_bytes. */
    uint64_t   est_bytes;
    uint64_t   first_added_ms;
    otlp_group groups[OTLP_MAX_GROUPS];
    uint32_t   group_count;
    bool       groups_full;
    /* The request-size estimate said the next record would not fit. */
    bool       est_full;
    /* The previous record's group: records come a file at a time. */
    uint32_t   last_group;
    /* The limit on a request's expected size: OTLP_MAX_REQUEST, or less while
     * something in the path rejects requests that large (sink_ceiling). */
    sink_ceiling ceiling;
    /* Records of a too-large batch, in order: [back_at, back_count) go next,
     * ahead of the queue. Allocated on first use. */
    record   **back;
    uint32_t   back_at, back_count;
    bool       flush_now;

    /* The InstrumentationScope block: the same bytes for the process's life. */
    buf scope;
    /* log.iostream and log.file.path of the last record's file (file_attrs). */
    buf           attrs;
    const source *attrs_src;
    uint32_t      attrs_serial;
    log_stream    attrs_stream;
    /* The Resource of the group being written. */
    buf resource;
    /* Repaired key and value: one attribute can need both. */
    buf fixup_key;
    buf fixup_val;

    /* The request as sent: compressed into `packed` while encoding, or whole
     * in `body`. Kept for retries, which resend the same bytes. */
    buf        body;
    buf        packed;
    size_t     raw_len;  /* the request's length uncompressed */
    buf_recent exported; /* the wire's length in the last exports */
    buf_recent raw_recent; /* raw_len in the last exports */
    /* gzip, lz4 (OTLP/HTTP only, enforced by config) or none. */
    sink_compression codec;
    size_t           piece; /* see OTLP_PIECE_LZ4 */
    /* The last request's encoded size against its admitted estimate, in
     * 1024ths, to scale estimates when sizing a piece (piece_open). */
    uint32_t         fit;
    /* The process-wide compressor (gzip_shared(), lz4_shared()). */
    gzip_ctx *gz;
    lz4_ctx  *lz;

    uint32_t    attempt;
    uint64_t    sent_at;
    uint64_t    next_try_ms;
    uint64_t    batch_started_ms;
    loop_timer *timer;

    metric *m_exports;
    metric *m_cut;
    metric *m_retries;
    metric *m_bytes;
    metric *m_rejected;
} otlp_sink;

/* ------------------------------------------------------------ credential -- */

static void free_headers(char **names, char **values, uint32_t count)
{
    for (uint32_t i = 0; i < count; i++) {
        free(names[i]);
        free(values[i]);
    }
}

/* Declared early: a Secret re-read must update the gRPC client. */
static void refresh_grpc_metadata(otlp_sink *os);

/* Re-reads the headers from the Secret file: "Name: value" lines; blank and
 * '#' lines are skipped. A failed read keeps the current headers, since a
 * read racing the Secret's symlink swap must not drop authentication. Values
 * are never logged. False when nothing could be read. */
static bool load_headers(otlp_sink *os)
{
    if (!os->header_file)
        return true;

    FILE *f = fopen(os->header_file, "re");
    if (!f) {
        if (!os->secret_complained) {
            os->secret_complained = true;
            log_warn("sink %s: could not read headers from %s; keeping the ones in hand",
                     os->base.name, os->header_file);
        }
        return false;
    }

    char    *names[SINK_MAX_HEADERS]  = { 0 };
    char    *values[SINK_MAX_HEADERS] = { 0 };
    uint32_t count                    = 0;
    /* Whole lines of any length: a token runs to kilobytes, and a split line
     * would send a cut credential and read its rest as a bad line. */
    char  *line     = nullptr;
    size_t line_cap = 0;
    bool   ok       = true;

    while (count < SINK_MAX_HEADERS && getline(&line, &line_cap, f) >= 0) {
        size_t n = strlen(line);
        if (n > OTLP_HEADER_LINE_MAX) {
            /* Too long for any receiver; cut, it is another credential. */
            log_warn("sink %s: %s has a line longer than %zu bytes; keeping the headers in hand",
                     os->base.name, os->header_file, OTLP_HEADER_LINE_MAX);
            ok = false;
            break;
        }
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';
        if (n == 0 || line[0] == '#')
            continue;

        char *colon = strchr(line, ':');
        if (!colon) {
            log_warn("sink %s: %s has a line that is not \"Name: value\"; skipping it",
                     os->base.name, os->header_file);
            continue;
        }
        *colon = '\0';
        char *v = colon + 1;
        while (*v == ' ' || *v == '\t')
            v++;

        if (!(names[count] = strdup(line)) || !(values[count] = strdup(v))) {
            ok = false;
            break;
        }
        count++;
    }

    /* Say so: a header not sent looks like a wrong credential. */
    if (ok && count == SINK_MAX_HEADERS && getline(&line, &line_cap, f) >= 0)
        log_warn("sink %s: %s has more than %d headers; the rest are not being sent",
                 os->base.name, os->header_file, SINK_MAX_HEADERS);
    free(line);
    fclose(f);

    /* Built whole and swapped in: a failure part-way keeps the previous set. */
    if (!ok || count == 0) {
        free_headers(names, values, SINK_MAX_HEADERS);
        if (!os->secret_complained) {
            os->secret_complained = true;
            log_warn("sink %s: %s yielded no headers; keeping the ones in hand", os->base.name,
                     os->header_file);
        }
        return false;
    }

    free_headers(os->secret_names, os->secret_values, os->secret_count);
    memset(os->secret_names, 0, sizeof(os->secret_names));
    memset(os->secret_values, 0, sizeof(os->secret_values));
    for (uint32_t i = 0; i < count; i++) {
        os->secret_names[i]  = names[i];
        os->secret_values[i] = values[i];
    }
    os->secret_count      = count;
    os->secret_complained = false;
    refresh_grpc_metadata(os);
    return true;
}

/* Gives the gRPC client the same headers the HTTP path sends, so credentials
 * in `headers` work on both transports. */
static void refresh_grpc_metadata(otlp_sink *os)
{
    if (!os->grpc)
        return;

    os->grpc_meta_count = 0;
    for (uint32_t i = 0; i < os->header_count; i++) {
        os->grpc_meta[os->grpc_meta_count].name  = os->header_names[i];
        os->grpc_meta[os->grpc_meta_count].value = os->header_values[i];
        os->grpc_meta_count++;
    }
    for (uint32_t i = 0; i < os->secret_count; i++) {
        os->grpc_meta[os->grpc_meta_count].name  = os->secret_names[i];
        os->grpc_meta[os->grpc_meta_count].value = os->secret_values[i];
        os->grpc_meta_count++;
    }
    grpc_set_metadata(os->grpc, os->grpc_meta, os->grpc_meta_count);
}

/* --------------------------------------------------------------- encoder -- */

/* Whether text can be a proto3 string as it stands: one invalid byte makes a
 * strict parser reject the whole request. ASCII is checked first; up to 16
 * bytes takes two overlapping loads and no loop. */
static inline bool text_is_ascii(const char *s, size_t n)
{
    const unsigned char *p = (const unsigned char *)s;
    if (n >= 8) {
        uint64_t w, any = 0;
        for (size_t i = 0; i + 8 <= n; i += 8) {
            memcpy(&w, p + i, sizeof(w));
            any |= w;
        }
        memcpy(&w, p + (n - 8), sizeof(w)); /* the last eight, whatever is left of them */
        return !((any | w) & UINT64_C(0x8080808080808080));
    }
    if (n >= 4) {
        uint32_t a, b;
        memcpy(&a, p, sizeof(a));
        memcpy(&b, p + (n - 4), sizeof(b));
        return !((a | b) & UINT32_C(0x80808080));
    }
    if (n >= 2) {
        uint16_t a, b;
        memcpy(&a, p, sizeof(a));
        memcpy(&b, p + (n - 2), sizeof(b));
        return !((a | b) & 0x8080u);
    }
    return n == 0 || p[0] < 0x80;
}

/* Whether text that is not all ASCII is well-formed UTF-8. */
static bool text_is_utf8_walk(const char *s, size_t n)
{
    const unsigned char *p = (const unsigned char *)s;
    size_t               i = 0;

    for (;;) {
        while (i < n && p[i] < 0x80)
            i++;
        if (i >= n)
            return true;
        size_t seq = utf8_seq_len(p + i, n - i);
        if (seq == 0)
            return false;
        i += seq;
    }
}

static inline bool text_is_utf8(const char *s, size_t n)
{
    return text_is_ascii(s, n) || text_is_utf8_walk(s, n);
}

/* The bytes with each invalid sequence replaced by U+FFFD. */
static bool text_repair(buf *out, const char *s, size_t n)
{
    const unsigned char *p = (const unsigned char *)s;

    buf_reset(out);
    for (size_t k = 0; k < n;) {
        if (p[k] < 0x80) {
            size_t run = k;
            while (run < n && p[run] < 0x80)
                run++;
            if (buf_append(out, p + k, run - k) != 0)
                return false;
            k = run;
            continue;
        }
        size_t seq = utf8_seq_len(p + k, n - k);
        if (seq == 0) {
            if (buf_append(out, "\xEF\xBF\xBD", 3) != 0)
                return false;
            k++;
            continue;
        }
        if (buf_append(out, p + k, seq) != 0)
            return false;
        k += seq;
    }
    return true;
}

/* An attribute cut to fit, for the record being encoded. */
static void field_cut(otlp_sink *os)
{
    os->enc_cuts++;
}

/* An attribute with an agent-chosen key: only the value came from outside, so
 * only it is cut and repaired (into its own buffer). */
static int put_named_attr(otlp_sink *os, buf *b, uint32_t field, const char *key, size_t klen,
                          const char *val, size_t vlen)
{
    if (vlen > OTLP_ATTR_MAX) {
        vlen = utf8_cut(val, vlen, OTLP_ATTR_MAX);
        field_cut(os);
    }
    if (!text_is_utf8(val, vlen)) {
        if (!text_repair(&os->fixup_val, val, vlen))
            return -1;
        val  = os->fixup_val.p;
        vlen = os->fixup_val.len;
    }
    return otlp_put_kv(b, field, key, klen, val, vlen);
}

/* An attribute with both halves made safe. A bad key from a log line is
 * repaired, not dropped: an attribute that vanished is one nobody looks for. */
static int put_attr(otlp_sink *os, buf *b, uint32_t field, const char *key, size_t klen,
                    const char *val, size_t vlen)
{
    if (klen > OTLP_ATTR_MAX) {
        klen = utf8_cut(key, klen, OTLP_ATTR_MAX);
        field_cut(os);
    }
    if (!text_is_utf8(key, klen)) {
        if (!text_repair(&os->fixup_key, key, klen))
            return -1;
        key  = os->fixup_key.p;
        klen = os->fixup_key.len;
    }
    return put_named_attr(os, b, field, key, klen, val, vlen);
}

/* Literal key, C-string value; empty values are left out. */
#define PUT_LIT(os, b, field, key, val)                                                        \
    (((val) && *(val)) ? put_named_attr((os), (b), (field), "" key, sizeof(key) - 1, (val),     \
                                        strlen(val))                                           \
                       : 0)

/* One group's Resource: what is true of the file, not the line. */
static bool build_resource(otlp_sink *os, const record *r)
{
    const source *src = r->src;
    buf          *b   = &os->resource;
    const uint32_t F  = OTLP_F_RESOURCE_ATTRIBUTES;

    buf_reset(b);

    if (PUT_LIT(os, b, F, OTLP_RES_K8S_NAMESPACE, src->pod.namespace_) != 0 ||
        PUT_LIT(os, b, F, OTLP_RES_K8S_POD, src->pod.pod) != 0 ||
        PUT_LIT(os, b, F, OTLP_RES_K8S_POD_UID, src->pod.pod_uid) != 0 ||
        PUT_LIT(os, b, F, OTLP_RES_K8S_CONTAINER, src->pod.container) != 0 ||
        PUT_LIT(os, b, F, OTLP_RES_K8S_NODE, os->node) != 0 ||
        PUT_LIT(os, b, F, OTLP_RES_K8S_CLUSTER, os->cluster) != 0)
        return false;

    /* Backends index by service.name (else "unknown_service"): the app label,
     * else the container name, which is always present. */
    const char *service = src->workload[WL_APP];
    if (!service || !*service)
        service = src->pod.container;
    if (PUT_LIT(os, b, F, OTLP_RES_SERVICE_NAME, service) != 0 ||
        PUT_LIT(os, b, F, OTLP_RES_SERVICE_NS, src->pod.namespace_) != 0 ||
        PUT_LIT(os, b, F, OTLP_RES_SERVICE_INST, src->workload[WL_INSTANCE]) != 0)
        return false;

    /* app and instance are already service.name and service.instance.id. */
    if (PUT_LIT(os, b, F, OTLP_RES_COMPONENT, src->workload[WL_COMPONENT]) != 0)
        return false;

    /* The pod's enrich.fields, where the conventions put pod labels. */
    const char *fname, *fval;
    size_t      nlen, vlen;
    for (uint32_t n = 0; source_field_at(src, n, &fname, &nlen, &fval, &vlen); n++) {
        char         key[sizeof(POD_FIELD_OTLP_PREFIX) + RECORD_PLAIN_MAX];
        const size_t plen = sizeof(POD_FIELD_OTLP_PREFIX) - 1;
        if (nlen > RECORD_PLAIN_MAX)
            return false;
        memcpy(key, POD_FIELD_OTLP_PREFIX, plen);
        memcpy(key + plen, fname, nlen);
        if (put_attr(os, b, F, key, plen + nlen, fval, vlen) != 0)
            return false;
    }

    for (uint32_t i = 0; i < os->attr_count; i++) {
        if (put_attr(os, b, F, os->attr_names[i], strlen(os->attr_names[i]), os->attr_values[i],
                     strlen(os->attr_values[i])) != 0)
            return false;
    }
    return true;
}

/* Whether a lifted field is one of the names a trace or span id goes by. */
static bool name_in(const key_name *names, size_t count, const char *key, size_t klen)
{
    for (size_t i = 0; i < count; i++) {
        if (names[i].len == klen && memcmp(names[i].name, key, klen) == 0)
            return true;
    }
    return false;
}

/* The marks are agent-written ASCII: nothing to repair or cut. */
static bool put_marks(buf *b, const record *r, bool cut)
{
    const uint32_t F = OTLP_F_ATTRIBUTES;

    if ((r->truncated || cut) && otlp_put_kv(b, F, A_LOG_RECORD_ RECORD_MARK_TRUNCATED,
                                    sizeof(A_LOG_RECORD_ RECORD_MARK_TRUNCATED) - 1, "true",
                                    4) != 0)
        return false;
    if (r->reassembled && otlp_put_kv(b, F, A_LOG_RECORD_ RECORD_MARK_REASSEMBLED,
                                      sizeof(A_LOG_RECORD_ RECORD_MARK_REASSEMBLED) - 1, "true",
                                      4) != 0)
        return false;
    if (r->line_count > 1) {
        char n[24];
        int  len = snprintf(n, sizeof(n), "%u", r->line_count);
        if (len > 0 && otlp_put_kv(b, F, A_LOG_RECORD_ RECORD_MARK_JOINED,
                                   sizeof(A_LOG_RECORD_ RECORD_MARK_JOINED) - 1, n,
                                   (size_t)len) != 0)
            return false;
    }
    return true;
}

/* log.iostream and log.file.path, encoded when the file or stream changes and
 * copied after. Keyed like a group, by source and serial. */
static bool file_attrs(otlp_sink *os, const record *r)
{
    const source *src = r->src;
    if (os->attrs_src == src && os->attrs_serial == src->serial && os->attrs_stream == r->stream)
        return true;

    /* Cleared first, so a failure part-way cannot leave a half-built memo. */
    os->attrs_src = nullptr;
    buf_reset(&os->attrs);
    /* The stream name is the agent's own; the path is made safe like a line. */
    const char *stream = log_stream_name(r->stream);
    if (otlp_put_kv(&os->attrs, OTLP_F_ATTRIBUTES, A_LOG_STREAM, sizeof(A_LOG_STREAM) - 1, stream,
                    strlen(stream)) != 0)
        return false;
    if (PUT_LIT(os, &os->attrs, OTLP_F_ATTRIBUTES, A_LOG_FILE, src->path) != 0)
        return false;
    os->attrs_src    = src;
    os->attrs_serial = src->serial;
    os->attrs_stream = r->stream;
    return true;
}

/* Whether a record's body goes in the request. `line`: always. `message`:
 * unless it repeats the lifted fields, i.e. fields were lifted, no parser
 * named a message, and the fields hold the whole line. A record without
 * fields always keeps its body. */
static bool body_sent(const otlp_sink *os, const record *r)
{
    bool redundant = r->field_count > 0 && !r->msg_parsed && !r->lift_incomplete;
    return r->msg_len && (os->body_mode == SINK_BODY_LINE ||
                          (os->body_mode == SINK_BODY_MESSAGE && !redundant));
}

/* A record's encoded weight without its body, generously: attributes capped
 * at OTLP_ATTR_MAX and tripled for repair, plus the file attributes, marks,
 * ids and framing. Under a megabyte at PARSE_MAX_FIELDS. */
static uint64_t weight_without_body(const record *r)
{
    uint64_t          w = 1024 + 2 * (24 + 6 * (uint64_t)OTLP_ATTR_MAX);
    record_field_iter it;
    log_field         f;
    record_fields_begin(r, &it);
    while (record_field_next(&it, &f)) {
        size_t k = f.key_len < OTLP_ATTR_MAX ? f.key_len : OTLP_ATTR_MAX;
        size_t v = f.val_len < OTLP_ATTR_MAX ? f.val_len : OTLP_ATTR_MAX;
        w += 24 + 3 * (uint64_t)(k + v);
    }
    return w;
}

/* How much body goes for a record too heavy for a request on its own:
 * SIZE_MAX (all) when it fits or no body is sent, otherwise what fits beside
 * the rest, cut at a character boundary. */
static size_t body_that_fits(const otlp_sink *os, const record *r, bool repair)
{
    if (!body_sent(os, r))
        return SIZE_MAX;
    uint64_t rest = weight_without_body(r);
    uint64_t room = rest < OTLP_MAX_REQUEST ? (OTLP_MAX_REQUEST - rest) / (repair ? 3 : 1) : 0;
    if (room >= r->msg_len)
        return SIZE_MAX;
    return utf8_cut(r->msg, r->msg_len, (size_t)room);
}

/* One LogRecord as an OTLP_F_LOG_RECORDS field. pb_begin_big suits a record;
 * never use it for a group, whose body is the whole batch. */
static bool encode_record(otlp_sink *os, buf *b, const record *r, bool repair, size_t keep)
{
    size_t m;
    if (pb_begin_big(b, OTLP_F_LOG_RECORDS, &m) != 0)
        return false;

    if (pb_fixed64(b, OTLP_F_TIME_UNIX_NANO, r->ts_ns) != 0)
        return false;
    if (r->severity != LOG_SEV_UNKNOWN) {
        if (pb_uint64(b, OTLP_F_SEVERITY_NUMBER, otlp_severity_number(r->severity)) != 0)
            return false;
        if (pb_string(b, OTLP_F_SEVERITY_TEXT, log_severity_name(r->severity)) != 0)
            return false;
    }

    /* The body (body_sent), as much of it as goes (body_that_fits). */
    bool cut = keep < r->msg_len;
    if (body_sent(os, r) && (!cut || keep)) {
        const char *msg  = r->msg;
        size_t      mlen = cut ? keep : r->msg_len;
        if (repair) {
            if (!text_repair(&os->fixup_val, msg, mlen))
                return false;
            msg  = os->fixup_val.p;
            mlen = os->fixup_val.len;
        }
        if (otlp_put_any_string(b, OTLP_F_BODY, msg, mlen) != 0)
            return false;
    }

    if (!put_marks(b, r, cut))
        return false;
    if (!file_attrs(os, r) || buf_append(b, os->attrs.p, os->attrs.len) != 0)
        return false;

    uint8_t trace[OTLP_TRACE_ID_LEN], span[OTLP_SPAN_ID_LEN];
    bool    have_trace = false, have_span = false;

    record_field_iter it;
    log_field         f;
    const bool        plain = r->keys_plain;
    record_fields_begin(r, &it);
    while (record_field_next(&it, &f)) {
        if (f.key_len == 0)
            continue;
        /* A stated null is an absent attribute (without lift_nulls, text). */
        if (os->lift_nulls && log_field_is_null(f.val, f.val_len))
            continue;

        /* A valid trace id goes in the typed field, linking log and trace;
         * an invalid one stays an ordinary attribute. */
        if (!have_trace && name_in(TRACE_KEYS, _Countof(TRACE_KEYS), f.key, f.key_len) &&
            otlp_hex_id(f.val, f.val_len, trace, sizeof(trace))) {
            have_trace = true;
            continue;
        }
        if (!have_span && name_in(SPAN_KEYS, _Countof(SPAN_KEYS), f.key, f.key_len) &&
            otlp_hex_id(f.val, f.val_len, span, sizeof(span))) {
            have_span = true;
            continue;
        }

        /* A plain name (record.keys_plain) is short ASCII; no repair needed. */
        int rc = plain
                     ? put_named_attr(os, b, OTLP_F_ATTRIBUTES, f.key, f.key_len, f.val, f.val_len)
                     : put_attr(os, b, OTLP_F_ATTRIBUTES, f.key, f.key_len, f.val, f.val_len);
        if (rc != 0)
            return false;
    }

    if (have_trace && pb_bytes(b, OTLP_F_TRACE_ID, trace, sizeof(trace)) != 0)
        return false;
    if (have_span && pb_bytes(b, OTLP_F_SPAN_ID, span, sizeof(span)) != 0)
        return false;

    return pb_end_big(b, m) == 0;
}

/* Bytes of records per ResourceLogs piece. A large group goes as several
 * ResourceLogs with the same Resource, so it is never held whole. Each piece
 * is as large as can be with its Resource still in the compressor's window
 * (64 KB lz4, 32 KB gzip): 0.8% more bytes for lz4, none for gzip. */
static constexpr size_t OTLP_PIECE_LZ4  = (size_t)48 << 10;
static constexpr size_t OTLP_PIECE_GZIP = (size_t)24 << 10;
static constexpr size_t OTLP_PIECE_NONE = (size_t)48 << 10;

/* Records are encoded straight into the request (compressor window or body)
 * after room for the ResourceLogs head, whose lengths come later. The room is
 * a guess from `expect`; piece_close() corrects it. */
static size_t piece_open(otlp_sink *os, buf *w, uint64_t expect)
{
    size_t records = expect < os->piece ? (size_t)expect : os->piece;
    size_t head    = otlp_group_head_size(os->scope.len, os->resource.len, records);
    if (buf_reserve(w, head) != 0)
        return SIZE_MAX;
    w->len += head;
    return head;
}

/* Writes the head into its room and hands the piece to the compressor. A
 * wrong guess moves the records: the only copy on this path. */
static bool piece_close(otlp_sink *os, buf *w, size_t start, size_t room)
{
    size_t records = w->len - start - room;
    size_t head    = otlp_group_head_size(os->scope.len, os->resource.len, records);
    if (head != room) {
        if (head > room && buf_reserve(w, head - room) != 0)
            return false;
        memmove(w->p + start + head, w->p + start + room, records);
        w->len = start + head + records;
    }
    otlp_group_head_write(w->p + start, os->scope.p, os->scope.len, os->resource.p,
                          os->resource.len, records);
    os->raw_len += head + records;
    return os->codec == SINK_COMPRESS_LZ4    ? lz4_stream_take(os->lz, &os->packed) == 0
           : os->codec == SINK_COMPRESS_GZIP ? gzip_stream_take(os->gz, &os->packed) == 0
                                             : true;
}

/* Compressed once here, not in send_batch: retries resend the same bytes. */
static bool encode_batch(otlp_sink *os)
{
    buf_reset(&os->body);
    buf_reset(&os->packed);
    os->raw_len = 0;
    /* The estimate sizes how much of its match table a compressor clears. */
    size_t hint = (size_t)os->est_bytes;
    buf   *w    = &os->body;
    if (os->codec == SINK_COMPRESS_LZ4) {
        if (lz4_stream_begin(os->lz, &os->packed, hint) != 0)
            return false;
        w = lz4_stream_room(os->lz);
    } else if (os->codec == SINK_COMPRESS_GZIP) {
        if (gzip_stream_begin(os->gz, &os->packed, hint) != 0)
            return false;
        w = gzip_stream_room(os->gz);
    }

    for (uint32_t gi = 0; gi < os->group_count; gi++) {
        otlp_group *g = &os->groups[gi];
        if (g->head < 0)
            continue;

        os->enc_cuts = 0;
        if (!build_resource(os, os->recs[g->head]))
            return false;
        uint32_t resource_cuts = os->enc_cuts;

        /* The admitted estimate, scaled by how the last request came out. */
        uint64_t expect = g->est * os->fit / 1024;
        size_t   start  = w->len;
        size_t   room   = piece_open(os, w, expect);
        if (room == SIZE_MAX)
            return false;
        for (int i = g->head; i >= 0; i = os->next[i]) {
            os->enc_cuts = resource_cuts;
            if (!encode_record(os, w, os->recs[i], os->repair[i], os->keep[i]))
                return false;
            os->fcut[i] = os->enc_cuts < UINT8_MAX ? (uint8_t)os->enc_cuts : UINT8_MAX;
            size_t written = w->len - start - room;
            if (written >= os->piece && os->next[i] >= 0) {
                expect = expect > written ? expect - written : 0;
                if (!piece_close(os, w, start, room))
                    return false;
                start = w->len;
                if ((room = piece_open(os, w, expect)) == SIZE_MAX)
                    return false;
            }
        }
        if (!piece_close(os, w, start, room))
            return false;
    }

    if (os->est_bytes) {
        uint64_t fit = (uint64_t)os->raw_len * 1024 / os->est_bytes;
        os->fit      = fit < 64 ? 64 : fit > 1024 ? 1024 : (uint32_t)fit;
    }
    if (os->codec == SINK_COMPRESS_NONE)
        return true;
    return os->codec == SINK_COMPRESS_LZ4 ? lz4_stream_end(os->lz, &os->packed) == 0
                                          : gzip_stream_end(os->gz, &os->packed) == 0;
}

/* ----------------------------------------------------------------- batch -- */

static constexpr int GROUP_BATCH_FULL = -1;

/* The group for a record, or GROUP_BATCH_FULL. A Resource has no size limit
 * and may be empty, so every record can be placed. */
static int group_index_for(otlp_sink *os, const record *r)
{
    if (os->last_group < os->group_count && os->groups[os->last_group].src == r->src &&
        os->groups[os->last_group].serial == r->src->serial)
        return (int)os->last_group;
    for (uint32_t i = 0; i < os->group_count; i++) {
        if (os->groups[i].src == r->src && os->groups[i].serial == r->src->serial) {
            os->last_group = i;
            return (int)i;
        }
    }
    if (os->group_count == OTLP_MAX_GROUPS) {
        os->groups_full = true;
        return GROUP_BATCH_FULL;
    }
    otlp_group *g = &os->groups[os->group_count];
    g->src        = r->src;
    g->serial     = r->src->serial;
    g->head = g->tail = -1;
    g->est            = 0;
    os->last_group    = os->group_count;
    return (int)os->group_count++;
}

static void batch_append(otlp_sink *os, record *r, int gi, bool repair, size_t keep,
                         uint64_t est)
{
    otlp_group *g = &os->groups[gi];
    uint32_t    i = os->rec_count++;

    g->est += est;
    os->recs[i]   = r;
    os->next[i]   = -1;
    os->repair[i] = repair;
    os->keep[i]   = keep;
    if (g->tail < 0)
        g->head = (int)i;
    else
        os->next[g->tail] = (int)i;
    g->tail = (int)i;
}

/* A record's expected encoded size, generous on purpose: an underestimate
 * makes a request the receiver rejects whole. The field term is framing. */
static uint64_t record_estimate(const record *r, bool *repair)
{
    uint64_t est = record_footprint(r) + (uint64_t)r->field_count * 24 + 256;
    /* Repair writes three bytes for each invalid one. */
    *repair = !text_is_utf8(r->msg, r->msg_len);
    if (*repair)
        est += 2 * (uint64_t)r->msg_len;
    return est;
}

/* The batch is settled: count what its records had cut. */
static void cuts_settled(otlp_sink *os)
{
    for (uint32_t i = 0; i < os->rec_count; i++)
        metric_add(os->base.m.fields_cut, os->fcut[i]);
}

static void batch_release(otlp_sink *os)
{
    for (uint32_t i = 0; i < os->rec_count; i++)
        record_release(os->recs[i]);
    os->rec_count   = 0;
    os->rec_bytes   = 0;
    os->est_bytes   = 0;
    os->group_count = 0;
    os->groups_full = false;
    os->est_full    = false;
    buf_reset(&os->body);
    buf_reset(&os->packed);
}

/* ------------------------------------------------------------------ send -- */

/* No callback: the timer only gives the loop a deadline. */
static void arm_timer(otlp_sink *os, uint64_t delay_ms)
{
    loop_timer_set(os->loop, os->timer, delay_ms);
}

static void otlp_http_done(void *ud, const http_response *r);
static void otlp_grpc_done(void *ud, const grpc_response *r);

/* How a debug line says what a request went out as. */
static const char *codec_said(sink_compression c)
{
    return c == SINK_COMPRESS_GZIP ? " gzipped" : c == SINK_COMPRESS_LZ4 ? " lz4" : "";
}

static void send_batch(otlp_sink *os)
{
    os->state   = OTLP_INFLIGHT;
    os->sent_at = sink_attempt_started(&os->base);
    bool        packed   = os->codec != SINK_COMPRESS_NONE;
    const char *wire     = packed ? os->packed.p : os->body.p;
    size_t      wire_len = packed ? os->packed.len : os->body.len;
    log_debug("sink %s: exporting %u record(s) in %u group(s), %zu byte(s)%s", os->base.name,
              os->rec_count, os->group_count, wire_len, codec_said(os->codec));
    /* Wake while the request is out, so the transport enforces its deadline. */
    arm_timer(os, 1000);

    if (os->use_grpc) {
        if (!grpc_call(os->grpc, os->path, nullptr, wire, wire_len, otlp_grpc_done, os)) {
            log_warn("sink %s: could not start the export", os->base.name);
            sink_attempt_unsent(&os->base);
            grpc_response failed = { .ok      = false,
                                     .error   = "the call could not be started",
                                     .failure = NET_FAIL_LOCAL };
            otlp_grpc_done(os, &failed);
        }
        return;
    }

    http_header hdrs[3 + 2 * SINK_MAX_HEADERS];
    size_t      nh = 0;

    hdrs[nh++] = (http_header){ "Content-Type", "application/x-protobuf" };
    if (packed)
        hdrs[nh++] = (http_header){ "Content-Encoding",
                                    os->codec == SINK_COMPRESS_LZ4 ? "lz4" : "gzip" };
    for (uint32_t i = 0; i < os->header_count; i++)
        hdrs[nh++] = (http_header){ os->header_names[i], os->header_values[i] };
    for (uint32_t i = 0; i < os->secret_count; i++)
        hdrs[nh++] = (http_header){ os->secret_names[i], os->secret_values[i] };

    if (!http_request(os->http, "POST", os->path, hdrs, nh, wire, wire_len, otlp_http_done,
                      os)) {
        log_warn("sink %s: could not start the export", os->base.name);
        sink_attempt_unsent(&os->base);
        http_response failed = { .ok      = false,
                                 .error   = "the request could not be started",
                                 .failure = NET_FAIL_LOCAL };
        otlp_http_done(os, &failed);
    }
}

/* `why` is what the attempt came back with, on the line an operator reads: a
 * receiver that is down and one that is slow look the same without it. */
static void schedule_retry(otlp_sink *os, uint64_t now_ms, uint64_t retry_after_ms,
                           const char *why)
{
    os->attempt++;
    metric_inc(os->m_retries);

    uint64_t delay = retry_after_ms;
    if (delay == 0) {
        unsigned shift = os->attempt - 1 > 6 ? 6 : os->attempt - 1;
        delay          = (uint64_t)OTLP_BACKOFF_BASE << shift;
        if (delay > OTLP_BACKOFF_MAX)
            delay = OTLP_BACKOFF_MAX;
        /* Jitter, so agents do not all return at once. */
        uint64_t spread = delay / 2;
        delay           = delay - spread / 2 + (now_ms % (spread + 1));
    }

    os->state       = OTLP_BACKOFF;
    os->next_try_ms = now_ms + delay;
    arm_timer(os, delay);

    if (os->attempt == 1 || os->attempt % OTLP_COMPLAIN_EVERY == 0)
        log_warn("sink %s: attempt %u for %u record(s) failed (%s), retrying in %" PRIu64
                 "ms (stuck for %" PRIu64 "s)",
                 os->base.name, os->attempt, os->rec_count, why, delay,
                 (now_ms - os->batch_started_ms) / 1000);
    else
        log_debug("sink %s: attempt %u for %u record(s) failed (%s), retrying in %" PRIu64 "ms",
                  os->base.name, os->attempt, os->rec_count, why, delay);
}

/* A rejected credential is held and retried, though the specification calls
 * 401 and 403 permanent: the header is wrong, not the records, and a Secret
 * rotation or config change fixes it. Logged once per outage. */
static void credentials_refused(otlp_sink *os, const char *what)
{
    if (!os->auth_complained) {
        os->auth_complained = true;
        if (os->header_file)
            log_warn("sink %s: the receiver refused our credentials (%s); re-reading %s before "
                     "every attempt until they are accepted",
                     os->base.name, what, os->header_file);
        else
            log_warn("sink %s: the receiver refused our credentials (%s); holding %u record(s) "
                     "until they are accepted -- the headers are literals in the "
                     "configuration, so changing them is a restart",
                     os->base.name, what, os->rec_count);
    }
    if (os->header_file)
        (void)load_headers(os);
}

/* -------------------------------------------------------------- response -- */

/* Settles the whole batch: a partial success is final. Rejected records count
 * as dropped, never as sent. */
static void settle_batch(otlp_sink *os, const void *body, size_t body_len)
{
    otlp_result res;

    if (!otlp_response_read(body, body_len, &res)) {
        /* The status said it was taken; resending would duplicate. Count it
         * delivered, unverified. Warned once until a response can be read. */
        log_msg(os->unreadable_said ? LOG_DEBUG : LOG_WARN,
                "sink %s: could not read the export response for %u record(s) (%zu byte(s)); "
                "counting them as delivered",
                os->base.name, os->rec_count, body_len);
        os->unreadable_said = true;
        metric_add(os->base.m.unverified, os->rec_count);
        sink_count_sent(&os->base, os->rec_count);
        return;
    }
    os->unreadable_said = false;

    uint64_t rejected = res.rejected;
    if (rejected > os->rec_count) {
        /* More than were sent: trust the batch size, the one number we know. */
        log_warn("sink %s: the receiver refused %" PRIu64 " record(s) out of %u sent",
                 os->base.name, rejected, os->rec_count);
        rejected = os->rec_count;
    }

    sink_count_sent(&os->base, os->rec_count - (uint32_t)rejected);
    if (rejected) {
        sink_dropped(&os->base, SINK_DROP_REJECTED, rejected);
        metric_add(os->m_rejected, (uint32_t)rejected);
        log_warn("sink %s: the receiver accepted the request and refused %" PRIu64
                 " of %u record(s)%s%s",
                 os->base.name, rejected, os->rec_count, res.message[0] ? ": " : "",
                 res.message);
    } else if (res.message[0]) {
        /* A message with nothing rejected is only a note. */
        log_debug("sink %s: the receiver accepted %u record(s) with a note: %s", os->base.name,
                  os->rec_count, res.message);
    }
}

/* The receiver took the batch but the response was not read in full, so any
 * rejections are unknown. Resending would duplicate: count it delivered,
 * unverified, not as a failure. */
static void settle_unread(otlp_sink *os, const char *how)
{
    metric_add(os->base.m.unverified, os->rec_count);
    log_warn("sink %s: the receiver took %u record(s) %s; any it refused are counted as "
             "delivered",
             os->base.name, os->rec_count, how);
    sink_count_sent(&os->base, os->rec_count);
}

static void batch_delivered(otlp_sink *os, uint64_t now_ms)
{
    for (uint32_t i = 0; i < os->rec_count; i++) {
        if (os->keep[i] >= os->recs[i]->msg_len)
            continue;
        char who[SOURCE_DESCRIBE_MAX];
        metric_inc(os->m_cut);
        log_warn("sink %s: a record from %s went with %zu of its %zu bytes of body, cut to fit "
                 "the %u bytes a request may weigh",
                 os->base.name, source_describe(os->recs[i]->src, who, sizeof who), os->keep[i],
                 (size_t)os->recs[i]->msg_len, OTLP_MAX_REQUEST);
    }
    cuts_settled(os);
    sink_ceiling_taken(&os->ceiling, os->base.name, now_ms);
    metric_inc(os->m_exports);
    metric_add(os->m_bytes, os->codec != SINK_COMPRESS_NONE ? os->packed.len : os->body.len);
    if (os->attempt)
        log_info("sink %s: recovered after %u attempt(s), %u record(s) delivered",
                 os->base.name, os->attempt, os->rec_count);

    /* Measured before batch_release resets the buffer. Keep twice the room
     * recent exports needed (buffers grow by doubling), plus the stream's
     * slack when compressed, or the buffer is remade every export. */
    bool   packed   = os->codec != SINK_COMPRESS_NONE;
    size_t most     = buf_recent_most(&os->exported, packed ? os->packed.len : os->body.len);
    size_t raw_most = buf_recent_most(&os->raw_recent, os->raw_len);
    if (os->codec == SINK_COMPRESS_GZIP)
        most += gzip_stream_slack(raw_most);
    else if (os->codec == SINK_COMPRESS_LZ4)
        most += lz4_stream_slack(raw_most);
    size_t keep = 2 * most;

    batch_release(os);
    buf_shrink(packed ? &os->packed : &os->body, keep);

    os->state           = OTLP_IDLE;
    os->attempt         = 0;
    os->auth_complained = false;
    (void)now_ms;
}

/* A too-large request of several records is not their fault: something in
 * the path takes less. They go back, in order, ahead of the queue, and are
 * resent in requests of half the size, which is remembered. False for a
 * single record or when there is no memory to set them aside. */
static bool batch_halved(otlp_sink *os, const char *why)
{
    if (os->rec_count < 2)
        return false;
    if (!os->back && !(os->back = calloc(os->batch_entries, sizeof(*os->back))))
        return false;

    uint32_t waiting = os->back_count - os->back_at;
    uint32_t n       = os->rec_count;
    if (waiting + n > os->batch_entries)
        return false; /* cannot be: what waits and what is in hand were one batch */
    memmove(os->back + n, os->back + os->back_at, waiting * sizeof(*os->back));
    memcpy(os->back, os->recs, n * sizeof(*os->back));
    os->back_at    = 0;
    os->back_count = n + waiting;

    uint64_t was = os->est_bytes;
    sink_ceiling_refused(&os->ceiling, was, now_mono_ms());
    metric_inc(os->base.m.split);
    log_warn("sink %s: a request of %u record(s), about %llu bytes, was refused as too large "
             "(%s); they go again in requests of about %llu bytes at most",
             os->base.name, n, (unsigned long long)was, why,
             (unsigned long long)os->ceiling.bytes);

    /* Emptied without releasing: every record is in `back` now. */
    os->rec_count   = 0;
    os->rec_bytes   = 0;
    os->est_bytes   = 0;
    os->group_count = 0;
    os->groups_full = false;
    os->est_full    = false;
    buf_reset(&os->body);
    buf_reset(&os->packed);
    os->state   = OTLP_IDLE;
    os->attempt = 0;
    arm_timer(os, 1);
    return true;
}

/* The one record of a request that was called too large. */
static void record_too_large(otlp_sink *os, const char *why)
{
    char who[SOURCE_DESCRIBE_MAX];
    sink_refused(&os->base, loop_now_ms(os->loop), os->rec_count,
                 "sink %s: a record from %s was refused as too large on its own (%s); it is "
                 "dropped",
                 os->base.name, source_describe(os->recs[0]->src, who, sizeof who), why);
    sink_dropped(&os->base, SINK_DROP_TOO_LARGE, os->rec_count);
    cuts_settled(os);
    batch_release(os);
    os->state   = OTLP_IDLE;
    os->attempt = 0;
    arm_timer(os, 1);
}

/* Resent in halves, or dropped if one record. A batch that cannot be set
 * aside (out of memory) is dropped as unsendable, not as too large. */
static void request_too_large(otlp_sink *os, const char *why)
{
    if (os->rec_count < 2) {
        record_too_large(os, why);
        return;
    }
    if (batch_halved(os, why))
        return;
    log_error("sink %s: a request of %u record(s) was refused as too large (%s), and could "
              "not be set aside to go again in halves; dropping them",
              os->base.name, os->rec_count, why);
    sink_failed(&os->base, SINK_ERR_LOCAL);
    sink_dropped(&os->base, SINK_DROP_UNENCODABLE, os->rec_count);
    batch_release(os);
    os->state   = OTLP_IDLE;
    os->attempt = 0;
    arm_timer(os, 1);
}

static void batch_refused(otlp_sink *os, const char *why)
{
    sink_refused(&os->base, loop_now_ms(os->loop), os->rec_count,
                 "sink %s: the receiver refused %u record(s): %s", os->base.name, os->rec_count,
                 why);
    sink_dropped(&os->base, SINK_DROP_REJECTED, os->rec_count);
    cuts_settled(os);
    batch_release(os);
    os->state   = OTLP_IDLE;
    os->attempt = 0;
}

static void otlp_http_done(void *ud, const http_response *r)
{
    otlp_sink *os  = ud;
    uint64_t   now = now_mono_ms();
    sink_attempt_done(&os->base, now);

    /* A response not read in full still has its status (http.h); what is
     * lost, for a 2xx, is which records were rejected (settle_unread). */
    bool          unread = !r->ok && r->unread;
    http_response heard;
    char          heard_text[192];
    r = http_response_heard(r, &heard, heard_text, sizeof(heard_text));

    /* Any 2xx, not just the specification's 200: Loki's OTLP endpoint
     * responds 204. No body means no partial_success: nothing rejected. */
    if (r->ok && r->status >= 200 && r->status < 300) {
        log_debug("sink %s: the receiver took %u record(s) after %llums", os->base.name,
                  os->rec_count, (unsigned long long)(now - os->sent_at));
        if (unread) {
            char how[256];
            snprintf(how, sizeof(how), "with HTTP %d and %.*s", r->status, (int)r->body_len,
                     r->body);
            settle_unread(os, how);
        } else {
            settle_batch(os, r->body, r->body_len);
        }
        batch_delivered(os, now);
        return;
    }

    sink_failed(&os->base, r->ok ? sink_error_of_status(r->status) : sink_error_of_net(r->failure));

    char        reason[384];
    const char *why = http_response_reason(r, reason, sizeof(reason));

    if (r->ok && (r->status == 401 || r->status == 403)) {
        credentials_refused(os, why);
        schedule_retry(os, now, r->retry_after_ms, why);
        return;
    }

    /* A redirect concerns the url, not the batch: held like an outage, the
     * retry line naming the target, so a wrong http:// url loses nothing. */
    bool redirect = r->ok && r->status >= 300 && r->status < 400;
    if (r->ok && r->status == 413) {
        request_too_large(os, why);
        return;
    }
    if (r->ok && !redirect && !otlp_http_retryable(r->status)) {
        /* Everything else the specification calls permanent. */
        char what[512];
        int  n = (int)(r->body_len > 300 ? 300 : r->body_len);
        snprintf(what, sizeof(what), "HTTP %d: %.*s", r->status, n, r->body ? r->body : "");
        batch_refused(os, what);
        return;
    }

    schedule_retry(os, now, r->retry_after_ms, why);
}

static void otlp_grpc_done(void *ud, const grpc_response *r)
{
    otlp_sink *os  = ud;
    uint64_t   now = now_mono_ms();
    sink_attempt_done(&os->base, now);

    if (r->ok && r->code == GRPC_OK) {
        log_debug("sink %s: the receiver took %u record(s) after %llums", os->base.name,
                  os->rec_count, (unsigned long long)(now - os->sent_at));
        if (r->oversize)
            settle_unread(os, "over gRPC with an answer not read in full (too long to read)");
        else
            settle_batch(os, r->body, r->body_len);
        batch_delivered(os, now);
        return;
    }

    sink_failed(&os->base, r->ok ? sink_error_of_grpc(r->code) : sink_error_of_net(r->failure));

    char        reason[384];
    const char *why = grpc_response_reason(r, reason, sizeof(reason));

    /* Same reasoning as the HTTP path above. */
    if (r->ok && grpc_code_is_auth(r->code)) {
        credentials_refused(os, why);
        schedule_retry(os, now, r->retry_after_ms, why);
        return;
    }

    if (grpc_response_too_large(r)) {
        request_too_large(os, why);
        return;
    }
    if (r->ok && !otlp_grpc_retryable(r->code, r->retry_after_ms != 0)) {
        batch_refused(os, why);
        return;
    }

    schedule_retry(os, now, r->retry_after_ms, why);
}

/* ------------------------------------------------------------------ tick -- */

static bool otlp_tick(sink *s, uint64_t now_ms)
{
    otlp_sink *os = (otlp_sink *)s;

    if (os->use_grpc)
        grpc_tick(os->grpc, now_ms);
    else
        http_tick(os->http, now_ms);

    if (os->state == OTLP_INFLIGHT) {
        arm_timer(os, 1000);
        return false;
    }
    if (os->state == OTLP_BACKOFF) {
        if (now_ms < os->next_try_ms) {
            /* The timer runs on the loop's clock and this on its own: if
             * woken a few ms early, re-arm for the rest. */
            arm_timer(os, os->next_try_ms - now_ms);
            return false;
        }
        send_batch(os);
        return false;
    }

    while (os->rec_count < os->batch_entries && os->rec_bytes < os->batch_bytes) {
        /* Records set aside by a too-large request go first: taken first. */
        bool    waited = os->back_at < os->back_count;
        record *r      = waited ? os->back[os->back_at] : rqueue_peek(&s->q);
        if (!r)
            break;

        bool     repair;
        uint64_t est  = record_estimate(r, &repair);
        size_t   keep = SIZE_MAX;
        if (est > OTLP_MAX_REQUEST) {
            /* Too heavy for any request: it goes alone with as much body as
             * fits, rather than block the queue or be dropped. */
            keep = body_that_fits(os, r, repair);
            est  = OTLP_MAX_REQUEST;
        }
        /* Stop before the ceiling rather than learn it from a rejection; the
         * record stays queued for the next batch. */
        if (os->rec_count && os->est_bytes + est > os->ceiling.bytes) {
            /* and mark the batch full, so it does not wait out its timeout. */
            os->est_full = true;
            break;
        }

        int gi = group_index_for(os, r);
        if (gi == GROUP_BATCH_FULL)
            break;

        if (os->rec_count == 0)
            os->first_added_ms = now_ms;
        os->rec_bytes += record_footprint(r);
        os->est_bytes += est;
        if (waited) {
            if (++os->back_at == os->back_count)
                os->back_at = os->back_count = 0;
            batch_append(os, r, gi, repair, keep, est);
        } else {
            batch_append(os, rqueue_pop(&s->q), gi, repair, keep, est);
        }
    }

    if (os->rec_count == 0) {
        os->flush_now = false;
        if (os->body.cap || os->packed.cap) {
            uint64_t left = sink_rest_left(s, now_ms);
            if (left) {
                arm_timer(os, left);
            } else {
                size_t held = os->body.cap + os->packed.cap + gzip_rest(os->gz) + lz4_rest(os->lz);
                log_debug("sink %s: nothing to send; returning the %zu bytes of batch buffers",
                          s->name, held);
                buf_free(&os->body);
                buf_free(&os->packed);
            }
        }
        return false;
    }
    sink_stirred(s);

    bool full = os->rec_count >= os->batch_entries || os->rec_bytes >= os->batch_bytes ||
                os->est_bytes >= os->ceiling.bytes || os->est_full || os->groups_full ||
                os->flush_now;
    if (!full && now_ms - os->first_added_ms < os->batch_timeout_ms) {
        arm_timer(os, os->batch_timeout_ms - (now_ms - os->first_added_ms));
        return false;
    }

    if (!encode_batch(os)) {
        log_error("sink %s: could not encode %u record(s); dropping them", s->name,
                  os->rec_count);
        sink_failed(s, SINK_ERR_LOCAL);
        sink_dropped(s, SINK_DROP_UNENCODABLE, os->rec_count);
        batch_release(os);
        return false;
    }

    os->attempt          = 0;
    os->batch_started_ms = now_ms;
    os->flush_now        = false;
    send_batch(os);
    return false;
}

/* ------------------------------------------------------------- lifecycle -- */

static void otlp_put_down(sink *s)
{
    otlp_sink *os = (otlp_sink *)s;
    sink_put_down(s, os->recs, os->rec_count, "in flight");
    os->rec_count = 0;
    if (os->back_count > os->back_at)
        sink_put_down(s, os->back + os->back_at, os->back_count - os->back_at, "set aside");
    os->back_at = os->back_count = 0;
}

static void otlp_destroy(sink *s)
{
    otlp_sink *os = (otlp_sink *)s;
    free(os->back);

    if (os->timer)
        loop_timer_cancel(os->loop, os->timer);
    http_free(os->http);
    grpc_free(os->grpc);
    free(os->recs);
    free(os->next);
    free(os->repair);
    free(os->keep);
    free(os->fcut);
    free(os->cluster);
    free(os->header_file);
    free_headers(os->header_names, os->header_values, os->header_count);
    free_headers(os->secret_names, os->secret_values, os->secret_count);
    free_headers(os->attr_names, os->attr_values, os->attr_count);
    buf_free(&os->scope);
    buf_free(&os->attrs);
    buf_free(&os->resource);
    buf_free(&os->fixup_key);
    buf_free(&os->fixup_val);
    buf_free(&os->body);
    buf_free(&os->packed);
    free(os);
}

static void otlp_flush(sink *s)
{
    ((otlp_sink *)s)->flush_now = true;
}

/* Not quiet until the batch in hand has been acknowledged: those records have
 * left the queue but their offsets have not been checkpointed. */
static bool otlp_quiet(const sink *s)
{
    const otlp_sink *os = (const otlp_sink *)s;
    return os->rec_count == 0 && os->back_at == os->back_count;
}

static bool otlp_retrying(const sink *s)
{
    const otlp_sink *os = (const otlp_sink *)s;
    return os->rec_count > 0 && os->attempt > 0;
}

static unsigned otlp_waits(const sink *s)
{
    const otlp_sink *os = (const otlp_sink *)s;
    if (otlp_quiet(s))
        return SINK_WAIT_NOTHING;
    if (os->rec_count > 0 && os->attempt > 0)
        return sink_wait_failed(s);
    return os->state == OTLP_INFLIGHT ? SINK_WAIT_REQUEST : SINK_WAIT_BATCH;
}

/* The oldest of the batch in hand and the records set aside. */
static bool otlp_oldest(const sink *s, uint32_t *read_ms)
{
    const otlp_sink *os  = (const otlp_sink *)s;
    bool             any = false;
    if (os->back_at < os->back_count) {
        *read_ms = os->back[os->back_at]->read_ms;
        any      = true;
    }
    if (os->rec_count > 0 && (!any || (int32_t)(os->recs[0]->read_ms - *read_ms) < 0)) {
        *read_ms = os->recs[0]->read_ms;
        any      = true;
    }
    return any;
}

/* See sink_vtable.check. */
static bool otlp_check(const sink *s, char *why, size_t why_len)
{
    const otlp_sink *os = (const otlp_sink *)s;
#define FAIL(...)                                                                              \
    do {                                                                                       \
        snprintf(why, why_len, __VA_ARGS__);                                                   \
        return false;                                                                          \
    } while (0)
    uint32_t waiting = os->back_count - os->back_at;
    if (os->rec_count > os->batch_entries || os->back_at > os->back_count ||
        os->back_count > os->batch_entries || waiting + os->rec_count > os->batch_entries)
        FAIL("%u record(s) in hand and [%u, %u) set aside, in a batch of %u", os->rec_count,
             os->back_at, os->back_count, os->batch_entries);
    if (os->group_count > OTLP_MAX_GROUPS)
        FAIL("%u groups", os->group_count);

    uint64_t est = 0, footprint = 0;
    uint32_t threaded = 0;
    for (uint32_t gi = 0; gi < os->group_count; gi++) {
        const otlp_group *g    = &os->groups[gi];
        int               last = -1;
        for (int i = g->head; i >= 0; i = os->next[i]) {
            if ((uint32_t)i >= os->rec_count || i <= last)
                FAIL("group %u threads record %d after %d of %u", gi, i, last, os->rec_count);
            if (os->recs[i]->src != g->src)
                FAIL("group %u threads record %d, of another file", gi, i);
            last = i;
            threaded++;
        }
        if (last != g->tail)
            FAIL("group %u ends at %d, its tail says %d", gi, last, g->tail);
        est += g->est;
    }
    for (uint32_t i = 0; i < os->rec_count; i++)
        footprint += record_footprint(os->recs[i]);
    if (threaded != os->rec_count)
        FAIL("%u record(s) threaded of %u", threaded, os->rec_count);
    if (est != os->est_bytes)
        FAIL("est_bytes %llu, the groups' %llu", (unsigned long long)os->est_bytes,
             (unsigned long long)est);
    if (footprint != os->rec_bytes)
        FAIL("rec_bytes %llu, the records' %llu", (unsigned long long)os->rec_bytes,
             (unsigned long long)footprint);
    if (os->ceiling.bytes > OTLP_MAX_REQUEST)
        FAIL("request ceiling %llu", (unsigned long long)os->ceiling.bytes);
    if (os->rec_count > 1 && os->est_bytes > os->ceiling.bytes)
        FAIL("%u record(s) at %llu bytes past the ceiling of %llu", os->rec_count,
             (unsigned long long)os->est_bytes, (unsigned long long)os->ceiling.bytes);
    if (os->fit < 64 || os->fit > 1024)
        FAIL("fit %u", os->fit);
#undef FAIL
    return true;
}

/* A further lane starts from the ceiling the first has learned. */
static void otlp_adopt(sink *s, sink *first)
{
    ((otlp_sink *)s)->ceiling = ((otlp_sink *)first)->ceiling;
}

static const sink_vtable OTLP_VTABLE = {
    .type     = "otlp",
    .adopt    = otlp_adopt,
    .tick     = otlp_tick,
    .put_down = otlp_put_down,
    .destroy  = otlp_destroy,
    .quiet    = otlp_quiet,
    .flush    = otlp_flush,
    .retrying = otlp_retrying,
    .waits    = otlp_waits,
    .oldest   = otlp_oldest,
    .check    = otlp_check,
};

/* The gRPC method, which is a path like any other on the wire. */
#define OTLP_GRPC_METHOD "/opentelemetry.proto.collector.logs.v1.LogsService/Export"

static bool dup_pairs(char **names, char **values, uint32_t *count, const sink_kv *src,
                      uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        names[i]  = strdup(src[i].name);
        values[i] = strdup(src[i].value);
        /* Counted first: a half-allocated pair must still be freed. */
        (*count)++;
        if (!names[i] || !values[i])
            return false;
    }
    return true;
}

sink *sink_otlp_new(const sink_config *sc, evloop *l, const char *node)
{
    char     host[256], path[512];
    bool     tls  = false;
    uint16_t port = 0;

    if (!http_parse_url(sc->url, &tls, host, sizeof(host), &port, path, sizeof(path))) {
        log_error("sink %s: \"%s\" is not a usable url; expected http://host:port/path",
                  sc->name, sc->url ? sc->url : "");
        return nullptr;
    }
    if (tls && !conn_tls_available()) {
        log_error("sink %s: %s needs TLS, which this build does not have", sc->name, sc->url);
        return nullptr;
    }

    otlp_sink *os = calloc(1, sizeof(*os));
    if (!os)
        return nullptr;

    os->loop            = l;
    os->use_grpc        = sc->grpc;
    sink_ceiling_init(&os->ceiling, OTLP_MAX_REQUEST);
    /* gzip unless turned off: a request repeats every attribute key on every
     * record, and uncompressed is 3 to 20 times larger (docs/config.md). */
    os->codec = sc->compression == SINK_COMPRESS_DEFAULT ? SINK_COMPRESS_GZIP : sc->compression;
    if (os->codec == SINK_COMPRESS_GZIP && !(os->gz = gzip_shared()))
        goto fail;
    if (os->codec == SINK_COMPRESS_LZ4 && !(os->lz = lz4_shared()))
        goto fail;
    os->piece = os->codec == SINK_COMPRESS_LZ4    ? OTLP_PIECE_LZ4
                : os->codec == SINK_COMPRESS_GZIP ? OTLP_PIECE_GZIP
                                                  : OTLP_PIECE_NONE;
    os->fit   = 1024;
    os->body_mode        = sc->body_mode;
    os->lift_nulls       = sc->lift_nulls;
    os->batch_entries    = sc->batch_entries;
    os->batch_bytes      = sc->batch_bytes;
    os->batch_timeout_ms = sc->batch_timeout_ms;
    str_copy(os->node, sizeof(os->node), node ? node : "");

    /* The default path when the url names only the endpoint: both
     * ".../v1/logs" and a bare "host:4318" are common. */
    if (os->use_grpc)
        str_copy(os->path, sizeof(os->path), OTLP_GRPC_METHOD);
    else if (strcmp(path, "/") == 0)
        str_copy(os->path, sizeof(os->path), "/v1/logs");
    else
        str_copy(os->path, sizeof(os->path), path);

    if (sc->cluster && !(os->cluster = strdup(sc->cluster)))
        goto fail;
    if (sc->header_file && !(os->header_file = strdup(sc->header_file)))
        goto fail;
    if (!dup_pairs(os->header_names, os->header_values, &os->header_count, sc->headers,
                   sc->header_count))
        goto fail;
    if (!dup_pairs(os->attr_names, os->attr_values, &os->attr_count, sc->resource_attributes,
                   sc->resource_attr_count))
        goto fail;

    os->recs   = calloc(sc->batch_entries, sizeof(*os->recs));
    os->next   = calloc(sc->batch_entries, sizeof(*os->next));
    os->repair = calloc(sc->batch_entries, sizeof(*os->repair));
    os->keep   = calloc(sc->batch_entries, sizeof(*os->keep));
    os->fcut   = calloc(sc->batch_entries, sizeof(*os->fcut));
    if (!os->recs || !os->next || !os->repair || !os->keep || !os->fcut)
        goto fail;

    if (otlp_put_scope(&os->scope, "logagent", LOGAGENT_VERSION) != 0)
        goto fail;

    if (os->use_grpc) {
        grpc_config gcfg = {
            .host               = host,
            .port               = port,
            .tls                = tls,
            .ca_file            = sc->ca_file,
            .insecure           = sc->insecure,
            .connect_timeout_ms = 10000,
            .request_timeout_ms = (uint32_t)sc->timeout_ms,
            .idle_timeout_ms    = (uint32_t)sc->idle_timeout_ms,
            .max_response_bytes = OTLP_MAX_RESPONSE,
        };
        os->grpc = grpc_new(l, &gcfg);
        if (!os->grpc) {
            log_error("sink %s: this build cannot speak gRPC", sc->name);
            goto fail;
        }
        /* gRPC declares gzip in its own frame, not Content-Encoding; the
         * message is compressed here either way. */
        if (os->codec == SINK_COMPRESS_GZIP)
            grpc_set_encoding(os->grpc, "gzip");
    } else {
        http_config hcfg = {
            .host               = host,
            .port               = port,
            .tls                = tls,
            .ca_file            = sc->ca_file,
            .insecure           = sc->insecure,
            .connect_timeout_ms = 10000,
            .request_timeout_ms = (uint32_t)sc->timeout_ms,
            .idle_timeout_ms    = (uint32_t)sc->idle_timeout_ms,
            .max_response_bytes = OTLP_MAX_RESPONSE,
        };
        os->http = http_new(l, &hcfg);
        if (!os->http)
            goto fail;
    }

    os->timer = loop_timer_new(l, nullptr, nullptr);
    if (!os->timer)
        goto fail;

    if (!sink_init(&os->base, sc->name, &OTLP_VTABLE, sc->queue_records, sc->queue_bytes))
        goto fail;

    /* After sink_init, which names the sink in warnings. A missing file is not
     * fatal: the Secret may still be mounting, and a rejection re-reads it. */
    (void)load_headers(os);
    refresh_grpc_metadata(os);

    os->m_exports = metrics_series(
        metrics_define("logagent_otlp_exports_total", METRIC_COUNTER,
                       "Export requests the receiver accepted.", "sink"),
        os->base.name);
    os->m_cut = metrics_series(
        metrics_define("logagent_otlp_records_cut_total", METRIC_COUNTER,
                       "Records sent with part of their body left out, to fit the 3 MiB the "
                       "sink allows a request.",
                       "sink"),
        os->base.name);
    os->m_retries = metrics_series(
        metrics_define("logagent_otlp_retries_total", METRIC_COUNTER,
                       "Export attempts that will be tried again.", "sink"),
        os->base.name);
    os->m_bytes = metrics_series(
        metrics_define("logagent_otlp_sent_bytes_total", METRIC_COUNTER,
                       "Request bytes the receiver accepted.", "sink"),
        os->base.name);
    os->m_rejected = metrics_series(
        metrics_define("logagent_otlp_records_rejected_total", METRIC_COUNTER,
                       "Records the receiver accepted a request for and then refused.", "sink"),
        os->base.name);

    log_info("sink %s: exporting to %s over OTLP/%s%s%s", sc->name, sc->url,
             os->use_grpc ? "gRPC" : "HTTP",
             os->codec == SINK_COMPRESS_GZIP  ? ", gzipped"
             : os->codec == SINK_COMPRESS_LZ4 ? ", lz4"
                                              : "",
             tls ? "" : " (plain HTTP)");
    return &os->base;

fail:
    if (os->timer)
        loop_timer_cancel(l, os->timer);
    http_free(os->http);
    grpc_free(os->grpc);
    free(os->recs);
    free(os->next);
    free(os->repair);
    free(os->keep);
    free(os->fcut);
    free(os->cluster);
    free(os->header_file);
    free_headers(os->header_names, os->header_values, os->header_count);
    free_headers(os->secret_names, os->secret_values, os->secret_count);
    free_headers(os->attr_names, os->attr_values, os->attr_count);
    buf_free(&os->scope);
    buf_free(&os->attrs);
    free(os);
    return nullptr;
}
