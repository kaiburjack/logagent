/* sink_otlp.c -- OpenTelemetry logs, over OTLP/HTTP or OTLP/gRPC.
 *
 *   records --> group by source --> ResourceLogs --> protobuf --> http or grpc
 *                     |                  |
 *                     |                  +-- Resource: k8s.*, service.*
 *                     +-- one group per (file, workload generation)
 *
 * One sink, many destinations. OTLP is what a collector speaks and what every
 * vendor behind one accepts, so this is the sink that reaches Grafana Cloud,
 * Honeycomb, Datadog, Splunk and the rest without one of them being named
 * anywhere in this file.
 *
 * TWO TRANSPORTS, ONE MESSAGE. OTLP/HTTP posts an ExportLogsServiceRequest to
 * /v1/logs as application/x-protobuf; OTLP/gRPC sends the identical bytes to
 * LogsService/Export. So the encoder is written once and only the send and
 * the answer differ. HTTP is the default because it is the one every build
 * can speak: gRPC needs nghttp2, and config.c refuses `transport: grpc`
 * without it rather than quietly downgrading.
 *
 * WHAT MAKES THIS SINK DIFFERENT from the other three:
 *
 * 1. The request is *grouped*. ResourceLogs carries one Resource and the
 *    records that share it, so a batch spanning two containers is two groups
 *    -- and the pod identity is written once per group rather than once per
 *    record. That is the Loki sink's problem exactly, and this is the Loki
 *    sink's answer: recs[] in arrival order, next[] threading each group, and
 *    the group resolved *before* the record leaves the queue.
 *
 * 2. Nothing is settled per record. A partial success names how many records
 *    were refused and never which, and the specification says not to retry it
 *    -- so a batch is delivered, dropped, or tried again whole. That is
 *    Loki's shape, not the Elasticsearch sink's.
 *
 * 3. The request has a hard ceiling. A collector's OTLP receiver takes 4 MiB
 *    by default, and it is *its* setting, not ours. So admission stops on an
 *    estimate of the encoded size rather than on the record footprint alone,
 *    which is what keeps a request under a limit we cannot see.
 *
 * Everything else -- the state machine, the backoff, the flush, the ownership
 * rules -- is the Loki sink's shape, deliberately.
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

/* Groups held in one batch. Beyond this the batch goes early rather than
 * growing: a group costs its whole Resource block on the wire, and a node
 * rarely has more than a few dozen live containers. */
static constexpr int OTLP_MAX_GROUPS = 64;

/* The receiver's limit is 4 MiB by default and belongs to the receiver, so
 * this sits under it with room for the estimate below to be wrong. A record
 * heavier than this on its own goes alone, with as much of its body as fits
 * (body_that_fits). */
static constexpr unsigned OTLP_MAX_REQUEST = 3u * 1024 * 1024;

/* A response is a count and a sentence. Anything larger is a receiver that has
 * misunderstood us, and reading it would not help. */
static constexpr unsigned OTLP_MAX_RESPONSE = 64u * 1024;

static constexpr unsigned OTLP_BACKOFF_BASE = 500u;
static constexpr unsigned OTLP_BACKOFF_MAX  = 30000u;
static constexpr int OTLP_COMPLAIN_EVERY    = 10;

/* The longest line a header file may hold. A bearer token from an identity
 * provider runs to a few kilobytes; past sixteen no receiver takes the
 * header it would make. */
static constexpr size_t OTLP_HEADER_LINE_MAX = 16u * 1024u;

/* An attribute value past this is cut on a UTF-8 boundary. Same reasoning as
 * the Elasticsearch sink's: a runaway field should cost its own value and not
 * the batch it travels in. */
static constexpr int OTLP_ATTR_MAX = 1024;

/* Resource attributes, from the OpenTelemetry semantic conventions. Every one
 * of these is Stable in the registry -- deliberately, because a sink that
 * emitted a name still under development would have to be changed under the
 * dashboards built on it. */
#define A_K8S_NAMESPACE "k8s.namespace.name"
#define A_K8S_POD       "k8s.pod.name"
#define A_K8S_POD_UID   "k8s.pod.uid"
#define A_K8S_CONTAINER "k8s.container.name"
#define A_K8S_NODE      "k8s.node.name"
#define A_K8S_CLUSTER   "k8s.cluster.name"
#define A_SERVICE_NAME  "service.name"
#define A_SERVICE_NS    "service.namespace"
#define A_SERVICE_INST  "service.instance.id"

/* Record attributes. log.file.path and log.iostream are *record* attributes
 * and not resource ones -- the conventions say so, and they are right: two
 * streams of one container share a Resource and differ by these. */
#define A_LOG_FILE    "log.file.path"
#define A_LOG_STREAM  "log.iostream"
#define A_LOG_RECORD_ "log.record."

/* The names a lifted field is read as a trace or span id under. Both spellings
 * because Istio writes one and the W3C header writes the other. */
/* A name and its length, so that neither is measured for every field of
 * every record. */
typedef struct {
    const char *name;
    size_t      len;
} key_name;
#define KEY_NAME(s) { "" s, sizeof(s) - 1 }
static const key_name TRACE_KEYS[] = { KEY_NAME("trace_id"), KEY_NAME("traceId") };
static const key_name SPAN_KEYS[]  = { KEY_NAME("span_id"), KEY_NAME("spanId") };

typedef enum {
    OTLP_IDLE = 0, /* accumulating */
    OTLP_INFLIGHT, /* an export is waiting for its verdict */
    OTLP_BACKOFF,  /* an export failed; the same payload goes again later */
} otlp_state;

typedef struct {
    /* What makes two records share a Resource. The serial is process-unique
     * and moves whenever what the source encodes to changes, so it tells a
     * source struct reused at the same address for a different file from the
     * one before it, and a pod relabelled under a running batch -- which
     * changes service.name -- from itself before the relabel. The Resource is
     * built from the source when the batch is encoded, so a group that
     * outlives such a change carries the labels current at that moment. */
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

    /* Headers, owned: these point into the configuration's YAML arena, and a
     * reload frees that arena underneath a sink that is never rebuilt. */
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
    bool     unreadable_said; /* an answer that could not be read, until one can */

    /* The literal headers and the Secret's, as one borrowed list for the gRPC
     * client. Rebuilt whenever either half changes, because grpc_set_metadata
     * keeps the pointer rather than a copy. */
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
    /* Whether each record's text needs repairing before it is a proto3
     * string: asked once, by the estimate that admitted it, and read by the
     * encoder, rather than walked again there. */
    bool      *repair;
    /* How much of each record's body goes: all of it, SIZE_MAX, but for a
     * record heavier on its own than a request may be (body_that_fits). */
    size_t    *keep;
    /* What each record had cut short to fit (fields_cut) the last time the
     * batch was encoded: counted when the batch is answered for good, as
     * halving and retries encode a record again. `enc_cuts` is the tally
     * the encoder keeps for the record in hand, its group's resource first. */
    uint8_t   *fcut;
    uint32_t   enc_cuts;
    uint32_t   rec_count;
    uint64_t   rec_bytes;
    /* What the encoded request is expected to weigh. Admission stops on this
     * rather than on rec_bytes, because the receiver's limit is on the wire
     * and rec_bytes is not. */
    uint64_t   est_bytes;
    uint64_t   first_added_ms;
    otlp_group groups[OTLP_MAX_GROUPS];
    uint32_t   group_count;
    bool       groups_full;
    /* The request-size estimate said the next record would not fit. */
    bool       est_full;
    /* The group the record before went into. Records come a file at a time,
     * so it is the first place to look for the next one's. */
    uint32_t   last_group;
    /* What a request may be expected to weigh: OTLP_MAX_REQUEST, or less
     * while the receiver, or something in front of it, refuses requests that
     * large; see sink_ceiling. */
    sink_ceiling ceiling;
    /* The records of a batch that was called too large, in the order they
     * were taken: [back_at, back_count) wait to go in the requests after the
     * one in hand, ahead of anything in the queue. Made when first needed. */
    record   **back;
    uint32_t   back_at, back_count;
    bool       flush_now;

    /* The InstrumentationScope block, built once: it is the same bytes in
     * every group of every batch for the life of the process. */
    buf scope;
    /* log.iostream and log.file.path as attributes, for the file and stream
     * of the record encoded last; see file_attrs(). */
    buf           attrs;
    const source *attrs_src;
    uint32_t      attrs_serial;
    log_stream    attrs_stream;
    /* The Resource of the group being written, reused across groups within
     * a batch. */
    buf resource;
    /* An attribute's key and value, when either had to be repaired before it
     * could go into a proto3 string. Two buffers because one attribute can
     * need both at once, and the second would otherwise overwrite the first. */
    buf fixup_key;
    buf fixup_val;

    /* The request as it goes on the wire: compressed into `packed` as it is
     * encoded, so that it is never held whole uncompressed, or, sent as it
     * is, written whole into `body`. Either is kept across a retry because
     * the retry path re-sends the same bytes rather than encoding again -- a
     * buffer freed underneath one would be sending freed memory. */
    buf        body;
    buf        packed;
    size_t     raw_len;  /* the request's length uncompressed */
    buf_recent exported; /* the wire's length in the last exports */
    buf_recent raw_recent; /* raw_len in the last exports */
    /* What the request goes out as: gzip, lz4 (OTLP/HTTP only, which the
     * config holds it to) or as it is. */
    sink_compression codec;
    size_t           piece; /* see OTLP_PIECE_LZ4 */
    /* What the last request came to against what its records were admitted
     * at, in 1024ths: how much to make of an estimate when guessing how long
     * a piece will be (see piece_open). */
    uint32_t         fit;
    /* The compressor: the process's, which every sink and lane shares (see
     * gzip_shared() and lz4_shared()), so its tables and window are made once
     * for all of them. */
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

/* Defined with the rest of the transport plumbing; declared here because a
 * re-read of the Secret has to tell the gRPC client about it. */
static void refresh_grpc_metadata(otlp_sink *os);

/* The headers that came from a Secret, re-read.
 *
 * One "Name: value" per line, which is what a header is written as everywhere
 * else, so a Secret holding them reads as a header block and not as a format
 * this file invented. Blank lines and lines beginning with '#' are skipped.
 *
 * A read that fails keeps the headers already in hand rather than clearing
 * them: a mounted Secret is a symlink swap, and a read racing one must not
 * turn an authenticated sink into an unauthenticated one for as long as the
 * next rejection takes. Nothing in here is ever logged -- the file's *name*
 * is, because that is what an operator has to go and look at.
 *
 * Returns false when nothing could be read; the caller decides whether that
 * matters yet. */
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
    /* Read whole, whatever its length: a bearer token from an identity
     * provider runs to kilobytes, and a line taken in pieces is a
     * credential cut short and its remainder read as a line of its own --
     * a 401 on every push, and a complaint about a malformed line that the
     * file does not contain. */
    char  *line     = nullptr;
    size_t line_cap = 0;
    bool   ok       = true;

    while (count < SINK_MAX_HEADERS && getline(&line, &line_cap, f) >= 0) {
        size_t n = strlen(line);
        if (n > OTLP_HEADER_LINE_MAX) {
            /* Past what any receiver takes in one header. Sent, it would be
             * refused; cut, it would be a different credential. */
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

    /* A header past the limit would otherwise be a credential that is simply
     * not sent, which looks exactly like one that is wrong. Say so. */
    if (ok && count == SINK_MAX_HEADERS && getline(&line, &line_cap, f) >= 0)
        log_warn("sink %s: %s has more than %d headers; the rest are not being sent",
                 os->base.name, os->header_file, SINK_MAX_HEADERS);
    free(line);
    fclose(f);

    /* Built whole and swapped in, so a failure part-way leaves the previous
     * set intact rather than half of a new one. */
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

/* Hands the gRPC client the headers the HTTP path puts on every request.
 *
 * gRPC metadata is HTTP/2 headers, so there is no reason for the two
 * transports to differ here -- and every reason not to, since a sink that
 * ignored `headers` on one of them would send a vendor no credential and get
 * a 401 back from a configuration that looks right. */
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

/* Whether a run of bytes can go into a proto3 string as it stands.
 *
 * It has to be asked, and it has to be asked about every field: one invalid
 * byte in one line makes a strict parser reject the entire request, so a
 * single bad log line would take a thousand good ones with it. */
/* Whether s is ASCII from end to end, which nearly everything in a log is:
 * none of its bytes has the top bit set. Every body is asked this twice, for
 * its size and for its bytes, and every attribute twice, for its name and
 * its value -- and those are a dozen bytes or fewer. So there is no loop for
 * them: a string of any length up to sixteen is two loads that between them
 * cover all of it, overlapping where it is not a whole number of words. */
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

/* The same bytes with every invalid sequence replaced by U+FFFD. Only reached
 * for a line that needs it, which is why the check above is separate. */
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

/* An attribute the agent names: only its value came from outside, and only
 * the value is made safe for a proto3 string -- repaired into a buffer of its
 * own, because one bad byte makes a strict parser reject the whole request. */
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

/* One attribute, with both halves made safe for a proto3 string first.
 *
 * The key gets a buffer rather than being dropped for the reason the rest of
 * this agent drops nothing quietly: a lifted key comes from a log line, a log
 * line can hold any byte, and an attribute that vanished is one nobody will
 * go looking for. It arrives with the bad bytes marked instead. */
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

/* Shorthand for an attribute whose key is a literal and whose value is a C
 * string. Empty values are left out: an absent attribute and one set to ""
 * are different claims, and "" is almost never the one meant. */
#define PUT_LIT(os, b, field, key, val)                                                        \
    (((val) && *(val)) ? put_named_attr((os), (b), (field), "" key, sizeof(key) - 1, (val),     \
                                        strlen(val))                                           \
                       : 0)

/* The Resource for one group: everything true of the file rather than of the
 * line. Built once per group per batch -- there are at most a few dozen groups
 * against a thousand records, so this is already the memo it needs to be. */
static bool build_resource(otlp_sink *os, const record *r)
{
    const source *src = r->src;
    buf          *b   = &os->resource;
    const uint32_t F  = OTLP_F_RESOURCE_ATTRIBUTES;

    buf_reset(b);

    if (PUT_LIT(os, b, F, A_K8S_NAMESPACE, src->pod.namespace_) != 0 ||
        PUT_LIT(os, b, F, A_K8S_POD, src->pod.pod) != 0 ||
        PUT_LIT(os, b, F, A_K8S_POD_UID, src->pod.pod_uid) != 0 ||
        PUT_LIT(os, b, F, A_K8S_CONTAINER, src->pod.container) != 0 ||
        PUT_LIT(os, b, F, A_K8S_NODE, os->node) != 0 ||
        PUT_LIT(os, b, F, A_K8S_CLUSTER, os->cluster) != 0)
        return false;

    /* service.name is what an OTLP backend indexes by, and a record without
     * one lands under "unknown_service" wherever it goes. The app label is
     * the right answer when there is one; the container name is the closest
     * thing to it when there is not, and is always present. */
    const char *service = src->workload[WL_APP];
    if (!service || !*service)
        service = src->pod.container;
    if (PUT_LIT(os, b, F, A_SERVICE_NAME, service) != 0 ||
        PUT_LIT(os, b, F, A_SERVICE_NS, src->pod.namespace_) != 0 ||
        PUT_LIT(os, b, F, A_SERVICE_INST, src->workload[WL_INSTANCE]) != 0)
        return false;

    /* The remaining two workload dimensions travel under their own names --
     * app is already service.name, and instance is service.instance.id. */
    if (PUT_LIT(os, b, F, "k8s.workload.component", src->workload[WL_COMPONENT]) != 0)
        return false;

    /* The pod's own fields (enrich.fields), where the conventions have a
     * pod's labels: true of the file, as everything here is. */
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

/* The marks are pairs the agent writes itself -- its own names, "true" and a
 * count in decimal -- ASCII by construction, so they go straight into the
 * request with nothing to repair or cut. */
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

/* The two attributes every record carries that are not the line's own: which
 * stream it was written to and which file it was read from. They are the
 * same bytes for every record of one file's stream, and the path is a hundred
 * of them to check and to copy -- so they are encoded when the file or the
 * stream changes and appended as they are after that. Keyed as a group is,
 * by the source and its serial, which a source struct reused at the same
 * address does not share. */
static bool file_attrs(otlp_sink *os, const record *r)
{
    const source *src = r->src;
    if (os->attrs_src == src && os->attrs_serial == src->serial && os->attrs_stream == r->stream)
        return true;

    /* Poisoned before it is rebuilt, so that a failure part-way through
     * cannot leave half a memo looking valid. */
    os->attrs_src = nullptr;
    buf_reset(&os->attrs);
    /* The stream's name is the agent's own, and so is the attribute's; the
     * path is the filesystem's, and is made safe like a line's text. */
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

/* Whether a record's body goes in the request.
 *
 * `line` always sends the record's text; `message` sends it only when a
 * parser named one, so an access log lifted entirely into fields does not
 * also travel as the text of those same fields. `message` drops the body
 * only when keeping it would say the same thing twice: a line whose fields
 * were lifted and whose message no parser named *is* those fields written
 * out again -- when they hold all of it. A value cut at the cap, a member
 * past the last field, a repeated key: the line is then the only place the
 * rest is, and it stays.
 *
 * A line nobody parsed is the other case entirely -- its text is the only
 * thing it has, and leaving it out would turn "send less" into "lose the
 * record". A record with no fields keeps its body whatever the mode. */
static bool body_sent(const otlp_sink *os, const record *r)
{
    bool redundant = r->field_count > 0 && !r->msg_parsed && !r->lift_incomplete;
    return r->msg_len && (os->body_mode == SINK_BODY_LINE ||
                          (os->body_mode == SINK_BODY_MESSAGE && !redundant));
}

/* What a record weighs in a request without its body, as encoded: each
 * attribute's key and value cut to OTLP_ATTR_MAX and, repaired, three bytes
 * for one at most; the two of its file the same; the marks, the ids and the
 * framing, generously. PARSE_MAX_FIELDS attributes keep it under a
 * megabyte. */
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

/* How much of the body of a record heavier on its own than a request may be
 * goes with it: a line or a joined record longer than the input's default
 * caps let through, or one of bytes a repair writes three for. All of it,
 * SIZE_MAX, when the estimate that said so was only generous, or the body
 * does not go at all; otherwise as much as fits beside the rest of the
 * record, cut where a character starts, and the record goes marked as cut
 * rather than not at all. */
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

/* One LogRecord, appended to `b` as an OTLP_F_LOG_RECORDS field.
 *
 * pb_begin_big is right here and nowhere else in this file: a record is a few
 * hundred bytes to a few kilobytes, so two length bytes covers almost all of
 * them and the rare long one costs one memmove of itself. What it must not be
 * used for is the groups above it, whose bodies are the whole batch. */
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
        /* A null the line stated is an absent attribute, not the four letters
         * of one. With lifting off it can only be a genuine string. */
        if (os->lift_nulls && log_field_is_null(f.val, f.val_len))
            continue;

        /* A trace id belongs in the typed field, which is what makes a log
         * line clickable from a trace. One that is not a trace id -- wrong
         * length, not hex, all zeroes -- stays an ordinary attribute rather
         * than being dropped or written as a broken link. */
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

        /* A plain name (record.keys_plain) is ASCII and short, and needs
         * nothing done to it. */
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

/* How much of a group's records go out as one ResourceLogs of their own
 * (otlp_sink.piece). A request may hold any number of ResourceLogs with the
 * same Resource -- a receiver reads them as it would one -- so a group of
 * thousands of records goes as several, and neither it nor the request is
 * ever held whole. Each piece repeats the Resource and breaks the
 * compressor's run of matches, so a piece is as large as it can be with the
 * Resource before it still in the compressor's reach: 64 KB back for lz4, 32
 * KB for gzip. On the captured requests, against one ResourceLogs a group,
 * that comes to 0.8 per cent more bytes for lz4 and none for gzip -- gzip at
 * 48 KB would be 3 per cent, the Resource then out of reach. Uncompressed, a
 * piece costs its Resource and nothing else. */
static constexpr size_t OTLP_PIECE_LZ4  = (size_t)48 << 10;
static constexpr size_t OTLP_PIECE_GZIP = (size_t)24 << 10;
static constexpr size_t OTLP_PIECE_NONE = (size_t)48 << 10;

/* The records are encoded where the request is being written -- the
 * compressor's own window, or the body -- after room left for what a
 * ResourceLogs has before them, whose two lengths are not known until they
 * are written. The room is a guess, from `expect`, what the group's records
 * still to come are expected to come to: no more than a piece, which a piece
 * that closes on its size is at least. piece_close() settles it. */
static size_t piece_open(otlp_sink *os, buf *w, uint64_t expect)
{
    size_t records = expect < os->piece ? (size_t)expect : os->piece;
    size_t head    = otlp_group_head_size(os->scope.len, os->resource.len, records);
    if (buf_reserve(w, head) != 0)
        return SIZE_MAX;
    w->len += head;
    return head;
}

/* The ResourceLogs' head written into its room, and the piece given to the
 * compressor. A guess a byte off -- a group that comes to just under a length's
 * boundary, 128 bytes or 16 KB -- moves the records by it: the one copy this
 * path makes. */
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

/* Compressed once, here, rather than in send_batch: a retry re-sends the same
 * bytes without re-encoding, and compressing on every attempt would pay for
 * the same result each time an outage lasted. */
static bool encode_batch(otlp_sink *os)
{
    buf_reset(&os->body);
    buf_reset(&os->packed);
    os->raw_len = 0;
    /* The estimate is about what the request comes to, which sizes how much
     * of its match table a compressor clears and uses. */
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

        /* What the group comes to, from what it was admitted at and how the
         * last request came out against its own. */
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

/* Which group a record belongs to, or GROUP_BATCH_FULL when this batch has no
 * room for another. There is no third answer: unlike a Loki stream label, a
 * Resource has no size limit and no requirement to be non-empty, so there is
 * no record this sink cannot place. */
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

/* What this record is expected to weigh once encoded.
 *
 * Deliberately generous. Under-estimating means a request over the receiver's
 * limit, which is refused whole; over-estimating means a slightly smaller
 * batch, which costs nothing but a round trip. The field term is the per-
 * attribute framing -- four nested messages and their lengths. */
static uint64_t record_estimate(const record *r, bool *repair)
{
    uint64_t est = record_footprint(r) + (uint64_t)r->field_count * 24 + 256;
    /* Bytes that are not UTF-8 are repaired on the way out, and a repair
     * writes three for one: a line of binary encodes to three times its
     * footprint. An estimate that ignores that lets a batch through to the
     * receiver's request limit, which refuses it whole -- good records and
     * all. Attribute values are cut to OTLP_ATTR_MAX before repair, so the
     * body is where the difference lives. */
    *repair = !text_is_utf8(r->msg, r->msg_len);
    if (*repair)
        est += 2 * (uint64_t)r->msg_len;
    return est;
}

/* The batch is answered for good: what its records had cut is counted. */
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

/* The timer has no callback; its only job is to give the event loop a deadline
 * so a batch waiting on its timeout is not slept through. */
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
    /* Wake while the request is outstanding so the transport's tick can
     * enforce its own deadline against a server that never answers. */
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
        /* Jitter, so a cluster of agents does not come back at one instant and
         * knock over a collector that is only just recovering. */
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

/* A refused credential is held and retried, on both transports and whichever
 * setting the headers came from. The specification calls 401 and 403
 * permanent, and for a request that is wrong it is right -- but the request
 * is not what is wrong here, the header is, and a header is fixed by a Secret
 * rotation or a configuration change, after either of which these records
 * should still be here. Dropping them would be the trade the Elasticsearch
 * and Cloud Logging sinks refuse to make: logs lost over a credential that
 * has since been fixed do not come back. Said once per outage; the retry line
 * carries the status on its own schedule. */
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

/* Splits the batch between delivered and refused, from whatever the receiver
 * said about it, and settles the whole thing either way.
 *
 * A partial success is final: the specification says not to retry one, and the
 * response names a count and never which records it counted -- so there is
 * nothing to hold back even if retrying were allowed. The refused records are
 * counted as dropped, not sent, because a sink whose own metrics claim a
 * delivery that did not happen is worse than one that reports a loss. */
static void settle_batch(otlp_sink *os, const void *body, size_t body_len)
{
    otlp_result res;

    if (!otlp_response_read(body, body_len, &res)) {
        /* The status already said the receiver took it. An unreadable body
         * only means we cannot tell whether part of it was refused, and
         * sending it again would duplicate what the receiver has: a delivery
         * whose verdict was not seen, as one not read in full is
         * (settle_unread), and no failed attempt. A receiver that answers
         * every export this way is said once, until one can be read. */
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
        /* More than were sent. Nothing to do but believe the smaller number:
         * the batch is the only thing whose size we actually know. */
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
        /* A message with nothing refused is a warning about the batch, which
         * is worth saying once rather than every second. */
        log_debug("sink %s: the receiver accepted %u record(s) with a note: %s", os->base.name,
                  os->rec_count, res.message);
    }
}

/* A batch the receiver took with an answer not read in full. What is lost is
 * whether it refused some of it and why; what is known is that it took the
 * request, and sending it again would store the rest twice. A delivery, then,
 * not a failed attempt: counted as one would hold up the sink's failing
 * alert while every batch went in. */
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

    /* Read before the release, which resets the buffer: read after, it is
     * zero, and buf_shrink with a keep of zero frees outright. Each keeps the
     * room the recent exports needed (see buf_recent) -- twice it, because a
     * buffer grows by doubling to the first power of two that holds what was
     * asked of it. What the buffer the request went out from was asked for is
     * what went out, and for a compressed one the room its stream asks for
     * past that as well (*_stream_slack): leave that out and the buffer is
     * freed after every export and made again for the next. The other of the
     * two was never written, and there is nothing to keep. */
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

/* A request called too large is not its records' fault as long as there is
 * more than one of them: the receiver, or a proxy or an ingress in front of
 * it, takes less than this sink sends. The records go back to wait, in the
 * order they were taken and ahead of the queue, and go again in requests of
 * half the weight -- which is remembered. False when that cannot be done:
 * the request was one record, which is then the one thing too large, or
 * there is no memory to set the rest aside in. */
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

    /* The batch is emptied without a record being released: they are all
     * in `back` now. */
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

/* A request called too large: sent again in halves, or, one record on its
 * own, dropped as too large. A batch of more than one that cannot be set
 * aside to be halved -- memory, in practice -- is dropped as one that could
 * not be sent, which is what it is: none of its records was shown too large. */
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

    /* An answer not read in full is an answer (http.h), and its status the
     * verdict. What is lost is what it said: of a 2xx, which records, if
     * any, were refused (settle_unread). */
    bool          unread = !r->ok && r->unread;
    http_response heard;
    char          heard_text[192];
    r = http_response_heard(r, &heard, heard_text, sizeof(heard_text));

    /* Any 2xx, not just the 200 the specification requires.
     *
     * Loki's own OTLP endpoint answers 204 No Content, and it is not wrong to
     * -- there is nothing to send back. Insisting on 200 counted a delivered
     * batch as refused and dropped it, which is the worst of both: the records
     * were in Loki and the agent said they were lost. A 2xx with no body
     * simply has no partial_success to read, which is the same as one that
     * reports nothing refused. */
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

    /* A redirect is not on the specification's list either, and is not a
     * verdict on the batch at all: it is about the url. Held like an outage,
     * with the retry line naming where the receiver pointed. Dropped, an
     * ingress that answers http with "go to https" would have thrown away
     * every batch for as long as the url stayed wrong. */
    bool redirect = r->ok && r->status >= 300 && r->status < 400;
    if (r->ok && r->status == 413) {
        request_too_large(os, why);
        return;
    }
    if (r->ok && !redirect && !otlp_http_retryable(r->status)) {
        /* The specification names four retryable codes and calls everything
         * else permanent -- 400 in particular means the request will not
         * become parseable by being sent again. */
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
            /* The timer runs on the loop's clock and this on its own: woken
             * a few milliseconds early, ask again for the rest, or the retry
             * waits for whatever wakes the loop next. */
            arm_timer(os, os->next_try_ms - now_ms);
            return false;
        }
        send_batch(os);
        return false;
    }

    while (os->rec_count < os->batch_entries && os->rec_bytes < os->batch_bytes) {
        /* What a request called too large left waiting goes before anything
         * in the queue: it was taken first. */
        bool    waited = os->back_at < os->back_count;
        record *r      = waited ? os->back[os->back_at] : rqueue_peek(&s->q);
        if (!r)
            break;

        bool     repair;
        uint64_t est  = record_estimate(r, &repair);
        size_t   keep = SIZE_MAX;
        if (est > OTLP_MAX_REQUEST) {
            /* Heavier on its own than a request may be: it goes alone -- as
             * heavy as one, it starts a batch and ends it -- and with as much
             * of its body as fits. Left at the head of the queue it would
             * stop the sink for good, and dropped, the record would be gone
             * where part of it can go. */
            keep = body_that_fits(os, r, repair);
            est  = OTLP_MAX_REQUEST;
        }
        /* The request has a ceiling the receiver owns, so stop before it
         * rather than finding out from a rejection. Resolved before the pop,
         * so a record that does not fit stays in the queue for the next
         * batch. */
        if (os->rec_count && os->est_bytes + est > os->ceiling.bytes) {
            /* And say so: a batch that cannot take another record has no
             * business waiting out its timeout. */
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

/* The batch in hand, in the order its records left the queue, and what a
 * request cut in two set aside for the next: the oldest of either. */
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

/* One of several: what the first has learned of the ceiling. A lane that
 * started from the top would be refused to learn it again. */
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
        /* Counted before the check, not after: a pair whose name was
         * allocated and whose value was not is still a pair the caller has to
         * free, and a count that stopped short of it would leak the half that
         * did succeed. free_headers takes nullptr. */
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
    /* On unless it was turned off. An OTLP request repeats every attribute key
     * on every record, and not compressing it costs between three times and
     * twenty -- the spread is how full the batches are, not how good the
     * compressor is; see docs/config.md. A default that has to be discovered
     * is a default that is wrong. */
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

    /* The default OTLP/HTTP path, when the url named only the endpoint. Both
     * spellings are common in the wild -- ".../v1/logs" written out, and the
     * bare "host:4318" a collector's own documentation gives. */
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
        /* gRPC carries the same gzip, but says so in its own frame rather than
         * in a Content-Encoding header. The message is compressed here either
         * way; this only tells the client to declare it. */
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

    /* After sink_init, which is what gives the warnings inside a name. A file
     * that is not there yet is not fatal: the Secret may still be mounting,
     * and the first rejection re-reads it. */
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
