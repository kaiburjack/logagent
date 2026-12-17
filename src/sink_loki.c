/* sink_loki.c -- batches records and pushes them to Grafana Loki.
 *
 * The push API takes a snappy-compressed protobuf PushRequest over HTTP.
 * Entries are grouped into streams, one per label set, so a batch regroups
 * the interleaved records of every container before encoding.
 *
 *      queue ──> batch ──> streams{namespace,pod,container,node,stream}
 *                            └─ entries: timestamp, line, structured metadata
 *                                            ↓
 *                                    protobuf ──> snappy ──> POST
 *
 * Delivery is at-least-once: the batch holds a reference to every record
 * until Loki returns 204. Releasing them acknowledges the records to their
 * source files and lets the checkpoint advance.
 *
 * A retryable failure is re-sent forever with backoff: the queue fills, the
 * tailer stops, and the kubelet's log files become the buffer. Giving up
 * would lose data.
 */
#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "http.h"
#include "log.h"
#include "proto.h"
#include "sink.h"
#include "snappy.h"
#include "util.h"

/* Label sets in one batch; one more flushes it early. Streams per push cost
 * the server, and a node rarely runs more than a few dozen containers. */
static constexpr int LOKI_MAX_STREAMS       = 64;
static constexpr int LOKI_LABELS_MAX        = 512;
static constexpr unsigned LOKI_BACKOFF_BASE = 500u;
static constexpr unsigned LOKI_BACKOFF_MAX  = 30000u;
static constexpr int LOKI_COMPLAIN_EVERY    = 10;

/* Loki refuses, on every attempt, a push whose decoded protobuf exceeds its
 * gRPC message limit (4 MiB unless server.grpc_server_max_recv_msg_size says
 * otherwise). So admission stops at max_push_bytes, set below that limit, on
 * an estimate of the encoded size that errs high.
 *
 * An entry's wire cost beyond the record's footprint: identity metadata that
 * is not a stream label (each value bounded by Kubernetes name limits),
 * severity, marks, timestamp and framing. A bound, not a measurement. The
 * pod's enrich.fields have no length bound; entry_estimate() counts them. */
static constexpr unsigned LOKI_ENTRY_OVERHEAD = 1280;

/* What one pair of structured metadata costs beyond its name and its value:
 * the pair's tag and length, and each string's. */
static constexpr unsigned LOKI_PAIR_FRAMING = 8;

/* Floor for a lowered ceiling: a push this small that is still refused as
 * too large (a proxy returning 413 for all) is dropped like any other 4xx. */
static constexpr uint64_t LOKI_PUSH_MIN = 4096;

/* Time without a refusal before a lowered ceiling doubles once: a proxy's
 * passing 413s cost minutes, an unnamed limit one refusal every few seconds. */
static constexpr uint64_t LOKI_CEILING_CLIMB_MS = 5000;

/* Loki's protobuf, from grafana/loki pkg/push/push.proto. The golden test in
 * tests/unit/test_proto.c pins the encoder; the static_assert pins this table. */
static constexpr int PB_PUSH_STREAMS      = 1;
static constexpr int PB_STREAM_LABELS     = 1;
static constexpr int PB_STREAM_ENTRIES    = 2;
static constexpr int PB_ENTRY_TIMESTAMP   = 1;
static constexpr int PB_ENTRY_LINE        = 2;
static constexpr int PB_ENTRY_METADATA    = 3;
static constexpr int PB_LABELPAIR_NAME    = 1;
static constexpr int PB_LABELPAIR_VALUE   = 2;
static constexpr int PB_TIMESTAMP_SECONDS = 1;
static constexpr int PB_TIMESTAMP_NANOS   = 2;

static_assert(PB_PUSH_STREAMS == 1 && PB_STREAM_LABELS == 1 && PB_STREAM_ENTRIES == 2 &&
                  PB_ENTRY_TIMESTAMP == 1 && PB_ENTRY_LINE == 2 && PB_ENTRY_METADATA == 3 &&
                  PB_LABELPAIR_NAME == 1 && PB_LABELPAIR_VALUE == 2 &&
                  PB_TIMESTAMP_SECONDS == 1 && PB_TIMESTAMP_NANOS == 2,
              "these are Loki's field numbers, not ours: changing one silently files every "
              "entry under a field the server reads as something else");

/* Longest tenant id (config_loki_tenant_ok), and most tenants in one batch;
 * one more closes it, like one stream too many. */
static constexpr size_t   LOKI_TENANT_MAX  = 150;
static constexpr uint32_t LOKI_MAX_TENANTS = 32;

typedef enum {
    LOKI_IDLE = 0, /* accumulating */
    LOKI_INFLIGHT, /* a push is waiting for its response */
    LOKI_BACKOFF,  /* a push failed; the same payload goes again later */
} loki_state;

typedef struct {
    char     labels[LOKI_LABELS_MAX];
    size_t   labels_len;
    int      head, tail; /* indices into recs[], singly linked through next[] */
    uint64_t est;        /* sum of its entries' admission estimates */
    uint8_t  tenant;     /* its index in tenants[], with tenant_from */
} loki_stream;

typedef struct {
    sink         base;
    evloop      *loop;
    http_client *http;

    char  path[512]; /* the URL path, e.g. /loki/api/v1/push */
    char *tenant;
    /* tenant_from: a record's tenant is its namespace or the named
     * enrich.fields entry, else `tenant`. A push carries one tenant, so a
     * mixed batch goes as several pushes. tenants[] lists the batch's tenants.
     * The first due_count records are due (the batch when found full or old);
     * cut_push() sends them one tenant at a time, and later records wait from
     * due_ms. push_tenant is the tenant of the push in hand. tenants is
     * nullptr without tenant_from. */
    bool     tenant_ns;
    char    *tenant_field;
    size_t   tenant_field_len;
    char   (*tenants)[LOKI_TENANT_MAX + 1];
    uint32_t tenant_count;
    char     push_tenant[LOKI_TENANT_MAX + 1];
    uint32_t due_count;
    uint64_t due_ms;
    bool     tenant_warned; /* the "not a tenant id" warning is once */
    void    *part_scratch;  /* a batch's worth of the widest array, to reorder in */
    uint8_t *part_mark;
    char  node[256];
    /* Labels on every stream, in label-set form (`cluster="prod",env="live"`):
     * the cluster name and static labels. Empty when there are none. */
    char   fixed[SINK_STATIC_LABELS_TEXT + 1];
    size_t fixed_len;

    uint32_t label_mask;
    char    *label_fields[SINK_MAX_LABEL_FIELDS]; /* owned; see sink_loki_new */
    size_t   label_field_lens[SINK_MAX_LABEL_FIELDS];
    uint32_t label_field_count;
    /* parse.json.lift_nulls. Loki values are strings, so a lifted null is
     * left out; when nulls are not lifted, "null" is a string and is kept. */
    bool     lift_nulls;
    bool     unlabellable_warned; /* the "labels do not fit" warning is once */
    bool     oversized_warned;    /* and so is "no push can carry this" */
    bool     auth_complained;     /* the credential warning is once per outage */
    bool     structured_metadata;
    uint32_t batch_entries;
    uint64_t batch_bytes;
    uint64_t batch_timeout_ms;
    /* The ceiling on est_bytes: lowered when Loki refuses a push as too large,
     * climbing back toward the limit Loki named, or max_push_cfg if none was
     * named (a proxy's refusal must not pin it). */
    uint64_t max_push_bytes;
    uint64_t max_push_cfg;    /* where it started */
    uint64_t max_push_said;   /* the limit Loki itself named, or 0 */
    uint64_t last_refusal_ms; /* when a push was last refused as too large */
    uint64_t last_climb_ms;   /* when the ceiling last doubled back */

    loki_state state;

    /* The batch: a reference per record, each stream's entries linked through
     * next[] in arrival order, and each record's estimate and stream, so a
     * push can carry a prefix and re-link the rest when the ceiling drops. */
    record     **recs;
    int         *next;
    uint32_t    *est;
    uint8_t     *sidx;
    /* Values cut per record (fields_cut): lcut[] in its labels at admission,
     * fcut[] those plus its metadata when last encoded. Counted when the push
     * settles, since a retry or re-cut encodes again. `enc_cuts` counts for
     * the record being encoded. */
    uint8_t     *lcut;
    uint8_t     *fcut;
    uint32_t     enc_cuts;
    uint32_t     rec_count;
    /* Leading records in the push in hand. */
    uint32_t     send_count;
    uint64_t     rec_bytes;
    /* Expected encoded size; Loki's limit is on the wire, rec_bytes is not.
     * label_bytes is the label sets' share, sent once per push. */
    uint64_t     est_bytes;
    uint64_t     label_bytes;
    uint64_t     first_added_ms;
    loki_stream  streams[LOKI_MAX_STREAMS];
    uint32_t     stream_count;
    bool         streams_full;
    bool         est_full;  /* the estimate said the next record would not fit */
    bool         flush_now; /* upstream is blocked on us; stop waiting */

    /* Records arrive in runs from one file, so caching the last lookup makes
     * almost every stream lookup two comparisons. */
    const source *memo_src;
    log_stream    memo_stream;
    /* The cached record's labels took nothing from its fields. */
    bool          memo_fieldless;

    /* Identity-metadata pairs, encoded once per (file, stream) run. The inode
     * catches a source reused at the same address, the serial a relabel. */
    buf           id_memo;
    /* severity=NAME as an encoded pair, built once per severity. */
    buf sev_memo[LOG_SEV_FATAL + 1];
    const source *id_src;
    ino_t         id_ino;
    uint32_t      id_serial;
    log_stream    id_stream;
    /* The source's serial when the memo was taken: build_labels() reads its
     * workload strings, which the pod cache can change mid-batch. */
    uint32_t      memo_serial;
    int           memo_idx;
    /* Label values cut (fields_cut) for the last record resolved. Only label
     * fields get cut, and the memo covers only records without them. */
    uint32_t      labels_cut;

    /* The push, encoded into the stream window (stream_window()) and
     * compressed into `packed` a block at a time, never held whole
     * uncompressed. http borrows `packed` in flight; a retry resends it. */
    snappy_stream  sn;
    buf            packed;
    size_t         raw_len;    /* the push's length uncompressed */
    uint64_t       push_est;   /* its records' and labels' admission estimate */
    /* The last push's size over its admission estimate, in 1024ths; scales a
     * piece's guessed length (see piece_open). */
    uint32_t       fit;
    buf_recent     pushed;     /* packed's length in the last pushes */
    buf_recent     raw_recent; /* raw_len in the last pushes */
    /* The longest piece written between compressor takes, in this push and
     * in recent ones; it sizes the compressor's slack (snappy_stream_slack). */
    size_t         piece_most;
    buf_recent     piece_recent;

    uint32_t    attempt;
    uint64_t    sent_at;     /* when the in-flight push left, for its round trip */
    uint64_t    next_try_ms;
    uint64_t    batch_started_ms;
    loop_timer *timer;

    metric *m_batches;
    metric *m_retries;
    metric *m_bytes;
    metric *m_ceiling;
    metric *m_configured;
    /* Whether the ceiling gauges are set. They carry only the sink's name, so
     * only a sink that runs sets them, not one built for a refused reload. */
    bool ceiling_shown;
} loki_sink;

static_assert(LOKI_MAX_STREAMS <= 256, "a record's stream index is one byte");

/* ---------------------------------------------------------------- labels -- */

static int append_escaped(char *out, size_t cap, size_t at, const char *v, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        const char *esc = nullptr;
        switch (v[i]) {
        case '"':  esc = "\\\""; break;
        case '\\': esc = "\\\\"; break;
        case '\n': esc = "\\n"; break;
        case '\r': esc = "\\r"; break;
        case '\t': esc = "\\t"; break;
        default:   break;
        }
        if (esc) {
            if (at + 2 >= cap)
                return -1;
            out[at++] = esc[0];
            out[at++] = esc[1];
        } else {
            if (at + 1 >= cap)
                return -1;
            out[at++] = v[i];
        }
    }
    return (int)at;
}

static int append_label(char *out, size_t cap, size_t at, bool *first, const char *name,
                        const char *value)
{
    /* An unknown value is left out, not sent empty: an empty label is a real
     * value in Loki and would become a separate stream. */
    if (!value || !*value)
        return (int)at;

    size_t nlen = strlen(name);
    if (at + nlen + 4 >= cap)
        return -1;
    if (!*first)
        out[at++] = ',';
    *first = false;

    memcpy(out + at, name, nlen);
    at += nlen;
    out[at++] = '=';
    out[at++] = '"';

    int r = append_escaped(out, cap, at, value, strlen(value));
    if (r < 0)
        return -1;
    at = (size_t)r;

    if (at + 1 >= cap)
        return -1;
    out[at++] = '"';
    return (int)at;
}

static bool build_labels(const loki_sink *ls, const record *r, char *out, size_t cap, size_t *len,
                         bool *none, bool *from_fields, uint32_t *cut)
{
    *none        = false;
    *from_fields = false;
    *cut         = 0;
    size_t at    = 0;
    bool   first = true;
    int    v;

    if (cap < 3 + ls->fixed_len)
        return false;
    out[at++] = '{';
    if (ls->fixed_len) {
        memcpy(out + at, ls->fixed, ls->fixed_len);
        at += ls->fixed_len;
        first = false;
    }

    if (ls->label_mask & SINK_LABEL_NAMESPACE) {
        if ((v = append_label(out, cap, at, &first, "namespace", r->src->pod.namespace_)) < 0)
            return false;
        at = (size_t)v;
    }
    if (ls->label_mask & SINK_LABEL_POD) {
        if ((v = append_label(out, cap, at, &first, "pod", r->src->pod.pod)) < 0)
            return false;
        at = (size_t)v;
    }
    if (ls->label_mask & SINK_LABEL_CONTAINER) {
        if ((v = append_label(out, cap, at, &first, "container", r->src->pod.container)) < 0)
            return false;
        at = (size_t)v;
    }
    if (ls->label_mask & SINK_LABEL_POD_UID) {
        if ((v = append_label(out, cap, at, &first, "pod_uid", r->src->pod.pod_uid)) < 0)
            return false;
        at = (size_t)v;
    }
    /* The app, from the pod's label, not the path. Left out until the pod
     * cache knows it (see append_label). */
    if (ls->label_mask & SINK_LABEL_APP) {
        if ((v = append_label(out, cap, at, &first, WORKLOAD_KEYS[WL_APP],
                              r->src->workload[WL_APP])) < 0)
            return false;
        at = (size_t)v;
    }
    /* Instance and component too, only if asked: rollouts churn them and a
     * stream label is indexed for good. Otherwise they go as metadata. */
    if (ls->label_mask & SINK_LABEL_INSTANCE) {
        if ((v = append_label(out, cap, at, &first, WORKLOAD_KEYS[WL_INSTANCE],
                              r->src->workload[WL_INSTANCE])) < 0)
            return false;
        at = (size_t)v;
    }
    if (ls->label_mask & SINK_LABEL_COMPONENT) {
        if ((v = append_label(out, cap, at, &first, WORKLOAD_KEYS[WL_COMPONENT],
                              r->src->workload[WL_COMPONENT])) < 0)
            return false;
        at = (size_t)v;
    }
    if (ls->label_mask & SINK_LABEL_NODE) {
        if ((v = append_label(out, cap, at, &first, "node", ls->node)) < 0)
            return false;
        at = (size_t)v;
    }
    if (ls->label_mask & SINK_LABEL_STREAM) {
        if ((v = append_label(out, cap, at, &first, "stream", log_stream_name(r->stream))) < 0)
            return false;
        at = (size_t)v;
    }

    /* Fields from the pod (enrich.fields) or the line. A record without the
     * field gets no label, not an empty one. A pod field wins over a line
     * field of the same name: it is the agent's value, the same for every
     * line of the file. */
    for (uint32_t f = 0; f < ls->label_field_count; f++) {
        const char *pods =
            source_field(r->src, ls->label_fields[f], ls->label_field_lens[f]);
        if (pods) {
            /* Already clean; cut to a label value's maximum. */
            char   value[128];
            size_t plen = strlen(pods);
            size_t n    = utf8_cut(pods, plen, plen < sizeof(value) - 1 ? plen : sizeof(value) - 1);
            *cut += n < plen;
            memcpy(value, pods, n);
            value[n] = '\0';
            if ((v = append_label(out, cap, at, &first, ls->label_fields[f], value)) < 0)
                return false;
            at = (size_t)v;
            continue;
        }
        record_field_iter it;
        log_field         lf;
        for (record_fields_begin(r, &it); record_field_next(&it, &lf);) {
            if (lf.key_len != ls->label_field_lens[f] ||
                memcmp(lf.key, ls->label_fields[f], lf.key_len) != 0)
                continue;

            /* A null is a missing value; sending "null" would create and
             * index a stream for it. */
            if (ls->lift_nulls && log_field_is_null(lf.val, lf.val_len))
                continue;

            /* Cut on a code-point boundary: half a character in a stream
             * label may make Loki reject the whole batch. */
            char   value[128];
            size_t n = lf.val_len < sizeof(value) - 1 ? lf.val_len : sizeof(value) - 1;
            n        = utf8_cut(lf.val, lf.val_len, n);
            *cut += n < lf.val_len;
            memcpy(value, lf.val, n);
            value[n] = '\0';
            /* Loki refuses a whole push over one invalid UTF-8 byte in a
             * label, so invalid sequences and NULs become '_'. So does U+FFFD:
             * Loki's parser takes it for a decoding error, and the JSON lifter
             * writes it for a lone surrogate. */
            size_t w = 0;
            for (size_t b = 0; b < n;) {
                size_t sl = value[b] ? utf8_seq_len((const unsigned char *)value + b, n - b) : 0;
                if (sl == 0) {
                    value[w++] = '_';
                    b++;
                } else if (sl == 3 && memcmp(value + b, "\xEF\xBF\xBD", 3) == 0) {
                    value[w++] = '_';
                    b += 3;
                } else {
                    memmove(value + w, value + b, sl);
                    w += sl;
                    b += sl;
                }
            }
            value[w] = '\0';
            if ((v = append_label(out, cap, at, &first, ls->label_fields[f], value)) < 0)
                return false;
            at           = (size_t)v;
            *from_fields = true;
            break;
        }
    }

    /* Every configured label resolved to nothing. Loki rejects "{}" with a
     * 4xx, which would drop the whole batch; instead this record alone is
     * dropped, counted and logged once by the caller. */
    if (first) {
        *none = true;
        return false;
    }

    if (at + 2 > cap)
        return false;
    out[at++] = '}';
    out[at]   = '\0';
    *len      = at;
    return true;
}

/* ----------------------------------------------------------------- batch -- */

/* stream_index_for() failures. A full batch clears when it is sent; the other
 * two never do, and retrying them would loop on the queue's head record. */
static constexpr int STREAM_BATCH_FULL   = -1; /* no room for another stream in this batch */
static constexpr int STREAM_UNLABELLABLE = -2; /* this record's labels do not fit, ever */
static constexpr int STREAM_NO_LABELS    = -3; /* every label resolved to nothing, ever */

/* Whether the record has a field named like a label field, whatever its
 * value; build_labels() decides whether it becomes a label. */
static bool names_a_label_field(const loki_sink *ls, const record *r)
{
    record_field_iter it;
    log_field         lf;
    for (record_fields_begin(r, &it); record_field_next(&it, &lf);)
        for (uint32_t f = 0; f < ls->label_field_count; f++)
            if (lf.key_len == ls->label_field_lens[f] &&
                memcmp(lf.key, ls->label_fields[f], lf.key_len) == 0 &&
                /* Unless the pod has it: then the pod's value is the label. */
                !source_field(r->src, lf.key, lf.key_len))
                return true;
    return false;
}

/* The record's tenant: its own if valid, otherwise the sink's. */
static const char *tenant_for(loki_sink *ls, const record *r)
{
    const char *own = ls->tenant_ns ? r->src->pod.namespace_
                                    : source_field(r->src, ls->tenant_field, ls->tenant_field_len);
    if (own && config_loki_tenant_ok(own))
        return own;
    if (own && *own && !ls->tenant_warned) {
        ls->tenant_warned = true;
        char who[SOURCE_DESCRIBE_MAX];
        log_warn("sink %s: \"%.64s\", which %s has for a tenant, is not a tenant id Loki "
                 "takes (up to %zu letters, digits and !-_.*'()); its records go under \"%s\"",
                 ls->base.name, own, source_describe(r->src, who, sizeof who), LOKI_TENANT_MAX,
                 ls->tenant);
    }
    return ls->tenant;
}

/* The record's tenant's index in the batch, adding it if new; -1 when the
 * table is full. */
static int tenant_index_for(loki_sink *ls, const record *r)
{
    const char *t = tenant_for(ls, r);
    for (uint32_t i = 0; i < ls->tenant_count; i++)
        if (strcmp(ls->tenants[i], t) == 0)
            return (int)i;
    if (ls->tenant_count >= LOKI_MAX_TENANTS)
        return -1;
    str_copy(ls->tenants[ls->tenant_count], sizeof(ls->tenants[0]), t);
    return (int)ls->tenant_count++;
}

static int stream_index_for(loki_sink *ls, const record *r)
{
    ls->labels_cut = 0;
    /* The memo holds while a file's records share a label set. With label
     * fields two lines can differ (say, by status code), so it holds only
     * between records that both lack those fields: most containers. */
    if (ls->memo_src == r->src && ls->memo_stream == r->stream &&
        ls->memo_serial == r->src->serial && ls->memo_idx >= 0 &&
        (uint32_t)ls->memo_idx < ls->stream_count &&
        (ls->label_field_count == 0 || (ls->memo_fieldless && !names_a_label_field(ls, r))))
        return ls->memo_idx;

    char   labels[LOKI_LABELS_MAX];
    size_t len;
    bool   none, from_fields;
    if (!build_labels(ls, r, labels, sizeof(labels), &len, &none, &from_fields, &ls->labels_cut))
        return none ? STREAM_NO_LABELS : STREAM_UNLABELLABLE;

    /* The memo holds for the tenant too: a file has one namespace, and a
     * change to a pod field moves the source's serial. */
    int tenant = ls->tenants ? tenant_index_for(ls, r) : 0;
    if (tenant < 0) {
        ls->streams_full = true;
        return STREAM_BATCH_FULL;
    }

    for (uint32_t i = 0; i < ls->stream_count; i++) {
        if (ls->streams[i].labels_len == len && ls->streams[i].tenant == tenant &&
            memcmp(ls->streams[i].labels, labels, len) == 0) {
            ls->memo_src           = r->src;
            ls->memo_stream        = r->stream;
            ls->memo_serial        = r->src->serial;
            ls->memo_fieldless     = !from_fields;
            ls->memo_idx           = (int)i;
            return (int)i;
        }
    }

    if (ls->stream_count >= LOKI_MAX_STREAMS) {
        ls->streams_full = true;
        return STREAM_BATCH_FULL;
    }

    loki_stream *st = &ls->streams[ls->stream_count];
    memcpy(st->labels, labels, len + 1);
    st->labels_len = len;
    st->head = st->tail = -1;
    st->est             = 0;
    st->tenant          = (uint8_t)tenant;
    /* A stream's label set is written once per push, and counts once. */
    ls->est_bytes += len + 8;
    ls->label_bytes += len + 8;

    ls->memo_src          = r->src;
    ls->memo_stream       = r->stream;
    ls->memo_serial       = r->src->serial;
    ls->memo_fieldless    = !from_fields;
    ls->memo_idx          = (int)ls->stream_count;
    return (int)ls->stream_count++;
}

static void batch_append(loki_sink *ls, record *r, int si, uint32_t est, uint32_t cut)
{
    uint32_t     i  = ls->rec_count++;
    loki_stream *st = &ls->streams[si];

    ls->recs[i] = r;
    ls->est[i]  = est;
    ls->sidx[i] = (uint8_t)si;
    ls->lcut[i] = cut < UINT8_MAX ? (uint8_t)cut : UINT8_MAX;
    ls->next[i] = -1;
    if (st->tail < 0)
        st->head = (int)i;
    else
        ls->next[st->tail] = (int)i;
    st->tail = (int)i;
    st->est += est;

    ls->rec_bytes += record_footprint(r);
    ls->est_bytes += est;
}

static void batch_release(loki_sink *ls)
{
    for (uint32_t i = 0; i < ls->rec_count; i++)
        record_release(ls->recs[i]);

    ls->rec_count    = 0;
    ls->send_count   = 0;
    ls->rec_bytes    = 0;
    ls->est_bytes    = 0;
    ls->label_bytes  = 0;
    ls->stream_count = 0;
    ls->tenant_count = 0;
    ls->due_count    = 0;
    ls->streams_full = false;
    ls->est_full     = false;
    ls->memo_src     = nullptr;
    ls->memo_idx     = -1;
    /* The identity memo is keyed on the source's address. Releasing the batch
     * may free the source, and a new one at the same address with the same
     * inode would inherit the old pod's metadata. */
    ls->id_src       = nullptr;
    buf_reset(&ls->packed);
}

/* The push in hand is settled for good: count what its records had cut. */
static void cuts_settled(loki_sink *ls)
{
    for (uint32_t i = 0; i < ls->send_count; i++)
        metric_add(ls->base.m.fields_cut, ls->fcut[i]);
}

/* Releases the first n records (the push just settled) and re-links the rest
 * for the next push. The stream table is rebuilt in place: emptied streams
 * go, the rest keep their order. With n == rec_count this is batch_release. */
static void batch_settle(loki_sink *ls, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++)
        record_release(ls->recs[i]);

    uint32_t rest = ls->rec_count - n;
    memmove(ls->recs, ls->recs + n, rest * sizeof(*ls->recs));
    memmove(ls->est, ls->est + n, rest * sizeof(*ls->est));
    memmove(ls->sidx, ls->sidx + n, rest * sizeof(*ls->sidx));
    memmove(ls->lcut, ls->lcut + n, rest * sizeof(*ls->lcut));

    bool used[LOKI_MAX_STREAMS] = { false };
    for (uint32_t i = 0; i < rest; i++)
        used[ls->sidx[i]] = true;

    uint8_t  map[LOKI_MAX_STREAMS] = { 0 };
    uint32_t kept                  = 0;
    ls->label_bytes                = 0;
    for (uint32_t s = 0; s < ls->stream_count; s++) {
        if (!used[s])
            continue;
        if (kept != s)
            ls->streams[kept] = ls->streams[s];
        ls->streams[kept].head = ls->streams[kept].tail = -1;
        ls->streams[kept].est                         = 0;
        ls->label_bytes += ls->streams[kept].labels_len + 8;
        map[s] = (uint8_t)kept++;
    }
    ls->stream_count = kept;
    ls->streams_full = kept >= LOKI_MAX_STREAMS;

    if (ls->tenants) {
        /* Likewise for tenants: those with nothing left go. */
        bool    has[LOKI_MAX_TENANTS]  = { false };
        uint8_t tmap[LOKI_MAX_TENANTS] = { 0 };
        for (uint32_t s = 0; s < kept; s++)
            has[ls->streams[s].tenant] = true;
        uint32_t tkept = 0;
        for (uint32_t t = 0; t < ls->tenant_count; t++) {
            if (!has[t])
                continue;
            if (tkept != t)
                memcpy(ls->tenants[tkept], ls->tenants[t], sizeof(ls->tenants[0]));
            tmap[t] = (uint8_t)tkept++;
        }
        for (uint32_t s = 0; s < kept; s++)
            ls->streams[s].tenant = tmap[ls->streams[s].tenant];
        ls->tenant_count = tkept;
        /* The records sent were due. Once all due records are gone, the rest
         * arrived later and wait from due_ms. */
        ls->due_count = ls->due_count > n ? ls->due_count - n : 0;
        if (!ls->due_count && rest)
            ls->first_added_ms = ls->due_ms;
    }

    /* Re-append the rest in order, re-linking next[]. */
    ls->rec_count = 0;
    ls->rec_bytes = 0;
    ls->est_bytes = ls->label_bytes;
    for (uint32_t i = 0; i < rest; i++)
        batch_append(ls, ls->recs[i], map[ls->sidx[i]], ls->est[i], ls->lcut[i]);

    ls->send_count = 0;
    ls->est_full   = false;
    ls->memo_src   = nullptr;
    ls->memo_idx   = -1;
    ls->id_src     = nullptr; /* as in batch_release: a release may free a source */
    buf_reset(&ls->packed);
}

/* A record's admission estimate: footprint, per-entry overhead, and its pod's
 * fields, sent on every entry as metadata (up to about 2.5 KB). Fields that
 * are stream labels are counted too: the estimate errs high. */
static uint64_t entry_estimate(const loki_sink *ls, const record *r)
{
    uint64_t est = record_footprint(r) + LOKI_ENTRY_OVERHEAD;
    if (ls->structured_metadata)
        est += r->src->fields_len + (uint64_t)r->src->field_count * LOKI_PAIR_FRAMING;
    return est;
}

/* How many leading records fit under the ceiling by estimate: all unless the
 * ceiling dropped under the batch. At least one: only Loki's refusal of the
 * head record alone shows it cannot be carried. */
static uint32_t fitting_prefix(const loki_sink *ls)
{
    uint64_t budget = ls->max_push_bytes > ls->label_bytes ? ls->max_push_bytes - ls->label_bytes
                                                            : 0;
    uint64_t sum = 0;
    uint32_t n   = 0;
    while (n < ls->rec_count && sum + ls->est[n] <= budget) {
        sum += ls->est[n];
        n++;
    }
    if (n == 0 && ls->rec_count)
        n = 1;
    return n;
}

/* Drops the batch's head record: no push can carry it, and keeping it would
 * block everything behind it. Logged once. */
static void drop_head(loki_sink *ls, const char *why)
{
    if (!ls->oversized_warned) {
        ls->oversized_warned = true;
        char who[SOURCE_DESCRIBE_MAX];
        log_warn("sink %s: dropping record(s) from %s that no push can carry; %s", ls->base.name,
                 source_describe(ls->recs[0]->src, who, sizeof who), why);
    }
    /* A final refusal settles it: count what was cut to send it. */
    cuts_settled(ls);
    sink_dropped(&ls->base, SINK_DROP_TOO_LARGE, 1);
    batch_settle(ls, 1);
}

/* ---------------------------------------------------------------- encode -- */

/* Bytes a label name may hold: 1 anywhere, 2 not first, 0 never. Loki rejects
 * a whole push over one bad structured-metadata key, so JSON keys are folded
 * into this alphabet. A table, as it is read for every byte of every key. */
static const unsigned char LABEL_BYTE[256] = {
    ['0'] = 2, ['1'] = 2, ['2'] = 2, ['3'] = 2, ['4'] = 2, ['5'] = 2, ['6'] = 2,
    ['7'] = 2, ['8'] = 2, ['9'] = 2,
    ['A'] = 1, ['B'] = 1, ['C'] = 1, ['D'] = 1, ['E'] = 1, ['F'] = 1, ['G'] = 1,
    ['H'] = 1, ['I'] = 1, ['J'] = 1, ['K'] = 1, ['L'] = 1, ['M'] = 1, ['N'] = 1,
    ['O'] = 1, ['P'] = 1, ['Q'] = 1, ['R'] = 1, ['S'] = 1, ['T'] = 1, ['U'] = 1,
    ['V'] = 1, ['W'] = 1, ['X'] = 1, ['Y'] = 1, ['Z'] = 1, ['_'] = 1,
    ['a'] = 1, ['b'] = 1, ['c'] = 1, ['d'] = 1, ['e'] = 1, ['f'] = 1, ['g'] = 1,
    ['h'] = 1, ['i'] = 1, ['j'] = 1, ['k'] = 1, ['l'] = 1, ['m'] = 1, ['n'] = 1,
    ['o'] = 1, ['p'] = 1, ['q'] = 1, ['r'] = 1, ['s'] = 1, ['t'] = 1, ['u'] = 1,
    ['v'] = 1, ['w'] = 1, ['x'] = 1, ['y'] = 1, ['z'] = 1,
};

static size_t sanitize_key(const char *k, size_t len, char *out, size_t cap)
{
    size_t n = 0;
    for (size_t i = 0; i < len && n + 1 < cap; i++) {
        unsigned char cls = LABEL_BYTE[(unsigned char)k[i]];
        out[n] = (cls == 1 || (cls == 2 && n > 0)) ? k[i] : '_';
        n++;
    }
    return n;
}

/* Whether k is already a label name and needs no copy. After the first byte,
 * long keys are checked a word at a time (the last word overlapping), short
 * ones like "msg" byte by byte, which is cheaper for a few bytes. */
static bool key_is_label(const char *k, size_t len)
{
    if (len == 0 || LABEL_BYTE[(unsigned char)k[0]] != 1)
        return false;
    if (len - 1 >= sizeof(uint64_t)) {
        size_t i = 1;
        for (; i + sizeof(uint64_t) <= len; i += sizeof(uint64_t)) {
            uint64_t v;
            memcpy(&v, k + i, sizeof(v));
            if (!swar_all_label_bytes(v))
                return false;
        }
        if (i < len) {
            uint64_t v;
            memcpy(&v, k + (len - sizeof(v)), sizeof(v));
            if (!swar_all_label_bytes(v))
                return false;
        }
        return true;
    }
    for (size_t i = 1; i < len; i++)
        if (LABEL_BYTE[(unsigned char)k[i]] == 0)
            return false;
    return true;
}

/* Writes one pair with the key as given, for keys that are already label
 * names. Lengths are known up front, so one reserve and plain stores: at
 * hundreds of thousands of pairs a second, generic framing costs more. */
static bool put_metadata_raw_to(buf *b, const char *key, size_t key_len, const char *val,
                                size_t val_len)
{
    size_t body = 1 + pb_varint_size(key_len) + key_len + 1 + pb_varint_size(val_len) + val_len;
    size_t need = 1 + pb_varint_size(body) + body;
    if (buf_reserve(b, need) != 0)
        return false;
    char *p = b->p + b->len;
    *p++ = (char)((PB_ENTRY_METADATA << 3) | PB_WIRE_LEN);
    p += pb_varint_put(p, body);
    *p++ = (char)((PB_LABELPAIR_NAME << 3) | PB_WIRE_LEN);
    p += pb_varint_put(p, key_len);
    mem_copy(p, key, key_len);
    p += key_len;
    *p++ = (char)((PB_LABELPAIR_VALUE << 3) | PB_WIRE_LEN);
    p += pb_varint_put(p, val_len);
    mem_copy(p, val, val_len);
    b->len += need;
    return true;
}

/* Whether a name has a letter or digit. Loki refuses a whole push with a 500,
 * every time, over a name without one, like "_" from a JSON member or "-"
 * from a C line such as "bytes -= n". */
static bool name_says_something(const char *k, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (k[i] != '_' && LABEL_BYTE[(unsigned char)k[i]] != 0)
            return true;
    return false;
}

static bool put_metadata(buf *w, const char *key, size_t key_len, const char *val,
                         size_t val_len, bool *cut)
{
    char safe[128];
    /* A lifted key is nearly always a label name already, and is written
     * from the record's bytes with no copy. The length bound matches what
     * sanitize_key copies uncut, so both paths accept the same keys. */
    if (key_len < sizeof(safe) && key_is_label(key, key_len)) {
        if (key[0] == '_' && !name_says_something(key, key_len))
            return true;
        return put_metadata_raw_to(w, key, key_len, val, val_len);
    }

    size_t safe_len = sanitize_key(key, key_len, safe, sizeof(safe));
    if (safe_len == 0 || !name_says_something(safe, safe_len))
        return true;
    *cut = safe_len < key_len;
    return put_metadata_raw_to(w, safe, safe_len, val, val_len);
}

/* For literal keys, valid label names by construction: skipping
 * sanitize_key() saves about 9% of this sink's time. Keys from log lines go
 * through put_metadata(). */
#define put_identity_lit(w, key, val)                                                         \
    put_metadata_raw_to((w), "" key, sizeof(key) - 1, "" val, sizeof(val) - 1)

static bool put_severity(loki_sink *ls, buf *w, log_severity sev)
{
    buf *m = &ls->sev_memo[sev];
    if (m->len == 0) {
        const char *name = log_severity_name(sev);
        if (!put_metadata_raw_to(m, "severity", sizeof("severity") - 1, name, strlen(name)))
            return false;
    }
    return buf_append(w, m->p, m->len) == 0;
}

/* The identity facts not in the label set, as metadata: a few dozen bytes
 * per entry tell which pod it was, without a stream per pod. */
static bool identity_metadata(loki_sink *ls, buf *w, const record *r)
{
    /* Key lengths are compile-time constants (literals here, WORKLOAD_KEY_LENS
     * for the rest), so no strlen per entry. */
    const struct {
        uint32_t    bit;
        const char *name;
        size_t      name_len;
        const char *value;
    } FACTS[] = {
        { SINK_LABEL_NAMESPACE, "namespace", sizeof("namespace") - 1, r->src->pod.namespace_ },
        { SINK_LABEL_POD, "pod", sizeof("pod") - 1, r->src->pod.pod },
        { SINK_LABEL_CONTAINER, "container", sizeof("container") - 1, r->src->pod.container },
        { SINK_LABEL_POD_UID, "pod_uid", sizeof("pod_uid") - 1, r->src->pod.pod_uid },
        { SINK_LABEL_APP, WORKLOAD_KEYS[WL_APP], WORKLOAD_KEY_LENS[WL_APP],
          r->src->workload[WL_APP] },
        { SINK_LABEL_INSTANCE, WORKLOAD_KEYS[WL_INSTANCE], WORKLOAD_KEY_LENS[WL_INSTANCE],
          r->src->workload[WL_INSTANCE] },
        { SINK_LABEL_COMPONENT, WORKLOAD_KEYS[WL_COMPONENT], WORKLOAD_KEY_LENS[WL_COMPONENT],
          r->src->workload[WL_COMPONENT] },
        { SINK_LABEL_NODE, "node", sizeof("node") - 1, ls->node[0] ? ls->node : nullptr },
        { SINK_LABEL_STREAM, "stream", sizeof("stream") - 1, log_stream_name(r->stream) },
    };

    if (ls->id_src != r->src || ls->id_ino != r->src->ino ||
        ls->id_serial != r->src->serial || ls->id_stream != r->stream) {
        ls->id_src      = nullptr; /* poisoned until the build below succeeds */
        ls->id_memo.len = 0;
        for (size_t i = 0; i < _Countof(FACTS); i++) {
            if (ls->label_mask & FACTS[i].bit)
                continue; /* already a stream label */
            if (!FACTS[i].value || !*FACTS[i].value)
                continue;
            if (!put_metadata_raw_to(&ls->id_memo, FACTS[i].name, FACTS[i].name_len,
                                     FACTS[i].value, strlen(FACTS[i].value)))
                return false;
        }
        /* Then the pod's fields, except those label_fields made stream
         * labels. Already clean (source_resolve_fields), so written as is. */
        const char *fname, *fval;
        size_t      nlen, vlen;
        for (uint32_t n = 0; source_field_at(r->src, n, &fname, &nlen, &fval, &vlen); n++) {
            bool promoted = false;
            for (uint32_t f = 0; f < ls->label_field_count && !promoted; f++)
                promoted = ls->label_field_lens[f] == nlen &&
                           memcmp(ls->label_fields[f], fname, nlen) == 0;
            if (!promoted && !put_metadata_raw_to(&ls->id_memo, fname, nlen, fval, vlen))
                return false;
        }
        ls->id_src    = r->src;
        ls->id_ino    = r->src->ino;
        ls->id_serial = r->src->serial;
        ls->id_stream = r->stream;
    }
    return buf_append(w, ls->id_memo.p, ls->id_memo.len) == 0;
}

static bool encode_entry(loki_sink *ls, buf *w, const record *r)
{
    /* One reserve: the timestamp and line have known widths. */
    uint64_t secs  = r->ts_ns / 1000000000u;
    uint64_t nanos = r->ts_ns % 1000000000u;
    size_t   tsb   = 1 + pb_varint_size(secs) + 1 + pb_varint_size(nanos);
    size_t   head  = 1 + pb_varint_size(tsb) + tsb + 1 + pb_varint_size(r->msg_len) + r->msg_len;

    /* The length precedes the body; one byte too few means shifting the body.
     * So bound it from below first: timestamp, line, the record's fields as
     * pairs (their bytes less two per field) and the memos about to be
     * appended. pb_end_big closes or widens the gap if the guess is off. */
    size_t at_least = head;
    if (ls->structured_metadata) {
        at_least += r->blob_len - 2u * r->field_count;
        if (ls->id_src == r->src && ls->id_ino == r->src->ino &&
            ls->id_serial == r->src->serial && ls->id_stream == r->stream)
            at_least += ls->id_memo.len;
        if (r->severity != LOG_SEV_UNKNOWN)
            at_least += ls->sev_memo[r->severity].len;
    }
    const bool big = at_least >= 128;

    size_t e;
    if ((big ? pb_begin_big(w, PB_STREAM_ENTRIES, &e)
             : pb_begin(w, PB_STREAM_ENTRIES, &e)) != 0)
        return false;

    if (buf_reserve(w, head) != 0)
        return false;
    char *p = w->p + w->len;
    *p++ = (char)((PB_ENTRY_TIMESTAMP << 3) | PB_WIRE_LEN);
    p += pb_varint_put(p, tsb);
    *p++ = (char)((PB_TIMESTAMP_SECONDS << 3) | PB_WIRE_VARINT);
    p += pb_varint_put(p, secs);
    *p++ = (char)((PB_TIMESTAMP_NANOS << 3) | PB_WIRE_VARINT);
    p += pb_varint_put(p, nanos);
    *p++ = (char)((PB_ENTRY_LINE << 3) | PB_WIRE_LEN);
    p += pb_varint_put(p, r->msg_len);
    memcpy(p, r->msg, r->msg_len);
    w->len += head;

    if (ls->structured_metadata) {
        /* The line's fields first, then the agent's. Apps often log their own
         * `pod`, `node` or `container`, and Loki keeps the last of a repeated
         * name, so the agent's value wins; the app's is still sent. This is
         * Loki's behaviour, not a promise: scripts/loki-check.sh checks it
         * against a real server. */
        record_field_iter it;
        log_field         f;
        const bool        plain = r->keys_plain; /* label names already */
        for (record_fields_begin(r, &it); record_field_next(&it, &f);) {
            /* Metadata values are strings too, so a lifted null is left out. */
            if (ls->lift_nulls && log_field_is_null(f.val, f.val_len))
                continue;
            bool cut = false;
            if (!(plain ? put_metadata_raw_to(w, f.key, f.key_len, f.val, f.val_len)
                        : put_metadata(w, f.key, f.key_len, f.val, f.val_len, &cut)))
                return false;
            ls->enc_cuts += cut;
        }

        /* Facts that are not stream labels go here, so a small label set
         * narrows the index without losing information. */
        if (!identity_metadata(ls, w, r))
            return false;

        if (r->severity != LOG_SEV_UNKNOWN && !put_severity(ls, w, r->severity))
            return false;
        /* Marks, only when set: truncated, reassembled, joined. */
        if (r->truncated && !put_identity_lit(w, RECORD_MARK_TRUNCATED, "true"))
            return false;
        if (r->reassembled && !put_identity_lit(w, RECORD_MARK_REASSEMBLED, "true"))
            return false;
        if (r->joined) {
            char lines[16];
            int  n = snprintf(lines, sizeof(lines), "%u", r->line_count);
            if (n < 0 || !put_metadata_raw_to(w, "" RECORD_MARK_JOINED,
                                              sizeof(RECORD_MARK_JOINED) - 1, lines, (size_t)n))
                return false;
        }
    }

    return (big ? pb_end_big(w, e) : pb_end(w, e)) == 0;
}

/* Bytes of a stream's entries per StreamAdapter. Loki appends adapters with
 * the same labels to one stream, so a long stream goes as several, each
 * repeating its labels (about 100 bytes per 16 KB), and is never held whole. */
static constexpr size_t LOKI_PIECE = (size_t)16 << 10;

/* Begins a StreamAdapter: tag, room for its length, labels. The length is
 * guessed from `left` (the stream's remaining estimate) scaled by ls->fit,
 * at most a piece; piece_close() fixes it. */
static bool piece_open(loki_sink *ls, buf *w, const loki_stream *st, uint64_t left, size_t *start,
                       unsigned *width)
{
    size_t   labels = 1 + pb_varint_size(st->labels_len) + st->labels_len;
    uint64_t expect = left * ls->fit / 1024;
    *width = (unsigned)pb_varint_size(labels + (expect < LOKI_PIECE ? expect : LOKI_PIECE));
    *start        = w->len;
    if (buf_reserve(w, 1 + *width + labels) != 0)
        return false;
    char *p = w->p + w->len;
    *p++    = (char)((PB_PUSH_STREAMS << 3) | PB_WIRE_LEN);
    p += *width;
    *p++ = (char)((PB_STREAM_LABELS << 3) | PB_WIRE_LEN);
    p += pb_varint_put(p, st->labels_len);
    memcpy(p, st->labels, st->labels_len);
    w->len += 1 + *width + labels;
    return true;
}

/* Writes the StreamAdapter's length and hands the piece to the compressor. A
 * wrong guess moves the entries a byte or two, the only copy on this path. */
static bool piece_close(loki_sink *ls, buf *w, size_t start, unsigned width)
{
    size_t   body_at = start + 1 + width;
    size_t   body    = w->len - body_at;
    unsigned need    = (unsigned)pb_varint_size(body);
    if (need != width) {
        if (need > width && buf_reserve(w, need - width) != 0)
            return false;
        memmove(w->p + start + 1 + need, w->p + body_at, body);
        w->len = start + 1 + need + body;
    }
    pb_varint_put(w->p + start + 1, body);
    size_t piece = w->len - start;
    ls->raw_len += piece;
    if (piece > ls->piece_most)
        ls->piece_most = piece;
    return snappy_stream_take(&ls->sn, &ls->packed, w) == 0;
}

/* Encodes the first send_count records. Stream lists are in arrival order,
 * so each is walked up to the cut, and one starting past it is skipped. */
static bool encode_push(loki_sink *ls)
{
    buf_reset(&ls->packed);
    ls->raw_len    = 0;
    ls->piece_most = 0;
    uint64_t total = ls->label_bytes;
    for (uint32_t i = 0; i < ls->send_count; i++)
        total += ls->est[i];
    ls->push_est = total;
    /* The process's window: see stream_window(). */
    buf *const w = stream_window();
    buf_reset(w);
    if (w->cap > STREAM_WINDOW_KEEP)
        buf_free(w);
    if (snappy_stream_begin(&ls->sn, &ls->packed, (size_t)total) != 0)
        return false;

    for (uint32_t si = 0; si < ls->stream_count; si++) {
        loki_stream *st = &ls->streams[si];
        if (st->head < 0 || (uint32_t)st->head >= ls->send_count)
            continue;
        /* Shrinks as entries are written. A push cut to a prefix carries less,
         * so a guessed piece length may be too wide; piece_close() fixes it. */
        uint64_t left = st->est;

        size_t   start;
        unsigned width;
        if (!piece_open(ls, w, st, left, &start, &width))
            return false;
        for (int i = st->head; i >= 0 && (uint32_t)i < ls->send_count; i = ls->next[i]) {
            ls->enc_cuts = ls->lcut[i];
            if (!encode_entry(ls, w, ls->recs[i]))
                return false;
            ls->fcut[i] = ls->enc_cuts < UINT8_MAX ? (uint8_t)ls->enc_cuts : UINT8_MAX;
            left    = left > ls->est[i] ? left - ls->est[i] : 0;
            int nx  = ls->next[i];
            if (nx >= 0 && (uint32_t)nx < ls->send_count &&
                w->len - (start + 1 + width) >= LOKI_PIECE &&
                (!piece_close(ls, w, start, width) ||
                 !piece_open(ls, w, st, left, &start, &width)))
                return false;
        }
        if (!piece_close(ls, w, start, width))
            return false;
    }
    if (total) {
        uint64_t fit = (uint64_t)ls->raw_len * 1024 / total;
        ls->fit      = fit < 64 ? 64 : fit > 1024 ? 1024 : (uint32_t)fit;
    }
    return snappy_stream_end(&ls->sn, &ls->packed, w) == 0;
}

/* Reorders the first n elements of a batch array: marked ones first, then
 * the rest, each keeping their order. */
static void part_array(loki_sink *ls, void *arr, size_t elem, uint32_t n)
{
    char *in = arr, *out = ls->part_scratch;
    char *a = out;
    for (uint32_t i = 0; i < n; i++)
        if (ls->part_mark[i]) {
            memcpy(a, in + i * elem, elem);
            a += elem;
        }
    for (uint32_t i = 0; i < n; i++)
        if (!ls->part_mark[i]) {
            memcpy(a, in + i * elem, elem);
            a += elem;
        }
    memcpy(in, out, (size_t)n * elem);
}

/* With tenant_from: moves the due records of the first record's tenant to the
 * front, keeping their order, re-links the streams, and returns their count,
 * the most one push may carry. Without it the whole batch is one tenant. */
static uint32_t lead_of_one_tenant(loki_sink *ls)
{
    if (!ls->tenants)
        return ls->rec_count;
    if (ls->due_count == 0 || ls->due_count > ls->rec_count)
        ls->due_count = ls->rec_count;

    uint8_t  t     = ls->streams[ls->sidx[0]].tenant;
    uint32_t lead  = 0;
    bool     moved = false;
    for (uint32_t i = 0; i < ls->due_count; i++) {
        ls->part_mark[i] = ls->streams[ls->sidx[i]].tenant == t;
        if (ls->part_mark[i])
            moved |= i != lead++;
    }
    memcpy(ls->push_tenant, ls->tenants[t], sizeof(ls->push_tenant));
    if (!moved)
        return lead;

    part_array(ls, ls->recs, sizeof(*ls->recs), ls->due_count);
    part_array(ls, ls->est, sizeof(*ls->est), ls->due_count);
    part_array(ls, ls->sidx, sizeof(*ls->sidx), ls->due_count);
    part_array(ls, ls->lcut, sizeof(*ls->lcut), ls->due_count);

    for (uint32_t s = 0; s < ls->stream_count; s++)
        ls->streams[s].head = ls->streams[s].tail = -1;
    for (uint32_t i = 0; i < ls->rec_count; i++) {
        loki_stream *st = &ls->streams[ls->sidx[i]];
        ls->next[i]     = -1;
        if (st->tail < 0)
            st->head = (int)i;
        else
            ls->next[st->tail] = (int)i;
        st->tail = (int)i;
    }
    return lead;
}

/* Picks the next push and encodes it: the longest prefix of one tenant that
 * fits under the ceiling, at least the head record. False when there is
 * nothing to send, or encoding failed and the batch was dropped. */
static bool cut_push(loki_sink *ls)
{
    if (ls->rec_count == 0)
        return false;
    uint32_t lead  = lead_of_one_tenant(ls);
    ls->send_count = fitting_prefix(ls);
    if (ls->send_count > lead)
        ls->send_count = lead;

    if (!encode_push(ls)) {
        log_error("sink %s: could not encode %u record(s); dropping them", ls->base.name,
                  ls->rec_count);
        sink_failed(&ls->base, SINK_ERR_LOCAL);
        sink_dropped(&ls->base, SINK_DROP_UNENCODABLE, ls->rec_count);
        batch_release(ls);
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------ send -- */

/* The timer has no callback; it only gives the event loop a deadline so a
 * batch timeout or retry backoff is not slept through. tick() does the work. */
static void arm_timer(loki_sink *ls, uint64_t delay_ms)
{
    loop_timer_set(ls->loop, ls->timer, delay_ms);
}

static void loki_done(void *ud, const http_response *r);

static void send_batch(loki_sink *ls)
{
    http_header hdrs[3];
    size_t      nh = 0;

    hdrs[nh++] = (http_header){ "Content-Type", "application/x-protobuf" };
    hdrs[nh++] = (http_header){ "Content-Encoding", "snappy" };
    if (ls->tenants)
        hdrs[nh++] = (http_header){ "X-Scope-OrgID", ls->push_tenant };
    else if (ls->tenant)
        hdrs[nh++] = (http_header){ "X-Scope-OrgID", ls->tenant };

    ls->state    = LOKI_INFLIGHT;
    ls->sent_at  = sink_attempt_started(&ls->base);
    log_debug("sink %s: pushing %u of %u record(s), %zu byte(s) -> %zu compressed",
              ls->base.name, ls->send_count, ls->rec_count, ls->raw_len, ls->packed.len);
    /* Wake while the request is out, so http_tick() enforces its deadline
     * even if the server never responds. */
    arm_timer(ls, 1000);

    if (!http_request(ls->http, "POST", ls->path, hdrs, nh, ls->packed.p, ls->packed.len,
                      loki_done, ls)) {
        log_warn("sink %s: could not start the push", ls->base.name);
        sink_attempt_unsent(&ls->base);
        http_response failed = { .ok      = false,
                                 .error   = "the request could not be started",
                                 .failure = NET_FAIL_LOCAL };
        loki_done(ls, &failed);
    }
}

/* `why` is the attempt's result, logged so that a sink that is down and one
 * that is slow look different. */
static void schedule_retry(loki_sink *ls, uint64_t now_ms, uint64_t retry_after_ms,
                           const char *why)
{
    ls->attempt++;
    metric_inc(ls->m_retries);

    uint64_t delay = retry_after_ms;
    if (delay == 0) {
        unsigned shift = ls->attempt - 1 > 6 ? 6 : ls->attempt - 1;
        delay          = (uint64_t)LOKI_BACKOFF_BASE << shift;
        if (delay > LOKI_BACKOFF_MAX)
            delay = LOKI_BACKOFF_MAX;
        /* Jitter, so the agents of all nodes do not return at once to a Loki
         * that is just recovering. */
        uint64_t spread = delay / 2;
        delay           = delay - spread / 2 + (now_ms % (spread + 1));
    }

    ls->state       = LOKI_BACKOFF;
    ls->next_try_ms = now_ms + delay;
    arm_timer(ls, delay);

    if (ls->attempt == 1 || ls->attempt % LOKI_COMPLAIN_EVERY == 0)
        log_warn("sink %s: attempt %u for %u record(s) failed (%s), retrying in %" PRIu64
                 "ms (stuck for %" PRIu64 "s)",
                 ls->base.name, ls->attempt, ls->send_count, why, delay,
                 (now_ms - ls->batch_started_ms) / 1000);
    else
        log_debug("sink %s: attempt %u for %u record(s) failed (%s), retrying in %" PRIu64 "ms",
                  ls->base.name, ls->attempt, ls->send_count, why, delay);
}

/* The limit in Loki's too-large refusal ("larger than max (5242880 vs.
 * 4194304)": the second number), or 0 if the body does not say. */
static uint64_t loki_limit_in(const http_response *r)
{
    if (!r->body || r->body_len < 3)
        return 0;
    const char *end = r->body + r->body_len;
    const char *p   = memmem(r->body, r->body_len, "vs.", 3);
    if (!p)
        return 0;
    p += 3;
    while (p < end && *p == ' ')
        p++;
    uint64_t v   = 0;
    bool     any = false;
    for (; p < end && *p >= '0' && *p <= '9'; p++) {
        if (v > (UINT64_MAX - 9) / 10)
            return 0;
        v   = v * 10 + (uint64_t)(*p - '0');
        any = true;
    }
    return any ? v : 0;
}

/* Case-insensitive substring search over a body that is not NUL-terminated. */
static bool body_mentions(const http_response *r, const char *needle)
{
    size_t nlen = strlen(needle);
    if (!r->body || r->body_len < nlen)
        return false;
    for (size_t i = 0; i + nlen <= r->body_len; i++) {
        size_t k = 0;
        while (k < nlen &&
               tolower((unsigned char)r->body[i + k]) == tolower((unsigned char)needle[k]))
            k++;
        if (k == nlen)
            return true;
    }
    return false;
}

/* A hint about what to change, from the status and Loki's message, since the
 * raw body is truncated in the log. */
static const char *rejection_hint(const loki_sink *ls, const http_response *r)
{
    if (r->status == 413)
        return " (lower this sink's batch_bytes)";
    if (r->status == 401 || r->status == 403)
        return " (check the tenant setting and whatever sits in front of Loki)";
    if (r->status != 400)
        return "";

    if (body_mentions(r, "too new"))
        return " (this node's clock is ahead of Loki's, or the logs carry future timestamps)";
    if (body_mentions(r, "too old"))
        return " (older than Loki's reject_old_samples_max_age)";
    if (body_mentions(r, "structured metadata") && ls->structured_metadata)
        return " (this Loki will not take structured metadata; set structured_metadata: false)";
    if (body_mentions(r, "label"))
        return " (check this sink's labels)";
    return "";
}

static void loki_done(void *ud, const http_response *r)
{
    loki_sink *ls  = ud;
    uint64_t   now = now_mono_ms();
    sink_attempt_done(&ls->base, now);

    /* A response not read in full still counts by its status (http.h):
     * resending would repeat a refusal for ever or store a success twice. */
    http_response heard;
    char          heard_text[192];
    r = http_response_heard(r, &heard, heard_text, sizeof(heard_text));

    if (r->ok && r->status >= 200 && r->status < 300) {
        sink_count_sent(&ls->base, ls->send_count);
        metric_inc(ls->m_batches);
        metric_add(ls->m_bytes, ls->packed.len);
        log_debug("sink %s: Loki took %u record(s) with HTTP %d after %llums", ls->base.name,
                  ls->send_count, r->status, (unsigned long long)(now - ls->sent_at));
        if (ls->attempt)
            log_info("sink %s: recovered after %u attempt(s), %u record(s) delivered",
                     ls->base.name, ls->attempt, ls->send_count);

        /* Room for `packed` to keep, measured before batch_settle() resets it:
         * the largest recent push plus the compressor's slack, doubled since
         * buffers grow by doubling to the next power of two. */
        size_t most = buf_recent_most(&ls->pushed, ls->packed.len) +
                      snappy_stream_slack(buf_recent_most(&ls->raw_recent, ls->raw_len),
                                          buf_recent_most(&ls->piece_recent, ls->piece_most));

        /* Release the push (the batch unless the ceiling cut it); releasing
         * acknowledges records to their files so the checkpoint moves. */
        cuts_settled(ls);
        batch_settle(ls, ls->send_count);

        /* Left alone, `packed` only grows, and one large batch (a startup
         * backlog, a drain after an outage) would pin its size. Keep what
         * recent pushes needed, to avoid faulting in pages each push. Only on
         * success: a retry resends `packed`, and here http has released it. */
        buf_reset(&ls->packed);
        buf_shrink(&ls->packed, 2 * most);

        ls->state           = LOKI_IDLE;
        ls->attempt         = 0;
        ls->auth_complained = false;

        /* A lowered ceiling doubles once per interval without a refusal,
         * toward the limit Loki named or the configured value. */
        uint64_t target = ls->max_push_said ? ls->max_push_said - ls->max_push_said / 4
                                            : ls->max_push_cfg;
        if (target > ls->max_push_cfg)
            target = ls->max_push_cfg;
        if (ls->max_push_bytes < target && now - ls->last_refusal_ms >= LOKI_CEILING_CLIMB_MS &&
            now - ls->last_climb_ms >= LOKI_CEILING_CLIMB_MS) {
            uint64_t up        = ls->max_push_bytes * 2;
            ls->max_push_bytes = up < target ? up : target;
            ls->last_climb_ms  = now;
            metric_set(ls->m_ceiling, ls->max_push_bytes);
            log_info("sink %s: max_push_bytes back up to %" PRIu64 " after %" PRIu64
                     " ms without a refusal",
                     ls->base.name, ls->max_push_bytes, now - ls->last_refusal_ms);
        }
        return;
    }

    sink_failed(&ls->base, r->ok ? sink_error_of_status(r->status) : sink_error_of_net(r->failure));

    char reason[384];
    const char *why = http_response_reason(r, reason, sizeof(reason));

    /* A refused credential is held, not dropped, as in every sink: the 401 is
     * a missing tenant header or a proxy in front, and the fix is a
     * configuration change. Warned once per outage, with the hint. */
    if (r->ok && (r->status == 401 || r->status == 403)) {
        if (!ls->auth_complained) {
            ls->auth_complained = true;
            log_warn("sink %s: Loki refused the request with HTTP %d%s; holding %u record(s) "
                     "and retrying until it is accepted",
                     ls->base.name, r->status, rejection_hint(ls, r), ls->rec_count);
        }
        schedule_retry(ls, now, r->retry_after_ms, why);
        return;
    }

    /* A push over Loki's message limit. The body names the limit (the second
     * number of "larger than max (5242880 vs. 4194304)"); a 413 does not, so
     * the push's size is used. The ceiling drops below both and the batch is
     * re-cut. Each refusal shortens or drops the push, so this cannot loop: a
     * single record, or a push the new ceiling would not shorten (under the
     * floor, or all label sets), is dropped. */
    bool too_large = r->ok && (r->status == 413 || body_mentions(r, "larger than max"));
    if (too_large && ls->send_count == 1) {
        char what[96];
        snprintf(what, sizeof(what), "Loki refused a push of it alone with HTTP %d", r->status);
        drop_head(ls, what);
        ls->state   = LOKI_IDLE;
        ls->attempt = 0;
        return;
    }
    if (too_large) {
        uint64_t limit = loki_limit_in(r);
        if (limit)
            ls->max_push_said = limit;
        ls->last_refusal_ms = now;
        uint64_t push       = ls->raw_len;
        uint64_t was   = ls->max_push_bytes;
        uint64_t next  = limit ? limit - limit / 4 : push / 2;
        if (next >= push)
            next = push - push / 4; /* below the push that was refused, whatever the body said */
        /* The ceiling is compared with admission estimates, and this push came
         * to more than its estimate (its pods' fields grew after admission),
         * so by estimate it would still fit. Scale `next` to the estimate. */
        if (ls->push_est && ls->push_est < push)
            next = next * ls->push_est / push;

        uint32_t sent  = ls->send_count;
        bool     recut = false;
        if (next >= LOKI_PUSH_MIN) {
            ls->max_push_bytes = next;
            recut              = fitting_prefix(ls) < sent;
            if (!recut)
                ls->max_push_bytes = was;
        }
        if (recut) {
            metric_set(ls->m_ceiling, next);
            metric_inc(ls->base.m.split);
            char said[80] = "";
            if (limit)
                snprintf(said, sizeof(said), "; it takes %" PRIu64 " bytes", limit);
            log_warn("sink %s: Loki refused a %" PRIu64 "-byte push as larger than it accepts "
                     "(HTTP %d%s); max_push_bytes lowered from %" PRIu64 " to %" PRIu64
                     " and the %u record(s) re-cut to fit",
                     ls->base.name, push, r->status, said, was, next, ls->rec_count);

            if (!cut_push(ls)) {
                ls->state   = LOKI_IDLE;
                ls->attempt = 0;
                return;
            }
            schedule_retry(ls, now, 0, why);
            return;
        }
    }

    /* Any other 4xx is final: resending fails the same way, so the push is
     * dropped and counted, logging what the server said. A 3xx is about the
     * URL, not the batch, and is retried; the retry line names the target. */
    bool permanent = too_large || (r->ok && r->status >= 400 && r->status < 500 &&
                                   r->status != 429 && r->status != 408);
    /* So is a 5xx saying "invalid name": Loki repeats it for a name it
     * refuses, and holding it would stall every file on the node. The sink
     * sends no such name; this covers rules it does not know yet. */
    if (r->ok && r->status >= 500 && body_mentions(r, "invalid name"))
        permanent = true;
    if (permanent) {
        int n = (int)(r->body_len > 400 ? 400 : r->body_len);
        /* "Some or all": Loki ingests what it accepts and still returns 400,
         * so this counts what is not retried, not what was lost. */
        sink_refused(&ls->base, loop_now_ms(ls->loop), ls->send_count,
                     "sink %s: Loki refused some or all of %u record(s) with HTTP %d%s: %.*s",
                     ls->base.name, ls->send_count, r->status, rejection_hint(ls, r), n, r->body);
        sink_dropped(&ls->base, too_large ? SINK_DROP_TOO_LARGE : SINK_DROP_REJECTED,
                     ls->send_count);
        cuts_settled(ls);
        batch_settle(ls, ls->send_count);
        ls->state   = LOKI_IDLE;
        ls->attempt = 0;
        return;
    }

    schedule_retry(ls, now, r->retry_after_ms, why);
}

/* ------------------------------------------------------------------ tick -- */

static bool loki_tick(sink *s, uint64_t now_ms)
{
    loki_sink *ls = (loki_sink *)s;

    if (!ls->ceiling_shown) {
        ls->ceiling_shown = true;
        metric_set(ls->m_ceiling, ls->max_push_bytes);
        metric_set(ls->m_configured, ls->max_push_cfg);
    }

    http_tick(ls->http, now_ms);

    if (ls->state == LOKI_INFLIGHT) {
        /* Keep waking while the request is out (see send_batch). */
        arm_timer(ls, 1000);
        return false;
    }
    if (ls->state == LOKI_BACKOFF) {
        if (now_ms < ls->next_try_ms) {
            /* The timer uses the loop's clock and this its own: if woken a
             * few ms early, re-arm, or the retry waits for the next wakeup. */
            arm_timer(ls, ls->next_try_ms - now_ms);
            return false;
        }
        send_batch(ls);
        return false;
    }

    while (ls->rec_count < ls->batch_entries && ls->rec_bytes < ls->batch_bytes) {
        record *r = rqueue_peek(&s->q);
        if (!r)
            break;

        uint64_t est = entry_estimate(ls, r);
        if (ls->max_push_said && est > ls->max_push_said) {
            /* Over the limit Loki named, so no push can carry it. (Over only
             * max_push_bytes or an unnamed ceiling, it goes alone and Loki
             * decides.) It would block the queue: drop, count, log once. */
            record *bad = rqueue_pop(&s->q);
            if (!ls->oversized_warned) {
                ls->oversized_warned = true;
                char who[SOURCE_DESCRIBE_MAX];
                log_warn("sink %s: dropping record(s) from %s that no push can carry; "
                         "Loki takes %" PRIu64 " bytes",
                         s->name, source_describe(bad->src, who, sizeof who),
                         ls->max_push_said);
            }
            sink_dropped(s, SINK_DROP_TOO_LARGE, 1);
            record_release(bad);
            continue;
        }
        /* Stop before the server's ceiling, before the stream lookup and pop,
         * so a record that does not fit stays queued and opens no stream. */
        if (ls->rec_count && ls->est_bytes + est > ls->max_push_bytes) {
            ls->est_full = true;
            break;
        }

        /* Resolve the stream before taking ownership: if the stream table is
         * full the record stays in the queue and goes into the next batch. */
        int si = stream_index_for(ls, r);
        if (si == STREAM_BATCH_FULL)
            break;
        if (si == STREAM_UNLABELLABLE || si == STREAM_NO_LABELS) {
            /* Its label set is too long or empty, for ever. At the queue's
             * head it would block the sink for good, even across restarts,
             * since the checkpoint never passes it. Drop, count, log once. */
            record *bad = rqueue_pop(&s->q);
            if (!ls->unlabellable_warned) {
                ls->unlabellable_warned = true;
                char who[SOURCE_DESCRIBE_MAX];
                if (si == STREAM_NO_LABELS)
                    log_warn("sink %s: dropping record(s) from %s for which every one of the "
                             "sink's labels and label_fields resolved to nothing; a Loki stream "
                             "needs at least one label",
                             s->name, source_describe(bad->src, who, sizeof who));
                else
                    log_warn("sink %s: dropping record(s) from %s whose stream labels exceed %d "
                             "bytes; shorten the sink's labels or label_fields",
                             s->name, source_describe(bad->src, who, sizeof who),
                             LOKI_LABELS_MAX);
            }
            sink_dropped(s, SINK_DROP_LABELS_TOO_LONG, 1);
            record_release(bad);
            continue;
        }

        if (ls->rec_count == 0)
            ls->first_added_ms = now_ms;
        batch_append(ls, rqueue_pop(&s->q), si, (uint32_t)est, ls->labels_cut);
    }

    if (ls->rec_count == 0) {
        /* Nothing left to take: the requested flush is done. */
        ls->flush_now = false;
        if (ls->packed.cap) {
            uint64_t left = sink_rest_left(s, now_ms);
            if (left) {
                arm_timer(ls, left);
            } else {
                size_t held = ls->packed.cap + stream_window()->cap;
                log_debug("sink %s: nothing to send; returning the %zu bytes of batch buffers",
                          s->name, held);
                buf_free(stream_window());
                buf_free(&ls->packed);
            }
        }
        return false;
    }
    sink_stirred(s);

    bool full = ls->rec_count >= ls->batch_entries || ls->rec_bytes >= ls->batch_bytes ||
                ls->est_bytes >= ls->max_push_bytes || ls->est_full || ls->streams_full ||
                ls->flush_now;
    /* While due records are still going out, one tenant per push, records
     * that arrived behind them do not start their own timeout. */
    bool due = full ||
               (!ls->due_count && now_ms - ls->first_added_ms >= ls->batch_timeout_ms);
    if (ls->tenants && due) {
        /* All of it goes now, one push per tenant. */
        ls->due_count = ls->rec_count;
        ls->due_ms    = now_ms;
    }
    if (!due && !ls->due_count) {
        /* Wait for the rest of the batch, but not indefinitely. */
        arm_timer(ls, ls->batch_timeout_ms - (now_ms - ls->first_added_ms));
        return false;
    }

    if (!cut_push(ls))
        return false;

    ls->attempt          = 0;
    ls->batch_started_ms = now_ms;
    /* Cleared here, where the flush happens; a busy sink's queue is rarely
     * empty, and a flag left set would send every batch at its first record. */
    ls->flush_now        = false;
    send_batch(ls);
    return false;
}

/* ------------------------------------------------------------- lifecycle -- */

static void loki_put_down(sink *s)
{
    loki_sink *ls = (loki_sink *)s;
    sink_put_down(s, ls->recs, ls->rec_count, "in flight");
    ls->rec_count = 0;
}

static void loki_destroy(sink *s)
{
    loki_sink *ls = (loki_sink *)s;

    if (ls->timer)
        loop_timer_cancel(ls->loop, ls->timer);
    http_free(ls->http);
    free(ls->recs);
    free(ls->next);
    free(ls->est);
    free(ls->sidx);
    free(ls->lcut);
    free(ls->fcut);
    free(ls->tenant);
    free(ls->tenant_field);
    free(ls->tenants);
    free(ls->part_scratch);
    free(ls->part_mark);
    for (uint32_t i = 0; i < ls->label_field_count; i++)
        free(ls->label_fields[i]);
    buf_free(&ls->packed);
    buf_free(&ls->id_memo);
    for (size_t i = 0; i < _Countof(ls->sev_memo); i++)
        buf_free(&ls->sev_memo[i]);
    free(ls);
}

static void loki_flush(sink *s)
{
    ((loki_sink *)s)->flush_now = true;
}

/* Not quiet until the batch in hand has been acknowledged: those records have
 * left the queue but their offsets have not been checkpointed. */
static bool loki_quiet(const sink *s)
{
    return ((const loki_sink *)s)->rec_count == 0;
}

static bool loki_retrying(const sink *s)
{
    const loki_sink *ls = (const loki_sink *)s;
    return ls->rec_count > 0 && ls->attempt > 0;
}

static unsigned loki_waits(const sink *s)
{
    const loki_sink *ls = (const loki_sink *)s;
    if (ls->rec_count == 0)
        return SINK_WAIT_NOTHING;
    if (ls->attempt > 0)
        return sink_wait_failed(s);
    return ls->state == LOKI_INFLIGHT ? SINK_WAIT_REQUEST : SINK_WAIT_BATCH;
}

/* For a sink with several lanes: take the first lane's ceiling, so this one
 * need not be refused in turn while every lane waits, along with the limit
 * Loki named and the climb's times. The gauge is the sink's, so it is set
 * back to the first lane's value. */
static void loki_adopt(sink *s, sink *first)
{
    loki_sink       *ls = (loki_sink *)s;
    const loki_sink *of = (const loki_sink *)first;
    ls->max_push_bytes  = of->max_push_bytes;
    ls->max_push_said   = of->max_push_said;
    ls->last_refusal_ms = of->last_refusal_ms;
    ls->last_climb_ms   = of->last_climb_ms;
    metric_set(ls->m_ceiling, ls->max_push_bytes);
}

/* See sink_vtable.check. */
static bool loki_check(const sink *s, char *why, size_t why_len)
{
    const loki_sink *ls = (const loki_sink *)s;
#define FAIL(...)                                                                              \
    do {                                                                                       \
        snprintf(why, why_len, __VA_ARGS__);                                                   \
        return false;                                                                          \
    } while (0)
    if (ls->rec_count > ls->batch_entries || ls->send_count > ls->rec_count)
        FAIL("%u record(s), %u to send, in a batch of %u", ls->rec_count, ls->send_count,
             ls->batch_entries);
    if (ls->stream_count > LOKI_MAX_STREAMS)
        FAIL("%u streams", ls->stream_count);
    if (ls->tenant_count > LOKI_MAX_TENANTS || (!ls->tenants && ls->tenant_count))
        FAIL("%u tenants", ls->tenant_count);
    if (ls->due_count > ls->rec_count || (!ls->tenants && ls->due_count))
        FAIL("%u record(s) due of %u", ls->due_count, ls->rec_count);
    for (uint32_t si = 0; ls->tenants && si < ls->stream_count; si++)
        if (ls->streams[si].tenant >= ls->tenant_count)
            FAIL("stream %u is of tenant %u of %u", si, ls->streams[si].tenant,
                 ls->tenant_count);
    /* The push in hand is of one tenant, the one it is sent under. */
    for (uint32_t i = 0; ls->tenants && i < ls->send_count; i++)
        if (strcmp(ls->tenants[ls->streams[ls->sidx[i]].tenant], ls->push_tenant) != 0)
            FAIL("record %u of a push under \"%s\" is of tenant \"%s\"", i, ls->push_tenant,
                 ls->tenants[ls->streams[ls->sidx[i]].tenant]);

    uint64_t labels = 0, est_sum = 0, footprint = 0;
    uint32_t threaded = 0;
    for (uint32_t si = 0; si < ls->stream_count; si++) {
        const loki_stream *st  = &ls->streams[si];
        uint64_t           est = 0;
        int                last = -1;
        labels += st->labels_len + 8;
        for (int i = st->head; i >= 0; i = ls->next[i]) {
            if ((uint32_t)i >= ls->rec_count || i <= last)
                FAIL("stream %u threads record %d after %d of %u", si, i, last, ls->rec_count);
            if (ls->sidx[i] != si)
                FAIL("stream %u threads record %d, which is stream %u's", si, i, ls->sidx[i]);
            est += ls->est[i];
            last = i;
            threaded++;
        }
        if (last != st->tail)
            FAIL("stream %u ends at %d, its tail says %d", si, last, st->tail);
        if (est != st->est)
            FAIL("stream %u's estimate is %llu, its records' %llu", si,
                 (unsigned long long)st->est, (unsigned long long)est);
        est_sum += est;
    }
    for (uint32_t i = 0; i < ls->rec_count; i++)
        footprint += record_footprint(ls->recs[i]);
    if (threaded != ls->rec_count)
        FAIL("%u record(s) threaded of %u", threaded, ls->rec_count);
    if (labels != ls->label_bytes)
        FAIL("label_bytes %llu, the streams' %llu", (unsigned long long)ls->label_bytes,
             (unsigned long long)labels);
    if (ls->est_bytes != labels + est_sum)
        FAIL("est_bytes %llu, the labels' and records' %llu", (unsigned long long)ls->est_bytes,
             (unsigned long long)(labels + est_sum));
    if (ls->rec_bytes != footprint)
        FAIL("rec_bytes %llu, the records' %llu", (unsigned long long)ls->rec_bytes,
             (unsigned long long)footprint);
    /* A limit Loki names is followed down to LOKI_PUSH_MIN and no further. */
    if (ls->max_push_bytes > ls->max_push_cfg ||
        (ls->max_push_said && ls->max_push_bytes > ls->max_push_said &&
         ls->max_push_said - ls->max_push_said / 4 >= LOKI_PUSH_MIN))
        FAIL("ceiling %llu past the configured %llu or the %llu Loki named",
             (unsigned long long)ls->max_push_bytes, (unsigned long long)ls->max_push_cfg,
             (unsigned long long)ls->max_push_said);
    if (ls->fit < 64 || ls->fit > 1024)
        FAIL("fit %u", ls->fit);
#undef FAIL
    return true;
}

/* The batch is in queue order, so its first record is the oldest. */
static bool loki_oldest(const sink *s, uint32_t *read_ms)
{
    const loki_sink *ls = (const loki_sink *)s;
    if (ls->rec_count == 0)
        return false;
    *read_ms = ls->recs[0]->read_ms;
    return true;
}

static const sink_vtable LOKI_VTABLE = {
    .type     = "loki",
    .tick     = loki_tick,
    .put_down = loki_put_down,
    .destroy  = loki_destroy,
    .quiet    = loki_quiet,
    .flush    = loki_flush,
    .retrying = loki_retrying,
    .waits    = loki_waits,
    .oldest   = loki_oldest,
    .adopt    = loki_adopt,
    .check    = loki_check,
};

sink *sink_loki_new(const sink_config *sc, evloop *l, const char *node)
{
    char     host[256], path[512];
    bool     tls  = false;
    uint16_t port = 0;

    if (!http_parse_url(sc->url, &tls, host, sizeof(host), &port, path, sizeof(path))) {
        log_error("sink %s: \"%s\" is not a usable url; expected http://host:port/path",
                  sc->name, sc->url ? sc->url : "");
        return nullptr;
    }
    /* A URL that names the host alone means the push path: posting to "/"
     * is a 404 that this sink treats as permanent, on every batch. */
    if (strcmp(path, "/") == 0) {
        str_copy(path, sizeof(path), "/loki/api/v1/push");
        log_info("sink %s: no path in the url; using %s", sc->name, path);
    }
    if (tls && !conn_tls_available()) {
        log_error("sink %s: %s needs TLS, which this build does not have", sc->name, sc->url);
        return nullptr;
    }

    loki_sink *ls = calloc(1, sizeof(*ls));
    if (!ls)
        return nullptr;

    ls->loop       = l;
    ls->label_mask = sc->labels;
    /* Copied, like tenant below: they point into the YAML arena, which a
     * reload frees while the sink lives on. Capped at the array's size. */
    for (uint32_t i = 0; i < sc->label_field_count && i < _Countof(ls->label_fields); i++) {
        if (!(ls->label_fields[i] = strdup(sc->label_fields[i])))
            goto fail;
        ls->label_field_lens[i] = strlen(ls->label_fields[i]);
        ls->label_field_count++;
    }
    ls->structured_metadata = sc->structured_metadata;
    ls->batch_entries       = sc->batch_entries;
    ls->batch_bytes         = sc->batch_bytes;
    ls->batch_timeout_ms    = sc->batch_timeout_ms;
    ls->max_push_bytes      = sc->max_push_bytes;
    ls->max_push_cfg        = sc->max_push_bytes;
    ls->memo_idx            = -1;
    /* batch_bytes still bounds what is held, but the push ceiling closes
     * batches first. */
    if (ls->batch_bytes > ls->max_push_bytes)
        log_info("sink %s: batch_bytes is above max_push_bytes (%" PRIu64 "); batches close "
                 "at the push ceiling",
                 sc->name, ls->max_push_bytes);
    str_copy(ls->path, sizeof(ls->path), path);
    str_copy(ls->node, sizeof(ls->node), node ? node : "");

    /* The configuration limits these to SINK_STATIC_LABELS_TEXT bytes. If they
     * do not fit anyway, the sink is not started without them. */
    {
        bool first = true;
        int  at    = sc->cluster ? append_label(ls->fixed, sizeof(ls->fixed), 0, &first,
                                                "cluster", sc->cluster)
                                 : 0;
        for (uint32_t i = 0; at >= 0 && i < sc->static_label_count; i++)
            at = append_label(ls->fixed, sizeof(ls->fixed), (size_t)at, &first,
                              sc->static_labels[i].name, sc->static_labels[i].value);
        if (at < 0) {
            log_error("sink %s: cluster and static_labels do not fit in the %zu bytes they may "
                      "take of a stream's label set",
                      sc->name, SINK_STATIC_LABELS_TEXT);
            goto fail;
        }
        ls->fixed_len = (size_t)at;
    }

    if (sc->tenant && !(ls->tenant = strdup(sc->tenant)))
        goto fail;
    if (sc->tenant_from) {
        if (!ls->tenant) {
            log_error("sink %s: tenant_from needs tenant, for the records that have none",
                      sc->name);
            goto fail;
        }
        ls->tenant_ns = strcmp(sc->tenant_from, "namespace") == 0;
        if (!ls->tenant_ns) {
            if (!(ls->tenant_field = strdup(sc->tenant_from)))
                goto fail;
            ls->tenant_field_len = strlen(ls->tenant_field);
        }
        ls->tenants      = calloc(LOKI_MAX_TENANTS, sizeof(*ls->tenants));
        ls->part_scratch = calloc(sc->batch_entries, sizeof(*ls->recs));
        ls->part_mark    = calloc(sc->batch_entries, sizeof(*ls->part_mark));
        if (!ls->tenants || !ls->part_scratch || !ls->part_mark)
            goto fail;
    }

    ls->recs = calloc(sc->batch_entries, sizeof(*ls->recs));
    ls->next = calloc(sc->batch_entries, sizeof(*ls->next));
    ls->est  = calloc(sc->batch_entries, sizeof(*ls->est));
    ls->sidx = calloc(sc->batch_entries, sizeof(*ls->sidx));
    ls->lcut = calloc(sc->batch_entries, sizeof(*ls->lcut));
    ls->fcut = calloc(sc->batch_entries, sizeof(*ls->fcut));
    if (!ls->recs || !ls->next || !ls->est || !ls->sidx || !ls->lcut || !ls->fcut)
        goto fail;
    ls->fit = 1024;

    http_config hcfg = {
        .host               = host,
        .port               = port,
        .tls                = tls,
        .ca_file            = sc->ca_file,
        .insecure           = sc->insecure,
        .connect_timeout_ms = 10000,
        .request_timeout_ms = (uint32_t)sc->timeout_ms,
        .idle_timeout_ms    = (uint32_t)sc->idle_timeout_ms,
        .max_response_bytes = 64 * 1024,
    };
    ls->http = http_new(l, &hcfg);
    if (!ls->http)
        goto fail;

    ls->timer = loop_timer_new(l, nullptr, nullptr);
    if (!ls->timer)
        goto fail;

    ls->lift_nulls = sc->lift_nulls;

    if (!sink_init(&ls->base, sc->name, &LOKI_VTABLE, sc->queue_records, sc->queue_bytes))
        goto fail;

    ls->m_batches = metrics_series(
        metrics_define("logagent_loki_pushes_total", METRIC_COUNTER,
                       "Push requests Loki accepted.", "sink"), ls->base.name);
    ls->m_retries = metrics_series(
        metrics_define("logagent_loki_retries_total", METRIC_COUNTER,
                       "Push attempts that will be tried again.", "sink"), ls->base.name);
    ls->m_bytes = metrics_series(
        metrics_define("logagent_loki_sent_bytes_total", METRIC_COUNTER,
                       "Compressed bytes accepted by Loki.", "sink"), ls->base.name);
    /* Shown because it moves on its own: below the configured value, Loki has
     * refused a push, and it shows what Loki takes. */
    ls->m_ceiling = metrics_series(
        metrics_define("logagent_loki_max_push_bytes", METRIC_GAUGE,
                       "The ceiling on an encoded push: max_push_bytes, lowered when Loki "
                       "refuses a push as larger than it accepts.",
                       "sink"),
        ls->base.name);
    /* The configured value, for dashboards to compare against. Both are set
     * when the sink first runs: see ceiling_shown. */
    ls->m_configured = metrics_series(
        metrics_define("logagent_loki_configured_push_bytes", METRIC_GAUGE,
                       "max_push_bytes as configured; the ceiling below it is what Loki has "
                       "been seen to accept.",
                       "sink"),
        ls->base.name);

    log_info("sink %s: pushing to %s%s", sc->name, sc->url, tls ? "" : " (plain HTTP)");
    return &ls->base;

fail:
    if (ls->timer)
        loop_timer_cancel(l, ls->timer);
    http_free(ls->http);
    free(ls->recs);
    free(ls->next);
    free(ls->est);
    free(ls->sidx);
    free(ls->lcut);
    free(ls->fcut);
    free(ls->tenant);
    free(ls->tenant_field);
    free(ls->tenants);
    free(ls->part_scratch);
    free(ls->part_mark);
    for (uint32_t i = 0; i < ls->label_field_count; i++)
        free(ls->label_fields[i]);
    free(ls);
    return nullptr;
}
