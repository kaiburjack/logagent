/* sink_loki.c -- batches records and pushes them to Grafana Loki.
 *
 * The push API takes a protobuf PushRequest, snappy-compressed, over HTTP. The
 * shape of the request is what drives the design here: entries are grouped
 * into *streams*, and a stream is identified by its label set. Records arrive
 * interleaved from every container on the node, so a batch has to re-group
 * them before it can be encoded.
 *
 *      queue ──> batch ──> streams{namespace,pod,container,node,stream}
 *                            └─ entries: timestamp, line, structured metadata
 *                                            ↓
 *                                    protobuf ──> snappy ──> POST
 *
 * Delivery is at-least-once, which here means the batch keeps a reference to
 * every record until Loki says 204. Releasing those references is what
 * acknowledges them to their source files and lets the checkpoint advance, so
 * "sent" and "safe to forget" are the same event by construction.
 *
 * A batch that fails retryably is kept, encoded, and re-sent -- forever, with
 * backoff. That is deliberate: the sink's queue fills, the pipeline starts
 * refusing records, the tailer stops reading, and the kubelet's log files
 * become the buffer. Dropping after N attempts would trade a bounded delay for
 * unbounded data loss, and the whole point of the backpressure design is that
 * we do not have to make that trade.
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

/* Distinct label sets held in one batch. Beyond this the batch is flushed
 * early rather than grown: more streams per push is not free on the server,
 * and a node rarely has more than a few dozen live containers. */
static constexpr int LOKI_MAX_STREAMS       = 64;
static constexpr int LOKI_LABELS_MAX        = 512;
static constexpr unsigned LOKI_BACKOFF_BASE = 500u;
static constexpr unsigned LOKI_BACKOFF_MAX  = 30000u;
static constexpr int LOKI_COMPLAIN_EVERY    = 10;

/* Loki refuses a push whose decoded protobuf is larger than its gRPC message
 * limit -- 4 MiB unless its server.grpc_server_max_recv_msg_size says
 * otherwise -- and it is the server's setting, not ours. A push over it fails
 * on every attempt, and a batch is never split on retry, so a push over it is
 * a batch that never lands and a sink that never moves again. Admission
 * therefore stops on an estimate of the encoded size at the sink's
 * max_push_bytes, which the configuration sets in step with Loki's limit and
 * leaves room under it, with the same reasoning as the OTLP sink: the
 * estimate errs high, a batch that goes a little early costs a round trip,
 * and a request the server refuses on size would be refused identically for
 * as long as it was sent.
 *
 * What an entry costs on the wire beyond the record's own bytes: the identity
 * metadata that is not a stream label -- namespace, pod and UID (which share
 * one directory name), container, node and the three workload strings, each
 * bounded by what Kubernetes allows in a name -- plus the severity, the
 * marks, the timestamp and the framing of all of it. A bound rather than a
 * measurement, so a batch of ordinary records closes a little early rather
 * than one of long-named ones closing late. The record's footprint already
 * covers the line and the lifted fields with room to spare. The pod's own
 * fields (enrich.fields) are bounded by no name's length and are counted
 * as what they are: see entry_estimate(). */
static constexpr unsigned LOKI_ENTRY_OVERHEAD = 1280;

/* What one pair of structured metadata costs beyond its name and its value:
 * the pair's tag and length, and each string's. */
static constexpr unsigned LOKI_PAIR_FRAMING = 8;

/* The floor under a ceiling Loki's answers drive down. A push under this that
 * is still refused as too large is not too large, it is refused -- a proxy
 * answering 413 to everything, say -- and re-cutting it would never end. It
 * is dropped like any other 4xx instead. */
static constexpr uint64_t LOKI_PUSH_MIN = 4096;

/* How long pushes must go accepted, with no refusal, before a lowered ceiling
 * doubles once. Short enough that a proxy's passing 413s cost minutes and
 * not the life of the process; long enough that one refusing past a limit
 * it never names costs a refused push every few seconds, not every push. */
static constexpr uint64_t LOKI_CEILING_CLIMB_MS = 5000;

/* Loki's protobuf, from grafana/loki pkg/push/push.proto. The golden in
 * tests/unit/test_proto.c writes these numbers as literals of its own, so it
 * pins the encoder rather than this table; the assertions below are what stop
 * a renumbering here from compiling. */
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

/* The most bytes of a tenant id (config_loki_tenant_ok). And how many
 * tenants one batch holds records of: one more closes it, as one stream too
 * many does. */
static constexpr size_t   LOKI_TENANT_MAX  = 150;
static constexpr uint32_t LOKI_MAX_TENANTS = 32;

typedef enum {
    LOKI_IDLE = 0, /* accumulating */
    LOKI_INFLIGHT, /* a push is waiting for its verdict */
    LOKI_BACKOFF,  /* a push failed; the same payload goes again later */
} loki_state;

typedef struct {
    char     labels[LOKI_LABELS_MAX];
    size_t   labels_len;
    int      head, tail; /* indices into recs[], singly linked through next[] */
    uint64_t est;        /* what its entries were admitted at, together */
    uint8_t  tenant;     /* which of tenants[] it is of, with tenant_from */
} loki_stream;

typedef struct {
    sink         base;
    evloop      *loop;
    http_client *http;

    char  path[512]; /* the URL path, e.g. /loki/api/v1/push */
    char *tenant;
    /* tenant_from: the tenant is the record's own -- its namespace, or what
     * its pod has under the enrich.fields entry named -- and `tenant` is for
     * the record that has none Loki would take. A push is of one tenant, so
     * a batch of several goes as several pushes, one after another:
     *
     *   - tenants[] is the batch's, and each stream is of one of them: two
     *     tenants' lines under one label set are two streams;
     *   - due_count is how many leading records are to go now -- the batch
     *     as it was when it was found full or old enough. cut_push() brings
     *     those of the first record's tenant to the front of that stretch
     *     and sends them; the next push takes the next tenant's, and what
     *     came in meanwhile waits behind, from due_ms, as a batch of its own
     *     would;
     *   - push_tenant is the one the push in hand is under, which a retry
     *     sends again.
     *
     * tenants is nullptr without tenant_from, and none of this runs. */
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
    /* The labels every stream of this sink carries, as they stand in a label
     * set -- `cluster="prod",env="live"` -- written once: the cluster's name
     * and the static labels. Empty when there are none. */
    char   fixed[SINK_STATIC_LABELS_TEXT + 1];
    size_t fixed_len;

    uint32_t label_mask;
    char    *label_fields[SINK_MAX_LABEL_FIELDS]; /* owned; see sink_loki_new */
    size_t   label_field_lens[SINK_MAX_LABEL_FIELDS];
    uint32_t label_field_count;
    /* parse.json.lift_nulls. Loki's values are strings by protocol, so a
     * null cannot be sent at all -- when they are lifted, the field is
     * left out. When they are not, the four bytes can only be a genuine
     * string and are kept. */
    bool     lift_nulls;
    bool     unlabellable_warned; /* the "labels do not fit" warning is once */
    bool     oversized_warned;    /* and so is "no push can carry this" */
    bool     auth_complained;     /* the credential warning is once per outage */
    bool     structured_metadata;
    uint32_t batch_entries;
    uint64_t batch_bytes;
    uint64_t batch_timeout_ms;
    /* The ceiling on est_bytes below. It starts at the configured value,
     * moves down when a push is refused as larger than the server takes,
     * and climbs back on every accepted push -- towards what Loki said it
     * takes, or the configured value when the refusal named no limit. A
     * refusal that named none was a proxy's, and a ceiling pinned by one
     * would drop every large record for the life of the process. */
    uint64_t max_push_bytes;
    uint64_t max_push_cfg;    /* where it started */
    uint64_t max_push_said;   /* the limit Loki itself named, or 0 */
    uint64_t last_refusal_ms; /* when a push was last refused as too large */
    uint64_t last_climb_ms;   /* when the ceiling last doubled back */

    loki_state state;

    /* The batch. recs[] holds one reference per record; next[] threads each
     * stream's entries together in arrival order. est[] is what each record
     * was admitted at and sidx[] the stream it went to: between them a push
     * can carry a prefix of the batch and the rest can be re-threaded to lead
     * the next one, which is what lets a batch be cut to a ceiling that
     * moved under it. */
    record     **recs;
    int         *next;
    uint32_t    *est;
    uint8_t     *sidx;
    /* What each record had cut (fields_cut), by place: lcut[] its stream's
     * label values, from when it was taken, and fcut[] those and its
     * structured metadata, from when the push in hand was encoded. Counted
     * when the push settles, since a retry or a push cut to a lower ceiling
     * encodes a record again. `enc_cuts` is the tally for the record being
     * encoded. */
    uint8_t     *lcut;
    uint8_t     *fcut;
    uint32_t     enc_cuts;
    uint32_t     rec_count;
    /* How many leading records the push in hand covers: all of them unless
     * the ceiling said fewer. */
    uint32_t     send_count;
    uint64_t     rec_bytes;
    /* What the encoded push is expected to weigh. Admission stops on this
     * rather than on rec_bytes, because Loki's limit is on the wire and
     * rec_bytes is not. label_bytes is the share of it that is stream label
     * sets, which go once per push whatever prefix of the batch does. */
    uint64_t     est_bytes;
    uint64_t     label_bytes;
    uint64_t     first_added_ms;
    loki_stream  streams[LOKI_MAX_STREAMS];
    uint32_t     stream_count;
    bool         streams_full;
    bool         est_full;  /* the estimate said the next record would not fit */
    bool         flush_now; /* upstream is blocked on us; stop waiting */

    /* Records arrive in runs from the same file, so remembering the last
     * answer turns almost every stream lookup into two comparisons. */
    const source *memo_src;
    log_stream    memo_stream;
    /* No field of the record the answer was for went into its labels. */
    bool          memo_fieldless;

    /* The identity-metadata fragment, encoded once per (file, stream) run:
     * these pairs are the same bytes for every entry of the run. The inode
     * catches a source replaced at the same address, the generation a pod
     * relabelled under a running batch. */
    buf           id_memo;
    /* severity=NAME as an encoded metadata pair, one buf per severity ever
     * shipped: eight possible values against millions of records, so the
     * escaping and length arithmetic run once each. */
    buf sev_memo[LOG_SEV_FATAL + 1];
    const source *id_src;
    ino_t         id_ino;
    uint32_t      id_serial;
    log_stream    id_stream;
    /* The version of the source's workload strings the memo was taken at.
     * build_labels() reads them, and they change under a running batch when
     * the pod cache learns something. */
    uint32_t      memo_serial;
    int           memo_idx;
    /* Label values the last record resolved had cut (fields_cut): only a
     * label field's are, so the memo, which holds for records with none,
     * resolves none. */
    uint32_t      labels_cut;

    /* The push as it goes on the wire. The protobuf is written into the
     * process's stream window (stream_window()) and compressed from there into
     * `packed` a block at a time, the window emptied each time, so it is never
     * held whole uncompressed. `packed` is borrowed by http while in flight
     * and kept across a retry, which sends it again. */
    snappy_stream  sn;
    buf            packed;
    size_t         raw_len;    /* the push's length uncompressed */
    uint64_t       push_est;   /* and what its records and labels were admitted at */
    /* What the last push came to against what its records were admitted at,
     * in 1024ths: how much to make of an estimate when guessing how long a
     * piece will be (see piece_open). */
    uint32_t       fit;
    buf_recent     pushed;     /* packed's length in the last pushes */
    buf_recent     raw_recent; /* raw_len in the last pushes */
    /* The longest piece given to the stream in the push, and in the last
     * pushes: what is written between takes, which the room the stream asks
     * for follows (see snappy_stream_slack). */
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
    /* Whether this sink has said what it may push. The two gauges carry the
     * sink's name alone and are the numbers of the sink that works under
     * it: one made for a reload that is then refused never works, and what
     * it was configured with is nobody's ceiling. */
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
    /* A label whose value we do not know is left out rather than sent empty:
     * an empty label in Loki is a real, queryable value and would quietly
     * become a distinct stream. */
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
    /* The application, from the pod's label rather than from the path. It is
     * left out entirely when the pod cache has not said what it is: an empty
     * label value is a real value in Loki and would open a stream of its own
     * that later merges with nothing. */
    if (ls->label_mask & SINK_LABEL_APP) {
        if ((v = append_label(out, cap, at, &first, WORKLOAD_KEYS[WL_APP],
                              r->src->workload[WL_APP])) < 0)
            return false;
        at = (size_t)v;
    }
    /* The release and the piece of it, on the same terms as the application:
     * indexed only if asked for, because these are the dimensions a rollout
     * churns and a Loki stream label is an index entry forever. Off by
     * default, they still reach Loki as structured metadata below. */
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

    /* Fields from the line itself. A record that does not carry the field is
     * left without the label rather than given an empty one, which keeps
     * "no status code" and "status code empty" from being the same stream.
     *
     * And fields of the pod's (enrich.fields), which a name here promotes
     * the same way. The pod's is the one taken where a line has a field of
     * the same name: it is the agent's answer, as the other labels are, and
     * the same for every line of the file. */
    for (uint32_t f = 0; f < ls->label_field_count; f++) {
        const char *pods =
            source_field(r->src, ls->label_fields[f], ls->label_field_lens[f]);
        if (pods) {
            /* Clean already, and cut here to what a label's value may be. */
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

            /* A null is a value the line did not have, and this file already
             * refuses to invent one: an empty label is left out three lines
             * above for exactly this reason. Sending the text "null" would
             * make a stream out of it and put it in the index. */
            if (ls->lift_nulls && log_field_is_null(lf.val, lf.val_len))
                continue;

            /* Cut on a code-point boundary, not a byte one. A plain memcpy
             * at 127 bytes can sever a multi-byte character, and half a code
             * point in a stream label is a label Loki may reject -- taking the
             * whole batch with it. */
            char   value[128];
            size_t n = lf.val_len < sizeof(value) - 1 ? lf.val_len : sizeof(value) - 1;
            n        = utf8_cut(lf.val, lf.val_len, n);
            *cut += n < lf.val_len;
            memcpy(value, lf.val, n);
            value[n] = '\0';
            /* Loki validates stream-label values as UTF-8 and refuses the
             * whole push over one bad byte -- the key fold below exists for
             * the same reason. Invalid sequences (and embedded NULs, which
             * would silently truncate the label) fold to '_' instead of
             * taking the batch down.
             *
             * So does U+FFFD, well-formed as it is. The parser Loki reads a
             * stream's labels with decodes a rune at a time and takes that
             * one for a decoding failure wherever it meets it, and the JSON
             * lifter writes it for a lone surrogate -- a string cut in the
             * middle of an emoji is enough. */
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

    /* Every configured label resolved to nothing. "{}" is not a stream Loki
     * accepts: it rejects the push, and a 4xx is treated as permanent, so the
     * whole batch dies for one unlabelled record. Refusing here routes that
     * record through the unlabellable path instead, where it is dropped on its
     * own, counted, and explained once -- as what it is, not as over the
     * cap. */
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

/* stream_index_for() failures. The difference matters: one clears when the
 * batch goes out, the other never clears, and treating the second as the first
 * is an infinite retry on the record at the head of the queue. */
static constexpr int STREAM_BATCH_FULL   = -1; /* no room for another stream in this batch */
static constexpr int STREAM_UNLABELLABLE = -2; /* this record's labels do not fit, ever */
static constexpr int STREAM_NO_LABELS    = -3; /* every label resolved to nothing, ever */

/* Whether the record has a field by the name of one of the sink's label
 * fields -- whatever its value. One that is null, or folds to nothing, may
 * yet stay out of the labels, and that is build_labels()'s to say. */
static bool names_a_label_field(const loki_sink *ls, const record *r)
{
    record_field_iter it;
    log_field         lf;
    for (record_fields_begin(r, &it); record_field_next(&it, &lf);)
        for (uint32_t f = 0; f < ls->label_field_count; f++)
            if (lf.key_len == ls->label_field_lens[f] &&
                memcmp(lf.key, ls->label_fields[f], lf.key_len) == 0 &&
                /* Not when the pod says it: then the line's is not the
                 * label, and the stream is the file's whatever the line. */
                !source_field(r->src, lf.key, lf.key_len))
                return true;
    return false;
}

/* The tenant a record goes under: its own, or the sink's when it has none
 * that is one. */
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

/* Which of the batch's tenants the record is of, the table taking a new one
 * when it has to; -1 when it has no room for one more. */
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
    /* The memo holds while a file's records share a label set. With a field
     * as a label they need not: two consecutive lines from the same
     * container differ by their status code, and reusing the previous stream
     * would file one under the other. So it holds between two records that
     * both have no such field -- which is every line of a container that
     * does not log that field at all, and those are most containers: a sink
     * told to index `response_code` was building and looking up a label set
     * for every line of every application that has none. */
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

    /* The memo above holds for the tenant too: a file has one namespace,
     * and a pod's field that changes moves the source's serial. */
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
    /* The identity memo is keyed on the source's address, and releasing the
     * batch may free the source: the next file's source can land at the same
     * address with the same inode number, and would inherit the old pod's
     * identity metadata. Forget it, as the ES sink does. */
    ls->id_src       = nullptr;
    buf_reset(&ls->packed);
}

/* The push in hand is answered for good: what its records had cut is
 * counted. */
static void cuts_settled(loki_sink *ls)
{
    for (uint32_t i = 0; i < ls->send_count; i++)
        metric_add(ls->base.m.fields_cut, ls->fcut[i]);
}

/* Releases the first n records -- the push just settled, one way or the other
 * -- and re-threads what is left to lead the next one. The stream table is
 * rebuilt from the survivors in place: a stream whose entries all went is
 * gone rather than sent again empty, the rest keep their order, and every
 * index into the table starts over. With n the whole batch this is
 * batch_release. */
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
        /* The tenants as the streams: those with nothing left are gone. */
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
        /* What went was of the stretch that was due. With all of that gone,
         * what is left came in after it was found so, and waits from then. */
        ls->due_count = ls->due_count > n ? ls->due_count - n : 0;
        if (!ls->due_count && rest)
            ls->first_added_ms = ls->due_ms;
    }

    /* Appended again in order, which rewrites recs[], est[], sidx[] and
     * lcut[] with what they already hold and re-threads next[] behind them. */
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

/* How many leading records fit under the ceiling, by their estimates. Every
 * record of a batch admitted under the ceiling does, so this is rec_count
 * until the ceiling moves under a batch -- Loki having said so -- and then it
 * is the prefix that still fits. Never zero for a batch with anything in it:
 * the head record goes alone whatever the estimate says, because it is the
 * server's refusal of a push of it alone that settles whether it can be
 * carried, not an estimate against a ceiling a proxy may have lowered. */
/* What a record is admitted at: its footprint, the bound on what an entry
 * costs beyond it, and its pod's fields, which go on every entry of the
 * file as structured metadata -- up to two and a half kilobytes of them,
 * where the rest of an entry's metadata is a few hundred bytes. Left out,
 * a push of short lines from such a pod comes to twice what it was
 * admitted at. A field that is a stream label instead is counted here too:
 * the estimate errs high. */
static uint64_t entry_estimate(const loki_sink *ls, const record *r)
{
    uint64_t est = record_footprint(r) + LOKI_ENTRY_OVERHEAD;
    if (ls->structured_metadata)
        est += r->src->fields_len + (uint64_t)r->src->field_count * LOKI_PAIR_FRAMING;
    return est;
}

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

/* Drops the record at the head of the batch: no push can carry it, and
 * holding it would hold everything behind it. Said once. */
static void drop_head(loki_sink *ls, const char *why)
{
    if (!ls->oversized_warned) {
        ls->oversized_warned = true;
        char who[SOURCE_DESCRIBE_MAX];
        log_warn("sink %s: dropping record(s) from %s that no push can carry; %s", ls->base.name,
                 source_describe(ls->recs[0]->src, who, sizeof who), why);
    }
    /* Refused for good is answered: what was cut to send it counts. */
    cuts_settled(ls);
    sink_dropped(&ls->base, SINK_DROP_TOO_LARGE, 1);
    batch_settle(ls, 1);
}

/* ---------------------------------------------------------------- encode -- */

/* Loki validates structured-metadata keys as label names and rejects the whole
 * push if one is malformed. A JSON payload can contain any key at all, so they
 * are folded into the permitted alphabet here rather than being allowed to
 * poison a batch that would then fail permanently, over and over. */
/* What a label name may hold, by byte: 1 anywhere, 2 anywhere but the first
 * position, 0 never. Written out rather than computed from four range
 * compares, because this is read for every byte of every structured-metadata
 * key of every record, and a load beats six branches. */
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

/* Whether k is already a label name, and so needs no copy at all. A digit
 * disqualifies only the first byte, which is settled before the rest so the
 * rest is one question. Past the first byte a key long enough is tested a
 * word at a time, the last word overlapping the one before it when the
 * length is not a multiple -- a byte checked twice is still a label byte --
 * and a short one, "msg" or "level", byte by byte through the table, which
 * for a few bytes is the cheaper of the two. */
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

/* Writes one pair with the key exactly as given. Only for keys the agent
 * chose itself, which are already label names. */
/* One reserve and straight-line stores. A pair is four framed writes, and at
 * hundreds of thousands of pairs per second the framing -- reserve, tag,
 * varint, append, four times over -- cost more than the bytes. Every length
 * is known before the first byte, so nothing is marked and nothing shifts;
 * all four field numbers fit one-byte tags. */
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

/* Whether a name has a letter or a digit in it. One that has none -- "_",
 * "__", or anything that folds to that -- is in the label alphabet and is
 * not a name: Loki refuses the whole push that carries it, with a 500, and
 * goes on refusing it for as long as it is sent. A JSON member called "_"
 * is enough, or a line of C in a container's output: "bytes -= n" reads as
 * a pair whose key is "-". */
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
    /* A lifted key nearly always is a label name already -- "level", "msg",
     * "response_code" -- and then the pair is written from the record's own
     * bytes and the buffer below is never touched. The length bound is what
     * sanitize_key would have copied without truncating, so the two paths
     * agree on every key either of them accepts. One that begins with a
     * letter has said something; only one that begins with an underscore is
     * looked at further. */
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

/* The identity facts, whose keys are string literals in this file: "namespace",
 * "pod", "container" and the rest are valid label names by construction, and
 * folding them through sanitize_key() on every single entry -- a scan and a
 * copy into a 128-byte buffer, seven times per record -- was 9% of this sink's
 * profile for an answer that never changes. Lifted field keys still go through
 * put_metadata(), because those come out of a log line. A key and value that
 * are both literals have lengths that are the compiler's to know. */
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

/* The identity facts the label set left out. Sending them as metadata costs a
 * few dozen bytes per entry and keeps "which pod was that" answerable without
 * multiplying the number of streams by the number of pods. */
static bool identity_metadata(loki_sink *ls, buf *w, const record *r)
{
    /* The key lengths are compile-time constants -- these are literals in this
     * file, and WORKLOAD_KEY_LENS holds the other three -- so they are carried
     * here rather than measured with strlen on every entry of every batch. */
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
        /* The pod's own fields, on the same terms: one that label_fields
         * made a stream label is said there. Their names are plain and their
         * values clean (source_resolve_fields), so they go as they are. */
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
    /* Sized ahead like the metadata pairs: the timestamp's two varints and
     * the line, whose widths are all known, written with one reserve and no
     * end-shift. */
    uint64_t secs  = r->ts_ns / 1000000000u;
    uint64_t nanos = r->ts_ns % 1000000000u;
    size_t   tsb   = 1 + pb_varint_size(secs) + 1 + pb_varint_size(nanos);
    size_t   head  = 1 + pb_varint_size(tsb) + tsb + 1 + pb_varint_size(r->msg_len) + r->msg_len;

    /* The entry's length goes before its body, and a byte too few shifts the
     * whole body along once it is written -- which, for an entry carrying
     * metadata, was every entry. What the body will hold is bounded from
     * below before anything is written: the timestamp and the line above, the
     * record's own fields as pairs -- their bytes, less the two the record's
     * own header spends over the pair framing -- and the two memos when they
     * are the ones about to be appended. Past 127 the length takes two bytes,
     * and pb_end_big closes or widens the gap when the guess is off, which
     * for an entry that is what its parts add up to is never. */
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
        /* The log line's own fields first, and everything the agent knows
         * after them. The order is load-bearing.
         *
         * Structured metadata is a list of pairs and nothing stops the same
         * name appearing twice, which is exactly what happens when an
         * application logs a field of its own called `pod`, `node` or
         * `container` -- and plenty do. Loki resolves a repeat by taking the
         * last one, so with the identity written first the application's value
         * won: a container could rename its own pod, and an app that merely
         * logs a `node` field silently made every one of its lines appear to
         * come from somewhere else. The whole point of enrichment is that this
         * field is the agent's answer and not the workload's.
         *
         * Written last, the agent's answer wins. Nothing is dropped to achieve
         * it -- the application's value is still on the wire, it is simply no
         * longer the one a query sees -- and scripts/loki-check.sh asserts it
         * against a real server, because this rests on how Loki collapses a
         * repeat rather than on anything it promises. */
        record_field_iter it;
        log_field         f;
        const bool        plain = r->keys_plain; /* label names already */
        for (record_fields_begin(r, &it); record_field_next(&it, &f);) {
            /* Structured metadata is a string map like the labels above, so a
             * null has nowhere to go but into text. Left out instead. */
            if (ls->lift_nulls && log_field_is_null(f.val, f.val_len))
                continue;
            bool cut = false;
            if (!(plain ? put_metadata_raw_to(w, f.key, f.key_len, f.val, f.val_len)
                        : put_metadata(w, f.key, f.key_len, f.val, f.val_len, &cut)))
                return false;
            ls->enc_cuts += cut;
        }

        /* Every fact that is *not* a stream label goes here instead, so that
         * narrowing `labels` narrows the index rather than losing information.
         * That is what makes a small default label set safe: the pod name is
         * still on every entry, it just does not open a stream of its own. */
        if (!identity_metadata(ls, w, r))
            return false;

        if (r->severity != LOG_SEV_UNKNOWN && !put_severity(ls, w, r->severity))
            return false;
        /* Only when true, and only because they explain a surprising line:
         * a truncated message, one rebuilt from CRI partials, or a stack trace
         * joined out of forty. */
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

/* How much of a stream's entries go out as one StreamAdapter of their own. A
 * push may name the same label set in any number of them -- Loki appends each
 * to the one stream -- so a stream of thousands of entries goes as several,
 * each repeating its labels, a hundred bytes or so against sixteen kilobytes,
 * and none of it is ever held whole. */
static constexpr size_t LOKI_PIECE = (size_t)16 << 10;

/* A StreamAdapter begun: its tag, room for its length, and its labels. The
 * length is not known until the entries are written, so the room is a guess,
 * from `left`, what the stream's entries still to come were admitted at:
 * scaled by how the last push came out against its own (ls->fit), and no more
 * than a piece. piece_close() settles it. */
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

/* The StreamAdapter's length written into its room, and the piece given to
 * the stream. A guess that was off -- a stream whose entries come to just
 * either side of 128 bytes or 16 KB, or a push cut to a prefix of the batch,
 * whose entries come to less than the stream's estimate -- moves the entries
 * by the difference, a byte or two: the one copy this path makes. */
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

/* Encodes the first send_count records of the batch. A stream's entries are
 * threaded in arrival order, so each list is walked until it reaches the
 * cut, and a stream that starts past it is left out altogether. */
static bool encode_push(loki_sink *ls)
{
    buf_reset(&ls->packed);
    ls->raw_len    = 0;
    ls->piece_most = 0;
    uint64_t total = ls->label_bytes;
    for (uint32_t i = 0; i < ls->send_count; i++)
        total += ls->est[i];
    ls->push_est = total;
    /* The process's window, which no other stream has while this one is
     * written: see stream_window(). */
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
        /* What the stream's entries were admitted at, and so about what they
         * come to; less, as they are written. A push the ceiling cut to a
         * prefix of the batch carries fewer of them than that, and a piece's
         * length guessed from it can then be too wide, which piece_close()
         * puts right. */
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

/* Decides what the next push carries and encodes it: the longest prefix of
 * the batch that fits under the ceiling, which is the whole batch unless the
 * ceiling has moved under it, and the head record alone at the least. False
 * when nothing is left to send, or the encoder failed and the batch went
 * with it. */
/* One of the batch's arrays, its first `n` elements reordered: those marked
 * first, then the rest, each in the order they had. */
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

/* With tenant_from: of the records that are due, those of the first one's
 * tenant are brought to the front, in the order they had, and their number
 * is the answer -- what one push can be of. The streams are threaded again
 * behind the move. Without tenant_from the whole batch is one tenant's. */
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

/* The timer has no callback. Its only job is to give the event loop a
 * deadline, so that a batch waiting on its timeout or a retry waiting on its
 * backoff is not slept through. The work itself happens in tick(). */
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
    /* Wake up while the request is outstanding so http_tick() can enforce its
     * own deadline even if the server never says anything at all. */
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

/* `why` is what the attempt came back with, and it goes on the line an
 * operator reads: without it a sink that is down and a sink that is slow
 * look the same. */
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
        /* Jitter, so that every agent on every node in the cluster does not
         * come back at the same instant and knock over a Loki that is only
         * just recovering. */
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

/* The limit out of Loki's refusal of a push larger than its message limit --
 * "grpc: received message larger than max (5242880 vs. 4194304)", the second
 * number -- or zero when the body does not say. */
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
        while (k < nlen && tolower((unsigned char)r->body[i + k]) == tolower((unsigned char)needle[k]))
            k++;
        if (k == nlen)
            return true;
    }
    return false;
}

/* Loki's 400s are specific and its message says which one it is. Turning that
 * into a sentence about what to change is worth the twenty lines: the raw
 * body is truncated in the log, and the difference between "your clock is
 * wrong" and "your Loki is too old" is an afternoon. */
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

    /* An answer not read in full is an answer (http.h), and its status the
     * verdict: a refusal sent again would be refused again, for ever, with
     * every file behind it unread, and a success sent again is stored
     * twice. */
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

        /* The room `packed` keeps, measured before the release below, which
         * resets it: measured after, it is zero, and a keep of zero frees. It
         * follows the largest of the last few pushes (see buf_recent), and is
         * twice what was asked of it, because a buffer grows by doubling to
         * the first power of two that holds that: what went out, and the room
         * the stream asks for past it (snappy_stream_slack), which follows the
         * longest piece -- an entry a stack trace long crosses the line by
         * as much as it is long. */
        size_t most = buf_recent_most(&ls->pushed, ls->packed.len) +
                      snappy_stream_slack(buf_recent_most(&ls->raw_recent, ls->raw_len),
                                          buf_recent_most(&ls->piece_recent, ls->piece_most));

        /* The push, which is the batch unless the ceiling cut it; what it
         * did not cover leads the next one. Dropping the last reference is
         * what acknowledges each record to its source file, which is what
         * lets the checkpoint move. */
        cuts_settled(ls);
        batch_settle(ls, ls->send_count);

        /* Left to itself `packed` only grows: one unusually large batch -- a
         * backlog drained at startup, or the queue emptying after Loki has
         * been away -- doubles it to fit, and it would stay that size. So it
         * keeps the room the recent pushes needed and returns the rest. A
         * buffer returned is mapped again by the next push that needs it and
         * faulted in a page at a time, which is why the keep follows the
         * recent pushes rather than the last one; a spike is still forgotten
         * a few pushes on, rather than pinning the memory for the life of the
         * process.
         *
         * Only on this path. The retry path below sends `packed` again, and a
         * buffer freed underneath a retry would be sending freed memory. Here
         * the exchange is over -- http clears its borrow of the body before
         * calling this back -- so it is ours again. */
        buf_reset(&ls->packed);
        buf_shrink(&ls->packed, 2 * most);

        ls->state           = LOKI_IDLE;
        ls->attempt         = 0;
        ls->auth_complained = false;

        /* A lowered ceiling climbs back, one doubling per interval of
         * pushes accepted without a refusal, towards what Loki said it
         * takes, or the configured value when the refusal named no limit:
         * one that overshoots costs a refused push and comes down again. */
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

    /* A refused credential is held, not dropped, as every other sink holds
     * one. Loki itself has no credential to refuse -- the 401 is a missing
     * tenant header, or whatever proxy sits in front saying no -- and what
     * fixes either is a configuration change, after which these records
     * should still be here. Once per outage at warning level, with the hint;
     * the retry line below carries the status on its own schedule. */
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

    /* Loki's answer to a push larger than its message limit. The body names
     * the limit -- the second number of "larger than max (5242880 vs.
     * 4194304)" -- and the refused push is in hand with its size known, so
     * the ceiling moves below both and the batch is re-cut into pushes that
     * fit. A 413 is read the same way; its body names nothing, so the push's
     * own size is what the ceiling moves under. Retried at once, on the
     * ordinary backoff: this is not an outage, and the next push is a
     * different request.
     *
     * Every refusal either shortens the push or drops it, which is what keeps
     * this from going round for ever against a server that refuses whatever
     * it is sent. A push of one record that is refused is that record
     * refused, and it is dropped. A push the new ceiling would not shorten --
     * already under the floor, or all label sets -- is not too large, it is
     * refused, and falls through to be dropped like any other 4xx. */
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
        /* The ceiling is held against what records are admitted at, and
         * this push came to more than it was admitted at: its records were
         * taken into the batch before their pod's fields grew. By its
         * estimate it is under any ceiling the refusal could name, and no
         * prefix of it would be shorter. So the ceiling comes down in the
         * estimate's own measure, as far below what the push was admitted
         * at as `next` is below what it came to. */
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

    /* Any other 4xx means Loki understood us and said no. Sending it again
     * would fail the same way for as long as the agent runs, so the push is
     * dropped and counted -- loudly, with whatever the server said about why.
     * A 3xx is neither: it is about the url, not the batch, and the retry
     * line names where the server pointed. */
    bool permanent = too_large || (r->ok && r->status >= 400 && r->status < 500 &&
                                   r->status != 429 && r->status != 408);
    /* And a 5xx that is one in status only. Loki answers a push it finds
     * invalid -- a label or metadata name it will not have -- with a 500
     * and a sentence saying so, and will answer the same push the same way
     * for ever: held for an outage, it is every file on the node unread
     * behind one line. The sink sends no such name, so this is for the
     * rule it does not know yet. */
    if (r->ok && r->status >= 500 && body_mentions(r, "invalid name"))
        permanent = true;
    if (permanent) {
        int n = (int)(r->body_len > 400 ? 400 : r->body_len);
        /* "Some or all": Loki drops the entries it objects to -- too old,
         * too far behind, too large -- ingests the rest, and still answers
         * 400, so the count here is what was refused a second try, not what
         * was lost. */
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
        /* Keep waking while the request is out: http_tick enforces the
         * deadline even against a server that says nothing at all. */
        arm_timer(ls, 1000);
        return false;
    }
    if (ls->state == LOKI_BACKOFF) {
        if (now_ms < ls->next_try_ms) {
            /* The timer runs on the loop's clock and this on its own: woken
             * a few milliseconds early, ask again for the rest, or the retry
             * waits for whatever wakes the loop next. */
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
            /* No push can carry it: Loki has said what it takes, and this is
             * more. Neither max_push_bytes nor a ceiling lowered by a refusal
             * that named no limit counts -- a record over those goes in a
             * push of its own, below, and Loki's answer to that push settles
             * it. Leaving it at the head of the queue stops the sink for
             * good, the same way an unlabellable record below would: the
             * queue fills, the tailer is refused, and the checkpoint never
             * passes it. Drop it, count it, say so once. */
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
        /* The push has a ceiling the server owns, so stop before it rather
         * than learn of it from a refusal. Decided before the stream lookup
         * and the pop, so a record that does not fit stays in the queue and
         * opens no stream in a batch it will not be part of. */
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
            /* Nothing about this record will change: its label set is over the
             * limit, or empty, and will be again next time. Leaving it at
             * the head of the queue stops the sink for good -- the queue fills,
             * the tailer is refused, and because the record is never acked the
             * checkpoint never advances, so a restart reads the same line and
             * wedges again. Drop it, count it, and say so once. */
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
        /* Nothing left to take: the flush that was asked for has happened.
         * Clearing this in batch_release() instead meant a shutdown that
         * needed two batches sat out a full batch_timeout waiting for the
         * second one, having already been told not to wait. */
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
    /* While part of a batch is still going, a tenant a push, the clock is
     * that part's: what has come in behind it is not old for its being. */
    bool due = full ||
               (!ls->due_count && now_ms - ls->first_added_ms >= ls->batch_timeout_ms);
    if (ls->tenants && due) {
        /* All of it goes now, a tenant a push. */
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
    /* Cleared where the flush it asked for actually happens. Clearing it only
     * on the queue-empty path left it set for ever on a sink whose queue is
     * never empty at a tick boundary -- a busy one -- and a permanently-set
     * flush_now sends every batch the instant it holds a single record,
     * disabling timeout batching altogether. */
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

/* One of several: what the first has learned of the ceiling. A Loki that
 * takes less than max_push_bytes has said so to the first lane, with a
 * refusal; a lane that starts from the configured figure has to be refused
 * in its turn, and while it is every lane waits. The limit Loki named goes
 * with it, which is what a record is held to as it is taken and what the
 * ceiling climbs back towards, and so do the times the climb is paced by.
 * The gauge is the sink's, not the lane's, so it goes back to what the first
 * set it to. */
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

/* The batch is in the order its records left the queue: its first is the
 * oldest. */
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
    /* strdup'd, like tenant below: these point into the configuration's YAML
     * arena, the sink is built once and never rebuilt, and a reload frees that
     * arena underneath it. No more than the array holds, whatever the count
     * says. */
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
    /* Said at startup rather than discovered from the batch sizes: the
     * setting still bounds what is held, it just stops being what closes a
     * batch. */
    if (ls->batch_bytes > ls->max_push_bytes)
        log_info("sink %s: batch_bytes is above max_push_bytes (%" PRIu64 "); batches close "
                 "at the push ceiling",
                 sc->name, ls->max_push_bytes);
    str_copy(ls->path, sizeof(ls->path), path);
    str_copy(ls->node, sizeof(ls->node), node ? node : "");

    /* The configuration held these to SINK_STATIC_LABELS_TEXT bytes when it
     * was read; one that does not fit here came from somewhere that did not,
     * and a sink missing a label it was told to carry is not started. */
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
    /* Visible because it moves on its own: a value below the configured one
     * is Loki having refused a push, and says what Loki takes. */
    ls->m_ceiling = metrics_series(
        metrics_define("logagent_loki_max_push_bytes", METRIC_GAUGE,
                       "The ceiling on an encoded push: max_push_bytes, lowered when Loki "
                       "refuses a push as larger than it accepts.",
                       "sink"),
        ls->base.name);
    /* And the value it started from, so that "lowered" is a comparison a
     * dashboard can make rather than a number it has to know. Both are set
     * when the sink first works: see ceiling_shown. */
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
