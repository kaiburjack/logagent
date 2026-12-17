/* sink_es.c -- batches records and posts them to Elasticsearch's _bulk API.
 *
 * NDJSON: for each document an action line naming its index, then the
 * document. One request may name any number of indices, so unlike
 * sink_loki.c there is no grouping pass.
 *
 *      queue ──> batch ──> {"create":{"_index":"logs-k8s-prod"}}
 *                          {"@timestamp":…,"message":…}
 *                          {"create":{"_index":"logs-k8s-demo"}}
 *                          {"@timestamp":…,"message":…}       ──> POST /_bulk
 *
 * Field names are ECS, which Kibana reads. Keys are dotted, not nested, so
 * the identity block can be one memoized byte string.
 *
 * _bulk can succeed partially: 200 with a status per item, and under load a
 * subset refused with 429. So each record is settled alone: accepted ones are
 * released, refused ones held to lead the next attempt.
 *
 * Otherwise this follows the Loki sink: three states, peek-then-pop batching,
 * jittered backoff, and a reference on every record until the server
 * accounts for it.
 */
#include <arpa/inet.h>
#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "deflate.h"
#include "eswire.h"
#include "http.h"
#include "httplog.h"
#include "parse.h"
#include "log.h"
#include "sink.h"
#include "workload.h"
#include "util.h"

static constexpr unsigned ES_BACKOFF_BASE = 500u;
static constexpr unsigned ES_BACKOFF_MAX  = 30000u;
static constexpr int ES_COMPLAIN_EVERY    = 10;

/* http.max_content_length defaults to 100MB; a third of it leaves room for a
 * proxy with a smaller limit. The soft ceiling, on the encoded body, leaves
 * room for one more document after the last that fitted. */
static constexpr unsigned ES_MAX_REQUEST = 32u * 1024 * 1024;
static constexpr unsigned ES_MAX_DOC     = 1u * 1024 * 1024;
static constexpr unsigned ES_SOFT_CEILING = ES_MAX_REQUEST - ES_MAX_DOC - 64u * 1024;
/* Unsigned: a request cap below the document cap would wrap, and the size
 * test would never close a batch. */
static_assert(ES_MAX_REQUEST > ES_MAX_DOC + 64u * 1024,
              "ES_SOFT_CEILING would wrap: the request cap must exceed the "
              "document cap plus its margin");

/* Lifted field values are cut to this on a UTF-8 boundary. Elasticsearch
 * refuses keywords over 32766 bytes, and templates with ignore_above stop
 * indexing well before; the whole line is still in `message`. */
static constexpr int ES_FIELD_MAX = 1024;

/* filter_path bounds the response by the batch: about 80 bytes per item at
 * worst, so 8 MB covers 100,000 refused documents, more than any batch. A
 * response too large to read could settle no record. */
static constexpr unsigned ES_MAX_RESPONSE = 8u * 1024 * 1024;

/* error.reason is not requested: it restates the type at unbounded length
 * (a mapper_parsing_exception quotes the document). */
#define ES_FILTER_PATH "filter_path=took,errors,items.*.status,items.*.error.type"

typedef enum {
    ES_IDLE = 0, /* accumulating */
    ES_INFLIGHT, /* a bulk request is waiting for its response */
    ES_BACKOFF,  /* it failed, or was partly refused; what is left goes again */
} es_state;

typedef struct {
    sink         base;
    evloop      *loop;
    http_client *http;

    char     path[768]; /* "/_bulk?filter_path=..." and maybe "&pipeline=..." */
    char     node[256];
    es_index index;

    char    *label_fields[SINK_MAX_LABEL_FIELDS]; /* owned; see sink_es_new */
    size_t   label_field_lens[SINK_MAX_LABEL_FIELDS];
    /* parse.json.lift_nulls; see the note in sink_gcp.c. */
    bool     lift_nulls;
    uint32_t label_field_count;
    uint32_t batch_entries;
    uint64_t batch_bytes;
    uint64_t batch_timeout_ms;

    /* The credential, kept as the finished header value. Rebuilt when the
     * file is re-read: at startup and when the server rejects it. */
    char *username;
    char *password_file;
    char *api_key_file;
    char  auth[2304];
    bool  have_auth;
    bool  auth_complained; /* the warning is once per outage, the reload is not */

    es_state state;

    /* recs[] holds one reference per record: [0, enc_count) is encoded and
     * settled by the response (verdict[]), [enc_count, rec_count) is the
     * carry that leads the next request. */
    record **recs;
    uint8_t *verdict; /* one es_item per encoded document, from the response */
    /* Per slot of recs[]: fault refusals so far (es_refusals_judge). */
    uint8_t *faults;
    uint32_t rec_count;
    uint32_t enc_count;
    uint64_t rec_bytes;
    uint64_t first_added_ms;
    bool     flush_now; /* upstream is blocked on us; stop waiting */

    /* Action line and identity fields, encoded once per (file, stream) run.
     * The inode catches a reused source address, the serial a relabel. */
    buf           id_memo;
    const source *id_src;
    ino_t         id_ino;
    uint32_t      id_serial;
    log_stream    id_stream;
    /* With document ids the memo has two parts and the record's stamp and
     * offset go between them; id_split is where the first ends (0 without). */
    size_t   id_split;
    uint64_t id_birth;
    /* The index name in the memo was cut to fit (fields_cut). */
    bool     id_cut;
    bool     doc_ids;
    /* Values cut in the last document encoded (fields_cut). */
    uint32_t doc_cuts;
    /* The node name in ids: $NODE_NAME, else the host name. */
    char     id_node[256];
    /* Cluster name and static labels as members, comma first. */
    buf      fixed;

    /* How large a request may grow: ES_SOFT_CEILING, or less while something
     * on the way refuses requests that large; see sink_ceiling. */
    sink_ceiling ceiling;
    /* After a too-large refusal, half as many documents per request, so a
     * refusal caused by one document narrows down to it. 0: no limit. */
    uint32_t enc_limit;

    /* Refusals that may pass (eswire.h). `held_for_privilege`: all that is
     * held, per the last response, is held for a privilege. */
    es_refusals refusals;
    bool        held_for_privilege;
    bool        privilege_said;

    /* The request: NDJSON in `body`, or with gzip compressed into `packed`
     * straight from the compressor's window, never held whole uncompressed.
     * http borrows it in flight; a retry re-encodes rather than resends. */
    buf        body;
    buf        packed;
    size_t     raw_len;    /* the request's length uncompressed */
    buf_recent sent;       /* the wire's length in the last requests */
    buf_recent raw_recent; /* raw_len in the last requests */
    bool       gzip;
    gzip_ctx  *gz; /* the process's: see gzip_shared() */

    /* A document over ES_MAX_DOC is re-encoded with `cut_len` bytes of its
     * message (fit_document()); `msg_enc` is the last message's encoded size.
     * `cut_at` marks cut documents, a bit each, counted when settled. */
    bool      cut;
    size_t    cut_len;
    size_t    msg_enc;
    uint64_t *cut_at;
    /* Values cut per encoded document, counted like cut_at when its request
     * settles it for good, since retries, splits and holds re-encode. */
    uint8_t  *fcut;

    uint32_t    attempt;
    uint64_t    sent_at;
    uint64_t    next_try_ms;
    uint64_t    batch_started_ms;
    loop_timer *timer;

    metric *m_bulks;
    metric *m_retries;
    metric *m_bytes;
    metric *m_rejected;
    metric *m_cut;
} es_sink;

/* ------------------------------------------------------------ credential -- */

/* The first line of a file, as k8s.c reads a serviceaccount token. */
static bool read_secret(const char *path, char *dst, size_t cap)
{
    FILE *f = fopen(path, "re");
    if (!f)
        return false;
    size_t n    = fread(dst, 1, cap - 1, f);
    bool   more = n == cap - 1 && fgetc(f) != EOF;
    dst[n]      = '\0';
    fclose(f);
    if (more)
        return false; /* cut short it is a wrong credential, not a shorter one */
    /* Only the first line: http.c refuses a newline in the Authorization
     * header as injection, so the request could never start. */
    for (n = 0; n + 1 < cap && dst[n] != '\0' && dst[n] != '\r' && dst[n] != '\n'; n++)
        ;
    dst[n] = '\0';
    return n > 0;
}

/* Builds the Authorization header value, or leaves the sink without one. The
 * file's name may be logged; its content never is, on any path. */
static bool load_credential(es_sink *es)
{
    /* Built aside and committed only when whole. Kubernetes updates a Secret
     * by swapping a symlink, so a read can fail for a moment; a failed read
     * keeps the current credential rather than sending none. */
    char next[sizeof(es->auth)];

    if (es->api_key_file) {
        char key[1536];
        if (!read_secret(es->api_key_file, key, sizeof(key))) {
            log_warn("sink %s: could not read the api key from %s; keeping the one in hand",
                     es->base.name, es->api_key_file);
            return false;
        }
        snprintf(next, sizeof(next), "ApiKey %s", key);
    } else if (es->username && es->password_file) {
        char pass[512];
        if (!read_secret(es->password_file, pass, sizeof(pass))) {
            log_warn("sink %s: could not read the password from %s; keeping the one in hand",
                     es->base.name, es->password_file);
            return false;
        }
        char pair[832];
        int  n = snprintf(pair, sizeof(pair), "%s:%s", es->username, pass);
        char b64[1152];
        if (n <= 0 || (size_t)n >= sizeof(pair) ||
            base64_encode(b64, sizeof(b64), pair, (size_t)n) < 0) {
            log_warn("sink %s: the basic credential does not fit", es->base.name);
            return false;
        }
        snprintf(next, sizeof(next), "Basic %s", b64);
    } else {
        /* None configured, which is a choice and not a fault. */
        es->have_auth = false;
        return true;
    }

    memcpy(es->auth, next, sizeof(es->auth));
    es->have_auth = true;
    return true;
}

/* --------------------------------------------------------------- encoder -- */

static const char *or_empty(const char *s)
{
    return s ? s : "";
}

/* The log.level pair, comma first, with its length. ECS uses lower case and
 * "critical" for FATAL, "warning" for WARN. An unknown severity is left out
 * rather than guessed. */
#define ECS_LEVEL(name) { ",\"log.level\":\"" name "\"", sizeof(",\"log.level\":\"" name "\"") - 1 }
static const struct {
    const char *pair;
    size_t      len;
} SEV_ECS[LOG_SEV_FATAL + 1] = {
    [LOG_SEV_TRACE] = ECS_LEVEL("trace"),   [LOG_SEV_DEBUG] = ECS_LEVEL("debug"),
    [LOG_SEV_INFO] = ECS_LEVEL("info"),     [LOG_SEV_NOTICE] = ECS_LEVEL("notice"),
    [LOG_SEV_WARN] = ECS_LEVEL("warning"),  [LOG_SEV_ERROR] = ECS_LEVEL("error"),
    [LOG_SEV_FATAL] = ECS_LEVEL("critical"),
};

/* Bytes allowed in a field name; others become '_'. A dot would nest the
 * value under a parent that may be a string elsewhere: a mapping conflict. */
static const unsigned char KEY_BYTE[256] = {
    ['a'] = 1, ['b'] = 1, ['c'] = 1, ['d'] = 1, ['e'] = 1, ['f'] = 1, ['g'] = 1, ['h'] = 1,
    ['i'] = 1, ['j'] = 1, ['k'] = 1, ['l'] = 1, ['m'] = 1, ['n'] = 1, ['o'] = 1, ['p'] = 1,
    ['q'] = 1, ['r'] = 1, ['s'] = 1, ['t'] = 1, ['u'] = 1, ['v'] = 1, ['w'] = 1, ['x'] = 1,
    ['y'] = 1, ['z'] = 1, ['A'] = 1, ['B'] = 1, ['C'] = 1, ['D'] = 1, ['E'] = 1, ['F'] = 1,
    ['G'] = 1, ['H'] = 1, ['I'] = 1, ['J'] = 1, ['K'] = 1, ['L'] = 1, ['M'] = 1, ['N'] = 1,
    ['O'] = 1, ['P'] = 1, ['Q'] = 1, ['R'] = 1, ['S'] = 1, ['T'] = 1, ['U'] = 1, ['V'] = 1,
    ['W'] = 1, ['X'] = 1, ['Y'] = 1, ['Z'] = 1, ['0'] = 1, ['1'] = 1, ['2'] = 1, ['3'] = 1,
    ['4'] = 1, ['5'] = 1, ['6'] = 1, ['7'] = 1, ['8'] = 1, ['9'] = 1, ['_'] = 1, ['-'] = 1,
};

/* Writes into reserved room through its own pointer, so the compiler need not
 * reload the buffer's length after each char stored. */
static void fold_key(char *out, const char *key, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)key[i];
        out[i]          = KEY_BYTE[c] ? (char)c : '_';
    }
}

/* A plain key (record.keys_plain) needs no folding: copied as two overlapping
 * words, or bytewise below four, since a memcpy call costs as much as folding. */
static void copy_plain_key(char *out, const char *key, size_t len)
{
    if (len >= 8 && len <= 16) {
        memcpy(out, key, 8);
        memcpy(out + (len - 8), key + (len - 8), 8);
    } else if (len >= 4 && len < 8) {
        memcpy(out, key, 4);
        memcpy(out + (len - 4), key + (len - 4), 4);
    } else if (len < 4) {
        for (size_t i = 0; i < len; i++)
            out[i] = key[i];
    } else {
        memcpy(out, key, len);
    }
}

/* One "key":"value" pair, comma first (the identity block opens with a field
 * always present). For this file's dotted ECS keys; keys from log lines go
 * through put_lifted. A literal key makes comma, quotes and name one append. */
#define PUT_PAIR(b, key, val, vlen)                                                           \
    (buf_puts_lit((b), ",\"" key "\":\"") != 0 ||                                             \
             buf_append_json_escaped((b), (val), (vlen)) != 0                                 \
         ? -1                                                                                 \
         : buf_putc((b), '"'))

/* A pair whose name an application chose, under labels, or at the top level
 * when promoted. Everything before the value has a known length, so it is one
 * reserve and plain stores; a null value goes without its opening quote. */
static constexpr size_t LABELS_LEN = sizeof("labels.") - 1;

static int put_lifted(buf *b, bool promoted, const char *key, size_t klen, bool plain,
                      const char *val, size_t vlen, bool lift_nulls)
{
    size_t plen = promoted ? 0 : LABELS_LEN;
    size_t head = 2 + plen + klen + 3;
    if (buf_reserve(b, head) != 0)
        return -1;
    char *o = b->p + b->len;
    memcpy(o, ",\"", 2);
    if (!promoted)
        memcpy(o + 2, "labels.", LABELS_LEN);
    if (plain)
        copy_plain_key(o + 2 + plen, key, klen);
    else
        fold_key(o + 2 + plen, key, klen);
    memcpy(o + 2 + plen + klen, "\":\"", 3);

    /* A null is written as null, not text: this is a document, not a string
     * map. It does not break the all-strings rule (the first document to carry
     * a name fixes its type): Elasticsearch neither maps nor indexes a null. */
    if (lift_nulls && log_field_is_null(val, vlen)) {
        b->len += head - 1;
        return buf_puts_lit(b, "null");
    }

    b->len += head;
    if (buf_append_json_escaped(b, val, vlen) != 0)
        return -1;
    return buf_putc(b, '"');
}

#define PUT_LIT(b, key, val)                                       \
    ((val) && *(val) ? PUT_PAIR((b), key, (val), strlen(val)) : 0)

/* Whether a lifted field is in label_fields and so goes at the top level. */
static bool is_promoted(const es_sink *es, const char *key, size_t klen)
{
    for (uint32_t i = 0; i < es->label_field_count; i++) {
        if (es->label_field_lens[i] == klen && memcmp(es->label_fields[i], key, klen) == 0)
            return true;
    }
    return false;
}

/* The index this record's document goes to, and whether its name was cut. */
static size_t index_for(const es_sink *es, const record *r, char *dst, size_t cap, bool *cut)
{
    const char *v[ES_INDEX_VALUES] = { nullptr };
    v[0] = r->src->pod.namespace_;
    v[1] = r->src->pod.pod;
    v[2] = r->src->pod.container;
    v[3] = es->node;
    v[4] = log_stream_name(r->stream);
    v[5] = r->src->pod.pod_uid;
    v[6] = r->src->workload[WL_APP];
    v[7] = r->src->workload[WL_INSTANCE];
    v[8] = r->src->workload[WL_COMPONENT];
    return es_index_render_cut(&es->index, v, dst, cap, cut);
}

/* The action line and identity half of the document, the same for every
 * record of a run from one file, so built once and appended verbatim. The
 * index goes on the action line even when constant: one code path. */
static bool identity_memo(es_sink *es, const record *r)
{
    const source *src = r->src;
    if (es->id_src == src && es->id_ino == src->ino && es->id_stream == r->stream &&
        es->id_serial == src->serial && es->id_birth == src->birth_ns)
        return true;

    /* Invalidated first: a failure midway must not leave half a memo valid. */
    es->id_src = nullptr;
    buf_reset(&es->id_memo);
    buf *b = &es->id_memo;

    char   idx[ES_INDEX_MAX];
    size_t idx_len = index_for(es, r, idx, sizeof(idx), &es->id_cut);
    if (idx_len == 0)
        return false;

    if (buf_puts_lit(b, "{\"create\":{\"_index\":\"") != 0 || buf_append(b, idx, idx_len) != 0)
        return false;

    /* The document id: node, inode, file birth time, then the record's
     * first-line time and offset (added by encode_entry()). A resent record
     * (lost response, replay after restart, a proxy's 504 for a write that
     * happened) then gets "already exists", not a second copy. The times keep
     * a rewritten file or a reused inode from passing a new record off as an
     * old one, which would count as delivered but never be stored. */
    es->id_split = 0;
    if (es->doc_ids) {
        char   tail[64];
        size_t n = 0;
        tail[n++] = '-';
        n += hex64_put(tail + n, (uint64_t)src->ino);
        tail[n++] = '-';
        n += hex64_put(tail + n, src->birth_ns);
        tail[n++] = '-';
        if (buf_puts_lit(b, "\",\"_id\":\"") != 0 ||
            buf_append_json_escaped(b, es->id_node, strlen(es->id_node)) != 0 ||
            buf_append(b, tail, n) != 0)
            return false;
        es->id_split = b->len;
    }

    if (buf_puts_lit(b, "\"}}\n{\"stream\":\"") != 0 ||
        buf_puts(b, log_stream_name(r->stream)) != 0 || buf_putc(b, '"') != 0)
        return false;

    /* Both spellings where there are two: kubernetes.* for Elastic's
     * Kubernetes dashboards, container.name and host.name for generic ECS
     * readers. Filebeat sends both. */
    if (PUT_LIT(b, "kubernetes.namespace", src->pod.namespace_) != 0 ||
        PUT_LIT(b, "kubernetes.pod.name", src->pod.pod) != 0 ||
        PUT_LIT(b, "kubernetes.pod.uid", src->pod.pod_uid) != 0 ||
        PUT_LIT(b, "kubernetes.container.name", src->pod.container) != 0 ||
        PUT_LIT(b, "container.name", src->pod.container) != 0 ||
        PUT_LIT(b, "kubernetes.node.name", es->node) != 0 ||
        PUT_LIT(b, "host.name", es->node) != 0 ||
        PUT_LIT(b, "log.file.path", src->path) != 0)
        return false;
    /* orchestrator.cluster.name is ECS's place for the cluster, fields.*
     * Filebeat's for operator-set values. Both contain a dot, so no lifted
     * field can collide with them (see below). */
    if (buf_append(b, es->fixed.p, es->fixed.len) != 0)
        return false;

    /* The workload: service.name is ECS's field for `app`; ECS has none for
     * instance or component, so all three also go under kubernetes.workload,
     * as in the Loki sink. Not under labels, where lifted fields go: an app's
     * own "app" field would repeat it, and Elasticsearch refuses the document.
     * Lifted keys have no dots (fold_key), so dotted names cannot collide. */
    if (PUT_LIT(b, "service.name", src->workload[WL_APP]) != 0)
        return false;
    for (int w = 0; w < WL_COUNT; w++) {
        const char *v = src->workload[w];
        if (!v || !*v)
            continue;
        if (buf_puts_lit(b, ",\"kubernetes.workload.") != 0 ||
            buf_append(b, WORKLOAD_KEYS[w], WORKLOAD_KEY_LENS[w]) != 0 ||
            buf_puts_lit(b, "\":\"") != 0 || buf_append_json_escaped(b, v, strlen(v)) != 0 ||
            buf_putc(b, '"') != 0)
            return false;
    }

    /* The pod's fields (enrich.fields), under kubernetes.labels. as Filebeat
     * writes pod labels; dotted for the same reason as the workload. */
    const char *fname, *fval;
    size_t      nlen, vlen;
    for (uint32_t n = 0; source_field_at(src, n, &fname, &nlen, &fval, &vlen); n++) {
        if (buf_puts_lit(b, ",\"kubernetes.labels.") != 0 || buf_append(b, fname, nlen) != 0 ||
            buf_puts_lit(b, "\":\"") != 0 || buf_append_json_escaped(b, fval, vlen) != 0 ||
            buf_putc(b, '"') != 0)
            return false;
    }

    es->id_src    = src;
    es->id_ino    = src->ino;
    es->id_stream = r->stream;
    es->id_serial = src->serial;
    es->id_birth  = src->birth_ns;
    return true;
}

/* Digits straight into the buffer; u64_decimal() needs 20 bytes of room. */
static int put_u64(buf *b, uint64_t v)
{
    if (buf_reserve(b, 20) != 0)
        return -1;
    b->len += u64_decimal(b->p + b->len, v);
    return 0;
}

/* "key":number, comma first; the key a literal, as in PUT_PAIR. */
#define PUT_NUMBER(b, key, v) (buf_puts_lit((b), ",\"" key "\":") != 0 ? -1 : put_u64((b), (v)))

#define PUT_SLOT(b, key, sl) ((sl)->v ? PUT_PAIR((b), key, (sl)->v, (sl)->len) : 0)

/* ECS maps client.ip as an ip, and Elasticsearch refuses the whole document
 * if the value is not one. Log lines hold "10.0.0.1:53124", host names or
 * "unknown", so check with libc's inet_pton rather than a hand-made parser. */
static bool is_ip_literal(const char *s, uint32_t len)
{
    char tmp[INET6_ADDRSTRLEN];
    if (len == 0 || len >= sizeof(tmp))
        return false;
    memcpy(tmp, s, len);
    tmp[len] = '\0';

    struct in_addr  v4;
    struct in6_addr v6;
    return inet_pton(AF_INET, tmp, &v4) == 1 || inet_pton(AF_INET6, tmp, &v6) == 1;
}

/* An access log in ECS's fields. The only non-string values: an open key set
 * goes as text because the first document fixes a field's type, but this set
 * is closed and always typed the same, as ECS's numbers. */
static int encode_http(buf *b, const httplog_val *slot)
{
    if (PUT_SLOT(b, "http.request.method", &slot[HTTPLOG_METHOD]) != 0 ||
        PUT_SLOT(b, "url.original", &slot[HTTPLOG_URL]) != 0 ||
        PUT_SLOT(b, "user_agent.original", &slot[HTTPLOG_UA]) != 0 ||
        PUT_SLOT(b, "http.request.referrer", &slot[HTTPLOG_REFERER]) != 0)
        return -1;

    /* ECS spells the version "1.1"; an access log writes "HTTP/1.1". */
    const httplog_val *proto = &slot[HTTPLOG_PROTOCOL];
    if (proto->v) {
        const char *v = proto->v;
        uint32_t    n = proto->len;
        if (n > 5 && (memcmp(v, "HTTP/", 5) == 0 || memcmp(v, "http/", 5) == 0)) {
            v += 5;
            n -= 5;
        }
        if (n && PUT_PAIR(b, "http.version", v, n) != 0)
            return -1;
    }

    const httplog_val *ip = &slot[HTTPLOG_REMOTE_IP];
    if (ip->v) {
        /* Not an address: ECS puts it in client.address. */
        if (is_ip_literal(ip->v, ip->len)) {
            if (PUT_PAIR(b, "client.ip", ip->v, ip->len) != 0)
                return -1;
        } else if (PUT_PAIR(b, "client.address", ip->v, ip->len) != 0) {
            return -1;
        }
    }

    if (slot[HTTPLOG_STATUS].v &&
        PUT_NUMBER(b, "http.response.status_code", httplog_number(&slot[HTTPLOG_STATUS])) != 0)
        return -1;
    if (slot[HTTPLOG_REQ_SIZE].v &&
        PUT_NUMBER(b, "http.request.body.bytes", httplog_number(&slot[HTTPLOG_REQ_SIZE])) != 0)
        return -1;
    if (slot[HTTPLOG_RESP_SIZE].v &&
        PUT_NUMBER(b, "http.response.body.bytes", httplog_number(&slot[HTTPLOG_RESP_SIZE])) != 0)
        return -1;

    if (slot[HTTPLOG_LATENCY_MS].v) {
        uint64_t ms = httplog_number(&slot[HTTPLOG_LATENCY_MS]);
        /* ECS durations are in nanoseconds. Guarded: the digits come from a
         * log line and may be implausible. */
        if (ms <= UINT64_MAX / 1000000u &&
            PUT_NUMBER(b, "event.duration", ms * 1000000u) != 0)
            return -1;
    }
    return 0;
}

static int encode_entry(es_sink *es, buf *b, const record *r)
{
    if (!identity_memo(es, r))
        return -1;
    es->doc_cuts = es->id_cut;
    if (es->id_split) {
        char   stamp[9];
        size_t sn = hex64_put(stamp, r->stamp);
        stamp[sn++] = '-';
        if (buf_append(b, es->id_memo.p, es->id_split) != 0 || buf_append(b, stamp, sn) != 0 ||
            put_u64(b, (uint64_t)r->end_offset) != 0 ||
            buf_append(b, es->id_memo.p + es->id_split, es->id_memo.len - es->id_split) != 0)
            return -1;
    } else if (buf_append(b, es->id_memo.p, es->id_memo.len) != 0) {
        return -1;
    }

    /* Formatted in place; the closing quote goes on its terminator. */
    if (buf_puts_lit(b, ",\"@timestamp\":\"") != 0 || buf_reserve(b, 32) != 0)
        return -1;
    size_t n = rfc3339_format(r->ts_ns, b->p + b->len, 32);
    if (n == 0)
        return -1;
    b->p[b->len + n] = '"';
    b->len += n + 1;

    if (SEV_ECS[r->severity].pair &&
        buf_append(b, SEV_ECS[r->severity].pair, SEV_ECS[r->severity].len) != 0)
        return -1;

    /* Marks, only when set, as strings since the first document fixes the
     * mapping. Names match the Loki sink's; joined_lines is a count. Under
     * log., ECS's place for facts about the record, out of reach of
     * application field names. */
    if ((r->truncated || es->cut) && buf_puts_lit(b, ",\"log.truncated\":\"true\"") != 0)
        return -1;
    if (r->reassembled && buf_puts_lit(b, ",\"log.reassembled\":\"true\"") != 0)
        return -1;
    if (r->joined) {
        if (buf_puts_lit(b, ",\"log.joined_lines\":\"") != 0 ||
            put_u64(b, r->line_count) != 0 || buf_putc(b, '"') != 0)
            return -1;
    }

    /* An access log also gets ECS's http.*, url.* and client.*. `consumed`
     * marks the fields used there so they are not repeated under labels,
     * except one the operator promoted by name (below). */
    httplog_val slot[HTTPLOG_COUNT] = { { nullptr, 0 } };
    field_mask  consumed            = httplog_slots(r, slot);
    if (field_mask_any(consumed) && encode_http(b, slot) != 0)
        return -1;

    /* Names already used, as buffer offsets (the buffer moves): a repeated
     * JSON key lifts two fields of one name, and Elasticsearch refuses such a
     * document. The first value stands. At most PARSE_MAX_FIELDS fields, so
     * the scan is exact. */
    size_t   seen_at[PARSE_MAX_FIELDS];
    uint32_t seen_len[PARSE_MAX_FIELDS];
    unsigned nseen = 0;

    const bool        plain = r->keys_plain;
    record_field_iter it;
    log_field         f;
    unsigned          idx = 0;
    record_fields_begin(r, &it);
    for (; record_field_next(&it, &f); idx++) {
        if (f.key_len == 0)
            continue;
        bool promoted = is_promoted(es, f.key, f.key_len);
        /* Already written in ECS's fields. */
        if (!promoted && field_mask_get(consumed, idx))
            continue;
        size_t vlen = utf8_cut(f.val, f.val_len, ES_FIELD_MAX);
        es->doc_cuts += vlen < f.val_len;
        /* Unpromoted fields go under labels, ECS's place for arbitrary pairs,
         * which one template rule can map. */
        size_t before = b->len;
        if (put_lifted(b, promoted, f.key, f.key_len, plain, f.val, vlen, es->lift_nulls) != 0)
            return -1;

        /* All names plain means no repeats: a text parser keeps one field per
         * name (text.c's add_field_bit), plain names are not folded, and
         * labels.* names differ from promoted ones by the dot. */
        if (plain)
            continue;

        /* The name follows put_lifted's quote; folding keeps its length. */
        size_t at   = before + 2;
        size_t nlen = (promoted ? 0 : LABELS_LEN) + f.key_len;
        bool   dup  = false;
        for (unsigned k = 0; k < nseen && !dup; k++)
            dup = seen_len[k] == nlen && memcmp(b->p + seen_at[k], b->p + at, nlen) == 0;
        if (dup) {
            b->len = before;
            continue;
        }
        if (nseen < PARSE_MAX_FIELDS) {
            seen_at[nseen]    = at;
            seen_len[nseen++] = (uint32_t)nlen;
        }
    }

    if (buf_puts_lit(b, ",\"message\":\"") != 0)
        return -1;
    size_t at = b->len;
    if (buf_append_json_escaped(b, r->msg, es->cut ? es->cut_len : r->msg_len) != 0)
        return -1;
    es->msg_enc = b->len - at;
    return buf_puts_lit(b, "\"}\n") != 0 ? -1 : 0;
}

/* Makes a document over ES_MAX_DOC fit by cutting its message and marking it
 * log.truncated. Each round cuts the message (written last, its encoded size
 * known) by the excess, then re-encodes and measures, correcting uneven
 * escapes. Lifted fields stay: at most PARSE_MAX_FIELDS, each ES_FIELD_MAX.
 * Returns 1 when it fits, 0 when it cannot even without its message, -1 when
 * out of memory. */
static int fit_document(es_sink *es, buf *b, const record *r, size_t before, size_t *len)
{
    enum { ROUNDS = 8 };
    /* Room for the cut mark, not yet in the document, and for rounding. */
    static constexpr size_t MARK = 64;
    int rc = 0;

    es->cut     = true;
    es->cut_len = r->msg_len;
    for (int round = 0; round < ROUNDS && *len > ES_MAX_DOC && es->cut_len; round++) {
        size_t   over  = *len - ES_MAX_DOC + MARK;
        uint64_t share = es->msg_enc > over
                             ? (uint64_t)es->cut_len * (es->msg_enc - over) / es->msg_enc
                             : 0;
        es->cut_len = utf8_cut(r->msg, es->cut_len, (size_t)share);
        b->len      = before;
        if (encode_entry(es, b, r) != 0) {
            rc = -1;
            break;
        }
        *len = b->len - before;
    }
    if (rc == 0 && *len <= ES_MAX_DOC)
        rc = 1;
    es->cut = false;
    return rc;
}

/* ----------------------------------------------------------------- batch -- */

/* An encode gave up partway. recs[] then holds [0, written) compacted
 * survivors and [from, rec_count) untouched; oversized documents were
 * released. Compaction can leave a record in two slots, so gather each live
 * record exactly once, or the caller's release would free one twice. */
static bool encode_gave_up(es_sink *es, uint32_t written, uint32_t from)
{
    for (uint32_t j = from; j < es->rec_count; j++) {
        es->faults[written] = es->faults[j];
        es->recs[written++] = es->recs[j];
    }
    es->rec_count = written;
    es->enc_count = 0;
    return false;
}

/* Encodes, and compresses, before every send; a retry comes back here and
 * re-encodes rather than resending. */
static bool encode_batch(es_sink *es)
{
    buf_reset(&es->body);
    buf_reset(&es->packed);
    es->raw_len = 0;
    /* The expected size (records plus an action line each) sizes how much of
     * the compressor's match table is cleared and used. */
    if (es->gzip &&
        gzip_stream_begin(es->gz, &es->packed,
                          (size_t)es->rec_bytes + (size_t)es->rec_count * 128) != 0)
        return encode_gave_up(es, 0, 0);

    uint32_t written    = 0;
    uint32_t carry_from = es->rec_count;
    for (uint32_t i = 0; i < es->rec_count; i++) {
        /* Room is judged on the encoded body, as escaping can turn one byte
         * into six. What does not fit stays held and leads the next request. */
        if (written &&
            (es->raw_len >= es->ceiling.bytes || (es->enc_limit && written >= es->enc_limit))) {
            carry_from = i;
            break;
        }

        /* With gzip, a document is encoded into the compressor's window and
         * handed over only once it is known to fit; that cannot be undone. */
        buf   *b      = es->gzip ? gzip_stream_room(es->gz) : &es->body;
        size_t before = b->len;
        if (encode_entry(es, b, es->recs[i]) != 0)
            return encode_gave_up(es, written, i);
        size_t len = b->len - before;

        /* Cut to fit; one that cannot fit is dropped here, where it can be
         * named. Released, not kept: kept, it would count as sent and the
         * checkpoint could never pass it. */
        size_t was  = len;
        int    fits = len <= ES_MAX_DOC ? 1 : fit_document(es, b, es->recs[i], before, &len);
        if (fits < 0)
            return encode_gave_up(es, written, i);
        if (!fits) {
            log_warn("sink %s: dropping a %zu-byte document from %s/%s/%s; the limit is %u, and "
                     "it is over without its message",
                     es->base.name, was, or_empty(es->recs[i]->src->pod.namespace_),
                     or_empty(es->recs[i]->src->pod.pod),
                     or_empty(es->recs[i]->src->pod.container), ES_MAX_DOC);
            sink_dropped(&es->base, SINK_DROP_TOO_LARGE, 1);
            b->len = before;
            record_release(es->recs[i]);
            continue;
        }
        if (es->gzip && gzip_stream_take(es->gz, &es->packed) != 0)
            return encode_gave_up(es, written, i);
        es->raw_len += len;
        es->fcut[written] = es->doc_cuts < UINT8_MAX ? (uint8_t)es->doc_cuts : UINT8_MAX;
        uint64_t bit = 1ULL << (written % 64);
        if (len < was)
            es->cut_at[written / 64] |= bit;
        else
            es->cut_at[written / 64] &= ~bit;
        es->faults[written] = es->faults[i];
        es->recs[written++] = es->recs[i];
    }
    if (es->gzip && gzip_stream_end(es->gz, &es->packed) != 0)
        return encode_gave_up(es, written, carry_from);

    uint32_t held = written;
    for (uint32_t j = carry_from; j < es->rec_count; j++) {
        es->faults[held] = es->faults[j];
        es->recs[held++] = es->recs[j];
    }
    es->enc_count = written;
    es->rec_count = held;
    es->rec_bytes = 0;
    for (uint32_t j = 0; j < held; j++)
        es->rec_bytes += record_footprint(es->recs[j]);
    return true;
}

static void batch_release(es_sink *es)
{
    for (uint32_t i = 0; i < es->rec_count; i++)
        record_release(es->recs[i]);
    es->rec_count = 0;
    es->enc_count = 0;
    es->enc_limit = 0;
    es->rec_bytes = 0;
    es->id_src    = nullptr;
    es->held_for_privilege = false;
    buf_reset(&es->body);
    buf_reset(&es->packed);
}

/* Settles the encoded prefix and moves the carry up to lead the next request.
 * With `verdict` nullptr every encoded document is finished; otherwise those
 * refused for a passing reason (ES_ITEM_RETRY) are held and go again. Every
 * live record ends in exactly one slot, so none is released twice. */
static void batch_settled(es_sink *es, const uint8_t *verdict)
{
    uint32_t kept = 0;
    for (uint32_t i = 0; i < es->enc_count; i++) {
        if (verdict && verdict[i] == ES_ITEM_RETRY) {
            es->faults[kept] = es->faults[i];
            es->recs[kept++] = es->recs[i];
            continue;
        }
        metric_add(es->base.m.fields_cut, es->fcut[i]);
        if (es->cut_at[i / 64] >> (i % 64) & 1) {
            const record *r = es->recs[i];
            metric_inc(es->m_cut);
            log_warn("sink %s: a document from %s/%s/%s went with its message cut to fit; the "
                     "limit is %u bytes",
                     es->base.name, or_empty(r->src->pod.namespace_), or_empty(r->src->pod.pod),
                     or_empty(r->src->pod.container), ES_MAX_DOC);
        }
        record_release(es->recs[i]);
    }
    uint32_t carry = es->rec_count - es->enc_count;
    memmove(es->recs + kept, es->recs + es->enc_count, carry * sizeof(*es->recs));
    memmove(es->faults + kept, es->faults + es->enc_count, carry);

    es->rec_count = kept + carry;
    es->enc_count = 0;
    es->enc_limit = 0;
    es->rec_bytes = 0;
    es->id_src    = nullptr;
    for (uint32_t i = 0; i < es->rec_count; i++)
        es->rec_bytes += record_footprint(es->recs[i]);
    buf_reset(&es->body);
    buf_reset(&es->packed);
}

/* ------------------------------------------------------------------ send -- */

/* The timer has no callback; it only gives the event loop a deadline so a
 * batch timeout or retry backoff is not slept through. tick() does the work. */
static void arm_timer(es_sink *es, uint64_t delay_ms)
{
    loop_timer_set(es->loop, es->timer, delay_ms);
}

static void es_done(void *ud, const http_response *r);

static void send_batch(es_sink *es)
{
    http_header hdrs[3];
    size_t      nh = 0;

    hdrs[nh++] = (http_header){ "Content-Type", "application/x-ndjson" };
    if (es->gzip)
        hdrs[nh++] = (http_header){ "Content-Encoding", "gzip" };
    if (es->have_auth)
        hdrs[nh++] = (http_header){ "Authorization", es->auth };

    const char *wire     = es->gzip ? es->packed.p : es->body.p;
    size_t      wire_len = es->gzip ? es->packed.len : es->body.len;

    es->state   = ES_INFLIGHT;
    es->sent_at = sink_attempt_started(&es->base);
    log_debug("sink %s: bulk of %u document(s), %zu byte(s)%s", es->base.name, es->enc_count,
              wire_len, es->gzip ? " gzipped" : "");
    /* Wake while the request is out, so http_tick enforces its deadline even
     * if the server never responds. */
    arm_timer(es, 1000);

    if (!http_request(es->http, "POST", es->path, hdrs, nh, wire, wire_len, es_done, es)) {
        log_warn("sink %s: could not start the bulk request", es->base.name);
        sink_attempt_unsent(&es->base);
        http_response failed = { .ok      = false,
                                 .error   = "the request could not be started",
                                 .failure = NET_FAIL_LOCAL };
        es_done(es, &failed);
    }
}

/* `why` is the attempt's result, logged so that a sink that is down and one
 * that is slow look different. */
static void schedule_retry(es_sink *es, uint64_t now_ms, uint64_t retry_after_ms,
                           const char *why)
{
    es->attempt++;
    metric_inc(es->m_retries);

    uint64_t delay = retry_after_ms;
    if (delay == 0) {
        unsigned shift = es->attempt - 1 > 6 ? 6 : es->attempt - 1;
        delay          = (uint64_t)ES_BACKOFF_BASE << shift;
        if (delay > ES_BACKOFF_MAX)
            delay = ES_BACKOFF_MAX;
        /* Jitter, so agents do not all return at once to a recovering cluster;
         * a 429 already means a full write queue. */
        uint64_t spread = delay / 2;
        delay           = delay - spread / 2 + (now_ms % (spread + 1));
    }

    es->state       = ES_BACKOFF;
    es->next_try_ms = now_ms + delay;
    arm_timer(es, delay);

    if (es->attempt == 1 || es->attempt % ES_COMPLAIN_EVERY == 0)
        log_warn("sink %s: attempt %u for %u document(s) failed (%s), retrying in %" PRIu64
                 "ms (stuck for %" PRIu64 "s)",
                 es->base.name, es->attempt, es->rec_count, why, delay,
                 (now_ms - es->batch_started_ms) / 1000);
    else
        log_debug("sink %s: attempt %u for %u document(s) failed (%s), retrying in %" PRIu64
                  "ms",
                  es->base.name, es->attempt, es->rec_count, why, delay);
}

/* The first bytes of a body, safe for a log line. Shown when a 2xx is not a
 * bulk response: a proxy's HTML error page shows in its first line. */
static const char *body_excerpt(const http_response *r, char *out, size_t cap)
{
    size_t n = r->body_len < cap - 1 ? r->body_len : cap - 1;
    if (n == 0)
        return "(empty)";
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)r->body[i];
        out[i]          = (c < 0x20 || c == 0x7f) ? ' ' : (char)c;
    }
    out[n] = '\0';
    return out;
}

/* A hint about what to change, from the status: the body in the log is
 * truncated and may not show it. */
static const char *rejection_hint(const es_sink *es, const http_response *r)
{
    /* gzip can make a request unacceptable, and the server's message does
     * not say so plainly. */
    if (es->gzip && (r->status == 400 || r->status == 406 || r->status == 415))
        return " (this sink is sending Content-Encoding: gzip; a server with"
               " http.compression disabled refuses it -- set compression: none)";

    if (r->status == 413)
        return " (lower this sink's batch_bytes)";
    if (r->status == 401 || r->status == 403)
        return es->have_auth ? " (check the credential file and the user's index privileges)"
                             : " (this sink sends no credential; set username and password_file,"
                               " or api_key_file)";
    if (r->status == 404)
        return " (no such path; a url of http://host:9200 with no suffix is what this expects)";
    if (r->status == 400)
        return " (the server did not understand the bulk request itself)";
    return "";
}

/* -------------------------------------------------------------- response -- */

static void es_done(void *ud, const http_response *r)
{
    es_sink *es  = ud;
    uint64_t now = now_mono_ms();
    sink_attempt_done(&es->base, now);

    /* A refusal not read in full still counts (http.h); resent, it would be
     * refused for ever. A 2xx does not: its body decides each document, and
     * an unreadable one is retried, like a mismatched one below. */
    http_response heard;
    char          heard_text[192];
    if (r->status < 200 || r->status >= 300)
        r = http_response_heard(r, &heard, heard_text, sizeof(heard_text));

    if (r->ok && r->status >= 200 && r->status < 300) {
        es_bulk_result out     = { 0 };
        uint32_t       encoded = es->enc_count; /* batch_settled zeroes it */

        if (!es_bulk_read(r->body, r->body_len, encoded, es->verdict, &out)) {
            /* A 200 that does not match the batch: resend rather than release
             * records perhaps never indexed; duplicates are within
             * at-least-once. filter_path keeps this rare. */
            sink_failed(&es->base, SINK_ERR_ANSWER);
            char excerpt[120], why[384];
            snprintf(why, sizeof(why),
                     "HTTP %d, but the %zu-byte body is not a bulk response for the %u "
                     "document(s) sent -- is something between here and Elasticsearch "
                     "answering instead? It begins: %s",
                     r->status, r->body_len, encoded, body_excerpt(r, excerpt, sizeof(excerpt)));
            schedule_retry(es, now, r->retry_after_ms, why);
            return;
        }

        /* A bulk response means the request got through, whatever it says
         * about the documents. */
        sink_ceiling_taken(&es->ceiling, es->base.name, now);

        /* Settle what one response cannot, from what came before. */
        bool given_up          = es->refusals.forbidden_given_up;
        es->held_for_privilege =
            es_refusals_judge(&es->refusals, now, es->verdict, es->faults, encoded, &out);
        if (es->refusals.forbidden_given_up && !given_up)
            log_error("sink %s: Elasticsearch has been refusing documents for a privilege "
                      "(status %d, %s) for %llus while taking others: the credential works "
                      "and its role does not cover their index. They are dropped from here "
                      "on, until none has been refused for an hour",
                      es->base.name, out.first_status, out.first_type,
                      (unsigned long long)((now - es->refusals.forbidden_since_ms) / 1000));
        if (!out.forbidden)
            es->privilege_said = false;

        metric_inc(es->m_bulks);
        metric_add(es->m_bytes, es->gzip ? es->packed.len : es->body.len);
        if (out.accepted)
            sink_count_sent(&es->base, out.accepted);
        if (out.dropped) {
            sink_failed(&es->base, SINK_ERR_REJECTED);
            sink_dropped(&es->base, SINK_DROP_REJECTED, out.dropped);
            sink_refused(&es->base, now, out.dropped,
                         "sink %s: Elasticsearch refused %u of %u document(s) for good, the "
                         "first with status %d (%s); they are lost",
                         es->base.name, out.dropped, encoded, out.first_status, out.first_type);
        }
        es->auth_complained = false;

        if (out.retried) {
            /* Part of the batch was refused for load or a missing privilege.
             * Settle what landed, hold exactly the rest, and back off: a 429
             * asks for less, and resending at once is not less. */
            metric_add(es->m_rejected, out.retried);
            batch_settled(es, es->verdict);
            if (es->held_for_privilege && out.accepted) {
                /* Refused for a privilege while others were accepted: the
                 * held ones stay at the head and go with what comes next, at
                 * the batch's pace, until dropped (eswire.h). Logged once. */
                if (!es->privilege_said) {
                    es->privilege_said = true;
                    log_warn("sink %s: Elasticsearch took %u of %u document(s) and refused %u "
                             "for a privilege (status %d, %s); those are held and sent again "
                             "beside what follows, for up to %llus -- check the role's index "
                             "privileges",
                             es->base.name, out.accepted, encoded, out.retried,
                             out.first_status, out.first_type,
                             (unsigned long long)(ES_FORBIDDEN_HOLD_MS / 1000));
                }
                es->state          = ES_IDLE;
                es->attempt        = 0;
                es->first_added_ms = now;
                arm_timer(es, es->batch_timeout_ms ? es->batch_timeout_ms : 1);
                return;
            }
            log_warn("sink %s: Elasticsearch took %u of %u document(s) and asked for %u again "
                     "(status %d, %s)",
                     es->base.name, out.accepted, encoded, out.retried, out.first_status,
                     out.first_type);
            char why[160];
            snprintf(why, sizeof(why), "Elasticsearch asked for %u document(s) again, status %d %s",
                     out.retried, out.first_status, out.first_type);
            /* The request did not fail, but the held documents wait, under
             * the reason they were refused for. */
            sink_held_for(&es->base, es->held_for_privilege
                                         ? SINK_ERR_AUTH
                                         : sink_error_of_status(out.first_status));
            schedule_retry(es, now, r->retry_after_ms, why);
            return;
        }

        log_debug("sink %s: Elasticsearch took %u document(s) with HTTP %d after %llums",
                  es->base.name, out.accepted, r->status,
                  (unsigned long long)(now - es->sent_at));
        if (es->attempt)
            log_info("sink %s: recovered after %u attempt(s), %u document(s) delivered",
                     es->base.name, es->attempt, out.accepted);

        /* Keep room for recent requests (buf_recent), measured before
         * batch_settled() resets the buffer, plus gzip_stream_slack() when
         * compressing, doubled since buffers grow by doubling; return the
         * rest. Only here: http has released the body. */
        size_t most     = buf_recent_most(&es->sent, es->gzip ? es->packed.len : es->body.len);
        size_t raw_most = buf_recent_most(&es->raw_recent, es->raw_len);
        if (es->gzip)
            most += gzip_stream_slack(raw_most);

        /* Releasing records acknowledges them, so the checkpoint moves. */
        batch_settled(es, nullptr);

        buf_reset(&es->body);
        buf_reset(&es->packed);
        buf_shrink(es->gzip ? &es->packed : &es->body, 2 * most);

        es->state   = ES_IDLE;
        es->attempt = 0;
        return;
    }

    sink_failed(&es->base, r->ok ? sink_error_of_status(r->status) : sink_error_of_net(r->failure));

    char        reason[384];
    const char *why = http_response_reason(r, reason, sizeof(reason));

    /* 401 and 403 are not final here, unlike other 4xx. The usual cause is a
     * rotated Secret, and the credential file is re-read before each retry,
     * so rotation needs no rollout and loses no logs. */
    if (r->ok && (r->status == 401 || r->status == 403)) {
        if (!es->auth_complained) {
            es->auth_complained = true;
            log_warn("sink %s: Elasticsearch refused the credential with HTTP %d%s; "
                     "re-reading it on every attempt until it is accepted",
                     es->base.name, r->status, rejection_hint(es, r));
        }
        /* Re-read on every rejection, so a corrected credential is picked
         * up; the backoff bounds the reads. */
        load_credential(es);
        schedule_retry(es, now, r->retry_after_ms, why);
        return;
    }

    /* A 413 for several documents is about the request: something on the way
     * (a proxy, an ingress, http.max_content_length) takes less. They go again
     * in requests of half as many, and sink_ceiling remembers the size. Only a
     * document refused alone is too large itself. */
    if (r->ok && r->status == 413 && es->enc_count > 1) {
        size_t was = es->raw_len;
        sink_ceiling_refused(&es->ceiling, was, now);
        es->enc_limit = es->enc_count / 2;
        metric_inc(es->base.m.split);
        log_warn("sink %s: a request of %zu bytes and %u document(s) was refused as too large "
                 "(HTTP 413); they go again in requests of at most %" PRIu64 " bytes",
                 es->base.name, was, es->enc_count, es->ceiling.bytes);
        es->state       = ES_BACKOFF;
        es->next_try_ms = now;
        arm_timer(es, 1);
        return;
    }

    /* Any other 4xx is final: the batch is dropped and counted, logging what
     * the server said. A 3xx is about the URL, not the batch: it is retried
     * like an outage, and the retry line names the target. */
    bool permanent =
        r->ok && r->status >= 400 && r->status < 500 && r->status != 429 && r->status != 408;
    if (permanent) {
        int n = (int)(r->body_len > 400 ? 400 : r->body_len);
        sink_refused(&es->base, loop_now_ms(es->loop), es->enc_count,
                     "sink %s: Elasticsearch rejected %u document(s) with HTTP %d%s: %.*s",
                     es->base.name, es->enc_count, r->status, rejection_hint(es, r), n, r->body);
        sink_dropped(&es->base, r->status == 413 ? SINK_DROP_TOO_LARGE : SINK_DROP_REJECTED,
                     es->enc_count);
        batch_settled(es, nullptr);
        es->state   = ES_IDLE;
        es->attempt = 0;
        return;
    }

    schedule_retry(es, now, r->retry_after_ms, why);
}

/* ------------------------------------------------------------------ tick -- */

/* Moves records from the queue into the batch while it has room. */
static void take_more(es_sink *es, uint64_t now_ms)
{
    while (es->rec_count < es->batch_entries && es->rec_bytes < es->batch_bytes) {
        record *r = rqueue_peek(&es->base.q);
        if (!r)
            break;
        if (es->rec_count == 0)
            es->first_added_ms = now_ms;
        es->rec_bytes += record_footprint(r);
        es->faults[es->rec_count] = 0;
        es->recs[es->rec_count++] = rqueue_pop(&es->base.q);
    }
}

static bool es_tick(sink *s, uint64_t now_ms)
{
    es_sink *es = (es_sink *)s;

    http_tick(es->http, now_ms);

    if (es->state == ES_INFLIGHT) {
        /* Keep waking while the request is out (see send_batch). */
        arm_timer(es, 1000);
        return false;
    }

    if (es->state == ES_BACKOFF) {
        if (now_ms < es->next_try_ms) {
            /* The timer uses the loop's clock and this its own: if woken a
             * few ms early, re-arm, or the retry waits for the next wakeup. */
            arm_timer(es, es->next_try_ms - now_ms);
            return false;
        }
        /* Documents held for a privilege do not hold back new ones, which go
         * with the attempt; if nothing is accepted, the batch fills and the
         * sink holds, as in an outage. */
        if (es->held_for_privilege)
            take_more(es, now_ms);
        /* and fall through to encode and send what is left */
    } else {
        take_more(es, now_ms);

        if (es->rec_count == 0) {
            /* Nothing left to take: the requested flush is done. */
            es->flush_now = false;
            if (es->body.cap || es->packed.cap) {
                uint64_t left = sink_rest_left(s, now_ms);
                if (left) {
                    arm_timer(es, left);
                } else {
                    size_t held = es->body.cap + es->packed.cap + gzip_rest(es->gz);
                    log_debug("sink %s: nothing to send; returning the %zu bytes of batch "
                              "buffers",
                              s->name, held);
                    buf_free(&es->body);
                    buf_free(&es->packed);
                }
            }
            return false;
        }
        sink_stirred(s);

        bool full = es->rec_count >= es->batch_entries || es->rec_bytes >= es->batch_bytes ||
                    es->flush_now;
        if (!full && now_ms - es->first_added_ms < es->batch_timeout_ms) {
            /* Wait for the rest of the batch, but not indefinitely. */
            arm_timer(es, es->batch_timeout_ms - (now_ms - es->first_added_ms));
            return false;
        }
        es->attempt          = 0;
        es->batch_started_ms = now_ms;
    }

    /* Encoded before every send, retries included, since a partial response
     * changes which records the batch holds. */
    if (!encode_batch(es)) {
        log_error("sink %s: could not encode %u document(s); dropping them", s->name,
                  es->rec_count);
        sink_failed(s, SINK_ERR_LOCAL);
        sink_dropped(s, SINK_DROP_UNENCODABLE, es->rec_count);
        batch_release(es);
        es->state   = ES_IDLE;
        es->attempt = 0;
        return false;
    }
    if (es->enc_count == 0) {
        /* Every document was oversized and has been dropped and counted. */
        es->state   = ES_IDLE;
        es->attempt = 0;
        return false;
    }
    /* Cleared here, where the flush happens; a busy sink's queue is rarely
     * empty, and a flag left set would send every batch at its first record. */
    es->flush_now = false;
    send_batch(es);
    return false;
}

/* ------------------------------------------------------------- lifecycle -- */

static void es_put_down(sink *s)
{
    es_sink *es = (es_sink *)s;
    sink_put_down(s, es->recs, es->rec_count, "in flight");
    es->rec_count = 0;
}

static void es_destroy(sink *s)
{
    es_sink *es = (es_sink *)s;

    if (es->timer)
        loop_timer_cancel(es->loop, es->timer);
    http_free(es->http);
    es_index_free(&es->index);
    free(es->recs);
    free(es->cut_at);
    free(es->fcut);
    free(es->verdict);
    free(es->faults);
    free(es->username);
    free(es->password_file);
    free(es->api_key_file);
    for (uint32_t i = 0; i < es->label_field_count; i++)
        free(es->label_fields[i]);
    buf_free(&es->body);
    buf_free(&es->packed);
    buf_free(&es->id_memo);
    buf_free(&es->fixed);
    free(es);
}

static void es_flush(sink *s)
{
    ((es_sink *)s)->flush_now = true;
}

/* Not quiet until the batch in hand has been accounted for: those records have
 * left the queue but their offsets have not been checkpointed. */
static bool es_quiet(const sink *s)
{
    return ((const es_sink *)s)->rec_count == 0;
}

static bool es_retrying(const sink *s)
{
    const es_sink *es = (const es_sink *)s;
    return es->rec_count > 0 && es->attempt > 0;
}

/* Documents held for a privilege, to go again beside what follows, are the
 * oldest the sink has: they wait for a role, whatever is sent meanwhile. */
static unsigned es_waits(const sink *s)
{
    const es_sink *es = (const es_sink *)s;
    if (es->rec_count == 0)
        return SINK_WAIT_NOTHING;
    if (es->attempt > 0)
        return sink_wait_failed(s);
    if (es->held_for_privilege)
        return (unsigned)SINK_WAIT_FAILED + (unsigned)SINK_ERR_AUTH;
    return es->state == ES_INFLIGHT ? SINK_WAIT_REQUEST : SINK_WAIT_BATCH;
}

/* Held for a privilege while others were accepted: the credential works, so
 * the held documents go along with new ones (take_more). With nothing ever
 * accepted, the credential is at fault: an outage. */
static bool es_holds_aside(const sink *s)
{
    const es_sink *es = (const es_sink *)s;
    return es->rec_count > 0 && es->held_for_privilege && es->refusals.forbidden_mixed;
}

/* The batch is in queue order, so its first record is the oldest. */
static bool es_oldest(const sink *s, uint32_t *read_ms)
{
    const es_sink *es = (const es_sink *)s;
    if (es->rec_count == 0)
        return false;
    *read_ms = es->recs[0]->read_ms;
    return true;
}

/* See sink_vtable.check. */
static bool es_check(const sink *s, char *why, size_t why_len)
{
    const es_sink *es        = (const es_sink *)s;
    uint64_t       footprint = 0;
    if (es->rec_count > es->batch_entries || es->enc_count > es->rec_count ||
        es->enc_limit > es->batch_entries) {
        snprintf(why, why_len, "%u record(s), %u encoded, %u at most, in a batch of %u",
                 es->rec_count, es->enc_count, es->enc_limit, es->batch_entries);
        return false;
    }
    for (uint32_t i = 0; i < es->rec_count; i++)
        footprint += record_footprint(es->recs[i]);
    if (footprint != es->rec_bytes) {
        snprintf(why, why_len, "rec_bytes %llu, the records' %llu",
                 (unsigned long long)es->rec_bytes, (unsigned long long)footprint);
        return false;
    }
    if (es->ceiling.bytes > ES_SOFT_CEILING) {
        snprintf(why, why_len, "ceiling %llu", (unsigned long long)es->ceiling.bytes);
        return false;
    }
    return true;
}

/* For a sink with several lanes: take the first lane's ceiling rather than
 * be refused to learn it again. */
static void es_adopt(sink *s, sink *first)
{
    ((es_sink *)s)->ceiling = ((es_sink *)first)->ceiling;
}

static const sink_vtable ES_VTABLE = {
    .type        = "elasticsearch",
    .adopt       = es_adopt,
    .tick        = es_tick,
    .put_down    = es_put_down,
    .destroy     = es_destroy,
    .quiet       = es_quiet,
    .flush       = es_flush,
    .retrying    = es_retrying,
    .waits       = es_waits,
    .holds_aside = es_holds_aside,
    .oldest      = es_oldest,
    .check       = es_check,
};

sink *sink_es_new(const sink_config *sc, evloop *l, const char *node)
{
    char     host[256], upath[512];
    bool     tls  = false;
    uint16_t port = 0;

    if (!http_parse_url(sc->url, &tls, host, sizeof(host), &port, upath, sizeof(upath))) {
        log_error("sink %s: \"%s\" is not a usable url; expected http://host:9200", sc->name,
                  sc->url ? sc->url : "");
        return nullptr;
    }
    if (tls && !conn_tls_available()) {
        log_error("sink %s: %s needs TLS, which this build does not have", sc->name, sc->url);
        return nullptr;
    }

    /* The url's path plus /_bulk. Trailing slashes are dropped so a url
     * ending in "/" works too; a prefix stays, for path-routing proxies. */
    size_t plen = strlen(upath);
    while (plen > 0 && upath[plen - 1] == '/')
        plen--;
    upath[plen] = '\0';

    char pipeline[256] = "";
    if (sc->pipeline && !url_escape_query(pipeline, sizeof(pipeline), sc->pipeline)) {
        log_error("sink %s: the pipeline name does not fit in a query string", sc->name);
        return nullptr;
    }

    es_sink *es = calloc(1, sizeof(*es));
    if (!es)
        return nullptr;

    es->loop = l;
    /* Checked: a long proxy prefix plus a long pipeline name can overrun this,
     * and a cut query would silently break filter_path or the pipeline name. */
    int plen_out = sc->pipeline
                       ? snprintf(es->path, sizeof(es->path),
                                  "%s/_bulk?" ES_FILTER_PATH "&pipeline=%s", upath, pipeline)
                       : snprintf(es->path, sizeof(es->path), "%s/_bulk?" ES_FILTER_PATH, upath);
    if (plen_out < 0 || (size_t)plen_out >= sizeof(es->path)) {
        log_error("sink %s: the url path and pipeline name do not fit in %zu bytes", sc->name,
                  sizeof(es->path));
        goto fail;
    }
    str_copy(es->node, sizeof(es->node), node ? node : "");
    if (PUT_LIT(&es->fixed, "orchestrator.cluster.name", sc->cluster) != 0)
        goto fail;
    for (uint32_t i = 0; i < sc->static_label_count; i++) {
        const sink_kv *kv = &sc->static_labels[i];
        if (buf_puts_lit(&es->fixed, ",\"fields.") != 0 || buf_puts(&es->fixed, kv->name) != 0 ||
            buf_puts_lit(&es->fixed, "\":\"") != 0 ||
            buf_append_json_escaped(&es->fixed, kv->value, strlen(kv->value)) != 0 ||
            buf_putc(&es->fixed, '"') != 0)
            goto fail;
    }
    es->doc_ids = sc->document_ids;
    sink_ceiling_init(&es->ceiling, ES_SOFT_CEILING);
    /* Ids must tell nodes apart even without $NODE_NAME; then the host name
     * is used, which in a pod is the pod's: a resend by the same agent is
     * recognised, a replay by its replacement pod is not. */
    str_copy(es->id_node, sizeof(es->id_node), es->node);
    if (!es->id_node[0] && gethostname(es->id_node, sizeof(es->id_node) - 1) != 0)
        es->id_node[0] = '\0';

    char why[CONFIG_ERROR_MAX];
    if (!es_index_compile(&es->index, sc->index, why, sizeof(why))) {
        /* The configuration binder would have refused this; if the two
         * disagree, say so. */
        log_error("sink %s: index: %s", sc->name, why);
        goto fail;
    }

    /* Copied, like the credential paths: they point into the YAML arena, which
     * a reload frees while the sink lives on. Capped at the array's size. */
    for (uint32_t i = 0; i < sc->label_field_count && i < _Countof(es->label_fields); i++) {
        if (!(es->label_fields[i] = strdup(sc->label_fields[i])))
            goto fail;
        es->label_field_lens[i] = strlen(es->label_fields[i]);
        es->label_field_count++;
    }
    if (sc->username && !(es->username = strdup(sc->username)))
        goto fail;
    if (sc->password_file && !(es->password_file = strdup(sc->password_file)))
        goto fail;
    if (sc->api_key_file && !(es->api_key_file = strdup(sc->api_key_file)))
        goto fail;
    load_credential(es);

    es->batch_entries    = sc->batch_entries;
    es->batch_bytes      = sc->batch_bytes;
    es->batch_timeout_ms = sc->batch_timeout_ms;

    es->recs    = calloc(sc->batch_entries, sizeof(*es->recs));
    es->cut_at  = calloc((sc->batch_entries + 63) / 64, sizeof(*es->cut_at));
    es->fcut    = calloc(sc->batch_entries, sizeof(*es->fcut));
    es->verdict = calloc(sc->batch_entries, sizeof(*es->verdict));
    es->faults  = calloc(sc->batch_entries, sizeof(*es->faults));
    if (!es->recs || !es->cut_at || !es->fcut || !es->verdict || !es->faults)
        goto fail;

    http_config hcfg = {
        .host               = host,
        .port               = port,
        .tls                = tls,
        .ca_file            = sc->ca_file,
        .insecure           = sc->insecure,
        .connect_timeout_ms = 10000,
        .request_timeout_ms = (uint32_t)sc->timeout_ms,
        .idle_timeout_ms    = (uint32_t)sc->idle_timeout_ms,
        .max_response_bytes = ES_MAX_RESPONSE,
    };
    es->http = http_new(l, &hcfg);
    if (!es->http)
        goto fail;

    es->timer = loop_timer_new(l, nullptr, nullptr);
    if (!es->timer)
        goto fail;

    es->lift_nulls = sc->lift_nulls;
    /* Off unless asked for (unlike the OTLP sink): a server with
     * http.compression off rejects gzip with a 4xx, which this sink treats as
     * final and drops. */
    es->gzip = sc->compression == SINK_COMPRESS_GZIP;
    if (es->gzip && !(es->gz = gzip_shared()))
        goto fail;

    if (!sink_init(&es->base, sc->name, &ES_VTABLE, sc->queue_records, sc->queue_bytes))
        goto fail;

    es->m_bulks = metrics_series(metrics_define("logagent_es_bulks_total", METRIC_COUNTER,
                                                "Bulk requests Elasticsearch answered.", "sink"),
                                 es->base.name);
    es->m_retries =
        metrics_series(metrics_define("logagent_es_retries_total", METRIC_COUNTER,
                                      "Bulk attempts that will be tried again.", "sink"),
                       es->base.name);
    es->m_bytes = metrics_series(metrics_define("logagent_es_sent_bytes_total", METRIC_COUNTER,
                                                "Bulk body bytes sent to Elasticsearch.", "sink"),
                                 es->base.name);
    es->m_cut   = metrics_series(
        metrics_define("logagent_es_documents_cut_total", METRIC_COUNTER,
                       "Documents sent with part of their message left out, to fit the 1 MiB "
                       "the sink allows a document.",
                       "sink"),
        es->base.name);
    /* Separate from the drop count: rising rejections with flat drops are
     * Elasticsearch asking for less load, with nothing lost. */
    es->m_rejected = metrics_series(
        metrics_define("logagent_es_items_rejected_total", METRIC_COUNTER,
                       "Documents Elasticsearch refused for load and were sent again.", "sink"),
        es->base.name);

    log_info("sink %s: indexing into %s as %s%s", sc->name, sc->url, sc->index,
             tls ? "" : " (plain HTTP)");
    return &es->base;

fail:
    if (es->timer)
        loop_timer_cancel(l, es->timer);
    http_free(es->http);
    es_index_free(&es->index);
    free(es->recs);
    free(es->cut_at);
    free(es->fcut);
    free(es->verdict);
    free(es->faults);
    free(es->username);
    free(es->password_file);
    free(es->api_key_file);
    for (uint32_t i = 0; i < es->label_field_count; i++)
        free(es->label_fields[i]);
    buf_free(&es->fixed);
    free(es);
    return nullptr;
}
