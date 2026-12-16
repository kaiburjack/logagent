/* sink_es.c -- batches records and posts them to Elasticsearch's _bulk API.
 *
 * The wire format is NDJSON: for every document, a line saying where it goes
 * and then the document itself.
 *
 *      queue ──> batch ──> {"create":{"_index":"logs-k8s-prod"}}
 *                          {"@timestamp":…,"message":…}
 *                          {"create":{"_index":"logs-k8s-demo"}}
 *                          {"@timestamp":…,"message":…}       ──> POST /_bulk
 *
 * One request may name as many indices as it likes, which is why there is no
 * grouping pass here and one in sink_loki.c: Loki's streams have to be
 * collected before they can be encoded, and an index is just a field on the
 * line above the document.
 *
 * The field names are ECS -- @timestamp, message, log.level, kubernetes.*,
 * host.name -- because that is what Kibana's index templates and dashboards
 * read. Dotted keys rather than nested objects: Elasticsearch expands them at
 * index time, and flat keys let the whole identity block be one memoised byte
 * string instead of nesting bookkeeping per record.
 *
 * WHAT MAKES THIS SINK DIFFERENT. _bulk is a partial-success API. It answers
 * 200 and then says, item by item, that this one was indexed and that one was
 * not -- and under load it refuses a *subset* with 429, which is Elasticsearch
 * asking for less rather than an outage. Retrying the whole batch would
 * duplicate everything that succeeded; dropping it would lose what was only
 * deferred. So a response settles records individually: the accepted ones are
 * released, the refused ones stay held and lead the next attempt, and the
 * batch that goes out after a backoff is exactly what was refused.
 *
 * Everything else is the Loki sink's shape, deliberately: the same three
 * states, the same peek-then-pop accumulation, the same jittered backoff, and
 * the same rule that a batch holds a reference to every record until the
 * server accounts for it, so that "delivered" and "safe to forget" are one
 * event.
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

/* Elasticsearch's http.max_content_length defaults to 100MB. A third of it
 * leaves room for a proxy with a smaller idea of the same limit, and the
 * ceiling below leaves room for one more document after the last one that
 * fitted -- judged on the encoded body, because raw bytes say little about
 * escaped size. */
static constexpr unsigned ES_MAX_REQUEST = 32u * 1024 * 1024;
static constexpr unsigned ES_MAX_DOC     = 1u * 1024 * 1024;
static constexpr unsigned ES_SOFT_CEILING = ES_MAX_REQUEST - ES_MAX_DOC - 64u * 1024;
/* Unsigned, and therefore worth stating: a request cap set below the document
 * cap does not go negative, it goes to four billion, and the size test that
 * closes a batch then never fires at all. */
static_assert(ES_MAX_REQUEST > ES_MAX_DOC + 64u * 1024,
              "ES_SOFT_CEILING would wrap: the request cap must exceed the "
              "document cap plus its margin");

/* A lifted field's value, cut to this on a UTF-8 boundary. Elasticsearch
 * refuses a keyword longer than 32766 bytes outright, and an index template
 * that sets ignore_above stops indexing well before that, so a value past this
 * length was not going to be searchable whatever we did. The whole line is
 * still in `message`, which is text and has no such limit. */
static constexpr int ES_FIELD_MAX = 1024;

/* The response is asked for by filter_path, so its size is bounded by the
 * batch: status is a number and error.type is a short token, about eighty
 * bytes per item at worst. Eight megabytes is therefore room for a hundred
 * thousand rejected documents, which no batch has. That bound matters -- a
 * response too large to read is a response we cannot settle records from. */
static constexpr unsigned ES_MAX_RESPONSE = 8u * 1024 * 1024;

/* error.reason is deliberately not asked for. It restates the type at
 * unbounded length -- a mapper_parsing_exception quotes the document -- and
 * the type is the half that says what to change. */
#define ES_FILTER_PATH "filter_path=took,errors,items.*.status,items.*.error.type"

typedef enum {
    ES_IDLE = 0, /* accumulating */
    ES_INFLIGHT, /* a bulk request is waiting for its verdict */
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

    /* The credential, and where it came from. Kept as the finished header
     * value: it is rebuilt only when the file is re-read, which happens at
     * startup and whenever the server says it does not like it. */
    char *username;
    char *password_file;
    char *api_key_file;
    char  auth[2304];
    bool  have_auth;
    bool  auth_complained; /* the warning is once per outage, the reload is not */

    es_state state;

    /* The batch. recs[] holds one reference per record and is in three parts:
     * [0, enc_count) is what the body encodes and what a response settles,
     * [enc_count, rec_count) is the carry that did not fit and leads the next
     * one, and verdict[] is how a partial response says which of the first
     * part to hold on to. */
    record **recs;
    uint8_t *verdict; /* one es_item per encoded document, from the response */
    /* Per slot of recs[], beside its record: the faults it was refused with,
     * which its own tries are counted by (es_refusals_judge). */
    uint8_t *faults;
    uint32_t rec_count;
    uint32_t enc_count;
    uint64_t rec_bytes;
    uint64_t first_added_ms;
    bool     flush_now; /* upstream is blocked on us; stop waiting */

    /* The action line and the document's identity fields, encoded once per
     * (file, stream) run because they are the same bytes for every record of
     * it. The inode catches a source replaced at the same address, the
     * generation a pod relabelled under a running batch. */
    buf           id_memo;
    const source *id_src;
    ino_t         id_ino;
    uint32_t      id_serial;
    log_stream    id_stream;
    /* With document ids the memo is in two parts, and a record's offset in
     * its file goes between them: this is where the first ends, and 0 when
     * no ids are written. What the id is made of is part of what the memo
     * is for. */
    size_t   id_split;
    uint64_t id_birth;
    /* The index name in the memo was cut to fit (fields_cut). */
    bool     id_cut;
    bool     doc_ids;
    /* What the last document encoded had cut short to fit (fields_cut). */
    uint32_t doc_cuts;
    /* The node as an id names it: $NODE_NAME, or without one the host's own
     * name. */
    char     id_node[256];
    /* What every document of this sink says besides: the cluster's name and
     * the static labels, as the members they are written as, comma first.
     * Written once. */
    buf      fixed;

    /* What a request may grow to before the next document waits for the
     * next request: ES_SOFT_CEILING, or less while something on the way
     * refuses requests that large; see sink_ceiling. */
    sink_ceiling ceiling;
    /* And how many documents the next request may hold, after one that was
     * called too large: half as many, which is what makes a refusal that is
     * one document's doing arrive at that document. 0 for no limit. */
    uint32_t enc_limit;

    /* Refusals that may pass, and for how long they have been believed to;
     * see eswire.h. `held_for_privilege` is the last answer's: what is held
     * is held for a privilege only, and new documents join it. */
    es_refusals refusals;
    bool        held_for_privilege;
    bool        privilege_said;

    /* The request as it goes on the wire: the NDJSON in `body`, or, when the
     * sink was told to gzip, the same bytes compressed into `packed` -- each
     * document encoded straight into the compressor's window and taken from
     * there, `body` then unwritten, so that the request is never held whole
     * uncompressed. Either is borrowed by http while in flight, and rebuilt by
     * a retry, which re-encodes rather than re-sends. */
    buf        body;
    buf        packed;
    size_t     raw_len;    /* the request's length uncompressed */
    buf_recent sent;       /* the wire's length in the last requests */
    buf_recent raw_recent; /* raw_len in the last requests */
    bool       gzip;
    gzip_ctx  *gz; /* the process's: see gzip_shared() */

    /* A document over ES_MAX_DOC is encoded again with `cut_len` bytes of its
     * message, and says it was cut; see fit_document(). `msg_enc` is what the
     * message came to the last time a document was encoded. `cut_at` says
     * which of the encoded documents went cut, a bit each by place: counted
     * and named when they are settled, since a retry encodes them again. */
    bool      cut;
    size_t    cut_len;
    size_t    msg_enc;
    uint64_t *cut_at;
    /* What each encoded document had cut short, by place like cut_at, and
     * counted the same way: when its request settles it for good. A document
     * is encoded again for a retry, after a split and when it is held, so
     * counting at the encode counted some twice and others never. */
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

/* One line out of a file, without its newline. The shape k8s.c reads a
 * serviceaccount token with, and for the same reason: the value belongs in a
 * Secret, and a Secret arrives as a file. */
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
    /* The first line, and only that. A second line would ride into the
     * Authorization header, where http.c refuses it as header injection --
     * leaving the sink retrying a request it can never start. */
    for (n = 0; n + 1 < cap && dst[n] != '\0' && dst[n] != '\r' && dst[n] != '\n'; n++)
        ;
    dst[n] = '\0';
    return n > 0;
}

/* Builds the Authorization header value, or leaves the sink without one.
 *
 * Nothing here is ever logged. The file's *name* is, because that is what an
 * operator has to go and look at; what is in it is not, on any path, including
 * the ones that quote a server's response back. */
static bool load_credential(es_sink *es)
{
    /* Built to one side and only committed once it is whole.
     *
     * This runs again on every rejection, and the file it reads is a Secret --
     * which Kubernetes updates by swapping the `..data` symlink underneath it,
     * so a read that catches the swap fails for a moment through no fault of
     * anybody's. Clearing the credential on that would turn one unlucky read
     * into a sink sending no Authorization header at all, whose next rejection
     * is therefore certain, and whose log would advise setting the username it
     * already has. What could not be re-read is left as it was. */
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

/* ECS spells log.level in lower case, and its vocabulary is the one the
 * severity enum already carries -- CRITICAL for the level a Java logger calls
 * FATAL, WARNING for what most of them call WARN. An unknown severity is left
 * out rather than guessed at: "info" is a claim, and absence is not. */
/* The level as a document carries it: the whole pair, comma first, and how
 * long it is. One of seven strings, on every document that has a level. */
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

/* A field name Elasticsearch will take: a dot in one would nest the value
 * under a parent that is already a string somewhere else, which is a mapping
 * conflict rather than a tidier document. Everything outside the alphabet
 * becomes an underscore. */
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

/* Into room already reserved, through a pointer of its own: the bytes written
 * are chars, and for all the compiler knows the buffer's length is one of
 * them, which it would then load and store for every byte. */
static void fold_key(char *out, const char *key, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)key[i];
        out[i]          = KEY_BYTE[c] ? (char)c : '_';
    }
}

/* A plain name (record.keys_plain) is in the alphabet already: copied as the
 * one or two words that cover it, or a byte at a time below four -- memcpy is
 * a call, and for "thread" it costs what folding it did. */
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

/* One "key":"value" pair, comma first. Every pair in a document has one,
 * because the identity block always opens with a field that is always known
 * -- so nothing downstream has to track whether it is first.
 *
 * The key is a literal and is written as given. This one is for the names in
 * this file, which are ECS and contain the dots that make ECS what it is; a
 * key that came out of a log line goes through put_lifted below instead. A
 * literal, so that the comma, the quotes and the name go into the buffer as
 * the one piece they are: a document is some twenty of these, and three
 * appends each was most of what the buffer was asked to do. */
#define PUT_PAIR(b, key, val, vlen)                                                           \
    (buf_puts_lit((b), ",\"" key "\":\"") != 0 ||                                             \
             buf_append_json_escaped((b), (val), (vlen)) != 0                                 \
         ? -1                                                                                 \
         : buf_putc((b), '"'))

/* And one whose name an application chose, under labels -- or at the top
 * level when the sink was told to promote it. Everything before the value is
 * of a known length, so it is one reserve and stores: the comma and the
 * quote, the parent, the name, the closing quote, the colon and the value's
 * opening quote, which a null then goes without. */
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

    /* null, not the text of it. This is a document rather than a string map,
     * so the value the line stated can be stated back.
     *
     * It does not weaken the everything-is-a-string rule above it, which
     * exists because the first document carrying a name fixes that name's type
     * for the life of the index. A null fixes nothing: Elasticsearch does not
     * infer a mapping from it and does not index it, so a field that is null
     * today and a string tomorrow is the string. */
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

/* Whether a lifted field was named in label_fields and so travels at the top
 * level rather than under labels. */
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

/* The action line, the newline, and the identity half of the document -- up
 * to but not including the first per-record field. All of it is the same for
 * every record of a run from one file, so it is built once and appended
 * verbatim after that.
 *
 * The index goes on the action line rather than in the URL even when the
 * template is constant, because one code path that always works is worth more
 * than the two dozen bytes the other spelling would save on a string that is
 * memcpy'd anyway. */
static bool identity_memo(es_sink *es, const record *r)
{
    const source *src = r->src;
    if (es->id_src == src && es->id_ino == src->ino && es->id_stream == r->stream &&
        es->id_serial == src->serial && es->id_birth == src->birth_ns)
        return true;

    /* Poisoned before it is rebuilt, so that a failure part-way through
     * cannot leave half a memo looking valid. */
    es->id_src = nullptr;
    buf_reset(&es->id_memo);
    buf *b = &es->id_memo;

    char   idx[ES_INDEX_MAX];
    size_t idx_len = index_for(es, r, idx, sizeof(idx), &es->id_cut);
    if (idx_len == 0)
        return false;

    if (buf_puts_lit(b, "{\"create\":{\"_index\":\"") != 0 || buf_append(b, idx, idx_len) != 0)
        return false;

    /* The document's id: where its record is, and which record. The node,
     * the file -- its inode and when it was made, since a filesystem hands a
     * freed inode to the next file -- then the runtime's time on the record's
     * first line and the record's offset, which the encoder writes after
     * this. It is the identity Cloud Logging's insertId is built from, for
     * the same purpose: the same record sent again is the same document. A
     * request whose answer was lost, a batch replayed after a restart, a
     * proxy that answered 504 for a write that happened -- each is then a
     * create the cluster answers with "already there" rather than a second
     * copy. The time is what keeps another record from passing for this one:
     * a file cut back in place and written again ends its new lines where the
     * old ones ended, and a file without a creation time can be given an
     * inode an earlier file had -- either way the offset alone would name a
     * record already indexed, and the new one would be counted delivered and
     * never stored. */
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

    /* Both spellings of the two facts that have one: kubernetes.* is what the
     * Elastic Kubernetes dashboards read, container.name and host.name are
     * canonical ECS and what everything generic reads. Filebeat sends both,
     * and a document that answers only half the queries people already have
     * is not cheaper in any way that matters. */
    if (PUT_LIT(b, "kubernetes.namespace", src->pod.namespace_) != 0 ||
        PUT_LIT(b, "kubernetes.pod.name", src->pod.pod) != 0 ||
        PUT_LIT(b, "kubernetes.pod.uid", src->pod.pod_uid) != 0 ||
        PUT_LIT(b, "kubernetes.container.name", src->pod.container) != 0 ||
        PUT_LIT(b, "container.name", src->pod.container) != 0 ||
        PUT_LIT(b, "kubernetes.node.name", es->node) != 0 ||
        PUT_LIT(b, "host.name", es->node) != 0 ||
        PUT_LIT(b, "log.file.path", src->path) != 0)
        return false;
    /* orchestrator.cluster.name is where ECS has the cluster, and fields.*
     * where Filebeat puts what an operator typed in for every document. Both
     * have a dot, which no name out of a log line has (see below), so
     * neither can meet a lifted field. */
    if (buf_append(b, es->fixed.p, es->fixed.len) != 0)
        return false;

    /* The three workload dimensions, twice over for the first of them.
     *
     * ECS has a home for exactly one: service.name is "the name of the service
     * data is collected from", which is what `app` means and what Kibana
     * groups by. It has nothing for a release or a component. Leaving `app`
     * renamed and its two neighbours somewhere else would mean a query moved
     * from the Loki sink finds two of the three where it left them, so all
     * three are written together under their own names as well.
     *
     * Under kubernetes.workload and not under labels, and that is the load
     * bearing part: `labels.` is where every field lifted out of a log line
     * goes, so an application that logs its own "app" would collide with ours
     * -- and Elasticsearch answers a document with a repeated field by
     * refusing the document. A lifted key cannot contain a dot, because
     * put_key folds one to an underscore, so a name of ours that has one
     * cannot be reached from a log line at all. The two spaces are disjoint by
     * construction rather than by a list somebody has to keep. */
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

    /* The pod's own fields (enrich.fields), where Filebeat and the Elastic
     * agent write a pod's labels. Under a name with dots in it, as the
     * workload is and for the same reason. */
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

/* Digits straight into the buffer, which u64_decimal() wants twenty bytes of
 * whatever the number is. */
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

/* ECS types client.ip as an ip, and Elasticsearch refuses a *document* whose
 * ip field is not one -- not the field, the document. The value here came out
 * of a log line and is as likely to be "10.0.0.1:53124", a hostname, or the
 * word unknown as an address, so it is checked rather than hoped about.
 *
 * inet_pton rather than a hand-rolled check: an almost-right IPv6 parser that
 * lets one bad value through costs a document, and there is a correct one in
 * libc. */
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

/* An access log, in the fields ECS has for one -- which is what makes Kibana
 * render it as a request and `http.response.status_code >= 500` a query.
 *
 * These are the one place in the document where a value is not a string. The
 * rule elsewhere is that the first document to carry a field decides its
 * mapping for the life of the index, so an open set of keys travels as text;
 * here the set is closed and this encoder always emits the same type for the
 * same key, which is the condition that rule exists to guarantee. ECS types
 * them as numbers, and so does this. */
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
        /* client.address is where ECS says to put a client whose spelling is
         * not known to be an address, which is most of them. */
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
        /* ECS measures a duration in nanoseconds. Guarded rather than
         * multiplied blind: the digits came out of a log line, and nothing
         * says they are a plausible number of milliseconds. */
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

    /* Rendered where it goes. It ends in a terminator, which is where the
     * closing quote belongs. */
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

    /* What the agent had to do to produce this entry, and only when it did
     * any of it. Strings rather than booleans for the same reason everything
     * else here is a string: the first document decides the mapping.
     *
     * The names are the Loki sink's, so that a query written against one of
     * them reads the same against the other -- and joined_lines is the count
     * rather than a flag, because its presence already says it was joined and
     * "how many lines" is the part somebody actually asks.
     *
     * Under log., which is ECS's namespace for facts about the log record
     * rather than about the application, and -- as with the workload names
     * above -- out of reach of anything an application can call a field. */
    if ((r->truncated || es->cut) && buf_puts_lit(b, ",\"log.truncated\":\"true\"") != 0)
        return -1;
    if (r->reassembled && buf_puts_lit(b, ",\"log.reassembled\":\"true\"") != 0)
        return -1;
    if (r->joined) {
        if (buf_puts_lit(b, ",\"log.joined_lines\":\"") != 0 ||
            put_u64(b, r->line_count) != 0 || buf_putc(b, '"') != 0)
            return -1;
    }

    /* An access log gets ECS's http.*, url.* and client.* as well. `consumed`
     * says which fields went there, so they are not also repeated under
     * labels -- with one exception below, which is a field the operator asked
     * for by name and is entitled to have where they asked for it. */
    httplog_val slot[HTTPLOG_COUNT] = { { nullptr, 0 } };
    field_mask  consumed            = httplog_slots(r, slot);
    if (field_mask_any(consumed) && encode_http(b, slot) != 0)
        return -1;

    /* Where each name this document has already used sits in the buffer, so
     * that none of them is written twice.
     *
     * A log line whose JSON repeats a key -- and they do -- lifts as two
     * fields of the same name, and two fields of the same name is a document
     * Elasticsearch refuses whole. The first value stands and the repeat is
     * dropped, which is what every JSON reader does with an ambiguous object
     * and is a great deal better than losing the line.
     *
     * Bounded by the parser: a record carries at most PARSE_MAX_FIELDS lifted
     * fields, so the scan below is exact rather than a first-N approximation.
     * Offsets and not pointers, because the buffer moves when it grows. */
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
        /* Already said, in ECS's own words. */
        if (!promoted && field_mask_get(consumed, idx))
            continue;
        size_t vlen = utf8_cut(f.val, f.val_len, ES_FIELD_MAX);
        es->doc_cuts += vlen < f.val_len;
        /* Everything not asked for by name lives under labels, which is where
         * ECS puts arbitrary key/values -- and, not coincidentally, the one
         * subtree an index template can map in a single rule. */
        size_t before = b->len;
        if (put_lifted(b, promoted, f.key, f.key_len, plain, f.val, vlen, es->lift_nulls) != 0)
            return -1;

        /* A record whose names are all plain has no repeat to find: a text
         * parser keeps one field per name (text.c's add_field_bit), a plain
         * name is written as it is, and one under labels has a dot where a
         * promoted one has none. */
        if (plain)
            continue;

        /* The name sits between the quotes put_lifted opened with, and
         * sanitising a key never changes its length. */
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

/* A document over ES_MAX_DOC is made to fit, and says so: its message is cut,
 * and it carries log.truncated, the field a line cut at input.max_line_bytes
 * carries. Elasticsearch takes a request up to http.max_content_length, 100 MB
 * unless it was changed; the limit is the sink's, so that a request of
 * documents never comes near that. Over it is a line of bytes JSON spells in
 * six characters each, or a line or a joined record longer than the default
 * caps let through.
 *
 * The message is written last and what it came to is known, so it keeps the
 * share of itself that what the document is over by leaves -- in encoded
 * bytes, since a control byte is six of them -- and each round encodes the
 * document again and measures it, so that escapes not spread evenly are
 * corrected by the next. The lifted fields stay: each is cut to ES_FIELD_MAX
 * and there are at most PARSE_MAX_FIELDS of them.
 *
 * 1 when it fits now, 0 when it does not even without its message, and -1
 * when there was no memory to encode it with. */
static int fit_document(es_sink *es, buf *b, const record *r, size_t before, size_t *len)
{
    enum { ROUNDS = 8 };
    /* The mark that says it was cut, which the document as it stood did not
     * carry, and the rounding of the share. */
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

/* An encode gave up part-way through the batch.
 *
 * By this point recs[] is in three states at once: [0, written) holds the
 * survivors already compacted down, documents dropped for being oversized
 * have been released and left behind, and [from, rec_count) has not been
 * looked at. Compaction means the same record can sit in two slots, so
 * gathering what is still live -- exactly once each -- is what keeps the
 * caller's release from letting go of one of them twice. */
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

/* Encoded -- and compressed, when it is -- before every send, here rather
 * than in send_batch, because this is the one place every send passes
 * through: a retry arrives back here rather than re-sending what it had. */
static bool encode_batch(es_sink *es)
{
    buf_reset(&es->body);
    buf_reset(&es->packed);
    es->raw_len = 0;
    /* About what the request comes to, the records and an action line each,
     * which sizes how much of its match table the compressor clears and
     * uses. */
    if (es->gzip &&
        gzip_stream_begin(es->gz, &es->packed,
                          (size_t)es->rec_bytes + (size_t)es->rec_count * 128) != 0)
        return encode_gave_up(es, 0, 0);

    uint32_t written    = 0;
    uint32_t carry_from = es->rec_count;
    for (uint32_t i = 0; i < es->rec_count; i++) {
        /* Room is judged on the encoded body: raw bytes say little about
         * escaped size, where one control byte becomes six. What does not fit
         * this request is not dropped -- it stays held and leads the next. */
        if (written &&
            (es->raw_len >= es->ceiling.bytes || (es->enc_limit && written >= es->enc_limit))) {
            carry_from = i;
            break;
        }

        /* Compressing, a document is encoded into the stream's own window
         * and given to it only once it is known to be one the server will
         * take: what has been given cannot be taken back. */
        buf   *b      = es->gzip ? gzip_stream_room(es->gz) : &es->body;
        size_t before = b->len;
        if (encode_entry(es, b, es->recs[i]) != 0)
            return encode_gave_up(es, written, i);
        size_t len = b->len - before;

        /* A document over the size the sink allows one is cut to fit, and one
         * that cannot be is dropped here, where we can say which one it was,
         * rather than costing the whole batch a round trip to learn the same
         * thing. Released rather than left in the batch: leaving it would
         * count it again as sent when the response came back, and hold its
         * in-flight slot for ever so the checkpoint could never pass bytes we
         * had deliberately discarded. */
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

/* Settles the records this request covered -- the encoded prefix -- and moves
 * the carry up to lead the next one.
 *
 * `verdict` is the whole point of this sink: nullptr means every encoded document
 * is finished with, one way or the other, and otherwise a document the server
 * refused for a reason that will not still be true later is held rather than
 * released and goes again. Either way every live record ends up in exactly one
 * slot, which is what stops a release from happening twice. */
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

/* The timer has no callback. Its only job is to give the event loop a
 * deadline, so a batch waiting on its timeout or a retry waiting on its
 * backoff is not slept through; the work happens in tick(). */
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
    /* Wake while the request is outstanding so http_tick can enforce its own
     * deadline even against a server that never says anything at all. */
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

/* `why` is what the attempt came back with, on the line an operator reads: a
 * sink that is down and a sink that is slow look the same without it. */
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
        /* Jitter, so every agent on every node does not come back at the same
         * instant and knock over a cluster that is only just recovering --
         * which for Elasticsearch is the ordinary case, since a 429 means its
         * write queue is already full. */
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

/* The first bytes of a body, made fit for a log line. Shown when a 2xx could
 * not be read as a bulk response, because the body is then the whole clue: a
 * proxy's HTML error page is recognisable from its first line, and nothing
 * else about the exchange says which of the two answered. */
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

/* Turning a status into a sentence about what to change. The body is quoted in
 * the log too, but truncated, and the difference between "your credential is
 * wrong" and "your request is too big" should not depend on where the cut
 * landed. */
static const char *rejection_hint(const es_sink *es, const http_response *r)
{
    /* Compression is the newest thing that can make a request unacceptable,
     * and the server's own message for it is not obviously about that. */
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

    /* A refusal not read in full is a refusal (http.h): sent again, it would
     * be refused again, for ever. A 2xx not read in full is not taken that
     * way. Its body is the verdict on each document, and one that cannot be
     * read is held, as one that cannot be matched against the batch is
     * below. */
    http_response heard;
    char          heard_text[192];
    if (r->status < 200 || r->status >= 300)
        r = http_response_heard(r, &heard, heard_text, sizeof(heard_text));

    if (r->ok && r->status >= 200 && r->status < 300) {
        es_bulk_result out     = { 0 };
        uint32_t       encoded = es->enc_count; /* batch_settled zeroes it */

        if (!es_bulk_read(r->body, r->body_len, encoded, es->verdict, &out)) {
            /* A 200 that cannot be matched against the batch. Sent again
             * rather than assumed: the alternative is releasing records the
             * server may never have indexed. It duplicates whatever it did
             * index, which is the at-least-once contract this agent is built
             * on -- and filter_path bounds the response so that this stays the
             * rare case it looks like rather than a size we grew into. */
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

        /* A bulk response is a request that something on the way let
         * through, whatever it says about the documents. */
        sink_ceiling_taken(&es->ceiling, es->base.name, now);

        /* The verdicts one response cannot settle are settled here, from
         * what the sink has seen before it. */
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
            /* Part of the batch was refused for load, or for a privilege the
             * role does not have yet. Settle what landed, hold exactly what
             * did not, and back off before trying again: a 429 is the server
             * asking for less, and answering it at once with the same
             * documents is not less. */
            metric_add(es->m_rejected, out.retried);
            batch_settled(es, es->verdict);
            if (es->held_for_privilege && out.accepted) {
                /* Refused for a privilege, with others taken beside them:
                 * the credential works, so what is held is not what the
                 * rest should wait behind. It stays at the head of the
                 * batch and goes again with whatever comes next, at the
                 * batch's own pace -- and is given up when a role has had
                 * long enough to arrive; see eswire.h. Said once, not once
                 * a batch. */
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
            /* The request did not fail, and what it left waits all the same:
             * under what the documents were refused for. */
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

        /* Room for the recent requests, and the rest handed back: a
         * following batch of about their size -- or one after a smaller
         * request in between -- finds its capacity already there, while a
         * one-off spike, a backlog drained at startup, is forgotten a few
         * requests on instead of pinning the memory for the life of the
         * process (see buf_recent). Safe on this path and no other, because
         * http clears its borrow of the body before calling back.
         *
         * Measured before the batch is settled, because settling resets the
         * buffer: measured after, it is zero, and a keep of zero frees. Twice
         * what each was asked for, because a buffer grows by doubling to the
         * first power of two that holds it: the buffer the request went out
         * from was asked for what went out, and a compressed one the room its
         * stream asks for past that as well (gzip_stream_slack). The other of
         * the two was never written, and there is nothing to keep. */
        size_t most     = buf_recent_most(&es->sent, es->gzip ? es->packed.len : es->body.len);
        size_t raw_most = buf_recent_most(&es->raw_recent, es->raw_len);
        if (es->gzip)
            most += gzip_stream_slack(raw_most);

        /* Dropping the last reference is what acknowledges each record to its
         * source file, which is what lets the checkpoint move. */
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

    /* 401 and 403 are not permanent here, unlike the 4xx below. The usual
     * cause is a rotated Secret, and the file the credential came from is
     * re-read once per rejection before the retry -- so rotating one is a
     * Secret update and not a rollout. Losing a node's logs because a password
     * changed while the agent was running is the worse of the two failures. */
    if (r->ok && (r->status == 401 || r->status == 403)) {
        if (!es->auth_complained) {
            es->auth_complained = true;
            log_warn("sink %s: Elasticsearch refused the credential with HTTP %d%s; "
                     "re-reading it on every attempt until it is accepted",
                     es->base.name, r->status, rejection_hint(es, r));
        }
        /* Re-read on every rejection rather than once. A credential that was
         * wrong and has since been corrected is the whole case this exists
         * for, and a flag that latched until the next success would mean the
         * correction was never picked up -- the sink would retry the refused
         * value for as long as it ran. The read is bounded by the backoff,
         * which is where a repeated 401 ends up anyway. */
        load_credential(es);
        schedule_retry(es, now, r->retry_after_ms, why);
        return;
    }

    /* A 4xx about the request itself means the server understood us and said
     * no. Sending it again would fail the same way for as long as the agent
     * runs, so the batch is dropped and counted -- loudly, with whatever the
     * server said about why. A 3xx is not that: it is about the url rather
     * than the batch, so it is held like an outage and the retry line names
     * where the server pointed. */
    /* Too large is about the request and not about any document in it, as
     * long as there is more than one: something on the way -- a proxy, an
     * ingress, http.max_content_length -- takes less than this sink sends.
     * The documents go again in requests half the size, and the size is
     * remembered until requests have been taken for a while: see
     * sink_ceiling, which keeps the smaller of the two -- a request is cut
     * once it reaches the ceiling, so it carries one document past it, and
     * half of one whose last document is larger than the ceiling is more
     * than the ceiling. Only a document refused on its own is too large
     * itself. */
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

/* Documents out of the queue and into the batch, for as many as it has room
 * for. */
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
        /* Keep waking while the request is out: http_tick enforces the
         * deadline even against a server that says nothing at all. */
        arm_timer(es, 1000);
        return false;
    }

    if (es->state == ES_BACKOFF) {
        if (now_ms < es->next_try_ms) {
            /* The timer runs on the loop's clock and this on its own: woken
             * a few milliseconds early, ask again for the rest, or the retry
             * waits for whatever wakes the loop next. */
            arm_timer(es, es->next_try_ms - now_ms);
            return false;
        }
        /* What is held for a privilege does not keep the rest waiting, here
         * either: the attempt takes new documents with it, and it is their
         * being taken that says the credential works. With nothing but
         * refusals the batch fills and the sink holds, as for an outage. */
        if (es->held_for_privilege)
            take_more(es, now_ms);
        /* and fall through to encode and send what is left */
    } else {
        take_more(es, now_ms);

        if (es->rec_count == 0) {
            /* Nothing left to take: the flush that was asked for has
             * happened. */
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

    /* Encoded before every send, retries included -- which is what makes the
     * two paths above join here rather than diverge. The Loki sink re-sends
     * the bytes it already has and has to be careful never to free them under
     * a retry; here it could not do that anyway, because a partial response
     * changes which records the batch holds. One encode, one send, and no
     * buffer that is live in a state nobody is looking at. */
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
        /* Every document in hand was oversized and has been dropped and
         * counted; there is nothing to post. */
        es->state   = ES_IDLE;
        es->attempt = 0;
        return false;
    }
    /* Cleared where the flush it asked for actually happens. Clearing it only
     * on the queue-empty path above left it set for ever on a sink whose queue
     * is never empty at a tick boundary -- a busy one -- and a permanently set
     * flush_now sends every batch the instant it holds one record, disabling
     * timeout batching altogether. */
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

/* Documents refused for a privilege their index lacks, with others taken
 * since: the credential works, and what is held goes again beside whatever
 * comes next (take_more), as long as a role may still be on its way. Refused
 * with nothing ever taken, it is the credential, and that is an outage. */
static bool es_holds_aside(const sink *s)
{
    const es_sink *es = (const es_sink *)s;
    return es->rec_count > 0 && es->held_for_privilege && es->refusals.forbidden_mixed;
}

/* The batch is in the order its records left the queue: its first is the
 * oldest. */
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

/* One of several: what the first has learned of the ceiling. A lane that
 * started from the top would be refused to learn it again. */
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

    /* Whatever the url said, plus /_bulk. A trailing slash is dropped so that
     * "http://host:9200" and "http://host:9200/" mean the same thing, and a
     * prefix survives for the deployments that sit behind a path-routing
     * proxy. */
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
    /* Checked, not assumed to fit: a url with a long proxy prefix and a long
     * pipeline name together overrun this, and snprintf truncates in silence.
     * What gets truncated is the query string -- so either filter_path is cut
     * and every response comes back in a shape es_bulk_read cannot settle, or
     * the pipeline name is cut and every document is refused by a pipeline
     * that does not exist. Both look like the sink is broken and neither says
     * why. */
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
    /* An id has to tell nodes apart whether or not the agent was told its
     * node's name. Without $NODE_NAME it is the host's own, which in a pod
     * is the pod's: one per node at a time, and another after the agent's
     * pod is replaced -- so a document sent again by the agent that sent it
     * is recognised, and one replayed by its successor is not. */
    str_copy(es->id_node, sizeof(es->id_node), es->node);
    if (!es->id_node[0] && gethostname(es->id_node, sizeof(es->id_node) - 1) != 0)
        es->id_node[0] = '\0';

    char why[CONFIG_ERROR_MAX];
    if (!es_index_compile(&es->index, sc->index, why, sizeof(why))) {
        /* The configuration binder compiled this too and would have refused
         * the file. Reaching here means the two disagree, which is worth
         * saying out loud rather than papering over. */
        log_error("sink %s: index: %s", sc->name, why);
        goto fail;
    }

    /* strdup'd, like the credential paths below: these point into the
     * configuration's YAML arena, the sink is built once and never rebuilt,
     * and a reload frees that arena underneath it. No more than the array
     * holds, whatever the count says. */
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
    /* Off unless asked for, unlike the OTLP sink where gzip is the default.
     * This sink already had a wire format when compression arrived, and a
     * server with http.compression turned off answers a gzipped body with a
     * 4xx -- which this sink treats as permanent and drops. Opting in is the
     * difference between a saving somebody chose and a batch nobody sees
     * again. */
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
    /* Separate from the sink's dropped count on purpose. A rising rejection
     * rate with a flat drop rate is Elasticsearch asking for less load and
     * getting it -- nothing is lost -- and an operator needs to be able to
     * tell that apart from documents going in the bin. */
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
