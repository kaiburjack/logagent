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

static constexpr int OTLP_MAX_GROUPS = 64;

static constexpr unsigned OTLP_MAX_REQUEST = 3u * 1024 * 1024;

static constexpr unsigned OTLP_MAX_RESPONSE = 64u * 1024;

static constexpr size_t OTLP_HEADER_LINE_MAX = 16u * 1024u;

static constexpr int OTLP_ATTR_MAX = 1024;

#define A_LOG_FILE    "log.file.path"
#define A_LOG_STREAM  "log.iostream"
#define A_LOG_RECORD_ "log.record."

typedef struct {
    const char *name;
    size_t      len;
} key_name;
#define KEY_NAME(s) { "" s, sizeof(s) - 1 }
static const key_name TRACE_KEYS[] = { KEY_NAME("trace_id"), KEY_NAME("traceId") };
static const key_name SPAN_KEYS[]  = { KEY_NAME("span_id"), KEY_NAME("spanId") };

typedef struct {
    const source *src;
    uint32_t      serial;
    int           head, tail;
    uint64_t      est;
} otlp_group;

typedef struct {
    netsink ns;

    char  path[512];
    char  node[256];
    char *cluster;
    bool  use_grpc;

    char    *header_names[SINK_MAX_HEADERS];
    char    *header_values[SINK_MAX_HEADERS];
    uint32_t header_count;
    char    *header_file;
    char    *secret_names[SINK_MAX_HEADERS];
    char    *secret_values[SINK_MAX_HEADERS];
    uint32_t secret_count;
    bool     secret_complained;
    bool     unread_said;

    grpc_md  grpc_meta[2 * SINK_MAX_HEADERS];
    uint32_t grpc_meta_count;

    char    *attr_names[SINK_MAX_RESOURCE_ATTRS];
    char    *attr_values[SINK_MAX_RESOURCE_ATTRS];
    uint32_t attr_count;

    sink_body_mode body_mode;
    bool           lift_nulls;

    int       *next;
    bool      *repair;
    size_t     keep;
    uint8_t   *fcut;
    uint32_t   enc_cuts;
    uint64_t   est_bytes;
    otlp_group groups[OTLP_MAX_GROUPS];
    uint32_t   group_count;
    bool       groups_full;
    bool       est_full;
    uint32_t   last_group;
    sink_ceiling ceiling;
    record   **back;
    uint32_t   back_at, back_count;

    buf scope;
    buf       attrs;
    sink_memo attrs_of;
    buf resource;
    buf fixup_key;
    buf fixup_val;

    sink_wire wire;
    sink_compression codec;
    size_t           piece;
    uint32_t         fit;
    gzip_ctx *gz;
    lz4_ctx  *lz;

    metric *m_exports;
    metric *m_cut;
    metric *m_bytes;
    metric *m_rejected;
} otlp_sink;

static void free_headers(char **names, char **values, uint32_t count)
{
    for (uint32_t i = 0; i < count; i++) {
        free(names[i]);
        free(values[i]);
    }
}

static void refresh_grpc_metadata(otlp_sink *os);

static bool load_headers(otlp_sink *os)
{
    if (!os->header_file)
        return true;

    FILE *f = fopen(os->header_file, "re");
    if (!f) {
        if (!os->secret_complained) {
            os->secret_complained = true;
            log_warn("sink %s: could not read headers from %s; keeping the ones in hand",
                     os->ns.base.name, os->header_file);
        }
        return false;
    }

    char    *names[SINK_MAX_HEADERS]  = { 0 };
    char    *values[SINK_MAX_HEADERS] = { 0 };
    uint32_t count                    = 0;
    char  *line     = nullptr;
    size_t line_cap = 0;
    bool   ok       = true;

    while (count < SINK_MAX_HEADERS && getline(&line, &line_cap, f) >= 0) {
        size_t n = strlen(line);
        if (n > OTLP_HEADER_LINE_MAX) {
            log_warn("sink %s: %s has a line longer than %zu bytes; keeping the headers in hand",
                     os->ns.base.name, os->header_file, OTLP_HEADER_LINE_MAX);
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
                     os->ns.base.name, os->header_file);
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

    if (ok && count == SINK_MAX_HEADERS && getline(&line, &line_cap, f) >= 0)
        log_warn("sink %s: %s has more than %d headers; the rest are not being sent",
                 os->ns.base.name, os->header_file, SINK_MAX_HEADERS);
    free(line);
    fclose(f);

    if (!ok || count == 0) {
        free_headers(names, values, SINK_MAX_HEADERS);
        if (!os->secret_complained) {
            os->secret_complained = true;
            log_warn("sink %s: %s yielded no headers; keeping the ones in hand", os->ns.base.name,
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

static void refresh_grpc_metadata(otlp_sink *os)
{
    if (!os->ns.grpc)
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
    grpc_set_metadata(os->ns.grpc, os->grpc_meta, os->grpc_meta_count);
}

static bool text_repair(buf *out, const char *s, size_t n)
{
    buf_reset(out);
    return buf_append_utf8_fixed(out, s, n) == 0;
}

static void field_cut(otlp_sink *os)
{
    os->enc_cuts++;
}

static int put_named_attr(otlp_sink *os, buf *b, uint32_t field, const char *key, size_t klen,
                          const char *val, size_t vlen)
{
    if (vlen > OTLP_ATTR_MAX) {
        vlen = utf8_cut(val, vlen, OTLP_ATTR_MAX);
        field_cut(os);
    }
    if (!utf8_valid(val, vlen)) {
        if (!text_repair(&os->fixup_val, val, vlen))
            return -1;
        val  = os->fixup_val.p;
        vlen = os->fixup_val.len;
    }
    return otlp_put_kv(b, field, key, klen, val, vlen);
}

static int put_attr(otlp_sink *os, buf *b, uint32_t field, const char *key, size_t klen,
                    const char *val, size_t vlen)
{
    if (klen > OTLP_ATTR_MAX) {
        klen = utf8_cut(key, klen, OTLP_ATTR_MAX);
        field_cut(os);
    }
    if (!utf8_valid(key, klen)) {
        if (!text_repair(&os->fixup_key, key, klen))
            return -1;
        key  = os->fixup_key.p;
        klen = os->fixup_key.len;
    }
    return put_named_attr(os, b, field, key, klen, val, vlen);
}

#define PUT_LIT(os, b, field, key, val)                                                        \
    (((val) && *(val)) ? put_named_attr((os), (b), (field), "" key, sizeof(key) - 1, (val),     \
                                        strlen(val))                                           \
                       : 0)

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

    const char *service = src->workload[WL_APP];
    if (!service || !*service)
        service = src->pod.container;
    if (PUT_LIT(os, b, F, OTLP_RES_SERVICE_NAME, service) != 0 ||
        PUT_LIT(os, b, F, OTLP_RES_SERVICE_NS, src->pod.namespace_) != 0 ||
        PUT_LIT(os, b, F, OTLP_RES_SERVICE_INST, src->workload[WL_INSTANCE]) != 0)
        return false;

    if (PUT_LIT(os, b, F, OTLP_RES_COMPONENT, src->workload[WL_COMPONENT]) != 0)
        return false;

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

static bool name_in(const key_name *names, size_t count, const char *key, size_t klen)
{
    for (size_t i = 0; i < count; i++) {
        if (names[i].len == klen && memcmp(names[i].name, key, klen) == 0)
            return true;
    }
    return false;
}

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
    uint32_t lines = record_origin_of(r).line_count;
    if (lines > 1) {
        char n[24];
        int  len = snprintf(n, sizeof(n), "%u", lines);
        if (len > 0 && otlp_put_kv(b, F, A_LOG_RECORD_ RECORD_MARK_JOINED,
                                   sizeof(A_LOG_RECORD_ RECORD_MARK_JOINED) - 1, n,
                                   (size_t)len) != 0)
            return false;
    }
    return true;
}

static bool file_attrs(otlp_sink *os, const record *r)
{
    const source *src = r->src;
    if (sink_memo_holds(&os->attrs_of, r))
        return true;

    os->attrs_of.src = nullptr;
    buf_reset(&os->attrs);
    const char *stream = log_stream_name(r->stream);
    if (otlp_put_kv(&os->attrs, OTLP_F_ATTRIBUTES, A_LOG_STREAM, sizeof(A_LOG_STREAM) - 1, stream,
                    strlen(stream)) != 0)
        return false;
    if (PUT_LIT(os, &os->attrs, OTLP_F_ATTRIBUTES, A_LOG_FILE, src->path) != 0)
        return false;
    sink_memo_set(&os->attrs_of, r);
    return true;
}

static bool body_sent(const otlp_sink *os, const record *r)
{
    if (os->body_mode == SINK_BODY_NONE || !record_message_len(r))
        return false;
    // Fields parsed from the header cannot account for joined stack frames.
    if (os->body_mode == SINK_BODY_LINE || !r->field_count || r->msg_parsed || r->joined ||
        r->lift_incomplete)
        return true;

    if (os->lift_nulls || record_field_data_bytes(r) > OTLP_ATTR_MAX) {
        record_field_iter it;
        log_field         f;
        record_fields_begin(r, &it);
        while (record_field_next(&it, &f))
            if (f.key_len > OTLP_ATTR_MAX || f.val_len > OTLP_ATTR_MAX ||
                (os->lift_nulls && log_field_is_null(f.val, f.val_len)))
                return true;
    }
    return false;
}

static size_t body_that_fits(record_text msg, size_t room, bool repair)
{
    if (!repair)
        return room >= msg.len ? SIZE_MAX : utf8_cut(msg.p, msg.len, room);

    // Match buf_append_utf8_fixed. Only malformed bytes expand to U+FFFD.
    const unsigned char *p = (const unsigned char *)msg.p;
    size_t               keep = 0;
    while (keep < msg.len && room) {
        size_t seq  = p[keep] < 0x80 ? 1 : utf8_seq_len(p + keep, msg.len - keep);
        size_t cost = seq ? seq : 3;
        if (cost > room)
            break;
        room -= cost;
        keep += seq ? seq : 1;
    }
    return keep;
}

static bool encode_tail(otlp_sink *os, buf *b, const record *r, bool cut)
{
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
        if (os->lift_nulls && log_field_is_null(f.val, f.val_len))
            continue;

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

    return true;
}

// Only a single large record can require a body cut. Measure its actual
// attributes in the existing output buffer, then rewind before encoding.
// Keep the original attribute order and count each attribute cut only once.
static bool fit_single_body(otlp_sink *os, buf *b, size_t start, const record *r,
                            record_text msg, bool repair)
{
    size_t saved = b->len;
    uint32_t cuts = os->enc_cuts;
    // At the request limit the LogRecord, Body and StringValue each have
    // a single-byte tag followed by a four-byte length.
    size_t framing = otlp_group_head_size(os->scope.len, os->resource.len, OTLP_MAX_REQUEST) +
                     3 * (1 + pb_varint_size(OTLP_MAX_REQUEST));
    for (bool cut = false;; cut = true) {
        if (!encode_tail(os, b, r, cut))
            return false;
        size_t used = framing + (b->len - start);
        b->len = saved;
        os->enc_cuts = cuts;
        if (used >= OTLP_MAX_REQUEST)
            return false;
        os->keep = body_that_fits(msg, OTLP_MAX_REQUEST - used, repair);
        // Add the truncation marker only if the complete body did not fit.
        if (cut || r->truncated || os->keep >= msg.len)
            return true;
    }
}

static bool encode_record(otlp_sink *os, buf *b, const record *r, bool repair,
                          record_line_cache *cache)
{
    size_t m;
    if (pb_begin_big(b, OTLP_F_LOG_RECORDS, &m) != 0)
        return false;

    size_t start = b->len;
    if (pb_fixed64(b, OTLP_F_TIME_UNIX_NANO, r->ts_ns) != 0)
        return false;
    if (r->severity != LOG_SEV_UNKNOWN) {
        if (pb_uint64(b, OTLP_F_SEVERITY_NUMBER, otlp_severity_number(r->severity)) != 0)
            return false;
        if (pb_string(b, OTLP_F_SEVERITY_TEXT, log_severity_name(r->severity)) != 0)
            return false;
    }

    bool cut = false;
    if (body_sent(os, r)) {
        record_text msg = record_message_view(r, cache);
        if (os->ns.rec_count == 1 && os->est_bytes >= OTLP_MAX_REQUEST / 2 &&
            !fit_single_body(os, b, start, r, msg, repair))
            return false;
        size_t mlen = LA_MIN(os->keep, msg.len);
        cut = mlen < msg.len;
        if (repair) {
            buf *fixed = &os->fixup_val;
            bool ok = text_repair(fixed, msg.p, mlen) &&
                      otlp_put_any_string(b, OTLP_F_BODY, fixed->p, fixed->len) == 0;
            buf_reset(fixed);
            buf_shrink(fixed, os->piece);
            if (!ok)
                return false;
        } else if (otlp_put_any_string(b, OTLP_F_BODY, msg.p, mlen) != 0)
            return false;
    }

    if (!encode_tail(os, b, r, cut))
        return false;
    return pb_end_big(b, m) == 0;
}

static constexpr size_t OTLP_PIECE_LZ4  = (size_t)48 << 10;
static constexpr size_t OTLP_PIECE_GZIP = (size_t)24 << 10;
static constexpr size_t OTLP_PIECE_NONE = (size_t)48 << 10;

static size_t piece_open(otlp_sink *os, buf *w, uint64_t expect)
{
    size_t records = expect < os->piece ? (size_t)expect : os->piece;
    size_t head    = otlp_group_head_size(os->scope.len, os->resource.len, records);
    if (buf_reserve(w, head) != 0)
        return SIZE_MAX;
    w->len += head;
    return head;
}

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
    os->wire.raw_len += head + records;
    return os->codec == SINK_COMPRESS_LZ4    ? lz4_stream_take(os->lz, &os->wire.packed) == 0
           : os->codec == SINK_COMPRESS_GZIP ? gzip_stream_take(os->gz, &os->wire.packed) == 0
                                             : true;
}

static bool encode_batch(otlp_sink *os, record_line_cache *cache)
{
    buf_reset(&os->wire.body);
    buf_reset(&os->wire.packed);
    os->wire.raw_len = 0;
    size_t hint = (size_t)os->est_bytes;
    buf   *w    = &os->wire.body;
    if (os->codec == SINK_COMPRESS_LZ4) {
        if (lz4_stream_begin(os->lz, &os->wire.packed, hint) != 0)
            return false;
        w = lz4_stream_room(os->lz);
    } else if (os->codec == SINK_COMPRESS_GZIP) {
        if (gzip_stream_begin(os->gz, &os->wire.packed, hint) != 0)
            return false;
        w = gzip_stream_room(os->gz);
    }

    for (uint32_t gi = 0; gi < os->group_count; gi++) {
        otlp_group *g = &os->groups[gi];
        if (g->head < 0)
            continue;

        os->enc_cuts = 0;
        if (!build_resource(os, os->ns.recs[g->head]))
            return false;
        uint32_t resource_cuts = os->enc_cuts;

        uint64_t expect = g->est * os->fit / 1024;
        size_t   start  = w->len;
        size_t   room   = piece_open(os, w, expect);
        if (room == SIZE_MAX)
            return false;
        for (int i = g->head; i >= 0; i = os->next[i]) {
            os->enc_cuts = resource_cuts;
            if (!encode_record(os, w, os->ns.recs[i], os->repair[i], cache))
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
        uint64_t fit = (uint64_t)os->wire.raw_len * 1024 / os->est_bytes;
        os->fit      = fit < 64 ? 64 : fit > 1024 ? 1024 : (uint32_t)fit;
    }
    if (os->codec == SINK_COMPRESS_NONE)
        return true;
    return os->codec == SINK_COMPRESS_LZ4 ? lz4_stream_end(os->lz, &os->wire.packed) == 0
                                          : gzip_stream_end(os->gz, &os->wire.packed) == 0;
}

static constexpr int GROUP_BATCH_FULL = -1;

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

static void batch_append(otlp_sink *os, record *r, int gi, bool repair, uint64_t est)
{
    otlp_group *g = &os->groups[gi];
    uint32_t    i = os->ns.rec_count++;

    g->est        += est;
    os->ns.recs[i] = r;
    os->next[i]    = -1;
    os->repair[i]  = repair;
    if (g->tail < 0)
        g->head = (int)i;
    else
        os->next[g->tail] = (int)i;
    g->tail = (int)i;
}

static uint64_t record_estimate(const record *r, bool *repair, record_line_cache *cache)
{
    record_text msg = record_message_view(r, cache);
    size_t fields;
    if (record_fields_in_message(r) || record_compact_logfmt(r))
        fields = record_field_data_bytes(r);
    else {
        fields = record_blob_len(r);
        if (r->shared_keys)
            fields += record_shared_bytes(r) + r->field_count;
    }
    *repair = !utf8_valid(msg.p, msg.len);
    return (uint64_t)msg.len * (*repair ? 3u : 1u) + fields + (uint64_t)r->field_count * 24 + 312;
}

static void cuts_settled(otlp_sink *os)
{
    for (uint32_t i = 0; i < os->ns.rec_count; i++)
        metric_add(os->ns.base.m.fields_cut, os->fcut[i]);
}

static void batch_release(otlp_sink *os)
{
    for (uint32_t i = 0; i < os->ns.rec_count; i++)
        record_release(os->ns.recs[i]);
    os->ns.rec_count = 0;
    os->ns.rec_bytes = 0;
    os->est_bytes    = 0;
    os->group_count  = 0;
    os->groups_full  = false;
    os->est_full     = false;
    buf_reset(&os->wire.body);
    buf_reset(&os->wire.packed);
}

static void otlp_http_done(void *ud, const http_response *r);
static void otlp_grpc_done(void *ud, const grpc_response *r);

static const char *codec_said(sink_compression c)
{
    return c == SINK_COMPRESS_GZIP ? " gzipped" : c == SINK_COMPRESS_LZ4 ? " lz4" : "";
}

static void send_batch(otlp_sink *os)
{
    netsink_sending(&os->ns);
    const buf  *out      = sink_wire_out(&os->wire, os->codec);
    const char *wire     = out->p;
    size_t      wire_len = out->len;
    log_debug("sink %s: exporting %u record(s) in %u group(s), %zu byte(s)%s", os->ns.base.name,
              os->ns.rec_count, os->group_count, wire_len, codec_said(os->codec));
    if (os->use_grpc) {
        netsink_call(&os->ns, os->path, nullptr, wire, wire_len, otlp_grpc_done);
        return;
    }

    http_header hdrs[3 + 2 * SINK_MAX_HEADERS];
    size_t      nh = 0;

    hdrs[nh++] = (http_header){ "Content-Type", "application/x-protobuf" };
    if (os->codec != SINK_COMPRESS_NONE)
        hdrs[nh++] = (http_header){ "Content-Encoding",
                                    os->codec == SINK_COMPRESS_LZ4 ? "lz4" : "gzip" };
    for (uint32_t i = 0; i < os->header_count; i++)
        hdrs[nh++] = (http_header){ os->header_names[i], os->header_values[i] };
    for (uint32_t i = 0; i < os->secret_count; i++)
        hdrs[nh++] = (http_header){ os->secret_names[i], os->secret_values[i] };

    netsink_post(&os->ns, os->path, hdrs, nh, wire, wire_len, otlp_http_done);
}

static void credentials_refused(otlp_sink *os, const char *what)
{
    if (!os->ns.auth_complained) {
        os->ns.auth_complained = true;
        if (os->header_file)
            log_warn("sink %s: the receiver refused our credentials (%s); re-reading %s before "
                     "every attempt until they are accepted",
                     os->ns.base.name, what, os->header_file);
        else
            log_warn("sink %s: the receiver refused our credentials (%s); holding %u record(s) "
                     "until they are accepted -- the headers are literals in the "
                     "configuration, so changing them is a restart",
                     os->ns.base.name, what, os->ns.rec_count);
    }
    if (os->header_file)
        (void)load_headers(os);
}

static void settle_batch(otlp_sink *os, const void *body, size_t body_len)
{
    otlp_result res;

    if (!otlp_response_read(body, body_len, &res)) {
        log_msg(os->ns.unverified_said ? LOG_DEBUG : LOG_WARN,
                "sink %s: could not read the export response for %u record(s) (%zu byte(s)); "
                "counting them as delivered",
                os->ns.base.name, os->ns.rec_count, body_len);
        os->ns.unverified_said = true;
        metric_add(os->ns.base.m.unverified, os->ns.rec_count);
        sink_count_sent(&os->ns.base, os->ns.rec_count);
        return;
    }
    os->ns.unverified_said = false;
    os->unread_said        = false;

    uint64_t rejected = res.rejected;
    if (rejected > os->ns.rec_count) {
        log_warn("sink %s: the receiver refused %" PRIu64 " record(s) out of %u sent",
                 os->ns.base.name, rejected, os->ns.rec_count);
        rejected = os->ns.rec_count;
    }

    sink_count_sent(&os->ns.base, os->ns.rec_count - (uint32_t)rejected);
    if (rejected) {
        sink_dropped(&os->ns.base, SINK_DROP_REJECTED, rejected);
        metric_add(os->m_rejected, (uint32_t)rejected);
        log_warn("sink %s: the receiver accepted the request and refused %" PRIu64
                 " of %u record(s)%s%s",
                 os->ns.base.name, rejected, os->ns.rec_count, res.message[0] ? ": " : "",
                 res.message);
    } else if (res.message[0]) {
        log_debug("sink %s: the receiver accepted %u record(s) with a note: %s", os->ns.base.name,
                  os->ns.rec_count, res.message);
    }
}

static void settle_unread(otlp_sink *os, const char *how)
{
    metric_add(os->ns.base.m.unverified, os->ns.rec_count);
    log_msg(os->unread_said ? LOG_DEBUG : LOG_WARN,
            "sink %s: the receiver took %u record(s) %s; any it refused are counted as "
            "delivered",
            os->ns.base.name, os->ns.rec_count, how);
    os->unread_said = true;
    sink_count_sent(&os->ns.base, os->ns.rec_count);
}

static void batch_delivered(otlp_sink *os, uint64_t now_ms)
{
    if (os->ns.rec_count == 1 && os->keep < record_message_len(os->ns.recs[0])) {
        const record *r = os->ns.recs[0];
        char who[SOURCE_DESCRIBE_MAX];
        metric_inc(os->m_cut);
        log_warn("sink %s: a record from %s went with %zu of its %zu bytes of body, cut to fit "
                 "the %u bytes a request may weigh",
                 os->ns.base.name, source_describe(r->src, who, sizeof who),
                 os->keep, record_message_len(r), OTLP_MAX_REQUEST);
    }
    cuts_settled(os);
    sink_ceiling_taken(&os->ceiling, os->ns.base.name, now_ms);
    metric_inc(os->m_exports);
    metric_add(os->m_bytes, sink_wire_out(&os->wire, os->codec)->len);
    netsink_recovered(&os->ns, os->ns.rec_count);

    sink_wire_trim(&os->wire, os->codec);
    batch_release(os);

    netsink_idle(&os->ns);
    os->ns.auth_complained = false;
    (void)now_ms;
}

static bool batch_halved(otlp_sink *os, const char *why)
{
    if (os->ns.rec_count < 2)
        return false;
    if (!os->back && !(os->back = calloc(os->ns.batch_entries, sizeof(*os->back))))
        return false;

    uint32_t waiting = os->back_count - os->back_at;
    uint32_t n       = os->ns.rec_count;
    if (waiting + n > os->ns.batch_entries)
        return false;
    memmove(os->back + n, os->back + os->back_at, waiting * sizeof(*os->back));
    memcpy(os->back, os->ns.recs, n * sizeof(*os->back));
    os->back_at    = 0;
    os->back_count = n + waiting;

    uint64_t was = os->est_bytes;
    sink_ceiling_refused(&os->ceiling, was, now_mono_ms());
    if (why) {
        metric_inc(os->ns.base.m.split);
        log_warn("sink %s: a request of %u record(s), about %llu bytes, was refused as too large "
                 "(%s); they go again in requests of about %llu bytes at most",
                 os->ns.base.name, n, (unsigned long long)was, why,
                 (unsigned long long)os->ceiling.bytes);
    }

    os->ns.rec_count = 0;
    os->ns.rec_bytes = 0;
    os->est_bytes    = 0;
    os->group_count  = 0;
    os->groups_full  = false;
    os->est_full     = false;
    buf_reset(&os->wire.body);
    buf_reset(&os->wire.packed);
    netsink_idle(&os->ns);
    netsink_arm(&os->ns, 1);
    return true;
}

static void record_too_large(otlp_sink *os, const char *why)
{
    char who[SOURCE_DESCRIBE_MAX];
    sink_refused(&os->ns.base, loop_now_ms(os->ns.loop), os->ns.rec_count,
                 "sink %s: a record from %s was refused as too large on its own (%s); it is "
                 "dropped",
                 os->ns.base.name, source_describe(os->ns.recs[0]->src, who, sizeof who), why);
    sink_dropped(&os->ns.base, SINK_DROP_TOO_LARGE, os->ns.rec_count);
    cuts_settled(os);
    batch_release(os);
    netsink_idle(&os->ns);
    netsink_arm(&os->ns, 1);
}

static void request_too_large(otlp_sink *os, const char *why)
{
    if (os->ns.rec_count < 2) {
        record_too_large(os, why);
        return;
    }
    if (batch_halved(os, why))
        return;
    log_error("sink %s: a request of %u record(s) was refused as too large (%s), and could "
              "not be set aside to go again in halves; dropping them",
              os->ns.base.name, os->ns.rec_count, why);
    sink_failed(&os->ns.base, SINK_ERR_LOCAL);
    sink_dropped(&os->ns.base, SINK_DROP_UNENCODABLE, os->ns.rec_count);
    batch_release(os);
    netsink_idle(&os->ns);
    netsink_arm(&os->ns, 1);
}

static void batch_refused(otlp_sink *os, const char *why)
{
    sink_refused(&os->ns.base, loop_now_ms(os->ns.loop), os->ns.rec_count,
                 "sink %s: the receiver refused %u record(s): %s", os->ns.base.name,
                 os->ns.rec_count, why);
    sink_dropped(&os->ns.base, SINK_DROP_REJECTED, os->ns.rec_count);
    cuts_settled(os);
    batch_release(os);
    netsink_idle(&os->ns);
}

static void otlp_http_done(void *ud, const http_response *r)
{
    otlp_sink *os  = ud;
    uint64_t   now = now_mono_ms();
    sink_attempt_done(&os->ns.base, now);

    otlp_result said;
    if (!otlp_response_read(r->body, r->body_len, &said) &&
        netsink_web_page(&os->ns, now, r, os->ns.rec_count))
        return;

    bool          unread = !r->ok && r->unread;
    http_response heard;
    char          heard_text[192];
    r = http_response_heard(r, &heard, heard_text, sizeof(heard_text));

    if (r->ok && r->status >= 200 && r->status < 300) {
        log_debug("sink %s: the receiver took %u record(s) after %llums", os->ns.base.name,
                  os->ns.rec_count, (unsigned long long)(now - os->ns.sent_at));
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

    sink_failed(&os->ns.base,
                r->ok ? sink_error_of_status(r->status) : sink_error_of_net(r->failure));

    char        reason[384];
    const char *why = http_response_reason(r, reason, sizeof(reason));

    if (r->ok && (r->status == 401 || r->status == 403)) {
        credentials_refused(os, why);
        netsink_retry(&os->ns, now, r->retry_after_ms, why, os->ns.rec_count);
        return;
    }

    bool redirect = r->ok && r->status >= 300 && r->status < 400;
    if (r->ok && !redirect && !otlp_http_retryable(r->status)) {
        if (r->status == 413 || netsink_mentions(r, "request body too large", false)) {
            request_too_large(os, why);
            return;
        }
        char what[512];
        int  n = (int)(r->body_len > 300 ? 300 : r->body_len);
        snprintf(what, sizeof(what), "HTTP %d: %.*s", r->status, n, r->body ? r->body : "");
        batch_refused(os, what);
        return;
    }

    netsink_retry(&os->ns, now, r->retry_after_ms, why, os->ns.rec_count);
}

static void otlp_grpc_done(void *ud, const grpc_response *r)
{
    otlp_sink *os  = ud;
    uint64_t   now = now_mono_ms();
    sink_attempt_done(&os->ns.base, now);

    if (r->ok && r->code == GRPC_OK) {
        log_debug("sink %s: the receiver took %u record(s) after %llums", os->ns.base.name,
                  os->ns.rec_count, (unsigned long long)(now - os->ns.sent_at));
        if (r->unread) {
            char how[128];
            snprintf(how, sizeof(how), "over gRPC with an answer not read in full (%s)",
                     r->unread);
            settle_unread(os, how);
        } else {
            settle_batch(os, r->body, r->body_len);
        }
        batch_delivered(os, now);
        return;
    }

    sink_failed(&os->ns.base, r->ok ? sink_error_of_grpc(r->code) : sink_error_of_net(r->failure));

    char        reason[384];
    const char *why = grpc_response_reason(r, reason, sizeof(reason));

    if (r->ok && grpc_code_is_auth(r->code)) {
        credentials_refused(os, why);
        netsink_retry(&os->ns, now, netsink_named_pause(r), why, os->ns.rec_count);
        return;
    }

    if (grpc_response_too_large(r)) {
        request_too_large(os, why);
        return;
    }
    if (r->ok && !otlp_grpc_retryable(r->code, r->retry_named)) {
        batch_refused(os, why);
        return;
    }

    netsink_retry(&os->ns, now, netsink_named_pause(r), why, os->ns.rec_count);
}

static bool otlp_tick(sink *s, uint64_t now_ms)
{
    otlp_sink *os = (otlp_sink *)s;

    if (netsink_busy(&os->ns, now_ms))
        return false;
    if (os->ns.state == NETSINK_BACKOFF) {
        send_batch(os);
        return false;
    }

    record_line_cache cache;
    cache.layout = nullptr;
    while (os->ns.rec_count < os->ns.batch_entries && os->ns.rec_bytes < os->ns.batch_bytes) {
        bool    waited = os->back_at < os->back_count;
        record *r      = waited ? os->back[os->back_at] : rqueue_peek(&s->q);
        if (!r)
            break;

        bool     repair;
        uint64_t est = record_estimate(r, &repair, &cache);
        if (os->ns.rec_count && os->est_bytes + est > os->ceiling.bytes) {
            os->est_full = true;
            break;
        }

        int gi = group_index_for(os, r);
        if (gi == GROUP_BATCH_FULL)
            break;

        if (os->ns.rec_count == 0) {
            os->ns.first_added_ms = now_ms;
            os->keep = SIZE_MAX;
            if (est > OTLP_MAX_REQUEST)
                est = OTLP_MAX_REQUEST;
        }
        os->ns.rec_bytes += netsink_batch_cost(r);
        os->est_bytes    += est;
        if (waited) {
            if (++os->back_at == os->back_count)
                os->back_at = os->back_count = 0;
            batch_append(os, r, gi, repair, est);
        } else {
            batch_append(os, rqueue_pop(&s->q), gi, repair, est);
        }
    }

    if (os->ns.rec_count == 0) {
        if (netsink_rested(&os->ns, now_ms, os->wire.body.cap || os->wire.packed.cap))
            netsink_returned(&os->ns,
                             sink_wire_free(&os->wire) + gzip_rest(os->gz) + lz4_rest(os->lz));
        return false;
    }
    if (!netsink_due(&os->ns, now_ms,
                     os->est_bytes >= os->ceiling.bytes || os->est_full || os->groups_full,
                     UINT64_MAX))
        return false;

    bool encoded = encode_batch(os, &cache);
    if (encoded && os->wire.raw_len > OTLP_MAX_REQUEST) {
        // Group headers can repeat large resource attributes. Split locally
        // before sending a batch whose estimate omitted that overhead.
        if (batch_halved(os, nullptr))
            return false;
        encoded = false;
    }
    if (!encoded) {
        log_error("sink %s: could not encode %u record(s); dropping them", s->name,
                  os->ns.rec_count);
        sink_failed(s, SINK_ERR_LOCAL);
        sink_dropped(s, SINK_DROP_UNENCODABLE, os->ns.rec_count);
        batch_release(os);
        return false;
    }

    netsink_begin(&os->ns, now_ms);
    send_batch(os);
    return false;
}

static void otlp_put_down(sink *s)
{
    otlp_sink *os = (otlp_sink *)s;
    netsink_put_down(s);
    if (os->back_count > os->back_at)
        sink_put_down(s, os->back + os->back_at, os->back_count - os->back_at, "set aside");
    os->back_at = os->back_count = 0;
}

static void otlp_free(otlp_sink *os)
{
    free(os->back);
    netsink_free(&os->ns);
    free(os->next);
    free(os->repair);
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
    sink_wire_free(&os->wire);
    free(os);
}

static void otlp_destroy(sink *s)
{
    otlp_free((otlp_sink *)s);
}

static bool otlp_quiet(const sink *s)
{
    const otlp_sink *os = (const otlp_sink *)s;
    return os->ns.rec_count == 0 && os->back_at == os->back_count;
}

static unsigned otlp_waits(const sink *s)
{
    const otlp_sink *os = (const otlp_sink *)s;
    if (otlp_quiet(s))
        return SINK_WAIT_NOTHING;
    if (os->ns.rec_count > 0 && os->ns.attempt > 0)
        return sink_wait_failed(s);
    return os->ns.state == NETSINK_INFLIGHT ? SINK_WAIT_REQUEST : SINK_WAIT_BATCH;
}

static bool otlp_oldest(const sink *s, uint32_t *read_ms)
{
    const otlp_sink *os  = (const otlp_sink *)s;
    bool             any = false;
    if (os->back_at < os->back_count) {
        *read_ms = os->back[os->back_at]->read_ms;
        any      = true;
    }
    if (os->ns.rec_count > 0 && (!any || (int32_t)(os->ns.recs[0]->read_ms - *read_ms) < 0)) {
        *read_ms = os->ns.recs[0]->read_ms;
        any      = true;
    }
    return any;
}

static bool otlp_check(const sink *s, char *why, size_t why_len)
{
    const otlp_sink *os = (const otlp_sink *)s;
#define FAIL(...)                                                                              \
    do {                                                                                       \
        snprintf(why, why_len, __VA_ARGS__);                                                   \
        return false;                                                                          \
    } while (0)
    uint32_t waiting = os->back_count - os->back_at;
    if (os->ns.rec_count > os->ns.batch_entries || os->back_at > os->back_count ||
        os->back_count > os->ns.batch_entries || waiting + os->ns.rec_count > os->ns.batch_entries)
        FAIL("%u record(s) in hand and [%u, %u) set aside, in a batch of %u", os->ns.rec_count,
             os->back_at, os->back_count, os->ns.batch_entries);
    if (os->group_count > OTLP_MAX_GROUPS)
        FAIL("%u groups", os->group_count);

    uint64_t est = 0, footprint = 0;
    uint32_t threaded = 0;
    for (uint32_t gi = 0; gi < os->group_count; gi++) {
        const otlp_group *g    = &os->groups[gi];
        int               last = -1;
        for (int i = g->head; i >= 0; i = os->next[i]) {
            if ((uint32_t)i >= os->ns.rec_count || i <= last)
                FAIL("group %u threads record %d after %d of %u", gi, i, last, os->ns.rec_count);
            if (os->ns.recs[i]->src != g->src)
                FAIL("group %u threads record %d, of another file", gi, i);
            last = i;
            threaded++;
        }
        if (last != g->tail)
            FAIL("group %u ends at %d, its tail says %d", gi, last, g->tail);
        est += g->est;
    }
    for (uint32_t i = 0; i < os->ns.rec_count; i++)
        footprint += netsink_batch_cost(os->ns.recs[i]);
    if (threaded != os->ns.rec_count)
        FAIL("%u record(s) threaded of %u", threaded, os->ns.rec_count);
    if (est != os->est_bytes)
        FAIL("est_bytes %llu, the groups' %llu", (unsigned long long)os->est_bytes,
             (unsigned long long)est);
    if (footprint != os->ns.rec_bytes)
        FAIL("rec_bytes %llu, the records' %llu", (unsigned long long)os->ns.rec_bytes,
             (unsigned long long)footprint);
    if (os->ceiling.bytes > OTLP_MAX_REQUEST)
        FAIL("request ceiling %llu", (unsigned long long)os->ceiling.bytes);
    if (os->ns.rec_count > 1 && os->est_bytes > os->ceiling.bytes)
        FAIL("%u record(s) at %llu bytes past the ceiling of %llu", os->ns.rec_count,
             (unsigned long long)os->est_bytes, (unsigned long long)os->ceiling.bytes);
    if (os->fit < 64 || os->fit > 1024)
        FAIL("fit %u", os->fit);
#undef FAIL
    return true;
}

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
    .flush    = netsink_flush,
    .hurry    = netsink_hurry,
    .retrying = netsink_retrying,
    .waits    = otlp_waits,
    .oldest   = otlp_oldest,
    .check    = otlp_check,
};

#define OTLP_GRPC_METHOD "/opentelemetry.proto.collector.logs.v1.LogsService/Export"

static bool dup_pairs(char **names, char **values, uint32_t *count, const sink_kv *src,
                      uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        names[i]  = strdup(src[i].name);
        values[i] = strdup(src[i].value);
        (*count)++;
        if (!names[i] || !values[i])
            return false;
    }
    return true;
}

static const netsink_kind OTLP_KIND = {
    .request        = "export",
    .items          = "record(s)",
    .taken          = "delivered",
    .h2             = "gRPC",
    .backoff_max_ms = 30000,
    .jitter         = true,
};

sink *sink_otlp_new(const sink_config *sc, evloop *l, const char *node)
{
    netsink_url u;
    if (!netsink_parse_url(&u, sc->name, sc->url, "; expected http://host:port/path", nullptr))
        return nullptr;

    otlp_sink *os = calloc(1, sizeof(*os));
    if (!os)
        return nullptr;
    netsink_init(&os->ns, &OTLP_KIND, l, sc);

    os->use_grpc = sc->grpc;
    sink_ceiling_init(&os->ceiling, OTLP_MAX_REQUEST);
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
    str_copy(os->node, sizeof(os->node), node ? node : "");

    if (os->use_grpc)
        str_copy(os->path, sizeof(os->path), OTLP_GRPC_METHOD);
    else if (strcmp(u.path, "/") == 0)
        str_copy(os->path, sizeof(os->path), "/v1/logs");
    else
        str_copy(os->path, sizeof(os->path), u.path);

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

    os->ns.recs = calloc(sc->batch_entries, sizeof(*os->ns.recs));
    os->next    = calloc(sc->batch_entries, sizeof(*os->next));
    os->repair  = calloc(sc->batch_entries, sizeof(*os->repair));
    os->fcut    = calloc(sc->batch_entries, sizeof(*os->fcut));
    if (!os->ns.recs || !os->next || !os->repair || !os->fcut)
        goto fail;

    if (otlp_put_scope(&os->scope, "logagent", LOGAGENT_VERSION) != 0)
        goto fail;

    if (!netsink_open(&os->ns, sc, &u, OTLP_MAX_RESPONSE, nullptr, os->use_grpc))
        goto fail;
    if (os->use_grpc && os->codec == SINK_COMPRESS_GZIP)
        grpc_set_encoding(os->ns.grpc, "gzip");

    if (!sink_init(&os->ns.base, sc->name, &OTLP_VTABLE, sc->queue_records, sc->queue_bytes))
        goto fail;

    (void)load_headers(os);
    refresh_grpc_metadata(os);

    os->m_exports = metrics_series(
        metrics_define("logagent_otlp_exports_total", METRIC_COUNTER,
                       "Export requests the receiver accepted.", "sink"),
        os->ns.base.name);
    os->m_cut = metrics_series(
        metrics_define("logagent_otlp_records_cut_total", METRIC_COUNTER,
                       "Records sent with part of their body left out, to fit the 3 MiB the "
                       "sink allows a request.",
                       "sink"),
        os->ns.base.name);
    os->ns.m_retries = metrics_series(
        metrics_define("logagent_otlp_retries_total", METRIC_COUNTER,
                       "Export attempts that will be tried again.", "sink"),
        os->ns.base.name);
    os->m_bytes = metrics_series(
        metrics_define("logagent_otlp_sent_bytes_total", METRIC_COUNTER,
                       "Request bytes the receiver accepted.", "sink"),
        os->ns.base.name);
    os->m_rejected = metrics_series(
        metrics_define("logagent_otlp_records_rejected_total", METRIC_COUNTER,
                       "Records the receiver accepted a request for and then refused.", "sink"),
        os->ns.base.name);

    log_info("sink %s: exporting to %s over OTLP/%s%s%s", sc->name, sc->url,
             os->use_grpc ? "gRPC" : "HTTP",
             os->codec == SINK_COMPRESS_GZIP  ? ", gzipped"
             : os->codec == SINK_COMPRESS_LZ4 ? ", lz4"
                                              : "",
             u.tls ? "" : " (plain HTTP)");
    return &os->ns.base;

fail:
    otlp_free(os);
    return nullptr;
}
