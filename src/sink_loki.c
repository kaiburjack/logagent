#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "http.h"
#include "log.h"
#include "proto.h"
#include "sink.h"
#include "snappy.h"
#include "util.h"

static constexpr unsigned LOKI_STREAM_BITS = 6;
static constexpr int LOKI_MAX_STREAMS       = 1 << LOKI_STREAM_BITS;
static constexpr unsigned LOKI_NEXT_BITS   = 18;
static constexpr unsigned LOKI_BATCH_MAX   = 1u << (LOKI_NEXT_BITS - 1);
static constexpr int LOKI_LABELS_MAX        = 512;

static constexpr unsigned LOKI_ENTRY_OVERHEAD = 1336;

static constexpr unsigned LOKI_PAIR_FRAMING = 8;

static constexpr uint64_t LOKI_PUSH_MIN = 4096;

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

static constexpr size_t   LOKI_TENANT_MAX  = 150;
static constexpr uint32_t LOKI_MAX_TENANTS = 32;

typedef struct {
    char     labels[LOKI_LABELS_MAX];
    size_t   labels_len;
    int      head, tail;
    uint64_t est;
    uint8_t  tenant;
} loki_stream;

// Configuration allows 100,000 records. A signed link also holds the -1
// terminator, leaving six bits for the stream and a full byte for cuts.
typedef struct {
    uint32_t est;
    int32_t  next   : LOKI_NEXT_BITS;
    uint32_t stream : LOKI_STREAM_BITS;
    uint32_t cut    : 8;
} loki_item;

static_assert(sizeof(loki_item) == 8);
static_assert(sizeof(record *) <= sizeof(loki_item), "tenant scratch must also fit pointers");

typedef struct {
    netsink ns;

    char  path[512];
    char *tenant;
    bool     tenant_ns;
    char    *tenant_field;
    size_t   tenant_field_len;
    char   (*tenants)[LOKI_TENANT_MAX + 1];
    uint32_t tenant_count;
    char     push_tenant[LOKI_TENANT_MAX + 1];
    uint32_t due_count;
    uint64_t due_ms;
    bool     tenant_warned;
    void    *part_scratch;
    uint8_t *part_mark;
    char  node[256];
    char   fixed[SINK_STATIC_LABELS_TEXT + 1];
    size_t fixed_len;

    uint32_t label_mask;
    uint16_t label_lengths;
    char    *label_fields[SINK_MAX_LABEL_FIELDS];
    size_t   label_field_lens[SINK_MAX_LABEL_FIELDS];
    uint32_t label_field_count;
    bool     lift_nulls;
    bool     unlabellable_warned;
    bool     oversized_warned;
    bool     structured_metadata;
    sink_ceiling ceiling;
    uint64_t     max_push_said;

    loki_item   *items;
    uint64_t     push_cuts;
    uint32_t     enc_cuts;
    uint32_t     send_count;
    uint64_t     est_bytes;
    uint64_t     label_bytes;
    loki_stream  streams[LOKI_MAX_STREAMS];
    uint32_t     stream_count;
    bool         streams_full;
    bool         est_full;

    const source *memo_src;
    log_stream    memo_stream;
    bool          memo_fieldless;
    uint8_t       memo_value_len;
    char          memo_value[16];

    buf           id_memo;
    buf sev_memo[LOG_SEV_FATAL + 1];
    sink_memo     id;
    uint32_t      memo_serial;
    int           memo_idx;
    uint32_t      labels_cut;

    snappy_stream  sn;
    buf            packed;
    size_t         raw_len;
    uint64_t       push_est;
    uint32_t       fit;
    buf_recent     pushed;
    buf_recent     raw_recent;
    size_t         piece_most;
    buf_recent     piece_recent;

    metric *m_batches;
    metric *m_bytes;
    metric *m_ceiling;
    metric *m_configured;
    bool ceiling_shown;
} loki_sink;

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

typedef struct {
    uint32_t    bit;
    const char *name;
    size_t      name_len;
    const char *value;
} loki_fact;

typedef struct {
    loki_fact f[9];
} loki_facts;

static loki_facts facts_of(const loki_sink *ls, const record *r)
{
    const source *src = r->src;
    return (loki_facts){ {
        { SINK_LABEL_NAMESPACE, "namespace", sizeof("namespace") - 1, src->pod.namespace_ },
        { SINK_LABEL_POD, "pod", sizeof("pod") - 1, src->pod.pod },
        { SINK_LABEL_CONTAINER, "container", sizeof("container") - 1, src->pod.container },
        { SINK_LABEL_POD_UID, "pod_uid", sizeof("pod_uid") - 1, src->pod.pod_uid },
        { SINK_LABEL_APP, WORKLOAD_KEYS[WL_APP], WORKLOAD_KEY_LENS[WL_APP],
          src->workload[WL_APP] },
        { SINK_LABEL_INSTANCE, WORKLOAD_KEYS[WL_INSTANCE], WORKLOAD_KEY_LENS[WL_INSTANCE],
          src->workload[WL_INSTANCE] },
        { SINK_LABEL_COMPONENT, WORKLOAD_KEYS[WL_COMPONENT], WORKLOAD_KEY_LENS[WL_COMPONENT],
          src->workload[WL_COMPONENT] },
        { SINK_LABEL_NODE, "node", sizeof("node") - 1, ls->node },
        { SINK_LABEL_STREAM, "stream", sizeof("stream") - 1, log_stream_name(r->stream) },
    } };
}

static bool is_label_field(const loki_sink *ls, const log_field *lf, uint32_t f)
{
    return lf->key_len == ls->label_field_lens[f] &&
           mem_eq(lf->key, ls->label_fields[f], lf->key_len) &&
           !(ls->lift_nulls && log_field_is_null(lf->val, lf->val_len));
}

static bool find_label_field(const loki_sink *ls, const record *r, uint32_t f, log_field *lf)
{
    record_field_iter it;
    record_fields_begin(r, &it);
    while (r->shared_keys ? record_shared_next(&it, lf) : record_field_next(&it, lf))
        if (is_label_field(ls, lf, f))
            return true;
    return false;
}

static bool build_labels(const loki_sink *ls, const record *r, char *out, size_t cap, size_t *len,
                         bool *none, log_field *promoted, uint32_t *cut)
{
    *none        = false;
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

    const loki_facts facts = facts_of(ls, r);
    for (size_t i = 0; i < _Countof(facts.f); i++) {
        if (!(ls->label_mask & facts.f[i].bit))
            continue;
        if ((v = append_label(out, cap, at, &first, facts.f[i].name, facts.f[i].value)) < 0)
            return false;
        at = (size_t)v;
    }

    for (uint32_t f = 0; f < ls->label_field_count; f++) {
        const char *pods =
            source_field(r->src, ls->label_fields[f], ls->label_field_lens[f]);
        if (pods) {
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
        log_field lf = *promoted;
        if ((ls->label_field_count == 1 && lf.key) || find_label_field(ls, r, f, &lf)) {
            char   value[128];
            size_t n = lf.val_len < sizeof(value) - 1 ? lf.val_len : sizeof(value) - 1;
            n        = utf8_cut(lf.val, lf.val_len, n);
            *cut += n < lf.val_len;
            memcpy(value, lf.val, n);
            value[n] = '\0';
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
            at        = (size_t)v;
            *promoted = lf;
        }
    }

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

static constexpr int STREAM_BATCH_FULL   = -1;
static constexpr int STREAM_UNLABELLABLE = -2;
static constexpr int STREAM_NO_LABELS    = -3;

static bool label_fields_match(const loki_sink *ls, const record *r, log_field *promoted)
{
    if (!ls->memo_fieldless && !ls->memo_value_len)
        return false;
    if (!(record_key_lengths(r) & ls->label_lengths))
        return ls->memo_fieldless;
    log_field lf;
    if (ls->memo_value_len) {
        if (!find_label_field(ls, r, 0, &lf))
            return false;
        *promoted = lf;
        return lf.val_len == ls->memo_value_len && mem_eq(lf.val, ls->memo_value, lf.val_len);
    }
    record_field_iter it;
    for (record_fields_begin(r, &it); record_field_next(&it, &lf);)
        for (uint32_t f = 0; f < ls->label_field_count; f++)
            if (is_label_field(ls, &lf, f) && !source_field(r->src, lf.key, lf.key_len))
                return false;
    return true;
}

static int remember_stream(loki_sink *ls, const record *r, int idx, const log_field *promoted,
                           uint32_t cut)
{
    ls->memo_src       = r->src;
    ls->memo_stream    = r->stream;
    ls->memo_serial    = r->src->serial;
    ls->memo_idx       = idx;
    ls->labels_cut     = cut;
    ls->memo_fieldless = !promoted->key;
    ls->memo_value_len = 0;
    if (ls->label_field_count == 1 && promoted->val_len &&
        promoted->val_len <= sizeof(ls->memo_value)) {
        ls->memo_value_len = (uint8_t)promoted->val_len;
        mem_copy(ls->memo_value, promoted->val, promoted->val_len);
    }
    return idx;
}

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
                 ls->ns.base.name, own, source_describe(r->src, who, sizeof who), LOKI_TENANT_MAX,
                 ls->tenant);
    }
    return ls->tenant;
}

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
    log_field promoted = { 0 };
    if (ls->memo_src == r->src && ls->memo_stream == r->stream &&
        ls->memo_serial == r->src->serial && ls->memo_idx >= 0 &&
        (uint32_t)ls->memo_idx < ls->stream_count &&
        (ls->label_field_count == 0 || label_fields_match(ls, r, &promoted)))
        return ls->memo_idx;

    char      labels[LOKI_LABELS_MAX];
    size_t    len;
    bool      none;
    uint32_t  cut;
    if (!build_labels(ls, r, labels, sizeof(labels), &len, &none, &promoted, &cut))
        return none ? STREAM_NO_LABELS : STREAM_UNLABELLABLE;

    int tenant = ls->tenants ? tenant_index_for(ls, r) : 0;
    if (tenant < 0) {
        ls->streams_full = true;
        return STREAM_BATCH_FULL;
    }

    for (uint32_t i = 0; i < ls->stream_count; i++) {
        if (ls->streams[i].labels_len == len && ls->streams[i].tenant == tenant &&
            memcmp(ls->streams[i].labels, labels, len) == 0)
            return remember_stream(ls, r, (int)i, &promoted, cut);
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
    ls->est_bytes += len + 8;
    ls->label_bytes += len + 8;

    return remember_stream(ls, r, (int)ls->stream_count++, &promoted, cut);
}

static void link_record(loki_sink *ls, loki_stream *st, uint32_t i)
{
    ls->items[i].next = -1;
    if (st->tail < 0)
        st->head = (int)i;
    else
        ls->items[st->tail].next = (int)(i & (LOKI_BATCH_MAX - 1u));
    st->tail = (int)i;
}

static void batch_append(loki_sink *ls, record *r, int si, uint32_t est, uint32_t cut)
{
    uint32_t     i  = ls->ns.rec_count++;
    loki_stream *st = &ls->streams[si];

    ls->ns.recs[i] = r;
    ls->items[i] = (loki_item){
        .est = est, .stream = (unsigned)si & (LOKI_MAX_STREAMS - 1u),
        .cut = cut < UINT8_MAX ? (uint8_t)cut : UINT8_MAX,
    };
    link_record(ls, st, i);
    st->est += est;

    ls->ns.rec_bytes += record_footprint(r);
    ls->est_bytes    += est;
}

static void batch_release(loki_sink *ls)
{
    for (uint32_t i = 0; i < ls->ns.rec_count; i++)
        record_release(ls->ns.recs[i]);

    ls->ns.rec_count = 0;
    ls->send_count   = 0;
    ls->ns.rec_bytes = 0;
    ls->est_bytes    = 0;
    ls->label_bytes  = 0;
    ls->stream_count = 0;
    ls->tenant_count = 0;
    ls->due_count    = 0;
    ls->streams_full = false;
    ls->est_full     = false;
    ls->memo_src     = nullptr;
    ls->memo_idx     = -1;
    ls->id.src       = nullptr;
    buf_reset(&ls->packed);
}

static void batch_settle(loki_sink *ls)
{
    uint32_t n = ls->send_count;
    metric_add(ls->ns.base.m.fields_cut, ls->push_cuts);
    if (n == ls->ns.rec_count) {
        batch_release(ls);
        return;
    }

    for (uint32_t i = 0; i < n; i++)
        record_release(ls->ns.recs[i]);

    uint32_t rest = ls->ns.rec_count - n;
    bool used[LOKI_MAX_STREAMS] = { false };
    for (uint32_t i = 0; i < rest; i++)
        used[ls->items[n + i].stream] = true;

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
        ls->due_count = ls->due_count > n ? ls->due_count - n : 0;
        if (!ls->due_count && rest)
            ls->ns.first_added_ms = ls->due_ms;
    }

    ls->ns.rec_count = 0;
    ls->ns.rec_bytes = 0;
    ls->est_bytes    = ls->label_bytes;
    // Rebuilding the links also slides the unsent records down by n.
    for (uint32_t i = 0; i < rest; i++) {
        loki_item item = ls->items[n + i];
        batch_append(ls, ls->ns.recs[n + i], map[item.stream], item.est, item.cut);
    }

    ls->send_count = 0;
    ls->est_full   = false;
    ls->memo_src   = nullptr;
    ls->memo_idx   = -1;
    ls->id.src     = nullptr;
    buf_reset(&ls->packed);
}

static uint64_t entry_estimate(const loki_sink *ls, const record *r)
{
    uint64_t est = (uint64_t)record_message_len(r) + LOKI_ENTRY_OVERHEAD;
    if (ls->structured_metadata) {
        est += record_field_data_bytes(r) + (uint64_t)r->field_count * LOKI_PAIR_FRAMING;
        est += r->src->fields_len + (uint64_t)r->src->field_count * LOKI_PAIR_FRAMING;
    }
    return est;
}

static uint32_t fitting_prefix(const loki_sink *ls)
{
    if (ls->est_bytes <= ls->ceiling.bytes)
        return ls->ns.rec_count;
    uint64_t budget =
        ls->ceiling.bytes > ls->label_bytes ? ls->ceiling.bytes - ls->label_bytes : 0;
    uint64_t sum = 0;
    uint32_t n   = 0;
    while (n < ls->ns.rec_count && sum + ls->items[n].est <= budget) {
        sum += ls->items[n].est;
        n++;
    }
    if (n == 0 && ls->ns.rec_count)
        n = 1;
    return n;
}

static void drop_head(loki_sink *ls, const char *why)
{
    if (!ls->oversized_warned) {
        ls->oversized_warned = true;
        char who[SOURCE_DESCRIBE_MAX];
        log_warn("sink %s: dropping record(s) from %s that no push can carry; %s", ls->ns.base.name,
                 source_describe(ls->ns.recs[0]->src, who, sizeof who), why);
    }
    sink_dropped(&ls->ns.base, SINK_DROP_TOO_LARGE, 1);
    batch_settle(ls);
}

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

static bool key_is_label(const char *k, size_t len)
{
    if (len == 0 || LABEL_BYTE[(unsigned char)k[0]] != 1)
        return false;
    if (len - 1 >= sizeof(uint64_t)) {
        size_t i = 1;
        for (; i + sizeof(uint64_t) <= len; i += sizeof(uint64_t)) {
            uint64_t v;
            memcpy(&v, k + i, sizeof(v));
            if (!swar_all_label_bytes(v, true))
                return false;
        }
        if (i < len) {
            uint64_t v;
            memcpy(&v, k + (len - sizeof(v)), sizeof(v));
            if (!swar_all_label_bytes(v, true))
                return false;
        }
        return true;
    }
    for (size_t i = 1; i < len; i++)
        if (LABEL_BYTE[(unsigned char)k[i]] == 0)
            return false;
    return true;
}

[[gnu::noinline]] static bool put_large_metadata(buf *b, const char *key, size_t key_len,
                                               const char *val, size_t val_len)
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

static constexpr size_t SHORT_PAIR_MAX = 123;
static_assert(RECORD_SHORT_PAIR_MAX <= SHORT_PAIR_MAX);

static inline void short_headers(char *p, size_t key_len, size_t val_len)
{
    p[0] = (char)((PB_ENTRY_METADATA << 3) | PB_WIRE_LEN);
    p[1] = (char)(4 + key_len + val_len);
    p[2] = (char)((PB_LABELPAIR_NAME << 3) | PB_WIRE_LEN);
    p[3] = (char)key_len;
    p[4 + key_len] = (char)((PB_LABELPAIR_VALUE << 3) | PB_WIRE_LEN);
    p[5 + key_len] = (char)val_len;
}

static inline char *write_short_pair(char *p, const char *key, size_t key_len, const char *val,
                                     size_t val_len)
{
    short_headers(p, key_len, val_len);
    mem_copy(p + 4, key, key_len);
    mem_copy(p + 6 + key_len, val, val_len);
    return p + 6 + key_len + val_len;
}

static bool put_metadata_raw_to(buf *b, const char *key, size_t key_len, const char *val,
                                size_t val_len)
{
    if (key_len > SHORT_PAIR_MAX || val_len > SHORT_PAIR_MAX - key_len)
        return put_large_metadata(b, key, key_len, val, val_len);
    size_t need = 6 + key_len + val_len;
    if (buf_reserve(b, need) != 0)
        return false;
    write_short_pair(b->p + b->len, key, key_len, val, val_len);
    b->len += need;
    return true;
}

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

static bool identity_metadata(loki_sink *ls, buf *w, const record *r)
{
    if (!sink_memo_holds(&ls->id, r)) {
        ls->id.src      = nullptr;
        ls->id_memo.len = 0;
        const loki_facts facts = facts_of(ls, r);
        for (size_t i = 0; i < _Countof(facts.f); i++) {
            const loki_fact *f = &facts.f[i];
            if (ls->label_mask & f->bit)
                continue;
            if (!f->value || !*f->value)
                continue;
            if (!put_metadata_raw_to(&ls->id_memo, f->name, f->name_len, f->value,
                                     strlen(f->value)))
                return false;
        }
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
        sink_memo_set(&ls->id, r);
    }
    return buf_append(w, ls->id_memo.p, ls->id_memo.len) == 0;
}

typedef struct {
    uint16_t line, metadata, len;
} value_offsets;

typedef struct {
    unsigned      count;
    value_offsets values[32];
    char          data[2048];
} entry_template;

typedef struct {
    // Both caches are local to one push. A non-null layout selects the
    // packed entry template and identifies its immutable row of field tags.
    const char *layout;
    union {
        struct {
            const record_keys *tables[RECORD_ROWS];
            uint8_t            lengths[RECORD_ROWS];
            char               encoded[RECORD_ROWS][128];
        };
        entry_template packed;
    };
    const record_keys *last_table;
    uint8_t            last_row;
    size_t             last_len;
    char               last_fields[256];
    uint64_t           ts_ns;
    uint64_t           seconds;
    uint8_t            nanos_at, stamp_len;
    char               stamp[14];
} push_metadata;

// Both seconds and nanos fit in five varint bytes. The two inner tags,
// the outer tag and the one-byte length take another four bytes.
static void encode_timestamp(push_metadata *memo, uint64_t ns)
{
    // Adjacent records usually change only the nanoseconds. The length
    // byte still needs updating when their varint changes width.
    uint64_t seconds = ns / 1000000000u;
    if (!memo->stamp_len || memo->seconds != seconds) {
        char *at = memo->stamp;
        *at++ = (char)((PB_ENTRY_TIMESTAMP << 3) | PB_WIRE_LEN);
        at++;
        *at++ = (char)((PB_TIMESTAMP_SECONDS << 3) | PB_WIRE_VARINT);
        at += pb_varint_put(at, seconds);
        *at++ = (char)((PB_TIMESTAMP_NANOS << 3) | PB_WIRE_VARINT);
        memo->nanos_at = (uint8_t)(at - memo->stamp);
        memo->seconds = seconds;
    }
    char *p = memo->stamp + memo->nanos_at;
    p += pb_varint_put(p, ns % 1000000000u);
    memo->stamp_len = (uint8_t)(p - memo->stamp);
    memo->stamp[1] = (char)(memo->stamp_len - 2);
    memo->ts_ns = ns;
}

static char *write_short_fields(char *p, const record *r)
{
    if (r->field_width == FIELD_IN_MESSAGE_DELTA) {
        const char *fields = record_blob(r) + sizeof(uint32_t);
        const char *at = r->msg;
        for (unsigned i = 0; i < r->field_count; i++) {
            log_field item = record_delta_field(&at, fields + i * 2);
            p = write_short_pair(p, item.key, item.key_len, item.val, item.val_len);
        }
        return p;
    }
    if (r->field_width == FIELD_IN_MESSAGE_SHORT) {
        const char *fields = record_blob(r) + sizeof(uint32_t);
        for (unsigned i = 0; i < r->field_count; i++) {
            log_field item = record_short_field(r->msg, fields + i * sizeof(uint32_t));
            p = write_short_pair(p, item.key, item.key_len, item.val, item.val_len);
        }
        return p;
    }
    record_field_iter it;
    log_field         f;
    record_fields_begin(r, &it);
    if (r->shared_keys) {
        while (record_shared_next(&it, &f))
            p = write_short_pair(p, f.key, f.key_len, f.val, f.val_len);
    } else {
        while (record_field_next(&it, &f))
            p = write_short_pair(p, f.key, f.key_len, f.val, f.val_len);
    }
    return p;
}

static inline void write_both(char *restrict a, char *restrict b, const char *src, size_t n)
{
    if (n >= 16 && n <= 32) {
        memcpy(a, src, 16);
        memcpy(b, src, 16);
        memcpy(a + n - 16, src + n - 16, 16);
        memcpy(b + n - 16, src + n - 16, 16);
    } else {
        mem_copy(a, src, n);
        mem_copy(b, src, n);
    }
}

// The line and its structured metadata contain the same strings. Write
// both while the shared names and packed values are in registers.
[[gnu::always_inline]] static inline char *write_logfmt_fields(char *line, char *p, uint32_t quotes,
                                                             record_field_iter it,
                                                             entry_template *remember)
{
    char *start = line;
    log_field f;
    while (record_shared_next(&it, &f)) {
        short_headers(p, f.key_len, f.val_len);
        write_both(line, p + 4, f.key, f.key_len);
        line += f.key_len;
        *line++ = '=';
        size_t quoted = quotes & 1u;
        if (quoted) {
            line[0] = '"';
            line[1 + f.val_len] = '"';
        }
        line += quoted;
        if (remember && (uint8_t)it.p[-1] < RECORD_VALUE_REF) {
            remember->values[remember->count++] = (value_offsets){
                (uint16_t)(line - start), (uint16_t)(p + 6 + f.key_len - start), (uint16_t)f.val_len
            };
        }
        write_both(line, p + 6 + f.key_len, f.val, f.val_len);
        p += 6 + f.key_len + f.val_len;
        line += f.val_len + quoted;
        quotes >>= 1;
        if (it.p != it.end)
            *line++ = ' ';
    }
    return p;
}

static char *write_packed_entry(char *line, char *p, const record *r, push_metadata *memo,
                                size_t len, const uint16_t *json_offsets)
{
    record_field_iter it;
    record_fields_begin(r, &it);
    entry_template *t = &memo->packed;
    if (!it.values || len > sizeof(t->data)) {
        if (json_offsets) {
            record_write_message(line, r);
            return write_short_fields(p, r);
        }
        return write_logfmt_fields(line, p, record_logfmt_quotes(r, &it), it, nullptr);
    }

    // Shared tags identify a fixed layout in both the raw line and the
    // metadata. For JSON the record already knows the original offsets.
    if (it.p != memo->layout) {
        memo->layout = it.p;
        t->count = 0;
        if (json_offsets) {
            record_write_message(line, r);
            log_field f;
            while (record_shared_next(&it, &f)) {
                if ((uint8_t)it.p[-1] < RECORD_VALUE_REF)
                    t->values[t->count++] = (value_offsets){
                        *json_offsets, (uint16_t)(p + 6 + f.key_len - line), (uint16_t)f.val_len
                    };
                p = write_short_pair(p, f.key, f.key_len, f.val, f.val_len);
                json_offsets++;
            }
        } else
            p = write_logfmt_fields(line, p, record_logfmt_quotes(r, &it), it, t);
        memcpy(t->data, line, len);
        return p;
    }
    memcpy(line, t->data, len);
    for (unsigned i = 0; i < t->count; i++) {
        const value_offsets *v = &t->values[i];
        write_both(line + v->line, line + v->metadata, it.values, v->len);
        it.values += v->len;
    }
    return line + len;
}

static void write_short_entry(char *line, size_t msg_len, const record *r, const buf *id,
                              const buf *sev, push_metadata *memo, size_t len, const char *cached,
                              const uint16_t *json_offsets)
{
    char *p = line + msg_len;
    if (cached) {
        record_write_message(line, r);
        memcpy(p, cached, len);
        p += len;
    } else if (json_offsets || record_compact_logfmt(r)) {
        p = write_packed_entry(line, p, r, memo, msg_len + len, json_offsets);
    } else {
        record_write_message(line, r);
        p = write_short_fields(p, r);
        if (record_indexed(r) && len <= sizeof(memo->encoded[0])) {
            if (memo->layout) {
                memo->layout = nullptr;
                memset(memo->tables, 0, sizeof(memo->tables));
            }
            size_t slot         = record_value_index(r);
            memo->tables[slot]  = r->src->field_keys;
            memo->lengths[slot] = (uint8_t)len;
            memcpy(memo->encoded[slot], p - len, len);
        }
    }
    if (id->len)
        memcpy(p, id->p, id->len);
    if (sev->len)
        memcpy(p + id->len, sev->p, sev->len);
}

static bool encode_fields(loki_sink *ls, buf *w, const record *r, push_metadata *memo, size_t pairs)
{
    // Larger sets can include multi-byte lengths. Keep the actual encoding
    // of one plain row, separate from identity, severity and per-record marks.
    const bool plain = r->keys_plain;
    bool       reuse = plain && record_indexed(r);
    size_t     start = w->len;
    if (reuse && memo->last_table == r->src->field_keys &&
        memo->last_row == record_value_index(r))
        return buf_append(w, memo->last_fields, memo->last_len) == 0;

    record_field_iter it;
    log_field         f;
    record_fields_begin(r, &it);
    if (plain && !ls->lift_nulls && !reuse && pairs) {
        // Many short pairs can exceed the aggregate short-entry limit. Reserve
        // their minimum size once and keep the cursor until a length widens.
        if (buf_reserve(w, pairs) != 0)
            return false;
        char *p = w->p + start;
        while (r->shared_keys ? record_shared_next(&it, &f) : record_field_next(&it, &f)) {
            if ((size_t)f.key_len + f.val_len > SHORT_PAIR_MAX) {
                w->len = (size_t)(p - w->p);
                if (!put_large_metadata(w, f.key, f.key_len, f.val, f.val_len))
                    return false;
                goto remaining;
            }
            p = write_short_pair(p, f.key, f.key_len, f.val, f.val_len);
        }
        w->len += pairs;
        return true;
    }
remaining:
    while (record_field_next(&it, &f)) {
        if (ls->lift_nulls && log_field_is_null(f.val, f.val_len))
            continue;
        bool cut = false;
        if (!(plain ? put_metadata_raw_to(w, f.key, f.key_len, f.val, f.val_len)
                    : put_metadata(w, f.key, f.key_len, f.val, f.val_len, &cut)))
            return false;
        ls->enc_cuts += cut;
    }
    if (reuse && w->len - start <= sizeof(memo->last_fields)) {
        memo->last_table = r->src->field_keys;
        memo->last_row   = record_value_index(r);
        memo->last_len   = w->len - start;
        memcpy(memo->last_fields, w->p + start, memo->last_len);
    }
    return true;
}

static bool encode_entry(loki_sink *ls, buf *w, const record *r, push_metadata *memo)
{
    if (!memo->stamp_len || memo->ts_ns != r->ts_ns)
        encode_timestamp(memo, r->ts_ns);
    size_t msg_len = record_message_len(r);
    size_t head    = memo->stamp_len + 1 + pb_varint_size(msg_len) + msg_len;

    const buf  *id     = &ls->id_memo;
    const buf  *sev    = &ls->sev_memo[r->severity];
    const char *cached = nullptr;
    const uint16_t *json_offsets = nullptr;
    size_t      pairs  = 0;
    size_t      body   = head;
    bool        exact  = !ls->structured_metadata;
    if (ls->structured_metadata) {
        bool plain = r->keys_plain && !ls->lift_nulls;
        if (plain && record_indexed(r) && !memo->layout) {
            size_t slot = record_value_index(r);
            if (memo->tables[slot] == r->src->field_keys) {
                cached = memo->encoded[slot];
                pairs  = memo->lengths[slot];
            }
        }
        bool simple = cached || !r->field_count;
        if (!simple) {
            size_t bytes = record_field_data_bytes(r);
            pairs = bytes + 6u * r->field_count;
            if (plain && record_compact_json(r))
                json_offsets = record_json_short_offsets(r);
            simple = plain && (json_offsets || bytes <= SHORT_PAIR_MAX ||
                               r->field_width == FIELD_IN_MESSAGE_SHORT ||
                               r->field_width == FIELD_IN_MESSAGE_DELTA || record_compact_logfmt(r));
        }
        body += pairs + sev->len;
        if (sink_memo_holds(&ls->id, r)) {
            body += id->len;
            exact = simple && (r->severity == LOG_SEV_UNKNOWN || sev->len) &&
                    !r->truncated && !r->reassembled && !r->joined;
        }
    }

    bool   big = body >= 128;
    size_t e = 0;
    char  *p;
    if (exact) {
        size_t need = 1 + pb_varint_size(body) + body;
        if (buf_reserve(w, need) != 0)
            return false;
        p = w->p + w->len;
        *p++ = (char)((PB_STREAM_ENTRIES << 3) | PB_WIRE_LEN);
        p += pb_varint_put(p, body);
        w->len += need;
    } else {
        if ((big ? pb_begin_big(w, PB_STREAM_ENTRIES, &e)
                 : pb_begin(w, PB_STREAM_ENTRIES, &e)) != 0 || buf_reserve(w, head) != 0)
            return false;
        p = w->p + w->len;
        w->len += head;
    }

    // Two overlapping copies cover every timestamp of 8 to 14 bytes.
    if (memo->stamp_len >= 8) {
        memcpy(p, memo->stamp, 8);
        memcpy(p + memo->stamp_len - 8, memo->stamp + memo->stamp_len - 8, 8);
    } else
        memcpy(p, memo->stamp, memo->stamp_len);
    p += memo->stamp_len;
    *p++ = (char)((PB_ENTRY_LINE << 3) | PB_WIRE_LEN);
    p += pb_varint_put(p, msg_len);
    if (exact && ls->structured_metadata) {
        write_short_entry(p, msg_len, r, id, sev, memo, pairs, cached, json_offsets);
        return true;
    }
    record_write_message(p, r);
    if (exact)
        return true;

    if (!encode_fields(ls, w, r, memo, pairs) || !identity_metadata(ls, w, r))
        return false;

    if (r->severity != LOG_SEV_UNKNOWN && !put_severity(ls, w, r->severity))
        return false;
    if (r->truncated && !put_identity_lit(w, RECORD_MARK_TRUNCATED, "true"))
        return false;
    if (r->reassembled && !put_identity_lit(w, RECORD_MARK_REASSEMBLED, "true"))
        return false;
    if (r->joined) {
        char lines[16];
        int  n = snprintf(lines, sizeof(lines), "%u", record_origin_of(r).line_count);
        if (n < 0 || !put_metadata_raw_to(w, "" RECORD_MARK_JOINED,
                                          sizeof(RECORD_MARK_JOINED) - 1, lines, (size_t)n))
            return false;
    }

    return (big ? pb_end_big(w, e) : pb_end(w, e)) == 0;
}

static constexpr size_t LOKI_PIECE = (size_t)16 << 10;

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

static bool encode_push(loki_sink *ls)
{
    push_metadata memo;
    memset(memo.tables, 0, sizeof(memo.tables));
    memo.layout     = nullptr;
    memo.last_table = nullptr;
    memo.stamp_len  = 0;
    buf_reset(&ls->packed);
    ls->raw_len    = 0;
    ls->piece_most = 0;
    ls->push_cuts  = 0;
    uint64_t total = ls->est_bytes;
    if (ls->send_count < ls->ns.rec_count) {
        total = ls->label_bytes;
        for (uint32_t i = 0; i < ls->send_count; i++)
            total += ls->items[i].est;
    }
    ls->push_est = total;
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
        uint64_t left = st->est;

        size_t   start;
        unsigned width;
        if (!piece_open(ls, w, st, left, &start, &width))
            return false;
        for (int i = st->head; i >= 0 && (uint32_t)i < ls->send_count; i = ls->items[i].next) {
            ls->enc_cuts = ls->items[i].cut;
            if (!encode_entry(ls, w, ls->ns.recs[i], &memo))
                return false;
            ls->push_cuts += ls->enc_cuts < UINT8_MAX ? ls->enc_cuts : UINT8_MAX;
            left    = left > ls->items[i].est ? left - ls->items[i].est : 0;
            int nx  = ls->items[i].next;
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

static uint32_t lead_of_one_tenant(loki_sink *ls)
{
    if (!ls->tenants)
        return ls->ns.rec_count;
    if (ls->due_count == 0 || ls->due_count > ls->ns.rec_count)
        ls->due_count = ls->ns.rec_count;

    uint8_t  t     = ls->streams[ls->items[0].stream].tenant;
    uint32_t lead  = 0;
    bool     moved = false;
    for (uint32_t i = 0; i < ls->due_count; i++) {
        ls->part_mark[i] = ls->streams[ls->items[i].stream].tenant == t;
        if (ls->part_mark[i])
            moved |= i != lead++;
    }
    memcpy(ls->push_tenant, ls->tenants[t], sizeof(ls->push_tenant));
    if (!moved)
        return lead;

    part_array(ls, ls->ns.recs, sizeof(*ls->ns.recs), ls->due_count);
    part_array(ls, ls->items, sizeof(*ls->items), ls->due_count);

    for (uint32_t s = 0; s < ls->stream_count; s++)
        ls->streams[s].head = ls->streams[s].tail = -1;
    for (uint32_t i = 0; i < ls->ns.rec_count; i++)
        link_record(ls, &ls->streams[ls->items[i].stream], i);
    return lead;
}

static bool cut_push(loki_sink *ls, uint32_t refused_count)
{
    if (ls->ns.rec_count == 0)
        return false;
    uint32_t lead  = lead_of_one_tenant(ls);
    ls->send_count = fitting_prefix(ls);
    if (ls->send_count > lead)
        ls->send_count = lead;
    if (refused_count && ls->send_count >= refused_count)
        ls->send_count = refused_count / 2;

    if (!encode_push(ls)) {
        log_error("sink %s: could not encode %u record(s); dropping them", ls->ns.base.name,
                  ls->ns.rec_count);
        sink_failed(&ls->ns.base, SINK_ERR_LOCAL);
        sink_dropped(&ls->ns.base, SINK_DROP_UNENCODABLE, ls->ns.rec_count);
        batch_release(ls);
        return false;
    }
    return true;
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

    netsink_sending(&ls->ns);
    log_debug("sink %s: pushing %u of %u record(s), %zu byte(s) -> %zu compressed",
              ls->ns.base.name, ls->send_count, ls->ns.rec_count, ls->raw_len, ls->packed.len);
    netsink_post(&ls->ns, ls->path, hdrs, nh, ls->packed.p, ls->packed.len, loki_done);
}

static uint64_t loki_limit_in(const char *p, const char *end)
{
    // A named limit can discard future records before sending them. Require
    // gRPC's complete byte counts, even when a proxy adds its own text.
    if (end - p < 2 || p[0] != ' ' || p[1] != '(')
        return 0;
    p += 2;
    uint64_t bytes[2] = { 0 };
    for (unsigned i = 0; i < _Countof(bytes); i++) {
        if (i) {
            if (end - p < 5 || memcmp(p, " vs. ", 5) != 0)
                return 0;
            p += 5;
        }
        for (; p < end && *p >= '0' && *p <= '9'; p++) {
            unsigned digit = (unsigned)(*p - '0');
            if (bytes[i] > (UINT64_MAX - digit) / 10)
                return 0;
            bytes[i] = bytes[i] * 10 + digit;
        }
    }
    return p < end && *p == ')' && bytes[0] > bytes[1] ? bytes[1] : 0;
}

static bool loki_size_refusal(const http_response *r, uint64_t *limit)
{
    static const char bare[] = "larger than max";
    static const char *const errors[] = {
        "message larger than max", "message after decompression larger than max",
    };
    *limit = 0;
    if (!r->body)
        return false;
    const char *end = r->body + r->body_len;
    if (r->body_len >= sizeof(bare) - 1 && !memcmp(r->body, bare, sizeof(bare) - 1)) {
        *limit = loki_limit_in(r->body + sizeof(bare) - 1, end);
        if (*limit)
            return true;
    }
    // A clipped message size error can end before the numbers. It still
    // calls for splitting this push. A rate "larger than maximum" does not.
    for (size_t i = 0; i < _Countof(errors); i++) {
        size_t n = strlen(errors[i]);
        for (size_t j = 0; j + n <= r->body_len; j++) {
            const char *s = r->body + j;
            if ((*s != 'm' && *s != 'M') || strncasecmp(s, errors[i], n) != 0)
                continue;
            if (j && (isalnum((unsigned char)s[-1]) || s[-1] == '_'))
                continue;
            if (s + n < end && (isalnum((unsigned char)s[n]) || s[n] == '_'))
                continue;
            *limit = loki_limit_in(s + n, end);
            return true;
        }
    }
    return false;
}

static const char *rejection_hint(const loki_sink *ls, const http_response *r)
{
    if (r->status == 413)
        return " (lower this sink's batch_bytes)";
    if (r->status == 401 || r->status == 403)
        return " (check the tenant setting and whatever sits in front of Loki)";
    if (r->status != 400)
        return "";

    if (netsink_mentions(r, "too new", true))
        return " (this node's clock is ahead of Loki's, or the logs carry future timestamps)";
    if (netsink_mentions(r, "too old", true))
        return " (older than Loki's reject_old_samples_max_age)";
    if (netsink_mentions(r, "structured metadata", true) && ls->structured_metadata)
        return " (this Loki will not take structured metadata; set structured_metadata: false)";
    if (netsink_mentions(r, "label", true))
        return " (check this sink's labels)";
    return "";
}

static void loki_done(void *ud, const http_response *r)
{
    loki_sink *ls  = ud;
    uint64_t   now = now_mono_ms();
    sink_attempt_done(&ls->ns.base, now);

    http_response heard;
    char          heard_text[192];
    r = http_response_heard(r, &heard, heard_text, sizeof(heard_text));

    if (r->ok && r->status >= 200 && r->status < 300) {
        sink_count_sent(&ls->ns.base, ls->send_count);
        metric_inc(ls->m_batches);
        metric_add(ls->m_bytes, ls->packed.len);
        log_debug("sink %s: Loki took %u record(s) with HTTP %d after %llums", ls->ns.base.name,
                  ls->send_count, r->status, (unsigned long long)(now - ls->ns.sent_at));
        netsink_recovered(&ls->ns, ls->send_count);

        size_t most = buf_recent_most(&ls->pushed, ls->packed.len) +
                      snappy_stream_slack(buf_recent_most(&ls->raw_recent, ls->raw_len),
                                          buf_recent_most(&ls->piece_recent, ls->piece_most));

        batch_settle(ls);

        buf_reset(&ls->packed);
        buf_shrink(&ls->packed, 2 * most);

        netsink_idle(&ls->ns);
        ls->ns.auth_complained = false;

        uint64_t target = ls->max_push_said ? ls->max_push_said - ls->max_push_said / 4
                                            : ls->ceiling.top;
        if (target > ls->ceiling.top)
            target = ls->ceiling.top;
        if (sink_ceiling_climb(&ls->ceiling, target, now)) {
            metric_set(ls->m_ceiling, ls->ceiling.bytes);
            log_info("sink %s: max_push_bytes back up to %" PRIu64 " after %" PRIu64
                     " ms without a refusal",
                     ls->ns.base.name, ls->ceiling.bytes, now - ls->ceiling.refused_ms);
        }
        return;
    }

    sink_failed(&ls->ns.base,
                r->ok ? sink_error_of_status(r->status) : sink_error_of_net(r->failure));

    char reason[384];
    const char *why = http_response_reason(r, reason, sizeof(reason));

    if (r->ok && (r->status == 401 || r->status == 403)) {
        if (!ls->ns.auth_complained) {
            ls->ns.auth_complained = true;
            log_warn("sink %s: Loki refused the request with HTTP %d%s; holding %u record(s) "
                     "and retrying until it is accepted",
                     ls->ns.base.name, r->status, rejection_hint(ls, r), ls->ns.rec_count);
        }
        netsink_retry(&ls->ns, now, r->retry_after_ms, why, ls->send_count);
        return;
    }

    // A throttling response can say the request rate is larger than maximum.
    // Keep retryable statuses out of the size-refusal check.
    if (!r->ok || r->status < 400 || r->status == 408 || r->status == 429) {
        netsink_retry(&ls->ns, now, r->retry_after_ms, why, ls->send_count);
        return;
    }

    uint64_t limit;
    bool too_large = loki_size_refusal(r, &limit) || r->status == 413;
    if (too_large && ls->send_count == 1) {
        char what[96];
        snprintf(what, sizeof(what), "Loki refused a push of it alone with HTTP %d", r->status);
        drop_head(ls, what);
        netsink_idle(&ls->ns);
        return;
    }
    if (too_large) {
        if (limit)
            ls->max_push_said = limit;
        ls->ceiling.refused_ms = now;
        uint64_t push          = ls->raw_len;
        uint64_t was           = ls->ceiling.bytes;
        uint64_t next  = limit ? limit - limit / 4 : push / 2;
        if (next >= push)
            next = push - push / 4;
        if (ls->push_est && ls->push_est < push)
            next = next * ls->push_est / push;

        if (push >= LOKI_PUSH_MIN) {
            if (next < LOKI_PUSH_MIN)
                next = LOKI_PUSH_MIN;
            if (next > was)
                next = was;
            ls->ceiling.bytes = next;
            metric_set(ls->m_ceiling, next);
            metric_inc(ls->ns.base.m.split);
            char said[80] = "";
            if (limit)
                snprintf(said, sizeof(said), "; it takes %" PRIu64 " bytes", limit);
            if (next < was)
                log_warn("sink %s: Loki refused a %" PRIu64 "-byte push as larger than it accepts "
                         "(HTTP %d%s); max_push_bytes lowered from %" PRIu64 " to %" PRIu64
                         " and the %u record(s) re-cut to fit",
                         ls->ns.base.name, push, r->status, said, was, next, ls->ns.rec_count);
            else
                log_warn("sink %s: Loki refused a %" PRIu64 "-byte push (HTTP %d%s); "
                         "retrying with fewer than %u records",
                         ls->ns.base.name, push, r->status, said, ls->send_count);

            if (!cut_push(ls, ls->send_count)) {
                netsink_idle(&ls->ns);
                return;
            }
            netsink_retry(&ls->ns, now, 0, why, ls->send_count);
            return;
        }
    }

    if (too_large || r->status < 500 || netsink_mentions(r, "invalid name", true)) {
        int n = (int)(r->body_len > 400 ? 400 : r->body_len);
        sink_refused(&ls->ns.base, loop_now_ms(ls->ns.loop), ls->send_count,
                     "sink %s: Loki refused some or all of %u record(s) with HTTP %d%s: %.*s",
                     ls->ns.base.name, ls->send_count, r->status, rejection_hint(ls, r), n,
                     r->body);
        sink_dropped(&ls->ns.base, too_large ? SINK_DROP_TOO_LARGE : SINK_DROP_REJECTED,
                     ls->send_count);
        batch_settle(ls);
        netsink_idle(&ls->ns);
        return;
    }

    netsink_retry(&ls->ns, now, r->retry_after_ms, why, ls->send_count);
}

static bool loki_tick(sink *s, uint64_t now_ms)
{
    loki_sink *ls = (loki_sink *)s;

    if (!ls->ceiling_shown) {
        ls->ceiling_shown = true;
        metric_set(ls->m_ceiling, ls->ceiling.bytes);
        metric_set(ls->m_configured, ls->ceiling.top);
    }

    if (netsink_busy(&ls->ns, now_ms))
        return false;
    if (ls->ns.state == NETSINK_BACKOFF) {
        send_batch(ls);
        return false;
    }

    while (ls->ns.rec_count < ls->ns.batch_entries && ls->ns.rec_bytes < ls->ns.batch_bytes) {
        record *r = rqueue_peek(&s->q);
        if (!r)
            break;

        if (ls->max_push_said && record_message_len(r) > ls->max_push_said) {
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
        uint64_t est = entry_estimate(ls, r);
        if (ls->ns.rec_count && ls->est_bytes + est > ls->ceiling.bytes) {
            ls->est_full = true;
            break;
        }

        int si = stream_index_for(ls, r);
        if (si == STREAM_BATCH_FULL)
            break;
        if (si == STREAM_UNLABELLABLE || si == STREAM_NO_LABELS) {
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

        if (ls->ns.rec_count == 0)
            ls->ns.first_added_ms = now_ms;
        batch_append(ls, rqueue_pop(&s->q), si, (uint32_t)est, ls->labels_cut);
    }

    if (ls->ns.rec_count == 0) {
        if (netsink_rested(&ls->ns, now_ms, ls->packed.cap)) {
            netsink_returned(&ls->ns, ls->packed.cap + stream_window()->cap);
            buf_free(stream_window());
            buf_free(&ls->packed);
        }
        return false;
    }
    sink_stirred(s);

    bool full = netsink_full(&ls->ns) || ls->est_bytes >= ls->ceiling.bytes || ls->est_full ||
                ls->streams_full;
    bool due = full ||
               (!ls->due_count && now_ms - ls->ns.first_added_ms >= ls->ns.batch_timeout_ms);
    if (ls->tenants && due) {
        ls->due_count = ls->ns.rec_count;
        ls->due_ms    = now_ms;
    }
    if (!due && !ls->due_count) {
        netsink_arm(&ls->ns, ls->ns.batch_timeout_ms - (now_ms - ls->ns.first_added_ms));
        return false;
    }

    if (!cut_push(ls, 0))
        return false;

    netsink_begin(&ls->ns, now_ms);
    send_batch(ls);
    return false;
}

static void loki_free(loki_sink *ls)
{
    netsink_free(&ls->ns);
    free(ls->items);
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

static void loki_destroy(sink *s)
{
    loki_free((loki_sink *)s);
}

static void loki_adopt(sink *s, sink *first)
{
    loki_sink       *ls = (loki_sink *)s;
    const loki_sink *of = (const loki_sink *)first;
    ls->ceiling         = of->ceiling;
    ls->max_push_said   = of->max_push_said;
    metric_set(ls->m_ceiling, ls->ceiling.bytes);
}

static bool loki_check(const sink *s, char *why, size_t why_len)
{
    const loki_sink *ls = (const loki_sink *)s;
#define FAIL(...)                                                                              \
    do {                                                                                       \
        snprintf(why, why_len, __VA_ARGS__);                                                   \
        return false;                                                                          \
    } while (0)
    if (ls->ns.rec_count > ls->ns.batch_entries || ls->send_count > ls->ns.rec_count)
        FAIL("%u record(s), %u to send, in a batch of %u", ls->ns.rec_count, ls->send_count,
             ls->ns.batch_entries);
    if (ls->stream_count > LOKI_MAX_STREAMS)
        FAIL("%u streams", ls->stream_count);
    if (ls->tenant_count > LOKI_MAX_TENANTS || (!ls->tenants && ls->tenant_count))
        FAIL("%u tenants", ls->tenant_count);
    if (ls->due_count > ls->ns.rec_count || (!ls->tenants && ls->due_count))
        FAIL("%u record(s) due of %u", ls->due_count, ls->ns.rec_count);
    for (uint32_t si = 0; ls->tenants && si < ls->stream_count; si++)
        if (ls->streams[si].tenant >= ls->tenant_count)
            FAIL("stream %u is of tenant %u of %u", si, ls->streams[si].tenant,
                 ls->tenant_count);
    for (uint32_t i = 0; ls->tenants && i < ls->send_count; i++)
        if (strcmp(ls->tenants[ls->streams[ls->items[i].stream].tenant], ls->push_tenant) != 0)
            FAIL("record %u of a push under \"%s\" is of tenant \"%s\"", i, ls->push_tenant,
                 ls->tenants[ls->streams[ls->items[i].stream].tenant]);

    uint64_t labels = 0, est_sum = 0, footprint = 0;
    uint32_t threaded = 0;
    for (uint32_t si = 0; si < ls->stream_count; si++) {
        const loki_stream *st  = &ls->streams[si];
        uint64_t           est = 0;
        int                last = -1;
        labels += st->labels_len + 8;
        for (int i = st->head; i >= 0; i = ls->items[i].next) {
            if ((uint32_t)i >= ls->ns.rec_count || i <= last)
                FAIL("stream %u threads record %d after %d of %u", si, i, last, ls->ns.rec_count);
            if (ls->items[i].stream != si)
                FAIL("stream %u threads record %d, which is stream %u's", si, i,
                     (unsigned)ls->items[i].stream);
            est += ls->items[i].est;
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
    for (uint32_t i = 0; i < ls->ns.rec_count; i++)
        footprint += record_footprint(ls->ns.recs[i]);
    if (threaded != ls->ns.rec_count)
        FAIL("%u record(s) threaded of %u", threaded, ls->ns.rec_count);
    if (labels != ls->label_bytes)
        FAIL("label_bytes %llu, the streams' %llu", (unsigned long long)ls->label_bytes,
             (unsigned long long)labels);
    if (ls->est_bytes != labels + est_sum)
        FAIL("est_bytes %llu, the labels' and records' %llu", (unsigned long long)ls->est_bytes,
             (unsigned long long)(labels + est_sum));
    if (ls->ns.rec_bytes != footprint)
        FAIL("rec_bytes %llu, the records' %llu", (unsigned long long)ls->ns.rec_bytes,
             (unsigned long long)footprint);
    if (ls->ceiling.bytes > ls->ceiling.top ||
        (ls->max_push_said && ls->ceiling.bytes > ls->max_push_said &&
         ls->max_push_said - ls->max_push_said / 4 >= LOKI_PUSH_MIN))
        FAIL("ceiling %llu past the configured %llu or the %llu Loki named",
             (unsigned long long)ls->ceiling.bytes, (unsigned long long)ls->ceiling.top,
             (unsigned long long)ls->max_push_said);
    if (ls->fit < 64 || ls->fit > 1024)
        FAIL("fit %u", ls->fit);
#undef FAIL
    return true;
}

static const sink_vtable LOKI_VTABLE = {
    .type     = "loki",
    .tick     = loki_tick,
    .put_down = netsink_put_down,
    .destroy  = loki_destroy,
    .quiet    = netsink_quiet,
    .flush    = netsink_flush,
    .hurry    = netsink_hurry,
    .retrying = netsink_retrying,
    .waits    = netsink_waits,
    .oldest   = netsink_oldest,
    .adopt    = loki_adopt,
    .check    = loki_check,
};

static const netsink_kind LOKI_KIND = {
    .request        = "push",
    .items          = "record(s)",
    .taken          = "delivered",
    .backoff_max_ms = 30000,
    .jitter         = true,
};

sink *sink_loki_new(const sink_config *sc, evloop *l, const char *node)
{
    if (sc->batch_entries > LOKI_BATCH_MAX) {
        log_error("sink %s: batch_entries exceeds %u", sc->name, LOKI_BATCH_MAX);
        return nullptr;
    }
    netsink_url u;
    if (!netsink_parse_url(&u, sc->name, sc->url, "; expected http://host:port/path",
                           "/loki/api/v1/push"))
        return nullptr;

    loki_sink *ls = calloc(1, sizeof(*ls));
    if (!ls)
        return nullptr;
    netsink_init(&ls->ns, &LOKI_KIND, l, sc);

    ls->label_mask = sc->labels;
    for (uint32_t i = 0; i < sc->label_field_count && i < _Countof(ls->label_fields); i++) {
        if (!(ls->label_fields[i] = strdup(sc->label_fields[i])))
            goto fail;
        ls->label_field_lens[i] = strlen(ls->label_fields[i]);
        ls->label_lengths |= record_key_length_bit(ls->label_field_lens[i]);
        ls->label_field_count++;
    }
    ls->structured_metadata = sc->structured_metadata;
    ls->memo_idx            = -1;
    sink_ceiling_init(&ls->ceiling, sc->max_push_bytes);
    if (sc->batch_bytes > ls->ceiling.bytes)
        log_info("sink %s: batch_bytes is above max_push_bytes (%" PRIu64 "); batches close "
                 "at the push ceiling",
                 sc->name, ls->ceiling.bytes);
    str_copy(ls->path, sizeof(ls->path), u.path);
    str_copy(ls->node, sizeof(ls->node), node ? node : "");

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
        ls->part_scratch = calloc(sc->batch_entries, sizeof(*ls->items));
        ls->part_mark    = calloc(sc->batch_entries, sizeof(*ls->part_mark));
        if (!ls->tenants || !ls->part_scratch || !ls->part_mark)
            goto fail;
    }

    ls->ns.recs = calloc(sc->batch_entries, sizeof(*ls->ns.recs));
    ls->items   = calloc(sc->batch_entries, sizeof(*ls->items));
    if (!ls->ns.recs || !ls->items)
        goto fail;
    ls->fit = 1024;

    if (!netsink_open(&ls->ns, sc, &u, 64 * 1024, nullptr, false))
        goto fail;

    ls->lift_nulls = sc->lift_nulls;

    if (!sink_init(&ls->ns.base, sc->name, &LOKI_VTABLE, sc->queue_records, sc->queue_bytes))
        goto fail;

    ls->m_batches = metrics_series(
        metrics_define("logagent_loki_pushes_total", METRIC_COUNTER,
                       "Push requests Loki accepted.", "sink"), ls->ns.base.name);
    ls->ns.m_retries = metrics_series(
        metrics_define("logagent_loki_retries_total", METRIC_COUNTER,
                       "Push attempts that will be tried again.", "sink"), ls->ns.base.name);
    ls->m_bytes = metrics_series(
        metrics_define("logagent_loki_sent_bytes_total", METRIC_COUNTER,
                       "Compressed bytes accepted by Loki.", "sink"), ls->ns.base.name);
    ls->m_ceiling = metrics_series(
        metrics_define("logagent_loki_max_push_bytes", METRIC_GAUGE,
                       "The ceiling on an encoded push: max_push_bytes, lowered when Loki "
                       "refuses a push as larger than it accepts.",
                       "sink"),
        ls->ns.base.name);
    ls->m_configured = metrics_series(
        metrics_define("logagent_loki_configured_push_bytes", METRIC_GAUGE,
                       "max_push_bytes as configured; the ceiling below it is what Loki has "
                       "been seen to accept.",
                       "sink"),
        ls->ns.base.name);

    log_info("sink %s: pushing to %s%s", sc->name, sc->url, u.tls ? "" : " (plain HTTP)");
    ls->ns.base.accepts_compact = true;
    return &ls->ns.base;

fail:
    loki_free(ls);
    return nullptr;
}
