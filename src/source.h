#ifndef LOGAGENT_SOURCE_H
#define LOGAGENT_SOURCE_H

#include <stdint.h>
#include <sys/types.h>

#include "cri.h"
#include "workload.h"
#include "multiline.h"
#include "util.h"

typedef struct {
    char *namespace_;
    char *pod;
    char *pod_uid;
    char *container;
} pod_identity;

static constexpr int SOURCE_DESCRIBE_MAX = 320;

static constexpr int SOURCE_LABEL_COUNT = 4;

static constexpr unsigned SOURCE_GUARD = 32;

// On-disk ml_auto codes: 0 undecided, 1 timestamp, 2 Node, 3 indented, 4 Go, 5 Postgres.
static constexpr unsigned SOURCE_ML_AUTO_MAX = 5;

extern const char *const SOURCE_LABEL_KEYS[SOURCE_LABEL_COUNT];

static constexpr uint64_t INFLIGHT_OFFSET = (UINT64_C(1) << 62) - 1;

typedef struct source source;

typedef enum : uint8_t {
    RING_DELTA16,
    RING_OFFSET32,
    RING_OFFSET64,
} source_ring_kind;

static constexpr unsigned SOURCE_SERIES_TAILER   = 8;
static constexpr unsigned SOURCE_SERIES_PIPELINE = 48;
static constexpr unsigned SOURCE_SERIES          = SOURCE_SERIES_TAILER + SOURCE_SERIES_PIPELINE;

static constexpr uint16_t SOURCE_SERIES_NONE = UINT16_MAX;

struct cond_insn;
typedef struct {
    struct cond_insn *prog;
    uint64_t          pod;
    uint32_t          tables;
    uint32_t          meta_gen;
    bool              asked;
    uint16_t          steps;
    uint16_t          room;
    uint16_t          trial;
} source_program;

struct metric_family;
struct metric;

struct metric *source_metric(source *src, unsigned slot, struct metric_family *family,
                             const char *const *lead, unsigned lead_count);

bool source_series_claim(source *src, unsigned who);

void source_label_values(const source *src, const char *out[SOURCE_LABEL_COUNT]);

struct pod_meta;

const char *source_describe(const source *src, char *out, size_t cap);

typedef struct {
    uint16_t at[POD_FIELDS_MAX];
    uint16_t vlen[POD_FIELDS_MAX];
    uint8_t  nlen[POD_FIELDS_MAX];
    char     pairs[];
} source_fields;

typedef struct {
    buf      msg;
    uint64_t ts_ns;
    uint64_t start;
    bool     truncated;
} source_fragment;

void source_fragment_free(source_fragment *part);

struct source {
    uint32_t refs;

    uint32_t serial;

    char        *path;
    dev_t        dev;
    ino_t        ino;
    uint64_t     birth_ns;

    uint32_t            key_users;
    uint32_t            route_rule;
    struct record_keys *field_keys;
    struct record_page *record_page;

    pod_identity pod;

    char    *workload[WL_COUNT];
    uint32_t workload_gen;
    uint32_t workload_cfg_gen;

    source_fields *fields;
    uint32_t       field_count;
    uint32_t       fields_len;
    uint32_t       fields_gen;
    uint32_t       fields_cfg_gen;

    uint16_t *series;
    uint32_t  series_serial;
    uint32_t  series_epoch;
    bool      series_claimed[2];

    bool     has_sink_override;
    uint32_t sink_override;
    uint32_t sink_gen;
    uint32_t sink_cfg_gen;
    char *sink_choice;

    source_program route;
    source_program edit;

    struct source *ahead;
    uint64_t       told_at;
    uint32_t       told_left;
    uint32_t       watch_index;
    uint64_t       adopted;
    uint64_t       stamp;
    bool           superseded;
    bool           outlived;
    bool           finished;
    bool           end_owed;
    bool           end_sent;
    bool           end_gone;
    bool           unlinked;
    bool           left_to_copy;
    uint64_t       end_wait_ms;

    int      fd;
    int      wd;
    uint64_t read_offset;
    uint8_t  guard[SOURCE_GUARD];
    uint8_t  guard_len;
    uint32_t cuts;
    bool     cut_pending;
    bool     read_failed;
    bool     maybe_more;
    bool     retired;
    bool     compressed;
    bool     eof;
    bool     skipping;
    bool     pending_open; // The buffered bytes have already been checked for a newline.
    uint64_t idle_since_ms;
    bool     seen;
    bool     excluded;
    bool     awaiting_rules;
    bool     forget_position;
    bool     revive;
    bool     drain_capped;
    uint8_t  partial_retry; // Refused final fragment's stream index plus one.
    bool     crossed;
    uint64_t revive_at;
    uint64_t stop_at;
    uint64_t drain_to;

    buf              pending;
    source_fragment *partial[2]; // Owned only from the first P until delivery.
    uint64_t         partial_end[2]; // A later group can still end on a delivered fragment.
    uint64_t         crossed_start;
    uint64_t         settle_owed;

    buf        joined;
    size_t     join_first_len;
    uint64_t   join_start_offset;
    uint64_t   join_ts_ns;
    uint64_t   join_end_offset;
    uint64_t   join_last_ms;
    uint64_t   join_deadline_ms;
    uint64_t   join_pattern_hash;
    log_stream join_stream;
    uint32_t   join_lines;
    bool       join_active;
    bool       join_retry_single;
    bool       join_truncated;
    bool       join_reassembled;
    bool       join_python;
    bool       join_named;
    bool       join_malformed;
    uint8_t    join_mode;
    multiline_panic join_panic;

    uint8_t text_memo[2];
    uint8_t json_layout[2];
    uint8_t json_unknown[2];
    uint16_t format_hint[2];
    uint32_t format_generation;
    uint32_t format_selector;
    uint32_t format_tables;
    uint32_t format_meta_gen;
    uint64_t format_pod;
    uint8_t format_mode;
    uint8_t ml_auto[2];
    uint64_t ml_auto_at[2];
    struct join_memory *join;

    const multiline_rule *ml_rule;
    uint32_t              ml_gen;
    uint32_t ml_doc_gen;
    uint32_t ml_meta_gen;

    uint32_t         seq_users;
    uint64_t         seq_base;
    void            *ring;
    uint32_t         ring_cap;
    uint32_t         ring_max;
    uint32_t         ring_hw;
    bool             ring_rested;
    source_ring_kind ring_kind;
    uint64_t         ring_last;
    uint64_t         ring_spill;

    uint32_t       sent_to;
    uint32_t       sent_ms;
    uint64_t       line_bytes;
    uint64_t       line_count;
    uint64_t       ring_head;
    uint64_t       ring_tail;
    uint64_t       safe_offset;
    uint64_t       last_cri_ns;
};

bool source_parse_path(const char *path, pod_identity *out);

void pod_identity_free(pod_identity *id);

const char *source_log_instance(const char *name, uint64_t *instance);

static constexpr unsigned SOURCE_RING_MIN = 8u;

source *source_new(const char *path, dev_t dev, ino_t ino, uint32_t ring_cap);

void source_set_ring_max(source *src, uint32_t ring_cap);
void    source_ref(source *src);
void    source_release(source *src);

bool source_track(source *src, uint64_t end_offset, uint64_t *out_seq);
void source_settle_dropped(source *src, uint64_t safe_end);

bool source_set_workload(source *src, workload_dim dim, const char *value);

struct pod_field;
void source_resolve_fields(source *src, const struct pod_meta *meta,
                           const struct pod_field *fields, uint32_t count, uint32_t cfg_gen);

static inline bool source_field_at(const source *src, uint32_t i, const char **name,
                                   size_t *name_len, const char **value, size_t *value_len)
{
    if (i >= src->field_count)
        return false;
    *name      = src->fields->pairs + src->fields->at[i];
    *name_len  = src->fields->nlen[i];
    *value     = *name + *name_len + 1;
    *value_len = src->fields->vlen[i];
    return true;
}

static inline const char *source_field(const source *src, const char *name, size_t name_len)
{
    for (uint32_t i = 0; i < src->field_count; i++)
        if (src->fields->nlen[i] == name_len &&
            memcmp(src->fields->pairs + src->fields->at[i], name, name_len) == 0)
            return src->fields->pairs + src->fields->at[i] + name_len + 1;
    return nullptr;
}

void source_resolve_workload(source *src, const struct pod_meta *meta,
                             const label_fallbacks *fallbacks, uint32_t cfg_gen);

bool source_program_stale(const source *src, source_program *sp, const struct pod_meta *meta,
                          uint32_t tables);

void source_program_made(const source *src, source_program *sp, const struct pod_meta *meta,
                         bool asked);

void source_ack(source *src, uint64_t seq);

void source_rest(source *src);

uint32_t source_inflight(const source *src);
uint64_t source_pending_end(const source *src, uint32_t back);
bool     source_ring_full(const source *src);

static inline bool source_owes_end(const source *src)
{
    return src->end_owed || (src->end_sent && source_inflight(src) > 0);
}

void source_seek(source *src, uint64_t offset);

#endif
