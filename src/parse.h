#ifndef LOGAGENT_PARSE_H
#define LOGAGENT_PARSE_H

#include <stddef.h>
#include <string.h>
#include <stdint.h>

#include "json.h"
#include "record.h"
#include "util.h"

static constexpr int PARSE_MAX_KEYS = 16;
static constexpr int PARSE_MAX_FIELDS = 128;
static constexpr int PARSE_MAX_KEY_BYTES = 128;

typedef struct {
    uint64_t w[(PARSE_MAX_FIELDS + 63) / 64];
} field_mask;

static inline bool field_mask_get(field_mask m, unsigned i)
{
    return i < PARSE_MAX_FIELDS && (m.w[i >> 6] >> (i & 63)) & 1u;
}

static inline void field_mask_set(field_mask *m, unsigned i)
{
    if (i < PARSE_MAX_FIELDS)
        m->w[i >> 6] |= UINT64_C(1) << (i & 63);
}

static inline bool field_mask_any(field_mask m)
{
    uint64_t any = 0;
    for (size_t i = 0; i < _Countof(m.w); i++)
        any |= m.w[i];
    return any != 0;
}

static inline field_mask field_mask_or(field_mask a, field_mask b)
{
    for (size_t i = 0; i < _Countof(a.w); i++)
        a.w[i] |= b.w[i];
    return a;
}

static inline field_mask field_mask_without(field_mask a, field_mask b)
{
    for (size_t i = 0; i < _Countof(a.w); i++)
        a.w[i] &= ~b.w[i];
    return a;
}

enum {
    PARSE_ROLE_FIELD, PARSE_ROLE_MESSAGE, PARSE_ROLE_TIME, PARSE_ROLE_SEVERITY,
};
static constexpr uint8_t PARSE_SLOT_WALK = 0xff;

typedef struct {
    const char *name[2];
    uint8_t     len[2];
    uint8_t     role[2];
    uint8_t     rank[2];
    uint8_t     count;
} parse_role_slot;

typedef struct json_parse_config {
    bool enabled;

    const char *severity_keys[PARSE_MAX_KEYS];
    uint32_t    severity_key_count;
    const char *time_keys[PARSE_MAX_KEYS];
    uint32_t    time_key_count;
    const char *message_keys[PARSE_MAX_KEYS];
    uint32_t    message_key_count;

    uint32_t severity_first, time_first, message_first;
    parse_role_slot role_slot[64];
    uint64_t        role_shapes[2];
    bool            indexed;

    bool     lift_fields;
    bool     lift_nulls;
    uint32_t max_fields;
    size_t   max_field_bytes;
    size_t   max_line_bytes;
} json_parse_config;

// A disjoint set of (initial, length mod 4) rules out all special roles
// for a whole logfmt layout. Collisions still go through the full lookup.
static inline unsigned parse_key_shape(char first, size_t len)
{
    unsigned initial = (unsigned char)first & 32u ? (unsigned char)first & 31u : 0;
    return initial * 4 + (unsigned)(len & 3u);
}

static inline void parse_note_key_shape(uint64_t shapes[2], char first, size_t len)
{
    unsigned bit = parse_key_shape(first, len);
    shapes[bit >> 6] |= UINT64_C(1) << (bit & 63u);
}

#define CUT_MARKER     "..."
static constexpr int CUT_MARKER_LEN = 3;

// The half-open range covers all candidate severity keys in a verified
// layout. A zero count leaves an ordinary field list unindexed.
static_assert(PARSE_MAX_FIELDS <= UINT8_MAX);
typedef struct {
    uint8_t count, first, end;
} severity_range;

void parse_note_severity(severity_range *range, const char *key, size_t len);

typedef struct {
    bool         matched;
    bool         has_ts;
    uint8_t      ts_digits;
    bool         lift_incomplete;
    log_severity severity;
    uint32_t     field_count;
    uint64_t     ts_ns;

    const char *ts_key;
    const char *ts_val;
    uint32_t    ts_key_len;
    uint32_t    ts_val_len;

    const char *msg;
    size_t      msg_len;

    uint64_t       key_bloom;
    bool           keys_plain;
    record_layout  layout;
    uint16_t       json_value_bytes;
    uint8_t        json_longest;
    severity_range infer;
    uint64_t       layout_id;
    bool           json_in_message; // Every value is a span of the unmodified line.
    log_field      fields[PARSE_MAX_FIELDS];
} parsed_line;

static inline uint64_t key_ends_bit(char first, char last, size_t key_len)
{
    unsigned h = (unsigned)key_len * 31u + (unsigned)(unsigned char)first * 7u +
                 (unsigned)(unsigned char)last;
    return UINT64_C(1) << (h & 63u);
}

static inline uint64_t key_bloom_bit(const char *key, size_t key_len)
{
    return key_ends_bit(key[0], key[key_len - 1], key_len);
}

#define key_name_bit(name)                                                                   \
    key_ends_bit(("" name)[0], ("" name)[sizeof(name) - 2], sizeof(name) - 1)

static inline void parsed_line_reset(parsed_line *out)
{
    memset(out, 0, offsetof(parsed_line, fields));
}

[[gnu::always_inline]] static inline bool parsed_line_has_key(const parsed_line *out,
                                                              const char *key, size_t key_len,
                                                              uint64_t bit)
{
    bool repeat = false;
    if (out->key_bloom & bit)
        for (uint32_t i = 0; i < out->field_count && !repeat; i++)
            repeat = out->fields[i].key_len == key_len &&
                     memcmp(out->fields[i].key, key, key_len) == 0;
    return repeat;
}

void parse_config_defaults(json_parse_config *cfg);
void parse_config_index(json_parse_config *cfg);

uint32_t parse_key_rank(const char *const *keys, uint32_t count, const char *key, size_t key_len);

bool parse_ts_from_text(const char *s, size_t len, uint64_t *out_ns, uint8_t *digits);

bool parse_level(const char *key, size_t key_len, const char *s, size_t len, log_severity *out);

bool parse_severity_from_fields(const log_field *fields, uint32_t count, log_severity *out);

static inline log_severity http_status_severity(char first)
{
    return first == '5'                   ? LOG_SEV_ERROR
           : first == '4'                 ? LOG_SEV_WARN
           : first == '2' || first == '3' ? LOG_SEV_INFO
                                          : LOG_SEV_UNKNOWN;
}

bool parse_line(arena *scratch, buf *rendered, const json_parse_config *cfg, const char *line,
                size_t len, parsed_line *out);

typedef struct {
    uint64_t       id;
    uint64_t       key_bloom;
    uint64_t       roles;
    uint32_t       used;
    bool           plain, only_words;
    severity_range infer;
} known_layout;

typedef struct {
    uint32_t      clock;
    uint8_t       start;
    uint8_t       last;
    uint8_t       run;
    uint8_t       wait;
    uint8_t       unknown;
    known_layout  known[JSON_KEY_SETS];
    json_key_sets keys;
} parse_layout;

// A layout belongs to one indexed role mapping. Clear it when changing
// the keys or their roles. Projection limits may vary on each call.
bool parse_line_cached(arena *scratch, buf *rendered, const json_parse_config *cfg,
                       const char *line, size_t len, parsed_line *out, parse_layout *layouts);

#endif
