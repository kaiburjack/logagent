/* parse.h -- lifting structure out of a JSON log line.
 *
 * Three members are taken out of a line that is a JSON object:
 *
 *   time     -- overrides the CRI timestamp
 *   severity -- otherwise unknown
 *   message  -- the record's text; the other members become fields
 *
 * Any other line passes through untouched, rejected cheaply by its first
 * character.
 */
#ifndef LOGAGENT_PARSE_H
#define LOGAGENT_PARSE_H

#include <stddef.h>
#include <string.h>
#include <stdint.h>

#include "record.h"
#include "util.h"

/* Most names per key list. */
static constexpr int PARSE_MAX_KEYS = 16;
/* Hard ceiling on fields per line, above any configured max_fields, so one
 * service cannot flood a backend's cardinality. 128 fits a JSON Envoy access
 * log with tracing and mesh identity (thirty to sixty fields). */
static constexpr int PARSE_MAX_FIELDS = 128;
/* The longest key the JSON lifter takes; a longer one is data, not a key. */
static constexpr int PARSE_MAX_KEY_BYTES = 128;

/* A set of lifted-field indices (those an httpRequest carries, those made
 * labels, ...). Its width follows PARSE_MAX_FIELDS. */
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

/* Whether the set is not empty. */
static inline bool field_mask_any(field_mask m)
{
    uint64_t any = 0;
    for (size_t i = 0; i < _Countof(m.w); i++)
        any |= m.w[i];
    return any != 0;
}

static inline bool field_mask_eq(field_mask a, field_mask b)
{
    for (size_t i = 0; i < _Countof(a.w); i++)
        if (a.w[i] != b.w[i])
            return false;
    return true;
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

enum { PARSE_ROLE_MESSAGE, PARSE_ROLE_TIME, PARSE_ROLE_SEVERITY };
static constexpr uint8_t PARSE_SLOT_WALK = 0xff;

/* Up to two role-list names that share a bloom bit; see
 * json_parse_config.role_slot. */
typedef struct {
    const char *name[2];
    uint8_t     len[2];
    uint8_t     role[2]; /* PARSE_ROLE_* */
    uint8_t     rank[2];
    uint8_t     count; /* names filed; PARSE_SLOT_WALK when they did not fit */
} parse_role_slot;

typedef struct {
    bool enabled;

    /* Candidate key names, tried in order; the first one present wins. */
    const char *severity_keys[PARSE_MAX_KEYS];
    uint32_t    severity_key_count;
    const char *time_keys[PARSE_MAX_KEYS];
    uint32_t    time_key_count;
    const char *message_keys[PARSE_MAX_KEYS];
    uint32_t    message_key_count;

    /* Filled by parse_config_index(), which sets `indexed`; call it again
     * after changing a list. Without it, parse_line computes the masks per
     * line and walks the lists for every key.
     *
     * The first byte of each name, one bit per list, so most keys are
     * rejected with one AND. */
    uint32_t severity_first, time_first, message_first;
    /* Every name filed under its key_bloom_bit() slot. A key with an empty
     * slot (nearly every key) is no role; otherwise length and bytes decide.
     * A slot needing more than two names, or a name too long, is marked
     * PARSE_SLOT_WALK and its keys walk the lists. */
    parse_role_slot role_slot[64];
    bool            indexed;

    /* Whether the other top-level members become fields. Role members never
     * do. */
    bool     lift_fields;
    /* Whether a JSON null member becomes a field. Off by default: an Envoy
     * access log can be half nulls by bytes. When on, the field's value is
     * "null"; Cloud Logging and Elasticsearch get a real null, Loki nothing.
     * For consumers that need a fixed schema. */
    bool     lift_nulls;
    uint32_t max_fields;
    size_t   max_field_bytes; /* longer values are cut, with a "..." marker */
    size_t   max_line_bytes;  /* longer lines are not even offered to the parser */
} json_parse_config;

/* Appended to a value cut on a code-point boundary, by both parsers. */
#define CUT_MARKER     "..."
static constexpr int CUT_MARKER_LEN = 3;

typedef struct {
    /* A parser recognised the line: parse_line() for JSON, text_parse() for
     * a text format. The counters, which tell the two apart, read it before
     * text_parse() runs. */
    bool         matched;
    bool         has_ts;   /* a time key resolved */
    uint64_t     ts_ns;
    log_severity severity;

    /* The key and value has_ts came from (JSON and logfmt), so a time the
     * pipeline rejects can go back as a field. Null for positional formats. */
    const char *ts_key;
    const char *ts_val;
    uint32_t    ts_key_len;
    uint32_t    ts_val_len;

    /* Part of the line is in neither the fields nor a role: a cut value, a
     * member past max_fields, an empty, long or repeated key, or a second
     * role candidate. A sink must then not drop the raw line as redundant. */
    bool lift_incomplete;

    /* Points into `scratch` or the caller's input; valid until either is
     * reused. */
    const char *msg;
    size_t      msg_len;

    uint32_t  field_count;
    /* The key_bloom_bit()s of the fields so far; the duplicate scan runs
     * only on a hit. text.c clears it when field_count is zero, since
     * text_detect() runs several parsers over one parsed_line. A stale bit
     * only costs a scan; a missing one would let a duplicate through. */
    uint64_t  key_bloom;
    /* Every field text.c added has a plain name (record_name_is_plain);
     * becomes record_spec.keys_plain. Reset with key_bloom, cleared by any
     * other field; false after parse_line(). */
    bool      keys_plain;
    /* Last, outside parsed_line_reset()'s memset: entries are written
     * before field_count counts them, so these 4 KiB are never zeroed. */
    log_field fields[PARSE_MAX_FIELDS];
} parsed_line;

/* A key's bloom bit, from its length and end bytes; key_len must be > 0.
 * Shared by both lifters. A collision only costs a scan. */
static inline uint64_t key_bloom_bit(const char *key, size_t key_len)
{
    unsigned h = (unsigned)key_len * 31u + (unsigned)(unsigned char)key[0] * 7u +
                 (unsigned)(unsigned char)key[key_len - 1];
    return UINT64_C(1) << (h & 63u);
}

/* Empties a parsed_line except the fields array, read only up to
 * field_count. */
static inline void parsed_line_reset(parsed_line *out)
{
    memset(out, 0, offsetof(parsed_line, fields));
}

/* Returns whether out already has a field named key. bit is the key's
 * key_bloom_bit(). Most keys are new and their bit is not set, so they cost
 * one test instead of a scan of the fields. */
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

/* A key's position in a candidate list (its priority), or UINT32_MAX.
 * Used by every parser, so all agree which key wins. */
uint32_t parse_key_rank(const char *const *keys, uint32_t count, const char *key, size_t key_len);

/* A timestamp as text: RFC 3339, or an epoch number whose magnitude gives
 * its unit. Used by the JSON and logfmt parsers. */
bool parse_ts_from_text(const char *s, size_t len, uint64_t *out_ns);

/* A severity from lifted fields, for a record without one: a level or
 * severity field, else a three-digit status or response_code (5xx error,
 * 4xx warning). False leaves *out untouched. */
bool parse_severity_from_fields(const log_field *fields, uint32_t count, log_severity *out);

/* Returns the severity for an HTTP status, from its first digit. 5xx is an
 * error, 4xx a warning, and 2xx and 3xx are info. Returns LOG_SEV_UNKNOWN for
 * any other digit. */
static inline log_severity http_status_severity(char first)
{
    return first == '5'                   ? LOG_SEV_ERROR
           : first == '4'                 ? LOG_SEV_WARN
           : first == '2' || first == '3' ? LOG_SEV_INFO
                                          : LOG_SEV_UNKNOWN;
}

/* Lifts structure out of one line. Returns false, with *out empty (no
 * message either, so the next parser starts clean), when the line is not a
 * JSON object, does not parse, or parsing is disabled. The caller supplies
 * the fallback message (pipeline.c).
 *
 * `scratch` and `rendered` are the caller's and are reset on entry. Keys and
 * values without escapes point into `line`, so `line` must outlive *out
 * until record_new copies them. */
bool parse_line(arena *scratch, buf *rendered, const json_parse_config *cfg, const char *line,
                size_t len, parsed_line *out);

#endif /* LOGAGENT_PARSE_H */
