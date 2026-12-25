#ifndef LOGAGENT_RECORD_H
#define LOGAGENT_RECORD_H

#include <string.h>
#include <stddef.h>
#include <stdint.h>

#include "cri.h"
#include "source.h"
#include "util.h"

typedef enum : uint8_t {
    LOG_SEV_UNKNOWN = 0,
    LOG_SEV_TRACE,
    LOG_SEV_DEBUG,
    LOG_SEV_INFO,
    LOG_SEV_NOTICE,
    LOG_SEV_WARN,
    LOG_SEV_ERROR,
    LOG_SEV_FATAL,
} log_severity;

const char *log_severity_name(log_severity s);

#define RECORD_MARK_TRUNCATED   "truncated"
#define RECORD_MARK_REASSEMBLED "reassembled"
#define RECORD_MARK_JOINED      "joined_lines"

bool log_severity_parse(const char *s, size_t len, log_severity *out);

static inline bool log_field_is_null(const char *val, size_t val_len)
{
    return val_len == 4 && memcmp(val, "null", 4) == 0;
}

typedef struct {
    const char *key;
    uint32_t    key_len;
    const char *val;
    uint32_t    val_len;
} log_field;

static inline bool log_field_in_message(const log_field *f, const char *msg, size_t len)
{
    uintptr_t key = (uintptr_t)f->key - (uintptr_t)msg;
    uintptr_t val = (uintptr_t)f->val - (uintptr_t)msg;
    return key <= len && f->key_len <= len - key && val <= len && f->val_len <= len - val;
}

static constexpr size_t RECORD_PLAIN_MAX = 64;

static inline bool record_name_is_plain(const char *k, size_t len)
{
    if (len == 0 || len > RECORD_PLAIN_MAX || k[0] < 'a' || k[0] > 'z')
        return false;
    size_t i = 1;
    for (; len - i >= 8; i += 8)
        if (!swar_all_label_bytes(load_u64(k + i), false))
            return false;
    for (; i < len; i++)
        if (!((k[i] >= 'a' && k[i] <= 'z') || (k[i] >= '0' && k[i] <= '9') || k[i] == '_'))
            return false;
    return true;
}

typedef enum : uint8_t {
    FIELD_IN_MESSAGE_DELTA = 0,
    FIELD_WIDTH_8          = 1,
    FIELD_WIDTH_16         = 2,
    FIELD_IN_MESSAGE_SHORT = 3,
    FIELD_WIDTH_32         = 4,
    FIELD_VALUES_INDEXED   = 5,
    FIELD_VALUES_PREFIXED  = 6,
    FIELD_IN_MESSAGE       = 7,
} record_width;

typedef enum : uint8_t {
    RECORD_KEYS_DYNAMIC = 0,
    RECORD_KEYS_SPRING,
    RECORD_KEYS_LOGFMT,
    RECORD_KEYS_JSON,
} record_layout;

typedef struct {
    uint64_t end_offset;
    uint32_t stamp;
    uint32_t line_count;
} record_origin;

typedef enum : uint8_t {
    ORIGIN_NONE = 0,
    ORIGIN_OFFSET = 1,
    ORIGIN_STAMPED = 2,
    ORIGIN_FULL = 3,
} record_origin_kind;

static_assert(LOG_SEV_FATAL < 8, "record severity fits in three bits");

static constexpr uint32_t RECORD_WIDE_SEQ = (1u << 24) - 1;
static constexpr unsigned RECORD_ROW_BITS = 5;
static constexpr unsigned RECORD_ROWS     = 1u << RECORD_ROW_BITS;
static constexpr size_t   RECORD_PREFIX   = 56;
static constexpr size_t   RECORD_ROW_BYTES = 95;
static_assert(RECORD_ROW_BITS == 5 && RECORD_PREFIX == 7 * 8);

typedef struct {
    uint8_t len;
    char    data[RECORD_ROW_BYTES];
} record_value_row;

typedef struct {
    uint64_t     ts_ns;
    source      *src;
    uint32_t     seq : 24;
    uint32_t     extra : 8;
    uint32_t     read_ms;
    uint32_t     msg_len; // Inline bytes only. Use record_message_len for the complete line.
    uint8_t      refs : 6;
    bool         paged : 1;
    bool         shared_tail : 1;
    uint8_t      field_count;
    log_stream   stream : 1;
    log_severity severity : 3;
    record_width field_width : 3;
    bool         shared_keys : 1;
    bool         truncated : 1;
    bool         reassembled : 1;
    bool         joined : 1;
    bool         msg_parsed : 1;
    bool         lift_incomplete : 1;
    bool         keys_plain : 1;
    record_origin_kind origin : 2;
    char         msg[];
} record;

typedef struct {
    source      *src;
    uint64_t     seq;
    uint64_t     end_offset;
    uint64_t     ts_ns;
    uint64_t     stamp_ns;
    uint32_t     read_ms;
    log_stream   stream;
    log_severity severity;
    uint16_t     json_value_bytes; // Sum for this verified JSON line only.
    const char  *msg;
    size_t       msg_len;
    bool         truncated;
    bool         reassembled;
    bool         joined;
    bool         msg_parsed;
    bool         lift_incomplete;
    bool         keys_plain;
    bool         allow_compact;

    record_layout    layout;
    uint32_t         line_count;
    uint32_t         field_count;
    const log_field *fields;
    // Set only for verified names in their original order. Logfmt also
    // requires matching offsets and quotes. JSON requires the current
    // json_value_bytes and a one-byte length for every value.
    uint64_t         layout_id;
} record_spec;

static inline uint32_t record_stamp(uint64_t ns)
{
    return (uint32_t)((ns * 0x9e3779b97f4a7c15ull) >> 32);
}

// The message is followed by [extended size] fields [origin] [64-bit sequence].
// The size counts everything after the message, including the size word itself.
static inline size_t record_extra(const record *r)
{
    return r->extra == UINT8_MAX ? load_u32(r->msg + r->msg_len) : r->extra;
}

static inline const char *record_blob(const record *r)
{
    return r->msg + r->msg_len + (r->extra == UINT8_MAX ? sizeof(uint32_t) : 0);
}

static inline bool record_fields_in_message(const record *r)
{
    return r->field_width == FIELD_IN_MESSAGE || r->field_width == FIELD_IN_MESSAGE_SHORT ||
           (r->field_width == FIELD_IN_MESSAGE_DELTA && r->field_count);
}

static constexpr unsigned RECORD_SHORT_PAIR_MAX   = 123;
// In compact logfmt and raw JSON, a value length with its top bit
// set names an immutable value in the shared table.
static constexpr unsigned RECORD_VALUE_REF = 128;
static_assert(RECORD_SHORT_PAIR_MAX < RECORD_VALUE_REF && RECORD_ROWS <= RECORD_VALUE_REF);
static constexpr unsigned RECORD_SHORT_OFFSET_MAX = 1023;
static constexpr unsigned RECORD_SHORT_LENGTH_MAX = 63;
static constexpr unsigned RECORD_GAP_MAX          = 3;

// Each span follows the previous span by zero to three bytes. The first
// gap is relative to the message start, subsequent ones to the value end.
static inline log_field record_delta_field(const char **at, const char *p)
{
    unsigned k = (uint8_t)p[0], v = (uint8_t)p[1];
    const char *key = *at + (k >> 6);
    const char *val = key + (k & RECORD_SHORT_LENGTH_MAX) + (v >> 6);
    *at = val + (v & RECORD_SHORT_LENGTH_MAX);
    return (log_field){ key, k & RECORD_SHORT_LENGTH_MAX, val, v & RECORD_SHORT_LENGTH_MAX };
}

static inline log_field record_short_field(const char *msg, const char *p)
{
    uint32_t word = load_u32(p);
    return (log_field){
        msg + (word & RECORD_SHORT_OFFSET_MAX), (word >> 10) & RECORD_SHORT_LENGTH_MAX,
        msg + ((word >> 16) & RECORD_SHORT_OFFSET_MAX), word >> 26,
    };
}

static inline bool record_indexed(const record *r)
{
    return r->field_width == FIELD_VALUES_INDEXED || r->field_width == FIELD_VALUES_PREFIXED;
}

// Shared names always have byte-sized lengths. This otherwise unused
// combination packs the line and field data lengths into the first
// word of msg. Only records without a shared tag row store a second
// word with the quote mask.
static inline bool record_compact_logfmt(const record *r)
{
    return r->shared_keys && r->field_width == FIELD_WIDTH_16;
}

// A raw JSON template owns the complete line except for the inline
// values. Like a shared prefix, charge restored bytes to the batch.
static inline bool record_compact_json(const record *r)
{
    return r->shared_keys && r->field_width == FIELD_WIDTH_32;
}

// A shared tail without a key table belongs to a plain message. Its
// three leading bytes identify the slot and the two matching spans.
static constexpr unsigned PLAIN_HEADER = 3;
static inline bool record_compact_plain(const record *r)
{
    return r->shared_tail && !r->shared_keys;
}

// Shared rows with an odd width always store the complete message.
// The even widths need reconstruction (logfmt, raw JSON or a prefix).
static inline bool record_needs_restore(const record *r)
{
    return r->shared_keys ? !(r->field_width & 1u) : r->shared_tail;
}

size_t record_json_len(const record *r);
// Value offsets for compact JSON, or null if a pair exceeds RECORD_SHORT_PAIR_MAX.
const uint16_t *record_json_short_offsets(const record *r);

// The low five bits identify the shared values. A primary prefix uses
// two to seven eight-byte blocks. Tag 1 selects an alternate full prefix.
static constexpr unsigned RECORD_ALT_PREFIX = 1;
static inline unsigned record_prefix_tag(const record *r)
{
    return (uint8_t)r->msg[r->msg_len] >> RECORD_ROW_BITS;
}

static inline size_t record_prefix_bytes(unsigned tag)
{
    return tag == RECORD_ALT_PREFIX ? RECORD_PREFIX : tag * 8u;
}

static inline size_t record_prefix_len(const record *r)
{
    if (record_compact_plain(r))
        return (uint8_t)r->msg[1] + (uint8_t)r->msg[2] - PLAIN_HEADER;
    if (record_compact_json(r))
        return record_json_len(r) - r->msg_len;
    return r->field_width == FIELD_VALUES_PREFIXED ? record_prefix_bytes(record_prefix_tag(r)) : 0;
}

static inline size_t record_message_len(const record *r)
{
    if (!record_needs_restore(r))
        return r->msg_len;
    if (record_compact_logfmt(r))
        return load_u32(r->msg) & UINT16_MAX;
    return (size_t)r->msg_len + record_prefix_len(r);
}

void record_write_message(char *out, const record *r);

// Each pair contributes at most '=', two quotes and a separator.
static constexpr unsigned RECORD_LOGFMT_FIELDS = 32;
static constexpr size_t RECORD_LINE_CACHE_BYTES = RECORD_LOGFMT_FIELDS * (RECORD_SHORT_PAIR_MAX + 4);
typedef struct {
    const char *p;
    size_t      len;
} record_text;

// Keep one line for a synchronous batch. Initialize layout to null and
// clear it before releasing the last reference to the shared tag row.
typedef struct {
    const char *layout;
    unsigned    count;
    struct {
        uint16_t at, len;
    } values[RECORD_LOGFMT_FIELDS];
    char line[RECORD_LINE_CACHE_BYTES];
} record_line_cache;

void record_restore_logfmt(const record *r, record_line_cache *cache);

// The view borrows the record or cache until the next decode or release.
static inline record_text record_message_view(const record *r, record_line_cache *cache)
{
    if (!record_needs_restore(r))
        return (record_text){ r->msg, r->msg_len };
    if (record_compact_logfmt(r))
        record_restore_logfmt(r, cache);
    else {
        cache->layout = nullptr;
        record_write_message(cache->line, r);
    }
    return (record_text){ cache->line, record_message_len(r) };
}

static constexpr size_t RECORD_ID_SUFFIX_MAX = 1 + 16 + 1 + 20;
size_t record_write_id_suffix(char *out, const record *r);
// Consumes the original on success. A null result leaves it untouched.
record *record_for_handoff(record *r);

static inline size_t record_origin_bytes(record_origin_kind kind)
{
    return kind == ORIGIN_FULL ? sizeof(record_origin) : kind * sizeof(uint32_t);
}

static inline size_t record_blob_len(const record *r)
{
    if (record_indexed(r))
        return 1;
    return record_extra(r) - (r->extra == UINT8_MAX ? sizeof(uint32_t) : 0) -
           record_origin_bytes(r->origin) -
           (r->seq == RECORD_WIDE_SEQ ? sizeof(uint64_t) : 0);
}

static inline size_t record_footprint(const record *r)
{
    return sizeof(*r) + r->msg_len + record_extra(r);
}

static inline uint8_t record_value_index(const record *r)
{
    return (uint8_t)r->msg[r->msg_len] & (RECORD_ROWS - 1);
}

static inline record_origin record_origin_of(const record *r)
{
    if (r->origin == ORIGIN_NONE)
        return (record_origin){ .stamp = record_stamp(r->ts_ns), .line_count = 1 };
    const char *p = record_blob(r) + record_blob_len(r);
    if (r->origin != ORIGIN_FULL) {
        uint32_t stamp = r->origin == ORIGIN_STAMPED ? load_u32(p + sizeof(uint32_t))
                                                    : record_stamp(r->ts_ns);
        return (record_origin){ .end_offset = load_u32(p), .stamp = stamp, .line_count = 1 };
    }
    record_origin origin;
    memcpy(&origin, p, sizeof(origin));
    return origin;
}

[[gnu::always_inline]] static inline void record_copy_message(char *dst, const char *src, size_t n)
{
    if (n < 16) {
        mem_copy(dst, src, n);
    } else if (n <= 32) {
        memcpy(dst, src, 16);
        memcpy(dst + n - 16, src + n - 16, 16);
    } else if (n <= 64) {
        memcpy(dst, src, 32);
        memcpy(dst + n - 32, src + n - 32, 32);
    } else if (n <= 96) {
        memcpy(dst, src, 64);
        memcpy(dst + n - 32, src + n - 32, 32);
    } else {
        memcpy(dst, src, n);
    }
}

typedef struct record_keys record_keys;

record *record_new(const record_spec *spec);
record *record_new_cached(const record_spec *spec, record_keys **cache);
// Use a dedicated cache for raw JSON, separate from ordinary value rows.
record *record_new_raw_json(const record_spec *spec, record_keys **cache);
void record_keys_release(record_keys *keys);

void record_ref(record *r);
void record_release(record *r);

void record_abandon(record *r);

typedef struct {
    const char  *p;
    const char  *end;
    const char  *keys; // Key table, or the message base for borrowed spans.
    const record_value_row *columns;
    // Non-null when p..end is an immutable row of length and column
    // tags. Only the values that differ between records are inline.
    const char  *values;
    record_width width;
} record_field_iter;

size_t record_shared_bytes(const record *r);
uint16_t record_key_lengths(const record *r);

static inline uint16_t record_key_length_bit(size_t len)
{
    return (uint16_t)(1u << (len & 15u));
}

[[gnu::always_inline]] static inline size_t record_field_data_bytes(const record *r)
{
    if (!r->field_count)
        return 0;
    if (record_fields_in_message(r))
        return load_u32(record_blob(r));
    if (record_compact_logfmt(r))
        return load_u32(r->msg) >> 16;
    if (r->shared_keys)
        return record_blob_len(r) + record_shared_bytes(r) - r->field_count;
    return record_blob_len(r) - 2u * r->field_width * r->field_count;
}

// Call before advancing a compact logfmt iterator. In a shared row
// the quote mask immediately precedes the length and column tags.
static inline uint32_t record_logfmt_quotes(const record *r, const record_field_iter *it)
{
    if (it->values)
        return load_u32(it->p - sizeof(uint32_t));
    return load_u32(r->msg + sizeof(uint32_t));
}

void record_fields_begin(const record *r, record_field_iter *it);
bool record_field_next(record_field_iter *it, log_field *out);

// For records with shared_keys, the names and values are parallel runs of
// byte-length-prefixed strings. A shared final value follows the last name.
static inline bool record_shared_next(record_field_iter *it, log_field *out)
{
    if (it->p == it->end)
        return false;
    out->key_len = (uint8_t)*it->keys++;
    out->key     = it->keys;
    it->keys += out->key_len;
    out->val_len = (uint8_t)*it->p++;
    if (out->val_len >= RECORD_VALUE_REF && it->columns) {
        const record_value_row *v = &it->columns[out->val_len - RECORD_VALUE_REF];
        out->val = v->data;
        out->val_len = v->len;
    } else if (it->values) {
        out->val = it->values;
        it->values += out->val_len;
    } else if (it->p == it->end && out->val_len) {
        out->val = it->keys;
    } else {
        out->val = it->p;
        it->p += out->val_len;
    }
    return true;
}

uint64_t record_live_bytes(void);
uint64_t record_live_count(void);

void     record_cache_trim(void);
uint64_t record_cache_bytes(void);
bool record_cache_use(bool on);

#endif
