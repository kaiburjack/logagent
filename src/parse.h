/* parse.h -- reading structure out of an application's log line.
 *
 * Most modern services log JSON objects. Shipping those as opaque strings
 * wastes the structure: the entry already carries its own timestamp (more
 * accurate than the kubelet's, which is when the write reached the runtime),
 * its own severity, and a human message buried among machine fields.
 *
 * So a line that parses as a JSON object gets three things taken out of it:
 *
 *   time     -- overrides the CRI timestamp
 *   severity -- otherwise unknown, since a CRI stream is not a level
 *   message  -- becomes the record's text; the rest becomes fields
 *
 * A line that is not JSON, or is JSON but not an object, passes through
 * untouched. That is the common case and it must stay cheap: a single
 * character check rejects it before the parser is entered.
 */
#ifndef LOGAGENT_PARSE_H
#define LOGAGENT_PARSE_H

#include <stddef.h>
#include <string.h>
#include <stdint.h>

#include "record.h"
#include "util.h"

/* Plenty for the key lists a configuration realistically names. */
static constexpr int PARSE_MAX_KEYS = 16;
/* Hard ceiling on fields lifted from one line, independent of configuration:
 * label cardinality is what kills a log backend, and one badly-behaved service
 * should not be able to do it.
 *
 * 128 because an Envoy access log configured as JSON is written by whoever
 * runs the mesh, and thirty to sixty operators is an ordinary set once tracing
 * and mesh identity are in it. The cost is linear -- see bench_text's
 * json-envoy case -- and parse.json.max_fields is what an operator actually
 * turns up; this is only the point past which no configuration can go. */
static constexpr int PARSE_MAX_FIELDS = 128;
/* The longest key the JSON lifter takes: a key long enough to matter is not
 * a key, it is a payload someone put in the wrong place. */
static constexpr int PARSE_MAX_KEY_BYTES = 128;

/* A set of lifted-field indices: which ones an httpRequest already carries,
 * which ones were promoted to labels, and so on.
 *
 * This was a bare uint64_t while the ceiling was 64, with the shifting written
 * out at each of its dozen uses. At 128 that is quietly wrong rather than
 * merely cramped -- every one of those sites tested `idx < 64` and treated
 * anything above it as unconsumed, so a field in the second half would have
 * been written into a payload that already carried it and could never be
 * chosen as a label. Naming the type is what stops the two drifting again:
 * the width comes from the ceiling rather than from a literal. */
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

/* Whether anything at all is in it, which is how the callers ask "was this
 * record a request?" without a second return value. */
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

/* Up to two names of the role lists that share a fingerprint; see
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

    /* The first byte of every name in each list above, as a bit apiece: what
     * lets the parser dismiss an ordinary member with one AND per list. They
     * are parse_config_index()'s to fill, once, when the lists are final, and
     * `indexed` says it has; until then they are worked out from the lists
     * for every line, which is the same answer at a hundred instructions a
     * line. Whoever changes a list afterwards indexes again. */
    uint32_t severity_first, time_first, message_first;
    /* And every name in the three lists filed by its fingerprint, the bit
     * key_bloom_bit() picks, which the lifting loop takes of each key anyway:
     * a key whose slot is empty is none of them -- nearly every key of nearly
     * every line -- and one whose slot is not is told apart by its length and
     * its bytes, with no list walked. A first byte cannot settle as much:
     * "status", "service", "method" and "trace_id" start like the names they
     * are not. A slot that would need more than two names, or a name too long
     * to file, says so, and its keys are walked through the lists instead. */
    parse_role_slot role_slot[64];
    bool            indexed;

    /* Whether the remaining top-level members become record fields. Keys
     * consumed as message, time or severity are never lifted again. */
    bool     lift_fields;
    /* Whether a member whose value is JSON null becomes a field.
     *
     * Off, because a null is the source saying it has nothing, and carrying
     * that costs the same as carrying something. It is not a rare shape: an
     * Envoy access log names every header it might have seen, and on a
     * measured line fifty-three of eighty-nine fields were null -- half the
     * bytes of every entry, on sinks billed by the byte.
     *
     * On, a null is lifted as the four characters "null" and each sink says
     * what it can of it: Cloud Logging and Elasticsearch a real null, Loki
     * nothing, because its values are strings by protocol. Turn it on when
     * something downstream reads these entries with a fixed schema and needs
     * the shape of one not to vary with which headers a request carried. */
    bool     lift_nulls;
    uint32_t max_fields;
    size_t   max_field_bytes; /* longer values are cut, with a "..." marker */
    size_t   max_line_bytes;  /* longer lines are not even offered to the parser */
} json_parse_config;

/* What a value that had to be shortened ends with, so a reader can tell a
 * truncated field from one that happened to be that length. Both parsing
 * paths use it: a value is cut on a code-point boundary and then marked. */
#define CUT_MARKER     "..."
static constexpr int CUT_MARKER_LEN = 3;

typedef struct {
    /* A structured parser recognised the line: parse_line() when it was a JSON
     * object, text_parse() when it was logfmt, an Istio line or an Envoy
     * access log. One flag for both, because everything downstream wants the
     * same answer -- with the single exception of the counters, which have to
     * know which, and therefore ask before the second parser runs. */
    bool         matched;
    bool         has_ts;   /* a time key resolved */
    uint64_t     ts_ns;
    log_severity severity;

    /* The member has_ts was read from, where a key named it -- JSON and
     * logfmt -- so that a time the pipeline does not believe can go back on
     * the record as the field it was. Null for a format whose time has a
     * place in the line rather than a name. */
    const char *ts_key;
    const char *ts_val;
    uint32_t    ts_key_len;
    uint32_t    ts_val_len;

    /* Something the line holds is in neither the fields nor a role in full:
     * a value cut at max_field_bytes, a member past max_fields, a key that is
     * empty, too long or a repeat, a second candidate for the message, the
     * time or the level. The fields are then not the whole line, and a sink
     * that would leave the line out as their repetition must not. */
    bool lift_incomplete;

    /* The message. Points into `scratch` or into the caller's input, and stays
     * valid until either is reused. */
    const char *msg;
    size_t      msg_len;

    uint32_t  field_count;
    /* Which key fingerprints the fields above already hold: the gate on the
     * duplicate scan in text.c's add_field(), so a line with no repeat -- every
     * ordinary line -- pays a hash and a bit test instead of walking what it
     * has collected so far.
     *
     * It is cleared when field_count is seen at zero rather than trusted to be
     * reset alongside it, because the text parsers share one parsed_line and
     * text_detect() runs several of them over it in turn. Set-only, so it can
     * over-approximate but never miss: a stale bit costs the scan it was there
     * to avoid, and a missing one would cost a rejected batch. */
    uint64_t  key_bloom;
    /* Every field text.c added was under a plain name of its own
     * (record_name_is_plain), which is record_spec.keys_plain. Set again with
     * key_bloom when field_count is seen at zero, and cleared by any field
     * added under another name, here or by the pipeline; the JSON lifter
     * leaves it as parsed_line_reset() left it, false. */
    bool      keys_plain;
    /* Kept last, and deliberately outside parsed_line_reset()'s memset:
     * entries are written before field_count admits them, so the four
     * kilobytes here never need zeroing -- which was the single largest
     * per-line cost in the parse path, and is four rather than two only
     * because it is never touched. */
    log_field fields[PARSE_MAX_FIELDS];
} parsed_line;

/* Empties a parsed_line the cheap way: everything but the fields array,
 * which is only ever read up to field_count. */
/* A key's fingerprint: its length and its two end bytes, which is enough to
 * tell apart the keys one line carries -- and all a collision costs is the
 * scan that would have run unconditionally without it. Shared by both lifters
 * so that one parsed_line's bloom means the same thing whichever filled it. */
static inline uint64_t key_bloom_bit(const char *key, size_t key_len)
{
    unsigned h = (unsigned)key_len * 31u + (unsigned)(unsigned char)key[0] * 7u +
                 (unsigned)(unsigned char)key[key_len - 1];
    return UINT64_C(1) << (h & 63u);
}

static inline void parsed_line_reset(parsed_line *out)
{
    memset(out, 0, offsetof(parsed_line, fields));
}

void parse_config_defaults(json_parse_config *cfg);
void parse_config_index(json_parse_config *cfg);

/* Position of a key in a candidate list, or UINT32_MAX -- the priority the
 * configured order gives it. Shared so that every parser reading these lists
 * answers "which key wins" the same way. */
uint32_t parse_key_rank(const char *const *keys, uint32_t count, const char *key, size_t key_len);

/* A timestamp written as text: RFC 3339, or an epoch number whose magnitude
 * says its unit. Shared for the same reason. */
bool parse_ts_from_text(const char *s, size_t len, uint64_t *out_ns);

/* Reads a severity out of lifted fields, for a record no parser gave one:
 * a level or severity field whose value spells a level, else a status or
 * response_code carrying a three-digit HTTP status, mapped the way the
 * access parsers map their own. False leaves *out untouched. */
bool parse_severity_from_fields(const log_field *fields, uint32_t count, log_severity *out);

/* Attempts to lift structure out of one line. Returns false -- leaving *out
 * entirely empty, message included -- when the line is not a JSON object, when
 * parsing fails, or when parsing is disabled.
 *
 * Empty, and not "the line as the message": a parser that did not recognise
 * its input must not leave anything behind for the next one to trip over.
 * Filling in the message here once meant the text parsers saw a message
 * already present, decided theirs was a duplicate, and filed it under metadata
 * while the raw line travelled as the record. The caller supplies the fallback
 * when every parser has declined; see pipeline.c.
 *
 * `scratch` and `rendered` are working memory owned by the caller and both are
 * reset on entry -- but they are not the only backing store: a key or value
 * that needed no unescaping is borrowed from `line`, and so is the message
 * when the caller supplies it as the fallback. `line` therefore has to outlive
 * the parsed_line as far as the caller reads it, which record_new ends by
 * copying every one of them. */
bool parse_line(arena *scratch, buf *rendered, const json_parse_config *cfg, const char *line,
                size_t len, parsed_line *out);

#endif /* LOGAGENT_PARSE_H */
