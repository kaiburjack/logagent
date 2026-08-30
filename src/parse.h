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

#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <stdint.h>

#include "record.h"
#include "util.h"

/* Plenty for the key lists a configuration realistically names. */
#define PARSE_MAX_KEYS 16
/* Hard ceiling on fields lifted from one line, independent of configuration:
 * label cardinality is what kills a log backend, and one badly-behaved service
 * should not be able to do it. */
#define PARSE_MAX_FIELDS 64

typedef struct {
    bool enabled;

    /* Candidate key names, tried in order; the first one present wins. */
    const char *severity_keys[PARSE_MAX_KEYS];
    uint32_t    severity_key_count;
    const char *time_keys[PARSE_MAX_KEYS];
    uint32_t    time_key_count;
    const char *message_keys[PARSE_MAX_KEYS];
    uint32_t    message_key_count;

    /* Whether the remaining top-level members become record fields. Keys
     * consumed as message, time or severity are never lifted again. */
    bool     lift_fields;
    uint32_t max_fields;
    size_t   max_field_bytes; /* longer values are cut, with a "..." marker */
    size_t   max_line_bytes;  /* longer lines are not even offered to the parser */
} json_parse_config;

/* What a value that had to be shortened ends with, so a reader can tell a
 * truncated field from one that happened to be that length. Both parsing
 * paths use it: a value is cut on a code-point boundary and then marked. */
#define CUT_MARKER     "..."
#define CUT_MARKER_LEN 3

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
    /* Kept last, and deliberately outside parsed_line_reset()'s memset:
     * entries are written before field_count admits them, so the two
     * kilobytes here never need zeroing -- which was the single largest
     * per-line cost in the parse path. */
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
 * `scratch` and `rendered` are working memory owned by the caller; both are
 * reset on entry, and everything *out points at lives in one of them. */
bool parse_line(arena *scratch, buf *rendered, const json_parse_config *cfg, const char *line,
                size_t len, parsed_line *out);

#endif /* LOGAGENT_PARSE_H */
