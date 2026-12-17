/* record.h -- one log entry on its way to the sinks.
 *
 * Immutable once built and reference counted: routing may send one record to
 * several sinks, each retrying on its own schedule. The message and lifted
 * fields live inline after the header, so a record is one allocation.
 *
 *      +--------+------------------+----------------------------------+
 *      | header | message bytes    | key_len val_len key val  ...      |
 *      +--------+------------------+----------------------------------+
 *                                   \___ one entry per lifted field __/
 *
 * Dropping the last reference acknowledges the record to its source, which
 * lets the checkpoint advance, whether it was delivered, dropped by a route or
 * discarded on shutdown.
 */
#ifndef LOGAGENT_RECORD_H
#define LOGAGENT_RECORD_H

#include <string.h>
#include <stddef.h>
#include <stdint.h>

#include "cri.h"
#include "source.h"

/* Ordered least to most severe, so a minimum-severity filter is a comparison.
 * Names follow Cloud Logging. One byte wide, like log_stream, to keep
 * `record` small; sinks write the name, never the number. */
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

/* What the agent did to an entry, under one name in every sink (Loki
 * structured metadata, Cloud Logging labels, Elasticsearch log.*). The config
 * binder also refuses these as promoted field names. */
#define RECORD_MARK_TRUNCATED   "truncated"
#define RECORD_MARK_REASSEMBLED "reassembled"
#define RECORD_MARK_JOINED      "joined_lines"

/* Maps common spellings ("warn", "WARNING", "err", "critical", "panic",
 * syslog's 0-7, Cloud Logging's 0/100/200/...) onto the enum. Returns false
 * for unrecognised text, which means no severity, not INFO. */
bool log_severity_parse(const char *s, size_t len, log_severity *out);

/* Whether a lifted value is JSON null. Fields are stored as text, so null is
 * the four bytes "null", and a string "null" looks the same. Sinks that have
 * a null write one; sinks whose values are strings omit the field. */
static inline bool log_field_is_null(const char *val, size_t val_len)
{
    return val_len == 4 && memcmp(val, "null", 4) == 0;
}

/* A key/value pair lifted from a structured line. Both sides carry a length:
 * a JSON string may contain a NUL. */
typedef struct {
    const char *key;
    uint32_t    key_len;
    const char *val;
    uint32_t    val_len;
} log_field;

/* A plain name: a lowercase letter, then lowercase letters, digits and
 * underscores, at most RECORD_PLAIN_MAX bytes. Every sink accepts it as is,
 * so the keys of a record with keys_plain set need no checks. */
static constexpr size_t RECORD_PLAIN_MAX = 64;

static inline bool record_name_is_plain(const char *k, size_t len)
{
    if (len == 0 || len > RECORD_PLAIN_MAX || k[0] < 'a' || k[0] > 'z')
        return false;
    for (size_t i = 1; i < len; i++)
        if (!((k[i] >= 'a' && k[i] <= 'z') || (k[i] >= '0' && k[i] <= '9') || k[i] == '_'))
            return false;
    return true;
}

typedef struct {
    uint32_t   refs;
    uint32_t   msg_len;
    uint32_t   blob_len; /* bytes of field storage following the message */
    uint32_t   line_count;
    uint64_t   ts_ns;
    uint64_t   seq; /* in-flight slot in src's ring */
    /* Where this record ended in its file. Copied, not read from the ring
     * slot: a truncation resets the slot, which would give every queued record
     * the same offset, and a sink that deduplicates would keep only one. */
    uint64_t   end_offset;
    /* The runtime's time on the first line, folded to 32 bits (record_stamp).
     * With end_offset it tells this record from another that ended at the
     * same offset, after the file was truncated or its inode reused. The same
     * record read again, in any run, gets the same stamp. */
    uint32_t   stamp;
    /* When it was read, in loop milliseconds cut to 32 bits; sink delay is
     * measured from it. Compared by difference, valid for 49 days. */
    uint32_t   read_ms;
    source    *src;
    log_stream   stream;
    log_severity severity;
    uint16_t   field_count;
    bool       truncated;   /* the entry hit the size cap and was cut */
    bool       reassembled; /* rebuilt from CRI partial lines */
    bool       joined;      /* several physical lines joined into one entry */
    /* A parser named the message, rather than the whole line standing in.
     * Otherwise the message repeats the lifted fields, and a sink sending both
     * sends the line twice. Not "a parser matched": a JSON object with no
     * message key matches but keeps the whole line as its message. */
    bool       msg_parsed;
    /* The fields are not the whole line: see parsed_line.lift_incomplete. */
    bool       lift_incomplete;
    /* Every field's key is a plain name (record_name_is_plain), as when a
     * text parser lifted under its own names (record_spec.keys_plain). */
    bool       keys_plain;
    char       msg[];
} record;

typedef struct {
    source      *src;
    uint64_t     seq;        /* must come from a successful source_track() */
    uint64_t     end_offset; /* file offset just past this record's last byte */
    uint64_t     ts_ns;
    /* The runtime's time on the first line; ts_ns may instead be a time the
     * line states. 0 means use ts_ns. */
    uint64_t     stamp_ns;
    uint32_t     read_ms;
    log_stream   stream;
    log_severity severity;
    const char  *msg;
    size_t       msg_len;
    bool         truncated;
    bool         reassembled;
    bool         joined;
    bool         msg_parsed;
    bool         lift_incomplete;
    /* Every key in `fields` is a plain name (parsed_line.keys_plain). False
     * is always safe. */
    bool         keys_plain;
    uint32_t     line_count;

    const log_field *fields;
    uint32_t         field_count;
} record_spec;

/* A time folded to 32 bits for record.stamp; two different times collide
 * once in four billion. */
static inline uint32_t record_stamp(uint64_t ns)
{
    return (uint32_t)((ns * 0x9e3779b97f4a7c15ull) >> 32);
}

/* Takes a reference on spec->src. Returns nullptr if allocation fails. */
record *record_new(const record_spec *spec);

void record_ref(record *r);
void record_release(record *r);

/* Drops a reference without acknowledging the source, for records neither
 * delivered nor dropped (a sink torn down with a full queue): the position
 * must not advance past them, so a restart reads them again. */
void record_abandon(record *r);

/* Field iteration. Fields keep the order they had in the source document. */
typedef struct {
    const char *p;
    const char *end;
} record_field_iter;

void record_fields_begin(const record *r, record_field_iter *it);
bool record_field_next(record_field_iter *it, log_field *out);

/* Bytes and count held by live records, for the memory budget and metrics. */
uint64_t record_live_bytes(void);
uint64_t record_live_count(void);

/* Accounted footprint of one record. */
size_t record_footprint(const record *r);

/* With musl, released records' blocks are kept for reuse, 256 KB at most (see
 * record.c). The checkpoint timer calls record_cache_trim() each interval. */
void     record_cache_trim(void);
uint64_t record_cache_bytes(void); /* bytes in kept blocks, for the tests */
/* For tests, on glibc too: empties the cache and turns it on or off. Returns
 * false and does nothing while any record is live, since a block taken one
 * way would be given back the other. */
bool record_cache_use(bool on);

#endif /* LOGAGENT_RECORD_H */
