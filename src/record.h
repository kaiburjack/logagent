/* record.h -- one log entry on its way to the sinks.
 *
 * A record is immutable once built and reference counted, because routing may
 * send the same entry to more than one sink and each sink retries on its own
 * schedule. Everything variable-length lives inline after the header -- the
 * message bytes, then the fields lifted out of a JSON payload -- so a record
 * is exactly one allocation no matter how many fields it carries.
 *
 *      +--------+------------------+----------------------------------+
 *      | header | message bytes    | key_len val_len key val  ...      |
 *      +--------+------------------+----------------------------------+
 *                                   \___ one entry per lifted field __/
 *
 * Dropping the last reference is also what acknowledges the record to its
 * source, which is what lets the checkpoint advance. That covers every way a
 * record can end: delivered, dropped by a routing rule, or discarded on
 * shutdown.
 */
#ifndef LOGAGENT_RECORD_H
#define LOGAGENT_RECORD_H

#include <string.h>
#include <stddef.h>
#include <stdint.h>

#include "cri.h"
#include "source.h"

/* Ordered least to most severe, so a minimum-severity filter is a comparison.
 * The names are the ones Cloud Logging uses, which is also close enough to
 * what Loki and everyone else expect.
 *
 * A byte wide, together with log_stream, because both are fields of `record`
 * below and that struct is the one the agent holds most of: two int-sized
 * enums for ten values between them cost eight bytes of every record in the
 * queue once the padding either side is counted. Eight values here and two
 * there, and nothing serialises either as a fixed width -- the sinks all
 * write the name, not the number. */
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

/* What the agent had to do to produce an entry, under the names every sink
 * that carries them uses -- Loki's structured metadata, Cloud Logging's entry
 * labels, and Elasticsearch's log.* -- so that "which of these was truncated"
 * is one question wherever it is asked.
 *
 * Named here rather than spelled in each sink because two of them are also
 * names a *promoted* field could be given, and the configuration binder has to
 * know which names are already taken before any sink exists. Three copies of a
 * string is how the binder's list and the encoder's list come to disagree. */
#define RECORD_MARK_TRUNCATED   "truncated"
#define RECORD_MARK_REASSEMBLED "reassembled"
#define RECORD_MARK_JOINED      "joined_lines"

/* Maps the spellings applications actually use -- "warn", "WARNING", "err",
 * "critical", "panic", syslog's 0-7, and Cloud Logging's 0/100/200/... -- onto
 * the enum. Returns false when the text means nothing recognisable, which is
 * treated as "no severity" rather than as INFO. */
bool log_severity_parse(const char *s, size_t len, log_severity *out);

/* A key/value pair lifted out of a structured log line. Both sides carry an
 * explicit length: a JSON string can legitimately contain a NUL. */
/* Whether a lifted value is the JSON null the source line stated.
 *
 * The field store keeps text and not types: a null is lifted as these four
 * bytes exactly as a boolean is lifted as "true". Sinks that can say null say
 * it; sinks whose values are strings by protocol leave the field out instead,
 * because a value nobody has is not the text "null" -- it is nothing.
 *
 * A string whose text is exactly "null" is caught by this too. Once lifted the
 * two are the same four bytes, which is the same trade the numeric recogniser
 * already makes and is worth making the same way in one place. */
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

/* A plain name: a lowercase letter, then lowercase letters, digits and
 * underscores, at most RECORD_PLAIN_MAX bytes. Every sink takes one as it is
 * -- a label name, a field name, valid UTF-8 -- so a record whose keys are all
 * plain (record.keys_plain) has none of them looked at again. */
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
    /* Where this record ended in its file. Copied rather than looked up: a
     * truncation resets the ring slot it would otherwise be read back from,
     * which would collapse every record queued at that moment onto the same
     * offset -- and a sink that deduplicates on identity would then keep one
     * of them. */
    uint64_t   end_offset;
    /* The runtime's time on the record's first line, folded to 32 bits
     * (record_stamp): with end_offset, what tells this record from another
     * that ended at the same offset of the same file -- one written after the
     * file was cut back in place, or into another file given the same inode.
     * Read again, from any run, the record has the same one. */
    uint32_t   stamp;
    /* When it was read, in the loop's milliseconds cut to 32 bits: what a
     * sink's delay is measured from. Compared by difference, which holds for
     * forty-nine days of waiting. In what was padding. */
    uint32_t   read_ms;
    source    *src;
    log_stream   stream;
    log_severity severity;
    uint16_t   field_count;
    bool       truncated;   /* the entry hit the size cap and was cut */
    bool       reassembled; /* rebuilt from CRI partial lines */
    bool       joined;      /* several physical lines joined into one entry */
    /* A parser named this message, rather than the whole line standing in for
     * one. Both are text and msg cannot tell them apart, but they are
     * different things to a sink: when a parser lifted thirty fields and named
     * no message, the message *is* those fields written out again, and sending
     * both sends the line twice.
     *
     * Note that this is not "a parser matched". A JSON object with no message
     * key is matched, lifted, and still has the whole line as its message --
     * which is precisely the case worth telling apart. */
    bool       msg_parsed;
    /* The fields are not the whole line: see parsed_line.lift_incomplete. */
    bool       lift_incomplete;
    /* Every field's key is a plain name (record_name_is_plain): a line a text
     * parser lifted under its own names (record_spec.keys_plain). In what
     * was padding. */
    bool       keys_plain;
    char       msg[];
} record;

typedef struct {
    source      *src;
    uint64_t     seq;        /* must come from a successful source_track() */
    uint64_t     end_offset; /* file offset just past this record's last byte */
    uint64_t     ts_ns;
    /* The runtime's time on the first line, which ts_ns need not be: a time
     * the line states is believed over it. 0 takes ts_ns. */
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
    /* Every key in `fields` is a plain name, proven where it was written:
     * parsed_line.keys_plain. False is always correct. */
    bool         keys_plain;
    uint32_t     line_count;

    const log_field *fields;
    uint32_t         field_count;
} record_spec;

/* Takes a reference on spec->src. Returns nullptr if allocation fails. */
/* A time folded to the 32 bits a record keeps of it: two different times
 * share a fold once in four billion. */
static inline uint32_t record_stamp(uint64_t ns)
{
    return (uint32_t)((ns * 0x9e3779b97f4a7c15ull) >> 32);
}

record *record_new(const record_spec *spec);

void record_ref(record *r);
void record_release(record *r);

/* Drops a reference without settling the source. For records abandoned
 * rather than decided about -- a sink torn down with its queue still full --
 * so that the position does not advance past bytes nothing delivered. */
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

/* Released records' blocks are kept for the next records where the allocator
 * is musl's, a quarter of a megabyte at most; see record.c. The trim closes
 * an interval, and is the checkpoint timer's to call. */
void     record_cache_trim(void);
uint64_t record_cache_bytes(void); /* what the kept blocks take, for the tests */
/* For the tests, on glibc as well: empties the cache and turns it on or off.
 * Refused, and false, while any record is live -- a block taken one way
 * would be given back the other. */
bool record_cache_use(bool on);

#endif /* LOGAGENT_RECORD_H */
