/* json.h -- a JSON parser and writer sized for a log agent.
 *
 * Two jobs, both on the hot path:
 *
 *   - lifting fields out of application log lines that happen to be JSON, at
 *     whatever rate the node produces them;
 *   - later, parsing apiserver watch frames and building Cloud Logging request
 *     bodies.
 *
 * So: a DOM, but allocated entirely from a caller-supplied arena that is reset
 * between lines rather than freed piecewise. Numbers keep their original text
 * alongside the parsed value, because a nanosecond timestamp does not survive
 * a round trip through a double and a lifted field should reach the sink
 * looking the way the application wrote it.
 *
 * Strings and number text are *borrowed*: they point into the bytes that were
 * parsed, which must outlive the value. Nothing is copied for them, which on
 * the log-line path is an allocation and a memcpy per key and per value that
 * the caller was about to copy again anyway. The one exception is a string
 * that carried escapes, whose decoded bytes exist nowhere else and go into the
 * arena; a consumer cannot tell which it is holding and must not care.
 *
 * The consequence, and it is the whole contract: **a string is not
 * NUL-terminated**. `len` is the only thing that says where one ends. That was
 * already the rule -- a JSON string may contain a NUL, which is why the length
 * has always been there -- and it is now the rule with teeth.
 *
 * The parser is strict RFC 8259 with one deliberate exception: it accepts any
 * byte in a string, valid UTF-8 or not, and leaves validation to whoever
 * escapes the value on the way out.
 */
#ifndef LOGAGENT_JSON_H
#define LOGAGENT_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util.h"

typedef enum {
    JSON_NULL,
    JSON_BOOL,
    JSON_NUMBER,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT,
} json_kind;

typedef struct json_value  json_value;
typedef struct json_member json_member;

struct json_member {
    const char  *key;
    size_t       key_len;
    json_value  *value;
    json_member *next;
};

struct json_value {
    json_kind kind;
    union {
        bool b;
        struct {
            /* Exactly as it appeared in the input, and borrowed from it:
             * not NUL-terminated either. */
            const char *raw;
            size_t      raw_len;
            int64_t     i;
            bool        is_int; /* no '.', 'e' or 'E', and it fit in int64_t */
        } num;
        struct {
            /* Unescaped, and NOT NUL-terminated: borrowed from the parsed
             * text, or in the arena if it had to be decoded. Either way `len`
             * is what says where it ends. */
            const char *s;
            size_t      len;
        } str;
        struct {
            json_value **items;
            uint32_t     count;
            uint32_t     cap;
        } arr;
        struct {
            json_member *first;
            json_member *last;
            uint32_t     count;
        } obj;
    } u;
};

/* Nesting deeper than this is refused rather than parsed: log lines are not a
 * place where 64 levels of nesting is anything but an attack or a bug. */
/* The value as a double. Converted on demand rather than when the number was
 * parsed: a log line's numbers are status codes and durations, `is_int` and
 * `i` answer nearly every question asked of them, and the only caller that
 * needs a double is a timestamp that was written with a fractional part. The
 * conversion is not cheap and was being paid for every number on every line.
 *
 * Only meaningful for a JSON_NUMBER; returns 0 for anything else. */
double json_number_double(const json_value *v);

#define JSON_MAX_DEPTH 64

/* Parses one complete value. Returns NULL on any malformed input, including
 * trailing bytes after the value. Nothing is allocated outside `a`. */
json_value *json_parse(arena *a, const char *text, size_t len);

/* Convenience for the overwhelmingly common case: a log line is only
 * interesting when it is a JSON *object*. Returns NULL otherwise. */
json_value *json_parse_object(arena *a, const char *text, size_t len);

const json_value *json_object_get(const json_value *v, const char *key);

/* Writes a value back out in compact form. Used to render a nested object or
 * array that was lifted out of a log line as a single field value. */
int json_write(buf *b, const json_value *v);

/* Appends "key":value pairs helpers used when building request bodies. */
int json_write_string(buf *b, const char *s, size_t len);

#endif /* LOGAGENT_JSON_H */
