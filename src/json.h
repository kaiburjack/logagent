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
 * NUL-terminated**. `len` is the only thing that says where one ends -- a JSON
 * string may contain a NUL, which is why the length is there at all.
 *
 * The parser is strict RFC 8259 with one deliberate exception: a string's
 * bytes are not checked for being valid UTF-8, and validation is left to
 * whoever escapes the value on the way out. Everything else the RFC forbids
 * is still refused -- a raw control byte inside a string included.
 */
#ifndef LOGAGENT_JSON_H
#define LOGAGENT_JSON_H

#include <stddef.h>
#include <stdint.h>
#include <string.h> /* memcpy/memcmp, for the jstr helpers at the foot of this file */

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

/* The value as a double. Converted on demand rather than when the number was
 * parsed: a log line's numbers are status codes and durations, `is_int` and
 * `i` answer nearly every question asked of them, and the only caller that
 * needs a double is a timestamp that was written with a fractional part. The
 * conversion is not cheap and was being paid for every number on every line.
 *
 * Only meaningful for a JSON_NUMBER; returns 0 for anything else. */
double json_number_double(const json_value *v);

/* Nesting deeper than this is refused rather than parsed: log lines are not a
 * place where 64 levels of nesting is anything but an attack or a bug. */
static constexpr int JSON_MAX_DEPTH = 64;

/* Parses one complete value. Returns nullptr on any malformed input, including
 * trailing bytes after the value. Nothing is allocated outside `a`. */
json_value *json_parse(arena *a, const char *text, size_t len);

/* Convenience for the overwhelmingly common case: a log line is only
 * interesting when it is a JSON *object*. Returns nullptr otherwise. */
json_value *json_parse_object(arena *a, const char *text, size_t len);

const json_value *json_object_get(const json_value *v, const char *key);

/* ------------------------------------------------------------ scanning --
 *
 * The log-line path does not need a tree. It walks an object's members once,
 * lifting each as it goes, and a tree built first is a node per value and a
 * slot per member allocated, linked, and read back in the order they were
 * written. The scanner hands over the same members in the same order with no
 * node at all: the key and a scalar value as spans, decoded into the arena
 * only when an escape made that necessary, exactly as the tree's would be.
 * A nested value is the one thing it parses as a tree -- that value alone --
 * so a consumer that renders it sees what it always saw.
 *
 * Malformed input is reported where it is met, which can be after members
 * have been handed over; the consumer discards what it lifted, and treats
 * the line as it would have had the tree refused it. */
typedef struct {
    arena      *a;
    const char *s;
    size_t      len;
    size_t      i;
    bool        failed;
    /* Storage the next value_new() takes instead of allocating its own, so an
     * object's member and that member's value come out of one arena_alloc
     * rather than two. Set immediately before the parse_value() that should
     * use it and cleared by whoever set it, so it can never be inherited by a
     * recursive call that did not ask for it. */
    json_value *pending;
    bool        open;  /* between the braces */
    bool        first; /* no member handed over yet */
    /* The last sixteen bytes of the text, from pad_at, and zeros after them:
     * what the scan's sixteen-byte loads read instead of the text where the
     * text has fewer than sixteen left. See json_scan_begin(). */
    size_t pad_at;
    char   pad[32];
} json_scan;

typedef struct {
    json_kind   kind; /* JSON_OBJECT or JSON_ARRAY: `nested` holds the value */
    /* The text: a string decoded, a number as written, "true", "false" or
     * "null"; nullptr for a nested value. Not terminated. */
    const char *s;
    size_t      len;
    bool        b;      /* JSON_BOOL */
    bool        is_int; /* JSON_NUMBER: no '.', 'e' or 'E', and it fit */
    int64_t     i;      /* JSON_NUMBER, when is_int */
    const json_value *nested;
} json_scalar;

/* Opens a scan over an object. False when the text, after leading blanks, is
 * not an opening brace: the same cheap rejection json_parse_object makes. */
bool json_scan_begin(json_scan *sc, arena *a, const char *text, size_t len);

/* The next member: 1 with the key and value filled in; 0 at the closing brace
 * of a well-formed object with nothing after it; -1 for malformed input. */
int json_scan_next(json_scan *sc, const char **key, size_t *key_len, json_scalar *val);

/* A member as a batch hands it over. */
typedef struct {
    const char *key;
    size_t      key_len;
    json_scalar val;
} json_scan_member;

/* Up to `max` members at once, max at least one, and *count says how many:
 * one pass of the scan's loop for all of them, its place in the text held in
 * a register from member to member rather than stored and loaded again for
 * each, which is what the log-line path wants. 1 when the batch filled and
 * more may follow; 0 when the object closed with nothing after it; -1 for
 * malformed input, met after the *count members before it. */
int json_scan_batch(json_scan *sc, json_scan_member *restrict out, uint32_t max, uint32_t *count);

/* A number's text as a double; see json_number_double. */
double json_number_text_double(const char *raw, size_t raw_len);

/* Writes a value back out in compact form. Used to render a nested object or
 * array that was lifted out of a log line as a single field value. */
int json_write(buf *b, const json_value *v);

/* Appends "key":value pairs helpers used when building request bodies. */
int json_write_string(buf *b, const char *s, size_t len);

/* ------------------------------------------------------------- borrowed -- */

/* A string as the parser hands it over: borrowed from the parsed bytes and
 * *not* terminated, so the length is the only thing that says where it ends.
 * That is the contract at the top of this file, and these are the helpers that
 * let it survive contact with code that wants C strings -- so that a label or
 * a name carrying a NUL, which JSON permits and an apiserver will hand over
 * verbatim, cannot be silently cut at it either. */
typedef struct {
    const char *s;
    size_t      len;
} jstr;

static inline jstr jstr_of(const json_value *v)
{
    if (v && v->kind == JSON_STRING)
        return (jstr){ v->u.str.s, v->u.str.len };
    return (jstr){ nullptr, 0 };
}

/* Copies into a fixed buffer and terminates it. False when there is nothing
 * there or it does not fit -- which for a UID or a resourceVersion means the
 * object is not one we can use. */
static inline bool jstr_copy(char *dst, size_t cap, jstr s)
{
    if (!s.s || s.len == 0 || s.len >= cap)
        return false;
    memcpy(dst, s.s, s.len);
    dst[s.len] = '\0';
    return true;
}

static inline bool jstr_eq(jstr s, const char *lit, size_t lit_len)
{
    return s.s && s.len == lit_len && memcmp(s.s, lit, lit_len) == 0;
}

#define JSTR_IS(s, lit) jstr_eq((s), "" lit, sizeof(lit) - 1)

/* Whether a borrowed string equals a C string. nullptr matches only nullptr. */
static inline bool jstr_same(jstr s, const char *c)
{
    if (!c)
        return s.s == nullptr;
    if (!s.s)
        return false;
    return strlen(c) == s.len && memcmp(c, s.s, s.len) == 0;
}

/* A heap copy, terminated, or nullptr for an absent string. */
char *jstr_dup(jstr s);

#endif /* LOGAGENT_JSON_H */
