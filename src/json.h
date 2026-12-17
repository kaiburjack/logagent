/* json.h -- a JSON parser and writer for log lines and apiserver frames.
 *
 * A DOM allocated from a caller's arena, reset between lines. Numbers keep
 * their original text, so nanosecond timestamps and lifted fields reach the
 * sink as written.
 *
 * Strings and number text are borrowed from the parsed bytes, which must
 * outlive the value; only a string with escapes is decoded into the arena.
 * **A string is not NUL-terminated**: `len` says where it ends, and a JSON
 * string may contain a NUL.
 *
 * Strict RFC 8259, except that strings are not checked for valid UTF-8;
 * whoever escapes the value on output validates it.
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
            /* As written in the input, borrowed; not NUL-terminated. */
            const char *raw;
            size_t      raw_len;
            int64_t     i;
            bool        is_int; /* no '.', 'e' or 'E', and it fit in int64_t */
        } num;
        struct {
            /* Unescaped; borrowed, or in the arena if decoded. Not
             * NUL-terminated. */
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

/* A JSON_NUMBER as a double, converted on demand (it is costly and rarely
 * needed); 0 for any other kind. */
double json_number_double(const json_value *v);

/* Deeper nesting is refused. */
static constexpr int JSON_MAX_DEPTH = 64;

/* Parses one complete value. nullptr on malformed input, including trailing
 * bytes. Allocates only from `a`. */
json_value *json_parse(arena *a, const char *text, size_t len);

/* As json_parse, but nullptr unless the value is an object. */
json_value *json_parse_object(arena *a, const char *text, size_t len);

const json_value *json_object_get(const json_value *v, const char *key);

/* ------------------------------------------------------------ scanning --
 *
 * For the log-line path: an object's members in order, without building a
 * tree. Keys and scalars are spans, decoded into the arena only for escapes,
 * as in the tree. A nested value is parsed as a tree.
 *
 * Malformed input is reported when reached, possibly after members were
 * handed over; the consumer then discards them. */
typedef struct {
    arena      *a;
    const char *s;
    size_t      len;
    size_t      i;
    bool        failed;
    /* Storage the next value_new() uses instead of allocating, so a member
     * and its value share one allocation. Set just before parse_value() and
     * cleared by the setter after it, so no other call inherits it. */
    json_value *pending;
    bool        open;  /* between the braces */
    bool        first; /* no member handed over yet */
    /* The text's last sixteen bytes (from pad_at), then zeros: read by the
     * 16-byte loads where fewer than sixteen bytes of text remain. */
    size_t pad_at;
    char   pad[32];
} json_scan;

typedef struct {
    json_kind   kind; /* JSON_OBJECT or JSON_ARRAY: `nested` holds the value */
    /* A decoded string, a number as written, "true", "false" or "null";
     * nullptr for a nested value. Not terminated. */
    const char *s;
    size_t      len;
    bool        b;      /* JSON_BOOL */
    bool        is_int; /* JSON_NUMBER: no '.', 'e' or 'E', and it fit */
    int64_t     i;      /* JSON_NUMBER, when is_int */
    const json_value *nested;
} json_scalar;

/* Opens a scan over an object. False when the text, after leading blanks,
 * does not start with '{'. */
bool json_scan_begin(json_scan *sc, arena *a, const char *text, size_t len);

/* The next member: 1 with the key and value filled in; 0 at the closing brace
 * of a well-formed object with nothing after it; -1 for malformed input. */
int json_scan_next(json_scan *sc, const char **key, size_t *key_len, json_scalar *val);

/* One member of a batch. */
typedef struct {
    const char *key;
    size_t      key_len;
    json_scalar val;
} json_scan_member;

/* Up to `max` (at least one) members into `out`; *count says how many.
 * Returns 1 when the batch filled and more may follow, 0 when the object
 * closed with nothing after it, -1 on malformed input (after *count good
 * members). */
int json_scan_batch(json_scan *sc, json_scan_member *restrict out, uint32_t max, uint32_t *count);

/* A number's text as a double; see json_number_double. */
double json_number_text_double(const char *raw, size_t raw_len);

/* Writes a value in compact form, such as a nested value lifted as one
 * field. */
int json_write(buf *b, const json_value *v);

/* Writes s as a quoted, escaped JSON string. */
int json_write_string(buf *b, const char *s, size_t len);

/* ------------------------------------------------------------- borrowed -- */

/* A borrowed, unterminated string, with helpers for code that wants C
 * strings, so that a value containing a NUL is never cut short. */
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

/* Copies into a fixed buffer and terminates it. False when empty, absent or
 * too long. */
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
