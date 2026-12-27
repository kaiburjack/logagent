#ifndef LOGAGENT_JSON_H
#define LOGAGENT_JSON_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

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
            const char *raw;
            size_t      raw_len;
            int64_t     i;
            bool        is_int;
        } num;
        struct {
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

double json_number_double(const json_value *v);

static constexpr int JSON_MAX_DEPTH = 64;

json_value *json_parse(arena *a, const char *text, size_t len);

json_value *json_parse_object(arena *a, const char *text, size_t len);

typedef struct {
    buf   partial;
    arena events;
} json_lines;

typedef bool json_event_fn(void *ud, const json_value *event);

void json_lines_init(json_lines *lines);
void json_lines_reset(json_lines *lines);
void json_lines_free(json_lines *lines);
bool json_lines_feed(json_lines *lines, const char *data, size_t len, size_t max_frame,
                     json_event_fn *accept, void *ud);

const json_value *json_object_get(const json_value *v, const char *key);

typedef struct {
    size_t   at;
    uint64_t bits;
} json_special;

typedef struct {
    arena       *a;
    const char  *s;
    size_t       len;
    size_t       i;
    bool         failed;
    json_value  *pending;
    bool         open;
    bool         first;
    bool         nested_as_text;
    json_special special;
} json_scan;

typedef struct {
    json_kind   kind;
    const char *s;
    size_t      len;
    bool        b;
    bool        is_int;
    int64_t     i;
    const json_value *nested;
} json_scalar;

bool json_scan_begin(json_scan *sc, arena *a, const char *text, size_t len);

int json_scan_next(json_scan *sc, const char **key, size_t *key_len, json_scalar *val);

typedef struct {
    const char *key;
    size_t      key_len;
    json_scalar val;
} json_scan_member;

int json_scan_batch(json_scan *sc, json_scan_member *restrict out, uint32_t max, uint32_t *count);

typedef struct {
    char    text[44];
    uint8_t len;
} json_key_prefix;

bool json_key_prefix_init(json_key_prefix *prefix, const char *key, size_t len, bool first);

int json_scan_prefixed(json_scan *sc, json_scan_member *restrict out, uint32_t max, uint32_t *count,
                       const json_key_prefix *prefixes, uint32_t expected, uint32_t *matched);

double json_number_text_double(const char *raw, size_t raw_len);

int json_write(buf *b, const json_value *v);

int json_write_string(buf *b, const char *s, size_t len);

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

static inline bool jstr_same(jstr s, const char *c)
{
    if (!c)
        return s.s == nullptr;
    if (!s.s)
        return false;
    return strlen(c) == s.len && memcmp(c, s.s, s.len) == 0;
}

char *jstr_dup(jstr s);

#endif
