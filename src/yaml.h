/* yaml.h -- the YAML subset that logagent reads its config from.
 *
 * The parser supports the parts of YAML that config files use:
 *
 *   key: value                 maps, by indentation
 *   - item                     sequences, by indentation
 *   { a: 1, b: 2 }             flow maps, on one line
 *   [ x, y, z ]                flow sequences, on one line
 *   "quoted"  'quoted'         quoted scalars, with \-escapes in double quotes
 *   # comment                  to end of line, outside quotes
 *
 * A quoted scalar has the same value as its text without quotes. Quotes are
 * only needed for text that a plain scalar cannot hold: ` #`, `: `, a leading
 * quote, `{` or `[`. So "true" is still true where a boolean is expected.
 *
 * Not supported: anchors and aliases, tags, multiple documents, block scalars
 * (| and >), complex keys, and flow collections over several lines. A tab in
 * the indentation is an error, so that a file cannot parse differently from
 * how it looks.
 *
 * All memory comes from the caller's arena. Nothing in this module frees.
 */
#ifndef LOGAGENT_YAML_H
#define LOGAGENT_YAML_H

#include <stddef.h>
#include <stdint.h>

#include "util.h"

typedef enum {
    YAML_SCALAR,
    YAML_MAP,
    YAML_SEQ,
} yaml_kind;

typedef struct yaml_node yaml_node;
typedef struct yaml_pair yaml_pair;

struct yaml_pair {
    const char *key;
    yaml_node  *value;
    yaml_pair  *next;
    int         line;
    bool        used; /* set by yaml_map_get(), to find unknown keys */
};

struct yaml_node {
    yaml_kind kind;
    int       line;
    union {
        struct {
            const char *s;
            size_t      len;
        } scalar;
        struct {
            yaml_pair *first;
            yaml_pair *last;
            uint32_t   count;
        } map;
        struct {
            yaml_node **items;
            uint32_t    count;
            uint32_t    cap;
        } seq;
    } u;
};

static constexpr int YAML_ERROR_MAX = 192;

typedef struct {
    char msg[YAML_ERROR_MAX];
    int  line; /* 1-based, or 0 if the error is not on one line */
} yaml_error;

/* Parses a whole document. On failure, returns nullptr and fills err. An
 * empty or comment-only document gives an empty map. */
yaml_node *yaml_parse(arena *a, const char *text, size_t len, yaml_error *err);

/* yaml_map_get() returns the value of key in map n, or nullptr, and marks the
 * pair used. yaml_unused_key() then finds the first pair of n that no caller
 * looked up, so that a misspelled key fails at startup. It checks n only, not
 * the maps nested in it. */
yaml_node *yaml_map_get(yaml_node *n, const char *key);
bool       yaml_unused_key(const yaml_node *n, const char **out_key, int *out_line);

/* Scalar conversions. Each returns false and leaves *out unchanged if the
 * node is not a scalar or its text does not convert. */
bool yaml_as_string(const yaml_node *n, const char **out);
bool yaml_as_bool(const yaml_node *n, bool *out);
bool yaml_as_u64(const yaml_node *n, uint64_t *out);
bool yaml_as_size(const yaml_node *n, uint64_t *out);      /* "64KB" -> bytes */
bool yaml_as_duration(const yaml_node *n, uint64_t *out);  /* "5s" -> ms */

const char *yaml_kind_name(yaml_kind k);

#endif /* LOGAGENT_YAML_H */
