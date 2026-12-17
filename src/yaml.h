/* yaml.h -- the YAML subset logagent reads its config from.
 *
 * It implements the part of YAML people write in config files:
 *
 *   key: value                 maps, by indentation
 *   - item                     sequences, by indentation
 *   { a: 1, b: 2 }             flow maps, on one line
 *   [ x, y, z ]                flow sequences, on one line
 *   "quoted"  'quoted'         quoted scalars, with \-escapes in double quotes
 *   # comment                  to end of line, outside quotes
 *
 * A quoted scalar means the same as the text unquoted; quoting only lets it
 * hold what a plain one cannot (` #`, `: `, a leading quote, `{` or `[`).
 * "true" is true where a boolean is expected.
 *
 * Not supported: anchors and aliases, tags, multiple documents, block scalars
 * (| and >), complex keys, multi-line flow collections. Tabs are an error, so
 * a tab-indented file cannot parse differently from how it looks.
 *
 * Everything is allocated from the caller's arena; nothing here frees.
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
    bool        used; /* set by yaml_map_get, so unknown keys can be reported */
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
    int  line; /* 1-based; 0 when the problem is not tied to a line */
} yaml_error;

/* Parses a whole document. Returns nullptr and fills err on failure. An empty
 * or comment-only document gives an empty map. */
yaml_node *yaml_parse(arena *a, const char *text, size_t len, yaml_error *err);

/* Map lookup; marks the pair used. yaml_unused_key() then finds keys the
 * config never asked for, so a typo fails at startup. */
yaml_node *yaml_map_get(yaml_node *n, const char *key);
bool       yaml_unused_key(const yaml_node *n, const char **out_key, int *out_line);

/* Scalar conversions. Each returns false, leaving *out alone, if the node is
 * the wrong kind or the text does not convert. */
bool yaml_as_string(const yaml_node *n, const char **out);
bool yaml_as_bool(const yaml_node *n, bool *out);
bool yaml_as_u64(const yaml_node *n, uint64_t *out);
bool yaml_as_size(const yaml_node *n, uint64_t *out);      /* "64KB" -> bytes */
bool yaml_as_duration(const yaml_node *n, uint64_t *out);  /* "5s" -> milliseconds */

const char *yaml_kind_name(yaml_kind k);

#endif /* LOGAGENT_YAML_H */
