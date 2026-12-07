/* yaml.h -- the YAML subset logagent configures itself from.
 *
 * Full YAML is a large specification with a number of famously surprising
 * corners. A log agent needs a config file, not a data-interchange format, so
 * this parser implements the part people actually write:
 *
 *   key: value                 maps, by indentation
 *   - item                     sequences, by indentation
 *   { a: 1, b: 2 }             flow maps, on one line
 *   [ x, y, z ]                flow sequences, on one line
 *   "quoted"  'quoted'         quoted scalars, with \-escapes in double quotes
 *   # comment                  to end of line, outside quotes
 *
 * A quoted scalar is read exactly as the same text unquoted would be: quoting
 * lets a scalar hold what a plain one cannot (a ` #`, a `: `, a leading quote,
 * `{` or `[`), and nothing more. "true" is true where a boolean is asked for.
 *
 * Deliberately absent: anchors and aliases, tags, multiple documents, block
 * scalars (| and >), complex keys, and multi-line flow collections. Tabs are
 * rejected outright rather than guessed at, because a tab-indented file that
 * parses "successfully" but differently from what the author saw is worse than
 * an error.
 *
 * Everything is allocated from a caller-supplied arena and lives exactly as
 * long as that arena. Nothing here frees.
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

/* Parses a whole document. Returns nullptr and fills err on failure. An empty or
 * comment-only document yields an empty map rather than nullptr, so callers can
 * treat "no config" and "empty config" identically. */
yaml_node *yaml_parse(arena *a, const char *text, size_t len, yaml_error *err);

/* Map lookup. Marks the pair used; yaml_unused_key() then reports anything the
 * config binder never asked for, which is how typos become startup errors
 * instead of silently ignored settings. */
yaml_node *yaml_map_get(yaml_node *n, const char *key);
bool       yaml_unused_key(const yaml_node *n, const char **out_key, int *out_line);

/* Scalar conversions. Each returns false if the node is the wrong kind or the
 * text does not convert; *out is untouched in that case. */
bool yaml_as_string(const yaml_node *n, const char **out);
bool yaml_as_bool(const yaml_node *n, bool *out);
bool yaml_as_u64(const yaml_node *n, uint64_t *out);
bool yaml_as_size(const yaml_node *n, uint64_t *out);      /* "64KB" -> bytes */
bool yaml_as_duration(const yaml_node *n, uint64_t *out);  /* "5s" -> milliseconds */

const char *yaml_kind_name(yaml_kind k);

#endif /* LOGAGENT_YAML_H */
