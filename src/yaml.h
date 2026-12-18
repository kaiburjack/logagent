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
    bool        used;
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
    int  line;
} yaml_error;

yaml_node *yaml_parse(arena *a, const char *text, size_t len, yaml_error *err);

// Keep strings and subtrees under keep_key in storage. All other nodes,
// sequence vectors and the line index live only until binding completes.
yaml_node *yaml_parse_split(arena *scratch, arena *storage, const char *keep_key,
                            const char *text, size_t len, yaml_error *err);

yaml_node *yaml_map_get(yaml_node *n, const char *key);
bool       yaml_unused_key(const yaml_node *n, const char **out_key, int *out_line);

bool yaml_as_string(const yaml_node *n, const char **out);
bool yaml_as_bool(const yaml_node *n, bool *out);
bool yaml_as_u64(const yaml_node *n, uint64_t *out);
bool yaml_as_size(const yaml_node *n, uint64_t *out);
bool yaml_as_duration(const yaml_node *n, uint64_t *out);

const char *yaml_kind_name(yaml_kind k);

#endif
