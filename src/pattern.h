#ifndef LOGAGENT_PATTERN_H
#define LOGAGENT_PATTERN_H

#include <stdio.h>

#include "text.h"
#include "yaml.h"

enum { PAT_MAX_CAPTURES = 128, PAT_MAX_STEPS = 4096, PAT_MAX_DEPTH = 16, PAT_MAX_STATES = 64 };

typedef struct pattern_library pattern_library;
typedef struct pattern pattern;
typedef struct pat_guard pat_guard;
typedef struct join_program join_program;
typedef struct format_program format_program;

typedef struct {
    const char *s; // nullptr means absent
    size_t len;
    union {
        uint64_t ts_ns;
        const logfmt_summary *logfmt; // Only for maps, borrowed for synchronous emission.
    };
    bool has_ts;
    bool partial_clock; // Validated clock components with no absolute instant.
    bool incomplete;
    bool keys_plain; // Every captured key is already a plain field name.
    bool map; // A captured empty map can have a null fields pointer.
    uint8_t ts_digits;
    uint16_t count;
    const log_field *fields; // map entries, in input order
} pat_value;

static_assert(PARSE_MAX_FIELDS <= UINT16_MAX);

typedef struct pat_match {
    const pattern *pat;
    const char *raw;
    size_t len;
    pat_value values[PAT_MAX_CAPTURES];
} pat_match;

// A complete, unescaped logfmt map can survive a failed guard and be
// borrowed by another rule during the same synchronous emission.
typedef struct pat_pairs {
    const char *line;
    size_t len;
    unsigned count;
    logfmt_summary summary;
    log_field fields[];
} pat_pairs;

static inline unsigned pat_pair_limit(size_t len)
{
    // At least "a=" per field and one space between adjacent fields.
    return len >= 3 * LOGFMT_SCAN_CAP ? LOGFMT_SCAN_CAP : (unsigned)(len + 1) / 3;
}

typedef struct pat_context {
    const char *raw;
    size_t len;
    const char *event;
    size_t event_len;
    const char *first;
    size_t first_len;
    const char *previous;
    size_t previous_len;
    const char *state;
    const char *mode;
    bool open;
    bool malformed;
    log_stream stream;
    arena *scratch;
    const json_parse_config *json;
    const pat_match *head;
    const parsed_line *result;
    const pat_match *cached;
    pat_pairs *pairs;
    const struct pat_context *detail_parent; // Keeps the event's last line while previous advances.
} pat_context;

typedef struct {
    const char *name;
    bool map;
} pat_slot;

struct pattern {
    const char *name;
    const yaml_node *definition;
    const struct pat_ref *refs;
    const pat_slot *slots;
    unsigned count;
    unsigned steps;
    bool contextual;
    bool uses_json;
    bool uses_logfmt;
    uint64_t hash;
    const pat_guard *require;
    const void *scan;
};

typedef struct {
    arena *mem;
    pattern_library *lib;
    char *err;
    size_t errcap;
    const char *path;
    unsigned depth;
} pat_builder;

// The configuration retains scanner definitions for boundary comparisons.
// Format and join YAML can be temporary. Copy strings into the plan.
bool pat_library(pat_builder *b, yaml_node *node);
bool pat_presets(pat_builder *b);
const char *pat_preset_yaml(const char *kind);
void pat_explain(const pattern_library *lib, FILE *out);
void pat_guard_explain(const pat_guard *guard, FILE *out);
size_t pat_bytes(const pattern_library *lib);
unsigned pat_builds(const pattern_library *lib);
bool pat_needs_head(const pat_guard *guard);
bool pat_contextual(const pat_guard *guard);
bool pat_uses_json(const pat_guard *guard);
bool pat_reads_head(const pat_guard *guard, const char *name);
bool pat_guard_equal(const pat_guard *a, const pat_guard *b);
bool pat_guard_source_is(const pat_guard *guard, const yaml_node *node);
bool pat_heads(pat_builder *b, const yaml_node *node, const pat_guard *guard,
               const pattern *const *patterns, unsigned n);
bool pat_result_ok(pat_builder *b, const yaml_node *node, const pat_guard *guard);
unsigned pat_guard_steps(const pat_guard *guard);
bool pat_states(pat_builder *b, const yaml_node *node, const pat_guard *guard,
                const char *const *states, unsigned state_count,
                const char *const *modes, unsigned mode_count);
bool pat_pattern_states(pat_builder *b, const yaml_node *node, const pattern *pat,
                        const char *const *states, unsigned state_count,
                        const char *const *modes, unsigned mode_count);
bool pat_reserved(const char *name);
bool pat_key(const char *suffix, const char **key, size_t *len);
LA_PRINTF(3, 4) bool pat_error(pat_builder *b, const yaml_node *node, const char *fmt, ...);
void *pat_alloc(pat_builder *b, size_t bytes);
bool pat_glob(pat_builder *b, const yaml_node *node, glob_plan *plan, const char *s);
const glob_plan *pat_boundary(pat_builder *b, const yaml_node *node, const char *s);
const char *pat_string(pat_builder *b, const yaml_node *node);
bool pat_done(pat_builder *b, const yaml_node *node);
uint64_t pat_hash(const yaml_node *node);
bool pat_equal(const pattern *a, const pattern *b);
const pattern *pat_get(pat_builder *b, const yaml_node *name);
const format_program *pat_format(pat_builder *b, const yaml_node *name);
const format_program *pat_inline(pat_builder *b, const yaml_node *format);
const join_program *pat_join(pat_builder *b, const yaml_node *name);
int pat_index(const pattern *p, const char *name);
const pat_value *pat_lookup(const pat_match *m, const char *name, pat_value *tmp);
const pat_guard *pat_condition(pat_builder *b, const yaml_node *node, const pattern *p);
bool pat_test(const pat_guard *guard, const pat_context *ctx, const pat_match *match);
uint64_t pat_guard_hash(const pat_guard *guard);
bool pat_run(const pattern *p, const pat_context *ctx, pat_match *out);

static inline bool pat_reusable(const pattern *p, const pat_context *ctx)
{
    return ctx->cached && ctx->cached->pat == p && !p->contextual &&
           ctx->cached->raw == ctx->raw && ctx->cached->len == ctx->len;
}

// Scanner. scan_compile fills slots, count, steps, scan, hash (including refs).
// pattern.c compiles require afterwards, and pat_run checks it.
bool scan_compile(pat_builder *b, pattern *p, yaml_node *def);
bool scan_template(pat_builder *b, pattern *p, const yaml_node *format);
bool scan_match(const pattern *p, const pat_context *ctx, pat_match *out);
typedef enum { CLOCK_ISO, CLOCK_AUTO, CLOCK_S, CLOCK_MS, CLOCK_US, CLOCK_NS } clock_type;
bool scan_clock_kind(const char *layout, clock_type *out);
bool scan_time(clock_type type, const char *s, size_t n, uint64_t *ts, uint8_t *digits);
bool scan_timestamp(const char *layout, const char *s, size_t n, uint64_t *ts);
void scan_explain(const pattern *p, FILE *out);

// Program compilers and formatter.
const join_program *join_compile(pat_builder *b, yaml_node *def);
const format_program *format_compile(pat_builder *b, yaml_node *def);
const format_program *format_template(pat_builder *b, const yaml_node *format);
bool format_explicit_json(const format_program *prog);
bool format_infers(const format_program *prog);
bool format_run(const format_program *prog, const pat_context *ctx, parsed_line *out,
                uint16_t *hint);
void format_infer(const format_program *prog, const pat_context *ctx, parsed_line *out);
void format_explain(const format_program *prog, FILE *out);

#endif
