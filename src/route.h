#ifndef LOGAGENT_ROUTE_H
#define LOGAGENT_ROUTE_H

#include <stdint.h>

#include "cri.h"
#include "util.h"
#include "record.h"
#include "source.h"

struct cond_match;

static constexpr uint64_t POD_INSTANCE_UNKNOWN = UINT64_MAX;

static constexpr unsigned ROUTE_MAX_SINKS = 8u;

typedef struct {
    int32_t  exit_code;
    int32_t  signal;
    uint64_t finished_s;
    char     reason[64];
    bool     previous; // The status reports a newer instance of this container.
} pod_termination;

typedef enum {
    POD_END_NEVER   = -1,
    POD_END_NOT_YET = 0,
    POD_END_KNOWN   = 1,
} pod_end_known;

typedef struct pod_meta {
    bool (*known)(void *ud, const pod_identity *id);
    const char *(*label)(void *ud, const pod_identity *id, const char *key);
    const char *(*annotation)(void *ud, const pod_identity *id, const char *key);
    const char *(*owner)(void *ud, const pod_identity *id);
    uint32_t (*generation)(void *ud);
    uint64_t (*changed)(void *ud, const pod_identity *id);
    bool (*finished)(void *ud, const pod_identity *id, uint64_t instance);
    pod_end_known (*terminated)(void *ud, const pod_identity *id, uint64_t instance,
                                pod_termination *out);
    bool (*namespace_known)(void *ud, const pod_identity *id);
    const char *(*namespace_label)(void *ud, const pod_identity *id, const char *key);
    void *ud;
} pod_meta;

typedef struct {
    const char *key;
    const char *value;
    bool        negated;
} kv_condition;

typedef struct {
    const char *namespace_;
    const char *pod;
    const char *container;

    bool       has_stream;
    log_stream stream;

    kv_condition label;
    kv_condition annotation;
    const char  *owner;
    kv_condition namespace_label;

    kv_condition field;
    const char  *message;

    log_severity min_severity;

    const struct expr *where;
} match_rule;

typedef struct {
    const pod_identity *id;
    log_stream          stream;
    log_severity        severity;
    const log_field *fields;
    uint32_t         field_count;
    const char *msg;
    size_t      msg_len;
} route_input;

typedef enum {
    MATCH_NO = 0,
    MATCH_YES,
    MATCH_UNKNOWN,
} match_result;

typedef struct expr expr;

expr *expr_parse(arena *a, const char *text, size_t len, char *err, size_t errcap);

match_result expr_eval(const expr *e, const route_input *in, const pod_meta *meta);

bool expr_is_file_scoped(const expr *e);
bool expr_needs_meta(const expr *e);
bool expr_names_pod(const expr *e);
bool expr_needs_namespaces(const expr *e);

const char *expr_text(const expr *e);

bool match_rule_is_file_scoped(const match_rule *m);

bool match_rule_is_specific(const match_rule *m);

bool match_rule_needs_meta(const match_rule *m);

bool match_rule_names_pod(const match_rule *m);

bool match_rule_matches_path(const match_rule *m, const pod_identity *id);

match_result match_rule_check(const match_rule *m, const pod_identity *id, const pod_meta *meta);

match_result match_rule_check_pod(const match_rule *m, const pod_identity *id,
                                  const pod_meta *meta);

bool match_rule_matches(const match_rule *m, const route_input *in, const pod_meta *meta);

typedef enum {
    APPLIES_NEVER,
    APPLIES_MAYBE,
    APPLIES_ALWAYS,
} match_applies;

match_applies match_rule_applies(const match_rule *m, const pod_identity *id,
                                 const pod_meta *meta);

typedef struct {
    match_rule *include;
    uint32_t    include_count;
    match_rule *exclude;
    uint32_t    exclude_count;
} filter_set;

typedef enum {
    FILTER_ACCEPT = 0,
    FILTER_REJECT,
    FILTER_UNKNOWN,
    FILTER_SUPPRESS,
    FILTER_SELF,
} filter_result;

filter_result filter_check(const filter_set *f, const pod_identity *id, const pod_meta *meta);

bool filter_needs_meta(const filter_set *f);

typedef struct {
    match_rule  match;
    bool        collect;
    const char *origin;
} collect_rule;

typedef enum {
    COLLECT_DEFAULT = 0,
    COLLECT_READ,
    COLLECT_SKIP,
    COLLECT_UNKNOWN,
} collect_verdict;

collect_verdict collect_check(const collect_rule *rules, uint32_t count, const pod_identity *id,
                              const pod_meta *meta);

static constexpr unsigned ROUTE_PRIORITY_STEP = 100u;

typedef enum {
    ROUTE_FROM_CONFIG = 0,
    ROUTE_FROM_LOGCONFIG = 1,
    ROUTE_FROM_OVERRIDE = 2,
} route_source;

typedef struct {
    match_rule match;
    const struct cond_match *record;
    bool                     drop;
    uint32_t                 sinks;
    int                      line;

    uint32_t priority;

    route_source source;

    const char *origin;
} route_rule;

typedef struct {
    route_rule *rules;
    uint32_t    count;
} route_table;

const route_rule *route_lookup(const route_table *t, const route_input *in,
                               const pod_meta *meta);

bool route_merge_n(const route_table *const *tables, uint32_t table_count, route_rule *out,
                   uint32_t cap, uint32_t *out_count);

bool route_merge(const route_table *base, const route_table *overlay, route_rule *out, uint32_t cap,
                 uint32_t *out_count);

[[nodiscard]] bool route_rule_ready(route_rule *r, arena *a);

#endif
