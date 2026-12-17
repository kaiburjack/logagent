/* route.h -- where an entry goes, and whether a file is read at all.
 *
 * One match language is used by input.include/exclude (which files to open),
 * parse.multiline.rules (which join rule a container gets) and routes (which
 * sinks get an entry). Routes are ordered, and the first match wins. An empty
 * match block matches everything. Patterns are globs, not regexes, because
 * anyone who can edit the ConfigMap writes them, and they run for every
 * record on every node.
 *
 * Matching has three results. A label or annotation condition needs the pod
 * cache, which can be empty at startup or out of date, so "unknown" is a
 * normal result. Routing never waits for the pod cache and treats unknown as
 * no match. Filtering delays the file instead. The watcher keeps the file's
 * start offset and checks the file again later. */
#ifndef LOGAGENT_ROUTE_H
#define LOGAGENT_ROUTE_H

#include <stdint.h>

#include "cri.h"
#include "util.h"
#include "record.h"
#include "source.h"

struct cond_match;

/* Marks an unknown container instance. See pod_meta.finished. */
static constexpr uint64_t POD_INSTANCE_UNKNOWN = UINT64_MAX;

/* Each sink is one bit, in configured order. Each sink has its own queue
 * with its own copy of every record routed to it. Eight sinks are plenty for
 * a node. */
static constexpr unsigned ROUTE_MAX_SINKS = 8u;

/* How an instance of a container ended, according to its pod's status. */
typedef struct {
    int32_t  exit_code;
    int32_t  signal;     /* 0 if the status has none */
    uint64_t finished_s; /* finishedAt, in seconds since the epoch */
    char     reason[64]; /* one word (OOMKilled, Error, Completed) or empty */
} pod_termination;

/* Whether the end of an instance is known (pod_meta.terminated). */
typedef enum {
    POD_END_NEVER   = -1, /* not known, and no later status will contain it */
    POD_END_NOT_YET = 0,  /* not known yet, but may still arrive */
    POD_END_KNOWN   = 1,
} pod_end_known;

/* The pod cache, filled from the apiserver watch. Callbacks may be nullptr,
 * for example before the watch exists. Then no metadata condition can be
 * decided. */
typedef struct pod_meta {
    /* Returns whether the pod is in the cache. This separates "no such
     * label" (a definite no) from "pod not received yet" (unknown). */
    bool (*known)(void *ud, const pod_identity *id);
    const char *(*label)(void *ud, const pod_identity *id, const char *key);
    const char *(*annotation)(void *ud, const pod_identity *id, const char *key);
    /* Returns the workload that owns the pod, as "Kind/name", or nullptr if
     * no controller owns the pod. Optional. */
    const char *(*owner)(void *ud, const pod_identity *id);
    /* Returns a number that changes on any change in the cache. Per-file
     * results compare it instead of doing a lookup for each record.
     * Optional. */
    uint32_t (*generation)(void *ud);
    /* Returns a value that stays the same while nothing cached about this
     * pod changes. `generation` changes for every pod. Callers check this
     * value after the generation changes, so that costly per-pod results are
     * rebuilt only when needed. Optional. */
    uint64_t (*changed)(void *ud, const pod_identity *id);
    /* Returns whether instance `instance` will write no more lines.
     * `instance` is the kubelet's restart count, which names the file
     * "<instance>.log", or POD_INSTANCE_UNKNOWN. The instance is finished if
     * the pod ended (Succeeded or Failed), or if that instance terminated,
     * because the next instance writes a new file. A terminated status
     * applies to the instance that its restart count names, never to a later
     * one, because the kubelet starts the next instance before that status is
     * read. Returns false if not known. Optional. */
    bool (*finished)(void *ud, const pod_identity *id, uint64_t instance);
    /* Writes how instance `instance` ended to *out, if known. A status
     * covers only the instance that its restart count names and the one
     * before it. A pod that is gone or has ended gets no new status.
     * Optional. */
    pod_end_known (*terminated)(void *ud, const pod_identity *id, uint64_t instance,
                                pod_termination *out);
    /* Return whether the labels of the pod's namespace are known, and one
     * label by key. They are known only if namespaces are watched
     * (enrich.kubernetes.namespaces) and this namespace was received.
     * Otherwise a condition on a namespace label cannot be decided.
     * Optional. */
    bool (*namespace_known)(void *ud, const pod_identity *id);
    const char *(*namespace_label)(void *ud, const pod_identity *id, const char *key);
    void *ud;
} pod_meta;

/* One "key", "key=glob" or "key!=glob" condition. If `key` is nullptr, there
 * is no condition. If `value` is nullptr, the condition tests only that the
 * key is present. */
typedef struct {
    const char *key;
    const char *value;
    bool        negated;
} kv_condition;

typedef struct {
    /* nullptr means "any". All conditions that are set must hold. */
    const char *namespace_;
    const char *pod;
    const char *container;

    bool       has_stream;
    log_stream stream;

    /* Pod metadata, from the apiserver. */
    kv_condition label;
    kv_condition annotation;
    const char  *owner; /* a glob over "Kind/name", like "Deployment/web" */
    /* A label of the pod's namespace, such as a team, an environment or
     * "collect this". It is set once for all pods in the namespace. */
    kv_condition namespace_label;

    /* A field taken from the record's JSON payload, and a glob over its
     * message. Both need the line. Filters cannot use them, because a filter
     * decides about a file before any line is read. */
    kv_condition field;
    const char  *message; /* write "*pattern*" for "contains" */

    log_severity min_severity; /* LOG_SEV_UNKNOWN disables the test */

    /* An expression that must also hold, or nullptr. It can express what
     * the fixed conditions (an AND of tests) cannot: OR, ranges and grouping.
     * It narrows the match block and does not replace it. */
    const struct expr *where;
} match_rule;

/* Everything a routing rule can test about one record. It is a struct so
 * that new conditions do not change every call site. */
typedef struct {
    const pod_identity *id;
    log_stream          stream;
    log_severity        severity;
    /* The fields taken from a JSON payload, if the line was JSON. */
    const log_field *fields;
    uint32_t         field_count;
    /* The message that a parser extracted, or the whole line. "" if there
     * is none. nullptr only in a file-scoped check with no record. Message
     * conditions are refused there, and the expression evaluator relies on
     * that. */
    const char *msg;
    size_t      msg_len;
} route_input;

typedef enum {
    MATCH_NO = 0,
    MATCH_YES,
    MATCH_UNKNOWN, /* needs pod metadata that is not available */
} match_result;

/* ------------------------------------------------------------ expressions --
 *
 * A boolean expression over the same tests as a match block, with ||, &&
 * and parentheses (grammar in expr.c). It is freed with the arena it is
 * parsed into. */
typedef struct expr expr;

/* Parses an expression into arena `a`. Returns nullptr on a malformed
 * expression and writes a message with the offset to `err`. */
expr *expr_parse(arena *a, const char *text, size_t len, char *err, size_t errcap);

/* Evaluates the expression. Like match_rule_check, it has three results,
 * and MATCH_UNKNOWN is returned to the caller. */
match_result expr_eval(const expr *e, const route_input *in, const pod_meta *meta);

/* Return whether the expression reads only values that are fixed per file,
 * and whether it needs the pod cache. They work like the functions for the
 * fixed conditions. */
bool expr_is_file_scoped(const expr *e);
bool expr_needs_meta(const expr *e);
/* Returns whether the expression tests anything about the pod: its names or
 * its cached metadata. */
bool expr_names_pod(const expr *e);
/* Returns whether the expression tests a label of the pod's namespace. */
bool expr_needs_namespaces(const expr *e);

/* Returns the expression's text as written, for diagnostics. */
const char *expr_text(const expr *e);

/* Returns true if the rule reads only values that are fixed per file (path
 * components and pod metadata). Such a rule can decide whether to open the
 * file. */
bool match_rule_is_file_scoped(const match_rule *m);

/* Returns true if the rule tests anything. An empty match block matches
 * every record. At the end of the configured table it is the catch-all. In
 * front of the table, where an overlay goes, it hides the whole table. */
bool match_rule_is_specific(const match_rule *m);

/* Returns true if the rule needs the pod cache. Used to warn at startup
 * about a filter that cannot decide anything yet. */
bool match_rule_needs_meta(const match_rule *m);

/* Returns true if the rule tests anything about the file's pod: its
 * namespace, name, container or cached metadata. Otherwise the rule gives the
 * same result for every file. */
bool match_rule_names_pod(const match_rule *m);

/* Tests only the conditions on path components and ignores all others. */
bool match_rule_matches_path(const match_rule *m, const pod_identity *id);

/* Tests the path, the pod metadata and the expression, with three results.
 * The expression gets only the pod, so the rule must be file-scoped, as
 * filters are (require_file_scoped). Other rules use match_rule_check_pod. */
match_result match_rule_check(const match_rule *m, const pod_identity *id, const pod_meta *meta);

/* Like match_rule_check, but without the expression, for callers that have
 * no record. Evaluating the expression with an empty record would give a
 * definite result about a record that does not exist. */
match_result match_rule_check_pod(const match_rule *m, const pod_identity *id,
                                  const pod_meta *meta);

/* Runs the full test for one record. Conditions that cannot be decided count
 * as "does not match", because routing must never wait for enrichment. */
bool match_rule_matches(const match_rule *m, const route_input *in, const pod_meta *meta);

/* Whether a rule can match the records of one file, decided before any
 * record is read. */
typedef enum {
    APPLIES_NEVER,  /* no record from this file can match */
    APPLIES_MAYBE,  /* some records may match */
    APPLIES_ALWAYS, /* every record matches */
} match_applies;

/* Returns whether rule `m` applies to the records of pod `id`'s file. This is
 * the only function that decides this. The pipeline uses it to decide whether
 * a file is worth reading. The expression is evaluated only for a
 * file-scoped rule. In other rules the expression tests records, and the pod
 * alone cannot decide those. */
match_applies match_rule_applies(const match_rule *m, const pod_identity *id,
                                 const pod_meta *meta);

/* ---------------------------------------------------------------- filter -- */

typedef struct {
    match_rule *include;
    uint32_t    include_count;
    match_rule *exclude;
    uint32_t    exclude_count;
} filter_set;

typedef enum {
    FILTER_ACCEPT = 0,
    FILTER_REJECT,
    FILTER_UNKNOWN, /* check again once the pod cache has this pod */
    /* Turned off by a pushed collect rule. This is a final decision, not a
     * wait. The position is dropped. If the rule is removed, reading starts
     * at the end of the file, so the backlog is not replayed. Only
     * pipeline_accept_file returns this. */
    FILTER_SUPPRESS,
} filter_result;

/* Checks a file against the include and exclude rules. An empty include
 * list means "everything". A non-empty one means "only these". Exclusion wins
 * over inclusion. A rule that cannot be decided yet makes the whole result
 * FILTER_UNKNOWN instead of a guess. */
filter_result filter_check(const filter_set *f, const pod_identity *id, const pod_meta *meta);

/* Returns whether any rule in the set needs the pod cache. */
bool filter_needs_meta(const filter_set *f);

/* --------------------------------------------------------------- collect --
 *
 * Rules from a pushed LogConfig document that decide whether a file is read
 * at all. The first match wins. An application's "collect: true" is compiled
 * in front of a namespace default's "collect: false", so it wins over it.
 * include/exclude cannot do this. */
typedef struct {
    match_rule  match;
    bool        collect;
    const char *origin; /* namespace/name of the source resource */
} collect_rule;

typedef enum {
    COLLECT_DEFAULT = 0, /* no rule matched, so the configured filters apply */
    COLLECT_READ,
    COLLECT_SKIP,
    COLLECT_UNKNOWN, /* check again once the pod cache has this pod */
} collect_verdict;

/* Returns the verdict of the first matching rule. As in filter_check, if a
 * rule in front of the match cannot be decided yet, the result is
 * COLLECT_UNKNOWN. */
collect_verdict collect_check(const collect_rule *rules, uint32_t count, const pod_identity *id,
                              const pod_meta *meta);

/* ----------------------------------------------------------------- route -- */

/* The step between the priorities of configured rules. The first is 100,
 * the second 200. Overrides go in between, at most 99 between two configured
 * rules. */
static constexpr unsigned ROUTE_PRIORITY_STEP = 100u;

/* The document a rule came from. At equal priority, a higher source runs
 * first: override, then LogConfig, then configured (sorts_after in
 * route.c). */
typedef enum {
    ROUTE_FROM_CONFIG = 0,    /* the routes: table of the configuration file */
    ROUTE_FROM_LOGCONFIG = 1, /* compiled from LogConfig custom resources */
    ROUTE_FROM_OVERRIDE = 2,  /* the operators' override document */
} route_source;

typedef struct {
    match_rule match;
    /* The record conditions of the match block, compiled once (cond.h).
     * Routing programs are built from it. If it is nullptr, the rule is
     * tested from the match block. */
    const struct cond_match *record;
    bool                     drop;
    uint32_t                 sinks; /* bitmask over the configured sinks */
    int                      line;  /* line of the rule, for diagnostics */

    /* Position in the merged order, lower first. A configured rule gets
     * (position + 1) * ROUTE_PRIORITY_STEP. An override gets the number it
     * sets, default 0 (first). A LogConfig rule always sets one. */
    uint32_t priority;

    /* The document the rule came from. It is stored because the merged
     * table mixes rules from several documents. */
    route_source source;

    /* For a LogConfig rule, the "namespace/name" of its resource. nullptr
     * otherwise. Like every string in the rule, it points into the document
     * and is not owned. */
    const char *origin;
} route_rule;

typedef struct {
    route_rule *rules;
    uint32_t    count;
} route_table;

/* Returns the first matching rule, or nullptr, which counts as a drop. Walks
 * from the front and ignores `priority`, because the table is sorted when it
 * is built. Records are routed by a per-file program built from the table
 * (route_program, edit.h). That program must give the same result as this
 * function. */
const route_rule *route_lookup(const route_table *t, const route_input *in,
                               const pod_meta *meta);

/* Merges tables into one list sorted by priority. Writes at most `cap` rules
 * to `out` and the count to *out_count. Returns false if they do not fit. A
 * nullptr table is empty. The sort is stable. At equal priority the higher
 * source goes first, so an override at priority 200 runs just before
 * configured rule 2. Rules are copied by value, but their strings still point
 * into the documents. Rebuild the merged table whenever a document is
 * replaced. */
bool route_merge_n(const route_table *const *tables, uint32_t table_count, route_rule *out,
                   uint32_t cap, uint32_t *out_count);

/* Merges two tables: a base and one overlay. */
bool route_merge(const route_table *base, const route_table *overlay, route_rule *out, uint32_t cap,
                 uint32_t *out_count);

/* Compiles the rule's `record` from its match block, allocating from arena
 * `a`. Returns false when out of memory. */
[[nodiscard]] bool route_rule_ready(route_rule *r, arena *a);

#endif /* LOGAGENT_ROUTE_H */
