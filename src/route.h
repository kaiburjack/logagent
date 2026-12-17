/* route.h -- where an entry goes, and whether a file is read at all.
 *
 * One match language serves input.include/exclude (which files to open),
 * parse.multiline.rules (which join rule a container gets) and routes (which
 * sinks get an entry). Routes are ordered, first match wins; an empty match
 * block is the catch-all. Patterns are globs, not regexes: anyone who can
 * edit the ConfigMap writes them, and they run per record on every node.
 *
 * Matching is three-valued: a label or annotation condition needs the pod
 * cache, which can be empty (startup) or stale, so "unknown" is normal.
 * Routing never waits: unknown counts as no match. Filtering waits: the
 * watcher defers the file, keeps its start offset and asks again later. */
#ifndef LOGAGENT_ROUTE_H
#define LOGAGENT_ROUTE_H

#include <stdint.h>

#include "cri.h"
#include "util.h"
#include "record.h"
#include "source.h"

struct cond_match;

/* An instance of a container not known: see pod_meta.finished. */
static constexpr uint64_t POD_INSTANCE_UNKNOWN = UINT64_MAX;

/* Sinks are bits in configured order. Each is its own queue holding its own
 * copy of every record routed to it; eight is plenty for a node. */
static constexpr unsigned ROUTE_MAX_SINKS = 8u;

/* How an instance of a container ended, as its pod's status says. */
typedef struct {
    int32_t  exit_code;
    int32_t  signal;     /* 0 when none is said */
    uint64_t finished_s; /* finishedAt, in seconds since the epoch */
    char     reason[64]; /* a word -- OOMKilled, Error, Completed -- or empty */
} pod_termination;

/* What is known of how an instance ended (pod_meta.terminated). */
typedef enum {
    POD_END_NEVER   = -1, /* not known, and no later status will say */
    POD_END_NOT_YET = 0,  /* not known: the pod is, or a status that says may come */
    POD_END_KNOWN   = 1,
} pod_end_known;

/* The pod cache, filled from the apiserver watch. Callbacks may be nullptr,
 * as before the watch exists: then every metadata condition is undecidable. */
typedef struct pod_meta {
    /* Whether the pod is in the cache: tells "no such label" (a definite no)
     * from "pod not seen yet" (unknown). */
    bool (*known)(void *ud, const pod_identity *id);
    const char *(*label)(void *ud, const pod_identity *id, const char *key);
    const char *(*annotation)(void *ud, const pod_identity *id, const char *key);
    /* The workload the pod belongs to, "Kind/name", or nullptr for a pod no
     * controller owns. Optional. */
    const char *(*owner)(void *ud, const pod_identity *id);
    /* Bumped on any change in the cache, so per-file results compare it
     * instead of looking up per record. Optional. */
    uint32_t (*generation)(void *ud);
    /* Stays the same while nothing cached about this pod changes, unlike
     * `generation`, which moves for every pod. Checked after the generation
     * moves, so costly per-pod results are remade only as needed. Optional. */
    uint64_t (*changed)(void *ud, const pod_identity *id);
    /* Whether instance `instance` (the kubelet's restart count, which names
     * the file "<instance>.log", or POD_INSTANCE_UNKNOWN) writes no more: the
     * pod ended (Succeeded or Failed), or that instance terminated and any
     * next one writes a new file. A terminated status is about the instance
     * its restart count names, never a later one: the kubelet starts the next
     * before that status is read. False when not known. Optional. */
    bool (*finished)(void *ud, const pod_identity *id, uint64_t instance);
    /* How instance `instance` ended, into *out when known. A status covers
     * only the instance its restart count names and the one before; a pod
     * that is gone or has ended gets no new status. Optional. */
    pod_end_known (*terminated)(void *ud, const pod_identity *id, uint64_t instance,
                                pod_termination *out);
    /* The pod's namespace labels: whether known, and one by key. Known only
     * when namespaces are watched (enrich.kubernetes.namespaces) and this one
     * was seen; otherwise a condition on one is undecidable. Optional. */
    bool (*namespace_known)(void *ud, const pod_identity *id);
    const char *(*namespace_label)(void *ud, const pod_identity *id, const char *key);
    void *ud;
} pod_meta;

/* One "key", "key=glob" or "key!=glob" condition. `key` nullptr means the
 * condition is absent; `value` nullptr tests for presence only. */
typedef struct {
    const char *key;
    const char *value;
    bool        negated;
} kv_condition;

typedef struct {
    /* nullptr means "do not care". All present conditions must hold. */
    const char *namespace_;
    const char *pod;
    const char *container;

    bool       has_stream;
    log_stream stream;

    /* Pod metadata, from the apiserver. */
    kv_condition label;
    kv_condition annotation;
    const char  *owner; /* a glob over "Kind/name", "Deployment/web" */
    /* A label of the pod's namespace: a team, an environment or "collect
     * this", said once for every pod in it. */
    kv_condition namespace_label;

    /* A field lifted from the record's JSON payload, and a glob over its
     * message. They read the line, so filters cannot use them: a filter
     * decides about a file before any line is read. */
    kv_condition field;
    const char  *message; /* "*pattern*" is how "contains" is spelled */

    log_severity min_severity; /* LOG_SEV_UNKNOWN disables the test */

    /* An expression that must also hold, or nullptr. It says what the fixed
     * conditions (an AND of tests) cannot: OR, ranges, grouping. It narrows
     * the match block; it does not replace it. */
    const struct expr *where;
} match_rule;

/* Everything a routing rule may test about one record, grouped so new
 * conditions do not change every call site. */
typedef struct {
    const pod_identity *id;
    log_stream          stream;
    log_severity        severity;
    /* The fields lifted out of a JSON payload, if it was one. */
    const log_field *fields;
    uint32_t         field_count;
    /* What a parser extracted as the message, or the whole line; "" when it
     * has none. nullptr only in a file-scoped check with no record, where
     * message conditions are refused; the expression evaluator relies on it. */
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
 * A boolean expression over what a match block tests, with ||, && and
 * parentheses (grammar in expr.c). Freed with the arena it is parsed into. */
typedef struct expr expr;

/* nullptr on a malformed expression, with a message naming the offset. */
expr *expr_parse(arena *a, const char *text, size_t len, char *err, size_t errcap);

/* Three-valued like match_rule_check: unknown is passed to the caller. */
match_result expr_eval(const expr *e, const route_input *in, const pod_meta *meta);

/* Whether it reads only what is fixed per file, and whether it needs the pod
 * cache: the same questions as for the fixed conditions. */
bool expr_is_file_scoped(const expr *e);
bool expr_needs_meta(const expr *e);
/* Whether it asks anything of the pod: by its names, or of the pod cache. */
bool expr_names_pod(const expr *e);
/* Whether it asks about a label of the pod's namespace. */
bool expr_needs_namespaces(const expr *e);

/* Exactly what was written, for a diagnostic. */
const char *expr_text(const expr *e);

/* True when the rule reads only what is fixed per file (path components and
 * pod metadata), so it can decide whether to open the file. */
bool match_rule_is_file_scoped(const match_rule *m);

/* True when the rule tests anything. An empty match block matches every
 * record: the catch-all at the end of the configured table, but in front of
 * it, where an overlay sits, it shadows the whole table. */
bool match_rule_is_specific(const match_rule *m);

/* True when the rule needs the pod cache. Used to warn at startup about a
 * filter that cannot do anything yet. */
bool match_rule_needs_meta(const match_rule *m);

/* True when the rule asks anything of the file's pod: its namespace, name,
 * container or cached metadata. Otherwise it is the same for every file. */
bool match_rule_names_pod(const match_rule *m);

/* Path-derived conditions only; ignores everything else. */
bool match_rule_matches_path(const match_rule *m, const pod_identity *id);

/* Path, pod metadata and the expression, three-valued. The expression sees
 * only the pod, so the rule must be file-scoped, as filters are
 * (require_file_scoped); other rules use match_rule_check_pod. */
match_result match_rule_check(const match_rule *m, const pod_identity *id, const pod_meta *meta);

/* The same without the expression, for callers with no record: an empty one
 * would give a confident answer about a record that does not exist. */
match_result match_rule_check_pod(const match_rule *m, const pod_identity *id,
                                  const pod_meta *meta);

/* The full per-record test. Undecidable conditions count as "does not match",
 * because routing must never block on enrichment. */
bool match_rule_matches(const match_rule *m, const route_input *in, const pod_meta *meta);

/* What a rule can do to the records of one file, without seeing any of them. */
typedef enum {
    APPLIES_NEVER,  /* nothing this file produces can match */
    APPLIES_MAYBE,  /* some records might */
    APPLIES_ALWAYS, /* every record will */
} match_applies;

/* The one place that answers it; the pipeline decides from it whether a file
 * is worth reading. The expression is evaluated only for a file-scoped rule:
 * otherwise it tests records, which the pod alone cannot answer for. */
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
    FILTER_UNKNOWN, /* ask again once the pod cache knows this pod */
    /* Turned off by a pushed collect rule: a decision, not a wait. The
     * position is forgotten; if the rule lifts, reading starts at the file's
     * end, not replaying the backlog. Only pipeline_accept_file returns it. */
    FILTER_SUPPRESS,
} filter_result;

/* An empty include list means "everything"; a non-empty one means "only
 * these". Exclusion is applied afterwards and wins. A rule that cannot be
 * decided yet makes the whole answer FILTER_UNKNOWN rather than guessing. */
filter_result filter_check(const filter_set *f, const pod_identity *id, const pod_meta *meta);

/* Whether any rule in the set needs the pod cache. */
bool filter_needs_meta(const filter_set *f);

/* --------------------------------------------------------------- collect --
 *
 * Whether a file is read at all, by a pushed LogConfig document. First match
 * wins, so an application's "collect: true" compiled in front beats a
 * namespace default's "collect: false", which include/exclude cannot do. */
typedef struct {
    match_rule  match;
    bool        collect;
    const char *origin; /* namespace/name of the resource this came from */
} collect_rule;

typedef enum {
    COLLECT_DEFAULT = 0, /* no rule matched; the configured filters decide */
    COLLECT_READ,
    COLLECT_SKIP,
    COLLECT_UNKNOWN, /* ask again once the pod cache knows this pod */
} collect_verdict;

/* First decisive match wins. As in filter_check, an undecidable rule in front
 * of a match leaves the answer open. */
collect_verdict collect_check(const collect_rule *rules, uint32_t count, const pod_identity *id,
                              const pod_meta *meta);

/* ----------------------------------------------------------------- route -- */

/* The gap between configured rules' priorities: the first is 100, the second
 * 200, and overrides go in between, 99 of them at most. */
static constexpr unsigned ROUTE_PRIORITY_STEP = 100u;

/* Which document a rule came from. At equal priority a higher source runs
 * first: override, then LogConfig, then configured (sorts_after, route.c). */
typedef enum {
    ROUTE_FROM_CONFIG = 0,    /* the configuration file's routes: table */
    ROUTE_FROM_LOGCONFIG = 1, /* compiled from LogConfig custom resources */
    ROUTE_FROM_OVERRIDE = 2,  /* the operators' override document */
} route_source;

typedef struct {
    match_rule match;
    /* What the match block says of a record, compiled once (cond.h); routing
     * programs are made from it. Without one the rule is tested as written. */
    const struct cond_match *record;
    bool                     drop;
    uint32_t                 sinks; /* bitmask over the configured sinks */
    int                      line;  /* where the rule was written, for diagnostics */

    /* Position in the merged order, lower first. A configured rule takes
     * (position + 1) * ROUTE_PRIORITY_STEP; an override the number it asks
     * for, default 0 (first); a LogConfig rule always sets one. */
    uint32_t priority;

    /* Which document the rule came from, carried because the merged table
     * mixes them. */
    route_source source;

    /* For a LogConfig rule, the "namespace/name" of its resource; nullptr
     * otherwise. Borrowed from the document, like every string on the rule. */
    const char *origin;
} route_rule;

typedef struct {
    route_rule *rules;
    uint32_t    count;
} route_table;

/* The first matching rule, or nullptr (counted as a drop). Walks from the
 * front, ignoring `priority`: the table is ordered when built. Records are
 * routed by a program made from it per file (route_program, edit.h), which
 * must agree with this. */
const route_rule *route_lookup(const route_table *t, const route_input *in,
                               const pod_meta *meta);

/* Merges tables into one priority order: at most `cap` rules into `out`, the
 * count into *out_count; false if they do not fit. nullptr is an empty table.
 * Stable; ties go to the higher source, so an override at priority 200 runs
 * just before configured rule 2. Rules are copied by value and borrow their
 * strings: rebuild whenever a document is replaced. */
bool route_merge_n(const route_table *const *tables, uint32_t table_count, route_rule *out,
                   uint32_t cap, uint32_t *out_count);

/* The two-table case: a base and one overlay. */
bool route_merge(const route_table *base, const route_table *overlay, route_rule *out, uint32_t cap,
                 uint32_t *out_count);

/* Compiles the rule's `record` from its match block, from arena `a`. False
 * when out of memory. */
[[nodiscard]] bool route_rule_ready(route_rule *r, arena *a);

#endif /* LOGAGENT_ROUTE_H */
