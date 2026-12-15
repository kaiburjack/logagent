/* route.h -- deciding where an entry goes, and whether a file is read at all.
 *
 * One match language serves three purposes, so an operator only has to learn
 * it once:
 *
 *   input.include / input.exclude   which log files to open
 *   parse.multiline.rules           which join rule a container gets
 *   routes                          which sinks an entry is delivered to
 *
 * Routes are an ordered list and the first match wins. That is the rule people
 * expect from firewalls and ingress controllers, and unlike "most specific
 * wins" it can be reasoned about by reading top to bottom. A route with an
 * empty match block matches everything, which is how the catch-all at the
 * bottom is written.
 *
 * Everything is a glob (see glob_match), not a regex: patterns come from a
 * ConfigMap that anyone with edit rights can change, and they run once per
 * record on every node.
 *
 * Matching is three-valued, and that is the interesting part. A rule that
 * names a pod label or annotation cannot be decided from the file's path: it
 * needs the pod cache, which is populated from the apiserver and can be empty
 * (at startup) or stale (if the watch drops). "I do not know yet" is therefore
 * a normal answer, and the two callers treat it differently:
 *
 *   routing   never waits. Unknown metadata means the rule does not match, so
 *             a record always reaches a sink or a catch-all rather than being
 *             held up by enrichment.
 *
 *   filtering waits. The watcher defers the file, remembers the offset it
 *             would have started from, and asks again on the next scan -- so
 *             an opt-in filter collects nothing it was not asked for, and
 *             loses nothing either.
 */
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

/* Sinks are addressed by bit position in the configured order. Eight is well
 * past what a node needs: each one is an independent queue and an independent
 * copy of every record routed to it. */
static constexpr unsigned ROUTE_MAX_SINKS = 8u;

/* The pod cache, filled from the apiserver watch. All three callbacks may be
 * nullptr, which is the state before that watch exists: then nothing is known,
 * every metadata condition is undecidable, and the rules above apply. */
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

typedef struct pod_meta {
    /* Whether this pod is in the cache at all. This is what separates "the pod
     * has no such label" (a definite no) from "we have never seen this pod" (a
     * question we cannot answer yet). */
    bool (*known)(void *ud, const pod_identity *id);
    const char *(*label)(void *ud, const pod_identity *id, const char *key);
    const char *(*annotation)(void *ud, const pod_identity *id, const char *key);
    /* The workload the pod belongs to, "Kind/name", or nullptr for a pod no
     * controller owns. Optional. */
    const char *(*owner)(void *ud, const pod_identity *id);
    /* Bumped whenever anything in the cache changes. A consumer that resolves
     * something per file rather than per record compares this instead of
     * looking the answer up a hundred thousand times a second. Optional. */
    uint32_t (*generation)(void *ud);
    /* A number that stays what it is for as long as nothing the cache says
     * of this one pod changes -- whether it is known, its labels, its
     * annotations, its owner, its namespace's labels -- where `generation`
     * moves with every pod's. For what is made of one pod's metadata and
     * costs something to make: asked once the generation has moved, and
     * not for every record. Optional. */
    uint64_t (*changed)(void *ud, const pod_identity *id);
    /* Whether the container's instance `instance` -- the kubelet's restart
     * count, which names its file, "<instance>.log"; POD_INSTANCE_UNKNOWN for
     * one not known -- writes no more: its pod has ended, Succeeded or
     * Failed, or that instance has terminated -- an init container that has
     * run, or any container between an exit and its next start, whose next
     * instance writes a file of its own. A status that says the container
     * terminated says it of the instance its restart count names, and not
     * of a later one: the kubelet starts the next before the status that
     * says the last one ended is read. False when that is not known.
     * Optional. */
    bool (*finished)(void *ud, const pod_identity *id, uint64_t instance);
    /* How the container's instance `instance` ended, into *out when it is
     * known. A status says it of two instances at most, the one its restart
     * count names and the one before, so one that says it of a later
     * instance will never say it of this one; nor will the status of a pod
     * that is gone, or has ended. Optional. */
    pod_end_known (*terminated)(void *ud, const pod_identity *id, uint64_t instance,
                                pod_termination *out);
    /* The labels of the pod's namespace: whether they are known for this
     * pod, and one of them by key. They are known where the namespaces are
     * watched (enrich.kubernetes.namespaces) and the pod's has been seen;
     * anywhere else a condition on one is as undecidable as one on a pod
     * that is not in the cache. Optional. */
    bool (*namespace_known)(void *ud, const pod_identity *id);
    const char *(*namespace_label)(void *ud, const pod_identity *id, const char *key);
    void *ud;
} pod_meta;

/* One "key", "key=glob" or "key!=glob" condition. `key` nullptr means the
 * condition is not present at all; `value` nullptr means the test is for
 * presence rather than for a value. */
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
    /* A label of the pod's namespace, which is how a team, an environment
     * or "collect this" is said once for everything in it. */
    kv_condition namespace_label;

    /* A field lifted out of the record's JSON payload, and a glob over the
     * record's message. These are the conditions that depend on the *content*
     * of a log line rather than on where it came from, which is why filters
     * cannot use them -- a filter decides about a whole file, before any
     * line has been read. */
    kv_condition field;
    const char  *message; /* "*pattern*" is how "contains" is spelled */

    log_severity min_severity; /* LOG_SEV_UNKNOWN disables the test */

    /* An expression that must hold as well, or nullptr.
     *
     * The fixed conditions above are an AND of tests, which is what almost
     * every rule wants and is why they are staying. What they cannot say is
     * "either of these" -- so a rule that needs an OR, a range, or a grouping
     * carries one of these alongside them. Both have to hold: `where` narrows
     * a match block, it does not replace it. */
    const struct expr *where;
} match_rule;

/* Everything a routing rule may test about one record. Grouped rather than
 * passed as six arguments because rules keep growing conditions and the call
 * sites should not have to. */
typedef struct {
    const pod_identity *id;
    log_stream          stream;
    log_severity        severity;
    /* The fields lifted out of a JSON payload, if it was one. */
    const log_field *fields;
    uint32_t         field_count;
    /* The record's message: what a parser extracted, or the whole line when
     * nothing did. Non-nullptr for every real record (the empty string when it
     * has no message); nullptr only where no record exists at all -- a
     * file-scoped check -- which is exactly where message conditions are
     * refused, and how the expression evaluator tells the two apart. */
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
 * The match language's escape hatch: a boolean expression over the same things
 * a match block tests, with ||, && and parentheses. See expr.c for the grammar
 * and for why evaluation is three-valued rather than boolean.
 *
 * Allocated entirely from the arena it is parsed into and holds no other
 * resource, so it is released with that arena and never on its own. */
typedef struct expr expr;

/* nullptr on a malformed expression, with a message naming the offset. */
expr *expr_parse(arena *a, const char *text, size_t len, char *err, size_t errcap);

/* Three-valued, like match_rule_check: unknown propagates rather than being
 * flattened, and the caller decides what to do with it. */
match_result expr_eval(const expr *e, const route_input *in, const pod_meta *meta);

/* Whether it only looks at things that are fixed for a whole file, and whether
 * it needs the pod cache. Same two questions the fixed conditions answer, and
 * asked for the same reasons. */
bool expr_is_file_scoped(const expr *e);
bool expr_needs_meta(const expr *e);
/* Whether it asks anything of the pod: by its names, or of the pod cache. */
bool expr_names_pod(const expr *e);
/* Whether it asks about a label of the pod's namespace. */
bool expr_needs_namespaces(const expr *e);

/* Exactly what was written, for a diagnostic or the web interface. */
const char *expr_text(const expr *e);

/* True when the rule only looks at things that are fixed for a whole file --
 * path components and pod metadata -- and so can decide whether to open it.
 * Stream and severity vary from record to record and are rejected there. */
bool match_rule_is_file_scoped(const match_rule *m);

/* True when the rule tests anything at all.
 *
 * A match block with nothing in it matches every record. At the bottom of the
 * configured table that is the catch-all everything relies on; in front of
 * that table -- which is where an overlay sits -- the same rule shadows all of
 * it. The two cases are told apart here rather than by whoever is reading the
 * rule at the time. */
bool match_rule_is_specific(const match_rule *m);

/* True when the rule needs the pod cache. Used to warn at startup about a
 * filter that cannot do anything yet. */
bool match_rule_needs_meta(const match_rule *m);

/* True when the rule asks anything of the pod a file belongs to -- its
 * namespace, its name, its container, or what the pod cache says of it. A
 * rule that does not is the same rule for every file. */
bool match_rule_names_pod(const match_rule *m);

/* Path-derived conditions only; ignores everything else. */
bool match_rule_matches_path(const match_rule *m, const pod_identity *id);

/* File-scoped, three-valued: path, labels, annotations and the expression.
 *
 * The expression is evaluated against an input carrying the pod and nothing
 * else, which is only meaningful when it is file-scoped -- so this is for
 * callers that have already established that, which in practice means filters,
 * where require_file_scoped enforces it at load time. Anything holding a rule
 * that may not be file-scoped wants match_rule_check_pod instead. */
match_result match_rule_check(const match_rule *m, const pod_identity *id, const pod_meta *meta);

/* The same, minus the expression: everything a match block says about the pod,
 * and nothing it says about a record.
 *
 * For a caller reasoning about a rule whose expression it must not evaluate,
 * because it has no record to evaluate it against. Answering that question
 * with an empty record does not return "cannot tell" -- it returns a confident
 * answer about a record that does not exist. */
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

/* Answers it, and is the only place that answers it.
 *
 * Two callers need this and they must never diverge: the pipeline decides from
 * it whether a file is worth reading at all, and the web interface explains to
 * an operator which rule will win. An explanation that is reasoned out
 * separately from the routing is an explanation that is right until somebody
 * changes one of them.
 *
 * The expression is consulted only once the rule is known to be file-scoped.
 * Below that it carries record conditions, and evaluating it against the pod
 * alone answers confidently about a record that does not exist. */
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
    /* Turned off by a pushed collect rule: a decision, not a wait. The file's
     * position is forgotten and it revives at its end if the rule lifts --
     * the unroutable model, because replaying the suppressed backlog is the
     * opposite of what turning collection off meant. Produced only by
     * pipeline_accept_file, never by filter_check. */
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
 * Whether a file is read at all, said by a pushed LogConfig document rather
 * than by the configured include/exclude lists. Ordered, first match wins --
 * which is what lets an application-tier "collect: true" defeat a namespace
 * default's "collect: false" purely by being compiled in front of it, where
 * include/exclude sets have no way to put anything back. */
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

/* First decisive match wins, with filter_check's discipline: a rule that
 * cannot be decided yet, sitting in front of one that matched, leaves the
 * whole answer open -- it might have decided differently. */
collect_verdict collect_check(const collect_rule *rules, uint32_t count, const pod_identity *id,
                              const pod_meta *meta);

/* ----------------------------------------------------------------- route -- */

/* The gap between two configured rules' priorities. Rules written in a
 * configuration file are numbered by position -- the first is 100, the second
 * 200 -- and the space between them is what an override is inserted into. A
 * hundred is arbitrary and generous: it is room for ninety-nine overrides
 * between any two configured rules, which is more than anyone will use and
 * costs nothing to leave. */
static constexpr unsigned ROUTE_PRIORITY_STEP = 100u;

/* Which document a rule came from. Order matters: at equal priority a rule
 * from a higher-numbered source is evaluated first, which is how "an operator's
 * override beats a pushed app config beats the configured table" is written
 * down exactly once (see sorts_after in route.c). */
typedef enum {
    ROUTE_FROM_CONFIG = 0,    /* the configuration file's routes: table */
    ROUTE_FROM_LOGCONFIG = 1, /* compiled from LogConfig custom resources */
    ROUTE_FROM_OVERRIDE = 2,  /* the operators' override document */
} route_source;

typedef struct {
    match_rule match;
    /* What the match block says of a record, read once when the rule is
     * (cond.h): what the program a file's records are routed by is made
     * from. A rule without one is tried as it is written. */
    const struct cond_match *record;
    bool                     drop;
    uint32_t                 sinks; /* bitmask over the configured sinks */
    int                      line;  /* where the rule was written, for diagnostics */

    /* Where this rule sits in the single order the tables are merged into.
     * Lower is earlier, and first match still wins -- priority decides *which*
     * rule is first, not what happens once one matches.
     *
     * A configured rule takes (position + 1) * ROUTE_PRIORITY_STEP, so the
     * order a file is written in is the order it runs in and nothing has to be
     * numbered by hand. An override takes the number it asks for, defaulting
     * to zero: ahead of everything, which is what "override" means when
     * nothing more specific is said. A LogConfig rule always says, because it
     * is compiled by a machine that knows its tier. */
    uint32_t priority;

    /* Which document this rule was pushed or read from. Carried on the rule
     * because the merged table interleaves the sources, so "which document did
     * the rule that decided this record come from" cannot be answered by
     * asking which table was consulted. */
    route_source source;

    /* For a LogConfig rule, the "namespace/name" of the custom resource it was
     * compiled from; nullptr for the other sources. Borrowed from the producing
     * document, like every other string on the rule. */
    const char *origin;
} route_rule;

typedef struct {
    route_rule *rules;
    uint32_t    count;
} route_table;

/* The first matching rule, or nullptr when nothing matches. A table with no
 * catch-all can therefore refuse an entry, which is counted as a drop.
 *
 * The table is expected to be in evaluation order already: this walks it from
 * the front and does not look at `priority`. Ordering happens once, when the
 * table is built, rather than per record.
 *
 * This is the table as it is written, every rule put to the record whole.
 * What a record is routed by is the program made of the table for its file
 * (route_program, edit.h), which is held to this. */
const route_rule *route_lookup(const route_table *t, const route_input *in,
                               const pod_meta *meta);

/* Merges any number of tables into one priority order, writing at most `cap`
 * rules into `out` and returning how many were written -- or false if they do
 * not fit. A nullptr table is an empty one.
 *
 * Stable, and a tie goes to the higher-ranked source: an override at the same
 * priority as a configured rule is evaluated immediately before it, which is
 * what makes "priority 200" mean "in front of configured rule 2" rather than
 * something an operator has to work out; a LogConfig rule sits between the
 * two. Rules are copied by value and borrow their strings from whichever
 * document they came from, so the result must be rebuilt whenever any of them
 * is replaced and must not outlive them. */
bool route_merge_n(const route_table *const *tables, uint32_t table_count, route_rule *out,
                   uint32_t cap, uint32_t *out_count);

/* The two-table case, kept because most callers merge a base and one overlay. */
bool route_merge(const route_table *base, const route_table *overlay, route_rule *out, uint32_t cap,
                 uint32_t *out_count);

/* A rule whose match block is in place is made ready to be part of a
 * program: its `record`, from `a`. False when the memory could not be
 * had. */
[[nodiscard]] bool route_rule_ready(route_rule *r, arena *a);

#endif /* LOGAGENT_ROUTE_H */
