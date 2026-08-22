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

#include <stdbool.h>
#include <stdint.h>

#include "cri.h"
#include "record.h"
#include "source.h"

/* Sinks are addressed by bit position in the configured order. Eight is well
 * past what a node needs: each one is an independent queue and an independent
 * copy of every record routed to it. */
#define ROUTE_MAX_SINKS 8u

/* The pod cache, filled from the apiserver watch. All three callbacks may be
 * NULL, which is the state before that watch exists: then nothing is known,
 * every metadata condition is undecidable, and the rules above apply. */
typedef struct pod_meta {
    /* Whether this pod is in the cache at all. This is what separates "the pod
     * has no such label" (a definite no) from "we have never seen this pod" (a
     * question we cannot answer yet). */
    bool (*known)(void *ud, const pod_identity *id);
    const char *(*label)(void *ud, const pod_identity *id, const char *key);
    const char *(*annotation)(void *ud, const pod_identity *id, const char *key);
    /* Bumped whenever anything in the cache changes. A consumer that resolves
     * something per file rather than per record compares this instead of
     * looking the answer up a hundred thousand times a second. Optional. */
    uint32_t (*generation)(void *ud);
    void *ud;
} pod_meta;

/* One "key", "key=glob" or "key!=glob" condition. `key` NULL means the
 * condition is not present at all; `value` NULL means the test is for
 * presence rather than for a value. */
typedef struct {
    const char *key;
    const char *value;
    bool        negated;
} kv_condition;

typedef struct {
    /* NULL means "do not care". All present conditions must hold. */
    const char *namespace_;
    const char *pod;
    const char *container;

    bool       has_stream;
    log_stream stream;

    /* Pod metadata, from the apiserver. */
    kv_condition label;
    kv_condition annotation;

    /* A field lifted out of the record's JSON payload. This is the only
     * condition that depends on the *content* of a log line rather than on
     * where it came from, which is why filters cannot use it -- a filter
     * decides about a whole file, before any line has been read. */
    kv_condition field;

    log_severity min_severity; /* LOG_SEV_UNKNOWN disables the test */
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
} route_input;

typedef enum {
    MATCH_NO = 0,
    MATCH_YES,
    MATCH_UNKNOWN, /* needs pod metadata that is not available */
} match_result;

/* True when the rule only looks at things that are fixed for a whole file --
 * path components and pod metadata -- and so can decide whether to open it.
 * Stream and severity vary from record to record and are rejected there. */
bool match_rule_is_file_scoped(const match_rule *m);

/* True when the rule needs the pod cache. Used to warn at startup about a
 * filter that cannot do anything yet. */
bool match_rule_needs_meta(const match_rule *m);

/* Path-derived conditions only; ignores everything else. */
bool match_rule_matches_path(const match_rule *m, const pod_identity *id);

/* File-scoped, three-valued: path plus labels and annotations. */
match_result match_rule_check(const match_rule *m, const pod_identity *id, const pod_meta *meta);

/* The full per-record test. Undecidable conditions count as "does not match",
 * because routing must never block on enrichment. */
bool match_rule_matches(const match_rule *m, const route_input *in, const pod_meta *meta);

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
} filter_result;

/* An empty include list means "everything"; a non-empty one means "only
 * these". Exclusion is applied afterwards and wins. A rule that cannot be
 * decided yet makes the whole answer FILTER_UNKNOWN rather than guessing. */
filter_result filter_check(const filter_set *f, const pod_identity *id, const pod_meta *meta);

/* Whether any rule in the set needs the pod cache. */
bool filter_needs_meta(const filter_set *f);

/* ----------------------------------------------------------------- route -- */

typedef struct {
    match_rule match;
    bool       drop;
    uint32_t   sinks; /* bitmask over the configured sinks */
    int        line;  /* where the rule was written, for diagnostics */
} route_rule;

typedef struct {
    route_rule *rules;
    uint32_t    count;
} route_table;

/* The first matching rule, or NULL when nothing matches. A table with no
 * catch-all can therefore refuse an entry, which is counted as a drop. */
const route_rule *route_lookup(const route_table *t, const route_input *in,
                               const pod_meta *meta);

#endif /* LOGAGENT_ROUTE_H */
