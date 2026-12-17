#include "route.h"

#include <string.h>

#include <stddef.h>

#include "cond.h"
#include "util.h"

bool route_rule_ready(route_rule *r, arena *a)
{
    cond_match *cm = arena_calloc(a, sizeof(*cm));
    if (!cm || !cond_match_make(cm, a, &r->match))
        return false;
    r->record = cm;
    return true;
}

/* Returns whether `value` matches `pattern`. A nullptr pattern matches
 * anything. A nullptr value matches no pattern, so that a path that could not
 * be parsed does not satisfy "namespace: prod-*". */
static bool field_matches(const char *pattern, const char *value)
{
    if (!pattern)
        return true;
    return value != nullptr && glob_match(pattern, value);
}

bool match_rule_names_pod(const match_rule *m)
{
    return m->namespace_ != nullptr || m->pod != nullptr || m->container != nullptr ||
           m->label.key != nullptr || m->annotation.key != nullptr || m->owner != nullptr ||
           m->namespace_label.key != nullptr || expr_names_pod(m->where);
}

bool match_rule_needs_meta(const match_rule *m)
{
    return m->label.key != nullptr || m->annotation.key != nullptr || m->owner != nullptr ||
           m->namespace_label.key != nullptr || expr_needs_meta(m->where);
}

bool match_rule_is_file_scoped(const match_rule *m)
{
    /* Stream, severity, field and message conditions need the line. A filter
     * decides before any line is read. */
    return !m->has_stream && m->min_severity == LOG_SEV_UNKNOWN && m->field.key == nullptr &&
           m->message == nullptr && expr_is_file_scoped(m->where);
}

match_applies match_rule_applies(const match_rule *m, const pod_identity *id,
                                 const pod_meta *meta)
{
    /* If the pod rules out a match, no record of the file can match. */
    match_result r = match_rule_check_pod(m, id, meta);
    if (r == MATCH_NO)
        return APPLIES_NEVER;

    /* Per-record conditions are never certain before a record is read. The
     * expression is not evaluated without a record (see route.h). */
    if (!match_rule_is_file_scoped(m))
        return APPLIES_MAYBE;

    /* The rule is file-scoped, so the expression can be evaluated with only
     * the pod. */
    match_result full = match_rule_check(m, id, meta);
    if (full == MATCH_NO)
        return APPLIES_NEVER;
    return full == MATCH_YES ? APPLIES_ALWAYS : APPLIES_MAYBE;
}

bool match_rule_is_specific(const match_rule *m)
{
    return m->namespace_ || m->pod || m->container || m->has_stream || m->label.key ||
           m->annotation.key || m->owner || m->namespace_label.key || m->field.key ||
           m->message ||
           m->min_severity != LOG_SEV_UNKNOWN || m->where;
}

bool match_rule_matches_path(const match_rule *m, const pod_identity *id)
{
    return field_matches(m->namespace_, id->namespace_) && field_matches(m->pod, id->pod) &&
           field_matches(m->container, id->container);
}

/* Returns whether a value satisfies a condition. A negated condition also
 * holds when the key is absent. "Not a 2xx" is true for a line with no
 * response code, as users expect, so records are not dropped without
 * notice. */
static bool condition_holds_n(const kv_condition *c, const char *have, size_t len)
{
    if (!have)
        return c->negated;
    if (!c->value)
        return !c->negated; /* presence test */
    return glob_match_n(c->value, have, len) != c->negated;
}

static bool condition_holds(const kv_condition *c, const char *have)
{
    return condition_holds_n(c, have, have ? strlen(have) : 0);
}

/* Tests one label or annotation condition. `get` is nullptr when that kind
 * of metadata is not available at all. */
static match_result meta_condition(const char *(*get)(void *, const pod_identity *, const char *),
                                   void *ud, const pod_identity *id, const kv_condition *c)
{
    if (!c->key)
        return MATCH_YES;
    if (!get)
        return MATCH_UNKNOWN;
    return condition_holds(c, get(ud, id, c->key)) ? MATCH_YES : MATCH_NO;
}

/* Tests a field condition. A record has few fields, so a linear scan is
 * fastest. */
static bool field_condition(const kv_condition *c, const log_field *fields, uint32_t count)
{
    if (!c->key)
        return true;

    size_t klen = strlen(c->key);
    for (uint32_t i = 0; i < count; i++) {
        if (fields[i].key_len != klen || memcmp(fields[i].key, c->key, klen) != 0)
            continue;
        /* Compare the value at its full length, so that long values and
         * values with embedded NULs are compared whole. */
        return condition_holds_n(c, fields[i].val, fields[i].val_len);
    }
    return condition_holds(c, nullptr);
}

/* The caller evaluates the expression. A filter has only the pod, and
 * routing has the whole record. */
match_result match_rule_check_pod(const match_rule *m, const pod_identity *id,
                                  const pod_meta *meta)
{
    if (!match_rule_matches_path(m, id))
        return MATCH_NO;
    if (!m->label.key && !m->annotation.key && !m->owner && !m->namespace_label.key)
        return MATCH_YES;

    /* The pod must be in the cache first. Otherwise "no such label" and "no
     * such pod" look the same, and an opt-in filter would never collect
     * anything. */
    if (!meta || !meta->known || !meta->known(meta->ud, id))
        return MATCH_UNKNOWN;

    match_result r = meta_condition(meta->label, meta->ud, id, &m->label);
    if (r != MATCH_YES)
        return r;
    r = meta_condition(meta->annotation, meta->ud, id, &m->annotation);
    if (r != MATCH_YES)
        return r;
    if (m->namespace_label.key) {
        /* Namespace labels are cached separately from the pod. The namespace
         * may not have been received yet, or namespaces are not watched. */
        if (!meta->namespace_known || !meta->namespace_known(meta->ud, id))
            return MATCH_UNKNOWN;
        r = meta_condition(meta->namespace_label, meta->ud, id, &m->namespace_label);
    }
    if (r != MATCH_YES || !m->owner)
        return r;
    /* Without an owner callback, the condition cannot be decided. A pod that
     * no controller owns has a nullptr owner, which no pattern matches. */
    if (!meta->owner)
        return MATCH_UNKNOWN;
    return field_matches(m->owner, meta->owner(meta->ud, id)) ? MATCH_YES : MATCH_NO;
}

static match_result both(match_result a, match_result b)
{
    if (a == MATCH_NO || b == MATCH_NO)
        return MATCH_NO;
    if (a == MATCH_UNKNOWN || b == MATCH_UNKNOWN)
        return MATCH_UNKNOWN;
    return MATCH_YES;
}

match_result match_rule_check(const match_rule *m, const pod_identity *id, const pod_meta *meta)
{
    match_result r = match_rule_check_pod(m, id, meta);
    /* There is no record here, so a message condition can only give
     * MATCH_UNKNOWN. The config code for every caller of this function
     * refuses message conditions. */
    if (r != MATCH_NO && m->message)
        return MATCH_UNKNOWN;
    if (r == MATCH_NO || !m->where)
        return r;
    /* The rule is file-scoped (require_file_scoped refuses other rules), so
     * an input with only the pod is enough. */
    route_input in = { .id = id };
    return both(r, expr_eval(m->where, &in, meta));
}

bool match_rule_matches(const match_rule *m, const route_input *in, const pod_meta *meta)
{
    if (m->has_stream && m->stream != in->stream)
        return false;
    if (m->min_severity != LOG_SEV_UNKNOWN && in->severity < m->min_severity)
        return false;
    if (!field_condition(&m->field, in->fields, in->field_count))
        return false;
    /* Routing cannot wait for enrichment, so a condition that cannot be
     * decided counts as no match. */
    if (match_rule_check_pod(m, in->id, meta) != MATCH_YES)
        return false;
    /* Test the message last. Its glob backtracks over the whole body, which
     * makes it the most expensive test. */
    if (m->message && !glob_match_n(m->message, in->msg, in->msg_len))
        return false;
    return !m->where || expr_eval(m->where, in, meta) == MATCH_YES;
}

/* ---------------------------------------------------------------- filter -- */

bool filter_needs_meta(const filter_set *f)
{
    for (uint32_t i = 0; i < f->include_count; i++)
        if (match_rule_needs_meta(&f->include[i]))
            return true;
    for (uint32_t i = 0; i < f->exclude_count; i++)
        if (match_rule_needs_meta(&f->exclude[i]))
            return true;
    return false;
}

filter_result filter_check(const filter_set *f, const pod_identity *id, const pod_meta *meta)
{
    /* Only a definite exclusion rejects the file. An exclude rule that
     * cannot be decided yet delays the file, instead of collecting it and
     * then withdrawing it. */
    bool exclude_pending = false;
    for (uint32_t i = 0; i < f->exclude_count; i++) {
        switch (match_rule_check(&f->exclude[i], id, meta)) {
        case MATCH_YES:
            return FILTER_REJECT;
        case MATCH_UNKNOWN:
            exclude_pending = true;
            break;
        case MATCH_NO:
            break;
        }
    }

    if (f->include_count == 0)
        return exclude_pending ? FILTER_UNKNOWN : FILTER_ACCEPT;

    bool include_pending = false;
    for (uint32_t i = 0; i < f->include_count; i++) {
        switch (match_rule_check(&f->include[i], id, meta)) {
        case MATCH_YES:
            return exclude_pending ? FILTER_UNKNOWN : FILTER_ACCEPT;
        case MATCH_UNKNOWN:
            include_pending = true;
            break;
        case MATCH_NO:
            break;
        }
    }
    return include_pending ? FILTER_UNKNOWN : FILTER_REJECT;
}

/* --------------------------------------------------------------- collect -- */

collect_verdict collect_check(const collect_rule *rules, uint32_t count, const pod_identity *id,
                              const pod_meta *meta)
{
    bool pending = false;
    for (uint32_t i = 0; i < count; i++) {
        switch (match_rule_check(&rules[i].match, id, meta)) {
        case MATCH_YES:
            if (pending)
                return COLLECT_UNKNOWN;
            return rules[i].collect ? COLLECT_READ : COLLECT_SKIP;
        case MATCH_UNKNOWN:
            pending = true;
            break;
        case MATCH_NO:
            break;
        }
    }
    return pending ? COLLECT_UNKNOWN : COLLECT_DEFAULT;
}

/* ----------------------------------------------------------------- route -- */

const route_rule *route_lookup(const route_table *t, const route_input *in,
                               const pod_meta *meta)
{
    for (uint32_t i = 0; i < t->count; i++) {
        if (match_rule_matches(&t->rules[i].match, in, meta))
            return &t->rules[i];
    }
    return nullptr;
}

/* Returns whether `a` must be evaluated after `b`. Compares the priority
 * first, then the source (override, LogConfig, configured). Otherwise the
 * original order is kept. */
static bool sorts_after(const route_rule *a, const route_rule *b)
{
    if (a->priority != b->priority)
        return a->priority > b->priority;
    return a->source < b->source;
}

bool route_merge_n(const route_table *const *tables, uint32_t table_count, route_rule *out,
                   uint32_t cap, uint32_t *out_count)
{
    uint32_t n = 0;
    for (uint32_t t = 0; t < table_count; t++) {
        uint32_t count = tables[t] ? tables[t]->count : 0;
        if (n + count > cap)
            return false;
        for (uint32_t i = 0; i < count; i++)
            out[n++] = tables[t]->rules[i];
    }

    /* Insertion sort. It is stable without a tie-break index, runs once per
     * change, and is fastest for a few dozen to a few hundred rules. */
    for (uint32_t i = 1; i < n; i++) {
        route_rule tmp = out[i];
        uint32_t   j   = i;
        while (j > 0 && sorts_after(&out[j - 1], &tmp)) {
            out[j] = out[j - 1];
            j--;
        }
        out[j] = tmp;
    }

    *out_count = n;
    return true;
}

bool route_merge(const route_table *base, const route_table *overlay, route_rule *out, uint32_t cap,
                 uint32_t *out_count)
{
    const route_table *const tables[] = { overlay, base };
    return route_merge_n(tables, 2, out, cap, out_count);
}
