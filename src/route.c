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
    return !m->has_stream && m->min_severity == LOG_SEV_UNKNOWN && m->field.key == nullptr &&
           m->message == nullptr && expr_is_file_scoped(m->where);
}

match_applies match_rule_applies(const match_rule *m, const pod_identity *id,
                                 const pod_meta *meta)
{
    match_result r = match_rule_check_pod(m, id, meta);
    if (r == MATCH_NO)
        return APPLIES_NEVER;

    if (!match_rule_is_file_scoped(m))
        return APPLIES_MAYBE;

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

static bool condition_holds_n(const kv_condition *c, const char *have, size_t len)
{
    if (!have)
        return c->negated;
    if (!c->value)
        return !c->negated;
    return glob_match_n(c->value, have, len) != c->negated;
}

static bool condition_holds(const kv_condition *c, const char *have)
{
    return condition_holds_n(c, have, have ? strlen(have) : 0);
}

static match_result meta_condition(const char *(*get)(void *, const pod_identity *, const char *),
                                   void *ud, const pod_identity *id, const kv_condition *c)
{
    if (!c->key)
        return MATCH_YES;
    if (!get)
        return MATCH_UNKNOWN;
    return condition_holds(c, get(ud, id, c->key)) ? MATCH_YES : MATCH_NO;
}

static bool field_condition(const kv_condition *c, const log_field *fields, uint32_t count)
{
    if (!c->key)
        return true;

    size_t klen = strlen(c->key);
    for (uint32_t i = 0; i < count; i++) {
        if (fields[i].key_len != klen || memcmp(fields[i].key, c->key, klen) != 0)
            continue;
        return condition_holds_n(c, fields[i].val, fields[i].val_len);
    }
    return condition_holds(c, nullptr);
}

match_result match_rule_check_pod(const match_rule *m, const pod_identity *id,
                                  const pod_meta *meta)
{
    if (!match_rule_matches_path(m, id))
        return MATCH_NO;
    if (!m->label.key && !m->annotation.key && !m->owner && !m->namespace_label.key)
        return MATCH_YES;

    if (!meta || !meta->known || !meta->known(meta->ud, id))
        return MATCH_UNKNOWN;

    match_result r = meta_condition(meta->label, meta->ud, id, &m->label);
    if (r != MATCH_YES)
        return r;
    r = meta_condition(meta->annotation, meta->ud, id, &m->annotation);
    if (r != MATCH_YES)
        return r;
    if (m->namespace_label.key) {
        if (!meta->namespace_known || !meta->namespace_known(meta->ud, id))
            return MATCH_UNKNOWN;
        r = meta_condition(meta->namespace_label, meta->ud, id, &m->namespace_label);
    }
    if (r != MATCH_YES || !m->owner)
        return r;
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
    if (r != MATCH_NO && m->message)
        return MATCH_UNKNOWN;
    if (r == MATCH_NO || !m->where)
        return r;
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
    if (match_rule_check_pod(m, in->id, meta) != MATCH_YES)
        return false;
    if (m->message && !glob_match_n(m->message, in->msg, in->msg_len))
        return false;
    return !m->where || expr_eval(m->where, in, meta) == MATCH_YES;
}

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

const route_rule *route_lookup(const route_table *t, const route_input *in,
                               const pod_meta *meta)
{
    for (uint32_t i = 0; i < t->count; i++) {
        if (match_rule_matches(&t->rules[i].match, in, meta))
            return &t->rules[i];
    }
    return nullptr;
}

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
