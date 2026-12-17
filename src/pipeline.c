#include "pipeline.h"

#include <stdlib.h>
#include <string.h>

#include "edit.h"
#include "log.h"
#include "loop.h"
#include "metrics.h"
#include "multiline.h"
#include "redact.h"

/* The pipeline's families. The dropped_* and bp_* slots share a family with
 * a "reason" label, fixed per call site, so series resolve once per file. */
enum {
    PM_EMITTED,
    PM_JSON,
    PM_TEXT,
    PM_FIELDS,
    PM_REDACTIONS,
    PM_EDITS,
    PM_DROPPED_RULE,
    PM_DROPPED_UNROUTED,
    PM_DROPPED_OOM,
    PM_BP_SINK,
    PM_BP_INFLIGHT,
    PM_COUNT,
};

struct pipeline {
    const config *cfg;
    sink        **sinks;
    unsigned      sink_count;

    /* Pushed documents, borrowed; nullptr is normal. The overlay is the
     * operators' override document, lc is compiled from the LogConfig
     * resources. They meet only in the merge below. */
    const route_table      *overlay;
    const config_logconfig *lc;
    /* Whether a pushed multiline/text rule reads pod metadata, set at install,
     * so resolution reads the pod-cache generation only when needed. */
    bool    lc_ml_needs_meta;
    bool    lc_text_needs_meta;
    bool    cfg_text_needs_meta;
    metric *overlay_matched;
    metric *restamped;
    const evloop *clock; /* see pipeline_set_clock() */
    metric *logconfig_matched;
    metric *lc_unresolved;

    /* The tables merged into one evaluation order, rebuilt when any changes,
     * so routing is one linear scan wherever an override sits. `merged` points
     * at `merge_buf`, or at the configured table when the buffer could not
     * grow: routing then runs without pushed rules, which the metrics show. */
    route_table merged;
    route_rule *merge_buf;
    uint32_t    merge_cap;
    /* The edit rules in apply order, rebuilt with `merged`: the
     * configuration's, then the LogConfig document's. `edits` is the
     * configuration's own table when the document has none or the buffer could
     * not grow (logged). */
    const edit_table *edits;
    edit_table        edit_merged;
    edit_rule        *edit_buf;
    uint32_t          edit_cap;
    /* Where a file's edit program is made before it is the file's. */
    edit_work   edit_work;
    /* The edit program shared by every file when no rule asks about a pod
     * (edit_table.per_file), made for generation edit_common_tables. Steps:
     * 1 does nothing, 0 could not be made. */
    cond_insn *edit_common;
    uint32_t   edit_common_tables;
    uint16_t   edit_common_steps;
    uint16_t   edit_common_room;
    /* The routing program shared by every file when no rule names a pod
     * (!routes_per_file), made for generation route_common_tables. With one
     * step, route_common_rule is every record's rule, or ROUTE_NO_RULE. */
    cond_insn *route_common;
    uint32_t   route_common_tables;
    uint32_t   route_common_rule;
    uint16_t   route_common_steps;
    uint16_t   route_common_room;
    bool       routes_per_file;
    /* Bumped on every rebuild of `merged` and when the pod cache is replaced;
     * programs are valid for one value. Never 0, which means "no program". */
    uint32_t    merged_gen;

    /* Our own pod, from the Downward API. */
    const char *self_namespace;
    const char *self_pod;
    bool        self_warned;

    /* Working memory for JSON lifting, reset per line rather than freed. */
    arena scratch;
    buf   rendered;
    /* Where a masked message is rebuilt; it may point into `rendered`. */
    buf redacted;

    /* The pod cache (pipeline_set_pod_meta). Until set, every rule that needs
     * a label or an annotation does not match. */
    pod_meta meta;

    /* Families about records carry the workload labels when enabled. */
    metric_family *fam[PM_COUNT];
    metric        *self_skipped; /* about the agent, not about a workload */
    /* Also about the agent: active edit rules, and programs built. */
    metric *edit_rules;
    metric *edit_programs;
    metric *route_programs;
    /* merged_gen when program_made() last logged "no program". */
    uint32_t edit_unmade_tables;
    uint32_t route_unmade_tables;
    bool     edit_unmade_said;
    bool     route_unmade_said;

    bool workload_labels;

    /* The file in hand's series, filled on first use from its own table
     * (source_metric) and cleared when the file changes; the serial catches a
     * relabelled pod, the inode a new source at a freed one's address. */
    const source *memo_src;
    ino_t         memo_ino;
    uint32_t      memo_gen;
    uint32_t      memo_epoch;
    metric       *memo[PM_COUNT];
    /* Record counters also carry "level": series per (file, severity),
     * filled lazily since a file uses one or two levels. */
    metric *memo_lvl[PM_COUNT][LOG_SEV_FATAL + 1];

    /* The text parser for the file the last record came from. */
    const source *tmemo_src;
    uint32_t      tmemo_serial;
    uint32_t      tmemo_gen;
    uint32_t      tmemo_doc_gen;
    uint32_t      tmemo_meta_gen;
    text_mode     tmemo_mode;

    /* The redact rule for that file and the scanner's plan for it. Both point
     * into the config arena; the generation check remakes them after a
     * reload. Redact rules are path-only, so no pod-cache generation. */
    const source      *rmemo_src;
    uint32_t           rmemo_serial;
    uint32_t           rmemo_gen;
    const redact_rule *rmemo_rule;
    /* Made per rule, not per file: most files share a rule. */
    redact_plan        rmemo_plan;
    uint32_t           rmemo_plan_gen;
};

/* The "reason" a slot counts, or nullptr for a family without one. */
static const char *reason_of(unsigned which)
{
    switch (which) {
    case PM_DROPPED_RULE:     return "routing_rule";
    case PM_DROPPED_UNROUTED: return "no_matching_route";
    case PM_DROPPED_OOM:      return "out_of_memory";
    case PM_BP_SINK:          return "sink_queue_full";
    case PM_BP_INFLIGHT:      return "inflight_full";
    default:                  return nullptr;
    }
}

/* The families that count records, the only ones a severity fits. */
static bool leveled(unsigned which)
{
    return which == PM_EMITTED || which == PM_DROPPED_RULE || which == PM_DROPPED_UNROUTED ||
           which == PM_DROPPED_OOM;
}

/* The configuration's spellings, to match the min_severity users write. */
static const char *level_label(log_severity sev)
{
    switch (sev) {
    case LOG_SEV_TRACE:  return "trace";
    case LOG_SEV_DEBUG:  return "debug";
    case LOG_SEV_INFO:   return "info";
    case LOG_SEV_NOTICE: return "notice";
    case LOG_SEV_WARN:   return "warn";
    case LOG_SEV_ERROR:  return "error";
    case LOG_SEV_FATAL:  return "fatal";
    case LOG_SEV_UNKNOWN: break;
    }
    return "unknown";
}

/* Where a leveled family's series sit in a file's table, after one slot per
 * family: eight per family, one per severity. */
static unsigned level_block(unsigned which)
{
    switch (which) {
    case PM_EMITTED:          return 0;
    case PM_DROPPED_RULE:     return 1;
    case PM_DROPPED_UNROUTED: return 2;
    default:                  return 3; /* PM_DROPPED_OOM */
    }
}

static_assert(PM_COUNT + 4 * (LOG_SEV_FATAL + 1) <= SOURCE_SERIES_PIPELINE,
              "the pipeline's families outgrew their share of a file's table");

/* One series of a family: the file's, via its table, when workload labels
 * are on and there is a file; otherwise the family's one series for that
 * reason and level. `sev` is negative for a family without a level. */
static metric *resolve(pipeline *p, source *src, unsigned which, int sev)
{
    const char *lead[2];
    unsigned    n      = 0;
    const char *reason = reason_of(which);

    if (reason)
        lead[n++] = reason;
    if (sev >= 0)
        lead[n++] = level_label((log_severity)sev);

    if (!p->workload_labels || !src)
        return metrics_seriesv(p->fam[which], lead, n);

    unsigned slot = sev < 0 ? which
                            : PM_COUNT + level_block(which) * (LOG_SEV_FATAL + 1) + (unsigned)sev;
    return source_metric(src, SOURCE_SERIES_TAILER + slot, p->fam[which], lead, n);
}

/* Points the memo at the file in hand, clearing it when that changes. The
 * first time with a file's current labels, every non-leveled series is made,
 * zeros included; leveled ones wait for a severity. */
static void memo_for(pipeline *p, source *src)
{
    uint32_t gen = src ? src->serial : 0;
    ino_t    ino = src ? src->ino : 0;
    if (p->memo_src == src && p->memo_ino == ino && p->memo_gen == gen &&
        p->memo_epoch == metrics_epoch())
        return;
    memset(p->memo, 0, sizeof(p->memo));
    memset(p->memo_lvl, 0, sizeof(p->memo_lvl));
    p->memo_src   = src;
    p->memo_ino   = ino;
    p->memo_gen   = gen;
    p->memo_epoch = metrics_epoch();
    if (!src || source_series_claim(src, 1))
        for (unsigned i = 0; i < PM_COUNT; i++)
            if (!leveled(i))
                p->memo[i] = resolve(p, src, i, -1);
}

static void set_workload_labels(pipeline *p, bool on)
{
    p->workload_labels = on;
    p->memo_src        = nullptr;
    p->memo_epoch      = 0; /* no registry has this epoch: the next use empties the memo */
    if (!on)
        memo_for(p, nullptr);
}

/* First decisive match in a pushed list, as in collect_check: an undecidable
 * rule ahead of a match leaves it open. -1: nothing decides this file; -2:
 * not decidable yet. */
static int lc_first_match(const match_rule *rules, size_t stride, uint32_t count,
                          const pod_identity *id, const pod_meta *meta)
{
    bool pending = false;
    for (uint32_t i = 0; i < count; i++) {
        const match_rule *m =
            (const match_rule *)(const void *)((const char *)rules + i * stride);
        switch (match_rule_check(m, id, meta)) {
        case MATCH_YES:
            if (pending)
                return -2;
            return (int)i;
        case MATCH_UNKNOWN:
            pending = true;
            break;
        case MATCH_NO:
            break;
        }
    }
    return pending ? -2 : -1;
}

static uint32_t meta_generation(const pipeline *p)
{
    return p->meta.generation ? p->meta.generation(p->meta.ud) : 0;
}

/* Which text parser this file's lines get, resolved once per file like the
 * multiline rule: it belongs to the container, not the line. */
static text_mode text_mode_for(pipeline *p, const source *src)
{
    /* Keyed on the serial as well as the pointer: a new source can land at a
     * freed one's address and must not inherit its parser. */
    uint32_t doc_gen  = config_logconfig_generation(p->lc);
    uint32_t meta_gen = (p->lc_text_needs_meta || p->cfg_text_needs_meta) ? meta_generation(p)
                                                                          : 0;
    if (p->tmemo_src != src || p->tmemo_serial != src->serial ||
        p->tmemo_gen != p->cfg->generation || p->tmemo_doc_gen != doc_gen ||
        p->tmemo_meta_gen != meta_gen) {
        p->tmemo_src      = src;
        p->tmemo_serial   = src->serial;
        p->tmemo_gen      = p->cfg->generation;
        p->tmemo_doc_gen  = doc_gen;
        p->tmemo_meta_gen = meta_gen;

        uint32_t             n  = 0;
        const text_override *tr = config_logconfig_text(p->lc, &n);
        int                  at = n ? lc_first_match(&tr[0].match, sizeof(*tr), n, &src->pod,
                                                     &p->meta)
                                    : -1;
        if (at >= 0) {
            p->tmemo_mode = tr[at].mode;
            /* auto from a resource asks for detection, not to forget a
             * format: a configured rule naming this container's format still
             * wins; the ConfigMap's default does not. */
            if (p->tmemo_mode == TEXT_AUTO) {
                text_mode named;
                if (config_text_rule_for_meta(p->cfg, &src->pod, &p->meta, &named))
                    p->tmemo_mode = named;
            }
        } else {
            if (at == -2)
                metric_inc(p->lc_unresolved);
            p->tmemo_mode = config_text_for_meta(p->cfg, &src->pod, &p->meta);
        }
    }
    return p->tmemo_mode;
}

/* Which redact rule this file's records get, resolved once per file. */
static const redact_rule *redact_for(pipeline *p, const source *src)
{
    if (p->rmemo_src != src || p->rmemo_serial != src->serial ||
        p->rmemo_gen != p->cfg->generation) {
        p->rmemo_src    = src;
        p->rmemo_serial = src->serial;
        p->rmemo_gen    = p->cfg->generation;
        p->rmemo_rule   = config_redact_for(p->cfg, &src->pod);
        if (p->rmemo_plan.rule != p->rmemo_rule || p->rmemo_plan_gen != p->cfg->generation) {
            redact_plan_init(&p->rmemo_plan, p->rmemo_rule);
            p->rmemo_plan_gen = p->cfg->generation;
        }
    }
    return p->rmemo_rule;
}

/* The sinks a pod's annotation names, as a bitmask; "none" and "" mean
 * nowhere. `src` is for warnings and may be nullptr: the open-file check
 * reads the value here too, before any source exists. *usable is false when
 * only unconfigured sinks are named: a typo must not switch off a workload's
 * logs, so the caller routes by the table. */
static uint32_t sink_mask_of(const pipeline *p, const char *value, const source *src,
                             const char *key, bool *usable)
{
    uint32_t mask    = 0;
    bool     named   = false; /* the value listed something */
    bool     settled = false; /* ... and at least one of those was an answer */
    for (const char *at = value; *at;) {
        while (*at == ' ' || *at == ',')
            at++;
        if (!*at)
            break;
        const char *end = at;
        while (*end && *end != ',' && *end != ' ')
            end++;

        size_t len = (size_t)(end - at);
        named      = true;
        if (len == 4 && memcmp(at, "none", 4) == 0) {
            settled = true;
            at      = end;
            continue;
        }

        char name[CONFIG_NAME_MAX];
        if (len >= sizeof(name)) {
            if (src) {
                char who[SOURCE_DESCRIBE_MAX];
                log_warn("%s: annotation %s names a sink whose name is too long to be one; "
                         "ignoring it",
                         source_describe(src, who, sizeof who), key);
            }
            at = end;
            continue;
        }
        memcpy(name, at, len);
        name[len] = '\0';

        int idx = config_sink_index(p->cfg, name);
        if (idx < 0) {
            if (src) {
                char who[SOURCE_DESCRIBE_MAX];
                log_warn("%s: annotation %s names sink \"%s\", which is not configured; "
                         "ignoring it",
                         source_describe(src, who, sizeof who), key, name);
            }
        } else {
            mask |= 1u << (unsigned)idx;
            settled = true;
        }
        at = end;
    }
    *usable = !named || settled;
    return mask;
}

/* A pod may name the sinks for its records. Resolved once per file. */
static void resolve_sink_override(pipeline *p, source *src)
{
    const char *key = p->cfg->enrich.sink_annotation;
    if (!key || !*key || !p->meta.annotation) {
        /* Switched off (an empty key, allowed on reload): open files must
         * drop an override resolved before. Gated on the config generation,
         * so the common case is one comparison per record. */
        if (src->sink_cfg_gen != p->cfg->generation) {
            src->sink_cfg_gen      = p->cfg->generation;
            src->has_sink_override = false;
            src->sink_override     = 0;
        }
        return;
    }

    uint32_t gen = p->meta.generation ? p->meta.generation(p->meta.ud) : 1;
    if (src->sink_gen == gen && src->sink_cfg_gen == p->cfg->generation)
        return;

    /* A pod the cache no longer knows has not withdrawn its annotation:
     * clearing the override would ship the last records of a pod annotated
     * "none". The mask stands; after a reload it is resolved again from the
     * saved value, or without one keeps its bit positions. */
    const char *value;
    if (p->meta.known && !p->meta.known(p->meta.ud, &src->pod)) {
        if (src->sink_cfg_gen == p->cfg->generation || !src->sink_choice)
            return;
        src->sink_cfg_gen = p->cfg->generation;
        value             = src->sink_choice;
    } else {
        src->sink_gen     = gen;
        src->sink_cfg_gen = p->cfg->generation;
        value             = p->meta.annotation(p->meta.ud, &src->pod, key);
        /* Saved for when the pod cannot be asked. Without memory for it,
         * the mask keeps its bit positions across a reload. */
        if (!value || !src->sink_choice || strcmp(src->sink_choice, value) != 0) {
            free(src->sink_choice);
            src->sink_choice = value ? strdup(value) : nullptr;
        }
    }

    /* Reset only once the cache has answered, so "no annotation" is a fact
     * about the pod, not about what the cache knows. */
    src->has_sink_override = false;
    src->sink_override     = 0;
    if (!value)
        return;

    bool     usable;
    uint32_t mask = sink_mask_of(p, value, src, key, &usable);
    char     who[SOURCE_DESCRIBE_MAX];
    if (!usable) {
        /* Every name was unconfigured (warned above): the table decides. */
        log_warn("route: %s: annotation %s names no configured sink; routing by the table",
                 source_describe(src, who, sizeof who), key);
        return;
    }

    src->has_sink_override = true;
    src->sink_override     = mask;
    log_debug("route: %s: sinks overridden by %s to 0x%x", source_describe(src, who, sizeof who),
              key, src->sink_override);
}

/* The series of a non-leveled family for the record's source; leveled ones
 * are pml()'s. Both trust the memo, which pipeline_emit() points at the
 * record's file after resolving its workload. */
static metric *pm(pipeline *p, source *src, unsigned which)
{
    if (leveled(which))
        return nullptr;
    if (!p->memo[which])
        p->memo[which] = resolve(p, src, which, -1);
    return p->memo[which];
}

/* pm() for the leveled families: one series per severity seen. */
static metric *pml(pipeline *p, source *src, unsigned which, log_severity sev)
{
    metric **slot = &p->memo_lvl[which][sev];
    if (!*slot)
        *slot = resolve(p, src, which, (int)sev);
    return *slot;
}

pipeline *pipeline_new(void)
{
    pipeline *p = calloc(1, sizeof(*p));
    if (!p)
        return nullptr;

    /* One block fits any log line worth parsing; the arena grows if needed. */
    arena_init(&p->scratch, 32u * 1024u);

    /* The workload keys in value order; RW puts "reason" first. */
    const char *const *W = SOURCE_LABEL_KEYS;
    static const char *RW[1 + SOURCE_LABEL_COUNT];
    RW[0] = "reason";
    for (unsigned i = 0; i < SOURCE_LABEL_COUNT; i++)
        RW[1 + i] = SOURCE_LABEL_KEYS[i];
    /* Record counters carry the level ahead of the workload labels:
     * trailing nullptr labels render as absent, which keeps these usable with
     * workload_metrics off. */
    static const char *LW[2 + SOURCE_LABEL_COUNT];
    LW[0] = "level";
    for (unsigned i = 0; i < SOURCE_LABEL_COUNT; i++)
        LW[1 + i] = SOURCE_LABEL_KEYS[i];
    static const char *RLW[2 + SOURCE_LABEL_COUNT];
    RLW[0] = "reason";
    RLW[1] = "level";
    for (unsigned i = 0; i < SOURCE_LABEL_COUNT; i++)
        RLW[2 + i] = SOURCE_LABEL_KEYS[i];

    p->fam[PM_EMITTED] = metrics_definev("logagent_records_emitted_total", METRIC_COUNTER,
                                         "Records handed to the sinks.", LW,
                                         1 + SOURCE_LABEL_COUNT);
    p->fam[PM_JSON] =
        metrics_definev("logagent_json_parsed_total", METRIC_COUNTER,
                        "Log lines that parsed as a JSON object and were lifted.", W, SOURCE_LABEL_COUNT);
    /* Its own family, not a label on the JSON one: a text rule that stops
     * matching shows here as a rate falling to zero. */
    p->fam[PM_TEXT] =
        metrics_definev("logagent_text_parsed_total", METRIC_COUNTER,
                        "Log lines a text parser recognised (logfmt, spring, nginx and the rest) and lifted.",
                        W, SOURCE_LABEL_COUNT);
    p->fam[PM_FIELDS] = metrics_definev("logagent_fields_lifted_total", METRIC_COUNTER,
                                        "Key/value pairs lifted out of log lines by either parser.", W, SOURCE_LABEL_COUNT);
    p->fam[PM_REDACTIONS] =
        metrics_definev("logagent_redactions_total", METRIC_COUNTER,
                        "Sensitive values masked out of records before delivery.", W,
                        SOURCE_LABEL_COUNT);
    p->fam[PM_EDITS] =
        metrics_definev("logagent_fields_edited_total", METRIC_COUNTER,
                        "Fields of records removed, renamed or set by the edit rules.", W,
                        SOURCE_LABEL_COUNT);

    /* This one is about the agent rather than about a workload. */
    p->self_skipped = metrics_series(
        metrics_define("logagent_self_logs_skipped_total", METRIC_COUNTER,
                       "Times the agent declined to collect its own container log.", nullptr),
        nullptr);

    p->edit_rules = metrics_series(
        metrics_define("logagent_edit_rules", METRIC_GAUGE,
                       "Active edit rules, from the configuration file and the LogConfig document.",
                       nullptr),
        nullptr);
    p->edit_programs = metrics_series(
        metrics_define("logagent_edit_programs_built_total", METRIC_COUNTER,
                       "Times the edit rules were compiled into the program a file's records run "
                       "through. While no rule asks about a pod, one program serves every file; "
                       "otherwise each file gets its own. It is rebuilt when the rules change or "
                       "what is known of the file's pod changes. A count that rises while nothing "
                       "changes means programs are rebuilt over and over, and that is then the "
                       "cost of the rules.",
                       nullptr),
        nullptr);
    p->route_programs = metrics_series(
        metrics_define("logagent_route_programs_built_total", METRIC_COUNTER,
                       "Times the routing table was compiled into the program that routes a file's "
                       "records. While no rule names a pod, one program serves every file; "
                       "otherwise each file gets its own. It is rebuilt when the table changes (a "
                       "reload, pushed overrides, a LogConfig) or when what is known of the file's "
                       "pod changes. A count that rises while nothing changes means programs are "
                       "rebuilt over and over, and that is then the cost of routing.",
                       nullptr),
        nullptr);

    /* A time read from a line far from when it was written: see
     * believed_time(). */
    p->restamped = metrics_series(
        metrics_define("logagent_records_restamped_total", METRIC_COUNTER,
                       "Records whose own time was more than a day before the container "
                       "runtime's stamp or more than five minutes after it, and which carry "
                       "the stamp instead.",
                       nullptr),
        nullptr);

    /* An override can be accepted by every agent and still match nothing (a
     * misspelled label, a renamed namespace); this shows whether it does. */
    p->overlay_matched = metrics_series(
        metrics_define("logagent_overlay_matched_total", METRIC_COUNTER,
                       "Records routed by a rule pushed from the control plane rather than by "
                       "the configured table.", nullptr),
        nullptr);
    p->logconfig_matched = metrics_series(
        metrics_define("logagent_logconfig_matched_total", METRIC_COUNTER,
                       "Records routed by a rule compiled from a LogConfig resource.", nullptr),
        nullptr);
    /* Should stay at zero: deferral at open waits for the metadata. A rise
     * means the configured fallback chose a join or parse mode instead. */
    p->lc_unresolved = metrics_series(
        metrics_define("logagent_logconfig_unresolved_total", METRIC_COUNTER,
                       "Multiline or text resolutions that fell back because pod metadata "
                       "was unavailable.", nullptr),
        nullptr);

    metric_family *dropped = metrics_definev("logagent_records_dropped_total", METRIC_COUNTER,
                                             "Records discarded before delivery.", RLW,
                                             2 + SOURCE_LABEL_COUNT);
    p->fam[PM_DROPPED_RULE]     = dropped;
    p->fam[PM_DROPPED_UNROUTED] = dropped;
    p->fam[PM_DROPPED_OOM]      = dropped;

    metric_family *bp = metrics_definev("logagent_backpressure_total", METRIC_COUNTER,
                                        "Times reading stopped to let the pipeline catch up.",
                                        RW, 1 + SOURCE_LABEL_COUNT);
    p->fam[PM_BP_SINK]     = bp;
    p->fam[PM_BP_INFLIGHT] = bp;

    /* Series are resolved by pipeline_configure(), before the first record. */
    return p;
}

void pipeline_free(pipeline *p)
{
    if (!p)
        return;
    arena_free(&p->scratch);
    buf_free(&p->rendered);
    buf_free(&p->redacted);
    free(p->merge_buf);
    free(p->edit_buf);
    edit_work_free(&p->edit_work);
    free(p->edit_common);
    free(p->route_common);
    free(p);
}

static bool rebuild_merged(pipeline *p);

void pipeline_configure(pipeline *p, const config *cfg, sink **sinks, unsigned sink_count)
{
    p->cfg        = cfg;
    p->sinks      = sinks;
    p->sink_count = sink_count;

    /* Whether text rules read pod metadata: gates memo and accept deferral. */
    p->cfg_text_needs_meta = config_text_needs_meta(cfg);

    /* Before anything routes by it. A failure is logged and leaves routing
     * on the configured table just installed. */
    (void)rebuild_merged(p);

    set_workload_labels(p, cfg->enrich.workload_metrics);
}

/* Room in the merged table's buffer for `want` rules. */
static bool merged_room(pipeline *p, uint32_t want)
{
    if (want <= p->merge_cap)
        return true;
    route_rule *grown = realloc(p->merge_buf, (size_t)want * sizeof(*grown));
    if (!grown)
        return false;
    p->merge_buf = grown;
    p->merge_cap = want;
    return true;
}

/* Rebuilds the evaluation order. Called only when the configuration, the
 * overrides or the LogConfig document change, or the buffer moves: the table
 * holds rules copied from those documents and borrows their strings. */
static bool merged_table(pipeline *p);

/* The edit rules in the order they apply. */
static bool merged_edits(pipeline *p)
{
    const edit_table *own  = p->cfg ? &p->cfg->edit : nullptr;
    const edit_table *lce  = config_logconfig_edit(p->lc);
    const uint32_t    mine = own ? own->count : 0, theirs = lce ? lce->count : 0;

    p->edits = own;
    bool ok  = true;
    if (theirs) {
        if (mine + theirs > p->edit_cap) {
            edit_rule *grown = realloc(p->edit_buf, (size_t)(mine + theirs) * sizeof(*grown));
            if (grown) {
                p->edit_buf = grown;
                p->edit_cap = mine + theirs;
            }
        }
        if (mine + theirs <= p->edit_cap) {
            if (mine)
                memcpy(p->edit_buf, own->rules, (size_t)mine * sizeof(*p->edit_buf));
            memcpy(p->edit_buf + mine, lce->rules, (size_t)theirs * sizeof(*p->edit_buf));
            p->edit_merged = (edit_table){ .rules = p->edit_buf, .count = mine + theirs };
            edit_table_ready(&p->edit_merged);
            p->edits = &p->edit_merged;
        } else {
            log_error("edit: no memory for the LogConfig resources' %u edit rule(s); the "
                      "ConfigMap's apply alone",
                      theirs);
            ok = false;
        }
    }
    metric_set(p->edit_rules, p->edits ? p->edits->count : 0);
    return ok;
}

static bool rebuild_merged(pipeline *p)
{
    bool ok = merged_table(p);
    ok &= merged_edits(p);
    /* No rule names a pod: one program for every file; else one per file. */
    p->routes_per_file = false;
    for (uint32_t i = 0; i < p->merged.count && !p->routes_per_file; i++)
        p->routes_per_file = match_rule_names_pod(&p->merged.rules[i].match);
    return ok;
}

static bool merged_table(pipeline *p)
{
    /* Every path below installs a new table, so all programs are stale. */
    if (++p->merged_gen == 0)
        p->merged_gen = 1;

    const route_table *lct = config_logconfig_routes(p->lc);

    uint32_t n_cfg = p->cfg ? p->cfg->routes.count : 0;
    uint32_t n_lc  = lct ? lct->count : 0;
    uint32_t n_ov  = p->overlay ? p->overlay->count : 0;
    uint32_t want  = n_cfg + n_lc + n_ov;

    if (!n_ov && !n_lc) {
        /* Nothing to merge: borrow the configured table (also the fallback). */
        p->merged = p->cfg ? p->cfg->routes : (route_table){ nullptr, 0 };
        return true;
    }

    if (!merged_room(p, want)) {
        log_error("route: no memory for the merged rule table (%u rules)", want);
        p->merged = p->cfg ? p->cfg->routes : (route_table){ nullptr, 0 };
        return false;
    }

    const route_table *const tables[] = { p->cfg ? &p->cfg->routes : nullptr, lct, p->overlay };
    uint32_t n = 0;
    if (!route_merge_n(tables, 3, p->merge_buf, p->merge_cap, &n)) {
        p->merged = p->cfg ? p->cfg->routes : (route_table){ nullptr, 0 };
        return false;
    }
    p->merged.rules = p->merge_buf;
    p->merged.count = n;
    return true;
}

bool pipeline_set_overlay(pipeline *p, const route_table *overlay)
{
    const route_table *prev = p->overlay;

    p->overlay = overlay;
    if (rebuild_merged(p))
        return true;

    /* Clearing: nothing to restore, the caller is releasing them. */
    if (!overlay)
        return false;

    /* All or nothing: the previous overrides stay active. Left pointing at
     * the new ones, the pipeline would apply them at the next rebuild. */
    p->overlay = prev;
    (void)rebuild_merged(p);
    return false;
}

bool pipeline_reserve(pipeline *p, uint32_t rules)
{
    route_rule *was = p->merge_buf;
    if (!merged_room(p, rules))
        return false;
    /* The buffer moved under the table and the programs: rebuild. */
    if (p->merge_buf != was)
        (void)rebuild_merged(p);
    return true;
}

bool pipeline_set_logconfig(pipeline *p, const config_logconfig *doc)
{
    const config_logconfig *prev      = p->lc;
    bool                    prev_ml   = p->lc_ml_needs_meta;
    bool                    prev_text = p->lc_text_needs_meta;

    p->lc = doc;

    uint32_t                  n  = 0;
    const multiline_override *mr = config_logconfig_multiline(doc, &n);
    p->lc_ml_needs_meta          = false;
    for (uint32_t i = 0; i < n; i++)
        if (match_rule_needs_meta(&mr[i].match))
            p->lc_ml_needs_meta = true;

    const text_override *tr = config_logconfig_text(doc, &n);
    p->lc_text_needs_meta   = false;
    for (uint32_t i = 0; i < n; i++)
        if (match_rule_needs_meta(&tr[i].match))
            p->lc_text_needs_meta = true;

    /* Force the text parser memo: the lists changed even if no generation it
     * watches did (the needs-meta flags gate the pod-cache generation). */
    p->tmemo_src = nullptr;

    if (rebuild_merged(p))
        return true;

    /* Clearing: nothing to restore; routing uses the configured table. */
    if (!doc)
        return false;

    /* All or nothing: without its routes, the new document's other sections
     * would apply unreported. The previous document comes back. */
    p->lc                = prev;
    p->lc_ml_needs_meta  = prev_ml;
    p->lc_text_needs_meta = prev_text;
    (void)rebuild_merged(p);
    return false;
}

void pipeline_set_clock(pipeline *p, const evloop *loop)
{
    p->clock = loop;
}

void pipeline_set_self(pipeline *p, const char *namespace_, const char *pod)
{
    p->self_namespace = namespace_;
    p->self_pod       = pod;
}

/* The agent's own container log is skipped unless input.collect_self is
 * set: its own messages would feed themselves. By Downward API identity, so
 * only in Kubernetes; the watcher also matches our stdout/stderr inodes. */
static bool is_self(const pipeline *p, const pod_identity *id)
{
    if (!p->self_namespace || !p->self_pod || !id->namespace_ || !id->pod)
        return false;
    return strcmp(p->self_namespace, id->namespace_) == 0 && strcmp(p->self_pod, id->pod) == 0;
}

bool pipeline_routes_nowhere(void *ud, const pod_identity *id)
{
    pipeline *p = ud;
    if (!p->cfg)
        return false;

    /* A pod that names its own sinks bypasses the table. An empty mask
     * ("none") settles it: the file need not be read. */
    const char *key = p->cfg->enrich.sink_annotation;
    if (key && *key && p->meta.annotation && p->meta.known) {
        /* An unknown pod's annotation could name a sink: a deleted pod
         * whose file is still read keeps routing by its last override. */
        if (!p->meta.known(p->meta.ud, id))
            return false;
        const char *value = p->meta.annotation(p->meta.ud, id, key);
        if (value) {
            /* As on the record path: naming nothing configured is a typo,
             * and the table decides. */
            bool     usable;
            uint32_t mask = sink_mask_of(p, value, nullptr, key, &usable);
            if (usable)
                return mask == 0;
        }
    }

    for (uint32_t i = 0; i < p->merged.count; i++) {
        const route_rule *r = &p->merged.rules[i];
        match_applies     a = match_rule_applies(&r->match, id, &p->meta);
        if (a == APPLIES_NEVER)
            continue;
        if (!r->drop && r->sinks != 0)
            return false; /* this one could deliver something */
        if (a == APPLIES_ALWAYS)
            return true; /* nothing reaches past a certain drop */
    }
    /* Nothing matched: records are dropped as unrouted, yet the file is read,
     * since only reading moves the drop counter (no_matching_route) that
     * shows a forgotten catch-all. */
    return false;
}

bool pipeline_delivers_now(void *ud, const pod_identity *id)
{
    pipeline *p = ud;
    if (!p->cfg)
        return true;

    bool known = p->meta.known && p->meta.known(p->meta.ud, id);

    /* The pod's own answer, where the record path would take it: only from
     * a cache that knows the pod. */
    const char *key = p->cfg->enrich.sink_annotation;
    if (key && *key && p->meta.annotation && known) {
        const char *value = p->meta.annotation(p->meta.ud, id, key);
        if (value) {
            bool     usable;
            uint32_t mask = sink_mask_of(p, value, nullptr, key, &usable);
            if (usable)
                return mask != 0;
        }
    }

    for (uint32_t i = 0; i < p->merged.count; i++) {
        const route_rule *r = &p->merged.rules[i];
        match_applies     a = match_rule_applies(&r->match, id, &p->meta);
        if (a == APPLIES_NEVER)
            continue;
        if (r->drop || r->sinks == 0) {
            if (a == APPLIES_ALWAYS)
                return false;
            continue;
        }
        if (a == APPLIES_ALWAYS)
            return true;
        /* Uncertain by the record (some records pass) or by the pod (not
         * known yet); an expression reading pod metadata asks per record. */
        if (!match_rule_is_file_scoped(&r->match) &&
            match_rule_check_pod(&r->match, id, &p->meta) == MATCH_YES &&
            (known || !expr_needs_meta(r->match.where)))
            return true;
    }
    return false;
}

bool pipeline_delivery_waits_on_pod(void *ud, const pod_identity *id)
{
    pipeline *p = ud;
    if (!p->cfg || (p->meta.known && p->meta.known(p->meta.ud, id)))
        return false;

    /* A pod that may name its own destinations is one whose annotation
     * nobody can read yet either. */
    const char *key = p->cfg->enrich.sink_annotation;
    if (key && *key && p->meta.annotation)
        return true;

    for (uint32_t i = 0; i < p->merged.count; i++) {
        const route_rule *r = &p->merged.rules[i];
        match_applies     a = match_rule_applies(&r->match, id, &p->meta);
        if (a == APPLIES_NEVER)
            continue;
        if (r->drop || r->sinks == 0) {
            if (a == APPLIES_ALWAYS)
                return false; /* nothing reaches past it, whatever the pod is */
            continue;
        }
        if (match_rule_check_pod(&r->match, id, &p->meta) == MATCH_UNKNOWN ||
            expr_needs_meta(r->match.where))
            return true;
        if (a == APPLIES_ALWAYS)
            return false;
    }
    return false;
}

filter_result pipeline_accept_file(void *ud, const pod_identity *id)
{
    pipeline *p = ud;

    if (!p->cfg->input.collect_self && is_self(p, id)) {
        metric_inc(p->self_skipped);
        if (!p->self_warned) {
            p->self_warned = true;
            log_info("not collecting my own container log (%s/%s); set input.collect_self to "
                     "override",
                     id->namespace_, id->pod);
        }
        return FILTER_REJECT;
    }

    /* Pushed collect rules come first and can overrule the configured
     * filters either way. Undecidable defers, as in a filter. */
    uint32_t            cn = 0;
    const collect_rule *cr = config_logconfig_collect(p->lc, &cn);
    bool                asked_for = false;
    switch (collect_check(cr, cn, id, &p->meta)) {
    case COLLECT_SKIP:
        return FILTER_SUPPRESS;
    case COLLECT_READ:
        /* Overrules only the filters; how it is read is decided below. */
        asked_for = true;
        break;
    case COLLECT_UNKNOWN:
        return FILTER_UNKNOWN;
    case COLLECT_DEFAULT:
        break;
    }

    if (!asked_for) {
        filter_result verdict = filter_check(&p->cfg->input.filter, id, &p->meta);
        if (verdict != FILTER_ACCEPT)
            return verdict;
    }

    /* However it was accepted, a file whose pushed multiline or text rule is
     * undecidable yet is held back: a wrong join from the first line cannot
     * be undone. */
    uint32_t                  n  = 0;
    const multiline_override *mr = config_logconfig_multiline(p->lc, &n);
    if (n && lc_first_match(&mr[0].match, sizeof(*mr), n, id, &p->meta) == -2)
        return FILTER_UNKNOWN;
    const text_override *tr = config_logconfig_text(p->lc, &n);
    if (n && lc_first_match(&tr[0].match, sizeof(*tr), n, id, &p->meta) == -2)
        return FILTER_UNKNOWN;
    /* Configured text rules can read metadata too: same reason. */
    if (p->cfg_text_needs_meta && config_text_undecided(p->cfg, id, &p->meta))
        return FILTER_UNKNOWN;
    return FILTER_ACCEPT;
}

void pipeline_set_pod_meta(pipeline *p, const pod_meta *meta)
{
    p->meta = *meta;
    /* A new cache: its generations mean nothing to existing memos. */
    if (++p->merged_gen == 0)
        p->merged_gen = 1;
}

bool pipeline_needs_pod_metadata(const pipeline *p)
{
    if (filter_needs_meta(&p->cfg->input.filter))
        return true;
    for (uint32_t i = 0; i < p->cfg->routes.count; i++) {
        if (match_rule_needs_meta(&p->cfg->routes.rules[i].match))
            return true;
    }
    if (p->cfg->edit.needs_meta)
        return true;
    uint32_t            cn = 0;
    const collect_rule *cr = config_logconfig_collect(p->lc, &cn);
    for (uint32_t i = 0; i < cn; i++) {
        if (match_rule_needs_meta(&cr[i].match))
            return true;
    }
    return p->lc_ml_needs_meta || p->lc_text_needs_meta;
}

bool pipeline_has_pod_metadata(const pipeline *p)
{
    return p->meta.known != nullptr;
}

const multiline_rule *pipeline_multiline(void *ud, source *src)
{
    pipeline *p = ud;

    /* Resolved once per file. The generations make reloads safe: the cached
     * pointer points into the config's or the document's arena. A pushed rule
     * may also name a label, hence the pod-cache generation. */
    uint32_t doc_gen  = config_logconfig_generation(p->lc);
    uint32_t meta_gen = p->lc_ml_needs_meta ? meta_generation(p) : 0;
    if (src->ml_gen != p->cfg->generation || src->ml_doc_gen != doc_gen ||
        src->ml_meta_gen != meta_gen) {
        src->ml_gen      = p->cfg->generation;
        src->ml_doc_gen  = doc_gen;
        src->ml_meta_gen = meta_gen;

        uint32_t                  n  = 0;
        const multiline_override *mr = config_logconfig_multiline(p->lc, &n);
        int at = n ? lc_first_match(&mr[0].match, sizeof(*mr), n, &src->pod, &p->meta) : -1;
        if (at >= 0) {
            src->ml_rule = &mr[at].rule;
            /* As for the parser: a resource's auto loses to a configured
             * rule naming this file, never to the configured default. */
            if (src->ml_rule->mode == ML_AUTO) {
                const multiline_rule *named = config_multiline_rule_for(p->cfg, &src->pod);
                if (named)
                    src->ml_rule = named;
            }
        } else {
            /* Undecidable: counted, and the configured rule applies rather
             * than holding the line. Deferral at open keeps this rare. */
            if (at == -2)
                metric_inc(p->lc_unresolved);
            src->ml_rule = config_multiline_for(p->cfg, &src->pod);
        }
    }
    return src->ml_rule;
}

/* Reading has stopped, so nothing more arrives until the sinks drain: any
 * batch held for its timeout should go now. */
static void stalled(const pipeline *p)
{
    for (unsigned i = 0; i < p->sink_count; i++)
        sink_request_flush(p->sinks[i]);
}

/* Settles an entry that goes nowhere: taking and releasing an in-flight slot
 * moves the safe offset past it, so it is not re-read after a restart. */
static void settle_dropped(const entry *e)
{
    uint64_t seq;
    if (source_track(e->src, e->safe_end, &seq))
        source_ack(e->src, seq);
}

/* Keeps the program just made in `*at`, a block of `*room` steps grown as
 * needed. Returns its steps, or 0 (rules as written) when out of memory. */
static uint16_t program_kept(const pipeline *p, uint16_t n, cond_insn **at, uint16_t *room)
{
    /* One step (no rule applies, or one takes all): nothing to keep. */
    if (n <= 1)
        return n;
    if (n > *room) {
        cond_insn *grown = realloc(*at, (size_t)n * sizeof(*grown));
        if (!grown)
            return 0;
        *at   = grown;
        *room = n;
    }
    memcpy(*at, p->edit_work.prog, (size_t)n * sizeof(**at));
    return n;
}

/* Counts a program made. One that could not be (too many fields or steps,
 * or no memory) leaves records to the rules as written: the same result for
 * more work, logged once per table generation. */
static void program_made(pipeline *p, uint16_t steps, bool edits)
{
    if (steps) {
        metric_inc(edits ? p->edit_programs : p->route_programs);
        return;
    }
    bool     *said   = edits ? &p->edit_unmade_said : &p->route_unmade_said;
    uint32_t *tables = edits ? &p->edit_unmade_tables : &p->route_unmade_tables;
    if (*said && *tables == p->merged_gen)
        return;
    *said   = true;
    *tables = p->merged_gen;
    log_warn("%s: no program could be made of %s -- more names or steps than one holds, or no "
             "memory for it; each record is taken through %s as written, which gives the same "
             "result and costs more",
             edits ? "edit" : "route", edits ? "the rules" : "the table",
             edits ? "them" : "it");
}

/* What a file had of its own, under tables or rules that named pods. */
static void program_dropped(source_program *sp)
{
    if (!sp->room)
        return;
    free(sp->prog);
    sp->prog   = nullptr;
    sp->room   = 0;
    sp->steps  = 0;
    sp->tables = 0;
}

/* The rule the one-step program just made has every record for. */
static uint32_t rule_of_all(const pipeline *p)
{
    const cond_insn *s = &p->edit_work.prog[0];
    return s->op == EDIT_TAKE ? s->len : ROUTE_NO_RULE;
}

/* A table where no rule names a pod is one program shared by every file,
 * made when the table changes. Otherwise each file gets its own, made on
 * first use and again when the table is rebuilt or the cache's view of the
 * pod changes. */
const route_rule *pipeline_route(pipeline *p, source *src, const route_input *in)
{
    const route_table *t  = &p->merged;
    source_program    *sp = &src->route;
    const cond_insn   *prog;
    uint32_t           steps, all;

    if (!p->routes_per_file) {
        if (p->route_common_tables != p->merged_gen) {
            static const pod_identity NO_POD = { 0 };
            p->route_common_tables           = p->merged_gen;
            uint16_t n = route_program(t, &NO_POD, &p->meta, &p->edit_work);
            if (n == 1)
                p->route_common_rule = rule_of_all(p);
            p->route_common_steps =
                program_kept(p, n, &p->route_common, &p->route_common_room);
            program_made(p, p->route_common_steps, false);
        }
        program_dropped(sp);
        prog  = p->route_common;
        steps = p->route_common_steps;
        all   = p->route_common_rule;
    } else {
        if (source_program_stale(src, sp, &p->meta, p->merged_gen)) {
            uint16_t n = route_program(t, &src->pod, &p->meta, &p->edit_work);
            if (n == 1)
                src->route_rule = rule_of_all(p);
            sp->steps = program_kept(p, n, &sp->prog, &sp->room);
            source_program_made(src, sp, &p->meta, p->edit_work.asked_pod);
            program_made(p, sp->steps, false);
        }
        prog  = sp->prog;
        steps = sp->steps;
        all   = src->route_rule;
    }
    /* No program: the table as it is written. */
    if (steps == 0)
        return route_lookup(t, in, &p->meta);
    /* The trial state is the file's, even under the shared program. */
    uint32_t rule = steps == 1 ? all : route_run(prog, in, &sp->trial);
    return rule == ROUTE_NO_RULE ? nullptr : &t->rules[rule];
}

/* The edit program for a record of this file, its step count in *steps.
 * Shared by every file when no rule asks about a pod; otherwise the file's
 * own, made on first use and again when the rules or the cache's view of the
 * pod change. Kept per file: records come from every file in turn. */
static const cond_insn *edits_for(pipeline *p, source *src, uint16_t *steps)
{
    const edit_table *t = p->edits;
    if (!t->per_file) {
        if (p->edit_common_tables != p->merged_gen) {
            static const pod_identity NO_POD = { 0 };
            p->edit_common_tables            = p->merged_gen;
            p->edit_common_steps =
                program_kept(p, edit_program(t, &NO_POD, &p->meta, &p->edit_work),
                             &p->edit_common, &p->edit_common_room);
            program_made(p, p->edit_common_steps, true);
        }
        program_dropped(&src->edit);
        *steps = p->edit_common_steps;
        return p->edit_common;
    }
    source_program *sp = &src->edit;
    if (source_program_stale(src, sp, &p->meta, p->merged_gen)) {
        sp->steps = program_kept(p, edit_program(t, &src->pod, &p->meta, &p->edit_work),
                                 &sp->prog, &sp->room);
        source_program_made(src, sp, &p->meta, p->edit_work.asked_pod);
        program_made(p, sp->steps, true);
    }
    *steps = sp->steps;
    return sp->prog;
}

/* Counts which document a matched rule came from, once per record, after
 * backpressure retries, so a full sink does not inflate it. */
static void count_matched(pipeline *p, const route_rule *r)
{
    if (r && r->source == ROUTE_FROM_OVERRIDE)
        metric_inc(p->overlay_matched);
    else if (r && r->source == ROUTE_FROM_LOGCONFIG)
        metric_inc(p->logconfig_matched);
}

void pipeline_stall(void *ud)
{
    stalled(ud);
}

uint32_t pipeline_room(void *ud)
{
    pipeline *p    = ud;
    uint32_t  room = UINT32_MAX;
    for (unsigned i = 0; i < p->sink_count; i++) {
        uint32_t r = sink_room(p->sinks[i]);
        if (r < room)
            room = r;
    }
    /* No sinks: keep reading; such records are dropped, never queued. */
    return p->sink_count ? room : UINT32_MAX;
}

/* How far a time read out of a line may be from the runtime's stamp on it:
 * up to a day before it, and up to five minutes after. */
static constexpr uint64_t BELIEVED_BEFORE_NS = UINT64_C(24) * 3600 * 1000000000;
static constexpr uint64_t BELIEVED_AFTER_NS  = UINT64_C(5) * 60 * 1000000000;

/* The time a parser read from the line, unless it is outside the window
 * around the runtime's stamp (the node's clock as the line arrived); then the
 * stamp, with the parsed time kept as a field. Parsers take whatever a time
 * key holds ("t": 3 is 1970), and application clocks can be wrong.
 *
 * Lopsided: a line is written before the runtime reads it, by the same
 * clock. A later time is a wrong zone, and Loki drops entries over ten
 * minutes ahead; five minutes is slack for clock skew, below any zone error.
 * A day before covers zone errors and buffered lines. Compared with the stamp,
 * not the clock, so a backlog read late is judged by when it was written.
 * *restamped feeds the counter, moved once the pipeline owns the record. */
static uint64_t believed_time(pipeline *p, parsed_line *pl, const entry *e, bool *restamped)
{
    *restamped = false;
    if (!pl->has_ts)
        return e->ts_ns;
    bool within = pl->ts_ns > e->ts_ns ? pl->ts_ns - e->ts_ns <= BELIEVED_AFTER_NS
                                       : e->ts_ns - pl->ts_ns <= BELIEVED_BEFORE_NS;
    if (within)
        return pl->ts_ns;
    *restamped = true;
    if (pl->ts_key && p->cfg->json.lift_fields && pl->field_count < PARSE_MAX_FIELDS &&
        pl->field_count < p->cfg->json.max_fields && pl->ts_val_len <= p->cfg->json.max_field_bytes) {
        log_field *f = &pl->fields[pl->field_count++];
        f->key       = pl->ts_key;
        f->key_len   = pl->ts_key_len;
        f->val       = pl->ts_val;
        f->val_len   = pl->ts_val_len;
        pl->keys_plain = false; /* a name out of the line */
    } else if (pl->ts_key) {
        pl->lift_incomplete = true;
    }
    return e->ts_ns;
}

bool pipeline_emit(void *ud, const entry *e)
{
    pipeline *p = ud;

    parsed_line pl;
    if (e->made) {
        /* A record the agent made about the file: taken as made. */
        parsed_line_reset(&pl);
        pl.severity = e->severity;
        for (uint32_t i = 0; i < e->field_count && i < PARSE_MAX_FIELDS; i++)
            pl.fields[pl.field_count++] = e->fields[i];
        pl.keys_plain = true;
    } else {
        parse_line(&p->scratch, &p->rendered, &p->cfg->json, e->msg, e->msg_len, &pl);
    }

    /* Read now: the text parsers below set `matched` too. */
    bool json_matched = pl.matched;
    bool text_matched = false;

    /* Not JSON (tried first: unambiguous, cheap to reject): try text. */
    if (!pl.matched && !e->made) {
        text_mode mode = text_mode_for(p, e->src);
        if (mode == TEXT_AUTO) {
            /* Detection, trying the stream's last winner first: one probe
             * per line on a steady stream. A hint, not a lock: a file can
             * change format (an istio sidecar opens with one Go-standard
             * line). A line the hint declines runs the full chain, and its
             * winner becomes the hint; a line nothing recognises leaves it. */
            int       si  = e->stream == LOG_STREAM_STDERR ? 1 : 0;
            text_mode won = text_detect(&p->scratch, &p->cfg->json, e->msg, e->msg_len, &pl,
                                        (text_mode)e->src->text_memo[si]);
            if (won != TEXT_NONE)
                e->src->text_memo[si] = (uint8_t)won;
            text_matched = pl.matched;
            mode         = TEXT_NONE; /* this line is already settled */
        }
        if (mode != TEXT_NONE) {
            text_parse(mode, &p->scratch, &p->cfg->json, e->msg, e->msg_len, &pl);
            text_matched = pl.matched;
        }
    }

    bool     restamped = false;
    uint64_t ts_ns     = believed_time(p, &pl, e, &restamped);

    /* A record that opens like a Go runtime dump is the process dying:
     * checked on the raw head, only when no parser found a level. A dump
     * joined behind an earlier line (whose program dates its lines) is fatal
     * too, whatever that line's level. */
    if (!e->made &&
        ((pl.severity == LOG_SEV_UNKNOWN && multiline_go_evidence(e->msg, e->msg_len)) ||
         (e->joined && pl.severity != LOG_SEV_FATAL &&
          multiline_go_dump_within(e->msg, e->msg_len))))
        pl.severity = LOG_SEV_FATAL;

    /* Still unknown: a lifted field may hold a level under an unknown key,
     * or an HTTP status (response_code). Here, so every format agrees. */
    if (pl.severity == LOG_SEV_UNKNOWN && pl.field_count && !e->made)
        (void)parse_severity_from_fields(pl.fields, pl.field_count, &pl.severity);

    /* Whether a parser named a message rather than using the whole line, so
     * a sink can omit a message its fields repeat. Compared, not flagged:
     * parsers set the message to the line when they have no better. */
    bool msg_parsed = e->made || (pl.msg && !(pl.msg == e->msg && pl.msg_len == e->msg_len));
    if (!pl.msg) {
        /* Nothing recognised it: the line is the message. */
        pl.msg     = e->msg;
        pl.msg_len = e->msg_len;
    }

    /* Masking comes before routing, so rules see what the sinks see. The
     * rewrite goes to pipeline memory: e->msg is the tailer's, offered again
     * unchanged if this emit is refused. */
    uint32_t masked = 0;
    const redact_rule *rr = redact_for(p, e->src);
    if (redact_rule_active(rr))
        masked = redact_apply_plan(&p->rmemo_plan, &p->scratch, &p->redacted, &pl.msg, &pl.msg_len,
                                   pl.fields, pl.field_count);

    source_resolve_workload(e->src, &p->meta, p->cfg->enrich.workload,
                            p->cfg->generation);
    source_resolve_fields(e->src, &p->meta, p->cfg->enrich.fields, p->cfg->enrich.field_count,
                          p->cfg->generation);
    resolve_sink_override(p, e->src);
    /* After the workload: resolving it can give the file a new serial, and
     * the memo is keyed on that. */
    memo_for(p, p->workload_labels ? e->src : nullptr);

    route_input in = {
        .id          = &e->src->pod,
        .stream      = e->stream,
        .severity    = pl.severity,
        .fields      = pl.fields,
        .field_count = pl.field_count,
        /* "" for a record with none (an empty line joined alone): nullptr
         * marks a file-scoped check with no record. */
        .msg         = pl.msg ? pl.msg : (e->msg ? e->msg : ""),
        .msg_len     = pl.msg ? pl.msg_len : e->msg_len,
    };

    /* Edit rules, after masking and before routing. Values a rule sets point
     * into the configuration; the record made below copies them. */
    uint32_t lifted = pl.field_count;
    uint32_t edited = 0;
    if (p->edits && p->edits->count) {
        uint16_t         steps;
        const cond_insn *prog = edits_for(p, e->src, &steps);
        if (steps > 1)
            edited = edit_run(prog, &in, pl.fields, PARSE_MAX_FIELDS, &pl.keys_plain,
                              &e->src->edit.trial);
        else if (steps == 0)
            edited = edit_apply(p->edits, &p->meta, &in, pl.fields, PARSE_MAX_FIELDS,
                                &pl.keys_plain);
        pl.field_count = in.field_count;
        /* A rule can have set it. */
        pl.severity = in.severity;
    }
    /* Fields a rule set on a line with nothing lifted do not repeat its text:
     * a sink that omits a body its fields repeat (OTLP) must keep it. */
    if (lifted == 0 && pl.field_count > 0)
        pl.lift_incomplete = true;
    /* A pod's sink annotation replaces the table's decision entirely, as
     * pipeline_routes_nowhere() assumes. Naming no sink is counted as a rule
     * drop: discarded on purpose. Otherwise the merged table decides, first
     * match wins; the rule carries which document it came from. */
    const route_rule *r = nullptr;
    uint32_t          sinks;
    if (e->src->has_sink_override) {
        sinks = e->src->sink_override;
    } else {
        r = pipeline_route(p, e->src, &in);
        if (!r) {
            metric_inc(pml(p, e->src, PM_DROPPED_UNROUTED, pl.severity));
            char who[SOURCE_DESCRIBE_MAX];
            log_debug("route: %s: no rule matched, record dropped",
                      source_describe(e->src, who, sizeof who));
            settle_dropped(e);
            return true;
        }
        sinks = r->drop ? 0 : r->sinks;
    }

    if (sinks == 0) {
        count_matched(p, r); /* a dropped record matched its rule, once */
        metric_inc(pml(p, e->src, PM_DROPPED_RULE, pl.severity));
        char who[SOURCE_DESCRIBE_MAX];
        if (!r)
            log_debug("route: %s: dropped: its %s annotation names no destination",
                      source_describe(e->src, who, sizeof who),
                      p->cfg->enrich.sink_annotation);
        else if (r->source == ROUTE_FROM_LOGCONFIG)
            log_debug("route: %s: dropped by the LogConfig rule from %s",
                      source_describe(e->src, who, sizeof who),
                      r->origin ? r->origin : "an unnamed resource");
        else
            log_debug("route: %s: dropped by the rule on %s line %d",
                      source_describe(e->src, who, sizeof who),
                      r->source == ROUTE_FROM_OVERRIDE ? "override" : "config", r->line);
        settle_dropped(e);
        return true;
    }

    /* Ask every selected sink first: a partial submission would be re-emitted
     * on retry and duplicate into whichever sink already took it. */
    for (unsigned i = 0; i < p->sink_count; i++) {
        if ((sinks & (1u << i)) && !sink_accepts(p->sinks[i])) {
            metric_inc(pm(p, e->src, PM_BP_SINK));
            stalled(p);
            return false;
        }
    }

    uint64_t seq;
    if (!source_track(e->src, e->safe_end, &seq)) {
        metric_inc(pm(p, e->src, PM_BP_INFLIGHT));
        stalled(p);
        return false;
    }

    /* Past the point of no return: the line is the pipeline's and will not
     * be offered again, so counting here skips backpressure retries. */
    count_matched(p, r); /* delivered, and counted here for the same reason */
    if (restamped)
        metric_inc(p->restamped);
    if (json_matched)
        metric_inc(pm(p, e->src, PM_JSON));
    else if (text_matched)
        metric_inc(pm(p, e->src, PM_TEXT));
    /* Fields lifted by either parser. */
    if (pl.matched)
        metric_add(pm(p, e->src, PM_FIELDS), lifted);
    if (masked)
        metric_add(pm(p, e->src, PM_REDACTIONS), masked);
    if (edited)
        metric_add(pm(p, e->src, PM_EDITS), edited);

    record_spec spec = {
        .src         = e->src,
        .seq         = seq,
        .end_offset  = e->end_offset,
        .ts_ns       = ts_ns,
        .stamp_ns    = e->ts_ns,
        .read_ms     = (uint32_t)(p->clock ? loop_now_ms(p->clock) : now_mono_ms()),
        .stream      = e->stream,
        .severity    = pl.severity,
        .msg         = pl.msg,
        .msg_len     = pl.msg_len,
        .truncated   = e->truncated,
        .reassembled = e->reassembled,
        .joined      = e->joined,
        .msg_parsed  = msg_parsed,
        .lift_incomplete = pl.lift_incomplete,
        .keys_plain  = pl.keys_plain,
        .line_count  = e->line_count,
        .fields      = pl.fields,
        .field_count = pl.field_count,
    };

    record *rec = record_new(&spec);
    if (!rec) {
        /* Out of memory: settle the slot and move on rather than spin. */
        source_ack(e->src, seq);
        metric_inc(pml(p, e->src, PM_DROPPED_OOM, pl.severity));
        return true;
    }

    for (unsigned i = 0; i < p->sink_count; i++) {
        if (!(sinks & (1u << i)))
            continue;
        record_ref(rec);
        if (!sink_submit(p->sinks[i], rec))
            record_release(rec); /* unreachable: capacity was checked above */
    }
    record_release(rec); /* the pipeline's own reference */

    metric_inc(pml(p, e->src, PM_EMITTED, pl.severity));
    return true;
}
