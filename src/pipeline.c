#include "pipeline.h"

#include <stdlib.h>
#include <string.h>

#include "edit.h"
#include "log.h"
#include "loop.h"
#include "metrics.h"
#include "multiline.h"
#include "pattern.h"
#include "redact.h"

static_assert(PARSE_MAX_FIELDS <= UINT8_MAX, "record field count fits in a byte");
static_assert(CONFIG_MAX_SINKS + 1 <= (UINT8_MAX >> 2), "record references fit in six bits");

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
    uint32_t      id_sinks;
    uint32_t      compact_sinks;

    const route_table      *overlay;
    const config_logconfig *lc;
    bool    lc_ml_needs_meta;
    bool    lc_text_needs_meta;
    bool    cfg_text_needs_meta;
    metric *overlay_matched;
    metric *restamped;
    const evloop *clock;
    metric *logconfig_matched;
    metric *lc_unresolved;

    route_table merged;
    route_rule *merge_buf;
    uint32_t    merge_cap;
    const edit_table *edits;
    edit_table        edit_merged;
    edit_rule        *edit_buf;
    uint32_t          edit_cap;
    edit_work   edit_work;
    cond_insn *edit_common;
    uint32_t   edit_common_tables;
    uint16_t   edit_common_steps;
    uint16_t   edit_common_room;
    cond_insn *route_common;
    uint32_t   route_common_tables;
    uint32_t   route_common_rule;
    uint16_t   route_common_steps;
    uint16_t   route_common_room;
    bool       routes_per_file;
    uint32_t    merged_gen;

    pod_identity self;
    bool         self_warned;

    uint8_t      scratch_ticks;
    arena        scratch;
    record_keys *keys;
    record_keys *raw_json_keys;
    record_keys *mixed_json_keys;
    record_keys *spring_keys;
    record_keys *logfmt_keys;
    buf          rendered;
    buf          redacted;

    pod_meta meta;

    metric_family *fam[PM_COUNT];
    metric        *self_skipped;
    metric *edit_rules;
    metric *edit_programs;
    metric *route_programs;
    uint32_t edit_unmade_tables;
    uint32_t route_unmade_tables;
    bool     edit_unmade_said;
    bool     route_unmade_said;
    bool     time_lost_said;

    bool workload_labels;

    const source *memo_src;
    ino_t         memo_ino;
    uint32_t      memo_gen;
    uint32_t      memo_epoch;
    metric       *memo[PM_COUNT];
    metric *memo_lvl[4][LOG_SEV_FATAL + 1];

    const source *tmemo_src;
    uint32_t      tmemo_serial;
    uint32_t      tmemo_gen;
    uint32_t      tmemo_doc_gen;
    uint32_t      tmemo_meta_gen;
    text_mode     tmemo_mode;
    const format_program *tmemo_program;
    uint32_t      tmemo_selector;

    const source      *rmemo_src;
    uint32_t           rmemo_serial;
    uint32_t           rmemo_gen;
    const redact_rule *rmemo_rule;
    redact_plan        rmemo_plan;
    uint32_t           rmemo_plan_gen;

    parse_layout layout;
};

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

static bool leveled(unsigned which)
{
    return which == PM_EMITTED || which == PM_DROPPED_RULE || which == PM_DROPPED_UNROUTED ||
           which == PM_DROPPED_OOM;
}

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

static unsigned level_block(unsigned which)
{
    switch (which) {
    case PM_EMITTED:          return 0;
    case PM_DROPPED_RULE:     return 1;
    case PM_DROPPED_UNROUTED: return 2;
    default:                  return 3;
    }
}

static_assert(PM_COUNT + 4 * (LOG_SEV_FATAL + 1) <= SOURCE_SERIES_PIPELINE,
              "the pipeline's families outgrew their share of a file's table");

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
    p->memo_epoch      = 0;
    if (!on)
        memo_for(p, nullptr);
}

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

static text_mode text_mode_for(pipeline *p, source *src)
{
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

        // Keep indices, never pointers into a previous configuration. This
        // matters for interleaved files on nodes with many selector rules.
        if (p->cfg->text.custom && src->format_generation == p->cfg->generation &&
            src->format_tables == p->merged_gen &&
            (src->format_meta_gen == meta_gen ||
             (p->meta.changed && p->meta.changed(p->meta.ud, &src->pod) == src->format_pod))) {
            src->format_meta_gen = meta_gen;
            uint32_t id = src->format_selector;
            p->tmemo_mode = (text_mode)src->format_mode;
            p->tmemo_selector = id;
            p->tmemo_program = id == UINT32_MAX ? nullptr :
                               id ? p->cfg->text.rules[id - 1].program : p->cfg->text.program;
            return p->tmemo_mode;
        }

        uint32_t             n  = 0;
        const text_override *tr = config_logconfig_text(p->lc, &n);
        int                  at = n ? lc_first_match(&tr[0].match, sizeof(*tr), n, &src->pod,
                                                     &p->meta)
                                    : -1;
        p->tmemo_program = nullptr;
        p->tmemo_selector = 0;
        if (at >= 0 && tr[at].mode != TEXT_AUTO) {
            p->tmemo_mode = tr[at].mode;
            p->tmemo_selector = UINT32_MAX;
        } else {
            if (at == -2)
                metric_inc(p->lc_unresolved);
            const text_override *o = config_text_match(p->cfg, &src->pod, &p->meta);
            if (o) {
                p->tmemo_mode = o->mode;
                p->tmemo_program = o->program;
                p->tmemo_selector = (uint32_t)(o - p->cfg->text.rules) + 1;
            } else if (at >= 0) {
                p->tmemo_mode = TEXT_AUTO;
                p->tmemo_selector = UINT32_MAX;
            } else {
                p->tmemo_mode = p->cfg->text.dflt;
                p->tmemo_program = p->cfg->text.program;
            }
        }
        if (p->cfg->text.custom) {
            if (src->format_generation != p->cfg->generation ||
                src->format_selector != p->tmemo_selector)
                src->format_hint[0] = src->format_hint[1] = 0;
            src->format_generation = p->cfg->generation;
            src->format_selector = p->tmemo_selector;
            src->format_mode = (uint8_t)p->tmemo_mode;
            src->format_tables = p->merged_gen;
            src->format_meta_gen = meta_gen;
            src->format_pod = p->meta.changed ? p->meta.changed(p->meta.ud, &src->pod) : 0;
        }
    }
    return p->tmemo_mode;
}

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

static uint32_t sink_mask_of(const pipeline *p, const char *value, const source *src,
                             const char *key, bool *usable)
{
    uint32_t mask    = 0;
    bool     named   = false;
    bool     settled = false;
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

static void resolve_sink_override(pipeline *p, source *src)
{
    const char *key = p->cfg->enrich.sink_annotation;
    if (!key || !*key || !p->meta.annotation) {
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
        if (!value || !src->sink_choice || strcmp(src->sink_choice, value) != 0) {
            free(src->sink_choice);
            src->sink_choice = value ? strdup(value) : nullptr;
        }
    }

    src->has_sink_override = false;
    src->sink_override     = 0;
    if (!value)
        return;

    bool     usable;
    uint32_t mask = sink_mask_of(p, value, src, key, &usable);
    char     who[SOURCE_DESCRIBE_MAX];
    if (!usable) {
        log_warn("route: %s: annotation %s names no configured sink; routing by the table",
                 source_describe(src, who, sizeof who), key);
        return;
    }

    src->has_sink_override = true;
    src->sink_override     = mask;
    log_debug("route: %s: sinks overridden by %s to 0x%x", source_describe(src, who, sizeof who),
              key, src->sink_override);
}

static metric *pm(pipeline *p, source *src, unsigned which)
{
    if (leveled(which))
        return nullptr;
    if (!p->memo[which])
        p->memo[which] = resolve(p, src, which, -1);
    return p->memo[which];
}

static metric *pml(pipeline *p, source *src, unsigned which, log_severity sev)
{
    metric **slot = &p->memo_lvl[level_block(which)][sev];
    if (!*slot)
        *slot = resolve(p, src, which, (int)sev);
    return *slot;
}

pipeline *pipeline_new(void)
{
    pipeline *p = calloc(1, sizeof(*p));
    if (!p)
        return nullptr;

    arena_init(&p->scratch, 32u * 1024u);

    const char *const *W = SOURCE_LABEL_KEYS;
    static const char *RW[1 + SOURCE_LABEL_COUNT];
    RW[0] = "reason";
    for (unsigned i = 0; i < SOURCE_LABEL_COUNT; i++)
        RW[1 + i] = SOURCE_LABEL_KEYS[i];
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

    p->restamped = metrics_series(
        metrics_define("logagent_records_restamped_total", METRIC_COUNTER,
                       "Records whose own time was more than a day before the container "
                       "runtime's stamp or more than five minutes after it, and which carry "
                       "the stamp instead.",
                       nullptr),
        nullptr);

    p->overlay_matched = metrics_series(
        metrics_define("logagent_overlay_matched_total", METRIC_COUNTER,
                       "Records routed by a rule pushed from the control plane rather than by "
                       "the configured table.", nullptr),
        nullptr);
    p->logconfig_matched = metrics_series(
        metrics_define("logagent_logconfig_matched_total", METRIC_COUNTER,
                       "Records routed by a rule compiled from a LogConfig resource.", nullptr),
        nullptr);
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

    return p;
}

static void free_scratch(pipeline *p)
{
    arena_free(&p->scratch);
    buf_free(&p->rendered);
    buf_free(&p->redacted);
}

void pipeline_rest(pipeline *p)
{
    if (!p->scratch_ticks)
        return;
    if (--p->scratch_ticks == 0)
        free_scratch(p);
}

void pipeline_free(pipeline *p)
{
    if (!p)
        return;
    free_scratch(p);
    record_keys_release(p->keys);
    record_keys_release(p->raw_json_keys);
    record_keys_release(p->mixed_json_keys);
    record_keys_release(p->spring_keys);
    record_keys_release(p->logfmt_keys);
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
    memset(&p->layout, 0, sizeof(p->layout));
    p->tmemo_src  = nullptr;
    p->id_sinks   = 0;
    p->compact_sinks = 0;
    for (unsigned i = 0; i < sink_count; i++) {
        const sink_config *sc = &cfg->sinks[i];
        if (sinks[i]->accepts_compact)
            p->compact_sinks |= 1u << i;
        if (strcmp(sc->type, "cloud_logging") == 0 ||
            (strcmp(sc->type, "elasticsearch") == 0 && sc->document_ids))
            p->id_sinks |= 1u << i;
    }

    p->cfg_text_needs_meta = config_text_needs_meta(cfg);

    (void)rebuild_merged(p);

    set_workload_labels(p, cfg->enrich.workload_metrics);
}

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

static bool merged_table(pipeline *p);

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
    p->routes_per_file = false;
    for (uint32_t i = 0; i < p->merged.count && !p->routes_per_file; i++)
        p->routes_per_file = match_rule_names_pod(&p->merged.rules[i].match);
    return ok;
}

static bool merged_table(pipeline *p)
{
    if (++p->merged_gen == 0)
        p->merged_gen = 1;

    const route_table *lct = config_logconfig_routes(p->lc);

    uint32_t n_cfg = p->cfg ? p->cfg->routes.count : 0;
    uint32_t n_lc  = lct ? lct->count : 0;
    uint32_t n_ov  = p->overlay ? p->overlay->count : 0;
    uint32_t want  = n_cfg + n_lc + n_ov;

    if (!n_ov && !n_lc) {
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

    if (!overlay)
        return false;

    p->overlay = prev;
    (void)rebuild_merged(p);
    return false;
}

bool pipeline_reserve(pipeline *p, uint32_t rules)
{
    route_rule *was = p->merge_buf;
    if (!merged_room(p, rules))
        return false;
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

    p->tmemo_src = nullptr;

    if (rebuild_merged(p))
        return true;

    if (!doc)
        return false;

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

void pipeline_set_self(pipeline *p, char *namespace_, char *pod)
{
    p->self.namespace_ = namespace_;
    p->self.pod        = pod;
}

static bool is_self(const pipeline *p, const pod_identity *id)
{
    if (!p->self.namespace_ || !p->self.pod || !id->namespace_ || !id->pod ||
        strcmp(p->self.namespace_, id->namespace_) != 0)
        return false;
    if (strcmp(p->self.pod, id->pod) == 0)
        return true;
    if (!p->meta.owner)
        return false;
    const char *owner = p->meta.owner(p->meta.ud, id);
    if (!owner || strncmp(owner, "DaemonSet/", sizeof("DaemonSet/") - 1) != 0)
        return false;
    const char *ours = p->meta.owner(p->meta.ud, &p->self);
    return ours && strcmp(ours, owner) == 0;
}

bool pipeline_routes_nowhere(void *ud, const pod_identity *id)
{
    pipeline *p = ud;
    if (!p->cfg)
        return false;

    const char *key = p->cfg->enrich.sink_annotation;
    if (key && *key && p->meta.annotation && p->meta.known) {
        if (!p->meta.known(p->meta.ud, id))
            return false;
        const char *value = p->meta.annotation(p->meta.ud, id, key);
        if (value) {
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
            return false;
        if (a == APPLIES_ALWAYS)
            return true;
    }
    return false;
}

bool pipeline_delivers_now(void *ud, const pod_identity *id)
{
    pipeline *p = ud;
    if (!p->cfg)
        return true;

    bool known = p->meta.known && p->meta.known(p->meta.ud, id);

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
                return false;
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
        return FILTER_SELF;
    }

    uint32_t            cn = 0;
    const collect_rule *cr = config_logconfig_collect(p->lc, &cn);
    bool                asked_for = false;
    switch (collect_check(cr, cn, id, &p->meta)) {
    case COLLECT_SKIP:
        return FILTER_SUPPRESS;
    case COLLECT_READ:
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

    uint32_t                  n  = 0;
    const multiline_override *mr = config_logconfig_multiline(p->lc, &n);
    if (n && lc_first_match(&mr[0].match, sizeof(*mr), n, id, &p->meta) == -2)
        return FILTER_UNKNOWN;
    const text_override *tr = config_logconfig_text(p->lc, &n);
    int at = n ? lc_first_match(&tr[0].match, sizeof(*tr), n, id, &p->meta) : -1;
    if (at == -2)
        return FILTER_UNKNOWN;
    // As in text_mode_for(), only auto consults lower-priority parser rules.
    // A standalone agent without a pod cache cannot resolve missing labels.
    if ((at < 0 || tr[at].mode == TEXT_AUTO) && p->cfg_text_needs_meta && p->meta.known &&
        config_text_undecided(p->cfg, id, &p->meta))
        return FILTER_UNKNOWN;
    return FILTER_ACCEPT;
}

void pipeline_set_pod_meta(pipeline *p, const pod_meta *meta)
{
    p->tmemo_src = nullptr;
    p->meta = *meta;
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
            if (src->ml_rule->mode == ML_AUTO) {
                const multiline_rule *named = config_multiline_rule_for(p->cfg, &src->pod);
                if (named)
                    src->ml_rule = named;
            }
        } else {
            if (at == -2)
                metric_inc(p->lc_unresolved);
            src->ml_rule = config_multiline_for(p->cfg, &src->pod);
        }
    }
    return src->ml_rule;
}

static void send_its_lines(const pipeline *p, const source *src)
{
    for (unsigned i = 0; i < p->sink_count; i++) {
        uint32_t oldest;
        if (src->sent_to >> i & 1u && sink_oldest(p->sinks[i], &oldest) &&
            (int32_t)(src->sent_ms - oldest) >= 0)
            p->sinks[i]->early = true;
    }
}

static uint16_t program_kept(const pipeline *p, uint16_t n, cond_insn **at, uint16_t *room)
{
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

static uint32_t rule_of_all(const pipeline *p)
{
    const cond_insn *s = &p->edit_work.prog[0];
    return s->op == EDIT_TAKE ? s->len : ROUTE_NO_RULE;
}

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
    if (steps == 0)
        return route_lookup(t, in, &p->meta);
    uint32_t rule = steps == 1 ? all : route_run(prog, in, &sp->trial);
    return rule == ROUTE_NO_RULE ? nullptr : &t->rules[rule];
}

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

static void count_matched(pipeline *p, const route_rule *r)
{
    if (r && r->source == ROUTE_FROM_OVERRIDE)
        metric_inc(p->overlay_matched);
    else if (r && r->source == ROUTE_FROM_LOGCONFIG)
        metric_inc(p->logconfig_matched);
}

void pipeline_stall(void *ud)
{
    const pipeline *p = ud;
    for (unsigned i = 0; i < p->sink_count; i++)
        sink_request_flush(p->sinks[i]);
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
    return p->sink_count ? room : UINT32_MAX;
}

static constexpr uint64_t BELIEVED_BEFORE_NS = UINT64_C(24) * 3600 * 1000000000;
static constexpr uint64_t BELIEVED_AFTER_NS  = UINT64_C(5) * 60 * 1000000000;

static bool restore_time_field(parsed_line *pl, const json_parse_config *cfg, uint32_t adds)
{
    if (!pl->ts_key_len || pl->ts_key_len > PARSE_MAX_KEY_BYTES ||
        pl->ts_val_len > cfg->max_field_bytes)
        return false;

    // The verified names and value lengths describe the projection before
    // restoring the timestamp. Neither a replacement nor an append can
    // reuse that projection for this event.
    pl->layout_id = 0;
    for (uint32_t i = 0; i < pl->field_count; i++) {
        log_field *f = &pl->fields[i];
        if (f->key_len == pl->ts_key_len && memcmp(f->key, pl->ts_key, f->key_len) == 0) {
            f->val     = pl->ts_val;
            f->val_len = pl->ts_val_len;
            pl->lift_incomplete = true;
            return true;
        }
    }
    if (pl->field_count + adds >= PARSE_MAX_FIELDS)
        return false;
    pl->fields[pl->field_count++] = (log_field){ .key     = pl->ts_key,
                                                 .key_len = pl->ts_key_len,
                                                 .val     = pl->ts_val,
                                                 .val_len = pl->ts_val_len };
    pl->key_bloom |= key_bloom_bit(pl->ts_key, pl->ts_key_len);
    pl->keys_plain = false;
    return true;
}

static bool whole_line(const parsed_line *pl, const entry *e)
{
    return !pl->msg || (pl->msg == e->msg && pl->msg_len == e->msg_len);
}

static void keep_rejected_time(pipeline *p, parsed_line *pl, const entry *e)
{
    const json_parse_config *cfg   = &p->cfg->json;
    bool                     lifts = cfg->lift_fields && cfg->max_fields;
    if (lifts && restore_time_field(pl, cfg, p->edits ? p->edits->adds : 0))
        return;
    pl->lift_incomplete = true;
    if (!lifts || whole_line(pl, e) || p->time_lost_said)
        return;
    p->time_lost_said = true;
    char who[SOURCE_DESCRIBE_MAX];
    log_warn("%s: a line's own time is outside the trusted window and is lost: its record has no "
             "room to keep it as a field. A record holds %d fields, less those that edit rules "
             "may set, and a value has at most parse.json.max_field_bytes. This is said once",
             source_describe(e->src, who, sizeof who), PARSE_MAX_FIELDS);
}

static uint64_t filled_time(uint64_t own, uint8_t digits, uint64_t stamp)
{
    static const uint32_t UNIT[] = { 1000000000, 100000000, 10000000, 1000000, 100000,
                                     10000,      1000,      100,      10,      1 };
    uint64_t unit = UNIT[digits], late = stamp - own;
    if (digits)
        return own + late / (digits > 3 ? 100 : 10) % unit;
    if (late < unit)
        return stamp;
    if (late - unit < unit / 10)
        return own + unit - unit / 100 + (late - unit) / 10;
    uint64_t rest = stamp % unit;
    return own + (own - stamp < unit ? rest / 100 : rest);
}

static uint64_t believed_time(pipeline *p, parsed_line *pl, const entry *e, bool *restamped)
{
    *restamped = false;
    if (!pl->has_ts)
        return e->ts_ns;
    bool within = pl->ts_ns > e->ts_ns ? pl->ts_ns - e->ts_ns <= BELIEVED_AFTER_NS
                                       : e->ts_ns - pl->ts_ns <= BELIEVED_BEFORE_NS;
    if (within)
        return e->malformed ? pl->ts_ns : filled_time(pl->ts_ns, pl->ts_digits, e->ts_ns);
    *restamped = true;
    if (pl->ts_key)
        keep_rejected_time(p, pl, e);
    else if (pl->msg == e->msg && pl->msg_len == e->msg_len)
        // A positional access timestamp now survives only in the raw line.
        pl->lift_incomplete = true;
    return e->ts_ns;
}

static pat_context format_context(pipeline *p, const entry *e, const parsed_line *pl)
{
    const char *s = e->msg ? e->msg : "";
    size_t n = e->msg_len;
    const char *nl = e->joined ? mem_find(s, '\n', n) : nullptr;
    size_t last = n;
    if (nl)
        while (last && s[last - 1] != '\n')
            last--;
    else
        last = 0;
    return (pat_context){
        .raw = s, .len = n, .event = s, .event_len = n,
        .first = s, .first_len = nl ? (size_t)(nl - s) : n,
        .previous = s + last, .previous_len = n - last,
        .malformed = e->malformed, .stream = e->stream, .scratch = &p->scratch,
        .json = &p->cfg->json, .cached = e->captures, .pairs = e->pairs, .result = pl
    };
}

static bool compact_event_without_level(const parsed_line *pl)
{
    return pl->ts_key_len == 2 && mem_eq("@t", pl->ts_key, 2) &&
           !parsed_line_has_key(pl, "@l", 2, key_name_bit("@l"));
}

static log_severity mongodb_level(const parsed_line *pl)
{
    uint64_t names = key_name_bit("s") | key_name_bit("c") | key_name_bit("id") | key_name_bit("ctx");
    if ((pl->key_bloom & names) != names || !parsed_line_has_key(pl, "ctx", 3, names) ||
        !parsed_line_has_key(pl, "id", 2, names) || !parsed_line_has_key(pl, "c", 1, names))
        return LOG_SEV_UNKNOWN;
    for (uint32_t i = 0; i < pl->field_count; i++) {
        const log_field *f = &pl->fields[i];
        if (f->key_len != 1 || *f->key != 's' || !f->val_len)
            continue;
        if (*f->val == 'D' &&
            (f->val_len == 1 || (f->val_len == 2 && f->val[1] >= '1' && f->val[1] <= '5')))
            return LOG_SEV_DEBUG;
        if (f->val_len != 1)
            break;
        switch (*f->val) {
        case 'F': return LOG_SEV_FATAL;
        case 'E': return LOG_SEV_ERROR;
        case 'W': return LOG_SEV_WARN;
        case 'I': return LOG_SEV_INFO;
        default: break;
        }
    }
    return LOG_SEV_UNKNOWN;
}

static void infer_default(const entry *e, parsed_line *pl)
{
    if (!e->made &&
        ((pl->severity == LOG_SEV_UNKNOWN && multiline_go_evidence(e->msg, e->msg_len)) ||
         (e->joined && pl->severity != LOG_SEV_FATAL &&
          multiline_go_dump_within(e->msg, e->msg_len))))
        pl->severity = LOG_SEV_FATAL;
    if (e->joined && pl->severity == LOG_SEV_UNKNOWN &&
        multiline_python_exception(e->msg, e->msg_len))
        pl->severity = LOG_SEV_ERROR;
    if (pl->severity != LOG_SEV_UNKNOWN)
        return;
    pl->severity = compact_event_without_level(pl) ? LOG_SEV_INFO : mongodb_level(pl);
    if (pl->severity == LOG_SEV_UNKNOWN && pl->field_count && !e->made) {
        uint32_t first = 0, end = pl->field_count;
        // Only a completely verified layout preserves the positions of
        // possible level and status fields. Keep their original priority.
        if (pl->infer.count == pl->field_count) {
            first = pl->infer.first;
            end = pl->infer.end;
        }
        if (end)
            (void)parse_severity_from_fields(pl->fields + first, end - first, &pl->severity);
    }
}

typedef struct {
    uint16_t *hint;
    uint16_t saved;
    bool     auto_hint, json, text, message, restamped;
    uint64_t stamp;
} parse_status;

// A rejected record must retry with the same stream preference it saw.
static void restore_preference(const parse_status *status, const entry *e)
{
    if (status->hint)
        *status->hint = status->saved;
    else if (status->auto_hint)
        e->src->text_memo[e->stream == LOG_STREAM_STDERR] = (uint8_t)status->saved;
}

// Shared by delivery and the offline trace tool. No sink, checkpoint or
// network state is needed to interpret an entry.
static void parse_event(pipeline *p, const entry *e, parsed_line *pl, parse_status *status)
{
    // Keep the JSON-only path free of file selection when there are no
    // custom rules. A program can choose its own position for JSON.
    bool selected = !e->made && p->cfg->text.custom;
    if (selected)
        (void)text_mode_for(p, e->src);
    const format_program *prog = selected ? p->tmemo_program : nullptr;
    if (e->made) {
        arena_reset(&p->scratch);
        parsed_line_reset(pl);
        pl->severity = e->severity;
        for (uint32_t i = 0; i < e->field_count && i < PARSE_MAX_FIELDS; i++)
            pl->fields[pl->field_count++] = e->fields[i];
        pl->keys_plain = true;
    } else if (prog && format_explicit_json(prog)) {
        arena_reset(&p->scratch);
        buf_reset(&p->rendered);
        parsed_line_reset(pl);
    } else {
        unsigned stream   = e->stream == LOG_STREAM_STDERR ? 1 : 0;
        p->layout.start   = e->src->json_layout[stream];
        p->layout.unknown = e->src->json_unknown[stream];
        parse_line_cached(&p->scratch, &p->rendered, &p->cfg->json, e->msg, e->msg_len, pl,
                          &p->layout);
        e->src->json_layout[stream]  = p->layout.start;
        e->src->json_unknown[stream] = p->layout.unknown;
    }

    status->json = pl->matched;
    status->text = false;
    status->auto_hint = false;

    uint16_t *hint = nullptr, saved = 0;
    if (prog) {
        pat_context ctx = format_context(p, e, pl);
        if (!status->json) {
            source *s = e->src;
            hint = &s->format_hint[e->stream == LOG_STREAM_STDERR ? 1 : 0];
            saved = *hint;
            status->text = format_run(prog, &ctx, pl, hint);
        }
        if (format_infers(prog))
            format_infer(prog, &ctx, pl);
    } else if (!pl->matched && !e->made) {
        text_mode mode = selected ? p->tmemo_mode : text_mode_for(p, e->src);
        int       si   = e->stream == LOG_STREAM_STDERR ? 1 : 0;
        // Only joined records need a search for the end of the header.
        if ((mode == TEXT_LOGFMT && !e->joined) ||
            (e->logfmt && (mode == TEXT_ISTIO || mode == TEXT_GO ||
                           (mode == TEXT_AUTO && e->src->text_memo[si] == TEXT_LOGFMT)))) {
            status->text = text_parse_logfmt_scan(&p->scratch, &p->cfg->json, e->msg,
                                                  e->msg_len, pl, e->logfmt);
        } else if (!e->joined && (mode == TEXT_ISTIO || mode == TEXT_GO) &&
                   text_logfmt_lead(e->msg, e->msg_len)) {
            // These prefixes cannot be bracketed Envoy or dated diagnostics.
            status->text = text_probe_logfmt_single(&p->scratch, &p->cfg->json, e->msg,
                                                    e->msg_len, pl);
        } else if (mode == TEXT_AUTO) {
            saved = e->src->text_memo[si];
            text_mode won = text_detect(&p->scratch, &p->cfg->json, e->msg, e->msg_len, pl,
                                        (text_mode)saved);
            if (won != TEXT_NONE) {
                status->auto_hint = true;
                e->src->text_memo[si] = (uint8_t)won;
            }
            status->text = pl->matched;
        } else if (mode != TEXT_NONE) {
            text_parse(mode, &p->scratch, &p->cfg->json, e->msg, e->msg_len, pl);
            status->text = pl->matched;
        }
    }

    status->stamp = believed_time(p, pl, e, &status->restamped);

    if (!prog || !format_infers(prog))
        infer_default(e, pl);

    status->message = e->made || !whole_line(pl, e);
    if (!pl->msg) {
        pl->msg     = e->msg;
        pl->msg_len = e->msg_len;
    }

    status->hint = hint;
    status->saved = saved;
}

uint64_t pipeline_preview(pipeline *p, const entry *e, parsed_line *out)
{
    parse_status status;
    parse_event(p, e, out, &status);
    return status.stamp;
}

bool pipeline_emit(void *ud, const entry *e)
{
    pipeline *p = ud;
    p->scratch_ticks = 3;

    parsed_line pl;
    parse_status status;
    parse_event(p, e, &pl, &status);
    uint32_t masked = 0;
    const redact_rule *rr = redact_for(p, e->src);
    if (redact_rule_active(rr))
        masked = redact_apply_line(&p->rmemo_plan, &p->scratch, &p->redacted, &pl);

    if (p->meta.label)
        source_resolve_workload(e->src, &p->meta, p->cfg->enrich.workload,
                                p->cfg->generation);
    // A reload can remove the last field while earlier records still
    // reference the source. Resolve once more to clear its old values.
    if (p->cfg->enrich.field_count || e->src->fields)
        source_resolve_fields(e->src, &p->meta, p->cfg->enrich.fields, p->cfg->enrich.field_count,
                              p->cfg->generation);
    resolve_sink_override(p, e->src);
    if (p->workload_labels)
        memo_for(p, e->src);
    else if (p->memo_epoch != metrics_epoch())
        memo_for(p, nullptr);

    route_input in = {
        .id          = &e->src->pod,
        .stream      = e->stream,
        .severity    = pl.severity,
        .fields      = pl.fields,
        .field_count = pl.field_count,
        .msg         = pl.msg ? pl.msg : (e->msg ? e->msg : ""),
        .msg_len     = pl.msg ? pl.msg_len : e->msg_len,
    };

    uint32_t lifted = pl.field_count;
    uint32_t edited = 0;
    if (p->edits && p->edits->count) {
        pl.layout = RECORD_KEYS_DYNAMIC;
        pl.layout_id = 0;
        uint16_t         steps;
        const cond_insn *edit_plan = edits_for(p, e->src, &steps);
        if (steps > 1)
            edited = edit_run(edit_plan, &in, pl.fields, PARSE_MAX_FIELDS, &pl.keys_plain,
                              &e->src->edit.trial);
        else if (steps == 0)
            edited = edit_apply(p->edits, &p->meta, &in, pl.fields, PARSE_MAX_FIELDS,
                                &pl.keys_plain);
        pl.field_count = in.field_count;
        pl.severity = in.severity;
    }
    if (lifted == 0 && pl.field_count > 0)
        pl.lift_incomplete = true;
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
            source_settle_dropped(e->src, e->safe_end);
            return true;
        }
        sinks = r->drop ? 0 : r->sinks;
    }

    if (sinks == 0) {
        count_matched(p, r);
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
        source_settle_dropped(e->src, e->safe_end);
        return true;
    }

    for (uint32_t bits = sinks; bits; bits &= bits - 1) {
        unsigned i = (unsigned)__builtin_ctz(bits);
        if (i >= p->sink_count)
            break;
        if (!sink_accepts(p->sinks[i])) {
            restore_preference(&status, e);
            metric_inc(pm(p, e->src, PM_BP_SINK));
            p->sinks[i]->early = true;
            return false;
        }
    }

    uint64_t seq;
    if (!source_track(e->src, e->safe_end, &seq)) {
        restore_preference(&status, e);
        metric_inc(pm(p, e->src, PM_BP_INFLIGHT));
        send_its_lines(p, e->src);
        return false;
    }

    count_matched(p, r);
    if (status.restamped)
        metric_inc(p->restamped);
    if (status.json)
        metric_inc(pm(p, e->src, PM_JSON));
    else if (status.text)
        metric_inc(pm(p, e->src, PM_TEXT));
    if (pl.matched)
        metric_add(pm(p, e->src, PM_FIELDS), lifted);
    if (masked)
        metric_add(pm(p, e->src, PM_REDACTIONS), masked);
    if (edited)
        metric_add(pm(p, e->src, PM_EDITS), edited);

    bool needs_id = (sinks & p->id_sinks) != 0;
    record_spec spec = {
        .src         = e->src,
        .seq         = seq,
        .end_offset  = needs_id ? e->end_offset : 0,
        .ts_ns       = status.stamp,
        .stamp_ns    = needs_id ? e->ts_ns : 0,
        .read_ms     = (uint32_t)(p->clock ? loop_now_ms(p->clock) : now_mono_ms()),
        .stream      = e->stream,
        .severity    = pl.severity,
        .msg         = pl.msg,
        .msg_len     = pl.msg_len,
        .truncated   = e->truncated,
        .reassembled = e->reassembled,
        .joined      = e->joined,
        .msg_parsed  = status.message,
        .lift_incomplete = pl.lift_incomplete,
        .keys_plain  = pl.keys_plain,
        .allow_compact = pl.msg_len <= RECORD_LINE_CACHE_BYTES ||
                         ((sinks & p->compact_sinks) && !(sinks & (sinks - 1))),
        .layout      = pl.layout,
        .json_value_bytes = pl.json_value_bytes,
        .layout_id   = masked || pl.lift_incomplete ? 0 : pl.layout_id,
        .line_count  = e->line_count,
        .fields      = pl.fields,
        .field_count = pl.field_count,
    };

    // A queued record from an unrelated file can pin the general table
    // for an entire burst. Keep the fixed Spring names available throughout.
    record_keys **cache = &p->keys;
    if (!pl.keys_plain)
        cache = pl.layout == RECORD_KEYS_JSON && pl.layout_id ? &p->mixed_json_keys : nullptr;
    else if (spec.layout == RECORD_KEYS_SPRING)
        cache = &p->spring_keys;
    else if (spec.layout == RECORD_KEYS_LOGFMT)
        cache = &p->logfmt_keys;
    // Keep raw objects separate so a backlog cannot displace ordinary field values.
    bool raw = spec.layout == RECORD_KEYS_JSON && !spec.msg_parsed && spec.layout_id &&
               spec.keys_plain && spec.json_value_bytes + spec.field_count > RECORD_ROW_BYTES;
    record *rec = raw ? record_new_raw_json(&spec, &p->raw_json_keys)
                      : record_new_cached(&spec, cache);
    if (!rec) {
        source_ack(e->src, seq);
        metric_inc(pml(p, e->src, PM_DROPPED_OOM, pl.severity));
        return true;
    }

    e->src->sent_to |= sinks;
    e->src->sent_ms = spec.read_ms;
    while (sinks) {
        unsigned i = (unsigned)__builtin_ctz(sinks);
        if (i >= p->sink_count)
            break;
        sinks &= sinks - 1;
        if (sinks)
            record_ref(rec);
        if (!sink_submit(p->sinks[i], rec))
            record_release(rec);
    }
    if (sinks)
        record_release(rec);

    metric_inc(pml(p, e->src, PM_EMITTED, pl.severity));
    return true;
}
