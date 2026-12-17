#include "pipeline.h"

#include <stdlib.h>
#include <string.h>

#include "edit.h"
#include "log.h"
#include "loop.h"
#include "metrics.h"
#include "multiline.h"
#include "redact.h"

/* The families the pipeline owns. The dropped_* and bp_* entries share a
 * family with a "reason" label; they are separate slots here because the
 * reason is fixed per call site, so the series can be resolved once per file
 * like everything else. */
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

    /* Rules pushed from the control plane. Borrowed, and nullptr is the ordinary
     * state -- nothing has been overridden. The overlay is the operators'
     * override document; the logconfig table is compiled from the LogConfig
     * resources. Two slots because they are two documents with independent
     * lives, meeting only in the merge below. */
    const route_table      *overlay;
    const config_logconfig *lc;
    /* Whether any pushed multiline/text rule names a label or annotation,
     * precomputed at install so the per-line resolution below pays for the
     * pod-cache generation lookup only when something could use it. */
    bool    lc_ml_needs_meta;
    bool    lc_text_needs_meta;
    bool    cfg_text_needs_meta;
    metric *overlay_matched;
    metric *restamped;
    const evloop *clock; /* see pipeline_set_clock() */
    metric *logconfig_matched;
    metric *lc_unresolved;

    /* The two tables merged into one evaluation order, rebuilt whenever either
     * changes and walked once per record. Merging here rather than at lookup
     * time is what keeps routing a single linear scan now that an override can
     * sit anywhere in the order rather than only in front.
     *
     * `merged` points either at `merge_buf` or -- when the buffer could not be
     * grown -- straight at the configured table, which needs no allocation and
     * is always valid. Routing then runs without overrides, which is a state
     * the fleet can be in anyway and one the metrics already report. */
    route_table merged;
    route_rule *merge_buf;
    uint32_t    merge_cap;
    /* The edit rules in the order they apply, rebuilt with `merged`: the
     * configuration's, then the LogConfig document's. `edits` is the
     * configuration's own table where the document has none, or where the
     * buffer could not be grown -- the ConfigMap's rules alone then, which
     * the log says. */
    const edit_table *edits;
    edit_table        edit_merged;
    edit_rule        *edit_buf;
    uint32_t          edit_cap;
    /* Where a file's edit program is made before it is the file's. */
    edit_work   edit_work;
    /* The one program of every file, where no edit rule asks anything of a
     * pod (edit_table.per_file): made once for the rules of generation
     * edit_common_tables, and no file keeps one of its own. Steps as a
     * file's has them: 1 does nothing, 0 could not be made. */
    cond_insn *edit_common;
    uint32_t   edit_common_tables;
    uint16_t   edit_common_steps;
    uint16_t   edit_common_room;
    /* And the one routing program of every file, where no rule of the
     * table in force names a pod (routes_per_file says one does): made once
     * for the table of generation route_common_tables. Steps as a file's
     * has them; of one step, route_common_rule is the rule every record
     * is, or ROUTE_NO_RULE. */
    cond_insn *route_common;
    uint32_t   route_common_tables;
    uint32_t   route_common_rule;
    uint16_t   route_common_steps;
    uint16_t   route_common_room;
    bool       routes_per_file;
    /* Moved on every rebuild of `merged`, and by a change of pod metadata
     * source: what each file's programs, and those of every file, are good
     * for. Never 0, which a file with no program yet carries. */
    uint32_t    merged_gen;

    /* Our own pod, from the Downward API. */
    const char *self_namespace;
    const char *self_pod;
    bool        self_warned;

    /* Working memory for JSON lifting, reused for every line. The arena is
     * reset rather than freed, so after a few lines it stops calling malloc
     * altogether. */
    arena scratch;
    buf   rendered;
    /* Where a masked message is rebuilt. Its own buffer rather than a corner
     * of `rendered`, because the message being masked may point into
     * `rendered` -- rebuilding into the buffer being read would tear it. */
    buf redacted;

    /* Filled in by M5. Until then every rule that needs a label or an
     * annotation simply does not match. */
    pod_meta meta;

    /* Everything here is counted about one record, so every family carries
     * the workload labels -- app and container -- when they are asked for.
     * The families whose first label is "reason" carry all three. */
    metric_family *fam[PM_COUNT];
    metric        *self_skipped; /* about the agent, not about a workload */
    /* And so are these: the edit rules in force, and the times they were
     * made into a program (edits_for). */
    metric *edit_rules;
    metric *edit_programs;
    metric *route_programs;
    /* The tables (merged_gen) whose rules were last said to have no
     * program, edit rules and routing table; see program_made(). */
    uint32_t edit_unmade_tables;
    uint32_t route_unmade_tables;
    bool     edit_unmade_said;
    bool     route_unmade_said;

    bool workload_labels;

    /* The series for the file in hand, each filled when it is first asked
     * for and all of them emptied when the file changes; the generation
     * catches a pod being relabelled and the inode a source replaced at the
     * same address. What fills them is the file's own table
     * (source_metric), so a change of file costs a lookup by number and not
     * one by labels: records arrive in runs from one file when a backlog is
     * read, and one at a time from every file in turn the rest of the time. */
    const source *memo_src;
    ino_t         memo_ino;
    uint32_t      memo_gen;
    uint32_t      memo_epoch;
    metric       *memo[PM_COUNT];
    /* The record-counting families carry a "level" label as well, so their
     * series are per (file, severity). A file logs one or two levels in
     * practice, and resolving all eight eagerly would be series churn for
     * combinations that never occur. */
    metric *memo_lvl[PM_COUNT][LOG_SEV_FATAL + 1];

    /* The text parser for the file the last record came from. */
    const source *tmemo_src;
    uint32_t      tmemo_serial;
    uint32_t      tmemo_gen;
    uint32_t      tmemo_doc_gen;
    uint32_t      tmemo_meta_gen;
    text_mode     tmemo_mode;

    /* The redact rule for that file, and the form of it the scanner works
     * from. The cached pointer aims into the config arena, and the plan
     * borrows the rule's keys from there, so the generation check is what
     * makes a reload safe for both: a new document means a new generation
     * means a fresh resolution and a plan made again. Redact rules are
     * path-only, so no metadata generation is watched. */
    const source      *rmemo_src;
    uint32_t           rmemo_serial;
    uint32_t           rmemo_gen;
    const redact_rule *rmemo_rule;
    /* Made for a rule in a configuration, not for a file: most files resolve
     * to the same rule, and the file changes with nearly every line. */
    redact_plan        rmemo_plan;
    uint32_t           rmemo_plan_gen;
};

/* The "reason" a slot counts, or nullptr for a family that has no such label. */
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

/* The families that count records rather than events about records, which is
 * what makes a severity dimension meaningful on them and on nothing else. */
static bool leveled(unsigned which)
{
    return which == PM_EMITTED || which == PM_DROPPED_RULE || which == PM_DROPPED_UNROUTED ||
           which == PM_DROPPED_OOM;
}

/* The level label's values: the configuration language's spellings, not
 * Cloud Logging's, because this is what somebody types into a PromQL query
 * next to a min_severity they wrote in YAML. */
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

/* Where a leveled family's series sit in a file's table, after the one slot
 * each family has for itself: eight to a family, one per severity. */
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

/* One series of one family, for a file or for no file in particular: with
 * the workload dimension on and a file in hand it is the file's, by way of
 * its table; otherwise it is the family's one series for that reason and
 * level. `sev` is negative for a family that carries no level. */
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

/* The memo is for the file in hand: emptied here when that changes. A file
 * seen for the first time has the series of every family that is not leveled
 * made for it, moved or not, as a family with no file has its one series
 * from the start; the leveled ones wait for a severity to be seen. */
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

/* First decisive match over a pushed decision list, with collect_check's
 * discipline: an undecidable rule in front of a match leaves the answer open,
 * because it might have decided differently. -1 means nothing in the list
 * decides this file; -2 means it cannot be decided yet. */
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

/* Which text parser this file's lines get. Resolved once per file, like the
 * multiline rule and for the same reason: it is a property of the container,
 * and matching a path per record would be work repeated a million times for an
 * answer that never changes. */
static text_mode text_mode_for(pipeline *p, const source *src)
{
    /* Keyed on the inode as well as the pointer, the way the metric memo in
     * tailer.c is: a retired source is freed and the next one can land on the
     * same address, and "same pointer, same config generation" would then hand
     * a new container the parser resolved for the old one. */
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
            /* auto from a resource is a request to find the format, not to
             * unlearn one: a configured rule that names this container's
             * format still wins, the way the docs promise. The ConfigMap's
             * default does not -- auto exists to replace exactly that. */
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

/* Which redact rule this file's records get. Resolved once per file, like
 * the text parser above and for the same reason. */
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

/* The sinks a pod's annotation names, as a bitmask.
 *
 * "none" and an empty value both mean "send this nowhere", which is a
 * legitimate thing for a workload to ask for and is why the annotation being
 * present is tracked separately from what it resolved to.
 *
 * `src` is only for the diagnostic and may be nullptr: the same value has to be
 * read by the analysis that decides whether a file is worth opening, which
 * runs before any source exists. Reading it twice in two places is how the two
 * would eventually disagree -- and disagreeing here means declining to read a
 * file whose records would have shipped. */
/* `usable` says whether the value settled anything. It did when it was empty,
 * said "none", or named at least one configured sink -- each of those is an
 * answer, and an empty mask from any of them is a pod asking to ship nowhere.
 * A value that named only things that do not exist is not an answer: it is a
 * typo, and a typo must not switch off a workload's logs, so the caller
 * routes by the table instead and the warning here says so. */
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

/* A pod may name the sinks its own records go to. Resolved once per file like
 * the application name, because the annotation changes about as often. */
static void resolve_sink_override(pipeline *p, source *src)
{
    const char *key = p->cfg->enrich.sink_annotation;
    if (!key || !*key || !p->meta.annotation) {
        /* Turning the mechanism off has to reach the files that are already
         * open. An empty key is the documented way to disable it and it is not
         * on the reload refusal list, so a source that resolved an override
         * before the reload would otherwise keep routing by it for as long as
         * the file lives -- a setting the agent accepts and then ignores,
         * which is the one outcome docs/config.md says cannot exist.
         *
         * Gated on the configuration generation, so the common case is one
         * comparison per record and not a write. */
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

    /* As with the workload labels: a pod the cache can no longer answer for is
     * not a pod that has withdrawn its annotation. Clearing the override on a
     * miss would ship the dying breath of a pod annotated "none" -- the one
     * record set its author explicitly asked never to leave the node. What
     * the pod chose stands; but it is kept as places in the list of sinks,
     * and after a reload the places are found again from the names it gave,
     * or the rest of the file goes to whatever sinks stand there now. */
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
        /* Kept for the day the pod cannot be asked. Without the memory for
         * it, the places stand as they are until it can be. */
        if (!value || !src->sink_choice || strcmp(src->sink_choice, value) != 0) {
            free(src->sink_choice);
            src->sink_choice = value ? strdup(value) : nullptr;
        }
    }

    /* Reset only once the cache has actually answered, so that "no annotation"
     * is a fact about the pod rather than about our knowledge of it. */
    src->has_sink_override = false;
    src->sink_override     = 0;
    if (!value)
        return;

    bool     usable;
    uint32_t mask = sink_mask_of(p, value, src, key, &usable);
    char     who[SOURCE_DESCRIBE_MAX];
    if (!usable) {
        /* Every name was one nobody configured. The warnings above named
         * each; this is the consequence, and the table's answer stands. */
        log_warn("route: %s: annotation %s names no configured sink; routing by the table",
                 source_describe(src, who, sizeof who), key);
        return;
    }

    src->has_sink_override = true;
    src->sink_override     = mask;
    log_debug("route: %s: sinks overridden by %s to 0x%x", source_describe(src, who, sizeof who),
              key, src->sink_override);
}

/* The series for one of the pipeline's families, for the record's source.
 * Not for the leveled families: their series are per severity, and one
 * resolved without a level would set its labels against a key list that has
 * "level" in the middle of it. Those are pml()'s.
 *
 * Both read the memo as it stands: pipeline_emit() makes it the record's
 * file once, after the file's workload is resolved and before the first of
 * them, and nothing in between can change what it is keyed on -- the series
 * are swept from the watcher's timer, not from here. Asking it in each of
 * them would be half a dozen calls a record to learn the same thing. */
static metric *pm(pipeline *p, source *src, unsigned which)
{
    if (leveled(which))
        return nullptr;
    if (!p->memo[which])
        p->memo[which] = resolve(p, src, which, -1);
    return p->memo[which];
}

/* pm() for the leveled families: same file memo, one series per severity
 * actually seen. */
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

    /* One block is enough for any log line worth parsing; the arena grows if a
     * document needs more and keeps that block for the next one. */
    arena_init(&p->scratch, 32u * 1024u);

    /* The workload keys, in the order their values are passed. A family whose
     * first label is "reason" takes all three; the rest take the last two. */
    const char *const *W = SOURCE_LABEL_KEYS;
    static const char *RW[1 + SOURCE_LABEL_COUNT];
    RW[0] = "reason";
    for (unsigned i = 0; i < SOURCE_LABEL_COUNT; i++)
        RW[1 + i] = SOURCE_LABEL_KEYS[i];
    /* The record counters carry the severity too. It sits ahead of the
     * workload labels because a family renders a series' trailing nullptr labels
     * as absent -- which is how these stay usable with workload_metrics off,
     * where the workload values are the NULLs. */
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
    /* A family of its own rather than a label on the one above, because the
     * two answer different questions: whether a workload logs JSON is a
     * property of the workload, and whether a text rule still matches is a
     * property of the configuration written for it. A rule that has quietly
     * stopped matching shows up here as a number falling to zero, which is the
     * whole reason to count it separately. */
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

    /* What separates a control plane that reports what the fleet is doing
     * from one that hopes. An overlay can be accepted, held and displayed by
     * every agent and still match nothing -- a label that is spelled
     * differently, a namespace that was renamed -- and without this the
     * difference between "the override is working" and "the override is
     * inert" is invisible from anywhere. */
    /* A time read out of a line that is not near when the line was written:
     * see believed_time(). */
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
    /* Should sit at zero: deferral at open answers the metadata question
     * before the first line needs it. Movement here means the window was
     * pierced -- a pod left the cache under a live file, say -- and the
     * configured fallback decided a join or parse mode instead. */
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

    /* The series are resolved by pipeline_configure(), which always runs
     * before the first record. Resolving them here as well would leave an
     * unlabelled zero series behind whenever the labels turn out to be
     * wanted. */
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

    /* Whether any configured text rule reads pod metadata: the parser memo's
     * meta generation and the accept-time deferral are both gated on it. */
    p->cfg_text_needs_meta = config_text_needs_meta(cfg);

    /* Before anything can route by it. A failure here is reported by
     * rebuild_merged and leaves routing on the configured table, which is what
     * this call just installed. */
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

/* Rebuilds the evaluation order. Called on every configuration change and
 * every override change, and on nothing else: between those two events the
 * table is constant, which is what makes it safe for it to hold rules copied
 * out of two arenas. */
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
    /* A table none of whose rules names a pod is one program for every
     * file, and one that does a program a file. */
    p->routes_per_file = false;
    for (uint32_t i = 0; i < p->merged.count && !p->routes_per_file; i++)
        p->routes_per_file = match_rule_names_pod(&p->merged.rules[i].match);
    return ok;
}

static bool merged_table(pipeline *p)
{
    /* Whatever happens below, the table each program was made from is
     * gone: every path out of here installs another. */
    if (++p->merged_gen == 0)
        p->merged_gen = 1;

    const route_table *lct = config_logconfig_routes(p->lc);

    uint32_t n_cfg = p->cfg ? p->cfg->routes.count : 0;
    uint32_t n_lc  = lct ? lct->count : 0;
    uint32_t n_ov  = p->overlay ? p->overlay->count : 0;
    uint32_t want  = n_cfg + n_lc + n_ov;

    if (!n_ov && !n_lc) {
        /* Nothing to merge. Borrowing the configured table costs no allocation
         * and cannot fail, which matters because this is also the fallback
         * below. */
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

    /* Taking overrides out of force does not bring the previous ones back:
     * the caller is letting go of them. */
    if (!overlay)
        return false;

    /* Whole or not at all, as for a LogConfig document: the overrides in
     * force before stay in force, and the caller keeps owning them. Left
     * pointing at the new ones, the pipeline would route without them now
     * and put them in force at the next rebuild, for whatever reason that
     * came. */
    p->overlay = prev;
    (void)rebuild_merged(p);
    return false;
}

bool pipeline_reserve(pipeline *p, uint32_t rules)
{
    route_rule *was = p->merge_buf;
    if (!merged_room(p, rules))
        return false;
    /* Moved: the table in force and every file's memo of it pointed into
     * the old buffer. Built again in the new one, generation and all. */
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

    /* Force both memos: the lists changed even if no generation the memo
     * watches did (the needs-meta flags gate the meta generation). */
    p->tmemo_src = nullptr;

    if (rebuild_merged(p))
        return true;

    /* Taking a document out of force does not bring the previous one back:
     * the caller is letting go of it, and the routing has fallen back to
     * the configured table alone, which is what no document routes by. */
    if (!doc)
        return false;

    /* Whole or not at all. With the routes unbuildable, leaving the collect,
     * multiline and text sections pointing at the new document would put
     * three quarters of it in force and report none of it. The previous
     * document comes back, and the caller keeps owning it. */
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

/* Our own container log is not an ordinary log file. Collecting it with a sink
 * that writes to stdout is a straight feedback loop -- every line read becomes
 * a line written becomes a line to read -- and even with a network sink, any
 * message the agent logs while delivering records feeds itself. So it is left
 * alone unless input.collect_self says otherwise.
 *
 * This is identity-based and therefore only works inside Kubernetes, where the
 * Downward API tells us who we are. The watcher carries a second, independent
 * guard that compares device and inode against our own stdout and stderr,
 * which is what catches the case of an output file that is also being tailed. */
static bool is_self(const pipeline *p, const pod_identity *id)
{
    if (!p->self_namespace || !p->self_pod || !id->namespace_ || !id->pod)
        return false;
    return strcmp(p->self_namespace, id->namespace_) == 0 && strcmp(p->self_pod, id->pod) == 0;
}

/* Whether a rule can apply to this file, decided from the file alone. */
bool pipeline_routes_nowhere(void *ud, const pod_identity *id)
{
    pipeline *p = ud;
    if (!p->cfg)
        return false;

    /* A pod that named its own destinations bypasses the table entirely, so
     * the table cannot answer for it. "none" is the one case that settles it
     * -- and settles it in the direction that saves the most, because a pod
     * annotated to ship nowhere is currently read in full and thrown away. */
    const char *key = p->cfg->enrich.sink_annotation;
    if (key && *key && p->meta.annotation && p->meta.known) {
        /* And a pod the cache cannot answer for is one whose annotation
         * could name a destination, which no drop in the table rules out.
         * The pod deleted while its file is still being read is the one
         * that matters: the cache has forgotten it, and the override it last
         * read is still what routes the rest of the file. */
        if (!p->meta.known(p->meta.ud, id))
            return false;
        const char *value = p->meta.annotation(p->meta.ud, id, key);
        if (value) {
            /* The same reading the record path gives it: an annotation that
             * names nothing configured is a typo, and the table decides. */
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
    /* Nothing matched, so everything this file produces falls off the end of
     * the table and is dropped as unrouted -- and it is still read.
     *
     * That is not an oversight. Discarding by an explicit rule and discarding
     * because nobody wrote a rule look identical here and mean opposite things
     * to an operator: one was asked for, the other is a forgotten catch-all.
     * logagent_records_dropped_total{reason="no_matching_route"} is what makes
     * the second visible, and it only moves while the records are being read.
     * Saving the read would buy a little work and cost the signal that says
     * the configuration is wrong. */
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
        /* Uncertain: by the record, which some records will pass, or by the
         * pod, which nothing can say yet -- and an expression that reads the
         * pod's metadata asks the cache too, record by record. */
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

    /* The pushed collect list is consulted before the configured filters and
     * can overrule them in either direction: an explicit "read this" from a
     * more specific resource defeats a broader exclusion, which include and
     * exclude sets have no way to express. Undecidable defers, like any
     * metadata question a filter asks. */
    uint32_t            cn = 0;
    const collect_rule *cr = config_logconfig_collect(p->lc, &cn);
    bool                asked_for = false;
    switch (collect_check(cr, cn, id, &p->meta)) {
    case COLLECT_SKIP:
        return FILTER_SUPPRESS;
    case COLLECT_READ:
        /* Overrules the configured filters, and nothing else: what the file
         * is read *with* is still decided below. */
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

    /* An accepted file whose pushed multiline or text rule cannot be decided
     * yet is held back too: joining with the wrong rule from the first line
     * is not recoverable the way late routing is, and in control-plane mode
     * the metadata is pushed proactively, so the window is small. However
     * the file came to be accepted -- a `collect: true` says the container
     * is wanted, not which of the pod's rules it is joined and parsed by. */
    uint32_t                  n  = 0;
    const multiline_override *mr = config_logconfig_multiline(p->lc, &n);
    if (n && lc_first_match(&mr[0].match, sizeof(*mr), n, id, &p->meta) == -2)
        return FILTER_UNKNOWN;
    const text_override *tr = config_logconfig_text(p->lc, &n);
    if (n && lc_first_match(&tr[0].match, sizeof(*tr), n, id, &p->meta) == -2)
        return FILTER_UNKNOWN;
    /* The configured text rules can read metadata too, and a parser locked
     * in before the pod is known is the same unrecoverable start. */
    if (p->cfg_text_needs_meta && config_text_undecided(p->cfg, id, &p->meta))
        return FILTER_UNKNOWN;
    return FILTER_ACCEPT;
}

void pipeline_set_pod_meta(pipeline *p, const pod_meta *meta)
{
    p->meta = *meta;
    /* A different cache, whose generations mean nothing to the memos made
     * against the one before. */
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

/* Whether anything is able to answer a question about pod labels. Until the
 * apiserver watch lands there is nothing, and a configuration that filters on
 * metadata would quietly collect nothing at all -- so say so, loudly, once. */
bool pipeline_has_pod_metadata(const pipeline *p)
{
    return p->meta.known != nullptr;
}

const multiline_rule *pipeline_multiline(void *ud, source *src)
{
    pipeline *p = ud;

    /* Resolved once per file and then held. Comparing generations is what
     * makes a reload safe: the cached pointer aims into the previous config's
     * -- or the previous document's -- arena, and must never be followed
     * after that arena is gone. The pod-cache generation joins them because a
     * pushed rule may name a label, which a configured rule cannot: the
     * relaxation is safe exactly because resolution happens here, against the
     * cache, with the file deferred at open until the cache can answer. */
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
            /* The same yield the parser resolution makes: a resource's auto
             * loses to a configured rule that names this file's joining,
             * never to the configured default. */
            if (src->ml_rule->mode == ML_AUTO) {
                const multiline_rule *named = config_multiline_rule_for(p->cfg, &src->pod);
                if (named)
                    src->ml_rule = named;
            }
        } else {
            /* Unresolvable is counted and falls back to the configured
             * answer rather than waiting: a join rule chosen late is a
             * recoverable imperfection, a line held hostage is not. Deferral
             * at open is what makes this path rare. */
            if (at == -2)
                metric_inc(p->lc_unresolved);
            src->ml_rule = config_multiline_for(p->cfg, &src->pod);
        }
    }
    return src->ml_rule;
}

/* Settles an entry that is not going anywhere. Taking an in-flight slot and
 * releasing it immediately is what lets the safe offset move past bytes that
 * were dropped on purpose, instead of re-reading and re-dropping them after
 * every restart. */
/* Reading has just stopped, so nothing more is coming until the sinks drain.
 * Any batch they are holding for its timeout should go now: waiting for
 * records that cannot arrive is the one case where batching costs throughput
 * instead of buying it. */
static void stalled(const pipeline *p)
{
    for (unsigned i = 0; i < p->sink_count; i++)
        sink_request_flush(p->sinks[i]);
}

static void settle_dropped(const entry *e)
{
    uint64_t seq;
    if (source_track(e->src, e->safe_end, &seq))
        source_ack(e->src, seq);
}

/* The program just made, kept in `*at`, a block of `*room` steps that is
 * grown for it. The number of steps: 0, the rules as they are written,
 * when there is no memory for it. */
static uint16_t program_kept(const pipeline *p, uint16_t n, cond_insn **at, uint16_t *room)
{
    /* One step is all there is to say of the file's records -- no rule
     * applies, or one rule takes them all -- which is most files, and
     * there is nothing to keep. */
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

/* A program that was made is counted. One that could not be -- the rules
 * name more fields or take more steps than a program holds, or there was no
 * memory for it -- leaves each record to the rules as they are written,
 * which gives the same answer for more work: said, once for the tables
 * that are in force, since that is then what the rules cost. */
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

/* The rule of the routing table that takes a record of this file, or
 * nullptr. The table is a program for the file's records (edit.h): what
 * the file's path and its pod decide is decided when it is made, and a
 * record is asked only what is left -- its stream and severity, its
 * fields, its message. For most files nothing is left, and the rule is the
 * file's.
 *
 * A table that names no pod in any rule is one program, made when the
 * table changes and every file's. One that does is a program of the file's
 * own, with what its pod settles settled in it: made when its records
 * first need it, and again when the table is rebuilt or what the pod cache
 * said of the file's pod for it changes. */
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
    /* How a file's records are best read is the file's to find out,
     * whosever the program is. */
    uint32_t rule = steps == 1 ? all : route_run(prog, in, &sp->trial);
    return rule == ROUTE_NO_RULE ? nullptr : &t->rules[rule];
}

/* The edit program a record of this file is run through, and into *steps
 * how many steps it has. Rules that ask nothing of a pod are one program,
 * made when they change and every file's; any others are a program of the
 * file's own, made when its records first need it and again when the rules
 * change or what it was made of -- what the cache says of its pod -- does.
 * Kept by the file and not as "the last file's": records come from every
 * file in turn. */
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

/* Which document a matched rule came from, counted once per record that
 * settles on it -- past every backpressure retry, or one full sink would
 * inflate the "is the override matching anything" signal on every attempt. */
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
    /* No sinks at all is not a reason to stop reading: a record with nowhere
     * to go is dropped by the routing table without ever being queued. */
    return p->sink_count ? room : UINT32_MAX;
}

/* How far a time read out of a line may be from the runtime's stamp on it:
 * up to a day before it, and up to five minutes after. */
static constexpr uint64_t BELIEVED_BEFORE_NS = UINT64_C(24) * 3600 * 1000000000;
static constexpr uint64_t BELIEVED_AFTER_NS  = UINT64_C(5) * 60 * 1000000000;

/* The record's time: the one a parser read out of the line, unless it is
 * more than a day before the container runtime's stamp on the line or more
 * than five minutes after it.
 *
 * A parser takes whatever a time key holds. "t": 3 is the third second of
 * 1970 to it, a number of milliseconds read as seconds is the year 50000, and
 * an application whose clock is wrong is believed about it -- where the
 * runtime's stamp is the node's clock, written as the line arrived. Past the
 * window the record carries the runtime's stamp, the member goes back on it
 * as the field it was, so nothing the line said is lost, and the record is
 * counted.
 *
 * The window is lopsided because a line is written before the runtime reads
 * it, and by the same clock: a container's is the node's. A time after the
 * stamp is a zone written wrong -- an application on Berlin time that puts a
 * Z behind it is an hour or two in the future -- and a destination may refuse
 * it: Loki takes nothing more than ten minutes past its own clock, and drops
 * the entry. Five minutes is slack for a clock that is not quite the node's,
 * a line relayed from another host, and short of the half hour that is the
 * least a zone can be out by. Before the stamp, a day is wide enough for a
 * zone written wrong and for a line that sat in a buffer.
 *
 * Compared with the runtime's stamp rather than with the clock, so a backlog
 * read days late is judged by when it was written. *restamped says whether
 * the stamp was taken, for the counter, which is moved only once the record
 * is the pipeline's: a line refused for backpressure is offered again. */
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
        /* What the agent says of the file, not a line of it: it is what it
         * was made as, and goes where the rules send a record like it. */
        parsed_line_reset(&pl);
        pl.severity = e->severity;
        for (uint32_t i = 0; i < e->field_count && i < PARSE_MAX_FIELDS; i++)
            pl.fields[pl.field_count++] = e->fields[i];
        pl.keys_plain = true;
    } else {
        parse_line(&p->scratch, &p->rendered, &p->cfg->json, e->msg, e->msg_len, &pl);
    }

    /* Which of the two parsers recognised the line, settled here because in a
     * moment it stops being answerable: `matched` is one flag and both of them
     * set it. The JSON counter read that merged flag, so every logfmt line,
     * every Istio line and every Envoy access log was reported as a lifted
     * JSON object -- an istio-proxy sidecar that emits no JSON at all showed a
     * steady rate on the JSON panel, which is how this was found. */
    bool json_matched = pl.matched;
    bool text_matched = false;

    /* Not JSON: try whatever format this container's lines are in. Second
     * rather than first because JSON is unambiguous and cheap to reject, and
     * because a workload that logs JSON should not be second-guessed. */
    if (!pl.matched && !e->made) {
        text_mode mode = text_mode_for(p, e->src);
        if (mode == TEXT_AUTO) {
            /* Detection with the stream's last winner as the hint: one
             * parser probe per line on a stable stream, the price a
             * permanent lock would pay. It is a memo and not a verdict -- a
             * container can change its voice at any time, and a first
             * impression can be wrong: an istio sidecar's file opens with
             * one Go-standard line on stderr, and a file-lifetime lock
             * taken there once read six minutes of access logs as something
             * else. A line the remembered parser declines re-runs the full
             * chain, and whatever recognises it is both this line's answer
             * and the stream's new memo. A line nothing recognises -- bare
             * prose -- leaves the memo alone. */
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

    /* A record that opens the way a Go runtime dump does is the process
     * dying, whatever level nobody wrote on it -- checked against the raw
     * head, and only when no parser said otherwise: a JSON line whose msg
     * mentions a panic already carries its own level. A dump joined onto a
     * line before it -- a program that dates its lines, whose last one
     * before the crash heads the group -- is the process dying too, at
     * whatever level that line was written. */
    if (!e->made &&
        ((pl.severity == LOG_SEV_UNKNOWN && multiline_go_evidence(e->msg, e->msg_len)) ||
         (e->joined && pl.severity != LOG_SEV_FATAL &&
          multiline_go_dump_within(e->msg, e->msg_len))))
        pl.severity = LOG_SEV_FATAL;

    /* Still unknown, but fields were lifted: one of them may be a level
     * under a key no parser had a rule for, or an HTTP status -- a JSON
     * access log carries response_code and no level at all. Here rather
     * than in any one parser, so every format that lifts the field gets
     * the same answer. */
    if (pl.severity == LOG_SEV_UNKNOWN && pl.field_count && !e->made)
        (void)parse_severity_from_fields(pl.fields, pl.field_count, &pl.severity);

    /* Whether a parser named a message of its own, or the whole line is
     * standing in for one.
     *
     * Compared rather than flagged, and deliberately: parse.c sets the message
     * to the line the moment it recognises a JSON object, "so that an object
     * with no message key at all still has one", and most of the text parsers
     * do the same when they have nothing better. So `pl.msg != nullptr` answers
     * "did a parser match", which is a different question. "Did anyone name a
     * message" is exactly "is the message something other than the line", and
     * that is one comparison rather than a flag twenty call sites have to
     * remember to set.
     *
     * A sink needs the answer because a message that *is* the line, on a line
     * whose fields were lifted, says everything the attributes already say. */
    /* A made entry's text is its message, with its fields beside it: nobody
     * lifted those from the text. */
    bool msg_parsed = e->made || (pl.msg && !(pl.msg == e->msg && pl.msg_len == e->msg_len));
    if (!pl.msg) {
        /* Nothing recognised it: the line is the message, which is what a log
         * line is when nobody can say more about it. */
        pl.msg     = e->msg;
        pl.msg_len = e->msg_len;
    }

    /* Masking, before routing on purpose: a `message:` glob or a `where:`
     * expression sees what the sinks will see, and a secret decides nothing
     * downstream of this line. The rewrite lands in pipeline-owned memory --
     * e->msg belongs to the tailer, which re-presents it byte-for-byte if
     * this emit is refused. */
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
        /* The parsed message, the whole line when nothing recognised it, or
         * the empty string for a record that truly has none (an empty line
         * joined alone): never nullptr, because nullptr is how a file-scoped check
         * -- one with no record at all -- is told apart from a record whose
         * message is empty. */
        .msg         = pl.msg ? pl.msg : (e->msg ? e->msg : ""),
        .msg_len     = pl.msg ? pl.msg_len : e->msg_len,
    };

    /* The edit rules, after masking and before routing: a rule sees what
     * masking left, and a route sees the fields the sinks will. What a rule
     * sets or renames points into the configuration, which outlives this
     * call; the record made below copies it. */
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
    /* A line nothing was lifted from has its text and nothing else. A field
     * a rule set beside it is not that text written out again, and a sink
     * that leaves out a body its fields repeat (OTLP's body: message) is
     * told so: the fields are not the whole line. */
    if (lifted == 0 && pl.field_count > 0)
        pl.lift_incomplete = true;
    /* The pod's own answer stands in for the table's, whatever the table
     * would have said -- a rule that drops, a rule that delivers, or no rule
     * at all. That is what pipeline_routes_nowhere() promises about a file
     * whose pod named its destinations, and what the documentation promises
     * about the annotation: it overrides whatever the table decided. A pod
     * that named no destination is asking to be dropped, which is not the
     * same as a routing rule dropping it -- but it is counted the same way,
     * because from the pipeline's side the record is discarded on purpose
     * either way.
     *
     * Otherwise one table, already in priority order, first match wins. An
     * override is not "before the configured rules" any more -- it is at
     * whatever position it asked for -- so which document a rule came from
     * is a property of the rule rather than of which table was consulted. */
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

    /* Past the point of no return: this line is now this pipeline's, and will
     * not be offered again. Counting it any earlier counted it once per
     * backpressure retry, so a sink that was briefly full inflated the parse
     * counters of every source behind it. */
    count_matched(p, r); /* delivered, and counted here for the same reason */
    if (restamped)
        metric_inc(p->restamped);
    if (json_matched)
        metric_inc(pm(p, e->src, PM_JSON));
    else if (text_matched)
        metric_inc(pm(p, e->src, PM_TEXT));
    /* Fields are fields whoever lifted them, so this one stays merged. Only
     * its help text was claiming otherwise. */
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
        /* Out of memory. Settle the slot and move on rather than spinning on a
         * line we cannot allocate for. */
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
