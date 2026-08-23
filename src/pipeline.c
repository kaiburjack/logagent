#include "pipeline.h"

#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "metrics.h"

/* The families the pipeline owns. The dropped_* and bp_* entries share a
 * family with a "reason" label; they are separate slots here because the
 * reason is fixed per call site, so the series can be resolved once per file
 * like everything else. */
enum {
    PM_EMITTED,
    PM_JSON,
    PM_TEXT,
    PM_FIELDS,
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

    /* Our own pod, from the Downward API. */
    const char *self_namespace;
    const char *self_pod;
    bool        self_warned;

    /* Working memory for JSON lifting, reused for every line. The arena is
     * reset rather than freed, so after a few lines it stops calling malloc
     * altogether. */
    arena scratch;
    buf   rendered;

    /* Filled in by M5. Until then every rule that needs a label or an
     * annotation simply does not match. */
    pod_meta meta;

    /* Everything here is counted about one record, so every family carries
     * the workload labels -- app and container -- when they are asked for.
     * The families whose first label is "reason" carry all three. */
    metric_family *fam[PM_COUNT];
    metric        *self_skipped; /* about the agent, not about a workload */

    bool workload_labels;

    /* Resolved once per file. Records arrive in runs from the same source, so
     * the memo is a hit essentially always; the generation catches a pod being
     * relabelled and the inode a source replaced at the same address. */
    const source *memo_src;
    ino_t         memo_ino;
    uint32_t      memo_gen;
    metric       *memo[PM_COUNT];

    /* The text parser for the file the last record came from. */
    const source *tmemo_src;
    ino_t         tmemo_ino;
    uint32_t      tmemo_gen;
    text_mode     tmemo_mode;
};

/* The "reason" a slot counts, or NULL for a family that has no such label. */
static const char *reason_of(unsigned which)
{
    switch (which) {
    case PM_DROPPED_RULE:     return "routing_rule";
    case PM_DROPPED_UNROUTED: return "no_matching_route";
    case PM_DROPPED_OOM:      return "out_of_memory";
    case PM_BP_SINK:          return "sink_queue_full";
    case PM_BP_INFLIGHT:      return "inflight_full";
    default:                  return NULL;
    }
}

static void resolve(pipeline *p, const source *src)
{
    for (unsigned i = 0; i < PM_COUNT; i++) {
        const char *reason = reason_of(i);
        const char *values[1 + SOURCE_LABEL_COUNT];
        unsigned    n = 0;

        if (reason)
            values[n++] = reason;
        if (src) {
            source_label_values(src, &values[n]);
            n += SOURCE_LABEL_COUNT;
        }
        p->memo[i] = metrics_seriesv(p->fam[i], values, n);
    }
}

static void set_workload_labels(pipeline *p, bool on)
{
    p->workload_labels = on;
    p->memo_src        = NULL;
    if (!on)
        resolve(p, NULL);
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
    if (p->tmemo_src != src || p->tmemo_ino != src->ino ||
        p->tmemo_gen != p->cfg->generation) {
        p->tmemo_src  = src;
        p->tmemo_ino  = src->ino;
        p->tmemo_gen  = p->cfg->generation;
        p->tmemo_mode = config_text_for(p->cfg, &src->pod);
    }
    return p->tmemo_mode;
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
     * record set its author explicitly asked never to leave the node. */
    if (p->meta.known && !p->meta.known(p->meta.ud, &src->pod))
        return;

    src->sink_gen     = gen;
    src->sink_cfg_gen = p->cfg->generation;

    const char *value = p->meta.annotation(p->meta.ud, &src->pod, key);

    /* Reset only once the cache has actually answered, so that "no annotation"
     * is a fact about the pod rather than about our knowledge of it. */
    src->has_sink_override = false;
    src->sink_override     = 0;
    if (!value)
        return;

    src->has_sink_override = true;

    /* "none" and an empty value both mean "send this nowhere", which is a
     * legitimate thing for a workload to ask for and is why the annotation
     * being present is tracked separately from what it resolved to. */
    for (const char *at = value; *at;) {
        while (*at == ' ' || *at == ',')
            at++;
        if (!*at)
            break;
        const char *end = at;
        while (*end && *end != ',' && *end != ' ')
            end++;

        size_t len = (size_t)(end - at);
        if (len == 4 && memcmp(at, "none", 4) == 0) {
            at = end;
            continue;
        }

        char name[CONFIG_NAME_MAX];
        if (len >= sizeof(name)) {
            at = end;
            continue;
        }
        memcpy(name, at, len);
        name[len] = '\0';

        int idx = config_sink_index(p->cfg, name);
        if (idx < 0) {
            char who[SOURCE_DESCRIBE_MAX];
            log_warn("%s: annotation %s names sink \"%s\", which is not configured; ignoring it",
                     source_describe(src, who, sizeof who), key, name);
        } else {
            src->sink_override |= 1u << (unsigned)idx;
        }
        at = end;
    }

    char who[SOURCE_DESCRIBE_MAX];
    log_debug("route: %s: sinks overridden by %s to 0x%x",
              source_describe(src, who, sizeof who), key, src->sink_override);
}

/* The series for one of the pipeline's families, for the record's source. */
static metric *pm(pipeline *p, const source *src, unsigned which)
{
    if (!p->workload_labels)
        return p->memo[which];

    if (p->memo_src != src || p->memo_ino != src->ino || p->memo_gen != src->workload_gen) {
        resolve(p, src);
        p->memo_src = src;
        p->memo_ino = src->ino;
        p->memo_gen = src->workload_gen;
    }
    return p->memo[which];
}

pipeline *pipeline_new(void)
{
    pipeline *p = calloc(1, sizeof(*p));
    if (!p)
        return NULL;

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

    p->fam[PM_EMITTED] = metrics_definev("logagent_records_emitted_total", METRIC_COUNTER,
                                         "Records handed to the sinks.", W, SOURCE_LABEL_COUNT);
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
                        "Log lines a text parser recognised (logfmt, istio, envoy) and lifted.",
                        W, SOURCE_LABEL_COUNT);
    p->fam[PM_FIELDS] = metrics_definev("logagent_fields_lifted_total", METRIC_COUNTER,
                                        "Key/value pairs lifted out of log lines by either parser.", W, SOURCE_LABEL_COUNT);

    /* This one is about the agent rather than about a workload. */
    p->self_skipped = metrics_series(
        metrics_define("logagent_self_logs_skipped_total", METRIC_COUNTER,
                       "Times the agent declined to collect its own container log.", NULL),
        NULL);

    metric_family *dropped = metrics_definev("logagent_records_dropped_total", METRIC_COUNTER,
                                             "Records discarded before delivery.", RW, 1 + SOURCE_LABEL_COUNT);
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
    free(p);
}

void pipeline_configure(pipeline *p, const config *cfg, sink **sinks, unsigned sink_count)
{
    p->cfg        = cfg;
    p->sinks      = sinks;
    p->sink_count = sink_count;

    set_workload_labels(p, cfg->enrich.workload_metrics);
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
    return filter_check(&p->cfg->input.filter, id, &p->meta);
}

void pipeline_set_pod_meta(pipeline *p, const pod_meta *meta)
{
    p->meta = *meta;
}

bool pipeline_needs_pod_metadata(const pipeline *p)
{
    if (filter_needs_meta(&p->cfg->input.filter))
        return true;
    for (uint32_t i = 0; i < p->cfg->routes.count; i++) {
        if (match_rule_needs_meta(&p->cfg->routes.rules[i].match))
            return true;
    }
    return false;
}

/* Whether anything is able to answer a question about pod labels. Until the
 * apiserver watch lands there is nothing, and a configuration that filters on
 * metadata would quietly collect nothing at all -- so say so, loudly, once. */
bool pipeline_has_pod_metadata(const pipeline *p)
{
    return p->meta.known != NULL;
}

const multiline_rule *pipeline_multiline(void *ud, source *src)
{
    pipeline *p = ud;

    /* Resolved once per file and then held. Comparing generations is what
     * makes a reload safe: the cached pointer aims into the previous config's
     * arena, and must never be followed after that arena is gone. */
    if (src->ml_gen != p->cfg->generation) {
        src->ml_rule = config_multiline_for(p->cfg, &src->pod);
        src->ml_gen  = p->cfg->generation;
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
    if (source_track(e->src, e->end_offset, &seq))
        source_ack(e->src, seq);
}

bool pipeline_emit(void *ud, const entry *e)
{
    pipeline *p = ud;

    parsed_line pl;
    parse_line(&p->scratch, &p->rendered, &p->cfg->json, e->msg, e->msg_len, &pl);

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
    if (!pl.matched) {
        text_mode mode = text_mode_for(p, e->src);
        if (mode != TEXT_NONE) {
            text_parse(mode, &p->scratch, &p->cfg->json, e->msg, e->msg_len, &pl);
            text_matched = pl.matched;
        }
    }

    /* Nothing recognised it: the line is the message, which is what a log line
     * is when nobody can say more about it. */
    if (!pl.msg) {
        pl.msg     = e->msg;
        pl.msg_len = e->msg_len;
    }

    source_resolve_workload(e->src, &p->meta, p->cfg->enrich.workload,
                            p->cfg->generation);
    resolve_sink_override(p, e->src);

    route_input in = {
        .id          = &e->src->pod,
        .stream      = e->stream,
        .severity    = pl.severity,
        .fields      = pl.fields,
        .field_count = pl.field_count,
    };
    const route_rule *r = route_lookup(&p->cfg->routes, &in, &p->meta);

    if (!r) {
        metric_inc(pm(p, e->src, PM_DROPPED_UNROUTED));
        char who[SOURCE_DESCRIBE_MAX];
        log_debug("route: %s: no rule matched, record dropped",
                  source_describe(e->src, who, sizeof who));
        settle_dropped(e);
        return true;
    }
    /* The pod's own answer wins over the routing table's. A pod that named no
     * usable sink is asking to be dropped, which is not the same as a routing
     * rule dropping it -- but it is counted the same way, because from the
     * pipeline's side the record is discarded on purpose either way. */
    uint32_t sinks = e->src->has_sink_override ? e->src->sink_override : r->sinks;

    if (r->drop || sinks == 0) {
        metric_inc(pm(p, e->src, PM_DROPPED_RULE));
        char who[SOURCE_DESCRIBE_MAX];
        log_debug("route: %s: dropped by the rule on config line %d",
                  source_describe(e->src, who, sizeof who), r->line);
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
    if (!source_track(e->src, e->end_offset, &seq)) {
        metric_inc(pm(p, e->src, PM_BP_INFLIGHT));
        stalled(p);
        return false;
    }

    /* Past the point of no return: this line is now this pipeline's, and will
     * not be offered again. Counting it any earlier counted it once per
     * backpressure retry, so a sink that was briefly full inflated the parse
     * counters of every source behind it. */
    if (json_matched)
        metric_inc(pm(p, e->src, PM_JSON));
    else if (text_matched)
        metric_inc(pm(p, e->src, PM_TEXT));
    /* Fields are fields whoever lifted them, so this one stays merged. Only
     * its help text was claiming otherwise. */
    if (pl.matched)
        metric_add(pm(p, e->src, PM_FIELDS), pl.field_count);

    record_spec spec = {
        .src         = e->src,
        .seq         = seq,
        .end_offset  = e->end_offset,
        .ts_ns       = pl.has_ts ? pl.ts_ns : e->ts_ns,
        .stream      = e->stream,
        .severity    = pl.severity,
        .msg         = pl.msg,
        .msg_len     = pl.msg_len,
        .truncated   = e->truncated,
        .reassembled = e->reassembled,
        .joined      = e->joined,
        .line_count  = e->line_count,
        .fields      = pl.fields,
        .field_count = pl.field_count,
    };

    record *rec = record_new(&spec);
    if (!rec) {
        /* Out of memory. Settle the slot and move on rather than spinning on a
         * line we cannot allocate for. */
        source_ack(e->src, seq);
        metric_inc(pm(p, e->src, PM_DROPPED_OOM));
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

    metric_inc(pm(p, e->src, PM_EMITTED));
    return true;
}
