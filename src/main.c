#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <link.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* For malloc_trim() and mallopt(). This header exists only in glibc, so it is
 * outside the sorted block. */
#if defined(__GLIBC__)
#include <malloc.h>
#endif

#include <getopt.h>

#include "checkpoint.h"
#include "cpclient.h"
#include "cpserver.h"
#include "config.h"
#include "conn.h"
#include "cpustat.h"
#include "deflate.h"
#include "k8s.h"
#include "lcstore.h"
#include "log.h"
#include "loop.h"
#include "lz4.h"
#include "memstat.h"
#include "metrics.h"
#include "phase.h"
#include "pipeline.h"
#include "record.h"
#include "sandbox.h"
#include "server.h"
#include "sink.h"
#include "util.h"
#include "watcher.h"

#ifndef LOGAGENT_VERSION
#define LOGAGENT_VERSION "0.0.0-unknown"
#endif

#define DEFAULT_CONFIG_PATH "/etc/logagent/config.yaml"

/* A ConfigMap update causes a burst of inotify events. The agent reloads
 * only after the burst is over. */
static constexpr unsigned RELOAD_DEBOUNCE_MS = 500u;

/* Minimum time between two rescans caused by new pod metadata. */
static constexpr unsigned META_POKE_MIN_MS = 1000u;

/* The pod cache is saved at most once a second. At most 16 MiB of it is read
 * back. That is enough for a node's pods plus as many deleted ones, with full
 * labels and annotations. */
static constexpr unsigned PODS_SAVE_MIN_MS  = 1000u;
static constexpr size_t   PODS_RECALL_BYTES = (size_t)16 << 20;

/* Command-line settings. A flag overrides the file, so they are applied again
 * on every reload. */
typedef struct {
    const char *pods_dir;
    const char *positions;
    const char *output;
    const char *listen;
    log_level   level;
    bool        have_level;
    bool        have_start;
    bool        start_at_end;
} overrides;

typedef struct agent agent;

/* The data a sink's lanes are created from: the sink's configuration and its
 * index. If a reload keeps the sink, both move to the new configuration. A
 * retired sink keeps its old configuration, so its lanes keep their original
 * settings. */
typedef struct {
    agent   *a;
    config  *cfg; /* holds a reference, taken with config_hold() */
    uint32_t which;
} sink_lane;

/* A sink that a reload removed or replaced. It keeps running until it has
 * sent the records it still holds. */
typedef struct {
    sink      *s;
    sink_lane *lane;       /* nullptr for a sink without lanes */
    bool       replaced;   /* a new sink with the same name replaced it */
    uint64_t   failing_ms; /* when the destination stopped accepting, or 0 */
    uint64_t   taken;      /* sink_taken() at the last check */
    uint64_t   stalled_ms; /* loop_stalled_ms() at the last check */
} retiring_sink;

/* The sink changes of a reload. plan_sinks() prepares them before anything
 * is changed. */
typedef struct {
    /* Per new sink: from[] is the index of the running sink it keeps, or -1
     * for a new sink. what[] names the setting that changed if the new sink
     * replaces a sink with the same name. Otherwise it is nullptr. */
    int         from[CONFIG_MAX_SINKS];
    const char *what[CONFIG_MAX_SINKS];
    sink       *made[CONFIG_MAX_SINKS];
    sink_lane  *lane[CONFIG_MAX_SINKS];
    /* Per running sink: whether a sink of the new configuration keeps it. */
    bool kept[CONFIG_MAX_SINKS];
    /* Whether every running sink has the same index in the new configuration.
     * If so, the sink bitmasks in the bound control-plane documents still
     * refer to the same sinks. */
    bool same_places;
    /* The control plane's documents, bound to the new configuration. Each is
     * nullptr if binding failed, and the matching *_err holds the reason. */
    config_overlay   *overlay;
    config_logconfig *logconfig;
    char              overlay_err[CONFIG_ERROR_MAX];
    char              logconfig_err[CONFIG_ERROR_MAX];
} sink_plan;

struct agent {
    evloop      *loop;
    http_server *server;
    checkpoint  *cp;
    watcher     *watcher;
    pipeline    *pipe;
    config      *cfg;
    uint32_t     meta_gen_seen;
    bool         settled_seen; /* documents_settled() at the last check */
    uint64_t     meta_poke_ms;
    k8s         *k8s;
    k8s         *ns_watch; /* the cluster's namespaces, for the same cache */
    cpclient    *cpc; /* fills the same cache from the control plane */
    cpserver    *cps; /* control-plane mode only */
    cpstore     *store; /* control-plane mode only: the override document */
    cpstore     *agent_cfg; /* control-plane mode only: the DaemonSet's ConfigMap, read-only */
    /* Set when tell_keep_first() ran out of memory. It is retried at the next
     * tick. */
    bool         keep_untold;
    lcstore     *lc;       /* control-plane mode only: the LogConfig resources */
    k8s         *lc_watch; /* control-plane mode only: fills lc */
    metric      *m_lc_available;
    bool         control_plane;
    pod_meta     meta;

    /* Routing rules pushed by the control plane, and their file. Not used in
     * apiserver mode. */
    config_overlay *overlay;
    char            overlay_path[512];
    uint64_t        overlay_rv; /* the resourceVersion of the saved copy */
    bool            overlay_unsaved; /* active, but saving it failed */

    /* The LogConfig document, compiled from the teams' LogConfig resources.
     * It is kept apart from the operators' overlay, so clearing one never
     * changes the other. */
    config_logconfig *logconfig;
    char              logconfig_path[512];
    uint64_t          logconfig_rv;
    bool              logconfig_unsaved;

    /* The pod cache file. The cache is saved next to the checkpoint whenever
     * it changes, so that a pod deleted while the agent restarts is still
     * known when its files are read. */
    char     pods_path[512];
    uint32_t pods_gen_saved;
    uint64_t pods_saved_ms;
    /* When a failed save is retried. Retries happen at the checkpoint
     * interval. */
    uint64_t pods_retry_ms;
    uint64_t docs_retry_ms;

    const char *config_path;
    char        config_name[NAME_MAX + 1]; /* basename, to filter directory events */
    bool        config_from_file;
    overrides   ov;

    sink      *sinks[CONFIG_MAX_SINKS];
    unsigned   sink_count;
    sink_lane *lane_of[CONFIG_MAX_SINKS]; /* nullptr for a sink without lanes */
    /* Retiring sinks. A reload that would retire more sinks than fit here is
     * rejected. */
    retiring_sink retiring[CONFIG_MAX_SINKS];
    unsigned      retiring_count;

    /* The sandbox from startup. Its rules can only get stricter, so new sinks
     * must fit within it. */
    sandbox_policy sandbox;
    bool           landlock; /* whether Landlock rules are active at all */

    int         sigfd;
    int         cfg_ifd;
    int         cp_lock; /* see checkpoint_lock_open */
    loop_timer *reload_timer;
    loop_timer *checkpoint_timer;
    /* Has no callback. It only ends the loop's sleep at the nearest tick
     * deadline. */
    loop_timer *tick_bound;
    uint64_t    checkpoint_ticks;
    uint64_t    housekeeping_ms; /* see housekeeping_period() */
    uint64_t    start_mono_ms;
#if defined(__GLIBC__)
    /* State of trim_after_drain(). */
    bool     queues_were_deep;
    uint64_t last_drain_trim_ms;
#endif

    bool     ready;
    uint64_t start_real_ns;

    struct {
        metric *uptime;
        metric *rss;
        metric *loop_timers;
        metric *loop_fds;
        metric *loop_stalled;
        metric *loop_slow[_Countof(LOOP_SLOW_MS)];
        metric *cpu_ms;
        metric *instructions;
        metric *phase[PHASE_COUNT];
        metric *working_set;
        metric *log_suppressed;
        metric *log_said[LOG_DEBUG + 1];
        metric *loop_turns;
        metric *switches[2]; /* voluntary, involuntary */
        metric *faults[2];   /* minor, major */
        metric *cpu_periods;
        metric *cpu_throttled;
        metric *cpu_throttled_ms;
        metric *series;
        metric *series_refused;
        metric *series_refused_now;
        /* A hash of each active document (see document_identity()). */
        metric *config_hash[3];
        metric *reloads;
        metric *reload_errors;
        metric *reload_ok;
        metric *reload_refused[4]; /* by reload_cause */
        metric *live_bytes;
        metric *live_records;
        metric *overlay_rules;
        metric *overlay_errors;
        /* Whether the last document received was rejected (see
         * document_given()). */
        metric *document_refused[2];
        metric *logconfig_rules[5]; /* routes, collect, multiline, text, edit */
        metric *logconfig_errors;
        metric *logconfig_left_out;
        metric *alloc_calls;
        metric *alloc_frees;
        metric *alloc_resizes;
        metric *alloc_live;
        metric *heap_in_use;
        metric *heap_free;
        metric *heap_mmapped;
        metric *heap_releasable;
    } m;
};

/* Returns a gauge value that identifies a text: 48 bits of its hash, which a
 * float64 holds exactly, or 0 for an empty text. Equal values mean equal
 * texts. The value has no other meaning. */
static uint64_t document_identity(const char *text, size_t len)
{
    if (!len)
        return 0;
    uint64_t id = fnv1a64(text, len) >> 16;
    return id ? id : 1;
}

/* Same as document_identity(), for the configuration file. Its hash is
 * computed when the file is parsed. */
static uint64_t config_identity(const config *c)
{
    if (!c->text_len)
        return 0;
    return c->text_hash >> 16 ? c->text_hash >> 16 : 1;
}

/* The two documents that a control plane sends. They index the document
 * metrics. */
enum { DOC_OVERRIDES, DOC_LOGCONFIG };

/* Sets the rejected gauge for the document just received, either pushed or
 * loaded from the last run's copy. The gauge keeps this value until the next
 * document. If the document was rejected, the previous rules stay active.
 * Returns `in_force`. */
static bool document_given(agent *a, int document, bool in_force)
{
    metric_set(a->m.document_refused[document], !in_force);
    return in_force;
}

/* Sets the hash gauges of the control plane's documents after a change. */
static void documents_identified(agent *a)
{
    metric_set(a->m.config_hash[1],
               a->overlay ? document_identity(config_overlay_text(a->overlay),
                                              config_overlay_text_len(a->overlay))
                          : 0);
    metric_set(a->m.config_hash[2],
               a->logconfig ? document_identity(config_logconfig_document(a->logconfig),
                                                config_logconfig_document_len(a->logconfig))
                            : 0);
}

static void usage(FILE *out, const char *argv0)
{
    fprintf(out,
            "logagent %s -- lightweight Kubernetes log agent\n"
            "\n"
            "usage: %s [options]\n"
            "  --control-plane  watch the whole cluster and serve pod metadata to agents\n"
            "  -c PATH   configuration file (default: %s)\n"
            "  -t        check the configuration and exit\n"
            "\n"
            "Overrides, which win over the configuration file and survive reloads:\n"
            "  -d PATH   pod log directory        (input.pods_dir)\n"
            "  -p PATH   position file            (checkpoint.path)\n"
            "  -o PATH   output file for the first stdout sink, or - for stdout\n"
            "  -b WHERE  end or beginning         (input.start_position)\n"
            "  -a ADDR   telemetry listen address (telemetry.listen)\n"
            "  -l LEVEL  error, warn, info, debug (telemetry.log_level)\n"
            "\n"
            "  -V        print version and exit\n"
            "  -h        print this help and exit\n",
            LOGAGENT_VERSION, argv0, DEFAULT_CONFIG_PATH);
}

/* --------------------------------------------------------------- config -- */

/* Applies the command-line overrides. -o sets the first stdout sink's path. */
static void apply_overrides(config *c, const overrides *ov)
{
    if (ov->pods_dir)
        c->input.pods_dir = ov->pods_dir;
    if (ov->positions)
        c->checkpoint.path = ov->positions;
    if (ov->listen)
        c->telemetry.listen = ov->listen;
    if (ov->have_start)
        c->input.start_at_end = ov->start_at_end;
    if (ov->have_level)
        c->telemetry.level = ov->level;

    if (ov->output) {
        for (uint32_t i = 0; i < c->sink_count; i++) {
            if (strcmp(c->sinks[i].type, "stdout") == 0) {
                c->sinks[i].path = ov->output;
                break;
            }
        }
    }
}

/* Loads the configuration file. If no file exists at the default path, the
 * built-in defaults are used. If the file named with -c is missing, that is
 * an error. */
static config *load_config(const char *path, bool explicit_path, bool *out_from_file, char *err,
                           size_t errcap)
{
    *out_from_file = true;
    if (!explicit_path && access(path, R_OK) != 0) {
        *out_from_file = false;
        log_info("no configuration file at %s, using built-in defaults", path);
        config *c = config_defaults();
        if (!c && errcap)
            snprintf(err, errcap, "out of memory");
        return c;
    }
    return config_load(path, err, errcap);
}

static void on_checkpoint_timer(void *ud);
static void on_cp_housekeeping(void *ud);
static podcache *podsrc_cache(const agent *a);

/* Returns whether the rules are final. They are final if there is no control
 * plane, or if the documents it sent are active. */
static bool documents_settled(const agent *a)
{
    return !a->cpc || cpclient_documents_in_force(a->cpc);
}

/* Returns whether the pods were listed in this run. Returns true if there is
 * no pod source. */
static bool pods_listed(const agent *a)
{
    const podcache *pc = podsrc_cache(a);
    return !pc || podcache_synced(pc);
}

/* Returns whether a pod is known only from the cache saved by the last run. */
static bool pod_recalled_only(const agent *a, const pod_identity *id)
{
    const podcache *pc = podsrc_cache(a);
    return pc && podcache_recalled_only(pc, id);
}

/* Callbacks the watcher uses to ask the pipeline whether to read a file.
 *
 * The agent never skips a file until its rules are final. Rules are not
 * final while they come from the copy saved by the last run, or while a
 * pushed document cannot be read. Until then, a file these rules would skip
 * is kept waiting at its position instead, so lines written while the agent
 * was down are not lost. Pods known only from the last run's cache are
 * handled the same way.
 *
 * Before the pods are listed, a file is also kept waiting if no rule delivers
 * from it now but a rule that needs the pod's labels might. Otherwise the
 * file would be routed as if the pod had no labels. A file that a rule
 * delivers from now is read at once. A file that only a rule after the
 * label-dependent one delivers from is read when
 * enrich.kubernetes.startup_grace is over. It is then routed with the labels
 * from the last run, if there are any (podcache_know_recalled). A file whose
 * result no label can change is decided at once. */
static bool file_routes_nowhere(void *ud, const pod_identity *id)
{
    const agent *a = ud;
    return documents_settled(a) && !pod_recalled_only(a, id) &&
           pipeline_routes_nowhere(a->pipe, id);
}

static filter_result file_verdict(void *ud, const pod_identity *id)
{
    const agent *a = ud;
    filter_result verdict = pipeline_accept_file(a->pipe, id);
    if (verdict != FILTER_SUPPRESS &&
        (verdict != FILTER_ACCEPT || pipeline_delivers_now(a->pipe, id)))
        return verdict;
    if (!documents_settled(a) || pod_recalled_only(a, id))
        return FILTER_UNKNOWN;
    if (verdict == FILTER_ACCEPT && !pods_listed(a) && pipeline_delivery_waits_on_pod(a->pipe, id))
        return FILTER_UNKNOWN;
    return verdict;
}

/* How long the agent waits at the end of a finished container's log for the
 * pod status that shows how the container ended (input.termination_records).
 * After this time it continues without that status. */
static constexpr uint64_t TERMINATION_WAIT_MS = 30000;

static void watcher_config_from(agent *a, const config *cfg, watcher_config *out)
{
    *out = (watcher_config){
        .pods_dir          = cfg->input.pods_dir,
        .start_at_end      = cfg->input.start_at_end,
        .max_open_files    = cfg->input.max_open_files,
        .inflight_per_file = cfg->input.inflight_per_file,
        .scan_interval_ms  = cfg->input.scan_interval_ms,
        .read_interval_ms  = cfg->input.read_interval_ms,
        .read_chunk        = cfg->input.read_chunk,
        .max_line_bytes    = cfg->input.max_line_bytes,
        .max_record_bytes  = cfg->input.max_record_bytes,
        .iteration_budget  = cfg->input.iteration_budget,
        .rotated_linger_ms = cfg->input.rotated_linger_ms,
        .termination_records = cfg->input.termination_records,
        .end_wait_ms       = TERMINATION_WAIT_MS,
        .max_deleted_bytes = cfg->input.max_deleted_bytes,
        .workload_metrics  = cfg->enrich.workload_metrics,
        .pod_meta          = &a->meta,
        .workload          = cfg->enrich.workload,
        .workload_gen      = cfg->generation,
        .accept            = file_verdict,
        .accept_ud         = a,
        /* A nullptr callback turns the check off, so the watcher needs no
         * flag. */
        .routes_nowhere    = cfg->input.skip_unrouted ? file_routes_nowhere : nullptr,
        .routes_nowhere_ud = a,
        .self_fds          = { STDOUT_FILENO, STDERR_FILENO },
        .self_fd_count     = 2,
    };
    /* The watcher never tails a file that matches one of these fds. Add every
     * sink that writes a local file too. Otherwise a sink that writes into
     * the log tree would read its own output again, without end. */
    for (unsigned i = 0; i < a->sink_count && out->self_fd_count < _Countof(out->self_fds);
         i++) {
        int fd = sink_local_fd(a->sinks[i]);
        if (fd >= 0)
            out->self_fds[out->self_fd_count++] = fd;
    }
    /* A sink removed by a reload still writes the records it holds. */
    for (unsigned i = 0;
         i < a->retiring_count && out->self_fd_count < _Countof(out->self_fds); i++) {
        int fd = sink_local_fd(a->retiring[i].s);
        if (fd >= 0)
            out->self_fds[out->self_fd_count++] = fd;
    }
}

static bool plan_sinks(agent *a, config *next, sink_plan *p, char *err, size_t errcap);
static void commit_sinks(agent *a, const config *old, sink_plan *p);
static void install_documents(agent *a, sink_plan *p);
static void plan_free(sink_plan *p);

static void want_descriptors(const config *c, bool control_plane);

static config *reload_load(agent *a, char *err, size_t errcap, bool *again);

/* Why a reload was rejected. The `cause` label of
 * logagent_config_reload_refused. */
typedef enum {
    RELOAD_INVALID,        /* the file does not parse or is not valid */
    RELOAD_RESTART_NEEDED, /* it changes a setting that needs a restart */
    RELOAD_CONFLICT,       /* it conflicts with draining sinks or pushed rules */
    RELOAD_UNREADABLE,     /* the sandbox does not let the process read the file */
    RELOAD_CAUSES
} reload_cause;

/* Counts a rejected reload. The gauge stays set until reload_settled(). */
static void reload_refused(agent *a, reload_cause cause)
{
    metric_inc(a->m.reload_errors);
    metric_set(a->m.reload_ok, 0);
    for (unsigned i = 0; i < RELOAD_CAUSES; i++)
        metric_set(a->m.reload_refused[i], i == (unsigned)cause);
}

/* Clears a rejected reload. Called when the process runs on the file, or
 * could start from it. */
static void reload_settled(agent *a)
{
    metric_set(a->m.reload_ok, 1);
    for (unsigned i = 0; i < RELOAD_CAUSES; i++)
        metric_set(a->m.reload_refused[i], 0);
}

static void reload_applied(agent *a)
{
    metric_inc(a->m.reloads);
    reload_settled(a);
}

/* Passes enrich.keep_first to the pod source, and lists the namespaces again
 * because their labels use the same names. If memory runs out, the next tick
 * retries. Returns whether the setting changed. */
static bool tell_keep_first(agent *a, const char *keys)
{
    int changed = a->k8s   ? k8s_keep_first(a->k8s, keys)
                  : a->cpc ? cpclient_keep_first(a->cpc, keys)
                           : 0;
    a->keep_untold = changed < 0;
    if (changed > 0 && a->ns_watch)
        k8s_list_again(a->ns_watch);
    return changed > 0;
}

static void reload_config(agent *a)
{
    char err[CONFIG_ERROR_MAX] = { 0 };

    /* On the built-in defaults, there is nothing to reload until a file
     * appears. */
    if (!a->config_from_file && access(a->config_path, R_OK) != 0) {
        log_info("no configuration file at %s; nothing to reload", a->config_path);
        return;
    }
    /* No sandbox rule covers a file whose directory was missing at startup. */
    if (a->landlock && !sandbox_relaxed() &&
        !sandbox_policy_covers(&a->sandbox, a->config_path, SANDBOX_READ)) {
        log_error("reload: %s is not where the sandbox let this %s read when it started -- "
                  "its directory did not exist then; restart it to read the file (keeping the "
                  "running configuration)",
                  a->config_path, a->control_plane ? "control plane" : "agent");
        reload_refused(a, RELOAD_UNREADABLE);
        return;
    }

    /* A control plane builds everything once (config_reload_ok rejects any
     * change to it). The code below would use parts that a control plane does
     * not have, such as the pipeline. SIGHUP reaches both roles, so a control
     * plane applies only the log level here. */
    if (a->control_plane) {
        bool    again   = false;
        config *cp_next = reload_load(a, err, sizeof(err), &again);
        if (again)
            return;
        if (!cp_next) {
            /* Counted as on an agent, because the next restart would fail. */
            log_error("reload: %s (keeping the running configuration)", err);
            reload_refused(a, RELOAD_INVALID);
            return;
        }
        /* -l still overrides the file's level, as on an agent. */
        apply_overrides(cp_next, &a->ov);
        if (cp_next->telemetry.level != a->cfg->telemetry.level) {
            log_set_level(cp_next->telemetry.level);
            a->cfg->telemetry.level = cp_next->telemetry.level;
            metric_inc(a->m.reloads);
            log_info("control plane: log level applied; nothing else here is reloadable");
        } else {
            log_info("control plane: nothing here is reloadable; ignoring");
        }
        reload_settled(a);
        config_free(cp_next);
        return;
    }

    bool    again = false;
    config *next  = reload_load(a, err, sizeof(err), &again);
    if (again)
        return;
    if (!next) {
        log_error("reload: %s (keeping the running configuration)", err);
        reload_refused(a, RELOAD_INVALID);
        return;
    }
    apply_overrides(next, &a->ov);

    /* Run every check that can reject the reload before anything changes. A
     * reload is applied completely or not at all. */
    sink_plan plan    = {};
    bool      startup = !config_reload_ok(a->cfg, next, err, sizeof(err));
    if (startup || !plan_sinks(a, next, &plan, err, sizeof(err))) {
        log_error("reload refused: %s", err);
        reload_refused(a, startup ? RELOAD_RESTART_NEEDED : RELOAD_CONFLICT);
        plan_free(&plan);
        config_free(next);
        return;
    }

    /* Point everything at the new configuration before freeing the old one.
     * The new generation makes sources look up their cached multiline rule
     * again. Anything that keeps a pointer into the configuration must be
     * updated here. Otherwise it reads freed memory, which looks correct
     * until it is reused. Lanes hold their own reference (sink_lane). */
    config  *old         = a->cfg;
    uint64_t old_cp_ms   = old->checkpoint.interval_ms;
    if (next->input.max_open_files > old->input.max_open_files)
        want_descriptors(next, false); /* before the scan below opens files */
    a->cfg               = next;
    a->config_from_file  = true;
    commit_sinks(a, old, &plan);
    pipeline_configure(a->pipe, next, a->sinks, a->sink_count);
    log_set_level(next->telemetry.level);
    install_documents(a, &plan);

    if (a->watcher) {
        watcher_config wcfg;
        watcher_config_from(a, next, &wcfg);
        watcher_reconfigure(a->watcher, &wcfg);
        /* The new rules may change which live files should be read. */
        watcher_scan(a->watcher);
    }
    if (next->checkpoint.interval_ms != old_cp_ms && a->checkpoint_timer) {
        loop_timer_cancel(a->loop, a->checkpoint_timer);
        a->checkpoint_timer = loop_timer_add(a->loop, next->checkpoint.interval_ms,
                                             next->checkpoint.interval_ms, on_checkpoint_timer, a);
    }
    /* Pods keep the labels that the configuration names before any others.
     * When that list changes, the pods are read again. Otherwise a pod could
     * lose the label that names its sinks. */
    (void)tell_keep_first(a, next->enrich.keep_first);

    plan_free(&plan);
    config_free(old);

    reload_applied(a);
    metric_set(a->m.config_hash[0], config_identity(a->cfg));
    log_info("configuration reloaded from %s", a->config_path);
}

static void on_reload_timer(void *ud)
{
    agent *a        = ud;
    a->reload_timer = nullptr; /* one-shot, so the loop already removed it */
    reload_config(a);
}

static void schedule_reload(agent *a)
{
    if (a->reload_timer)
        loop_timer_cancel(a->loop, a->reload_timer);
    a->reload_timer = loop_timer_add(a->loop, RELOAD_DEBOUNCE_MS, 0, on_reload_timer, a);
    if (!a->reload_timer)
        reload_config(a); /* no timer available, so reload now */
}

/* Reads the pending inotify events. Returns whether any of them concerns the
 * configuration file. */
static bool config_events_pending(agent *a)
{
    if (a->cfg_ifd < 0)
        return false;
    _Alignas(struct inotify_event) char buffer[4096];
    bool                                touched = false;

    for (;;) {
        ssize_t n = read(a->cfg_ifd, buffer, sizeof(buffer));
        if (n <= 0) {
            if (n < 0 && errno == EINTR)
                continue;
            break; /* EAGAIN: no more events */
        }

        for (char *p = buffer; p < buffer + n;) {
            const struct inotify_event *e = (const struct inotify_event *)(void *)p;
            /* The directory may contain other files. "..data" is the symlink
             * that Kubernetes swaps to publish a new ConfigMap. */
            if (e->len == 0 || strcmp(e->name, a->config_name) == 0 ||
                strcmp(e->name, "..data") == 0)
                touched = true;
            p += sizeof(*e) + e->len;
        }
    }
    return touched;
}

static void on_config_event(void *ud, uint32_t events)
{
    agent *a = ud;
    (void)events;
    if (config_events_pending(a))
        schedule_reload(a);
}

/* Loads the configuration for a reload. If the file changed during the read,
 * it may be half written (truncated, then filled). In that case this function
 * returns nullptr, sets *again and schedules the reload again. */
static config *reload_load(agent *a, char *err, size_t errcap, bool *again)
{
    /* A reload scheduled on the debounce timer would read the same file, so
     * cancel it. */
    if (a->reload_timer) {
        loop_timer_cancel(a->loop, a->reload_timer);
        a->reload_timer = nullptr;
    }
    (void)config_events_pending(a);
    config *next = config_load_for_reload(a->config_path, err, errcap);
    *again       = config_events_pending(a);
    if (*again) {
        config_free(next);
        log_debug("config: %s changed while it was read; reading it again once it settles",
                  a->config_path);
        schedule_reload(a);
        return nullptr;
    }
    return next;
}

/* Watches the directory in which a ConfigMap's "..data" symlink is swapped
 * (sandbox_lasting_dir). It does not watch the file, because the file is
 * never modified in place. */
static void setup_config_watch(agent *a)
{
    a->cfg_ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (a->cfg_ifd < 0) {
        log_warn("config: inotify unavailable, reload only on SIGHUP: %s", strerror(errno));
        return;
    }

    char dir[PATH_MAX];
    char name_copy[PATH_MAX];
    if (!sandbox_lasting_dir(a->config_path, dir)) {
        log_warn("config: %s is too long a path to watch, reload only on SIGHUP",
                 a->config_path);
        close(a->cfg_ifd);
        a->cfg_ifd = -1;
        return;
    }
    str_copy(name_copy, sizeof(name_copy), a->config_path);
    str_copy(a->config_name, sizeof(a->config_name), basename(name_copy));

    int wd = inotify_add_watch(a->cfg_ifd, dir,
                               IN_CREATE | IN_MOVED_TO | IN_DELETE | IN_MOVED_FROM | IN_MODIFY);
    if (wd < 0 && errno == ENOENT && !a->config_from_file) {
        /* The agent runs on the built-in defaults and the directory does not
         * exist. A directory created later would be outside the sandbox, so
         * there is nothing to watch. */
        log_info("config: %s does not exist, so nothing is watched; a configuration file put "
                 "there is read after a restart",
                 dir);
        close(a->cfg_ifd);
        a->cfg_ifd = -1;
        return;
    }
    if (wd < 0) {
        log_warn("config: cannot watch %s, reload only on SIGHUP: %s", dir, strerror(errno));
        close(a->cfg_ifd);
        a->cfg_ifd = -1;
        return;
    }
    if (loop_add_fd(a->loop, a->cfg_ifd, EPOLLIN, on_config_event, a) != 0) {
        close(a->cfg_ifd);
        a->cfg_ifd = -1;
        return;
    }
    log_debug("config: watching %s for changes", dir);
}

/* Returns whether the configuration file changed or appeared since it was
 * read. */
static bool config_moved_on(const agent *a)
{
    return a->config_from_file ? config_file_differs(a->cfg, a->config_path)
                               : access(a->config_path, R_OK) == 0;
}

/* ----------------------------------------------------------------- sinks -- */

static sink *make_sink(agent *a, const sink_config *sc)
{
    if (strcmp(sc->type, "stdout") == 0)
        return sink_stdout_new(sc->name, sc->path, sc->queue_records, sc->queue_bytes);

    if (strcmp(sc->type, "loki") == 0)
        return sink_loki_new(sc, a->loop, getenv("NODE_NAME"));
    if (strcmp(sc->type, "cloud_logging") == 0)
        return sink_gcp_new(sc, a->loop, getenv("NODE_NAME"));
    if (strcmp(sc->type, "elasticsearch") == 0)
        return sink_es_new(sc, a->loop, getenv("NODE_NAME"));
    if (strcmp(sc->type, "otlp") == 0)
        return sink_otlp_new(sc, a->loop, getenv("NODE_NAME"));

    log_error("sink %s: type \"%s\" is not implemented", sc->name, sc->type);
    return nullptr;
}

/* Raises the soft RLIMIT_NOFILE, up to the hard limit. The target is
 * input.max_open_files on an agent or control_plane.max_subscribers on a
 * control plane, plus OTHERS for all other descriptors. Warns if the limit
 * stays below the target, because open() or accept() would then fail at peak
 * load. */
static void want_descriptors(const config *c, bool control_plane)
{
    enum { OTHERS = 256 };
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0)
        return;
    uint32_t n    = control_plane ? c->control_plane.max_subscribers : c->input.max_open_files;
    rlim_t   want = (rlim_t)n + OTHERS;
    if (rl.rlim_cur >= want)
        return;
    rlim_t had  = rl.rlim_cur;
    rl.rlim_cur = rl.rlim_max == RLIM_INFINITY || rl.rlim_max >= want ? want : rl.rlim_max;
    if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
        rl.rlim_cur = had;
    if (rl.rlim_cur >= want)
        return;
    unsigned long long room = rl.rlim_cur > OTHERS ? rl.rlim_cur - OTHERS : 0;
    if (control_plane)
        log_warn("control_plane.max_subscribers is %u, but this process may have only %llu "
                 "descriptors open: about %llu agents can subscribe, and the rest will fail to "
                 "connect",
                 n, (unsigned long long)rl.rlim_cur, room);
    else
        log_warn("input.max_open_files is %u, but this process may have only %llu descriptors "
                 "open: about %llu log files can be tailed, and the rest will fail to open",
                 n, (unsigned long long)rl.rlim_cur, room);
}

/* Creates a lane of a multi-batch sink when the load needs one. This may
 * happen days and several reloads after the sink was created. The lane uses
 * the settings the sink was created with (sink_lane). */
static sink *make_lane(void *ud)
{
    const sink_lane *of  = ud;
    sink_config      one = sink_lane_config(&of->cfg->sinks[of->which]);
    return make_sink(of->a, &one);
}

/* Builds cfg->sinks[which]. With one batch in flight it builds a plain sink.
 * With more, it builds a sink with lanes and sets *lane to the data the lanes
 * are created from. On failure it frees everything it allocated. */
static sink *build_sink(agent *a, config *cfg, uint32_t which, sink_lane **lane)
{
    const sink_config *sc = &cfg->sinks[which];
    *lane                 = nullptr;
    if (sc->batches_in_flight <= 1)
        return make_sink(a, sc);

    sink_lane *of = malloc(sizeof(*of));
    if (!of) {
        log_error("sink %s: out of memory", sc->name);
        return nullptr;
    }
    *of     = (sink_lane){ .a = a, .cfg = config_hold(cfg), .which = which };
    sink *s = sink_lanes_new(sc, a->loop, make_lane, of);
    if (!s) {
        config_free(of->cfg);
        free(of);
        return nullptr;
    }
    *lane = of;
    return s;
}

/* Destroys a sink and frees the data its lanes were created from.
 * s->leaving decides what happens to the records the sink still holds. */
static void free_sink(sink *s, sink_lane *lane)
{
    sink_destroy(s);
    if (lane) {
        config_free(lane->cfg);
        free(lane);
    }
}

/* Warns, once for each new sink, if a single file cannot fill the sink's
 * batches. A file has at most inflight_per_file unacknowledged lines. So for
 * a container that logs alone, the agent reads that many lines per round
 * trip, regardless of the batch settings. */
static void warn_inflight(const config *cfg, const sink_config *sc)
{
    /* Skip stdout, which writes each record at once and has no batches. */
    if (strcmp(sc->type, "stdout") == 0)
        return;
    /* The limit is rounded up to a power of two, because it is a ring size. */
    uint32_t allowed = 1;
    while (allowed < cfg->input.inflight_per_file)
        allowed <<= 1;
    uint32_t batch = sink_batch_entries(sc);
    if (batch > allowed)
        log_warn("sink %s: batch_entries is %u and input.inflight_per_file is %u: a "
                 "container logging on its own is read %u lines per round trip to this "
                 "sink, not a batch",
                 sc->name, batch, cfg->input.inflight_per_file, allowed);
    else if ((uint64_t)batch * sc->batches_in_flight > allowed)
        log_warn("sink %s: batches_in_flight is %u, batch_entries is %u and "
                 "input.inflight_per_file is %u: a container logging on its own has %u "
                 "of those batches in flight, not %u",
                 sc->name, sc->batches_in_flight, batch, cfg->input.inflight_per_file,
                 allowed / batch, sc->batches_in_flight);
}

/* Loki allows 15 label names per stream unless max_label_names_per_series is
 * raised. It rejects a whole push if one stream in it has more. A sink's
 * labels, label_fields, cluster and static_labels can add up to 22. */
static constexpr uint32_t LOKI_STOCK_LABEL_NAMES = 15;

static void warn_label_names(const sink_config *sc)
{
    uint32_t names = config_stream_label_names(sc);
    if (names > LOKI_STOCK_LABEL_NAMES)
        log_warn("sink %s: a stream can carry %u label names (labels, label_fields, cluster "
                 "and static_labels together), and Loki takes %u unless its "
                 "max_label_names_per_series is raised: it refuses every push that holds a "
                 "stream with more",
                 sc->name, names, LOKI_STOCK_LABEL_NAMES);
}

static bool build_sinks(agent *a)
{
    for (uint32_t i = 0; i < a->cfg->sink_count; i++) {
        sink *s = build_sink(a, a->cfg, i, &a->lane_of[i]);
        if (!s)
            return false;
        a->sinks[a->sink_count++] = s;
        warn_inflight(a->cfg, &a->cfg->sinks[i]);
        warn_label_names(&a->cfg->sinks[i]);
    }
    return true;
}

static sink *active_sink_named(const agent *a, const char *name)
{
    for (unsigned i = 0; i < a->sink_count; i++)
        if (strcmp(a->sinks[i]->name, name) == 0)
            return a->sinks[i];
    return nullptr;
}

/* Samples the gauges per sink name. Active and retiring sinks with the same
 * name are combined. */
static void sample_sink_gauges(agent *a, uint64_t now)
{
    sink *kin[CONFIG_MAX_SINKS];
    for (unsigned i = 0; i < a->sink_count; i++) {
        unsigned n = 0;
        for (unsigned j = 0; j < a->retiring_count; j++)
            if (strcmp(a->retiring[j].s->name, a->sinks[i]->name) == 0)
                kin[n++] = a->retiring[j].s;
        sink_sample_name(a->sinks[i], kin, n, now);
    }
    for (unsigned i = 0; i < a->retiring_count; i++) {
        sink *s = a->retiring[i].s;
        if (active_sink_named(a, s->name))
            continue;
        bool first = true;
        for (unsigned j = 0; j < i && first; j++)
            first = strcmp(a->retiring[j].s->name, s->name) != 0;
        if (!first)
            continue;
        unsigned n = 0;
        for (unsigned j = i; j < a->retiring_count; j++)
            if (strcmp(a->retiring[j].s->name, s->name) == 0)
                kin[n++] = a->retiring[j].s;
        sink_sample_name(nullptr, kin, n, now);
    }
}

/* --------------------------------------------------------- sink reloads --
 *
 * A reload keeps an unchanged sink (config_sink_same), creates an added one,
 * and replaces a changed one. A removed or replaced sink retires. It flushes
 * on every tick until it is empty, then closes. A replaced sink first passes
 * its queue to the new sink, and then sends only the batches it has already
 * built.
 *
 * If the destination of a retiring sink accepts nothing for
 * shutdown.drain_timeout, the agent closes that sink. Its records move to the
 * active sink with the same name if there is room. The rest are counted as
 * dropped. Keeping the sink longer would delay its files (each file has a
 * limit on unacknowledged records), and with them every other sink. At
 * shutdown a retiring sink drains like the others. Records it did not send
 * are read again at the next start. */

static void plan_free(sink_plan *p)
{
    for (uint32_t j = 0; j < CONFIG_MAX_SINKS; j++)
        if (p->made[j]) {
            free_sink(p->made[j], p->lane[j]);
            p->made[j] = nullptr;
            p->lane[j] = nullptr;
        }
    config_overlay_free(p->overlay);
    config_logconfig_free(p->logconfig);
    p->overlay   = nullptr;
    p->logconfig = nullptr;
}

/* Returns whether the sandbox allows a new sink to use its files: the CA,
 * credential and header files that the sink reads again later, and a stdout
 * sink's output file, which is opened now. */
static bool sink_files_allowed(const agent *a, const sink_config *sc, char *err, size_t errcap)
{
    if (!a->landlock)
        return true;
    const char *reads[] = { sc->ca_file, sc->password_file, sc->api_key_file, sc->header_file };
    for (size_t k = 0; k < _Countof(reads) && !sandbox_relaxed(); k++)
        if (reads[k] && *reads[k] && !sandbox_policy_covers(&a->sandbox, reads[k], SANDBOX_READ)) {
            snprintf(err, errcap,
                     "sink %s: %s is not where the sandbox let this agent read when it started; "
                     "restart it to apply this",
                     sc->name, reads[k]);
            return false;
        }
    if (strcmp(sc->type, "stdout") == 0 && sc->path && strcmp(sc->path, "-") != 0 &&
        strcmp(sc->path, "stdout") != 0 &&
        !sandbox_policy_covers(&a->sandbox, sc->path, SANDBOX_WRITE)) {
        snprintf(err, errcap,
                 "sink %s: %s is not where the sandbox let this agent write when it started; "
                 "restart it to apply this",
                 sc->name, sc->path);
        return false;
    }
    return true;
}

/* Returns whether a sink writes to a file that the agent tails, which would
 * create a feedback loop. Both are open, so device and inode identify the
 * file without a birth time. */
static bool writes_what_is_read(const agent *a, const sink *s)
{
    int         fd = sink_local_fd(s);
    struct stat st;
    return fd >= 0 && a->watcher && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
           watcher_tails(a->watcher, st.st_dev, st.st_ino, 0);
}

/* Returns the number of rules in a table, or 0 if there is no table. */
static uint32_t rules_in(const route_table *t)
{
    return t ? t->count : 0;
}

/* Plans the sinks for a reload and does every step that can fail: binds the
 * control plane's documents to `next` and creates the new sinks. Returns
 * false, with the reason in err, to reject the reload. plan_free() frees what
 * was created. */
static bool plan_sinks(agent *a, config *next, sink_plan *p, char *err, size_t errcap)
{
    const config *cur = a->cfg;
    *p                = (sink_plan){ .same_places = true };

    for (uint32_t i = 0; i < cur->sink_count; i++)
        if (config_sink_index(next, cur->sinks[i].name) != (int)i)
            p->same_places = false;

    unsigned retire = cur->sink_count;
    for (uint32_t j = 0; j < next->sink_count; j++) {
        int i     = config_sink_index(cur, next->sinks[j].name);
        p->from[j] = -1;
        if (i >= 0 && config_sink_same(&cur->sinks[i], &next->sinks[j], &p->what[j])) {
            p->from[j] = i;
            p->what[j] = nullptr;
            p->kept[i] = true;
            retire--;
        }
    }
    if (a->retiring_count + retire > CONFIG_MAX_SINKS) {
        snprintf(err, errcap,
                 "%u sink(s) are still delivering what they held before an earlier reload, "
                 "and this one would retire %u more; reload again once they are done",
                 a->retiring_count, retire);
        return false;
    }

    for (uint32_t j = 0; j < next->sink_count; j++)
        if (p->from[j] < 0 && !sink_files_allowed(a, &next->sinks[j], err, errcap))
            return false;

    /* The control plane's documents refer to sinks by index. A document that
     * does not bind to `next` can stay active only if every sink keeps its
     * index. Otherwise its rules would route to the wrong sink. The overrides
     * come from operators, and one of them may drop a workload's logs, so a
     * reload that would break them is rejected. */
    if (a->overlay) {
        p->overlay = config_overlay_parse(next, config_overlay_text(a->overlay),
                                          config_overlay_text_len(a->overlay), p->overlay_err,
                                          sizeof(p->overlay_err));
        if (!p->overlay && !p->same_places) {
            snprintf(err, errcap, "the overrides in force would not apply under it: %.190s",
                     p->overlay_err);
            return false;
        }
    }
    if (a->logconfig) {
        p->logconfig = config_logconfig_parse(next, config_logconfig_document(a->logconfig),
                                              config_logconfig_document_len(a->logconfig),
                                              p->logconfig_err, sizeof(p->logconfig_err));
        if (!p->logconfig && !p->same_places) {
            snprintf(err, errcap,
                     "the LogConfig document in force would not apply under it: %.190s",
                     p->logconfig_err);
            return false;
        }
    }

    /* Reserve room for the documents' rules now. Applying the configuration
     * and the documents builds one table per step. No step may fail midway,
     * because the active documents refer to sinks by indexes that the reload
     * may change. For each document, the larger of its old and new rule
     * count covers every step. */
    uint32_t lc_was = rules_in(config_logconfig_routes(a->logconfig));
    uint32_t lc_now = rules_in(config_logconfig_routes(p->logconfig));
    uint32_t ov_was = rules_in(config_overlay_routes(a->overlay));
    uint32_t ov_now = rules_in(config_overlay_routes(p->overlay));
    uint32_t added  = (lc_was > lc_now ? lc_was : lc_now) + (ov_was > ov_now ? ov_was : ov_now);
    if (added && !pipeline_reserve(a->pipe, next->routes.count + added)) {
        snprintf(err, errcap, "no memory for the merged rule table (%u rules)",
                 next->routes.count + added);
        return false;
    }

    /* Create sinks last, so none is created for a reload rejected above. */
    for (uint32_t j = 0; j < next->sink_count; j++) {
        if (p->from[j] >= 0)
            continue;
        p->made[j] = build_sink(a, next, j, &p->lane[j]);
        if (!p->made[j]) {
            snprintf(err, errcap, "sink %s could not be made", next->sinks[j].name);
            return false;
        }
        if (writes_what_is_read(a, p->made[j])) {
            snprintf(err, errcap, "sink %s writes to %s, a file this agent reads",
                     next->sinks[j].name, next->sinks[j].path);
            return false;
        }
    }
    return true;
}

/* Takes a sink out of service. The sink still delivers the records it holds.
 * `successor` is the new sink with the same name, and it takes over the
 * queue. It is nullptr for a removed sink. */
static void retire_sink(agent *a, sink *s, sink_lane *lane, sink *successor, const char *what)
{
    a->retiring[a->retiring_count++] = (retiring_sink){
        .s          = s,
        .lane       = lane,
        .replaced   = successor != nullptr,
        .taken      = sink_taken(s),
        .stalled_ms = loop_stalled_ms(a->loop) };
    if (successor) {
        uint32_t passed = sink_pass_queue(s, successor);
        log_info("sink %s: %s changed; the new settings take its %u queued record(s) and all "
                 "that come after, and it delivers what it has in hand first",
                 s->name, what ? what : "a setting", passed);
    } else {
        log_info("sink %s: removed; it delivers what it holds, then closes", s->name);
    }
    sink_request_flush(s);
}

/* Applies the plan. Kept sinks move to their new indexes, new sinks take
 * their indexes, and the other sinks retire. */
static void commit_sinks(agent *a, const config *old, sink_plan *p)
{
    const config *next = a->cfg;
    sink         *sinks[CONFIG_MAX_SINKS] = { nullptr };
    sink_lane    *lanes[CONFIG_MAX_SINKS] = { nullptr };

    for (uint32_t j = 0; j < next->sink_count; j++) {
        if (p->from[j] >= 0) {
            uint32_t i = (uint32_t)p->from[j];
            sinks[j]   = a->sinks[i];
            lanes[j]   = a->lane_of[i];
            if (lanes[j]) {
                config_free(lanes[j]->cfg);
                lanes[j]->cfg   = config_hold(a->cfg);
                lanes[j]->which = j;
            }
            continue;
        }
        sinks[j]   = p->made[j];
        lanes[j]   = p->lane[j];
        p->made[j] = nullptr;
        p->lane[j] = nullptr;
        if (!p->what[j])
            log_info("sink %s: added", sinks[j]->name);
        warn_inflight(next, &next->sinks[j]);
        warn_label_names(&next->sinks[j]);
    }

    for (uint32_t i = 0; i < old->sink_count; i++) {
        if (p->kept[i])
            continue;
        sink       *succ = nullptr;
        const char *what = nullptr;
        for (uint32_t j = 0; j < next->sink_count && !succ; j++)
            if (strcmp(sinks[j]->name, a->sinks[i]->name) == 0) {
                succ = sinks[j];
                what = p->what[j];
            }
        retire_sink(a, a->sinks[i], a->lane_of[i], succ, what);
    }

    memcpy(a->sinks, sinks, sizeof(sinks));
    memcpy(a->lane_of, lanes, sizeof(lanes));
    a->sink_count = next->sink_count;
}

/* Destroys retiring sink `i`. Its `leaving` field decides what happens to the
 * records it holds. */
static void retired(agent *a, unsigned i)
{
    retiring_sink r = a->retiring[i];
    memmove(&a->retiring[i], &a->retiring[i + 1],
            (a->retiring_count - i - 1) * sizeof(a->retiring[0]));
    a->retiring_count--;
    /* Its series stay until they are swept. Zero values show that the queue
     * is gone. */
    if (!active_sink_named(a, r.s->name))
        sink_zero_gauges(r.s);
    free_sink(r.s, r.lane);
}

/* Runs the retiring sinks. Returns whether any of them has more work now.
 * Lowers `*due` to the time left until the nearest drain timeout, which may
 * come before the next wakeup. */
static bool tick_retiring(agent *a, uint64_t now, uint64_t *due)
{
    bool more = false;
    for (unsigned i = 0; i < a->retiring_count;) {
        retiring_sink *r = &a->retiring[i];
        /* No more records will arrive to fill a batch, so flush now. */
        sink_request_flush(r->s);
        if (sink_tick(r->s, now))
            more = true;
        if (sink_quiet(r->s)) {
            log_info("sink %s: delivered what it held; closed", r->s->name);
            retired(a, i);
            continue;
        }
        /* The timeout runs while the destination accepts nothing. Progress is
         * measured by the taken count, because retries and held-aside
         * documents are sent together with everything else. */
        uint64_t taken = sink_taken(r->s);
        bool     took  = taken != r->taken;
        r->taken       = taken;
        /* Time in which the agent did not run (stopped, frozen, no CPU) does
         * not count. Otherwise, after a long freeze the agent would close
         * every retiring sink without a single new attempt. */
        uint64_t stalled = loop_stalled_ms(a->loop);
        if (r->failing_ms && stalled > r->stalled_ms)
            r->failing_ms += stalled - r->stalled_ms;
        r->stalled_ms = stalled;
        if (took || (!sink_retrying(r->s) && !sink_holds_aside(r->s))) {
            r->failing_ms = 0;
        } else {
            if (!r->failing_ms)
                r->failing_ms = now ? now : 1;
            uint64_t at = r->failing_ms + a->cfg->shutdown.drain_timeout_ms;
            if (now >= at) {
                log_warn("sink %s: its destination has taken nothing for %llu ms since it was "
                         "%s; letting go of what it holds",
                         r->s->name, (unsigned long long)(now - r->failing_ms),
                         r->replaced ? "replaced" : "removed");
                r->s->leaving.to     = active_sink_named(a, r->s->name);
                r->s->leaving.settle = true;
                retired(a, i);
                continue;
            }
            if (at - now < *due)
                *due = at - now;
        }
        i++;
    }
    return more;
}

/* Series of removed sinks are deleted after a few sweeps, so that a scrape
 * still sees their last counts. The names of all existing sinks are kept,
 * retiring or not. */
static constexpr unsigned SINK_SERIES_GRACE_SWEEPS = 5;

static void sinks_sweep_series(agent *a)
{
    for (unsigned i = 0; i < a->sink_count; i++)
        metrics_keep((const char *const[]){ a->sinks[i]->name }, 1);
    for (unsigned i = 0; i < a->retiring_count; i++)
        metrics_keep((const char *const[]){ a->retiring[i].s->name }, 1);
    static const char *const keys[] = { "sink" };
    size_t gone = metrics_sweep(keys, 1, SINK_SERIES_GRACE_SWEEPS);
    if (gone)
        log_debug("metrics: %zu series of sinks that are gone retired", gone);
    /* Also sweep peers that no sink or control plane connects to any more. */
    gone = conn_sweep_series(SINK_SERIES_GRACE_SWEEPS);
    if (gone)
        log_debug("metrics: %zu series of peers nothing connects to retired", gone);
}

/* ---------------------------------------------------------------- overlay --
 *
 * Routing rules pushed by the control plane. This section handles a document
 * that this agent cannot parse, and the rules that run after a restart,
 * before the control plane sends them again. */

/* Sets the path of the overrides file. The file is next to the checkpoint,
 * on the volume that keeps state across restarts. The path is derived from
 * the checkpoint path, not configured, so the two files cannot end up on
 * different volumes. */
static void overlay_path_from(agent *a)
{
    a->overlay_path[0] = '\0';
    if (!a->cfg->checkpoint.path || !*a->cfg->checkpoint.path)
        return;
    int n = snprintf(a->overlay_path, sizeof(a->overlay_path), "%s.overrides",
                     a->cfg->checkpoint.path);
    if (n < 0 || (size_t)n >= sizeof(a->overlay_path))
        a->overlay_path[0] = '\0';
}

/* First line of a saved document that has a resourceVersion. It records the
 * version, so that a lagging replica's document is still seen as older after
 * a restart. The line is a YAML comment. */
static const char DOCUMENT_VERSION_LINE[] = "# resourceVersion ";
static constexpr size_t DOCUMENT_VERSION_MAX = sizeof(DOCUMENT_VERSION_LINE) + 24;

static bool write_all(int fd, const char *p, size_t len)
{
    for (size_t off = 0; off < len;) {
        ssize_t w = write(fd, p + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR)
                continue;
            return false;
        }
        off += (size_t)w;
    }
    return true;
}

/* Saves a document the same way as the checkpoint (temporary file, fsync,
 * rename), so that a crash never leaves a truncated file that fails to parse
 * at the next start. If `rv` is not 0, the first line records that version. */
static bool document_remember(agent *a, const char *path, const char *what, const char *text,
                              size_t len, uint64_t rv)
{
    if (!path[0])
        return true;

    char tmp[520 + 8];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);

    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        int e = errno; /* the logging below may change errno */
        log_warn("%s: cannot write %s: %s", what, tmp, strerror(e));
        checkpoint_count_failure(a->cp, e);
        return false;
    }
    char version[DOCUMENT_VERSION_MAX];
    int  vlen = rv ? snprintf(version, sizeof(version), "%s%llu\n", DOCUMENT_VERSION_LINE,
                              (unsigned long long)rv)
                   : 0;
    bool ok   = vlen >= 0 && write_all(fd, version, (size_t)vlen) && write_all(fd, text, len);
    if (ok)
        ok = fsync(fd) == 0;
    if (close(fd) != 0)
        ok = false;
    if (!ok || rename(tmp, path) != 0) {
        int e = errno;
        log_warn("%s: cannot save to %s: %s", what, path, strerror(e));
        (void)unlink(tmp);
        checkpoint_count_failure(a->cp, e);
        return false;
    }
    /* The rename is durable only after its directory is synced. */
    (void)checkpoint_fsync_parent(path);
    log_debug("%s: %zu byte(s) saved to %s", what, len, path);
    return true;
}

/* Records whether a document was saved. A failed save (full disk, I/O error)
 * is retried at the checkpoint interval. Waiting for the next document is not
 * enough, because on a quiet cluster none may arrive. A restart would then
 * load an older document, or none. */
static void document_unsaved(agent *a, bool *flag, bool saved)
{
    *flag = !saved;
    if (!saved)
        a->docs_retry_ms = now_mono_ms() + a->cfg->checkpoint.interval_ms;
}

/* Removes the version line from a saved document and returns the version.
 * Returns 0 if there is no version line. */
static uint64_t document_version(buf *text)
{
    size_t n = sizeof(DOCUMENT_VERSION_LINE) - 1;
    if (text->len <= n || memcmp(text->p, DOCUMENT_VERSION_LINE, n) != 0)
        return 0;
    uint64_t rv = 0;
    size_t   at = n;
    while (at < text->len && text->p[at] >= '0' && text->p[at] <= '9' && at - n < 20)
        rv = rv * 10 + (uint64_t)(text->p[at++] - '0');
    if (at == n || at >= text->len || text->p[at] != '\n')
        return 0;
    buf_consume(text, at + 1);
    return rv;
}

/* Reads a saved document, up to its parser's limit. If `rv` is not nullptr,
 * removes the version line and stores the version in *rv. Returns false if
 * the file cannot be read. A missing file counts as empty. */
static bool document_recall(agent *a, const char *path, const char *what, size_t max_bytes,
                            buf *out, uint64_t *rv)
{
    if (rv) {
        *rv = 0;
        max_bytes += DOCUMENT_VERSION_MAX;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        int e = errno; /* the logging below may change errno */
        if (e != ENOENT) {
            log_warn("%s: cannot read %s: %s", what, path, strerror(e));
            checkpoint_count_failure(a->cp, e);
        }
        return e == ENOENT;
    }

    /* Errors are logged here, because callers only learn that the read
     * failed. A file that is too large counts as a volume failure, because
     * this agent never writes one that large. Running out of memory does not
     * count. */
    char chunk[4096];
    int  failed = 0; /* an errno, or -1 for too large, -2 for no memory */
    for (;;) {
        ssize_t r = read(fd, chunk, sizeof(chunk));
        if (r < 0) {
            if (errno == EINTR)
                continue;
            failed = errno;
            break;
        }
        if (r == 0)
            break;
        if (out->len + (size_t)r > max_bytes) {
            failed = -1;
            break;
        }
        if (buf_append(out, chunk, (size_t)r) != 0) {
            failed = -2;
            break;
        }
    }
    close(fd);
    if (failed == -1)
        log_warn("%s: %s is larger than the %zu bytes it may be", what, path, max_bytes);
    else if (failed == -2)
        log_warn("%s: no memory to read %s back", what, path);
    else if (failed)
        log_warn("%s: cannot read %s: %s", what, path, strerror(failed));
    if (failed && failed != -2)
        checkpoint_count_failure(a->cp, failed > 0 ? failed : EFBIG);
    if (!failed && rv)
        *rv = document_version(out);
    return !failed;
}

/* Applies an overrides document and returns whether it is active now. If this
 * build cannot parse the document, it is rejected with an error and nothing
 * changes. Dropping the overrides instead would send logs that an operator
 * chose not to send. */
static bool overlay_put_in_force(agent *a, const char *text, size_t len, bool remember,
                                 uint64_t rv)
{
    /* The whole document arrives on every subscription. An unchanged document
     * is not parsed or logged again. A newer version is still saved, so that
     * a lagging replica's document counts as older than it. */
    if (a->overlay && config_overlay_text_len(a->overlay) == len &&
        memcmp(config_overlay_text(a->overlay), text, len) == 0) {
        if (remember && (rv != a->overlay_rv || a->overlay_unsaved)) {
            document_unsaved(a, &a->overlay_unsaved,
                             document_remember(a, a->overlay_path, "overrides", text, len, rv));
            a->overlay_rv = rv;
        }
        return true;
    }

    char            err[CONFIG_ERROR_MAX] = { 0 };
    config_overlay *next = config_overlay_parse(a->cfg, text, len, err, sizeof(err));
    if (!next) {
        log_error("overrides refused: %s (still running %u rule(s))", err,
                  config_overlay_rule_count(a->overlay));
        metric_inc(a->m.overlay_errors);
        return false;
    }

    /* Point the pipeline at the new table before freeing the old one. If the
     * new overrides are rejected, the active ones stay in the pipeline and
     * here, so the gauges show the rules that actually run. */
    if (!pipeline_set_overlay(a->pipe, config_overlay_routes(next))) {
        log_error("overrides refused: no memory to put them in force (still running %u "
                  "rule(s))",
                  config_overlay_rule_count(a->overlay));
        metric_inc(a->m.overlay_errors);
        config_overlay_free(next);
        return false;
    }
    config_overlay_free(a->overlay);
    a->overlay = next;

    uint32_t rules = config_overlay_rule_count(next);
    metric_set(a->m.overlay_rules, rules);
    documents_identified(a);
    if (rules)
        log_info("overrides: %u rule(s) now applied ahead of the configured routes", rules);
    else
        log_info("overrides: none; routing is the configured table alone");

    /* An override can change whether a file should be read, so scan again. */
    if (a->watcher)
        watcher_scan(a->watcher);

    if (remember)
        document_unsaved(a, &a->overlay_unsaved,
                         document_remember(a, a->overlay_path, "overrides", text, len, rv));
    a->overlay_rv = rv;
    return true;
}

static bool overlay_apply(agent *a, const char *text, size_t len, bool remember, uint64_t rv)
{
    return document_given(a, DOC_OVERRIDES, overlay_put_in_force(a, text, len, remember, rv));
}

/* Applies the overrides saved by the last run, before the first subscription.
 * A node that reboots while the control plane is down then keeps its rules
 * (for example, a muted noisy workload) instead of using only the ConfigMap's.
 * The first frame from the control plane replaces them, unless it is older
 * (docguard.h). Returns the active version for the guard, or 0 if nothing was
 * applied or the document had no version. */
static uint64_t overlay_recall(agent *a)
{
    if (!a->overlay_path[0])
        return 0;

    buf      text = BUF_INIT;
    uint64_t rv   = 0;
    if (!document_recall(a, a->overlay_path, "overrides", CONFIG_OVERLAY_MAX_BYTES, &text, &rv)) {
        log_warn("overrides: %s could not be read; starting on the configured routes alone",
                 a->overlay_path);
        buf_free(&text);
        return 0;
    }
    /* An empty file is a valid document. It overrides nothing, so there is
     * nothing to apply. */
    if (text.len) {
        log_info("overrides: recalling %zu byte(s) from %s", text.len, a->overlay_path);
        if (!overlay_apply(a, text.p, text.len, false, rv))
            rv = 0;
    }
    buf_free(&text);
    return rv;
}

/* cpclient's callback. The document points into the frame being parsed, so
 * overlay_apply copies anything it keeps. */
static bool on_override_pushed(void *ud, const char *text, size_t len, uint64_t rv)
{
    return overlay_apply(ud, text, len, true, rv);
}

/* The LogConfig document works like the overlay and uses the same save and
 * recall functions. */
static void logconfig_path_from(agent *a)
{
    a->logconfig_path[0] = '\0';
    if (!a->cfg->checkpoint.path || !*a->cfg->checkpoint.path)
        return;
    int n = snprintf(a->logconfig_path, sizeof(a->logconfig_path), "%s.logconfig",
                     a->cfg->checkpoint.path);
    if (n < 0 || (size_t)n >= sizeof(a->logconfig_path))
        a->logconfig_path[0] = '\0';
}

/* Sets the gauges for the active LogConfig document (nullptr for none). Logs
 * its rule count and the rules it leaves out. Both change with the LogConfig
 * resources and with reloads. */
static void logconfig_said(agent *a, const config_logconfig *doc)
{
    if (!doc) {
        for (size_t i = 0; i < _Countof(a->m.logconfig_rules); i++)
            metric_set(a->m.logconfig_rules[i], 0);
        metric_set(a->m.logconfig_left_out, 0);
        return;
    }
    uint32_t n = 0;
    metric_set(a->m.logconfig_rules[0], config_logconfig_routes(doc)->count);
    config_logconfig_collect(doc, &n);
    metric_set(a->m.logconfig_rules[1], n);
    config_logconfig_multiline(doc, &n);
    metric_set(a->m.logconfig_rules[2], n);
    config_logconfig_text(doc, &n);
    metric_set(a->m.logconfig_rules[3], n);
    metric_set(a->m.logconfig_rules[4], config_logconfig_edit(doc)->count);

    const char *lo_origin[4], *lo_sink[4];
    uint32_t    left_out = config_logconfig_left_out(doc, lo_origin, lo_sink, 4);
    metric_set(a->m.logconfig_left_out, left_out);
    for (uint32_t i = 0; i < left_out && i < 4; i++) {
        if (lo_origin[i] && lo_sink[i])
            log_warn("app config: LogConfig %s names sink \"%s\", which this agent does not "
                     "have; its rules are left out",
                     lo_origin[i], lo_sink[i]);
        else if (lo_origin[i])
            log_warn("app config: LogConfig %s has edit rules that would give a record more "
                     "fields than parse.json.max_fields leaves room for, or set a value longer "
                     "than parse.json.max_field_bytes; its rules are left out",
                     lo_origin[i]);
        else if (lo_sink[i])
            log_warn("app config: a route names sink \"%s\", which this agent does not have, "
                     "and is left out",
                     lo_sink[i]);
        else
            log_warn("app config: an edit rule would give a record more fields than "
                     "parse.json.max_fields leaves room for, or set a value longer than "
                     "parse.json.max_field_bytes, and is left out");
    }
    if (left_out > 4)
        log_warn("app config: %u more LogConfig(s) left out for naming a sink this agent "
                 "does not have, or for edit rules a record has no room for",
                 left_out - 4);

    uint32_t total = config_logconfig_rule_count(doc);
    if (total)
        log_info("app config: %u rule(s) from the LogConfig resources now held", total);
    else
        log_info("app config: none; the LogConfig document is empty");
}

/* Applies the documents that plan_sinks() bound to the reloaded
 * configuration. A document that did not bind stays active, because in that
 * case every sink kept its index (plan_sinks() checks this). */
static void install_documents_bound(agent *a, sink_plan *p);

static void install_documents(agent *a, sink_plan *p)
{
    install_documents_bound(a, p);
    documents_identified(a);
}

static void install_documents_bound(agent *a, sink_plan *p)
{
    /* plan_sinks() reserved room. If applying a document still fails, the
     * active document stays if every sink kept its index. Otherwise it is
     * removed. */
    if (p->overlay) {
        if (pipeline_set_overlay(a->pipe, config_overlay_routes(p->overlay))) {
            config_overlay_free(a->overlay);
            a->overlay = p->overlay;
            p->overlay = nullptr;
            metric_set(a->m.overlay_rules, config_overlay_rule_count(a->overlay));
        } else {
            log_error("the overrides could not be put in force under the reloaded "
                      "configuration");
            metric_inc(a->m.overlay_errors);
            if (!p->same_places) {
                (void)pipeline_set_overlay(a->pipe, nullptr);
                config_overlay_free(a->overlay);
                a->overlay = nullptr;
                metric_set(a->m.overlay_rules, 0);
                metric_set(a->m.document_refused[DOC_OVERRIDES], 1);
            }
        }
    } else if (a->overlay) {
        log_error("overrides no longer apply under the reloaded configuration: %s; the ones in "
                  "force stay",
                  p->overlay_err);
        metric_inc(a->m.overlay_errors);
    }

    if (p->logconfig) {
        if (pipeline_set_logconfig(a->pipe, p->logconfig)) {
            config_logconfig_free(a->logconfig);
            a->logconfig = p->logconfig;
            p->logconfig = nullptr;
            logconfig_said(a, a->logconfig);
            return;
        }
        log_error("the LogConfig document could not be put in force under the reloaded "
                  "configuration");
        metric_inc(a->m.logconfig_errors);
        if (!p->same_places) {
            /* The document refers to sinks by old indexes. It is removed
             * until the control plane sends it again on the new subscription
             * that the sink change starts. */
            (void)pipeline_set_logconfig(a->pipe, nullptr);
            config_logconfig_free(a->logconfig);
            a->logconfig = nullptr;
            logconfig_said(a, nullptr);
            metric_set(a->m.document_refused[DOC_LOGCONFIG], 1);
        }
    } else if (a->logconfig) {
        log_error("the LogConfig document no longer applies under the reloaded configuration: "
                  "%s; the one in force stays",
                  p->logconfig_err);
        metric_inc(a->m.logconfig_errors);
    }
}

static bool logconfig_put_in_force(agent *a, const char *text, size_t len, bool remember,
                                   uint64_t rv)
{
    if (a->logconfig && config_logconfig_document_len(a->logconfig) == len &&
        memcmp(config_logconfig_document(a->logconfig), text, len) == 0) {
        if (remember && (rv != a->logconfig_rv || a->logconfig_unsaved)) {
            document_unsaved(a, &a->logconfig_unsaved,
                             document_remember(a, a->logconfig_path, "app config", text, len, rv));
            a->logconfig_rv = rv;
        }
        return true;
    }

    char              err[CONFIG_ERROR_MAX] = { 0 };
    config_logconfig *next = config_logconfig_parse(a->cfg, text, len, err, sizeof(err));
    if (!next) {
        log_error("app config refused: %s (still running %u rule(s))", err,
                  config_logconfig_rule_count(a->logconfig));
        metric_inc(a->m.logconfig_errors);
        return false;
    }

    /* Install the new table first, then free the old document, as for the
     * overlay. If the new document cannot be applied, the previous one
     * stays. */
    if (!pipeline_set_logconfig(a->pipe, next)) {
        log_error("app config: the LogConfig document could not be put in force; keeping "
                  "the previous one");
        metric_inc(a->m.logconfig_errors);
        config_logconfig_free(next);
        return false;
    }
    config_logconfig_free(a->logconfig);
    a->logconfig = next;
    logconfig_said(a, next);
    documents_identified(a);

    /* A changed document can change whether a live file should be read. */
    if (a->watcher)
        watcher_scan(a->watcher);

    if (remember)
        document_unsaved(a, &a->logconfig_unsaved,
                         document_remember(a, a->logconfig_path, "app config", text, len, rv));
    a->logconfig_rv = rv;
    return true;
}

static bool logconfig_apply(agent *a, const char *text, size_t len, bool remember, uint64_t rv)
{
    return document_given(a, DOC_LOGCONFIG, logconfig_put_in_force(a, text, len, remember, rv));
}

/* Same as overlay_recall, for the LogConfig document. */
static uint64_t logconfig_recall(agent *a)
{
    if (!a->logconfig_path[0])
        return 0;

    buf      text = BUF_INIT;
    uint64_t rv   = 0;
    if (!document_recall(a, a->logconfig_path, "app config", CONFIG_LOGCONFIG_MAX_BYTES, &text,
                         &rv)) {
        log_warn("app config: %s could not be read; starting without the LogConfig document",
                 a->logconfig_path);
        buf_free(&text);
        return 0;
    }
    if (text.len) {
        log_info("app config: recalling %zu byte(s) from %s", text.len, a->logconfig_path);
        if (!logconfig_apply(a, text.p, text.len, false, rv))
            rv = 0;
    }
    buf_free(&text);
    return rv;
}

static bool on_logconfig_pushed(void *ud, const char *text, size_t len, uint64_t rv)
{
    return logconfig_apply(ud, text, len, true, rv);
}

/* Returns the cache that the pod-metadata client fills (k8s or cpclient), or
 * nullptr if there is no client. */
static podcache *podsrc_cache(const agent *a)
{
    if (a->k8s)
        return k8s_podcache(a->k8s);
    if (a->cpc)
        return cpclient_podcache(a->cpc);
    return nullptr;
}

/* Returns whether a deleted pod's files are still being read. That is the
 * case if one of its files is open, or if its log directory exists (files
 * deferred, not yet scanned, or not yet opened). */
static bool pod_files_read(void *ud, const char *namespace_, const char *name, const char *uid)
{
    const agent *a = ud;
    if (a->watcher && watcher_reads_pod(a->watcher, uid))
        return true;
    if (!namespace_ || !name)
        return false;
    char        dir[PATH_MAX];
    struct stat st;
    int n = snprintf(dir, sizeof(dir), "%s/%s_%s_%s", a->cfg->input.pods_dir, namespace_, name,
                     uid);
    return n > 0 && (size_t)n < sizeof(dir) && stat(dir, &st) == 0;
}

static void pods_path_from(agent *a)
{
    a->pods_path[0] = '\0';
    if (!a->cfg->checkpoint.path || !*a->cfg->checkpoint.path)
        return;
    int n = snprintf(a->pods_path, sizeof(a->pods_path), "%s.pods", a->cfg->checkpoint.path);
    if (n < 0 || (size_t)n >= sizeof(a->pods_path))
        a->pods_path[0] = '\0';
}

/* Saves the pod cache after a change, at most once per PODS_SAVE_MIN_MS. A
 * crash loses at most one second of new pods. That matters only if one of
 * those pods is deleted. */
static void pods_remember(agent *a, uint64_t now)
{
    podcache *pc = podsrc_cache(a);
    if (!pc || !a->pods_path[0])
        return;
    uint32_t gen = a->meta.generation ? a->meta.generation(a->meta.ud) : 0;
    if (gen == a->pods_gen_saved || now - a->pods_saved_ms < PODS_SAVE_MIN_MS ||
        now < a->pods_retry_ms)
        return;
    a->pods_saved_ms = now;
    buf  text        = BUF_INIT;
    bool saved       = false;
    if (podcache_save(pc, &text) == 0)
        saved = document_remember(a, a->pods_path, "pod metadata", text.p ? text.p : "",
                                  text.len, 0);
    else
        log_warn("pod metadata: out of memory writing it down; a pod deleted across a "
                 "restart may be unknown for the rest of its files");
    buf_free(&text);
    /* Mark the cache as saved only if the save worked. Otherwise retry at the
     * checkpoint interval, because on a quiet node the next pod change may
     * never come. */
    if (saved)
        a->pods_gen_saved = gen;
    else
        a->pods_retry_ms = now + a->cfg->checkpoint.interval_ms;
}

/* Retries saving the active documents whose save failed. */
static void documents_retry(agent *a, uint64_t now)
{
    if ((!a->overlay_unsaved && !a->logconfig_unsaved) || now < a->docs_retry_ms)
        return;
    a->docs_retry_ms = now + a->cfg->checkpoint.interval_ms;
    if (a->overlay_unsaved)
        a->overlay_unsaved =
            a->overlay && !document_remember(a, a->overlay_path, "overrides",
                                             config_overlay_text(a->overlay),
                                             config_overlay_text_len(a->overlay), a->overlay_rv);
    if (a->logconfig_unsaved)
        a->logconfig_unsaved =
            a->logconfig &&
            !document_remember(a, a->logconfig_path, "app config",
                               config_logconfig_document(a->logconfig),
                               config_logconfig_document_len(a->logconfig), a->logconfig_rv);
}

/* Loads the pods saved by the last run, as deleted pods, before the first
 * list. Pods that the list returns become live pods again. The others stay
 * while their files are still read. */
static void pods_recall(agent *a)
{
    podcache *pc = podsrc_cache(a);
    if (!pc || !a->pods_path[0])
        return;
    buf text = BUF_INIT;
    if (!document_recall(a, a->pods_path, "pod metadata", PODS_RECALL_BYTES, &text, nullptr))
        log_warn("pod metadata: %s could not be read; a pod deleted while the agent was not "
                 "running is unknown for the rest of its files",
                 a->pods_path);
    else if (text.len)
        log_info("pod metadata: %u pod(s) recalled from %s",
                 podcache_recall(pc, text.p, text.len), a->pods_path);
    buf_free(&text);
}

/* ------------------------------------------------------------ namespaces -- */

static void nsw_mark_unseen(void *ud)
{
    podcache_namespace_mark_unseen(ud);
}

static bool nsw_put(void *ud, const json_value *obj)
{
    return podcache_namespace_put(ud, obj);
}

static void nsw_remove(void *ud, const char *uid)
{
    podcache_namespace_remove(ud, uid);
}

static void nsw_sweep(void *ud, uint64_t below)
{
    podcache_namespace_sweep(ud, below);
}

static bool nsw_synced(void *ud)
{
    return podcache_namespace_synced(ud);
}

static void nsw_set_synced(void *ud)
{
    podcache_namespace_set_synced(ud);
}

/* Creates a watch that stores the cluster's namespaces in the pod cache. It
 * runs in the process that talks to the apiserver
 * (enrich.kubernetes.namespaces). */
static k8s *namespaces_watch_new(agent *a)
{
    const k8s_object_sink into = {
        .mark_unseen = nsw_mark_unseen,
        .put         = nsw_put,
        .remove      = nsw_remove,
        .sweep       = nsw_sweep,
        .synced      = nsw_synced,
        .set_synced  = nsw_set_synced,
        .ud          = k8s_podcache(a->k8s),
    };
    k8s_config ncfg = {
        .all_nodes  = true,
        .endpoint   = a->cfg->enrich.endpoint,
        .ca_file    = a->cfg->enrich.ca_file,
        .token_file = a->cfg->enrich.token_file,
        .insecure   = a->cfg->enrich.insecure,
        .plaintext  = a->cfg->enrich.plaintext,
        .resync_ms  = a->cfg->enrich.resync_ms,
        .path       = "/api/v1/namespaces",
        .what       = "namespaces",
        .sink       = &into,
        .m_lists    = metrics_series(
            metrics_define("logagent_k8s_namespace_lists_total", METRIC_COUNTER,
                           "Namespace LIST requests that succeeded.", nullptr), nullptr),
        .m_watches = metrics_series(
            metrics_define("logagent_k8s_namespace_watches_total", METRIC_COUNTER,
                           "Namespace WATCH requests started.", nullptr), nullptr),
        .m_events = metrics_series(
            metrics_define("logagent_k8s_namespace_events_total", METRIC_COUNTER,
                           "Namespace watch events received.", nullptr), nullptr),
        .errors = metrics_define("logagent_k8s_namespace_errors_total", METRIC_COUNTER,
                                 "Failed apiserver requests for namespaces, by cause. No response, "
                                 "by how far the attempt got: resolve, connect, tls, timeout, "
                                 "connection. A response: unauthorized (401, the token), forbidden "
                                 "(403, the service account's role), not_found (404, a resource "
                                 "the apiserver does not serve), conflict (409), throttled (429), "
                                 "server (5xx), rejected (any other status). Neither: token (the "
                                 "token file could not be read), answer (a response that could not "
                                 "be used), local (a request that could not be built or started).",
                                 "cause"),
        .m_stale = metrics_series(
            metrics_define("logagent_k8s_namespace_stale_seconds", METRIC_GAUGE,
                           "Seconds since the apiserver last confirmed the namespaces.",
                           nullptr), nullptr),
    };
    return k8s_new(a->loop, &ncfg);
}

static uint64_t podsrc_tick(agent *a, uint64_t now)
{
    uint64_t next = 60000;
    if (a->keep_untold) {
        (void)tell_keep_first(a, a->cfg->enrich.keep_first);
        if (a->keep_untold)
            next = 1000;
    }
    uint64_t w;
    if (a->k8s) {
        if ((w = k8s_tick(a->k8s, now)) < next)
            next = w;
        if (a->ns_watch && (w = k8s_tick(a->ns_watch, now)) < next)
            next = w;
    } else if (a->cpc) {
        if ((w = cpclient_tick(a->cpc, now)) < next)
            next = w;
    }
    return next;
}

static bool podsrc_ready(const agent *a)
{
    if (a->k8s)
        return k8s_ready(a->k8s) && (!a->ns_watch || k8s_ready(a->ns_watch));
    if (a->cpc)
        return cpclient_ready(a->cpc);
    return false;
}

/* Reads the first line of a mounted secret. It cuts the line the same way
 * token_file_read() does at run time, so the value checked at startup is the
 * value used later. */
static bool read_secret(const char *path, char *out, size_t cap)
{
    FILE *f = fopen(path, "re");
    if (!f) {
        log_error("cannot read %s: %s", path, strerror(errno));
        return false;
    }
    size_t n    = fread(out, 1, cap - 1, f);
    bool   more = n == cap - 1 && fgetc(f) != EOF;
    fclose(f);
    out[n] = '\0';
    if (more) {
        /* A truncated secret would fail as if the correct secret were wrong. */
        log_error("%s is longer than the %zu bytes a secret may be", path, cap - 1);
        return false;
    }
    char *br = strpbrk(out, "\r\n");
    if (br)
        *br = '\0';
    if (!*out) {
        log_error("%s is empty", path);
        return false;
    }
    return true;
}

static void on_agents_config(void *ud);

/* The control plane's work function. It runs the watches and stores, as
 * agent_work() runs the pod source. */
static bool cp_work(void *ud)
{
    agent   *a   = ud;
    uint64_t now = loop_now_ms(a->loop);
    uint64_t w;
    /* Delay the pod and namespace lists until the agents' ConfigMap is read
     * or known to be unreadable. A pod keeps the names that the agents read
     * before any others. A list made earlier would keep this file's names
     * instead, and would be sent to the agents that way. */
    bool     held = a->agent_cfg && !cpstore_answered(a->agent_cfg);
    uint64_t next = held ? 100 : k8s_tick(a->k8s, now);
    if (!held && a->ns_watch && (w = k8s_tick(a->ns_watch, now)) < next)
        next = w;
    if (a->store && (w = cpstore_tick(a->store, now)) < next)
        next = w;
    if (a->agent_cfg && (w = cpstore_tick(a->agent_cfg, now)) < next)
        next = w;
    if (a->keep_untold) {
        on_agents_config(a);
        if (a->keep_untold && next > 1000)
            next = 1000;
    }
    if (a->lc_watch) {
        if ((w = k8s_tick(a->lc_watch, now)) < next)
            next = w;
        metric_set(a->m_lc_available, k8s_absent(a->lc_watch) ? 0 : 1);
    }
    if (a->lc && (w = lcstore_tick(a->lc, now)) < next)
        next = w;

    if (next == 0)
        return true;
    loop_timer_set(a->loop, a->tick_bound, next);
    return false;
}

static bool is_ready(void *ud);

static bool is_live(void *ud);
static void sample_gauges(void *ud);

/* Starts the resolver thread at the point where the sandbox allows it, so
 * that the thread runs under the sandbox's rules. */
static void start_resolver(void *ud)
{
    agent *a = ud;
    (void)conn_resolver_start(a->loop);
}

/* Enters the sandbox. Call it after every listener is bound and every file
 * needed only at startup is read. After this, the process can access only
 * what the policy allows. An agent calls it before it waits for the first
 * pod list, a control plane before its loop runs. */
static bool enter_sandbox(agent *a)
{
    /* libc reads the time zone file on first use, and the policy does not
     * allow it. So read it now. */
    time_t    now = time(nullptr);
    struct tm tm;
    (void)localtime_r(&now, &tm);

    /* Kept, because new sinks from a reload must fit within it. */
    sandbox_policy_from_config(&a->sandbox, a->cfg, a->config_path, a->control_plane);
    sandbox_result r;
    char           err[512] = { 0 };
    sandbox_on_confined(start_resolver, a);
    if (!sandbox_apply(&a->sandbox, &r, err, sizeof(err))) {
        log_error("sandbox: %s", err);
        return false;
    }
    a->landlock = r.landlock_abi > 0;
    char what[48];
    sandbox_describe(&r, what, sizeof(what));
    log_info("sandbox: %s", what);

    /* Also export the state as a metric. Each layer is active, off, or
     * unavailable on the node. */
    metric_family *info = metrics_definev(
        "logagent_sandbox_info", METRIC_GAUGE,
        "The state of each layer of the process sandbox, always 1. `in_force`: active. `off`: "
        "turned off under security in the configuration. `unavailable`: requested, but this kernel "
        "or container runtime does not provide it, so the process runs without it. `abi` is the "
        "Landlock ABI in use, which decides what Landlock restricts.",
        (const char *[]){ "layer", "state", "abi" }, 3);
    char abi[12];
    snprintf(abi, sizeof(abi), "%d", r.landlock_abi);
    const char *landlock[3] = { "landlock",
                                !a->sandbox.landlock ? "off"
                                : r.landlock_abi > 0 ? "in_force"
                                                     : "unavailable",
                                r.landlock_abi > 0 ? abi : nullptr };
    const char *seccomp[3]  = { "seccomp",
                                !a->sandbox.seccomp ? "off"
                                : r.seccomp         ? "in_force"
                                                    : "unavailable",
                                nullptr };
    metric_set(metrics_seriesv(info, landlock, 3), 1);
    metric_set(metrics_seriesv(info, seccomp, 3), 1);
    return true;
}

/* Checks rules that depend on the role the binary started in, which
 * config_load cannot check. Both -t and startup use it, so -t never accepts a
 * configuration that startup rejects. */
static bool control_plane_config_ok(const config *c, char *err, size_t cap)
{
    if (!c->enrich.kubernetes) {
        snprintf(err, cap,
                 "--control-plane has nothing to do with enrich.kubernetes.enabled false");
        return false;
    }
    if (c->enrich.source == POD_SOURCE_CONTROL_PLANE) {
        snprintf(err, cap,
                 "--control-plane with enrich.kubernetes.source: control_plane -- a control "
                 "plane watches the apiserver; it does not subscribe to another one");
        return false;
    }
    return true;
}

/* Sets the names that pods keep first to the agents' names: every label and
 * annotation that the agents' configuration reads by name. This is needed
 * because an agent gets pod data only from this control plane. The names
 * come from the agents' ConfigMap, or else from this process's own
 * configuration file. Called on every change to the ConfigMap. */
static void on_agents_config(void *ud)
{
    agent      *a    = ud;
    size_t      len  = 0;
    const char *text = cpstore_text(a->agent_cfg, &len);
    a->keep_untold   = false;
    /* If the ConfigMap is deleted or empty, the agents keep the configuration
     * they read, and so does this process. */
    if (!len)
        return;

    char    err[CONFIG_ERROR_MAX] = { 0 };
    config *ac                    = config_parse(text, len, err, sizeof(err));
    if (!ac) {
        log_warn("control plane: the agents' configuration does not load (%s); the pods keep "
                 "the labels and annotations they keep now before their others",
                 err);
        return;
    }
    /* Agents get namespace labels only from the control plane. If it does
     * not watch namespaces, files that depend on rules about namespace
     * labels stay unread for ever, and neither log shows why. */
    if (ac->enrich.namespaces && ac->enrich.source == POD_SOURCE_CONTROL_PLANE &&
        !a->cfg->enrich.namespaces)
        log_warn("control plane: the agents' configuration asks about the labels of "
                 "namespaces (enrich.kubernetes.namespaces: true) and this control plane "
                 "watches no namespaces: the agents are told none, and the files their rules "
                 "about a namespace's label decide about wait unread. Set "
                 "enrich.kubernetes.namespaces: true in the control plane's configuration as "
                 "well");
    const char *keys = ac->enrich.keep_first;
    if (tell_keep_first(a, keys)) {
        if (keys && *keys) {
            /* The keys are one per line. Log them on one line. */
            char said[1024];
            str_copy(said, sizeof(said), keys);
            for (char *p = said; *p; p++)
                if (*p == '\n')
                    *p = ' ';
            log_info("control plane: the agents read these labels and annotations of a pod by "
                     "name: %s; a pod with more than are kept keeps them before its others",
                     said);
        } else {
            log_info("control plane: the agents read no label or annotation of a pod by name; "
                     "a pod with more than are kept keeps none before its others");
        }
    }
    config_free(ac);
}

/* Runs the control plane: one cluster-wide apiserver watch, and a listener
 * that sends each agent the data for its own node. The control plane never
 * reads a log. */
static int run_control_plane(agent *a)
{
    want_descriptors(a->cfg, true);

    char cperr[CONFIG_ERROR_MAX] = { 0 };
    if (!control_plane_config_ok(a->cfg, cperr, sizeof(cperr))) {
        log_error("%s", cperr);
        return 1;
    }

    k8s_config kcfg = {
        .all_nodes          = true,
        .endpoint           = a->cfg->enrich.endpoint,
        .ca_file            = a->cfg->enrich.ca_file,
        .token_file         = a->cfg->enrich.token_file,
        .insecure           = a->cfg->enrich.insecure,
        .plaintext          = a->cfg->enrich.plaintext,
        .resync_ms          = a->cfg->enrich.resync_ms,
        .max_labels_per_pod = a->cfg->enrich.max_labels_per_pod,
        .keep_first    = a->cfg->enrich.keep_first,
        .max_pods           = config_max_pods(a->cfg, true),
        .namespaces         = a->cfg->enrich.namespaces,
    };
    if (!(a->k8s = k8s_new(a->loop, &kcfg)))
        return 1;
    if (a->cfg->enrich.namespaces && !(a->ns_watch = namespaces_watch_new(a)))
        return 1;

    char token[512] = { 0 };
    if (a->cfg->control_plane.token_file &&
        !read_secret(a->cfg->control_plane.token_file, token, sizeof(token)))
        return 1;

    /* The override ConfigMap, if configured, in this pod's namespace. */
    const char *ns = getenv("POD_NAMESPACE");
    if (!a->cfg->control_plane.overrides.configmap ||
        !*a->cfg->control_plane.overrides.configmap) {
        log_info("control plane: no override ConfigMap configured; the fleet routes by each "
                 "agent's own configuration alone");
    } else if (!ns || !*ns) {
        /* Not fatal, because stopping would remove pod metadata from every
         * node. */
        log_warn("control plane: $POD_NAMESPACE is not set, so the override ConfigMap cannot "
                 "be read; agents keep the overrides they have. Set it from the Downward API.");
    } else {
        cpstore_config ocfg = {
            .document   = CPSTORE_OVERRIDES,
            .namespace_ = ns,
            .name       = a->cfg->control_plane.overrides.configmap,
            .key        = a->cfg->control_plane.overrides.key,
            .endpoint   = a->cfg->enrich.endpoint,
            .ca_file    = a->cfg->enrich.ca_file,
            .token_file = a->cfg->enrich.token_file,
            .insecure   = a->cfg->enrich.insecure,
            .plaintext  = a->cfg->enrich.plaintext,
            .poll_ms    = a->cfg->control_plane.overrides.poll_ms,
        };
        if (!(a->store = cpstore_new(a->loop, &ocfg)))
            return 1;
    }

    /* The agents' ConfigMap does not affect readiness. A control plane that
     * cannot read it still serves, and keeps this file's names first
     * (on_agents_config). */
    if (ns && *ns && a->cfg->control_plane.agent_config.configmap &&
        *a->cfg->control_plane.agent_config.configmap) {
        cpstore_config acfg = {
            .document   = CPSTORE_AGENT_CONFIG,
            .namespace_ = ns,
            .name       = a->cfg->control_plane.agent_config.configmap,
            .key        = a->cfg->control_plane.agent_config.key,
            .endpoint   = a->cfg->enrich.endpoint,
            .ca_file    = a->cfg->enrich.ca_file,
            .token_file = a->cfg->enrich.token_file,
            .insecure   = a->cfg->enrich.insecure,
            .plaintext  = a->cfg->enrich.plaintext,
            .poll_ms    = a->cfg->control_plane.agent_config.poll_ms,
        };
        if (!(a->agent_cfg = cpstore_new(a->loop, &acfg)))
            return 1;
        cpstore_set_observer(a->agent_cfg, on_agents_config, a);
    }

    /* The LogConfig resources, read into the store by a second watch. This is
     * skipped without $POD_NAMESPACE, because that namespace marks the
     * cluster-wide tier. */
    if (!a->cfg->control_plane.logconfigs.enabled) {
        log_info("control plane: logconfigs are disabled; teams configure nothing");
    } else if (!ns || !*ns) {
        log_warn("control plane: $POD_NAMESPACE is not set, so LogConfig tiers cannot be "
                 "told apart; the resources are not watched, and agents keep the rules they "
                 "have. Set it from the Downward API.");
    } else {
        lcstore_config lcfg = {
            .cp_namespace   = ns,
            .agent_config   = a->agent_cfg,
            .status_updates = a->cfg->control_plane.logconfigs.status_updates,
            .endpoint       = a->cfg->enrich.endpoint,
            .ca_file        = a->cfg->enrich.ca_file,
            .token_file     = a->cfg->enrich.token_file,
            .insecure       = a->cfg->enrich.insecure,
            .plaintext      = a->cfg->enrich.plaintext,
        };
        if (!(a->lc = lcstore_new(a->loop, &lcfg)))
            return 1;

        a->m_lc_available = metrics_series(
            metrics_define("logagent_cp_logconfig_available", METRIC_GAUGE,
                           "Whether the LogConfig CRD is installed and readable.", nullptr),
            nullptr);
        k8s_config lck = {
            .all_nodes  = true,
            .endpoint   = a->cfg->enrich.endpoint,
            .ca_file    = a->cfg->enrich.ca_file,
            .token_file = a->cfg->enrich.token_file,
            .insecure   = a->cfg->enrich.insecure,
            .plaintext  = a->cfg->enrich.plaintext,
            .resync_ms  = a->cfg->control_plane.logconfigs.resync_ms,
            .path       = "/apis/logagent.dev/v1alpha1/logconfigs",
            .what       = "logconfigs",
            .sink       = lcstore_sink(a->lc),
            .m_lists    = metrics_series(
                metrics_define("logagent_cp_logconfig_lists_total", METRIC_COUNTER,
                                  "LogConfig LIST requests that succeeded.", nullptr), nullptr),
            .m_watches = metrics_series(
                metrics_define("logagent_cp_logconfig_watches_total", METRIC_COUNTER,
                               "LogConfig WATCH requests started.", nullptr), nullptr),
            .m_events = metrics_series(
                metrics_define("logagent_cp_logconfig_events_total", METRIC_COUNTER,
                               "LogConfig watch events received.", nullptr), nullptr),
            .errors = metrics_define("logagent_cp_logconfig_errors_total", METRIC_COUNTER,
                                     "Failed apiserver requests for LogConfigs, by cause. No "
                                     "response, by how far the attempt got: resolve, connect, tls, "
                                     "timeout, connection. A response: unauthorized (401, the "
                                     "token), forbidden (403, the service account's role), "
                                     "not_found (404, a resource the apiserver does not serve), "
                                     "conflict (409), throttled (429), server (5xx), rejected (any "
                                     "other status). Neither: token (the token file could not be "
                                     "read), answer (a response that could not be used), local (a "
                                     "request that could not be built or started).",
                                     "cause"),
            .m_stale = metrics_series(
                metrics_define("logagent_cp_logconfig_stale_seconds", METRIC_GAUGE,
                               "Seconds since the apiserver last confirmed the LogConfigs.",
                               nullptr), nullptr),
            /* LogConfigs are small. A response near this size means a
             * problem. */
            .max_response_bytes = 8u * 1024u * 1024u,
            /* The CRD may not be installed, so readiness must not depend on
             * it. */
            .absent_ok = true,
        };
        if (!(a->lc_watch = k8s_new(a->loop, &lck)))
            return 1;
    }

    cpserver_config scfg = {
        .listen           = a->cfg->control_plane.listen,
        .watch            = a->k8s,
        .overrides        = a->store,
        .logconfigs       = a->lc,
        .logconfig_watch  = a->lc_watch,
        .overrides_unknown  = !a->store && a->cfg->control_plane.overrides.configmap &&
                             *a->cfg->control_plane.overrides.configmap,
        .logconfigs_unknown = !a->lc && a->cfg->control_plane.logconfigs.enabled,
        .max_subscribers  = a->cfg->control_plane.max_subscribers,
        .keepalive_ms     = a->cfg->control_plane.keepalive_ms,
        .max_stream_bytes = (size_t)a->cfg->control_plane.subscriber_buffer,
        .token            = token[0] ? token : nullptr,
        .token_file       = a->cfg->control_plane.token_file,
    };
    if (!(a->cps = cpserver_new(a->loop, &scfg)))
        return 1;

    const http_server_config tcfg = {
        .listen   = a->cfg->telemetry.listen,
        .ready    = is_ready,
        .ready_ud = a,
        .live     = is_live,
        .live_ud  = a,
        .sample    = sample_gauges,
        .sample_ud = a,
        .what     = "/metrics, /healthz and /readyz",
        .name     = "telemetry",
    };
    a->server = http_server_start_cfg(a->loop, &tcfg);
    if (!a->server)
        return 1;

    if (!loop_timer_add(a->loop, 60000, 60000, on_cp_housekeeping, a))
        return 1;

    a->tick_bound = loop_timer_new(a->loop, nullptr, nullptr);
    loop_set_work(a->loop, cp_work, a);
    if (!enter_sandbox(a))
        return 1;
    log_info("logagent %s control plane started", LOGAGENT_VERSION);
    int rc = loop_run(a->loop) == 0 ? 0 : 1;
    log_info("logagent control plane stopped");
    return rc;
}

static bool agent_work(void *ud)
{
    agent *a = ud;

    phase_switch(PHASE_WATCHER);
    bool more = watcher_work(a->watcher);

    phase_switch(PHASE_METADATA);
    uint64_t now = loop_now_ms(a->loop);
    /* Run the pod source here, because the work function always runs. Its
     * next deadline limits the loop's sleep. Otherwise a reconnect that is
     * due would be delayed. */
    uint64_t next = podsrc_tick(a, now);
    if (next == 0)
        more = true;
    pods_remember(a, now);
    documents_retry(a, now);

    /* A file delayed by a label filter is checked again only on a scan. So
     * scan when pod metadata changes, instead of waiting for
     * input.scan_interval. Do this only while files are deferred (rare), and
     * at most once per META_POKE_MIN_MS, because watcher_scan() calls stat()
     * on every file and its cost is quadratic in the number of open files. */
    if (a->watcher && watcher_deferred_count(a->watcher) > 0) {
        uint32_t gen = a->meta.generation ? a->meta.generation(a->meta.ud) : 0;
        /* Also scan when the control plane's documents become final. */
        bool settled = documents_settled(a);
        if ((gen != a->meta_gen_seen || settled != a->settled_seen) &&
            now - a->meta_poke_ms >= META_POKE_MIN_MS) {
            a->meta_gen_seen = gen;
            a->settled_seen  = settled;
            a->meta_poke_ms  = now;
            /* The scan is quadratic in open files, so it has its own phase
             * to show its cost separately. */
            phase_switch(PHASE_SCAN);
            watcher_scan(a->watcher);
        }
    }

    phase_switch(PHASE_SINKS);
    uint64_t live_before = record_live_count();
    for (unsigned i = 0; i < a->sink_count; i++) {
        if (sink_tick(a->sinks[i], now))
            more = true;
    }
    if (a->retiring_count && tick_retiring(a, now, &next))
        more = true;
    if (next)
        loop_timer_set(a->loop, a->tick_bound, next);

    /* A source that stopped because its in-flight ring was full can continue
     * once records are released. The sinks just released records, after the
     * watcher ran. Without another turn, the loop would sleep until the next
     * timer, and throughput would be limited to one ring per timer wakeup.
     * Only do this when records were released, so that a stuck sink still
     * lets the loop sleep. */
    if (!more && record_live_count() < live_before && watcher_blocked(a->watcher))
        more = true;

    return more;
}

/* --------------------------------------------------------------- gauges -- */

/* Pseudo-files for the gauges. They are opened at startup, because the
 * sandbox policy does not allow /proc and /sys. Each fd is -1 if its file
 * does not exist (cgroup v1, or no /proc). */
static struct {
    int statm;
    int memory_current;
    int memory_stat;
    int cpu_stat;
} g_gauge_fd = { -1, -1, -1, -1 };

static void gauge_files_open(void)
{
    g_gauge_fd.statm          = open("/proc/self/statm", O_RDONLY | O_CLOEXEC);
    g_gauge_fd.memory_current = open("/sys/fs/cgroup/memory.current", O_RDONLY | O_CLOEXEC);
    g_gauge_fd.memory_stat    = open("/sys/fs/cgroup/memory.stat", O_RDONLY | O_CLOEXEC);
    g_gauge_fd.cpu_stat       = open("/sys/fs/cgroup/cpu.stat", O_RDONLY | O_CLOEXEC);
}

static void gauge_files_close(void)
{
    int *fds[] = { &g_gauge_fd.statm, &g_gauge_fd.memory_current, &g_gauge_fd.memory_stat,
                   &g_gauge_fd.cpu_stat };
    for (size_t i = 0; i < _Countof(fds); i++) {
        if (*fds[i] >= 0)
            close(*fds[i]);
        *fds[i] = -1;
    }
}

/* Reads a whole small pseudo-file. Returns the byte count, or -1. */
static ssize_t read_small(int fd, char *out, size_t cap)
{
    if (fd < 0)
        return -1;
    ssize_t n = pread(fd, out, cap - 1, 0);
    if (n <= 0)
        return -1;
    out[n] = '\0';
    return n;
}

static uint64_t read_rss_bytes(void)
{
    char tmp[128];
    if (read_small(g_gauge_fd.statm, tmp, sizeof(tmp)) < 0)
        return 0;

    /* fields: size resident shared text lib data dt */
    const char *p = strchr(tmp, ' ');
    if (!p)
        return 0;
    unsigned long long pages = strtoull(p + 1, nullptr, 10);
    long               page  = sysconf(_SC_PAGESIZE);
    if (page <= 0)
        return 0;
    return (uint64_t)pages * (uint64_t)page;
}

/* Returns the memory that the kubelet counts for this container: cgroup v2
 * usage minus inactive file pages, as cAdvisor computes
 * container_memory_working_set_bytes. This is not RSS, which also counts
 * shared libraries. Returns 0 without cgroup v2. */
static uint64_t read_working_set_bytes(void)
{
    char tmp[8192];

    if (read_small(g_gauge_fd.memory_current, tmp, sizeof(tmp)) < 0)
        return 0;
    uint64_t current = strtoull(tmp, nullptr, 10);

    if (read_small(g_gauge_fd.memory_stat, tmp, sizeof(tmp)) < 0)
        return 0;
    uint64_t          inactive_file = 0;
    static const char KEY[]         = "inactive_file ";
    const char       *p             = tmp;
    while (p) {
        if (strncmp(p, KEY, sizeof(KEY) - 1) == 0) {
            inactive_file = strtoull(p + sizeof(KEY) - 1, nullptr, 10);
            break;
        }
        p = strchr(p, '\n');
        if (p)
            p++;
    }
    return current > inactive_file ? current - inactive_file : 0;
}

static void sample_gauges(void *ud)
{
    agent *a = ud;
    /* Use the monotonic clock. With CLOCK_REALTIME, an NTP step or a VM
     * resume can move the current time before the start time, and the
     * unsigned difference would wrap. */
    metric_set(a->m.uptime, (now_mono_ms() - a->start_mono_ms) / 1000u);
    metric_set(a->m.rss, read_rss_bytes());
    metric_set(a->m.loop_timers, loop_timers_held(a->loop));
    metric_set(a->m.loop_fds, loop_fds_watched(a->loop));
    metric_set(a->m.loop_stalled, loop_stalled_ms(a->loop));
    for (size_t i = 0; i < _Countof(LOOP_SLOW_MS); i++)
        metric_set(a->m.loop_slow[i], loop_slow_turns(a->loop, i));
    metric_set(a->m.cpu_ms, cpustat_cpu_ms());
    for (int p = 0; p < PHASE_COUNT; p++)
        metric_set(a->m.phase[p], phase_ns[p] / 1000000u);
    if (a->m.instructions) {
        uint64_t insns = 0;
        if (cpustat_instructions(&insns))
            metric_set(a->m.instructions, insns);
    }
    metric_set(a->m.working_set, read_working_set_bytes());
    metric_set(a->m.log_suppressed, log_suppressed_count());
    for (size_t i = 0; i < _Countof(a->m.log_said); i++)
        metric_set(a->m.log_said[i], log_said_count((log_level)i));
    metric_set(a->m.loop_turns, loop_turns(a->loop));

    cpustat_usage ru;
    if (cpustat_usage_read(&ru)) {
        metric_set(a->m.switches[0], ru.voluntary);
        metric_set(a->m.switches[1], ru.involuntary);
        metric_set(a->m.faults[0], ru.minor_faults);
        metric_set(a->m.faults[1], ru.major_faults);
    }
    /* A failed read leaves the counters unchanged, because zeros would look
     * like a restart. */
    char             cpu_stat[2048];
    cpustat_throttle throttle;
    if (read_small(g_gauge_fd.cpu_stat, cpu_stat, sizeof(cpu_stat)) > 0 &&
        cpustat_throttle_parse(cpu_stat, &throttle)) {
        metric_set(a->m.cpu_periods, throttle.periods);
        metric_set(a->m.cpu_throttled, throttle.throttled_periods);
        metric_set(a->m.cpu_throttled_ms, throttle.throttled_ms);
    }
    metric_set(a->m.series_refused, metrics_series_refused());
    metric_set(a->m.series_refused_now, metrics_series_refused_now());
    metric_set(a->m.series, metrics_series_held());
    metric_set(a->m.live_bytes, record_live_bytes());
    metric_set(a->m.live_records, record_live_count());

    memstat_counts mc;
    memstat_read(&mc);
    /* Resizes are counted separately, so allocations minus frees is the
     * number of live blocks. */
    metric_set(a->m.alloc_calls, mc.mallocs + mc.callocs);
    metric_set(a->m.alloc_frees, mc.frees);
    metric_set(a->m.alloc_resizes, mc.reallocs);
    metric_set(a->m.alloc_live, memstat_live_blocks());

    memstat_heap mh;
    memstat_heap_read(&mh);
    metric_set(a->m.heap_in_use, mh.in_use);
    metric_set(a->m.heap_free, mh.heap_free);
    metric_set(a->m.heap_mmapped, mh.mmapped);
    metric_set(a->m.heap_releasable, mh.releasable);
    /* A control plane has no watcher. Everything above applies to it too. */
    sample_sink_gauges(a, loop_now_ms(a->loop));
    if (a->watcher)
        watcher_sample_gauges(a->watcher);

}

/* Returns memory to the kernel soon after a backlog drains, instead of
 * waiting for the trim that runs once a minute. A sink that recovers frees
 * an outage's records in one burst. The burst is detected when live records
 * go above 1 MiB and then below 64 KiB. Trims are at least 30 s apart, so a
 * busy sink does not trim at every check. Runs on the checkpoint timer.
 * glibc only, because musl returns memory on its own. */
static void trim_after_drain(agent *a)
{
#if defined(__GLIBC__)
    enum { HELD_DEEP_BYTES = 1u << 20 };
    uint64_t held = record_live_bytes();
    if (held > HELD_DEEP_BYTES) {
        a->queues_were_deep = true;
    } else if (a->queues_were_deep && held < HELD_DEEP_BYTES / 16) {
        uint64_t now = now_mono_ms();
        if (now - a->last_drain_trim_ms >= 30000) {
            a->queues_were_deep   = false;
            a->last_drain_trim_ms = now;
            malloc_trim(0);
        }
    }
#else
    (void)a;
#endif
}

/* Trims the control plane's heap once a minute, because the control plane
 * has no on_checkpoint_timer(). Each resync parses a cluster-wide pod list
 * into 64 KB arena blocks, which are below the mmap threshold. arena_free()
 * returns them to malloc, which keeps the pages. Without a trim, the
 * footprint would stay at the size of the largest list. */
static void on_cp_housekeeping(void *ud)
{
    (void)ud;
#if defined(__GLIBC__)
    malloc_trim(0);
#endif
}

/* Returns the housekeeping period of on_checkpoint_timer(), which is one
 * minute. LOGAGENT_TEST_HOUSEKEEPING_MS shortens it, for integration tests
 * only. The agent logs a warning whenever it is set. */
static uint64_t housekeeping_period(void)
{
    static constexpr uint64_t MINUTE = 60000;
    const char              *v      = getenv("LOGAGENT_TEST_HOUSEKEEPING_MS");
    if (!v || !*v)
        return MINUTE;
    char         *end = nullptr;
    unsigned long ms  = strtoul(v, &end, 10);
    if (*end || ms < 100 || ms > MINUTE) {
        log_warn("LOGAGENT_TEST_HOUSEKEEPING_MS is \"%s\", not 100 to 60000; housekeeping "
                 "runs once a minute",
                 v);
        return MINUTE;
    }
    log_warn("housekeeping every %lu ms, as LOGAGENT_TEST_HOUSEKEEPING_MS says: a setting for "
             "tests",
             ms);
    return ms;
}

static void on_checkpoint_timer(void *ud)
{
    agent *a = ud;

    /* Remove deleted pods whose files are done. Nothing else does this. */
    podcache *pc = podsrc_cache(a);
    if (pc)
        podcache_reap(pc);

    /* Drop positions whose file is gone. Otherwise the position file grows
     * with every rotation, and every flush rewrites the whole file. Once a
     * minute is enough, because this costs one stat() per position. */
    if (++a->checkpoint_ticks * a->cfg->checkpoint.interval_ms >= a->housekeeping_ms) {
        a->checkpoint_ticks = 0;
        checkpoint_gc(a->cp, a->cfg->input.pods_dir);
        watcher_sweep_series(a->watcher);
        sinks_sweep_series(a);

#if defined(__GLIBC__)
        /* free() returns memory to malloc, not to the kernel, so RSS would
         * stay at the peak of a busy minute. malloc_trim releases free heap
         * pages. It walks all free chunks, so it runs only once a minute.
         * musl (`make static`) returns memory on its own. */
        malloc_trim(0);
#endif
    }

    trim_after_drain(a);
    record_cache_trim();
    watcher_checkpoint(a->watcher);
}

/* /healthz fails only for a problem that a restart fixes: a control plane
 * whose network namespace cannot reach the apiserver while other pods on the
 * node can. A new pod gets a new address. This check is off unless
 * control_plane.restart_when_stale is set (see stale_restart_ms in
 * config.h). */
static bool is_live(void *ud)
{
    const agent *a = ud;
    if (!a->control_plane || !a->cfg->control_plane.stale_restart_ms || !a->k8s)
        return true;
    /* Round up to whole seconds, like the staleness value. Otherwise a limit
     * under one second would become 0, and no value is ever below 0. */
    uint64_t limit = (a->cfg->control_plane.stale_restart_ms + 999u) / 1000u;
    return k8s_stale_seconds(a->k8s, now_mono_ms()) < limit;
}

static bool is_ready(void *ud)
{
    const agent *a = ud;
    /* A control plane is ready only when its data is complete. Before its
     * first list, it would send every agent an empty pod list for its node. */
    if (a->control_plane) {
        /* The same holds for the overrides. Before it reads the ConfigMap, it
         * would send an empty frame ("nothing is overridden"), which would
         * unmute muted workloads. */
        if (a->store && !cpstore_ready(a->store))
            return false;
        /* The same holds for the LogConfig document. A missing CRD counts as
         * known. */
        if (a->lc && !lcstore_ready(a->lc))
            return false;
        /* The same holds for the namespaces, if they are watched, because
         * their labels are sent with every pod. */
        if (a->ns_watch && !k8s_ready(a->ns_watch))
            return false;
        return a->k8s && k8s_ready(a->k8s);
    }
    return a->ready;
}

/* -------------------------------------------------------------- signals -- */

static void on_signal(void *ud, uint32_t events)
{
    agent *a = ud;
    (void)events;

    for (;;) {
        struct signalfd_siginfo si;
        ssize_t                 n = read(a->sigfd, &si, sizeof(si));
        if (n != (ssize_t)sizeof(si)) {
            if (n < 0 && errno == EINTR)
                continue;
            return; /* EAGAIN: no more signals */
        }

        switch (si.ssi_signo) {
        case SIGTERM:
        case SIGINT:
            log_info("received %s, shutting down", si.ssi_signo == SIGTERM ? "SIGTERM" : "SIGINT");
            a->ready = false;
            loop_stop(a->loop);
            return;
        case SIGHUP:
            log_info("received SIGHUP, reloading the configuration");
            reload_config(a);
            break;
        default:
            break;
        }
    }
}

/* Allows only one agent per position file. If another agent holds the file,
 * that agent is still stopping (maxSurge starts the new pod first), so this
 * agent waits and reads nothing. Returns false if this agent is stopped while
 * it waits. A SIGHUP stays pending for the loop. */
static bool hold_the_positions(agent *a)
{
    a->cp_lock = checkpoint_lock_open(a->cfg->checkpoint.path);
    if (a->cp_lock < 0)
        return true;
    sigset_t stop;
    sigemptyset(&stop);
    sigaddset(&stop, SIGTERM);
    sigaddset(&stop, SIGINT);
    int  stopfd = -1;
    bool held   = true;
    for (;;) {
        int got = checkpoint_lock_try(a->cp_lock);
        if (got != 0)
            break;
        if (stopfd < 0) {
            log_warn("checkpoint: another agent holds %s.lock -- two on one node, which a "
                     "DaemonSet update with maxSurge makes; waiting for it to stop rather "
                     "than send every line twice",
                     a->cfg->checkpoint.path);
            stopfd = signalfd(-1, &stop, SFD_NONBLOCK | SFD_CLOEXEC);
        }
        /* Without a descriptor, poll only sleeps. */
        struct pollfd p = { .fd = stopfd, .events = POLLIN };
        if (poll(stopfd >= 0 ? &p : nullptr, stopfd >= 0 ? 1 : 0, 500) > 0) {
            log_info("stopped while another agent held the position file");
            held = false;
            break;
        }
    }
    if (stopfd >= 0)
        close(stopfd);
    return held;
}

static int setup_signals(agent *a)
{
    /* Writing to a dead sink must return EPIPE, not kill the process. */
    signal(SIGPIPE, SIG_IGN);

    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGHUP);
    if (sigprocmask(SIG_BLOCK, &mask, nullptr) != 0) {
        log_error("sigprocmask failed: %s", strerror(errno));
        return -1;
    }

    a->sigfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (a->sigfd < 0) {
        log_error("signalfd failed: %s", strerror(errno));
        return -1;
    }
    return loop_add_fd(a->loop, a->sigfd, EPOLLIN, on_signal, a);
}

/* Opens the instruction counter and registers its metric. Called after the
 * configuration is loaded, because telemetry.instructions turns the counter
 * on or off. */
static void register_instruction_metric(agent *a)
{
    cpustat_init(a->cfg->telemetry.instructions);

    /* Define the metric only if there is a counter. A metric stuck at zero
     * would mean that no instructions ran. cpustat_init logs once why the
     * counter is missing. */
    uint64_t insns = 0;
    if (!cpustat_instructions(&insns))
        return;
    a->m.instructions = metrics_series(
        metrics_define("logagent_instructions_total", METRIC_COUNTER,
                       "Instructions this process retired in user space, from the CPU's "
                       "performance counter. Work the kernel does for it in system calls is not "
                       "included; logagent_cpu_ms_total includes it. Unlike CPU time, the count "
                       "does not change with clock speed, so it compares two measurements of the "
                       "same work; the profiling drills use it. Absent where the machine has no "
                       "performance counters or the sandbox forbids reading them.",
                       nullptr),
        nullptr);
}

static void register_metrics(agent *a)
{
    /* The number of workload series (by pod) has no limit. They must leave
     * the registry's last slots free for sinks and connections that a reload
     * may add. */
    metrics_unbounded_by("pod");
    metric_family *build =
        metrics_define("logagent_build_info", METRIC_GAUGE, "Build information, always 1.",
                       "version");
    metric_set(metrics_series(build, LOGAGENT_VERSION), 1);

    a->m.uptime = metrics_series(
        metrics_define("logagent_uptime_seconds", METRIC_GAUGE, "Seconds since start.", nullptr),
        nullptr);
    a->m.rss = metrics_series(metrics_define("logagent_resident_memory_bytes", METRIC_GAUGE,
                                             "Resident set size in bytes.", nullptr),
                              nullptr);
    a->m.loop_timers = metrics_series(
        metrics_define("logagent_loop_timers", METRIC_GAUGE,
                       "Timers the event loop holds, armed or not. Steady while nothing "
                       "changes: every owner that goes gives its timers back.",
                       nullptr),
        nullptr);
    a->m.loop_fds = metrics_series(
        metrics_define("logagent_loop_fds", METRIC_GAUGE,
                       "Descriptors the event loop watches: connections, listeners, and its "
                       "inotify and signal descriptors.",
                       nullptr),
        nullptr);
    a->m.loop_stalled = metrics_series(
        metrics_define("logagent_loop_stalled_ms_total", METRIC_COUNTER,
                       "Milliseconds the process did not run when its event loop expected to: each "
                       "gap of over a second between two clock readings of the loop that neither "
                       "its work nor its wait explains. Causes: a call that blocked, a stopped or "
                       "frozen process, a node that gave it no CPU. Nothing is read, sent or "
                       "answered during that time, probes included.",
                       nullptr),
        nullptr);
    metric_family *slow = metrics_define(
        "logagent_loop_slow_turns_total", METRIC_COUNTER,
        "Times the event loop ran longer than `over` between two waits for events: callbacks, "
        "timers and reading in one stretch. No connection is served meanwhile: a destination's, a "
        "scrape, the kubelet's probe. A turn over 1s also counts under 100ms.",
        "over");
    /* Check the constants by name, because not every compiler accepts an
     * array element as a constant expression. */
    static_assert(_Countof(LOOP_SLOW_MS) == 2 && LOOP_SLOW_FIRST_MS == 100 &&
                      LOOP_SLOW_SECOND_MS == 1000,
                  "the label values below name the loop's bounds");
    a->m.loop_slow[0] = metrics_series(slow, "100ms");
    a->m.loop_slow[1] = metrics_series(slow, "1s");
    metric_family *phases = metrics_define(
        "logagent_phase_ms_total", METRIC_COUNTER,
        "Milliseconds the event loop spent in each phase. The phases run one at a time on one "
        "thread, so they sum to the wall clock, and `idle` is the share spent waiting in epoll. "
        "Divided by the records processed, they show where the cost of a log line goes.",
        "phase");
    for (int p = 0; p < PHASE_COUNT; p++)
        a->m.phase[p] = metrics_series(phases, PHASE_NAMES[p]);

    a->m.cpu_ms = metrics_series(
        metrics_define("logagent_cpu_ms_total", METRIC_COUNTER,
                       "Milliseconds of CPU this process has used, user and system together. "
                       "Divided by the records that went through it, this is what a log line "
                       "costs.",
                       nullptr),
        nullptr);

    a->m.working_set = metrics_series(
        metrics_define("logagent_cgroup_working_set_bytes", METRIC_GAUGE,
                       "What the kubelet charges this container: cgroup memory usage minus "
                       "reclaimable file pages, the number kubectl top and the OOM killer "
                       "see. Zero where cgroup v2 accounting is not visible.",
                       nullptr),
        nullptr);
    a->m.log_suppressed = metrics_series(
        metrics_define("logagent_log_suppressed_total", METRIC_COUNTER,
                       "Agent log messages dropped by the internal rate limiter.", nullptr),
        nullptr);
    /* Create every level at 0 from the start, so the first error shows as an
     * increase. */
    metric_family *said = metrics_define(
        "logagent_log_messages_total", METRIC_COUNTER,
        "Messages the agent logged about itself, by level (error, warn, info, debug), including "
        "those its rate limiter dropped (logagent_log_suppressed_total) and, under warn, the "
        "limiter's own line saying how many it dropped. Messages below the configured level are "
        "not counted.",
        "level");
    for (size_t i = 0; i < _Countof(a->m.log_said); i++)
        a->m.log_said[i] = metrics_series(said, log_level_name((log_level)i));

    a->m.loop_turns = metrics_series(
        metrics_define("logagent_loop_turns_total", METRIC_COUNTER,
                       "Turns of the event loop: one wait for events plus the work it brought. "
                       "Compared with the lines read, it shows how many lines a turn carries. A "
                       "turn per line means the agent is woken line by line, which costs more than "
                       "the reading.",
                       nullptr),
        nullptr);
    metric_family *switches = metrics_define(
        "logagent_context_switches_total", METRIC_COUNTER,
        "Times the process gave up the CPU, by kind. `voluntary`: to wait, nearly always for "
        "events. `involuntary`: the scheduler took the CPU while the process had work, which means "
        "a node with no spare CPU or an enforced CPU limit.",
        "kind");
    a->m.switches[0] = metrics_series(switches, "voluntary");
    a->m.switches[1] = metrics_series(switches, "involuntary");
    metric_family *faults = metrics_define(
        "logagent_page_faults_total", METRIC_COUNTER,
        "Page faults the process took, by kind. `minor`: served from memory, such as the heap "
        "growing or a page touched for the first time. `major`: read from disk, which for this "
        "process means its own code was evicted under memory pressure.",
        "kind");
    a->m.faults[0] = metrics_series(faults, "minor");
    a->m.faults[1] = metrics_series(faults, "major");

    a->m.cpu_periods = metrics_series(
        metrics_define("logagent_cgroup_cpu_periods_total", METRIC_COUNTER,
                       "Enforcement periods of the container's CPU limit that have passed, "
                       "from cgroup v2's cpu.stat. Zero where no limit is set or the "
                       "accounting is not visible.",
                       nullptr),
        nullptr);
    a->m.cpu_throttled = metrics_series(
        metrics_define("logagent_cgroup_cpu_throttled_periods_total", METRIC_COUNTER,
                       "Of those periods, the ones in which the container had used its quota "
                       "and was stopped until the next.",
                       nullptr),
        nullptr);
    a->m.cpu_throttled_ms = metrics_series(
        metrics_define("logagent_cgroup_cpu_throttled_ms_total", METRIC_COUNTER,
                       "Milliseconds the container was stopped by its CPU limit. Nothing is "
                       "read, sent or answered in that time, and no one stop is long enough "
                       "to show in logagent_loop_stalled_ms_total.",
                       nullptr),
        nullptr);

    a->m.series = metrics_series(
        metrics_define("logagent_metrics_series", METRIC_GAUGE,
                       "Series held in the metrics registry, which has a fixed room for "
                       "them: see logagent_metrics_series_refused_total.",
                       nullptr),
        nullptr);
    a->m.series_refused = metrics_series(
        metrics_define("logagent_metrics_series_refused_total", METRIC_COUNTER,
                       "Times a series could not be created because the registry had no room for "
                       "it or its label values; what it would have counted is not counted. "
                       "Workload metrics on a node with very many containers is how the registry "
                       "fills.",
                       nullptr),
        nullptr);
    a->m.series_refused_now = metrics_series(
        metrics_define("logagent_metrics_series_refused", METRIC_GAUGE,
                       "Series that were requested but not created, and are missing now: what they "
                       "would count is not counted. A workload's series is missing until it is "
                       "created or the workload leaves the node. The workload requests it again "
                       "when series of workloads, sinks or peers that are gone are removed, a "
                       "quiet workload at its next line. Any other series is missing until the "
                       "registry has room again.",
                       nullptr),
        nullptr);

    metric_family *identity = metrics_define(
        "logagent_config_hash", METRIC_GAUGE,
        "A hash of the bytes of each active document: `file`, the configuration file, and on an "
        "agent `overrides` and `logconfig`, the documents the control plane sends. Processes with "
        "the same text show the same value, so several values across the agents mean agents on "
        "different texts: a change rolling out, or an agent that kept its previous one. Zero when "
        "there is no document: the built-in defaults, or none received yet.",
        "document");
    a->m.config_hash[0] = metrics_series(identity, "file");
    if (!a->control_plane) {
        a->m.config_hash[1] = metrics_series(identity, "overrides");
        a->m.config_hash[2] = metrics_series(identity, "logconfig");
    }

    metric_family *reloads =
        metrics_define("logagent_config_reloads_total", METRIC_COUNTER,
                       "Configuration reloads, by outcome.", "outcome");
    a->m.reloads       = metrics_series(reloads, "applied");
    a->m.reload_errors = metrics_series(reloads, "rejected");
    a->m.reload_ok     = metrics_series(
        metrics_define("logagent_config_last_reload_successful", METRIC_GAUGE,
                       "Whether the latest configuration reload was applied: 0 from a refused "
                       "reload until one is applied, while the process runs an older configuration "
                       "than its file; 1 otherwise, and from startup.",
                       nullptr),
        nullptr);
    metric_set(a->m.reload_ok, 1);
    static const char *const REFUSED[RELOAD_CAUSES] = {
        [RELOAD_INVALID] = "invalid",
        [RELOAD_RESTART_NEEDED] = "restart_needed",
        [RELOAD_CONFLICT] = "conflict",
        [RELOAD_UNREADABLE] = "unreadable",
    };
    metric_family *refused = metrics_define(
        "logagent_config_reload_refused", METRIC_GAUGE,
        "Why the latest configuration reload was refused: 1 under its cause from the refusal until "
        "a reload is applied, 0 otherwise. invalid: the file does not load (it does not parse, or "
        "sets something not allowed). restart_needed: it changes a setting only a restart applies. "
        "conflict: it does not fit the running state, such as sinks still delivering for an "
        "earlier reload, or pushed rules that would not apply under it. unreadable: the sandbox "
        "does not let the process read the file at its current path.",
        "cause");
    for (unsigned i = 0; i < RELOAD_CAUSES; i++)
        a->m.reload_refused[i] = metrics_series(refused, REFUSED[i]);

    /* Families for agents only (a control plane has the cp_* families). A
     * family that is not registered is not shown, while a constant 0 would
     * look like lost work. The metric helpers do nothing when given
     * nullptr. */
    if (!a->control_plane) {
        a->m.live_bytes = metrics_series(
            metrics_define("logagent_records_live_bytes", METRIC_GAUGE,
                           "Bytes held by records that have not been released.", nullptr),
            nullptr);
        a->m.live_records = metrics_series(
            metrics_define("logagent_records_live", METRIC_GAUGE,
                           "Records that have not been released.", nullptr),
            nullptr);
        a->m.overlay_rules = metrics_series(
            metrics_define("logagent_overlay_rules", METRIC_GAUGE,
                           "Routing rules pushed from the control plane and currently applied.",
                           nullptr),
            nullptr);
        /* The control plane cannot see whether an agent applied a document.
         * An agent that rejected a document and kept the previous one shows
         * up here. */
        a->m.overlay_errors = metrics_series(
            metrics_define("logagent_overlay_errors_total", METRIC_COUNTER,
                           "Override documents this agent could not apply.", nullptr),
            nullptr);
        metric_family *out_of_force = metrics_define(
            "logagent_pushed_document_refused", METRIC_GAUGE,
            "Whether the last document this agent received, from the control plane or kept from "
            "its last run, could not be applied: `overrides` and `logconfig`. 1 from the refusal "
            "until a received document is applied; meanwhile the agent keeps the rules it had "
            "before.",
            "document");
        a->m.document_refused[DOC_OVERRIDES] = metrics_series(out_of_force, "overrides");
        a->m.document_refused[DOC_LOGCONFIG] = metrics_series(out_of_force, "logconfig");

        /* LogConfig rules per section, because routes can be active while
         * collect rules are not. */
        metric_family *lcr =
            metrics_define("logagent_logconfig_rules", METRIC_GAUGE,
                           "Rules from the compiled LogConfig document currently applied.",
                           "section");
        a->m.logconfig_rules[0] = metrics_series(lcr, "routes");
        a->m.logconfig_rules[1] = metrics_series(lcr, "collect");
        a->m.logconfig_rules[2] = metrics_series(lcr, "multiline");
        a->m.logconfig_rules[3] = metrics_series(lcr, "text");
        a->m.logconfig_rules[4] = metrics_series(lcr, "edit");
        a->m.logconfig_errors   = metrics_series(
            metrics_define("logagent_logconfig_errors_total", METRIC_COUNTER,
                           "LogConfig documents this agent could not apply.", nullptr),
            nullptr);
        a->m.logconfig_left_out = metrics_series(
            metrics_define("logagent_logconfig_resources_left_out", METRIC_GAUGE,
                           "LogConfig resources this agent leaves out of the applied document, "
                           "each because it names a sink the agent does not have, or because a "
                           "record has no room for its edit rules.",
                           nullptr),
            nullptr);
    }

    /* Allocator activity. RSS shows only its result. The rate shows the churn
     * that fragments a heap, and allocations minus frees works as a leak
     * alarm. */
    metric_family *allocs = metrics_define(
        "logagent_alloc_calls_total", METRIC_COUNTER,
        "Allocator calls made by the agent, by kind: allocate, free, resize.", "kind");
    a->m.alloc_calls   = metrics_series(allocs, "allocate");
    a->m.alloc_frees   = metrics_series(allocs, "free");
    a->m.alloc_resizes = metrics_series(allocs, "resize");

    /* A gauge, because the value goes up and down. The counters above wrap
     * separately, so their difference is wrong until both have wrapped the
     * same number of times. The family always exists, so that dashboards do
     * not break. The series exists only where its value is meaningful (see
     * memstat_live_reliable()). With --wrap on a static link, libc's own
     * frees may not be counted, and the gauge would only rise. */
    metric_family *live = metrics_define(
        "logagent_alloc_blocks_live", METRIC_GAUGE,
        "Allocations made and not yet freed, as a count of blocks.", nullptr);
    a->m.alloc_live = memstat_live_reliable() ? metrics_series(live, nullptr) : nullptr;
    if (memstat_counting() && !memstat_live_reliable())
        log_warn("this build cannot see every free -- one half of a libc pair goes "
                 "through the allocation wrappers and the other does not, so "
                 "logagent_alloc_blocks_live would only climb; it is not reported. "
                 "logagent_alloc_calls_total is unaffected");

    if (!memstat_counting()) {
        /* The wrappers are set up at link time. Without the link flags the
         * counters stay at 0, which looks like no allocations. Log this
         * once. */
        log_warn("allocation counters are not compiled in; "
                 "logagent_alloc_calls_total will stay at zero");
    }

    /* As for the live blocks, create the series only where the allocator
     * keeps these figures (glibc). Otherwise four zeroes would look like an
     * empty heap. */
    metric_family *heap = metrics_define(
        "logagent_heap_bytes", METRIC_GAUGE,
        "The allocator's own accounting of the heap, by state. Published only where the allocator "
        "keeps one: glibc's does; musl's (the static image) and an allocator preloaded in place of "
        "glibc's do not.",
        "state");
    if (memstat_heap_known()) {
        a->m.heap_in_use     = metrics_series(heap, "in_use");
        a->m.heap_free       = metrics_series(heap, "free");
        a->m.heap_mmapped    = metrics_series(heap, "mmapped");
        a->m.heap_releasable = metrics_series(heap, "releasable");
    }

    metric *start = metrics_series(metrics_define("logagent_start_time_seconds", METRIC_GAUGE,
                                                  "Unix start time of the process.", nullptr),
                                   nullptr);
    metric_set(start, a->start_real_ns / 1000000000u);
}

/* Runs the sinks until their queues empty or the deadline passes, so a normal
 * SIGTERM does not throw away records that were already read. */
static void drain(agent *a, uint64_t deadline)
{
    /* Reading has stopped (read_to_the_stop). Send the records already read
     * from the files. Otherwise they are read again from their offsets at the
     * next start. */
    loop_set_work(a->loop, nullptr, nullptr);

    for (;;) {
        /* Nothing more is read, so a batch will not fill, and a batch_timeout
         * longer than the drain would not expire. Request a flush on every
         * turn, because a request applies only to the next batch sent, and a
         * sink may hold several batches. */
        for (unsigned i = 0; i < a->sink_count; i++)
            sink_request_flush(a->sinks[i]);
        for (unsigned i = 0; i < a->retiring_count; i++)
            sink_request_flush(a->retiring[i].s);

        bool     busy = false;
        uint64_t now  = now_mono_ms();
        for (unsigned i = 0; i < a->sink_count; i++) {
            sink_tick(a->sinks[i], now);
            if (!sink_quiet(a->sinks[i]))
                busy = true;
        }
        /* Run the retiring sinks too, without their drain timeout. Records
         * that a retiring sink still holds at the end are abandoned and read
         * again at the next start. */
        for (unsigned i = 0; i < a->retiring_count; i++) {
            sink_tick(a->retiring[i].s, now);
            if (!sink_quiet(a->retiring[i].s))
                busy = true;
        }
        if (!busy)
            return;
        if (now_mono_ms() >= deadline) {
            log_warn("shutdown: giving up on the queues after %llums",
                     (unsigned long long)a->cfg->shutdown.drain_timeout_ms);
            return;
        }
        /* Network sinks finish their work through epoll, so keep running the
         * loop. */
        if (loop_run_once(a->loop, 50) != 0)
            return;
    }
}

/* Reads every open file up to where it ended when the stop began, while the
 * sinks keep running. Returns when done or at `until`. This matters because
 * the agent stops after its workloads, and a node that shuts down for good
 * takes its disk with it. Lines written later are read at the next start. */
static void read_to_the_stop(agent *a, uint64_t until)
{
    watcher_drain_begin(a->watcher);
    loop_set_work(a->loop, nullptr, nullptr);
    uint64_t left = watcher_drain_left(a->watcher);
    while (left || watcher_drain_groups(a->watcher, until)) {
        uint64_t now  = now_mono_ms();
        bool     more = watcher_work(a->watcher);
        for (unsigned i = 0; i < a->sink_count; i++)
            if (sink_tick(a->sinks[i], now))
                more = true;
        for (unsigned i = 0; i < a->retiring_count; i++)
            sink_tick(a->retiring[i].s, now);
        left = watcher_drain_left(a->watcher);
        /* After the files are read to the end, a complete multiline group is
         * closed by its own timeout a moment later, and is sent with the
         * rest. */
        if (!left && !watcher_drain_groups(a->watcher, until))
            break;
        if (now_mono_ms() >= until) {
            if (left)
                log_warn("shutdown: %llu byte(s) written before the stop are not read; the "
                         "next start reads them",
                         (unsigned long long)left);
            break;
        }
        if (loop_run_once(a->loop, more ? 0 : 50) != 0)
            break;
    }
}

/* Emits the records the tailers still hold, and lets the sinks drain in
 * between. Otherwise a full queue would reject the last entry of every file
 * at once. */
static void flush_and_drain(agent *a)
{
    /* One deadline covers all the drains. Reading gets at most three
     * quarters of the time, so the rest is left to send what was read. */
    uint64_t start    = now_mono_ms();
    uint64_t budget   = a->cfg->shutdown.drain_timeout_ms;
    uint64_t deadline = start + budget;
    read_to_the_stop(a, start + budget / 4 * 3);

    for (int round = 0; round < 4; round++) {
        if (watcher_flush(a->watcher) == 0)
            break;
        drain(a, deadline);
    }
    drain(a, deadline);
    watcher_drain_end(a->watcher);
}

/* Sets a fixed mmap threshold for glibc instead of letting it adapt. The
 * sinks' batch and compression buffers (hundreds of KB to several MB, held
 * for one push) make up most of the footprint. An mmap'd block goes back to
 * the kernel when it is freed. A freed brk heap block leaves a hole, and
 * malloc_trim can return memory only from the top of the heap. The dynamic
 * threshold starts at 128 KB and rises to the size of each freed mmap'd
 * block. So after the first batch, all buffers come from the heap, and the
 * footprint only grows, up to the largest batch. 256 KB is larger than every
 * per-record or per-file allocation (bounded by inflight_per_file records),
 * so only the large short-lived buffers are mmap'd. glibc only. */
static void tune_allocator(void)
{
#if defined(__GLIBC__)
    /* An operator's MALLOC_MMAP_THRESHOLD_, applied before main, takes
     * precedence. It is also how this setting is compared with running
     * without it. */
    if (getenv("MALLOC_MMAP_THRESHOLD_"))
        return;
    mallopt(M_MMAP_THRESHOLD, 256 * 1024);
#endif
}

/* Makes every whole page of PT_GNU_RELRO read-only. This segment holds what a
 * position-independent binary relocates at start and never writes again
 * (constant pointer tables, the offset table, constructor lists). A dynamic
 * loader does this, but musl's static start code does not. The first object
 * that dl_iterate_phdr reports is the program. If mprotect fails, the pages
 * stay as they were. */
static int protect_relocated(struct dl_phdr_info *info, size_t size, void *arg)
{
    (void)size;
    (void)arg;
    uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
    for (unsigned i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_GNU_RELRO)
            continue;
        uintptr_t from = (info->dlpi_addr + ph->p_vaddr) & ~(page - 1);
        uintptr_t to   = (info->dlpi_addr + ph->p_vaddr + ph->p_memsz) & ~(page - 1);
        if (to > from)
            (void)mprotect((void *)from, to - from, PROT_READ);
    }
    return 1;
}

int main(int argc, char **argv)
{
    dl_iterate_phdr(protect_relocated, nullptr);
    tune_allocator();
    agent a         = { 0 };
    a.start_real_ns = now_real_ns();
    a.start_mono_ms = now_mono_ms();
    a.sigfd         = -1;
    a.cfg_ifd       = -1;
    a.cp_lock       = -1;
    a.config_path   = DEFAULT_CONFIG_PATH;

    bool explicit_config = false;
    bool check_only      = false;

    int opt;
    /* No short form, because a -C typed instead of -c would start the wrong
     * role. */
    static const struct option LONG_OPTS[] = {
        { "control-plane", no_argument, nullptr, 1000 },
        { 0, 0, 0, 0 },
    };
    while ((opt = getopt_long(argc, argv, "c:td:p:o:b:a:l:Vh", LONG_OPTS, nullptr)) != -1) {
        switch (opt) {
        case 'c':
            a.config_path   = optarg;
            explicit_config = true;
            break;
        case 't':
            check_only = true;
            break;
        case 'd':
            a.ov.pods_dir = optarg;
            break;
        case 'p':
            a.ov.positions = optarg;
            break;
        case 'o':
            a.ov.output = optarg;
            break;
        case 'b':
            if (strcmp(optarg, "end") == 0) {
                a.ov.start_at_end = true;
            } else if (strcmp(optarg, "start") == 0 || strcmp(optarg, "beginning") == 0) {
                a.ov.start_at_end = false;
            } else {
                fprintf(stderr, "-b takes 'end' or 'beginning', not '%s'\n", optarg);
                return 2;
            }
            a.ov.have_start = true;
            break;
        case 'a':
            a.ov.listen = optarg;
            break;
        case 'l':
            if (!log_level_from_name(optarg, &a.ov.level)) {
                fprintf(stderr, "unknown log level: %s\n", optarg);
                return 2;
            }
            a.ov.have_level = true;
            log_set_level(a.ov.level);
            break;
        case 1000:
            a.control_plane = true;
            break;
        case 'V':
            printf("%s\n", LOGAGENT_VERSION);
            return 0;
        case 'h':
            usage(stdout, argv[0]);
            return 0;
        default:
            usage(stderr, argv[0]);
            return 2;
        }
    }

    char err[CONFIG_ERROR_MAX] = { 0 };

    if (check_only) {
        config *c = config_load(a.config_path, err, sizeof(err));
        if (!c) {
            fprintf(stderr, "%s: %s\n", a.config_path, err);
            return 1;
        }
        apply_overrides(c, &a.ov);
        if (a.control_plane && !control_plane_config_ok(c, err, sizeof(err))) {
            fprintf(stderr, "%s: %s\n", a.config_path, err);
            config_free(c);
            return 1;
        }
        if (a.control_plane)
            printf("%s: ok -- control plane, serving %s\n", a.config_path,
                   c->control_plane.listen);
        else
            printf("%s: ok -- %u sink(s), %u route(s), reading %s\n", a.config_path,
                   c->sink_count, c->routes.count, c->input.pods_dir);
        config_free(c);
        return 0;
    }

    a.loop = loop_new();
    if (!a.loop)
        return 1;

    /* Both roles use the same metric families. A role label on every series
     * separates them without matching pod names. */
    metrics_global_label("role", a.control_plane ? "control_plane" : "agent");
    register_metrics(&a);

    int rc = 1;
    if (setup_signals(&a) != 0)
        goto out;
    gauge_files_open();

    a.cfg = load_config(a.config_path, explicit_config, &a.config_from_file, err, sizeof(err));
    if (!a.cfg) {
        log_error("%s: %s", a.config_path, err);
        goto out;
    }
    apply_overrides(a.cfg, &a.ov);
    log_set_level(a.cfg->telemetry.level);
    metric_set(a.m.config_hash[0], config_identity(a.cfg));
    /* Called after the log level is set, so that its messages about the
     * counter follow that level. */
    register_instruction_metric(&a);

    if (a.control_plane) {
        rc = run_control_plane(&a);
        goto out;
    }

    log_info("logagent %s starting (config: %s, pods: %s)", LOGAGENT_VERSION, a.config_path,
             a.cfg->input.pods_dir);

    /* Check before anything reads or writes there. A missing directory then
     * causes one clear error, instead of a failed write and a sandbox
     * denial. */
    char cperr[PATH_MAX + 64];
    if (!checkpoint_dir_usable(a.cfg->checkpoint.path, cperr, sizeof(cperr))) {
        log_error("checkpoint: %s; checkpoint.path %s needs a directory the agent can write in, "
                  "such as a volume mounted there",
                  cperr, a.cfg->checkpoint.path);
        goto out;
    }

    want_descriptors(a.cfg, false);

    if (!hold_the_positions(&a)) {
        rc = 0;
        goto out;
    }
    a.cp = checkpoint_open(a.cfg->checkpoint.path);
    if (!a.cp)
        goto out;
    checkpoint_gc(a.cp, a.cfg->input.pods_dir);
    checkpoint_owe_later_copies(a.cp);

    if (!build_sinks(&a))
        goto out;

    a.pipe = pipeline_new();
    if (!a.pipe)
        goto out;
    pipeline_set_clock(a.pipe, a.loop);
    pipeline_configure(a.pipe, a.cfg, a.sinks, a.sink_count);
    pipeline_set_self(a.pipe, getenv("POD_NAMESPACE"), getenv("POD_NAME"));

    /* Start the listener and enter the sandbox before waiting for the first
     * pod list. Probes then get a response during the wait. Entering the
     * sandbox also starts the resolver thread (conn.h). Without that thread, a
     * lookup during the wait would block the loop. Anything opened after this
     * point is also opened at run time, and the policy allows it. */
    const http_server_config tcfg = {
        .listen    = a.cfg->telemetry.listen,
        .ready     = is_ready,
        .ready_ud  = &a,
        .sample    = sample_gauges,
        .sample_ud = &a,
        .what      = "/metrics, /healthz and /readyz",
        .name      = "telemetry",
    };
    a.server = http_server_start_cfg(a.loop, &tcfg);
    if (!a.server)
        goto out;
    if (!enter_sandbox(&a))
        goto out;

    /* Pod metadata, from the apiserver or a control plane. Files whose filter
     * uses a label that the cache cannot resolve yet are set aside. Later
     * they are read from the position where they would have started. */
    if (a.cfg->enrich.kubernetes && !getenv("NODE_NAME")) {
        /* Not an error. Outside a cluster, or in a test, there is no node and
         * no apiserver. The agent sends records with only the metadata that
         * the file paths contain. */
        log_info("pod metadata is off: $NODE_NAME is not set, so there is no node whose pods "
                 "to watch");
    } else if (a.cfg->enrich.kubernetes) {
        k8s_config kcfg = {
            .node               = getenv("NODE_NAME"),
            .endpoint           = a.cfg->enrich.endpoint,
            .ca_file            = a.cfg->enrich.ca_file,
            .token_file         = a.cfg->enrich.token_file,
            .insecure           = a.cfg->enrich.insecure,
            .plaintext          = a.cfg->enrich.plaintext,
            .resync_ms          = a.cfg->enrich.resync_ms,
            .max_labels_per_pod = a.cfg->enrich.max_labels_per_pod,
            .keep_first    = a.cfg->enrich.keep_first,
            .max_pods           = config_max_pods(a.cfg, false),
            .namespaces         = a.cfg->enrich.namespaces,
        };
        if (a.cfg->enrich.source == POD_SOURCE_CONTROL_PLANE) {
            char token[512] = { 0 };
            if (a.cfg->enrich.control_plane.token_file &&
                !read_secret(a.cfg->enrich.control_plane.token_file, token, sizeof(token)))
                goto out;

            cpclient_config ccfg = {
                .endpoint           = a.cfg->enrich.control_plane.endpoint,
                .node               = getenv("NODE_NAME"),
                .token              = token[0] ? token : nullptr,
                .token_file         = a.cfg->enrich.control_plane.token_file,
                .max_labels_per_pod = a.cfg->enrich.max_labels_per_pod,
            .keep_first    = a.cfg->enrich.keep_first,
                .max_pods           = config_max_pods(a.cfg, false),
                .reconnect_min_ms   = a.cfg->enrich.control_plane.reconnect_min_ms,
                .reconnect_max_ms   = a.cfg->enrich.control_plane.reconnect_max_ms,
                .on_override        = on_override_pushed,
                .on_override_ud     = &a,
                .on_logconfig       = on_logconfig_pushed,
                .on_logconfig_ud    = &a,
            };

            /* Apply the last run's documents first (see overlay_recall()). */
            overlay_path_from(&a);
            ccfg.override_rv = overlay_recall(&a);
            logconfig_path_from(&a);
            ccfg.logconfig_rv = logconfig_recall(&a);

            a.cpc = cpclient_new(a.loop, &ccfg);
            if (a.cpc)
                cpclient_pod_meta(a.cpc, &a.meta);
        } else {
            a.k8s = k8s_new(a.loop, &kcfg);
            if (a.k8s)
                k8s_pod_meta(a.k8s, &a.meta);
            /* Without the namespace watch, the agent behaves as if it could
             * not reach the apiserver for namespaces. Files whose rules use a
             * namespace label stay unread. */
            if (a.k8s && a.cfg->enrich.namespaces)
                a.ns_watch = namespaces_watch_new(&a);
        }

        if (a.k8s || a.cpc) {
            pipeline_set_pod_meta(a.pipe, &a.meta);

            /* A deleted pod's labels are kept while its files are read. The
             * pods saved by the last run are loaded before anything is
             * listed. */
            podcache *pc = podsrc_cache(&a);
            if (pc)
                podcache_set_in_use(pc, pod_files_read, &a);
            pods_path_from(&a);
            pods_recall(&a);

            /* Wait briefly for the first pod list. Otherwise a container's
             * first records go to "unknown", in metrics and as a separate Loki
             * stream. The wait has a limit and is never fatal. SIGTERM ends
             * it, because the kubelet's grace period starts at SIGTERM. */
            uint64_t deadline = now_mono_ms() + a.cfg->enrich.startup_grace_ms;
            while (!podsrc_ready(&a) && now_mono_ms() < deadline && !loop_stopping(a.loop)) {
                podsrc_tick(&a, now_mono_ms());
                if (loop_run_once(a.loop, 20) != 0)
                    break;
            }
            if (!podsrc_ready(&a)) {
                log_info("kubernetes: no pod list after %llums; starting without it, with what "
                         "the last run knew of its pods",
                         (unsigned long long)a.cfg->enrich.startup_grace_ms);
                podcache_know_recalled(podsrc_cache(&a));
            }
        }
    }

    /* Without pod metadata, a label filter keeps its files unread at their
     * positions. Log a warning, because otherwise the filter collects nothing
     * and nothing explains why. */
    if (pipeline_needs_pod_metadata(a.pipe) && !pipeline_has_pod_metadata(a.pipe))
        log_warn("the configuration matches on pod labels or annotations, but pod metadata is "
                 "not available (enrich.kubernetes is off, or $NODE_NAME is unset): affected "
                 "files are held unread (see logagent_files_deferred) and routing rules that "
                 "need metadata will not match");
    if (a.cfg->enrich.field_count && !pipeline_has_pod_metadata(a.pipe))
        log_warn("enrich.fields reads the pods' labels and annotations, but pod metadata is not "
                 "available ($NODE_NAME is unset): no record carries those fields, and a sink "
                 "that takes its tenant from one sends every record under its tenant");

    watcher_config wcfg;
    watcher_config_from(&a, a.cfg, &wcfg);

    a.watcher = watcher_new(a.loop, &wcfg, a.cp, pipeline_emit, a.pipe);
    if (!a.watcher)
        goto out;
    watcher_set_multiline(a.watcher, pipeline_multiline, a.pipe);
    watcher_set_room(a.watcher, pipeline_room, a.pipe);
    watcher_set_stall(a.watcher, pipeline_stall, a.pipe);

    /* Record the starting positions before anything is read, so that a
     * crash seconds after start still resumes instead of skipping ahead. */
    watcher_checkpoint(a.watcher);

    /* Watch even on the built-in defaults, so that a file that appears is
     * read. */
    setup_config_watch(&a);
    /* A change made between reading the file and starting the watch (lock
     * wait, pod list, first scan) would otherwise not be applied until the
     * next change. */
    if (config_moved_on(&a)) {
        log_info("config: %s changed while this agent started; reading it again",
                 a.config_path);
        schedule_reload(&a);
    }

    a.housekeeping_ms  = housekeeping_period();
    a.checkpoint_timer = loop_timer_add(a.loop, a.cfg->checkpoint.interval_ms,
                                        a.cfg->checkpoint.interval_ms, on_checkpoint_timer, &a);
    if (!a.checkpoint_timer)
        goto out;

    a.tick_bound = loop_timer_new(a.loop, nullptr, nullptr);
    loop_set_work(a.loop, agent_work, &a);

    /* Not ready if a stop arrived during startup, because the drain starts
     * at once. */
    a.ready = !loop_stopping(a.loop);
    log_info("tracking %u file(s)", watcher_source_count(a.watcher));
    rc = loop_run(a.loop) == 0 ? 0 : 1;

    /* Shut down in order: finish any half-assembled entries, let the sinks
     * send the records already queued, then write the final positions. */
    flush_and_drain(&a);
    watcher_checkpoint(a.watcher);
    pods_remember(&a, UINT64_MAX);
    log_info("logagent stopped");

out:
    /* Free the control-plane server before the objects it uses. */
    cpserver_free(a.cps);
    k8s_free(a.lc_watch);
    k8s_free(a.ns_watch);
    lcstore_free(a.lc);
    cpstore_free(a.store);
    cpstore_free(a.agent_cfg);
    cpclient_free(a.cpc);
    k8s_free(a.k8s);
    watcher_free(a.watcher);
    pipeline_free(a.pipe);
    /* Free the documents after the pipeline, which uses their tables. */
    config_overlay_free(a.overlay);
    config_logconfig_free(a.logconfig);
    for (unsigned i = 0; i < a.retiring_count; i++)
        free_sink(a.retiring[i].s, a.retiring[i].lane);
    for (unsigned i = 0; i < a.sink_count; i++)
        free_sink(a.sinks[i], a.lane_of[i]);
    sandbox_policy_free(&a.sandbox);
    http_server_stop(a.server);
    checkpoint_close(a.cp);
    if (a.cp_lock >= 0)
        close(a.cp_lock);
    if (a.cfg_ifd >= 0) {
        loop_del_fd(a.loop, a.cfg_ifd);
        close(a.cfg_ifd);
    }
    if (a.sigfd >= 0) {
        loop_del_fd(a.loop, a.sigfd);
        close(a.sigfd);
    }
    conn_resolver_stop();
    loop_free(a.loop);
    gauge_files_close();
    cpustat_free();
    config_free(a.cfg);
    gzip_shared_free();
    lz4_shared_free();
    stream_window_free();
    conn_crypto_free();
    glob_cache_free();
    metrics_reset();
    log_shutdown();
    return rc;
}
