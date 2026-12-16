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

/* Out of the sorted block above because it is not portable: glibc only,
 * for malloc_trim() in on_checkpoint_timer(). */
#if defined(__GLIBC__)
#include <malloc.h>
#endif

#include <getopt.h>

#include "checkpoint.h"
#include "cpclient.h"
#include "cpserver.h"
#include "cpui.h"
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

/* A ConfigMap update arrives as a burst of inotify events; wait for it to
 * settle before reading the file, or we would read it mid-swap. */
static constexpr unsigned RELOAD_DEBOUNCE_MS = 500u;

/* A floor under how often pod metadata arriving may trigger a rescan. */
static constexpr unsigned META_POKE_MIN_MS = 1000u;

/* A floor under how often the pod cache is written down, and a ceiling on
 * what is read back: an agent's node's pods, and as many deleted ones, at the
 * most each may keep of labels and annotations. */
static constexpr unsigned PODS_SAVE_MIN_MS  = 1000u;
static constexpr size_t   PODS_RECALL_BYTES = (size_t)16 << 20;

/* Settings the command line can override. They are re-applied after every
 * reload, so a flag always wins over the file -- which is what someone
 * debugging with "-l debug" expects. */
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

/* What the lanes of a sink with more than one batch in flight are made from:
 * the configuration the sink was made under, held for as long as the sink
 * lives, and its place in that configuration's list. A reload that keeps the
 * sink moves both to the configuration that replaces it; one that removes or
 * replaces the sink leaves them be, so that the lanes it opens while it
 * delivers what it holds are made with the settings it was made with. */
typedef struct {
    agent   *a;
    config  *cfg; /* held: config_hold() */
    uint32_t which;
} sink_lane;

/* A sink a reload removed or replaced, still delivering what it held: see
 * retire_sink(). */
typedef struct {
    sink      *s;
    sink_lane *lane;       /* nullptr for a sink without lanes */
    bool       replaced;   /* a sink of its name took its place */
    uint64_t   failing_ms; /* since when its destination has taken nothing; 0 while it takes */
    uint64_t   taken;      /* sink_taken() when last looked at */
    uint64_t   stalled_ms; /* loop_stalled_ms() when last looked at */
} retiring_sink;

/* What a reload does to the sinks: decided, and everything about them that
 * can fail done, before anything changes. See plan_sinks(). */
typedef struct {
    /* Per sink of the new configuration: the running sink it keeps, or -1
     * for one made new -- and then the setting that changed, or nullptr for
     * a sink that is added. */
    int         from[CONFIG_MAX_SINKS];
    const char *what[CONFIG_MAX_SINKS];
    sink       *made[CONFIG_MAX_SINKS];
    sink_lane  *lane[CONFIG_MAX_SINKS];
    /* Per running sink: whether one of the new configuration keeps it. */
    bool kept[CONFIG_MAX_SINKS];
    /* Whether every running sink's name has the same place in the new list,
     * so that sinks named by their places -- the bitmasks a document from the
     * control plane was bound to -- still name the same sinks. */
    bool same_places;
    /* The documents from the control plane, bound under the new
     * configuration; nullptr, with why in the *_err beside it, when that
     * failed. */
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
    bool         settled_seen; /* documents_settled() when last looked */
    uint64_t     meta_poke_ms;
    k8s         *k8s;
    k8s         *ns_watch; /* the cluster's namespaces, into the same cache */
    cpclient    *cpc; /* the other way to fill the same cache */
    cpserver    *cps; /* control-plane mode only */
    cpstore     *store; /* control-plane mode only: the override document */
    cpstore     *agent_cfg; /* control-plane mode only: the DaemonSet's ConfigMap, read-only */
    /* The names a pod keeps before its others could not be told to whoever
     * holds the pods, for want of memory: told again at the next tick. */
    bool         keep_untold;
    lcstore     *lc;       /* control-plane mode only: the LogConfig resources */
    k8s         *lc_watch; /* control-plane mode only: the watch feeding them */
    metric      *m_lc_available;
    cpui        *ui;    /* control-plane mode only: the web interface */
    bool         control_plane;
    pod_meta     meta;

    /* Routing rules pushed from the control plane, and the file they are
     * remembered in between runs. Both are empty in apiserver mode: overrides
     * exist exactly when the thing that pushes them does. */
    config_overlay *overlay;
    char            overlay_path[512];
    uint64_t        overlay_rv; /* the version it was remembered at */
    bool            overlay_unsaved; /* in force, and its writing down failed */

    /* The compiled LogConfig document, with the overlay's exact lifecycle:
     * pushed whole, refused whole, remembered beside the checkpoint. A
     * different slot because it is a different document -- one belongs to the
     * operators, one is compiled from the teams' resources -- and clearing
     * one must never touch the other. */
    config_logconfig *logconfig;
    char              logconfig_path[512];
    uint64_t          logconfig_rv;
    bool              logconfig_unsaved;

    /* The pod cache, written down beside the checkpoint whenever it changes,
     * so that a pod deleted across a restart is still known for its files. */
    char     pods_path[512];
    uint32_t pods_gen_saved;
    uint64_t pods_saved_ms;
    /* When a document whose writing down failed is tried again: at the
     * checkpoint's own interval, as the positions beside them are. */
    uint64_t pods_retry_ms;
    uint64_t docs_retry_ms;

    const char *config_path;
    char        config_name[NAME_MAX + 1]; /* basename, to filter directory events */
    bool        config_from_file;
    overrides   ov;

    sink      *sinks[CONFIG_MAX_SINKS];
    unsigned   sink_count;
    sink_lane *lane_of[CONFIG_MAX_SINKS]; /* nullptr for a sink without lanes */
    /* Sinks a reload removed or replaced, delivering what they held: at most
     * as many as the agent may have, which a reload that would retire more
     * is refused for. */
    retiring_sink retiring[CONFIG_MAX_SINKS];
    unsigned      retiring_count;

    /* The sandbox put in force at startup, which a reload's new sinks are
     * held to: its rules can only ever narrow. */
    sandbox_policy sandbox;
    bool           landlock; /* whether Landlock rules are in force at all */

    int         sigfd;
    int         cfg_ifd;
    int         cp_lock; /* see checkpoint_lock_open */
    loop_timer *reload_timer;
    loop_timer *checkpoint_timer;
    loop_timer *tick_bound; /* callback-less: bounds the sleep to the ticks' nearest deadline */
    uint64_t    checkpoint_ticks;
    uint64_t    housekeeping_ms; /* see housekeeping_period() */
    uint64_t    start_mono_ms;
#if defined(__GLIBC__)
    /* Whether the sink queues have been deep since the last drain-triggered
     * trim, and when that trim last ran -- see trim_after_drain. Glibc only,
     * like the trim itself: musl returns memory on its own. */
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
        /* What is in force, as a number: the file, and on an agent the
         * override document and the LogConfig one. See document_identity(). */
        metric *config_hash[3];
        metric *reloads;
        metric *reload_errors;
        metric *reload_ok;
        metric *reload_refused[4]; /* by reload_cause */
        metric *live_bytes;
        metric *live_records;
        metric *overlay_rules;
        metric *overlay_errors;
        /* Whether the document last given is out of force: the overrides,
         * and the LogConfig document. See document_given(). */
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

/* What a text in force is, as a number a gauge can carry: 48 bits of its
 * hash, which a float64 holds exactly, and zero for no text at all. Two
 * processes on the same text say the same number, which is all it is for --
 * it names nothing, and a fleet whose agents say more than one of it has
 * agents on different texts. */
static uint64_t document_identity(const char *text, size_t len)
{
    if (!len)
        return 0;
    uint64_t id = fnv1a64(text, len) >> 16;
    return id ? id : 1;
}

/* The same of the configuration file, which is hashed where it is parsed. */
static uint64_t config_identity(const config *c)
{
    if (!c->text_len)
        return 0;
    return c->text_hash >> 16 ? c->text_hash >> 16 : 1;
}

/* The two documents a control plane sends, as the metrics name them. */
enum { DOC_OVERRIDES, DOC_LOGCONFIG };

/* Whether the document the agent was just given -- sent by the control
 * plane, or kept from the run before -- is in force, said until the next one
 * is given. A refusal is counted where it happens, once; the agent goes on
 * running the rules it had for as long as the document stands, and whoever
 * looks later than the count rose sees it here. */
static bool document_given(agent *a, int document, bool in_force)
{
    metric_set(a->m.document_refused[document], !in_force);
    return in_force;
}

/* The same of the two documents a control plane sends, as they are in force
 * now: asked wherever one is put in force or taken out of it. */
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

/* How many pods this process's cache holds. Set in the configuration, it is
 * whatever the operator said. Unset, the role decides: an agent watches one
 * node, a control plane watches every node there is, and the ceiling exists
 * to stop a runaway rather than to budget for a healthy cluster. */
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

/* Loads the configuration file if there is one. A missing file at the default
 * path is not an error -- the built-in defaults are a working configuration --
 * but a missing file that was asked for by name is. */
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

/* Whether the rules in force are ones to decide by: always without a
 * control plane, and with one once it has said in this run what its
 * documents are (cpclient_documents_in_force). */
static bool documents_settled(const agent *a)
{
    return !a->cpc || cpclient_documents_in_force(a->cpc);
}

/* Whether whatever says which pods are here -- the apiserver or a control
 * plane -- has said it in this run; without either, there is nothing to
 * wait for. */
static bool pods_listed(const agent *a)
{
    const podcache *pc = podsrc_cache(a);
    return !pc || podcache_synced(pc);
}

/* Whether what is known of a pod is only what the last run wrote down. */
static bool pod_recalled_only(const agent *a, const pod_identity *id)
{
    const podcache *pc = podsrc_cache(a);
    return pc && podcache_recalled_only(pc, id);
}

/* The watcher's two questions about a file, asked of the pipeline. Rules
 * nobody has said still hold -- recalled from disk, or the configured ones
 * alone where a document could not be read -- discard nothing: a file they
 * would not collect, or would not deliver anything from, waits as a file
 * whose pod metadata is not known yet does, its position kept. Read under
 * them, its records would be dropped; decided by them, its position would be
 * replaced by a mark, and when the control plane's documents then let the
 * file be read, reading would start at its end. Either way every line
 * written while the agent was down would be gone. A file they deliver from
 * is read, each record routed by them, as routing never waits.
 *
 * And before the pods are listed, a file whose records nothing would deliver
 * now, while a rule that could is waiting on its pod's labels, waits too:
 * read, its records would fall past that rule to a drop or off the table --
 * the lines its pod wrote while the agent was down, routed as if it had no
 * labels. One that a rule behind delivers from is read once
 * enrich.kubernetes.startup_grace is over, as enrichment never blocks: its
 * records go where the rules send a pod with no labels -- or, for a pod the
 * last run knew, where they send a pod with the labels it knew
 * (podcache_know_recalled). What the last run knew discards nothing either:
 * a file of such a pod that it would not collect, or would deliver nothing
 * from, waits for the list as one under unsettled rules does. What no label
 * could change is decided at once, as ever. */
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

/* How long the log of a container instance that has ended waits at its end
 * for the pod's status to say how it ended, before it goes without the
 * record of that (input.termination_records). */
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
        /* Off is a real setting, and a nullptr callback is the whole of it: the
         * watcher needs no flag to go with it. */
        .routes_nowhere    = cfg->input.skip_unrouted ? file_routes_nowhere : nullptr,
        .routes_nowhere_ud = a,
        .self_fds          = { STDOUT_FILENO, STDERR_FILENO },
        .self_fd_count     = 2,
    };
    /* Any sink writing to a local file goes on the same list. Pointing one at
     * a path inside the log tree is a configuration mistake, but it is one
     * that would otherwise amplify without bound rather than merely duplicate. */
    for (unsigned i = 0; i < a->sink_count && out->self_fd_count < _Countof(out->self_fds);
         i++) {
        int fd = sink_local_fd(a->sinks[i]);
        if (fd >= 0)
            out->self_fds[out->self_fd_count++] = fd;
    }
    /* A sink a reload removed still writes what it holds. */
    for (unsigned i = 0;
         i < a->retiring_count && out->self_fd_count < _Countof(out->self_fds); i++) {
        int fd = sink_local_fd(a->retiring[i].s);
        if (fd >= 0)
            out->self_fds[out->self_fd_count++] = fd;
    }
}

static bool plan_sinks(agent *a, config *next, sink_plan *p, char *err, size_t errcap);
static bool commit_sinks(agent *a, const config *old, sink_plan *p);
static void install_documents(agent *a, sink_plan *p);
static void plan_free(sink_plan *p);
static void sink_names(const config *c, char *out, size_t cap);

static void want_descriptors(const config *c, bool control_plane);

static config *reload_load(agent *a, char *err, size_t errcap, bool *again);

/* Why a reload was refused: the `cause` of logagent_config_reload_refused,
 * and what there is to do about it -- mend the file, restart the process,
 * or wait for what is in force to let it in. */
typedef enum {
    RELOAD_INVALID,        /* the file does not load: it does not parse, or says what may not be */
    RELOAD_RESTART_NEEDED, /* it changes what only a start can set */
    RELOAD_CONFLICT,       /* it does not fit what is in force: sinks still delivering what an
                            * earlier reload left them, pushed rules that would not apply under it */
    RELOAD_UNREADABLE,     /* the sandbox does not let the process read the file */
    RELOAD_CAUSES
} reload_cause;

/* A reload that was refused: counted, and standing -- the process runs on
 * a configuration older than the file -- until one is applied. */
static void reload_refused(agent *a, reload_cause cause)
{
    metric_inc(a->m.reload_errors);
    metric_set(a->m.reload_ok, 0);
    for (unsigned i = 0; i < RELOAD_CAUSES; i++)
        metric_set(a->m.reload_refused[i], i == (unsigned)cause);
}

/* The file is one the process runs on, or could start from: what a refusal
 * said is over. */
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

/* The names a pod keeps before its others (the configuration's
 * enrich.keep_first), told to whoever holds the pods; the namespaces are
 * listed again with them, a namespace's labels being kept by the same
 * names. With no memory for the names the old ones stay, and the next tick
 * tells them again. Whether they changed. */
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

    /* Running on built-in defaults, there is nothing to reload -- unless a
     * file has appeared since startup, which is worth picking up. In either
     * role. */
    if (!a->config_from_file && access(a->config_path, R_OK) != 0) {
        log_info("no configuration file at %s; nothing to reload", a->config_path);
        return;
    }
    /* A file whose directory did not exist when the sandbox was made is
     * one this process may not read: no rule could be made for it. */
    if (a->landlock && !sandbox_relaxed() &&
        !sandbox_policy_covers(&a->sandbox, a->config_path, SANDBOX_READ)) {
        log_error("reload: %s is not where the sandbox let this %s read when it started -- "
                  "its directory did not exist then; restart it to read the file (keeping the "
                  "running configuration)",
                  a->config_path, a->control_plane ? "control plane" : "agent");
        reload_refused(a, RELOAD_UNREADABLE);
        return;
    }

    /* A control plane has nothing to reload. Its listener, its subscriber
     * table and its apiserver client are all built once, and every setting
     * behind them is on config_reload_ok's refusal list -- so a reload here
     * could only ever be refused or do nothing.
     *
     * Saying so and stopping is also the only safe thing: everything below
     * reconfigures parts this mode never built, starting with a pipeline that
     * is nullptr. SIGHUP is delivered in both modes, so this is reachable with
     * one signal. */
    if (a->control_plane) {
        /* The log level is the one setting that touches nothing this mode
         * lacks, and it is the one an operator reaches for on a control
         * plane that is misbehaving. */
        bool    again   = false;
        config *cp_next = reload_load(a, err, sizeof(err), &again);
        if (again)
            return;
        if (!cp_next) {
            /* Said and counted as an agent's is: the file this replica would
             * start from is broken, and the next restart -- a rollout, an
             * eviction -- is a control plane that does not come up. */
            log_error("reload: %s (keeping the running configuration)", err);
            reload_refused(a, RELOAD_INVALID);
            return;
        }
        /* The command line still wins: -l keeps overriding the file's level
         * across reloads here as it does in the agent. */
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

    /* Everything that can refuse the reload, before anything changes: a
     * reload is applied whole or refused whole. */
    sink_plan plan    = {};
    bool      startup = !config_reload_ok(a->cfg, next, err, sizeof(err));
    if (startup || !plan_sinks(a, next, &plan, err, sizeof(err))) {
        log_error("reload refused: %s", err);
        reload_refused(a, startup ? RELOAD_RESTART_NEEDED : RELOAD_CONFLICT);
        plan_free(&plan);
        config_free(next);
        return;
    }

    /* Point everything at the new configuration before releasing the old one.
     * Sources cache their multiline rule, which lives in the old arena; the
     * generation change is what makes them re-resolve instead of following a
     * pointer into freed memory.
     *
     * Everything that holds anything of the configuration's has to be named
     * here. The failure is silent and it is not a crash for a long time: a
     * component keeps reading bytes that were freed and still read correctly,
     * until the allocator hands them to somebody else. A sink's lanes hold
     * the configuration they are made from themselves (sink_lane). */
    config  *old         = a->cfg;
    uint64_t old_cp_ms   = old->checkpoint.interval_ms;
    if (next->input.max_open_files > old->input.max_open_files)
        want_descriptors(next, false); /* before the scan below opens more */
    a->cfg               = next;
    a->config_from_file  = true;
    bool     sinks_moved = commit_sinks(a, old, &plan);
    pipeline_configure(a->pipe, next, a->sinks, a->sink_count);
    log_set_level(next->telemetry.level);
    install_documents(a, &plan);

    if (a->watcher) {
        watcher_config wcfg;
        watcher_config_from(a, next, &wcfg);
        watcher_reconfigure(a->watcher, &wcfg);
        /* A changed filter or route table can flip whether a live file is
         * worth reading; without this the flip waits for the next periodic
         * scan. */
        watcher_scan(a->watcher);
    }
    if (next->checkpoint.interval_ms != old_cp_ms && a->checkpoint_timer) {
        loop_timer_cancel(a->loop, a->checkpoint_timer);
        a->checkpoint_timer = loop_timer_add(a->loop, next->checkpoint.interval_ms,
                                             next->checkpoint.interval_ms, on_checkpoint_timer, a);
    }
    /* The control plane offers what it hears the agents have. */
    if (sinks_moved && a->cpc) {
        char names[256];
        sink_names(next, names, sizeof(names));
        cpclient_set_sinks(a->cpc, names);
    }
    /* A pod with more labels or annotations than fit keeps the ones the
     * configuration reads by name before any other, and those are now
     * these: the pods held are read again to be stored keeping them, or a
     * pod that names its sinks by one but had it cut is routed as if it
     * named none. */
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
    a->reload_timer = nullptr; /* one-shot: the loop has already cancelled it */
    reload_config(a);
}

static void schedule_reload(agent *a)
{
    if (a->reload_timer)
        loop_timer_cancel(a->loop, a->reload_timer);
    a->reload_timer = loop_timer_add(a->loop, RELOAD_DEBOUNCE_MS, 0, on_reload_timer, a);
    if (!a->reload_timer)
        reload_config(a); /* no timer available: just do it now */
}

/* Whether the configuration file was touched since the events were last
 * read, reading them. */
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
            break; /* EAGAIN: drained */
        }

        for (char *p = buffer; p < buffer + n;) {
            const struct inotify_event *e = (const struct inotify_event *)(void *)p;
            /* The watch is on a directory, which may hold other files -- a
             * sink writing there must not look like a configuration change.
             * "..data" is the symlink Kubernetes swaps to publish a new
             * ConfigMap, and is the event that actually matters in a pod. */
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

/* The configuration file as a reload reads it. What is touched before the
 * read is in what it reads; what is touched during it or after may be the
 * rest of a file being written -- truncated, and then written, with the
 * debounce running out in between -- and the reload is tried again once the
 * writing settles: *again, and nullptr. */
static config *reload_load(agent *a, char *err, size_t errcap, bool *again)
{
    /* A reload waiting out the debounce would read what this one reads. */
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

/* Watches the *directory* holding the configuration file, not the file itself.
 * Kubernetes updates a mounted ConfigMap by writing a new directory and moving
 * the "..data" symlink over, so the file we opened is never modified in place
 * and a watch on it would never fire. A file nested in the ConfigMap is named
 * through a directory that is itself replaced, so the watch is on the mount,
 * where the swap happens (sandbox_lasting_dir). */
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
        /* The built-in defaults, and no directory for a file to appear in:
         * one made there later is also outside the sandbox. */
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

/* Whether the configuration file is another than the one this process
 * started from: one changed, or put there, since it was read. */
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

/* Every file the agent tails is a descriptor, and input.max_open_files says
 * how many it may tail; every agent subscribed to a control plane is one,
 * and control_plane.max_subscribers says how many may be. The kernel has a
 * number of its own for the process, and a container runtime's default can
 * be the smaller. Asked for up front, as far as the hard limit goes, and
 * again by a reload that raises it -- and said, when that is not far enough,
 * because what happens otherwise is an open() or an accept() that fails on
 * the busiest day: a file that is then not read, an agent left without
 * metadata, and the positions file the next write of which needs a
 * descriptor too. The margin is for everything else: connections, the
 * positions file, the listeners, inotify. */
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

/* One lane of a sink that keeps several batches in flight, made when the load
 * wants it -- which may be days and several reloads after the sink was made
 * -- from the settings the sink was made with: see sink_lane. */
static sink *make_lane(void *ud)
{
    const sink_lane *of  = ud;
    sink_config      one = sink_lane_config(&of->cfg->sinks[of->which]);
    return make_sink(of->a, &one);
}

/* The sink for cfg->sinks[which]: the sink itself for one batch in flight,
 * and lanes of it in front for more, with *lane then what they are made
 * from. Nothing is left behind when it cannot be made. */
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

/* Tears a sink down -- what it still holds goes as s->leaving says -- and
 * lets go of what its lanes were made from. */
static void free_sink(sink *s, sink_lane *lane)
{
    sink_destroy(s);
    if (lane) {
        config_free(lane->cfg);
        free(lane);
    }
}

/* Allowed, and worth saying once for each sink made: a file can have no more
 * than inflight_per_file lines unacknowledged, so that is the most of one
 * file that can be on its way to a sink. Many containers fill a sink's
 * batches between them; one that is alone in logging cannot, and is read at
 * this many lines for each round trip to the sink whatever the batch size and
 * the number in flight say. */
static void warn_inflight(const config *cfg, const sink_config *sc)
{
    /* Not of a sink that writes each record as it gets it: there is no batch
     * for a file to fail to fill. */
    if (strcmp(sc->type, "stdout") == 0)
        return;
    /* What a file is held to is the power of two at or above what was asked
     * for: the count is kept in a ring. */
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

/* Allowed too, and the server's to say: Loki takes 15 label names on a
 * stream unless its max_label_names_per_series says another number, and
 * refuses the whole push that holds a stream with more. A sink's labels,
 * label_fields, cluster and static_labels can come to 22. */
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

/* The sinks' names, comma-separated, as the control plane is told them. */
static void sink_names(const config *c, char *out, size_t cap)
{
    if (cap)
        out[0] = '\0';
    for (uint32_t i = 0; i < c->sink_count; i++) {
        size_t at = strlen(out);
        snprintf(out + at, cap - at, "%s%s", at ? "," : "", c->sinks[i].name);
    }
}

static sink *active_sink_named(const agent *a, const char *name)
{
    for (unsigned i = 0; i < a->sink_count; i++)
        if (strcmp(a->sinks[i]->name, name) == 0)
            return a->sinks[i];
    return nullptr;
}

/* The gauges of each sink name: what the sink of that name holds, with what
 * the sinks a reload retired under it still hold -- one set of series, which
 * a replaced sink's batches, waiting out shutdown.drain_timeout on a
 * destination that will not take them, are part of. The sink in force is
 * added last: a lanes sink's in-flight gauge is its own. */
static void sample_sink_gauges(agent *a, uint64_t now)
{
    for (unsigned i = 0; i < a->sink_count; i++) {
        sink_gauges g = { 0 };
        for (unsigned j = 0; j < a->retiring_count; j++)
            if (strcmp(a->retiring[j].s->name, a->sinks[i]->name) == 0)
                sink_gauges_add(a->retiring[j].s, now, &g);
        sink_gauges_add(a->sinks[i], now, &g);
        sink_gauges_set(a->sinks[i], &g);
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
        sink_gauges g = { 0 };
        for (unsigned j = i; j < a->retiring_count; j++)
            if (strcmp(a->retiring[j].s->name, s->name) == 0)
                sink_gauges_add(a->retiring[j].s, now, &g);
        sink_gauges_set(s, &g);
    }
}

/* --------------------------------------------------------- sink reloads --
 *
 * A reload keeps a sink whose settings are the same in every respect
 * (config_sink_same), makes one that is added, and replaces one whose
 * settings changed by a sink made from the new ones. A sink removed or
 * replaced is not torn down with what it holds: it retires -- it is asked to
 * send what it has, at once and on every tick after, and it is driven like
 * any other sink until it holds nothing, when it is closed. A replaced sink
 * hands its queue to the sink that takes its place first, so the new
 * settings take everything not yet started on, and sends only the batches it
 * had in hand.
 *
 * A retiring sink whose destination takes nothing for shutdown.drain_timeout
 * is let go of: what it holds goes to the sink of its name, if there is one
 * and it has room, and the rest is settled and counted as dropped (removed).
 * Held for longer, a sink that is gone would hold back the files its records
 * came from -- each may have only so many records unacknowledged -- and so
 * every other sink's records from them.
 *
 * At shutdown a retiring sink is drained like the others and then abandons
 * what it still holds, like the others: the next start reads those lines
 * again and routes them by the configuration it has. */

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

/* Whether the sandbox in force lets a sink made now use its files: the
 * trust anchors, credentials and headers it reads again whenever it needs
 * them, and the file a stdout sink appends to, which it opens now -- at
 * startup that happened before the sandbox was. */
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

/* Whether a sink writes to a file the agent is reading: the feedback loop the
 * watcher refuses to start, which a file being tailed already has begun.
 * Both are open as this asks, and a number has one file for as long as that
 * file is open: the number says it without a birth. */
static bool writes_what_is_read(const agent *a, const sink *s)
{
    int         fd = sink_local_fd(s);
    struct stat st;
    return fd >= 0 && a->watcher && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
           watcher_tails(a->watcher, st.st_dev, st.st_ino, 0);
}

/* The rules in a table: none, when there is no table. */
static uint32_t rules_in(const route_table *t)
{
    return t ? t->count : 0;
}

/* Decides what a reload does to the sinks, and does everything about it that
 * can fail: binds the documents from the control plane under `next`, and
 * makes the sinks that are new. False, with why in err, refuses the reload;
 * plan_free() then gives back whatever was made. */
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

    /* The documents from the control plane name sinks, and were bound to the
     * places those had in the configuration they were parsed under. One that
     * does not bind under the new configuration may stay in force only
     * while every sink keeps its place: otherwise its rules would route to
     * whichever sink is where theirs was. An override is the operators' --
     * one that drops a workload's logs, say -- so a reload under which it
     * would stop applying is refused rather than taking it away. */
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

    /* Room for the rules the documents add to the new configuration's, had
     * now. Putting the configuration and the documents in force takes them
     * one at a time, each in a table with the configured rules and the rest
     * as they are then, and none of it may fail half way through for want of
     * memory: the documents in force name sinks by places the reload may
     * have moved. The larger of each document's before and after covers
     * every table on the way. */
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

    /* Last, so that nothing is made for a reload refused above. */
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

/* Takes a sink out of service: what it holds it still delivers. `successor`
 * is the sink that took its place under its name, given what it had queued
 * now; nullptr for a sink that is removed. */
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

/* Puts the plan in force: the sinks it keeps go to their places in the new
 * list, the ones it made take theirs, and the ones it does not keep retire.
 * Whether the list changed at all. */
static bool commit_sinks(agent *a, const config *old, sink_plan *p)
{
    const config *next = a->cfg;
    sink         *sinks[CONFIG_MAX_SINKS] = { nullptr };
    sink_lane    *lanes[CONFIG_MAX_SINKS] = { nullptr };
    bool          moved                   = next->sink_count != old->sink_count;

    for (uint32_t j = 0; j < next->sink_count; j++) {
        if (p->from[j] >= 0) {
            uint32_t i = (uint32_t)p->from[j];
            sinks[j]   = a->sinks[i];
            lanes[j]   = a->lane_of[i];
            moved      = moved || i != j;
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
        moved      = true;
        if (!p->what[j])
            log_info("sink %s: added", sinks[j]->name);
        warn_inflight(next, &next->sinks[j]);
        warn_label_names(&next->sinks[j]);
    }

    for (uint32_t i = 0; i < old->sink_count; i++) {
        if (p->kept[i])
            continue;
        moved            = true;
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
    return moved;
}

/* Ends the retirement of the sink at `i`: torn down, with what it still
 * holds going as its `leaving` says. */
static void retired(agent *a, unsigned i)
{
    retiring_sink r = a->retiring[i];
    memmove(&a->retiring[i], &a->retiring[i + 1],
            (a->retiring_count - i - 1) * sizeof(a->retiring[0]));
    a->retiring_count--;
    /* Its series stay until they are swept, and say what it held last: a
     * queue that is not there any more. */
    if (!active_sink_named(a, r.s->name))
        sink_zero_gauges(r.s);
    free_sink(r.s, r.lane);
}

/* Drives the retiring sinks: see "sink reloads" above. Whether one has more
 * to do at once; `*due` is lowered to the time until the nearest letting go,
 * so that it happens when it is due and not when something else next wakes
 * the loop -- which for an idle agent is the sink's own retry, up to half a
 * minute away. */
static bool tick_retiring(agent *a, uint64_t now, uint64_t *due)
{
    bool more = false;
    for (unsigned i = 0; i < a->retiring_count;) {
        retiring_sink *r = &a->retiring[i];
        /* Nothing more is coming to fill a batch. */
        sink_request_flush(r->s);
        if (sink_tick(r->s, now))
            more = true;
        if (sink_quiet(r->s)) {
            log_info("sink %s: delivered what it held; closed", r->s->name);
            retired(a, i);
            continue;
        }
        /* The clock runs while the destination takes nothing. A batch
         * retried says it may not be, and so do documents held aside for a
         * privilege -- but those go again beside everything else the sink
         * sends, and while the rest is being taken the destination is
         * taking: what this sink object counted as taken is what says so. */
        uint64_t taken = sink_taken(r->s);
        bool     took  = taken != r->taken;
        r->taken       = taken;
        /* Nor while the agent was not running -- stopped, frozen, given no
         * CPU: it tried nothing then, and the destination may have come back
         * at any point of it. Counted, the first turn after a freeze longer
         * than drain_timeout let go of everything at once, without one try
         * after it. */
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

/* The series of sinks that are gone, retired once they have been gone for
 * a few sweeps -- long enough for a scrape to see their last counts. Every
 * series with a sink label belongs to a sink object, which holds pointers to
 * them, so the names kept are those of every sink that exists, retiring or
 * not. */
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
    /* And of the peers those sinks, or a control plane no longer named,
     * connected to. */
    gone = conn_sweep_series(SINK_SERIES_GRACE_SWEEPS);
    if (gone)
        log_debug("metrics: %zu series of peers nothing connects to retired", gone);
}

/* ---------------------------------------------------------------- driver -- */

/* Whichever of the two pod-metadata clients was built. They have the same
 * three entry points on purpose, so nothing above here has to care. */

/* ---------------------------------------------------------------- overlay --
 *
 * Routing rules that arrive over the subscription rather than out of the
 * ConfigMap. Everything here exists because they arrive over a socket:
 * something has to decide what a document this agent cannot read means, and
 * what it should be running after a restart the control plane did not witness.
 */

/* Beside the checkpoint, because that is already the answer to "where does
 * this agent keep state across restarts": the volume is mounted, it is
 * writable, and it survives exactly the events an override has to survive.
 * Deriving it rather than configuring it keeps the two from being pointed at
 * different volumes, where the overrides would outlive the positions or the
 * other way round. */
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

/* The line a remembered document starts with when the control plane stamped
 * it: the resourceVersion it was built from, which a replica behind another
 * is older than across a restart as much as across a reconnect. A YAML
 * comment, so the file is still the document to whatever reads it as one. */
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

/* Written the way the checkpoint is: a temporary file, fsync'd, renamed over
 * the target. A crash halfway leaves the previous document intact rather than
 * a truncated one -- and a truncated override document is not a smaller set of
 * rules, it is a parse error, which on the next start means the agent runs on
 * the ConfigMap alone without anybody asking it to. A document stamped `rv`
 * says so on its first line. */
static bool document_remember(agent *a, const char *path, const char *what, const char *text,
                              size_t len, uint64_t rv)
{
    if (!path[0])
        return true;

    char tmp[520 + 8];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);

    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        int e = errno; /* the logging below is free to clobber it */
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
    /* The rename is durable only once the directory holding it is. */
    (void)checkpoint_fsync_parent(path);
    log_debug("%s: %zu byte(s) saved to %s", what, len, path);
    return true;
}

/* A document that could not be written down -- a full disk, an I/O error --
 * is tried again, not left until the next one arrives: on a quiet cluster
 * that is never, and a restart would then take back an older document, or
 * none, as what this agent was last told. */
static void document_unsaved(agent *a, bool *flag, bool saved)
{
    *flag = !saved;
    if (!saved)
        a->docs_retry_ms = now_mono_ms() + a->cfg->checkpoint.interval_ms;
}

/* The version a remembered document starts with, taken off it: 0 when it has
 * none -- unstamped, or remembered by an agent that did not write one. */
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

/* Reads a remembered document back, bounded by the same ceiling its parser
 * enforces -- and, with `rv`, the version line it may start with, which is
 * taken off and returned there. False means unreadable -- distinct from
 * absent, which is simply "nothing was remembered" and returns an empty
 * buffer. */
static bool document_recall(agent *a, const char *path, const char *what, size_t max_bytes,
                            buf *out, uint64_t *rv)
{
    if (rv) {
        *rv = 0;
        max_bytes += DOCUMENT_VERSION_MAX;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        int e = errno; /* the logging below is free to clobber it */
        if (e != ENOENT) {
            log_warn("%s: cannot read %s: %s", what, path, strerror(e));
            checkpoint_count_failure(a->cp, e);
        }
        return e == ENOENT;
    }

    /* Why it could not be taken back, said with what it is: the callers can
     * only say that it was not. A file past what its document may be was
     * never written so by this agent and is counted with the volume's
     * failures; memory is not the volume's. */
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

/* Installs a document, or keeps the one already running, and says whether
 * this one is in force now.
 *
 * Refusing loudly and changing nothing is the only safe answer to a document
 * this build cannot parse: an agent that responded by dropping its overrides
 * would start shipping what an operator had told it not to, and would do it on
 * the strength of a message it could not read. */
static bool overlay_put_in_force(agent *a, const char *text, size_t len, bool remember,
                                 uint64_t rv)
{
    /* The whole document arrives on every subscription, so a flapping
     * connection would otherwise re-parse and re-log on every retry. A later
     * version of it is written down all the same: the same rules, stamped
     * later, are what a replica behind is older than. */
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

    /* Point the pipeline at the new table before releasing the old one. They
     * are separate allocations and nothing runs between these two statements,
     * but the order is the invariant and not the timing. Overrides that cannot
     * be put in force leave the ones in force where they are, in the pipeline
     * and here, so the gauges still describe what runs: the rules were
     * understood and refused, which from anywhere else -- the control plane,
     * the dashboard -- is exactly what it is. */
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

    /* An override can stop a file from being worth reading, or make it worth
     * reading again; the scan is what acts on that. */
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

/* What this agent was running when it last stopped.
 *
 * Applied before the first subscription, so a node that reboots while the
 * control plane is down comes back doing what it was told to do rather than
 * what the ConfigMap alone says -- which for a rule that stops a noisy
 * workload shipping would mean the outage silently turns the flood back on.
 * The control plane's first frame replaces this unless it is older (see
 * docguard.h). Returns the version of what is in force now, for the guard to
 * start from: 0 when nothing was recalled into force, or it carried none. */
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
    /* Empty is a document too -- "nothing is overridden any more" -- and in
     * force as soon as there is nothing to apply. */
    if (text.len) {
        log_info("overrides: recalling %zu byte(s) from %s", text.len, a->overlay_path);
        if (!overlay_apply(a, text.p, text.len, false, rv))
            rv = 0;
    }
    buf_free(&text);
    return rv;
}

/* cpclient's callback. The document is borrowed from the frame being parsed,
 * which is why overlay_apply copies before it keeps anything. */
static bool on_override_pushed(void *ud, const char *text, size_t len, uint64_t rv)
{
    return overlay_apply(ud, text, len, true, rv);
}

/* The LogConfig document's lifecycle: each function the twin of an overlay
 * one, sharing the remember/recall plumbing and diverging only in what a
 * successful install touches. */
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

/* The gauges of the LogConfig document in force -- nullptr for none -- and
 * what it leaves out and holds, said. Said for each document that leaves
 * something out, since documents change when resources do and the reason is
 * in the resource -- and when a reload changes the sinks, which changes what
 * a document can route to. */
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

/* The documents plan_sinks() bound under the configuration a reload put in
 * force. One that did not bind stays as it was: plan_sinks() let that through
 * only while every sink kept its place, so it still routes as it did. */
static void install_documents_bound(agent *a, sink_plan *p);

static void install_documents(agent *a, sink_plan *p)
{
    install_documents_bound(a, p);
    documents_identified(a);
}

static void install_documents_bound(agent *a, sink_plan *p)
{
    /* plan_sinks() had the room for both, so neither can be refused below
     * for want of it. Were one refused all the same, it would be handled as
     * the LogConfig document is: the one in force stays while every sink
     * kept its place, and goes out of force otherwise. */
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
            /* The one in force names sinks by places they no longer have.
             * Out of force until the control plane sends the document again,
             * which the new subscription the changed sinks make has it do. */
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

    /* New table in force before the old document is released, exactly as the
     * overlay does it: the order is the invariant. A document that cannot be
     * put in force leaves the previous one where it is, in the pipeline and
     * here, so the gauges still describe what runs. */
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

    /* A changed document can flip whether a live file is worth reading;
     * without this the flip waits for the next periodic scan. */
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

/* As overlay_recall. */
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

/* The cache whichever pod-metadata client fills; nullptr without one. */
static podcache *podsrc_cache(const agent *a)
{
    if (a->k8s)
        return k8s_podcache(a->k8s);
    if (a->cpc)
        return cpclient_podcache(a->cpc);
    return nullptr;
}

/* Whether a deleted pod's files are still read: one is open, or its log
 * directory is still on disk -- where a file waiting for its pod's metadata
 * is, or one not yet scanned, or all of them while the agent waits for its
 * first pod list with the pods it wrote down recalled. */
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

/* Written whenever the cache changed, at most once a PODS_SAVE_MIN_MS: what a
 * crash costs is the pods that arrived in the last second, and only if one of
 * them is deleted before the agent is back. */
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
    /* Written, or tried again at the checkpoint's interval: a generation
     * marked saved that was not would wait for the next change of a pod,
     * which on a quiet node does not come. */
    if (saved)
        a->pods_gen_saved = gen;
    else
        a->pods_retry_ms = now + a->cfg->checkpoint.interval_ms;
}

/* The documents in force whose writing down failed, written again. */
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

/* What the agent knew of its node's pods when it last ran, taken back as
 * deleted pods before the first list: each one the list still has is a pod
 * again, and the rest are kept while their files are read. */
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

/* The watch of the cluster's namespaces, into the cache `pods` fills: what
 * enrich.kubernetes.namespaces asks of the one process that talks to the
 * apiserver -- an agent on its own, or the control plane for all of them. */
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
                                 "Failed apiserver requests for namespaces, by cause. "
                                 "No answer, by how far the attempt came: resolve, connect, tls, timeout, connection. An "
                                 "answer: unauthorized (401, the token), forbidden (403, what the service account's role "
                                 "may do), not_found (404, a resource the apiserver does not serve), conflict (409), "
                                 "throttled (429), server (5xx), rejected (any other status). Neither: token, the token "
                                 "file could not be read; answer, an answer that could not be used; local, a request "
                                 "that could not be built or started.",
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

/* Reads a mounted secret. Trailing newline stripped, because every way of
 * putting one in a file adds one and no bearer token ever ends in one. */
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
        /* Sent cut short it is a wrong credential whose rejection advises
         * checking one that is right. */
        log_error("%s is longer than the %zu bytes a secret may be", path, cap - 1);
        return false;
    }
    /* The first line, cut as token_file_read() cuts it when the file is
     * read again at run time: what is checked at startup is what is used. */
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

/* Control-plane mode: no files, no sinks, no queue. One apiserver watch and a
 * fan-out, both driven from here for the same reason the agent's is. */
static bool cp_work(void *ud)
{
    agent   *a   = ud;
    uint64_t now = loop_now_ms(a->loop);
    uint64_t w;
    /* The pods and the namespaces are listed once the agents' ConfigMap has
     * been read, or has refused to be: what is kept of a pod with more than
     * fit is what the agents read of it, and a list begun before that is
     * known stores every pod by this file's names, is served to the agents
     * as it is, and is thrown away for a second one. */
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

/* The resolver's thread, started where the sandbox lets one be started and
 * holds it to its rules. */
static void start_resolver(void *ud)
{
    agent *a = ud;
    (void)conn_resolver_start(a->loop);
}

/* Once every socket the agent listens on is bound and every file only the
 * startup reads has been read: what is left is what the policy allows. For
 * an agent, before the wait for the first pod list; for a control plane,
 * before its loop runs. */
static bool enter_sandbox(agent *a)
{
    /* Read lazily by the C library on the first conversion, so made here:
     * the zone file is not on the policy. */
    time_t    now = time(nullptr);
    struct tm tm;
    (void)localtime_r(&now, &tm);

    /* Kept: a reload's new sinks are held to it. */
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

    /* The same, for whoever asks a fleet rather than one pod's first lines:
     * which layers each process is in and, of one it is not in, whether
     * that was chosen or is what the node had to offer. */
    metric_family *info = metrics_definev(
        "logagent_sandbox_info", METRIC_GAUGE,
        "The state of each layer of the process sandbox, always 1. `in_force`; `off`, turned "
        "off under security in the configuration; or `unavailable`, asked for and not to be "
        "had from this kernel or under this container runtime, so that the process runs "
        "without it. `abi` is the Landlock ABI in force, which decides what Landlock restricts.",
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

/* The two rules that are about which role the binary was started in rather
 * than about the file, so config_load cannot know them. Shared between the
 * check that -t runs and the one startup runs, because a check that does not
 * cover what startup refuses is a check that says yes to a deployment that
 * will not come up. */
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

/* The agents name their sinks by the annotation their own configuration
 * names, and a pod with more annotations than fit keeps that one before any
 * other only if it is the one kept here: what an agent knows of a pod is what
 * this control plane sent it. So the names kept first are the agents' --
 * every label and annotation their configuration reads by name -- taken
 * from their ConfigMap, and this file's own only where that cannot be read.
 * Told of every change to the document, in the turn that reads it. */
static void on_agents_config(void *ud)
{
    agent      *a    = ud;
    size_t      len  = 0;
    const char *text = cpstore_text(a->agent_cfg, &len);
    a->keep_untold   = false;
    if (!len)
        return; /* gone or empty: the agents go on with what they read, and so does this */

    char    err[CONFIG_ERROR_MAX] = { 0 };
    config *ac                    = config_parse(text, len, err, sizeof(err));
    if (!ac) {
        log_warn("control plane: the agents' configuration does not load (%s); the pods keep "
                 "the labels and annotations they keep now before their others",
                 err);
        return;
    }
    /* An agent told of its pods by this control plane knows a namespace's
     * labels from it alone, and one whose rules ask about them holds what
     * they decide about unread until it is told: for ever, when nothing
     * here watches the namespaces. Neither side's log would say why. */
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
            /* One a line, and said on one. */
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

/* The control plane: one cluster-wide apiserver watch, and a listener that
 * hands each agent the slice for its own node. No files, no sinks, no queue,
 * no checkpoint -- it never reads a log. */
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

    /* The override store, if this deployment has one. Its namespace is our
     * own: a control plane that could write a ConfigMap anywhere in the
     * cluster would be a far larger grant than reading pods, and the whole
     * point of the component is that it holds fewer permissions in more
     * places, not more. */
    const char *ns = getenv("POD_NAMESPACE");
    if (!a->cfg->control_plane.overrides.configmap ||
        !*a->cfg->control_plane.overrides.configmap) {
        log_info("control plane: no override ConfigMap configured; the fleet routes by each "
                 "agent's own configuration alone");
    } else if (!ns || !*ns) {
        /* Not fatal. The fan-out is the job; overrides are a capability on top
         * of it, and a control plane that refused to start without the
         * Downward API would take pod metadata away from every node to protect
         * a feature nobody had asked for yet. Loud, though: from the outside
         * this looks exactly like a web interface that saves nothing. */
        log_warn("control plane: $POD_NAMESPACE is not set, so there is nowhere to keep "
                 "overrides; the web interface will show the fleet but refuse to change it, and "
                 "agents keep the overrides they have. Set it from the Downward API.");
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

    /* Read-only, and not on the readiness path: the page showing an empty
     * configured-rule list is a worse page, not a wrong fleet, so a control
     * plane that cannot read this still does its job. */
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

    /* The LogConfig resources: a second watcher, feeding the store that
     * compiles them. Skipped without $POD_NAMESPACE for the same reason the
     * overrides are -- the tiering is meaningless without knowing which
     * namespace means "cluster-wide". */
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
                                     "Failed apiserver requests for LogConfigs, by cause. "
                                     "No answer, by how far the attempt came: resolve, connect, tls, timeout, connection. An "
                                     "answer: unauthorized (401, the token), forbidden (403, what the service account's role "
                                     "may do), not_found (404, a resource the apiserver does not serve), conflict (409), "
                                     "throttled (429), server (5xx), rejected (any other status). Neither: token, the token "
                                     "file could not be read; answer, an answer that could not be used; local, a request "
                                     "that could not be built or started.",
                                     "cause"),
            .m_stale = metrics_series(
                metrics_define("logagent_cp_logconfig_stale_seconds", METRIC_GAUGE,
                               "Seconds since the apiserver last confirmed the LogConfigs.",
                               nullptr), nullptr),
            /* LogConfigs are small; a response nearing this is not a list of
             * them, it is a problem. */
            .max_response_bytes = 8u * 1024u * 1024u,
            /* The CRD may simply not be installed. That is a working cluster,
             * and readiness must not be held hostage by a feature it does not
             * have. */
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

    /* Last, so that everything it reports on exists. An empty listen address
     * is how a deployment says it does not want one, and that is not a
     * failure: a cluster where logging changes only ever come from a reviewed
     * ConfigMap is a legitimate way to run this. */
    if (a->cfg->control_plane.ui.listen && *a->cfg->control_plane.ui.listen) {
        cpui_config ucfg = {
            .listen     = a->cfg->control_plane.ui.listen,
            .hosts      = a->cfg->control_plane.ui.hosts,
            .host_count = a->cfg->control_plane.ui.host_count,
            .watch    = a->k8s,
            .fanout   = a->cps,
            .store     = a->store,
            .agent_cfg = a->agent_cfg,
            .logconfigs = a->lc,
            .pod_name = getenv("POD_NAME"),
            .start_ms = a->start_mono_ms,
        };
        if (!(a->ui = cpui_new(a->loop, &ucfg)))
            return 1;
    }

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
    /* Whichever pod-metadata client exists is driven from here rather than
     * from a timer of its own: it has to make progress even when no logs are
     * moving, and the work function is the one thing that always runs. Its
     * next deadline bounds the loop's sleep, or a reconnect due in 250ms
     * would wait for unrelated I/O to wake the loop. */
    uint64_t next = podsrc_tick(a, now);
    if (next == 0)
        more = true;
    pods_remember(a, now);
    documents_retry(a, now);

    /* A file held back by a label filter is reconsidered only on a full tree
     * scan, so the answer it was waiting for could sit in the cache for a
     * whole input.scan_interval before anything looked. Nothing told the
     * watcher that metadata had arrived. Now something does.
     *
     * Both guards matter. Deferred files are the rare case -- almost every
     * cluster has none -- and watcher_scan() stats every file and is quadratic
     * in the number of open ones, so poking on every cache change would be a
     * scan storm paid for by everybody to help nobody. And the interval floor
     * keeps a busy cluster's churn from turning into a rescan per iteration. */
    if (a->watcher && watcher_deferred_count(a->watcher) > 0) {
        uint32_t gen = a->meta.generation ? a->meta.generation(a->meta.ud) : 0;
        /* So does the control plane's word on its documents: a file that
         * waited for it is decided once it comes. */
        bool settled = documents_settled(a);
        if ((gen != a->meta_gen_seen || settled != a->settled_seen) &&
            now - a->meta_poke_ms >= META_POKE_MIN_MS) {
            a->meta_gen_seen = gen;
            a->settled_seen  = settled;
            a->meta_poke_ms  = now;
            /* Quadratic in the number of open files, and on its own timer for
             * that reason. Worth being able to see on its own. */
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

    /* A source that stopped because its in-flight ring was full is unblocked
     * by records being released, and the loop above has just released some --
     * in this same turn, after the watcher ran. Without this the loop sleeps
     * until the next timer with the ring already empty again, so throughput
     * becomes (ring size) x (timer wake-ups per second) rather than anything
     * to do with how fast the machine is. The fastest timer in the loop is
     * the watcher's tick at 250ms, so that is one file's allowance every
     * 250ms -- a small part of what the same build does once it is allowed
     * to keep going.
     *
     * Conditioned on records actually being released, so a sink that is
     * genuinely stuck -- a Loki that is down, a batch waiting on an ack --
     * still lets the loop sleep instead of spinning a core on it. */
    if (!more && record_live_count() < live_before && watcher_blocked(a->watcher))
        more = true;

    return more;
}

/* --------------------------------------------------------------- gauges -- */

/* The pseudo-files the gauges read, opened once at startup and read from
 * offset zero on every scrape, which has the kernel produce them afresh.
 * Nothing under /proc or /sys is on the sandbox's policy. -1 where a file is
 * not there to open: cgroup v1, or no /proc. */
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

/* One small pseudo-file, whole. Returns the byte count, or -1. */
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

/* What the kubelet charges this container: cgroup v2 usage minus the file
 * pages the kernel could reclaim -- the same arithmetic cAdvisor performs
 * for container_memory_working_set_bytes, which is what kubectl top, k9s
 * and the OOM killer reason about. It is not the resident-set gauge above:
 * RSS counts every page mapped into the process, including binary text and
 * shared libraries whose page-cache charge landed on whichever cgroup
 * faulted them first. Zero where cgroup v2 accounting is not visible. */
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
    /* Monotonic, like every other elapsed time in the tree. Subtracting two
     * CLOCK_REALTIME stamps means an NTP correction or a VM resuming from a
     * snapshot can make `now` earlier than the start, and the unsigned
     * difference then wraps to about 584 years of uptime. */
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
    /* A read that fails leaves the counters where they were: back at zero
     * they would read as the container having started again. */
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
    /* malloc and calloc together, because which one was called is not a
     * question anybody asks of a running agent. Resizes are kept apart,
     * because they are what makes allocate minus free a count of the blocks
     * held right now rather than a number that only ever grows. */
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
    /* There is no watcher in control-plane mode: it reads no logs. Everything
     * above still applies -- it has memory, an uptime and a log of its own, and
     * the file count is the watcher's own logagent_files_open, which does not
     * exist when there is no watcher to register it. */
    sample_sink_gauges(a, loop_now_ms(a->loop));
    if (a->watcher)
        watcher_sample_gauges(a->watcher);

}

/* A drained backlog is handed back soon rather than at the minute. The
 * records a sink outage held are freed in one burst when the sink recovers,
 * and the pages under them would otherwise sit resident until the next
 * housekeeping trim -- which is exactly the minute in which someone watches
 * the graph to see whether the memory comes back. A megabyte of records held
 * and then next to none is the signature of that burst; the spacing keeps a
 * busy sink that legitimately cycles what it holds from paying for a trim at
 * every look.
 *
 * Every record there is, wherever it is held: a queue is a batch deep and
 * most of what an outage holds is in the hands of the sinks. Looked at on the
 * checkpoint timer, which runs whatever is read. Glibc only, like the trim:
 * musl returns memory on its own. */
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

/* The control plane's share of what on_checkpoint_timer() does for the agent.
 *
 * It has no checkpoint and no files, so it never had that timer -- and so it
 * never trimmed, which is the whole reason this exists. Its allocation shape
 * makes that expensive: every resync parses a cluster-wide pod list into an
 * arena, which is megabytes of 64 KB blocks, all of them under the mmap
 * threshold and so all of them from the brk heap. arena_free() hands them back
 * to malloc and malloc keeps the pages, so the resting footprint was the high
 * water mark of the largest list it had ever parsed.
 *
 * A minute, matching the agent, and for the same reason: it walks the free
 * chunks, and there is nothing to gain from doing it more often than the thing
 * that produces the garbage. */
static void on_cp_housekeeping(void *ud)
{
    (void)ud;
#if defined(__GLIBC__)
    malloc_trim(0);
#endif
}

/* The time between the housekeeping passes of on_checkpoint_timer(): a
 * minute. LOGAGENT_TEST_HOUSEKEEPING_MS shortens it, and exists for the
 * integration tests alone: what the pass does in a live agent -- with files
 * open, after a reload -- is otherwise reached by no test that ends in
 * seconds. It can only shorten the period, which stats every position more
 * often, and the agent warns in its log whenever it is set. */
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

    /* The deleted pods whose files are done with: nothing in the cache
     * happens then to let them go (podcache_reap). Nothing to do while none
     * is kept. */
    podcache *pc = podsrc_cache(a);
    if (pc)
        podcache_reap(pc);

    /* Collect positions whose file is gone, from time to time rather than only
     * at startup. Every rotated-away file leaves an entry behind, so on a node
     * that rotates often the position file grows without bound and every flush
     * rewrites and fsyncs all of it. Once a minute (housekeeping_period()) is
     * often enough: the cost is one stat() per remembered position and nothing
     * is lost by being late. */
    if (++a->checkpoint_ticks * a->cfg->checkpoint.interval_ms >= a->housekeeping_ms) {
        a->checkpoint_ticks = 0;
        checkpoint_gc(a->cp, a->cfg->input.pods_dir);
        watcher_sweep_series(a->watcher);
        sinks_sweep_series(a);

#if defined(__GLIBC__)
        /* And give the allocator's free pages back while we are here.
         *
         * free() returns memory to malloc, not to the kernel. The agent's
         * allocation pattern is the one that shows this up worst: a record per
         * line, sized by the line, allocated and freed a few thousand times a
         * second, plus sink batch buffers that are released after every push.
         * The freed chunks are reused, so the heap stops growing -- but the
         * pages under them stay resident, and RSS settles at the high-water
         * mark of a busy minute rather than at the working set.
         *
         * It compounds with a glibc detail: freeing a large mmap'd block raises
         * the dynamic mmap threshold to that size, so the *next* batch buffer
         * comes from the brk heap instead, where free() cannot return it at all.
         * Measured on a node at 4000 lines/s: trimming the batch buffers moved
         * 3.1 MB out of mmap and 2 MB of it reappeared as heap.
         *
         * malloc_trim releases the free pages inside the heap with
         * MADV_DONTNEED, which is the only thing that actually hands them back.
         * Once a minute, next to the other housekeeping: it walks the free
         * chunks, so it is not free, and there is nothing to gain from doing it
         * at the rate the records themselves churn.
         *
         * glibc only. musl -- which is what `make static` cross-builds against
         * -- has no malloc_trim, and returns memory to the kernel on its own. */
        malloc_trim(0);
#endif
    }

    trim_after_drain(a);
    record_cache_trim();
    watcher_checkpoint(a->watcher);
}

/* /healthz, which is not /readyz.
 *
 * Not ready takes a replica out of the Service and leaves it running; not
 * healthy has the kubelet replace it. So the only thing that belongs here is
 * a state a restart actually escapes -- and there is exactly one: a control
 * plane whose network namespace can no longer reach the apiserver while every
 * other pod on the same node still can. It has been watched happening: two
 * independent clients in the process timing out on connect to the Service VIP,
 * a fresh pod on the same node reaching it in under a millisecond, and a
 * restart curing it every time because the new pod gets a new address.
 *
 * Off unless control_plane.restart_when_stale says otherwise; see the comment
 * on the setting for why that default is the careful answer and not the timid
 * one. */
static bool is_live(void *ud)
{
    const agent *a = ud;
    if (!a->control_plane || !a->cfg->control_plane.stale_restart_ms || !a->k8s)
        return true;
    /* Rounded up: the staleness is whole seconds, and a limit under one of
     * them would otherwise be zero, which nothing is ever under. */
    uint64_t limit = (a->cfg->control_plane.stale_restart_ms + 999u) / 1000u;
    return k8s_stale_seconds(a->k8s, now_mono_ms()) < limit;
}

static bool is_ready(void *ud)
{
    const agent *a = ud;
    /* For a control plane, ready means "I hold a complete picture of the
     * cluster". A replica that answered before its first list finished would
     * be telling every agent that its node has no pods -- and an agent cannot
     * tell that from the truth. Staying out of the Service endpoints until
     * then is the cheapest place to prevent it. */
    if (a->control_plane) {
        /* The override document counts as much as the pod list, and for the
         * same reason. A replica that answered before it had read the
         * ConfigMap would send every agent that subscribes to it an empty
         * override frame -- which is not "I do not know yet", it is "nothing
         * is overridden" -- and then correct itself a moment later. In
         * between, a rule holding back a noisy workload is not in force
         * anywhere. */
        if (a->store && !cpstore_ready(a->store))
            return false;
        /* The LogConfig document too, absent CRD included: "the cluster has
         * no such API" is an answer, "I have not looked yet" is not. */
        if (a->lc && !lcstore_ready(a->lc))
            return false;
        /* And the namespaces, where they are watched: their labels are part
         * of every pod an agent is sent. */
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
            return; /* EAGAIN: drained */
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

/* One agent to a position file (checkpoint_lock_open). Another that holds
 * it is one still stopping beside this one -- a DaemonSet update with
 * maxSurge starts the new pod before the old one goes -- and this one waits
 * for it, said once, reading nothing. A stop while it waits stops it: false.
 * SIGHUP stays pending for the loop. */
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
        /* Without a descriptor to wait on, the same wait on nothing. */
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
    signal(SIGPIPE, SIG_IGN); /* a dead sink must surface as EPIPE, not death */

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

/* The instruction counter, and the metric that exists only if it does.
 *
 * Apart from register_metrics because it has to run after the configuration is
 * loaded -- the configuration says whether to ask the kernel for the counter
 * at all -- and register_metrics runs before there is one. Reading a->cfg
 * there is reading a null pointer, which is exactly what it did once. */
static void register_instruction_metric(agent *a)
{
    cpustat_init(a->cfg->telemetry.instructions);

    /* Defined only when there is a counter to read: one pinned at zero reads
     * as an agent that executed no instructions, and a dashboard would believe
     * it. Absent is the honest answer, and the reason cpustat_init says once
     * in the log why it is absent. */
    uint64_t insns = 0;
    if (!cpustat_instructions(&insns))
        return;
    a->m.instructions = metrics_series(
        metrics_define("logagent_instructions_total", METRIC_COUNTER,
                       "Instructions this process has retired in user space, from the CPU's "
                       "own performance counter: what the kernel does for it in system calls "
                       "is not in the count, as it is in logagent_cpu_ms_total. Unlike CPU time "
                       "this does not move when the clock speed does, "
                       "which is what makes two measurements of the same work comparable -- it "
                       "is the number the profiling drills compare. Absent where the machine "
                       "exposes no performance counters, or the sandbox forbids reading them.",
                       nullptr),
        nullptr);
}

static void register_metrics(agent *a)
{
    /* The series there can be any number of are the workloads', which carry
     * their pod: they leave the registry's last places to the series of
     * sinks and connections a reload may yet add. */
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
                       "Milliseconds the process was not running when its event loop expected "
                       "to be: each gap of over a second between two of the loop's looks at the "
                       "clock that neither its work nor its wait accounts for -- a call that "
                       "blocked, a process stopped or frozen, a node that gave it no CPU. "
                       "Nothing is read, sent or answered in that time, a probe included.",
                       nullptr),
        nullptr);
    metric_family *slow = metrics_define(
        "logagent_loop_slow_turns_total", METRIC_COUNTER,
        "Times the event loop ran for longer than `over` between two waits for events: its "
        "callbacks, timers and reading in one stretch, in which no connection is answered -- "
        "a destination's, a scrape's, the kubelet's probe. One past 1s is counted under "
        "100ms as well.",
        "over");
    /* Asked of the bounds by name: an element of an array is not a constant
     * to every compiler this is built by. */
    static_assert(_Countof(LOOP_SLOW_MS) == 2 && LOOP_SLOW_FIRST_MS == 100 &&
                      LOOP_SLOW_SECOND_MS == 1000,
                  "the label values below name the loop's bounds");
    a->m.loop_slow[0] = metrics_series(slow, "100ms");
    a->m.loop_slow[1] = metrics_series(slow, "1s");
    metric_family *phases = metrics_define(
        "logagent_phase_ms_total", METRIC_COUNTER,
        "Milliseconds the event loop spent in each part of itself. The parts are "
        "sequential -- one thread doing one thing at a time -- so these sum to the wall "
        "clock, and `idle` is the share of it spent waiting in epoll rather than working. "
        "Divided by the records that went through, each one is where the cost of a log line "
        "actually went.",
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
    /* Every level from the start, at zero: the first error is then a rise
     * from nothing and not a series that begins with it. */
    metric_family *said = metrics_define(
        "logagent_log_messages_total", METRIC_COUNTER,
        "Messages the agent has logged about itself, by level -- error, warn, info, debug -- "
        "those its rate limiter dropped included (logagent_log_suppressed_total), and under "
        "warn the line the limiter writes of how many it dropped. A message below the "
        "configured level is not counted.",
        "level");
    for (size_t i = 0; i < _Countof(a->m.log_said); i++)
        a->m.log_said[i] = metrics_series(said, log_level_name((log_level)i));

    a->m.loop_turns = metrics_series(
        metrics_define("logagent_loop_turns_total", METRIC_COUNTER,
                       "Turns of the event loop: each is one wait for events and what was "
                       "done about what came. Against the lines read, how many lines a turn "
                       "carries; a turn for every line is an agent being woken line by line, "
                       "which costs more than the reading does.",
                       nullptr),
        nullptr);
    metric_family *switches = metrics_define(
        "logagent_context_switches_total", METRIC_COUNTER,
        "Times the process gave up the CPU, by kind: `voluntary`, to wait -- for events, "
        "nearly always -- and `involuntary`, taken from it by the scheduler while it had "
        "work to do, which is a node with no CPU to spare or a CPU limit being enforced.",
        "kind");
    a->m.switches[0] = metrics_series(switches, "voluntary");
    a->m.switches[1] = metrics_series(switches, "involuntary");
    metric_family *faults = metrics_define(
        "logagent_page_faults_total", METRIC_COUNTER,
        "Page faults the process has taken, by kind: `minor`, answered from memory -- the "
        "heap growing, a page touched for the first time -- and `major`, read from disk, "
        "which for this process is its own code evicted under memory pressure.",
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
                       "Times a series was asked for and could not be made, the registry "
                       "having no room for it or for its label values: what it would have "
                       "counted is not counted. Workload metrics on a node of very many "
                       "containers is how it fills.",
                       nullptr),
        nullptr);
    a->m.series_refused_now = metrics_series(
        metrics_define("logagent_metrics_series_refused", METRIC_GAUGE,
                       "Series asked for and not made, and missing now: what they would "
                       "count is not counted. A workload's is missing until it is made -- the "
                       "workload asks again when series of workloads, sinks or peers that are "
                       "gone are retired, a quiet one at its next line -- or the workload has "
                       "left the node; any other until the registry next has room to give.",
                       nullptr),
        nullptr);

    metric_family *identity = metrics_define(
        "logagent_config_hash", METRIC_GAUGE,
        "What is in force, as a number made of its bytes: `file`, the configuration file, "
        "and on an agent `overrides` and `logconfig`, the documents the control plane "
        "sends. Processes on the same text show the same number, so more than one value "
        "across the agents is agents on different texts -- a change on its way, or an agent "
        "that kept what it had. Zero where there is none: the built-in defaults, or no "
        "document yet.",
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
                       "Whether the latest reload of the configuration was applied: 0 from a "
                       "reload that was refused until one is applied, while the process runs "
                       "on an older configuration than its file; 1 otherwise, and from the "
                       "start.",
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
        "Why the latest reload of the configuration was refused: 1 under its cause from the "
        "refusal until a reload is applied, 0 otherwise. invalid: the file does not load -- it "
        "does not parse, or sets what may not be set. restart_needed: it changes something "
        "only a start can set. conflict: it does not fit what is in force -- sinks still "
        "delivering what an earlier reload left them, pushed rules that would not apply under "
        "it. unreadable: the sandbox does not let the process read the file where it is now.",
        "cause");
    for (unsigned i = 0; i < RELOAD_CAUSES; i++)
        a->m.reload_refused[i] = metrics_series(refused, REFUSED[i]);

    /* What only an agent can mean. A control plane holds no records, and it
     * distributes the pushed documents rather than applying them -- its own
     * side of that story is the cp_* families. A family left unregistered is
     * not rendered at all, where a zero for ever from the wrong role reads
     * as an agent that lost its work. The metric helpers take nullptr as a
     * no-op, so the shared sampling below needs no second opinion. */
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
        /* An agent running rules older than the fleet's is invisible from the
         * control plane, which only knows what it sent. This is where that
         * shows up: a document refused here is a node that kept the previous
         * one. */
        a->m.overlay_errors = metrics_series(
            metrics_define("logagent_overlay_errors_total", METRIC_COUNTER,
                           "Override documents this agent could not apply.", nullptr),
            nullptr);
        metric_family *out_of_force = metrics_define(
            "logagent_pushed_document_refused", METRIC_GAUGE,
            "Whether the document this agent was last given -- sent by the control plane, or "
            "kept from its last run -- is one it could not apply: `overrides`, and `logconfig`. "
            "1 from the refusal until a document is in force that it was given, and for all "
            "that time the agent runs the rules it had before.",
            "document");
        a->m.document_refused[DOC_OVERRIDES] = metrics_series(out_of_force, "overrides");
        a->m.document_refused[DOC_LOGCONFIG] = metrics_series(out_of_force, "logconfig");

        /* The LogConfig document's twin set. Per section, because "the
         * routing rules are in force but the collect rules are not" is a
         * state worth being able to see from a dashboard. */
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
                           "LogConfig resources this agent leaves out of the document in force, "
                           "each for naming a sink it does not have or for edit rules a record "
                           "has no room for.",
                           nullptr),
            nullptr);
    }

    /* What the allocator is doing, which resident size only shows the
     * consequence of. The rate of these is the churn that fragments a heap,
     * and the gap between them is the cheapest leak alarm there is. */
    metric_family *allocs = metrics_define(
        "logagent_alloc_calls_total", METRIC_COUNTER,
        "Allocator calls made by the agent, by kind: allocate, free, resize.", "kind");
    a->m.alloc_calls   = metrics_series(allocs, "allocate");
    a->m.alloc_frees   = metrics_series(allocs, "free");
    a->m.alloc_resizes = metrics_series(allocs, "resize");

    /* A gauge, because it goes both ways. The counters above cannot answer
     * this between them: they are folded independently, so a query subtracting
     * one from the other is wrong for as long as it takes the other to reach
     * the same fold. */
    /* The family is defined either way, so a dashboard referring to it is not
     * broken by a build that cannot answer; the series is only created when
     * the answer would mean something. A family with no series is not
     * rendered, which is the difference between "nothing to say" and a
     * confident zero.
     *
     * See memstat_live_reliable(): the counters come from --wrap, and on a
     * static link libc's own frees can go unseen while its allocations are
     * counted. The gauge then climbs for ever against flat memory, which is a
     * worse thing to publish than nothing at all. */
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
        /* The wrappers are a link-time arrangement, so a build that dropped
         * the flags produces an agent whose allocation counters sit at zero --
         * which reads as an agent that allocates nothing rather than as a
         * missing measurement. Say so once. */
        log_warn("allocation counters are not compiled in; "
                 "logagent_alloc_calls_total will stay at zero");
    }

    /* As with the live blocks above: the family either way, its series
     * where there is an answer. musl's allocator keeps no account, nor does
     * one put in glibc's place, and four zeroes are what a heap that holds
     * nothing would read. */
    metric_family *heap = metrics_define(
        "logagent_heap_bytes", METRIC_GAUGE,
        "The allocator's own accounting of the heap, by state. Published where the allocator "
        "keeps one: glibc's does, musl's -- the static image -- and one preloaded in glibc's "
        "place do not.",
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
    /* The reading is over by now (read_to_the_stop): what is drained is what
     * has left the files, because those records are the ones whose offsets
     * would otherwise be replayed. */
    loop_set_work(a->loop, nullptr, nullptr);

    for (;;) {
        /* A batching sink is waiting for its batch to fill or its timeout
         * to expire, and neither is going to happen: nothing more will be
         * read. Left alone, a sink with a batch_timeout longer than the drain
         * would sit out the whole shutdown and replay its batch on the next
         * start. Asked at every turn, because a sink takes the request as
         * one for the batch it sends next, and one holding several sends the
         * last of them after the others. */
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
        /* Retiring sinks too, and not let go of here: what one still holds
         * when the drain ends is abandoned with the rest, and read again by
         * the next start. */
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
        /* A network sink completes through epoll, so the loop has to keep
         * turning even though it has been told to stop. */
        if (loop_run_once(a->loop, 50) != 0)
            return;
    }
}

/* Reads every open file to where it ended when the stop began, with the
 * sinks running, until it has or `until` passes. A node stopping for good
 * takes its disk with it, and an agent stops after the workloads it reads:
 * their last lines are in the files by now, and this is the one chance to
 * send them. What is written from here on waits for the next start. */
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
        /* Read to the end, a multiline group read whole closes by its own
         * timeout, a moment later, and goes out with the rest. */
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

/* Emits whatever the tailers still hold, letting the sinks drain in between:
 * a queue that is full right now would otherwise refuse the last entry of
 * every file at once. */
static void flush_and_drain(agent *a)
{
    /* One deadline for the whole shutdown. Taking it per call gave each of the
     * five drains below a fresh full budget, so shutdown.drain_timeout was
     * really a fifth of what it bounded -- long enough past a pod's grace
     * period to be killed part-way through instead of finishing. The reading
     * has three quarters of it at most, so that what it read has the rest to
     * be sent in. */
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

/* Where large allocations come from, decided once rather than by glibc's
 * adaptive heuristic.
 *
 * The buffers that dominate this process's footprint are the sinks' batch and
 * compression buffers: hundreds of kilobytes to several megabytes, held for
 * one push and then released. Whether releasing one gives the memory back to
 * the kernel depends entirely on where it came from. An mmap'd block is
 * unmapped by free(); a block from the brk heap leaves a hole, and malloc_trim
 * can only return what happens to be at the *top* of the heap -- so one live
 * allocation above the hole pins all of it for the life of the process.
 *
 * glibc's default threshold is dynamic and adapts the wrong way for exactly
 * this workload: it starts at 128 KB, and every time an mmap'd block is freed
 * it raises itself to that block's size, on the theory that a program freeing
 * large blocks will want them again cheaply. So the first big batch is mmap'd
 * and returned, the threshold climbs past the batch size, and every batch
 * after it comes from the heap and stays there. The footprint then ratchets up
 * to the largest batch ever built and never comes down.
 *
 * Setting it explicitly turns the adaptation off. 256 KB is above everything
 * that is allocated per record or per file -- a record is a log line, and what
 * a file holds is the remainder of a read its sink refused, which is bounded
 * by inflight_per_file records -- so the churning small allocations still come
 * from the heap where they belong, and only the big transient ones pay for an
 * mmap.
 *
 * glibc only. musl has no mallopt worth the name and returns memory on its
 * own, which is why `make static` needs none of this. */
static void tune_allocator(void)
{
#if defined(__GLIBC__)
    /* Skipped when the operator has set glibc's own tunable, which is applied
     * before main and would otherwise be silently overwritten here. Somebody
     * who has gone to the trouble of setting MALLOC_MMAP_THRESHOLD_ means it,
     * and this is also how the setting is measured against its absence. */
    if (getenv("MALLOC_MMAP_THRESHOLD_"))
        return;
    mallopt(M_MMAP_THRESHOLD, 256 * 1024);
#endif
}

/* What a position-independent binary relocates when it starts and nothing
 * writes afterwards -- the tables of addresses the linker gathers and names
 * in PT_GNU_RELRO: the constant tables that hold pointers, the offset table,
 * the lists of constructors -- made read-only, every whole page of it. A
 * dynamic loader does that for what it loads; musl's start code for a static
 * binary does not, so the release binary does it here, before anything else
 * runs. In a loaded binary the pages are read-only already.
 *
 * The first object dl_iterate_phdr names is the program itself. A kernel that
 * refuses leaves the pages as they were, which is how they would be without
 * this. */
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
    /* getopt_long only for the one long-only option: --control-plane has no
     * short form because every sensible letter is taken and -C reads as a typo
     * for -c, which would silently start the wrong role. */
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

    /* The agent and the control plane are the same binary with the same
     * families; the role label is what keeps their series apart without
     * anybody matching pod-name patterns. On every series, so nothing shared
     * -- the allocator gauges, an apiserver watch either mode can hold -- has
     * to remember to opt in. */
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
    /* After the level, so that whatever it says about the counter is said at
     * the level the operator asked for. */
    register_instruction_metric(&a);

    if (a.control_plane) {
        rc = run_control_plane(&a);
        goto out;
    }

    log_info("logagent %s starting (config: %s, pods: %s)", LOGAGENT_VERSION, a.config_path,
             a.cfg->input.pods_dir);

    /* Before anything reads or writes there: one line that says what is
     * missing, rather than a failed write and the sandbox's refusal of a
     * path that is not there. */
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

    /* The telemetry listener and the sandbox, before the wait for the first
     * pod list: the probes are answered while the agent waits -- /readyz
     * says not yet -- and the sandbox starts the thread host names are
     * looked up on (conn.h). Before it, a lookup holds the loop: the pod
     * metadata's first connection is made during the wait, and a node that
     * comes up before the cluster's DNS answers held it ten seconds a name.
     * What is opened after it -- the recalled documents and pods beside the
     * checkpoint, the log files, the configuration's directory to watch --
     * is what the agent opens at run time too, and the policy allows. */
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

    /* Pod metadata: the pods on this node, from the apiserver or from a
     * control plane. A filter that asks about a label or annotation the cache
     * cannot answer yet sets its files aside rather than guessing, and they
     * are read from where they would have started once it can. */
    if (a.cfg->enrich.kubernetes && !getenv("NODE_NAME")) {
        /* Not an error: an agent running outside a cluster, or in a test, has
         * no node to select on and no apiserver to ask. It ships what the
         * paths say, which is most of what there is. */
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

            /* What this agent can be told to route to. The control plane has
             * no other way to learn it -- it does not read the DaemonSet's
             * ConfigMap -- and without it the web interface can only offer a
             * text box whose typos are refused silently on every node. */
            char sinks[256];
            sink_names(a.cfg, sinks, sizeof(sinks));

            cpclient_config ccfg = {
                .endpoint           = a.cfg->enrich.control_plane.endpoint,
                .node               = getenv("NODE_NAME"),
                .token              = token[0] ? token : nullptr,
                .token_file         = a.cfg->enrich.control_plane.token_file,
                .sinks              = sinks,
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

            /* What this agent was last told, before it is told anything. A
             * node that restarts during a control-plane outage comes back
             * running the rules it had rather than reverting to the ConfigMap
             * with nobody asking it to. */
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
            /* Without it the agent runs as one that could not reach the
             * apiserver for them: what asks about a namespace's label waits. */
            if (a.k8s && a.cfg->enrich.namespaces)
                a.ns_watch = namespaces_watch_new(&a);
        }

        if (a.k8s || a.cpc) {
            pipeline_set_pod_meta(a.pipe, &a.meta);

            /* A deleted pod's labels are kept for as long as its files are
             * read -- and those of the pods this agent knew when it last ran
             * are taken back before anything is listed. */
            podcache *pc = podsrc_cache(&a);
            if (pc)
                podcache_set_in_use(pc, pod_files_read, &a);
            pods_path_from(&a);
            pods_recall(&a);

            /* Wait briefly for the first pod list before anything is read.
             * The cost of not waiting is that a container's first records are
             * attributed to "unknown" -- in the metrics and, worse, in the
             * Loki stream labels, where they become a stream of their own that
             * never merges with the right one. The cost of waiting is a couple
             * of hundred milliseconds of logs staying on disk, where they were
             * anyway. It is bounded, and it is never fatal. A SIGTERM ends it:
             * the kubelet's grace period runs from there. */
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

    /* A filter that asks about a pod label or annotation cannot be answered
     * without the apiserver. The files it applies to are set aside rather than
     * guessed at, so they are not collected -- and are also not lost, since the
     * offset they would have started from is remembered. Say this out loud: a
     * filter that silently collects nothing is a support ticket waiting to
     * happen. */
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

    /* On the built-in defaults too: a file that appears is read. */
    setup_config_watch(&a);
    /* What changed between the reading of the file and the watch on it,
     * neither has seen: the waits for the positions and for the pods to be
     * listed lie between the two, and the first scan. A ConfigMap updated
     * in them would stay unapplied until its next change. */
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

    /* Not when told to stop while starting: the drain follows at once. */
    a.ready = !loop_stopping(a.loop);
    log_info("tracking %u file(s)", watcher_source_count(a.watcher));
    rc = loop_run(a.loop) == 0 ? 0 : 1;

    /* Ordered shutdown: finish any half-assembled entries, let the sinks drain
     * what is already queued, then write the final positions. */
    flush_and_drain(&a);
    watcher_checkpoint(a.watcher);
    pods_remember(&a, UINT64_MAX);
    log_info("logagent stopped");

out:
    /* Before the things it borrows. */
    cpui_free(a.ui);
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
    /* After the pipeline, which borrows its table. */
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
