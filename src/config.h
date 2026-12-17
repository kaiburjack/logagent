/* config.h -- the agent's settings, read from a YAML file.
 *
 * The settings read at startup and on SIGHUP form one `config` object. Its
 * strings point into the parsed YAML tree, which is in the object's own
 * arena. A reload builds a new object. Applying it is a pointer swap, and
 * rolling it back is a free. Unknown keys are an error, so a misspelled
 * setting is never ignored.
 */
#ifndef LOGAGENT_CONFIG_H
#define LOGAGENT_CONFIG_H

#include <stddef.h>
#include <stdint.h>

#include "edit.h"
#include "log.h"
#include "multiline.h"
#include "workload.h"
#include "parse.h"
#include "redact.h"
#include "route.h"
#include "text.h"
#include "util.h"

static constexpr int      CONFIG_ERROR_MAX = 256;
static constexpr unsigned CONFIG_MAX_SINKS = ROUTE_MAX_SINKS;
/* The most batches a sink may have in flight. Each one uses its own lane. */
static constexpr unsigned CONFIG_MAX_IN_FLIGHT = 16;
static constexpr int      CONFIG_NAME_MAX  = 32;

/* Bits for the pod, node and workload facts that a sink can use as Loki
 * stream labels. The set is fixed, because each distinct combination of
 * labels is a separate Loki stream with its own index and chunks.
 * High-cardinality data belongs in structured metadata. */
static constexpr unsigned SINK_LABEL_NAMESPACE = 1u << 0;
static constexpr unsigned SINK_LABEL_POD       = 1u << 1;
static constexpr unsigned SINK_LABEL_CONTAINER = 1u << 2;
static constexpr unsigned SINK_LABEL_NODE      = 1u << 3;
static constexpr unsigned SINK_LABEL_STREAM    = 1u << 4;
static constexpr unsigned SINK_LABEL_POD_UID   = 1u << 5;
static constexpr unsigned SINK_LABEL_APP       = 1u << 6;
static constexpr unsigned SINK_LABEL_INSTANCE  = 1u << 7;
static constexpr unsigned SINK_LABEL_COMPONENT = 1u << 8;

/* Returns the SINK_LABEL_* bit for a label name, or 0. It is public so that
 * eswire.c builds its index template from the same list. */
uint32_t sink_label_bit_named(const char *name);

/* The most parsed fields that a sink can turn into stream labels. This is
 * enough for a status code and a route. Anything more belongs in a query. */
static constexpr int SINK_MAX_LABEL_FIELDS = 4;

/* The most request headers and resource attributes a sink can set. The
 * limits are small because these are written by hand. Needing more suggests
 * that the config repeats facts that the cluster already provides. */
static constexpr int SINK_MAX_HEADERS        = 8;
static constexpr int SINK_MAX_RESOURCE_ATTRS = 16;

/* Limits for static labels. A sink puts these on every record with the same
 * value, such as the environment or the region. A Loki stream's label set is
 * limited to 512 bytes, including the pod's own labels. So when the file is
 * read, the agent limits these labels and the cluster name together to
 * SINK_STATIC_LABELS_TEXT bytes. */
static constexpr int    SINK_MAX_STATIC_LABELS  = 8;
static constexpr size_t SINK_STATIC_VALUE_MAX   = 63;
static constexpr size_t SINK_STATIC_LABELS_TEXT = 192;

typedef struct {
    const char *name;
    const char *value;
} sink_kv;

/* What an OTLP sink puts in a LogRecord's body. LINE, the default, sends the
 * whole line, as the other sinks do. MESSAGE sends only the message that a
 * parser found, so that a line parsed into fields is not sent twice. This
 * saves about half the bytes on a 30-field access log. A line that no parser
 * handled is still sent whole. NONE is for a pipeline that reads only the
 * attributes. */
typedef enum {
    SINK_BODY_LINE = 0,
    SINK_BODY_MESSAGE,
    SINK_BODY_NONE,
} sink_body_mode;

/* How a sink compresses request bodies. OTLP repeats every attribute key on
 * every record, and gzip reduces 647 bytes a record to about 31. lz4 is for
 * an OTLP/HTTP receiver that accepts it. It is two to three times faster
 * than gzip, and its output is a fifth to a third larger. */
typedef enum {
    SINK_COMPRESS_DEFAULT = 0, /* the default of the sink and transport */
    SINK_COMPRESS_NONE,
    SINK_COMPRESS_GZIP,
    SINK_COMPRESS_LZ4,
} sink_compression;

/* Cloud Logging's limits for one entries.write request. A larger configured
 * batch is reduced to these limits. See sink_batch_entries(). */
static constexpr uint32_t CLOUD_LOGGING_MAX_ENTRIES = 1000;
static constexpr uint32_t CLOUD_LOGGING_MAX_REQUEST = 9u * 1024 * 1024;

typedef struct {
    const char *name;
    /* "stdout", "loki", "cloud_logging", "elasticsearch" or "otlp" */
    const char *type;
    const char *path; /* stdout sink: "-" for standard output, or a file */
    const char *url;

    uint32_t queue_records;
    uint64_t queue_bytes;
    uint64_t batch_bytes;
    uint32_t batch_entries;
    uint64_t batch_timeout_ms;
    /* The most batches that may be sent before their responses arrive. A
     * value above 1 runs that many copies of the sink, called lanes, behind
     * one queue (sink_lanes.c). */
    uint32_t batches_in_flight;

    /* Loki. */
    const char *tenant;  /* X-Scope-OrgID, for a multi-tenant Loki */
    /* Where to read a record's tenant from: "namespace", or the name of an
     * enrich.fields entry. A record without a usable value uses `tenant`. If
     * nullptr, every record uses `tenant`. */
    const char *tenant_from;
    /* The largest encoded push, as estimated by the sink. Keep it below
     * Loki's grpc_server_max_recv_msg_size, with room for error in the
     * estimate. */
    uint64_t    max_push_bytes;
    const char *ca_file; /* CA certificates for an https:// url */
    bool        insecure;
    bool        structured_metadata;
    uint64_t    timeout_ms;
    /* How long a connection may stay unused before the sink closes it. 0
     * means the client's default, CONN_IDLE_TIMEOUT_MS. */
    uint64_t    idle_timeout_ms;
    uint32_t    labels; /* SINK_LABEL_* */

    /* Parsed fields that also become stream labels, such as a status code.
     * Keep them few, because a field with many values multiplies the number
     * of Loki streams. */
    const char *label_fields[SINK_MAX_LABEL_FIELDS];
    uint32_t    label_field_count;

    /* Cloud Logging. All optional. On GKE the metadata server provides these
     * values. Set them to override it, off GKE or in tests. */
    const char *project;
    /* The cluster's name, which the agent cannot get from the Kubernetes API.
     * It becomes Loki's `cluster` label, Elasticsearch's
     * orchestrator.cluster.name and OTLP's k8s.cluster.name. */
    const char *cluster;
    const char *location;
    /* host:port of the metadata server. Tests set it to point the sink at a
     * stub. */
    const char *metadata_endpoint;
    /* Set by `transport: grpc`: protobuf over HTTP/2, the API's native
     * transport. The default is REST with JSON. Both send the same entries. */
    bool grpc;

    /* Loki and Elasticsearch: labels with the same value on every record.
     * The Loki sink sends them as stream labels. The Elasticsearch sink
     * writes them as fields.<name>, as Filebeat does. */
    sink_kv  static_labels[SINK_MAX_STATIC_LABELS];
    uint32_t static_label_count;

    /* Elasticsearch. `index` is required and is a name template (see
     * eswire.h). Credentials are read from files mounted from a Secret, not
     * from the ConfigMap. The sink reads them again when the server rejects
     * them, so rotating a credential needs no rollout. */
    const char *index;
    const char *pipeline;      /* an ingest pipeline to run server-side */
    const char *username;      /* HTTP basic auth, with password_file */
    const char *password_file;
    const char *api_key_file;  /* Authorization: ApiKey, instead of basic */
    /* Set each document's _id from the record's node, file and offset, so
     * that a document sent twice is stored once. On by default. When off,
     * Elasticsearch chooses the ids. Indexing is then cheaper, but a batch
     * resent after a lost response is stored twice. */
    bool        document_ids;

    /* OpenTelemetry. `url` is required. `transport` selects OTLP/HTTP or
     * OTLP/gRPC. Each backend uses its own auth header. `headers` holds
     * values from the ConfigMap that are not secret. `header_file` names a
     * file of "Name: value" lines mounted from a Secret, which keeps API keys
     * out of the ConfigMap. */
    sink_kv     headers[SINK_MAX_HEADERS];
    uint32_t    header_count;
    const char *header_file;
    /* Attributes added to every record's Resource, for facts that the agent
     * cannot get from the cluster, such as the environment or the region. */
    sink_kv          resource_attributes[SINK_MAX_RESOURCE_ATTRS];
    uint32_t         resource_attr_count;
    sink_body_mode   body_mode;
    sink_compression compression;

    /* A copy of parse.json.lift_nulls, made at load, so that a sink can
     * distinguish a JSON null from the string "null". When lift_nulls is
     * off, a JSON null never becomes a field, so a "null" that reaches a sink
     * is a string. */
    bool        lift_nulls;
} sink_config;

/* Returns the number of label names on a loki sink's streams, or 0 for other
 * sinks. Loki rejects a push with more than max_label_names_per_series. */
uint32_t config_stream_label_names(const sink_config *sc);

typedef struct {
    match_rule     match;
    multiline_rule rule;
} multiline_override;

typedef struct {
    multiline_rule      dflt;
    multiline_override *rules;
    uint32_t            rule_count;
} multiline_config;

typedef struct {
    match_rule match;
    text_mode  mode;
} text_override;

/* How to parse lines that are not JSON. It is set per container, because a
 * sidecar's format differs from the application's. */
typedef struct {
    text_mode      dflt;
    text_override *rules;
    uint32_t       rule_count;
} text_config;

typedef struct {
    match_rule  match;
    redact_rule rule;
} redact_override;

/* What to mask before a record reaches any sink. For the files it matches,
 * an override replaces the default completely. An override with empty keys
 * and shapes turns masking off for a workload. */
typedef struct {
    redact_rule      dflt;
    redact_override *rules;
    uint32_t         rule_count;
} redact_config;

typedef struct {
    const char *pods_dir;
    bool        start_at_end;

    /* Collect the agent's own container log. Off by default, because with a
     * stdout sink this creates a feedback loop, and any sink can amplify the
     * agent's own messages. See watcher.c and pipeline.c. */
    bool collect_self;

    /* Add a record after the log of a container instance that ended, with
     * its exit code, signal and the reason from the pod status. Off by
     * default, because the container did not write this record. Needs
     * enrich.kubernetes. */
    bool termination_records;

    /* Do not open a container's log when the rules discard every record it
     * could produce. This can be turned off, because the agent saves no
     * position for a file it does not read. When a rule change routes the
     * file again, the agent reads on from its last position, so it also
     * sends the records that the old rules discarded. */
    bool skip_unrouted;
    size_t      read_chunk;
    size_t      max_line_bytes;
    size_t      max_record_bytes;
    /* The most bytes of deleted files that the agent keeps open. See
     * watcher.h. 0 keeps none open. */
    size_t      max_deleted_bytes;
    uint32_t    max_open_files;
    uint32_t    inflight_per_file;
    /* True if the config file did not set inflight_per_file. The value is
     * then derived from what the sinks can have in flight. */
    bool        inflight_from_sinks;
    uint64_t    scan_interval_ms;
    /* How often files that are written steadily are read. See watcher.h. 0
     * reads every line as soon as it is written. */
    uint64_t    read_interval_ms;
    size_t      iteration_budget;

    /* How long a rotated file stays open after the agent last read data from
     * it. Its writer may still have it open, and no later scan finds the
     * rotated name. Each rotated file costs a file descriptor and an inotify
     * watch. */
    uint64_t    rotated_linger_ms;
    filter_set  filter;
} input_config;

typedef struct {
    const char *path;
    uint64_t    interval_ms;
} checkpoint_config;

typedef struct {
    uint32_t queue_records; /* defaults that each sink can override */
    uint64_t queue_bytes;
} buffer_config;

typedef struct {
    const char *listen;
    log_level   level;
    /* Count retired instructions with perf_event_open(), because the count
     * does not change with clock speed. On by default. If the call fails,
     * the cost is one syscall and one log line. Turn it off on a node whose
     * policy forbids the syscall. */
    bool instructions;
} telemetry_config;

typedef struct {
    /* How long the agent waits after SIGTERM for the sinks to deliver their
     * records. Records not yet checkpointed when it stops waiting are sent
     * again on the next start. Waiting forever would block a node drain.
     * Keep it below terminationGracePeriodSeconds. */
    uint64_t drain_timeout_ms;
} shutdown_config;

/* The sandbox layers that the process enables after startup (sandbox.h).
 * Both are on by default. Turning one off is allowed and logged. They cannot
 * change while the process runs. */
typedef struct {
    bool landlock; /* file system, TCP bind and IPC scopes, where supported */
    bool seccomp;  /* blocks exec, new processes, listening and more */
} security_config;



/* Where pod metadata comes from. */
typedef enum {
    /* Each agent watches the apiserver for the pods on its own node. This is
     * one watch per node, like the kubelets, and works well until the
     * cluster has many nodes. */
    POD_SOURCE_APISERVER = 0,
    /* A control plane watches the apiserver for the whole cluster and pushes
     * each node its pods. This adds a component, but the apiserver has two
     * watchers instead of hundreds, and the nodes need no RBAC for pods. */
    POD_SOURCE_CONTROL_PLANE,
} pod_source;

typedef struct {
    /* Watch the apiserver for the pods on this node, so that labels and
     * annotations are available to filters, routing and the sinks. */
    bool     kubernetes;
    /* Also watch namespaces, for rules and fields that read a namespace
     * label. When pods come from a control plane, the control plane sends
     * the namespaces too if its own config enables them. */
    bool     namespaces;
    pod_source source;
    uint64_t resync_ms;
    uint32_t max_labels_per_pod;
    uint32_t max_pods;

    /* The name of a pod annotation that overrides the routing table's sinks
     * for the pod's records. Its value is a comma-separated list of sink
     * names, or "none" to drop the records. This lets a team change routing
     * without editing the cluster's ConfigMap. An empty string turns the
     * annotation off. */
    const char *sink_annotation;

    /* For each part of a workload's identity, the pod labels that hold it, in
     * the order to try them. Indexed by workload_dim. No single label works
     * for every cluster, because "app", "app.kubernetes.io/name", "k8s-app"
     * and "component" are all in use. The first label that the pod has is
     * used. If the pod has none, that part stays empty. */
    label_fallbacks workload[WL_COUNT];

    /* enrich.fields: see pod_field in workload.h. */
    pod_field fields[POD_FIELDS_MAX];
    uint32_t  field_count;

    /* The label and annotation names that the settings above read, one per
     * line. When a pod has more labels than fit, these are kept first. The
     * names are unique and sorted by byte value. nullptr if there are none.
     * Built when the file is read. */
    const char *keep_first;

    /* Label each per-container counter with the application and container.
     * Off by default, because it multiplies about a dozen metric families by
     * the number of containers on the node. Counters that are not for one
     * container never get these labels. */
    bool workload_metrics;

    /* How long the agent waits at startup for the first pod list before it
     * reads logs, so that the first records are not attributed to "unknown".
     * A timeout is not an error. If the apiserver is slow or missing, the
     * agent starts anyway. */
    uint64_t startup_grace_ms;

    /* For tests only: how to reach the apiserver, including over plain HTTP.
     * A deployment reads these from the pod's environment and service
     * account files. */
    const char *endpoint;
    const char *ca_file;
    const char *token_file;
    bool        insecure;
    bool        plaintext;

    /* Only read when source is control_plane. */
    struct {
        const char *endpoint;   /* host:port of the control plane's Service */
        const char *token_file; /* the shared secret, from a mounted Secret */
        uint64_t    reconnect_min_ms;
        uint64_t    reconnect_max_ms;
    } control_plane;
} enrich_config;

/* Used only in control-plane mode. An agent checks these settings but does
 * not use them, so that one ConfigMap can serve both the DaemonSet and the
 * Deployment. */
typedef struct {
    const char *listen;
    uint32_t    max_subscribers;
    uint64_t    keepalive_ms;
    /* The buffer size per subscriber. A subscriber that would need more is
     * disconnected, and nothing more is queued for it. It then reconnects and
     * gets a fresh snapshot, which has a bounded size. */
    uint64_t    subscriber_buffer;
    const char *token_file;

    /* How long the apiserver may be unreachable before /healthz fails and
     * the kubelet replaces this pod. 0, the default, means never. If the
     * apiserver is down for everyone, a restarted replica has no pod list,
     * fails /readyz and leaves the Service, so the agents lose even the stale
     * cache. If you set it, set it well above the resync interval. */
    uint64_t    stale_restart_ms;

    /* The ConfigMap that holds the override document. Operators edit it with
     * kubectl. It survives restarts, and both replicas read the same one. */
    struct {
        const char *configmap;
        const char *key;
        uint64_t    poll_ms;
    } overrides;

    /* The DaemonSet's ConfigMap, which the control plane only reads. The
     * control plane checks LogConfig sink names against it and reads the
     * agents' sink annotation name from it. It is not sent to the agents,
     * which read their own copy. If configmap is not set, the control plane
     * does neither. */
    struct {
        const char *configmap;
        const char *key;
        uint64_t    poll_ms;
    } agent_config;

    /* The LogConfig resources. The control plane watches them across the
     * cluster, compiles them into one document and pushes it along with the
     * overrides. With status_updates false it only reads, for RBAC that
     * allows only get, list and watch. */
    struct {
        bool     enabled;
        uint64_t resync_ms;
        bool     status_updates;
    } logconfigs;
} control_plane_config;

typedef struct config {
    control_plane_config control_plane;
    arena    arena;
    uint32_t generation; /* incremented on every successful load */
    /* The number of owners beyond the first. See config_hold(). */
    uint32_t holds;
    /* The fnv1a64() hash and the length of the text that this config was
     * parsed from, to distinguish agents that run different files. Both are 0
     * for the built-in defaults. */
    uint64_t text_hash;
    size_t   text_len;

    input_config      input;
    checkpoint_config checkpoint;
    buffer_config     buffer;
    telemetry_config  telemetry;
    shutdown_config   shutdown;
    security_config   security;
    enrich_config     enrich;
    json_parse_config json;
    multiline_config  multiline;
    text_config       text;
    redact_config     redact;

    sink_config sinks[CONFIG_MAX_SINKS];
    uint32_t    sink_count;
    route_table routes;
    edit_table  edit; /* changes to a record's fields before routing */
} config;

/* Returns the built-in configuration: one stdout sink, a catch-all route, no
 * filters and no multiline. The agent uses it when there is no config file,
 * and every loaded file is applied on top of it. */
config *config_defaults(void);

/* Reads and validates the file at `path`. On failure, returns nullptr and
 * writes a one-line message into err, with the line number where possible. */
config *config_load(const char *path, char *err, size_t errcap);

/* Like config_load(), for a reload, but a file of only whitespace is an
 * error instead of meaning the defaults. A writer that truncates the file and
 * then writes it leaves it empty for a moment, and the defaults would send
 * every record to stdout. */
config *config_load_for_reload(const char *path, char *err, size_t errcap);

/* Returns true if the file at `path` now holds different text from the text
 * that `c` was read from. A file that cannot be read counts as unchanged. */
bool config_file_differs(const config *c, const char *path);

/* Parses a config from memory. Used by the tests and by config_load(). */
config *config_parse(const char *text, size_t len, char *err, size_t errcap);

/* Releases one owner's hold on `c`, and frees `c` when no owner is left. */
void config_free(config *c);

/* Adds an owner to `c` and returns `c`. config_free() frees `c` only after
 * every owner has released it. A sink holds the config that its lanes were
 * built from for its whole life, across reloads. */
config *config_hold(config *c);

/* Returns true if `next` may replace `cur` in a running agent. Settings that
 * are used only at startup, such as the log directory, the position file and
 * the listeners, need a restart. A change to one of them is an error, not
 * ignored, and the error names the setting in err. Sinks can change. See
 * config_sink_same(). */
bool config_reload_ok(const config *cur, const config *next, char *err, size_t errcap);

/* Returns the effective enrich.kubernetes.max_pods: the configured value, or
 * the default for the role. The default fits one node's pods for an agent,
 * and a whole cluster's pods for a control plane. */
uint32_t config_max_pods(const config *c, bool control_plane);

/* Returns true if two sinks have the same settings. A reload keeps an
 * unchanged sink and replaces a changed sink with a new one. If they differ,
 * *what is set to the config key of the first setting that differs. */
bool config_sink_same(const sink_config *a, const sink_config *b, const char **what);

/* Returns true if Loki accepts `id` as a tenant ID: 1 to 150 bytes of
 * letters, digits and !-_.*'(), and not "." or "..". */
bool config_loki_tenant_ok(const char *id);

/* Return the size of one batch for this sink, in entries and in bytes. A
 * destination's own limit can make it smaller than the configured value.
 * Everything sized from a batch, such as a sink's queue, a file's records in
 * flight and the records given to a lane, must use these functions. */
uint32_t sink_batch_entries(const sink_config *s);
uint64_t sink_batch_bytes(const sink_config *s);

/* Returns the index of the sink with this name, or -1. */
int config_sink_index(const config *c, const char *name);

/* Returns true if the `len` bytes at `name` are a valid sink name: letters,
 * digits, '.', '_' and '-', not empty, shorter than CONFIG_NAME_MAX, and not
 * "none". */
bool config_sink_name_ok(const char *name, size_t len);

/* ---------------------------------------------------------------- overlay --
 *
 * Routing rules that the control plane pushes. The agent checks them before
 * the routes in its config file. They change where a workload's logs go, and
 * what is filtered out, without a rollout. The document is a map with one
 * key:
 *
 *     overrides:
 *       - match: {namespace: payments, container: istio-proxy}
 *         action: drop
 *       - match: {label: "tier=debug", min_severity: error}
 *         sinks: [loki]
 *
 * The list uses the `routes:` syntax and the same parsing code. The overlay is
 * checked first, and the first matching rule is used. A record that no
 * override matches goes on to the file's routes. No rule may match
 * everything, because it would hide the file's whole routing table. An empty
 * or whitespace-only document means "no overrides".
 *
 * Sink names are looked up in `base`. A document that names a sink the agent
 * does not have is rejected as a whole, and the previous overlay stays
 * active. An overlay does not point into `base` and may outlive it.
 */
/* Limits on the overlay. Every agent compiles the overrides into each file's
 * routing program (edit.h), and again whenever they change. The document must
 * fit in one subscriber's stream buffer, together with the pod snapshot. Both
 * limits are far above any real set of overrides, so reaching one means that
 * a program is generating them. */
static constexpr unsigned CONFIG_OVERLAY_MAX_RULES = 1024u;
static constexpr unsigned CONFIG_OVERLAY_MAX_BYTES = 256u * 1024u;

typedef struct config_overlay config_overlay;

config_overlay *config_overlay_parse(const config *base, const char *text, size_t len, char *err,
                                     size_t errcap);
void            config_overlay_free(config_overlay *o);

const route_table *config_overlay_routes(const config_overlay *o);
const char        *config_overlay_text(const config_overlay *o);
size_t             config_overlay_text_len(const config_overlay *o);
uint32_t           config_overlay_generation(const config_overlay *o);
uint32_t           config_overlay_rule_count(const config_overlay *o);

/* Returns the overlay's name for sink `i`, or nullptr if `i` is past the last
 * sink. For tests. The overlay stores copies of the names, so that it can
 * outlive a reload. */
const char        *config_overlay_sink_name(const config_overlay *o, uint32_t i);

/* -------------------------------------------------------------- logconfig --
 *
 * The compiled LogConfig document. The control plane builds it from every
 * LogConfig custom resource in the cluster and pushes the whole document to
 * every agent. It is generated, not written by hand. Besides `version` it
 * has five sections. Two are not shown below: `text` has the same shape as
 * `multiline`, and `edit` has the ConfigMap's edit rules plus an origin.
 *
 *     version: 1
 *     routes:                        the routes:/overrides: syntax, plus a
 *       - origin: payments/checkout  required priority (the tier band) and
 *         priority: 40               the resource that each rule came from
 *         match: {namespace: payments, where: 'label.app == "checkout"'}
 *         sinks: [loki]
 *     collect:                       ordered, first match wins, checked
 *       - origin: payments/checkout  before the configured include/exclude
 *         match: {namespace: payments, container: istio-proxy}
 *         collect: false
 *     multiline:                     ordered. Unlike the configured rules,
 *       - origin: payments/checkout  these may match on labels, because the
 *         match: {namespace: payments}  rule is chosen after pod metadata
 *         mode: java                 arrives (see pipeline.c)
 *
 * `version` must be 1. A document from a newer control plane is rejected as a
 * whole, and the previous one stays active. An empty or whitespace-only
 * document means there are no LogConfigs. Otherwise the overlay's rules
 * apply: a document with the wrong shape is rejected as a whole, nothing
 * points into `base`, and no rule may match everything. A cluster-wide rule
 * uses `namespace: "*"`.
 *
 * One difference from the overlay: a resource that names a sink that `base`
 * does not have, or whose edit rules do not fit a record, is left out with
 * all its rules. The rest of the document still applies, because the
 * document holds every team's resources. With a nullptr `base` only the
 * shape is checked. The control plane uses this to check its own output.
 *
 * The limits are higher than the overlay's, because the document holds the
 * resources of a whole cluster. They are lower than what one NDJSON frame
 * and a subscriber's stream buffer can carry together with a pod snapshot. */
static constexpr unsigned CONFIG_LOGCONFIG_MAX_BYTES  = 512u * 1024u;
static constexpr unsigned CONFIG_LOGCONFIG_MAX_ROUTES = 1024u;
/* The limit for each section other than routes. */
static constexpr unsigned CONFIG_LOGCONFIG_MAX_RULES  = 1024u;

typedef struct config_logconfig config_logconfig;

config_logconfig *config_logconfig_parse(const config *base, const char *text, size_t len,
                                         char *err, size_t errcap);
void              config_logconfig_free(config_logconfig *d);

const route_table        *config_logconfig_routes(const config_logconfig *d);
/* Returns the resources' edit rules in the order they apply. They apply after
 * the ConfigMap's rules, with the cluster tier's rules first and the
 * application tier's rules last. */
const edit_table         *config_logconfig_edit(const config_logconfig *d);
const collect_rule       *config_logconfig_collect(const config_logconfig *d, uint32_t *count);
const multiline_override *config_logconfig_multiline(const config_logconfig *d, uint32_t *count);
const text_override      *config_logconfig_text(const config_logconfig *d, uint32_t *count);
const char               *config_logconfig_document(const config_logconfig *d);

/* Like config_overlay_sink_name(), and for the same reason. */
const char               *config_logconfig_sink_name(const config_logconfig *d, uint32_t i);
size_t                    config_logconfig_document_len(const config_logconfig *d);
uint32_t                  config_logconfig_generation(const config_logconfig *d);
/* Returns the number of rules in all five sections. */
uint32_t config_logconfig_rule_count(const config_logconfig *d);
/* Returns the number of resources that were left out with all their rules,
 * because they name a sink that `base` does not have, or because their edit
 * rules do not fit a record (see lc_edit_fits() in config.c). Fills the first
 * `cap` entries of origins and sinks. origins[i] is "namespace/name", or
 * nullptr for a rule without an origin. sinks[i] is the first missing sink,
 * or nullptr if the edit rules were the reason. */
uint32_t config_logconfig_left_out(const config_logconfig *d, const char **origins,
                                   const char **sinks, uint32_t cap);

/* Returns the multiline rule for a file, chosen by the identity taken from
 * its path. */
const multiline_rule *config_multiline_for(const config *c, const pod_identity *id);

/* Returns the multiline rule that the ConfigMap's rules choose for a file.
 * Never returns the default. Returns nullptr if no rule matches or if the
 * matching rule's mode is auto. A LogConfig rule with mode `auto` uses this
 * rule if there is one. */
const multiline_rule *config_multiline_rule_for(const config *c, const pod_identity *id);

/* Returns the redact rule for a file, chosen by the identity taken from its
 * path: the first matching rule, or else the default. Never returns
 * nullptr. */
const redact_rule *config_redact_for(const config *c, const pod_identity *id);

/* Returns the text parser for a file. Label and annotation conditions are
 * tested against the pod's metadata from the pod cache. config_text_for()
 * is the version that uses only the path. */
text_mode config_text_for_meta(const config *c, const pod_identity *id,
                               const struct pod_meta *meta);

/* Sets *out to the parser that the ConfigMap's rules choose for a file, and
 * returns true. Never uses the default. Returns false if no rule matches or
 * if the matching rule's mode is auto. A LogConfig rule with mode `auto`
 * uses this parser if there is one. */
bool config_text_rule_for_meta(const config *c, const pod_identity *id,
                               const struct pod_meta *meta, text_mode *out);

/* Returns true if any parse.text rule reads pod labels or annotations. Then
 * the result of config_text_for_meta() can change when metadata arrives, so
 * a cached result must also check the metadata generation. */
bool config_text_needs_meta(const config *c);

/* Returns true if the text rules cannot decide for this container yet,
 * because a rule evaluates to UNKNOWN before any rule evaluates to YES. When
 * a file is first found, the agent then delays it, so that no parser is
 * chosen while its pod is unknown. */
bool config_text_undecided(const config *c, const pod_identity *id,
                           const struct pod_meta *meta);

/* Returns the text parsing mode for a container, from parse.text.rules and
 * parse.text.default. TEXT_NONE means that a line that is not JSON stays a
 * plain message. */
text_mode config_text_for(const config *c, const pod_identity *id);

#endif /* LOGAGENT_CONFIG_H */
