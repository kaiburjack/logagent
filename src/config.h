/* config.h -- the agent's settings, bound from a YAML subset.
 *
 * Everything read at startup and on SIGHUP is one `config` object; its strings
 * point into the parsed YAML tree in its own arena. A reload builds a separate
 * object: applying it is a pointer swap, and rolling it back is a free.
 * Unknown keys are an error, so a misspelled setting is never ignored.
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
/* The most batches a sink may keep in flight, each its own lane. */
static constexpr unsigned CONFIG_MAX_IN_FLIGHT = 16;
static constexpr int      CONFIG_NAME_MAX  = 32;

/* Which path-derived facts become Loki stream labels. A closed set: each
 * distinct label combination is a separate Loki stream with its own index and
 * chunks. High-cardinality data belongs in structured metadata. */
static constexpr unsigned SINK_LABEL_NAMESPACE = 1u << 0;
static constexpr unsigned SINK_LABEL_POD       = 1u << 1;
static constexpr unsigned SINK_LABEL_CONTAINER = 1u << 2;
static constexpr unsigned SINK_LABEL_NODE      = 1u << 3;
static constexpr unsigned SINK_LABEL_STREAM    = 1u << 4;
static constexpr unsigned SINK_LABEL_POD_UID   = 1u << 5;
static constexpr unsigned SINK_LABEL_APP       = 1u << 6;
static constexpr unsigned SINK_LABEL_INSTANCE  = 1u << 7;
static constexpr unsigned SINK_LABEL_COMPONENT = 1u << 8;

/* The bit for a name in that set, or 0. Public so that eswire.h builds its
 * index template from the same list. */
uint32_t sink_label_bit_named(const char *name);

/* Enough to index a status code and a route; more belongs in a query. */
static constexpr int SINK_MAX_LABEL_FIELDS = 4;

/* A request header or a record attribute. The caps are small because these
 * are hand-written; needing more suggests typing in what the cluster knows. */
static constexpr int SINK_MAX_HEADERS        = 8;
static constexpr int SINK_MAX_RESOURCE_ATTRS = 16;

/* Labels a sink puts on every record with the same value: the environment,
 * the region. A Loki stream's label set is 512 bytes including the pod's own,
 * so these and the cluster name together are capped when the file is read. */
static constexpr int    SINK_MAX_STATIC_LABELS  = 8;
static constexpr size_t SINK_STATIC_VALUE_MAX   = 63;
static constexpr size_t SINK_STATIC_LABELS_TEXT = 192;

typedef struct {
    const char *name;
    const char *value;
} sink_kv;

/* What an OTLP LogRecord carries as its body. LINE, the default, is what the
 * other sinks send. MESSAGE sends only the message a parser found, so a line
 * lifted into fields travels once, not twice (about half the bytes on a
 * 30-field access log); an unparsed line still arrives whole. NONE is for a
 * pipeline that reads only the attributes. */
typedef enum {
    SINK_BODY_LINE = 0,
    SINK_BODY_MESSAGE,
    SINK_BODY_NONE,
} sink_body_mode;

/* What a request body is compressed with. OTLP repeats every attribute key on
 * every record: gzip takes 647 bytes a record to about 31. lz4 is for an
 * OTLP/HTTP receiver that takes it: two to three times faster than gzip, for
 * a fifth to a third more bytes. */
typedef enum {
    SINK_COMPRESS_DEFAULT = 0, /* whatever the sink and transport prefer */
    SINK_COMPRESS_NONE,
    SINK_COMPRESS_GZIP,
    SINK_COMPRESS_LZ4,
} sink_compression;

/* Cloud Logging's entries.write limits for one request. A larger batch is
 * lowered to these everywhere: see sink_batch_entries(). */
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
    /* Batches sent and awaiting a response. More than one runs that many
     * copies of the sink behind one queue (sink_lanes.c). */
    uint32_t batches_in_flight;

    /* Loki. */
    const char *tenant;  /* X-Scope-OrgID, for a multi-tenant Loki */
    /* Where a record's tenant is read from: "namespace", or the name of an
     * enrich.fields entry; `tenant` is then for a record without one.
     * nullptr: every record is under `tenant`. */
    const char *tenant_from;
    /* The largest encoded push: below Loki's grpc_server_max_recv_msg_size,
     * with room for the sink's size estimate to err high. */
    uint64_t    max_push_bytes;
    const char *ca_file; /* trust anchors for an https:// url */
    bool        insecure;
    bool        structured_metadata;
    uint64_t    timeout_ms;
    /* How long a connection may go unused before the sink closes it; 0 is
     * the clients' own CONN_IDLE_TIMEOUT_MS. */
    uint64_t    idle_timeout_ms;
    uint32_t    labels; /* SINK_LABEL_* */

    /* Lifted fields that also become stream labels, such as a status code.
     * Few: a field with many values multiplies Loki's streams. */
    const char *label_fields[SINK_MAX_LABEL_FIELDS];
    uint32_t    label_field_count;

    /* Cloud Logging. All optional: on GKE the metadata server supplies them;
     * these override it, off GKE or in tests. */
    const char *project;
    /* The cluster's name, which no agent can ask for: Loki's `cluster` label,
     * Elasticsearch's orchestrator.cluster.name, OTLP's k8s.cluster.name. */
    const char *cluster;
    const char *location;
    /* host:port of the metadata server, to point the sink at a stub. */
    const char *metadata_endpoint;
    /* `transport: grpc`: protobuf over HTTP/2, the API's native transport. The
     * default is the REST/JSON transcoding; the entries are the same. */
    bool grpc;

    /* Loki and Elasticsearch: labels with one value on every record. Stream
     * labels in Loki; fields.<name> in Elasticsearch, like Filebeat's. */
    sink_kv  static_labels[SINK_MAX_STATIC_LABELS];
    uint32_t static_label_count;

    /* Elasticsearch. `index`, a name template (see eswire.h), is required.
     * Credentials are files from a Secret, not the ConfigMap, re-read when the
     * server rejects them, so rotating one needs no rollout. */
    const char *index;
    const char *pipeline;      /* an ingest pipeline to run server-side */
    const char *username;      /* HTTP basic, with password_file */
    const char *password_file;
    const char *api_key_file;  /* Authorization: ApiKey, instead of basic */
    /* An _id from the record's node, file and offset, so a document sent twice
     * is stored once. On by default. Off lets the cluster choose ids: cheaper
     * to index, but a batch resent after a lost response is duplicated. */
    bool        document_ids;

    /* OpenTelemetry. `url` is required; `transport` picks OTLP/HTTP or
     * OTLP/gRPC. Each backend names its own auth header: `headers` holds
     * non-secret literals from the ConfigMap, and `header_file` names a file of
     * "Name: value" lines from a Secret, which keeps API keys out of it. */
    sink_kv     headers[SINK_MAX_HEADERS];
    uint32_t    header_count;
    const char *header_file;
    /* Attributes added to every record's Resource, for facts the cluster
     * cannot tell the agent -- which environment this is, which region. */
    sink_kv          resource_attributes[SINK_MAX_RESOURCE_ATTRS];
    uint32_t         resource_attr_count;
    sink_body_mode   body_mode;
    sink_compression compression;

    /* parse.json.lift_nulls, copied at load, so a sink can tell a lifted null
     * from a string that spells "null". With lifting off a JSON null never
     * becomes a field, so a "null" that reaches a sink is a real string. */
    bool        lift_nulls;
} sink_config;

/* How many label names a loki sink's streams carry; 0 for other sinks. Loki
 * refuses a push with more than its max_label_names_per_series. */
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

/* How to parse lines that are not JSON, per container: a sidecar's format is
 * not the application's. */
typedef struct {
    text_mode      dflt;
    text_override *rules;
    uint32_t       rule_count;
} text_config;

typedef struct {
    match_rule  match;
    redact_rule rule;
} redact_override;

/* What must be masked before a record reaches any sink. An override replaces
 * the default wholesale for the files it matches; empty keys and shapes opt a
 * workload out. */
typedef struct {
    redact_rule      dflt;
    redact_override *rules;
    uint32_t         rule_count;
} redact_config;

typedef struct {
    const char *pods_dir;
    bool        start_at_end;

    /* The agent's own container log. Off by default: a stdout sink makes a
     * feedback loop, and any sink amplifies. See watcher.c and pipeline.c. */
    bool collect_self;

    /* After the log of an ended container instance, a record of how it ended:
     * exit code, signal and the pod status's reason. Off by default, as the
     * container did not write it. Needs enrich.kubernetes. */
    bool termination_records;

    /* Do not open a container's log when the rules discard every record it
     * could produce. It can be turned off because an unread file records no
     * position: a rule change that routes it again resumes from where it was
     * last read, replaying records that were being discarded. */
    bool skip_unrouted;
    size_t      read_chunk;
    size_t      max_line_bytes;
    size_t      max_record_bytes;
    /* The most bytes of deleted files held open: see watcher.h. 0 is none. */
    size_t      max_deleted_bytes;
    uint32_t    max_open_files;
    uint32_t    inflight_per_file;
    /* The file did not set it: it is what the sinks can have in flight. */
    bool        inflight_from_sinks;
    uint64_t    scan_interval_ms;
    /* How often steadily written files are read: see watcher.h. Zero reads
     * every line as it is written. */
    uint64_t    read_interval_ms;
    size_t      iteration_budget;

    /* How long a rotated-away file stays open after it last produced data.
     * Its writer may still hold it, and no scan finds the rotated name later.
     * Costs a descriptor and an inotify watch per rotated file. */
    uint64_t    rotated_linger_ms;
    filter_set  filter;
} input_config;

typedef struct {
    const char *path;
    uint64_t    interval_ms;
} checkpoint_config;

typedef struct {
    uint32_t queue_records; /* per-sink defaults, overridable per sink */
    uint64_t queue_bytes;
} buffer_config;

typedef struct {
    const char *listen;
    log_level   level;
    /* Count instructions retired (perf_event_open), which do not move with
     * clock speed. On by default; failing costs a syscall and a log line.
     * Off is for a node whose policy forbids the syscall. */
    bool instructions;
} telemetry_config;

typedef struct {
    /* How long SIGTERM waits for the sinks to deliver what they hold. Giving up
     * replays records not yet checkpointed on the next start; waiting forever
     * blocks a node drain. Keep it below terminationGracePeriodSeconds. */
    uint64_t drain_timeout_ms;
} shutdown_config;

/* The sandbox layers the process enters after startup (sandbox.h). Both on by
 * default; off is allowed and logged. Fixed for the life of the process. */
typedef struct {
    bool landlock; /* file system, TCP bind, IPC scopes: what the kernel offers */
    bool seccomp;  /* no programs, processes, listeners, and the rest */
} security_config;



/* Where pod metadata comes from. */
typedef enum {
    /* This agent watches the apiserver for its own node's pods: one watcher
     * per node, as the kubelets have, fine until the node count is large. */
    POD_SOURCE_APISERVER = 0,
    /* A control plane watches once for the cluster and pushes each node its
     * slice: one more component, but two apiserver watchers instead of
     * hundreds, and no pod RBAC on the nodes. */
    POD_SOURCE_CONTROL_PLANE,
} pod_source;

typedef struct {
    /* Watch the apiserver for the pods on this node, so that labels and
     * annotations are available to filters, routing and the sinks. */
    bool     kubernetes;
    /* And the namespaces, for rules and fields that read a namespace label.
     * With pods from a control plane, it sends these too when its own file
     * enables them. */
    bool     namespaces;
    pod_source source;
    uint64_t resync_ms;
    uint32_t max_labels_per_pod;
    uint32_t max_pods;

    /* A pod annotation that overrides the routing table's sinks for its
     * records: comma-separated sink names, or "none" to drop, so a team needs
     * no change to the cluster's ConfigMap. The empty string turns it off. */
    const char *sink_annotation;

    /* Which pod labels name each part of a workload's identity, in the order
     * to try them; indexed by workload_dim. No one label fits a cluster: "app",
     * "app.kubernetes.io/name", "k8s-app" and "component" are all in use. The
     * first label the pod has wins; with none, the dimension stays empty. */
    label_fallbacks workload[WL_COUNT];

    /* enrich.fields: see pod_field in workload.h. */
    pod_field fields[POD_FIELDS_MAX];
    uint32_t  field_count;

    /* The label and annotation names a pod with more than fit keeps first,
     * one per line: every name the settings above read. Unique, in byte
     * order; nullptr for none. Built when the file is read. */
    const char *keep_first;

    /* Label each per-container counter with the application and container.
     * Off by default: it multiplies about a dozen families by the node's
     * containers. Counters not tied to one container are never labelled. */
    bool workload_metrics;

    /* How long startup waits for the first pod list before reading logs, so
     * the first records are not attributed to "unknown". Never fatal: with a
     * slow or absent apiserver the agent starts anyway. */
    uint64_t startup_grace_ms;

    /* Testing only: the apiserver's address, and plain HTTP. A deployment
     * reads these from the pod's environment and service-account files. */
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

/* Only read in control-plane mode, and ignored otherwise, so one ConfigMap can
 * serve both the DaemonSet and the Deployment. */
typedef struct {
    const char *listen;
    uint32_t    max_subscribers;
    uint64_t    keepalive_ms;
    /* Per subscriber. Past this the subscriber is dropped, not queued for: it
     * reconnects to a fresh snapshot, which is bounded. */
    uint64_t    subscriber_buffer;
    const char *token_file;

    /* How long the apiserver may be unreachable before /healthz fails and the
     * kubelet replaces this pod; zero, the default, never. When the apiserver
     * is down for everyone, a restarted replica has not listed, fails /readyz
     * and leaves the Service, so agents lose even the stale cache. If set, set
     * it well past the resync interval. */
    uint64_t    stale_restart_ms;

    /* The ConfigMap holding the override document. Operators edit it with
     * kubectl; it survives restarts, and both replicas read the same one. */
    struct {
        const char *configmap;
        const char *key;
        uint64_t    poll_ms;
    } overrides;

    /* The DaemonSet's ConfigMap, read-only: LogConfig sink names are checked
     * against it, and it names the agents' sink annotation. Not sent to the
     * agents, which read their own. Empty or absent skips both. */
    struct {
        const char *configmap;
        const char *key;
        uint64_t    poll_ms;
    } agent_config;

    /* The LogConfig resources, watched cluster-wide and compiled into one
     * document pushed beside the overrides. status_updates false runs
     * read-only, for RBAC that stops at get/list/watch. */
    struct {
        bool     enabled;
        uint64_t resync_ms;
        bool     status_updates;
    } logconfigs;
} control_plane_config;

typedef struct config {
    control_plane_config control_plane;
    arena    arena;
    uint32_t generation; /* bumped on every successful load */
    /* Owners beyond the first: see config_hold(). */
    uint32_t holds;
    /* fnv1a64() and length of the text this was parsed from, to tell agents on
     * different files apart. Both zero for the built-in defaults. */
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
    edit_table  edit; /* what is done to a record's fields before it is routed */
} config;

/* The built-in configuration: one stdout sink, a catch-all route, no filters,
 * no multiline. It runs when there is no config file, and every loaded file
 * is applied on top of it. */
config *config_defaults(void);

/* Reads and validates `path`. On failure returns nullptr and writes a one-line
 * message -- including the line number where possible -- into err. */
config *config_load(const char *path, char *err, size_t errcap);

/* As config_load, for a reload: a file of only blanks is refused, not read
 * as the defaults. A writer that truncates and then writes leaves one for a
 * moment, and the defaults send every record to stdout. */
config *config_load_for_reload(const char *path, char *err, size_t errcap);

/* Whether the file at `path` holds other text than `c` was read from. A file
 * that cannot be read counts as unchanged. */
bool config_file_differs(const config *c, const char *path);

/* Parses from memory. Used by the tests and by config_load itself. */
config *config_parse(const char *text, size_t len, char *err, size_t errcap);

/* Gives up one owner's hold on `c`, and frees it when that was the last. */
void config_free(config *c);

/* Adds an owner; config_free() frees `c` only when every owner has let go.
 * A sink keeps the configuration its lanes were made from for as long as it
 * lives, across reloads. Returns c. */
config *config_hold(config *c);

/* Whether `next` may replace `cur` in a running agent. Settings built into
 * what is made once (the log directory, the position file, the listeners)
 * need a restart and are refused, not ignored. Sinks can change: see
 * config_sink_same(). */
bool config_reload_ok(const config *cur, const config *next, char *err, size_t errcap);

/* enrich.kubernetes.max_pods as it applies: the value set, or the role's
 * default (one node's pods for an agent, a cluster's for a control plane). */
uint32_t config_max_pods(const config *c, bool control_plane);

/* Whether two sinks' settings are all the same. A reload keeps an unchanged
 * sink and replaces a changed one with a new sink. On a difference, *what
 * names the first differing setting as the file spells it. */
bool config_sink_same(const sink_config *a, const sink_config *b, const char **what);

/* Whether Loki takes `id` as a tenant: 1 to 150 bytes of letters, digits
 * and !-_.*'(), and not "." or "..". */
bool config_loki_tenant_ok(const char *id);

/* One batch of this sink, which a destination's own limit may make smaller
 * than the file says. Everything sized from a batch (a sink's queue, what a
 * file may have in flight, what a lane is handed) must use these. */
uint32_t sink_batch_entries(const sink_config *s);
uint64_t sink_batch_bytes(const sink_config *s);

/* Index of a sink by name, or -1. */
int config_sink_index(const config *c, const char *name);

/* Whether `len` bytes at `name` can name a sink: letters, digits, '.', '_'
 * and '-', shorter than CONFIG_NAME_MAX, and not "none". */
bool config_sink_name_ok(const char *name, size_t len);

/* ---------------------------------------------------------------- overlay --
 *
 * Routing rules pushed from the control plane, consulted before the file's
 * own. They change where a workload's logs go, and what is filtered out of
 * them, without a rollout. The document is a map with one key:
 *
 *     overrides:
 *       - match: {namespace: payments, container: istio-proxy}
 *         action: drop
 *       - match: {label: "tier=debug", min_severity: error}
 *         sinks: [loki]
 *
 * which is the `routes:` syntax, bound by the same code. The overlay is looked
 * up first and first match wins; a record no override matches falls through
 * to the file. No rule may match everything, as it would shadow the whole
 * file's table. An empty or whitespace-only document means "no overrides".
 *
 * Sink names are resolved against `base`: a document naming a sink the agent
 * lacks is refused whole, and the previous overlay stays active. An overlay
 * borrows nothing from `base` and may outlive it.
 */
/* Ceilings. Every agent compiles the overrides into each file's routing
 * program (edit.h), and again whenever they change; the bytes must reach each
 * agent within one subscriber's stream buffer, beside its pod snapshot. Both
 * are far above any real set of overrides, so hitting one means something is
 * generating them. */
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

/* The name an overlay knows sink `i` by, or nullptr past the last. For tests:
 * the names are copies, which is what lets an overlay outlive a reload. */
const char        *config_overlay_sink_name(const config_overlay *o, uint32_t i);

/* -------------------------------------------------------------- logconfig --
 *
 * The compiled LogConfig document: what the control plane makes of every
 * LogConfig custom resource in the cluster, pushed whole to every agent. It
 * is machine-written. Beside `version` it has five sections. Not shown:
 * `text` is shaped like `multiline`, and `edit` takes the ConfigMap's edit
 * rules plus an origin.
 *
 *     version: 1
 *     routes:                        the routes:/overrides: language, plus a
 *       - origin: payments/checkout  mandatory priority (the tier band) and
 *         priority: 40               the resource each rule came from
 *         match: {namespace: payments, where: 'label.app == "checkout"'}
 *         sinks: [loki]
 *     collect:                       ordered, first match wins, consulted
 *       - origin: payments/checkout  before the configured include/exclude
 *         match: {namespace: payments, container: istio-proxy}
 *         collect: false
 *     multiline:                     ordered; may match on labels, unlike the
 *       - origin: payments/checkout  configured rules, because resolution
 *         match: {namespace: payments}  waits for pod metadata (see pipeline)
 *         mode: java
 *
 * `version` must be 1: a document from a newer control plane is refused whole
 * and the previous one stays active. An empty or whitespace-only document
 * means no LogConfigs anywhere. Otherwise as the overlay: a document wrong in
 * shape is refused whole, nothing is borrowed from `base`, and no rule may
 * match everything (a cluster-wide rule says `namespace: "*"`).
 *
 * One difference: a resource that names a sink `base` lacks, or whose edit
 * rules do not fit a record, is left out with all its rules and the rest
 * applies, since the document is every team's. A nullptr `base` checks shape
 * only, for the control plane checking its own output.
 *
 * The ceilings are above the overlay's, as the document holds a whole
 * cluster's resources, and below what one NDJSON frame and a subscriber's
 * stream buffer carry beside a pod snapshot. */
static constexpr unsigned CONFIG_LOGCONFIG_MAX_BYTES  = 512u * 1024u;
static constexpr unsigned CONFIG_LOGCONFIG_MAX_ROUTES = 1024u;
static constexpr unsigned CONFIG_LOGCONFIG_MAX_RULES  = 1024u; /* per non-route section */

typedef struct config_logconfig config_logconfig;

config_logconfig *config_logconfig_parse(const config *base, const char *text, size_t len,
                                         char *err, size_t errcap);
void              config_logconfig_free(config_logconfig *d);

const route_table        *config_logconfig_routes(const config_logconfig *d);
/* The resources' edit rules, in the order they apply: after the
 * ConfigMap's, the cluster tier's first and the application tier's last. */
const edit_table         *config_logconfig_edit(const config_logconfig *d);
const collect_rule       *config_logconfig_collect(const config_logconfig *d, uint32_t *count);
const multiline_override *config_logconfig_multiline(const config_logconfig *d, uint32_t *count);
const text_override      *config_logconfig_text(const config_logconfig *d, uint32_t *count);
const char               *config_logconfig_document(const config_logconfig *d);

/* As config_overlay_sink_name, and for the same reason. */
const char               *config_logconfig_sink_name(const config_logconfig *d, uint32_t i);
size_t                    config_logconfig_document_len(const config_logconfig *d);
uint32_t                  config_logconfig_generation(const config_logconfig *d);
/* Rules across all five sections. */
uint32_t config_logconfig_rule_count(const config_logconfig *d);
/* How many resources were left out, with all their rules: for naming a sink
 * `base` lacks, or for edit rules that do not fit a record (see lc_edit_fits
 * in config.c). The first `cap` are described: "namespace/name" (nullptr for
 * a rule naming none) and the first missing sink, or nullptr for edit. */
uint32_t config_logconfig_left_out(const config_logconfig *d, const char **origins,
                                   const char **sinks, uint32_t cap);

/* The multiline rule that applies to a file, by its path-derived identity. */
const multiline_rule *config_multiline_for(const config *c, const pod_identity *id);

/* The ConfigMap's explicitly configured multiline rule for a file, or nullptr:
 * rules only, never the default. What a LogConfig's `auto` yields to. */
const multiline_rule *config_multiline_rule_for(const config *c, const pod_identity *id);

/* The redact rule for a file, by its path-derived identity: the first
 * matching rule, else the default. Never nullptr. */
const redact_rule *config_redact_for(const config *c, const pod_identity *id);

/* The text parser for a file, testing label and annotation conditions
 * against the pod cache. config_text_for is the path-only form. */
text_mode config_text_for_meta(const config *c, const pod_identity *id,
                               const struct pod_meta *meta);

/* The ConfigMap's explicitly configured parser for a file, or false: rules
 * only, never the default. What a LogConfig's `auto` yields to. */
bool config_text_rule_for_meta(const config *c, const pod_identity *id,
                               const struct pod_meta *meta, text_mode *out);

/* Whether any parse.text rule reads pod labels or annotations. If so, the
 * result above changes as metadata arrives, so a memo of it must also watch
 * the metadata generation. */
bool config_text_needs_meta(const config *c);

/* Whether the text rules cannot decide this container yet: some rule is
 * UNKNOWN before any is YES. The accept-time deferral holds the file on this,
 * so no parser is chosen while its pod is unknown. */
bool config_text_undecided(const config *c, const pod_identity *id,
                           const struct pod_meta *meta);

/* The text parsing mode for a container, from parse.text.rules and its
 * default. TEXT_NONE means a line that is not JSON stays a plain message. */
text_mode config_text_for(const config *c, const pod_identity *id);

#endif /* LOGAGENT_CONFIG_H */
