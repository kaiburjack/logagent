/* config.h -- the agent's settings, bound from a YAML subset.
 *
 * Everything logagent reads at startup and re-reads on SIGHUP lives in one
 * `config` object, and every string in it is allocated from that object's own
 * arena. Loading a new configuration therefore builds a completely separate
 * object; nothing is patched in place and nothing is shared with the running
 * one. Applying a reload is a pointer swap, and rolling one back is a free.
 *
 * The parsed YAML tree is allocated from the same arena, which is why the
 * bound strings can simply point into it instead of being copied again.
 *
 * Unknown keys are an error, not a warning. A misspelled setting that is
 * silently ignored is the worst kind of configuration bug: everything looks
 * fine and nothing does what it says.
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
/* control_plane.ui.hosts: a proxy's name or two, not a directory. */
static constexpr unsigned CONFIG_UI_HOSTS_MAX = 16;

/* Which path-derived facts become Loki stream labels.
 *
 * A closed set on purpose. Every distinct combination of stream labels is a
 * separate stream in Loki, with its own index and its own chunks, so this is
 * the one place in the configuration where a careless value costs real money
 * on the server. Anything genuinely high-cardinality belongs in structured
 * metadata, which is where the lifted JSON fields already go. */
static constexpr unsigned SINK_LABEL_NAMESPACE = 1u << 0;
static constexpr unsigned SINK_LABEL_POD       = 1u << 1;
static constexpr unsigned SINK_LABEL_CONTAINER = 1u << 2;
static constexpr unsigned SINK_LABEL_NODE      = 1u << 3;
static constexpr unsigned SINK_LABEL_STREAM    = 1u << 4;
static constexpr unsigned SINK_LABEL_POD_UID   = 1u << 5;
static constexpr unsigned SINK_LABEL_APP       = 1u << 6;
static constexpr unsigned SINK_LABEL_INSTANCE  = 1u << 7;
static constexpr unsigned SINK_LABEL_COMPONENT = 1u << 8;

/* The bit a name in that vocabulary goes by, or 0 for a name that is not one
 * of them. Public because an Elasticsearch index template is built from the
 * same closed set -- see eswire.h -- and two lists of the same nine names
 * would eventually be two different lists. */
uint32_t sink_label_bit_named(const char *name);

/* Enough to index a status code and a route, which is what people ask for.
 * More than that and the answer is a query, not an index. */
static constexpr int SINK_MAX_LABEL_FIELDS = 4;

/* A header a request carries, or an attribute every record carries. Both are
 * arbitrary name/value pairs an operator supplies, so they are one type.
 *
 * The caps are small because these are hand-written: the vendor header an
 * endpoint wants plus the tenancy header a gateway in front of it wants, and
 * a handful of facts about the deployment. Anything longer is a sign that
 * something which should come from the cluster is being typed in instead. */
static constexpr int SINK_MAX_HEADERS        = 8;
static constexpr int SINK_MAX_RESOURCE_ATTRS = 16;

/* Labels a sink puts on every record with the same value: which environment
 * this is, which region. A Loki stream's label set is 512 bytes with the
 * pod's own in it, so what these and the cluster's name may take of it
 * together is bounded where the file is read. */
static constexpr int    SINK_MAX_STATIC_LABELS  = 8;
static constexpr size_t SINK_STATIC_VALUE_MAX   = 63;
static constexpr size_t SINK_STATIC_LABELS_TEXT = 192;

typedef struct {
    const char *name;
    const char *value;
} sink_kv;

/* What an OTLP LogRecord carries as its body.
 *
 * LINE is what the other sinks do and the default. MESSAGE sends it only when
 * a parser named one, so a line lifted entirely into fields travels once
 * instead of twice -- worth about half the bytes on an access log with thirty
 * fields, and nothing at all on a line nobody parsed, which still arrives
 * whole. NONE is for a pipeline that reads only the attributes. */
typedef enum {
    SINK_BODY_LINE = 0,
    SINK_BODY_MESSAGE,
    SINK_BODY_NONE,
} sink_body_mode;

/* What a request body is compressed with.
 *
 * OTLP repeats every attribute key on every record, so this is worth more here
 * than anywhere else in the tree: measured on a real export, gzip takes 647
 * bytes a record down to about 31. lz4 is the OTLP sink's other one, over
 * HTTP, for a receiver that takes it: two to three times quicker than gzip on
 * such bodies, for a fifth to a third more bytes. */
typedef enum {
    SINK_COMPRESS_DEFAULT = 0, /* whatever the sink and transport prefer */
    SINK_COMPRESS_NONE,
    SINK_COMPRESS_GZIP,
    SINK_COMPRESS_LZ4,
} sink_compression;

/* What Cloud Logging's entries.write takes in one request, whatever a sink
 * is told: the sink lowers a larger batch to these, and so does everything
 * that is sized from a batch -- see sink_batch_entries(). */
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
    /* How many batches this sink may have sent and not yet had answered.
     * One is a sink as it is; more is that many of it behind one queue, for
     * a destination whose round trip is the ceiling. See sink_lanes.c. */
    uint32_t batches_in_flight;

    /* Loki. */
    const char *tenant;  /* X-Scope-OrgID, for a multi-tenant Loki */
    /* Where a record's own tenant is read from: "namespace", or the name
     * of an enrich.fields entry. `tenant` is then for the record without
     * one. nullptr: every record is under `tenant`. */
    const char *tenant_from;
    /* The largest encoded push the sink will send: Loki's
     * server.grpc_server_max_recv_msg_size, with room for the estimate the
     * sink admits records on to be generous. */
    uint64_t    max_push_bytes;
    const char *ca_file; /* trust anchors for an https:// url */
    bool        insecure;
    bool        structured_metadata;
    uint64_t    timeout_ms;
    /* How long a connection may go unused before the sink closes it; 0 is
     * the clients' own CONN_IDLE_TIMEOUT_MS. */
    uint64_t    idle_timeout_ms;
    uint32_t    labels; /* SINK_LABEL_* */

    /* Fields lifted out of the log line that become stream labels too, so
     * that "show me the 5xx" is an index lookup rather than a scan. Kept
     * small and separate from `labels` on purpose: these values come from the
     * log line, and a field with many distinct values -- a request id, a
     * duration -- would multiply Loki's streams by its cardinality. */
    const char *label_fields[SINK_MAX_LABEL_FIELDS];
    uint32_t    label_field_count;

    /* Cloud Logging. All optional: on GKE the metadata server supplies them,
     * and these override it -- for a cluster that is not GKE, or for a test
     * that has no metadata server at all. */
    const char *project;
    /* The cluster's name, which no agent can ask the cluster for. Loki takes
     * it as the stream label `cluster`, Elasticsearch as
     * orchestrator.cluster.name and OpenTelemetry as k8s.cluster.name: what
     * tells two clusters' records apart in a destination they share. */
    const char *cluster;
    const char *location;
    /* host:port of the metadata server. Exists so the sink can be pointed at a
     * stub; there is no other reason to move it. */
    const char *metadata_endpoint;
    /* `transport: grpc` -- the entries go out as protobuf over HTTP/2, which
     * is the API's native transport and what Google's own clients speak. The
     * default is the REST/JSON transcoding the sink was built on, because that
     * is the one with a year of evidence behind it. The entries themselves are
     * identical either way. */
    bool grpc;

    /* Loki and Elasticsearch: labels every record carries, the same for
     * all. Stream labels in Loki, and fields.<name> in an Elasticsearch
     * document -- the place Filebeat's own `fields:` setting writes to. */
    sink_kv  static_labels[SINK_MAX_STATIC_LABELS];
    uint32_t static_label_count;

    /* Elasticsearch. `index` is a name template -- see eswire.h -- and is
     * the one required setting; the rest are optional.
     *
     * The credentials are files rather than values so that they arrive from a
     * Secret and never sit in the ConfigMap beside the routing rules. They are
     * re-read when the server rejects them, so rotating one is a Secret update
     * and not a rollout. */
    const char *index;
    const char *pipeline;      /* an ingest pipeline to run server-side */
    const char *username;      /* HTTP basic, with password_file */
    const char *password_file;
    const char *api_key_file;  /* Authorization: ApiKey, instead of basic */
    /* Each document carries an _id made from where its record is -- node,
     * file, offset -- so that a document sent twice is one document. On
     * unless turned off: an id of the cluster's own choosing is cheaper to
     * index, and is what a batch sent again after a lost answer duplicates
     * under. */
    bool        document_ids;

    /* OpenTelemetry. `url` is the collector or vendor endpoint and is the one
     * required setting; `transport` chooses between OTLP/HTTP and OTLP/gRPC,
     * which carry the identical message.
     *
     * Authentication is two keys because OTLP has no one header for it: every
     * backend names its own -- x-honeycomb-team, dd-api-key, api-key,
     * authorization -- so `headers` takes whatever this one wants. It holds
     * literals from the ConfigMap, for the ones that are routing rather than
     * secret (a tenant id, say); `header_file` names a file of "Name: value"
     * lines from a Secret, for the ones that are. Splitting them is what keeps
     * an API key out of a ConfigMap without giving up on reaching the vendor
     * that wants it. */
    sink_kv     headers[SINK_MAX_HEADERS];
    uint32_t    header_count;
    const char *header_file;
    /* Attributes added to every record's Resource, for facts the cluster
     * cannot tell the agent -- which environment this is, which region. */
    sink_kv          resource_attributes[SINK_MAX_RESOURCE_ATTRS];
    uint32_t         resource_attr_count;
    sink_body_mode   body_mode;
    sink_compression compression;

    /* Copied from parse.json.lift_nulls when the configuration is loaded, so a
     * sink knows whether a lifted "null" is a null the line stated or a string
     * that spells one.
     *
     * It has to be a copy rather than a lookup because it is the same question
     * in both places and only the lift knows the answer: with lifting off, a
     * JSON null never becomes a field at all, so the only four bytes spelling
     * "null" that can reach a sink are a genuine string -- and rendering that
     * as a null would be inventing something the line did not say. */
    bool        lift_nulls;
} sink_config;

/* How many label names a stream of this sink carries, for a loki sink; 0
 * for another. Loki refuses a push in which a stream has more than its
 * max_label_names_per_series. */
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

/* How to parse lines that are not JSON. Per container, because a cluster runs
 * more than one kind of workload and the sidecar's format is not the
 * application's. */
typedef struct {
    text_mode      dflt;
    text_override *rules;
    uint32_t       rule_count;
} text_config;

typedef struct {
    match_rule  match;
    redact_rule rule;
} redact_override;

/* What must be masked before a record reaches any sink. The default applies
 * everywhere; an override replaces it wholesale for the files its match
 * covers, which is also how a workload whose business is secrets opts out:
 * empty keys, empty shapes. */
typedef struct {
    redact_rule      dflt;
    redact_override *rules;
    uint32_t         rule_count;
} redact_config;

typedef struct {
    const char *pods_dir;
    bool        start_at_end;

    /* Whether to collect the agent's own container log. Off by default: with a
     * sink that writes to stdout it is a feedback loop, and even with a network
     * sink one log line per delivered record would amplify without bound. See
     * the self-exclusion notes in watcher.c and pipeline.c. */
    bool collect_self;

    /* At the end of the log of a container instance that has ended, a
     * record of how it did -- its exit code, the signal and the reason its
     * pod's status gives. Off by default: it is a record the container did
     * not write. Needs the pods (enrich.kubernetes). */
    bool termination_records;

    /* Stop reading a container's log when the rules discard every record it
     * could produce.
     *
     * A `drop` rule already costs the read, the parse and the copy before the
     * record is thrown away, which for a chatty sidecar nobody collects is the
     * largest thing the agent does for no result. Proving from the rules that
     * nothing can escape lets the file simply not be opened.
     *
     * The one visible consequence, and the reason this can be turned off: a
     * file that is not read has no position recorded, so a rule change that
     * makes it interesting again resumes from wherever it was last read rather
     * than from the moment the rule changed -- a bounded replay of records
     * that were, until then, being discarded anyway. */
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
    /* How often files that are being written steadily are read: see
     * watcher.h. Zero reads every line as it is written. */
    uint64_t    read_interval_ms;
    size_t      iteration_budget;

    /* How long a rotated-away file is held open after it last produced
     * anything. Reaching the end of a file is not the same as nobody writing
     * to it again -- the process that owns it still has the descriptor -- and
     * closing early loses those lines permanently, because the rotated name is
     * not a *.log and no later scan finds it. Costs one descriptor and one
     * inotify watch per rotated file for this long. */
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
    /* Whether to count instructions retired, which means asking the kernel for
     * a performance counter with perf_event_open.
     *
     * On by default because where it works it is the best efficiency number
     * the agent has -- instructions do not move when the clock speed does --
     * and where it does not, it costs one syscall at startup and one log line.
     * Off is for a node whose policy would rather the syscall were not
     * attempted at all, which is a real want and not one worth arguing with.
     */
    bool instructions;
} telemetry_config;

typedef struct {
    /* How long SIGTERM waits for the sinks to finish what they are holding.
     * Records already taken out of a queue are not yet checkpointed, so giving
     * up early replays them on the next start -- and waiting forever means a
     * node drain blocks on an unreachable Loki. Keep it comfortably below the
     * pod's terminationGracePeriodSeconds, or the kubelet will decide for
     * you. */
    uint64_t drain_timeout_ms;
} shutdown_config;

/* The layers of the sandbox the process puts itself in once it has started
 * (sandbox.h). Both on by default; off is allowed and said at startup. Fixed
 * for the life of the process: neither can be undone, nor added to later. */
typedef struct {
    bool landlock; /* file system, TCP bind, IPC scopes: what the kernel offers */
    bool seccomp;  /* no programs, processes, listeners, and the rest */
} security_config;



/* Where pod metadata comes from. */
typedef enum {
    /* This agent watches the apiserver for its own node's pods. One watcher
     * per node, which is what every kubelet already does and is fine until
     * the node count makes it not. */
    POD_SOURCE_APISERVER = 0,
    /* A control plane watches once for the whole cluster and pushes this node
     * its slice. Costs a component and a dependency; buys the apiserver two
     * watchers instead of two hundred, takes pod RBAC off every node, and puts
     * something in the cluster that can watch resources an agent cannot. */
    POD_SOURCE_CONTROL_PLANE,
} pod_source;

typedef struct {
    /* Watch the apiserver for the pods on this node, so that labels and
     * annotations are available to filters, routing and the sinks. */
    bool     kubernetes;
    /* And the cluster's namespaces, so that a rule can ask about a label of
     * a pod's namespace and a field can be read from one. An agent that is
     * told its pods by a control plane is told these by it, when the
     * control plane's own file says the same. */
    bool     namespaces;
    pod_source source;
    uint64_t resync_ms;
    uint32_t max_labels_per_pod;
    uint32_t max_pods;

    /* A pod annotation that overrides which sinks its records go to, whatever
     * the routing table decided. The value is a comma-separated list of sink
     * names, or "none" to drop.
     *
     * This exists because the routing table is central and the knowledge often
     * is not: the team that owns a workload knows their debug traffic does not
     * belong in Cloud Logging, and should not have to send a pull request
     * against a cluster-wide ConfigMap to say so. Setting it to the empty
     * string turns the mechanism off entirely, for a cluster where that
     * delegation is not wanted. */
    const char *sink_annotation;

    /* Which pod labels name each part of a workload's identity, in the order
     * to try them. Indexed by workload_dim: app, instance, component.
     *
     * One label cannot be right for a whole cluster. "app" is what Istio,
     * kubectl's own generators and most charts set; "app.kubernetes.io/name"
     * is what the recommended label set says; "k8s-app" is what the things in
     * kube-system have used since before either existed; and the control plane
     * itself uses "component". A real cluster runs all of them at once, so
     * asking for a single name loses the identity of every pod that spells it
     * differently -- on its records, on its metrics, and silently.
     *
     * Each dimension resolves independently and the first label the pod
     * carries wins. A pod carrying none of them for a dimension simply has
     * nothing for it. */
    label_fallbacks workload[WL_COUNT];

    /* enrich.fields: see pod_field in workload.h. */
    pod_field fields[POD_FIELDS_MAX];
    uint32_t  field_count;

    /* The labels and annotations a pod with more than fit keeps before its
     * others, one name a line: the annotation it names its sinks with, the
     * labels `workload` reads, and what `fields` reads of the pod and of its
     * namespace. Each once, in byte order. Nullptr for none. Made when the
     * file is read. */
    const char *keep_first;

    /* Label every counter that belongs to one container's log with the
     * application and the container it came from, so "which workload is
     * producing all this" and "which workload is dropping records" are
     * queries rather than inferences.
     *
     * Off by default: it multiplies about a dozen families by the number of
     * containers on the node, which is worth it on a node running a dozen
     * services and a poor trade on one running two hundred. Counters that
     * cannot be attributed to a single container -- a sink's batches, the
     * process's own memory -- are never labelled either way. */
    bool workload_metrics;

    /* How long to wait at startup for the first pod list before reading any
     * logs. Without it a container's first records are attributed to
     * "unknown" and its first Loki entries land in a stream of their own,
     * because the cache is not warm yet. Bounded and never fatal: if the
     * apiserver is slow or absent the agent starts anyway. */
    uint64_t startup_grace_ms;

    /* Testing only: where the apiserver is, and whether to speak plain HTTP
     * to it. A real deployment reads these from the pod's own environment and
     * projected service-account files. */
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
    /* Per subscriber. Past this the subscriber is dropped rather than queued
     * for: it reconnects and gets a fresh snapshot, which is bounded, whereas
     * queueing for a peer that has stopped reading is not. */
    uint64_t    subscriber_buffer;
    const char *token_file;

    /* How long the apiserver may be unreachable before /healthz starts
     * failing, so the kubelet destroys this pod and starts another.
     *
     * Zero -- the default -- never does that, and that is the safe answer
     * rather than the timid one. A restart only helps when the trouble is
     * this pod's alone: a poisoned network namespace, which a new pod IP
     * escapes. When the apiserver is down for everybody it helps nothing and
     * costs plenty, because a replica that restarts has not listed, so it
     * fails /readyz, leaves the Service endpoints, and takes the fleet from
     * "enriching from a stale cache" to "no control plane to subscribe to at
     * all". A stale answer beats no answer.
     *
     * So it is opt-in, and worth opting into where the first failure is the
     * likely one. Set it well past the resync interval: anything shorter
     * restarts a replica that was about to repair itself. */
    uint64_t    stale_restart_ms;

    /* The web interface: viewing what the fleet is doing, and editing the
     * override document. Empty disables it entirely, which is the setting to
     * reach for on a cluster where nobody should be changing logging without
     * a ConfigMap review. */
    struct {
        const char *listen;
        /* Nothing in front of it. Reaching the port is authorisation to change
         * what the whole fleet collects, so what actually stands between an
         * operator and that is the NetworkPolicy and, in practice, kubectl
         * port-forward. Deployments that need more put an authenticating proxy
         * in front and keep this bound where only that proxy can reach it.
         *
         * The names the page answers to besides localhost and an address --
         * that proxy's, say. Any other is a page elsewhere reaching it through
         * the operator's browser (cpui.c, host_is_ours). */
        const char *hosts[CONFIG_UI_HOSTS_MAX];
        uint32_t    host_count;
    } ui;

    /* Where the override document lives. A ConfigMap rather than memory,
     * because it has to survive a rolling restart, be the same for both
     * replicas, and be readable by somebody holding kubectl and no access to
     * this process at all. */
    struct {
        const char *configmap;
        const char *key;
        uint64_t    poll_ms;
    } overrides;

    /* The DaemonSet's own ConfigMap, read to show the routing an override is
     * placed into. Read-only, and not what any agent is told -- each agent
     * reads this file itself. The control plane holds it purely so the web
     * interface can show the rules an operator is inserting between, rather
     * than asking them to remember what is in it.
     *
     * Empty, or absent, means the page shows overrides alone. */
    struct {
        const char *configmap;
        const char *key;
        uint64_t    poll_ms;
    } agent_config;

    /* The LogConfig custom resources: watched cluster-wide, compiled into
     * one document, pushed beside the overrides. The group and version are
     * compiled in -- they are the wire contract with the CRD, not a
     * deployment choice. status_updates false runs read-only, for a
     * deployment whose RBAC stops at get/list/watch. */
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
    /* fnv1a64() of the text this was parsed from and how long that was: what
     * the configuration is, for telling an agent on one file from an agent
     * on another. Both zero for the built-in defaults, which no text made. */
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
 * no multiline. This is what runs when no config file is present, and it is
 * also the base every loaded file is applied on top of. */
config *config_defaults(void);

/* Reads and validates `path`. On failure returns nullptr and writes a one-line
 * message -- including the line number where possible -- into err. */
config *config_load(const char *path, char *err, size_t errcap);

/* The same, for a reload: a file that holds nothing but blanks is refused
 * rather than read as the built-in defaults. A writer that truncates and
 * then writes leaves one for a moment, and the defaults are the costliest
 * way to read it -- standard output for every record, and no rules. */
config *config_load_for_reload(const char *path, char *err, size_t errcap);

/* Whether the file at `path` holds other text than the text `c` was read
 * from. A file that cannot be read says nothing it has changed to. */
bool config_file_differs(const config *c, const char *path);

/* Parses from memory. Used by the tests and by config_load itself. */
config *config_parse(const char *text, size_t len, char *err, size_t errcap);

/* Gives up one owner's hold on `c`, and frees it when that was the last. */
void config_free(config *c);

/* Another owner for `c`, which config_free() then frees only when every owner
 * has let go of it: a sink whose lanes are made from its settings keeps the
 * configuration they are in for as long as the sink lives, whatever reloads
 * replace it as the agent's. Returns c. */
config *config_hold(config *c);

/* Whether `next` may replace `cur` in a running agent. Settings that are wired
 * into open file descriptors and sockets made once -- the log directory, the
 * position file, the telemetry listener -- cannot be changed without a
 * restart, and saying so is better than pretending to apply them. Sinks can:
 * see config_sink_same(). */
bool config_reload_ok(const config *cur, const config *next, char *err, size_t errcap);

/* enrich.kubernetes.max_pods as it applies: what was said, or what the role
 * caches when nothing was -- one node's pods for an agent, a cluster's for
 * a control plane. */
uint32_t config_max_pods(const config *c, bool control_plane);

/* Whether two sinks' settings are the same in every respect: a reload keeps a
 * sink whose settings are, and replaces one whose settings are not by a sink
 * made from the new ones. When they differ, *what names the first setting
 * that does, as the file spells it. */
bool config_sink_same(const sink_config *a, const sink_config *b, const char **what);

/* Whether Loki takes `id` as a tenant: 1 to 150 bytes of letters, digits
 * and !-_.*'(), and not "." or "..". */
bool config_loki_tenant_ok(const char *id);

/* What one batch of this sink is, which is not always what the file said: a
 * destination with a limit of its own lowers it. Everything that is sized
 * from a batch -- a sink's queue, what one file may have in flight, what a
 * lane is handed -- is sized from these, or it is sized for a batch that is
 * never sent. */
uint32_t sink_batch_entries(const sink_config *s);
uint64_t sink_batch_bytes(const sink_config *s);

/* Index of a sink by name, or -1. */
int config_sink_index(const config *c, const char *name);

/* Whether `len` bytes at `name` can name a sink: letters, digits, '.', '_'
 * and '-', shorter than CONFIG_NAME_MAX, and not "none". */
bool config_sink_name_ok(const char *name, size_t len);

/* ---------------------------------------------------------------- overlay --
 *
 * Routing rules pushed from the control plane, consulted before the ones the
 * configuration file carries. This is how the web interface changes where a
 * workload's logs go, and what is filtered out of them, without a ConfigMap
 * edit and a reload on every node.
 *
 * The document is a map with one key:
 *
 *     overrides:
 *       - match: {namespace: payments, container: istio-proxy}
 *         action: drop
 *       - match: {label: "tier=debug", min_severity: error}
 *         sinks: [loki]
 *
 * which is the `routes:` syntax exactly, because it is the same binder. Two
 * rules follow from where an overlay sits rather than from what it contains:
 *
 *   Precedence is position. The overlay is looked up first and first match
 *   wins, so an override beats the file; falling off the end of the overlay
 *   falls through to the file rather than dropping the record. An overlay can
 *   therefore only redirect what it names, which is what makes it safe to
 *   hand to a web page.
 *
 *   No rule may match everything, because such a rule would shadow the whole
 *   configured table from in front of it.
 *
 * An empty or whitespace-only document is valid and means "no overrides" --
 * the state the fleet must be able to get back to without editing anything
 * else.
 *
 * Sink names are resolved against `base`, so an override can only ever name a
 * sink the agent actually has; one that does not is refused whole, and the
 * previously applied overlay stays in force. An overlay does not borrow
 * anything from `base` and may outlive it.
 *
 * A nullptr `base` checks the document's shape and leaves sink names unresolved.
 * That is for the control plane, which validates what an operator typed
 * without itself having the agents' sinks -- the resulting route table is for
 * inspection only and must never be routed with.
 */
/* Two ceilings, both load-bearing rather than tidy.
 *
 * The overrides are ahead of the configured table in every file's routing
 * program (edit.h). A record is not put to them one by one -- the rules of
 * other pods are not in its file's program, and the rest are found by what
 * they ask for -- but every agent makes a program of them for each file it
 * reads, and again whenever they change. A file's route table is written
 * and reviewed by an operator; a web form's is not, and "add one more
 * override" has no natural stopping point.
 *
 * The byte ceiling is what has to reach every agent inside one subscriber's
 * stream buffer, alongside that node's pod snapshot. Both are far above any
 * plausible set of overrides -- a rule for every workload of a large
 * cluster -- so hitting either means something is generating them. */
static constexpr unsigned CONFIG_OVERLAY_MAX_RULES = 1024u;
static constexpr unsigned CONFIG_OVERLAY_MAX_BYTES = 256u * 1024u;

typedef struct config_overlay config_overlay;

/* A configuration carrying nothing but sink names, to be used as an overlay's
 * `base` somewhere that knows what the agents' sinks are called without having
 * their configuration file -- which is the control plane's position exactly.
 * Only sinks[].name and sink_count are meaningful and nothing may route with
 * it. Released with config_free. */
config *config_for_sink_names(const char *const *names, uint32_t count);

config_overlay *config_overlay_parse(const config *base, const char *text, size_t len, char *err,
                                     size_t errcap);
void            config_overlay_free(config_overlay *o);

const route_table *config_overlay_routes(const config_overlay *o);
const char        *config_overlay_text(const config_overlay *o);
size_t             config_overlay_text_len(const config_overlay *o);
uint32_t           config_overlay_generation(const config_overlay *o);
uint32_t           config_overlay_rule_count(const config_overlay *o);

/* The name an overlay knows sink `i` by, or nullptr past the last. Exposed so
 * that a test can read one back after the configuration it was parsed against
 * has been freed: that these are copied rather than borrowed is the whole
 * reason an overlay may outlive a reload, and nothing else in the interface
 * touches them. */
const char        *config_overlay_sink_name(const config_overlay *o, uint32_t i);

/* -------------------------------------------------------------- logconfig --
 *
 * The compiled LogConfig document: what the control plane makes of every
 * LogConfig custom resource in the cluster, pushed whole to every agent. It
 * is machine-written, never typed, and carries four sections:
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
 *     text:                          ordered, same shape
 *       - origin: payments/checkout
 *         match: {namespace: payments, container: gw}
 *         mode: istio
 *
 * `version` is mandatory and this parser speaks exactly 1: a document from a
 * future control plane is refused whole and the previous one stays in force,
 * never half-applied. An empty or whitespace-only document is the cleared
 * state -- no LogConfigs anywhere -- and must be spellable for the same
 * reason the empty overlay is.
 *
 * Everything else follows the overlay's rules -- all-or-nothing refusal of a
 * document wrong in shape, nothing borrowed from `base`, and no rule may
 * match everything (the compiler spells a deliberate cluster-wide rule
 * `namespace: "*"`) -- but one. Sink names are resolved against `base`, and
 * a resource whose routes name a sink it does not have is left out, every
 * rule of it, rather than the document refused: the document is every
 * team's, and the control plane cannot always check the names for them.
 * nullptr checks shape only, for the control plane validating its own
 * output, and leaves nothing out.
 *
 * The ceilings are above the overlay's because this document aggregates a
 * whole cluster's resources, and below what one NDJSON frame and a
 * subscriber's stream buffer can carry alongside a pod snapshot. */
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
/* Rules across all five sections; what the "is anything in force" gauge shows. */
uint32_t config_logconfig_rule_count(const config_logconfig *d);
/* The resources left out of the document, every rule of each: for naming
 * a sink `base` does not have, or for edit rules that would give a record
 * more fields than it holds beside what `base` lets a line have lifted, or
 * set a value longer than a lifted one may be. The first `cap` are
 * described: the resource's "namespace/name" (nullptr for a rule that
 * names none) and the first sink it named that is not there, or nullptr
 * for the edit rules. */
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

/* The text parser for a file, honoring label and annotation conditions
 * against the pod cache. The path-only config_text_for remains for callers
 * with no cache in hand. */
text_mode config_text_for_meta(const config *c, const pod_identity *id,
                               const struct pod_meta *meta);

/* The ConfigMap's explicitly configured parser for a file, or false: rules
 * only, never the default. What a LogConfig's `auto` yields to. */
bool config_text_rule_for_meta(const config *c, const pod_identity *id,
                               const struct pod_meta *meta, text_mode *out);

/* Whether any configured parse.text rule reads pod labels or annotations:
 * the resolver above answers differently once metadata arrives, so a memo
 * over it must watch the metadata generation too. */
bool config_text_needs_meta(const config *c);

/* Whether the configured text rules cannot be resolved for this container
 * yet -- some rule is UNKNOWN before any is YES. The accept-time deferral
 * holds the file on this, so no file is locked to a parser chosen while its
 * pod was unknown. */
bool config_text_undecided(const config *c, const pod_identity *id,
                           const struct pod_meta *meta);

/* The text parsing mode for a container, from parse.text.rules and its
 * default. TEXT_NONE means a line that is not JSON stays a plain message. */
text_mode config_text_for(const config *c, const pod_identity *id);

#endif /* LOGAGENT_CONFIG_H */
