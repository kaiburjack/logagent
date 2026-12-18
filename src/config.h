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
static constexpr unsigned CONFIG_MAX_IN_FLIGHT = 16;
static constexpr int      CONFIG_NAME_MAX  = 32;

static constexpr unsigned SINK_LABEL_NAMESPACE = 1u << 0;
static constexpr unsigned SINK_LABEL_POD       = 1u << 1;
static constexpr unsigned SINK_LABEL_CONTAINER = 1u << 2;
static constexpr unsigned SINK_LABEL_NODE      = 1u << 3;
static constexpr unsigned SINK_LABEL_STREAM    = 1u << 4;
static constexpr unsigned SINK_LABEL_POD_UID   = 1u << 5;
static constexpr unsigned SINK_LABEL_APP       = 1u << 6;
static constexpr unsigned SINK_LABEL_INSTANCE  = 1u << 7;
static constexpr unsigned SINK_LABEL_COMPONENT = 1u << 8;

uint32_t sink_label_bit_named(const char *name);

static constexpr int SINK_MAX_LABEL_FIELDS = 4;

static constexpr int SINK_MAX_HEADERS        = 8;
static constexpr int SINK_MAX_RESOURCE_ATTRS = 16;

static constexpr int    SINK_MAX_STATIC_LABELS  = 8;
static constexpr size_t SINK_STATIC_VALUE_MAX   = 63;
static constexpr size_t SINK_STATIC_LABELS_TEXT = 192;

typedef struct {
    const char *name;
    const char *value;
} sink_kv;

typedef enum {
    SINK_BODY_LINE = 0,
    SINK_BODY_MESSAGE,
    SINK_BODY_NONE,
} sink_body_mode;

typedef enum {
    SINK_COMPRESS_DEFAULT = 0,
    SINK_COMPRESS_NONE,
    SINK_COMPRESS_GZIP,
    SINK_COMPRESS_LZ4,
} sink_compression;

static constexpr uint32_t CLOUD_LOGGING_MAX_ENTRIES = 1000;
static constexpr uint32_t CLOUD_LOGGING_MAX_REQUEST = 9u * 1024 * 1024;

typedef struct {
    const char *name;
    const char *type;
    const char *path;
    const char *url;

    uint32_t queue_records;
    uint64_t queue_bytes;
    uint64_t batch_bytes;
    uint32_t batch_entries;
    uint64_t batch_timeout_ms;
    uint32_t batches_in_flight;

    const char *tenant;
    const char *tenant_from;
    uint64_t    max_push_bytes;
    const char *ca_file;
    bool        insecure;
    bool        structured_metadata;
    uint64_t    timeout_ms;
    uint64_t    idle_timeout_ms;
    uint32_t    labels;

    const char *label_fields[SINK_MAX_LABEL_FIELDS];
    uint32_t    label_field_count;

    const char *project;
    const char *cluster;
    const char *location;
    const char *metadata_endpoint;
    bool grpc;

    sink_kv  static_labels[SINK_MAX_STATIC_LABELS];
    uint32_t static_label_count;

    const char *index;
    const char *pipeline;
    const char *username;
    const char *password_file;
    const char *api_key_file;
    bool        document_ids;

    sink_kv     headers[SINK_MAX_HEADERS];
    uint32_t    header_count;
    const char *header_file;
    sink_kv          resource_attributes[SINK_MAX_RESOURCE_ATTRS];
    uint32_t         resource_attr_count;
    sink_body_mode   body_mode;
    sink_compression compression;

    bool        lift_nulls;
} sink_config;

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
    const struct format_program *program;
} text_override;

typedef struct {
    text_mode      dflt;
    const struct format_program *program;
    bool           custom;
    text_override *rules;
    uint32_t       rule_count;
} text_config;

typedef struct {
    match_rule  match;
    redact_rule rule;
} redact_override;

typedef struct {
    redact_rule      dflt;
    redact_override *rules;
    uint32_t         rule_count;
} redact_config;

typedef struct {
    const char *pods_dir;
    bool        start_at_end;

    bool collect_self;

    bool termination_records;

    bool skip_unrouted;
    size_t      read_chunk;
    size_t      max_line_bytes;
    size_t      max_record_bytes;
    size_t      max_deleted_bytes;
    uint32_t    max_open_files;
    uint32_t    inflight_per_file;
    bool        inflight_from_sinks;
    uint64_t    scan_interval_ms;
    uint64_t    read_interval_ms;
    size_t      iteration_budget;

    uint64_t    rotated_linger_ms;
    filter_set  filter;
} input_config;

typedef struct {
    const char *path;
    uint64_t    interval_ms;
} checkpoint_config;

typedef struct {
    uint32_t queue_records;
    uint64_t queue_bytes;
} buffer_config;

typedef struct {
    const char *listen;
    log_level   level;
    bool instructions;
} telemetry_config;

typedef struct {
    uint64_t drain_timeout_ms;
} shutdown_config;

typedef struct {
    bool landlock;
    bool seccomp;
} security_config;

typedef enum {
    POD_SOURCE_APISERVER = 0,
    POD_SOURCE_CONTROL_PLANE,
} pod_source;

typedef struct {
    bool     kubernetes;
    bool     namespaces;
    pod_source source;
    uint64_t resync_ms;
    uint32_t max_labels_per_pod;
    uint32_t max_pods;

    const char *sink_annotation;

    label_fallbacks workload[WL_COUNT];

    pod_field fields[POD_FIELDS_MAX];
    uint32_t  field_count;

    const char *keep_first;

    bool workload_metrics;

    uint64_t startup_grace_ms;

    const char *endpoint;
    const char *ca_file;
    const char *token_file;
    bool        insecure;
    bool        plaintext;

    struct {
        const char *endpoint;
        const char *token_file;
        uint64_t    reconnect_min_ms;
        uint64_t    reconnect_max_ms;
    } control_plane;
} enrich_config;

typedef struct {
    const char *listen;
    uint32_t    max_subscribers;
    uint64_t    keepalive_ms;
    uint64_t    subscriber_buffer;
    const char *token_file;

    uint64_t    stale_restart_ms;

    struct {
        const char *configmap;
        const char *key;
        uint64_t    poll_ms;
    } overrides;

    struct {
        const char *configmap;
        const char *key;
        uint64_t    poll_ms;
    } agent_config;

    struct {
        bool     enabled;
        uint64_t resync_ms;
        bool     status_updates;
    } logconfigs;
} control_plane_config;

typedef struct config {
    control_plane_config control_plane;
    arena    arena;
    uint32_t generation;
    uint32_t holds;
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
    struct pattern_library *library;
    multiline_config  multiline;
    text_config       text;
    redact_config     redact;

    sink_config sinks[CONFIG_MAX_SINKS];
    uint32_t    sink_count;
    route_table routes;
    edit_table  edit;
} config;

config *config_defaults(void);

config *config_load(const char *path, char *err, size_t errcap);

config *config_load_for_reload(const char *path, char *err, size_t errcap);

bool config_file_differs(const config *c, const char *path);

config *config_parse(const char *text, size_t len, char *err, size_t errcap);

void config_free(config *c);

config *config_hold(config *c);

bool config_reload_ok(const config *cur, const config *next, char *err, size_t errcap);

uint32_t config_max_pods(const config *c, bool control_plane);

bool config_sink_same(const sink_config *a, const sink_config *b, const char **what);

bool config_loki_tenant_ok(const char *id);

uint32_t sink_batch_entries(const sink_config *s);
uint64_t sink_batch_bytes(const sink_config *s);

int config_sink_index(const config *c, const char *name);

bool config_sink_name_ok(const char *name, size_t len);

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

const char        *config_overlay_sink_name(const config_overlay *o, uint32_t i);

static constexpr unsigned CONFIG_LOGCONFIG_MAX_BYTES  = 512u * 1024u;
static constexpr unsigned CONFIG_LOGCONFIG_MAX_ROUTES = 1024u;
static constexpr unsigned CONFIG_LOGCONFIG_MAX_RULES  = 1024u;

typedef struct config_logconfig config_logconfig;

config_logconfig *config_logconfig_parse(const config *base, const char *text, size_t len,
                                         char *err, size_t errcap);
void              config_logconfig_free(config_logconfig *d);

const route_table        *config_logconfig_routes(const config_logconfig *d);
const edit_table         *config_logconfig_edit(const config_logconfig *d);
const collect_rule       *config_logconfig_collect(const config_logconfig *d, uint32_t *count);
const multiline_override *config_logconfig_multiline(const config_logconfig *d, uint32_t *count);
const text_override      *config_logconfig_text(const config_logconfig *d, uint32_t *count);
const char               *config_logconfig_document(const config_logconfig *d);

const char               *config_logconfig_sink_name(const config_logconfig *d, uint32_t i);
size_t                    config_logconfig_document_len(const config_logconfig *d);
uint32_t                  config_logconfig_generation(const config_logconfig *d);
uint32_t config_logconfig_rule_count(const config_logconfig *d);
uint32_t config_logconfig_left_out(const config_logconfig *d, const char **origins,
                                   const char **sinks, uint32_t cap);

const multiline_rule *config_multiline_for(const config *c, const pod_identity *id);

const multiline_rule *config_multiline_rule_for(const config *c, const pod_identity *id);

const redact_rule *config_redact_for(const config *c, const pod_identity *id);

text_mode config_text_for_meta(const config *c, const pod_identity *id,
                               const struct pod_meta *meta);

bool config_text_rule_for_meta(const config *c, const pod_identity *id,
                               const struct pod_meta *meta, text_mode *out);

bool config_text_needs_meta(const config *c);
const text_override *config_text_match(const config *c, const pod_identity *id,
                                       const pod_meta *meta);

bool config_text_undecided(const config *c, const pod_identity *id,
                           const struct pod_meta *meta);

text_mode config_text_for(const config *c, const pod_identity *id);

#endif
