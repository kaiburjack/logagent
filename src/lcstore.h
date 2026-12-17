/* lcstore.h -- the LogConfig store: every LogConfig resource, validated and
 * compiled into the one document the agents run. A k8s watcher feeds it
 * through the object-sink vtable; it PATCHes each resource's /status with
 * Accepted or the reason it is not. One team's broken LogConfig is skipped
 * and the rest apply.
 *
 * Compilation is deterministic: resources sort by tier (application,
 * namespace default, cluster default), then namespace and name, and give
 * byte-identical output on every replica and restart, so replicas agree
 * without talking. The result is parsed again by config_logconfig_parse, the
 * agents' parser, so a compiler bug fails here, not on every node.
 */
#ifndef LOGAGENT_LCSTORE_H
#define LOGAGENT_LCSTORE_H

#include <stdint.h>

#include "cpstore.h"
#include "k8s.h"
#include "loop.h"
#include "route.h"

/* The tier bands: below the configured table's 100-per-position numbering,
 * above the override document's default of 0, so an override outranks a
 * LogConfig unless it asks to sit behind one. */
static constexpr unsigned LC_BAND_APP     = 40u;
static constexpr unsigned LC_BAND_NS      = 60u;
static constexpr unsigned LC_BAND_CLUSTER = 80u;

/* Ceilings on the compiled document, all below the agent's CONFIG_LOGCONFIG_*
 * limits so it is never refused for size. A resource that does not fit is
 * left out whole, with the reason in its status; later ones that fit stay. */
static constexpr unsigned LC_MAX_CRS       = 1024u;
static constexpr unsigned LC_MAX_ROUTES    = 512u;
static constexpr unsigned LC_MAX_SECTION   = 512u;
static constexpr unsigned LC_DOC_MAX_BYTES = 256u * 1024u;

typedef struct lcstore lcstore;

typedef struct {
    /* The control plane's own namespace ($POD_NAMESPACE), whose LogConfigs
     * are the cluster defaults. Required. */
    const char *cp_namespace;

    /* The agents' ConfigMap store (borrowed). A resource naming a sink they
     * lack is rejected with a reason, not left out silently by each agent.
     * nullptr, or a ConfigMap that does not parse, skips the check. */
    cpstore *agent_config;

    /* The status writer's apiserver connection, with the usual defaults:
     * in-cluster endpoint, token re-read per request. status_updates false,
     * or a nullptr loop (the unit tests), turns writing off. */
    bool        status_updates;
    const char *endpoint;
    const char *ca_file;
    const char *token_file;
    bool        insecure;
    bool        plaintext;
} lcstore_config;

lcstore *lcstore_new(evloop *l, const lcstore_config *cfg);
void     lcstore_free(lcstore *s);

/* The vtable to hand to the k8s watcher instance that feeds this store. */
const k8s_object_sink *lcstore_sink(lcstore *s);

/* Drives compilation (one per burst of watch events) and the status writer.
 * Returns the milliseconds until it wants to be called again. */
uint64_t lcstore_tick(lcstore *s, uint64_t now_ms);

/* Whether the first LIST (empty for an absent CRD) is compiled. Readiness
 * waits on it, or a replica would tell agents "no LogConfigs" too early. */
bool lcstore_ready(const lcstore *s);

/* The compiled document, empty when no resource contributes anything.
 * NUL-terminated, though the length does not count the NUL. */
const char *lcstore_text(const lcstore *s, size_t *len);

/* Whether the store holds changes not compiled yet (an event, or a list
 * still arriving or not compiled); the watch's version is then ahead. */
bool lcstore_pending(const lcstore *s);

/* Bumped each time the compiled document changes; what the observer fires on. */
uint32_t lcstore_generation(const lcstore *s);
void     lcstore_set_observer(lcstore *s, void (*fn)(void *ud), void *ud);

/* The compiled routing table, each rule carrying its resource's
 * namespace/name. Borrowed until the next compile. For the unit tests. */
const route_table *lcstore_routes(const lcstore *s);

/* One row per resource; strings are valid only during the walk. */
typedef struct {
    const char *ns;
    const char *name;
    const char *tier;    /* "application", "namespace", "cluster" */
    bool        accepted;
    const char *reason;  /* "Accepted", or why not */
    const char *message; /* empty when accepted */
    uint32_t    rules;   /* rules this resource contributed */
} lcstore_item;

void     lcstore_walk(const lcstore *s, void (*fn)(void *ud, const lcstore_item *it), void *ud);
uint32_t lcstore_count(const lcstore *s);
uint32_t lcstore_rejected(const lcstore *s);

#endif /* LOGAGENT_LCSTORE_H */
