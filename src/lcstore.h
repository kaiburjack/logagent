/* lcstore.h -- the LogConfig store. It holds every LogConfig resource,
 * validates each one, and compiles them into the one document the agents use.
 * A k8s watcher feeds the store through the object-sink vtable. The store
 * PATCHes each resource's /status with Accepted or the reason it was
 * rejected. A broken LogConfig from one team is skipped, and the others still
 * apply.
 *
 * Compilation is deterministic. Resources are sorted by tier (application,
 * namespace default, cluster default), then by namespace and name. The output
 * is byte-identical on every replica and after every restart, so replicas
 * agree without talking to each other. The result is parsed again with
 * config_logconfig_parse, the agents' parser, so that a compiler bug fails
 * here and not on every node.
 */
#ifndef LOGAGENT_LCSTORE_H
#define LOGAGENT_LCSTORE_H

#include <stdint.h>

#include "cpstore.h"
#include "k8s.h"
#include "loop.h"
#include "route.h"

/* Route priorities for the tiers. Lower values run first. The bands lie
 * between an override's default priority of 0 and the configured rules,
 * which start at 100 and step by 100. So LogConfig rules run before configured
 * rules, and an override runs before a LogConfig rule unless the override
 * sets a higher priority number. */
static constexpr unsigned LC_BAND_APP     = 40u;
static constexpr unsigned LC_BAND_NS      = 60u;
static constexpr unsigned LC_BAND_CLUSTER = 80u;

/* Limits on the compiled document. All are below the agent's
 * CONFIG_LOGCONFIG_* limits, so an agent never rejects the document for its
 * size. A resource that does not fit is left out completely, with the reason
 * in its status. Later resources that fit are still included. */
static constexpr unsigned LC_MAX_CRS       = 1024u;
static constexpr unsigned LC_MAX_ROUTES    = 512u;
static constexpr unsigned LC_MAX_SECTION   = 512u;
static constexpr unsigned LC_DOC_MAX_BYTES = 256u * 1024u;

typedef struct lcstore lcstore;

typedef struct {
    /* The control plane's own namespace ($POD_NAMESPACE). LogConfigs in this
     * namespace are the cluster defaults. Required. */
    const char *cp_namespace;

    /* The store for the agents' ConfigMap (borrowed). A resource that names a
     * sink the agents do not have is rejected here with a reason, instead of
     * being skipped silently by each agent. If this is nullptr, or the
     * ConfigMap does not parse, the check is skipped. */
    cpstore *agent_config;

    /* The apiserver connection for status writes, with the usual defaults:
     * the in-cluster endpoint, and the token read again for each request.
     * status_updates false, or a nullptr loop (as in the unit tests), turns
     * status writes off. */
    bool        status_updates;
    const char *endpoint;
    const char *ca_file;
    const char *token_file;
    bool        insecure;
    bool        plaintext;
} lcstore_config;

lcstore *lcstore_new(evloop *l, const lcstore_config *cfg);
void     lcstore_free(lcstore *s);

/* Returns the vtable to pass to the k8s watcher that feeds this store. */
const k8s_object_sink *lcstore_sink(lcstore *s);

/* Runs compilation (once per burst of watch events) and the status writer.
 * Returns the milliseconds until the next call. */
uint64_t lcstore_tick(lcstore *s, uint64_t now_ms);

/* Returns whether the first LIST has been compiled. The LIST is empty if the
 * CRD does not exist. Readiness waits for this, or a replica could send
 * agents an empty LogConfig document too early. */
bool lcstore_ready(const lcstore *s);

/* Returns the compiled document. It is empty when no resource contributes
 * anything. The text is NUL-terminated, and `len` does not count the NUL. */
const char *lcstore_text(const lcstore *s, size_t *len);

/* Returns whether the store has changes that are not compiled yet: an event,
 * or a list that is still arriving or not compiled. While this is true, the
 * watch's resourceVersion is ahead of the compiled document. */
bool lcstore_pending(const lcstore *s);

/* Incremented each time the compiled document changes. The observer is
 * called on each change. */
uint32_t lcstore_generation(const lcstore *s);
void     lcstore_set_observer(lcstore *s, void (*fn)(void *ud), void *ud);

/* Returns the compiled routing table. Each rule carries the namespace/name of
 * its resource. Valid until the next compile. For the unit tests. */
const route_table *lcstore_routes(const lcstore *s);

/* One row per resource. The strings are valid only during the walk. */
typedef struct {
    const char *ns;
    const char *name;
    const char *tier;    /* "application", "namespace", "cluster" */
    bool        accepted;
    const char *reason;  /* "Accepted", or the reason for rejection */
    const char *message; /* empty when accepted */
    uint32_t    rules;   /* number of rules from this resource */
} lcstore_item;

void     lcstore_walk(const lcstore *s, void (*fn)(void *ud, const lcstore_item *it), void *ud);
uint32_t lcstore_count(const lcstore *s);
uint32_t lcstore_rejected(const lcstore *s);

#endif /* LOGAGENT_LCSTORE_H */
