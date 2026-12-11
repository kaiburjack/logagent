/* lcstore.h -- the LogConfig store: every LogConfig custom resource in the
 * cluster, validated, compiled into the one document the agents run, and each
 * resource's verdict written back onto it.
 *
 * The store is fed by a k8s watcher through the object-sink vtable and never
 * talks to the apiserver itself, with one exception: the status writer, which
 * PATCHes each resource's /status with Accepted or the reason it is not.
 * Verdicts are per resource -- one team's broken LogConfig is skipped with
 * its reason on it, and every other team's stays in force.
 *
 * Compilation is deterministic: resources sort by tier (application,
 * namespace default, cluster default), then namespace, then name, and the
 * same set of resources produces byte-identical output on every replica and
 * every restart. That is what lets two replicas serve agents without talking
 * to each other, and what makes "which CR was skipped at the ceiling" the
 * same answer everywhere.
 *
 * The compiled document is re-parsed through config_logconfig_parse before it
 * is believed -- the same parser the agents run -- so a compiler bug is a
 * loud error on the control plane, not a refused document on every node.
 */
#ifndef LOGAGENT_LCSTORE_H
#define LOGAGENT_LCSTORE_H

#include <stdint.h>

#include "cpstore.h"
#include "k8s.h"
#include "loop.h"
#include "route.h"

/* The tier bands. Below the configured table's 100-per-position numbering,
 * above the override document's default of zero: an operator's override
 * outranks a LogConfig unless it explicitly asks to sit behind one. */
static constexpr unsigned LC_BAND_APP     = 40u;
static constexpr unsigned LC_BAND_NS      = 60u;
static constexpr unsigned LC_BAND_CLUSTER = 80u;

/* Ceilings on the compiled document, all below the agent's
 * CONFIG_LOGCONFIG_* limits so a document this store emits is never refused
 * for size. At a ceiling, whole resources are skipped -- the overflowing one
 * and everything after it in canonical order, each told so in its status --
 * rather than truncating a resource half-way. */
static constexpr unsigned LC_MAX_CRS       = 1024u;
static constexpr unsigned LC_MAX_ROUTES    = 512u;
static constexpr unsigned LC_MAX_SECTION   = 512u;
static constexpr unsigned LC_DOC_MAX_BYTES = 256u * 1024u;

typedef struct lcstore lcstore;

typedef struct {
    /* The control plane's own namespace ($POD_NAMESPACE): the one whose
     * LogConfigs are cluster defaults. Required. */
    const char *cp_namespace;

    /* The DaemonSet's ConfigMap, polled read-only elsewhere; borrowed here as
     * the evidence for sink names. A resource naming a sink the agents do not
     * have is rejected with the name in its status -- the agents would refuse
     * the whole document otherwise. nullptr, or an unparsable ConfigMap, skips
     * the check and leaves the agents' refusal as the backstop. */
    cpstore *agent_config;

    /* The status writer's connection to the apiserver. Same defaults as
     * every other client: in-cluster endpoint, projected token re-read per
     * request. status_updates false -- or a nullptr loop, which is the unit
     * tests' position -- disables writing entirely. */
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

/* Drives compilation (coalescing a burst of watch events into one) and the
 * status writer. Returns how many milliseconds until it wants calling again. */
uint64_t lcstore_tick(lcstore *s, uint64_t now_ms);

/* Whether the first LIST has been adopted -- including the adopted-empty of
 * an absent CRD -- and its consequences compiled. Readiness gates on this:
 * a replica answering "no LogConfigs" before its first LIST would tell every
 * agent so, and correct itself later. */
bool lcstore_ready(const lcstore *s);

/* The compiled document, empty when no resource contributes anything.
 * NUL-terminated -- the length never counts it -- so it also reads as a
 * C string. */
const char *lcstore_text(const lcstore *s, size_t *len);

/* Whether what the store holds is ahead of the compiled document: an event
 * or a list taken in and not compiled yet, or a list part of the way in. The
 * watch has moved past the document then, and stays past it until the
 * compile. */
bool lcstore_pending(const lcstore *s);

/* Bumped each time the compiled document changes; what the observer fires on. */
uint32_t lcstore_generation(const lcstore *s);
void     lcstore_set_observer(lcstore *s, void (*fn)(void *ud), void *ud);

/* The compiled routing table, parsed by the agents' own parser, each rule
 * carrying the namespace/name of the resource it came from. For the web
 * interface's explain -- borrowed, invalidated by the next compile. */
const route_table *lcstore_routes(const lcstore *s);

/* One row per resource, for the web interface. Strings are borrowed and
 * valid only during the walk. */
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
