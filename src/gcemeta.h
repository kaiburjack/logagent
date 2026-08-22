/* gcemeta.h -- facts and credentials from the GCE metadata server.
 *
 * Two things come from http://metadata.google.internal, and the Cloud Logging
 * sink cannot work without either:
 *
 *   - the facts that identify this node: project, cluster, location, instance.
 *     They are fetched once and never change, because a node cannot move
 *     between clusters while it is running.
 *   - an OAuth access token for the node's service account, which does change:
 *     it expires roughly hourly and is refreshed at 80% of its lifetime.
 *
 * The metadata server is plain HTTP on a link-local address and requires the
 * header "Metadata-Flavor: Google", which is what stops a confused browser or
 * an SSRF from reading credentials out of it. There is no JWT signing to do:
 * on GKE with Workload Identity the server hands back a token already scoped
 * to the Google service account the pod's Kubernetes service account maps to.
 *
 * Everything here is non-blocking and driven from the event loop, one request
 * at a time, in the same style as the sinks. A failure never blocks the agent:
 * the sink that needs a token asks for one, gets NULL, and holds its batch.
 */
#ifndef LOGAGENT_GCEMETA_H
#define LOGAGENT_GCEMETA_H

#include <stdbool.h>
#include <stdint.h>

#include "loop.h"

typedef struct gcemeta gcemeta;

/* What the metadata server knows about this node. Any of these can be NULL:
 * cluster_name and cluster_location are GKE-specific attributes that a plain
 * Compute Engine instance does not have. */
typedef struct {
    const char *project_id;
    const char *cluster_name;
    const char *cluster_location;
    const char *instance_name;
    const char *zone; /* short form -- "europe-west3-a", not the full path */
} gce_facts;

/* `endpoint` is "host:port" and exists so tests can point this at a stub; NULL
 * means metadata.google.internal:80. */
gcemeta *gcemeta_new(evloop *l, const char *endpoint);
void     gcemeta_free(gcemeta *g);

/* Drives fetching, refresh and backoff. Returns the number of milliseconds
 * after which it wants to be called again. */
uint64_t gcemeta_tick(gcemeta *g, uint64_t now_ms);

/* The facts, or NULL until they have all been fetched. */
const gce_facts *gcemeta_facts(const gcemeta *g);

/* A currently valid access token, or NULL when there is not one right now --
 * still starting up, or the refresh failed and is backing off. Callers try
 * again later; nobody waits. */
const char *gcemeta_token(const gcemeta *g);

/* Identifies the token gcemeta_token() is currently handing out. A caller that
 * sends a request stamps this, and quotes it back if the endpoint rejects the
 * token -- so a rejection can only ever discard the token it was about, and
 * two batches failing on the same stale token cause one refetch, not two. */
uint64_t gcemeta_token_serial(const gcemeta *g);

/* Throw away the token with this serial and fetch another at the next tick.
 * A 401 means the endpoint disagrees with us about the token being good, and
 * without this the same rejected token is re-sent until it expires on its own
 * -- which is the whole of a Workload Identity binding being repaired while
 * the agent keeps failing. Does nothing if the token has already moved on. */
void gcemeta_invalidate_token(gcemeta *g, uint64_t serial);

/* The last thing that went wrong, or NULL. Cleared by a success. */
const char *gcemeta_error(const gcemeta *g);

#endif /* LOGAGENT_GCEMETA_H */
