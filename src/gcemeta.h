/* gcemeta.h -- facts and credentials from the GCE metadata server.
 *
 * The Cloud Logging sink needs the node's identity (project, cluster,
 * location, instance), fetched once, and an OAuth token for the node's
 * service account (scoped by Workload Identity), refreshed at 80% of its
 * roughly hourly lifetime. Non-blocking, one request at a time; without a
 * token the sink holds its batch.
 */
#ifndef LOGAGENT_GCEMETA_H
#define LOGAGENT_GCEMETA_H

#include <stdint.h>

#include "loop.h"

typedef struct gcemeta gcemeta;

/* What the metadata server knows about this node. Any may be nullptr:
 * cluster_name and cluster_location exist only on GKE. */
typedef struct {
    const char *project_id;
    const char *cluster_name;
    const char *cluster_location;
    const char *instance_name;
    const char *zone; /* short form -- "europe-west3-a", not the full path */
} gce_facts;

/* `endpoint` is "host:port", for tests to point at a stub; nullptr means
 * metadata.google.internal:80. */
gcemeta *gcemeta_new(evloop *l, const char *endpoint);
void     gcemeta_free(gcemeta *g);

/* Drives fetching, refresh and backoff. Returns the ms until it wants to be
 * called again. */
uint64_t gcemeta_tick(gcemeta *g, uint64_t now_ms);

/* The facts, or nullptr until they have all been fetched. */
const gce_facts *gcemeta_facts(const gcemeta *g);

/* A valid access token, or nullptr while starting up or backing off after a
 * failed refresh. Callers try again later; nobody waits. */
const char *gcemeta_token(const gcemeta *g);

/* Identifies the current token. Callers stamp it on a request and pass it
 * back on a rejection, so a stale token is discarded and refetched once. */
uint64_t gcemeta_token_serial(const gcemeta *g);

/* Discards the token with this serial (the endpoint refused it) and fetches
 * another at the next tick. Does nothing if the token already changed. */
void gcemeta_invalidate_token(gcemeta *g, uint64_t serial);

/* The last thing that went wrong, or nullptr. Cleared by a success. */
const char *gcemeta_error(const gcemeta *g);

#endif /* LOGAGENT_GCEMETA_H */
