/* cpserver.h -- the control plane's side of the fan-out.
 *
 * One process watches every pod in the cluster; every agent subscribes to the
 * slice for its own node. That is the whole job. It replaces one apiserver
 * watcher per node with one per control-plane replica, and -- the part that
 * outlasts the load argument -- it puts a component in the cluster that can
 * watch things agents cannot, which is what a CRD will eventually need.
 *
 * The subscription is a GET whose response never ends: a run of ADDED events
 * for what the node has now, a SYNCED marking the end of that snapshot, and
 * then changes as they happen. NDJSON, one object per line, deliberately the
 * shape of an apiserver watch so the agent's consumer is the one it already
 * had.
 *
 * Every object-bearing frame carries a `kind`, and both ends ignore a `kind`
 * or a `type` they do not recognise. Today the only kind is "Pod". That is not
 * over-engineering for its own sake: the intended direction is for the control
 * plane to push routing and filter rules too -- from a CRD, or from an
 * operator changing something in a UI -- and adding a second kind to a stream
 * that cannot carry one means a flag day across every node.
 *
 * A subscriber's node is worked out from its connection, not from anything it
 * asks for. The control plane holds every pod, so it holds every pod IP, so it
 * can map the peer address back to a node. An agent therefore cannot request a
 * node that is not its own, and "I do not know who you are" is a distinct
 * answer from "your node has no pods" -- which matters, because the second one
 * silently teaches an agent that every pod it will ever see is unknown.
 *
 * Authentication is a shared secret, and the reason it is only that is worth
 * writing down: this stream is read-only. Nothing an attacker can send changes
 * what an agent does; the exposure is the pod labels of one node, to something
 * that already had to be on the pod network at a known pod's address. When the
 * stream starts carrying rules that decide whether logs ship at all, that
 * reasoning expires and this needs real per-agent identity -- a TokenReview
 * against the apiserver, which is the natural next step.
 */
#ifndef LOGAGENT_CPSERVER_H
#define LOGAGENT_CPSERVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "k8s.h"
#include "loop.h"
#include "podcache.h"

typedef struct cpserver cpserver;

typedef struct {
    const char *listen; /* "0.0.0.0:9551" */

    /* The apiserver client, for its cache -- cpserver installs its observer
     * on it -- and for the resourceVersion it has reached, which every
     * snapshot is stamped with so a subscriber can tell how far behind this
     * replica is. */
    k8s *watch;

    uint32_t max_subscribers;
    uint64_t keepalive_ms;
    size_t   max_stream_bytes;

    /* Shared secret the agent presents as `Authorization: Bearer ...`.
     * NULL or empty turns the check off, which is for tests. */
    const char *token;
} cpserver_config;

cpserver *cpserver_new(evloop *loop, const cpserver_config *cfg);
void      cpserver_free(cpserver *cp);

#endif /* LOGAGENT_CPSERVER_H */
