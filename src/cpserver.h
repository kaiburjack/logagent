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
 * or a `type` they do not recognise, so a new one reaches the agents that
 * understand it without a flag day across every node.
 *
 * Two kinds travel today. "Pod" is the node's slice of metadata, described
 * above. "Override" is the routing document an operator has edited in the web
 * interface: one frame carrying the whole thing, sent first on every
 * subscription and again whenever it changes. It is deliberately not
 * incremental -- there is one document, it is small, and a whole-document
 * frame means an agent's rules cannot drift from the ConfigMap's by missing an
 * update. It is also sent when there is nothing to override, because "no
 * overrides" is a state an agent has to be able to be told about.
 *
 * A subscriber's node is worked out from its connection, not from anything it
 * asks for. The control plane holds every pod, so it holds every pod IP, so it
 * can map the peer address back to a node. An agent therefore cannot request a
 * node that is not its own, and "I do not know who you are" is a distinct
 * answer from "your node has no pods" -- which matters, because the second one
 * silently teaches an agent that every pod it will ever see is unknown.
 *
 * Authentication is a shared secret. Nothing an agent sends over this stream
 * changes anything -- it is a subscription and the traffic is one-way -- but
 * what travels down it now decides whether a workload's logs ship at all, so
 * the secret is what stands between reaching the port and silencing a
 * cluster's logging. That is a heavier load than a shared token should carry
 * for long: the natural next step is a TokenReview against the apiserver, so
 * each agent proves its own identity rather than every agent sharing one.
 */
#ifndef LOGAGENT_CPSERVER_H
#define LOGAGENT_CPSERVER_H

#include <stddef.h>
#include <stdint.h>

#include "cpstore.h"
#include "lcstore.h"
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

    /* The override document, fanned out alongside the pods. May be nullptr,
     * which means this control plane pushes no overrides -- and says so, on
     * every subscription, rather than staying silent: an agent that kept
     * applying what it had persisted from a control plane that has since
     * stopped serving overrides would be the one state nobody can see. */
    cpstore *overrides;

    /* The compiled LogConfig document, pushed exactly like the overrides:
     * whole, to everyone, and first thing on a new subscription. nullptr means
     * the resources are not watched. And the watch it is built from, for the
     * resourceVersion every LogConfig document is stamped with. */
    lcstore   *logconfigs;
    const k8s *logconfig_watch;

    /* A document this replica is configured to serve and cannot: its store
     * could not be set up ($POD_NAMESPACE unset). It sends nothing for it,
     * which the agent reads as "keep what you have" -- where the empty
     * document a replica without the feature sends says "nothing is
     * configured", and would lift every rule of an agent that landed here. */
    bool overrides_unknown;
    bool logconfigs_unknown;

    uint32_t max_subscribers;
    uint64_t keepalive_ms;
    size_t   max_stream_bytes;

    /* Shared secret the agent presents as `Authorization: Bearer ...`.
     * nullptr or empty turns the check off, which is for tests. */
    const char *token;
    /* Where it is kept, when it is kept in a file: the first line is read
     * again for each subscription, so that a Secret rotated in place is what
     * the next one is checked against. A read that fails keeps what was read
     * before, said once. */
    const char *token_file;
} cpserver_config;

cpserver *cpserver_new(evloop *loop, const cpserver_config *cfg);
void      cpserver_free(cpserver *cp);

/* ---------------------------------------------------------- for the page -- */

/* One connected agent, as the web interface shows it. All the strings are
 * borrowed from the subscriber table and are invalid as soon as anything else
 * runs. */
typedef struct {
    const char *node;
    const char *peer;
    /* The sink names that agent reported, comma-separated, exactly as it sent
     * them. Empty from an agent that reported none. This is the only thing the
     * control plane knows about a DaemonSet ConfigMap it never reads, and it
     * is what lets the page offer a choice of sinks instead of a text box. */
    const char *sinks;
    uint64_t    since_ms; /* monotonic, when it subscribed */
} cpserver_subscriber;

/* Copies up to `cap` of them out, newest slot order, and returns how many were
 * written. */
uint32_t cpserver_subscribers(const cpserver *cp, cpserver_subscriber *out, uint32_t cap);

/* How many are connected, whether or not they fit in a caller's array. */
uint32_t cpserver_subscriber_count(const cpserver *cp);

/* The per-subscriber stream buffer's capacity, for callers that must know
 * whether a frame can fit one at all. */
size_t cpserver_max_stream_bytes(const cpserver *cp);

#endif /* LOGAGENT_CPSERVER_H */
