/* cpserver.h -- the control plane's server side of the fan-out.
 *
 * One process watches every pod, and each agent subscribes to the pods of its
 * own node. This needs one apiserver watch per replica instead of one per
 * node. The control plane also serves resources that agents cannot watch,
 * such as LogConfigs.
 *
 * A subscription is a GET with an NDJSON response that never ends. It has the
 * shape of an apiserver watch: ADDED events for the node's pods, then SYNCED,
 * then changes. Each frame that carries an object has a `kind`, and agents
 * skip kinds they do not recognize. "Override" and "LogConfig" frames carry a
 * whole document. The server sends each document at the start of every
 * subscription and on every change, even when it is empty, so that an
 * agent's rules cannot drift because it missed an update.
 *
 * The server finds the subscriber's node from its connection. The peer
 * address maps to a pod, and the pod to a node. An agent cannot subscribe to
 * another node's pods. An unknown address gets a 409 instead of an empty
 * node, because an empty node would make every pod the agent sees unknown.
 *
 * Authentication uses a shared secret. Subscribers cannot change anything,
 * but a subscription reads a node's pod metadata and the rule documents, and
 * it takes one of max_subscribers slots. Without the secret, anyone who can
 * reach the port could read that data, or take all slots and keep agents out.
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
    const char *listen; /* for example "0.0.0.0:9551" */

    /* The apiserver client. cpserver observes its pod cache, and stamps each
     * snapshot with the resourceVersion the client has reached. */
    k8s *watch;

    /* The override document store. If nullptr, there are no overrides, and
     * every subscription gets the empty document so that an agent drops any
     * overrides it saved. */
    cpstore *overrides;

    /* The compiled LogConfig document, sent like the overrides. nullptr when
     * LogConfig resources are not watched. logconfig_watch is the watch that
     * feeds the store. Its resourceVersion stamps the document. */
    lcstore   *logconfigs;
    const k8s *logconfig_watch;

    /* Set when a document is configured but its store could not be created,
     * for example because $POD_NAMESPACE is not set. Then nothing is sent for
     * that document, and the agent keeps the rules it has. Sending the empty
     * document would clear them. */
    bool overrides_unknown;
    bool logconfigs_unknown;

    uint32_t max_subscribers;
    uint64_t keepalive_ms;
    size_t   max_stream_bytes;

    /* The shared secret that agents send as `Authorization: Bearer ...`.
     * nullptr or empty turns the check off. That is only for tests. */
    const char *token;
    /* The file that holds the secret, if any. It is read again for each
     * subscription so that a rotated Secret takes effect. If a read fails,
     * the previous secret is kept and a warning is logged once. */
    const char *token_file;
} cpserver_config;

cpserver *cpserver_new(evloop *loop, const cpserver_config *cfg);
void      cpserver_free(cpserver *cp);

#endif /* LOGAGENT_CPSERVER_H */
