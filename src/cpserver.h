/* cpserver.h -- the control plane's side of the fan-out.
 *
 * One process watches every pod, and each agent subscribes to its node's
 * slice: one apiserver watch per replica instead of one per node, plus
 * resources agents cannot watch, such as LogConfigs.
 *
 * A subscription is a GET whose NDJSON response never ends, shaped like an
 * apiserver watch: ADDED events for the node's pods, SYNCED, then changes.
 * Each frame with an object has a `kind`, and agents skip kinds they do not
 * know. "Override" and "LogConfig" frames carry a whole document, sent at the
 * start of every subscription and on every change, even when empty, so an
 * agent's rules cannot drift by missing an update.
 *
 * The subscriber's node comes from its connection: the peer address maps to
 * a pod, and so to a node. An agent cannot ask for another node's pods, and
 * an unknown address gets a 409, not an empty node that would make every
 * pod it sees unknown.
 *
 * Authentication is a shared secret. Subscribers change nothing, but a
 * subscription reads a node's pod metadata and the rule documents, and takes
 * one of max_subscribers slots. Without the secret, anyone who reaches the
 * port could read them, or take the slots and keep agents out.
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

    /* The apiserver client: cpserver observes its pod cache and stamps each
     * snapshot with the resourceVersion it has reached. */
    k8s *watch;

    /* The override document. nullptr: no overrides, and every subscription
     * is sent the empty document so an agent drops any it persisted. */
    cpstore *overrides;

    /* The compiled LogConfig document, sent like the overrides; nullptr when
     * the resources are not watched. logconfig_watch is the watch it is built
     * from, whose resourceVersion stamps the document. */
    lcstore   *logconfigs;
    const k8s *logconfig_watch;

    /* A document is configured but its store could not be set up
     * ($POD_NAMESPACE unset). Nothing is sent for it, which an agent reads as
     * "keep what you have"; the empty document would clear its rules. */
    bool overrides_unknown;
    bool logconfigs_unknown;

    uint32_t max_subscribers;
    uint64_t keepalive_ms;
    size_t   max_stream_bytes;

    /* Shared secret the agent presents as `Authorization: Bearer ...`.
     * nullptr or empty turns the check off, which is for tests. */
    const char *token;
    /* The secret's file, if any: re-read for each subscription so a rotated
     * Secret applies; a failed read keeps the old one, logged once. */
    const char *token_file;
} cpserver_config;

cpserver *cpserver_new(evloop *loop, const cpserver_config *cfg);
void      cpserver_free(cpserver *cp);

#endif /* LOGAGENT_CPSERVER_H */
