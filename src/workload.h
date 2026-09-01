/* workload.h -- the parts of a workload's identity.
 *
 * A leaf header on purpose. These names are wanted by the config, by sources,
 * by every sink and by the metrics, and putting them anywhere those already
 * live turns four one-way includes into a cycle.
 */
#ifndef LOGAGENT_WORKLOAD_H
#define LOGAGENT_WORKLOAD_H

#include <stddef.h>
#include <stdint.h>

/* One name is not enough to say what a log line came from. "prometheus" is the
 * software; a cluster runs two of them, and each has a server and an alert
 * manager. Kubernetes says as much in its recommended labels -- name, instance
 * and component -- and a shipper that folds all three into one string makes
 * every query downstream guess which of the three it is looking at.
 *
 * Three dimensions, then, resolved independently from the pod's labels and
 * travelling together. A pod that carries only "app" gets exactly what it got
 * before: an application, and nothing for the other two. */
typedef enum {
    WL_APP = 0,   /* what the software is:   prometheus */
    WL_INSTANCE,  /* which deployment of it: prometheus-prod, the release */
    WL_COMPONENT, /* which part of that:     server, alertmanager */
    WL_COUNT,
} workload_dim;

/* "app", "instance", "component" -- the names these travel under, in every
 * sink and in the metrics. */
extern const char *const WORKLOAD_KEYS[WL_COUNT];

/* Their lengths, so a sink writing one per record does not measure a constant
 * a hundred thousand times a second. Defined beside the keys themselves. */
extern const size_t WORKLOAD_KEY_LENS[WL_COUNT];

/* Enough for the conventions plus whatever a cluster invented for itself.
 * Past that, the pods are not going to agree anyway. */
static constexpr int WORKLOAD_MAX_LABELS = 8;

/* The pod labels to try for one dimension, in order. First one the pod
 * actually carries wins. */
typedef struct label_fallbacks {
    const char *labels[WORKLOAD_MAX_LABELS];
    uint32_t    count;
} label_fallbacks;

#endif /* LOGAGENT_WORKLOAD_H */
