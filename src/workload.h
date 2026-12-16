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

/* A fact of a pod's own that every record of its containers carries: the
 * version it runs, the team it belongs to. The three dimensions above say
 * what a pod is; these are whatever else a cluster writes on its pods and
 * wants beside the line -- from a label, or from an annotation, where the
 * things too long or too free for a label go. enrich.fields names them.
 *
 * Eight at most, and 256 bytes of a value: each is on every record a sink
 * sends, and an annotation is as long as whoever wrote it liked. */
static constexpr int    POD_FIELDS_MAX      = 8;
static constexpr size_t POD_FIELD_VALUE_MAX = 256;

/* What an OTLP Resource calls one: the semantic conventions' name for a
 * pod's label, with the field's name where the label's key goes. */
#define POD_FIELD_OTLP_PREFIX "k8s.pod.label."

/* The Resource attributes an OTLP sink writes of the pod, its workload and
 * the cluster, from the OpenTelemetry semantic conventions. Every one of
 * these is Stable in the registry -- deliberately, because a sink that
 * emitted a name still under development would have to be changed under the
 * dashboards built on it. Here for the sink that writes them and for the
 * configuration, which refuses a resource_attributes entry by one of these
 * names: a Resource has each attribute once. */
#define OTLP_RES_K8S_NAMESPACE "k8s.namespace.name"
#define OTLP_RES_K8S_POD       "k8s.pod.name"
#define OTLP_RES_K8S_POD_UID   "k8s.pod.uid"
#define OTLP_RES_K8S_CONTAINER "k8s.container.name"
#define OTLP_RES_K8S_NODE      "k8s.node.name"
#define OTLP_RES_K8S_CLUSTER   "k8s.cluster.name"
#define OTLP_RES_SERVICE_NAME  "service.name"
#define OTLP_RES_SERVICE_NS    "service.namespace"
#define OTLP_RES_SERVICE_INST  "service.instance.id"
#define OTLP_RES_COMPONENT     "k8s.workload.component"

typedef struct pod_field {
    const char     *name;        /* what the records call it */
    label_fallbacks labels;      /* the pod labels to try, in order */
    label_fallbacks annotations; /* and after them, its annotations */
    /* And after those, the labels of its namespace: what is said once for
     * everything in it. Known where namespaces are watched. */
    label_fallbacks namespace_labels;
} pod_field;

#endif /* LOGAGENT_WORKLOAD_H */
