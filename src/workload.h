/* workload.h -- names and limits for a workload's identity and pod fields.
 *
 * This is a leaf header. The config, sources, sinks and metrics all use these
 * names, and defining them in any of those headers would create an include
 * cycle.
 */
#ifndef LOGAGENT_WORKLOAD_H
#define LOGAGENT_WORKLOAD_H

#include <stddef.h>
#include <stdint.h>

/* The three dimensions of a workload, based on the Kubernetes recommended
 * labels name, instance and component. For example, a cluster may run two
 * Prometheus instances, each with a server and an alertmanager. The agent
 * resolves each dimension separately from the pod's labels. A pod with only
 * an "app" label gets an app and no instance or component. */
typedef enum {
    WL_APP = 0,   /* the software:                   prometheus */
    WL_INSTANCE,  /* one deployment (release) of it: prometheus-prod */
    WL_COMPONENT, /* one part of that deployment:    server, alertmanager */
    WL_COUNT,
} workload_dim;

/* Names of the dimensions in every sink and metric: "app", "instance",
 * "component". */
extern const char *const WORKLOAD_KEYS[WL_COUNT];

/* Lengths of WORKLOAD_KEYS, so that sinks do not call strlen() for every
 * record. */
extern const size_t WORKLOAD_KEY_LENS[WL_COUNT];

/* Maximum number of labels to try for one dimension. This is enough for the
 * common conventions plus a cluster's own labels. */
static constexpr int WORKLOAD_MAX_LABELS = 8;

/* Pod labels to try for one dimension, in order. The first label that the
 * pod has is used. */
typedef struct label_fallbacks {
    const char *labels[WORKLOAD_MAX_LABELS];
    uint32_t    count;
} label_fallbacks;

/* A pod field is a value from a pod's label or annotation, such as its
 * version or team. The agent adds it to every record from the pod's
 * containers. enrich.fields configures them. There are at most eight, with
 * values up to 256 bytes, because each one is added to every record and an
 * annotation can be any length. */
static constexpr int    POD_FIELDS_MAX      = 8;
static constexpr size_t POD_FIELD_VALUE_MAX = 256;

/* Name of a pod field's OTLP Resource attribute: this prefix plus the
 * field's name. The semantic conventions name pod labels this way. */
#define POD_FIELD_OTLP_PREFIX "k8s.pod.label."

/* Resource attributes that an OTLP sink writes for the pod, workload and
 * cluster. All are Stable in the OpenTelemetry semantic conventions, so their
 * names will not change and break dashboards. The config rejects
 * resource_attributes entries with these names, because a Resource can have
 * each attribute only once. */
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
    const char     *name;        /* the field's name in records */
    label_fallbacks labels;      /* pod labels to try first, in order */
    label_fallbacks annotations; /* pod annotations to try next */
    /* Namespace labels to try last, if namespaces are watched. */
    label_fallbacks namespace_labels;
} pod_field;

#endif /* LOGAGENT_WORKLOAD_H */
