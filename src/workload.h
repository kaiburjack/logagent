/* workload.h -- the parts of a workload's identity.
 *
 * A leaf header: the config, sources, sinks and metrics all use these names,
 * and putting them in any of those would create an include cycle.
 */
#ifndef LOGAGENT_WORKLOAD_H
#define LOGAGENT_WORKLOAD_H

#include <stddef.h>
#include <stdint.h>

/* Three dimensions of a workload, after Kubernetes' recommended labels name,
 * instance and component: a cluster may run two Prometheus instances, each
 * with a server and an alertmanager. Each is resolved separately from the
 * pod's labels. A pod with only "app" gets an app and nothing else. */
typedef enum {
    WL_APP = 0,   /* what the software is:   prometheus */
    WL_INSTANCE,  /* which deployment of it: prometheus-prod, the release */
    WL_COMPONENT, /* which part of that:     server, alertmanager */
    WL_COUNT,
} workload_dim;

/* "app", "instance", "component": their names in every sink and metric. */
extern const char *const WORKLOAD_KEYS[WL_COUNT];

/* Their lengths, so sinks need not strlen() them for every record. */
extern const size_t WORKLOAD_KEY_LENS[WL_COUNT];

/* Enough for the conventions plus a cluster's own labels. */
static constexpr int WORKLOAD_MAX_LABELS = 8;

/* The pod labels to try for one dimension, in order; the first present wins. */
typedef struct label_fallbacks {
    const char *labels[WORKLOAD_MAX_LABELS];
    uint32_t    count;
} label_fallbacks;

/* A pod field: a value from a pod's label or annotation, such as its version
 * or team, that every record of its containers carries. enrich.fields names
 * them. At most eight, with values up to 256 bytes: each goes on every record,
 * and an annotation can be any length. */
static constexpr int    POD_FIELDS_MAX      = 8;
static constexpr size_t POD_FIELD_VALUE_MAX = 256;

/* A pod field's OTLP Resource attribute: this prefix plus the field's name,
 * as the semantic conventions name a pod label. */
#define POD_FIELD_OTLP_PREFIX "k8s.pod.label."

/* Resource attributes an OTLP sink writes for the pod, workload and cluster.
 * All are Stable in the OpenTelemetry semantic conventions, so they will not
 * change under dashboards. The config refuses resource_attributes entries
 * with these names, since a Resource has each attribute once. */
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
    /* then its namespace's labels, where namespaces are watched */
    label_fallbacks namespace_labels;
} pod_field;

#endif /* LOGAGENT_WORKLOAD_H */
