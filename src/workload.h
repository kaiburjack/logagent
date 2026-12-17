#ifndef LOGAGENT_WORKLOAD_H
#define LOGAGENT_WORKLOAD_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    WL_APP = 0,
    WL_INSTANCE,
    WL_COMPONENT,
    WL_COUNT,
} workload_dim;

extern const char *const WORKLOAD_KEYS[WL_COUNT];

extern const size_t WORKLOAD_KEY_LENS[WL_COUNT];

static constexpr int WORKLOAD_MAX_LABELS = 8;

typedef struct label_fallbacks {
    const char *labels[WORKLOAD_MAX_LABELS];
    uint32_t    count;
} label_fallbacks;

static constexpr int    POD_FIELDS_MAX      = 8;
static constexpr size_t POD_FIELD_VALUE_MAX = 256;

#define POD_FIELD_OTLP_PREFIX "k8s.pod.label."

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
    const char     *name;
    label_fallbacks labels;
    label_fallbacks annotations;
    label_fallbacks namespace_labels;
} pod_field;

#endif
