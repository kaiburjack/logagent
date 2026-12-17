#ifndef LOGAGENT_K8S_H
#define LOGAGENT_K8S_H

#include <stdint.h>

#include "conn.h"
#include "loop.h"
#include "metrics.h"
#include "podcache.h"
#include "route.h"
#include "source.h"

typedef struct k8s k8s;

typedef struct {
    void (*mark_unseen)(void *ud);
    bool (*put)(void *ud, const json_value *obj);
    void (*remove)(void *ud, const char *uid);
    void (*sweep)(void *ud, uint64_t below);
    bool (*synced)(void *ud);
    void (*set_synced)(void *ud);
    void *ud;
} k8s_object_sink;

typedef struct {
    const char *node;

    bool all_nodes;

    const char *endpoint;

    const char *ca_file;
    const char *token_file;
    bool        insecure;
    bool        plaintext;

    uint64_t resync_ms;
    uint32_t max_labels_per_pod;
    const char *keep_first;
    uint32_t max_pods;
    bool namespaces;

    const char            *path;
    const char            *what;
    const k8s_object_sink *sink;

    metric *m_lists;
    metric *m_watches;
    metric *m_events;
    metric_family *errors;
    metric *m_stale;

    size_t max_response_bytes;

    bool absent_ok;
} k8s_config;

k8s *k8s_new(evloop *l, const k8s_config *cfg);
void k8s_free(k8s *k);

uint64_t k8s_tick(k8s *k, uint64_t now_ms);

uint64_t k8s_stale_seconds(const k8s *k, uint64_t now_ms);

bool k8s_failing(const k8s *k);

uint64_t k8s_failures(const k8s *k);

void k8s_pod_meta(k8s *k, pod_meta *out);

podcache *k8s_podcache(k8s *k);

int k8s_keep_first(k8s *k, const char *key);

void k8s_list_again(k8s *k);

const char *k8s_resource_version(const k8s *k);

bool k8s_ready(const k8s *k);

bool k8s_absent(const k8s *k);

#endif
