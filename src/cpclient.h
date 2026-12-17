#ifndef LOGAGENT_CPCLIENT_H
#define LOGAGENT_CPCLIENT_H

#include <stdint.h>

#include "loop.h"
#include "podcache.h"
#include "route.h"
#include "source.h"

typedef struct cpclient cpclient;

static constexpr unsigned CPCLIENT_MAX_FRAME = 1u << 20;

typedef struct {
    const char *endpoint;
    const char *node;
    const char *token;
    const char *token_file;

    uint32_t max_labels_per_pod;
    const char *keep_first;
    uint32_t max_pods;

    uint64_t reconnect_min_ms;
    uint64_t reconnect_max_ms;

    bool (*on_override)(void *ud, const char *text, size_t len, uint64_t rv);
    void *on_override_ud;

    bool (*on_logconfig)(void *ud, const char *text, size_t len, uint64_t rv);
    void *on_logconfig_ud;

    uint64_t override_rv;
    uint64_t logconfig_rv;
} cpclient_config;

cpclient *cpclient_new(evloop *l, const cpclient_config *cfg);
void      cpclient_free(cpclient *cc);

uint64_t cpclient_tick(cpclient *cc, uint64_t now_ms);

void cpclient_pod_meta(cpclient *cc, pod_meta *out);
bool cpclient_ready(const cpclient *cc);

bool cpclient_documents_in_force(const cpclient *cc);

int cpclient_keep_first(cpclient *cc, const char *key);
podcache *cpclient_podcache(cpclient *cc);

#endif
