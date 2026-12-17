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
    const char *listen;

    k8s *watch;

    cpstore *overrides;

    lcstore   *logconfigs;
    const k8s *logconfig_watch;

    bool overrides_unknown;
    bool logconfigs_unknown;

    uint32_t max_subscribers;
    uint64_t keepalive_ms;
    size_t   max_stream_bytes;

    const char *token;
    const char *token_file;
} cpserver_config;

cpserver *cpserver_new(evloop *loop, const cpserver_config *cfg);
void      cpserver_free(cpserver *cp);

#endif
