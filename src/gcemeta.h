#ifndef LOGAGENT_GCEMETA_H
#define LOGAGENT_GCEMETA_H

#include <stdint.h>

#include "loop.h"

typedef struct gcemeta gcemeta;

typedef struct {
    const char *project_id;
    const char *cluster_name;
    const char *cluster_location;
    const char *instance_name;
    const char *zone;
} gce_facts;

gcemeta *gcemeta_new(evloop *l, const char *endpoint, const char *cluster, const char *location);
void     gcemeta_free(gcemeta *g);

uint64_t gcemeta_tick(gcemeta *g, uint64_t now_ms);

const gce_facts *gcemeta_facts(const gcemeta *g);

const char *gcemeta_token(const gcemeta *g);

uint64_t gcemeta_token_serial(const gcemeta *g);

void gcemeta_hurry(gcemeta *g);

void gcemeta_invalidate_token(gcemeta *g, uint64_t serial);

const char *gcemeta_error(const gcemeta *g);

#endif
