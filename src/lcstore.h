#ifndef LOGAGENT_LCSTORE_H
#define LOGAGENT_LCSTORE_H

#include <stdint.h>

#include "cpstore.h"
#include "k8s.h"
#include "loop.h"
#include "route.h"

static constexpr unsigned LC_BAND_APP     = 40u;
static constexpr unsigned LC_BAND_NS      = 60u;
static constexpr unsigned LC_BAND_CLUSTER = 80u;

static constexpr unsigned LC_MAX_CRS       = 1024u;
static constexpr unsigned LC_MAX_ROUTES    = 512u;
static constexpr unsigned LC_MAX_SECTION   = 512u;
static constexpr unsigned LC_DOC_MAX_BYTES = 256u * 1024u;

typedef struct lcstore lcstore;

typedef struct {
    const char *cp_namespace;

    cpstore *agent_config;

    bool        status_updates;
    const char *endpoint;
    const char *ca_file;
    const char *token_file;
    bool        insecure;
    bool        plaintext;
} lcstore_config;

lcstore *lcstore_new(evloop *l, const lcstore_config *cfg);
void     lcstore_free(lcstore *s);

const k8s_object_sink *lcstore_sink(lcstore *s);

uint64_t lcstore_tick(lcstore *s, uint64_t now_ms);

bool lcstore_ready(const lcstore *s);

const char *lcstore_text(const lcstore *s, size_t *len);

bool lcstore_pending(const lcstore *s);

uint32_t lcstore_generation(const lcstore *s);
void     lcstore_set_observer(lcstore *s, void (*fn)(void *ud), void *ud);

const route_table *lcstore_routes(const lcstore *s);

typedef struct {
    const char *ns;
    const char *name;
    const char *tier;
    bool        accepted;
    const char *reason;
    const char *message;
    uint32_t    rules;
} lcstore_item;

void     lcstore_walk(const lcstore *s, void (*fn)(void *ud, const lcstore_item *it), void *ud);
uint32_t lcstore_count(const lcstore *s);
uint32_t lcstore_rejected(const lcstore *s);

#endif
