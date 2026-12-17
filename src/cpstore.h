#ifndef LOGAGENT_CPSTORE_H
#define LOGAGENT_CPSTORE_H

#include <stddef.h>
#include <stdint.h>

#include "loop.h"

typedef struct cpstore cpstore;

typedef enum {
    CPSTORE_OVERRIDES,
    CPSTORE_AGENT_CONFIG,
} cpstore_document;

typedef struct {
    cpstore_document document;

    const char *namespace_;
    const char *name;
    const char *key;

    const char *endpoint;
    const char *ca_file;
    const char *token_file;
    bool        insecure;
    bool        plaintext;

    uint64_t poll_ms;
} cpstore_config;

cpstore *cpstore_new(evloop *l, const cpstore_config *cfg);
void     cpstore_free(cpstore *s);

uint64_t cpstore_tick(cpstore *s, uint64_t now_ms);

const char *cpstore_text(const cpstore *s, size_t *len);

uint32_t cpstore_generation(const cpstore *s);

bool cpstore_ready(const cpstore *s);

bool cpstore_current(const cpstore *s);

bool cpstore_answered(const cpstore *s);

const char *cpstore_document_version(const cpstore *s);

void cpstore_set_observer(cpstore *s, void (*fn)(void *ud), void *ud);

#endif
