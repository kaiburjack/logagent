#ifndef LOGAGENT_ESWIRE_H
#define LOGAGENT_ESWIRE_H

#include <stddef.h>
#include <stdint.h>

#include "config.h"

static constexpr int ES_INDEX_MAX = 256;

static constexpr int ES_INDEX_SEGMENTS = 8;

static constexpr int ES_INDEX_VALUES = 9;

typedef struct {
    const char *lit;
    uint32_t    lit_len;
    uint32_t    value;
} es_segment;

typedef struct {
    es_segment seg[ES_INDEX_SEGMENTS + 1];
    uint32_t   count;
    char *text;
    bool constant;
    char fixed[ES_INDEX_MAX];
} es_index;

bool es_index_compile(es_index *ix, const char *tmpl, char *err, size_t errcap);

void es_index_free(es_index *ix);

size_t es_index_render(const es_index *ix, const char **values, char *dst, size_t cap, bool *cut);

typedef enum {
    ES_ITEM_ACCEPTED = 0,
    ES_ITEM_RETRY,
    ES_ITEM_DROP,
    ES_ITEM_FAULT,
    ES_ITEM_FORBIDDEN,
} es_item;

typedef struct {
    uint32_t accepted, retried, dropped;
    uint32_t faulted, forbidden;
    int  first_status;
    char first_type[64];
} es_bulk_result;

bool es_bulk_read(const char *body, size_t len, uint32_t expected, uint8_t *verdict,
                  es_bulk_result *out);

es_item es_item_verdict(int status, const char *type, size_t type_len);

typedef struct {
    uint64_t forbidden_since_ms;
    uint64_t forbidden_last_ms;
    bool     forbidden_mixed;
    bool     forbidden_given_up;
} es_refusals;

static constexpr uint64_t ES_FORBIDDEN_HOLD_MS = 5 * 60 * 1000;
static constexpr uint64_t ES_FORBIDDEN_FORGET_MS = 60 * 60 * 1000;
static constexpr uint32_t ES_FAULT_TRIES = 5;

bool es_refusals_judge(es_refusals *st, uint64_t now_ms, uint8_t *verdict, uint8_t *faults,
                       uint32_t n,
                       es_bulk_result *out);

bool es_field_reserved(const char *name);

#endif
