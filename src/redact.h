#ifndef LOGAGENT_REDACT_H
#define LOGAGENT_REDACT_H

#include <stddef.h>
#include <stdint.h>

#include "parse.h"
#include "util.h"

#define REDACT_MASK     "[REDACTED]"
static constexpr size_t REDACT_MASK_LEN = sizeof(REDACT_MASK) - 1;

static constexpr int REDACT_MAX_KEYS    = 16;
static constexpr int REDACT_MAX_KEY_LEN = 64;
static constexpr int REDACT_MAX_SPANS   = 64;

static constexpr unsigned REDACT_SHAPE_BEARER  = 1u << 0;
static constexpr unsigned REDACT_SHAPE_JWT     = 1u << 1;
static constexpr unsigned REDACT_SHAPE_AWS_KEY = 1u << 2;
static constexpr unsigned REDACT_SHAPE_PEM     = 1u << 3;
static constexpr unsigned REDACT_SHAPE_GCP_KEY = 1u << 4;

typedef struct {
    const char *keys[REDACT_MAX_KEYS];
    uint32_t    key_count;
    uint32_t    shapes;
} redact_rule;

static inline bool redact_rule_active(const redact_rule *r)
{
    return r->key_count != 0 || r->shapes != 0;
}

typedef struct {
    const redact_rule *rule;
    uint16_t by_last[32];
    uint16_t by_previous[32];
    uint8_t  key_len[REDACT_MAX_KEYS];
#if defined(__aarch64__)
    uint8_t open_lo[4][32];
    uint8_t open_hi[2][16];
#else
    uint8_t open_lo[4][16];
    uint8_t open_hi[4][16];
#endif
    struct {
        const char *lit;
        uint32_t    window;
        uint32_t    same;
        uint8_t     len;
        uint8_t     at;
        uint8_t     how;
    } open[REDACT_MAX_KEYS + 8];
    uint8_t  open_count;
    uint8_t  open_min;
    uint8_t  scan_min;
    uint8_t  key_min;
    bool     unproven;
    bool     urls;
    bool     checked_spring;
    bool     spring_keys;
    uint32_t group_open[8];
    uint64_t checked_json[JSON_KEY_SETS];
} redact_plan;

static_assert(REDACT_MAX_KEYS <= 16, "redact_plan numbers a rule's keys in sixteen bits");

void redact_plan_init(redact_plan *plan, const redact_rule *r);

typedef struct {
    uint32_t start, end;
} redact_span;

bool redact_may_mask(const redact_plan *plan, const char *s, size_t len);

bool redact_may_mask_by(const redact_plan *plan, const char *way, const char *s, size_t len,
                        bool *out);

uint32_t redact_scan_all(const redact_rule *r, const char *s, size_t len, redact_span *spans,
                         uint32_t cap);

uint32_t redact_apply(const redact_rule *r, arena *scratch, buf *out, const char **msg,
                      size_t *msg_len, log_field *fields, uint32_t field_count);

uint32_t redact_apply_plan(const redact_plan *plan, arena *scratch, buf *out, const char **msg,
                           size_t *msg_len, log_field *fields, uint32_t field_count);

// Use only on a fresh parser result, before editing or replacing any spans.
uint32_t redact_apply_line(redact_plan *plan, arena *scratch, buf *out, parsed_line *pl);

#endif
