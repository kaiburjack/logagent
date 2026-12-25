#ifndef LOGAGENT_POSITIONS_H
#define LOGAGENT_POSITIONS_H

#include "record.h"
#include "util.h"

// A position is valid only after every byte has been checked against the
// layout it came from. Never retain a pointer into an earlier line.
typedef struct {
    uint16_t key, key_len, val, val_len;
} field_position;

static inline log_field position_field(const char *s, field_position p)
{
    return (log_field){ s + p.key, p.key_len, s + p.val, p.val_len };
}

// Literal bytes have a span of zero. Strings and runs of decimal digits
// specify a range for each byte. Quotes and escapes always end a run.
typedef struct {
    uint16_t      len;
    uint8_t       misses, retry;
    unsigned char low[1024], span[1024];
} field_pattern;

static inline bool pattern_prepare(field_pattern *p, size_t len)
{
    if (len < sizeof(lanes16) || len > sizeof(p->low))
        return false;
    if (p->retry) {
        p->retry--;
        return false;
    }
    p->len    = 0;
    p->misses = 0;
    p->retry  = 128;
    memset(p->span, 0, len);
    return true;
}

static inline void pattern_string(field_pattern *p, size_t at, size_t len, bool quoted)
{
    int first = quoted ? ' ' : ' ' + 1;
    memset(p->low + at, first, len);
    memset(p->span + at, 255 - first, len);
}

static inline lanes16 pattern_mismatch(const field_pattern *p, const char *s, size_t i)
{
    lanes16 v, low, span;
    memcpy(&v, s + i, sizeof(v));
    memcpy(&low, p->low + i, sizeof(low));
    memcpy(&span, p->span + i, sizeof(span));
    lanes16 special = (lanes16)(v == '"') | (lanes16)(v == '\\');
    // Unsigned subtraction also rejects bytes below the lower bound.
    // A quote or escape is valid only as a literal (span zero).
    return (lanes16)((v - low) > span) | (special & span);
}

[[gnu::always_inline]] static inline bool pattern_matches(field_pattern *p, const char *s, size_t len)
{
    if (len != p->len || len < sizeof(lanes16))
        return false;
    // Overlap the last block so neither load extends past the line.
    block16 bad = { 0 };
    size_t i = 0;
    for (; i + 2 * sizeof(lanes16) < len; i += 2 * sizeof(lanes16)) {
        bad.v |= pattern_mismatch(p, s, i);
        bad.v |= pattern_mismatch(p, s, i + sizeof(lanes16));
    }
    if (i + sizeof(lanes16) < len)
        bad.v |= pattern_mismatch(p, s, i);
    bad.v |= pattern_mismatch(p, s, len - sizeof(lanes16));
    if (bad.w[0] | bad.w[1]) {
        if (++p->misses == 2)
            p->len = 0;
        return false;
    }
    // Refresh useful positions sooner when widths change. If a candidate
    // never matches, amortize its construction over many more records.
    p->retry = 12;
    p->misses = 0;
    return true;
}

#endif
