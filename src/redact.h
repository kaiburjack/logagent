/* redact.h -- masking secrets in records before any sink sees them.
 *
 * Once pipeline_emit builds a record its bytes are shared and immutable, so
 * masking runs once, before that, on the parsed message and fields: never
 * per sink, and never by changing anything a refused emit would present
 * again.
 *
 * No regex engine: anyone with ConfigMap access could point a pattern at a
 * hot loop (see text.h and multiline.h). Two fixed mechanisms instead. A key
 * list masks the value of any `key=value`, `key: value` or `"key":"value"`
 * pair whose key names a secret, with bare or backslash-escaped quotes. Keys
 * match case-insensitively, whole or as the tail after '-', '_' or '.':
 * "password" covers DB_PASSWORD and user.password, and "auth" does not fire
 * inside "oauth". Five shape detectors find credentials with no key: bearer
 * tokens, JWTs, AWS access key IDs, PEM private keys and GCP credentials,
 * each a literal prefix and a bounded walk.
 *
 * Every doubt masks: an unterminated quote, a PEM block cut before its END
 * line, more hits than the span table holds, an allocation failure
 * mid-rewrite -- all mask to the end rather than leave a secret half covered.
 */
#ifndef LOGAGENT_REDACT_H
#define LOGAGENT_REDACT_H

#include <stddef.h>
#include <stdint.h>

#include "record.h"
#include "util.h"

#define REDACT_MASK     "[REDACTED]"
static constexpr size_t REDACT_MASK_LEN = sizeof(REDACT_MASK) - 1;

static constexpr int REDACT_MAX_KEYS    = 16; /* as for json key lists */
static constexpr int REDACT_MAX_KEY_LEN = 64; /* a longer token is a payload, not a key */
static constexpr int REDACT_MAX_SPANS   = 64; /* per scanned text; overflow masks to the end */

/* Shape detectors, as bits so a rule stays small and copyable. */
static constexpr unsigned REDACT_SHAPE_BEARER  = 1u << 0; /* "Bearer <token>" and "Basic <token>" */
static constexpr unsigned REDACT_SHAPE_JWT     = 1u << 1; /* eyJ... . eyJ... [. signature] */
static constexpr unsigned REDACT_SHAPE_AWS_KEY = 1u << 2; /* AKIA + 16 of [A-Z0-9], word-bounded */
static constexpr unsigned REDACT_SHAPE_PEM     = 1u << 3; /* PEM private key block */
static constexpr unsigned REDACT_SHAPE_GCP_KEY = 1u << 4; /* AIza key, ya29. token, GOOG1 id */

typedef struct {
    /* NUL-terminated, any case; 2..64 bytes of [A-Za-z0-9_.-], enforced by
     * config validation. */
    const char *keys[REDACT_MAX_KEYS];
    uint32_t    key_count;
    uint32_t    shapes; /* REDACT_SHAPE_* */
} redact_rule;

static inline bool redact_rule_active(const redact_rule *r)
{
    return r->key_count != 0 || r->shapes != 0;
}

/* A rule prepared for scanning, once per file's rule rather than per record.
 * It borrows the rule and its keys: valid while they are, rebuilt when either
 * changes. */
typedef struct {
    const redact_rule *rule;
    /* By the low five bits of a token's folded last byte: the keys ending in
     * such a byte, a bit each. A filter; an exact comparison follows. */
    uint16_t by_last[32];
    /* Each key's length; 255 when too long to be any token. */
    uint8_t  key_len[REDACT_MAX_KEYS];
    /* For redact_may_mask(): every opening a masked span can start with (each
     * key, each shape prefix). Each is found by four of its least common
     * bytes, in eight groups; per byte, tables for its low and high nibble say
     * which groups accept it. Where the tables pass, the openings of those
     * groups are compared whole, as the scanner does. */
    uint8_t open_lo[4][16];
    uint8_t open_hi[4][16];
    struct {
        const char *lit;
        uint8_t     len;
        uint8_t     at;  /* offset of the four bytes */
        uint8_t     how; /* compared as a key, case-blind, or exactly */
    } open[REDACT_MAX_KEYS + 10]; /* every key, and the shapes' ten */
    uint8_t  open_count;
    uint8_t  open_min;      /* the shortest opening's length: a shorter text holds none */
    bool     unproven;      /* an opening did not fit: every text is scanned */
    uint32_t group_open[8]; /* each group's openings, a bit each */
} redact_plan;

static_assert(REDACT_MAX_KEYS <= 16, "redact_plan numbers a rule's keys in sixteen bits");

void redact_plan_init(redact_plan *plan, const redact_rule *r);

typedef struct {
    uint32_t start, end; /* [start, end) byte range to mask */
} redact_span;

/* One pass over `s`; writes the ranges to mask, sorted and disjoint, and
 * returns their count. When more than `cap` values match, the last span runs
 * to `len` and the scan stops (fail closed). Public for the unit and fuzz
 * tests. */
uint32_t redact_scan(const redact_rule *r, const char *s, size_t len, redact_span *spans,
                     uint32_t cap);

/* Whether `s` may hold anything the plan's rule could mask: a key (folded as
 * keys are), "bearer ", "basic ", eyJ, AKIA, AIza, ya29., GOOG1 or
 * -----BEGIN. All are searched for at once, sixteen bytes at a time. False
 * proves nothing would be masked, so the scan can be skipped; true only means
 * "look". Text too short to pay off is always true. Public for the tests. */
bool redact_may_mask(const redact_plan *plan, const char *s, size_t len);

/* redact_may_mask by the named method ("scalar" everywhere, "neon" on arm64,
 * "ssse3" on x86-64 that has it), so tests can compare them. False, writing
 * nothing, for a method this machine lacks. */
bool redact_may_mask_by(const redact_plan *plan, const char *way, const char *s, size_t len,
                        bool *out);

/* redact_scan() without the redact_may_mask() shortcut, for tests that
 * compare the two. */
uint32_t redact_scan_all(const redact_rule *r, const char *s, size_t len, redact_span *spans,
                         uint32_t cap);

/* Masks one record's message and lifted fields; never modifies input bytes.
 *
 *   msg/msg_len  in/out. On a hit the message is rebuilt in `out` (reset
 *                here, owned by the caller, reused per line) and *msg points
 *                at it; untouched when clean. *msg must not point into `out`,
 *                which the rebuild writes while reading the message.
 *   fields       masked by repointing val/val_len: a value whose key names a
 *                secret becomes REDACT_MASK; any other is scanned like the
 *                message, and a hit is rebuilt in `scratch`, whose pointers
 *                stay valid while `out` may reallocate.
 *
 * On allocation failure the value becomes REDACT_MASK whole: over-mask,
 * never leak. Returns the number of values masked; 0 means none changed. */
uint32_t redact_apply(const redact_rule *r, arena *scratch, buf *out, const char **msg,
                      size_t *msg_len, log_field *fields, uint32_t field_count);

/* The same, with a prepared plan. */
uint32_t redact_apply_plan(const redact_plan *plan, arena *scratch, buf *out, const char **msg,
                           size_t *msg_len, log_field *fields, uint32_t field_count);

#endif /* LOGAGENT_REDACT_H */
