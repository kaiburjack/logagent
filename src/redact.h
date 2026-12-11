/* redact.h -- masking secrets out of records before any sink sees them.
 *
 * The agent is the last chokepoint on the node: after pipeline_emit builds a
 * record, the bytes are shared, immutable, and on their way off the machine.
 * So masking happens once, here, on the parsed-but-not-yet-copied message and
 * fields -- never per sink, and never by mutating anything a refused emit
 * would re-present.
 *
 * There is no regex engine here, for the reason text.h and multiline.h give:
 * a pattern language anybody with ConfigMap access can point at a hot loop is
 * a liability. Detection is two fixed mechanisms instead. A configured key
 * list masks the value of any `key=value`, `key: value` or `"key":"value"`
 * pair whose key names a secret, the quotes bare or wearing the backslashes
 * of a string that was serialised -- matched case-insensitively, as the whole
 * key or as its tail after a '-', '_' or '.', so "password" covers
 * DB_PASSWORD and user.password while "auth" does not fire inside "oauth".
 * And four shape detectors recognise credentials that carry their own
 * evidence with no key in sight: bearer tokens, JWTs, AWS-style access key
 * IDs, and PEM private-key blocks. Each is a literal prefix behind a
 * first-byte gate and a bounded walk, in the house style.
 *
 * Every ambiguity resolves toward masking: an unterminated quote, a PEM block
 * whose END armor was truncated away, more hits than the span table holds,
 * an allocation failure mid-rewrite -- all mask through to the end rather
 * than let a maybe-secret slip out half-covered.
 */
#ifndef LOGAGENT_REDACT_H
#define LOGAGENT_REDACT_H

#include <stddef.h>
#include <stdint.h>

#include "record.h"
#include "util.h"

#define REDACT_MASK     "[REDACTED]"
static constexpr size_t REDACT_MASK_LEN = sizeof(REDACT_MASK) - 1;

static constexpr int REDACT_MAX_KEYS    = 16; /* the same ceiling json parsing gives its key lists */
static constexpr int REDACT_MAX_KEY_LEN = 64; /* a longer token is a payload, not a key */
static constexpr int REDACT_MAX_SPANS   = 64; /* per scanned text; overflow masks to the end */

/* Shape detectors, as bits so a rule is two words and an override is a copy. */
static constexpr unsigned REDACT_SHAPE_BEARER  = 1u << 0; /* "Bearer <token>" and "Basic <token>" */
static constexpr unsigned REDACT_SHAPE_JWT     = 1u << 1; /* eyJ... . eyJ... [. signature] */
static constexpr unsigned REDACT_SHAPE_AWS_KEY = 1u << 2; /* AKIA + 16 of [A-Z0-9], word-bounded */
static constexpr unsigned REDACT_SHAPE_PEM     = 1u << 3; /* -----BEGIN ... PRIVATE KEY----- block */
static constexpr unsigned REDACT_SHAPE_GCP_KEY = 1u << 4; /* AIza API key, ya29. token, GOOG1 HMAC id */

typedef struct {
    /* NUL-terminated, in any case the operator wrote them; 2..64 bytes of
     * [A-Za-z0-9_.-], which config validation enforces. */
    const char *keys[REDACT_MAX_KEYS];
    uint32_t    key_count;
    uint32_t    shapes; /* REDACT_SHAPE_* */
} redact_rule;

static inline bool redact_rule_active(const redact_rule *r)
{
    return r->key_count != 0 || r->shapes != 0;
}

/* A rule made ready to scan with. Of every token that could be a key the
 * scanner asks which of the configured keys end in the byte it ends in, and
 * this is that answer worked out once: by the pipeline when it resolves a
 * file's rule, rather than by the scanner for every record of the file. It
 * borrows the rule and the rule's keys -- good for as long as they are, and
 * to be made again when either changes. */
typedef struct {
    const redact_rule *rule;
    /* For each value the low five bits of a folded last byte can take: the
     * keys that end in such a byte, as bits of their numbers. A filter, like
     * the bytes it folds together; the comparison that follows is exact. */
    uint16_t by_last[32];
    /* Each key's length, 255 for one too long ever to be a token's. */
    uint8_t  key_len[REDACT_MAX_KEYS];
    /* What redact_may_mask() looks for: everything a masked span can begin
     * with -- each key the rule names, each opening of a shape it asks for.
     * Each is found by four of its bytes, the ones least like common text,
     * in eight groups: tables of which groups take each value of a byte's
     * low and of its high four bits, one pair of tables a byte. A place the
     * tables pass is then compared with each opening of its groups whole,
     * the way the scanner compares it. */
    uint8_t open_lo[4][16];
    uint8_t open_hi[4][16];
    struct {
        const char *lit;
        uint8_t     len;
        uint8_t     at;  /* where in it the four bytes are */
        uint8_t     how; /* compared as a key, case-blind, or exactly */
    } open[REDACT_MAX_KEYS + 10]; /* every key, and the shapes' ten */
    uint8_t  open_count;
    uint8_t  open_min;      /* the shortest opening's length: a shorter text holds none */
    bool     unproven;      /* an opening did not fit: every text is scanned */
    uint32_t group_open[8]; /* each group's openings, as bits of their numbers */
} redact_plan;

static_assert(REDACT_MAX_KEYS <= 16, "redact_plan numbers a rule's keys in sixteen bits");

void redact_plan_init(redact_plan *plan, const redact_rule *r);

typedef struct {
    uint32_t start, end; /* [start, end) byte range to mask */
} redact_span;

/* One left-to-right pass over `s`; writes the ranges to mask, sorted and
 * disjoint by construction. Returns the span count. When more than `cap`
 * values match, the last span is extended to `len` and the scan stops --
 * fail closed, never leak for want of bookkeeping. Exposed (rather than
 * static) for the unit suite and the fuzz target's invariants. */
uint32_t redact_scan(const redact_rule *r, const char *s, size_t len, redact_span *spans,
                     uint32_t cap);

/* Whether `s` holds anything the plan's rule could mask. Everything a span
 * is found from -- a key, folded as keys are; "bearer " or "basic "; eyJ,
 * AKIA, AIza, ya29., GOOG1; -----BEGIN -- is a run of bytes in the text, and
 * the text is searched for all of them at once, sixteen places at a time, and
 * each place that might hold one compared with it. So false is a proof that
 * nothing in `s` is masked and the scan need not be made; true says that one
 * of them is there, which is no more than "look". Text too short for a step
 * to pay is always true. Exposed for the tests, which hold the proof to the
 * scanner. */
bool redact_may_mask(const redact_plan *plan, const char *s, size_t len);

/* The proof by the way named -- "scalar", which every machine has, "neon" on
 * arm64, "ssse3" on an x86-64 that has it -- at every length, for the tests
 * to hold each way to the others: false, and nothing written, for a way this
 * machine does not have. */
bool redact_may_mask_by(const redact_plan *plan, const char *way, const char *s, size_t len,
                        bool *out);

/* redact_scan() without the proof in front of it: every byte walked. For
 * the tests and the fuzz target, which compare the two. */
uint32_t redact_scan_all(const redact_rule *r, const char *s, size_t len, redact_span *spans,
                         uint32_t cap);

/* Masks one record's message and lifted fields. Never modifies input bytes.
 *
 *   msg/msg_len  in/out. On a hit the masked message is rebuilt in `out`
 *                (reset here; owned by the caller, reused per line) and *msg
 *                is repointed at it. Pointer-untouched when the message is
 *                clean. *msg must not already point into `out`: the rebuild
 *                reads the message while writing the buffer.
 *   fields       masked by repointing val/val_len: a value whose key names a
 *                secret becomes REDACT_MASK whole; any other value is scanned
 *                like the message (it may be a rendered nested object) and a
 *                hit rebuilds it in `scratch`, whose pointers are stable while
 *                `out` may reallocate under later fields.
 *
 * On allocation failure the affected value becomes REDACT_MASK whole: out of
 * memory must degrade to over-masking, never to a leak.
 *
 * Returns the number of values masked; 0 means nothing was touched. */
uint32_t redact_apply(const redact_rule *r, arena *scratch, buf *out, const char **msg,
                      size_t *msg_len, log_field *fields, uint32_t field_count);

/* The same, with a rule already made ready. */
uint32_t redact_apply_plan(const redact_plan *plan, arena *scratch, buf *out, const char **msg,
                           size_t *msg_len, log_field *fields, uint32_t field_count);

#endif /* LOGAGENT_REDACT_H */
