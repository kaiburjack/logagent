/* The promise that lets a file go unread.
 *
 * A rule can be asked two questions. match_rule_matches() asks it about one
 * record, and is what routes every line. match_rule_applies() asks it about a
 * whole file before a byte of it has been read, and answers NEVER, MAYBE or
 * ALWAYS -- and NEVER is what the watcher acts on when it decides a file is
 * not worth opening at all. An operator reading the web interface is shown
 * the same answer as an explanation of what will happen.
 *
 * So the two must agree, and the direction that matters is the cheap one to
 * get wrong: if applies() says NEVER for a file whose records matches() would
 * have taken, that file is never opened and its lines are never collected --
 * silently, because nothing downstream of the decision ever sees them. The
 * other direction costs only a wasted read.
 *
 *   applies == NEVER   =>  matches() is false for every record of that file
 *   applies == ALWAYS  =>  matches() is true  for every record of that file
 *
 * This target builds a rule, a pod, and a record out of the input and holds
 * the pair to exactly that. The strings come from a small vocabulary of globs
 * and values rather than from raw bytes, because two random strings never
 * match and a fuzzer that never matches anything explores nothing.
 *
 * The rule's `where` expression is built from a grammar of accessors,
 * operators and values, so that most inputs carry one that parses; a share
 * are fed to the parser raw as well. It is the part of the rule that matters
 * most here: the fixed conditions are
 * tested identically by both questions and cannot disagree, while the
 * expression is the one thing evaluated against an input carrying only the
 * pod -- with expr_is_file_scoped() as the only thing deciding whether that
 * is a fair question to ask it.
 */
#include <string.h>

#include "fuzz.h"
#include "route.h"

/* Globs a rule might carry. Deliberately overlapping with VALUES below, and
 * deliberately including the ones that match everything and nothing. */
static const char *const PATTERNS[] = {
    "prod", "api", "app", "web-1", "*", "a*", "*d", "?", "", "prod-*", "nope",
};
/* And what a pod is actually called. */
static const char *const VALUES[] = {
    "prod", "api", "app", "web-1", "prod-1", "", "other",
};
static const char *const KEYS[] = { "app", "tier", "team", "" };

static const char *pick(const char *const *tab, size_t n, uint8_t b, bool allow_null)
{
    if (allow_null && (b & 0x80u))
        return nullptr;
    return tab[b % n];
}

/* A pod cache with one label and one annotation, so that a metadata condition
 * has something definite to be right or wrong about. `known` is what separates
 * "the pod has no such label" from "we have never heard of this pod", and both
 * answers have to keep the two questions in step. */
typedef struct {
    bool        known;
    const char *label_key, *label_val;
    const char *ann_key, *ann_val;
} cache;

static bool meta_known(void *ud, const pod_identity *id)
{
    (void)id;
    return ((const cache *)ud)->known;
}

static const char *meta_label(void *ud, const pod_identity *id, const char *key)
{
    const cache *c = ud;
    (void)id;
    if (!c->known || !key || !c->label_key)
        return nullptr;
    return strcmp(key, c->label_key) == 0 ? c->label_val : nullptr;
}

static const char *meta_annotation(void *ud, const pod_identity *id, const char *key)
{
    const cache *c = ud;
    (void)id;
    if (!c->known || !key || !c->ann_key)
        return nullptr;
    return strcmp(key, c->ann_key) == 0 ? c->ann_val : nullptr;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Eighteen bytes build the rule, the pod, the cache and the record;
     * whatever is left is the record's message, which is what a `message:`
     * glob reads. The record's own stream and severity come from bytes of
     * their own and not from the ones that built the rule -- derived from the
     * same byte they can never disagree with it, and disagreeing is the whole
     * of what this target is looking for. */
    if (size < 18)
        return 0;

    match_rule m = {
        .namespace_ = pick(PATTERNS, _Countof(PATTERNS), data[0], true),
        .pod        = pick(PATTERNS, _Countof(PATTERNS), data[1], true),
        .container  = pick(PATTERNS, _Countof(PATTERNS), data[2], true),
        .has_stream = (data[3] & 1u) != 0,
        .stream     = (data[3] & 2u) ? LOG_STREAM_STDERR : LOG_STREAM_STDOUT,
        .label =
            {
                .key     = pick(KEYS, _Countof(KEYS), data[4], true),
                .value   = pick(PATTERNS, _Countof(PATTERNS), data[5], true),
                .negated = (data[6] & 1u) != 0,
            },
        .annotation =
            {
                .key     = pick(KEYS, _Countof(KEYS), data[7], true),
                .value   = pick(PATTERNS, _Countof(PATTERNS), data[8], true),
                .negated = (data[6] & 2u) != 0,
            },
        .field =
            {
                .key     = pick(KEYS, _Countof(KEYS), data[9], true),
                .value   = pick(PATTERNS, _Countof(PATTERNS), data[10], true),
                .negated = (data[6] & 4u) != 0,
            },
        .message      = pick(PATTERNS, _Countof(PATTERNS), data[11], true),
        .min_severity = (log_severity)(data[12] % (LOG_SEV_FATAL + 1)),
        .where        = nullptr,
    };

    /* And an expression, which is the half of NEVER that is not a tautology.
     * The fixed conditions are tested the same way by both questions and
     * cannot disagree; the expression is the one thing match_rule_check()
     * evaluates against an input carrying only the pod, with
     * expr_is_file_scoped() as the whole of what stops it being asked
     * something no pod can answer. An expression that reads a record and is
     * judged file-scoped anyway is a file that never gets opened.
     *
     * Built out of a grammar rather than taken as raw bytes. Arbitrary bytes
     * parse as an expression about as often as they parse as anything else,
     * so a target that only ever fed them would spend its whole run on the
     * parser's error paths and never reach the evaluator this is about -- and
     * would need a seeded corpus to be worth running at all, which a fresh
     * checkout does not have. A share of the inputs still goes in raw, for
     * the parser's own sake. */
    arena *scratch = fuzz_scratch();
    char   ebuf[128];
    char   etext[192];

    if ((data[16] & 0x0cu) == 0) {
        /* Raw, for expr_parse itself. */
        size_t elen = size > 18 ? size - 18 : 0;
        if (elen > 96)
            elen = 96;
        if (elen)
            m.where = expr_parse(scratch, (const char *)data + 18, elen, ebuf, sizeof(ebuf));
    } else if (data[16] & 4u) {
        static const char *const ACC[] = {
            "namespace", "pod", "container", "stream", "severity",
            "message",   "label.app", "annotation.team", "field.app",
        };
        static const char *const OPS[]  = { "=", "!=", ">=", "<=", ">", "<" };
        static const char *const RHS[]  = { "prod",  "api",   "app",  "web-1", "*",
                                            "a*",    "info",  "warn", "error", "stdout",
                                            "stderr", "other" };
        static const char *const JOIN[] = { "&&", "||" };

        const char *a1 = ACC[data[0] % _Countof(ACC)];
        const char *o1 = OPS[data[1] % _Countof(OPS)];
        const char *v1 = RHS[data[2] % _Countof(RHS)];
        const char *a2 = ACC[data[5] % _Countof(ACC)];
        const char *o2 = OPS[data[8] % _Countof(OPS)];
        const char *v2 = RHS[data[10] % _Countof(RHS)];
        const char *j  = JOIN[data[11] % _Countof(JOIN)];
        const char *neg = (data[17] & 0x80u) ? "!" : "";

        int n = (data[17] & 0x40u)
                    ? snprintf(etext, sizeof(etext), "%s(%s %s %s %s %s %s %s)", neg, a1, o1, v1,
                               j, a2, o2, v2)
                    : snprintf(etext, sizeof(etext), "%s(%s %s %s)", neg, a1, o1, v1);
        if (n > 0 && (size_t)n < sizeof(etext))
            m.where = expr_parse(scratch, etext, (size_t)n, ebuf, sizeof(ebuf));
    }

    /* Borrowed strings: this identity is never freed, which is what
     * pod_identity documents for one built for matching. */
    pod_identity id = {
        .namespace_ = (char *)(uintptr_t)pick(VALUES, _Countof(VALUES), data[13], false),
        .pod        = (char *)(uintptr_t)pick(VALUES, _Countof(VALUES), data[14], false),
        .pod_uid    = (char *)(uintptr_t) "11111111-2222-3333-4444-555555555555",
        .container  = (char *)(uintptr_t)pick(VALUES, _Countof(VALUES), data[15], false),
    };

    cache c = {
        .known     = (data[3] & 4u) != 0,
        .label_key = pick(KEYS, _Countof(KEYS), data[4], false),
        .label_val = pick(VALUES, _Countof(VALUES), data[13], false),
        .ann_key   = pick(KEYS, _Countof(KEYS), data[7], false),
        .ann_val   = pick(VALUES, _Countof(VALUES), data[14], false),
    };
    pod_meta meta = {
        .known      = (data[3] & 8u) ? nullptr : meta_known,
        .label      = (data[3] & 16u) ? nullptr : meta_label,
        .annotation = (data[3] & 32u) ? nullptr : meta_annotation,
        .generation = nullptr,
        .ud         = &c,
    };

    /* One lifted field, so a `field:` condition has something to read. */
    const char *fkey = pick(KEYS, _Countof(KEYS), data[9], false);
    const char *fval = pick(VALUES, _Countof(VALUES), data[10], false);
    log_field   field = {
          .key     = fkey,
          .key_len = (uint32_t)strlen(fkey),
          .val     = fval,
          .val_len = (uint32_t)strlen(fval),
    };

    route_input in = {
        .id          = &id,
        .stream      = (data[16] & 1u) ? LOG_STREAM_STDERR : LOG_STREAM_STDOUT,
        .severity    = (log_severity)(data[17] % (LOG_SEV_FATAL + 1)),
        .fields      = (data[16] & 2u) ? nullptr : &field,
        .field_count = (data[16] & 2u) ? 0 : 1,
        .msg         = (const char *)data + 18,
        .msg_len     = size - 18,
    };

    match_applies ap      = match_rule_applies(&m, &id, &meta);
    bool          matched = match_rule_matches(&m, &in, &meta);

    /* The one that costs data. A file this rule can never take a record from
     * is a file the watcher does not open. */
    if (ap == APPLIES_NEVER)
        FUZZ_ASSERT(!matched, "a rule that can never match this file's records matched one");
    /* And the one that costs an explanation: the web interface tells an
     * operator this rule wins for every line of the file. */
    if (ap == APPLIES_ALWAYS)
        FUZZ_ASSERT(matched, "a rule that matches every record of this file did not match one");

    sink_bool(matched);
    sink_bytes(&ap, sizeof(ap));
    return 0;
}
