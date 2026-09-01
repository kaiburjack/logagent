/* The redact scanner, whose one job is to never let a configured secret out.
 *
 * The rule is trusted (it comes from configuration) and the subject is a log
 * line, so the first byte of the input selects the rule -- how many of the
 * canned keys, which shapes -- and the rest is the subject. The invariants
 * are the module's contract: spans sorted, disjoint and in range; a clean
 * subject byte-identical and pointer-untouched; masked output no larger than
 * the input plus one mask per hit; a field whose key names a secret never
 * keeps its value; and a second pass neither crashes nor grows the text
 * without bound.
 */
#include "fuzz.h"

#include "record.h"
#include "redact.h"

static const char *const KEYS[8] = {
    "password", "token", "api_key", "secret", "auth", "access_key", "credential", "session",
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static buf out;

    if (size == 0)
        return 0;

    redact_rule r   = { 0 };
    uint8_t     sel = data[0];
    for (unsigned i = 0; i < (sel & 7u); i++)
        r.keys[r.key_count++] = KEYS[i];
    r.shapes = (sel >> 3) & 0x1Fu;

    const char *subj = (const char *)data + 1;
    size_t      len  = size - 1;

    redact_span spans[REDACT_MAX_SPANS];
    uint32_t    n = redact_scan(&r, subj, len, spans, REDACT_MAX_SPANS);
    FUZZ_ASSERT(n <= REDACT_MAX_SPANS, "span count over cap");
    FUZZ_ASSERT(n <= len, "more spans than bytes");
    for (uint32_t i = 0; i < n; i++) {
        FUZZ_ASSERT(spans[i].start < spans[i].end, "empty or inverted span");
        FUZZ_ASSERT(spans[i].end <= len, "span past the end");
        if (i > 0)
            FUZZ_ASSERT(spans[i].start >= spans[i - 1].end, "overlapping spans");
    }

    const char *msg     = subj;
    size_t      msg_len = len;
    uint32_t    masked  = redact_apply(&r, fuzz_scratch(), &out, &msg, &msg_len, nullptr, 0);
    FUZZ_ASSERT(masked == n, "apply and scan disagree");
    if (masked == 0) {
        FUZZ_ASSERT(msg == subj && msg_len == len, "a clean subject moved");
    } else {
        FUZZ_ASSERT(msg_len <= len + (size_t)masked * REDACT_MASK_LEN, "output over bound");
        sink_bytes(msg, msg_len);

        /* The mask must not conjure new work: a second pass stays within the
         * same arithmetic and never crashes. Copied first -- the module's
         * contract says the message must not point into `out`. */
        static buf hold;
        buf_reset(&hold);
        if (buf_append(&hold, msg, msg_len) != 0)
            return 0;
        const char *again     = hold.p;
        size_t      again_len = hold.len;
        uint32_t    m2 = redact_apply(&r, fuzz_scratch(), &out, &again, &again_len, nullptr, 0);
        FUZZ_ASSERT(again_len <= hold.len + (size_t)m2 * REDACT_MASK_LEN, "second pass over bound");
        sink_bytes(again, again_len);
    }

    /* The field contract: a value under a configured key never survives. */
    if (r.key_count) {
        log_field f = {
            .key     = KEYS[0],
            .key_len = (uint32_t)strlen(KEYS[0]),
            .val     = subj,
            .val_len = (uint32_t)(len < UINT32_MAX ? len : UINT32_MAX),
        };
        msg     = subj; /* not into `out`, which the apply below rebuilds */
        msg_len = len;
        (void)redact_apply(&r, fuzz_scratch(), &out, &msg, &msg_len, &f, 1);
        FUZZ_ASSERT(f.val_len == 0 ||
                        (f.val_len == REDACT_MASK_LEN &&
                         memcmp(f.val, REDACT_MASK, REDACT_MASK_LEN) == 0),
                    "a secret field value survived");
        sink_bytes(f.val, f.val_len);
    }
    return 0;
}
