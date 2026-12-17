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
 *
 * Those are all shape. None of them can tell whether a secret that was
 * actually there came out, which is the only thing this module is for -- a
 * scanner that found nothing at all would satisfy every one of them. So the
 * second half of this file plants a known secret in the fuzzer's own bytes
 * and looks for it in the output. Detection is calibrated per input rather
 * than assumed: the plant is first masked on its own, and only a plant this
 * rule does catch is then required to survive being surrounded. What is under
 * test is whether context defeats detection -- a quote, a brace, a bracket or
 * a PEM header earlier in the line changing what the parse believes it is
 * looking at, or enough hits before it to fill the span table.
 */
#include <string.h>

#include "fuzz.h"

#include "record.h"
#include "redact.h"

static const char *const KEYS[8] = {
    "password", "token", "api_key", "secret", "auth", "access_key", "credential", "session",
};

/* Each plant is fenced with a space on either side, so that neither a key's
 * word boundary nor a shape's end boundary depends on the byte the fuzzer
 * happens to leave next to it: "xpassword" is deliberately not "password",
 * and AKIA followed by seventeen characters is deliberately not a key id.
 * Without the fence a legitimate non-match would read as a leak. */
static const struct {
    const char *plant;
    const char *needle;
    /* Whether the plant may be asked to survive a quote in the surrounding
     * bytes. A key list is read by a left-to-right parse that tracks quoting,
     * so an odd quote before the plant can pair with the plant's own and
     * leave `token":"secret"` -- which no longer is a key followed by its
     * value, and legitimately does not match. A shape carries its own
     * evidence and has nothing to do with quoting: those are held to the
     * invariant whatever is around them, which is the interesting half. */
    bool quotable;
} PLANTS[] = {
    { " password=SEKRIT0value ", "SEKRIT0value", false },
    { " \"token\":\"SEKRIT1value\" ", "SEKRIT1value", false },
    { " authorization: Bearer SEKRIT2valuevaluevalue ", "SEKRIT2valuevaluevalue", true },
    { " Bearer SEKRIT3valuevaluevaluevalue ", "SEKRIT3valuevaluevaluevalue", true },
    { " AKIASEKRIT4VALUEVALU ", "SEKRIT4VALUEVALU", true },
    { " eyJhbGSEKRIT5.eyJzdWSEKRIT5.c2lnSEKRIT5 ", "SEKRIT5", true },
    { " -----BEGIN RSA PRIVATE KEY-----\nSEKRIT6value\n-----END RSA PRIVATE KEY----- ",
      "SEKRIT6value", true },
    { " api_key = SEKRIT7value ", "SEKRIT7value", false },
};
static constexpr unsigned NPLANTS = (unsigned)(sizeof PLANTS / sizeof PLANTS[0]);

/* Runs the rule over `s` and says whether `needle` is anywhere in what came
 * out. The output is not NUL-terminated and may or may not be a copy. */
static bool needle_survives(const redact_rule *r, buf *scratch_out, const char *s, size_t n,
                            const char *needle)
{
    const char *msg     = s;
    size_t      msg_len = n;
    (void)redact_apply(r, fuzz_scratch(), scratch_out, &msg, &msg_len, nullptr, 0);
    size_t nl = strlen(needle);
    return msg_len >= nl && memmem(msg, msg_len, needle, nl) != nullptr;
}

/* Returns the spans the agent masks in s. There are none when
 * redact_may_mask() returns false, else they are those of the full scan. */
static uint32_t scan_masked(const redact_rule *r, const char *s, size_t len, redact_span *spans,
                            uint32_t cap)
{
    redact_plan plan;
    redact_plan_init(&plan, r);
    return redact_may_mask(&plan, s, len) ? redact_scan_all(r, s, len, spans, cap) : 0;
}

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
    uint32_t    n = scan_masked(&r, subj, len, spans, REDACT_MAX_SPANS);

    /* The proof in front of the scan is a shortcut, not a second opinion:
     * the full walk is what decides, and the scan the agent makes must come
     * to exactly its spans -- which it can only fail to do by being cleared
     * where the walk finds something. */
    redact_span all[REDACT_MAX_SPANS];
    uint32_t    n_all = redact_scan_all(&r, subj, len, all, REDACT_MAX_SPANS);
    FUZZ_ASSERT(n == n_all && memcmp(spans, all, n * sizeof(*spans)) == 0,
                "the scan with the proof and the scan without it disagree");
    redact_plan plan;
    redact_plan_init(&plan, &r);
    FUZZ_ASSERT(n_all == 0 || redact_may_mask(&plan, subj, len),
                "the proof cleared a text the scan masks");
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

    /* ---- the secret that is there does not come out ---- */
    if (len >= 1) {
        static buf plant_out, wrapped;

        /* The last byte chooses which secret to plant and where; the bytes
         * before it are what goes around it. */
        uint8_t     psel = (uint8_t)subj[len - 1];
        size_t      body = len - 1;
        unsigned    pick = psel % NPLANTS;
        const char *p    = PLANTS[pick].plant;
        const char *nd   = PLANTS[pick].needle;
        size_t      plen = strlen(p), ndlen = strlen(nd);
        size_t      at   = ((size_t)psel * body) / 256;

        /* The fuzzer learns the needle from the comparison below and will
         * write it into its own bytes, where nothing has undertaken to mask
         * it. Only an input that does not already carry it can say anything
         * about detection. */
        bool fair = body < ndlen || memmem(subj, body, nd, ndlen) == nullptr;
        if (fair && !PLANTS[pick].quotable) {
            /* A key list is read by a left-to-right parse, so two things in
             * the bytes around the plant can move where a pair begins and
             * end it somewhere else entirely -- legitimately, not as a miss.
             * An odd quote pairs with the plant's own. And a key left
             * dangling on a colon or an equals takes the plant's key as its
             * value, after which the plant's own colon has no key in front of
             * it. Neither says anything about detection, so neither is asked
             * about here; a shape carries its own evidence and is asked about
             * whatever is around it. */
            fair = memchr(subj, '"', body) == nullptr && memchr(subj, '\'', body) == nullptr;
            size_t back = at;
            while (back && (subj[back - 1] == ' ' || subj[back - 1] == '\t'))
                back--;
            if (back && (subj[back - 1] == ':' || subj[back - 1] == '='))
                fair = false;
        }

        if (fair && !needle_survives(&r, &plant_out, p, plen, nd)) {
            /* This rule does mask the plant when it stands alone. Then it has
             * to mask it here too: the bytes around a secret are the line it
             * arrived on, and they are not a reason to let it out. */
            buf_reset(&wrapped);
            if (buf_append(&wrapped, subj, at) == 0 && buf_append(&wrapped, p, plen) == 0 &&
                buf_append(&wrapped, subj + at, body - at) == 0) {
                static buf wrapped_out;
                FUZZ_ASSERT(!needle_survives(&r, &wrapped_out, wrapped.p, wrapped.len, nd),
                            "a planted secret came out with other bytes around it");
            }
        }
    }
    return 0;
}
