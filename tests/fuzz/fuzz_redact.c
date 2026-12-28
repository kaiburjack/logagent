#include <string.h>

#include "fuzz.h"

#include "record.h"
#include "redact.h"

static const char *const KEYS[8] = {
    "password", "token", "api_key", "secret", "auth", "access_key", "credential", "session",
};

static const struct {
    const char *plant;
    const char *needle;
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
    { " \\u0022password\\u0022:\\u0022SEKRIT8value\\u0022 ", "SEKRIT8value", false },
    { " token\\u003dSEKRIT9value ", "SEKRIT9value", false },
    { " \x1b[36msecret\x1b[0m=SEKRIT10value ", "SEKRIT10value", false },
    { " x-auth: AWS4-HMAC-SHA256 Credential=a, SignedHeaders=b;c, Signature=SEKRIT11value ",
      "SEKRIT11value", false },
    { " Bearer\\tSEKRIT12valuevaluevaluevalue ", "SEKRIT12valuevaluevaluevalue", true },
    { " postgres://app:SEKRIT13value@db/shop ", "SEKRIT13value", true },
    { " <a:password b='c'>SEKRIT14value</a:password> ", "SEKRIT14value", true },
    { " --password SEKRIT15value ", "SEKRIT15value", true },
    { " ['--password', 'SEKRIT16value'] ", "SEKRIT16value", true },
};
static constexpr unsigned NPLANTS = (unsigned)(sizeof PLANTS / sizeof PLANTS[0]);

static bool needle_survives(const redact_rule *r, buf *scratch_out, const char *s, size_t n,
                            const char *needle)
{
    const char *msg     = s;
    size_t      msg_len = n;
    (void)redact_apply(r, fuzz_scratch(), scratch_out, &msg, &msg_len, nullptr, 0);
    size_t nl = strlen(needle);
    return msg_len >= nl && memmem(msg, msg_len, needle, nl) != nullptr;
}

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

    if (len >= 2 && len <= UINT32_MAX) {
        arena    *scratch = fuzz_scratch();
        uint32_t  split   = 1 + (uint32_t)(sel % (len - 1));
        log_field field   = { subj, split, subj + split, (uint32_t)len - split };
        log_field alone   = field;
        msg               = subj;
        msg_len           = len;
        uint32_t both = redact_apply_plan(&plan, scratch, &out, &msg, &msg_len, &field, 1);
        msg           = nullptr;
        msg_len       = 0;
        uint32_t one  = redact_apply_plan(&plan, scratch, &out, &msg, &msg_len, &alone, 1);
        FUZZ_ASSERT(both == masked + one && field.val_len == alone.val_len &&
                        memcmp(field.val, alone.val, field.val_len) == 0,
                    "field masking changed when the message contained the field");
    }

    if (r.key_count) {
        log_field f = {
            .key     = KEYS[0],
            .key_len = (uint32_t)strlen(KEYS[0]),
            .val     = subj,
            .val_len = (uint32_t)(len < UINT32_MAX ? len : UINT32_MAX),
        };
        msg     = subj;
        msg_len = len;
        (void)redact_apply(&r, fuzz_scratch(), &out, &msg, &msg_len, &f, 1);
        FUZZ_ASSERT(f.val_len == 0 ||
                        (f.val_len == REDACT_MASK_LEN &&
                         memcmp(f.val, REDACT_MASK, REDACT_MASK_LEN) == 0),
                    "a secret field value survived");
        sink_bytes(f.val, f.val_len);
    }

    if (len >= 1) {
        static buf plant_out, wrapped;

        uint8_t     psel = (uint8_t)subj[len - 1];
        size_t      body = len - 1;
        unsigned    pick = psel % NPLANTS;
        const char *p    = PLANTS[pick].plant;
        const char *nd   = PLANTS[pick].needle;
        size_t      plen = strlen(p), ndlen = strlen(nd);
        size_t      at   = ((size_t)psel * body) / 256;

        bool fair = body < ndlen || memmem(subj, body, nd, ndlen) == nullptr;
        if (fair && !PLANTS[pick].quotable) {
            fair = memchr(subj, '"', body) == nullptr && memchr(subj, '\'', body) == nullptr;
            size_t back = at;
            while (back && (subj[back - 1] == ' ' || subj[back - 1] == '\t'))
                back--;
            if (back && (subj[back - 1] == ':' || subj[back - 1] == '='))
                fair = false;
        }

        if (fair && !needle_survives(&r, &plant_out, p, plen, nd)) {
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
