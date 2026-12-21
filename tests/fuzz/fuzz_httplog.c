#include "fuzz.h"
#include "httplog.h"
#include "record.h"
#include "source.h"

#define POD_PATH  "/var/log/pods/prod_api-0_uid/app/0.log"
#define MAX_TOKENS 96

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    log_field fields[MAX_TOKENS / 2];
    uint32_t  n = 0;

    const uint8_t *p    = data;
    size_t         left = size;
    const char    *tok[MAX_TOKENS];
    uint32_t       lens[MAX_TOKENS];
    uint32_t       ntok = 0;

    while (ntok < MAX_TOKENS) {
        const uint8_t *nul = memchr(p, 0, left);
        size_t         one = nul ? (size_t)(nul - p) : left;
        tok[ntok]          = (const char *)p;
        lens[ntok]         = (uint32_t)one;
        ntok++;
        if (!nul)
            break;
        left -= one + 1;
        p = nul + 1;
    }

    for (uint32_t i = 0; i + 1 < ntok && n < MAX_TOKENS / 2; i += 2) {
        if (lens[i] == 0)
            continue;
        fields[n].key     = tok[i];
        fields[n].key_len = lens[i];
        fields[n].val     = tok[i + 1];
        fields[n].val_len = lens[i + 1];
        n++;
    }
    if (n == 0)
        return 0;

    source *s = source_new(POD_PATH, 1, 2, 8);
    if (!s)
        return 0;
    uint64_t seq = 0;
    if (!source_track(s, 1, &seq)) {
        source_release(s);
        return 0;
    }
    record_spec spec = {
        .src         = s,
        .seq         = seq,
        .end_offset  = 1,
        .ts_ns       = 1,
        .msg         = "line",
        .msg_len     = 4,
        .fields      = fields,
        .field_count = n,
    };
    record *r = record_new(&spec);
    source_release(s);
    if (!r)
        return 0;

    bool        lift_nulls          = (size & 1) != 0;
    uint64_t    limit               = (size & 2) ? INT64_MAX / 1000000u : UINT64_MAX;
    httplog_val slot[HTTPLOG_COUNT] = { 0 };
    field_mask  mask                = httplog_slots(r, slot, lift_nulls, limit);

    const char *blob     = record_blob(r);
    const char *blob_end = blob + record_blob_len(r);

    uint32_t taken = 0;
    for (int i = 0; i < HTTPLOG_COUNT; i++) {
        if (!slot[i].v) {
            FUZZ_ASSERT(slot[i].len == 0, "an unset slot with a length");
            continue;
        }
        taken++;
        FUZZ_ASSERT(slot[i].v >= blob && slot[i].v + slot[i].len <= blob_end,
                    "a slot pointing outside the record it came from");
        FUZZ_ASSERT(!lift_nulls || !log_field_is_null(slot[i].v, slot[i].len),
                    "a null promoted to a request field");
        if (i == HTTPLOG_LATENCY_MS)
            FUZZ_ASSERT(httplog_number(&slot[i]) <= limit, "latency exceeds the sink's range");
        sink_bytes(slot[i].v, slot[i].len);
        sink_u64(httplog_number(&slot[i]));
    }

    FUZZ_ASSERT(field_mask_any(mask) == (taken != 0), "the mask and the slots disagree");
    for (uint32_t i = 0; i < 64; i++) {
        if (field_mask_get(mask, i))
            FUZZ_ASSERT(i < n, "the mask names a field the record does not have");
    }

    httplog_val again[HTTPLOG_COUNT] = { 0 };
    field_mask  mask2 = httplog_slots(r, again, lift_nulls, limit);
    FUZZ_ASSERT(memcmp(&mask2, &mask, sizeof(mask)) == 0,
                "two different answers about one record");
    FUZZ_ASSERT(memcmp(again, slot, sizeof(slot)) == 0, "two different slot sets");

    for (size_t w = 0; w < _Countof(mask.w); w++)
        sink_u64(mask.w[w]);
    record_release(r);
    return 0;
}
