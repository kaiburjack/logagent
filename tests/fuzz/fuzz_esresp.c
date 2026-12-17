#include "eswire.h"
#include "fuzz.h"

#define SLOTS 16
#define GUARD 0xa5

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint32_t expected = size ? data[0] % (SLOTS / 2 + 1) : 0;
    const char *body  = size ? (const char *)data + 1 : (const char *)data;
    size_t      len   = size ? size - 1 : 0;

    uint8_t        verdict[SLOTS];
    es_bulk_result out;
    memset(verdict, GUARD, sizeof(verdict));

    bool ok = es_bulk_read(body, len, expected, verdict, &out);
    sink_bool(ok);
    sink_u64(out.accepted);
    sink_u64(out.retried);
    sink_u64(out.dropped);
    sink_u64((uint64_t)out.first_status);
    sink_bytes(out.first_type, sizeof(out.first_type));

    for (uint32_t i = expected; i < SLOTS; i++)
        FUZZ_ASSERT(verdict[i] == GUARD, "a verdict was written past the batch");

    if (ok) {
        FUZZ_ASSERT(out.accepted + out.retried + out.dropped + out.faulted + out.forbidden ==
                        expected,
                    "the verdicts do not account for the batch");
        for (uint32_t i = 0; i < expected; i++)
            FUZZ_ASSERT(verdict[i] <= ES_ITEM_FORBIDDEN, "a verdict outside the vocabulary");

        es_refusals st = { .forbidden_since_ms = size & 1 ? 1 : 0,
                           .forbidden_mixed    = (size & 2) != 0 };
        uint8_t faults[SLOTS];
        for (uint32_t i = 0; i < expected; i++)
            faults[i] = (uint8_t)((size + i) % (ES_FAULT_TRIES + 2));
        (void)es_refusals_judge(&st, (uint64_t)size * 100000u, verdict, faults, expected, &out);
        FUZZ_ASSERT(out.accepted + out.retried + out.dropped == expected,
                    "the judged verdicts do not account for the batch");
        for (uint32_t i = 0; i < expected; i++)
            FUZZ_ASSERT(verdict[i] <= ES_ITEM_DROP, "a verdict was left open");
        FUZZ_ASSERT(memchr(out.first_type, 0, sizeof(out.first_type)) != nullptr,
                    "the error type was not terminated");
    } else {
        FUZZ_ASSERT(out.accepted == 0 && out.retried == 0 && out.dropped == 0,
                    "a refused response still counted documents");
    }
    return 0;
}
