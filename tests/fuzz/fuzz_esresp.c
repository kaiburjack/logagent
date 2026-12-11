/* An Elasticsearch _bulk response, over arbitrary bytes.
 *
 * The sink settles records one at a time from this: item i of the response
 * decides whether document i is released, held for another attempt, or
 * dropped. So a reader that miscounts does not merely misreport -- it releases
 * a record the server never indexed, or releases one twice, and the second of
 * those is a double free of the whole record.
 *
 * The input is the response body. It arrives from a server the agent
 * authenticated to, which is worth exactly nothing: it is still a JSON
 * document off a socket, and the number of items in it is a number we did not
 * write being used to index an array we did.
 *
 * The invariants below are the ones the sink's release depends on, checked
 * here because no realistic response would ever violate them and that is
 * precisely the sort of assumption a mutator is for.
 */
#include "eswire.h"
#include "fuzz.h"

/* Bigger than any `expected` used below, so an overrun writes into the guard
 * bytes rather than off the end of the object -- ASan catches the second, and
 * this catches the first even without it. */
#define SLOTS 16
#define GUARD 0xa5

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* The batch size is part of the input, because the interesting bug is a
     * response whose item count and the batch's document count disagree --
     * and that only happens when the mutator gets to choose both. */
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

    /* Nothing is written past the batch, whatever the response claimed to
     * hold. This is the one that turns into a heap overflow in the sink. */
    for (uint32_t i = expected; i < SLOTS; i++)
        FUZZ_ASSERT(verdict[i] == GUARD, "a verdict was written past the batch");

    if (ok) {
        /* Every document got exactly one verdict, and they add up. A document
         * counted twice is a record released twice. */
        FUZZ_ASSERT(out.accepted + out.retried + out.dropped + out.faulted + out.forbidden ==
                        expected,
                    "the verdicts do not account for the batch");
        for (uint32_t i = 0; i < expected; i++)
            FUZZ_ASSERT(verdict[i] <= ES_ITEM_FORBIDDEN, "a verdict outside the vocabulary");

        /* And once the open ones are judged, every document is one of the
         * three a batch is settled by -- whatever the sink remembered, and
         * whenever it asks. */
        es_refusals st = { .forbidden_since_ms = size & 1 ? 1 : 0,
                           .forbidden_mixed    = (size & 2) != 0 };
        /* How often each document was refused with a fault before, from
         * the input too: some on their first try, some on their last. */
        uint8_t faults[SLOTS];
        for (uint32_t i = 0; i < expected; i++)
            faults[i] = (uint8_t)((size + i) % (ES_FAULT_TRIES + 2));
        (void)es_refusals_judge(&st, (uint64_t)size * 100000u, verdict, faults, expected, &out);
        FUZZ_ASSERT(out.accepted + out.retried + out.dropped == expected,
                    "the judged verdicts do not account for the batch");
        for (uint32_t i = 0; i < expected; i++)
            FUZZ_ASSERT(verdict[i] <= ES_ITEM_DROP, "a verdict was left open");
        /* first_type is a C string in a fixed buffer whatever the server
         * called its error, including when it called it nothing. */
        FUZZ_ASSERT(memchr(out.first_type, 0, sizeof(out.first_type)) != nullptr,
                    "the error type was not terminated");
    } else {
        /* A refusal settles nothing at all: a caller that ignored the return
         * value still must not be able to release a record on the strength of
         * it. */
        FUZZ_ASSERT(out.accepted == 0 && out.retried == 0 && out.dropped == 0,
                    "a refused response still counted documents");
    }
    return 0;
}
