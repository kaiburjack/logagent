/* An OTLP ExportLogsServiceResponse, over arbitrary bytes.
 *
 * The sink does not settle records one at a time from this -- the response
 * carries a count and never a list -- so the failure this guards against is
 * not a double release. It is the count itself: `rejected_log_records` is a
 * number a server chose, and the sink turns it into how many records to
 * report as dropped rather than sent. A reader that comes back with a value
 * out of a body that stopped parsing half way makes the agent's own metrics
 * lie about delivery, which is the one thing they exist not to do.
 *
 * The message is the other half. It goes straight into a log line, so what is
 * checked here is that it is always terminated, never longer than the buffer,
 * and never carrying the control bytes that would let a server write extra
 * lines into the agent's log.
 */
#include <string.h>

#include "fuzz.h"
#include "otlpwire.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    otlp_result out;

    /* Poisoned first, so a reader that returns true without writing is caught
     * rather than reading as a plausible zero. */
    memset(&out, 0xa5, sizeof(out));

    bool ok = otlp_response_read(data, size, &out);

    /* Terminated, always and on both paths: the caller passes it to a "%s". */
    FUZZ_ASSERT(memchr(out.message, '\0', sizeof(out.message)) != nullptr,
                "the message is not terminated");

    /* Nothing a server sends may end a log line or move a cursor. */
    for (size_t i = 0; i < sizeof(out.message) && out.message[i]; i++) {
        unsigned char c = (unsigned char)out.message[i];
        FUZZ_ASSERT(c >= 0x20 && c != 0x7f, "a control byte reached the message");
    }

    if (!ok) {
        /* A failure settles nothing on its say-so, so it must not leave a
         * count behind for a caller that forgot to check. */
        FUZZ_ASSERT(out.rejected == 0, "a rejected count survived a parse failure");
        FUZZ_ASSERT(out.message[0] == '\0', "a message survived a parse failure");
    }

    /* An empty body is the ordinary answer -- a 204, or a receiver with
     * nothing to report -- and must always read as "everything was taken". */
    if (size == 0) {
        FUZZ_ASSERT(ok, "an empty body did not read");
        FUZZ_ASSERT(out.rejected == 0, "an empty body rejected something");
    }
    return 0;
}
