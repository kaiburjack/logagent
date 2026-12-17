#include <string.h>

#include "fuzz.h"
#include "otlpwire.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    otlp_result out;

    memset(&out, 0xa5, sizeof(out));

    bool ok = otlp_response_read(data, size, &out);

    FUZZ_ASSERT(memchr(out.message, '\0', sizeof(out.message)) != nullptr,
                "the message is not terminated");

    for (size_t i = 0; i < sizeof(out.message) && out.message[i]; i++) {
        unsigned char c = (unsigned char)out.message[i];
        FUZZ_ASSERT(c >= 0x20 && c != 0x7f, "a control byte reached the message");
    }

    if (!ok) {
        FUZZ_ASSERT(out.rejected == 0, "a rejected count survived a parse failure");
        FUZZ_ASSERT(out.message[0] == '\0', "a message survived a parse failure");
    }

    if (size == 0) {
        FUZZ_ASSERT(ok, "an empty body did not read");
        FUZZ_ASSERT(out.rejected == 0, "an empty body rejected something");
    }
    return 0;
}
