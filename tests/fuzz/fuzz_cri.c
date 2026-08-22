/* The CRI log format, which every line the kubelet writes arrives in:
 *
 *   2026-08-22T09:00:00.000000000Z stdout F the message
 *
 * First in the chain and therefore first here. A container that writes a
 * partial line, a NUL, or nothing at all still produces bytes that this
 * function has to take a position on.
 */
#include "cri.h"
#include "fuzz.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    cri_line out;
    if (cri_parse((const char *)data, size, &out)) {
        sink_u64(out.ts_ns);
        sink_bool(out.partial);
        sink_bytes(&out.stream, sizeof(out.stream));
        /* The message must point inside what we passed in, and must not run
         * past its end: it is a view, and the tailer will read exactly this
         * many bytes from it. */
        if (out.msg) {
            const char *base = (const char *)data;
            FUZZ_ASSERT(out.msg >= base && out.msg + out.msg_len <= base + size,
                        "cri_parse returned a message view outside its input");
            sink_bytes(out.msg, out.msg_len);
        }
    }
    return 0;
}
