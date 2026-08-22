/* The small parsers, which are small enough that nobody looks at them twice:
 * an RFC 3339 timestamp, a size, a duration, a URL.
 *
 * Every one of them reads a length off the front of a string and indexes with
 * it. rfc3339_parse is the one that matters -- it runs on the timestamp of
 * every log line the kubelet writes -- and the other three run on
 * configuration, which is only trusted until somebody templates it.
 *
 * The first byte picks which, so one corpus feeds all four.
 */
#include "fuzz.h"
#include "http.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    const char *s   = (const char *)data + 1;
    size_t      len = size - 1;

    char zt[1024];
    size_t n = len < sizeof(zt) - 1 ? len : sizeof(zt) - 1;
    memcpy(zt, s, n);
    zt[n] = 0;

    uint64_t out = 0;
    switch (data[0] % 4) {
    case 0:
        if (rfc3339_parse(s, len, &out))
            sink_u64(out);
        break;
    case 1:
        if (parse_size(zt, &out))
            sink_u64(out);
        break;
    case 2:
        if (parse_duration(zt, &out))
            sink_u64(out);
        break;
    default: {
        bool     tls  = false;
        uint16_t port = 0;
        char     host[256], path[512];
        if (http_parse_url(zt, &tls, host, sizeof(host), &port, path, sizeof(path))) {
            sink_bool(tls);
            sink_u64(port);
            sink_bytes(host, strlen(host));
            sink_bytes(path, strlen(path));
        }
        break;
    }
    }
    return 0;
}
