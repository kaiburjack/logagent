#include "fuzz.h"
#include "text.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    static const text_mode MODES[] = {
        TEXT_LOGFMT, TEXT_ISTIO,  TEXT_ENVOY,   TEXT_SPRING, TEXT_NGINX,
        TEXT_NEXTJS, TEXT_VARNISH, TEXT_KLOG,   TEXT_NATS,   TEXT_REDIS,
        TEXT_ZEROLOG, TEXT_HAPROXY, TEXT_NODE,   TEXT_GO,     TEXT_POSTGRES,
        TEXT_NONE,
    };
    bool detect = data[0] & 1;

    const char *line = (const char *)data + 1;
    size_t      len  = size - 1;

    json_parse_config cfg;
    parse_config_defaults(&cfg);

    parsed_line pl;
    memset(&pl, 0, sizeof(pl));
    pl.msg      = line;
    pl.msg_len  = len;
    pl.ts_ns    = 0x5EEDF00DULL;
    pl.severity = LOG_SEV_UNKNOWN;

    if (detect) {
        text_mode hint = MODES[(data[0] >> 1) % (_Countof(MODES))];
        text_detect(fuzz_scratch(), &cfg, line, len, &pl, hint);
    } else {
        text_mode mode = MODES[(data[0] >> 1) % (_Countof(MODES))];
        text_parse(mode, fuzz_scratch(), &cfg, line, len, &pl);
    }

    if (!pl.matched) {
        FUZZ_ASSERT(pl.field_count == 0, "a declined line left fields behind");
        FUZZ_ASSERT(pl.msg == line && pl.msg_len == len,
                    "a declined line moved the message");
        FUZZ_ASSERT(pl.ts_ns == 0x5EEDF00DULL && !pl.has_ts,
                    "a declined line left a timestamp behind");
        FUZZ_ASSERT(pl.severity == LOG_SEV_UNKNOWN,
                    "a declined line left a severity behind");
    }

    sink_bool(pl.matched);
    sink_u64(pl.ts_ns);
    sink_bytes(&pl.severity, sizeof(pl.severity));
    if (pl.msg)
        sink_bytes(pl.msg, pl.msg_len);
    FUZZ_ASSERT(pl.field_count <= PARSE_MAX_FIELDS,
                "more fields than the array they live in");
    for (uint32_t i = 0; i < pl.field_count; i++) {
        sink_bytes(pl.fields[i].key, pl.fields[i].key_len);
        sink_bytes(pl.fields[i].val, pl.fields[i].val_len);
    }
    return 0;
}
