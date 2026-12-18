#include "fuzz.h"
#include "text.h"

static void check_logfmt_scan(const char *line, size_t len, json_parse_config *cfg)
{
    logfmt_scan scan;
    if (!text_scan_logfmt(line, len, &scan) || !scan.count)
        return;
    arena *scratch = fuzz_scratch();
    parsed_line a = { 0 }, b = { 0 };
    bool cached = text_parse_logfmt_scan(scratch, cfg, line, len, &a, &scan);
    parse_config_index(cfg);
    bool fresh = text_parse_logfmt_scan(scratch, cfg, line, len, &b, nullptr);
    FUZZ_ASSERT(cached && fresh && a.field_count == b.field_count &&
                    a.key_bloom == b.key_bloom && a.layout == b.layout &&
                    a.severity == b.severity && a.has_ts == b.has_ts && a.ts_ns == b.ts_ns &&
                    a.keys_plain == b.keys_plain && a.lift_incomplete == b.lift_incomplete &&
                    a.msg_len == b.msg_len && !memcmp(a.msg, b.msg, a.msg_len),
                "reusing a logfmt scan changed the event");
    for (unsigned j = 0; j < a.field_count; j++) {
        const log_field *x = &a.fields[j], *y = &b.fields[j];
        FUZZ_ASSERT(x->key == y->key && x->key_len == y->key_len && x->val_len == y->val_len &&
                        !memcmp(x->val, y->val, x->val_len),
                    "reusing a logfmt scan changed a field");
    }
}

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
    check_logfmt_scan(line, len, &cfg);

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
