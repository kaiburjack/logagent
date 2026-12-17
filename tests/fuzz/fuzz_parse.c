#include "fuzz.h"
#include "parse.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static buf        rendered;
    json_parse_config cfg;
    parse_config_defaults(&cfg);

    parsed_line pl;
    parse_line(fuzz_scratch(), &rendered, &cfg, (const char *)data, size, &pl);

    sink_bool(pl.matched);
    sink_u64(pl.ts_ns);
    sink_bytes(&pl.severity, sizeof(pl.severity));
    if (pl.msg)
        sink_bytes(pl.msg, pl.msg_len);

    FUZZ_ASSERT(pl.field_count <= PARSE_MAX_FIELDS,
                "more fields than the array they live in");
    FUZZ_ASSERT(pl.field_count <= cfg.max_fields, "more fields than max_fields allows");
    for (uint32_t i = 0; i < pl.field_count; i++) {
        sink_bytes(pl.fields[i].key, pl.fields[i].key_len);
        sink_bytes(pl.fields[i].val, pl.fields[i].val_len);
        FUZZ_ASSERT(pl.fields[i].val_len <= cfg.max_field_bytes + 8,
                    "a lifted field is longer than max_field_bytes allows");
    }
    return 0;
}
