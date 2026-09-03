/* JSON lifting: the layer that decides a line is an object, then goes looking
 * in it for a timestamp, a severity, a message and some fields.
 *
 * More than json.c is under test here. This is where a JSON string becomes a
 * bounded field value, where a number becomes a timestamp in whichever unit it
 * turns out to be, and where max_fields and max_field_bytes are enforced --
 * every one of which is a length calculation over attacker-supplied bytes.
 */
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
