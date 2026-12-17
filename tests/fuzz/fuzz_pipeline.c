#include "cri.h"
#include "fuzz.h"
#include "parse.h"
#include "text.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    static const text_mode MODES[] = { TEXT_NONE, TEXT_LOGFMT, TEXT_ISTIO, TEXT_ENVOY };
    text_mode              mode    = MODES[data[0] % (_Countof(MODES))];

    cri_line cl;
    if (!cri_parse((const char *)data + 1, size - 1, &cl))
        return 0;

    static buf        rendered;
    json_parse_config cfg;
    parse_config_defaults(&cfg);

    arena      *scratch = fuzz_scratch();
    parsed_line pl;
    parse_line(scratch, &rendered, &cfg, cl.msg, cl.msg_len, &pl);
    if (!pl.matched && mode != TEXT_NONE)
        text_parse(mode, scratch, &cfg, cl.msg, cl.msg_len, &pl);

    if (!pl.msg) {
        pl.msg     = cl.msg;
        pl.msg_len = cl.msg_len;
    }
    if (pl.msg >= (const char *)data && pl.msg < (const char *)data + size)
        FUZZ_ASSERT(pl.msg + pl.msg_len <= (const char *)data + size,
                    "the message runs past the input it points into");
    sink_bytes(pl.msg, pl.msg_len);
    sink_u64(pl.ts_ns);
    for (uint32_t i = 0; i < pl.field_count; i++)
        sink_bytes(pl.fields[i].val, pl.fields[i].val_len);
    return 0;
}
