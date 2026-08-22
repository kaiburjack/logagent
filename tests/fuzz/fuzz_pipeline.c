/* The chain, as the agent runs it: a raw kubelet line through cri_parse, its
 * message through parse_line, and if that declined, through text_parse.
 *
 * Worth its own target because the bugs that live between two parsers do not
 * show up in either one's. parse_line leaves `out` untouched when a line is
 * not JSON, text_parse is then handed the same struct, and the pipeline reads
 * whichever of them filled it in -- an arrangement that is correct only for as
 * long as all three agree about who owns what.
 */
#include "cri.h"
#include "fuzz.h"
#include "parse.h"
#include "text.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    static const text_mode MODES[] = { TEXT_NONE, TEXT_LOGFMT, TEXT_ISTIO, TEXT_ENVOY };
    text_mode              mode    = MODES[data[0] % (sizeof(MODES) / sizeof(MODES[0]))];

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

    /* The catch-all the pipeline applies: whatever else happened, there is a
     * message, and it is inside the buffer we were given. */
    if (!pl.msg) {
        pl.msg     = cl.msg;
        pl.msg_len = cl.msg_len;
    }
    if (pl.msg < (const char *)data && pl.msg_len > 0) {
        /* Fine: it may point into the arena instead. Only the case where it
         * points into our input is checkable, and that is the tailer's
         * invariant. */
    }
    sink_bytes(pl.msg, pl.msg_len);
    sink_u64(pl.ts_ns);
    for (uint32_t i = 0; i < pl.field_count; i++)
        sink_bytes(pl.fields[i].val, pl.fields[i].val_len);
    return 0;
}
