#include "fuzz.h"
#include "multiline.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    static const multiline_mode MODES[] = {
        ML_NONE, ML_INDENTED, ML_JAVA,     ML_PYTHON,   ML_GO,
        ML_TIMESTAMP, ML_PATTERN, ML_NODE, ML_POSTGRES,
    };
    multiline_rule r;
    memset(&r, 0, sizeof(r));
    r.mode = MODES[data[0] % (_Countof(MODES))];

    const uint8_t *first, *line;
    size_t         first_len, line_len;
    fuzz_split(data + 1, size - 1, &first, &first_len, &line, &line_len);

    char start[256], cont[256];
    if (r.mode == ML_PATTERN) {
        size_t n = first_len < sizeof(start) - 1 ? first_len : sizeof(start) - 1;
        memcpy(start, first, n);
        start[n] = 0;
        n        = line_len < sizeof(cont) - 1 ? line_len : sizeof(cont) - 1;
        memcpy(cont, line, n);
        cont[n] = 0;
        r.start = start;
        r.cont  = cont;
    }

    multiline_action a = multiline_classify(&r, (const char *)first, first_len,
                                            (const char *)line, line_len);
    sink_bytes(&a, sizeof(a));
    return 0;
}
