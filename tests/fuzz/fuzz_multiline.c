/* Deciding whether a line continues the record above it.
 *
 * Two inputs, not one: the classifier is given the first line of the open
 * record and the line that just arrived, and every mode reads both. The Java
 * rules in particular ask whether the open record started with a timestamp,
 * which is why a stack trace that arrives without one behaves differently --
 * and why feeding the same bytes as both halves would test half of it.
 */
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

    /* ML_PATTERN takes its globs from the configuration. Feeding it the fuzzed
     * bytes as patterns is the interesting case: glob_match is iterative
     * precisely so that a pattern cannot blow the stack, and this is what says
     * so. They have to be NUL-terminated, hence the copy. */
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
