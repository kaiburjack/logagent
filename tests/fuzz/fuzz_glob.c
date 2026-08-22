/* glob_match, which is iterative so that a hostile pattern cannot blow the
 * stack -- a claim worth checking, because the usual implementation of '*' is
 * recursive and the usual result is a crash on "a*a*a*a*a*b".
 *
 * The pattern comes from configuration and the subject from a log line, so the
 * pairing here is the real one: a trusted pattern against untrusted bytes. The
 * fuzzer gets to pick both, which also covers the case of a pattern somebody
 * pasted in without reading.
 */
#include "fuzz.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const uint8_t *pat, *subj;
    size_t         pat_len, subj_len;
    fuzz_split(data, size, &pat, &pat_len, &subj, &subj_len);

    char pattern[512];
    if (pat_len >= sizeof(pattern))
        pat_len = sizeof(pattern) - 1;
    memcpy(pattern, pat, pat_len);
    pattern[pat_len] = 0;

    sink_bool(glob_match_n(pattern, (const char *)subj, subj_len));

    /* The NUL-terminated form too: it takes a different path through the
     * length handling and is what the config matcher calls. */
    char subject[512];
    size_t n = subj_len < sizeof(subject) - 1 ? subj_len : sizeof(subject) - 1;
    memcpy(subject, subj, n);
    subject[n] = 0;
    sink_bool(glob_match(pattern, subject));
    return 0;
}
