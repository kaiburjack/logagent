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

    bool hit = glob_match_n(pattern, (const char *)subj, subj_len);
    FUZZ_ASSERT(hit == glob_match_linear(pattern, (const char *)subj, subj_len),
                "the automaton and the backtracking disagree");
    sink_bool(hit);

    char subject[512];
    size_t n = subj_len < sizeof(subject) - 1 ? subj_len : sizeof(subject) - 1;
    memcpy(subject, subj, n);
    subject[n] = 0;
    sink_bool(glob_match(pattern, subject));
    return 0;
}
