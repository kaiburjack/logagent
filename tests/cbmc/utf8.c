// cbmc: --unwind 14
/* The two places that decide where a UTF-8 sequence starts and ends.
 *
 * utf8_seq_len, for every `avail` bytes up to six: it reads no byte past
 * `avail`, and the length it answers is one it has seen in full -- never
 * more than `avail`, never more than four.
 *
 * utf8_cut, for every text of up to twelve bytes and every cap: it reads
 * nothing outside the text, and what it keeps is no longer than the cap,
 * no longer than the text, and at most three bytes short of the cap. */
#include <stdlib.h>

#include "util.c"

size_t nondet_size(void);

int main(void)
{
    size_t avail = nondet_size();
    __CPROVER_assume(avail <= 6);
    unsigned char *p = malloc(avail);
    if (!p)
        return 0;
    size_t n = utf8_seq_len(p, avail);
    __CPROVER_assert(n <= avail && n <= 4, "a length it has seen in full");
    __CPROVER_assert(avail == 0 || n != 1 || p[0] < 0x80, "one byte is an ASCII byte");
    free(p);

    size_t len = nondet_size(), cap = nondet_size();
    __CPROVER_assume(len <= 12);
    char *s = malloc(len);
    if (!s)
        return 0;
    size_t keep = utf8_cut(s, len, cap);
    __CPROVER_assert(keep <= len && keep <= cap, "no longer than the text or the cap");
    __CPROVER_assert(len <= cap ? keep == len : keep + 3 >= cap, "three bytes short of the cap at most");
    free(s);
    return 0;
}
