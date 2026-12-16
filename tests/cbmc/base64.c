// cbmc: --unwind 14
/* base64_decode, for every text of up to twelve bytes into every buffer of
 * up to nine: it reads nothing outside the text and writes nothing outside
 * the buffer, and it answers with a count the buffer holds or with -1.
 *
 * base64_encode, for every six bytes or fewer into every buffer of up to
 * twelve: it writes nothing outside the buffer, ends what it wrote with a
 * terminator inside it, and decoding what it wrote gives the bytes back. */
#include <stdlib.h>

#include "util.c"

size_t nondet_size(void);

int main(void)
{
    size_t text_len = nondet_size(), cap = nondet_size();
    __CPROVER_assume(text_len <= 12 && cap <= 9);
    char          *text = malloc(text_len);
    unsigned char *out  = malloc(cap);
    if (!text || !out)
        return 0;
    ssize_t n = base64_decode(out, cap, text, text_len);
    __CPROVER_assert(n == -1 || (n >= 0 && (size_t)n <= cap), "a count the buffer holds, or -1");
    free(text);
    free(out);

    size_t len = nondet_size(), room = nondet_size();
    __CPROVER_assume(len <= 6 && room <= 12);
    unsigned char *bytes = malloc(len);
    char          *enc   = malloc(room);
    if (!bytes || !enc)
        return 0;
    ssize_t e = base64_encode(enc, room, bytes, len);
    if (e >= 0) {
        __CPROVER_assert((size_t)e < room && enc[e] == '\0', "ended by a terminator inside the buffer");
        unsigned char back[6];
        ssize_t       d = base64_decode(back, sizeof(back), enc, (size_t)e);
        __CPROVER_assert(d == (ssize_t)len, "decoded, as many bytes as went in");
        for (size_t i = 0; i < len; i++)
            __CPROVER_assert(back[i] == bytes[i], "and the same bytes");
    } else {
        __CPROVER_assert(room < (len + 2) / 3 * 4 + 1, "refused only for want of room");
    }
    free(bytes);
    free(enc);
    return 0;
}
