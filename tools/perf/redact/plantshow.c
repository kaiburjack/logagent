/* Shows what fuzz_redact's planted-secret property saw for one input: the
 * rule the first byte selects, the plant the last byte picks and where it
 * goes, the line with the plant in it and what redaction made of that line,
 * both with control bytes escaped. It includes fuzz_redact.c for PLANTS and
 * KEYS. On a workstation, with util_pure.c as tools/perf/redact-native.sh
 * makes it:
 *
 *   clang -std=c2y -g -fsanitize=address,undefined -Isrc -Itests -Itests/fuzz \
 *       src/redact.c src/mono.c OUT/util_pure.c tests/fuzz/fuzz_sink.c \
 *       tools/perf/redact/plantshow.c -o OUT/plantshow
 *   OUT/plantshow crash-<hash>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LLVMFuzzerTestOneInput fuzz_redact_one
#include "../../../tests/fuzz/fuzz_redact.c"
#undef LLVMFuzzerTestOneInput

static void show(const char *what, const char *s, size_t n)
{
    printf("%s (%zu): \"", what, n);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\n')
            printf("\\n");
        else if (c == '\\')
            printf("\\\\");
        else if (c == '"')
            printf("\\\"");
        else if (c < 0x20 || c >= 0x7f)
            printf("\\x%02x", c);
        else
            putchar(c);
    }
    printf("\"\n");
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f)
        return 2;
    static uint8_t data[1 << 20];
    size_t         size = fread(data, 1, sizeof data, f);
    fclose(f);
    if (size < 2)
        return 2;

    redact_rule r   = { 0 };
    uint8_t     sel = data[0];
    for (unsigned i = 0; i < (sel & 7u); i++)
        r.keys[r.key_count++] = KEYS[i];
    r.shapes = (sel >> 3) & 0x1Fu;
    printf("keys %u, shapes 0x%x\n", r.key_count, r.shapes);

    const char *subj = (const char *)data + 1;
    size_t      len  = size - 1;
    uint8_t     psel = (uint8_t)subj[len - 1];
    size_t      body = len - 1;
    unsigned    pick = psel % NPLANTS;
    size_t      at   = ((size_t)psel * body) / 256;
    const char *p    = PLANTS[pick].plant;
    printf("plant %u at %zu\n", pick, at);

    static char wrapped[1 << 21];
    memcpy(wrapped, subj, at);
    memcpy(wrapped + at, p, strlen(p));
    memcpy(wrapped + at + strlen(p), subj + at, body - at);
    size_t      wlen = body + strlen(p);
    show("in ", wrapped, wlen);
    static buf  out;
    const char *msg = wrapped;
    size_t      n   = wlen;
    uint32_t    m   = redact_apply(&r, fuzz_scratch(), &out, &msg, &n, nullptr, 0);
    printf("masked %u\n", m);
    show("out", msg, n);
    return 0;
}
