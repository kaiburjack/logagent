/* Writes src/deflate.c's gzip members of each input file, for the real gzip
 * to decode (interop.sh): <out dir>/<name>.gz from the stream fed in one
 * piece, and <name>.s.gz from the stream fed in pieces of 1 to 40000 bytes.
 *   members <out dir> <file>...                                             */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "deflate.h"
#include "util.h"

int main(int argc, char **argv)
{
    gzip_ctx *ctx = gzip_new();
    if (!ctx)
        return 1;
    uint32_t seed = 1;
    for (int a = 2; a < argc; a++) {
        FILE *f = fopen(argv[a], "rb");
        if (!f)
            return 1;
        fseek(f, 0, SEEK_END);
        long n = ftell(f);
        fseek(f, 0, SEEK_SET);
        char *in = malloc((size_t)n + 1);
        if (!in || fread(in, 1, (size_t)n, f) != (size_t)n)
            return 1;
        fclose(f);
        buf z = BUF_INIT, s = BUF_INIT;
        if (gzip_stream_begin(ctx, &z, (size_t)n) != 0 ||
            gzip_stream_feed(ctx, &z, in, (size_t)n) != 0 || gzip_stream_end(ctx, &z) != 0 ||
            gzip_stream_begin(ctx, &s, (size_t)n) != 0)
            return 1;
        for (size_t at = 0; at < (size_t)n;) {
            seed        = seed * 1103515245u + 12345u;
            size_t take = 1 + (seed >> 8) % 40000;
            if (take > (size_t)n - at)
                take = (size_t)n - at;
            if (gzip_stream_feed(ctx, &s, in + at, take) != 0)
                return 1;
            at += take;
        }
        if (gzip_stream_end(ctx, &s) != 0)
            return 1;
        const char *name     = strrchr(argv[a], '/') ? strrchr(argv[a], '/') + 1 : argv[a];
        const buf  *which[2] = { &z, &s };
        for (int k = 0; k < 2; k++) {
            char path[1024];
            snprintf(path, sizeof(path), "%s/%s%s.gz", argv[1], name, k ? ".s" : "");
            FILE *o = fopen(path, "wb");
            if (!o || fwrite(which[k]->p, 1, which[k]->len, o) != which[k]->len)
                return 1;
            fclose(o);
        }
        printf("%-24s %9ld in  %8zu whole  %8zu stream\n", name, n, z.len, s.len);
        buf_free(&z);
        buf_free(&s);
        free(in);
    }
    gzip_free(ctx);
    return 0;
}
