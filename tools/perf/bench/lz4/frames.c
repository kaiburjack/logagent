/* Writes src/lz4.c's frame of each input file to <out dir>/<name>.lz4, for the
 * real lz4 to decode (interop.sh).   frames <out dir> <file>...            */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lz4.h"
#include "util.h"

int main(int argc, char **argv)
{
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
        buf z = BUF_INIT;
        if (lz4_compress(&z, in, (size_t)n) != 0)
            return 1;
        const char *name = strrchr(argv[a], '/') ? strrchr(argv[a], '/') + 1 : argv[a];
        char        path[1024];
        snprintf(path, sizeof(path), "%s/%s.lz4", argv[1], name);
        FILE *o = fopen(path, "wb");
        if (!o || fwrite(z.p, 1, z.len, o) != z.len)
            return 1;
        fclose(o);
        buf_free(&z);
        free(in);
    }
    return 0;
}
