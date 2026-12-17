/* Compresses captured request bodies natively: per body the bytes in and out,
 * and the best of several timed rounds in microseconds and GB/s, with the
 * checksum's own share. Built by run.sh against any src/ tree. Each body goes
 * to the gzip stream in one piece, or in one call on a tree that has the
 * one-shot compressors. BENCH_SNAPPY=1 times snappy instead, the Loki sink's
 * codec, and BENCH_LZ4=1 lz4, the OTLP sink's other one. BENCH_STREAM=1 feeds
 * the stream 16 KB at a time, as the OTLP sink does.
 *   bench <rounds> <body>...                                               */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "deflate.h"
#include "lz4.h"
#include "snappy.h"
#include "util.h"

static double now_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e6 + (double)t.tv_nsec / 1e3;
}

static char *slurp(const char *path, size_t *n)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return nullptr;
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *p = malloc((size_t)len + 1);
    if (p && fread(p, 1, (size_t)len, f) != (size_t)len) {
        free(p);
        p = nullptr;
    }
    fclose(f);
    *n = (size_t)len;
    return p;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <rounds> <body>...\n", argv[0]);
        return 2;
    }
    int       rounds = atoi(argv[1]);
    const char *sn     = getenv("BENCH_SNAPPY");
    bool        snappy = sn && *sn;
    const char *l4     = getenv("BENCH_LZ4");
    bool        lz4    = l4 && *l4;
    const char *st     = getenv("BENCH_STREAM");
    bool        stream = st && *st;
#ifdef BENCH_HAVE_STREAM
    lz4_ctx *lz = lz4_new();
#endif
#ifdef BENCH_HAVE_SNAPPY_STREAM
    snappy_stream sns;
    buf           sn_in = BUF_INIT;
#endif
#ifndef BENCH_HAVE_STREAM
    if (stream) {
        fprintf(stderr, "this tree has no stream to time\n");
        return 2;
    }
#endif
    gzip_ctx *gz     = gzip_new();
    buf       out    = BUF_INIT;
    double    tin = 0, tout = 0, tus = 0, tcrc = 0;
    for (int a = 2; a < argc; a++) {
        size_t n;
        char  *in = slurp(argv[a], &n);
        if (!in) {
            fprintf(stderr, "cannot read %s\n", argv[a]);
            return 1;
        }
        double best = 1e30, best_crc = 1e30;
        volatile uint32_t sink = 0;
        for (int r = 0; r < rounds; r++) {
            buf_reset(&out);
            double t0 = now_us();
#ifdef BENCH_HAVE_ONESHOT
            if (!stream) {
                if ((lz4      ? lz4_compress(&out, in, n)
                     : snappy ? snappy_compress(&out, in, n)
                              : gzip_compress(gz, &out, in, n)) != 0)
                    return 1;
                goto timed;
            }
#endif
            {
#ifdef BENCH_HAVE_STREAM
                size_t piece = stream ? 16384 : n ? n : 1;
#ifdef BENCH_HAVE_SNAPPY_STREAM
                if (snappy) {
                    if (snappy_stream_begin(&sns, &out, n) != 0)
                        return 1;
                    for (size_t at = 0; at < n; at += piece) {
                        size_t take = n - at < piece ? n - at : piece;
                        if (buf_append(&sn_in, in + at, take) != 0 ||
                            snappy_stream_take(&sns, &out, &sn_in) != 0)
                            return 1;
                    }
                    if (snappy_stream_end(&sns, &out, &sn_in) != 0)
                        return 1;
                    goto timed;
                }
#endif
                if ((lz4 ? lz4_stream_begin(lz, &out, n) : gzip_stream_begin(gz, &out, n)) != 0)
                    return 1;
                for (size_t at = 0; at < n; at += piece) {
                    size_t take = n - at < piece ? n - at : piece;
                    if ((lz4 ? lz4_stream_feed(lz, &out, in + at, take)
                             : gzip_stream_feed(gz, &out, in + at, take)) != 0)
                        return 1;
                }
                if ((lz4 ? lz4_stream_end(lz, &out) : gzip_stream_end(gz, &out)) != 0)
                    return 1;
#endif
            }
        timed:;
            double t1 = now_us();
            sink ^= gzip_crc32(in, n);
            double t2 = now_us();
            if (t1 - t0 < best)
                best = t1 - t0;
            if (t2 - t1 < best_crc)
                best_crc = t2 - t1;
        }
        (void)sink;
        const char *name = strrchr(argv[a], '/') ? strrchr(argv[a], '/') + 1 : argv[a];
        /* BENCH_OUT=<dir> keeps each body's last output, to compare two
         * builds byte for byte or to hand to gunzip. */
        const char *dir = getenv("BENCH_OUT");
        if (dir) {
            char path[1024];
            snprintf(path, sizeof(path), "%s/%s.gz", dir, name);
            FILE *f = fopen(path, "wb");
            if (!f || fwrite(out.p, 1, out.len, f) != out.len)
                return 1;
            fclose(f);
        }
        printf("%-18s %8zu -> %7zu  %5.2f%%  %8.1f us  %5.2f GB/s  crc %5.1f us\n", name, n,
               out.len, 100.0 * (double)out.len / (double)n, best, (double)n / best / 1e3,
               best_crc);
        tin += (double)n;
        tout += (double)out.len;
        tus += best;
        tcrc += best_crc;
        free(in);
    }
    printf("%-18s %8.0f -> %7.0f  %5.2f%%  %8.1f us  %5.2f GB/s  crc %5.1f us\n", "all", tin,
           tout, 100.0 * tout / tin, tus, tin / tus / 1e3, tcrc);
    buf_free(&out);
    gzip_free(gz);
    return 0;
}
