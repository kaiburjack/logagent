#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "deflate.h"
#include "util.h"

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static const char *const KEYS[] = {
    "k8s.namespace.name", "k8s.pod.name",   "k8s.container.name", "service.name",
    "log.iostream",       "log.file.path",  "http.request.method", "http.response.status_code",
    "url.path",           "user_agent.original", "client.address", "duration",
};

static void build_otlp_like(buf *b, unsigned records)
{
    for (unsigned i = 0; i < records; i++) {
        char rec[1024];
        int  n = snprintf(rec, sizeof(rec),
                          "%s%s%s%s%s%s%s%s%s%s%s%s"
                          "prodapi-%uapiapi stdout"
                          "/var/log/pods/demo_api-%u_11111111-2222-3333-4444-555555555555/api/0.log"
                          "GET%u/api/v1/items/%u"
                          "Mozilla/5.0 (compatible; bench/1.0)10.0.0.%u%u",
                          KEYS[0], KEYS[1], KEYS[2], KEYS[3], KEYS[4], KEYS[5], KEYS[6],
                          KEYS[7], KEYS[8], KEYS[9], KEYS[10], KEYS[11], i % 8, i % 8,
                          200 + (i % 5) * 100, i, i % 250, i % 400);
        if (n > 0 && buf_append(b, rec, (size_t)n) != 0)
            exit(1);
    }
}

static void build_plain(buf *b, unsigned records)
{
    for (unsigned i = 0; i < records; i++) {
        char rec[256];
        int  n = snprintf(rec, sizeof(rec),
                          "2026-08-31T10:00:00.000000000Z stdout F handled request %u for "
                          "user u-%u in %ums\n",
                          i, i * 7919u % 100000u, i % 250);
        if (n > 0 && buf_append(b, rec, (size_t)n) != 0)
            exit(1);
    }
}

static gzip_ctx *g_ctx;

static int compress_whole(buf *out, const buf *in)
{
    if (gzip_stream_begin(g_ctx, out, in->len) != 0 ||
        gzip_stream_feed(g_ctx, out, in->p, in->len) != 0)
        return -1;
    return gzip_stream_end(g_ctx, out);
}

static void run(const char *what, const buf *in, unsigned iters)
{
    buf out = BUF_INIT;

    if (compress_whole(&out, in) != 0)
        exit(1);
    size_t packed = out.len;

    uint64_t t0 = now_ns();
    for (unsigned i = 0; i < iters; i++) {
        buf_reset(&out);
        if (compress_whole(&out, in) != 0)
            exit(1);
    }
    uint64_t ns = now_ns() - t0;

    double mb   = (double)in->len * iters / (1024.0 * 1024.0);
    double secs = (double)ns / 1e9;
    printf("  %-14s %8zu -> %7zu  %5.1fx   %6.1f MB/s   %6.2f ms/call\n", what, in->len, packed,
           (double)in->len / (double)packed, mb / secs,
           (double)ns / 1e6 / iters);
    buf_free(&out);
}

static void run_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        exit(1);
    }
    buf  in = BUF_INIT;
    char chunk[65536];
    for (size_t n; (n = fread(chunk, 1, sizeof(chunk), f)) > 0;)
        if (buf_append(&in, chunk, n) != 0)
            exit(1);
    fclose(f);
    const char *name = strrchr(path, '/');
    run(name ? name + 1 : path, &in, in.len ? (unsigned)(64u * 1024 * 1024 / in.len) + 1 : 1);
    buf_free(&in);
}

int main(int argc, char **argv)
{
    buf otlp = BUF_INIT, plain = BUF_INIT, small = BUF_INIT;

    g_ctx = gzip_new();
    if (!g_ctx)
        return 1;

    if (argc > 1) {
        for (int i = 1; i < argc; i++)
            run_file(argv[i]);
        gzip_free(g_ctx);
        return 0;
    }

    build_otlp_like(&otlp, 3000);
    build_otlp_like(&small, 200);
    build_plain(&plain, 12000);

    printf("gzip: input -> output, ratio, throughput\n");
    run("otlp 3000", &otlp, 30);
    run("otlp 200", &small, 300);
    run("plain lines", &plain, 30);

    buf_free(&otlp);
    buf_free(&plain);
    buf_free(&small);
    gzip_free(g_ctx);
    return 0;
}
