/* One authentic line of every supported format through its parser, in
 * nanoseconds. Run via scripts/devpod.sh:
 *
 *   make -C /work bench-text
 *
 * Each line is the shape its ecosystem actually writes -- most are lifted
 * from the unit suite's own samples -- and every case asserts that the
 * parser recognised it, so a number here is never the price of declining.
 * JSON goes through parse_line, the pipeline's first try; everything else
 * through text_parse with its mode fixed, the way a configured or detected
 * container runs.
 */
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "parse.h"
#include "text.h"
#include "util.h"

static const struct {
    const char *name;
    text_mode   mode;
    const char *line;
} CASES[] = {
    { "logfmt", TEXT_LOGFMT,
      "level=info ts=2026-08-23T10:00:00.000000000Z caller=flush.go:224 "
      "msg=\"completed chunk 42\" tenant=7 shards=12 duration=31.2ms success=true" },
    { "spring", TEXT_SPRING,
      "2026-08-24T09:55:33.242Z  INFO 1 --- [logdemo] [      log-noise] "
      "com.example.demo.Noise : Completed order 42 for customer 977 in 3ms" },
    { "istio", TEXT_ISTIO,
      "2026-08-22T13:20:12.346879Z\tinfo\tads\tconnected to delta upstream XDS "
      "server: istiod.istio-system.svc:15012" },
    { "envoy", TEXT_ENVOY,
      "[2026-08-22T13:21:06.564Z] \"GET /boom HTTP/1.1\" 500 - via_upstream - \"-\" 0 5 0 0 "
      "\"-\" \"curl/8.14.1\" \"d87d23ea-0647-433c-8ee6-6f5e782b2579\" \"logdemo:8080\" "
      "\"10.244.0.26:8080\" inbound|8080|| 127.0.0.6:42005 10.244.0.26:8080 "
      "10.244.0.27:57110 outbound_.8080_._.logdemo.demo.svc.cluster.local default" },
    { "nginx", TEXT_NGINX,
      "2026/08/24 10:49:01 [error] 44#44: *8 open() \"/usr/share/nginx/html/missing\" "
      "failed (2: No such file or directory), client: 127.0.0.1, server: localhost, "
      "request: \"GET /missing HTTP/1.1\", host: \"127.0.0.1\"" },
    { "haproxy", TEXT_HAPROXY,
      "127.0.0.1:33318 [15/Oct/2003:08:31:57.130] px-http px-http/srv1 "
      "6559/0/7/147/6723 200 243 - - ---- 5/3/3/1/0 0/0 \"GET /index.html HTTP/1.1\"" },
    { "klog", TEXT_KLOG,
      "I0203 21:49:52.049002       1 util.go:96] \"owning resource not found in cache\" "
      "logger=\"cert-manager.controller\" resource_name=\"tls-1\"" },
    { "go", TEXT_GO, "2026/08/22 13:20:12 INFO starting server port=8080" },
    { "zerolog", TEXT_ZEROLOG, "2024-04-09T06:49:32Z INF Stats collection is enabled." },
    { "node", TEXT_NODE,
      "[Nest] 71270  - 08/24/2026, 5:56:11 PM     LOG [NestFactory] "
      "Starting Nest application..." },
    { "nextjs", TEXT_NEXTJS, " \xe2\x9c\x93 Ready in 143ms" },
    { "varnish", TEXT_VARNISH, "Info: Child (27) said Child starts" },
    { "nats", TEXT_NATS, "[7] 2025/02/05 23:24:52.677852 [INF] Starting nats-server" },
    { "redis", TEXT_REDIS, "1:M 06 Jan 2021 02:19:16.201 * Ready to accept connections" },
};

static const char JSON_LINE[] =
    "{\"level\":\"info\",\"msg\":\"line 42 container 7\",\"response_code\":200,\"duration\":12}";

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static volatile uint32_t g_sink;

static void report(const char *name, size_t len, uint64_t dt, unsigned iter, bool matched)
{
    double per  = (double)dt / iter;
    double mbps = (double)len * iter / ((double)dt / 1e9) / 1e6;
    printf("%-8s %4zuB  %6.0f ns/line  %7.0f MB/s%s\n", name, len, per, mbps,
           matched ? "" : "  NOT MATCHED");
}

int main(void)
{
    static arena scratch;
    static buf   rendered;
    arena_init(&scratch, 32u * 1024u);

    json_parse_config cfg;
    parse_config_defaults(&cfg);

    const unsigned ITER = 300000;
    parsed_line    pl;

    size_t jlen = sizeof(JSON_LINE) - 1;
    parse_line(&scratch, &rendered, &cfg, JSON_LINE, jlen, &pl);
    bool     jmatched = pl.matched;
    uint64_t t0       = now_ns();
    for (unsigned i = 0; i < ITER; i++) {
        parse_line(&scratch, &rendered, &cfg, JSON_LINE, jlen, &pl);
        g_sink ^= pl.field_count;
        arena_reset(&scratch);
    }
    report("json", jlen, now_ns() - t0, ITER, jmatched);

    for (size_t c = 0; c < LA_ARRAY_LEN(CASES); c++) {
        const char *line = CASES[c].line;
        size_t      len  = strlen(line);

        parsed_line_reset(&pl);
        pl.msg     = line;
        pl.msg_len = len;
        text_parse(CASES[c].mode, &scratch, &cfg, line, len, &pl);
        bool matched = pl.matched;

        uint64_t t1 = now_ns();
        for (unsigned i = 0; i < ITER; i++) {
            parsed_line_reset(&pl);
            pl.msg     = line;
            pl.msg_len = len;
            text_parse(CASES[c].mode, &scratch, &cfg, line, len, &pl);
            g_sink ^= pl.field_count;
            arena_reset(&scratch);
        }
        report(CASES[c].name, len, now_ns() - t1, ITER, matched);
    }
    return g_sink == 0xdeadbeef ? 1 : 0;
}
