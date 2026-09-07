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
    { "postgres", TEXT_POSTGRES,
      "2026-09-07 13:03:56 CEST [81]: [10-1] user=postgres,db=postgres,app=psql,client=[local] "
      "LOG:  duration: 0.226 ms  statement: select 1" },
    { "pgpool", TEXT_POSTGRES,
      "2026-09-07 11:05:10.946: main pid 166: LOG:  memory cache initialized" },
};

/* The JSON side, which goes through parse_line rather than text_parse.
 *
 * Two widths on purpose. An application line carries a handful of keys; an
 * Envoy access log configured as JSON carries as many as the operator asked
 * for, and thirty is an ordinary number for one. The lifter's work is per key
 * -- and one part of it, the duplicate check, is per key against every key
 * already taken -- so a number from the narrow line says nothing about the
 * wide one. That is the shape this file was missing.
 *
 * Thirty is also near the default parse.json.max_fields of 32, which is where
 * the lifter stops: a wider line costs no more than this one.
 */
static const struct {
    const char *name;
    const char *line;
} JSON_CASES[] = {
    { "json", "{\"level\":\"info\",\"msg\":\"line 42 container 7\","
              "\"response_code\":200,\"duration\":12}" },
    /* Envoy's JSON access log with a customised field set: the standard
     * operators plus tracing and mesh identity. Values are the ones the text
     * envoy case above carries, so the two are the same request in the two
     * spellings and the cost of each is comparable. */
    { "json-envoy",
      "{\"start_time\":\"2026-08-22T13:21:06.564Z\",\"method\":\"GET\","
      "\"path\":\"/api/v2/orders?page=3\",\"protocol\":\"HTTP/1.1\","
      "\"response_code\":500,\"response_flags\":\"UF\","
      "\"response_code_details\":\"via_upstream\","
      "\"connection_termination_details\":\"-\",\"bytes_received\":0,"
      "\"bytes_sent\":5,\"duration\":7,\"upstream_service_time\":\"4\","
      "\"x_forwarded_for\":\"10.244.0.27\",\"user_agent\":\"curl/8.14.1\","
      "\"request_id\":\"d87d23ea-0647-433c-8ee6-6f5e782b2579\","
      "\"authority\":\"logdemo:8080\",\"upstream_host\":\"10.244.0.26:8080\","
      "\"upstream_cluster\":\"inbound|8080||\","
      "\"upstream_local_address\":\"127.0.0.6:42005\","
      "\"downstream_local_address\":\"10.244.0.26:8080\","
      "\"downstream_remote_address\":\"10.244.0.27:57110\","
      "\"requested_server_name\":\"outbound_.8080_._.logdemo.demo.svc.cluster.local\","
      "\"route_name\":\"default\",\"upstream_transport_failure_reason\":\"-\","
      "\"grpc_status\":\"-\",\"trace_id\":\"1a2b3c4d5e6f7708\","
      "\"span_id\":\"90a1b2c3d4e5f607\","
      "\"node_id\":\"sidecar~10.244.0.26~logdemo-0.demo~demo.svc.cluster.local\","
      "\"cluster_name\":\"kb-test\",\"mesh_id\":\"cluster.local\","
      "\"istio_policy_status\":\"-\",\"upstream_peer\":\"logdemo.demo\"}" },
};

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static volatile uint32_t g_sink;

static void report_fields(const char *name, size_t len, uint64_t dt, unsigned iter, bool matched,
                          unsigned fields)
{
    double per  = (double)dt / iter;
    double mbps = (double)len * iter / ((double)dt / 1e9) / 1e6;
    printf("%-11s %4zuB  %6.0f ns/line  %7.0f MB/s  %2u fields%s\n", name, len, per, mbps, fields,
           matched ? "" : "  NOT MATCHED");
}

static void report(const char *name, size_t len, uint64_t dt, unsigned iter, bool matched)
{
    double per  = (double)dt / iter;
    double mbps = (double)len * iter / ((double)dt / 1e9) / 1e6;
    printf("%-11s %4zuB  %6.0f ns/line  %7.0f MB/s%s\n", name, len, per, mbps,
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

    for (size_t c = 0; c < _Countof(JSON_CASES); c++) {
        const char *line = JSON_CASES[c].line;
        size_t      jlen = strlen(line);

        parse_line(&scratch, &rendered, &cfg, line, jlen, &pl);
        bool     jmatched = pl.matched;
        unsigned nfields  = pl.field_count;
        arena_reset(&scratch);

        uint64_t t0 = now_ns();
        for (unsigned i = 0; i < ITER; i++) {
            parse_line(&scratch, &rendered, &cfg, line, jlen, &pl);
            g_sink ^= pl.field_count;
            arena_reset(&scratch);
        }
        report_fields(JSON_CASES[c].name, jlen, now_ns() - t0, ITER, jmatched, nfields);
    }

    for (size_t c = 0; c < _Countof(CASES); c++) {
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

    /* The same lines through detection with no memo -- the whole chain, as
     * the first line of every stream pays it -- so a new voice's probe can
     * be seen in what every other voice now costs to find. */
    puts("detect, no memo:");
    for (size_t c = 0; c < _Countof(CASES); c++) {
        const char *line = CASES[c].line;
        size_t      len  = strlen(line);

        parsed_line_reset(&pl);
        pl.msg     = line;
        pl.msg_len = len;
        text_mode won = text_detect(&scratch, &cfg, line, len, &pl, TEXT_NONE);
        arena_reset(&scratch);

        uint64_t t2 = now_ns();
        for (unsigned i = 0; i < ITER; i++) {
            parsed_line_reset(&pl);
            pl.msg     = line;
            pl.msg_len = len;
            g_sink ^= (uint32_t)text_detect(&scratch, &cfg, line, len, &pl, TEXT_NONE);
            arena_reset(&scratch);
        }
        report(CASES[c].name, len, now_ns() - t2, ITER, won != TEXT_NONE);
    }
    return g_sink == 0xdeadbeef ? 1 : 0;
}
