/* What the gRPC transport costs, with the encoder held still.
 *
 * The end-to-end comparison in the integration suite says the gRPC sink burns
 * far more CPU than the REST one for the same records. That measurement
 * includes everything -- reading, parsing, routing, encoding, framing -- so it
 * says there is a cost without saying where. This pushes an already-encoded
 * body through the real client against the real stub, so what is left is the
 * transport and nothing else, and it is small enough to run under callgrind.
 *
 *   make bench-grpc
 *   valgrind --tool=callgrind build/bench_grpc
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/resource.h>
#include <unistd.h>

#include "grpc.h"
#include "loop.h"
#include "proto.h"
#include "util.h"

#include "../integration/itlib.h"

#define CALLS   200   /* batches, which is what a sink sends */
#define ENTRIES 1000  /* per batch, the Cloud Logging ceiling */

static volatile uint32_t g_sink;
static bool              g_done;
static int               g_code;

/* This process's own CPU. Wall time here is mostly the stub -- a forked
 * server reading eight kilobytes at a time -- and the question is what the
 * client spends, not what it waits for. */
static uint64_t self_cpu_us(void)
{
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return (uint64_t)ru.ru_utime.tv_sec * 1000000u + (uint64_t)ru.ru_utime.tv_usec +
           (uint64_t)ru.ru_stime.tv_sec * 1000000u + (uint64_t)ru.ru_stime.tv_usec;
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static void on_done(void *ud, const grpc_response *r)
{
    (void)ud;
    g_done = true;
    g_code = r->ok ? r->code : -1;
    g_sink = (uint32_t)(g_sink ^ (uint32_t)r->code);
}

/* One entry shaped like the ones the sink writes: about 460 bytes, a Struct
 * payload with eight lifted fields in it. */
static void add_entry(buf *b, int i)
{
    static const char *const KEYS[] = { "method",  "path",   "response_code", "duration",
                                        "user_id", "region", "upstream",      "retries" };
    static const char *const VALS[] = { "GET",
                                        "/api/v1/items/1930f2c8-4d1b-11ee-be56-0242ac120002",
                                        "200",
                                        "37",
                                        "u-8812774",
                                        "europe-west3",
                                        "items.prod.svc.cluster.local:8080",
                                        "0" };
    char id[64];
    snprintf(id, sizeof(id), "bench-node-148437036-1-%d", i);

    size_t e;
    pb_begin_big(b, 4, &e);
    pb_string(b, 12, "projects/a-project/logs/stdout");
    pb_string(b, 4, id);
    pb_int32(b, 10, 200);

    size_t p;
    pb_begin_big(b, 6, &p);
    for (size_t k = 0; k < sizeof(KEYS) / sizeof(KEYS[0]); k++) {
        size_t f, v;
        pb_begin(b, 1, &f);
        pb_string(b, 1, KEYS[k]);
        pb_begin(b, 2, &v);
        pb_string(b, 3, VALS[k]);
        pb_end(b, v);
        pb_end(b, f);
    }
    size_t f, v2;
    pb_begin(b, 1, &f);
    pb_string(b, 1, "message");
    pb_begin(b, 2, &v2);
    pb_string(b, 3, "handled request for /api/v1/items in 37ms upstream items.prod.svc");
    pb_end(b, v2);
    pb_end(b, f);
    pb_end_big(b, p);
    pb_end_big(b, e);
}

int main(void)
{
    char dir[] = "/tmp/logagent-bench-grpc-XXXXXX";
    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        return 1;
    }

    it_stub stub;
    int     port = 19811;
    if (!it_stub_start_mode(&stub, port, dir, 200, IT_STUB_GRPC)) {
        fprintf(stderr, "bench: could not start the stub\n");
        return 1;
    }
    it_stub_grpc_reply(&stub, 0, nullptr, 0);

    /* One body, encoded once: what is being measured is what happens to it
     * afterwards. */
    buf body = BUF_INIT;
    pb_uint64(&body, 5, 1); /* partial_success */
    for (int i = 0; i < ENTRIES; i++)
        add_entry(&body, i);

    evloop *l = loop_new();
    if (!l) {
        fprintf(stderr, "bench: no event loop\n");
        return 1;
    }
    const grpc_config cfg = {
        .host               = "127.0.0.1",
        .port               = (uint16_t)port,
        .connect_timeout_ms = 5000,
        .request_timeout_ms = 30000,
    };
    grpc_client *gc = grpc_new(l, &cfg);
    if (!gc) {
        fprintf(stderr, "bench: no client\n");
        return 1;
    }

    uint64_t start     = now_ns();
    uint64_t start_cpu = self_cpu_us();
    for (int i = 0; i < CALLS; i++) {
        g_done = false;
        if (!grpc_call(gc, "/google.logging.v2.LoggingServiceV2/WriteLogEntries", "a-token",
                       body.p, body.len, on_done, nullptr)) {
            fprintf(stderr, "bench: call %d refused\n", i);
            return 1;
        }
        int waited = 0;
        while (!g_done && waited < 30000) {
            loop_run_once(l, 5);
            grpc_tick(gc, loop_now_ms(l));
            waited += 5;
        }
        if (!g_done || g_code != 0) {
            fprintf(stderr, "bench: call %d did not complete (code %d)\n", i, g_code);
            return 1;
        }
    }
    uint64_t elapsed = now_ns() - start;
    uint64_t cpu_us  = self_cpu_us() - start_cpu;

    double total_bytes = (double)body.len * CALLS;
    printf("grpc  %d calls x %zu bytes\n", CALLS, body.len);
    printf("      wall %8.1f ms   %8.1f us/call\n", (double)elapsed / 1e6,
           (double)elapsed / 1000.0 / CALLS);
    printf("      cpu  %8.1f ms   %8.1f us/call   %5.2f ns/byte   %6.1f MB/s of CPU\n",
           (double)cpu_us / 1000.0, (double)cpu_us / CALLS,
           (double)cpu_us * 1000.0 / total_bytes, total_bytes / (double)cpu_us);

    grpc_free(gc);
    loop_free(l);
    buf_free(&body);
    it_stub_stop(&stub);
    return g_sink == 0xdeadbeef ? 1 : 0;
}
