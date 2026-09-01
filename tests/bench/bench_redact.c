/* How much a line costs to scan, in nanoseconds, against the shapes of
 * traffic the dev cluster actually carries. Run via scripts/devpod.sh:
 *
 *   make -C /work bench-redact
 *
 * The corpus is deliberately dominated by clean lines, because that is what
 * a fleet is: the scanner's price is set by the lines with nothing to find.
 */
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "record.h"
#include "redact.h"
#include "util.h"

static const char *const KEYS[] = { "password", "passwd",     "secret",     "token",
                                    "api_key",  "apikey",     "access_key", "secret_key",
                                    "private_key", "authorization", "credential", "cookie",
                                    "session" };

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static volatile uint32_t g_sink;

static void bench(const char *name, const redact_rule *r, const char *line)
{
    static arena scratch;
    static buf   out;
    static bool  ready;
    if (!ready) {
        arena_init(&scratch, 32u * 1024u);
        ready = true;
    }

    size_t   len  = strlen(line);
    unsigned iter = 2000000;

    /* Warm up, and learn whether this line masks. */
    const char *msg     = line;
    size_t      msg_len = len;
    uint32_t    masked  = redact_apply(r, &scratch, &out, &msg, &msg_len, nullptr, 0);

    uint64_t t0 = now_ns();
    for (unsigned i = 0; i < iter; i++) {
        msg     = line;
        msg_len = len;
        g_sink ^= redact_apply(r, &scratch, &out, &msg, &msg_len, nullptr, 0);
        arena_reset(&scratch);
    }
    uint64_t dt = now_ns() - t0;

    double per  = (double)dt / iter;
    double mbps = (double)len * iter / ((double)dt / 1e9) / 1e6;
    printf("%-34s %4zuB  %6.0f ns/line  %7.0f MB/s  (%u masked)\n", name, len, per, mbps,
           masked);
}

int main(void)
{
    redact_rule r = { 0 };
    for (size_t i = 0; i < LA_ARRAY_LEN(KEYS); i++)
        r.keys[r.key_count++] = KEYS[i];
    r.shapes = REDACT_SHAPE_BEARER | REDACT_SHAPE_JWT | REDACT_SHAPE_AWS_KEY |
               REDACT_SHAPE_GCP_KEY | REDACT_SHAPE_PEM;

    redact_rule keys_only = r;
    keys_only.shapes      = 0;

    /* The fleet's actual voices, none carrying a secret. */
    const char *envoy =
        "[2026-08-27T14:21:02.108Z] \"GET /api/orders/1442 HTTP/1.1\" 200 - 0 512 3 2 "
        "\"10.244.0.7\" \"Mozilla/5.0\" \"9c1b-4f7a\" \"gateway.demo\" \"10.244.0.31:8080\"";
    const char *logfmt =
        "level=info ts=2026-08-27T14:21:02.108Z caller=flush.go:224 msg=\"completed chunk\" "
        "user=bob region=eu shards=12 duration=31.2ms success=true retries=0";
    const char *spring =
        "2026-08-27 14:21:02.108  INFO 1 --- [http-nio-8080-exec-4] c.e.demo.OrderController : "
        "order 1442 accepted for customer 9917 in 3ms";
    const char *prose = "starting worker pool with 8 threads, queue depth 1024, backoff 250ms";

    /* The rare line that does mask. */
    const char *secrets =
        "login ok user=bob password=hunter2 Authorization: Bearer "
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig token=\"abc123\"";

    printf("keys + shapes (the dev cluster's rule):\n");
    bench("envoy access log", &r, envoy);
    bench("logfmt, 10 pairs", &r, logfmt);
    bench("spring line", &r, spring);
    bench("bare prose", &r, prose);
    bench("line with 3 secrets", &r, secrets);
    printf("keys only:\n");
    bench("logfmt, 10 pairs", &keys_only, logfmt);
    printf("shapes only:\n");
    redact_rule shapes_only = { .shapes = r.shapes };
    bench("logfmt, 10 pairs", &shapes_only, logfmt);
    return g_sink == 0xdeadbeef ? 1 : 0;
}
