/* Instructions per parse_line, for a handful of JSON line shapes. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "parse.h"

static const char *const LINES[] = {
    /* allocdrill's JSON corpus */
    "{\"level\":\"info\",\"msg\":\"line 1234 container 56\",\"response_code\":200,\"duration\":12}",
    /* a Go service on GKE (zap, Cloud Logging keys) */
    "{\"severity\":\"INFO\",\"time\":\"2026-08-23T10:00:00.123456789Z\",\"caller\":\"server/handler.go:142\","
    "\"message\":\"request completed\",\"method\":\"GET\",\"path\":\"/api/v1/items?page=2\",\"status\":200,"
    "\"latency_ms\":12.5,\"user_agent\":\"Mozilla/5.0 (X11; Linux x86_64)\","
    "\"request_id\":\"7f9c2ba4-e88f-11ee-a1b2-0242ac120002\"}",
    /* Python's json.dumps, spaces after ':' and ',' */
    "{\"asctime\": \"2026-08-23 10:00:00,123\", \"levelname\": \"INFO\", \"name\": \"app.worker\", "
    "\"message\": \"processed 42 items in 0.123s\", \"taskName\": null}",
    /* nested values and a float epoch */
    "{\"level\":\"info\",\"ts\":1756000000.123,\"msg\":\"handled\",\"http\":{\"method\":\"POST\","
    "\"status\":201},\"tags\":[\"a\",\"b\"]}",
    /* escapes */
    "{\"level\":\"error\",\"msg\":\"failed: \\\"quoted\\\" path C:\\\\temp\\\\x\",\"stack\":\"line1\\nline2\\n\\tat foo\"}",
};

int main(int argc, char **argv)
{
    int which = argc > 1 ? atoi(argv[1]) : -1;
    long n    = argc > 2 ? atol(argv[2]) : 1000000;
    json_parse_config cfg;
    parse_config_defaults(&cfg);
    cfg.max_fields = 128;
    parse_config_index(&cfg);
    static arena ar; arena_init(&ar, 4096); arena *a = &ar;
    buf rendered = { 0 };
    static parsed_line pl;
    unsigned long sink = 0;
    size_t count = sizeof(LINES) / sizeof(LINES[0]);
    for (long k = 0; k < n; k++) {
        for (size_t i = 0; i < count; i++) {
            if (which >= 0 && (size_t)which != i)
                continue;
            const char *l = LINES[i];
            bool ok = parse_line(a, &rendered, &cfg, l, strlen(l), &pl);
            sink += ok + pl.field_count + pl.msg_len + (unsigned long)pl.severity;
        }
    }
    if (n == 1) {
        for (size_t i = 0; i < count; i++) {
            const char *l = LINES[i];
            bool ok = parse_line(a, &rendered, &cfg, l, strlen(l), &pl);
            printf("line %zu: matched %d fields %u msg '%.*s' sev %d ts %d incomplete %d\n", i, ok,
                   pl.field_count, (int)pl.msg_len, pl.msg, (int)pl.severity, pl.has_ts,
                   pl.lift_incomplete);
            for (uint32_t f = 0; f < pl.field_count; f++)
                printf("   %.*s = %.*s\n", (int)pl.fields[f].key_len, pl.fields[f].key,
                       (int)pl.fields[f].val_len, pl.fields[f].val);
        }
    }
    printf("sink %lu\n", sink);
    return 0;
}
