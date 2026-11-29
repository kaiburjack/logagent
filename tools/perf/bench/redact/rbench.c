/* Instructions for the masking the pipeline does on allocdrill's JSON line. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "redact.h"
int main(int argc, char **argv)
{
    int mode = argc > 1 ? atoi(argv[1]) : 0;
    long n = argc > 2 ? atol(argv[2]) : 1000000;
    static const char *const keys[] = { "password", "passwd", "secret", "token", "api_key", "apikey",
        "access_key", "secret_key", "private_key", "authorization", "credential", "cookie", "session" };
    redact_rule r = { 0 };
    for (size_t i = 0; i < 13; i++) r.keys[r.key_count++] = keys[i];
    r.shapes = REDACT_SHAPE_BEARER | REDACT_SHAPE_JWT | REDACT_SHAPE_AWS_KEY | REDACT_SHAPE_GCP_KEY | REDACT_SHAPE_PEM;
    redact_plan plan; redact_plan_init(&plan, &r);
    static arena a; arena_init(&a, 4096); buf out = { 0 };
    unsigned long sink = 0;
    for (long k = 0; k < n; k++) {
        const char *msg = "line 1234 container 56"; size_t ml = 22;
        log_field f[2] = { { .key = "response_code", .key_len = 13, .val = "200", .val_len = 3 },
                           { .key = "duration", .key_len = 8, .val = "12", .val_len = 2 } };
        if (mode == 0)
            sink += redact_apply_plan(&plan, &a, &out, &msg, &ml, f, 2);
        else if (mode == 1) sink += redact_may_mask(&plan, "200", 3);
        else if (mode == 2) { redact_span sp[16]; sink += redact_scan_all(&r, "200", 3, sp, 16); }
        else if (mode == 3) sink += redact_may_mask(&plan, msg, ml);
        else if (mode == 4) { bool g; redact_may_mask_by(&plan, "scalar", msg, ml, &g); sink += g; }
        else if (mode == 5) sink += redact_may_mask(&plan, "1234 5678 9012 3456 78", 22);
        else if (mode == 6) sink += redact_may_mask(&plan, "line 1234 container 56 and more text here", 41);
        arena_reset(&a);
    }
    printf("%lu\n", sink);
    return 0;
}
