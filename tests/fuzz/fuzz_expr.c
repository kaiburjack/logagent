#include "fuzz.h"
#include "record.h"
#include "route.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const uint8_t *text, *rest;
    size_t         tlen, rlen;
    fuzz_split(data, size, &text, &tlen, &rest, &rlen);

    arena *a = fuzz_scratch();
    char   err[256];
    expr  *e = expr_parse(a, (const char *)text, tlen, err, sizeof(err));
    if (!e) {
        FUZZ_ASSERT(err[0] != '\0', "refused without saying why");
        return 0;
    }

    const char *t = expr_text(e);
    FUZZ_ASSERT(t != nullptr, "a parsed expression with no text");
    sink_bytes(t, strlen(t));
    sink_bool(expr_is_file_scoped(e));
    sink_bool(expr_needs_meta(e));

    pod_identity id = { .namespace_ = "prod", .pod = "api-0", .pod_uid = "uid", .container = "app" };
    log_field    f  = { "k", 1, (const char *)rest, (uint32_t)rlen };

    route_input in = {
        .id          = &id,
        .stream      = LOG_STREAM_STDERR,
        .severity    = LOG_SEV_INFO,
        .fields      = &f,
        .field_count = rlen ? 1 : 0,
        .msg     = (const char *)rest,
        .msg_len = rlen,
    };
    match_result r = expr_eval(e, &in, nullptr);
    FUZZ_ASSERT(r == MATCH_NO || r == MATCH_YES || r == MATCH_UNKNOWN, "not a verdict");
    sink_u64((uint64_t)r);

    route_input file_only = { .id = &id };
    r                     = expr_eval(e, &file_only, nullptr);
    FUZZ_ASSERT(r == MATCH_NO || r == MATCH_YES || r == MATCH_UNKNOWN, "not a verdict");
    sink_u64((uint64_t)r);
    return 0;
}
