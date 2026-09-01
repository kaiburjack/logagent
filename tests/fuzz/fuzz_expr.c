/* The match language's escape hatch.
 *
 * Worth its own target for where the text comes from. `where:` in the
 * ConfigMap is the operator's own, but the same binder reads it out of the
 * override document -- and the control plane's page takes that from anyone
 * who can reach the port. It is the one recursive-descent parser in the tree
 * with a depth limit and a node limit, and a limit is only as good as the
 * path that does not take it.
 *
 * The input is split at the first NUL: the expression, then bytes handed to
 * the evaluator as the record it asks questions about. Parsing is only half
 * of it -- an expression that parses and then reads past the end of a field
 * is what this is here to find.
 */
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
        /* A refusal an operator cannot read is a refusal they cannot act on,
         * and this is the only way to fail: everything past here answers. */
        FUZZ_ASSERT(err[0] != '\0', "refused without saying why");
        return 0;
    }

    /* What was written, kept verbatim for the diagnostic and the page. */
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
        /* Never NUL-terminated, which is the whole point: a comparison that
         * reaches for one runs off the end of the record. */
        .msg     = (const char *)rest,
        .msg_len = rlen,
    };
    match_result r = expr_eval(e, &in, nullptr);
    FUZZ_ASSERT(r == MATCH_NO || r == MATCH_YES || r == MATCH_UNKNOWN, "not a verdict");
    sink_u64((uint64_t)r);

    /* And the other caller: a filter, deciding about a file, with no record in
     * existence at all. nullptr msg is how the evaluator is told which one it is
     * being asked, so both shapes belong here. */
    route_input file_only = { .id = &id };
    r                     = expr_eval(e, &file_only, nullptr);
    FUZZ_ASSERT(r == MATCH_NO || r == MATCH_YES || r == MATCH_UNKNOWN, "not a verdict");
    sink_u64((uint64_t)r);
    return 0;
}
