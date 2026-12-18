#include "fuzz.h"
#include "pattern.h"

// Without a separator exercise the same input against a known-good scanner
// and its guard. A NUL separates a mutable library or template from its input.
static const char DEFAULT_LIBRARY[] =
    "version: 1\npatterns:\n"
    "  entry:\n"
    "    view: ansi\n"
    "    scan:\n"
    "      - choice:\n"
    "          - {json: {as: m}}\n"
    "          - {pairs: {as: m, min: 2}}\n"
    "          - {tokens: {as: tokens}}\n"
    "    require: 'm.level || (m.msg && len(m.msg) >= 1) || tokens.count >= 1'\n"
    "  fast: {view: original, scan: [{pairs: {as: m, quoted_keys: true, leading_space: true, alnum_key: true}}]}\n"
    "  slow: {view: original, scan: [{pairs: {as: m, quoted_keys: true, leading_space: true, alnum_key: true, "
    "complete: false, malformed: reject}}]}\n";

static void inspect(const pat_match *match)
{
    FUZZ_ASSERT(match->pat->count <= PAT_MAX_CAPTURES, "too many captures");
    for (unsigned i = 0; i < match->pat->count; i++) {
        const pat_value *v = match->values + i;
        FUZZ_ASSERT(v->s || !v->len, "absent capture has bytes");
        if (v->s)
            sink_bytes(v->s, v->len);
        if (v->has_ts)
            sink_u64(v->ts_ns);
        FUZZ_ASSERT(v->count <= PARSE_MAX_FIELDS, "too many map entries");
        FUZZ_ASSERT(!v->count || v->fields, "map has no fields");
        for (unsigned k = 0; k < v->count; k++) {
            const log_field *field = v->fields + k;
            FUZZ_ASSERT(!v->keys_plain || record_name_is_plain(field->key, field->key_len),
                        "nonplain key marked plain");
            sink_bytes(field->key, field->key_len);
            sink_bytes(field->val, field->val_len);
        }
    }
}

// A terminal scan has to consume its entire input. Explicitly rejecting
// malformed pairs with complete: false forces the general scanner and keeps
// the same acceptance and field ordering as the optimized complete scan.
static void compare_pairs(pat_builder *b, const pat_context *ctx)
{
    yaml_node name = { .kind = YAML_SCALAR, .u.scalar = { "fast", 4 } };
    const pattern *fast = pat_get(b, &name);
    name.u.scalar.s = "slow";
    const pattern *slow = pat_get(b, &name);
    FUZZ_ASSERT(fast && slow, "missing pairs patterns");
    pat_match a, z;
    bool accepted = pat_run(fast, ctx, &a);
    FUZZ_ASSERT(accepted == pat_run(slow, ctx, &z), "pairs acceptance mismatch");
    if (!accepted)
        return;
    inspect(&a);
    inspect(&z);
    const pat_value *left = a.values, *right = z.values;
    FUZZ_ASSERT(left->count == right->count && left->incomplete == right->incomplete,
                "pairs completeness mismatch");
    for (unsigned i = 0; i < left->count; i++) {
        const log_field *x = left->fields + i, *y = right->fields + i;
        FUZZ_ASSERT(x->key_len == y->key_len && !memcmp(x->key, y->key, x->key_len),
                    "pairs key mismatch");
        FUZZ_ASSERT(x->val_len == y->val_len && !memcmp(x->val, y->val, x->val_len),
                    "pairs value mismatch");
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const uint8_t *spec, *line;
    size_t spec_len, len;
    fuzz_split(data, size, &spec, &spec_len, &line, &len);
    bool generated = spec_len == size;
    if (generated) {
        spec = (const uint8_t *)DEFAULT_LIBRARY;
        spec_len = sizeof(DEFAULT_LIBRARY) - 1;
        line = data;
        len = size;
    }
    arena *a = fuzz_scratch();
    char err[256] = { 0 };
    pat_builder b = { .mem = a, .path = "parse.library", .err = err, .errcap = sizeof(err) };
    const pattern *p;
    pattern inline_scan = { 0 };
    if (spec_len && spec[0] == '!') {
        char *format = arena_strndup(a, (const char *)spec + 1, spec_len - 1);
        if (!format)
            return 0;
        yaml_node tmpl = { .kind = YAML_SCALAR, .u.scalar = { format, spec_len - 1 } };
        if (!scan_template(&b, &inline_scan, &tmpl))
            return 0;
        p = &inline_scan;
    } else {
        yaml_error yaml_err;
        yaml_node *node = yaml_parse(a, (const char *)spec, spec_len, &yaml_err);
        if (!node || !pat_library(&b, node)) {
            FUZZ_ASSERT(!generated, "invalid default scan");
            return 0;
        }
        yaml_node name = { .kind = YAML_SCALAR, .u.scalar = { "entry", 5 } };
        p = pat_get(&b, &name);
        if (!p)
            return 0;
    }
    json_parse_config cfg;
    parse_config_defaults(&cfg);
    pat_context ctx = {
        .raw = (const char *)line, .len = len, .event = (const char *)line, .event_len = len,
        .json = &cfg, .scratch = a, .stream = LOG_STREAM_STDOUT,
    };
    if (generated)
        compare_pairs(&b, &ctx);
    pat_match match;
    if (pat_run(p, &ctx, &match)) {
        inspect(&match);
        ctx.cached = &match;
        pat_match cached;
        FUZZ_ASSERT(pat_run(p, &ctx, &cached), "successful scan missed its cache");
        inspect(&cached);
    } else {
        FUZZ_ASSERT(!match.pat, "failed scan published captures");
    }
    return 0;
}
