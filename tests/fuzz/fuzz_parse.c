#include "fuzz.h"
#include "parse.h"

static bool same_text(const char *a, size_t an, const char *b, size_t bn)
{
    return an == bn && (!an || !memcmp(a, b, an));
}

static bool same_parse(const parsed_line *a, const parsed_line *b)
{
    if (a->matched != b->matched || a->has_ts != b->has_ts || a->ts_ns != b->ts_ns ||
        a->severity != b->severity || a->lift_incomplete != b->lift_incomplete ||
        a->key_bloom != b->key_bloom || a->field_count != b->field_count ||
        !same_text(a->msg, a->msg_len, b->msg, b->msg_len) ||
        !same_text(a->ts_key, a->ts_key_len, b->ts_key, b->ts_key_len) ||
        !same_text(a->ts_val, a->ts_val_len, b->ts_val, b->ts_val_len))
        return false;
    for (uint32_t i = 0; i < a->field_count; i++) {
        const log_field *x = &a->fields[i], *y = &b->fields[i];
        if (!same_text(x->key, x->key_len, y->key, y->key_len) ||
            !same_text(x->val, x->val_len, y->val, y->val_len))
            return false;
    }
    return true;
}

static void check_verified(const parsed_line *pl)
{
    static struct {
        uint64_t id, names;
    } seen[JSON_KEY_SETS];
    size_t         bytes = 0, longest = 0;
    uint64_t       names = 14695981039346656037u;
    severity_range infer = { 0 };
    for (uint32_t i = 0; i < pl->field_count; i++) {
        const log_field *f = &pl->fields[i];
        bytes += f->val_len;
        longest = f->val_len > longest ? f->val_len : longest;
        parse_note_severity(&infer, f->key, f->key_len);
        for (uint32_t j = 0; j < f->key_len; j++)
            names = (names ^ (unsigned char)f->key[j]) * 1099511628211u;
        names = (names ^ 256u) * 1099511628211u;
        FUZZ_ASSERT(!pl->json_in_message ||
                        (f->val >= pl->msg && f->val + f->val_len <= pl->msg + pl->msg_len),
                    "a value said to be in the message is not");
    }
    FUZZ_ASSERT(pl->json_value_bytes == bytes && pl->json_longest == longest, "wrong value sizes");
    FUZZ_ASSERT(infer.count == pl->infer.count && infer.first == pl->infer.first &&
                infer.end == pl->infer.end, "wrong range of severity names");
    unsigned slot = pl->layout_id % JSON_KEY_SETS;
    FUZZ_ASSERT(seen[slot].id != pl->layout_id || seen[slot].names == names,
                "one layout stands for different names");
    seen[slot].id    = pl->layout_id;
    seen[slot].names = names;
}

static void check_layouts(const json_parse_config *cfg, const char *data, size_t size)
{
    static arena        plain, known;
    static buf          plain_text, known_text;
    static parse_layout layout;
    static parsed_line  a, b;
    static bool         ready;
    if (!ready) {
        arena_init(&plain, 16u * 1024u);
        arena_init(&known, 16u * 1024u);
        ready = true;
    }
    memset(&layout, 0, sizeof(layout));
    for (unsigned round = 0; round < 4; round++) {
        size_t at = 0;
        for (unsigned n = 0; n < 24 && at < size; n++) {
            const char *line = data + at;
            const char *end  = memchr(line, '\n', size - at);
            size_t      len  = end ? (size_t)(end - line) : size - at;
            at += len + 1;
            arena_reset(&plain);
            arena_reset(&known);
            layout.wait = 0;
            layout.run  = round % 2 ? 15 : 0;
            if (round > 1)
                layout.unknown = 0;
            bool ok  = parse_line(&plain, &plain_text, cfg, line, len, &a);
            bool got = parse_line_cached(&known, &known_text, cfg, line, len, &b, &layout);
            FUZZ_ASSERT(ok == got && same_parse(&a, &b), "a remembered layout changes the result");
            for (uint32_t i = 0; b.keys_plain && i < b.field_count; i++)
                FUZZ_ASSERT(record_name_is_plain(b.fields[i].key, b.fields[i].key_len),
                            "a name said to be plain is not");
            if (b.layout == RECORD_KEYS_JSON && b.layout_id)
                check_verified(&b);
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static buf        rendered;
    json_parse_config cfg;
    parse_config_defaults(&cfg);

    parsed_line pl;
    parse_line(fuzz_scratch(), &rendered, &cfg, (const char *)data, size, &pl);

    sink_bool(pl.matched);
    sink_u64(pl.ts_ns);
    sink_bytes(&pl.severity, sizeof(pl.severity));
    if (pl.msg)
        sink_bytes(pl.msg, pl.msg_len);

    FUZZ_ASSERT(pl.field_count <= PARSE_MAX_FIELDS,
                "more fields than the array they live in");
    FUZZ_ASSERT(pl.field_count <= cfg.max_fields, "more fields than max_fields allows");
    for (uint32_t i = 0; i < pl.field_count; i++) {
        sink_bytes(pl.fields[i].key, pl.fields[i].key_len);
        sink_bytes(pl.fields[i].val, pl.fields[i].val_len);
        FUZZ_ASSERT(pl.fields[i].val_len <= cfg.max_field_bytes + 8,
                    "a lifted field is longer than max_field_bytes allows");
    }

    parse_config_index(&cfg);
    cfg.lift_nulls = size & 1;
    check_layouts(&cfg, (const char *)data, size);
    return 0;
}
