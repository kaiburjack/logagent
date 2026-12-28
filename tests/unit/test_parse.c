#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "parse.h"
#include "suites.h"
#include "test.h"

static arena             g_arena;
static buf               g_rendered;
static json_parse_config g_cfg;

static void describe(buf *b, bool ok, const parsed_line *pl, const char *line)
{
    buf_reset(b);
    (void)buf_printf(b, "ok=%d matched=%d ts=%d/%llu sev=%d incomplete=%d bloom=%llx fields=%u\n",
                     ok, pl->matched, pl->has_ts, (unsigned long long)pl->ts_ns, (int)pl->severity,
                     pl->lift_incomplete, (unsigned long long)pl->key_bloom, pl->field_count);
    (void)buf_printf(b, "msg%s=", pl->msg == line ? "(the line)" : "");
    if (pl->msg)
        (void)buf_append(b, pl->msg, pl->msg_len);
    (void)buf_puts(b, "\nts member=");
    if (pl->ts_key)
        (void)buf_append(b, pl->ts_key, pl->ts_key_len);
    (void)buf_putc(b, ':');
    if (pl->ts_val)
        (void)buf_append(b, pl->ts_val, pl->ts_val_len);
    for (uint32_t i = 0; i < pl->field_count; i++) {
        (void)buf_puts(b, "\nfield ");
        (void)buf_append(b, pl->fields[i].key, pl->fields[i].key_len);
        (void)buf_putc(b, '=');
        (void)buf_append(b, pl->fields[i].val, pl->fields[i].val_len);
    }
}

static buf walked_text, indexed_text;

static bool run(const char *line, parsed_line *out)
{
    static parsed_line     walked;
    json_parse_config      cfg = g_cfg;
    cfg.indexed                = false;
    bool ok = parse_line(&g_arena, &g_rendered, &cfg, line, strlen(line), &walked);
    describe(&walked_text, ok, &walked, line);

    parse_config_index(&cfg);
    ok = parse_line(&g_arena, &g_rendered, &cfg, line, strlen(line), out);
    describe(&indexed_text, ok, out, line);
    if (indexed_text.len != walked_text.len ||
        memcmp(indexed_text.p, walked_text.p, walked_text.len) != 0)
        test_failf(__FILE__, __LINE__, "indexed and walked parses differ:\n%.*s\n--- against ---\n%.*s",
                   (int)indexed_text.len, indexed_text.p, (int)walked_text.len, walked_text.p);
    return ok;
}

static const log_field *field(const parsed_line *pl, const char *key)
{
    size_t n = strlen(key);
    for (uint32_t i = 0; i < pl->field_count; i++) {
        if (pl->fields[i].key_len == n && memcmp(pl->fields[i].key, key, n) == 0)
            return &pl->fields[i];
    }
    return nullptr;
}

static void check_field(const parsed_line *pl, const char *key, const char *want)
{
    const log_field *f = field(pl, key);
    CHECK(f != nullptr);
    if (f)
        CHECK_MEM(f->val, f->val_len, want);
}

static void setup(void)
{
    parse_config_defaults(&g_cfg);
}

static void test_filter_bit_of_a_written_name(void)
{
    CHECK_U64(key_name_bit("c"), key_bloom_bit("c", 1));
    CHECK_U64(key_name_bit("db"), key_bloom_bit("db", 2));
    CHECK_U64(key_name_bit("user_agent"), key_bloom_bit("user_agent", 10));
}

static void test_plain_line_untouched(void)
{
    setup();
    parsed_line pl;
    CHECK(!run("just a log line", &pl));
    CHECK(!pl.matched);
    CHECK(pl.msg == nullptr);
    CHECK_U64(pl.msg_len, 0);
    CHECK(!pl.has_ts);
    CHECK(pl.severity == LOG_SEV_UNKNOWN);
    CHECK_U64(pl.field_count, 0);
}

static void test_not_an_object(void)
{
    setup();
    parsed_line pl;
    CHECK(!run("[1,2,3]", &pl));
    CHECK(!pl.matched);
    CHECK(!run("{broken", &pl));
    CHECK(pl.msg == nullptr);
}

static void test_lifts_message_severity_time(void)
{
    setup();
    parsed_line pl;
    CHECK(run("{\"time\":\"2026-08-21T09:00:00Z\",\"level\":\"warn\",\"msg\":\"disk full\"}",
              &pl));
    CHECK(pl.matched);
    CHECK_MEM(pl.msg, pl.msg_len, "disk full");
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(pl.has_ts);
    CHECK_U64(pl.ts_ns, 1787302800000000000ULL);
    CHECK_U64(pl.field_count, 0);
}

static void test_names_the_member_the_time_came_from(void)
{
    setup();
    parsed_line pl;
    CHECK(run("{\"t\":3,\"msg\":\"x\"}", &pl));
    CHECK(pl.has_ts);
    CHECK_U64(pl.ts_ns, 3000000000ULL);
    CHECK(pl.ts_key != nullptr && pl.ts_val != nullptr);
    if (pl.ts_key && pl.ts_val) {
        CHECK_MEM(pl.ts_key, pl.ts_key_len, "t");
        CHECK_MEM(pl.ts_val, pl.ts_val_len, "3");
    }

    CHECK(run("{\"ts\":\"2026-08-21T09:00:00Z\",\"time\":\"2026-08-21T10:00:00Z\"}", &pl));
    CHECK(pl.ts_key != nullptr && pl.ts_val != nullptr);
    if (pl.ts_key && pl.ts_val) {
        CHECK_MEM(pl.ts_key, pl.ts_key_len, "time");
        CHECK_MEM(pl.ts_val, pl.ts_val_len, "2026-08-21T10:00:00Z");
    }

    CHECK(run("{\"msg\":\"no time\"}", &pl));
    CHECK(!pl.has_ts);
    CHECK(pl.ts_key == nullptr);
}

static void test_key_priority(void)
{
    setup();
    parsed_line pl;
    CHECK(run("{\"message\":\"second choice\",\"msg\":\"first choice\"}", &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "first choice");
    CHECK_U64(pl.field_count, 1);
    check_field(&pl, "message", "second choice");
}

static void test_numeric_timestamps(void)
{
    setup();
    parsed_line pl;

    CHECK(run("{\"ts\":1755766800}", &pl));
    CHECK(pl.has_ts && pl.ts_ns == 1755766800000000000ULL);

    CHECK(run("{\"ts\":1755766800123}", &pl));
    CHECK(pl.has_ts && pl.ts_ns == 1755766800123000000ULL);

    CHECK(run("{\"ts\":1755766800123456}", &pl));
    CHECK(pl.has_ts && pl.ts_ns == 1755766800123456000ULL);

    CHECK(run("{\"ts\":1755766800123456789}", &pl));
    CHECK(pl.has_ts && pl.ts_ns == 1755766800123456789ULL);

    CHECK(run("{\"ts\":1755766800.5}", &pl));
    CHECK(pl.has_ts && pl.ts_ns == 1755766800500000000ULL);

    CHECK(run("{\"ts\":\"1755766800\"}", &pl));
    CHECK(pl.has_ts && pl.ts_ns == 1755766800000000000ULL);
    CHECK(run("{\"ts\":\"1755766800123456789\"}", &pl));
    CHECK(pl.has_ts && pl.ts_ns == 1755766800123456789ULL);
    CHECK(run("{\"ts\":\"2026-08-21T09:00:00.123456789Z\"}", &pl));
    CHECK(pl.has_ts);
    CHECK(run("{\"ts\":\"yesterday\"}", &pl));
    CHECK(!pl.has_ts);

    CHECK(run("{\"ts\":-1}", &pl));
    CHECK(!pl.has_ts);

    CHECK(run("{\"ts\":6.6e86}", &pl));
    CHECK(!pl.has_ts);

    CHECK(run("{\"ts\":1e300}", &pl));
    CHECK(!pl.has_ts);

    CHECK(run("{\"ts\":18446744073}", &pl));
    CHECK(pl.has_ts);

    CHECK(run("{\"ts\":1.9e19}", &pl));
    CHECK(!pl.has_ts);
}

static void check_decimal_timestamp(const char *text)
{
    const char *dot = strchr(text, '.');
    uint64_t    ns  = 0;
    bool        valid;
    if (dot && dot > text && !strpbrk(text, "-eE")) {
        size_t whole = (size_t)(dot - text);
        size_t shift = whole <= 11 ? 9 : whole <= 14 ? 6 : whole <= 17 ? 3 : 0;
        char   digits[64];
        int    n = snprintf(digits, sizeof(digits), "%.*s%.*s", (int)whole, text, (int)shift, dot + 1);
        for (size_t have = strlen(dot + 1); have < shift; have++)
            digits[n++] = '0';
        digits[n] = '\0';
        errno     = 0;
        ns        = strtoull(digits, nullptr, 10);
        valid     = ns > 0 && errno == 0;
    } else {
        double d   = strtod(text, nullptr);
        double was = d < 1e11 ? d * 1e9 : d < 1e14 ? d * 1e6 : d < 1e17 ? d * 1e3 : d;
        valid      = was >= 1 && was < 18446744073709551616.0;
        ns         = valid ? (uint64_t)was : 0;
    }
    char line[128];
    snprintf(line, sizeof(line), "{\"ts\":%s,\"msg\":\"event\"}", text);
    parsed_line pl;
    CHECK(run(line, &pl));
    if (pl.has_ts != valid)
        test_failf(__FILE__, __LINE__, "unexpected timestamp presence for %s", text);
    if (valid)
        CHECK_U64(pl.ts_ns, ns);
}

static void test_fractional_timestamps(void)
{
    setup();
    static const char *const CASES[] = {
        "0.0", "-0.0", "-1.2345", "0.000000001", "0.0000000001", "1.25e+9",
        "1.234567890123456789e9", "1755766800.123456789", "1755766800.999999999",
        "9007199.254740991", "9007199.254740992", "9007199.254740993",
        "9999999999.999999999", "18446744073.7095516", "18446744073.709552",
        "1755766800123.123456", "1755766800123456.789", "1755766800123456789.0",
        "4503599627370495.25", "4503599627370495.75", "4503599627370496.5",
        "9007199254740991.5", "999999999999999999.9", "18446744073709551616",
    };
    for (size_t i = 0; i < _Countof(CASES); i++)
        check_decimal_timestamp(CASES[i]);

    // Vary the precision either side of powers of two, where the
    // spacing between adjacent floating-point values changes.
    for (unsigned bit = 23; bit <= 52; bit++) {
        for (int delta = -1; delta <= 1; delta++) {
            long long whole = (1LL << bit) + delta;
            for (int digits = 1; digits <= 9; digits++) {
                char text[64];
                snprintf(text, sizeof(text), "%lld.%.*s", whole, digits, "123456789");
                check_decimal_timestamp(text);
                snprintf(text, sizeof(text), "%lld.%.*s", whole, digits, "999999999");
                check_decimal_timestamp(text);
            }
        }
    }
}

static void test_numeric_timestamp_overflow(void)
{
    setup();
    parsed_line pl;

    CHECK(run("{\"ts\":99999999999}", &pl));
    CHECK(!pl.has_ts);

    CHECK(run("{\"ts\":99999999999999}", &pl));
    CHECK(!pl.has_ts);

    CHECK(run("{\"ts\":99999999999999999}", &pl));
    CHECK(!pl.has_ts);

    CHECK(run("{\"ts\":18446744073}", &pl));
    CHECK(pl.has_ts && pl.ts_ns == UINT64_C(18446744073000000000));

    CHECK(run("{\"ts\":9223372036854775807}", &pl));
    CHECK(pl.has_ts && pl.ts_ns == UINT64_C(9223372036854775807));
}

static void test_severity_spellings(void)
{
    setup();
    parsed_line pl;

    static const struct {
        const char  *doc;
        log_severity want;
    } CASES[] = {
        { "{\"level\":\"INFO\"}", LOG_SEV_INFO },
        { "{\"level\":\"Warning\"}", LOG_SEV_WARN },
        { "{\"level\":\"err\"}", LOG_SEV_ERROR },
        { "{\"level\":\"panic\"}", LOG_SEV_FATAL },
        { "{\"level\":\"trace\"}", LOG_SEV_TRACE },
        { "{\"level\":3}", LOG_SEV_ERROR },
        { "{\"level\":30}", LOG_SEV_INFO },
        { "{\"level\":50}", LOG_SEV_ERROR },
        { "{\"level\":500}", LOG_SEV_ERROR },
        { "{\"severity\":\"CRITICAL\"}", LOG_SEV_FATAL },
    };

    for (size_t i = 0; i < _Countof(CASES); i++) {
        CHECK(run(CASES[i].doc, &pl));
        CHECK(pl.severity == CASES[i].want);
    }

    CHECK(run("{\"level\":\"purple\"}", &pl));
    CHECK(pl.severity == LOG_SEV_UNKNOWN);
    CHECK_U64(pl.field_count, 1);
    check_field(&pl, "level", "purple");
}

static void test_field_lifting(void)
{
    setup();
    parsed_line pl;
    CHECK(run("{\"msg\":\"hi\",\"user\":\"ada\",\"count\":42,\"ok\":true,\"nil\":null,"
              "\"nested\":{\"a\":1},\"list\":[1,2]}",
              &pl));
    CHECK_U64(pl.field_count, 5);

    check_field(&pl, "user", "ada");
    check_field(&pl, "count", "42");
    check_field(&pl, "ok", "true");
    CHECK(field(&pl, "nil") == nullptr);
    check_field(&pl, "nested", "{\"a\":1}");
    check_field(&pl, "list", "[1,2]");
}

static void test_lift_nulls(void)
{
    setup();
    parsed_line pl;
    const char *doc = "{\"msg\":\"hi\",\"a\":null,\"b\":1,\"c\":\"null\"}";

    CHECK(run(doc, &pl));
    CHECK_U64(pl.field_count, 2);
    CHECK(field(&pl, "a") == nullptr);
    check_field(&pl, "b", "1");
    check_field(&pl, "c", "null");

    g_cfg.lift_nulls = true;
    CHECK(run(doc, &pl));
    CHECK_U64(pl.field_count, 3);
    check_field(&pl, "a", "null");
    check_field(&pl, "b", "1");
    check_field(&pl, "c", "null");
    g_cfg.lift_nulls = false;
}

static void test_duplicate_keys_lift_once(void)
{
    setup();
    parsed_line pl;
    CHECK(run("{\"msg\":\"hi\",\"a\":\"1\",\"a\":\"2\"}", &pl));
    CHECK_U64(pl.field_count, 1);
    check_field(&pl, "a", "1");
}

static void test_field_limits(void)
{
    setup();
    g_cfg.max_fields = 2;

    parsed_line pl;
    CHECK(run("{\"a\":1,\"b\":2,\"c\":3,\"d\":4}", &pl));
    CHECK_U64(pl.field_count, 2);
    check_field(&pl, "a", "1");
    check_field(&pl, "b", "2");
    CHECK(field(&pl, "c") == nullptr);

    setup();
    g_cfg.max_field_bytes = 8;
    CHECK(run("{\"k\":\"0123456789abcdef\"}", &pl));
    check_field(&pl, "k", "01234...");

    setup();
    g_cfg.max_field_bytes = 6;
    CHECK(run("{\"k\":\"a\\u00e9\\u00e9\\u00e9\"}", &pl));
    const log_field *f = field(&pl, "k");
    CHECK(f != nullptr);
    if (f) {
        CHECK_MEM(f->val, f->val_len, "a\xC3\xA9...");
    }
}

static void test_says_when_the_fields_are_not_the_whole_line(void)
{
    static const struct {
        const char *line;
        uint32_t    max_fields;
        size_t      max_field_bytes;
        bool        incomplete;
    } t[] = {
        { "{\"a\":\"1\",\"b\":{\"c\":2},\"msg\":\"m\",\"level\":\"info\",\"time\":3}", 0, 0, false },
        { "{\"a\":\"1\",\"n\":null}", 0, 0, false },
        { "{\"a\":\"1\",\"b\":\"2\",\"c\":\"3\"}", 2, 0, true },
        { "{\"a\":\"1\",\"b\":\"2\",\"msg\":\"m\"}", 2, 0, false },
        { "{\"a\":\"1\",\"b\":\"2\",\"n\":null}", 2, 0, false },
        { "{\"k\":\"0123456789abcdef\"}", 0, 8, true },
        { "{\"k\":{\"deep\":\"0123456789\"}}", 0, 8, true },
        { "{\"a\":\"1\",\"a\":\"2\"}", 0, 0, true },
        { "{\"\":\"1\"}", 0, 0, true },
        { "{\"msg\":\"m\",\"message\":\"n\"}", 0, 0, false },
        { "{\"time\":\"yesterday\",\"a\":\"1\"}", 0, 0, false },
        { "{\"level\":\"loud\",\"a\":\"1\"}", 0, 0, false },
        { "{\"message\":\"n\",\"a\":\"1\",\"b\":\"2\",\"msg\":\"m\"}", 2, 0, true },
        { "{\"a\":\"1\",\"b\":\"2\",\"msg\":\"m\",\"message\":\"n\"}", 2, 0, true },
        { "{\"message\":\"0123456789abcdef\",\"msg\":\"m\"}", 0, 8, true },
        { "{\"msg\":\"m\",\"msg\":\"n\",\"msg\":\"o\"}", 0, 0, true },
        { "{\"msg\":null,\"message\":\"m\",\"time\":null}", 0, 0, false },
    };
    for (size_t i = 0; i < _Countof(t); i++) {
        setup();
        if (t[i].max_fields)
            g_cfg.max_fields = t[i].max_fields;
        if (t[i].max_field_bytes)
            g_cfg.max_field_bytes = t[i].max_field_bytes;
        parsed_line pl;
        CHECK(run(t[i].line, &pl));
        if (pl.lift_incomplete != t[i].incomplete)
            test_failf(__FILE__, __LINE__, "%s: incomplete %d, want %d", t[i].line,
                       pl.lift_incomplete, t[i].incomplete);
    }

    setup();
    char long_key[300];
    int  n = snprintf(long_key, sizeof(long_key), "{\"");
    memset(long_key + n, 'k', 200);
    snprintf(long_key + n + 200, sizeof(long_key) - (size_t)n - 200, "\":\"v\",\"a\":\"1\"}");
    parsed_line pl;
    CHECK(run(long_key, &pl));
    CHECK(pl.lift_incomplete);
}

static void test_disabled_and_oversized(void)
{
    setup();
    g_cfg.enabled = false;
    parsed_line pl;
    CHECK(!run("{\"msg\":\"hi\"}", &pl));
    CHECK(!pl.matched);
    CHECK(pl.msg == nullptr);

    setup();
    g_cfg.max_line_bytes = 4;
    CHECK(!run("{\"msg\":\"hi\"}", &pl));
    CHECK(!pl.matched);

    setup();
    g_cfg.lift_fields = false;
    CHECK(run("{\"msg\":\"hi\",\"user\":\"ada\"}", &pl));
    CHECK(pl.matched);
    CHECK_MEM(pl.msg, pl.msg_len, "hi");
    CHECK_U64(pl.field_count, 0);

    static const char again[] = "{\"msg\":\"hi\",\"user\":\"ada\"}";
    parse_config_index(&g_cfg);
    parse_layout layout = { 0 };
    for (unsigned i = 0; i < 80; i++) {
        g_cfg.lift_fields = i >= 40 && i < 60;
        CHECK(parse_line_cached(&g_arena, &g_rendered, &g_cfg, again, strlen(again), &pl, &layout));
        CHECK_MEM(pl.msg, pl.msg_len, "hi");
        CHECK_U64(pl.field_count, g_cfg.lift_fields);
    }
    setup();
}

static void test_declining_still_resets_the_scratch(void)
{
    setup();
    parsed_line pl;
    CHECK(run("{\"msg\":\"hi\"}", &pl));
    size_t base = arena_bytes(&g_arena);
    CHECK(base > 0);

    CHECK(arena_alloc(&g_arena, 256 * 1024) != nullptr);
    CHECK(arena_bytes(&g_arena) > base);
    g_cfg.enabled = false;
    CHECK(!run("{\"msg\":\"hi\"}", &pl));
    CHECK_U64(arena_bytes(&g_arena), base);

    setup();
    CHECK(arena_alloc(&g_arena, 256 * 1024) != nullptr);
    CHECK(arena_bytes(&g_arena) > base);
    g_cfg.max_line_bytes = 4;
    CHECK(!run("{\"msg\":\"hi\"}", &pl));
    CHECK_U64(arena_bytes(&g_arena), base);
}

static void test_wrong_typed_keys(void)
{
    setup();
    parsed_line pl;
    CHECK(run("{\"msg\":{\"a\":1},\"x\":1}", &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "{\"msg\":{\"a\":1},\"x\":1}");
    check_field(&pl, "msg", "{\"a\":1}");
    check_field(&pl, "x", "1");
}

static void test_custom_keys(void)
{
    setup();
    g_cfg.message_key_count  = 0;
    g_cfg.severity_key_count = 0;
    g_cfg.time_key_count     = 0;
    g_cfg.message_keys[g_cfg.message_key_count++]   = "text";
    g_cfg.severity_keys[g_cfg.severity_key_count++] = "prio";
    g_cfg.time_keys[g_cfg.time_key_count++]         = "at";

    parsed_line pl;
    CHECK(run("{\"at\":1755766800,\"prio\":\"error\",\"text\":\"boom\",\"msg\":\"decoy\"}", &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "boom");
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(pl.has_ts);
    check_field(&pl, "msg", "decoy");
}

static void check_layout_names(const parsed_line *pl)
{
    static struct {
        uint64_t id;
        size_t   len;
        char     names[2048];
    } seen[JSON_KEY_SETS];
    buf names = BUF_INIT;
    for (uint32_t i = 0; i < pl->field_count; i++) {
        MUST_OK(buf_append(&names, pl->fields[i].key, pl->fields[i].key_len));
        MUST_OK(buf_putc(&names, '\n'));
    }
    const char *text = names.p ? names.p : "";
    unsigned    slot = pl->layout_id % JSON_KEY_SETS;
    CHECK(names.len <= sizeof(seen[0].names));
    if (seen[slot].id == pl->layout_id)
        CHECK(names.len == seen[slot].len && !memcmp(text, seen[slot].names, names.len));
    seen[slot].id  = pl->layout_id;
    seen[slot].len = names.len;
    memcpy(seen[slot].names, text, names.len);
    buf_free(&names);
}

static void check_cached_n(parse_layout *layout, const char *line, size_t len)
{
    parsed_line pl;
    bool ok = parse_line(&g_arena, &g_rendered, &g_cfg, line, len, &pl);
    describe(&walked_text, ok, &pl, line);
    ok = parse_line_cached(&g_arena, &g_rendered, &g_cfg, line, len, &pl, layout);
    describe(&indexed_text, ok, &pl, line);
    if (indexed_text.len != walked_text.len ||
        memcmp(indexed_text.p, walked_text.p, walked_text.len) != 0)
        test_failf(__FILE__, __LINE__, "cached parse differs for %.*s", (int)len, line);
    if (pl.layout_id) {
        size_t bytes = 0, longest = 0;
        for (uint32_t i = 0; i < pl.field_count; i++) {
            size_t n = pl.fields[i].val_len;
            bytes += n;
            if (n > longest)
                longest = n;
        }
        CHECK_U64(pl.json_value_bytes, bytes);
        CHECK_U64(pl.json_longest, longest);
        check_layout_names(&pl);
    }
    for (uint32_t i = 0; pl.json_in_message && i < pl.field_count; i++) {
        const log_field *f = &pl.fields[i];
        CHECK(f->val >= pl.msg && f->val + f->val_len <= pl.msg + pl.msg_len);
    }
    if (pl.keys_plain)
        for (uint32_t i = 0; i < pl.field_count; i++)
            CHECK(record_name_is_plain(pl.fields[i].key, pl.fields[i].key_len));
}

static void check_cached(parse_layout *layout, const char *line)
{
    check_cached_n(layout, line, strlen(line));
}

static known_layout layout_in_use(const parse_layout *layout)
{
    return layout->known[layout->start];
}

static uint32_t columns_in_use(const parse_layout *layout)
{
    return layout->keys.set[layout->start].count;
}

static uint64_t cached_id(parse_layout *layout, const char *line)
{
    parsed_line pl;
    check_cached(layout, line);
    CHECK(parse_line_cached(&g_arena, &g_rendered, &g_cfg, line, strlen(line), &pl, layout));
    return pl.layout_id;
}

static void test_json_positions(void)
{
    setup();
    g_cfg.lift_nulls = true;
    parse_config_index(&g_cfg);
    static const char *const rows[] = {
        ("{\"msg\":\"a b\",\"level\":\"info\",\"x\":-12.34e+05,\"flag\":true,\"status\":403,"
         "\"empty\":\"\",\"id\":0,\"n\":null,\"ts\":1736400000}"),
        "{\"time\":\"2026-01-02T03:04:05Z\",\"request\":\"/api/v1\",\"k\":false,\"a\":-0,\"b\":1E-3}",
        "{\"a.b\":\"z\",\"level\":30,\"ts\":1750000000123456789,\"sequence\":10000000000000000000}",
        " \t{ \"msg\" : \"one\", \n\"time\": 123,\t\"status\" : 201, \"ok\": true, \"task\": null }\r\n",
    };
    static const unsigned char values[] = {
        0, 1, '\t', '\n', 31, ' ', '!', '"', '\\', ':', ',', '}', '.', '-', '+',
        '/', '0', '1', '9', 'E', 'e', 'x', 127, 128, 255,
    };
    for (size_t r = 0; r < _Countof(rows); r++) {
        const char *row = rows[r];
        size_t len = strlen(row);
        char line[256];
        CHECK(len < sizeof(line));
        if (len >= sizeof(line))
            continue;
        memcpy(line, row, len);
        parse_layout layout = { 0 };
        for (unsigned i = 0; i < 20; i++)
            check_cached(&layout, row);
        CHECK(layout_in_use(&layout).id && columns_in_use(&layout));
        // Restore the hot layout between changes. All strings, syntax,
        // timestamps and numbers must agree with the general scanner.
        for (size_t i = 0; i < len; i++) {
            for (size_t j = 0; j < _Countof(values); j++) {
                parsed_line pl;
                CHECK(parse_line_cached(&g_arena, &g_rendered, &g_cfg, row, len, &pl, &layout));
                CHECK_U64(pl.layout_id, layout_in_use(&layout).id);
                parse_layout changed = layout;
                line[i] = (char)values[j];
                check_cached_n(&changed, line, len);
            }
            line[i] = row[i];
        }
    }
    setup();
}

static void test_skipped_null_columns(void)
{
    setup();
    parse_config_index(&g_cfg);
    static const char row[] =
        "{\"msg\": \"one\", \"task\": null, \"status\": 202, \"ok\": true, \"reason\": null}";
    parse_layout hot = { 0 };
    check_cached(&hot, row);
    CHECK(layout_in_use(&hot).id && columns_in_use(&hot) == 3);
    CHECK(hot.keys.set[hot.start].skips_null);
    CHECK_U64(layout_in_use(&hot).infer.count, 2);
    CHECK_U64(layout_in_use(&hot).infer.first, 0);
    CHECK_U64(layout_in_use(&hot).infer.end, 1);
    static const char other[] =
        "{\"msg\": \"long\", \"task\": null, \"status\": 500, \"ok\": true, \"reason\": null}";
    for (unsigned i = 0; i < 20; i++) {
        check_cached(&hot, other);
        parsed_line pl;
        CHECK(parse_line_cached(&g_arena, &g_rendered, &g_cfg, row, sizeof(row) - 1, &pl, &hot));
        CHECK_U64(pl.layout_id, layout_in_use(&hot).id);
        CHECK_U64(pl.json_value_bytes, 7);
        CHECK_U64(pl.field_count, 2);
        check_field(&pl, "status", "202");
        check_field(&pl, "ok", "true");
    }

    // A skipped value can become a real field of the same width, or
    // collide with another column. Compare all results to a fresh scan.
    static const char *const next[] = {
        "{\"msg\": \"two\", \"task\": null, \"status\": 501, \"ok\": true, \"reason\": null}",
        "{\"msg\": \"two\", \"status\": 501, \"ok\": true, \"reason\": null}",
        "{\"msg\": \"long\", \"task\": null, \"status\": 501, \"ok\": true}",
        "{\"msg\": \"long\", \"task\": null, \"status\": 501, \"ok\": true, \"reason\": nulx}",
        "{\"msg\": \"two\", \"task\": true, \"status\": 501, \"ok\": true, \"reason\": null}",
        "{\"msg\": \"two\", \"task\": null, \"status\": 501, \"ok\": true, \"reason\": 1000}",
        "{\"msg\": \"two\", \"task\": null, \"status\": 501, \"ok\": true, \"status\": 1000}",
        "{\"msg\": \"two\", \"task\": null, \"status\": 501, \"ok\": true, \"status\": null}",
        "{\"msg\": \"two\", \"task\": null, \"status\": 501, \"ok\": true, \"reason\": nulx}",
    };
    for (size_t i = 0; i < _Countof(next); i++) {
        parse_layout layout = hot;
        check_cached(&layout, row);
        check_cached(&layout, next[i]);
    }
    g_cfg.lift_nulls = true;
    for (unsigned i = 0; i < 40; i++)
        check_cached(&hot, row);
    CHECK(layout_in_use(&hot).id && columns_in_use(&hot) == 5);
    g_cfg.lift_nulls = false;
    for (unsigned i = 0; i < 40; i++)
        check_cached(&hot, row);
    CHECK_U64(hot.keys.count, 2);
    CHECK_U64(columns_in_use(&hot), 3);
    setup();
}

static void test_json_position_limits(void)
{
    setup();
    parse_config_index(&g_cfg);
    g_cfg.lift_nulls = true;
    const char *row = "{\"msg\":\"abc\",\"status\":202,\"worker\":\"api-22\",\"reason\":null}";
    parse_layout hot = { 0 };
    for (unsigned i = 0; i < 20; i++)
        check_cached(&hot, row);
    CHECK(layout_in_use(&hot).id && columns_in_use(&hot) == 4);
    // Reuse the same role mapping with different projection limits.
    // Both the position shortcut and its key-based fallback must obey them.
    json_parse_config original = g_cfg;
    for (unsigned i = 0; i <= 4; i++) {
        parse_layout layout = hot;
        g_cfg.max_fields = i;
        check_cached(&layout, row);
    }
    g_cfg = original;
    for (unsigned i = 0; i <= 7; i++) {
        parse_layout layout = hot;
        g_cfg.max_field_bytes = i;
        check_cached(&layout, row);
    }
    g_cfg = original;
    g_cfg.lift_nulls = false;
    check_cached(&hot, row);
    setup();
}

static void test_json_position_boundaries(void)
{
    setup();
    parse_config_index(&g_cfg);
    static const size_t lengths[] = { 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65,
                                      255, 256, 257, 1023, 1024, 1025 };
    for (size_t i = 0; i < _Countof(lengths); i++) {
        size_t len = lengths[i];
        char *line = malloc(len);
        CHECK(line != nullptr);
        if (!line)
            return;
        memcpy(line, "{\"msg\":\"", 8);
        memset(line + 8, 'a', len - 10);
        memcpy(line + len - 2, "\"}", 2);
        parse_layout layout = { 0 };
        for (unsigned j = 0; j < 25; j++) {
            line[len - 3] = (char)('a' + j);
            check_cached_n(&layout, line, len);
        }
        line[len - 4] = '\\';
        line[len - 3] = 'n';
        check_cached_n(&layout, line, len);
        line[len - 3] = 'x';
        check_cached_n(&layout, line, len);
        free(line);
    }
    setup();
}

static void test_verified_json_layout(void)
{
    setup();
    g_cfg.max_field_bytes = 512;
    parse_config_index(&g_cfg);
    parse_layout layout = { 0 };
    parsed_line pl;
    static const char original[] = "{\"msg\":\"one\",\"alpha\":1,\"beta\":\"ok\"}";
    static const char escaped[] = "{\"msg\":\"one\",\"alpha\":22,\"beta\":\"a\\nb\"}";
    static const char changed[] = "{\"msg\":\"one\",\"alpha\":1,\"token\":\"x\"}";
    static const char duplicate[] = "{\"msg\":\"one\",\"alpha\":1,\"alpha\":2}";

    check_cached(&layout, original);
    uint64_t id = layout_in_use(&layout).id;
    CHECK(id != 0);
    for (unsigned i = 0; i < 2; i++) {
        const char *line = i ? changed : escaped;
        CHECK(parse_line_cached(&g_arena, &g_rendered, &g_cfg, line, strlen(line), &pl, &layout));
        CHECK_U64(pl.field_count, 2);
        CHECK_U64(pl.layout_id, i ? 0 : id);
        if (!i) {
            CHECK(pl.layout == RECORD_KEYS_JSON);
            CHECK_U64(pl.json_value_bytes, 5);
            CHECK_U64(pl.json_longest, 3);
            check_field(&pl, "beta", "a\nb");
        } else {
            CHECK(pl.layout == RECORD_KEYS_DYNAMIC);
            check_field(&pl, "token", "x");
        }
    }

    // Only sizes that fit in a one-byte field length qualify. Counts must
    // be based on the current decoded values, including embedded NULs.
    static const unsigned widths[] = { 0, 1, 254, 255, 256, 511, 2 };
    for (size_t i = 0; i < _Countof(widths); i++) {
        char line[640];
        unsigned n = widths[i];
        char pad[512];
        memset(pad, 'v', n);
        pad[n] = 0;
        int len = snprintf(line, sizeof(line),
                           "{\"msg\":\"two\",\"alpha\":\"\\u0000\",\"beta\":\"%s\"}",
                           pad);
        CHECK(len > 0 && (size_t)len < sizeof(line));
        CHECK(parse_line_cached(&g_arena, &g_rendered, &g_cfg, line, (size_t)len, &pl, &layout));
        CHECK_U64(pl.layout_id, n > UINT8_MAX ? 0 : id);
        if (n <= UINT8_MAX) {
            CHECK_U64(pl.json_value_bytes, 1 + n);
            CHECK_U64(pl.json_longest, n ? n : 1);
        }
    }

    for (unsigned i = 0; i < 100; i++)
        CHECK_U64(cached_id(&layout, duplicate), 0);
    CHECK_U64(layout.keys.count, 1);
    layout.wait = 0;
    check_cached(&layout, changed);
    uint64_t next = layout_in_use(&layout).id;
    CHECK(next && next != id);
    CHECK_U64(cached_id(&layout, changed), next);
    CHECK_U64(cached_id(&layout, original), id);

    // Every fallback must forget an earlier verified identity, including
    // a failure after the scanner already matched all the key prefixes.
    static const char *const miss[] = {
        "plain", "{", "{}", "{\"msg\":\"one\",\"alpha\":1,\"token\":false} trailing"
    };
    for (size_t i = 0; i < _Countof(miss); i++) {
        pl.layout_id = id;
        (void)parse_line_cached(&g_arena, &g_rendered, &g_cfg, miss[i], strlen(miss[i]),
                                &pl, &layout);
        CHECK_U64(pl.layout_id, 0);
    }
}

static void test_repeated_json_keys(void)
{
    setup();
    g_cfg.max_field_bytes = 8;
    parse_config_index(&g_cfg);
    static const char first[] = "{\"level\":\"info\",\"msg\":\"first\",\"t\":1,\"key\":1}";
    static const char *const next[] = {
        "{\"level\":\"WaRn\",\"msg\":\"second\",\"t\":2,\"key\":\"changed\"}",
        "{\"level\":3,\"msg\":\"escaped\\nmessage\",\"t\":\"3\",\"k\\u0065y\":true}",
        "{\"level\":\"err\",\"msg\":\"x\",\"t\":0,\"key\":1}",
        "{\"level\":\"nope\",\"msg\":\"x\",\"t\":3,\"key\":1}",
        "{\"level\":\"err\",\"msg\":false,\"t\":3,\"key\":1}",
        "{\"level\":\"err\",\"msg\":\"x\",\"t\":3,\"key\":null}",
        "{\"level\":\"err\",\"msg\":\"x\",\"t\":3,\"key\":{\"n\":1}}",
        "{\"level\":\"err\",\"msg\":\"x\",\"t\":3,\"key\":\"oversized\"}",
        "{\"level\":\"err\",\"msg\":\"x\",\"t\":3,\"k.y\":2}",
        "{\"level\":\"err\",\"msg\":\"x\",\"t\":3,\"msg\":\"y\"}",
        "{\"msg\":\"x\",\"level\":\"warn\",\"key\":3,\"t\":4}",
        "{\"msg\":\"x\"}",
        "{\"level\":\"err\",\"msg\":\"x\",\"t\":3,\"key\":1} trailing",
    };
    for (size_t i = 0; i < _Countof(next); i++) {
        parse_layout layout = { 0 };
        check_cached(&layout, first);
        uint64_t id = cached_id(&layout, first);
        CHECK(id && columns_in_use(&layout) == 4 && layout_in_use(&layout).plain);
        for (unsigned again = 0; again < 20; again++)
            check_cached(&layout, next[i]);
        CHECK_U64(cached_id(&layout, first), id);
    }

    parse_layout layout = { 0 };
    CHECK(cached_id(&layout, "{\"a\":1,\"b\":2}") != 0);
    CHECK(cached_id(&layout, "{\"a\":3,\"b\":4}") != 0);
    for (unsigned i = 0; i < 100; i++)
        CHECK_U64(cached_id(&layout, "{\"a\":3,\"a\":4}"), 0);
    CHECK_U64(layout.keys.count, 1);
    for (unsigned i = 0; i < 20; i++)
        check_cached(&layout, "{\"a.b\":3,\"c\":4}");
    CHECK(columns_in_use(&layout) == 2 && !layout_in_use(&layout).plain);
    CHECK_U64(layout.keys.count, 2);

    setup();
    g_cfg.message_keys[0] = "level";
    parse_config_index(&g_cfg);
    layout = (parse_layout){ 0 };
    for (unsigned i = 0; i < 100; i++)
        CHECK_U64(cached_id(&layout, "{\"level\":\"info\",\"x\":1}"), 0);
    CHECK_U64(layout.keys.count, 0);
    setup();
}

static void test_json_prefix_fallback(void)
{
    setup();
    parse_config_index(&g_cfg);
    for (int len = 1; len <= 32; len++) {
        char line[64];
        snprintf(line, sizeof(line), "{\"%.*s\":1}", len, "abcdefghijklmnopqrstuvwxyz012345");
        parse_layout known = { 0 };
        check_cached(&known, line);
        CHECK(cached_id(&known, line) != 0);
        for (int i = 0; i < len; i++) {
            parse_layout changed = known;
            char save = line[i + 2];
            line[i + 2] = 'X';
            CHECK_U64(cached_id(&changed, line), 0);
            line[i + 2] = save;
        }
    }

    static const char first[] = "{\"level\":\"info\",\"msg\":\"ok\",\"a\":1}";
    static const struct { const char *line; bool known; } next[] = {
        { " \t{\"level\":\"warn\",\"msg\":\"test\",\"a\":2} \n", true },
        { "{\"level\": \"info\", \"msg\":\"ok\",\"a\":1}", false },
        { "{\"level\":\"info\",\"msg\" :\"ok\",\"a\":1}", true },
        { "{\"level\":\"info\",\"msg\":\"ok\",\"a\":1,\"b\":2}", false },
        { "{\"level\":\"info\",\"msg\":\"a\\tb\",\"a\":-1.25e-2}", true },
        { "{\"level\":\"info\",\"msg\":\"ok\",\"a\":[1,2],\"b\":true}", false },
        { "{\"level\":\"info\",\"msg\":\"ok\",\"a\":01}", false },
        { "{\"level\":\"info\",\"msg\":\"ok\",\"a\":}", false },
        { "{\"level\":\"info\",\"msg\":\"ok\" \"a\":1}", false },
        { "{\"level\":\"info\",\"msg\":\"ok\",\"a\":1,}", false },
        { "{\"level\":\"info\",\"msg\":\"unfinished", false },
        { "{\"level\":\"info\",\"msg\":", false },
        { "{\"level\":\"info\",\"msg\":\"ok\",\"a\":1", false },
    };
    for (size_t i = 0; i < _Countof(next); i++) {
        parse_layout layout = { 0 };
        check_cached(&layout, first);
        CHECK_U64(columns_in_use(&layout), 3);
        parsed_line pl;
        check_cached(&layout, next[i].line);
        (void)parse_line_cached(&g_arena, &g_rendered, &g_cfg, next[i].line,
                                strlen(next[i].line), &pl, &layout);
        CHECK_U64(pl.layout_id, next[i].known ? layout_in_use(&layout).id : 0);
        CHECK_U64(cached_id(&layout, first), layout_in_use(&layout).id);
    }

    static const char *const escaped[] = { "{\"a\\\"b\":1}", "{\"a\\\\b\":2}", "{\"a\\tb\":3}" };
    for (size_t i = 0; i < _Countof(escaped); i++) {
        parse_layout layout = { 0 };
        for (unsigned j = 0; j < 100; j++)
            CHECK_U64(cached_id(&layout, escaped[i]), 0);
        CHECK_U64(layout.keys.count, 0);
    }
    setup();
}

static void fill_number(char *out, size_t cap, const char *with, int number)
{
    size_t n = 0;
    for (; *with; with++) {
        int added = *with == '#' ? snprintf(out + n, cap - n, "%d", number)
                                 : snprintf(out + n, cap - n, "%c", *with);
        CHECK(added > 0 && n + (size_t)added < cap);
        n += (size_t)added;
    }
}

static void test_rewritten_nested_values_have_layouts(void)
{
    setup();
    parse_config_index(&g_cfg);
    static const struct { const char *line, *nested; } rows[] = {
        { "{\"level\": \"INFO\", \"message\": \"m#\", \"request\": {\"id\": #, \"tls\": true}, \"y\": 2}",
          "{\"id\":#,\"tls\":true}" },
        { "{\"level\":\"info\",\"message\":\"m#\",\"request\":{\"id\":#,\"q\":\"a\\u0026b\"},\"y\":2}",
          "{\"id\":#,\"q\":\"a&b\"}" },
        { "{\"level\":\"info\",\"message\":\"m#\",\"request\":[#, \"\\u00fc\\/\"],\"y\":2}",
          "[#,\"\xc3\xbc/\"]" },
    };
    for (size_t r = 0; r < _Countof(rows); r++) {
        parse_layout layout = { 0 };
        uint64_t     id     = 0;
        for (int i = 10; i < 60; i++) {
            char line[160], want[64];
            fill_number(line, sizeof(line), rows[r].line, i);
            fill_number(want, sizeof(want), rows[r].nested, i);
            uint64_t now = cached_id(&layout, line);
            CHECK(i == 10 || (now && (i == 11 || now == id)));
            id = now;
            parsed_line pl;
            CHECK(parse_line_cached(&g_arena, &g_rendered, &g_cfg, line, strlen(line), &pl, &layout));
            CHECK(!pl.json_in_message && pl.field_count == 2);
            check_field(&pl, "request", want);
            check_field(&pl, "y", "2");
        }
        CHECK_U64(layout.keys.count, 1);
    }
    setup();
}

static void test_changing_json_fields(void)
{
    setup();
    parse_config_index(&g_cfg);
    static const char first[] = "{\"msg\":\"first\",\"x\":1,\"level\":\"info\",\"y\":2}";
    static const struct { const char *line; bool quick; } next[] = {
        { "{\"msg\":\"two\",\"user_name\":1,\"level\":\"warn\",\"y\":3}", true },
        { "{\"msg\":\"three\",\"a\":2,\"level\":\"err\",\"longer\":4}", true },
        { "{\"msg\":\"four\",\"x\":3,\"level\":\"info\",\"z\\u0031\":5}", true },
        { "{\"msg\":\"two\",\"user.name\":1,\"level\":\"warn\",\"y\":3}", false },
        { "{\"msg\":\"five\",\"x\":3,\"level\":\"info\",\"y.z\":5}", false },
        { "{\"msg\":\"dup\",\"y\":1,\"level\":\"info\",\"y\":2}", false },
        { "{\"msg\":\"dup\",\"a\":1,\"level\":\"info\",\"a\":2}", false },
        { "{\"msg\":\"dup\",\"x\":1,\"level\":\"info\",\"x\":2}", false },
        { "{\"msg\":\"time\",\"ts\":4,\"level\":\"info\",\"b\":2}", false },
        { "{\"msg\":\"sev\",\"severity\":\"warn\",\"level\":\"info\",\"b\":2}", false },
        { "{\"msg\":\"role\",\"a\":1,\"new\":\"info\",\"b\":2}", false },
        { "{\"msg\":\"empty\",\"\":1,\"level\":\"info\",\"y\":2}", false },
        { "{\"msg\":\"empty\",\"x\":1,\"\":\"info\",\"y\":2}", false },
        { "{\"\":null,\"msg\":\"empty\",\"x\":1,\"level\":\"info\",\"y\":2}", false },
        { "{\"msg\":\"null\",\"a\":null,\"level\":\"info\",\"y\":2}", false },
        { "{\"msg\":\"one bit\",\"a\":1,\"level\":\"info\",\"y\":2}", false },
        { "{\"msg\":\"object\",\"deep\":{\"b\":2},\"level\":\"info\",\"y\":2}", true },
        { "{\"msg\":\"object\",\"deep\":{\"b\": 2},\"level\":\"info\",\"y\":2}", true },
        { "{\"msg\":\"object\",\"deep\":{\"b\":\"\xff\"},\"level\":\"info\",\"y\":2}", false },
    };
    static const struct { int len; bool quick; } names[] = {
        { 64, true }, { 65, false }, { 127, false }, { 128, false }, { 129, false }, { 200, false },
    };
    CHECK(key_bloom_bit("a", 1) == key_bloom_bit("y", 1));
    for (size_t i = 0; i < _Countof(next) + _Countof(names); i++) {
        char        line[320];
        const char *text  = line;
        bool        quick = i < _Countof(next) ? next[i].quick : names[i - _Countof(next)].quick;
        if (i < _Countof(next))
            text = next[i].line;
        else
            snprintf(line, sizeof(line), "{\"msg\":\"long\",\"n%0*d\":1,\"level\":\"info\",\"y\":2}",
                     names[i - _Countof(next)].len - 1, 7);
        parse_layout layout = { 0 };
        check_cached(&layout, first);
        for (unsigned j = 0; j < 2; j++) {
            parsed_line pl;
            CHECK_U64(cached_id(&layout, text), 0);
            CHECK(parse_line_cached(&g_arena, &g_rendered, &g_cfg, text, strlen(text), &pl, &layout));
            if (pl.layout_id || pl.keys_plain != quick)
                test_failf(__FILE__, __LINE__, "%s: layout %d, keys plain %d, want 0, %d", text,
                           pl.layout_id != 0, pl.keys_plain, quick);
        }
        CHECK(layout.keys.count == 1 && columns_in_use(&layout) == 4 && layout_in_use(&layout).plain);
        for (unsigned j = 0; j < 80; j++)
            check_cached(&layout, text);
        CHECK(cached_id(&layout, first) != 0);
    }
    setup();
}

static void test_long_values_in_repeated_lines(void)
{
    setup();
    parse_config_index(&g_cfg);
    static const int widths[] = { 254, 255, 256, 257, 300, 512, 900 };
    for (size_t k = 0; k < _Countof(widths); k++) {
        parse_layout layout = { 0 };
        for (unsigned i = 0; i < 40; i++) {
            char line[1024];
            snprintf(line, sizeof(line), "{\"level\":\"info\",\"msg\":\"m%02u\",\"body\":\"%0*u\"}", i,
                     widths[k], i);
            CHECK((cached_id(&layout, line) != 0) == (widths[k] <= UINT8_MAX));
        }
    }
    setup();
}

static void test_more_members_than_columns(void)
{
    setup();
    parse_config_index(&g_cfg);
    static const unsigned known[] = { 1, 2, 30, 31 };
    for (size_t k = 0; k < _Countof(known); k++) {
        parse_layout layout = { 0 };
        for (unsigned members = known[k]; members <= 70; members++) {
            buf line = BUF_INIT;
            for (unsigned i = 0; i < members; i++)
                MUST_OK(buf_printf(&line, "%c\"f%u\":%u", i ? ',' : '{', i, i * 7));
            MUST_OK(buf_puts(&line, "}"));
            MUST_OK(buf_putc(&line, '\0'));
            layout.unknown = 0;
            layout.wait    = members == known[k] ? 0 : 255;
            check_cached(&layout, line.p);
            CHECK_U64(layout.keys.count, 1);
            buf_free(&line);
        }
    }
    for (unsigned nulls = 0; nulls <= JSON_KEY_COLUMNS; nulls++) {
        for (unsigned members = JSON_KEY_COLUMNS - 1; members <= JSON_KEY_COLUMNS + 2; members++) {
            buf          line   = BUF_INIT;
            parse_layout layout = { 0 };
            size_t       skipped = 0;
            for (unsigned i = 0; i < members; i++) {
                MUST_OK(buf_printf(&line, i < nulls ? "%c\"n%u\":null" : "%c\"f%u\":1", i ? ',' : '{', i));
                if (i < nulls)
                    skipped = line.len;
            }
            MUST_OK(buf_puts(&line, "}"));
            MUST_OK(buf_putc(&line, '\0'));
            bool fits = nulls < members && members <= JSON_KEY_COLUMNS && skipped + 7 <= UINT8_MAX;
            CHECK((cached_id(&layout, line.p) != 0) == fits);
            buf_free(&line);
        }
    }
    setup();
}

static void make_layout_line(char *line, size_t cap, unsigned layout, unsigned value)
{
    static const char *const levels[] = { "info", "warn", "error" };
    const char *level = levels[value % _Countof(levels)];
    unsigned    id = value * 7919 % 100000, name = layout / 5;
    switch (layout % 5) {
    case 0:
        snprintf(line, cap, "{\"level\":\"%s\",\"msg\":\"m%u\",\"f%u\":%u}", level, id, name, value);
        break;
    case 1:
        snprintf(line, cap, "{\"level\": \"%s\", \"msg\": \"m%u\", \"f%u\": %u}", level, id, name,
                 value);
        break;
    case 2:
        snprintf(line, cap, "{\"level\":\"%s\",\"id\":%u,\"f%u\":\"v%u\",\"ok\":true}", level, id,
                 name, value);
        break;
    case 3:
        snprintf(line, cap, "{\"level\":\"%s\",\"id\":%u,\"gone\":null,\"f%u\":%u}\n", level, id,
                 name, value);
        break;
    default:
        snprintf(line, cap, "{\"severity\":\"%s\",\"a.b\":%u,\"f%u\":[%u,{}],\"none\":null}", level,
                 id, name, value);
    }
}

static void test_many_json_layouts(void)
{
    setup();
    parse_config_index(&g_cfg);
    static const unsigned kinds[] = { 1, 2, 5, 16, JSON_KEY_SETS, JSON_KEY_SETS + 1, 200 };
    for (size_t k = 0; k < _Countof(kinds); k++) {
        parse_layout layout = { 0 };
        uint64_t     ids[JSON_KEY_SETS] = { 0 };
        char         line[128];
        unsigned     total = kinds[k];
        for (unsigned round = 0; round < 40; round++) {
            for (unsigned i = 0; i < total; i++) {
                make_layout_line(line, sizeof(line), i, round * total + i);
                if (round < 8)
                    layout.wait = 0;
                if (total > JSON_KEY_SETS) {
                    check_cached(&layout, line);
                    continue;
                }
                uint64_t id = cached_id(&layout, line);
                CHECK(id != 0 && (!round || id == ids[i]));
                ids[i] = id;
                CHECK_U64(layout.known[id % JSON_KEY_SETS].id, id);
            }
        }
        CHECK_U64(layout.keys.count, total < JSON_KEY_SETS ? total : JSON_KEY_SETS);
        for (unsigned i = 0; i < total && total <= JSON_KEY_SETS; i++)
            for (unsigned j = 0; j < i; j++)
                CHECK(ids[i] != ids[j]);
    }
    setup();
}

static void check_least_recent_layout_goes(uint32_t clock)
{
    setup();
    parse_config_index(&g_cfg);
    parse_layout layout = { .clock = clock };
    char         line[128];
    uint64_t     ids[JSON_KEY_SETS];
    for (unsigned i = 0; i < JSON_KEY_SETS; i++) {
        layout.wait = 0;
        make_layout_line(line, sizeof(line), i, i);
        ids[i] = cached_id(&layout, line);
    }
    CHECK_U64(layout.wait, 6);
    for (unsigned i = JSON_KEY_SETS; i-- > 0;) {
        make_layout_line(line, sizeof(line), i, i + 3);
        CHECK_U64(cached_id(&layout, line), ids[i]);
    }
    make_layout_line(line, sizeof(line), JSON_KEY_SETS - 1, 1);
    for (unsigned i = 0; i < 40; i++)
        CHECK_U64(cached_id(&layout, line), ids[JSON_KEY_SETS - 1]);
    for (unsigned i = 0; i < JSON_KEY_SETS - 3; i++) {
        layout.wait = 0;
        make_layout_line(line, sizeof(line), JSON_KEY_SETS + i, i);
        CHECK(cached_id(&layout, line) != 0);
        CHECK_U64(layout.wait, 66);
        make_layout_line(line, sizeof(line), JSON_KEY_SETS - 1, 1);
        CHECK_U64(cached_id(&layout, line), ids[JSON_KEY_SETS - 1]);
    }
    CHECK_U64(layout.keys.count, JSON_KEY_SETS);
    for (unsigned i = 0; i < JSON_KEY_SETS; i++) {
        layout.wait    = 66;
        layout.unknown = 0;
        make_layout_line(line, sizeof(line), i, i + 5);
        uint64_t id = cached_id(&layout, line);
        CHECK_U64(id, i < 2 || i + 1 == JSON_KEY_SETS ? ids[i] : 0);
    }

    char often[128];
    make_layout_line(often, sizeof(often), JSON_KEY_SETS - 1, 1);
    for (unsigned i = 0; i < 40; i++)
        check_cached(&layout, often);
    for (unsigned i = 0; i < 3 * JSON_KEY_SETS; i++) {
        layout.wait = 0;
        snprintf(line, sizeof(line), "{\"new%u\":%u,\"text\":\"%070u\"}", i, i, i);
        CHECK(cached_id(&layout, line) != 0);
        parsed_line pl;
        CHECK(parse_line_cached(&g_arena, &g_rendered, &g_cfg, often, strlen(often), &pl, &layout));
        CHECK(pl.json_in_message && pl.layout_id == ids[JSON_KEY_SETS - 1]);
    }
    CHECK(layout.clock - clock < UINT32_MAX / 2 && (layout.clock < clock) == (clock != 0));
    setup();
}

static void test_least_recent_layout_goes(void)
{
    check_least_recent_layout_goes(0);
    for (uint32_t before = 1; before <= 2 * JSON_KEY_SETS; before += 21)
        check_least_recent_layout_goes(UINT32_MAX - before);
}

static void test_search_stops_and_resumes(void)
{
    setup();
    parse_config_index(&g_cfg);
    static const char here[]  = "{\"level\":\"info\",\"msg\":\"m\",\"a\":1}";
    static const char other[] = "{\"b\":1,\"c\":2}";
    static_assert(sizeof(other) <= sizeof(lanes16));
    static const char *const strange[][2] = {
        { "{\"level\":\"info\",\"msg\":\"m\",\"x", "\":1,\"y\":2}" },
        { "{\"level\":\"info\",\"msg\":\"m\",\"x", "\":1}" },
        { "{\"x", "\":1,\"level\":\"info\",\"msg\":\"m\"}" },
        { "{\"x", "\":1," },
    };
    parsed_line pl;
    for (size_t kind = 0; kind < _Countof(strange) + 1; kind++) {
        parse_layout layout = { 0 };
        uint64_t     want   = cached_id(&layout, other);
        layout.wait         = 0;
        uint64_t id         = cached_id(&layout, here);
        uint8_t  slot       = layout.start;
        CHECK(id && want && id != want && !layout.unknown);
        layout.wait = 255;

        char wide[1024];
        int  n = snprintf(wide, sizeof(wide), "{\"level\":\"info\"");
        for (unsigned i = 0; i < JSON_KEY_COLUMNS + 1; i++)
            n += snprintf(wide + n, sizeof(wide) - (size_t)n, ",\"f%u\":%u", i, i);
        snprintf(wide + n, sizeof(wide) - (size_t)n, "}");
        for (unsigned i = 1; i < 70; i++) {
            char line[128];
            if (kind)
                snprintf(line, sizeof(line), "%s%u%s", strange[kind - 1][0], i, strange[kind - 1][1]);
            const char *text = kind ? line : wide;
            (void)parse_line_cached(&g_arena, &g_rendered, &g_cfg, text, strlen(text), &pl, &layout);
            unsigned count = i < 32 ? i : 16 + i % 16;
            CHECK_U64(layout.unknown, count);
            CHECK_U64(layout.start, slot);

            parse_layout next = layout;
            CHECK_U64(cached_id(&next, here), id);
            CHECK(!next.unknown);
            next = layout;
            CHECK(parse_line_cached(&g_arena, &g_rendered, &g_cfg, other, strlen(other), &pl, &next));
            CHECK_U64(pl.layout_id, count <= 16 ? want : 0);
            CHECK_U64(next.unknown, count <= 16 ? 0 : count == 31 ? 16 : count + 1);
        }

        layout.unknown = 20;
        layout.wait    = 0;
        CHECK(parse_line_cached(&g_arena, &g_rendered, &g_cfg, other, strlen(other), &pl, &layout));
        CHECK_U64(pl.layout_id, 0);
        CHECK(!layout.unknown && layout.keys.count == 2 && layout_in_use(&layout).id == want);
        CHECK_U64(cached_id(&layout, other), want);

        layout.unknown = 20;
        layout.wait    = 0;
        CHECK(parse_line_cached(&g_arena, &g_rendered, &g_cfg, "{\"new\":1}", 9, &pl, &layout));
        CHECK(layout.unknown == 21 && layout.keys.count == 3);

        for (unsigned i = 0; i < 40; i++)
            check_cached(&layout, here);
        layout.unknown = 20;
        CHECK(parse_line_cached(&g_arena, &g_rendered, &g_cfg, here, strlen(here), &pl, &layout));
        CHECK(!layout.unknown && pl.layout_id == id);
    }
    setup();
}

static void test_roles_in_every_column(void)
{
    setup();
    parse_config_index(&g_cfg);
    static const char *const roles[] = { "\"msg\":\"m\"", "\"level\":\"warn\"", "\"ts\":1755766800" };
    for (unsigned at = 0; at + _Countof(roles) <= JSON_KEY_COLUMNS; at++) {
        buf          line   = BUF_INIT;
        parse_layout layout = { 0 };
        for (unsigned i = 0; i < JSON_KEY_COLUMNS; i++) {
            MUST_OK(buf_putc(&line, i ? ',' : '{'));
            if (i >= at && i < at + _Countof(roles))
                MUST_OK(buf_puts(&line, roles[i - at]));
            else
                MUST_OK(buf_printf(&line, "\"f%u\":%u", i, i));
        }
        MUST_OK(buf_puts(&line, "}"));
        MUST_OK(buf_putc(&line, '\0'));
        for (unsigned i = 0; i < 20; i++)
            check_cached(&layout, line.p);
        CHECK(cached_id(&layout, line.p) != 0);
        CHECK_U64(columns_in_use(&layout), JSON_KEY_COLUMNS);
        buf_free(&line);
    }
    setup();
}

static void test_wide_json_layouts(void)
{
    setup();
    parse_config_index(&g_cfg);
    parse_layout layout = { 0 };
    uint64_t     first  = 0;
    for (unsigned kind = 0; kind < 40; kind++) {
        buf line = BUF_INIT;
        MUST_OK(buf_puts(&line, "{\"msg\":\"x\""));
        for (unsigned i = 0; i < 20; i++)
            MUST_OK(buf_printf(&line, ",\"%c%u_%0*u\":%u", 'a' + (int)(kind % 26), kind, 40, i, i));
        MUST_OK(buf_puts(&line, "}"));
        MUST_OK(buf_putc(&line, '\0'));
        layout.wait = 0;
        uint64_t id = cached_id(&layout, line.p);
        CHECK(id != 0);
        if (!kind)
            first = id;
        size_t bytes = layout.keys.set[layout.start].bytes;
        CHECK(bytes > 1000 && layout.keys.used <= JSON_KEY_TEXT);
        CHECK(layout.keys.count == kind + 1 || layout.keys.used + bytes + 40 > JSON_KEY_TEXT);
        if (kind == 39)
            for (unsigned i = 0; i < JSON_KEY_SETS; i++)
                CHECK(layout.known[i].id != first);
        buf_free(&line);
    }

    static const struct { unsigned fields, name; bool fits; uint8_t wait; } sizes[] = {
        { JSON_KEY_COLUMNS, 3, true, 6 }, { JSON_KEY_COLUMNS + 1, 3, false, 0 }, { 1, 60, true, 6 },
        { 1, 64, true, 6 }, { 24, 60, false, 64 }, { 20, 60, true, 6 },
    };
    for (size_t k = 0; k < _Countof(sizes); k++) {
        buf line = BUF_INIT;
        for (unsigned i = 0; i < sizes[k].fields; i++)
            MUST_OK(buf_printf(&line, "%c\"%0*u\":%u", i ? ',' : '{', (int)sizes[k].name, i, i));
        MUST_OK(buf_puts(&line, "}"));
        MUST_OK(buf_putc(&line, '\0'));
        layout = (parse_layout){ 0 };
        check_cached(&layout, line.p);
        CHECK((cached_id(&layout, line.p) != 0) == sizes[k].fits);
        CHECK_U64(layout.keys.count, sizes[k].fits);
        CHECK_U64(layout.wait, sizes[k].wait);
        buf_free(&line);
    }
    setup();
}

static void test_random_json_layouts(void)
{
    static const char *const names[] = { "msg", "level", "ts", "a", "b", "user_id", "a.b", "status",
                                         "time", "message", "request_duration", "", "x\\u0041" };
    static const char *const values[] = { "1", "\"x\"", "null", "true", "-2.5e3", "\"a\\nb\"", "{}",
                                          "{\"k\":[1, 2]}", "\"info\"", "1755766800", "0", "404",
                                          "\"2026-01-02T03:04:05Z\"", "01" };
    static const char *const spaces[] = { "", "", "", " ", "\t " };
    uint32_t random = 7;
    for (unsigned nulls = 0; nulls < 2; nulls++) {
        setup();
        g_cfg.lift_nulls = nulls;
        parse_config_index(&g_cfg);
        parse_layout layout = { 0 };
        static char  lines[96][2560];
        for (unsigned step = 0; step < 60000; step++) {
            random         = random * 1664525 + 1013904223;
            char    *line  = lines[(random >> 8) % _Countof(lines)];
            uint32_t bits  = random * 2654435761u;
            if (step < _Countof(lines) || !(bits >> 27)) {
                size_t   n      = 0;
                bool     wide   = !((bits >> 12) % 8);
                unsigned fields = 1 + (bits >> 4) % (wide ? 70 : 6), spaced = (bits >> 9) % 5;
                line            = step < _Countof(lines) ? lines[step] : line;
                for (unsigned i = 0; i < fields; i++) {
                    random = random * 1664525 + 1013904223;
                    char        other[8];
                    const char *name = names[(random >> 8) % _Countof(names)];
                    if (wide && (random >> 13) % 8) {
                        snprintf(other, sizeof(other), "n%u", (random >> 16) % 300);
                        name = other;
                    }
                    n += (size_t)snprintf(line + n, sizeof(lines[0]) - n, "%c%s\"%s\":%s%s",
                                          i ? ',' : '{', spaces[spaced], name, spaces[spaced],
                                          values[(random >> 20) % _Countof(values)]);
                }
                CHECK(n + 2 < sizeof(lines[0]));
                snprintf(line + n, sizeof(lines[0]) - n, "%s", bits & 1 ? "}" : "}\n");
            }
            if (bits >> 30 == 1)
                layout.start = (uint8_t)(bits % JSON_KEY_SETS);
            check_cached(&layout, line);
        }
        CHECK_U64(layout.keys.count, JSON_KEY_SETS);
    }
    setup();
}

static void test_indexed_config_agrees(void)
{
    static const char *const LINE[] = {
        "{\"level\":\"warn\",\"msg\":\"m\",\"ts\":1755766800,\"x\":1}",
        "{\"lvl\":\"error\",\"message\":\"m2\",\"time\":\"2026-08-21T09:00:00Z\"}",
        "{\"limit\":5,\"machine\":\"a\",\"total\":7,\"severe\":true}",
        "{\"a\":1,\"b\":\"two\"}",
        "{\"at\":1755766800,\"prio\":\"error\",\"text\":\"boom\",\"msg\":\"decoy\"}",
        "{}",
    };
    for (int custom = 0; custom <= 1; custom++) {
        setup();
        if (custom) {
            g_cfg.message_key_count = g_cfg.severity_key_count = g_cfg.time_key_count = 0;
            g_cfg.message_keys[g_cfg.message_key_count++]   = "text";
            g_cfg.severity_keys[g_cfg.severity_key_count++] = "prio";
            g_cfg.time_keys[g_cfg.time_key_count++]         = "at";
        }
        for (size_t i = 0; i < _Countof(LINE); i++) {
            parsed_line plain, indexed;
            char        a[512], b[512];

            g_cfg.indexed = false;
            bool pa       = run(LINE[i], &plain);
            snprintf(a, sizeof(a), "%d %.*s %d %d %llu %u", pa, (int)plain.msg_len,
                     plain.msg ? plain.msg : "", (int)plain.severity, plain.has_ts,
                     (unsigned long long)plain.ts_ns, plain.field_count);

            parse_config_index(&g_cfg);
            CHECK(g_cfg.indexed);
            bool pb = run(LINE[i], &indexed);
            snprintf(b, sizeof(b), "%d %.*s %d %d %llu %u", pb, (int)indexed.msg_len,
                     indexed.msg ? indexed.msg : "", (int)indexed.severity, indexed.has_ts,
                     (unsigned long long)indexed.ts_ns, indexed.field_count);
            CHECK_STR(b, a);
        }
    }
    parsed_line pl;
    CHECK(run(LINE[4], &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "boom");
    CHECK(pl.severity == LOG_SEV_ERROR && pl.has_ts);
    setup();
}

#define FLD(k, v) { (k), sizeof(k) - 1, (v), sizeof(v) - 1 }

static void test_severity_from_fields(void)
{
    log_severity sev;

    log_field level[] = { FLD("user", "bob"), FLD("level", "warn") };
    sev               = LOG_SEV_UNKNOWN;
    CHECK(parse_severity_from_fields(level, 2, &sev));
    CHECK(sev == LOG_SEV_WARN);

    log_field both[] = { FLD("status", "500"), FLD("severity", "info") };
    CHECK(parse_severity_from_fields(both, 2, &sev));
    CHECK(sev == LOG_SEV_INFO);

    log_field s5[] = { FLD("response_code", "503") };
    CHECK(parse_severity_from_fields(s5, 1, &sev) && sev == LOG_SEV_ERROR);
    log_field s4[] = { FLD("status", "404") };
    CHECK(parse_severity_from_fields(s4, 1, &sev) && sev == LOG_SEV_WARN);
    log_field s2[] = { FLD("status", "200") };
    CHECK(parse_severity_from_fields(s2, 1, &sev) && sev == LOG_SEV_INFO);

    log_field fallback[] = { FLD("level", "chatty"), FLD("response_code", "500") };
    CHECK(parse_severity_from_fields(fallback, 2, &sev) && sev == LOG_SEV_ERROR);

    struct {
        log_field f;
    } no[] = {
        { FLD("status", "OK") },      { FLD("status", "5000") },
        { FLD("status", "0") },       { FLD("status", "50") },
        { FLD("response_code", "[REDACTED]") },
        { FLD("status", "100") },     { FLD("statuses", "500") },
    };
    for (size_t i = 0; i < _Countof(no); i++) {
        sev = LOG_SEV_UNKNOWN;
        CHECK(!parse_severity_from_fields(&no[i].f, 1, &sev));
        CHECK(sev == LOG_SEV_UNKNOWN);
    }
}

#undef FLD

#define GOLDEN_0 "M=1 msg=hello ts=- sev=3 fields=[response_code=200;duration=12]"
#define GOLDEN_1 "M=1 msg=n ts=- sev=0 fields=[message=m;log=o]"
#define GOLDEN_2 "M=1 msg={\"time\":\"2026-08-21T00:00:00Z\",\"ts\":1700000000,\"@timestamp\":\"bad\"} ts=1787270400000000000 sev=0 fields=[ts=1700000000;@timestamp=bad]"
#define GOLDEN_3 "M=1 msg=x ts=1700000000123000000 sev=0 fields=[]"
#define GOLDEN_4 "M=1 msg=x ts=1700000000000000000 sev=0 fields=[]"
#define GOLDEN_5 "M=1 msg={\"lvl\":\"warn\",\"severity\":\"error\",\"level\":30} ts=- sev=3 fields=[lvl=warn;severity=error]"
#define GOLDEN_6 "M=1 msg={\"a\":{\"b\":[1,2,{\"c\":null}]},\"d\":[true,false],\"e\":{}} ts=- sev=0 fields=[a={\"b\":[1,2,{\"c\":null}]};d=[true,false];e={}]"
#define GOLDEN_7 "M=1 msg={\"k\":\"va\\x5c\"l\\x5c\\x5cue\\x5cn\",\"e\":\"\\x5cu00e9\\x5cud83d\\x5cude00\",\"bad\":\"\\x5cud800x\"} ts=- sev=0 fields=[k=va\"l\\x5cue\\x0a;e=\\xc3\\xa9\\xf0\\x9f\\x98\\x80;bad=\\xef\\xbf\\xbdx]"
#define GOLDEN_8 "M=1 msg={\"dup\":1,\"dup\":2,\"x\":\"y\"} ts=- sev=0 fields=[dup=1;x=y]"
#define GOLDEN_9 "M=1 msg={\"n\":null,\"m\":\"v\",\"t\":true,\"f\":false} ts=- sev=0 fields=[m=v;t=true;f=false]"
#define GOLDEN_10 "M=1 msg={\"\":\"empty key\",\"k\":\"\"} ts=- sev=0 fields=[k=]"
#define GOLDEN_11 "M=1 msg={\"num\":-0.5e-3,\"big\":18446744073709551616,\"neg\":-9223372036854775808,\"z\":-0} ts=- sev=0 fields=[num=-0.5e-3;big=18446744073709551616;neg=-9223372036854775808;z=-0]"
#define GOLDEN_12 "M=1 msg={\"msg\":123,\"level\":[\"info\"]} ts=- sev=0 fields=[msg=123;level=[\"info\"]]"
#define GOLDEN_13 "M=1 msg=zero ts ts=- sev=0 fields=[time=0]"
#define GOLDEN_14 "M=1 msg=trim ts=- sev=3 fields=[]"
#define GOLDEN_15 "M=0 msg=- ts=- sev=0 fields=[]"
#define GOLDEN_16 "M=0 msg=- ts=- sev=0 fields=[]"
#define GOLDEN_17 "M=0 msg=- ts=- sev=0 fields=[]"
#define GOLDEN_18 "M=1 msg= \\x09{\"ws\" : \"leading\" , \"n\" : 1 } ts=- sev=0 fields=[ws=leading;n=1]"
#define GOLDEN_19 "M=1 msg=outer ts=- sev=0 fields=[nested_msg={\"msg\":\"inner\"}]"
#define GOLDEN_20 "M=1 msg=z ts=1787266800500000000 sev=2 fields=[]"
#define GOLDEN_21 "M=1 msg={\"t\":\"2026-08-21T00:00:00Z\",\"timestamp\":\"2026-08-22T00:00:00Z\"} ts=1787356800000000000 sev=0 fields=[t=2026-08-21T00:00:00Z]"
#define GOLDEN_22 "M=1 msg={\"ts\":\"not a time\",\"time\":\"2026-08-21T00:00:00Z\",\"ts\":\"2026-08-23T00:00:00Z\"} ts=1787270400000000000 sev=0 fields=[ts=not a time]"
#define GOLDEN_23 "M=0 msg=- ts=- sev=0 fields=[]"
#define GOLDEN_24 "M=1 msg=utf8 \\xe2\\x9c\\x93 \\xc3\\xbc ts=- sev=3 fields=[]"
#define GOLDEN_25 "M=1 msg={\"key with spaces\":\"v\",\"k\\x5cu0000ey\":\"nul\\x5cu0000here\"} ts=- sev=0 fields=[key with spaces=v;k\\x00ey=nul\\x00here]"
#define GOLDEN_26 "M=1 msg=only message ts=- sev=0 fields=[]"
#define GOLDEN_27 "M=1 msg={} ts=- sev=0 fields=[]"
#define GOLDEN_28 "M=1 msg={\"a\":\"\\x5c/slash\\x5cb\\x5cf\\x5cr\\x5ct\",\"u\":\"\\x5cu0041\\x5cu00Ff\"} ts=- sev=0 fields=[a=/slash\\x08\\x0c\\x0d\\x09;u=A\\xc3\\xbf]"
#define GOLDEN_29 "M=1 msg={\"x\":1e400,\"y\":9223372036854775807,\"w\":9223372036854775808} ts=- sev=0 fields=[x=1e400;y=9223372036854775807;w=9223372036854775808]"

static void render_parsed(const parsed_line *pl, buf *out)
{
    buf_reset(out);
    CHECK_U64(buf_printf(out, "M=%d msg=", pl->matched ? 1 : 0), 0);
    if (pl->msg) {
        for (size_t i = 0; i < pl->msg_len; i++) {
            unsigned char c = (unsigned char)pl->msg[i];
            CHECK_U64(c >= 0x20 && c < 0x7f && c != '\\' ? buf_putc(out, (char)c)
                                                          : buf_printf(out, "\\x%02x", c),
                      0);
        }
    } else {
        CHECK_U64(buf_putc(out, '-'), 0);
    }
    if (pl->has_ts)
        CHECK_U64(buf_printf(out, " ts=%llu", (unsigned long long)pl->ts_ns), 0);
    else
        CHECK_U64(buf_puts(out, " ts=-"), 0);
    CHECK_U64(buf_printf(out, " sev=%d fields=[", (int)pl->severity), 0);
    for (uint32_t i = 0; i < pl->field_count; i++) {
        const log_field *f = &pl->fields[i];
        if (i)
            CHECK_U64(buf_putc(out, ';'), 0);
        for (size_t j = 0; j < f->key_len; j++) {
            unsigned char c = (unsigned char)f->key[j];
            CHECK_U64(c >= 0x20 && c < 0x7f && c != '\\' && c != '=' && c != ';'
                          ? buf_putc(out, (char)c)
                          : buf_printf(out, "\\x%02x", c),
                      0);
        }
        CHECK_U64(buf_putc(out, '='), 0);
        for (size_t j = 0; j < f->val_len; j++) {
            unsigned char c = (unsigned char)f->val[j];
            CHECK_U64(c >= 0x20 && c < 0x7f && c != '\\' && c != ';' ? buf_putc(out, (char)c)
                                                                       : buf_printf(out, "\\x%02x", c),
                      0);
        }
    }
    CHECK_U64(buf_puts(out, "]"), 0);
}

static void test_golden(void)
{
    static const struct {
        const char *line;
        const char *want;
    } CASES[] = {
        { "{\"level\":\"info\",\"msg\":\"hello\",\"response_code\":200,\"duration\":12}", GOLDEN_0 },
        { "{\"message\":\"m\",\"msg\":\"n\",\"log\":\"o\"}", GOLDEN_1 },
        { "{\"time\":\"2026-08-21T00:00:00Z\",\"ts\":1700000000,\"@timestamp\":\"bad\"}", GOLDEN_2 },
        { "{\"ts\":1700000000123,\"msg\":\"x\"}", GOLDEN_3 },
        { "{\"ts\":1.7e9,\"msg\":\"x\"}", GOLDEN_4 },
        { "{\"lvl\":\"warn\",\"severity\":\"error\",\"level\":30}", GOLDEN_5 },
        { "{\"a\":{\"b\":[1,2,{\"c\":null}]},\"d\":[true,false],\"e\":{}}", GOLDEN_6 },
        { "{\"k\":\"va\\\"l\\\\ue\\n\",\"e\":\"\\u00e9\\ud83d\\ude00\",\"bad\":\"\\ud800x\"}", GOLDEN_7 },
        { "{\"dup\":1,\"dup\":2,\"x\":\"y\"}", GOLDEN_8 },
        { "{\"n\":null,\"m\":\"v\",\"t\":true,\"f\":false}", GOLDEN_9 },
        { "{\"\":\"empty key\",\"k\":\"\"}", GOLDEN_10 },
        { "{\"num\":-0.5e-3,\"big\":18446744073709551616,\"neg\":-9223372036854775808,\"z\":-0}", GOLDEN_11 },
        { "{\"msg\":123,\"level\":[\"info\"]}", GOLDEN_12 },
        { "{\"time\":0,\"msg\":\"zero ts\"}", GOLDEN_13 },
        { "{\"level\":\" INFO \",\"msg\":\"trim\"}", GOLDEN_14 },
        { "{\"a\":1} trailing", GOLDEN_15 },
        { "{\"a\":1,}", GOLDEN_16 },
        { "{\"a\":\"unterminated}", GOLDEN_17 },
        { " \t{\"ws\" : \"leading\" , \"n\" : 1 }", GOLDEN_18 },
        { "{\"nested_msg\":{\"msg\":\"inner\"},\"msg\":\"outer\"}", GOLDEN_19 },
        { "{\"time\":\"2026-08-21T00:00:00.5+01:00\",\"level\":\"DEBUG\",\"msg\":\"z\"}", GOLDEN_20 },
        { "{\"t\":\"2026-08-21T00:00:00Z\",\"timestamp\":\"2026-08-22T00:00:00Z\"}", GOLDEN_21 },
        { "{\"ts\":\"not a time\",\"time\":\"2026-08-21T00:00:00Z\",\"ts\":\"2026-08-23T00:00:00Z\"}", GOLDEN_22 },
        { "{\"a\":1}{\"b\":2}", GOLDEN_23 },
        { "{\"level\":\"info\",\"msg\":\"utf8 \xe2\x9c\x93 \xc3\xbc\"}", GOLDEN_24 },
        { "{\"key with spaces\":\"v\",\"k\\u0000ey\":\"nul\\u0000here\"}", GOLDEN_25 },
        { "{\"message\":\"only message\"}", GOLDEN_26 },
        { "{}", GOLDEN_27 },
        { "{\"a\":\"\\/slash\\b\\f\\r\\t\",\"u\":\"\\u0041\\u00Ff\"}", GOLDEN_28 },
        { "{\"x\":1e400,\"y\":9223372036854775807,\"w\":9223372036854775808}", GOLDEN_29 },
    };

    setup();
    buf out = BUF_INIT;
    for (size_t i = 0; i < _Countof(CASES); i++) {
        parsed_line pl;
        run(CASES[i].line, &pl);
        render_parsed(&pl, &out);
        CHECK_U64(buf_putc(&out, '\0'), 0);
        CHECK_STR(out.p, CASES[i].want);
    }

    static char big[4096];
    size_t      n = 0;
    n += (size_t)snprintf(big + n, sizeof(big) - n, "{\"long\":\"");
    for (int i = 0; i < 1100; i++)
        big[n++] = 'x';
    n += (size_t)snprintf(big + n, sizeof(big) - n, "\",\"after\":\"ok\"}");
    parsed_line pl;
    CHECK(parse_line(&g_arena, &g_rendered, &g_cfg, big, n, &pl));
    CHECK(pl.matched && pl.msg == big && pl.msg_len == n);
    CHECK_U64(pl.field_count, 2);
    CHECK_U64(pl.fields[0].val_len, 1024);
    CHECK_U64((unsigned char)pl.fields[0].val[1020], 'x');
    CHECK_MEM(pl.fields[0].val + 1021, 3, "...");
    check_field(&pl, "after", "ok");

    n = 0;
    n += (size_t)snprintf(big + n, sizeof(big) - n, "{");
    for (int i = 0; i < 40; i++)
        n += (size_t)snprintf(big + n, sizeof(big) - n, "%s\"k%d\":%d", i ? "," : "", i, i);
    n += (size_t)snprintf(big + n, sizeof(big) - n, "}");
    CHECK(parse_line(&g_arena, &g_rendered, &g_cfg, big, n, &pl));
    CHECK_U64(pl.field_count, 32);
    CHECK_MEM(pl.fields[31].key, pl.fields[31].key_len, "k31");

    n = 0;
    n += (size_t)snprintf(big + n, sizeof(big) - n, "{\"d\":");
    for (int i = 0; i < 70; i++)
        big[n++] = '[';
    for (int i = 0; i < 70; i++)
        big[n++] = ']';
    big[n++] = '}';
    CHECK(!parse_line(&g_arena, &g_rendered, &g_cfg, big, n, &pl));
    CHECK(!pl.matched);

    buf_free(&out);
}

static void test_members_without_a_role_stay_fields(void)
{
    static const struct {
        const char *line, *want;
    } cases[] = {
        { "{\"msg\":\"a\",\"message\":\"b\"}", "M=1 msg=a ts=- sev=0 fields=[message=b]" },
        { "{\"message\":\"b\",\"msg\":\"a\"}", "M=1 msg=a ts=- sev=0 fields=[message=b]" },
        { "{\"a\":1,\"message\":\"b\",\"c\":2,\"msg\":\"m\",\"d\":4}",
          "M=1 msg=m ts=- sev=0 fields=[a=1;message=b;c=2;d=4]" },
        { "{\"log\":\"l\",\"a\":[1, 2],\"message\":\"b\",\"c\":{\"d\": 2},\"msg\":\"m\"}",
          "M=1 msg=m ts=- sev=0 fields=[log=l;a=[1,2];message=b;c={\"d\":2}]" },
        { "{\"message\":\"m\",\"log\":{\"offset\":7}}", "M=1 msg=m ts=- sev=0 fields=[log={\"offset\":7}]" },
        { "{\"message\":{\"text\":\"b\"},\"msg\":\"a\"}",
          "M=1 msg=a ts=- sev=0 fields=[message={\"text\":\"b\"}]" },
        { "{\"msg\":7,\"message\":\"m\"}", "M=1 msg=m ts=- sev=0 fields=[msg=7]" },
        { "{\"msg\":\"a\",\"msg\":\"b\"}", "M=1 msg=a ts=- sev=0 fields=[msg=b]" },
        { "{\"msg\":null,\"message\":\"m\"}", "M=1 msg=m ts=- sev=0 fields=[]" },
        { "{\"time\":\"yesterday\",\"msg\":\"m\"}", "M=1 msg=m ts=- sev=0 fields=[time=yesterday]" },
        { "{\"time\":\"yesterday\",\"ts\":1700000000,\"msg\":\"m\"}",
          "M=1 msg=m ts=1700000000000000000 sev=0 fields=[time=yesterday]" },
        { "{\"t\":0.25,\"timestamp\":1700000001,\"x\":1,\"time\":1700000000,\"msg\":\"m\"}",
          "M=1 msg=m ts=1700000000000000000 sev=0 fields=[t=0.25;timestamp=1700000001;x=1]" },
        { "{\"level\":\"audit-9\",\"msg\":\"m\"}", "M=1 msg=m ts=- sev=0 fields=[level=audit-9]" },
        { "{\"level\":\"x\",\"severity\":\"error\",\"msg\":\"m\"}", "M=1 msg=m ts=- sev=6 fields=[level=x]" },
        { "{\"level\":\"info\",\"severity\":\"warn\",\"msg\":\"m\"}",
          "M=1 msg=m ts=- sev=3 fields=[severity=warn]" },
        { "{\"lvl\":\"debug\",\"severity\":\"warn\",\"level\":\"info\",\"msg\":\"m\"}",
          "M=1 msg=m ts=- sev=3 fields=[lvl=debug;severity=warn]" },
        { "{\"severity\":\"warn\",\"message\":\"b\",\"ts\":2,\"level\":\"info\",\"msg\":\"m\",\"time\":1}",
          "M=1 msg=m ts=1000000000 sev=3 fields=[severity=warn;message=b;ts=2]" },
    };
    setup();
    buf out = BUF_INIT;
    for (size_t i = 0; i < _Countof(cases); i++) {
        parsed_line pl;
        CHECK(run(cases[i].line, &pl));
        CHECK(!pl.lift_incomplete);
        render_parsed(&pl, &out);
        MUST_OK(buf_putc(&out, '\0'));
        CHECK_STR(out.p, cases[i].want);
    }

    g_cfg.lift_nulls = true;
    parsed_line pl;
    CHECK(run("{\"msg\":null,\"message\":\"m\"}", &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "m");
    check_field(&pl, "msg", "null");

    setup();
    g_cfg.lift_fields = false;
    CHECK(run("{\"msg\":\"m\",\"message\":\"n\",\"level\":\"loud\"}", &pl));
    CHECK_U64(pl.field_count, 0);

    setup();
    g_cfg.severity_keys[0] = "kind";
    g_cfg.time_keys[0]     = "kind";
    g_cfg.message_keys[0]  = "kind";
    CHECK(run("{\"message\":\"m\",\"severity\":\"info\",\"kind\":\"error\",\"ts\":2}", &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "error");
    CHECK(pl.severity == LOG_SEV_ERROR && pl.has_ts && pl.ts_ns == 2000000000);
    check_field(&pl, "message", "m");
    check_field(&pl, "severity", "info");
    CHECK_U64(pl.field_count, 2);
    setup();
    buf_free(&out);
}

static void test_cut_values_move_with_their_fields(void)
{
    static const struct {
        const char *line, *want;
    } cases[] = {
        { "{\"a\":\"0123456789\",\"message\":\"b\",\"c\":\"abcdefghij\",\"msg\":\"m\",\"d\":\"9876543210\"}",
          "M=1 msg=m ts=- sev=0 fields=[a=01234...;message=b;c=abcde...;d=98765...]" },
        { "{\"a\":1,\"message\":\"0123456789\",\"c\":\"abcdefghij\",\"d\":4,\"msg\":\"m\"}",
          "M=1 msg=m ts=- sev=0 fields=[a=1;message=01234...;c=abcde...;d=4]" },
        { "{\"log\":\"0123456789\",\"b\":\"abcdefghij\",\"message\":\"9876543210\",\"msg\":\"m\"}",
          "M=1 msg=m ts=- sev=0 fields=[log=01234...;b=abcde...;message=98765...]" },
    };
    setup();
    g_cfg.max_field_bytes = 8;
    buf out = BUF_INIT;
    for (size_t i = 0; i < _Countof(cases); i++) {
        parsed_line pl;
        CHECK(run(cases[i].line, &pl));
        render_parsed(&pl, &out);
        MUST_OK(buf_putc(&out, '\0'));
        CHECK_STR(out.p, cases[i].want);
    }
    setup();
    buf_free(&out);
}

static bool is_text(const char *s, size_t len, const char *want)
{
    return s && len == strlen(want) && memcmp(s, want, len) == 0;
}

static void test_no_member_is_lost(void)
{
    static const char *const names[] = {
        "msg", "message", "log", "level", "severity", "lvl", "time", "ts", "timestamp",
        "@timestamp", "t", "user", "status", "a.b", "@l", "@t", "Level", "Timestamp",
    };
    static const struct {
        const char *json, *text;
    } values[] = {
        { "\"w#\"", "w#" }, { "\"w# x\"", "w# x" }, { "#", "#" }, { "{\"k\":#}", "{\"k\":#}" },
        { "\"info\"", "info" }, { "\"err\"", "err" }, { "40", "40" }, { "true", "true" },
        { "\"2026-01-02T03:04:05.#Z\"", "2026-01-02T03:04:05.#Z" }, { "17557#", "17557#" },
    };
    setup();
    parse_config_index(&g_cfg);
    parse_layout layout = { 0 };
    uint32_t     random = 11;
    for (unsigned step = 0; step < 40000; step++) {
        random            = random * 1664525 + 1013904223;
        uint32_t shape    = (random >> 8) % 50 * 2654435761u;
        unsigned count    = 1 + (shape >> 5) % 9, used = 0;
        char     line[1024], text[9][40];
        unsigned name[9];
        size_t   n = 0;
        for (unsigned i = 0; i < count; i++) {
            shape   = shape * 1664525 + 1013904223;
            random  = random * 1664525 + 1013904223;
            name[i] = (shape >> 9) % _Countof(names);
            while (used >> name[i] & 1)
                name[i] = (name[i] + 1) % _Countof(names);
            used |= 1u << name[i];
            char     json[40];
            unsigned kind = (random >> 10) % 4 ? (shape >> 17) % _Countof(values)
                                               : (random >> 17) % _Countof(values);
            int      mark = (int)(100000 + step % 1000 * 10 + i);
            fill_number(json, sizeof(json), values[kind].json, mark);
            fill_number(text[i], sizeof(text[i]), values[kind].text, mark);
            n += (size_t)snprintf(line + n, sizeof(line) - n, "%c\"%s\":%s", i ? ',' : '{',
                                  names[name[i]], json);
        }
        snprintf(line + n, sizeof(line) - n, "}");
        check_cached(&layout, line);
        parsed_line pl;
        CHECK(run(line, &pl));
        CHECK(!pl.lift_incomplete);
        unsigned levels = 0;
        for (unsigned i = 0; i < count; i++) {
            const char      *key   = names[name[i]];
            const log_field *f     = field(&pl, key);
            bool             found = f && is_text(f->val, f->val_len, text[i]);
            log_severity     sev;
            if (!found && pl.msg != line)
                found = is_text(pl.msg, pl.msg_len, text[i]);
            if (!found && is_text(pl.ts_key, pl.ts_key_len, key))
                found = is_text(pl.ts_val, pl.ts_val_len, text[i]);
            if (!found && log_severity_parse(text[i], strlen(text[i]), &sev) && sev == pl.severity &&
                strchr("ls@L", key[0]))
                found = !levels++;
            test_checks++;
            if (!found)
                test_failf(__FILE__, __LINE__, "%s: %s is gone", line, key);
        }
    }
    CHECK(layout.keys.count > 20);
    setup();
}

static void test_layouts_with_a_second_member(void)
{
    static const struct {
        const char *line;
        bool        learned;
    } rows[] = {
        { "{\"msg\":\"a#\",\"message\":\"b#\",\"x\":#}", true },
        { "{\"x\":#,\"message\":\"b#\",\"y\":\"#\",\"msg\":\"a#\",\"z\":1}", true },
        { "{\"level\":\"info\",\"severity\":\"WARN\",\"message\":\"m#\",\"log\":{\"id\":#}}", true },
        { "{\"t\":0.#,\"timestamp\":17557666#,\"time\":17557667#,\"msg\":\"m#\"}", true },
        { "{\"msg\":\"a#\",\"msg\":\"b#\"}", true },
        { "{\"time\":\"at #\",\"ts\":17557666#,\"msg\":\"m#\"}", false },
        { "{\"level\":\"audit-#\",\"severity\":\"info\",\"msg\":\"m#\"}", false },
        { "{\"msg\":#,\"message\":\"m#\"}", false },
        { "{\"msg\":#,\"msg\":\"m#\"}", false },
        { "{\"level\":\"audit-#\",\"msg\":\"m#\"}", false },
    };
    setup();
    parse_config_index(&g_cfg);
    for (size_t r = 0; r < _Countof(rows); r++) {
        parse_layout layout = { 0 };
        for (int i = 10; i < 99; i++) {
            char line[160];
            fill_number(line, sizeof(line), rows[r].line, i);
            uint64_t id = cached_id(&layout, line);
            CHECK(i == 10 || (id != 0) == rows[r].learned);
        }
        CHECK_U64(layout.keys.count, rows[r].learned);
    }

#define BOTH "{\"msg\":\"a\",\"message\":\"b\",\"x\":1}"
    static const char *const pairs[][2] = {
        { BOTH, "{\"msg\":7,\"message\":\"b\",\"x\":1}" },
        { BOTH, "{\"msg\":\"a\",\"message\":{\"b\":1},\"x\":1}" },
        { BOTH, "{\"msg\":\"a\",\"other\":\"b\",\"x\":1}" },
        { BOTH, "{\"msg\":\"a\",\"message\":\"b\",\"log\":\"c\"}" },
        { BOTH, "{\"text\":\"a\",\"message\":\"b\",\"x\":1}" },
        { BOTH, "{\"msg\":\"a\",\"message\":\"b\",\"y\":1}" },
        { BOTH, "{\"msg\":\"a\",\"message\":null,\"x\":1}" },
        { "{\"msg\":7,\"msg\":\"b\",\"x\":1}", "{\"msg\":\"a\",\"msg\":\"b\",\"x\":1}" },
        { "{\"level\":\"x\",\"level\":\"info\"}", "{\"level\":\"error\",\"level\":\"info\"}" },
        { "{\"ts\":\"at\",\"ts\":1755766801,\"x\":1}", "{\"ts\":1755766802,\"ts\":1755766801,\"x\":1}" },
    };
#undef BOTH
    for (size_t i = 0; i < _Countof(pairs); i++) {
        parse_layout layout = { 0 };
        for (unsigned again = 0; again < 80; again++) {
            check_cached(&layout, pairs[i][0]);
            check_cached(&layout, pairs[i][1]);
        }
    }
    setup();
}

static void test_layouts_with_a_repeated_name(void)
{
    static const char *const names[]  = { "msg", "message", "level", "lvl", "ts", "x" };
    static const char *const values[] = { "\"w#\"", "#", "\"info\"", "\"error\"", "17557#", "null" };
    setup();
    parse_config_index(&g_cfg);
    uint32_t random = 3;
    for (unsigned shape = 0; shape < 1296; shape++) {
        parse_layout layout = { 0 };
        for (int i = 10000; i < 10040; i++) {
            char   line[200];
            size_t n = 0;
            for (unsigned k = 0, name = shape; k < 4; k++, name /= 6) {
                char value[20];
                random = random * 1664525 + 1013904223;
                fill_number(value, sizeof(value), values[(random >> 8) % _Countof(values)], i);
                n += (size_t)snprintf(line + n, sizeof(line) - n, "%c\"%s\":%s", k ? ',' : '{',
                                      names[name % _Countof(names)], value);
            }
            snprintf(line + n, sizeof(line) - n, "}");
            check_cached(&layout, line);
        }
    }
    setup();
}

static void test_the_name_of_a_numbered_level(void)
{
    static const struct {
        const char  *level;
        log_severity want;
    } rows[] = {
        { "\"level\":100,\"level_name\":\"DEBUG\"", LOG_SEV_DEBUG },
        { "\"level\":200,\"level_name\":\"INFO\"", LOG_SEV_INFO },
        { "\"level\":250,\"level_name\":\"NOTICE\"", LOG_SEV_NOTICE },
        { "\"level\":300,\"level_name\":\"WARNING\"", LOG_SEV_WARN },
        { "\"level\":400,\"level_name\":\"ERROR\"", LOG_SEV_ERROR },
        { "\"level\":500,\"level_name\":\"CRITICAL\"", LOG_SEV_FATAL },
        { "\"level\":550,\"level_name\":\"ALERT\"", LOG_SEV_FATAL },
        { "\"level\":600,\"level_name\":\"EMERGENCY\"", LOG_SEV_FATAL },
        { "\"level_name\":\"ERROR\",\"level\":400", LOG_SEV_ERROR },
        { "\"level_name\":\"error\",\"id\":7,\"level\":\"400\"", LOG_SEV_ERROR },
        { "\"level\":400,\"level_name\":\"AUDIT\"", LOG_SEV_WARN },
        { "\"level\":400,\"level_name\":null", LOG_SEV_WARN },
        { "\"level\":400,\"level_names\":\"ERROR\"", LOG_SEV_WARN },
        { "\"level\":400,\"user\":{\"level_name\":\"ERROR\"}", LOG_SEV_WARN },
        { "\"level\":\"info\",\"level_name\":\"ERROR\"", LOG_SEV_INFO },
        { "\"id\":7,\"level_name\":\"ERROR\"", LOG_SEV_UNKNOWN },
    };
    static const char *const around[][2] = {
        { "{\"message\":\"order # failed\",\"context\":{\"order\":#},",
          ",\"channel\":\"local\",\"datetime\":\"2026-12-27T18:00:00.123#+00:00\",\"extra\":{}}" },
        { "{", ",\"message\":\"order # failed\",\"a\":1,\"b\":2,\"c\":3,\"channel\":\"local\"}" },
    };
    setup();
    parse_config_index(&g_cfg);
    for (size_t r = 0; r < _Countof(rows) * _Countof(around); r++) {
        const char *const *with  = around[r % _Countof(around)];
        const char        *level = rows[r / _Countof(around)].level;
        log_severity       want  = rows[r / _Countof(around)].want;
        char               line[300], text[300];
        parse_layout       layout = { 0 };
        snprintf(text, sizeof(text), "%s%s%s", with[0], level, with[1]);
        for (int i = 100; i < 160; i++) {
            fill_number(line, sizeof(line), text, i);
            check_cached(&layout, line);
        }
        CHECK_U64(layout.keys.count, 1);
        parsed_line pl;
        for (unsigned limit = 0; limit < 3; limit++) {
            g_cfg.lift_fields = limit != 0;
            g_cfg.max_fields  = limit == 1 ? 1 : 32;
            CHECK(run(line, &pl));
            test_checks++;
            if (pl.severity != want)
                test_failf(__FILE__, __LINE__, "%s: severity %d, want %d", line, pl.severity, want);
            CHECK(field(&pl, "level") == nullptr);
        }
        if (r / _Countof(around) < 8)
            CHECK_U64(pl.field_count, 5);
        if (r / _Countof(around) < 10)
            CHECK(field(&pl, "level_name") != nullptr);
    }
    setup();
}

static void test_loggers_with_other_names(void)
{
    static const struct {
        const char  *line, *msg;
        log_severity sev;
        uint32_t     fields;
        bool         ts;
    } rows[] = {
        { "{\"@t\":\"2026-12-27T20:00:00.0000#Z\",\"@mt\":\"Order {Id} failed\",\"@l\":\"Error\","
          "\"Id\":#}", nullptr, LOG_SEV_ERROR, 2, true },
        { "{\"@t\":\"2026-12-27T20:00:00.0000#Z\",\"@m\":\"Order # failed\",\"@i\":\"7a8b9c0d\","
          "\"@l\":\"Warning\",\"Id\":#}", nullptr, LOG_SEV_WARN, 3, true },
        { "{\"Timestamp\":\"2026-12-27T20:00:00.0000#+01:00\",\"Level\":\"Fatal\","
          "\"MessageTemplate\":\"Order {Id} failed\",\"Properties\":{\"Id\":#}}",
          nullptr, LOG_SEV_FATAL, 2, true },
        { "{\"Timestamp\":\"2026-12-27T20:00:00.0000#+01:00\",\"Level\":\"Verbose\","
          "\"MessageTemplate\":\"Order {Id} failed\",\"RenderedMessage\":\"Order # failed\"}",
          nullptr, LOG_SEV_TRACE, 2, true },
        { "{\"Timestamp\":\"2026-12-27T20:00:00.0#Z\",\"EventId\":#,\"LogLevel\":\"Critical\","
          "\"Category\":\"Shop.Orders\",\"Message\":\"Order # failed\",\"State\":{\"Id\":#}}",
          nullptr, LOG_SEV_FATAL, 4, true },
        { "{\"@timestamp\":\"2026-12-27T20:00:00.#Z\",\"log.level\":\"WARN\","
          "\"message\":\"Order # failed\",\"ecs.version\":\"1.2.0\"}",
          "Order # failed", LOG_SEV_WARN, 1, true },
        { "{\"asctime\":\"2026-12-27 20:00:00,#\",\"levelname\":\"CRITICAL\",\"name\":\"shop\","
          "\"message\":\"Order # failed\"}", "Order # failed", LOG_SEV_FATAL, 2, false },
    };
    setup();
    parse_config_index(&g_cfg);
    for (size_t r = 0; r < _Countof(rows); r++) {
        char         line[300], msg[60];
        parse_layout layout = { 0 };
        parsed_line  pl;
        for (int i = 100; i < 160; i++) {
            fill_number(line, sizeof(line), rows[r].line, i);
            check_cached(&layout, line);
        }
        CHECK_U64(layout.keys.count, 1);
        CHECK(run(line, &pl));
        if (rows[r].msg)
            fill_number(msg, sizeof(msg), rows[r].msg, 159);
        CHECK_MEM(pl.msg, pl.msg_len, rows[r].msg ? msg : line);
        CHECK_U64(pl.severity, rows[r].sev);
        CHECK_U64(pl.has_ts, rows[r].ts);
        CHECK_U64(pl.field_count, rows[r].fields);
    }
    setup();
}

static void test_the_first_names_go_first(void)
{
    setup();
    parsed_line pl;
    CHECK(run("{\"@l\":\"Error\",\"Level\":\"Error\",\"LogLevel\":\"Error\",\"levelname\":\"ERROR\","
              "\"log.level\":\"ERROR\",\"lvl\":\"debug\",\"@t\":1756000001,\"Timestamp\":1756000002,"
              "\"t\":1756000003}", &pl));
    CHECK_U64(pl.severity, LOG_SEV_DEBUG);
    CHECK_U64(pl.ts_ns, UINT64_C(1756000003000000000));
    CHECK_U64(pl.field_count, 7);

    CHECK(run("{\"@t\":1756000001,\"@l\":\"Error\",\"Level\":\"Warning\","
              "\"Timestamp\":1756000002}", &pl));
    CHECK_U64(pl.severity, LOG_SEV_ERROR);
    CHECK_U64(pl.ts_ns, UINT64_C(1756000001000000000));
    CHECK_U64(pl.field_count, 2);
}

static void test_numbers_that_are_no_syslog_levels(void)
{
    static const char *const names[] = { "@l", "Level", "LogLevel" };
    static const struct {
        const char *json, *text;
    } values[] = {
        { "2", "2" },   { "\"2\"", "2" },       { "30", "30" },
        { "0", "0" },   { "\"0300\"", "0300" }, { "400", "400" },
    };
    setup();
    parse_config_index(&g_cfg);
    for (size_t i = 0; i < _Countof(names); i++) {
        for (size_t v = 0; v < _Countof(values); v++) {
            parse_layout layout = { 0 };
            char         word[80], number[80];
            parsed_line  pl;
            snprintf(word, sizeof(word), "{\"%s\":\"Warn\",\"msg\":\"m\"}", names[i]);
            snprintf(number, sizeof(number), "{\"%s\":%s,\"msg\":\"m\"}", names[i],
                     values[v].json);
            for (unsigned again = 0; again < 40; again++)
                check_cached(&layout, word);
            for (unsigned again = 0; again < 40; again++) {
                check_cached(&layout, number);
                check_cached(&layout, word);
            }
            CHECK(run(number, &pl));
            CHECK_U64(pl.severity, LOG_SEV_UNKNOWN);
            CHECK_MEM(pl.msg, pl.msg_len, "m");
            CHECK_U64(pl.field_count, 1);
            check_field(&pl, names[i], values[v].text);
            CHECK(run(word, &pl));
            CHECK_U64(pl.severity, LOG_SEV_WARN);
            CHECK_U64(pl.field_count, 0);
        }
    }
    parsed_line pl;
    CHECK(run("{\"level\":2,\"msg\":\"m\"}", &pl));
    CHECK_U64(pl.severity, LOG_SEV_FATAL);
    CHECK(run("{\"Level\":2,\"lvl\":\"3\",\"msg\":\"m\"}", &pl));
    CHECK_U64(pl.severity, LOG_SEV_ERROR);
    check_field(&pl, "Level", "2");
    setup();
}

static void test_empty_candidate_matches_nothing(void)
{
    static const char *const keys[] = { "", "level" };
    CHECK_U64(parse_key_rank(keys, 2, "\0x", 2), UINT32_MAX);
    CHECK_U64(parse_key_rank(keys, 2, "\0", 1), UINT32_MAX);
    CHECK_U64(parse_key_rank(keys, 2, "level", 5), 1);
}

static void test_role_slots_that_overflow(void)
{
    static char names[3][3];
    unsigned    found = 0;
    for (char a = 'a'; a <= 'z' && found < 3; a++)
        for (char b = 'a'; b <= 'z' && found < 3; b++) {
            char n[3] = { a, b, 0 };
            if (found && key_bloom_bit(n, 2) != key_bloom_bit(names[0], 2))
                continue;
            memcpy(names[found++], n, sizeof(n));
        }
    CHECK_U64(found, 3);

    setup();
    g_cfg.message_keys[0]    = names[0];
    g_cfg.message_key_count  = 1;
    g_cfg.time_keys[0]       = names[1];
    g_cfg.time_key_count     = 1;
    g_cfg.severity_keys[0]   = names[2];
    g_cfg.severity_keys[1]   = names[2];
    g_cfg.severity_keys[2]   = names[0];
    g_cfg.severity_key_count = 3;
    parse_config_index(&g_cfg);
    CHECK(g_cfg.role_slot[__builtin_ctzll(key_bloom_bit(names[0], 2))].count == PARSE_SLOT_WALK);

    char line[160];
    snprintf(line, sizeof(line), "{\"%s\":\"warn\",\"%s\":1756000000,\"%s\":\"error\",\"other\":1}",
             names[0], names[1], names[2]);
    parsed_line pl;
    CHECK(run(line, &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "warn");
    CHECK(pl.has_ts);
    CHECK(pl.severity == LOG_SEV_ERROR);
    check_field(&pl, "other", "1");
    CHECK_U64(pl.field_count, 1);
}

static void test_key_candidates_by_prefix(void)
{
    setup();
    g_cfg.message_keys[0]    = "m";
    g_cfg.message_keys[1]    = "ms";
    g_cfg.message_keys[2]    = "message";
    g_cfg.message_key_count  = 3;
    g_cfg.severity_keys[0]   = "l";
    g_cfg.severity_key_count = 1;

    parsed_line pl;
    CHECK(run("{\"m\":\"one\",\"l\":\"error\"}", &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "one");
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK_U64(pl.field_count, 0);

    CHECK(run("{\"ms\":\"two\"}", &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "two");
    CHECK_U64(pl.field_count, 0);

    CHECK(run("{\"mx\":\"a\",\"mes\":\"b\",\"messages\":\"c\",\"lvl\":\"d\",\"message\":\"three\"}",
              &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "three");
    CHECK(pl.severity == LOG_SEV_UNKNOWN);
    check_field(&pl, "mx", "a");
    check_field(&pl, "mes", "b");
    check_field(&pl, "messages", "c");
    check_field(&pl, "lvl", "d");
    CHECK_U64(pl.field_count, 4);

    CHECK(run("{\"message\":\"later\",\"m\":\"first\"}", &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "first");
}

void suite_parse(void)
{
    arena_init(&g_arena, 16 * 1024);

    test_run("parse/many-json-layouts", test_many_json_layouts);
    test_run("parse/least-recent-layout-goes", test_least_recent_layout_goes);
    test_run("parse/search-stops-and-resumes", test_search_stops_and_resumes);
    test_run("parse/roles-in-every-column", test_roles_in_every_column);
    test_run("parse/wide-json-layouts", test_wide_json_layouts);
    test_run("parse/random-json-layouts", test_random_json_layouts);
    test_run("parse/verified-json-layout", test_verified_json_layout);
    test_run("parse/json-positions", test_json_positions);
    test_run("parse/skipped-null-columns", test_skipped_null_columns);
    test_run("parse/json-position-limits", test_json_position_limits);
    test_run("parse/json-position-boundaries", test_json_position_boundaries);
    test_run("parse/filter-bit-of-a-written-name", test_filter_bit_of_a_written_name);
    test_run("parse/plain-line", test_plain_line_untouched);
    test_run("parse/severity-from-fields", test_severity_from_fields);
    test_run("parse/not-an-object", test_not_an_object);
    test_run("parse/lifts-core-keys", test_lifts_message_severity_time);
    test_run("parse/names-the-member-the-time-came-from", test_names_the_member_the_time_came_from);
    test_run("parse/key-priority", test_key_priority);
    test_run("parse/numeric-timestamps", test_numeric_timestamps);
    test_run("parse/fractional-timestamps", test_fractional_timestamps);
    test_run("parse/numeric-timestamp-overflow", test_numeric_timestamp_overflow);
    test_run("parse/severity-spellings", test_severity_spellings);
    test_run("parse/field-lifting", test_field_lifting);
    test_run("parse/lift-nulls", test_lift_nulls);
    test_run("parse/duplicate-keys-lift-once", test_duplicate_keys_lift_once);
    test_run("parse/field-limits", test_field_limits);
    test_run("parse/says-when-the-fields-are-not-the-whole-line",
             test_says_when_the_fields_are_not_the_whole_line);
    test_run("parse/disabled", test_disabled_and_oversized);
    test_run("parse/declining-resets-the-scratch", test_declining_still_resets_the_scratch);
    test_run("parse/wrong-typed-keys", test_wrong_typed_keys);
    test_run("parse/custom-keys", test_custom_keys);
    test_run("parse/indexed-config-agrees", test_indexed_config_agrees);
    test_run("parse/repeated-json-keys", test_repeated_json_keys);
    test_run("parse/json-prefix-fallback", test_json_prefix_fallback);
    test_run("parse/rewritten-nested-values-have-layouts", test_rewritten_nested_values_have_layouts);
    test_run("parse/changing-json-fields", test_changing_json_fields);
    test_run("parse/long-values-in-repeated-lines", test_long_values_in_repeated_lines);
    test_run("parse/more-members-than-columns", test_more_members_than_columns);
    test_run("parse/golden", test_golden);
    test_run("parse/members-without-a-role-stay-fields", test_members_without_a_role_stay_fields);
    test_run("parse/cut-values-move-with-their-fields", test_cut_values_move_with_their_fields);
    test_run("parse/no-member-is-lost", test_no_member_is_lost);
    test_run("parse/layouts-with-a-second-member", test_layouts_with_a_second_member);
    test_run("parse/layouts-with-a-repeated-name", test_layouts_with_a_repeated_name);
    test_run("parse/the-name-of-a-numbered-level", test_the_name_of_a_numbered_level);
    test_run("parse/loggers-with-other-names", test_loggers_with_other_names);
    test_run("parse/the-first-names-go-first", test_the_first_names_go_first);
    test_run("parse/numbers-that-are-no-syslog-levels", test_numbers_that_are_no_syslog_levels);
    test_run("parse/key-candidates-by-prefix", test_key_candidates_by_prefix);
    test_run("parse/empty-candidate-matches-nothing", test_empty_candidate_matches_nothing);
    test_run("parse/role-slots-that-overflow", test_role_slots_that_overflow);

    arena_free(&g_arena);
    buf_free(&g_rendered);
    buf_free(&walked_text);
    buf_free(&indexed_text);
}
