#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "record.h"
#include "redact.h"
#include "suites.h"
#include "test.h"
#include "text.h"
#include "util.h"

static arena g_scratch;
static buf   g_out;
static bool  g_init;

static arena *scratch(void)
{
    if (!g_init) {
        arena_init(&g_scratch, 32 * 1024);
        g_init = true;
    }
    return &g_scratch;
}

static redact_rule std_rule(void)
{
    redact_rule r         = { 0 };
    r.keys[r.key_count++] = "password";
    r.keys[r.key_count++] = "token";
    r.keys[r.key_count++] = "api_key";
    r.keys[r.key_count++] = "auth";
    r.keys[r.key_count++] = "secret";
    r.shapes = REDACT_SHAPE_BEARER | REDACT_SHAPE_JWT | REDACT_SHAPE_AWS_KEY |
               REDACT_SHAPE_GCP_KEY | REDACT_SHAPE_PEM;
    return r;
}

static uint32_t scan_masked(const redact_rule *r, const char *s, size_t len, redact_span *spans,
                            uint32_t cap)
{
    redact_plan plan;
    redact_plan_init(&plan, r);
    return redact_may_mask(&plan, s, len) ? redact_scan_all(r, s, len, spans, cap) : 0;
}

static bool contains(const char *hay, size_t hay_len, const char *needle)
{
    size_t n = strlen(needle);
    if (hay_len < n)
        return false;
    for (size_t i = 0; i + n <= hay_len; i++)
        if (hay[i] == needle[0] && memcmp(hay + i, needle, n) == 0)
            return true;
    return false;
}

static char *exact_copy(const char *s, size_t n)
{
    char *p = malloc(n ? n : 1);
    if (!p)
        abort();
    return memcpy(p, s, n);
}

#define CHECK_MASKED(rule, in, want, want_n)                                                   \
    do {                                                                                       \
        size_t      len_  = strlen(in);                                                        \
        char       *text_ = exact_copy((in), len_);                                            \
        const char *msg_  = text_;                                                             \
        uint32_t    n_    = redact_apply((rule), scratch(), &g_out, &msg_, &len_, nullptr, 0); \
        CHECK_U64(n_, (want_n));                                                               \
        CHECK_MEM(msg_, len_, (want));                                                         \
        free(text_);                                                                           \
    } while (0)

static void test_shape_after_a_long_token(void)
{
    redact_rule r = std_rule();
    char        in[256], want[256];
    char        run[71];
    memset(run, 'x', 70);
    run[70] = '\0';

    CHECK_MASKED(&r, "abc-AKIAIOSFODNN7EXAMPLE end", "abc-[REDACTED] end", 1);

    snprintf(in, sizeof(in), "%s-AKIAIOSFODNN7EXAMPLE end", run);
    snprintf(want, sizeof(want), "%s-[REDACTED] end", run);
    CHECK_MASKED(&r, in, want, 1);

    snprintf(in, sizeof(in),
             "%s.eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl end", run);
    snprintf(want, sizeof(want), "%s.[REDACTED] end", run);
    CHECK_MASKED(&r, in, want, 1);

    snprintf(in, sizeof(in), "%s_%s_AKIAIOSFODNN7EXAMPLE end", run, run);
    snprintf(want, sizeof(want), "%s_%s_[REDACTED] end", run, run);
    CHECK_MASKED(&r, in, want, 1);

    CHECK_MASKED(&r, "see -AKIAIOSFODNN7EXAMPLE end", "see -[REDACTED] end", 1);
    CHECK_MASKED(&r, "see .eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl end",
                 "see .[REDACTED] end", 1);
    CHECK_MASKED(&r, "see _ya29.a0AfH6SMBx1234567890abcdef end", "see _[REDACTED] end", 1);

    snprintf(in, sizeof(in), "%spassword=hunter2 end", run);
    CHECK_MASKED(&r, in, in, 0);
}

static void test_plain_words_and_keys(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "token", "token", 0);
    CHECK_MASKED(&r, "token expired for user", "token expired for user", 0);
    CHECK_MASKED(&r, "token=abc123 next", "token=[REDACTED] next", 1);
    CHECK_MASKED(&r, "token: abc123, next", "token: [REDACTED], next", 1);
    CHECK_MASKED(&r, "a token=abc123", "a token=[REDACTED]", 1);
    CHECK_MASKED(&r, "x.token=abc123 y_token: def456", "x.token=[REDACTED] y_token: [REDACTED]", 2);
    CHECK_MASKED(&r, "tokens=abc123 mytoken=abc123", "tokens=abc123 mytoken=abc123", 0);
    CHECK_MASKED(&r, "token=", "token=", 0);
    CHECK_MASKED(&r, "9token=abc 1=2 a=b", "9token=abc 1=2 a=b", 0);
}

static void test_borrowed_fields_agree_with_copies(void)
{
    static const struct {
        const char *line;
        const char *key;
        const char *value;
        const char *want;
    } cases[] = {
        { "id=7 path=/items/123", "path", "/items/123", "/items/123" },
        { "id=7 env.Api-Key=x", "env.Api-Key", "x", REDACT_MASK },
        { "id=7 code=none", "code", "none", "none" },
        { "id=7 a=next", "token", "next", REDACT_MASK },
        { "id=7 code=none", "code", "token=abc", "token=" REDACT_MASK },
        { "id=7 token", "token", "7", REDACT_MASK },
        { "id=7 value=xtoken=abc", "value", "token=abc", "token=" REDACT_MASK },
        { "id=7 path=foo", "path", "", "" },
    };
    redact_rule rule = std_rule();
    redact_plan plan;
    redact_plan_init(&plan, &rule);
    for (size_t i = 0; i < _Countof(cases); i++) {
        const char *line = cases[i].line;
        const char *key = strstr(line, cases[i].key);
        const char *value = strstr(line, cases[i].value);
        char key_copy[48], value_copy[48];
        snprintf(key_copy, sizeof(key_copy), "%s", cases[i].key);
        snprintf(value_copy, sizeof(value_copy), "%s", cases[i].value);
        log_field fields[] = {
            { line, 2, line + 3, 1 },
            { key ? key : key_copy, (uint32_t)strlen(key_copy),
              value ? value : value_copy, (uint32_t)strlen(value_copy) }
        };
        log_field copies[] = { fields[0], fields[1] };
        char first[] = "id";
        copies[0].key = first;
        copies[1].key = key_copy;
        copies[1].val = value_copy;
        const char *a = line, *b = line;
        size_t an = strlen(a), bn = an;
        buf out = BUF_INIT;
        uint32_t na = redact_apply_plan(&plan, scratch(), &out, &a, &an, fields, 2);
        uint32_t nb = redact_apply_plan(&plan, scratch(), &g_out, &b, &bn, copies, 2);
        CHECK_U64(na, nb);
        CHECK(an == bn && memcmp(a, b, an) == 0);
        CHECK_MEM(fields[1].val, fields[1].val_len, cases[i].want);
        CHECK_MEM(copies[1].val, copies[1].val_len, cases[i].want);
        buf_free(&out);
    }

    const char *short_msg = "authx";
    size_t len = 5;
    log_field short_field = { short_msg, 4, short_msg + 4, 1 };
    CHECK_U64(redact_apply_plan(&plan, scratch(), &g_out, &short_msg, &len, &short_field, 1), 1);
    CHECK_MEM(short_field.val, short_field.val_len, REDACT_MASK);
}

// Compare the pipeline's fresh parsed-line entry point with the public
// span API. Changing a rule on the same plan must reset every cached decision.
static uint32_t compare_parsed_mask(redact_plan *plan, parsed_line *pl)
{
    parsed_line copy = *pl;
    buf ref = { 0 };
    uint32_t want = redact_apply_plan(plan, scratch(), &ref, &copy.msg, &copy.msg_len,
                                      copy.fields, copy.field_count);
    uint32_t got = redact_apply_line(plan, scratch(), &g_out, pl);
    CHECK_U64(got, want);
    CHECK(pl->msg_len == copy.msg_len && !memcmp(pl->msg, copy.msg, copy.msg_len));
    CHECK_U64(pl->field_count, copy.field_count);
    for (uint32_t i = 0; i < pl->field_count; i++) {
        const log_field *a = &pl->fields[i], *b = &copy.fields[i];
        CHECK(a->key_len == b->key_len && !memcmp(a->key, b->key, b->key_len));
        CHECK(a->val_len == b->val_len && !memcmp(a->val, b->val, b->val_len));
    }
    buf_free(&ref);
    return got;
}

static void test_mask_parsed_text(void)
{
    static const char *const keys[] = { "PiD", "application", "THREAD", "logger", "unused" };
    static const char *const lines[] = {
        "2026-08-24T10:11:33Z  INFO 9 --- [api] [thread1] a.B : ok",
        "2026-08-24T10:11:33Z  INFO 9 --- [token=fake] [thread1] a.B : ok",
        "2026-08-24T10:11:33Z  INFO 9 --- [api] [ token=fake] a.B : ok",
        "2026-08-24T10:11:33Z  INFO 9 --- [api] [thread1] token=fake : ok",
        "2026-08-24T10:11:33Z  INFO 9 --- [api] [thread1] a.B : token=fake",
        "2026-08-24T10:11:33Z  INFO 9 --- [api] [thread1] a.B : trace\n  token=fake",
        "2026-08-24T10:11:33Z  INFO 9 --- [api] [thread1] a.B : ",
        "2026-08-24T10:11:33Z  INFO 9 --- [thread1] a.B : token=fake",
    };
    json_parse_config cfg;
    parse_config_defaults(&cfg);
    parse_config_index(&cfg);
    redact_plan plan;
    for (size_t j = 0; j < _Countof(keys); j++) {
        redact_rule rule = { .keys = { "token", keys[j] }, .key_count = 2 };
        redact_plan_init(&plan, &rule);
        for (size_t i = 0; i < _Countof(lines); i++) {
            arena_reset(scratch());
            parsed_line pl = { 0 };
            CHECK(text_parse(TEXT_SPRING, scratch(), &cfg, lines[i], strlen(lines[i]), &pl));
            CHECK((pl.layout == RECORD_KEYS_SPRING) == (i + 1 < _Countof(lines)));
            uint32_t masked = compare_parsed_mask(&plan, &pl);
            if (i == 0)
                CHECK_U64(masked, j < 4 ? 1 : 0);
            if (i >= 1 && i <= 5)
                CHECK(masked > 0);
        }
    }

    redact_rule rule = std_rule();
    redact_plan_init(&plan, &rule);
    for (unsigned i = 0; i < 306; i++) {
        char line[480];
        int n = snprintf(line, sizeof(line),
                         "2026-08-24T10:11:33Z  INFO 9 --- [api] [%*s] a.B : token=fake",
                         (int)i, "w");
        arena_reset(scratch());
        parsed_line pl = { 0 };
        CHECK(text_parse(TEXT_SPRING, scratch(), &cfg, line, (size_t)n, &pl));
        CHECK_U64(compare_parsed_mask(&plan, &pl), 1);
    }

    bool verified = false;
    for (unsigned i = 0; i < 200; i++) {
        const char *line = i % 2 ? "a=0 b=1 c=2 d=3 e=4 f=\"token=fake\""
                                 : "a=0 b=1 c=2 d=3 e=4 f=\"trace=okay\"";
        arena_reset(scratch());
        parsed_line pl = { 0 };
        CHECK(text_probe_logfmt_single(scratch(), &cfg, line, strlen(line), &pl));
        verified |= pl.layout_id != 0;
        CHECK_U64(compare_parsed_mask(&plan, &pl), i % 2 ? 2 : 0);
    }
    CHECK(verified);
}

static void test_mask_verified_json(void)
{
    static const char *const lines[] = {
        "{\"msg\":\"ok\",\"a\":1,\"b\":\"ok\"}",
        "{\"msg\":\"ok\",\"a\":2,\"b\":\"token=x\"}",
        "{\"msg\":\"ok\",\"a\":1,\"b\":\"tok\\u0065n=fake\"}",
        "{\"msg\":\"token=fake\",\"a\":1,\"b\":3}",
        "{\"msg\":\"ok\",\"a\":4,\"TOKEN\":\"x\"}",
        "{\"msg\":\"ok\",\"a\":1,\"b\":\"\"}",
        "{\"msg\":\"ok\",\"a\":1,\"b\":\"token=\"}",
    };
    json_parse_config cfg;
    parse_config_defaults(&cfg);
    parse_config_index(&cfg);
    parse_layout layout = { 0 };
    parsed_line pl;
    buf rendered = { 0 };
    redact_plan plan;
    for (unsigned pass = 0; pass < 4; pass++) {
        redact_rule rule = { .keys = { "token", "B" }, .key_count = (pass % 2) + 1 };
        redact_plan_init(&plan, &rule);
        for (unsigned j = 0; j < 2; j++) {
            for (size_t i = 0; i < _Countof(lines); i++) {
                if (i)
                    layout.wait = 1;
                CHECK(parse_line_cached(scratch(), &rendered, &cfg, lines[i], strlen(lines[i]),
                                        &pl, &layout));
                if (i == 4)
                    CHECK_U64(pl.layout_id, 0);
                if (j && i == 0)
                    CHECK(pl.layout_id && pl.layout_id == layout.known[layout.start].id);
                uint32_t masked = compare_parsed_mask(&plan, &pl);
                if (i == 0)
                    CHECK_U64(masked, pass % 2);
                if (i >= 1 && i <= 4)
                    CHECK(masked >= 1);
                if (i == 5)
                    CHECK_U64(masked, 0);
            }
        }
    }
    buf_free(&rendered);
}

static void test_masks_by_layout(void)
{
    static const char *const rows[] = {
        "{\"msg\":\"ok\",\"a\":1,\"b\":2}",
        "{\"msg\":\"ok\",\"a\":1,\"token\":2}",
        "{\"msg\":\"ok\",\"a\":1,\"c\":2}",
        "{\"msg\":\"ok\",\"token\":1,\"c\":2}",
    };
    json_parse_config cfg;
    parse_config_defaults(&cfg);
    parse_config_index(&cfg);
    static parse_layout same[_Countof(rows)], shared;
    buf                 rendered = { 0 };
    redact_plan         plan;
    redact_rule         rule = { .keys = { "token" }, .key_count = 1 };
    redact_plan_init(&plan, &rule);
    for (unsigned pass = 0; pass < 80; pass++) {
        for (size_t i = 0; i < _Countof(rows); i++) {
            parsed_line pl;
            CHECK(parse_line_cached(scratch(), &rendered, &cfg, rows[i], strlen(rows[i]), &pl,
                                    pass % 2 ? &shared : &same[i]));
            if (pass > 40)
                CHECK(pl.layout_id && (pass % 2 || pl.layout_id % JSON_KEY_SETS == 0));
            CHECK_U64(compare_parsed_mask(&plan, &pl), i % 2);
        }
    }
    CHECK_U64(shared.keys.count, _Countof(rows));
    buf_free(&rendered);
}

static void test_mask_raw_json(void)
{
    static const char *const rows[] = {
        "{\"id\":1,\"note\":\"value=okay\"}",
        "{\"id\":2,\"note\":\"value=okay\"}",
        "{\"id\":3,\"note\":\"value=okay\"}",
        "{\"id\":4,\"note\":\"token=fake\"}",
        "{\"id\":5,\"note\":\"tok\\u0065n=fake\"}",
        "{\"id\":6,\"note\":\"value=okay\"}",
    };
    json_parse_config cfg;
    parse_config_defaults(&cfg);
    parse_config_index(&cfg);
    parse_layout layout = { 0 };
    redact_plan plan;
    buf rendered = { 0 };
    parsed_line warm;
    for (unsigned i = 0; i < 20; i++)
        CHECK(parse_line_cached(scratch(), &rendered, &cfg, rows[0], strlen(rows[0]), &warm, &layout));
    for (unsigned pass = 0; pass < 2; pass++) {
        redact_rule rule = { .keys = { "token", "note" }, .key_count = pass + 1 };
        redact_plan_init(&plan, &rule);
        for (size_t i = 0; i < _Countof(rows); i++) {
            parsed_line pl;
            CHECK(parse_line_cached(scratch(), &rendered, &cfg, rows[i], strlen(rows[i]),
                                    &pl, &layout));
            if (i == 2 || i == 3)
                CHECK(pl.json_in_message);
            if (i == 4)
                CHECK(!pl.json_in_message);
            uint32_t n = compare_parsed_mask(&plan, &pl);
            CHECK((n != 0) == (pass || i == 3 || i == 4));
        }
    }
    buf_free(&rendered);
}

static void test_mask_secrets_in_repeated_json(void)
{
    static const char *const shapes[][2] = {
        { "{\"id\":1,\"note\":\"", "\"}" },
        { "{\"level\":\"info\",\"msg\":\"request served\",\"query\":\"", "\"}" },
        { "{\"query\":\"", "\",\"level\":\"info\",\"msg\":\"request served\"}" },
        { "{\"level\":\"info\",\"msg\":\"served ", "\",\"status\":200}" },
        { "{\"msg\":\"ok\",\"none\":null,\"deep\":{\"q\":\"", "\"},\"status\":200}" },
        { "{\"a.b\":\"", "\",\"msg\":\"mixed names\",\"statusCode\":200}" },
    };
    static const int widths[] = { 8, 20, 240, 249, 250, 300, 700 };
    json_parse_config cfg;
    parse_config_defaults(&cfg);
    parse_config_index(&cfg);
    buf         rendered = { 0 };
    redact_plan plan;
    redact_rule rule = { .keys = { "token" }, .key_count = 1 };
    redact_plan_init(&plan, &rule);
    for (size_t s = 0; s < _Countof(shapes); s++) {
        for (size_t w = 0; w < _Countof(widths); w++) {
            parse_layout layout = { 0 };
            for (int i = 0; i < 60; i++) {
                bool secret = i > 30 && i % 5 == 0;
                char line[1024];
                snprintf(line, sizeof(line), "%s%s=%0*d%s", shapes[s][0], secret ? "token" : "value",
                         widths[w], i, shapes[s][1]);
                parsed_line pl;
                CHECK(parse_line_cached(scratch(), &rendered, &cfg, line, strlen(line), &pl, &layout));
                CHECK((compare_parsed_mask(&plan, &pl) != 0) == secret);
            }
        }
    }
    buf_free(&rendered);
}

static void test_plan_is_the_rule(void)
{
    static const char *const LINES[] = {
        "login ok password=hunter2 user=bob",
        "X-Api-Key: sk-treasure123 and DB_PASSWORD=\"p w\" and oauth=fine",
        "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
        "nothing to see here, move along",
        "{\"user\":\"bob\",\"secret\":\"s3cr3t\",\"n\":1}",
        "AKIAIOSFODNN7EXAMPLE and token=t0k3n and session=open",
    };
    redact_rule r = std_rule();
    redact_plan plan;
    redact_plan_init(&plan, &r);

    static buf out_rule, out_plan;
    for (int round = 0; round < 3; round++) {
        for (size_t i = 0; i < _Countof(LINES); i++) {
            const char *a = LINES[i], *b = LINES[i];
            size_t      an = strlen(a), bn = an;
            log_field   fa[2] = { { .key = "password", .key_len = 8, .val = "hunter2", .val_len = 7 },
                                  { .key = "note", .key_len = 4, .val = "token=abc", .val_len = 9 } };
            log_field   fb[2] = { fa[0], fa[1] };

            uint32_t na = redact_apply(&r, scratch(), &out_rule, &a, &an, fa, 2);
            uint32_t nb = redact_apply_plan(&plan, scratch(), &out_plan, &b, &bn, fb, 2);
            CHECK_U64(nb, na);
            CHECK_U64(bn, an);
            CHECK(memcmp(b, a, an) == 0);
            for (int f = 0; f < 2; f++) {
                CHECK_U64(fb[f].val_len, fa[f].val_len);
                CHECK(memcmp(fb[f].val, fa[f].val, fa[f].val_len) == 0);
            }
            CHECK_MEM(fb[0].val, fb[0].val_len, REDACT_MASK);
            CHECK_MEM(fb[1].val, fb[1].val_len, "token=" REDACT_MASK);
        }
    }

    r.keys[0] = "user";
    redact_plan_init(&plan, &r);
    const char *m  = "password=hunter2 user=bob";
    size_t      mn = strlen(m);
    CHECK_U64(redact_apply_plan(&plan, scratch(), &out_plan, &m, &mn, nullptr, 0), 1);
    CHECK_MEM(m, mn, "password=hunter2 user=[REDACTED]");

    buf_free(&out_rule);
    buf_free(&out_plan);
}

static void test_near_misses_cost_a_walk(void)
{
    static const char *const UNITS[] = {
        "eyJ-", "AIza-", "-e", "GOOG1-", "a.b_", "\"a", "\\u0022", "\\x5C\\x22", "\\u0022token\\u0022 ",
        "[token]\\u0022 ", "token\\u003d ", "token\\", "token\x1b[0m ", "token\x1b[0m\x1b[1m", "token\x1b[",
        "token\\u001b[0m ", "\x1b[0;", "Bearer\\t ", "basic\\u0009", "bearer\\",
        "x://a:b", "x://a@", "x://a@b:c", "x:\\/\\/a:", "x://a:1/", "a@b:c", "a:b:c\\@", ":", "@",
        "<token>", "<token ", "<token>x</", "<a:", "<token><![CDATA[", "\\u003ctoken\\u003ex", "<token></token>",
        "<token>]]><![CDATA[",
        "--token ", "--token a ", "--token \"a", "--token {\" ", "\"--token\",", "'--token' '", "\"--token\" \\n",
        "--token \x1b[\\\"", "-token\\x1b[0m",
    };
    static char              line[512 * 1024];
    static redact_span       spans[REDACT_MAX_SPANS];
    redact_rule              r = std_rule();

    for (size_t u = 0; u < _Countof(UNITS); u++) {
        size_t ul = strlen(UNITS[u]), n = 0;
        while (n + ul <= sizeof(line)) {
            memcpy(line + n, UNITS[u], ul);
            n += ul;
        }
        struct timespec t0, t1;
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t0);
        uint32_t found = scan_masked(&r, line, n, spans, REDACT_MAX_SPANS);
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t1);
        double took = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
        CHECK_U64(found, 0);
        CHECK(took < 1.0);
    }
}

static void test_scan_with_no_room(void)
{
    redact_rule r    = std_rule();
    const char *line = "password=hunter2 token=abc";
    redact_span spans[1] = { { 0xdead, 0xbeef } };
    CHECK_U64(scan_masked(&r, line, strlen(line), spans, 0), 0);
    CHECK_U64(spans[0].start, 0xdead);
    CHECK_U64(spans[0].end, 0xbeef);
}

static void test_clean_line_untouched(void)
{
    redact_rule r   = std_rule();
    const char *in  = "GET /healthz 200 3ms user=bob region=eu";
    const char *msg = in;
    size_t      len = strlen(in);
    uint32_t    n   = redact_apply(&r, scratch(), &g_out, &msg, &len, nullptr, 0);
    CHECK_U64(n, 0);
    CHECK(msg == in);
    CHECK_U64(len, strlen(in));
}

static void test_logfmt_password(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "login ok user=bob password=hunter2 n=1",
                 "login ok user=bob password=[REDACTED] n=1", 1);
}

static void test_quoted_value_with_escapes(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "err=x password=\"a \\\"b\\\" c\" k=v", "err=x password=\"[REDACTED]\" k=v",
                 1);
    CHECK_MASKED(&r, "password=\"oops it never closes", "password=\"[REDACTED]", 1);
}

static void test_colon_form(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "api_key: abc123 rest of prose", "api_key: [REDACTED] rest of prose", 1);
    CHECK_MASKED(&r, "retry after 5s: waiting", "retry after 5s: waiting", 0);
}

static void test_json_pair_inside_text(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "refused {\"token\":\"abc\",\"a\":1}",
                 "refused {\"token\":\"[REDACTED]\",\"a\":1}", 1);
}

static void test_serialised_pairs(void)
{
    redact_rule r = std_rule();

    CHECK_MASKED(&r, "{\"event\":\"login\",\"payload\":\"{\\\"user\\\":\\\"bob\\\",\\\"password\\\":\\\"hunter2\\\"}\"}",
                 "{\"event\":\"login\",\"payload\":\"{\\\"user\\\":\\\"bob\\\",\\\"password\\\":\\\"[REDACTED]\\\"}\"}", 1);

    CHECK_MASKED(&r, "request body: {\\\"user\\\":\\\"bob\\\",\\\"password\\\":\\\"hunter2\\\"}",
                 "request body: {\\\"user\\\":\\\"bob\\\",\\\"password\\\":\\\"[REDACTED]\\\"}", 1);

    CHECK_MASKED(&r, "{\"log\":\"{\\\"payload\\\":\\\"{\\\\\\\"password\\\\\\\":\\\\\\\"hunter2\\\\\\\"}\\\"}\"}",
                 "{\"log\":\"{\\\"payload\\\":\\\"{\\\\\\\"password\\\\\\\":\\\\\\\"[REDACTED]\\\\\\\"}\\\"}\"}", 1);

    CHECK_MASKED(&r, "{\\\"password\\\":\\\"a\\\\\\\"b\\\",\\\"n\\\":1}",
                 "{\\\"password\\\":\\\"[REDACTED]\\\",\\\"n\\\":1}", 1);

    CHECK_MASKED(&r, "{\\\"password\\\":\\\"a\\\\\\\\\\\",\\\"n\\\":1}",
                 "{\\\"password\\\":\\\"[REDACTED]\\\",\\\"n\\\":1}", 1);

    CHECK_MASKED(&r, "{\"msg\":\"login password=\\\"hunter2\\\" ok\"}",
                 "{\"msg\":\"login password=\\\"[REDACTED]\\\" ok\"}", 1);

    CHECK_MASKED(&r, "{\\\"token\\\":12345,\\\"a\\\":1} and {\\\"token\\\":777}\\\"",
                 "{\\\"token\\\":[REDACTED],\\\"a\\\":1} and {\\\"token\\\":[REDACTED]}\\\"", 2);

    CHECK_MASKED(&r, "{\\\"password\\\":\\\"it never closes",
                 "{\\\"password\\\":\\\"[REDACTED]", 1);

    CHECK_MASKED(&r, "{\\\"password\\\":\\\"\\\",\\\"user\\\":\\\"bob\\\",\\\"token\\\":\\\"[REDACTED]\\\"}",
                 "{\\\"password\\\":\\\"\\\",\\\"user\\\":\\\"bob\\\",\\\"token\\\":\\\"[REDACTED]\\\"}", 0);
}

static void test_case_and_suffix(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "DB_PASSWORD=x X-Api-Key: y oauth=keep",
                 "DB_PASSWORD=[REDACTED] X-Api-Key: [REDACTED] oauth=keep", 2);
    CHECK_MASKED(&r, "Authorization=custom", "Authorization=custom", 0);
}

static void test_empty_value_untouched(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "password= next=1", "password= next=1", 0);
    CHECK_MASKED(&r, "token=\"\" done", "token=\"\" done", 0);
    CHECK_MASKED(&r, "password: |\n  \nkind: event", "password: |\n  \nkind: event", 0);
    CHECK_MASKED(&r, "token: >-\r\n\t\r\nkind: event", "token: >-\r\n\t\r\nkind: event", 0);
    CHECK_MASKED(&r, "password: |\n  \n  value\nkind: event",
                 "password: |\n  [REDACTED]\nkind: event", 1);
    CHECK_MASKED(&r, "password: |\n  \ntoken: value",
                 "password: |\n  \ntoken: [REDACTED]", 1);
}

static void test_bearer_and_basic(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r,
                 "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc "
                 "and Basic dXNlcjpwYXNzd29yZDEyMw==",
                 "Authorization: Bearer [REDACTED] and Basic [REDACTED]", 2);
    CHECK_MASKED(&r, "Basic auth failed for bob", "Basic auth failed for bob", 0);
    CHECK_MASKED(&r, "Basically abcdefghijklmnopqrstuvwxyz", "Basically abcdefghijklmnopqrstuvwxyz",
                 0);
    CHECK_MASKED(&r, "hdr Bearer  abcdefghijklmnopqrstuvwxyz", "hdr Bearer  [REDACTED]", 1);
    CHECK_MASKED(&r, "hdr Bearer\tabcdefghijklmnopqrstuvwxyz", "hdr Bearer\t[REDACTED]", 1);
    CHECK_MASKED(&r, "{\"h\":\"x Bearer abcdefghijklmnop\\/qrstuvwxyz0123\"}",
                 "{\"h\":\"x Bearer [REDACTED]\"}", 1);
    CHECK_MASKED(&r, "{\"h\":\"x Basic dXNlcjpwYXNzd29y\\u002BZDEyMw==\"}",
                 "{\"h\":\"x Basic [REDACTED]\"}", 1);
}

static void test_doubled_scheme_under_a_key(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "token: Bearer Bearer abcdefghijklmnop",
                 "token: [REDACTED]", 1);
    CHECK_MASKED(&r, "token: Bearer Basic abcdefghijklmnop",
                 "token: [REDACTED]", 1);
    CHECK_MASKED(&r, "token: Bearer abcdefghijklmnop expired",
                 "token: [REDACTED] expired", 1);
    CHECK_MASKED(&r, "token: Bearer Bearer", "token: [REDACTED]", 1);
}

static void test_jwt_gate_strictness(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "ctx eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMiJ9.sig9 tail",
                 "ctx [REDACTED] tail", 1);
    CHECK_MASKED(&r, "cut eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMiJ9", "cut [REDACTED]", 1);
    CHECK_MASKED(&r, "eyJhbGciOiJIUzI1NiJ9", "eyJhbGciOiJIUzI1NiJ9", 0);
    CHECK_MASKED(&r, "eyJhbGciOiJIUzI1NiJ9.notbase64at all", "eyJhbGciOiJIUzI1NiJ9.notbase64at all",
                 0);
    CHECK_MASKED(&r, "{\"data\":\"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMiJ9\"}",
                 "{\"data\":\"[REDACTED]\"}", 1);
    CHECK_MASKED(&r, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMiJ9.sig9", "[REDACTED]", 1);
    CHECK_MASKED(&r, "trace-bad-AKIAIOSFODNN7EXAMPLE", "trace-bad-[REDACTED]", 1);
}

static void test_aws_key_boundaries(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "using AKIAIOSFODNN7EXAMPLE now", "using [REDACTED] now", 1);
    CHECK_MASKED(&r, "using AKIAIOSFODNN7EXAMPL now", "using AKIAIOSFODNN7EXAMPL now", 0);
    CHECK_MASKED(&r, "using AKIAIOSFODNN7EXAMPLE2 now", "using AKIAIOSFODNN7EXAMPLE2 now", 0);
    CHECK_MASKED(&r, "xAKIAIOSFODNN7EXAMPLE", "xAKIAIOSFODNN7EXAMPLE", 0);
}

static void test_gcp_key_shapes(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "key AIza" "SyC93b4Fak3K3yF0rT3st1ngPurp0s3XYZW set", "key [REDACTED] set", 1);
    CHECK_MASKED(&r, "key AIzaSyC93b4Fak3K3yF0rT3st1ngPurp0s3XYZ set",
                 "key AIzaSyC93b4Fak3K3yF0rT3st1ngPurp0s3XYZ set", 0);
    CHECK_MASKED(&r, "tok ya29.a0AfH6SMBxFak3T0k3nF0rT3sts done", "tok [REDACTED] done", 1);
    CHECK_MASKED(&r, "ya29.short", "ya29.short", 0);
    CHECK_MASKED(&r, "id GOOG1EXAMPLEFAKEHMACID123456 secret elsewhere",
                 "id [REDACTED] secret elsewhere", 1);
    CHECK_MASKED(&r, "GOOG1SHORT", "GOOG1SHORT", 0);
}

static void test_pem_block(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r,
                 "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\ndef\n-----END RSA PRIVATE KEY----- ok",
                 "[REDACTED] ok", 1);
    CHECK_MASKED(&r, "-----BEGIN PRIVATE KEY-----\nMIIabc", "[REDACTED]", 1);
    CHECK_MASKED(&r, "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----",
                 "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----", 0);

    CHECK_MASKED(&r,
                 "{\"b\":\"-----BEGIN CERTIFICATE-----\\nMIIBcertificatebodycertificatebody\\n"
                 "-----END CERTIFICATE-----\\n"
                 "-----BEGIN PRIVATE KEY-----\\nMIIEsecret\\n-----END PRIVATE KEY-----\\n\"}",
                 "{\"b\":\"-----BEGIN CERTIFICATE-----\\nMIIBcertificatebodycertificatebody\\n"
                 "-----END CERTIFICATE-----\\n[REDACTED]\\n\"}",
                 1);
    CHECK_MASKED(&r, "out=\"issued\\neyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2ln\"",
                 "out=\"issued\\n[REDACTED]\"", 1);
    CHECK_MASKED(&r, "keys:\\tAKIAIOSFODNN7EXAMPLE\\r\\nnext", "keys:\\t[REDACTED]\\r\\nnext", 1);
    CHECK_MASKED(&r, "dir=C:\\token=abc", "dir=C:\\token=[REDACTED]", 1);

    CHECK_MASKED(&r,
                 "-----BEGIN RSA PRIVATE KEY-----\nAAA\n-----END RSA PRIVATE KEY-----\n"
                 "-----BEGIN RSA PRIVATE KEY-----\nBBB\n-----END RSA PRIVATE KEY-----",
                 "[REDACTED]\n[REDACTED]", 2);

    CHECK_MASKED(&r,
                 "-----BEGIN PRIVATE KEY-----\nAAA\n-----END CERTIFICATE-----\n"
                 "-----BEGIN RSA PRIVATE KEY-----\nMIIsecret\n-----END RSA PRIVATE KEY-----",
                 "[REDACTED]", 1);
}

static void test_pem_as_a_keyed_value(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r,
                 "api_key: -----BEGIN RSA PRIVATE KEY-----\nMIIsecret\n"
                 "-----END RSA PRIVATE KEY----- done",
                 "api_key: [REDACTED] done", 1);
    CHECK_MASKED(&r,
                 "api_key: Basic -----BEGIN RSA PRIVATE KEY-----\nMIIsecret\n"
                 "-----END RSA PRIVATE KEY----- done",
                 "api_key: [REDACTED] done", 1);
    CHECK_MASKED(&r, "api_key: \"-----BEGIN RSA PRIVATE KEY-----\" done",
                 "api_key: \"[REDACTED]\" done", 1);
    r.shapes = 0;
    CHECK_MASKED(&r, "api_key: -----BEGIN PRIVATE KEY-----\nMIIsecret\n-----END PRIVATE KEY----- done",
                 "api_key: [REDACTED] done", 1);
}

static void test_mask_idempotent(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "password=[REDACTED] x Bearer [REDACTED]",
                 "password=[REDACTED] x Bearer [REDACTED]", 0);
}

static void test_short_values(void)
{
    redact_rule r = std_rule();
    log_field   f[6];
    f[0] = (log_field){ .key = "password", .key_len = 8, .val = "200", .val_len = 3 };
    f[1] = (log_field){ .key = "token", .key_len = 5, .val = "1", .val_len = 1 };
    f[2] = (log_field){ .key = "note", .key_len = 4, .val = "password=200", .val_len = 12 };
    f[3] = (log_field){ .key = "note", .key_len = 4, .val = "token: 7", .val_len = 8 };
    f[4] = (log_field){ .key = "status", .key_len = 6, .val = "200", .val_len = 3 };
    f[5] = (log_field){ .key = "duration", .key_len = 8, .val = "12", .val_len = 2 };
    const char *msg = "ok";
    size_t      len = 2;
    uint32_t    n   = redact_apply(&r, scratch(), &g_out, &msg, &len, f, 6);
    CHECK_U64(n, 4);
    CHECK_MEM(f[0].val, f[0].val_len, "[REDACTED]");
    CHECK_MEM(f[1].val, f[1].val_len, "[REDACTED]");
    CHECK_MEM(f[2].val, f[2].val_len, "password=[REDACTED]");
    CHECK_MEM(f[3].val, f[3].val_len, "token: [REDACTED]");
    CHECK_MEM(f[4].val, f[4].val_len, "200");
    CHECK_MEM(f[5].val, f[5].val_len, "12");
}

static void test_shortest_matches(void)
{
    redact_rule r = { .shapes = REDACT_SHAPE_BEARER };
    CHECK_MASKED(&r, "Basic YTpi", "Basic [REDACTED]", 1);
    CHECK_MASKED(&r, "via BASIC\tYTpi today", "via BASIC\t[REDACTED] today", 1);
    CHECK_MASKED(&r, "Basic YTo\\/", "Basic [REDACTED]", 1);
    CHECK_MASKED(&r, "Basic YTo\\u002F", "Basic [REDACTED]", 1);
    CHECK_MASKED(&r, "Basic YTo\\u002b", "Basic [REDACTED]", 1);
    CHECK_MASKED(&r, "Basic YTp4eA=\\u003D", "Basic [REDACTED]", 1);
    CHECK_MASKED(&r, "{\"h\":\"Basic YTo\\/eA\\u003d=\"}", "{\"h\":\"Basic [REDACTED]\"}", 1);
    CHECK_MASKED(&r, "Basic auth", "Basic auth", 0);
    CHECK_MASKED(&r, "Basic YWJj", "Basic YWJj", 0);
    CHECK_MASKED(&r, "Basic YTo=", "Basic YTo=", 0);
    CHECK_MASKED(&r, "Basic YTo\\u003d", "Basic YTo\\u003d", 0);
    CHECK_MASKED(&r, "Basic YWI\\/", "Basic YWI\\/", 0);
    CHECK_MASKED(&r, "Basic YTo\\u002", "Basic YTo\\u002", 0);
    CHECK_MASKED(&r, "Bearer YTpi", "Bearer YTpi", 0);
    CHECK_MASKED(&r, "Bearer YTo\\u002F", "Bearer YTo\\u002F", 0);
    CHECK_MASKED(&r, "Basic dTpwYXNz", "Basic [REDACTED]", 1);
    r.keys[r.key_count++] = "token";
    r.keys[r.key_count++] = "id";
    CHECK_MASKED(&r, "id=x", "id=[REDACTED]", 1);
    CHECK_MASKED(&r, "ID:y", "ID:[REDACTED]", 1);
    CHECK_MASKED(&r, "id=", "id=", 0);

    log_field fields[] = {
        { "id", 2, "q", 1 }, { "user[ID]", 8, "z", 1 },
        { "a", 1, "id=x", 4 }, { "d", 1, "ok", 2 },
    };
    const char *msg = nullptr;
    size_t      len = 0;
    CHECK_U64(redact_apply(&r, scratch(), &g_out, &msg, &len, fields, _Countof(fields)), 3);
    CHECK_MEM(fields[0].val, fields[0].val_len, REDACT_MASK);
    CHECK_MEM(fields[1].val, fields[1].val_len, REDACT_MASK);
    CHECK_MEM(fields[2].val, fields[2].val_len, "id=" REDACT_MASK);
    CHECK_MEM(fields[3].val, fields[3].val_len, "ok");
}

static void test_fields_masking(void)
{
    redact_rule r = std_rule();
    log_field   f[4];
    f[0] = (log_field){ .key = "password", .key_len = 8, .val = "hunter2", .val_len = 7 };
    f[1] = (log_field){ .key = "note",
                        .key_len = 4,
                        .val     = "call me AKIAIOSFODNN7EXAMPLE ok",
                        .val_len = 31 };
    f[2] = (log_field){ .key = "token", .key_len = 5, .val = "x", .val_len = 0 };
    f[3] = (log_field){ .key     = "payload",
                        .key_len = 7,
                        .val     = "{\"password\":\"x\"}",
                        .val_len = 16 };
    const char *msg = "m";
    size_t      len = 1;
    uint32_t    n   = redact_apply(&r, scratch(), &g_out, &msg, &len, f, 4);
    CHECK_U64(n, 3);
    CHECK_MEM(f[0].val, f[0].val_len, "[REDACTED]");
    CHECK_MEM(f[1].val, f[1].val_len, "call me [REDACTED] ok");
    CHECK_U64(f[2].val_len, 0);
    CHECK_MEM(f[3].val, f[3].val_len, "{\"password\":\"[REDACTED]\"}");
    CHECK_MEM(msg, len, "m");
}

static void test_folded_field_suffixes(void)
{
    redact_rule rule = { .keys = { "x", "pw", "app-k", "id_", "pin" }, .key_count = 5 };
    static const struct {
        const char *name;
        bool        mask;
    } cases[] = {
        { "x", true },          { "prefix.X", true },      { "prefixx", false },
        { "request[pW]", true }, { "user_pw", true },       { "user_aw", false },
        { "APP_K", true },      { "client.app-k", true },  { "app-k2", false },
        { "id-", true },        { "user[id_]", true },     { "user.id", false },
        { "pin", true },        { "user[pin]", true },     { "spin", false },
    };
    redact_plan plan;
    for (unsigned pass = 0; pass < 2; pass++) {
        redact_plan_init(&plan, &rule);
        for (size_t i = 0; i < _Countof(cases); i++) {
            log_field field = { cases[i].name, (uint32_t)strlen(cases[i].name), "v", 1 };
            const char *msg = nullptr;
            size_t len = 0;
            uint32_t n = redact_apply_plan(&plan, scratch(), &g_out, &msg, &len, &field, 1);
            bool mask = !pass && cases[i].mask;
            CHECK_U64(n, mask);
            CHECK_MEM(field.val, field.val_len, mask ? REDACT_MASK : "v");
        }
        rule = (redact_rule){ .keys = { "other" }, .key_count = 1 };
    }
}

static void test_overlapping_openers(void)
{
    redact_rule rule = {
        .keys = { "tok0", "tok1", "tok2", "tok3", "tok4", "tok5", "tok6", "tok7",
                  "tok8", "tok9", "xx-k", "xx-m", "xx-n", "xx-p", "xx-q", "id" },
        .key_count = REDACT_MAX_KEYS,
        .shapes = REDACT_SHAPE_JWT | REDACT_SHAPE_BEARER | REDACT_SHAPE_AWS_KEY |
                  REDACT_SHAPE_GCP_KEY | REDACT_SHAPE_PEM,
    };
    redact_plan plan;
    redact_plan_init(&plan, &rule);
    for (unsigned i = 0; i < rule.key_count; i++) {
        for (size_t pos = 0; pos <= 48; pos++) {
            char text[80];
            memset(text, ' ', pos);
            size_t n = strlen(rule.keys[i]);
            memcpy(text + pos, rule.keys[i], n);
            if (n == 4 && text[pos + 2] == '-')
                text[pos + 2] = '_';
            memcpy(text + pos + n, "=value", 6);
            size_t len = pos + n + 6;
            CHECK(redact_may_mask(&plan, text, len));
            const char *msg = text;
            CHECK_U64(redact_apply_plan(&plan, scratch(), &g_out, &msg, &len, nullptr, 0), 1);
            CHECK(len == pos + n + 1 + REDACT_MASK_LEN &&
                  !memcmp(msg + pos + n + 1, REDACT_MASK, REDACT_MASK_LEN));
        }
    }
}

static void test_a_long_field_name_is_read_by_its_tail(void)
{
    redact_rule       r      = std_rule();
    static const char secret[] =
        "spring.security.oauth2.client.registration.my-client-name.client-secret";
    static const char id[] = "spring.security.oauth2.client.registration.my-client-name.client-id";
    log_field         f[2];
    f[0] = (log_field){ .key = secret, .key_len = sizeof(secret) - 1, .val = "abc123", .val_len = 6 };
    f[1] = (log_field){ .key = id, .key_len = sizeof(id) - 1, .val = "app", .val_len = 3 };
    const char *msg = "m";
    size_t      len = 1;
    uint32_t    n   = redact_apply(&r, scratch(), &g_out, &msg, &len, f, 2);
    CHECK_U64(n, 1);
    CHECK_MEM(f[0].val, f[0].val_len, "[REDACTED]");
    CHECK_MEM(f[1].val, f[1].val_len, "app");
}

static void test_span_overflow_fails_closed(void)
{
    redact_rule r  = std_rule();
    buf         in = BUF_INIT;
    for (int i = 0; i < 70; i++)
        MUST_OK(buf_puts(&in, "password=verysecret "));
    const char *msg = in.p;
    size_t      len = in.len;
    uint32_t    n   = redact_apply(&r, scratch(), &g_out, &msg, &len, nullptr, 0);
    CHECK_U64(n, REDACT_MAX_SPANS);
    CHECK(!contains(msg, len, "verysecret"));
    buf_free(&in);
}

static void test_utf8_value_whole(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "password=пароль x=1", "password=[REDACTED] x=1", 1);
}

static redact_rule header_rule(void)
{
    redact_rule r         = std_rule();
    r.keys[r.key_count++] = "authorization";
    r.keys[r.key_count++] = "cookie";
    return r;
}

static void test_a_wrapped_value_is_masked_whole(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "{\"X-Api-Key\":[\"sk_live_abc\"]}", "{\"X-Api-Key\":[REDACTED]}", 1);
    CHECK_MASKED(&r, "token: [abc, def, ghi] rest", "token: [REDACTED] rest", 1);
    CHECK_MASKED(&r, "{\"secret\":[\"one\",\"two\"],\"n\":1}", "{\"secret\":[REDACTED],\"n\":1}", 1);
    CHECK_MASKED(&r, "{\"password\"=>\"hunter2\"}", "{\"password\"=>\"[REDACTED]\"}", 1);
    CHECK_MASKED(&r, ":password => 'hunter2', :user => 'bob'",
                 ":password => '[REDACTED]', :user => 'bob'", 1);
    CHECK_MASKED(&r, "password: Some(\"hunter2\") next", "password: [REDACTED] next", 1);
    CHECK_MASKED(&r, "secret=SecretString(\"hunter2\"), id=3", "secret=[REDACTED], id=3", 1);
    CHECK_MASKED(&r, "password=b'hunter2' x=1", "password=[REDACTED] x=1", 1);
    CHECK_MASKED(&r, "password=rb\"hun ter2\" x=1", "password=[REDACTED] x=1", 1);
    CHECK_MASKED(&r, "\"secret\":{\"pass\":\"x\",\"n\":[1,2]} tail", "\"secret\":[REDACTED] tail", 1);
    CHECK_MASKED(&r, "password={bcrypt}$2a$10$abcdefghij user=bob",
                 "password=[REDACTED] user=bob", 1);
    CHECK_MASKED(&r, "password=[abc def", "password=[REDACTED]", 1);
    CHECK_MASKED(&r, "{\"secret\":{\"a\":{\"b\":\"x\"},\"c\":\"y\"},\"n\":1}", "{\"secret\":[REDACTED],\"n\":1}", 1);
    CHECK_MASKED(&r, "token=Some('a b') x", "token=[REDACTED] x", 1);
    CHECK_MASKED(&r, "{\"m\":\"token=Some(\\\"a b\\\") x\"}", "{\"m\":\"token=[REDACTED] x\"}", 1);
    CHECK_MASKED(&r, "{user: bob, password: hunter }", "{user: bob, password: [REDACTED] }", 1);
    CHECK_MASKED(&r, "password=x(", "password=[REDACTED]", 1);

    CHECK_MASKED(&r, "{\"msg\":\"login password=abc\",\"user\":\"bob\"}",
                 "{\"msg\":\"login password=[REDACTED]\",\"user\":\"bob\"}", 1);
    CHECK_MASKED(&r, "'user=bob password=abc' and more", "'user=bob password=[REDACTED]' and more",
                 1);
    CHECK_MASKED(&r, "password: [REDACTED] again", "password: [REDACTED] again", 0);
}

static void test_a_header_value_is_masked_whole(void)
{
    redact_rule r = header_rule();
    CHECK_MASKED(&r, "Authorization: Bearer  abcdefghijklmnopqrstuvwxyz", "Authorization: [REDACTED]",
                 1);
    CHECK_MASKED(&r, "Authorization: Token\t9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b",
                 "Authorization: [REDACTED]", 1);
    CHECK_MASKED(&r, "Authorization: Token 9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b",
                 "Authorization: [REDACTED]", 1);
    CHECK_MASKED(&r, "authorization: token ghp_abcdefghijklmnopqrstuvwxyz0123456789 status=200",
                 "authorization: [REDACTED] status=200", 1);
    CHECK_MASKED(&r, "Authorization: Negotiate YIIJvwYGKwYBBQUCoIIJszCCCa8=, x: 1",
                 "Authorization: [REDACTED], x: 1", 1);
    CHECK_MASKED(&r, "Cookie: a=1; sessionid=S3ssion; theme=dark next",
                 "Cookie: [REDACTED] next", 1);
    CHECK_MASKED(&r, "Set-Cookie: sid=abc123; Path=/; HttpOnly", "Set-Cookie: [REDACTED]", 1);
    CHECK_MASKED(&r, "Set-Cookie: sid=abc123; HttpOnly; Path=/ next", "Set-Cookie: [REDACTED] next", 1);
    CHECK_MASKED(&r, "Cookie: a=1; ", "Cookie: [REDACTED]; ", 1);
    CHECK_MASKED(&r, "Authorization: Token abc; see below", "Authorization: [REDACTED]; see below", 1);
    CHECK_MASKED(&r, "Authorization: Digest u=\"bob\",r=\"x\" done", "Authorization: [REDACTED] done", 1);
    CHECK_MASKED(&r,
                 "Authorization: Digest username=\"bob\", realm=\"x\", response=\"6629fae4\" done",
                 "Authorization: [REDACTED] done", 1);
    CHECK_MASKED(&r, "x-api-key: abc123, user-agent: curl", "x-api-key: [REDACTED], user-agent: curl",
                 1);
    CHECK_MASKED(&r, "password: abc, user: bob", "password: [REDACTED], user: bob", 1);
}

static void test_a_signed_header_is_masked_whole(void)
{
    redact_rule r = header_rule();
    CHECK_MASKED(&r,
                 "Authorization: AWS4-HMAC-SHA256 Credential=ID/20220830/us-east-1/ec2/aws4_request, "
                 "SignedHeaders=host;x-amz-date, Signature=fe5f80f7 done",
                 "Authorization: [REDACTED] done", 1);
    CHECK_MASKED(&r,
                 "Authorization: AWS4-ECDSA-P256-SHA256 Credential=ID/20220830/s3/aws4_request,"
                 "SignedHeaders=host;x-amz-date;x-amz-region-set,Signature=30450221 done",
                 "Authorization: [REDACTED] done", 1);
    CHECK_MASKED(&r,
                 "> authorization: EG1-HMAC-SHA256 client_token=a-1;access_token=a-2;"
                 "timestamp=20220830T12:00:00+0000;nonce=n1;signature=dGVzdA== done",
                 "> authorization: [REDACTED] done", 1);
    CHECK_MASKED(&r,
                 "Authorization: HMAC-SHA256 Credential=id&SignedHeaders=x-ms-date;host&"
                 "Signature=dGVzdA== done",
                 "Authorization: [REDACTED] done", 1);
    CHECK_MASKED(&r,
                 "Authorization: SharedAccessSignature sr=https%3A%2F%2Fns.example&sig=dGVzdA%3D&"
                 "se=1438205742&skn=key done",
                 "Authorization: [REDACTED] done", 1);
    CHECK_MASKED(&r, "Authorization: SCRAM-SHA-256 sid=AAAABBBB,data=Yz1iaXdzLHI9 done",
                 "Authorization: [REDACTED] done", 1);
    CHECK_MASKED(&r, "Authorization: Api-Token dt0c01.ST2EY.XB3 done", "Authorization: [REDACTED] done", 1);
    CHECK_MASKED(&r, "Authorization: Zoho-oauthtoken 1000.8cb99d.9be93 done", "Authorization: [REDACTED] done", 1);

    CHECK_MASKED(&r,
                 "{\"out\":\"PUT / HTTP/1.1\\r\\nAuthorization: AWS4-HMAC-SHA256 Credential=ID/s3, "
                 "SignedHeaders=host;x-amz-date, Signature=fe5f80f7\\r\\nHost: x\\r\\n\"}",
                 "{\"out\":\"PUT / HTTP/1.1\\r\\nAuthorization: [REDACTED]\\r\\nHost: x\\r\\n\"}", 1);
    CHECK_MASKED(&r,
                 "{\"h\":\"Authorization: AWS4-HMAC-SHA256 Credential\\u003dID/s3, "
                 "SignedHeaders\\u003dhost;x-amz-date, Signature\\u003dfe5f80f7\",\"n\":1}",
                 "{\"h\":\"Authorization: [REDACTED]\",\"n\":1}", 1);
    CHECK_MASKED(&r,
                 "{\"h\":\"Authorization: SharedAccessSignature sr\\u003dx\\u0026sig\\u003ddGVzdA%3D"
                 "\\u0026se\\u003d1\",\"n\":1}",
                 "{\"h\":\"Authorization: [REDACTED]\",\"n\":1}", 1);

    CHECK_MASKED(&r, "authorization: abc-123 user=bob status=200",
                 "authorization: [REDACTED] user=bob status=200", 1);
    CHECK_MASKED(&r, "token: refresh /login?next=/home&user=bob", "token: [REDACTED]&user=bob", 1);
    CHECK_MASKED(&r, "auth=scram-sha-256 user=bob", "auth=[REDACTED] user=bob", 1);
    CHECK_MASKED(&r, "Authorization: X-SHA256 a=b, c=d", "Authorization: [REDACTED]", 1);
    CHECK_MASKED(&r, "Authorization: Acme-SHA-999 a=b, c=d", "Authorization: [REDACTED]", 1);
    CHECK_MASKED(&r, "Authorization: -SHA a=b, c=d", "Authorization: [REDACTED] a=b, c=d", 1);
    CHECK_MASKED(&r, "secret: kube-system/ca-sha256 not found", "secret: [REDACTED] not found", 1);
    CHECK_MASKED(&r, "password: correct-horse-battery-staple next", "password: [REDACTED] next", 1);
    CHECK_MASKED(&r, "scope AWS4-HMAC-SHA256 SignedHeaders=host;x-amz-date",
                 "scope AWS4-HMAC-SHA256 SignedHeaders=host;x-amz-date", 0);
}

static void test_a_tab_an_encoder_wrote_after_the_scheme(void)
{
    redact_rule r = header_rule();
    CHECK_MASKED(&r, "{\"h\":\"x Bearer\\tabcdefghijklmnopqrstuvwxyz\"}",
                 "{\"h\":\"x Bearer\\t[REDACTED]\"}", 1);
    CHECK_MASKED(&r, "{\"h\":\"x Basic\\t cm9vdDpyb290\"}", "{\"h\":\"x Basic\\t [REDACTED]\"}", 1);
    CHECK_MASKED(&r, "{\"m\":\"{\\\"h\\\":\\\"x Bearer\\\\tabcdefghijklmnopqrstuvwxyz\\\"}\"}",
                 "{\"m\":\"{\\\"h\\\":\\\"x Bearer\\\\t[REDACTED]\\\"}\"}", 1);
    CHECK_MASKED(&r, "x Bearer\\u0009abcdefghijklmnopqrstuvwxyz\\x09basic\\x09cm9vdDpyb290",
                 "x Bearer\\u0009[REDACTED]\\x09basic\\x09[REDACTED]", 2);
    CHECK_MASKED(&r, "x Bearer t0123456789abcdef", "x Bearer [REDACTED]", 1);
    CHECK_MASKED(&r, "x Bearer\\t0123456789abcdef auth\\Bearer 0123456789abcdef",
                 "x Bearer\\t[REDACTED] auth\\Bearer [REDACTED]", 2);
    CHECK_MASKED(&r, "{\"m\":\"{\\\"h\\\":\\\"x Bearer abcdefghijklmnop\\\\u002Bqrs\\\\\\/tuv\\\"}\"}",
                 "{\"m\":\"{\\\"h\\\":\\\"x Bearer [REDACTED]\\\"}\"}", 1);
    CHECK_MASKED(&r, "{\"m\":\"{\\\"h\\\":\\\"x Bearer abcdefghijklmnop\\\\/qrs\\\"}\"}",
                 "{\"m\":\"{\\\"h\\\":\\\"x Bearer [REDACTED]\\\"}\"}", 1);
    CHECK_MASKED(&r,
                 "{\"out\":\"GET /\\nAuthorization: Bearer\\tabcdefghijklmnopqrstuvwxyz\\nHost: x\"}",
                 "{\"out\":\"GET /\\nAuthorization: [REDACTED]\\nHost: x\"}", 1);
    CHECK_MASKED(&r, "{\"out\":\"GET /\\nAuthorization: Token\\t9944b09199c6\\nHost: x\"}",
                 "{\"out\":\"GET /\\nAuthorization: [REDACTED]\\nHost: x\"}", 1);

    static const char *const LINES[] = {
        "open D:\\src\\basic\\testsomethinglongname.cs", "Basic\\training was completed",
        "the pattern Bearer\\s+[A-Za-z0-9._~+-]+ matches", "Bearer\\t", "Basic\\", "bearer",
        "\\bearer\\t0123456789abcdef", "{\"h\":\"WWW-Authenticate: Bearer\\nX-Envoy-Upstream-Service-Time: 5\"}",
    };
    for (size_t i = 0; i < _Countof(LINES); i++)
        CHECK_MASKED(&r, LINES[i], LINES[i], 0);
}

static void test_a_tab_an_encoder_wrote_round_the_separator(void)
{
    redact_rule r = header_rule();
    CHECK_MASKED(&r, "{\"h\":\"user:\\tbob\\npassword:\\thunter2\\nhost:\\tdb1\"}",
                 "{\"h\":\"user:\\tbob\\npassword:\\t[REDACTED]\\nhost:\\tdb1\"}", 1);
    CHECK_MASKED(&r, "{\"h\":\"password:\\t\\\"hunter two\\\"\",\"n\":1}",
                 "{\"h\":\"password:\\t\\\"[REDACTED]\\\"\",\"n\":1}", 1);
    CHECK_MASKED(&r, "{\"h\":\"password\\t=\\t'hunter two'\\tnext\"}",
                 "{\"h\":\"password\\t=\\t'[REDACTED]'\\tnext\"}", 1);
    CHECK_MASKED(&r, "{\"h\":\"Authorization:\\tToken 9944b09199c6\\nHost: x\"}",
                 "{\"h\":\"Authorization:\\t[REDACTED]\\nHost: x\"}", 1);
    CHECK_MASKED(&r, "{\"h\":\"Authorization:\\tDigest username=\\\"bob\\\", response=\\\"66\\\"\\r\\nHost: x\"}",
                 "{\"h\":\"Authorization:\\t[REDACTED]\\r\\nHost: x\"}", 1);
    CHECK_MASKED(&r, "{\"m\":\"{\\\"h\\\":\\\"password:\\\\thunter2\\\\nuser:\\\\tbob\\\"}\"}",
                 "{\"m\":\"{\\\"h\\\":\\\"password:\\\\t[REDACTED]\\\\nuser:\\\\tbob\\\"}\"}", 1);
    CHECK_MASKED(&r, "{\"h\":\"password=\\token=hunter2\"}", "{\"h\":\"password=\\token=[REDACTED]\"}", 1);
    CHECK_MASKED(&r, "{\"h\":\"password:\\t\\nhost:\\tdb1\"} {\"h\":\"password=\\tuser=bob\"} {\"h\":\"NAME\\tpassword\\tTYPE\"}",
                 "{\"h\":\"password:\\t\\nhost:\\tdb1\"} {\"h\":\"password=\\tuser=bob\"} {\"h\":\"NAME\\tpassword\\tTYPE\"}", 0);
}

static void test_a_value_ends_where_the_next_pair_begins(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "password=p@ss,w0rd! user=bob", "password=[REDACTED] user=bob", 1);
    CHECK_MASKED(&r, "password=a;b&c;d user=bob", "password=[REDACTED] user=bob", 1);
    CHECK_MASKED(&r, "User(name=bob, password=x1, id=3)", "User(name=bob, password=[REDACTED], id=3)",
                 1);
    CHECK_MASKED(&r, "GET /login?password=abc&user=bob HTTP/1.1",
                 "GET /login?password=[REDACTED]&user=bob HTTP/1.1", 1);
    CHECK_MASKED(&r, "token=abc,user=bob", "token=[REDACTED],user=bob", 1);
    CHECK_MASKED(&r, "secret=abc; path=/", "secret=[REDACTED]; path=/", 1);
    CHECK_MASKED(&r, "{password=abc}", "{password=[REDACTED]}", 1);
    CHECK_MASKED(&r, "password=hunter2&ids[]=5&ids[]=6&name=bob", "password=[REDACTED]&ids[]=5&ids[]=6&name=bob", 1);
    CHECK_MASKED(&r, "password=x,user:bob", "password=[REDACTED],user:bob", 1);
    CHECK_MASKED(&r, "password=a,=b;:c,d(e]=f,g[h:=i user=bob", "password=[REDACTED] user=bob", 1);
    CHECK_MASKED(&r, "password=x,a[b", "password=[REDACTED]", 1);
}

static void test_blanks_round_the_separator(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "{\"user\":\"bob\",\"password\" : \"hunter2\"}",
                 "{\"user\":\"bob\",\"password\" : \"[REDACTED]\"}", 1);
    CHECK_MASKED(&r, "password = hunter2", "password = [REDACTED]", 1);
    CHECK_MASKED(&r, "password =hunter2 x", "password =[REDACTED] x", 1);
    CHECK_MASKED(&r, "password= hunter2 x", "password= [REDACTED] x", 1);
    CHECK_MASKED(&r, "db_password   =   \"hunter2\"", "db_password   =   \"[REDACTED]\"", 1);
    CHECK_MASKED(&r, "secret\t:\thunter2", "secret\t:\t[REDACTED]", 1);
    CHECK_MASKED(&r, "secret\\x09:\\x20hunter2\\x09next", "secret\\x09:\\x20[REDACTED]\\x09next", 1);
    CHECK_MASKED(&r, "{\"h\":\"token:\\u0009hunter2\",\"n\":1} token=\\u0020user=bob",
                 "{\"h\":\"token:\\u0009[REDACTED]\",\"n\":1} token=\\u0020user=bob", 1);
    CHECK_MASKED(&r, "the password was wrong = rejected", "the password was wrong = rejected", 0);
}

static void test_where_a_key_begins_and_ends(void)
{
    redact_rule r = header_rule();
    CHECK_MASKED(&r, "send: b'GET / HTTP/1.1\\r\\nAuthorization: Token abc\\r\\n'",
                 "send: b'GET / HTTP/1.1\\r\\nAuthorization: [REDACTED]\\r\\n'", 1);
    CHECK_MASKED(&r, "{\"stdout\":\"HOME=/root\\nPASSWORD=hunter2\\n\"}",
                 "{\"stdout\":\"HOME=/root\\nPASSWORD=[REDACTED]\\n\"}", 1);
    CHECK_MASKED(&r, "{\"out\":\"50%\\rTOKEN=abc\\r\"}", "{\"out\":\"50%\\rTOKEN=[REDACTED]\\r\"}", 1);
    CHECK_MASKED(&r, "Login[password=hunter2, user=bob]", "Login[password=[REDACTED], user=bob]", 1);
    CHECK_MASKED(&r, "[password] => hunter2", "[password] => [REDACTED]", 1);
    CHECK_MASKED(&r, "50%\\rAKIAIOSFODNN7EXAMPLE", "50%\\r[REDACTED]", 1);
    CHECK_MASKED(&r, "conf:password:hunter2", "conf:password:[REDACTED]", 1);
    CHECK_MASKED(&r, "x\"password\":\"hunter2\"", "x\"password\":\"[REDACTED]\"", 1);
    CHECK_MASKED(&r, "{\"msg\":\"env:\\nDB_PASSWORD=hunter2\\nPATH=/bin\"}",
                 "{\"msg\":\"env:\\nDB_PASSWORD=[REDACTED]\\nPATH=/bin\"}", 1);
    CHECK_MASKED(&r, "{\"msg\":\"\\tdb.password = hunter2\\n\\tdb.user = app\"}",
                 "{\"msg\":\"\\tdb.password = [REDACTED]\\n\\tdb.user = app\"}", 1);
    CHECK_MASKED(&r, "\\nDB_PASSWORD=hunter2\\nPATH=/bin", "\\nDB_PASSWORD=[REDACTED]\\nPATH=/bin", 1);
    CHECK_MASKED(&r, "{'user': 'bob', 'password': 'hunter2'}",
                 "{'user': 'bob', 'password': '[REDACTED]'}", 1);
    CHECK_MASKED(&r, "update `users` set `remember_token` = abc, `password`='hunter2' where `id` = 1",
                 "update `users` set `remember_token` = [REDACTED], `password`='[REDACTED]' where `id` = 1", 2);
    CHECK_MASKED(&r, "{\"sql\":\"set \\u0060password\\u0060 = \\u0027x\\u0027 where \\u0060id\\u0060 = 1\"}",
                 "{\"sql\":\"set \\u0060password\\u0060 = \\u0027[REDACTED]\\u0027 where \\u0060id\\u0060 = 1\"}", 1);
    CHECK_MASKED(&r, "the `token` is wrong, `password", "the `token` is wrong, `password", 0);
    CHECK_MASKED(&r, "x\\t\"password\":\"hunter2\"", "x\\t\"password\":\"[REDACTED]\"", 1);
    CHECK_MASKED(&r, "user[password]=hunter2&user[name]=bob",
                 "user[password]=[REDACTED]&user[name]=bob", 1);
    CHECK_MASKED(&r,
                 "spring.security.oauth2.client.registration.my-client-name.client-secret=abc123 end",
                 "spring.security.oauth2.client.registration.my-client-name.client-secret=[REDACTED] "
                 "end",
                 1);
    CHECK_MASKED(&r,
                 "{\"spring.security.oauth2.client.registration.my-client-name.client-secret\":"
                 "\"abc123\"}",
                 "{\"spring.security.oauth2.client.registration.my-client-name.client-secret\":"
                 "\"[REDACTED]\"}",
                 1);
    char name[66], in[128], want[128];
    memset(name, 'a', 58);
    memcpy(name + 58, "-secret", sizeof("-secret"));
    snprintf(in, sizeof(in), "%s=abc123 end", name);
    snprintf(want, sizeof(want), "%s=[REDACTED] end", name);
    CHECK_MASKED(&r, in, want, 1);
    snprintf(in, sizeof(in), "{\"%s\":\"abc123\"}", name);
    snprintf(want, sizeof(want), "{\"%s\":\"[REDACTED]\"}", name);
    CHECK_MASKED(&r, in, want, 1);
    CHECK_MASKED(&r, "the token's owner: bob", "the token's owner: bob", 0);
}

static void test_long_key_suffix(void)
{
    redact_rule r = std_rule();
    char name[301], in[384], want[384];
    memset(name, 'x', sizeof(name) - 1);
    name[sizeof(name) - 1] = '\0';
    snprintf(in, sizeof(in), "%s.password=value end", name);
    snprintf(want, sizeof(want), "%s.password=[REDACTED] end", name);
    CHECK_MASKED(&r, in, want, 1);
    snprintf(in, sizeof(in), "{\"%s-Api-Key\":\"value\"}", name);
    snprintf(want, sizeof(want), "{\"%s-Api-Key\":\"[REDACTED]\"}", name);
    CHECK_MASKED(&r, in, want, 1);
    snprintf(in, sizeof(in), "%s.AKIAIOSFODNN7EXAMPLE_secret=value", name);
    snprintf(want, sizeof(want), "%s.[REDACTED]_secret=[REDACTED]", name);
    CHECK_MASKED(&r, in, want, 2);
    snprintf(in, sizeof(in), "%spassword=value end", name);
    CHECK_MASKED(&r, in, in, 0);
}

static void test_short_basic_and_pgp_armor(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "the header was Basic cm9vdDpyb290 today", "the header was Basic [REDACTED] today",
                 1);
    CHECK_MASKED(&r, "Basic dXNlcjpwYXNz", "Basic [REDACTED]", 1);
    CHECK_MASKED(&r, "Basic settings were applied", "Basic settings were applied", 0);
    CHECK_MASKED(&r, "Basic authentication failed", "Basic authentication failed", 0);
    CHECK_MASKED(&r, "Basic checksum mismatch", "Basic checksum mismatch", 0);

    CHECK_MASKED(&r,
                 "key: -----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF\n=abcd\n"
                 "-----END PGP PRIVATE KEY BLOCK----- after",
                 "key: [REDACTED] after", 1);
}

static void test_a_match_hides_nothing(void)
{
    redact_rule r = header_rule();

    CHECK_MASKED(&r, "token => p@ss!_db_password:\t\"hunter2\" x",
                 "token => [REDACTED]\t\"[REDACTED]\" x", 2);
    CHECK_MASKED(&r, "password: abc_x-api-key: s3cr3t next", "password: [REDACTED] [REDACTED] next",
                 2);
    CHECK_MASKED(&r, "client-secret:\"auth\":12345 x", "client-secret:\"[REDACTED]\":[REDACTED] x", 2);
    CHECK_MASKED(&r, "'client-secret':'PASSWORD:'p@ss,w0rd!' x",
                 "'client-secret':'[REDACTED]'[REDACTED]' x", 2);
    CHECK_MASKED(&r, "token = x&Bearer abcdefghijklmnopqrstuvwxyz end",
                 "token = [REDACTED] [REDACTED] end", 2);
    CHECK_MASKED(&r,
                 "secret=x,-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY----- "
                 "end",
                 "secret=[REDACTED] end", 1);
    CHECK_MASKED(&r, "id.AKIAIOSFODNN7EXAMPLE-client-secret : \"x1\" end",
                 "id.[REDACTED]-client-secret : \"[REDACTED]\" end", 2);
    CHECK_MASKED(&r, "Basic cm9vdDpyb290cm9vdDpyb290-x-api-key: s3cr3t end",
                 "Basic [REDACTED]: [REDACTED] end", 2);
    CHECK_MASKED(&r, "password= \"a b \"token\"=>p@ss end",
                 "password= \"[REDACTED]\"token\"=>[REDACTED] end", 2);
}

static void test_spans_are_sorted_whatever_the_order(void)
{
    redact_rule r = header_rule();
    static const char line[] =
        "a.AKIAIOSFODNN7EXAMPLE-token : \"x1 password=y2\" k.AKIAIOSFODNN7EXAMPLE_secret=z3";
    redact_span sp[REDACT_MAX_SPANS];
    uint32_t    n = scan_masked(&r, line, sizeof(line) - 1, sp, REDACT_MAX_SPANS);
    CHECK_U64(n, 4);
    for (uint32_t i = 0; i < n; i++) {
        CHECK(sp[i].start < sp[i].end && sp[i].end <= sizeof(line) - 1);
        if (i)
            CHECK(sp[i].start > sp[i - 1].end);
    }
    CHECK_MASKED(&r, line, "a.[REDACTED]-token : \"[REDACTED]\" k.[REDACTED]_secret=[REDACTED]", 4);
}

static void test_a_key_is_a_tokens_tail(void)
{
    static const char *const keys[] = { "password", "passwd",     "secret",      "token",
                                        "api_key",  "apikey",     "access_key",  "secret_key",
                                        "private_key", "authorization", "credential", "cookie",
                                        "session" };
    redact_rule r = { .key_count = _Countof(keys) };
    for (size_t k = 0; k < _Countof(keys); k++)
        r.keys[k] = keys[k];

    static const char *const before[] = { "", "db_", "user.", "X-", "a.b-c_" };
    static const char *const seps[]   = { "=", ": ", "=>" };
    for (size_t k = 0; k < _Countof(keys); k++) {
        for (size_t b = 0; b < _Countof(before); b++) {
            for (size_t sp = 0; sp < _Countof(seps); sp++) {
                char line[160], want[160];
                snprintf(line, sizeof(line), "at 10:42 %s%s%sv4lue-%zu end", before[b], keys[k],
                         seps[sp], k);
                snprintf(want, sizeof(want), "at 10:42 %s%s%s[REDACTED] end", before[b], keys[k],
                         seps[sp]);
                CHECK_MASKED(&r, line, want, 1);
            }
        }
        char line[160];
        snprintf(line, sizeof(line), "x%s=v4lue end", keys[k]);
        CHECK_MASKED(&r, line, line, 0);
        snprintf(line, sizeof(line), "%sx: v4lue end", keys[k]);
        CHECK_MASKED(&r, line, line, 0);
    }
    CHECK_MASKED(&r, "http://gateway:8080/ok thread: main and: then upstream=logdemo",
                 "http://gateway:8080/ok thread: main and: then upstream=logdemo", 0);
    CHECK_MASKED(&r, "X-API-KEY: abc123 PASSWORD=hunter2", "X-API-KEY: [REDACTED] PASSWORD=[REDACTED]",
                 2);
    static const char shorts[] = "d=1 n: 2 y=3 e: 4 t=5 l: 6";
    char             *exact    = malloc(sizeof(shorts) - 1);
    CHECK(exact != nullptr);
    if (exact) {
        memcpy(exact, shorts, sizeof(shorts) - 1);
        redact_span sp[REDACT_MAX_SPANS];
        for (size_t from = 0; from < sizeof(shorts) - 1; from += 4)
            CHECK_U64(scan_masked(&r, exact + from, sizeof(shorts) - 1 - from, sp, REDACT_MAX_SPANS), 0);
        char *key = malloc(1);
        CHECK(key != nullptr);
        if (key) {
            key[0]             = 'd';
            log_field fields[] = { { .key = key, .key_len = 1, .val = "v", .val_len = 1 } };
            const char *msg    = "m";
            size_t      mlen   = 1;
            CHECK_U64(redact_apply(&r, scratch(), &g_out, &msg, &mlen, fields, 1), 0);
            free(key);
        }
        free(exact);
    }
    CHECK_MASKED(&r, "line one\\ntoken=abc123 x", "line one\\ntoken=[REDACTED] x", 1);
    CHECK_MASKED(&r, "line one\\nnotes=abc123 x", "line one\\nnotes=abc123 x", 0);
}

static uint32_t g_rng = 2463534242u;

static uint32_t rnd(uint32_t n)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return n ? g_rng % n : 0;
}

static void app(char *out, size_t cap, size_t *n, const char *str)
{
    for (size_t i = 0; str[i] && *n + 1 < cap; i++)
        out[(*n)++] = str[i];
}

static size_t put_piece(char *out, size_t cap, const redact_rule *r)
{
    static const char *const SEPS[]   = { "=", ":", " = ", " : ", "=>", "\":\"", ": ", "'='", "]=",
                                          "\\u003d", " \\u003d ", "=\\u003e", "]\\u0022:",
                                          "\x1b[0m=", ":\x1b[0m ", "\x1b[0m \x1b[1m=\x1b[0m \x1b[32m",
                                          "\\u001b[0m=" };
    static const char *const VALUES[] = { "hunter2", "\"quoted value\"", "'single'", "\\\"esc\\\"",
                                          "Bearer abcdefghijklmnopqrstu", "Basic cm9vdDpyb290",
                                          "x", "", "[REDACTED]", "a,b;c&d", "\\u0022x\\u0022",
                                          "\\x22a\\x5C\\x22b\\x22", "\\u0027x\\u0027", "p\\u0026w",
                                          "AWS4-HMAC-SHA256 Credential=a, SignedHeaders=b;c, Signature=d",
                                          "SharedAccessSignature sr=a&sig=b", "Token\\tabc" };
    static const char *const SHAPES[] = {
        "Bearer abcdefghijklmnopqrstuvwxyz", "bearer 0123456789abcdef", "BASIC cm9vdDpyb290",
        "Bearer\\tabcdefghijklmnopqrstuvwxyz", "basic\\\\t cm9vdDpyb290", "basic\\x09cm9vdDpyb290",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2ln", "eyJhbGciOiJIUzI1NiJ9.",
        "AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOPQ", ("AIza" "SyA-0123456789abcdefghijklmnopqrstu"),
        "ya29.a0AfH6SMBxxxxxxxxxxxxxxxxxxxxx", "GOOG1ABCDEFGHIJKLMNOPQRSTU",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----", "-----BEGIN CERTIFICATE-----",
        "db://app:hunter2@h:1/x", "redis://:a/b?c@h", "x:\\/\\/app:p\\u0026w@mq\\/v", "smtp://b@c.d:pw@m",
        "s3://AKIAABCDEFGHIJKLMNOP:x@b", "https://x-access-token:abc@git/x", "x://u:@h,a@b",
        "<password>x</password>", "<a:Token b='1'>x y</a:Token>", "\\u003cSecret\\u003ex\\u003c/Secret\\u003e",
        "<token><![CDATA[a<b]]></token>", "<token>token=abc</token>", "<password>x://a:b@c</password>",
        "--password a1", "-Token 'b c'", "\"--api_key\",\"x\"", "\\\"--secret\\\", \\\"x\\\"", "'--auth' 'x'",
    };
    static const char *const NEAR[] = { "pass", "tok", "AKI", "eyX", "----", "Bear", "ya2", "GOO",
                                        "AIz", "oauth", "secre", "--- ", "basicly", "eyJ",
                                        "Bearer\\", "basic\\t", "x://", "x://a:", "@", "a@b:",
                                        "x:\\/\\/a:b", "x://a@b:22/", "http://h:80/a@b",
                                        "<token>", "<password a=", "<token><![CDATA[", "</token>",
                                        "--password ", "--token x ", "\"--secret\",", "'--auth' '" };
    size_t n = 0;
    switch (rnd(7)) {
    case 0:
    case 1: {
        if (!r->key_count)
            break;
        const char *k = r->keys[rnd(r->key_count)];
        static const char *const PRE[] = { "", "", "X-", "db_", "user.", "\"", "'", "[", "\\n",
                                           "\\u0022", "\\x22", "\\\\u0027", "\\'",
                                           "\x1b[36m", "\\u001b[1m" };
        const char *pre = PRE[rnd(_Countof(PRE))];
        app(out, cap, &n, pre);
        for (size_t i = 0; k[i] && n + 1 < cap; i++) {
            char c = k[i];
            if (rnd(2) && c >= 'a' && c <= 'z')
                c = (char)(c - 32);
            if (c == '_' && rnd(2))
                c = '-';
            else if (c == '-' && rnd(2))
                c = '_';
            out[n++] = c;
        }
        if (*pre == '"' || (*pre == '\\' && pre[1] != 'n'))
            app(out, cap, &n, pre);
        app(out, cap, &n, SEPS[rnd(_Countof(SEPS))]);
        app(out, cap, &n, VALUES[rnd(_Countof(VALUES))]);
        break;
    }
    case 2:
        app(out, cap, &n, SHAPES[rnd(_Countof(SHAPES))]);
        break;
    case 3:
        app(out, cap, &n, NEAR[rnd(_Countof(NEAR))]);
        break;
    case 4: {
        unsigned len = rnd(24);
        for (unsigned i = 0; i < len && n + 1 < cap; i++)
            out[n++] = (char)(' ' + rnd(95));
        break;
    }
    case 5: {
        unsigned len = rnd(12);
        for (unsigned i = 0; i < len && n + 1 < cap; i++)
            out[n++] = (char)rnd(256);
        break;
    }
    default: {
        static const char *const WORDS[] = { "upstream", "http://logdemo:8080/ok", "answered",
                                             "2026-11-28T17:48:02.602+01:00", "INFO", "[nio-8080-exec-7]",
                                             "dev.logagent.logdemo.Gateway", "GET", "/api/v1/items",
                                             "\"level\":\"info\"", "{", "}", "\\" };
        app(out, cap, &n, WORDS[rnd(_Countof(WORDS))]);
        break;
    }
    }
    if (n + 1 < cap && rnd(3))
        out[n++] = rnd(4) ? ' ' : (char)",;&\t\n"[rnd(5)];
    return n;
}

static void test_the_proof_never_clears_what_is_masked(void)
{
    static const char *const POOL[] = { "password", "passwd",      "secret",     "token",
                                        "api_key",  "apikey",      "access_key", "secret_key",
                                        "private_key", "authorization", "credential", "cookie",
                                        "session",  "pw",          "sid",        "x.y-z_9" };
    static const char *const WAYS[] = { "scalar", "neon", "ssse3" };
    char        line[512] = { 0 };
    redact_span a[REDACT_MAX_SPANS], b[REDACT_MAX_SPANS];
    unsigned    lines = 0, masked = 0, cleared = 0, wrong = 0, differ = 0, ways_differ = 0;
    unsigned    ways = 0;
    for (unsigned round = 0; round < 40; round++) {
        redact_rule r = { 0 };
        unsigned    nk = rnd(6);
        for (unsigned i = 0; i < nk; i++)
            r.keys[r.key_count++] = POOL[rnd(_Countof(POOL))];
        r.shapes = rnd(32);
        if (!r.key_count && !r.shapes)
            r.shapes = REDACT_SHAPE_PEM;
        redact_plan plan;
        redact_plan_init(&plan, &r);
        for (unsigned l = 0; l < 2500; l++) {
            size_t n = 0, want = 1 + rnd(sizeof(line) - 1);
            while (n + 1 < want)
                n += put_piece(line + n, want - n, &r);
            lines++;
            uint32_t na = redact_scan_all(&r, line, n, a, REDACT_MAX_SPANS);
            uint32_t nb = scan_masked(&r, line, n, b, REDACT_MAX_SPANS);
            bool     may = redact_may_mask(&plan, line, n);
            masked += na > 0;
            cleared += !may;
            if (na && !may)
                wrong++;
            if (na != nb || memcmp(a, b, na * sizeof(*a)) != 0)
                differ++;
            unsigned had = 0;
            bool     first = false;
            for (size_t w = 0; w < _Countof(WAYS); w++) {
                bool got = false;
                if (!redact_may_mask_by(&plan, WAYS[w], line, n, &got))
                    continue;
                if (had++ == 0)
                    first = got;
                else if (got != first)
                    ways_differ++;
                if (na && !got)
                    wrong++;
            }
            ways = had;
        }
    }
    CHECK(lines == 100000);
    CHECK(masked > 10000);
    CHECK(cleared > 1000);
    CHECK(ways >= 2);
    CHECK_U64(wrong, 0);
    CHECK_U64(differ, 0);
    CHECK_U64(ways_differ, 0);
}

static void test_the_proof_clears_clean_lines(void)
{
    redact_rule r = std_rule();
    r.keys[r.key_count++] = "access_key";
    r.keys[r.key_count++] = "x.y";
    redact_plan plan;
    redact_plan_init(&plan, &r);

    static const char *const CLEAN[] = {
        "2026-11-28T17:48:02.602+01:00  INFO 1 --- [gateway] [nio-8080-exec-7] "
        "dev.logagent.logdemo.Gateway             : upstream http://logdemo:8080/ok answered 200 in 0ms",
        "upstream http://logdemo:8080/missing answered 404 in 0ms",
        "10.244.3.9 - - [28/Nov/2026:17:48:02 +0000] \"GET /api/v1/items?page=2 HTTP/1.1\" 200 512 "
        "\"-\" \"oha/1.4.6\"",
        "{\"level\":\"info\",\"ts\":\"2026-11-28T17:48:02.602Z\",\"msg\":\"request served\","
        "\"status\":200,\"duration_ms\":3}",
        "I1128 17:48:02.602903       1 controller.go:42] \"Observed a change\" pod=\"demo/web-1\"",
        "nio-8080-exec-7", "gateway", "200", "1", "0ms", "INFO",
    };
    for (size_t i = 0; i < _Countof(CLEAN); i++) {
        CHECK(!redact_may_mask(&plan, CLEAN[i], strlen(CLEAN[i])));
        redact_span sp[REDACT_MAX_SPANS];
        CHECK_U64(redact_scan_all(&r, CLEAN[i], strlen(CLEAN[i]), sp, REDACT_MAX_SPANS), 0);
    }

    static const char *const OPENINGS[] = { "PASSWORD", "Token",  "api-key", "auth", "secret",
                                            "ACCESS_KEY", "x.y", "Bearer ", "basic ", ".eyJ",
                                            "AKIA", "AIza", "ya29.", "GOOG1", "-----BEGIN " };
    char text[96];
    int  missed = 0;
    for (size_t o = 0; o < _Countof(OPENINGS); o++) {
        size_t ol = strlen(OPENINGS[o]);
        for (size_t at = 0; at + ol <= 70; at++) {
            for (size_t total = at + ol; total <= 72; total += 7) {
                memset(text, 'z', sizeof(text));
                memcpy(text + at, OPENINGS[o], ol);
                missed += !redact_may_mask(&plan, text, total);
            }
        }
    }
    CHECK_U64(missed, 0);
}

// A literal ending at the last input byte must match even when its
// four-byte window straddles a vector boundary or needs padding.
static void test_opening_at_end(void)
{
    unsigned missed = 0, extra = 0;
    for (unsigned c = 1; c < 256; c++) {
        for (size_t n = 1; n <= 4; n++) {
            char key[5] = { 0 };
            memset(key, (int)c, n);
            redact_rule r = { .keys = { key }, .key_count = 1 };
            redact_plan plan;
            redact_plan_init(&plan, &r);

            unsigned char same = (unsigned char)c;
            if ((c | 0x20u) >= 'a' && (c | 0x20u) <= 'z')
                same ^= 0x20u;
            if (c == '-' || c == '_')
                same = c == '-' ? '_' : '-';
            char text[65];
            for (size_t len = n; len <= sizeof(text); len++) {
                memset(text, (int)(c ^ 1u), len);
                extra += redact_may_mask(&plan, text, len);
                memset(text + len - n, same, n);
                missed += !redact_may_mask(&plan, text, len);
            }
        }
    }
    CHECK_U64(extra, 0);
    CHECK_U64(missed, 0);
}

static void test_opening_byte_classes(void)
{
    // Digits and punctuation can share the low five bits of a letter.
    // Test every window position at both short and full vector lengths.
    char text[68];
    redact_rule rule = { .keys = { "po", "pass", "eyJ", "p-__" }, .key_count = 4 };
    redact_plan plan;
    redact_plan_init(&plan, &rule);
    for (size_t at = 0; at <= sizeof(text) - 4; at++) {
        memset(text, '.', at);
        for (unsigned i = 0; i < rule.key_count; i++) {
            size_t n = strlen(rule.keys[i]);
            memcpy(text + at, rule.keys[i], n);
            CHECK(redact_may_mask(&plan, text, at + n));
            for (size_t k = 0; k < n; k++) {
                text[at + k] ^= 0x40;
                CHECK(!redact_may_mask(&plan, text, at + n));
                text[at + k] ^= 0x40;
            }
        }
        // Every combination of separators is accepted independently.
        for (unsigned spelling = 0; spelling < 8; spelling++) {
            text[at] = 'P';
            for (unsigned j = 0; j < 3; j++)
                text[at + 1 + j] = spelling & (1u << j) ? '_' : '-';
            CHECK(redact_may_mask(&plan, text, at + 4));
        }
    }

    rule = (redact_rule){ .keys = { "pot" }, .key_count = 1 };
    redact_plan_init(&plan, &rule);
    for (size_t at = 0; at <= sizeof(text) - 6; at++) {
        memset(text, '.', at);
        memcpy(text + at, "p/tPOT", 6);
        CHECK(!redact_may_mask(&plan, text, at + 5));
        CHECK(redact_may_mask(&plan, text, at + 6));
    }
}

static void test_texts_proven_alike_at_every_length(void)
{
    static const char *const WAYS[]  = { "neon", "ssse3" };
    static const char        ALPHA[] = "pPwWaAsSoOrRdDtTkKeEnNyYjJiIbBuUhHcC-_. =:\"0129GgZz@/`";
    static const char *const OPENINGS[] = { "PASSWORD", "Token", "api-key", "auth", "secret",
                                            "pw", "Bearer ", "basic ", ".eyJ", "AKIA",
                                            "AIza", "ya29.", "GOOG1", "-----BEGIN ",
                                            "db://app:pw1@", "bob@a.b:pw1@" };
    redact_rule r = std_rule();
    r.keys[r.key_count++] = "pw";
    redact_plan plan;
    redact_plan_init(&plan, &r);
    CHECK_U64(plan.open_min, 2);

    char     text[64];
    unsigned differ = 0, tried = 0, found = 0;
    for (size_t len = 1; len <= sizeof(text); len++) {
        for (unsigned n = 0; n < (len < 16 ? 20000u : 4000u); n++) {
            for (size_t i = 0; i < len; i++)
                text[i] = ALPHA[rnd(sizeof(ALPHA) - 1)];
            if (rnd(2)) {
                const char *o  = OPENINGS[rnd(_Countof(OPENINGS))];
                size_t      at = rnd((uint32_t)len), ol = 1 + rnd((uint32_t)strlen(o));
                for (size_t i = 0; i < ol && at + i < len; i++)
                    text[at + i] = o[i];
            }
            bool want = false;
            differ += !redact_may_mask_by(&plan, "scalar", text, len, &want);
            found += want;
            for (size_t w = 0; w < _Countof(WAYS); w++) {
                bool got = false;
                if (!redact_may_mask_by(&plan, WAYS[w], text, len, &got))
                    continue;
                tried++;
                differ += got != want;
            }
            differ += redact_may_mask(&plan, text, len) != want;
        }
    }
    CHECK(tried >= 15 * 20000 + 49 * 4000);
    CHECK(found > 30000);
    CHECK_U64(differ, 0);

    redact_rule one = { 0 };
    one.keys[one.key_count++] = "token";
    redact_plan_init(&plan, &one);
    CHECK_U64(plan.open_min, 5);
    CHECK(!redact_may_mask(&plan, "toke", 4));
    CHECK(redact_may_mask(&plan, "token", 5));
    CHECK(redact_may_mask(&plan, "a TOKEN", 7));
}

static void test_a_password_in_a_url(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "connecting to postgres://app:hunter2@db:5432/shop?sslmode=disable",
                 "connecting to postgres://app:[REDACTED]@db:5432/shop?sslmode=disable", 1);
    CHECK_MASKED(&r, "redis://:hunter2@cache:6379/0", "redis://:[REDACTED]@cache:6379/0", 1);
    CHECK_MASKED(&r, "x://:p@", "x://:[REDACTED]@", 1);
    CHECK_MASKED(&r, "mongodb+srv://app:hun%40ter2@c0.example/db, retrying",
                 "mongodb+srv://app:[REDACTED]@c0.example/db, retrying", 1);
    CHECK_MASKED(&r, "url=jdbc:postgresql://app:123456@db/x user=bob",
                 "url=jdbc:postgresql://app:[REDACTED]@db/x user=bob", 1);
    CHECK_MASKED(&r, "{\"dsn\":\"mysql:\\/\\/app:hunter2@db\\/shop\",\"n\":1}",
                 "{\"dsn\":\"mysql:\\/\\/app:[REDACTED]@db\\/shop\",\"n\":1}", 1);
    CHECK_MASKED(&r, "{\"m\":\"{\\\"dsn\\\":\\\"mysql:\\\\/\\\\/app:hunter2@db\\\\/shop\\\"}\"}",
                 "{\"m\":\"{\\\"dsn\\\":\\\"mysql:\\\\/\\\\/app:[REDACTED]@db\\\\/shop\\\"}\"}", 1);
    CHECK_MASKED(&r, "{\"m\":\"{\\\"url\\\":\\\"amqp://app:h\\\\u0026t@mq\\\"}\"}",
                 "{\"m\":\"{\\\"url\\\":\\\"amqp://app:[REDACTED]@mq\\\"}\"}", 1);
    CHECK_MASKED(&r, "mongodb://a:pw1@h1:27017,h2:27017/db,redis://:pw2@h3:6379",
                 "mongodb://a:[REDACTED]@h1:27017,h2:27017/db,redis://:[REDACTED]@h3:6379", 2);

    CHECK_MASKED(&r, "parse \"postgres://app:pa/ss?w#rd@db/shop\": invalid port \":pa\" after host",
                 "parse \"postgres://app:[REDACTED]@db/shop\": invalid port \":pa\" after host", 1);
    CHECK_MASKED(&r, "postgres://app:p@ss@db/shop?email=a@b", "postgres://app:[REDACTED]@db/shop?email=a@b",
                 1);
    CHECK_MASKED(&r, "smtp://bob@example.com:hunter2@mail:587", "smtp://bob@example.com:[REDACTED]@mail:587",
                 1);
    CHECK_MASKED(&r, "sqlserver://sa:P@ss;w0rd@db postgres://app:p@ss,w0&rd!@db/x",
                 "sqlserver://sa:[REDACTED]@db postgres://app:[REDACTED]@db/x", 2);
    CHECK_MASKED(&r, "{url=amqp://app:pw@mq, by=a@b} amqp://app:pw@mq;by=a@b x://u:p@h1,h2:5/a@b",
                 "{url=amqp://app:[REDACTED]@mq, by=a@b} amqp://app:[REDACTED]@mq;by=a@b x://u:[REDACTED]@h1,h2:5/a@b",
                 3);

    CHECK_MASKED(&r, "https://x-access-token:ghs_abc@git.example/org/repo.git cloned",
                 "https://x-access-token:[REDACTED]@git.example/org/repo.git cloned", 1);
    CHECK_MASKED(&r, "https://robot$ci+push:hunter2@harbor.example/v2/?token=x",
                 "https://robot$ci+push:[REDACTED]@harbor.example/v2/?token=[REDACTED]", 2);
    CHECK_MASKED(&r, "s3://AKIAIOSFODNN7EXAMPLE:wJalr@bucket/key", "s3://[REDACTED]:[REDACTED]@bucket/key", 2);
    CHECK_MASKED(&r, "secret=postgres://app:hunter2@db/shop next", "secret=[REDACTED] next", 1);
    CHECK_MASKED(&r, "x://:@b@c", "x://:[REDACTED]@c", 1);
    CHECK_MASKED(&r, "smb://CORP\\bob:hunter2@files/share", "smb://CORP\\bob:[REDACTED]@files/share", 1);
    CHECK_MASKED(&r, "https://web.example/https://bob:hunter2@shop.example/ http://https://bob:hunter2@shop.example/",
                 "https://web.example/https://bob:[REDACTED]@shop.example/ http://https://bob:[REDACTED]@shop.example/", 2);
    CHECK_MASKED(&r, "postgres://app:/+x@db postgres://app:ab+//cd@db",
                 "postgres://app:[REDACTED]@db postgres://app:[REDACTED]@db", 2);
    CHECK_MASKED(&r, "<amqp://app:pw@mq>bob@example.com", "<amqp://app:[REDACTED]@mq>bob@example.com", 1);
    CHECK_MASKED(&r, "x://a:token=@h", "x://a:[REDACTED]@h", 1);
}

static void test_urls_without_a_password(void)
{
    static const char *const LINES[] = {
        "GET http://shop.example:8080/a?m=a@b 200 \"web@file\" \"http://10.0.0.1:80\" 3ms a@b",
        "vite http://localhost:5173/@vite/client https://registry.example/@scope/pkg/-/pkg-1.0.0.tgz",
        "https://bob@git.example/org/repo ssh://git@github.com:22/org/repo ssh://git@github.com:22",
        "git@github.com:org/repo.git git+ssh://git@github.com:org/repo.git@v1.2 ssh://user@[2001:db8::1]:22/x",
        "docker-pullable://nginx@sha256:0a1b2c docker://nginx:1.25@sha256:0a1b oci://reg:5000/app@sha256:0a1b",
        "jdbc:sqlserver://db:1433;user=a@b;encrypt=true jdbc:sqlserver://db;user=a:b@c",
        "GET /login?next=http://app:8080&user=bob@example.com /go?to=http://app:8080/x?u=a@b",
        "https://iam.example/v1/projects/-/serviceAccounts/sa@p.example:generateAccessToken",
        "usage: postgres://<user>:<password>@<host>/db or postgres://{user}:{password}@{host}/db",
        "kafka://b1:9092,b2:9092 https://user:@host/ x://:@h http://[::1]:8080/@x http://h:80 a@b",
        "https://lore.example/git/7vbptlsuyv.fsf@gitster.example/ http://www.example/msg:1@x",
        "mail bob@example.com at 12:30, java.lang.Object@1a2b3c: 5, app@orders FATAL: x:y@z",
        "https://user:@host,bob@example.com svn://user:@host|bob@example.com",
        "http://web:9090/a@b see///a:b@c",
        "x://git@h:org?x@y x://git@h:org#main@y",
        "http://a:b\\rc@d",
        "http://user:[REDACTED]@host/", "://a:b@c", "@", "://", "a:@", "x://", "x://a", "x://a:", "x://a:b",
        "x://a:b\\", "x:\\/", "x:\\/\\/a:", "x://a:1", "http://a:b\\nc@d", "http://a:b\u00a0c",
    };
    redact_rule r = std_rule();
    for (size_t i = 0; i < _Countof(LINES); i++)
        CHECK_MASKED(&r, LINES[i], LINES[i], 0);
}

static void test_a_secret_in_an_xml_element(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "<password>hunter2</password>", "<password>[REDACTED]</password>", 1);
    CHECK_MASKED(&r, "login <user>bob</user><Password>a&amp;b c</Password><n>1</n>",
                 "login <user>bob</user><Password>[REDACTED]</Password><n>1</n>", 1);
    CHECK_MASKED(&r, "<wsse:Password Type=\"http://o.example/x#PasswordText\">hunter2</wsse:Password>",
                 "<wsse:Password Type=\"http://o.example/x#PasswordText\">[REDACTED]</wsse:Password>", 1);
    CHECK_MASKED(&r, "<db-password\n  a='1'>\n  hunter2\n</db-password ><api_key>k</api_key>",
                 "<db-password\n  a='1'>[REDACTED]</db-password ><api_key>[REDACTED]</api_key>", 2);
    CHECK_MASKED(&r, "<password><![CDATA[hun<ter</password>2]]></password> <n>1</n>",
                 "<password>[REDACTED]</password> <n>1</n>", 1);
    CHECK_MASKED(&r, "<password>token=abc</password><user>bob</user>",
                 "<password>[REDACTED]</password><user>bob</user>", 1);
    CHECK_MASKED(&r, "<password>x://a:b@c</password><user>bob</user>",
                 "<password>[REDACTED]</password><user>bob</user>", 1);
    CHECK_MASKED(&r, "<password>x://a:b@c token=abc</password><user>bob</user>",
                 "<password>[REDACTED]</password><user>bob</user>", 1);
    CHECK_MASKED(&r, "<password><![CDATA[<token>a</token> token=b]]></password><user>bob</user>",
                 "<password>[REDACTED]</password><user>bob</user>", 1);
    CHECK_MASKED(&r, "<auth><user>bob</user><password>hunter2</password></auth>",
                 "<auth><user>bob</user><password>[REDACTED]</password></auth>", 1);
    CHECK_MASKED(&r, "<password><![CDATA[a]>b]x>c<d!]]></password>", "<password>[REDACTED]</password>", 1);
    CHECK_MASKED(&r, "<password\r\n  id='1'>hunter2</password>", "<password\r\n  id='1'>[REDACTED]</password>", 1);
    CHECK_MASKED(&r, "<password>token=</password>", "<password>[REDACTED]</password>", 1);
    CHECK_MASKED(&r, "<token secret=\"x\">hunter2</token>", "<token secret=\"[REDACTED]\">[REDACTED]</token>", 2);

    CHECK_MASKED(&r, "{\"xml\":\"<password>hunter2<\\/password>\"}",
                 "{\"xml\":\"<password>[REDACTED]<\\/password>\"}", 1);
    CHECK_MASKED(&r, "{\"m\":\"{\\\"xml\\\":\\\"<password>hunter2<\\\\/password>\\\"}\"}",
                 "{\"m\":\"{\\\"xml\\\":\\\"<password>[REDACTED]<\\\\/password>\\\"}\"}", 1);
    CHECK_MASKED(&r, "{\"xml\":\"\\u003cpassword\\u003ehunter2\\u003c/password\\u003e\\n\"}",
                 "{\"xml\":\"\\u003cpassword\\u003e[REDACTED]\\u003c/password\\u003e\\n\"}", 1);
    CHECK_MASKED(&r, "\"\\\\u003Ca:token\\\\tb='1'\\\\u003E\\\\nabc\\\\u003C/a:token\\\\u003E\"",
                 "\"\\\\u003Ca:token\\\\tb='1'\\\\u003E[REDACTED]\\\\u003C/a:token\\\\u003E\"", 1);
}

static void test_elements_without_a_secret(void)
{
    static const char *const LINES[] = {
        "usage: mysql -u <user> -p <password> <database>", "login <token>", "login <token> now, bob",
        "<password></password><token> \t\n</token><secret>\\n\\t</secret>", "<password/>x</password>",
        "<password a='1'/>x</password>", "<password>[REDACTED]</password>", "<token>a</tokens>",
        "<tokens>5</tokens><session-timeout>30</session-timeout><username>bob</username>",
        "<token>a<b>c</b></token>", "<a:token>x</b:token>", "<token>x</token", "<token>x<", "<token>x<!",
        "<token>x</", "<token", "<token>", "<token ", "<token a", "<", "<a:", "<token><![CDATA[x",
        "<token><![CDATA[x]]", "<token><![CDATA[x]]></x>", "<token><!-- none --></token>",
        "List<Token> all = new List<Token>(); if (a<token && b>c) return;", "x<token@host>a</token>",
        "\\u003ctoken\\u003e", "\\u003ctoken\\u003ex\\u003c", "\\x3ctoken\\x3ex\\x3c/", "<token>x\\u003c/tok",
        "<token <i>x</token>",
        "<token>a<xtoken>",
        "</token><token><![CDATA[x",
        "a>token>b</token> \\u0026token\\u003eb\\u003c/token\\u003e",
    };
    redact_rule r = std_rule();
    for (size_t i = 0; i < _Countof(LINES); i++)
        CHECK_MASKED(&r, LINES[i], LINES[i], 0);
}

static void test_a_secret_after_an_option(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "+ mysql --user app1 --password hunter2 -h db1",
                 "+ mysql --user app1 --password [REDACTED] -h db1", 1);
    CHECK_MASKED(&r, "kubeadm join 10.0.0.1:6443 --token abcdef.0123456789abcdef \\\n\t--ca-cert-hash sha256:12ab",
                 "kubeadm join 10.0.0.1:6443 --token [REDACTED] \\\n\t--ca-cert-hash sha256:12ab", 1);
    CHECK_MASKED(&r, "tool -password hunter2 --db-api-key  p@ss,w0rd! --n 1",
                 "tool -password [REDACTED] --db-api-key  [REDACTED] --n 1", 2);
    CHECK_MASKED(&r, "Command 'mysql --password hunter9' returned 1",
                 "Command 'mysql --password [REDACTED]' returned 1", 1);
    CHECK_MASKED(&r, "+ login --password 'hunter two' --token \"abc\"; ls",
                 "+ login --password '[REDACTED]' --token \"[REDACTED]\"; ls", 2);
    CHECK_MASKED(&r, "{\"cmd\":\"login --password \\\"hunter two\\\" -v\"}",
                 "{\"cmd\":\"login --password \\\"[REDACTED]\\\" -v\"}", 1);
    CHECK_MASKED(&r, "{\"cmd\":\"--password\\thunter2\\n--token\\t\\\"abc\\\"\\tnext\"}",
                 "{\"cmd\":\"--password\\t[REDACTED]\\n--token\\t\\\"[REDACTED]\\\"\\tnext\"}", 2);

    CHECK_MASKED(&r, "{\"args\":[\"--user\",\"bob\",\"--password\",\"hunter\",\"-v\"]}",
                 "{\"args\":[\"--user\",\"bob\",\"--password\",\"[REDACTED]\",\"-v\"]}", 1);
    CHECK_MASKED(&r, "Command '['mysql', '--password', 'hunter', 'db']' failed",
                 "Command '['mysql', '--password', '[REDACTED]', 'db']' failed", 1);
    CHECK_MASKED(&r, "exec [\"mysql\" \"--password\" \"hunter\"]", "exec [\"mysql\" \"--password\" \"[REDACTED]\"]", 1);
    CHECK_MASKED(&r, "[\n  \"--password\",\n  \"hunter\"\n]", "[\n  \"--password\",\n  \"[REDACTED]\"\n]", 1);
    CHECK_MASKED(&r, "{\"a\":\"[\\\"--password\\\",\\n \\\"hunter\\\"]\"}",
                 "{\"a\":\"[\\\"--password\\\",\\n \\\"[REDACTED]\\\"]\"}", 1);
    CHECK_MASKED(&r, "[\\u0027--password\\u0027, \\u0027hunter\\u0027]",
                 "[\\u0027--password\\u0027, \\u0027[REDACTED]\\u0027]", 1);
}

static void test_options_without_a_secret(void)
{
    static const char *const LINES[] = {
        "flag needs an argument: --password", "--password is required", "--password, -p", "--password ",
        "[--password PASSWORD] [--token <token>] [--cookie [name]]", "--password string   for 2 databases",
        "  -session\n    \tkeep 1 session\n  -token string\n    \ttoken of 1 user", "--password --user bob1",
        "--password\n2026-12-28T10:00:00Z next", "- password hunter2", "the --secret-- of 2", "--password ''",
        "--password '[REDACTED]' --token [REDACTED]", "--password \"never closed 1", "--password foo) 1", "--token foo\"1",
        "{\"flag\":\"--password\",\"user\":\"bob1\"}", "{\"flag\":\"--password\",\"user\" : \"bob1\"}",
        "{\"flags\":[\"--password\",\"--user\",\"bob1\"]}", "{\"flags\":[\"--password\"],\"user\":\"bob1\"}",
        "{\"msg\":\"needs --password \",\"user\":\"bob1\"}", "{\"msg\":\"needs --password\",\"user\":\"bob1\"}",
        "{\"msg\":\"use --password foo\",\"v1\":2}", "[\"--password\",5]", "[\"--password\",[\"x1\"]]",
        "[\"--password\",\"\"]",
        "{'flag': '--password', 'user': 'bob1'}", "['--password', \"x1\"]", "['--password'", "['--password', 'x1",
        "--token <32 bytes>, --secret [16 hex digits], --password (8 characters or more)",
        "{\"usage\":\"--token \\u003c32 bytes\\u003e\"}", "pg_dump --no-password db1; tool -no-token 'x' -v",
        "one of --token/--token-file2 is required",
        "[\"needs --password\",\"user1\"]",
        "{\"cmd\":\"run \\\"--password\\\"\",\"b1\":\"c\"}",
    };
    redact_rule r = std_rule();
    for (size_t i = 0; i < _Countof(LINES); i++)
        CHECK_MASKED(&r, LINES[i], LINES[i], 0);
}

static void test_lines_of_common_programs_stay_whole(void)
{
    static const char *const keys[] = { "password", "passwd", "secret", "token", "api_key", "apikey",
                                        "access_key", "secret_key", "private_key", "authorization",
                                        "credential", "cookie", "session" };
    static const char *const LINES[] = {
        "10.1.2.3 - web [28/Dec/2026:10:00:00 +0000] \"GET /login?next=https://shop.example:8443/a@b "
        "HTTP/1.1\" 302 5 \"https://shop.example/a?mail=bob@example.com\" \"Mozilla/5.0 (X11; Linux)\"",
        "2026/12/28 10:00:00 [error] 31#31: *7 connect() failed (111: Connection refused) while connecting "
        "to upstream, client: 10.1.2.3, request: \"GET /api HTTP/1.1\", upstream: \"http://10.0.0.7:80/api\"",
        "2026-12-28 10:00:00.000 UTC [81] app@orders LOG:  connection authorized: user=app database=orders "
        "application_name=psql SSL enabled (protocol=TLSv1.3)",
        "2026-12-28 10:00:00.000 UTC [81] app@orders FATAL:  password authentication failed for user \"app\"",
        "2026-12-28T10:00:00.000Z  INFO 1 --- [main] com.zaxxer.hikari.pool.HikariPool        : HikariPool-1 - "
        "Added connection org.postgresql.jdbc.PgConnection@6b1f0a2c",
        "java.sql.SQLException: No suitable driver found for jdbc:postgresql://db:5432/shop?ssl=true "
        "at org.example.Main.<init>(Main.java:26) ~[shop-1.0.jar!/:1.0] org.example.Order@1a2b3c",
        "panic: runtime error: invalid memory address or nil pointer dereference [signal SIGSEGV: "
        "segmentation violation code=0x1 addr=0x0 pc=0x4a1b2c] goroutine 1 [running]: main.main()",
        "Get \"https://10.96.0.1:443/api/v1/namespaces/shop/secrets?limit=500\": dial tcp 10.96.0.1:443: "
        "connect: connection refused",
        "I1228 10:00:00.000000       1 reflector.go:351] Caches populated for *v1.Secret from "
        "k8s.io/client-go/informers/factory.go:160",
        "E1228 10:00:00.000000    1234 kuberuntime_image.go:55] \"Failed to pull image\" err=\"rpc error: "
        "code = NotFound desc = not found\" image=\"registry.example:5000/shop/web:1.2@sha256:0a1b2c\"",
        "time=\"2026-12-28T10:00:00Z\" level=info msg=\"Configuration loaded\" providerName=file "
        "middlewareName=strip@file routerName=web@kubernetescrd",
        "{\"@timestamp\":\"2026-12-28T10:00:00.000Z\",\"@version\":\"1\",\"message\":\"order 1 of "
        "bob@example.com: paid\",\"url\":\"https://shop.example/a:b@c\"}",
        "{\"@t\":\"2026-12-28T10:00:00.000Z\",\"@mt\":\"order {Id} accepted\",\"@l\":\"Warning\",\"Id\":0}",
        "npm WARN deprecated @types/x@1.0.0: see https://registry.example/@types/x/-/x-1.0.0.tgz",
        "accepting AMQP connection <0.1.0> (10.0.0.1:5 -> 10.0.0.2:5672) node rabbit@rabbit-0.rabbit:25672",
        "Cloning ssh://git@git.example:7999/shop/web.git at refs/heads/main@{1}: git@git.example:shop/web.git",
        "    at file:///app/node_modules/@scope/pkg/index.js:10:5 render@https://shop.example:8443/a.js:1:2",
        "Unsatisfied dependency: ObjectProvider<Session> sessions, Map<String, Token> in <html><b>x</b></html>",
        "web.xml: <session-config><session-timeout>30</session-timeout></session-config> <login>bob</login>",
        "Usage: client -h <host> -u <user> -p <password> [--cookie <cookie>] <command>",
        "WARNING! Using --password via the CLI is insecure. Use --password-stdin.",
        "      --token string      Use this token for both discovery-token and tls-bootstrap-token when those 2",
        "  -W, --password           force password prompt (should happen automatically)",
        "flag needs an argument: --token\nSee 'kubeadm join --help' for usage.",
        "usage: backup.py [-h] --api-key API_KEY\nerror: the following arguments are required: --api-key",
        "I1228 10:00:00.123456       1 flags.go:64] FLAG: --token=\"\" FLAG: --session-timeout=\"30s\"",
    };
    redact_rule r = { .key_count = _Countof(keys) };
    for (size_t k = 0; k < _Countof(keys); k++)
        r.keys[k] = keys[k];
    r.shapes = std_rule().shapes;
    for (size_t i = 0; i < _Countof(LINES); i++)
        CHECK_MASKED(&r, LINES[i], LINES[i], 0);
}

static void test_the_proof_clears_no_short_url_with_a_password(void)
{
    static const char SIGNS[] = "a1:/@\x01\\\"";
    redact_rule       r = std_rule();
    redact_plan       plan;
    redact_plan_init(&plan, &r);
    for (uint32_t code = 0; code < 1u << 18; code++) {
        char line[10] = { 'x', ':', '/', '/' };
        for (size_t i = 0; i < 6; i++)
            line[4 + i] = SIGNS[code >> 3 * i & 7u];
        redact_span spans[REDACT_MAX_SPANS];
        if (redact_scan_all(&r, line, sizeof(line), spans, REDACT_MAX_SPANS))
            CHECK(redact_may_mask(&plan, line, sizeof(line)));
    }
}

static void test_urls_belong_to_the_key_password(void)
{
    static const char LINE[] = "postgres://app:hunter2@db/shop";
    redact_rule r = { 0 };
    r.shapes      = REDACT_SHAPE_BEARER | REDACT_SHAPE_JWT;
    CHECK_MASKED(&r, LINE, LINE, 0);
    r.keys[r.key_count++] = "token";
    CHECK_MASKED(&r, LINE, LINE, 0);
    r.keys[r.key_count++] = "PassWord";
    CHECK_MASKED(&r, LINE, "postgres://app:[REDACTED]@db/shop", 1);
    r = (redact_rule){ .keys = { "password" }, .key_count = 1 };
    CHECK_MASKED(&r, "x://:p@", "x://:[REDACTED]@", 1);

    log_field f = { "url", 3, LINE, sizeof(LINE) - 1 };
    const char *msg = "connected";
    size_t      n   = strlen(msg);
    CHECK_U64(redact_apply(&r, scratch(), &g_out, &msg, &n, &f, 1), 1);
    CHECK_MEM(f.val, f.val_len, "postgres://app:[REDACTED]@db/shop");
}

static void test_colour_codes_are_boundaries(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "x \x1b[36mpassword=\x1b[0mhunter2 y", "x \x1b[36mpassword=\x1b[0m[REDACTED] y",
                 1);
    CHECK_MASKED(&r, "\x1b[32mpassword=hunter2\x1b[39m done", "\x1b[32mpassword=[REDACTED] done", 1);
    CHECK_MASKED(&r, "\x1b[1;31mDB_PASSWORD\x1b[0m=hunter2", "\x1b[1;31mDB_PASSWORD\x1b[0m=[REDACTED]",
                 1);
    CHECK_MASKED(&r, "jwt \x1b[33meyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMiJ9.sig9\x1b[0m end",
                 "jwt \x1b[33m[REDACTED]\x1b[0m end", 1);
    CHECK_MASKED(&r, "hdr \x1b[1mBearer abcdefghijklmnopqrstuvwxyz\x1b[22m",
                 "hdr \x1b[1mBearer [REDACTED]\x1b[22m", 1);
    CHECK_MASKED(&r, "key \x1b[35mAKIAIOSFODNN7EXAMPLE\x1b[0m", "key \x1b[35m[REDACTED]\x1b[0m", 1);
    CHECK_MASKED(&r, "\x1b[ eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMiJ9.sig9", "\x1b[ [REDACTED]", 1);
    CHECK_MASKED(&r, "x\x1b[1mpassword=hunter2", "x\x1b[1mpassword=[REDACTED]", 1);
    CHECK_MASKED(&r, "\x1b[1mpassword\x1b[0m reset", "\x1b[1mpassword\x1b[0m reset", 0);
}

static void test_colour_codes_around_a_pair(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r,
                 "\x1b[36mINFO\x1b[0m[0003] signing in   \x1b[36mpassword\x1b[0m=hunter2 "
                 "\x1b[36muser\x1b[0m=bob",
                 "\x1b[36mINFO\x1b[0m[0003] signing in   \x1b[36mpassword\x1b[0m=[REDACTED] "
                 "\x1b[36muser\x1b[0m=bob",
                 1);
    CHECK_MASKED(&r, "\x1b[32msecret\x1b[0m: hunter2 ok", "\x1b[32msecret\x1b[0m: [REDACTED] ok", 1);
    CHECK_MASKED(&r, "\x1b[1mpassword:\x1b[0m hunter2 ok", "\x1b[1mpassword:\x1b[0m [REDACTED] ok", 1);
    CHECK_MASKED(&r, "\x1b[33mtoken\x1b[0m \x1b[90m=\x1b[0m \x1b[32mhunter2\x1b[0m ok",
                 "\x1b[33mtoken\x1b[0m \x1b[90m=\x1b[0m \x1b[32m[REDACTED] ok", 1);
    CHECK_MASKED(&r,
                 "\x1b[34;1m\"password\"\x1b[0m\x1b[1;39m:\x1b[0m \x1b[0;32m\"hunter2\"\x1b[0m\x1b[1;39m,",
                 "\x1b[34;1m\"password\"\x1b[0m\x1b[1;39m:\x1b[0m \x1b[0;32m\"[REDACTED]\"\x1b[0m\x1b[1;39m,",
                 1);
    CHECK_MASKED(&r, "{\x1b[36m'token'\x1b[0m : \x1b[32m'hunter2'\x1b[0m}",
                 "{\x1b[36m'token'\x1b[0m : \x1b[32m'[REDACTED]'\x1b[0m}", 1);
    CHECK_MASKED(&r, "password=hun\x1b[1;31mt=er2\x1b[0m user=bob", "password=[REDACTED] user=bob", 1);
    CHECK_MASKED(&r, "password=hunter2,\x1b[36muser\x1b[0m=bob", "password=[REDACTED],\x1b[36muser\x1b[0m=bob", 1);
    CHECK_MASKED(&r, "password\x1b[?25h=hunter2 \x1b[200~password=hunter2\x1b[201~",
                 "password\x1b[?25h=[REDACTED] \x1b[200~password=[REDACTED]", 2);
    CHECK_MASKED(&r, "\x1b[?1h\x1b=password=hunter2", "\x1b[?1h\x1b=password=[REDACTED]", 1);
    CHECK_MASKED(&r, "password=ab\x1b[0 next", "password=[REDACTED] next", 1);
}

static void test_colour_codes_in_serialised_text(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r,
                 "{\"log\":\"\\u001b[36mpassword\\u001b[0m=hunter2\\n\\u001b[36muser\\u001b[0m=bob\"}",
                 "{\"log\":\"\\u001b[36mpassword\\u001b[0m=[REDACTED]\\n\\u001b[36muser\\u001b[0m=bob\"}",
                 1);
    CHECK_MASKED(&r, "{\"log\":\"\\u001B[36mtoken=\\u001B[0mhunter2 \\u001B[36muser=\\u001B[0mbob\"}",
                 "{\"log\":\"\\u001B[36mtoken=\\u001B[0m[REDACTED] \\u001B[36muser=\\u001B[0mbob\"}", 1);
    CHECK_MASKED(&r, "out='\\x1b[1msecret\\x1b[0m: \\x1b[32mhunter2'", "out='\\x1b[1msecret\\x1b[0m: \\x1b[32m[REDACTED]'",
                 1);
    CHECK_MASKED(&r, "{\"log\":\"\\u001b[33mAKIAIOSFODNN7EXAMPLE\\u001b[0m\"}",
                 "{\"log\":\"\\u001b[33m[REDACTED]\\u001b[0m\"}", 1);
    CHECK_MASKED(&r, "{\"m\":\"{\\\"msg\\\":\\\"token=hunter2\\u001b[0\\\",\\\"n\\\":1}\"}",
                 "{\"m\":\"{\\\"msg\\\":\\\"token=[REDACTED]\\\",\\\"n\\\":1}\"}", 1);
}

static void test_colour_codes_without_a_secret(void)
{
    static const char *const LINES[] = {
        "the \x1b[1mtoken\x1b[0m is \x1b[31minvalid\x1b[0m",
        "\x1b[36mpassword\x1b[0m= \x1b[36muser\x1b[0m=bob",
        "\x1b[36mpassword=\x1b[0m \x1b[36muser=\x1b[0mbob",
        "\x1b[36msecret\x1b[0m \x1b[36muser\x1b[0m=bob",
        "{\"log\":\"\\u001b[1mpassword\\u001b[0m reset, \\u001b[1mtoken\\u001b[0m kept\"}",
        "{\"log\":\"\\u001b[36mpassword=\\u001b[0m \\u001b[36muser=\\u001b[0mbob\"}",
        "password\x1b", "password\x1b[", "password\x1b[0", "password\x1b[0m", "password\x1b[0m=",
        "password=\x1b[0m", "password\\u001b[0m", "password\\u001b[0", "password\\u001b",
    };
    redact_rule r = std_rule();
    for (size_t i = 0; i < _Countof(LINES); i++)
        CHECK_MASKED(&r, LINES[i], LINES[i], 0);
}

static void test_unicode_escape_before_a_key(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "{\"uri\":\"/l?u=b\\u0026password=hunter2\",\"status\":200}",
                 "{\"uri\":\"/l?u=b\\u0026password=[REDACTED]\",\"status\":200}", 1);
    CHECK_MASKED(&r, "{\"q\":\"a=1\\u0026API_KEY=k3y\\u0026b=2\"}",
                 "{\"q\":\"a=1\\u0026API_KEY=[REDACTED]\\u0026b=2\"}", 1);
    CHECK_MASKED(&r, "{\"h\":\"\\u003ceyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMiJ9.sig9\\u003e\"}",
                 "{\"h\":\"\\u003c[REDACTED]\\u003e\"}", 1);
    CHECK_MASKED(&r, "{\"q\":\"u0026password=x\"}", "{\"q\":\"u0026password=x\"}", 0);
    CHECK_MASKED(&r, "{\"q\":\"\\u00g6password=x\"}", "{\"q\":\"\\u00g6password=x\"}", 0);
}

static void test_signs_written_as_numbers(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r,
                 "{\"LogLevel\":\"Information\",\"Message\":\"body {\\u0022user\\u0022:\\u0022bob\\u0022,"
                 "\\u0022password\\u0022:\\u0022hunter2\\u0022}\"}",
                 "{\"LogLevel\":\"Information\",\"Message\":\"body {\\u0022user\\u0022:\\u0022bob\\u0022,"
                 "\\u0022password\\u0022:\\u0022[REDACTED]\\u0022}\"}",
                 1);
    CHECK_MASKED(&r, "{\"Message\":\"config {\\u0027db_password\\u0027: \\u0027hunter2\\u0027, \\u0027n\\u0027: 1}\"}",
                 "{\"Message\":\"config {\\u0027db_password\\u0027: \\u0027[REDACTED]\\u0027, \\u0027n\\u0027: 1}\"}",
                 1);
    CHECK_MASKED(&r, "{\"level\":\"info\",\"query\":\"user\\u003dbob password\\u003dhunter2\"}",
                 "{\"level\":\"info\",\"query\":\"user\\u003dbob password\\u003d[REDACTED]\"}", 1);
    CHECK_MASKED(&r, "{\"q\":\"/x?password\\u003dhunter2\\u0026user\\u003dbob\"}",
                 "{\"q\":\"/x?password\\u003d[REDACTED]\\u0026user\\u003dbob\"}", 1);
    CHECK_MASKED(&r, "{\"q\":\"password \\u003d \\\"hunter2\\\" user\\u003dbob\"}",
                 "{\"q\":\"password \\u003d \\\"[REDACTED]\\\" user\\u003dbob\"}", 1);
    CHECK_MASKED(&r, "{\"q\":\"{\\\"token\\\"=\\u003e\\\"hunter2\\\", :secret\\u003d\\u003e\\u0027x\\u0027}\"}",
                 "{\"q\":\"{\\\"token\\\"=\\u003e\\\"[REDACTED]\\\", :secret\\u003d\\u003e\\u0027[REDACTED]\\u0027}\"}",
                 2);
    CHECK_MASKED(&r, "{\"m\":\"{\\u0022user[password]\\u0022:\\u0022hunter2\\u0022}\"}",
                 "{\"m\":\"{\\u0022user[password]\\u0022:\\u0022[REDACTED]\\u0022}\"}", 1);
    CHECK_MASKED(&r, "\"POST /login HTTP/1.1\" 200 \"{\\x22user\\x22:\\x22bob\\x22,\\x22password\\x22:\\x22hunter2\\x22}\"",
                 "\"POST /login HTTP/1.1\" 200 \"{\\x22user\\x22:\\x22bob\\x22,\\x22password\\x22:\\x22[REDACTED]\\x22}\"",
                 1);

    CHECK_MASKED(&r, "id=\\x22AKIAIOSFODNN7EXAMPLE\\x22 x\\x0AAKIAIOSFODNN7EXAMPLE",
                 "id=\\x22[REDACTED]\\x22 x\\x0A[REDACTED]", 2);

    CHECK_MASKED(&r, "{\"log\":\"{\\\"body\\\":\\\"{\\\\u0022password\\\\u0022:\\\\u0022hunter2\\\\u0022}\\\"}\"}",
                 "{\"log\":\"{\\\"body\\\":\\\"{\\\\u0022password\\\\u0022:\\\\u0022[REDACTED]\\\\u0022}\\\"}\"}",
                 1);
    CHECK_MASKED(&r, "{\\u0022body\\u0022:\\u0022{\\\\\\u0022token\\\\\\u0022:\\\\\\u0022x\\\\\\u0022}\\u0022}",
                 "{\\u0022body\\u0022:\\u0022{\\\\\\u0022token\\\\\\u0022:\\\\\\u0022[REDACTED]\\\\\\u0022}\\u0022}",
                 1);
    CHECK_MASKED(&r, "{\"q\":\"a=b\\u0026password=hunter2\\nnext\"}",
                 "{\"q\":\"a=b\\u0026password=[REDACTED]\\nnext\"}", 1);
    CHECK_MASKED(&r, "b'\\x01password=hunter2\\r\\nHost: x' ", "b'\\x01password=[REDACTED]\\r\\nHost: x' ", 1);
    CHECK_MASKED(&r, "token\\\\\\\\u003dabc\\\\\\\\nx token\\\\\\\\\\\\\\\\u003dabc\\\\\\\\\\\\\\\\nx",
                 "token\\\\\\\\u003d[REDACTED]\\\\\\\\nx token\\\\\\\\\\\\\\\\u003d[REDACTED]\\\\\\\\\\\\\\\\nx", 2);
    CHECK_MASKED(&r, "'{\\'password\\': \\'hunter2\\', \\'n\\': 1}'",
                 "'{\\'password\\': \\'[REDACTED]\\', \\'n\\': 1}'", 1);
}

static void test_a_value_ends_at_its_own_closing_sign(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "{\\u0022password\\u0022:\\u0022hun\\\\\\u0022ter2\\u0022,\\u0022n\\u0022:1}",
                 "{\\u0022password\\u0022:\\u0022[REDACTED]\\u0022,\\u0022n\\u0022:1}", 1);
    CHECK_MASKED(&r, "{\\u0022password\\u0022:\\u0022hun\\\\u0022ter2\\u0022,\\u0022n\\u0022:1}",
                 "{\\u0022password\\u0022:\\u0022[REDACTED]\\u0022,\\u0022n\\u0022:1}", 1);
    CHECK_MASKED(&r, "{\\u0022password\\u0022:\\u0022hunter2\\\\\\\\\\u0022,\\u0022n\\u0022:1}",
                 "{\\u0022password\\u0022:\\u0022[REDACTED]\\u0022,\\u0022n\\u0022:1}", 1);
    CHECK_MASKED(&r, "{\\x22password\\x22:\\x22hun\\x5C\\x22ter2\\x5C\\x5C\\x22,\\x22n\\x22:1}",
                 "{\\x22password\\x22:\\x22[REDACTED]\\x22,\\x22n\\x22:1}", 1);
    CHECK_MASKED(&r, "{\\u0022password\\u0022:\\u0022it\\u0027s\\u0022,\\u0022n\\u0022:1}",
                 "{\\u0022password\\u0022:\\u0022[REDACTED]\\u0022,\\u0022n\\u0022:1}", 1);
    CHECK_MASKED(&r, "{\\u0022password\\u0022:\\u0022it never closes", "{\\u0022password\\u0022:\\u0022[REDACTED]",
                 1);
    CHECK_MASKED(&r, "{\\u0022password\\u0022:12345,\\u0022n\\u0022:1}",
                 "{\\u0022password\\u0022:[REDACTED],\\u0022n\\u0022:1}", 1);
    CHECK_MASKED(&r, "{\\u0022token\\u0022:[\\u0022a]b\\u0022,\\u0022c\\u0022],\\u0022n\\u0022:1}",
                 "{\\u0022token\\u0022:[REDACTED],\\u0022n\\u0022:1}", 1);
    CHECK_MASKED(&r, "{\\u0022db\\u0022:\\u0022Server=db;Password=hunter2\\u0022,\\u0022n\\u0022:1}",
                 "{\\u0022db\\u0022:\\u0022Server=db;Password=[REDACTED]\\u0022,\\u0022n\\u0022:1}", 1);
    CHECK_MASKED(&r, "{\"uri\":\"/l?password=hunter2\\u0026user=bob\"}",
                 "{\"uri\":\"/l?password=[REDACTED]\\u0026user=bob\"}", 1);
    CHECK_MASKED(&r, "{\"secret\":\"ab\\n\",\"password\":\"ab\\u005C\",\"user\":\"bob\"}",
                 "{\"secret\":\"[REDACTED]\",\"password\":\"[REDACTED]\",\"user\":\"bob\"}", 2);
    CHECK_MASKED(&r, "{\\u0022password\\u0022:\\u0022ab\\u002B\\u0022,\\u0022user\\u0022:\\u0022bob\\u0022}",
                 "{\\u0022password\\u0022:\\u0022[REDACTED]\\u0022,\\u0022user\\u0022:\\u0022bob\\u0022}", 1);
    CHECK_MASKED(&r, "{\"q\":\"password=ab\\u2022cd\\u0122ef\"}", "{\"q\":\"password=[REDACTED]\"}", 1);
    CHECK_MASKED(&r, "C:\\temp password=ab\\cd", "C:\\temp password=[REDACTED]", 1);
}

static void test_a_value_ends_with_the_string_around_it(void)
{
    redact_rule r = header_rule();
    CHECK_MASKED(&r, "{\"body\":\"{\\\"password\\\":\\\"hun\",\"status\":400,\"err\":\"\\\"x\\\"\"}",
                 "{\"body\":\"{\\\"password\\\":\\\"[REDACTED]\",\"status\":400,\"err\":\"\\\"x\\\"\"}", 1);
    CHECK_MASKED(&r, "{\"body\":\"{\\\"password\\\":\\\"hun\\\\\",\"n\":1}",
                 "{\"body\":\"{\\\"password\\\":\\\"[REDACTED]\",\"n\":1}", 1);
    CHECK_MASKED(&r, "{\"body\":\"{\\u0022password\\u0022:\\u0022hun\",\"n\":\"\\u0022x\\u0022\"}",
                 "{\"body\":\"{\\u0022password\\u0022:\\u0022[REDACTED]\",\"n\":\"\\u0022x\\u0022\"}", 1);
    CHECK_MASKED(&r, "{\"log\":\"{\\\"body\\\":\\\"{\\\\\\\"password\\\\\\\":\\\\\\\"hun\\\",\\\"n\\\":4}\",\"m\":1}",
                 "{\"log\":\"{\\\"body\\\":\\\"{\\\\\\\"password\\\\\\\":\\\\\\\"[REDACTED]\\\",\\\"n\\\":4}\",\"m\":1}", 1);
    CHECK_MASKED(&r, "{\"h\":\"Authorization: Digest username=\\\"bo\",\"n\":1}",
                 "{\"h\":\"Authorization: [REDACTED]\",\"n\":1}", 1);
    CHECK_MASKED(&r, "{\"body\":\"{\\\"secret\\\":{\\\"a\\\":\\\"b\\\",\\\"c\\\":\\\"d\",\"n\":1,\"o\":{}}",
                 "{\"body\":\"{\\\"secret\\\":[REDACTED]\",\"n\":1,\"o\":{}}", 1);
    CHECK_MASKED(&r, "{\"m\":\"{\\\"password\\\":\\\"it's\\\",\\\"secret\\\":{\\\"a\\\":\\\"it's\\\"}}\",\"n\":1}",
                 "{\"m\":\"{\\\"password\\\":\\\"[REDACTED]\\\",\\\"secret\\\":[REDACTED]}\",\"n\":1}", 2);
    CHECK_MASKED(&r, "{'m': '{\\'password\\': \\'it\"s\\', \\'secret\\': [\\'a\\', \"b\"]}'}",
                 "{'m': '{\\'password\\': \\'[REDACTED]\\', \\'secret\\': [REDACTED]}'}", 2);
    CHECK_MASKED(&r, "x\\nsecret={\"a\":\"b\"} y", "x\\nsecret=[REDACTED] y", 1);
    CHECK_MASKED(&r, "{\"m\":\"{\\\"secret\\\":[\\\"a\\\",'b']}\"}", "{\"m\":\"{\\\"secret\\\":[REDACTED]}\"}", 1);
    CHECK_MASKED(&r, "{\\u0022password\\u0022:\\u0022a\\\"b\\u0022}",
                 "{\\u0022password\\u0022:\\u0022[REDACTED]\\u0022}", 1);
}

static void test_a_quote_behind_a_key_may_close_a_string(void)
{
    static const char *const LINES[] = {
        "{\"level\":\"ERROR\",\"msg\":\"failed to parse token:\",\"err\":\"unexpected EOF\"}",
        "{\"log\":\"print(\\\"password:\\\", x)\"}",
        "\"password=\"",
        "password=\"",
        "{\"n\":1,\"msg\":\"invalid token: \"}",
        "{\"n\":1,\"msg\":\"invalid token: \"}\nnext",
        "resp={\"err\":\"no token:\"}; took 5ms",
        "{\"events\":[\"invalid token: \",[\"x\"]]}",
        "{\"log\":\"print(\\\"password: \\\")\\nprint(\\\"x\\\")\"}",
        "{\"h\":\"password:\\t\",\"n\":\"x\"}",
        "('Enter password: ', 5)",
        "    raise ValueError(\"Invalid token: \" + text)\nValueError: x",
        "level=ERROR msg=\"failed to parse token:\" err=\"unexpected EOF\"",
        "level=ERROR msg=\"failed to parse token:\" err=\"\\\"x\\\" y\"",
        "\"Failed to get secret:\" path=\"/etc/x\" n=1",
        "msg=\"Enter password: \" user=bob",
        "{\"log\":\"msg=\\\"Enter password: \\\" user=bob\",\"n\":\"\\\"x\\\"\"}",
    };
    redact_rule r = std_rule();
    for (size_t i = 0; i < _Countof(LINES); i++)
        CHECK_MASKED(&r, LINES[i], LINES[i], 0);

    CHECK_MASKED(&r, "{\"password\":\"+\",\"n\":1} {'password': ', '}",
                 "{\"password\":\"[REDACTED]\",\"n\":1} {'password': '[REDACTED]'}", 2);
    CHECK_MASKED(&r, "SECRET=\"{ \\\"key\\\": \\\"hunter2\\\" }\" secret: \"[ 1 ]\"",
                 "SECRET=\"[REDACTED]\" secret: \"[REDACTED]\"", 2);
    CHECK_MASKED(&r, "password=\"},]a\" secret=\"]\\nb\" token=\"+a/=\"",
                 "password=\"[REDACTED]\" secret=\"[REDACTED]\" token=\"[REDACTED]\"", 3);
    CHECK_MASKED(&r, "{\"m\":\"secret=\\\"]\\\\nb\\\"\"}", "{\"m\":\"secret=\\\"[REDACTED]\\\"\"}", 1);
    CHECK_MASKED(&r, "password=\" user", "password=\"[REDACTED]", 1);
    CHECK_MASKED(&r, "password=\"a=b", "password=\"[REDACTED]", 1);
    CHECK_MASKED(&r, "password=\" =b", "password=\"[REDACTED]", 1);
    CHECK_MASKED(&r, "password=\" two words", "password=\"[REDACTED]", 1);
    CHECK_MASKED(&r, "(token: \" YWJjZGU=\"), x", "(token: \"[REDACTED]\"), x", 1);
    CHECK_MASKED(&r, "token: \" YWJjZGU=\" x", "token: \"[REDACTED]\" x", 1);
    CHECK_MASKED(&r, "token: \" YWJjZGU=\"", "token: \"[REDACTED]\"", 1);
    CHECK_MASKED(&r, "token: \" YWJjZGU=", "token: \"[REDACTED]", 1);
    CHECK_MASKED(&r, "token: \" YWJjZA==", "token: \"[REDACTED]", 1);
    CHECK_MASKED(&r, "{\"log\":\"token: \\\" YWJjZGU=\\\"\\nnext\"}",
                 "{\"log\":\"token: \\\"[REDACTED]\\\"\\nnext\"}", 1);
    CHECK_MASKED(&r, "password=\" \" secret=\" a\" auth=\"=b\"",
                 "password=\"[REDACTED]\" secret=\"[REDACTED]\" auth=\"[REDACTED]\"", 3);
}

static void test_escapes_inside_a_value_belong_to_it(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "{\"q\":\"secret\\u003daGk\\u003d\\u0026user\\u003dbob\"}",
                 "{\"q\":\"secret\\u003d[REDACTED]\\u0026user\\u003dbob\"}", 1);
    CHECK_MASKED(&r, "{\"out\":\"A=1\\nTOKEN=ab\\u002Bcd\\/ef\\\\gh\\u003d\\nHOME=/root\\n\"}",
                 "{\"out\":\"A=1\\nTOKEN=[REDACTED]\\nHOME=/root\\n\"}", 1);
    CHECK_MASKED(&r, "{\"out\":\"A=1\\nTOKEN=k\\u20AC\\u00e4\\u005Cy\\nHOME=/root\\n\"}",
                 "{\"out\":\"A=1\\nTOKEN=[REDACTED]\\nHOME=/root\\n\"}", 1);
    CHECK_MASKED(&r, "{\"q\":\"a=1\\u0026token=p\\u0026w\\u0026user=bob\"}",
                 "{\"q\":\"a=1\\u0026token=[REDACTED]\\u0026user=bob\"}", 1);
    CHECK_MASKED(&r, "{\"q\":\"token\\u003d\\u005Ba b\\u005D user\\u003dbob\"}",
                 "{\"q\":\"token\\u003d[REDACTED] user\\u003dbob\"}", 1);
    CHECK_MASKED(&r, "{\"m\":\"{\\\"out\\\":\\\"A=1\\\\nTOKEN=ab\\\\\\\\cd\\\\nHOME=/root\\\"}\"}",
                 "{\"m\":\"{\\\"out\\\":\\\"A=1\\\\nTOKEN=[REDACTED]\\\\nHOME=/root\\\"}\"}", 1);
    CHECK_MASKED(&r, "{\"m\":\"{\\\"out\\\":\\\"A=1\\\\nTOKEN=ab\\\\/cd\\\\\\/ef\\\\nHOME=/root\\\"}\"}",
                 "{\"m\":\"{\\\"out\\\":\\\"A=1\\\\nTOKEN=[REDACTED]\\\\nHOME=/root\\\"}\"}", 1);
}

static void test_escaped_signs_without_a_secret(void)
{
    static const char *const LINES[] = {
        "{\"Message\":\"the \\u0022password\\u0022 field is missing\"}",
        "{\"Message\":\"expected \\u0022user\\u0022, \\u0022password\\u0022, \\u0022token\\u0022\"}",
        "{\"Message\":\"{\\u0022password\\u0022:\\u0022\\u0022,\\u0022n\\u0022:1}\"}",
        "{\"Message\":\"\\u0022the password\\u0022: see the manual\"}",
        "{\"Message\":\"\\u0027password\\u0022: see the manual\"}",
        "{\"q\":\"tokens\\u003d5 token_count\\u003d7 mypassword\\u003dx\"}",
        "{\"q\":\"password\\u003d user\\u003dbob\"}",
        "{\"q\":\"/x?password\\u003d\\u0026user\\u003dbob\"}",
        "{\"q\":\"the token \\u003cbr\\u003e \\u0026 a session \\u003e 3\"}",
        "{\"Message\":\"{\\u0022password\\u0022:\\u0022[REDACTED]\\u0022}\"}",
        "{\\x22password\\x22:\\x22\\x22,\\x22n\\x22:1} the \\x22token\\x22 is missing",
        "password\\u003", "password\\u003d", "password\\u0022", "password\\x2", "'password\\",
        "\\x22password\\x22:\\x22", "\\x22password\\x22:", "\\x22password\\x2", "\\x", "\\u", "x",
        "\\u0022password\\u0022", "\\u0022password\\u0022:", "\\u0022password\\u0022:\\u0022",
    };
    redact_rule r = std_rule();
    for (size_t i = 0; i < _Countof(LINES); i++)
        CHECK_MASKED(&r, LINES[i], LINES[i], 0);
}

static void test_texts_that_only_look_like_a_pair(void)
{
    static const char *const LINES[] = {
        "token\\u003tabc token\\u003z token\\x3 1",
        "C:\\xpassword=1 C:\\upassword=1",
        "[invalid token]: 5 attempts",
        "{\"the \\\"password \":5}",
        "env:\n- name: DB\n  password:\n    secretKeyRef: db", "password:\n  user=bob",
        "\"password", "\\\"password", "\\\"password\\", "user[password", "[db-password", "password=", "password:",
    };
    redact_rule r = std_rule();
    for (size_t i = 0; i < _Countof(LINES); i++)
        CHECK_MASKED(&r, LINES[i], LINES[i], 0);
}

static void test_the_closing_quote_keeps_its_backslash(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "{\"m\":\"{\\\"msg\\\":\\\"token=fake\\\",\\\"n\\\":1}\"}",
                 "{\"m\":\"{\\\"msg\\\":\\\"token=[REDACTED]\\\",\\\"n\\\":1}\"}", 1);
    CHECK_MASKED(&r, "{\"m\":\"{\\u0022msg\\u0022:\\u0022token=fake\\u0022,\\u0022n\\u0022:1}\"}",
                 "{\"m\":\"{\\u0022msg\\u0022:\\u0022token=[REDACTED]\\u0022,\\u0022n\\u0022:1}\"}", 1);
    CHECK_MASKED(&r, "{\"m\":\"{\\\"env\\\":\\\"TOKEN=abc\\\\\\\\\\\",\\\"n\\\":1}\"}",
                 "{\"m\":\"{\\\"env\\\":\\\"TOKEN=[REDACTED]\\\",\\\"n\\\":1}\"}", 1);
    CHECK_MASKED(&r, "password=C:\\dir\\ next", "password=[REDACTED] next", 1);
    CHECK_MASKED(&r, "token=a=\"b\" password=b\"hunter2\"x", "token=[REDACTED]\"b\" password=[REDACTED]", 2);
    CHECK_MASKED(&r, "{\"a\":\"password=YWJjZGU=\"} {\"a\":\"token: YWJjZA==\"}",
                 "{\"a\":\"password=[REDACTED]\"} {\"a\":\"token: [REDACTED]\"}", 2);
    CHECK_MASKED(&r, "curl -H \"X-Api-Key: YWJjZGU=\" -H \"Accept: text/html\"",
                 "curl -H \"X-Api-Key: [REDACTED]\" -H \"Accept: text/html\"", 1);
    CHECK_MASKED(&r, "{\"cmd\":\"curl -H \\\"X-Api-Key: YWJjZA==\\\" -H \\\"Accept: text/html\\\"\"}",
                 "{\"cmd\":\"curl -H \\\"X-Api-Key: [REDACTED]\\\" -H \\\"Accept: text/html\\\"\"}", 1);
    CHECK_MASKED(&r, "{secret: a=\"token\": \"b\"}", "{secret: [REDACTED]\"token\": \"[REDACTED]\"}", 2);
}

static void test_a_digest_in_serialised_text(void)
{
    redact_rule r = header_rule();
    CHECK_MASKED(&r,
                 "{\"hdr\":\"Authorization: Digest username=\\\"bob\\\", realm=\\\"a b\\\", qop=auth, "
                 "response=\\\"6629fae4\\\"\",\"n\":1}",
                 "{\"hdr\":\"Authorization: [REDACTED]\",\"n\":1}", 1);
    CHECK_MASKED(&r,
                 "{\"out\":\"GET / HTTP/1.1\\nAuthorization: Digest username=\\\"bob\\\", "
                 "response=\\\"6629fae4\\\"\\r\\nHost: x\\r\\n\"}",
                 "{\"out\":\"GET / HTTP/1.1\\nAuthorization: [REDACTED]\\r\\nHost: x\\r\\n\"}", 1);
    CHECK_MASKED(&r,
                 "{\"m\":\"{\\\"hdr\\\":\\\"Authorization: Digest username=\\\\\\\"bob\\\\\\\", "
                 "response=\\\\\\\"6629fae4\\\\\\\"\\\",\\\"n\\\":1}\"}",
                 "{\"m\":\"{\\\"hdr\\\":\\\"Authorization: [REDACTED]\\\",\\\"n\\\":1}\"}", 1);
    CHECK_MASKED(&r,
                 "{\"hdr\":\"Authorization: Digest username\\u003d\\u0022bob\\u0022, "
                 "response\\u003d\\u00226629fae4\\u0022\",\"n\":1}",
                 "{\"hdr\":\"Authorization: [REDACTED]\",\"n\":1}", 1);
}

static void test_every_prefix_is_read_within_its_bounds(void)
{
    static const char *const LINES[] = {
        "{\\u0022password\\u0022:\\u0022hun\\\\\\u0022ter2\\u0022,\\u0027token\\u0027 \\u003d\\u003e \\u0027x\\u0027}",
        "{\\x22user[password]\\x22 : \\x22hun\\x5C\\x22ter2\\x22,\\x22token\\x22:[\\x22a]\\x22,\\x22b\\x22]}",
        "\\nTOKEN=ab\\u002Bcd\\/ef\\\\gh\\u003d\\nsecret\\u003dp\\u0026w\\u0026user\\u003dbob, a\\u003d1",
        "token:\\r\\n x password:\\x0D\\x0A y",
        "{\"dsn\":\"amqp:\\/\\/app:h\\u0026t@mq,x\\r\\nredis://:p@ss;w0rd@db:63\"}",
        "\\u003ca:password b='c'\\u003e <![CDATA[x!]]\\u003e \\u003c\\/a:password\\u003e",
        "--password \\\"a\\\\\\\"b\\\" --token \\u003cx\\u003e --secret a1 ['--auth', 'x', '--token', 'y'] \"--token\" \"z\"",
        "password=\" user=\"b token: \") \"x {\\\"secret\\\":[\\\"a\\\",\\\"b\" x",
    };
    redact_rule r = std_rule();
    for (size_t i = 0; i < _Countof(LINES); i++) {
        for (size_t n = 1; n <= strlen(LINES[i]); n++) {
            char       *exact = exact_copy(LINES[i], n);
            redact_span all[REDACT_MAX_SPANS], some[REDACT_MAX_SPANS];
            uint32_t    want = redact_scan_all(&r, exact, n, all, REDACT_MAX_SPANS);
            CHECK_U64(scan_masked(&r, exact, n, some, REDACT_MAX_SPANS), want);
            for (uint32_t k = 0; k < want; k++)
                CHECK(all[k].start < all[k].end && all[k].end <= n);
            free(exact);
        }
    }
}

static void test_bracketed_json_key(void)
{
    redact_rule r = std_rule();
    log_field   f[3];
    f[0] = (log_field){ .key = "user[password]", .key_len = 14, .val = "hunter2", .val_len = 7 };
    f[1] = (log_field){ .key = "a[b][api_key]", .key_len = 13, .val = "k3y", .val_len = 3 };
    f[2] = (log_field){ .key = "user[name]", .key_len = 10, .val = "bob", .val_len = 3 };
    const char *msg = "m";
    size_t      len = 1;
    CHECK_U64(redact_apply(&r, scratch(), &g_out, &msg, &len, f, 3), 2);
    CHECK_MEM(f[0].val, f[0].val_len, "[REDACTED]");
    CHECK_MEM(f[1].val, f[1].val_len, "[REDACTED]");
    CHECK_MEM(f[2].val, f[2].val_len, "bob");

    CHECK_MASKED(&r, "{\"user[password]\":\"hunter2\",\"user[name]\":\"bob\"}",
                 "{\"user[password]\":\"[REDACTED]\",\"user[name]\":\"bob\"}", 1);
    CHECK_MASKED(&r, "{\"user[password]\" : \"hunter2\"}", "{\"user[password]\" : \"[REDACTED]\"}",
                 1);
    CHECK_MASKED(&r, "{\\\"user[password]\\\":\\\"hunter2\\\"}",
                 "{\\\"user[password]\\\":\\\"[REDACTED]\\\"}", 1);
}

static void test_overflow_covers_a_credential_in_the_key(void)
{
    redact_rule r = std_rule();
    char        text[2048];
    size_t      at = 0;
    for (int k = 0; k < REDACT_MAX_SPANS; k++)
        at += (size_t)snprintf(text + at, sizeof(text) - at, "password=x%d ", k);
    snprintf(text + at, sizeof(text) - at, "trace-AKIAIOSFODNN7EXAMPLE-password=hunter2");
    redact_span spans[REDACT_MAX_SPANS];
    uint32_t    n = scan_masked(&r, text, strlen(text), spans, REDACT_MAX_SPANS);
    CHECK(n > 0);
    size_t glued = (size_t)(strstr(text, "AKIA") - text);
    bool   hidden = false;
    for (uint32_t k = 0; k < n; k++)
        hidden = hidden || (spans[k].start <= glued && spans[k].end > glued);
    CHECK(hidden);
}

static void test_value_on_the_next_line(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "password:\n  hunter2", "password:\n  [REDACTED]", 1);
    CHECK_MASKED(&r, "password:\r\n  hunter2\r\nuser: bob", "password:\r\n  [REDACTED]\r\nuser: bob",
                 1);
    CHECK_MASKED(&r, "password=\nhunter2", "password=\n[REDACTED]", 1);
    CHECK_MASKED(&r, "{\"log\":\"password:\\n  hunter2\"}", "{\"log\":\"password:\\n  [REDACTED]\"}",
                 1);
    CHECK_MASKED(&r, "db:\n  password: |\n    hunter2\n    and more\n  user: bob",
                 "db:\n  password: |\n    [REDACTED]\n  user: bob", 1);
    CHECK_MASKED(&r, "secret: >-\n  folded\n\n  still\nnext: 1", "secret: >-\n  [REDACTED]\nnext: 1",
                 1);
    CHECK_MASKED(&r, "{\"log\":\"password:\\nhunter2\"}", "{\"log\":\"password:[REDACTED]\"}", 1);
    CHECK_MASKED(&r, "password=\\nimda1 x", "password=[REDACTED] x", 1);
    CHECK_MASKED(&r, "password: \\r\\nhunter2", "password: [REDACTED]", 1);
    CHECK_MASKED(&r, "{\"msg\":\"password:\\r\\n  hunter2\\r\\nuser: bob\"}",
                 "{\"msg\":\"password:\\r\\n  [REDACTED]\\r\\nuser: bob\"}", 1);
    CHECK_MASKED(&r, "password:\rnext time", "password:\rnext time", 0);
    CHECK_MASKED(&r, "password: |\n  a\\\nuser: bob", "password: |\n  [REDACTED]\nuser: bob", 1);
    CHECK_MASKED(&r, "{\"msg\":\"password: |\\r\\n  hunter2\\r\\n  more\\r\\nuser: bob\"}",
                 "{\"msg\":\"password: |\\r\\n  [REDACTED]\\r\\nuser: bob\"}", 1);
    CHECK_MASKED(&r, "password=\\q\\n x password=\\rqn x password=\\r\\q x",
                 "password=[REDACTED] x password=[REDACTED] x password=[REDACTED] x", 3);
    CHECK_MASKED(&r, "\"password:\\x0Ahunter2\\x0Auser: bob\"", "\"password:\\x0A[REDACTED]\\x0Auser: bob\"", 1);
    CHECK_MASKED(&r, "\"password:\\x0D\\x0A  hunter2\\x0D\\x0Auser: bob\"",
                 "\"password:\\x0D\\x0A  [REDACTED]\\x0D\\x0Auser: bob\"", 1);
    CHECK_MASKED(&r, "\"{\\x0A  \\x22password\\x22:\\x0A    \\x22hunter2\\x22,\\x0A  \\x22n\\x22: 1\\x0A}\"",
                 "\"{\\x0A  \\x22password\\x22:\\x0A    \\x22[REDACTED]\\x22,\\x0A  \\x22n\\x22: 1\\x0A}\"", 1);
    CHECK_MASKED(&r, "\"db:\\x0A  password: |\\x0A    hunter2\\x0A    more\\x0A  user: bob\"",
                 "\"db:\\x0A  password: |\\x0A    [REDACTED]\\x0A  user: bob\"", 1);
    CHECK_MASKED(&r, "\"db:\\x0A  password:\\x0A  user: bob\\x0A\" \"password=\\x0Auser=bob\"",
                 "\"db:\\x0A  password:\\x0A  user: bob\\x0A\" \"password=\\x0Auser=bob\"", 0);
    CHECK_MASKED(&r, "password:\r hunter2", "password:\r hunter2", 0);
    CHECK_MASKED(&r, "password:\n", "password:\n", 0);
}

void suite_redact(void)
{
    test_run("redact/mask-parsed-text", test_mask_parsed_text);
    test_run("redact/mask-verified-json", test_mask_verified_json);
    test_run("redact/masks-by-layout", test_masks_by_layout);
    test_run("redact/mask-raw-json", test_mask_raw_json);
    test_run("redact/secrets-in-repeated-json", test_mask_secrets_in_repeated_json);
    test_run("redact/clean_line_untouched", test_clean_line_untouched);
    test_run("redact/scan_with_no_room", test_scan_with_no_room);
    test_run("redact/logfmt_password", test_logfmt_password);
    test_run("redact/quoted_value_with_escapes", test_quoted_value_with_escapes);
    test_run("redact/colon_form", test_colon_form);
    test_run("redact/json_pair_inside_text", test_json_pair_inside_text);
    test_run("redact/serialised_pairs", test_serialised_pairs);
    test_run("redact/case_and_suffix", test_case_and_suffix);
    test_run("redact/empty_value_untouched", test_empty_value_untouched);
    test_run("redact/bearer_and_basic", test_bearer_and_basic);
    test_run("redact/doubled_scheme_under_a_key", test_doubled_scheme_under_a_key);
    test_run("redact/jwt_gate_strictness", test_jwt_gate_strictness);
    test_run("redact/a_password_in_a_url", test_a_password_in_a_url);
    test_run("redact/urls_without_a_password", test_urls_without_a_password);
    test_run("redact/a_secret_in_an_xml_element", test_a_secret_in_an_xml_element);
    test_run("redact/elements_without_a_secret", test_elements_without_a_secret);
    test_run("redact/a_secret_after_an_option", test_a_secret_after_an_option);
    test_run("redact/options_without_a_secret", test_options_without_a_secret);
    test_run("redact/lines_of_common_programs_stay_whole", test_lines_of_common_programs_stay_whole);
    test_run("redact/the_proof_clears_no_short_url_with_a_password",
             test_the_proof_clears_no_short_url_with_a_password);
    test_run("redact/urls_belong_to_the_key_password", test_urls_belong_to_the_key_password);
    test_run("redact/colour_codes_are_boundaries", test_colour_codes_are_boundaries);
    test_run("redact/colour_codes_around_a_pair", test_colour_codes_around_a_pair);
    test_run("redact/colour_codes_in_serialised_text", test_colour_codes_in_serialised_text);
    test_run("redact/colour_codes_without_a_secret", test_colour_codes_without_a_secret);
    test_run("redact/unicode_escape_before_a_key", test_unicode_escape_before_a_key);
    test_run("redact/signs_written_as_numbers", test_signs_written_as_numbers);
    test_run("redact/a_value_ends_at_its_own_closing_sign", test_a_value_ends_at_its_own_closing_sign);
    test_run("redact/a_value_ends_with_the_string_around_it",
             test_a_value_ends_with_the_string_around_it);
    test_run("redact/a_quote_behind_a_key_may_close_a_string",
             test_a_quote_behind_a_key_may_close_a_string);
    test_run("redact/escapes_inside_a_value_belong_to_it", test_escapes_inside_a_value_belong_to_it);
    test_run("redact/escaped_signs_without_a_secret", test_escaped_signs_without_a_secret);
    test_run("redact/texts_that_only_look_like_a_pair", test_texts_that_only_look_like_a_pair);
    test_run("redact/the_closing_quote_keeps_its_backslash",
             test_the_closing_quote_keeps_its_backslash);
    test_run("redact/a_digest_in_serialised_text", test_a_digest_in_serialised_text);
    test_run("redact/every_prefix_is_read_within_its_bounds",
             test_every_prefix_is_read_within_its_bounds);
    test_run("redact/bracketed_json_key", test_bracketed_json_key);
    test_run("redact/value_on_the_next_line", test_value_on_the_next_line);
    test_run("redact/aws_key_boundaries", test_aws_key_boundaries);
    test_run("redact/gcp_key_shapes", test_gcp_key_shapes);
    test_run("redact/pem_block", test_pem_block);
    test_run("redact/pem_as_a_keyed_value", test_pem_as_a_keyed_value);
    test_run("redact/mask_idempotent", test_mask_idempotent);
    test_run("redact/overflow_covers_a_credential_in_the_key",
             test_overflow_covers_a_credential_in_the_key);
    test_run("redact/fields_masking", test_fields_masking);
    test_run("redact/folded_field_suffixes", test_folded_field_suffixes);
    test_run("redact/overlapping_openers", test_overlapping_openers);
    test_run("redact/shortest_matches", test_shortest_matches);
    test_run("redact/a_long_field_name_is_read_by_its_tail", test_a_long_field_name_is_read_by_its_tail);
    test_run("redact/short_values", test_short_values);
    test_run("redact/texts_proven_alike_at_every_length",
             test_texts_proven_alike_at_every_length);
    test_run("redact/span_overflow_fails_closed", test_span_overflow_fails_closed);
    test_run("redact/utf8_value_whole", test_utf8_value_whole);
    test_run("redact/shape_after_a_long_token", test_shape_after_a_long_token);
    test_run("redact/plain_words_and_keys", test_plain_words_and_keys);
    test_run("redact/plan_is_the_rule", test_plan_is_the_rule);
    test_run("redact/borrowed-fields-agree-with-copies", test_borrowed_fields_agree_with_copies);
    test_run("redact/near_misses_cost_a_walk", test_near_misses_cost_a_walk);
    test_run("redact/a_wrapped_value_is_masked_whole", test_a_wrapped_value_is_masked_whole);
    test_run("redact/a_header_value_is_masked_whole", test_a_header_value_is_masked_whole);
    test_run("redact/a_signed_header_is_masked_whole", test_a_signed_header_is_masked_whole);
    test_run("redact/a_tab_an_encoder_wrote_after_the_scheme",
             test_a_tab_an_encoder_wrote_after_the_scheme);
    test_run("redact/a_tab_an_encoder_wrote_round_the_separator",
             test_a_tab_an_encoder_wrote_round_the_separator);
    test_run("redact/a_value_ends_where_the_next_pair_begins",
             test_a_value_ends_where_the_next_pair_begins);
    test_run("redact/blanks_round_the_separator", test_blanks_round_the_separator);
    test_run("redact/where_a_key_begins_and_ends", test_where_a_key_begins_and_ends);
    test_run("redact/long_key_suffix", test_long_key_suffix);
    test_run("redact/short_basic_and_pgp_armor", test_short_basic_and_pgp_armor);
    test_run("redact/a_match_hides_nothing", test_a_match_hides_nothing);
    test_run("redact/a_key_is_a_tokens_tail", test_a_key_is_a_tokens_tail);
    test_run("redact/spans_are_sorted_whatever_the_order", test_spans_are_sorted_whatever_the_order);
    test_run("redact/the_proof_never_clears_what_is_masked",
             test_the_proof_never_clears_what_is_masked);
    test_run("redact/the_proof_clears_clean_lines", test_the_proof_clears_clean_lines);
    test_run("redact/opening-at-end", test_opening_at_end);
    test_run("redact/opening-byte-classes", test_opening_byte_classes);
    arena_free(&g_scratch);
    buf_free(&g_out);
}
