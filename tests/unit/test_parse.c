#include <string.h>

#include "parse.h"
#include "suites.h"
#include "test.h"

static arena             g_arena;
static buf               g_rendered;
static json_parse_config g_cfg;

static bool run(const char *line, parsed_line *out)
{
    return parse_line(&g_arena, &g_rendered, &g_cfg, line, strlen(line), out);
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

static void test_plain_line_untouched(void)
{
    setup();
    parsed_line pl;
    CHECK(!run("just a log line", &pl));
    CHECK(!pl.matched);
    /* Nothing at all, message included: a parser that declined the line must
     * not leave anything behind for the next one to mistake for its own work.
     * The caller supplies the line as the message; see pipeline.c. */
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
    /* Malformed JSON that starts with '{' is declined like anything else, and
     * the caller ships it verbatim. */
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
    /* The three consumed keys do not reappear as fields. */
    CHECK_U64(pl.field_count, 0);
}

/* Priority is the order the keys are configured in, not the order the
 * application happened to serialise them in. */
static void test_key_priority(void)
{
    setup();
    parsed_line pl;
    CHECK(run("{\"message\":\"second choice\",\"msg\":\"first choice\"}", &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "first choice");
    /* "message" is a candidate too, so it is consumed rather than lifted. */
    CHECK_U64(pl.field_count, 0);
}

static void test_numeric_timestamps(void)
{
    setup();
    parsed_line pl;

    CHECK(run("{\"ts\":1755766800}", &pl)); /* seconds */
    CHECK(pl.has_ts && pl.ts_ns == 1755766800000000000ULL);

    CHECK(run("{\"ts\":1755766800123}", &pl)); /* milliseconds */
    CHECK(pl.has_ts && pl.ts_ns == 1755766800123000000ULL);

    CHECK(run("{\"ts\":1755766800123456}", &pl)); /* microseconds */
    CHECK(pl.has_ts && pl.ts_ns == 1755766800123456000ULL);

    CHECK(run("{\"ts\":1755766800123456789}", &pl)); /* nanoseconds */
    CHECK(pl.has_ts && pl.ts_ns == 1755766800123456789ULL);

    CHECK(run("{\"ts\":1755766800.5}", &pl)); /* fractional seconds */
    CHECK(pl.has_ts && pl.ts_ns == 1755766800500000000ULL);

    CHECK(run("{\"ts\":-1}", &pl));
    CHECK(!pl.has_ts);

    /* A number too large to be a date. Converting a double that does not fit
     * into a uint64_t is undefined behaviour rather than a wrong answer, and
     * any container can log one of these. Found by fuzzing. */
    CHECK(run("{\"ts\":6.6e86}", &pl));
    CHECK(!pl.has_ts);

    CHECK(run("{\"ts\":1e300}", &pl));
    CHECK(!pl.has_ts);

    /* The largest value that still is a date: a shade under 2^64 nanoseconds,
     * which runs out in the year 2554. Either side of that boundary has to
     * behave, or the check is just moving the crash. */
    CHECK(run("{\"ts\":18446744073}", &pl)); /* seconds -> just inside */
    CHECK(pl.has_ts);

    CHECK(run("{\"ts\":1.9e19}", &pl)); /* nanoseconds -> just outside */
    CHECK(!pl.has_ts);
}

/* Every unit bracket ends in a multiply, and every one of those multiplies can
 * carry a value that is well inside the bracket past what a uint64 of
 * nanoseconds holds -- where unsigned arithmetic wraps silently to a date in
 * 1970 rather than failing. The floating-point path beside it has always
 * refused these; the integer path did not. */
static void test_numeric_timestamp_overflow(void)
{
    setup();
    parsed_line pl;

    CHECK(run("{\"ts\":99999999999}", &pl)); /* seconds, x1e9 */
    CHECK(!pl.has_ts);

    CHECK(run("{\"ts\":99999999999999}", &pl)); /* milliseconds, x1e6 */
    CHECK(!pl.has_ts);

    CHECK(run("{\"ts\":99999999999999999}", &pl)); /* microseconds, x1e3 */
    CHECK(!pl.has_ts);

    /* The last second that does fit still parses, so the check is a ceiling
     * and not a blanket refusal of large numbers. */
    CHECK(run("{\"ts\":18446744073}", &pl));
    CHECK(pl.has_ts && pl.ts_ns == UINT64_C(18446744073000000000));

    /* Nanoseconds are not multiplied and so cannot overflow at all. The
     * largest a JSON integer goes here is INT64_MAX, which is the year 2262. */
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
        { "{\"level\":3}", LOG_SEV_ERROR },   /* syslog */
        { "{\"level\":30}", LOG_SEV_INFO },   /* bunyan / pino */
        { "{\"level\":50}", LOG_SEV_ERROR },  /* bunyan / pino */
        { "{\"level\":500}", LOG_SEV_ERROR }, /* Cloud Logging */
        { "{\"severity\":\"CRITICAL\"}", LOG_SEV_FATAL },
    };

    for (size_t i = 0; i < LA_ARRAY_LEN(CASES); i++) {
        CHECK(run(CASES[i].doc, &pl));
        CHECK(pl.severity == CASES[i].want);
    }

    /* Something that means nothing stays unknown rather than becoming INFO. */
    CHECK(run("{\"level\":\"purple\"}", &pl));
    CHECK(pl.severity == LOG_SEV_UNKNOWN);
    /* ...and is still consumed, not lifted, because it is a candidate key. */
    CHECK_U64(pl.field_count, 0);
}

static void test_field_lifting(void)
{
    setup();
    parsed_line pl;
    CHECK(run("{\"msg\":\"hi\",\"user\":\"ada\",\"count\":42,\"ok\":true,\"nil\":null,"
              "\"nested\":{\"a\":1},\"list\":[1,2]}",
              &pl));
    /* Five, not six: `nil` is null and lift_nulls is off by default. */
    CHECK_U64(pl.field_count, 5);

    check_field(&pl, "user", "ada");
    check_field(&pl, "count", "42");
    check_field(&pl, "ok", "true");
    CHECK(field(&pl, "nil") == nullptr);
    /* Objects and arrays are rendered back to compact JSON. */
    check_field(&pl, "nested", "{\"a\":1}");
    check_field(&pl, "list", "[1,2]");
}

/* parse.json.lift_nulls, both ways.
 *
 * A null is the line saying it has nothing there, and by default that is not
 * worth a field -- on a measured Envoy access log fifty-three of eighty-nine
 * fields were null, half the bytes of every entry. Turned on, the null is
 * lifted as the four characters "null" for the sinks to render.
 *
 * The decision is here rather than in a sink because this is the last place
 * the type is known: further down, a null and the string "null" are the same
 * four bytes. So a string that spells it is lifted either way. */
static void test_lift_nulls(void)
{
    setup();
    parsed_line pl;
    const char *doc = "{\"msg\":\"hi\",\"a\":null,\"b\":1,\"c\":\"null\"}";

    /* Off, which is the default. */
    CHECK(run(doc, &pl));
    CHECK_U64(pl.field_count, 2);
    CHECK(field(&pl, "a") == nullptr);
    check_field(&pl, "b", "1");
    /* The string that spells it is a string, and survives. */
    check_field(&pl, "c", "null");

    /* On. */
    g_cfg.lift_nulls = true;
    CHECK(run(doc, &pl));
    CHECK_U64(pl.field_count, 3);
    check_field(&pl, "a", "null");
    check_field(&pl, "b", "1");
    check_field(&pl, "c", "null");
    g_cfg.lift_nulls = false;
}

/* One field per name: the first wins, the same answer routing gives, and a
 * sink mapping fields onto a keyed namespace never sees a repeat. */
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
    /* Cut to (cap - marker) and marked, so a reader can tell. */
    check_field(&pl, "k", "01234...");

    /* An over-long value is cut on a UTF-8 boundary, never mid-code-point. */
    setup();
    g_cfg.max_field_bytes = 6;
    CHECK(run("{\"k\":\"a\\u00e9\\u00e9\\u00e9\"}", &pl));
    const log_field *f = field(&pl, "k");
    CHECK(f != nullptr);
    if (f) {
        CHECK_MEM(f->val, f->val_len, "a\xC3\xA9...");
    }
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
}

/* The scratch arena is reset on every call, including the ones that decline
 * before looking at the line. The text parsers and the redactor draw on the
 * same arena afterwards and this is the one reset on the emit path, so a
 * stream declined here on every line -- JSON parsing off, or entries over
 * max_line_bytes -- would grow it for the life of the process. */
static void test_declining_still_resets_the_scratch(void)
{
    setup();
    parsed_line pl;
    CHECK(run("{\"msg\":\"hi\"}", &pl));
    size_t base = g_arena.total;
    CHECK(base > 0);

    /* What a later stage leaves behind: a block of its own. */
    CHECK(arena_alloc(&g_arena, 256 * 1024) != nullptr);
    CHECK(g_arena.total > base);
    g_cfg.enabled = false;
    CHECK(!run("{\"msg\":\"hi\"}", &pl));
    CHECK_U64(g_arena.total, base);

    setup();
    CHECK(arena_alloc(&g_arena, 256 * 1024) != nullptr);
    CHECK(g_arena.total > base);
    g_cfg.max_line_bytes = 4;
    CHECK(!run("{\"msg\":\"hi\"}", &pl));
    CHECK_U64(g_arena.total, base);
}

/* The message key has to be a string. A "msg" that is an object is not a
 * message, and the line should keep its original text. */
static void test_wrong_typed_keys(void)
{
    setup();
    parsed_line pl;
    CHECK(run("{\"msg\":{\"a\":1},\"x\":1}", &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "{\"msg\":{\"a\":1},\"x\":1}");
    /* Still consumed, so it does not turn up twice. */
    CHECK(field(&pl, "msg") == nullptr);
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
    /* "msg" is no longer special, so it is now an ordinary field. */
    check_field(&pl, "msg", "decoy");
}

#define FLD(k, v) { (k), sizeof(k) - 1, (v), sizeof(v) - 1 }

static void test_severity_from_fields(void)
{
    log_severity sev;

    /* A level spelled under its own key. */
    log_field level[] = { FLD("user", "bob"), FLD("level", "warn") };
    sev               = LOG_SEV_UNKNOWN;
    CHECK(parse_severity_from_fields(level, 2, &sev));
    CHECK(sev == LOG_SEV_WARN);

    /* The words win over the number, whichever comes first. */
    log_field both[] = { FLD("status", "500"), FLD("severity", "info") };
    CHECK(parse_severity_from_fields(both, 2, &sev));
    CHECK(sev == LOG_SEV_INFO);

    /* The access parsers' map, from a lifted status. */
    log_field s5[] = { FLD("response_code", "503") };
    CHECK(parse_severity_from_fields(s5, 1, &sev) && sev == LOG_SEV_ERROR);
    log_field s4[] = { FLD("status", "404") };
    CHECK(parse_severity_from_fields(s4, 1, &sev) && sev == LOG_SEV_WARN);
    log_field s2[] = { FLD("status", "200") };
    CHECK(parse_severity_from_fields(s2, 1, &sev) && sev == LOG_SEV_INFO);

    /* An unreadable level still leaves the status to speak. ("verbose"
     * would not do here: it is a real spelling, and it would win.) */
    log_field fallback[] = { FLD("level", "chatty"), FLD("response_code", "500") };
    CHECK(parse_severity_from_fields(fallback, 2, &sev) && sev == LOG_SEV_ERROR);

    /* What can never pass as a status: words, durations, gRPC codes,
     * truncated or masked values, and 1xx, which maps to nothing. */
    struct {
        log_field f;
    } no[] = {
        { FLD("status", "OK") },      { FLD("status", "5000") },
        { FLD("status", "0") },       { FLD("status", "50") },
        { FLD("response_code", "[REDACTED]") },
        { FLD("status", "100") },     { FLD("statuses", "500") },
    };
    for (size_t i = 0; i < LA_ARRAY_LEN(no); i++) {
        sev = LOG_SEV_UNKNOWN;
        CHECK(!parse_severity_from_fields(&no[i].f, 1, &sev));
        CHECK(sev == LOG_SEV_UNKNOWN); /* a refusal touches nothing */
    }
}

#undef FLD

void suite_parse(void)
{
    arena_init(&g_arena, 16 * 1024);

    test_run("parse/plain-line", test_plain_line_untouched);
    test_run("parse/severity-from-fields", test_severity_from_fields);
    test_run("parse/not-an-object", test_not_an_object);
    test_run("parse/lifts-core-keys", test_lifts_message_severity_time);
    test_run("parse/key-priority", test_key_priority);
    test_run("parse/numeric-timestamps", test_numeric_timestamps);
    test_run("parse/numeric-timestamp-overflow", test_numeric_timestamp_overflow);
    test_run("parse/severity-spellings", test_severity_spellings);
    test_run("parse/field-lifting", test_field_lifting);
    test_run("parse/lift-nulls", test_lift_nulls);
    test_run("parse/duplicate-keys-lift-once", test_duplicate_keys_lift_once);
    test_run("parse/field-limits", test_field_limits);
    test_run("parse/disabled", test_disabled_and_oversized);
    test_run("parse/declining-resets-the-scratch", test_declining_still_resets_the_scratch);
    test_run("parse/wrong-typed-keys", test_wrong_typed_keys);
    test_run("parse/custom-keys", test_custom_keys);

    arena_free(&g_arena);
    buf_free(&g_rendered);
}
