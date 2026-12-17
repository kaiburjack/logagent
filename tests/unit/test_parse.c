#include <stdio.h>
#include <string.h>

#include "parse.h"
#include "suites.h"
#include "test.h"

static arena             g_arena;
static buf               g_rendered;
static json_parse_config g_cfg;

/* A parse as text: everything a parsed_line says, by content rather than by
 * pointer, so that two parses of one line can be held up against each other
 * after the second has reset the arena the first one's strings were in. */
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

/* Every line is parsed twice: with the lists as they were left, unindexed --
 * the way these tests set them up, so the lists are walked for every key --
 * and indexed, where a key's role comes from the slots. The two must agree to
 * the byte, because the index is a shortcut to what the lists say and never
 * a different answer. The indexed parse is the one handed back. */
/* run()'s descriptions of the two parses, kept between calls and freed with
 * the suite. */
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

/* The member a time was read from is named, as it was written, so that the
 * pipeline can give it back as a field when it does not believe the time;
 * the one that won is named when several were candidates. */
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

    /* Quoted, which is how plenty of libraries write it. The same stamp had
     * three spellings and two answers between them: unquoted here and the
     * same digits in a logfmt value were both read as an epoch, and this one
     * was not read at all. */
    CHECK(run("{\"ts\":\"1755766800\"}", &pl));
    CHECK(pl.has_ts && pl.ts_ns == 1755766800000000000ULL);
    CHECK(run("{\"ts\":\"1755766800123456789\"}", &pl));
    CHECK(pl.has_ts && pl.ts_ns == 1755766800123456789ULL);
    /* And a quoted RFC 3339 stamp still parses as one. */
    CHECK(run("{\"ts\":\"2026-08-21T09:00:00.123456789Z\"}", &pl));
    CHECK(pl.has_ts);
    /* A quoted string that is neither is not a timestamp. */
    CHECK(run("{\"ts\":\"yesterday\"}", &pl));
    CHECK(!pl.has_ts);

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

    for (size_t i = 0; i < _Countof(CASES); i++) {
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

/* Whether the fields hold all of the line: everything lifted as it was, or
 * something left out, cut or set aside. A line whose role members are each
 * the one that took the role, and whose nulls are skipped as nothing, is
 * whole; each way of leaving something out is not. */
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
        { "{\"a\":\"1\",\"b\":\"2\",\"c\":\"3\"}", 2, 0, true },        /* past the cap */
        { "{\"a\":\"1\",\"b\":\"2\",\"msg\":\"m\"}", 2, 0, false },     /* a role at the cap */
        { "{\"a\":\"1\",\"b\":\"2\",\"n\":null}", 2, 0, false },        /* a null at the cap */
        { "{\"k\":\"0123456789abcdef\"}", 0, 8, true },                  /* cut */
        { "{\"k\":{\"deep\":\"0123456789\"}}", 0, 8, true },             /* cut, rendered */
        { "{\"a\":\"1\",\"a\":\"2\"}", 0, 0, true },                     /* a repeat */
        { "{\"\":\"1\"}", 0, 0, true },                                  /* an empty key */
        { "{\"msg\":\"m\",\"message\":\"n\"}", 0, 0, true },             /* a second message */
        { "{\"time\":\"yesterday\",\"a\":\"1\"}", 0, 0, true },          /* a time nothing read */
        { "{\"level\":\"loud\",\"a\":\"1\"}", 0, 0, true },            /* a level nothing read */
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

    /* A key longer than any field may have. */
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
    size_t base = arena_bytes(&g_arena);
    CHECK(base > 0);

    /* What a later stage leaves behind: a block of its own. */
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

/* An indexed configuration reads a line exactly as an unindexed one does:
 * the index is the lists' first letters worked out once instead of for
 * every line, and nothing else. Lines that use every role, none, and keys
 * that share a first letter with a role's without being one; then the lists
 * are changed and indexed again, because an index left over from the lists
 * it was made for would make the new names invisible. */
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
    /* And the custom names were found as roles, not lifted as fields. */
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
    for (size_t i = 0; i < _Countof(no); i++) {
        sev = LOG_SEV_UNKNOWN;
        CHECK(!parse_severity_from_fields(&no[i].f, 1, &sev));
        CHECK(sev == LOG_SEV_UNKNOWN); /* a refusal touches nothing */
    }
}

#undef FLD

#define GOLDEN_0 "M=1 msg=hello ts=- sev=3 fields=[response_code=200;duration=12]"
#define GOLDEN_1 "M=1 msg=n ts=- sev=0 fields=[]"
#define GOLDEN_2 "M=1 msg={\"time\":\"2026-08-21T00:00:00Z\",\"ts\":1700000000,\"@timestamp\":\"bad\"} ts=1787270400000000000 sev=0 fields=[]"
#define GOLDEN_3 "M=1 msg=x ts=1700000000123000000 sev=0 fields=[]"
#define GOLDEN_4 "M=1 msg=x ts=1700000000000000000 sev=0 fields=[]"
#define GOLDEN_5 "M=1 msg={\"lvl\":\"warn\",\"severity\":\"error\",\"level\":30} ts=- sev=3 fields=[]"
#define GOLDEN_6 "M=1 msg={\"a\":{\"b\":[1,2,{\"c\":null}]},\"d\":[true,false],\"e\":{}} ts=- sev=0 fields=[a={\"b\":[1,2,{\"c\":null}]};d=[true,false];e={}]"
#define GOLDEN_7 "M=1 msg={\"k\":\"va\\x5c\"l\\x5c\\x5cue\\x5cn\",\"e\":\"\\x5cu00e9\\x5cud83d\\x5cude00\",\"bad\":\"\\x5cud800x\"} ts=- sev=0 fields=[k=va\"l\\x5cue\\x0a;e=\\xc3\\xa9\\xf0\\x9f\\x98\\x80;bad=\\xef\\xbf\\xbdx]"
#define GOLDEN_8 "M=1 msg={\"dup\":1,\"dup\":2,\"x\":\"y\"} ts=- sev=0 fields=[dup=1;x=y]"
#define GOLDEN_9 "M=1 msg={\"n\":null,\"m\":\"v\",\"t\":true,\"f\":false} ts=- sev=0 fields=[m=v;f=false]"
#define GOLDEN_10 "M=1 msg={\"\":\"empty key\",\"k\":\"\"} ts=- sev=0 fields=[k=]"
#define GOLDEN_11 "M=1 msg={\"num\":-0.5e-3,\"big\":18446744073709551616,\"neg\":-9223372036854775808,\"z\":-0} ts=- sev=0 fields=[num=-0.5e-3;big=18446744073709551616;neg=-9223372036854775808;z=-0]"
#define GOLDEN_12 "M=1 msg={\"msg\":123,\"level\":[\"info\"]} ts=- sev=0 fields=[]"
#define GOLDEN_13 "M=1 msg=zero ts ts=- sev=0 fields=[]"
#define GOLDEN_14 "M=1 msg=trim ts=- sev=3 fields=[]"
#define GOLDEN_15 "M=0 msg=- ts=- sev=0 fields=[]"
#define GOLDEN_16 "M=0 msg=- ts=- sev=0 fields=[]"
#define GOLDEN_17 "M=0 msg=- ts=- sev=0 fields=[]"
#define GOLDEN_18 "M=1 msg= \\x09{\"ws\" : \"leading\" , \"n\" : 1 } ts=- sev=0 fields=[ws=leading;n=1]"
#define GOLDEN_19 "M=1 msg=outer ts=- sev=0 fields=[nested_msg={\"msg\":\"inner\"}]"
#define GOLDEN_20 "M=1 msg=z ts=1787266800500000000 sev=2 fields=[]"
#define GOLDEN_21 "M=1 msg={\"t\":\"2026-08-21T00:00:00Z\",\"timestamp\":\"2026-08-22T00:00:00Z\"} ts=1787356800000000000 sev=0 fields=[]"
#define GOLDEN_22 "M=1 msg={\"ts\":\"not a time\",\"time\":\"2026-08-21T00:00:00Z\",\"ts\":\"2026-08-23T00:00:00Z\"} ts=1787270400000000000 sev=0 fields=[]"
#define GOLDEN_23 "M=0 msg=- ts=- sev=0 fields=[]"
#define GOLDEN_24 "M=1 msg=utf8 \\xe2\\x9c\\x93 \\xc3\\xbc ts=- sev=3 fields=[]"
#define GOLDEN_25 "M=1 msg={\"key with spaces\":\"v\",\"k\\x5cu0000ey\":\"nul\\x5cu0000here\"} ts=- sev=0 fields=[key with spaces=v;k\\x00ey=nul\\x00here]"
#define GOLDEN_26 "M=1 msg=only message ts=- sev=0 fields=[]"
#define GOLDEN_27 "M=1 msg={} ts=- sev=0 fields=[]"
#define GOLDEN_28 "M=1 msg={\"a\":\"\\x5c/slash\\x5cb\\x5cf\\x5cr\\x5ct\",\"u\":\"\\x5cu0041\\x5cu00Ff\"} ts=- sev=0 fields=[a=/slash\\x08\\x0c\\x0d\\x09;u=A\\xc3\\xbf]"
#define GOLDEN_29 "M=1 msg={\"x\":1e400,\"y\":9223372036854775807,\"w\":9223372036854775808} ts=- sev=0 fields=[x=1e400;y=9223372036854775807;w=9223372036854775808]"

/* ---------------------------------------------------------------- golden --
 *
 * Every shape the lift has to get right, rendered to one line each and pinned.
 * The expectations were produced by the tree-walking implementation before
 * the single-pass one replaced it, so this is the differential test between
 * the two: same lines, same bytes out, or the swap is wrong. Bytes outside
 * printable ASCII are spelled \xNN so a NUL or a decoded escape is visible,
 * and the rendering escapes a backslash the same way. */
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

    /* Generated shapes: a value over max_field_bytes, more members than
     * max_fields, and nesting past the ceiling. */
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
    /* Cut to max_field_bytes with the marker inside the limit: 1021 x's and
     * the three dots. */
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

/* An empty candidate matches nothing, and is not read past its end: a key
 * that starts with a decoded NUL matches its first byte. */
static void test_empty_candidate_matches_nothing(void)
{
    static const char *const keys[] = { "", "level" };
    CHECK_U64(parse_key_rank(keys, 2, "\0x", 2), UINT32_MAX);
    CHECK_U64(parse_key_rank(keys, 2, "\0", 1), UINT32_MAX);
    CHECK_U64(parse_key_rank(keys, 2, "level", 5), 1);
}

/* Names whose fingerprints file them in one slot. Three of them are more
 * than a slot holds, and keys in that slot are walked through the lists
 * instead: the answers have to be the lists' either way, which run() holds
 * every parse to. */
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
    g_cfg.severity_keys[1]   = names[2]; /* repeated: its rank is its first place */
    g_cfg.severity_keys[2]   = names[0]; /* and a message name as a severity too */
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
    CHECK(pl.severity == LOG_SEV_ERROR); /* names[2] ranks first */
    check_field(&pl, "other", "1");
    CHECK_U64(pl.field_count, 1);
}

static void test_key_candidates_by_prefix(void)
{
    /* A candidate is matched on its whole length and not a byte more or
     * less, however short: the ranking looks at the first two bytes before
     * comparing, and a one-byte candidate against a one-byte key has only
     * the one to look at. */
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

    /* Keys sharing a candidate's first bytes are fields: "mx" and "mes"
     * beside "message", "messages" past it, "lvl" beside "l". */
    CHECK(run("{\"mx\":\"a\",\"mes\":\"b\",\"messages\":\"c\",\"lvl\":\"d\",\"message\":\"three\"}",
              &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "three");
    CHECK(pl.severity == LOG_SEV_UNKNOWN);
    check_field(&pl, "mx", "a");
    check_field(&pl, "mes", "b");
    check_field(&pl, "messages", "c");
    check_field(&pl, "lvl", "d");
    CHECK_U64(pl.field_count, 4);

    /* Rank, not order: "m" outranks "message" wherever it stands. */
    CHECK(run("{\"message\":\"later\",\"m\":\"first\"}", &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "first");
}

void suite_parse(void)
{
    arena_init(&g_arena, 16 * 1024);

    test_run("parse/plain-line", test_plain_line_untouched);
    test_run("parse/severity-from-fields", test_severity_from_fields);
    test_run("parse/not-an-object", test_not_an_object);
    test_run("parse/lifts-core-keys", test_lifts_message_severity_time);
    test_run("parse/names-the-member-the-time-came-from", test_names_the_member_the_time_came_from);
    test_run("parse/key-priority", test_key_priority);
    test_run("parse/numeric-timestamps", test_numeric_timestamps);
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
    test_run("parse/golden", test_golden);
    test_run("parse/key-candidates-by-prefix", test_key_candidates_by_prefix);
    test_run("parse/empty-candidate-matches-nothing", test_empty_candidate_matches_nothing);
    test_run("parse/role-slots-that-overflow", test_role_slots_that_overflow);

    arena_free(&g_arena);
    buf_free(&g_rendered);
    buf_free(&walked_text);
    buf_free(&indexed_text);
}
