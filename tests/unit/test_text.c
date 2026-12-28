#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "parse.h"
#include "record.h"
#include "suites.h"
#include "test.h"
#include "text.h"

static json_parse_config limits(void)
{
    json_parse_config c;
    parse_config_defaults(&c);
    return c;
}

static const char *field(const parsed_line *pl, const char *key, size_t *len)
{
    size_t klen = strlen(key);
    for (uint32_t i = 0; i < pl->field_count; i++) {
        if (pl->fields[i].key_len == klen && memcmp(pl->fields[i].key, key, klen) == 0) {
            *len = pl->fields[i].val_len;
            return pl->fields[i].val;
        }
    }
    *len = 0;
    return nullptr;
}

static bool field_is(const parsed_line *pl, const char *key, const char *want)
{
    size_t      len;
    const char *v = field(pl, key, &len);
    return v && len == strlen(want) && memcmp(v, want, len) == 0;
}

static arena g_scratch;
static bool  g_scratch_ready;

static arena *scratch_arena(void)
{
    if (!g_scratch_ready) {
        arena_init(&g_scratch, 8192);
        g_scratch_ready = true;
    }
    return &g_scratch;
}

static parsed_line run(text_mode mode, const char *line)
{
    arena *a = scratch_arena();
    arena_reset(a);

    parsed_line       pl  = { 0 };
    json_parse_config cfg = limits();

    pl.msg     = line;
    pl.msg_len = strlen(line);

    text_parse(mode, a, &cfg, line, strlen(line), &pl);
    return pl;
}

static void test_logfmt(void)
{
    parsed_line pl = run(TEXT_LOGFMT,
                         "starting up component=pilot version=1.30.3 msg=\"all good now\"");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "component", "pilot"));
    CHECK(field_is(&pl, "version", "1.30.3"));
    CHECK_MEM(pl.msg, pl.msg_len, "starting up component=pilot version=1.30.3 msg=\"all good now\"");

    pl = run(TEXT_LOGFMT, "component=pilot version=1.30.3 msg=\"all good now\"");
    CHECK(pl.matched && !pl.lift_incomplete);
    CHECK_MEM(pl.msg, pl.msg_len, "all good now");
    size_t len;
    CHECK(field(&pl, "msg", &len) == nullptr);

    pl = run(TEXT_LOGFMT, "just a sentence with no pairs");
    CHECK(!pl.matched);
    CHECK_U64(pl.field_count, 0);
}

static void test_text_outside_the_pairs_stays(void)
{
#define KLOG_HEAD "W0824 10:00:02.123456       1 volume.go:88] "
#define ZEROLOG_HEAD "2026-12-18T14:31:06Z WRN "
    static const struct {
        text_mode   mode;
        const char *head, *text, *msg, *keys[3], *vals[3];
    } cases[] = {
        { TEXT_KLOG, KLOG_HEAD, "\"kube-system/coredns\" not found in cache, retrying in 5s",
          nullptr, { nullptr }, { nullptr } },
        { TEXT_KLOG, KLOG_HEAD, "\"pvc-17\" is still attached to node gke-a-1\r",
          nullptr, { nullptr }, { nullptr } },
        { TEXT_KLOG, KLOG_HEAD, "\"vol-1\" mount failed: exit=32 output: wrong fs type",
          nullptr, { "exit" }, { "32" } },
        { TEXT_KLOG, KLOG_HEAD, "\"\" is not a name", nullptr, { nullptr }, { nullptr } },
        { TEXT_KLOG, KLOG_HEAD, "\"rate\" \xe2\x86\x91 id=4", nullptr, { "id" }, { "4" } },
        { TEXT_KLOG, KLOG_HEAD, "\"updated\" pod=\"a/b\" labels=map[app:web tier:front]",
          nullptr, { "pod", "labels" }, { "a/b", "map[app:web" } },
        { TEXT_KLOG, KLOG_HEAD, "\"mount failed\" pod=\"a/b\" for a reason\n\tat once",
          nullptr, { "pod" }, { "a/b" } },
        { TEXT_KLOG, KLOG_HEAD, "\"vol-1\" mount failed: err=<\n\tpermission denied\n >",
          nullptr, { "err" }, { "permission denied" } },
        { TEXT_KLOG, KLOG_HEAD, "\"msg\"=\"syncing\" \"id\"=\"b-1\" and two more",
          nullptr, { "id" }, { "b-1" } },
        { TEXT_KLOG, KLOG_HEAD, "trust/bundle \"msg\"=\"syncing\" \"id\"={\"name\":\"two words\"}",
          nullptr, { "logger", "id" }, { "trust/bundle", "{\"name\":\"two" } },
        { TEXT_KLOG, KLOG_HEAD, "\"msg\"=\"syncing\" \"bundle", nullptr, { nullptr }, { nullptr } },
        { TEXT_KLOG, KLOG_HEAD, "\"id\"=\"b-1\" size=3", nullptr, { "id", "size" }, { "b-1", "3" } },
        { TEXT_KLOG, KLOG_HEAD, "Skipping \"b-1\" size=3", nullptr, { nullptr }, { nullptr } },
        { TEXT_KLOG, KLOG_HEAD, "\"Error syncing pod\" err=\"boom\" pod=\"a/b\"",
          "Error syncing pod", { "err", "pod" }, { "boom", "a/b" } },
        { TEXT_KLOG, KLOG_HEAD, "\"Error syncing pod\": err=\"boom\", pod=\"a/b\"",
          "Error syncing pod", { "err", "pod" }, { "boom", "a/b" } },
        { TEXT_KLOG, KLOG_HEAD, "\"failed\" err=\"not finished", "failed", { "err" }, { "not finished" } },
        { TEXT_KLOG, KLOG_HEAD, "\"msg\"=\"done\" \"count\"=7 size=3",
          "done", { "count", "size" }, { "7", "3" } },
        { TEXT_LOGFMT, "", "level=warn msg=disk almost full on /dev/sda1", nullptr, { nullptr }, { nullptr } },
        { TEXT_LOGFMT, "", "level=warn msg=\"dial\" err=lookup db.svc: no such host attempt=2",
          nullptr, { "err", "attempt" }, { "lookup", "2" } },
        { TEXT_LOGFMT, "", "level=warn msg=\"copied\" 17 files", nullptr, { nullptr }, { nullptr } },
        { TEXT_LOGFMT, "", "level=warn msg=done \xe2\x9c\x93 id=4", nullptr, { "id" }, { "4" } },
        { TEXT_LOGFMT, "", "level=warn msg=one -.-=two", nullptr, { nullptr }, { nullptr } },
        { TEXT_LOGFMT, "", "level=warn msg=one - id=4", nullptr, { "id" }, { "4" } },
        { TEXT_LOGFMT, "", "level=warn msg=disk almost full\r\n\tat once",
          nullptr, { nullptr }, { nullptr } },
        { TEXT_LOGFMT, "", "level=\"warn\", msg=\"copied\", files=\"17\"",
          "copied", { "files" }, { "17" } },
        { TEXT_LOGFMT, "", "level=warn msg=\"not finished", "not finished", { nullptr }, { nullptr } },
        { TEXT_ZEROLOG, ZEROLOG_HEAD, "failed id=q\tretrying", nullptr, { "id" }, { "q" } },
        { TEXT_ZEROLOG, ZEROLOG_HEAD, "failed id=q\tnext=5s", "failed", { "id", "next" }, { "q", "5s" } },
    };
#undef KLOG_HEAD
#undef ZEROLOG_HEAD
    for (size_t i = 0; i < _Countof(cases); i++) {
        char line[256];
        snprintf(line, sizeof(line), "%s%s", cases[i].head, cases[i].text);
        parsed_line pl = run(cases[i].mode, line);
        CHECK(pl.matched && pl.severity == LOG_SEV_WARN);
        CHECK_MEM(pl.msg, pl.msg_len, cases[i].msg ? cases[i].msg : cases[i].text);
        unsigned want = 0;
        while (want < _Countof(cases[i].keys) && cases[i].keys[want]) {
            if (!field_is(&pl, cases[i].keys[want], cases[i].vals[want]))
                test_failf(__FILE__, __LINE__, "%s: %s is not %s", cases[i].text, cases[i].keys[want],
                           cases[i].vals[want]);
            want++;
        }
        bool klog = cases[i].mode == TEXT_KLOG;
        CHECK(!klog || field_is(&pl, "caller", "volume.go:88"));
        CHECK_U64(pl.field_count, want + klog);
    }
}

static bool holds(const char *s, size_t len, const char *word, size_t word_len)
{
    for (size_t i = 0; i + word_len <= len; i++)
        if (!memcmp(s + i, word, word_len))
            return true;
    return false;
}

static void test_no_word_is_lost(void)
{
    static const struct {
        text_mode   mode;
        const char *head;
    } formats[] = {
        { TEXT_LOGFMT, "" },
        { TEXT_KLOG, "W0824 10:00:02.123456       1 volume.go:88] " },
        { TEXT_ZEROLOG, "2026-12-18T14:31:06Z WRN " },
        { TEXT_GO, "2026/08/22 13:20:12 " },
        { TEXT_ISTIO, "2026-08-25T14:07:21.21Z\twarn\t" },
    };
    static const char *const pieces[] = {
        "w#", "\"w#\"", "\"w# and w#\"", "w#:", "(w#)", "k#=v#", "k#=v#", "k#=\"v# x\"", "k#=\"v#\"w#",
        "\"k#\"=\"v#\"", "\"k#\"=v#", "k#={\"a\":\"v# b\"}", "k#=", "=w#", "-.=w#", "\"w#", ",", "-",
    };
    static const char *const once[] = {
        "level=warn ", "severity=err ", "lvl=w#", "msg=w#", "\"msg\"=\"w#\"", "message=\"w# x\"",
        "log=w#", "time=w#", "timestamp=2026-01-02T03:04:05.#Z", "ts=175576#", "t=175577#",
    };
    static const char *const spaces[] = { " ", " ", " ", "  ", "\t", "" };
    uint32_t random = 7;
    for (unsigned step = 0; step < 40000; step++) {
        char     line[512];
        unsigned first = 7001, next = first, format = step % _Countof(formats), used = 0;
        size_t   n     = (size_t)snprintf(line, sizeof(line), "%s", formats[format].head);
        random         = random * 1664525 + 1013904223;
        for (unsigned i = 0, count = 1 + (random >> 8) % 7; i < count; i++) {
            random            = random * 1664525 + 1013904223;
            unsigned    which = (random >> 8) % (_Countof(pieces) + _Countof(once));
            const char *piece = which < _Countof(pieces) ? pieces[which] : once[which - _Countof(pieces)];
            if (which >= _Countof(pieces) && used >> (which - _Countof(pieces)) & 1)
                continue;
            if (which >= _Countof(pieces))
                used |= 1u << (which - _Countof(pieces));
            for (const char *c = piece; *c; c++)
                n += (size_t)(*c == '#' ? snprintf(line + n, sizeof(line) - n, "%u", next++)
                                        : snprintf(line + n, sizeof(line) - n, "%c", *c));
            n += (size_t)snprintf(line + n, sizeof(line) - n, "%s", spaces[(random >> 20) % _Countof(spaces)]);
        }
        parsed_line pl = run(formats[format].mode, line);
        if (!pl.matched)
            CHECK(pl.msg == line && pl.msg_len == n);
        for (unsigned word = first; word < next; word++) {
            char text[8];
            snprintf(text, sizeof(text), "%u", word);
            bool found = holds(pl.msg, pl.msg_len, text, 4) ||
                         (pl.ts_val && holds(pl.ts_val, pl.ts_val_len, text, 4));
            for (uint32_t i = 0; i < pl.field_count && !found; i++)
                found = holds(pl.fields[i].key, pl.fields[i].key_len, text, 4) ||
                        holds(pl.fields[i].val, pl.fields[i].val_len, text, 4);
            test_checks++;
            if (!found)
                test_failf(__FILE__, __LINE__, "%s: %s is gone, message %.*s", line, text,
                           (int)pl.msg_len, pl.msg);
        }
    }
}

static void test_pairs_without_a_role_stay_fields(void)
{
    static const struct {
        const char  *line, *msg;
        log_severity severity;
        uint64_t     seconds;
        const char  *keys[4], *vals[4];
    } cases[] = {
        { "msg=a message=b", "a", LOG_SEV_UNKNOWN, 0, { "message" }, { "b" } },
        { "message=\"b c\" x=1 msg=a", "a", LOG_SEV_UNKNOWN, 0, { "x", "message" }, { "1", "b c" } },
        { "log=c message=b msg=a", "a", LOG_SEV_UNKNOWN, 0, { "log", "message" }, { "c", "b" } },
        { "msg=a msg=b", "a", LOG_SEV_UNKNOWN, 0, { "msg" }, { "b" } },
        { "severity=warn level=info msg=a", "a", LOG_SEV_INFO, 0, { "severity" }, { "warn" } },
        { "level=info severity=warn msg=a", "a", LOG_SEV_INFO, 0, { "severity" }, { "warn" } },
        { "level=loud severity=warn msg=a", "a", LOG_SEV_WARN, 0, { "level" }, { "loud" } },
        { "lvl=err severity=warn level=info msg=a", "a", LOG_SEV_INFO, 0,
          { "lvl", "severity" }, { "err", "warn" } },
        { "ts=1700000001 time=1700000000 msg=a", "a", LOG_SEV_UNKNOWN, 1700000000,
          { "ts" }, { "1700000001" } },
        { "time=1700000000 ts=1700000001 msg=a", "a", LOG_SEV_UNKNOWN, 1700000000,
          { "ts" }, { "1700000001" } },
        { "time=noon ts=1700000001 msg=a", "a", LOG_SEV_UNKNOWN, 1700000001, { "time" }, { "noon" } },
        { "level=info level=warn msg=a", "a", LOG_SEV_INFO, 0, { "level" }, { "warn" } },
        { "time=1700000000 time=1700000001 msg=a", "a", LOG_SEV_UNKNOWN, 1700000000,
          { "time" }, { "1700000001" } },
        { "message=b ts=1700000001 severity=warn x=1 msg=a level=info time=1700000000", "a", LOG_SEV_INFO,
          1700000000, { "x", "message", "severity", "ts" }, { "1", "b", "warn", "1700000001" } },
        { "severity=warn level=info x=1", nullptr, LOG_SEV_INFO, 0, { "severity", "x" }, { "warn", "1" } },
    };
    for (unsigned indexed = 0; indexed < 2; indexed++)
        for (size_t i = 0; i < _Countof(cases); i++) {
            json_parse_config cfg = limits();
            if (indexed)
                parse_config_index(&cfg);
            const char *line = cases[i].line;
            parsed_line pl   = { 0 };
            CHECK(text_parse(TEXT_LOGFMT, scratch_arena(), &cfg, line, strlen(line), &pl));
            CHECK(!pl.lift_incomplete && pl.severity == cases[i].severity);
            CHECK_MEM(pl.msg, pl.msg_len, cases[i].msg ? cases[i].msg : line);
            CHECK_U64(pl.has_ts ? pl.ts_ns / 1000000000 : 0, cases[i].seconds);
            unsigned want = 0;
            for (; want < _Countof(cases[i].keys) && cases[i].keys[want]; want++)
                if (!field_is(&pl, cases[i].keys[want], cases[i].vals[want]))
                    test_failf(__FILE__, __LINE__, "%s: %s is not %s", line, cases[i].keys[want],
                               cases[i].vals[want]);
            CHECK_U64(pl.field_count, want);
        }

    static const char dotted[] = "log.level=warn level=info x=1 msg=a";
    json_parse_config cfg      = limits();
    cfg.severity_keys[2]       = "log.level";
    parsed_line pl             = { 0 };
    CHECK(text_parse(TEXT_LOGFMT, scratch_arena(), &cfg, dotted, sizeof(dotted) - 1, &pl));
    CHECK(pl.severity == LOG_SEV_INFO && field_is(&pl, "log.level", "warn"));
    CHECK(pl.field_count == 2 && !pl.keys_plain);
}

static void test_logfmt_indexed_fields(void)
{
    static const char LINE[] =
        "tame=slow time=1756000000 level=warn msg=\"GET /ok\" response_code=503 "
        "upstream_host=example:8080";
    // The slot containing time also sees tame.
    CHECK_U64(key_bloom_bit("tame", 4), key_bloom_bit("time", 4));
    json_parse_config cfg = limits();
    parse_config_index(&cfg);
    parsed_line pl = { 0 };
    CHECK(text_parse(TEXT_ISTIO, scratch_arena(), &cfg, LINE, sizeof(LINE) - 1, &pl));
    CHECK(pl.matched && pl.keys_plain && !pl.lift_incomplete);
    CHECK(pl.has_ts && pl.severity == LOG_SEV_WARN);
    CHECK_U64(pl.ts_ns, UINT64_C(1756000000000000000));
    CHECK_MEM(pl.msg, pl.msg_len, "GET /ok");
    CHECK_U64(pl.field_count, 3);
    CHECK(field_is(&pl, "tame", "slow"));
    CHECK(field_is(&pl, "response_code", "503"));
    CHECK(field_is(&pl, "upstream_host", "example:8080"));

    static const char *const MIXED[] = {
        "host=a via.X=b", "host=a a-b=b", "host=a aB=b", "host=a _x=b", "host=a 0x=b",
        "host=a a1234567890123456789012345678901234567890123456789012345678901234=b",
    };
    for (size_t i = 0; i < _Countof(MIXED); i++) {
        pl = run(TEXT_LOGFMT, MIXED[i]);
        CHECK(pl.matched && !pl.keys_plain);
        CHECK_U64(pl.field_count, 2);
    }
}

static void test_other_names_in_logfmt(void)
{
    static const struct {
        const char  *line, *msg;
        log_severity sev;
        uint32_t     fields;
    } rows[] = {
        { "levelname=ERROR name=shop message=down", "down", LOG_SEV_ERROR, 1 },
        { "log.level=warn name=shop message=down", "down", LOG_SEV_WARN, 1 },
        { "Timestamp=2026-12-27T20:00:00Z Level=Warning msg=down", "down", LOG_SEV_WARN, 0 },
        { "Timestamp=2026-12-27T20:00:00Z Level=2 msg=down", "down", LOG_SEV_UNKNOWN, 1 },
        { "Level= msg=down x=1", "down", LOG_SEV_UNKNOWN, 2 },
        { "level=2 Level=Warning msg=down", "down", LOG_SEV_FATAL, 1 },
    };
    json_parse_config cfg = limits();
    for (unsigned indexed = 0; indexed < 2; indexed++) {
        if (indexed)
            parse_config_index(&cfg);
        for (size_t i = 0; i < _Countof(rows); i++) {
            for (unsigned again = 0; again < 4; again++) {
                parsed_line pl = { 0 };
                CHECK(text_parse(TEXT_LOGFMT, scratch_arena(), &cfg, rows[i].line,
                                 strlen(rows[i].line), &pl));
                CHECK_MEM(pl.msg, pl.msg_len, rows[i].msg);
                CHECK_U64(pl.severity, rows[i].sev);
                CHECK_U64(pl.field_count, rows[i].fields);
            }
        }
    }

    static const char *const plain[] = {
        "method=GET remote_addr=10.0.0.7 line=12 location=shop request=1 address=a labels=b",
        "method=GET logger=a length=1 event=b app=c error=d duration=3ms short_message=e",
    };
    for (size_t i = 0; i < _Countof(plain); i++) {
        parsed_line pl = { 0 };
        for (unsigned again = 0; again < 80; again++) {
            pl = (parsed_line){ 0 };
            CHECK(text_parse_logfmt_scan(scratch_arena(), &cfg, plain[i], strlen(plain[i]), &pl,
                                         nullptr));
        }
        CHECK(pl.layout_id != 0);
    }
}

static void test_logfmt_role_collisions(void)
{
    static const char line[] = "response_code=503 user_agent=client request_id=abc "
                               "route_name=default severity=warn t=1756000000 msg=served";
    json_parse_config cfg = limits();
    parse_config_index(&cfg);
    CHECK_U64(key_bloom_bit("response_code", 13), key_bloom_bit("severity", 8));
    CHECK_U64(key_bloom_bit("user_agent", 10), key_bloom_bit("ts", 2));
    CHECK_U64(key_bloom_bit("request_id", 10), key_bloom_bit("log", 3));
    CHECK_U64(key_bloom_bit("route_name", 10), key_bloom_bit("message", 7));
    CHECK_U64(key_bloom_bit("t", 1), key_bloom_bit("msg", 3));

    logfmt_scan scan;
    CHECK(text_scan_logfmt(line, sizeof(line) - 1, &scan));
    for (unsigned i = 0; i < 2; i++) {
        parsed_line pl = { 0 };
        CHECK(text_parse_logfmt_scan(scratch_arena(), &cfg, line, sizeof(line) - 1, &pl,
                                     i ? &scan : nullptr));
        CHECK(pl.has_ts && pl.severity == LOG_SEV_WARN);
        CHECK_MEM(pl.msg, pl.msg_len, "served");
        CHECK_U64(pl.field_count, 4);
        CHECK(field_is(&pl, "response_code", "503"));
        CHECK(field_is(&pl, "user_agent", "client"));
        CHECK(field_is(&pl, "request_id", "abc"));
        CHECK(field_is(&pl, "route_name", "default"));
    }

    // Two entries, then three in the same slot. A configured role with
    // a different length from the first entry must remain reachable.
    for (unsigned i = 0; i < 2; i++) {
        cfg.message_keys[0] = "severity";
        cfg.time_keys[0] = "response_code";
        cfg.severity_key_count = i ? 2 : 1;
        parse_config_index(&cfg);
        parsed_line pl = { 0 };
        CHECK(text_parse_logfmt_scan(scratch_arena(), &cfg, line, sizeof(line) - 1, &pl, &scan));
        CHECK(pl.has_ts && pl.severity == (i ? LOG_SEV_WARN : LOG_SEV_UNKNOWN));
        CHECK_U64(pl.ts_ns, UINT64_C(503000000000));
        if (!i)
            CHECK_MEM(pl.msg, pl.msg_len, "warn");
        CHECK(field_is(&pl, "msg", "served"));
    }
}

static void test_logfmt_probe(void)
{
    parsed_line pl = run(TEXT_ISTIO, "level=warn time=1756000000 path=\"unterminated\\\"");
    CHECK(!pl.matched && !pl.has_ts && pl.field_count == 0 && pl.severity == LOG_SEV_UNKNOWN);
    CHECK(!run(TEXT_ISTIO, "method=GET").matched);
    CHECK(!run(TEXT_ISTIO, "method=GET\tpath=/").matched);
    pl = run(TEXT_ISTIO, "method=GET\tpath=/ response_code=200");
    CHECK(pl.matched && pl.field_count == 3 && field_is(&pl, "path", "/"));
    pl = run(TEXT_ISTIO, "...=x method=POST");
    CHECK(pl.matched && pl.lift_incomplete && pl.field_count == 1);
    CHECK(field_is(&pl, "method", "POST"));

    char line[1024];
    for (int n = 0; n < 20; n++) {
        snprintf(line, sizeof(line), "path=\"/%0*d\\\" x\" id=%0*d response_code=503", n, 9, n, 7);
        pl = run(TEXT_ISTIO, line);
        char want[32];
        snprintf(want, sizeof(want), "/%0*d\" x", n, 9);
        CHECK(pl.matched && field_is(&pl, "path", want));
        CHECK(field_is(&pl, "response_code", "503"));
    }

    // Exceed the probe's storage and the lift limit. Later roles still count.
    size_t off = 0;
    for (unsigned i = 0; i < 65; i++)
        off += (size_t)snprintf(line + off, sizeof(line) - off, "k%u=value ", i);
    str_copy(line + off, sizeof(line) - off, "level=warn msg=done");
    pl = run(TEXT_ISTIO, line);
    CHECK(pl.matched && pl.lift_incomplete && pl.severity == LOG_SEV_WARN);
    CHECK_MEM(pl.msg, pl.msg_len, "done");
}

static void test_logfmt_repeated_key(void)
{
    parsed_line pl = run(TEXT_LOGFMT,
                         "msg=start --source=a keep=x --source=b trip=1 trip=2 trip=3");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "--source", "a"));
    CHECK(field_is(&pl, "trip", "1"));
    CHECK(field_is(&pl, "keep", "x"));

    CHECK_U64(pl.field_count, 3);

    pl = run(TEXT_LOGFMT, "aXc=1 aYc=2 aZc=3");
    CHECK(pl.matched);
    CHECK_U64(pl.field_count, 3);
    CHECK(field_is(&pl, "aXc", "1"));
    CHECK(field_is(&pl, "aYc", "2"));
    CHECK(field_is(&pl, "aZc", "3"));
}

static void test_logfmt_crlf(void)
{
    // The first CR is data. Only the second belongs to the separator.
    static const text_mode modes[] = { TEXT_LOGFMT, TEXT_ISTIO, TEXT_GO };
    for (unsigned i = 0; i < _Countof(modes); i++) {
        parsed_line pl = run(modes[i], "id=7 msg=ok\r\r\n  detail");
        CHECK(pl.matched && pl.lift_incomplete);
        CHECK_MEM(pl.msg, pl.msg_len, "ok\r\r\n  detail");
        pl = run(modes[i], "msg=ok id=7\r\r\n  detail");
        CHECK(pl.matched && field_is(&pl, "id", "7\r"));
        CHECK_MEM(pl.msg, pl.msg_len, "ok\r\n  detail");
        pl = run(modes[i], "a=1 b=2\r\n  detail");
        CHECK(pl.matched && field_is(&pl, "b", "2"));
        CHECK_MEM(pl.msg, pl.msg_len, "a=1 b=2\r\n  detail");
    }

    const char *const logs[] = {
        "method=GET response_code=200 route_name=\"-\"\r",
        "method=GET route_name=\"-\" response_code=200\r",
    };
    for (size_t i = 0; i < _Countof(logs); i++) {
        const char *s   = logs[i];
        size_t      len = strlen(s);
        logfmt_scan scan;
        bool ok = text_logfmt_record(s, len, &scan);
        CHECK(ok);
        if (!ok)
            continue;
        json_parse_config cfg = limits();
        parsed_line       pl  = { 0 };
        CHECK(text_parse_logfmt_scan(scratch_arena(), &cfg, s, len, &pl, &scan));
        CHECK_MEM(pl.msg, pl.msg_len, s);
        CHECK(field_is(&pl, "route_name", "-"));
        CHECK(field_is(&pl, "response_code", "200"));
        pl = (parsed_line){ 0 };
        CHECK(text_parse_logfmt_scan(scratch_arena(), &cfg, s, len, &pl, nullptr));
        CHECK_MEM(pl.msg, pl.msg_len, s);
        CHECK(field_is(&pl, "route_name", "-"));
        CHECK(field_is(&pl, "response_code", "200"));
        pl = run(TEXT_ISTIO, s);
        CHECK(pl.matched && field_is(&pl, "response_code", "200"));
        CHECK_MEM(pl.msg, pl.msg_len, s);
        pl = run(TEXT_LOGFMT, s);
        CHECK(pl.matched && field_is(&pl, "response_code", "200"));
        CHECK_MEM(pl.msg, pl.msg_len, s);
    }
}

static void test_logfmt_record_boundaries(void)
{
    // A standalone record ends a group. An indented or unfinished pair must
    // not split a trace even if the permissive text parser could lift it.
    static const struct {
        const char *line;
        bool        standalone;
    } cases[] = {
        { "_trace=77 path=\"/ready now\"", true },
        { "method=GET  path=  response_code=204  \r", true },
        { "a=\"\" b=\"a=b\"", true },
        { "a=x b=\"two words\"c=z", false },
        { "a=x b=\"two words", false },
        { "a=x b=y trailing", false },
        { "a=x b=y ...=z", false },
        { "a=x\tb=y c=z", false },
        { " a=x b=y", false },
        { "\ta=x b=y", false },
        { "2024-02-29T23:00:00Z INFO a=x b=y", false },
    };
    for (size_t i = 0; i < _Countof(cases); i++) {
        const char *line = cases[i].line;
        logfmt_scan scan;
        CHECK(text_logfmt_record(line, strlen(line), &scan) == cases[i].standalone);
    }
}

static void test_logfmt_malformed_quotes(void)
{
    static const char *const broken[] = {
        "id=1 path=\"/bad",
        "id=1 path=\"/bad\\\"",
        "id=1 path=\"/ok\"status=503",
        "id=1 path=\"\"status=503",
    };
    for (size_t i = 0; i < _Countof(broken); i++) {
        parsed_line pl = run(TEXT_LOGFMT, broken[i]);
        CHECK(pl.matched && pl.lift_incomplete && field_is(&pl, "id", "1"));
        CHECK_MEM(pl.msg, pl.msg_len, broken[i]);
        CHECK(!run(TEXT_ISTIO, broken[i]).matched);
        CHECK(!run(TEXT_GO, broken[i]).matched);
    }
    parsed_line pl = run(TEXT_LOGFMT, "id=1 path=\"/ok\"\tstatus=503");
    CHECK(pl.matched && !pl.lift_incomplete && field_is(&pl, "status", "503"));
}

static void test_logfmt_changing_layouts(void)
{
    static const char *const rows[] = {
        "id=41 path=/svc code=200 user=amy duration=1 host=api",
        "id=42 path=\"/a b\" code=503 user= duration=2 host=",
        "id=43 path=/x code=201 user=joe duration=3 host=\"a\\\"b\"",
        "id=44 path=/x code=200 user=joe duration=3 host=\"a b\" ",
        "id=45 path=/x code=202 user=kim duration=5 port=8080",
        "id=46 path=/x code=203 user=tom duration=4 host=api zone=dev",
        "id=47 path=/y code=204 user=lea duration=6",
        "id=48 path=/x code=205 user=kim duration=8 host=api\r",
        "id=49 path=/x code=206 user=kim duration=9 host=api  ",
        "id=50 path=/x code=207 user=kim duration=9 host=api id=11",
        "id=51 path=/y code=208 user=amy duration=7 host=api",
        "id=52 path=/y code=209 user=amy duration=7 host=api",
    };
    json_parse_config cfg = limits();
    parse_config_index(&cfg);
    for (unsigned i = 0; i < 80; i++) {
        const char *s = rows[i < 20 ? 0 : i % _Countof(rows)];
        size_t len = strlen(s);
        logfmt_scan scan;
        bool ok = text_logfmt_record(s, len, &scan);
        CHECK(ok);
        if (!ok)
            continue;
        parsed_line a = { 0 }, b = { 0 };
        arena *mem = scratch_arena();
        arena_reset(mem);
        CHECK(text_parse_logfmt_scan(mem, &cfg, s, len, &a, &scan));
        CHECK(text_parse_logfmt_scan(mem, &cfg, s, len, &b, nullptr));
        CHECK(a.field_count == b.field_count && a.keys_plain == b.keys_plain &&
              a.lift_incomplete == b.lift_incomplete && a.key_bloom == b.key_bloom);
        for (unsigned j = 0; j < a.field_count && j < b.field_count; j++) {
            const log_field *x = &a.fields[j], *y = &b.fields[j];
            CHECK(x->key == y->key && x->key_len == y->key_len && x->val_len == y->val_len &&
                  !memcmp(x->val, y->val, y->val_len));
        }
    }

    log_field fields[8];
    logfmt_summary info;
    for (unsigned i = 0; i < 24; i++)
        CHECK(text_scan_fields(rows[0], strlen(rows[0]), fields, 8, &info) == 6 && info.plain);
    CHECK(info.unique_bloom && info.longest == 4);
    CHECK(!text_scan_fields(rows[0], strlen(rows[0]), fields, 5, &info));
    CHECK(!text_scan_fields(rows[2], strlen(rows[2]), fields, 8, &info));
    CHECK(text_scan_fields(rows[4], strlen(rows[4]), fields, 8, &info) == 6 && info.plain);
    CHECK_MEM(fields[5].key, fields[5].key_len, "port");
    CHECK_MEM(fields[5].val, fields[5].val_len, "8080");
    const char *tab = "id=1 path=/x code=203 user=tom duration=4 host=api\tzone=dev";
    CHECK(text_scan_fields(tab, strlen(tab), fields, 8, &info) == 6);
    CHECK_MEM(fields[5].val, fields[5].val_len, "api\tzone=dev");
    CHECK(!text_logfmt_record(tab, strlen(tab), &(logfmt_scan){ 0 }));
}

static void test_logfmt_fixed_width_values(void)
{
    static const char original[] = "aa=XYZ bb=\"UVW\" cc= dd=\"\" ee=t ff=ok ";
    char line[sizeof(original)];
    size_t len = sizeof(original) - 1;
    log_field fields[6];
    logfmt_summary info;
    logfmt_scan scan;
    for (unsigned i = 0; i < 32; i++)
        CHECK_U64(text_scan_fields(original, len, fields, 6, &info), 6);
    CHECK(info.unique_bloom && info.longest == 3);

    // Replace one byte in a new buffer without moving any of the keys.
    // The complete map and standalone probe have different tab/escape rules.
    for (unsigned quoted = 0; quoted < 2; quoted++) {
        size_t mid = (size_t)(strchr(original, quoted ? 'V' : 'Y') - original);
        for (unsigned c = 0; c <= 255; c++) {
            memcpy(line, original, sizeof(line));
            line[mid] = (char)c;
            bool map = quoted ? c != '"' && c != '\\' : c != ' ';
            bool probe = quoted ? c != '"' : c != ' ' && c != '\t';
            unsigned n = text_scan_fields(line, len, fields, 6, &info);
            CHECK_U64(n, map ? 6 : 0);
            if (n == 6) {
                CHECK(fields[quoted].val == line + mid - 1 && fields[quoted].val_len == 3);
                CHECK(fields[2].val_len == 0 && fields[3].val_len == 0);
                CHECK_MEM(fields[5].val, fields[5].val_len, "ok");
            }
            bool ok = text_scan_logfmt(line, len, &scan);
            CHECK(ok == probe);
            if (ok) {
                CHECK_U64(scan.count, 6);
                const logfmt_pair *p = &scan.pairs[quoted];
                CHECK(p->val.s == line + mid - 1 && p->val.len == 3);
                CHECK(p->plain && p->esc == (quoted && c == '\\'));
            }
        }
    }

    // Same total width, but the quotes move and two fields trade a byte.
    static const char shifted[] = "aa=\"X\" bb=UVWQ cc=A dd=\"\" ee=t ff=ok ";
    static_assert(sizeof(shifted) == sizeof(original));
    for (unsigned i = 0; i < 160; i++) {
        const char *row = i % 2 ? original : shifted;
        CHECK_U64(text_scan_fields(row, len, fields, 6, &info), 6);
        CHECK_MEM(fields[0].val, fields[0].val_len, i % 2 ? "XYZ" : "X");
        CHECK_MEM(fields[1].val, fields[1].val_len, i % 2 ? "UVW" : "UVWQ");
        CHECK_MEM(fields[2].val, fields[2].val_len, i % 2 ? "" : "A");
        if (info.unique_bloom)
            CHECK_U64(info.longest, i % 2 ? 3 : 4);
    }
}

static void test_logfmt_layout_identity(void)
{
    static const char first[] = "aa=one bb=\"beta\" cc=3 dd=4 ee=5 ff=6";
    static const char other[] = "aa=two bb=\"four\" cc=4 dd=5 ee=6 ff=7\r";
    static const char moved[] = "aa=\"x\" bb=abcdef cc=4 dd=5 ee=6 ff=7";
    static const char renamed[] = "aa=\"x\" bb=abcdef cc=4 dd=5 ee=6 gg=7";
    static_assert(sizeof(first) + 1 == sizeof(other) && sizeof(first) == sizeof(moved) &&
                  sizeof(first) == sizeof(renamed));
    size_t n = sizeof(first) - 1;
    log_field fields[6];
    logfmt_summary info;
    for (unsigned i = 0; i < 160; i++)
        CHECK_U64(text_scan_fields(first, n, fields, 6, &info), 6);
    uint64_t id = info.logfmt_layout_id;
    CHECK(id != 0);
    CHECK_U64(text_scan_fields(other, n, fields, 6, &info), 6);
    CHECK_U64(info.logfmt_layout_id, id);
    CHECK(fields[0].key == other && fields[1].val == other + 11);

    arena *a = scratch_arena();
    arena_reset(a);
    json_parse_config cfg = limits();
    parse_config_index(&cfg);
    parsed_line out;
    parsed_line_reset(&out);
    CHECK(text_parse_logfmt_scan(a, &cfg, other, n, &out, nullptr));
    CHECK_U64(out.layout_id, id);
    CHECK(field_is(&out, "aa", "two") && field_is(&out, "bb", "four"));
    // Stripping CR or clipping values leaves a different representation.
    parsed_line_reset(&out);
    CHECK(text_parse_logfmt_scan(a, &cfg, other, n + 1, &out, nullptr));
    CHECK_MEM(out.msg, out.msg_len, other);
    CHECK_U64(out.layout_id, 0);
    static const char joined[] = "aa=two bb=\"four\" cc=4 dd=5 ee=6 ff=7\n   detail";
    parsed_line_reset(&out);
    CHECK(text_parse(TEXT_ISTIO, a, &cfg, joined, sizeof(joined) - 1, &out));
    CHECK(out.lift_incomplete && out.layout_id == 0);
    CHECK_MEM(out.msg, out.msg_len, joined);
    CHECK(field_is(&out, "ff", "7"));
    cfg.max_field_bytes = 3;
    parsed_line_reset(&out);
    CHECK(text_parse_logfmt_scan(a, &cfg, other, n, &out, nullptr));
    CHECK(out.lift_incomplete && out.layout_id == 0);

    // Both the key set and the quote mask are part of the identity.
    const char *rows[] = { moved, renamed, first };
    for (unsigned j = 0; j < _Countof(rows); j++) {
        CHECK_U64(text_scan_fields(rows[j], n, fields, 6, &info), 6);
        CHECK_U64(info.logfmt_layout_id, 0);
        for (unsigned i = 0; i < 160; i++)
            CHECK_U64(text_scan_fields(rows[j], n, fields, 6, &info), 6);
        CHECK(info.logfmt_layout_id && info.logfmt_layout_id != id);
        CHECK_MEM(fields[1].val, fields[1].val_len, j == 2 ? "beta" : "abcdef");
        CHECK_MEM(fields[5].key, fields[5].key_len, j == 1 ? "gg" : "ff");
        id = info.logfmt_layout_id;
    }
}

static void test_logfmt_verified_scan(void)
{
    static const char line[] = "id=41 path=\"/a b\" status=503 state=warn duration=50 host=api";
    static const char other[] = "msg=hello id=3 path=/test code=202 size=42 port=80";
    logfmt_scan scan, newer;
    for (unsigned i = 0; i < 160; i++)
        CHECK(text_scan_logfmt(line, sizeof(line) - 1, &scan));
    CHECK(scan.layout_id != 0);

    arena *a = scratch_arena();
    json_parse_config cfg = limits();
    parse_config_index(&cfg);
    parsed_line pl = { 0 };
    CHECK(text_parse_logfmt_scan(a, &cfg, line, sizeof(line) - 1, &pl, &scan));
    CHECK_U64(pl.layout_id, scan.layout_id);
    CHECK_U64(pl.field_count, 6);
    CHECK(field_is(&pl, "path", "/a b") && field_is(&pl, "host", "api"));
    CHECK(pl.infer.first == 2 && pl.infer.end == 3);

    // A verified scan does not freeze the field limits or roles.
    json_parse_config limited = cfg;
    limited.max_fields = 2;
    parsed_line_reset(&pl);
    CHECK(text_parse_logfmt_scan(a, &limited, line, sizeof(line) - 1, &pl, &scan));
    CHECK(pl.lift_incomplete && pl.field_count == 2 && !pl.layout_id);
    limited = cfg;
    limited.max_field_bytes = 3;
    parsed_line_reset(&pl);
    CHECK(text_parse_logfmt_scan(a, &limited, line, sizeof(line) - 1, &pl, &scan));
    CHECK(pl.lift_incomplete && !pl.layout_id && field_is(&pl, "path", "..."));
    limited = cfg;
    limited.severity_keys[0] = "state";
    parse_config_index(&limited);
    parsed_line_reset(&pl);
    CHECK(text_parse_logfmt_scan(a, &limited, line, sizeof(line) - 1, &pl, &scan));
    CHECK(pl.severity == LOG_SEV_WARN && pl.field_count == 5 && !pl.layout_id);

    // A previous group may be flushed between the probe and projection.
    for (unsigned i = 0; i < 160; i++)
        CHECK(text_scan_logfmt(other, sizeof(other) - 1, &newer));
    CHECK(newer.layout_id && newer.layout_id != scan.layout_id);
    parsed_line_reset(&pl);
    CHECK(text_parse_logfmt_scan(a, &cfg, other, sizeof(other) - 1, &pl, &newer));
    CHECK_MEM(pl.msg, pl.msg_len, "hello");
    CHECK(pl.field_count == 5 && field_is(&pl, "port", "80") && !pl.layout_id);
    parsed_line_reset(&pl);
    CHECK(text_parse_logfmt_scan(a, &cfg, line, sizeof(line) - 1, &pl, &scan));
    CHECK(pl.field_count == 6 && field_is(&pl, "host", "api") && !pl.layout_id);
}

static void test_logfmt_fixed_width_boundaries(void)
{
    // Allocate exactly the input length, including every possible tail of
    // a vector load and both sides of the maximum remembered line size.
    static const char prefix[] = "a= b= c= d= e= f=";
    size_t head = sizeof(prefix) - 1;
    for (size_t extra = 0; extra <= 64; extra++) {
        size_t len = extra < 32 ? head + extra : 1024 + extra - 48;
        char *line = malloc(len);
        CHECK(line != nullptr);
        if (!line)
            return;
        memcpy(line, prefix, head);
        memset(line + head, 'u', len - head);
        log_field fields[6];
        logfmt_summary info;
        for (unsigned i = 0; i < 32; i++)
            CHECK_U64(text_scan_fields(line, len, fields, 6, &info), 6);
        CHECK(info.unique_bloom && info.longest == len - head);
        CHECK(fields[5].val == line + head && fields[5].val_len == len - head);
        logfmt_scan scan;
        CHECK(text_scan_logfmt(line, len, &scan) && scan.count == 6);
        CHECK(scan.pairs[5].val.s == line + head && scan.pairs[5].val.len == len - head);
        // The last byte can turn into a separator even at an exact block boundary.
        if (len > head) {
            line[len - 1] = ' ';
            CHECK_U64(text_scan_fields(line, len, fields, 6, &info), 6);
            CHECK_U64(fields[5].val_len, len - head - 1);
            CHECK(info.unique_bloom && info.longest == len - head - 1);
        }
        line[head - 1] = '!';
        CHECK(!text_scan_logfmt(line, len, &scan));
        free(line);
    }
}

static void test_logfmt_cached_key_boundaries(void)
{
    // Include '=' in the width. Corrupt each byte of a learned key,
    // including the overlap and final byte of both word comparisons.
    const unsigned widths[] = { 7, 8, 9, 15, 16, 17, 24, 31, 32, 33 };
    for (unsigned w = 0; w < _Countof(widths); w++) {
        unsigned width = widths[w];
        char line[128];
        memset(line, 'z', width - 1);
        static const char REST[] = "=ok b=2 c=3 d=4 e=5 f=6";
        memcpy(line + width - 1, REST, sizeof(REST));
        size_t len = width - 1 + sizeof(REST) - 1;
        log_field fields[6];
        logfmt_summary info;
        for (unsigned i = 0; i < 24; i++)
            CHECK_U64(text_scan_fields(line, len, fields, 6, &info), 6);
        for (unsigned i = 0; i < width; i++) {
            char save = line[i];
            line[i] = '!';
            CHECK_U64(text_scan_fields(line, len, fields, 6, &info), 0);
            line[i] = save;
            CHECK_U64(text_scan_fields(line, len, fields, 6, &info), 6);
        }
    }
}

static void test_logfmt_first_delimiter(void)
{
    // A word subtraction can mark both a delimiter and the following
    // byte. The scanner must stop at the first one in every byte lane.
    for (unsigned n = 0; n < 24; n++) {
        char value[24], line[96];
        memset(value, 'a', n);
        value[n] = '\0';
        snprintf(line, sizeof(line), "a=%s ! b=after c=last", value);
        parsed_line pl = run(TEXT_LOGFMT, line);
        CHECK(field_is(&pl, "a", value) && field_is(&pl, "b", "after"));
        snprintf(line, sizeof(line), "a=\"%s\"# b=after c=last", value);
        pl = run(TEXT_LOGFMT, line);
        CHECK(field_is(&pl, "a", value) && field_is(&pl, "b", "after"));
        snprintf(line, sizeof(line), "a=\"%s\\]tail\" b=after c=last", value);
        pl = run(TEXT_LOGFMT, line);
        char expected[32];
        snprintf(expected, sizeof(expected), "%s\\]tail", value);
        CHECK(field_is(&pl, "a", expected) && field_is(&pl, "b", "after"));
        snprintf(line, sizeof(line), "a=%s\t\bb=after c=last", value);
        pl = run(TEXT_LOGFMT, line);
        CHECK(field_is(&pl, "a", value) && field_is(&pl, "c", "last"));
    }
}

static void test_logfmt_direct_projection(void)
{
    static const char line[] =
        "id=41 path=\"/the path\" code=503 user=warn duration=1756000000 host=api";
    json_parse_config cfg = limits();
    parse_config_index(&cfg);
    arena *a = scratch_arena();
    parsed_line pl;
    for (unsigned i = 0; i < 32; i++) {
        parsed_line_reset(&pl);
        CHECK(text_parse_logfmt_scan(a, &cfg, line, sizeof(line) - 1, &pl, nullptr));
        CHECK_U64(pl.field_count, 6);
        CHECK(pl.keys_plain && !pl.lift_incomplete && field_is(&pl, "path", "/the path"));
    }
    // Reindex the same config object while the names are still cached.
    cfg.message_keys[0] = "path";
    cfg.severity_keys[0] = "user";
    cfg.time_keys[0] = "duration";
    parse_config_index(&cfg);
    for (unsigned i = 0; i < 2; i++) {
        parsed_line_reset(&pl);
        CHECK(i ? text_parse_logfmt_scan(a, &cfg, line, sizeof(line) - 1, &pl, nullptr)
                : text_probe_logfmt_single(a, &cfg, line, sizeof(line) - 1, &pl));
        CHECK_MEM(pl.msg, pl.msg_len, "/the path");
        CHECK(pl.has_ts && pl.severity == LOG_SEV_WARN && pl.field_count == 3);
        CHECK_U64(pl.ts_ns, UINT64_C(1756000000000000000));
    }

    cfg = limits();
    parse_config_index(&cfg);
    for (unsigned i = 0; i < 4; i++) {
        for (unsigned j = 0; j < 24; j++) {
            parsed_line_reset(&pl);
            CHECK(text_probe_logfmt_single(a, &cfg, line, sizeof(line) - 1, &pl));
            CHECK(pl.field_count == 6 && !pl.lift_incomplete);
        }
        json_parse_config limited = cfg;
        if (i == 0)
            limited.max_field_bytes = 5;
        if (i == 1)
            limited.max_fields = 4;
        if (i == 2)
            limited.lift_fields = false;
        const char *row = i == 3 ? "id=8 path=x code=503 user=me duration=1 host=\"a\\\"b\"" : line;
        parsed_line_reset(&pl);
        CHECK(text_parse_logfmt_scan(a, &limited, row, strlen(row), &pl, nullptr));
        CHECK(pl.lift_incomplete == (i < 3));
        CHECK_U64(pl.field_count, i == 1 ? 4 : i == 2 ? 0 : 6);
        if (i == 0)
            CHECK(field_is(&pl, "path", "/t..."));
        if (i == 3)
            CHECK(field_is(&pl, "host", "a\"b"));
    }
    static const char duplicate[] = "id=1 path=x code=503 user=me host=one host=two";
    for (unsigned i = 0; i < 32; i++) {
        parsed_line_reset(&pl);
        CHECK(text_probe_logfmt_single(a, &cfg, duplicate, sizeof(duplicate) - 1, &pl));
        CHECK(pl.field_count == 5 && pl.lift_incomplete && field_is(&pl, "host", "one"));
    }
}

// Compare the indexed projection with the streaming parser, which never
// consults the learned layout. Keep both sets of arena values alive.
static void check_message_projection(json_parse_config *cfg, const char *line)
{
    arena *a = scratch_arena();
    arena_reset(a);
    parsed_line expected = { 0 }, actual = { 0 };
    size_t len = strlen(line);
    cfg->indexed = false;
    CHECK(text_parse(TEXT_LOGFMT, a, cfg, line, len, &expected));
    parse_config_index(cfg);
    CHECK(text_parse_logfmt_scan(a, cfg, line, len, &actual, nullptr));
    CHECK(actual.msg_len == expected.msg_len && !memcmp(actual.msg, expected.msg, actual.msg_len));
    CHECK(actual.has_ts == expected.has_ts && actual.ts_ns == expected.ts_ns &&
          actual.severity == expected.severity && actual.layout == expected.layout);
    CHECK(actual.field_count == expected.field_count && actual.key_bloom == expected.key_bloom &&
          actual.keys_plain == expected.keys_plain && actual.lift_incomplete == expected.lift_incomplete);
    for (unsigned j = 0; j < actual.field_count && j < expected.field_count; j++) {
        const log_field *x = &actual.fields[j], *y = &expected.fields[j];
        CHECK(x->key == y->key && x->key_len == y->key_len && x->val_len == y->val_len &&
              !memcmp(x->val, y->val, x->val_len));
    }
}

static void test_logfmt_fixed_width_message(void)
{
    json_parse_config cfg = limits();
    parse_config_index(&cfg);
    // A cached whole line can be the exact suffix of a new message.
    // Never use those offsets to project a different set of fields.
    static const char line[] = "msg=first b=x c=2 d=3 e=4 f=5";
    logfmt_scan scan;
    for (unsigned i = 0; i < 32; i++)
        CHECK(text_scan_logfmt(line, sizeof(line) - 1, &scan) && scan.count == 6);
    check_message_projection(&cfg, "msg=other msg=first b=x c=2 d=3 e=4 f=5");
    for (unsigned i = 0; i < 32; i++)
        check_message_projection(&cfg, line);
    check_message_projection(&cfg, "msg=\"a longer message\" b=y c=1 d=0 e=7 f=6");
    check_message_projection(&cfg, "msg=first b=x c=2 d=3 e=4 f=5\r");
    check_message_projection(&cfg, "msg=first b= c= d= e= f=");
    check_message_projection(&cfg, "msg=first b= c= d= e= f=1");
    check_message_projection(&cfg, "msg=first b= c= d= e= f=12");
    check_message_projection(&cfg, "msg=first b= c= d= e= f=123");
    check_message_projection(&cfg, "msg=\"a long message with no remaining pairs\" ");
}

static void test_logfmt_leading_message(void)
{
#define TAIL " id=17 path=/x code=200 user=warn duration=1 rc=ok"
    static const char line[] = "msg=\"GET /items now\"" TAIL;
    json_parse_config cfg = limits();
    cfg.max_fields = 6;
    cfg.max_field_bytes = 4;
    parse_config_index(&cfg);
    // Removing the message from the field set must retain rc's Bloom bit.
    CHECK_U64(key_bloom_bit("msg", 3), key_bloom_bit("rc", 2));
    arena *a = scratch_arena();
    for (unsigned i = 0; i < 32; i++) {
        parsed_line pl = { 0 };
        CHECK(text_probe_logfmt_single(a, &cfg, line, sizeof(line) - 1, &pl));
        CHECK_MEM(pl.msg, pl.msg_len, "GET /items now");
        CHECK(pl.layout == RECORD_KEYS_DYNAMIC && pl.field_count == 6 &&
              (pl.key_bloom & key_bloom_bit("rc", 2)) && field_is(&pl, "rc", "ok") &&
              pl.keys_plain && !pl.lift_incomplete);
    }
    check_message_projection(&cfg, "msg=" TAIL "\r");
    check_message_projection(&cfg, "msg=\"\"" TAIL);
    check_message_projection(&cfg, "msg=\"a\\\"b\"" TAIL);
    check_message_projection(&cfg, line);
    cfg.message_keys[0] = "note";
    cfg.max_fields = 7;
    check_message_projection(&cfg, "msg=lost" TAIL);
    cfg.message_keys[0] = "msg";
    check_message_projection(&cfg, line);
    cfg.time_keys[0] = "msg";
    check_message_projection(&cfg, "msg=1756000000" TAIL);
    cfg.time_keys[0] = "time";
    check_message_projection(&cfg, line);
    cfg.severity_keys[0] = "msg";
    check_message_projection(&cfg, "msg=warn" TAIL);
    cfg.severity_keys[0] = "level";
    check_message_projection(&cfg, line);
    cfg.message_keys[0] = "path";
    cfg.message_keys[1] = "msg";
    check_message_projection(&cfg, line);
    cfg.message_keys[0] = "msg";
    cfg.message_key_count = 1;
    check_message_projection(&cfg, line);
    check_message_projection(&cfg, "msg=hello\tid=1 path=/x code=200 user=warn duration=1 rc=ok");
    check_message_projection(&cfg, line);
    check_message_projection(&cfg, "msg=hi id=1 path=/x code=200 user=warn duration=1 id=2");
    check_message_projection(&cfg, line);
    check_message_projection(&cfg, "msg=\"unfinished" TAIL);
#undef TAIL
}

static void test_logfmt_scan_capacity(void)
{
    // The pair causing overflow supplies the message. Falling back to a
    // rescan must preserve the role keys and decode each escape exactly once.
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();
    cfg.max_fields = 2;
    logfmt_scan scan;
    const size_t room = _Countof(scan.pairs);
    for (size_t total = room - 1; total <= room + 1; total++) {
        char line[4 * _Countof(scan.pairs) + 128] = "path=\"/a b\" id=7 ";
        size_t used = strlen(line);
        for (size_t k = 2; k < total - 2; k++) {
            memcpy(line + used, "k=x ", 4);
            used += 4;
        }
        str_copy(line + used, sizeof(line) - used, "level=warn msg=\"retry\\nfailed\"\r");
        size_t n = strlen(line);
        CHECK(text_logfmt_record(line, n, &scan));
        CHECK_U64(scan.count, total > room ? 0 : total);
        for (unsigned cached = 0; cached < 2; cached++) {
            parsed_line pl = { 0 };
            arena_reset(a);
            CHECK(text_parse_logfmt_scan(a, &cfg, line, n, &pl, cached ? &scan : nullptr));
            CHECK(pl.matched && pl.severity == LOG_SEV_WARN && pl.lift_incomplete);
            CHECK_MEM(pl.msg, pl.msg_len, "retry\nfailed");
            CHECK_U64(pl.field_count, 2);
            CHECK(field_is(&pl, "path", "/a b") && field_is(&pl, "id", "7"));
        }
    }
}

static void test_logfmt_a_key_is_a_name(void)
{
    parsed_line pl = run(TEXT_LOGFMT,
                         "    q->bytes -= record_footprint(r); _=y .=x --=z kept=1 -v=2 _a=3");
    CHECK(pl.matched);
    CHECK_U64(pl.field_count, 3);
    CHECK(field_is(&pl, "kept", "1"));
    CHECK(field_is(&pl, "-v", "2"));
    CHECK(field_is(&pl, "_a", "3"));
    size_t len;
    CHECK(field(&pl, "-", &len) == nullptr);
    CHECK(field(&pl, "_", &len) == nullptr);
    CHECK(field(&pl, ".", &len) == nullptr);
    CHECK(field(&pl, "--", &len) == nullptr);

    pl = run(TEXT_LOGFMT, "    q->bytes -= record_footprint(r);");
    CHECK(!pl.matched);
    CHECK_U64(pl.field_count, 0);

    pl = run(TEXT_GO, "2026/08/22 13:20:12 INFO queue deep: n -= 4 ._=1 component=store");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "component", "store"));
    CHECK(field(&pl, "-", &len) == nullptr);
    CHECK(field(&pl, "._", &len) == nullptr);
}

static void test_logfmt_joined_detail(void)
{
    const char *line = "level=error msg=\"failed\" id=abc\n\tpermission denied\n\tlevel=warn";
    parsed_line pl = run(TEXT_LOGFMT, line);
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR && pl.lift_incomplete);
    CHECK_MEM(pl.msg, pl.msg_len, "failed\n\tpermission denied\n\tlevel=warn");
    CHECK(field_is(&pl, "id", "abc"));
    CHECK_U64(pl.field_count, 1);

    pl = run(TEXT_ISTIO, line);
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR && field_is(&pl, "id", "abc"));
    CHECK_MEM(pl.msg, pl.msg_len, "failed\n\tpermission denied\n\tlevel=warn");

    line = "method=GET response_code=503\r\n\ttrace=123";
    pl = run(TEXT_LOGFMT, line);
    CHECK(field_is(&pl, "response_code", "503"));
    CHECK_U64(pl.field_count, 2);
    CHECK_MEM(pl.msg, pl.msg_len, line);
    CHECK(pl.lift_incomplete);

    pl = run(TEXT_LOGFMT, "level=error msg=oops\n\tpermission denied");
    CHECK_MEM(pl.msg, pl.msg_len, "oops\n\tpermission denied");
}

static void test_logfmt_long_key(void)
{
    static const size_t widths[] = { 65, PARSE_MAX_KEY_BYTES, PARSE_MAX_KEY_BYTES + 1 };
    static const text_mode modes[] = { TEXT_ISTIO, TEXT_LOGFMT, TEXT_GO };
    for (size_t i = 0; i < _Countof(widths); i++) {
        char name[PARSE_MAX_KEY_BYTES + 2], line[256];
        memset(name, 'z', widths[i]);
        name[widths[i]] = '\0';
        snprintf(line, sizeof(line), "method=GET path=\"/ok\" %s=q id=3", name);
        logfmt_scan scan;
        CHECK(text_logfmt_record(line, strlen(line), &scan));
        for (size_t j = 0; j < _Countof(modes); j++) {
            parsed_line pl = run(modes[j], line);
            CHECK(pl.matched && field_is(&pl, "path", "/ok") && field_is(&pl, "id", "3"));
            CHECK(field_is(&pl, name, "q"));
            CHECK(pl.lift_incomplete == (widths[i] > PARSE_MAX_KEY_BYTES));
            CHECK_MEM(pl.msg, pl.msg_len, line);
            CHECK_U64(pl.field_count, 4);
        }
        // A named message cannot carry a discarded context field.
        snprintf(line, sizeof(line), "msg=ready id=7 %s=details", name);
        parsed_line pl = run(TEXT_LOGFMT, line);
        CHECK_MEM(pl.msg, pl.msg_len, "ready");
        CHECK(field_is(&pl, name, "details"));
        snprintf(line, sizeof(line), "2026-12-18T14:31:06Z\tinfo\tads\tfailed\t%s=details", name);
        pl = run(TEXT_ISTIO, line);
        CHECK_MEM(pl.msg, pl.msg_len, "failed");
        CHECK(field_is(&pl, name, "details"));
        snprintf(line, sizeof(line), "2026-12-18T14:31:06Z ERR failed %s=details", name);
        pl = run(TEXT_ZEROLOG, line);
        CHECK_MEM(pl.msg, pl.msg_len, "failed");
        CHECK(field_is(&pl, name, "details"));
    }
}

static void test_logfmt_grafana(void)
{
    parsed_line pl =
        run(TEXT_LOGFMT,
            "logger=cleanup t=2026-08-22T13:30:12.077449378Z level=info "
            "msg=\"Completed cleanup jobs\" duration=1.798887ms");
    CHECK(pl.matched);

    CHECK(pl.has_ts);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.msg_len == strlen("Completed cleanup jobs"));
    CHECK(memcmp(pl.msg, "Completed cleanup jobs", pl.msg_len) == 0);

    CHECK(field_is(&pl, "logger", "cleanup"));
    CHECK(field_is(&pl, "duration", "1.798887ms"));

    size_t len;
    CHECK(field(&pl, "t", &len) == nullptr);
    CHECK(field(&pl, "level", &len) == nullptr);
    CHECK(field(&pl, "msg", &len) == nullptr);
}

static void test_istio_operational_line(void)
{
    parsed_line pl = run(TEXT_ISTIO,
                         "2026-08-22T13:10:33.737257Z\terror\tcontrollers\t"
                         "error handling istio-validator-istio-system\tcontroller=validation");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "scope", "controllers"));
    CHECK(field_is(&pl, "controller", "validation"));
    CHECK(strncmp(pl.msg, "error handling", 14) == 0);
}

static void test_istio_decline_leaves_no_trace(void)
{
    parsed_line pl = run(TEXT_ISTIO, "2026-08-22T13:10:33.737257Z\tonly one tab");
    CHECK(!pl.matched);
    CHECK(!pl.has_ts);
}

static void test_istio_message_excludes_trailing_pairs(void)
{
    parsed_line pl = run(TEXT_ISTIO,
                         "2026-08-22T13:20:12.346879Z\tinfo\tads\t"
                         "connected to delta upstream XDS server: istiod.istio-system.svc:15012"
                         "\tid=2");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "scope", "ads"));
    CHECK(field_is(&pl, "id", "2"));

    const char *want = "connected to delta upstream XDS server: istiod.istio-system.svc:15012";
    CHECK(pl.msg_len == strlen(want));
    CHECK(memcmp(pl.msg, want, pl.msg_len) == 0);

    pl = run(TEXT_ISTIO, "2026-08-22T13:20:12.346879Z\tinfo\tcache\tGET /a?b=c took 3ms");
    CHECK(pl.matched);
    CHECK(strncmp(pl.msg, "GET /a?b=c took 3ms", pl.msg_len) == 0);
}

static void test_istio_tag_boundaries(void)
{
    static const char *const text[] = {
        "/foo?a=b", "==", "_=value", "id=7 /foo?a=b", "id=\"bad", "id=\"a\"b=c", "   ",
    };
    for (size_t i = 0; i < _Countof(text); i++) {
        char line[128];
        snprintf(line, sizeof(line), "2026-08-22T13:20:12Z\tinfo\tads\tfailed\t%s", text[i]);
        parsed_line pl = run(TEXT_ISTIO, line);
        CHECK(pl.matched && field_is(&pl, "scope", "ads"));
        CHECK_U64(pl.field_count, 1);
        CHECK_MEM(pl.msg, pl.msg_len, strstr(line, "failed"));
    }

    parsed_line pl = run(TEXT_ISTIO, "2026-08-22T13:20:12Z\tinfo\tads\tfailed\t"
                                     "reason=\"bad \\\"gateway\\\"\" id=7\r\n\tat dial");
    CHECK(pl.matched && field_is(&pl, "scope", "ads"));
    CHECK(field_is(&pl, "reason", "bad \"gateway\"") && field_is(&pl, "id", "7"));
    CHECK_MEM(pl.msg, pl.msg_len, "failed\r\n\tat dial");

    pl = run(TEXT_ISTIO, "2026-08-22T13:20:12Z\tinfo\tads\tfailed\tscope=other id=7");
    CHECK(pl.matched && pl.lift_incomplete && field_is(&pl, "scope", "other"));
    CHECK(field_is(&pl, "id", "7"));
    CHECK_U64(pl.field_count, 2);
    CHECK_MEM(pl.msg, pl.msg_len, "failed");

    // As before, explicit tags take precedence over the implicit scope,
    // both for duplicate names and for the last available field slot.
    static const char limited[] = "2026-08-22T13:20:12Z\tinfo\tads\tfailed\tid=7";
    json_parse_config cfg = limits();
    cfg.max_fields = 1;
    parsed_line_reset(&pl);
    CHECK(text_parse(TEXT_ISTIO, scratch_arena(), &cfg, limited, sizeof(limited) - 1, &pl));
    CHECK(pl.lift_incomplete && pl.field_count == 1 && field_is(&pl, "id", "7"));

    pl = run(TEXT_ISTIO, "2026-08-22T13:20:12Z\tinfo\tno scope\treason=\"bad gateway\"\t");
    CHECK(pl.matched && field_is(&pl, "reason", "bad gateway"));
    CHECK_U64(pl.field_count, 1);
    CHECK_MEM(pl.msg, pl.msg_len, "no scope");

    static const char quoted[] = "2026-08-22T13:20:12Z\tinfo\tads\tfailed\treason=\"bad gateway\"";
    cfg.lift_fields = false;
    parsed_line_reset(&pl);
    CHECK(text_parse(TEXT_ISTIO, scratch_arena(), &cfg, quoted, sizeof(quoted) - 1, &pl));
    CHECK(!pl.field_count && pl.lift_incomplete);
    CHECK_MEM(pl.msg, pl.msg_len, "failed\treason=\"bad gateway\"");

    // Disabling field lifting still excludes ordinary tags from the message.
    parsed_line_reset(&pl);
    CHECK(text_parse(TEXT_ISTIO, scratch_arena(), &cfg, limited, sizeof(limited) - 1, &pl));
    CHECK(!pl.field_count && pl.lift_incomplete);
    CHECK_MEM(pl.msg, pl.msg_len, "failed");
}

static void test_istio_trailing_tab(void)
{
    parsed_line pl = run(TEXT_ISTIO, "2026-08-22T13:20:12.346879Z\tinfo\tconnected to upstream\t");
    CHECK(pl.matched);
    size_t n = 0;
    CHECK(field(&pl, "scope", &n) == nullptr);
    CHECK(pl.msg_len == strlen("connected to upstream"));
    CHECK(memcmp(pl.msg, "connected to upstream", pl.msg_len) == 0);
}

static void test_envoy_needs_a_request_and_a_status(void)
{
    parsed_line pl = run(TEXT_ISTIO, "[2026-08-24T10:00:00Z] Starting server on port 8080");
    CHECK(!pl.matched);
    size_t n = 0;
    CHECK(field(&pl, "response_code", &n) == nullptr);

    pl = run(TEXT_ISTIO, "[2026-08-24T10:00:00.000Z] INFO: worker 3 ready after 12 ms");
    CHECK(!pl.matched);

    pl = run(TEXT_ISTIO,
             "[2026-08-24T10:00:00.000Z] \"- - -\" 0 UF,URX via_upstream - \"-\" 0 0 5 - \"-\" "
             "\"-\" \"-\" \"-\" \"10.0.0.1:443\" outbound|443||svc 10.1.1.1:5000 10.0.0.2:443 "
             "10.0.0.3:50000 - -");
    CHECK(pl.matched);
    CHECK(field(&pl, "method", &n) == nullptr);
    CHECK(field(&pl, "path", &n) == nullptr);
    CHECK(field(&pl, "protocol", &n) == nullptr);
    CHECK(field_is(&pl, "response_code", "0"));
}

static void test_envoy_status_shape(void)
{
    // The existing numeric token contract also accepts wrapped tokens.
    // Only three-digit codes can imply an HTTP severity.
    static const struct {
        const char *token, *value;
        log_severity severity;
    } cases[] = {
        { "0", "0", LOG_SEV_UNKNOWN }, { "000", "000", LOG_SEV_UNKNOWN },
        { "200", "200", LOG_SEV_INFO }, { "503", "503", LOG_SEV_ERROR },
        { "5", "5", LOG_SEV_UNKNOWN }, { "50", "50", LOG_SEV_UNKNOWN },
        { "00", "00", LOG_SEV_UNKNOWN }, { "5000", "5000", LOG_SEV_UNKNOWN },
        { "\"500\"", "500", LOG_SEV_ERROR }, { "[404]", "404", LOG_SEV_WARN },
        { "\"500", nullptr, LOG_SEV_UNKNOWN }, { "2xx", nullptr, LOG_SEV_UNKNOWN },
    };
    for (size_t i = 0; i < _Countof(cases); i++) {
        char line[128];
        snprintf(line, sizeof(line), "[2026-08-24T10:00:00Z] \"GET / HTTP/1.1\" %s", cases[i].token);
        bool ok = cases[i].value != nullptr;
        CHECK(text_envoy_access(line, strlen(line)) == ok);
        parsed_line pl = run(TEXT_ENVOY, line);
        CHECK(pl.matched == ok && pl.has_ts == ok && pl.severity == cases[i].severity);
        if (ok)
            CHECK(field_is(&pl, "response_code", cases[i].value));
        else
            CHECK(!pl.field_count && pl.severity == LOG_SEV_UNKNOWN);
    }
}

static void test_envoy_unfinished_tokens(void)
{
    static const char *const broken[] = {
        "[ERROR\n\ttrace",
        "[2026-08-24T10:00:00Z][19][warning][config failed",
        "[2026-08-24T10:00:00Z][19][warning][config\r\n  detail]",
        "[2026-08-24T10:00:00Z] \"GET / HTTP/1.1 503",
    };
    for (size_t i = 0; i < _Countof(broken); i++) {
        parsed_line pl = run(TEXT_ISTIO, broken[i]);
        CHECK(!pl.matched && !pl.has_ts && !pl.field_count);
        CHECK_MEM(pl.msg, pl.msg_len, broken[i]);
    }
    parsed_line pl = run(TEXT_ENVOY, "[ERROR] \"broken");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK_MEM(pl.msg, pl.msg_len, "\"broken");

    const char *line = "[2026-08-24T10:00:00Z] \"GET / HTTP/1.1\" 200 - 0 61 3 - "
                       "\"-\" \"client \\\"v2\\\"\" \"-\" \"example.org\" \"upstream";
    pl = run(TEXT_ENVOY, line);
    CHECK(pl.matched && pl.lift_incomplete && field_is(&pl, "response_code", "200"));
    CHECK(field_is(&pl, "user_agent", "client \\\"v2\\\"") && field_is(&pl, "authority", "example.org"));
    CHECK(field(&pl, "upstream_host", &(size_t){0}) == nullptr);
    CHECK_MEM(pl.msg, pl.msg_len, line);
}

static void test_access_literal_backslashes(void)
{
    const char *envoy = "[2026-08-24T10:00:00Z] \"GET / HTTP/1.1\" 200 - 0 42 3 - "
                        "\"-\" \"curl\\\" \"RID\" \"abc.org\" \"10.0.0.1:8000\"";
    parsed_line pl = run(TEXT_ENVOY, envoy);
    CHECK(pl.matched && field_is(&pl, "user_agent", "curl\\"));
    CHECK(field_is(&pl, "authority", "abc.org") && field_is(&pl, "upstream_host", "10.0.0.1:8000"));
    CHECK_MEM(pl.msg, pl.msg_len, envoy);

    const char *nginx = "192.0.2.1 - - [21/Dec/2026:03:04:05 +0000] \"GET / HTTP/1.1\" "
                        "200 12 \"https://abc.org/\\\" \"curl\\\"";
    pl = run(TEXT_NGINX, nginx);
    CHECK(pl.matched && field_is(&pl, "referer", "https://abc.org/\\"));
    CHECK(field_is(&pl, "user_agent", "curl\\"));
    CHECK_MEM(pl.msg, pl.msg_len, nginx);

    // Escaped internal quotes followed by a space remain inside the value.
    pl = run(TEXT_ENVOY, "[2026-08-24T10:00:00Z] \"GET / HTTP/1.1\" 200 - 0 42 3 - "
                         "\"-\" \"curl \\\"v2\\\" next\" \"RID\" \"abc.org\" \"10.0.0.1:8000\"");
    CHECK(pl.matched && field_is(&pl, "user_agent", "curl \\\"v2\\\" next"));
    CHECK(field_is(&pl, "authority", "abc.org"));
}

static void test_nginx_status_is_three_digits(void)
{
    parsed_line pl = run(TEXT_NGINX,
                         "127.0.0.1 - - [24/Aug/2026:10:49:01 +0000] \"GET / HTTP/1.1\" 2000 5 "
                         "\"-\" \"Wget\" \"-\"");
    CHECK(!pl.matched);
}

static void test_istio_tabs_inside_the_message(void)
{
    parsed_line pl = run(TEXT_ISTIO,
                         "2026-08-22T13:20:12.346879Z\tinfo\tads\t"
                         "column one\tcolumn two\tcolumn three");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "scope", "ads"));

    const char *want = "column one\tcolumn two\tcolumn three";
    CHECK_U64(pl.msg_len, strlen(want));
    CHECK(pl.msg_len == strlen(want) && memcmp(pl.msg, want, pl.msg_len) == 0);
}

static void test_istio_operational_without_scope(void)
{
    parsed_line pl = run(TEXT_ISTIO, "2026-08-22T13:20:12.346879Z\tinfo\tFLAG: --concurrency=\"0\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.has_ts);
    CHECK(strncmp(pl.msg, "FLAG:", 5) == 0);
}

static void test_istio_joined_detail(void)
{
    parsed_line pl = run(TEXT_ISTIO, "2026-12-18T14:31:06.932783000Z\terror\trequest failed\n"
                                     "java.lang.Exception: test\n\tat Foo.java:5");
    CHECK(pl.matched && pl.has_ts && pl.severity == LOG_SEV_ERROR);
    CHECK_MEM(pl.msg, pl.msg_len, "request failed\njava.lang.Exception: test\n\tat Foo.java:5");
    CHECK_U64(pl.field_count, 0);

    pl = run(TEXT_ISTIO, "2026-12-18T14:31:06.932783000Z\terror\tads\trequest failed\tid=2\r\n"
                         "\tat Foo.java:5\r\n\tid=3");
    CHECK(pl.matched && pl.has_ts && pl.severity == LOG_SEV_ERROR);
    CHECK_MEM(pl.msg, pl.msg_len, "request failed\r\n\tat Foo.java:5\r\n\tid=3");
    CHECK(field_is(&pl, "scope", "ads") && field_is(&pl, "id", "2"));
    CHECK_U64(pl.field_count, 2);

    pl = run(TEXT_ISTIO, "2026-12-18T14:31:06.932783000Z\terror\n\tat Foo.java:5");
    CHECK(!pl.matched);
}

static void test_istio_go_standard_line(void)
{
    parsed_line pl = run(TEXT_ISTIO,
                         "2026/08/22 13:20:12 INFO GOMEMLIMIT is already set, skipping "
                         "package=github.com/KimMachineGun/automemlimit/memlimit "
                         "GOMEMLIMIT=1073741824");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "GOMEMLIMIT", "1073741824"));
}

static bool msg_is(const parsed_line *pl, const char *want)
{
    size_t n = strlen(want);
    return pl->msg_len == n && memcmp(pl->msg, want, n) == 0;
}

static void test_go_and_istio_crlf_headers(void)
{
    const char *line = "2026/12/18 14:31:06 INFO delivering path=/root\r";
    const text_mode modes[] = { TEXT_GO, TEXT_ISTIO };
    for (size_t i = 0; i < _Countof(modes); i++) {
        parsed_line pl = run(modes[i], line);
        CHECK(field_is(&pl, "path", "/root"));
        CHECK_MEM(pl.msg, pl.msg_len, "delivering path=/root\r");
        pl = run(modes[i], "2026/12/18 14:31:06 ERROR\r");
        CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
        pl = run(modes[i], "2026/12/18 14:31:06 INFO delivering path=/root\r\n\tserver.go:27");
        CHECK(field_is(&pl, "path", "/root"));
        CHECK_MEM(pl.msg, pl.msg_len, "delivering path=/root\r\n\tserver.go:27");
    }
    json_parse_config cfg = limits();
    parsed_line pl = { 0 };
    CHECK(text_detect(scratch_arena(), &cfg, line, strlen(line), &pl, TEXT_NONE) == TEXT_GO);
    CHECK(field_is(&pl, "path", "/root"));
    pl = run(TEXT_ISTIO, "2026-12-18T14:31:06Z\tinfo\tads\tconnected\tid=2\r");
    CHECK(field_is(&pl, "id", "2"));
    CHECK_MEM(pl.msg, pl.msg_len, "connected");
    pl = run(TEXT_ISTIO, "2026-12-18T14:31:06Z\tinfo\tads\tconnected\r");
    CHECK_MEM(pl.msg, pl.msg_len, "connected\r");
}

static void test_go_std_console(void)
{
    parsed_line pl = run(TEXT_GO, "2026/08/22 13:20:12 INFO starting server port=8080");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "port", "8080"));
    CHECK(msg_is(&pl, "starting server port=8080"));

    pl = run(TEXT_GO, "2026/08/22 13:20:12.123456 WARN disk nearly full");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(msg_is(&pl, "disk nearly full"));

    pl = run(TEXT_GO, "2026/08/22 13:20:12 starting server on :8080");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_UNKNOWN);
    CHECK(msg_is(&pl, "starting server on :8080"));

    pl = run(TEXT_GO, "2026/08/22 13:20:12 server.go:42: listening");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "caller", "server.go:42"));
    CHECK(msg_is(&pl, "listening"));

    pl = run(TEXT_GO, "2026/08/22 13:20:12 error: connection refused");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(msg_is(&pl, "connection refused"));

    pl = run(TEXT_GO, "2026/08/22 13:20:12 error rate is low");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_UNKNOWN);
    CHECK(msg_is(&pl, "error rate is low"));

    static const char *const counted[] = {
        "2026/08/22 13:20:12 3 workers started", "2026/08/22 13:20:12 0 rows affected",
        "2026/08/22 13:20:12 404 not found",     "2026/08/22 13:20:12 200 GET /healthz 1.2ms",
        "2026/08/22 13:20:12 3: workers started",
    };
    for (size_t k = 0; k < _Countof(counted); k++) {
        pl = run(TEXT_GO, counted[k]);
        CHECK(pl.matched);
        CHECK(pl.severity == LOG_SEV_UNKNOWN);
        CHECK(msg_is(&pl, counted[k] + strlen("2026/08/22 13:20:12 ")));
    }

    pl = run(TEXT_GO, "2024/07/26 20:23:24 INFO    controller/monitor.go:118  restart required");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "caller", "controller/monitor.go:118"));
    CHECK(msg_is(&pl, "restart required"));

    pl = run(TEXT_GO, "2026/08/22 13:20:12 DEBUG+3 cache warm");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_DEBUG);

    pl = run(TEXT_GO, "2026/08/22 13:20:12 INFO http://x.com/a:8080 down");
    CHECK(pl.matched);
    size_t      flen;
    const char *fv = field(&pl, "caller", &flen);
    CHECK(fv == nullptr);
    CHECK(msg_is(&pl, "http://x.com/a:8080 down"));

    pl = run(TEXT_GO, "2026/08/25 14:07:21 INFO GOMEMLIMIT is already set, skipping "
                      "package=github.com/KimMachineGun/automemlimit/memlimit "
                      "GOMEMLIMIT=1073741824");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "GOMEMLIMIT", "1073741824"));

    CHECK(!run(TEXT_GO, "2026/08/22 13:20:12 [error] 44#44: *8 open() failed").matched);
    CHECK(!run(TEXT_GO, "2026/8/22 13:20:12 INFO m").matched);
    CHECK(!run(TEXT_GO, "2026/08/22 13:20 INFO m").matched);
    CHECK(!run(TEXT_GO, "2026/08/22 was warn day").matched);

    pl = run(TEXT_GO, "level=warn msg=\"queue deep\" component=store");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(!run(TEXT_GO, "plain prose with one stray=pair inside").matched);
}

static void test_go_std_joined_detail(void)
{
    parsed_line pl = run(TEXT_GO, "2026/12/18 14:31:06 serving\n\tresponse_code=500 err=EOF");
    CHECK(pl.matched && pl.severity == LOG_SEV_UNKNOWN);
    CHECK_U64(pl.field_count, 0);
    CHECK_MEM(pl.msg, pl.msg_len, "serving\n\tresponse_code=500 err=EOF");

    pl = run(TEXT_ISTIO, "2026/12/18 14:31:06 INFO delivering path=/root\r\n\tserver.go:27");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "path", "/root"));
    CHECK_MEM(pl.msg, pl.msg_len, "delivering path=/root\r\n\tserver.go:27");
}

static void test_go_std_auto_detected(void)
{
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();

    parsed_line pl = { 0 };
    const char *gm = "2026/08/25 14:07:21 INFO GOMEMLIMIT is already set, skipping "
                     "package=github.com/KimMachineGun/automemlimit/memlimit "
                     "GOMEMLIMIT=1073741824";
    CHECK(text_detect(a, &cfg, gm, strlen(gm), &pl, TEXT_NONE) == TEXT_GO);
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    memset(&pl, 0, sizeof(pl));
    const char *ic = "2024/07/26 20:23:24 INFO    controller/monitor.go:118  restart required";
    CHECK(text_detect(a, &cfg, ic, strlen(ic), &pl, TEXT_NONE) == TEXT_GO);
    CHECK(pl.matched && field_is(&pl, "caller", "controller/monitor.go:118"));

    memset(&pl, 0, sizeof(pl));
    const char *ng = "2026/08/24 10:49:01 [error] 44#44: *8 open() \"/x\" failed, "
                     "client: 10.0.0.9, server: localhost";
    CHECK(text_detect(a, &cfg, ng, strlen(ng), &pl, TEXT_NONE) == TEXT_NGINX);
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    memset(&pl, 0, sizeof(pl));
    const char *fl = "2026-08-25T14:07:21.210225Z\tinfo\tFLAG: --concurrency=\"0\"";
    CHECK(text_detect(a, &cfg, fl, strlen(fl), &pl, TEXT_NONE) == TEXT_ISTIO);

    memset(&pl, 0, sizeof(pl));
    const char *hap = "127.0.0.1:33318 [15/Oct/2003:08:31:57.130] px-http px-http/srv1 "
                      "6559/0/7/147/6723 200 243 - - ---- 5/3/3/1/0 0/0 \"HEAD / HTTP/1.0\"";
    CHECK(text_detect(a, &cfg, hap, strlen(hap), &pl, TEXT_NONE) == TEXT_HAPROXY);

    memset(&pl, 0, sizeof(pl));
    const char *sp = "2026-08-24T10:11:33.100Z  WARN 1 --- [main] d.l.Noise : queue deep";
    CHECK(text_detect(a, &cfg, sp, strlen(sp), &pl, TEXT_NONE) == TEXT_SPRING);
}

static void test_every_voice_after_every_other(void)
{
    static const struct {
        const char  *name;
        text_mode    mode;
        const char  *line;
        log_severity sev;
    } V[] = {
        { "spring", TEXT_SPRING,
          "2026-08-24T10:11:33.100Z  WARN 1 --- [main] d.l.Noise : queue deep",
          LOG_SEV_WARN },
        { "klog", TEXT_KLOG,
          "E0203 21:49:52.058394       1 controller.go:157] \"re-queuing item due to error "
          "processing\" err=\"ACME client not initialised\"",
          LOG_SEV_ERROR },
        { "nats", TEXT_NATS, "[7] 2025/02/05 23:24:52.677852 [INF] Starting nats-server",
          LOG_SEV_INFO },
        { "go", TEXT_GO,
          "2026/08/25 14:07:21 INFO GOMEMLIMIT is already set, skipping "
          "package=github.com/KimMachineGun/automemlimit/memlimit GOMEMLIMIT=1073741824",
          LOG_SEV_INFO },
        { "haproxy-diag", TEXT_HAPROXY, "[NOTICE]   (1) : New worker (8) forked",
          LOG_SEV_NOTICE },
        { "haproxy-traffic", TEXT_HAPROXY,
          "127.0.0.1:33318 [15/Oct/2003:08:31:57.130] px-http px-http/srv1 "
          "6559/0/7/147/6723 200 243 - - ---- 5/3/3/1/0 0/0 \"HEAD / HTTP/1.0\"",
          LOG_SEV_INFO },
        { "node", TEXT_NODE, "[20:18:42.698] INFO (1): order accepted", LOG_SEV_INFO },
        { "envoy-access", TEXT_ISTIO,
          "[2026-08-25T13:53:33.644Z] \"GET /boom HTTP/1.1\" 500 - via_upstream - \"-\" 0 5 "
          "30 30 \"-\" \"oha/1.15.0\" \"43250c38-af5d-4f06-937d-cc8a3673b6b3\" "
          "\"logdemo:8080\" \"10.244.0.41:8080\" inbound|8080|| 127.0.0.6:41129 "
          "10.244.0.41:8080 10.244.0.12:34012 - default",
          LOG_SEV_ERROR },
        { "istio-tab", TEXT_ISTIO,
          "2026-08-25T14:07:21.210225Z\tinfo\tFLAG: --concurrency=\"0\"", LOG_SEV_INFO },
        { "nginx-access", TEXT_NGINX,
          "10.0.0.9 - - [24/Aug/2026:10:49:01 +0000] \"GET /b HTTP/1.1\" 404 5 \"-\" \"x\"",
          LOG_SEV_WARN },
        { "nginx-error", TEXT_NGINX,
          "2026/08/24 10:49:01 [error] 44#44: *8 open() \"/x\" failed, client: 10.0.0.9",
          LOG_SEV_ERROR },
        { "redis", TEXT_REDIS, "1:M 06 Jan 2021 02:19:16.201 * Ready to accept connections",
          LOG_SEV_NOTICE },
        { "varnish", TEXT_VARNISH,
          "Debug: Version: varnish-6.0.18 revision 38d88c9ede52a19a2d7bbae3", LOG_SEV_DEBUG },
        { "nextjs", TEXT_NEXTJS, " \xe2\x9a\xa0 metadata.metadataBase is not set",
          LOG_SEV_WARN },
        { "zerolog", TEXT_ZEROLOG, "2024-04-09T06:49:32Z INF Stats collection is enabled.",
          LOG_SEV_INFO },
        { "logfmt", TEXT_LOGFMT,
          "time=\"2025-10-01T11:20:26Z\" level=info msg=\"finished call\" grpc.code=OK",
          LOG_SEV_INFO },
        { "postgres", TEXT_POSTGRES,
          "2026-09-07 11:03:55.845 UTC [81] ERROR:  duplicate key value violates unique "
          "constraint \"users_pkey\"",
          LOG_SEV_ERROR },
        { "pgpool", TEXT_POSTGRES,
          "2026-09-07 11:02:55: pid 174: WARNING:  failed to open status file at: "
          "\"/var/log/pgpool/pgpool_status\"",
          LOG_SEV_WARN },
    };

    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();

    for (size_t b = 0; b < _Countof(V); b++) {
        parsed_line pl = { 0 };
        arena_reset(a);
        text_mode won = text_detect(a, &cfg, V[b].line, strlen(V[b].line), &pl, TEXT_NONE);
        if (won != V[b].mode || !pl.matched || pl.severity != V[b].sev)
            fprintf(stderr, "  baseline %s: mode %d, matched %d, severity %d\n", V[b].name,
                    (int)won, (int)pl.matched, (int)pl.severity);
        CHECK(won == V[b].mode);
        CHECK(pl.matched && pl.severity == V[b].sev);
    }

    for (size_t h = 0; h < _Countof(V); h++) {
        for (size_t b = 0; b < _Countof(V); b++) {
            parsed_line pl = { 0 };
            arena_reset(a);
            text_mode won =
                text_detect(a, &cfg, V[b].line, strlen(V[b].line), &pl, V[h].mode);
            if (won == TEXT_NONE || !pl.matched || pl.severity != V[b].sev)
                fprintf(stderr, "  %s then %s: mode %d, matched %d, severity %d\n",
                        V[h].name, V[b].name, (int)won, (int)pl.matched, (int)pl.severity);
            CHECK(won != TEXT_NONE);
            CHECK(pl.matched);
            CHECK(pl.severity == V[b].sev);
        }
    }

    const char *bare = "   Hello! just some words with no format at all";
    for (size_t h = 0; h < _Countof(V); h++) {
        parsed_line pl = { 0 };
        pl.msg     = bare;
        pl.msg_len = strlen(bare);
        arena_reset(a);
        text_mode won = text_detect(a, &cfg, bare, strlen(bare), &pl, V[h].mode);
        if (won != TEXT_NONE)
            fprintf(stderr, "  %s then prose: claimed as mode %d\n", V[h].name, (int)won);
        CHECK(won == TEXT_NONE);
        CHECK(!pl.matched);
        CHECK(pl.severity == LOG_SEV_UNKNOWN);
        CHECK(pl.msg == bare && pl.msg_len == strlen(bare));
    }

    static const char *const LIKE[] = {
        "warn: disk low",
        "error: the build failed, see above",
        "note: retrying in 5s",
        "TypeError: Cannot read properties of undefined (reading 'name')",
    };
    for (size_t p = 0; p < _Countof(LIKE); p++) {
        const char *line = LIKE[p];
        size_t      n    = strlen(line);
        parsed_line base = { 0 };
        base.msg         = line;
        base.msg_len     = n;
        arena_reset(a);
        text_mode chain = text_detect(a, &cfg, line, n, &base, TEXT_NONE);
        char      want[256];
        snprintf(want, sizeof(want), "%.*s", (int)base.msg_len, base.msg);
        for (size_t h = 0; h < _Countof(V); h++) {
            parsed_line pl = { 0 };
            pl.msg         = line;
            pl.msg_len     = n;
            arena_reset(a);
            text_mode won = text_detect(a, &cfg, line, n, &pl, V[h].mode);
            bool      same = won == chain && pl.matched == base.matched &&
                        pl.severity == base.severity && pl.msg_len == strlen(want) &&
                        memcmp(pl.msg, want, pl.msg_len) == 0;
            if (!same)
                fprintf(stderr,
                        "  %s then \"%s\": mode %d, severity %d; with none: mode %d, severity %d\n",
                        V[h].name, line, (int)won, (int)pl.severity, (int)chain,
                        (int)base.severity);
            CHECK(same);
        }
    }
}

#define ACCESS_500                                                                            \
    "[2026-08-22T13:21:06.564Z] \"GET /boom HTTP/1.1\" 500 - via_upstream - \"-\" 0 5 0 0 "    \
    "\"-\" \"curl/8.14.1\" \"d87d23ea-0647-433c-8ee6-6f5e782b2579\" \"logdemo:8080\" "         \
    "\"10.244.0.26:8080\" inbound|8080|| 127.0.0.6:42005 10.244.0.26:8080 "                    \
    "10.244.0.27:57110 outbound_.8080_._.logdemo.demo.svc.cluster.local default"

#define ACCESS_200                                                                            \
    "[2026-08-22T13:21:06.558Z] \"GET /ok HTTP/1.1\" 200 - via_upstream - \"-\" 0 3 0 0 "      \
    "\"-\" \"curl/8.14.1\" \"323dfad4-789b-450c-b761-fbb708c23c6d\" \"logdemo:8080\" "         \
    "\"10.244.0.26:8080\" inbound|8080|| 127.0.0.6:47353 10.244.0.26:8080 "                    \
    "10.244.0.27:57124 outbound_.8080_._.logdemo.demo.svc.cluster.local default"

static void test_envoy_access_log(void)
{
    parsed_line pl = run(TEXT_ENVOY, ACCESS_500);
    CHECK(pl.matched);
    CHECK(pl.has_ts);
    CHECK(pl.keys_plain);
    for (uint32_t i = 0; i < pl.field_count; i++)
        CHECK(record_name_is_plain(pl.fields[i].key, pl.fields[i].key_len));

    CHECK(field_is(&pl, "method", "GET"));
    CHECK(field_is(&pl, "path", "/boom"));
    CHECK(field_is(&pl, "protocol", "HTTP/1.1"));
    CHECK(field_is(&pl, "response_code", "500"));
    CHECK(field_is(&pl, "response_code_details", "via_upstream"));
    CHECK(field_is(&pl, "bytes_received", "0"));
    CHECK(field_is(&pl, "bytes_sent", "5"));
    CHECK(field_is(&pl, "user_agent", "curl/8.14.1"));
    CHECK(field_is(&pl, "authority", "logdemo:8080"));
    CHECK(field_is(&pl, "upstream_host", "10.244.0.26:8080"));

    size_t len;
    CHECK(field(&pl, "response_flags", &len) == nullptr);
}

static void test_envoy_projection(void)
{
    static const char base[] =
        "[2026-08-22T13:21:06.561Z] \"GET /ok HTTP/1.1\" 200 - via_upstream - \"-\" 0 42 3 - "
        "\"-\" \"agent\" \"-\" \"host\" \"backend\" cluster";
    static const char *const tails[] = {
        "", " - - \"-\" [] [-] \"\"", " extra - -", " - --", " \"value\"", " [extra]", " \"",
    };
    for (size_t i = 0; i < _Countof(tails); i++) {
        char line[256];
        int n = snprintf(line, sizeof(line), "%s%s", base, tails[i]);
        CHECK(n > 0 && (size_t)n < sizeof(line));
        parsed_line pl = run(TEXT_ENVOY, line);
        CHECK(pl.matched && pl.keys_plain && pl.lift_incomplete == (i >= 2));
        CHECK_MEM(pl.msg, pl.msg_len, line);
        CHECK(field_is(&pl, "upstream_cluster", "cluster"));

        // All individual tokens still fit, but the header exceeds the
        // limit and forces per-field checks.
        json_parse_config cfg = limits();
        cfg.max_field_bytes = 32;
        parsed_line slow = { 0 };
        CHECK(text_parse(TEXT_ENVOY, scratch_arena(), &cfg, line, (size_t)n, &slow));
        CHECK(pl.key_bloom == slow.key_bloom && pl.field_count == slow.field_count);
        for (unsigned j = 0; j < slow.field_count && j < pl.field_count; j++) {
            const log_field *x = &pl.fields[j], *y = &slow.fields[j];
            CHECK(x->key == y->key && x->key_len == y->key_len &&
                  x->val == y->val && x->val_len == y->val_len);
        }
    }

    json_parse_config cfg = limits();
    cfg.max_fields = 3;
    parsed_line limited = { 0 };
    CHECK(text_parse(TEXT_ENVOY, scratch_arena(), &cfg, base, sizeof(base) - 1, &limited));
    CHECK(limited.lift_incomplete && limited.field_count == 3);
    CHECK(field_is(&limited, "protocol", "HTTP/1.1"));
}

static void test_envoy_severity_from_status(void)
{
    CHECK(run(TEXT_ENVOY, ACCESS_500).severity == LOG_SEV_ERROR);
    CHECK(run(TEXT_ENVOY, ACCESS_200).severity == LOG_SEV_INFO);

    parsed_line pl = run(TEXT_ENVOY,
                         "[2026-08-22T13:21:06.561Z] \"GET /missing HTTP/1.1\" 404 - "
                         "via_upstream - \"-\" 0 10 0 0 \"-\" \"curl/8.14.1\" \"x\" "
                         "\"logdemo:8080\" \"10.244.0.26:8080\" inbound|8080|| 127.0.0.6:1 "
                         "10.244.0.26:8080 10.244.0.27:2 - default");
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(field_is(&pl, "response_code", "404"));
}

static void test_envoy_crlf_boundaries(void)
{
    static const struct {
        const char *line;
        const char *flags;
    } access[] = {
        { "[2026-12-18T14:31:06Z] \"GET /ok HTTP/1.1\" 200\r", nullptr },
        { "[2026-12-18T14:31:06Z] \"GET /ok HTTP/1.1\" 200 -\r", nullptr },
        { "[2026-12-18T14:31:06Z] \"GET /ok HTTP/1.1\" 200 UF\r", "UF" },
    };
    for (size_t i = 0; i < _Countof(access); i++) {
        const char *line = access[i].line;
        CHECK(text_envoy_access(line, strlen(line)));
        parsed_line pl = run(TEXT_ENVOY, line);
        CHECK(pl.matched && pl.has_ts && pl.severity == LOG_SEV_INFO);
        CHECK_MEM(pl.msg, pl.msg_len, line);
        CHECK(field_is(&pl, "response_code", "200"));
        CHECK(field_is(&pl, "path", "/ok"));
        if (access[i].flags)
            CHECK(field_is(&pl, "response_flags", access[i].flags));
        else
            CHECK(field(&pl, "response_flags", &(size_t){0}) == nullptr);
    }

    // CR is neither a message after a level nor a missing token in an access log.
    static const char *const incomplete[] = {
        "[INFO]\r", "[2026-12-18T14:31:06Z]\r",
        "[2026-12-18T14:31:06Z] \"GET /ok HTTP/1.1\"\r",
        "[2026-12-18T14:31:06Z] \"GET /ok HTTP/1.1\" 200x\r",
    };
    for (size_t i = 0; i < _Countof(incomplete); i++) {
        const char *line = incomplete[i];
        CHECK(!text_envoy_access(line, strlen(line)));
        parsed_line pl = run(TEXT_ISTIO, line);
        CHECK(!pl.matched && !pl.has_ts && pl.field_count == 0);
        CHECK_MEM(pl.msg, pl.msg_len, line);
    }

    // Only the CR next to LF belongs to the line ending. Joining a detail
    // must not turn a malformed status into a valid one.
    const char *extra_cr = "[2026-12-18T14:31:06Z] \"GET /ok HTTP/1.1\" 200\r\r\n  detail";
    CHECK(!text_envoy_access(extra_cr, strcspn(extra_cr, "\n")));
    CHECK(!run(TEXT_ENVOY, extra_cr).matched);
}

static void test_envoy_access_timestamps(void)
{
    static const char *const lines[] = {
        "[2026-12-18T14:31:06Z] \"GET /ok HTTP/1.1\" 200 -",
        "[2026-12-18t14:31:06z] \"GET /ok HTTP/1.1\" 200 -",
        "[2026-12-18 15:31:06+01:00] \"GET /ok HTTP/1.1\" 200 -",
    };
    uint64_t expected = run(TEXT_ENVOY, lines[0]).ts_ns;
    for (size_t i = 0; i < _Countof(lines); i++) {
        const char *line = lines[i];
        parsed_line pl = run(TEXT_ENVOY, line);
        CHECK(pl.matched && pl.has_ts && pl.ts_ns == expected);
        CHECK(field_is(&pl, "response_code", "200"));
        CHECK(text_envoy_access(line, strlen(line)));
    }
    const char *bad = "[2026-12-18x14:31:06Z] \"GET /ok HTTP/1.1\" 200 -";
    CHECK(!text_envoy_access(bad, strlen(bad)));
    CHECK(!run(TEXT_ENVOY, bad).matched);
}

static void test_envoy_own_and_bracket_severity(void)
{
    parsed_line own = run(TEXT_ENVOY,
                          "[2026-08-22T13:20:11.529Z][19][warning][config] gRPC config "
                          "stream to xds-grpc closed: 13,");
    CHECK(own.matched);
    CHECK(own.severity == LOG_SEV_WARN);
    CHECK(own.has_ts);
    CHECK(field_is(&own, "component", "config"));
    CHECK(!field_is(&own, "response_code", "warning"));
    CHECK(own.msg_len == strlen("gRPC config stream to xds-grpc closed: 13,"));
    CHECK(memcmp(own.msg, "gRPC config stream", 18) == 0);

    parsed_line dns =
        run(TEXT_ENVOY, "[INFO] plugin/reload: Running configuration SHA512 = 1b22");
    CHECK(dns.matched);
    CHECK(dns.severity == LOG_SEV_INFO);
    CHECK(dns.field_count == 0);
    CHECK(memcmp(dns.msg, "plugin/reload:", 14) == 0);

    CHECK(!run(TEXT_ENVOY, "[foo] bar baz").matched);

    CHECK(!run(TEXT_ENVOY, "[2026-08-24 12:00:00 +0000] [1] [INFO] Starting gunicorn").matched);
}

static void test_envoy_vanilla_field_order(void)
{
    parsed_line pl = run(TEXT_ENVOY,
                         "[2026-08-24T12:00:00.123Z] \"GET /healthz HTTP/1.1\" 200 - 0 61 3 2 "
                         "\"-\" \"kube-probe/1.29\" \"8b6f4c1d\" \"10.0.0.5:8080\" "
                         "\"10.1.2.3:8080\"");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "bytes_sent", "61"));
    CHECK(field_is(&pl, "duration", "3"));
    CHECK(field_is(&pl, "user_agent", "kube-probe/1.29"));
    CHECK(field_is(&pl, "authority", "10.0.0.5:8080"));
    CHECK(!field_is(&pl, "duration", "kube-probe/1.29"));
    CHECK(pl.lift_incomplete);

    static const char base[] =
        "[2026-08-24T12:00:00.123Z] \"GET /ok HTTP/1.1\" 200 - 0 61 3 - "
        "\"-\" \"curl\" \"-\" \"example.org\" \"upstream\"";
    parsed_line complete = run(TEXT_ENVOY, base);
    CHECK(complete.matched && !complete.lift_incomplete);
    parsed_line extra = run(TEXT_ENVOY,
                            "[2026-08-24T12:00:00.123Z] \"GET /ok HTTP/1.1\" 200 - 0 61 3 - "
                            "\"-\" \"curl\" \"-\" \"example.org\" \"upstream\" extra");
    CHECK(extra.matched && extra.lift_incomplete);
    parsed_line request = run(TEXT_ENVOY, "[2026-08-24T12:00:00.123Z] \"unparsed\" 400");
    CHECK(request.matched && request.lift_incomplete);

    parsed_line ist = run(TEXT_ENVOY, ACCESS_500);
    CHECK(ist.matched);
    CHECK(field_is(&ist, "response_code", "500"));
}

static void test_envoy_joined_detail(void)
{
    const char *line = "[2026-12-18T14:31:06.123Z] \"GET /ok HTTP/1.1\" 200 - 0 61 3 - "
                       "\"-\" \"curl\" \"-\" \"example.org\" \"upstream\"\n    at f (server.js:12:8)";
    parsed_line pl = run(TEXT_ENVOY, line);
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO && pl.lift_incomplete);
    CHECK(field_is(&pl, "bytes_sent", "61") && field_is(&pl, "duration", "3"));
    CHECK(field_is(&pl, "user_agent", "curl") && field_is(&pl, "authority", "example.org"));
    CHECK(field_is(&pl, "upstream_host", "upstream"));
    CHECK(field(&pl, "upstream_cluster", &(size_t){0}) == nullptr);
    CHECK_MEM(pl.msg, pl.msg_len, line);

    line = "[2026-12-18T14:31:06.123Z] \"GET /ok HTTP/1.1\" 503\r\n\tunavailable";
    pl = run(TEXT_ISTIO, line);
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR && pl.lift_incomplete);
    CHECK(field_is(&pl, "response_code", "503"));
    CHECK_MEM(pl.msg, pl.msg_len, line);

    pl = run(TEXT_ENVOY, "[2026-12-18T14:31:06.123Z][19][warning][config] failed\n\ttrace");
    CHECK(field_is(&pl, "component", "config") && pl.severity == LOG_SEV_WARN);
    CHECK_MEM(pl.msg, pl.msg_len, "failed\n\ttrace");

    pl = run(TEXT_ENVOY, "[ERROR]\n\ttrace");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK_MEM(pl.msg, pl.msg_len, "\n\ttrace");

    pl = run(TEXT_ENVOY, "[INFO]\r\n  detail");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK_MEM(pl.msg, pl.msg_len, "\r\n  detail");
    CHECK(!run(TEXT_ENVOY, "[2026-12-18T14:31:06.123Z][][warning][config] empty id").matched);
}

static void test_istio_mode_handles_both(void)
{
    parsed_line access = run(TEXT_ISTIO, ACCESS_500);
    CHECK(access.matched);
    CHECK(field_is(&access, "response_code", "500"));
    CHECK(access.severity == LOG_SEV_ERROR);

    parsed_line own = run(TEXT_ISTIO, "2026-08-22T13:20:12.346879Z\twarn\tads\tsomething odd");
    CHECK(own.matched);
    CHECK(own.severity == LOG_SEV_WARN);
    CHECK(field_is(&own, "scope", "ads"));
}

static void test_rejects_other_shapes(void)
{
    CHECK(!run(TEXT_ENVOY, "not an access log at all").matched);
    CHECK(!run(TEXT_ENVOY, "{\"json\":true}").matched);
    CHECK(!run(TEXT_NONE, ACCESS_500).matched);
    CHECK(!run(TEXT_ISTIO, "").matched);
}

static void test_mode_names(void)
{
    text_mode m;
    CHECK(text_mode_from_name("istio", &m) && m == TEXT_ISTIO);
    CHECK(text_mode_from_name("envoy", &m) && m == TEXT_ENVOY);
    CHECK(text_mode_from_name("logfmt", &m) && m == TEXT_LOGFMT);
    CHECK(text_mode_from_name("none", &m) && m == TEXT_NONE);
    CHECK(!text_mode_from_name("Istio", &m));
    CHECK(!text_mode_from_name("grok", &m));
}

static void test_long_field_is_cut_on_a_boundary(void)
{
    arena a;
    arena_init(&a, 8192);

    json_parse_config cfg = limits();
    cfg.max_field_bytes   = 10;

    static const char LINE[] = "msg=hi detail=€€€€€€";

    parsed_line pl = { 0 };
    pl.msg         = LINE;
    pl.msg_len     = sizeof(LINE) - 1;
    CHECK(text_parse(TEXT_LOGFMT, &a, &cfg, LINE, sizeof(LINE) - 1, &pl));

    size_t      len = 0;
    const char *v   = field(&pl, "detail", &len);
    CHECK(v != nullptr);
    if (v) {
        CHECK_U64(len, 6 + CUT_MARKER_LEN);
        CHECK(len <= cfg.max_field_bytes);
        CHECK(len > CUT_MARKER_LEN);
        CHECK(memcmp(v + len - CUT_MARKER_LEN, CUT_MARKER, CUT_MARKER_LEN) == 0);
        CHECK_U64((len - CUT_MARKER_LEN) % 3, 0);
    }

    parsed_line pl2 = { 0 };
    static const char SHORT[] = "msg=hi detail=ok";
    pl2.msg     = SHORT;
    pl2.msg_len = sizeof(SHORT) - 1;
    CHECK(text_parse(TEXT_LOGFMT, &a, &cfg, SHORT, sizeof(SHORT) - 1, &pl2));
    CHECK(field_is(&pl2, "detail", "ok"));

    arena_free(&a);
}

static void test_logfmt_names_the_pair_the_time_came_from(void)
{
    arena a;
    arena_init(&a, 8192);
    json_parse_config cfg = limits();

    static const char LINE[] = "t=3 msg=hi";
    parsed_line       pl     = { 0 };
    CHECK(text_parse(TEXT_LOGFMT, &a, &cfg, LINE, sizeof(LINE) - 1, &pl));
    CHECK(pl.has_ts);
    CHECK(pl.ts_key != nullptr && pl.ts_val != nullptr);
    if (pl.ts_key && pl.ts_val) {
        CHECK_MEM(pl.ts_key, pl.ts_key_len, "t");
        CHECK_MEM(pl.ts_val, pl.ts_val_len, "3");
    }
    arena_free(&a);
}

static void test_logfmt_says_when_the_fields_are_not_the_whole_line(void)
{
    static const struct {
        const char *line;
        uint32_t    max_fields;
        size_t      max_field_bytes;
        bool        incomplete;
    } t[] = {
        { "msg=hi a=1 b=2", 0, 0, false },
        { " \thost=api\t attempt=\"three times\"  ", 0, 0, false },
        { "connection refused host=api attempt=3", 0, 0, true },
        { "host=api connection refused attempt=3", 0, 0, true },
        { "host=api attempt=3 connection refused", 0, 0, true },
        { "msg=hi a=1 b=2 c=3", 2, 0, true },
        { "msg=hi a=0123456789abcdef", 0, 8, true },
        { "msg=hi a=1 a=2", 0, 0, true },
        { "message=first msg=second a=1", 0, 0, false },
        { "ts=2026-08-21T09:00:00Z time=2026-08-21T10:00:00Z a=1", 0, 0, false },
        { "severity=warn level=info a=1", 0, 0, false },
        { "message=first a=1 b=2 msg=second", 2, 0, true },
        { "message=0123456789abcdef msg=second", 0, 8, true },
    };
    for (size_t i = 0; i < _Countof(t); i++) {
        arena a;
        arena_init(&a, 8192);
        json_parse_config cfg = limits();
        if (t[i].max_fields)
            cfg.max_fields = t[i].max_fields;
        if (t[i].max_field_bytes)
            cfg.max_field_bytes = t[i].max_field_bytes;
        parsed_line pl = { 0 };
        CHECK(text_parse(TEXT_LOGFMT, &a, &cfg, t[i].line, strlen(t[i].line), &pl));
        if (pl.lift_incomplete != t[i].incomplete)
            test_failf(__FILE__, __LINE__, "%s: incomplete %d, want %d", t[i].line,
                       pl.lift_incomplete, t[i].incomplete);
        arena_free(&a);
    }
}

static void test_spring_default_layout(void)
{
    parsed_line pl =
        run(TEXT_SPRING,
            "2026-08-24T09:55:33.242Z  INFO 1 --- [logdemo] [      log-noise] "
            "dev.logagent.logdemo.LogNoise            : order 8411 accepted for customer "
            "cust-4");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "pid", "1"));
    CHECK(field_is(&pl, "application", "logdemo"));
    CHECK(field_is(&pl, "thread", "log-noise"));
    CHECK(field_is(&pl, "logger", "dev.logagent.logdemo.LogNoise"));
    CHECK(pl.msg_len == strlen("order 8411 accepted for customer cust-4"));
    CHECK(memcmp(pl.msg, "order 8411 accepted for customer cust-4", pl.msg_len) == 0);
}

static void test_spring_delimiters(void)
{
    parsed_line one = run(TEXT_SPRING, "2026-08-24T10:11:33Z  INFO 9 --- [t] a.B : ok");
    CHECK(one.matched && field_is(&one, "pid", "9"));
    parsed_line padded = run(TEXT_SPRING, "2026-08-24T10:11:33Z  INFO 9   --- [t] a.B : ok");
    CHECK(padded.matched && field_is(&padded, "pid", "9"));
    CHECK(!run(TEXT_SPRING, "2026-08-24T10:11:33Z  INFO a --- [t] a.B : bad").matched);
    CHECK(!run(TEXT_SPRING, "2026-08-24T10:11:33Z  INFO 9 --").matched);
    const char *prefix = "2026-08-24T10:11:33Z  INFO 17 --- ";
    char name[98], line[384];
    for (size_t n = 1; n < sizeof(name); n++) {
        memset(name, 'x', n);
        name[n] = '\0';
        snprintf(line, sizeof(line), "%s[%s] [%s] %s  : next ] item", prefix, name, name, name);
        parsed_line pl = run(TEXT_SPRING, line);
        CHECK(pl.matched && field_is(&pl, "application", name));
        CHECK(field_is(&pl, "thread", name));
        CHECK(field_is(&pl, "logger", name));
        CHECK_MEM(pl.msg, pl.msg_len, "next ] item");
        snprintf(line, sizeof(line), "%s[%s", prefix, name);
        CHECK(!run(TEXT_SPRING, line).matched);
        snprintf(line, sizeof(line), "%s[main] %s", prefix, name);
        CHECK(!run(TEXT_SPRING, line).matched);
    }
}

static void test_spring_changing_headers(void)
{
    static const char FIRST[] =
        "2026-08-24T10:11:33Z  INFO 17 --- [ svc ] [main] "
        "dev.example.RequestHandler              : one";
    static const char NEXT[] =
        "2026-08-24T10:11:34Z ERROR 17 --- [ svc ] [  worker-8 ] "
        "dev.example.RequestHandler              :two";
    for (unsigned i = 0; i < 32; i++)
        CHECK(run(TEXT_SPRING, FIRST).matched);
    parsed_line pl = run(TEXT_SPRING, NEXT);
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR && pl.field_count == 4);
    CHECK(field_is(&pl, "pid", "17"));
    CHECK(field_is(&pl, "application", "svc"));
    CHECK(field_is(&pl, "thread", "worker-8"));
    CHECK(field_is(&pl, "logger", "dev.example.RequestHandler"));
    CHECK_MEM(pl.msg, pl.msg_len, "two");
    CHECK(pl.fields[0].val == strstr(NEXT, "17"));
    CHECK(pl.fields[1].val == strstr(NEXT, "svc"));
    CHECK(pl.fields[3].val == strstr(NEXT, "dev."));

    json_parse_config cfg = limits();
    const char *colon = strrchr(NEXT, ':');
    for (size_t n = 0; n <= (size_t)(colon - NEXT); n++) {
        parsed_line_reset(&pl);
        CHECK(!text_parse(TEXT_SPRING, scratch_arena(), &cfg, NEXT, n, &pl));
        CHECK(!pl.matched && !pl.field_count && !pl.has_ts);
    }

    char changed[sizeof(NEXT)];
    memcpy(changed, NEXT, sizeof(changed));
    *strstr(changed, "worker") = '\n';
    CHECK(!run(TEXT_SPRING, changed).matched);
    memcpy(changed, NEXT, sizeof(changed));
    *strstr(changed, "Handler") = ' ';
    CHECK(!run(TEXT_SPRING, changed).matched);

    pl = run(TEXT_SPRING, "2026-08-24T10:11:35Z  WARN 17 --- [ svc ] "
                          "dev.example.RequestHandler              : ");
    CHECK(pl.matched && pl.field_count == 3 && !pl.msg_len);
    CHECK(field_is(&pl, "thread", "svc"));
    pl = run(TEXT_SPRING, "2026-08-24T10:11:36Z  INFO 71 --- [ job ] [] "
                          "dev.example.AnotherHandler              :  ok");
    CHECK(pl.matched && field_is(&pl, "pid", "71"));
    CHECK(field_is(&pl, "application", "job"));
    CHECK(field_is(&pl, "thread", ""));
    CHECK(field_is(&pl, "logger", "dev.example.AnotherHandler"));
    CHECK_MEM(pl.msg, pl.msg_len, " ok");
}

static void test_spring_levels(void)
{
    static const struct {
        const char *level;
        log_severity severity;
    } cases[] = {
        { " INFO ", LOG_SEV_INFO }, { " WARN ", LOG_SEV_WARN }, { "ERROR ", LOG_SEV_ERROR },
        { "INFO ", LOG_SEV_INFO }, { "   ERROR   ", LOG_SEV_ERROR },
        { "DEBUG ", LOG_SEV_DEBUG }, { "TRACE ", LOG_SEV_TRACE }, { "WARNING ", LOG_SEV_WARN }
    };
    const char *prefix = "2026-08-24T10:11:33.957+01:00 ";
    char line[128];
    for (unsigned i = 0; i < _Countof(cases); i++) {
        snprintf(line, sizeof(line), "%s%s17 --- [main] a.B : test", prefix, cases[i].level);
        parsed_line pl = run(TEXT_SPRING, line);
        CHECK(pl.matched && pl.severity == cases[i].severity && pl.has_ts);
        CHECK(field_is(&pl, "pid", "17"));
        CHECK_MEM(pl.msg, pl.msg_len, "test");
        for (size_t n = 0; n <= strlen(cases[i].level); n++) {
            snprintf(line, sizeof(line), "%s%.*s", prefix, (int)n, cases[i].level);
            CHECK(!run(TEXT_SPRING, line).matched);
        }
    }
    CHECK(!run(TEXT_SPRING, "2026-08-24T10:11:33Z  INFOX 1 --- [main] a.B : bad").matched);
    CHECK(!run(TEXT_SPRING, "2026-08-24T10:11:33Z  Warn 1 --- [main] a.B : bad").matched);
}

static void test_spring_repeated_timestamp(void)
{
    const char *line = "2026-08-24T10:11:33.957+01:00  INFO 1 --- [app] [thread] dev.Log : one";
    parsed_line first = run(TEXT_SPRING, line);
    CHECK(first.matched && first.has_ts);
    CHECK(first.layout == RECORD_KEYS_SPRING);
    parsed_line next = run(TEXT_SPRING,
                           "2026-08-24T10:11:33.957+01:00 ERROR 2 --- [main] other.Log : two");
    CHECK(next.matched && next.has_ts && next.severity == LOG_SEV_ERROR);
    CHECK_U64(next.ts_ns, first.ts_ns);
    CHECK_U64(next.field_count, 3);
    CHECK(next.layout == RECORD_KEYS_DYNAMIC);
    CHECK(field_is(&next, "logger", "other.Log"));
    CHECK(!run(TEXT_SPRING, "2026-08-24T10:11:33.957+01:00").matched);
    CHECK(!run(TEXT_SPRING,
               "2026-08-24T10:11:33.957+01:00x INFO 1 --- [main] dev.Log : bad").matched);
    next = run(TEXT_SPRING, "2026-08-24T10:11:33.958+01:00  INFO 1 --- [main] dev.Log : three");
    CHECK_U64(next.ts_ns, first.ts_ns + 1000000);
    next = run(TEXT_SPRING, "2026-08-24T10:11:33.957+02:00  INFO 1 --- [main] dev.Log : four");
    CHECK_U64(next.ts_ns + UINT64_C(3600000000000), first.ts_ns);
    next = run(TEXT_SPRING, "2026-08-24 10:11:33.957  INFO 1 --- [main] dev.Log : five");
    CHECK(next.matched && !next.has_ts);

    json_parse_config cfg = limits();
    cfg.max_fields = 2;
    parsed_line limited = { 0 };
    CHECK(text_parse(TEXT_SPRING, scratch_arena(), &cfg, line, strlen(line), &limited));
    CHECK(limited.lift_incomplete && limited.field_count == 2);
    CHECK(limited.layout == RECORD_KEYS_DYNAMIC);
    CHECK(field_is(&limited, "pid", "1"));
    CHECK(field_is(&limited, "application", "app"));
    cfg.max_fields = 4;
    cfg.max_field_bytes = 5;
    parsed_line_reset(&limited);
    CHECK(text_parse(TEXT_SPRING, scratch_arena(), &cfg, line, strlen(line), &limited));
    CHECK(limited.lift_incomplete && limited.field_count == 4);
    CHECK(field_is(&limited, "thread", "th..."));
    CHECK(field_is(&limited, "logger", "de..."));
}

static void test_literal_names_are_plain(void)
{
    parsed_line pl =
        run(TEXT_SPRING,
            "2026-08-24T09:55:33.242Z  INFO 1 --- [logdemo] [      log-noise] "
            "dev.logagent.logdemo.LogNoise            : order 8411 accepted");
    CHECK(pl.matched);
    CHECK_U64(pl.field_count, 4);
    CHECK(pl.keys_plain);

    pl = run(TEXT_LOGFMT, "starting up component=pilot version=1.30.3");
    CHECK(pl.matched);
    CHECK(pl.field_count > 0);
    CHECK(pl.keys_plain);

    static const struct {
        text_mode   mode;
        const char *line;
    } LINES[] = {
        { TEXT_SPRING, "2026-08-24T09:55:33.242Z  WARN 7 --- [main] c.e.App : started" },
        { TEXT_NGINX, "10.244.3.9 - - [28/Nov/2026:17:48:02 +0000] \"GET /a?b=2 HTTP/1.1\" "
                      "200 512 \"-\" \"oha/1.4.6\"" },
        { TEXT_KLOG, "I0203 21:49:52.049002       1 util.go:96] \"owning resource not found\" "
                     "logger=\"cert-manager.controller\" resource_name=\"tls-1\"" },
        { TEXT_LOGFMT, "level=info ts=2026-08-23T10:00:00Z caller=flush.go:224 msg=done" },
    };
    unsigned all_plain = 0;
    for (size_t l = 0; l < _Countof(LINES); l++) {
        pl = run(LINES[l].mode, LINES[l].line);
        CHECK(pl.matched);
        if (pl.field_count == 0 || !pl.keys_plain)
            continue;
        all_plain++;
        for (uint32_t i = 0; i < pl.field_count; i++)
            CHECK(record_name_is_plain(pl.fields[i].key, pl.fields[i].key_len));
    }
    CHECK(all_plain >= 2);
}

static void test_spring_single_bracket(void)
{
    parsed_line pl =
        run(TEXT_SPRING, "2026-08-24T09:55:33.242Z ERROR 7 --- [nio-8080-exec-1] "
                         "c.e.demo.Handler : boom");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "thread", "nio-8080-exec-1"));
    CHECK(field_is(&pl, "logger", "c.e.demo.Handler"));
    size_t len;
    CHECK(field(&pl, "application", &len) == nullptr);
    CHECK(pl.msg_len == 4 && memcmp(pl.msg, "boom", 4) == 0);
}

static void test_spring_joined_trace(void)
{
    parsed_line pl =
        run(TEXT_SPRING, "2026-08-24T09:55:33.242Z ERROR 1 --- [logdemo] [exec-2] "
                         "d.l.Handler : boom\njava.lang.RuntimeException: no\n"
                         "\tat d.l.Handler.go(Handler.java:12)");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(memcmp(pl.msg, "boom\njava.lang.RuntimeException", 31) == 0);
}

static void test_spring_boot2_layout(void)
{
    parsed_line pl =
        run(TEXT_SPRING,
            "2026-08-24 10:11:33.918  INFO 1 --- [      log-noise] "
            "dev.logagent.springnoise.LogNoise        : order 1 accepted for customer cust-1");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "thread", "log-noise"));
    CHECK(field_is(&pl, "logger", "dev.logagent.springnoise.LogNoise"));
    CHECK(pl.msg_len == strlen("order 1 accepted for customer cust-1"));
}

static void test_spring_boot35_layout(void)
{
    parsed_line pl =
        run(TEXT_SPRING,
            "2026-08-24T10:11:33.957Z  INFO 1 --- [springnoise] [      log-noise] "
            "dev.logagent.springnoise.LogNoise        : order 1 accepted for customer cust-1");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "application", "springnoise"));
    CHECK(field_is(&pl, "thread", "log-noise"));
}

static void test_spring_rejects_other_shapes(void)
{
    CHECK(!run(TEXT_SPRING, "  .   ____          _            __ _ _").matched);
    CHECK(!run(TEXT_SPRING, "plain words, no timestamp").matched);
    CHECK(!run(TEXT_SPRING, "2026-08-24T09:55:33.242Z  INFO 1 -- missing the dashes").matched);
    CHECK(!run(TEXT_SPRING, "2026-08-24T09:55:33.242Z  NOISE 1 --- [t] l : not a severity")
               .matched);

    static const char *const broken[] = {
        "INFO1 --- [main] a.B : bad",
        "INFO 1--- [main] a.B : bad",
        "INFO 1 --- [app] [thread : bad",
        "INFO 1 --- [app\n  detail] [thread] a.B : bad",
        "INFO 1 --- [app] [thread\r\n  detail] a.B : bad",
        "INFO 1 --- [main] a.B\n  : bad",
    };
    for (size_t i = 0; i < _Countof(broken); i++) {
        char line[128];
        snprintf(line, sizeof(line), "2026-08-24T10:11:33Z  %s", broken[i]);
        parsed_line pl = run(TEXT_SPRING, line);
        CHECK(!pl.matched && !pl.has_ts && !pl.field_count && pl.severity == LOG_SEV_UNKNOWN);
        CHECK_MEM(pl.msg, pl.msg_len, line);
    }
}

static void test_auto_detection_probe(void)
{
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();

    parsed_line pl  = { 0 };
    const char *spr = "2026-08-24T10:11:33.957Z  INFO 1 --- [springnoise] [      log-noise] "
                      "d.l.LogNoise : order 1 accepted";
    CHECK(text_detect(a, &cfg, spr, strlen(spr), &pl, TEXT_NONE) == TEXT_SPRING);
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    memset(&pl, 0, sizeof(pl));
    const char *lf = "level=warn msg=\"queue deep\" queue=ingest depth=90210";
    CHECK(text_detect(a, &cfg, lf, strlen(lf), &pl, TEXT_NONE) == TEXT_LOGFMT);
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);

    memset(&pl, 0, sizeof(pl));
    const char *prose = "cache ratio hit=miss imbalance detected during warmup";
    CHECK(text_detect(a, &cfg, prose, strlen(prose), &pl, TEXT_NONE) == TEXT_NONE);
    CHECK(!pl.matched);

    memset(&pl, 0, sizeof(pl));
    const char *banner = "  .   ____          _            __ _ _";
    CHECK(text_detect(a, &cfg, banner, strlen(banner), &pl, TEXT_NONE) == TEXT_NONE);

    char line[257];
    memset(line, 'a', sizeof(line));
    for (size_t n = 15; n <= sizeof(line); n++) {
        memset(&pl, 0, sizeof(pl));
        CHECK(text_detect(a, &cfg, line, n, &pl, TEXT_NONE) == TEXT_NONE);
        CHECK(!pl.matched);
        // Move the only punctuation through every alignment in the last block.
        if (n <= 48) {
            memcpy(line + n - 6, "Error:", 6);
            CHECK(text_detect(a, &cfg, line, n, &pl, TEXT_NONE) == TEXT_NEXTJS);
            CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
            memset(line + n - 6, 'a', 6);
        }
    }

    memset(&pl, 0, sizeof(pl));
    const char *morgan = "GET /status 200 12 ms - 42";
    CHECK(text_detect(a, &cfg, morgan, strlen(morgan), &pl, TEXT_NONE) == TEXT_NODE);
}

static void test_nginx_access_log(void)
{
    parsed_line pl =
        run(TEXT_NGINX,
            "127.0.0.1 - - [24/Aug/2026:10:49:01 +0000] \"GET / HTTP/1.1\" 200 896 \"-\" "
            "\"Wget\" \"-\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "remote_addr", "127.0.0.1"));
    CHECK(field_is(&pl, "method", "GET"));
    CHECK(field_is(&pl, "path", "/"));
    CHECK(field_is(&pl, "protocol", "HTTP/1.1"));
    CHECK(field_is(&pl, "response_code", "200"));
    CHECK(field_is(&pl, "bytes", "896"));
    CHECK(field_is(&pl, "user_agent", "Wget"));

    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [24/Aug/2026:10:49:01 +0000] \"GET /missing-3 HTTP/1.1\" 404 153 "
             "\"-\" \"Wget\" \"-\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(field_is(&pl, "response_code", "404"));
    CHECK(field_is(&pl, "path", "/missing-3"));

    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [99/Aug/2026:99:99:99 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" "
             "\"-\" \"-\"");
    CHECK(!pl.matched);
    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [24/Aug/9999:10:49:01 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" "
             "\"-\" \"-\"");
    CHECK(!pl.matched);

    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [31/Feb/2026:00:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" "
             "\"-\" \"-\"");
    CHECK(!pl.matched);
    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [30/Feb/2024:00:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" "
             "\"-\" \"-\"");
    CHECK(!pl.matched);
    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [29/Feb/2024:00:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" "
             "\"-\" \"-\"");
    CHECK(pl.matched);
    CHECK(pl.has_ts);

    parsed_line leap = run(TEXT_NGINX,
                           "127.0.0.1 - - [31/Dec/2016:23:59:60 +0000] \"GET / HTTP/1.1\" 200 1 "
                           "\"-\" \"-\" \"-\"");
    parsed_line just = run(TEXT_NGINX,
                           "127.0.0.1 - - [31/Dec/2016:23:59:59 +0000] \"GET / HTTP/1.1\" 200 1 "
                           "\"-\" \"-\" \"-\"");
    CHECK(leap.matched && just.matched);
    CHECK_U64(leap.ts_ns, just.ts_ns);

    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [24/Aug/2026:10:49:01 +0000 junk] \"GET / HTTP/1.1\" 200 1 \"-\" "
             "\"-\" \"-\"");
    CHECK(!pl.matched);
}

static void test_nginx_byte_counts(void)
{
    static const char *const invalid[] = { "--", "-1", "1-", "12-3", "12ms", "+12", "12.5" };
    for (size_t i = 0; i < _Countof(invalid); i++) {
        char line[160];
        snprintf(line, sizeof(line),
                 "192.0.2.1 - - [21/Dec/2026:03:04:05 +0000] \"GET / HTTP/1.1\" 200 %s \"-\"",
                 invalid[i]);
        CHECK(!text_nginx_access(line, strlen(line)));
        parsed_line pl = run(TEXT_NGINX, line);
        CHECK(!pl.matched && !pl.has_ts && !pl.field_count && pl.severity == LOG_SEV_UNKNOWN);
        CHECK_MEM(pl.msg, pl.msg_len, line);
    }
    const char *dash = "192.0.2.1 - - [21/Dec/2026:03:04:05 +0000] \"GET / HTTP/1.1\" "
                       "200 - \"-\" \"curl\"";
    CHECK(text_nginx_access(dash, strlen(dash)));
    parsed_line pl = run(TEXT_NGINX, dash);
    CHECK(pl.matched && !pl.lift_incomplete && field_is(&pl, "user_agent", "curl"));
    CHECK(field(&pl, "bytes", &(size_t){0}) == nullptr);
}

static void test_nginx_unparsed_tail(void)
{
    static const struct {
        const char *tail;
        bool incomplete;
    } cases[] = {
        { "", false },
        { "\r", false },
        { " \"-\" \"curl\"", false },
        { " \"-\" \"curl\" \"203.0.113.8\"", true },
        { " upstream=cache", true },
        { " \"incomplete", true },
        { " \"-\" \"incomplete", true },
        { " \"-\" \"curl\"extra", true },
        { " \"-\" \"curl\"\r\n  at handler", true },
        { " \"-\" \"curl\" 6 \"api\" \"http://upstream 1ms", true },
    };
    for (size_t i = 0; i < _Countof(cases); i++) {
        char line[192];
        snprintf(line, sizeof(line),
                 "192.0.2.1 - - [21/Dec/2026:03:04:05 +0000] \"GET / HTTP/1.1\" 200 12%s",
                 cases[i].tail);
        parsed_line pl = run(TEXT_NGINX, line);
        CHECK(pl.matched && pl.lift_incomplete == cases[i].incomplete);
        CHECK(field_is(&pl, "bytes", "12"));
        CHECK(field(&pl, "router", &(size_t){0}) == nullptr);
        CHECK_MEM(pl.msg, pl.msg_len, line);
    }
    parsed_line pl = run(TEXT_NGINX, "192.0.2.1 - - [21/Dec/2026:03:04:05 +0000] \"bad\" 400 0");
    CHECK(pl.matched && pl.lift_incomplete && field_is(&pl, "response_code", "400"));

    const char *escaped = "192.0.2.1 - - [21/Dec/2026:03:04:05 +0000] \"GET /a\\\"b HTTP/1.1\" "
                          "200 12 \"-\" \"curl \\\"v2\\\"\" 6 \"api\" \"http://upstream\" 1ms";
    CHECK(text_nginx_access(escaped, strlen(escaped)));
    pl = run(TEXT_NGINX, escaped);
    CHECK(pl.matched && !pl.lift_incomplete);
    CHECK(field_is(&pl, "path", "/a\\\"b") && field_is(&pl, "user_agent", "curl \\\"v2\\\""));
    CHECK(field_is(&pl, "router", "api") && field_is(&pl, "service_url", "http://upstream"));
    CHECK(field_is(&pl, "duration_ms", "1"));
    CHECK_MEM(pl.msg, pl.msg_len, escaped);
}

static void test_nginx_offset_boundaries(void)
{
    // The probe used for joining and the parser must agree across the UTC day
    // boundary, including the earliest instant our nanosecond clock can hold.
    static const struct {
        const char *local;
        const char *utc;
    } cases[] = {
        { "01/Mar/2024:04:45:00 +0545", "2024-02-29T23:00:00Z" },
        { "29/Feb/2024:19:30:00 -0330", "2024-02-29T23:00:00Z" },
        { "31/Dec/1969:19:00:00 -0500", "1970-01-01T00:00:00Z" },
        { "01/Jan/1970:01:00:00 +0100", "1970-01-01T00:00:00Z" },
        { "01/Jan/1970:00:59:59 +0100", nullptr },
        { "29/Feb/2023:19:30:00 -0330", nullptr },
        { "01/Mar/2024:04:45:00 +0560", nullptr },
        { "01/Mar/2024:04:45:00 -2400", nullptr },
        { "01/Mar/2024:04:45:00  0100", nullptr },
    };
    for (size_t i = 0; i < _Countof(cases); i++) {
        char line[160];
        snprintf(line, sizeof(line),
                 "2001:db8::1 - jane [%s] \"HEAD /ready?full=1 HTTP/2\" 304 -\r", cases[i].local);
        bool valid = cases[i].utc != nullptr;
        CHECK(text_nginx_access(line, strlen(line)) == valid);
        parsed_line pl = run(TEXT_NGINX, line);
        CHECK(pl.matched == valid && pl.has_ts == valid);
        CHECK_MEM(pl.msg, pl.msg_len, line);
        if (!valid) {
            CHECK(pl.field_count == 0 && pl.severity == LOG_SEV_UNKNOWN);
            continue;
        }
        uint64_t expected = 0;
        CHECK(rfc3339_parse(cases[i].utc, strlen(cases[i].utc), &expected));
        CHECK_U64(pl.ts_ns, expected);
        CHECK(pl.severity == LOG_SEV_INFO);
        CHECK(field_is(&pl, "remote_addr", "2001:db8::1"));
        CHECK(field_is(&pl, "user", "jane"));
        CHECK(field_is(&pl, "path", "/ready?full=1"));
        CHECK(field(&pl, "bytes", &(size_t){0}) == nullptr);
    }
}

static void test_logfmt_keys_rank_like_json(void)
{
    parsed_line pl = run(TEXT_LOGFMT,
                         "timestamp=2020-01-01T00:00:00Z time=2026-08-21T00:00:00Z msg=hi");
    CHECK(pl.matched);
    CHECK(pl.has_ts);
    uint64_t chosen = pl.ts_ns;
    pl = run(TEXT_LOGFMT, "time=2026-08-21T00:00:00Z timestamp=2020-01-01T00:00:00Z msg=hi");
    CHECK(pl.matched && pl.has_ts);
    CHECK_U64(pl.ts_ns, chosen);
    pl = run(TEXT_LOGFMT, "time=2026-08-21T00:00:00Z msg=hi");
    CHECK(pl.matched && pl.has_ts);
    CHECK_U64(pl.ts_ns, chosen);

    pl = run(TEXT_LOGFMT, "message=second msg=first level=info");
    CHECK(pl.matched);
    CHECK(pl.msg_len == 5 && memcmp(pl.msg, "first", 5) == 0);

    pl = run(TEXT_LOGFMT, "time=1970-01-01T00:00:00Z msg=hi");
    CHECK(pl.matched);
    CHECK(!pl.has_ts);

    pl = run(TEXT_LOGFMT, "time=1756000000 msg=hi");
    CHECK(pl.matched);
    CHECK(pl.has_ts);
    CHECK_U64(pl.ts_ns, 1756000000ull * 1000000000ull);
}

static void test_nginx_error_log(void)
{
    parsed_line pl =
        run(TEXT_NGINX,
            "2026/08/24 10:49:01 [error] 44#44: *8 open() \"/usr/share/nginx/html/missing-3\" "
            "failed (2: No such file or directory), client: 127.0.0.1, server: localhost, "
            "request: \"GET /missing-3 HTTP/1.1\", host: \"127.0.0.1\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "client", "127.0.0.1"));
    CHECK(field_is(&pl, "server", "localhost"));
    CHECK(field_is(&pl, "request", "GET /missing-3 HTTP/1.1"));
    CHECK(field_is(&pl, "host", "127.0.0.1"));
    CHECK(pl.msg_len > 2 && memcmp(pl.msg, "*8", 2) == 0);

    size_t flen;
    pl = run(TEXT_NGINX,
             "2026/08/24 10:00:00 [error] 29#29: *1 open() \"/usr/share/nginx/html/x, client: "
             "6.6.6.6, y\" failed (2: No such file or directory), client: 10.244.0.1, server: "
             "localhost, request: \"GET /x,%20client:%206.6.6.6,%20y HTTP/1.1\", host: "
             "\"localhost\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field(&pl, "client", &flen) == nullptr);
    CHECK(field(&pl, "server", &flen) == nullptr);

    pl = run(TEXT_NGINX,
             "2026/08/24 10:00:00 [error] 29#29: *1 open() \"/usr/share/nginx/html/x\" failed "
             "(2: No such file or directory), client: 10.244.0.1, server: localhost, request: "
             "\"GET /x HTTP/1.1\", host: \"localhost\", referrer: \"a\", upstream: "
             "\"http://10.0.0.1/\"");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "client", "10.244.0.1"));
    CHECK(field_is(&pl, "referrer", "a"));
    CHECK(field(&pl, "upstream", &flen) == nullptr);

    pl = run(TEXT_NGINX, "2026/08/24 10:00:00 [warn] 1#1: no upstream, server: x");
    CHECK(pl.matched);
    CHECK(field(&pl, "server", &flen) == nullptr);

    pl = run(TEXT_NGINX, "2026/08/24 10:48:57 [notice] 1#1: nginx/1.29.1");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_NOTICE);

    CHECK(!run(TEXT_NGINX,
               "/docker-entrypoint.sh: Configuration complete; ready for start up").matched);
}

static void test_nginx_error_joined_detail(void)
{
    parsed_line pl = run(TEXT_NGINX,
                         "2026/12/18 14:31:06 [warn] 1#1: lookup failed\n\tmore, client: other");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);
    CHECK_U64(pl.field_count, 0);
    CHECK_MEM(pl.msg, pl.msg_len, "lookup failed\n\tmore, client: other");

    pl = run(TEXT_NGINX, "2026/12/18 14:31:06 [error] 1#1: failed, client: 10.0.0.1\r\n"
                         "\ttrace, client: other");
    CHECK(field_is(&pl, "client", "10.0.0.1"));
    CHECK_MEM(pl.msg, pl.msg_len, "failed, client: 10.0.0.1\r\n\ttrace, client: other");
}

static void test_nginx_error_context(void)
{
#define NGX_ERR "2026/12/18 14:31:06 [error] 1#1: failed, client: 10.0.0.1"
    parsed_line pl = run(TEXT_NGINX, NGX_ERR "\r");
    CHECK(field_is(&pl, "client", "10.0.0.1"));
    CHECK_MEM(pl.msg, pl.msg_len, "failed, client: 10.0.0.1\r");

    pl = run(TEXT_NGINX, NGX_ERR ", server: example.org\r");
    CHECK(field_is(&pl, "server", "example.org"));

    pl = run(TEXT_NGINX, NGX_ERR ", request: \"GET /a\\\"b HTTP/1.1\", host: \"example.org\"\r");
    CHECK(field_is(&pl, "request", "GET /a\\\"b HTTP/1.1"));
    CHECK(field_is(&pl, "host", "example.org"));

    // Error context contains raw bytes. A trailing backslash belongs to
    // the value even when another quoted field follows it.
    pl = run(TEXT_NGINX, NGX_ERR ", request: \"GET /path\\\", host: \"demo\", "
                         "referrer: \"https://demo/foo\\\"\r");
    CHECK(field_is(&pl, "request", "GET /path\\"));
    CHECK(field_is(&pl, "host", "demo"));
    CHECK(field_is(&pl, "referrer", "https://demo/foo\\"));
    CHECK(!pl.lift_incomplete);

    pl = run(TEXT_NGINX, NGX_ERR ", request: \"GET /a\"b HTTP/1.1\", "
                         "upstream: \"http://api/a\"b\", host: \"example.org\"");
    CHECK(field_is(&pl, "request", "GET /a\"b HTTP/1.1"));
    CHECK(field_is(&pl, "upstream", "http://api/a\"b"));
    CHECK(field_is(&pl, "host", "example.org"));

    pl = run(TEXT_NGINX, NGX_ERR ", request: \"GET /a\"unfinished");
    CHECK(pl.matched && pl.lift_incomplete && field_is(&pl, "client", "10.0.0.1"));
    CHECK(field(&pl, "request", &(size_t){0}) == nullptr);
    CHECK_MEM(pl.msg, pl.msg_len, "failed, client: 10.0.0.1, request: \"GET /a\"unfinished");

    // A continuation cannot close a truncated field from the header.
    pl = run(TEXT_NGINX, NGX_ERR ", request: \"GET /a\r\n\tmore\"");
    CHECK(pl.matched && field_is(&pl, "client", "10.0.0.1"));
    CHECK(field(&pl, "request", &(size_t){0}) == nullptr);
    CHECK_MEM(pl.msg, pl.msg_len, "failed, client: 10.0.0.1, request: \"GET /a\r\n\tmore\"");
#undef NGX_ERR
}

static void test_nginx_auto_detected(void)
{
    arena *a = scratch_arena();
    json_parse_config cfg = limits();
    parsed_line       pl  = { 0 };

    const char *acc = "127.0.0.1 - - [24/Aug/2026:10:49:01 +0000] \"GET / HTTP/1.1\" 200 896 "
                      "\"-\" \"Wget\" \"-\"";
    CHECK(text_detect(a, &cfg, acc, strlen(acc), &pl, TEXT_NONE) == TEXT_NGINX);

    memset(&pl, 0, sizeof(pl));
    const char *err = "2026/08/24 10:49:01 [error] 44#44: *8 open() failed";
    CHECK(text_detect(a, &cfg, err, strlen(err), &pl, TEXT_NONE) == TEXT_NGINX);
}

static void test_nextjs_glyph_lines(void)
{
    parsed_line pl = run(TEXT_NEXTJS, " \xe2\x9c\x93 Ready in 143ms");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.msg_len == strlen("Ready in 143ms"));
    CHECK(memcmp(pl.msg, "Ready in 143ms", pl.msg_len) == 0);

    pl = run(TEXT_NEXTJS, "   \xe2\x96\xb2 Next.js 15.5.23");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    pl = run(TEXT_NEXTJS, " \xe2\x9a\xa0 metadata.metadataBase is not set");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);

    pl = run(TEXT_NEXTJS, " \xe2\xa8\xaf unhandledRejection: something");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
}

static void test_nextjs_error_stack(void)
{
    parsed_line pl =
        run(TEXT_NEXTJS, "Error: reservation failed for the current order\n"
                         "    at u (.next/server/app/api/boom/route.js:1:618)");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);

    pl = run(TEXT_NEXTJS, "TypeError: x is not a function");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    CHECK(!run(TEXT_NEXTJS, "    at u (.next/server/app/api/boom/route.js:1:618)").matched);
    CHECK(!run(TEXT_NEXTJS, "handled hello 1 for customer cust-1").matched);
    CHECK(!run(TEXT_NEXTJS, "   - Local:        http://localhost:3000").matched);
}

static void test_spring_decline_leaves_no_trace(void)
{
    parsed_line pl = run(TEXT_SPRING,
                         "2026-08-24T10:00:00.000000000Z ERROR 42 database connection lost");
    CHECK(!pl.matched);
    CHECK(!pl.has_ts);
    CHECK_U64(pl.field_count, 0);
}

static void test_klog_console(void)
{
    parsed_line pl = run(TEXT_KLOG,
                         "I0203 21:49:52.049002       1 util.go:96] \"owning resource not found "
                         "in cache\" logger=\"cert-manager.controller\" resource_name=\"tls-1\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "logger", "cert-manager.controller"));
    CHECK(field_is(&pl, "resource_name", "tls-1"));
    CHECK(pl.msg_len == 34 && memcmp(pl.msg, "owning resource not found in cache", 34) == 0);

    pl = run(TEXT_KLOG,
             "E0203 21:49:52.058394       1 controller.go:157] \"re-queuing item due to error "
             "processing\" err=\"ACME client for issuer not initialised/available\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "err", "ACME client for issuer not initialised/available"));

    pl = run(TEXT_KLOG,
             "W0615 15:13:10.657792       1 reflector.go:533] "
             "k8s.io/client-go@v0.27.1/tools/cache/reflector.go:231: failed to list "
             "*v1.Challenge: the server could not find the requested resource");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(pl.msg_len > 4 && memcmp(pl.msg, "k8s.io", 6) == 0);

    pl = run(TEXT_KLOG,
             "I0824 12:00:00.000000       1 sync.go:123] trust/bundle \"msg\"=\"syncing "
             "bundle\" \"bundle\"=\"my-bundle\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "logger", "trust/bundle"));
    CHECK(field_is(&pl, "bundle", "my-bundle"));
    CHECK(pl.msg_len == 14 && memcmp(pl.msg, "syncing bundle", 14) == 0);

    pl = run(TEXT_KLOG,
             "E0116 00:56:43.353000       1 x.go:1] \"cannot list \\\"secrets\\\" here\" "
             "type=\"*v1.PartialObjectMetadata\"");
    CHECK(pl.matched);
    CHECK(pl.msg_len == 26 && memcmp(pl.msg, "cannot list \"secrets\" here", 26) == 0);
    CHECK(field_is(&pl, "type", "*v1.PartialObjectMetadata"));

    pl = run(TEXT_KLOG,
             "E0116 00:56:43.353000       1 x.go:1] \"m\" err=\"a\\\\x41b\"");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "err", "a\\x41b"));

    CHECK(!run(TEXT_KLOG, "Info: something else entirely happened here today").matched);
    CHECK(!run(TEXT_KLOG, "I9924 21:49:52.049002       1 util.go:96] \"m\"").matched);
    CHECK(!run(TEXT_KLOG, "I0203 21:49:52       1 util.go:96] plain").matched);
}

static void test_klog_keeps_the_caller(void)
{
    static const struct {
        const char *line, *caller, *msg;
        uint32_t    fields;
    } rows[] = {
        { "I0823 21:49:52.049002       1 controller.go:211] \"Reconciling\" object=\"a/b\" attempt=2",
          "controller.go:211", "Reconciling", 3 },
        { "I0823 21:49:52.049002       1 main.go:301] Handling node with IPs: map[10.89.0.7:{}]",
          "main.go:301", "Handling node with IPs: map[10.89.0.7:{}]", 1 },
        { "W0823 21:49:52.049002       1 volume.go:88] \"pvc-17\" is still attached to node a",
          "volume.go:88", "\"pvc-17\" is still attached to node a", 1 },
        { "I0823 21:49:52.049002       1 sync.go:123] trust/bundle \"msg\"=\"syncing\" \"n\"=7",
          "sync.go:123", "syncing", 3 },
        { "I0823 21:49:52.049002       1 sync.go:124] trust/bundle \"n\"=7",
          "sync.go:124", "trust/bundle \"n\"=7", 1 },
        { "I0823 21:49:52.049002 x.go:1] ready", "x.go:1", "ready", 1 },
        { "E0823 21:49:52.049002   31456 client.cc:154] retry", "client.cc:154", "retry", 1 },
        { "I0823 21:49:52.049002       1 pkg/kubelet/pod_workers.go:1301] \"Error\" err=<\n\ta\n >",
          "pkg/kubelet/pod_workers.go:1301", "Error", 2 },
        { "I0823 21:49:52.049002       1 klogr.go:9] \"moved\" caller=\"queue.go:5\" n=1",
          "queue.go:5", "moved", 2 },
    };
    for (size_t i = 0; i < _Countof(rows); i++) {
        parsed_line pl = run(TEXT_KLOG, rows[i].line);
        CHECK(pl.matched);
        CHECK(field_is(&pl, "caller", rows[i].caller));
        CHECK_MEM(pl.msg, pl.msg_len, rows[i].msg);
        CHECK_U64(pl.field_count, rows[i].fields);

        json_parse_config cfg = limits();
        cfg.max_fields = rows[i].fields - 1;
        pl = (parsed_line){ 0 };
        CHECK(text_parse(TEXT_KLOG, scratch_arena(), &cfg, rows[i].line, strlen(rows[i].line), &pl));
        CHECK(pl.field_count == cfg.max_fields && pl.lift_incomplete);
        CHECK_MEM(pl.msg, pl.msg_len, rows[i].msg);
        cfg.lift_fields = false;
        pl = (parsed_line){ 0 };
        CHECK(text_parse(TEXT_KLOG, scratch_arena(), &cfg, rows[i].line, strlen(rows[i].line), &pl));
        CHECK_U64(pl.field_count, 0);
    }
}

static bool only_caller(const parsed_line *pl)
{
    return pl->field_count == 1 && field_is(pl, "caller", "x.go:1");
}

static void test_klog_single_line_crlf(void)
{
    parsed_line pl = run(TEXT_KLOG, "E0824 10:00:01.000000       1 x.go:1] \"failed\" err=<\r");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK(pl.lift_incomplete && only_caller(&pl));
    CHECK_MEM(pl.msg, pl.msg_len, "\"failed\" err=<\r");

    pl = run(TEXT_KLOG, "E0824 10:00:01.000000       1 x.go:1] \"failed\" err=denied\r");
    CHECK_MEM(pl.msg, pl.msg_len, "failed");
    CHECK(field_is(&pl, "err", "denied"));
    CHECK(!pl.lift_incomplete && pl.field_count == 2);

    pl = run(TEXT_KLOG, "I0824 10:00:01.000000       1 x.go:1] core \"msg\"=\"done\" \"count\"=7\r");
    CHECK_MEM(pl.msg, pl.msg_len, "done");
    CHECK(field_is(&pl, "count", "7"));

    pl = run(TEXT_KLOG, "I0824 10:00:01.000000       1 x.go:1] plain text\r");
    CHECK_MEM(pl.msg, pl.msg_len, "plain text\r");
    pl = run(TEXT_KLOG, "I0824 10:00:01.000000       1 x.go:1] \"unfinished\r");
    CHECK_MEM(pl.msg, pl.msg_len, "\"unfinished\r");
}

static void test_klog_joined_detail(void)
{
    const char *s = "E0824 10:00:01.000000       1 x.go:1] \"failed\" err=<\n\tpermission denied\n >";
    CHECK(text_klog_header(s, strlen(s)));
    CHECK(!text_klog_header("E0824 invalid", 13));
    parsed_line pl = run(TEXT_KLOG, s);
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK_MEM(pl.msg, pl.msg_len, "failed");
    CHECK(field_is(&pl, "err", "permission denied"));

    pl = run(TEXT_KLOG, "E0824 10:00:01.000000       1 x.go:1] \"failed\" pod=a err=<\r\n"
                        "\tfirst\r\n\tlevel=warn\r\n > count=2\r");
    CHECK_MEM(pl.msg, pl.msg_len, "failed");
    CHECK(field_is(&pl, "err", "first\nlevel=warn"));
    CHECK(field_is(&pl, "pod", "a") && field_is(&pl, "count", "2"));
    CHECK_U64(pl.field_count, 4);

    pl = run(TEXT_KLOG, "E0824 10:00:01.000000       1 x.go:1] \"failed\" id=7\n\tpermission denied");
    CHECK_MEM(pl.msg, pl.msg_len, "failed\n\tpermission denied");
    CHECK(field_is(&pl, "id", "7"));

    pl = run(TEXT_KLOG, "E0824 10:00:01.000000       1 x.go:1] core \"msg\"=\"failed\"\n\textra");
    CHECK_MEM(pl.msg, pl.msg_len, "failed\n\textra");
    CHECK(field_is(&pl, "logger", "core"));

    pl = run(TEXT_KLOG, "E0824 10:00:01.000000       1 x.go:1] \"failed\" err=<\n\tincomplete");
    CHECK_MEM(pl.msg, pl.msg_len, "\"failed\" err=<\n\tincomplete");
    CHECK(pl.lift_incomplete && only_caller(&pl));

    json_parse_config cfg = limits();
    cfg.max_field_bytes = 4;
    pl = (parsed_line){ 0 };
    CHECK(text_parse(TEXT_KLOG, scratch_arena(), &cfg, s, strlen(s), &pl));
    CHECK_MEM(pl.msg, pl.msg_len, "\"failed\" err=<\n\tpermission denied\n >");
    CHECK(pl.lift_incomplete && pl.field_count == 1 && field_is(&pl, "caller", "x..."));
}

static void test_klog_value_blocks(void)
{
    const char *s = "E0824 10:00:01.000000       1 x.go:1] \"failed\" err=<\n"
                    "\tpermission denied\n > detail=<\n\t{\"error\":\"second value\"}\n > key=test";
    parsed_line pl = run(TEXT_KLOG, s);
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR && !pl.lift_incomplete);
    CHECK_MEM(pl.msg, pl.msg_len, "failed");
    CHECK(field_is(&pl, "err", "permission denied"));
    CHECK(field_is(&pl, "detail", "{\"error\":\"second value\"}"));
    CHECK(field_is(&pl, "key", "test") && field_is(&pl, "caller", "x.go:1"));
    CHECK_U64(pl.field_count, 4);

    pl = run(TEXT_KLOG, "E0824 10:00:01.000000       1 x.go:1] \"failed\" err=<\r\n"
                        "\tfirst\r\n > id=2 detail=<\r\n\tsecond\r\n\tmore\r\n > extra=<\r\n"
                        "\tlast\r\n >\r");
    CHECK_MEM(pl.msg, pl.msg_len, "failed");
    CHECK(field_is(&pl, "err", "first") && field_is(&pl, "id", "2"));
    CHECK(field_is(&pl, "detail", "second\nmore") && field_is(&pl, "extra", "last"));
    CHECK_U64(pl.field_count, 5);

    // Either a block or an ordinary trailing field can exceed a limit.
    const char *payload = strchr(s, '"');
    json_parse_config cfg = limits();
    cfg.max_field_bytes = strlen("permission denied");
    pl = (parsed_line){ 0 };
    CHECK(text_parse(TEXT_KLOG, scratch_arena(), &cfg, s, strlen(s), &pl));
    CHECK(pl.lift_incomplete && field_is(&pl, "err", "permission denied"));
    CHECK_U64(pl.field_count, 2);
    CHECK_MEM(pl.msg, pl.msg_len, payload);

    for (uint32_t cap = 1; cap <= 2; cap++) {
        cfg = limits();
        cfg.max_fields = cap;
        pl = (parsed_line){ 0 };
        CHECK(text_parse(TEXT_KLOG, scratch_arena(), &cfg, s, strlen(s), &pl));
        CHECK(pl.lift_incomplete && field_is(&pl, "err", "permission denied"));
        CHECK_U64(pl.field_count, cap);
        CHECK_MEM(pl.msg, pl.msg_len, payload);
    }

    s = "E0824 10:00:01.000000       1 x.go:1] \"failed\" err=<\n\tfirst\n > detail=<";
    pl = run(TEXT_KLOG, s);
    CHECK(pl.lift_incomplete && field_is(&pl, "err", "first"));
    CHECK_U64(pl.field_count, 2);
    CHECK_MEM(pl.msg, pl.msg_len, strchr(s, '"'));

    s = "E0824 10:00:01.000000       1 x.go:1] \"failed\" err=<\n\tfirst\n > detail=<\n\tsecond";
    pl = run(TEXT_KLOG, s);
    CHECK(pl.lift_incomplete && field_is(&pl, "err", "first"));
    CHECK_U64(pl.field_count, 2);
    CHECK_MEM(pl.msg, pl.msg_len, strchr(s, '"'));

    s = "E0824 10:00:01.000000       1 x.go:1] \"failed\" err=<";
    pl = run(TEXT_KLOG, s);
    CHECK(pl.lift_incomplete && only_caller(&pl));
    CHECK_MEM(pl.msg, pl.msg_len, strchr(s, '"'));

    s = "E0824 10:00:01.000000       1 x.go:1] \"failed\" err=<\n\tfirst\n > extra text";
    pl = run(TEXT_KLOG, s);
    CHECK(pl.lift_incomplete && field_is(&pl, "err", "first"));
    CHECK_MEM(pl.msg, pl.msg_len, strchr(s, '"'));
}

static void test_slog_text_reads_as_logfmt(void)
{
    parsed_line pl = run(TEXT_LOGFMT,
                         "time=2024-09-10T13:37:16.460Z level=DEBUG+3 msg=\"Failed to build "
                         "bundle sources\" logger=trust/manager/events type=Warning");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_DEBUG);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "logger", "trust/manager/events"));
    CHECK(field_is(&pl, "type", "Warning"));

    pl = run(TEXT_LOGFMT,
             "time=2026-01-16T00:56:43.353Z level=ERROR msg=\"Failed to watch\" "
             "err=\"secrets is forbidden: User \\\"system:serviceaccount:cert-manager:"
             "trust-manager\\\" cannot list\" reflector=k8s.io/client-go@v0.34.3");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "err", "secrets is forbidden: User "
                               "\"system:serviceaccount:cert-manager:trust-manager\" "
                               "cannot list"));
    CHECK(field_is(&pl, "reflector", "k8s.io/client-go@v0.34.3"));

    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();
    memset(&pl, 0, sizeof(pl));
    arena_reset(a);
    const char *slog = "time=2026-09-07T11:25:39.164Z level=INFO source=clusterinfo.go:182 "
                       "msg=\"providing consumers with updated cluster info label\"";
    CHECK(text_detect(a, &cfg, slog, strlen(slog), &pl, TEXT_NONE) == TEXT_LOGFMT);
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO && pl.has_ts);
    uint64_t want;
    CHECK(rfc3339_parse("2026-09-07T11:25:39.164Z", 24, &want) && pl.ts_ns == want);
    CHECK(field_is(&pl, "source", "clusterinfo.go:182"));
    CHECK(pl.field_count == 1);
    const char *msg = "providing consumers with updated cluster info label";
    CHECK(pl.msg_len == strlen(msg) && memcmp(pl.msg, msg, pl.msg_len) == 0);
}

static void test_logrus_reads_as_logfmt(void)
{
    parsed_line pl = run(TEXT_LOGFMT,
                         "time=\"2025-10-01T11:20:26Z\" level=info msg=\"finished call\" "
                         "grpc.code=Unauthenticated grpc.component=server "
                         "grpc.error=\"rpc error: code = Unauthenticated desc = invalid "
                         "session\" grpc.method=WatchResourceTree grpc.time_ms=0.507 "
                         "peer.address=\"[::1]:55068\" protocol=grpc");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "grpc.code", "Unauthenticated"));
    CHECK(field_is(&pl, "grpc.time_ms", "0.507"));
    CHECK(field_is(&pl, "peer.address", "[::1]:55068"));
    CHECK(pl.msg_len == 13 && memcmp(pl.msg, "finished call", 13) == 0);

    pl = run(TEXT_LOGFMT,
             "time=\"2022-01-05T09:49:34Z\" level=warning msg=\"Reconciliation completed\" "
             "application=bm-in dest-name= dest-namespace=automation time_ms=583");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(field_is(&pl, "dest-name", ""));
    CHECK(field_is(&pl, "dest-namespace", "automation"));

    pl = run(TEXT_LOGFMT,
             "time=\"2023-05-28T20:45:26Z\" level=error msg=\"finished unary call\" "
             "error=\"Get \\\"https://github.com/x.git/info/refs\\\": EOF\" "
             "grpc.code=Unknown");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "error", "Get \"https://github.com/x.git/info/refs\": EOF"));

    pl = run(TEXT_LOGFMT,
             "time=\"2025-03-26T10:31:37Z\" level=info msg=Trace "
             "operation_name=\"exec git\" time_ms=8.437247");
    CHECK(pl.matched);
    CHECK(pl.msg_len == 5 && memcmp(pl.msg, "Trace", 5) == 0);
    CHECK(field_is(&pl, "operation_name", "exec git"));
}

static void test_zerolog_console(void)
{
    parsed_line pl = run(TEXT_ZEROLOG, "2024-04-09T06:49:32Z INF Stats collection is enabled.");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.has_ts);
    CHECK(pl.msg_len == 28 && memcmp(pl.msg, "Stats collection is enabled.", 28) == 0);

    pl = run(TEXT_ZEROLOG,
             "2024-05-09T14:49:01Z ERR error=\"service \\\"redacted\\\" error: port is "
             "missing\" container=redacted-szcg providerName=swarm");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "error", "service \"redacted\" error: port is missing"));
    CHECK(field_is(&pl, "providerName", "swarm"));
    CHECK_U64(pl.msg_len, 0);

    pl = run(TEXT_ZEROLOG,
             "2024-11-25T21:40:19+01:00 ERR "
             "github.com/traefik/traefik/v3/pkg/server/router/tcp/router.go:407 > "
             "Error while peeking client hello bytes error=EOF");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "caller",
                   "github.com/traefik/traefik/v3/pkg/server/router/tcp/router.go:407"));
    CHECK(field_is(&pl, "error", "EOF"));
    CHECK(pl.msg_len == 38 && memcmp(pl.msg, "Error while peeking", 19) == 0);

    pl = run(TEXT_ZEROLOG,
             "\x1b[90m2024-04-09T06:49:32Z\x1b[0m \x1b[32mINF\x1b[0m "
             "\x1b[1mStats collection is enabled.\x1b[0m");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.msg_len == 28 && memcmp(pl.msg, "Stats collection is enabled.", 28) == 0);

    pl = run(TEXT_ZEROLOG,
             "172.24.0.1 - - [14/Aug/2022:00:00:00 +0000] \"GET / HTTP/1.1\" 200 691 \"-\" "
             "\"-\" 6 \"whoami@docker\" \"http://172.24.0.2:80\" 1ms");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "router", "whoami@docker"));

    pl = run(TEXT_ZEROLOG,
             "\x1b[90m2024-04-09T06:49:32Z\x1b[0m \x1b[32mINF\x1b[0m truncated tail\x1b[");
    CHECK(pl.matched);
    CHECK(pl.msg_len == 14 && memcmp(pl.msg, "truncated tail", 14) == 0);

    pl = run(TEXT_ZEROLOG, "2024-04-09T06:49:32Z INF error: > threshold exceeded");
    CHECK(pl.matched);
    CHECK(field(&pl, "caller", &(size_t){0}) == nullptr);
    CHECK(pl.msg_len > 6 && memcmp(pl.msg, "error:", 6) == 0);

    CHECK(!run(TEXT_ZEROLOG, "2024-04-09T06:49:32Z INFO not zerolog").matched);
    CHECK(!run(TEXT_ZEROLOG, "prose that starts with words").matched);
}

static void test_zerolog_joined_detail(void)
{
    parsed_line pl = run(TEXT_ZEROLOG, "2026-12-18T14:31:06Z ERR failed id=q\n\tserver.go:27");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR && pl.has_ts);
    CHECK(field_is(&pl, "id", "q"));
    CHECK_MEM(pl.msg, pl.msg_len, "failed\n\tserver.go:27");

    pl = run(TEXT_ZEROLOG, "2026-12-18T14:31:06Z \x1b[31mERR\x1b[0m failed id=\"q\"\r\n"
                           "\tserver.go:27\n\tretry=false");
    CHECK(field_is(&pl, "id", "q"));
    CHECK_U64(pl.field_count, 1);
    CHECK_MEM(pl.msg, pl.msg_len, "failed\r\n\tserver.go:27\n\tretry=false");

    pl = run(TEXT_ZEROLOG, "2026-12-18T14:31:06Z WRN failed\n\tstep=retry");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);
    CHECK_U64(pl.field_count, 0);
    CHECK_MEM(pl.msg, pl.msg_len, "failed\n\tstep=retry");

    pl = run(TEXT_ZEROLOG, "2026-12-18T14:31:06Z ERR failed\n\t\x1b[31mserver.go:27\x1b[0m");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK_MEM(pl.msg, pl.msg_len, "failed\n\tserver.go:27");

    pl = run(TEXT_ZEROLOG, "\x1b[90m2026-12-18T14:31:06Z\x1b[0m ERR failed id=q\r\n"
                           "\t\x1b[31mserver.go:27\x1b[0m\n\tretry=false");
    CHECK(field_is(&pl, "id", "q"));
    CHECK_U64(pl.field_count, 1);
    CHECK_MEM(pl.msg, pl.msg_len, "failed\r\n\tserver.go:27\n\tretry=false");

    pl = run(TEXT_ZEROLOG, "2026-12-18T14:31:06Z ERR failed\x1b[31\r\n\tserver.go:27");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK_MEM(pl.msg, pl.msg_len, "failed\r\n\tserver.go:27");
}

static void test_traefik_clf_reads_as_nginx(void)
{
    const char *suffix[] = { "", "\r", "\n\tat retry", "\r\n\tat retry" };
    for (size_t i = 0; i < _Countof(suffix); i++) {
        char line[256];
        snprintf(line, sizeof(line),
                 "172.24.0.1 - - [14/Aug/2022:00:00:00 +0000] \"GET / HTTP/1.1\" 200 691 \"-\" "
                 "\"-\" 6 \"whoami@docker\" \"http://172.24.0.2:80\" 1ms%s", suffix[i]);
        parsed_line pl = run(TEXT_NGINX, line);
        CHECK(pl.matched);
        CHECK(pl.severity == LOG_SEV_INFO);
        CHECK(pl.has_ts);
        CHECK(field_is(&pl, "response_code", "200"));
        CHECK(field_is(&pl, "request_count", "6"));
        CHECK(field_is(&pl, "router", "whoami@docker"));
        CHECK(field_is(&pl, "service_url", "http://172.24.0.2:80"));
        CHECK(field_is(&pl, "duration_ms", "1"));
        CHECK_MEM(pl.msg, pl.msg_len, line);
    }

    parsed_line pl =
        run(TEXT_NGINX,
            "127.0.0.1 - - [24/Aug/2026:10:49:01 +0000] \"GET / HTTP/1.1\" 200 896 \"-\" "
            "\"Wget\" \"-\"");
    CHECK(pl.matched);
    CHECK(!field_is(&pl, "request_count", "6"));
}

static void test_haproxy_console(void)
{
    parsed_line pl = run(TEXT_HAPROXY, "[NOTICE]   (1) : New worker (8) forked");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_NOTICE);
    CHECK(pl.msg_len == 21 && memcmp(pl.msg, "New worker (8) forked", 21) == 0);

    pl = run(TEXT_HAPROXY, "[ALERT]    (8) : [haproxy.main()] Cannot chroot(/dummydir).");
    CHECK(pl.matched && pl.severity == LOG_SEV_FATAL);

    pl = run(TEXT_HAPROXY, "[WARNING]  (1) : Current worker (8) exited with code 1 (Exit)");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);

    pl = run(TEXT_HAPROXY, "[NOTICE] 283/143500 (1) : New worker #1 (8) forked");
    CHECK(pl.matched && pl.severity == LOG_SEV_NOTICE);
    CHECK(pl.msg_len == 24 && memcmp(pl.msg, "New worker #1 (8) forked", 24) == 0);

    pl = run(TEXT_HAPROXY,
             "127.0.0.1:33318 [15/Oct/2003:08:31:57.130] px-http px-http/srv1 "
             "6559/0/7/147/6723 200 243 - - ---- 5/3/3/1/0 0/0 \"HEAD / HTTP/1.0\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "frontend", "px-http"));
    CHECK(field_is(&pl, "backend", "px-http"));
    CHECK(field_is(&pl, "server", "srv1"));
    CHECK(field_is(&pl, "response_code", "200"));
    CHECK(field_is(&pl, "bytes", "243"));
    CHECK(field_is(&pl, "method", "HEAD"));
    CHECK(field_is(&pl, "path", "/"));
    CHECK(field_is(&pl, "protocol", "HTTP/1.0"));

    pl = run(TEXT_HAPROXY,
             "haproxy[674]: 127.0.0.1:33320 [15/Oct/2003:08:32:17.925] px-http px-http/srv1 "
             "9/0/7/14/30 502 243 - - PH-- 3/2/2/0/0 0/0 \"GET /cgi-bin/bug.cgi? HTTP/1.0\"");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "path", "/cgi-bin/bug.cgi?"));

    pl = run(TEXT_HAPROXY,
             "127.0.0.1:34548 [15/Oct/2003:15:18:55.798] px-http px-http/<NOSRV> "
             "-1/-1/-1/-1/8490 -1 0 - - CR-- 2/2/2/0/0 0/0 \"\"");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "server", "<NOSRV>"));

    pl = run(TEXT_HAPROXY,
             "127.0.0.1:34550 [15/Oct/2003:15:24:28.312] px-tcp px-tcp/srv1 0/0/5007 0 cD "
             "0/0/0/0/0 0/0");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "frontend", "px-tcp"));

    pl = run(TEXT_HAPROXY,
             "2024/07/26 20:23:24 INFO    controller/monitor.go:118  restart required : "
             "auxiliary configuration file created");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "caller", "controller/monitor.go:118"));
    CHECK(pl.msg_len > 16 && memcmp(pl.msg, "restart required", 16) == 0);

    CHECK(!run(TEXT_HAPROXY, "2021/02/03 17:19:42 HAProxy Ingress Controller v1.5.0 a5e81ae")
               .matched);

    pl = run(TEXT_HAPROXY,
             "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7/1/6 200 4 - - ---- "
             "1/1/0/0/0 0/0 \"GET /a\\\"b HTTP/1.0\"");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "method", "GET"));
    CHECK(field_is(&pl, "protocol", "HTTP/1.0"));

    pl = run(TEXT_HAPROXY,
             "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7/1/6 400 4 - - ---- "
             "1/1/0/0/0 0/0 \"<garbage>\"");
    CHECK(pl.matched);
    CHECK(field(&pl, "method", &(size_t){0}) == nullptr);

    pl = run(TEXT_HAPROXY, "2024/07/26 20:23:24 INFO  http://x is down");
    CHECK(pl.matched);
    CHECK(field(&pl, "caller", &(size_t){0}) == nullptr);
    CHECK(pl.msg_len > 8 && memcmp(pl.msg, "http://x", 8) == 0);
}

static void test_haproxy_access_probe(void)
{
    static const char *const IPV6[] = {
        "fe80::1:33318 [15/Oct/2003:08:31:57.130] fe be/s1 0/0/1 8",
        "::1:443 [15/Oct/2003:08:31:57.130] fe be/s1 0/0/1 8",
        "FD01:db8::1:12 [15/Oct/2003:08:31:57.130] fe be/s1 0/0/1/1/2 200 4",
    };
    for (size_t j = 0; j < _Countof(IPV6); j++) {
        const char *line = IPV6[j];
        CHECK(text_haproxy_access(line, strlen(line)));
        parsed_line v6 = run(TEXT_HAPROXY, line);
        CHECK(v6.matched && field_is(&v6, "server", "s1"));
        json_parse_config cfg = limits();
        parsed_line_reset(&v6);
        CHECK(text_detect(scratch_arena(), &cfg, line, strlen(line), &v6, TEXT_NONE) == TEXT_HAPROXY);
    }
    const char *http = "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7/1/6 200 4";
    const char *tcp = "127.0.0.1:34550 [15/Oct/2003:15:24:28.312] px-tcp px-tcp/srv1 0/0/5007 "
                      "0 cD 0/0/0/0/0 0/0";
    const char *prefixed = "haproxy[674]: 127.0.0.1:33320 [15/Oct/2003:08:32:17.925] fe be/s1 "
                           "9/0/7/14/+30 502 +243 - - PH-- 3/2/2/0/0 0/0 \"GET / HTTP/1.0\"\r";
    CHECK(text_haproxy_access(http, strlen(http)));
    CHECK(text_haproxy_access(tcp, strlen(tcp)));
    CHECK(text_haproxy_access(prefixed, strlen(prefixed)));
    parsed_line pl = run(TEXT_HAPROXY, http);
    CHECK(pl.matched && pl.lift_incomplete && field_is(&pl, "bytes", "4"));
    CHECK_MEM(pl.msg, pl.msg_len, http);
    pl = run(TEXT_HAPROXY, tcp);
    CHECK(pl.matched && pl.lift_incomplete && field_is(&pl, "server", "srv1"));
    CHECK_MEM(pl.msg, pl.msg_len, tcp);
    pl = run(TEXT_HAPROXY, prefixed);
    CHECK(pl.matched && pl.lift_incomplete && field_is(&pl, "bytes", "+243"));
    CHECK(field_is(&pl, "method", "GET") && field_is(&pl, "path", "/"));
    CHECK(field_is(&pl, "protocol", "HTTP/1.0"));
    CHECK_MEM(pl.msg, pl.msg_len, strchr(prefixed, ' ') + 1);
    pl = run(TEXT_HAPROXY, "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 -1/0/7/1/+6 -1 +4\r");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR && field_is(&pl, "bytes", "+4"));
    for (size_t i = 0; i < strlen(http); i++)
        CHECK(!text_haproxy_access(http, i));

    static const char *const NON_TRAFFIC[] = {
        "[NOTICE]   (1) : New worker (8) forked, waiting for connections",
        "2026/12/18 14:31:06 INFO controller.go:27 ready",
        "10.0.0.1 - - [18/Dec/2026:14:31:07 +0000] \"GET /ok HTTP/1.1\" 200 1",
    };
    for (size_t i = 0; i < _Countof(NON_TRAFFIC); i++)
        CHECK(!text_haproxy_access(NON_TRAFFIC[i], strlen(NON_TRAFFIC[i])));

    static const char *const OTHER[] = {
        " 127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7/1/6 200 4",
        "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7/1 200 4",
        "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7/1/6 bad 4",
        "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7/1/6 200 4x",
        "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7",
        "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7 +",
        "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7 45x",
        "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7/1/6 200 ",
        "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7/1/6 - 4",
        "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1//7/1/6 200 4",
        "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/+ 4",
        "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7- 4",
        "127.0.0.1:1 [31/Feb/2003:08:31:57.130] fe be/s1 1/0/7 4",
        "127.0.0.1:1 [15/Oct/2003:28:31:57.130] fe be/s1 1/0/7 4",
    };
    for (size_t i = 0; i < _Countof(OTHER); i++) {
        CHECK(!text_haproxy_access(OTHER[i], strlen(OTHER[i])));
        pl = run(TEXT_HAPROXY, OTHER[i]);
        CHECK(!pl.matched && !pl.field_count && pl.severity == LOG_SEV_UNKNOWN);
    }
}

static void test_haproxy_joined_detail(void)
{
    parsed_line pl = run(TEXT_HAPROXY,
                         "2026/12/18 14:31:06 ERROR failed\n\tcontroller.go:27 reconcile");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK_U64(pl.field_count, 0);
    CHECK_MEM(pl.msg, pl.msg_len, "failed\n\tcontroller.go:27 reconcile");

    pl = run(TEXT_HAPROXY, "2026/12/18 14:31:06 ERROR controller.go:27 failed\n\tmore");
    CHECK(field_is(&pl, "caller", "controller.go:27"));
    CHECK_MEM(pl.msg, pl.msg_len, "failed\n\tmore");

    const char *line = "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7/1/6 200 4 - - ---- "
                       "1/1/0/0/0 0/0 \"GET /root HTTP/1.0\"\r\n    at f (server.js:12:8)";
    pl = run(TEXT_HAPROXY, line);
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO && pl.lift_incomplete);
    CHECK(field_is(&pl, "method", "GET") && field_is(&pl, "path", "/root"));
    CHECK(field_is(&pl, "protocol", "HTTP/1.0"));
    CHECK_MEM(pl.msg, pl.msg_len, line);
}

static void test_node_console(void)
{
    parsed_line pl = run(TEXT_NODE,
                         "[Nest] 71270  - 08/24/2026, 5:56:11 PM     LOG [NestFactory] "
                         "Starting Nest application...");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "context", "NestFactory"));
    CHECK(pl.msg_len == 28 && memcmp(pl.msg, "Starting Nest application...", 28) == 0);

    pl = run(TEXT_NODE,
             "[Nest] 71270  - 08/24/2026, 5:56:11 PM     LOG [RouterExplorer] "
             "Mapped {/health, GET} route +1ms");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "diff_ms", "1"));
    CHECK(pl.msg_len == 27 && memcmp(pl.msg, "Mapped {/health, GET} route", 27) == 0);

    pl = run(TEXT_NODE,
             "[Nest] 68247  - 08/24/2026, 5:47:22 PM   ERROR [RouterExplorer] "
             "Cannot read properties of undefined +0ms");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    pl = run(TEXT_NODE,
             "\x1b[32m[Nest] 1  - \x1b[39m08/24/2026, 3:49:28 PM \x1b[32m    LOG\x1b[39m "
             "\x1b[38;5;3m[NoiseService] \x1b[39m\x1b[32morder 4 accepted\x1b[39m");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "context", "NoiseService"));
    CHECK(pl.msg_len == 16 && memcmp(pl.msg, "order 4 accepted", 16) == 0);

    pl = run(TEXT_NODE, "[Nest] 1  - 24.08.2026, 15:47:42     LOG [Ctx] served");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    pl = run(TEXT_NODE, "[Nest] 1  - 08/24/2026, 3:49:28\xe2\x80\xafPM   ERROR [Ctx] boom");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    pl = run(TEXT_NODE, "[17:48:24.011] ERROR (68579): db connect failed");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "process", "68579"));
    CHECK(pl.msg_len == 17 && memcmp(pl.msg, "db connect failed", 17) == 0);

    pl = run(TEXT_NODE,
             "[1787586591488] INFO (69120 on mac.local): Server listening at "
             "http://0.0.0.0:3000");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "process", "69120 on mac.local"));

    pl = run(TEXT_NODE, "\x1b[0mGET /missing \x1b[33m404\x1b[0m 0.130 ms - 4\x1b[0m");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(field_is(&pl, "method", "GET"));
    CHECK(field_is(&pl, "path", "/missing"));
    CHECK(field_is(&pl, "response_code", "404"));
    CHECK(field_is(&pl, "duration_ms", "0.130"));
    CHECK(field_is(&pl, "bytes", "4"));

    pl = run(TEXT_NODE, "\x1b[0mGET /boom \x1b[31m500\x1b[0m 0.082 ms - 3\x1b[0m");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    pl = run(TEXT_NODE, "GET / 200 1.073 ms - 2\ninfo: shipment 4 scheduled");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "response_code", "200"));

    pl = run(TEXT_NODE,
             "\x1b[0mGET / \x1b[32m200\x1b[0m 0.480 ms - 2\x1b[0m\n"
             "\x1b[0mGET /missing \x1b[33m404\x1b[0m 0.467 ms - 2\x1b[0m");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "response_code", "200"));

    pl = run(TEXT_NODE, "info: shipment 4 scheduled");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(pl.msg_len == 20 && memcmp(pl.msg, "shipment 4 scheduled", 20) == 0);

    pl = run(TEXT_NODE, "warn: cache miss ratio high {\"ratio\":0.93,\"window\":\"5m\"}");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);

    pl = run(TEXT_NODE,
             "\x1b[32minfo\x1b[39m:    Server started on port 3000");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(pl.msg_len == 27 && memcmp(pl.msg, "Server started on port 3000", 27) == 0);

    pl = run(TEXT_NODE, "2026-08-24T15:51:09.402Z app:server listening on port 3000");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_DEBUG);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "namespace", "app:server"));
    CHECK(pl.msg_len == 22 && memcmp(pl.msg, "listening on port 3000", 22) == 0);

    pl = run(TEXT_NODE,
             "(node:1) [DEP0005] DeprecationWarning: Buffer() is deprecated due to "
             "security and usability issues.");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);

    pl = run(TEXT_NODE, "TypeError: Cannot read properties of undefined (reading 'name')");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    CHECK(!run(TEXT_NODE, "    at handler (/app/server.js:4:14)").matched);
    CHECK(!run(TEXT_NODE, "Info: not a winston line, wrong case").matched);

    pl = run(TEXT_NODE, "[12:34:56.789] INFO (1) hello");
    CHECK(!pl.matched);
    CHECK_U64(pl.field_count, 0);

    pl = run(TEXT_NODE, "GET /x 500 12.3 ms - 99\nError: boom\n    at f (/a.js:1:1)");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "bytes", "99"));
}

static void test_node_auto_detected(void)
{
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();

    parsed_line pl   = { 0 };
    const char *nest = "\x1b[32m[Nest] 1  - \x1b[39m08/24/2026, 3:49:28 PM \x1b[32m    "
                       "LOG\x1b[39m \x1b[38;5;3m[NoiseService] \x1b[39m\x1b[32morder 4 "
                       "accepted\x1b[39m";
    CHECK(text_detect(a, &cfg, nest, strlen(nest), &pl, TEXT_NONE) == TEXT_NODE);
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    memset(&pl, 0, sizeof(pl));
    const char *pp = "[17:48:24.011] WARN (68579): disk usage above 80%";
    CHECK(text_detect(a, &cfg, pp, strlen(pp), &pl, TEXT_NONE) == TEXT_NODE);

    memset(&pl, 0, sizeof(pl));
    const char *mg = "\x1b[0mGET / \x1b[32m200\x1b[0m 1.073 ms - 2\x1b[0m";
    CHECK(text_detect(a, &cfg, mg, strlen(mg), &pl, TEXT_NONE) == TEXT_NODE);

    memset(&pl, 0, sizeof(pl));
    const char *ws = "info: shipment 4 scheduled";
    CHECK(text_detect(a, &cfg, ws, strlen(ws), &pl, TEXT_NONE) == TEXT_NONE);

    memset(&pl, 0, sizeof(pl));
    const char *ev = "[2026-08-24T13:12:01.001Z] \"GET /ok HTTP/1.1\" 200 - 1 12";
    CHECK(text_detect(a, &cfg, ev, strlen(ev), &pl, TEXT_NONE) == TEXT_ISTIO);
}

static void test_detect_locks_the_wider_voice(void)
{
    arena            *a = scratch_arena();
    json_parse_config cfg;
    parse_config_defaults(&cfg);
    parsed_line pl;

    memset(&pl, 0, sizeof(pl));
    const char *clf = "10.0.0.1 - - [24/Aug/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 615 "
                      "\"-\" \"-\" 6 \"whoami@docker\" \"http://172.24.0.2:80\" 1ms";
    CHECK(text_detect(a, &cfg, clf, strlen(clf), &pl, TEXT_NONE) == TEXT_ZEROLOG);

    memset(&pl, 0, sizeof(pl));
    const char *ngx = "10.0.0.1 - - [24/Aug/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 615 "
                      "\"-\" \"curl/8.0\"";
    CHECK(text_detect(a, &cfg, ngx, strlen(ngx), &pl, TEXT_NONE) == TEXT_NGINX);

    memset(&pl, 0, sizeof(pl));
    CHECK(text_parse(TEXT_ZEROLOG, a, &cfg, clf, strlen(clf), &pl));
    CHECK(field_is(&pl, "router", "whoami@docker"));
}

static void test_varnish_relay_detected(void)
{
    arena            *a = scratch_arena();
    json_parse_config cfg;
    parse_config_defaults(&cfg);
    parsed_line pl;

    memset(&pl, 0, sizeof(pl));
    const char *relay = "Error: Child (27) said Info: Child starts";
    CHECK(text_detect(a, &cfg, relay, strlen(relay), &pl, TEXT_NONE) == TEXT_VARNISH);
    CHECK(pl.severity == LOG_SEV_INFO);

    memset(&pl, 0, sizeof(pl));
    const char *bare = "Error: reservation failed for order 12";
    CHECK(text_detect(a, &cfg, bare, strlen(bare), &pl, TEXT_NONE) == TEXT_NEXTJS);
}

static void test_istio_tab_chunk_stays(void)
{
    parsed_line pl =
        run(TEXT_ISTIO, "2026-08-22T13:10:33.737257Z\tinfo\tads\tpart-a\tpart-b\tpart-c\tid=2");
    CHECK(pl.matched);
    CHECK_MEM(pl.msg, pl.msg_len, "part-a\tpart-b\tpart-c");
    CHECK(field_is(&pl, "id", "2") && field_is(&pl, "scope", "ads"));
}

static void test_morgan_dash_placeholder(void)
{
    parsed_line pl = run(TEXT_NODE, "GET /style.css 304 1.234 ms - -");
    CHECK(pl.matched);
    CHECK(!field_is(&pl, "bytes", "-"));
    CHECK(field_is(&pl, "response_code", "304"));
    pl = run(TEXT_NODE, "CONNECT /x 200 1.234 ms - 42");
    CHECK(field_is(&pl, "method", "CONNECT"));
    pl = run(TEXT_NODE, "Connect /x 200 1.234 ms - 42");
    CHECK(!pl.matched);
    pl = run(TEXT_NODE, "G");
    CHECK(!pl.matched);
}

static void test_morgan_crlf_bytes(void)
{
    static const struct {
        const char *line;
        const char *bytes;
    } cases[] = {
        { "GET /ok 200 1.2 ms - 42\r", "42" },
        { "GET /ok 200 1.2 ms - 0\r\n\tat handler", "0" },
        { "GET /ok 200 1.2 ms - -\r", nullptr },
        { "GET /ok 200 1.2 ms - -\r\n\tat handler", nullptr },
    };
    for (size_t i = 0; i < _Countof(cases); i++) {
        parsed_line pl = run(TEXT_NODE, cases[i].line);
        CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
        CHECK_MEM(pl.msg, pl.msg_len, cases[i].line);
        CHECK(field_is(&pl, "duration_ms", "1.2"));
        if (cases[i].bytes)
            CHECK(field_is(&pl, "bytes", cases[i].bytes));
        else
            CHECK(field(&pl, "bytes", &(size_t){0}) == nullptr);
    }
}

static void test_zerolog_standalone_crlf(void)
{
    // A CR at the end of the record belongs to the original line, never a field.
    static const char *const bodies[] = {
        "failed id=q\r",
        "failed id=\"q\"\r",
        "\x1b[31mfailed\x1b[0m id=q\r",
        "failed id=\x1b[33m\"q\"\x1b[0m\r",
    };
    for (size_t i = 0; i < _Countof(bodies); i++) {
        char line[128];
        snprintf(line, sizeof(line), "2026-12-18T14:31:06Z ERR %s", bodies[i]);
        parsed_line pl = run(TEXT_ZEROLOG, line);
        CHECK(pl.matched && pl.has_ts && pl.severity == LOG_SEV_ERROR);
        CHECK_U64(pl.field_count, 1);
        CHECK(field_is(&pl, "id", "q"));
        CHECK_MEM(pl.msg, pl.msg_len, "failed");
    }
    parsed_line pl = run(TEXT_ZEROLOG, "2026-12-18T14:31:06Z ERR failed\r");
    CHECK(pl.matched && pl.field_count == 0);
    CHECK_MEM(pl.msg, pl.msg_len, "failed\r");
}

static void test_logfmt_escapes_decode(void)
{
    parsed_line pl = run(TEXT_LOGFMT, "level=info msg=\"a\\nb\\tc\" q=1");
    CHECK(pl.matched);
    CHECK(pl.msg_len == 5);
    CHECK(memcmp(pl.msg, "a\nb\tc", 5) == 0);
}

static void test_klog_bare_pair_value(void)
{
    parsed_line pl =
        run(TEXT_KLOG, "I0824 10:00:00.000000       1 x.go:1] \"done\" count=3 logger=cm");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "count", "3"));
    CHECK(field_is(&pl, "logger", "cm"));
}

static void test_winston_minor_levels(void)
{
    parsed_line http = run(TEXT_NODE, "http: GET /health 200 2ms");
    CHECK(http.matched);
    CHECK(http.severity == LOG_SEV_DEBUG);

    parsed_line silly = run(TEXT_NODE, "silly: cache warm in 3ms");
    CHECK(silly.matched);
    CHECK(silly.severity == LOG_SEV_TRACE);
}

static void test_traefik_unquoted_service_url(void)
{
    parsed_line pl = run(TEXT_NGINX,
                         "10.0.0.1 - - [24/Aug/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 615 "
                         "\"-\" \"-\" 6 \"whoami@docker\" http://172.24.0.2:80 1ms");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "router", "whoami@docker"));
    CHECK(field_is(&pl, "service_url", "http://172.24.0.2:80"));
}

static void test_mode_names_round_trip(void)
{
    static const struct {
        const char *name;
        text_mode   mode;
    } MODES[] = {
        { "logfmt", TEXT_LOGFMT },   { "istio", TEXT_ISTIO },     { "envoy", TEXT_ENVOY },
        { "spring", TEXT_SPRING },   { "nginx", TEXT_NGINX },     { "nextjs", TEXT_NEXTJS },
        { "varnish", TEXT_VARNISH }, { "klog", TEXT_KLOG },       { "nats", TEXT_NATS },
        { "redis", TEXT_REDIS },     { "zerolog", TEXT_ZEROLOG }, { "haproxy", TEXT_HAPROXY },
        { "node", TEXT_NODE },       { "go", TEXT_GO },           { "postgres", TEXT_POSTGRES },
        { "auto", TEXT_AUTO },       { "none", TEXT_NONE },
    };
    for (size_t i = 0; i < _Countof(MODES); i++) {
        text_mode back;
        CHECK(text_mode_from_name(MODES[i].name, &back));
        CHECK(back == MODES[i].mode);
    }
}

static void test_nats_console(void)
{
    parsed_line pl = run(TEXT_NATS, "[7] 2025/02/05 23:24:52.677852 [INF] Starting nats-server");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(pl.msg_len == 20 && memcmp(pl.msg, "Starting nats-server", 20) == 0);

    pl = run(TEXT_NATS,
             "[7] 2025/02/05 23:24:33.242146 [DBG] 10.1.2.3:6222 - rid:24 - Router Ping Timer");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_DEBUG);

    pl = run(TEXT_NATS, "[1] 2025/02/05 23:24:35.274423 [ERR] connection refused");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    CHECK(!run(TEXT_NATS, "  Version:  2.10.25").matched);
    CHECK(!run(TEXT_NATS, "[7] 2025/99/05 23:24:52.677852 [INF] bad month").matched);
}

static void test_redis_console(void)
{
    parsed_line pl = run(TEXT_REDIS, "1:M 06 Jan 2021 02:19:16.201 * Ready to accept connections");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_NOTICE);
    CHECK(!pl.has_ts);
    CHECK(pl.msg_len == 27 && memcmp(pl.msg, "Ready to accept connections", 27) == 0);

    pl = run(TEXT_REDIS,
             "1:C 06 Jan 2021 02:19:16.025 # oO0OoO0OoO0Oo Redis is starting oO0OoO0OoO0Oo");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);

    pl = run(TEXT_REDIS, "14:S 6 Jan 2021 02:19:16.025 - Connecting to MASTER 10.0.0.5:6379");
    CHECK(pl.matched && pl.severity == LOG_SEV_DEBUG);

    CHECK(!run(TEXT_REDIS, "1:Q 06 Jan 2021 02:19:16.201 * bad role").matched);
    CHECK(!run(TEXT_REDIS, "1:M 06 Jan 2021 02:19:16.201 ! bad level").matched);
}

static void test_new_formats_auto_detected(void)
{
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();

    parsed_line pl = { 0 };
    const char *kl = "I0203 21:49:52.049002       1 util.go:96] \"owning resource not found in "
                     "cache\" logger=\"cert-manager.controller\"";
    CHECK(text_detect(a, &cfg, kl, strlen(kl), &pl, TEXT_NONE) == TEXT_KLOG);
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    memset(&pl, 0, sizeof(pl));
    const char *nats = "[7] 2025/02/05 23:24:52.677852 [INF] Starting nats-server";
    CHECK(text_detect(a, &cfg, nats, strlen(nats), &pl, TEXT_NONE) == TEXT_NATS);

    memset(&pl, 0, sizeof(pl));
    const char *redis = "1:M 06 Jan 2021 02:19:16.201 * Ready to accept connections";
    CHECK(text_detect(a, &cfg, redis, strlen(redis), &pl, TEXT_NONE) == TEXT_REDIS);

    memset(&pl, 0, sizeof(pl));
    const char *zl = "2024-04-09T06:49:32Z INF Stats collection is enabled.";
    CHECK(text_detect(a, &cfg, zl, strlen(zl), &pl, TEXT_NONE) == TEXT_ZEROLOG);

    memset(&pl, 0, sizeof(pl));
    const char *hap = "127.0.0.1:33318 [15/Oct/2003:08:31:57.130] px-http px-http/srv1 "
                      "6559/0/7/147/6723 200 243 - - ---- 5/3/3/1/0 0/0 \"HEAD / HTTP/1.0\"";
    CHECK(text_detect(a, &cfg, hap, strlen(hap), &pl, TEXT_NONE) == TEXT_HAPROXY);

    memset(&pl, 0, sizeof(pl));
    const char *hd = "[NOTICE]   (1) : New worker (8) forked";
    CHECK(text_detect(a, &cfg, hd, strlen(hd), &pl, TEXT_NONE) == TEXT_HAPROXY);

    memset(&pl, 0, sizeof(pl));
    const char *lr = "time=\"2025-10-01T11:20:26Z\" level=info msg=\"finished call\" "
                     "grpc.code=OK protocol=grpc";
    CHECK(text_detect(a, &cfg, lr, strlen(lr), &pl, TEXT_NONE) == TEXT_LOGFMT);
}

static void test_postgres_console(void)
{
    parsed_line pl = run(TEXT_POSTGRES,
                         "2026-09-07 11:03:55.845 UTC [81] ERROR:  duplicate key value violates "
                         "unique constraint \"users_pkey\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "pid", "81"));
    const char *msg = "duplicate key value violates unique constraint \"users_pkey\"";
    CHECK(pl.msg_len == strlen(msg) && memcmp(pl.msg, msg, pl.msg_len) == 0);
    uint64_t want;
    CHECK(rfc3339_parse("2026-09-07T11:03:55.845Z", 24, &want));
    CHECK(pl.has_ts && pl.ts_ns == want);
    CHECK(pl.field_count == 1);

    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:03:56.166 UTC [81] postgres@postgres STATEMENT:  insert into users "
             "values (1)");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_UNKNOWN);
    CHECK(field_is(&pl, "user", "postgres"));
    CHECK(field_is(&pl, "db", "postgres"));
    CHECK(pl.msg_len == 40 && memcmp(pl.msg, "STATEMENT:  insert into users values (1)", 40) == 0);

    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:03:56.161 UTC [81] [unknown]@[unknown] LOG:  connection received: "
             "host=[local]");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "pid", "81"));
    CHECK(pl.field_count == 1);

    pl = run(TEXT_POSTGRES,
             "2026-09-07 13:03:56 CEST [81]: [12-1] user=postgres,db=postgres,app=sampler,"
             "client=[local] LOG:  duration: 202.081 ms  statement: select pg_sleep(0.2)");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "pid", "81"));
    CHECK(field_is(&pl, "user", "postgres"));
    CHECK(field_is(&pl, "db", "postgres"));
    CHECK(field_is(&pl, "app", "sampler"));
    CHECK(field_is(&pl, "client", "[local]"));
    CHECK(field_is(&pl, "duration", "202.081"));
    CHECK(pl.field_count == 6);
    msg = "duration: 202.081 ms  statement: select pg_sleep(0.2)";
    CHECK(pl.msg_len == strlen(msg) && memcmp(pl.msg, msg, pl.msg_len) == 0);

    pl = run(TEXT_POSTGRES,
             "2026-09-07 13:03:04 CEST [55]: [3-1] user=,db=,app=,client= LOG:  database "
             "system is ready to accept connections");
    CHECK(pl.matched && pl.field_count == 1 && field_is(&pl, "pid", "55"));

    pl = run(TEXT_POSTGRES,
             "2026-09-07 16:33:56 IST [81]: [5-1] 6a9e9a1c.51 744 postgres postgres psql "
             "[local] ERROR:  duplicate key value violates unique constraint \"users_pkey\"");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR && !pl.has_ts);
    CHECK(field_is(&pl, "pid", "81"));
    CHECK(field_is(&pl, "prefix", "6a9e9a1c.51 744 postgres postgres psql [local]"));
    CHECK(pl.field_count == 2);
    pl = run(TEXT_POSTGRES,
             "2026-09-07 16:33:05 IST [55]: [2-1] 6a9e99e9.37 0     LOG:  listening on Unix "
             "socket \"/var/run/postgresql/.s.PGSQL.5432\"");
    CHECK(pl.matched && field_is(&pl, "prefix", "6a9e99e9.37 0"));

    pl = run(TEXT_POSTGRES, "2026-09-07 13:03:56 +02 [81] FATAL:  role \"nobody\" does not exist");
    CHECK(pl.matched && pl.severity == LOG_SEV_FATAL);
    CHECK(rfc3339_parse("2026-09-07T13:03:56+02:00", 25, &want));
    CHECK(pl.has_ts && pl.ts_ns == want);
    pl = run(TEXT_POSTGRES, "2026-09-07 13:03:56.500 +0545 [81] PANIC:  out of memory");
    CHECK(pl.matched && pl.severity == LOG_SEV_FATAL);
    CHECK(rfc3339_parse("2026-09-07T13:03:56.500+05:45", 29, &want));
    CHECK(pl.has_ts && pl.ts_ns == want);
    pl = run(TEXT_POSTGRES, "2026-09-07 13:03:56 -03:30 [81] WARNING:  hello warning");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);
    CHECK(rfc3339_parse("2026-09-07T13:03:56-03:30", 25, &want));
    CHECK(pl.has_ts && pl.ts_ns == want);

    pl = run(TEXT_POSTGRES, "2026-09-07 11:03:56.080 UTC [85] NOTICE:  hello notice");
    CHECK(pl.matched && pl.severity == LOG_SEV_NOTICE);
    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:03:56.080 UTC [85] CONTEXT:  PL/pgSQL function inline_code_block "
             "line 1 at RAISE");
    CHECK(pl.matched && pl.severity == LOG_SEV_UNKNOWN);
    CHECK(pl.msg_len > 9 && memcmp(pl.msg, "CONTEXT:  ", 10) == 0);

    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:03:56 UTC:10.0.0.5(52314):app@appdb:[81]:LOG:  connection "
             "authorized: user=app database=appdb");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(rfc3339_parse("2026-09-07T11:03:56Z", 20, &want));
    CHECK(pl.has_ts && pl.ts_ns == want);
    CHECK(field_is(&pl, "user", "app"));
    CHECK(field_is(&pl, "db", "appdb"));
    CHECK(field_is(&pl, "pid", "81"));
    CHECK(field_is(&pl, "prefix", "10.0.0.5(52314)"));
    CHECK(pl.field_count == 4);
    msg = "connection authorized: user=app database=appdb";
    CHECK(pl.msg_len == strlen(msg) && memcmp(pl.msg, msg, pl.msg_len) == 0);

    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:03:56 UTC:2001:db8::1(52314):app@appdb:[81]:LOG:  disconnection");
    CHECK(pl.matched && field_is(&pl, "prefix", "2001:db8::1(52314)"));
    CHECK(field_is(&pl, "user", "app") && field_is(&pl, "pid", "81"));

    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:03:56 UTC [81]: user=app,db=appdb,client=2001:db8::1 LOG:  hello");
    CHECK(pl.matched && field_is(&pl, "client", "2001:db8::1"));
    CHECK(field_is(&pl, "pid", "81") && pl.field_count == 4);

    pl = run(TEXT_POSTGRES,
             "2026-09-07 08:03:56 -03:10.0.0.5(52314):app@appdb:[81]:LOG:  connection received");
    CHECK(pl.matched);
    CHECK(rfc3339_parse("2026-09-07T08:03:56-03:00", 25, &want));
    CHECK(pl.has_ts && pl.ts_ns == want);
    CHECK(field_is(&pl, "user", "app") && field_is(&pl, "pid", "81"));
    CHECK(field_is(&pl, "prefix", "10.0.0.5(52314)"));

    pl = run(TEXT_POSTGRES, "2554-07-21 23:34:33.709 UTC [1] LOG:  the last second");
    CHECK(pl.matched && pl.has_ts);
    CHECK(rfc3339_parse("2554-07-21T23:34:33.709Z", 24, &want));
    CHECK(pl.ts_ns == want);

    static const char *const NOT[] = {
        "2026-09-07 11:03:55.845 UTC [81] LOG: one space",
        "2026-09-07 11:03:55.845 UTC [81] hello:  world",
        "2026-09-07 11:03:55.845 UTC [81] log:  lower",
        "2026-13-07 11:03:55.845 UTC [81] LOG:  bad month",
        "2026-02-30 11:03:55.845 UTC [81] LOG:  bad day",
        "9999-12-31 23:59:59.999 UTC [81] LOG:  past the clock",
        "2554-07-21 23:34:33.709551616 UTC [81] LOG:  past it by a nanosecond",
        "2026-09-07 11:03:55.845  INFO 1 --- [main] d.l.Noise : queue deep",
        "2026-09-07 11:03:55",
        "2026-09-07 11:03:55.845 UTC [81] LOG",
    };
    for (size_t i = 0; i < _Countof(NOT); i++) {
        pl = run(TEXT_POSTGRES, NOT[i]);
        if (pl.matched)
            fprintf(stderr, "  claimed: %s\n", NOT[i]);
        CHECK(!pl.matched);
        CHECK(pl.field_count == 0 && pl.severity == LOG_SEV_UNKNOWN && !pl.has_ts);
        CHECK(pl.msg == NOT[i] && pl.msg_len == strlen(NOT[i]));
    }
}

static void test_pgpool_console(void)
{
    parsed_line pl =
        run(TEXT_POSTGRES, "2026-09-07 11:05:10.946: main pid 166: LOG:  memory cache initialized");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "pid", "166"));
    CHECK(field_is(&pl, "process", "main"));
    CHECK(pl.field_count == 2);
    CHECK(pl.msg_len == 24 && memcmp(pl.msg, "memory cache initialized", 24) == 0);

    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:05:11.026: health_check0 pid 189: DEBUG:  initializing backend "
             "status");
    CHECK(pl.matched && pl.severity == LOG_SEV_DEBUG);
    CHECK(field_is(&pl, "process", "health_check0"));
    CHECK(field_is(&pl, "pid", "189"));

    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:02:55: pid 249: ERROR:  failed to make persistent db connection");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "pid", "249"));
    CHECK(pl.field_count == 1);

    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:02:55: pid 249: DETAIL:  connection to host:\"pg-default:5432\" "
             "failed");
    CHECK(pl.matched && pl.severity == LOG_SEV_UNKNOWN);
    const char *msg = "DETAIL:  connection to host:\"pg-default:5432\" failed";
    CHECK(pl.msg_len == strlen(msg) && memcmp(pl.msg, msg, pl.msg_len) == 0);
}

static void test_postgres_joined_parts(void)
{
    parsed_line pl = run(TEXT_POSTGRES,
                         "2026-09-07 11:03:55.845 UTC [81] ERROR:  duplicate key value violates "
                         "unique constraint \"users_pkey\"\n"
                         "2026-09-07 11:03:55.845 UTC [81] DETAIL:  Key (id)=(1) already exists.\n"
                         "2026-09-07 11:03:55.845 UTC [81] STATEMENT:  insert into users values (1)");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "pid", "81"));
    const char *want = "duplicate key value violates unique constraint \"users_pkey\"\n"
                       "DETAIL:  Key (id)=(1) already exists.\n"
                       "STATEMENT:  insert into users values (1)";
    CHECK(pl.msg_len == strlen(want) && memcmp(pl.msg, want, pl.msg_len) == 0);

    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:03:55.846 UTC [81] LOG:  duration: 0.176 ms  statement: select 1\n"
             "\t from users\n"
             "\t where id = 1");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "duration", "0.176"));
    want = "duration: 0.176 ms  statement: select 1\n\t from users\n\t where id = 1";
    CHECK(pl.msg_len == strlen(want) && memcmp(pl.msg, want, pl.msg_len) == 0);

    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:02:55: pid 249: ERROR:  failed to make persistent db connection\n"
             "2026-09-07 11:02:55: pid 249: DETAIL:  connection to host:\"pg-default:5432\" "
             "failed");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    want = "failed to make persistent db connection\n"
           "DETAIL:  connection to host:\"pg-default:5432\" failed";
    CHECK(pl.msg_len == strlen(want) && memcmp(pl.msg, want, pl.msg_len) == 0);

    pl = run(TEXT_POSTGRES, "2026-09-07 11:03:55.845 UTC [81] prose\n"
                            "2026-09-07 11:03:55.845 UTC [81] ERROR:  not this one");
    CHECK(!pl.matched);
}

static void test_postgres_auto_detected(void)
{
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();

    parsed_line pl = { 0 };
    const char *pg = "2026-09-07 11:03:03.047 UTC [1] LOG:  database system is ready to accept "
                     "connections";
    CHECK(text_detect(a, &cfg, pg, strlen(pg), &pl, TEXT_NONE) == TEXT_POSTGRES);
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO && field_is(&pl, "pid", "1"));

    memset(&pl, 0, sizeof(pl));
    const char *pp = "2026-09-07 11:05:11.024: main pid 166: LOG:  Setting up socket for 0.0.0.0:9999";
    CHECK(text_detect(a, &cfg, pp, strlen(pp), &pl, TEXT_NONE) == TEXT_POSTGRES);
    CHECK(pl.matched && field_is(&pl, "process", "main"));

    memset(&pl, 0, sizeof(pl));
    const char *init = "PostgreSQL init process complete; ready for start up.";
    pl.msg     = init;
    pl.msg_len = strlen(init);
    CHECK(text_detect(a, &cfg, init, strlen(init), &pl, TEXT_POSTGRES) == TEXT_NONE);
    CHECK(!pl.matched);

    memset(&pl, 0, sizeof(pl));
    const char *sp = "2026-08-24 09:55:33.242  INFO 1 --- [main] d.l.LogNoise : order accepted";
    CHECK(text_detect(a, &cfg, sp, strlen(sp), &pl, TEXT_POSTGRES) == TEXT_SPRING);
}

static void test_postgres_detail_pid(void)
{
    const char *pg   = "2026-09-07 11:03:55.845 UTC [81] ERROR:  bad key";
    const char *same = "2026-09-07 11:03:55.846 UTC:app@db:[81]:DETAIL:  same";
    const char *diff = "2026-09-07 11:03:55.846 UTC [92] DETAIL:  other";
    const char *pair = "2026-09-07 11:03:55.846 UTC user=app,pid=92,db=test HINT:  other";
    const char *none = "2026-09-07 11:03:55.846 UTC [12-1] HINT:  unknown";
    const char *pool = "2026-09-07 11:05:10.946: main pid 166: ERROR:  failure";
    const char *hint = "2026-09-07 11:05:10.946: main pid 166: HINT:  same";
    const char *cntx = "2026-09-07 11:05:10.946: main pid 167: CONTEXT:  other";
    CHECK(text_postgres_continuation(pg, strlen(pg), same, strlen(same)));
    CHECK(!text_postgres_continuation(pg, strlen(pg), diff, strlen(diff)));
    CHECK(!text_postgres_continuation(pg, strlen(pg), pair, strlen(pair)));
    CHECK(text_postgres_continuation(pg, strlen(pg), none, strlen(none)));
    CHECK(text_postgres_continuation(pg, strlen(pg), hint, strlen(hint)));
    CHECK(!text_postgres_continuation(pg, strlen(pg), pg, strlen(pg)));
    CHECK(text_postgres_continuation(pool, strlen(pool), hint, strlen(hint)));
    CHECK(!text_postgres_continuation(pool, strlen(pool), cntx, strlen(cntx)));
}

static void test_postgres_longest_prefix(void)
{
    static const char *const STAMPS[] = {
        "2026-09-07 11:03:55 ",
        "2026-09-07 11:03:55.845 UTC",
        "2026-09-07 11:03:55.123456789 +01:00",
        "2026-09-07 11:03:55.123456789 ABCDEF",
    };
    static constexpr size_t LAST_COLON = 384 + 11;
    for (size_t i = 0; i < _Countof(STAMPS); i++) {
        size_t stamp = strlen(STAMPS[i]);
        size_t zone  = i == 0 ? stamp - 1 : stamp;
        for (size_t past = 0; past < 2; past++) {
            size_t colon = zone + LAST_COLON + past;
            char   line[512];
            memset(line, '.', sizeof(line));
            memcpy(line, STAMPS[i], stamp);
            line[zone] = ' ';
            memcpy(line + colon - 3, "LOG:  x", 7);
            bool part = true;
            CHECK(text_postgres_head(line, colon + 4, &part) == (past == 0));
            CHECK(part == (past != 0));
            CHECK(text_postgres_head(line, sizeof(line), &part) == (past == 0));
        }
    }
}

static void test_nginx_access_probe(void)
{
    const char *acc = "10.0.0.1 - - [18/Dec/2026:14:31:07 +0000] \"GET /ok HTTP/1.1\" 200 1";
    const char *bad = "10.0.0.1 - - [18/Dec/2026:14:31:07 +0000] \"GET /ok HTTP/1.1\" 20 1";
    const char *err = "2026/12/18 14:31:06 [notice] 1#1: starting up";
    CHECK(text_nginx_access(acc, strlen(acc)));
    CHECK(!text_nginx_access(acc, strlen(acc) - 1));
    CHECK(!text_nginx_access(bad, strlen(bad)));
    CHECK(!text_nginx_access(err, strlen(err)));
}

static void test_postgres_reads_within_the_line(void)
{
    static const char *const LINES[] = {
        "2026-09-07 11:03:55.8451 +05:30 [81] LOG:  x",
        "2026-09-07 11:03:55.845 -0330 [81] ERROR:  y",
        "2026-09-07 11:03:55 UTC:10.0.0.5(52314):app@appdb:[81]:LOG:  z",
        "2026-09-07 11:03:55.845 UTC [81] ERROR:  e\n2026-09-07 11:03:55.8451 +05:30 DETAIL:  d",
    };
    json_parse_config cfg = limits();
    for (size_t i = 0; i < _Countof(LINES); i++) {
        size_t full = strlen(LINES[i]);
        for (size_t n = 1; n <= full; n++) {
            char *exact = malloc(n);
            CHECK(exact != nullptr);
            if (!exact)
                return;
            memcpy(exact, LINES[i], n);
            bool part = false;
            (void)text_postgres_head(exact, n, &part);
            parsed_line pl = { 0 };
            arena_reset(scratch_arena());
            (void)text_parse(TEXT_POSTGRES, scratch_arena(), &cfg, exact, n, &pl);
            free(exact);
        }
    }

    char   stale[64];
    size_t n = strlen("2026-09-07 11:03:55.8451 +");
    memset(stale, '0', sizeof(stale));
    memcpy(stale, "2026-09-07 11:03:55.8451 +", n);
    bool part = false;
    CHECK(!text_postgres_head(stale, n, &part));
    parsed_line pl = { 0 };
    CHECK(!text_parse(TEXT_POSTGRES, scratch_arena(), &cfg, stale, n, &pl));
    CHECK(!pl.matched && pl.field_count == 0 && !pl.has_ts);
}

static void test_varnish_console(void)
{
    parsed_line pl = run(TEXT_VARNISH,
                         "Debug: Version: varnish-6.0.18 revision 38d88c9ede52a19a2d7bbae3");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_DEBUG);
    CHECK(pl.msg_len > 8 && memcmp(pl.msg, "Version:", 8) == 0);

    pl = run(TEXT_VARNISH, "Info: Child (27) said Child starts");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    pl = run(TEXT_VARNISH,
             "Info: Child (27) said Warning: mlock() of VSM failed: Cannot allocate memory");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_WARN);

    pl = run(TEXT_VARNISH, "Error: Child (27) died signal=6 (core dumped)");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    pl = run(TEXT_VARNISH, "Error: Child (25) said Info: Child starts");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    pl = run(TEXT_VARNISH, "Security: CLI Authentication failure from telnet");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);
    pl = run(TEXT_VARNISH, "Cli: CLI telnet Rd ping");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    pl = run(TEXT_VARNISH,
             "Error: Child (27) Panic at: Mon, 24 Aug 2026 12:00:00 GMT");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK(!run(TEXT_VARNISH, "Assert error in CNT_Request(), cache_req_fsm.c line 820:").matched);
    CHECK(!run(TEXT_VARNISH, "Child launched OK").matched);
    CHECK(!run(TEXT_VARNISH, "VCL compiled.").matched);
    CHECK(!run(TEXT_VARNISH, "Notice: nothing varnish would ever say").matched);
}

static void test_field_limit_keeps_roles(void)
{
    // A cap on lifted fields must not change the message, timestamp or level.
    // Exercise fixed field layouts, named fields and scanned pairs.
    static const struct {
        text_mode   mode;
        const char *line;
        const char *first_key;
        const char *first_value;
    } cases[] = {
        { TEXT_SPRING, "2024-02-29T23:00:00Z ERROR 15 --- [orders] [main] a.App : stopped",
          "pid", "15" },
        { TEXT_ENVOY, "[2024-02-29T23:00:00Z] \"GET /items HTTP/2\" 503 UF", "method", "GET" },
        { TEXT_NGINX, "10.1.2.3 - - [29/Feb/2024:23:00:00 +0000] \"GET /items HTTP/2\" 503 2",
          "remote_addr", "10.1.2.3" },
        { TEXT_LOGFMT, "order=51 tenant=one msg=stopped time=2024-02-29T23:00:00Z level=error",
          "order", "51" },
        { TEXT_ZEROLOG, "2024-02-29T23:00:00Z ERR api.go:28 > stopped order=51 tenant=one",
          "caller", "api.go:28" },
    };
    uint64_t expected = 0;
    CHECK(rfc3339_parse("2024-02-29T23:00:00Z", 20, &expected));
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();
    for (size_t i = 0; i < _Countof(cases); i++) {
        const char *line = cases[i].line;
        bool raw = cases[i].mode == TEXT_NGINX || cases[i].mode == TEXT_ENVOY;
        for (uint32_t cap = 0; cap <= 1; cap++) {
            arena_reset(a);
            parsed_line pl = { 0 };
            cfg.max_fields = cap;
            CHECK(text_parse(cases[i].mode, a, &cfg, line, strlen(line), &pl));
            CHECK(pl.matched && pl.has_ts && pl.severity == LOG_SEV_ERROR);
            CHECK_U64(pl.ts_ns, expected);
            CHECK_MEM(pl.msg, pl.msg_len, raw ? line : "stopped");
            CHECK(pl.lift_incomplete);
            CHECK_U64(pl.field_count, cap);
            if (cap)
                CHECK(field_is(&pl, cases[i].first_key, cases[i].first_value));
        }
    }
}

static void test_auto_hint_transitions(void)
{
    // Follow one stream, including misses. A hit can keep a broader mode than
    // the one a fresh probe of this line alone would have selected.
    static const struct {
        const char  *line;
        text_mode    mode;
        log_severity sev;
        const char  *msg;
        const char  *key;
        const char  *value;
    } lines[] = {
        { "[2026-12-18T14:31:06Z] \"PATCH /v2 HTTP/2\" 429 -", TEXT_ISTIO,
          LOG_SEV_WARN, nullptr, "method", "PATCH" },
        { "2026/12/18 14:31:07 INFO warming cache shard=7", TEXT_ISTIO,
          LOG_SEV_INFO, "warming cache shard=7", "shard", "7" },
        { "msg=not-enough", TEXT_NONE, LOG_SEV_UNKNOWN, nullptr, nullptr, nullptr },
        { "msg=\"cache hit\" level=debug id=a", TEXT_ISTIO, LOG_SEV_DEBUG, "cache hit", "id", "a" },
        { "2026-12-18T14:31:08Z\twarn\tads\tqueue full\tdepth=9", TEXT_ISTIO,
          LOG_SEV_WARN, "queue full", "scope", "ads" },
        { "[14:31:09.123] TRACE (7 on edge): receiving", TEXT_NODE,
          LOG_SEV_TRACE, "receiving", "process", "7 on edge" },
        { "info: just a sentence", TEXT_NONE, LOG_SEV_UNKNOWN, nullptr, nullptr, nullptr },
        { "OPTIONS /health 204 0.001 ms - -", TEXT_NODE, LOG_SEV_INFO,
          nullptr, "duration_ms", "0.001" },
        { "2026/12/18 14:31:10 ERROR lost leader node=old", TEXT_GO,
          LOG_SEV_ERROR, "lost leader node=old", "node", "old" },
        { "msg=elected level=info node=new", TEXT_GO, LOG_SEV_INFO, "elected", "node", "new" },
        { "10.0.0.1 - - [18/Dec/2026:14:31:11 +0000] \"GET / HTTP/1.1\" 302 0 "
          "\"-\" \"-\" 6 \"api@docker\" \"http://10.0.0.2:80\" 2ms",
          TEXT_ZEROLOG, LOG_SEV_INFO, nullptr, "router", "api@docker" },
        { "10.0.0.1 - - [18/Dec/2026:14:31:12 +0000] \"GET /login HTTP/1.1\" 200 11",
          TEXT_ZEROLOG, LOG_SEV_INFO, nullptr, "path", "/login" },
        { "2026-12-18T14:31:13Z FTL listener stopped port=443", TEXT_ZEROLOG,
          LOG_SEV_FATAL, "listener stopped", "port", "443" },
        { "level=info msg=restarted port=80", TEXT_LOGFMT, LOG_SEV_INFO,
          "restarted", "port", "80" },
        { "msg=still-not-enough", TEXT_NONE, LOG_SEV_UNKNOWN, nullptr, nullptr, nullptr },
    };
    arena            *a    = scratch_arena();
    json_parse_config cfg  = limits();
    text_mode         hint = TEXT_NONE;
    for (size_t i = 0; i < _Countof(lines); i++) {
        const char *line = lines[i].line;
        parsed_line pl = { .msg = line, .msg_len = strlen(line) };
        arena_reset(a);
        text_mode won = text_detect(a, &cfg, line, strlen(line), &pl, hint);
        if (won != lines[i].mode)
            fprintf(stderr, "  hint %d for %s\n", (int)hint, line);
        CHECK_U64(won, lines[i].mode);
        CHECK(pl.matched == (won != TEXT_NONE));
        CHECK_U64(pl.severity, lines[i].sev);
        CHECK_MEM(pl.msg, pl.msg_len, lines[i].msg ? lines[i].msg : line);
        if (lines[i].key)
            CHECK(field_is(&pl, lines[i].key, lines[i].value));
        else
            CHECK(!pl.has_ts && pl.field_count == 0);
        if (won != TEXT_NONE)
            hint = won;
    }
}

static void test_local_clocks_and_console_tags(void)
{
    // None of these clocks includes a zone. Keep CRI time and treat any
    // level-looking words in the message as ordinary text.
    static const struct {
        text_mode    mode;
        const char  *line;
        log_severity sev;
        const char  *msg;
    } cases[] = {
        { TEXT_NATS, "[133] 2024/02/29 23:59:59.999999 [TRC] [ERR] reply",
          LOG_SEV_TRACE, "[ERR] reply" },
        { TEXT_NATS, "[1] 2024/03/01 00:00:00.000000 [WRN] retry\r\n\t[INF] backoff",
          LOG_SEV_WARN, "retry\r\n\t[INF] backoff" },
        { TEXT_NATS, "[1] 2024/03/01 00:00:00.000001 [FTL] no routes",
          LOG_SEV_FATAL, "no routes" },
        { TEXT_REDIS, "9:X 1 Dec 2024 00:00:00.000 . sentinel running",
          LOG_SEV_DEBUG, "sentinel running" },
        { TEXT_REDIS, "77:S 29 Feb 2024 23:59:59.999 # master unavailable\r",
          LOG_SEV_WARN, "master unavailable\r" },
        { TEXT_HAPROXY, "[DIAG] 060/235959 (27) : [ALERT] sample",
          LOG_SEV_DEBUG, "[ALERT] sample" },
        { TEXT_HAPROXY, "[ALERT] 001/000000 (27) : binding failed\n\tport in use",
          LOG_SEV_FATAL, "binding failed\n\tport in use" },
    };
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();
    for (size_t i = 0; i < _Countof(cases); i++) {
        const char *line = cases[i].line;
        parsed_line pl = { 0 };
        arena_reset(a);
        text_mode won = text_detect(a, &cfg, line, strlen(line), &pl, TEXT_GO);
        CHECK_U64(won, cases[i].mode);
        CHECK(pl.matched && !pl.has_ts);
        CHECK_U64(pl.severity, cases[i].sev);
        CHECK_MEM(pl.msg, pl.msg_len, cases[i].msg);
    }
}

static void test_console_near_misses(void)
{
    // Even a remembered parser must validate the complete prefix before
    // assigning the severity or publishing fields.
    static const struct {
        text_mode   mode;
        const char *line;
    } cases[] = {
        { TEXT_NATS, "[] 2024/02/29 23:59:59.123456 [ERR] missing PID" },
        { TEXT_NATS, "[3] 2024/02/29 23:59:59.12345 [INF] short fraction" },
        { TEXT_NATS, "[3] 2024/02/29 24:00:00.123456 [WRN] bad clock" },
        { TEXT_NATS, "[3] 2024/02/29 23:59:59.123456 [PNC] unknown tag" },
        { TEXT_REDIS, "7:X 0 Mar 2024 01:02:03.456 * bad day" },
        { TEXT_REDIS, "7:S 12 May 2024 01:60:03.456 # bad clock" },
        { TEXT_REDIS, "7:M 9 Xxx 2024 01:02:03.456 - bad month" },
        { TEXT_REDIS, "7:C 9 May 2024 01:02:03.45 # short fraction" },
        { TEXT_NODE, "[10:20:30.405] ERROR (7 on worker: unclosed process" },
        { TEXT_NODE, "PATCH /items 42 1.0 ms - 7" },
        { TEXT_NODE, "OPTIONS /items 200 0.02 s - 7" },
        { TEXT_NODE, "\x1b[32mHEAD\x1b[0m /items 200 0.02 ms - " },
        { TEXT_NODE, "GET /items 200 1.0 ms - \r\n\tat handler" },
        { TEXT_KLOG, "E0120 04:32:11.111555 server.go:x] missing line number" },
        { TEXT_KLOG, "W0101 04:32:11.111555 server:23] no file suffix" },
        { TEXT_HAPROXY, "[DIAG] 001/00000 (27) : short clock" },
        { TEXT_HAPROXY, "[DIAG] (worker) : missing numeric PID" },
        { TEXT_ZEROLOG, "\x1b[90m2024-02-29T10:00:00Z\x1b[0m WRNG not a tag" },
        { TEXT_ISTIO, "2024-02-29T10:00:00Z\terror\r\n\tbody starts on next line" },
    };
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();
    for (size_t i = 0; i < _Countof(cases); i++) {
        const char *line = cases[i].line;
        parsed_line pl = run(cases[i].mode, line);
        if (pl.matched)
            fprintf(stderr, "  unexpected match for %s\n", line);
        CHECK(!pl.matched && !pl.has_ts && pl.severity == LOG_SEV_UNKNOWN);
        CHECK(pl.field_count == 0 && !pl.lift_incomplete);
        CHECK_MEM(pl.msg, pl.msg_len, line);
        arena_reset(a);
        pl = (parsed_line){ .msg = line, .msg_len = strlen(line) };
        text_mode won = text_detect(a, &cfg, line, strlen(line), &pl, cases[i].mode);
        if (won != TEXT_NONE)
            fprintf(stderr, "  mode %d claimed %s\n", (int)won, line);
        CHECK(won == TEXT_NONE && !pl.matched && !pl.has_ts);
        CHECK(pl.field_count == 0 && pl.severity == LOG_SEV_UNKNOWN);
        CHECK_MEM(pl.msg, pl.msg_len, line);
    }
}

static void test_varnishncsa_reads_as_nginx(void)
{
    arena *a = scratch_arena();
    json_parse_config cfg = limits();
    parsed_line       pl  = { 0 };

    const char *acc = "127.0.0.1 - - [24/Aug/2026:11:05:30 +0000] "
                      "\"GET http://127.0.0.1/ HTTP/1.1\" 200 896 \"-\" \"Wget\"";
    CHECK(text_detect(a, &cfg, acc, strlen(acc), &pl, TEXT_NONE) == TEXT_NGINX);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "path", "http://127.0.0.1/"));

    memset(&pl, 0, sizeof(pl));
    const char *dbg = "Debug: Version: varnish-9.0.0 revision abc";
    CHECK(text_detect(a, &cfg, dbg, strlen(dbg), &pl, TEXT_NONE) == TEXT_VARNISH);
}

void suite_text(void)
{
    test_run("text/field-limit-keeps-roles", test_field_limit_keeps_roles);
    test_run("text/auto-hint-transitions", test_auto_hint_transitions);
    test_run("text/local-clocks-and-console-tags", test_local_clocks_and_console_tags);
    test_run("text/console-near-misses", test_console_near_misses);
    test_run("text/spring-default-layout", test_spring_default_layout);
    test_run("text/spring-delimiters", test_spring_delimiters);
    test_run("text/spring-changing-headers", test_spring_changing_headers);
    test_run("text/spring-levels", test_spring_levels);
    test_run("text/spring-repeated-timestamp", test_spring_repeated_timestamp);
    test_run("text/literal-names-are-plain", test_literal_names_are_plain);
    test_run("text/spring-single-bracket", test_spring_single_bracket);
    test_run("text/spring-joined-trace", test_spring_joined_trace);
    test_run("text/klog-console", test_klog_console);
    test_run("text/klog-keeps-the-caller", test_klog_keeps_the_caller);
    test_run("text/klog-single-line-crlf", test_klog_single_line_crlf);
    test_run("text/klog-joined-detail", test_klog_joined_detail);
    test_run("text/klog-value-blocks", test_klog_value_blocks);
    test_run("text/slog-reads-as-logfmt", test_slog_text_reads_as_logfmt);
    test_run("text/logrus-reads-as-logfmt", test_logrus_reads_as_logfmt);
    test_run("text/zerolog-console", test_zerolog_console);
    test_run("text/zerolog-joined-detail", test_zerolog_joined_detail);
    test_run("text/traefik-clf-reads-as-nginx", test_traefik_clf_reads_as_nginx);
    test_run("text/haproxy-console", test_haproxy_console);
    test_run("text/haproxy-access-probe", test_haproxy_access_probe);
    test_run("text/haproxy-joined-detail", test_haproxy_joined_detail);
    test_run("text/node-console", test_node_console);
    test_run("text/node-auto-detected", test_node_auto_detected);
    test_run("text/nats-console", test_nats_console);
    test_run("text/redis-console", test_redis_console);
    test_run("text/new-formats-auto-detected", test_new_formats_auto_detected);
    test_run("text/postgres-console", test_postgres_console);
    test_run("text/pgpool-console", test_pgpool_console);
    test_run("text/postgres-joined-parts", test_postgres_joined_parts);
    test_run("text/postgres-detail-pid", test_postgres_detail_pid);
    test_run("text/postgres-longest-prefix", test_postgres_longest_prefix);
    test_run("text/postgres-auto-detected", test_postgres_auto_detected);
    test_run("text/postgres-reads-within-the-line", test_postgres_reads_within_the_line);
    test_run("text/varnish-console", test_varnish_console);
    test_run("text/varnishncsa-reads-as-nginx", test_varnishncsa_reads_as_nginx);
    test_run("text/nextjs-glyph-lines", test_nextjs_glyph_lines);
    test_run("text/nextjs-error-stack", test_nextjs_error_stack);
    test_run("text/nginx-access-log", test_nginx_access_log);
    test_run("text/nginx-byte-counts", test_nginx_byte_counts);
    test_run("text/nginx-unparsed-tail", test_nginx_unparsed_tail);
    test_run("text/nginx-offset-boundaries", test_nginx_offset_boundaries);
    test_run("text/nginx-access-probe", test_nginx_access_probe);
    test_run("text/istio-decline-leaves-no-trace", test_istio_decline_leaves_no_trace);
    test_run("text/logfmt-keys-rank-like-json", test_logfmt_keys_rank_like_json);
    test_run("text/nginx-error-log", test_nginx_error_log);
    test_run("text/nginx-error-joined-detail", test_nginx_error_joined_detail);
    test_run("text/nginx-error-context", test_nginx_error_context);
    test_run("text/nginx-auto-detected", test_nginx_auto_detected);
    test_run("text/auto-detection-probe", test_auto_detection_probe);
    test_run("text/spring-boot2-layout", test_spring_boot2_layout);
    test_run("text/spring-boot35-layout", test_spring_boot35_layout);
    test_run("text/spring-rejects-other-shapes", test_spring_rejects_other_shapes);
    test_run("text/spring-decline-leaves-no-trace", test_spring_decline_leaves_no_trace);
    test_run("text/logfmt", test_logfmt);
    test_run("text/text-outside-the-pairs-stays", test_text_outside_the_pairs_stays);
    test_run("text/no-word-is-lost", test_no_word_is_lost);
    test_run("text/pairs-without-a-role-stay-fields", test_pairs_without_a_role_stay_fields);
    test_run("text/logfmt-indexed-fields", test_logfmt_indexed_fields);
    test_run("text/other-names-in-logfmt", test_other_names_in_logfmt);
    test_run("text/logfmt-role-collisions", test_logfmt_role_collisions);
    test_run("text/logfmt-probe", test_logfmt_probe);
    test_run("text/logfmt-crlf", test_logfmt_crlf);
    test_run("text/logfmt-record-boundaries", test_logfmt_record_boundaries);
    test_run("text/logfmt-malformed-quotes", test_logfmt_malformed_quotes);
    test_run("text/logfmt-changing-layouts", test_logfmt_changing_layouts);
    test_run("text/logfmt-fixed-width-values", test_logfmt_fixed_width_values);
    test_run("text/logfmt-layout-identity", test_logfmt_layout_identity);
    test_run("text/logfmt-verified-scan", test_logfmt_verified_scan);
    test_run("text/logfmt-fixed-width-boundaries", test_logfmt_fixed_width_boundaries);
    test_run("text/logfmt-fixed-width-message", test_logfmt_fixed_width_message);
    test_run("text/logfmt-cached-key-boundaries", test_logfmt_cached_key_boundaries);
    test_run("text/logfmt-first-delimiter", test_logfmt_first_delimiter);
    test_run("text/logfmt-direct-projection", test_logfmt_direct_projection);
    test_run("text/logfmt-leading-message", test_logfmt_leading_message);
    test_run("text/logfmt-scan-capacity", test_logfmt_scan_capacity);
    test_run("text/logfmt-joined-detail", test_logfmt_joined_detail);
    test_run("text/logfmt-long-key", test_logfmt_long_key);
    test_run("text/logfmt-repeated-key", test_logfmt_repeated_key);
    test_run("text/logfmt-a-key-is-a-name", test_logfmt_a_key_is_a_name);
    test_run("text/long-field-cut-on-boundary", test_long_field_is_cut_on_a_boundary);
    test_run("text/logfmt-names-the-pair-the-time-came-from",
             test_logfmt_names_the_pair_the_time_came_from);
    test_run("text/logfmt-says-when-the-fields-are-not-the-whole-line",
             test_logfmt_says_when_the_fields_are_not_the_whole_line);
    test_run("text/logfmt-grafana", test_logfmt_grafana);
    test_run("text/istio-operational", test_istio_operational_line);
    test_run("text/istio-trailing-pairs",
             test_istio_message_excludes_trailing_pairs);
    test_run("text/istio-tag-boundaries", test_istio_tag_boundaries);
    test_run("text/istio-tabs-in-message", test_istio_tabs_inside_the_message);
    test_run("text/istio-no-scope", test_istio_operational_without_scope);
    test_run("text/istio-joined-detail", test_istio_joined_detail);
    test_run("text/istio-go-standard", test_istio_go_standard_line);
    test_run("text/go-std-console", test_go_std_console);
    test_run("text/go-and-istio-crlf-headers", test_go_and_istio_crlf_headers);
    test_run("text/go-std-joined-detail", test_go_std_joined_detail);
    test_run("text/go-std-auto-detected", test_go_std_auto_detected);
    test_run("text/every-voice-after-every-other", test_every_voice_after_every_other);
    test_run("text/envoy-access-log", test_envoy_access_log);
    test_run("text/envoy-projection", test_envoy_projection);
    test_run("text/envoy-severity", test_envoy_severity_from_status);
    test_run("text/envoy-crlf-boundaries", test_envoy_crlf_boundaries);
    test_run("text/envoy-access-timestamps", test_envoy_access_timestamps);
    test_run("text/envoy-own-voice", test_envoy_own_and_bracket_severity);
    test_run("text/envoy-vanilla-order", test_envoy_vanilla_field_order);
    test_run("text/envoy-joined-detail", test_envoy_joined_detail);
    test_run("text/detect-multi-voice", test_detect_locks_the_wider_voice);
    test_run("text/varnish-relay-detected", test_varnish_relay_detected);
    test_run("text/istio-tab-chunk-stays", test_istio_tab_chunk_stays);
    test_run("text/morgan-dash-placeholder", test_morgan_dash_placeholder);
    test_run("text/morgan-crlf-bytes", test_morgan_crlf_bytes);
    test_run("text/zerolog-standalone-crlf", test_zerolog_standalone_crlf);
    test_run("text/logfmt-escapes", test_logfmt_escapes_decode);
    test_run("text/klog-bare-pair", test_klog_bare_pair_value);
    test_run("text/winston-minor-levels", test_winston_minor_levels);
    test_run("text/traefik-unquoted-service", test_traefik_unquoted_service_url);
    test_run("text/mode-name-round-trip", test_mode_names_round_trip);
    test_run("text/istio-both-formats", test_istio_mode_handles_both);
    test_run("text/rejects-other-shapes", test_rejects_other_shapes);
    test_run("text/istio-trailing-tab", test_istio_trailing_tab);
    test_run("text/envoy-needs-request-and-status", test_envoy_needs_a_request_and_a_status);
    test_run("text/envoy-status-shape", test_envoy_status_shape);
    test_run("text/envoy-unfinished-tokens", test_envoy_unfinished_tokens);
    test_run("text/access-literal-backslashes", test_access_literal_backslashes);
    test_run("text/nginx-status-three-digits", test_nginx_status_is_three_digits);
    test_run("text/mode-names", test_mode_names);

    if (g_scratch_ready) {
        arena_free(&g_scratch);
        g_scratch_ready = false;
    }
}
