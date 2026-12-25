#include <string.h>

#include "cri.h"
#include "suites.h"
#include "test.h"

#define TS "2026-08-21T09:00:00.123456789Z"
#define TS_NS ((UINT64_C(1787270400) + 9u * 3600u) * 1000000000u + 123456789u)

static bool parse(const char *line, cri_line *out)
{
    return cri_parse(line, strlen(line), out);
}

static void test_full_line(void)
{
    cri_line c;
    CHECK(parse(TS " stdout F hello world", &c));
    CHECK_U64(c.ts_ns, TS_NS);
    CHECK(c.stream == LOG_STREAM_STDOUT);
    CHECK(!c.partial);
    CHECK_MEM(c.msg, c.msg_len, "hello world");
}

static void test_stderr(void)
{
    cri_line c;
    CHECK(parse(TS " stderr F oh no", &c));
    CHECK(c.stream == LOG_STREAM_STDERR);
    CHECK_MEM(c.msg, c.msg_len, "oh no");
}

static void test_partial(void)
{
    cri_line c;
    CHECK(parse(TS " stdout P first half", &c));
    CHECK(c.partial);
    CHECK_MEM(c.msg, c.msg_len, "first half");
}

static void test_empty_message(void)
{
    cri_line c;

    CHECK(parse(TS " stdout F ", &c));
    CHECK_U64(c.msg_len, 0);

    CHECK(parse(TS " stdout F", &c));
    CHECK_U64(c.msg_len, 0);
}

static void test_tag_attributes(void)
{
    cri_line c;
    CHECK(parse(TS " stdout F,something body", &c));
    CHECK(!c.partial);
    CHECK_MEM(c.msg, c.msg_len, "body");

    CHECK(parse(TS " stdout P,x body", &c));
    CHECK(c.partial);
}

static void test_message_is_preserved_verbatim(void)
{
    cri_line c;

    CHECK(parse(TS " stdout F  leading space kept", &c));
    CHECK_MEM(c.msg, c.msg_len, " leading space kept");

    CHECK(parse(TS " stdout F a\tb \"q\" {json:1}", &c));
    CHECK_MEM(c.msg, c.msg_len, "a\tb \"q\" {json:1}");

    CHECK(parse(TS " stdout F " TS " stderr F nested", &c));
    CHECK_MEM(c.msg, c.msg_len, TS " stderr F nested");
}

static void test_rejects_malformed(void)
{
    cri_line c;
    CHECK(!parse("", &c));
    CHECK(!parse("plain text with no structure", &c));
    CHECK(!parse(TS, &c));
    CHECK(!parse(TS " stdout", &c));
    CHECK(!parse(TS " stdxxx F msg", &c));
    CHECK(!parse(TS " stdou F msg", &c));
    CHECK(!parse(TS " stdoutx F msg", &c));
    CHECK(!parse(TS " stdout X msg", &c));
    CHECK(!parse(TS " stdout Fx msg", &c));
    CHECK(!parse("not-a-time stdout F msg", &c));
    CHECK(!parse("2026-13-01T00:00:00Z stdout F m", &c));
    CHECK(!parse(" stdout F msg", &c));
    CHECK(!parse(TS "  stdout F msg", &c));
}

static void test_does_not_read_past_length(void)
{
    const char *line = TS " stdout F visible" TS " stdout F hidden";
    size_t      stop = strlen(TS " stdout F visible");

    cri_line c;
    CHECK(cri_parse(line, stop, &c));
    CHECK_MEM(c.msg, c.msg_len, "visible");
}

static void test_stream_names(void)
{
    CHECK_STR(log_stream_name(LOG_STREAM_STDOUT), "stdout");
    CHECK_STR(log_stream_name(LOG_STREAM_STDERR), "stderr");
}

static void test_fast_path_lookalikes(void)
{
    cri_line c;

    CHECK(parse(TS " stdout F   padded", &c));
    CHECK_MEM(c.msg, c.msg_len, "  padded");

    CHECK(parse("2026-08-21T10:00:00.1234+01:00 stdout F hi", &c));
    CHECK_U64(c.ts_ns, TS_NS - 123456789u + 123400000u);
    CHECK_MEM(c.msg, c.msg_len, "hi");

    CHECK(!parse("2026-08-21T09:00:00.1234567x9Z stdout F msg", &c));

    CHECK(parse("2026-08-21T10:00:00.123456789+01:00 stderr P hi", &c));
    CHECK_U64(c.ts_ns, TS_NS);
    CHECK(c.stream == LOG_STREAM_STDERR);
    CHECK(c.partial);
    CHECK_MEM(c.msg, c.msg_len, "hi");

    CHECK(parse(TS " stderr P,attr body", &c));
    CHECK(c.stream == LOG_STREAM_STDERR);
    CHECK(c.partial);
    CHECK_MEM(c.msg, c.msg_len, "body");

    CHECK(parse(TS " stdout P x", &c) && c.stream == LOG_STREAM_STDOUT && c.partial);
    CHECK(parse(TS " stderr F x", &c) && c.stream == LOG_STREAM_STDERR && !c.partial);
    CHECK(parse(TS " stderr P x", &c) && c.stream == LOG_STREAM_STDERR && c.partial);
    CHECK(!parse(TS " stdout Q x", &c));
    CHECK(!parse(TS " STDOUT F x", &c));

    CHECK(!parse("2026-08-21 09:00:00.123456789Z stdout F hi", &c));
    CHECK(!parse("2026-08-21 09:00:00.123456789Z stderr P ", &c));
    CHECK(parse("2026-08-21t09:00:00.123456789Z stdout F hi", &c));
    CHECK_MEM(c.msg, c.msg_len, "hi");
}

static void test_fraction_changes(void)
{
    cri_line c;
    CHECK(parse(TS " stdout F one", &c));
    CHECK(parse("2026-08-21T09:00:00.000000001Z stderr P two", &c));
    CHECK_U64(c.ts_ns, TS_NS - 123456788u);
    CHECK(!parse("2026-08-21T09:00:00.00000000aZ stdout F bad", &c));
    CHECK(parse("2026-08-21T09:00:01.000000001Z stdout F three", &c));
    CHECK_U64(c.ts_ns, TS_NS + 876543212u);
    CHECK(parse("2554-07-21T23:34:33.000000000Z stdout F first", &c));
    CHECK(parse("2554-07-21T23:34:33.709551615Z stdout F last", &c));
    CHECK_U64(c.ts_ns, UINT64_MAX);
    CHECK(!parse("2554-07-21T23:34:33.709551616Z stdout F overflow", &c));
    CHECK(parse("1970-01-01T00:00:00.000000000Z stdout F epoch", &c));
    CHECK_U64(c.ts_ns, 0);
}

void suite_cri(void)
{
    test_run("cri/full-line", test_full_line);
    test_run("cri/fraction-changes", test_fraction_changes);
    test_run("cri/fast-path-lookalikes", test_fast_path_lookalikes);
    test_run("cri/stderr", test_stderr);
    test_run("cri/partial", test_partial);
    test_run("cri/empty-message", test_empty_message);
    test_run("cri/tag-attributes", test_tag_attributes);
    test_run("cri/message-verbatim", test_message_is_preserved_verbatim);
    test_run("cri/rejects-malformed", test_rejects_malformed);
    test_run("cri/respects-length", test_does_not_read_past_length);
    test_run("cri/stream-names", test_stream_names);
}
