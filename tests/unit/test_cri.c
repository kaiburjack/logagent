#include <string.h>

#include "cri.h"
#include "suites.h"
#include "test.h"

#define TS "2026-08-21T09:00:00.123456789Z"
/* 2026-08-21T00:00:00Z is 1787270400; the line above is nine hours later. */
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

    /* With the trailing space containerd writes for an empty line. */
    CHECK(parse(TS " stdout F ", &c));
    CHECK_U64(c.msg_len, 0);

    /* And without it, which some writers produce. */
    CHECK(parse(TS " stdout F", &c));
    CHECK_U64(c.msg_len, 0);
}

static void test_tag_attributes(void)
{
    cri_line c;
    /* The tag is formally a comma-separated list led by the P/F indicator. */
    CHECK(parse(TS " stdout F,something body", &c));
    CHECK(!c.partial);
    CHECK_MEM(c.msg, c.msg_len, "body");

    CHECK(parse(TS " stdout P,x body", &c));
    CHECK(c.partial);
}

static void test_message_is_preserved_verbatim(void)
{
    cri_line c;

    /* Interior spaces, tabs and quotes belong to the message. */
    CHECK(parse(TS " stdout F  leading space kept", &c));
    CHECK_MEM(c.msg, c.msg_len, " leading space kept");

    CHECK(parse(TS " stdout F a\tb \"q\" {json:1}", &c));
    CHECK_MEM(c.msg, c.msg_len, "a\tb \"q\" {json:1}");

    /* A message that looks like another CRI line must not be re-parsed. */
    CHECK(parse(TS " stdout F " TS " stderr F nested", &c));
    CHECK_MEM(c.msg, c.msg_len, TS " stderr F nested");
}

static void test_rejects_malformed(void)
{
    cri_line c;
    CHECK(!parse("", &c));
    CHECK(!parse("plain text with no structure", &c));
    CHECK(!parse(TS, &c));                            /* timestamp only */
    CHECK(!parse(TS " stdout", &c));                  /* no tag */
    CHECK(!parse(TS " stdxxx F msg", &c));            /* unknown stream */
    CHECK(!parse(TS " stdou F msg", &c));             /* truncated stream */
    CHECK(!parse(TS " stdoutx F msg", &c));           /* extended stream */
    CHECK(!parse(TS " stdout X msg", &c));            /* unknown tag */
    CHECK(!parse(TS " stdout Fx msg", &c));           /* tag not comma-delimited */
    CHECK(!parse("not-a-time stdout F msg", &c));     /* bad timestamp */
    CHECK(!parse("2026-13-01T00:00:00Z stdout F m", &c));
    CHECK(!parse(" stdout F msg", &c));               /* empty timestamp */
    CHECK(!parse(TS "  stdout F msg", &c));           /* double space: empty stream */
}

static void test_does_not_read_past_length(void)
{
    /* The tailer hands over a slice of a larger buffer, so the parser must
     * respect the length and never run to a NUL. */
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
    /* The runtime's exact shape is settled at fixed offsets. These are the
     * lines that look like it at those offsets and are not, or that are it
     * and carry something the offsets do not see, and each must get the
     * general parse's answer. */
    cri_line c;

    /* Three spaces after the tag: two of them are the message's. */
    CHECK(parse(TS " stdout F   padded", &c));
    CHECK_MEM(c.msg, c.msg_len, "  padded");

    /* A thirty-byte stamp with a zone offset is still a stamp, taken with
     * the offset applied. */
    CHECK(parse("2026-08-21T10:00:00.1234+01:00 stdout F hi", &c));
    CHECK_U64(c.ts_ns, TS_NS - 123456789u + 123400000u);
    CHECK_MEM(c.msg, c.msg_len, "hi");

    /* A thirty-byte stamp that is not one: refused, not read as the general
     * shape either. */
    CHECK(!parse("2026-08-21T09:00:00.1234567x9Z stdout F msg", &c));

    /* The nanosecond stamp with an offset is thirty-five bytes, so the fixed
     * offsets do not fit it and the general parse reads it. */
    CHECK(parse("2026-08-21T10:00:00.123456789+01:00 stderr P hi", &c));
    CHECK_U64(c.ts_ns, TS_NS);
    CHECK(c.stream == LOG_STREAM_STDERR);
    CHECK(c.partial);
    CHECK_MEM(c.msg, c.msg_len, "hi");

    /* The tag with attributes, which the fixed shape does not cover. */
    CHECK(parse(TS " stderr P,attr body", &c));
    CHECK(c.stream == LOG_STREAM_STDERR);
    CHECK(c.partial);
    CHECK_MEM(c.msg, c.msg_len, "body");

    /* The fixed shape exactly, at every stream and tag. */
    CHECK(parse(TS " stdout P x", &c) && c.stream == LOG_STREAM_STDOUT && c.partial);
    CHECK(parse(TS " stderr F x", &c) && c.stream == LOG_STREAM_STDERR && !c.partial);
    CHECK(parse(TS " stderr P x", &c) && c.stream == LOG_STREAM_STDERR && c.partial);
    CHECK(!parse(TS " stdout Q x", &c));
    CHECK(!parse(TS " STDOUT F x", &c));

    /* A space where the T belongs. rfc3339_parse takes a space between the
     * date and the time -- a separator the JSON payloads want -- so the first
     * thirty bytes still read as a stamp, and the fixed offsets still line up.
     * But this format's fields are separated by spaces, so the general parse
     * splits at that one and refuses the line. Both answers cannot be right:
     * the fast path asks for the T so that this goes to the general parse,
     * which refuses it, and the line ships as the raw bytes it is. Found by
     * the differential in tests/fuzz/fuzz_cri.c. */
    CHECK(!parse("2026-08-21 09:00:00.123456789Z stdout F hi", &c));
    CHECK(!parse("2026-08-21 09:00:00.123456789Z stderr P ", &c));
    /* A lowercase t is not the runtime's shape either, and the general parse
     * is what answers -- and it accepts, because rfc3339_parse does and there
     * is no earlier space to split on. */
    CHECK(parse("2026-08-21t09:00:00.123456789Z stdout F hi", &c));
    CHECK_MEM(c.msg, c.msg_len, "hi");
}

void suite_cri(void)
{
    test_run("cri/full-line", test_full_line);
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
