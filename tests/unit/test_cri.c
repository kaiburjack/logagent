#include <string.h>

#include "cri.h"
#include "suites.h"
#include "test.h"

#define TS "2026-08-21T09:00:00.123456789Z"
/* 2026-08-21T00:00:00Z is 1787270400 s after the epoch. TS is nine hours
 * later. */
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

    /* An empty message with the trailing space that containerd writes. */
    CHECK(parse(TS " stdout F ", &c));
    CHECK_U64(c.msg_len, 0);

    /* An empty message without the trailing space. Some writers produce
     * this. */
    CHECK(parse(TS " stdout F", &c));
    CHECK_U64(c.msg_len, 0);
}

static void test_tag_attributes(void)
{
    cri_line c;
    /* The tag is a comma-separated list. Its first item is P or F. */
    CHECK(parse(TS " stdout F,something body", &c));
    CHECK(!c.partial);
    CHECK_MEM(c.msg, c.msg_len, "body");

    CHECK(parse(TS " stdout P,x body", &c));
    CHECK(c.partial);
}

static void test_message_is_preserved_verbatim(void)
{
    cri_line c;

    /* Spaces, tabs and quotes in the message are kept, leading spaces
     * too. */
    CHECK(parse(TS " stdout F  leading space kept", &c));
    CHECK_MEM(c.msg, c.msg_len, " leading space kept");

    CHECK(parse(TS " stdout F a\tb \"q\" {json:1}", &c));
    CHECK_MEM(c.msg, c.msg_len, "a\tb \"q\" {json:1}");

    /* A message that looks like a CRI line is not parsed again. */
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
    CHECK(!parse(TS " stdou F msg", &c));             /* stream name too short */
    CHECK(!parse(TS " stdoutx F msg", &c));           /* stream name too long */
    CHECK(!parse(TS " stdout X msg", &c));            /* unknown tag */
    CHECK(!parse(TS " stdout Fx msg", &c));           /* no comma after the tag */
    CHECK(!parse("not-a-time stdout F msg", &c));     /* bad timestamp */
    CHECK(!parse("2026-13-01T00:00:00Z stdout F m", &c));
    CHECK(!parse(" stdout F msg", &c));               /* empty timestamp */
    CHECK(!parse(TS "  stdout F msg", &c));           /* two spaces, empty stream */
}

static void test_does_not_read_past_length(void)
{
    /* Checks that the parser reads only `len` bytes and does not look for a
     * NUL, because the tailer passes a slice of a larger buffer. */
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
    /* Checks that the fast path and the general parse give the same result.
     * The fast path recognizes the runtime's usual line by bytes at fixed
     * offsets. These lines match at those offsets but have another shape, or
     * have that shape with something the offset checks do not see. */
    cri_line c;

    /* Three spaces after the tag. The last two belong to the message. */
    CHECK(parse(TS " stdout F   padded", &c));
    CHECK_MEM(c.msg, c.msg_len, "  padded");

    /* A 30-byte timestamp with a zone offset is valid. The offset is
     * applied. */
    CHECK(parse("2026-08-21T10:00:00.1234+01:00 stdout F hi", &c));
    CHECK_U64(c.ts_ns, TS_NS - 123456789u + 123400000u);
    CHECK_MEM(c.msg, c.msg_len, "hi");

    /* A 30-byte field that is not a valid timestamp. The general parse
     * rejects it too. */
    CHECK(!parse("2026-08-21T09:00:00.1234567x9Z stdout F msg", &c));

    /* A nanosecond timestamp with a zone offset is 35 bytes long. The fixed
     * offsets do not match it, so the general parse handles it. */
    CHECK(parse("2026-08-21T10:00:00.123456789+01:00 stderr P hi", &c));
    CHECK_U64(c.ts_ns, TS_NS);
    CHECK(c.stream == LOG_STREAM_STDERR);
    CHECK(c.partial);
    CHECK_MEM(c.msg, c.msg_len, "hi");

    /* A tag with attributes. The fast path does not handle it. */
    CHECK(parse(TS " stderr P,attr body", &c));
    CHECK(c.stream == LOG_STREAM_STDERR);
    CHECK(c.partial);
    CHECK_MEM(c.msg, c.msg_len, "body");

    /* The fast-path shape with each stream and tag, and two lines in that
     * shape with an invalid tag or stream. */
    CHECK(parse(TS " stdout P x", &c) && c.stream == LOG_STREAM_STDOUT && c.partial);
    CHECK(parse(TS " stderr F x", &c) && c.stream == LOG_STREAM_STDERR && !c.partial);
    CHECK(parse(TS " stderr P x", &c) && c.stream == LOG_STREAM_STDERR && c.partial);
    CHECK(!parse(TS " stdout Q x", &c));
    CHECK(!parse(TS " STDOUT F x", &c));

    /* A space in place of the T. rfc3339_parse accepts a space between the
     * date and the time, because JSON payloads use that separator. So the
     * first 30 bytes parse as a timestamp and the fixed offsets match. But CRI
     * fields are separated by spaces, so the general parse splits the line at
     * that space and rejects it. The two paths must agree. The fast path
     * requires the T, so this line goes to the general parse, which rejects
     * it, and the line is shipped as raw bytes. The differential fuzz target
     * in tests/fuzz/fuzz_cri.c found this case. */
    CHECK(!parse("2026-08-21 09:00:00.123456789Z stdout F hi", &c));
    CHECK(!parse("2026-08-21 09:00:00.123456789Z stderr P ", &c));
    /* A lowercase t does not match the fast path either, so the general
     * parse handles it. The general parse accepts it, because rfc3339_parse
     * accepts a lowercase t and there is no earlier space to split on. */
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
