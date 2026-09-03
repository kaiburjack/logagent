/* The CRI log format, which every line the kubelet writes arrives in:
 *
 *   2026-08-22T09:00:00.000000000Z stdout F the message
 *
 * First in the chain and therefore first here. A container that writes a
 * partial line, a NUL, or nothing at all still produces bytes that this
 * function has to take a position on.
 *
 * cri_parse settles the shape the runtime actually writes with a few compares
 * at fixed offsets, ahead of a general parse that stands for everything else
 * -- an offset zone, a tag carrying attributes, a hand-written line. Two paths
 * answering one question is the shape a differential test is for, so the
 * reference below splits the fields again, independently, from the format as
 * cri.h documents it. It shares only rfc3339_parse, which is not what is
 * under test: both paths call it on the same bytes, and the question here is
 * whether they agree about where the fields are.
 */
#include <string.h>

#include "cri.h"
#include "fuzz.h"
#include "util.h"

/* The format, read straight: the timestamp up to the first space, then the
 * stream, then the tag, then everything after the space that follows it. */
static bool cri_ref(const char *s, size_t n, cri_line *out)
{
    const char *end = s + n;

    const char *sp1 = memchr(s, ' ', n);
    if (!sp1)
        return false;
    if (!rfc3339_parse(s, (size_t)(sp1 - s), &out->ts_ns))
        return false;

    const char *stream = sp1 + 1;
    const char *sp2    = memchr(stream, ' ', (size_t)(end - stream));
    if (!sp2)
        return false;
    size_t slen = (size_t)(sp2 - stream);
    if (slen == 6 && memcmp(stream, "stdout", 6) == 0)
        out->stream = LOG_STREAM_STDOUT;
    else if (slen == 6 && memcmp(stream, "stderr", 6) == 0)
        out->stream = LOG_STREAM_STDERR;
    else
        return false;

    const char *tag = sp2 + 1;
    const char *sp3 = memchr(tag, ' ', (size_t)(end - tag));
    size_t      tlen = (size_t)((sp3 ? sp3 : end) - tag);
    if (tlen == 0)
        return false;
    if (tag[0] == 'F')
        out->partial = false;
    else if (tag[0] == 'P')
        out->partial = true;
    else
        return false;
    /* A comma-separated list whose first element is the indicator: "F" and
     * "F,attr" are both a full line, "Fx" is not a tag at all. */
    if (tlen > 1 && tag[1] != ',')
        return false;

    out->msg     = sp3 ? sp3 + 1 : end;
    out->msg_len = sp3 ? (size_t)(end - (sp3 + 1)) : 0;
    return true;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const char *base = (const char *)data;

    cri_line out;
    bool     got = cri_parse(base, size, &out);

    cri_line want = { 0 };
    bool     ref  = cri_ref(base, size, &want);

    FUZZ_ASSERT(got == ref, "cri_parse and the format disagree about whether this is a line");
    if (got && ref) {
        FUZZ_ASSERT(out.ts_ns == want.ts_ns, "the two readings disagree about the timestamp");
        FUZZ_ASSERT(out.stream == want.stream, "the two readings disagree about the stream");
        FUZZ_ASSERT(out.partial == want.partial, "the two readings disagree about the tag");
        FUZZ_ASSERT(out.msg_len == want.msg_len,
                    "the two readings disagree about how long the message is");
        FUZZ_ASSERT(out.msg == want.msg, "the two readings disagree about where the message starts");
    }

    if (got) {
        sink_u64(out.ts_ns);
        sink_bool(out.partial);
        sink_bytes(&out.stream, sizeof(out.stream));
        /* The message must point inside what we passed in, and must not run
         * past its end: it is a view, and the tailer will read exactly this
         * many bytes from it. */
        if (out.msg) {
            FUZZ_ASSERT(out.msg >= base && out.msg + out.msg_len <= base + size,
                        "cri_parse returned a message view outside its input");
            sink_bytes(out.msg, out.msg_len);
        }
    }
    return 0;
}
