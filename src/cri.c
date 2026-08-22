#include "cri.h"

#include <string.h>

#include "util.h"

const char *log_stream_name(log_stream stream)
{
    return stream == LOG_STREAM_STDERR ? "stderr" : "stdout";
}

bool cri_parse(const char *line, size_t len, cri_line *out)
{
    const char *end = line + len;

    const char *sp1 = memchr(line, ' ', len);
    if (!sp1)
        return false;

    uint64_t ts_ns;
    if (!rfc3339_parse(line, (size_t)(sp1 - line), &ts_ns))
        return false;

    const char *stream_start = sp1 + 1;
    const char *sp2          = memchr(stream_start, ' ', (size_t)(end - stream_start));
    if (!sp2)
        return false;

    log_stream stream;
    size_t     stream_len = (size_t)(sp2 - stream_start);
    if (stream_len == 6 && memcmp(stream_start, "stdout", 6) == 0)
        stream = LOG_STREAM_STDOUT;
    else if (stream_len == 6 && memcmp(stream_start, "stderr", 6) == 0)
        stream = LOG_STREAM_STDERR;
    else
        return false;

    /* The message may be empty, in which case there is no space after the tag
     * and the tag runs to the end of the line. */
    const char *tag_start = sp2 + 1;
    const char *sp3       = memchr(tag_start, ' ', (size_t)(end - tag_start));
    const char *tag_end   = sp3 ? sp3 : end;
    if (tag_end == tag_start)
        return false;

    bool partial;
    if (tag_start[0] == 'F')
        partial = false;
    else if (tag_start[0] == 'P')
        partial = true;
    else
        return false;

    /* The tag is a comma-separated list whose first element is the indicator,
     * so "F" and "F,attr" are both valid but "Fx" is not. */
    if (tag_end - tag_start > 1 && tag_start[1] != ',')
        return false;

    out->ts_ns   = ts_ns;
    out->stream  = stream;
    out->partial = partial;
    out->msg     = sp3 ? sp3 + 1 : end;
    out->msg_len = sp3 ? (size_t)(end - (sp3 + 1)) : 0;
    return true;
}
