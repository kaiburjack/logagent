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

    /* The shape the runtime writes is fixed: a nanosecond timestamp in UTC,
     * thirty bytes, then " stdout F " or one of its three siblings, then the
     * message. That is every line of every file this reads, so it is settled
     * by a few compares at known offsets and one word compare for the stream
     * and tag together, ahead of the general parse below, which stands for
     * the rest: an offset zone, a tag carrying attributes, a hand-written
     * line. A space at byte thirty is not taken on trust -- the timestamp is
     * parsed in full, and a refusal falls through to the general parse, which
     * gives its own answer.
     *
     * The 'T' is checked because rfc3339_parse also accepts a space between
     * the date and the time, which is a separator the JSON payloads want and
     * this format cannot have: with a space there the first thirty bytes
     * still parse as a timestamp, so the fast path accepted a line whose
     * fields the general parse splits at the earlier space and refuses. Two
     * answers for one line, decided by whether the rest of it happened to sit
     * at these offsets. Anything but 'T' goes to the general parse, which
     * settles it either way. */
    if (len >= 39 && line[10] == 'T' && line[19] == '.' && line[30] == ' ' &&
        line[37] == ' ' && (len == 39 || line[39] == ' ')) {
        const char *st = line + 31;
        bool        stdout_f = memcmp(st, "stdout F", 8) == 0;
        bool        stderr_f = memcmp(st, "stderr F", 8) == 0;
        bool        stdout_p = memcmp(st, "stdout P", 8) == 0;
        bool        stderr_p = memcmp(st, "stderr P", 8) == 0;
        if (stdout_f || stderr_f || stdout_p || stderr_p) {
            uint64_t ts_ns;
            if (rfc3339_parse(line, 30, &ts_ns)) {
                out->ts_ns   = ts_ns;
                out->stream  = (stdout_f || stdout_p) ? LOG_STREAM_STDOUT : LOG_STREAM_STDERR;
                out->partial = stdout_p || stderr_p;
                out->msg     = len == 39 ? end : line + 40;
                out->msg_len = len == 39 ? 0 : len - 40;
                return true;
            }
        }
    }

    const char *sp1 = mem_find(line, ' ', len);
    if (!sp1)
        return false;

    uint64_t ts_ns;
    if (!rfc3339_parse(line, (size_t)(sp1 - line), &ts_ns))
        return false;

    const char *stream_start = sp1 + 1;
    const char *sp2          = mem_find(stream_start, ' ', (size_t)(end - stream_start));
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
    const char *sp3       = mem_find(tag_start, ' ', (size_t)(end - tag_start));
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
