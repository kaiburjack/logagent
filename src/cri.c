#include "cri.h"

#include <string.h>

#include "util.h"

const char *log_stream_name(log_stream stream)
{
    return stream == LOG_STREAM_STDERR ? "stderr" : "stdout";
}

// Keep the runtime's validated UTC second separate from the application
// timestamps interleaved with these lines. Only cache nine-digit fractions.
static bool cri_timestamp(const char *s, uint64_t *out)
{
    static char     prefix[20];
    static uint64_t base;
    uint32_t        first;
    unsigned        last = (unsigned)(s[28] - '0');
    if (s[29] != 'Z' || last >= 10 || !swar_digits8(s + 20, &first))
        return rfc3339_parse(s, 30, out);

    uint32_t frac = first * 10 + last;
    // The caller checked the T and dot, so the initial zero prefix cannot match.
    if (memcmp(s, prefix, sizeof(prefix)) == 0) {
        *out = base + frac;
        return *out >= base;
    }
    if (!rfc3339_parse(s, 30, out))
        return false;
    memcpy(prefix, s, sizeof(prefix));
    base = *out - frac;
    return true;
}

bool cri_parse(const char *line, size_t len, cri_line *out)
{
    const char *end = line + len;

    if (len >= 39 && line[10] == 'T' && line[19] == '.' && line[30] == ' ' &&
        (len == 39 || line[39] == ' ')) {
        const char *st = line + 31;
        if (memcmp(st, "stdout F", 8) == 0 || memcmp(st, "stderr F", 8) == 0 ||
            memcmp(st, "stdout P", 8) == 0 || memcmp(st, "stderr P", 8) == 0) {
            uint64_t ts_ns;
            if (cri_timestamp(line, &ts_ns)) {
                out->ts_ns   = ts_ns;
                out->stream  = st[3] == 'o' ? LOG_STREAM_STDOUT : LOG_STREAM_STDERR;
                out->partial = st[7] == 'P';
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

    if (tag_end - tag_start > 1 && tag_start[1] != ',')
        return false;

    out->ts_ns   = ts_ns;
    out->stream  = stream;
    out->partial = partial;
    out->msg     = sp3 ? sp3 + 1 : end;
    out->msg_len = sp3 ? (size_t)(end - (sp3 + 1)) : 0;
    return true;
}
