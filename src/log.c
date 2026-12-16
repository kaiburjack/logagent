#include "log.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Sustained rate and burst allowance for the agent's own logging. */
static constexpr unsigned LOG_RATE_PER_SEC = 100u;
static constexpr unsigned LOG_BURST        = 200u;
/* A single line never grows past this; anything longer is truncated. */
static constexpr unsigned LOG_LINE_MAX = 8192u;

static struct {
    log_level level;
    uint64_t  tokens;
    uint64_t  last_refill_ms;
    uint64_t  suppressed;       /* dropped since the last emitted summary */
    uint64_t  suppressed_total;
    uint64_t  said[LOG_DEBUG + 1]; /* log_said_count() */
    buf       line;
} g_log = {
    .level          = LOG_INFO,
    .tokens         = LOG_BURST,
    .last_refill_ms = 0,
    .suppressed     = 0,
    .suppressed_total = 0,
    .line           = { nullptr, 0, 0 },
};

void log_set_level(log_level level)
{
    g_log.level = level;
}

log_level log_get_level(void)
{
    return g_log.level;
}

const char *log_level_name(log_level level)
{
    switch (level) {
    case LOG_ERROR: return "error";
    case LOG_WARN:  return "warn";
    case LOG_INFO:  return "info";
    case LOG_DEBUG: return "debug";
    }
    return "info";
}

bool log_level_from_name(const char *name, log_level *out)
{
    if (strcmp(name, "error") == 0)      *out = LOG_ERROR;
    else if (strcmp(name, "warn") == 0)  *out = LOG_WARN;
    else if (strcmp(name, "info") == 0)  *out = LOG_INFO;
    else if (strcmp(name, "debug") == 0) *out = LOG_DEBUG;
    else return false;
    return true;
}

uint64_t log_suppressed_count(void)
{
    return g_log.suppressed_total;
}

uint64_t log_said_count(log_level level)
{
    return (size_t)level < _Countof(g_log.said) ? g_log.said[level] : 0;
}

static bool take_token(uint64_t now_ms)
{
    if (g_log.last_refill_ms == 0)
        g_log.last_refill_ms = now_ms;

    uint64_t elapsed = now_ms - g_log.last_refill_ms;
    if (elapsed > 0) {
        uint64_t add = elapsed * LOG_RATE_PER_SEC / 1000u;
        if (add > 0) {
            g_log.tokens         = LA_MIN(g_log.tokens + add, (uint64_t)LOG_BURST);
            g_log.last_refill_ms = now_ms;
        }
    }
    if (g_log.tokens == 0)
        return false;
    g_log.tokens--;
    return true;
}

/* Writes the buffer out as one line. Short writes on a blocking stderr are
 * possible but rare; a partial log line is not worth retrying forever. */
static void emit(buf *b)
{
    if (buf_putc(b, '\n') != 0)
        return;
    ssize_t rc = write(STDERR_FILENO, b->p, b->len);
    (void)rc;
}

static int start_line(buf *b, log_level level, uint64_t now_real)
{
    char ts[40];
    size_t tslen = rfc3339_format_local(now_real, ts, sizeof(ts));

    buf_reset(b);
    if (buf_puts(b, "{\"ts\":\"") != 0)
        return -1;
    if (buf_append(b, ts, tslen) != 0)
        return -1;
    if (buf_puts(b, "\",\"level\":\"") != 0)
        return -1;
    if (buf_puts(b, log_level_name(level)) != 0)
        return -1;
    if (buf_puts(b, "\",\"msg\":\"") != 0)
        return -1;
    return 0;
}

void log_msg(log_level level, const char *fmt, ...)
{
    if (level > g_log.level)
        return;
    if ((size_t)level < _Countof(g_log.said))
        g_log.said[level]++;

    uint64_t now_ms = now_mono_ms();
    if (!take_token(now_ms)) {
        g_log.suppressed++;
        g_log.suppressed_total++;
        return;
    }

    uint64_t now_real = now_real_ns();

    /* Announce anything the limiter ate before the message that got through,
     * so a flood leaves an honest trace rather than a silent gap. */
    if (g_log.suppressed > 0) {
        uint64_t n = g_log.suppressed;
        if (start_line(&g_log.line, LOG_WARN, now_real) == 0) {
            char note[96];
            int  len = snprintf(note, sizeof(note),
                                "log rate limit exceeded, suppressed %llu message(s)",
                                (unsigned long long)n);
            if (len > 0)
                (void)buf_append_json_escaped(&g_log.line, note, (size_t)len);
            if (buf_puts(&g_log.line, "\"}") == 0) {
                emit(&g_log.line);
                /* A line in the log like any other the agent said. */
                g_log.said[LOG_WARN]++;
                /* Cleared here and not a line earlier: building the notice
                 * can fail on a failed allocation, and a count zeroed for a
                 * line that never reached stderr is the silent gap this
                 * exists to prevent. What arrived while it was being built
                 * stays counted for the next one. */
                g_log.suppressed -= n;
            }
        }
    }

    char    msg[LOG_LINE_MAX];
    va_list ap;
    va_start(ap, fmt);
    int len = vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (len < 0)
        return;
    size_t mlen = (size_t)len < sizeof(msg) ? (size_t)len : sizeof(msg) - 1;

    if (start_line(&g_log.line, level, now_real) != 0)
        return;
    if (buf_append_json_escaped(&g_log.line, msg, mlen) != 0)
        return;
    if (buf_puts(&g_log.line, "\"}") != 0)
        return;
    emit(&g_log.line);

    /* Keep one long message from pinning memory for the process lifetime. */
    if (g_log.line.cap > LOG_LINE_MAX * 2)
        buf_free(&g_log.line);
}

void log_shutdown(void)
{
    buf_free(&g_log.line);
}
