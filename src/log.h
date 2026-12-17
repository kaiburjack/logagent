/* log.h -- the agent's own logging: one JSON object per line on stderr.
 *
 * A token bucket limits the rate: the agent may collect its own stderr, and a
 * failing sink must not turn one bad batch into a flood.
 */
#ifndef LOGAGENT_LOG_H
#define LOGAGENT_LOG_H

#include <stdint.h>

#include "util.h"

typedef enum {
    LOG_ERROR = 0,
    LOG_WARN,
    LOG_INFO,
    LOG_DEBUG,
} log_level;

void      log_set_level(log_level level);
log_level log_get_level(void);
bool      log_level_from_name(const char *name, log_level *out);
const char *log_level_name(log_level level);

LA_PRINTF(2, 3) void log_msg(log_level level, const char *fmt, ...);

/* Messages dropped by the rate limiter since start; main exports it. */
uint64_t log_suppressed_count(void);

/* Messages logged at `level` since start, including those the rate limiter
 * dropped, so the metric shows a flood's real rate. Messages below the active
 * level are not counted. The limiter's notice counts as one warning. */
uint64_t log_said_count(log_level level);

/* Frees the line buffer, for leak-clean shutdowns. */
void log_shutdown(void);

#define log_error(...) log_msg(LOG_ERROR, __VA_ARGS__)
#define log_warn(...)  log_msg(LOG_WARN, __VA_ARGS__)
#define log_info(...)  log_msg(LOG_INFO, __VA_ARGS__)

/* Debug calls sit on hot paths: arguments are evaluated only when enabled. */
#define log_debug(...)                          \
    do {                                        \
        if (log_get_level() >= LOG_DEBUG)       \
            log_msg(LOG_DEBUG, __VA_ARGS__);    \
    } while (0)

#endif /* LOGAGENT_LOG_H */
