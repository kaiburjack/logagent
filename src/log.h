/* log.h -- the agent's own logging.
 *
 * Output is one JSON object per line on stderr. Two things drive the design:
 * the agent's own stderr is a container log that the agent may itself collect,
 * so a logging loop has to be impossible; and a failing sink must not be able
 * to turn one bad batch into a flood. Hence the token bucket.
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

/* Messages dropped by the rate limiter since start. Exposed as a metric by
 * main so that a suppressed flood is still visible from outside. */
uint64_t log_suppressed_count(void);

/* Messages said at a level since start, those the rate limiter dropped
 * included: an agent that is failing says so at a rate, and the limiter
 * would otherwise make every flood look like a hundred a second. A message
 * below the level in force is not said and not counted, nor is the
 * limiter's own notice of what it dropped. */
uint64_t log_said_count(log_level level);

/* Releases the internal line buffer. Only useful for leak-clean shutdowns. */
void log_shutdown(void);

#define log_error(...) log_msg(LOG_ERROR, __VA_ARGS__)
#define log_warn(...)  log_msg(LOG_WARN, __VA_ARGS__)
#define log_info(...)  log_msg(LOG_INFO, __VA_ARGS__)

/* Debug messages sit on hot paths, so keep the arguments unevaluated unless
 * the level is actually enabled. */
#define log_debug(...)                          \
    do {                                        \
        if (log_get_level() >= LOG_DEBUG)       \
            log_msg(LOG_DEBUG, __VA_ARGS__);    \
    } while (0)

#endif /* LOGAGENT_LOG_H */
