/* httplog.h -- the HTTP request a log line describes, if any.
 *
 * The parsers lift `method`, `status`, `duration` and the like into ordinary
 * fields. Whether those fields form a request is decided here, once, so Cloud
 * Logging (httpRequest) and Elasticsearch (ECS http.*, url.*, client.*) agree
 * on what an access log is. Each maps the result its own way.
 */
#ifndef LOGAGENT_HTTPLOG_H
#define LOGAGENT_HTTPLOG_H

#include <stddef.h>
#include <stdint.h>

#include "parse.h"
#include "record.h"

enum {
    HTTPLOG_METHOD,
    HTTPLOG_URL,
    HTTPLOG_PROTOCOL,
    HTTPLOG_STATUS,
    HTTPLOG_REQ_SIZE,
    HTTPLOG_RESP_SIZE,
    HTTPLOG_LATENCY_MS,
    HTTPLOG_UA,
    HTTPLOG_REMOTE_IP,
    HTTPLOG_REFERER,
    HTTPLOG_COUNT
};

/* Borrowed from the record's fields, so not NUL-terminated. */
typedef struct {
    const char *v;
    uint32_t    len;
} httplog_val;

/* Fills `slot` (zeroed by the caller, HTTPLOG_COUNT long) from the record's
 * fields and returns a mask of the field *indices* it took, so the caller can
 * leave them out of the rest. An empty mask means not a request: nothing was
 * taken and the slots stay zero. The mask covers PARSE_MAX_FIELDS.
 *
 * Each value is validated: a status is three digits starting 1 to 5, sizes
 * and latency are digits, a method is a short run of capitals. A request
 * needs a method or a status, so an application's own `duration=` is not
 * taken as a latency. */
field_mask httplog_slots(const record *r, httplog_val *slot);

/* Digits to a number, for slots httplog_slots() checked are digits. An empty
 * slot reads as zero. */
uint64_t httplog_number(const httplog_val *v);

#endif /* LOGAGENT_HTTPLOG_H */
