/* httplog.h -- the HTTP request a log line describes, if it describes one.
 *
 * An access log is a log line like any other by the time it reaches a sink:
 * the parsers have already lifted `method`, `status`, `duration` and the rest
 * into ordinary fields. What is left is deciding that those fields together
 * are a request -- and that is a decision two sinks must not make differently,
 * because a line that is an access log in Cloud Logging and prose in
 * Elasticsearch is two products.
 *
 * So it lives here, once, and both of them ask. What each does with the answer
 * is its own business: Cloud Logging has a native httpRequest, Elasticsearch
 * has ECS's http.*, url.* and client.*, and the two disagree about names,
 * units and types. They do not disagree about what an access log is.
 */
#ifndef LOGAGENT_HTTPLOG_H
#define LOGAGENT_HTTPLOG_H

#include <stdbool.h>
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

/* Borrowed from the record's fields, and so not NUL-terminated. */
typedef struct {
    const char *v;
    uint32_t    len;
} httplog_val;

/* Fills `slot` -- which the caller has zeroed and sized HTTPLOG_COUNT -- from
 * the record's lifted fields, and returns a mask of the field *indices* it
 * took, so a caller can leave them out of wherever it puts the rest rather
 * than saying everything twice.
 *
 * An empty mask means this record is not a request and nothing was taken.
 * The mask is sized from PARSE_MAX_FIELDS, so every field a line can carry
 * can be described by it.
 *
 * Every value is checked before it is believed: a status is three digits
 * beginning 1 to 5, a size and a latency are digits, a method is a short run
 * of capitals. The whole mapping is then gated on a method or a status being
 * present, which is what keeps an application's own `duration=` out of a
 * latency it never meant. */
field_mask httplog_slots(const record *r, httplog_val *slot);

/* Digits to a number, for the slots httplog_slots has already checked are
 * digits. Anything else reads as zero. */
uint64_t httplog_number(const httplog_val *v);

#endif /* LOGAGENT_HTTPLOG_H */
