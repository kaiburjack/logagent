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

typedef struct {
    const char *v;
    uint32_t    len;
} httplog_val;

field_mask httplog_slots(const record *r, httplog_val *slot, bool lift_nulls,
                         uint64_t max_latency_ms);

uint64_t httplog_number(const httplog_val *v);

#endif
