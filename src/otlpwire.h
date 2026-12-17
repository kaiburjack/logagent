#ifndef LOGAGENT_OTLPWIRE_H
#define LOGAGENT_OTLPWIRE_H

#include <stddef.h>
#include <stdint.h>

#include "record.h"
#include "util.h"

static constexpr int OTLP_F_RESOURCE_LOGS = 1;

static constexpr int OTLP_F_RESOURCE   = 1;
static constexpr int OTLP_F_SCOPE_LOGS = 2;

static constexpr int OTLP_F_RESOURCE_ATTRIBUTES = 1;

static constexpr int OTLP_F_SCOPE       = 1;
static constexpr int OTLP_F_LOG_RECORDS = 2;

static constexpr int OTLP_F_SCOPE_NAME    = 1;
static constexpr int OTLP_F_SCOPE_VERSION = 2;

static constexpr int OTLP_F_TIME_UNIX_NANO  = 1;
static constexpr int OTLP_F_SEVERITY_NUMBER = 2;
static constexpr int OTLP_F_SEVERITY_TEXT   = 3;
static constexpr int OTLP_F_BODY            = 5;
static constexpr int OTLP_F_ATTRIBUTES      = 6;
static constexpr int OTLP_F_FLAGS           = 8;
static constexpr int OTLP_F_TRACE_ID        = 9;
static constexpr int OTLP_F_SPAN_ID         = 10;

static constexpr int OTLP_F_STRING_VALUE = 1;

static constexpr int OTLP_F_KEY   = 1;
static constexpr int OTLP_F_VALUE = 2;

static constexpr int OTLP_SEVERITY_UNSPECIFIED = 0;
static constexpr int OTLP_SEVERITY_TRACE       = 1;
static constexpr int OTLP_SEVERITY_DEBUG       = 5;
static constexpr int OTLP_SEVERITY_INFO        = 9;
static constexpr int OTLP_SEVERITY_INFO2       = 10;
static constexpr int OTLP_SEVERITY_WARN        = 13;
static constexpr int OTLP_SEVERITY_ERROR       = 17;
static constexpr int OTLP_SEVERITY_FATAL       = 21;

static constexpr int OTLP_TRACE_ID_LEN = 16;
static constexpr int OTLP_SPAN_ID_LEN  = 8;

uint32_t otlp_severity_number(log_severity s);

bool otlp_http_retryable(int status);

bool otlp_grpc_retryable(int code, bool throttled);

bool otlp_hex_id(const char *s, size_t len, uint8_t *out, size_t want);

static constexpr int OTLP_F_PARTIAL_SUCCESS = 1;

static constexpr int OTLP_F_REJECTED_RECORDS = 1;
static constexpr int OTLP_F_ERROR_MESSAGE    = 2;

typedef struct {
    uint64_t rejected;
    char message[256];
} otlp_result;

bool otlp_response_read(const void *body, size_t len, otlp_result *out);

int otlp_put_kv(buf *b, uint32_t field, const char *key, size_t klen, const char *val,
                size_t vlen);

int otlp_put_any_string(buf *b, uint32_t field, const char *val, size_t vlen);

int otlp_put_scope(buf *b, const char *name, const char *version);

size_t otlp_group_head_size(size_t scope_len, size_t resource_len, size_t records_len);
void   otlp_group_head_write(char *at, const char *scope, size_t scope_len, const char *resource,
                             size_t resource_len, size_t records_len);

#endif
