/* otlpwire.h -- the OTLP protocol as stateless functions.
 *
 * The parts pure enough to test and fuzz alone: the severity mapping, what a
 * status means per transport, the decoders for outside bytes (trace ids, the
 * export response) and the encoders. sink_otlp.c keeps batching, retries and
 * sockets. Nothing here needs HTTP/2, so fuzz harnesses build without it.
 */
#ifndef LOGAGENT_OTLPWIRE_H
#define LOGAGENT_OTLPWIRE_H

#include <stddef.h>
#include <stdint.h>

#include "record.h"
#include "util.h"

/* Field numbers from the .proto files. Only AnyValue.string_value is written:
 * a lifted field is untyped text, and int_value for what looks like a number
 * would be a guess. The experimental string_value_strindex (8),
 * KeyValue.key_strindex (3) and Resource.entity_refs (3) are left out. */
static constexpr int OTLP_F_RESOURCE_LOGS = 1; /* ExportLogsServiceRequest */

static constexpr int OTLP_F_RESOURCE   = 1; /* ResourceLogs */
static constexpr int OTLP_F_SCOPE_LOGS = 2;

static constexpr int OTLP_F_RESOURCE_ATTRIBUTES = 1; /* Resource */

static constexpr int OTLP_F_SCOPE       = 1; /* ScopeLogs */
static constexpr int OTLP_F_LOG_RECORDS = 2;

static constexpr int OTLP_F_SCOPE_NAME    = 1; /* InstrumentationScope */
static constexpr int OTLP_F_SCOPE_VERSION = 2;

static constexpr int OTLP_F_TIME_UNIX_NANO  = 1; /* LogRecord */
static constexpr int OTLP_F_SEVERITY_NUMBER = 2;
static constexpr int OTLP_F_SEVERITY_TEXT   = 3;
static constexpr int OTLP_F_BODY            = 5;
static constexpr int OTLP_F_ATTRIBUTES      = 6;
static constexpr int OTLP_F_FLAGS           = 8;
static constexpr int OTLP_F_TRACE_ID        = 9;
static constexpr int OTLP_F_SPAN_ID         = 10;

static constexpr int OTLP_F_STRING_VALUE = 1; /* AnyValue */

static constexpr int OTLP_F_KEY   = 1; /* KeyValue */
static constexpr int OTLP_F_VALUE = 2;

/* SeverityNumber, from opentelemetry/proto/logs/v1/logs.proto. Only the values
 * this agent emits are named; the scale has twenty-four. */
static constexpr int OTLP_SEVERITY_UNSPECIFIED = 0;
static constexpr int OTLP_SEVERITY_TRACE       = 1;
static constexpr int OTLP_SEVERITY_DEBUG       = 5;
static constexpr int OTLP_SEVERITY_INFO        = 9;
static constexpr int OTLP_SEVERITY_INFO2       = 10;
static constexpr int OTLP_SEVERITY_WARN        = 13;
static constexpr int OTLP_SEVERITY_ERROR       = 17;
static constexpr int OTLP_SEVERITY_FATAL       = 21;

/* A LogRecord's trace_id and span_id are fixed-width `bytes`, not strings. */
static constexpr int OTLP_TRACE_ID_LEN = 16;
static constexpr int OTLP_SPAN_ID_LEN  = 8;

/* The SeverityNumber a record travels as, per the specification's appendix:
 * NOTICE becomes INFO2 (syslog's place), and an unknown severity stays
 * UNSPECIFIED rather than a level nobody chose. */
uint32_t otlp_severity_number(log_severity s);

/* Whether an OTLP/HTTP response may be resent as it stands. The specification
 * names four codes; all other 4xx and 5xx, including 400, are permanent. */
bool otlp_http_retryable(int status);

/* The same for OTLP/gRPC, which differs from grpc_code_retryable() (Cloud
 * Logging's set). `throttled`: the server said when to come back (pushback
 * header or RetryInfo); only then is RESOURCE_EXHAUSTED retryable, as without
 * it the request was too large. */
bool otlp_grpc_retryable(int code, bool throttled);

/* Decodes 2*want hex characters (either case) into `want` bytes: 16 for a
 * trace id, 8 for a span id. False for a wrong length, a non-hex character,
 * or all zeroes, which OTLP defines as unset. On false the caller keeps the
 * value as an ordinary attribute and counts it. */
bool otlp_hex_id(const char *s, size_t len, uint8_t *out, size_t want);

/* --------------------------------------------------------------- response --
 *
 * ExportLogsServiceResponse { ExportLogsPartialSuccess partial_success = 1; }
 * ExportLogsPartialSuccess {
 *     int64  rejected_log_records = 1;
 *     string error_message        = 2;
 * }
 *
 * A count and a message, never which records: a batch is settled whole, and
 * a partial success must not be retried.
 */
static constexpr int OTLP_F_PARTIAL_SUCCESS = 1; /* ExportLogsServiceResponse */

static constexpr int OTLP_F_REJECTED_RECORDS = 1; /* ExportLogsPartialSuccess */
static constexpr int OTLP_F_ERROR_MESSAGE    = 2;

typedef struct {
    uint64_t rejected;
    /* What the receiver said, for one log line; bounded. */
    char message[256];
} otlp_result;

/* Reads a response body; empty (a 204) means all accepted. False when the
 * bytes do not parse, which is no reason to retry: the status said the batch
 * was taken. The caller counts an error and treats it as delivered. */
bool otlp_response_read(const void *body, size_t len, otlp_result *out);

/* --------------------------------------------------------------- encoding --
 *
 * The writers size a message first, then write it with one reserve and
 * straight-line stores: pb_begin_big() would memmove any body over 16383
 * bytes, and a ResourceLogs body is a whole batch. All return 0, or -1 if the
 * buffer could not grow.
 */

/* One string KeyValue as field `field`: OTLP_F_RESOURCE_ATTRIBUTES in a
 * Resource, OTLP_F_ATTRIBUTES in a LogRecord. Written as given; both are
 * proto3 strings, which must be valid UTF-8 or a strict parser rejects the
 * request, so the caller sanitises (put_attr() in sink_otlp.c). */
int otlp_put_kv(buf *b, uint32_t field, const char *key, size_t klen, const char *val,
                size_t vlen);

/* A bare string AnyValue as field `field`: only OTLP_F_BODY, the one AnyValue
 * not inside a KeyValue. Same UTF-8 rule as otlp_put_kv. */
int otlp_put_any_string(buf *b, uint32_t field, const char *val, size_t vlen);

/* An InstrumentationScope body (name and version), built once. */
int otlp_put_scope(buf *b, const char *name, const char *version);

/* Appends one complete ResourceLogs from three encoded runs:
 *
 *   scope     an InstrumentationScope body, from otlp_put_scope()
 *   resource  KeyValue entries at OTLP_F_RESOURCE_ATTRIBUTES (a Resource body)
 *   records   LogRecord entries at OTLP_F_LOG_RECORDS
 *
 * An empty `resource` still writes the Resource field: "no attributes". */
int otlp_put_group(buf *out, const char *scope, size_t scope_len, const char *resource,
                   size_t resource_len, const char *records, size_t records_len);

/* What otlp_put_group() writes before the records: its size, and the bytes
 * written at `at` (which must have room), for encoding the records first. */
size_t otlp_group_head_size(size_t scope_len, size_t resource_len, size_t records_len);
void   otlp_group_head_write(char *at, const char *scope, size_t scope_len, const char *resource,
                             size_t resource_len, size_t records_len);

#endif /* LOGAGENT_OTLPWIRE_H */
