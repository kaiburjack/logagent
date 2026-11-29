/* otlpwire.h -- the OTLP protocol, as functions with no state.
 *
 * The parts of talking OpenTelemetry that are pure enough to be tested and
 * fuzzed on their own, leaving src/sink_otlp.c with grouping, batching,
 * retries and sockets. Three kinds of thing live here:
 *
 *   - the severity mapping, which is a table out of the specification and not
 *     a judgement, so it belongs somewhere a test can read it back;
 *   - what a status means, for both transports, because OTLP names its own
 *     retryable set and it is not the one grpc.c already has;
 *   - the small decoders, which read bytes somebody else chose -- a trace id
 *     out of a log line, and later the export response off the network.
 *
 * It deliberately depends on nothing but record.h. The sink can be built with
 * or without HTTP/2, and the fuzz harnesses are built with none of it, so
 * everything reachable from a fuzz target has to stay on this side of the
 * line.
 */
#ifndef LOGAGENT_OTLPWIRE_H
#define LOGAGENT_OTLPWIRE_H

#include <stddef.h>
#include <stdint.h>

#include "record.h"
#include "util.h"

/* Field numbers, from the .proto files. Named here so that the encoder, the
 * tests and anything reading a response spell them once.
 *
 * AnyValue is a oneof and only string_value is ever written: a lifted field is
 * text by the time it reaches a sink -- log_field holds a key and a value and
 * no type -- so choosing int_value for something that looks like a number
 * would be the sink guessing. The recent string_value_strindex (8),
 * KeyValue.key_strindex (3) and Resource.entity_refs (3) are experimental and
 * deliberately absent. */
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

/* The SeverityNumber a record travels as.
 *
 * Straight out of the specification's own mapping appendix, which is why
 * NOTICE is INFO2 rather than something invented: OTLP has no NOTICE, and
 * INFO2 is where the appendix puts syslog's. An unknown severity stays
 * UNSPECIFIED rather than becoming INFO -- a backend filtering on severity
 * should see "nobody said", not a level nobody chose. */
uint32_t otlp_severity_number(log_severity s);

/* Whether an OTLP/HTTP response may be sent again as it stands.
 *
 * The specification names four codes and stops: everything else, 4xx and 5xx
 * alike, "MUST NOT" be retried. That includes 400, which OTLP defines as
 * permanent data corruption -- so a batch the collector cannot parse is
 * dropped rather than replayed at it forever. */
bool otlp_http_retryable(int status);

/* The same question for OTLP/gRPC.
 *
 * grpc_code_retryable() is not this set. That one was written for Cloud
 * Logging and retries INTERNAL, UNKNOWN, UNAUTHENTICATED and
 * PERMISSION_DENIED, none of which OTLP lists, and refuses OUT_OF_RANGE,
 * which OTLP does list. Two callers wanting two different answers from one
 * predicate is how a sink comes to retry something forever.
 *
 * `throttled` is whether the server said when to come back -- a pushback
 * header, or RetryInfo in the status details. RESOURCE_EXHAUSTED is retryable
 * only then: without it the code means the request itself was too large, and
 * the same bytes would be refused the same way. */
bool otlp_grpc_retryable(int code, bool throttled);

/* Decodes 2*want hex characters into `want` bytes -- 16 for a trace id, 8 for
 * a span id. Either case of hex is accepted; W3C writes lowercase and not
 * everything emitting these follows it.
 *
 * False when the length is wrong, a byte is not hex, or the result is all
 * zeroes. That last one is not pedantry: OTLP defines an all-zero id as
 * *unset*, so emitting one would have a backend offer a link to a trace that
 * does not exist. A caller that gets false leaves the value where it found
 * it, as an ordinary attribute, and counts it. */
bool otlp_hex_id(const char *s, size_t len, uint8_t *out, size_t want);

/* --------------------------------------------------------------- response --
 *
 * ExportLogsServiceResponse { ExportLogsPartialSuccess partial_success = 1; }
 * ExportLogsPartialSuccess {
 *     int64  rejected_log_records = 1;
 *     string error_message        = 2;
 * }
 *
 * A count and a sentence, never a list -- the receiver says *how many* records
 * it refused and never *which*. That is what makes this sink settle a batch
 * whole where the Elasticsearch sink settles per document: there is no
 * correspondence to keep, so there is no keep-mask to build. And the
 * specification is explicit that a partial success must not be retried, so
 * the refused records are dropped and counted rather than sent again.
 */
static constexpr int OTLP_F_PARTIAL_SUCCESS = 1; /* ExportLogsServiceResponse */

static constexpr int OTLP_F_REJECTED_RECORDS = 1; /* ExportLogsPartialSuccess */
static constexpr int OTLP_F_ERROR_MESSAGE    = 2;

typedef struct {
    uint64_t rejected;
    /* Whatever the receiver said, for one log line. Bounded: a message is
     * meant to be a sentence, and one that is not should not become the log. */
    char message[256];
} otlp_result;

/* Reads a response body. An empty body -- which is what a 204 is, and what a
 * receiver with nothing to report sends -- means everything was accepted.
 *
 * False when the bytes do not parse. That is *not* a reason to retry: the
 * status already said the receiver took the batch, and a body we cannot read
 * only means we cannot tell whether part of it was refused. Sending it again
 * would duplicate records the receiver has. The caller counts an error and
 * treats the batch as delivered, which is the honest reading of a 2xx. */
bool otlp_response_read(const void *body, size_t len, otlp_result *out);

/* --------------------------------------------------------------- encoding --
 *
 * Two writers, both sizing the whole message before laying down a byte.
 *
 * That is not an optimisation, it is the only way to write these at all
 * without shifting. pb_begin() holds back one length byte and pb_begin_big()
 * two, so closing a message longer than 16383 bytes memmoves the entire body
 * forward -- and a ResourceLogs body is a whole batch, hundreds of kilobytes
 * of it. Every length here is known before it is needed, so both are written
 * with one reserve and straight-line stores instead.
 *
 * Both return 0, or -1 if the buffer could not grow, matching proto.h.
 */

/* One KeyValue holding a string, as field `field` of whatever encloses it --
 * OTLP_F_RESOURCE_ATTRIBUTES in a Resource, OTLP_F_ATTRIBUTES in a LogRecord.
 *
 * Key and value are written as given. Both land in proto3 `string` fields,
 * which must be valid UTF-8 or a strict parser rejects the entire request --
 * one bad byte in one line would take a whole batch with it. Sanitising is
 * the caller's, because only the caller knows which of its bytes came from a
 * log line and which it chose itself; see put_text() in sink_otlp.c. */
int otlp_put_kv(buf *b, uint32_t field, const char *key, size_t klen, const char *val,
                size_t vlen);

/* A bare AnyValue holding a string, as field `field` -- which is
 * OTLP_F_BODY and nothing else, a LogRecord's body being the one AnyValue
 * that is not inside a KeyValue. Same UTF-8 obligation as otlp_put_kv. */
int otlp_put_any_string(buf *b, uint32_t field, const char *val, size_t vlen);

/* An InstrumentationScope body -- name and version, nothing else. Built once
 * and then handed to every otlp_put_group() call. */
int otlp_put_scope(buf *b, const char *name, const char *version);

/* One complete ResourceLogs, appended to `out`, from three runs of bytes that
 * are already encoded:
 *
 *   scope     an InstrumentationScope body, from otlp_put_scope()
 *   resource  a run of KeyValue entries at OTLP_F_RESOURCE_ATTRIBUTES,
 *             which is a Resource body -- memoized per group by the sink,
 *             and appendable as one run because a repeated field's entries
 *             are position-independent
 *   records   a run of LogRecord entries at OTLP_F_LOG_RECORDS
 *
 * An empty `resource` still writes the Resource field: "this group has no
 * attributes" and "this group did not say" are different claims, and the
 * first is the true one. */
int otlp_put_group(buf *out, const char *scope, size_t scope_len, const char *resource,
                   size_t resource_len, const char *records, size_t records_len);

/* What otlp_put_group() writes before records_len bytes of records: how long
 * it is, and the bytes themselves written at `at`, which has to have that
 * much room. For an encoder that writes the records first, after room left
 * for this, and this into the room once their length is known. */
size_t otlp_group_head_size(size_t scope_len, size_t resource_len, size_t records_len);
void   otlp_group_head_write(char *at, const char *scope, size_t scope_len, const char *resource,
                             size_t resource_len, size_t records_len);

#endif /* LOGAGENT_OTLPWIRE_H */
