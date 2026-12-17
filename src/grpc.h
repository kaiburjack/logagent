/* grpc.h -- unary gRPC calls over HTTP/2, one at a time.
 *
 * gRPC is a thin thing sitting on HTTP/2, and this is the thin part: a set of
 * required headers, a five-byte length prefix in front of every message, and a
 * status that arrives *after* the body in a trailer. What it adds over HTTP/2
 * is the last of those -- turning "the stream closed" into "the server accepted
 * it", "the token is stale", or "come back later" -- because those are three
 * different things to a sink and HTTP/2 has one word for all of them.
 *
 * Only unary calls. Streaming is a real part of gRPC and no part of writing
 * log entries: the API method here takes one request and gives one response.
 *
 * The status code is the answer, not the HTTP status. A refused call is
 * HTTP 200 with `grpc-status: 7` in its trailers, and a client that read the
 * HTTP status would call that a success.
 */
#ifndef LOGAGENT_GRPC_H
#define LOGAGENT_GRPC_H

#include <stddef.h>
#include <stdint.h>

#include "conn.h"
#include "loop.h"

typedef struct grpc_client grpc_client;

/* The codes this agent names. Here rather than in each sink, which differ on
 * what is retryable but must agree on the numbers. */
static constexpr int GRPC_OK                  = 0;
static constexpr int GRPC_CANCELLED           = 1;
static constexpr int GRPC_UNKNOWN             = 2;
static constexpr int GRPC_INVALID_ARGUMENT    = 3;
static constexpr int GRPC_DEADLINE_EXCEEDED   = 4;
static constexpr int GRPC_NOT_FOUND           = 5;
static constexpr int GRPC_PERMISSION_DENIED   = 7;
static constexpr int GRPC_RESOURCE_EXHAUSTED  = 8;
static constexpr int GRPC_FAILED_PRECONDITION = 9;
static constexpr int GRPC_ABORTED             = 10;
static constexpr int GRPC_OUT_OF_RANGE        = 11;
static constexpr int GRPC_UNIMPLEMENTED       = 12;
static constexpr int GRPC_INTERNAL            = 13;
static constexpr int GRPC_UNAVAILABLE         = 14;
static constexpr int GRPC_DATA_LOSS           = 15;
static constexpr int GRPC_UNAUTHENTICATED     = 16;

typedef struct {
    const char *host;
    uint16_t    port;

    /* With TLS the client offers "h2" by ALPN and requires it. Without TLS it
     * uses HTTP/2 with prior knowledge, as the test stubs do. */
    bool        tls;
    const char *ca_file;
    const char *ca_pem;
    bool        insecure;

    uint32_t connect_timeout_ms;
    uint32_t request_timeout_ms;
    /* How long a session may stay without a call before the client closes
     * it. 0 means CONN_IDLE_TIMEOUT_MS. */
    uint32_t idle_timeout_ms;
    /* The largest response message the client keeps. A longer one is
     * dropped, but the status after it is still read. 0 means 256 KiB. */
    size_t   max_response_bytes;
} grpc_config;

typedef struct {
    /* True when the call reached a result, including a rejection. False means
     * it got none and may safely be sent again. */
    bool ok;

    /* The gRPC status. Meaningful only when ok. */
    int         code;
    /* The HTTP status: 200 when the service responded. Otherwise something in
     * front of it did, and `code` is derived from this status. */
    int         http_status;
    const char *message; /* grpc-message, percent-decoded; "" when absent */

    /* The response message without its 5-byte prefix. */
    const char *body;
    size_t      body_len;
    /* Longer than max_response_bytes and dropped; the status is still here. */
    bool        oversize;

    /* google.rpc.Status from grpc-status-details-bin, base64-decoded, for the
     * caller to parse. nullptr when the server sent none. */
    const void *details;
    size_t      details_len;
    /* The server sent details that are not here: too long, or not base64. A
     * caller cannot then tell a partial rejection from a whole one. */
    bool        details_lost;

    /* The wait asked for by grpc-retry-pushback-ms or a RetryInfo detail; 0
     * when not given; at most an hour. */
    uint64_t retry_after_ms;

    const char *error; /* why ok is false */
    net_failure failure; /* and where it stopped (conn.h) */
} grpc_response;

typedef void (*grpc_done_fn)(void *ud, const grpc_response *r);

/* One line on why a call failed, for a sink's retry log: the transport error,
 * or the status and message. Returns `out` or a string that outlives `r`. */
const char *grpc_response_reason(const grpc_response *r, char *out, size_t cap);

grpc_client *grpc_new(evloop *l, const grpc_config *cfg);
void         grpc_free(grpc_client *gc);

/* One unary call. `method` is the full path, "/package.Service/Method";
 * `bearer` the OAuth token without "Bearer ", or nullptr; `msg` the encoded
 * request, borrowed until `done` fires. False means not started and no
 * `done`: a call is in flight, the message exceeds 4 GiB, or the bearer
 * exceeds 2296 bytes. */
bool grpc_call(grpc_client *gc, const char *method, const char *bearer, const char *msg,
               size_t msg_len, grpc_done_fn done, void *ud);

/* Extra request metadata sent on every call, as credentials (e.g. a vendor's
 * API key). Borrowed: the array and strings must outlive the client, so an
 * update in place takes effect on the next call. */
static constexpr int GRPC_MAX_METADATA = 16;

typedef struct {
    const char *name;
    const char *value;
} grpc_md;

void grpc_set_metadata(grpc_client *gc, const grpc_md *md, size_t count);

/* Declares the caller's messages already compressed with `enc` (sets
 * grpc-encoding and the frame flag). nullptr or "identity": uncompressed, the
 * default. */
void grpc_set_encoding(grpc_client *gc, const char *enc);

/* Drives deadlines and the connection; returns milliseconds until it wants to
 * be called again. Must be called, or a silent server hangs the call. */
uint64_t grpc_tick(grpc_client *gc, uint64_t now_ms);

/* A status code's name for a log line; "CODE_<n>" when unknown. */
const char *grpc_code_name(int code);

/* Whether the call may be retried as it stands: not for codes that mean the
 * request is wrong, which would be rejected forever. */
bool grpc_code_retryable(int code);

/* Whether the credential was the problem, worth refreshing before a retry. */
bool grpc_code_is_auth(int code);

/* Whether a response says the request was too large: HTTP 413 from a proxy,
 * or RESOURCE_EXHAUSTED (also used for quotas) with no retry delay and a
 * message about size in the common implementations' words. */
bool grpc_response_too_large(const grpc_response *r);

/* False in a build without nghttp2, where grpc_new() returns nullptr. */
bool grpc_available(void);

/* Parses a grpc-status value: decimal digits only. False for anything else
 * (empty, words, a number no status has), which must not be read as OK. */
bool grpc_status_parse(const char *text, int *code);

#endif /* LOGAGENT_GRPC_H */
