/* grpc.h -- unary gRPC calls over an h2 client.
 *
 * gRPC is a thin thing sitting on HTTP/2, and this is the thin part: a set of
 * required headers, a five-byte length prefix in front of every message, and a
 * status that arrives *after* the body in a trailer. What it adds over h2 is
 * the last of those -- turning "the stream closed" into "the server accepted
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

/* The status codes this agent distinguishes, from the canonical list. The
 * others exist and arrive as numbers; nothing here needs to name them.
 *
 * Named here and not in the file that cares, because what is retryable is not
 * one answer: grpc_code_retryable() below is Cloud Logging's set, and OTLP
 * names a different one in its own specification (see otlpwire.h). Two sinks
 * disagreeing about a code is fine; two files disagreeing about its number
 * would not be. */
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

    bool        tls;
    const char *ca_file;
    const char *ca_pem;
    bool        insecure;

    uint32_t connect_timeout_ms;
    uint32_t request_timeout_ms;
    uint32_t idle_timeout_ms; /* see h2_config */
    size_t   max_response_bytes;
} grpc_config;

typedef struct {
    /* True when the call reached a verdict -- which includes a verdict of
     * "no". False means it never got one and may safely be sent again. */
    bool ok;

    /* The gRPC status. Meaningful only when ok. */
    int         code;
    /* The HTTP status the call came back under: 200 when the service
     * answered, and something else when what answered was in front of it,
     * in which case `code` is this client's reading of that status. */
    int         http_status;
    const char *message; /* grpc-message, percent-decoded; "" when absent */

    /* The response message with its five-byte frame header removed. Empty for
     * WriteLogEntries, which answers with a message that has no fields. */
    const char *body;
    size_t      body_len;
    /* The message was longer than max_response_bytes and is not here; the
     * status, which came after it, is. A caller that reads the message for
     * part of its verdict -- a partial success -- knows that it could not. */
    bool        oversize;

    /* google.rpc.Status from grpc-status-details-bin, base64-decoded and
     * otherwise untouched: it is protobuf, and reading it is the caller's
     * business. nullptr when the server sent none. */
    const void *details;
    size_t      details_len;
    /* The server sent details and they are not here: longer than a header
     * this client keeps, or not base64. A caller that reads them to tell a
     * batch refused in part from one refused whole knows that it could not. */
    bool        details_lost;

    /* How long the server asks us to wait, from grpc-retry-pushback-ms or,
     * failing that, a google.rpc.RetryInfo among the status details. 0 when
     * it did not say; never more than an hour, whatever it said. A server
     * that knows when to come back knows better than a backoff curve, which
     * is the same reasoning as Retry-After. */
    uint64_t retry_after_ms;

    const char *error; /* why ok is false */
    net_failure failure; /* and where it stopped (conn.h) */
} grpc_response;

typedef void (*grpc_done_fn)(void *ud, const grpc_response *r);

/* One line saying why a call did not succeed, for the retry line a sink logs:
 * the transport's own words when there was no verdict, the status code and
 * the server's message when there was one. Returns `out`, or a string that
 * outlives the response. The HTTP client offers the same for its responses. */
const char *grpc_response_reason(const grpc_response *r, char *out, size_t cap);

grpc_client *grpc_new(evloop *l, const grpc_config *cfg);
void         grpc_free(grpc_client *gc);

/* One unary call. `method` is the full path, "/package.Service/Method".
 * `bearer` is the OAuth token, without the "Bearer " prefix, or nullptr.
 * `msg` is the encoded request message, borrowed until `done` fires.
 *
 * False means the call was not started and `done` will not be called: one is
 * in flight already, the message is past the format's four gigabytes, or the
 * bearer is longer than the header holds, 2296 bytes, and would go cut. */
bool grpc_call(grpc_client *gc, const char *method, const char *bearer, const char *msg,
               size_t msg_len, grpc_done_fn done, void *ud);

/* Extra request metadata, sent on every call.
 *
 * gRPC metadata is HTTP/2 headers and nothing more, so this is how a caller
 * gets a vendor's API key onto the wire -- the one thing a bearer token in
 * grpc_call() cannot express, because every backend names its own header.
 *
 * Borrowed, not copied: the array and the strings in it must outlive the
 * client, which is what lets a caller re-read a rotated Secret and have the
 * next call carry the new value with nothing else to do. */
static constexpr int GRPC_MAX_METADATA = 16;

typedef struct {
    const char *name;
    const char *value;
} grpc_md;

void grpc_set_metadata(grpc_client *gc, const grpc_md *md, size_t count);

/* Declares that the messages this client sends are already compressed with
 * `enc` -- which becomes the grpc-encoding header and sets the compressed flag
 * in every message's five-byte frame.
 *
 * It only *says so*. The caller compresses, because the caller is the one
 * holding the buffer and gRPC's framing has no more to do with it than a
 * Content-Encoding header does. nullptr, or "identity", goes back to sending
 * messages as they are, which is the default and what Cloud Logging uses. */
void grpc_set_encoding(grpc_client *gc, const char *enc);

/* Drives deadlines and the connection; returns milliseconds until it wants to
 * be called again. Must be called, or a silent server hangs the call. */
uint64_t grpc_tick(grpc_client *gc, uint64_t now_ms);

/* The canonical name of a status code, for a log line. Unknown codes come back
 * as "CODE_<n>" rather than nullptr. */
const char *grpc_code_name(int code);

/* Whether the call may be tried again as it stands. Codes that mean "the
 * server is not able right now" retry; codes that mean "this request is wrong"
 * do not, because the same bytes would be refused the same way forever. */
bool grpc_code_retryable(int code);

/* Whether the code means the credential was the problem, and a fresh one is
 * worth fetching before the retry. */
bool grpc_code_is_auth(int code);

/* Whether an answer says the request was too large. A proxy says it with an
 * HTTP 413 and no gRPC status at all. A gRPC server says it with
 * RESOURCE_EXHAUSTED, which is also what it says for a quota -- so only when
 * it names no time to come back at and its message is about size, in the
 * words the common implementations use. */
bool grpc_response_too_large(const grpc_response *r);

/* False in a build without nghttp2, where grpc_new() returns nullptr. */
bool grpc_available(void);

/* The value of a grpc-status trailer: decimal digits and nothing else. False
 * for anything that is not -- empty, words, a number no status has -- which
 * a caller must not take for the zero that means OK. */
bool grpc_status_parse(const char *text, int *code);

#endif /* LOGAGENT_GRPC_H */
