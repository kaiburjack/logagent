/* http.h -- a one-request-at-a-time HTTP/1.1 client over a conn.
 *
 * Deliberately small. A log sink sends one batch, waits for the verdict, and
 * sends the next; pipelining would buy throughput we do not need and cost us
 * the ability to say which batch a failure belongs to. So there is exactly one
 * request in flight, and http_busy() says whether the client is free.
 *
 * Connection management is inside: the first request opens the connection, and
 * subsequent ones reuse it while the server allows keep-alive. A request that
 * loses a kept connection before any of an answer arrives is sent again, once,
 * on a new one: that is a server's idle timeout closing the connection as the
 * request crossed it, which the server never read. A connection that dies
 * otherwise fails that request rather than retrying it, because only the
 * caller knows whether the body may be sent twice -- and every caller here
 * either sends it again on a failure anyway or guards a write with the
 * object's resourceVersion, which a second copy of a write that was taken
 * fails against.
 */
#ifndef LOGAGENT_HTTP_H
#define LOGAGENT_HTTP_H

#include <stddef.h>
#include <stdint.h>

#include "conn.h"
#include "loop.h"

typedef struct http_client http_client;

typedef struct {
    const char *name;
    const char *value;
} http_header;

typedef struct {
    /* True when the server answered at all. A false here means the request
     * never got a verdict -- connect failed, the socket died, it timed out --
     * and the caller may safely send it again. */
    bool ok;

    int         status;
    const char *body;
    size_t      body_len;
    const char *error; /* why ok is false */
    /* And where it stopped, for whoever counts failures by kind. Of an
     * answer not read in full it is what became of the rest. */
    net_failure failure;

    /* Only with ok false: the server did answer, with `status`, and the rest
     * of its answer is not here. Its body was longer than max_response_bytes
     * or its headers longer than the client reads, or it was cut short: the
     * connection closed or failed under it, the deadline came, its chunked
     * framing broke. What it said is lost; that it said it, and with which
     * status, is not. A caller must not take this for no answer and send the
     * request again: one the server refused would be refused for ever, and
     * one it took stored twice. Never set for a streaming request. */
    bool unread;
    /* Of an unread answer, one whose body was longer than max_response_bytes:
     * the one a smaller request may make readable. */
    bool too_long;

    /* From a Retry-After header, in milliseconds; 0 when absent. A server that
     * tells us when to come back knows better than our backoff curve. */
    uint64_t retry_after_ms;

    /* The Location header, or nullptr when the response carried none. Kept for
     * one reason: a 3xx is a statement about the url and not about the
     * request, and the url it names is what the configuration should have
     * said. Cut to fit a log line. */
    const char *location;
} http_response;

/* Why a failed request failed (see api_error): of a response with no answer,
 * or with a status that is no success. */
static inline api_error api_error_of(const http_response *r)
{
    return !r->ok && !r->unread ? api_error_of_net(r->failure) : api_error_of_status(r->status);
}

/* One line saying why a request did not succeed, for the retry line a sink
 * logs: the transport's own words when there was no verdict, the status when
 * there was one -- with why the rest is missing, of an answer not read in
 * full -- and for a redirect where to -- so an ingress that answers
 * http with "go to https" is named in the log rather than counted as an
 * outage. Returns `out`, or a string that outlives the response. */
const char *http_response_reason(const http_response *r, char *out, size_t cap);

/* An answer not read in full (unread) taken for the answer it is: ok, with
 * its status, and for its body the line saying why that is not here -- so a
 * caller that quotes the body in a log line quotes that. `r` itself for any
 * other response; otherwise `out`, with its body in `text`, both the
 * caller's to keep for as long as it uses the result.
 *
 * For a caller whose verdict is the status. One whose verdict is in the body
 * -- a bulk response, a partial success -- asks unread itself: it has lost
 * that part of the answer and has to say what it does without it. */
const http_response *http_response_heard(const http_response *r, http_response *out, char *text,
                                         size_t cap);

typedef void (*http_done_fn)(void *ud, const http_response *r);

/* Called with each piece of a streaming response body as it arrives, before
 * the response is complete -- and possibly many times. Return false to abandon
 * the request, which fails it like any other error.
 *
 * This exists for the apiserver watch, whose response body never ends: it is a
 * sequence of JSON objects that arrives over minutes or hours. Buffering it
 * whole is not an option, and neither is waiting for it. */
typedef bool (*http_chunk_fn)(void *ud, const char *data, size_t len);

typedef struct {
    const char *host;
    uint16_t    port;
    bool        tls;
    const char *ca_file;
    const char *ca_pem;
    bool        insecure;

    uint32_t connect_timeout_ms;
    uint32_t request_timeout_ms;
    /* How long a kept connection may go unused before the client closes it;
     * 0 is CONN_IDLE_TIMEOUT_MS. Shortened to fit inside whatever a
     * response's Keep-Alive header says the server allows. */
    uint32_t idle_timeout_ms;
    size_t   max_response_bytes; /* a defence against a hostile or broken peer */
} http_config;

http_client *http_new(evloop *l, const http_config *cfg);
void         http_free(http_client *hc);


/* Sends one request. The body is *borrowed*: it must stay put and unchanged
 * until done() is called, which is what lets a sink hand over an encoded batch
 * without copying it. Header values are copied.
 *
 * Returns false if a request is already in flight or the request could not be
 * built at all -- done() is not called in that case. Otherwise done() is
 * called exactly once, possibly before this returns.
 */
bool http_request(http_client *hc, const char *method, const char *path,
                  const http_header *headers, size_t header_count, const void *body,
                  size_t body_len, http_done_fn done, void *ud);

/* Like http_request(), but hands the body to on_chunk() as it arrives instead
 * of accumulating it, and completes only when the response ends. The response
 * passed to done() carries the status and no body.
 *
 * The request deadline is treated as an *idle* deadline here rather than a
 * total one: a watch that is working is silent for minutes at a time between
 * events, so what has to be detected is a connection that has stopped saying
 * anything at all. Every byte received pushes it out again.
 */
bool http_request_stream(http_client *hc, const char *method, const char *path,
                         const http_header *headers, size_t header_count, const void *body,
                         size_t body_len, http_chunk_fn on_chunk, http_done_fn done, void *ud);

/* Enforces the request deadline and the connection's own timeouts. */
void http_tick(http_client *hc, uint64_t now_ms);

/* Drops the connection. The next request opens a fresh one. */
void http_disconnect(http_client *hc);

/* Splits scheme://host[:port][/path] into the parts http_config and
 * http_request want. Enough of a URL parser for a configuration value and no
 * more: no userinfo, no query string, no percent-decoding. An IPv6 literal in
 * brackets is understood, because a service address can legitimately be one.
 * Returns false -- without writing anything useful -- on anything it does not
 * recognise, which the caller reports against the setting it came from. */
bool http_parse_url(const char *url, bool *tls, char *host, size_t hostcap, uint16_t *port,
                    char *path, size_t pathcap);

#endif /* LOGAGENT_HTTP_H */
