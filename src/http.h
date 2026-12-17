/* http.h -- a one-request-at-a-time HTTP/1.1 client over a conn.
 *
 * One request in flight, so each failure belongs to one batch; http_request()
 * refuses another while one is in flight.
 *
 * The first request opens the connection; later ones reuse it while the server
 * allows keep-alive. A request that loses a kept connection before any of the
 * response arrives is sent once more on a new one: the server's idle timeout
 * closed it as the request crossed, unread. Any other connection failure fails
 * the request, since only the caller knows whether the body may go twice;
 * every caller here retries a failed request anyway.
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
    /* True when a whole response was read. False without unread: no response
     * came (connect failed, the socket died, it timed out) and the caller may
     * send the request again. */
    bool ok;

    int         status;
    const char *body;
    size_t      body_len;
    const char *error; /* why ok is false */
    /* The kind of failure, for counting; with unread, what cut it short. */
    net_failure failure;

    /* Only with ok false: the server responded with `status`, but the rest is
     * missing. The body exceeded max_response_bytes, the head was too long, or
     * the connection, the deadline or the chunked framing broke first. The
     * caller must not resend as if no response came: a refused request would
     * be refused for ever, an accepted one stored twice. Never set for a
     * streaming request. */
    bool unread;
    /* With unread: the body exceeded max_response_bytes, which a smaller
     * request may avoid. */
    bool too_long;

    /* From a Retry-After header, in milliseconds; 0 when absent. */
    uint64_t retry_after_ms;

    /* The Location header, or nullptr. For a 3xx it names the url the
     * configuration should have. Cut to fit a log line. */
    const char *location;
} http_response;

/* Why a request failed (see api_error): from the transport when no response
 * came, else from the status. */
static inline api_error api_error_of(const http_response *r)
{
    return !r->ok && !r->unread ? api_error_of_net(r->failure) : api_error_of_status(r->status);
}

/* One line on why a request did not succeed, for a sink's retry log: the
 * transport's error when no response came; else the status with why the rest
 * is missing (unread), where a redirect points (so an ingress redirecting to
 * https is not taken for an outage), or the body's first line. Returns `out`,
 * or a string that outlives the response. */
const char *http_response_reason(const http_response *r, char *out, size_t cap);

/* Turns an unread response into an ok one with its status and, as its body, a
 * line saying why the body is missing, so a caller that logs the body logs
 * that. Returns `r` for any other response; otherwise `out`, with its body in
 * `text`, both kept by the caller while it uses the result.
 *
 * For callers that decide on the status. One that decides on the body (a bulk
 * response, a partial success) must check unread itself. */
const http_response *http_response_heard(const http_response *r, http_response *out, char *text,
                                         size_t cap);

typedef void (*http_done_fn)(void *ud, const http_response *r);

/* Called with each piece of a streaming response body as it arrives, possibly
 * many times. Return false to abandon the request, which fails it like any
 * other error. For the apiserver watch, whose body never ends. */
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
     * 0 is CONN_IDLE_TIMEOUT_MS. Shortened to fit a Keep-Alive timeout. */
    uint32_t idle_timeout_ms;
    size_t   max_response_bytes; /* a defence against a hostile or broken peer */
} http_config;

http_client *http_new(evloop *l, const http_config *cfg);
void         http_free(http_client *hc);


/* Sends one request. The body is borrowed: it must stay unchanged until done()
 * is called. Header values are copied. Returns false, without calling done(),
 * if a request is in flight or this one cannot be built; otherwise done() is
 * called exactly once, possibly before this returns. */
bool http_request(http_client *hc, const char *method, const char *path,
                  const http_header *headers, size_t header_count, const void *body,
                  size_t body_len, http_done_fn done, void *ud);

/* Like http_request(), but hands the body to on_chunk() as it arrives and
 * completes when the response ends; done() gets the status and no body. The
 * request timeout is an idle timeout here, pushed out by every byte received:
 * a healthy watch is silent for minutes between events. */
bool http_request_stream(http_client *hc, const char *method, const char *path,
                         const http_header *headers, size_t header_count, const void *body,
                         size_t body_len, http_chunk_fn on_chunk, http_done_fn done, void *ud);

/* Enforces the request deadline and the connection's own timeouts. */
void http_tick(http_client *hc, uint64_t now_ms);

/* Drops the connection. The next request opens a fresh one. */
void http_disconnect(http_client *hc);

/* Splits scheme://host[:port][/path] for http_config and http_request. Enough
 * for a configuration value: no userinfo, query string or percent-decoding; a
 * bracketed IPv6 literal is understood. Returns false on anything else. */
bool http_parse_url(const char *url, bool *tls, char *host, size_t hostcap, uint16_t *port,
                    char *path, size_t pathcap);

#endif /* LOGAGENT_HTTP_H */
