/* http.h -- an HTTP/1.1 client over a conn that sends one request at a time.
 *
 * Only one request is in flight, so each failure belongs to one batch.
 * http_request() refuses a new request while one is in flight.
 *
 * The first request opens the connection. Later requests reuse it while the
 * server allows keep-alive. If a kept connection closes before any of the
 * response arrives, the client sends the request once more on a new
 * connection. This happens when the server's idle timeout closes the
 * connection while the request is on its way, so the server never read it.
 * Any other connection failure fails the request, because only the caller
 * can decide whether the body may be sent twice. Every caller here retries a
 * failed request anyway.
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
    /* True when the whole response was read. When ok and unread are both
     * false, no response arrived (the connect failed, the socket died, or the
     * request timed out), and the caller may send the request again. */
    bool ok;

    int         status;
    const char *body;
    size_t      body_len;
    const char *error; /* the reason ok is false */
    /* The kind of failure, for metrics. With unread set, the failure that
     * stopped the response before its end. */
    net_failure failure;

    /* Set only when ok is false. The server responded with `status`, but the
     * rest of the response is missing. The body exceeded max_response_bytes,
     * the head was too long, or the connection, the deadline or the chunked
     * framing failed first. The caller must not resend as if no response
     * arrived. A refused request would be refused again forever, and an
     * accepted one would be stored twice. Never set for a streaming request. */
    bool unread;
    /* Set with unread when the body exceeded max_response_bytes. A smaller
     * request may avoid this. */
    bool too_long;

    /* The Retry-After header in milliseconds, or 0 if absent. */
    uint64_t retry_after_ms;

    /* The Location header, or nullptr. For a 3xx it is the URL that the
     * configuration should use. Truncated to fit a log line. */
    const char *location;
} http_response;

/* Returns the api_error for a failed request. It comes from the transport
 * failure if no response arrived, and from the status otherwise. */
static inline api_error api_error_of(const http_response *r)
{
    return !r->ok && !r->unread ? api_error_of_net(r->failure) : api_error_of_status(r->status);
}

/* Writes one line about why a request failed, for a sink's retry log. If no
 * response arrived, the line is the transport error. Otherwise it is the
 * status plus one of these: the reason the rest is missing (unread), the
 * redirect target, or the body's first line. The redirect target is shown so
 * that an ingress that redirects to https is not mistaken for an outage.
 * Returns `out`, or a string that lives longer than the response. */
const char *http_response_reason(const http_response *r, char *out, size_t cap);

/* Converts an unread response into an ok one. The result keeps the status,
 * and its body is a line with the reason the real body is missing, so a
 * caller that logs the body logs that line. Returns `r` unchanged for any
 * other response. Otherwise returns `out`, whose body is stored in `text`. The
 * caller owns `out` and `text` and must keep them while it uses the result.
 *
 * This is for callers that act on the status only. A caller that reads the
 * body (a bulk response, a partial success) must check unread itself. */
const http_response *http_response_heard(const http_response *r, http_response *out, char *text,
                                         size_t cap);

typedef void (*http_done_fn)(void *ud, const http_response *r);

/* Called with each piece of a streaming response body as it arrives, possibly
 * many times. Returning false abandons the request, which then fails like any
 * other error. Used for the apiserver watch, whose body never ends. */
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
    /* How long a kept connection may stay unused before the client closes it.
     * 0 means CONN_IDLE_TIMEOUT_MS. The client uses a shorter time if the
     * server's Keep-Alive timeout is shorter. */
    uint32_t idle_timeout_ms;
    size_t   max_response_bytes; /* guards against a hostile or broken server */
} http_config;

http_client *http_new(evloop *l, const http_config *cfg);
void         http_free(http_client *hc);


/* Sends one request. The body is borrowed and must stay unchanged until done()
 * is called. Header values are copied. Returns false without calling done() if
 * a request is already in flight or this one cannot be built. Otherwise done()
 * is called exactly once, possibly before this function returns. */
bool http_request(http_client *hc, const char *method, const char *path,
                  const http_header *headers, size_t header_count, const void *body,
                  size_t body_len, http_done_fn done, void *ud);

/* Like http_request(), but passes the body to on_chunk() as it arrives, and
 * completes when the response ends. done() receives the status and no body.
 * Here the request timeout is an idle timeout that every received byte
 * restarts, because a healthy watch can be silent for minutes between
 * events. */
bool http_request_stream(http_client *hc, const char *method, const char *path,
                         const http_header *headers, size_t header_count, const void *body,
                         size_t body_len, http_chunk_fn on_chunk, http_done_fn done, void *ud);

/* Enforces the request deadline and the connection's own timeouts. */
void http_tick(http_client *hc, uint64_t now_ms);

/* Closes the connection. The next request opens a new one. */
void http_disconnect(http_client *hc);

/* Splits scheme://host[:port][/path] into the parts that http_config and
 * http_request need. This is enough for a configuration value. It does not
 * handle userinfo, a query string or percent-encoding. It accepts an IPv6
 * literal in brackets. Returns false if the scheme is not http or https, or
 * if the host, port or path is invalid or does not fit. */
bool http_parse_url(const char *url, bool *tls, char *host, size_t hostcap, uint16_t *port,
                    char *path, size_t pathcap);

#endif /* LOGAGENT_HTTP_H */
