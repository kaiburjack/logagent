/* h2.h -- a one-request-at-a-time HTTP/2 client over a conn.
 *
 * Shaped like http.h: one request in flight, a done callback that fires
 * exactly once, a tick that must be called, and a borrowed body so a batch is
 * retried byte for byte. nghttp2 does framing, flow control and HPACK. Unlike
 * http.c it keeps trailers (gRPC's status) and takes the body in borrowed
 * pieces (gRPC's 5-byte prefix without a copy). One stream at a time, so a
 * failure belongs to exactly one batch.
 */
#ifndef LOGAGENT_H2_H
#define LOGAGENT_H2_H

#include <stddef.h>
#include <stdint.h>

#include "conn.h"
#include "loop.h"

typedef struct h2_client h2_client;

typedef struct {
    const char *host;
    uint16_t    port;

    /* With TLS, ALPN must agree on "h2" or the connection fails. Without TLS
     * this is prior-knowledge h2, which the test stubs speak. */
    bool        tls;
    const char *ca_file;
    const char *ca_pem;
    bool        insecure;

    uint32_t connect_timeout_ms;
    uint32_t request_timeout_ms;
    /* How long a session may go without a stream before the client ends it;
     * 0 is CONN_IDLE_TIMEOUT_MS. */
    uint32_t idle_timeout_ms;
    /* Response body bytes kept; a longer body is dropped (see oversize). */
    size_t max_response_bytes;
} h2_config;

typedef struct {
    const char *name;
    const char *value;
    /* A credential: sent never-indexed, so HPACK's table keeps no copy.
     * "authorization" always is, however it is spelled. */
    bool sensitive;
} h2_header;

/* One borrowed piece of a request body. */
typedef struct {
    const char *p;
    size_t      len;
} h2_slice;

typedef struct {
    /* True when the stream reached a result. False means none (connect,
     * socket, timeout, GOAWAY before the server looked): safe to resend. */
    bool ok;

    /* :status, 0 if never sent. For gRPC the result is in the trailers. */
    int status;

    const char *body;
    size_t      body_len;
    const char *error; /* why ok is false */
    net_failure failure; /* and where it stopped (conn.h) */

    /* Only with ok: the body exceeded max_response_bytes and is dropped
     * (body_len 0); the headers and trailers after it are here. */
    bool oversize;

    /* Headers and trailers in arrival order, so h2_header_last() finds a
     * trailer over a header. Valid until the next h2_request(). */
    const h2_header *headers;
    uint32_t         header_count;
} h2_response;

typedef void (*h2_done_fn)(void *ud, const h2_response *r);

h2_client *h2_new(evloop *l, const h2_config *cfg);
void       h2_free(h2_client *hc);

/* Sends one request. `headers` must carry :method and :path; :scheme and
 * :authority come from the config when absent. Returns false, without calling
 * `done`, if a request is in flight or this one could not be built. The body
 * pieces are borrowed and must stay unchanged until `done`; nseg 0: no body. */
bool h2_request(h2_client *hc, const h2_header *headers, uint32_t nh, const h2_slice *body,
                uint32_t nseg, h2_done_fn done, void *ud);

/* Whether h2_request would accept a request now: nothing is in flight. */
bool h2_idle(const h2_client *hc);

/* Drives deadlines and the connection. Returns the milliseconds until it wants
 * to be called again, or a large number when it wants nothing. */
uint64_t h2_tick(h2_client *hc, uint64_t now_ms);

/* Drops the connection without calling `done`. */
void h2_disconnect(h2_client *hc);

/* The last value for `name`, or nullptr. The last, because a trailer may
 * restate a header and the trailer decides. */
const char *h2_header_last(const h2_response *r, const char *name);

/* False in a build without nghttp2, where h2_new() returns nullptr. */
bool h2_available(void);

#endif /* LOGAGENT_H2_H */
