/* h2.h -- a one-request-at-a-time HTTP/2 client over a conn.
 *
 * Shaped deliberately like http.h, because the sinks already know how to drive
 * that shape: one request in flight, a done callback that fires exactly once,
 * a tick that must be called or a silent server hangs the client forever, and
 * a request body that is *borrowed* rather than copied so a batch can be
 * retried byte for byte without being re-encoded.
 *
 * The framing, flow control and HPACK are nghttp2's. What is here is the part
 * that is ours either way: driving a session over a non-blocking conn, and
 * turning a stream's life into one verdict.
 *
 * Two differences from the HTTP/1.1 client, both of them the reason this
 * exists rather than an extension of that one:
 *
 *   - Trailers are kept. gRPC's real status arrives after the body, in a
 *     second HEADERS frame, and http.c discards trailers by design. Here the
 *     response carries every header and trailer in arrival order.
 *
 *   - There is no Content-Length to precompute, so the body does not have to be
 *     one contiguous run of bytes. It is given as borrowed pieces, which is
 *     what lets gRPC put its five-byte frame header in front of an encoded
 *     batch without copying the batch.
 *
 * Multiplexing is deliberately not offered. HTTP/2 can carry many streams at
 * once and a log sink has no use for it: it sends one batch, waits for the
 * verdict, and sends the next. One stream at a time also means a failure
 * belongs to exactly one batch, which is what makes the retry safe.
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

    /* With TLS, "h2" is offered by ALPN and required: a server that does not
     * agree to it fails the connection rather than being sent frames it will
     * read as a request line. Without TLS this is prior-knowledge h2 -- no
     * upgrade dance -- which is what the test stubs speak. */
    bool        tls;
    const char *ca_file;
    const char *ca_pem;
    bool        insecure;

    uint32_t connect_timeout_ms;
    uint32_t request_timeout_ms;
    /* How long a session may go without a stream before the client ends it;
     * 0 is CONN_IDLE_TIMEOUT_MS. */
    uint32_t idle_timeout_ms;
    /* Response bytes past which the stream is abandoned. A verdict is small;
     * anything large is a server that has misunderstood us. */
    size_t max_response_bytes;
} h2_config;

typedef struct {
    const char *name;
    const char *value;
    /* A credential: sent never-indexed, so HPACK keeps no copy of it in the
     * connection's table. "authorization" is one however it is spelled. */
    bool sensitive;
} h2_header;

/* One piece of a request body, borrowed. A body arrives in pieces because
 * gRPC prefixes every message with five bytes of framing, and copying a whole
 * encoded batch to put five bytes in front of it would undo the reason the
 * body is borrowed at all. */
typedef struct {
    const char *p;
    size_t      len;
} h2_slice;

typedef struct {
    /* True when the stream reached a verdict. False means the request never
     * got one -- connect failed, the socket died, it timed out, the server
     * sent GOAWAY before looking at it -- and the caller may safely send it
     * again. Same contract as http.h, and for the same reason. */
    bool ok;

    /* The :status pseudo-header, 0 if the server never sent one. For gRPC this
     * is almost always 200 and almost never the answer; see the trailers. */
    int status;

    const char *body;
    size_t      body_len;
    const char *error; /* why ok is false */
    net_failure failure; /* and where it stopped (conn.h) */

    /* Only with ok: the body was longer than max_response_bytes and is not
     * here -- body_len is 0 -- while the headers and trailers that came
     * after it are. For gRPC that is the verdict, which is why the stream
     * was read to its end rather than reset at the limit. */
    bool oversize;

    /* Headers and trailers together, in arrival order. Trailers come after the
     * response headers, so a duplicated name resolves to the trailer with
     * h2_header_last(). Valid until the next h2_request(). */
    const h2_header *headers;
    uint32_t         header_count;
} h2_response;

typedef void (*h2_done_fn)(void *ud, const h2_response *r);

h2_client *h2_new(evloop *l, const h2_config *cfg);
void       h2_free(h2_client *hc);

/* Sends one request. `headers` must carry the pseudo-headers the peer needs
 * (:method, :path, and whatever else the caller wants); :scheme and :authority
 * are filled in from the config when absent. Returns false if a request is
 * already in flight or the request could not be built, in which case `done` is
 * NOT called and the caller reports its own failure.
 *
 * The body's pieces are borrowed and must stay put and unchanged until `done`
 * fires; pass nseg 0 for a request with no body. */
bool h2_request(h2_client *hc, const h2_header *headers, uint32_t nh, const h2_slice *body,
                uint32_t nseg, h2_done_fn done, void *ud);

/* Whether h2_request would accept a request now: nothing is in flight. */
bool h2_idle(const h2_client *hc);

/* Drives deadlines and the connection. Returns the milliseconds until it wants
 * to be called again, or a large number when it wants nothing. */
uint64_t h2_tick(h2_client *hc, uint64_t now_ms);

/* Drops the connection without calling `done`. */
void h2_disconnect(h2_client *hc);

/* The last value for `name`, or nullptr. Last rather than first because a trailer
 * is allowed to restate a header and the trailer is the one that decided. */
const char *h2_header_last(const h2_response *r, const char *name);

/* Whether this build can speak HTTP/2 at all. False in a build without
 * nghttp2, where h2_new() returns nullptr. */
bool h2_available(void);

#endif /* LOGAGENT_H2_H */
