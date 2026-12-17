/* server.h -- a small HTTP server for the telemetry endpoint and for the
 * control plane's fan-out.
 *
 * The telemetry listener serves /metrics, /healthz and /readyz to Prometheus
 * and the kubelet. It uses HTTP/1.1 without keep-alive or chunking, and has
 * hard limits on concurrent connections and request size. It has no
 * authentication. Without the limits, sixteen slow clients could take every
 * slot and fail the readiness probe of a healthy agent.
 *
 * The control plane's fan-out keeps a few hundred connections open, each for
 * the life of an agent. Those would exceed the limits, so a process that needs
 * both runs two servers, each with its own http_server_config.
 */
#ifndef LOGAGENT_SERVER_H
#define LOGAGENT_SERVER_H

#include <stddef.h>
#include <stdint.h>

#include "loop.h"

typedef struct http_server http_server;
typedef struct http_conn   http_conn;

/* Returns whether the agent is ready to serve traffic (config parsed, sinks
 * usable). May be nullptr. Then /readyz always returns 200. */
typedef bool (*http_ready_fn)(void *ud);

/* One request: the request line and its headers. Only GET and HEAD reach a
 * handler. `path` is NUL-terminated and truncated to fit. `query` and
 * `headers` point into the connection's buffer, are not NUL-terminated, and
 * become invalid when the handler returns. */
typedef struct {
    const char *path;
    const char *query;
    size_t      query_len;
    const char *headers;
    size_t      headers_len;
    bool        head_only;
    /* The client's numeric address. The control plane uses it to find a
     * subscriber's node, instead of trusting what the subscriber claims. */
    const char *peer;
} http_request;

typedef enum {
    /* The handler wrote a complete response. The server sends it and closes
     * the connection. */
    HTTP_ROUTE_DONE,
    /* The handler started a streaming response and writes to it over time.
     * The request deadline no longer applies, and the connection stays open
     * when its output buffer is drained. */
    HTTP_ROUTE_STREAM,
} http_route_result;

typedef http_route_result (*http_handler_fn)(void *ud, const http_request *req, http_conn *c);

typedef struct {
    const char     *path;
    http_handler_fn fn;
    void           *ud;
} http_route;

typedef struct {
    /* "host:port" with a numeric host, such as "0.0.0.0:9550" or "[::]:9550".
     * ":9550" listens on all interfaces. */
    const char *listen;

    uint32_t max_conns;  /* 0 -> 16 */
    uint32_t idle_ms;    /* 0 -> 10s. Extended only by real progress. */
    uint32_t request_ms; /* 0 -> 30s. Not applied to a streaming connection. */
    /* How long a stream's output may stay undrained before the server drops
     * the stream. This limits memory and catches a stuck client. The idle
     * deadline cannot do this, because a healthy subscriber sends nothing
     * after its request. 0 -> 60s. */
    uint32_t stall_ms;
    /* Per-connection limit on undrained stream output. 0 -> 1 MiB. */
    size_t max_stream_bytes;

    /* Checked after the built-in /metrics, /healthz and /readyz, so a route
     * cannot replace them. */
    const http_route *routes;
    size_t            route_count;

    http_ready_fn ready;
    void         *ready_ud;

    /* Backs /healthz. A pod that is not ready is removed from the Service. A
     * pod that is not healthy is restarted by the kubelet. So set this only
     * for problems that a restart would fix. If nullptr, /healthz returns 200
     * while the process runs. */
    http_ready_fn live;
    void         *live_ud;

    /* Called just before /metrics is rendered. It measures values that are
     * not counters (resident memory, CPU time, unread bytes) on demand instead
     * of on a timer. May be nullptr. */
    void (*sample)(void *ud);
    void  *sample_ud;

    /* Text for the startup log line, e.g. "/metrics, /healthz and /readyz". */
    const char *what;
    /* The listener label in this server's metrics. It is the config key of the
     * listen address: "telemetry" or "control_plane". The pointer is stored,
     * not the string, so pass a string literal. */
    const char *name;
} http_server_config;

http_server *http_server_start_cfg(evloop *loop, const http_server_config *cfg);

void http_server_stop(http_server *srv);

/* ------------------------------------------------------- for handlers -- */

/* Buffers a complete response with a Content-Length. Returns non-zero if the
 * response could not be buffered, or if the connection is already closed. */
int http_respond(http_conn *c, int status, const char *reason, const char *content_type,
                 const char *body, size_t body_len, bool head_only);

/* Starts a response whose body ends when the connection closes. It writes the
 * headers without Content-Length or chunked framing. The client in http.c
 * already reads this framing (BODY_UNTIL_CLOSE), so no chunk encoder is
 * needed. The handler must return HTTP_ROUTE_STREAM after calling this. */
int http_stream_begin(http_conn *c, const char *content_type);

/* Appends data to a streaming connection and tries to send it. Returns false
 * when the client is too far behind (max_stream_bytes) or gone. The caller
 * then drops the subscriber, and the agent reconnects and resynchronises.
 * This way the server never queues data without limit. */
bool http_stream_write(http_conn *c, const void *p, size_t n);

/* Finds a header's value in a request's header block. The value points into
 * the block, is not NUL-terminated, and has leading blanks skipped. The name
 * match ignores case. Returns false if the request has no such header. */
bool http_request_header(const http_request *r, const char *name, const char **out,
                         size_t *out_len);

/* Sets a callback that runs when the connection closes, for any reason. The
 * callback must not close the connection itself. */
void http_conn_on_close(http_conn *c, void (*fn)(void *ud), void *ud);

void http_conn_close(http_conn *c);

#endif /* LOGAGENT_SERVER_H */
