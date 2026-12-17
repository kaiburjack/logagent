/* server.h -- the operational HTTP endpoint, and the fan-out one.
 *
 * The telemetry listener serves /metrics, /healthz and /readyz to Prometheus
 * and the kubelet: HTTP/1.1, no keep-alive, no chunking, hard caps on
 * concurrent connections and request size. It is unauthenticated; without the
 * caps sixteen slow peers would take every slot and fail the readiness probe
 * of a healthy agent.
 *
 * The control plane's fan-out holds a few hundred connections open for the
 * life of each agent. Those would break the caps, so a process that needs both
 * runs two servers, each with its own http_server_config.
 */
#ifndef LOGAGENT_SERVER_H
#define LOGAGENT_SERVER_H

#include <stddef.h>
#include <stdint.h>

#include "loop.h"

typedef struct http_server http_server;
typedef struct http_conn   http_conn;

/* Reports whether the agent is ready to serve traffic (config parsed, sinks
 * usable). May be nullptr, in which case /readyz always answers 200. */
typedef bool (*http_ready_fn)(void *ud);

/* One request: a line and its headers. Only GET and HEAD reach a handler.
 * `path` is NUL-terminated and truncated to fit. `query` and `headers` point
 * into the connection's buffer, are not terminated, and are invalid once the
 * handler returns. */
typedef struct {
    const char *path;
    const char *query;
    size_t      query_len;
    const char *headers;
    size_t      headers_len;
    bool        head_only;
    /* The peer's numeric address. The control plane finds a subscriber's node
     * from it rather than trust what the subscriber claims. */
    const char *peer;
} http_request;

typedef enum {
    /* The handler wrote a complete response; the server sends it and closes. */
    HTTP_ROUTE_DONE,
    /* The handler began a streaming response and writes to it over time. The
     * request deadline stops, and a drained buffer does not close it. */
    HTTP_ROUTE_STREAM,
} http_route_result;

typedef http_route_result (*http_handler_fn)(void *ud, const http_request *req, http_conn *c);

typedef struct {
    const char     *path;
    http_handler_fn fn;
    void           *ud;
} http_route;

typedef struct {
    /* "host:port" with a numeric host: "0.0.0.0:9550", "[::]:9550", or
     * ":9550" for all interfaces. */
    const char *listen;

    uint32_t max_conns;  /* 0 -> 16 */
    uint32_t idle_ms;    /* 0 -> 10s. Pushed out only by actual progress. */
    uint32_t request_ms; /* 0 -> 30s. Not applied to a streaming connection. */
    /* How long a stream's output may stay undrained before it is dropped. It
     * bounds memory and catches a wedged peer; the idle deadline cannot, as a
     * healthy subscriber sends nothing after its request. 0 -> 60s. */
    uint32_t stall_ms;
    /* Per-connection ceiling on undrained stream output. 0 -> 1 MiB. */
    size_t max_stream_bytes;

    /* Checked after the built-in /metrics, /healthz and /readyz, so nothing
     * can shadow them. */
    const http_route *routes;
    size_t            route_count;

    http_ready_fn ready;
    void         *ready_ud;

    /* /healthz. Not ready takes a pod out of the Service; not healthy has the
     * kubelet replace it. So set this only for trouble a restart would fix;
     * left nullptr, /healthz returns 200 while the process runs. */
    http_ready_fn live;
    void         *live_ud;

    /* Called just before /metrics is rendered, to measure what is not counted
     * (resident memory, CPU time, unread bytes) on demand, not on a timer.
     * nullptr for nothing to do. */
    void (*sample)(void *ud);
    void  *sample_ud;

    /* Named in the startup log line, e.g. "/metrics, /healthz and /readyz". */
    const char *what;
    /* Names the listener in its metrics: the key its address is configured
     * under, "telemetry" or "control_plane". Kept, not copied: a literal. */
    const char *name;
} http_server_config;

http_server *http_server_start_cfg(evloop *loop, const http_server_config *cfg);

void http_server_stop(http_server *srv);

/* ------------------------------------------------------- for handlers -- */

/* A complete, framed response. Returns non-zero only if it could not be
 * buffered. */
int http_respond(http_conn *c, int status, const char *reason, const char *content_type,
                 const char *body, size_t body_len, bool head_only);

/* Begins a response whose body ends when the connection does: headers, then
 * bytes, no Content-Length and no chunked framing. http.c's client already
 * reads this framing (BODY_UNTIL_CLOSE), so no chunk encoder is needed.
 * Return HTTP_ROUTE_STREAM after calling this. */
int http_stream_begin(http_conn *c, const char *content_type);

/* Appends to a streaming connection and tries to send. False when the peer is
 * too far behind (max_stream_bytes) or gone: drop the subscriber, and the
 * agent reconnects and resynchronises rather than the server queueing without
 * bound. */
bool http_stream_write(http_conn *c, const void *p, size_t n);

/* Finds one header's value in a request's header block: borrowed like the
 * block, not terminated, leading blanks skipped. The name is matched without
 * regard to case. False if the request does not carry it. */
bool http_request_header(const http_request *r, const char *name, const char **out,
                         size_t *out_len);

/* Told when the connection goes away, for whatever reason. Must not close the
 * connection itself. */
void http_conn_on_close(http_conn *c, void (*fn)(void *ud), void *ud);

void http_conn_close(http_conn *c);

#endif /* LOGAGENT_SERVER_H */
