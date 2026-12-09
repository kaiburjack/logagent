/* server.h -- the operational HTTP endpoint, and the fan-out one.
 *
 * Two jobs that want opposite things.
 *
 * The telemetry listener serves /metrics, /healthz and /readyz: HTTP/1.1
 * request line only, no keep-alive, no chunking, a hard cap on concurrent
 * connections and a hard cap on request size. To be scraped by Prometheus and
 * probed by the kubelet, not to be a web server. Those caps are not timidity
 * -- the listener is unauthenticated, and without them sixteen slow peers take
 * every slot and the readiness probe fails with the agent perfectly healthy.
 *
 * The control plane's fan-out is almost the opposite: a few hundred
 * connections, each held open for as long as the agent behind it lives,
 * streaming events. Putting those into the same sixteen slots under the same
 * thirty-second deadline is exactly the failure the caps exist to prevent, so
 * a process that wants both runs *two* servers, each configured for its own
 * job, rather than one with an exception flag that will eventually be set on
 * the wrong connection. That is what http_server_config is for.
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

/* One request: a line, its headers, and -- only on a listener that asked for
 * them -- a bounded body.
 *
 * `path` is NUL-terminated and truncated to fit. `query` and `headers` are
 * borrowed from the connection's buffer and are *not* terminated -- the
 * lengths say where they end -- and both are invalid once the handler
 * returns. */
typedef struct {
    const char *path;
    const char *query;
    size_t      query_len;
    const char *headers;
    size_t      headers_len;
    bool        head_only;
    /* "GET", "PUT", "POST" -- NUL-terminated and truncated to fit. A handler
     * on a listener that accepts bodies has to tell them apart; one that does
     * not can ignore this, since nothing but GET and HEAD reaches it. */
    const char *method;
    /* Borrowed from the connection's buffer, like everything else here, and
     * NOT NUL-terminated. Empty unless the listener set max_body_bytes and the
     * request carried a Content-Length. */
    const char *body;
    size_t      body_len;
    /* Numeric address of the peer, no DNS. The control plane uses this to
     * work out which node a subscriber is on rather than believing what it
     * claims to be. */
    const char *peer;
} http_request;

typedef enum {
    /* The handler wrote a complete response; the server sends it and closes. */
    HTTP_ROUTE_DONE,
    /* The handler has taken the connection over: it began a streaming
     * response and will write to it over time. The server stops applying the
     * request deadline and will not close on drain. */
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
    /* How long a streaming connection may go without its output buffer
     * draining before it is dropped. This is what bounds memory and detects a
     * wedged peer; the read-side idle deadline cannot, because a healthy
     * subscriber never sends anything after its request. 0 -> 60s. */
    uint32_t stall_ms;
    /* Per-connection ceiling on undrained stream output. 0 -> 1 MiB. */
    size_t max_stream_bytes;

    /* Largest request body this listener will accept, and whether it accepts
     * one at all: 0 -- the default -- means PUT and POST are refused with 405
     * before anything is buffered.
     *
     * Off by default because the telemetry listener is unauthenticated and
     * probed by the kubelet, and a body it never reads is a body an
     * unauthenticated peer cannot make it hold. A listener that needs one opts
     * in and names its ceiling. */
    size_t max_body_bytes;

    /* Checked after the built-in /metrics, /healthz and /readyz, so nothing
     * can shadow them. */
    const http_route *routes;
    size_t            route_count;

    http_ready_fn ready;
    void         *ready_ud;

    /* /healthz, which is a different question from /readyz and answers to a
     * different consequence: not ready takes a pod out of the Service, not
     * healthy has the kubelet destroy and replace it.
     *
     * So this is only for a process that a restart would actually fix, and
     * saying so is the whole design: a listener that leaves it nullptr answers
     * /healthz 200 for as long as it is running, which is the right answer
     * for anything whose trouble is somewhere else. */
    http_ready_fn live;
    void         *live_ud;

    /* Called just before /metrics is rendered. What a page reports that is
     * measured rather than counted -- resident memory, time on a processor,
     * bytes not yet read -- is measured then, for the reader, rather than on
     * a timer whether anybody reads it or not. nullptr for nothing to do. */
    void (*sample)(void *ud);
    void  *sample_ud;

    /* Named in the startup log line, e.g. "/metrics, /healthz and /readyz". */
    const char *what;
    /* Names the listener in its metrics: the key its address is configured
     * under -- "telemetry", "control_plane", "ui". A literal: it is kept. */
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
 * bytes, with no Content-Length and no chunked framing.
 *
 * That is a deliberate choice and not a shortcut. http.c's client already
 * streams this framing -- BODY_UNTIL_CLOSE is what it assumes when neither
 * header appears -- so the agent side needs no new code, and the server needs
 * no chunk encoder. Return HTTP_ROUTE_STREAM after calling this. */
int http_stream_begin(http_conn *c, const char *content_type);

/* Appends to a streaming connection and tries to send. False when the peer is
 * too far behind (max_stream_bytes) or the connection is gone -- the caller
 * should drop its subscriber; the agent will reconnect and resynchronise,
 * which is cheaper and safer than queueing without bound. */
bool http_stream_write(http_conn *c, const void *p, size_t n);

/* Finds one header's value in a request's header block: borrowed like the
 * block, not terminated, leading blanks skipped. The name is matched without
 * regard to case. False if the request does not carry it. */
bool http_request_header(const http_request *r, const char *name, const char **out,
                         size_t *out_len);

/* Says that this connection's answer is not known yet: the handler is
 * returning HTTP_ROUTE_STREAM but will not stream, and will call
 * http_respond_late later.
 *
 * Without this the flush that runs after every handler sees a non-streaming
 * connection with nothing left to send, reads that as "the response has
 * drained", and closes -- so the answer, when it arrives, has nowhere to go.
 * The request deadline still applies, which is what bounds how long a client
 * can be left waiting on something that never completes. */
void http_conn_defer(http_conn *c);

/* Writes a complete response on a connection a handler took over with
 * HTTP_ROUTE_STREAM but never began a stream on, and closes it.
 *
 * For a handler whose answer is not known when it returns -- the web
 * interface waiting for the apiserver to accept a write. Taking the connection
 * over is what stops the server framing an empty response and closing it; this
 * is how the answer gets out afterwards. A no-op on a connection that has
 * already gone, which is the case whenever the operator closed the tab while
 * waiting. */
int http_respond_late(http_conn *c, int status, const char *reason, const char *content_type,
                      const char *body, size_t body_len);

/* Told when the connection goes away, for whatever reason. Must not close the
 * connection itself. */
void http_conn_on_close(http_conn *c, void (*fn)(void *ud), void *ud);

void http_conn_close(http_conn *c);

#endif /* LOGAGENT_SERVER_H */
