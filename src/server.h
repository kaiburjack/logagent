/* server.h -- the operational HTTP endpoint.
 *
 * Serves /metrics, /healthz and /readyz off the main event loop. Deliberately
 * minimal: HTTP/1.1 request line only, no keep-alive, no chunking, a hard cap
 * on concurrent connections and a hard cap on request size. It exists to be
 * scraped by Prometheus and probed by the kubelet, not to be a web server.
 */
#ifndef LOGAGENT_SERVER_H
#define LOGAGENT_SERVER_H

#include <stdbool.h>

#include "loop.h"

typedef struct http_server http_server;

/* Reports whether the agent is ready to serve traffic (config parsed, sinks
 * usable). May be NULL, in which case /readyz always answers 200. */
typedef bool (*http_ready_fn)(void *ud);

/* listen_addr is "host:port" with a numeric host: "0.0.0.0:9550",
 * "[::]:9550", or ":9550" for all interfaces. */
http_server *http_server_start(evloop *loop, const char *listen_addr, http_ready_fn ready,
                               void *ready_ud);
void         http_server_stop(http_server *srv);

#endif /* LOGAGENT_SERVER_H */
