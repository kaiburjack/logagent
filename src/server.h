#ifndef LOGAGENT_SERVER_H
#define LOGAGENT_SERVER_H

#include <stddef.h>
#include <stdint.h>

#include "loop.h"

typedef struct http_server http_server;
typedef struct http_conn   http_conn;

typedef bool (*http_ready_fn)(void *ud);

typedef struct {
    const char *path;
    const char *query;
    size_t      query_len;
    const char *headers;
    size_t      headers_len;
    bool        head_only;
    const char *peer;
} http_request;

typedef enum {
    HTTP_ROUTE_DONE,
    HTTP_ROUTE_STREAM,
} http_route_result;

typedef http_route_result (*http_handler_fn)(void *ud, const http_request *req, http_conn *c);

typedef struct {
    const char     *path;
    http_handler_fn fn;
    void           *ud;
} http_route;

typedef struct {
    const char *listen;

    uint32_t max_conns;
    uint32_t idle_ms;
    uint32_t request_ms;
    uint32_t stall_ms;
    size_t max_stream_bytes;

    const http_route *routes;
    size_t            route_count;

    http_ready_fn ready;
    void         *ready_ud;

    http_ready_fn live;
    void         *live_ud;

    void (*sample)(void *ud);
    void  *sample_ud;

    const char *what;
    const char *name;
} http_server_config;

http_server *http_server_start_cfg(evloop *loop, const http_server_config *cfg);

void http_server_stop(http_server *srv);

int http_respond(http_conn *c, int status, const char *reason, const char *content_type,
                 const char *body, size_t body_len, bool head_only);

int http_stream_begin(http_conn *c, const char *content_type);

bool http_stream_write(http_conn *c, const void *p, size_t n);

bool http_request_header(const http_request *r, const char *name, const char **out,
                         size_t *out_len);

void http_conn_on_close(http_conn *c, void (*fn)(void *ud), void *ud);

void http_conn_close(http_conn *c);

#endif
