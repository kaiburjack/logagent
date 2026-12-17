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
    bool ok;

    int         status;
    const char *body;
    size_t      body_len;
    const char *error;
    net_failure failure;

    bool unread;
    bool too_long;

    uint64_t retry_after_ms;

    const char *location;
} http_response;

static inline api_error api_error_of(const http_response *r)
{
    return !r->ok && !r->unread ? api_error_of_net(r->failure) : api_error_of_status(r->status);
}

const char *http_response_reason(const http_response *r, char *out, size_t cap);

const http_response *http_response_heard(const http_response *r, http_response *out, char *text,
                                         size_t cap);

typedef void (*http_done_fn)(void *ud, const http_response *r);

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
    uint32_t idle_timeout_ms;
    size_t   max_response_bytes;
} http_config;

http_client *http_new(evloop *l, const http_config *cfg);
void         http_free(http_client *hc);

bool http_request(http_client *hc, const char *method, const char *path,
                  const http_header *headers, size_t header_count, const void *body,
                  size_t body_len, http_done_fn done, void *ud);

bool http_request_stream(http_client *hc, const char *method, const char *path,
                         const http_header *headers, size_t header_count, const void *body,
                         size_t body_len, http_chunk_fn on_chunk, http_done_fn done, void *ud);

void http_tick(http_client *hc, uint64_t now_ms);

void http_disconnect(http_client *hc);

bool http_parse_url(const char *url, bool *tls, char *host, size_t hostcap, uint16_t *port,
                    char *path, size_t pathcap);

#endif
