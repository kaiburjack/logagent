#ifndef LOGAGENT_GRPC_H
#define LOGAGENT_GRPC_H

#include <stddef.h>
#include <stdint.h>

#include "conn.h"
#include "loop.h"

typedef struct grpc_client grpc_client;

static constexpr int GRPC_OK                  = 0;
static constexpr int GRPC_CANCELLED           = 1;
static constexpr int GRPC_UNKNOWN             = 2;
static constexpr int GRPC_INVALID_ARGUMENT    = 3;
static constexpr int GRPC_DEADLINE_EXCEEDED   = 4;
static constexpr int GRPC_NOT_FOUND           = 5;
static constexpr int GRPC_PERMISSION_DENIED   = 7;
static constexpr int GRPC_RESOURCE_EXHAUSTED  = 8;
static constexpr int GRPC_FAILED_PRECONDITION = 9;
static constexpr int GRPC_ABORTED             = 10;
static constexpr int GRPC_OUT_OF_RANGE        = 11;
static constexpr int GRPC_UNIMPLEMENTED       = 12;
static constexpr int GRPC_INTERNAL            = 13;
static constexpr int GRPC_UNAVAILABLE         = 14;
static constexpr int GRPC_DATA_LOSS           = 15;
static constexpr int GRPC_UNAUTHENTICATED     = 16;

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
} grpc_config;

typedef struct {
    bool ok;

    int         code;
    int         http_status;
    const char *message;

    const char *body;
    size_t      body_len;
    bool        oversize;

    const void *details;
    size_t      details_len;
    bool        details_lost;

    bool     retry_named;
    uint64_t retry_after_ms;

    const char *error;
    net_failure failure;
} grpc_response;

typedef void (*grpc_done_fn)(void *ud, const grpc_response *r);

const char *grpc_response_reason(const grpc_response *r, char *out, size_t cap);

grpc_client *grpc_new(evloop *l, const grpc_config *cfg);
void         grpc_free(grpc_client *gc);

bool grpc_call(grpc_client *gc, const char *method, const char *bearer, const char *msg,
               size_t msg_len, grpc_done_fn done, void *ud);

static constexpr int GRPC_MAX_METADATA = 16;

typedef struct {
    const char *name;
    const char *value;
} grpc_md;

void grpc_set_metadata(grpc_client *gc, const grpc_md *md, size_t count);

void grpc_set_encoding(grpc_client *gc, const char *enc);

uint64_t grpc_tick(grpc_client *gc, uint64_t now_ms);

const char *grpc_code_name(int code);

bool grpc_code_retryable(int code);

bool grpc_code_is_auth(int code);

bool grpc_response_too_large(const grpc_response *r);

bool grpc_available(void);

bool grpc_status_parse(const char *text, int *code);

#endif
