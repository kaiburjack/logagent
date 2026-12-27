#ifndef LOGAGENT_CONN_H
#define LOGAGENT_CONN_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "loop.h"

typedef struct conn conn;

typedef enum {
    CONN_CLOSED = 0,
    CONN_CONNECTING,
    CONN_HANDSHAKING,
    CONN_READY,
    CONN_FAILED,
} conn_state;

typedef enum {
    NET_FAIL_NONE = 0,
    NET_FAIL_RESOLVE,
    NET_FAIL_CONNECT,
    NET_FAIL_TLS,
    NET_FAIL_CONNECTION,
    NET_FAIL_TIMEOUT,
    NET_FAIL_ANSWER,
    NET_FAIL_LOCAL,
} net_failure;

typedef enum {
    API_ERR_RESOLVE,
    API_ERR_CONNECT,
    API_ERR_TLS,
    API_ERR_TIMEOUT,
    API_ERR_CONNECTION,
    API_ERR_TOKEN,
    API_ERR_UNAUTHORIZED,
    API_ERR_FORBIDDEN,
    API_ERR_NOT_FOUND,
    API_ERR_CONFLICT,
    API_ERR_THROTTLED,
    API_ERR_SERVER,
    API_ERR_REJECTED,
    API_ERR_ANSWER,
    API_ERR_LOCAL,
    API_ERR_CAUSES
} api_error;

api_error   api_error_of_net(net_failure where);
api_error   api_error_of_status(int status);
const char *api_error_name(api_error cause);

static constexpr uint32_t CONN_IDLE_TIMEOUT_MS = 30000;

static constexpr int CONN_AGAIN = -1;
static constexpr int CONN_EOF   = -2;
static constexpr int CONN_ERROR = -3;

typedef struct {
    const char *host;
    uint16_t    port;

    bool tls;
    const char *ca_file;
    const char *ca_pem;
    bool        insecure;

    const char *const *alpn;

    uint32_t connect_timeout_ms;
} conn_config;

typedef void (*conn_event_fn)(void *ud);

conn *conn_new(evloop *l, const conn_config *cfg, conn_event_fn cb, void *ud);
void  conn_free(conn *c);

int  conn_open(conn *c);
void conn_close(conn *c);
void conn_close_notify(conn *c);

conn_state  conn_state_of(const conn *c);
const char *conn_error(const conn *c);
net_failure conn_failure(const conn *c);
bool        conn_is_tls(const conn *c);

ssize_t conn_read(conn *c, void *p, size_t n);
ssize_t conn_write(conn *c, const void *p, size_t n);

void conn_want_write(conn *c, bool yes);

bool conn_has_news(const conn *c);

void conn_tick(conn *c, uint64_t now_ms);

bool conn_give_up(conn *c, uint32_t waited_ms);

bool conn_tls_available(void);

static constexpr uint64_t CONN_WEAR_BYTES = 1ull << 36;

bool conn_worn(const conn *c);

void conn_set_wear_limit(uint64_t bytes);

size_t conn_sweep_series(unsigned grace);

struct addrinfo;
typedef int  conn_resolver(const char *host, const char *service, const struct addrinfo *hints,
                           struct addrinfo **res);
typedef void conn_resolver_release(struct addrinfo *res);
void         conn_set_resolver(conn_resolver *fn, conn_resolver_release *release);

void conn_hurry(bool on);

bool conn_resolver_start(evloop *l);

void conn_resolver_stop(void);

void conn_crypto_free(void);

#endif
