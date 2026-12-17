/* conn.h -- one non-blocking outbound connection, with or without TLS.
 *
 * All network I/O goes through this, so the hard parts (a connect that
 * completes later, a handshake that reads mid-write, DNS) are solved once.
 * The pattern: ask, get "not now", wait for an event, ask again.
 *
 *      conn_open()                        -> resolving, connecting
 *      ... epoll says the socket is ready ...
 *      conn_write(p, n)   -> CONN_AGAIN   -- not now
 *      conn_want_write(true)              -- wake me when it is writable
 *      ... epoll says writable ...
 *      conn_write(p, n)   -> 4096         -- progress
 *
 * Two rules, both due to TLS:
 *
 * 1. After CONN_AGAIN from conn_write(), retry with the *same pointer and
 *    length*: mbedTLS may have encrypted that plaintext already, and other
 *    bytes would silently corrupt the stream. conn checks and fails loudly.
 *
 * 2. Read until CONN_AGAIN, not until the buffer is full: a TLS record may
 *    decrypt to more than one read asked for, leaving nothing for epoll to
 *    report, and a caller that stopped early waits forever. */
#ifndef LOGAGENT_CONN_H
#define LOGAGENT_CONN_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "loop.h"

typedef struct conn conn;

typedef enum {
    CONN_CLOSED = 0,  /* no socket */
    CONN_CONNECTING,  /* TCP connect in flight */
    CONN_HANDSHAKING, /* TLS handshake in flight */
    CONN_READY,       /* usable for read and write */
    CONN_FAILED,      /* broken; conn_close() then conn_open() to try again */
} conn_state;

/* Where an attempt with no response stopped, for counting failures by remedy.
 * Clients built on conn report theirs in the same terms (the last four). */
typedef enum {
    NET_FAIL_NONE = 0,
    NET_FAIL_RESOLVE,    /* the name: no address for it, or none in time */
    NET_FAIL_CONNECT,    /* the TCP connect: refused, unreachable, not done in time */
    NET_FAIL_TLS,        /* the handshake: no CA, a certificate refused, no protocol
                          * agreed, not done in time */
    NET_FAIL_CONNECTION, /* connected, and then lost: closed, reset, a read or write
                          * that failed */
    NET_FAIL_TIMEOUT,    /* connected, but no whole response in the request's time */
    NET_FAIL_ANSWER,     /* the response is unusable: not the protocol, or too long */
    NET_FAIL_LOCAL,      /* none of the destination's doing: memory, in practice */
} net_failure;

/* Why a request to an API the process depends on (the apiserver, a control
 * plane) failed, as a failure counter's `cause` label. The first five mean no
 * response, by how far the attempt got. Statuses are split where the fix
 * differs: 401 the credential, 403 its role, 404 a resource not served. */
typedef enum {
    API_ERR_RESOLVE,
    API_ERR_CONNECT,
    API_ERR_TLS,
    API_ERR_TIMEOUT,
    API_ERR_CONNECTION,
    API_ERR_TOKEN,        /* the credential to send could not be read here */
    API_ERR_UNAUTHORIZED, /* 401 */
    API_ERR_FORBIDDEN,    /* 403 */
    API_ERR_NOT_FOUND,    /* 404 */
    API_ERR_CONFLICT,     /* 409 */
    API_ERR_THROTTLED,    /* 429 */
    API_ERR_SERVER,       /* 5xx */
    API_ERR_REJECTED,     /* any other status that is not a success */
    API_ERR_ANSWER,       /* a response that could not be used */
    API_ERR_LOCAL,        /* never sent: memory, in practice */
    API_ERR_CAUSES
} api_error;

/* The cause for a network failure, or for a response's status. */
api_error   api_error_of_net(net_failure where);
api_error   api_error_of_status(int status);
const char *api_error_name(api_error cause);

/* The client closes a kept connection idle this long, or sooner if the server
 * says so (Keep-Alive). Servers and proxies close idle ones on their own
 * schedule, which can cross a request in flight; closing first avoids that. */
static constexpr uint32_t CONN_IDLE_TIMEOUT_MS = 30000;

/* Returns from conn_read() and conn_write(). Positive is a byte count. */
static constexpr int CONN_AGAIN = -1; /* nothing moved; wait for the next event */
static constexpr int CONN_EOF   = -2; /* peer closed cleanly (read only) */
static constexpr int CONN_ERROR = -3; /* connection is dead; state is CONN_FAILED */

typedef struct {
    const char *host;
    uint16_t    port;

    bool tls;
    /* Trust anchors (no system store in the image); needed unless insecure. */
    const char *ca_file;
    const char *ca_pem; /* in-memory PEM, NUL-terminated */
    bool        insecure;

    /* ALPN protocols to offer, nullptr-terminated, in preference order, or
     * nullptr for none. mbedTLS keeps the pointer, so it must outlive the
     * conn: a static list, never a local. An offered protocol is required: if
     * the server agrees to none, the connection fails rather than guess (e.g.
     * HTTP/2 frames to an HTTP/1.1 server). */
    const char *const *alpn;

    uint32_t connect_timeout_ms;
} conn_config;

/* Called when readiness may have changed: the handshake finished, data
 * arrived, the socket became writable, or it failed. Retry and check
 * conn_state_of(). It may call conn_close(), never conn_free(). */
typedef void (*conn_event_fn)(void *ud);

conn *conn_new(evloop *l, const conn_config *cfg, conn_event_fn cb, void *ud);
void  conn_free(conn *c);

/* Resolves and starts connecting. Returns 0 if that got under way (not that
 * it succeeded), -1 if it could not start at all. */
int  conn_open(conn *c);
void conn_close(conn *c);
/* Sends a TLS close_notify, once and without waiting, for a connection closed
 * while idle; conn_close() must still follow. No-op if plain or not up. */
void conn_close_notify(conn *c);

conn_state  conn_state_of(const conn *c);
const char *conn_error(const conn *c);
/* Where a failed connection stopped; NET_FAIL_NONE otherwise. */
net_failure conn_failure(const conn *c);
bool        conn_is_tls(const conn *c);

ssize_t conn_read(conn *c, void *p, size_t n);
ssize_t conn_write(conn *c, const void *p, size_t n);

/* Whether the caller has something to write. Reads are always watched: a
 * level-triggered epoll on a hung-up socket nobody reads spins forever. */
void conn_want_write(conn *c, bool yes);

/* Whether the socket has unread data or, while connecting, the connect's
 * result. Deadlines are checked before the loop reads, so after a stop or
 * freeze one may pass with the response unread; it is put off once. */
bool conn_has_news(const conn *c);

/* Enforces the connect and handshake deadline. Call from the owner's tick. */
void conn_tick(conn *c, uint64_t now_ms);

/* The owner's deadline came first, `waited_ms` in: an attempt still
 * connecting or in the handshake fails as at conn_tick()'s deadline (the next
 * attempt tries the next address; conn_error() names the step). No callback.
 * False, doing nothing, past the handshake. */
bool conn_give_up(conn *c, uint32_t waited_ms);

/* Whether TLS is compiled in. Without it, conn_open() on a TLS config fails
 * with an error rather than connecting in the clear. */
bool conn_tls_available(void);

/* A connection is retired between requests after carrying this much in all.
 * TLS 1.3 peers renew keys after much traffic (a Java server after 2^37
 * bytes), which mbedTLS cannot, failing a request that may then go twice. */
static constexpr uint64_t CONN_WEAR_BYTES = 1ull << 36;

/* Whether it has carried CONN_WEAR_BYTES: the next request needs a new one. */
bool conn_worn(const conn *c);

/* For the tests: what counts as worn; 0 is CONN_WEAR_BYTES. */
void conn_set_wear_limit(uint64_t bytes);

/* Retires the series of peers no connection has been for in `grace` calls in
 * a row (metrics_sweep): the registry is fixed-size, and a reload can move a
 * sink to another host. Returns how many were retired. */
size_t conn_sweep_series(unsigned grace);

/* For the tests: replaces getaddrinfo and freeaddrinfo; nullptr restores
 * either. A test-built list needs its own release function, since not every
 * C library's freeaddrinfo can free it. */
struct addrinfo;
typedef int  conn_resolver(const char *host, const char *service, const struct addrinfo *hints,
                           struct addrinfo **res);
typedef void conn_resolver_release(struct addrinfo *res);
void         conn_set_resolver(conn_resolver *fn, conn_resolver_release *release);

/* Resolves names on a thread of their own (resolver.h), so an unresponsive
 * DNS server holds up only the connections waiting on it. Call once, before
 * the seccomp filter forbids new threads. False, with a warning logged, if it
 * cannot start: names are then resolved on the loop. */
bool conn_resolver_start(evloop *l);

/* Stops it, at exit. */
void conn_resolver_stop(void);

/* Frees the TLS library's shared crypto state: at exit, after every conn. */
void conn_crypto_free(void);

#endif /* LOGAGENT_CONN_H */
