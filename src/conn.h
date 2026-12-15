/* conn.h -- one non-blocking outbound connection, with or without TLS.
 *
 * Everything that talks to the network goes through this. Sinks never touch a
 * socket directly, because the awkward parts -- a connect that completes
 * later, a TLS handshake that needs to read in the middle of a write, a
 * resolver that would block the one thread we have -- are the same awkward
 * parts every time, and they are solved here once.
 *
 * The shape is: ask, get told "not now", wait for an event, ask again.
 *
 *      conn_open()                        -> resolving, connecting
 *      ... epoll says the socket is ready ...
 *      conn_write(p, n)   -> CONN_AGAIN   -- not now
 *      conn_want_write(true)              -- wake me when it is writable
 *      ... epoll says writable ...
 *      conn_write(p, n)   -> 4096         -- progress
 *
 * Two rules a caller must follow, both of them consequences of TLS:
 *
 * 1. After conn_write() returns CONN_AGAIN, call it again with the *same
 *    pointer and length*. mbedtls_ssl_write() may already have encrypted that
 *    exact plaintext into its own buffer, and handing it something different
 *    next time corrupts the stream silently. conn checks this and fails loudly
 *    instead. Writing from a buffer with a moving offset satisfies it without
 *    having to think about it.
 *
 * 2. Read until CONN_AGAIN, not until the buffer is full. A TLS record may
 *    decrypt to more application bytes than one read asked for; the socket is
 *    then empty, epoll has nothing to report, and a caller that stops early
 *    waits forever for data it has already been given.
 */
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

/* Where an attempt that got no answer stopped: for whoever counts failures
 * by what there is to do about them, which the words of conn_error() are
 * not made for. The clients built on a connection say theirs in the same
 * terms, so the last four are theirs to give. */
typedef enum {
    NET_FAIL_NONE = 0,
    NET_FAIL_RESOLVE,    /* the name: no address for it, or none in time */
    NET_FAIL_CONNECT,    /* the TCP connect: refused, unreachable, not done in time */
    NET_FAIL_TLS,        /* the handshake: no CA, a certificate refused, no protocol
                          * agreed, not done in time */
    NET_FAIL_CONNECTION, /* connected, and then lost: closed, reset, a read or write
                          * that failed */
    NET_FAIL_TIMEOUT,    /* connected, and no answer or not all of one in the time
                          * the request had */
    NET_FAIL_ANSWER,     /* what came back is not an answer: not the protocol, or
                          * longer than is read */
    NET_FAIL_LOCAL,      /* none of the destination's doing: memory, in practice */
} net_failure;

/* Why a request to an API the process depends on -- the apiserver, a control
 * plane -- failed, as the `cause` label of whatever counts such failures.
 * The first five are no answer, by how far the attempt came. A status is
 * told apart where what there is to do about it is: a 401 is the credential,
 * a 403 what its role may do, a 404 a resource that is not served. */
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
    API_ERR_ANSWER,       /* an answer that could not be used */
    API_ERR_LOCAL,        /* never sent: memory, in practice */
    API_ERR_CAUSES
} api_error;

/* Of an attempt that got no answer, and of an answer by its status. */
api_error   api_error_of_net(net_failure where);
api_error   api_error_of_status(int status);
const char *api_error_name(api_error cause);

/* A kept connection that has carried nothing for this long is closed by the
 * client, unless the server said it keeps them for less (HTTP/1.1's
 * Keep-Alive header). Servers, and the proxies and load balancers in front
 * of them, close idle connections on their own schedule -- a minute is
 * common -- and a close of theirs can cross a request already on its way.
 * Closing first, below the usual schedules, makes the client the side that
 * decides. */
static constexpr uint32_t CONN_IDLE_TIMEOUT_MS = 30000;

/* Returns from conn_read() and conn_write(). Positive is a byte count. */
static constexpr int CONN_AGAIN = -1; /* nothing moved; wait for the next event */
static constexpr int CONN_EOF   = -2; /* peer closed cleanly (read only) */
static constexpr int CONN_ERROR = -3; /* connection is dead; state is CONN_FAILED */

typedef struct {
    const char *host;
    uint16_t    port;

    bool tls;
    /* Where to get trust anchors. There is no system trust store in a scratch
     * image, so one of these is required unless insecure is set. */
    const char *ca_file;
    const char *ca_pem; /* in-memory PEM, NUL-terminated */
    bool        insecure;

    /* Protocols to offer by ALPN, nullptr-terminated and in preference order, or
     * nullptr to offer none. mbedTLS keeps the array by pointer for the life of
     * the configuration, so it has to outlive the conn -- a static list in the
     * caller, never a local.
     *
     * A protocol offered is a protocol required: if the list is non-empty and
     * the server agrees to none of it, the connection fails rather than
     * proceeding on whatever the server assumed. Speaking HTTP/2 frames at a
     * server that thinks it is answering HTTP/1.1 is not a thing to discover
     * from the reply. */
    const char *const *alpn;

    uint32_t connect_timeout_ms;
} conn_config;

/* Called when the connection's readiness may have changed: the handshake
 * finished, data arrived, the socket became writable, or it failed. Retry
 * whatever you were doing and consult conn_state_of().
 *
 * The callback may call conn_close(). It must not call conn_free(). */
typedef void (*conn_event_fn)(void *ud);

conn *conn_new(evloop *l, const conn_config *cfg, conn_event_fn cb, void *ud);
void  conn_free(conn *c);

/* Resolves and starts connecting. Returns 0 if that got under way -- not that
 * it succeeded -- and -1 if it could not start at all. */
int  conn_open(conn *c);
void conn_close(conn *c);
/* Tells a TLS peer that the connection is ending on purpose; conn_close()
 * still has to follow. One attempt, without waiting: for a connection closed
 * while idle, where a peer that never reads it loses nothing. Does nothing
 * for a plain connection or one that is not up. */
void conn_close_notify(conn *c);

conn_state  conn_state_of(const conn *c);
const char *conn_error(const conn *c);
/* Of a failed connection, where it stopped; NET_FAIL_NONE of any other. */
net_failure conn_failure(const conn *c);
bool        conn_is_tls(const conn *c);

ssize_t conn_read(conn *c, void *p, size_t n);
ssize_t conn_write(conn *c, const void *p, size_t n);

/* Whether the caller has something to write. Readability is always watched:
 * a response or a hangup can arrive at any moment, and a level-triggered
 * epoll on a hung-up socket that nobody reads spins forever. */
void conn_want_write(conn *c, bool yes);

/* Whether the socket has something the loop has not handed over yet: data,
 * or -- connecting -- the connect's outcome. Asked when a deadline has
 * passed. The deadlines are judged before the loop reads its sockets, and a
 * process that was not running for a while -- stopped, frozen by its cgroup,
 * given no CPU -- finds them passed with the answer that came meanwhile
 * unread; failing the attempt then sends it again, or gives up on an address
 * that answered. Such a deadline is put off once, for the read. */
bool conn_has_news(const conn *c);

/* Enforces the connect and handshake deadline. Call from the owner's tick. */
void conn_tick(conn *c, uint64_t now_ms);

/* The owner's own deadline came first, `waited_ms` into the attempt: one
 * still connecting or in the handshake is given up as conn_tick gives it up
 * at its own -- the address's failure, the next attempt starting at the one
 * after -- with conn_error() saying which step did not finish. No callback.
 * False, and nothing done, for a connection past its handshake. */
bool conn_give_up(conn *c, uint32_t waited_ms);

/* Whether this build has TLS compiled in. Without it, conn_open() on a TLS
 * config fails with an explanatory error rather than connecting in the
 * clear. */
bool conn_tls_available(void);

/* A connection is let go between requests once it has carried this much,
 * both ways together. A TLS 1.3 peer renews its keys on a connection that
 * has carried a lot -- a Java server asks to after 2^37 bytes -- and the TLS
 * library cannot: the connection fails with a request on it, which goes
 * again, perhaps to be taken twice. A new connection well before that costs
 * one handshake. */
static constexpr uint64_t CONN_WEAR_BYTES = 1ull << 36;

/* Whether the connection has carried CONN_WEAR_BYTES since it was opened,
 * and the next request ought to go on a new one. */
bool conn_worn(const conn *c);

/* For the tests: what counts as worn; 0 is CONN_WEAR_BYTES. */
void conn_set_wear_limit(uint64_t bytes);

/* Retires the series of peers that no connection has been for in `grace`
 * calls in a row (metrics_sweep): a reload that points a sink at another
 * host leaves the old one's behind, and the registry's room is fixed. A
 * peer some connection is still for keeps its series, open or not. Returns
 * how many were retired. */
size_t conn_sweep_series(unsigned grace);

/* For the tests: what turns a name into addresses, in getaddrinfo's words,
 * and what lets go of its answer; nullptr for either puts getaddrinfo, or
 * freeaddrinfo, back. A list a test builds itself is not one every C
 * library's freeaddrinfo can free. */
struct addrinfo;
typedef int  conn_resolver(const char *host, const char *service, const struct addrinfo *hints,
                           struct addrinfo **res);
typedef void conn_resolver_release(struct addrinfo *res);
void         conn_set_resolver(conn_resolver *fn, conn_resolver_release *release);

/* Starts looking names up on a thread of their own (resolver.h), so that a
 * resolver that does not answer holds up the connections waiting for it and
 * nothing else. To be called once, before the seccomp filter, which forbids
 * starting a thread, is applied. False, said, when the thread cannot be
 * started: names are then looked up on the loop. */
bool conn_resolver_start(evloop *l);

/* Stops it, at exit. */
void conn_resolver_stop(void);

/* Lets go of the TLS library's cryptography, which the first TLS connection
 * started and every one after shares: at exit, once no connection is left,
 * so that the process frees everything it took. */
void conn_crypto_free(void);

#endif /* LOGAGENT_CONN_H */
