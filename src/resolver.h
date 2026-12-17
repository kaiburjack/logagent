/* resolver.h -- getaddrinfo off the event loop.
 *
 * With DNS unreachable, getaddrinfo blocks ten seconds per name in a pod (its
 * timeout for every search domain). On the loop nothing would be read or
 * sent and probes would go unanswered, so the kubelet would take the agent
 * for dead, as on a node coming back up before cluster DNS.
 *
 * Lookups run on one thread, started after Landlock applies (it inherits the
 * rules) and before seccomp forbids new threads (sandbox_apply's
 * on_confined); the filter then covers it too. It blocks all signals, logs
 * nothing and shares no loop state: it calls the C library, copies the
 * addresses out and sends the result through a pipe the loop watches.
 * Caching and failure handling stay in conn.c, which resolves on the loop
 * when the thread is not running. */
#ifndef LOGAGENT_RESOLVER_H
#define LOGAGENT_RESOLVER_H

#include <netdb.h>
#include <stdint.h>
#include <sys/socket.h>

#include "loop.h"

static constexpr int RESOLVER_HOST_MAX  = 256;
static constexpr int RESOLVER_ADDRS_MAX = 8;
/* At most this many lookups outstanding: one per name, and there are only
 * as many names as destinations. */
static constexpr int RESOLVER_PENDING_MAX = 16;

typedef int  resolver_fn(const char *host, const char *service, const struct addrinfo *hints,
                         struct addrinfo **res);
typedef void resolver_release_fn(struct addrinfo *res);

typedef struct {
    struct sockaddr_storage addr;
    socklen_t               len;
} resolver_addr;

/* What a lookup came to: getaddrinfo's return code, errno for EAI_SYSTEM,
 * and the TCP addresses it gave, in its order. */
typedef struct {
    char          host[RESOLVER_HOST_MAX];
    uint16_t      port;
    int           rc;
    int           sys_errno;
    uint32_t      count;
    resolver_addr addr[RESOLVER_ADDRS_MAX];
    uint64_t      spent_ms;
} resolver_answer;

/* Called on the loop's thread with each result, in the order they come. */
typedef void resolver_done_fn(const resolver_answer *a);

/* Starts the thread, reporting to `done` through `loop`. False, with errno,
 * when it cannot be started; lookups then stay on the loop. */
bool resolver_start(evloop *loop, resolver_done_fn *done);

/* Whether the thread is there to ask. */
bool resolver_running(void);

/* Asks for host:port with `fn` (and frees its result with `release`). False
 * when the thread is not running or RESOLVER_PENDING_MAX are already out. */
bool resolver_ask(const char *host, uint16_t port, resolver_fn *fn, resolver_release_fn *release);

/* Stops the thread: joined when it is waiting for work, left to end with the
 * process when it is inside a lookup, which nothing can interrupt. */
void resolver_stop(void);

#endif
