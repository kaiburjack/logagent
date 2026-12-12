/* resolver.h -- getaddrinfo off the event loop.
 *
 * getaddrinfo blocks, and a resolver that does not answer blocks it for its
 * whole timeout across every search domain: ten seconds a name in a
 * Kubernetes pod. On the loop that is ten seconds of nothing read, nothing
 * sent and no probe answered, per name -- which is what a node coming back
 * up looks like, with the cluster's DNS not reachable yet and four or five
 * names to ask, and what the kubelet's probes take for a dead agent.
 *
 * So the lookups are made on a thread of their own. It is started once,
 * before the seccomp filter forbids starting one (sandbox_apply's
 * on_confined) and after the Landlock rules are in force, which it inherits;
 * the filter then covers it too. It blocks every signal, writes no log and
 * touches nothing of the loop's: it takes a name, asks the C library, copies
 * the addresses out, frees what the library returned, and hands the answer
 * back through a pipe the loop watches. Everything else -- the cache, the
 * connections waiting, what a failure means -- stays on the loop's thread
 * (conn.c).
 *
 * Without the thread -- a check run, a test that does not start it, a start
 * that could not make it -- conn.c asks on the loop as it always did.
 */
#ifndef LOGAGENT_RESOLVER_H
#define LOGAGENT_RESOLVER_H

#include <netdb.h>
#include <stdint.h>
#include <sys/socket.h>

#include "loop.h"

static constexpr int RESOLVER_HOST_MAX  = 256;
static constexpr int RESOLVER_ADDRS_MAX = 8;
/* Lookups asked and not yet answered, at most: a name each, and there are
 * only as many names as destinations. */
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

/* Called on the loop's thread with each answer, in the order they come. */
typedef void resolver_done_fn(const resolver_answer *a);

/* Starts the thread, answers to `done` through `loop`. False, with errno,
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
