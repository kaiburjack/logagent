/* keepalive.h -- TCP keepalive, the same on every connection the agent makes
 * and every one its listeners accept.
 *
 * A NAT or a load balancer forgets a connection that has been quiet for some
 * minutes, and tells neither end: the next request goes to nothing and waits
 * out its timeout. The kernel's own keepalive starts probing after two
 * hours, long after; probed from half a minute of quiet, a connection stays
 * in their tables, and one whose other end is gone is found dead within a
 * minute.
 */
#ifndef LOGAGENT_KEEPALIVE_H
#define LOGAGENT_KEEPALIVE_H

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

/* The first probe after this many seconds of quiet, then one every
 * KEEPALIVE_EVERY_S, and dead after KEEPALIVE_PROBES unanswered: a minute
 * in all, KEEPALIVE_DEAD_S. */
static constexpr int KEEPALIVE_IDLE_S  = 30;
static constexpr int KEEPALIVE_EVERY_S = 10;
static constexpr int KEEPALIVE_PROBES  = 3;
static constexpr int KEEPALIVE_DEAD_S  = KEEPALIVE_IDLE_S + KEEPALIVE_EVERY_S * KEEPALIVE_PROBES;

/* Turns it on for the socket `fd`. */
static inline void keepalive_on(int fd)
{
    int on = 1, idle = KEEPALIVE_IDLE_S, every = KEEPALIVE_EVERY_S, probes = KEEPALIVE_PROBES;
    (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &every, sizeof(every));
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &probes, sizeof(probes));
}

#endif
