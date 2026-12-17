/* keepalive.h -- the same TCP keepalive on every connection the agent makes
 * or accepts.
 *
 * NATs and load balancers silently forget a connection idle for some
 * minutes; the next request then waits out its timeout. The kernel's default
 * probes only after two hours. Probing from 30 s of quiet keeps the entry
 * alive and finds a dead peer within a minute. */
#ifndef LOGAGENT_KEEPALIVE_H
#define LOGAGENT_KEEPALIVE_H

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

/* The first probe after this long idle, then one every KEEPALIVE_EVERY_S;
 * dead after KEEPALIVE_PROBES unanswered: KEEPALIVE_DEAD_S, a minute. */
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
