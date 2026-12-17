/* loop.h -- the single-threaded epoll event loop.
 *
 * One loop on one thread runs inotify, timers, signals, the metrics listener
 * and every sink socket.
 *
 * Regular files are always readable, so tailing cannot use readiness. The
 * tailer registers a work function, called once per iteration, that reads a
 * bounded amount and returns whether more is pending; if so, epoll_wait uses
 * a zero timeout, so sockets and timers still get their turn.
 */
#ifndef LOGAGENT_LOOP_H
#define LOGAGENT_LOOP_H

#include <stddef.h>
#include <stdint.h>

typedef struct evloop     evloop;
typedef struct loop_timer loop_timer;

typedef void (*loop_io_fn)(void *ud, uint32_t events);
typedef void (*loop_timer_fn)(void *ud);
/* Returns true when more work is pending and the loop should not sleep. */
typedef bool (*loop_work_fn)(void *ud);

evloop *loop_new(void);
void    loop_free(evloop *l);

/* events are EPOLLIN / EPOLLOUT (EPOLLERR and EPOLLHUP are always reported). */
int loop_add_fd(evloop *l, int fd, uint32_t events, loop_io_fn cb, void *ud);
int loop_mod_fd(evloop *l, int fd, uint32_t events);
int loop_del_fd(evloop *l, int fd);

/* delay_ms is the time to the first firing; repeat_ms 0 means one-shot. The
 * handle is valid until cancelled or the loop is freed; a one-shot timer
 * releases itself when it fires and must not be cancelled after that. */
loop_timer *loop_timer_add(evloop *l, uint64_t delay_ms, uint64_t repeat_ms, loop_timer_fn cb,
                           void *ud);
void        loop_timer_cancel(evloop *l, loop_timer *t);

/* A timer owned until cancelled, armed and re-armed at will, for a moving
 * deadline (batch timeout, retry) where a one-shot handle may already have
 * fired and had its slot reused. cb may be nullptr: the timer then only
 * keeps the loop from sleeping past the deadline. */
loop_timer *loop_timer_new(evloop *l, loop_timer_fn cb, void *ud);
void        loop_timer_set(evloop *l, loop_timer *t, uint64_t delay_ms);
/* Until set again, the owned timer neither fires nor bounds the sleep. */
void        loop_timer_disarm(evloop *l, loop_timer *t);

void loop_set_work(evloop *l, loop_work_fn fn, void *ud);

/* Runs until loop_stop(). Returns 0 on a clean stop, -1 on a fatal error. */
int  loop_run(evloop *l);
void loop_stop(evloop *l);
/* Whether loop_stop() was called. */
bool loop_stopping(const evloop *l);

/* One iteration: work, epoll_wait, dispatch, timers; sleeps at most
 * max_wait_ms. For the shutdown drain, which pumps sockets after loop_stop(). */
int loop_run_once(evloop *l, int max_wait_ms);

/* Monotonic ms, read once per iteration; callbacks use this. */
uint64_t loop_now_ms(const evloop *l);

/* Total ms the process was not running when it should have been: gaps over
 * a second between clock reads that work and wait do not explain (SIGSTOP,
 * a cgroup freeze, no CPU). Monotonic timings, such as how long a
 * destination has accepted nothing, include this time. */
uint64_t loop_stalled_ms(const evloop *l);

/* How many times the stretch from the end of one wait to the start of the
 * next ran longer than LOOP_SLOW_MS[bound]. No connection is served during
 * it (a destination, a scrape, the kubelet's probe). A stretch past a longer
 * bound also counts under each shorter one. Any cause counts, including a
 * stop mid-stretch; a stop during the wait is loop_stalled_ms()'s. */
static constexpr uint64_t LOOP_SLOW_FIRST_MS  = 100;
static constexpr uint64_t LOOP_SLOW_SECOND_MS = 1000;
static constexpr uint64_t LOOP_SLOW_MS[]      = { LOOP_SLOW_FIRST_MS, LOOP_SLOW_SECOND_MS };
uint64_t loop_slow_turns(const evloop *l, size_t bound);

/* Waits for events that have ended. Each is a syscall and, if nothing was
 * ready, two context switches, most of a line's cost when lines come one at
 * a time; against records read it shows whether the agent batches. */
uint64_t loop_turns(const evloop *l);

/* Timers held (armed or not) and fds watched, to catch owners that leak
 * them. Walks the tables; for a gauge, not a hot path. */
size_t loop_timers_held(const evloop *l);
size_t loop_fds_watched(const evloop *l);

#endif /* LOGAGENT_LOOP_H */
