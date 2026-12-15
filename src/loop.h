/* loop.h -- the single-threaded epoll event loop.
 *
 * Everything the agent does hangs off one loop on one thread: inotify, timers,
 * signals, the metrics listener, and every sink socket.
 *
 * Regular files are the exception. A file with unread bytes is *always*
 * readable, so tailing cannot be driven by readiness without spinning. Instead
 * the tailer registers a work function that the loop calls once per iteration;
 * it does a bounded amount of reading and returns whether more is pending. If
 * it is, the next epoll_wait uses a zero timeout, so socket and timer work
 * still interleaves with a node that is producing logs flat out.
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

/* delay_ms is the time until the first firing; repeat_ms of 0 means one-shot.
 * The returned handle stays valid until it is cancelled or the loop is freed;
 * a one-shot timer releases itself after it fires, so the handle must not be
 * cancelled afterwards. */
loop_timer *loop_timer_add(evloop *l, uint64_t delay_ms, uint64_t repeat_ms, loop_timer_fn cb,
                           void *ud);
void        loop_timer_cancel(evloop *l, loop_timer *t);

/* A timer that is owned until it is explicitly cancelled, armed and re-armed
 * as often as the owner likes. This is the right shape for a deadline that
 * keeps moving -- a batch timeout, a retry -- where the alternative is
 * cancelling a one-shot handle that may already have fired and had its slot
 * handed to somebody else.
 *
 * The callback may be nullptr, which is useful on its own: an armed timer with
 * nothing to run still stops the loop from sleeping past the deadline, which
 * is all a component needs when its work happens in a tick function. */
loop_timer *loop_timer_new(evloop *l, loop_timer_fn cb, void *ud);
void        loop_timer_set(evloop *l, loop_timer *t, uint64_t delay_ms);
/* Takes an owned timer out of the reckoning until it is set again: no
 * firing, and no bound on the loop's sleep. */
void        loop_timer_disarm(evloop *l, loop_timer *t);

void loop_set_work(evloop *l, loop_work_fn fn, void *ud);

/* Runs until loop_stop(). Returns 0 on a clean stop, -1 on a fatal error. */
int  loop_run(evloop *l);
void loop_stop(evloop *l);
/* Whether loop_stop() was called. */
bool loop_stopping(const evloop *l);

/* One iteration: work function, epoll_wait, dispatch, timers. Sleeps at most
 * max_wait_ms, and less if the work function or a timer says so.
 *
 * loop_run() is this in a while loop. It is exposed separately because the
 * shutdown drain has to keep pumping sockets after the loop has been told to
 * stop -- a network sink finishes delivering through epoll events like any
 * other time, and spinning on tick() alone would never see them. */
int loop_run_once(evloop *l, int max_wait_ms);

/* Monotonic milliseconds, sampled once per iteration. Callbacks should use
 * this instead of calling the clock again. */
uint64_t loop_now_ms(const evloop *l);

/* How long, in all, the loop has found its process was not running when it
 * expected to be: a gap of over a second between two of its looks at the
 * clock that neither its work nor its wait accounts for -- SIGSTOP, a
 * cgroup freeze, a node that gave it no CPU. The monotonic clock runs on
 * through that, and something timed on it -- how long a destination has
 * taken nothing -- counts time in which nothing was tried. */
uint64_t loop_stalled_ms(const evloop *l);

/* How many times the loop ran for longer than LOOP_SLOW_MS[bound] between
 * the end of one wait for events and the start of the next: its callbacks,
 * its timers and its work in one stretch, in which no connection is
 * answered -- a destination's, a scrape's, the kubelet's probe. One past a
 * longer bound is counted under each shorter one too. Whatever made it long
 * counts: work that did not yield, a call that blocked, a process stopped
 * in the middle of it. Time not running while it waited is not a stretch;
 * that is loop_stalled_ms()'s alone. */
static constexpr uint64_t LOOP_SLOW_FIRST_MS  = 100;
static constexpr uint64_t LOOP_SLOW_SECOND_MS = 1000;
static constexpr uint64_t LOOP_SLOW_MS[]      = { LOOP_SLOW_FIRST_MS, LOOP_SLOW_SECOND_MS };
uint64_t loop_slow_turns(const evloop *l, size_t bound);

/* How many waits for events have ended: the turns the loop has taken. Each
 * is a system call and, when there was nothing ready, a context switch out
 * and one back, which is most of what a line costs when lines come one at a
 * time -- so the turns against the records read say how many records a turn
 * carries, and whether the agent is batching or being woken for each. */
uint64_t loop_turns(const evloop *l);

/* The timers held, armed or not, and the descriptors watched: what every
 * owner that is gone has to have given back. Walks the tables; for a gauge,
 * not a hot path. */
size_t loop_timers_held(const evloop *l);
size_t loop_fds_watched(const evloop *l);

#endif /* LOGAGENT_LOOP_H */
