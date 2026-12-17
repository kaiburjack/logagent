#ifndef LOGAGENT_LOOP_H
#define LOGAGENT_LOOP_H

#include <stddef.h>
#include <stdint.h>

typedef struct evloop     evloop;
typedef struct loop_timer loop_timer;

typedef void (*loop_io_fn)(void *ud, uint32_t events);
typedef void (*loop_timer_fn)(void *ud);
typedef bool (*loop_work_fn)(void *ud);

evloop *loop_new(void);
void    loop_free(evloop *l);

int loop_add_fd(evloop *l, int fd, uint32_t events, loop_io_fn cb, void *ud);
int loop_mod_fd(evloop *l, int fd, uint32_t events);
int loop_del_fd(evloop *l, int fd);

loop_timer *loop_timer_add(evloop *l, uint64_t delay_ms, uint64_t repeat_ms, loop_timer_fn cb,
                           void *ud);
void        loop_timer_cancel(evloop *l, loop_timer *t);

loop_timer *loop_timer_new(evloop *l, loop_timer_fn cb, void *ud);
void        loop_timer_set(evloop *l, loop_timer *t, uint64_t delay_ms);
void        loop_timer_disarm(evloop *l, loop_timer *t);

void loop_set_work(evloop *l, loop_work_fn fn, void *ud);

int  loop_run(evloop *l);
void loop_stop(evloop *l);
bool loop_stopping(const evloop *l);

int loop_run_once(evloop *l, int max_wait_ms);

uint64_t loop_now_ms(const evloop *l);

uint64_t loop_stalled_ms(const evloop *l);

static constexpr uint64_t LOOP_SLOW_FIRST_MS  = 100;
static constexpr uint64_t LOOP_SLOW_SECOND_MS = 1000;
static constexpr uint64_t LOOP_SLOW_MS[]      = { LOOP_SLOW_FIRST_MS, LOOP_SLOW_SECOND_MS };
uint64_t loop_slow_turns(const evloop *l, size_t bound);

uint64_t loop_turns(const evloop *l);

size_t loop_timers_held(const evloop *l);
size_t loop_fds_watched(const evloop *l);

#endif
