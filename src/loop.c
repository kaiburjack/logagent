#include "loop.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

#include "log.h"
#include "phase.h"
#include "util.h"

static constexpr int LOOP_MAX_EVENTS = 64;
/* Timers live in chunks allocated as needed and never moved, so owners'
 * pointers stay valid. A typical configuration needs a few dozen, the
 * largest several hundred (up to 16 lanes per sink, 2-3 timers per lane, old
 * and new sinks side by side during a reload). The ceiling catches leaks; it
 * is not a budget. */
static constexpr size_t LOOP_TIMER_CHUNK = 64;
static constexpr size_t LOOP_MAX_TIMERS  = 4096;

typedef struct {
    loop_io_fn cb;
    void      *ud;
    uint32_t   events;
    uint64_t   added_seq; /* the dispatch batch that registered it */
    bool       active;
} io_slot;

struct loop_timer {
    loop_timer_fn cb;
    void         *ud;
    uint64_t      deadline_ms;
    uint64_t      repeat_ms;
    bool          used;   /* the slot belongs to somebody */
    bool          active; /* ... and is currently armed */
    bool          manual; /* from loop_timer_new: firing does not release it */
};

struct evloop {
    int          epfd;
    io_slot     *slots;
    size_t       slot_count;
    loop_timer  *timer_chunk[LOOP_MAX_TIMERS / LOOP_TIMER_CHUNK];
    /* One past the highest slot ever claimed. Slots are taken lowest first,
     * so the two walks per iteration stay as short as the timer count. */
    size_t       timer_top;
    loop_work_fn work;
    void        *work_ud;
    uint64_t     now_ms;
    uint64_t     dispatch_seq;
    bool         stop;
    /* The last clock read, and the stalled total: see loop_stalled_ms(). */
    uint64_t     looked_ms;
    uint64_t     stalled_ms;
    /* The last wait's end, and slow stretch counts: see loop_slow_turns(). */
    uint64_t     woke_ms;
    bool         woke;
    uint64_t     slow[_Countof(LOOP_SLOW_MS)];
    uint64_t     turns; /* loop_turns() */
};

/* A gap between clock reads this much over the expected one is a stall.
 * Work is bounded to milliseconds a turn. */
static constexpr uint64_t LOOP_STALL_MS = 1000;

/* A clock read at `now`, `expected` ms after the last. A gap more than
 * LOOP_STALL_MS longer than that adds its excess over `expected` to the
 * stalled time. */
static void looked(evloop *l, uint64_t now, uint64_t expected)
{
    uint64_t gap = now > l->looked_ms ? now - l->looked_ms : 0;
    if (gap > expected + LOOP_STALL_MS)
        l->stalled_ms += gap - expected;
    l->looked_ms = now;
}

evloop *loop_new(void)
{
    evloop *l = calloc(1, sizeof(*l));
    if (!l)
        return nullptr;
    l->epfd = epoll_create1(EPOLL_CLOEXEC);
    if (l->epfd < 0) {
        log_error("epoll_create1 failed: %s", strerror(errno));
        free(l);
        return nullptr;
    }
    l->now_ms    = now_mono_ms();
    l->looked_ms = l->now_ms;
    return l;
}

void loop_free(evloop *l)
{
    if (!l)
        return;
    if (l->epfd >= 0)
        close(l->epfd);
    free(l->slots);
    for (size_t i = 0; i < _Countof(l->timer_chunk); i++)
        free(l->timer_chunk[i]);
    free(l);
}

/* fds are small dense integers, so a flat table indexed by fd is O(1). */
static io_slot *slot_for(evloop *l, int fd, bool grow)
{
    if (fd < 0)
        return nullptr;
    size_t idx = (size_t)fd;
    if (idx >= l->slot_count) {
        if (!grow)
            return nullptr;
        size_t want = l->slot_count ? l->slot_count : 64;
        while (want <= idx)
            want *= 2;
        io_slot *s = realloc(l->slots, want * sizeof(*s));
        if (!s)
            return nullptr;
        memset(s + l->slot_count, 0, (want - l->slot_count) * sizeof(*s));
        l->slots      = s;
        l->slot_count = want;
    }
    return &l->slots[idx];
}

int loop_add_fd(evloop *l, int fd, uint32_t events, loop_io_fn cb, void *ud)
{
    io_slot *s = slot_for(l, fd, true);
    if (!s)
        return -1;

    struct epoll_event ev = { .events = events, .data = { .fd = fd } };
    if (epoll_ctl(l->epfd, EPOLL_CTL_ADD, fd, &ev) != 0) {
        log_error("epoll_ctl(ADD, %d) failed: %s", fd, strerror(errno));
        return -1;
    }
    s->cb        = cb;
    s->ud        = ud;
    s->events    = events;
    s->added_seq = l->dispatch_seq;
    s->active    = true;
    return 0;
}

int loop_mod_fd(evloop *l, int fd, uint32_t events)
{
    io_slot *s = slot_for(l, fd, false);
    if (!s || !s->active)
        return -1;
    if (s->events == events)
        return 0;

    struct epoll_event ev = { .events = events, .data = { .fd = fd } };
    if (epoll_ctl(l->epfd, EPOLL_CTL_MOD, fd, &ev) != 0) {
        log_error("epoll_ctl(MOD, %d) failed: %s", fd, strerror(errno));
        return -1;
    }
    s->events = events;
    return 0;
}

int loop_del_fd(evloop *l, int fd)
{
    io_slot *s = slot_for(l, fd, false);
    if (!s || !s->active)
        return -1;
    /* Clear the slot first: an event for this fd may already be in the batch
     * being dispatched, and dispatch re-checks the slot. */
    s->active = false;
    s->cb     = nullptr;
    s->ud     = nullptr;
    s->events = 0;
    if (epoll_ctl(l->epfd, EPOLL_CTL_DEL, fd, nullptr) != 0 && errno != EBADF && errno != ENOENT) {
        log_error("epoll_ctl(DEL, %d) failed: %s", fd, strerror(errno));
        return -1;
    }
    return 0;
}

static loop_timer *timer_at(const evloop *l, size_t i)
{
    return &l->timer_chunk[i / LOOP_TIMER_CHUNK][i % LOOP_TIMER_CHUNK];
}

size_t loop_timers_held(const evloop *l)
{
    size_t n = 0;
    for (size_t i = 0; i < l->timer_top; i++)
        n += timer_at(l, i)->used;
    return n;
}

size_t loop_fds_watched(const evloop *l)
{
    size_t n = 0;
    for (size_t i = 0; i < l->slot_count; i++)
        n += l->slots[i].active;
    return n;
}

/* The lowest free slot, keeping the walks short; else the table grows. */
static loop_timer *timer_claim(evloop *l)
{
    size_t i = 0;
    while (i < l->timer_top && timer_at(l, i)->used)
        i++;
    if (i == l->timer_top) {
        if (i == LOOP_MAX_TIMERS) {
            log_error("loop: timer table full (%zu), timer not registered", LOOP_MAX_TIMERS);
            return nullptr;
        }
        loop_timer **chunk = &l->timer_chunk[i / LOOP_TIMER_CHUNK];
        if (!*chunk && !(*chunk = calloc(LOOP_TIMER_CHUNK, sizeof(**chunk)))) {
            log_error("loop: no memory for another timer");
            return nullptr;
        }
        l->timer_top = i + 1;
    }
    loop_timer *t = timer_at(l, i);
    memset(t, 0, sizeof(*t));
    t->used = true;
    return t;
}

loop_timer *loop_timer_add(evloop *l, uint64_t delay_ms, uint64_t repeat_ms, loop_timer_fn cb,
                           void *ud)
{
    loop_timer *t = timer_claim(l);
    if (!t)
        return nullptr;
    t->cb          = cb;
    t->ud          = ud;
    t->deadline_ms = l->now_ms + delay_ms;
    t->repeat_ms   = repeat_ms;
    t->active      = true;
    return t;
}

loop_timer *loop_timer_new(evloop *l, loop_timer_fn cb, void *ud)
{
    loop_timer *t = timer_claim(l);
    if (!t)
        return nullptr;
    t->cb     = cb;
    t->ud     = ud;
    t->manual = true;
    return t;
}

void loop_timer_set(evloop *l, loop_timer *t, uint64_t delay_ms)
{
    if (!t)
        return;
    t->deadline_ms = l->now_ms + delay_ms;
    t->active      = true;
}

void loop_timer_disarm(evloop *l, loop_timer *t)
{
    (void)l;
    if (t && t->manual)
        t->active = false;
}

void loop_timer_cancel(evloop *l, loop_timer *t)
{
    (void)l;
    if (!t)
        return;
    t->active = false;
    t->used   = false;
}

void loop_set_work(evloop *l, loop_work_fn fn, void *ud)
{
    l->work    = fn;
    l->work_ud = ud;
}

void loop_stop(evloop *l)
{
    l->stop = true;
}

bool loop_stopping(const evloop *l)
{
    return l->stop;
}

uint64_t loop_stalled_ms(const evloop *l)
{
    return l->stalled_ms;
}

uint64_t loop_turns(const evloop *l)
{
    return l->turns;
}

uint64_t loop_slow_turns(const evloop *l, size_t bound)
{
    return bound < _Countof(l->slow) ? l->slow[bound] : 0;
}

/* A wait ended at `now`; a stretch begins. */
static void woke(evloop *l, uint64_t now)
{
    l->woke_ms = now;
    l->woke    = true;
    l->turns++;
}

/* The next wait begins: count the stretch under every bound it passed.
 * Before the first wait there is no stretch (startup). */
static void turn_done(evloop *l)
{
    if (!l->woke)
        return;
    uint64_t ran = l->now_ms > l->woke_ms ? l->now_ms - l->woke_ms : 0;
    for (size_t i = 0; i < _Countof(LOOP_SLOW_MS); i++)
        if (ran > LOOP_SLOW_MS[i])
            l->slow[i]++;
}

uint64_t loop_now_ms(const evloop *l)
{
    return l->now_ms;
}

static int next_timeout_ms(const evloop *l, bool work_pending)
{
    /* `stop` does not shorten the wait: the shutdown drain keeps calling
     * loop_run_once() after loop_stop(), and must not busy-poll. */
    if (work_pending)
        return 0;

    uint64_t best  = 0;
    bool     found = false;
    for (size_t i = 0; i < l->timer_top; i++) {
        const loop_timer *t = timer_at(l, i);
        if (!t->active)
            continue;
        if (!found || t->deadline_ms < best) {
            best  = t->deadline_ms;
            found = true;
        }
    }
    if (!found)
        return -1;
    if (best <= l->now_ms)
        return 0;

    uint64_t delta = best - l->now_ms;
    return delta > INT32_MAX ? INT32_MAX : (int)delta;
}

static void fire_timers(evloop *l)
{
    /* By index, safe against callbacks adding or cancelling timers: chunks
     * never move. The bound is reread, so a timer claimed above it is
     * reached in this pass. */
    for (size_t i = 0; i < l->timer_top; i++) {
        loop_timer *t = timer_at(l, i);
        if (!t->active || t->deadline_ms > l->now_ms)
            continue;

        loop_timer_fn cb = t->cb;
        void         *ud = t->ud;
        if (t->repeat_ms > 0) {
            /* Skip missed firings, no catching up. */
            t->deadline_ms += t->repeat_ms;
            if (t->deadline_ms <= l->now_ms)
                t->deadline_ms = l->now_ms + t->repeat_ms;
        } else {
            t->active = false;
            if (!t->manual)
                t->used = false;
        }
        /* A timer with no callback only bounds the sleep. */
        if (cb)
            cb(ud);
    }
}

int loop_run_once(evloop *l, int max_wait_ms)
{
    struct epoll_event events[LOOP_MAX_EVENTS];

    /* Since the last look: the previous turn's sockets and timers. */
    l->now_ms = now_mono_ms();
    looked(l, l->now_ms, 0);

    bool work_pending = false;
    if (l->work) {
        /* The work function may switch to a narrower phase itself. */
        phase_switch(PHASE_WORK);
        work_pending = l->work(l->work_ud);
        /* Reread the clock: the work may take its whole budget, and a timer
         * due meanwhile would otherwise wait its whole delay again. */
        l->now_ms = now_mono_ms();
        looked(l, l->now_ms, 0);
    }

    int timeout = next_timeout_ms(l, work_pending);
    if (timeout < 0 || timeout > max_wait_ms)
        timeout = max_wait_ms;

    /* Idle, not CPU. The unit tests' stopped clock does not wait; when
     * nothing came, it advances by the timeout instead (mono.h). */
    turn_done(l);
    phase_switch(PHASE_IDLE);
    int n = epoll_wait(l->epfd, events, LOOP_MAX_EVENTS, mono_wait_ms(timeout));
    if (n < 0) {
        if (errno == EINTR) {
            /* Still a wait: its time is not the next stretch's. */
            woke(l, now_mono_ms());
            return 0;
        }
        log_error("epoll_wait failed: %s", strerror(errno));
        return -1;
    }
    if (n == 0)
        mono_waited(timeout);

    l->now_ms = now_mono_ms();
    looked(l, l->now_ms, timeout > 0 ? (uint64_t)timeout : 0);
    woke(l, l->now_ms);

    /* Each batch gets a number, saved by registrations made during it. An
     * event here belongs to an older registration, so a slot with the
     * current number is a recycled fd (a callback closed the old one and the
     * kernel reused it): the event is the dead registration's. */
    l->dispatch_seq++;

    /* Socket work, including all TLS, happens here, not in sink_tick. */
    phase_switch(PHASE_IO);
    for (int i = 0; i < n; i++) {
        int      fd = events[i].data.fd;
        io_slot *s  = slot_for(l, fd, false);
        if (!s || !s->active || !s->cb)
            continue; /* deregistered by an earlier callback in this batch */
        if (s->added_seq == l->dispatch_seq)
            continue; /* registered by an earlier callback in this batch */
        s->cb(s->ud, events[i].events);
    }

    phase_switch(PHASE_TIMERS);
    fire_timers(l);
    return 0;
}

int loop_run(evloop *l)
{
    while (!l->stop) {
        /* INT32_MAX, not -1: loop_run_once() clamps to it, which with -1
         * would ignore every timer. */
        if (loop_run_once(l, INT32_MAX) != 0)
            return -1;
    }
    return 0;
}
