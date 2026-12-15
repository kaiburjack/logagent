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
/* Timers live in chunks that are allocated as the table grows and never
 * moved, so the pointer an owner holds stays good. A lane holds two or three
 * -- its sink's, and one for each client's idle close -- every sink may open
 * sixteen, and a reload that replaces sinks briefly has the old ones beside
 * the new: what the largest configuration needs is several hundred, what a
 * typical one needs is a few dozen, and the table is walked only as far as
 * the highest slot ever claimed. The ceiling is against a leak, not a
 * budget. */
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
    /* One past the highest slot that has ever been claimed. Slots are taken
     * lowest first, so this is about how many timers the agent has -- a
     * dozen -- and it is what the two walks of the table on every pass of
     * the loop go up to, where the table's sixty-four were most of what a
     * pass cost when it had one line to read. */
    size_t       timer_top;
    loop_work_fn work;
    void        *work_ud;
    uint64_t     now_ms;
    uint64_t     dispatch_seq;
    bool         stop;
    /* The loop's last look at the clock, and what its looks have found the
     * process was not running for: see loop_stalled_ms(). */
    uint64_t     looked_ms;
    uint64_t     stalled_ms;
    /* When the last wait ended, once one has, and the stretches since a
     * wait's end that ran past each of LOOP_SLOW_MS before the next wait
     * began: see loop_slow_turns(). */
    uint64_t     woke_ms;
    bool         woke;
    uint64_t     slow[_Countof(LOOP_SLOW_MS)];
    uint64_t     turns; /* loop_turns() */
};

/* A gap between two looks at the clock longer than what was expected of it
 * by this much is a stall. Work is bounded to milliseconds a turn. */
static constexpr uint64_t LOOP_STALL_MS = 1000;

/* The clock read at `now`, `expected` after the last look: what is past that
 * by more than LOOP_STALL_MS is time the process did not run. */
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

/* File descriptors are small, densely packed integers, so a flat table indexed
 * by fd beats any map: registration and dispatch are both O(1). */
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
    /* Clearing the slot before the epoll_ctl matters: a pending event for this
     * fd may already be sitting in the batch being dispatched, and dispatch
     * re-checks the slot precisely so a stale callback is never invoked. */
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

/* The lowest free slot, so that the walks stay as short as the agent's
 * timers are few; past the highest one claimed, the table grows. */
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

/* A wait ended at `now`: what runs from here to the next wait is one
 * stretch. */
static void woke(evloop *l, uint64_t now)
{
    l->woke_ms = now;
    l->woke    = true;
    l->turns++;
}

/* The next wait begins: the stretch since the last one ended is over, and
 * counted under every bound it ran past. Before the first wait there is no
 * stretch -- that is the start, with nothing listening yet. */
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
    /* `stop` deliberately does not shorten the wait. loop_run() re-tests it at
     * the top of every iteration, so it gains nothing there -- but the shutdown
     * drain keeps calling loop_run_once() after loop_stop(), and treating stop
     * as "do not sleep" turned that into a busy poll of a whole core for as
     * long as the drain lasted. */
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
    /* Iterating the table by index keeps this safe against callbacks that add
     * or cancel timers while we are walking it -- a chunk is never moved or
     * freed while the loop lives. The bound is read afresh each time round,
     * so a timer a callback claims above it is reached in this pass. */
    for (size_t i = 0; i < l->timer_top; i++) {
        loop_timer *t = timer_at(l, i);
        if (!t->active || t->deadline_ms > l->now_ms)
            continue;

        loop_timer_fn cb = t->cb;
        void         *ud = t->ud;
        if (t->repeat_ms > 0) {
            /* Skip missed firings rather than trying to catch up on them. */
            t->deadline_ms += t->repeat_ms;
            if (t->deadline_ms <= l->now_ms)
                t->deadline_ms = l->now_ms + t->repeat_ms;
        } else {
            t->active = false;
            if (!t->manual)
                t->used = false;
        }
        /* A timer with no callback exists purely to bound how long the loop
         * may sleep. */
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
        /* The work function narrows this further if it knows how to; the
         * control plane's does not, and its time stays here. */
        phase_switch(PHASE_WORK);
        work_pending = l->work(l->work_ud);
        /* The work function runs for up to its budget, and a timer due
         * within that would otherwise wait out its whole delay again. */
        l->now_ms = now_mono_ms();
        looked(l, l->now_ms, 0);
    }

    int timeout = next_timeout_ms(l, work_pending);
    if (timeout < 0 || timeout > max_wait_ms)
        timeout = max_wait_ms;

    /* Waiting, and so not CPU -- which is the point of separating it. How
     * long is the clock's to say: the unit tests' stopped clock waits for
     * nothing and, when nothing came, moves on by the wait instead (mono.h). */
    turn_done(l);
    phase_switch(PHASE_IDLE);
    int n = epoll_wait(l->epfd, events, LOOP_MAX_EVENTS, mono_wait_ms(timeout));
    if (n < 0) {
        if (errno == EINTR) {
            /* A wait all the same, however it ended: what it took is not
             * the next stretch's. */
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

    /* Each batch gets a number and every registration remembers the batch it
     * was made in. An event in this array can only belong to a registration
     * that predates the batch, so a slot carrying the current number is a new
     * registration on a recycled fd -- a callback here closed the old one and
     * the kernel handed its number straight back -- and the event is the dead
     * registration's, not the new owner's. */
    l->dispatch_seq++;

    /* Where a socket's work actually happens, including every byte of TLS: a
     * sink hands its batch over and returns, and the encryption and the
     * writing are done from here. Without this phase that cost is invisible,
     * because it is not inside sink_tick. */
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
        /* INT32_MAX rather than -1: next_timeout_ms() already returns -1 for
         * "sleep until an event", and loop_run_once() clamps to this only when
         * there is no timer at all. */
        if (loop_run_once(l, INT32_MAX) != 0)
            return -1;
    }
    return 0;
}
