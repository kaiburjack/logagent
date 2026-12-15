/* test_loop.c -- the event loop's timers.
 *
 * The loop walks its timer table twice on every pass, once to learn how long
 * it may sleep and once to fire what is due, and it walks only as far as the
 * highest slot ever claimed. These hold it to what that must not change: a
 * timer fires whichever slot it is in, the sleep is bounded by the nearest
 * one wherever that sits, a slot given back is taken again, and a timer
 * claimed from inside a callback -- above everything the walk had in front
 * of it when it began -- is still reached. And the tests' clock, which the
 * loop moves on rather than sleeping (mono.h). */
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#include "loop.h"
#include "mono.h"
#include "suites.h"
#include "test.h"
#include "util.h"

static unsigned g_fired[40];

static void fired(void *ud)
{
    g_fired[(size_t)(uintptr_t)ud]++;
}

static void clear(void)
{
    for (size_t i = 0; i < _Countof(g_fired); i++)
        g_fired[i] = 0;
}

/* Passes of the loop until `ms` have gone by, each waiting no longer than the
 * timers say. */
static void run_for(evloop *l, uint64_t ms)
{
    /* One check for however many passes that takes, so that the suite's
     * count of checks does not move with the clock. */
    uint64_t until  = now_mono_ms() + ms;
    int      failed = 0;
    while (now_mono_ms() < until)
        failed |= loop_run_once(l, 5);
    CHECK(failed == 0);
}

static void test_a_timer_fires_in_any_slot(void)
{
    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    clear();

    /* Thirty timers, and all but the last cancelled: the one left is in the
     * thirtieth slot with nothing below it. */
    loop_timer *t[30];
    for (size_t i = 0; i < _Countof(t); i++) {
        t[i] = loop_timer_add(l, 10, 0, fired, (void *)(uintptr_t)i);
        CHECK(t[i] != nullptr);
    }
    for (size_t i = 0; i + 1 < _Countof(t); i++)
        loop_timer_cancel(l, t[i]);

    run_for(l, 40);
    for (size_t i = 0; i + 1 < _Countof(t); i++)
        CHECK_U64(g_fired[i], 0);
    CHECK_U64(g_fired[29], 1);

    /* Slots given back are taken again, lowest first, and fire from there. */
    CHECK(loop_timer_add(l, 5, 0, fired, (void *)(uintptr_t)35) != nullptr);
    CHECK(loop_timer_add(l, 5, 0, fired, (void *)(uintptr_t)36) != nullptr);
    run_for(l, 30);
    CHECK_U64(g_fired[35], 1);
    CHECK_U64(g_fired[36], 1);
    CHECK_U64(g_fired[29], 1); /* one-shot: not again */

    loop_free(l);
}

static void test_the_sleep_is_bounded_by_a_high_slot(void)
{
    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    clear();

    loop_timer *low[12];
    for (size_t i = 0; i < _Countof(low); i++)
        low[i] = loop_timer_add(l, 60000, 0, fired, (void *)(uintptr_t)i);
    loop_timer *high = loop_timer_add(l, 20, 0, fired, (void *)(uintptr_t)20);
    CHECK(high != nullptr);
    for (size_t i = 0; i < _Countof(low); i++)
        loop_timer_cancel(l, low[i]);

    /* One pass allowed to sleep for a second: it comes back when the timer
     * in the thirteenth slot is due, not when the second is up -- the twenty
     * milliseconds to it exactly, on a clock that moves by the waits alone. */
    uint64_t before = loop_now_ms(l);
    CHECK(loop_run_once(l, 1000) == 0);
    CHECK_U64(now_mono_ms() - before, 20);
    run_for(l, 10);
    CHECK_U64(g_fired[20], 1);

    loop_free(l);
}

static evloop *g_loop;

/* Claims a slot above every one in use, from inside a callback, due at once. */
static void claims_another(void *ud)
{
    fired(ud);
    CHECK(loop_timer_add(g_loop, 0, 0, fired, (void *)(uintptr_t)31) != nullptr);
}

static void test_a_timer_claimed_while_firing_is_reached(void)
{
    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    clear();
    g_loop = l;

    CHECK(loop_timer_add(l, 5, 0, claims_another, (void *)(uintptr_t)30) != nullptr);
    run_for(l, 30);
    CHECK_U64(g_fired[30], 1);
    CHECK_U64(g_fired[31], 1);

    /* A repeating timer keeps its slot and its beat. */
    loop_timer *beat = loop_timer_add(l, 5, 5, fired, (void *)(uintptr_t)32);
    CHECK(beat != nullptr);
    run_for(l, 60);
    CHECK_U64(g_fired[32], 12);
    loop_timer_cancel(l, beat);
    unsigned at = g_fired[32];
    run_for(l, 20);
    CHECK_U64(g_fired[32], at);

    /* And a manual one fires each time it is set, never on its own. */
    loop_timer *manual = loop_timer_new(l, fired, (void *)(uintptr_t)33);
    CHECK(manual != nullptr);
    run_for(l, 15);
    CHECK_U64(g_fired[33], 0);
    loop_timer_set(l, manual, 5);
    run_for(l, 25);
    CHECK_U64(g_fired[33], 1);
    loop_timer_set(l, manual, 5);
    run_for(l, 25);
    CHECK_U64(g_fired[33], 2);

    loop_free(l);
}

/* Every sink may be told to open sixteen lanes, each lane holds a timer for
 * itself and one for each of its clients, and a reload that replaces sinks
 * holds the old beside the new: a thousand at once are all given one, and
 * given back they are there to be had again. sink/the-largest-configuration-
 * fits-one-loop is the same with the sinks themselves. */
static void test_room_for_every_lane(void)
{
    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    enum { MANY = 1000 };
    loop_timer *t[MANY];
    for (int round = 0; round < 2; round++) {
        unsigned got = 0;
        for (int i = 0; i < MANY; i++) {
            t[i] = loop_timer_new(l, nullptr, nullptr);
            got += t[i] != nullptr;
        }
        CHECK_U64(got, MANY);
        for (int i = 0; i < MANY; i++)
            if (t[i])
                loop_timer_cancel(l, t[i]);
    }
    loop_free(l);
}

/* The kernel's clock, which the tests' stopped one is not. */
static uint64_t kernel_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int      g_pipe[2] = { -1, -1 };
static unsigned g_readable;

static void drain_pipe(void *ud, uint32_t events)
{
    (void)ud;
    (void)events;
    char c;
    g_readable++;
    (void)!read(g_pipe[0], &c, 1);
}

/* On the stopped clock a pass that finds nothing to do moves it on by the wait
 * it was allowed, and sleeps none of it; one with a timer due moves it as far
 * as the timer; and one with something to read moves it not at all. */
static void test_a_stopped_clock_moves_by_the_wait(void)
{
    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    clear();

    uint64_t at   = now_mono_ms();
    uint64_t real = kernel_ms();
    CHECK(loop_run_once(l, 5000) == 0);
    CHECK_U64(now_mono_ms() - at, 5000);
    CHECK(kernel_ms() - real < 2500);

    CHECK(loop_timer_add(l, 40, 0, fired, (void *)(uintptr_t)1) != nullptr);
    at = now_mono_ms();
    CHECK(loop_run_once(l, 1000) == 0);
    CHECK_U64(now_mono_ms() - at, 40);
    CHECK_U64(g_fired[1], 1);

    g_readable = 0;
    CHECK(pipe2(g_pipe, O_NONBLOCK | O_CLOEXEC) == 0);
    CHECK(loop_add_fd(l, g_pipe[0], EPOLLIN, drain_pipe, nullptr) == 0);
    CHECK(write(g_pipe[1], "x", 1) == 1);
    at = now_mono_ms();
    CHECK(loop_run_once(l, 1000) == 0);
    CHECK_U64(now_mono_ms() - at, 0);
    CHECK_U64(g_readable, 1);
    loop_del_fd(l, g_pipe[0]);
    close(g_pipe[0]);
    close(g_pipe[1]);
    loop_free(l);
}

static unsigned g_ticks;

static void on_tick(void *ud, uint32_t events)
{
    (void)events;
    uint64_t expirations;
    if (read(*(const int *)ud, &expirations, sizeof(expirations)) == (ssize_t)sizeof(expirations))
        g_ticks++;
}

/* A wait with no limit is waited, stopped clock or not: it has no length to
 * move the clock on by, and only an event can end it -- here a kernel timer's,
 * which runs on the kernel's clock and not on this one. */
static void test_an_unlimited_wait_is_waited(void)
{
    evloop *l = loop_new();
    CHECK(l != nullptr);
    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    CHECK(tfd >= 0);
    if (!l || tfd < 0) {
        if (tfd >= 0)
            close(tfd);
        if (l)
            loop_free(l);
        return;
    }
    g_ticks = 0;
    CHECK(loop_add_fd(l, tfd, EPOLLIN, on_tick, &tfd) == 0);

    uint64_t                at   = now_mono_ms();
    uint64_t                real = kernel_ms();
    const struct itimerspec in30 = { .it_value = { .tv_nsec = 30 * 1000 * 1000 } };
    CHECK(timerfd_settime(tfd, 0, &in30, nullptr) == 0);
    CHECK(loop_run_once(l, -1) == 0);
    CHECK_U64(g_ticks, 1);
    CHECK_U64(now_mono_ms() - at, 0);
    CHECK(kernel_ms() - real >= 30);

    loop_del_fd(l, tfd);
    close(tfd);
    loop_free(l);
}

/* And started again, the clock runs on from where it stood -- never back --
 * and a wait is slept. */
static void test_a_running_clock_sleeps_the_wait(void)
{
    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    CHECK(mono_fake());
    mono_advance(60000);
    uint64_t stood = now_mono_ms();

    mono_real();
    CHECK(now_mono_ms() >= stood);
    uint64_t real = kernel_ms();
    CHECK(loop_run_once(l, 30) == 0);
    CHECK(kernel_ms() - real >= 30);
    CHECK(now_mono_ms() >= stood + 30);

    CHECK(mono_fake());
    loop_free(l);
}

static void nothing(void *ud, uint32_t events)
{
    (void)ud;
    (void)events;
}

/* What is held is counted until it is given back, however it is given
 * back: a one-shot timer by firing, an owned one by being cancelled, a
 * descriptor by being taken out. */
static void test_what_is_held_is_counted(void)
{
    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    size_t timers = loop_timers_held(l), fds = loop_fds_watched(l);

    loop_timer *once   = loop_timer_add(l, 10, 0, nullptr, nullptr);
    loop_timer *every  = loop_timer_add(l, 10, 10, nullptr, nullptr);
    loop_timer *owned  = loop_timer_new(l, nullptr, nullptr);
    CHECK(once != nullptr && every != nullptr && owned != nullptr);
    CHECK_U64(loop_timers_held(l), timers + 3);
    run_for(l, 50); /* the one-shot fires and is given back */
    CHECK_U64(loop_timers_held(l), timers + 2);
    loop_timer_cancel(l, every);
    loop_timer_cancel(l, owned);
    CHECK_U64(loop_timers_held(l), timers);

    int p[2];
    CHECK(pipe2(p, O_CLOEXEC | O_NONBLOCK) == 0);
    CHECK(loop_add_fd(l, p[0], EPOLLIN, nothing, nullptr) == 0);
    CHECK(loop_add_fd(l, p[1], EPOLLOUT, nothing, nullptr) == 0);
    CHECK_U64(loop_fds_watched(l), fds + 2);
    CHECK(loop_del_fd(l, p[1]) == 0);
    CHECK_U64(loop_fds_watched(l), fds + 1);
    CHECK(loop_del_fd(l, p[0]) == 0);
    CHECK_U64(loop_fds_watched(l), fds);
    close(p[0]);
    close(p[1]);
    loop_free(l);
}

/* Something the loop calls that takes `ud` milliseconds to come back. */
static void takes(void *ud)
{
    mono_advance((uint64_t)(uintptr_t)ud);
}

static bool work_takes(void *ud)
{
    takes(ud);
    return false;
}

/* A stretch between two waits is counted, once the next wait begins, under
 * every bound it ran past -- whatever in it took the time, a timer, the work
 * or the two together. A wait is no part of one, however long it was, and a
 * stretch of exactly a bound has not run past it. */
static void test_a_long_stretch_between_waits_is_counted(void)
{
    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;

    CHECK(loop_run_once(l, 5000) == 0);
    CHECK(loop_run_once(l, 5000) == 0);
    CHECK_U64(loop_slow_turns(l, 0), 0);
    CHECK_U64(loop_slow_turns(l, 1), 0);

    CHECK(loop_timer_add(l, 10, 0, takes, (void *)(uintptr_t)150) != nullptr);
    CHECK(loop_run_once(l, 1000) == 0);
    CHECK_U64(loop_slow_turns(l, 0), 0); /* still in it */
    CHECK(loop_run_once(l, 1000) == 0);
    CHECK_U64(loop_slow_turns(l, 0), 1);
    CHECK_U64(loop_slow_turns(l, 1), 0);

    CHECK(loop_timer_add(l, 10, 0, takes, (void *)(uintptr_t)100) != nullptr);
    CHECK(loop_run_once(l, 1000) == 0);
    CHECK(loop_run_once(l, 1000) == 0);
    CHECK_U64(loop_slow_turns(l, 0), 1);

    /* Neither half is past a second, nor a gap the loop would call time
     * not running; the stretch is 1200 ms all the same. */
    CHECK(loop_timer_add(l, 10, 0, takes, (void *)(uintptr_t)600) != nullptr);
    CHECK(loop_run_once(l, 1000) == 0);
    loop_set_work(l, work_takes, (void *)(uintptr_t)600);
    CHECK(loop_run_once(l, 1000) == 0);
    loop_set_work(l, nullptr, nullptr);
    CHECK_U64(loop_slow_turns(l, 0), 2);
    CHECK_U64(loop_slow_turns(l, 1), 1);
    CHECK_U64(loop_stalled_ms(l), 0);

    /* One call that does not come back for three seconds is both. */
    CHECK(loop_timer_add(l, 10, 0, takes, (void *)(uintptr_t)3000) != nullptr);
    CHECK(loop_run_once(l, 1000) == 0);
    CHECK(loop_run_once(l, 1000) == 0);
    CHECK_U64(loop_slow_turns(l, 0), 3);
    CHECK_U64(loop_slow_turns(l, 1), 2);
    CHECK_U64(loop_stalled_ms(l), 3000);

    CHECK_U64(loop_slow_turns(l, _Countof(LOOP_SLOW_MS)), 0);
    loop_free(l);
}

static void stopped_for_a_while(int sig)
{
    (void)sig;
    mono_advance(30000);
}

/* A process stopped while it waited and then continued has its wait ended
 * by the signal, with nothing to dispatch. That is time not running, which
 * the loop counts as such; it is not a stretch of the loop's own, and the
 * turn after it is as short as it was. */
static void test_a_wait_a_signal_ended_is_a_wait(void)
{
    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    CHECK(loop_run_once(l, 0) == 0);

    struct sigaction on = { .sa_handler = stopped_for_a_while }, was;
    sigemptyset(&on.sa_mask);
    CHECK(sigaction(SIGALRM, &on, &was) == 0);
    struct itimerval in = { .it_value = { .tv_usec = 20000 } };
    CHECK(setitimer(ITIMER_REAL, &in, nullptr) == 0);

    /* No timer and no limit: only the signal ends this. */
    uint64_t at = now_mono_ms();
    CHECK(loop_run_once(l, -1) == 0);
    CHECK_U64(now_mono_ms() - at, 30000);
    CHECK(sigaction(SIGALRM, &was, nullptr) == 0);

    CHECK(loop_run_once(l, 0) == 0);
    CHECK(loop_run_once(l, 0) == 0);
    CHECK_U64(loop_stalled_ms(l), 30000);
    CHECK_U64(loop_slow_turns(l, 0), 0);
    CHECK_U64(loop_slow_turns(l, 1), 0);
    /* And a turn like the three around it. */
    CHECK_U64(loop_turns(l), 4);
    loop_free(l);
}

static void count_event(void *ud, uint32_t events)
{
    (void)events;
    ++*(unsigned *)ud;
}

/* Each wait that ends is a turn of the loop, whatever ended it: its limit,
 * a timer coming due, something to read. */
static void test_turns_are_counted(void)
{
    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    CHECK_U64(loop_turns(l), 0);
    CHECK(loop_run_once(l, 0) == 0);
    CHECK_U64(loop_turns(l), 1);

    CHECK(loop_timer_add(l, 10, 0, takes, (void *)(uintptr_t)1) != nullptr);
    CHECK(loop_run_once(l, 1000) == 0);
    CHECK_U64(loop_turns(l), 2);

    int fds[2];
    CHECK(pipe(fds) == 0);
    unsigned seen = 0;
    CHECK(loop_add_fd(l, fds[0], EPOLLIN, count_event, &seen) == 0);
    CHECK(write(fds[1], "x", 1) == 1);
    CHECK(loop_run_once(l, 1000) == 0);
    CHECK_U64(seen, 1);
    CHECK_U64(loop_turns(l), 3);
    loop_del_fd(l, fds[0]);
    close(fds[0]);
    close(fds[1]);
    loop_free(l);
}

void suite_loop(void)
{
    test_run("loop/room-for-every-lane", test_room_for_every_lane);
    test_run("loop/timer-fires-in-any-slot", test_a_timer_fires_in_any_slot);
    test_run("loop/sleep-bounded-by-a-high-slot", test_the_sleep_is_bounded_by_a_high_slot);
    test_run("loop/timer-claimed-while-firing", test_a_timer_claimed_while_firing_is_reached);
    test_run("loop/a-stopped-clock-moves-by-the-wait", test_a_stopped_clock_moves_by_the_wait);
    test_run("loop/an-unlimited-wait-is-waited", test_an_unlimited_wait_is_waited);
    test_run("loop/a-running-clock-sleeps-the-wait", test_a_running_clock_sleeps_the_wait);
    test_run("loop/what-is-held-is-counted", test_what_is_held_is_counted);
    test_run("loop/a-long-stretch-between-waits-is-counted",
             test_a_long_stretch_between_waits_is_counted);
    test_run("loop/a-wait-a-signal-ended-is-a-wait", test_a_wait_a_signal_ended_is_a_wait);
    test_run("loop/turns-are-counted", test_turns_are_counted);
}
