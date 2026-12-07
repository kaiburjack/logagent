/* test_loop.c -- the event loop's timers.
 *
 * The loop walks its timer table twice on every pass, once to learn how long
 * it may sleep and once to fire what is due, and it walks only as far as the
 * highest slot ever claimed. These hold it to what that must not change: a
 * timer fires whichever slot it is in, the sleep is bounded by the nearest
 * one wherever that sits, a slot given back is taken again, and a timer
 * claimed from inside a callback -- above everything the walk had in front
 * of it when it began -- is still reached. */
#include <stdlib.h>

#include "loop.h"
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
    clear();

    loop_timer *low[12];
    for (size_t i = 0; i < _Countof(low); i++)
        low[i] = loop_timer_add(l, 60000, 0, fired, (void *)(uintptr_t)i);
    loop_timer *high = loop_timer_add(l, 20, 0, fired, (void *)(uintptr_t)20);
    CHECK(high != nullptr);
    for (size_t i = 0; i < _Countof(low); i++)
        loop_timer_cancel(l, low[i]);

    /* One pass allowed to sleep for a second: it comes back when the timer
     * in the thirteenth slot is due, not when the second is up. Timed from
     * the loop's own clock, which the deadline counts from: it was read when
     * the loop was made, and getting from there to here takes a while under
     * valgrind. */
    uint64_t before = loop_now_ms(l);
    CHECK(loop_run_once(l, 1000) == 0);
    uint64_t took = now_mono_ms() - before;
    CHECK(took >= 15);
    CHECK(took < 500);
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
    CHECK(g_fired[32] >= 4);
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

/* Every sink may be told to open sixteen lanes and each lane has a timer: a
 * hundred and fifty at once are all given one, and given back they are
 * there to be had again. */
static void test_room_for_every_lane(void)
{
    evloop *l = loop_new();
    CHECK(l != nullptr);
    if (!l)
        return;
    enum { MANY = 150 };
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

void suite_loop(void)
{
    test_run("loop/room-for-every-lane", test_room_for_every_lane);
    test_run("loop/timer-fires-in-any-slot", test_a_timer_fires_in_any_slot);
    test_run("loop/sleep-bounded-by-a-high-slot", test_the_sleep_is_bounded_by_a_high_slot);
    test_run("loop/timer-claimed-while-firing", test_a_timer_claimed_while_firing_is_reached);
}
