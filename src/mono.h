/* mono.h -- the monotonic clock, and the one way the agent lets it pass.
 *
 * The agent reads the time from now_mono_ms() and waits in one place, the
 * event loop's epoll_wait, which asks mono_wait_ms() how long to wait and
 * tells mono_waited() when the wait ran out with nothing to do. For the agent
 * that is the kernel's clock and a wait as long as the loop asked for.
 *
 * The unit tests link this file built with LOGAGENT_MONO_FAKE, whose clock a
 * test can stop: from mono_fake() on it reads the same until something moves
 * it, and a wait that would have run out moves it on by its length instead of
 * sleeping. A 500 ms backoff then takes a test no longer than its work does,
 * and what a test says about time does not depend on what else the machine
 * was doing. A wait with no limit is waited as ever: only an event can end
 * it, and an event moves no clock. The agent's own build has no such clock:
 * there mono_fake() is false and the others do nothing.
 */
#ifndef LOGAGENT_MONO_H
#define LOGAGENT_MONO_H

#include <stdint.h>

/* CLOCK_MONOTONIC milliseconds. */
uint64_t now_mono_ms(void);

/* What epoll_wait is given for a wait of `timeout_ms` (-1: no limit), and,
 * after one that found nothing, the wait it was asked for. */
int  mono_wait_ms(int timeout_ms);
void mono_waited(int timeout_ms);

/* The unit tests' clock. mono_fake() stops it where it reads and says whether
 * it could; mono_advance() moves a stopped clock on; mono_real() lets it run
 * again from where it was, ahead of the kernel's by as much as it got ahead,
 * so that it never runs backwards. */
bool mono_fake(void);
void mono_advance(uint64_t ms);
void mono_real(void);

#endif /* LOGAGENT_MONO_H */
