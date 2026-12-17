/* mono.h -- the monotonic clock, and the event loop's wait.
 *
 * The agent reads the time from now_mono_ms() and waits only in epoll_wait,
 * which takes its timeout from mono_wait_ms() and calls mono_waited() when it
 * timed out with no events.
 *
 * Unit tests build this file with LOGAGENT_MONO_FAKE: after mono_fake() the
 * clock stands still until moved, and a timed wait advances it instead of
 * sleeping, so tests about time run fast and do not depend on machine load. A
 * wait with no limit still blocks until an event. In the agent's build
 * mono_fake() returns false and the others pass through.
 */
#ifndef LOGAGENT_MONO_H
#define LOGAGENT_MONO_H

#include <stdint.h>

/* CLOCK_MONOTONIC milliseconds. */
uint64_t now_mono_ms(void);

/* mono_wait_ms: the timeout to give epoll_wait for `timeout_ms` (-1: none).
 * mono_waited: called with the same value after a wait with no events. */
int  mono_wait_ms(int timeout_ms);
void mono_waited(int timeout_ms);

/* Test clock. mono_fake() stops it and returns whether it could;
 * mono_advance() moves a stopped clock on; mono_real() restarts it from where
 * it stood, ahead of the kernel's clock if needed, so it never goes back. */
bool mono_fake(void);
void mono_advance(uint64_t ms);
void mono_real(void);

#endif /* LOGAGENT_MONO_H */
