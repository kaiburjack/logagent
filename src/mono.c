/* mono.c -- the monotonic clock; see mono.h. */
#include "mono.h"

#include <time.h>

static uint64_t kernel_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

#if defined(LOGAGENT_MONO_FAKE)

static bool     g_stopped; /* reads g_at until moved */
static uint64_t g_at;
static uint64_t g_ahead; /* running: how far ahead of the kernel's it is */

uint64_t now_mono_ms(void)
{
    return g_stopped ? g_at : kernel_ms() + g_ahead;
}

int mono_wait_ms(int timeout_ms)
{
    return g_stopped && timeout_ms > 0 ? 0 : timeout_ms;
}

void mono_waited(int timeout_ms)
{
    if (g_stopped && timeout_ms > 0)
        g_at += (uint64_t)timeout_ms;
}

bool mono_fake(void)
{
    if (!g_stopped) {
        g_at      = now_mono_ms();
        g_stopped = true;
    }
    return true;
}

void mono_advance(uint64_t ms)
{
    if (g_stopped)
        g_at += ms;
}

void mono_real(void)
{
    if (!g_stopped)
        return;
    uint64_t kernel = kernel_ms();
    g_ahead         = g_at > kernel ? g_at - kernel : 0;
    g_stopped       = false;
}

#else

uint64_t now_mono_ms(void)
{
    return kernel_ms();
}

int mono_wait_ms(int timeout_ms)
{
    return timeout_ms;
}

void mono_waited(int timeout_ms)
{
    (void)timeout_ms;
}

bool mono_fake(void)
{
    return false;
}

void mono_advance(uint64_t ms)
{
    (void)ms;
}

void mono_real(void) {}

#endif
