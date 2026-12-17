#ifndef LOGAGENT_MONO_H
#define LOGAGENT_MONO_H

#include <stdint.h>

uint64_t now_mono_ms(void);

int  mono_wait_ms(int timeout_ms);
void mono_waited(int timeout_ms);

bool mono_fake(void);
void mono_advance(uint64_t ms);
void mono_real(void);

#endif
