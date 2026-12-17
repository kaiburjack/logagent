#ifndef LOGAGENT_CPUSTAT_H
#define LOGAGENT_CPUSTAT_H

#include <stdint.h>

void cpustat_init(bool want_instructions);

uint64_t cpustat_cpu_ms(void);

bool cpustat_instructions(uint64_t *out);

#define CPUSTAT_PERF_ATTR_SIZE 64
void cpustat_instruction_attr(unsigned char out[CPUSTAT_PERF_ATTR_SIZE]);

typedef struct {
    uint64_t voluntary;
    uint64_t involuntary;
    uint64_t minor_faults;
    uint64_t major_faults;
} cpustat_usage;

bool cpustat_usage_read(cpustat_usage *out);

typedef struct {
    uint64_t periods;
    uint64_t throttled_periods;
    uint64_t throttled_ms;
} cpustat_throttle;

bool cpustat_throttle_parse(const char *text, cpustat_throttle *out);

void cpustat_free(void);

#endif
