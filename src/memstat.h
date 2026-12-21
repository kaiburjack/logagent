#ifndef LOGAGENT_MEMSTAT_H
#define LOGAGENT_MEMSTAT_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t mallocs;
    uint64_t callocs;
    uint64_t reallocs;
    uint64_t frees;
} memstat_counts;

void memstat_read(memstat_counts *out);

void memstat_thread_uncounted(void);

uint64_t memstat_live_blocks(void);

bool memstat_counting(void);

bool memstat_live_reliable(void);

typedef struct {
    uint64_t in_use;
    uint64_t heap_free;
    uint64_t mmapped;
    uint64_t releasable;
    uint64_t arena;
} memstat_heap;

void memstat_heap_read(memstat_heap *out);

bool memstat_heap_known(void);

typedef struct {
    uint64_t working_set;
    uint64_t active_file;
} memstat_cgroup;

memstat_cgroup memstat_cgroup_parse(uint64_t current, const char *stat);

bool memstat_can_fail(void);
void memstat_fail_nth(uint64_t n);
void memstat_fail_size(size_t bytes);
uint64_t memstat_failed(void);

#endif
