/* queue.h -- a bounded FIFO queue of records. Each sink has one.
 *
 * The queue is bounded by slot count and by total bytes. Record sizes vary by
 * a factor of a thousand, so only a byte bound limits memory.
 *
 * rqueue_push() takes over the caller's reference, and rqueue_pop() returns
 * it to the caller. A failed push leaves the reference with the caller. */
#ifndef LOGAGENT_QUEUE_H
#define LOGAGENT_QUEUE_H

#include <stdint.h>

#include "record.h"

/* Returns the smallest power of two that is at least `v`, and at least 2.
 * `v` must not be above 2^31. */
static inline uint32_t round_up_pow2(uint32_t v)
{
    if (v < 2)
        return 2;
    v--;
    v |= v >> 1;
    v |= v >> 2;
    v |= v >> 4;
    v |= v >> 8;
    v |= v >> 16;
    return v + 1;
}

typedef struct {
    record **items;
    uint32_t cap; /* power of two */
    uint32_t head;
    uint32_t tail;
    uint64_t bytes;
    uint64_t max_bytes;
} rqueue;

bool rqueue_init(rqueue *q, uint32_t cap, uint64_t max_bytes);
/* Frees the queue. Records still in it are abandoned (see record_abandon), not
 * acknowledged. Their read position does not advance, so a restart reads those
 * bytes again. */
void rqueue_free(rqueue *q);

bool    rqueue_push(rqueue *q, record *r); /* false if full (takes no ref) */
record *rqueue_pop(rqueue *q);             /* nullptr if empty */
record *rqueue_peek(const rqueue *q);

uint32_t rqueue_len(const rqueue *q);
bool     rqueue_empty(const rqueue *q);
bool     rqueue_full(const rqueue *q);
/* Returns the number of free slots, so that a producer can size its next
 * read. Returns 0 once the byte limit is reached. */
uint32_t rqueue_room(const rqueue *q);
uint64_t rqueue_bytes(const rqueue *q);

#endif /* LOGAGENT_QUEUE_H */
