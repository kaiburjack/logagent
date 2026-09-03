#include "queue.h"

#include <stdlib.h>

static uint32_t round_up_pow2(uint32_t v)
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

bool rqueue_init(rqueue *q, uint32_t cap, uint64_t max_bytes)
{
    /* Everything but the allocation first, so that a failure cannot leave a
     * live capacity standing over a null items array with indices nobody
     * set. No caller touches a queue whose init failed, and this is what
     * keeps that from being the only thing that saves it. */
    uint32_t want  = round_up_pow2(cap);
    q->cap         = 0;
    q->head        = 0;
    q->tail        = 0;
    q->bytes       = 0;
    q->max_bytes   = max_bytes;
    /* One slot is always left empty so head == tail means empty, never full. */
    q->items = calloc(want, sizeof(*q->items));
    if (!q->items)
        return false;
    q->cap = want;
    return true;
}

void rqueue_free(rqueue *q)
{
    /* Abandoned, not settled: a queue is freed when its sink is torn down
     * with records still in it, and those reached nothing. Acknowledging them
     * would let the position move past bytes counted as dropped. */
    for (record *r = rqueue_pop(q); r; r = rqueue_pop(q))
        record_abandon(r);
    free(q->items);
    q->items = nullptr;
    q->cap   = 0;
}

uint32_t rqueue_len(const rqueue *q)
{
    return (q->tail - q->head) & (q->cap - 1);
}

bool rqueue_empty(const rqueue *q)
{
    return q->head == q->tail;
}

bool rqueue_full(const rqueue *q)
{
    return rqueue_len(q) + 1 >= q->cap || q->bytes >= q->max_bytes;
}

uint32_t rqueue_room(const rqueue *q)
{
    if (q->bytes >= q->max_bytes || q->cap == 0)
        return 0;
    uint32_t used = rqueue_len(q);
    /* One slot is always left empty -- see rqueue_init -- so the last usable
     * slot is cap - 1. */
    return used + 1 >= q->cap ? 0 : q->cap - 1 - used;
}

uint64_t rqueue_bytes(const rqueue *q)
{
    return q->bytes;
}

bool rqueue_push(rqueue *q, record *r)
{
    if (rqueue_full(q))
        return false;
    q->items[q->tail] = r;
    q->tail           = (q->tail + 1) & (q->cap - 1);
    q->bytes += record_footprint(r);
    return true;
}

record *rqueue_pop(rqueue *q)
{
    if (rqueue_empty(q))
        return nullptr;
    record *r = q->items[q->head];
    q->items[q->head] = nullptr;
    q->head           = (q->head + 1) & (q->cap - 1);
    q->bytes -= record_footprint(r);
    return r;
}

record *rqueue_peek(const rqueue *q)
{
    return rqueue_empty(q) ? nullptr : q->items[q->head];
}
