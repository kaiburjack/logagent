#include "queue.h"

#include <stdlib.h>

bool rqueue_init(rqueue *q, uint32_t cap, uint64_t max_bytes)
{
    /* Set the fields before the allocation, so that a failed allocation leaves
     * cap at 0 with valid indices, not a capacity with a null array. */
    uint32_t want  = round_up_pow2(cap);
    q->cap         = 0;
    q->head        = 0;
    q->tail        = 0;
    q->bytes       = 0;
    q->max_bytes   = max_bytes;
    /* One slot always stays empty, so head == tail means empty, never full. */
    q->items = calloc(want, sizeof(*q->items));
    if (!q->items)
        return false;
    q->cap = want;
    return true;
}

void rqueue_free(rqueue *q)
{
    /* Abandon the records instead of acknowledging them. They reached no
     * destination, and acknowledging them would move the read position past
     * them. */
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
    /* One slot stays empty (see rqueue_init). */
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
