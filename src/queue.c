#include "queue.h"

#include <stdlib.h>

bool rqueue_init(rqueue *q, uint32_t cap, uint64_t max_bytes)
{
    uint32_t want  = round_up_pow2(cap);
    q->cap         = 0;
    q->head        = 0;
    q->tail        = 0;
    q->bytes       = 0;
    q->max_bytes   = max_bytes;
    q->items = calloc(want, sizeof(*q->items));
    if (!q->items)
        return false;
    q->cap = want;
    return true;
}

void rqueue_free(rqueue *q)
{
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

static record *take(rqueue *q, bool handoff)
{
    if (rqueue_empty(q))
        return nullptr;
    record *r = q->items[q->head];
    size_t bytes = record_footprint(r);
    if (handoff) {
        r = record_for_handoff(r);
        if (!r)
            return nullptr;
    }
    q->items[q->head] = nullptr;
    q->head           = (q->head + 1) & (q->cap - 1);
    if (rqueue_empty(q))
        q->head = q->tail = 0;
    q->bytes -= bytes;
    return r;
}

record *rqueue_pop(rqueue *q)
{
    return take(q, false);
}

record *rqueue_pop_for_handoff(rqueue *q)
{
    return take(q, true);
}

record *rqueue_peek(const rqueue *q)
{
    return rqueue_empty(q) ? nullptr : q->items[q->head];
}
