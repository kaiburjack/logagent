/* queue.h -- a bounded FIFO of records, one per sink.
 *
 * Bounded by both slot count and total bytes, because log records vary in size
 * by three orders of magnitude and only a byte bound actually caps memory.
 *
 * Reference ownership is transfer-based: rqueue_push() takes over a reference
 * the caller already holds, and rqueue_pop() hands it back. A push that fails
 * leaves the caller's reference alone, which is what makes the backpressure
 * path in the pipeline a plain if-statement.
 */
#ifndef LOGAGENT_QUEUE_H
#define LOGAGENT_QUEUE_H

#include <stdint.h>

#include "record.h"

typedef struct {
    record **items;
    uint32_t cap; /* power of two */
    uint32_t head;
    uint32_t tail;
    uint64_t bytes;
    uint64_t max_bytes;
} rqueue;

bool rqueue_init(rqueue *q, uint32_t cap, uint64_t max_bytes);
/* Abandons every record still held: they are freed without settling their
 * source, so a restart reads those bytes again. See record_abandon. */
void rqueue_free(rqueue *q);

bool    rqueue_push(rqueue *q, record *r); /* false when full: no ref taken */
record *rqueue_pop(rqueue *q);             /* nullptr when empty */
record *rqueue_peek(const rqueue *q);

uint32_t rqueue_len(const rqueue *q);
bool     rqueue_empty(const rqueue *q);
bool     rqueue_full(const rqueue *q);
/* Slots still free, which is what a producer sizing its next read wants: a
 * full queue is a refusal, and a refusal is what leaves a read's remainder
 * buffered. Zero once the byte cap is reached, whatever the slot count says. */
uint32_t rqueue_room(const rqueue *q);
uint64_t rqueue_bytes(const rqueue *q);

#endif /* LOGAGENT_QUEUE_H */
