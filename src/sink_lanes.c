/* sink_lanes.c -- several of one sink, so that several batches are in flight.
 *
 * A sink sends a batch and waits for the answer before it sends the next,
 * which is what makes "delivered" and "safe to forget" one event and is also
 * its ceiling: a batch for every round trip, however fast the lines arrive.
 * batches_in_flight above one lifts that the way Google's own logging client
 * does, with more senders: up to that many of the configured sink -- lanes --
 * behind the one queue the pipeline submits to.
 *
 * The setting is a ceiling and the load decides what is under it. The first
 * lane is made with the sink. Another is made when a batch is ready and every
 * lane there is has one out, and is closed again when it has had nothing to
 * send for LANE_REST_MS; so a node that is not in a hurry has one connection
 * and one lane's memory whatever the ceiling, a node that is has as many as
 * its lines need, and when the hurry is over it is back to one.
 *
 * The queue is where records wait, and the only place. A lane is handed a
 * batch out of it when the lane has nothing in hand, and sends it at once.
 * What makes a batch is what makes one for a sink on its own:
 *
 *   - batch_entries records are waiting, or batch_bytes of them, or the
 *     queue is as full as it gets;
 *   - or what is waiting has waited batch_timeout;
 *   - or the pipeline has said that reading has stopped, and no lane has a
 *     batch out: nothing more is coming until something is sent. While a
 *     lane does have one out, its answer is what lets more be read, and what
 *     is waiting is the start of the batch that reading fills.
 *
 * A destination that is refusing batches gets no more of them. While any
 * lane is trying a batch again nothing is handed out and no lane is made:
 * what the lanes already hold they keep and retry, the queue fills behind
 * them, and the pipeline stops reading, as it does behind one sink. The most
 * that is ever held is therefore the queue and one batch for each lane,
 * however long the outage; the files hold the rest. When a retry goes
 * through, handing out resumes, to every lane at once.
 *
 * Nothing here knows what kind of sink a lane is. Each has its own
 * connection and its own retries -- what it can share with the first, it is
 * given the chance to take from it when it is opened -- and each
 * acknowledges its own records: a record's place in its file is settled record by record,
 * so batches answered out of order are nothing the checkpoint can see. What a
 * destination makes of entries that arrive out of order is its own affair.
 *
 * The lanes share the sink's name, and so its metric series: what each one
 * sends, drops and retries is counted where it always was.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "sink.h"

/* How long a lane other than the first is kept with nothing to send. Long
 * enough that traffic which comes in waves does not pay a connection, a
 * handshake and a set of credentials for every wave. */
static constexpr uint64_t LANE_REST_MS = 30000;

/* How long a lane that could not be made is left before it is tried again. */
static constexpr uint64_t LANE_RETRY_MS = 5000;

typedef struct {
    sink    *s;
    bool     idle; /* had nothing in hand when last looked at */
    uint64_t idle_since_ms;
} lane;

typedef struct {
    sink         base;
    evloop      *loop;
    loop_timer  *timer;
    sink_lane_fn make;
    void        *make_ud;
    lane        *lane;
    uint32_t     cap; /* batches_in_flight: the most lanes there may be */

    uint32_t batch_entries;
    uint64_t batch_bytes;
    uint64_t batch_timeout_ms;

    /* Since when the queue has had something in it that is not a batch yet;
     * `gathering` says whether that is the case at all. */
    bool     gathering;
    uint64_t since_ms;
    /* The pipeline has stopped reading. Stays set until the queue is empty,
     * like the flag of the same name in every sink. */
    bool flush_now;

    bool     make_failed;
    uint64_t make_failed_ms;

    /* The most lanes that had a batch out at once since the gauge was last
     * sampled. */
    /* The most batches out at once, and when that was: a peak a second old
     * gives way to whatever comes next. */
    uint32_t most_out;
    uint64_t most_out_ms;
    metric  *m_in_flight;
} lanes_sink;

sink_config sink_lane_config(const sink_config *sc)
{
    /* The sink as configured, with a queue that holds the one batch a lane
     * is handed and no more: the last record of a batch may be the one that
     * takes it past batch_bytes, and a queue stops taking records only once
     * it is past its own. */
    sink_config one       = *sc;
    uint32_t batch        = sink_batch_entries(sc);
    one.batches_in_flight = 1;
    one.queue_records     = batch + 1 < 16 ? 16 : batch + 1;
    one.queue_bytes       = sink_batch_bytes(sc);
    return one;
}

/* Whether what is waiting is a batch by size, whatever the clock says. */
static bool whole_batch(const lanes_sink *ls)
{
    const rqueue *q = &ls->base.q;
    return rqueue_len(q) >= ls->batch_entries || rqueue_bytes(q) >= ls->batch_bytes ||
           rqueue_full(q);
}

/* Whether the destination is refusing batches: some lane is trying its own
 * again for the destination's sake. One that holds aside records refused
 * for something about them alone is not: see sink_holds_aside(). */
static bool any_retrying(const lanes_sink *ls)
{
    for (uint32_t i = 0; i < ls->cap; i++)
        if (ls->lane[i].s && sink_retrying(ls->lane[i].s) && !sink_holds_aside(ls->lane[i].s))
            return true;
    return false;
}

/* A lane that holds records aside and has been handed nothing since: what it
 * is handed goes out beside them. `now` asks for one whose next attempt is
 * not waiting out a backoff. */
static sink *aside_lane(const lanes_sink *ls, bool now)
{
    for (uint32_t i = 0; i < ls->cap; i++) {
        sink *s = ls->lane[i].s;
        if (s && rqueue_empty(&s->q) && sink_holds_aside(s) && sink_retrying(s) != now)
            return s;
    }
    return nullptr;
}

static uint32_t busy_lanes(const lanes_sink *ls)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < ls->cap; i++)
        n += ls->lane[i].s && !sink_quiet(ls->lane[i].s);
    return n;
}

static sink *open_lane(lanes_sink *ls, uint64_t now_ms)
{
    if (ls->make_failed && now_ms - ls->make_failed_ms < LANE_RETRY_MS)
        return nullptr;

    /* What a sink has to say at info when it is made -- where it writes,
     * what it lowered to the destination's limits -- the first lane said
     * when the agent started. */
    log_level was = log_get_level();
    if (was == LOG_INFO)
        log_set_level(LOG_WARN);
    sink *s = ls->make(ls->make_ud);
    log_set_level(was);

    ls->make_failed    = !s;
    ls->make_failed_ms = now_ms;
    if (!s) {
        log_warn("sink %s: could not open another lane; carrying on with those there are",
                 ls->base.name);
        return nullptr;
    }
    /* What the first lane has that this one would otherwise have to get for
     * itself, with its first batch waiting on it. */
    if (s->vt->adopt)
        s->vt->adopt(s, ls->lane[0].s);
    s->wait.lane = true; /* this sink counts the time for all of them */
    return s;
}

/* A lane to hand a batch to. One that holds records aside first, and sends
 * them with it -- as a sink on its own sends what it holds with whatever it
 * takes next, rather than alone to be refused alone. Then one with nothing
 * in hand, or one more if there may be one more. Last, one that holds
 * records aside while it waits out a backoff: the batch goes when that is
 * over, rather than waiting for as long as those records are held. */
static sink *free_lane(lanes_sink *ls, uint64_t now_ms)
{
    sink *aside = aside_lane(ls, true);
    if (aside)
        return aside;
    for (uint32_t i = 0; i < ls->cap; i++)
        if (ls->lane[i].s && sink_quiet(ls->lane[i].s))
            return ls->lane[i].s;
    for (uint32_t i = 1; i < ls->cap; i++) {
        if (ls->lane[i].s)
            continue;
        ls->lane[i] = (lane){ .s = open_lane(ls, now_ms) };
        if (ls->lane[i].s) {
            log_debug("sink %s: lane %u opened", ls->base.name, i + 1);
            return ls->lane[i].s;
        }
        break;
    }
    return aside_lane(ls, false);
}

/* Closes every lane but the first that has rested long enough. Returns how
 * long until the next one has, or UINT64_MAX when none is resting. */
static uint64_t close_rested(lanes_sink *ls, uint64_t now_ms)
{
    uint64_t next = UINT64_MAX;
    for (uint32_t i = 1; i < ls->cap; i++) {
        lane *ln = &ls->lane[i];
        if (!ln->s)
            continue;
        if (!sink_quiet(ln->s)) {
            ln->idle = false;
            continue;
        }
        if (!ln->idle) {
            ln->idle          = true;
            ln->idle_since_ms = now_ms;
        }
        uint64_t rested = now_ms - ln->idle_since_ms;
        if (rested >= LANE_REST_MS) {
            log_debug("sink %s: lane %u closed, with nothing to send", ls->base.name, i + 1);
            ls->base.taken += sink_taken(ln->s);
            sink_destroy(ln->s);
            *ln = (lane){ 0 };
        } else if (LANE_REST_MS - rested < next) {
            next = LANE_REST_MS - rested;
        }
    }
    return next;
}

/* A batch from the head of the queue into a lane that has nothing, which
 * sends it on its next tick: see tick_lanes(). */
static void hand(lanes_sink *ls, sink *to, uint64_t now_ms)
{
    rqueue  *q     = &ls->base.q;
    uint64_t bytes = 0;
    for (uint32_t n = 0; n < ls->batch_entries && bytes < ls->batch_bytes; n++) {
        record *r = rqueue_peek(q);
        /* Straight into the lane's queue rather than through sink_submit: it
         * was counted as submitted when the pipeline gave it to this sink,
         * and is the same submission still. */
        if (!r || !rqueue_push(&to->q, r))
            break;
        bytes += record_footprint(r);
        (void)rqueue_pop(q);
    }
    /* What is left starts waiting now. */
    ls->since_ms = now_ms;
}

static bool tick_lanes(lanes_sink *ls, uint64_t now_ms)
{
    bool more = false;
    for (uint32_t i = 0; i < ls->cap; i++) {
        sink *s = ls->lane[i].s;
        if (!s)
            continue;
        /* A lane only ever holds what it was handed, and what it was handed
         * is to go: it is told so on every tick it has anything, because a
         * sink takes being told as meant for the one request it then sends.
         * A destination that takes less in a request than it was handed --
         * a limit of its own, a push that closes at a byte ceiling, entries
         * carried over for size -- leaves the rest in the lane's hand, and
         * told once that rest would sit out batch_timeout, the lane counted
         * as busy for all of it. */
        /* Except what a lane holds aside, with nothing handed to go beside
         * it: told to go, it would go alone, be refused alone, and the lane
         * back off with a batch's worth of room in it. Left, it goes beside
         * the next batch, or alone when its own wait is over. */
        if (!sink_quiet(s) && !(sink_holds_aside(s) && rqueue_empty(&s->q)))
            sink_request_flush(s);
        if (sink_tick(s, now_ms))
            more = true;
    }
    return more;
}

static bool lanes_tick(sink *s, uint64_t now_ms)
{
    lanes_sink *ls     = (lanes_sink *)s;
    rqueue     *q      = &s->q;
    uint32_t    wholes = 0;

    /* The lanes first: an answer that has arrived is settled here, and the
     * lane it came back to has nothing in hand again. */
    bool more = tick_lanes(ls, now_ms);

    if (!rqueue_empty(q) && !ls->gathering) {
        ls->gathering = true;
        ls->since_ms  = now_ms;
    }
    if (!rqueue_empty(q) && !any_retrying(ls)) {
        for (sink *to; whole_batch(ls) && (to = free_lane(ls, now_ms)) != nullptr; wholes++)
            hand(ls, to, now_ms);

        /* Less than a batch. It goes when it has waited its time, or when
         * nothing more is coming until it does: reading has stopped and no
         * lane is out with a batch whose answer would start it again. A file
         * whose allowance is not a whole number of batches would otherwise
         * send the odd lines on a spare lane every round trip -- a request
         * for forty-eight entries beside each one for a thousand. */
        bool part = false;
        if (!rqueue_empty(q) && !whole_batch(ls)) {
            bool timed_out = now_ms - ls->since_ms >= ls->batch_timeout_ms;
            bool stuck     = ls->flush_now && !busy_lanes(ls);
            sink *to       = timed_out || stuck ? free_lane(ls, now_ms) : nullptr;
            if (to) {
                hand(ls, to, now_ms);
                part = true;
            }
        }
        /* Sent in this tick, not in whichever comes next. */
        if ((wholes || part) && tick_lanes(ls, now_ms))
            more = true;
    }

    uint32_t out = busy_lanes(ls);
    if (out >= ls->most_out || now_ms - ls->most_out_ms >= 1000) {
        ls->most_out    = out;
        ls->most_out_ms = now_ms;
    }

    /* Read before it is cleared: a hand that took everything there was has
     * still made room in a queue that reading had stopped for. */
    bool     stopped = ls->flush_now;
    uint64_t wake    = close_rested(ls, now_ms);
    if (rqueue_empty(q)) {
        ls->gathering = false;
        ls->flush_now = false;
    } else if (!whole_batch(ls)) {
        /* Woken when the wait is over. Not when it already is: then what is
         * waiting is waiting for a lane, and a lane coming free is an answer
         * arriving, which wakes the loop by itself. */
        uint64_t waited = now_ms - ls->since_ms;
        if (waited < ls->batch_timeout_ms && ls->batch_timeout_ms - waited < wake)
            wake = ls->batch_timeout_ms - waited;
    }
    if (wake != UINT64_MAX)
        loop_timer_set(ls->loop, ls->timer, wake);

    /* Reading had stopped and there is room again: go round at once rather
     * than when something else wakes the loop. */
    return more || (wholes && stopped);
}

static bool lanes_quiet(const sink *s)
{
    return busy_lanes((const lanes_sink *)s) == 0;
}

static void lanes_flush(sink *s)
{
    ((lanes_sink *)s)->flush_now = true;
}

static bool lanes_retrying(const sink *s)
{
    return any_retrying((const lanes_sink *)s);
}

/* What the lane furthest from delivering waits for, in sink_wait's order: a
 * batch one of them is trying again before a request another has out, and
 * that before a batch not sent yet. One lane's refused batch is what holds
 * every lane, and a request out is what the queue behind it waits for. */
static unsigned lanes_waits(const sink *s)
{
    const lanes_sink *ls = (const lanes_sink *)s;
    unsigned          on = SINK_WAIT_NOTHING;
    for (uint32_t i = 0; i < ls->cap; i++) {
        unsigned its = ls->lane[i].s ? sink_waits(ls->lane[i].s) : (unsigned)SINK_WAIT_NOTHING;
        if (its > on)
            on = its;
    }
    return on;
}

/* Whether some lane holds records aside, refused for something about them
 * alone. Not asked by the lanes themselves -- aside_lane() is -- but by
 * whoever has to know whether this sink can still deliver what it holds: a
 * removed one that only holds such records is let go after
 * shutdown.drain_timeout, as one that is retrying is. */
static bool lanes_holds_aside(const sink *s)
{
    const lanes_sink *ls = (const lanes_sink *)s;
    for (uint32_t i = 0; i < ls->cap; i++)
        if (ls->lane[i].s && sink_holds_aside(ls->lane[i].s))
            return true;
    return false;
}

/* Every lane's queue and batch: the lanes are sinks of their own behind this
 * one's queue, which sink_oldest() has already looked at. */
/* Each lane counts what its own requests delivered, and a lane that closes
 * leaves its count to this sink's own, so the sum only grows. */
static uint64_t lanes_taken(const sink *s)
{
    const lanes_sink *ls = (const lanes_sink *)s;
    uint64_t          n  = s->taken;
    for (uint32_t i = 0; i < ls->cap; i++)
        if (ls->lane[i].s)
            n += sink_taken(ls->lane[i].s);
    return n;
}

static bool lanes_oldest(const sink *s, uint32_t *read_ms)
{
    const lanes_sink *ls  = (const lanes_sink *)s;
    bool              any = false;
    for (uint32_t i = 0; i < ls->cap; i++) {
        uint32_t t;
        if (!ls->lane[i].s || !sink_oldest(ls->lane[i].s, &t))
            continue;
        if (!any || (int32_t)(t - *read_ms) < 0)
            *read_ms = t;
        any = true;
    }
    return any;
}

/* Each lane's own, the first that fails named by its index. */
static bool lanes_check(const sink *s, char *why, size_t why_len)
{
    const lanes_sink *ls = (const lanes_sink *)s;
    for (uint32_t i = 0; i < ls->cap; i++) {
        char said[192];
        if (ls->lane[i].s && !sink_check(ls->lane[i].s, said, sizeof(said))) {
            snprintf(why, why_len, "lane %u: %s", i, said);
            return false;
        }
    }
    return true;
}

static void lanes_sample(sink *s, uint64_t now_ms, uint32_t *records, uint64_t *bytes)
{
    lanes_sink *ls = (lanes_sink *)s;
    for (uint32_t i = 0; i < ls->cap; i++) {
        if (!ls->lane[i].s)
            continue;
        *records += rqueue_len(&ls->lane[i].s->q);
        *bytes += rqueue_bytes(&ls->lane[i].s->q);
    }
    /* Sampled when it is read, so the peak is the last second's by its age
     * rather than by a sampler resetting it. */
    uint32_t out = busy_lanes(ls);
    if (now_ms - ls->most_out_ms < 1000 && ls->most_out > out)
        out = ls->most_out;
    metric_set(ls->m_in_flight, out);
}

static void lanes_zero(sink *s)
{
    metric_set(((lanes_sink *)s)->m_in_flight, 0);
}

/* What the lanes hold, each as the sink they are lanes of was told to: it
 * was all read before what that sink still has queued. */
static void lanes_put_down(sink *s)
{
    lanes_sink *ls = (lanes_sink *)s;
    for (uint32_t i = 0; i < ls->cap; i++)
        if (ls->lane[i].s) {
            ls->lane[i].s->leaving = s->leaving;
            sink_put_down_all(ls->lane[i].s);
        }
}

static void lanes_destroy(sink *s)
{
    lanes_sink *ls = (lanes_sink *)s;
    /* The first last: the others may be using what is its. Each puts down
     * what it still holds as the sink they are lanes of was told to. */
    for (uint32_t i = ls->cap; i-- > 0;)
        if (ls->lane[i].s) {
            ls->lane[i].s->leaving = s->leaving;
            sink_destroy(ls->lane[i].s);
        }
    if (ls->timer)
        loop_timer_cancel(ls->loop, ls->timer);
    free(ls->lane);
    free(ls);
}

static const sink_vtable LANES_VT = {
    .type     = "lanes",
    .tick     = lanes_tick,
    .put_down = lanes_put_down,
    .destroy  = lanes_destroy,
    .quiet    = lanes_quiet,
    .flush    = lanes_flush,
    .sample   = lanes_sample,
    .zero     = lanes_zero,
    .retrying    = lanes_retrying,
    .waits       = lanes_waits,
    .holds_aside = lanes_holds_aside,
    .taken       = lanes_taken,
    .oldest      = lanes_oldest,
    .check    = lanes_check,
};

sink *sink_lanes_new(const sink_config *sc, evloop *l, sink_lane_fn make, void *ud)
{
    lanes_sink *ls = calloc(1, sizeof(*ls));
    if (!ls)
        return nullptr;
    ls->loop    = l;
    ls->make    = make;
    ls->make_ud = ud;
    ls->cap     = sc->batches_in_flight;
    ls->lane    = calloc(ls->cap, sizeof(*ls->lane));
    ls->timer   = loop_timer_new(l, nullptr, nullptr);
    if (!ls->lane || !ls->timer ||
        !sink_init(&ls->base, sc->name, &LANES_VT, sc->queue_records, sc->queue_bytes)) {
        if (ls->timer)
            loop_timer_cancel(l, ls->timer);
        free(ls->lane);
        free(ls);
        return nullptr;
    }
    ls->batch_entries    = sink_batch_entries(sc);
    ls->batch_bytes      = sink_batch_bytes(sc);
    ls->batch_timeout_ms = sc->batch_timeout_ms;
    ls->m_in_flight      = metrics_series(
        metrics_define("logagent_sink_batches_in_flight", METRIC_GAUGE,
                       "The most batches a sink with batches_in_flight above one had sent and "
                       "not had answered at once, in the last second.",
                       "sink"),
        sc->name);

    /* The first lane now, so that a sink that cannot be made is a start that
     * fails and says why. */
    ls->lane[0].s = make(ud);
    if (!ls->lane[0].s) {
        sink_destroy(&ls->base);
        return nullptr;
    }
    ls->lane[0].s->wait.lane = true; /* this sink counts the time for all of them */
    log_info("sink %s: up to %u batches in flight", sc->name, ls->cap);
    return &ls->base;
}
