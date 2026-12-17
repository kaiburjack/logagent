/* sink_lanes.c -- several copies of one sink, for several batches in flight.
 *
 * A sink waits for one batch's response before sending the next, so
 * "delivered" and "safe to forget" are one event, at one batch per round
 * trip. batches_in_flight above one puts up to that many copies (lanes)
 * behind the one queue the pipeline submits to.
 *
 * Load decides the count: the first lane is made with the sink, another when
 * a batch is ready and every lane has one out. Extra lanes close after
 * LANE_REST_MS idle.
 *
 * A lane with nothing in hand is handed a batch from the queue and sends it
 * at once. A batch is ready, as for a single sink, when it is full, when it
 * has waited batch_timeout, or when reading has stopped and no lane has a
 * batch out. While any lane retries, nothing is handed out and no lane is
 * made, so at most the queue plus one batch per lane is held.
 *
 * Each lane has its own connection and retries and acknowledges its own
 * records; checkpoints settle record by record, so order does not matter.
 * Lanes share the sink's name and metric series. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "sink.h"

/* How long an extra lane stays idle, so bursty traffic does not pay a
 * connection, handshake and credentials per burst. */
static constexpr uint64_t LANE_REST_MS = 30000;

/* How long after a failed make before trying again. */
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

    /* Since when the queue has held less than a batch, if `gathering`. */
    bool     gathering;
    uint64_t since_ms;
    /* The pipeline stopped reading; set until the queue is empty. */
    bool flush_now;

    bool     make_failed;
    uint64_t make_failed_ms;

    /* The most batches out at once, and when; it lasts a second. */
    uint32_t most_out;
    uint64_t most_out_ms;
    metric  *m_in_flight;
} lanes_sink;

sink_config sink_lane_config(const sink_config *sc)
{
    /* The sink as configured, with a queue for the one batch a lane is
     * handed: a queue stops taking records only once past its byte limit, so
     * a batch's last record may take it past batch_bytes. */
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

/* Whether the destination is refusing batches: some lane is retrying, other
 * than for records held aside (sink_holds_aside()). */
static bool any_retrying(const lanes_sink *ls)
{
    for (uint32_t i = 0; i < ls->cap; i++)
        if (ls->lane[i].s && sink_retrying(ls->lane[i].s) && !sink_holds_aside(ls->lane[i].s))
            return true;
    return false;
}

/* A lane holding records aside with nothing handed since; a batch handed to
 * it goes out with them. `now`: one not waiting out a backoff. */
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

    /* Quiet a new sink's info lines: the first lane logged them at start. */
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
    /* Share what the first lane already fetched, so no batch waits for it. */
    if (s->vt->adopt)
        s->vt->adopt(s, ls->lane[0].s);
    s->wait.lane = true; /* this sink counts the time for all of them */
    return s;
}

/* A lane to hand a batch to: first one holding records aside, so they do not
 * go alone to be refused alone; then an idle or new one; last, one holding
 * records aside during a backoff. */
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

/* Moves a batch from the queue head into an idle lane, which sends it on its
 * next tick: see tick_lanes(). */
static void hand(lanes_sink *ls, sink *to, uint64_t now_ms)
{
    rqueue  *q     = &ls->base.q;
    uint64_t bytes = 0;
    for (uint32_t n = 0; n < ls->batch_entries && bytes < ls->batch_bytes; n++) {
        record *r = rqueue_peek(q);
        /* Not sink_submit: it was counted as submitted already. */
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
        /* Flush a lane on every tick it holds anything: a sink takes a flush
         * as meant for its next request only, so leftovers would wait out
         * batch_timeout. Except records held aside with nothing handed: they
         * would be refused alone, so they wait for the next batch. */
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

    /* Lanes first: responses that arrived are settled, freeing their lanes. */
    bool more = tick_lanes(ls, now_ms);

    if (!rqueue_empty(q) && !ls->gathering) {
        ls->gathering = true;
        ls->since_ms  = now_ms;
    }
    if (!rqueue_empty(q) && !any_retrying(ls)) {
        for (sink *to; whole_batch(ls) && (to = free_lane(ls, now_ms)) != nullptr; wholes++)
            hand(ls, to, now_ms);

        /* Less than a batch goes after batch_timeout, or when reading has
         * stopped and no lane's response would restart it; else odd lines
         * would take a spare lane every round trip. */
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
        /* Sent in this tick, not the next. */
        if ((wholes || part) && tick_lanes(ls, now_ms))
            more = true;
    }

    uint32_t out = busy_lanes(ls);
    if (out >= ls->most_out || now_ms - ls->most_out_ms >= 1000) {
        ls->most_out    = out;
        ls->most_out_ms = now_ms;
    }

    /* Read before it is cleared: a hand that emptied the queue still made
     * room for reading that had stopped. */
    bool     stopped = ls->flush_now;
    uint64_t wake    = close_rested(ls, now_ms);
    if (rqueue_empty(q)) {
        ls->gathering = false;
        ls->flush_now = false;
    } else if (!whole_batch(ls)) {
        /* Wake when the wait is over; if it is, a lane freed by a response
         * (which wakes the loop) is what it waits for. */
        uint64_t waited = now_ms - ls->since_ms;
        if (waited < ls->batch_timeout_ms && ls->batch_timeout_ms - waited < wake)
            wake = ls->batch_timeout_ms - waited;
    }
    if (wake != UINT64_MAX)
        loop_timer_set(ls->loop, ls->timer, wake);

    /* Reading had stopped and there is room again: go round at once. */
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

/* The worst wait among the lanes, by sink_wait's order: a retried batch (it
 * holds every lane), then a request out, then a batch not yet sent. */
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

/* Whether some lane holds records aside: a removed sink holding only such
 * records is let go after shutdown.drain_timeout, as a retrying one is. */
static bool lanes_holds_aside(const sink *s)
{
    const lanes_sink *ls = (const lanes_sink *)s;
    for (uint32_t i = 0; i < ls->cap; i++)
        if (ls->lane[i].s && sink_holds_aside(ls->lane[i].s))
            return true;
    return false;
}

/* A closing lane adds its count to this sink's own, so the sum only grows. */
static uint64_t lanes_taken(const sink *s)
{
    const lanes_sink *ls = (const lanes_sink *)s;
    uint64_t          n  = s->taken;
    for (uint32_t i = 0; i < ls->cap; i++)
        if (ls->lane[i].s)
            n += sink_taken(ls->lane[i].s);
    return n;
}

/* Over the lanes' queues and batches; sink_oldest() has seen this queue. */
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
    /* The last second's peak, judged by its age, not reset by the sampler. */
    uint32_t out = busy_lanes(ls);
    if (now_ms - ls->most_out_ms < 1000 && ls->most_out > out)
        out = ls->most_out;
    metric_set(ls->m_in_flight, out);
}

static void lanes_zero(sink *s)
{
    metric_set(((lanes_sink *)s)->m_in_flight, 0);
}

/* Each lane's records go as this sink's `leaving` says; all were read before
 * this sink's queue. */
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
    /* The first lane last: the others may use what is its. Each puts down
     * what it holds as this sink's `leaving` says. */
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
                       "The most batches sent and not yet answered at once in the last second, for "
                       "a sink with batches_in_flight above one.",
                       "sink"),
        sc->name);

    /* The first lane now, so a sink that cannot be made fails the start. */
    ls->lane[0].s = make(ud);
    if (!ls->lane[0].s) {
        sink_destroy(&ls->base);
        return nullptr;
    }
    ls->lane[0].s->wait.lane = true; /* this sink counts the time for all of them */
    log_info("sink %s: up to %u batches in flight", sc->name, ls->cap);
    return &ls->base;
}
