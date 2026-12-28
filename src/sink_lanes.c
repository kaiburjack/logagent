#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "sink.h"

static constexpr uint64_t LANE_REST_MS = 30000;

static constexpr uint64_t LANE_RETRY_MS = 5000;

typedef struct {
    sink    *s;
    bool     idle;
    uint64_t idle_since_ms;
} lane;

typedef struct {
    sink         base;
    evloop      *loop;
    loop_timer  *timer;
    sink_lane_fn make;
    void        *make_ud;
    lane        *lane;
    uint32_t     cap;

    uint32_t batch_entries;
    uint64_t batch_bytes;
    uint64_t batch_timeout_ms;

    bool     gathering;
    uint64_t since_ms;
    bool     flush_now;
    bool     hurried;

    bool     make_failed;
    uint64_t make_failed_ms;

    uint32_t most_out;
    uint64_t most_out_ms;
    metric  *m_in_flight;
} lanes_sink;

sink_config sink_lane_config(const sink_config *sc)
{
    sink_config one       = *sc;
    uint32_t batch        = sink_batch_entries(sc);
    one.batches_in_flight = 1;
    one.queue_records     = batch + 1 < 16 ? 16 : batch + 1;
    one.queue_bytes       = sink_batch_bytes(sc);
    return one;
}

static bool whole_batch(const lanes_sink *ls)
{
    const rqueue *q = &ls->base.q;
    return rqueue_len(q) >= ls->batch_entries || rqueue_bytes(q) >= ls->batch_bytes ||
           rqueue_full(q);
}

static bool any_retrying(const lanes_sink *ls)
{
    for (uint32_t i = 0; i < ls->cap; i++)
        if (ls->lane[i].s && sink_retrying(ls->lane[i].s) && !sink_holds_aside(ls->lane[i].s))
            return true;
    return false;
}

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
    if (s->vt->adopt)
        s->vt->adopt(s, ls->lane[0].s);
    if (ls->hurried)
        sink_hurry(s);
    s->wait.lane = true;
    return s;
}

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

static void hand(lanes_sink *ls, sink *to, uint64_t now_ms)
{
    rqueue  *q     = &ls->base.q;
    uint64_t bytes = 0;
    for (uint32_t n = 0; n < ls->batch_entries && bytes < ls->batch_bytes; n++) {
        record *r = rqueue_peek(q);
        if (!r || !rqueue_push(&to->q, r))
            break;
        bytes += record_footprint(r);
        (void)rqueue_pop(q);
    }
    ls->since_ms = now_ms;
}

static bool tick_lanes(lanes_sink *ls, uint64_t now_ms)
{
    bool more = false;
    for (uint32_t i = 0; i < ls->cap; i++) {
        sink *s = ls->lane[i].s;
        if (!s)
            continue;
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

    bool more = tick_lanes(ls, now_ms);

    if (!rqueue_empty(q) && !ls->gathering) {
        ls->gathering = true;
        ls->since_ms  = now_ms;
    }
    if (!rqueue_empty(q) && !any_retrying(ls)) {
        for (sink *to; whole_batch(ls) && (to = free_lane(ls, now_ms)) != nullptr; wholes++)
            hand(ls, to, now_ms);

        bool part = false;
        if (!rqueue_empty(q) && !whole_batch(ls)) {
            bool timed_out = now_ms - ls->since_ms >= ls->batch_timeout_ms;
            bool stuck     = (ls->flush_now || s->early) && (ls->hurried || !busy_lanes(ls));
            sink *to       = timed_out || stuck ? free_lane(ls, now_ms) : nullptr;
            if (to) {
                hand(ls, to, now_ms);
                part = true;
            }
        }
        if ((wholes || part) && tick_lanes(ls, now_ms))
            more = true;
    }

    uint32_t out = busy_lanes(ls);
    if (out >= ls->most_out || now_ms - ls->most_out_ms >= 1000) {
        ls->most_out    = out;
        ls->most_out_ms = now_ms;
    }

    bool     stopped = ls->flush_now;
    uint64_t wake    = close_rested(ls, now_ms);
    if (rqueue_empty(q)) {
        ls->gathering = false;
        ls->flush_now = false;
    } else if (!whole_batch(ls)) {
        uint64_t waited = now_ms - ls->since_ms;
        if (waited < ls->batch_timeout_ms && ls->batch_timeout_ms - waited < wake)
            wake = ls->batch_timeout_ms - waited;
    }
    if (wake != UINT64_MAX)
        loop_timer_set(ls->loop, ls->timer, wake);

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

static void lanes_hurry(sink *s)
{
    lanes_sink *ls = (lanes_sink *)s;
    ls->hurried    = true;
    for (uint32_t i = 0; i < ls->cap; i++)
        if (ls->lane[i].s)
            sink_hurry(ls->lane[i].s);
}

static bool lanes_retrying(const sink *s)
{
    return any_retrying((const lanes_sink *)s);
}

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

static bool lanes_holds_aside(const sink *s)
{
    const lanes_sink *ls = (const lanes_sink *)s;
    for (uint32_t i = 0; i < ls->cap; i++)
        if (ls->lane[i].s && sink_holds_aside(ls->lane[i].s))
            return true;
    return false;
}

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
    uint32_t out = busy_lanes(ls);
    if (now_ms - ls->most_out_ms < 1000 && ls->most_out > out)
        out = ls->most_out;
    metric_set(ls->m_in_flight, out);
}

static void lanes_zero(sink *s)
{
    metric_set(((lanes_sink *)s)->m_in_flight, 0);
}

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
    .hurry    = lanes_hurry,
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

    ls->lane[0].s = make(ud);
    if (!ls->lane[0].s) {
        sink_destroy(&ls->base);
        return nullptr;
    }
    ls->lane[0].s->wait.lane = true;
    ls->base.accepts_compact = ls->lane[0].s->accepts_compact;
    log_info("sink %s: up to %u batches in flight", sc->name, ls->cap);
    return &ls->base;
}
