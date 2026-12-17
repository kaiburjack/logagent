/* test_lanes.c -- several of one sink behind one queue.
 *
 * The lanes here are stand-ins that do what every real sink does with its
 * queue and nothing else: take a batch into hand, send it when it is full or
 * when told not to wait, and hold it until the test says what the
 * destination answered. What is under test is what gets handed to which of
 * them, and when -- and above all when not: a destination that is refusing
 * batches is not handed more of them, and a lane nobody needs is not there.
 */
#include <stdlib.h>
#include <string.h>

#include "loop.h"
#include "metrics.h"
#include "record.h"
#include "sink.h"
#include "source.h"
#include "suites.h"
#include "test.h"
#include "util.h"

typedef struct {
    sink     base;
    unsigned slot;
    record  *hand[64];
    uint32_t held;
    uint32_t batch_entries;
    uint64_t batch_bytes;
    bool     flush_now;
    bool     out;     /* sent, and no answer yet */
    unsigned attempt; /* times the batch in hand has been refused */
    bool     aside;   /* what is in hand is held aside: see hold_aside() */
    unsigned sends;
    uint32_t last_sent;
} fake;

/* The most a stand-in sends in one request, when that is less than a batch:
 * a destination with a limit of its own, below what the sink was told. */
static uint32_t g_request_max;

/* Every lane ever made, in the order they were; a closed one leaves a gap. */
static fake       *g_lane[16];
static unsigned    g_made;
static unsigned    g_closed;
static unsigned    g_attempts; /* times a lane was asked for */
static unsigned    g_adopted;  /* lanes given the first one to take from */
static unsigned    g_last_closed = 99;
static bool        g_fail;     /* the next one cannot be made */
static sink_config g_cfg;
static source     *g_src;
static evloop     *g_loop;
static uint64_t    g_offset;

static bool fake_tick(sink *s, uint64_t now_ms)
{
    (void)now_ms;
    fake *f = (fake *)s;
    if (f->out || f->attempt)
        return false;

    uint64_t bytes = 0;
    for (uint32_t i = 0; i < f->held; i++)
        bytes += record_footprint(f->hand[i]);
    uint32_t most = g_request_max ? g_request_max : f->batch_entries;
    while (f->held < most && bytes < f->batch_bytes && f->held < _Countof(f->hand)) {
        record *r = rqueue_pop(&s->q);
        if (!r)
            break;
        f->hand[f->held++] = r;
        bytes += record_footprint(r);
    }
    if (!f->held) {
        f->flush_now = false;
        return false;
    }
    if (f->held >= most || bytes >= f->batch_bytes || f->flush_now) {
        f->out       = true;
        f->last_sent = f->held;
        f->sends++;
        /* As every real sink does: told once, for the batch it then sends. */
        f->flush_now = false;
    }
    return false;
}

static bool fake_quiet(const sink *s)
{
    return ((const fake *)s)->held == 0;
}

static void fake_flush(sink *s)
{
    ((fake *)s)->flush_now = true;
}

static bool fake_retrying(const sink *s)
{
    return ((const fake *)s)->attempt > 0;
}

static unsigned fake_waits(const sink *s)
{
    const fake *f = (const fake *)s;
    if (!f->held)
        return SINK_WAIT_NOTHING;
    if (f->attempt)
        return sink_wait_failed(s);
    return f->out ? SINK_WAIT_REQUEST : SINK_WAIT_BATCH;
}

static bool fake_holds_aside(const sink *s)
{
    const fake *f = (const fake *)s;
    return f->aside && f->held > 0;
}

static bool fake_oldest(const sink *s, uint32_t *read_ms)
{
    const fake *f = (const fake *)s;
    if (!f->held)
        return false;
    *read_ms = f->hand[0]->read_ms;
    return true;
}

static void fake_destroy(sink *s)
{
    fake *f = (fake *)s;
    for (uint32_t i = 0; i < f->held; i++)
        record_abandon(f->hand[i]);
    g_lane[f->slot] = nullptr;
    g_last_closed   = f->slot;
    g_closed++;
    free(f);
}

static void fake_adopt(sink *s, sink *first)
{
    /* The first lane, and never itself. */
    if (first == &g_lane[0]->base && s != first)
        g_adopted++;
}

static const sink_vtable FAKE_VT = {
    .type        = "fake",
    .tick        = fake_tick,
    .destroy     = fake_destroy,
    .quiet       = fake_quiet,
    .flush       = fake_flush,
    .retrying    = fake_retrying,
    .waits       = fake_waits,
    .holds_aside = fake_holds_aside,
    .adopt       = fake_adopt,
    .oldest      = fake_oldest,
};

static sink *fake_make(void *ud)
{
    g_attempts++;
    if (g_fail || ud != &g_cfg || g_made == _Countof(g_lane))
        return nullptr;
    sink_config one = sink_lane_config(&g_cfg);
    fake       *f   = calloc(1, sizeof(*f));
    if (!f || !sink_init(&f->base, one.name, &FAKE_VT, one.queue_records, one.queue_bytes)) {
        free(f);
        return nullptr;
    }
    f->batch_entries = one.batch_entries;
    f->batch_bytes   = one.batch_bytes;
    f->slot          = g_made;
    g_lane[g_made++] = f;
    return &f->base;
}

/* The destination took the batch. */
static void accept(fake *f)
{
    sink_count_sent(&f->base, f->held);
    for (uint32_t i = 0; i < f->held; i++)
        record_release(f->hand[i]);
    f->held    = 0;
    f->out     = false;
    f->attempt = 0;
    f->aside   = false;
}

/* The destination took all of the batch but its first `keep`, which it
 * refused for something about them alone -- an index the credential may not
 * write to, while it wrote the rest: those are held aside, and the lane goes
 * on as one that had nothing refused. */
static void hold_aside(fake *f, uint32_t keep)
{
    for (uint32_t i = keep; i < f->held; i++)
        record_release(f->hand[i]);
    f->held  = keep;
    f->out   = false;
    f->aside = true;
}

/* The destination said no, and the lane will try again. */
static void refuse(fake *f)
{
    f->out = false;
    f->attempt++;
}

static sink *lanes_timed(uint32_t most, uint32_t batch_entries, uint64_t batch_bytes,
                         uint32_t queue, uint64_t timeout_ms)
{
    metrics_reset();
    memset(g_lane, 0, sizeof(g_lane));
    g_made = g_closed = g_attempts = g_adopted = 0;
    g_offset      = 0;
    g_request_max = 0;
    g_last_closed = 99;
    g_src    = source_new("/var/log/pods/ns_app-0_uid/app/0.log", 1, 1, 4096);
    g_loop   = loop_new();
    g_cfg    = (sink_config){
        .name              = "x",
        .type              = "fake",
        .queue_records     = queue,
        .queue_bytes       = 1u << 20,
        .batch_entries     = batch_entries,
        .batch_bytes       = batch_bytes,
        .batch_timeout_ms  = timeout_ms,
        .batches_in_flight = most,
    };
    return sink_lanes_new(&g_cfg, g_loop, fake_make, &g_cfg);
}

static sink *lanes(uint32_t most, uint32_t batch_entries, uint64_t batch_bytes, uint32_t queue)
{
    return lanes_timed(most, batch_entries, batch_bytes, queue, 1000);
}

static void done(sink *s)
{
    if (s)
        sink_destroy(s);
    loop_free(g_loop);
    source_release(g_src);
    g_src  = nullptr;
    g_loop = nullptr;
    g_fail = false;
    metrics_reset();
}

static uint32_t g_read_ms; /* what the records submit() makes say they were read at */

static bool submit(sink *s, unsigned n)
{
    for (unsigned i = 0; i < n; i++) {
        uint64_t seq;
        if (!source_track(g_src, ++g_offset, &seq))
            return false;
        record_spec spec = {
            .src = g_src, .seq = seq, .ts_ns = 1, .read_ms = g_read_ms, .msg = "x", .msg_len = 1
        };
        record     *r    = record_new(&spec);
        if (!r)
            return false;
        if (!sink_submit(s, r)) {
            record_abandon(r);
            return false;
        }
    }
    return true;
}

/* As a scrape at `now` reads it: the most out at once in the second before. */
static uint64_t in_flight_gauge(sink *s, uint64_t now)
{
    sink_sample_name(s, nullptr, 0, now);
    return metric_get(metrics_series(
        metrics_define("logagent_sink_batches_in_flight", METRIC_GAUGE, "", "sink"), "x"));
}

/* What the wait counter of the sink says under `cause`. */
static uint64_t waited(const char *cause)
{
    const char *values[2] = { "x", cause };
    return metric_get(metrics_seriesv(
        metrics_definev("logagent_sink_wait_ms_total", METRIC_COUNTER, "",
                        (const char *[]){ "sink", "cause" }, 2),
        values, 2));
}

/* The time a sink of several lanes holds records is counted once, by the
 * sink the lanes are behind and not by each lane under the name they share,
 * and under what the lane furthest from delivering waits for: a refused
 * batch before a request that is out, and that before what is only queued. */
static void test_the_wait_is_counted_once_for_all_lanes(void)
{
    sink *s = lanes_timed(2, 4, 1u << 20, 16, 1000);
    CHECK(s != nullptr);
    if (!s) {
        done(s);
        return;
    }
    uint64_t t = 1000;

    /* Less than a batch: it waits to fill. */
    CHECK(submit(s, 2));
    (void)sink_tick(s, t);
    (void)sink_tick(s, t += 300);
    CHECK_U64(waited("batch"), 300);

    /* A whole one goes down the first lane, and is waited for. */
    CHECK(submit(s, 2));
    (void)sink_tick(s, t);
    CHECK(g_lane[0] != nullptr && g_lane[0]->out);
    (void)sink_tick(s, t += 500);
    CHECK_U64(waited("request"), 500);

    /* One more behind it, in the queue: what is out is still what the sink
     * waits for. */
    CHECK(submit(s, 1));
    (void)sink_tick(s, t += 200);
    CHECK_U64(waited("request"), 700);
    CHECK_U64(waited("batch"), 300);

    /* Refused, and told to slow down: the time is the refusal's, for what
     * the lane holds and for what waits in the queue behind it. */
    sink_failed(&g_lane[0]->base, SINK_ERR_THROTTLED);
    refuse(g_lane[0]);
    (void)sink_tick(s, t);
    (void)sink_tick(s, t += 4000);
    CHECK_U64(waited("throttled"), 4000);
    sink_sample_name(s, nullptr, 0, t += 1000);
    CHECK_U64(waited("throttled"), 5000);

    /* Taken. What waited behind it has waited its time and goes. */
    accept(g_lane[0]);
    (void)sink_tick(s, t);
    CHECK(g_lane[0]->out);
    (void)sink_tick(s, t += 400);
    CHECK_U64(waited("request"), 1100);
    accept(g_lane[0]);
    (void)sink_tick(s, t);
    CHECK(sink_quiet(s));

    /* Nothing held, nothing counted; and every second above counted once. */
    (void)sink_tick(s, t += 60000);
    sink_sample_name(s, nullptr, 0, t += 1000);
    CHECK_U64(waited("batch"), 300);
    CHECK_U64(waited("request"), 1100);
    CHECK_U64(waited("throttled"), 5000);
    CHECK_U64(waited("server"), 0);
    done(s);
}

/* A node that is not in a hurry sends everything down one lane, as a sink on
 * its own would: less than a batch waits its time, a batch goes at once --
 * and no other lane is ever made. */
static void test_one_lane_while_it_keeps_up(void)
{
    sink *s = lanes(3, 4, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;
    CHECK_U64(g_made, 1);

    CHECK(submit(s, 2));
    sink_tick(s, 1000);
    sink_tick(s, 1999);
    CHECK_U64(g_lane[0]->sends, 0);
    CHECK_U64(rqueue_len(&s->q), 2);
    sink_tick(s, 2000);
    CHECK_U64(g_lane[0]->sends, 1);
    CHECK_U64(g_lane[0]->last_sent, 2);
    CHECK(!sink_quiet(s));
    accept(g_lane[0]);
    sink_tick(s, 2001);
    CHECK(sink_quiet(s));

    CHECK(submit(s, 4));
    sink_tick(s, 3000);
    CHECK_U64(g_lane[0]->sends, 2);
    CHECK_U64(g_lane[0]->last_sent, 4);
    accept(g_lane[0]);

    /* A batch and a bit: the batch at once, the bit when its own time is up,
     * counted from when it was left behind. */
    CHECK(submit(s, 5));
    sink_tick(s, 4000);
    CHECK_U64(g_lane[0]->sends, 3);
    CHECK_U64(rqueue_len(&s->q), 1);
    accept(g_lane[0]);
    sink_tick(s, 4999);
    CHECK_U64(g_lane[0]->sends, 3);
    sink_tick(s, 5000);
    CHECK_U64(g_lane[0]->sends, 4);
    CHECK_U64(g_lane[0]->last_sent, 1);
    accept(g_lane[0]);

    /* And from when it was left behind, not from when the batch it missed
     * began to gather: two wait from six seconds in, three more make a batch
     * of four at 6.9, and the one left over has until 7.9. */
    sink_tick(s, 5001);
    CHECK(submit(s, 2));
    sink_tick(s, 6000);
    CHECK(submit(s, 3));
    sink_tick(s, 6900);
    CHECK_U64(g_lane[0]->sends, 5);
    CHECK_U64(g_lane[0]->last_sent, 4);
    accept(g_lane[0]);
    sink_tick(s, 7000);
    sink_tick(s, 7899);
    CHECK_U64(g_lane[0]->sends, 5);
    sink_tick(s, 7900);
    CHECK_U64(g_lane[0]->sends, 6);
    accept(g_lane[0]);

    CHECK_U64(g_made, 1);
    CHECK_U64(in_flight_gauge(s, 7900), 1);
    /* And a second later, with nothing out since, none. */
    CHECK_U64(in_flight_gauge(s, 8900), 0);
    done(s);
}

/* A batch that is ready while every lane there is has one out gets a lane
 * made for it, up to as many as there may be; past that it waits in the
 * queue, which is what stops the reading. */
static void test_a_ready_batch_takes_the_next_lane(void)
{
    sink *s = lanes(3, 4, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;

    CHECK(submit(s, 4));
    sink_tick(s, 1000);
    CHECK(g_lane[0]->out);
    CHECK_U64(g_made, 1);

    CHECK(submit(s, 4));
    sink_tick(s, 1001);
    CHECK_U64(g_made, 2);
    CHECK(g_made == 2 && g_lane[1]->out);

    /* Three batches at once: one more lane may be made, so one goes. */
    CHECK(submit(s, 12));
    sink_tick(s, 1002);
    CHECK_U64(g_made, 3);
    CHECK(g_made == 3 && g_lane[2]->out);
    /* Each lane made after the first was given the first to take from. */
    CHECK_U64(g_adopted, 2);
    CHECK_U64(rqueue_len(&s->q), 8);
    sink_tick(s, 1003);
    CHECK_U64(rqueue_len(&s->q), 8);
    CHECK_U64(g_made, 3);
    CHECK_U64(in_flight_gauge(s, 1003), 3);
    if (g_made != 3) {
        done(s);
        return;
    }

    /* Whichever answers first takes the next, whatever its place. */
    accept(g_lane[1]);
    sink_tick(s, 1004);
    CHECK_U64(g_lane[1]->sends, 2);
    CHECK_U64(rqueue_len(&s->q), 4);
    accept(g_lane[0]);
    accept(g_lane[2]);
    sink_tick(s, 1005);
    CHECK_U64(g_lane[0]->sends, 2);
    CHECK_U64(g_lane[2]->sends, 1);
    CHECK(rqueue_empty(&s->q));

    accept(g_lane[0]);
    accept(g_lane[1]);
    sink_tick(s, 1006);
    CHECK(sink_quiet(s));
    done(s);
}

/* "Reading has stopped": what is waiting goes now, if nothing is out. With a
 * batch out it stays, because that batch's answer is what starts the reading
 * again and what is waiting is the head of the batch that reading fills; and
 * a tick that has made room in a stalled queue asks to be run again at
 * once. */
static void test_told_to_flush(void)
{
    sink *s = lanes(3, 4, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;

    CHECK(submit(s, 2));
    sink_request_flush(s);
    CHECK(!sink_tick(s, 1000));
    CHECK_U64(g_lane[0]->sends, 1);
    CHECK_U64(g_lane[0]->last_sent, 2);
    accept(g_lane[0]);
    sink_tick(s, 1001);

    /* The flush ended with the queue it emptied. */
    CHECK(submit(s, 2));
    sink_tick(s, 1002);
    CHECK_U64(g_lane[0]->sends, 1);
    sink_tick(s, 2002);
    CHECK_U64(g_lane[0]->sends, 2);
    accept(g_lane[0]);
    sink_tick(s, 2003);

    /* A batch exactly, with reading stopped: it goes, and the tick asks to
     * be run again although the queue it leaves is empty -- there is room
     * in it now, and something was waiting for room. */
    CHECK(submit(s, 4));
    sink_request_flush(s);
    CHECK(sink_tick(s, 2500));
    CHECK_U64(g_lane[0]->sends, 3);
    CHECK(rqueue_empty(&s->q));
    accept(g_lane[0]);
    CHECK(!sink_tick(s, 2501));

    CHECK(submit(s, 6));
    sink_request_flush(s);
    CHECK(sink_tick(s, 3000));
    CHECK_U64(g_lane[0]->sends, 4);
    CHECK_U64(g_lane[0]->last_sent, 4);
    CHECK_U64(rqueue_len(&s->q), 2);
    CHECK(!sink_tick(s, 3001));
    CHECK_U64(rqueue_len(&s->q), 2);
    /* Nor is a lane made for two records that are waiting for a batch. */
    CHECK_U64(g_made, 1);

    /* The answer comes and the reading it allowed brought nothing: now the
     * two are all there is. */
    accept(g_lane[0]);
    sink_tick(s, 3002);
    CHECK_U64(g_lane[0]->sends, 5);
    CHECK_U64(g_lane[0]->last_sent, 2);
    CHECK_U64(g_made, 1);
    CHECK(rqueue_empty(&s->q));

    /* Or it brought the rest of a batch, and that is what goes. */
    CHECK(submit(s, 5));
    sink_request_flush(s);
    sink_tick(s, 3003);
    CHECK_U64(g_made, 2);
    CHECK_U64(rqueue_len(&s->q), 1);
    CHECK(submit(s, 3));
    sink_tick(s, 3004);
    CHECK_U64(g_made, 3);
    CHECK(rqueue_empty(&s->q));
    if (g_made == 3) {
        CHECK_U64(g_lane[1]->sends, 1);
        CHECK_U64(g_lane[2]->sends, 1);
        CHECK_U64(g_lane[2]->last_sent, 4);
        accept(g_lane[0]);
        accept(g_lane[1]);
        accept(g_lane[2]);
        sink_tick(s, 3005);
        CHECK(sink_quiet(s));
    }
    done(s);
}

/* The outage. A lane whose batch was refused keeps it and tries again, and
 * while it does nothing is handed out and no lane is made -- not for a ready
 * batch, not for one whose time is up, not at a flush. The queue fills, which
 * is what stops the reading; what is held is the queue and what the lanes
 * already had. When the retry goes through, everything that waited goes out
 * at once. */
static void test_a_refusing_destination_gets_no_more(void)
{
    sink *s = lanes(3, 4, 1u << 20, 16);
    CHECK(s != nullptr);
    if (!s)
        return;

    CHECK(submit(s, 4));
    sink_tick(s, 1000);
    CHECK(g_lane[0]->out);
    CHECK(!sink_retrying(s));
    refuse(g_lane[0]);
    CHECK(sink_retrying(s));

    uint64_t live = record_live_count();
    unsigned took = 0;
    while (sink_accepts(s) && took < 100) {
        CHECK(submit(s, 1));
        took++;
        sink_tick(s, 1001 + took);
    }
    CHECK_U64(took, 15); /* a queue of sixteen holds fifteen */
    CHECK_U64(record_live_count(), live + 15);
    CHECK_U64(g_made, 1);
    CHECK_U64(g_lane[0]->held, 4);

    /* Nor for waiting, nor for being told. */
    sink_request_flush(s);
    sink_tick(s, 60000);
    sink_tick(s, 120000);
    CHECK_U64(g_made, 1);
    CHECK_U64(g_attempts, 1);
    CHECK_U64(rqueue_len(&s->q), 15);
    CHECK(!sink_accepts(s));

    /* It is back. */
    accept(g_lane[0]);
    CHECK(!sink_retrying(s));
    sink_tick(s, 120001);
    CHECK_U64(g_made, 3);
    if (g_made != 3) {
        done(s);
        return;
    }
    CHECK(g_lane[0]->out && g_lane[1]->out && g_lane[2]->out);
    CHECK_U64(rqueue_len(&s->q), 3);
    CHECK(sink_accepts(s));

    /* Two lanes refused, one of them recovered: still refusing. */
    refuse(g_lane[0]);
    refuse(g_lane[1]);
    accept(g_lane[2]);
    sink_tick(s, 120002);
    CHECK_U64(g_lane[2]->sends, 1);
    accept(g_lane[0]);
    sink_tick(s, 120003);
    CHECK_U64(g_lane[0]->sends, 2);
    CHECK_U64(g_lane[2]->sends, 1);
    CHECK_U64(rqueue_len(&s->q), 3);
    accept(g_lane[1]);
    sink_tick(s, 120004);
    /* The flush asked for during the outage still stands, and nothing is
     * out: the three go. */
    CHECK_U64(g_lane[0]->sends, 3);
    CHECK_U64(g_lane[0]->last_sent, 3);
    CHECK(rqueue_empty(&s->q));

    accept(g_lane[0]);
    sink_tick(s, 120005);
    CHECK(sink_quiet(s));
    CHECK_U64(record_live_count(), live - 4);
    done(s);
}

/* What a lane holds aside is not the destination refusing batches, and it is
 * not sent on its own to be refused on its own: it goes beside the next
 * batch, on that lane, the way a sink on its own sends it beside whatever it
 * takes next. */
static void test_what_is_held_aside_goes_beside_the_next_batch(void)
{
    sink *s = lanes(3, 4, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;

    CHECK(submit(s, 4));
    sink_tick(s, 1000);
    CHECK(g_lane[0]->out);
    hold_aside(g_lane[0], 2);
    CHECK(!sink_retrying(s));

    /* Not told to go: there is nothing to go with it. */
    sink_tick(s, 1001);
    sink_tick(s, 5000);
    CHECK_U64(g_lane[0]->sends, 1);

    /* Less than a batch, when its time is up: to the lane that holds the two,
     * and the four go as one request. */
    CHECK(submit(s, 2));
    sink_tick(s, 5001);
    sink_tick(s, 6001);
    CHECK_U64(g_lane[0]->sends, 2);
    CHECK_U64(g_lane[0]->last_sent, 4);
    CHECK_U64(g_made, 1);
    accept(g_lane[0]);
    sink_tick(s, 6002);
    CHECK(sink_quiet(s));
    done(s);
}

/* A lane that holds records aside and waits out a backoff stops nothing:
 * the next batch goes to another lane. Only when every lane there may be is
 * busy is it handed one, which then goes beside what it holds once the wait
 * is over -- rather than waiting in the queue for as long as those records
 * are held. */
static void test_a_lane_holding_aside_stops_nothing(void)
{
    sink *s = lanes(2, 4, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;

    CHECK(submit(s, 4));
    sink_tick(s, 1000);
    hold_aside(g_lane[0], 2);
    refuse(g_lane[0]); /* the two, sent again alone, refused alone */
    CHECK(sink_retrying(&g_lane[0]->base));
    CHECK(!sink_retrying(s));

    CHECK(submit(s, 4));
    sink_tick(s, 1001);
    CHECK_U64(g_made, 2);
    if (g_made != 2) {
        done(s);
        return;
    }
    CHECK(g_lane[1]->out);
    CHECK_U64(g_lane[1]->last_sent, 4);

    /* Both lanes busy, and another batch. */
    CHECK(submit(s, 4));
    sink_tick(s, 1002);
    CHECK_U64(rqueue_len(&g_lane[0]->base.q), 4);
    CHECK(rqueue_empty(&s->q));

    /* The wait is over. */
    g_lane[0]->attempt = 0;
    sink_tick(s, 2000);
    CHECK_U64(g_lane[0]->sends, 2);
    CHECK_U64(g_lane[0]->last_sent, 4);
    accept(g_lane[0]);
    accept(g_lane[1]);
    sink_tick(s, 2001);
    CHECK_U64(g_lane[0]->sends, 3);
    CHECK_U64(g_lane[0]->last_sent, 2);
    accept(g_lane[0]);
    sink_tick(s, 2002);
    CHECK(sink_quiet(s));
    done(s);
}

/* A lane other than the first that has had nothing to send for half a minute
 * is closed, and made again when there is a batch for it. One that is holding
 * a batch is not closed for however long it holds it. */
static void test_a_lane_nobody_needs_is_closed(void)
{
    sink *s = lanes(3, 4, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;

    CHECK(submit(s, 12));
    sink_tick(s, 1000);
    CHECK_U64(g_made, 3);
    if (g_made != 3) {
        done(s);
        return;
    }
    accept(g_lane[0]);
    accept(g_lane[1]);
    refuse(g_lane[2]);

    sink_tick(s, 2000);
    sink_tick(s, 31999);
    CHECK_U64(g_closed, 0);
    CHECK_U64(sink_taken(s), 8);
    sink_tick(s, 32000);
    CHECK_U64(g_closed, 1);
    CHECK(g_lane[0] && !g_lane[1] && g_lane[2]);
    /* What a closed lane delivered stays delivered: a removed sink is let
     * go once its destination has taken nothing for a while, and a count
     * that went down would read as taking. */
    CHECK_U64(sink_taken(s), 8);

    /* Held for ten minutes, and still there. */
    sink_tick(s, 600000);
    CHECK_U64(g_closed, 1);
    CHECK(g_lane[2] != nullptr);
    if (!g_lane[2]) {
        done(s);
        return;
    }
    accept(g_lane[2]);
    sink_tick(s, 600001);
    sink_tick(s, 630000);
    CHECK_U64(g_closed, 1);
    sink_tick(s, 630001);
    CHECK_U64(g_closed, 2);

    /* The first lane is the sink: it stays however long nothing comes. */
    sink_tick(s, 9000000);
    CHECK_U64(g_closed, 2);
    CHECK(g_lane[0] != nullptr);

    /* And when there is a hurry again, there are lanes again. */
    CHECK(submit(s, 8));
    sink_tick(s, 9000001);
    CHECK_U64(g_made, 4);
    CHECK(g_lane[0]->out);
    CHECK(g_made == 4 && g_lane[3]->out);
    accept(g_lane[0]);
    if (g_made == 4)
        accept(g_lane[3]);
    done(s);
}

/* A batch is also batch_bytes of records, however few those are. */
static void test_a_batch_by_bytes(void)
{
    sink *probe = lanes(2, 32, 1u << 20, 64);
    CHECK(probe != nullptr);
    if (!probe)
        return;
    CHECK(submit(probe, 1));
    uint64_t one = rqueue_bytes(&probe->q);
    CHECK(one > 0);
    done(probe);

    /* Past two records' worth, short of three: the third is the one that
     * takes a batch over. */
    sink *s = lanes(2, 32, 2 * one + 1, 64);
    CHECK(s != nullptr);
    if (!s)
        return;
    CHECK(submit(s, 2));
    sink_tick(s, 1000);
    CHECK_U64(g_lane[0]->sends, 0);
    CHECK(submit(s, 5));
    sink_tick(s, 1001);
    CHECK_U64(g_lane[0]->sends, 1);
    CHECK_U64(g_lane[0]->last_sent, 3);
    CHECK_U64(g_made, 2);
    if (g_made == 2) {
        CHECK_U64(g_lane[1]->sends, 1);
        CHECK_U64(g_lane[1]->last_sent, 3);
        accept(g_lane[1]);
    }
    CHECK_U64(rqueue_len(&s->q), 1);
    accept(g_lane[0]);
    done(s);
}

/* A batch is handed over whole, whatever its size works out to beside a
 * power of two: a lane's queue has room for all of it. */
static void test_a_batch_is_handed_whole(void)
{
    sink *s = lanes(2, 32, 1u << 20, 128);
    CHECK(s != nullptr);
    if (!s)
        return;
    CHECK(submit(s, 64));
    sink_tick(s, 1000);
    CHECK_U64(g_lane[0]->sends, 1);
    CHECK_U64(g_lane[0]->last_sent, 32);
    CHECK_U64(g_made, 2);
    if (g_made == 2) {
        CHECK_U64(g_lane[1]->last_sent, 32);
        accept(g_lane[1]);
    }
    CHECK(rqueue_empty(&s->q));
    accept(g_lane[0]);
    done(s);
}

/* What a lane is handed it sends, all of it, however many requests that
 * takes. A destination that takes less in a request than the sink's batch --
 * a limit of its own, a push that closes at a byte ceiling, entries held
 * over for the next request -- leaves the lane with the rest in hand, and a
 * sink is told to send only once, for the request it then makes: left at
 * that, the rest waits out batch_timeout with the lane counted as busy. */
static void test_a_lane_sends_all_it_is_handed(void)
{
    sink *s = lanes(2, 8, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;
    g_request_max = 5;

    CHECK(submit(s, 8));
    sink_tick(s, 1000);
    CHECK_U64(g_lane[0]->sends, 1);
    CHECK_U64(g_lane[0]->last_sent, 5);
    CHECK(!sink_quiet(s));

    /* The answer comes: the three go now, not a second from now. */
    for (uint32_t i = 0; i < g_lane[0]->held; i++)
        record_release(g_lane[0]->hand[i]);
    g_lane[0]->held = 0;
    g_lane[0]->out  = false;
    sink_tick(s, 1001);
    CHECK_U64(g_lane[0]->sends, 2);
    CHECK_U64(g_lane[0]->last_sent, 3);
    accept(g_lane[0]);
    sink_tick(s, 1002);
    CHECK(sink_quiet(s));
    CHECK_U64(g_made, 1);
    done(s);
}

/* A queue that cannot hold a batch is full before a batch is waiting, and
 * full is as ready as it gets. */
static void test_a_queue_shallower_than_a_batch(void)
{
    sink *s = lanes(2, 32, 1u << 20, 16);
    CHECK(s != nullptr);
    if (!s)
        return;
    CHECK(submit(s, 15));
    CHECK(!sink_accepts(s));
    sink_tick(s, 1000);
    CHECK_U64(g_lane[0]->sends, 1);
    CHECK_U64(g_lane[0]->last_sent, 15);
    CHECK(sink_accepts(s));
    accept(g_lane[0]);
    done(s);
}

/* The delay is the oldest record's, wherever in the sink it waits: the queue
 * in front of the lanes, a lane's own queue, or a lane's hand -- and it is
 * measured by difference, so a clock that has wrapped its 32 bits since the
 * record was read still says how long ago that was. */
static void test_the_delay_is_the_oldest_wherever_it_waits(void)
{
    sink *s = lanes(2, 4, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;
    uint32_t t;
    CHECK(!sink_oldest(s, &t));
    sink_sample_name(s, nullptr, 0, 90000);
    CHECK_U64(metric_get(s->m.delay), 0);

    /* In the queue in front of the lanes. */
    g_read_ms = 10000;
    CHECK(submit(s, 2));
    sink_sample_name(s, nullptr, 0, 13500);
    CHECK_U64(metric_get(s->m.delay), 3);

    /* In a lane's hand, refused; newer ones behind it in the queue. */
    sink_tick(s, 1000);
    refuse(g_lane[0]);
    g_read_ms = 20000;
    CHECK(submit(s, 3));
    sink_tick(s, 1001);
    CHECK(sink_oldest(s, &t));
    CHECK_U64(t, 10000);
    sink_sample_name(s, nullptr, 0, 30000);
    CHECK_U64(metric_get(s->m.delay), 20);

    /* In a lane's own queue and older than anything else. */
    uint64_t seq = 0;
    CHECK(source_track(g_src, ++g_offset, &seq));
    record_spec spec = {
        .src = g_src, .seq = seq, .ts_ns = 1, .read_ms = 5000, .msg = "x", .msg_len = 1
    };
    record *r = record_new(&spec);
    CHECK(r != nullptr);
    if (r)
        CHECK(rqueue_push(&g_lane[0]->base.q, r));
    sink_sample_name(s, nullptr, 0, 30000);
    CHECK_U64(metric_get(s->m.delay), 25);

    /* Across the wrap: read at the top of the 32-bit clock, sampled past it. */
    if (r)
        r->read_ms = UINT32_MAX - 999;
    sink_sample_name(s, nullptr, 0, (UINT64_C(1) << 32) + 4000);
    CHECK_U64(metric_get(s->m.delay), 5);
    sink_destroy(s);
    done(nullptr);

    /* Two lanes, each with a batch out: the older of the two, whichever
     * lane has it. */
    s = lanes(2, 1, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;
    g_read_ms = 1000;
    CHECK(submit(s, 1));
    sink_tick(s, 1000);
    g_read_ms = 2000;
    CHECK(submit(s, 1));
    sink_tick(s, 1001);
    CHECK_U64(g_made, 2);
    CHECK(g_lane[0]->held == 1 && g_lane[1]->held == 1);
    sink_sample_name(s, nullptr, 0, 10000);
    CHECK_U64(metric_get(s->m.delay), 9);
    g_lane[0]->hand[0]->read_ms = 3000;
    sink_sample_name(s, nullptr, 0, 10000);
    CHECK_U64(metric_get(s->m.delay), 8);

    sink_destroy(s);
    done(nullptr);
    g_read_ms = 0;
}

/* What is waiting is what the gauges say, wherever in the sink it waits; and
 * a sink torn down with records in its queue, in a lane's queue and in a
 * lane's hand lets go of all of them. */
static void test_gauges_and_teardown(void)
{
    sink *s = lanes(2, 4, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;
    uint64_t live = record_live_count();

    CHECK(submit(s, 4));
    sink_tick(s, 1000);
    refuse(g_lane[0]);
    CHECK(submit(s, 6));
    sink_tick(s, 1001);

    /* Four in a hand, which no queue gauge has ever counted, and six
     * waiting. */
    sink_sample_name(s, nullptr, 0, 0);
    CHECK_U64(metric_get(s->m.queue_len), 6);
    CHECK(metric_get(s->m.queue_bytes) == rqueue_bytes(&s->q));

    /* One of them in a lane's own queue: still six waiting. */
    record *r = rqueue_pop(&s->q);
    CHECK(r && rqueue_push(&g_lane[0]->base.q, r));
    sink_sample_name(s, nullptr, 0, 0);
    CHECK_U64(metric_get(s->m.queue_len), 6);
    CHECK_U64(in_flight_gauge(s, 1001), 1);

    /* A second lane, so that there is an order to tear them down in: the
     * first goes last, since the others may be using what is its. */
    accept(g_lane[0]);
    sink_tick(s, 1002);
    CHECK_U64(g_made, 2);

    /* Taken out of the configuration, its series stay until they are swept:
     * they say that nothing is waiting and nothing is out, not what was when
     * it was last looked at. */
    CHECK(in_flight_gauge(s, 1002) >= 1);
    sink_zero_gauges(s);
    CHECK_U64(metric_get(s->m.queue_len), 0);
    CHECK_U64(metric_get(metrics_series(
                  metrics_define("logagent_sink_batches_in_flight", METRIC_GAUGE, "", "sink"),
                  "x")),
              0);

    CHECK_U64(record_live_count(), live + 6);
    sink_destroy(s);
    CHECK_U64(record_live_count(), live);
    CHECK_U64(g_closed, 2);
    CHECK_U64(g_last_closed, 0);
    done(nullptr);
}

/* A first lane that cannot be made is a sink that cannot be made. A later
 * one is a batch that waits for a lane there is, and is asked for again
 * after a while -- not on every pass of the loop. */
static void test_a_lane_that_cannot_be_made(void)
{
    g_fail  = true;
    sink *s = lanes(3, 4, 1u << 20, 64);
    CHECK(s == nullptr);
    CHECK_U64(g_attempts, 1);
    done(s);

    s = lanes(3, 4, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;
    g_fail = true;
    CHECK(submit(s, 8));
    sink_tick(s, 1000);
    CHECK(g_lane[0]->out);
    CHECK_U64(g_attempts, 2);
    CHECK_U64(rqueue_len(&s->q), 4);
    sink_tick(s, 1001);
    sink_tick(s, 5999);
    CHECK_U64(g_attempts, 2);

    /* The lane there is carries on meanwhile. */
    accept(g_lane[0]);
    sink_tick(s, 5999);
    CHECK_U64(g_lane[0]->sends, 2);
    CHECK(rqueue_empty(&s->q));

    g_fail = false;
    CHECK(submit(s, 4));
    sink_tick(s, 6000);
    CHECK_U64(g_attempts, 3);
    CHECK_U64(g_made, 2);
    CHECK(g_made == 2 && g_lane[1]->out);
    accept(g_lane[0]);
    if (g_made == 2)
        accept(g_lane[1]);
    done(s);
}

/* Less than a batch has the loop woken when its time is up, not whenever
 * something else happens to. Once the time is up and there is no lane for it
 * the loop is not woken at all: the answer that frees a lane does that, and
 * a timer set for "now" on every pass would be a core spent waiting. */
static void test_the_wait_is_timed(void)
{
    sink *s = lanes_timed(1, 4, 1u << 20, 64, 100);
    CHECK(s != nullptr);
    if (!s)
        return;
    CHECK(submit(s, 4));
    sink_tick(s, now_mono_ms());
    CHECK(g_lane[0]->out);

    CHECK(submit(s, 1));
    uint64_t t0 = now_mono_ms();
    sink_tick(s, t0);
    /* Would sleep the full five seconds were no timer set for the wait. */
    CHECK(loop_run_once(g_loop, 5000) == 0);
    CHECK_U64(now_mono_ms() - t0, 100);

    /* Its time is up -- past it, so that a wait that ended a millisecond
     * early is not what the next tick sees -- and the one lane there may be
     * is out. */
    while (now_mono_ms() - t0 < 110)
        (void)loop_run_once(g_loop, 2);
    sink_tick(s, now_mono_ms());
    CHECK_U64(g_lane[0]->sends, 1);
    uint64_t t1 = now_mono_ms();
    CHECK(loop_run_once(g_loop, 150) == 0);
    CHECK_U64(now_mono_ms() - t1, 150);

    accept(g_lane[0]);
    sink_tick(s, now_mono_ms());
    CHECK_U64(g_lane[0]->sends, 2);
    CHECK_U64(g_lane[0]->last_sent, 1);
    accept(g_lane[0]);
    done(s);
}

void suite_lanes(void)
{
    test_run("lanes/one-lane-while-it-keeps-up", test_one_lane_while_it_keeps_up);
    test_run("lanes/a-ready-batch-takes-the-next-lane", test_a_ready_batch_takes_the_next_lane);
    test_run("lanes/told-to-flush", test_told_to_flush);
    test_run("lanes/a-refusing-destination-gets-no-more",
             test_a_refusing_destination_gets_no_more);
    test_run("lanes/what-is-held-aside-goes-beside-the-next-batch",
             test_what_is_held_aside_goes_beside_the_next_batch);
    test_run("lanes/a-lane-holding-aside-stops-nothing", test_a_lane_holding_aside_stops_nothing);
    test_run("lanes/a-lane-nobody-needs-is-closed", test_a_lane_nobody_needs_is_closed);
    test_run("lanes/a-batch-by-bytes", test_a_batch_by_bytes);
    test_run("lanes/a-batch-is-handed-whole", test_a_batch_is_handed_whole);
    test_run("lanes/a-lane-sends-all-it-is-handed", test_a_lane_sends_all_it_is_handed);
    test_run("lanes/a-queue-shallower-than-a-batch", test_a_queue_shallower_than_a_batch);
    test_run("lanes/gauges-and-teardown", test_gauges_and_teardown);
    test_run("lanes/the-delay-is-the-oldest-wherever-it-waits",
             test_the_delay_is_the_oldest_wherever_it_waits);
    test_run("lanes/a-lane-that-cannot-be-made", test_a_lane_that_cannot_be_made);
    test_run("lanes/the-wait-is-timed", test_the_wait_is_timed);
    test_run("lanes/the-wait-is-counted-once-for-all-lanes",
             test_the_wait_is_counted_once_for_all_lanes);
}
