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
    bool     out;
    unsigned attempt;
    bool     aside;
    unsigned sends;
    unsigned hurried;
    uint32_t last_sent;
} fake;

static uint32_t g_request_max;

static fake       *g_lane[16];
static unsigned    g_made;
static unsigned    g_closed;
static unsigned    g_attempts;
static unsigned    g_adopted;
static unsigned    g_last_closed = 99;
static bool        g_fail;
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

static void fake_hurry(sink *s)
{
    ((fake *)s)->hurried++;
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
    if (first == &g_lane[0]->base && s != first)
        g_adopted++;
}

static const sink_vtable FAKE_VT = {
    .type        = "fake",
    .tick        = fake_tick,
    .destroy     = fake_destroy,
    .quiet       = fake_quiet,
    .flush       = fake_flush,
    .hurry       = fake_hurry,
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

static void hold_aside(fake *f, uint32_t keep)
{
    for (uint32_t i = keep; i < f->held; i++)
        record_release(f->hand[i]);
    f->held  = keep;
    f->out   = false;
    f->aside = true;
}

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

static uint32_t g_read_ms;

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

static uint64_t in_flight_gauge(sink *s, uint64_t now)
{
    sink_sample_name(s, nullptr, 0, now);
    return metric_get(metrics_series(
        metrics_define("logagent_sink_batches_in_flight", METRIC_GAUGE, "", "sink"), "x"));
}

static uint64_t waited(const char *cause)
{
    const char *values[2] = { "x", cause };
    return metric_get(metrics_seriesv(
        metrics_definev("logagent_sink_wait_ms_total", METRIC_COUNTER, "",
                        (const char *[]){ "sink", "cause" }, 2),
        values, 2));
}

static void test_the_wait_is_counted_once_for_all_lanes(void)
{
    sink *s = lanes_timed(2, 4, 1u << 20, 16, 1000);
    CHECK(s != nullptr);
    if (!s) {
        done(s);
        return;
    }
    uint64_t t = 1000;

    CHECK(submit(s, 2));
    (void)sink_tick(s, t);
    (void)sink_tick(s, t += 300);
    CHECK_U64(waited("batch"), 300);

    CHECK(submit(s, 2));
    (void)sink_tick(s, t);
    CHECK(g_lane[0] != nullptr && g_lane[0]->out);
    (void)sink_tick(s, t += 500);
    CHECK_U64(waited("request"), 500);

    CHECK(submit(s, 1));
    (void)sink_tick(s, t += 200);
    CHECK_U64(waited("request"), 700);
    CHECK_U64(waited("batch"), 300);

    sink_failed(&g_lane[0]->base, SINK_ERR_THROTTLED);
    refuse(g_lane[0]);
    (void)sink_tick(s, t);
    (void)sink_tick(s, t += 4000);
    CHECK_U64(waited("throttled"), 4000);
    sink_sample_name(s, nullptr, 0, t += 1000);
    CHECK_U64(waited("throttled"), 5000);

    accept(g_lane[0]);
    (void)sink_tick(s, t);
    CHECK(g_lane[0]->out);
    (void)sink_tick(s, t += 400);
    CHECK_U64(waited("request"), 1100);
    accept(g_lane[0]);
    (void)sink_tick(s, t);
    CHECK(sink_quiet(s));

    (void)sink_tick(s, t += 60000);
    sink_sample_name(s, nullptr, 0, t += 1000);
    CHECK_U64(waited("batch"), 300);
    CHECK_U64(waited("request"), 1100);
    CHECK_U64(waited("throttled"), 5000);
    CHECK_U64(waited("server"), 0);
    done(s);
}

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
    CHECK_U64(in_flight_gauge(s, 8900), 0);
    done(s);
}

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

    CHECK(submit(s, 12));
    sink_tick(s, 1002);
    CHECK_U64(g_made, 3);
    CHECK(g_made == 3 && g_lane[2]->out);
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

    CHECK(submit(s, 2));
    sink_tick(s, 1002);
    CHECK_U64(g_lane[0]->sends, 1);
    sink_tick(s, 2002);
    CHECK_U64(g_lane[0]->sends, 2);
    accept(g_lane[0]);
    sink_tick(s, 2003);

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
    CHECK_U64(g_made, 1);

    accept(g_lane[0]);
    sink_tick(s, 3002);
    CHECK_U64(g_lane[0]->sends, 5);
    CHECK_U64(g_lane[0]->last_sent, 2);
    CHECK_U64(g_made, 1);
    CHECK(rqueue_empty(&s->q));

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

static void test_an_early_send_is_for_one_tick(void)
{
    sink *s = lanes(3, 4, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;

    CHECK(submit(s, 6));
    s->early = true;
    sink_tick(s, 1000);
    CHECK_U64(g_lane[0]->last_sent, 4);
    accept(g_lane[0]);
    sink_tick(s, 1001);
    CHECK_U64(g_lane[0]->sends, 1);
    CHECK_U64(rqueue_len(&s->q), 2);

    s->early = true;
    sink_tick(s, 1002);
    CHECK_U64(g_lane[0]->sends, 2);
    CHECK_U64(g_lane[0]->last_sent, 2);
    CHECK(rqueue_empty(&s->q));

    CHECK(submit(s, 2));
    s->early = true;
    sink_tick(s, 1003);
    accept(g_lane[0]);
    sink_tick(s, 1004);
    CHECK_U64(g_made, 1);
    CHECK_U64(g_lane[0]->sends, 2);
    CHECK_U64(rqueue_len(&s->q), 2);
    sink_tick(s, 2003);
    CHECK_U64(g_lane[0]->sends, 3);
    accept(g_lane[0]);
    sink_tick(s, 2004);
    CHECK(sink_quiet(s));
    done(s);
}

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
    CHECK_U64(took, 15);
    CHECK_U64(record_live_count(), live + 15);
    CHECK_U64(g_made, 1);
    CHECK_U64(g_lane[0]->held, 4);

    sink_request_flush(s);
    sink_tick(s, 60000);
    sink_tick(s, 120000);
    CHECK_U64(g_made, 1);
    CHECK_U64(g_attempts, 1);
    CHECK_U64(rqueue_len(&s->q), 15);
    CHECK(!sink_accepts(s));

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
    CHECK_U64(g_lane[0]->sends, 3);
    CHECK_U64(g_lane[0]->last_sent, 3);
    CHECK(rqueue_empty(&s->q));

    accept(g_lane[0]);
    sink_tick(s, 120005);
    CHECK(sink_quiet(s));
    CHECK_U64(record_live_count(), live - 4);
    done(s);
}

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

    sink_tick(s, 1001);
    sink_tick(s, 5000);
    CHECK_U64(g_lane[0]->sends, 1);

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

static void test_a_lane_holding_aside_stops_nothing(void)
{
    sink *s = lanes(2, 4, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;

    CHECK(submit(s, 4));
    sink_tick(s, 1000);
    hold_aside(g_lane[0], 2);
    refuse(g_lane[0]);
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

    CHECK(submit(s, 4));
    sink_tick(s, 1002);
    CHECK_U64(rqueue_len(&g_lane[0]->base.q), 4);
    CHECK(rqueue_empty(&s->q));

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
    CHECK_U64(sink_taken(s), 8);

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

    sink_tick(s, 9000000);
    CHECK_U64(g_closed, 2);
    CHECK(g_lane[0] != nullptr);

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

    g_read_ms = 10000;
    CHECK(submit(s, 2));
    sink_sample_name(s, nullptr, 0, 13500);
    CHECK_U64(metric_get(s->m.delay), 3);

    sink_tick(s, 1000);
    refuse(g_lane[0]);
    g_read_ms = 20000;
    CHECK(submit(s, 3));
    sink_tick(s, 1001);
    CHECK(sink_oldest(s, &t));
    CHECK_U64(t, 10000);
    sink_sample_name(s, nullptr, 0, 30000);
    CHECK_U64(metric_get(s->m.delay), 20);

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

    if (r)
        r->read_ms = UINT32_MAX - 999;
    sink_sample_name(s, nullptr, 0, (UINT64_C(1) << 32) + 4000);
    CHECK_U64(metric_get(s->m.delay), 5);
    sink_destroy(s);
    done(nullptr);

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

    sink_sample_name(s, nullptr, 0, 0);
    CHECK_U64(metric_get(s->m.queue_len), 6);
    CHECK(metric_get(s->m.queue_bytes) == rqueue_bytes(&s->q));

    record *r = rqueue_pop(&s->q);
    CHECK(r && rqueue_push(&g_lane[0]->base.q, r));
    sink_sample_name(s, nullptr, 0, 0);
    CHECK_U64(metric_get(s->m.queue_len), 6);
    CHECK_U64(in_flight_gauge(s, 1001), 1);

    accept(g_lane[0]);
    sink_tick(s, 1002);
    CHECK_U64(g_made, 2);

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

static void test_hurry_reaches_every_lane(void)
{
    sink *s = lanes(4, 4, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;
    CHECK(submit(s, 12));
    sink_tick(s, 1000);
    CHECK_U64(g_made, 3);
    refuse(g_lane[0]);
    refuse(g_lane[2]);

    sink_hurry(s);
    for (unsigned i = 0; i < g_made; i++)
        CHECK_U64(g_lane[i]->hurried, 1);

    for (unsigned i = 0; i < 3; i++)
        accept(g_lane[i]);
    CHECK(submit(s, 16));
    sink_tick(s, 1001);
    CHECK_U64(g_made, 4);
    CHECK_U64(g_lane[3] ? g_lane[3]->hurried : 0, 1);
    done(s);
}

static void test_a_short_batch_waits_for_no_request_once_hurried(void)
{
    sink *s = lanes(3, 4, 1u << 20, 64);
    CHECK(s != nullptr);
    if (!s)
        return;
    CHECK(submit(s, 4));
    sink_tick(s, 1000);
    CHECK(submit(s, 2));
    sink_request_flush(s);
    sink_tick(s, 1001);
    CHECK_U64(g_made, 1);
    CHECK_U64(rqueue_len(&s->q), 2);

    sink_hurry(s);
    sink_tick(s, 1002);
    CHECK_U64(g_made, 2);
    CHECK_U64(rqueue_len(&s->q), 0);
    CHECK_U64(g_lane[1] ? g_lane[1]->last_sent : 0, 2);

    CHECK(submit(s, 1));
    sink_tick(s, 1003);
    CHECK_U64(rqueue_len(&s->q), 1);
    sink_request_flush(s);
    sink_tick(s, 1004);
    CHECK_U64(g_made, 3);
    CHECK_U64(g_lane[2] ? g_lane[2]->last_sent : 0, 1);
    done(s);
}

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
    CHECK(loop_run_once(g_loop, 5000) == 0);
    CHECK_U64(now_mono_ms() - t0, 100);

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
    test_run("lanes/an-early-send-is-for-one-tick", test_an_early_send_is_for_one_tick);
    test_run("lanes/what-is-held-aside-goes-beside-the-next-batch",
             test_what_is_held_aside_goes_beside_the_next_batch);
    test_run("lanes/a-lane-holding-aside-stops-nothing", test_a_lane_holding_aside_stops_nothing);
    test_run("lanes/a-lane-nobody-needs-is-closed", test_a_lane_nobody_needs_is_closed);
    test_run("lanes/a-batch-by-bytes", test_a_batch_by_bytes);
    test_run("lanes/a-batch-is-handed-whole", test_a_batch_is_handed_whole);
    test_run("lanes/a-lane-sends-all-it-is-handed", test_a_lane_sends_all_it_is_handed);
    test_run("lanes/a-queue-shallower-than-a-batch", test_a_queue_shallower_than_a_batch);
    test_run("lanes/gauges-and-teardown", test_gauges_and_teardown);
    test_run("lanes/hurry-reaches-every-lane", test_hurry_reaches_every_lane);
    test_run("lanes/a-short-batch-waits-for-no-request-once-hurried",
             test_a_short_batch_waits_for_no_request_once_hurried);
    test_run("lanes/the-delay-is-the-oldest-wherever-it-waits",
             test_the_delay_is_the_oldest_wherever_it_waits);
    test_run("lanes/a-lane-that-cannot-be-made", test_a_lane_that_cannot_be_made);
    test_run("lanes/the-wait-is-timed", test_the_wait_is_timed);
    test_run("lanes/the-wait-is-counted-once-for-all-lanes",
             test_the_wait_is_counted_once_for_all_lanes);
}
