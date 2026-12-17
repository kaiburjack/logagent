#include <string.h>

#include "queue.h"
#include "source.h"
#include "suites.h"
#include "test.h"

#define POD_PATH "/var/log/pods/default_web-1_uid-1/app/0.log"

static source *g_src;

static record *make_record(const char *msg, size_t len, uint64_t end_offset)
{
    uint64_t seq;
    if (!source_track(g_src, end_offset, &seq))
        return nullptr;
    record_spec spec = { .src = g_src, .seq = seq, .ts_ns = 1, .msg = msg, .msg_len = len };
    return record_new(&spec);
}

static void setup(void)
{
    g_src = source_new(POD_PATH, 1, 1, 4096);
}

static void teardown(void)
{
    source_release(g_src);
    g_src = nullptr;
}

static void test_fifo_order(void)
{
    setup();
    rqueue q;
    CHECK(rqueue_init(&q, 8, 1u << 20));
    CHECK(rqueue_empty(&q));

    for (int i = 0; i < 5; i++) {
        char msg[8];
        msg[0] = (char)('a' + i);
        CHECK(rqueue_push(&q, make_record(msg, 1, (uint64_t)(i + 1))));
    }
    CHECK_U64(rqueue_len(&q), 5);
    CHECK(!rqueue_empty(&q));
    CHECK_MEM(rqueue_peek(&q)->msg, 1, "a");

    for (int i = 0; i < 5; i++) {
        record *r = rqueue_pop(&q);
        CHECK(r != nullptr);
        CHECK_U64((unsigned char)r->msg[0], (unsigned char)('a' + i));
        record_release(r);
    }
    CHECK(rqueue_empty(&q));
    CHECK(rqueue_pop(&q) == nullptr);
    CHECK(rqueue_peek(&q) == nullptr);

    rqueue_free(&q);
    teardown();
}

static void test_full_by_slots(void)
{
    setup();
    rqueue q;
    CHECK(rqueue_init(&q, 4, 1u << 20)); /* 4 slots, one always kept empty */

    unsigned pushed = 0;
    for (int i = 0; i < 10; i++) {
        record *r = make_record("x", 1, (uint64_t)(i + 1));
        if (rqueue_push(&q, r)) {
            pushed++;
        } else {
            /* A failed push leaves the reference with the caller. */
            record_release(r);
            break;
        }
    }
    CHECK_U64(pushed, 3);
    CHECK(rqueue_full(&q));

    rqueue_free(&q);
    teardown();
}

static void test_full_by_bytes(void)
{
    setup();
    rqueue q;
    /* Many slots, but a byte limit just above two records. A push is accepted
     * while the queue holds fewer bytes than the limit, so the third record is
     * accepted and the fourth is refused. */
    CHECK(rqueue_init(&q, 1024, 2 * (sizeof(record) + 100) + 1));

    char payload[100];
    memset(payload, 'p', sizeof(payload));

    unsigned pushed = 0;
    for (int i = 0; i < 10; i++) {
        record *r = make_record(payload, sizeof(payload), (uint64_t)(i + 1));
        if (rqueue_push(&q, r)) {
            pushed++;
        } else {
            record_release(r);
            break;
        }
    }
    /* The byte limit fills the queue long before its 1024 slots are used. */
    CHECK_U64(pushed, 3);
    CHECK(rqueue_bytes(&q) > 2 * (sizeof(record) + 100));

    rqueue_free(&q);
    teardown();
}

static void test_free_releases_records(void)
{
    setup();
    rqueue q;
    CHECK(rqueue_init(&q, 16, 1u << 20));

    for (int i = 0; i < 5; i++)
        CHECK(rqueue_push(&q, make_record("y", 1, (uint64_t)(i + 1))));
    CHECK_U64(record_live_count(), 5);

    /* Checks that freeing a queue releases its records without acknowledging
     * them. The records reached no destination, so the read position stays
     * before them and a restart reads those bytes again. Acknowledging them
     * here would save as delivered the records that a sink counts as dropped
     * at teardown. */
    rqueue_free(&q);
    CHECK_U64(record_live_count(), 0);
    CHECK_U64(g_src->safe_offset, 0);

    teardown();
}

static void test_wraps_around(void)
{
    setup();
    rqueue q;
    CHECK(rqueue_init(&q, 4, 1u << 20));

    /* Push and pop many more records than the capacity, so that the indices
     * wrap around. */
    for (int i = 0; i < 50; i++) {
        CHECK(rqueue_push(&q, make_record("z", 1, (uint64_t)(i + 1))));
        record *r = rqueue_pop(&q);
        CHECK(r != nullptr);
        record_release(r);
    }
    CHECK(rqueue_empty(&q));
    CHECK_U64(rqueue_bytes(&q), 0);
    CHECK_U64(g_src->safe_offset, 50);

    rqueue_free(&q);
    teardown();
}

void suite_queue(void)
{
    test_run("queue/fifo-order", test_fifo_order);
    test_run("queue/full-by-slots", test_full_by_slots);
    test_run("queue/full-by-bytes", test_full_by_bytes);
    test_run("queue/free-releases-records", test_free_releases_records);
    test_run("queue/wraps-around", test_wraps_around);
}
