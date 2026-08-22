#include <string.h>

#include "record.h"
#include "source.h"
#include "suites.h"
#include "test.h"

#define POD_PATH "/var/log/pods/default_web-7d9f8_1f2e3d4c-5b6a-7890-abcd-ef0123456789/app/0.log"

static void test_parse_path(void)
{
    pod_identity id = { 0 };
    CHECK(source_parse_path(POD_PATH, &id));
    CHECK_STR(id.namespace_, "default");
    CHECK_STR(id.pod, "web-7d9f8");
    CHECK_STR(id.pod_uid, "1f2e3d4c-5b6a-7890-abcd-ef0123456789");
    CHECK_STR(id.container, "app");
    pod_identity_free(&id);

    /* Pod names contain hyphens and digits; the namespace may too. */
    CHECK(source_parse_path("/var/log/pods/kube-system_kube-proxy-abc_uid-1/kube-proxy/3.log",
                            &id));
    CHECK_STR(id.namespace_, "kube-system");
    CHECK_STR(id.pod, "kube-proxy-abc");
    CHECK_STR(id.pod_uid, "uid-1");
    CHECK_STR(id.container, "kube-proxy");
    pod_identity_free(&id);

    /* A relative path with the same shape still parses. */
    CHECK(source_parse_path("pods/ns_pod_uid/ctr/0.log", &id));
    CHECK_STR(id.namespace_, "ns");
    CHECK_STR(id.container, "ctr");
    pod_identity_free(&id);
}

static void test_parse_path_rejects(void)
{
    pod_identity id = { 0 };
    CHECK(!source_parse_path("", &id));
    CHECK(!source_parse_path("/var/log/pods/ns_pod_uid/ctr/0.txt", &id));   /* not .log */
    CHECK(!source_parse_path("/var/log/pods/ns_pod_uid/ctr/.log", &id));    /* no stem */
    CHECK(!source_parse_path("/var/log/pods/nopoduid/ctr/0.log", &id));     /* no underscores */
    CHECK(!source_parse_path("/var/log/pods/ns_pod/ctr/0.log", &id));       /* only one */
    CHECK(!source_parse_path("/var/log/pods/_pod_uid/ctr/0.log", &id));     /* empty namespace */
    CHECK(!source_parse_path("/var/log/pods/ns__uid/ctr/0.log", &id));      /* empty pod */
    CHECK(!source_parse_path("/var/log/pods/ns_pod_/ctr/0.log", &id));      /* empty uid */
    CHECK(!source_parse_path("0.log", &id));                                /* no directories */
    CHECK(!source_parse_path("ctr/0.log", &id));                            /* one directory */

    /* A rotated file is not a current log and must not be adopted by name. */
    CHECK(!source_parse_path("/var/log/pods/ns_pod_uid/ctr/0.log.20260821-120000", &id));
}

/* --- the in-flight ring, which is what makes at-least-once delivery work --- */

static source *make_source(uint32_t ring)
{
    return source_new(POD_PATH, 1, 2, ring);
}

static void test_ring_in_order(void)
{
    source  *s = make_source(8);
    uint64_t a, b, c;

    CHECK(source_track(s, 100, &a));
    CHECK(source_track(s, 200, &b));
    CHECK(source_track(s, 300, &c));
    CHECK_U64(source_inflight(s), 3);
    CHECK_U64(s->safe_offset, 0); /* nothing acknowledged yet */

    source_ack(s, a);
    CHECK_U64(s->safe_offset, 100);
    source_ack(s, b);
    CHECK_U64(s->safe_offset, 200);
    source_ack(s, c);
    CHECK_U64(s->safe_offset, 300);
    CHECK_U64(source_inflight(s), 0);

    source_release(s);
}

static void test_ring_out_of_order(void)
{
    source  *s = make_source(8);
    uint64_t a, b, c;

    CHECK(source_track(s, 100, &a));
    CHECK(source_track(s, 200, &b));
    CHECK(source_track(s, 300, &c));

    /* A later record finishing first must NOT move the checkpoint: the gap in
     * front of it has not been delivered. This is the whole point of the ring. */
    source_ack(s, c);
    CHECK_U64(s->safe_offset, 0);
    source_ack(s, b);
    CHECK_U64(s->safe_offset, 0);

    /* Closing the gap releases the entire prefix at once. */
    source_ack(s, a);
    CHECK_U64(s->safe_offset, 300);
    CHECK_U64(source_inflight(s), 0);

    source_release(s);
}

static void test_ring_full_is_backpressure(void)
{
    source  *s = make_source(4);
    uint64_t seq[4];

    for (int i = 0; i < 4; i++)
        CHECK(source_track(s, (uint64_t)(i + 1) * 10, &seq[i]));

    CHECK(source_ring_full(s));
    uint64_t extra;
    CHECK(!source_track(s, 999, &extra)); /* refused: this is the stop signal */

    source_ack(s, seq[0]);
    CHECK(!source_ring_full(s));
    CHECK(source_track(s, 50, &extra)); /* room again once one is settled */

    source_release(s);
}

static void test_ring_wraps(void)
{
    source *s = make_source(4);

    /* Cycle well past the ring size so the modular indexing is exercised. */
    for (int i = 1; i <= 100; i++) {
        uint64_t seq;
        CHECK(source_track(s, (uint64_t)i * 10, &seq));
        source_ack(s, seq);
    }
    CHECK_U64(s->safe_offset, 1000);
    CHECK_U64(source_inflight(s), 0);

    source_release(s);
}

static void test_late_ack_is_harmless(void)
{
    source  *s = make_source(4);
    uint64_t a;

    CHECK(source_track(s, 100, &a));
    source_ack(s, a);
    CHECK_U64(s->safe_offset, 100);

    /* A duplicate acknowledgement, or one for a sequence that was discarded,
     * must not move anything. */
    source_ack(s, a);
    CHECK_U64(s->safe_offset, 100);
    source_ack(s, 9999);
    CHECK_U64(s->safe_offset, 100);

    source_release(s);
}

static void test_seek_discards_inflight(void)
{
    source  *s = make_source(8);
    uint64_t a, b;

    CHECK(source_track(s, 100, &a));
    CHECK(source_track(s, 200, &b));

    /* Truncation: the offsets those records referred to no longer exist. */
    source_seek(s, 0);
    CHECK_U64(s->safe_offset, 0);
    CHECK_U64(s->read_offset, 0);
    CHECK_U64(source_inflight(s), 0);

    /* Their acknowledgements must not resurrect the old offsets. */
    source_ack(s, a);
    source_ack(s, b);
    CHECK_U64(s->safe_offset, 0);

    uint64_t c;
    CHECK(source_track(s, 40, &c));
    source_ack(s, c);
    CHECK_U64(s->safe_offset, 40);

    source_release(s);
}

/* --- records, whose last reference is what acknowledges the source --- */

static void test_record_release_acks(void)
{
    source  *s = make_source(8);
    uint64_t seq;
    CHECK(source_track(s, 42, &seq));

    record_spec spec = { .src     = s,
                         .seq     = seq,
                         .ts_ns   = 123,
                         .stream  = LOG_STREAM_STDERR,
                         .msg     = "hello",
                         .msg_len = 5 };
    record *r = record_new(&spec);
    CHECK(r != NULL);
    CHECK_MEM(r->msg, r->msg_len, "hello");
    CHECK(r->stream == LOG_STREAM_STDERR);
    CHECK_U64(record_live_count(), 1);
    CHECK_U64(s->safe_offset, 0);

    /* Two sinks hold it; the first one finishing must not settle the record. */
    record_ref(r);
    record_release(r);
    CHECK_U64(s->safe_offset, 0);

    record_release(r);
    CHECK_U64(s->safe_offset, 42);
    CHECK_U64(record_live_count(), 0);

    source_release(s);
}

static void test_record_keeps_source_alive(void)
{
    source  *s = make_source(8);
    uint64_t seq;
    CHECK(source_track(s, 10, &seq));
    record_spec spec = { .src = s, .seq = seq, .ts_ns = 1, .msg = "x", .msg_len = 1 };
    record     *r    = record_new(&spec);
    CHECK(r != NULL);

    /* The watcher lets go while a record is still queued. The record must
     * still be able to reach the source to acknowledge it. */
    source_release(s);
    CHECK_STR(r->src->pod.container, "app");
    record_release(r);
    CHECK_U64(record_live_count(), 0);
}

static void test_record_accounting(void)
{
    source  *s = make_source(8);
    uint64_t seq;

    CHECK_U64(record_live_bytes(), 0);
    CHECK(source_track(s, 10, &seq));
    record_spec spec = { .src = s, .seq = seq, .ts_ns = 1, .msg = "0123456789", .msg_len = 10 };
    record     *r    = record_new(&spec);
    CHECK(r != NULL);
    CHECK_U64(record_live_bytes(), sizeof(record) + 10);
    CHECK_U64(record_footprint(r), sizeof(record) + 10);

    record_release(r);
    CHECK_U64(record_live_bytes(), 0);
    source_release(s);
}

void suite_source(void)
{
    test_run("source/parse-path", test_parse_path);
    test_run("source/parse-path-rejects", test_parse_path_rejects);
    test_run("source/ring-in-order", test_ring_in_order);
    test_run("source/ring-out-of-order", test_ring_out_of_order);
    test_run("source/ring-full-backpressure", test_ring_full_is_backpressure);
    test_run("source/ring-wraps", test_ring_wraps);
    test_run("source/late-ack-harmless", test_late_ack_is_harmless);
    test_run("source/seek-discards-inflight", test_seek_discards_inflight);
    test_run("record/release-acks", test_record_release_acks);
    test_run("record/keeps-source-alive", test_record_keeps_source_alive);
    test_run("record/accounting", test_record_accounting);
}
