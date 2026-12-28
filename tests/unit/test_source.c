#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "parse.h"
#include "queue.h"
#include "record.h"
#include "route.h"
#include "metrics.h"
#include "source.h"
#include "suites.h"
#include "test.h"
#include "text.h"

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

    CHECK(source_parse_path("/var/log/pods/kube-system_kube-proxy-abc_uid-1/kube-proxy/3.log",
                            &id));
    CHECK_STR(id.namespace_, "kube-system");
    CHECK_STR(id.pod, "kube-proxy-abc");
    CHECK_STR(id.pod_uid, "uid-1");
    CHECK_STR(id.container, "kube-proxy");
    pod_identity_free(&id);

    CHECK(source_parse_path("pods/ns_pod_uid/ctr/0.log", &id));
    CHECK_STR(id.namespace_, "ns");
    CHECK_STR(id.container, "ctr");
    pod_identity_free(&id);

    char path[] = POD_PATH;
    source *src = source_new(path, 1, 2, 8);
    CHECK(src != nullptr);
    if (src) {
        memset(path, 'x', sizeof(path) - 1);
        CHECK_STR(src->path, POD_PATH);
        CHECK_STR(src->pod.namespace_, "default");
        CHECK_STR(src->pod.container, "app");
        source_release(src);
    }

    src = source_new(POD_PATH ".1", 1, 2, 8);
    CHECK(src != nullptr);
    if (src) {
        CHECK(!src->pod.namespace_);
        CHECK(source_parse_path(POD_PATH, &src->pod));
        CHECK_STR(src->path, POD_PATH ".1");
        source_release(src);
    }
}

static void test_parse_path_rejects(void)
{
    pod_identity id = { 0 };
    CHECK(!source_parse_path("", &id));
    CHECK(!source_parse_path("/var/log/pods/ns_pod_uid/ctr/0.txt", &id));
    CHECK(!source_parse_path("/var/log/pods/ns_pod_uid/ctr/.log", &id));
    CHECK(!source_parse_path("/var/log/pods/nopoduid/ctr/0.log", &id));
    CHECK(!source_parse_path("/var/log/pods/ns_pod/ctr/0.log", &id));
    CHECK(!source_parse_path("/var/log/pods/_pod_uid/ctr/0.log", &id));
    CHECK(!source_parse_path("/var/log/pods/ns__uid/ctr/0.log", &id));
    CHECK(!source_parse_path("/var/log/pods/ns_pod_/ctr/0.log", &id));
    CHECK(!source_parse_path("0.log", &id));
    CHECK(!source_parse_path("ctr/0.log", &id));

    CHECK(!source_parse_path("/var/log/pods/ns_pod_uid/ctr/0.log.20260821-120000", &id));
}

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
    CHECK_U64(s->safe_offset, 0);

    source_ack(s, a);
    CHECK_U64(s->safe_offset, 100);
    source_ack(s, b);
    CHECK_U64(s->safe_offset, 200);
    source_ack(s, c);
    CHECK_U64(s->safe_offset, 300);
    CHECK_U64(source_inflight(s), 0);

    source_release(s);
}

static void test_serial_moves_with_the_workload(void)
{
    source *a = make_source(8);
    source *b = make_source(8);
    CHECK(a->serial != 0);
    CHECK(b->serial != 0);
    CHECK(a->serial != b->serial);

    uint32_t was = a->serial;
    CHECK(source_set_workload(a, WL_APP, "checkout"));
    CHECK(a->serial != was);
    was = a->serial;
    CHECK(source_set_workload(a, WL_APP, "checkout"));
    CHECK_U64(a->serial, was);
    CHECK(source_set_workload(a, WL_APP, "payments"));
    CHECK(a->serial != was);
    was = a->serial;
    CHECK(source_set_workload(a, WL_APP, nullptr));
    CHECK(a->serial != was);
    was = a->serial;
    CHECK(source_set_workload(a, WL_APP, nullptr));
    CHECK_U64(a->serial, was);

    source_release(a);
    source_release(b);
}

static void test_ring_out_of_order(void)
{
    source  *s = make_source(8);
    uint64_t a, b, c;

    CHECK(source_track(s, 100, &a));
    CHECK(source_track(s, 200, &b));
    CHECK(source_track(s, 300, &c));

    source_ack(s, c);
    CHECK_U64(s->safe_offset, 0);
    source_ack(s, b);
    CHECK_U64(s->safe_offset, 0);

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
    CHECK(!source_track(s, 999, &extra));

    source_ack(s, seq[0]);
    CHECK(!source_ring_full(s));
    CHECK(source_track(s, 50, &extra));
    source_ack(s, extra);
    source_ack(s, seq[2]);
    source_ack(s, seq[1]);
    CHECK_U64(s->safe_offset, 30);
    CHECK_U64(source_inflight(s), 2);
    source_ack(s, seq[3]);
    CHECK_U64(s->safe_offset, 50);
    CHECK_U64(source_inflight(s), 0);

    source_release(s);
}

static void test_ring_grows_with_out_of_order_acks(void)
{
    for (unsigned shift = 0; shift < 2 * SOURCE_RING_MIN; shift++) {
        uint64_t seq[128], extra;
        source  *s = make_source(_Countof(seq));
        for (unsigned i = 0; i < shift; i++) {
            CHECK(source_track(s, i + 1, &extra));
            source_ack(s, extra);
        }
        for (unsigned i = 0; i < _Countof(seq); i++) {
            CHECK(source_track(s, shift + i + 1, &seq[i]));
            if (i == 0)
                CHECK_U64(s->ring_cap, 8);
            if (i % 2)
                source_ack(s, seq[i]);
        }
        CHECK_U64(s->safe_offset, shift);
        CHECK(source_ring_full(s));
        CHECK(!source_track(s, 1000, &extra));
        for (unsigned i = 0; i < _Countof(seq); i += 2) {
            source_ack(s, seq[i]);
            CHECK_U64(s->safe_offset, shift + i + 2);
        }
        CHECK_U64(source_inflight(s), 0);
        CHECK(source_track(s, 1000, &extra));
        source_ack(s, extra);
        CHECK_U64(s->safe_offset, 1000);
        source_release(s);
    }
}

static void test_ring_decays_after_a_burst(void)
{
    source  *s = make_source(8192);
    uint64_t seq[2048];

    for (int i = 0; i < 2048; i++)
        CHECK(source_track(s, (uint64_t)(i + 1) * 10, &seq[i]));
    CHECK(s->ring_cap >= 2048);
    for (int i = 0; i < 2048; i++)
        source_ack(s, seq[i]);
    CHECK(s->ring_cap >= 2048);

    uint64_t one;
    CHECK(source_track(s, 99999, &one));
    source_ack(s, one);
    CHECK_U64(s->ring_cap, SOURCE_RING_MIN);

    CHECK(source_track(s, 100009, &one));
    source_ack(s, one);
    CHECK_U64(s->ring_cap, SOURCE_RING_MIN);

    source_release(s);
}

static void test_ring_delta_fallback(void)
{
    static constexpr uint64_t limit = UINT16_MAX >> 1;
    for (unsigned scenario = 0; scenario < 6; scenario++) {
        uint64_t base = scenario % 2 ? UINT64_C(1) << 42 : 0;
        source *s = make_source(16);
        source_seek(s, base);
        s->ring_head = s->ring_tail = (UINT64_C(1) << 34) + 5;
        uint64_t seq[11];
        for (unsigned i = 0; i < 10; i++) {
            CHECK(source_track(s, base + i * (limit - 1), &seq[i]));
            if (i < 2 || i % 2)
                source_ack(s, seq[i]);
        }
        CHECK_U64(s->safe_offset, base + limit - 1);
        CHECK_U64(s->ring_cap, 8);
        CHECK(s->ring_kind == RING_DELTA16);
        for (unsigned i = 0; i < 9; i++)
            CHECK_U64(source_pending_end(s, i), base + (9 - i) * (limit - 1));

        uint64_t last = base + 9 * (limit - 1);
        uint64_t next = last + limit;
        if (scenario >= 4) {
            source_settle_dropped(s, last + 1);
            source_settle_dropped(s, last + 2);
            last += 2;
            next = last + 1;
        } else if (scenario >= 2) {
            next = last - 1;
        }
        CHECK_U64(source_pending_end(s, 0), last);
        CHECK_U64(source_pending_end(s, 1), base + 8 * (limit - 1));
        CHECK(s->ring_kind == RING_DELTA16);
        CHECK(source_track(s, next, &seq[10]));
        CHECK(s->ring_kind == (base ? RING_OFFSET64 : RING_OFFSET32));
        CHECK_U64(s->ring_cap, 16);
        CHECK_U64(source_pending_end(s, 0), next);
        CHECK_U64(source_pending_end(s, 1), last);
        for (unsigned i = 2; i < 10; i += 2) {
            source_ack(s, seq[i]);
            CHECK_U64(s->safe_offset, i == 8 ? last : base + (i + 1) * (limit - 1));
        }
        source_ack(s, seq[10]);
        CHECK_U64(s->safe_offset, next < last ? last : next);
        CHECK_U64(source_inflight(s), 0);
        source_release(s);
    }
}

static void test_ring_crosses_offset_limit(void)
{
    static constexpr uint64_t limit = UINT32_MAX >> 1;
    for (unsigned shift = 0; shift < 2 * SOURCE_RING_MIN; shift++) {
        for (unsigned pivot = 0; pivot <= SOURCE_RING_MIN; pivot++) {
            source *s = make_source(64);
            s->ring_head = s->ring_tail = (UINT64_C(1) << 34) + shift;
            uint64_t seq[32];
            uint64_t start = limit - pivot;
            CHECK_U64(source_pending_end(s, 0), 0);
            for (unsigned i = 0; i < _Countof(seq); i++) {
                CHECK(source_track(s, start + i, &seq[i]));
                CHECK(s->ring_kind == (i >= pivot ? RING_OFFSET64 : RING_OFFSET32));
                CHECK_U64(source_pending_end(s, 0), start + i);
                CHECK_U64(source_pending_end(s, 1), i ? start + i - 1 : 0);
                if (i % 2)
                    source_ack(s, seq[i]);
            }
            CHECK_U64(s->safe_offset, 0);
            for (unsigned i = 0; i < _Countof(seq); i += 2) {
                source_ack(s, seq[i]);
                CHECK_U64(s->safe_offset, start + i + 1);
            }
            CHECK_U64(source_inflight(s), 0);
            CHECK_U64(source_pending_end(s, 0), start + _Countof(seq) - 1);
            source_release(s);
        }
    }
}

static void test_ring_dropped_tail_crosses_offset_limit(void)
{
    static constexpr uint64_t large = UINT64_C(1) << 44;
    for (unsigned scenario = 0; scenario < 8; scenario++) {
        source *s = make_source(8);
        uint64_t a, b, c;
        uint64_t first = scenario & 4u ? 65536 : 10;
        source_ring_kind kind = scenario & 4u ? RING_OFFSET32 : RING_DELTA16;
        CHECK(source_track(s, first, &a));
        CHECK(source_track(s, first + 10, &b));
        if (scenario & 1u)
            source_ack(s, b);
        source_settle_dropped(s, UINT32_MAX >> 1);
        CHECK_U64(source_pending_end(s, 0), UINT32_MAX >> 1);
        source_settle_dropped(s, large);
        source_settle_dropped(s, 100);
        CHECK(s->ring_kind == kind);
        CHECK_U64(source_pending_end(s, 0), large);
        CHECK_U64(source_pending_end(s, 1), first);
        CHECK_U64(source_pending_end(s, 2), 0);
        if (!(scenario & 1u))
            source_ack(s, b);
        CHECK_U64(s->safe_offset, 0);
        if (scenario & 2u) {
            // A smaller offset can follow a pinned partial record.
            CHECK(source_track(s, 30, &c));
            CHECK(s->ring_kind == RING_OFFSET64);
            CHECK_U64(source_pending_end(s, 1), large);
            source_ack(s, a);
            CHECK_U64(s->safe_offset, large);
            source_settle_dropped(s, INFLIGHT_OFFSET);
            source_ack(s, c);
            CHECK_U64(s->safe_offset, INFLIGHT_OFFSET);
        } else {
            source_ack(s, a);
            CHECK_U64(s->safe_offset, large);
            CHECK(s->ring_kind == kind);
        }
        CHECK_U64(source_inflight(s), 0);
        source_rest(s);
        source_rest(s);
        CHECK(s->ring_kind == RING_DELTA16);
        source_seek(s, 0);
        CHECK(source_track(s, 5, &a));
        source_settle_dropped(s, large);
        source_seek(s, 1);
        CHECK(source_track(s, 7, &b));
        CHECK(s->ring_kind == RING_DELTA16);
        source_ack(s, a);
        CHECK_U64(s->safe_offset, 1);
        source_ack(s, b);
        CHECK_U64(s->safe_offset, 7);
        source_release(s);
    }
}

static void test_ring_rests_when_the_file_goes_quiet(void)
{
    source  *s = make_source(8192);
    uint64_t seq[2048];

    for (int i = 0; i < 2048; i++)
        CHECK(source_track(s, (uint64_t)(i + 1) * 10, &seq[i]));
    CHECK(buf_reserve(&s->joined, 65536) == 0);
    CHECK(buf_puts(&s->joined, "open group") == 0);
    source_rest(s);
    CHECK_MEM(s->joined.p, s->joined.len, "open group");
    buf_reset(&s->joined);
    source_rest(s);
    CHECK_U64(s->joined.cap, 0);
    CHECK(s->ring_cap >= 2048);
    CHECK_U64(source_inflight(s), 2048);

    for (int i = 0; i < 2048; i++)
        source_ack(s, seq[i]);
    CHECK(s->ring_cap >= 2048);
    CHECK_U64(s->safe_offset, 20480);

    CHECK(buf_puts(&s->pending, "half a li") == 0);
    CHECK(buf_puts(&s->joined, "a whole group, long since flushed") == 0);
    buf_reset(&s->joined);

    source_rest(s);
    CHECK(s->ring_cap >= 2048);
    CHECK(s->joined.cap != 0);
    source_rest(s);
    CHECK_U64(s->ring_cap, 0);
    CHECK(s->ring == nullptr);
    CHECK_U64(s->joined.cap, 0);
    CHECK_MEM(s->pending.p, s->pending.len, "half a li");
    source_rest(s);
    CHECK_U64(s->ring_cap, 0);

    uint64_t one;
    CHECK(source_track(s, 30000, &one));
    CHECK_U64(s->ring_cap, SOURCE_RING_MIN);
    CHECK_U64(source_inflight(s), 1);
    source_ack(s, one);
    CHECK_U64(s->safe_offset, 30000);

    source_rest(s);
    CHECK_U64(s->ring_cap, SOURCE_RING_MIN);
    CHECK(source_track(s, 30005, &one));
    source_ack(s, one);
    source_rest(s);
    CHECK_U64(s->ring_cap, SOURCE_RING_MIN);
    source_rest(s);
    CHECK_U64(s->ring_cap, 0);

    uint64_t a = 0, b = 0, c = 0;
    CHECK(source_track(s, 30010, &a));
    CHECK(source_track(s, 30020, &b));
    CHECK(source_track(s, 30030, &c));
    source_ack(s, c);
    source_ack(s, b);
    CHECK_U64(s->safe_offset, 30005);
    source_ack(s, a);
    CHECK_U64(s->safe_offset, 30030);
    source_ack(s, a);
    CHECK_U64(source_inflight(s), 0);

    source_release(s);
}

static void test_ring_wraps(void)
{
    source *s = make_source(4);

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

    source_seek(s, 0);
    CHECK_U64(s->safe_offset, 0);
    CHECK_U64(s->read_offset, 0);
    CHECK_U64(source_inflight(s), 0);

    source_ack(s, a);
    source_ack(s, b);
    CHECK_U64(s->safe_offset, 0);

    uint64_t c;
    CHECK(source_track(s, 40, &c));
    source_ack(s, c);
    CHECK_U64(s->safe_offset, 40);

    source_release(s);
}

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
    CHECK(r != nullptr);
    CHECK_MEM(r->msg, r->msg_len, "hello");
    CHECK(r->stream == LOG_STREAM_STDERR);
    CHECK_U64(record_live_count(), 1);
    CHECK_U64(s->safe_offset, 0);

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
    CHECK(r != nullptr);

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
    CHECK(r != nullptr);
    if (!r) {
        source_release(s);
        return;
    }
    CHECK_U64(record_live_bytes(), sizeof(record) + 10);
    CHECK_U64(record_footprint(r), sizeof(record) + 10);
    CHECK(record_footprint(r) <= 32 + spec.msg_len);
    CHECK(r->origin == ORIGIN_NONE);
    CHECK_U64(record_origin_of(r).line_count, 1);
    CHECK_U64(record_origin_of(r).stamp, record_stamp(spec.ts_ns));

    record_release(r);
    CHECK(source_track(s, 20, &spec.seq));
    spec.line_count = 3;
    spec.joined     = true;
    r = record_new(&spec);
    CHECK(r != nullptr);
    if (r) {
        CHECK(r->origin == ORIGIN_FULL);
        CHECK_U64(record_origin_of(r).line_count, 3);
        CHECK_U64(record_footprint(r), sizeof(record) + 10 + sizeof(record_origin));
        CHECK_U64(record_live_bytes(), record_footprint(r));
        record_release(r);
    }
    CHECK_U64(record_live_bytes(), 0);
    CHECK_U64(s->safe_offset, 20);
    source_release(s);
}

static void test_record_without_fields(void)
{
    uint64_t before = record_live_bytes();
    source *s = make_source(8);
    s->ring_head = s->ring_tail = RECORD_WIDE_SEQ - 3;
    record_keys *keys = nullptr;
    static const unsigned lengths[] = { 0, 1, 7, 8, 15, 16, 17, 31, 32, 63, 128, 255, 511, 4097 };
    char msg[4097], copy[sizeof(msg) + 1];
    for (unsigned i = 0; i < _Countof(lengths); i++) {
        size_t n = lengths[i];
        memset(msg, 'a' + (int)i, n);
        if (n > 1)
            msg[n / 2] = '\0';
        record_spec spec = { .src = s, .ts_ns = 101 + i, .read_ms = 8 + i,
                             .msg = n ? msg : nullptr, .msg_len = n,
                             .end_offset = i % 4 == 1 ? i + 1 : 0,
                             .stamp_ns = i % 4 == 2 ? i + 200 : 0,
                             .line_count = i % 4 == 3 ? 2 : 1,
                             .stream = i & 1 ? LOG_STREAM_STDERR : LOG_STREAM_STDOUT,
                             .severity = i & 2 ? LOG_SEV_WARN : LOG_SEV_INFO,
                             .truncated = (i & 1) != 0, .reassembled = (i & 2) != 0,
                             .joined = i % 4 == 3, .msg_parsed = (i & 4) != 0,
                             .lift_incomplete = (i & 8) != 0, .keys_plain = true,
                             .layout = RECORD_KEYS_LOGFMT, .allow_compact = true };
        CHECK(source_track(s, i + 1, &spec.seq));
        record *r = record_new_cached(&spec, &keys);
        CHECK(r && !keys && !s->field_keys && !s->key_users);
        if (!r)
            continue;
        static const size_t origins[] = { 0, sizeof(uint32_t), 2 * sizeof(uint32_t),
                                         sizeof(record_origin) };
        size_t extra = origins[i % 4];
        CHECK(r->seq != RECORD_WIDE_SEQ);
        CHECK_U64(record_footprint(r), sizeof(*r) + n + extra);
        CHECK_U64(record_live_bytes(), before + record_footprint(r));
        CHECK_U64(record_blob_len(r), 0);
        CHECK_U64(record_field_data_bytes(r), 0);
        CHECK(r->stream == spec.stream && r->severity == spec.severity);
        CHECK(r->ts_ns == spec.ts_ns && r->read_ms == spec.read_ms);
        CHECK(r->truncated == spec.truncated && r->reassembled == spec.reassembled);
        CHECK(r->joined == spec.joined && r->msg_parsed == spec.msg_parsed);
        CHECK(r->lift_incomplete == spec.lift_incomplete && r->keys_plain);
        CHECK(!r->shared_keys && !r->shared_tail && r->field_width == FIELD_WIDTH_8);
        record_origin origin = record_origin_of(r);
        CHECK_U64(origin.stamp, record_stamp(spec.stamp_ns ? spec.stamp_ns : spec.ts_ns));
        CHECK_U64(origin.end_offset, spec.end_offset);
        CHECK_U64(origin.line_count, spec.line_count);
        record_field_iter it;
        log_field field;
        record_fields_begin(r, &it);
        CHECK(!record_field_next(&it, &field));
        memset(copy, '?', sizeof(copy));
        record_write_message(copy, r);
        CHECK(record_message_len(r) == n && !memcmp(copy, msg, n) && copy[n] == '?');
        CHECK(record_for_handoff(r) == r);
        record_release(r);
        CHECK_U64(s->safe_offset, i + 1);
    }
    source_release(s);
    CHECK_U64(record_live_bytes(), before);
}

static void test_record_ids_during_handoff(void)
{
    source *s = make_source(8);
    s->ring_head = s->ring_tail = RECORD_WIDE_SEQ - 1;
    record_spec spec = { .src = s, .ts_ns = 17, .read_ms = 9, .msg = "same", .msg_len = 4 };
    char ids[4][RECORD_ID_SUFFIX_MAX + 1] = { 0 };
    for (unsigned i = 0; i < _Countof(ids); i++) {
        CHECK(source_track(s, 42, &spec.seq));
        spec.joined = i == 2;
        spec.line_count = spec.joined ? 2 : 1;
        spec.stamp_ns = i == 1 ? spec.ts_ns : 0;
        spec.end_offset = i == 3 ? 42 : 0;
        record *r = record_new(&spec);
        CHECK(r != nullptr);
        if (!r)
            break;
        size_t n = record_write_id_suffix(ids[i], r);
        CHECK_U64(n, strlen(ids[i]));
        char retry[RECORD_ID_SUFFIX_MAX + 1] = { 0 };
        CHECK_U64(record_write_id_suffix(retry, r), n);
        CHECK_STR(ids[i], retry);
        for (unsigned j = 0; j < i; j++)
            CHECK(strcmp(ids[i], ids[j]) != 0);
        if (spec.end_offset) {
            char want[32];
            snprintf(want, sizeof(want), "%x-42", record_stamp(17));
            CHECK_STR(ids[i], want);
        } else {
            char want[32];
            snprintf(want, sizeof(want), "-%u", RECORD_WIDE_SEQ - 1 + i);
            CHECK(ids[i][0] == 'q' && strstr(ids[i], want));
        }
        record_release(r);
    }
    CHECK_U64(s->safe_offset, 42);
    source_release(s);
}

static void test_record_sequence_base(void)
{
    source *s = make_source(8);
    s->ring_head = s->ring_tail = (UINT64_C(1) << 42) + 99;
    record_spec spec = { .src = s, .read_ms = 9 };
    CHECK(source_track(s, 1, &spec.seq));
    record *old = record_new(&spec);
    CHECK(old && old->seq == 0);
    if (!old) {
        source_release(s);
        return;
    }
    record_ref(old);
    record_release(old);
    CHECK_U64(s->seq_users, 1);
    source_seek(s, 0);
    s->ring_head = s->ring_tail = spec.seq + RECORD_WIDE_SEQ;
    CHECK(source_track(s, 2, &spec.seq));
    record *wide = record_new(&spec);
    CHECK(wide && wide->seq == RECORD_WIDE_SEQ);
    if (!wide) {
        record_abandon(old);
        source_release(s);
        return;
    }
    char first[RECORD_ID_SUFFIX_MAX + 1] = { 0 }, retry[sizeof(first)] = { 0 };
    record_write_id_suffix(first, wide);
    record_abandon(old);
    CHECK_U64(s->seq_users, 0);

    for (unsigned i = 0; i < 2; i++) {
        CHECK(source_track(s, 3 + i, &spec.seq));
        record *r = record_new(&spec);
        CHECK(r && r->seq == i);
        if (!r)
            break;
        CHECK_U64(record_footprint(r), sizeof(record));
        char id[sizeof(first)] = { 0 }, end[32];
        record_write_id_suffix(id, r);
        snprintf(end, sizeof(end), "-%llu", (unsigned long long)spec.seq);
        CHECK(strstr(id, end) && strcmp(id, first));
        record_release(r);
        CHECK_U64(s->safe_offset, 0);
    }
    record_write_id_suffix(retry, wide);
    CHECK_STR(retry, first);
    record_release(wide);
    CHECK_U64(s->safe_offset, 4);
    CHECK_U64(s->seq_users, 0);
    source_release(s);
}

static void test_record_extended_sizes_and_sequences(void)
{
    uint64_t before = record_live_bytes();
    source  *s = make_source(8);
    s->ring_head = s->ring_tail = RECORD_WIDE_SEQ - 1;
    char value[256];
    memset(value, 'x', sizeof(value));
    log_field field = { "k", 1, value, 0 };
    record_spec spec = { .src = s, .msg = "odd", .msg_len = 3, .fields = &field, .field_count = 1 };
    record *rows[4];
    size_t held = 0;
    for (unsigned i = 0; i < _Countof(rows); i++) {
        spec.end_offset = 100 + i;
        spec.stamp_ns = i % 2;
        CHECK(source_track(s, spec.end_offset, &spec.seq));
        size_t tail = 253 + i;
        size_t origin = (spec.stamp_ns ? 2u : 1u) * sizeof(uint32_t);
        size_t blob = tail - origin - (i ? sizeof(uint64_t) : 0);
        field.val_len = (uint32_t)blob - 3;
        record *r = rows[i] = record_new(&spec);
        CHECK(r != nullptr);
        if (!r)
            continue;
        size_t bytes = sizeof(record) + spec.msg_len + tail + (tail >= 255 ? sizeof(uint32_t) : 0);
        held += bytes;
        CHECK_U64(record_live_bytes(), before + held);
        CHECK_U64(record_footprint(r), bytes);
        CHECK_U64(record_blob_len(r), blob);
        CHECK_U64(record_origin_of(r).end_offset, spec.end_offset);
        CHECK_U64(record_origin_of(r).stamp, record_stamp(spec.stamp_ns));
        CHECK_U64(record_origin_of(r).line_count, 1);
        record_field_iter it;
        log_field got = { 0 };
        record_fields_begin(r, &it);
        CHECK(record_field_next(&it, &got));
        CHECK_MEM(got.key, got.key_len, "k");
        CHECK(got.val_len == field.val_len && memcmp(got.val, value, got.val_len) == 0);
        CHECK(!record_field_next(&it, &got));
    }
    record_release(rows[3]);
    record_release(rows[1]);
    CHECK_U64(s->safe_offset, 0);
    record_release(rows[0]);
    CHECK_U64(s->safe_offset, 101);
    record_release(rows[2]);
    CHECK_U64(s->safe_offset, 103);
    // A record from before a seek must not acknowledge the new entry with the
    // same low sequence bits.
    spec.field_count = 0;
    spec.end_offset = 0;
    spec.stamp_ns = 0;
    CHECK(source_track(s, 104, &spec.seq));
    record *old = record_new(&spec);
    source_seek(s, 0);
    s->ring_head = s->ring_tail = spec.seq + (UINT64_C(1) << 32);
    CHECK(source_track(s, 20, &spec.seq));
    record *fresh = record_new(&spec);
    CHECK(old && fresh);
    if (fresh) {
        CHECK_U64(record_blob_len(fresh), 0);
        CHECK_U64(record_footprint(fresh), sizeof(record) + spec.msg_len + sizeof(uint64_t));
    }
    record_release(old);
    CHECK_U64(s->safe_offset, 0);
    record_release(fresh);
    CHECK_U64(s->safe_offset, 20);
    CHECK_U64(record_live_bytes(), before);
    source_release(s);
}

// Vary the payload through every alignment and the page cutoff, crossing
// the wide-sequence boundary with both kinds of allocation still in use.
static void test_record_page_handoff(void)
{
    enum { N = 256 };
    uint64_t before = record_live_bytes();
    source *s = make_source(N * 2);
    s->ring_head = s->ring_tail = RECORD_WIDE_SEQ - 37;
    record_keys *keys = nullptr;
    log_field fields[] = { { "worker", 6, "pool-1", 6 }, { "logger", 6, "app", 3 } };
    char msg[RECORD_PREFIX + N], out[sizeof(msg)];
    for (size_t i = 0; i < sizeof(msg); i++)
        msg[i] = (char)(i * 13);
    record_spec spec = { .src = s, .msg = msg, .allow_compact = true, .line_count = 2,
                         .fields = fields, .field_count = _Countof(fields) };
    rqueue q;
    CHECK(rqueue_init(&q, N * 2, UINT64_MAX));
    uint64_t queued = 0;
    for (size_t i = 0; i < N; i++) {
        spec.msg_len = RECORD_PREFIX + i;
        spec.end_offset = i + 1;
        CHECK(source_track(s, spec.end_offset, &spec.seq));
        record *r = record_new_cached(&spec, &keys);
        CHECK(r && record_prefix_len(r) == RECORD_PREFIX);
        CHECK(rqueue_push(&q, r));
        queued += record_footprint(r);
        CHECK_U64(rqueue_bytes(&q), queued);
    }
    CHECK(s->record_page != nullptr);
    record_keys_release(keys);
    record *rows[N];
    for (size_t i = 0; i < N; i++) {
        record *r = rqueue_peek(&q);
        record_ref(r);
        queued -= record_footprint(r);
        rows[i] = i % 3 ? rqueue_pop_for_handoff(&q) : rqueue_pop(&q);
        CHECK(rows[i] == r && record_prefix_len(r) == RECORD_PREFIX);
        record_release(r);
        CHECK_U64(rqueue_bytes(&q), queued);
    }
    rqueue_free(&q);
    // Keep the first sequence outstanding while returning later pages
    // and their neighboring standalone records in a different order.
    for (size_t k = N; k > 0; k--) {
        size_t i = ((k - 1) * 73) % N;
        record *r = rows[i];
        CHECK_U64(record_message_len(r), RECORD_PREFIX + i);
        record_write_message(out, r);
        CHECK(!memcmp(out, msg, RECORD_PREFIX + i));
        CHECK_U64(record_origin_of(r).end_offset, i + 1);
        CHECK_U64(record_field_data_bytes(r), 21);
        CHECK_U64(s->safe_offset, 0);
        record_release(r);
    }
    CHECK_U64(s->safe_offset, N);
    CHECK(s->record_page == nullptr);
    CHECK_U64(s->refs, 1);
    CHECK_U64(record_live_bytes(), before);
    source_release(s);
}

static void test_record_page_bursts(void)
{
    enum { BURST = 256, NEXT = 10 };
    uint64_t before = record_live_bytes();
    source *s = make_source(BURST);
    record *rows[BURST];
    record_spec spec = { .src = s, .msg = "busy", .msg_len = 4, .allow_compact = true };
    for (size_t i = 0; i < BURST; i++) {
        CHECK(source_track(s, i + 1, &spec.seq));
        rows[i] = record_new(&spec);
        CHECK(rows[i] != nullptr);
    }
    for (size_t i = 0; i < BURST; i++)
        record_release(rows[i]);
    CHECK(s->record_page == nullptr);
    CHECK_U64(s->refs, 1);
    CHECK_U64(s->safe_offset, BURST);

    // The last burst grew the acknowledgement ring. The next batch
    // starts pooling on its fourth record even after a complete drain.
    for (size_t i = 0; i < NEXT - 1; i++) {
        CHECK(source_track(s, BURST + i + 1, &spec.seq));
        rows[i] = record_new(&spec);
        CHECK(rows[i] && rows[i]->paged == (i >= 3));
    }
    struct record_page *page = s->record_page;
    for (size_t i = 0; i < NEXT - 1; i++)
        if (i != 3)
            record_release(rows[i]);
    CHECK_U64(s->safe_offset, BURST + 3);

    // With just one queued record, use the space already allocated.
    CHECK(source_track(s, BURST + NEXT, &spec.seq));
    record *last = record_new(&spec);
    CHECK(last && last->paged && s->record_page == page);
    record_release(last);
    CHECK_U64(s->safe_offset, BURST + 3);
    record_release(rows[3]);
    CHECK(s->record_page == nullptr);
    CHECK_U64(s->safe_offset, BURST + NEXT);

    // Draining this small batch shrinks the ring. Even the fourth
    // record in the following batch goes back to a separate allocation.
    for (size_t i = 0; i < 4; i++) {
        CHECK(source_track(s, BURST + NEXT + i + 1, &spec.seq));
        rows[i] = record_new(&spec);
        CHECK(rows[i] && !rows[i]->paged);
    }
    for (size_t i = 0; i < 4; i++)
        record_release(rows[i]);
    CHECK_U64(s->safe_offset, BURST + NEXT + 4);
    CHECK_U64(record_live_bytes(), before);
    source_release(s);
}

static void test_record_page_sparse_sources(void)
{
    enum { FILES = 64, N = 32 };
    uint64_t before = record_live_bytes();
    source *src[FILES];
    record *rows[FILES][N];
    char msg[128] = { 0 };
    record_spec spec = { .msg = msg, .msg_len = sizeof(msg), .allow_compact = true };
    // Each file can open its first page on the last record. The other
    // 31 standalone allocations must not increase the unused space budget.
    size_t pages = 0;
    for (size_t i = 0; i < FILES; i++) {
        spec.src = src[i] = make_source(N);
        for (size_t j = 0; j < N; j++) {
            CHECK(source_track(src[i], j + 1, &spec.seq));
            rows[i][j] = record_new(&spec);
            CHECK(rows[i][j] != nullptr);
        }
        pages += src[i]->record_page != nullptr;
    }
    // One last page can take us over the limit.
    size_t slot = (record_footprint(rows[0][N - 1]) + 8) / 8 * 8;
    CHECK_U64(pages, 1 + 64 * 1024 / (1624 - slot));
    for (size_t i = 0; i < FILES; i++) {
        for (size_t j = N; j > 0; j--)
            record_release(rows[i][j - 1]);
        CHECK_U64(src[i]->safe_offset, N);
        CHECK(src[i]->record_page == nullptr);
        source_release(src[i]);
    }
    CHECK_U64(record_live_bytes(), before);
}

static void test_record_page_plain(void)
{
    enum { N = 512 };
    uint64_t before = record_live_bytes();
    source *s = make_source(N * 2);
    char msg[256];
    record *rows[N];
    record_spec spec = { .src = s, .msg = msg };
    for (size_t i = 0; i < N; i++) {
        spec.allow_compact = i < sizeof(msg) || i % 2;
        spec.msg_len = i % sizeof(msg);
        memset(msg, (int)i, spec.msg_len);
        spec.end_offset = i + 1;
        CHECK(source_track(s, spec.end_offset, &spec.seq));
        record *r = rows[i] = record_new(&spec);
        CHECK(r != nullptr);
        if (!r)
            continue;
        CHECK(r->paged == (spec.allow_compact && i >= 31 && record_footprint(r) <= 240));
        // Exercise the page flag and refcount together. An unprefixed
        // message can be handed to the next sink without expanding it.
        for (unsigned j = 0; j < ROUTE_MAX_SINKS; j++)
            record_ref(r);
        CHECK_U64(r->refs, ROUTE_MAX_SINKS + 1);
        CHECK(record_for_handoff(r) == r);
        for (unsigned j = 0; j < ROUTE_MAX_SINKS; j++)
            record_release(r);
    }
    for (size_t i = N; i-- > 0;) {
        record *r = rows[i];
        if (!r)
            continue;
        memset(msg, (int)i, sizeof(msg));
        CHECK_U64(r->refs, 1);
        CHECK_U64(r->msg_len, i % sizeof(msg));
        CHECK(!memcmp(r->msg, msg, r->msg_len));
        CHECK_U64(record_origin_of(r).end_offset, i + 1);
        record_release(r);
    }
    CHECK(s->record_page == nullptr);
    CHECK_U64(s->safe_offset, N);
    CHECK_U64(record_live_bytes(), before);
    source_release(s);
}

static void test_record_plain_backlog(void)
{
    uint64_t before = record_live_bytes();
    source *a = make_source(128), *b = make_source(128);
    static record *warm[4096];
    static const char sample[] = "Completed request 124 with status 200";
    record_spec spec = { .src = a, .msg = sample, .msg_len = sizeof(sample) - 1,
                         .allow_compact = true };
    for (size_t i = 0; i < _Countof(warm); i++) {
        warm[i] = record_new(&spec);
        CHECK(warm[i] && !record_compact_plain(warm[i]));
    }

    // The sample and the first reference can come from different files.
    // Even a collision with the same first four bytes must verify the prefix.
    static const char *const lines[] = {
        sample, sample, "Completed request 999999 with status 200",
        "Completed request 5 with status 503", "Complete surprise 5 with status 200",
        "Completed reques", "Completed reque", sample, sample,
    };
    record *rows[_Countof(lines)];
    char line[128];
    for (size_t i = 0; i < _Countof(lines); i++) {
        spec.src = i % 2 ? b : a;
        spec.allow_compact = i != 7;
        spec.end_offset = 100 + i;
        spec.msg_len = strlen(lines[i]);
        spec.msg = memcpy(line, lines[i], spec.msg_len);
        CHECK(source_track(spec.src, spec.end_offset, &spec.seq));
        record *r = rows[i] = record_new(&spec);
        CHECK(r != nullptr);
        if (!r)
            continue;
        if (i)
            CHECK(record_compact_plain(r) == (i != 4 && i != 6 && i != 7));
        if (record_compact_plain(r))
            CHECK(r->msg_len < spec.msg_len);
        CHECK_U64(record_footprint(r) + record_prefix_len(r),
                  sizeof(record) + spec.msg_len + sizeof(uint32_t));
        CHECK(record_for_handoff(r) == r);
        record_ref(r);
        record_release(r);
    }
    memset(line, '!', sizeof(line));
    for (size_t i = 0; i < _Countof(warm); i++)
        record_abandon(warm[i]);
    record_line_cache cache = { 0 };
    for (size_t i = 0; i < _Countof(rows); i++) {
        record *r = rows[i];
        if (!r)
            continue;
        record_text got = record_message_view(r, &cache);
        CHECK_MEM(got.p, got.len, lines[i]);
        CHECK_U64(record_origin_of(r).end_offset, 100 + i);
        CHECK_U64(record_field_data_bytes(r), 0);
        record_field_iter it;
        log_field field;
        record_fields_begin(r, &it);
        CHECK(!record_field_next(&it, &field));
        record_release(r);
    }
    CHECK_U64(a->safe_offset, 108);
    CHECK_U64(b->safe_offset, 107);
    source_release(a);
    source_release(b);
    CHECK_U64(record_live_bytes(), before);
}

static void test_record_pages_outlive_sources(void)
{
    enum { N = 89 };
    uint64_t before = record_live_bytes();
    source *src[] = { make_source(8), make_source(8) };
    record *rows[2][N] = {};
    char msg[202];
    log_field field = { "k", 1, "v", 1 };
    record_spec spec = { .msg = msg, .msg_len = sizeof(msg), .fields = &field,
                         .field_count = 1, .allow_compact = true };
    for (size_t i = 0; i < N; i++) {
        for (size_t j = 0; j < _Countof(src); j++) {
            spec.src = src[j];
            memset(msg, (int)(2 * i + j), sizeof(msg));
            rows[j][i] = record_new(&spec);
            CHECK(rows[j][i] != nullptr);
        }
    }
    CHECK(src[0]->record_page && src[1]->record_page);
    CHECK(src[0]->record_page != src[1]->record_page);
    // Drop both file owners. Drain the first source newest-first so
    // that an older page outlives the one which was still accepting rows.
    source_release(src[0]);
    source_release(src[1]);
    for (size_t k = 0; k < N; k++) {
        for (size_t j = 0; j < _Countof(src); j++) {
            size_t i = j ? k : N - 1 - k;
            record *r = rows[j][i];
            if (r) {
                memset(msg, (int)(2 * i + j), sizeof(msg));
                CHECK_U64(r->src->refs, N - k);
                CHECK(r->msg_len == sizeof(msg) && !memcmp(r->msg, msg, sizeof(msg)));
                record_abandon(r);
            }
        }
    }
    CHECK_U64(record_live_bytes(), before);
}

static void test_record_page_pressure(void)
{
    enum { N = 12000, MOST = 2 * 1024 * 1024 / 1624 };
    static record *rows[N];
    uint64_t before = record_live_bytes();
    char msg[202];
    memset(msg, 'x', sizeof(msg));
    log_field field = { "k", 1, "v", 1 };
    for (unsigned cache = 0; cache <= 1; cache++) {
        CHECK(record_cache_use(cache != 0));
        source *s = make_source(8);
        record_spec spec = { .src = s, .msg = msg, .msg_len = sizeof(msg),
                             .fields = &field, .field_count = 1, .allow_compact = true };
        size_t pages = 0;
        for (size_t i = 0; i < N; i++) {
            struct record_page *prev = s->record_page;
            rows[i] = record_new(&spec);
            CHECK(rows[i] != nullptr);
            pages += s->record_page != prev;
        }
        CHECK_U64(pages, MOST);
        CHECK(rows[31]->paged && !rows[N - 1]->paged);
        CHECK_U64(record_live_count(), N);
        CHECK_U64(record_live_bytes(), before + N * record_footprint(rows[0]));
        // Pin a sparse subset, including records from older pages. A
        // quiet source must not retain an open page after its last drop.
        for (size_t i = 0; i < N; i++)
            if (i % 8)
                record_abandon(rows[i]);
        record_cache_trim();
        record_cache_trim();
        CHECK_U64(record_cache_bytes(), 0);
        source *other = make_source(64);
        record *more[64];
        spec.src = other;
        for (size_t i = 0; i < 64; i++) {
            more[i] = record_new(&spec);
            CHECK(more[i] && !more[i]->paged);
        }
        for (size_t i = 0; i < 64; i++)
            record_abandon(more[i]);
        source_release(other);
        for (size_t i = 0; i < N; i += 8) {
            CHECK_U64(rows[i]->msg_len, sizeof(msg));
            CHECK(!memcmp(rows[i]->msg, msg, sizeof(msg)));
            record_abandon(rows[i]);
        }
        CHECK(s->record_page == nullptr);
        CHECK_U64(s->refs, 1);
        CHECK_U64(record_live_bytes(), before);
        source_release(s);
    }
#if defined(__GLIBC__)
    CHECK(record_cache_use(false));
#else
    CHECK(record_cache_use(true));
#endif
}

static void test_record_page_unused_share(void)
{
    enum { PAGES = 1000, PAGE_SIZE = 1624, HELD = 31 };
    static record *rows[PAGES * 8];
    record        *held[HELD];
    uint64_t       before = record_live_bytes();
    char           msg[202];
    memset(msg, 'x', sizeof(msg));
    log_field   field = { "k", 1, "v", 1 };
    source     *s = make_source(8), *other = make_source(64);
    record_spec spec = { .src = other, .msg = msg, .msg_len = sizeof(msg),
                         .fields = &field, .field_count = 1, .allow_compact = true };
    for (size_t i = 0; i < HELD; i++) {
        held[i] = record_new(&spec);
        CHECK(held[i] && !held[i]->paged);
    }
    spec.src = s;
    size_t n = 0, paged = 0, pages = 0, second = 0;
    while (pages < PAGES && n < _Countof(rows)) {
        struct record_page *prev = s->record_page;
        rows[n] = record_new(&spec);
        CHECK(rows[n] != nullptr);
        pages += s->record_page != prev;
        second = pages == 2 && !second ? n : second;
        paged += rows[n++]->paged;
    }
    CHECK_U64(pages, PAGES);
    size_t first = n - paged, each = second - first;
    size_t slot   = (record_footprint(rows[0]) + 8) / 8 * 8;
    size_t unused = PAGES * PAGE_SIZE - paged * slot;
    CHECK(each > 1 && unused < PAGES * PAGE_SIZE / 8);
    spec.src   = other;
    bool opens = true;
    for (size_t i = first; opens && i < n; i += each) {
        record *r = record_new(&spec);
        opens     = r->paged;
        CHECK(opens == (unused <= PAGES * PAGE_SIZE / 8));
        record_abandon(r);
        if (opens) {
            record_abandon(rows[i]);
            rows[i] = nullptr;
            unused += slot;
        }
    }
    CHECK(!opens);
    for (size_t i = 0; i < n; i++)
        if (rows[i])
            record_abandon(rows[i]);
    for (size_t i = 0; i < HELD; i++)
        record_abandon(held[i]);
    source_release(s);
    source_release(other);
    CHECK_U64(record_live_bytes(), before);
}

static record *cached_record(source *s, size_t len, char fill)
{
    static char msg[6000];
    memset(msg, fill, len);
    record_spec spec = { .src = s, .ts_ns = 1, .msg = msg, .msg_len = len };
    return record_new(&spec);
}

static void test_record_cache_keeps_blocks_for_the_next(void)
{
    CHECK(record_cache_use(true));
    source *s = make_source(64);

    enum { N = 30 };
    record *r[N];
    void   *had[N];
    for (int i = 0; i < N; i++) {
        r[i]   = cached_record(s, 100, 'a');
        had[i] = r[i];
    }
    record *big = cached_record(s, 5000, 'z');
    CHECK(!record_cache_use(false));
    record_release(big);
    CHECK_U64(record_cache_bytes(), 0);

    for (int i = 0; i < N; i++)
        record_release(r[i]);
    uint64_t wave = record_cache_bytes();
    CHECK(wave >= N * (sizeof(record) + 100));
    CHECK(wave <= N * ((sizeof(record) + 100) * 5 / 4 + 16));

    for (int i = 0; i < N; i++) {
        r[i]       = cached_record(s, 100, (char)('A' + i));
        bool known = false;
        for (int k = 0; k < N; k++)
            known |= (void *)r[i] == had[k];
        CHECK(known);
        CHECK(r[i]->msg_len == 100 && r[i]->msg[0] == (char)('A' + i) &&
              r[i]->msg[99] == (char)('A' + i));
    }
    CHECK_U64(record_cache_bytes(), 0);
    for (int i = 0; i < N; i++)
        record_release(r[i]);
    CHECK_U64(record_cache_bytes(), wave);

    for (int i = 0; i < N; i++)
        r[i] = cached_record(s, 3000, 'c');
    CHECK_U64(record_cache_bytes(), 0);
    for (int i = 0; i < N; i++)
        record_release(r[i]);
    uint64_t wide = record_cache_bytes();
    CHECK(wide >= N * (sizeof(record) + 3000));

    record_cache_trim();
    CHECK_U64(record_cache_bytes(), wide);
    record_cache_trim();
    CHECK_U64(record_cache_bytes(), 0);

    enum { MANY = 400 };
    static record *many[MANY];
    for (int i = 0; i < MANY; i++)
        many[i] = cached_record(s, 1000, 'm');
    for (int i = 0; i < MANY; i++)
        record_release(many[i]);
    CHECK(record_cache_bytes() <= 256u * 1024u);
    CHECK(record_cache_bytes() > 256u * 1024u - 2u * (sizeof(record) + 1000u));
    record_cache_trim();
    record_cache_trim();
    CHECK_U64(record_cache_bytes(), 0);

    source_release(s);
#if defined(__GLIBC__)
    CHECK(record_cache_use(false));
#else
    CHECK(record_cache_use(true));
#endif
}

typedef struct {
    uint32_t    generation;
    bool        known;
    const char *keys[8];
    const char *vals[8];
    unsigned    count;
} fake_cache;

static bool fake_known(void *ud, const pod_identity *id)
{
    (void)id;
    return ((fake_cache *)ud)->known;
}

static const char *fake_label(void *ud, const pod_identity *id, const char *key)
{
    fake_cache *f = ud;
    (void)id;
    for (unsigned i = 0; i < f->count; i++) {
        if (strcmp(f->keys[i], key) == 0)
            return f->vals[i];
    }
    return nullptr;
}

static const char *fake_annotation(void *ud, const pod_identity *id, const char *key)
{
    fake_cache *f = ud;
    (void)id;
    for (unsigned i = 0; i < f->count; i++) {
        if (strncmp(f->keys[i], "ann:", 4) == 0 && strcmp(f->keys[i] + 4, key) == 0)
            return f->vals[i];
    }
    return nullptr;
}

static uint32_t fake_generation(void *ud)
{
    return ((fake_cache *)ud)->generation;
}

static bool g_ns_known;

static bool fake_ns_known(void *ud, const pod_identity *id)
{
    (void)ud;
    (void)id;
    return g_ns_known;
}

static const char *fake_ns_label(void *ud, const pod_identity *id, const char *key)
{
    fake_cache *f = ud;
    (void)id;
    for (unsigned i = 0; i < f->count; i++) {
        if (strncmp(f->keys[i], "ns:", 3) == 0 && strcmp(f->keys[i] + 3, key) == 0)
            return f->vals[i];
    }
    return nullptr;
}

static const label_fallbacks FB_APP[WL_COUNT] = {
    { { "app" }, 1 },
    { { nullptr }, 0 },
    { { nullptr }, 0 },
};
static const label_fallbacks FB_K8S_APP[WL_COUNT] = {
    { { "k8s-app" }, 1 },
    { { nullptr }, 0 },
    { { nullptr }, 0 },
};

static uint64_t g_pod_stamp;
static uint32_t g_stamp_asks;
static uint32_t g_gen_asks;

static uint64_t stamp_of_the_pod(void *ud, const pod_identity *id)
{
    (void)ud;
    (void)id;
    g_stamp_asks++;
    return g_pod_stamp;
}

static uint32_t counted_generation(void *ud)
{
    g_gen_asks++;
    return ((fake_cache *)ud)->generation;
}

static void test_a_program_is_made_again_for_its_own_pod(void)
{
    source    *s = make_source(8);
    fake_cache f = { .generation = 1, .known = true };
    pod_meta   m = { .known      = fake_known,
                     .label      = fake_label,
                     .generation = counted_generation,
                     .changed    = stamp_of_the_pod,
                     .ud         = &f };
    g_pod_stamp  = 10;
    g_stamp_asks = g_gen_asks = 0;
    source_program *sp = &s->edit;
    CHECK(source_program_stale(s, &s->route, &m, 1));
    source_program_made(s, &s->route, &m, false);

    CHECK(source_program_stale(s, sp, &m, 1));
    source_program_made(s, sp, &m, true);
    CHECK(!source_program_stale(s, sp, &m, 1));

    uint32_t stamps = g_stamp_asks, gens = g_gen_asks;
    for (unsigned i = 0; i < 100; i++)
        CHECK(!source_program_stale(s, sp, &m, 1));
    CHECK_U64(g_stamp_asks, stamps);
    CHECK_U64(g_gen_asks, gens + 100);

    f.generation = 2;
    CHECK(!source_program_stale(s, sp, &m, 1));
    CHECK_U64(g_stamp_asks, stamps + 1);
    for (unsigned i = 0; i < 100; i++)
        CHECK(!source_program_stale(s, sp, &m, 1));
    CHECK_U64(g_stamp_asks, stamps + 1);

    f.generation = 3;
    g_pod_stamp  = 11;
    CHECK(source_program_stale(s, sp, &m, 1));
    source_program_made(s, sp, &m, true);
    CHECK(!source_program_stale(s, sp, &m, 1));

    CHECK(source_program_stale(s, sp, &m, 2));
    source_program_made(s, sp, &m, false);
    stamps = g_stamp_asks;
    gens   = g_gen_asks;
    f.generation = 4;
    g_pod_stamp  = 12;
    for (unsigned i = 0; i < 100; i++)
        CHECK(!source_program_stale(s, sp, &m, 2));
    CHECK_U64(g_stamp_asks, stamps);
    CHECK_U64(g_gen_asks, gens);

    m.changed = nullptr;
    CHECK(source_program_stale(s, sp, &m, 3));
    source_program_made(s, sp, &m, true);
    CHECK(!source_program_stale(s, sp, &m, 3));
    f.generation = 5;
    CHECK(source_program_stale(s, sp, &m, 3));
    source_program_made(s, sp, &m, true);
    CHECK(!source_program_stale(s, sp, &m, 3));

    CHECK(!source_program_stale(s, &s->route, &m, 1));
    CHECK(source_program_stale(s, &s->route, &m, 2));

    CHECK(source_program_stale(s, sp, nullptr, 4));
    source_program_made(s, sp, nullptr, false);
    CHECK(!source_program_stale(s, sp, nullptr, 4));

    source_release(s);
}

static void test_workload_survives_a_deleted_pod(void)
{
    source    *s = make_source(8);
    fake_cache f = { .generation = 1,
                     .known      = true,
                     .keys       = { "app" },
                     .vals       = { "checkout" },
                     .count      = 1 };
    pod_meta   m = { .known      = fake_known,
                     .label      = fake_label,
                     .generation = fake_generation,
                     .ud         = &f };

    source_resolve_workload(s, &m, FB_APP, 1);
    CHECK_STR(s->workload[WL_APP], "checkout");

    f.known      = false;
    f.vals[0]    = nullptr;
    f.generation = 2;
    source_resolve_workload(s, &m, FB_APP, 1);
    CHECK_STR(s->workload[WL_APP], "checkout");

    f.known      = true;
    f.generation = 3;
    source_resolve_workload(s, &m, FB_APP, 1);
    CHECK(s->workload[WL_APP] == nullptr);

    source_release(s);
}

static void test_workload_reresolves_on_reload(void)
{
    source    *s = make_source(8);
    fake_cache f = { .generation = 7,
                     .known      = true,
                     .keys       = { "app", "k8s-app" },
                     .vals       = { "from-app", "from-k8s-app" },
                     .count      = 2 };
    pod_meta   m = { .known      = fake_known,
                     .label      = fake_label,
                     .generation = fake_generation,
                     .ud         = &f };

    source_resolve_workload(s, &m, FB_APP, 1);
    CHECK_STR(s->workload[WL_APP], "from-app");

    source_resolve_workload(s, &m, FB_K8S_APP, 2);
    CHECK_STR(s->workload[WL_APP], "from-k8s-app");

    f.vals[1] = "changed-underneath";
    source_resolve_workload(s, &m, FB_K8S_APP, 2);
    CHECK_STR(s->workload[WL_APP], "from-k8s-app");

    source_release(s);
}

static const pod_field FIELDS[] = {
    { .name = "version", .labels = { { "app.kubernetes.io/version", "version" }, 2 } },
    { .name = "commit", .annotations = { { "example.com/commit" }, 1 } },
    { .name        = "team",
      .labels      = { { "team" }, 1 },
      .annotations = { { "example.com/team" }, 1 } },
};

static const char *field_of(const source *s, const char *name)
{
    const char *v = source_field(s, name, strlen(name));
    return v ? v : "(none)";
}

static void test_pod_fields_from_the_namespace(void)
{
    static const pod_field NS_FIELDS[] = {
        { .name = "tenant", .namespace_labels = { { "example.com/tenant", "tenant" }, 2 } },
        { .name             = "team",
          .labels           = { { "team" }, 1 },
          .namespace_labels = { { "team" }, 1 } },
    };
    source    *s = make_source(8);
    fake_cache f = { .generation = 1,
                     .known      = true,
                     .keys       = { "tenant", "ns:tenant", "ns:team" },
                     .vals       = { "the-pods-own", "acme", "platform" },
                     .count      = 3 };
    pod_meta   m = { .known      = fake_known,
                     .label      = fake_label,
                     .annotation = fake_annotation,
                     .generation = fake_generation,
                     .ud         = &f };

    source_resolve_fields(s, &m, NS_FIELDS, _Countof(NS_FIELDS), 1);
    CHECK_U64(s->field_count, 0);

    m.namespace_known = fake_ns_known;
    m.namespace_label = fake_ns_label;
    g_ns_known        = false;
    f.generation      = 2;
    source_resolve_fields(s, &m, NS_FIELDS, _Countof(NS_FIELDS), 1);
    CHECK_U64(s->field_count, 0);

    g_ns_known   = true;
    f.generation = 3;
    uint64_t serial = s->serial;
    source_resolve_fields(s, &m, NS_FIELDS, _Countof(NS_FIELDS), 1);
    CHECK_U64(s->field_count, 2);
    CHECK_STR(field_of(s, "tenant"), "acme");
    CHECK_STR(field_of(s, "team"), "platform");
    CHECK(s->serial != serial);

    f.keys[0]    = "team";
    f.vals[0]    = "checkout";
    f.generation = 4;
    source_resolve_fields(s, &m, NS_FIELDS, _Countof(NS_FIELDS), 1);
    CHECK_STR(field_of(s, "team"), "checkout");
    CHECK_STR(field_of(s, "tenant"), "acme");

    source_release(s);
}

static void test_pod_fields_follow_the_configuration_without_the_pod(void)
{
    static const pod_field BOTH[] = {
        { .name = "version", .labels = { { "version" }, 1 } },
        { .name = "team", .labels = { { "team" }, 1 } },
    };
    static const pod_field TEAM_ONLY[] = {
        { .name = "team", .labels = { { "team" }, 1 } },
    };
    source    *s = make_source(8);
    fake_cache f = { .generation = 1,
                     .known      = true,
                     .keys       = { "version", "team" },
                     .vals       = { "1.4.2", "payments" },
                     .count      = 2 };
    pod_meta   m = { .known      = fake_known,
                     .label      = fake_label,
                     .annotation = fake_annotation,
                     .generation = fake_generation,
                     .ud         = &f };
    source_resolve_fields(s, &m, BOTH, _Countof(BOTH), 1);
    CHECK_U64(s->field_count, 2);

    f.known      = false;
    f.generation = 2;
    uint64_t serial = s->serial;
    source_resolve_fields(s, &m, BOTH, _Countof(BOTH), 1);
    CHECK_U64(s->field_count, 2);
    CHECK(s->serial == serial);

    source_resolve_fields(s, &m, TEAM_ONLY, _Countof(TEAM_ONLY), 2);
    CHECK_U64(s->field_count, 1);
    CHECK_STR(field_of(s, "version"), "(none)");
    CHECK_STR(field_of(s, "team"), "payments");
    CHECK(s->serial != serial);

    serial = s->serial;
    source_resolve_fields(s, &m, TEAM_ONLY, _Countof(TEAM_ONLY), 2);
    CHECK_U64(s->field_count, 1);
    CHECK(s->serial == serial);

    source_release(s);
}

static void test_pod_fields_resolve(void)
{
    source    *s = make_source(8);
    fake_cache f = { .generation = 1,
                     .known      = true,
                     .keys       = { "version", "ann:example.com/commit", "ann:example.com/team",
                                     "ann:version", "commit" },
                     .vals       = { "1.4.2", "9f3c2ab", "payments", "an annotation's",
                                     "a label's" },
                     .count      = 5 };
    pod_meta   m = { .known      = fake_known,
                     .label      = fake_label,
                     .annotation = fake_annotation,
                     .generation = fake_generation,
                     .ud         = &f };

    uint64_t serial = s->serial;
    source_resolve_fields(s, nullptr, nullptr, 0, 1);
    source_resolve_fields(s, &m, nullptr, 0, 1);
    CHECK(s->fields == nullptr);
    CHECK_U64(s->serial, serial);

    source_resolve_fields(s, &m, FIELDS, _Countof(FIELDS), 1);
    CHECK_U64(s->field_count, 3);
    CHECK_STR(field_of(s, "version"), "1.4.2");
    CHECK_STR(field_of(s, "commit"), "9f3c2ab");
    CHECK_STR(field_of(s, "team"), "payments");
    CHECK_STR(field_of(s, "tea"), "(none)");
    CHECK(s->serial != serial);
    serial = s->serial;

    const char *k, *v;
    size_t      kl, vl;
    CHECK(source_field_at(s, 0, &k, &kl, &v, &vl));
    CHECK_STR(k, "version");
    CHECK_U64(kl, 7);
    CHECK_U64(vl, strlen(v));
    CHECK(source_field_at(s, 1, &k, &kl, &v, &vl));
    CHECK_STR(k, "commit");
    CHECK(source_field_at(s, 2, &k, &kl, &v, &vl));
    CHECK_STR(k, "team");
    CHECK_U64(kl, 4);
    CHECK_STR(v, "payments");
    CHECK_U64(vl, 8);
    CHECK(!source_field_at(s, 3, &k, &kl, &v, &vl));

    f.vals[0] = "changed-underneath";
    source_resolve_fields(s, &m, FIELDS, _Countof(FIELDS), 1);
    CHECK_STR(field_of(s, "version"), "1.4.2");
    CHECK_U64(s->serial, serial);

    f.vals[0]    = "1.4.2";
    f.generation = 2;
    source_resolve_fields(s, &m, FIELDS, _Countof(FIELDS), 1);
    CHECK_U64(s->serial, serial);

    f.keys[5]    = "team";
    f.vals[5]    = "checkout";
    f.keys[6]    = "app.kubernetes.io/version";
    f.vals[6]    = "2.0.0";
    f.count      = 7;
    f.vals[1]    = "";
    f.generation = 3;
    source_resolve_fields(s, &m, FIELDS, _Countof(FIELDS), 1);
    CHECK_U64(s->field_count, 2);
    CHECK_STR(field_of(s, "version"), "2.0.0");
    CHECK_STR(field_of(s, "commit"), "(none)");
    CHECK_STR(field_of(s, "team"), "checkout");
    CHECK(s->serial != serial);
    serial = s->serial;

    f.known      = false;
    f.count      = 0;
    f.generation = 4;
    source_resolve_fields(s, &m, FIELDS, _Countof(FIELDS), 1);
    CHECK_STR(field_of(s, "version"), "2.0.0");
    CHECK_U64(s->serial, serial);

    f.known      = true;
    f.generation = 5;
    source_resolve_fields(s, &m, FIELDS, _Countof(FIELDS), 1);
    CHECK(s->fields == nullptr);
    CHECK_U64(s->field_count, 0);
    CHECK(s->serial != serial);

    source_release(s);
}

static void test_pod_fields_reresolve_on_reload(void)
{
    source    *s = make_source(8);
    fake_cache f = { .generation = 7,
                     .known      = true,
                     .keys       = { "version", "team" },
                     .vals       = { "1.4.2", "payments" },
                     .count      = 2 };
    pod_meta   m = { .known      = fake_known,
                     .label      = fake_label,
                     .annotation = fake_annotation,
                     .generation = fake_generation,
                     .ud         = &f };

    source_resolve_fields(s, &m, FIELDS, _Countof(FIELDS), 1);
    CHECK_U64(s->field_count, 2);

    static const pod_field ONLY_TEAM[] = {
        { .name = "owner", .labels = { { "team" }, 1 } },
    };
    uint64_t serial = s->serial;
    source_resolve_fields(s, &m, ONLY_TEAM, 1, 2);
    CHECK_U64(s->field_count, 1);
    CHECK_STR(field_of(s, "owner"), "payments");
    CHECK_STR(field_of(s, "version"), "(none)");
    CHECK(s->serial != serial);

    serial = s->serial;
    source_resolve_fields(s, &m, nullptr, 0, 3);
    CHECK(s->fields == nullptr);
    CHECK(s->serial != serial);

    source_release(s);
}

static void test_pod_field_values_are_made_safe(void)
{
    source *s = make_source(8);

    char long_value[400];
    memset(long_value, 'x', 254);
    memcpy(long_value + 254, "\xE2\x82\xAC", 3);
    memset(long_value + 257, 'y', 100);
    long_value[357] = '\0';

    fake_cache f = { .generation = 1,
                     .known      = true,
                     .keys       = { "ann:example.com/commit", "version", "team" },
                     .vals       = { long_value,
                                     "a\tb\nc\x7f"
                                     "d\xff"
                                     "e\xEF\xBF\xBD"
                                     "f\xC3",
                                     "gr\xC3\xBCn" },
                     .count      = 3 };
    pod_meta   m = { .known      = fake_known,
                     .label      = fake_label,
                     .annotation = fake_annotation,
                     .generation = fake_generation,
                     .ud         = &f };

    source_resolve_fields(s, &m, FIELDS, _Countof(FIELDS), 1);
    CHECK_U64(s->field_count, 3);
    const char *commit = field_of(s, "commit");
    CHECK_U64(strlen(commit), 254);
    CHECK(commit[253] == 'x');
    CHECK_STR(field_of(s, "version"), "a_b_c_d_e_f_");
    CHECK_STR(field_of(s, "team"), "gr\xC3\xBCn");

    source_release(s);
}

static void test_label_values_never_empty(void)
{
    source     *s = make_source(8);
    const char *v[SOURCE_LABEL_COUNT];

    source_label_values(s, v);
    CHECK_STR(v[0], "default");
    CHECK_STR(v[2], "app");
    CHECK_STR(v[3], "unknown");

    CHECK(source_set_workload(s, WL_APP, ""));
    CHECK_STR(s->workload[WL_APP], "");
    source_label_values(s, v);
    CHECK_STR(v[3], "unknown");

    CHECK(source_set_workload(s, WL_APP, "checkout"));
    source_label_values(s, v);
    CHECK_STR(v[3], "checkout");

    source_release(s);
}

static void test_seek_resets_line_assembly(void)
{
    source *s = make_source(8);

    s->skipping = true;
    CHECK_U64(buf_puts(&s->pending, "half a line"), 0);
    for (unsigned i = 0; i < _Countof(s->partial); i++) {
        s->partial[i] = calloc(1, sizeof(*s->partial[i]));
        CHECK(s->partial[i] != nullptr);
        if (s->partial[i])
            CHECK_U64(buf_puts(&s->partial[i]->msg, "half a CRI record"), 0);
    }
    CHECK_U64(buf_puts(&s->joined, "half a stack trace"), 0);
    s->join_active = true;
    s->join_lines  = 3;

    source_seek(s, 0);

    CHECK(!s->skipping);
    CHECK_U64(s->pending.len, 0);
    CHECK(!s->partial[0]);
    CHECK(!s->partial[1]);
    CHECK_U64(s->joined.len, 0);
    CHECK(!s->join_active);
    CHECK_U64(s->join_lines, 0);
    CHECK_U64(s->read_offset, 0);

    source_release(s);
}

static void test_a_record_is_told_apart_by_its_stamp(void)
{
    source  *s = make_source(8);
    uint64_t seq;

    CHECK(source_track(s, 42, &seq));
    record_spec spec = { .src        = s,
                         .seq        = seq,
                         .end_offset = 42,
                         .ts_ns      = 7,
                         .stamp_ns   = 1000000001,
                         .msg        = "before",
                         .msg_len    = 6 };
    record     *before = record_new(&spec);
    CHECK(before != nullptr);
    if (!before) {
        source_release(s);
        return;
    }
    CHECK_U64(record_origin_of(before).end_offset, 42);
    CHECK(before->origin == ORIGIN_STAMPED);
    CHECK_U64(record_footprint(before), sizeof(record) + spec.msg_len + 2 * sizeof(uint32_t));
    char expected[RECORD_ID_SUFFIX_MAX + 1], suffix[sizeof(expected)] = { 0 };
    snprintf(expected, sizeof(expected), "%x-42", record_stamp(spec.stamp_ns));
    CHECK_U64(record_write_id_suffix(suffix, before), strlen(expected));
    CHECK_STR(suffix, expected);

    source_seek(s, 0);

    CHECK(source_track(s, 42, &seq));
    record_spec spec2 = { .src        = s,
                          .seq        = seq,
                          .end_offset = 42,
                          .ts_ns      = 7,
                          .stamp_ns   = 1000000002,
                          .msg        = "after",
                          .msg_len    = 5 };
    record     *after = record_new(&spec2);
    CHECK(after != nullptr);
    if (after) {
        CHECK_U64(record_origin_of(after).end_offset, record_origin_of(before).end_offset);
        CHECK(record_origin_of(after).stamp != record_origin_of(before).stamp);
        record_release(after);
    }

    CHECK(source_track(s, 42, &seq));
    spec.seq     = seq;
    record *again = record_new(&spec);
    CHECK(again != nullptr);
    if (again) {
        CHECK_U64(record_origin_of(again).stamp, record_origin_of(before).stamp);
        record_release(again);
    }
    CHECK(source_track(s, 50, &seq));
    record_spec spec3 = { .src = s, .seq = seq, .end_offset = 50, .ts_ns = 7, .msg = "x",
                          .msg_len = 1 };
    record     *own   = record_new(&spec3);
    CHECK(own != nullptr);
    if (own) {
        CHECK_U64(record_origin_of(own).stamp, record_stamp(7));
        CHECK(record_origin_of(own).stamp != record_origin_of(before).stamp);
        record_release(own);
    }
    record_release(before);
    source_release(s);
}

static void check_record_offset_limit(uint64_t stamp)
{
    source  *s = make_source(8);
    uint64_t a, b;

    const uint64_t limit = UINT32_MAX;
    CHECK(source_track(s, limit, &a));
    CHECK(source_track(s, limit + 1, &b));

    record_spec sa = { .src = s, .seq = a, .end_offset = limit, .ts_ns = 1, .msg = "a",
                       .msg_len = 1, .stamp_ns = stamp };
    record_spec sb = { .src = s, .seq = b, .end_offset = limit + 1, .ts_ns = 2, .msg = "b",
                       .msg_len = 1, .stamp_ns = stamp };
    record     *ra = record_new(&sa);
    record     *rb = record_new(&sb);
    CHECK(ra != nullptr);
    CHECK(rb != nullptr);

    if (ra && rb) {
        source_seek(s, 0);
        CHECK_U64(record_footprint(ra), sizeof(record) + 1 + (stamp ? 2u : 1u) * sizeof(uint32_t));
        CHECK_U64(record_footprint(rb), sizeof(record) + 1 + sizeof(record_origin));
        CHECK_U64(record_origin_of(ra).end_offset, limit);
        CHECK_U64(record_origin_of(rb).end_offset, limit + 1);
        CHECK_U64(record_origin_of(ra).stamp, record_stamp(stamp ? stamp : sa.ts_ns));
        CHECK_U64(record_origin_of(rb).stamp, record_stamp(stamp ? stamp : sb.ts_ns));
    }
    if (ra)
        record_release(ra);
    if (rb)
        record_release(rb);
    source_release(s);
}

static void test_record_keeps_its_own_offset(void)
{
    check_record_offset_limit(0);
    check_record_offset_limit(UINT64_MAX);
}

static void test_record_field_blob_round_trip(void)
{
    source  *s = make_source(8);
    uint64_t seq;
    CHECK(source_track(s, 10, &seq));

    log_field in[] = {
        { .key = "response_code", .key_len = 13, .val = "503", .val_len = 3 },
        { .key = "empty", .key_len = 5, .val = "", .val_len = 0 },
        { .key = "router", .key_len = 6, .val = "whoami@docker", .val_len = 13 },
    };
    uint64_t    bytes_before = record_live_bytes();
    uint64_t    count_before = record_live_count();
    record_spec spec         = { .src = s,       .seq = seq,      .ts_ns = 1,
                                 .msg = "hello", .msg_len = 5,    .fields = in,
                                 .field_count = 3 };
    record     *r            = record_new(&spec);
    CHECK(r != nullptr);
    if (!r) {
        source_release(s);
        return;
    }
    CHECK(record_live_count() == count_before + 1);
    CHECK(record_live_bytes() > bytes_before);
    CHECK_U64(record_blob_len(r), 40 + 3 * 2);
    CHECK(record_footprint(r) <= 40 + spec.msg_len + record_blob_len(r));

    record_field_iter it;
    record_fields_begin(r, &it);
    log_field f;
    CHECK(record_field_next(&it, &f));
    CHECK(f.key_len == 13 && memcmp(f.key, "response_code", 13) == 0);
    CHECK(f.val_len == 3 && memcmp(f.val, "503", 3) == 0);
    CHECK(record_field_next(&it, &f));
    CHECK(f.key_len == 5 && f.val_len == 0);
    CHECK(record_field_next(&it, &f));
    CHECK(f.key_len == 6 && memcmp(f.val, "whoami@docker", 13) == 0);
    CHECK(!record_field_next(&it, &f));

    record_release(r);
    CHECK(record_live_count() == count_before);
    CHECK(record_live_bytes() == bytes_before);
    source_release(s);
}

static void test_record_fields_in_message(void)
{
    source *s = make_source(8);
    uint64_t before = record_live_bytes();
    static char line[UINT16_MAX + 1u];
    memset(line, 'x', sizeof(line));
    log_field fields[32];
    for (size_t i = 0; i < _Countof(fields); i++) {
        char *key = line + i * 16;
        snprintf(key, 5, "k%02u=", (unsigned)i);
        memset(key + 4, 'a', 11);
        key[15] = ' ';
        fields[i] = (log_field){ key, 3, key + 4, 11 };
    }
    fields[30].val_len = 4096;
    fields[31] = (log_field){ line + UINT16_MAX - 4, 3, line + UINT16_MAX, 0 };
    memcpy(line + UINT16_MAX - 4, "end=", 4);
    record_spec spec = {
        .src = s, .msg = line, .msg_len = UINT16_MAX, .fields = fields,
        .field_count = _Countof(fields), .layout = RECORD_KEYS_LOGFMT, .end_offset = 123,
    };
    CHECK(source_track(s, 1, &spec.seq));
    record *r = record_new(&spec);
    CHECK(r && r->field_width == FIELD_IN_MESSAGE && !r->shared_keys);
    if (r) {
        memset(line, 'z', sizeof(line));
        CHECK_U64(record_field_data_bytes(r), 30 * 14 + 3 + 4096 + 3);
        CHECK_U64(record_origin_of(r).end_offset, 123);
        CHECK_U64(record_live_bytes(), before + record_footprint(r));
        CHECK(record_blob_len(r) < 300);
        record_field_iter it;
        record_fields_begin(r, &it);
        log_field f = { 0 };
        for (size_t i = 0; i < _Countof(fields); i++) {
            CHECK(record_field_next(&it, &f));
            CHECK(f.key == r->msg + (fields[i].key - line));
            CHECK(f.val == r->msg + (fields[i].val - line));
            CHECK_U64(f.key_len, fields[i].key_len);
            CHECK_U64(f.val_len, fields[i].val_len);
        }
        CHECK_MEM(f.key, f.key_len, "end");
        CHECK(!record_field_next(&it, &f));
        record_release(r);
    }

    // Both an external (e.g. redacted) value and a wider line need owned copies.
    fields[30].val = "replacement";
    fields[30].val_len = 11;
    CHECK(source_track(s, 2, &spec.seq));
    r = record_new(&spec);
    CHECK(r && !record_fields_in_message(r));
    record_release(r);
    fields[30].val = fields[30].key + 4;
    spec.msg_len++;
    CHECK(source_track(s, 3, &spec.seq));
    r = record_new(&spec);
    CHECK(r && !record_fields_in_message(r));
    record_release(r);
    CHECK_U64(record_live_bytes(), before);
    source_release(s);
}

static void check_record_fields(const record *r, const log_field *want, size_t count)
{
    record_field_iter it;
    log_field         field;
    record_fields_begin(r, &it);
    for (size_t i = 0; i < count; i++) {
        CHECK(record_field_next(&it, &field));
        CHECK(field.key_len == want[i].key_len && !memcmp(field.key, want[i].key, field.key_len));
        CHECK(field.val_len == want[i].val_len && !memcmp(field.val, want[i].val, field.val_len));
    }
    CHECK(!record_field_next(&it, &field));
}

static void test_record_tables_of_a_source_do_not_mix(void)
{
    static const char line[] =
        "{\"id\":\"111111\",\"pad\":\"abcdefghijklmnopqrstuvwxyz0123456789"
        "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnop\",\"n\":12345678,\"end\":\"one\"}";
    const char     *pad     = strstr(line, "abc");
    const log_field named[] = { { "status", 6, "200", 3 }, { "duration", 8, "17", 2 } };
    const log_field json[]  = { { "id", 2, strstr(line, "111111"), 6 },
                                { "pad", 3, pad, (uint32_t)(strchr(pad, '"') - pad) },
                                { "n", 1, strstr(line, "12345678,"), 8 },
                                { "end", 3, strstr(line, "one"), 3 } };
    for (unsigned json_first = 0; json_first < 2; json_first++) {
        uint64_t     before = record_live_bytes();
        source      *s      = make_source(128);
        record_keys *names = nullptr, *columns = nullptr;
        record      *plain[31], *two[2];
        uint64_t     offset = 1;
        for (size_t i = 0; i < _Countof(plain); i++) {
            record_spec spec = { .src = s, .end_offset = offset };
            CHECK(source_track(s, offset++, &spec.seq));
            plain[i] = record_new(&spec);
            CHECK(plain[i] != nullptr);
        }
        for (unsigned i = 0; i < 2; i++) {
            bool        raw  = i != json_first;
            record_spec spec = { .src = s, .end_offset = offset, .msg = raw ? line : "odd",
                                 .msg_len     = raw ? sizeof(line) - 1 : 3,
                                 .fields      = raw ? json : named,
                                 .field_count = raw ? _Countof(json) : _Countof(named) };
            CHECK(source_track(s, offset++, &spec.seq));
            if (raw) {
                spec.layout           = RECORD_KEYS_JSON;
                spec.layout_id        = 1;
                spec.allow_compact    = true;
                spec.json_value_bytes = (uint16_t)(6 + json[1].val_len + 8 + 3);
                two[i]                = record_new_raw_json(&spec, &columns);
                CHECK(two[i] && record_compact_json(two[i]) == (i == 0));
            } else {
                two[i] = record_new_cached(&spec, &names);
                CHECK(two[i] && !record_compact_json(two[i]));
            }
            CHECK(two[i] && two[i]->shared_keys == (i == 0));
        }
        record_keys_release(names);
        record_keys_release(columns);
        for (unsigned i = 0; i < 2; i++) {
            bool raw = i != json_first;
            if (two[i])
                check_record_fields(two[i], raw ? json : named,
                                    raw ? _Countof(json) : _Countof(named));
            record_release(two[i]);
        }
        for (size_t i = 0; i < _Countof(plain); i++)
            record_release(plain[i]);
        source_release(s);
        CHECK_U64(record_live_bytes(), before);
    }
}

static record *raw_json_row(source *s, uint64_t at, record_keys **cache)
{
    static const char line[] =
        "{\"id\":\"111111\",\"pad\":\"abcdefghijklmnopqrstuvwxyz0123456789"
        "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnop\",\"n\":12345678,\"end\":\"one\"}";
    const char *pad = strstr(line, "abc");
    log_field   fields[] = { { "id", 2, strstr(line, "111111"), 6 },
                             { "pad", 3, pad, (uint32_t)(strchr(pad, '"') - pad) },
                             { "n", 1, strstr(line, "12345678,"), 8 },
                             { "end", 3, strstr(line, "one"), 3 } };
    record_spec spec = { .src = s, .layout = RECORD_KEYS_JSON, .layout_id = 1, .msg = line,
                         .msg_len = sizeof(line) - 1, .allow_compact = true, .fields = fields,
                         .field_count = _Countof(fields),
                         .json_value_bytes = (uint16_t)(17 + fields[1].val_len) };
    CHECK(source_track(s, at, &spec.seq));
    return record_new_raw_json(&spec, cache);
}

static void test_record_raw_json_beside_other_names(void)
{
    uint64_t     before = record_live_bytes();
    source      *s[2] = { make_source(128), make_source(128) };
    record_keys *names = nullptr, *raw = nullptr;
    record      *backlog[31];
    for (size_t i = 0; i < _Countof(backlog); i++) {
        record_spec plain = { .src = s[0] };
        CHECK(source_track(s[0], i + 1, &plain.seq));
        backlog[i] = record_new(&plain);
        CHECK(backlog[i] != nullptr);
    }
    record *shared[2] = { nullptr };
    for (size_t i = 0; i < _Countof(s); i++) {
        log_field   pair[] = { { "status", 6, "200", 3 }, { "duration", 8, "17", 2 } };
        record_spec spec = { .src = s[i], .msg = "odd", .msg_len = 3, .fields = pair,
                             .field_count = _Countof(pair) };
        CHECK(source_track(s[i], 101, &spec.seq));
        record *held = record_new_cached(&spec, &names);
        CHECK(held && held->shared_keys);
        record *beside = raw_json_row(s[i], 102, &raw);
        CHECK(beside && !beside->shared_keys && !raw == !i);
        record_field_iter it;
        log_field         field;
        record_fields_begin(held, &it);
        for (size_t j = 0; j < _Countof(pair); j++) {
            CHECK(record_field_next(&it, &field));
            CHECK_MEM(field.key, field.key_len, pair[j].key);
            CHECK_MEM(field.val, field.val_len, pair[j].val);
        }
        record_release(beside);
        record_release(held);
        shared[i] = raw_json_row(s[i], 103, &raw);
        CHECK(shared[i] && record_compact_json(shared[i]));
    }
    record_keys_release(raw);
    record_keys_release(names);
    for (size_t i = 0; i < _Countof(s); i++)
        record_release(shared[i]);
    for (size_t i = 0; i < _Countof(backlog); i++)
        record_release(backlog[i]);
    CHECK_U64(record_live_bytes(), before);
    for (size_t i = 0; i < _Countof(s); i++)
        source_release(s[i]);
}

static void test_record_raw_json_template(void)
{
    static const char pad[] = "abcdefghijklmnopqrstuvwxyz0123456789"
                              "abcdefghijklmnopqrstuvwxyz0123456789"
                              "abcdefghijklmnop";
    static const char format[] = "{\"id\":\"%s\",\"pad\":\"%s\",%c\"n\":%s,\"end\":\"%s\"}";
    typedef struct {
        const char *id, *n, *last;
        char gap;
        bool external, compact;
    } json_case;
    static const json_case cases[] = {
        { "111111", "123", "one", ' ', false, true },
        { "111111", "123", "one", ' ', false, true },
        { "222222", "123", "two", ' ', false, true },
        { "333333", "124", "new", ' ', false, false }, // Changed fixed column.
        { "444444", "123", "new", '\t', false, false }, // Changed delimiter.
        { "555555", "123", "new", ' ', true, false }, // Decoded or redacted value.
        { "66666", "1234", "new", ' ', false, false }, // Same line length, moved spans.
        { "777777", "123", "end", ' ', false, true },
    };
    uint64_t before = record_live_bytes();
    source *s = make_source(128);
    record_keys *keys = nullptr;
    record *warm[31], *rows[_Countof(cases)];
    for (size_t i = 0; i < _Countof(warm); i++) {
        record_spec plain = { .src = s };
        CHECK(source_track(s, i + 1, &plain.seq));
        warm[i] = record_new(&plain);
        CHECK(warm[i] != nullptr);
    }

    char line[256];
    for (size_t i = 0; i < _Countof(cases); i++) {
        const json_case *c = &cases[i];
        int n = snprintf(line, sizeof(line), format, c->id, pad, c->gap, c->n, c->last);
        log_field fields[] = {
            { "id", 2, strstr(line, c->id), (uint32_t)strlen(c->id) },
            { "pad", 3, strstr(line, pad), sizeof(pad) - 1 },
            { "n", 1, strstr(line, "\"n\":") + 4, (uint32_t)strlen(c->n) },
            { "end", 3, c->external ? "alt" : line + n - 5, 3 },
        };
        record_spec spec = { .src = s, .layout = RECORD_KEYS_JSON, .layout_id = 1,
                             .msg = line, .msg_len = (size_t)n, .allow_compact = true,
                             .fields = fields, .field_count = _Countof(fields),
                             .json_value_bytes = sizeof(pad) - 1 + 12, .end_offset = 100 + i };
        CHECK(source_track(s, spec.end_offset, &spec.seq));
        rows[i] = record_new_raw_json(&spec, &keys);
        CHECK(rows[i] && record_compact_json(rows[i]) == c->compact);
        if (rows[i] && c->compact) {
            CHECK_U64(rows[i]->msg_len, i < 2 ? 0 : 9);
            CHECK_U64(record_footprint(rows[i]) + record_prefix_len(rows[i]),
                      sizeof(record) + spec.msg_len + sizeof(uint32_t));
        }
    }
    memset(line, '!', sizeof(line));
    record_keys_release(keys);
    record_line_cache cache = { 0 };
    for (size_t i = _Countof(cases); i-- > 0;) {
        const json_case *c = &cases[i];
        record *r = rows[i];
        if (!r)
            continue;
        CHECK(record_for_handoff(r) == r);
        char want[256];
        snprintf(want, sizeof(want), format, c->id, pad, c->gap, c->n, c->last);
        record_text msg = record_message_view(r, &cache);
        CHECK_MEM(msg.p, msg.len, want);
        CHECK_U64(record_field_data_bytes(r), sizeof(pad) - 1 + 12 + 9);
        CHECK_U64(record_origin_of(r).end_offset, 100 + i);
        record_field_iter it;
        log_field field;
        const char *values[] = { c->id, pad, c->n, c->external ? "alt" : c->last };
        record_fields_begin(r, &it);
        for (size_t j = 0; j < _Countof(values); j++) {
            CHECK(record_field_next(&it, &field));
            CHECK_MEM(field.val, field.val_len, values[j]);
        }
        CHECK(!record_field_next(&it, &field));
        record_release(r);
    }
    for (size_t i = 0; i < _Countof(warm); i++)
        record_release(warm[i]);
    CHECK_U64(s->safe_offset, 100 + _Countof(cases) - 1);
    CHECK_U64(record_live_bytes(), before);
    source_release(s);
}

static void test_record_short_message_fields(void)
{
    static const struct {
        unsigned line_len, key_len, val_len, count;
        bool compact;
    } cases[] = {
        { 700, 13, 30, 24, true }, { 1023, 60, 63, 24, true },
        { 1023, 63, 60, 64, true }, { 1024, 13, 30, 24, false },
        { 1023, 63, 61, 24, false }, { 1023, 64, 21, 24, false },
        { 1023, 13, 64, 24, false },
    };
    source *s = make_source(8);
    uint64_t before = record_live_bytes();
    char line[1024];
    log_field fields[64];
    for (size_t i = 0; i < _Countof(cases); i++) {
        const unsigned n = cases[i].count, len = cases[i].line_len;
        memset(line, 'x', sizeof(line));
        for (unsigned j = 0; j < n; j++)
            fields[j] = (log_field){ line + j, 4, line + len - 12 - j, 12 };
        fields[0] = (log_field){ line + len - cases[i].key_len, cases[i].key_len,
                                 line, cases[i].val_len };
        fields[n - 1] = (log_field){ line + len - 4, 3, line + len, 0 };
        memcpy(line + len - 4, "end=", 4);
        record_spec spec = { .src = s, .msg = line, .msg_len = len, .fields = fields,
                             .field_count = n, .layout = RECORD_KEYS_LOGFMT, .end_offset = i + 1 };
        CHECK(source_track(s, i + 1, &spec.seq));
        record *r = record_new(&spec);
        CHECK(r && record_fields_in_message(r));
        if (!r)
            break;
        CHECK_U64(r->field_width, cases[i].compact ? FIELD_IN_MESSAGE_SHORT : FIELD_IN_MESSAGE);
        CHECK_U64(record_blob_len(r), 4 + n * (cases[i].compact ? 4u : 8u));
        CHECK_U64(record_field_data_bytes(r),
                  cases[i].key_len + cases[i].val_len + (n - 2) * 16 + 3);
        CHECK_U64(record_origin_of(r).end_offset, i + 1);
        memset(line, 'z', sizeof(line));
        record_field_iter it;
        record_fields_begin(r, &it);
        log_field got = { 0 };
        for (unsigned j = 0; j < n; j++) {
            CHECK(record_field_next(&it, &got));
            CHECK(got.key == r->msg + (fields[j].key - line));
            CHECK(got.val == r->msg + (fields[j].val - line));
            CHECK_U64(got.key_len, fields[j].key_len);
            CHECK_U64(got.val_len, fields[j].val_len);
        }
        CHECK_MEM(got.key, got.key_len, "end");
        CHECK(!record_field_next(&it, &got));
        record_release(r);
        CHECK_U64(record_live_bytes(), before);
    }
    source_release(s);
}

static void test_logfmt_values_only(void)
{
    uint64_t before = record_live_bytes();
    source *s = make_source(8);
    s->ring_head = s->ring_tail = UINT64_C(1) << 34;
    record_keys *keys = nullptr;
    rqueue q;
    CHECK(rqueue_init(&q, 8, 8192));
    char expected[2][640], line[640];
    log_field fields[32];
    record_spec spec = { .src = s, .layout = RECORD_KEYS_LOGFMT, .allow_compact = true,
                         .keys_plain = true, .msg = line, .fields = fields,
                         .field_count = _Countof(fields), .stamp_ns = 17 };
    for (unsigned j = 0; j < 2; j++) {
        char *p = line;
        size_t bytes = 0;
        for (unsigned i = 0; i < _Countof(fields); i++) {
            if (i)
                *p++ = ' ';
            bool quoted = (i + j) % 2 != 0;
            char *key = p;
            snprintf(key, 5, "k%02u=", i);
            p += 4;
            if (quoted)
                *p++ = '"';
            // Exercise the last quote bit, both empty forms, the largest
            // short metadata pair, and a shared final value. Two values
            // exceed the 95-byte row limit to force an extended size even
            // when the six-byte columns are all shared.
            unsigned len = !i ? 0 : i == 1 ? 120 : i == 2 ? 96 : i == 31 ? 20 : 6;
            fields[i] = (log_field){ key, 3, p, len };
            memset(p, 'a' + (int)(i % 26), len);
            p += len;
            if (quoted)
                *p++ = '"';
            bytes += 3 + len;
        }
        *p = '\0';
        spec.msg_len = (size_t)(p - line);
        memcpy(expected[j], line, spec.msg_len + 1);
        spec.end_offset = 101 + j;
        CHECK(source_track(s, spec.end_offset, &spec.seq));
        record *r = record_new_cached(&spec, &keys);
        CHECK(r && record_compact_logfmt(r) && r->shared_tail);
        if (!r)
            break;
        CHECK_U64(record_field_data_bytes(r), bytes);
        CHECK(record_footprint(r) < spec.msg_len);
        CHECK(r->extra == UINT8_MAX);
        CHECK(rqueue_push(&q, r));
    }
    memset(line, '!', sizeof(line));
    record_keys_release(keys);
    for (unsigned j = 0; j < 2; j++) {
        record *r = rqueue_peek(&q);
        CHECK(r);
        if (!r)
            break;
        size_t n = strlen(expected[j]);
        CHECK_U64(record_message_len(r), n);
        char written[sizeof(line)];
        memset(written, '!', sizeof(written));
        record_write_message(written, r);
        CHECK_MEM(written, n, expected[j]);
        CHECK(written[n] == '!');
        size_t queued = rqueue_bytes(&q), compact = record_footprint(r);
        record_ref(r);
        CHECK(rqueue_pop_for_handoff(&q) == r);
        CHECK_U64(rqueue_bytes(&q), queued - compact);
        record_release(r);
        CHECK(record_compact_logfmt(r));
        record_line_cache cache = { 0 };
        record_text msg = record_message_view(r, &cache);
        CHECK_MEM(msg.p, msg.len, expected[j]);
        CHECK_U64(record_origin_of(r).stamp, record_stamp(17));
        CHECK_U64(record_origin_of(r).end_offset, 101 + j);
        record_field_iter it;
        log_field got;
        record_fields_begin(r, &it);
        for (unsigned i = 0; i < _Countof(fields); i++) {
            char key[4];
            snprintf(key, sizeof(key), "k%02u", i);
            CHECK(record_field_next(&it, &got));
            CHECK_MEM(got.key, got.key_len, key);
            CHECK_U64(got.val_len, fields[i].val_len);
            for (unsigned b = 0; b < got.val_len; b++)
                CHECK(got.val[b] == 'a' + (int)(i % 26));
        }
        CHECK(!record_field_next(&it, &got));
        record_release(r);
        CHECK_U64(s->safe_offset, 101 + j);
    }
    rqueue_free(&q);
    source_release(s);
    CHECK_U64(record_live_bytes(), before);
}

static void test_logfmt_longest_line(void)
{
    source *s = make_source(8);
    record_keys *keys = nullptr;
    log_field fields[RECORD_LOGFMT_FIELDS];
    char line[RECORD_LINE_CACHE_BYTES];
    // At the limit all 32 pairs are quoted, with no trailing space.
    for (unsigned i = 0; i < _Countof(fields); i++) {
        char *key = line + i * 127;
        snprintf(key, 6, "k%02u=\"", i);
        memset(key + 5, 'a' + (int)(i % 26), 120);
        key[125] = '"';
        key[126] = ' ';
        fields[i] = (log_field){ key, 3, key + 5, 120 };
    }
    record_spec spec = { .src = s, .layout = RECORD_KEYS_LOGFMT, .keys_plain = true,
                         .msg = line, .msg_len = sizeof(line) - 1, .fields = fields,
                         .field_count = _Countof(fields) };
    CHECK(source_track(s, 1, &spec.seq));
    record *r = record_new_cached(&spec, &keys);
    CHECK(r && record_compact_logfmt(r));
    if (r) {
        record_line_cache cache = { 0 };
        record_text msg = record_message_view(r, &cache);
        CHECK(msg.len == spec.msg_len && !memcmp(msg.p, line, msg.len));
        CHECK(cache.line[spec.msg_len] == 0);
        record_release(r);
    }
    record_keys_release(keys);
    source_release(s);
}

static void test_logfmt_repeated_values(void)
{
    uint64_t before = record_live_bytes();
    source *s = make_source(16);
    s->ring_head = s->ring_tail = UINT64_C(1) << 34;
    record_keys *keys = nullptr;
    record *rows[6] = { 0 };
    char input[2048], expected[_Countof(rows)][sizeof(input)], original[130];
    memset(original, 'z', sizeof(original));
    log_field fields[32];
    size_t sizes[_Countof(rows)] = { 0 };
    record_spec spec = { .src = s, .layout = RECORD_KEYS_LOGFMT, .allow_compact = true,
                         .keys_plain = true, .msg = input, .fields = fields,
                         .field_count = _Countof(fields), .stamp_ns = 42, .line_count = 2 };
    for (unsigned j = 0; j < _Countof(rows); j++) {
        char *p = input;
        for (unsigned i = 0; i < _Countof(fields); i++) {
            if (i)
                *p++ = ' ';
            char *key = p;
            snprintf(key, 5, "k%02u=", i);
            p += 4;
            bool quoted = (i + j) % 2 == 0;
            if (quoted)
                *p++ = '"';
            unsigned len = i == 31 ? 0 : i == 30 ? 95 : i == 29 ? 96 : 17;
            if (i == 1 && j == 3)
                len = 19;
            fields[i] = (log_field){ key, 3, p, len };
            memset(p, 'a' + (int)(i % 26), len);
            if (len && ((i == 0 && j == 2) || j == 4))
                p[len / 2] = '!';
            p += len;
            if (quoted)
                *p++ = '"';
            sizes[j] += 3 + len;
        }
        // An unescaped value can precede the first compact line. Its
        // ordinary length byte has the high bit set and must stay literal.
        if (!j) {
            sizes[j] += sizeof(original) - fields[0].val_len;
            fields[0].val = original;
            fields[0].val_len = sizeof(original);
        }
        spec.msg_len = (size_t)(p - input);
        *p = '\0';
        memcpy(expected[j], input, spec.msg_len + 1);
        spec.end_offset = 100 + j;
        CHECK(source_track(s, spec.end_offset, &spec.seq));
        rows[j] = record_new_cached(&spec, &keys);
        CHECK(rows[j] && record_compact_logfmt(rows[j]) == (j != 0));
    }
    if (rows[1] && rows[2] && rows[3] && rows[4]) {
        CHECK(record_blob_len(rows[1]) < 160);
        CHECK_U64(record_blob_len(rows[2]), record_blob_len(rows[1]) + 17);
        // Field 0 returned to its original value after a single change.
        // Only field 1 needs its new 19 bytes inline in this row.
        CHECK_U64(record_blob_len(rows[3]), record_blob_len(rows[1]) + 19);
        CHECK(record_blob_len(rows[4]) > 500);
    }
    memset(input, '?', sizeof(input));
    memset(original, '?', sizeof(original));
    record_keys_release(keys);
    for (unsigned j = 0; j < _Countof(rows); j++) {
        record *r = rows[j];
        if (!r)
            continue;
        CHECK_U64(record_field_data_bytes(r), sizes[j]);
        CHECK_U64(record_message_len(r), strlen(expected[j]));
        record_write_message(input, r);
        CHECK_MEM(input, record_message_len(r), expected[j]);
        CHECK(record_for_handoff(r) == r);
        CHECK(record_compact_logfmt(r) == (j != 0));
        record_line_cache cache = { 0 };
        record_text msg = record_message_view(r, &cache);
        CHECK_MEM(msg.p, msg.len, expected[j]);
        CHECK_U64(record_field_data_bytes(r), sizes[j]);
        CHECK_U64(r->seq, j);
        CHECK_U64(record_origin_of(r).end_offset, 100 + j);
        CHECK_U64(record_origin_of(r).stamp, record_stamp(42));
        record_field_iter it;
        log_field got;
        record_fields_begin(r, &it);
        for (unsigned i = 0; i < _Countof(fields); i++) {
            CHECK(record_field_next(&it, &got));
            char key[5];
            snprintf(key, sizeof(key), "k%02u", i);
            CHECK_MEM(got.key, got.key_len, key);
            if (!i && !j) {
                CHECK_U64(got.val_len, sizeof(original));
                for (uint32_t k = 0; k < got.val_len; k++)
                    CHECK(got.val[k] == 'z');
                continue;
            }
            const char *at = strstr(expected[j], key) + 4;
            at += *at == '"';
            size_t len = strcspn(at, " \"");
            CHECK(got.val_len == len && !memcmp(got.val, at, len));
        }
        CHECK(!record_field_next(&it, &got));
        record_release(r);
        CHECK_U64(s->ring_head, (UINT64_C(1) << 34) + j + 1);
    }
    CHECK_U64(s->safe_offset, spec.end_offset);
    source_release(s);
    CHECK_U64(record_live_bytes(), before);
}

static void test_layout_ids_are_scoped_by_format(void)
{
    // JSON and logfmt have independent counters. A shared table may
    // outlive either parser's layout and see the same numeric ID.
    static const char line[] = "method=GET path=\"/api/v1/items?priority=1\" protocol=HTTP/2 "
                               "response_code=200 response_flags=- trace_id=12345678901234567890 "
                               "upstream_service=inventory";
    log_field fields[7];
    logfmt_summary info;
    for (unsigned i = 0; i < 160; i++)
        CHECK_U64(text_scan_fields(line, strlen(line), fields, _Countof(fields), &info),
                  _Countof(fields));
    CHECK(info.logfmt_layout_id != 0);

    uint64_t before = record_live_bytes();
    source *s = make_source(8);
    record_keys *keys = nullptr;
    record *rows[4] = { 0 };
    record_spec spec = { .src = s, .keys_plain = true, .allow_compact = true,
                         .fields = fields, .field_count = _Countof(fields),
                         .layout_id = info.logfmt_layout_id };
    for (unsigned i = 0; i < _Countof(rows); i++) {
        bool json = i != 2;
        spec.layout = json ? RECORD_KEYS_JSON : RECORD_KEYS_LOGFMT;
        spec.msg = json ? "ok" : line;
        spec.msg_len = strlen(spec.msg);
        fields[0].val = json ? "POST" : line + 7;
        fields[0].val_len = json ? 4 : 3;
        uint32_t bytes = 0;
        for (size_t j = 0; j < _Countof(fields); j++)
            bytes += fields[j].val_len;
        spec.json_value_bytes = json ? (uint16_t)bytes : 0;
        CHECK(source_track(s, 10 + i, &spec.seq));
        rows[i] = record_new_cached(&spec, &keys);
        CHECK(rows[i] && rows[i]->shared_keys);
    }
    record_keys_release(keys);
    for (unsigned i = _Countof(rows); i-- > 0;) {
        if (!rows[i])
            continue;
        record *r = rows[i];
        CHECK(record_compact_logfmt(r) == (i == 2));
        char msg[sizeof(line)];
        if (record_message_len(r) < sizeof(msg)) {
            record_write_message(msg, r);
            CHECK_MEM(msg, record_message_len(r), i == 2 ? line : "ok");
        } else
            CHECK(false);
        record_field_iter it;
        record_fields_begin(r, &it);
        log_field got;
        for (unsigned j = 0; j < _Countof(fields); j++) {
            if (!record_field_next(&it, &got)) {
                CHECK(false);
                break;
            }
            const log_field *f = &fields[j];
            CHECK(got.key_len == f->key_len && !memcmp(got.key, f->key, f->key_len));
            if (!j)
                CHECK_MEM(got.val, got.val_len, i == 2 ? "GET" : "POST");
            else
                CHECK(got.val_len == f->val_len && !memcmp(got.val, f->val, f->val_len));
        }
        CHECK(!record_field_next(&it, &got));
        record_release(r);
    }
    CHECK_U64(s->safe_offset, 13);
    source_release(s);
    CHECK_U64(record_live_bytes(), before);
}

static void test_logfmt_tagged_layouts(void)
{
    uint64_t before = record_live_bytes();
    source *s = make_source(16);
    s->ring_head = s->ring_tail = RECORD_WIDE_SEQ;
    record_keys *keys = nullptr;
    record *rows[9] = { 0 };
    const char *tags[_Countof(rows)] = { 0 };
    char input[512], expected[_Countof(rows)][sizeof(input)];
    log_field fields[32];
    const size_t field_bytes = 32 * 3 + 28 * 8 + 8;
    record_spec spec = { .src = s, .layout = RECORD_KEYS_LOGFMT, .allow_compact = true,
                         .keys_plain = true, .msg = input, .fields = fields,
                         .field_count = _Countof(fields), .stamp_ns = 17, .line_count = 3 };
    // Thirty nonempty columns leave two slots for tag rows. Vary quotes
    // (including bit 31), then widths, then return to the original while
    // both slots are occupied. One normally constant column changes once.
    for (unsigned j = 0; j < _Countof(rows); j++) {
        bool shifted = j == 4 || j == 5;
        size_t used = (size_t)snprintf(input, sizeof(input),
            j == 3 ? "k00=%0*u k01=\"%0*u\"" : "k00=\"%0*u\" k01=%0*u",
            shifted ? 3 : 4, j, shifted ? 5 : 4, j + 10);
        for (unsigned i = 2; i < 30; i++)
            used += (size_t)snprintf(input + used, sizeof(input) - used, " k%02u=%s%02u",
                                     i, i == 2 && j == 7 ? "except" : "shared", i);
        used += (size_t)snprintf(input + used, sizeof(input) - used, "%s",
                                 j == 3 ? " k30=\"\" k31=" : " k30= k31=\"\"");
        memcpy(expected[j], input, used + 1);
        logfmt_summary info;
        for (unsigned i = 0; i < 160; i++)
            CHECK_U64(text_scan_fields(input, used, fields, _Countof(fields), &info), _Countof(fields));
        CHECK(info.logfmt_layout_id != 0);
        spec.layout_id = info.logfmt_layout_id;
        spec.msg_len = used;
        spec.end_offset = 100 + j;
        CHECK(source_track(s, spec.end_offset, &spec.seq));
        rows[j] = record_new_cached(&spec, &keys);
        CHECK(rows[j] && record_compact_logfmt(rows[j]));
        if (!rows[j])
            continue;
        record_field_iter it;
        record_fields_begin(rows[j], &it);
        bool tagged = j == 2 || j == 3 || j == 6 || j == 8;
        CHECK((it.values != nullptr) == tagged);
        CHECK_U64(rows[j]->msg_len, (tagged ? 1u : 2u) * sizeof(uint32_t));
        CHECK_U64(record_field_data_bytes(rows[j]), field_bytes);
        if (tagged) {
            tags[j] = it.p;
            CHECK_U64(record_blob_len(rows[j]), 1 + 8);
        }
    }
    CHECK(tags[2] && tags[3] && tags[2] != tags[3]);
    CHECK(tags[6] == tags[2] && tags[8] == tags[2]);
    // Reuse a layout across varying values, change the quotes, then
    // interleave an untagged record with two uses of the same layout.
    record_line_cache cache = { 0 };
    const unsigned order[] = { 2, 6, 8, 3, 2, 7, 6 };
    for (unsigned i = 0; i < _Countof(order); i++) {
        unsigned j = order[i];
        if (rows[j]) {
            record_text msg = record_message_view(rows[j], &cache);
            CHECK_MEM(msg.p, msg.len, expected[j]);
            CHECK(cache.layout == tags[j]);
        }
    }
    record_keys_release(keys);
    memset(input, '?', sizeof(input));
    for (unsigned j = _Countof(rows); j-- > 0;) {
        record *r = rows[j];
        if (!r)
            continue;
        size_t n = strlen(expected[j]);
        CHECK_U64(record_message_len(r), n);
        record_write_message(input, r);
        CHECK_MEM(input, n, expected[j]);
        CHECK(record_for_handoff(r) == r);
        CHECK_U64(record_field_data_bytes(r), field_bytes);
        CHECK_U64(record_origin_of(r).end_offset, 100 + j);
        CHECK_U64(record_origin_of(r).line_count, 3);
        CHECK_U64(record_origin_of(r).stamp, record_stamp(17));
        CHECK_U64(r->seq, j);
        record_field_iter it;
        record_fields_begin(r, &it);
        logfmt_summary info;
        CHECK_U64(text_scan_fields(expected[j], n, fields, _Countof(fields), &info), _Countof(fields));
        log_field f;
        for (unsigned i = 0; i < _Countof(fields); i++) {
            CHECK(record_field_next(&it, &f) && f.key_len == fields[i].key_len &&
                  f.val_len == fields[i].val_len && !memcmp(f.key, fields[i].key, f.key_len) &&
                  !memcmp(f.val, fields[i].val, f.val_len));
        }
        CHECK(!record_field_next(&it, &f));
        record_release(r);
        CHECK_U64(s->safe_offset, j ? 0 : spec.end_offset);
    }
    source_release(s);
    CHECK_U64(record_live_bytes(), before);
}

static void test_logfmt_changing_columns(void)
{
    uint64_t before = record_live_bytes();
    source *s = make_source(8);
    record_keys *keys = nullptr;
    record *rows[5] = { 0 };
    char input[512], expected[_Countof(rows)][sizeof(input)];
    log_field fields[24];
    record_spec spec = { .src = s, .layout = RECORD_KEYS_LOGFMT, .allow_compact = true,
                         .keys_plain = true, .msg = input, .fields = fields,
                         .field_count = _Countof(fields) };
    // The first two records match completely. A third retains just one
    // short value, below the threshold for sharing. Later records differ
    // in every nonempty column. All five have exactly the same widths.
    for (unsigned j = 0; j < _Countof(rows); j++) {
        size_t used = 0;
        for (unsigned i = 0; i < _Countof(fields) - 1; i++) {
            unsigned step = j <= 1 || (j == 2 && i == 0) ? 0 : j;
            used += (size_t)snprintf(input + used, sizeof(input) - used,
                                     "k%02u=%06u ", i, step * 100 + i);
        }
        used += (size_t)snprintf(input + used, sizeof(input) - used, "k23=\"\"");
        memcpy(expected[j], input, used + 1);
        logfmt_summary info = { 0 };
        for (unsigned i = 0; i < (j ? 1u : 160u); i++)
            CHECK_U64(text_scan_fields(input, used, fields, _Countof(fields), &info), _Countof(fields));
        CHECK(info.logfmt_layout_id && (!j || info.logfmt_layout_id == spec.layout_id));
        spec.layout_id = info.logfmt_layout_id;
        spec.msg_len = used;
        spec.end_offset = 100 + j;
        CHECK(source_track(s, spec.end_offset, &spec.seq));
        rows[j] = record_new_cached(&spec, &keys);
        CHECK(rows[j] && record_compact_logfmt(rows[j]));
        if (j && rows[j]) {
            record_field_iter it;
            record_fields_begin(rows[j], &it);
            CHECK(it.values != nullptr);
            CHECK_U64(record_blob_len(rows[j]), j == 1 ? 1 : 1 + 23 * 6);
        }
    }
    record_keys_release(keys);
    memset(input, '?', sizeof(input));
    for (unsigned j = 0; j < _Countof(rows); j++) {
        record *r = rows[j];
        if (!r)
            continue;
        CHECK_U64(record_field_data_bytes(r), 24 * 3 + 23 * 6);
        record_write_message(input, r);
        CHECK_MEM(input, record_message_len(r), expected[j]);
        CHECK(record_for_handoff(r) == r);
        record_line_cache cache = { 0 };
        record_text msg = record_message_view(r, &cache);
        CHECK_MEM(msg.p, msg.len, expected[j]);
        CHECK_U64(record_field_data_bytes(r), 24 * 3 + 23 * 6);
        CHECK_U64(record_origin_of(r).end_offset, 100 + j);
        record_release(r);
    }
    CHECK_U64(s->safe_offset, spec.end_offset);
    source_release(s);
    CHECK_U64(record_live_bytes(), before);
}

static void test_logfmt_live_rows(void)
{
    uint64_t before = record_live_bytes();
    source *s = make_source(8);
    record_keys *keys = nullptr;
    for (unsigned len = 63; len <= 64; len++) {
        // The identical first and last words put this row in slot zero.
        // A later compact record must leave it alone, even though its
        // first field is long enough to share.
        log_field fields[] = {
            { "a", 1, "xyz", 3 }, { "b", 1, "xyz", 3 },
            { "c", 1, "xyz", 3 }, { "d", 1, "xyz", 3 },
        };
        record_spec spec = { .src = s, .msg = "initial", .msg_len = 7,
                             .fields = fields, .field_count = _Countof(fields) };
        record *first = record_new_cached(&spec, &keys);
        CHECK(first && record_indexed(first) && record_value_index(first) == 0);

        char input[160], got[sizeof(input)];
        memcpy(input, "a=", 2);
        memset(input + 2, 'x', 64);
        memcpy(input + 66, " b=", 3);
        memset(input + 69, 'y', len);
        memcpy(input + 69 + len, " c= d=", 6);
        spec.msg = input;
        spec.msg_len = 75 + len;
        spec.allow_compact = true;
        spec.layout = RECORD_KEYS_LOGFMT;
        fields[0] = (log_field){ input, 1, input + 2, 64 };
        fields[1] = (log_field){ input + 67, 1, input + 69, len };
        fields[2] = (log_field){ input + 70 + len, 1, input + 72 + len, 0 };
        fields[3] = (log_field){ input + 73 + len, 1, input + 75 + len, 0 };
        record *r = record_new_cached(&spec, &keys);
        CHECK(r && record_compact_logfmt(r));
        if (r)
            CHECK_U64(record_blob_len(r), len == 64 ? 70 : 68 + len);
        if (first) {
            record_field_iter it;
            log_field f;
            record_fields_begin(first, &it);
            for (unsigned i = 0; i < _Countof(fields); i++) {
                CHECK(record_field_next(&it, &f));
                CHECK_MEM(f.val, f.val_len, "xyz");
            }
            CHECK(!record_field_next(&it, &f));
            record_abandon(first);
        }
        for (unsigned i = 0; i < 2; i++) {
            input[69] = i ? 'y' : 'z';
            record *changed = record_new_cached(&spec, &keys);
            CHECK(changed && record_compact_logfmt(changed));
            if (changed) {
                CHECK_U64(record_blob_len(changed), 68 + len);
                record_write_message(got, changed);
                CHECK(!memcmp(got, input, spec.msg_len));
                record_abandon(changed);
            }
        }
        if (r) {
            record_write_message(got, r);
            CHECK(!memcmp(got, input, spec.msg_len));
            record_abandon(r);
        }
        // Once the last reader drains, both slots can be learned anew.
        record *fresh = record_new_cached(&spec, &keys);
        CHECK(fresh && record_compact_logfmt(fresh));
        if (fresh) {
            CHECK_U64(record_blob_len(fresh), 6);
            record_write_message(got, fresh);
            CHECK(!memcmp(got, input, spec.msg_len));
            record_abandon(fresh);
        }
    }
    record_keys_release(keys);
    source_release(s);
    CHECK_U64(record_live_bytes(), before);
}

static void test_logfmt_values_fallback(void)
{
    source *s = make_source(64);
    record_keys *keys = nullptr;
    char line[160] = "key=";
    memset(line + 4, 'x', 120);
    memcpy(line + 124, " path=\"/a b\" ", 13);
    log_field fields[] = { {line, 3, line + 4, 120}, {line + 125, 4, line + 131, 4} };
    record_spec spec = { .src = s, .msg = line, .msg_len = 136, .fields = fields, .field_count = 2,
                         .layout = RECORD_KEYS_LOGFMT, .allow_compact = true, .keys_plain = true };
    CHECK(source_track(s, 1, &spec.seq));
    record *first = record_new_cached(&spec, &keys);
    CHECK(first && record_compact_logfmt(first));
    // Keep the table in use. Changing a name, delimiter or span must
    // preserve both the literal bytes and the separately parsed values.
    static const unsigned changed[] = { 0, 3, 124, 129, 130, 135 };
    for (unsigned i = 0; i < _Countof(changed) + 6; i++) {
        record_spec other = spec;
        record_keys **cache = &keys;
        if (i < _Countof(changed))
            line[changed[i]] ^= 1;
        else switch (i - _Countof(changed)) {
        case 0: cache = nullptr; break;
        case 1: other.msg_len++; break;
        case 2: other.msg_len--; break;
        case 3: fields[1].val = "safe"; break;
        case 4: fields[1].val_len--; break;
        case 5: other.layout = RECORD_KEYS_DYNAMIC; break;
        }
        CHECK(source_track(s, 2 + i, &other.seq));
        record *r = record_new_cached(&other, cache);
        CHECK(r && !record_compact_logfmt(r));
        if (r) {
            char out[sizeof(line)];
            record_write_message(out, r);
            CHECK(record_message_len(r) == other.msg_len && !memcmp(out, line, other.msg_len));
            record_field_iter it;
            log_field f;
            record_fields_begin(r, &it);
            CHECK(record_field_next(&it, &f) && record_field_next(&it, &f));
            CHECK(f.val_len == fields[1].val_len && !memcmp(f.val, fields[1].val, f.val_len));
            record_release(r);
        }
        if (i < _Countof(changed))
            line[changed[i]] ^= 1;
        fields[1].val = line + 131;
        fields[1].val_len = 4;
    }
    record_keys_release(keys);
    record_release(first);
    source_release(s);
}

static void test_logfmt_short_values(void)
{
    uint64_t before = record_live_bytes();
    source *s = make_source(8);
    record_keys *keys = nullptr;
    log_field fields[24];
    char line[24 * 12];
    for (unsigned len = 3; len <= 8; len++) {
        size_t used = 0;
        for (unsigned i = 0; i < _Countof(fields); i++) {
            char *key = line + used;
            *key = (char)('a' + i);
            key[1] = '=';
            memset(key + 2, '0' + (int)(i % 10), len);
            key[2 + len] = ' ';
            fields[i] = (log_field){ key, 1, key + 2, len };
            used += len + 3;
        }
        record_spec spec = { .src = s, .msg = line, .msg_len = used,
                             .fields = fields, .field_count = _Countof(fields),
                             .layout = RECORD_KEYS_LOGFMT, .keys_plain = true };
        CHECK(source_track(s, len, &spec.seq));
        record *r = record_new_cached(&spec, &keys);
        CHECK(r != nullptr);
        if (!r)
            break;
        CHECK_U64(record_blob_len(r), 4 + 2 * _Countof(fields));
        CHECK(r->field_width == FIELD_IN_MESSAGE_DELTA);
        record_field_iter it;
        record_fields_begin(r, &it);
        for (unsigned i = 0; i < _Countof(fields); i++) {
            log_field got;
            CHECK(record_field_next(&it, &got) && got.key_len == 1 && got.val_len == len &&
                  *got.key == *fields[i].key && !memcmp(got.val, fields[i].val, len));
        }
        record_release(r);
    }
    record_keys_release(keys);
    source_release(s);
    CHECK_U64(record_live_bytes(), before);
}

static void test_logfmt_delta_boundaries(void)
{
    uint64_t before = record_live_bytes();
    source *s = make_source(8);
    char line[128 * 132];
    log_field fields[128];
    // Include a zero-length trailing value and enough pairs to need the
    // extended size word. Four bytes of padding require absolute offsets.
    for (unsigned gap = 0; gap <= 4; gap++) {
        size_t used = 0;
        for (unsigned i = 0; i < _Countof(fields); i++) {
            unsigned k = i % 2 ? 63 : 60;
            unsigned v = i + 1 == _Countof(fields) ? 0 : 123 - k;
            char *key = line + used + gap;
            char *val = key + k + gap;
            fields[i] = (log_field){ key, k, val, v };
            used += k + v + gap * 2;
        }
        memset(line, 'z', used);
        record_spec spec = { .src = s, .msg = line, .msg_len = used,
                             .fields = fields, .field_count = _Countof(fields),
                             .layout = RECORD_KEYS_LOGFMT, .end_offset = 100 + gap };
        CHECK(source_track(s, 100 + gap, &spec.seq));
        record *r = record_new(&spec);
        CHECK(r != nullptr);
        if (!r)
            break;
        CHECK_U64(r->field_width, gap <= 3 ? FIELD_IN_MESSAGE_DELTA : FIELD_IN_MESSAGE);
        CHECK_U64(record_blob_len(r), 4 + _Countof(fields) * (gap <= 3 ? 2 : 8));
        CHECK_U64(record_field_data_bytes(r), 127 * 123 + 63);
        CHECK_U64(record_origin_of(r).end_offset, 100 + gap);
        record_field_iter it;
        record_fields_begin(r, &it);
        log_field got = { 0 };
        for (unsigned i = 0; i < _Countof(fields); i++) {
            CHECK(record_field_next(&it, &got));
            CHECK(got.key == r->msg + (fields[i].key - line) && got.key_len == fields[i].key_len);
            CHECK(got.val == r->msg + (fields[i].val - line) && got.val_len == fields[i].val_len);
        }
        CHECK(!record_field_next(&it, &got));
        record_release(r);
    }
    source_release(s);
    CHECK_U64(record_live_bytes(), before);
}

static void test_logfmt_shared_tail_stays_indexed(void)
{
    uint64_t     before = record_live_bytes();
    source      *s      = make_source(8);
    record_keys *keys   = nullptr;
    char         line[24 * 6 + 30];
    log_field    fields[24];
    for (unsigned i = 0; i < _Countof(fields); i++) {
        char *key = line + i * 6;
        key[0] = (char)('a' + i);
        memcpy(key + 1, "=200 ", 5);
        fields[i] = (log_field){ key, 1, key + 2, 3 };
    }
    // A tab between pairs keeps the original line in the record.
    line[5] = '\t';
    memset(line + 23 * 6 + 2, 'x', 30);
    fields[23].val_len = 30;
    record_spec spec = { .src = s, .msg = line, .msg_len = 23 * 6 + 2 + 30, .fields = fields,
                         .field_count = _Countof(fields), .layout = RECORD_KEYS_LOGFMT };
    CHECK(source_track(s, 1, &spec.seq));
    record *a = record_new_cached(&spec, &keys);
    CHECK(source_track(s, 2, &spec.seq));
    record *b = record_new_cached(&spec, &keys);
    CHECK(a && b && a->shared_tail && b->shared_tail && record_indexed(a) && record_indexed(b));
    if (a && b) {
        CHECK_U64(record_blob_len(b), 1);
        CHECK_U64(record_value_index(a), record_value_index(b));
    }
    // The pinned tail belongs to the first two records. Once it
    // changes, all 24 values together are too large for a shared row.
    line[23 * 6 + 2] = 'y';
    CHECK(source_track(s, 3, &spec.seq));
    record *changed = record_new_cached(&spec, &keys);
    CHECK(changed && changed->field_width == FIELD_IN_MESSAGE_DELTA);
    record_release(changed);
    line[23 * 6 + 2] = 'x';
    line[0] = 'z';
    CHECK(source_track(s, 4, &spec.seq));
    changed = record_new_cached(&spec, &keys);
    CHECK(changed && changed->field_width == FIELD_IN_MESSAGE_DELTA);
    record_release(changed);
    record_release(a);
    record_release(b);
    record_keys_release(keys);
    source_release(s);
    CHECK_U64(record_live_bytes(), before);
}

static void test_logfmt_long_tail_changes(void)
{
    source *s = make_source(8);
    record_keys *keys = nullptr;
    char line[sizeof("status=200 request_id=") - 1 + 160];
    memcpy(line, "status=200 request_id=", 22);
    memset(line + 22, 'x', 160);
    log_field fields[] = { { line, 6, line + 7, 3 }, { line + 11, 10, line + 22, 160 } };
    record_spec spec = { .src = s, .msg = line, .msg_len = sizeof(line), .fields = fields,
                         .field_count = _Countof(fields), .layout = RECORD_KEYS_LOGFMT,
                         .keys_plain = true };
    CHECK(source_track(s, 1, &spec.seq));
    record *first = record_new_cached(&spec, &keys);
    CHECK(first && record_fields_in_message(first));
    CHECK(keys == nullptr);
    // Keep the first record queued. Change only the tail, then only a key.
    for (unsigned i = 0; i < 2; i++) {
        line[22] = i ? 'x' : 'y';
        if (i)
            memcpy(line, "reason", 6);
        CHECK(source_track(s, 2 + i, &spec.seq));
        record *next = record_new_cached(&spec, &keys);
        CHECK(next && record_fields_in_message(next));
        if (next)
            CHECK_U64(record_blob_len(next), 4 + 2 * 8);
        record_release(next);
    }
    record_release(first);
    record_keys_release(keys);
    source_release(s);
}

static void test_record_shared_keys(void)
{
    source      *s = make_source(8);
    uint64_t     before = record_live_bytes();
    record_keys *keys = nullptr;
    char         name[] = "duration";
    log_field fields[] = {
        { .key = "status", .key_len = 6, .val = "200", .val_len = 3 },
        { .key = name, .key_len = 8, .val = "", .val_len = 0 },
    };
    record_spec spec = { .src = s, .msg = "odd", .msg_len = 3, .fields = fields, .field_count = 2 };
    CHECK(source_track(s, 1, &spec.seq));
    record *a = record_new_cached(&spec, &keys);
    uint64_t first = record_live_bytes();
    fields[0].val = "503";
    CHECK(source_track(s, 2, &spec.seq));
    record *b = record_new_cached(&spec, &keys);
    uint64_t second = record_live_bytes();
    name[0] = 'x';
    CHECK(source_track(s, 3, &spec.seq));
    record *c = record_new_cached(&spec, &keys);
    CHECK(a && b && c);
    if (!a || !b || !c) {
        record_release(a);
        record_release(b);
        record_release(c);
        record_keys_release(keys);
        source_release(s);
        return;
    }
    CHECK_U64(record_shared_bytes(a), 14);
    CHECK_U64(record_shared_bytes(b), 14);
    CHECK_U64(record_shared_bytes(c), 0);
    CHECK_U64(record_field_data_bytes(a), 17);
    CHECK(first > before + record_footprint(a));
    CHECK_U64(second, first + record_footprint(b));
    CHECK(record_footprint(c) > record_footprint(b));
    CHECK_U64(record_field_data_bytes(c), 17);
    record_release(b);
    record_release(c);
    CHECK_U64(record_live_bytes(), first);
    CHECK_U64(s->safe_offset, 0);

    record_field_iter it;
    log_field         field;
    record_fields_begin(a, &it);
    CHECK(record_field_next(&it, &field));
    CHECK_MEM(field.key, field.key_len, "status");
    CHECK_MEM(field.val, field.val_len, "200");
    CHECK(record_field_next(&it, &field));
    CHECK_MEM(field.key, field.key_len, "duration");
    CHECK_U64(field.val_len, 0);
    CHECK(!record_field_next(&it, &field));
    record_release(a);
    CHECK_U64(record_live_bytes(), before);
    CHECK_U64(s->safe_offset, 3);

    CHECK(source_track(s, 4, &spec.seq));
    record *d = record_new_cached(&spec, &keys);
    record_keys_release(keys);
    CHECK(d != nullptr);
    if (!d) {
        source_release(s);
        return;
    }
    CHECK_U64(record_shared_bytes(d), 14);
    record_fields_begin(d, &it);
    CHECK(record_field_next(&it, &field));
    CHECK_MEM(field.val, field.val_len, "503");
    CHECK(record_field_next(&it, &field));
    CHECK_MEM(field.key, field.key_len, "xuration");
    record_abandon(d);
    CHECK_U64(record_live_bytes(), before);
    CHECK_U64(s->safe_offset, 3);
    source_release(s);
}

static record *short_fields(source *src, record_keys **cache, uint64_t end, const char *name)
{
    log_field fields[] = { { name, 1, "1", 1 }, { "y", 1, "2", 1 } };
    record_spec spec = { .src = src, .msg = "odd", .msg_len = 3, .fields = fields,
                         .field_count = _Countof(fields) };
    if (!source_track(src, end, &spec.seq))
        return nullptr;
    return record_new_cached(&spec, cache);
}

static void check_short_fields(const record *r, const char *name)
{
    CHECK(r != nullptr);
    if (!r)
        return;
    CHECK_U64(record_field_data_bytes(r), 4);
    CHECK_U64(record_blob_len(r), r->shared_keys ? 4 : 8);
    record_field_iter it;
    log_field         field;
    record_fields_begin(r, &it);
    CHECK(record_field_next(&it, &field));
    CHECK_MEM(field.key, field.key_len, name);
    CHECK_MEM(field.val, field.val_len, "1");
    CHECK(record_field_next(&it, &field));
    CHECK_MEM(field.key, field.key_len, "y");
    CHECK_MEM(field.val, field.val_len, "2");
    CHECK(!record_field_next(&it, &field));
}

static void test_sources_hold_their_queued_field_names(void)
{
    uint64_t     before = record_live_bytes();
    source      *a = make_source(8), *b = make_source(8);
    record_keys *first = nullptr, *second = nullptr;
    record      *one = short_fields(a, &first, 1, "x");
    record      *two = short_fields(a, &first, 2, "x");
    record      *other = short_fields(b, &first, 3, "x");
    CHECK(one && one->shared_keys && two && two->shared_keys && other && other->shared_keys);
    CHECK(a->field_keys == first && b->field_keys == first);
    CHECK_U64(a->key_users, 2);
    CHECK_U64(b->key_users, 1);
    record_keys_release(first);
    source_release(b);
    record_release(two);
    source_seek(a, 0);

    record *overlap = short_fields(a, &second, 4, "z");
    CHECK(overlap && !overlap->shared_keys);
    check_short_fields(one, "x");
    record_release(one);
    CHECK(a->field_keys == nullptr);
    CHECK_U64(a->safe_offset, 0);

    record *next = short_fields(a, &second, 5, "z");
    CHECK(next && next->shared_keys);
    record_keys_release(second);
    check_short_fields(other, "x");
    record_abandon(other);
    check_short_fields(overlap, "z");
    check_short_fields(next, "z");
    record_release(next);
    CHECK(a->field_keys == nullptr);
    record_release(overlap);
    CHECK_U64(a->safe_offset, 5);
    CHECK_U64(record_live_bytes(), before);
    source_release(a);
}

static void test_record_shared_last_value(void)
{
    uint64_t     before = record_live_bytes();
    source      *s = make_source(8);
    record_keys *keys = nullptr;
    char         logger[] = "dev.logagent.loggen.Generator";
    log_field fields[] = {
        { "pid", 3, "1", 1 },
        { "logger", 6, logger, sizeof(logger) - 1 },
    };
    record_spec spec = { .src = s, .msg = "msg", .msg_len = 3, .fields = fields, .field_count = 2 };
    record *rows[4];
    for (unsigned i = 0; i < _Countof(rows); i++) {
        logger[0] = i == 1 ? 'x' : 'd';
        fields[1].val_len = i == 2 ? 0 : sizeof(logger) - 1;
        CHECK(source_track(s, i + 1, &spec.seq));
        rows[i] = record_new_cached(&spec, &keys);
        CHECK(rows[i] && rows[i]->shared_keys);
    }
    logger[0] = '?';
    record_keys_release(keys);
    if (rows[0] && rows[1]) {
        CHECK(rows[0]->shared_tail && !rows[1]->shared_tail);
        CHECK_U64(record_blob_len(rows[0]), 3);
        CHECK_U64(record_blob_len(rows[1]), 1);
    }
    for (unsigned i = 0; i < _Countof(rows); i++) {
        const char *want = i == 1 ? "xev.logagent.loggen.Generator" :
                           i == 2 ? "" : "dev.logagent.loggen.Generator";
        const record *r = rows[i];
        if (!r)
            continue;
        CHECK_U64(record_field_data_bytes(r), 10 + strlen(want));
        CHECK(record_key_lengths(r) & record_key_length_bit(3));
        CHECK(record_key_lengths(r) & record_key_length_bit(6));
        CHECK(!(record_key_lengths(r) & record_key_length_bit(13)));
        record_field_iter it;
        log_field         field;
        record_fields_begin(r, &it);
        CHECK(record_field_next(&it, &field));
        CHECK_MEM(field.val, field.val_len, "1");
        CHECK(record_field_next(&it, &field));
        CHECK_MEM(field.key, field.key_len, "logger");
        CHECK_MEM(field.val, field.val_len, want);
        CHECK(!record_field_next(&it, &field));
        record_release(rows[i]);
    }
    CHECK_U64(record_live_bytes(), before);
    CHECK_U64(s->safe_offset, 4);
    source_release(s);
}

static void test_record_shared_value_rows(void)
{
    uint64_t     before = record_live_bytes();
    source      *a = make_source(8), *b = make_source(8);
    b->ring_head = b->ring_tail = UINT64_C(1) << 34;
    record_keys *keys = nullptr;
    char         value[93];
    log_field fields[] = {
        { "empty", 5, "", 0 },
        { "thread", 6, value, 0 },
        { "logger", 6, "example.Listener", 16 },
    };
    const char message[] = "0123456789abcdef0123456789abcdef0123456789abcdefodd";
    record_spec spec = { .msg = message, .msg_len = sizeof(message) - 1,
                         .fields = fields, .field_count = 3 };
    for (uint32_t len = 12; len <= sizeof(value); len++) {
        record *rows[7];
        size_t  at = len >= 24 ? 20 : 6;
        fields[1].val_len = len;
        memset(value, 'a', len);
        // Rows 0, 1 and 4 have the same hash and fill the three probes.
        // Row 5 must stay inline. Row 6 can find the second slot from a
        // different source, except when four distinct rows have disabled
        // probing for values shorter than 16 bytes.
        static const char middle[] = { '\0', 'x', '\0', '\0', 'z', 'y', 'x' };
        for (unsigned i = 0; i < _Countof(rows); i++) {
            value[at] = middle[i];
            value[0] = i == 2 ? 'b' : 'a';
            spec.src = i >= 2 ? b : a;
            spec.allow_compact = i >= 2;
            spec.end_offset = 100 * len + i;
            CHECK(source_track(spec.src, spec.end_offset, &spec.seq));
            rows[i] = record_new_cached(&spec, &keys);
            CHECK(rows[i] && rows[i]->shared_tail);
        }
        memset(value, '?', len);
        if (len == 44 || len == 92 || len == sizeof(value)) {
            record_keys_release(keys);
            keys = nullptr;
        }
        for (unsigned i = 0; i < _Countof(rows); i++) {
            record *r = rows[i];
            if (!r)
                continue;
            bool indexed = len <= 92 && i != 5 && (len + 3 >= 16 || i < 6);
            // Three length bytes and the thread fill the start of the row.
            // A prefix can use the remaining space down to 16 bytes.
            bool prefixed = indexed && len + 3 + 16 <= 95 && i >= 2;
            CHECK((r->field_width == FIELD_VALUES_PREFIXED) == prefixed);
            size_t room = 95 - (len + 3);
            size_t limit = room < sizeof(message) - 1 ? room : sizeof(message) - 1;
            CHECK_U64(record_prefix_len(r), prefixed ? limit / 8 * 8 : 0);
            CHECK_U64(record_message_len(r), sizeof(message) - 1);
            char full[sizeof(message) - 1];
            record_write_message(full, r);
            CHECK_MEM(full, sizeof(full), message);
            if (i == 3) {
                CHECK(record_for_handoff(r) == r);
                record_line_cache cache = { 0 };
                record_text view = record_message_view(r, &cache);
                CHECK_MEM(view.p, view.len, message);
            }
            CHECK_U64(record_blob_len(r), indexed ? 1 : len + 3);
            CHECK_U64(record_field_data_bytes(r), len + 33);
            CHECK_U64(record_origin_of(r).end_offset, 100 * len + i);
            record_field_iter it;
            log_field         field;
            record_fields_begin(r, &it);
            CHECK(record_field_next(&it, &field));
            CHECK_U64(field.val_len, 0);
            CHECK(record_field_next(&it, &field));
            CHECK_MEM(field.key, field.key_len, "thread");
            memset(value, 'a', len);
            value[at] = middle[i];
            value[0] = i == 2 ? 'b' : 'a';
            CHECK(field.val_len == len && memcmp(field.val, value, len) == 0);
            CHECK(record_field_next(&it, &field));
            CHECK_MEM(field.val, field.val_len, "example.Listener");
            CHECK(!record_field_next(&it, &field));
            record_release(r);
        }
        CHECK_U64(a->safe_offset, 100 * len + 1);
        CHECK_U64(b->safe_offset, 100 * len + 6);
        CHECK_U64(record_live_bytes(), before);
    }
    source_release(a);
    source_release(b);
}

static void test_record_packed_value_lengths(void)
{
    uint64_t before = record_live_bytes();
    source *s = make_source(8);
    // Two length bytes and a three-byte status leave this much space.
    // Put the varying value first so long ones cannot use a shared tail.
    char value[RECORD_ROW_BYTES - 5];
    log_field fields[] = {
        { "duration", 8, value, 0 },
        { "response_code", 13, "200", 3 },
    };
    record_spec spec = { .src = s, .msg = "ok", .msg_len = 2,
                         .fields = fields, .field_count = _Countof(fields) };
    // Change every byte, including positions outside the row hash.
    for (uint32_t len = 0; len <= sizeof(value); len++) {
        fields[0].val_len = len;
        for (uint32_t at = 0; at <= len; at++) {
            record_keys *keys = nullptr;
            record *rows[3];
            for (unsigned i = 0; i < _Countof(rows); i++) {
                memset(value, '1', len);
                if (i == 1 && at < len)
                    value[at] = '\0';
                CHECK(source_track(s, ++spec.end_offset, &spec.seq));
                rows[i] = record_new_cached(&spec, &keys);
                CHECK(rows[i] && record_indexed(rows[i]) == (len != 0));
            }
            memset(value, '?', len);
            record_keys_release(keys);
            if (len && rows[0] && rows[1] && rows[2]) {
                CHECK_U64(record_value_index(rows[0]), record_value_index(rows[2]));
                CHECK((record_value_index(rows[0]) == record_value_index(rows[1])) == (at == len));
            }
            for (unsigned i = 0; i < _Countof(rows); i++) {
                record *r = rows[i];
                if (!r)
                    continue;
                CHECK_U64(record_blob_len(r), len ? 1 : 5);
                CHECK_U64(record_field_data_bytes(r), 24 + len);
                CHECK_U64(record_origin_of(r).end_offset, spec.end_offset - 2 + i);
                record_field_iter it;
                log_field f;
                record_fields_begin(r, &it);
                CHECK(record_field_next(&it, &f));
                CHECK_MEM(f.key, f.key_len, "duration");
                memset(value, '1', len);
                if (i == 1 && at < len)
                    value[at] = '\0';
                CHECK(f.val_len == len && !memcmp(f.val, value, len));
                CHECK(record_field_next(&it, &f));
                CHECK_MEM(f.val, f.val_len, "200");
                CHECK(!record_field_next(&it, &f));
                record_release(r);
            }
        }
    }
    CHECK_U64(s->safe_offset, spec.end_offset);
    CHECK_U64(record_live_bytes(), before);
    source_release(s);
}

static void test_record_variable_prefix(void)
{
    uint64_t before = record_live_bytes();
    source *s = make_source(256);
    s->ring_head = s->ring_tail = UINT64_C(1) << 34;
    record_keys *keys = nullptr;
    log_field fields[] = {
        { "worker", 6, "worker-blue-0001", 16 },
        { "logger", 6, "example.Listener", 16 },
    };
    char msg[72], out[sizeof(msg)];
    memset(msg, 'a', sizeof(msg));
    msg[23] = (char)0xc3;
    msg[24] = (char)0xa9;
    record_spec spec = { .src = s, .msg = msg, .allow_compact = true, .line_count = 2,
                         .fields = fields, .field_count = _Countof(fields) };
    // A short first message must not limit later matches to its length.
    spec.msg_len = 16;
    CHECK(source_track(s, 1, &spec.seq));
    record *short_first = record_new_cached(&spec, &keys);
    CHECK(short_first && record_prefix_len(short_first) == 0);
    spec.msg_len = sizeof(msg);
    CHECK(source_track(s, 2, &spec.seq));
    record *first = record_new_cached(&spec, &keys);
    CHECK(first && record_prefix_len(first) == RECORD_PREFIX);
    if (!first)
        goto done;
    for (size_t i = 0; i <= sizeof(msg); i++) {
        for (unsigned cut = 0; cut < 2; cut++) {
            // Compare a shorter message and a mismatch at each byte, including
            // a prefix ending between the bytes of a UTF-8 character.
            spec.msg_len = cut ? i : sizeof(msg);
            if (!cut && i < sizeof(msg))
                msg[i] ^= 1;
            spec.end_offset = 3 + 2 * i + cut;
            CHECK(source_track(s, spec.end_offset, &spec.seq));
            record *r = record_new_cached(&spec, &keys);
            CHECK(r != nullptr);
            if (!r)
                goto done;
            size_t same = i < RECORD_PREFIX ? i : RECORD_PREFIX;
            size_t saved = same < 16 ? 0 : same / 8 * 8;
            CHECK_U64(record_prefix_len(r), saved);
            CHECK_U64(record_value_index(r), record_value_index(first));
            CHECK_U64(r->msg_len + saved, spec.msg_len);
            CHECK_U64(record_message_len(r), spec.msg_len);
            record_write_message(out, r);
            CHECK(!memcmp(out, msg, spec.msg_len));
            uint64_t live = record_live_bytes();
            CHECK(record_for_handoff(r) == r);
            CHECK_U64(record_live_bytes(), live);
            record_line_cache cache = { .layout = msg };
            record_text view = record_message_view(r, &cache);
            CHECK(view.len == spec.msg_len && !memcmp(view.p, msg, spec.msg_len));
            CHECK(!saved || cache.layout == nullptr);
            CHECK_U64(record_origin_of(r).end_offset, spec.end_offset);
            CHECK_U64(record_origin_of(r).line_count, 2);
            record_release(r);
            if (!cut && i < sizeof(msg))
                msg[i] ^= 1;
        }
    }
    record_write_message(out, first);
    CHECK(!memcmp(out, msg, sizeof(msg)));
done:
    record_keys_release(keys);
    record_release(first);
    record_release(short_first);
    CHECK_U64(s->safe_offset, spec.end_offset);
    CHECK_U64(record_live_bytes(), before);
    source_release(s);
}

// Fill the names buffer to either side of the points where one or two
// more full prefixes would fit. A reload can detach the table before the
// oldest messages are read, and a third prefix can arrive at any time.
static void test_record_interleaved_prefixes(void)
{
    static const unsigned USED[] = { 399, 400, 401, 455, 456, 457, 511, 512 };
    static const char *const WORKERS[] = { "worker-blue-0001", "worker-gold-0001" };
    static const struct {
        unsigned kind;
        size_t   len;
    } EVENTS[] = {
        { 0, 80 }, { 1, 80 }, { 1, 80 }, { 0, 80 }, { 2, 80 }, { 1, 80 },
        { 3, 23 }, { 0, 80 }, { 1, 80 }, { 2, 55 }, { 0, 56 }, { 3, 80 },
    };
    uint64_t before = record_live_bytes();
    source *s = make_source(32);
    s->ring_head = s->ring_tail = RECORD_WIDE_SEQ - 4;
    record_keys *keys = nullptr;
    char name[240], other[254], tail[16], msg[80];
    memset(name, 'a', sizeof(name));
    memset(other, 'b', sizeof(other));
    log_field fields[] = {
        { name, 0, nullptr, 16 },
        { other, sizeof(other), tail, sizeof(tail) },
    };
    record_spec spec = { .src = s, .msg = msg, .allow_compact = true,
                         .fields = fields, .field_count = _Countof(fields) };
    uint64_t offset = 0;
    for (unsigned k = 0; k < _Countof(USED); k++) {
        fields[0].key_len = USED[k] - (sizeof(other) + sizeof(tail) + 2);
        memset(tail, (int)('a' + k), sizeof(tail));
        record *rows[_Countof(EVENTS) * _Countof(WORKERS)] = { 0 };
        char want[_Countof(rows)][sizeof(msg)];
        for (unsigned i = 0; i < _Countof(rows); i++) {
            unsigned event = i / _Countof(WORKERS), worker = i % _Countof(WORKERS);
            fields[0].val = WORKERS[worker];
            memset(msg, (int)('0' + k), sizeof(msg));
            msg[16] = (char)EVENTS[event].kind;
            msg[55] = (char)(worker + 128);
            msg[56] = (char)i;
            spec.msg_len = EVENTS[event].len;
            spec.end_offset = ++offset;
            spec.line_count = 1 + i % 3;
            memcpy(want[i], msg, sizeof(msg));
            CHECK(source_track(s, offset, &spec.seq));
            rows[i] = record_new_cached(&spec, &keys);
            CHECK(rows[i] && rows[i]->shared_tail && record_indexed(rows[i]));
            if (rows[i] && event == 2) {
                // The first variant shares only the first 16 bytes.
                // Its repeat uses a full second prefix if it fits.
                bool fits = USED[k] + (worker + 1) * RECORD_PREFIX <= 512;
                size_t saved = fits ? RECORD_PREFIX : 16;
                CHECK_U64(record_prefix_len(rows[i]), saved);
                CHECK_U64(rows[i]->msg_len, spec.msg_len - saved);
            }
        }
        memset(msg, '?', sizeof(msg));
        // Alternate between cache reuse and detaching a still-live cache.
        if (k % 2) {
            record_keys_release(keys);
            keys = nullptr;
        }
        for (unsigned j = _Countof(rows); j; j--) {
            unsigned i = j - 1;
            record *r = rows[i];
            if (!r)
                continue;
            size_t len = EVENTS[i / _Countof(WORKERS)].len;
            CHECK_U64(record_message_len(r), len);
            char copy[sizeof(msg) + 1];
            memset(copy, '?', sizeof(copy));
            record_write_message(copy, r);
            CHECK(!memcmp(copy, want[i], len) && copy[len] == '?');
            char id[RECORD_ID_SUFFIX_MAX + 1] = { 0 };
            record_write_id_suffix(id, r);
            record_ref(r);
            CHECK(record_for_handoff(r) == r);
            record_release(r);
            CHECK(record_for_handoff(r) == r);
            record_line_cache cache = { 0 };
            record_text view = record_message_view(r, &cache);
            CHECK(view.len == len && !memcmp(view.p, want[i], len));
            CHECK_U64(record_origin_of(r).end_offset, offset - _Countof(rows) + j);
            CHECK_U64(record_origin_of(r).line_count, 1 + i % 3);
            char after[RECORD_ID_SUFFIX_MAX + 1] = { 0 };
            record_write_id_suffix(after, r);
            CHECK_STR(after, id);
            record_field_iter it;
            log_field f;
            record_fields_begin(r, &it);
            CHECK(record_field_next(&it, &f) && f.key_len == fields[0].key_len &&
                  !memcmp(f.key, name, f.key_len) && f.val_len == 16 &&
                  !memcmp(f.val, WORKERS[i % _Countof(WORKERS)], 16));
            CHECK(record_field_next(&it, &f) && f.key_len == sizeof(other) &&
                  !memcmp(f.key, other, sizeof(other)) && f.val_len == sizeof(tail) &&
                  !memcmp(f.val, tail, sizeof(tail)));
            CHECK(!record_field_next(&it, &f));
            record_release(r);
        }
        CHECK_U64(s->safe_offset, offset);
        CHECK_U64(record_live_bytes(), before);
    }
    record_keys_release(keys);
    source_release(s);
}

static void test_record_rows_with_short_last_values(void)
{
    uint64_t     before = record_live_bytes();
    source      *s = make_source(256);
    record_keys *keys = nullptr;
    char         value[] = "worker-blue-0001";
    char         msg[RECORD_PREFIX];
    log_field fields[] = {
        { "worker", 6, value, sizeof(value) - 1 },
        { "status", 6, "200", 3 },
    };
    record_spec spec = { .src = s, .msg = msg, .msg_len = sizeof(msg), .allow_compact = true,
                         .fields = fields, .field_count = _Countof(fields) };
    for (unsigned pass = 0; pass < 2; pass++) {
        // The second pass starts with a drained table and a new prefix.
        memset(msg, pass ? 'y' : 'x', sizeof(msg));
        fields[1].val_len = pass ? 0 : 3;
        record *first = nullptr;
        for (unsigned i = 0; i <= 131; i++) {
            // Fill all three slots, then miss eight times with the same hash.
            value[7] = i == 1 ? 'r' : i == 2 ? 'y' : i >= 3 && i < 11 ? 'g' : 'b';
            CHECK(source_track(s, 1 + i + pass * 132, &spec.seq));
            record *r = record_new_cached(&spec, &keys);
            CHECK(r && !r->shared_tail);
            if (!r)
                continue;
            CHECK((r->field_width == FIELD_VALUES_PREFIXED) == (i < 3 || i == 131));
            CHECK_U64(record_field_data_bytes(r), 28 + fields[1].val_len);
            record_field_iter it;
            log_field field;
            record_fields_begin(r, &it);
            CHECK(record_field_next(&it, &field));
            CHECK_MEM(field.val, field.val_len, value);
            CHECK(record_field_next(&it, &field));
            CHECK_MEM(field.val, field.val_len, pass ? "" : "200");
            CHECK(!record_field_next(&it, &field));
            char full[RECORD_PREFIX];
            record_write_message(full, r);
            CHECK(memcmp(full, msg, sizeof(full)) == 0);
            if (i == 0)
                first = r;
            else
                record_release(r);
        }
        record_release(first);
        CHECK_U64(s->safe_offset, (pass + 1) * 132);
        CHECK_U64(record_live_bytes(), before);
    }
    record_keys_release(keys);
    source_release(s);
}

static void test_record_shared_table_limit(void)
{
    source      *s = make_source(8);
    record_keys *keys = nullptr;
    char         name[255], value[255];
    memset(name, 'a', sizeof(name));
    memset(value, 'b', sizeof(value));
    log_field fields[] = {
        { name, 240, "1", 1 },
        { name, 254, value, 16 },
    };
    record_spec spec = { .src = s, .msg = "", .fields = fields, .field_count = 2 };
    for (unsigned i = 0; i < 3; i++) {
        fields[0].key_len = i == 0 ? 240 : i == 1 ? 241 : 1;
        fields[1].val_len = i == 2 ? 255 : 16;
        CHECK(source_track(s, i + 1, &spec.seq));
        record *r = record_new_cached(&spec, &keys);
        CHECK(r && r->shared_keys);
        CHECK(r->shared_tail == (i != 1));
        CHECK(record_key_lengths(r) & record_key_length_bit(fields[0].key_len));
        CHECK_U64(record_field_data_bytes(r), fields[0].key_len + 255 + fields[1].val_len);
        record_field_iter it;
        log_field         field;
        record_fields_begin(r, &it);
        CHECK(record_field_next(&it, &field));
        CHECK(record_field_next(&it, &field));
        CHECK_U64(field.val_len, fields[1].val_len);
        CHECK(memcmp(field.val, value, field.val_len) == 0);
        CHECK(!record_field_next(&it, &field));
        record_release(r);
    }
    record_keys_release(keys);
    source_release(s);
}

static void test_record_shared_keys_with_a_wide_value(void)
{
    uint64_t     before = record_live_bytes();
    source      *s = make_source(8);
    record_keys *keys = nullptr;
    char         value[256];
    memset(value, 'x', sizeof(value));
    log_field fields[] = {
        { "service", 7, "api", 3 },
        { "logger", 6, value, 255 },
    };
    record_spec spec = { .src = s, .msg = "odd", .msg_len = 3, .fields = fields,
                         .field_count = 2, .stamp_ns = 17 };
    record *rows[3];
    for (unsigned i = 0; i < _Countof(rows); i++) {
        spec.end_offset = 100 + i;
        fields[1].val_len = i == 1 ? 256 : 255;
        CHECK(source_track(s, spec.end_offset, &spec.seq));
        rows[i] = record_new_cached(&spec, &keys);
    }
    record_keys_release(keys);
    for (unsigned i = 0; i < _Countof(rows); i++) {
        record *r = rows[i];
        CHECK(r != nullptr);
        if (!r)
            continue;
        CHECK(r->shared_keys == (i != 1) && r->shared_tail == (i != 1));
        CHECK_U64(r->field_width, i == 1 ? FIELD_WIDTH_16 : FIELD_WIDTH_8);
        CHECK_U64(record_origin_of(r).end_offset, 100 + i);
        CHECK_U64(record_origin_of(r).stamp, record_stamp(17));
        record_field_iter it;
        log_field field;
        record_fields_begin(r, &it);
        CHECK(record_field_next(&it, &field));
        CHECK(record_field_next(&it, &field));
        CHECK_U64(field.val_len, i == 1 ? 256 : 255);
        CHECK(memcmp(field.val, value, field.val_len) == 0);
        CHECK(!record_field_next(&it, &field));
        record_release(r);
    }
    CHECK_U64(s->safe_offset, 102);
    CHECK_U64(record_live_bytes(), before);
    source_release(s);
}

static void test_record_copy_message(void)
{
    char msg[128], dst[144], want[144];
    for (size_t i = 0; i < sizeof(msg); i++)
        msg[i] = (char)(i * 13);
    record_copy_message(dst, nullptr, 0);
    for (size_t n = 0; n <= 112; n++) {
        memset(dst, 0x5a, sizeof(dst));
        memset(want, 0x5a, sizeof(want));
        memcpy(want + 3, msg + 1, n);
        record_copy_message(dst + 3, msg + 1, n);
        CHECK(memcmp(dst, want, sizeof(dst)) == 0);
    }
}

static void test_record_header_limits(void)
{
    CHECK(record_new(&(record_spec){ 0 }) == nullptr);
    source *s = make_source(8);
    log_field fields[UINT8_MAX + 1u];
    for (size_t i = 0; i < _Countof(fields); i++)
        fields[i] = (log_field){ "key", 3, "v", 1 };
    record_spec spec = {
        .src = s, .ts_ns = UINT64_MAX, .end_offset = INFLIGHT_OFFSET, .read_ms = UINT32_MAX,
        .stream = LOG_STREAM_STDERR, .severity = LOG_SEV_FATAL, .line_count = 100000,
        .truncated = true, .reassembled = true, .joined = true, .msg_parsed = true,
        .lift_incomplete = true, .keys_plain = true, .fields = fields,
        .field_count = PARSE_MAX_FIELDS,
    };
    CHECK(source_track(s, spec.end_offset, &spec.seq));
    record_keys *keys = nullptr;
    record *r = record_new_cached(&spec, &keys);
    record_keys_release(keys);
    CHECK(r != nullptr);
    if (r) {
        CHECK(r->origin == ORIGIN_FULL);
        CHECK_U64(record_footprint(r), sizeof(record) + sizeof(uint32_t) + record_blob_len(r) +
                                           sizeof(record_origin));
        CHECK_U64(r->ts_ns, spec.ts_ns);
        CHECK_U64(record_origin_of(r).end_offset, spec.end_offset);
        CHECK_U64(r->read_ms, spec.read_ms);
        CHECK_U64(record_origin_of(r).line_count, spec.line_count);
        CHECK(r->stream == spec.stream && r->severity == spec.severity);
        CHECK(r->truncated && r->reassembled && r->joined && r->msg_parsed);
        CHECK(r->lift_incomplete && r->keys_plain && r->shared_keys);
        CHECK_U64(r->field_count, spec.field_count);
        CHECK_U64(record_shared_bytes(r), 3 * spec.field_count);
        CHECK_U64(record_field_data_bytes(r), 4 * spec.field_count);
        record_release(r);
        CHECK_U64(s->safe_offset, spec.end_offset);
    }
    spec.field_count = _Countof(fields);
    CHECK(record_new(&spec) == nullptr);
    spec.field_count = 0;
    spec.msg_len = UINT32_MAX;
    CHECK(record_new(&spec) == nullptr);
    source_release(s);
}

static void test_record_field_length_boundaries(void)
{
    static char data[65536];
    memset(data, 'a', sizeof(data));
    data[17] = '\0';
    static const struct {
        uint32_t len;
        uint32_t width;
    } cases[] = { { 255, 1 }, { 256, 2 }, { 65535, 2 }, { 65536, 4 } };
    source  *s     = make_source(8);
    uint64_t before = record_live_bytes();
    for (size_t i = 0; i < _Countof(cases); i++) {
        for (int key = 0; key < 2; key++) {
            log_field fields[] = {
                { "k", 1, "", 0 },
                { data, key ? cases[i].len : 1, data, key ? 1 : cases[i].len },
                { "end", 3, "ok", 2 },
            };
            record_spec spec = { .src = s, .msg = "odd", .msg_len = 3,
                                 .fields = fields, .field_count = _Countof(fields) };
            record *r = record_new(&spec);
            CHECK(r != nullptr);
            if (!r)
                continue;
            CHECK_U64(record_blob_len(r), cases[i].len + 7 + 6 * cases[i].width);
            CHECK_U64(record_field_data_bytes(r), cases[i].len + 7);
            CHECK_U64(record_live_bytes() - before, record_footprint(r));
            record_field_iter it;
            record_fields_begin(r, &it);
            log_field got = { 0 };
            for (size_t j = 0; j < _Countof(fields); j++) {
                CHECK(record_field_next(&it, &got));
                CHECK(got.key_len == fields[j].key_len &&
                      memcmp(got.key, fields[j].key, got.key_len) == 0);
                CHECK(got.val_len == fields[j].val_len &&
                      memcmp(got.val, fields[j].val, got.val_len) == 0);
            }
            CHECK(!record_field_next(&it, &got));
            record_release(r);
            CHECK_U64(record_live_bytes(), before);
        }
    }
    source_release(s);
}

static void test_severity_names_and_numbers(void)
{
    CHECK_STR(log_severity_name(LOG_SEV_TRACE), "TRACE");
    CHECK_STR(log_severity_name(LOG_SEV_DEBUG), "DEBUG");
    CHECK_STR(log_severity_name(LOG_SEV_INFO), "INFO");
    CHECK_STR(log_severity_name(LOG_SEV_NOTICE), "NOTICE");
    CHECK_STR(log_severity_name(LOG_SEV_WARN), "WARNING");
    CHECK_STR(log_severity_name(LOG_SEV_ERROR), "ERROR");
    CHECK_STR(log_severity_name(LOG_SEV_FATAL), "CRITICAL");
    CHECK_STR(log_severity_name(LOG_SEV_UNKNOWN), "DEFAULT");

    log_severity v;
    CHECK(log_severity_parse("0", 1, &v) && v == LOG_SEV_FATAL);
    CHECK(log_severity_parse("3", 1, &v) && v == LOG_SEV_ERROR);
    CHECK(log_severity_parse("6", 1, &v) && v == LOG_SEV_INFO);
    CHECK(log_severity_parse("7", 1, &v) && v == LOG_SEV_DEBUG);
    CHECK(log_severity_parse("10", 2, &v) && v == LOG_SEV_TRACE);
    CHECK(log_severity_parse("30", 2, &v) && v == LOG_SEV_INFO);
    CHECK(log_severity_parse("50", 2, &v) && v == LOG_SEV_ERROR);
    CHECK(log_severity_parse("60", 2, &v) && v == LOG_SEV_FATAL);
    CHECK(log_severity_parse("200", 3, &v) && v == LOG_SEV_INFO);
    CHECK(log_severity_parse("400", 3, &v) && v == LOG_SEV_WARN);
    CHECK(log_severity_parse("500", 3, &v) && v == LOG_SEV_ERROR);
    CHECK(log_severity_parse("600", 3, &v) && v == LOG_SEV_FATAL);
    CHECK(log_severity_parse("700", 3, &v) && v == LOG_SEV_FATAL);
    CHECK(log_severity_parse("800", 3, &v) && v == LOG_SEV_FATAL);
    CHECK(!log_severity_parse("12a", 3, &v));

    static const char *const NO_LEVEL[] = {
        "8", "9", "61", "99", "801", "900", "1000", "2026", "40000", "999999", "9999999",
        "18446744073709551716",
    };
    for (size_t i = 0; i < _Countof(NO_LEVEL); i++)
        CHECK(!log_severity_parse(NO_LEVEL[i], strlen(NO_LEVEL[i]), &v));
}

static void test_severity_vocabulary(void)
{
    static const struct {
        const char  *word;
        log_severity sev;
    } WORDS[] = {
        { "trace", LOG_SEV_TRACE },     { "finest", LOG_SEV_TRACE },
        { "verbose", LOG_SEV_TRACE },   { "debug", LOG_SEV_DEBUG },
        { "fine", LOG_SEV_DEBUG },      { "dbg", LOG_SEV_DEBUG },
        { "info", LOG_SEV_INFO },       { "information", LOG_SEV_INFO },
        { "informational", LOG_SEV_INFO }, { "log", LOG_SEV_INFO },
        { "notice", LOG_SEV_NOTICE },   { "warn", LOG_SEV_WARN },
        { "warning", LOG_SEV_WARN },    { "error", LOG_SEV_ERROR },
        { "err", LOG_SEV_ERROR },       { "eror", LOG_SEV_ERROR },
        { "severe", LOG_SEV_ERROR },    { "fatal", LOG_SEV_FATAL },
        { "critical", LOG_SEV_FATAL },  { "crit", LOG_SEV_FATAL },
        { "alert", LOG_SEV_FATAL },     { "emerg", LOG_SEV_FATAL },
        { "emergency", LOG_SEV_FATAL }, { "panic", LOG_SEV_FATAL },
    };

    for (size_t i = 0; i < _Countof(WORDS); i++) {
        const char *w = WORDS[i].word;
        size_t      n = strlen(w);
        log_severity v;

        CHECK(log_severity_parse(w, n, &v) && v == WORDS[i].sev);

        char up[32];
        CHECK(n < sizeof(up));
        for (size_t j = 0; j < n; j++)
            up[j] = (char)toupper((unsigned char)w[j]);
        CHECK(log_severity_parse(up, n, &v) && v == WORDS[i].sev);

        char pad[40];
        int  m = snprintf(pad, sizeof(pad), "  %s\t", w);
        CHECK(m > 0 && (size_t)m < sizeof(pad));
        CHECK(log_severity_parse(pad, (size_t)m, &v) && v == WORDS[i].sev);

        m = snprintf(pad, sizeof(pad), "%s+3", w);
        CHECK(m > 0 && (size_t)m < sizeof(pad));
        CHECK(log_severity_parse(pad, (size_t)m, &v) && v == WORDS[i].sev);

        char longer[40];
        m = snprintf(longer, sizeof(longer), "%sx", w);
        CHECK(m > 0 && (size_t)m < sizeof(longer));
        CHECK(!log_severity_parse(longer, (size_t)m, &v));
    }

    log_severity v;
    CHECK(!log_severity_parse("", 0, &v));
    CHECK(!log_severity_parse("   ", 3, &v));
    CHECK(!log_severity_parse("nope", 4, &v));
    CHECK(!log_severity_parse("_info", 5, &v));
    CHECK(!log_severity_parse("zebra", 5, &v));
    CHECK(log_severity_parse("error", 5, &v) && v == LOG_SEV_ERROR);
    CHECK(log_severity_parse("emerg", 5, &v) && v == LOG_SEV_FATAL);

    CHECK(log_severity_parse("fine", 4, &v) && v == LOG_SEV_DEBUG);
    CHECK(log_severity_parse("finest", 6, &v) && v == LOG_SEV_TRACE);
    CHECK(log_severity_parse("err", 3, &v) && v == LOG_SEV_ERROR);
    CHECK(log_severity_parse("crit", 4, &v) && v == LOG_SEV_FATAL);
    CHECK(log_severity_parse("critical", 8, &v) && v == LOG_SEV_FATAL);
    CHECK(log_severity_parse("warn", 4, &v) && v == LOG_SEV_WARN);
    CHECK(log_severity_parse("warning", 7, &v) && v == LOG_SEV_WARN);
}

static void test_series_are_remembered_per_file(void)
{
    metrics_reset();
    metric_family *lines =
        metrics_definev("logagent_test_lines_total", METRIC_COUNTER, "t", SOURCE_LABEL_KEYS,
                        SOURCE_LABEL_COUNT);
    static const char *const WITH_REASON[] = { "reason", "namespace", "pod", "container", "app" };
    metric_family *drops =
        metrics_definev("logagent_test_drops_total", METRIC_COUNTER, "t", WITH_REASON, 5);

    source *a = make_source(8);
    CHECK(a != nullptr);
    if (!a)
        return;
    CHECK(a->series == nullptr);

    const char *labels[SOURCE_LABEL_COUNT];
    source_label_values(a, labels);
    metric *by_labels = metrics_seriesv(lines, labels, SOURCE_LABEL_COUNT);
    CHECK(by_labels != nullptr);

    CHECK(source_metric(a, 0, lines, nullptr, 0) == by_labels);
    CHECK(a->series != nullptr);
    CHECK_U64(a->series[0], metric_number(by_labels));
    CHECK(source_metric(a, 0, lines, nullptr, 0) == by_labels);

    const char *reason[] = { "too_noisy" };
    const char *all[5]   = { "too_noisy", labels[0], labels[1], labels[2], labels[3] };
    metric     *drop     = metrics_seriesv(drops, all, 5);
    CHECK(source_metric(a, 9, drops, reason, 1) == drop);
    CHECK(source_metric(a, 9, drops, reason, 1) == drop);
    CHECK(drop != by_labels);

    CHECK(source_set_workload(a, WL_APP, "billing"));
    source_label_values(a, labels);
    metric *relabelled = metrics_seriesv(lines, labels, SOURCE_LABEL_COUNT);
    CHECK(relabelled != by_labels);
    CHECK(source_metric(a, 0, lines, nullptr, 0) == relabelled);
    CHECK(source_metric(a, 0, lines, nullptr, 0) == relabelled);

    source_rest(a);
    source_rest(a);
    CHECK(a->series == nullptr);
    CHECK(source_metric(a, 0, lines, nullptr, 0) == relabelled);
    CHECK(a->series != nullptr);

    metrics_reset();
    metric_family *other = metrics_define("logagent_test_other_total", METRIC_COUNTER, "t", nullptr);
    CHECK(metrics_series(other, nullptr) != nullptr);
    lines = metrics_definev("logagent_test_lines_total", METRIC_COUNTER, "t", SOURCE_LABEL_KEYS,
                            SOURCE_LABEL_COUNT);
    metric *again = source_metric(a, 0, lines, nullptr, 0);
    CHECK(again != nullptr);
    CHECK(again == metrics_seriesv(lines, labels, SOURCE_LABEL_COUNT));
    metric_inc(again);
    CHECK_U64(metric_get(metrics_series(other, nullptr)), 0);

    CHECK(source_metric(a, 3, nullptr, nullptr, 0) == nullptr);
    CHECK_U64(a->series[3], SOURCE_SERIES_NONE);
    CHECK(source_metric(a, 3, lines, nullptr, 0) == nullptr);

    source_release(a);
    metrics_reset();
}

static void test_series_are_claimed_once_per_labels(void)
{
    metrics_reset();
    source *a = make_source(8);
    CHECK(a != nullptr);
    if (!a)
        return;

    CHECK(source_series_claim(a, 0));
    CHECK(!source_series_claim(a, 0));
    CHECK(source_series_claim(a, 1));
    CHECK(!source_series_claim(a, 1));

    source_rest(a);
    source_rest(a);
    CHECK(!source_series_claim(a, 0));

    CHECK(source_set_workload(a, WL_APP, "billing"));
    // Either a lookup or a claim can see changed labels first.
    CHECK(source_metric(a, 0, nullptr, nullptr, 0) == nullptr);
    CHECK(source_series_claim(a, 0));
    CHECK(!source_series_claim(a, 0));
    CHECK(source_series_claim(a, 1));

    metrics_reset();
    CHECK(source_series_claim(a, 0));
    CHECK(source_series_claim(a, 1));
    metric_family *lines = metrics_definev("logagent_test_lines_total", METRIC_COUNTER,
                                           "t", SOURCE_LABEL_KEYS, SOURCE_LABEL_COUNT);
    CHECK(source_metric(a, 0, lines, nullptr, 0) != nullptr);

    source_release(a);
    metrics_reset();
}

void suite_source(void)
{
    test_run("source/parse-path", test_parse_path);
    test_run("source/parse-path-rejects", test_parse_path_rejects);
    test_run("source/ring-in-order", test_ring_in_order);
    test_run("source/ring-out-of-order", test_ring_out_of_order);
    test_run("source/serial-moves-with-the-workload", test_serial_moves_with_the_workload);
    test_run("source/ring-full-backpressure", test_ring_full_is_backpressure);
    test_run("source/ring-wraps", test_ring_wraps);
    test_run("source/ring-grows-with-out-of-order-acks", test_ring_grows_with_out_of_order_acks);
    test_run("source/ring-decays-after-a-burst", test_ring_decays_after_a_burst);
    test_run("source/ring-delta-fallback", test_ring_delta_fallback);
    test_run("source/ring-crosses-offset-limit", test_ring_crosses_offset_limit);
    test_run("source/dropped-tail-crosses-offset-limit", test_ring_dropped_tail_crosses_offset_limit);
    test_run("source/series-remembered-per-file", test_series_are_remembered_per_file);
    test_run("source/series-claimed-once-per-labels", test_series_are_claimed_once_per_labels);
    test_run("source/ring-rests-when-the-file-goes-quiet",
             test_ring_rests_when_the_file_goes_quiet);
    test_run("source/late-ack-harmless", test_late_ack_is_harmless);
    test_run("source/seek-discards-inflight", test_seek_discards_inflight);
    test_run("record/release-acks", test_record_release_acks);
    test_run("record/keeps-source-alive", test_record_keeps_source_alive);
    test_run("record/accounting", test_record_accounting);
    test_run("record/without-fields", test_record_without_fields);
    test_run("record/extended-sizes-and-sequences", test_record_extended_sizes_and_sequences);
    test_run("record/ids-during-handoff", test_record_ids_during_handoff);
    test_run("record/sequence-base", test_record_sequence_base);
    test_run("record/cache", test_record_cache_keeps_blocks_for_the_next);
    test_run("record/page-handoff", test_record_page_handoff);
    test_run("record/page-plain", test_record_page_plain);
    test_run("record/plain-backlog", test_record_plain_backlog);
    test_run("record/page-bursts", test_record_page_bursts);
    test_run("record/page-sparse-sources", test_record_page_sparse_sources);
    test_run("record/page-source-lifetime", test_record_pages_outlive_sources);
    test_run("record/page-pressure", test_record_page_pressure);
    test_run("record/page-unused-share", test_record_page_unused_share);
    test_run("source/a-program-is-made-again-for-its-own-pod",
             test_a_program_is_made_again_for_its_own_pod);
    test_run("source/workload-survives-deleted-pod", test_workload_survives_a_deleted_pod);
    test_run("source/workload-reresolves-on-reload", test_workload_reresolves_on_reload);
    test_run("source/pod-fields-resolve", test_pod_fields_resolve);
    test_run("source/pod-fields-from-the-namespace", test_pod_fields_from_the_namespace);
    test_run("source/pod-fields-follow-the-configuration-without-the-pod",
             test_pod_fields_follow_the_configuration_without_the_pod);
    test_run("source/pod-fields-reresolve-on-reload", test_pod_fields_reresolve_on_reload);
    test_run("source/pod-field-values-are-made-safe", test_pod_field_values_are_made_safe);
    test_run("source/label-values-never-empty", test_label_values_never_empty);
    test_run("source/seek-resets-line-assembly", test_seek_resets_line_assembly);
    test_run("record/told-apart-by-its-stamp", test_a_record_is_told_apart_by_its_stamp);
    test_run("record/keeps-its-own-offset", test_record_keeps_its_own_offset);
    test_run("record/field-blob-round-trip", test_record_field_blob_round_trip);
    test_run("record/fields-in-message", test_record_fields_in_message);
    test_run("record/raw-json-template", test_record_raw_json_template);
    test_run("record/tables-of-a-source-do-not-mix", test_record_tables_of_a_source_do_not_mix);
    test_run("record/raw-json-beside-other-names", test_record_raw_json_beside_other_names);
    test_run("record/short-message-fields", test_record_short_message_fields);
    test_run("record/logfmt-values-only", test_logfmt_values_only);
    test_run("record/logfmt-longest-line", test_logfmt_longest_line);
    test_run("record/logfmt-repeated-values", test_logfmt_repeated_values);
    test_run("record/layout-ids-are-scoped-by-format", test_layout_ids_are_scoped_by_format);
    test_run("record/logfmt-tagged-layouts", test_logfmt_tagged_layouts);
    test_run("record/logfmt-changing-columns", test_logfmt_changing_columns);
    test_run("record/logfmt-live-rows", test_logfmt_live_rows);
    test_run("record/logfmt-values-fallback", test_logfmt_values_fallback);
    test_run("record/logfmt-short-values", test_logfmt_short_values);
    test_run("record/logfmt-delta-boundaries", test_logfmt_delta_boundaries);
    test_run("record/logfmt-shared-tail-stays-indexed", test_logfmt_shared_tail_stays_indexed);
    test_run("record/logfmt-long-tail-changes", test_logfmt_long_tail_changes);
    test_run("record/shared-keys", test_record_shared_keys);
    test_run("record/sources-hold-queued-field-names", test_sources_hold_their_queued_field_names);
    test_run("record/shared-last-value", test_record_shared_last_value);
    test_run("record/shared-value-rows", test_record_shared_value_rows);
    test_run("record/packed-value-lengths", test_record_packed_value_lengths);
    test_run("record/variable-prefix", test_record_variable_prefix);
    test_run("record/interleaved-prefixes", test_record_interleaved_prefixes);
    test_run("record/rows-with-short-last-values", test_record_rows_with_short_last_values);
    test_run("record/shared-table-limit", test_record_shared_table_limit);
    test_run("record/shared-keys-with-wide-value", test_record_shared_keys_with_a_wide_value);
    test_run("record/copy-message", test_record_copy_message);
    test_run("record/header-limits", test_record_header_limits);
    test_run("record/field-length-boundaries", test_record_field_length_boundaries);
    test_run("record/severity-names-numbers", test_severity_names_and_numbers);
    test_run("record/severity-vocabulary", test_severity_vocabulary);
}
