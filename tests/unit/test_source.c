#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "record.h"
#include "route.h"
#include "metrics.h"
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

    /* Pod names contain hyphens and digits. Namespaces can too. */
    CHECK(source_parse_path("/var/log/pods/kube-system_kube-proxy-abc_uid-1/kube-proxy/3.log",
                            &id));
    CHECK_STR(id.namespace_, "kube-system");
    CHECK_STR(id.pod, "kube-proxy-abc");
    CHECK_STR(id.pod_uid, "uid-1");
    CHECK_STR(id.container, "kube-proxy");
    pod_identity_free(&id);

    /* A relative path with the same layout also parses. */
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
    CHECK(!source_parse_path("/var/log/pods/ns_pod_uid/ctr/.log", &id));    /* empty name */
    CHECK(!source_parse_path("/var/log/pods/nopoduid/ctr/0.log", &id));     /* no underscores */
    CHECK(!source_parse_path("/var/log/pods/ns_pod/ctr/0.log", &id));       /* one underscore */
    CHECK(!source_parse_path("/var/log/pods/_pod_uid/ctr/0.log", &id));     /* empty namespace */
    CHECK(!source_parse_path("/var/log/pods/ns__uid/ctr/0.log", &id));      /* empty pod */
    CHECK(!source_parse_path("/var/log/pods/ns_pod_/ctr/0.log", &id));      /* empty uid */
    CHECK(!source_parse_path("0.log", &id));                                /* no directories */
    CHECK(!source_parse_path("ctr/0.log", &id));                            /* one directory */

    /* A rotated file is not a current log, so the agent must not pick it up
     * by its name. */
    CHECK(!source_parse_path("/var/log/pods/ns_pod_uid/ctr/0.log.20260821-120000", &id));
}

/* --- the in-flight ring, which makes at-least-once delivery possible --- */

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

/* Checks that each source gets its own serial, and that the serial changes
 * whenever a workload string changes. The memos are keyed on the serial. A
 * unique serial keeps a new source from using an old source's memos when the
 * address and inode are reused. A new serial on each change makes a relabelled
 * pod or a reload of enrich.workload apply to records already in the
 * pipeline. */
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
    CHECK(source_set_workload(a, WL_APP, "checkout")); /* same value, same serial */
    CHECK_U64(a->serial, was);
    CHECK(source_set_workload(a, WL_APP, "payments"));
    CHECK(a->serial != was);
    was = a->serial;
    CHECK(source_set_workload(a, WL_APP, nullptr)); /* cleared, new serial */
    CHECK(a->serial != was);
    was = a->serial;
    CHECK(source_set_workload(a, WL_APP, nullptr)); /* still cleared, same serial */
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

    /* Acknowledging a later record must NOT move the safe offset, because
     * the records before it are not delivered yet. This is the purpose of the
     * ring. */
    source_ack(s, c);
    CHECK_U64(s->safe_offset, 0);
    source_ack(s, b);
    CHECK_U64(s->safe_offset, 0);

    /* Acknowledging the first record moves the safe offset past all
     * three. */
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
    CHECK(!source_track(s, 999, &extra)); /* refused, so reading stops */

    source_ack(s, seq[0]);
    CHECK(!source_ring_full(s));
    CHECK(source_track(s, 50, &extra)); /* room again after one ack */

    source_release(s);
}

/* Checks that a ring grown by a backlog shrinks again after it drains. Each
 * time the ring drains, it shrinks to twice the deepest it ran since the last
 * drain, but not below SOURCE_RING_MIN, its starting size. So the drain of
 * the burst keeps the large ring, and the next drain shrinks it. */
static void test_ring_decays_after_a_burst(void)
{
    source  *s = make_source(8192);
    uint64_t seq[2048];

    /* The burst is 2048 unacknowledged records, as during a sink outage. */
    for (int i = 0; i < 2048; i++)
        CHECK(source_track(s, (uint64_t)(i + 1) * 10, &seq[i]));
    CHECK(s->ring_cap >= 2048);
    for (int i = 0; i < 2048; i++)
        source_ack(s, seq[i]);
    /* The ring is empty, but its high-water mark for this cycle is the
     * burst, so it keeps its size. */
    CHECK(s->ring_cap >= 2048);

    /* After one quiet cycle, the ring shrinks to what that cycle needed. */
    uint64_t one;
    CHECK(source_track(s, 99999, &one));
    source_ack(s, one);
    CHECK_U64(s->ring_cap, SOURCE_RING_MIN);

    /* More quiet cycles do not shrink it below SOURCE_RING_MIN. */
    CHECK(source_track(s, 100009, &one));
    source_ack(s, one);
    CHECK_U64(s->ring_cap, SOURCE_RING_MIN);

    source_release(s);
}

/* Checks that source_rest() frees the ring of a file that stops writing
 * after a burst. The shrink in source_ack() needs one more record, which this
 * file never writes. So the checkpoint timer, which calls source_rest() on
 * every file, frees the ring instead. It does so on the second call that finds
 * the ring empty and unused, not the first, and never while records are in
 * flight. */
static void test_ring_rests_when_the_file_goes_quiet(void)
{
    source  *s = make_source(8192);
    uint64_t seq[2048];

    for (int i = 0; i < 2048; i++)
        CHECK(source_track(s, (uint64_t)(i + 1) * 10, &seq[i]));
    /* While records are in flight, source_rest() changes nothing, however
     * often it is called. */
    source_rest(s);
    source_rest(s);
    CHECK(s->ring_cap >= 2048);
    CHECK_U64(source_inflight(s), 2048);

    for (int i = 0; i < 2048; i++)
        source_ack(s, seq[i]);
    CHECK(s->ring_cap >= 2048);
    CHECK_U64(s->safe_offset, 20480);

    /* Puts half a line in `pending`. Leaves `joined` empty, with its memory
     * still allocated. */
    CHECK(buf_puts(&s->pending, "half a li") == 0);
    CHECK(buf_puts(&s->joined, "a whole group, long since flushed") == 0);
    buf_reset(&s->joined);

    /* The first call after the drain only records that the ring is
     * empty. */
    source_rest(s);
    CHECK(s->ring_cap >= 2048);
    CHECK(s->joined.cap != 0);
    /* The second call finds no activity since the first. It frees the ring
     * and the empty buffer, and keeps the half line. */
    source_rest(s);
    CHECK_U64(s->ring_cap, 0);
    CHECK(s->ring == nullptr);
    CHECK_U64(s->joined.cap, 0);
    CHECK_MEM(s->pending.p, s->pending.len, "half a li");
    /* Later calls find nothing more to free. */
    source_rest(s);
    CHECK_U64(s->ring_cap, 0);

    /* The next record allocates the ring again at SOURCE_RING_MIN, and is
     * tracked and acknowledged as usual. */
    uint64_t one;
    CHECK(source_track(s, 30000, &one));
    CHECK_U64(s->ring_cap, SOURCE_RING_MIN);
    CHECK_U64(source_inflight(s), 1);
    source_ack(s, one);
    CHECK_U64(s->safe_offset, 30000);

    /* A record between two calls counts as activity, so the ring is freed
     * only after two more quiet calls. */
    source_rest(s);
    CHECK_U64(s->ring_cap, SOURCE_RING_MIN);
    CHECK(source_track(s, 30005, &one));
    source_ack(s, one);
    source_rest(s);
    CHECK_U64(s->ring_cap, SOURCE_RING_MIN);
    source_rest(s);
    CHECK_U64(s->ring_cap, 0);

    /* Out-of-order acknowledgements still move the safe offset only past
     * records that are acknowledged from the head of the ring on. Each slot
     * keeps its flags in the same word as the offset. */
    uint64_t a = 0, b = 0, c = 0;
    CHECK(source_track(s, 30010, &a));
    CHECK(source_track(s, 30020, &b));
    CHECK(source_track(s, 30030, &c));
    source_ack(s, c);
    source_ack(s, b);
    CHECK_U64(s->safe_offset, 30005);
    source_ack(s, a);
    CHECK_U64(s->safe_offset, 30030);
    source_ack(s, a); /* a repeated late acknowledgement is ignored */
    CHECK_U64(source_inflight(s), 0);

    source_release(s);
}

static void test_ring_wraps(void)
{
    source *s = make_source(4);

    /* Goes well past the ring size, so that the slot index wraps around. */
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

    /* A repeated acknowledgement, or one for a discarded sequence number,
     * must not change the safe offset. */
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

    /* A seek after a truncation. The offsets of the tracked records no
     * longer exist. */
    source_seek(s, 0);
    CHECK_U64(s->safe_offset, 0);
    CHECK_U64(s->read_offset, 0);
    CHECK_U64(source_inflight(s), 0);

    /* Their acknowledgements must not bring back the old offsets. */
    source_ack(s, a);
    source_ack(s, b);
    CHECK_U64(s->safe_offset, 0);

    uint64_t c;
    CHECK(source_track(s, 40, &c));
    source_ack(s, c);
    CHECK_U64(s->safe_offset, 40);

    source_release(s);
}

/* --- records, acknowledged when the last reference is released --- */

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

    /* Two sinks hold the record. The first release must not acknowledge
     * it. */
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

    /* The watcher releases the source while a record is still queued. The
     * record must still be able to reach the source to acknowledge it. */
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
    CHECK_U64(record_live_bytes(), sizeof(record) + 10);
    CHECK_U64(record_footprint(r), sizeof(record) + 10);

    record_release(r);
    CHECK_U64(record_live_bytes(), 0);
    source_release(s);
}

/* Returns a new record whose message is `len` bytes of `fill`.
 *
 * With musl's malloc, the block of a released record is kept for the next
 * record of about the same length. Live records and kept blocks together stay
 * below the most that records used recently (see record.c). The cache test
 * turns the cache on for every build and restores the default at the end. */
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
    record *big = cached_record(s, 5000, 'z'); /* larger than any kept size */
    CHECK(!record_cache_use(false));           /* refused while records live */
    record_release(big);
    CHECK_U64(record_cache_bytes(), 0);

    /* All 30 released blocks are kept. Each block has its size class, which
     * is at most a quarter larger than the record. */
    for (int i = 0; i < N; i++)
        record_release(r[i]);
    uint64_t wave = record_cache_bytes();
    CHECK(wave >= N * (sizeof(record) + 100));
    CHECK(wave <= N * ((sizeof(record) + 100) * 5 / 4 + 16));

    /* The next 30 records of that length reuse those blocks. Each holds its
     * own new message, not the old content. */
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

    /* Records of another length need new memory. The kept blocks are freed
     * as the new records are allocated, because records and kept blocks
     * together never exceed the most that records held. The new records use
     * more than the old wave did, so none of the old blocks are left. */
    for (int i = 0; i < N; i++)
        r[i] = cached_record(s, 3000, 'c');
    CHECK_U64(record_cache_bytes(), 0);
    for (int i = 0; i < N; i++)
        record_release(r[i]);
    uint64_t wide = record_cache_bytes();
    CHECK(wide >= N * (sizeof(record) + 3000));

    /* After two intervals with no live records, nothing is kept. The first
     * trim keeps the blocks because the wave was recent. The second frees
     * them. */
    record_cache_trim();
    CHECK_U64(record_cache_bytes(), wide);
    record_cache_trim();
    CHECK_U64(record_cache_bytes(), 0);

    /* A wave larger than the cache limit. The cache keeps 256 KB of it, and
     * the rest goes back to malloc on release. */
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

/* --- workload resolution, which is cached, so the cache key matters --- */

/* A fake pod cache that the test controls: whether it knows the pod, the
 * pod's labels and annotations, and the cache generation. */
typedef struct {
    uint32_t    generation;
    bool        known;
    const char *keys[8]; /* a label key, or "ann:" and an annotation key */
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

/* The namespace labels are the keys that start with "ns:". They are known
 * only while g_ns_known is set. */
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

/* Two enrich.workload settings that take the application from different
 * labels, so that a configuration change shows in the result. */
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

/* Checks when a file's edit program is rebuilt. It is rebuilt when its rules
 * change. It is also rebuilt when the pod cache's data for the file's own pod
 * changes, but only if building the program read the pod cache. A change to
 * another pod only moves the cache generation. The program checks that once,
 * not for every record. */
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
    /* The file has two programs, and each is tracked on its own. Builds the
     * route program first. */
    source_program *sp = &s->edit;
    CHECK(source_program_stale(s, &s->route, &m, 1));
    source_program_made(s, &s->route, &m, false);

    /* No edit program yet. Then one is built that read the pod cache. */
    CHECK(source_program_stale(s, sp, &m, 1));
    source_program_made(s, sp, &m, true);
    CHECK(!source_program_stale(s, sp, &m, 1));

    /* When nothing changed, each record costs one generation read. */
    uint32_t stamps = g_stamp_asks, gens = g_gen_asks;
    for (unsigned i = 0; i < 100; i++)
        CHECK(!source_program_stale(s, sp, &m, 1));
    CHECK_U64(g_stamp_asks, stamps);
    CHECK_U64(g_gen_asks, gens + 100);

    /* Another pod changed. The pod stamp is read once, and the program is
     * not rebuilt. */
    f.generation = 2;
    CHECK(!source_program_stale(s, sp, &m, 1));
    CHECK_U64(g_stamp_asks, stamps + 1);
    for (unsigned i = 0; i < 100; i++)
        CHECK(!source_program_stale(s, sp, &m, 1));
    CHECK_U64(g_stamp_asks, stamps + 1);

    /* This pod changed, so the program is rebuilt. */
    f.generation = 3;
    g_pod_stamp  = 11;
    CHECK(source_program_stale(s, sp, &m, 1));
    source_program_made(s, sp, &m, true);
    CHECK(!source_program_stale(s, sp, &m, 1));

    /* The rules changed, and the new program did not read the pod cache.
     * Later cache changes cause no cache reads. */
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

    /* A cache without the `changed` callback cannot tell which pod changed.
     * Then any change rebuilds the program. */
    m.changed = nullptr;
    CHECK(source_program_stale(s, sp, &m, 3));
    source_program_made(s, sp, &m, true);
    CHECK(!source_program_stale(s, sp, &m, 3));
    f.generation = 5;
    CHECK(source_program_stale(s, sp, &m, 3));
    source_program_made(s, sp, &m, true);
    CHECK(!source_program_stale(s, sp, &m, 3));

    /* The route program has its own rules and is not affected. */
    CHECK(!source_program_stale(s, &s->route, &m, 1));
    CHECK(source_program_stale(s, &s->route, &m, 2));

    /* With no pod cache, only the rules matter. */
    CHECK(source_program_stale(s, sp, nullptr, 4));
    source_program_made(s, sp, nullptr, false);
    CHECK(!source_program_stale(s, sp, nullptr, 4));

    source_release(s);
}

/* Checks that a pod unknown to the cache keeps the workload it already has.
 *
 * After a rollout, an eviction or a cache trim, every label lookup returns
 * nullptr for a pod that still has an open log file. Treating that as "the pod
 * has no such label" would strip the labels from this file's queued records,
 * because a record points to its source and does not copy its names. A log
 * file belongs to one pod for its whole life. */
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

    /* The pod object is gone. The cache returns nullptr for every lookup,
     * and its generation has moved because something changed. */
    f.known      = false;
    f.vals[0]    = nullptr;
    f.generation = 2;
    source_resolve_workload(s, &m, FB_APP, 1);
    CHECK_STR(s->workload[WL_APP], "checkout");

    /* The workload is still resolved again later. Once the cache knows the
     * pod again, its data wins, also when the pod really has lost the
     * label. */
    f.known      = true;
    f.generation = 3;
    source_resolve_workload(s, &m, FB_APP, 1);
    CHECK(s->workload[WL_APP] == nullptr);

    source_release(s);
}

/* Checks that a reload of enrich.workload resolves the workload again. The
 * resolved workload is cached by the pod cache's generation, and a reload
 * does not change that counter. But enrich.workload decides which labels are
 * read. With only the cache generation as the key, a file open during the
 * reload would keep the old value for its whole life, and a file opened later
 * would get the new one. Two containers of one pod would then report
 * different applications. */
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

    /* Same pod and cache generation, with a configuration that now lists a
     * different label first. */
    source_resolve_workload(s, &m, FB_K8S_APP, 2);
    CHECK_STR(s->workload[WL_APP], "from-k8s-app");

    /* Neither generation has changed, so the labels must not be read
     * again. */
    f.vals[1] = "changed-underneath";
    source_resolve_workload(s, &m, FB_K8S_APP, 2);
    CHECK_STR(s->workload[WL_APP], "from-k8s-app");

    source_release(s);
}

/* An enrich.fields setting with three fields: version from either of two
 * labels, commit from an annotation, and team from a label, or else from an
 * annotation. */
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

/* Checks fields read from namespace labels. They are used after the pod's
 * own labels and annotations, only when the namespace is known, and never
 * from a pod label with the same key. */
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

    /* The pod_meta has no namespace callbacks, so neither field has a
     * value. */
    source_resolve_fields(s, &m, NS_FIELDS, _Countof(NS_FIELDS), 1);
    CHECK_U64(s->field_count, 0);

    /* The callbacks are set, but the namespace is not known yet. */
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

    /* The pod's own label wins when the field lists one. */
    f.keys[0]    = "team";
    f.vals[0]    = "checkout";
    f.generation = 4;
    source_resolve_fields(s, &m, NS_FIELDS, _Countof(NS_FIELDS), 1);
    CHECK_STR(field_of(s, "team"), "checkout");
    CHECK_STR(field_of(s, "tenant"), "acme");

    source_release(s);
}

/* Checks that a file whose pod is no longer in the cache keeps its field
 * values, but only for fields that are still configured. A field removed by a
 * reload is dropped from every file, whether or not the pod is in the
 * cache. */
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

    /* The cache drops the pod and nothing else changes. The file keeps its
     * fields and its serial. */
    f.known      = false;
    f.generation = 2;
    uint64_t serial = s->serial;
    source_resolve_fields(s, &m, BOTH, _Countof(BOTH), 1);
    CHECK_U64(s->field_count, 2);
    CHECK(s->serial == serial);

    /* A reload removes `version`. */
    source_resolve_fields(s, &m, TEAM_ONLY, _Countof(TEAM_ONLY), 2);
    CHECK_U64(s->field_count, 1);
    CHECK_STR(field_of(s, "version"), "(none)");
    CHECK_STR(field_of(s, "team"), "payments");
    CHECK(s->serial != serial);

    /* The same call again changes nothing. */
    serial = s->serial;
    source_resolve_fields(s, &m, TEAM_ONLY, _Countof(TEAM_ONLY), 2);
    CHECK_U64(s->field_count, 1);
    CHECK(s->serial == serial);

    source_release(s);
}

/* Checks that a file gets each field its pod has a value for, from the first
 * listed place that has one. The serial changes, so that records are encoded
 * again, only when a field value changes. */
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

    /* With no fields configured, nothing is resolved, even with a pod
     * cache. */
    uint64_t serial = s->serial;
    source_resolve_fields(s, nullptr, nullptr, 0, 1);
    source_resolve_fields(s, &m, nullptr, 0, 1);
    CHECK(s->fields == nullptr);
    CHECK_U64(s->serial, serial);

    source_resolve_fields(s, &m, FIELDS, _Countof(FIELDS), 1);
    CHECK_U64(s->field_count, 3);
    CHECK_STR(field_of(s, "version"), "1.4.2");   /* the second listed label */
    CHECK_STR(field_of(s, "commit"), "9f3c2ab");  /* the annotation, not the label of that name */
    CHECK_STR(field_of(s, "team"), "payments");   /* no label, so the annotation */
    CHECK_STR(field_of(s, "tea"), "(none)");
    CHECK(s->serial != serial);
    serial = s->serial;

    /* source_field_at() returns the fields in configuration order. */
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

    /* The generation has not moved, so the cache is not read. */
    f.vals[0] = "changed-underneath";
    source_resolve_fields(s, &m, FIELDS, _Countof(FIELDS), 1);
    CHECK_STR(field_of(s, "version"), "1.4.2");
    CHECK_U64(s->serial, serial);

    /* Another pod changed. The cache is read, the values are the same, and
     * the serial does not change. */
    f.vals[0]    = "1.4.2";
    f.generation = 2;
    source_resolve_fields(s, &m, FIELDS, _Countof(FIELDS), 1);
    CHECK_U64(s->serial, serial);

    /* A label wins over an annotation, and the first label over the second.
     * An empty value counts as missing. */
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

    /* A pod unknown to the cache keeps its fields. It is not treated as a
     * pod without labels. */
    f.known      = false;
    f.count      = 0;
    f.generation = 4;
    source_resolve_fields(s, &m, FIELDS, _Countof(FIELDS), 1);
    CHECK_STR(field_of(s, "version"), "2.0.0");
    CHECK_U64(s->serial, serial);

    /* A pod that the cache knows and that has lost its labels loses its
     * fields. */
    f.known      = true;
    f.generation = 5;
    source_resolve_fields(s, &m, FIELDS, _Countof(FIELDS), 1);
    CHECK(s->fields == nullptr);
    CHECK_U64(s->field_count, 0);
    CHECK(s->serial != serial);

    source_release(s);
}

/* Checks that an open file picks up a reload that configures other fields,
 * or none, even when the pod cache's generation has not changed. */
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

/* Checks that field values are cleaned. A label value is a few plain
 * characters, but an annotation can hold anything, and the value goes on
 * every record of the pod. So at most 256 bytes are kept, cut between
 * characters. Invalid UTF-8, control characters and U+FFFD become
 * underscores, because a destination rejects a whole push for one of
 * them. */
static void test_pod_field_values_are_made_safe(void)
{
    source *s = make_source(8);

    /* 254 bytes, then a 3-byte character that crosses the 256-byte
     * limit. */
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

/* Checks that metric label values are never empty. To a dashboard, a pod
 * without an application label and a pod the cache has never seen are the
 * same, so both get "unknown".
 *
 * The harder case is a label that is present but empty. Records keep the
 * empty value on purpose, because a workload that sets app="" means it. But
 * Prometheus drops an empty label instead of storing it, so an empty value
 * would change the label set of the series without notice. */
static void test_label_values_never_empty(void)
{
    source     *s = make_source(8);
    const char *v[SOURCE_LABEL_COUNT];

    source_label_values(s, v);
    CHECK_STR(v[0], "default");
    CHECK_STR(v[2], "app");
    CHECK_STR(v[3], "unknown"); /* never resolved */

    CHECK(source_set_workload(s, WL_APP, ""));
    CHECK_STR(s->workload[WL_APP], ""); /* records keep the empty value */
    source_label_values(s, v);
    CHECK_STR(v[3], "unknown"); /* metrics cannot */

    CHECK(source_set_workload(s, WL_APP, "checkout"));
    source_label_values(s, v);
    CHECK_STR(v[3], "checkout");

    source_release(s);
}

/* --- seeking, which is how a source handles a truncation --- */

/* Checks that a seek resets all line assembly state. A seek starts new file
 * content, so all state that describes a position in the old content is
 * cleared.
 *
 * `skipping` is easy to miss. It means "discard the rest of a line longer
 * than max_line_bytes, up to the next newline". After a truncation that line
 * no longer exists. If `skipping` stayed set, the first real line of the new
 * content would be discarded without notice, because a skipped tail is not
 * counted anywhere. */
static void test_seek_resets_line_assembly(void)
{
    source *s = make_source(8);

    s->skipping = true;
    CHECK_U64(buf_puts(&s->pending, "half a line"), 0);
    CHECK_U64(buf_puts(&s->partial[0], "half a CRI record"), 0);
    CHECK_U64(buf_puts(&s->partial[1], "the other stream's half"), 0);
    s->partial_active[0] = true;
    s->partial_active[1] = true;
    CHECK_U64(buf_puts(&s->joined, "half a stack trace"), 0);
    s->join_active = true;
    s->join_lines  = 3;

    source_seek(s, 0);

    CHECK(!s->skipping);
    CHECK_U64(s->pending.len, 0);
    CHECK_U64(s->partial[0].len, 0);
    CHECK_U64(s->partial[1].len, 0);
    CHECK(!s->partial_active[0]);
    CHECK(!s->partial_active[1]);
    CHECK_U64(s->joined.len, 0);
    CHECK(!s->join_active);
    CHECK_U64(s->join_lines, 0);
    CHECK_U64(s->read_offset, 0);

    source_release(s);
}

/* Checks that two records at the same offset of the same file, before and
 * after a truncation, get different stamps. The same record read again, in
 * any run, must get the same stamp.
 *
 * Elasticsearch's _id and Cloud Logging's insertId are built from the file's
 * inode, the record's end offset and the stamp. A container that truncates its
 * own log in place (logrotate copytruncate, a test fixture, an application
 * that reopens with O_TRUNC) produces offset 42 twice with different content.
 * Without the stamp, the sink would drop the second record as a copy of the
 * first. The stamp comes from the runtime's timestamp on the line, and the
 * line after the truncation was written later. */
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
    CHECK_U64(before->end_offset, 42);

    source_seek(s, 0);

    CHECK(source_track(s, 42, &seq));
    record_spec spec2 = { .src        = s,
                          .seq        = seq,
                          .end_offset = 42,
                          .ts_ns      = 7, /* the time in the line, unchanged */
                          .stamp_ns   = 1000000002,
                          .msg        = "after",
                          .msg_len    = 5 };
    record     *after = record_new(&spec2);
    CHECK(after != nullptr);
    if (after) {
        CHECK_U64(after->end_offset, before->end_offset);
        CHECK(after->stamp != before->stamp);
        record_release(after);
    }

    /* The first record read again, as in a replay, gets the same stamp. */
    CHECK(source_track(s, 42, &seq));
    spec.seq     = seq;
    record *again = record_new(&spec);
    CHECK(again != nullptr);
    if (again) {
        CHECK_U64(again->stamp, before->stamp);
        record_release(again);
    }
    /* Without a runtime timestamp, the stamp comes from ts_ns. */
    CHECK(source_track(s, 50, &seq));
    record_spec spec3 = { .src = s, .seq = seq, .end_offset = 50, .ts_ns = 7, .msg = "x",
                          .msg_len = 1 };
    record     *own   = record_new(&spec3);
    CHECK(own != nullptr);
    if (own) {
        CHECK_U64(own->stamp, record_stamp(7));
        CHECK(own->stamp != before->stamp);
        record_release(own);
    }
    record_release(before);
    source_release(s);
}

/* Checks that a record keeps the end offset it was created with. The offset
 * is not read later from a ring slot, which a seek reuses. */
static void test_record_keeps_its_own_offset(void)
{
    source  *s = make_source(8);
    uint64_t a, b;

    CHECK(source_track(s, 10, &a));
    CHECK(source_track(s, 20, &b));

    record_spec sa = { .src = s, .seq = a, .end_offset = 10, .ts_ns = 1, .msg = "a",
                       .msg_len = 1 };
    record_spec sb = { .src = s, .seq = b, .end_offset = 20, .ts_ns = 2, .msg = "b",
                       .msg_len = 1 };
    record     *ra = record_new(&sa);
    record     *rb = record_new(&sb);
    CHECK(ra != nullptr);
    CHECK(rb != nullptr);

    if (ra && rb) {
        /* A truncation after both records were read. */
        source_seek(s, 0);
        CHECK_U64(ra->end_offset, 10);
        CHECK_U64(rb->end_offset, 20);
    }
    if (ra)
        record_release(ra);
    if (rb)
        record_release(rb);
    source_release(s);
}

/* Checks the fields stored in a record, as a length-prefixed blob after the
 * message. The iterator must return exactly the fields given, in order. The
 * live record count and bytes must return to their earlier values when the
 * record is freed. */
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
    CHECK(record_live_count() == count_before + 1);
    CHECK(record_live_bytes() > bytes_before);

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

/* Checks the name of every severity, and the three numeric scales that
 * applications write: syslog 0-7, bunyan 10-60 and Cloud Logging 100-800. */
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
    /* 600 (CRITICAL) and 700 (ALERT) map to the same level as those
     * words. */
    CHECK(log_severity_parse("600", 3, &v) && v == LOG_SEV_FATAL);
    CHECK(log_severity_parse("700", 3, &v) && v == LOG_SEV_FATAL);
    CHECK(log_severity_parse("800", 3, &v) && v == LOG_SEV_FATAL);
    CHECK(!log_severity_parse("99", 2, &v));
    CHECK(log_severity_parse("999999", 6, &v) && v == LOG_SEV_FATAL); /* no upper bound */
    CHECK(!log_severity_parse("9999999", 7, &v)); /* too many digits */
    CHECK(!log_severity_parse("12a", 3, &v));
}

/* Checks every word in the severity table, in lower and upper case, and
 * inputs that must not match. The lookup is indexed by the lowercased first
 * letter. A word filed under the wrong letter would not be recognized, and
 * nothing would report it, because an unknown severity is not an error. The
 * record would just reach the sink without a level. Only a test of every
 * word catches that. */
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

        /* Upper case, which is how most logs write them. */
        char up[32];
        CHECK(n < sizeof(up));
        for (size_t j = 0; j < n; j++)
            up[j] = (char)toupper((unsigned char)w[j]);
        CHECK(log_severity_parse(up, n, &v) && v == WORDS[i].sev);

        /* Leading and trailing blanks are trimmed, and a slog offset such as
         * "+3" keeps the word's level. */
        char pad[40];
        int  m = snprintf(pad, sizeof(pad), "  %s\t", w);
        CHECK(m > 0 && (size_t)m < sizeof(pad));
        CHECK(log_severity_parse(pad, (size_t)m, &v) && v == WORDS[i].sev);

        m = snprintf(pad, sizeof(pad), "%s+3", w);
        CHECK(m > 0 && (size_t)m < sizeof(pad));
        CHECK(log_severity_parse(pad, (size_t)m, &v) && v == WORDS[i].sev);

        /* The word with an extra character does not match. It would match if
         * the comparison ignored the length. */
        char longer[40];
        m = snprintf(longer, sizeof(longer), "%sx", w);
        CHECK(m > 0 && (size_t)m < sizeof(longer));
        CHECK(!log_severity_parse(longer, (size_t)m, &v));
    }

    log_severity v;
    CHECK(!log_severity_parse("", 0, &v));
    CHECK(!log_severity_parse("   ", 3, &v));
    CHECK(!log_severity_parse("nope", 4, &v));
    CHECK(!log_severity_parse("_info", 5, &v)); /* no word starts with '_' */
    CHECK(!log_severity_parse("zebra", 5, &v)); /* or with 'z' */
    /* "error" and "emerg" have the same first letter and length. Only the
     * string comparison tells them apart. */
    CHECK(log_severity_parse("error", 5, &v) && v == LOG_SEV_ERROR);
    CHECK(log_severity_parse("emerg", 5, &v) && v == LOG_SEV_FATAL);

    /* Words that are prefixes of other words. Only the length tells them
     * apart, and a mistake would go unnoticed, because both results are valid
     * severities. */
    CHECK(log_severity_parse("fine", 4, &v) && v == LOG_SEV_DEBUG);
    CHECK(log_severity_parse("finest", 6, &v) && v == LOG_SEV_TRACE);
    CHECK(log_severity_parse("err", 3, &v) && v == LOG_SEV_ERROR);
    CHECK(log_severity_parse("crit", 4, &v) && v == LOG_SEV_FATAL);
    CHECK(log_severity_parse("critical", 8, &v) && v == LOG_SEV_FATAL);
    CHECK(log_severity_parse("warn", 4, &v) && v == LOG_SEV_WARN);
    CHECK(log_severity_parse("warning", 7, &v) && v == LOG_SEV_WARN);
}

/* Checks the per-file table of metric series. A file's lines are counted in
 * series with the file's labels. While the file is active, it keeps the
 * series numbers in a table. The table must always return the series that a
 * lookup by labels would find: after the labels change, after source_rest()
 * freed the table, and after the registry was emptied. */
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
    CHECK(a->series == nullptr); /* no table before the first count */

    const char *labels[SOURCE_LABEL_COUNT];
    source_label_values(a, labels);
    metric *by_labels = metrics_seriesv(lines, labels, SOURCE_LABEL_COUNT);
    CHECK(by_labels != nullptr);

    /* The first call looks the series up by labels, and the second uses the
     * stored number. Both return the same series. */
    CHECK(source_metric(a, 0, lines, nullptr, 0) == by_labels);
    CHECK(a->series != nullptr);
    CHECK_U64(a->series[0], metric_number(by_labels));
    CHECK(source_metric(a, 0, lines, nullptr, 0) == by_labels);

    /* A family with an extra label before the file's labels. */
    const char *reason[] = { "too_noisy" };
    const char *all[5]   = { "too_noisy", labels[0], labels[1], labels[2], labels[3] };
    metric     *drop     = metrics_seriesv(drops, all, 5);
    CHECK(source_metric(a, 9, drops, reason, 1) == drop);
    CHECK(source_metric(a, 9, drops, reason, 1) == drop);
    CHECK(drop != by_labels);

    /* The labels change. The stored numbers were for the old labels. */
    CHECK(source_set_workload(a, WL_APP, "billing"));
    source_label_values(a, labels);
    metric *relabelled = metrics_seriesv(lines, labels, SOURCE_LABEL_COUNT);
    CHECK(relabelled != by_labels);
    CHECK(source_metric(a, 0, lines, nullptr, 0) == relabelled);
    CHECK(source_metric(a, 0, lines, nullptr, 0) == relabelled);

    /* Two source_rest() calls free the table. The next line finds its series
     * again by labels. */
    source_rest(a);
    source_rest(a);
    CHECK(a->series == nullptr);
    CHECK(source_metric(a, 0, lines, nullptr, 0) == relabelled);
    CHECK(a->series != nullptr);

    /* The registry is emptied and filled again, with another family first,
     * so that the old series numbers now belong to other series. */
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

    /* A series that cannot be created is not looked up again on every line.
     * The slot is set to SOURCE_SERIES_NONE and keeps that value. */
    CHECK(source_metric(a, 3, nullptr, nullptr, 0) == nullptr);
    CHECK_U64(a->series[3], SOURCE_SERIES_NONE);
    CHECK(source_metric(a, 3, lines, nullptr, 0) == nullptr);

    source_release(a);
    metrics_reset();
}

/* Checks source_series_claim(). The tailer and the pipeline both count a
 * file's lines, and each creates all its series when the file's first line
 * arrives. The claim returns true once per caller and label set. It returns
 * true again when the labels change, but not when the table is freed and
 * made again. */
static void test_series_are_claimed_once_per_labels(void)
{
    metrics_reset();
    source *a = make_source(8);
    CHECK(a != nullptr);
    if (!a)
        return;

    CHECK(source_series_claim(a, 0));
    CHECK(!source_series_claim(a, 0));
    CHECK(source_series_claim(a, 1)); /* the pipeline has its own claim */
    CHECK(!source_series_claim(a, 1));

    source_rest(a);
    source_rest(a);
    CHECK(!source_series_claim(a, 0));

    CHECK(source_set_workload(a, WL_APP, "billing"));
    CHECK(source_series_claim(a, 0));
    CHECK(!source_series_claim(a, 0));

    metrics_reset();
    CHECK(source_series_claim(a, 0)); /* true again after metrics_reset() */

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
    test_run("source/ring-decays-after-a-burst", test_ring_decays_after_a_burst);
    test_run("source/series-remembered-per-file", test_series_are_remembered_per_file);
    test_run("source/series-claimed-once-per-labels", test_series_are_claimed_once_per_labels);
    test_run("source/ring-rests-when-the-file-goes-quiet",
             test_ring_rests_when_the_file_goes_quiet);
    test_run("source/late-ack-harmless", test_late_ack_is_harmless);
    test_run("source/seek-discards-inflight", test_seek_discards_inflight);
    test_run("record/release-acks", test_record_release_acks);
    test_run("record/keeps-source-alive", test_record_keeps_source_alive);
    test_run("record/accounting", test_record_accounting);
    test_run("record/cache", test_record_cache_keeps_blocks_for_the_next);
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
    test_run("record/severity-names-numbers", test_severity_names_and_numbers);
    test_run("record/severity-vocabulary", test_severity_vocabulary);
}
