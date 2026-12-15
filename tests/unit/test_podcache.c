/* The pod cache, on its own.
 *
 * It used to live inside k8s.c and was only ever exercised through a stub
 * apiserver in the integration suite, which is a slow and indirect way to ask
 * questions about a hash table. Now that two transports fill it, the answers
 * it gives are worth pinning here -- especially the three that fail silently:
 * a generation counter that moves when nothing changed, a "not yet" that reads
 * as "no", and an older update overwriting a newer one.
 */
#include <stdio.h>
#include <string.h>

#include "memstat.h"
#include "metrics.h"
#include "podcache.h"
#include "suites.h"
#include "test.h"

/* Builds a pod object the way both transports deliver one. */
static json_value *pod(arena *a, const char *uid, const char *ns, const char *name, const char *rv,
                       const char *labels, const char *node, const char *ip)
{
    buf b = BUF_INIT;
    MUST_OK(buf_printf(&b, "{\"metadata\":{\"uid\":\"%s\",\"namespace\":\"%s\",\"name\":\"%s\"", uid,
                       ns, name));
    if (rv)
        MUST_OK(buf_printf(&b, ",\"resourceVersion\":\"%s\"", rv));
    if (labels)
        MUST_OK(buf_printf(&b, ",\"labels\":%s", labels));
    MUST_OK(buf_puts(&b, "}"));
    if (node)
        MUST_OK(buf_printf(&b, ",\"spec\":{\"nodeName\":\"%s\"}", node));
    if (ip)
        MUST_OK(buf_printf(&b, ",\"status\":{\"podIP\":\"%s\"}", ip));
    MUST_OK(buf_puts(&b, "}"));

    /* The parser borrows from its input, so the text has to outlive the value
     * -- put it in the same arena. */
    char *text = arena_calloc(a, b.len);
    memcpy(text, b.p, b.len);
    size_t len = b.len;
    buf_free(&b);
    return json_parse_object(a, text, len);
}

#define UUID_A "1f2e3d4c-5b6a-7890-abcd-ef0123456789"
#define UUID_B "2a3b4c5d-6e7f-8091-a2b3-c4d5e6f70812"
#define UUID_C "3c4d5e6f-7081-92a3-b4c5-d6e7f8091a2b"
#define UUID_D "4d5e6f70-8192-a3b4-c5d6-e7f8091a2b3c"
/* Thirty-two hex digits and no dashes: what the kubelet names a static pod's
 * directory with, and never a UID the apiserver issued. */
#define HASH_A "0123456789abcdef0123456789abcdef"

static podcache *fresh(bool track_node)
{
    podcache_config cfg = { .max_labels_per_pod = 8, .max_pods = 16, .track_node = track_node };
    return podcache_new(&cfg);
}

static pod_identity id_of(const char *ns, const char *name, const char *uid)
{
    return (pod_identity){ .namespace_ = (char *)ns, .pod = (char *)name, .pod_uid = (char *)uid };
}

/* Until a complete snapshot has been seen, every pod is "not yet" rather than
 * "no". That is the whole reason a filter defers instead of guessing, and it
 * is one boolean away from silently collecting nothing for ever. */
static void test_not_yet_is_not_no(void)
{
    arena a;
    arena_init(&a, 8192);
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (!pc)
        return;

    pod_meta m;
    podcache_pod_meta(pc, &m);
    pod_identity id = id_of("prod", "api-0", UUID_A);

    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "api-0", "1", "{\"app\":\"checkout\"}", nullptr,
                               nullptr)));

    /* In the cache, but nothing has said the picture is complete. */
    CHECK(!m.known(m.ud, &id));

    podcache_set_synced(pc, true);
    CHECK(m.known(m.ud, &id));
    CHECK_STR(m.label(m.ud, &id, "app"), "checkout");
    CHECK(m.label(m.ud, &id, "absent") == nullptr);

    podcache_free(pc);
    arena_free(&a);
}

/* A decoded \u0000 inside a label value would desynchronise the
 * NUL-delimited blob every later pair lives in. Truncated at the NUL
 * instead: the walk and the store stay in agreement and the neighbours keep
 * their values. */
static void test_embedded_nul_cannot_shift_the_blob(void)
{
    arena a;
    arena_init(&a, 8192);
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (!pc)
        return;

    pod_meta m;
    podcache_pod_meta(pc, &m);
    pod_identity id = id_of("prod", "api-0", UUID_A);

    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "api-0", "1",
                               "{\"a\":\"x\\u0000y\",\"b\":\"ok\"}", nullptr, nullptr)));
    podcache_set_synced(pc, true);

    CHECK_STR(m.label(m.ud, &id, "b"), "ok");
    CHECK_STR(m.label(m.ud, &id, "a"), "x");

    podcache_free(pc);
    arena_free(&a);
}

/* Four memos across the agent key off the generation counter, so it moving
 * when nothing it holds has changed makes every open file re-resolve its
 * labels for the same answer. The apiserver sends MODIFIED for every status
 * change, which is most of what it sends. */
static void test_generation_moves_only_on_change(void)
{
    arena a;
    arena_init(&a, 8192);
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    pod_meta m;
    podcache_pod_meta(pc, &m);

    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "api-0", "1", "{\"app\":\"checkout\"}", nullptr,
                               nullptr)));
    uint32_t g1 = m.generation(m.ud);

    /* The same pod again, newer resourceVersion, nothing we store different. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "api-0", "2", "{\"app\":\"checkout\"}", nullptr,
                               nullptr)));
    CHECK_U64(m.generation(m.ud), g1);

    /* A label actually changes. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "api-0", "3", "{\"app\":\"basket\"}", nullptr,
                               nullptr)));
    CHECK(m.generation(m.ud) != g1);

    /* Being synced is a change: every pod the cache does not hold goes from
     * unknown to absent. Saying so again is not. */
    uint32_t g2 = m.generation(m.ud);
    podcache_set_synced(pc, true);
    uint32_t g3 = m.generation(m.ud);
    CHECK(g3 != g2);
    podcache_set_synced(pc, true);
    CHECK_U64(m.generation(m.ud), g3);

    podcache_free(pc);
    arena_free(&a);
}

/* Two control-plane replicas are not at the same point in the apiserver's
 * stream, so a reconnect can be handed something older than what is held.
 * Applying it walks a label backwards, and a label that trips an exclude rule
 * retires a source that watcher.c will not revive. */
static void test_older_update_is_ignored(void)
{
    arena a;
    arena_init(&a, 8192);
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    podcache_set_synced(pc, true);
    pod_meta m;
    podcache_pod_meta(pc, &m);
    pod_identity id = id_of("prod", "api-0", UUID_A);

    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "api-0", "100", "{\"app\":\"basket\"}", nullptr,
                               nullptr)));
    CHECK_STR(m.label(m.ud, &id, "app"), "basket");

    /* From a replica that is behind. Accepted as a call -- it is evidence the
     * pod exists -- but it must not rewrite anything. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "api-0", "90", "{\"app\":\"checkout\"}", nullptr,
                               nullptr)));
    CHECK_STR(m.label(m.ud, &id, "app"), "basket");

    /* Newer is applied. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "api-0", "110", "{\"app\":\"checkout\"}", nullptr,
                               nullptr)));
    CHECK_STR(m.label(m.ud, &id, "app"), "checkout");

    podcache_free(pc);
    arena_free(&a);
}

/* The other half of the same rule. A snapshot from a replica that has not
 * caught up is silent about pods it has not seen, and silence from something
 * behind us is not evidence of deletion. */
static void test_sweep_keeps_what_the_snapshot_could_not_know(void)
{
    arena a;
    arena_init(&a, 8192);
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    podcache_set_synced(pc, true);
    pod_meta m;
    podcache_pod_meta(pc, &m);

    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "old", "50", nullptr, nullptr, nullptr)));
    CHECK(podcache_put(pc, pod(&a, HASH_A, "prod", "new", "150", nullptr, nullptr, nullptr)));
    CHECK_U64(podcache_count(pc), 2);

    /* A snapshot that mentions neither, from a source that had read as far as
     * 100. "old" predates that and really is gone; "new" does not, and its
     * absence says nothing. */
    podcache_mark_unseen(pc);
    CHECK_U64(podcache_sweep(pc, 100), 1);
    CHECK_U64(podcache_count(pc), 1);

    pod_identity gone = id_of("prod", "old", UUID_A);
    CHECK(!m.known(m.ud, &gone));

    /* An authoritative snapshot -- a LIST straight from the apiserver -- takes
     * everything with it. */
    podcache_mark_unseen(pc);
    CHECK_U64(podcache_sweep(pc, UINT64_MAX), 1);
    CHECK_U64(podcache_count(pc), 0);

    podcache_free(pc);
    arena_free(&a);
}

/* Every pod in a node's own control plane is a static pod, whose log directory
 * carries the kubelet's manifest hash rather than the mirror pod's UID. A
 * UID-only lookup finds none of them. */
static void test_static_pod_falls_back_to_name(void)
{
    arena a;
    arena_init(&a, 8192);
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    podcache_set_synced(pc, true);
    pod_meta m;
    podcache_pod_meta(pc, &m);

    /* The apiserver gave the mirror pod a UID of its own, which the directory
     * knows nothing about. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "kube-system", "etcd-node1", "1",
                               "{\"component\":\"etcd\"}", nullptr, nullptr)));

    pod_identity by_hash = id_of("kube-system", "etcd-node1", HASH_A);
    CHECK(m.known(m.ud, &by_hash));
    CHECK_STR(m.label(m.ud, &by_hash, "component"), "etcd");

    /* And the fallback is only for that case: a directory carrying a real UID
     * that is not in the cache is a pod we have not been told about -- most
     * often one just deleted, still draining. Answering with whatever holds
     * the name now would hand one workload's lines to another, and a
     * StatefulSet reuses names on every rollout. */
    pod_identity other_uid = id_of("kube-system", "etcd-node1",
                                   "99999999-9999-9999-9999-999999999999");
    CHECK(!m.known(m.ud, &other_uid));

    podcache_free(pc);
    arena_free(&a);
}

/* The control plane's two extra indexes: which pods a node has, and which node
 * an address belongs to. The second is how a subscriber's node is established
 * from its connection rather than from what it claims. */
static void test_node_and_address_indexes(void)
{
    arena a;
    arena_init(&a, 8192);
    podcache *pc = fresh(true);
    CHECK(pc != nullptr);
    if (!pc)
        return;

    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "api-0", "1", nullptr, "node-a", "10.0.0.1")));
    CHECK(podcache_put(pc, pod(&a, HASH_A, "prod", "api-1", "2", nullptr, "node-b", "10.0.0.2")));

    CHECK_STR(podcache_node_of_ip(pc, "10.0.0.1", nullptr), "node-a");
    CHECK_STR(podcache_node_of_ip(pc, "10.0.0.2", nullptr), "node-b");
    CHECK(podcache_node_of_ip(pc, "10.0.0.9", nullptr) == nullptr);

    unsigned on_a = 0;
    for (const pod_entry *e = podcache_node_first(pc, "node-a"); e; e = e->next_by_node)
        if (e->node && strcmp(e->node, "node-a") == 0)
            on_a++;
    CHECK_U64(on_a, 1);
    CHECK(podcache_node_first(pc, "node-none") == nullptr);

    podcache_free(pc);
    arena_free(&a);
}

/* A pod that has ended still carries its address, for as long as the object
 * is kept, and the network gives that address to the next pod that asks.
 * The index answers for the one that is using it: a subscriber connecting
 * from 10.0.0.1 is on the node of the pod that has the address now, however
 * the two happen to be chained. */
#define ENDED(ip, phase) ip "\",\"phase\":\"" phase

static void test_an_ended_pod_gives_up_its_address(void)
{
    arena a;
    arena_init(&a, 8192);

    /* Both orders: which of two entries a chain reaches first is an accident
     * of insertion, and the answer must not be. */
    for (int order = 0; order < 2; order++) {
        podcache *pc = fresh(true);
        CHECK(pc != nullptr);
        if (!pc)
            return;
        json_value *done = pod(&a, UUID_A, "batch", "job-1-abcde", "1", nullptr, "node-a",
                               ENDED("10.0.0.1", "Succeeded"));
        json_value *live = pod(&a, HASH_A, "logagent", "agent-xyz", "2", nullptr, "node-b",
                               "10.0.0.1");
        CHECK(podcache_put(pc, order ? live : done));
        CHECK(podcache_put(pc, order ? done : live));
        CHECK_STR(podcache_node_of_ip(pc, "10.0.0.1", nullptr), "node-b");
        podcache_free(pc);
    }

    /* A pod that ends while it is in the cache lets go of the address then,
     * and a failed one the same as one that finished. */
    podcache *pc = fresh(true);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    CHECK(podcache_put(pc, pod(&a, UUID_A, "batch", "job-2-fghij", "1", nullptr, "node-a",
                               "10.0.0.7")));
    CHECK_STR(podcache_node_of_ip(pc, "10.0.0.7", nullptr), "node-a");
    CHECK(podcache_put(pc, pod(&a, UUID_A, "batch", "job-2-fghij", "2", nullptr, "node-a",
                               ENDED("10.0.0.7", "Failed"))));
    CHECK(podcache_node_of_ip(pc, "10.0.0.7", nullptr) == nullptr);
    /* It is still the node's pod: only the address went. */
    CHECK(podcache_node_first(pc, "node-a") != nullptr);

    podcache_free(pc);
    arena_free(&a);
}

/* Two live pods holding one address -- one on a node that went down, which
 * keeps it until the object is deleted, and one the network gave it to
 * since -- are told apart by the node the subscriber names, whichever the
 * chain reaches first. */
static void test_a_shared_address_is_settled_by_the_named_node(void)
{
    arena a;
    arena_init(&a, 8192);
    for (int order = 0; order < 2; order++) {
        podcache *pc = fresh(true);
        CHECK(pc != nullptr);
        if (!pc)
            return;
        json_value *gone = pod(&a, UUID_A, "prod", "web-0", "1", nullptr, "node-a", "10.0.0.1");
        json_value *here = pod(&a, HASH_A, "logagent", "agent-xyz", "2", nullptr, "node-b",
                               "10.0.0.1");
        CHECK(podcache_put(pc, order ? here : gone));
        CHECK(podcache_put(pc, order ? gone : here));
        CHECK_STR(podcache_node_of_ip(pc, "10.0.0.1", "node-b"), "node-b");
        CHECK_STR(podcache_node_of_ip(pc, "10.0.0.1", "node-a"), "node-a");
        const char *other = podcache_node_of_ip(pc, "10.0.0.1", "node-c");
        CHECK(other && (strcmp(other, "node-a") == 0 || strcmp(other, "node-b") == 0));
        CHECK(podcache_node_of_ip(pc, "10.0.0.9", "node-b") == nullptr);
        podcache_free(pc);
    }
    arena_free(&a);
}

/* An agent's cache does not track nodes, and must not pretend to. */
static void test_node_index_is_off_by_default(void)
{
    arena a;
    arena_init(&a, 8192);
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "api-0", "1", nullptr, "node-a", "10.0.0.1")));
    CHECK(podcache_node_of_ip(pc, "10.0.0.1", nullptr) == nullptr);
    CHECK(podcache_node_first(pc, "node-a") == nullptr);
    podcache_free(pc);
    arena_free(&a);
}

/* A node cannot hold this many pods; something is wrong upstream and growing
 * without bound is not the answer. Existing pods still update. */
/* What the cache counted in a family of its own: a reason, or nullptr for an
 * unlabelled family. */
static uint64_t counted(const char *family, const char *reason)
{
    return metric_get(metrics_series(
        metrics_define(family, METRIC_COUNTER, "", reason ? "reason" : nullptr), reason));
}

static void test_full_cache_refuses_new_pods(void)
{
    metrics_reset();
    arena a;
    arena_init(&a, 1 << 16);
    podcache_config cfg = { .max_labels_per_pod = 8, .max_pods = 2 };
    podcache       *pc  = podcache_new(&cfg);
    CHECK(pc != nullptr);
    if (!pc)
        return;

    CHECK(podcache_put(pc, pod(&a, "uid-1", "prod", "a", "1", nullptr, nullptr, nullptr)));
    CHECK(podcache_put(pc, pod(&a, "uid-2", "prod", "b", "1", nullptr, nullptr, nullptr)));
    CHECK(!podcache_put(pc, pod(&a, "uid-3", "prod", "c", "1", nullptr, nullptr, nullptr)));
    CHECK_U64(podcache_count(pc), 2);
    CHECK_U64(counted("logagent_k8s_pods_refused_total", nullptr), 1);

    /* But one already there is not refused. */
    CHECK(podcache_put(pc, pod(&a, "uid-1", "prod", "a", "2", "{\"app\":\"x\"}", nullptr, nullptr)));
    CHECK_U64(podcache_count(pc), 2);
    CHECK_U64(counted("logagent_k8s_pods_refused_total", nullptr), 1);

    podcache_free(pc);
    arena_free(&a);
    metrics_reset();
}

/* What the agent says about a deleted pod's files, set by each case. */
static bool     g_read;
static unsigned g_asked;

static bool files_read(void *ud, const char *ns, const char *name, const char *uid)
{
    (void)ud;
    (void)ns;
    (void)name;
    (void)uid;
    g_asked++;
    return g_read;
}

static bool count_visit(void *ud, const pod_entry *e)
{
    (void)e;
    (*(unsigned *)ud)++;
    return true;
}

/* A deleted pod whose files are still read is kept, so that the last of its
 * lines are decided about as the rest were: it answers as it did, by its UID
 * and not by its name, it is not a pod any more as far as the count and the
 * walk go, and the generation does not move until it is let go -- at the
 * first deletion or sweep after nothing reads it. */
/* The pods the cache has no room for, now. */
static uint64_t refused_now(void)
{
    return metric_get(metrics_series(
        metrics_define("logagent_k8s_pods_refused", METRIC_GAUGE, "", nullptr), nullptr));
}

/* A pod the cache has no room for goes without its labels for as long as it
 * exists and the cache is full. The count of the refusal is a moment, and
 * one more each time the pod is offered again; the cache also says how many
 * pods are refused now: each of them once, however often it is offered,
 * until it is deleted or held after all. Room alone does not end it -- the
 * pod is unknown until it is offered again. */
static void test_a_refused_pod_is_refused_until_it_is_held_or_gone(void)
{
    metrics_reset();
    arena a;
    arena_init(&a, 1 << 16);
    podcache_config cfg = { .max_labels_per_pod = 8, .max_pods = 2 };
    podcache       *pc  = podcache_new(&cfg);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    CHECK_U64(refused_now(), 0);

    CHECK(podcache_put(pc, pod(&a, "uid-1", "prod", "a", "1", nullptr, nullptr, nullptr)));
    CHECK(podcache_put(pc, pod(&a, "uid-2", "prod", "b", "1", nullptr, nullptr, nullptr)));
    CHECK_U64(refused_now(), 0);
    CHECK(!podcache_put(pc, pod(&a, "uid-3", "prod", "c", "1", nullptr, nullptr, nullptr)));
    CHECK_U64(refused_now(), 1);

    /* Offered again, changed: refused and counted again, and still one pod. */
    CHECK(!podcache_put(pc, pod(&a, "uid-3", "prod", "c", "2", nullptr, nullptr, nullptr)));
    CHECK_U64(counted("logagent_k8s_pods_refused_total", nullptr), 2);
    CHECK_U64(refused_now(), 1);
    CHECK(!podcache_put(pc, pod(&a, "uid-4", "prod", "d", "1", nullptr, nullptr, nullptr)));
    CHECK_U64(refused_now(), 2);

    /* One that is held changes, and is no part of it. */
    CHECK(podcache_put(pc, pod(&a, "uid-1", "prod", "a", "2", nullptr, nullptr, nullptr)));
    CHECK_U64(refused_now(), 2);

    /* One of the two is deleted, never having been held. */
    podcache_remove(pc, "uid-4");
    CHECK_U64(refused_now(), 1);

    /* A pod that is held is deleted: there is room, and the refused one is as
     * unknown as it was. */
    podcache_remove(pc, "uid-1");
    CHECK_U64(podcache_count(pc), 1);
    CHECK_U64(refused_now(), 1);

    CHECK(podcache_put(pc, pod(&a, "uid-3", "prod", "c", "3", nullptr, nullptr, nullptr)));
    CHECK_U64(podcache_count(pc), 2);
    CHECK_U64(refused_now(), 0);

    podcache_free(pc);
    arena_free(&a);
}

/* A list is all the pods there are: a refused one it does not offer again
 * is gone, and one it does is refused still -- at no time less so while the
 * list is read. A snapshot from a source that is behind says nothing of a
 * pod newer than it had read to. */
static void test_a_list_settles_which_pods_are_refused(void)
{
    metrics_reset();
    arena a;
    arena_init(&a, 1 << 16);
    podcache_config cfg = { .max_labels_per_pod = 8, .max_pods = 2 };
    podcache       *pc  = podcache_new(&cfg);
    CHECK(pc != nullptr);
    if (!pc)
        return;

    CHECK(podcache_put(pc, pod(&a, "uid-1", "prod", "a", "1", nullptr, nullptr, nullptr)));
    CHECK(podcache_put(pc, pod(&a, "uid-2", "prod", "b", "1", nullptr, nullptr, nullptr)));
    CHECK(!podcache_put(pc, pod(&a, "uid-3", "prod", "c", "1", nullptr, nullptr, nullptr)));
    CHECK(!podcache_put(pc, pod(&a, "uid-4", "prod", "d", "1", nullptr, nullptr, nullptr)));
    CHECK_U64(refused_now(), 2);

    podcache_mark_unseen(pc);
    CHECK(podcache_put(pc, pod(&a, "uid-1", "prod", "a", "1", nullptr, nullptr, nullptr)));
    CHECK(podcache_put(pc, pod(&a, "uid-2", "prod", "b", "1", nullptr, nullptr, nullptr)));
    CHECK_U64(refused_now(), 2);
    CHECK(!podcache_put(pc, pod(&a, "uid-3", "prod", "c", "1", nullptr, nullptr, nullptr)));
    CHECK_U64(refused_now(), 2);
    (void)podcache_sweep(pc, UINT64_MAX);
    CHECK_U64(refused_now(), 1);

    /* uid-5 is newer than the snapshot's author had read to -- at the
     * version it was last offered at, not the first; uid-3 is not. */
    CHECK(!podcache_put(pc, pod(&a, "uid-5", "prod", "e", "50", nullptr, nullptr, nullptr)));
    CHECK(!podcache_put(pc, pod(&a, "uid-5", "prod", "e", "500", nullptr, nullptr, nullptr)));
    CHECK_U64(refused_now(), 2);
    podcache_mark_unseen(pc);
    CHECK(podcache_put(pc, pod(&a, "uid-1", "prod", "a", "1", nullptr, nullptr, nullptr)));
    CHECK(podcache_put(pc, pod(&a, "uid-2", "prod", "b", "1", nullptr, nullptr, nullptr)));
    (void)podcache_sweep(pc, 100);
    CHECK_U64(refused_now(), 1);

    podcache_mark_unseen(pc);
    CHECK(podcache_put(pc, pod(&a, "uid-1", "prod", "a", "1", nullptr, nullptr, nullptr)));
    CHECK(podcache_put(pc, pod(&a, "uid-2", "prod", "b", "1", nullptr, nullptr, nullptr)));
    (void)podcache_sweep(pc, UINT64_MAX);
    CHECK_U64(refused_now(), 0);
    CHECK_U64(podcache_count(pc), 2);

    /* One refused with no version to hold against a watermark goes with any
     * snapshot that does not offer it, as a held pod without one does. */
    CHECK(!podcache_put(pc, pod(&a, "uid-6", "prod", "f", nullptr, nullptr, nullptr, nullptr)));
    CHECK_U64(refused_now(), 1);
    podcache_mark_unseen(pc);
    CHECK(podcache_put(pc, pod(&a, "uid-1", "prod", "a", "1", nullptr, nullptr, nullptr)));
    CHECK(podcache_put(pc, pod(&a, "uid-2", "prod", "b", "1", nullptr, nullptr, nullptr)));
    (void)podcache_sweep(pc, 0);
    CHECK_U64(refused_now(), 0);

    podcache_free(pc);
    arena_free(&a);
}

/* More pods refused than the cache keeps a note of are still some: what it
 * says does not fall to nothing because it lost count. */
static void test_refused_pods_past_what_is_noted_are_still_said(void)
{
    metrics_reset();
    arena a;
    arena_init(&a, 1 << 22);
    podcache_config cfg = { .max_labels_per_pod = 8, .max_pods = 1 };
    podcache       *pc  = podcache_new(&cfg);
    CHECK(pc != nullptr);
    if (!pc)
        return;

    CHECK(podcache_put(pc, pod(&a, "uid-held", "prod", "a", "1", nullptr, nullptr, nullptr)));
    char uid[32];
    for (unsigned i = 0; i < PODCACHE_REFUSED_NOTED + 40; i++) {
        snprintf(uid, sizeof(uid), "uid-r%u", i);
        CHECK(!podcache_put(pc, pod(&a, uid, "prod", "r", "1", nullptr, nullptr, nullptr)));
    }
    CHECK(refused_now() >= PODCACHE_REFUSED_NOTED);

    /* Every one that was noted is deleted: the ones that were not are still
     * there, and still said. */
    for (unsigned i = 0; i < PODCACHE_REFUSED_NOTED; i++) {
        snprintf(uid, sizeof(uid), "uid-r%u", i);
        podcache_remove(pc, uid);
    }
    CHECK(refused_now() >= 1);

    /* A list without them is the end of it. */
    podcache_mark_unseen(pc);
    CHECK(podcache_put(pc, pod(&a, "uid-held", "prod", "a", "1", nullptr, nullptr, nullptr)));
    (void)podcache_sweep(pc, UINT64_MAX);
    CHECK_U64(refused_now(), 0);

    podcache_free(pc);
    arena_free(&a);
}

static void test_a_deleted_pod_is_kept_while_its_files_are_read(void)
{
    arena a;
    arena_init(&a, 8192);
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    podcache_set_synced(pc, true);
    podcache_set_in_use(pc, files_read, nullptr);
    pod_meta m;
    podcache_pod_meta(pc, &m);

    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "web-0", "5", "{\"app\":\"checkout\"}",
                               nullptr, nullptr)));
    pod_identity id = id_of("prod", "web-0", UUID_A);

    g_read  = true;
    g_asked = 0;
    uint32_t gen = m.generation(m.ud);
    podcache_remove(pc, UUID_A);
    CHECK(g_asked > 0);
    CHECK_U64(podcache_count(pc), 0);
    CHECK(m.known(m.ud, &id));
    CHECK_STR(m.label(m.ud, &id, "app"), "checkout");
    CHECK_U64(m.generation(m.ud), gen);

    /* Not by its name, which the next pod of a StatefulSet takes. */
    pod_identity by_name = id_of("prod", "web-0", HASH_A);
    CHECK(!m.known(m.ud, &by_name));
    unsigned visited = 0;
    podcache_walk(pc, count_visit, &visited);
    CHECK_U64(visited, 0);

    /* Deleted once: told again, or left out of a snapshot, it is not
     * deleted a second time. */
    podcache_remove(pc, UUID_A);
    podcache_mark_unseen(pc);
    CHECK_U64(podcache_sweep(pc, UINT64_MAX), 0);
    CHECK_U64(podcache_count(pc), 0);
    CHECK(m.known(m.ud, &id));
    CHECK_U64(m.generation(m.ud), gen);

    /* Its files are done with: the next deletion lets it go. */
    g_read = false;
    podcache_remove(pc, "some-other-uid");
    CHECK(!m.known(m.ud, &id));
    CHECK(m.generation(m.ud) != gen);

    /* And one nothing reads is not kept at all. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "web-1", "7", nullptr, nullptr, nullptr)));
    podcache_remove(pc, UUID_A);
    CHECK(!m.known(m.ud, &id));

    podcache_free(pc);
    arena_free(&a);
}

/* Put again after its deletion -- a control-plane replica that had not seen
 * it -- a pod is a pod again, findable by name and counted, as one put after
 * its removal always was. An older version than the one deleted is not. */
static void test_a_deleted_pod_put_again_is_a_pod_again(void)
{
    arena a;
    arena_init(&a, 8192);
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    podcache_set_synced(pc, true);
    podcache_set_in_use(pc, files_read, nullptr);
    pod_meta m;
    podcache_pod_meta(pc, &m);
    g_read = true;

    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "web-0", "5", "{\"app\":\"a\"}", nullptr,
                               nullptr)));
    podcache_remove(pc, UUID_A);
    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "web-0", "4", "{\"app\":\"old\"}", nullptr,
                               nullptr)));
    CHECK_U64(podcache_count(pc), 0);

    uint32_t gen = m.generation(m.ud);
    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "web-0", "5", "{\"app\":\"a\"}", nullptr,
                               nullptr)));
    CHECK_U64(podcache_count(pc), 1);
    CHECK(m.generation(m.ud) != gen);
    pod_identity by_name = id_of("prod", "web-0", HASH_A);
    CHECK(m.known(m.ud, &by_name));
    unsigned visited = 0;
    podcache_walk(pc, count_visit, &visited);
    CHECK_U64(visited, 1);

    /* And deleted again, with nothing reading it, it goes for good. */
    g_read = false;
    podcache_remove(pc, UUID_A);
    CHECK_U64(podcache_count(pc), 0);
    pod_identity id = id_of("prod", "web-0", UUID_A);
    CHECK(!m.known(m.ud, &id));

    podcache_free(pc);
    arena_free(&a);
}

/* At most as many deleted pods are kept as live ones are: past that the
 * longest deleted goes first. And with nobody left to ask, none is kept. */
static void test_deleted_pods_kept_have_a_ceiling(void)
{
    metrics_reset();
    arena a;
    arena_init(&a, 1 << 16);
    podcache *pc = fresh(false); /* sixteen */
    CHECK(pc != nullptr);
    if (!pc)
        return;
    podcache_set_synced(pc, true);
    podcache_set_in_use(pc, files_read, nullptr);
    pod_meta m;
    podcache_pod_meta(pc, &m);
    g_read = true;

    char uid[17][PODCACHE_UID_MAX];
    for (int i = 0; i < 17; i++) {
        snprintf(uid[i], sizeof(uid[i]), "uid-%02d", i);
        char name[16];
        snprintf(name, sizeof(name), "p-%02d", i);
        CHECK(podcache_put(pc, pod(&a, uid[i], "prod", name, "1", nullptr, nullptr, nullptr)));
        podcache_remove(pc, uid[i]);
    }
    for (int i = 0; i < 17; i++) {
        pod_identity id = id_of("prod", "x", uid[i]);
        CHECK(m.known(m.ud, &id) == (i > 0));
    }
    /* The one let go while its files were read is counted; the rest, let go
     * once nothing reads them, are not. */
    CHECK_U64(counted("logagent_k8s_pods_let_go_total", "deleted"), 1);

    podcache_set_in_use(pc, nullptr, nullptr);
    for (int i = 0; i < 17; i++) {
        pod_identity id = id_of("prod", "x", uid[i]);
        CHECK(!m.known(m.ud, &id));
    }
    podcache_remove(pc, "no-such-pod");
    CHECK_U64(counted("logagent_k8s_pods_let_go_total", "deleted"), 1);
    CHECK_U64(counted("logagent_k8s_pods_let_go_total", "ended"), 0);
    CHECK_U64(counted("logagent_k8s_pods_refused_total", nullptr), 0);

    podcache_free(pc);
    arena_free(&a);
    metrics_reset();
}

/* A pod object written out in full, for a case that needs annotations. */
static json_value *pod_text(arena *a, const char *text)
{
    size_t len  = strlen(text);
    char  *copy = arena_calloc(a, len + 1);
    memcpy(copy, text, len);
    return json_parse_object(a, copy, len);
}

/* An ended pod, as the apiserver lists it. */
static json_value *ended(arena *a, const char *uid, const char *name, const char *rv,
                         const char *phase)
{
    char text[512];
    snprintf(text, sizeof(text),
             "{\"metadata\":{\"uid\":\"%s\",\"namespace\":\"batch\",\"name\":\"%s\","
             "\"resourceVersion\":\"%s\",\"labels\":{\"app\":\"job\"}},"
             "\"status\":{\"phase\":\"%s\"}}",
             uid, name, rv, phase);
    return pod_text(a, text);
}

/* A pod that has ended stays in the apiserver until somebody deletes it -- a
 * finished Job's, for days -- and a node that runs many Jobs holds more of
 * those than of running pods. At the ceiling a running pod takes the place of
 * one that has ended, which is let go as a deleted pod is: kept by its UID
 * while its files are read. Counted like running pods they would fill the
 * cache, and a running pod past them would be refused its labels. */
static void test_ended_pods_do_not_take_the_places_of_live_ones(void)
{
    metrics_reset();
    arena a;
    arena_init(&a, 1 << 16);
    podcache *pc = fresh(false); /* sixteen */
    CHECK(pc != nullptr);
    if (!pc)
        return;
    podcache_set_synced(pc, true);
    podcache_set_in_use(pc, files_read, nullptr);
    pod_meta m;
    podcache_pod_meta(pc, &m);

    g_read = true;
    for (int i = 0; i < 16; i++) {
        char uid[16], name[16];
        snprintf(uid, sizeof(uid), "done-%02d", i);
        snprintf(name, sizeof(name), "job-%02d", i);
        CHECK(podcache_put(pc, ended(&a, uid, name, "1", i % 2 ? "Failed" : "Succeeded")));
    }
    CHECK_U64(podcache_count(pc), 16);

    /* Two running pods find room, and every ended pod still answers by its
     * UID: the two given up are kept while their files are read. */
    CHECK(podcache_put(pc, pod(&a, "live-1", "prod", "api-0", "1", "{\"app\":\"api\"}", nullptr,
                               nullptr)));
    CHECK(podcache_put(pc, pod(&a, "live-2", "prod", "api-1", "1", "{\"app\":\"api\"}", nullptr,
                               nullptr)));
    CHECK_U64(podcache_count(pc), 16);
    pod_identity live = id_of("prod", "api-0", "live-1");
    CHECK(m.known(m.ud, &live));
    pod_identity live2 = id_of("prod", "api-1", "live-2");
    CHECK(m.known(m.ud, &live2));
    unsigned answering = 0;
    for (int i = 0; i < 16; i++) {
        char uid[16], name[16];
        snprintf(uid, sizeof(uid), "done-%02d", i);
        snprintf(name, sizeof(name), "job-%02d", i);
        pod_identity done = id_of("batch", name, uid);
        answering += m.known(m.ud, &done);
    }
    CHECK_U64(answering, 16);
    CHECK_U64(counted("logagent_k8s_pods_let_go_total", "ended"), 2);
    CHECK_U64(counted("logagent_k8s_pods_refused_total", nullptr), 0);

    /* An ended pod past the ceiling is refused, as any pod is; the next word
     * about one given up does not bring it back in. */
    CHECK(!podcache_put(pc, ended(&a, "done-99", "job-99", "1", "Succeeded")));
    pod_identity late = id_of("batch", "job-99", "done-99");
    CHECK(!m.known(m.ud, &late));
    CHECK_U64(podcache_count(pc), 16);
    CHECK_U64(counted("logagent_k8s_pods_refused_total", nullptr), 1);

    /* A running pod that ends keeps its place until a running one needs it. */
    char text[512];
    snprintf(text, sizeof(text),
             "{\"metadata\":{\"uid\":\"live-1\",\"namespace\":\"prod\",\"name\":\"api-0\","
             "\"resourceVersion\":\"2\",\"labels\":{\"app\":\"api\"}},"
             "\"status\":{\"phase\":\"Failed\"}}");
    CHECK(podcache_put(pc, pod_text(&a, text)));
    CHECK(m.known(m.ud, &live));

    /* Once nothing reads them, the ones given up are let go; the ended pods
     * the cache holds stay until the apiserver says they are gone. */
    g_read = false;
    podcache_remove(pc, "no-such-pod");
    answering = 0;
    for (int i = 0; i < 16; i++) {
        char uid[16], name[16];
        snprintf(uid, sizeof(uid), "done-%02d", i);
        snprintf(name, sizeof(name), "job-%02d", i);
        pod_identity done = id_of("batch", name, uid);
        answering += m.known(m.ud, &done);
    }
    CHECK_U64(answering, 14);
    CHECK(m.known(m.ud, &live));
    CHECK_U64(counted("logagent_k8s_pods_let_go_total", "ended"), 2);
    CHECK_U64(counted("logagent_k8s_pods_let_go_total", "deleted"), 0);

    podcache_free(pc);
    arena_free(&a);
    metrics_reset();
}

/* Whether a container writes again: an agent closes the files of one that
 * does not once they are read, rather than holding them for as long as the
 * kubelet keeps them. A pod that has ended writes no more, and nor does a
 * container whose status says it has terminated -- an init container that
 * has run, or one between an exit and its next start, whose next instance
 * writes a file of its own. Only a status that says so is an end: a pod not
 * known, or recalled from what an agent wrote down without its status, is
 * not one. */
static void test_finished_is_said(void)
{
    metrics_reset();
    arena a;
    arena_init(&a, 1 << 16);
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    podcache_set_synced(pc, true);
    pod_meta m;
    podcache_pod_meta(pc, &m);
    CHECK(m.finished != nullptr);

    CHECK(podcache_put(pc, ended(&a, "done-1", "job-1", "1", "Succeeded")));
    CHECK(podcache_put(pc, ended(&a, "done-2", "job-2", "1", "Failed")));
    pod_identity ok   = id_of("batch", "job-1", "done-1");
    pod_identity bad  = id_of("batch", "job-2", "done-2");
    pod_identity none = id_of("batch", "job-3", "done-3");
    ok.container      = (char *)"main";
    CHECK(m.finished(m.ud, &ok, POD_INSTANCE_UNKNOWN));
    CHECK(m.finished(m.ud, &bad, POD_INSTANCE_UNKNOWN));
    CHECK(!m.finished(m.ud, &none, POD_INSTANCE_UNKNOWN));

    /* A running pod whose init container has run. */
    CHECK(podcache_put(
        pc, pod_text(&a, "{\"metadata\":{\"uid\":\"live-1\",\"namespace\":\"prod\",\"name\":"
                         "\"api-0\",\"resourceVersion\":\"1\"},\"status\":{\"phase\":\"Running\","
                         "\"initContainerStatuses\":[{\"name\":\"init\",\"state\":{\"terminated\":"
                         "{\"exitCode\":0}}}],\"containerStatuses\":[{\"name\":\"app\",\"state\":"
                         "{\"running\":{}}},{\"name\":\"proxy\",\"state\":{\"running\":{}}}]}}")));
    pod_identity init = id_of("prod", "api-0", "live-1");
    pod_identity app  = init;
    pod_identity whole = init;
    init.container    = (char *)"init";
    app.container     = (char *)"app";
    CHECK(m.finished(m.ud, &init, POD_INSTANCE_UNKNOWN));
    CHECK(!m.finished(m.ud, &app, POD_INSTANCE_UNKNOWN));
    CHECK(!m.finished(m.ud, &whole, POD_INSTANCE_UNKNOWN));

    /* The same again changes nothing anybody memoises. */
    uint32_t gen = m.generation(m.ud);
    CHECK(podcache_put(
        pc, pod_text(&a, "{\"metadata\":{\"uid\":\"live-1\",\"namespace\":\"prod\",\"name\":"
                         "\"api-0\",\"resourceVersion\":\"2\"},\"status\":{\"phase\":\"Running\","
                         "\"initContainerStatuses\":[{\"name\":\"init\",\"state\":{\"terminated\":"
                         "{\"exitCode\":0}}}],\"containerStatuses\":[{\"name\":\"app\",\"state\":"
                         "{\"running\":{}}},{\"name\":\"proxy\",\"state\":{\"running\":{}}}]}}")));
    CHECK_U64(m.generation(m.ud), gen);

    /* Its app exits: it says so, and the generation moves. Started again, it
     * is a container that writes. */
    CHECK(podcache_put(
        pc, pod_text(&a, "{\"metadata\":{\"uid\":\"live-1\",\"namespace\":\"prod\",\"name\":"
                         "\"api-0\",\"resourceVersion\":\"3\"},\"status\":{\"phase\":\"Running\","
                         "\"initContainerStatuses\":[{\"name\":\"init\",\"state\":{\"terminated\":"
                         "{}}}],\"containerStatuses\":[{\"name\":\"app\",\"state\":{\"terminated\":"
                         "{\"exitCode\":1}}}],\"ephemeralContainerStatuses\":[{\"name\":\"debug\","
                         "\"state\":{\"terminated\":{}}}]}}")));
    CHECK(m.generation(m.ud) != gen);
    pod_identity debug = init;
    debug.container    = (char *)"debug";
    CHECK(m.finished(m.ud, &app, POD_INSTANCE_UNKNOWN));
    CHECK(m.finished(m.ud, &init, POD_INSTANCE_UNKNOWN));
    CHECK(m.finished(m.ud, &debug, POD_INSTANCE_UNKNOWN));
    CHECK(podcache_put(
        pc, pod_text(&a, "{\"metadata\":{\"uid\":\"live-1\",\"namespace\":\"prod\",\"name\":"
                         "\"api-0\",\"resourceVersion\":\"4\"},\"status\":{\"phase\":\"Running\","
                         "\"containerStatuses\":[{\"name\":\"app\",\"state\":{\"running\":{}},"
                         "\"lastState\":{\"terminated\":{\"exitCode\":1}}}]}}")));
    CHECK(!m.finished(m.ud, &app, POD_INSTANCE_UNKNOWN));
    CHECK(!m.finished(m.ud, &init, POD_INSTANCE_UNKNOWN));

    /* A status that says the container terminated says it of the instance
     * its restartCount names, and not of the next, which the kubelet starts
     * before that status is read. */
    CHECK(podcache_put(
        pc, pod_text(&a, "{\"metadata\":{\"uid\":\"live-1\",\"namespace\":\"prod\",\"name\":"
                         "\"api-0\",\"resourceVersion\":\"5\"},\"status\":{\"phase\":\"Running\","
                         "\"containerStatuses\":[{\"name\":\"app\",\"restartCount\":3,\"state\":"
                         "{\"terminated\":{\"exitCode\":1}}}]}}")));
    CHECK(m.finished(m.ud, &app, 2));
    CHECK(m.finished(m.ud, &app, 3));
    CHECK(!m.finished(m.ud, &app, 4));
    CHECK(m.finished(m.ud, &app, POD_INSTANCE_UNKNOWN));

    /* A running pod that ends says so, for every container. */
    CHECK(podcache_put(pc, pod_text(&a, "{\"metadata\":{\"uid\":\"live-1\",\"namespace\":"
                                        "\"prod\",\"name\":\"api-0\",\"resourceVersion\":\"6\"},"
                                        "\"status\":{\"phase\":\"Failed\"}}")));
    CHECK(m.finished(m.ud, &app, POD_INSTANCE_UNKNOWN));
    CHECK(m.finished(m.ud, &whole, POD_INSTANCE_UNKNOWN));

    /* Written down and taken back, what has ended has ended: a pod that
     * ended does not run again, and an instance that terminated does not
     * write again. A container said terminated with no restartCount is not
     * taken back: said of every instance, it may be untrue of the one that
     * runs after the restart. */
    CHECK(podcache_put(
        pc, pod_text(&a, "{\"metadata\":{\"uid\":\"live-2\",\"namespace\":\"prod\",\"name\":"
                         "\"api-1\",\"resourceVersion\":\"7\"},\"status\":{\"phase\":\"Running\","
                         "\"containerStatuses\":[{\"name\":\"app\",\"restartCount\":2,\"state\":"
                         "{\"terminated\":{}}},{\"name\":\"side\",\"state\":{\"terminated\":"
                         "{}}}]}}")));
    pod_identity app2  = id_of("prod", "api-1", "live-2");
    pod_identity side2 = app2;
    app2.container     = (char *)"app";
    side2.container    = (char *)"side";
    buf text = BUF_INIT;
    MUST_OK(podcache_save(pc, &text));
    podcache *again = fresh(false);
    CHECK(again != nullptr);
    if (again) {
        CHECK_U64(podcache_recall(again, text.p, text.len), 4);
        pod_meta m2;
        podcache_pod_meta(again, &m2);
        CHECK(m2.finished(m2.ud, &ok, POD_INSTANCE_UNKNOWN));
        CHECK(m2.finished(m2.ud, &bad, POD_INSTANCE_UNKNOWN));
        CHECK(m2.finished(m2.ud, &app2, 2));
        CHECK(!m2.finished(m2.ud, &app2, 3));
        CHECK(!m2.finished(m2.ud, &side2, 0));
        CHECK(!m2.finished(m2.ud, &side2, POD_INSTANCE_UNKNOWN));
        CHECK(podcache_put(again, ended(&a, "done-1", "job-1", "1", "Succeeded")));
        CHECK(m2.finished(m2.ud, &ok, POD_INSTANCE_UNKNOWN));
        podcache_free(again);
    }
    buf_free(&text);

    podcache_free(pc);
    arena_free(&a);
    metrics_reset();
}

/* A static pod's mirror pod as the apiserver serves it: a UID of its own,
 * and the hash of the manifest -- which names the pod's log directory -- in
 * an annotation. */
#define HASH_B "fedcba9876543210fedcba9876543210"
#define MIRROR_ETCD(uid, rv, component, hash)                                                      \
    "{\"metadata\":{\"uid\":\"" uid "\",\"namespace\":\"kube-system\",\"name\":\"etcd-node1\","     \
    "\"resourceVersion\":\"" rv "\",\"labels\":{\"component\":\"" component "\"},"                 \
    "\"annotations\":{\"kubernetes.io/config.mirror\":\"" hash "\"}}}"

/* The agent's answer for one directory: files are read under `g_read_uid`,
 * the UID field of their directory, and under nothing else. */
static const char *g_read_uid;

static bool files_read_under(void *ud, const char *ns, const char *name, const char *uid)
{
    (void)ud;
    (void)ns;
    (void)name;
    return g_read_uid && uid && strcmp(uid, g_read_uid) == 0;
}

/* A static pod's manifest removed while its files are still read -- a sink
 * behind, a backlog: the kubelet stops it and the mirror pod is deleted.
 * Its files are read under the manifest's hash, never the mirror pod's UID,
 * and that is what keeps it: the rest of its lines are routed and parsed by
 * its labels, found by the hash. And a manifest edited is a new mirror pod
 * under the same name: the old directory answers for the old pod while it
 * is kept, and for nobody once it is let go -- not with the new manifest's
 * labels. */
static void test_a_deleted_static_pod_is_kept_by_its_hash(void)
{
    arena a;
    arena_init(&a, 8192);
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    podcache_set_synced(pc, true);
    podcache_set_in_use(pc, files_read_under, nullptr);
    pod_meta m;
    podcache_pod_meta(pc, &m);

    CHECK(podcache_put(pc, pod_text(&a, MIRROR_ETCD(UUID_A, "1", "etcd", HASH_A))));
    pod_identity old_dir = id_of("kube-system", "etcd-node1", HASH_A);
    CHECK(m.known(m.ud, &old_dir));

    g_read_uid = HASH_A;
    podcache_remove(pc, UUID_A);
    CHECK(m.known(m.ud, &old_dir));
    CHECK_STR(m.label(m.ud, &old_dir, "component"), "etcd");

    CHECK(podcache_put(pc, pod_text(&a, MIRROR_ETCD(UUID_B, "2", "etcd-new", HASH_B))));
    pod_identity new_dir = id_of("kube-system", "etcd-node1", HASH_B);
    CHECK_STR(m.label(m.ud, &new_dir, "component"), "etcd-new");
    CHECK_STR(m.label(m.ud, &old_dir, "component"), "etcd");

    g_read_uid = HASH_B;
    podcache_reap(pc);
    CHECK(!m.known(m.ud, &old_dir));
    CHECK(m.label(m.ud, &old_dir, "component") == nullptr);
    CHECK_STR(m.label(m.ud, &new_dir, "component"), "etcd-new");

    g_read_uid = nullptr;
    podcache_free(pc);
    arena_free(&a);
}

/* A mirror pod deleted while its static pod runs on -- `kubectl delete` on
 * it, which the kubelet answers with a new mirror pod of the same manifest:
 * the directory under the manifest's hash is the new one's to answer for,
 * and the old one is let go. Kept for the directory, it stayed in memory,
 * and in what the agent writes down of its pods, until the static pod went. */
static void test_a_deleted_mirror_pod_gives_way_to_the_next(void)
{
    arena a;
    arena_init(&a, 8192);
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    podcache_set_synced(pc, true);
    podcache_set_in_use(pc, files_read_under, nullptr);
    pod_meta m;
    podcache_pod_meta(pc, &m);
    g_read_uid = HASH_A;

    CHECK(podcache_put(pc, pod_text(&a, MIRROR_ETCD(UUID_A, "1", "etcd", HASH_A))));
    podcache_remove(pc, UUID_A);
    pod_identity dir = id_of("kube-system", "etcd-node1", HASH_A);
    CHECK_STR(m.label(m.ud, &dir, "component"), "etcd");

    CHECK(podcache_put(pc, pod_text(&a, MIRROR_ETCD(UUID_B, "2", "etcd-again", HASH_A))));
    podcache_reap(pc);
    CHECK_STR(m.label(m.ud, &dir, "component"), "etcd-again");
    /* A buf is not NUL-terminated (util.h): terminated here to be searched. */
    buf saved = BUF_INIT;
    CHECK(podcache_save(pc, &saved) == 0);
    MUST_OK(buf_putc(&saved, '\0'));
    CHECK(saved.p && strstr(saved.p, UUID_B) != nullptr);
    CHECK(!saved.p || strstr(saved.p, UUID_A) == nullptr);
    buf_free(&saved);

    /* And the other way round: the next one first, then word of the old
     * one's deletion. */
    CHECK(podcache_put(pc, pod_text(&a, MIRROR_ETCD(UUID_C, "3", "etcd-third", HASH_A))));
    podcache_remove(pc, UUID_B);
    saved = (buf)BUF_INIT;
    CHECK(podcache_save(pc, &saved) == 0);
    MUST_OK(buf_putc(&saved, '\0'));
    CHECK(saved.p && strstr(saved.p, UUID_C) != nullptr);
    CHECK(!saved.p || strstr(saved.p, UUID_B) == nullptr);
    buf_free(&saved);

    g_read_uid = nullptr;
    podcache_free(pc);
    arena_free(&a);
}

/* The directories whose files are still there, two of them. */
static const char *g_read_uids[2];

static bool files_read_under_either(void *ud, const char *ns, const char *name, const char *uid)
{
    (void)ud;
    (void)ns;
    (void)name;
    for (int i = 0; i < 2; i++)
        if (g_read_uids[i] && uid && strcmp(uid, g_read_uids[i]) == 0)
            return true;
    return false;
}

/* Taken back across a restart, at the deleted pods' ceiling: the pods whose
 * files are still on the node, and not whichever came first in what was
 * written down. A pod whose files are gone is let go at the next reap
 * anyway; taken back first, it took the place of one whose files were
 * there, which were then read without their labels. */
static void test_a_recall_takes_the_pods_whose_files_are_there(void)
{
    arena a;
    arena_init(&a, 8192);
    podcache_config cfg = { .max_labels_per_pod = 8, .max_pods = 2 };
    podcache       *pc  = podcache_new(&cfg);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    static const char TEXT[] =
        "{\"metadata\":{\"uid\":\"" UUID_A "\",\"namespace\":\"prod\",\"name\":\"gone-0\"}}\n"
        "{\"metadata\":{\"uid\":\"" UUID_B "\",\"namespace\":\"prod\",\"name\":\"gone-1\"}}\n"
        "{\"metadata\":{\"uid\":\"" UUID_C "\",\"namespace\":\"prod\",\"name\":\"here-0\","
        "\"labels\":{\"app\":\"here\"}}}\n"
        "{\"metadata\":{\"uid\":\"" UUID_D "\",\"namespace\":\"prod\",\"name\":\"here-1\","
        "\"labels\":{\"app\":\"here\"}}}\n";
    podcache_set_in_use(pc, files_read_under_either, nullptr);
    g_read_uids[0] = UUID_C;
    g_read_uids[1] = UUID_D;
    CHECK_U64(podcache_recall(pc, TEXT, sizeof(TEXT) - 1), 2);
    pod_meta m;
    podcache_pod_meta(pc, &m);
    pod_identity c = id_of("prod", "here-0", UUID_C);
    pod_identity d = id_of("prod", "here-1", UUID_D);
    CHECK_STR(m.label(m.ud, &c, "app"), "here");
    CHECK_STR(m.label(m.ud, &d, "app"), "here");
    g_read_uids[0] = g_read_uids[1] = nullptr;
    podcache_free(pc);
    arena_free(&a);
}

/* Written down and taken back across a restart, a static pod is kept while
 * its files are read under its hash, and answers for its directory -- the
 * mirror pod's manifest hash written down with it even when its other
 * annotations were too many to keep. */
static void test_a_recalled_static_pod_answers_for_its_hash(void)
{
    arena a;
    arena_init(&a, 16384);
    podcache_config cfg = { .max_labels_per_pod = 1, .max_pods = 16 };
    podcache       *pc  = podcache_new(&cfg);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    CHECK(podcache_put(
        pc, pod_text(&a, "{\"metadata\":{\"uid\":\"" UUID_A "\",\"namespace\":\"kube-system\","
                         "\"name\":\"etcd-node1\",\"resourceVersion\":\"1\","
                         "\"labels\":{\"component\":\"etcd\"},\"annotations\":{"
                         "\"a.example/first\":\"x\",\"kubernetes.io/config.hash\":\"" HASH_A "\","
                         "\"kubernetes.io/config.mirror\":\"" HASH_A "\"}}}")));
    buf saved = BUF_INIT;
    CHECK(podcache_save(pc, &saved) == 0);

    podcache *back = fresh(false);
    CHECK(back != nullptr);
    if (back) {
        podcache_set_in_use(back, files_read_under, nullptr);
        g_read_uid = HASH_A;
        CHECK_U64(podcache_recall(back, saved.p, saved.len), 1);
        podcache_set_synced(back, true);
        podcache_reap(back);
        pod_meta m;
        podcache_pod_meta(back, &m);
        pod_identity dir = id_of("kube-system", "etcd-node1", HASH_A);
        CHECK(m.known(m.ud, &dir));
        CHECK_STR(m.label(m.ud, &dir, "component"), "etcd");
        g_read_uid = nullptr;
        podcache_free(back);
    }
    buf_free(&saved);
    podcache_free(pc);
    arena_free(&a);
}

/* A deleted pod is kept while its files are read, and let go once they are
 * not: when podcache_reap asks, with no other pod deleted to ask for it. And
 * the ended pods given up to make room are kept the same way, under the same
 * ceiling, which holds as they are given up. */
static void test_a_deleted_pod_is_let_go_once_done_with(void)
{
    metrics_reset();
    arena a;
    arena_init(&a, 1 << 16);
    podcache *pc = fresh(false); /* sixteen */
    CHECK(pc != nullptr);
    if (!pc)
        return;
    podcache_set_synced(pc, true);
    podcache_set_in_use(pc, files_read, nullptr);
    pod_meta m;
    podcache_pod_meta(pc, &m);

    g_read = true;
    CHECK(podcache_put(pc, pod(&a, "gone-1", "prod", "api-0", "1", nullptr, nullptr, nullptr)));
    podcache_remove(pc, "gone-1");
    pod_identity gone = id_of("prod", "api-0", "gone-1");
    CHECK(m.known(m.ud, &gone));
    uint32_t gen = m.generation(m.ud);

    /* Its files are done with; nothing else happens. */
    g_read = false;
    podcache_reap(pc);
    CHECK(!m.known(m.ud, &gone));
    CHECK(m.generation(m.ud) != gen);

    /* Sixteen ended pods fill the cache, every one with files still read. */
    g_read = true;
    for (int i = 0; i < 16; i++) {
        char uid[16], name[16];
        snprintf(uid, sizeof(uid), "done-%02d", i);
        snprintf(name, sizeof(name), "job-%02d", i);
        CHECK(podcache_put(pc, ended(&a, uid, name, "1", "Succeeded")));
    }
    /* Running pods take their places, and end in turn, and more take
     * theirs: thirty-two given up, every one still read -- and no more than
     * sixteen of them kept at any time, the longest given up going first. */
    for (int i = 0; i < 32; i++) {
        char uid[16], name[16];
        snprintf(uid, sizeof(uid), "run-%02d", i);
        snprintf(name, sizeof(name), "api-%02d", i);
        CHECK(podcache_put(pc, pod(&a, uid, "prod", name, "1", nullptr, nullptr, nullptr)));
        char text[256];
        snprintf(text, sizeof(text),
                 "{\"metadata\":{\"uid\":\"%s\",\"namespace\":\"prod\",\"name\":\"%s\","
                 "\"resourceVersion\":\"2\"},\"status\":{\"phase\":\"Succeeded\"}}",
                 uid, name);
        CHECK(podcache_put(pc, pod_text(&a, text)));
    }
    unsigned kept = 0;
    for (int i = 0; i < 16; i++) {
        char uid[16], name[16];
        snprintf(uid, sizeof(uid), "done-%02d", i);
        snprintf(name, sizeof(name), "job-%02d", i);
        pod_identity id = id_of("batch", name, uid);
        kept += m.known(m.ud, &id);
    }
    for (int i = 0; i < 32; i++) {
        char uid[16], name[16];
        snprintf(uid, sizeof(uid), "run-%02d", i);
        snprintf(name, sizeof(name), "api-%02d", i);
        pod_identity id = id_of("prod", name, uid);
        kept += m.known(m.ud, &id);
    }
    /* Sixteen live, sixteen deleted. */
    CHECK_U64(podcache_count(pc), 16);
    CHECK_U64(kept, 32);

    podcache_free(pc);
    arena_free(&a);
    metrics_reset();
}

/* A pod recalled after a restart is a pod again when a snapshot lists it,
 * at an older version than the one written down too: a control-plane replica
 * further behind than the one the agent last heard from. Left deleted, it
 * was not counted, not found by its name, and let go of by the ceiling on
 * deleted pods or once nothing read its files, a running pod's labels gone
 * with it. */
static void test_a_recalled_pod_listed_behind_is_a_pod_again(void)
{
    metrics_reset();
    arena a;
    arena_init(&a, 1 << 16);
    podcache *before = fresh(false);
    podcache *pc     = fresh(false);
    CHECK(before && pc);
    if (!before || !pc) {
        podcache_free(before);
        podcache_free(pc);
        arena_free(&a);
        return;
    }
    CHECK(podcache_put(before, pod(&a, UUID_A, "prod", "web-0", "5", "{\"app\":\"a\"}", nullptr,
                                   nullptr)));
    buf saved = BUF_INIT;
    CHECK(podcache_save(before, &saved) == 0);
    podcache_free(before);

    podcache_set_in_use(pc, files_read, nullptr);
    g_read = true;
    CHECK_U64(podcache_recall(pc, saved.p, saved.len), 1);
    buf_free(&saved);
    pod_meta m;
    podcache_pod_meta(pc, &m);
    CHECK_U64(podcache_count(pc), 0);
    uint32_t gen = m.generation(m.ud);

    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "web-0", "3", "{\"app\":\"a\"}", nullptr,
                               nullptr)));
    CHECK_U64(podcache_count(pc), 1);
    CHECK(m.generation(m.ud) != gen);
    podcache_set_synced(pc, true); /* the snapshot is complete */
    pod_identity by_name = id_of("prod", "web-0", HASH_A);
    CHECK(m.known(m.ud, &by_name));

    /* A pod, not a deleted one kept: nothing reading its files right now
     * does not let it go. */
    g_read = false;
    podcache_reap(pc);
    CHECK_U64(podcache_count(pc), 1);
    g_read = true;

    /* Recalled, and then its deletion seen: an older listing after that is
     * stale, and does not bring it back. */
    static const char one[] = "{\"metadata\":{\"uid\":\"" UUID_B "\",\"namespace\":\"prod\","
                              "\"name\":\"web-1\",\"resourceVersion\":\"9\"}}\n";
    CHECK_U64(podcache_recall(pc, one, sizeof(one) - 1), 1);
    podcache_remove(pc, UUID_B);
    CHECK(podcache_put(pc, pod(&a, UUID_B, "prod", "web-1", "8", nullptr, nullptr, nullptr)));
    CHECK_U64(podcache_count(pc), 1);

    podcache_free(pc);
    arena_free(&a);
    metrics_reset();
}

/* A pod recalled after a restart and offered while the cache is full is
 * refused, as any pod is, and is still answered for by its UID. When there
 * is room and a snapshot lists it -- at an older version than the one
 * written down -- it is a pod again, and not a refused one. */
static void test_a_recalled_pod_refused_is_not_once_it_is_a_pod_again(void)
{
    metrics_reset();
    arena a;
    arena_init(&a, 1 << 16);
    podcache       *before = fresh(false);
    podcache_config cfg    = { .max_labels_per_pod = 8, .max_pods = 2 };
    podcache       *pc     = podcache_new(&cfg);
    CHECK(before && pc);
    if (!before || !pc) {
        podcache_free(before);
        podcache_free(pc);
        arena_free(&a);
        return;
    }
    CHECK(podcache_put(before, pod(&a, UUID_A, "prod", "web-0", "5", "{\"app\":\"a\"}", nullptr,
                                   nullptr)));
    buf saved = BUF_INIT;
    CHECK(podcache_save(before, &saved) == 0);
    podcache_free(before);

    podcache_set_in_use(pc, files_read, nullptr);
    g_read = true;
    CHECK_U64(podcache_recall(pc, saved.p, saved.len), 1);
    buf_free(&saved);
    CHECK_U64(podcache_count(pc), 0);

    CHECK(podcache_put(pc, pod(&a, "uid-other", "prod", "other", "1", nullptr, nullptr, nullptr)));
    CHECK(podcache_put(pc, pod(&a, "uid-more", "prod", "more", "1", nullptr, nullptr, nullptr)));
    CHECK(!podcache_put(pc, pod(&a, UUID_A, "prod", "web-0", "7", "{\"app\":\"a\"}", nullptr,
                                nullptr)));
    CHECK_U64(refused_now(), 1);

    /* Room: the recalled pod is still held by its UID alone, and refused. */
    podcache_remove(pc, "uid-other");
    CHECK_U64(podcache_count(pc), 1);
    CHECK_U64(refused_now(), 1);
    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "web-0", "3", "{\"app\":\"a\"}", nullptr,
                               nullptr)));
    CHECK_U64(podcache_count(pc), 2);
    CHECK_U64(refused_now(), 0);

    podcache_free(pc);
    arena_free(&a);
    metrics_reset();
}

static unsigned g_deletes;

static void count_deletes(void *ud, podcache_op op, const pod_entry *e, const char *prev_node)
{
    (void)ud;
    (void)e;
    (void)prev_node;
    g_deletes += op == PODCACHE_DELETE;
}

/* A control plane keeps a pod that has ended, and says so to its agents: an
 * agent that was down while a pod ran and ended learns of it from nobody
 * else. At its ceiling it gives an ended pod up for a running one rather than
 * refuse the running pod its labels, and its agents are told that pod was
 * deleted; an ended pod past the ceiling is refused, as any pod was. */
static void test_a_control_plane_gives_up_an_ended_pod_for_a_running_one(void)
{
    arena a;
    arena_init(&a, 1 << 16);
    podcache *pc = fresh(true); /* sixteen */
    CHECK(pc != nullptr);
    if (!pc)
        return;
    podcache_set_synced(pc, true);
    podcache_set_observer(pc, count_deletes, nullptr);
    g_deletes = 0;

    for (int i = 0; i < 16; i++) {
        char uid[16], name[16];
        snprintf(uid, sizeof(uid), "done-%02d", i);
        snprintf(name, sizeof(name), "job-%02d", i);
        CHECK(podcache_put(pc, pod(&a, uid, "batch", name, "1", nullptr, "node-a",
                                   ENDED("10.0.1.1", "Succeeded"))));
    }
    CHECK_U64(podcache_count(pc), 16);
    const pod_entry *first = podcache_node_first(pc, "node-a");
    CHECK(first != nullptr && first->ended == POD_SUCCEEDED);
    CHECK_U64(g_deletes, 0);

    CHECK(podcache_put(pc, pod(&a, "live-1", "prod", "api-0", "1", nullptr, "node-a",
                               "10.0.2.2")));
    CHECK_U64(podcache_count(pc), 16);
    CHECK_U64(g_deletes, 1);
    pod_meta m;
    podcache_pod_meta(pc, &m);
    pod_identity live = id_of("prod", "api-0", "live-1");
    CHECK(m.known(m.ud, &live));

    CHECK(!podcache_put(pc, pod(&a, "done-99", "batch", "job-99", "1", nullptr, "node-a",
                                ENDED("10.0.1.1", "Failed"))));
    CHECK_U64(g_deletes, 1);

    podcache_free(pc);
    arena_free(&a);
}

/* What an agent writes down and takes back across a restart. Every pod --
 * one deleted and kept for its files too -- comes back deleted, answering as
 * it did, labels and annotations byte for byte; a snapshot that still has it
 * makes it a pod again with what the snapshot says, and one nothing reads
 * goes at the sweep. */
/* A pod with these ownerReferences and labels, as the apiserver lists it. */
static json_value *owned(arena *a, const char *uid, const char *refs, const char *labels)
{
    char text[1024];
    snprintf(text, sizeof(text),
             "{\"metadata\":{\"uid\":\"%s\",\"namespace\":\"prod\",\"name\":\"p-%s\","
             "\"labels\":%s,\"ownerReferences\":%s}}",
             uid, uid, labels ? labels : "{}", refs ? refs : "[]");
    return pod_text(a, text);
}

static const char *owner_of_uid(const pod_meta *m, const char *uid)
{
    char         name[64];
    snprintf(name, sizeof(name), "p-%s", uid);
    pod_identity id = id_of("prod", name, uid);
    return m->owner(m->ud, &id);
}

#define RS(name) "[{\"apiVersion\":\"apps/v1\",\"kind\":\"ReplicaSet\",\"name\":\"" name "\"," \
                 "\"uid\":\"x\",\"controller\":true}]"

/* The workload a pod belongs to. A Deployment's pod and an Argo Rollout's
 * are owned by a ReplicaSet named after the workload and the template's
 * hash, and the hash is on the pod: the workload's name is read off. Every
 * other controller is the owner its reference names, and only the
 * reference marked as the controller counts. */
static void test_the_owner_is_the_workload(void)
{
    arena a;
    arena_init(&a, 1 << 16);
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (!pc) {
        arena_free(&a);
        return;
    }
    podcache_set_synced(pc, true);
    pod_meta m;
    podcache_pod_meta(pc, &m);
    CHECK(m.owner != nullptr);
    if (!m.owner) {
        podcache_free(pc);
        arena_free(&a);
        return;
    }

    static const struct {
        const char *uid, *refs, *labels, *want;
    } CASES[] = {
        { "dep", RS("web-7d9f8b6c4"), "{\"pod-template-hash\":\"7d9f8b6c4\",\"app\":\"web\"}",
          "Deployment/web" },
        /* A name with dashes of its own keeps them. */
        { "dep2", RS("checkout-api-v2-5c4b"), "{\"pod-template-hash\":\"5c4b\"}",
          "Deployment/checkout-api-v2" },
        { "ro", RS("checkout-6b5d4f7c8"), "{\"rollouts-pod-template-hash\":\"6b5d4f7c8\"}",
          "Rollout/checkout" },
        /* Somebody's own ReplicaSet: no hash on its pods, or a hash its name
         * does not end in, or the name nothing but the hash. */
        { "rs", RS("plain"), "{\"app\":\"x\"}", "ReplicaSet/plain" },
        { "rs2", RS("web-7d9f8b6c4"), "{\"pod-template-hash\":\"other\"}",
          "ReplicaSet/web-7d9f8b6c4" },
        { "rs3", RS("-7d9f"), "{\"pod-template-hash\":\"7d9f\"}", "ReplicaSet/-7d9f" },
        /* A ReplicaSet of another API group is not apps/v1's. */
        { "rsx", "[{\"apiVersion\":\"example.com/v1\",\"kind\":\"ReplicaSet\",\"name\":\"a-1\","
                 "\"controller\":true}]",
          "{\"pod-template-hash\":\"1\"}", "ReplicaSet/a-1" },
        { "sts", "[{\"apiVersion\":\"apps/v1\",\"kind\":\"StatefulSet\",\"name\":\"db\","
                 "\"controller\":true}]",
          nullptr, "StatefulSet/db" },
        { "mirror", "[{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"name\":\"worker-1\","
                    "\"controller\":true}]",
          nullptr, "Node/worker-1" },
        /* The controller among several owners, wherever it is listed. */
        { "two", "[{\"kind\":\"ConfigMap\",\"name\":\"c\"},"
                 "{\"apiVersion\":\"batch/v1\",\"kind\":\"Job\",\"name\":\"backup-1\","
                 "\"controller\":true}]",
          nullptr, "Job/backup-1" },
        /* Owners, but no controller; no owners; a kind that would break the
         * spelling; a reference with no name. */
        { "none", "[{\"kind\":\"ConfigMap\",\"name\":\"c\",\"controller\":false}]", nullptr,
          nullptr },
        { "bare", nullptr, nullptr, nullptr },
        { "slash", "[{\"kind\":\"A/B\",\"name\":\"c\",\"controller\":true}]", nullptr, nullptr },
        { "noname", "[{\"kind\":\"Job\",\"controller\":true}]", nullptr, nullptr },
    };
    for (size_t i = 0; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        CHECK(podcache_put(pc, owned(&a, CASES[i].uid, CASES[i].refs, CASES[i].labels)));
        const char *have = owner_of_uid(&m, CASES[i].uid);
        if (CASES[i].want)
            CHECK_STR(have ? have : "(none)", CASES[i].want);
        else if (have)
            test_failf(__FILE__, __LINE__, "%s: owner %s, wanted none", CASES[i].uid, have);
    }

    /* A pod adopted by a controller -- a ReplicaSet taking an orphan in --
     * changes what rules match it, so the generation moves. */
    uint32_t gen = m.generation(m.ud);
    CHECK(podcache_put(pc, owned(&a, "bare", RS("web-7d9f8b6c4"),
                                 "{\"pod-template-hash\":\"7d9f8b6c4\"}")));
    CHECK(m.generation(m.ud) != gen);
    CHECK_STR(owner_of_uid(&m, "bare"), "Deployment/web");
    gen = m.generation(m.ud);
    CHECK(podcache_put(pc, owned(&a, "bare", RS("web-7d9f8b6c4"),
                                 "{\"pod-template-hash\":\"7d9f8b6c4\"}")));
    CHECK(m.generation(m.ud) == gen);

    podcache_free(pc);
    arena_free(&a);
}

/* What the control plane sends and an agent writes down carry the owner
 * resolved, and reading either back gives the same owner -- a Deployment's
 * pod stays the Deployment's even where the hash label is among those a
 * pod with many has had cut. */
static void test_the_owner_travels_resolved(void)
{
    arena a;
    arena_init(&a, 1 << 16);
    podcache_config cfg = { .max_labels_per_pod = 1, .max_pods = 16 };
    podcache       *pc  = podcache_new(&cfg);
    podcache       *back = fresh(false);
    CHECK(pc != nullptr && back != nullptr);
    if (!pc || !back) {
        podcache_free(pc);
        podcache_free(back);
        arena_free(&a);
        return;
    }
    podcache_set_in_use(back, files_read, nullptr);
    g_read = true;
    CHECK(podcache_put(pc, owned(&a, "dep", RS("web-7d9f8b6c4"),
                                 "{\"a\":\"1\",\"pod-template-hash\":\"7d9f8b6c4\"}")));
    CHECK(podcache_put(pc, owned(&a, "bare", nullptr, nullptr)));

    buf saved = BUF_INIT;
    CHECK(podcache_save(pc, &saved) == 0);
    size_t saved_len = saved.len;
    MUST_OK(buf_putc(&saved, '\0'));
    CHECK(strstr(saved.p, "\"ownerReferences\":[{\"kind\":\"Deployment\",\"name\":\"web\","
                          "\"controller\":true}]") != nullptr);
    CHECK_U64(podcache_recall(back, saved.p, saved_len), 2);
    podcache_set_synced(back, true);
    pod_meta m;
    podcache_pod_meta(back, &m);
    CHECK_STR(owner_of_uid(&m, "dep"), "Deployment/web");
    CHECK(owner_of_uid(&m, "bare") == nullptr);

    /* Written as the control plane writes it, it reads back as itself. */
    buf frame = BUF_INIT;
    CHECK(podcache_write_owner(&frame, "ReplicaSet/plain") == 0);
    MUST_OK(buf_putc(&frame, '\0'));
    CHECK_STR(frame.p,
              ",\"ownerReferences\":[{\"kind\":\"ReplicaSet\",\"name\":\"plain\","
              "\"controller\":true}]");
    buf_reset(&frame);
    CHECK(podcache_write_owner(&frame, nullptr) == 0);
    CHECK_U64(frame.len, 0);

    g_read = false;
    buf_free(&frame);
    buf_free(&saved);
    podcache_free(pc);
    podcache_free(back);
    arena_free(&a);
}

static void test_what_is_written_down_comes_back(void)
{
    arena a;
    arena_init(&a, 1 << 16);
    podcache *pc   = fresh(false);
    podcache *back = fresh(false);
    CHECK(pc != nullptr && back != nullptr);
    if (!pc || !back) {
        podcache_free(pc);
        podcache_free(back);
        arena_free(&a);
        return;
    }
    podcache_set_in_use(pc, files_read, nullptr);
    podcache_set_in_use(back, files_read, nullptr);
    g_read = true;

    CHECK(podcache_put(pc, pod_text(&a, "{\"metadata\":{\"uid\":\"" UUID_A "\","
                                        "\"namespace\":\"prod\",\"name\":\"web-0\","
                                        "\"resourceVersion\":\"12\","
                                        "\"labels\":{\"app\":\"checkout\"},"
                                        "\"annotations\":{\"note\":\"say \\\"hi\\\"\\\\\\nthere\","
                                        "\"logagent.dev/sinks\":\"a, b\"}}}")));
    CHECK(podcache_put(pc, pod(&a, "uid-2", "prod", "web-1", "13", "{\"app\":\"x\"}", nullptr,
                               nullptr)));
    podcache_remove(pc, "uid-2"); /* deleted, kept: its files are read */

    buf saved = BUF_INIT;
    CHECK(podcache_save(pc, &saved) == 0);
    CHECK_U64(podcache_recall(back, saved.p, saved.len), 2);
    CHECK_U64(podcache_count(back), 0);

    podcache_set_synced(back, true);
    pod_meta m;
    podcache_pod_meta(back, &m);
    pod_identity id  = id_of("prod", "web-0", UUID_A);
    pod_identity id2 = id_of("prod", "web-1", "uid-2");
    CHECK(m.known(m.ud, &id));
    CHECK(m.known(m.ud, &id2));
    CHECK_STR(m.label(m.ud, &id, "app"), "checkout");
    CHECK_STR(m.annotation(m.ud, &id, "note"), "say \"hi\"\\\nthere");
    CHECK_STR(m.annotation(m.ud, &id, "logagent.dev/sinks"), "a, b");
    CHECK_STR(m.label(m.ud, &id2, "app"), "x");

    /* Taken back twice, nothing doubles; what is not a pod is passed over. */
    CHECK_U64(podcache_recall(back, saved.p, saved.len), 0);
    static const char junk[] = "not json\n{}\n{\"metadata\":{}}\n";
    CHECK_U64(podcache_recall(back, junk, sizeof(junk) - 1), 0);

    podcache_mark_unseen(back);
    CHECK(podcache_put(back, pod(&a, UUID_A, "prod", "web-0", "14", "{\"app\":\"new\"}", nullptr,
                                 nullptr)));
    g_read = false;
    podcache_sweep(back, UINT64_MAX);
    CHECK_U64(podcache_count(back), 1);
    CHECK_STR(m.label(m.ud, &id, "app"), "new");
    CHECK(!m.known(m.ud, &id2));

    buf_free(&saved);
    podcache_free(pc);
    podcache_free(back);
    arena_free(&a);
}

/* What one pod can cost the cache, which is the term a memory budget is
 * written against.
 *
 * An annotation is user input and some controllers write enormous ones --
 * last-applied-configuration is the whole manifest. Without a byte cap the
 * cache's size is a function of what somebody else's controller decided to
 * annotate with, and the control plane's memory request stops being a bound
 * and becomes a hope. Two shapes get past a cap on the *number* of entries,
 * and both are pinned here: one pair too large on its own, and many pairs
 * that are individually reasonable.
 */
static void test_metadata_bytes_are_capped(void)
{
    /* Room for far more entries than the byte ceiling allows, so it is the
     * bytes being tested and not the count. */
    podcache_config cfg = { .max_labels_per_pod = 256, .max_pods = 16, .track_node = true };
    podcache       *pc  = podcache_new(&cfg);
    CHECK(pc != nullptr);
    if (!pc)
        return;

    arena a;
    arena_init(&a, 1 << 20);

    /* Many pairs, each unremarkable, 25 KB in total. */
    buf ann = BUF_INIT;
    for (int i = 0; i < 250; i++)
        MUST_OK(buf_printf(&ann, "%s\"k%03d\":\"%058d\"", i ? "," : "", i, i));

    buf b = BUF_INIT;
    MUST_OK(buf_printf(&b,
                       "{\"metadata\":{\"uid\":\"%s\",\"namespace\":\"prod\",\"name\":\"many\","
                       "\"resourceVersion\":\"1\",\"annotations\":{%s}},"
                       "\"spec\":{\"nodeName\":\"node-a\"}}",
                       UUID_A, ann.p));
    char *text = arena_calloc(&a, b.len);
    memcpy(text, b.p, b.len);
    json_value *v = json_parse_object(&a, text, b.len);
    CHECK(v != nullptr);
    CHECK(podcache_put(pc, v));

    const pod_entry *e = podcache_node_first(pc, "node-a");
    CHECK(e != nullptr);
    if (e) {
        size_t      bytes = 0;
        const char *pp    = e->annotations;
        uint32_t    left  = e->ann_count;
        const char *k, *val;
        while (podcache_blob_next(&pp, &left, &k, &val))
            bytes += strlen(k) + strlen(val) + 2;
        /* Some of them, and not all of them, and never past the ceiling. */
        CHECK(bytes > 0);
        CHECK(bytes <= 4096);
        CHECK(e->ann_count < 250);
    }

    /* And one pair that is too large on its own: it is left out rather than
     * grown to fit, and the pair after it -- which the apiserver's key order
     * would have put after last-applied-configuration -- is kept. */
    buf huge = BUF_INIT;
    for (int i = 0; i < 262144; i++)
        MUST_OK(buf_putc(&huge, 'v'));
    /* A buf is not NUL-terminated -- that is the contract in util.h -- and the
     * "%s" below reads until it finds one. Terminating it here rather than
     * lengthening the value: the point of the case is a 256KB annotation, and
     * whether it is followed by a zero byte is not part of it. */
    MUST_OK(buf_putc(&huge, '\0'));
    buf b2 = BUF_INIT;
    MUST_OK(buf_printf(&b2,
                       "{\"metadata\":{\"uid\":\"%s\",\"namespace\":\"prod\",\"name\":\"fat\","
                       "\"resourceVersion\":\"1\",\"annotations\":{\"b\":\"%s\",\"c\":\"kept\"}},"
                       "\"spec\":{\"nodeName\":\"node-b\"}}",
                       HASH_A, huge.p));
    char *t2 = arena_calloc(&a, b2.len);
    memcpy(t2, b2.p, b2.len);
    json_value *v2 = json_parse_object(&a, t2, b2.len);
    CHECK(v2 != nullptr);
    CHECK(podcache_put(pc, v2));

    const pod_entry *e2 = podcache_node_first(pc, "node-b");
    CHECK(e2 != nullptr);
    if (e2) {
        size_t      bytes = 0;
        const char *pp    = e2->annotations;
        uint32_t    left  = e2->ann_count;
        const char *k, *val;
        while (podcache_blob_next(&pp, &left, &k, &val))
            bytes += strlen(k) + strlen(val) + 2;
        CHECK_U64(e2->ann_count, 1);
        CHECK_U64(bytes, strlen("c") + strlen("kept") + 2);
    }

    buf_free(&huge);
    buf_free(&b2);
    buf_free(&ann);
    buf_free(&b);
    podcache_free(pc);
    arena_free(&a);
}

/* What is left out of a pod's metadata is chosen, not whatever sorts last.
 * A pod with sixty annotations ahead of the one that names its sinks -- a
 * mesh's, a monitoring agent's, each of them unremarkable -- and a count of
 * thirty-two kept: the sinks annotation is among the thirty-two, because it
 * is the one the agent was told to keep. And of the rest, the short ones are
 * kept before the long: a rule that asks about a tier finds it, behind eight
 * kilobytes of somebody's status. What was left out is counted. */
static void test_what_is_cut_is_chosen(void)
{
    metrics_reset();
    podcache_config cfg = { .max_labels_per_pod = 32, .max_pods = 16, .track_node = true,
                            .keep_first = "logagent.dev/sinks" };
    podcache       *pc  = podcache_new(&cfg);
    CHECK(pc != nullptr);
    if (!pc)
        return;

    arena a;
    arena_init(&a, 1 << 20);

    /* Sixty that sort before "logagent.dev/sinks"; four long ones, each a
     * kilobyte and a half, that sort before everything; and a short one
     * that sorts last of all. */
    buf ann = BUF_INIT;
    for (int i = 0; i < 4; i++)
        MUST_OK(buf_printf(&ann, "%s\"a.status/%d\":\"%01500d\"", i ? "," : "", i, i));
    for (int i = 0; i < 60; i++)
        MUST_OK(buf_printf(&ann, ",\"b.mesh/%02d\":\"%d\"", i, i));
    MUST_OK(buf_printf(&ann, ",\"logagent.dev/sinks\":\"none\",\"zz.tier\":\"gold\""));

    buf b = BUF_INIT;
    MUST_OK(buf_printf(&b,
                       "{\"metadata\":{\"uid\":\"%s\",\"namespace\":\"prod\",\"name\":\"many\","
                       "\"resourceVersion\":\"1\",\"annotations\":{%s}},"
                       "\"spec\":{\"nodeName\":\"node-a\"}}",
                       UUID_A, ann.p));
    char *text = arena_calloc(&a, b.len);
    memcpy(text, b.p, b.len);
    json_value *v = json_parse_object(&a, text, b.len);
    CHECK(v != nullptr);
    CHECK(podcache_put(pc, v));

    const pod_entry *e = podcache_node_first(pc, "node-a");
    CHECK(e != nullptr);
    if (e) {
        CHECK_U64(e->ann_count, 32);
        bool        sinks = false, longs = false;
        const char *pp   = e->annotations;
        uint32_t    left = e->ann_count;
        const char *k, *val;
        while (podcache_blob_next(&pp, &left, &k, &val)) {
            if (strcmp(k, "logagent.dev/sinks") == 0)
                sinks = strcmp(val, "none") == 0;
            longs |= strncmp(k, "a.status/", 9) == 0;
        }
        CHECK(sinks);
        /* Thirty-two short ones were to be had, so no long one is kept. */
        CHECK(!longs);
    }
    /* Sixty-six pairs, thirty-two kept. */
    CHECK_U64(metric_get(metrics_series(
                  metrics_define("logagent_k8s_metadata_cut_total", METRIC_COUNTER, "", nullptr),
                  nullptr)),
              34);
    podcache_free(pc);

    /* With room in the count, the short one that sorts last is kept and the
     * long ones go in after it, as many as fit in the bytes. */
    cfg.max_labels_per_pod = 256;
    pc = podcache_new(&cfg);
    CHECK(pc != nullptr);
    if (pc) {
        CHECK(podcache_put(pc, v));
        e = podcache_node_first(pc, "node-a");
        CHECK(e != nullptr);
        if (e) {
            bool        tier = false;
            unsigned    longs = 0;
            const char *pp   = e->annotations;
            uint32_t    left = e->ann_count;
            const char *k, *val;
            while (podcache_blob_next(&pp, &left, &k, &val)) {
                tier |= strcmp(k, "zz.tier") == 0 && strcmp(val, "gold") == 0;
                longs += strncmp(k, "a.status/", 9) == 0;
            }
            CHECK(tier);
            /* Sixty-two short pairs are some 900 bytes; two long ones fit in
             * what is left of 4096 and two do not. */
            CHECK_U64(longs, 2);
        }
        podcache_free(pc);
    }

    buf_free(&ann);
    buf_free(&b);
    arena_free(&a);
    metrics_reset();
}

/* How an instance of a container ended is in its pod's status twice over:
 * `state.terminated` says it of the instance the restart count names, and
 * `lastState.terminated` of the one before -- or, while the container waits
 * to be started again, of that same instance, which the status then names
 * by its container ID in both places, and which writes no more either. Each
 * is known by the instance it is of, which names the file it wrote, and by
 * nothing else: a status that gives no exit code or no time says of no
 * instance how it ended. */
static void test_how_an_instance_ended(void)
{
    arena a;
    arena_init(&a, 1 << 16);
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    podcache_set_synced(pc, true);
    pod_meta m;
    podcache_pod_meta(pc, &m);
    CHECK(m.terminated != nullptr);
    if (!m.terminated) {
        podcache_free(pc);
        arena_free(&a);
        return;
    }
#define STATUS_POD(rv, statuses)                                                                  \
    "{\"metadata\":{\"uid\":\"live-1\",\"namespace\":\"prod\",\"name\":\"api-0\","                \
    "\"resourceVersion\":\"" rv "\"},\"status\":{\"phase\":\"Running\"," statuses "}}"
#define OOM_AT_NOON                                                                               \
    "{\"exitCode\":137,\"reason\":\"OOMKilled\",\"startedAt\":\"2026-12-14T11:00:00Z\","         \
    "\"finishedAt\":\"2026-12-14T12:00:00Z\",\"containerID\":\"containerd://c2\"}"
#define ERROR_AT_ELEVEN                                                                           \
    "{\"exitCode\":1,\"signal\":0,\"reason\":\"Error\",\"finishedAt\":\"2026-12-14T11:00:00Z\"," \
    "\"containerID\":\"containerd://c1\"}"
    static constexpr uint64_t NOON = 1797249600; /* 2026-12-14T12:00:00Z */
    pod_identity app = id_of("prod", "api-0", "live-1");
    app.container    = (char *)"app";
    pod_identity init = app;
    init.container    = (char *)"init";
    pod_identity none = id_of("prod", "api-9", "live-9");
    none.container    = (char *)"app";
    pod_termination t;

    /* A pod not heard of may be yet. */
    CHECK(m.terminated(m.ud, &none, 0, &t) == POD_END_NOT_YET);

    /* Exited and not started again: the status says how the instance it
     * counts ended, and how the one before it did. */
    CHECK(podcache_put(
        pc, pod_text(&a, STATUS_POD("1", "\"initContainerStatuses\":[{\"name\":\"init\","
                                         "\"restartCount\":0,\"state\":{\"terminated\":"
                                         "{\"exitCode\":0,\"reason\":\"Completed\","
                                         "\"finishedAt\":\"2026-12-14T10:59:58Z\"}}}],"
                                         "\"containerStatuses\":[{\"name\":\"app\","
                                         "\"restartCount\":2,\"containerID\":"
                                         "\"containerd://c2\",\"state\":{\"terminated\":"
                                         OOM_AT_NOON "},\"lastState\":{\"terminated\":"
                                         ERROR_AT_ELEVEN "}}]"))));
    memset(&t, 0xff, sizeof(t));
    CHECK(m.terminated(m.ud, &app, 2, &t) == POD_END_KNOWN);
    CHECK_U64((uint64_t)t.exit_code, 137);
    CHECK_U64((uint64_t)t.signal, 0);
    CHECK_STR(t.reason, "OOMKilled");
    CHECK_U64(t.finished_s, NOON);
    CHECK(m.terminated(m.ud, &app, 1, &t) == POD_END_KNOWN);
    CHECK_U64((uint64_t)t.exit_code, 1);
    CHECK_U64((uint64_t)t.signal, 0);
    CHECK_STR(t.reason, "Error");
    CHECK_U64(t.finished_s, NOON - 3600);
    /* Of an earlier one no status says any more; of a later one, one may. */
    CHECK(m.terminated(m.ud, &app, 0, &t) == POD_END_NEVER);
    CHECK(m.terminated(m.ud, &app, 3, &t) == POD_END_NOT_YET);
    CHECK(m.terminated(m.ud, &app, POD_INSTANCE_UNKNOWN, &t) == POD_END_NEVER);
    CHECK(m.terminated(m.ud, &init, 0, &t) == POD_END_KNOWN);
    CHECK_U64((uint64_t)t.exit_code, 0);
    CHECK_STR(t.reason, "Completed");
    CHECK(m.finished(m.ud, &app, 2));

    /* What a control plane tells its agents, and what an agent writes down,
     * says as much: read back, each instance ended as it did. */
    buf text = BUF_INIT;
    MUST_OK(podcache_save(pc, &text));
    podcache *again = fresh(false);
    CHECK(again != nullptr);
    if (again) {
        CHECK_U64(podcache_recall(again, text.p, text.len), 1);
        pod_meta m2;
        podcache_pod_meta(again, &m2);
        CHECK(m2.terminated(m2.ud, &app, 2, &t) == POD_END_KNOWN);
        CHECK_U64((uint64_t)t.exit_code, 137);
        CHECK_STR(t.reason, "OOMKilled");
        CHECK_U64(t.finished_s, NOON);
        CHECK(m2.terminated(m2.ud, &app, 1, &t) == POD_END_KNOWN);
        CHECK_U64((uint64_t)t.exit_code, 1);
        CHECK(m2.terminated(m2.ud, &init, 0, &t) == POD_END_KNOWN);
        /* A pod taken back may still be listed, with more to say. */
        CHECK(m2.terminated(m2.ud, &app, 3, &t) == POD_END_NOT_YET);
        CHECK(m2.finished(m2.ud, &app, 2));
        CHECK(!m2.finished(m2.ud, &app, 3));
        podcache_free(again);
    }

    /* Started again: the status counts the new instance, which runs, and
     * says how the last one ended. */
    uint32_t gen = m.generation(m.ud);
    CHECK(podcache_put(
        pc, pod_text(&a, STATUS_POD("2", "\"containerStatuses\":[{\"name\":\"app\","
                                         "\"restartCount\":3,\"containerID\":"
                                         "\"containerd://c3\",\"state\":{\"running\":{}},"
                                         "\"lastState\":{\"terminated\":" OOM_AT_NOON "}}]"))));
    CHECK(m.generation(m.ud) != gen);
    CHECK(m.terminated(m.ud, &app, 2, &t) == POD_END_KNOWN);
    CHECK_U64((uint64_t)t.exit_code, 137);
    CHECK(m.terminated(m.ud, &app, 3, &t) == POD_END_NOT_YET);
    CHECK(m.terminated(m.ud, &app, 1, &t) == POD_END_NEVER);
    /* An instance that is known to have ended writes no more, and nor does
     * one before it; the one that runs does. */
    CHECK(m.finished(m.ud, &app, 2));
    CHECK(m.finished(m.ud, &app, 1));
    CHECK(!m.finished(m.ud, &app, 3));
    CHECK(!m.finished(m.ud, &app, POD_INSTANCE_UNKNOWN));
    buf_reset(&text);
    MUST_OK(podcache_save(pc, &text));
    again = fresh(false);
    CHECK(again != nullptr);
    if (again) {
        CHECK_U64(podcache_recall(again, text.p, text.len), 1);
        pod_meta m2;
        podcache_pod_meta(again, &m2);
        CHECK(m2.terminated(m2.ud, &app, 2, &t) == POD_END_KNOWN);
        CHECK_U64((uint64_t)t.exit_code, 137);
        CHECK(m2.terminated(m2.ud, &app, 3, &t) == POD_END_NOT_YET);
        CHECK(!m2.finished(m2.ud, &app, 3));
        CHECK(m2.finished(m2.ud, &app, 2));
        podcache_free(again);
    }

    /* It exits again and waits to be started: the status still counts that
     * instance and names its container, and says how it ended as the last
     * state. It writes no more. */
#define TERM_AT_FIVE_PAST                                                                         \
    "{\"exitCode\":143,\"signal\":15,\"reason\":\"Error\","                                       \
    "\"finishedAt\":\"2026-12-14T12:05:00Z\",\"containerID\":\"containerd://c3\"}"
    CHECK(podcache_put(
        pc, pod_text(&a, STATUS_POD("3", "\"containerStatuses\":[{\"name\":\"app\","
                                         "\"restartCount\":3,\"containerID\":"
                                         "\"containerd://c3\",\"state\":{\"waiting\":{\"reason\":"
                                         "\"CrashLoopBackOff\"}},\"lastState\":{\"terminated\":"
                                         TERM_AT_FIVE_PAST "}}]"))));
    CHECK(m.terminated(m.ud, &app, 3, &t) == POD_END_KNOWN);
    CHECK_U64((uint64_t)t.exit_code, 143);
    CHECK_U64((uint64_t)t.signal, 15);
    CHECK_U64(t.finished_s, NOON + 300);
    CHECK(m.terminated(m.ud, &app, 2, &t) == POD_END_NEVER);
    CHECK(m.finished(m.ud, &app, 3));
    CHECK(!m.finished(m.ud, &app, 4));
    buf_reset(&text);
    MUST_OK(podcache_save(pc, &text));
    again = fresh(false);
    CHECK(again != nullptr);
    if (again) {
        CHECK_U64(podcache_recall(again, text.p, text.len), 1);
        pod_meta m2;
        podcache_pod_meta(again, &m2);
        CHECK(m2.terminated(m2.ud, &app, 3, &t) == POD_END_KNOWN);
        CHECK_U64((uint64_t)t.exit_code, 143);
        CHECK_U64((uint64_t)t.signal, 15);
        CHECK(m2.finished(m2.ud, &app, 3));
        CHECK(!m2.finished(m2.ud, &app, 4));
        podcache_free(again);
    }

    /* The same status again changes nothing anybody memoises. */
    gen = m.generation(m.ud);
    CHECK(podcache_put(
        pc, pod_text(&a, STATUS_POD("4", "\"containerStatuses\":[{\"name\":\"app\","
                                         "\"restartCount\":3,\"containerID\":"
                                         "\"containerd://c3\",\"state\":{\"waiting\":{\"reason\":"
                                         "\"CrashLoopBackOff\"}},\"lastState\":{\"terminated\":"
                                         TERM_AT_FIVE_PAST "}}]"))));
    CHECK_U64(m.generation(m.ud), gen);

    /* Waiting for a container the runtime has made and not started, or has
     * none of: the last state is the instance before the one counted, whose
     * container is another, and the one counted has not ended. */
    CHECK(podcache_put(
        pc, pod_text(&a, STATUS_POD("5", "\"containerStatuses\":[{\"name\":\"app\","
                                         "\"restartCount\":4,\"containerID\":"
                                         "\"containerd://c4\",\"state\":{\"waiting\":{}},"
                                         "\"lastState\":{\"terminated\":" TERM_AT_FIVE_PAST
                                         "}}]"))));
    CHECK(m.terminated(m.ud, &app, 3, &t) == POD_END_KNOWN);
    CHECK_U64((uint64_t)t.exit_code, 143);
    CHECK(m.terminated(m.ud, &app, 4, &t) == POD_END_NOT_YET);
    CHECK(!m.finished(m.ud, &app, 4));
    CHECK(podcache_put(
        pc, pod_text(&a, STATUS_POD("6", "\"containerStatuses\":[{\"name\":\"app\","
                                         "\"restartCount\":4,\"state\":{\"waiting\":{\"reason\":"
                                         "\"ContainerCreating\"}},\"lastState\":{\"terminated\":"
                                         TERM_AT_FIVE_PAST "}}]"))));
    CHECK(m.terminated(m.ud, &app, 3, &t) == POD_END_KNOWN);
    CHECK(m.terminated(m.ud, &app, 4, &t) == POD_END_NOT_YET);
    CHECK(!m.finished(m.ud, &app, 4));

    /* Terminated with nothing said of how, or at no time -- a container the
     * runtime lost track of is reported so -- is an instance that writes no
     * more, and one nothing is known of. A reason is a word: anything else
     * in it is not passed on. */
    CHECK(podcache_put(
        pc, pod_text(&a, STATUS_POD("7", "\"containerStatuses\":[{\"name\":\"app\","
                                         "\"restartCount\":4,\"state\":{\"terminated\":{}}},"
                                         "{\"name\":\"side\",\"restartCount\":1,\"state\":"
                                         "{\"terminated\":{\"exitCode\":0,\"finishedAt\":"
                                         "\"0001-01-01T00:00:00Z\"}}},"
                                         "{\"name\":\"late\",\"restartCount\":1,\"state\":"
                                         "{\"terminated\":{\"exitCode\":137,\"reason\":"
                                         "\"ContainerStatusUnknown\",\"finishedAt\":null}}},"
                                         "{\"name\":\"odd\",\"restartCount\":0,\"state\":"
                                         "{\"terminated\":{\"exitCode\":3,\"reason\":"
                                         "\"Not A\\nWord\",\"finishedAt\":"
                                         "\"2026-12-14T12:00:00Z\"}}}]"))));
    pod_identity side = app, odd = app, late = app;
    side.container    = (char *)"side";
    odd.container     = (char *)"odd";
    late.container    = (char *)"late";
    CHECK(m.finished(m.ud, &app, 4));
    CHECK(m.terminated(m.ud, &app, 4, &t) == POD_END_NOT_YET);
    CHECK(m.finished(m.ud, &side, 1));
    CHECK(m.terminated(m.ud, &side, 1, &t) == POD_END_NOT_YET);
    CHECK(m.finished(m.ud, &late, 1));
    CHECK(m.terminated(m.ud, &late, 1, &t) == POD_END_NOT_YET);
    CHECK(m.terminated(m.ud, &odd, 0, &t) == POD_END_KNOWN);
    CHECK_U64((uint64_t)t.exit_code, 3);
    CHECK_STR(t.reason, "Not_A_Word");

    /* A pod that has ended has said all it will, and so has one that is
     * gone and kept for its files. */
    CHECK(podcache_put(pc, pod_text(&a, "{\"metadata\":{\"uid\":\"live-1\",\"namespace\":"
                                        "\"prod\",\"name\":\"api-0\",\"resourceVersion\":\"8\"},"
                                        "\"status\":{\"phase\":\"Failed\",\"containerStatuses\":["
                                        "{\"name\":\"odd\",\"restartCount\":0,\"state\":"
                                        "{\"terminated\":{\"exitCode\":3,\"finishedAt\":"
                                        "\"2026-12-14T12:00:00Z\"}}}]}}")));
    CHECK(m.terminated(m.ud, &odd, 0, &t) == POD_END_KNOWN);
    CHECK_STR(t.reason, "");
    CHECK(m.terminated(m.ud, &app, 4, &t) == POD_END_NEVER);
#undef STATUS_POD
#undef OOM_AT_NOON
#undef ERROR_AT_ELEVEN
#undef TERM_AT_FIVE_PAST

    buf_free(&text);
    podcache_free(pc);
    arena_free(&a);
}

/* A container the runtime has lost track of is reported as waiting with no
 * container named, and with the count and the last state the status had.
 * That last state is the counted instance's own where the container had
 * exited and waited to be started, and the one before's where it ran, and
 * the status does not say which: what is known of how the container's
 * instances ended stays as it is, and nothing is learnt from it. */
static void test_a_lost_container_says_nothing_new(void)
{
    arena a;
    arena_init(&a, 1 << 16);
#define LOST_POD(rv, status)                                                                      \
    "{\"metadata\":{\"uid\":\"live-1\",\"namespace\":\"prod\",\"name\":\"api-0\","                \
    "\"resourceVersion\":\"" rv "\"},\"status\":{\"phase\":\"Running\","                          \
    "\"containerStatuses\":[{\"name\":\"app\",\"restartCount\":3," status "}]}}"
#define TERM_OF_C3                                                                                \
    "\"lastState\":{\"terminated\":{\"exitCode\":143,\"signal\":15,\"reason\":\"Error\","         \
    "\"finishedAt\":\"2026-12-14T12:05:00Z\",\"containerID\":\"containerd://c3\"}}"
    pod_identity app = id_of("prod", "api-0", "live-1");
    app.container    = (char *)"app";
    pod_termination t;

    /* It had exited, and waited: the last state is instance 3's. */
    podcache *pc = fresh(false);
    CHECK(pc != nullptr);
    if (pc) {
        podcache_set_synced(pc, true);
        pod_meta m;
        podcache_pod_meta(pc, &m);
        CHECK(podcache_put(
            pc, pod_text(&a, LOST_POD("1", "\"containerID\":\"containerd://c3\",\"state\":"
                                           "{\"waiting\":{\"reason\":\"CrashLoopBackOff\"}},"
                                           TERM_OF_C3))));
        CHECK(m.terminated(m.ud, &app, 3, &t) == POD_END_KNOWN);
        CHECK(podcache_put(
            pc, pod_text(&a, LOST_POD("2", "\"state\":{\"waiting\":{\"reason\":"
                                           "\"ContainerCreating\"}}," TERM_OF_C3))));
        CHECK(m.terminated(m.ud, &app, 3, &t) == POD_END_KNOWN);
        CHECK_U64((uint64_t)t.exit_code, 143);
        CHECK(m.terminated(m.ud, &app, 2, &t) == POD_END_NEVER);
        CHECK(m.finished(m.ud, &app, 3));
        podcache_free(pc);
    }

    /* Heard of like that first: of neither instance. */
    pc = fresh(false);
    CHECK(pc != nullptr);
    if (pc) {
        podcache_set_synced(pc, true);
        pod_meta m;
        podcache_pod_meta(pc, &m);
        CHECK(podcache_put(
            pc, pod_text(&a, LOST_POD("2", "\"state\":{\"waiting\":{\"reason\":"
                                           "\"ContainerCreating\"}}," TERM_OF_C3))));
        CHECK(m.terminated(m.ud, &app, 3, &t) == POD_END_NOT_YET);
        CHECK(m.terminated(m.ud, &app, 2, &t) == POD_END_NOT_YET);
        CHECK(!m.finished(m.ud, &app, 3));
        podcache_free(pc);
    }
#undef LOST_POD
#undef TERM_OF_C3
    arena_free(&a);
}

/* The annotation kept first can be changed, and a pod stored again is kept by
 * the new one: four short annotations stand ahead of "route", with room for
 * four. Storing it again changes what the cache holds, so the generation
 * moves and files resolve again. With no memory for the new name, the old one
 * stays and nothing changes. */
static void test_the_kept_annotation_can_change(void)
{
    podcache_config cfg = { .max_labels_per_pod = 4, .max_pods = 16,
                            .keep_first = "logagent.dev/sinks" };
    podcache       *pc  = podcache_new(&cfg);
    CHECK(pc != nullptr);
    if (!pc)
        return;
    pod_meta m;
    podcache_pod_meta(pc, &m);

    arena a;
    arena_init(&a, 8192);
    static const char doc[] =
        "{\"metadata\":{\"uid\":\"" UUID_A "\",\"namespace\":\"prod\",\"name\":\"api-0\","
        "\"resourceVersion\":\"1\",\"annotations\":{\"a/1\":\"x\",\"a/2\":\"x\",\"a/3\":\"x\","
        "\"a/4\":\"x\",\"route\":\"cheap\"}}}";
    char *text = arena_calloc(&a, sizeof(doc));
    memcpy(text, doc, sizeof(doc));
    json_value *v = json_parse_object(&a, text, sizeof(doc) - 1);
    CHECK(v != nullptr);

    pod_identity id = id_of("prod", "api-0", UUID_A);
    CHECK(podcache_put(pc, v));
    CHECK(m.annotation(m.ud, &id, "route") == nullptr);
    uint32_t g1 = m.generation(m.ud);

    /* The same name, or none twice, is no change. */
    CHECK(podcache_keep_first(pc, "logagent.dev/sinks") == 0);

    /* No memory is not "no change": whoever asked is told, and asks again. */
    if (memstat_can_fail()) {
        uint64_t failed = memstat_failed();
        memstat_fail_size(sizeof("route"));
        CHECK(podcache_keep_first(pc, "route") < 0);
        memstat_fail_size(0);
        CHECK_U64(memstat_failed(), failed + 1);
        CHECK(podcache_keep_first(pc, "logagent.dev/sinks") == 0); /* still the old one */
    }

    CHECK(podcache_keep_first(pc, "route") == 1);
    CHECK(podcache_keep_first(pc, "route") == 0);
    /* Nothing held changes until the pod is stored again. */
    CHECK_U64(m.generation(m.ud), g1);
    CHECK(podcache_put(pc, v));
    CHECK(m.generation(m.ud) != g1);
    const char *route = m.annotation(m.ud, &id, "route");
    CHECK_STR(route ? route : "", "cheap");

    /* Several, one a line: each is kept, where the pod has it. */
    CHECK(podcache_keep_first(pc, "logagent.dev/sinks\nabsent\nroute") == 1);
    CHECK(podcache_keep_first(pc, "logagent.dev/sinks\nabsent\nroute") == 0);
    CHECK(podcache_put(pc, v));
    route = m.annotation(m.ud, &id, "route");
    CHECK_STR(route ? route : "", "cheap");
    CHECK(m.annotation(m.ud, &id, "absent") == nullptr);
    CHECK(m.annotation(m.ud, &id, "a/3") != nullptr); /* one kept, and three of the four */
    CHECK(m.annotation(m.ud, &id, "a/4") == nullptr);
    /* A line is a whole name: "rout" is not one of them. */
    CHECK(podcache_keep_first(pc, "rout\nroute2") == 1);
    CHECK(podcache_put(pc, v));
    CHECK(m.annotation(m.ud, &id, "route") == nullptr);

    CHECK(podcache_keep_first(pc, "") == 1);
    CHECK(podcache_keep_first(pc, nullptr) == 0);

    arena_free(&a);
    podcache_free(pc);
}

/* ------------------------------------------------------------ namespaces -- */

static json_value *ns_obj(arena *a, const char *uid, const char *name, const char *rv,
                          const char *labels)
{
    char text[512];
    snprintf(text, sizeof(text),
             "{\"metadata\":{\"uid\":\"%s\",\"name\":\"%s\",\"resourceVersion\":\"%s\","
             "\"labels\":%s}}",
             uid, name, rv, labels);
    return pod_text(a, text);
}

/* What the configuration reads by name is kept of a pod's labels as it is of
 * its annotations, and of its namespace's labels: a pod with more labels
 * than are kept -- a platform's, an operator's, each of them unremarkable --
 * still says the version its records carry, wherever that sorts. Four are
 * kept here; five stand ahead of each name. */
static void test_a_label_that_is_read_is_kept(void)
{
    arena a;
    arena_init(&a, 1 << 16);
#define FIVE_AHEAD "\"a1\":\"x\",\"a2\":\"x\",\"a3\":\"x\",\"a4\":\"x\",\"a5\":\"x\""
    static const char POD[] =
        "{\"metadata\":{\"uid\":\"" UUID_A "\",\"namespace\":\"prod\",\"name\":\"api-0\","
        "\"resourceVersion\":\"1\",\"labels\":{" FIVE_AHEAD ",\"version\":\"1.4.2\"}},"
        "\"namespaceLabels\":{" FIVE_AHEAD ",\"team\":\"payments\"}}";
    pod_identity id = id_of("prod", "api-0", UUID_A);

    /* An agent's cache under a control plane: the pod says its namespace's
     * labels itself. */
    podcache_config cfg = { .max_labels_per_pod = 4, .max_pods = 16,
                            .keep_first = "team\nversion" };
    podcache       *pc  = podcache_new(&cfg);
    CHECK(pc != nullptr);
    if (pc) {
        pod_meta m;
        podcache_pod_meta(pc, &m);
        CHECK(podcache_put(pc, pod_text(&a, POD)));
        const char *v = m.label(m.ud, &id, "version");
        CHECK_STR(v ? v : "(cut)", "1.4.2");
        CHECK(m.label(m.ud, &id, "a3") != nullptr); /* and three of the others */
        CHECK(m.label(m.ud, &id, "a4") == nullptr);
        v = m.namespace_label ? m.namespace_label(m.ud, &id, "team") : nullptr;
        CHECK_STR(v ? v : "(cut)", "payments");
        podcache_free(pc);
    }

    /* One that is told its namespaces: the namespace's own labels. */
    cfg.namespaces = true;
    pc             = podcache_new(&cfg);
    CHECK(pc != nullptr);
    if (pc) {
        pod_meta m;
        podcache_pod_meta(pc, &m);
        CHECK(podcache_namespace_put(
            pc, ns_obj(&a, UUID_B, "prod", "1", "{" FIVE_AHEAD ",\"team\":\"payments\"}")));
        podcache_namespace_set_synced(pc);
        CHECK(podcache_put(pc, pod_text(&a, POD)));
        const char *v = m.namespace_label(m.ud, &id, "team");
        CHECK_STR(v ? v : "(cut)", "payments");
        podcache_free(pc);
    }
#undef FIVE_AHEAD
    arena_free(&a);
}

/* No memory for what a pod says is not a pod that says nothing. A pod stored
 * with its labels lost to a failed allocation is one a label rule no longer
 * matches and one whose "ship nowhere" was never said: its lines are dropped
 * or shipped on the strength of nothing. So a pod is stored whole or not at
 * all -- not heard of yet, which everything that asks knows how to wait for,
 * or what it was before. Every allocation of a store is made to fail in
 * turn; a namespace's the same. */
static void test_a_pod_is_stored_whole_or_not_at_all(void)
{
    if (!memstat_can_fail())
        return;
    arena a;
    arena_init(&a, 1 << 16);
#define POD_SAYING(rv, version)                                                                   \
    "{\"metadata\":{\"uid\":\"" UUID_A "\",\"namespace\":\"prod\",\"name\":\"api-0\","            \
    "\"resourceVersion\":\"" rv "\",\"labels\":{\"app\":\"checkout\",\"version\":\"" version      \
    "\"},\"annotations\":{\"logagent.dev/sinks\":\"none\"},"                                      \
    "\"ownerReferences\":[{\"kind\":\"StatefulSet\",\"name\":\"api\",\"controller\":true}]},"     \
    "\"spec\":{\"nodeName\":\"node-a\",\"containers\":[{\"name\":\"app\"}]},"                     \
    "\"status\":{\"podIP\":\"10.0.0.1\",\"containerStatuses\":[{\"name\":\"app\","                \
    "\"restartCount\":2,\"state\":{\"terminated\":{\"exitCode\":137,\"reason\":\"OOMKilled\","   \
    "\"finishedAt\":\"2026-12-14T12:00:00Z\"}},\"lastState\":{\"terminated\":{\"exitCode\":1,"    \
    "\"finishedAt\":\"2026-12-14T11:00:00Z\"}}}]},"                                               \
    "\"namespaceLabels\":{\"team\":\"payments\"}}"
    const json_value *one = pod_text(&a, POD_SAYING("1", "1.4.2"));
    const json_value *two = pod_text(&a, POD_SAYING("2", "1.5.0"));
#undef POD_SAYING
    CHECK(one != nullptr && two != nullptr);
    pod_identity id = id_of("prod", "api-0", UUID_A);
    id.container    = (char *)"app";

    bool new_done = false, known_done = false;
    for (uint64_t k = 1; k < 200 && !(new_done && known_done) && one && two; k++) {
        podcache_config cfg = { .max_labels_per_pod = 8, .max_pods = 16, .track_node = true,
                                .keep_first = "logagent.dev/sinks" };
        podcache       *pc  = podcache_new(&cfg);
        CHECK(pc != nullptr);
        if (!pc)
            break;
        podcache_set_synced(pc, true);
        pod_meta m;
        podcache_pod_meta(pc, &m);

        /* A pod not heard of before. */
        uint64_t failed = memstat_failed();
        memstat_fail_nth(k);
        bool stored = podcache_put(pc, one);
        memstat_fail_nth(0);
        new_done = memstat_failed() == failed;
        const char *said[5];
        if (m.known(m.ud, &id)) {
            said[0] = m.label(m.ud, &id, "app");
            said[1] = m.label(m.ud, &id, "version");
            said[2] = m.annotation(m.ud, &id, "logagent.dev/sinks");
            said[3] = m.owner(m.ud, &id);
            said[4] = m.namespace_label(m.ud, &id, "team");
            CHECK_STR(said[0] ? said[0] : "(none)", "checkout");
            CHECK_STR(said[1] ? said[1] : "(none)", "1.4.2");
            CHECK_STR(said[2] ? said[2] : "(none)", "none");
            CHECK_STR(said[3] ? said[3] : "(none)", "StatefulSet/api");
            CHECK_STR(said[4] ? said[4] : "(none)", "payments");
            CHECK(m.finished(m.ud, &id, 2));
            pod_termination how;
            CHECK(m.terminated(m.ud, &id, 2, &how) == POD_END_KNOWN);
            CHECK(m.terminated(m.ud, &id, 1, &how) == POD_END_KNOWN);
            const pod_entry *e = podcache_node_first(pc, "node-a");
            CHECK(e != nullptr && e->container_count == 1);
        } else {
            CHECK(!stored);
        }
        if (new_done)
            CHECK(stored);

        /* One that is known, saying something new: what it said or what it
         * says, all of it. */
        CHECK(podcache_put(pc, one));
        failed = memstat_failed();
        memstat_fail_nth(k);
        stored = podcache_put(pc, two);
        memstat_fail_nth(0);
        known_done = memstat_failed() == failed;
        CHECK(m.known(m.ud, &id));
        said[0] = m.label(m.ud, &id, "app");
        said[1] = m.label(m.ud, &id, "version");
        said[2] = m.annotation(m.ud, &id, "logagent.dev/sinks");
        said[3] = m.owner(m.ud, &id);
        said[4] = m.namespace_label(m.ud, &id, "team");
        CHECK_STR(said[0] ? said[0] : "(none)", "checkout");
        CHECK_STR(said[1] ? said[1] : "(none)", stored ? "1.5.0" : "1.4.2");
        CHECK_STR(said[2] ? said[2] : "(none)", "none");
        CHECK_STR(said[3] ? said[3] : "(none)", "StatefulSet/api");
        CHECK_STR(said[4] ? said[4] : "(none)", "payments");
        CHECK(m.finished(m.ud, &id, 2));
        const pod_entry *e = podcache_node_first(pc, "node-a");
        CHECK(e != nullptr && e->container_count == 1 && e->name != nullptr);
        if (known_done)
            CHECK(stored);
        podcache_free(pc);
    }
    CHECK(new_done && known_done);

    /* A namespace: its labels, or not known. */
    const json_value *ns1 = ns_obj(&a, UUID_B, "prod", "1", "{\"team\":\"payments\"}");
    const json_value *ns2 = ns_obj(&a, UUID_B, "prod", "2", "{\"team\":\"platform\"}");
    const json_value *bare = pod_text(
        &a, "{\"metadata\":{\"uid\":\"" UUID_A "\",\"namespace\":\"prod\",\"name\":\"api-0\","
            "\"resourceVersion\":\"1\"}}");
    new_done = known_done = false;
    for (uint64_t k = 1; k < 200 && !(new_done && known_done) && ns1 && ns2 && bare; k++) {
        podcache_config cfg = { .max_labels_per_pod = 8, .max_pods = 16, .namespaces = true };
        podcache       *pc  = podcache_new(&cfg);
        CHECK(pc != nullptr);
        if (!pc)
            break;
        podcache_set_synced(pc, true);
        pod_meta m;
        podcache_pod_meta(pc, &m);
        CHECK(podcache_put(pc, bare));
        podcache_namespace_set_synced(pc);

        uint64_t failed = memstat_failed();
        memstat_fail_nth(k);
        bool stored = podcache_namespace_put(pc, ns1);
        memstat_fail_nth(0);
        new_done = memstat_failed() == failed;
        const char *team = m.namespace_label(m.ud, &id, "team");
        if (m.namespace_known(m.ud, &id))
            CHECK_STR(team ? team : "(none)", "payments");
        else
            CHECK(!stored);
        if (new_done)
            CHECK(stored);

        CHECK(podcache_namespace_put(pc, ns1));
        failed = memstat_failed();
        memstat_fail_nth(k);
        stored = podcache_namespace_put(pc, ns2);
        memstat_fail_nth(0);
        known_done = memstat_failed() == failed;
        CHECK(m.namespace_known(m.ud, &id));
        team = m.namespace_label(m.ud, &id, "team");
        CHECK_STR(team ? team : "(none)", stored ? "platform" : "payments");
        if (known_done)
            CHECK(stored);
        podcache_free(pc);
    }
    CHECK(new_done && known_done);
    arena_free(&a);
}

static podcache *fresh_with_namespaces(void)
{
    podcache_config cfg = { .max_labels_per_pod = 8, .max_pods = 16, .namespaces = true };
    return podcache_new(&cfg);
}

static uint32_t g_upserts;
static char     g_upsert_uid[64];

static void count_upserts(void *ud, podcache_op op, const pod_entry *e, const char *prev_node)
{
    (void)ud;
    (void)prev_node;
    if (op == PODCACHE_UPSERT) {
        g_upserts++;
        snprintf(g_upsert_uid, sizeof(g_upsert_uid), "%s", e->uid);
    }
}

/* A pod has its namespace's labels: whichever of the two is heard of first,
 * and again when the namespace's change. A pod whose namespace has not been
 * heard of has none that are known, which is not the same as having none. */
static void test_a_pod_has_its_namespaces_labels(void)
{
    arena a;
    arena_init(&a, 1 << 16);
    podcache *pc = fresh_with_namespaces();
    CHECK(pc != nullptr);
    if (!pc) {
        arena_free(&a);
        return;
    }
    podcache_set_synced(pc, true);
    pod_meta m;
    podcache_pod_meta(pc, &m);
    CHECK(m.namespace_known != nullptr && m.namespace_label != nullptr);
    pod_identity web  = id_of("shop", "web-0", UUID_A);
    pod_identity db   = id_of("data", "db-0", UUID_B);
    pod_identity late = id_of("shop", "web-1", UUID_C);

    /* The pod first: its namespace is not known yet. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "shop", "web-0", "5", "{\"app\":\"web\"}", nullptr,
                               nullptr)));
    CHECK(m.known(m.ud, &web));
    CHECK(!m.namespace_known(m.ud, &web));
    CHECK(m.namespace_label(m.ud, &web, "team") == nullptr);

    /* Then the namespace, in a list that is not complete yet: the pods wait
     * for the whole of it, and are given theirs in one pass when it is. */
    g_upserts = 0;
    podcache_set_observer(pc, count_upserts, nullptr);
    uint32_t gen = m.generation(m.ud);
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-1", "shop", "3",
                                            "{\"team\":\"store\",\"env\":\"prod\"}")));
    CHECK(!podcache_namespace_synced(pc));
    CHECK(!m.namespace_known(m.ud, &web));
    CHECK_U64(g_upserts, 0);
    podcache_namespace_set_synced(pc);
    CHECK(podcache_namespace_synced(pc));
    /* The pod has its labels, and that is a change. */
    CHECK(m.namespace_known(m.ud, &web));
    CHECK_STR(m.namespace_label(m.ud, &web, "team"), "store");
    CHECK_STR(m.namespace_label(m.ud, &web, "env"), "prod");
    CHECK(m.namespace_label(m.ud, &web, "app") == nullptr);
    CHECK(m.generation(m.ud) != gen);
    CHECK_U64(g_upserts, 1);
    CHECK_STR(g_upsert_uid, UUID_A);
    CHECK_U64(podcache_namespace_count(pc), 1);

    /* The namespace first: a pod put after it has them from the start. */
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-2", "data", "4", "{}")));
    CHECK(podcache_put(pc, pod(&a, UUID_B, "data", "db-0", "6", nullptr, nullptr, nullptr)));
    CHECK(m.namespace_known(m.ud, &db));
    CHECK(m.namespace_label(m.ud, &db, "team") == nullptr);
    CHECK(podcache_put(pc, pod(&a, UUID_C, "shop", "web-1", "7", nullptr, nullptr, nullptr)));
    CHECK_STR(m.namespace_label(m.ud, &late, "team"), "store");

    /* Said again as it was -- a relist, a status -- nothing moves and nobody
     * is told. */
    gen       = m.generation(m.ud);
    g_upserts = 0;
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-1", "shop", "8",
                                            "{\"team\":\"store\",\"env\":\"prod\"}")));
    CHECK_U64(m.generation(m.ud), gen);
    CHECK_U64(g_upserts, 0);
    /* And a pod put again without a word of its namespace keeps them. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "shop", "web-0", "9", "{\"app\":\"web2\"}", nullptr,
                               nullptr)));
    CHECK_STR(m.label(m.ud, &web, "app"), "web2");
    CHECK_STR(m.namespace_label(m.ud, &web, "team"), "store");

    /* Relabelled: both of its pods, and only they, change. */
    gen       = m.generation(m.ud);
    g_upserts = 0;
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-1", "shop", "10", "{\"team\":\"retail\"}")));
    CHECK_STR(m.namespace_label(m.ud, &web, "team"), "retail");
    CHECK_STR(m.namespace_label(m.ud, &late, "team"), "retail");
    CHECK(m.namespace_label(m.ud, &web, "env") == nullptr);
    CHECK(m.namespace_label(m.ud, &db, "team") == nullptr);
    CHECK(m.generation(m.ud) != gen);
    CHECK_U64(g_upserts, 2);

    /* A list without it: the namespace is gone from the table, and one
     * newer than the list is not. Its pods keep what they had. */
    podcache_namespace_mark_unseen(pc);
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-2", "data", "4", "{}")));
    podcache_namespace_sweep(pc, 9);
    CHECK_U64(podcache_namespace_count(pc), 2); /* shop is at 10, the list at 9 */
    podcache_namespace_mark_unseen(pc);
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-2", "data", "4", "{}")));
    podcache_namespace_sweep(pc, UINT64_MAX);
    CHECK_U64(podcache_namespace_count(pc), 1);
    CHECK_STR(m.namespace_label(m.ud, &web, "team"), "retail");
    /* Deleted by its UID, and made again under its name. */
    podcache_namespace_remove(pc, "ns-2");
    CHECK_U64(podcache_namespace_count(pc), 0);
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-3", "data", "12", "{\"team\":\"dba\"}")));
    CHECK_STR(m.namespace_label(m.ud, &db, "team"), "dba");

    /* Said complete again, as after every list: nothing to do. */
    gen       = m.generation(m.ud);
    g_upserts = 0;
    podcache_namespace_set_synced(pc);
    CHECK_U64(m.generation(m.ud), gen);
    CHECK_U64(g_upserts, 0);

    podcache_set_observer(pc, nullptr, nullptr);
    podcache_free(pc);
    arena_free(&a);
}

static bool g_ns_written;

static void write_ns_labels(void *ud, podcache_op op, const pod_entry *e, const char *prev_node)
{
    (void)op;
    (void)prev_node;
    buf_reset(ud);
    g_ns_written = podcache_write_namespace_labels(ud, e) == 0;
}

/* A cache that is not told the namespaces -- an agent's, behind a control
 * plane -- has a namespace's labels from the pod it is sent, and from what
 * it wrote down when it last ran. A pod that says nothing of them is one
 * whose are unknown: the control plane does not watch namespaces. */
/* What the cache says of one pod is stamped: the stamp moves when that pod
 * changes, or its namespace's labels, or when it comes or goes, and stays
 * while other pods do. That is what lets what was made of one pod's
 * metadata outlive the changes of the rest of the node. */
static void test_a_pods_stamp_moves_with_that_pod(void)
{
    arena a;
    arena_init(&a, 1 << 16);
    podcache *pc = fresh_with_namespaces();
    CHECK(pc != nullptr);
    if (!pc) {
        arena_free(&a);
        return;
    }
    pod_meta m;
    podcache_pod_meta(pc, &m);
    CHECK(m.changed != nullptr);
    if (!m.changed) {
        podcache_free(pc);
        arena_free(&a);
        return;
    }
    pod_identity web    = id_of("shop", "web-0", UUID_A);
    pod_identity db     = id_of("data", "db-0", UUID_B);
    pod_identity absent = id_of("shop", "web-9", UUID_C);
    pod_identity etcd   = id_of("kube-system", "etcd-node1", HASH_A);

    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-1", "shop", "1", "{\"team\":\"store\"}")));
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-2", "data", "2", "{\"team\":\"dba\"}")));
    podcache_namespace_set_synced(pc);
    CHECK(podcache_put(pc, pod(&a, UUID_A, "shop", "web-0", "3", "{\"app\":\"web\"}", nullptr,
                               nullptr)));
    CHECK(podcache_put(pc, pod(&a, UUID_B, "data", "db-0", "4", "{\"app\":\"db\"}", nullptr,
                               nullptr)));

    /* Before the whole picture no pod is known, whatever is held of it, and
     * the picture completing changes that: any change is this pod's. */
    uint64_t w = m.changed(m.ud, &web);
    CHECK(podcache_put(pc, pod(&a, UUID_B, "data", "db-0", "5", "{\"app\":\"db2\"}", nullptr,
                               nullptr)));
    CHECK(m.changed(m.ud, &web) != w);
    /* The pod itself the last to have changed before it: its stamp then is
     * the cache's generation, and still not what was said before. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "shop", "web-0", "5", "{\"app\":\"web1\"}", nullptr,
                               nullptr)));
    w = m.changed(m.ud, &web);
    podcache_set_synced(pc, true);
    CHECK(m.known(m.ud, &web));
    CHECK(m.changed(m.ud, &web) != w);

    /* Another pod changes: the generation moves, this pod's stamp does not.
     * A pod that is not held, and one found by something other than its
     * UID, have no stamp of their own to stand still. */
    w              = m.changed(m.ud, &web);
    uint64_t d     = m.changed(m.ud, &db);
    uint64_t none  = m.changed(m.ud, &absent);
    uint64_t named = m.changed(m.ud, &etcd);
    uint32_t gen   = m.generation(m.ud);
    CHECK(podcache_put(pc, pod(&a, UUID_B, "data", "db-0", "6", "{\"app\":\"db3\"}", nullptr,
                               nullptr)));
    CHECK(m.generation(m.ud) != gen);
    CHECK_U64(m.changed(m.ud, &web), w);
    CHECK(m.changed(m.ud, &db) != d);
    CHECK(m.changed(m.ud, &absent) != none);
    CHECK(m.changed(m.ud, &etcd) != named);

    /* Said again as it was, nothing moves. */
    d = m.changed(m.ud, &db);
    CHECK(podcache_put(pc, pod(&a, UUID_B, "data", "db-0", "7", "{\"app\":\"db3\"}", nullptr,
                               nullptr)));
    CHECK_U64(m.changed(m.ud, &db), d);

    /* Its own labels. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "shop", "web-0", "8", "{\"app\":\"web2\"}", nullptr,
                               nullptr)));
    CHECK(m.changed(m.ud, &web) != w);
    CHECK_U64(m.changed(m.ud, &db), d);

    /* Its namespace's: the pods of that namespace, and only they. */
    w = m.changed(m.ud, &web);
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-1", "shop", "9", "{\"team\":\"retail\"}")));
    CHECK_STR(m.namespace_label(m.ud, &web, "team"), "retail");
    CHECK(m.changed(m.ud, &web) != w);
    CHECK_U64(m.changed(m.ud, &db), d);

    /* A pod that arrives is a change of what was said of it before. */
    none = m.changed(m.ud, &absent);
    w    = m.changed(m.ud, &web);
    CHECK(podcache_put(pc, pod(&a, UUID_C, "shop", "web-9", "10", nullptr, nullptr, nullptr)));
    CHECK(m.changed(m.ud, &absent) != none);
    CHECK_U64(m.changed(m.ud, &web), w);

    /* And one that goes. */
    podcache_remove(pc, UUID_A);
    CHECK(!m.known(m.ud, &web));
    CHECK(m.changed(m.ud, &web) != w);
    CHECK_U64(m.changed(m.ud, &db), d);

    podcache_free(pc);
    arena_free(&a);
}

static void test_namespace_labels_travel_with_the_pod(void)
{
    arena a;
    arena_init(&a, 1 << 16);
    podcache *cp    = fresh_with_namespaces();
    podcache *agent = fresh(false);
    podcache *back  = fresh(false);
    CHECK(cp != nullptr && agent != nullptr && back != nullptr);
    if (!cp || !agent || !back) {
        podcache_free(cp);
        podcache_free(agent);
        podcache_free(back);
        arena_free(&a);
        return;
    }
    /* A cache that is told none has nothing to wait for. */
    CHECK(podcache_namespace_synced(agent));
    CHECK(!podcache_namespace_put(agent, ns_obj(&a, "ns-1", "shop", "3", "{}")));

    CHECK(podcache_namespace_put(cp, ns_obj(&a, "ns-1", "shop", "3",
                                            "{\"team\":\"st\\\"ore\"}")));
    buf b = BUF_INIT, none = BUF_INIT;
    podcache_set_observer(cp, write_ns_labels, &b);
    CHECK(podcache_put(cp, pod(&a, UUID_A, "shop", "web-0", "5", "{\"app\":\"web\"}", nullptr,
                               nullptr)));
    podcache_set_observer(cp, write_ns_labels, &none);
    CHECK(podcache_put(cp, pod(&a, UUID_B, "other", "x-0", "6", nullptr, nullptr, nullptr)));
    podcache_set_observer(cp, nullptr, nullptr);

    /* What the control plane writes of each, as an agent reads it. */
    podcache_set_synced(agent, true);
    pod_meta m;
    podcache_pod_meta(agent, &m);
    pod_identity web = id_of("shop", "web-0", UUID_A);
    pod_identity x   = id_of("other", "x-0", UUID_B);
    CHECK(g_ns_written);
    CHECK(b.len > 20 && memcmp(b.p, ",\"namespaceLabels\":{", 20) == 0);
    char frame[512];
    snprintf(frame, sizeof(frame),
             "{\"metadata\":{\"uid\":\"" UUID_A "\",\"namespace\":\"shop\",\"name\":\"web-0\","
             "\"resourceVersion\":\"5\"}%.*s}",
             (int)b.len, b.p);
    CHECK(podcache_put(agent, pod_text(&a, frame)));
    CHECK(m.namespace_known(m.ud, &web));
    CHECK_STR(m.namespace_label(m.ud, &web, "team"), "st\"ore");
    CHECK_U64(none.len, 0); /* its namespace is not known: nothing is said */
    CHECK(podcache_put(agent, pod(&a, UUID_B, "other", "x-0", "6", nullptr, nullptr, nullptr)));
    CHECK(m.known(m.ud, &x));
    CHECK(!m.namespace_known(m.ud, &x));

    /* The same pod again with other labels of its namespace, at the version
     * it had: the pod did not change, what it is sent with did. */
    uint32_t gen = m.generation(m.ud);
    CHECK(podcache_put(agent,
                       pod_text(&a, "{\"metadata\":{\"uid\":\"" UUID_A "\",\"namespace\":\"shop\","
                                    "\"name\":\"web-0\",\"resourceVersion\":\"5\"},"
                                    "\"namespaceLabels\":{\"team\":\"retail\"}}")));
    CHECK_STR(m.namespace_label(m.ud, &web, "team"), "retail");
    CHECK(m.generation(m.ud) != gen);
    /* And without them: they are not known any more. */
    CHECK(podcache_put(agent, pod(&a, UUID_A, "shop", "web-0", "5", nullptr, nullptr, nullptr)));
    CHECK(!m.namespace_known(m.ud, &web));
    CHECK(podcache_put(agent,
                       pod_text(&a, "{\"metadata\":{\"uid\":\"" UUID_A "\",\"namespace\":\"shop\","
                                    "\"name\":\"web-0\",\"resourceVersion\":\"5\"},"
                                    "\"namespaceLabels\":{\"team\":\"retail\"}}")));

    /* Written down and taken back, by an agent and by one that is told the
     * namespaces itself and has not been yet. */
    buf saved = BUF_INIT;
    CHECK(podcache_save(agent, &saved) == 0);
    podcache_set_in_use(back, files_read, nullptr);
    g_read = true;
    CHECK_U64(podcache_recall(back, saved.p, saved.len), 2);
    podcache_know_recalled(back);
    pod_meta mb;
    podcache_pod_meta(back, &mb);
    CHECK(mb.namespace_known(mb.ud, &web));
    CHECK_STR(mb.namespace_label(mb.ud, &web, "team"), "retail");
    CHECK(!mb.namespace_known(mb.ud, &x));

    podcache *direct = fresh_with_namespaces();
    CHECK(direct != nullptr);
    if (direct) {
        podcache_set_in_use(direct, files_read, nullptr);
        CHECK_U64(podcache_recall(direct, saved.p, saved.len), 2);
        podcache_set_synced(direct, true);
        pod_meta md;
        podcache_pod_meta(direct, &md);
        /* Listed by the apiserver, which says nothing of namespaces: what
         * was written down stands until the namespace itself is heard. */
        CHECK(podcache_put(direct, pod(&a, UUID_A, "shop", "web-0", "9", nullptr, nullptr,
                                       nullptr)));
        CHECK(md.namespace_known(md.ud, &web));
        CHECK_STR(md.namespace_label(md.ud, &web, "team"), "retail");
        /* The namespace as it was written down: the pod gives up its own
         * copy for the namespace's, and nothing has changed. */
        uint32_t dgen = md.generation(md.ud);
        CHECK(podcache_namespace_put(direct, ns_obj(&a, "ns-1", "shop", "11",
                                                    "{\"team\":\"retail\"}")));
        podcache_namespace_set_synced(direct);
        CHECK_U64(md.generation(md.ud), dgen);
        CHECK_STR(md.namespace_label(md.ud, &web, "team"), "retail");
        CHECK(podcache_namespace_put(direct, ns_obj(&a, "ns-1", "shop", "12",
                                                    "{\"team\":\"now\"}")));
        CHECK_STR(md.namespace_label(md.ud, &web, "team"), "now");
        CHECK(md.generation(md.ud) != dgen);
        podcache_free(direct);
    }
    g_read = false;

    buf_free(&saved);
    buf_free(&b);
    buf_free(&none);
    podcache_free(cp);
    podcache_free(agent);
    podcache_free(back);
    arena_free(&a);
}

void suite_podcache(void)
{
    test_run("podcache/a-pod-has-its-namespaces-labels", test_a_pod_has_its_namespaces_labels);
    test_run("podcache/a-pods-stamp-moves-with-that-pod", test_a_pods_stamp_moves_with_that_pod);
    test_run("podcache/namespace-labels-travel-with-the-pod",
             test_namespace_labels_travel_with_the_pod);
    test_run("podcache/what-is-cut-is-chosen", test_what_is_cut_is_chosen);
    test_run("podcache/how-an-instance-ended", test_how_an_instance_ended);
    test_run("podcache/a-lost-container-says-nothing-new", test_a_lost_container_says_nothing_new);
    test_run("podcache/the-kept-annotation-can-change", test_the_kept_annotation_can_change);
    test_run("podcache/a-label-that-is-read-is-kept", test_a_label_that_is_read_is_kept);
    test_run("podcache/a-pod-is-stored-whole-or-not-at-all",
             test_a_pod_is_stored_whole_or_not_at_all);
    test_run("podcache/not-yet-is-not-no", test_not_yet_is_not_no);
    test_run("podcache/embedded-nul-cannot-shift-the-blob",
             test_embedded_nul_cannot_shift_the_blob);
    test_run("podcache/generation-only-on-change", test_generation_moves_only_on_change);
    test_run("podcache/older-update-ignored", test_older_update_is_ignored);
    test_run("podcache/sweep-respects-watermark", test_sweep_keeps_what_the_snapshot_could_not_know);
    test_run("podcache/static-pod-name-fallback", test_static_pod_falls_back_to_name);
    test_run("podcache/a-deleted-mirror-pod-gives-way-to-the-next",
             test_a_deleted_mirror_pod_gives_way_to_the_next);
    test_run("podcache/a-recall-takes-the-pods-whose-files-are-there",
             test_a_recall_takes_the_pods_whose_files_are_there);
    test_run("podcache/a-deleted-static-pod-is-kept-by-its-hash",
             test_a_deleted_static_pod_is_kept_by_its_hash);
    test_run("podcache/a-recalled-static-pod-answers-for-its-hash",
             test_a_recalled_static_pod_answers_for_its_hash);
    test_run("podcache/node-and-address-indexes", test_node_and_address_indexes);
    test_run("podcache/ended-pod-gives-up-its-address", test_an_ended_pod_gives_up_its_address);
    test_run("podcache/a-shared-address-is-settled-by-the-named-node",
             test_a_shared_address_is_settled_by_the_named_node);
    test_run("podcache/node-index-off-by-default", test_node_index_is_off_by_default);
    test_run("podcache/full-cache-refuses-new", test_full_cache_refuses_new_pods);
    test_run("podcache/a-refused-pod-is-refused-until-it-is-held-or-gone",
             test_a_refused_pod_is_refused_until_it_is_held_or_gone);
    test_run("podcache/a-list-settles-which-pods-are-refused",
             test_a_list_settles_which_pods_are_refused);
    test_run("podcache/refused-pods-past-what-is-noted-are-still-said",
             test_refused_pods_past_what_is_noted_are_still_said);
    test_run("podcache/a-recalled-pod-refused-is-not-once-it-is-a-pod-again",
             test_a_recalled_pod_refused_is_not_once_it_is_a_pod_again);
    test_run("podcache/metadata-bytes-are-capped", test_metadata_bytes_are_capped);
    test_run("podcache/deleted-pod-kept-while-read",
             test_a_deleted_pod_is_kept_while_its_files_are_read);
    test_run("podcache/deleted-pod-put-again", test_a_deleted_pod_put_again_is_a_pod_again);
    test_run("podcache/deleted-pods-kept-ceiling", test_deleted_pods_kept_have_a_ceiling);
    test_run("podcache/a-deleted-pod-is-let-go-once-done-with",
             test_a_deleted_pod_is_let_go_once_done_with);
    test_run("podcache/a-recalled-pod-listed-behind-is-a-pod-again",
             test_a_recalled_pod_listed_behind_is_a_pod_again);
    test_run("podcache/written-down-comes-back", test_what_is_written_down_comes_back);
    test_run("podcache/the-owner-is-the-workload", test_the_owner_is_the_workload);
    test_run("podcache/the-owner-travels-resolved", test_the_owner_travels_resolved);
    test_run("podcache/ended-pods-leave-room", test_ended_pods_do_not_take_the_places_of_live_ones);
    test_run("podcache/finished-is-said", test_finished_is_said);
    test_run("podcache/a-control-plane-gives-up-an-ended-pod",
             test_a_control_plane_gives_up_an_ended_pod_for_a_running_one);
}
