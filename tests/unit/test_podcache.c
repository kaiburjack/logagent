/* Unit tests for the pod cache on its own.
 *
 * Two transports fill the cache, so its results are checked here directly,
 * without an apiserver. The tests focus on three bugs that fail silently: a
 * generation counter that changes when nothing changed, an unknown pod that
 * reads as "no", and an older update that overwrites a newer one.
 */
#include <stdio.h>
#include <string.h>

#include "memstat.h"
#include "metrics.h"
#include "podcache.h"
#include "suites.h"
#include "test.h"

/* Builds a pod object in the form that both transports deliver. */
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

    /* The parser borrows from its input, so the text must live as long as
     * the value. Put it in the same arena. */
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
/* Thirty-two hex digits without dashes. The kubelet names a static pod's
 * directory with such a hash, and the apiserver never issues such a UID. */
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

/* Checks that every pod is "unknown", not "no", until a complete snapshot has
 * been received. This is why a filter waits instead of guessing. A wrong
 * boolean here would make the agent silently collect nothing forever. */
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

    /* The pod is in the cache, but the cache is not synced yet. */
    CHECK(!m.known(m.ud, &id));

    podcache_set_synced(pc, true);
    CHECK(m.known(m.ud, &id));
    CHECK_STR(m.label(m.ud, &id, "app"), "checkout");
    CHECK(m.label(m.ud, &id, "absent") == nullptr);

    podcache_free(pc);
    arena_free(&a);
}

/* Checks that a decoded \u0000 in a label value cannot shift the label blob.
 * The blob is NUL-delimited, so an embedded NUL would break every later
 * pair. The value is truncated at the NUL instead. The walk and the store
 * then agree, and the other labels keep their values. */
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

/* Checks that the generation counter changes only when stored data changes.
 * Four memos in the agent depend on this counter. If it changed without a
 * real change, every open file would look up its labels again and get the
 * same result. The apiserver sends MODIFIED for every status change, and
 * that is most of what it sends. */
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

    /* The same pod again, with a newer resourceVersion but no change to the
     * stored data. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "api-0", "2", "{\"app\":\"checkout\"}", nullptr,
                               nullptr)));
    CHECK_U64(m.generation(m.ud), g1);

    /* A label actually changes. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "api-0", "3", "{\"app\":\"basket\"}", nullptr,
                               nullptr)));
    CHECK(m.generation(m.ud) != g1);

    /* Becoming synced is a change, because every pod not in the cache goes
     * from unknown to absent. Setting synced again is not a change. */
    uint32_t g2 = m.generation(m.ud);
    podcache_set_synced(pc, true);
    uint32_t g3 = m.generation(m.ud);
    CHECK(g3 != g2);
    podcache_set_synced(pc, true);
    CHECK_U64(m.generation(m.ud), g3);

    podcache_free(pc);
    arena_free(&a);
}

/* Checks that an older update is ignored. Two control-plane replicas are not
 * at the same point in the apiserver's stream, so after a reconnect the cache
 * can receive an older version than it has. Applying it would set a label
 * back to an old value. If that label matches an exclude rule, the source is
 * retired, and watcher.c does not revive it. */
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

    /* An update from a replica that is behind. The call succeeds, because
     * the update shows that the pod exists, but it must not change
     * anything. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "api-0", "90", "{\"app\":\"checkout\"}", nullptr,
                               nullptr)));
    CHECK_STR(m.label(m.ud, &id, "app"), "basket");

    /* A newer update is applied. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "api-0", "110", "{\"app\":\"checkout\"}", nullptr,
                               nullptr)));
    CHECK_STR(m.label(m.ud, &id, "app"), "checkout");

    podcache_free(pc);
    arena_free(&a);
}

/* Checks the other half of the same rule. A snapshot from a replica that is
 * behind does not contain pods it has not seen yet. A pod missing from such a
 * snapshot is not proof that the pod was deleted. */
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

    /* A snapshot that contains neither pod, from a source that had read up to
     * version 100. "old" is older than that, so it is really gone. "new" is
     * newer, so its absence means nothing. */
    podcache_mark_unseen(pc);
    CHECK_U64(podcache_sweep(pc, 100), 1);
    CHECK_U64(podcache_count(pc), 1);

    pod_identity gone = id_of("prod", "old", UUID_A);
    CHECK(!m.known(m.ud, &gone));

    /* A complete snapshot, which is a LIST directly from the apiserver,
     * removes every pod it does not contain. */
    podcache_mark_unseen(pc);
    CHECK_U64(podcache_sweep(pc, UINT64_MAX), 1);
    CHECK_U64(podcache_count(pc), 0);

    podcache_free(pc);
    arena_free(&a);
}

/* Checks the lookup by name for static pods. Every pod of a node's own
 * control plane is a static pod. Its log directory has the kubelet's manifest
 * hash, not the mirror pod's UID. A lookup by UID alone finds none of them. */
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

    /* The apiserver gives the mirror pod its own UID, which does not appear
     * in the directory name. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "kube-system", "etcd-node1", "1",
                               "{\"component\":\"etcd\"}", nullptr, nullptr)));

    pod_identity by_hash = id_of("kube-system", "etcd-node1", HASH_A);
    CHECK(m.known(m.ud, &by_hash));
    CHECK_STR(m.label(m.ud, &by_hash, "component"), "etcd");

    /* The lookup by name is only for that case. A directory with a real UID
     * that is not in the cache belongs to a pod the cache has not received.
     * Most often that pod was just deleted and its files are still being
     * read. Using the pod that has the name now would give one workload's
     * lines to another, and a StatefulSet reuses names on every rollout. */
    pod_identity other_uid = id_of("kube-system", "etcd-node1",
                                   "99999999-9999-9999-9999-999999999999");
    CHECK(!m.known(m.ud, &other_uid));

    podcache_free(pc);
    arena_free(&a);
}

/* Checks the control plane's two extra indexes: the pods of each node, and
 * the node of each address. The address index finds a subscriber's node from
 * its connection, not from what the subscriber claims. */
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

/* Checks that an ended pod gives up its address. A pod that has ended keeps
 * its address for as long as the object exists, and the network gives that
 * address to the next pod. The index returns the pod that uses the address
 * now. A subscriber connecting from 10.0.0.1 is on the node of that pod,
 * whatever the order of the two pods in the hash chain. */
#define ENDED(ip, phase) ip "\",\"phase\":\"" phase

static void test_an_ended_pod_gives_up_its_address(void)
{
    arena a;
    arena_init(&a, 8192);

    /* Try both orders. Which of two entries comes first in a hash chain
     * depends on the insertion order, but the result must not. */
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

    /* A pod that ends while it is in the cache gives up the address at that
     * time. A failed pod does the same as one that succeeded. */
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
    /* It is still a pod of the node. Only the address was removed. */
    CHECK(podcache_node_first(pc, "node-a") != nullptr);

    podcache_free(pc);
    arena_free(&a);
}

/* Checks two running pods with the same address. One is on a node that went
 * down, and it keeps the address until the object is deleted. The network
 * has since given the address to the other pod. The node that the
 * subscriber names decides between them, whatever their order in the hash
 * chain. */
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

/* Checks that an agent's cache does not track nodes and returns no node
 * results. */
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

/* Returns the value of the counter `family` for the label `reason`, or of an
 * unlabelled family if `reason` is nullptr. */
static uint64_t counted(const char *family, const char *reason)
{
    return metric_get(metrics_series(
        metrics_define(family, METRIC_COUNTER, "", reason ? "reason" : nullptr), reason));
}

/* Checks that a full cache refuses new pods. A node cannot run this many
 * pods, so something is wrong upstream, and the cache must not grow without
 * limit. Existing pods still update. */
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

    /* A pod that is already in the cache is not refused. */
    CHECK(podcache_put(pc, pod(&a, "uid-1", "prod", "a", "2", "{\"app\":\"x\"}", nullptr, nullptr)));
    CHECK_U64(podcache_count(pc), 2);
    CHECK_U64(counted("logagent_k8s_pods_refused_total", nullptr), 1);

    podcache_free(pc);
    arena_free(&a);
    metrics_reset();
}

/* g_read is what files_read returns for a deleted pod's files, set by each
 * test. g_asked counts the calls. */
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

/* Returns the current number of pods the cache has no room for. */
static uint64_t refused_now(void)
{
    return metric_get(metrics_series(
        metrics_define("logagent_k8s_pods_refused", METRIC_GAUGE, "", nullptr), nullptr));
}

/* Checks the count of refused pods. A pod the cache has no room for has no
 * labels while it exists and the cache is full.
 * logagent_k8s_pods_refused_total counts each refusal, also each time the pod
 * is offered again. logagent_k8s_pods_refused counts each refused pod once,
 * however often it is offered, until it is deleted or stored after all. Free
 * room alone does not end the refusal. The pod stays unknown until it is
 * offered again. */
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

    /* The same pod is offered again with a change. It is refused and counted
     * again, and the gauge still shows one pod. */
    CHECK(!podcache_put(pc, pod(&a, "uid-3", "prod", "c", "2", nullptr, nullptr, nullptr)));
    CHECK_U64(counted("logagent_k8s_pods_refused_total", nullptr), 2);
    CHECK_U64(refused_now(), 1);
    CHECK(!podcache_put(pc, pod(&a, "uid-4", "prod", "d", "1", nullptr, nullptr, nullptr)));
    CHECK_U64(refused_now(), 2);

    /* A change to a stored pod does not affect the gauge. */
    CHECK(podcache_put(pc, pod(&a, "uid-1", "prod", "a", "2", nullptr, nullptr, nullptr)));
    CHECK_U64(refused_now(), 2);

    /* One of the two refused pods is deleted. It was never stored. */
    podcache_remove(pc, "uid-4");
    CHECK_U64(refused_now(), 1);

    /* A stored pod is deleted. Now there is room, but the refused pod stays
     * unknown. */
    podcache_remove(pc, "uid-1");
    CHECK_U64(podcache_count(pc), 1);
    CHECK_U64(refused_now(), 1);

    CHECK(podcache_put(pc, pod(&a, "uid-3", "prod", "c", "3", nullptr, nullptr, nullptr)));
    CHECK_U64(podcache_count(pc), 2);
    CHECK_U64(refused_now(), 0);

    podcache_free(pc);
    arena_free(&a);
}

/* Checks that a list decides which pods are refused. A list contains all
 * existing pods. A refused pod that the list does not contain is gone. A
 * refused pod that the list contains is still refused, and the gauge does
 * not drop while the list is read. A snapshot from a source that is behind
 * says nothing about a pod newer than the version it had read up to. */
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

    /* uid-5 is newer than the version the snapshot's source had read up to.
     * What counts is the version uid-5 was last offered at, not the first.
     * uid-3 is not newer. */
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

    /* A refused pod without a version cannot be compared with the
     * snapshot's version. Any snapshot that does not contain it removes it,
     * as for a stored pod without a version. */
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

/* Checks the gauge when more pods are refused than the cache can record. The
 * gauge must not drop to zero because the cache lost count. */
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

    /* Delete every recorded pod. The pods that were not recorded still exist
     * and are still counted. */
    for (unsigned i = 0; i < PODCACHE_REFUSED_NOTED; i++) {
        snprintf(uid, sizeof(uid), "uid-r%u", i);
        podcache_remove(pc, uid);
    }
    CHECK(refused_now() >= 1);

    /* A list without them ends the refusal. */
    podcache_mark_unseen(pc);
    CHECK(podcache_put(pc, pod(&a, "uid-held", "prod", "a", "1", nullptr, nullptr, nullptr)));
    (void)podcache_sweep(pc, UINT64_MAX);
    CHECK_U64(refused_now(), 0);

    podcache_free(pc);
    arena_free(&a);
}

/* Checks that a deleted pod is kept while its files are still read, so that
 * its last lines are handled like the rest. Lookups by its UID return what
 * they did before, and lookups by its name find nothing. It no longer counts
 * as a pod for the count and the walk. The generation does not change until
 * the pod is removed. That happens at the first deletion or sweep after no
 * file of the pod is read any more. */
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

    /* It is not found by its name, because the next pod of a StatefulSet
     * takes that name. */
    pod_identity by_name = id_of("prod", "web-0", HASH_A);
    CHECK(!m.known(m.ud, &by_name));

    /* The pod is deleted only once. Another delete, or a snapshot without
     * it, does not delete it again. */
    podcache_remove(pc, UUID_A);
    podcache_mark_unseen(pc);
    CHECK_U64(podcache_sweep(pc, UINT64_MAX), 0);
    CHECK_U64(podcache_count(pc), 0);
    CHECK(m.known(m.ud, &id));
    CHECK_U64(m.generation(m.ud), gen);

    /* Its files are no longer read, so the next deletion removes it. */
    g_read = false;
    podcache_remove(pc, "some-other-uid");
    CHECK(!m.known(m.ud, &id));
    CHECK(m.generation(m.ud) != gen);

    /* A deleted pod whose files are not read is not kept at all. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "prod", "web-1", "7", nullptr, nullptr, nullptr)));
    podcache_remove(pc, UUID_A);
    CHECK(!m.known(m.ud, &id));

    podcache_free(pc);
    arena_free(&a);
}

/* Checks that a deleted pod that is put again is a normal pod again. This
 * happens when a control-plane replica had not seen the deletion. The pod can
 * be found by name and is counted, like any pod put after its removal. An
 * older version than the deleted one is not taken. */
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

    /* Deleted again while no file of it is read, the pod is removed for
     * good. */
    g_read = false;
    podcache_remove(pc, UUID_A);
    CHECK_U64(podcache_count(pc), 0);
    pod_identity id = id_of("prod", "web-0", UUID_A);
    CHECK(!m.known(m.ud, &id));

    podcache_free(pc);
    arena_free(&a);
}

/* Checks the limit on kept deleted pods. The cache keeps at most as many
 * deleted pods as it holds live pods. Past that, the pod deleted first is
 * removed first. Without an in-use callback, no deleted pod is kept. */
static void test_deleted_pods_kept_have_a_ceiling(void)
{
    metrics_reset();
    arena a;
    arena_init(&a, 1 << 16);
    podcache *pc = fresh(false); /* max_pods is 16 */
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
    /* The pod removed while its files were still read is counted. Pods
     * removed after no file of them is read are not counted. */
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

/* Parses a pod object given as full JSON text, for tests that need
 * annotations or a status. */
static json_value *pod_text(arena *a, const char *text)
{
    size_t len  = strlen(text);
    char  *copy = arena_calloc(a, len + 1);
    memcpy(copy, text, len);
    return json_parse_object(a, copy, len);
}

/* Builds an ended pod, as the apiserver lists it. */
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

/* Checks that ended pods do not take the places of running pods. A pod that
 * has ended stays in the apiserver until someone deletes it. The pod of a
 * finished Job can stay for days, so a node that runs many Jobs has more
 * ended pods than running ones. At the limit, a running pod takes the place
 * of an ended one. The ended pod is then handled like a deleted pod: it is
 * kept by its UID while its files are read. If ended pods counted like
 * running pods, they would fill the cache, and the next running pod would be
 * refused and get no labels. */
static void test_ended_pods_do_not_take_the_places_of_live_ones(void)
{
    metrics_reset();
    arena a;
    arena_init(&a, 1 << 16);
    podcache *pc = fresh(false); /* max_pods is 16 */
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

    /* Two running pods get room, and every ended pod can still be found by
     * its UID. The two pods given up are kept while their files are read. */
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

    /* An ended pod past the limit is refused, like any pod. A later update
     * of a pod that was given up does not bring it back either. */
    CHECK(!podcache_put(pc, ended(&a, "done-99", "job-99", "1", "Succeeded")));
    pod_identity late = id_of("batch", "job-99", "done-99");
    CHECK(!m.known(m.ud, &late));
    CHECK_U64(podcache_count(pc), 16);
    CHECK_U64(counted("logagent_k8s_pods_refused_total", nullptr), 1);

    /* A running pod that ends keeps its place until a running pod needs
     * it. */
    char text[512];
    snprintf(text, sizeof(text),
             "{\"metadata\":{\"uid\":\"live-1\",\"namespace\":\"prod\",\"name\":\"api-0\","
             "\"resourceVersion\":\"2\",\"labels\":{\"app\":\"api\"}},"
             "\"status\":{\"phase\":\"Failed\"}}");
    CHECK(podcache_put(pc, pod_text(&a, text)));
    CHECK(m.known(m.ud, &live));

    /* Once no file of them is read, the pods that were given up are removed.
     * The ended pods still in the cache stay until the apiserver reports that
     * they are deleted. */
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

/* Checks pod_meta.finished, which returns whether a container has stopped
 * writing. The agent closes the files of a finished container once they are
 * read, instead of keeping them open for as long as the kubelet keeps them.
 * A pod that has ended writes no more. Neither does a container whose status
 * says it has terminated. That is an init container that has run, or a
 * container between an exit and its next start, whose next instance writes
 * its own file. Only a status that says so counts as an end. A pod that is
 * not known, or that was recalled from the agent's saved state without its
 * status, has not ended. */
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

    /* The same status again does not change the generation. */
    uint32_t gen = m.generation(m.ud);
    CHECK(podcache_put(
        pc, pod_text(&a, "{\"metadata\":{\"uid\":\"live-1\",\"namespace\":\"prod\",\"name\":"
                         "\"api-0\",\"resourceVersion\":\"2\"},\"status\":{\"phase\":\"Running\","
                         "\"initContainerStatuses\":[{\"name\":\"init\",\"state\":{\"terminated\":"
                         "{\"exitCode\":0}}}],\"containerStatuses\":[{\"name\":\"app\",\"state\":"
                         "{\"running\":{}}},{\"name\":\"proxy\",\"state\":{\"running\":{}}}]}}")));
    CHECK_U64(m.generation(m.ud), gen);

    /* Its app container exits. The status says so, and the generation
     * changes. Once the container is started again, it writes again. */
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

    /* A terminated state applies to the instance that its restartCount
     * names. It does not apply to the next instance, which the kubelet starts
     * before the status is read. */
    CHECK(podcache_put(
        pc, pod_text(&a, "{\"metadata\":{\"uid\":\"live-1\",\"namespace\":\"prod\",\"name\":"
                         "\"api-0\",\"resourceVersion\":\"5\"},\"status\":{\"phase\":\"Running\","
                         "\"containerStatuses\":[{\"name\":\"app\",\"restartCount\":3,\"state\":"
                         "{\"terminated\":{\"exitCode\":1}}}]}}")));
    CHECK(m.finished(m.ud, &app, 2));
    CHECK(m.finished(m.ud, &app, 3));
    CHECK(!m.finished(m.ud, &app, 4));
    CHECK(m.finished(m.ud, &app, POD_INSTANCE_UNKNOWN));

    /* When a running pod ends, every container is finished. */
    CHECK(podcache_put(pc, pod_text(&a, "{\"metadata\":{\"uid\":\"live-1\",\"namespace\":"
                                        "\"prod\",\"name\":\"api-0\",\"resourceVersion\":\"6\"},"
                                        "\"status\":{\"phase\":\"Failed\"}}")));
    CHECK(m.finished(m.ud, &app, POD_INSTANCE_UNKNOWN));
    CHECK(m.finished(m.ud, &whole, POD_INSTANCE_UNKNOWN));

    /* After a save and a recall, what has ended is still ended. A pod that
     * ended does not run again, and an instance that terminated does not
     * write again. A terminated state without a restartCount is not
     * recalled. It would apply to every instance, so it may be wrong for the
     * instance that runs after the restart. */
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

/* A static pod's mirror pod, as the apiserver serves it. It has its own UID,
 * and an annotation with the hash of the manifest. The hash names the pod's
 * log directory. */
#define HASH_B "fedcba9876543210fedcba9876543210"
#define MIRROR_ETCD(uid, rv, component, hash)                                                      \
    "{\"metadata\":{\"uid\":\"" uid "\",\"namespace\":\"kube-system\",\"name\":\"etcd-node1\","     \
    "\"resourceVersion\":\"" rv "\",\"labels\":{\"component\":\"" component "\"},"                 \
    "\"annotations\":{\"kubernetes.io/config.mirror\":\"" hash "\"}}}"

/* An in-use callback for one directory. It reports files as read only under
 * `g_read_uid`, the UID field of their directory. */
static const char *g_read_uid;

static bool files_read_under(void *ud, const char *ns, const char *name, const char *uid)
{
    (void)ud;
    (void)ns;
    (void)name;
    return g_read_uid && uid && strcmp(uid, g_read_uid) == 0;
}

/* Checks that a deleted static pod is kept by its manifest hash. A static
 * pod's manifest can be removed while its files are still read, for example
 * because a sink is behind. The kubelet then stops the pod and the mirror pod
 * is deleted. The files are read under the manifest's hash, never the mirror
 * pod's UID, and the hash keeps the pod in the cache. So the rest of its
 * lines are routed and parsed with its labels, found by the hash. An edited
 * manifest creates a new mirror pod with the same name. The old directory
 * returns the old pod while that pod is kept. After the old pod is removed,
 * the old directory returns nothing, and never the new manifest's labels. */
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

/* Checks a mirror pod that is deleted while its static pod keeps running,
 * for example with `kubectl delete`. The kubelet then creates a new mirror
 * pod for the same manifest. The directory under the manifest's hash now
 * belongs to the new mirror pod, and the old one is removed. If the old one
 * were kept for the directory, it would stay in memory, and in the agent's
 * saved pods, until the static pod stopped. */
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
    /* A buf is not NUL-terminated (util.h), so add a NUL before searching
     * it. */
    buf saved = BUF_INIT;
    CHECK(podcache_save(pc, &saved) == 0);
    MUST_OK(buf_putc(&saved, '\0'));
    CHECK(saved.p && strstr(saved.p, UUID_B) != nullptr);
    CHECK(!saved.p || strstr(saved.p, UUID_A) == nullptr);
    buf_free(&saved);

    /* The other order: the next mirror pod arrives first, then the deletion
     * of the old one. */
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

/* The two directories whose files are still on the node. */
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

/* Checks that a recall at the limit for deleted pods keeps the pods whose
 * files are still on the node, not the ones that come first in the saved
 * state. A pod whose files are gone is removed at the next reap anyway. If it
 * were recalled first, it would take the place of a pod whose files are
 * there, and those files would be read without their labels. */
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

/* Checks that a static pod saved and recalled across a restart is kept while
 * its files are read under its hash, and is found by its directory. The
 * mirror pod's manifest hash is saved with it, even when the pod has too many
 * other annotations to keep. */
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

/* Checks that a deleted pod is kept while its files are read, and removed
 * once they are not. podcache_reap checks this even when no other pod is
 * deleted. Ended pods given up to make room are kept the same way, under the
 * same limit, and the limit holds while they are given up. */
static void test_a_deleted_pod_is_let_go_once_done_with(void)
{
    metrics_reset();
    arena a;
    arena_init(&a, 1 << 16);
    podcache *pc = fresh(false); /* max_pods is 16 */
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

    /* Its files are no longer read, and nothing else happens. */
    g_read = false;
    podcache_reap(pc);
    CHECK(!m.known(m.ud, &gone));
    CHECK(m.generation(m.ud) != gen);

    /* Sixteen ended pods fill the cache, and the files of each are still
     * read. */
    g_read = true;
    for (int i = 0; i < 16; i++) {
        char uid[16], name[16];
        snprintf(uid, sizeof(uid), "done-%02d", i);
        snprintf(name, sizeof(name), "job-%02d", i);
        CHECK(podcache_put(pc, ended(&a, uid, name, "1", "Succeeded")));
    }
    /* Running pods take their places and then end, and more running pods
     * take theirs. Thirty-two pods are given up, and the files of each are
     * still read. At most sixteen of them are kept at any time, and the pod
     * given up first is removed first. */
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
    /* Sixteen live pods and sixteen deleted pods. */
    CHECK_U64(podcache_count(pc), 16);
    CHECK_U64(kept, 32);

    podcache_free(pc);
    arena_free(&a);
    metrics_reset();
}

/* Checks that a pod recalled after a restart is a normal pod again when a
 * snapshot lists it, even at an older version than the saved one. This
 * happens when a control-plane replica is further behind than the one the
 * agent last received from. If the pod stayed deleted, it would not be
 * counted or found by name. It would also be removed by the limit on deleted
 * pods, or once no file of it is read, and a running pod would lose its
 * labels. */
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

    /* It is a normal pod, not a kept deleted pod, so it stays even when none
     * of its files is read. */
    g_read = false;
    podcache_reap(pc);
    CHECK_U64(podcache_count(pc), 1);
    g_read = true;

    /* A pod is recalled and then its deletion is received. An older listing
     * after that is stale and does not bring the pod back. */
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

/* Checks that a recalled pod offered while the cache is full is refused,
 * like any pod, and can still be found by its UID. When there is room and a
 * snapshot lists it, even at an older version than the saved one, it is a
 * normal pod again and no longer refused. */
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

    /* Now there is room. The recalled pod is still kept by its UID only, and
     * still counts as refused. */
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

/* Checks that a control plane gives up an ended pod for a running one. A
 * control plane keeps ended pods and sends them to its agents, because an
 * agent that was down while a pod ran and ended cannot learn about it any
 * other way. At the limit, the control plane gives up an ended pod for a
 * running one, instead of refusing the running pod and its labels. Its agents
 * receive a deletion for the ended pod. An ended pod past the limit is
 * refused, like any pod. */
static void test_a_control_plane_gives_up_an_ended_pod_for_a_running_one(void)
{
    arena a;
    arena_init(&a, 1 << 16);
    podcache *pc = fresh(true); /* max_pods is 16 */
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

/* Builds a pod with these ownerReferences and labels, as the apiserver lists
 * it. */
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

/* Checks how the cache finds the workload that owns a pod. The pods of a
 * Deployment and of an Argo Rollout are owned by a ReplicaSet whose name is
 * the workload's name plus the template hash. The hash is also a label on
 * the pod, so the workload's name is the ReplicaSet name without the hash.
 * For every other controller, the owner is the one its reference names. Only
 * the reference marked as the controller counts. */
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
        /* A workload name with dashes keeps them. */
        { "dep2", RS("checkout-api-v2-5c4b"), "{\"pod-template-hash\":\"5c4b\"}",
          "Deployment/checkout-api-v2" },
        { "ro", RS("checkout-6b5d4f7c8"), "{\"rollouts-pod-template-hash\":\"6b5d4f7c8\"}",
          "Rollout/checkout" },
        /* A ReplicaSet that a user created: its pods have no hash, or its
         * name does not end in the hash, or its name is only the hash. */
        { "rs", RS("plain"), "{\"app\":\"x\"}", "ReplicaSet/plain" },
        { "rs2", RS("web-7d9f8b6c4"), "{\"pod-template-hash\":\"other\"}",
          "ReplicaSet/web-7d9f8b6c4" },
        { "rs3", RS("-7d9f"), "{\"pod-template-hash\":\"7d9f\"}", "ReplicaSet/-7d9f" },
        /* A ReplicaSet of another API group is not an apps/v1 ReplicaSet. */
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
        /* No owner is found for: owners without a controller, no owners, a
         * kind that would break the Kind/name form, and a reference without a
         * name. */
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

    /* When a controller adopts a pod, for example a ReplicaSet that adopts
     * an orphan, other rules can match the pod. So the generation changes. */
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

/* Checks that the control plane's messages and the agent's saved state
 * contain the resolved owner, and that reading either back gives the same
 * owner. A Deployment's pod keeps the Deployment as its owner, even when the
 * hash label was cut because the pod has too many labels. */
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

    /* The owner, written as the control plane writes it, reads back
     * unchanged. */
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

/* Checks what an agent saves and recalls across a restart. Every pod comes
 * back as deleted, also one that was deleted and kept for its files.
 * Lookups return what they did before, with labels and annotations byte for
 * byte. A snapshot that still contains a pod makes it a normal pod again,
 * with the snapshot's data. A recalled pod whose files are not read is
 * removed at the sweep. */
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
    podcache_remove(pc, "uid-2"); /* still kept, because its files are read */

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

    /* A second recall adds nothing. Lines that are not pods are skipped. */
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

/* Checks the limit on how much memory one pod can use in the cache. Memory
 * budgets are based on this limit.
 *
 * An annotation is user input, and some controllers write very large ones.
 * last-applied-configuration holds the whole manifest. Without a byte limit,
 * the cache's size would depend on what other controllers write into
 * annotations, and the control plane's memory request would no longer be a
 * real bound. Two cases get past a limit on the *number* of entries, and both
 * are tested here: one pair that is too large on its own, and many pairs that
 * are each of normal size.
 */
static void test_metadata_bytes_are_capped(void)
{
    /* Allow far more entries than the byte limit permits, so that the test
     * checks the bytes and not the count. */
    podcache_config cfg = { .max_labels_per_pod = 256, .max_pods = 16, .track_node = true };
    podcache       *pc  = podcache_new(&cfg);
    CHECK(pc != nullptr);
    if (!pc)
        return;

    arena a;
    arena_init(&a, 1 << 20);

    /* Many pairs of normal size, 25 KB in total. */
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
        /* Some of them are kept, not all, and never more than the limit. */
        CHECK(bytes > 0);
        CHECK(bytes <= 4096);
        CHECK(e->ann_count < 250);
    }

    /* One pair that is too large on its own is left out. The pair after it
     * is kept. In the apiserver's key order, such a pair comes after
     * last-applied-configuration. */
    buf huge = BUF_INIT;
    for (int i = 0; i < 262144; i++)
        MUST_OK(buf_putc(&huge, 'v'));
    /* A buf is not NUL-terminated (see util.h), and the "%s" below reads
     * until it finds a NUL. So add a NUL here. The test is about a 256 KB
     * annotation, and the NUL after it does not matter. */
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

/* Checks which metadata is cut when a pod has too much. The cut is chosen,
 * not just the entries that sort last. Here a pod has sixty annotations that
 * sort before the one that names its sinks, for example from a mesh or a
 * monitoring agent, and only thirty-two are kept. The sinks annotation is
 * among the thirty-two, because keep_first names it. Of the rest, short
 * entries are kept before long ones. So a rule on a tier annotation still
 * finds it after six kilobytes of status annotations. The cut entries are
 * counted. */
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

    /* Sixty that sort before "logagent.dev/sinks", four long ones of 1.5 KB
     * each that sort before everything, and a short one that sorts last. */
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
        /* There are thirty-two short ones, so no long one is kept. */
        CHECK(!longs);
    }
    /* Sixty-six pairs, thirty-two kept, so thirty-four cut. */
    CHECK_U64(metric_get(metrics_series(
                  metrics_define("logagent_k8s_metadata_cut_total", METRIC_COUNTER, "", nullptr),
                  nullptr)),
              34);
    podcache_free(pc);

    /* With room in the count, the short one that sorts last is kept, and
     * then as many long ones as fit in the byte limit. */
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
            /* Sixty-two short pairs take about 900 bytes. Two long ones fit
             * in the rest of the 4096 bytes, and two do not. */
            CHECK_U64(longs, 2);
        }
        podcache_free(pc);
    }

    buf_free(&ann);
    buf_free(&b);
    arena_free(&a);
    metrics_reset();
}

/* Checks how the cache reads how a container instance ended. The pod's
 * status has this in two places. `state.terminated` describes the instance
 * that the restart count names. `lastState.terminated` describes the instance
 * before it. While the container waits to be started again,
 * `lastState.terminated` describes that same instance instead. The status
 * then names it by the same container ID in both places, and that instance
 * writes no more either. Each end is stored for its instance, which names the
 * file it wrote, and for nothing else. A status without an exit code or
 * without a time does not say how any instance ended. */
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

    /* A pod that is not in the cache may still appear. */
    CHECK(m.terminated(m.ud, &none, 0, &t) == POD_END_NOT_YET);

    /* The container exited and was not started again. The status says how
     * the counted instance ended, and how the one before it ended. */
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
    /* No status describes an earlier instance any more. A later status may
     * describe a later instance. */
    CHECK(m.terminated(m.ud, &app, 0, &t) == POD_END_NEVER);
    CHECK(m.terminated(m.ud, &app, 3, &t) == POD_END_NOT_YET);
    CHECK(m.terminated(m.ud, &app, POD_INSTANCE_UNKNOWN, &t) == POD_END_NEVER);
    CHECK(m.terminated(m.ud, &init, 0, &t) == POD_END_KNOWN);
    CHECK_U64((uint64_t)t.exit_code, 0);
    CHECK_STR(t.reason, "Completed");
    CHECK(m.finished(m.ud, &app, 2));

    /* The control plane's messages and the agent's saved state contain the
     * same information. Read back, each instance ended as before. */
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
        /* A recalled pod may still be listed with a newer status. */
        CHECK(m2.terminated(m2.ud, &app, 3, &t) == POD_END_NOT_YET);
        CHECK(m2.finished(m2.ud, &app, 2));
        CHECK(!m2.finished(m2.ud, &app, 3));
        podcache_free(again);
    }

    /* The container is started again. The status counts the new, running
     * instance, and says how the last one ended. */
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
    /* An instance that is known to have ended writes no more, and neither
     * does an earlier one. The running instance does write. */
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

    /* The container exits again and waits to be started. The status still
     * counts that instance and names its container, and lastState says how it
     * ended. It writes no more. */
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

    /* The same status again does not change the generation. */
    gen = m.generation(m.ud);
    CHECK(podcache_put(
        pc, pod_text(&a, STATUS_POD("4", "\"containerStatuses\":[{\"name\":\"app\","
                                         "\"restartCount\":3,\"containerID\":"
                                         "\"containerd://c3\",\"state\":{\"waiting\":{\"reason\":"
                                         "\"CrashLoopBackOff\"}},\"lastState\":{\"terminated\":"
                                         TERM_AT_FIVE_PAST "}}]"))));
    CHECK_U64(m.generation(m.ud), gen);

    /* The container waits, and the runtime has created it but not started
     * it, or has not created it yet. lastState is the instance before the
     * counted one, with another container ID, and the counted instance has
     * not ended. */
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

    /* A terminated state without an exit code, or without a time, means the
     * instance writes no more, but nothing is known about how it ended. The
     * runtime reports a container it lost track of this way. A reason must be
     * a single word, and other characters in it are replaced with '_'. */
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

    /* A pod that has ended reports no further status, and neither does a pod
     * that is deleted and kept for its files. */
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

/* Checks a container that the runtime has lost track of. Its status is
 * waiting, without a container ID, and with the restart count and lastState
 * it had before. That lastState describes the counted instance if the
 * container had exited and was waiting, or the instance before it if the
 * container was running. The status does not say which. So what the cache
 * knows about how the instances ended stays unchanged, and nothing new is
 * learned. */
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

    /* The container had exited and was waiting, so lastState describes
     * instance 3. */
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

    /* If this lost status is the first one the cache receives, nothing is
     * known about either instance. */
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

/* Checks that the annotation kept first can be changed, and that a pod
 * stored again keeps the new one. Here four short annotations sort before
 * "route", and there is room for four. Storing the pod again changes what the
 * cache holds, so the generation changes and files look up their metadata
 * again. If there is no memory for the new name, the old name stays and
 * nothing changes. */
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

    /* The same name, or no name twice, is not a change. */
    CHECK(podcache_keep_first(pc, "logagent.dev/sinks") == 0);

    /* Out of memory is not the same as "no change". The caller gets an
     * error and must call again. */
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
    /* The stored data does not change until the pod is stored again. */
    CHECK_U64(m.generation(m.ud), g1);
    CHECK(podcache_put(pc, v));
    CHECK(m.generation(m.ud) != g1);
    const char *route = m.annotation(m.ud, &id, "route");
    CHECK_STR(route ? route : "", "cheap");

    /* Several names, one per line. Each is kept if the pod has it. */
    CHECK(podcache_keep_first(pc, "logagent.dev/sinks\nabsent\nroute") == 1);
    CHECK(podcache_keep_first(pc, "logagent.dev/sinks\nabsent\nroute") == 0);
    CHECK(podcache_put(pc, v));
    route = m.annotation(m.ud, &id, "route");
    CHECK_STR(route ? route : "", "cheap");
    CHECK(m.annotation(m.ud, &id, "absent") == nullptr);
    CHECK(m.annotation(m.ud, &id, "a/3") != nullptr); /* route plus three of the four */
    CHECK(m.annotation(m.ud, &id, "a/4") == nullptr);
    /* Each line is a whole name, so "rout" does not keep "route". */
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

/* Checks that labels the configuration reads by name are kept first, as for
 * annotations, and also for namespace labels. A pod can have more labels
 * than are kept, for example from a platform or an operator. The cache still
 * keeps the version label that its records carry, wherever that label sorts.
 * Here four are kept, and five sort before each name. */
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

    /* An agent's cache under a control plane. The pod object carries its
     * namespace's labels. */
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

    /* A cache that receives namespaces reads the namespace's own labels. */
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

/* Checks that a pod is stored whole or not at all. Out of memory must not
 * look like a pod without metadata. If a failed allocation lost a pod's
 * labels, a label rule would no longer match it, and its "ship nowhere"
 * annotation would be lost. Its lines would then be dropped or shipped for no
 * reason. So a failed store leaves the pod unknown, which every caller knows
 * how to wait for, or leaves its previous state. Each allocation of a store
 * is made to fail in turn, and the same for a namespace. */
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

        /* A pod that is not in the cache yet. */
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
            CHECK(e != nullptr);
        } else {
            CHECK(!stored);
        }
        if (new_done)
            CHECK(stored);

        /* A known pod with a change. The cache has either all of the old
         * data or all of the new data. */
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
        CHECK(e != nullptr && e->name != nullptr);
        if (known_done)
            CHECK(stored);
        podcache_free(pc);
    }
    CHECK(new_done && known_done);

    /* A namespace has all of its labels, or is unknown. */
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

/* Checks that a pod has its namespace's labels, whichever of the two the
 * cache receives first, and that they follow changes of the namespace. If
 * the namespace has not been received, the pod's namespace labels are
 * unknown. That is not the same as having no labels. */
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

    /* The pod comes first, so its namespace is not known yet. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "shop", "web-0", "5", "{\"app\":\"web\"}", nullptr,
                               nullptr)));
    CHECK(m.known(m.ud, &web));
    CHECK(!m.namespace_known(m.ud, &web));
    CHECK(m.namespace_label(m.ud, &web, "team") == nullptr);

    /* Then the namespace arrives, in a list that is not complete yet. The
     * pods wait for the whole list, and get their namespace labels in one
     * pass when it is complete. */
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
    /* The pod now has the namespace labels, and that is a change. */
    CHECK(m.namespace_known(m.ud, &web));
    CHECK_STR(m.namespace_label(m.ud, &web, "team"), "store");
    CHECK_STR(m.namespace_label(m.ud, &web, "env"), "prod");
    CHECK(m.namespace_label(m.ud, &web, "app") == nullptr);
    CHECK(m.generation(m.ud) != gen);
    CHECK_U64(g_upserts, 1);
    CHECK_STR(g_upsert_uid, UUID_A);
    CHECK_U64(podcache_namespace_count(pc), 1);

    /* When the namespace comes first, a pod put after it has the labels
     * from the start. */
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-2", "data", "4", "{}")));
    CHECK(podcache_put(pc, pod(&a, UUID_B, "data", "db-0", "6", nullptr, nullptr, nullptr)));
    CHECK(m.namespace_known(m.ud, &db));
    CHECK(m.namespace_label(m.ud, &db, "team") == nullptr);
    CHECK(podcache_put(pc, pod(&a, UUID_C, "shop", "web-1", "7", nullptr, nullptr, nullptr)));
    CHECK_STR(m.namespace_label(m.ud, &late, "team"), "store");

    /* The same namespace again, for example from a relist, changes nothing
     * and does not call the observer. */
    gen       = m.generation(m.ud);
    g_upserts = 0;
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-1", "shop", "8",
                                            "{\"team\":\"store\",\"env\":\"prod\"}")));
    CHECK_U64(m.generation(m.ud), gen);
    CHECK_U64(g_upserts, 0);
    /* A pod put again without namespace data keeps its namespace labels. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "shop", "web-0", "9", "{\"app\":\"web2\"}", nullptr,
                               nullptr)));
    CHECK_STR(m.label(m.ud, &web, "app"), "web2");
    CHECK_STR(m.namespace_label(m.ud, &web, "team"), "store");

    /* The namespace's labels change. Both of its pods change, and no other
     * pod. */
    gen       = m.generation(m.ud);
    g_upserts = 0;
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-1", "shop", "10", "{\"team\":\"retail\"}")));
    CHECK_STR(m.namespace_label(m.ud, &web, "team"), "retail");
    CHECK_STR(m.namespace_label(m.ud, &late, "team"), "retail");
    CHECK(m.namespace_label(m.ud, &web, "env") == nullptr);
    CHECK(m.namespace_label(m.ud, &db, "team") == nullptr);
    CHECK(m.generation(m.ud) != gen);
    CHECK_U64(g_upserts, 2);

    /* A list without the namespace removes it from the table, unless the
     * namespace is newer than the list. Its pods keep the labels they had. */
    podcache_namespace_mark_unseen(pc);
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-2", "data", "4", "{}")));
    podcache_namespace_sweep(pc, 9);
    CHECK_U64(podcache_namespace_count(pc), 2); /* shop is at 10, the list at 9 */
    podcache_namespace_mark_unseen(pc);
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-2", "data", "4", "{}")));
    podcache_namespace_sweep(pc, UINT64_MAX);
    CHECK_U64(podcache_namespace_count(pc), 1);
    CHECK_STR(m.namespace_label(m.ud, &web, "team"), "retail");
    /* The namespace is deleted by its UID and created again with the same
     * name. */
    podcache_namespace_remove(pc, "ns-2");
    CHECK_U64(podcache_namespace_count(pc), 0);
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-3", "data", "12", "{\"team\":\"dba\"}")));
    CHECK_STR(m.namespace_label(m.ud, &db, "team"), "dba");

    /* Marking the namespaces synced again, as after every list, does
     * nothing. */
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

/* Checks the per-pod change stamp, pod_meta.changed. The stamp changes when
 * the pod changes, when its namespace's labels change, or when the pod is
 * added or removed. It stays the same when other pods change. So results
 * computed from one pod's metadata stay valid while other pods on the node
 * change. */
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

    /* Before the cache is synced, no pod is known, whatever the cache holds.
     * Syncing changes that, so any change before it counts as a change of
     * this pod. */
    uint64_t w = m.changed(m.ud, &web);
    CHECK(podcache_put(pc, pod(&a, UUID_B, "data", "db-0", "5", "{\"app\":\"db2\"}", nullptr,
                               nullptr)));
    CHECK(m.changed(m.ud, &web) != w);
    /* If the pod itself was the last to change before syncing, its stamp is
     * the cache's generation. The stamp still changes when the cache is
     * synced. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "shop", "web-0", "5", "{\"app\":\"web1\"}", nullptr,
                               nullptr)));
    w = m.changed(m.ud, &web);
    podcache_set_synced(pc, true);
    CHECK(m.known(m.ud, &web));
    CHECK(m.changed(m.ud, &web) != w);

    /* Another pod changes. The generation changes, and this pod's stamp does
     * not. A pod that is not in the cache, and a pod found by something other
     * than its UID, have no stamp of their own, so their stamp changes. */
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

    /* The same pod again changes nothing. */
    d = m.changed(m.ud, &db);
    CHECK(podcache_put(pc, pod(&a, UUID_B, "data", "db-0", "7", "{\"app\":\"db3\"}", nullptr,
                               nullptr)));
    CHECK_U64(m.changed(m.ud, &db), d);

    /* A change to the pod's own labels. */
    CHECK(podcache_put(pc, pod(&a, UUID_A, "shop", "web-0", "8", "{\"app\":\"web2\"}", nullptr,
                               nullptr)));
    CHECK(m.changed(m.ud, &web) != w);
    CHECK_U64(m.changed(m.ud, &db), d);

    /* A change to its namespace's labels changes the stamps of that
     * namespace's pods, and no others. */
    w = m.changed(m.ud, &web);
    CHECK(podcache_namespace_put(pc, ns_obj(&a, "ns-1", "shop", "9", "{\"team\":\"retail\"}")));
    CHECK_STR(m.namespace_label(m.ud, &web, "team"), "retail");
    CHECK(m.changed(m.ud, &web) != w);
    CHECK_U64(m.changed(m.ud, &db), d);

    /* A pod that is added changes its stamp. */
    none = m.changed(m.ud, &absent);
    w    = m.changed(m.ud, &web);
    CHECK(podcache_put(pc, pod(&a, UUID_C, "shop", "web-9", "10", nullptr, nullptr, nullptr)));
    CHECK(m.changed(m.ud, &absent) != none);
    CHECK_U64(m.changed(m.ud, &web), w);

    /* So does a pod that is removed. */
    podcache_remove(pc, UUID_A);
    CHECK(!m.known(m.ud, &web));
    CHECK(m.changed(m.ud, &web) != w);
    CHECK_U64(m.changed(m.ud, &db), d);

    podcache_free(pc);
    arena_free(&a);
}

/* Checks that namespace labels travel with the pod. A cache that does not
 * receive namespaces, such as an agent's behind a control plane, gets a
 * namespace's labels from the pod objects it receives, and from the state it
 * saved in its last run. A pod object without namespace labels means that
 * they are unknown, for example because the control plane does not watch
 * namespaces. */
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
    /* A cache that does not receive namespaces has nothing to wait for. */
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

    /* The control plane's output for each pod, as an agent reads it. */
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
    CHECK_U64(none.len, 0); /* namespace unknown, nothing written */
    CHECK(podcache_put(agent, pod(&a, UUID_B, "other", "x-0", "6", nullptr, nullptr, nullptr)));
    CHECK(m.known(m.ud, &x));
    CHECK(!m.namespace_known(m.ud, &x));

    /* The same pod again, at the same version, with other namespace labels.
     * The pod did not change, but its namespace labels did. */
    uint32_t gen = m.generation(m.ud);
    CHECK(podcache_put(agent,
                       pod_text(&a, "{\"metadata\":{\"uid\":\"" UUID_A "\",\"namespace\":\"shop\","
                                    "\"name\":\"web-0\",\"resourceVersion\":\"5\"},"
                                    "\"namespaceLabels\":{\"team\":\"retail\"}}")));
    CHECK_STR(m.namespace_label(m.ud, &web, "team"), "retail");
    CHECK(m.generation(m.ud) != gen);
    /* Without namespace labels, they are no longer known. */
    CHECK(podcache_put(agent, pod(&a, UUID_A, "shop", "web-0", "5", nullptr, nullptr, nullptr)));
    CHECK(!m.namespace_known(m.ud, &web));
    CHECK(podcache_put(agent,
                       pod_text(&a, "{\"metadata\":{\"uid\":\"" UUID_A "\",\"namespace\":\"shop\","
                                    "\"name\":\"web-0\",\"resourceVersion\":\"5\"},"
                                    "\"namespaceLabels\":{\"team\":\"retail\"}}")));

    /* Save and recall, by an agent, and by a cache that receives namespaces
     * itself but has not received them yet. */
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
        /* The pod is listed by the apiserver, which sends no namespace
         * labels. The saved labels stay until the namespace itself is
         * received. */
        CHECK(podcache_put(direct, pod(&a, UUID_A, "shop", "web-0", "9", nullptr, nullptr,
                                       nullptr)));
        CHECK(md.namespace_known(md.ud, &web));
        CHECK_STR(md.namespace_label(md.ud, &web, "team"), "retail");
        /* The namespace arrives with the saved labels. The pod switches from
         * its own copy to the namespace's labels, and nothing changes. */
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
