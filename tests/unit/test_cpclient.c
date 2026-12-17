/* test_cpclient.c -- tests for a subscription to a control-plane replica. The
 * tests run the client against a stub replica on the stopped clock (mono.h).
 *
 * The docguard tests check the guard's rules on a clock the tests control.
 * These tests check the client that uses the guard: when it counts the time a
 * document has been delayed, and when it does not. A running agent needs five
 * minutes to show either case. Here it is one step of the clock.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "cpclient.h"
#include "docguard.h"
#include "loop.h"
#include "mono.h"
#include "suites.h"
#include "test.h"

/* Records the documents the agent applied: how many, and the version of the
 * last one. */
typedef struct {
    unsigned taken;
    uint64_t rv;
} took;

static bool take(void *ud, const char *text, size_t len, uint64_t rv)
{
    (void)text;
    (void)len;
    took *t = ud;
    t->taken++;
    t->rv = rv;
    return true;
}

/* A stub replica: a listener on a loopback port that the kernel picks. */
typedef struct {
    int  listener;
    char endpoint[32];
} replica;

static bool replica_open(replica *r)
{
    r->listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (r->listener < 0)
        return false;
    struct sockaddr_in at = { .sin_family = AF_INET };
    at.sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
    socklen_t alen        = sizeof(at);
    if (bind(r->listener, (struct sockaddr *)&at, sizeof(at)) != 0 ||
        listen(r->listener, 4) != 0 ||
        getsockname(r->listener, (struct sockaddr *)&at, &alen) != 0)
        return false;
    snprintf(r->endpoint, sizeof(r->endpoint), "127.0.0.1:%d", (int)ntohs(at.sin_port));
    return true;
}

static void replica_close(replica *r)
{
    if (r->listener >= 0)
        close(r->listener);
    r->listener = -1;
}

/* Runs one pass of the agent's loop. */
static void turn(evloop *l, cpclient *cc)
{
    (void)cpclient_tick(cc, now_mono_ms());
    (void)loop_run_once(l, 5);
}

/* Accepts the client's next subscription, reads its request up to the blank
 * line, and sends the head of a streaming response. Returns the socket, or -1
 * on failure. */
static int subscription(replica *r, evloop *l, cpclient *cc)
{
    int fd = -1;
    for (int i = 0; i < 400 && fd < 0; i++) {
        turn(l, cc);
        fd = accept4(r->listener, nullptr, nullptr, SOCK_NONBLOCK);
    }
    if (fd < 0)
        return -1;
    char   req[4096];
    size_t have = 0;
    for (int i = 0; i < 200; i++) {
        turn(l, cc);
        ssize_t n = read(fd, req + have, sizeof(req) - 1 - have);
        if (n > 0)
            have += (size_t)n;
        req[have] = '\0';
        if (strstr(req, "\r\n\r\n"))
            break;
    }
    static const char head[] = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\n"
                               "Transfer-Encoding: chunked\r\n\r\n";
    if (!strstr(req, "\r\n\r\n") || write(fd, head, sizeof(head) - 1) != sizeof(head) - 1) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Sends one frame on the stream, as its own chunk. */
static bool send_frame(int fd, const char *frame)
{
    char   chunk[1024];
    size_t n   = strlen(frame);
    int    len = snprintf(chunk, sizeof(chunk), "%zx\r\n%s\n\r\n", n + 1, frame);
    return len > 0 && (size_t)len < sizeof(chunk) && write(fd, chunk, (size_t)len) == len;
}

/* Sends the first frames from a replica that is behind the agent: the
 * override document at version 50, while the agent's active one is at 100,
 * and a node with no pods. */
static bool snapshot_behind(int fd)
{
    return send_frame(fd, "{\"type\":\"ADDED\",\"kind\":\"Override\",\"resourceVersion\":\"50\","
                          "\"object\":{\"text\":\"as it was\"}}") &&
           send_frame(fd, "{\"type\":\"SYNCED\",\"kind\":\"Pod\",\"resourceVersion\":\"7\"}") &&
           send_frame(fd, "{\"type\":\"KEEPALIVE\"}");
}

static cpclient *client(evloop *l, const replica *r, took *t)
{
    cpclient_config cfg = {
        .endpoint           = r->endpoint,
        .node               = "node-a",
        .max_labels_per_pod = 8,
        .max_pods           = 64,
        .reconnect_min_ms   = 250,
        .reconnect_max_ms   = 30000,
        .on_override        = take,
        .on_override_ud     = t,
        .override_rv        = 100,
    };
    return cpclient_new(l, &cfg);
}

/* Checks that silence does not make the agent apply an older document. A
 * replica that is behind sends an older document, which is delayed. Then the
 * stream ends and no replica responds, for example because the replica was
 * deleted, its node is gone, and the Service has no ready endpoint. Silence
 * does not mean that the history went back, so the agent keeps the active
 * document for as long as it receives nothing. If the patience counted during
 * the silence, the agent would apply the older document after five minutes,
 * save it, and lower the guard to its version. */
static void test_silence_puts_nothing_in_force(void)
{
    evloop *l = loop_new();
    replica r = { .listener = -1 };
    CHECK(l != nullptr && replica_open(&r));
    took      t  = { 0 };
    cpclient *cc = l ? client(l, &r, &t) : nullptr;
    CHECK(cc != nullptr);
    if (cc) {
        int fd = subscription(&r, l, cc);
        CHECK(fd >= 0);
        if (fd >= 0) {
            CHECK(snapshot_behind(fd));
            for (int i = 0; i < 50; i++)
                turn(l, cc);
            CHECK_U64(t.taken, 0);
            CHECK(cpclient_ready(cc));
            /* End the stream, and stop every replica. */
            CHECK(write(fd, "0\r\n\r\n", 5) == 5);
            close(fd);
        }
        replica_close(&r);
        for (int i = 0; i < 50; i++)
            turn(l, cc);
        for (uint64_t gone = 0; gone < 2 * DOCGUARD_PATIENCE_MS; gone += 1000) {
            mono_advance(1000);
            turn(l, cc);
        }
        CHECK_U64(t.taken, 0);
        cpclient_free(cc);
    }
    replica_close(&r);
    if (l)
        loop_free(l);
}

/* Checks that the agent follows a replica that stays connected. Every
 * keepalive reports that the replica can read the apiserver, and every
 * document it sends is older than the active one, which means the history
 * went back. After DOCGUARD_PATIENCE_MS the agent applies the older
 * document. */
static void test_a_replica_heard_throughout_is_followed(void)
{
    evloop *l = loop_new();
    replica r = { .listener = -1 };
    CHECK(l != nullptr && replica_open(&r));
    took      t  = { 0 };
    cpclient *cc = l ? client(l, &r, &t) : nullptr;
    CHECK(cc != nullptr);
    if (cc) {
        int fd = subscription(&r, l, cc);
        CHECK(fd >= 0);
        if (fd >= 0) {
            CHECK(snapshot_behind(fd));
            for (int i = 0; i < 50; i++)
                turn(l, cc);
            CHECK_U64(t.taken, 0);
            bool sent = true;
            for (uint64_t gone = 0; gone < DOCGUARD_PATIENCE_MS + 20000 && t.taken == 0;
                 gone += 10000) {
                mono_advance(10000);
                sent = sent && send_frame(fd, "{\"type\":\"KEEPALIVE\"}");
                for (int i = 0; i < 5; i++)
                    turn(l, cc);
            }
            CHECK(sent);
            CHECK_U64(t.taken, 1);
            CHECK_U64(t.rv, 50);
            close(fd);
        }
        cpclient_free(cc);
    }
    replica_close(&r);
    if (l)
        loop_free(l);
}

/* Checks that a delayed document is dropped when its subscription ends.
 * After etcd is restored from a snapshot, every replica sends documents older
 * than the active one. The first replica was cut off from the apiserver
 * before the restore. It sends the last version it read, 90, and then its
 * subscription ends. The next subscription goes to a replica that reads the
 * restored history at version 80, and that reports the whole time that it
 * can read the apiserver. The patience counts only for this second replica,
 * because the document delayed from the first one was dropped with its
 * subscription. After five minutes the agent applies version 80, which the
 * cluster holds, and not version 90 from the cut-off replica, which no longer
 * exists anywhere. */
static void test_what_is_held_back_ends_with_its_subscription(void)
{
    evloop *l = loop_new();
    replica r = { .listener = -1 };
    CHECK(l != nullptr && replica_open(&r));
    took      t  = { 0 };
    cpclient *cc = l ? client(l, &r, &t) : nullptr;
    CHECK(cc != nullptr);
    if (cc) {
        int fd = subscription(&r, l, cc);
        CHECK(fd >= 0);
        if (fd >= 0) {
            CHECK(send_frame(fd, "{\"type\":\"ADDED\",\"kind\":\"Override\","
                                 "\"resourceVersion\":\"90\",\"object\":{\"text\":\"cut off\"}}"));
            CHECK(send_frame(fd, "{\"type\":\"SYNCED\",\"kind\":\"Pod\",\"resourceVersion\":\"7\"}"));
            CHECK(send_frame(fd, "{\"type\":\"KEEPALIVE\",\"current\":false}"));
            for (int i = 0; i < 50; i++)
                turn(l, cc);
            CHECK(write(fd, "0\r\n\r\n", 5) == 5);
            close(fd);
        }
        fd = subscription(&r, l, cc);
        CHECK(fd >= 0);
        if (fd >= 0) {
            CHECK(send_frame(fd, "{\"type\":\"ADDED\",\"kind\":\"Override\","
                                 "\"resourceVersion\":\"80\",\"object\":{\"text\":\"restored\"}}"));
            CHECK(send_frame(fd, "{\"type\":\"SYNCED\",\"kind\":\"Pod\",\"resourceVersion\":\"9\"}"));
            for (int i = 0; i < 50; i++)
                turn(l, cc);
            CHECK_U64(t.taken, 0);
            bool sent = true;
            for (uint64_t gone = 0; gone < DOCGUARD_PATIENCE_MS + 20000 && t.taken == 0;
                 gone += 10000) {
                mono_advance(10000);
                sent = sent && send_frame(fd, "{\"type\":\"KEEPALIVE\"}");
                for (int i = 0; i < 5; i++)
                    turn(l, cc);
            }
            CHECK(sent);
            CHECK_U64(t.taken, 1);
            CHECK_U64(t.rv, 80);
            close(fd);
        }
        cpclient_free(cc);
    }
    replica_close(&r);
    if (l)
        loop_free(l);
}

/* Checks that an unstamped LogConfig set does not replace a stamped one. A
 * replica that starts while the apiserver restarts lists the LogConfig CRD
 * and gets a 404 three times before the apiserver has registered the CRD. The
 * replica then treats the CRD as not installed and sends an empty set without
 * a resourceVersion. If the agent applied that set, its LogConfig rules would
 * become empty. Files that only those rules delivered would be marked as
 * finished and resumed at their end a second later, so their backlog would
 * never be read. Because the empty set is delayed, the next set applied is
 * the stamped one that follows when the CRD responds. */
static void test_an_unstamped_logconfig_set_does_not_empty_a_stamped_one(void)
{
    evloop *l = loop_new();
    replica r = { .listener = -1 };
    CHECK(l != nullptr && replica_open(&r));
    took            t   = { 0 };
    took            lc  = { 0 };
    cpclient_config cfg = {
        .endpoint           = r.endpoint,
        .node               = "node-a",
        .max_labels_per_pod = 8,
        .max_pods           = 64,
        .reconnect_min_ms   = 250,
        .reconnect_max_ms   = 30000,
        .on_override        = take,
        .on_override_ud     = &t,
        .on_logconfig       = take,
        .on_logconfig_ud    = &lc,
        .logconfig_rv       = 100,
    };
    cpclient *cc = l ? cpclient_new(l, &cfg) : nullptr;
    CHECK(cc != nullptr);
    if (cc) {
        int fd = subscription(&r, l, cc);
        CHECK(fd >= 0);
        if (fd >= 0) {
            CHECK(send_frame(fd, "{\"type\":\"ADDED\",\"kind\":\"LogConfig\","
                                 "\"object\":{\"text\":\"\"}}") &&
                  send_frame(fd, "{\"type\":\"SYNCED\",\"kind\":\"Pod\","
                                 "\"resourceVersion\":\"7\"}") &&
                  send_frame(fd, "{\"type\":\"KEEPALIVE\"}"));
            for (int i = 0; i < 50; i++)
                turn(l, cc);
            CHECK_U64(lc.taken, 0);
            CHECK(!cpclient_documents_in_force(cc));

            CHECK(send_frame(fd, "{\"type\":\"ADDED\",\"kind\":\"LogConfig\","
                                 "\"resourceVersion\":\"120\",\"object\":{\"text\":\"x\"}}") &&
                  send_frame(fd, "{\"type\":\"KEEPALIVE\"}"));
            for (int i = 0; i < 50; i++)
                turn(l, cc);
            CHECK_U64(lc.taken, 1);
            CHECK_U64(lc.rv, 120);
            close(fd);
        }
        cpclient_free(cc);
    }
    replica_close(&r);
    if (l)
        loop_free(l);
}

void suite_cpclient(void)
{
    test_run("cpclient/silence-puts-nothing-in-force", test_silence_puts_nothing_in_force);
    test_run("cpclient/a-replica-heard-throughout-is-followed",
             test_a_replica_heard_throughout_is_followed);
    test_run("cpclient/an-unstamped-logconfig-set-does-not-empty-a-stamped-one",
             test_an_unstamped_logconfig_set_does_not_empty_a_stamped_one);
    test_run("cpclient/what-is-held-back-ends-with-its-subscription",
             test_what_is_held_back_ends_with_its_subscription);
}
