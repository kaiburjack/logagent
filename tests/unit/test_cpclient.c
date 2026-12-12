/* test_cpclient.c -- a subscription to a control-plane replica, driven against
 * a stub that answers it, on the stopped clock (mono.h).
 *
 * What docguard decides on a clock the tests hold, this asks of the client
 * that holds the guard: when it counts the time a document has been held
 * back, and when it does not. A running agent takes five minutes to show
 * either; here it is a step of the clock.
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

/* What the agent put in force: how many documents, and the last one's
 * version. */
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

/* A replica: a listener on a port of the loopback's choosing. */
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

/* One pass of the agent's loop. */
static void turn(evloop *l, cpclient *cc)
{
    (void)cpclient_tick(cc, now_mono_ms());
    (void)loop_run_once(l, 5);
}

/* The client's next subscription, accepted and read as far as its blank
 * line, and answered with the head of a stream. */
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

/* A frame on the stream, as a chunk of its own. */
static bool send_frame(int fd, const char *frame)
{
    char   chunk[1024];
    size_t n   = strlen(frame);
    int    len = snprintf(chunk, sizeof(chunk), "%zx\r\n%s\n\r\n", n + 1, frame);
    return len > 0 && (size_t)len < sizeof(chunk) && write(fd, chunk, (size_t)len) == len;
}

/* The first frames of a subscription to a replica behind the agent: the
 * override document as it was at 50, where the agent holds 100, and an
 * empty node. */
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
        .sinks              = "out",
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

/* A replica behind the document in force sends the older one, which is held
 * back, and then the stream ends and no replica answers -- the one behind
 * deleted, its node gone, the Service with nothing ready. Silence is not a
 * history that went back: the agent stays on the document in force however
 * long it hears nothing. Counted through the silence, the patience put the
 * older one in force after five minutes, remembered it, and lowered the
 * guard to it. */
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
            /* The end of the stream, and of every replica. */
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

/* The same replica, never left: every keepalive says it reads the
 * apiserver, and every document it sends is older than the one in force --
 * a history that went back. After the patience the agent follows it. */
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

/* After etcd was restored from a snapshot, every replica sends documents
 * older than the one in force. One that was cut off from the apiserver
 * before the restore sends what it last read, at 90, and its subscription
 * ends; the next goes to a replica that reads the restored history, at 80,
 * and vouches for it throughout. The patience is that replica's: what the
 * first held back went with the subscription it came on, and five minutes
 * on, the document put in force is the one the cluster holds, at 80 -- not
 * the cut-off replica's at 90, which nobody holds any more. */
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

/* A replica started while the apiserver restarts lists the LogConfig CRD,
 * hears 404 three times before the apiserver has registered it, takes it
 * for not installed and sends the empty set, unstamped. Put in force, it
 * emptied the agent's LogConfig rules -- and its files that only those
 * rules delivered were marked done with and resumed at their end a second
 * later, their backlog never read. Held back, the stamped set that follows
 * when the CRD answers is the next in force. */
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
        .sinks              = "out",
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
