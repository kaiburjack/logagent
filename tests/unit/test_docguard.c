/* test_docguard.c -- tests for which pushed documents are applied, and when.
 *
 * The guard keeps a control-plane replica that is behind from rolling an
 * agent back. It also makes sure that the agent follows an apiserver whose
 * history went back. The tests check both on a clock they control. That is
 * the only way to see the second case at all, because in a running agent it
 * takes five minutes.
 */
#include <stdlib.h>
#include <string.h>

#include "docguard.h"
#include "suites.h"
#include "test.h"

/* Offers a document to the guard and, if the guard accepts it, marks it as
 * applied, as the client does with a document the agent accepts. Returns
 * whether it was applied. */
static bool offer(docguard *g, uint64_t rv, const char *text, uint64_t now_ms)
{
    if (!docguard_offer(g, rv, text, strlen(text), now_ms))
        return false;
    docguard_taken(g, rv);
    return true;
}

/* Checks which documents are applied: the same version or a newer one, and a
 * document without a version. A document without a version leaves the held
 * version unchanged. */
static void test_newer_and_unstamped_go_in_force(void)
{
    docguard g;
    docguard_init(&g, 0);
    CHECK(offer(&g, 50, "a", 0));
    CHECK_U64(g.held, 50);
    CHECK(offer(&g, 50, "a again", 10));
    CHECK(offer(&g, 70, "b", 20));
    CHECK_U64(g.held, 70);
    CHECK(offer(&g, 0, "unstamped", 30));
    CHECK_U64(g.held, 70);
    CHECK(!g.behind);
    docguard_free(&g);
}

/* Checks that a newer document that the agent refuses (it names a sink this
 * agent does not have) is not applied, and that the held version stays that
 * of the active document. A document with a version between the two is newer
 * than the active one, and is applied when a replica that has not seen the
 * refused one sends it. */
static void test_a_refused_document_holds_nothing_back(void)
{
    docguard g;
    docguard_init(&g, 100);
    CHECK(docguard_offer(&g, 300, "names a sink this agent lacks", 3, 0));
    /* refused, so no docguard_taken() */
    CHECK_U64(g.held, 100);
    CHECK(offer(&g, 200, "between", 10));
    CHECK_U64(g.held, 200);
    CHECK(!g.behind);
    docguard_free(&g);
}

/* Checks that an older document is delayed. This also holds when the guard
 * starts with a version loaded from disk instead of one set by a push. */
static void test_older_is_held_back(void)
{
    docguard g;
    docguard_init(&g, 70);
    CHECK(!offer(&g, 50, "behind", 1000));
    CHECK_U64(g.held, 70);
    CHECK(g.behind);
    size_t   len = 0;
    uint64_t rv  = 0;
    CHECK(docguard_due(&g, 1000 + DOCGUARD_PATIENCE_MS - 1, &len, &rv) == nullptr);
    docguard_free(&g);
}

/* Checks that a replica that catches up within the patience is treated as
 * lag. Its next document is applied, and the delayed document is dropped. */
static void test_catching_up_ends_the_wait(void)
{
    docguard g;
    docguard_init(&g, 70);
    CHECK(!offer(&g, 50, "behind", 0));
    CHECK(offer(&g, 80, "caught up", 2000));
    CHECK_U64(g.held, 80);
    CHECK(!g.behind);
    size_t   len = 0;
    uint64_t rv  = 0;
    CHECK(docguard_due(&g, 10 * DOCGUARD_PATIENCE_MS, &len, &rv) == nullptr);
    CHECK_U64(g.held, 80);

    /* An unstamped document also ends the wait, as a newer one does. */
    CHECK(!offer(&g, 60, "behind again", 3000));
    CHECK(offer(&g, 0, "unstamped", 4000));
    CHECK(docguard_due(&g, 10 * DOCGUARD_PATIENCE_MS, &len, &rv) == nullptr);
    CHECK_U64(g.held, 80);
    docguard_free(&g);
}

/* Checks that documents that stay older for the whole patience are treated
 * as a history that went back. The patience counts from the first of them.
 * Then the newest of them is applied, and the guard holds its version, so
 * later documents in that history are applied as they arrive. */
static void test_a_history_that_went_back_is_followed(void)
{
    docguard g;
    docguard_init(&g, 70);
    CHECK(!offer(&g, 40, "restored", 5000));
    CHECK(!offer(&g, 45, "restored, then changed", 6000));
    CHECK(!offer(&g, 42, "an older one still", 7000));

    size_t   len = 0;
    uint64_t rv  = 0;
    CHECK(docguard_due(&g, 5000 + DOCGUARD_PATIENCE_MS - 1, &len, &rv) == nullptr);
    char *text = docguard_due(&g, 5000 + DOCGUARD_PATIENCE_MS, &len, &rv);
    CHECK(text != nullptr);
    if (text) {
        CHECK_STR(text, "restored, then changed");
        CHECK_U64(len, strlen("restored, then changed"));
    }
    free(text);
    CHECK_U64(rv, 45);
    docguard_taken(&g, rv);
    CHECK_U64(g.held, 45);
    CHECK(!g.behind);
    CHECK(docguard_due(&g, 10 * DOCGUARD_PATIENCE_MS, &len, &rv) == nullptr);

    CHECK(offer(&g, 46, "after it", 5000 + DOCGUARD_PATIENCE_MS + 1));
    CHECK_U64(g.held, 46);
    docguard_free(&g);
}

/* Checks that a delayed document that is sent again, for example after a
 * resubscription to the same replica, continues the same wait instead of
 * starting a new one. */
static void test_the_wait_is_counted_from_the_first(void)
{
    docguard g;
    docguard_init(&g, 70);
    CHECK(!offer(&g, 50, "behind", 0));
    CHECK(!offer(&g, 50, "behind", DOCGUARD_PATIENCE_MS - 10));
    size_t   len  = 0;
    uint64_t rv   = 0;
    char    *text = docguard_due(&g, DOCGUARD_PATIENCE_MS, &len, &rv);
    CHECK(text != nullptr);
    free(text);
    docguard_taken(&g, rv);
    CHECK_U64(g.held, 50);
    docguard_free(&g);
}

/* Checks a replica that is cut off from the apiserver. It sends the last
 * documents it read, which are older than the active one, and stays ready.
 * If the agent applied them after the patience, the node would roll back to
 * rules that every other replica has replaced. So while the replica reports
 * that it cannot read the apiserver, the wait restarts. Once it reports that
 * it can read again, the patience counts from that point. */
static void test_a_replica_that_cannot_read_is_waited_for(void)
{
    docguard g;
    docguard_init(&g, 200);
    docguard_unvouched(&g, 0);
    CHECK(!g.behind);
    CHECK(!offer(&g, 100, "frozen", 1000));

    size_t   len = 0;
    uint64_t rv  = 0;
    uint64_t t   = 1000;
    for (int i = 0; i < 60; i++) {
        t += 20000;
        docguard_unvouched(&g, t);
        CHECK(docguard_due(&g, t + 19999, &len, &rv) == nullptr);
    }
    CHECK(t > 1000 + 2 * DOCGUARD_PATIENCE_MS);
    CHECK_U64(g.held, 200);

    /* The replica can read again, so the history did go back. The agent
     * follows it after the patience, counted from the last time the replica
     * reported that it could not read. */
    CHECK(docguard_due(&g, t + DOCGUARD_PATIENCE_MS - 1, &len, &rv) == nullptr);
    char *text = docguard_due(&g, t + DOCGUARD_PATIENCE_MS, &len, &rv);
    CHECK(text != nullptr);
    if (text)
        CHECK_STR(text, "frozen");
    free(text);
    docguard_taken(&g, rv);
    CHECK_U64(g.held, 100);
    docguard_free(&g);
}

/* Checks that an empty document is a real document. It means "nothing is
 * overridden any more", and it is kept and applied like any other. */
static void test_an_empty_document_is_one(void)
{
    docguard g;
    docguard_init(&g, 70);
    CHECK(!docguard_offer(&g, 50, "", 0, 0));
    size_t   len  = 99;
    uint64_t rv   = 0;
    char    *text = docguard_due(&g, DOCGUARD_PATIENCE_MS, &len, &rv);
    CHECK(text != nullptr);
    if (text)
        CHECK_STR(text, "");
    free(text);
    CHECK_U64(len, 0);
    CHECK_U64(rv, 50);
    docguard_free(&g);
}

/* Checks unstamped_waits. With it set, an unstamped document is delayed while
 * a stamped one is active, as an older document is. A stamped document ends
 * the wait. If documents stay unstamped for the whole patience, the newest of
 * them is applied. From then on the guard holds no version, and the next
 * unstamped document is applied at once. When no stamped document is active,
 * an unstamped one is also applied at once. */
static void test_unstamped_waits_under_a_stamped_one(void)
{
    docguard g;
    docguard_init(&g, 100);
    g.unstamped_waits = true;
    CHECK(!offer(&g, 0, "", 0));
    CHECK(g.behind);
    CHECK(offer(&g, 120, "x", 1000));
    CHECK_U64(g.held, 120);
    CHECK(!g.behind);

    CHECK(!offer(&g, 0, "", 2000));
    CHECK(docguard_due(&g, 2000 + DOCGUARD_PATIENCE_MS - 1, &(size_t){ 0 }, &(uint64_t){ 0 }) ==
          nullptr);
    size_t   len  = 1;
    uint64_t rv   = 1;
    char    *text = docguard_due(&g, 2000 + DOCGUARD_PATIENCE_MS, &len, &rv);
    CHECK(text != nullptr);
    CHECK_U64(len, 0);
    CHECK_U64(rv, 0);
    free(text);
    docguard_taken(&g, 0);
    CHECK_U64(g.held, 0);
    CHECK(offer(&g, 0, "", 2000 + DOCGUARD_PATIENCE_MS + 1));
    CHECK(offer(&g, 90, "y", 2000 + DOCGUARD_PATIENCE_MS + 2));
    CHECK_U64(g.held, 90);
    docguard_free(&g);
}

void suite_docguard(void)
{
    test_run("docguard/newer-and-unstamped-go-in-force", test_newer_and_unstamped_go_in_force);
    test_run("docguard/unstamped-waits-under-a-stamped-one",
             test_unstamped_waits_under_a_stamped_one);
    test_run("docguard/a-refused-document-holds-nothing-back",
             test_a_refused_document_holds_nothing_back);
    test_run("docguard/older-is-held-back", test_older_is_held_back);
    test_run("docguard/catching-up-ends-the-wait", test_catching_up_ends_the_wait);
    test_run("docguard/a-history-that-went-back-is-followed",
             test_a_history_that_went_back_is_followed);
    test_run("docguard/the-wait-is-counted-from-the-first", test_the_wait_is_counted_from_the_first);
    test_run("docguard/an-empty-document-is-one", test_an_empty_document_is_one);
    test_run("docguard/a-replica-that-cannot-read-is-waited-for",
             test_a_replica_that_cannot_read_is_waited_for);
}
