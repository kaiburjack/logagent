/* test_docguard.c -- which pushed documents are put in force, and when.
 *
 * The guard is what stands between a control-plane replica that is behind
 * and an agent rolled back by it; and, the other way, between an apiserver
 * whose history went back and an agent that never follows it. Both are
 * decided here on a clock the tests hold, which is the only way to see the
 * second at all: in a running agent it takes five minutes.
 */
#include <stdlib.h>
#include <string.h>

#include "docguard.h"
#include "suites.h"
#include "test.h"

/* Offered, and put in force when the guard says so, as the client does with
 * a document the agent takes. */
static bool offer(docguard *g, uint64_t rv, const char *text, uint64_t now_ms)
{
    if (!docguard_offer(g, rv, text, strlen(text), now_ms))
        return false;
    docguard_taken(g, rv);
    return true;
}

/* What is put in force: the same version or a newer one, and one that
 * carries no version at all -- which leaves the version where it was. */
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

/* A newer document the agent refuses -- it names a sink this agent does
 * not have -- is not in force, and the version stays that of the one that
 * is: a document between the two is newer than what runs, and goes in force
 * when a replica that has not seen the refused one sends it. */
static void test_a_refused_document_holds_nothing_back(void)
{
    docguard g;
    docguard_init(&g, 100);
    CHECK(docguard_offer(&g, 300, "names a sink this agent lacks", 3, 0));
    /* refused: no docguard_taken() */
    CHECK_U64(g.held, 100);
    CHECK(offer(&g, 200, "between", 10));
    CHECK_U64(g.held, 200);
    CHECK(!g.behind);
    docguard_free(&g);
}

/* An older one is held back, from a guard started at a version recalled
 * from disk as much as from one a push set. */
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

/* A replica that catches up within the patience is what lag looks like:
 * its next document goes in force and nothing held back outlives it. */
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

    /* And an unstamped document is the latest word as much as a newer one. */
    CHECK(!offer(&g, 60, "behind again", 3000));
    CHECK(offer(&g, 0, "unstamped", 4000));
    CHECK(docguard_due(&g, 10 * DOCGUARD_PATIENCE_MS, &len, &rv) == nullptr);
    CHECK_U64(g.held, 80);
    docguard_free(&g);
}

/* Documents that stay older for the whole patience are a history that went
 * back: the newest of them goes in force, counted from the first, and the
 * guard holds its version -- so what comes after it in that history is put
 * in force as it arrives. */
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

/* A document held back and then sent again -- a resubscription to the same
 * replica -- is the same wait, not a new one. */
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

/* A replica cut off from the apiserver sends what it last read, older than
 * the document in force, and stays ready. Its documents were put in force
 * after the patience, rolling the node back to rules every other replica had
 * moved on from. While it says it cannot read, the wait starts again; once
 * it vouches for its reads again, it is the patience from there. */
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

    /* Vouching again: a history that went back after all, followed on the
     * patience counted from the last time it said otherwise. */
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

/* An empty document is a real one -- "nothing is overridden any more" -- and
 * is kept and put in force like any other. */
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

/* With unstamped_waits, an unstamped document under a stamped one waits as
 * an older one does: a stamped one ends the wait, and one that carries on
 * unstamped for the whole patience is put in force -- and from then on the
 * guard holds no version, and the next unstamped one goes at once. Under no
 * stamped one, it goes at once too. */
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
