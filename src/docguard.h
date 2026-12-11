/* docguard.h -- whether a document the control plane pushes is put in force.
 *
 * Two control-plane replicas are not at the same point in what the apiserver
 * has told them, and an agent that reconnects -- or starts -- goes to
 * whichever one the Service picks. A replica behind the last one sends the
 * rules as they were, and applying them would roll the node back until that
 * replica caught up. So each document is stamped with the resourceVersion it
 * was built from, and one older than the document in force is held back.
 *
 * Held back, not thrown away. A replica that is behind catches up in seconds,
 * and its next document supersedes the one held. One that stays behind is not
 * lagging: the apiserver's history itself went back -- etcd restored from a
 * snapshot, without the bump that keeps versions moving forward -- and every
 * document from now on is older than the one in force. Refused for good,
 * those would leave the agent on rules nobody holds any more, across restarts
 * too, since the version in force is remembered with the document. So once
 * documents have been arriving older than the one in force for
 * DOCGUARD_PATIENCE_MS, with none as new in all that time, the newest of them
 * is put in force.
 *
 * Unless the replica sending them cannot read the apiserver: one cut off
 * from it stays ready -- a stale answer beats none -- and goes on sending
 * what it last read, which is older than what every other replica has. That
 * is not a history that went back, and the patience only runs while the
 * replica vouches for its reads.
 *
 * And only while there is one: what is held back belongs to the
 * subscription it came on, and goes when that ends (docguard_forget). An
 * agent that reaches no replica has nobody saying anything, which is not a
 * history that went back either; and the next replica sends its documents
 * again, first, so the patience is counted from what it says -- not from
 * what one cut off before a restore sent, which nobody holds any more.
 *
 * No I/O and no clock of its own: the caller says what time it is.
 */
#ifndef LOGAGENT_DOCGUARD_H
#define LOGAGENT_DOCGUARD_H

#include <stddef.h>
#include <stdint.h>

/* Far longer than a replica takes to catch up -- a relist is seconds -- and
 * short enough that a cluster whose history went back is followed the same
 * hour. */
static constexpr uint64_t DOCGUARD_PATIENCE_MS = 5u * 60u * 1000u;

typedef struct {
    /* The resourceVersion of the document in force; 0 when it carried none. */
    uint64_t held;
    /* While documents arrive older than it: since when they have, and the
     * newest of them -- its version, and its text (nullptr when it could not
     * be kept). */
    bool     behind;
    uint64_t behind_since_ms;
    uint64_t older_rv;
    char    *older;
    size_t   older_len;
} docguard;

/* A guard for a document already in force at `held` -- 0 for none, or one
 * that carried no version. */
void docguard_init(docguard *g, uint64_t held);
void docguard_free(docguard *g);

/* A document pushed now, stamped `rv` (0 when unstamped). True: put it in
 * force -- it is the same as or newer than the one in force, or carries no
 * version to compare -- and tell the guard with docguard_taken() if it went.
 * False: it is older and is held back, kept if it is the newest held back. */
bool docguard_offer(docguard *g, uint64_t rv, const char *text, size_t len, uint64_t now_ms);

/* The document stamped `rv` is in force: the guard holds its version from
 * here on, an unstamped one leaving the version where it was. A document the
 * agent refused is not, and the version stays that of the one that is: a
 * newer one refused must not make every document between the two "older". */
void docguard_taken(docguard *g, uint64_t rv);

/* The replica the documents come from says it cannot read the apiserver now:
 * what it sent is what it last read, not a history that went back. The
 * patience for anything held back starts again from `now_ms`. */
void docguard_unvouched(docguard *g, uint64_t now_ms);

/* The subscription the documents came on ended: nothing held back from it
 * is put in force, and the patience starts again with the next. */
void docguard_forget(docguard *g);

/* The newest document held back, once documents have been arriving older
 * than the one in force for the patience: to be put in force now. Its text,
 * which the caller frees, with its length and version; docguard_taken() once
 * it is in force. nullptr when there is none, or not yet. */
char *docguard_due(docguard *g, uint64_t now_ms, size_t *len, uint64_t *rv);

#endif /* LOGAGENT_DOCGUARD_H */
