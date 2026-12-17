/* docguard.h -- whether to apply a document the control plane pushes.
 *
 * Replicas can lag each other and an agent may connect to any of them, so a
 * document older than the active one (by the resourceVersion it was built
 * from) is held back: applying it would roll the node back.
 *
 * Held back, not dropped: if older documents keep arriving for
 * DOCGUARD_PATIENCE_MS with none as new, the apiserver's history went back
 * (etcd restored from a snapshot) and the newest of them is applied.
 * Otherwise the agent would keep rules nobody holds, across restarts too.
 * The patience restarts while the sending replica says it cannot read the
 * apiserver (it then sends what it last read), and what is held back goes
 * when its subscription ends.
 *
 * An unstamped document (rv 0) is applied as it comes unless unstamped_waits
 * is set. The LogConfig document is unstamped while a replica thinks the CRD
 * is missing, as it briefly does while the apiserver restarts; applied, it
 * would empty every agent's LogConfig rules.
 *
 * No I/O and no clock of its own: the caller passes the time.
 */
#ifndef LOGAGENT_DOCGUARD_H
#define LOGAGENT_DOCGUARD_H

#include <stddef.h>
#include <stdint.h>

/* Far longer than a catch-up (a relist takes seconds), short enough to follow
 * a restored cluster within the hour. */
static constexpr uint64_t DOCGUARD_PATIENCE_MS = 5u * 60u * 1000u;

typedef struct {
    /* The active document's resourceVersion; 0 when it had none. */
    uint64_t held;
    /* Hold back an unstamped document while a stamped one is active; set
     * after docguard_init. */
    bool unstamped_waits;
    /* While older documents arrive: since when, and the newest of them (its
     * version and text; text nullptr when it could not be copied). */
    bool     behind;
    uint64_t behind_since_ms;
    uint64_t older_rv;
    char    *older;
    size_t   older_len;
} docguard;

/* A guard whose active document has version `held` (0 for none). */
void docguard_init(docguard *g, uint64_t held);
void docguard_free(docguard *g);

/* A document arrives, stamped `rv` (0 when unstamped). True: apply it, and
 * call docguard_taken() if it was applied. False: it is older, or unstamped
 * under a stamped one with unstamped_waits; it is held back, and kept if it
 * is the newest held back. */
bool docguard_offer(docguard *g, uint64_t rv, const char *text, size_t len, uint64_t now_ms);

/* The document stamped `rv` was applied: its version becomes `held`. An
 * unstamped one leaves `held` as is, or with unstamped_waits sets it to 0. A
 * document the agent refused must not be passed here, or every document
 * between the two would count as older. */
void docguard_taken(docguard *g, uint64_t rv);

/* The sending replica says it cannot read the apiserver: restart the
 * patience for anything held back at `now_ms`. */
void docguard_unvouched(docguard *g, uint64_t now_ms);

/* The subscription ended: drop what is held back; the patience starts again
 * with the next document. */
void docguard_forget(docguard *g);

/* After the patience ran out: the newest document held back, to apply now.
 * Returns its text (caller frees), length and version; call docguard_taken()
 * once applied. nullptr when there is none, or not yet. */
char *docguard_due(docguard *g, uint64_t now_ms, size_t *len, uint64_t *rv);

#endif /* LOGAGENT_DOCGUARD_H */
