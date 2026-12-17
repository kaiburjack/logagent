/* docguard.h -- decides whether to apply a document that the control plane
 * pushes.
 *
 * Control-plane replicas can lag behind each other, and an agent may connect
 * to any of them. A document is older than the active one if it was built
 * from an older resourceVersion. The agent delays such a document, because
 * applying it would roll the node back to older rules.
 *
 * A delayed document is kept, not dropped. If only older documents arrive for
 * DOCGUARD_PATIENCE_MS, the apiserver's history went back (for example, etcd
 * was restored from a snapshot). The agent then applies the newest of them.
 * Otherwise the agent would keep rules that the cluster no longer has, even
 * across restarts. The wait starts again each time the sending replica
 * reports that it cannot read the apiserver, because that replica then sends
 * the last version it read. Delayed documents are dropped when their
 * subscription ends.
 *
 * An unstamped document (one with rv 0) is applied at once, unless
 * unstamped_waits is set. A replica sends the LogConfig document unstamped
 * while it thinks the CRD is missing. This happens briefly while the
 * apiserver restarts. Applying that document would empty the LogConfig rules
 * on every agent.
 *
 * This module does no I/O and has no clock. The caller passes the time.
 */
#ifndef LOGAGENT_DOCGUARD_H
#define LOGAGENT_DOCGUARD_H

#include <stddef.h>
#include <stdint.h>

/* Much longer than a replica needs to catch up (a relist takes seconds), and
 * short enough to follow a restored cluster within the hour. */
static constexpr uint64_t DOCGUARD_PATIENCE_MS = 5u * 60u * 1000u;

typedef struct {
    /* The resourceVersion of the active document, or 0 if it had none. */
    uint64_t held;
    /* If set, an unstamped document is delayed while a stamped one is active.
     * The caller sets this after docguard_init. */
    bool unstamped_waits;
    /* `behind` is set while older documents arrive, and behind_since_ms is
     * when the wait started. older_rv, older and older_len hold the version
     * and text of the newest older document. `older` is nullptr if the copy
     * failed. */
    bool     behind;
    uint64_t behind_since_ms;
    uint64_t older_rv;
    char    *older;
    size_t   older_len;
} docguard;

/* Initializes a guard whose active document has version `held` (0 for
 * none). */
void docguard_init(docguard *g, uint64_t held);
void docguard_free(docguard *g);

/* Checks a new document with resourceVersion `rv` (0 if unstamped). Returns
 * true if the caller should apply it, and drops any delayed document. The
 * caller then calls docguard_taken() if it applied the document. Returns
 * false if the document is older than the active one, or is unstamped while a
 * stamped one is active and unstamped_waits is set. The document is then
 * delayed, and the guard keeps a copy if it is the newest delayed one. */
bool docguard_offer(docguard *g, uint64_t rv, const char *text, size_t len, uint64_t now_ms);

/* Records that the document with version `rv` was applied, so `held` becomes
 * `rv`. For an unstamped document, `held` stays as it is, unless
 * unstamped_waits is set, which sets it to 0. Do not call this for a document
 * the agent rejected. Otherwise every document between the two versions would
 * count as older. */
void docguard_taken(docguard *g, uint64_t rv);

/* Called when the sending replica reports that it cannot read the
 * apiserver. Restarts the wait for any delayed document at `now_ms`. */
void docguard_unvouched(docguard *g, uint64_t now_ms);

/* Called when the subscription ends. Drops any delayed document. The wait
 * starts again with the next older document. */
void docguard_forget(docguard *g);

/* Returns the newest delayed document once DOCGUARD_PATIENCE_MS has passed,
 * so that the caller can apply it. Stores its length in *len and its version
 * in *rv. The caller frees the text and calls docguard_taken() after applying
 * it. Returns nullptr if no document is delayed or the wait is not over. */
char *docguard_due(docguard *g, uint64_t now_ms, size_t *len, uint64_t *rv);

#endif /* LOGAGENT_DOCGUARD_H */
