/* cpstore.h -- the override document, kept in a ConfigMap.
 *
 * The web interface changes what the fleet does. Where that change is written
 * down decides three things that have nothing to do with the UI itself: what
 * happens when the Deployment rolls, what happens when the two replicas
 * disagree, and how anybody finds out afterwards what was changed and by whom.
 * A ConfigMap answers all three -- it outlives the pods, both replicas read
 * the same object, and `kubectl get cm -o yaml` is a record that exists
 * whether or not the control plane is running.
 *
 * So this component owns exactly one object and does three things with it:
 * reads it, writes it, and notices when somebody else has. It is deliberately
 * not a general Kubernetes client.
 *
 * **Reads are a poll, not a watch,** and that is a considered trade rather
 * than a shortcut. A watch would cost a streaming state machine, bookmark
 * handling and a reconnect curve -- all of which k8s.c already has, for a
 * collection of tens of thousands of objects that changes constantly. This is
 * one object that changes when a human clicks a button. A GET every few
 * seconds against the apiserver's watch cache is cheaper to run and very much
 * cheaper to be wrong about.
 *
 * **Writes are PUT with a resourceVersion, so a concurrent edit is a 409 and
 * not a silent overwrite.** Two operators with the page open is the normal
 * case, not the exotic one. A merge-patch would avoid needing the version and
 * would lose the second edit without telling anyone.
 *
 * The local copy is only ever adopted from an apiserver response -- a GET's,
 * or the object a PUT echoes back. There is no path that changes what this
 * holds without the apiserver having agreed to it first, which is what makes
 * "what the control plane is serving" and "what the ConfigMap says" the same
 * question.
 */
#ifndef LOGAGENT_CPSTORE_H
#define LOGAGENT_CPSTORE_H

#include <stddef.h>
#include <stdint.h>

#include "loop.h"

typedef struct cpstore cpstore;

/* Which document a store holds. Two stores counting into one series would be
 * neither's count, so each has its own, and its own name in the log. */
typedef enum {
    CPSTORE_OVERRIDES,    /* control_plane.overrides: read, and written by saves */
    CPSTORE_AGENT_CONFIG, /* control_plane.agent_config: read only */
} cpstore_document;

typedef struct {
    cpstore_document document;

    /* Which object. The namespace is normally $POD_NAMESPACE: a control plane
     * that could write a ConfigMap in another namespace would be a much
     * larger grant than this needs. */
    const char *namespace_;
    const char *name;
    const char *key; /* the entry inside `data` */

    /* The apiserver, in the same terms k8s_config uses. */
    const char *endpoint;
    const char *ca_file;
    const char *token_file;
    bool        insecure;
    bool        plaintext;

    /* How often to re-read. 0 -> 5s. */
    uint64_t poll_ms;
} cpstore_config;

cpstore *cpstore_new(evloop *l, const cpstore_config *cfg);
void     cpstore_free(cpstore *s);

/* Drives the poll and any pending write. Returns how many milliseconds until
 * it wants to be called again, the same shape as k8s_tick. */
uint64_t cpstore_tick(cpstore *s, uint64_t now_ms);

/* The document as it currently stands. Borrowed, and invalidated by the next
 * adoption -- copy it if it has to outlive the call. Never nullptr: a store that
 * has read nothing yet holds the empty document, which is a valid overlay
 * meaning "nothing is overridden". */
const char *cpstore_text(const cpstore *s, size_t *len);

/* Changes when the text does, and only then -- a poll that re-reads the same
 * document does not bump it. A consumer that derives something expensive from
 * the document (parsing a whole configuration, say) compares this instead of
 * doing it again per request. */
uint32_t cpstore_generation(const cpstore *s);

/* Whether the apiserver has answered at all yet. Until it has, the empty
 * document this holds is an assumption rather than a fact, and a control plane
 * must not report readiness on the strength of it. */
bool cpstore_ready(const cpstore *s);

/* Whether it was answered the last time it asked: read, and still reading.
 * A replica cut off from the apiserver goes on serving what it last read,
 * and says so through this. */
bool cpstore_current(const cpstore *s);

/* Whether a read has come to an end yet: with the object, its absence, or a
 * failure. What waits for the document's first reading waits for this, so
 * that a read refused for ever does not hold it up for ever. */
bool cpstore_answered(const cpstore *s);

/* The last read or write error, or nullptr. For the web interface to show:
 * "saving does nothing and nobody knows why" is the failure this prevents. */
const char *cpstore_error(const cpstore *s);

/* Replaces the document. `err` is filled in on a refusal and the callback is
 * not made; otherwise `done` is called exactly once, with ok=false and a
 * message the operator can act on when the apiserver refused it.
 *
 * Only one write may be in flight; a second is refused rather than queued, so
 * a page that double-submits cannot silently apply the older of two edits.
 *
 * A save that meets the store's own periodic read is neither: it is accepted,
 * waits for that read, and is sent against the version the read leaves held.
 * `text` is copied if it has to wait.
 *
 * `base` is the resourceVersion the text was edited against -- what
 * cpstore_version() said when the editor was filled, "" for an object that
 * did not exist -- or nullptr from a caller that has no such claim to make.
 * The store reads on its own schedule, so by the time a save arrives it may
 * hold a newer document than the one the operator was looking at; a base that
 * is not the version held is that case, and is answered as the conflict it
 * is, through `done`, which may run before this returns. */
typedef void (*cpstore_done_fn)(void *ud, bool ok, const char *err);
bool cpstore_put(cpstore *s, const char *text, size_t len, const char *base, cpstore_done_fn done,
                 void *ud, char *err, size_t errcap);

/* Which object this is, for the page to show: "namespace/name", the data key,
 * and the resourceVersion currently held ("" when it has never been read or
 * does not exist). All borrowed and stable for the store's life except the
 * version, which changes on adoption. */
const char *cpstore_object(const cpstore *s);
const char *cpstore_key(const cpstore *s);
const char *cpstore_version(const cpstore *s);

/* The version the document is stamped with when it is sent: the object's,
 * or while it does not exist, one past the last version read of it -- the
 * deletion came after that and before anything later of it. "" when there
 * is neither: an object this replica has never read. */
const char *cpstore_document_version(const cpstore *s);

/* Told whenever the document changes, however it changed -- this replica's own
 * write, or the other one's, or a kubectl edit -- and whenever the version it
 * is stamped with moves while its text stays. That is the only fan-out
 * trigger, so all of them behave identically. */
void cpstore_set_observer(cpstore *s, void (*fn)(void *ud), void *ud);

#endif /* LOGAGENT_CPSTORE_H */
