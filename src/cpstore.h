/* cpstore.h -- a document the control plane reads from one ConfigMap key.
 *
 * Two documents use it: the overrides (control_plane.overrides) and the
 * agents' configuration (control_plane.agent_config). Both replicas read the
 * same object, and it outlives the pods. Operators change it with kubectl.
 *
 * Reads are a GET every few seconds rather than a watch: this is one object
 * that changes rarely, and k8s.c's watch machinery would be far more code.
 *
 * The held copy changes only from an apiserver response, so what the control
 * plane serves is what the ConfigMap says.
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
    CPSTORE_OVERRIDES,    /* control_plane.overrides */
    CPSTORE_AGENT_CONFIG, /* control_plane.agent_config */
} cpstore_document;

typedef struct {
    cpstore_document document;

    /* Which object. The namespace is normally $POD_NAMESPACE. */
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

/* Drives the poll. Returns how many milliseconds until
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

/* The version the document is stamped with when it is sent: the object's,
 * or while it does not exist, one past the last version read of it -- the
 * deletion came after that and before anything later of it. "" when there
 * is neither: an object this replica has never read. */
const char *cpstore_document_version(const cpstore *s);

/* Called whenever the document changes, and whenever the version it is
 * stamped with moves while its text stays. That is the only fan-out
 * trigger. */
void cpstore_set_observer(cpstore *s, void (*fn)(void *ud), void *ud);

#endif /* LOGAGENT_CPSTORE_H */
