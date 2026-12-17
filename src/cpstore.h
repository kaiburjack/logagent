/* cpstore.h -- a document the control plane reads from one ConfigMap key:
 * the overrides (control_plane.overrides) or the agents' configuration
 * (control_plane.agent_config). Both replicas read the same object, and
 * operators change it with kubectl.
 *
 * A GET every few seconds, not a watch: one rarely changing object does not
 * need k8s.c's watch machinery. The held copy changes only from an apiserver
 * response, so the control plane serves what the ConfigMap says.
 */
#ifndef LOGAGENT_CPSTORE_H
#define LOGAGENT_CPSTORE_H

#include <stddef.h>
#include <stdint.h>

#include "loop.h"

typedef struct cpstore cpstore;

/* Which document a store holds; each has its own metrics and log name. */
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

/* Drives the poll; returns ms until the next call, like k8s_tick. */
uint64_t cpstore_tick(cpstore *s, uint64_t now_ms);

/* The current document. Borrowed until the next change. Never nullptr:
 * before the first read it is the empty document, "nothing configured". */
const char *cpstore_text(const cpstore *s, size_t *len);

/* Bumped when the text changes, and only then, so a consumer can skip
 * re-deriving something expensive from an unchanged document. */
uint32_t cpstore_generation(const cpstore *s);

/* Whether the object, or its absence, has been read yet. Until then the
 * empty document is a guess, and a control plane must not report ready. */
bool cpstore_ready(const cpstore *s);

/* Whether it is ready and the last read succeeded too. A replica cut off
 * from the apiserver keeps serving what it last read and reports it here. */
bool cpstore_current(const cpstore *s);

/* Whether any read has finished (object, absence or failure), so waiting
 * for the first read cannot block for ever on one that always fails. */
bool cpstore_answered(const cpstore *s);

/* The sent document's stamp: the object's resourceVersion or, after a
 * deletion, one past the last one read. "" if never read. */
const char *cpstore_document_version(const cpstore *s);

/* Called when the document changes, and when its version moves while the
 * text stays. This is the only fan-out trigger. */
void cpstore_set_observer(cpstore *s, void (*fn)(void *ud), void *ud);

#endif /* LOGAGENT_CPSTORE_H */
