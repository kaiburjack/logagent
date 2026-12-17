/* cpstore.h -- a document that the control plane reads from one ConfigMap
 * key. The document is either the overrides (control_plane.overrides) or the
 * agents' configuration (control_plane.agent_config). Both replicas read the
 * same object, and operators change it with kubectl.
 *
 * The store polls with a GET every few seconds instead of a watch, because
 * one object that rarely changes does not need k8s.c's watch machinery. The
 * stored copy changes only from an apiserver response, so the control plane
 * always serves what the ConfigMap contains.
 */
#ifndef LOGAGENT_CPSTORE_H
#define LOGAGENT_CPSTORE_H

#include <stddef.h>
#include <stdint.h>

#include "loop.h"

typedef struct cpstore cpstore;

/* Which document a store holds. Each document has its own metrics and log
 * name. */
typedef enum {
    CPSTORE_OVERRIDES,    /* control_plane.overrides */
    CPSTORE_AGENT_CONFIG, /* control_plane.agent_config */
} cpstore_document;

typedef struct {
    cpstore_document document;

    /* The ConfigMap to read. The namespace is normally $POD_NAMESPACE. */
    const char *namespace_;
    const char *name;
    const char *key; /* the key inside `data` */

    /* The apiserver connection, with the same fields as k8s_config. */
    const char *endpoint;
    const char *ca_file;
    const char *token_file;
    bool        insecure;
    bool        plaintext;

    /* How often to read the ConfigMap. 0 means 5 s. */
    uint64_t poll_ms;
} cpstore_config;

cpstore *cpstore_new(evloop *l, const cpstore_config *cfg);
void     cpstore_free(cpstore *s);

/* Drives the poll. Returns the milliseconds until the next call, like
 * k8s_tick. */
uint64_t cpstore_tick(cpstore *s, uint64_t now_ms);

/* Returns the current document, valid until the next change. Never nullptr.
 * Before the first read it is the empty document, which means nothing is
 * configured. */
const char *cpstore_text(const cpstore *s, size_t *len);

/* Incremented when the text changes, and only then, so that a consumer can
 * skip expensive work for an unchanged document. */
uint32_t cpstore_generation(const cpstore *s);

/* Returns whether the object, or the fact that it does not exist, has been
 * read. Until then the empty document is only a guess, and the control plane
 * must not report ready. */
bool cpstore_ready(const cpstore *s);

/* Returns whether the store is ready and the last read succeeded. A replica
 * that cannot reach the apiserver keeps serving the document it last read,
 * and this function returns false. */
bool cpstore_current(const cpstore *s);

/* Returns whether any read has finished, with the object, its absence or a
 * failure. Code that waits for the first read uses this so that it does not
 * wait for ever when every read fails. */
bool cpstore_answered(const cpstore *s);

/* Returns the stamp sent with the document: the object's resourceVersion,
 * or after a deletion, the last resourceVersion read plus one. Returns "" if
 * no resourceVersion was ever read. */
const char *cpstore_document_version(const cpstore *s);

/* Sets a callback that runs when the document changes, and when its version
 * changes while the text stays the same. This callback is the only trigger
 * for sending the document to agents. */
void cpstore_set_observer(cpstore *s, void (*fn)(void *ud), void *ud);

#endif /* LOGAGENT_CPSTORE_H */
