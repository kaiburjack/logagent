#ifndef LOGAGENT_DOCGUARD_H
#define LOGAGENT_DOCGUARD_H

#include <stddef.h>
#include <stdint.h>

static constexpr uint64_t DOCGUARD_PATIENCE_MS = 5u * 60u * 1000u;

typedef struct {
    uint64_t held;
    bool unstamped_waits;
    bool     behind;
    uint64_t behind_since_ms;
    uint64_t older_rv;
    char    *older;
    size_t   older_len;
} docguard;

void docguard_init(docguard *g, uint64_t held);
void docguard_free(docguard *g);

bool docguard_offer(docguard *g, uint64_t rv, const char *text, size_t len, uint64_t now_ms);

void docguard_taken(docguard *g, uint64_t rv);

void docguard_unvouched(docguard *g, uint64_t now_ms);

void docguard_forget(docguard *g);

char *docguard_due(docguard *g, uint64_t now_ms, size_t *len, uint64_t *rv);

#endif
