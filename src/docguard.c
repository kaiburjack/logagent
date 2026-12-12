/* docguard.c -- see docguard.h. */
#include "docguard.h"

#include <stdlib.h>
#include <string.h>

static void forget_older(docguard *g)
{
    free(g->older);
    g->older     = nullptr;
    g->older_len = 0;
    g->older_rv  = 0;
    g->behind    = false;
}

void docguard_init(docguard *g, uint64_t held)
{
    *g      = (docguard){ 0 };
    g->held = held;
}

void docguard_free(docguard *g)
{
    forget_older(g);
}

bool docguard_offer(docguard *g, uint64_t rv, const char *text, size_t len, uint64_t now_ms)
{
    if (rv >= g->held || (rv == 0 && !g->unstamped_waits)) {
        /* The latest word, and nothing held back outlives it. */
        forget_older(g);
        return true;
    }

    if (!g->behind) {
        g->behind          = true;
        g->behind_since_ms = now_ms;
    }
    /* The newest of the older ones is the one the patience would put in
     * force. With no memory to keep it, the one kept before stays. */
    if (!g->older || rv >= g->older_rv) {
        char *copy = malloc(len + 1);
        if (copy) {
            memcpy(copy, text, len);
            copy[len] = '\0';
            free(g->older);
            g->older     = copy;
            g->older_len = len;
            g->older_rv  = rv;
        }
    }
    return false;
}

void docguard_taken(docguard *g, uint64_t rv)
{
    if (rv || g->unstamped_waits)
        g->held = rv;
}

void docguard_forget(docguard *g)
{
    forget_older(g);
}

void docguard_unvouched(docguard *g, uint64_t now_ms)
{
    if (g->behind)
        g->behind_since_ms = now_ms;
}

char *docguard_due(docguard *g, uint64_t now_ms, size_t *len, uint64_t *rv)
{
    if (!g->behind || !g->older || now_ms - g->behind_since_ms < DOCGUARD_PATIENCE_MS)
        return nullptr;
    char *text = g->older;
    *len       = g->older_len;
    *rv        = g->older_rv;
    g->older   = nullptr;
    forget_older(g);
    return text;
}
