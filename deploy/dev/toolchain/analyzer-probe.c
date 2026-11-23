/* Two idioms this tree is full of, and which GCC's analyzer has to read
 * correctly before its findings on the tree mean anything.
 *
 *   gcc -std=c2y -fanalyzer -Werror -c -o /dev/null analyzer-probe.c
 *
 * GCC is in the toolchain for its analyzer and nothing else, so GCC_COMMIT in
 * the Containerfile is the newest commit whose analyzer is right about this
 * file, which is not the same as the newest commit. Master, from the rewrite
 * of the analyzer's symbolic values on (r17-6214, 13 November 2026), reports
 * a leak in probe_store and a use of an uninitialized value in probe_copy.
 * Neither is one: the pointer is in a table the caller holds, and the bytes
 * are the caller's string.
 *
 * The image's last step compiles this, so a pin whose analyzer is wrong about
 * it fails there and not in the first `make analyze` a day later. To move the
 * pin forward, build the candidate and see that this file is silent.
 */
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *path;
} probe_entry;

typedef struct {
    probe_entry *entries;
    unsigned     count;
} probe_table;

bool probe_store(probe_table *t, const char *path);
int  probe_copy(const char *addr);

/* An owned pointer stored in an array that hangs off a struct: the shape of
 * every growable table in src/. */
bool probe_store(probe_table *t, const char *path)
{
    probe_entry *e = &t->entries[t->count];
    e->path        = strdup(path);
    if (!e->path)
        return false;
    t->count++;
    return true;
}

/* Bytes copied out of a string up to a delimiter found in it: the shape of
 * every host:port that is taken apart. */
int probe_copy(const char *addr)
{
    char        host[128];
    const char *colon = strchr(addr, ':');
    if (!colon)
        return -1;
    size_t len = (size_t)(colon - addr);
    if (len >= sizeof(host))
        return -1;
    memcpy(host, addr, len);
    host[len] = '\0';
    return atoi(host);
}
