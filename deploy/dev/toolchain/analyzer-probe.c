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

bool probe_store(probe_table *t, const char *path)
{
    probe_entry *e = &t->entries[t->count];
    e->path        = strdup(path);
    if (!e->path)
        return false;
    t->count++;
    return true;
}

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
