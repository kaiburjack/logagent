#ifndef LOGAGENT_PODCACHE_H
#define LOGAGENT_PODCACHE_H

#include <stdint.h>

#include "json.h"
#include "metrics.h"
#include "route.h"
#include "source.h"

static constexpr int PODCACHE_UID_MAX = 40;

typedef enum : uint8_t { POD_NOT_ENDED = 0, POD_SUCCEEDED, POD_FAILED } pod_end;

struct pod_ns_labels;

typedef struct pod_entry {
    struct pod_entry *next;
    struct pod_entry *next_by_name;
    struct pod_entry *next_by_node;
    struct pod_entry *next_by_ip;
    struct pod_entry *next_by_mirror;

    char  uid[PODCACHE_UID_MAX];
    char *namespace_;
    char *name;
    char mirror_of[PODCACHE_UID_MAX];

    char *node;
    char *pod_ip;

    char    *labels;
    uint32_t label_count;
    char    *annotations;
    uint32_t ann_count;

    char    *done;
    uint32_t done_count;

    char    *ends;
    uint32_t end_count;

    struct pod_ns_labels *ns_labels;

    char *owner;

    uint64_t rv;

    uint32_t changed;

    bool seen;

    pod_end ended;

    bool     deleted;
    bool     recalled;
    uint32_t deleted_seq;
} pod_entry;

typedef struct podcache podcache;

typedef struct {
    uint32_t max_labels_per_pod;
    uint32_t max_pods;
    uint32_t buckets;
    bool track_node;
    metric *pods;
    const char *keep_first;
    bool namespaces;
} podcache_config;

podcache *podcache_new(const podcache_config *cfg);
void      podcache_free(podcache *pc);

void podcache_namespace_mark_unseen(podcache *pc);
bool podcache_namespace_put(podcache *pc, const json_value *ns);
void podcache_namespace_remove(podcache *pc, const char *uid);
void podcache_namespace_sweep(podcache *pc, uint64_t below);
bool podcache_namespace_synced(const podcache *pc);
void podcache_namespace_set_synced(podcache *pc);
uint32_t podcache_namespace_count(const podcache *pc);

int podcache_write_namespace_labels(buf *b, const pod_entry *e);

bool podcache_put(podcache *pc, const json_value *pod);

void podcache_remove(podcache *pc, const char *uid);

typedef bool (*podcache_in_use_fn)(void *ud, const char *namespace_, const char *name,
                                   const char *uid);

void podcache_set_in_use(podcache *pc, podcache_in_use_fn fn, void *ud);

void podcache_reap(podcache *pc);

void podcache_mark_unseen(podcache *pc);

uint32_t podcache_sweep(podcache *pc, uint64_t below);

void podcache_set_synced(podcache *pc, bool synced);
bool podcache_synced(const podcache *pc);

void podcache_know_recalled(podcache *pc);

bool podcache_recalled_only(const podcache *pc, const pod_identity *id);

uint32_t podcache_count(const podcache *pc);

static constexpr uint32_t PODCACHE_REFUSED_NOTED = 1024;

void podcache_pod_meta(podcache *pc, pod_meta *out);

typedef enum {
    PODCACHE_UPSERT,
    PODCACHE_DELETE,
} podcache_op;

typedef void (*podcache_observer_fn)(void *ud, podcache_op op, const pod_entry *e,
                                     const char *prev_node);

void podcache_set_observer(podcache *pc, podcache_observer_fn fn, void *ud);

int podcache_keep_first(podcache *pc, const char *key);

const pod_entry *podcache_node_first(const podcache *pc, const char *node);

const char *podcache_node_of_ip(const podcache *pc, const char *ip, const char *named);

bool podcache_blob_next(const char **p, uint32_t *left, const char **key, const char **val);

[[nodiscard]] int podcache_write_owner(buf *b, const char *owner);

[[nodiscard]] int podcache_write_status(buf *b, const pod_entry *e, bool counted_only);

[[nodiscard]] int podcache_save(const podcache *pc, buf *out);

uint32_t podcache_recall(podcache *pc, const char *text, size_t len);

#endif
