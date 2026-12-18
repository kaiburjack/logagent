#ifndef LOGAGENT_CHECKPOINT_H
#define LOGAGENT_CHECKPOINT_H

#include <stdint.h>
#include <sys/types.h>

#include "source.h"

typedef struct checkpoint checkpoint;

checkpoint *checkpoint_open(const char *path);
void        checkpoint_close(checkpoint *cp);
void        checkpoint_count_failure(checkpoint *cp, int err);

[[nodiscard]] bool checkpoint_dir_usable(const char *path, char *err, size_t errcap);

int checkpoint_lock_open(const char *path);
int checkpoint_lock_try(int fd);

bool checkpoint_birth_confirmed(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

int checkpoint_guard_agrees(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, int fd,
                            uint64_t size);

bool checkpoint_disowns(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, int fd,
                        uint64_t size, uint64_t *at);

void checkpoint_forget(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

void checkpoint_update(checkpoint *cp, const source *src);

void checkpoint_seen(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t size);

bool checkpoint_voices(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                       uint8_t lock[2], uint64_t at[2]);
void checkpoint_recall_join(const checkpoint *cp, source *src);

bool checkpoint_owes_end(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

void checkpoint_owe_no_ends(checkpoint *cp);

uint64_t checkpoint_ends_since(const checkpoint *cp);
void     checkpoint_ends_begin(checkpoint *cp, uint64_t now_ns);

bool checkpoint_update_kept(checkpoint *cp, const source *src);

void checkpoint_take_guard(checkpoint *cp, const source *src);

bool checkpoint_update_position(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                uint64_t offset);

int checkpoint_flush(checkpoint *cp);

void checkpoint_sample_gauges(checkpoint *cp);

typedef struct {
    uint64_t from;
    uint64_t until;
    uint64_t resume;
} checkpoint_owed;

void checkpoint_stop(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path,
                     const checkpoint_owed *owed);

typedef enum {
    CHECKPOINT_NONE,
    CHECKPOINT_POSITION,
    CHECKPOINT_MARK,
    CHECKPOINT_OWES,
} checkpoint_kind;
checkpoint_kind checkpoint_find(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                const char *path, bool rotated, checkpoint_owed *out);

void checkpoint_cut(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset);

void checkpoint_place(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset,
                      const char *path);

bool checkpoint_urgent(const checkpoint *cp);

void checkpoint_skip(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path);

void checkpoint_hold(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset,
                     const char *path);

void checkpoint_moved(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path);

typedef bool checkpoint_held_fn(void *ud, dev_t dev, ino_t ino, uint64_t birth);
void checkpoint_set_held(checkpoint *cp, checkpoint_held_fn *fn, void *ud);

bool checkpoint_leave_to_copy(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

bool checkpoint_copy_holds_rest(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

bool checkpoint_names_compressed(const checkpoint *cp);

bool checkpoint_records_copies(const checkpoint *cp);

void checkpoint_copy_found(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                           const char *path);

const char *checkpoint_dir(const checkpoint *cp);

void checkpoint_gc(checkpoint *cp, const char *root);

void checkpoint_owe_later_copies(checkpoint *cp);

bool checkpoint_existed(const checkpoint *cp);

bool checkpoint_records_drained(const checkpoint *cp);

bool checkpoint_unknown(const checkpoint *cp);

int checkpoint_fsync_parent(const char *path);

#endif
