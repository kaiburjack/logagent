#ifndef LOGAGENT_TEST_CP_QUERY_H
#define LOGAGENT_TEST_CP_QUERY_H

#include "checkpoint.h"

static inline bool checkpoint_lookup(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                     const char *path, uint64_t *out_offset)
{
    checkpoint_owed at;
    if (checkpoint_find(cp, dev, ino, birth, path, false, &at) != CHECKPOINT_POSITION)
        return false;
    *out_offset = at.from;
    return true;
}

static inline bool checkpoint_lookup_rotated(const checkpoint *cp, dev_t dev, ino_t ino,
                                             uint64_t birth, const char *path,
                                             uint64_t *out_offset)
{
    checkpoint_owed at;
    if (checkpoint_find(cp, dev, ino, birth, path, true, &at) != CHECKPOINT_POSITION)
        return false;
    *out_offset = at.from;
    return true;
}

static inline bool checkpoint_skipped(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                      const char *path)
{
    checkpoint_owed at;
    return checkpoint_find(cp, dev, ino, birth, path, false, &at) == CHECKPOINT_MARK;
}

static inline bool checkpoint_skipped_rotated(const checkpoint *cp, dev_t dev, ino_t ino,
                                              uint64_t birth, const char *path)
{
    checkpoint_owed at;
    return checkpoint_find(cp, dev, ino, birth, path, true, &at) == CHECKPOINT_MARK;
}

static inline bool checkpoint_owes(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                   const char *path, bool rotated, checkpoint_owed *out)
{
    checkpoint_owed at;
    if (checkpoint_find(cp, dev, ino, birth, path, rotated, &at) != CHECKPOINT_OWES)
        return false;
    *out = at;
    return true;
}

#endif
