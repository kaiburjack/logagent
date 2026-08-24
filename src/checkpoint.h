/* checkpoint.h -- the position file.
 *
 * Keyed by (device, inode) rather than by path, because a path is reused by
 * every rotation while an inode is not. Only *safe* offsets are ever written:
 * the end of the longest prefix of a file that every sink has confirmed. A
 * restart therefore resumes at the last acknowledged byte, which can repeat
 * records but cannot skip them.
 *
 * Written by rename(2) over a fsync'd temporary, so a crash mid-write leaves
 * the previous generation intact rather than a half-file.
 */
#ifndef LOGAGENT_CHECKPOINT_H
#define LOGAGENT_CHECKPOINT_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#include "source.h"

typedef struct checkpoint checkpoint;

/* Loads an existing position file; a missing file is not an error. */
checkpoint *checkpoint_open(const char *path);
void        checkpoint_close(checkpoint *cp);

/* Offset previously recorded for this inode, if any. */
bool checkpoint_lookup(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t *out_offset);

/* Copies a source's current safe offset into the in-memory table. */
void checkpoint_update(checkpoint *cp, const source *src);

/* Writes the table out if anything changed. Returns 0 on success. */
int checkpoint_flush(checkpoint *cp);

/* Forgets one inode's position.
 *
 * For a file the rules have stopped delivering anything from: the bytes it
 * produces while that is true are discarded on purpose, so a position pointing
 * into them is not a resume point, it is a replay waiting to happen. Dropping
 * it is what makes re-matching the container start at the end rather than in
 * the middle of what nobody wanted. */
void checkpoint_forget(checkpoint *cp, dev_t dev, ino_t ino);

/* Drops entries whose file no longer exists at the recorded path or no longer
 * has the recorded inode, so the file cannot grow without bound. */
void checkpoint_gc(checkpoint *cp);


/* Whether a position file was already on disk when this one was opened. False
 * means the agent has never collected on this node, which is the only time it
 * is safe to skip over logs that are already there. */
bool checkpoint_existed(const checkpoint *cp);

/* Makes a rename over `path` durable: fsyncs the directory holding it.
 * Shared with the persisted control-plane documents, which are written the
 * same tmp-fsync-rename way the position file is. Warns and returns -1 when
 * the directory cannot be synced. */
int checkpoint_fsync_parent(const char *path);

#endif /* LOGAGENT_CHECKPOINT_H */
