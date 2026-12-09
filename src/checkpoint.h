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
 *
 * An entry is one of two things. Most are positions. The rest are skip marks,
 * written for a file whose every record the rules were discarding: there is no
 * offset worth resuming to, but there is something worth remembering, which is
 * that the next adoption must start at the end of the file rather than at byte
 * zero. Both wear the same (device, inode, path) identity and are collected by
 * the same GC; only the offset column differs, and a mark is spelled with the
 * word `skip` where a position spells a number.
 */
#ifndef LOGAGENT_CHECKPOINT_H
#define LOGAGENT_CHECKPOINT_H

#include <stdint.h>
#include <sys/types.h>

#include "source.h"

typedef struct checkpoint checkpoint;

/* Loads an existing position file; a missing file is not an error, and is
 * the only thing that says this node was never collected. One that is there
 * and cannot be opened leaves the table empty, counts as having existed, and
 * is never written over. */
checkpoint *checkpoint_open(const char *path);
void        checkpoint_close(checkpoint *cp);

/* Whether the directory `path` is in can keep it: it is there, it is a
 * directory, and this process may create files in it and rename them over
 * one another. The agent asks once, before it opens the checkpoint, and does
 * not start without such a directory: positions that cannot be kept are
 * deliveries made again after every restart, and the sandbox's rule for the
 * directory needs it to be there. A write that fails later is counted as it
 * happens. On false, err names the directory and why. */
[[nodiscard]] bool checkpoint_dir_usable(const char *path, char *err, size_t errcap);

/* Offset previously recorded for this inode at this path, if any. A skip mark
 * is not a position and does not answer here; ask checkpoint_skipped() for
 * that. The path is part of the question because the inode number alone is
 * not an identity across a deletion: the filesystem hands a freed number to
 * the next file it creates, and a position recorded for the file that had it
 * before means nothing to the one that has it now. The birth time -- see
 * path_birth_ns -- closes the case the path cannot: the next file at the
 * same path handed the same number. A birth of 0, recorded or asked, is
 * unknown and matches. */
bool checkpoint_lookup(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                       const char *path, uint64_t *out_offset);

/* Whether the entry for this file is known to be its own: recorded with a
 * birth time, and the same one this file has. Without that the number and
 * the name are all that matched, and the file can be a later one that was
 * handed both. */
bool checkpoint_birth_confirmed(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* The position recorded for an inode that now lives at a rotated name: the
 * kubelet renames 0.log to 0.log.<timestamp>, so a position recorded under
 * the first name answers for a file found under the second when the inode
 * agrees and the recorded name is the found one's prefix at a dot. What a
 * restart uses to pick up a file that rotated while it was down, or that it
 * had not finished draining when it stopped. */
bool checkpoint_lookup_rotated(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                               const char *path, uint64_t *out_offset);

/* Drops whatever is recorded for this inode. For a file that has been drained
 * to its end, or deleted: nothing more will be read from it, so the position
 * has no consumer -- and left in the table it would answer for the next file
 * to be given the inode number, at the same path the next 0.log. */
void checkpoint_forget(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* Copies a source's current safe offset into the in-memory table. A skip mark
 * for the same inode is replaced: the file is being read again, so the mark has
 * already done the only thing it was for. */
void checkpoint_update(checkpoint *cp, const source *src);

/* Moves an existing entry's offset without touching its name, or does nothing
 * and says so when there is none. For a file that has rotated away while it
 * still holds bytes nobody has acknowledged: the source knows the file by the
 * name it was adopted at, the table may already know it by the rotated one,
 * and the position has to follow the file rather than the name. */
bool checkpoint_update_position(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                uint64_t offset);

/* Writes the table out if anything changed. Returns 0 on success. A failure
 * is counted, and says why in the log -- for a file that was there and could
 * not be read, which is never written over, the load said it. */
int checkpoint_flush(checkpoint *cp);

/* Replaces one inode's position with a skip mark.
 *
 * For a file the rules have stopped delivering anything from: the bytes it
 * produces while that is true are discarded on purpose, so a position pointing
 * into them is not a resume point, it is a replay waiting to happen. Losing it
 * is what makes re-matching the container start at the end rather than in the
 * middle of what nobody wanted.
 *
 * The mark is why this is not simply a deletion. The watcher holds the same
 * decision in memory and revives such a file at its end, but that table dies
 * with the process while the position file outlives it -- so a deletion alone
 * means a restart meets an inode it has no record of, and reads it from byte
 * zero, which is the replay the decision was meant to prevent. */
void checkpoint_skip(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path);

/* A position for a file nothing follows yet: where its reading is to start,
 * written down so that a restart starts there too. Recorded only where the
 * file has no entry; one it has already says where it starts. */
void checkpoint_hold(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset,
                     const char *path);

/* Whether this file carries a skip mark, and so must be adopted at its end.
 *
 * Matched on the path as well as the pair, because a marked file is by
 * definition not open: nothing pins the inode, and the next container's log can
 * be handed the number. A mark that does not match on all three is no answer,
 * and the caller falls back to reading from the start -- duplicates rather than
 * a silent skip, which is the direction this file always errs in. */
bool checkpoint_skipped(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                        const char *path);

/* The same question about a file found under a rotated name: whether its
 * inode carries a mark, recorded under that name or under the one it had
 * before the rename. A marked file that rotated is one nothing is owed from
 * -- what it holds was being discarded on purpose, or was on the node before
 * anything collected here -- and the mark is what keeps it from reading as a
 * rotation nobody ever saw. */
bool checkpoint_skipped_rotated(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                const char *path);

/* Drops entries whose file no longer exists at the recorded path, or no longer
 * has the recorded inode, or has its number but not its birth -- a new file
 * given the number -- so the file cannot grow without bound. An entry whose
 * inode a rotation moved to another name in the same directory is kept, and
 * renamed after it. */
/* `root` is the pod log tree, and is what makes "gone" believable: a file
 * that cannot be found is only gone if the tree it was in can be seen. With
 * the tree missing, unreadable or empty -- a volume that was not mounted, a
 * path that was mistyped -- nothing is collected, because every position
 * would be, and the next start with the tree back would find a positions
 * file that says none of its files was ever read. Nullptr skips that check. */
void checkpoint_gc(checkpoint *cp, const char *root);


/* Whether a position file was already on disk when this one was opened. False
 * means the agent has never collected on this node, which is the only time it
 * is safe to skip over logs that are already there. */
bool checkpoint_existed(const checkpoint *cp);

/* Whether the file this was loaded from records a rotated file after it has
 * been drained, which version 2 does and version 1 did not. It decides what
 * a *missing* entry for a rotated file means: with this, "never read"; without
 * it, "read to its end, or never read" -- and those want opposite answers. */
bool checkpoint_records_drained(const checkpoint *cp);

/* Makes a rename over `path` durable: fsyncs the directory holding it.
 * Shared with the persisted control-plane documents, which are written the
 * same tmp-fsync-rename way the position file is. Warns and returns -1 when
 * the directory cannot be synced. */
int checkpoint_fsync_parent(const char *path);

#endif /* LOGAGENT_CHECKPOINT_H */
