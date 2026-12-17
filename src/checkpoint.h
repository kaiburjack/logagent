/* checkpoint.h -- the position file.
 *
 * Keyed by (device, inode), not path, as rotation reuses paths. Only safe
 * offsets (the prefix every sink confirmed) are written, so a restart may
 * repeat records but never skips them. Written by rename(2) over an fsync'd
 * temporary, so a crash leaves the previous version intact.
 *
 * Entries, all keyed and collected alike: positions; skip marks, for a file
 * whose records the rules discard (adopt it at its end, not byte zero); and
 * stops, for a file stopped while records were in flight, which a restart
 * delivers before marking the file (checkpoint_owed).
 */
#ifndef LOGAGENT_CHECKPOINT_H
#define LOGAGENT_CHECKPOINT_H

#include <stdint.h>
#include <sys/types.h>

#include "source.h"

typedef struct checkpoint checkpoint;

/* Loads the position file. A missing file is not an error, and is the only
 * sign this node was never collected. One that exists but cannot be opened
 * leaves the table empty, counts as existing, and is never overwritten. */
checkpoint *checkpoint_open(const char *path);
void        checkpoint_close(checkpoint *cp);
/* Counts a failed write or read of a document kept beside the positions,
 * under the position file's failures; `err` (an errno) picks the cause. */
void        checkpoint_count_failure(checkpoint *cp, int err);

/* Whether the directory of `path` exists and this process may create and
 * rename files in it. The agent does not start without it: unkept positions
 * mean redelivery on every restart, and the sandbox rule needs the directory.
 * On false, err says why. */
[[nodiscard]] bool checkpoint_dir_usable(const char *path, char *err, size_t errcap);

/* One agent per position file: two would send every line twice. An exclusive
 * lock on `<path>.lock`, held while the descriptor is open (-1: run unlocked).
 * checkpoint_lock_try() does not wait: 1 got it, 0 held by another, -1 the
 * filesystem has no locks. */
int checkpoint_lock_open(const char *path);
int checkpoint_lock_try(int fd);

/* Offset recorded for this inode at this path; not a skip mark. The path
 * matters because a freed inode number goes to the next new file; the birth
 * time (path_birth_ns, 0 matches anything) covers one at the same path. */
bool checkpoint_lookup(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                       const char *path, uint64_t *out_offset);

/* Whether the entry was recorded with this file's (non-zero) birth time.
 * Otherwise only number and name matched, and it may be a later file. */
bool checkpoint_birth_confirmed(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* The position of an inode now at a rotated name: the kubelet renames 0.log
 * to 0.log.<timestamp>, so a recorded name that is the found one's prefix up
 * to a dot matches. Lets a restart continue a file that rotated while it was
 * down, or that it had not finished draining. */
bool checkpoint_lookup_rotated(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                               const char *path, uint64_t *out_offset);

/* Checks this inode's guard against the file open at `fd`, `size` bytes long:
 * 1 the bytes match (it is the file the guard came from), 0 they do not, -1
 * unknown (no guard, a mark, a file shorter than the guard, a short read). */
int checkpoint_guard_agrees(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, int fd,
                            uint64_t size);

/* Whether this inode's position belongs to another file than the one at
 * `fd`: the bytes before its guard (`<path>.guards`) differ. Appends never
 * rewrite bytes, so it is a new file with the number, or one rewritten in
 * place. The entry then restarts at 0; *at is the old guard's offset. A file
 * shorter than that, with the position inside it, is disowned unless both
 * births confirm it (it may just have lost its tail in an unclean shutdown).
 * False when nothing can tell. */
bool checkpoint_disowns(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, int fd,
                        uint64_t size, uint64_t *at);

/* Drops this inode's entry, for a file read to its end or deleted: left in
 * place it would apply to the next file given the number. */
void checkpoint_forget(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* Copies a source's safe offset into the table, replacing a skip mark: the
 * file is read again, so the mark has done its job. */
void checkpoint_update(checkpoint *cp, const source *src);

/* Records the file's size (0: unknown) where it is past the position. For a
 * file deleted while no agent ran, with no copy, the first checkpoint_gc()
 * counts the rest (or what its stop had left) in
 * logagent_*_gone_undelivered_total. Not on a mark. */
void checkpoint_seen(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t size);

/* The multiline auto lock of each stream of this file and where the line that
 * set it began, kept in `<path>.voices`, so a restart resuming past that line
 * groups as before. False when nothing is known. */
bool checkpoint_voices(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                       uint8_t lock[2], uint64_t at[2]);

/* Whether this file still has to deliver the record of how its instance ended
 * (source_owes_end), as kept in `<path>.ends`: a start does not reopen a file
 * acknowledged to its end, so it must be told. False when nothing is known. */
bool checkpoint_owes_end(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* Clears that for all files: input.termination_records is off. */
void checkpoint_owe_no_ends(checkpoint *cp);

/* When input.termination_records came on, in ns since the epoch as the
 * filesystem stamps files, or 0; kept across starts while it stays on.
 * checkpoint_ends_begin() sets it to `now_ns` if unset. */
uint64_t checkpoint_ends_since(const checkpoint *cp);
void     checkpoint_ends_begin(checkpoint *cp, uint64_t now_ns);

/* checkpoint_update_position() for a source, plus the multiline locks it
 * took while draining, so a restart resuming the drain groups the same. */
bool checkpoint_update_kept(checkpoint *cp, const source *src);

/* Gives the entry of `src`'s file the source's guard if it has none; that is
 * what identifies the compressed copy once the file is gone (checkpoint_gc).
 * A position takes it when written; a stop, which may come first, here. */
void checkpoint_take_guard(checkpoint *cp, const source *src);

/* Moves an existing entry's offset without changing its name; false when
 * there is none, or it is a mark. For a rotated file with unacknowledged
 * bytes: the position follows the file, whatever name the table has. */
bool checkpoint_update_position(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                uint64_t offset);

/* Writes the table out if anything changed. 0 on success. Failures are
 * counted and logged (for a file the load could not read, by the load). */
int checkpoint_flush(checkpoint *cp);

/* Sets the gauges: positions held, and how long flushes have left something
 * unwritten (0 once one writes everything). */
void checkpoint_sample_gauges(checkpoint *cp);

/* What a stop still has to deliver: records read while the rules wanted
 * them, delivered whatever they say now, also after a restart. Below `from`
 * all is acknowledged; reading stopped at `until`. `resume` is where reading
 * goes on afterwards; 0 if it does not, and the file is then marked. */
typedef struct {
    uint64_t from;
    uint64_t until;
    uint64_t resume;
} checkpoint_owed;

/* Records a stop for this file, replacing any entry. With nothing to deliver
 * it becomes a position at `resume` if set, else a skip mark. */
void checkpoint_stop(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path,
                     const checkpoint_owed *owed);

/* Whether this file's entry is a stop with something left to deliver, and
 * what. Matched like a mark: on the path too, or with `rotated`, on the path
 * or the name before rotation. */
bool checkpoint_owes(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path,
                     bool rotated, checkpoint_owed *out);

/* Moves the position of a file found shorter back to `offset` (its end, or 0
 * if the position may not be its own), dropping a guard past it. Written at
 * once, or a restart could skip lines the file gained below the old end. */
void checkpoint_cut(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset);

/* A position for this file in place of whatever entry it has: where its
 * reading resumes now that the rules let it go on. */
void checkpoint_place(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset,
                      const char *path);

/* Whether a mark, stop or lift is not on disk yet; the watcher then writes at
 * once. Cleared by any flush, even a failed one, so a refusing disk is retried
 * per interval, not per pass. */
bool checkpoint_urgent(const checkpoint *cp);

/* Replaces this inode's position with a skip mark, for a file the rules
 * deliver nothing from. Not a deletion: a restart finding no entry would read
 * the file from byte zero, replaying what was discarded. */
void checkpoint_skip(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path);

/* Where a file not read yet is to start, so a restart starts there too.
 * Only for a file with no entry. */
void checkpoint_hold(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset,
                     const char *path);

/* Whether this file has a skip mark (not a stop with something left), so is
 * adopted at its end. Matched on the path too: a marked file is not open, so
 * its number can go to the next log. On a mismatch it is read from the
 * start: duplicates rather than a silent skip. */
bool checkpoint_skipped(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                        const char *path);

/* The same under a rotated name: a mark under it or the name before the
 * rename. A marked file that rotated has nothing to deliver, and the mark
 * keeps it from looking like an unseen rotation. */
bool checkpoint_skipped_rotated(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                const char *path);

/* The entry's file is now at the rotated name `path`. Its compressed copy
 * will be "<path>.gz", which before any read is all that tells it from the
 * container's other copies. The guard stays. */
void checkpoint_moved(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path);

/* Whether the agent still has this file: open, or closed with lines a sink
 * has not confirmed. checkpoint_gc() leaves such entries to the reader rather
 * than moving them to a compressed copy. Set by watcher_new. */
typedef bool checkpoint_held_fn(void *ud, dev_t dev, ino_t ino, uint64_t birth);
void checkpoint_set_held(checkpoint *cp, checkpoint_held_fn *fn, void *ud);

/* For a file gone by every name: moves its entry to the kubelet's compressed
 * copy (a mark if read to its end) and returns true. With no copy the entry
 * is dropped and false returned: the rest is lost, and the caller counts it. */
bool checkpoint_leave_to_copy(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* Whether the compressed copy of a file whose entry still has something to
 * deliver holds more than its position (checkpoint_leave_to_copy() without
 * moving anything). */
bool checkpoint_copy_holds_rest(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* Whether any entry is a compressed copy with something to read (a mark is
 * not); until one is, scans skip compressed files. */
bool checkpoint_names_compressed(const checkpoint *cp);

/* Whether the loaded file has an entry for every copy read or unwanted (it
 * says so on its format line). Then a missing entry means "never read"; else
 * "read to its end, or never read". */
bool checkpoint_records_copies(const checkpoint *cp);

/* A compressed copy found by a start's first scan. Left alone if an entry
 * names it or its plain file is still there. Otherwise it is entered at byte
 * 0 as never read if the positions record copies or failed to load, else
 * marked as predating them. Later copies are of files read through their fd. */
void checkpoint_copy_found(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                           const char *path);

/* The directory the positions file is in, where nothing but the agent
 * writes: for the scratch copy of a compressed rotation (watcher.c). */
const char *checkpoint_dir(const checkpoint *cp);

/* Drops entries whose file is gone (path, inode or birth differ), so the
 * table stays bounded. An inode rotated to another name in the directory is
 * followed there.
 *
 * A gone file with something left to deliver may live on as the kubelet's
 * "<log>.<stamp>.gz". The entry moves there if the copy holds its guard bytes
 * (without a guard, only "<its rotated name>.gz" counts) and is no shorter
 * than the position; as a mark if it ends there. A mark at a rotated name
 * follows its file into "<that name>.gz" too.
 *
 * Nothing is collected if `root`, the pod log tree, is missing, unreadable or
 * empty, or the next start would find every file unread. nullptr: no check. */
void checkpoint_gc(checkpoint *cp, const char *root);

/* Once at start, after checkpoint_gc(): enters at byte 0 the unnamed copies
 * a container wrote after a copy with something left to deliver. Files are
 * read in order, so those were never read. Only at start: later, an open
 * file's copy must not be read too. */
void checkpoint_owe_later_copies(checkpoint *cp);


/* Whether a position file existed at open. False means the agent never ran
 * on this node, the only time it may skip logs already there. */
bool checkpoint_existed(const checkpoint *cp);

/* Whether the loaded file records rotated files after draining them (version
 * 2 does, 1 did not). Decides what a missing entry for a rotated file means:
 * "never read", or else "read to its end, or never read". */
bool checkpoint_records_drained(const checkpoint *cp);

/* Whether the file existed but not all positions loaded (unreadable, wrong
 * format, newer version, partly read): files are then read from the start. */
bool checkpoint_unknown(const checkpoint *cp);

/* Makes a rename over `path` durable by fsyncing its directory. Shared with
 * the control-plane documents, written the same tmp-fsync-rename way. Warns
 * and returns -1 when the directory cannot be synced. */
int checkpoint_fsync_parent(const char *path);

#endif /* LOGAGENT_CHECKPOINT_H */
