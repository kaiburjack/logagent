/* checkpoint.h -- the position file.
 *
 * Entries are keyed by (device, inode), not by path, because rotation reuses
 * paths. Only safe offsets are written, that is the part of the file every
 * sink confirmed. So a restart may repeat records but never skips them. The
 * table is written to a temporary file, which is fsync'd and then renamed
 * over the old file with rename(2). A crash leaves the previous version
 * intact.
 *
 * All entries are keyed and collected the same way. There are three kinds:
 *   - positions;
 *   - skip marks, for a file whose records the rules discard. A restart
 *     starts such a file at its end, not at byte zero;
 *   - stops, for a file that was stopped while records were in flight. A
 *     restart first delivers those records, and then marks the file or
 *     resumes reading it (see checkpoint_owed).
 */
#ifndef LOGAGENT_CHECKPOINT_H
#define LOGAGENT_CHECKPOINT_H

#include <stdint.h>
#include <sys/types.h>

#include "source.h"

typedef struct checkpoint checkpoint;

/* Loads the position file. A missing file is not an error. It is the only
 * sign that the agent never collected logs on this node. A file that exists
 * but cannot be opened leaves the table empty, still counts as existing, and
 * is never overwritten. */
checkpoint *checkpoint_open(const char *path);
void        checkpoint_close(checkpoint *cp);
/* Counts a failed write or read of a document kept next to the positions, in
 * the position file's failure metric. `err`, an errno value, selects the
 * cause. */
void        checkpoint_count_failure(checkpoint *cp, int err);

/* Whether the directory of `path` exists and this process may create and
 * rename files in it. The agent does not start without it, because without
 * saved positions every restart sends everything again, and the sandbox rule
 * needs the directory. On false, writes the reason to `err`. */
[[nodiscard]] bool checkpoint_dir_usable(const char *path, char *err, size_t errcap);

/* Only one agent may use a position file, because two would send every line
 * twice. checkpoint_lock_open() opens `<path>.lock` and returns its
 * descriptor, or -1, and the agent then runs without a lock.
 * checkpoint_lock_try() takes an exclusive lock on it, held while the
 * descriptor is open. It does not block. It returns 1 if it got the lock, 0
 * if another process holds it, and -1 if locking fails for another reason,
 * such as a filesystem without locks. */
int checkpoint_lock_open(const char *path);
int checkpoint_lock_try(int fd);

/* Whether the entry was recorded with this file's birth time, and that time
 * is not 0. Otherwise only the inode number and name matched, and the file
 * may be a later one. */
bool checkpoint_birth_confirmed(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* Checks this inode's guard against the file open at `fd`, which is `size`
 * bytes long. Returns 1 if the bytes match, so this is the file the guard
 * came from, and 0 if they do not. Returns -1 if this cannot be checked: no
 * guard, a mark, a file shorter than the guard, or a short read. */
int checkpoint_guard_agrees(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, int fd,
                            uint64_t size);

/* Whether this inode's position belongs to a file other than the one at
 * `fd`. That is the case if the bytes before the entry's guard (kept in
 * `<path>.guards`) differ. Appends never change existing bytes, so the file
 * is a new file with the same inode number, or a file rewritten in place.
 * The entry then restarts at 0, and *at is set to the old guard's offset. A
 * file shorter than that offset, with the position inside it, is also
 * disowned unless both birth times confirm it. Such a file may just have
 * lost its tail in an unclean shutdown. Returns false if this cannot be
 * told. */
bool checkpoint_disowns(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, int fd,
                        uint64_t size, uint64_t *at);

/* Drops this inode's entry, for a file that was read to its end or deleted.
 * If left in place, the entry would apply to the next file that gets the
 * inode number. */
void checkpoint_forget(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* Copies a source's safe offset into the table. It replaces a skip mark,
 * because the file is read again and the mark is no longer needed. */
void checkpoint_update(checkpoint *cp, const source *src);

/* Records the file's size, or 0 if unknown. The size is saved only if it is
 * past the position. If the file is deleted while no agent runs and has no
 * copy, the first checkpoint_gc() counts the bytes past the position, or the
 * bytes its stop had left, in logagent_*_gone_undelivered_total. Not
 * recorded for a mark. */
void checkpoint_seen(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t size);

/* Returns in lock[] the multiline auto lock of each stream of this file, and
 * in at[] the offset where the line that set the lock began. These are kept
 * in `<path>.voices`, so that a restart that resumes past that line groups
 * lines as before. Returns false if nothing is known. */
bool checkpoint_voices(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                       uint8_t lock[2], uint64_t at[2]);

/* Whether this file still has to deliver the record of how its container
 * instance ended (see source_owes_end), as kept in `<path>.ends`. A start
 * does not reopen a file that was acknowledged to its end, so it needs this
 * list. Returns false if nothing is known. */
bool checkpoint_owes_end(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* Clears that flag for all files, for when input.termination_records is
 * off. */
void checkpoint_owe_no_ends(checkpoint *cp);

/* Returns when input.termination_records was turned on, in ns since the
 * epoch on the clock the filesystem uses for file times, or 0. The value is
 * kept across starts while the setting stays on. checkpoint_ends_begin() sets
 * it to `now_ns` if it is not set. */
uint64_t checkpoint_ends_since(const checkpoint *cp);
void     checkpoint_ends_begin(checkpoint *cp, uint64_t now_ns);

/* Calls checkpoint_update_position() for a source. Also stores the source's
 * guard if the entry has none, whether its end record is still to be
 * delivered, and the multiline locks it took while draining. A restart that
 * resumes the drain then groups lines the same way. */
bool checkpoint_update_kept(checkpoint *cp, const source *src);

/* Gives the entry of `src`'s file the source's guard if the entry has none.
 * The guard identifies the compressed copy once the file is gone (see
 * checkpoint_gc). A position gets its guard when it is written. A stop can
 * come before that, so it gets its guard here. */
void checkpoint_take_guard(checkpoint *cp, const source *src);

/* Moves an existing entry's offset without changing its name. Returns false
 * if there is no entry or it is a mark. Used for a rotated file with bytes
 * not yet acknowledged. The position follows the file, whatever name the
 * table has for it. */
bool checkpoint_update_position(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                uint64_t offset);

/* Writes the table if anything changed. Returns 0 on success. Failures are
 * counted and logged. For a file the load could not read, the load logged
 * the reason. */
int checkpoint_flush(checkpoint *cp);

/* Sets the gauges: the number of positions held, and how long flushes have
 * left something unwritten. The second is 0 once a flush writes
 * everything. */
void checkpoint_sample_gauges(checkpoint *cp);

/* The bytes a stop still has to deliver. These are records read while the
 * rules wanted them. They are delivered whatever the rules say now, also
 * after a restart. Everything before `from` is acknowledged, and reading
 * stopped at `until`. `resume` is where reading continues afterwards. If it
 * is 0, reading does not continue, and the file is then marked. */
typedef struct {
    uint64_t from;
    uint64_t until;
    uint64_t resume;
} checkpoint_owed;

/* Records a stop for this file and replaces any existing entry. If there is
 * nothing to deliver, the entry becomes a position at `resume` if set, or
 * else a skip mark. */
void checkpoint_stop(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path,
                     const checkpoint_owed *owed);

/* Returns what the table holds for this file: nothing, a position, a skip
 * mark, or a stop with bytes not yet delivered. Fills *out with the entry's
 * offsets. out->from is the position, or where the stop starts.
 *
 * An entry matches only if its path matches too, as well as the device,
 * inode and birth time (path_birth_ns, where 0 matches any). The kernel gives
 * a freed inode number to the next new file, often at the same path. If the
 * entry belongs to another file, the file is read from its start, because a
 * duplicate is better than a loss. With `rotated`, an entry under the name
 * the file had before the kubelet renamed it also matches (0.log for
 * 0.log.<stamp>). This is how a restart finds a file that rotated while the
 * agent was down. */
typedef enum {
    CHECKPOINT_NONE,
    CHECKPOINT_POSITION,
    CHECKPOINT_MARK,
    CHECKPOINT_OWES,
} checkpoint_kind;
checkpoint_kind checkpoint_find(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                const char *path, bool rotated, checkpoint_owed *out);

/* Moves the position of a file that was found shorter back to `offset`. That
 * is the file's end, or 0 if the position may belong to another file. Drops
 * a guard that lies past `offset`. The change is written at once, because
 * otherwise a restart could skip lines the file gained below the old end. */
void checkpoint_cut(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset);

/* Replaces this file's entry, of any kind, with a position at `offset`. That
 * is where reading resumes now that the rules allow it again. */
void checkpoint_place(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset,
                      const char *path);

/* Whether a new mark, a stop, or the removal of a mark is not on disk yet.
 * If so, the watcher writes the table at once. Any flush clears this, even a
 * failed one, so that a disk that rejects writes is retried once per
 * interval, not once per pass. */
bool checkpoint_urgent(const checkpoint *cp);

/* Replaces this inode's position with a skip mark, for a file the rules
 * deliver nothing from. The entry is not deleted, because a restart that
 * finds no entry would read the file from byte zero and send what was
 * discarded. */
void checkpoint_skip(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path);

/* Records where a file that is not read yet will start, so that a restart
 * starts there too. Only for a file with no entry. */
void checkpoint_hold(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset,
                     const char *path);

/* Records that the entry's file is now at the rotated name `path`. Its
 * compressed copy will be "<path>.gz". Before any read, that name is the only
 * way to tell the copy from the container's other copies. The guard is
 * kept. */
void checkpoint_moved(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path);

/* Whether the agent still holds this file, because it is open, or closed
 * with lines a sink has not confirmed. checkpoint_gc() leaves such entries
 * to the reader instead of moving them to a compressed copy. watcher_new
 * sets the callback. */
typedef bool checkpoint_held_fn(void *ud, dev_t dev, ino_t ino, uint64_t birth);
void checkpoint_set_held(checkpoint *cp, checkpoint_held_fn *fn, void *ud);

/* For a file gone by every name, moves its entry to the kubelet's compressed
 * copy and returns true. The entry becomes a mark if the file was read to its
 * end. If there is no copy, drops the entry and returns false. The rest of
 * the file is then lost, and the caller counts it. */
bool checkpoint_leave_to_copy(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* Whether the file's entry still has something to deliver and the file's
 * compressed copy holds more than the position. This is the check of
 * checkpoint_leave_to_copy(), without moving anything. */
bool checkpoint_copy_holds_rest(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* Whether any entry for a compressed copy still has something to read. A
 * mark does not. Until such an entry exists, scans skip compressed files. */
bool checkpoint_names_compressed(const checkpoint *cp);

/* Whether the loaded file has an entry for every copy that was read or not
 * wanted. The file says so on its first line. If true, a missing entry means
 * "never read". If false, it means "read to its end, or never read". */
bool checkpoint_records_copies(const checkpoint *cp);

/* Handles a compressed copy found by a start's first scan. The copy is left
 * alone if an entry names it or its plain file is still there. If an entry
 * still has the plain file's name, that entry moves to the copy. Otherwise
 * the copy gets an entry at byte 0, as never read, if the positions record
 * copies or failed to load. Else it gets a mark, as older than the positions.
 * Copies made later come from files the agent read through their open
 * descriptor. */
void checkpoint_copy_found(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                           const char *path);

/* Returns the directory of the positions file. Only the agent writes there,
 * so watcher.c puts the scratch copy of a compressed rotation there. */
const char *checkpoint_dir(const checkpoint *cp);

/* Drops entries whose file is gone, because the path, inode or birth time
 * differ, so that the table stays bounded. If the inode was rotated to
 * another name in the same directory, the entry moves to that name.
 *
 * A gone file with something left to deliver may still exist as the
 * kubelet's "<log>.<stamp>.gz". The entry moves there if the copy holds the
 * entry's guard bytes and is no shorter than the position. Without a guard,
 * only "<its rotated name>.gz" qualifies. If the copy ends at the position,
 * the entry becomes a mark. A mark at a rotated name also moves to
 * "<that name>.gz".
 *
 * Nothing is dropped if `root`, the pod log tree, is missing, unreadable or
 * empty. Dropping then would make the next start find every file unread. If
 * `root` is nullptr, this check is skipped. */
void checkpoint_gc(checkpoint *cp, const char *root);

/* Called once at start, after checkpoint_gc(). Adds an entry at byte 0 for
 * each copy without an entry that a container wrote after a copy with
 * something left to deliver. Files are read in order, so those copies were
 * never read. Only at start, because later the copy of an open file must not
 * be read as well. */
void checkpoint_owe_later_copies(checkpoint *cp);


/* Whether a position file existed at open. False means the agent never ran
 * on this node. Only in that case may the agent skip logs that are already
 * there. */
bool checkpoint_existed(const checkpoint *cp);

/* Whether the loaded file records rotated files after draining them.
 * Version 2 does, version 1 did not. This decides what a missing entry for a
 * rotated file means. If true, it means "never read". If false, it means
 * "read to its end, or never read". */
bool checkpoint_records_drained(const checkpoint *cp);

/* Whether the file existed but not all positions were loaded, because it was
 * unreadable, had the wrong format or a newer version, or was read only in
 * part. Files are then read from their start. */
bool checkpoint_unknown(const checkpoint *cp);

/* Makes a rename over `path` durable by calling fsync on its directory. The
 * control-plane documents use it too, because they are written the same way:
 * temporary file, fsync, rename. Logs a warning and returns -1 if the
 * directory cannot be synced. */
int checkpoint_fsync_parent(const char *path);

#endif /* LOGAGENT_CHECKPOINT_H */
