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
 * An entry is one of three things. Most are positions. Some are skip marks,
 * written for a file whose every record the rules were discarding: there is no
 * offset worth resuming to, but there is something worth remembering, which is
 * that the next adoption must start at the end of the file rather than at byte
 * zero. The rest are stops: a file the rules stopped while what was read from
 * it before was still on its way, which a restart has to deliver before the
 * file is marked (see checkpoint_owed). All three wear the same (device,
 * inode, path) identity and are collected by the same GC; a mark is spelled
 * with the word `skip` where a position spells a number, and a stop with the
 * word `stop` before its three.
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
/* Counts a document kept beside the positions that could not be written or
 * read, under the positions file's own failures: the same directory, and
 * the same things wrong with it. `err` is the errno it failed with, which
 * says under which cause. */
void        checkpoint_count_failure(checkpoint *cp, int err);

/* Whether the directory `path` is in can keep it: it is there, it is a
 * directory, and this process may create files in it and rename them over
 * one another. The agent asks once, before it opens the checkpoint, and does
 * not start without such a directory: positions that cannot be kept are
 * deliveries made again after every restart, and the sandbox's rule for the
 * directory needs it to be there. A write that fails later is counted as it
 * happens. On false, err names the directory and why. */
[[nodiscard]] bool checkpoint_dir_usable(const char *path, char *err, size_t errcap);

/* One agent to a position file: two reading the same files send every line
 * twice and write their positions over each other's. The lock is an
 * exclusive one on `<path>.lock`, held for as long as the descriptor
 * checkpoint_lock_open() returns is open -- -1 when the file cannot be had,
 * said, and the agent runs without one. checkpoint_lock_try() takes it
 * without waiting: 1 when this process holds it, 0 when another does, -1
 * when the filesystem keeps no locks (said). */
int checkpoint_lock_open(const char *path);
int checkpoint_lock_try(int fd);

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

/* What the guard of this inode's entry says of the file open at `fd`, `size`
 * bytes long: 1 when the bytes before its offset are the ones read there --
 * whatever the file lost or gained since, this is the file it was taken
 * from -- 0 when they are not, -1 when nothing can say: no guard, a mark, a
 * file not as long as the guard's offset, or a read that came short. */
int checkpoint_guard_agrees(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, int fd,
                            uint64_t size);

/* Whether the position recorded for this inode belongs to another file than
 * the one open at `fd`, `size` bytes long: what it holds before the guard
 * the entry took -- a few bytes read before some offset, kept in
 * `<path>.guards` -- is not what was read there. Bytes a file has are never
 * written over by appending to it, so such a file is another one handed the
 * number, or one cut and written again in place, and nothing it holds was
 * read. The entry then starts it over: position 0, and a guard taken from it
 * afresh. *at is the guard's offset. A file not as long as that offset is
 * one a machine that went down uncleanly left behind with its tail lost, or
 * another: with the position within it, disowned unless a birth time on both
 * sides says it is the file. False when nothing can say: no guard, or a file
 * shorter than the position too, which the start settles. */
bool checkpoint_disowns(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, int fd,
                        uint64_t size, uint64_t *at);

/* Drops whatever is recorded for this inode. For a file that has been drained
 * to its end, or deleted: nothing more will be read from it, so the position
 * has no consumer -- and left in the table it would answer for the next file
 * to be given the inode number, at the same path the next 0.log. */
void checkpoint_forget(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* Copies a source's current safe offset into the in-memory table. A skip mark
 * for the same inode is replaced: the file is being read again, so the mark has
 * already done the only thing it was for. */
void checkpoint_update(checkpoint *cp, const source *src);

/* How long this file is at this look: `size` bytes, or 0 for nothing known.
 * Kept beside its position where it is past it, for the one thing a start
 * cannot ask a file that is gone: whether it held more than was delivered of
 * it. Such a file -- deleted while no agent ran, and in no rotated or
 * compressed copy -- is counted by the first checkpoint_gc() with what it
 * was seen to hold past its position, in
 * logagent_files_gone_undelivered_total and
 * logagent_bytes_gone_undelivered_total; a stop's file with what the stop
 * owed. That is the least it lost: what it was written after the last look
 * nobody saw. And it is as old as the positions on disk, so what was
 * delivered between their last write and the stop is in the count as well.
 * Nothing is done for a file with no entry, or one that is a mark. */
void checkpoint_seen(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t size);

/* What multiline auto had settled on for each stream of this file, and where
 * the line that settled it began: kept beside the positions in
 * `<path>.voices`, so that a restart resuming past that line goes on grouping
 * as the run before did. False when nothing is known of the file. */
bool checkpoint_voices(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                       uint8_t lock[2], uint64_t at[2]);

/* Whether this file still owes the record of how its container's instance
 * ended (source_owes_end), as the source that read it last had it: kept
 * beside the positions in `<path>.ends`, for a file read and acknowledged to
 * its end before that record was -- which a start does not open again, and
 * so has to be told. False when nothing is known of the file. */
bool checkpoint_owes_end(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* No file owes one: input.termination_records is off. */
void checkpoint_owe_no_ends(checkpoint *cp);

/* Since when files have owed that record, in nanoseconds since the epoch as
 * the filesystem stamps files, or zero for not at all: when the setting came
 * on, kept in the same file across the starts it stays on for.
 * checkpoint_ends_begin() says it is on, at `now_ns` where it was not. */
uint64_t checkpoint_ends_since(const checkpoint *cp);
void     checkpoint_ends_begin(checkpoint *cp, uint64_t now_ns);

/* Moves an existing entry's offset without touching its name, or does nothing
 * and says so when there is none. For a file that has rotated away while it
 * still holds bytes nobody has acknowledged: the source knows the file by the
 * name it was adopted at, the table may already know it by the rotated one,
 * and the position has to follow the file rather than the name. */
/* The same for a source: its position, and the voices multiline auto settled
 * on while it drained (checkpoint_voices), which a restart that resumes the
 * drain has to group by as this run did. */
bool checkpoint_update_kept(checkpoint *cp, const source *src);

/* Gives the entry of the file `src` reads the guard of that reading, where
 * the entry has none: what tells the kubelet's compressed copy of the file
 * once the file is gone (checkpoint_gc). A position takes it as it is
 * written; a stop is made by a decision, which may come before any position
 * of the file was, and takes it here. */
void checkpoint_take_guard(checkpoint *cp, const source *src);

bool checkpoint_update_position(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                                uint64_t offset);

/* Writes the table out if anything changed. Returns 0 on success. A failure
 * is counted, and says why in the log -- for a file that was there and could
 * not be read, which is never written over, the load said it. */
int checkpoint_flush(checkpoint *cp);

/* Sets the gauges a scrape reads: the positions held, and for how long a
 * flush has left something unwritten -- zero while the last one that had
 * anything to write wrote all of it. A flush that fails is counted where it
 * fails; this is what says the failing has gone on, and for how long a
 * restart would read again. */
void checkpoint_sample_gauges(checkpoint *cp);

/* What a stop owes. The rules stopped a file while records read from it
 * before were still on their way -- held by a sink, or still in the reader's
 * hands -- and those were read under the rules that wanted them: the agent
 * delivers them however the rules have changed since, and a restart has to
 * as well. Everything below `from` has been acknowledged; the reading stopped
 * at `until`; past it nothing is owed. `resume` is where the reading goes on
 * once that is delivered, when the rules let the file go on before it was --
 * 0 when they have not, and the file is then marked once it owes nothing. */
typedef struct {
    uint64_t from;
    uint64_t until;
    uint64_t resume;
} checkpoint_owed;

/* Records a stop for this file in place of whatever entry it has. One that
 * owes nothing is the entry it comes to: a position at `resume` when the
 * rules let the file go on, a skip mark when not. */
void checkpoint_stop(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path,
                     const checkpoint_owed *owed);

/* Whether the entry for this file is a stop that still owes, and what.
 * Matched like a mark: on the path as well, or with `rotated`, on the path or
 * the name the file had before a rotation. */
bool checkpoint_owes(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path,
                     bool rotated, checkpoint_owed *out);

/* The position of a file found shorter than it, put back to `offset`: the
 * file's end, which the tail a machine that went down uncleanly never wrote is
 * no longer before, or its first byte when the position is not known to be
 * this file's. A guard taken past `offset` goes with it -- the bytes it
 * describes are not there, and the file written on past it holds others,
 * which would say at the next start that it is another file and have all of
 * it read again. Written at once: a start before the next interval's write
 * would find the position past the end again, and lines the file gained
 * below it since would be skipped. */
void checkpoint_cut(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset);

/* A position for this file in place of whatever entry it has: where its
 * reading resumes now that the rules let it go on. */
void checkpoint_place(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, uint64_t offset,
                      const char *path);

/* Whether the table holds a decision a restart has to find that is not on
 * disk yet: a mark, a stop or a lift made since the last flush. The watcher
 * writes those at once rather than at the next interval -- a restart in
 * between would read the file under the decision that came before. Cleared
 * by any flush, whether or not it could write: a disk that refuses keeps the
 * interval's retries, and is not asked again on every pass. */
bool checkpoint_urgent(const checkpoint *cp);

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
 * A stop that still owes is not one: see checkpoint_owes().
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

/* The file of this entry is at `path` now, a rotated name a scan found it
 * under while it is read: what checkpoint_gc() finds out for itself at its
 * next collection, known at once. The kubelet's compressed copy of the file
 * is that name's with ".gz", and the name is what tells it from the copies
 * of the container's other files -- the only thing that does, for a file
 * nothing was read of yet. Its guard stays: the file is the one it was
 * taken from. */
void checkpoint_moved(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth, const char *path);

/* Whether the agent has the file still: the one of this number born then,
 * `birth` being 0 where that is not known. Its name can be gone, and what it
 * reads through its descriptor not -- nor the lines of a closed file that a
 * sink has not confirmed: checkpoint_gc() leaves such an entry to the
 * reading, which updates and drops it, and does not move it to a compressed
 * copy the reading knows nothing of. A later file that was handed the
 * number is another file, and its reading holds no entry but its own. Unset,
 * nothing is held. A watcher sets it for as long as it lives (watcher_new). */
typedef bool checkpoint_held_fn(void *ud, dev_t dev, ino_t ino, uint64_t birth);
void checkpoint_set_held(checkpoint *cp, checkpoint_held_fn *fn, void *ud);

/* About a file that is gone by every name: its entry made the entry of the
 * kubelet's compressed copy of it, where there is one, and true. With
 * something in the copy past the position it is what the next start reads
 * from; with the file read to its end it is a mark, which says so of the
 * copy for as long as the copy is there. Dropped where there is no copy, and
 * false: what was not delivered is nowhere, and the caller counts it. */
bool checkpoint_leave_to_copy(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* Whether the kubelet's compressed copy of a file whose entry still owes
 * holds more than the entry's position: what checkpoint_leave_to_copy()
 * would find, asked without moving anything. */
bool checkpoint_copy_holds_rest(const checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth);

/* Whether any entry is a compressed copy's with something to read in it:
 * until one is, a scan has no compressed file to look at. A mark on a copy
 * is not one. */
bool checkpoint_names_compressed(const checkpoint *cp);

/* Whether the file this was loaded from keeps an entry on every compressed
 * copy that was read, or that nothing is wanted of -- which this version
 * does, and says on the format's line. It decides what a *missing* entry
 * for a copy means at a start: with this, "never read"; without it -- a
 * node's first positions, or an older version's -- "read to its end, or
 * never read". */
bool checkpoint_records_copies(const checkpoint *cp);

/* A compressed copy at `path`, as the first look of a start finds it. One
 * an entry names already is left to it, and so is one whose file is still
 * beside it, which the kubelet is about to remove. Any other was never
 * read where the positions record copies, or could not be loaded: written,
 * rotated and compressed while nothing was reading, it is entered at its
 * first byte. Where they do not record copies it is marked, as one that
 * was on the node before they could say: the positions this start writes
 * do record them, and would say of it at the next start that nobody read
 * it. Only at a start: a copy that turns up later is of a file this
 * process had, which is read through its descriptor. */
void checkpoint_copy_found(checkpoint *cp, dev_t dev, ino_t ino, uint64_t birth,
                           const char *path);

/* The directory the positions file is in, where nothing but the agent
 * writes: for the scratch copy of a compressed rotation (watcher.c). */
const char *checkpoint_dir(const checkpoint *cp);

/* Drops entries whose file no longer exists at the recorded path, or no longer
 * has the recorded inode, or has its number but not its birth -- a new file
 * given the number -- so the file cannot grow without bound. An entry whose
 * inode a rotation moved to another name in the same directory is kept, and
 * renamed after it.
 *
 * A file that is gone and was owed -- a position, or a stop that owes --
 * may be in the kubelet's compressed copy of it, "<log>.<stamp>.gz" beside
 * it: the previous rotation is compressed at each rotation, and the plain
 * file deleted. The entry then follows it there, if the copy holds the bytes
 * the position's guard was taken from, and holds more than the position:
 * the watcher reads the rest from it. Without a guard only the copy of the
 * rotated name it had, "<that name>.gz", is taken for it. A copy that ends
 * where the position is, is of a file read to its end: the entry follows it
 * as a mark, which is what tells a later start that the copy was read. A
 * mark at a rotated name follows its file into "<that name>.gz" the same
 * way. */
/* `root` is the pod log tree, and is what makes "gone" believable: a file
 * that cannot be found is only gone if the tree it was in can be seen. With
 * the tree missing, unreadable or empty -- a volume that was not mounted, a
 * path that was mistyped -- nothing is collected, because every position
 * would be, and the next start with the tree back would find a positions
 * file that says none of its files was ever read. Nullptr skips that check. */
void checkpoint_gc(checkpoint *cp, const char *root);

/* Once at start, after checkpoint_gc() and before anything is read: the
 * kubelet's compressed copies no entry names that a container wrote after a
 * copy that still owes -- later rotations of the same instance, by the
 * stamps in the names, and those of a later instance -- entered at their
 * first byte. A container's files are read one after another, so nothing
 * after a file that still owes was read: such a copy is of a file written,
 * rotated and compressed while the agent was down, which no position could
 * name. Only at start: later on, a file the watcher has open is read through
 * its descriptor, and its copy must not be read as well. This is what reads
 * them where the positions do not record copies; where they do, the first
 * look takes every copy no entry names for unread (checkpoint_copy_found). */
void checkpoint_owe_later_copies(checkpoint *cp);


/* Whether a position file was already on disk when this one was opened. False
 * means the agent has never collected on this node, which is the only time it
 * is safe to skip over logs that are already there. */
bool checkpoint_existed(const checkpoint *cp);

/* Whether the file this was loaded from records a rotated file after it has
 * been drained, which version 2 does and version 1 did not. It decides what
 * a *missing* entry for a rotated file means: with this, "never read"; without
 * it, "read to its end, or never read" -- and those want opposite answers. */
bool checkpoint_records_drained(const checkpoint *cp);

/* Whether the file was there and its positions could not be had, or not all
 * of them: unreadable, not a positions file, written by a newer version, or
 * read only in part. A missing entry says nothing then, and a file is read
 * from its start -- a replay, where taking it for read would skip it. */
bool checkpoint_unknown(const checkpoint *cp);

/* Makes a rename over `path` durable: fsyncs the directory holding it.
 * Shared with the persisted control-plane documents, which are written the
 * same tmp-fsync-rename way the position file is. Warns and returns -1 when
 * the directory cannot be synced. */
int checkpoint_fsync_parent(const char *path);

#endif /* LOGAGENT_CHECKPOINT_H */
