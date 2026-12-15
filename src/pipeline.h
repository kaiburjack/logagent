/* pipeline.h -- from an assembled entry to the sinks that want it.
 *
 *   tailer entry --> parse (JSON lifting) --> route (first match wins)
 *                --> capacity check --> record --> each selected sink
 *
 * Three properties are load-bearing and easy to break:
 *
 *   Capacity is checked across *every* selected sink before the record exists.
 *   Accepting into one sink and refusing at the next would mean the retried
 *   line is delivered twice to whichever already had it.
 *
 *   Refusing costs nothing. The entry has not been consumed, no in-flight slot
 *   was taken, and the tailer will present exactly the same bytes again.
 *
 *   Dropping still settles. An entry a routing rule discards takes an
 *   in-flight slot and immediately releases it, so the checkpoint advances
 *   past bytes that were deliberately not delivered instead of re-reading them
 *   after every restart.
 */
#ifndef LOGAGENT_PIPELINE_H
#define LOGAGENT_PIPELINE_H

#include <stdint.h>

#include "config.h"
#include "sink.h"
#include "tailer.h"

typedef struct pipeline pipeline;

pipeline *pipeline_new(void);

/* The clock records are stamped with as they are read: the loop's, which is
 * the one the sinks' delay is sampled against. Without it, the monotonic
 * clock is asked for each record. */
void pipeline_set_clock(pipeline *p, const evloop *loop);
void      pipeline_free(pipeline *p);

/* Points the pipeline at a configuration and the live sinks. Both are borrowed
 * and must outlive the pipeline (or be replaced by another call). Sinks are
 * indexed the same way route bitmasks are, i.e. by configured order. */
void pipeline_configure(pipeline *p, const config *cfg, sink **sinks, unsigned sink_count);

/* Points the pipeline at routing rules pushed from the control plane, and
 * rebuilds the order the two tables are evaluated in. Borrowed, and nullptr
 * clears it.
 *
 * False means there was no memory for the merged table, and nothing changed:
 * the overrides in force before stay in force, and the caller keeps owning
 * them. Report that as a refusal, because an agent quietly running a
 * different rule set from the rest of the fleet is the failure worth seeing.
 * nullptr takes the overrides out of force; false then means routing runs on
 * the configured table and the LogConfig document until the next change.
 *
 * The change takes effect on the next record. What each file remembers of the
 * table -- see pipeline_route() -- is made again for a new one, so an override
 * reaches a file that is already open rather than only the next one. */
bool pipeline_set_overlay(pipeline *p, const route_table *overlay);

/* Room in the merged table for `rules` rules, had now: putting documents in
 * force later, while what fits it is in force, asks for no memory and so
 * cannot fail for want of it. False when there is no memory for it, and
 * routing is as it was either way. */
bool pipeline_reserve(pipeline *p, uint32_t rules);

/* The compiled LogConfig document: borrowed, and the whole document rather
 * than its route table, because the collect, multiline and text sections are
 * applied from here too. False when the merged route table could not be
 * built -- report that as a refusal: the document in force before stays in
 * force, whole, and the caller keeps owning it. nullptr takes the document
 * out of force; false then means routing runs on the configured table alone
 * until the next change. */
bool pipeline_set_logconfig(pipeline *p, const config_logconfig *doc);

/* tailer_emit_fn: the entry point for everything the tailer assembles. */
bool pipeline_emit(void *ud, const entry *e);

/* The rule a record of `src` settles on, first match wins in the merged
 * table: route_lookup()'s answer, or nullptr for none. What only the file
 * decides -- its path, its pod's labels and annotations -- is decided once
 * per file, in the program the table is made into for it (route_program,
 * edit.h) and the source keeps, for as long as the table and what the pod
 * cache says of the file's pod stay as they were; a record is asked only
 * what varies by record, and nothing at all where the file settles which
 * rule is its records'. */
const route_rule *pipeline_route(pipeline *p, source *src, const route_input *in);

/* How many more records the pipeline would accept before it starts refusing.
 *
 * The tailer reads against this: a line it cannot emit stops the split where
 * it is and leaves the rest of its chunk buffered per file, so a read worth
 * making is one whose lines have somewhere to go. The answer is the emptiest
 * sink's, because a record may be routed to any of them and the first one to
 * refuse is the one that stops it. */
uint32_t pipeline_room(void *ud);

/* Reading has stopped for a reason outside the pipeline -- the watcher holding
 * a file back -- and the sinks should send what they hold rather than wait
 * for more: see watcher_set_stall(). */
void pipeline_stall(void *ud);

/* tailer_rule_fn: which multiline rule a file gets, cached per source. */
const multiline_rule *pipeline_multiline(void *ud, source *src);

/* watcher predicate: whether the rules discard *every* record this file can
 * produce, so that reading it is work with no possible output.
 *
 * A proof, not a guess. It walks the merged rule table in evaluation order and
 * answers true only when nothing the file could contain can reach a sink:
 *
 *   - a rule that cannot apply to this file at all is skipped;
 *   - a rule that could apply and does *not* drop settles it -- false, because
 *     some record might be delivered by it;
 *   - a rule that certainly applies and drops settles it the other way, since
 *     nothing gets past it;
 *   - falling off the end is also true, because a record no rule matches is
 *     dropped as unrouted.
 *
 * Everything undecidable counts as "could apply": a rule whose labels the pod
 * cache cannot answer for, and any rule testing something that varies per
 * record -- severity, stream, a lifted field -- which can never be *certain*
 * to match. So the answer is only ever true when it is provable from what the
 * file's path and the pod's metadata already say.
 *
 * Being wrong here in the false direction costs a file being read for nothing.
 * Being wrong in the true direction loses logs, so every case that cannot be
 * decided is decided against. */
bool pipeline_routes_nowhere(void *ud, const pod_identity *id);

/* Whether the rules deliver anything from this file by what is known of its
 * pod now: a known pod's own destinations, or a rule that names a sink and is
 * certain to apply to the pod, with no drop certain to take the whole file
 * ahead of it. A rule is certain when its only open question is the record --
 * stream, severity, a field -- and never when it asks the cache something the
 * cache cannot answer yet.
 *
 * The other side of pipeline_routes_nowhere(): between them lie the files
 * nobody can answer for yet, whose records would fall through rules that
 * cannot be decided, or off the end of the table. */
bool pipeline_delivers_now(void *ud, const pod_identity *id);

/* Whether a rule that could deliver from the file at `id` is undecided for
 * want of its pod's metadata, which the cache does not have yet -- so that
 * what the file's records come to waits on the pod. */
bool pipeline_delivery_waits_on_pod(void *ud, const pod_identity *id);

/* watcher accept predicate: whether a file passes input.include/exclude and
 * is not the agent's own container log. Returns FILTER_UNKNOWN when a filter
 * asks about a pod label or annotation the pod cache has not got, which the
 * watcher turns into "set it aside and ask again". */
filter_result pipeline_accept_file(void *ud, const pod_identity *id);

/* Whether the configuration asks questions the pod cache would have to answer.
 * main uses this to say so at startup, since nothing can answer them yet. */
/* Hands the pipeline the pod cache. Everything metadata-dependent -- the
 * three-valued filters, routing on labels, the application name on each
 * record -- is inert until this is called. */
void pipeline_set_pod_meta(pipeline *p, const pod_meta *meta);

bool pipeline_needs_pod_metadata(const pipeline *p);
bool pipeline_has_pod_metadata(const pipeline *p);

/* Tells the pipeline which pod it is running in, so it can leave its own
 * container log alone. Both come from the Downward API (POD_NAMESPACE and
 * POD_NAME); either may be nullptr outside Kubernetes, in which case only the
 * file-descriptor guard in the watcher applies. */
void pipeline_set_self(pipeline *p, const char *namespace_, const char *pod);

#endif /* LOGAGENT_PIPELINE_H */
