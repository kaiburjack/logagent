/* pipeline.h -- from an assembled entry to the sinks that want it.
 *
 *   tailer entry --> parse (JSON lifting) --> route (first match wins)
 *                --> capacity check --> record --> each selected sink
 *
 * Capacity is checked in every selected sink before the record is made:
 * accepting in one and refusing in the next would deliver the retry twice.
 * Refusing costs nothing; the tailer offers the same bytes again. A dropped
 * entry still takes and releases an in-flight slot, so the checkpoint moves
 * past it instead of re-reading it after each restart. */
#ifndef LOGAGENT_PIPELINE_H
#define LOGAGENT_PIPELINE_H

#include <stdint.h>

#include "config.h"
#include "sink.h"
#include "tailer.h"

typedef struct pipeline pipeline;

pipeline *pipeline_new(void);

/* Stamps records with the loop's clock as they are read, the clock the sinks
 * measure delay against. Without it, each record reads the monotonic clock. */
void pipeline_set_clock(pipeline *p, const evloop *loop);
void      pipeline_free(pipeline *p);

/* Points the pipeline at a configuration and the live sinks, both borrowed
 * until it is freed or configured again. Sinks are indexed like route
 * bitmasks, in configured order. */
void pipeline_configure(pipeline *p, const config *cfg, sink **sinks, unsigned sink_count);

/* Sets the rules pushed from the control plane (borrowed; nullptr clears
 * them). Takes effect on the next record, for open files too. False means no
 * memory for the merged tables: new overrides are not applied, the previous
 * ones stay active and the caller must keep them; report it as a refusal.
 * For nullptr, false means routing uses the configured table alone until the
 * next change. */
bool pipeline_set_overlay(pipeline *p, const route_table *overlay);

/* Grows the merged table to `rules` rules now, so later documents that fit
 * need no memory. False when out of memory; routing is unchanged either way. */
bool pipeline_reserve(pipeline *p, uint32_t rules);

/* Sets the compiled LogConfig document (borrowed; nullptr clears it); its
 * collect, multiline and text sections apply from here too. False when the
 * merged route table could not be built: the previous document stays active,
 * whole, and the caller must keep it; report it as a refusal. For nullptr,
 * false means routing uses the configured table alone until the next change. */
bool pipeline_set_logconfig(pipeline *p, const config_logconfig *doc);

/* tailer_emit_fn: the entry point for everything the tailer assembles. */
bool pipeline_emit(void *ud, const entry *e);

/* The rule a record of `src` matches in the merged table, or nullptr: the
 * same answer as route_lookup(). What only the file decides (path, pod labels
 * and annotations) is decided once, in the program made for the file
 * (route_program, edit.h); each record is tested only on the rest. */
const route_rule *pipeline_route(pipeline *p, source *src, const route_input *in);

/* How many more records the pipeline accepts before refusing: the emptiest
 * sink's room. The tailer reads only what has somewhere to go. */
uint32_t pipeline_room(void *ud);

/* Reading stopped for a reason outside the pipeline (the watcher holding a
 * file back): the sinks send what they hold. See watcher_set_stall(). */
void pipeline_stall(void *ud);

/* tailer_rule_fn: which multiline rule a file gets, cached per source. */
const multiline_rule *pipeline_multiline(void *ud, source *src);

/* Watcher predicate: whether the rules provably discard every record the file
 * can produce. Walks the merged table: a rule that cannot apply is skipped; one
 * that could apply and delivers gives false; one that certainly applies and
 * drops gives true. Falling off the end gives false, so unrouted records still
 * move the no_matching_route drop counter. Anything undecidable (a label not
 * cached yet, any per-record condition) counts as "could apply": a wrong true
 * loses logs. */
bool pipeline_routes_nowhere(void *ud, const pod_identity *id);

/* Whether the file's records reach a sink by what is known of its pod now:
 * its own sink annotation, or a delivering rule that certainly applies to the
 * pod with no certain drop ahead. Per-record conditions count as certain;
 * waiting on the pod cache does not. The counterpart of
 * pipeline_routes_nowhere(). */
bool pipeline_delivers_now(void *ud, const pod_identity *id);

/* Whether a rule that could deliver the file's records is undecided only
 * because the pod cache does not know the pod yet. */
bool pipeline_delivery_waits_on_pod(void *ud, const pod_identity *id);

/* Watcher accept predicate: whether a file passes input.include/exclude and
 * is not the agent's own container log. FILTER_UNKNOWN when the answer needs
 * pod metadata the cache lacks; the watcher sets the file aside and retries. */
filter_result pipeline_accept_file(void *ud, const pod_identity *id);

/* Hands the pipeline the pod cache. Filters on metadata, routing on labels and
 * the application name on each record are inert until then. */
void pipeline_set_pod_meta(pipeline *p, const pod_meta *meta);

/* Whether the configuration needs the pod cache, and whether one is set:
 * main warns at startup when one is needed and none is set. */
bool pipeline_needs_pod_metadata(const pipeline *p);
bool pipeline_has_pod_metadata(const pipeline *p);

/* The agent's own pod (POD_NAMESPACE, POD_NAME), so its log is left alone.
 * Either may be nullptr outside Kubernetes; then only the watcher's
 * file-descriptor guard applies. */
void pipeline_set_self(pipeline *p, const char *namespace_, const char *pod);

#endif /* LOGAGENT_PIPELINE_H */
