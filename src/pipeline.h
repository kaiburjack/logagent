/* pipeline.h -- from an assembled entry to the sinks that receive it.
 *
 *   tailer entry --> parse (JSON lifting) --> route (first match wins)
 *                --> capacity check --> record --> each selected sink
 *
 * The pipeline checks capacity in every selected sink before it creates the
 * record. If one sink accepted and the next refused, the retry would deliver
 * the record twice. Refusing costs nothing, because the tailer passes the same
 * bytes again. A dropped entry still takes and releases an in-flight slot, so
 * that the checkpoint moves past it and the entry is not read again after
 * each restart. */
#ifndef LOGAGENT_PIPELINE_H
#define LOGAGENT_PIPELINE_H

#include <stdint.h>

#include "config.h"
#include "sink.h"
#include "tailer.h"

typedef struct pipeline pipeline;

pipeline *pipeline_new(void);

/* Makes the pipeline stamp records with the loop's clock when they are read.
 * The sinks measure delay against this clock. Without it, each record reads
 * the monotonic clock. */
void pipeline_set_clock(pipeline *p, const evloop *loop);
void      pipeline_free(pipeline *p);

/* Sets the configuration and the live sinks. The pipeline does not own them,
 * and they must stay valid until the pipeline is freed or configured again.
 * Sinks are indexed like route bitmasks, in configured order. */
void pipeline_configure(pipeline *p, const config *cfg, sink **sinks, unsigned sink_count);

/* Sets the rules pushed from the control plane. The pipeline does not own
 * them. nullptr clears them. The change applies from the next record, for
 * open files too. Returns false if there is no memory for the merged tables.
 * Then the new overrides are not applied, the previous ones stay active, and
 * the caller must keep them and report a refusal. For nullptr, false means
 * that routing uses only the configured table until the next change. */
bool pipeline_set_overlay(pipeline *p, const route_table *overlay);

/* Grows the merged table to `rules` rules now, so that later documents that
 * fit need no allocation. Returns false when out of memory. Routing does not
 * change in either case. */
bool pipeline_reserve(pipeline *p, uint32_t rules);

/* Sets the compiled LogConfig document. The pipeline does not own it.
 * nullptr clears it. The document's collect, multiline and text sections
 * also take effect through this call. Returns false if the merged route table
 * could not be built. Then the whole previous document stays active, and the
 * caller must keep it and report a refusal. For nullptr, false means that
 * routing uses only the configured table until the next change. */
bool pipeline_set_logconfig(pipeline *p, const config_logconfig *doc);

/* tailer_emit_fn: receives every entry that the tailer assembles. */
bool pipeline_emit(void *ud, const entry *e);

/* Returns the rule in the merged table that a record of `src` matches, or
 * nullptr. The result is the same as from route_lookup(). Conditions that
 * depend only on the file (path, pod labels and annotations) are evaluated
 * once, in the program built for the file (route_program, edit.h). Each
 * record is tested only on the remaining conditions. */
const route_rule *pipeline_route(pipeline *p, source *src, const route_input *in);

/* Returns how many more records the pipeline accepts before it refuses. That
 * is the smallest free space of any sink. The tailer reads only as many
 * records as the sinks can take. */
uint32_t pipeline_room(void *ud);

/* Called when reading stopped for a reason outside the pipeline, for
 * example when the watcher delays a file. The sinks then send the records
 * they hold. See watcher_set_stall(). */
void pipeline_stall(void *ud);

/* tailer_rule_fn: returns the multiline rule for a file, cached per
 * source. */
const multiline_rule *pipeline_multiline(void *ud, source *src);

/* Watcher predicate. Returns true only if the rules certainly discard every
 * record that the file can produce. Walks the merged table. A rule that
 * cannot apply is skipped. A rule that could apply and delivers gives false.
 * A rule that certainly applies and drops gives true. If no rule decides, the
 * result is false, so that unrouted records still increase the
 * no_matching_route drop counter. Anything that cannot be decided yet (a
 * label not cached yet, any per-record condition) counts as "could apply",
 * because a wrong true loses logs. */
bool pipeline_routes_nowhere(void *ud, const pod_identity *id);

/* Returns whether the file's records reach a sink, based on what is known
 * about its pod now. That is the case if the pod's sink annotation names a
 * sink, or if a delivering rule certainly applies to the pod and no certain
 * drop comes before it. Per-record conditions count as certain. A condition
 * that needs a pod that is not cached yet does not. This is the counterpart of
 * pipeline_routes_nowhere(). */
bool pipeline_delivers_now(void *ud, const pod_identity *id);

/* Returns whether a rule that could deliver the file's records is undecided
 * only because the pod is not in the pod cache yet. */
bool pipeline_delivery_waits_on_pod(void *ud, const pod_identity *id);

/* Watcher accept predicate. Returns whether a file passes
 * input.include/exclude and is not the agent's own container log. Returns
 * FILTER_SUPPRESS if a pushed collect rule turns the file off. Returns
 * FILTER_UNKNOWN if the result needs pod metadata that is not in the cache
 * yet. The watcher then delays the file and checks it again later. */
filter_result pipeline_accept_file(void *ud, const pod_identity *id);

/* Gives the pipeline the pod cache. Until then, metadata filters, label
 * routing and the application name on each record have no effect. */
void pipeline_set_pod_meta(pipeline *p, const pod_meta *meta);

/* Return whether the configuration needs the pod cache, and whether one is
 * set. main logs a warning at startup if one is needed and none is set. */
bool pipeline_needs_pod_metadata(const pipeline *p);
bool pipeline_has_pod_metadata(const pipeline *p);

/* Sets the agent's own pod (POD_NAMESPACE, POD_NAME), so that its log is not
 * collected. Either may be nullptr outside Kubernetes. Then only the
 * watcher's file-descriptor check applies. */
void pipeline_set_self(pipeline *p, const char *namespace_, const char *pod);

#endif /* LOGAGENT_PIPELINE_H */
