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

#include <stdbool.h>
#include <stdint.h>

#include "config.h"
#include "sink.h"
#include "tailer.h"

typedef struct pipeline pipeline;

pipeline *pipeline_new(void);
void      pipeline_free(pipeline *p);

/* Points the pipeline at a configuration and the live sinks. Both are borrowed
 * and must outlive the pipeline (or be replaced by another call). Sinks are
 * indexed the same way route bitmasks are, i.e. by configured order. */
void pipeline_configure(pipeline *p, const config *cfg, sink **sinks, unsigned sink_count);

/* tailer_emit_fn: the entry point for everything the tailer assembles. */
bool pipeline_emit(void *ud, const entry *e);

/* tailer_rule_fn: which multiline rule a file gets, cached per source. */
const multiline_rule *pipeline_multiline(void *ud, source *src);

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
 * POD_NAME); either may be NULL outside Kubernetes, in which case only the
 * file-descriptor guard in the watcher applies. */
void pipeline_set_self(pipeline *p, const char *namespace_, const char *pod);

#endif /* LOGAGENT_PIPELINE_H */
