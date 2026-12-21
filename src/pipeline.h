#ifndef LOGAGENT_PIPELINE_H
#define LOGAGENT_PIPELINE_H

#include <stdint.h>

#include "config.h"
#include "sink.h"
#include "tailer.h"

typedef struct pipeline pipeline;

pipeline *pipeline_new(void);

void pipeline_set_clock(pipeline *p, const evloop *loop);
void      pipeline_rest(pipeline *p);
void      pipeline_free(pipeline *p);

void pipeline_configure(pipeline *p, const config *cfg, sink **sinks, unsigned sink_count);

bool pipeline_set_overlay(pipeline *p, const route_table *overlay);

bool pipeline_reserve(pipeline *p, uint32_t rules);

bool pipeline_set_logconfig(pipeline *p, const config_logconfig *doc);

bool pipeline_emit(void *ud, const entry *e);
uint64_t pipeline_preview(pipeline *p, const entry *e, parsed_line *out);

const route_rule *pipeline_route(pipeline *p, source *src, const route_input *in);

uint32_t pipeline_room(void *ud);

void pipeline_stall(void *ud);

const multiline_rule *pipeline_multiline(void *ud, source *src);

bool pipeline_routes_nowhere(void *ud, const pod_identity *id);

bool pipeline_delivers_now(void *ud, const pod_identity *id);

bool pipeline_delivery_waits_on_pod(void *ud, const pod_identity *id);

filter_result pipeline_accept_file(void *ud, const pod_identity *id);

void pipeline_set_pod_meta(pipeline *p, const pod_meta *meta);

bool pipeline_needs_pod_metadata(const pipeline *p);
bool pipeline_has_pod_metadata(const pipeline *p);

void pipeline_set_self(pipeline *p, char *namespace_, char *pod);

#endif
