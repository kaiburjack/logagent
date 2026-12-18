#ifndef LOGAGENT_JOIN_H
#define LOGAGENT_JOIN_H

#include <stdio.h>

#include "pattern.h"
#include "tailer.h"

uint64_t join_hash(const join_program *prog, bool json_enabled);
void join_explain(const join_program *p, FILE *out);

typedef struct {
    multiline_action action;
    uint16_t rule;
    uint8_t next;
    uint8_t remember;
    bool python;
    const pat_match *captures;
} join_decision;

// Evaluate tentatively. Publish only after the tailer accepted the input.
bool join_decide(const multiline_rule *r, entry *e, arena *scratch, size_t limit, join_decision *out);
void join_accept(const multiline_rule *r, const entry *e, const join_decision *d, bool had_group);
void join_retry(const entry *e, const join_decision *d);
bool join_matches(source *src, const multiline_rule *r);
void join_closed(source *src);
void join_rest(source *src);
void join_forget(source *src);

typedef struct {
    uint64_t name;
    uint64_t end;
} join_selection;

typedef struct {
    uint64_t plan;
    join_selection stream[2];
} join_modes;

// Only evidence preceding the saved position is eligible for recovery.
bool join_snapshot(const source *src, join_modes *modes);
size_t join_pending(const source *src);
void join_restore(source *src, const join_modes *modes);

#endif
