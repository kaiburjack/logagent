#ifndef LOGAGENT_EDIT_H
#define LOGAGENT_EDIT_H

#include <stdint.h>
#include <string.h>

#include "cond.h"
#include "route.h"

static constexpr unsigned EDIT_MAX_RULES = 1024;
static constexpr unsigned EDIT_MAX_ACTS  = 64;

enum : uint8_t {
    EDIT_REMOVE = COND_ACTS,
    EDIT_REMOVE_GLOB,
    EDIT_RENAME,
    EDIT_SET,
    EDIT_SEVERITY,
    EDIT_REMOVE_KEYS,
    EDIT_PICK,
    EDIT_TAKE,
    EDIT_END,
    EDIT_HEAD,
};

static constexpr uint8_t EDIT_F_PLAIN = 1u << 0;
static constexpr uint8_t EDIT_F_UNSET = 1u << 5;

typedef struct {
    const char *s;
    uint32_t    len;
} edit_text;

typedef struct {
    match_rule match;
    cond_match record;
    cond_insn *acts;
    uint16_t   act_count;
    int        line;
    const char *origin;
} edit_rule;

typedef struct {
    edit_rule *rules;
    uint32_t   count;
    uint32_t   adds;
    bool       needs_meta;
    bool per_file;
} edit_table;

[[nodiscard]] bool edit_rule_ready(edit_rule *r, arena *a);
void edit_table_ready(edit_table *t);

enum : uint8_t { PICK_WHOLE, PICK_BEGINS, PICK_ENDS, PICK_HOLDS };

static constexpr uint32_t PICK_LEN_MAX = 0x3FFF;

enum : uint8_t {
    PICK_W_KEY,
    PICK_W_HOW,
    PICK_W_MASK,
    PICK_W_SLOTS,
    PICK_W_FIRST,
    PICK_W_LOW,
    PICK_W_HIGH,
    PICK_W_LENS,
    PICK_WORDS,
};

typedef struct {
    uint8_t  op;
    uint8_t  flags;
    uint16_t keys;
    uint16_t patterns;
    uint16_t longest;
    uint32_t keys_at;
    uint32_t slots_at;
    uint32_t masks_at;
    uint32_t lengths_at;
} edit_head;

static_assert(sizeof(edit_head) == sizeof(cond_insn), "the head is a step");

static inline edit_head edit_head_of(const cond_insn *prog)
{
    edit_head h;
    memcpy(&h, prog, sizeof(h));
    return h;
}

typedef struct edit_work {
    cond_insn      *prog;
    cond_insn      *next;
    cond_insn      *keys;
    cond_insn      *pats;
    cond_insn      *picked;
    struct variant *vars;
    uint16_t       *aux;
    uint16_t       *map;
    uint8_t        *mark;
    uint16_t       *words;
    uint32_t        prog_room, next_room, keys_room, pats_room, vars_room, aux_room, map_room,
        words_room, picked_room, picked_count;
    bool asked_pod;
} edit_work;

void edit_work_free(edit_work *w);

uint16_t edit_program(const edit_table *t, const pod_identity *id, const pod_meta *meta,
                      edit_work *w);

uint32_t edit_run(const cond_insn *prog, route_input *in, log_field *fields, uint32_t cap,
                  bool *keys_plain, uint16_t *trial);

uint32_t edit_apply(const edit_table *t, const pod_meta *meta, route_input *in, log_field *fields,
                    uint32_t cap, bool *keys_plain);

static constexpr uint32_t ROUTE_NO_RULE = UINT32_MAX;

uint16_t route_program(const route_table *t, const pod_identity *id, const pod_meta *meta,
                       edit_work *w);

uint32_t route_run(const cond_insn *prog, const route_input *in, uint16_t *trial);

#endif
