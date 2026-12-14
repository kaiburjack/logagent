/* edit.h -- changing the fields of a record before it is routed.
 *
 *     edit:
 *       - match: { namespace: payments }
 *         remove: [card_hint, "debug_*"]
 *         rename: { lvl: level }
 *         set:    { team: payments }
 *
 * A list of rules, each a match block and what to do to the fields of a
 * record that meets it. Every rule that is met is applied, in the order
 * they are written, each to the record as the ones before left it; within a
 * rule the fields are removed first, then renamed, then set.
 *
 * The fields are the ones lifted out of the line, and the ones a rule
 * before set: what the sinks write of the pod -- its namespace, its labels,
 * enrich.fields -- is not among them, and neither are the message, the
 * severity and the time. No two fields of a record have one key, before or
 * after: a field renamed to a key another has takes its place, and one set
 * under a key that is there has its value replaced.
 *
 * Applying them costs what a record can still decide and no more. The
 * rules are made into a program (cond.h): one for every file where no rule
 * asks anything of a pod, and otherwise one for each file, made when its
 * records first need it and again when the rules change or what the pod
 * cache said of the file's pod for it does. The rules a file's pod cannot
 * meet are not in its program -- of some hundreds of rules a file is
 * usually left with a few -- the ones every record of it meets have no
 * test left, and for the rest the tests are a few steps in a row.
 * What an earlier step has settled is not asked again: a test whose answer
 * the tests and the changes before it leave no doubt about is passed over,
 * on every way to it that leaves none, and a field compared with one value
 * after another is looked up among them once. The same rules can be
 * applied as they are written, by edit_apply -- what a file whose program
 * could not be made is given, and what the program is held to.
 */
#ifndef LOGAGENT_EDIT_H
#define LOGAGENT_EDIT_H

#include <stdint.h>
#include <string.h>

#include "cond.h"
#include "route.h"

static constexpr unsigned EDIT_MAX_RULES = 1024;
static constexpr unsigned EDIT_MAX_ACTS  = 64; /* removes, renames and sets of one rule */

/* What is done to the fields, as steps of a program: as the configuration
 * has them, `key` and its length `n` name the field; in a program `n` is
 * the key's number, and `no` the step that follows. */
enum : uint8_t {
    EDIT_REMOVE = COND_ACTS, /* the field under the key */
    EDIT_REMOVE_GLOB,        /* every field whose key matches `arg`, a glob_plan */
    EDIT_RENAME,             /* the field under the key to `arg`, an edit_text: key `yes` */
    EDIT_SET,                /* the key to `arg`, an edit_text */
    EDIT_REMOVE_KEYS,        /* in a program: the fields under `len` keys, numbered from `n` */
    EDIT_END,
    EDIT_HEAD,
};

/* The name the step gives a field is one every sink takes as it is
 * (record_name_is_plain). */
static constexpr uint8_t EDIT_F_PLAIN = 1u << 0;

typedef struct {
    const char *s;
    uint32_t    len;
} edit_text;

typedef struct {
    match_rule match;
    cond_match record; /* what the match block says of a record, read once */
    cond_insn *acts;
    uint16_t   act_count;
    int        line; /* where it was written, for diagnostics */
} edit_rule;

typedef struct {
    edit_rule *rules;
    uint32_t   count;
    uint32_t   adds;       /* the fields the rules can add to one record */
    bool       needs_meta; /* a rule asks about the pod's labels, its owner... */
    /* A rule asks something of the pod: its names, or what the pod cache
     * says of it. Where none does, every file's program is the same one. */
    bool per_file;
} edit_table;

/* A rule whose match block and acts are in place is made ready: false when
 * memory in `a` could not be had. */
[[nodiscard]] bool edit_rule_ready(edit_rule *r, arena *a);
/* And the table, once every rule of it is. */
void edit_table_ready(edit_table *t);

/* A program, as steps:
 *
 *     [0]         the head: where the rest is
 *     [1 ...]     what is run, from 1 to an EDIT_END, each step naming the
 *                 steps that can follow it; then the values of the
 *                 COND_FIELD_AMONG steps, which are looked at and not run
 *     [keys]      the keys the steps ask about (cond_keys): a step names a
 *                 field by its key's place here
 *     [patterns]  EDIT_REMOVE_GLOB steps, for what follows
 *     [words]     the slots of the COND_FIELD_AMONG steps; what a pass
 *                 over a record's fields holds at hand, two words of
 *                 sixty-four bits: the lengths the keys have, and the
 *                 bytes a key the patterns take can begin with, a bit each
 *                 by the low six bits; the lookup of the keys
 *
 * A record's fields are looked for once, all the program's keys in one pass
 * over them, when a step first asks about a field -- a record its stream,
 * its severity or its message settles is not read at all, and where the
 * tests of the first field asked about can settle it too, that field is
 * looked for alone first. What the rules remove from every record of the
 * file is not a step, where no step before the removal asks about the
 * field: those keys are marked, those patterns are the ones above, and the
 * pass leaves the fields out as it goes. */
typedef struct {
    uint8_t  op;       /* EDIT_HEAD */
    uint8_t  flags;
    uint16_t keys;     /* how many keys there are, */
    uint16_t patterns; /* how many patterns, */
    uint16_t longest;  /* and the bytes of the longest key */
    /* Where the rest is, in bytes from the head. */
    uint32_t keys_at;    /* the keys, and behind them the patterns */
    uint32_t slots_at;   /* the words */
    uint32_t masks_at;   /* what a pass holds at hand */
    uint32_t lengths_at; /* the lookup of the keys, at its lengths (cond_lookup) */
} edit_head;

static_assert(sizeof(edit_head) == sizeof(cond_insn), "the head is a step");

static inline edit_head edit_head_of(const cond_insn *prog)
{
    edit_head h;
    memcpy(&h, prog, sizeof(h));
    return h;
}

/* What making programs is done in: kept between one file's and the next,
 * and as large as the largest of them needed. Zeroed to begin with. */
typedef struct edit_work {
    cond_insn      *prog; /* the program just made */
    cond_insn      *next;
    cond_insn      *keys;
    cond_insn      *pats;
    struct variant *vars;
    uint16_t       *aux;
    uint16_t       *map;
    uint8_t        *mark;
    uint16_t       *words;
    uint32_t        prog_room, next_room, keys_room, pats_room, vars_room, aux_room, map_room,
        words_room;
    /* Whether making the program just made asked the pod cache anything:
     * one that did not is the file's whatever the cache comes to say. */
    bool asked_pod;
} edit_work;

void edit_work_free(edit_work *w);

/* The rules as the records of the file of pod `id` meet them, made at
 * w->prog. The number of steps; 1 when no rule can apply to the file, and
 * the one step is an EDIT_END; 0 when the program cannot be made -- memory,
 * or more steps or keys than one holds -- and the rules are to be applied
 * as written. */
uint16_t edit_program(const edit_table *t, const pod_identity *id, const pod_meta *meta,
                      edit_work *w);

/* Runs a file's program, of more than one step, on a record: `in`
 * describes it, with in->fields the `cap` fields at `fields`, which are
 * changed in place and in->field_count with them. No two of them have one
 * key. *keys_plain is cleared when a field is given a name that is not
 * plain. Returns how many fields were removed, renamed or set. What a step
 * points at -- a name, a value -- is the configuration's, and the record's
 * fields point at it from here on.
 *
 * *trial is the file's, zero before its first record and kept from one
 * record of it to the next: what its records have shown of a way of reading
 * them that pays for some files and not for others, and is taken while it
 * pays. It changes what a record costs and nothing of what is done to it. */
uint32_t edit_run(const cond_insn *prog, route_input *in, log_field *fields, uint32_t cap,
                  bool *keys_plain, uint16_t *trial);

/* The same, from the rules as they are written. */
uint32_t edit_apply(const edit_table *t, const pod_meta *meta, route_input *in, log_field *fields,
                    uint32_t cap, bool *keys_plain);

#endif /* LOGAGENT_EDIT_H */
