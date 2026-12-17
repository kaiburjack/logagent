/* edit.h -- changing the fields of a record before it is routed.
 *
 *     edit:
 *       - match: { namespace: payments }
 *         remove: [card_hint, "debug_*"]
 *         rename: { usr: user }
 *         set:    { team: payments }
 *       - match: { stream: stderr }
 *         default_severity: error
 *
 * Every rule whose match block a record meets is applied in order, to the
 * record as earlier rules left it: removes, then renames, then sets, then
 * the severity (`severity` replaces it, `default_severity` fills a missing
 * one).
 *
 * Fields are those parsed from the line plus those set by earlier rules;
 * pod metadata, enrich.fields, message, severity and time are not fields.
 * Keys stay unique: renaming or setting onto an existing key replaces it.
 *
 * The rules compile to a program (cond.h): one for all files when no rule
 * depends on the pod, else one per file, made on first use and again when
 * the rules or what the pod cache knows of the pod change. It leaves out
 * rules the pod cannot meet (of hundreds, a file usually keeps a few), has
 * no tests for rules every record meets, skips tests earlier steps decide,
 * and looks a field up once among many values. edit_apply runs the rules as
 * written: the fallback when no program can be made, and the reference the
 * program must agree with. Routing tables compile the same way ("routes").
 */
#ifndef LOGAGENT_EDIT_H
#define LOGAGENT_EDIT_H

#include <stdint.h>
#include <string.h>

#include "cond.h"
#include "route.h"

static constexpr unsigned EDIT_MAX_RULES = 1024;
static constexpr unsigned EDIT_MAX_ACTS  = 64; /* removes, renames and sets of one rule */

/* Actions as steps. In the configuration `key`/`n` name the field; in a
 * program `n` is the key's number. `no` is the next step. */
enum : uint8_t {
    EDIT_REMOVE = COND_ACTS, /* the field under the key */
    EDIT_REMOVE_GLOB,        /* every field whose key matches `arg`, a glob_plan */
    EDIT_RENAME,             /* the field to `arg`, an edit_text; new key number `yes` */
    EDIT_SET,                /* the key to `arg`, an edit_text */
    EDIT_SEVERITY,           /* the severity to `n`; with EDIT_F_UNSET only if it has
                              * none. `key` is nullptr */
    EDIT_REMOVE_KEYS,        /* in a program: the fields under `len` keys, numbered from `n` */
    EDIT_PICK,               /* routing: to the first rule the record may match */
    EDIT_TAKE,               /* routing: the record takes rule number `len` */
    EDIT_END,
    EDIT_HEAD,
};

/* The new field name is plain for every sink (record_name_is_plain). */
static constexpr uint8_t EDIT_F_PLAIN = 1u << 0;
/* default_severity: an EDIT_SEVERITY only for a record without one. */
static constexpr uint8_t EDIT_F_UNSET = 1u << 5;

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
    /* Source LogConfig, "namespace/name"; nullptr for the ConfigMap's. */
    const char *origin;
} edit_rule;

typedef struct {
    edit_rule *rules;
    uint32_t   count;
    uint32_t   adds;       /* the fields the rules can add to one record */
    bool       needs_meta; /* a rule uses the pod's labels, owner... */
    /* A rule depends on the pod (its names or the pod cache); if none does,
     * all files share one program. */
    bool per_file;
} edit_table;

/* Prepares a rule once its match block and acts are set; false when `a` is
 * out of memory. */
[[nodiscard]] bool edit_rule_ready(edit_rule *r, arena *a);
/* Prepares the table once all its rules are ready. */
void edit_table_ready(edit_table *t);

/* A program's steps:
 *
 *     [0]         the head (edit_head): where the rest is
 *     [1 ...]     the steps run, from 1 to an EDIT_END; then, not run, the
 *                 COND_FIELD_AMONG values and the rules EDIT_PICKs go to
 *     [keys]      the keys the steps name, by index (cond_keys)
 *     [patterns]  EDIT_REMOVE_GLOB steps for the field pass
 *     [words]     COND_FIELD_AMONG slots and EDIT_PICK tables; two 64-bit
 *                 masks for the field pass (key lengths, and first bytes of
 *                 keys the patterns take, by low six bits); the key lookup
 *
 * A record's fields are found once, all keys in one pass, when a step first
 * tests a field. Removals from every record that no earlier step depends on
 * are done by that pass, not by steps. */
/* EDIT_PICK tables, at the word its `yes` names: `n` kinds of PICK_WORDS
 * words each, in order of first rule, then each kind's data. A kind is the
 * rules found by one key's whole value, prefix, suffix (lengths listed
 * shortest first) or contained piece (found by a fixed number of its bytes).
 * A slot is 0 or the step of a picked rule, laid out after the run steps:
 * `arg`/`len` its text (for a piece, the bytes it is found by), `flags` the
 * comparison, `n` the key (none for COND_MSG_IS), `yes` where its tests
 * start, `no` the next rule with the same text and `more` the next of its
 * kind, both in table order, or 0. */
enum : uint8_t { PICK_WHOLE, PICK_BEGINS, PICK_ENDS, PICK_HOLDS };

static constexpr uint32_t PICK_LEN_MAX = 0x3FFF;

enum : uint8_t {
    PICK_W_KEY,   /* the key's number; COND_NO_KEY: the message */
    PICK_W_HOW,   /* the comparison in the top two bits; below, the count of
                   * prefix or suffix lengths, or a piece's byte count */
    PICK_W_MASK,  /* the slots, less one */
    PICK_W_SLOTS, /* where they are */
    PICK_W_FIRST, /* the first rule of the kind */
    PICK_W_LOW,   /* where the tests of its first rule begin, */
    PICK_W_HIGH,  /* and of its last */
    PICK_W_LENS,  /* where the lengths are; for pieces, the filter bits (a clear
                   * bit: no rule has those bytes) */
    PICK_WORDS,
};

typedef struct {
    uint8_t  op;       /* EDIT_HEAD */
    uint8_t  flags;
    uint16_t keys;     /* how many keys there are, */
    uint16_t patterns; /* how many patterns, */
    uint16_t longest;  /* and the bytes of the longest key */
    /* Where the rest is, in bytes from the head. */
    uint32_t keys_at;    /* the keys, then the patterns */
    uint32_t slots_at;   /* the words */
    uint32_t masks_at;   /* the field pass's two masks */
    uint32_t lengths_at; /* the key lookup, at its lengths (cond_lookup) */
} edit_head;

static_assert(sizeof(edit_head) == sizeof(cond_insn), "the head is a step");

static inline edit_head edit_head_of(const cond_insn *prog)
{
    edit_head h;
    memcpy(&h, prog, sizeof(h));
    return h;
}

/* Scratch space for making programs, reused across files and grown to the
 * largest need. Zero it before first use. */
typedef struct edit_work {
    cond_insn      *prog; /* the program just made */
    cond_insn      *next;
    cond_insn      *keys;
    cond_insn      *pats;
    cond_insn      *picked; /* the rules the EDIT_PICK steps go to (picks) */
    struct variant *vars;
    uint16_t       *aux;
    uint16_t       *map;
    uint8_t        *mark;
    uint16_t       *words;
    uint32_t        prog_room, next_room, keys_room, pats_room, vars_room, aux_room, map_room,
        words_room, picked_room, picked_count;
    /* Whether making the last program used the pod cache; if not, it stays
     * valid whatever the cache later learns. */
    bool asked_pod;
} edit_work;

void edit_work_free(edit_work *w);

/* Makes at w->prog the program for the records of pod `id`'s file. Returns
 * the step count: 1 when no rule can apply (the step is an EDIT_END); 0 when
 * it cannot be made (memory, or too many steps or keys) and the rules are
 * to be applied as written. */
uint16_t edit_program(const edit_table *t, const pod_identity *id, const pod_meta *meta,
                      edit_work *w);

/* Runs a program of more than one step on a record. `in` describes it, with
 * in->fields the `cap` fields at `fields`; they and in->field_count change
 * in place, keys staying unique. Clears *keys_plain when a field gets a name
 * that is not plain. Returns how many fields were removed, renamed or set.
 * Changed fields then point into the configuration's names and values.
 *
 * *trial is per file, zero before its first record and kept between them: it
 * tracks whether a lone first-field lookup pays off. It affects cost only. */
uint32_t edit_run(const cond_insn *prog, route_input *in, log_field *fields, uint32_t cap,
                  bool *keys_plain, uint16_t *trial);

/* The same, running the rules as written. */
uint32_t edit_apply(const edit_table *t, const pod_meta *meta, route_input *in, log_field *fields,
                    uint32_t cap, bool *keys_plain);

/* --------------------------------------------------------------- routes --
 *
 * A routing table is an ordered list of rules; a record takes the first
 * whose condition it meets (route.h). Per file it compiles like an edit
 * program: rules the pod cannot meet are dropped, and the rest become rows
 * of tests on stream, severity, fields and message, going to the next rule
 * on failure and to an EDIT_TAKE naming the rule on success. Nothing after a
 * rule every record meets is kept.
 *
 * Rules on a text of a field or the message (a rule per tenant, logger,
 * path or error) are found by an EDIT_PICK lookup instead of tried in turn,
 * so a record costs about the same for ten such rules or a thousand. Rules
 * nothing can find (a number comparison, a '?' pattern) are tried in turn.
 *
 * Usually all of a file's records reach one rule, since the table tests
 * nothing the file does not decide; route_program() then names that rule
 * and there is nothing to run. */

/* No rule takes the record. */
static constexpr uint32_t ROUTE_NO_RULE = UINT32_MAX;

/* Makes at w->prog the routing program for the records of pod `id`'s file.
 * Returns the step count: 1 when every record ends the same way, w->prog[0]
 * being an EDIT_TAKE with the rule's index in `len`, or an EDIT_END when no
 * rule takes any; 0 when it cannot be made (memory, too many steps or keys,
 * a rule without `record`) and the table is to be tried as written
 * (route_lookup). */
uint16_t route_program(const route_table *t, const pod_identity *id, const pod_meta *meta,
                       edit_work *w);

/* Runs a program of more than one step on a record, changing nothing.
 * Returns the index of the rule that takes it, or ROUTE_NO_RULE. *trial is
 * per file as for edit_run, separate from the edit program's. */
uint32_t route_run(const cond_insn *prog, const route_input *in, uint16_t *trial);

#endif /* LOGAGENT_EDIT_H */
