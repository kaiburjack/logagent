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
 * A list of rules, each a match block and what to do to the fields of a
 * record that meets it, and to its severity. Every rule that is met is
 * applied, in the order they are written, each to the record as the ones
 * before left it; within a rule the fields are removed first, then renamed,
 * then set, and the severity set last: `severity` replaces the record's,
 * `default_severity` gives one to a record that has none.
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
 *
 * The routing table is made into a program the same way, by the same
 * means: see "routes" below.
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
    EDIT_SEVERITY,           /* the record's severity to `n`; with EDIT_F_UNSET only where
                              * it has none. No field, and `key` is nullptr */
    EDIT_REMOVE_KEYS,        /* in a program: the fields under `len` keys, numbered from `n` */
    EDIT_PICK,               /* a routing program: on to the first rule the record can be of */
    EDIT_TAKE,               /* a routing program: the record is the rule's numbered `len` */
    EDIT_END,
    EDIT_HEAD,
};

/* The name the step gives a field is one every sink takes as it is
 * (record_name_is_plain). */
static constexpr uint8_t EDIT_F_PLAIN = 1u << 0;
/* An EDIT_SEVERITY for a record that has no severity: default_severity. */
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
    /* The LogConfig resource it came from, "namespace/name"; nullptr for
     * the ConfigMap's. */
    const char *origin;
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
 *                 COND_FIELD_AMONG steps and the rules the EDIT_PICK steps
 *                 go to, which are looked at and not run
 *     [keys]      the keys the steps ask about (cond_keys): a step names a
 *                 field by its key's place here
 *     [patterns]  EDIT_REMOVE_GLOB steps, for what follows
 *     [words]     the slots of the COND_FIELD_AMONG steps, and what the
 *                 EDIT_PICK steps find a rule by; what a pass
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
/* What an EDIT_PICK step finds rules by is in the words, at the word its
 * `yes` names: `n` kinds, PICK_WORDS words each, in the order of their
 * first rules, and behind them what each kind has. A kind is the rules
 * found by one sort of text of one key: its whole value; how it begins, or
 * how it ends, in texts of whatever lengths, which are listed shortest
 * first; or a piece it holds, which is looked for by so many of its bytes.
 * A slot is 0 or the place among the steps of a rule: a step that is not
 * run, behind those that are, whose `arg` and `len` are the text -- of a
 * piece held, the bytes it is looked for by -- `flags` how it is compared,
 * `n` the key (COND_MSG_IS, for the message, has none), `yes` the step
 * where the rule's tests begin, `no` the next rule found by the same text
 * and `more` the next rule of the kind, both in the table's order, or 0. */
enum : uint8_t { PICK_WHOLE, PICK_BEGINS, PICK_ENDS, PICK_HOLDS };

static constexpr uint32_t PICK_LEN_MAX = 0x3FFF;

enum : uint8_t {
    PICK_W_KEY,   /* the key's number; COND_NO_KEY: the message */
    PICK_W_HOW,   /* how compared, in the top two bits; and how many lengths the
                   * beginnings or ends have, or the bytes a piece is looked for by */
    PICK_W_MASK,  /* the slots, less one */
    PICK_W_SLOTS, /* where they are */
    PICK_W_FIRST, /* the first rule of the kind */
    PICK_W_LOW,   /* where the tests of its first rule begin, */
    PICK_W_HIGH,  /* and of its last */
    PICK_W_LENS,  /* where the lengths are; of pieces held, where the bits are
                   * that say of some bytes, by chance, that no rule is found by them */
    PICK_WORDS,
};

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
    cond_insn      *picked; /* the rules the EDIT_PICK steps go to (picks) */
    struct variant *vars;
    uint16_t       *aux;
    uint16_t       *map;
    uint8_t        *mark;
    uint16_t       *words;
    uint32_t        prog_room, next_room, keys_room, pats_room, vars_room, aux_room, map_room,
        words_room, picked_room, picked_count;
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

/* --------------------------------------------------------------- routes --
 *
 * A routing table is rules in a row, and a record is the first one's whose
 * condition it meets (route.h). For the records of one file that is a
 * program as above: the rules its pod cannot meet are not in it, what the
 * pod settles of the others is settled, and what is left to ask of a
 * record -- its stream and severity, its fields, its message -- is tests in
 * a row, each going on to the next rule's when it fails and to an EDIT_TAKE
 * that names its rule when the condition is met. Nothing behind a rule
 * every record of the file meets is in the program at all. What the tests
 * of one rule settle is not asked again by the rules after it.
 *
 * A table of many rules is not walked by a record. The rules that are for
 * some text of a field or of the message -- its whole value, how it begins
 * or ends, a phrase it holds: a rule a tenant, a rule a logger, a rule a
 * path, a rule a kind of error -- are found by that text: an EDIT_PICK step
 * looks the record's values up among the texts the rules name, and goes to
 * the first rule in the table's order that the record can be of, whichever
 * fields the rules are for. What a record costs is then a lookup for each
 * kind of text the rules it comes to are found by, and the tests of the few
 * rules it has the text of, whether the table has ten such rules or a
 * thousand. Rules that can be found by nothing -- a number above another,
 * a pattern with a '?' in it, a severity alone -- are tried in their turn.
 *
 * Most files' records all come to one rule, the table asking nothing of a
 * record that the file does not answer: then there is no program to run,
 * and route_program() says which rule it is. */

/* No rule takes the record. */
static constexpr uint32_t ROUTE_NO_RULE = UINT32_MAX;

/* The table, in the order its rules are tried, as the records of the file
 * of pod `id` meet it, made at w->prog. The number of steps. 1 when every
 * record of the file comes to the same end, and the one step, w->prog[0],
 * is it: an EDIT_TAKE whose `len` is the rule's place in the table, or an
 * EDIT_END when no rule takes any record of the file. 0 when the program
 * cannot be made -- memory, more steps or keys than one holds, a rule with
 * no `record` -- and the table is to be tried as it is written
 * (route_lookup). */
uint16_t route_program(const route_table *t, const pod_identity *id, const pod_meta *meta,
                       edit_work *w);

/* Runs a file's program, of more than one step, on a record: the place in
 * the table of the rule that takes it, or ROUTE_NO_RULE. Nothing of the
 * record is changed. *trial is the file's, as edit_run's is, and its own:
 * not the one its edit program has. */
uint32_t route_run(const cond_insn *prog, const route_input *in, uint16_t *trial);

#endif /* LOGAGENT_EDIT_H */
