/* edit.c -- changing the fields of a record before it is routed, and
 * routing it: the programs a file's records are run through. See edit.h. */
#include "edit.h"

#include <stdlib.h>
#include <string.h>

#include "parse.h"

/* A step is named in sixteen bits, two of whose values say where a test
 * goes while it is laid out, and 0 is the head. */
static constexpr uint32_t STEPS_MAX = COND_GOES_PAST;

/* Where a field is among a record's is said in a byte, one value of which
 * says it is not there. */
static_assert(PARSE_MAX_FIELDS < COND_NO_FIELD, "a record can hold more fields than a byte names");

/* A field taken out while the rest are still being worked on: left where it
 * is, under a key of a length no key has, and closed up at the end. */
static constexpr uint32_t GONE = UINT32_MAX;

/* A key of the program's table whose field is left out of every record.
 * The rest are for while the program is made: a removal names the key for
 * that, and not only a pattern; a step before the one looked at asks about
 * its field or changes it; a step gives a field the key; and no record has
 * a field under it at any step. */
static constexpr uint8_t EDIT_K_DROP    = 1u << 0;
static constexpr uint8_t EDIT_K_NAMED   = 1u << 1;
static constexpr uint8_t EDIT_K_ASKED   = 1u << 2;
static constexpr uint8_t EDIT_K_WRITTEN = 1u << 3;
static constexpr uint8_t EDIT_K_NEVER   = 1u << 4;
/* A removal, while the program is made: its rule is for every record of
 * the file; and it is done as the fields are read, so that the step is
 * passed over. */
static constexpr uint8_t EDIT_F_ALWAYS = 1u << 1;
static constexpr uint8_t EDIT_F_SKIP   = 1u << 2;
/* A test, while a routing program is made: the one its rule is found by
 * (picks), which every record that comes to it passes. */
static constexpr uint8_t EDIT_F_INDEX = 1u << 4;
/* The head: the program leaves fields out of every record. */
/* A pattern of the pass that is a beginning and a star: `key` is the
 * beginning and `n` its length, and a field's key is put to them and not to
 * the plan. */
static constexpr uint8_t EDIT_P_BEGINS = 1u << 0;

static constexpr uint8_t EDIT_H_DROPS    = 1u << 0;
static constexpr uint8_t EDIT_H_PATTERNS = 1u << 1; /* and by a pattern */
static constexpr uint8_t EDIT_H_PLANS    = 1u << 2; /* one of them not EDIT_P_BEGINS */

/* A test of a field that a record can come to before any other field of it
 * is asked about, and from which the tests of that one field can take it to
 * the end: the field is looked for alone. */
static constexpr uint8_t EDIT_F_FIRST = 1u << 3;
/* The bytes a key can begin with, a bit each. */

bool edit_rule_ready(edit_rule *r, arena *a)
{
    return cond_match_make(&r->record, a, &r->match);
}

void edit_table_ready(edit_table *t)
{
    /* The fields the rules can add to one record: a set adds one where the
     * record has none of its name. The names in `set` are those a field
     * that was set may still go by, so that a second set of one is not a
     * second field -- until a rename takes the first away under another
     * name, and the next set of the old one adds again. A removal frees no
     * room that the set before it did not take. Whether a rule applies to
     * a record is not known here, so each step is one that may or may not
     * have been taken. Counted no further than tells the configuration
     * that a record cannot hold them. */
    const cond_insn *set[PARSE_MAX_FIELDS + 1];
    uint32_t         sets = 0, adds = 0;

    t->needs_meta = false;
    t->per_file   = false;
    for (uint32_t i = 0; i < t->count; i++) {
        const edit_rule *r = &t->rules[i];
        if (match_rule_needs_meta(&r->match))
            t->needs_meta = true;
        if (match_rule_names_pod(&r->match))
            t->per_file = true;
        for (uint16_t k = 0; k < r->act_count && adds < _Countof(set); k++) {
            const cond_insn *s = &r->acts[k];
            if (s->op != EDIT_SET && s->op != EDIT_RENAME)
                continue;
            uint32_t at = 0;
            while (at < sets && !(set[at]->n == s->n && mem_eq(set[at]->key, s->key, s->n)))
                at++;
            if (s->op == EDIT_SET) {
                if (at == sets) {
                    set[sets++] = s;
                    adds++;
                }
                continue;
            }
            /* Renamed to a name a set field goes by already, it takes that
             * one's place and the count is what it was. */
            const edit_text *to   = s->arg;
            bool             held = false;
            for (uint32_t j = 0; j < sets && !held; j++)
                held = set[j]->n == to->len && mem_eq(set[j]->key, to->s, to->len);
            if (at < sets && !held)
                set[at] = set[--sets];
        }
    }
    t->adds = adds;
}

/* What is known of a record at a step (see "knowledge" below): one thing
 * of the few that are kept, and all of them. */
enum : uint8_t {
    F_ABSENT,  /* no field is under the key */
    F_PRESENT, /* one is, and no more is known of it */
    F_IS,      /* one is, of the value the step `step` has */
    F_YES,     /* one is, of which the test at `step` holds */
    F_NO,      /* one is, of which it does not */
};

/* The message, among the keys: it is there in every record. */
static constexpr uint16_t THE_MESSAGE = COND_NO_KEY;
static constexpr unsigned FACTS       = 8;

typedef struct {
    uint16_t key, step;
    uint8_t  kind;
} fact;

typedef struct {
    fact     f[FACTS];
    uint16_t bits; /* the streams and severities the record can be of */
    uint8_t  count;
} known;

/* ----------------------------------------------------------------- work -- */

void edit_work_free(edit_work *w)
{
    free(w->prog);
    free(w->next);
    free(w->keys);
    free(w->pats);
    free(w->picked);
    free(w->vars);
    free(w->aux);
    free(w->map);
    free(w->mark);
    free(w->words);
    *w = (edit_work){ 0 };
}

/* `p`, with room for `need` things of `size`: where it is now, or nullptr
 * and `p` as it was. */
static void *roomy(void *p, uint32_t *room, uint32_t need, size_t size)
{
    if (need <= *room)
        return p;
    uint32_t n = *room ? *room : 32;
    while (n < need)
        n *= 2;
    void *q = realloc(p, (size_t)n * size);
    if (q)
        *room = n;
    return q;
}

static bool steps_room(edit_work *w, uint32_t need)
{
    cond_insn *q = roomy(w->prog, &w->prog_room, need, sizeof(*q));
    if (q)
        w->prog = q;
    return q != nullptr;
}

static bool words_room(edit_work *w, uint32_t need)
{
    uint16_t *q = roomy(w->words, &w->words_room, need, sizeof(*q));
    if (q)
        w->words = q;
    return q != nullptr;
}

/* The key's number in a table kept in the work's `keys`, which grows. */
static uint16_t key_number(edit_work *w, cond_keys *ck, const char *key, size_t key_len)
{
    for (;;) {
        bool     unfit = false;
        uint16_t k     = cond_key(ck, key, key_len, &unfit);
        if (k != COND_NO_KEY || unfit)
            return k;
        cond_insn *q = roomy(w->keys, &w->keys_room, (uint32_t)ck->count + 1, sizeof(*q));
        if (!q)
            return COND_NO_KEY;
        w->keys  = q;
        ck->keys = q;
        ck->room = (uint16_t)(w->keys_room < COND_KEYS_MAX ? w->keys_room : COND_KEYS_MAX);
    }
}

/* ------------------------------------------------------------- knowledge --
 *
 * What is known of a record at a step, whichever way it came there: which
 * streams and severities it can still be of, and a few things about its
 * fields and its message. A test that this answers is not a step a record
 * needs to take, and each way into it goes on to where it would have sent
 * the record instead; a rule's changes are followed too, so that what a
 * rule set, removed or found is known to the rules after it.
 *
 * A test is answered by more than the same test before it: by whatever its
 * answer follows from (cond_follows). A rule for paths under "/api/v1/"
 * and one after it for paths under "/api/" ask once of a record the first
 * is for, and a record that is under neither is asked nothing by a third
 * for "/api/v1/orders".
 *
 * Only what is certain is kept, and little of it: eight things, one given
 * up for a newer -- a test that failed first, which says least. Knowing
 * less is never wrong here: it leaves a test in that could have gone.
 */

static const fact *known_of(const known *k, uint16_t key)
{
    for (unsigned i = 0; i < k->count; i++)
        if (k->f[i].key == key)
            return &k->f[i];
    return nullptr;
}

static void forget(known *k, uint16_t key)
{
    unsigned n = 0;
    for (unsigned i = 0; i < k->count; i++)
        if (k->f[i].key != key)
            k->f[n++] = k->f[i];
    k->count = (uint8_t)n;
}

static void value_of(const cond_insn *s, const char **val, uint32_t *len);

/* Whether one thing that is known says another. */
static bool gives(const cond_insn *prog, const fact *a, const fact *b)
{
    if (a->key != b->key)
        return false;
    if (a->kind == F_ABSENT || b->kind == F_ABSENT)
        return a->kind == b->kind;
    if (b->kind == F_PRESENT)
        return true;
    if (a->kind == F_PRESENT)
        return false;

    const char *val = nullptr, *other;
    uint32_t    len = 0, other_len;
    if (a->kind == F_IS)
        value_of(&prog[a->step], &val, &len);
    if (b->kind == F_IS) {
        if (a->kind != F_IS)
            return false;
        value_of(&prog[b->step], &other, &other_len);
        return len == other_len && mem_eq(val, other, len);
    }
    if (a->kind == F_IS)
        return cond_holds_of(&prog[b->step], val, len) == (b->kind == F_YES);
    if (a->step == b->step)
        return a->kind == b->kind;
    return cond_follows(&prog[a->step], a->kind == F_YES, &prog[b->step]) ==
           (b->kind == F_YES ? 1 : -1);
}

/* One more thing is known. What it says already is not kept beside it. */
static void learn(const cond_insn *prog, known *k, uint16_t key, uint8_t kind, uint16_t step)
{
    const fact f = { .key = key, .step = step, .kind = kind };
    unsigned   n = 0;
    for (unsigned i = 0; i < k->count; i++)
        if (!gives(prog, &f, &k->f[i]))
            k->f[n++] = k->f[i];
    if (n == FACTS) {
        unsigned out = 0;
        while (out < FACTS && k->f[out].kind != F_NO)
            out++;
        if (out == FACTS)
            out = 0;
        memmove(&k->f[out], &k->f[out + 1], (FACTS - 1 - out) * sizeof(k->f[0]));
        n--;
    }
    k->f[n]  = f;
    k->count = (uint8_t)(n + 1);
}

/* All there is to know of the key. */
static void settle(known *k, uint16_t key, uint8_t kind, uint16_t step)
{
    forget(k, key);
    if (k->count == FACTS) {
        memmove(&k->f[0], &k->f[1], (FACTS - 1) * sizeof(k->f[0]));
        k->count--;
    }
    k->f[k->count++] = (fact){ .key = key, .step = step, .kind = kind };
}

/* The value a step has: the one a test compares with, the one a rule sets. */
static void value_of(const cond_insn *s, const char **val, uint32_t *len)
{
    if (s->op == EDIT_SET) {
        const edit_text *t = s->arg;
        *val               = t->s;
        *len               = t->len;
    } else {
        *val = s->arg;
        *len = s->len;
    }
}

/* The streams and severities a record can be of after the EDIT_SEVERITY
 * `s`, from those it could be of before: of each stream, the severities the
 * step replaces become the one it sets. */
static uint16_t severity_bits(uint16_t bits, const cond_insn *s)
{
    uint16_t out = bits;
    for (unsigned i = 0; i < 2; i++) {
        const log_stream st   = i ? LOG_STREAM_STDERR : LOG_STREAM_STDOUT;
        const unsigned   none = cond_bit(st, LOG_SEV_UNKNOWN);
        const uint16_t   from = (s->flags & EDIT_F_UNSET) ? (uint16_t)(1u << none)
                                                          : (uint16_t)(0xFFu << none);
        if (bits & from)
            out = (uint16_t)((out & ~from) | 1u << cond_bit(st, (log_severity)s->n));
    }
    return out;
}

static uint16_t key_of(const cond_insn *s)
{
    return cond_asks_fields(s->op) ? s->n : THE_MESSAGE;
}

/* Where a record goes from the step when what is known settles that, or 0:
 * a test it answers, a removal or a renaming of a field that is not there,
 * a removal that was done as the fields were read. */
static uint16_t way(const cond_insn *prog, const cond_insn *keys, const cond_insn *s,
                    const known *k)
{
    if (s->op == COND_BITS) {
        if (!(k->bits & (uint16_t)~s->n))
            return s->yes;
        return (k->bits & s->n) ? 0 : s->no;
    }
    if (s->op >= COND_ACTS) {
        if (s->op == EDIT_REMOVE_GLOB)
            return (s->flags & EDIT_F_SKIP) ? s->no : 0;
        /* A severity every record that comes here has already. */
        if (s->op == EDIT_SEVERITY)
            return severity_bits(k->bits, s) == k->bits ? s->no : 0;
        if (s->op != EDIT_REMOVE && s->op != EDIT_RENAME)
            return 0;
        if ((s->op == EDIT_REMOVE && (s->flags & EDIT_F_SKIP)) ||
            (keys[s->n].flags & EDIT_K_NEVER))
            return s->no;
        const fact *f = known_of(k, s->n);
        return f && f->kind == F_ABSENT ? s->no : 0;
    }

    uint16_t key = key_of(s);
    if (key != THE_MESSAGE && (keys[key].flags & EDIT_K_NEVER))
        return s->op == COND_FIELD_HAS ? s->no : s->gone;
    for (unsigned i = 0; i < k->count; i++) {
        const fact *f = &k->f[i];
        if (f->key != key)
            continue;
        if (f->kind == F_ABSENT)
            return s->op == COND_FIELD_HAS ? s->no : s->gone;
        if (s->op == COND_FIELD_HAS)
            return s->yes;
        if (f->kind == F_IS) {
            const char *val;
            uint32_t    len;
            value_of(&prog[f->step], &val, &len);
            return cond_holds_of(s, val, len) ? s->yes : s->no;
        }
        if (f->kind == F_PRESENT)
            continue;
        int holds = cond_follows(&prog[f->step], f->kind == F_YES, s);
        if (holds)
            return holds > 0 ? s->yes : s->no;
    }
    return 0;
}

/* The step a record that leaves for `at` knowing `k` comes to rest at. */
static uint16_t land(const cond_insn *prog, const cond_insn *keys, uint16_t at, const known *k)
{
    for (uint16_t to; (to = way(prog, keys, &prog[at], k)) != 0;)
        at = to;
    return at;
}

enum { OUT_YES, OUT_NO, OUT_GONE };

/* What is known after the test at `at` sent a record that way. False when
 * it sends none. */
static bool after_test(const cond_insn *prog, known *k, const cond_insn *s, uint16_t at, int out)
{
    if (s->op == COND_BITS) {
        k->bits &= out == OUT_YES ? s->n : (uint16_t)~s->n;
        return k->bits != 0;
    }
    uint16_t    key = key_of(s);
    const fact *f   = known_of(k, key);
    if (s->op == COND_FIELD_HAS) {
        if (out == OUT_NO)
            settle(k, key, F_ABSENT, 0);
        else if (!f)
            learn(prog, k, key, F_PRESENT, 0);
        return true;
    }
    if (out == OUT_GONE) {
        /* Whatever is known of the key says there is a field: one that is
         * known not to be has settled the test. */
        if (f)
            return false;
        settle(k, key, F_ABSENT, 0);
        return true;
    }
    if (out == OUT_YES && (s->op == COND_FIELD_IS || s->op == COND_MSG_IS))
        settle(k, key, F_IS, at);
    else
        learn(prog, k, key, out == OUT_YES ? F_YES : F_NO, at);
    return true;
}

/* And after the change at `at` was made. `keys` is the table the steps'
 * numbers are of. */
static void after_act(known *k, const cond_insn *s, uint16_t at, const cond_insn *keys)
{
    switch (s->op) {
    case EDIT_REMOVE:
        settle(k, s->n, F_ABSENT, 0);
        break;
    case EDIT_REMOVE_GLOB: {
        uint16_t gone[FACTS];
        unsigned n = 0;
        for (unsigned i = 0; i < k->count; i++) {
            uint16_t key = k->f[i].key;
            if (key != THE_MESSAGE && k->f[i].kind != F_ABSENT &&
                glob_plan_match(s->arg, keys[key].key, keys[key].n))
                gone[n++] = key;
        }
        for (unsigned i = 0; i < n; i++)
            settle(k, gone[i], F_ABSENT, 0);
        break;
    }
    case EDIT_RENAME: {
        const fact *f = known_of(k, s->n);
        if (f && f->kind == F_ABSENT)
            break;
        /* The field is under the new key if it was under the old one, and
         * with the value it had. */
        const fact *is = nullptr;
        for (unsigned i = 0; i < k->count; i++)
            if (k->f[i].key == s->n && k->f[i].kind == F_IS)
                is = &k->f[i];
        uint16_t step = is ? is->step : 0;
        if (is)
            settle(k, s->yes, F_IS, step);
        else if (f)
            settle(k, s->yes, F_PRESENT, 0);
        else
            forget(k, s->yes);
        settle(k, s->n, F_ABSENT, 0);
        break;
    }
    case EDIT_SET:
        settle(k, s->n, F_IS, at);
        break;
    case EDIT_SEVERITY:
        k->bits = severity_bits(k->bits, s);
        break;
    default:
        break;
    }
}

static bool given(const cond_insn *prog, const fact *f, unsigned count, const fact *b)
{
    for (unsigned i = 0; i < count; i++)
        if (gives(prog, &f[i], b))
            return true;
    return false;
}

/* Whether the two know the same of the fields and the message. */
static bool same_known(const cond_insn *prog, const known *a, const known *b)
{
    for (unsigned i = 0; i < a->count; i++)
        if (!given(prog, b->f, b->count, &a->f[i]))
            return false;
    for (unsigned i = 0; i < b->count; i++)
        if (!given(prog, a->f, a->count, &b->f[i]))
            return false;
    return true;
}

/* What two ways to a step both know, in `into`: of two things known on two
 * ways, the one the other says. */
static void join(const cond_insn *prog, known *into, const known *k)
{
    fact     both[FACTS];
    unsigned n = 0;
    into->bits |= k->bits;
    for (unsigned i = 0; i < into->count; i++)
        if (given(prog, k->f, k->count, &into->f[i]))
            both[n++] = into->f[i];
    for (unsigned j = 0; j < k->count && n < FACTS; j++)
        if (given(prog, into->f, into->count, &k->f[j]) && !given(prog, both, n, &k->f[j]))
            both[n++] = k->f[j];
    memcpy(into->f, both, n * sizeof(both[0]));
    into->count = (uint8_t)n;
}

static bool has_gone(uint8_t op)
{
    return cond_asks_fields(op) && op != COND_FIELD_HAS;
}

/* ---------------------------------------------------------------- shorten --
 *
 * The program is made again, a step at a time from the first, as the steps
 * a record comes to and what it knows there. Where two ways to a step know
 * different things that matter further on, the step is made twice: a
 * record that was found to be under "/api/v1/" then goes on through the
 * rules that follow as one known to be, past every test that settles, and
 * a record that was not goes through its own. A step is made again only
 * for what settles a later step, and only so often: the program grows by
 * no more than a quarter and a few steps, and past that the ways to a step
 * share one, knowing what they all know.
 */

/* A step as records come to it one way, knowing `k`. */
typedef struct variant {
    known    k;
    uint16_t step;   /* of the program as laid out */
    uint16_t next;   /* the next of that step, or 0 */
    uint16_t at;     /* where it is in the program made of them */
    uint16_t out[3]; /* the variants its ways out go to */
    uint8_t  never;  /* the ways out no record takes, a bit each */
} variant;

typedef struct {
    edit_work       *w;
    const cond_insn *prog; /* as laid out */
    const cond_insn *keys;
    uint16_t        *first; /* of a step: its first variant, or 0 */
    uint16_t        *link;  /* of a step: the next that names its key, or 0 */
    uint16_t        *until; /* of a test, for each answer: the last step that settles, see useful() */
    uint16_t        *bound; /* of a step: the first EDIT_PICK after it, or the end */
    /* Of a key, the message being the last of them: the last step that
     * names it and is no EDIT_SET; that tests it or renames its field; that
     * asks whether there is one, or renames it. */
    uint16_t *last_named, *last_read, *last_had;
    uint16_t  key_count;
    uint16_t  count;  /* variants there are, the first of them 1 */
    uint32_t  clones; /* how many more can be made of steps that have one */
} shortening;

static constexpr uint16_t NOT_ASKED = 0xFFFF;

static constexpr uint8_t MARK_REACHED = 1u << 7;

/* Everything shorten works in, for a program of `len` steps that grows to
 * `cap`, with `slots` keys and the message. */
static bool shorten_room(edit_work *w, uint32_t len, uint32_t cap, uint32_t slots)
{
    variant *vars = roomy(w->vars, &w->vars_room, cap + 1, sizeof(*vars));
    if (!vars)
        return false;
    w->vars       = vars;
    uint16_t *aux = roomy(w->aux, &w->aux_room, 5 * len + 4 * slots, sizeof(*aux));
    if (!aux)
        return false;
    w->aux          = aux;
    cond_insn *next = roomy(w->next, &w->next_room, cap + 1, sizeof(*next));
    if (!next)
        return false;
    w->next = next;
    if (cap + 1 > w->map_room) {
        uint32_t  room = w->map_room;
        uint16_t *map  = roomy(w->map, &room, cap + 1, sizeof(*map));
        if (!map)
            return false;
        w->map        = map;
        uint8_t *mark = realloc(w->mark, room);
        if (!mark)
            return false;
        w->mark     = mark;
        w->map_room = room;
    }
    return true;
}

/* How many of the steps after a test that name its key are asked whether
 * its answer settles them: a table of a thousand rules for one field is
 * not asked a million times, and what a test says of a step that far on is
 * given up. */
static constexpr unsigned USEFUL_LOOKS = 64;

/* Whether what is known can settle a step from `v` on: only then is it
 * worth a step of its own. For what a test answered that is asked once, of
 * the steps after the test that name its key, and kept. Nothing is known
 * past an EDIT_PICK (reach), so no further than the next of those. */
static bool useful(const shortening *sh, const fact *f, uint16_t v)
{
    uint16_t slot = f->key == THE_MESSAGE ? sh->key_count : f->key;
    switch (f->kind) {
    case F_ABSENT:
        return sh->last_named[slot] >= v;
    case F_PRESENT:
        return sh->last_had[slot] >= v;
    case F_IS:
        return sh->last_read[slot] >= v;
    default:
        break;
    }
    uint16_t *until = &sh->until[2 * (size_t)f->step + (f->kind == F_YES)];
    if (*until == NOT_ASKED) {
        const cond_insn *a = &sh->prog[f->step];
        /* That a value is not one certain value says only that, of a test
         * for the same value: most of what a long table of rules for one
         * field's values has to ask here. */
        const bool only_same = a->op == COND_FIELD_IS || a->op == COND_MSG_IS;
        *until               = 0;
        const uint16_t bound = sh->bound[f->step];
        unsigned       looks = USEFUL_LOOKS;
        for (uint16_t s = sh->link[f->step]; s && s < bound && looks; s = sh->link[s], looks--) {
            const cond_insn *t = &sh->prog[s];
            if (t->op >= COND_ACTS)
                continue;
            if (t->op == COND_FIELD_HAS ||
                (only_same && t->op == a->op
                     ? t->len == a->len && mem_eq(t->arg, a->arg, a->len)
                     : cond_follows(a, f->kind == F_YES, t) != 0))
                *until = s;
        }
    }
    return *until >= v;
}

/* A record leaves for the step at `to` knowing `k`: the variant it comes to
 * rest at. */
static uint16_t reach(shortening *sh, uint16_t to, known *k)
{
    variant *vars = sh->w->vars;
    to            = land(sh->prog, sh->keys, to, k);

    /* A rule that takes the record ends the program: every way to it is
     * one, whatever is known on it. And a step that goes on to the first
     * rule the record can be of is one step for every way to it: the rules
     * it goes to are come to from every such step before them, knowing
     * nothing. */
    const uint8_t op = sh->prog[to].op;
    unsigned      n  = 0;
    for (unsigned i = 0; i < k->count && op != EDIT_TAKE && op != EDIT_PICK; i++)
        if (useful(sh, &k->f[i], to))
            k->f[n++] = k->f[i];
    k->count = (uint8_t)n;

    uint16_t x = sh->first[to], last = 0;
    for (; x; last = x, x = vars[x].next) {
        if (!same_known(sh->prog, &vars[x].k, k))
            continue;
        vars[x].k.bits |= k->bits;
        return x;
    }
    if (last && !sh->clones) {
        join(sh->prog, &vars[sh->first[to]].k, k);
        return sh->first[to];
    }
    if (last)
        sh->clones--;
    x       = sh->count++;
    vars[x] = (variant){ .k = *k, .step = to };
    if (last)
        vars[last].next = x;
    else
        sh->first[to] = x;
    return x;
}

/* The steps at prog[1, len), the last an EDIT_END, made again with every
 * way out of a step sent on past what is settled by then, and without the
 * steps no record comes to. Returns how many there are then, the head
 * counted. w->prog is another array after it. */
static uint32_t shorten(edit_work *w, uint32_t len, uint32_t cap, const cond_insn *keys,
                        uint16_t key_count)
{
    const cond_insn *prog = w->prog;
    variant         *vars = w->vars;
    const uint16_t   last = (uint16_t)(len - 1);
    const uint32_t   slots = (uint32_t)key_count + 1;
    shortening       sh    = {
              .w          = w,
              .prog       = prog,
              .keys       = keys,
              .first      = w->aux,
              .link       = w->aux + len,
              .until      = w->aux + 2 * len,
              .last_named = w->aux + 4 * len,
              .last_read  = w->aux + 4 * len + slots,
              .last_had   = w->aux + 4 * len + 2 * slots,
              .bound      = w->aux + 4 * len + 4 * slots,
              .key_count  = key_count,
              .count      = 1,
              .clones     = cap - len,
    };

    /* The steps that name each key, one after another. */
    uint16_t *tail = w->aux + 4 * len + 3 * slots;
    memset(w->aux, 0, (4 * (size_t)len + 4 * slots) * sizeof(*w->aux));
    memset(sh.until, 0xFF, 2 * (size_t)len * sizeof(*sh.until));
    for (uint16_t u = 1; u < last; u++) {
        const cond_insn *s = &prog[u];
        if (s->op == COND_BITS || s->op == EDIT_REMOVE_GLOB || s->op == EDIT_TAKE ||
            s->op == EDIT_PICK || s->op == EDIT_SEVERITY)
            continue;
        uint16_t slot = s->op >= COND_ACTS || cond_asks_fields(s->op) ? s->n : key_count;
        if (tail[slot])
            sh.link[tail[slot]] = u;
        tail[slot] = u;
        if (s->op != EDIT_SET)
            sh.last_named[slot] = u;
        if (s->op < COND_ACTS || s->op == EDIT_RENAME)
            sh.last_read[slot] = u;
        if (s->op == COND_FIELD_HAS || s->op == EDIT_RENAME)
            sh.last_had[slot] = u;
    }

    known k = { .bits = 0xFFFF };
    for (uint16_t key = 0; key < key_count && k.count < FACTS; key++)
        if ((keys[key].flags & (EDIT_K_DROP | EDIT_K_NEVER)) == EDIT_K_DROP)
            settle(&k, key, F_ABSENT, 0);
    for (uint16_t u = last, next = last; u >= 1; u--) {
        sh.bound[u] = next;
        if (prog[u].op == EDIT_PICK)
            next = u;
    }
    uint16_t entry = reach(&sh, 1, &k);

    /* The rules the EDIT_PICK steps go to, as a record comes to them from
     * those: knowing nothing. `gone` of each is that step of it. */
    for (uint32_t i = 0; i < w->picked_count; i++) {
        known none      = { .bits = 0xFFFF };
        w->picked[i].gone = reach(&sh, w->picked[i].yes, &none);
    }

    for (uint16_t u = 1; u < last; u++) {
        const cond_insn *s = &prog[u];
        for (uint16_t x = sh.first[u]; x; x = vars[x].next) {
            if (s->op >= COND_ACTS) {
                k = vars[x].k;
                after_act(&k, s, u, keys);
                vars[x].out[OUT_NO] = reach(&sh, s->no, &k);
                continue;
            }
            const uint16_t ways[3] = { s->yes, s->no, has_gone(s->op) ? s->gone : 0 };
            for (int out = OUT_YES; out <= OUT_GONE; out++) {
                if (!ways[out])
                    continue;
                /* The test a rule is found by: no record that comes to it
                 * fails it. */
                if ((s->flags & EDIT_F_INDEX) && out != OUT_YES) {
                    vars[x].never |= (uint8_t)(1u << out);
                    continue;
                }
                k = vars[x].k;
                if (after_test(prog, &k, s, u, out))
                    vars[x].out[out] = reach(&sh, ways[out], &k);
                else
                    vars[x].never |= (uint8_t)(1u << out);
            }
        }
    }

    /* The program of them, in the order of the steps they are of: a step
     * goes on to a later one still. */
    cond_insn *made = w->next;
    uint8_t   *mark = w->mark;
    uint16_t  *map  = w->map;
    uint16_t   n    = 1;
    for (uint16_t u = 1; u <= last; u++)
        for (uint16_t x = sh.first[u]; x; x = vars[x].next)
            vars[x].at = n++;
    for (uint16_t x = 1; x < sh.count; x++) {
        const variant *v = &vars[x];
        cond_insn     *s = &made[v->at];
        *s               = prog[v->step];
        s->flags &= (uint8_t)~EDIT_F_INDEX;
        mark[v->at]      = v->never;
        if (s->op == EDIT_END)
            continue;
        s->no = v->never >> OUT_NO & 1u ? 0 : vars[v->out[OUT_NO]].at;
        if (s->op < COND_ACTS) {
            s->yes = v->never >> OUT_YES & 1u ? 0 : vars[v->out[OUT_YES]].at;
            if (has_gone(s->op))
                s->gone = v->never >> OUT_GONE & 1u ? 0 : vars[v->out[OUT_GONE]].at;
        }
    }
    entry              = vars[entry].at;
    const uint16_t end = (uint16_t)(n - 1);
    for (uint32_t i = 0; i < w->picked_count; i++)
        w->picked[i].yes = vars[w->picked[i].gone].at;
    w->next            = w->prog;
    w->prog            = made;
    uint32_t room      = w->next_room;
    w->next_room       = w->prog_room;
    w->prog_room       = room;

    /* Last step first: a test all of whose ways out come to one step is no
     * test, and whatever went to it goes there. map[] is where a step's
     * records go instead of to it. */
    for (uint16_t u = end; u >= entry; u--) {
        map[u] = u;
        if (u == end)
            continue;
        cond_insn *s = &made[u];
        if (s->op >= COND_ACTS) {
            s->no = map[s->no];
            continue;
        }
        uint16_t *ways[3] = { &s->yes, &s->no, has_gone(s->op) ? &s->gone : nullptr };
        uint16_t  one     = 0;
        bool      same    = true;
        for (unsigned i = 0; i < 3; i++) {
            if (!ways[i] || (mark[u] >> i & 1u))
                continue;
            *ways[i] = map[*ways[i]];
            if (!one)
                one = *ways[i];
            else if (*ways[i] != one)
                same = false;
        }
        /* A way no record takes goes where another does. */
        if (!one)
            one = end;
        for (unsigned i = 0; i < 3; i++)
            if (ways[i] && (mark[u] >> i & 1u))
                *ways[i] = one;
        if (same) {
            map[u] = one;
            continue;
        }
        /* Whether there is a field, asked before a test of its value: the
         * second asks both, when it sends a record with no such field where
         * the first would have -- or sent it nowhere, every record that
         * came to it having the field. Only forwards: a step goes on to a
         * later one, always. */
        cond_insn *v = &made[s->yes];
        if (s->op == COND_FIELD_HAS && has_gone(v->op) && v->n == s->n && s->no > s->yes) {
            if (mark[s->yes] >> OUT_GONE & 1u) {
                v->gone = s->no;
                mark[s->yes] &= (uint8_t)~(1u << OUT_GONE);
            }
            if (v->gone == s->no)
                map[u] = s->yes;
        }
    }
    entry = map[entry];
    for (uint32_t i = 0; i < w->picked_count; i++)
        w->picked[i].yes = map[w->picked[i].yes];

    /* What is still come to, from the first step on: an EDIT_PICK goes to
     * every rule of its row that is behind it. They are in the order of
     * the steps, and `rule` is the first not come to yet. */
    for (uint16_t u = 1; u <= end; u++)
        mark[u] &= (uint8_t)~MARK_REACHED;
    mark[entry] |= MARK_REACHED;
    uint32_t rule = 0;
    for (uint16_t u = entry; u < end; u++) {
        if (!(mark[u] & MARK_REACHED))
            continue;
        const cond_insn *s = &made[u];
        mark[s->no] |= MARK_REACHED;
        if (s->op == EDIT_PICK) {
            while (rule < w->picked_count && w->picked[rule].yes <= u)
                rule++;
            for (; rule < w->picked_count && w->picked[rule].yes < s->no; rule++)
                mark[w->picked[rule].yes] |= MARK_REACHED;
        }
        if (s->op < COND_ACTS) {
            mark[s->yes] |= MARK_REACHED;
            if (has_gone(s->op))
                mark[s->gone] |= MARK_REACHED;
        }
    }

    n = 1;
    for (uint16_t u = 1; u <= end; u++)
        map[u] = (mark[u] & MARK_REACHED) ? n++ : 0;
    for (uint32_t i = 0; i < w->picked_count; i++)
        w->picked[i].yes = map[w->picked[i].yes];
    for (uint16_t u = 1; u <= end; u++) {
        if (!map[u])
            continue;
        cond_insn *s = &made[map[u]];
        *s           = made[u];
        if (s->op == EDIT_END)
            continue;
        s->no = map[s->no];
        if (s->op < COND_ACTS) {
            s->yes = map[s->yes];
            if (has_gone(s->op))
                s->gone = map[s->gone];
        }
    }
    return n;
}

/* A field compared with one value, then if it is not that with another,
 * and another: four of them or more are made one step (cond_among). The
 * first test of the row becomes that step where it stands, and a copy of it
 * past the end of the steps keeps its value for the lookup. *len is the
 * steps, and *words the words in w->words, before and after. */
static bool rows(edit_work *w, uint32_t *len, uint32_t *words)
{
    static constexpr uint32_t ROW_MIN = 4;

    const uint32_t steps = *len;
    uint16_t      *seen  = w->map;
    memset(seen, 0, (size_t)steps * sizeof(*seen));

    for (uint32_t u = 1; u < steps; u++) {
        if (w->prog[u].op != COND_FIELD_IS || seen[u])
            continue;
        uint32_t count = 0;
        for (uint32_t v = u;
             w->prog[v].op == COND_FIELD_IS && w->prog[v].n == w->prog[u].n && !seen[v];
             v = w->prog[v].no) {
            seen[v] = 1;
            count++;
        }
        uint32_t slots = cond_among_slots(count);
        if (count < ROW_MIN || *words + slots + count > COND_NO_KEY || *len + 1 > STEPS_MAX)
            continue;
        if (!steps_room(w, *len + 1) || !words_room(w, *words + slots + count))
            return false;

        cond_insn *prog    = w->prog;
        uint16_t  *members = w->words + *words + slots;
        uint16_t   copy    = (uint16_t)(*len)++;
        prog[copy]         = prog[u];
        members[0]         = copy;
        uint32_t last      = u;
        for (uint32_t i = 1; i < count; i++) {
            last       = prog[last].no;
            members[i] = (uint16_t)last;
        }
        cond_among_fill(prog, members, count, w->words + *words, slots);
        prog[u].op  = COND_FIELD_AMONG;
        prog[u].no  = prog[last].no;
        prog[u].yes = (uint16_t)*words;
        prog[u].len = slots - 1;
        prog[u].arg = nullptr;
        *words += slots;
    }
    return true;
}

/* ---------------------------------------------------------------- picks --
 *
 * A routing table of many rules is, for most of them, a field or the
 * message compared with some text: a rule a tenant, a rule a logger, a rule
 * a path's beginning, a rule a phrase in the message -- and whatever else
 * the rule tests beside that. A record is not put to such rules one after
 * another. A step before a row of them, EDIT_PICK, looks the record's
 * values up among the texts the rules name and goes to the first rule in
 * the table's order that the record can be of -- to where the rule's tests
 * begin, and from their failing on to the next such step -- or past the row
 * when there is none. Rules for different fields are in one row: the first
 * of them all is where the record goes.
 *
 * What a rule is found by is something a record must have to be the
 * rule's: a field's whole value, its beginning, its end, or a piece of text
 * that it holds (and the message's likewise). The first two are tests as
 * they stand, and a rule found by one has that test marked: no record comes
 * to it that fails it, and shorten() makes of it what it makes of any test
 * whose answer is known. The others are what a pattern of text between
 * stars says of its subject -- how it begins, how it ends, the longest of
 * the pieces between -- and the pattern is still put to the record the
 * step sends. Of the things a rule could be found by it is found by the
 * one whose kind the table names the most texts for, which tells its rules
 * apart best.
 *
 * A kind is a key and how its value is compared: whole, by how it begins,
 * by how it ends, or for a piece it holds. The rules of a kind are in a
 * table of slots by their text, and a record's value is looked up there
 * once, when the record first comes to a step that could send it to a rule
 * of the kind: a record the first row takes is never asked what a later
 * row's rules are found by. The beginnings the rules of a field are for are
 * of any lengths, and one reading of the value finds those it has: what a
 * slot is picked by is made of the value's bytes, eight at a time, as the
 * reading goes on, and a slot is asked for at each length some rule's
 * beginning has, shortest first. Its ends likewise, read from the end. For
 * a piece held the subject is read once, a place at a time, for some bytes
 * of every rule's piece at once -- as many bytes as the shortest piece has,
 * to GRAM_MAX, and of each piece those that the fewest other pieces have,
 * so that "connection refused" and "connection reset" are not both found
 * by "connecti". Most places of a subject are no piece's, and a bit says
 * so before a slot is asked for: GRAM_BITS of them a slot, one set for the
 * bytes of each rule, by chance, so that a place whose bit is not set is
 * no rule's and one whose bit is set is looked up.
 *
 * What a record is at is kept as it goes: the rules its values were found
 * to be of, each the first of those of one text that it has not passed,
 * PICK_CURSORS of them at most. A step that finds a rule moves each on past
 * itself and takes the first of them all, having looked up the kinds whose
 * first rule comes before that one: the kinds are in the order of their
 * first rules. A value of more texts than a kind has room for -- a message
 * that holds more pieces than PICK_HITS, a path under more paths than are
 * kept -- is put to every rule of the kind in its turn, and asked there for
 * the rule's text: a rule found by all that its test says has no test left
 * of its own.
 *
 * PICK_KINDS kinds are kept; a rule that would need a kind beyond them is
 * tried in its turn, as a rule is that can be found by nothing, and the
 * rules of a row of fewer than PICK_MIN. Reading a subject for pieces pays
 * from PICK_HELD_MIN rules on.
 *
 * While the steps are laid out the step before every rule of a routing
 * table is an EDIT_PICK, to be made one here or nothing: a test of the
 * stream and severity that every record passes, which is no step once the
 * program is shortened.
 */

static constexpr uint32_t PICK_KINDS    = 64;
static constexpr uint32_t PICK_CURSORS  = 64; /* no fewer than PICK_KINDS: a kind has one */
static constexpr uint32_t PICK_HITS     = 8;
static constexpr uint32_t PICK_MIN      = 4;
static constexpr uint32_t PICK_HELD_MIN = 8;
static constexpr uint32_t PICK_TESTS    = 4; /* things one rule can be found by */
static constexpr uint32_t GRAM_MIN      = 3;
static constexpr uint32_t GRAM_MAX      = 8;
/* The places of a piece that it can be found by the bytes at, and the
 * counts kept, at most, of how many pieces have some bytes. */
static constexpr uint32_t GRAM_PLACES = 24;
static constexpr uint32_t GRAM_COUNTS = 1u << 14;
/* The bits a slot of a kind of pieces held, and so sixteen and more a
 * rule: a place that is no rule's has its bit set one time in sixteen. */
static constexpr uint32_t GRAM_BITS = 8;

/* A rule as the EDIT_PICK steps find it is laid out as edit.h says. While
 * the program is made its `gone` is, in turn, the step it is come to at
 * and the kind it is of. */

typedef struct {
    uint16_t key;  /* THE_MESSAGE: the message */
    uint16_t len;  /* of the shortest piece held, to GRAM_MAX */
    uint8_t  how;
    uint32_t rules;
    uint64_t seen; /* the texts the rules name, a bit each by chance */
} pick_kind;

typedef struct {
    pick_kind kind[PICK_KINDS];
    uint32_t  count;
} pick_kinds;

/* The kind of a text of `len` bytes compared so, added when there is none
 * and room for one. */
static pick_kind *kind_of(pick_kinds *ks, uint16_t key, uint8_t how, uint32_t len, bool add)
{
    const uint16_t bytes = how == PICK_HOLDS ? (uint16_t)(len < GRAM_MAX ? len : GRAM_MAX) : 0;
    for (uint32_t i = 0; i < ks->count; i++) {
        pick_kind *k = &ks->kind[i];
        if (k->key != key || k->how != how)
            continue;
        if (add && bytes < k->len)
            k->len = bytes;
        return k;
    }
    if (!add || ks->count == PICK_KINDS)
        return nullptr;
    ks->kind[ks->count] = (pick_kind){ .key = key, .how = how, .len = bytes };
    return &ks->kind[ks->count++];
}

/* Something a rule can be found by: the text, how a record's value is
 * compared with it, the test that says so, and whether the test says no
 * more than that. */
typedef struct {
    const char *bytes;
    uint32_t    len;
    uint16_t    test;
    uint16_t    key;
    uint8_t     how;
    bool        sure;
} pick_by;

/* The first `w` bytes at `s`, eight at most, of the `left` there are, as a
 * number: the same for the same bytes wherever they are read. */
[[gnu::always_inline]] static inline uint64_t gram_at(const char *s, size_t left, unsigned w)
{
    uint64_t g = 0;
    if (left >= sizeof(g))
        memcpy(&g, s, sizeof(g));
    else
        memcpy(&g, s, left);
    if (w >= sizeof(g))
        return g;
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return g & ~(UINT64_MAX >> (8 * w));
#else
    return g & ~(UINT64_MAX << (8 * w));
#endif
}

[[gnu::always_inline]] static inline unsigned gram_hash(uint64_t g)
{
    return (unsigned)((g * 0x9E3779B97F4A7C15u) >> 40);
}

/* The bit of the bytes that hash so, among those of `slots` slots. */
[[gnu::always_inline]] static inline unsigned gram_bit(unsigned hash, unsigned slots)
{
    return (hash >> 6) & (GRAM_BITS * slots - 1);
}

/* The `left` bytes that end at `end`, fewer than eight, as gram_at has
 * them from their first: read with the eight bytes that end there, where
 * `had` says there are that many. */
[[gnu::always_inline]] static inline uint64_t tail_at(const char *end, size_t had, unsigned left)
{
    if (!left)
        return 0;
    if (had < sizeof(uint64_t))
        return gram_at(end - left, left, left);
    uint64_t g;
    memcpy(&g, end - sizeof(g), sizeof(g));
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return g << (8 * (sizeof(g) - left));
#else
    return g >> (8 * (sizeof(g) - left));
#endif
}

/* What the slot of a beginning is picked by is made as the bytes are read:
 * of the whole eights of them, one after another from SIZED_SEED, and then
 * of the bytes left, fewer than eight, as gram_at has them. An end's is
 * made from its end: of the eights before it, last first, and then of the
 * bytes it begins with. So a value's beginnings of every length, and its
 * ends, are had in one reading of it. */
static constexpr uint64_t SIZED_SEED = 0x9E3779B97F4A7C15u;

[[gnu::always_inline]] static inline uint64_t eight_at(const char *s)
{
    uint64_t g;
    memcpy(&g, s, sizeof(g));
    return g;
}

[[gnu::always_inline]] static inline uint64_t sized_more(uint64_t state, uint64_t eight)
{
    return (state ^ eight) * 0xFF51AFD7ED558CCDu;
}

[[gnu::always_inline]] static inline unsigned sized_hash(uint64_t state, uint64_t tail)
{
    return (unsigned)(((state ^ tail) * 0x9E3779B97F4A7C15u) >> 40);
}

/* That, of the `len` bytes at `text`. */
static unsigned sized_hash_of(const char *text, uint32_t len, bool ends)
{
    uint64_t state = SIZED_SEED;
    uint32_t done  = 0;
    for (; done + 8 <= len; done += 8)
        state = sized_more(state, eight_at(ends ? text + len - done - 8 : text + done));
    const uint32_t left = len - done;
    return sized_hash(state, gram_at(ends ? text : text + done, left, left));
}

/* Where, among `mask` + 1 counts, the pieces that have the `w` bytes at
 * `s` for the key are counted: by chance, so that a count is that or more. */
static uint32_t gram_count_at(uint16_t key, const char *s, unsigned w, uint32_t mask)
{
    return (gram_hash(gram_at(s, w, w)) ^ key * 0x9E5u) & mask;
}

/* The place in the piece `f` of the `w` bytes the fewest pieces have. */
static uint32_t gram_rarest(const pick_by *f, unsigned w, const uint16_t *counts, uint32_t mask)
{
    uint32_t best = 0;
    for (uint32_t o = 1; o + w <= f->len && o < GRAM_PLACES; o++)
        if (counts[gram_count_at(f->key, f->bytes + o, w, mask)] <
            counts[gram_count_at(f->key, f->bytes + best, w, mask)])
            best = o;
    return best;
}

/* Where the rule ends whose tests begin behind the step at `slot`: its
 * EDIT_TAKE. */
static uint32_t rule_end(const cond_insn *prog, uint32_t slot)
{
    uint32_t take = slot + 1;
    while (prog[take].op != EDIT_TAKE)
        take++;
    return take;
}

/* What the rule at [from, take) can be found by, PICK_TESTS things at
 * most: from each test a record must pass to come to the rule's end that
 * has nothing before it but tests that are the same. */
static uint32_t pick_tests(const cond_insn *prog, uint32_t from, uint32_t take, pick_by *by)
{
    const uint16_t past = (uint16_t)(take + 1);
    uint32_t       n    = 0;
    for (uint32_t u = from; u < take && n < PICK_TESTS;) {
        const cond_insn *s       = &prog[u];
        const uint16_t   ways[3] = { s->yes, s->no, has_gone(s->op) ? s->gone : past };
        uint16_t         on      = 0;
        bool             one     = true;
        for (unsigned i = 0; i < 3; i++) {
            if (ways[i] == past)
                continue;
            one = one && (!on || ways[i] == on);
            on  = ways[i];
        }
        if (!on || !one)
            break;
        u = on;
        if (s->yes != on || s->no != past || ways[2] != past)
            continue;
        const uint16_t test = (uint16_t)(s - prog), key = key_of(s);
        switch (s->op) {
        case COND_FIELD_IS:
        case COND_MSG_IS:
            by[n++] = (pick_by){ s->arg, s->len, test, key, PICK_WHOLE, true };
            break;
        case COND_FIELD_BEGINS:
        case COND_MSG_BEGINS:
            if (s->len && s->len <= PICK_LEN_MAX)
                by[n++] = (pick_by){ s->arg, s->len, test, key, PICK_BEGINS, true };
            break;
        case COND_FIELD_GLOB:
        case COND_MSG_GLOB: {
            const glob_plan *g = s->arg;
            if (g->kind != GLOB_PLAN_PIECES)
                break;
            if (g->head_len && g->head_len <= PICK_LEN_MAX)
                by[n++] = (pick_by){ g->head, g->head_len, test, key, PICK_BEGINS, false };
            if (n < PICK_TESTS && g->tail_len && g->tail_len <= PICK_LEN_MAX)
                by[n++] = (pick_by){ g->tail, g->tail_len, test, key, PICK_ENDS, false };
            const glob_piece *longest = nullptr;
            for (uint16_t i = 0; i < g->mid_count; i++)
                if (!longest || g->mid[i].len > longest->len)
                    longest = &g->mid[i];
            if (n < PICK_TESTS && longest && longest->len >= GRAM_MIN)
                by[n++] = (pick_by){ longest->s, longest->len, test, key, PICK_HOLDS, false };
            break;
        }
        default:
            break;
        }
    }
    return n;
}

/* Makes the step before each rule of a routing program what it is, and
 * marks the tests the rules are found by; w->picked is those rules. The
 * steps are settled, the last of the `len` the end. False when memory
 * could not be had. */
static bool picks(edit_work *w, uint32_t len)
{
    cond_insn     *prog = w->prog;
    const uint32_t end  = len - 1;
    pick_by        by[PICK_TESTS];
    pick_kinds     ks;
    ks.count = 0;

    /* The texts the table names, by kind. */
    for (uint32_t slot = 1, take; slot < end; slot = take + 1) {
        take       = rule_end(prog, slot);
        uint32_t n = pick_tests(prog, slot + 1, take, by);
        for (uint32_t i = 0; i < n; i++) {
            pick_kind *k = kind_of(&ks, by[i].key, by[i].how, by[i].len, true);
            if (!k)
                continue;
            k->rules++;
            k->seen |= (uint64_t)1 << ((by[i].len ? cond_hash(by[i].bytes, by[i].len) : 0) & 63);
        }
    }

    /* What each rule is found by, in `yes` of the step before it: its
     * place among the things the rule can be found by, from 1, or 0; and
     * in `n` the kind that is. */
    uint32_t held = 0;
    for (uint32_t slot = 1, take; slot < end; slot = take + 1) {
        take          = rule_end(prog, slot);
        uint32_t n    = pick_tests(prog, slot + 1, take, by);
        uint16_t best = 0, kind = 0;
        int      most = 0;
        for (uint32_t i = 0; i < n; i++) {
            const pick_kind *k = kind_of(&ks, by[i].key, by[i].how, by[i].len, false);
            if (!k || (k->how == PICK_HOLDS && k->rules < PICK_HELD_MIN))
                continue;
            int texts = __builtin_popcountll(k->seen);
            if (texts > most) {
                most = texts;
                best = (uint16_t)(i + 1);
                kind = (uint16_t)(k - ks.kind);
            }
        }
        prog[slot].yes = best;
        prog[slot].n   = kind;
        held += best && by[best - 1].how == PICK_HOLDS;
    }

    /* A row of fewer than PICK_MIN is tried in its turn. */
    for (uint32_t slot = 1, first = 0, count = 0;; slot = rule_end(prog, slot) + 1) {
        if (slot < end && prog[slot].yes) {
            if (!count++)
                first = slot;
            continue;
        }
        for (uint32_t s = first; count && count < PICK_MIN; s = rule_end(prog, s) + 1) {
            if (s == slot)
                break;
            prog[s].yes = 0;
        }
        count = 0;
        if (slot >= end)
            break;
    }

    /* How many of the pieces held that rules are found by have the bytes
     * at each of their places, counted in the words, which nothing is in
     * yet. */
    uint32_t counts = 256;
    while (counts < 2 * GRAM_PLACES * held && counts < GRAM_COUNTS)
        counts *= 2;
    if (held) {
        if (!words_room(w, counts))
            return false;
        memset(w->words, 0, (size_t)counts * sizeof(*w->words));
    }
    for (uint32_t slot = 1, take; held && slot < end; slot = take + 1) {
        take = rule_end(prog, slot);
        if (!prog[slot].yes)
            continue;
        (void)pick_tests(prog, slot + 1, take, by);
        const pick_by *f = &by[prog[slot].yes - 1];
        if (f->how != PICK_HOLDS)
            continue;
        const unsigned bytes = ks.kind[prog[slot].n].len;
        for (uint32_t o = 0; o + bytes <= f->len && o < GRAM_PLACES; o++) {
            uint16_t *c = &w->words[gram_count_at(f->key, f->bytes + o, bytes, counts - 1)];
            if (*c < UINT16_MAX)
                (*c)++;
        }
    }

    /* Where a row ends: at the next rule that is tried in its turn. */
    uint16_t past = (uint16_t)end;
    for (uint32_t u = end - 1; u >= 1; u--) {
        if (prog[u].op != EDIT_PICK)
            continue;
        prog[u].no = past;
        if (!prog[u].yes)
            past = (uint16_t)u;
    }

    /* A record comes to a rule that is found from a step that finds it:
     * the one before the row, and the one after a rule of the row that a
     * record sent to it can fail. A rule that is one test, and found by
     * all that test says, takes every record that comes to it. */
    bool found = false, fails = false;
    for (uint32_t slot = 1, take; slot < end; slot = take + 1) {
        take                = rule_end(prog, slot);
        cond_insn     *p    = &prog[slot];
        const uint16_t pick = p->yes, kind = p->n;
        if (pick && (!found || fails))
            *p = (cond_insn){ .op = EDIT_PICK, .no = p->no };
        else
            *p = (cond_insn){ .op  = COND_BITS,
                              .n   = 0xFFFF,
                              .yes = (uint16_t)(slot + 1),
                              .no  = (uint16_t)(slot + 1) };
        found = pick != 0;
        if (!found)
            continue;
        (void)pick_tests(prog, slot + 1, take, by);
        const pick_by *f = &by[pick - 1];
        fails            = take - slot > 2 || !f->sure;
        cond_insn *q = roomy(w->picked, &w->picked_room, w->picked_count + 1, sizeof(*q));
        if (!q)
            return false;
        w->picked = q;
        if (f->sure)
            prog[f->test].flags |= EDIT_F_INDEX;
        /* Of a piece held, the bytes it is found by. */
        const char *text  = f->bytes;
        uint32_t    bytes = f->len;
        if (f->how == PICK_HOLDS) {
            bytes = ks.kind[kind].len;
            text += gram_rarest(f, bytes, w->words, counts - 1);
        }
        const bool msg               = f->key == THE_MESSAGE;
        w->picked[w->picked_count++] = (cond_insn){
            .op    = msg ? COND_MSG_IS : COND_FIELD_IS,
            .flags = f->how,
            .n     = msg ? 0 : f->key,
            .yes   = (uint16_t)(slot + 1),
            .len   = bytes,
            .arg   = text,
        };
    }
    return true;
}

/* The rules the EDIT_PICK steps go to are put behind the steps, as the
 * values of a COND_FIELD_AMONG are, and what they are found by in the
 * words: PICK_WORDS for each kind, in the order of the kinds' first rules;
 * then, for each kind of beginnings or ends, the lengths they have; and
 * then each kind's slots, with the bits of a kind of pieces held behind
 * them. A slot is the place among the steps of the first rule found by a
 * text. Every EDIT_PICK is told where the kinds are, in
 * `yes`, and how many, in `n`. *len is the steps and *words the words,
 * before and after. */
static bool pick_tables(edit_work *w, uint32_t *len, uint32_t *words)
{
    const uint32_t steps = *len;
    bool           any   = false;
    uint32_t       live  = 0;
    for (uint32_t u = 1; u < steps; u++)
        any |= w->prog[u].op == EDIT_PICK;
    if (!any)
        return true;
    for (uint32_t i = 0; i < w->picked_count; i++)
        live += w->picked[i].yes != 0;
    if (steps + live > STEPS_MAX || !steps_room(w, steps + live))
        return false;
    cond_insn *prog = w->prog;

    /* The rules, each told its kind in `gone`, and the kinds counted: a
     * kind is come to when its first rule is, so they are in the order of
     * those. */
    pick_kinds ks;
    ks.count       = 0;
    uint32_t sized = 0;
    for (uint32_t i = 0; i < w->picked_count; i++) {
        if (!w->picked[i].yes)
            continue;
        cond_insn *m = &prog[(*len)++];
        *m           = w->picked[i];
        pick_kind *k =
            kind_of(&ks, m->op == COND_MSG_IS ? THE_MESSAGE : m->n, m->flags, m->len, true);
        if (!k)
            return false;
        k->rules++;
        m->gone = (uint16_t)(k - ks.kind);
        sized += m->flags == PICK_BEGINS || m->flags == PICK_ENDS;
    }

    /* The rules of each kind one after another: last rule first, a rule
     * is put before those of its kind that are there. */
    uint16_t first[PICK_KINDS] = { 0 }, high[PICK_KINDS] = { 0 };
    for (uint32_t u = *len; u-- > steps;) {
        cond_insn     *m = &prog[u];
        const uint32_t d = m->gone;
        if (!first[d])
            high[d] = m->yes;
        m->more  = first[d];
        first[d] = (uint16_t)u;
    }

    /* The lengths the beginnings of a kind have, or its ends, shortest
     * first: no more of them than there are such rules. */
    uint32_t at = *words + PICK_WORDS * ks.count, lens_at[PICK_KINDS], lens[PICK_KINDS];
    if (!words_room(w, at + sized))
        return false;
    for (uint32_t d = 0; d < ks.count; d++) {
        lens_at[d] = at;
        lens[d]    = 0;
        if (ks.kind[d].how != PICK_BEGINS && ks.kind[d].how != PICK_ENDS)
            continue;
        uint16_t *list = w->words + at;
        uint32_t  n    = 0;
        for (uint16_t m = first[d]; m; m = prog[m].more) {
            const uint16_t l = (uint16_t)prog[m].len;
            uint32_t       i = 0;
            while (i < n && list[i] < l)
                i++;
            if (i < n && list[i] == l)
                continue;
            memmove(&list[i + 1], &list[i], (n - i) * sizeof(*list));
            list[i] = l;
            n++;
        }
        lens[d] = n;
        at += n;
    }

    /* And its slots. A subject is read a place at a time for the pieces
     * it holds, and most places are no piece's: slots enough that such a
     * place is told by the one slot it picks. */
    const uint32_t slots_from = at;
    uint32_t       slots_at[PICK_KINDS], masks[PICK_KINDS];
    for (uint32_t d = 0; d < ks.count; d++) {
        const pick_kind *k = &ks.kind[d];
        slots_at[d]        = at;
        masks[d]           = cond_among_slots(k->how == PICK_HOLDS ? 2 * k->rules : k->rules) - 1;
        at += masks[d] + 1;
        if (k->how == PICK_HOLDS) {
            lens_at[d] = at;
            at += GRAM_BITS * (masks[d] + 1) / 16;
        }
    }
    if (at > COND_NO_KEY || !words_room(w, at))
        return false;
    memset(w->words + slots_from, 0, (size_t)(at - slots_from) * sizeof(*w->words));

    /* Last rule first again: a rule is put before those of its text that
     * are there. */
    for (uint32_t u = *len; u-- > steps;) {
        cond_insn       *m     = &prog[u];
        const uint32_t   d     = m->gone;
        const pick_kind *k     = &ks.kind[d];
        uint16_t        *slots = w->words + slots_at[d];
        const bool       held  = k->how == PICK_HOLDS;
        const uint32_t   bytes = held ? k->len : m->len;
        unsigned         h;
        if (held) {
            h                  = gram_hash(gram_at(m->arg, bytes, bytes));
            const unsigned bit = gram_bit(h, masks[d] + 1);
            w->words[lens_at[d] + bit / 16] |= (uint16_t)(1u << bit % 16);
        } else if (k->how == PICK_WHOLE)
            h = bytes ? cond_hash(m->arg, bytes) : 0;
        else
            h = sized_hash_of(m->arg, bytes, k->how == PICK_ENDS);
        for (;; h++) {
            uint16_t        *slot = &slots[h & masks[d]];
            const cond_insn *o    = &prog[*slot];
            if (*slot && !((held || o->len == bytes) && mem_eq(o->arg, m->arg, bytes)))
                continue;
            m->no = *slot;
            *slot = (uint16_t)u;
            break;
        }
    }
    bool one = ks.count && ks.kind[0].key != THE_MESSAGE;
    for (uint32_t d = 0; d < ks.count; d++) {
        const pick_kind *k    = &ks.kind[d];
        uint16_t        *kind = w->words + *words + PICK_WORDS * d;
        const bool       held = k->how == PICK_HOLDS;
        kind[PICK_W_KEY]      = k->key;
        kind[PICK_W_HOW]      = (uint16_t)((uint32_t)k->how << 14 | (held ? k->len : lens[d]));
        kind[PICK_W_MASK]     = (uint16_t)masks[d];
        kind[PICK_W_SLOTS]    = (uint16_t)slots_at[d];
        kind[PICK_W_FIRST]    = first[d];
        kind[PICK_W_LOW]      = prog[first[d]].yes;
        kind[PICK_W_HIGH]     = high[d];
        kind[PICK_W_LENS]     = (uint16_t)lens_at[d];
        one                   = one && k->key == ks.kind[0].key;
    }
    /* One field asked about is looked for alone first, as the first field
     * of any program is. */
    for (uint32_t u = 1; u < steps; u++) {
        if (prog[u].op != EDIT_PICK)
            continue;
        prog[u].yes = (uint16_t)*words;
        prog[u].n   = (uint16_t)ks.count;
        if (one)
            prog[u].flags |= EDIT_F_FIRST;
    }
    *words = at;
    return true;
}

/* -------------------------------------------------------------- program -- */

static bool pattern_takes(const cond_insn *pats, uint32_t pat_count, const cond_insn *key)
{
    for (uint32_t d = 0; d < pat_count; d++)
        if (glob_plan_match(pats[d].arg, key->key, key->n))
            return true;
    return false;
}

/* What the rules remove from every record of the file is not a step: the
 * pass that finds a record's fields leaves those out. A removal is that
 * when its rule is for every record and no step before it asks about the
 * field or changes it -- the field can as well go first. The keys are
 * marked for it, the patterns put at w->pats, and the steps to be passed
 * over. Returns how many patterns, or UINT32_MAX when memory could not be
 * had. */
static uint32_t hoist(edit_work *w, uint32_t len, cond_insn *keys, uint16_t key_count)
{
    uint32_t pats = 0;

    for (uint32_t i = 1; i + 1 < len; i++) {
        cond_insn *s = &w->prog[i];
        switch (s->op) {
        case EDIT_REMOVE:
            if ((s->flags & EDIT_F_ALWAYS) && !(keys[s->n].flags & EDIT_K_ASKED)) {
                keys[s->n].flags |= EDIT_K_DROP | EDIT_K_NAMED;
                s->flags |= EDIT_F_SKIP;
            } else {
                keys[s->n].flags |= EDIT_K_ASKED;
            }
            break;
        case EDIT_REMOVE_GLOB: {
            bool first = s->flags & EDIT_F_ALWAYS;
            for (uint16_t key = 0; key < key_count && first; key++)
                first = !(keys[key].flags & EDIT_K_ASKED) ||
                        !glob_plan_match(s->arg, keys[key].key, keys[key].n);
            if (!first) {
                for (uint16_t key = 0; key < key_count; key++)
                    if (glob_plan_match(s->arg, keys[key].key, keys[key].n))
                        keys[key].flags |= EDIT_K_ASKED;
                break;
            }
            cond_insn *q = roomy(w->pats, &w->pats_room, pats + 1, sizeof(*q));
            if (!q)
                return UINT32_MAX;
            w->pats            = q;
            const glob_plan *g = s->arg;
            w->pats[pats]      = (cond_insn){ .op = EDIT_REMOVE_GLOB, .arg = g };
            if (g->kind == GLOB_PLAN_BEGINS && g->head_len <= COND_KEY_BYTES_MAX) {
                w->pats[pats].flags = EDIT_P_BEGINS;
                w->pats[pats].n     = (uint16_t)g->head_len;
                w->pats[pats].key   = g->head;
            }
            pats++;
            s->flags |= EDIT_F_SKIP;
            break;
        }
        case EDIT_RENAME:
            keys[s->n].flags |= EDIT_K_ASKED;
            keys[s->yes].flags |= EDIT_K_ASKED | EDIT_K_WRITTEN;
            break;
        case EDIT_SET:
            keys[s->n].flags |= EDIT_K_ASKED | EDIT_K_WRITTEN;
            break;
        default:
            if (cond_asks_fields(s->op))
                keys[s->n].flags |= EDIT_K_ASKED;
            break;
        }
    }
    return pats;
}

/* The keys are given the numbers the program has them by, and the steps
 * told them: first the keys that go from every record, which the pass
 * knows by their being first; then those the steps remove; then the rest,
 * as the steps come to them.
 *
 * A field removed after a field removed, with no way to the second but from
 * the first -- a rule's list of names, or a rule after a rule under one
 * condition -- is one step for as long as the keys' numbers follow one
 * another (EDIT_REMOVE_KEYS): a record that has none of those fields, which
 * is most records, is then past eight of them in one comparison. The keys
 * are numbered here so that they do follow one another, where no step
 * before has numbered them otherwise.
 *
 * `order` is given the keys in the order of their numbers, `*named` how
 * many of them go from every record, `*len` the steps there are before and
 * after. Returns how many keys are numbered. */
static uint16_t numbered(edit_work *w, uint32_t *len, const cond_keys *ck, uint16_t *order,
                         uint16_t *named)
{
    static constexpr uint8_t SEEN = 0x40;
    static constexpr uint8_t DEAD = 0x80;
    static constexpr uint8_t WAYS = 0x03;

    cond_insn *prog  = w->prog;
    uint16_t  *num   = order + ck->count;
    uint8_t   *into  = w->mark;
    uint16_t   count = 0;
    uint32_t   steps = *len;

    for (uint16_t k = 0; k < ck->count; k++)
        num[k] = COND_NO_KEY;
#define NUMBER(k) \
    ((uint16_t)(num[k] != COND_NO_KEY ? num[k] : (order[count] = (k), num[k] = count++)))
#define WAY_TO(v)                  \
    do {                           \
        if ((into[v] & WAYS) < 2u) \
            into[v]++;             \
    } while (0)

    for (uint16_t k = 0; k < ck->count; k++)
        if (ck->keys[k].flags & EDIT_K_NAMED)
            (void)NUMBER(k);
    *named = count;

    /* How many ways there are to each step: one, or more. */
    memset(into, 0, steps);
    into[1] = 1;
    for (uint32_t u = 1; u < steps; u++) {
        const cond_insn *s = &prog[u];
        if (s->op == EDIT_END)
            continue;
        WAY_TO(s->no);
        if (s->op < COND_ACTS) {
            WAY_TO(s->yes);
            if (has_gone(s->op))
                WAY_TO(s->gone);
        }
    }

    /* The removals, and those that follow one another as one step. */
    for (uint32_t u = 1; u < steps; u++) {
        cond_insn *s = &prog[u];
        if (s->op != EDIT_REMOVE || (into[u] & (SEEN | DEAD)))
            continue;
        const uint16_t first = NUMBER(s->n);
        uint32_t       keys  = 1, next = s->no;
        for (;; keys++) {
            const cond_insn *t = &prog[next];
            if (t->op != EDIT_REMOVE || into[next] != 1 || keys == COND_KEYS_MAX)
                break;
            /* The next number, which a key that has none yet is given only
             * when it is the next there is. */
            if (num[t->n] == COND_NO_KEY ? count != first + keys : num[t->n] != first + keys)
                break;
            (void)NUMBER(t->n);
            into[next] |= DEAD;
            next = t->no;
        }
        into[u] |= SEEN;
        s->n = first;
        if (keys > 1) {
            s->op  = EDIT_REMOVE_KEYS;
            s->len = keys;
            s->no  = (uint16_t)next;
        }
    }

    /* The rest of the keys, and the steps that are left. */
    uint16_t *map = w->map;
    uint16_t  n   = 1;
    map[0]        = 0;
    for (uint32_t u = 1; u < steps; u++)
        map[u] = (into[u] & DEAD) ? 0 : n++;
    for (uint32_t u = 1; u < steps; u++) {
        if (into[u] & DEAD)
            continue;
        cond_insn *s = &prog[map[u]];
        *s           = prog[u];
        if (s->op == EDIT_END)
            continue;
        s->no = map[s->no];
        if (s->op < COND_ACTS) {
            s->yes = map[s->yes];
            if (has_gone(s->op))
                s->gone = map[s->gone];
            if (cond_asks_fields(s->op))
                s->n = NUMBER(s->n);
        } else if (s->op == EDIT_RENAME) {
            const uint16_t from = NUMBER(s->n);
            s->n                = from;
            s->yes              = NUMBER(s->yes);
        } else if (s->op == EDIT_SET) {
            s->n = NUMBER(s->n);
        }
    }
    /* A rule an EDIT_PICK goes to is found by a field no step may ask
     * about any more. Its steps are where they were: only removals are
     * made one step here, and a routing table has none. */
    for (uint32_t i = 0; i < w->picked_count; i++) {
        cond_insn *m = &w->picked[i];
        if (m->yes && cond_asks_fields(m->op))
            m->n = NUMBER(m->n);
    }
#undef NUMBER
#undef WAY_TO
    *len = n;
    return count;
}

/* The bytes a key one of the patterns takes can begin with, a bit each by
 * the byte's low six bits: all of them where a pattern does not say. */
static uint64_t firsts_of(const cond_insn *pats, uint32_t pat_count)
{
    uint64_t firsts = 0;
    for (uint32_t d = 0; d < pat_count; d++) {
        int c = glob_plan_first(pats[d].arg);
        if (c < 0)
            return UINT64_MAX;
        firsts |= (uint64_t)1 << (c & 63);
    }
    return firsts;
}

/* The steps looked at in marking the tests a field is looked for alone at:
 * more than these and the test is not marked, which costs a record nothing
 * it did not cost before. */
static constexpr uint32_t FIRST_STEPS = 32;

typedef struct {
    cond_insn *prog;
    uint16_t   seen[FIRST_STEPS];
    uint32_t   count;
} looking;

/* Whether the step was looked at before, or no more are. */
static bool looked_at(looking *l, uint32_t u)
{
    for (uint32_t i = 0; i < l->count; i++)
        if (l->seen[i] == u)
            return true;
    if (l->count == FIRST_STEPS)
        return true;
    l->seen[l->count++] = (uint16_t)u;
    return false;
}

/* Whether a record can come from the step `u` to the end -- or to a rule
 * that takes it, which is one -- with nothing asked of it on the way but
 * its stream, its severity, its message and its field under `key`, and
 * nothing done to it but its severity set. The values of a
 * COND_FIELD_AMONG are not followed: a value that is none of them is. */
static bool ends_on(looking *l, uint32_t u, unsigned key)
{
    const cond_insn *s = &l->prog[u];
    if (s->op == EDIT_END || s->op == EDIT_TAKE)
        return true;
    if (s->op == EDIT_SEVERITY)
        return !looked_at(l, u) && ends_on(l, s->no, key);
    if (s->op >= COND_ACTS || (cond_asks_fields(s->op) && s->n != key) || looked_at(l, u))
        return false;
    if (s->op != COND_FIELD_AMONG && ends_on(l, s->yes, key))
        return true;
    return ends_on(l, s->no, key) || (has_gone(s->op) && ends_on(l, s->gone, key));
}

/* The tests of a field a record can come to first, from `u` on, are marked
 * where the field's own tests can end the program. A severity set on the
 * way is set before any field is looked for (run()). */
static void first_marked(looking *l, uint32_t u)
{
    cond_insn *s = &l->prog[u];
    if (s->op == EDIT_SEVERITY) {
        if (!looked_at(l, u))
            first_marked(l, s->no);
        return;
    }
    if (s->op >= COND_ACTS)
        return;
    if (cond_asks_fields(s->op)) {
        looking from = { .prog = l->prog };
        if (ends_on(&from, u, s->n))
            s->flags |= EDIT_F_FIRST;
        return;
    }
    if (looked_at(l, u))
        return;
    first_marked(l, s->yes);
    first_marked(l, s->no);
}

/* The pod cache as the making of a program asks it: through here, so that
 * a program made without asking is known to be one. */
typedef struct {
    const pod_meta *of;
    bool            asked;
} asking;

static bool ask_known(void *ud, const pod_identity *id)
{
    asking *a = ud;
    a->asked  = true;
    return a->of->known(a->of->ud, id);
}

static const char *ask_label(void *ud, const pod_identity *id, const char *key)
{
    asking *a = ud;
    a->asked  = true;
    return a->of->label(a->of->ud, id, key);
}

static const char *ask_annotation(void *ud, const pod_identity *id, const char *key)
{
    asking *a = ud;
    a->asked  = true;
    return a->of->annotation(a->of->ud, id, key);
}

static const char *ask_owner(void *ud, const pod_identity *id)
{
    asking *a = ud;
    a->asked  = true;
    return a->of->owner(a->of->ud, id);
}

static bool ask_namespace_known(void *ud, const pod_identity *id)
{
    asking *a = ud;
    a->asked  = true;
    return a->of->namespace_known(a->of->ud, id);
}

static const char *ask_namespace_label(void *ud, const pod_identity *id, const char *key)
{
    asking *a = ud;
    a->asked  = true;
    return a->of->namespace_label(a->of->ud, id, key);
}

/* A program is made of one table or the other: the edit rules, each with
 * what it does to the fields; or the routing rules, each of which does one
 * thing, and takes the record. */
static uint16_t program(const edit_table *t, const route_table *routes, const pod_identity *id,
                        const pod_meta *meta, edit_work *w);

static uint16_t program_asking(const edit_table *t, const route_table *routes,
                               const pod_identity *id, const pod_meta *meta, edit_work *w)
{
    /* What the rules ask of a pod, and nothing else of a cache: a member it
     * does not have is one the program is not given either. */
    asking   a   = { .of = meta };
    pod_meta via = { .ud = &a };
    if (meta) {
        via.known           = meta->known ? ask_known : nullptr;
        via.label           = meta->label ? ask_label : nullptr;
        via.annotation      = meta->annotation ? ask_annotation : nullptr;
        via.owner           = meta->owner ? ask_owner : nullptr;
        via.namespace_known = meta->namespace_known ? ask_namespace_known : nullptr;
        via.namespace_label = meta->namespace_label ? ask_namespace_label : nullptr;
    }
    uint16_t n   = program(t, routes, id, meta ? &via : nullptr, w);
    w->asked_pod = a.asked;
    return n;
}

uint16_t edit_program(const edit_table *t, const pod_identity *id, const pod_meta *meta,
                      edit_work *w)
{
    return program_asking(t, nullptr, id, meta, w);
}

uint16_t route_program(const route_table *t, const pod_identity *id, const pod_meta *meta,
                       edit_work *w)
{
    return program_asking(nullptr, t, id, meta, w);
}

static uint16_t program(const edit_table *t, const route_table *routes, const pod_identity *id,
                        const pod_meta *meta, edit_work *w)
{
    cond_build     b;
    uint32_t       len   = 1;
    const uint32_t count = routes ? routes->count : t->count;

    /* The rules that can apply, a rule's tests and then what it does. A
     * rule of a routing table has a step before it: see picks(). */
    w->picked_count = 0;
    if (!steps_room(w, 3))
        return 0;
    for (uint32_t i = 0; i < count; i++) {
        /* What a rule of a routing table does: a list of the one act. */
        const cond_insn   take[1] = { { .op = EDIT_TAKE, .len = i } };
        const match_rule *m;
        const cond_match *cm;
        const cond_insn  *acts;
        uint16_t          act_count;
        if (routes) {
            m         = &routes->rules[i].match;
            cm        = routes->rules[i].record;
            acts      = take;
            act_count = 1;
            if (!cm)
                return 0;
        } else {
            m         = &t->rules[i].match;
            cm        = &t->rules[i].record;
            acts      = t->rules[i].acts;
            act_count = t->rules[i].act_count;
        }
        cond_build_reset(&b);
        cond_ref c = cond_rule(&b, m, cm, id, meta);
        if (b.full)
            return 0;
        if (c == COND_FALSE)
            continue;
        uint32_t need = len + b.count + act_count + 2;
        if (need > STEPS_MAX || !steps_room(w, need))
            return 0;

        uint16_t tests = (uint16_t)(len + (routes ? 1 : 0)), at = tests;
        if (c != COND_TRUE && cond_emit(&b, c, w->prog, &at) == COND_FALSE)
            continue;
        if (routes)
            w->prog[len] = (cond_insn){ .op = EDIT_PICK };
        const bool always = at == tests;
        for (uint16_t k = 0; k < act_count; k++, at++) {
            cond_insn *s = &w->prog[at];
            *s           = acts[k];
            s->no        = (uint16_t)(at + 1);
            if (always && (s->op == EDIT_REMOVE || s->op == EDIT_REMOVE_GLOB))
                s->flags = EDIT_F_ALWAYS;
        }
        cond_resolve(w->prog, tests, at, at);
        len = at;
        /* The first rule a record meets is its rule: behind one that every
         * record of the file meets there is nothing. */
        if (routes && always)
            break;
    }
    /* And a rule that took the record has nothing behind it either. */
    for (uint32_t i = 1; routes && i < len; i++)
        if (w->prog[i].op == EDIT_TAKE)
            w->prog[i].no = (uint16_t)len;
    w->prog[len++] = (cond_insn){ .op = EDIT_END };
    if (len == 2) {
        w->prog[0] = w->prog[1];
        return 1;
    }

    /* The keys numbered, and the steps made what is run. */
    cond_keys ck;
    cond_keys_reset(&ck, w->keys,
                    (uint16_t)(w->keys_room < COND_KEYS_MAX ? w->keys_room : COND_KEYS_MAX));
    for (uint32_t i = 1; i + 1 < len; i++) {
        cond_insn *s   = &w->prog[i];
        uint16_t   key = 0;
        if (s->op == EDIT_TAKE || s->op == EDIT_PICK || s->op == EDIT_SEVERITY)
            continue;
        if (s->op >= COND_ACTS ? s->op != EDIT_REMOVE_GLOB : cond_asks_fields(s->op)) {
            key = key_number(w, &ck, s->key, s->n);
            if (key == COND_NO_KEY)
                return 0;
        }
        if (s->op < COND_ACTS) {
            cond_settle(s, key);
            continue;
        }
        s->n    = key;
        s->len  = 0;
        s->gone = 0;
        s->more = 0;
        if (s->op == EDIT_RENAME) {
            const edit_text *to = s->arg;
            s->yes              = key_number(w, &ck, to->s, to->len);
            if (s->yes == COND_NO_KEY)
                return 0;
        }
    }

    if (routes && !picks(w, len))
        return 0;

    /* What goes from every record, and with that the keys no record has a
     * field under at any step. */
    uint32_t pats = hoist(w, len, ck.keys, ck.count);
    if (pats == UINT32_MAX)
        return 0;
    bool drops = pats != 0;
    for (uint16_t key = 0; key < ck.count; key++) {
        cond_insn *k = &ck.keys[key];
        if (pattern_takes(w->pats, pats, k))
            k->flags |= EDIT_K_DROP;
        if (!(k->flags & EDIT_K_DROP))
            continue;
        drops = true;
        if (!(k->flags & EDIT_K_WRITTEN))
            k->flags |= EDIT_K_NEVER;
    }

    /* What is settled before a step is not asked at it. */
    uint32_t cap = len + len / 4 + 16;
    if (cap > STEPS_MAX)
        cap = STEPS_MAX;
    if (!shorten_room(w, len, cap, (uint32_t)ck.count + 1))
        return 0;
    len = shorten(w, len, cap, ck.keys, ck.count);
    if ((len == 2 && !drops) || w->prog[1].op == EDIT_TAKE) {
        w->prog[0] = w->prog[1];
        return 1;
    }
    /* The keys that are still asked about are numbered, the removals that
     * follow one another made one step. */
    uint16_t *order = w->aux;
    uint16_t  named;
    uint16_t  keys  = numbered(w, &len, &ck, order, &named);
    uint32_t  slots = 0;
    if (!rows(w, &len, &slots) || !pick_tables(w, &len, &slots))
        return 0;

    /* The keys in a table of their own behind the steps; the patterns; the
     * words. */
    if (len + keys + pats > STEPS_MAX || !steps_room(w, len + keys + pats))
        return 0;
    cond_insn *prog = w->prog;
    cond_keys  fin;
    cond_keys_reset(&fin, &prog[len], keys);
    bool unfit = false;
    for (uint16_t key = 0; key < keys; key++)
        (void)cond_key(&fin, ck.keys[order[key]].key, ck.keys[order[key]].n, &unfit);
    for (uint16_t key = 0; key < fin.count; key++)
        if (key < named || pattern_takes(w->pats, pats, &fin.keys[key]))
            fin.keys[key].flags |= EDIT_K_DROP;

    /* A record that needs no pass for what goes from every one of them has
     * its first field looked for alone, where that can be all it is asked. */
    if (!drops) {
        looking from = { .prog = prog };
        first_marked(&from, 1);
    }

    uint32_t at    = len + fin.count;
    bool     plans = false;
    for (uint32_t d = 0; d < pats; d++) {
        plans |= !(w->pats[d].flags & EDIT_P_BEGINS);
        prog[at++] = w->pats[d];
    }

    /* The words: the slots of the value steps, what a pass holds at hand,
     * the lookup of the keys. */
    static constexpr uint32_t MASKS = 2 * sizeof(uint64_t) / sizeof(uint16_t);
    if (!words_room(w, slots + MASKS + cond_keys_words(&fin)))
        return 0;
    const uint64_t masks[2] = { cond_keys_lengths(&fin), firsts_of(w->pats, pats) };
    memcpy(w->words + slots, masks, sizeof(masks));
    uint32_t lengths = slots + MASKS;
    uint32_t words   = lengths + cond_keys_table(&fin, w->words + lengths);
    uint32_t bytes   = words * (uint32_t)sizeof(uint16_t);
    uint32_t tail    = (bytes + (uint32_t)sizeof(*prog) - 1) / (uint32_t)sizeof(*prog);
    if (at + tail > STEPS_MAX || !steps_room(w, at + tail))
        return 0;
    prog = w->prog;
    memset(&prog[at], 0, (size_t)tail * sizeof(*prog));
    memcpy(&prog[at], w->words, bytes);

    const uint32_t step = (uint32_t)sizeof(*prog), word = (uint32_t)sizeof(uint16_t);
    edit_head      h    = {
             .op         = EDIT_HEAD,
             .flags      = (uint8_t)((drops ? EDIT_H_DROPS : 0) | (pats ? EDIT_H_PATTERNS : 0) |
                                     (plans ? EDIT_H_PLANS : 0)),
             .keys       = fin.count,
             .patterns   = (uint16_t)pats,
             .longest    = fin.longest,
             .keys_at    = len * step,
             .slots_at   = at * step,
             .masks_at   = at * step + slots * word,
             .lengths_at = at * step + lengths * word,
    };
    memcpy(&prog[0], &h, sizeof(h));
    return (uint16_t)(at + tail);
}

/* ------------------------------------------------------------------ run -- */

/* What a pass over a record's fields has at hand: the lookup of the
 * program's keys; the lengths they have, a bit each by the length's low six
 * bits, which is all that is asked of most fields; and for the patterns the
 * bytes a key they take can begin with, likewise. */
typedef struct {
    cond_lookup      l;
    uint64_t         lengths, firsts;
    const cond_insn *pats;
    uint32_t         pat_n;
    bool             plans; /* some pattern is not a beginning and a star */
} passing;

[[gnu::always_inline]] static inline passing passing_of(const cond_insn *prog)
{
    const edit_head h    = edit_head_of(prog);
    const uint8_t  *base = (const uint8_t *)prog;
    passing         p;
    cond_lookup_at(&p.l, (const cond_insn *)(const void *)(base + h.keys_at), base + h.lengths_at,
                   h.longest);
    memcpy(&p.lengths, base + h.masks_at, sizeof(p.lengths));
    memcpy(&p.firsts, base + h.masks_at + sizeof(p.lengths), sizeof(p.firsts));
    p.pats  = p.l.keys + h.keys;
    p.pat_n = h.patterns;
    p.plans = h.flags & EDIT_H_PLANS;
    return p;
}

/* The number of the program's key a field has, or COND_NO_KEY: a field of a
 * length no key has is told by its length alone. */
[[gnu::always_inline]] static inline unsigned field_key(const passing *p, const log_field *f)
{
    uint32_t len = f->key_len;
    if (!(p->lengths >> (len & 63) & 1u))
        return COND_NO_KEY;
    return cond_key_find(&p->l, f->key, len);
}

/* No field is found yet: `at` has a byte a key, in eights. Sixteen keys is
 * more than most programs have. */
[[gnu::always_inline]] static inline void nowhere(uint8_t *at, uint32_t keys)
{
    static_assert(COND_NO_FIELD == 0xFF && COND_KEYS_MAX % sizeof(uint64_t) == 0);
    const uint64_t none = UINT64_MAX;
    memcpy(&at[0], &none, sizeof(none));
    memcpy(&at[8], &none, sizeof(none));
    for (uint32_t k = 16; k < keys; k += sizeof(none))
        memcpy(&at[k], &none, sizeof(none));
}

/* One pass over the record's fields: where the field under each of the
 * program's keys is. A function of its own, as those below are: a field
 * that has no key's length -- most of them -- is passed in a few
 * instructions, with everything they need at hand. */
[[gnu::noinline]] static void find(const cond_insn *prog, const log_field *f, uint32_t n,
                                   uint8_t *at)
{
    const passing p = passing_of(prog);
    for (uint32_t i = 0; i < n; i++) {
        unsigned k = field_key(&p, &f[i]);
        if (k != COND_NO_KEY)
            at[k] = (uint8_t)i;
    }
}

/* Whether a key begins as one of the patterns that are a beginning and a
 * star says. Nothing is called from here, so that being called costs
 * little: most patterns are these. */
[[gnu::noinline]] static bool pattern_begins(const cond_insn *pats, uint32_t pat_n,
                                             const char *key, uint32_t key_len)
{
    for (uint32_t p = 0; p < pat_n; p++)
        if ((pats[p].flags & EDIT_P_BEGINS) && key_len >= pats[p].n &&
            mem_eq(key, pats[p].key, pats[p].n))
            return true;
    return false;
}

/* And whether one of the others matches it. */
[[gnu::noinline]] static bool pattern_plans(const cond_insn *pats, uint32_t pat_n, const char *key,
                                            uint32_t key_len)
{
    for (uint32_t p = 0; p < pat_n; p++)
        if (!(pats[p].flags & EDIT_P_BEGINS) && glob_plan_match(pats[p].arg, key, key_len))
            return true;
    return false;
}

/* Whether one of the patterns takes a field that has none of the program's
 * keys: only a key that begins as one of them can is put to them. */
[[gnu::always_inline]] static inline bool taken(const passing *p, const log_field *f)
{
    if (f->key_len && !(p->firsts >> ((unsigned char)f->key[0] & 63) & 1u))
        return false;
    if (pattern_begins(p->pats, p->pat_n, f->key, f->key_len))
        return true;
    return p->plans && pattern_plans(p->pats, p->pat_n, f->key, f->key_len);
}

/* The pass for a program that leaves fields out of every record: they are
 * left out here, the rest closing up behind them, and with `places` the
 * fields that stay are found as above. `patterned` is whether patterns say
 * what goes as well as keys. Returns how many fields are left. */
[[gnu::always_inline]] static inline uint32_t dropping(const cond_insn *prog, log_field *f,
                                                       uint32_t n, uint8_t *at, const bool places,
                                                       const bool patterned)
{
    const passing p = passing_of(prog);
    uint32_t      i = 0;

    /* Up to the first that goes, a field stays where it is. */
    for (; i < n; i++) {
        unsigned k = field_key(&p, &f[i]);
        if (k != COND_NO_KEY) {
            if (p.l.keys[k].flags & EDIT_K_DROP)
                break;
            if (places)
                at[k] = (uint8_t)i;
        } else if (patterned && taken(&p, &f[i])) {
            break;
        }
    }
    uint32_t w = i;
    for (i++; i < n; i++) {
        unsigned k = field_key(&p, &f[i]);
        if (k != COND_NO_KEY) {
            if (p.l.keys[k].flags & EDIT_K_DROP)
                continue;
            if (places)
                at[k] = (uint8_t)w;
        } else if (patterned && taken(&p, &f[i])) {
            continue;
        }
        f[w++] = f[i];
    }
    return w;
}

[[gnu::noinline]] static uint32_t find_dropping_keys(const cond_insn *prog, log_field *f,
                                                     uint32_t n, uint8_t *at)
{
    return dropping(prog, f, n, at, true, false);
}

[[gnu::noinline]] static uint32_t find_dropping_patterns(const cond_insn *prog, log_field *f,
                                                         uint32_t n, uint8_t *at)
{
    return dropping(prog, f, n, at, true, true);
}

/* All a program does that has no step. */
[[gnu::noinline]] static uint32_t drop_keys(const cond_insn *prog, route_input *in, log_field *f)
{
    uint32_t n      = in->field_count;
    uint32_t left   = dropping(prog, f, n, nullptr, false, false);
    in->field_count = left;
    return n - left;
}

[[gnu::noinline]] static uint32_t drop_patterns(const cond_insn *prog, route_input *in,
                                                log_field *f)
{
    uint32_t n      = in->field_count;
    uint32_t left   = dropping(prog, f, n, nullptr, false, true);
    in->field_count = left;
    return n - left;
}

/* The fields that are left, in the order they were in, from the first that
 * was taken out: how many. */
[[gnu::noinline]] static uint32_t close_up(log_field *f, uint32_t count, uint32_t first_gone)
{
    uint32_t n = first_gone;
    for (uint32_t i = n + 1; i < count; i++)
        if (f[i].key_len != GONE)
            f[n++] = f[i];
    return n;
}

/* Room for one more field in a record that is full of fields taken out:
 * they are closed up, and the fields found where they are now. */
[[gnu::noinline]] static uint32_t make_room(const cond_insn *prog, log_field *f, uint32_t count,
                                            uint32_t first_gone, uint8_t *at)
{
    count = close_up(f, count, first_gone);
    nowhere(at, edit_head_of(prog).keys);
    find(prog, f, count, at);
    return count;
}

/* Every field whose key matches is taken out: how many, and above that the
 * first of them. */
[[gnu::noinline]] static uint64_t remove_matching(const cond_insn *prog, const glob_plan *g,
                                                  log_field *f, uint32_t count, uint8_t *at)
{
    const passing p     = passing_of(prog);
    uint32_t      n     = 0;
    uint32_t      first = 0;
    for (uint32_t i = 0; i < count; i++) {
        if (f[i].key_len == GONE || !glob_plan_match(g, f[i].key, f[i].key_len))
            continue;
        unsigned k = field_key(&p, &f[i]);
        if (k != COND_NO_KEY)
            at[k] = COND_NO_FIELD;
        f[i].key_len = GONE;
        if (!n++)
            first = i;
    }
    return (uint64_t)first << 32 | n;
}

/* Looking for the first field alone pays for a record it settles, and for
 * one it does not the field was looked for twice. What a file's records
 * have shown is kept with the file, in sixteen bits: below, how it has gone
 * -- up one for a record the look did not settle, down two for one it did
 * -- and above, how many records the look has been left out of since it
 * went to TRIAL_LOST. After TRIAL_REST of those it is tried again, once
 * more if that one is lost too. A file whose records it settles less than
 * one time in three is so read as if there were no such look, but for one
 * record in TRIAL_REST. */
static constexpr unsigned TRIAL_LOST = 8;
static constexpr unsigned TRIAL_REST = 64;

/* Whether the first field is looked for alone in this record. */
[[gnu::always_inline]] static inline bool tries(uint16_t *trial)
{
    unsigned t = *trial;
    if ((t & 0xFFu) < TRIAL_LOST)
        return true;
    if ((t >> 8) + 1 < TRIAL_REST) {
        *trial = (uint16_t)(t + 0x100u);
        return false;
    }
    *trial = (uint16_t)(TRIAL_LOST - 1);
    return true;
}

/* It was, and that settled the record or did not. */
[[gnu::always_inline]] static inline void tried(uint16_t *trial, bool settled)
{
    unsigned lost = *trial & 0xFFu;
    *trial        = (uint16_t)(settled ? (lost > 2 ? lost - 2 : 0) : lost + 1);
}

/* The record's field under one of the program's keys, looked for alone:
 * its place, or COND_NO_FIELD. */
[[gnu::always_inline]] static inline unsigned field_under(const cond_insn *prog, unsigned key,
                                                          const log_field *f, uint32_t n)
{
    const cond_insn *k = (const cond_insn *)(const void *)((const uint8_t *)prog +
                                                           edit_head_of(prog).keys_at) +
                         key;
    const uint64_t head = cond_key_head(k);
    const uint32_t len  = k->n;
    for (uint32_t i = 0; i < n; i++)
        if (f[i].key_len == len && cond_head(f[i].key, len) == head &&
            (len <= COND_HEAD_BYTES || cond_key_rest(k->key, f[i].key, len)))
            return i;
    return COND_NO_FIELD;
}

/* The steps from `s` on. */
[[gnu::noinline]] static uint32_t run(const cond_insn *prog, const cond_insn *s, route_input *in,
                                      log_field *fields, uint32_t cap, bool *keys_plain,
                                      uint16_t *trial)
{
    /* Where a step of each kind is run, once the record's fields are found. */
    static const void *const OPS[] = {
        [COND_BITS] = &&bits,           [COND_MSG_GLOB] = &&msg_glob,
        [COND_MSG_ORDER] = &&msg_order, [COND_MSG_IS] = &&msg_is,
        [COND_MSG_BEGINS] = &&msg_begins, [COND_FIELD_HAS] = &&has,
        [COND_FIELD_GLOB] = &&glob,     [COND_FIELD_ORDER] = &&order,
        [COND_FIELD_IS] = &&is,         [COND_FIELD_BEGINS] = &&begins,
        [COND_FIELD_AMONG] = &&among,   [EDIT_REMOVE] = &&remove,
        [EDIT_REMOVE_GLOB] = &&remove_glob, [EDIT_RENAME] = &&rename,
        [EDIT_SET] = &&set,             [EDIT_REMOVE_KEYS] = &&remove_keys,
        [EDIT_SEVERITY] = &&severity,
        [EDIT_TAKE] = &&end, [EDIT_PICK] = &&end,            [EDIT_END] = &&end,
        [EDIT_HEAD] = &&end,
    };

    unsigned       bit     = cond_bit(in->stream, in->severity); /* as a step leaves it */
    const unsigned head    = prog[0].flags;
    uint32_t       count   = in->field_count;
    uint32_t       changes = 0;
    uint32_t       gone = 0, first_gone = 0; /* fields taken out, not closed up yet */
    unsigned       plain = EDIT_F_PLAIN;
    /* The field whose value was last read for the number it spells, whether
     * it spells one, and the number: an ordering after an ordering of one
     * field reads it once. */
    unsigned num_at = COND_NO_FIELD;
    bool     num_is = false;
    double   num    = 0;
    uint8_t  at[COND_KEYS_MAX];

/* The severity the step `s` sets, where it does. */
#define SEVERITY()                                                        \
    do {                                                                  \
        if (!(s->flags & EDIT_F_UNSET) || in->severity == LOG_SEV_UNKNOWN) { \
            in->severity = (log_severity)s->n;                            \
            bit          = cond_bit(in->stream, in->severity);            \
        }                                                                 \
    } while (0)
/* On to the step `to`; and to the one a test names for its answer. */
#define GO(to)            \
    do {                  \
        s = &prog[to];    \
        goto *OPS[s->op]; \
    } while (0)
#define WAY(holds) GO((holds) ? s->yes : s->no)
/* The field at `i` is taken out. */
#define TAKE_OUT(i)                      \
    do {                                 \
        fields[i].key_len = GONE;        \
        if (!gone++ || (i) < first_gone) \
            first_gone = (i);            \
    } while (0)

    if (head & EDIT_H_DROPS) {
        nowhere(at, edit_head_of(prog).keys);
        uint32_t left = (head & EDIT_H_PATTERNS) ? find_dropping_patterns(prog, fields, count, at)
                                                 : find_dropping_keys(prog, fields, count, at);
        changes       = count - left;
        count         = left;
        goto *OPS[s->op];
    }

    /* Before the record's fields are found: the tests its stream, its
     * severity and its message answer, and those of the first field asked
     * about where that one is looked for alone (EDIT_F_FIRST). A record
     * they send to the end is read no further. */
    {
        unsigned alone = COND_NO_KEY; /* the key of the field looked for alone, */
        unsigned i     = COND_NO_FIELD; /* and where the field is */
        for (;;) {
            bool yes;
            switch (s->op) {
            case COND_BITS:
                yes = (s->n >> bit) & 1u;
                break;
            case COND_MSG_IS:
                yes = in->msg_len == s->len && mem_eq(in->msg, s->arg, s->len);
                break;
            case COND_MSG_BEGINS:
                yes = in->msg_len >= s->len && mem_eq(in->msg, s->arg, s->len);
                break;
            case COND_MSG_GLOB:
                yes = glob_plan_match_pieces(s->arg, in->msg, in->msg_len);
                break;
            case COND_MSG_ORDER:
                yes = cond_order_holds(s->arg, in->msg, in->msg_len);
                break;
            case COND_FIELD_HAS:
            case COND_FIELD_GLOB:
            case COND_FIELD_ORDER:
            case COND_FIELD_IS:
            case COND_FIELD_BEGINS:
            case COND_FIELD_AMONG:
                if (alone == COND_NO_KEY) {
                    if (!(s->flags & EDIT_F_FIRST) || !tries(trial))
                        goto pass;
                    alone = s->n;
                    i     = field_under(prog, alone, fields, count);
                } else if (s->n != alone) {
                    goto lost;
                }
                if (s->op == COND_FIELD_HAS) {
                    yes = i != COND_NO_FIELD;
                    break;
                }
                if (i == COND_NO_FIELD) {
                    s = &prog[s->gone];
                    continue;
                }
                if (s->op == COND_FIELD_IS) {
                    yes = fields[i].val_len == s->len && mem_eq(fields[i].val, s->arg, s->len);
                } else if (s->op == COND_FIELD_BEGINS) {
                    yes = fields[i].val_len >= s->len && mem_eq(fields[i].val, s->arg, s->len);
                } else if (s->op == COND_FIELD_GLOB) {
                    yes = glob_plan_match_pieces(s->arg, fields[i].val, fields[i].val_len);
                } else if (s->op == COND_FIELD_ORDER) {
                    const cond_order *o = s->arg;
                    if (o->num_ok && i != num_at) {
                        num_at = i;
                        num_is = cond_number(fields[i].val, fields[i].val_len, &num);
                    }
                    yes = o->num_ok && num_is
                              ? cond_order_of_number(o, num)
                              : cond_order_of_bytes(o, fields[i].val, fields[i].val_len);
                } else {
                    const uint8_t *slots = (const uint8_t *)prog + edit_head_of(prog).slots_at +
                                           2 * (size_t)s->yes;
                    s = &prog[cond_among(prog, s, slots, fields[i].val, fields[i].val_len)];
                    continue;
                }
                break;
            case EDIT_SEVERITY:
                /* No field is read for it. */
                SEVERITY();
                s = &prog[s->no];
                continue;
            case EDIT_END:
            case EDIT_HEAD:
                if (alone != COND_NO_KEY)
                    tried(trial, true);
                return 0;
            default:
                if (alone == COND_NO_KEY)
                    goto pass;
                goto lost;
            }
            s = &prog[yes ? s->yes : s->no];
        }
    lost:
        tried(trial, false);
    }
pass:
    nowhere(at, edit_head_of(prog).keys);
    if (count)
        find(prog, fields, count, at);
    goto *OPS[s->op];

bits:
    WAY((s->n >> bit) & 1u);
severity:
    SEVERITY();
    GO(s->no);
msg_is:
    WAY(in->msg_len == s->len && mem_eq(in->msg, s->arg, s->len));
msg_begins:
    WAY(in->msg_len >= s->len && mem_eq(in->msg, s->arg, s->len));
msg_glob:
    WAY(glob_plan_match_pieces(s->arg, in->msg, in->msg_len));
msg_order:
    WAY(cond_order_holds(s->arg, in->msg, in->msg_len));

has:
    WAY(at[s->n] != COND_NO_FIELD);
is : {
    unsigned i = at[s->n];
    if (i == COND_NO_FIELD)
        GO(s->gone);
    WAY(fields[i].val_len == s->len && mem_eq(fields[i].val, s->arg, s->len));
}
begins : {
    unsigned i = at[s->n];
    if (i == COND_NO_FIELD)
        GO(s->gone);
    WAY(fields[i].val_len >= s->len && mem_eq(fields[i].val, s->arg, s->len));
}
glob : {
    unsigned i = at[s->n];
    if (i == COND_NO_FIELD)
        GO(s->gone);
    WAY(glob_plan_match_pieces(s->arg, fields[i].val, fields[i].val_len));
}
order : {
    unsigned i = at[s->n];
    if (i == COND_NO_FIELD)
        GO(s->gone);
    const cond_order *o = s->arg;
    if (o->num_ok) {
        if (i != num_at) {
            num_at = i;
            num_is = cond_number(fields[i].val, fields[i].val_len, &num);
        }
        if (num_is)
            WAY(cond_order_of_number(o, num));
    }
    WAY(cond_order_of_bytes(o, fields[i].val, fields[i].val_len));
}
among : {
    unsigned i = at[s->n];
    if (i == COND_NO_FIELD)
        GO(s->gone);
    const uint8_t *slots = (const uint8_t *)prog + edit_head_of(prog).slots_at + 2 * (size_t)s->yes;
    GO(cond_among(prog, s, slots, fields[i].val, fields[i].val_len));
}

remove : {
    unsigned i = at[s->n];
    if (i != COND_NO_FIELD) {
        TAKE_OUT(i);
        at[s->n] = COND_NO_FIELD;
        changes++;
    }
    GO(s->no);
}
remove_glob : {
    uint64_t out = remove_matching(prog, s->arg, fields, count, at);
    if ((uint32_t)out) {
        uint32_t first = (uint32_t)(out >> 32);
        if (!gone || first < first_gone)
            first_gone = first;
        gone += (uint32_t)out;
        changes += (uint32_t)out;
    }
    GO(s->no);
}
remove_keys : {
    /* Eight keys at a time, which a record mostly has no field under. */
    static constexpr uint32_t EIGHT = sizeof(uint64_t);
    uint8_t                  *a     = &at[s->n];
    uint32_t                  left  = s->len;
    for (; left >= EIGHT; a += EIGHT, left -= EIGHT) {
        uint64_t none;
        memcpy(&none, a, sizeof(none));
        if (none == UINT64_MAX)
            continue;
        for (unsigned k = 0; k < EIGHT; k++) {
            unsigned i = a[k];
            if (i == COND_NO_FIELD)
                continue;
            TAKE_OUT(i);
            a[k] = COND_NO_FIELD;
            changes++;
        }
    }
    for (; left; a++, left--) {
        unsigned i = *a;
        if (i == COND_NO_FIELD)
            continue;
        TAKE_OUT(i);
        *a = COND_NO_FIELD;
        changes++;
    }
    GO(s->no);
}
rename : {
    unsigned i = at[s->n];
    if (i != COND_NO_FIELD) {
        const edit_text *to  = s->arg;
        unsigned         was = at[s->yes];
        if (was != COND_NO_FIELD)
            TAKE_OUT(was);
        fields[i].key     = to->s;
        fields[i].key_len = to->len;
        at[s->yes]        = (uint8_t)i;
        at[s->n]          = COND_NO_FIELD;
        plain &= s->flags;
        changes++;
    }
    GO(s->no);
}
set : {
    const edit_text *v = s->arg;
    unsigned         i = at[s->n];
    if (i == COND_NO_FIELD) {
        if (count == cap && gone) {
            count  = make_room(prog, fields, count, first_gone, at);
            gone   = 0;
            num_at = COND_NO_FIELD; /* and the fields are where they were not */
        }
        /* The configuration leaves room for every field its rules can add
         * (config.c); a record that has none is left as it is. */
        if (count == cap)
            GO(s->no);
        const cond_insn *key = (const cond_insn *)(const void *)((const uint8_t *)prog +
                                                                 edit_head_of(prog).keys_at) +
                               s->n;
        i                    = count++;
        fields[i].key        = key->key;
        fields[i].key_len    = key->n;
        at[s->n]             = (uint8_t)i;
        plain &= s->flags;
    } else if (i == num_at) {
        num_at = COND_NO_FIELD; /* its value is another from here on */
    }
    fields[i].val     = v->s;
    fields[i].val_len = v->len;
    changes++;
    GO(s->no);
}

end:
    if (gone)
        count = close_up(fields, count, first_gone);
    in->field_count = count;
    if (!plain)
        *keys_plain = false;
    return changes;

#undef GO
#undef WAY
#undef TAKE_OUT
#undef SEVERITY
}

uint32_t edit_run(const cond_insn *prog, route_input *in, log_field *fields, uint32_t cap,
                  bool *keys_plain, uint16_t *trial)
{
    const cond_insn *s    = &prog[1];
    const unsigned   head = prog[0].flags;

    if (head & EDIT_H_DROPS) {
        if (s->op == EDIT_END)
            return (head & EDIT_H_PATTERNS) ? drop_patterns(prog, in, fields)
                                            : drop_keys(prog, in, fields);
    } else if (s->op == COND_BITS) {
        /* A record its stream and its severity send to the end is not read,
         * and nothing is called for it. */
        const unsigned bit = cond_bit(in->stream, in->severity);
        do
            s = &prog[(s->n >> bit) & 1u ? s->yes : s->no];
        while (s->op == COND_BITS);
        if (s->op >= EDIT_END)
            return 0;
    }
    return run(prog, s, in, fields, cap, keys_plain, trial);
}

/* --------------------------------------------------------------- routes --
 *
 * A routing program has tests and the rules that take a record, and
 * changes nothing: it is run by a walk of its own, which reads the record
 * and no more. The fields are looked for as late as they are for an edit
 * program -- not at all for a record its stream, its severity and its
 * message settle, the first field asked about alone where its tests can
 * settle the record, and all the program's keys in one pass once a second
 * field is asked about. */

/* Where a record is among the rules the EDIT_PICK steps go to: the kinds
 * before `next` are looked up, and `count` rules are kept that its values
 * were found to be of -- each the place among the steps of the first rule
 * of one text that the record has not passed. One with CUR_ALL goes on from
 * there through every rule of its kind, whose number is above that bit, and
 * not through those of one text. There is always room for one of each kind
 * not looked up yet. */
typedef struct {
    uint32_t next, count;
    uint32_t at[PICK_CURSORS];
} picking;

static constexpr uint32_t CUR_ALL  = 1u << 16;
static constexpr unsigned CUR_KIND = 17;

/* What a step that finds a rule reads: the program, its words and in them
 * its kinds; the record, and where its fields are -- or nullptr, when the
 * one field the kinds are of was looked for alone and is at `alone_at`. */
typedef struct {
    const cond_insn   *prog;
    const uint8_t     *words, *kinds;
    const route_input *in;
    const uint8_t     *at;
    unsigned           alone_at;
} picker;

/* The value a kind's rules are found by: false when the record has no
 * such field. */
[[gnu::always_inline]] static inline bool picked_value(const picker *x, const uint8_t *kind,
                                                       const char **val, size_t *len)
{
    const unsigned key = cond_word(kind, PICK_W_KEY);
    *val               = x->in->msg;
    *len               = x->in->msg_len;
    if (key == COND_NO_KEY)
        return true;
    const unsigned i = x->at ? x->at[key] : x->alone_at;
    if (i == COND_NO_FIELD)
        return false;
    *val = x->in->fields[i].val;
    *len = x->in->fields[i].val_len;
    return true;
}

/* Whether the record begins, or ends, with the text the rule `m` of the
 * kind `d` is found by: asked where every rule of a kind is gone through,
 * and never of a whole value, which is of one text. A piece held is for
 * the rule's own pattern to say. */
[[gnu::noinline]] static bool of_text(const picker *x, unsigned d, const cond_insn *m)
{
    const uint8_t *kind = x->kinds + 2 * (size_t)PICK_WORDS * d;
    const unsigned how  = cond_word(kind, PICK_W_HOW) >> 14;
    const char    *val;
    size_t         len;
    if (how == PICK_HOLDS)
        return true;
    if (!picked_value(x, kind, &val, &len) || m->len > len)
        return false;
    return mem_eq(m->arg, how == PICK_ENDS ? val + len - m->len : val, m->len);
}

/* The subject is read for the pieces the rules of the kind `d` are found
 * by: the rules it holds the bytes of, the first rule of each text, are
 * kept, `room` of them at most and no more than PICK_HITS. */
[[gnu::noinline]] static void held(const picker *x, unsigned d, const char *val, size_t len,
                                   picking *p, unsigned room)
{
    const cond_insn *prog  = x->prog;
    const uint8_t   *kind  = x->kinds + 2 * (size_t)PICK_WORDS * d;
    const uint8_t   *slots = x->words + 2 * (size_t)cond_word(kind, PICK_W_SLOTS);
    const uint8_t   *bits  = x->words + 2 * (size_t)cond_word(kind, PICK_W_LENS);
    const unsigned   w     = cond_word(kind, PICK_W_HOW) & PICK_LEN_MAX;
    const unsigned   mask  = cond_word(kind, PICK_W_MASK);
    uint32_t        *at    = &p->at[p->count];
    unsigned         hits  = 0;
    if (room > PICK_HITS)
        room = PICK_HITS;
    for (size_t i = 0; i + w <= len; i++) {
        unsigned       h   = gram_hash(gram_at(val + i, len - i, w));
        const unsigned bit = gram_bit(h, mask + 1);
        /* No rule's bytes. */
        if (!(cond_word(bits, bit / 16) >> bit % 16 & 1u))
            continue;
        for (;; h++) {
            const unsigned m = cond_word(slots, h & mask);
            if (!m)
                break;
            if (!mem_eq(prog[m].arg, val + i, w))
                continue;
            unsigned c = 0;
            while (c < hits && at[c] != m)
                c++;
            if (c < hits)
                break;
            if (hits == room) {
                /* More than are kept: every rule of the kind, in its turn. */
                at[0] = cond_word(kind, PICK_W_FIRST) | CUR_ALL | d << CUR_KIND;
                p->count++;
                return;
            }
            at[hits++] = m;
            break;
        }
    }
    p->count += hits;
}

/* The value is read once for the beginnings the rules of the kind `d` are
 * for, or from its end for the ends: at each length one of them has,
 * shortest first, the rules for the value's bytes of that length are kept,
 * the first rule of the text, `room` of them at most. */
[[gnu::noinline]] static void sized(const picker *x, unsigned d, const char *val, size_t len,
                                    picking *p, unsigned room)
{
    const cond_insn *prog  = x->prog;
    const uint8_t   *kind  = x->kinds + 2 * (size_t)PICK_WORDS * d;
    const bool       ends  = cond_word(kind, PICK_W_HOW) >> 14 == PICK_ENDS;
    const unsigned   n     = cond_word(kind, PICK_W_HOW) & PICK_LEN_MAX;
    const unsigned   mask  = cond_word(kind, PICK_W_MASK);
    const uint8_t   *slots = x->words + 2 * (size_t)cond_word(kind, PICK_W_SLOTS);
    const uint8_t   *lens  = x->words + 2 * (size_t)cond_word(kind, PICK_W_LENS);
    uint32_t        *at    = &p->at[p->count];
    unsigned         hits  = 0;
    uint64_t         state = SIZED_SEED;
    size_t           done  = 0;
    for (unsigned i = 0; i < n; i++) {
        const size_t l = cond_word(lens, i);
        if (l > len)
            break;
        for (; done + 8 <= l; done += 8)
            state = sized_more(state, eight_at(ends ? val + len - done - 8 : val + done));
        const unsigned left = (unsigned)(l - done);
        const char    *from = ends ? val + len - l : val;
        const uint64_t tail = ends ? gram_at(from, l, left) : tail_at(val + l, l, left);
        for (unsigned h = sized_hash(state, tail);; h++) {
            const unsigned m = cond_word(slots, h & mask);
            if (!m)
                break;
            if (prog[m].len != l || !mem_eq(prog[m].arg, from, l))
                continue;
            if (hits == room) {
                /* More than are kept: every rule of the kind, in its turn. */
                at[0] = cond_word(kind, PICK_W_FIRST) | CUR_ALL | d << CUR_KIND;
                p->count++;
                return;
            }
            at[hits++] = m;
            break;
        }
    }
    p->count += hits;
}

/* The rules kept from `from` on are each moved on past the step `u`, and
 * those with no rule left behind it are kept no more. The first of them,
 * where it is before `best`, or `best`. */
[[gnu::always_inline]] static inline unsigned moved_on(const picker *x, picking *p,
                                                       unsigned from, unsigned u, unsigned best)
{
    const cond_insn *prog = x->prog;
    for (unsigned c = from; c < p->count;) {
        const uint32_t all = p->at[c] & ~0xFFFFu;
        unsigned       m   = p->at[c] & 0xFFFFu;
        while (m && (prog[m].yes <= u || (all && !of_text(x, all >> CUR_KIND, &prog[m]))))
            m = all ? prog[m].more : prog[m].no;
        if (!m) {
            p->at[c] = p->at[--p->count];
            continue;
        }
        p->at[c++] = m | all;
        if (prog[m].yes < best)
            best = prog[m].yes;
    }
    return best;
}

/* Where the EDIT_PICK step `s` sends the record: to the first rule behind
 * it that the record can be of, before the end of its row, or to that end.
 * `at` is where the record's fields are, or nullptr when the one field the
 * kinds are of was looked for alone and is at `alone_at`. */
[[gnu::noinline]] static unsigned picked_at(const cond_insn *prog, const cond_insn *s,
                                            const route_input *in, const uint8_t *at,
                                            unsigned alone_at, picking *p)
{
    const uint8_t *words = (const uint8_t *)prog + edit_head_of(prog).slots_at;
    const picker   x     = { prog, words, words + 2 * (size_t)s->yes, in, at, alone_at };
    const unsigned u     = (unsigned)(s - prog);
    unsigned       best  = moved_on(&x, p, 0, u, s->no);

    /* The kinds not looked up yet that have a rule before where the record
     * goes as it is: in the order of their first rules, so no further than
     * the first that has none. */
    while (p->next < s->n) {
        const unsigned d    = p->next;
        const uint8_t *kind = x.kinds + 2 * (size_t)PICK_WORDS * d;
        if (cond_word(kind, PICK_W_LOW) >= best)
            break;
        p->next++;
        const char *val;
        size_t      len;
        /* Its rules are all passed; or the record has no such field. */
        if (cond_word(kind, PICK_W_HIGH) <= u || !picked_value(&x, kind, &val, &len))
            continue;
        const unsigned how  = cond_word(kind, PICK_W_HOW) >> 14;
        const unsigned from = p->count;
        const unsigned room = PICK_CURSORS - (s->n - p->next) - from;
        if (how == PICK_HOLDS) {
            held(&x, d, val, len, p, room);
        } else if (how != PICK_WHOLE) {
            sized(&x, d, val, len, p, room);
        } else {
            const uint8_t *slots = words + 2 * (size_t)cond_word(kind, PICK_W_SLOTS);
            const unsigned mask  = cond_word(kind, PICK_W_MASK);
            for (unsigned h = len ? cond_hash(val, len) : 0;; h++) {
                const unsigned m = cond_word(slots, h & mask);
                if (!m)
                    break;
                if (prog[m].len == len && mem_eq(prog[m].arg, val, len)) {
                    p->at[p->count++] = m;
                    break;
                }
            }
        }
        best = moved_on(&x, p, from, u, best);
    }
    return best;
}

/* From the step `s` on, which is not a test of the stream and severity. */
[[gnu::noinline]] static uint32_t routed(const cond_insn *prog, const cond_insn *s,
                                         const route_input *in, const unsigned bit,
                                         uint16_t *trial)
{
    const log_field *fields = in->fields;
    const uint32_t   count  = in->field_count;
    unsigned         alone    = COND_NO_KEY;   /* the key of the field looked for alone, */
    unsigned         alone_at = COND_NO_FIELD; /* and where the field is */
    bool             found    = false;         /* every key's field is in at[] */
    /* The field whose value was last read for the number it spells: see
     * run(). */
    unsigned num_at = COND_NO_FIELD;
    bool     num_is = false;
    double   num    = 0;
    /* Where the record is among the rules the EDIT_PICK steps go to, from
     * the first of those it comes to; and whether the one field they are
     * found by was looked for alone. */
    bool    picked = false, pick_one = false;
    picking pick;
    uint8_t at[COND_KEYS_MAX];

    for (;;) {
        bool yes;
        switch (s->op) {
        case COND_BITS:
            yes = (s->n >> bit) & 1u;
            break;
        case EDIT_PICK:
            if (!picked) {
                picked     = true;
                pick.next  = 0;
                pick.count = 0;
                /* The one field its rules are found by, alone, or every
                 * key's. */
                if (!found) {
                    const unsigned key =
                        (s->flags & EDIT_F_FIRST)
                            ? cond_word((const uint8_t *)prog + edit_head_of(prog).slots_at, s->yes)
                            : COND_NO_KEY;
                    if (key != COND_NO_KEY && alone == COND_NO_KEY && tries(trial)) {
                        alone    = key;
                        alone_at = field_under(prog, alone, fields, count);
                    }
                    pick_one = key != COND_NO_KEY && key == alone;
                    if (!pick_one) {
                        if (alone != COND_NO_KEY)
                            tried(trial, false);
                        nowhere(at, edit_head_of(prog).keys);
                        if (count)
                            find(prog, fields, count, at);
                        found = true;
                    }
                }
            }
            s = &prog[picked_at(prog, s, in, pick_one ? nullptr : at, alone_at, &pick)];
            continue;
        case COND_MSG_IS:
            yes = in->msg_len == s->len && mem_eq(in->msg, s->arg, s->len);
            break;
        case COND_MSG_BEGINS:
            yes = in->msg_len >= s->len && mem_eq(in->msg, s->arg, s->len);
            break;
        case COND_MSG_GLOB:
            yes = glob_plan_match_pieces(s->arg, in->msg, in->msg_len);
            break;
        case COND_MSG_ORDER:
            yes = cond_order_holds(s->arg, in->msg, in->msg_len);
            break;
        case COND_FIELD_HAS:
        case COND_FIELD_GLOB:
        case COND_FIELD_ORDER:
        case COND_FIELD_IS:
        case COND_FIELD_BEGINS:
        case COND_FIELD_AMONG: {
            unsigned i;
            if (found) {
                i = at[s->n];
            } else if (s->n == alone) {
                i = alone_at;
            } else if (alone == COND_NO_KEY && (s->flags & EDIT_F_FIRST) && tries(trial)) {
                alone = s->n;
                i = alone_at = field_under(prog, alone, fields, count);
            } else {
                /* A second field is asked about: the look at the first
                 * alone did not settle the record. */
                if (alone != COND_NO_KEY)
                    tried(trial, false);
                nowhere(at, edit_head_of(prog).keys);
                if (count)
                    find(prog, fields, count, at);
                found = true;
                i     = at[s->n];
            }
            if (s->op == COND_FIELD_HAS) {
                yes = i != COND_NO_FIELD;
                break;
            }
            if (i == COND_NO_FIELD) {
                s = &prog[s->gone];
                continue;
            }
            const log_field *f = &fields[i];
            if (s->op == COND_FIELD_IS) {
                yes = f->val_len == s->len && mem_eq(f->val, s->arg, s->len);
            } else if (s->op == COND_FIELD_BEGINS) {
                yes = f->val_len >= s->len && mem_eq(f->val, s->arg, s->len);
            } else if (s->op == COND_FIELD_GLOB) {
                yes = glob_plan_match_pieces(s->arg, f->val, f->val_len);
            } else if (s->op == COND_FIELD_ORDER) {
                const cond_order *o = s->arg;
                if (o->num_ok && i != num_at) {
                    num_at = i;
                    num_is = cond_number(f->val, f->val_len, &num);
                }
                yes = o->num_ok && num_is ? cond_order_of_number(o, num)
                                          : cond_order_of_bytes(o, f->val, f->val_len);
            } else {
                const uint8_t *slots = (const uint8_t *)prog + edit_head_of(prog).slots_at +
                                       2 * (size_t)s->yes;
                s = &prog[cond_among(prog, s, slots, f->val, f->val_len)];
                continue;
            }
            break;
        }
        default:
            /* A rule that takes the record, or the end with none. */
            if (alone != COND_NO_KEY && !found)
                tried(trial, true);
            return s->op == EDIT_TAKE ? s->len : ROUTE_NO_RULE;
        }
        s = &prog[yes ? s->yes : s->no];
    }
}

uint32_t route_run(const cond_insn *prog, const route_input *in, uint16_t *trial)
{
    /* A record its stream and its severity send to a rule is not read, and
     * nothing is called for it. */
    const cond_insn *s   = &prog[1];
    const unsigned   bit = cond_bit(in->stream, in->severity);
    while (s->op == COND_BITS)
        s = &prog[(s->n >> bit) & 1u ? s->yes : s->no];
    if (s->op == EDIT_TAKE)
        return s->len;
    if (s->op >= EDIT_END)
        return ROUTE_NO_RULE;
    return routed(prog, s, in, bit, trial);
}

/* ------------------------------------------------------- as it is written --
 *
 * A rule after a rule, a field looked for when an act names it: what the
 * program above is held to, and what a file is given whose program could
 * not be made. */

typedef struct {
    route_input *in;
    log_field   *fields;
    uint32_t     cap;
    uint32_t     gone;
    uint32_t     changes;
    bool         plain;
} plainly;

static log_field *field_at(plainly *e, const char *key, uint32_t key_len)
{
    for (uint32_t i = 0; i < e->in->field_count; i++)
        if (e->fields[i].key_len == key_len && mem_eq(e->fields[i].key, key, key_len))
            return &e->fields[i];
    return nullptr;
}

static void field_out(plainly *e, log_field *f)
{
    f->key     = nullptr;
    f->key_len = GONE;
    e->gone++;
}

static void fields_close_up(plainly *e)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < e->in->field_count; i++)
        if (e->fields[i].key_len != GONE)
            e->fields[n++] = e->fields[i];
    e->in->field_count = n;
    e->gone            = 0;
}

static void act(plainly *e, const cond_insn *s)
{
    switch (s->op) {
    case EDIT_REMOVE: {
        log_field *f = field_at(e, s->key, s->n);
        if (f) {
            field_out(e, f);
            e->changes++;
        }
        break;
    }
    case EDIT_REMOVE_GLOB:
        for (uint32_t i = 0; i < e->in->field_count; i++) {
            log_field *f = &e->fields[i];
            if (f->key_len != GONE && glob_plan_match(s->arg, f->key, f->key_len)) {
                field_out(e, f);
                e->changes++;
            }
        }
        break;
    case EDIT_RENAME: {
        log_field *f = field_at(e, s->key, s->n);
        if (!f)
            break;
        const edit_text *to  = s->arg;
        log_field       *was = field_at(e, to->s, to->len);
        if (was)
            field_out(e, was);
        f->key     = to->s;
        f->key_len = to->len;
        if (!(s->flags & EDIT_F_PLAIN))
            e->plain = false;
        e->changes++;
        break;
    }
    case EDIT_SET: {
        const edit_text *v = s->arg;
        log_field       *f = field_at(e, s->key, s->n);
        if (!f) {
            if (e->in->field_count == e->cap && e->gone)
                fields_close_up(e);
            if (e->in->field_count == e->cap)
                break;
            f          = &e->fields[e->in->field_count++];
            f->key     = s->key;
            f->key_len = s->n;
            if (!(s->flags & EDIT_F_PLAIN))
                e->plain = false;
        }
        f->val     = v->s;
        f->val_len = v->len;
        e->changes++;
        break;
    }
    case EDIT_SEVERITY:
        if (!(s->flags & EDIT_F_UNSET) || e->in->severity == LOG_SEV_UNKNOWN)
            e->in->severity = (log_severity)s->n;
        break;
    default:
        break;
    }
}

uint32_t edit_apply(const edit_table *t, const pod_meta *meta, route_input *in, log_field *fields,
                    uint32_t cap, bool *keys_plain)
{
    plainly e = { .in = in, .fields = fields, .cap = cap, .plain = true };
    for (uint32_t i = 0; i < t->count; i++) {
        const edit_rule *r = &t->rules[i];
        if (!match_rule_matches(&r->match, in, meta))
            continue;
        for (uint16_t k = 0; k < r->act_count; k++)
            act(&e, &r->acts[k]);
    }
    if (e.gone)
        fields_close_up(&e);
    if (!e.plain)
        *keys_plain = false;
    return e.changes;
}
