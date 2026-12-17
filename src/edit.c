/* edit.c -- changing the fields of a record before it is routed, and
 * routing it: the programs a file's records are run through. See edit.h. */
#include "edit.h"

#include <stdlib.h>
#include <string.h>

#include "parse.h"

/* Steps are 16-bit; the top two are placeholders (COND_GOES_*), 0 the head. */
static constexpr uint32_t STEPS_MAX = COND_GOES_PAST;

/* A field's index fits a byte, with COND_NO_FIELD for none. */
static_assert(PARSE_MAX_FIELDS < COND_NO_FIELD, "a record can hold more fields than a byte names");

/* key_len of a field removed mid-run; no key has it. Gaps close at the end. */
static constexpr uint32_t GONE = UINT32_MAX;

/* Key flags; all but DROP are used only while a program is made. */
static constexpr uint8_t EDIT_K_DROP    = 1u << 0; /* left out of every record */
static constexpr uint8_t EDIT_K_NAMED   = 1u << 1; /* named by a removal itself */
static constexpr uint8_t EDIT_K_ASKED   = 1u << 2; /* tested or changed earlier */
static constexpr uint8_t EDIT_K_WRITTEN = 1u << 3; /* a step gives a field this key */
static constexpr uint8_t EDIT_K_NEVER   = 1u << 4; /* no record has it at any step */
/* Removal flags while a program is made. */
static constexpr uint8_t EDIT_F_ALWAYS = 1u << 1; /* its rule covers every record */
static constexpr uint8_t EDIT_F_SKIP   = 1u << 2; /* done while finding fields */
/* A routing test its rule is found by (picks): every record reaching it
 * passes. */
static constexpr uint8_t EDIT_F_INDEX = 1u << 4;
/* A pass pattern "prefix*": `key`/`n` are the prefix, compared directly. */
static constexpr uint8_t EDIT_P_BEGINS = 1u << 0;

/* Head flags: the program leaves fields out of every record, */
static constexpr uint8_t EDIT_H_DROPS    = 1u << 0;
static constexpr uint8_t EDIT_H_PATTERNS = 1u << 1; /* and by a pattern */
static constexpr uint8_t EDIT_H_PLANS    = 1u << 2; /* one of them not EDIT_P_BEGINS */

/* Look up alone: a first field test whose field alone can settle the record. */
static constexpr uint8_t EDIT_F_FIRST = 1u << 3;

bool edit_rule_ready(edit_rule *r, arena *a)
{
    return cond_match_make(&r->record, a, &r->match);
}

void edit_table_ready(edit_table *t)
{
    /* Count the fields the rules can add to one record, assuming any rule
     * may apply. `set` holds names a set field may still have, so a name set
     * twice counts once unless renamed away between. Removals free no room. */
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
            /* Renamed to a set field's name: it takes that field's place and
             * the count stays. */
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

/* Facts known of a record at a step (see "knowledge" below). */
enum : uint8_t {
    F_ABSENT,  /* no field has the key */
    F_PRESENT, /* one has, nothing more known */
    F_IS,      /* one has, with the value of step `step` */
    F_YES,     /* one has, and the test at `step` holds for it */
    F_NO,      /* one has, and that test fails */
};

/* The message as a key; every record has one. */
static constexpr uint16_t THE_MESSAGE = COND_NO_KEY;
static constexpr unsigned FACTS       = 8;

typedef struct {
    uint16_t key, step;
    uint8_t  kind;
} fact;

typedef struct {
    fact     f[FACTS];
    uint16_t bits; /* the cond_bit()s the record can still have */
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

/* Grows `p` to `need` items of `size`; nullptr leaves `p` unchanged. */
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
 * What is known of a record at a step on every path to it: its possible
 * streams and severities, and up to eight facts about its fields and
 * message, including what earlier rules set or removed. A test these decide
 * (directly or via cond_follows: a match on "/api/v1/" decides "/api/") is
 * skipped. When full, a failed-test fact goes first, as it says least.
 * Knowing less is never wrong; it only keeps a test that could have gone.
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

/* Whether fact `a` implies fact `b`. */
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

/* Adds a fact, dropping those it implies. */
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

/* Replaces everything known of the key with one fact. */
static void settle(known *k, uint16_t key, uint8_t kind, uint16_t step)
{
    forget(k, key);
    if (k->count == FACTS) {
        memmove(&k->f[0], &k->f[1], (FACTS - 1) * sizeof(k->f[0]));
        k->count--;
    }
    k->f[k->count++] = (fact){ .key = key, .step = step, .kind = kind };
}

/* A test's comparison value, or the value an EDIT_SET sets. */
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

/* The cond_bit()s a record can have after EDIT_SEVERITY `s`: per stream, the
 * severities it replaces become the one it sets. */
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

/* Where a record goes from the step if `k` decides it, else 0: a decided
 * test, a no-op removal, rename or severity, or a hoisted removal. */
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
        /* Every record here has this severity already. */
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

/* The step where a record sent to `at` with facts `k` comes to rest. */
static uint16_t land(const cond_insn *prog, const cond_insn *keys, uint16_t at, const known *k)
{
    for (uint16_t to; (to = way(prog, keys, &prog[at], k)) != 0;)
        at = to;
    return at;
}

enum { OUT_YES, OUT_NO, OUT_GONE };

/* Updates `k` for a record sent to `out` by test `at`; false if none can be. */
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
        /* Any fact here means the field exists (absence decides the test). */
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

/* Updates `k` after the change at `at`. `keys` is the steps' key table. */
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
        /* The new key gets what was known of the old one. */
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

/* Whether a and b hold the same facts about fields and message. */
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

/* Keeps in `into` only facts of either side that the other side implies. */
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
 * Rebuilds the program as (step, knowledge) pairs. A step reached with
 * different facts that decide a later step is copied, so later tests those
 * facts decide are skipped. Growth is capped at a quarter plus a few steps;
 * past that, paths share one copy that keeps only common facts.
 */

/* A copy of a step, for records that reach it knowing `k`. */
typedef struct variant {
    known    k;
    uint16_t step;   /* of the program as laid out */
    uint16_t next;   /* the next variant of that step, or 0 */
    uint16_t at;     /* its place in the rebuilt program */
    uint16_t out[3]; /* the variants its exits go to */
    uint8_t  never;  /* the exits no record takes, a bit each */
} variant;

typedef struct {
    edit_work       *w;
    const cond_insn *prog; /* as laid out */
    const cond_insn *keys;
    uint16_t        *first; /* of a step: its first variant, or 0 */
    uint16_t        *link;  /* of a step: the next that names its key, or 0 */
    uint16_t        *until; /* of a test, per result: the last step it decides (useful()) */
    uint16_t        *bound; /* of a step: the first EDIT_PICK after it, or the end */
    /* Per key, message last: the last step naming it (not EDIT_SET), testing
     * or renaming it, and testing its presence or renaming it. */
    uint16_t *last_named, *last_read, *last_had;
    uint16_t  key_count;
    uint16_t  count;  /* variants made; the first is 1 */
    uint32_t  clones; /* how many more copies may be made */
} shortening;

static constexpr uint16_t NOT_ASKED = 0xFFFF;

static constexpr uint8_t MARK_REACHED = 1u << 7;

/* shorten() space: `len` steps up to `cap`; `slots` keys incl. the message. */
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

/* At most this many later steps on a test's key are checked for whether its
 * result decides them, so a thousand rules on one field stay cheap. */
static constexpr unsigned USEFUL_LOOKS = 64;

/* Whether fact `f` can decide a step from `v` on, so a copy is worth it.
 * Cached per test result; stops at the next EDIT_PICK (see reach()). */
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
        /* "Not this exact value" decides only an exact test of that value. */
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

/* The variant where a record sent to step `to` with facts `k` comes to rest. */
static uint16_t reach(shortening *sh, uint16_t to, known *k)
{
    variant *vars = sh->w->vars;
    to            = land(sh->prog, sh->keys, to, k);

    /* An EDIT_TAKE ends the program and an EDIT_PICK's rules are reached
     * knowing nothing, so all paths to either share one copy. */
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

/* Rebuilds prog[1, len) with exits sent past decided steps and unreachable
 * steps dropped. Returns the new count, head included; w->prog is swapped. */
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

    /* Link the steps naming each key, in order. */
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

    /* Picked rules are reached knowing nothing; `gone` holds that variant. */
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
                /* A test the rule was found by: no record reaching it fails. */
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

    /* Emit the variants in step order, so every jump still goes forward. */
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

    /* From the last step: a test whose exits all lead to one step is bypassed;
     * map[] is where each step's records go instead. */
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
        /* Fold a presence test into the next value test on its field when
         * that test's `gone` leads (or, being unused, can lead) to the same
         * place as the presence test's `no`, and jumps stay forward. */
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

    /* Mark what is reachable. An EDIT_PICK reaches every rule of its row;
     * rules are in step order and `rule` is the first not reached yet. */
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

/* Turns a chain of ROW_MIN or more equality tests on one field into one
 * COND_FIELD_AMONG step in place of the first; a copy of that test past the
 * end keeps its value. Updates *len (steps) and *words (used in w->words). */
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
 * In a large routing table most rules compare a field or the message with
 * some text (per tenant, logger, path prefix or phrase). Instead of trying
 * them one by one, an EDIT_PICK before a row of rules looks the record's
 * values up among the rules' texts and jumps to the first rule it can
 * match, in table order, or past the row. A rule whose tests fail goes on to
 * the next pick. Rules on different fields share a row.
 *
 * A rule is found by something a matching record must have: a field's (or
 * the message's) whole value, prefix, suffix, or a contained piece. Whole
 * value and prefix tests are marked as passed (shorten() skips them); a
 * suffix or piece comes from a star pattern, which still runs. Each rule
 * uses the option whose kind has the most texts, to tell rules apart best.
 *
 * A kind is a key plus a comparison. Its rules sit in a slot table by text;
 * a value is looked up once, when the record first reaches a step that can
 * lead to the kind. Prefixes: one pass hashes the value eight bytes at a
 * time and probes each prefix length in use, shortest first; suffixes the
 * same from the end. Pieces: one scan of the value for up to GRAM_MAX bytes
 * of each piece, taken where fewest other pieces share them (so "connection
 * refused" and "connection reset" are not both found by "connecti"); a
 * per-slot filter (GRAM_BITS) rejects most places before the probe.
 *
 * Progress is kept as cursors, one per matched text: its next rule not yet
 * passed, at most PICK_CURSORS. A pick advances them, looks up the kinds
 * whose first rule comes earlier, and jumps to the earliest. A value with
 * more matches than room (over PICK_HITS pieces, say) instead checks every
 * rule of the kind in turn by its text.
 *
 * At most PICK_KINDS kinds; rules past that, rules nothing finds and rows
 * under PICK_MIN rules are tried in turn. Piece search pays from
 * PICK_HELD_MIN rules. Each routing rule is laid out after an EDIT_PICK
 * placeholder, which picks() makes a real pick or a no-op test that
 * shorten() removes.
 */

static constexpr uint32_t PICK_KINDS    = 64;
static constexpr uint32_t PICK_CURSORS  = 64; /* at least PICK_KINDS: one per kind */
static constexpr uint32_t PICK_HITS     = 8;
static constexpr uint32_t PICK_MIN      = 4;
static constexpr uint32_t PICK_HELD_MIN = 8;
static constexpr uint32_t PICK_TESTS    = 4; /* things one rule can be found by */
static constexpr uint32_t GRAM_MIN      = 3;
static constexpr uint32_t GRAM_MAX      = 8;
/* Offsets tried per piece for its bytes; size of the shared-bytes counts. */
static constexpr uint32_t GRAM_PLACES = 24;
static constexpr uint32_t GRAM_COUNTS = 1u << 14;
/* Filter bits per slot of a piece kind, sixteen or more per rule: a place
 * that is no rule's passes one time in sixteen. */
static constexpr uint32_t GRAM_BITS = 8;

/* A picked rule is laid out as edit.h says. While the program is made its
 * `gone` holds first the variant it is reached at, then its kind. */

typedef struct {
    uint16_t key;  /* THE_MESSAGE: the message */
    uint16_t len;  /* of the shortest piece held, to GRAM_MAX */
    uint8_t  how;
    uint32_t rules;
    uint64_t seen; /* the rules' texts, one hashed bit each */
} pick_kind;

typedef struct {
    pick_kind kind[PICK_KINDS];
    uint32_t  count;
} pick_kinds;

/* The kind for this key and comparison; added if `add` and there is room. */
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

/* One way a rule can be found: the text, how a value is compared with it,
 * the test it comes from, and whether that test says no more (`sure`). */
typedef struct {
    const char *bytes;
    uint32_t    len;
    uint16_t    test;
    uint16_t    key;
    uint8_t     how;
    bool        sure;
} pick_by;

/* The first `w` (at most 8) of the `left` bytes at `s` as a number, the same
 * for the same bytes wherever they are read. */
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

/* The filter bit for this hash among those of `slots` slots. */
[[gnu::always_inline]] static inline unsigned gram_bit(unsigned hash, unsigned slots)
{
    return (hash >> 6) & (GRAM_BITS * slots - 1);
}

/* The `left` (< 8) bytes ending at `end`, as gram_at reads them from their
 * start; read as the eight bytes ending there when `had` says there are. */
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

/* A prefix's hash folds each whole eight bytes into a state from SIZED_SEED,
 * then the rest as gram_at reads them; a suffix's runs from its end. So one
 * pass yields the hash of every prefix (or suffix) length. */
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

/* That hash for the `len` bytes at `text`. */
static unsigned sized_hash_of(const char *text, uint32_t len, bool ends)
{
    uint64_t state = SIZED_SEED;
    uint32_t done  = 0;
    for (; done + 8 <= len; done += 8)
        state = sized_more(state, eight_at(ends ? text + len - done - 8 : text + done));
    const uint32_t left = len - done;
    return sized_hash(state, gram_at(ends ? text : text + done, left, left));
}

/* The counter, among `mask` + 1, for the key's pieces with the `w` bytes at
 * `s`. Hashed, so a count may be too high. */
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

/* The EDIT_TAKE ending the rule whose tests follow the step at `slot`. */
static uint32_t rule_end(const cond_insn *prog, uint32_t slot)
{
    uint32_t take = slot + 1;
    while (prog[take].op != EDIT_TAKE)
        take++;
    return take;
}

/* What the rule at [from, take) can be found by, at most PICK_TESTS: from
 * the tests every record must pass on the single path to the rule's end. */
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

/* Makes each routing rule's placeholder an EDIT_PICK or a no-op test, marks
 * the tests rules are found by, and fills w->picked. The `len` steps are
 * settled, the last the end. False on allocation failure. */
static bool picks(edit_work *w, uint32_t len)
{
    cond_insn     *prog = w->prog;
    const uint32_t end  = len - 1;
    pick_by        by[PICK_TESTS];
    pick_kinds     ks;
    ks.count = 0;

    /* Count the table's texts by kind. */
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

    /* Choose what each rule is found by: in the preceding step's `yes`, its
     * index in pick_tests() from 1, or 0; in `n`, its kind. */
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

    /* Count, in the still empty w->words, pieces with each offset's bytes. */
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

    /* A found rule is reached from a pick: the row's, or one after a row rule
     * that can fail. A one-test rule found by that whole test cannot fail. */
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
        /* For a piece, the rare bytes it is found by. */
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

/* Appends the picked rules after the steps and their tables to the words
 * (layout in edit.h): kinds, then prefix/suffix lengths, then each kind's
 * slots and a piece kind's filter bits. Sets each EDIT_PICK's `yes` (where
 * the kinds are) and `n` (how many). Updates *len (steps) and *words. */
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

    /* Copy the rules, each with its kind in `gone`. A kind is reached with
     * its first rule, so kinds are in that order. */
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

    /* Chain each kind's rules in order through `more`, from the last. */
    uint16_t first[PICK_KINDS] = { 0 }, high[PICK_KINDS] = { 0 };
    for (uint32_t u = *len; u-- > steps;) {
        cond_insn     *m = &prog[u];
        const uint32_t d = m->gone;
        if (!first[d])
            high[d] = m->yes;
        m->more  = first[d];
        first[d] = (uint16_t)u;
    }

    /* Prefix/suffix kinds' lengths, shortest first; at most one per rule. */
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

    /* And the slots. Most places of a subject are no piece's, so there are
     * enough slots that one probe tells such a place. */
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

    /* Fill from the last rule, so each text's rules chain in order via `no`. */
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
    /* All kinds on one field: look it up alone first, like a first field. */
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

/* A removal for every record, with no earlier step testing or changing the
 * field, is done by the pass that finds fields instead of a step. Marks the
 * keys, puts the patterns at w->pats and flags the steps to skip. Returns
 * the pattern count, or UINT32_MAX on allocation failure. */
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

/* Numbers the keys and rewrites the steps with them: first the keys removed
 * from every record (the pass knows them by being first), then those the
 * steps remove, then the rest in step order. A chain of removals, each
 * reachable only from the one before, becomes one EDIT_REMOVE_KEYS step over
 * consecutive key numbers, so a record with none of them passes eight per
 * comparison. Fills `order` with the keys in number order, sets *named to
 * the count removed from every record, updates *len, returns the key count. */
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

    /* Count the ways into each step: one, or more. */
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

    /* Number the removals and merge chains of them into one step. */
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
            /* The key needs the next number: it has it, or is unnumbered and
             * that number is the next free one. */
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

    /* Number the other keys and compact the remaining steps. */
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
    /* A picked rule's key may appear in no step, so number it here. Its step
     * needs no remap: only removals merge, and routing tables have none. */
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

/* The first bytes of keys the patterns can take, a bit each by the low six
 * bits; all bits when a pattern has no fixed first byte. */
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

/* Most steps examined when marking EDIT_F_FIRST; past that, none is marked. */
static constexpr uint32_t FIRST_STEPS = 32;

typedef struct {
    cond_insn *prog;
    uint16_t   seen[FIRST_STEPS];
    uint32_t   count;
} looking;

/* Whether the step was seen already, or the limit is reached. */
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

/* Whether a record can reach the end (or an EDIT_TAKE) from `u` testing only
 * stream, severity, message and field `key`, and changing only severity. */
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

/* From `u`, marks EDIT_F_FIRST on each first field test whose field's tests
 * alone can end the program. Severity steps on the way run first (run()). */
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

/* Wraps the pod cache while a program is made, to record whether it is used. */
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

/* Makes a program from edit rules or routing rules (each takes the record). */
static uint16_t program(const edit_table *t, const route_table *routes, const pod_identity *id,
                        const pod_meta *meta, edit_work *w);

static uint16_t program_asking(const edit_table *t, const route_table *routes,
                               const pod_identity *id, const pod_meta *meta, edit_work *w)
{
    /* Pass on only the callbacks the cache has. */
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

    /* Lay out each rule that can apply: its tests, then its actions. A
     * routing rule is preceded by a placeholder step (picks()). */
    w->picked_count = 0;
    if (!steps_room(w, 3))
        return 0;
    for (uint32_t i = 0; i < count; i++) {
        /* A routing rule's only action. */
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
        /* A record takes the first route it meets, so nothing follows a
         * route every record of the file meets. */
        if (routes && always)
            break;
    }
    /* An EDIT_TAKE ends the program too. */
    for (uint32_t i = 1; routes && i < len; i++)
        if (w->prog[i].op == EDIT_TAKE)
            w->prog[i].no = (uint16_t)len;
    w->prog[len++] = (cond_insn){ .op = EDIT_END };
    if (len == 2) {
        w->prog[0] = w->prog[1];
        return 1;
    }

    /* Number the keys and settle the steps into their run form. */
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

    /* Hoist removals from every record; mark keys no record has at any step. */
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

    /* Skip the tests that earlier steps decide. */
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
    /* Number the keys still in use and merge chains of removals. */
    uint16_t *order = w->aux;
    uint16_t  named;
    uint16_t  keys  = numbered(w, &len, &ck, order, &named);
    uint32_t  slots = 0;
    if (!rows(w, &len, &slots) || !pick_tables(w, &len, &slots))
        return 0;

    /* After the steps: the key table, the patterns, the words. */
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

    /* When no field is dropped from every record, the first field is looked
     * up alone where it can be the only one tested. */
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

    /* The words: the value steps' slots, the pass's masks, the key lookup. */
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

/* What a pass over a record's fields keeps at hand: the key lookup, the key
 * length mask (which settles most fields) and the patterns' first-byte mask. */
typedef struct {
    cond_lookup      l;
    uint64_t         lengths, firsts;
    const cond_insn *pats;
    uint32_t         pat_n;
    bool             plans; /* some pattern is not a prefix and a star */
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

/* The program's key number for a field, or COND_NO_KEY; most fail on length. */
[[gnu::always_inline]] static inline unsigned field_key(const passing *p, const log_field *f)
{
    uint32_t len = f->key_len;
    if (!(p->lengths >> (len & 63) & 1u))
        return COND_NO_KEY;
    return cond_key_find(&p->l, f->key, len);
}

/* Marks every key's field as not found, eight bytes at a time; the first
 * sixteen always, as most programs have fewer keys. */
[[gnu::always_inline]] static inline void nowhere(uint8_t *at, uint32_t keys)
{
    static_assert(COND_NO_FIELD == 0xFF && COND_KEYS_MAX % sizeof(uint64_t) == 0);
    const uint64_t none = UINT64_MAX;
    memcpy(&at[0], &none, sizeof(none));
    memcpy(&at[8], &none, sizeof(none));
    for (uint32_t k = 16; k < keys; k += sizeof(none))
        memcpy(&at[k], &none, sizeof(none));
}

/* One pass recording where each key's field is. Out of line, like those
 * below, so most fields pass in a few instructions on the length mask. */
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

/* Whether a key matches a prefix* pattern (the usual kind); a cheap leaf. */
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

/* Whether a pattern drops a field with none of the program's keys; only keys
 * with a possible first byte are tested. */
[[gnu::always_inline]] static inline bool taken(const passing *p, const log_field *f)
{
    if (f->key_len && !(p->firsts >> ((unsigned char)f->key[0] & 63) & 1u))
        return false;
    if (pattern_begins(p->pats, p->pat_n, f->key, f->key_len))
        return true;
    return p->plans && pattern_plans(p->pats, p->pat_n, f->key, f->key_len);
}

/* Drops the fields removed from every record, closing gaps; with `places`
 * also records where kept fields are. `patterned`: patterns drop too.
 * Returns the fields left. */
[[gnu::always_inline]] static inline uint32_t dropping(const cond_insn *prog, log_field *f,
                                                       uint32_t n, uint8_t *at, const bool places,
                                                       const bool patterned)
{
    const passing p = passing_of(prog);
    uint32_t      i = 0;

    /* Until the first drop, fields stay in place. */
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

/* The whole run of a program that has no steps, only drops. */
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

/* Closes up removed fields from `first_gone` on; returns the count left. */
[[gnu::noinline]] static uint32_t close_up(log_field *f, uint32_t count, uint32_t first_gone)
{
    uint32_t n = first_gone;
    for (uint32_t i = n + 1; i < count; i++)
        if (f[i].key_len != GONE)
            f[n++] = f[i];
    return n;
}

/* Full record: close up removed fields and find the fields again. */
[[gnu::noinline]] static uint32_t make_room(const cond_insn *prog, log_field *f, uint32_t count,
                                            uint32_t first_gone, uint8_t *at)
{
    count = close_up(f, count, first_gone);
    nowhere(at, edit_head_of(prog).keys);
    find(prog, f, count, at);
    return count;
}

/* Removes fields whose key matches; returns first index << 32 | count. */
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

/* A lone first-field lookup pays only when it settles the record. Per file,
 * 16 bits: the low byte goes up one per miss and down two per hit; at
 * TRIAL_LOST the lookup is skipped, the high byte counting skips, and after
 * TRIAL_REST it is tried again. So a file settled under one time in three
 * pays for it on one record in TRIAL_REST. */
static constexpr unsigned TRIAL_LOST = 8;
static constexpr unsigned TRIAL_REST = 64;

/* Whether to look up the first field alone in this record. */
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

/* Records whether that lookup settled the record. */
[[gnu::always_inline]] static inline void tried(uint16_t *trial, bool settled)
{
    unsigned lost = *trial & 0xFFu;
    *trial        = (uint16_t)(settled ? (lost > 2 ? lost - 2 : 0) : lost + 1);
}

/* Looks up one key's field alone: its index, or COND_NO_FIELD. */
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

/* Runs the steps from `s` on. */
[[gnu::noinline]] static uint32_t run(const cond_insn *prog, const cond_insn *s, route_input *in,
                                      log_field *fields, uint32_t cap, bool *keys_plain,
                                      uint16_t *trial)
{
    /* Dispatch by step kind, once the record's fields are found. */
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

    unsigned       bit     = cond_bit(in->stream, in->severity); /* kept current */
    const unsigned head    = prog[0].flags;
    uint32_t       count   = in->field_count;
    uint32_t       changes = 0;
    uint32_t       gone = 0, first_gone = 0; /* removed fields not yet closed up */
    unsigned       plain = EDIT_F_PLAIN;
    /* The last field parsed as a number, whether it is one, and its value,
     * so consecutive comparisons on one field parse it once. */
    unsigned num_at = COND_NO_FIELD;
    bool     num_is = false;
    double   num    = 0;
    uint8_t  at[COND_KEYS_MAX];

/* Applies the severity step `s`, unless it only fills an unset one. */
#define SEVERITY()                                                        \
    do {                                                                  \
        if (!(s->flags & EDIT_F_UNSET) || in->severity == LOG_SEV_UNKNOWN) { \
            in->severity = (log_severity)s->n;                            \
            bit          = cond_bit(in->stream, in->severity);            \
        }                                                                 \
    } while (0)
/* Jump to step `to`; or to a test's `yes` or `no` by its result. */
#define GO(to)            \
    do {                  \
        s = &prog[to];    \
        goto *OPS[s->op]; \
    } while (0)
#define WAY(holds) GO((holds) ? s->yes : s->no)
/* Removes the field at `i`. */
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

    /* Before finding fields, run the stream, severity and message tests, and
     * a lone first field's (EDIT_F_FIRST); a record they end is not read. */
    {
        unsigned alone = COND_NO_KEY; /* the key looked up alone, */
        unsigned i     = COND_NO_FIELD; /* and its field's index */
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
                /* Needs no field. */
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
    /* Eight keys at a time; a record mostly has none of them. */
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
            num_at = COND_NO_FIELD; /* fields have moved */
        }
        /* config.c reserves room for every field the rules can add; a record
         * without that room is left unchanged. */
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
        num_at = COND_NO_FIELD; /* its value changes */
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
        /* A record that stream and severity send to the end costs no call. */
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
 * A routing program changes nothing, so it has a read-only walk of its own.
 * Fields are looked up as late as in run(): not at all, the first one alone,
 * or all keys in one pass once a second field is tested. */

/* A record's progress through the picked rules: kinds before `next` are
 * looked up; `count` cursors, each the next rule of one matched text. A
 * CUR_ALL cursor walks every rule of its kind (stored above that bit). There
 * is always room for one cursor per kind not yet looked up. */
typedef struct {
    uint32_t next, count;
    uint32_t at[PICK_CURSORS];
} picking;

static constexpr uint32_t CUR_ALL  = 1u << 16;
static constexpr unsigned CUR_KIND = 17;

/* What an EDIT_PICK reads. `at` is nullptr when the kinds' one field was
 * looked up alone and is at `alone_at`. */
typedef struct {
    const cond_insn   *prog;
    const uint8_t     *words, *kinds;
    const route_input *in;
    const uint8_t     *at;
    unsigned           alone_at;
} picker;

/* The value a kind's rules are found by; false if the record lacks it. */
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

/* For a CUR_ALL walk: whether the value has rule `m`'s prefix or suffix in
 * kind `d`. Pieces return true; the rule's own pattern decides. */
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

/* Scans the value for kind `d`'s pieces and keeps the first rule of each
 * piece found, at most `room` and PICK_HITS. */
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
        /* No piece here. */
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
                /* Too many: walk every rule of the kind instead. */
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

/* One pass over the value for prefix or suffix kind `d`: at each length,
 * shortest first, keeps the first rule matching; at most `room`. */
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
                /* Too many: walk every rule of the kind instead. */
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

/* Moves the cursors from `from` on past step `u`, dropping those with no
 * rule left. Returns the earliest rule's step if before `best`, else `best`. */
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

/* Where EDIT_PICK `s` sends the record: the first later rule it may match in
 * its row, else past the row. `at`, `alone_at`: as in `picker`. */
[[gnu::noinline]] static unsigned picked_at(const cond_insn *prog, const cond_insn *s,
                                            const route_input *in, const uint8_t *at,
                                            unsigned alone_at, picking *p)
{
    const uint8_t *words = (const uint8_t *)prog + edit_head_of(prog).slots_at;
    const picker   x     = { prog, words, words + 2 * (size_t)s->yes, in, at, alone_at };
    const unsigned u     = (unsigned)(s - prog);
    unsigned       best  = moved_on(&x, p, 0, u, s->no);

    /* Look up the next kinds with a rule before the current target. They are
     * in order of first rule, so stop at the first that has none. */
    while (p->next < s->n) {
        const unsigned d    = p->next;
        const uint8_t *kind = x.kinds + 2 * (size_t)PICK_WORDS * d;
        if (cond_word(kind, PICK_W_LOW) >= best)
            break;
        p->next++;
        const char *val;
        size_t      len;
        /* All its rules are passed, or the record lacks the field. */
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

/* Runs a routing program from `s`, past its stream and severity tests. */
[[gnu::noinline]] static uint32_t routed(const cond_insn *prog, const cond_insn *s,
                                         const route_input *in, const unsigned bit,
                                         uint16_t *trial)
{
    const log_field *fields = in->fields;
    const uint32_t   count  = in->field_count;
    unsigned         alone    = COND_NO_KEY;   /* the key looked up alone, */
    unsigned         alone_at = COND_NO_FIELD; /* and its field's index */
    bool             found    = false;         /* every key's field is in at[] */
    /* The last number parsed: see run(). */
    unsigned num_at = COND_NO_FIELD;
    bool     num_is = false;
    double   num    = 0;
    /* Progress through the picked rules, from the first EDIT_PICK; and
     * whether their one field was looked up alone. */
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
                /* Look up the rules' one field alone, or all keys. */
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
                /* A second field: the lone lookup did not settle it. */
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
            /* An EDIT_TAKE, or the end with no rule. */
            if (alone != COND_NO_KEY && !found)
                tried(trial, true);
            return s->op == EDIT_TAKE ? s->len : ROUTE_NO_RULE;
        }
        s = &prog[yes ? s->yes : s->no];
    }
}

uint32_t route_run(const cond_insn *prog, const route_input *in, uint16_t *trial)
{
    /* A record that stream and severity settle costs no call. */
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
 * The plain interpreter: rule after rule, each field looked up when an
 * action names it. The programs above must agree with it; a file whose
 * program could not be made uses it. */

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
