/* cond.h -- a rule's condition, worked out for the records of one file.
 *
 * A match block and its `where` test the pod (namespace, container, labels),
 * which is the same for every record of a file, and the record (stream,
 * severity, fields, message). Reading the configuration compiles patterns
 * (glob_plan), parses numbers and turns each record test into a cond_leaf.
 * When a file's records first need the condition, the pod tests are decided
 * for that file and the rest is laid out as a row of tests, cheapest first,
 * each naming the next step for yes and for no.
 *
 * A test on a pod the cache does not know is neither true nor false
 * (expr.c), so a condition is built as one of two yes/no questions, "is it
 * met" or "is it unmet"; `!` swaps them. An undecidable pod test gives no
 * to both.
 *
 * The result is valid for the configuration and pod cache generations it was
 * built at; whoever keeps it keeps those with it. */
#ifndef LOGAGENT_COND_H
#define LOGAGENT_COND_H

#include <stdint.h>
#include <string.h>

#include "route.h"
#include "util.h"

/* ----------------------------------------------------------------- leaf -- */

/* A comparison with a literal: numeric where both are numbers, else bytewise. */
typedef struct {
    const char *lit;
    uint32_t    lit_len;
    uint8_t     op; /* COND_LT .. COND_GE */
    bool        num_ok;
    double      num;
} cond_order;

enum : uint8_t { COND_LT, COND_LE, COND_GT, COND_GE };

bool cond_order_holds(const cond_order *o, const char *val, size_t len);

/* The two halves of cond_order_holds, for a caller that parses a value once:
 * for a value that is the number `v` (num_ok orderings only), and for any. */
static inline bool cond_order_of_number(const cond_order *o, double v)
{
    switch (o->op) {
    case COND_LT: return v < o->num;
    case COND_LE: return v <= o->num;
    case COND_GT: return v > o->num;
    default:      return v >= o->num;
    }
}
bool cond_order_of_bytes(const cond_order *o, const char *val, size_t len);

/* Parses a value as a JSON-style number; false for anything else, which then
 * compares as text. expr_value_number (expr.c) is the expression language's
 * parser; cond_number gives the same results. */
bool cond_number(const char *s, size_t len, double *out);
bool expr_value_number(const char *s, size_t len, double *out);

enum : uint8_t {
    COND_ON_BITS,  /* the stream and the severity */
    COND_ON_FIELD, /* a field, by its key */
    COND_ON_MSG,   /* the message */
};

enum : uint8_t {
    COND_IS_PRESENT, /* there is one */
    COND_IS_GLOB,    /* it matches a pattern */
    COND_IS_ORDER,   /* it is below, or above, what was written */
};

/* A record's stream and severity as a bit number, 0 to 15. */
static inline unsigned cond_bit(log_stream stream, log_severity sev)
{
    return (stream == LOG_STREAM_STDERR ? 8u : 0u) + ((unsigned)sev & 7u);
}

/* One test of the record alone. For a present field the result is `is`
 * applied to the value, negated when `inverted`; for a missing one, `absent`. */
typedef struct {
    uint8_t     on;
    uint8_t     is;
    bool        inverted;
    bool        absent;
    bool        unfit; /* key too long for a step */
    uint16_t    bits;  /* COND_ON_BITS: the cond_bit()s it is true for */
    uint16_t    key_len;
    const char *key;
    union {
        const glob_plan  *glob;
        const cond_order *order;
    } u;
} cond_leaf;

/* A match block's record tests (stream, min_severity, field, message) as
 * leaves, made once per rule. The patterns live in the arena, not here, so a
 * rule holding this by value can be moved and copied into other tables. */
typedef struct cond_match {
    cond_leaf bits, field, message;
    bool      has_bits, has_field, has_message;
} cond_match;

/* False when a pattern could not be allocated from `a`. */
[[nodiscard]] bool cond_match_make(cond_match *cm, arena *a, const match_rule *m);

/* ---------------------------------------------------------------- build -- */

/* A condition being built: a tree of leaves under "both" (and) and "either"
 * (or). Decided parts fold into COND_TRUE or COND_FALSE. */
typedef uint16_t cond_ref;

static constexpr cond_ref COND_TRUE  = 0xFFFF; /* met by every record */
static constexpr cond_ref COND_FALSE = 0xFFFE; /* met by none */

/* An expression's terms (at most 512, expr.c) plus a match block's leaves. */
static constexpr unsigned COND_MAX_NODES = 544;

typedef struct {
    uint8_t  kind;
    bool     negated; /* a leaf: result inverted */
    uint8_t  cost;
    uint16_t bits;    /* a bits leaf: its own copy, which merging changes */
    union {
        const cond_leaf *leaf;
        struct {
            cond_ref l, r;
        } of;
    } u;
} cond_node;

typedef struct {
    cond_node nodes[COND_MAX_NODES];
    uint16_t  count;
    bool      full; /* ran out of nodes: nothing built is valid */
    /* Stack of the members of the list being laid out and its outer lists. */
    cond_ref  work[COND_MAX_NODES];
    uint16_t  work_top;
} cond_build;

static inline void cond_build_reset(cond_build *b)
{
    b->count    = 0;
    b->full     = false;
    b->work_top = 0;
}

cond_ref cond_test(cond_build *b, const cond_leaf *leaf, bool negated);
cond_ref cond_both(cond_build *b, cond_ref l, cond_ref r);
cond_ref cond_either(cond_build *b, cond_ref l, cond_ref r);

/* The condition, built in `b`, under which a record of pod `id`'s file meets
 * the expression (`met`) or surely fails it (!met). In expr.c. A null
 * expression is met by everything. */
cond_ref expr_residual(const expr *e, bool met, const pod_identity *id, const pod_meta *meta,
                       cond_build *b);

/* A rule's whole condition for that file: the match block's pod tests
 * decided, its record tests and `where` left. COND_FALSE while the block
 * tests a pod the cache does not know; like a route, a rule does not wait. */
cond_ref cond_rule(cond_build *b, const match_rule *m, const cond_match *cm,
                   const pod_identity *id, const pod_meta *meta);

/* ------------------------------------------------------------- programs -- */

/* One step of a program. A test goes on to one of the steps it names; ops
 * from COND_ACTS up are not tests and belong to whoever made the program.
 *
 * A test has two forms. cond_emit writes it as laid out: the field's key, a
 * pattern, the steps for "holds" and "does not", and flags saying where a
 * missing field and a non-match go. cond_settle turns it into the form that
 * runs: the key becomes a number (cond_keys), the flags become three targets
 * (field missing, yes, no), and a pattern that is a literal, or a literal
 * and a trailing star, becomes a byte comparison. */
typedef struct cond_insn {
    uint8_t  op;
    uint8_t  flags;
    uint16_t yes, no;
    uint16_t n; /* COND_BITS: the bits; else the key's length, settled its number */
    union {
        const char *key; /* as laid out */
        struct {         /* settled */
            uint32_t len;  /* bytes at `arg`, where it points at bytes */
            uint16_t gone; /* the step for a missing field */
            uint16_t more;
        };
    };
    const void *arg;
} cond_insn;

static_assert(sizeof(cond_insn) == 24, "a step is three words");

enum : uint8_t {
    COND_BITS,       /* n: the cond_bit()s it holds for */
    COND_MSG_GLOB,   /* arg: a glob_plan */
    COND_MSG_ORDER,  /* arg: a cond_order */
    COND_MSG_IS,     /* settled: the message is the len bytes at arg */
    COND_MSG_BEGINS, /* settled: it begins with them */
    COND_FIELD_HAS,
    COND_FIELD_GLOB,
    COND_FIELD_ORDER,
    COND_FIELD_IS,
    COND_FIELD_BEGINS,
    COND_FIELD_AMONG, /* which of several values a field has: see cond_among */
    COND_ACTS,        /* the first that is not a test */
};

static inline bool cond_asks_fields(uint8_t op)
{
    return op >= COND_FIELD_HAS && op < COND_ACTS;
}

/* A test's flags as laid out, before cond_settle. */
enum : uint8_t {
    COND_F_INVERTED = 1u << 0,
    COND_F_ABSENT   = 1u << 1,
};

/* Placeholder targets while a condition is laid out: on to what it guards,
 * and past it. cond_emit makes COND_GOES_ON the step after the tests; the
 * caller fills in COND_GOES_PAST with cond_resolve once it knows where. */
static constexpr uint16_t COND_GOES_ON   = 0xFFFF;
static constexpr uint16_t COND_GOES_PAST = 0xFFFE;

/* Writes the condition as tests at out[*len...] in run order and advances
 * *len. `root` is not COND_TRUE or COND_FALSE; if laying it out shows it is
 * one after all, nothing is written and that constant is returned, otherwise
 * `root`. Writes at most one step per node. */
cond_ref cond_emit(cond_build *b, cond_ref root, cond_insn *out, uint16_t *len);

/* Points every COND_GOES_PAST of the tests in out[from, to) at `past`. */
void cond_resolve(cond_insn *out, uint16_t from, uint16_t to, uint16_t past);

/* Turns a laid-out test into its run form, on field number `key` (unused by
 * message tests). Then `yes` is taken when the pattern matches, the ordering
 * holds or (COND_FIELD_HAS) the field exists, `no` otherwise: two tests of
 * one key and pattern branch alike whichever way round they were written. */
void cond_settle(cond_insn *s, uint16_t key);

/* Whether two settled tests are the same test. */
bool cond_same_test(const cond_insn *a, const cond_insn *b);

/* The result of a settled value test (not COND_FIELD_HAS or
 * COND_FIELD_AMONG) on these bytes. */
bool cond_holds_of(const cond_insn *s, const char *val, size_t len);

/* Given that test `a` gave `held` for a value, what test `b` gives for the
 * same value: 1 true, -1 false, 0 either. E.g. a value equal to
 * "/api/v1/orders" begins with "/api/"; one beginning with "/api/" does not
 * begin with "/health"; a code >= 500 is >= 400 and not < 300. Only sure
 * implications are reported: 0 is always safe. */
int cond_follows(const cond_insn *a, bool held, const cond_insn *b);

/* ----------------------------------------------------------------- keys -- */

/* The keys a program names, each once and numbered: a table of steps
 * holding only a key and its length. A record's field is looked up by its
 * length first (cond_class) and gets its key's number, or COND_NO_KEY. */
static constexpr uint16_t COND_NO_KEY        = 0xFFFF;
static constexpr unsigned COND_KEYS_MAX      = 4096;
static constexpr unsigned COND_KEY_BYTES_MAX = 255;

typedef struct {
    cond_insn *keys;
    uint16_t   count, room;
    uint16_t   longest;
    uint16_t   first[COND_KEY_BYTES_MAX + 1]; /* the last key added of each length */
} cond_keys;

static inline void cond_keys_reset(cond_keys *ck, cond_insn *keys, uint16_t room)
{
    ck->keys    = keys;
    ck->count   = 0;
    ck->room    = room;
    ck->longest = 0;
    for (unsigned i = 0; i <= COND_KEY_BYTES_MAX; i++)
        ck->first[i] = COND_NO_KEY;
}

/* The number of `key` in the table, added if new. COND_NO_KEY when it cannot
 * be added: the table is out of room, or (*unfit) no table can take it -- a
 * length of 0 or over COND_KEY_BYTES_MAX, or COND_KEYS_MAX keys already. */
uint16_t cond_key(cond_keys *ck, const char *key, size_t key_len, bool *unfit);

/* The lookup as 16-bit words: cond_keys_words gives the room `words` needs,
 * cond_keys_table fills them and returns how many it used. */
uint32_t cond_keys_words(const cond_keys *ck);
uint32_t cond_keys_table(const cond_keys *ck, uint16_t *words);

/* A bit per key length (its low six bits). A pass over a record's fields
 * keeps this in a register and skips most fields by length alone. */
uint64_t cond_keys_lengths(const cond_keys *ck);

/* The lookup entry for one length, by `kind`. COND_CLASS_ONE: the key's
 * number (`at`), its head and, if longer, its last eight bytes, so a field
 * is compared without reading the key. Otherwise each key of the length has
 * a slot from `at` (in COND_CLASS_STEP words from the first slot), picked
 * under `mask` by the byte at `p` (BYTE), or that plus COND_CLASS_TIMES times
 * the byte at `q` (BYTES), chosen so no two keys share a slot; else by
 * cond_hash, collisions taking the next slots (HASHED). A slot holds a key
 * number or COND_NO_KEY. A length with no key is all zeroes: the first
 * slots, which are empty. */
typedef struct {
    uint64_t head, tail;
    uint16_t at, mask;
    uint8_t  p, q, spare;
    uint8_t  kind;
} cond_class;

enum : uint8_t { COND_CLASS_BYTE, COND_CLASS_ONE, COND_CLASS_BYTES, COND_CLASS_HASHED };

static constexpr unsigned COND_CLASS_TIMES = 31;
static constexpr unsigned COND_CLASS_STEP  = 8;

/* The lookup in use: a cond_class per length, 0 to `longest`, then slots. */
typedef struct {
    const cond_insn *keys;
    const uint8_t   *lengths;
    const uint8_t   *slots;
    uint32_t         longest;
} cond_lookup;

static inline void cond_lookup_at(cond_lookup *l, const cond_insn *keys, const uint8_t *lengths,
                                  uint32_t longest)
{
    l->keys    = keys;
    l->lengths = lengths;
    l->slots   = lengths + sizeof(cond_class) * ((size_t)longest + 1);
    l->longest = longest;
}

static inline uint16_t cond_word(const uint8_t *words, size_t i)
{
    uint16_t w;
    memcpy(&w, words + 2 * i, sizeof(w));
    return w;
}

/* The head of a key of `n` >= 1 bytes: for eight or fewer, all of them, so
 * two keys of one length share a head only if equal; else the first eight.
 * A key in a table keeps its head in `arg`. */
static constexpr uint32_t COND_HEAD_BYTES = sizeof(uint64_t);
static_assert(sizeof(void *) == sizeof(uint64_t), "a key's head is kept where a step points");

[[gnu::always_inline]] static inline uint64_t cond_head(const char *s, uint32_t n)
{
    if (n >= COND_HEAD_BYTES) {
        uint64_t w;
        memcpy(&w, s, sizeof(w));
        return w;
    }
    if (n >= sizeof(uint32_t)) {
        uint32_t a, b;
        memcpy(&a, s, sizeof(a));
        memcpy(&b, s + (n - sizeof(b)), sizeof(b));
        return (uint64_t)b << 32 | a;
    }
    const unsigned char *u = (const unsigned char *)s;
    return (uint64_t)u[n - 1] << 16 | (uint64_t)u[n >> 1] << 8 | u[0];
}

static inline uint64_t cond_key_head(const cond_insn *k)
{
    return (uint64_t)(uintptr_t)k->arg;
}

/* The last eight bytes of a key longer than its head. */
[[gnu::always_inline]] static inline uint64_t cond_tail(const char *s, uint32_t n)
{
    uint64_t w;
    memcpy(&w, s + (n - sizeof(w)), sizeof(w));
    return w;
}

/* A hash of every byte of a non-empty key or value, to pick a slot. Read a
 * word at a time, the last word from the end. */
static inline uint32_t cond_hash(const char *s, size_t n)
{
    static constexpr uint64_t K = 0x9E3779B97F4A7C15u;
    uint64_t                  h = n, w;
    if (n >= sizeof(w)) {
        for (size_t i = 0; n - i > sizeof(w); i += sizeof(w)) {
            memcpy(&w, s + i, sizeof(w));
            h = (h ^ w) * K;
        }
        memcpy(&w, s + (n - sizeof(w)), sizeof(w));
    } else if (n >= sizeof(uint32_t)) {
        uint32_t a, b;
        memcpy(&a, s, sizeof(a));
        memcpy(&b, s + (n - sizeof(b)), sizeof(b));
        w = (uint64_t)a << 32 | b;
    } else {
        const unsigned char *u = (const unsigned char *)s;
        w                      = (uint64_t)u[0] << 16 | (uint64_t)u[n >> 1] << 8 | u[n - 1];
    }
    h = (h ^ w) * K;
    /* The top bytes only reach the top bits: fold them down and mix again. */
    h ^= h >> 32;
    return (uint32_t)(h * K >> 32);
}

/* Out of line (most fields never get here) and passed nothing by address,
 * so the caller's pass stays in registers. cond_key_rest: whether the bytes
 * past the shared head are the key's. cond_key_hashed: the number of the key
 * in hashed `slots` that these bytes are, or COND_NO_KEY. */
bool     cond_key_rest(const char *have, const char *key, uint32_t len);
unsigned cond_key_hashed(const cond_insn *keys, const uint8_t *slots, unsigned mask,
                         const char *key, uint32_t len);

/* The number of the key these bytes are, or COND_NO_KEY. Inline: every field
 * of a key's length goes through it, and most need one comparison. */
[[gnu::always_inline]] static inline unsigned cond_key_find(const cond_lookup *l, const char *key,
                                                           uint32_t len)
{
    /* No key is empty, and none is longer than the longest. */
    if (len - 1 >= l->longest)
        return COND_NO_KEY;
    cond_class c;
    memcpy(&c, l->lengths + sizeof(c) * len, sizeof(c));
    if (c.kind == COND_CLASS_ONE) {
        if (cond_head(key, len) != c.head)
            return COND_NO_KEY;
        if (len > COND_HEAD_BYTES) {
            if (cond_tail(key, len) != c.tail)
                return COND_NO_KEY;
            if (len > 2 * COND_HEAD_BYTES && !cond_key_rest(l->keys[c.at].key, key, len))
                return COND_NO_KEY;
        }
        return c.at;
    }
    const uint8_t       *slots = l->slots + 2 * COND_CLASS_STEP * (size_t)c.at;
    const unsigned char *u     = (const unsigned char *)key;
    unsigned             pick  = u[c.p];
    if (c.kind != COND_CLASS_BYTE) {
        if (c.kind == COND_CLASS_HASHED)
            return cond_key_hashed(l->keys, slots, c.mask, key, len);
        pick += u[c.q] * COND_CLASS_TIMES;
    }
    unsigned k = cond_word(slots, pick & c.mask);
    /* Most fields of the length are past here with no key in their slot. */
    if (k == COND_NO_KEY || cond_head(key, len) != cond_key_head(&l->keys[k]))
        return COND_NO_KEY;
    return len <= COND_HEAD_BYTES || cond_key_rest(l->keys[k].key, key, len) ? k : COND_NO_KEY;
}

/* Per key, a byte: the index of the record's field with that key, or none. */
static constexpr uint8_t COND_NO_FIELD = 0xFF;

/* ---------------------------------------------------------------- among -- */

/* A field compared with many values (a rule per logger, path or tenant) is
 * one step: the value's hash picks a slot, the slot names the matching
 * COND_FIELD_IS. `slots` has s->len + 1 words, each a step number or 0; a
 * value not among them goes to the step's `no`. */
static inline unsigned cond_among(const cond_insn *prog, const cond_insn *s, const uint8_t *slots,
                                  const char *val, uint32_t len)
{
    unsigned mask = s->len;
    for (unsigned h = len ? cond_hash(val, len) : 0;; h++) {
        unsigned at = cond_word(slots, h & mask);
        if (!at)
            return s->no;
        const cond_insn *m = &prog[at];
        if (m->len == len && mem_eq(m->arg, val, len))
            return m->yes;
    }
}

/* The slot count for `values` values, and the slots filled in; each of
 * `tests` is a settled COND_FIELD_IS in `prog`. */
uint32_t cond_among_slots(uint32_t values);
void     cond_among_fill(const cond_insn *prog, const uint16_t *tests, uint32_t count,
                         uint16_t *slots, uint32_t slot_count);

#endif /* LOGAGENT_COND_H */
