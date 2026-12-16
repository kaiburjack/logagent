/* cond.h -- a rule's condition as the records of one file meet it.
 *
 * A match block and its `where` ask about two kinds of thing: where a record
 * came from -- the namespace, the container, the pod's labels -- and what it
 * says: its stream, its severity, its fields, its message. The first kind is
 * the same for every record of a file, and the second is all that is left to
 * ask of each one. So a condition is made twice. When the configuration is
 * read, every pattern in it is read (glob_plan), every number is parsed and
 * every test of a record is written down as a cond_leaf. And when a file's
 * records first need it, the condition is worked out for that file: the
 * questions about the pod are answered there and then, what they decide is
 * decided -- a rule about another namespace is no rule at all for this file
 * -- and what remains is laid out as tests in a row, each naming the test
 * that follows a yes and the one that follows a no, the cheapest first.
 * Running it is a walk down that row: no tree, no third answer, nothing the
 * file already settled.
 *
 * The third answer is why this takes care. A condition on a pod the cache
 * does not know is neither met nor unmet (see expr.c), and what a rule
 * needs to know is whether its condition is met: so the condition is not
 * worked out as itself but as the two questions "is it met" and "is it
 * unmet", each of which has a plain yes or no for an answer, and a `!` asks
 * the other one of what it negates. A test of the pod that cannot be
 * answered yet answers no to both.
 *
 * What it is good for is the generation of the configuration and of the pod
 * cache it was made at; whoever keeps one keeps those beside it.
 */
#ifndef LOGAGENT_COND_H
#define LOGAGENT_COND_H

#include <stdint.h>
#include <string.h>

#include "route.h"
#include "util.h"

/* ----------------------------------------------------------------- leaf -- */

/* An ordering against what was written: by number where both are numbers,
 * by byte otherwise. */
typedef struct {
    const char *lit;
    uint32_t    lit_len;
    uint8_t     op; /* COND_LT .. COND_GE */
    bool        num_ok;
    double      num;
} cond_order;

enum : uint8_t { COND_LT, COND_LE, COND_GT, COND_GE };

bool cond_order_holds(const cond_order *o, const char *val, size_t len);

/* The two halves of that, for one who reads a value's number once and asks
 * several orderings of it: what it says of a value that spells the number
 * `v`, where the ordering is against a number (num_ok); and of any other. */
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

/* A value as the number it spells, in what a JSON number is spelled with;
 * false for anything else, which then compares as text. The second is the
 * expression language's own reading, in expr.c, which the first gives the
 * answers of. */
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

/* The stream and the severity of a record as one of sixteen bits. */
static inline unsigned cond_bit(log_stream stream, log_severity sev)
{
    return (stream == LOG_STREAM_STDERR ? 8u : 0u) + ((unsigned)sev & 7u);
}

/* One test that needs nothing but the record. Of a field that is there it
 * is what `is` asks of the value, the other way round when `inverted`; of a
 * field that is not there it is `absent`. */
typedef struct {
    uint8_t     on;
    uint8_t     is;
    bool        inverted;
    bool        absent;
    bool        unfit; /* its key is longer than a step can say */
    uint16_t    bits;  /* COND_ON_BITS: the bits of the records it holds of */
    uint16_t    key_len;
    const char *key;
    union {
        const glob_plan  *glob;
        const cond_order *order;
    } u;
} cond_leaf;

/* What a match block says of a record itself -- stream, min_severity, field
 * and message -- as leaves, made once from the rule. Its patterns are in the
 * arena it was made from, not in it: a rule holding one by value is moved,
 * and copied into other tables, and each copy asks what the rule asks. */
typedef struct cond_match {
    cond_leaf bits, field, message;
    bool      has_bits, has_field, has_message;
} cond_match;

/* False when the memory for a pattern could not be had from `a`. */
[[nodiscard]] bool cond_match_make(cond_match *cm, arena *a, const match_rule *m);

/* ---------------------------------------------------------------- build -- */

/* A condition being worked out: a tree of leaves under "both" and "either",
 * with nothing in it that is already decided. */
typedef uint16_t cond_ref;

static constexpr cond_ref COND_TRUE  = 0xFFFF; /* met by every record */
static constexpr cond_ref COND_FALSE = 0xFFFE; /* met by none */

/* What an expression's terms and a match block's leaves come to at most:
 * expr.c lets an expression have 512. */
static constexpr unsigned COND_MAX_NODES = 544;

typedef struct {
    uint8_t  kind;
    bool     negated; /* a leaf: its answer the other way round */
    uint8_t  cost;
    uint16_t bits;    /* a leaf on the bits: its own, which merging changes */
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
    bool      full; /* asked for more nodes than there are: nothing built stands */
    /* The members of the list being laid out, and of the lists it is in. */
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

/* Whether the expression is met (`met`), or unmet, by a record of the file
 * of pod `id`, as a condition in `b`. In expr.c, which knows what an
 * expression is made of. A null expression is met by everything. */
cond_ref expr_residual(const expr *e, bool met, const pod_identity *id, const pod_meta *meta,
                       cond_build *b);

/* The whole of a rule's condition for that file: what its match block says
 * of the pod, answered; what it says of a record, and its `where`, left.
 * COND_FALSE while the pod is not known to the cache and the block asks
 * about it -- a rule does not wait for that, as a route does not. */
cond_ref cond_rule(cond_build *b, const match_rule *m, const cond_match *cm,
                   const pod_identity *id, const pod_meta *meta);

/* ------------------------------------------------------------- programs -- */

/* One step of a program. A test goes on to one of the steps it names;
 * anything from COND_ACTS up is not a test, and belongs to whoever made the
 * program.
 *
 * A test is written twice. cond_emit lays it out as the condition has it:
 * the field's key, a pattern, and the two steps for "it holds" and "it does
 * not", with the flags saying which of them a field that is not there and a
 * pattern that does not match belong to. cond_settle then makes it what is
 * run: the key a number (cond_keys), the flags gone into three steps to go
 * on to -- the field is not there, the value answers yes, it answers no --
 * and a pattern that is a name, or a name and a star, a comparison of
 * bytes. Nothing is decided twice when a record is read. */
typedef struct cond_insn {
    uint8_t  op;
    uint8_t  flags;
    uint16_t yes, no;
    uint16_t n; /* the bits; a key's length, and settled its number */
    union {
        const char *key; /* as laid out */
        struct {         /* settled */
            uint32_t len;  /* of what `arg` points at, where that is bytes */
            uint16_t gone; /* the step for a field that is not there */
            uint16_t more;
        };
    };
    const void *arg;
} cond_insn;

static_assert(sizeof(cond_insn) == 24, "a step is three words");

enum : uint8_t {
    COND_BITS,       /* n: the streams and severities it holds of */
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

/* As laid out. */
enum : uint8_t {
    COND_F_INVERTED = 1u << 0,
    COND_F_ABSENT   = 1u << 1,
};

/* Where a test goes while its condition is being laid out, before the steps
 * either side of it have a place: on to what the condition guards, and past
 * it. cond_emit leaves the first as the step after the tests; the second is
 * the caller's to fill in, with cond_resolve, once it knows where that is. */
static constexpr uint16_t COND_GOES_ON   = 0xFFFF;
static constexpr uint16_t COND_GOES_PAST = 0xFFFE;

/* Lays the condition out as tests at out[*len...], in the order they run,
 * and moves *len past them. `root` is neither COND_TRUE nor COND_FALSE. May
 * find, laying it out, that it is one of those after all: then nothing is
 * written and that is what is returned; otherwise `root`. Writes no more
 * steps than the condition has nodes. */
cond_ref cond_emit(cond_build *b, cond_ref root, cond_insn *out, uint16_t *len);

/* Gives every test in out[from, to) that goes past its condition the step
 * `past` to go to. */
void cond_resolve(cond_insn *out, uint16_t from, uint16_t to, uint16_t past);

/* Makes a test that was laid out the one that is run, of the field numbered
 * `key` (which a test of the message does not look at). After it `yes` is
 * where a value goes that the pattern matches, the order holds of, or --
 * COND_FIELD_HAS -- that is there at all, and `no` where any other goes:
 * two tests of one key against one pattern go the same way for the same
 * value, whichever way round they were written. */
void cond_settle(cond_insn *s, uint16_t key);

/* Whether two settled tests ask the same of the same thing. */
bool cond_same_test(const cond_insn *a, const cond_insn *b);

/* What a settled test of a value -- not COND_FIELD_HAS, not
 * COND_FIELD_AMONG -- answers of these bytes. */
bool cond_holds_of(const cond_insn *s, const char *val, size_t len);

/* What the answer one such test gave of a value says of another test of the
 * same value: 1 when that one holds of it too, -1 when it does not, 0 when
 * it can be either. A value that is "/api/v1/orders" begins with "/api/",
 * and one that does not begin with "/api/" is not "/api/v1/orders"; one
 * that begins with "/api/" does not begin with "/health"; a code of 500 or
 * more is one of 400 or more, and is not below 300. Only what is so of
 * every value is said: 0 is never wrong. */
int cond_follows(const cond_insn *a, bool held, const cond_insn *b);

/* ----------------------------------------------------------------- keys -- */

/* The keys a program asks about, each once and each with a number: a table
 * of steps that are only a key and its length. A record's fields are looked
 * up in it, and the answer for a field is its key's number or that the
 * program has no use for it.
 *
 * The lookup is by the key's length first, and has for each length what
 * settles a field of it in a few instructions. Most lengths one key has at
 * most: its first bytes and its last are there, read as two words, and a
 * field of that length is compared with them without the key being read. A
 * length several keys have has them in slots, one each, picked by one or
 * two bytes of the key -- chosen when the table is made so that no two keys
 * of the length come to one slot -- and a field is compared with the one
 * key its bytes pick, by the first bytes that key has with it (`arg`).
 * Where no two bytes tell a length's keys apart, or there are too many to
 * try, a number made of all the bytes picks the slot, and the slots behind
 * it follow. */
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

/* The number of `key` in the table, added if it is not there. COND_NO_KEY
 * when it cannot be: the table has no room, or -- *unfit -- the key is of a
 * length no table takes. */
uint16_t cond_key(cond_keys *ck, const char *key, size_t key_len, bool *unfit);

/* The lookup of these keys in sixteen-bit words: how many `words` has to
 * have room for, and the words filled in, which returns how many of them
 * the lookup is. */
uint32_t cond_keys_words(const cond_keys *ck);
uint32_t cond_keys_table(const cond_keys *ck, uint16_t *words);

/* The lengths the keys have, a bit each by the length's low six bits: what
 * a pass over a record's fields holds in a register, to pass most of them
 * on without reading anything but their length. */
uint64_t cond_keys_lengths(const cond_keys *ck);

/* What the lookup has for a length, by its `kind`. One key: its number
 * (`at`), its head -- the bytes cond_head() reads -- and, of a key longer
 * than that, its last eight bytes. Several, or none: where the length's
 * slots begin (`at`, counted from the first of all slots in COND_CLASS_STEP
 * words), the mask that picks one, and what it is that picks: the key's
 * byte at `p`; that and COND_CLASS_TIMES the one at `q`; or all its bytes
 * (cond_hash). A slot is the number of a key or COND_NO_KEY. A length no
 * key has is all zeroes, which is the first slots by a key's first byte,
 * and they have none. */
typedef struct {
    uint64_t head, tail;
    uint16_t at, mask;
    uint8_t  p, q, spare;
    uint8_t  kind;
} cond_class;

enum : uint8_t { COND_CLASS_BYTE, COND_CLASS_ONE, COND_CLASS_BYTES, COND_CLASS_HASHED };

static constexpr unsigned COND_CLASS_TIMES = 31;
static constexpr unsigned COND_CLASS_STEP  = 8;

/* The lookup as a record's fields are put to it: a class a length, from
 * none to the longest, and behind them the slots. */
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

/* The head of a key of `n` bytes, one at least: all of a key of eight
 * bytes or fewer, read so that two keys of one length have one head only if
 * they are the same bytes; and the first eight of a longer one. A key in a
 * table has its head with it, as its `arg`. */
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

/* A number of all the bytes of a key or a value that has a byte at least,
 * to pick a slot by: read by the word, the last word from the end. Two
 * that differ in any byte differ in it, but for chance. */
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
    /* What the top bytes of a word did is in the top bits only: folded
     * down, and spread again. */
    h ^= h >> 32;
    return (uint32_t)(h * K >> 32);
}

/* Out of the way of what most fields come to, and given nothing by its
 * address, so that a pass keeps what it has at hand in registers: whether
 * these bytes are a key's behind the head they share with it; and the
 * number of the key these bytes are among those in `slots`, which all the
 * bytes pick one of by `mask`, or COND_NO_KEY. */
bool     cond_key_rest(const char *have, const char *key, uint32_t len);
unsigned cond_key_hashed(const cond_insn *keys, const uint8_t *slots, unsigned mask,
                         const char *key, uint32_t len);

/* The number of the key these bytes are, or COND_NO_KEY. Inline: where a
 * record's fields are passed one after another this is what each field of a
 * key's length is put to, and for most of them it is one comparison. */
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

/* Where a record's field under each key is, a byte a key: its place among
 * the record's fields, or that there is none. */
static constexpr uint8_t COND_NO_FIELD = 0xFF;

/* ---------------------------------------------------------------- among -- */

/* A field compared with one value after another -- a rule for each logger,
 * each path, each tenant -- is one step: the value picks a slot, and the
 * slot the test whose value it is. `slots` has `mask` + 1 words, each the
 * place in the program of a COND_FIELD_IS or 0; a value none of them has
 * goes on to the step's `no`. */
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

/* How many slots that many values are given, and the words filled in: every
 * member is a settled COND_FIELD_IS in `prog`. */
uint32_t cond_among_slots(uint32_t values);
void     cond_among_fill(const cond_insn *prog, const uint16_t *tests, uint32_t count,
                         uint16_t *slots, uint32_t slot_count);

#endif /* LOGAGENT_COND_H */
