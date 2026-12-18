#ifndef LOGAGENT_COND_H
#define LOGAGENT_COND_H

#include <stdint.h>
#include <string.h>

#include "route.h"
#include "util.h"

typedef struct {
    const char *lit;
    uint32_t    lit_len;
    uint8_t     op;
    bool        num_ok;
    double      num;
} cond_order;

enum : uint8_t { COND_LT, COND_LE, COND_GT, COND_GE };

bool cond_order_holds(const cond_order *o, const char *val, size_t len);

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

bool cond_number(const char *s, size_t len, double *out);
bool expr_value_number(const char *s, size_t len, double *out);

enum : uint8_t {
    COND_ON_BITS,
    COND_ON_FIELD,
    COND_ON_MSG,
    COND_ON_PREDICATE,
};

enum : uint8_t {
    COND_IS_PRESENT,
    COND_IS_GLOB,
    COND_IS_ORDER,
};

static inline unsigned cond_bit(log_stream stream, log_severity sev)
{
    return (stream == LOG_STREAM_STDERR ? 8u : 0u) + ((unsigned)sev & 7u);
}

typedef struct {
    uint8_t     on;
    uint8_t     is;
    bool        inverted;
    bool        absent;
    bool        unfit;
    uint16_t    bits;
    uint16_t    key_len;
    const char *key;
    union {
        const glob_plan  *glob;
        const cond_order *order;
        const void       *predicate;
    } u;
} cond_leaf;

typedef struct cond_match {
    cond_leaf bits, field, message;
    bool      has_bits, has_field, has_message;
} cond_match;

[[nodiscard]] bool cond_match_make(cond_match *cm, arena *a, const match_rule *m);

typedef uint16_t cond_ref;

static constexpr cond_ref COND_TRUE  = 0xFFFF;
static constexpr cond_ref COND_FALSE = 0xFFFE;

static constexpr unsigned COND_MAX_NODES = 544;

typedef struct {
    uint8_t  kind;
    bool     negated;
    uint8_t  cost;
    uint16_t bits;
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
    bool      full;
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

cond_ref expr_residual(const expr *e, bool met, const pod_identity *id, const pod_meta *meta,
                       cond_build *b);

cond_ref cond_rule(cond_build *b, const match_rule *m, const cond_match *cm,
                   const pod_identity *id, const pod_meta *meta);

typedef struct cond_insn {
    uint8_t  op;
    uint8_t  flags;
    uint16_t yes, no;
    uint16_t n;
    union {
        const char *key;
        struct {
            uint32_t len;
            uint16_t gone;
            uint16_t more;
        };
    };
    const void *arg;
} cond_insn;

static_assert(sizeof(cond_insn) == 24, "a step is three words");

enum : uint8_t {
    COND_BITS,
    COND_MSG_GLOB,
    COND_MSG_ORDER,
    COND_MSG_IS,
    COND_MSG_BEGINS,
    COND_FIELD_HAS,
    COND_FIELD_GLOB,
    COND_FIELD_ORDER,
    COND_FIELD_IS,
    COND_FIELD_BEGINS,
    COND_FIELD_AMONG,
    COND_PREDICATE,
    COND_ACTS,
};

// Alternative scope for the expression grammar used by parser guards.
typedef enum {
    OP_PRESENT, OP_EQ, OP_NE, OP_LT, OP_LE, OP_GT, OP_GE,
} cmp_op;
typedef const void *(*expr_bind_fn)(void *ud, const char *name, const char *a,
                                    const char *b, bool quoted_a, bool quoted_b, cmp_op op,
                                    const char *literal);
expr *expr_predicates(arena *a, const char *text, expr_bind_fn bind, void *ud,
                      char *err, size_t errcap);

static inline bool cond_asks_fields(uint8_t op)
{
    return op >= COND_FIELD_HAS && op < COND_ACTS;
}

enum : uint8_t {
    COND_F_INVERTED = 1u << 0,
    COND_F_ABSENT   = 1u << 1,
};

static constexpr uint16_t COND_GOES_ON   = 0xFFFF;
static constexpr uint16_t COND_GOES_PAST = 0xFFFE;

cond_ref cond_emit(cond_build *b, cond_ref root, cond_insn *out, uint16_t *len);

void cond_resolve(cond_insn *out, uint16_t from, uint16_t to, uint16_t past);

void cond_settle(cond_insn *s, uint16_t key);

bool cond_same_test(const cond_insn *a, const cond_insn *b);

bool cond_holds_of(const cond_insn *s, const char *val, size_t len);

int cond_follows(const cond_insn *a, bool held, const cond_insn *b);

static constexpr uint16_t COND_NO_KEY        = 0xFFFF;
static constexpr unsigned COND_KEYS_MAX      = 4096;
static constexpr unsigned COND_KEY_BYTES_MAX = 255;

typedef struct {
    cond_insn *keys;
    uint16_t   count, room;
    uint16_t   longest;
    uint16_t   first[COND_KEY_BYTES_MAX + 1];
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

uint16_t cond_key(cond_keys *ck, const char *key, size_t key_len, bool *unfit);

uint32_t cond_keys_words(const cond_keys *ck);
uint32_t cond_keys_table(const cond_keys *ck, uint16_t *words);

uint64_t cond_keys_lengths(const cond_keys *ck);

typedef struct {
    uint64_t head, tail;
    uint16_t at, mask;
    uint8_t  p, q, spare;
    uint8_t  kind;
} cond_class;

enum : uint8_t { COND_CLASS_BYTE, COND_CLASS_ONE, COND_CLASS_BYTES, COND_CLASS_HASHED };

static constexpr unsigned COND_CLASS_TIMES = 31;
static constexpr unsigned COND_CLASS_STEP  = 8;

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

[[gnu::always_inline]] static inline uint64_t cond_tail(const char *s, uint32_t n)
{
    uint64_t w;
    memcpy(&w, s + (n - sizeof(w)), sizeof(w));
    return w;
}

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
    h ^= h >> 32;
    return (uint32_t)(h * K >> 32);
}

bool     cond_key_rest(const char *have, const char *key, uint32_t len);
unsigned cond_key_hashed(const cond_insn *keys, const uint8_t *slots, unsigned mask,
                         const char *key, uint32_t len);

[[gnu::always_inline]] static inline unsigned cond_key_find(const cond_lookup *l, const char *key,
                                                           uint32_t len)
{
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
    if (k == COND_NO_KEY || cond_head(key, len) != cond_key_head(&l->keys[k]))
        return COND_NO_KEY;
    return len <= COND_HEAD_BYTES || cond_key_rest(l->keys[k].key, key, len) ? k : COND_NO_KEY;
}

static constexpr uint8_t COND_NO_FIELD = 0xFF;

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

uint32_t cond_among_slots(uint32_t values);
void     cond_among_fill(const cond_insn *prog, const uint16_t *tests, uint32_t count,
                         uint16_t *slots, uint32_t slot_count);

#endif
