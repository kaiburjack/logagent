/* redact.c -- the scanners behind redact.h.
 *
 * One forward pass. Detectors sit behind a first-byte gate and a word
 * boundary, so a clean line costs a walk and no allocation, copy or output.
 * The walk stops only where something can begin: a pair at a key token, a
 * shape at a gate byte with no word byte before it (a token's start, or just
 * after a separator inside it). Bytes in between are skipped a class lookup
 * at a time (token_next, and the skip at the end of scan_all), however long
 * the token. Most lines are cleared by redact_may_mask() without a walk.
 *
 * The cost is linear in the line whatever it holds: a detector that gives up
 * after a long run never rescans that run (scan_jwt) or reads
 * no further than its fixed length.
 */
#include <string.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#elif defined(__x86_64__)
#include <cpuid.h>
#include <immintrin.h>
#endif

#include "redact.h"

#if defined(__aarch64__) || defined(__x86_64__)
/* A text of 1..15 bytes as one 16-byte step, with no copy and no read past
 * the end: its first and last w bytes (8, 4, 2 or 1, the widest that fit,
 * overlapping unless len is 2w) in the low and high halves. SHORT_PLACE
 * gives each place its lane, or X past the end, which the shuffle turns into
 * zero and the fold into a blank. */
static inline void short_halves(const char *s, size_t len, uint64_t *lo, uint64_t *hi)
{
    *hi = 0;
    if (len >= 8) {
        memcpy(lo, s, 8);
        memcpy(hi, s + (len - 8), 8);
    } else if (len >= 4) {
        uint32_t a, b;
        memcpy(&a, s, 4);
        memcpy(&b, s + (len - 4), 4);
        *lo = a | (uint64_t)b << 32;
    } else if (len >= 2) {
        uint16_t a, b;
        memcpy(&a, s, 2);
        memcpy(&b, s + (len - 2), 2);
        *lo = a | (uint64_t)b << 16;
    } else {
        *lo = (unsigned char)s[0];
    }
}

#define X 0xff
alignas(16) static const uint8_t SHORT_PLACE[16][16] = {
    { X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X },  /* 0 */
    { 0, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X },  /* 1 */
    { 0, 1, X, X, X, X, X, X, X, X, X, X, X, X, X, X },  /* 2 */
    { 0, 1, 3, X, X, X, X, X, X, X, X, X, X, X, X, X },  /* 3 */
    { 0, 1, 2, 3, X, X, X, X, X, X, X, X, X, X, X, X },  /* 4 */
    { 0, 1, 2, 3, 7, X, X, X, X, X, X, X, X, X, X, X },  /* 5 */
    { 0, 1, 2, 3, 6, 7, X, X, X, X, X, X, X, X, X, X },  /* 6 */
    { 0, 1, 2, 3, 5, 6, 7, X, X, X, X, X, X, X, X, X },  /* 7 */
    { 0, 1, 2, 3, 4, 5, 6, 7, X, X, X, X, X, X, X, X },  /* 8 */
    { 0, 1, 2, 3, 4, 5, 6, 7, 15, X, X, X, X, X, X, X }, /* 9 */
    { 0, 1, 2, 3, 4, 5, 6, 7, 14, 15, X, X, X, X, X, X }, /* 10 */
    { 0, 1, 2, 3, 4, 5, 6, 7, 13, 14, 15, X, X, X, X, X }, /* 11 */
    { 0, 1, 2, 3, 4, 5, 6, 7, 12, 13, 14, 15, X, X, X, X }, /* 12 */
    { 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 13, 14, 15, X, X, X }, /* 13 */
    { 0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 15, X, X }, /* 14 */
    { 0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, X }, /* 15 */
};

/* The last step of a longer text: the r = len - i - 16 bytes after the step
 * at i are the last r of the text's final sixteen, moved to the front, with
 * blanks after. */
alignas(16) static const uint8_t TAIL_PLACE[16][16] = {
    { X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X }, /* 0 */
    { 15, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X }, /* 1 */
    { 14, 15, X, X, X, X, X, X, X, X, X, X, X, X, X, X }, /* 2 */
    { 13, 14, 15, X, X, X, X, X, X, X, X, X, X, X, X, X }, /* 3 */
    { 12, 13, 14, 15, X, X, X, X, X, X, X, X, X, X, X, X }, /* 4 */
    { 11, 12, 13, 14, 15, X, X, X, X, X, X, X, X, X, X, X }, /* 5 */
    { 10, 11, 12, 13, 14, 15, X, X, X, X, X, X, X, X, X, X }, /* 6 */
    { 9, 10, 11, 12, 13, 14, 15, X, X, X, X, X, X, X, X, X }, /* 7 */
    { 8, 9, 10, 11, 12, 13, 14, 15, X, X, X, X, X, X, X, X }, /* 8 */
    { 7, 8, 9, 10, 11, 12, 13, 14, 15, X, X, X, X, X, X, X }, /* 9 */
    { 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, X, X, X, X, X, X }, /* 10 */
    { 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, X, X, X, X, X }, /* 11 */
    { 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, X, X, X, X }, /* 12 */
    { 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, X, X, X }, /* 13 */
    { 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, X, X }, /* 14 */
    { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, X }, /* 15 */
};
#undef X
#endif


/* The scanner's character classes as bits in one table: one load per byte
 * instead of range compares. Filled once; the agent is single-threaded
 * (util.h). */
enum {
    C_KEY  = 1u << 0, /* [A-Za-z0-9_.-]: what a key token is made of (text.c's key_char) */
    C_WORD = 1u << 1, /* [A-Za-z0-9]: the boundary class shapes respect */
    C_B64  = 1u << 2, /* base64url */
    C_BEAR = 1u << 3, /* RFC 6750 token68. No '[', so "Bearer [REDACTED]"
                       * does not match again. */
    C_VEND = 1u << 4, /* ends an unquoted value. Not ']': the mask ends in
                       * one, and the idempotence check must see it whole. */
    C_SEG  = 1u << 5, /* '.', '-', '_': a sub-boundary inside a key token */
    C_GATE = 1u << 6, /* a shape detector's first byte */
    C_QK   = 1u << 7, /* '"': may open a quoted key */
};

static uint8_t g_class[256];
static bool    g_class_ready;

static void class_init(void)
{
    for (unsigned c = 0; c < 256; c++) {
        uint8_t v = 0;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
            v |= C_WORD | C_KEY | C_B64 | C_BEAR;
        if (c == '_')
            v |= C_KEY | C_B64 | C_BEAR | C_SEG;
        if (c == '-')
            v |= C_KEY | C_B64 | C_BEAR | C_SEG | C_GATE; /* PEM armor */
        if (c == '.')
            v |= C_KEY | C_BEAR | C_SEG;
        if (c == '~' || c == '+' || c == '/' || c == '=')
            v |= C_BEAR;
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == ';' || c == '&' ||
            c == '"' || c == '\'' || c == '}' || c == ')')
            v |= C_VEND;
        if (c == 'B' || c == 'b' || c == 'e' || c == 'A' || c == 'y' || c == 'G')
            v |= C_GATE; /* bearer/basic, eyJ, AKIA/AIza, ya29., GOOG1 */
        if (c == '"')
            v |= C_QK;
        g_class[c] = v;
    }
    g_class_ready = true;
}

static inline uint8_t class_of(char c)
{
    return g_class[(unsigned char)c];
}

static bool key_char(char c)
{
    return class_of(c) & C_KEY;
}

static bool word_char(char c)
{
    return class_of(c) & C_WORD;
}

static bool b64url_char(char c)
{
    return class_of(c) & C_B64;
}

static bool bearer_char(char c)
{
    return class_of(c) & C_BEAR;
}

/* A key byte folded: lower case, and '-' as '_', so "api_key" covers
 * X-Api-Key. No two distinct bytes of [A-Za-z0-9_.] fold together. */
static char key_fold(char c)
{
    return (char)((c == '-' ? '_' : c) | 0x20);
}

/* Whether tok[p..] equals `key`, folded. No strlen; the first byte settles
 * most comparisons. */
static bool tail_is(const char *tok, size_t p, size_t tok_len, const char *key)
{
    if (key_fold(tok[p]) != key_fold(key[0]))
        return false;
    size_t j = 1;
    while (p + j < tok_len && key[j] != '\0' && key_fold(tok[p + j]) == key_fold(key[j]))
        j++;
    return p + j == tok_len && key[j] == '\0';
}

/* An opening enters the redact_may_mask() tables by four of its bytes (or
 * all, if fewer) in a group. The text is read with each byte's 0x20 bit set,
 * so openings are entered the same way: letters fold case, other bytes may
 * give false alarms that the full comparison rejects. After a short
 * opening's last byte, any byte passes. */
enum { OPEN_KEY, OPEN_CASELESS, OPEN_EXACT };

static void open_byte(redact_plan *pl, unsigned k, uint8_t bit, unsigned char c)
{
    pl->open_lo[k][c & 15u] |= bit;
    pl->open_hi[k][c >> 4] |= bit;
}

static void open_put(redact_plan *pl, unsigned group, const unsigned char *b, size_t n)
{
    uint8_t bit = (uint8_t)(1u << group);
    for (unsigned k = 0; k < 4; k++) {
        if (k < n) {
            open_byte(pl, k, bit, b[k]);
            continue;
        }
        for (unsigned v = 0; v < 16; v++) {
            pl->open_lo[k][v] |= bit;
            pl->open_hi[k][v] |= bit;
        }
    }
}

/* A rough frequency of a byte in logs (English letters, log punctuation), to
 * pick an opening's four rarest bytes; only the order matters. */
static unsigned commonness(unsigned char c)
{
    static const uint8_t LETTER[26] = {
        /* a */ 8, 2, 3, 4, 13, 2, 2, 6, 7, 0, 1, 4, 2,
        /* n */ 7, 8, 2, 0, 6, 6, 9, 3, 1, 2, 0, 2, 0,
    };
    c |= 0x20u;
    if (c >= 'a' && c <= 'z')
        return LETTER[c - 'a'];
    if (c >= '0' && c <= '9')
        return 3;
    if (c == '-' || c == '.' || c == (('_' | 0x20) & 0xff) || c == ' ')
        return 4;
    return 1;
}

/* Nibble tables let a group pass a mix of two openings' halves; open_found()
 * rejects those. A key is entered with every '-'/'_' spelling, since the
 * scanner treats them alike. Openings under four bytes pass any byte after
 * their end, so they share the last group rather than loosen the others; the
 * rest take turns in the first seven. */
static void open_add(redact_plan *pl, unsigned *turn, const char *lit, size_t n, unsigned how)
{
    /* A missing opening could clear a text that holds it: no room, no proof. */
    if (pl->open_count >= _Countof(pl->open)) {
        pl->unproven = true;
        return;
    }
    size_t m  = n < 4 ? n : 4;
    size_t at = 0;
    if (n > 4) {
        unsigned best = ~0u;
        for (size_t w = 0; w + 4 <= n; w++) {
            unsigned score = 0;
            for (size_t k = 0; k < 4; k++)
                score += commonness((unsigned char)lit[w + k]);
            if (score < best) {
                best = score;
                at   = w;
            }
        }
    }
    unsigned group = m < 4 ? 7u : (*turn)++ % 7u;
    unsigned id    = pl->open_count++;
    if (n < pl->open_min)
        pl->open_min = (uint8_t)n;
    pl->open[id].lit  = lit;
    pl->open[id].len  = (uint8_t)n;
    pl->open[id].at   = (uint8_t)at;
    pl->open[id].how  = (uint8_t)how;
    pl->group_open[group] |= 1u << id;

    unsigned char b[4] = { 0 };
    unsigned      seps = 0;
    for (size_t k = 0; k < m; k++) {
        char c = lit[at + k];
        b[k]   = (unsigned char)c | 0x20u;
        seps += how == OPEN_KEY && (c == '-' || c == '_');
    }
    for (unsigned spell = 0; spell < (1u << seps); spell++) {
        unsigned bit = 0;
        for (size_t k = 0; k < m; k++)
            if (how == OPEN_KEY && (lit[at + k] == '-' || lit[at + k] == '_'))
                b[k] = (spell >> bit++ & 1u) ? (unsigned char)('_' | 0x20) : (unsigned char)'-';
        open_put(pl, group, b, m);
    }
}

/* Whether opening `o` is in `s` with its four bytes at `pos`, compared as the
 * scanner does: keys by key_fold(), schemes as lit_ci(), the rest exactly. */
static bool open_at(const redact_plan *pl, unsigned o, const char *s, size_t len, size_t pos)
{
    size_t at = pl->open[o].at, n = pl->open[o].len;
    if (pos < at || len - (pos - at) < n)
        return false;
    const char *t = s + (pos - at), *lit = pl->open[o].lit;
    switch (pl->open[o].how) {
    case OPEN_KEY:
        for (size_t i = 0; i < n; i++)
            if (key_fold(t[i]) != key_fold(lit[i]))
                return false;
        return true;
    case OPEN_CASELESS:
        /* Both folded, as the tables are: a scheme's tab is ')' there. */
        for (size_t i = 0; i < n; i++)
            if ((char)(t[i] | 0x20) != (char)(lit[i] | 0x20))
                return false;
        return true;
    default:
        return memcmp(t, lit, n) == 0;
    }
}

/* Whether an opening of the passing `groups` is really at `pos`. */
static bool open_found(const redact_plan *pl, const char *s, size_t len, size_t pos,
                       unsigned groups)
{
    for (; groups; groups &= groups - 1) {
        unsigned g = (unsigned)__builtin_ctz(groups);
        for (uint32_t os = pl->group_open[g]; os; os &= os - 1)
            if (open_at(pl, (unsigned)__builtin_ctz(os), s, len, pos))
                return true;
    }
    return false;
}

/* The keys by their folded last byte, with their lengths, so a token is
 * compared only with keys that end in its last byte and fit in it. And every
 * opening a span can start with, for redact_may_mask(). */
void redact_plan_init(redact_plan *plan, const redact_rule *r)
{
    if (!g_class_ready)
        class_init();

    plan->rule = r;
    memset(plan->by_last, 0, sizeof(plan->by_last));
    memset(plan->key_len, 0, sizeof(plan->key_len));
    memset(plan->open_lo, 0, sizeof(plan->open_lo));
    memset(plan->open_hi, 0, sizeof(plan->open_hi));
    memset(plan->group_open, 0, sizeof(plan->group_open));
    plan->open_count = 0;
    plan->open_min   = UINT8_MAX;
    plan->unproven   = false;
    unsigned turn = 0;
    for (uint32_t k = 0; k < r->key_count && k < REDACT_MAX_KEYS; k++) {
        size_t n = strlen(r->keys[k]);
        plan->key_len[k] = n > REDACT_MAX_KEY_LEN ? 255 : (uint8_t)n;
        /* A key of no bytes is nobody's tail. */
        if (n)
            plan->by_last[(uint8_t)key_fold(r->keys[k][n - 1]) & 31u] |= (uint16_t)(1u << k);
        if (n && n <= REDACT_MAX_KEY_LEN)
            open_add(plan, &turn, r->keys[k], n, OPEN_KEY);
    }
    /* Each shape as its scanner compares it: lit_ci for the schemes, memcmp
     * for the rest. */
    if (r->shapes & REDACT_SHAPE_BEARER) {
        open_add(plan, &turn, "bearer ", 7, OPEN_CASELESS);
        open_add(plan, &turn, "basic ", 6, OPEN_CASELESS);
        open_add(plan, &turn, "bearer\t", 7, OPEN_CASELESS);
        open_add(plan, &turn, "basic\t", 6, OPEN_CASELESS);
    }
    if (r->shapes & REDACT_SHAPE_JWT)
        open_add(plan, &turn, "eyJ", 3, OPEN_EXACT);
    if (r->shapes & REDACT_SHAPE_AWS_KEY)
        open_add(plan, &turn, "AKIA", 4, OPEN_EXACT);
    if (r->shapes & REDACT_SHAPE_GCP_KEY) {
        open_add(plan, &turn, "AIza", 4, OPEN_EXACT);
        open_add(plan, &turn, "ya29.", 5, OPEN_EXACT);
        open_add(plan, &turn, "GOOG1", 5, OPEN_EXACT);
    }
    if (r->shapes & REDACT_SHAPE_PEM)
        open_add(plan, &turn, "-----BEGIN ", 11, OPEN_EXACT);
}

/* ----------------------------------------------------------------- proof -- */

/* For each of the 16 places of `a`, the groups whose four bytes may start
 * there (the three after a place read on into `b`, the next 16). Bytes are
 * split into nibbles, so a group passes where each byte has the low nibble
 * of one of its openings and the high nibble of one; open_found() rejects
 * the mixes. Arguments are text bytes with 0x20 set: `al`/`bl` the low
 * nibbles, `ah`/`bh` the high. (Geoff Langdale's "Teddy", from Hyperscan.) */
#if defined(__aarch64__)
static inline uint8x16_t open_mask_neon(const uint8x16_t t[8], uint8x16_t al, uint8x16_t ah,
                                        uint8x16_t bl, uint8x16_t bh)
{
    uint8x16_t m = vandq_u8(vqtbl1q_u8(t[0], al), vqtbl1q_u8(t[4], ah));
    m = vandq_u8(m, vandq_u8(vqtbl1q_u8(t[1], vextq_u8(al, bl, 1)),
                             vqtbl1q_u8(t[5], vextq_u8(ah, bh, 1))));
    m = vandq_u8(m, vandq_u8(vqtbl1q_u8(t[2], vextq_u8(al, bl, 2)),
                             vqtbl1q_u8(t[6], vextq_u8(ah, bh, 2))));
    m = vandq_u8(m, vandq_u8(vqtbl1q_u8(t[3], vextq_u8(al, bl, 3)),
                             vqtbl1q_u8(t[7], vextq_u8(ah, bh, 3))));
    return m;
}

/* Compares each place of a step that the tables passed. `base` is the step's
 * offset in `s`; places at or past `len` are tail blanks. Out of line and
 * called only when a place passed, which is rare in clean text, so the
 * caller keeps its tables and nibbles in registers. */
[[gnu::noinline]] static bool step_verify_neon(const redact_plan *pl, const char *s, size_t len,
                                               size_t base, uint8x16_t m)
{
    uint8_t groups[16];
    vst1q_u8(groups, m);
    for (size_t j = 0; j < 16 && base + j < len; j++)
        if (groups[j] && open_found(pl, s, len, base + j, groups[j]))
            return true;
    return false;
}

static inline bool step_found_neon(const redact_plan *pl, const char *s, size_t len, size_t base,
                                   uint8x16_t m)
{
    return __builtin_expect(vmaxvq_u8(m) != 0, 0) && step_verify_neon(pl, s, len, base, m);
}

#define TABLES_NEON(pl)                                                                     \
    {                                                                                       \
        vld1q_u8((pl)->open_lo[0]), vld1q_u8((pl)->open_lo[1]), vld1q_u8((pl)->open_lo[2]), \
        vld1q_u8((pl)->open_lo[3]), vld1q_u8((pl)->open_hi[0]), vld1q_u8((pl)->open_hi[1]), \
        vld1q_u8((pl)->open_hi[2]), vld1q_u8((pl)->open_hi[3]),                             \
    }

/* A text shorter than a step: its places in one vector, blanks after them. */
static bool may_mask_neon_short(const redact_plan *pl, const char *s, size_t len)
{
    const uint8x16_t t[8] = TABLES_NEON(pl);
    uint64_t         lo, hi;
    short_halves(s, len, &lo, &hi);
    uint8x16_t x = vcombine_u8(vcreate_u8(lo), vcreate_u8(hi));
    x            = vorrq_u8(vqtbl1q_u8(x, vld1q_u8(SHORT_PLACE[len])), vdupq_n_u8(0x20));
    return step_found_neon(pl, s, len, 0,
                           open_mask_neon(t, vandq_u8(x, vdupq_n_u8(0x0f)), vshrq_n_u8(x, 4),
                                          vdupq_n_u8(0x20 & 0x0f), vdupq_n_u8(0x20 >> 4)));
}

static bool may_mask_neon(const redact_plan *pl, const char *s, size_t len)
{
    const uint8x16_t t[8] = TABLES_NEON(pl);
    const uint8x16_t fold = vdupq_n_u8(0x20), low = vdupq_n_u8(0x0f);
    const uint8_t   *u    = (const uint8_t *)s;

    uint8x16_t x  = vorrq_u8(vld1q_u8(u), fold);
    uint8x16_t al = vandq_u8(x, low), ah = vshrq_n_u8(x, 4);
    size_t     i  = 0;
    for (; i + 32 <= len; i += 16) {
        x             = vorrq_u8(vld1q_u8(u + i + 16), fold);
        uint8x16_t bl = vandq_u8(x, low), bh = vshrq_n_u8(x, 4);
        if (step_found_neon(pl, s, len, i, open_mask_neon(t, al, ah, bl, bh)))
            return true;
        al = bl;
        ah = bh;
    }

    /* The last 16 to 31 places: the 16 at i, already split, then the rest,
     * taken from the text's last 16 bytes with blanks after. No byte past the
     * text is read, and matches are verified against the text itself. */
    x = vqtbl1q_u8(vld1q_u8(u + (len - 16)), vld1q_u8(TAIL_PLACE[len - i - 16]));
    x = vorrq_u8(x, fold);
    uint8x16_t bl = vandq_u8(x, low), bh = vshrq_n_u8(x, 4);
    /* Both masks first, so only they are live across the rare call. */
    uint8x16_t m0 = open_mask_neon(t, al, ah, bl, bh);
    uint8x16_t m1 = open_mask_neon(t, bl, bh, vdupq_n_u8(0x20 & 0x0f), vdupq_n_u8(0x20 >> 4));
    if (__builtin_expect(vmaxvq_u8(vorrq_u8(m0, m1)) == 0, 1))
        return false;
    return step_found_neon(pl, s, len, i, m0) || step_found_neon(pl, s, len, i + 16, m1);
}
#undef TABLES_NEON
#elif defined(__x86_64__)
/* The same with SSSE3's byte shuffle (a 16-byte table lookup by each index's
 * low nibble), checked for at run time rather than assumed. */
__attribute__((target("ssse3"))) static inline __m128i open_mask_ssse3(const __m128i t[8],
                                                                     __m128i al, __m128i ah,
                                                                     __m128i bl, __m128i bh)
{
    __m128i m = _mm_and_si128(_mm_shuffle_epi8(t[0], al), _mm_shuffle_epi8(t[4], ah));
    m = _mm_and_si128(m, _mm_and_si128(_mm_shuffle_epi8(t[1], _mm_alignr_epi8(bl, al, 1)),
                                       _mm_shuffle_epi8(t[5], _mm_alignr_epi8(bh, ah, 1))));
    m = _mm_and_si128(m, _mm_and_si128(_mm_shuffle_epi8(t[2], _mm_alignr_epi8(bl, al, 2)),
                                       _mm_shuffle_epi8(t[6], _mm_alignr_epi8(bh, ah, 2))));
    m = _mm_and_si128(m, _mm_and_si128(_mm_shuffle_epi8(t[3], _mm_alignr_epi8(bl, al, 3)),
                                       _mm_shuffle_epi8(t[7], _mm_alignr_epi8(bh, ah, 3))));
    return m;
}

[[gnu::noinline]] __attribute__((target("ssse3"))) static bool
step_verify_ssse3(const redact_plan *pl, const char *s, size_t len, size_t base, __m128i m)
{
    uint8_t groups[16];
    _mm_storeu_si128((__m128i *)(void *)groups, m);
    for (size_t j = 0; j < 16 && base + j < len; j++)
        if (groups[j] && open_found(pl, s, len, base + j, groups[j]))
            return true;
    return false;
}

__attribute__((target("ssse3"))) static inline bool step_found_ssse3(const redact_plan *pl,
                                                                     const char *s, size_t len,
                                                                     size_t base, __m128i m)
{
    return __builtin_expect(_mm_movemask_epi8(_mm_cmpeq_epi8(m, _mm_setzero_si128())) != 0xffff,
                            0) &&
           step_verify_ssse3(pl, s, len, base, m);
}

__attribute__((target("ssse3"))) static bool may_mask_ssse3(const redact_plan *pl,
                                                            const char *s, size_t len)
{
#define LOAD(at) _mm_loadu_si128((const __m128i *)(const void *)(at))
    const __m128i t[8] = {
        LOAD(pl->open_lo[0]), LOAD(pl->open_lo[1]), LOAD(pl->open_lo[2]), LOAD(pl->open_lo[3]),
        LOAD(pl->open_hi[0]), LOAD(pl->open_hi[1]), LOAD(pl->open_hi[2]), LOAD(pl->open_hi[3]),
    };
    const __m128i fold = _mm_set1_epi8(0x20), low = _mm_set1_epi8(0x0f);
#define LO(x) _mm_and_si128((x), low)
#define HI(x) _mm_and_si128(_mm_srli_epi16((x), 4), low)

    __m128i x  = _mm_or_si128(LOAD(s), fold);
    __m128i al = LO(x), ah = HI(x);
    size_t  i  = 0;
    for (; i + 32 <= len; i += 16) {
        x          = _mm_or_si128(LOAD(s + i + 16), fold);
        __m128i bl = LO(x), bh = HI(x);
        if (step_found_ssse3(pl, s, len, i, open_mask_ssse3(t, al, ah, bl, bh)))
            return true;
        al = bl;
        ah = bh;
    }

    x = _mm_shuffle_epi8(LOAD(s + (len - 16)), LOAD(TAIL_PLACE[len - i - 16]));
    x = _mm_or_si128(x, fold);
    __m128i bl = LO(x), bh = HI(x);
    __m128i m0 = open_mask_ssse3(t, al, ah, bl, bh);
    __m128i m1 = open_mask_ssse3(t, bl, bh, _mm_set1_epi8(0x20 & 0x0f), _mm_set1_epi8(0x20 >> 4));
    bool    found =
        _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(m0, m1), _mm_setzero_si128())) != 0xffff &&
        (step_found_ssse3(pl, s, len, i, m0) || step_found_ssse3(pl, s, len, i + 16, m1));
#undef HI
#undef LO
#undef LOAD
    return found;
}

__attribute__((target("ssse3"))) static bool may_mask_ssse3_short(const redact_plan *pl,
                                                                  const char *s, size_t len)
{
#define LOAD(at) _mm_loadu_si128((const __m128i *)(const void *)(at))
    const __m128i t[8] = {
        LOAD(pl->open_lo[0]), LOAD(pl->open_lo[1]), LOAD(pl->open_lo[2]), LOAD(pl->open_lo[3]),
        LOAD(pl->open_hi[0]), LOAD(pl->open_hi[1]), LOAD(pl->open_hi[2]), LOAD(pl->open_hi[3]),
    };
    const __m128i low = _mm_set1_epi8(0x0f);
    uint64_t      lo, hi;
    short_halves(s, len, &lo, &hi);
    __m128i x = _mm_set_epi64x((long long)hi, (long long)lo);
    x         = _mm_or_si128(_mm_shuffle_epi8(x, LOAD(SHORT_PLACE[len])), _mm_set1_epi8(0x20));
    return step_found_ssse3(pl, s, len, 0,
                            open_mask_ssse3(t, _mm_and_si128(x, low),
                                            _mm_and_si128(_mm_srli_epi16(x, 4), low),
                                            _mm_set1_epi8(0x20 & 0x0f), _mm_set1_epi8(0x20 >> 4)));
#undef LOAD
}

static bool cpu_shuffles_bytes(void)
{
    static int known; /* 0 not asked yet, 1 it does, -1 it does not */
    if (!known) {
        unsigned a = 0, b = 0, c = 0, d = 0;
        /* Leaf 1, ECX bit 9: SSSE3. */
        known = __get_cpuid(1, &a, &b, &c, &d) && (c & (1u << 9)) ? 1 : -1;
    }
    return known > 0;
}
#endif

/* The same tables one place at a time, for processors with neither; the
 * reference the tests hold the vector versions to. */
static bool may_mask_scalar(const redact_plan *pl, const char *s, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned groups = 0xffu;
        for (unsigned k = 0; k < 4 && groups; k++) {
            unsigned char c = (unsigned char)((i + k < len ? s[i + k] : ' ') | 0x20);
            groups &= (unsigned)(pl->open_lo[k][c & 15u] & pl->open_hi[k][c >> 4]);
        }
        if (groups && open_found(pl, s, len, i, groups))
            return true;
    }
    return false;
}

/* Texts of 16 bytes or more are stepped through. Shorter ones, most field
 * values, are one step from their halves, cheaper than the scanner. A text
 * shorter than every opening holds none. */
static constexpr size_t PROOF_MIN = 16;

bool redact_may_mask(const redact_plan *plan, const char *s, size_t len)
{
    if (plan->unproven)
        return true;
    if (len < plan->open_min)
        return false;
#if defined(__aarch64__)
    return len >= PROOF_MIN ? may_mask_neon(plan, s, len) : may_mask_neon_short(plan, s, len);
#else
#if defined(__x86_64__)
    if (cpu_shuffles_bytes())
        return len >= PROOF_MIN ? may_mask_ssse3(plan, s, len)
                                : may_mask_ssse3_short(plan, s, len);
#endif
    return may_mask_scalar(plan, s, len);
#endif
}

bool redact_may_mask_by(const redact_plan *plan, const char *way, const char *s, size_t len,
                        bool *out)
{
    if (strcmp(way, "scalar") == 0) {
        *out = may_mask_scalar(plan, s, len);
        return true;
    }
#if defined(__aarch64__)
    if (strcmp(way, "neon") == 0) {
        *out = len >= PROOF_MIN      ? may_mask_neon(plan, s, len)
               : len >= plan->open_min ? may_mask_neon_short(plan, s, len)
                                       : false;
        return true;
    }
#endif
#if defined(__x86_64__)
    if (strcmp(way, "ssse3") == 0 && cpu_shuffles_bytes()) {
        *out = len >= PROOF_MIN      ? may_mask_ssse3(plan, s, len)
               : len >= plan->open_min ? may_mask_ssse3_short(plan, s, len)
                                       : false;
        return true;
    }
#endif
    return false;
}

/* Whether a key token names a secret: the whole token, or its tail after
 * '-', '_' or '.' (see redact.h). Any length: a long field name's tail still
 * counts. Whether a token in text is a key at all is match_pair's decision. */
static bool key_names_secret(const redact_plan *pl, const char *tok, size_t tok_len)
{
    if (tok_len == 0)
        return false;
    /* A bracketed form name, user[password] or a[b][api_key], as a JSON key
     * or field name: the last bracket's inside is the key. Tokens from text
     * have no brackets; match_pair handles that spelling. */
    if (tok[tok_len - 1] == ']') {
        size_t lb = tok_len - 1;
        while (lb > 0 && tok[lb - 1] != '[')
            lb--;
        return lb > 0 && key_names_secret(pl, tok + lb, tok_len - 1 - lb);
    }
    /* A matching key ends where the token does, so the last byte picks the
     * candidates; for nearly every token there are none. This runs for every
     * field name and every word before a colon. */
    for (unsigned ks = pl->by_last[(uint8_t)key_fold(tok[tok_len - 1]) & 31u]; ks; ks &= ks - 1) {
        unsigned k    = (unsigned)__builtin_ctz(ks);
        size_t   klen = pl->key_len[k];
        if (klen > tok_len)
            continue;
        size_t p = tok_len - klen;
        if (p != 0 && !(class_of(tok[p - 1]) & C_SEG))
            continue;
        if (tail_is(tok, p, tok_len, pl->rule->keys[k]))
            return true;
    }
    return false;
}

static bool is_mask(const char *s, size_t len)
{
    return len == REDACT_MASK_LEN && memcmp(s, REDACT_MASK, REDACT_MASK_LEN) == 0;
}

/* ---------------------------------------------------------------- shapes -- */

/* Case-insensitive literal, in place. `lit` must be lower case. */
static bool lit_ci(const char *s, size_t len, size_t i, const char *lit, size_t lit_len)
{
    if (len - i < lit_len)
        return false;
    for (size_t j = 0; j < lit_len; j++)
        if ((char)(s[i + j] | 0x20) != lit[j])
            return false;
    return true;
}

/* "Bearer <token>" / "Basic <token>". Only the token is masked; the scheme
 * word stays so a reader knows what was masked. Tokens under 16 bytes are
 * skipped, for prose like "Basic auth failed" and "Bearer of bad news"; a
 * pair whose key names a secret is masked by the key detector anyway. A
 * shorter Basic credential (root:root is 12 characters of base64) counts
 * when it decodes to printable user:password, which "settings" does not. */
static constexpr int BEARER_MIN_TOKEN = 16;
static constexpr int BASIC_MIN_TOKEN  = 8;

static bool basic_is_user_and_password(const char *tok, size_t n)
{
    if (n % 4 != 0)
        return false;
    unsigned char plain[BEARER_MIN_TOKEN];
    ssize_t       got = base64_decode(plain, sizeof(plain), tok, n);
    if (got < 3)
        return false;
    bool colon = false;
    for (ssize_t i = 0; i < got; i++) {
        if (plain[i] < 0x20 || plain[i] > 0x7e)
            return false;
        colon |= plain[i] == ':' && i > 0 && i + 1 < got;
    }
    return colon;
}

/* Spaces or tabs between a scheme and its token. */
static size_t skip_scheme_gap(const char *s, size_t len, size_t j)
{
    while (j < len && (s[j] == ' ' || s[j] == '\t'))
        j++;
    return j;
}

/* The end of a scheme's token starting at j. Escapes from serialised
 * strings, "\/" (PHP) and "\u002B", "\u002F", "\u003D" (.NET), are part of
 * the token. */
static size_t bearer_token_end(const char *s, size_t len, size_t j)
{
    while (j < len) {
        if (bearer_char(s[j])) {
            j++;
        } else if (s[j] == '\\' && j + 1 < len && s[j + 1] == '/') {
            j += 2;
        } else if (s[j] == '\\' && j + 6 <= len && s[j + 1] == 'u' && s[j + 2] == '0' &&
                   s[j + 3] == '0' &&
                   ((s[j + 4] == '2' && ((s[j + 5] | 0x20) == 'b' || (s[j + 5] | 0x20) == 'f')) ||
                    (s[j + 4] == '3' && (s[j + 5] | 0x20) == 'd'))) {
            j += 6;
        } else {
            break;
        }
    }
    return j;
}

static bool scan_bearer(const char *s, size_t len, size_t i, size_t *tok_start, size_t *end)
{
    size_t wlen;
    if (lit_ci(s, len, i, "bearer", 6))
        wlen = 6;
    else if (lit_ci(s, len, i, "basic", 5))
        wlen = 5;
    else
        return false;
    size_t t0 = skip_scheme_gap(s, len, i + wlen);
    if (t0 == i + wlen)
        return false;
    size_t j = bearer_token_end(s, len, t0);
    if (j - t0 < BEARER_MIN_TOKEN &&
        !(wlen == 5 && j - t0 >= BASIC_MIN_TOKEN && basic_is_user_and_password(s + t0, j - t0)))
        return false;
    *tok_start = t0;
    *end       = j;
    return true;
}

/* A compact JWT: eyJ + base64url, '.', eyJ + base64url, optionally '.' +
 * signature. Requiring both leading segments to start with eyJ (base64 of
 * '{"') and hold at least eight more bytes keeps ordinary base64 out; a
 * token cut after two segments still matches, failing closed.
 *
 * *none_before moves up when a first segment led nowhere. That segment is a
 * whole base64url run, so a token starting later in it would end at the
 * same place and fail too; the caller skips those. Otherwise a line of
 * "eyJ"s joined by dashes would be read to its end once per "eyJ". */
static bool scan_jwt(const char *s, size_t len, size_t i, size_t *end, size_t *none_before)
{
    if (len - i < 11 + 1 + 11) /* two minimum segments and their dot */
        return false;
    if (memcmp(s + i, "eyJ", 3) != 0)
        return false;
    size_t j = i + 3;
    while (j < len && b64url_char(s[j]))
        j++;
    *none_before = j; /* reset below if this is a token */
    if (j - i < 11 || j >= len || s[j] != '.')
        return false;
    size_t seg2 = j + 1;
    if (len - seg2 < 11 || memcmp(s + seg2, "eyJ", 3) != 0)
        return false;
    j = seg2 + 3;
    while (j < len && b64url_char(s[j]))
        j++;
    if (j - seg2 < 11)
        return false;
    *none_before = 0;
    if (j < len && s[j] == '.') {
        j++;
        while (j < len && b64url_char(s[j]))
            j++;
    }
    *end = j;
    return true;
}

/* An AWS access key ID: AKIA and exactly sixteen of [A-Z0-9], with no word
 * byte on either side. */
static bool scan_aws(const char *s, size_t len, size_t i, size_t *end)
{
    if (len - i < 20)
        return false;
    if (memcmp(s + i, "AKIA", 4) != 0)
        return false;
    for (size_t j = i + 4; j < i + 20; j++)
        if (!((s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= '0' && s[j] <= '9')))
            return false;
    if (i + 20 < len && word_char(s[i + 20]))
        return false;
    *end = i + 20;
    return true;
}

/* GCP credentials with their own prefix: an API key ("AIza" + exactly 35 of
 * base64url), an OAuth access token ("ya29." + a long run), and a GCS HMAC
 * access ID ("GOOG1" + 20 or more of [A-Z0-9]). A service account's JSON key
 * holds a PEM block, which the pem shape masks; the HMAC secret is unmarked
 * base64 that only a key name can identify. */
static bool scan_gcp(const char *s, size_t len, size_t i, size_t *end)
{
    size_t j;
    switch (s[i]) {
    case 'A': /* AIza + 35, exact: longer is some other token */
        if (len - i < 39 || memcmp(s + i, "AIza", 4) != 0)
            return false;
        /* The 35, then one more byte; never the rest of a long run. */
        for (j = i + 4; j < i + 39; j++)
            if (!b64url_char(s[j]))
                return false;
        if (j < len && b64url_char(s[j]))
            return false;
        break;
    case 'y': /* ya29. + a long opaque run, dots included */
        if (len - i < 5 + 20 || memcmp(s + i, "ya29.", 5) != 0)
            return false;
        j = i + 5;
        while (j < len && (b64url_char(s[j]) || s[j] == '.'))
            j++;
        if (j - (i + 5) < 20)
            return false;
        break;
    case 'G': /* GOOG1 + 20 or more of [A-Z0-9], word-bounded */
        if (len - i < 5 + 20 || memcmp(s + i, "GOOG1", 5) != 0)
            return false;
        j = i + 5;
        while (j < len && ((s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= '0' && s[j] <= '9')))
            j++;
        if (j - (i + 5) < 20 || (j < len && word_char(s[j])))
            return false;
        break;
    default:
        return false;
    }
    *end = j;
    return true;
}

/* Finds `lit` in s[from..stop), a forward search behind a first-byte gate.
 * Returns the index just past the match, or 0 for none. */
static size_t find_past(const char *s, size_t from, size_t stop, const char *lit, size_t lit_len)
{
    if (stop < lit_len)
        return 0;
    for (size_t j = from; j + lit_len <= stop; j++)
        if (s[j] == lit[0] && memcmp(s + j, lit, lit_len) == 0)
            return j + lit_len;
    return 0;
}

/* A PEM private key: "-----BEGIN <label> PRIVATE KEY-----" through the
 * matching END line. The label search stops 48 bytes past BEGIN, enough for
 * what openssl and openssh write (RSA, EC, DSA, ENCRYPTED, OPENSSH or
 * nothing). With no END line (a block cut short) it masks to the end of the
 * text. Certificates never say PRIVATE KEY and are left alone. Newlines are
 * ordinary bytes, so a block the joiner made into one record is covered.
 *
 * A PGP private key says "PRIVATE KEY BLOCK-----", so the words are searched
 * for and either ending accepted. */
static size_t find_private_key(const char *s, size_t from, size_t stop)
{
    static const char PK[]    = "PRIVATE KEY";
    static const char BLOCK[] = " BLOCK";
    for (size_t at = from;;) {
        size_t past = find_past(s, at, stop, PK, sizeof(PK) - 1);
        if (!past)
            return 0;
        size_t tail = past;
        if (stop - tail >= sizeof(BLOCK) - 1 && memcmp(s + tail, BLOCK, sizeof(BLOCK) - 1) == 0)
            tail += sizeof(BLOCK) - 1;
        if (stop - tail >= 5 && memcmp(s + tail, "-----", 5) == 0)
            return tail + 5;
        at = past;
    }
}

static bool scan_pem(const char *s, size_t len, size_t i, size_t *end)
{
    static const char BEGIN[] = "-----BEGIN ";
    static const char PK[]    = "PRIVATE KEY BLOCK-----";
    static const char END[]   = "-----END ";

    if (len - i < sizeof(BEGIN) - 1)
        return false;
    if (memcmp(s + i, BEGIN, sizeof(BEGIN) - 1) != 0)
        return false;
    size_t lab     = i + sizeof(BEGIN) - 1;
    size_t hdr_end = find_private_key(s, lab, LA_MIN(len, lab + 48 + sizeof(PK) - 1));
    if (!hdr_end)
        return false;

    /* Look for END only up to the next "-----BEGIN ": a PEM body is base64
     * and never holds one, and that next header also ends in "PRIVATE
     * KEY-----". Without the stop, an END that does not complete (such as
     * "-----END CERTIFICATE-----" before a private key) would take the next
     * header as its own and leave that key in the clear. A block with no END
     * before the next begins is truncated and masks to the end. */
    size_t next_begin = find_past(s, hdr_end, len, BEGIN, sizeof(BEGIN) - 1);
    size_t stop_at    = next_begin ? next_begin - (sizeof(BEGIN) - 1) : len;

    size_t at = hdr_end;
    for (;;) {
        size_t end_word = find_past(s, at, stop_at, END, sizeof(END) - 1);
        if (!end_word) {
            *end = len; /* truncated block: mask what there is */
            return true;
        }
        size_t armor_end =
            find_private_key(s, end_word, LA_MIN(stop_at, end_word + 48 + sizeof(PK) - 1));
        if (armor_end) {
            *end = armor_end;
            return true;
        }
        at = end_word; /* an END of something else inside the body; keep looking */
    }
}

/* ------------------------------------------------------------- key pairs -- */

/* How many backslashes a quote has inside a serialised string: one round of
 * JSON escaping writes \", two write \\\", three write seven. A document
 * logged inside another is common, and its pairs are still pairs. 0 for any
 * other count: a bare quote, or literal backslashes. */
static size_t quote_depth(size_t backslashes)
{
    return backslashes == 1 || backslashes == 3 || backslashes == 7 ? backslashes : 0;
}

/* The backslashes right before s[i], counted up to 8, past the deepest
 * quote escaping. */
static size_t backslashes_before(const char *s, size_t i)
{
    size_t run = 0;
    while (run < i && run < 8 && s[i - 1 - run] == '\\')
        run++;
    return run;
}

/* From i, inside a key token, to the next place in s[..stop) where anything
 * can begin: the first byte not in the token or, when shapes are wanted, a
 * gate byte after one of the token's separators. Pairs never begin inside a
 * token, and shapes only where no word byte precedes. */
static size_t token_next(const char *s, size_t stop, size_t i, bool gates)
{
    while (i < stop) {
        uint8_t c = class_of(s[i]);
        if (!(c & C_KEY))
            break;
        if (gates && (c & C_GATE) && !(class_of(s[i - 1]) & C_WORD))
            break;
        i++;
        /* Nothing begins inside a run of letters and digits: skip it. */
        if (c & C_WORD)
            while (i < stop && (class_of(s[i]) & C_WORD))
                i++;
    }
    return i;
}

static size_t skip_blanks(const char *s, size_t len, size_t j)
{
    while (j < len && (s[j] == ' ' || s[j] == '\t'))
        j++;
    return j;
}

/* The end of the terminal control sequence at s[i] (ESC '[', parameter
 * bytes, a final byte: a colour or cursor move), or 0. Loggers colour piped
 * output too, and what follows a code stands at a word boundary.
 * Intermediate bytes, which no colour uses, are not accepted: one of them is
 * the space, and a space and a letter are text. */
static size_t csi_end(const char *s, size_t len, size_t i)
{
    if (i + 2 >= len || s[i] != '\x1b' || s[i + 1] != '[')
        return 0;
    size_t j = i + 2;
    while (j < len && (unsigned char)(s[j] - 0x30) <= 0x0f)
        j++;
    return j < len && (unsigned char)(s[j] - 0x40) <= 0x3e ? j + 1 : 0;
}

/* Skips the control sequences at s[j]. */
static size_t skip_csi(const char *s, size_t len, size_t j)
{
    while (j < len && s[j] == '\x1b') {
        size_t e = csi_end(s, len, j);
        if (!e)
            break;
        j = e;
    }
    return j;
}

static bool hex_digit(char c)
{
    return (c >= '0' && c <= '9') || ((c | 0x20) >= 'a' && (c | 0x20) <= 'f');
}

/* Whether s[i] follows a JSON \uXXXX escape, as Go writes '&', '<' and '>';
 * the escaped character is what precedes s[i]. */
static bool behind_unicode_escape(const char *s, size_t i)
{
    return i >= 6 && s[i - 6] == '\\' && s[i - 5] == 'u' && hex_digit(s[i - 4]) &&
           hex_digit(s[i - 3]) && hex_digit(s[i - 2]) && hex_digit(s[i - 1]);
}

/* The length of the line break at s[j] ("\n" or "\r\n", raw or escaped), or 0. */
static size_t line_break_at(const char *s, size_t len, size_t j)
{
    if (j >= len)
        return 0;
    if (s[j] == '\n')
        return 1;
    if (s[j] == '\r')
        return j + 1 < len && s[j + 1] == '\n' ? 2 : 0;
    if (s[j] != '\\' || j + 1 >= len)
        return 0;
    if (s[j + 1] == 'n')
        return 2;
    return j + 3 < len && s[j + 1] == 'r' && s[j + 2] == '\\' && s[j + 3] == 'n' ? 4 : 0;
}

/* A YAML block scalar header at s[j] ('|' or '>', indicators, end of line):
 * where the next line begins, or 0. */
static size_t block_header_end(const char *s, size_t len, size_t j)
{
    if (j >= len || (s[j] != '|' && s[j] != '>'))
        return 0;
    size_t k = j + 1;
    for (int n = 0;
         n < 2 && k < len && (s[k] == '-' || s[k] == '+' || (s[k] >= '1' && s[k] <= '9')); n++)
        k++;
    k        = skip_blanks(s, len, k);
    size_t b = line_break_at(s, len, k);
    return b ? k + b : 0;
}

/* The block scalar from s[from]: every line indented as far as the first,
 * and blank lines. Sets *v0 to where its text starts and returns where it
 * ends, before the last line break; 0 when the first line is not indented. */
static size_t block_scalar_end(const char *s, size_t len, size_t from, size_t *v0)
{
    size_t ind = skip_blanks(s, len, from) - from;
    if (ind == 0)
        return 0;
    *v0        = from + ind;
    size_t end = *v0, line = from;
    for (;;) {
        size_t text = skip_blanks(s, len, line);
        size_t eol  = text;
        while (eol < len && !line_break_at(s, len, eol))
            eol++;
        if (eol > text) {
            if (text - line < ind)
                break; /* a line indented less: the next key */
            end = eol;
        }
        size_t b = line_break_at(s, len, eol);
        if (!b)
            break;
        line = eol + b;
    }
    return end;
}

/* Where the '=' or ':' after the blank at s[j] is (more blanks between), or
 * 0. Asked after nearly every word, so the first test rejects most: the
 * next byte is usually a letter, above '=' in ASCII; the rest go through a
 * bitmask. */
static inline size_t separator_behind_blank(const char *s, size_t len, size_t j)
{
    static constexpr uint64_t BEHIND = (UINT64_C(1) << '=') | (UINT64_C(1) << ':') |
                                       (UINT64_C(1) << ' ') | (UINT64_C(1) << '\t');
    if (j + 1 >= len)
        return 0;
    unsigned char x = (unsigned char)s[j + 1];
    if (x > '=' || !((BEHIND >> x) & 1))
        return 0;
    j = skip_blanks(s, len, j + 1);
    return j < len && (s[j] == '=' || s[j] == ':') ? j : 0;
}

/* Just past the quote closing the run opened at s[q], or len. An escaped
 * quote closes at one with the same escaping (quote_depth()); a bare one at
 * the next unescaped quote. */
static size_t quoted_end(const char *s, size_t len, size_t q)
{
    char   qc   = s[q];
    size_t vesc = quote_depth(backslashes_before(s, q));
    size_t j    = q + 1;
    if (!vesc) {
        while (j < len && s[j] != qc) {
            if (s[j] == '\\' && j + 1 < len)
                j++;
            j++;
        }
        return j < len ? j + 1 : len;
    }
    size_t low = 2 * vesc + 1, run = 0;
    for (; j < len; j++) {
        if (s[j] == '\\') {
            run++;
        } else {
            if (s[j] == qc && (run & low) == vesc)
                return j + 1;
            run = 0;
        }
    }
    return len;
}

/* Just past the closer that balances the opener at s[at], skipping quoted
 * runs; len when unclosed, which masks to the end. */
static size_t wrapped_end(const char *s, size_t len, size_t at)
{
    char   open  = s[at];
    char   close = open == '(' ? ')' : open == '[' ? ']' : '}';
    size_t depth = 0;
    for (size_t j = at; j < len;) {
        char c = s[j];
        if (c == '"' || c == '\'') {
            j = quoted_end(s, len, j);
            continue;
        }
        if (c == open)
            depth++;
        else if (c == close && --depth == 0)
            return j + 1;
        j++;
    }
    return len;
}

/* Whether s[from..to) is what some languages write in front of a string:
 * b'...', r"...", rb'...'. */
static bool string_prefix(const char *s, size_t from, size_t to)
{
    if (to == from || to - from > 2)
        return false;
    for (size_t i = from; i < to; i++) {
        char c = (char)(s[i] | 0x20);
        if (c != 'b' && c != 'u' && c != 'r' && c != 'f')
            return false;
    }
    return true;
}

/* Whether a pair begins at s[at]: key bytes (form brackets allowed,
 * user[name]), then `sep`. */
static bool pair_begins(const char *s, size_t len, size_t at, char sep)
{
    size_t n = at;
    while (n < len && (class_of(s[n]) & C_KEY))
        n++;
    if (n == at)
        return false;
    while (n < len && s[n] == '[') {
        size_t m = n + 1;
        while (m < len && (class_of(s[m]) & C_KEY))
            m++;
        if (m == n + 1 || m >= len || s[m] != ']')
            break;
        n = m + 1;
    }
    return n < len && s[n] == sep;
}

/* Whether a header's parameter begins at s[at]: a pair, or a bare word that
 * is all there is before the next semicolon or the end -- HttpOnly, Secure. */
static bool parameter_begins(const char *s, size_t len, size_t at)
{
    size_t n = at;
    while (n < len && (class_of(s[n]) & C_KEY))
        n++;
    return n > at && (n == len || s[n] == '=' || s[n] == ';');
}

/* Where an unquoted value starting at s[from] ends.
 *
 * At white space, a quote, a closing brace or parenthesis, and at a comma,
 * semicolon or ampersand followed by white space, a quote, a closer or the
 * next pair; otherwise such a character is part of the value, as in many
 * passwords. In a header (`colon`) the pairs after a semicolon or comma are
 * the header's own parameters (a Cookie's other cookies, Digest fields) and
 * the value runs through them, up to the next header's name and colon.
 *
 * Wrapped values are taken whole: from an opener that starts the value or is
 * followed by a quote (["a","b"], Some("x"), {"k":"v"}) to its balancing
 * closer, and a prefixed string (b'x') to its closing quote. The walk goes
 * on after either, since more may follow: {bcrypt}$2a$10$...
 *
 * In a serialised string (`esc`) a backslash ends the value: it starts the
 * next escaped quote or line break. */
static size_t unquoted_end(const char *s, size_t len, size_t from, bool colon, bool esc)
{
    size_t j = from;
    while (j < len) {
        char c = s[j];
        if (!(class_of(c) & C_VEND)) {
            if (c == '\\') {
                if (esc)
                    break;
            } else if ((c == '(' || c == '[' || c == '{') &&
                       (j == from ||
                        (j + 1 < len &&
                         (s[j + 1] == '"' || s[j + 1] == '\'' || s[j + 1] == '\\')))) {
                j = wrapped_end(s, len, j);
                continue;
            }
            j++;
            continue;
        }
        if (c == '"' || c == '\'') {
            /* A prefixed string, or a header parameter's quoted value
             * (realm="x"); not a quoted string followed by a separator,
             * which is the next pair's key. */
            bool param = colon && j > from && s[j - 1] == '=';
            if (!param && !string_prefix(s, from, j))
                break;
            size_t past = quoted_end(s, len, j);
            if (param) {
                size_t a = skip_blanks(s, len, past);
                if (a < len && (s[a] == ':' || s[a] == '='))
                    break;
            }
            j = past;
            continue;
        }
        if (c != ',' && c != ';' && c != '&')
            break; /* white space, a closing brace or parenthesis */

        size_t k     = j + 1;
        bool   blank = k < len && s[k] == ' ';
        if (blank)
            k++;
        if (colon && c != '&' &&
            (c == ';' ? parameter_begins(s, len, k) : pair_begins(s, len, k, '='))) {
            j = k; /* a parameter of the same header */
            continue;
        }
        if (blank || k >= len || s[k] == '\\' || (class_of(s[k]) & C_VEND) ||
            pair_begins(s, len, k, '=') || pair_begins(s, len, k, ':'))
            break;
        j++;
    }
    return j;
}

/* A scheme's name, as an Authorization header spells one: a few letters. */
static bool scheme_word(const char *s, size_t from, size_t to)
{
    if (to - from < 2 || to - from > 16)
        return false;
    for (size_t i = from; i < to; i++)
        if ((unsigned char)((s[i] | 0x20) - 'a') > 'z' - 'a')
            return false;
    return true;
}

/* Tries to read a `key=value`, `key: value` or `"key":"value"` pair whose
 * key token starts at i, the last also serialised (`\"key\":\"value\"`) at
 * any depth quote_depth() knows. True only for a configured key with a
 * non-empty value that is not already the mask; *v0 and *v1 then bound the
 * value, and *quoted says it was quoted (it ends at its quote).
 *
 * *resume is where scanning continues, match or not: just inside a quoted
 * key's quote; for a bare token, the first gate byte after a '.', '-' or '_'
 * inside it, or its end. A match hides nothing: the value and what is glued
 * to it are scanned like other text, so a following pair, a scheme and
 * token, or a PEM block is still found.
 *
 * Accepted spacing and dialects: blanks around the separator ("key" :
 * "value", key = value), a rocket (=>), a key in apostrophes ('key': ...) or
 * form brackets (user[key]=...). */
static bool match_pair(const redact_plan *pl, const char *s, size_t len, size_t i, size_t *v0,
                       size_t *v1, size_t *resume, bool *quoted)
{
    const redact_rule *r = pl->rule;
    size_t k0  = i + (s[i] == '"' ? 1 : 0);
    bool   quoted_key = s[i] == '"';
    /* The key's opening-quote escaping, which its closing quote must match. */
    size_t esc = quoted_key ? quote_depth(backslashes_before(s, i)) : 0;

    /* Read the token once. `gate` is the first place inside it a shape could
     * begin, where the caller resumes; with no shapes the token is skipped
     * whole. The walk stops one byte past the longest key: a longer token is
     * a payload, unless it is a segmented name ending in a key (below). */
    size_t stop = LA_MIN(len, k0 + REDACT_MAX_KEY_LEN + 1);
    size_t j    = k0;
    size_t gate = 0;
    if (j < stop && (class_of(s[j]) & C_KEY)) {
        j = token_next(s, stop, k0 + 1, r->shapes != 0);
        if (j < stop && (class_of(s[j]) & C_KEY)) {
            gate = j; /* stopped at a gate, with the token still going */
            do
                j++;
            while (j < stop && (class_of(s[j]) & C_KEY));
        }
    }
    size_t klen = j - k0;
    *resume     = quoted_key ? i + 1 : gate ? gate : j;

    if (j < len && key_char(s[j])) {
        /* Too long for a key, but a property name can be:
         * spring.security.oauth2.client.registration.x.client-secret ends in
         * the key. Read to the token's end (at most four key lengths) and
         * take the tail that starts at a segment and fits. Longer still is a
         * payload, for the caller to step through. */
        size_t end = j, far = LA_MIN(len, k0 + 4 * (size_t)REDACT_MAX_KEY_LEN);
        while (end < far && key_char(s[end]))
            end++;
        if (end < len && key_char(s[end]))
            return false;
        size_t t0 = end - REDACT_MAX_KEY_LEN;
        while (t0 < end && !(class_of(s[t0 - 1]) & C_SEG))
            t0++;
        if (t0 == end)
            return false;
        k0   = t0;
        klen = end - t0;
        j    = end;
    }

    if (quoted_key) {
        if (klen == 0 || len - j <= esc || s[j + esc] != '"')
            return false; /* not a quoted key; rescan the interior */
        for (size_t b = 0; b < esc; b++)
            if (s[j + b] != '\\')
                return false;
        j += esc + 1; /* the closing quote, escaping and all */
    }

    /* A colour between the key and its separator. */
    if (j < len && s[j] == '\x1b')
        j = skip_csi(s, len, j);

    /* The separator nearly always touches the key or is absent: test first. */
    if (j >= len)
        return false;
    if (s[j] != '=' && s[j] != ':') {
        char n = s[j];
        if (n == ' ' || n == '\t') {
            j = separator_behind_blank(s, len, j);
            if (!j)
                return false;
        } else if (!quoted_key && i > 0 &&
                   ((n == '\'' && s[i - 1] == '\'') || (n == ']' && s[i - 1] == '['))) {
            /* A quote or bracket closing the one before the key, then
             * blanks. A bracketed JSON key, user[password], has its closing
             * quote next, escaped like its string. */
            j++;
            if (n == ']') {
                size_t q = j;
                while (q < len && q - j < 8 && s[q] == '\\')
                    q++;
                if (q < len && s[q] == '"')
                    j = q + 1;
            }
            j = skip_blanks(s, len, j);
            if (j >= len || (s[j] != '=' && s[j] != ':'))
                return false;
        } else {
            return false;
        }
    }
    bool colon = s[j] == ':';
    j++;
    if (!colon && j < len && s[j] == '>')
        j++; /* a rocket */
    if (j < len && (s[j] == ' ' || s[j] == '\t')) {
        j = skip_blanks(s, len, j);
        /* "password= next=1" is a password that is empty and then another
         * pair, not a password that is the pair. */
        if (!colon && pair_begins(s, len, j, '='))
            return false;
    }
    if (j < len && s[j] == '\x1b')
        j = skip_csi(s, len, j);

    /* A value may sit on the next line, indented, after a real or escaped
     * break. A pair there is the next pair, and this value was empty. After
     * a block scalar header the whole block is the value. */
    size_t block_end = 0;
    bool   block     = j < len && (s[j] == '|' || s[j] == '>');
    size_t nl        = block ? 0 : line_break_at(s, len, j);
    if (block) {
        size_t first = block_header_end(s, len, j), from = 0;
        if (first)
            block_end = block_scalar_end(s, len, first, &from);
        if (block_end)
            j = from;
    } else if (nl) {
        size_t at = skip_blanks(s, len, j + nl);
        /* An escape with no indentation after it is no break: the value
         * starts with the backslash. */
        if (s[j] != '\\' || at != j + nl) {
            if (at >= len || line_break_at(s, len, at) || pair_begins(s, len, at, '=') ||
                pair_begins(s, len, at, ':'))
                return false;
            j = at;
        }
    }

    /* Whether this is a serialised string: the key's quote was escaped, a
     * \uXXXX escape precedes the key, or (below) an escape letter does. */
    bool serialised = esc != 0 || behind_unicode_escape(s, k0);
    if (!key_names_secret(pl, s + k0, klen)) {
        /* In a serialised string "\nPASSWORD=" is a line break and then the
         * key; the token was read from the 'n'. */
        if (k0 == 0 || s[k0 - 1] != '\\' || quoted_key || klen < 2 ||
            (s[k0] != 'n' && s[k0] != 'r' && s[k0] != 't') ||
            !key_names_secret(pl, s + k0 + 1, klen - 1))
            return false;
        serialised = true;
    }
    if (j >= len)
        return false;
    if (block_end) {
        *v0     = j;
        *v1     = block_end;
        *quoted = false;
        return !is_mask(s + *v0, *v1 - *v0);
    }

    /* An escaped quoted value, whatever the key had: logfmt inside a
     * serialised string writes password=\"...\" with a bare key. */
    size_t vrun = 0;
    while (vrun < 8 && j + vrun < len && s[j + vrun] == '\\')
        vrun++;
    size_t vesc = j + vrun < len && s[j + vrun] == '"' ? quote_depth(vrun) : 0;

    if (vesc) {
        /* The value ends at the next quote with exactly this escaping. Each
         * round doubles a quote's backslashes and adds one, so a quote inside
         * the value has more, and the low bits tell them apart: at depth one
         * the closing quote has 1, 5, 9, an inner quote 3, 7, 11. */
        size_t low = 2 * vesc + 1, run = 0;
        j += vesc + 1;
        *v0 = j;
        while (j < len) {
            if (s[j] == '\\') {
                run++;
            } else {
                if (s[j] == '"' && (run & low) == vesc)
                    break;
                run = 0;
            }
            j++;
        }
        /* Leave out the closing quote's backslashes. Unterminated: to the
         * end, failing closed. */
        *v1     = j < len ? j - vesc : j;
        *quoted = true;
    } else if (s[j] == '"' || s[j] == '\'') {
        char q = s[j];
        j++;
        *v0 = j;
        while (j < len && s[j] != q) {
            if (s[j] == '\\' && j + 1 < len)
                j++; /* err="a \"b\" c" must not end at b */
            j++;
        }
        *v1     = j; /* unterminated: through to the end -- fail closed */
        *quoted = true;
    } else {
        *quoted = false;
        *v0     = j;
        *v1 = unquoted_end(s, len, j, colon, serialised);
        /* An unquoted Bearer or Basic is a scheme; the secret is the token
         * after it. The key is evidence enough, so there is no length floor.
         * Repeated, for "Bearer Bearer <token>".
         *
         * Headers have other schemes (Token, ApiKey, Negotiate, NTLM, SSWS,
         * Digest), so there a first word of letters with more after it is
         * taken as one: "is not set" after "password:" loses only two words.
         * A scheme carries a token, or Digest's parameters. */
        size_t tok = *v0;
        while (*v1 < len && (s[*v1] == ' ' || s[*v1] == '\t')) {
            bool known = (*v1 - tok == 6 && lit_ci(s, len, tok, "bearer", 6)) ||
                         (*v1 - tok == 5 && lit_ci(s, len, tok, "basic", 5));
            bool other = !known && colon && tok == *v0 && scheme_word(s, tok, *v1);
            if (!known && !other)
                break;
            size_t gap = skip_scheme_gap(s, len, *v1);
            size_t t   = other ? unquoted_end(s, len, gap, true, serialised)
                               : bearer_token_end(s, len, gap);
            if (t == gap)
                break; /* blanks and then nothing that could be a token */
            tok = gap;
            *v1 = t;
        }

        /* A value that opens a PEM block runs to its END line, past the
         * spaces and newlines the token walk stops at. Checked at `tok`, not
         * *v0, since the scheme walk may have moved on ("api_key: Basic
         * -----BEGIN ..."). Not gated on the PEM shape: the key already marks
         * the value secret, and the block only says where it ends. */
        size_t pem_end;
        if (scan_pem(s, len, tok, &pem_end) && pem_end > *v1)
            *v1 = pem_end;
    }

    if (*v1 == *v0)
        return false; /* "password=" carries nothing to hide */
    if (is_mask(s + *v0, *v1 - *v0))
        return false; /* already masked; do not count it again */
    return true;
}

/* ------------------------------------------------------------------ scan -- */

/* Adds [start, end) to the spans, keeping them sorted and disjoint; touching
 * or overlapping ranges merge. Ranges arrive nearly in order, so the place is
 * searched from the end. False on overflow: the last span then runs to the
 * end (from this range's start if earlier) and the caller stops scanning. */
static bool push_span(redact_span *spans, uint32_t cap, uint32_t *n, size_t start, size_t end,
                      size_t len)
{
    uint32_t at = *n;
    while (at > 0 && spans[at - 1].start > start)
        at--;
    /* `at` is the range's place by start. Merge with the previous span if it
     * reaches this one, then absorb the following spans this one reaches. */
    if (at > 0 && spans[at - 1].end >= start) {
        at--;
        if (spans[at].end >= end)
            return true; /* inside what is already masked */
        spans[at].end = (uint32_t)end;
    } else {
        if (*n >= cap) {
            if (cap) {
                if (spans[cap - 1].start > start)
                    spans[cap - 1].start = (uint32_t)start;
                spans[cap - 1].end = (uint32_t)len;
                /* Merge earlier spans it now overlaps. */
                uint32_t k = cap - 1;
                while (k > 0 && spans[k - 1].end >= spans[cap - 1].start) {
                    if (spans[k - 1].start < spans[cap - 1].start)
                        spans[cap - 1].start = spans[k - 1].start;
                    k--;
                }
                if (k < cap - 1) {
                    spans[k] = spans[cap - 1];
                    *n       = k + 1;
                }
            }
            return false;
        }
        memmove(spans + at + 1, spans + at, (*n - at) * sizeof(*spans));
        spans[at].start = (uint32_t)start;
        spans[at].end   = (uint32_t)end;
        (*n)++;
    }
    uint32_t next = at + 1;
    while (next < *n && spans[next].start <= spans[at].end) {
        if (spans[next].end > spans[at].end)
            spans[at].end = spans[next].end;
        next++;
    }
    if (next > at + 1) {
        memmove(spans + at + 1, spans + next, (*n - next) * sizeof(*spans));
        *n -= next - (at + 1);
    }
    return true;
}

/* Reads a pair at i and masks its value; sets *resume and *paired. A quoted
 * value becomes the region where no shape opens. False on span overflow,
 * which masked to the end. */
static bool try_pair(const redact_plan *pl, const char *s, size_t len, size_t i,
                     redact_span *spans, uint32_t cap, uint32_t *n, size_t *resume,
                     size_t *quoted_lo, size_t *quoted_hi, bool *paired)
{
    size_t v0 = 0, v1 = 0;
    bool   quoted = false;
    *paired       = match_pair(pl, s, len, i, &v0, &v1, resume, &quoted);
    if (!*paired)
        return true;
    if (!push_span(spans, cap, n, v0, v1, len))
        return false;
    /* A quoted value inside the previous one changes nothing; one that
     * overlaps its end extends it. */
    if (quoted && v0 >= *quoted_hi) {
        *quoted_lo = v0;
        *quoted_hi = v1;
    } else if (quoted && v1 > *quoted_hi) {
        *quoted_hi = v1;
    }
    return true;
}

/* Whether the word s[i..j), followed by neither a token byte nor a
 * separator, can still be a key: blanks before the separator, or
 * apostrophes or brackets around it. */
static inline bool word_may_be_key(const char *s, size_t len, size_t i, size_t j)
{
    char n = s[j];
    if (n == ' ' || n == '\t')
        return separator_behind_blank(s, len, j) != 0;
    return i > 0 && ((n == '\'' && s[i - 1] == '\'') || (n == ']' && s[i - 1] == '['));
}

static uint32_t scan_all(const redact_plan *pl, const char *s, size_t len, redact_span *spans,
                         uint32_t cap)
{
    const redact_rule *r = pl->rule;
    uint32_t n = 0;
    size_t   i = 0;
    /* No JWT begins before this: see scan_jwt. */
    size_t   jwt_from = 0;
    /* The last matched pair's quoted value, s[quoted_lo..quoted_hi). No shape
     * is looked for inside: a quoted value ends at its quote, and an
     * unterminated PEM header inside must not mask past it. Pairs are still
     * looked for there, to find a key the value swallowed. */
    size_t   quoted_lo = 0, quoted_hi = 0;
    /* End of the last control sequence: a boundary, whatever its last byte. */
    size_t   bound = 0;

    while (i < len) {
        char c = s[i];
        if (c == '\x1b') {
            size_t e = csi_end(s, len, i);
            if (e) {
                i = bound = e;
                continue;
            }
        }
        uint8_t c_cls = class_of(c);
        uint8_t p_cls = i && i != bound ? class_of(s[i - 1]) : 0;
        /* What follows a JSON \uXXXX escape (Go writes '&' and '<' so) is at
         * a boundary. */
        if (c == 'u' && !p_cls && i > 0 && s[i - 1] == '\\' && i + 5 <= len &&
            behind_unicode_escape(s, i + 5)) {
            i = bound = i + 5;
            continue;
        }
        /* An escaped \n, \r or \t in a serialised string stands for white
         * space, so what follows is at a boundary. The letter may also start
         * a key ("\token=" in a Windows path), so that is tried first. */
        if ((c == 'n' || c == 'r' || c == 't') && !p_cls && i > 0 && s[i - 1] == '\\') {
            size_t resume = i;
            bool   paired = false;
            if (r->key_count &&
                !try_pair(pl, s, len, i, spans, cap, &n, &resume, &quoted_lo, &quoted_hi, &paired))
                return n;
            if (paired) {
                i = resume > i ? resume : i + 1;
                continue;
            }
            i = bound = i + 1;
            continue;
        }

        /* Detectors fire only at a boundary: half a token is no key and no
         * credential. Bytes >= 0x80 have no class, so no span opens or
         * closes inside a UTF-8 sequence. A hit does not stop the scan: a
         * shape is scanned on from its second byte and a matched value from
         * after its key, so a key glued to a credential ("Basic
         * cm9v...-x-api-key: ...") is still found. */
        if (r->shapes && (c_cls & C_GATE) && !(p_cls & C_WORD) &&
            !(i >= quoted_lo && i < quoted_hi)) {
            size_t sp0 = i, sp1 = 0;
            bool   hit = false;
            if ((c == 'B' || c == 'b') && (r->shapes & REDACT_SHAPE_BEARER))
                hit = scan_bearer(s, len, i, &sp0, &sp1);
            else if (c == 'e' && (r->shapes & REDACT_SHAPE_JWT))
                hit = i >= jwt_from && scan_jwt(s, len, i, &sp1, &jwt_from);
            else if (c == 'A' && (r->shapes & REDACT_SHAPE_AWS_KEY))
                hit = scan_aws(s, len, i, &sp1);
            else if (c == '-' && (r->shapes & REDACT_SHAPE_PEM))
                hit = scan_pem(s, len, i, &sp1);
            /* 'A' opens both AKIA and AIza, so GCP gets a second try. */
            if (!hit && (c == 'A' || c == 'y' || c == 'G') && (r->shapes & REDACT_SHAPE_GCP_KEY))
                hit = scan_gcp(s, len, i, &sp1);
            if (hit && !push_span(spans, cap, &n, sp0, sp1, len))
                return n;
        }

        /* A key begins where no key byte precedes it. A quoted key begins at
         * its quote whatever precedes it (\t"password" when serialised), if a
         * key byte follows the quote: that tells it from the closing quote of
         * the value before. */
        if (r->key_count &&
            (c_cls & (C_KEY | C_QK)) &&
            (!(p_cls & C_KEY) ||
             ((c_cls & C_QK) && i + 1 < len && (class_of(s[i + 1]) & C_KEY)))) {
            /* Most of a line is plain words followed by a byte that neither
             * continues the token nor makes a pair. Such a word is no key
             * and hides no shape: skip it. */
            if (c_cls & C_WORD) {
                size_t j = i + 1;
                while (j < len && (class_of(s[j]) & C_WORD))
                    j++;
                if (j == len || (!(class_of(s[j]) & C_KEY) && s[j] != '=' && s[j] != ':' &&
                                 !word_may_be_key(s, len, i, j))) {
                    i = j;
                    continue;
                }
                /* A word right before its separator ("http:", "host:") is a
                 * pair only if it names a secret, one look at its last
                 * letter; otherwise skip to the separator, as match_pair
                 * would. After a backslash the first letter may be an
                 * escape's, so match_pair decides. */
                if ((s[j] == '=' || s[j] == ':') && (i == 0 || s[i - 1] != '\\') &&
                    j - i <= REDACT_MAX_KEY_LEN && !key_names_secret(pl, s + i, j - i)) {
                    i = j;
                    continue;
                }
            }

            size_t resume = i;
            bool   paired = false;
            if (!try_pair(pl, s, len, i, spans, cap, &n, &resume, &quoted_lo, &quoted_hi, &paired))
                return n;
            i = resume > i ? resume : i + 1;
            continue;
        }

        /* Nothing began here. Skip to the next possible start: inside a
         * token, its next gate or its end; between tokens, the next key byte,
         * quote or ESC. Every gate byte is a key byte, so no shape is
         * skipped. */
        i++;
        if (c_cls & C_KEY)
            i = token_next(s, len, i, r->shapes != 0);
        else
            while (i < len && !(class_of(s[i]) & (C_KEY | C_QK)) && s[i] != '\x1b')
                i++;
    }
    return n;
}

/* redact_may_mask() first; the walk only for the rare text it cannot clear. */
static uint32_t scan_masked(const redact_plan *pl, const char *s, size_t len, redact_span *spans,
                            uint32_t cap)
{
    if (!redact_may_mask(pl, s, len))
        return 0;
    return scan_all(pl, s, len, spans, cap);
}

uint32_t redact_scan(const redact_rule *r, const char *s, size_t len, redact_span *spans,
                     uint32_t cap)
{
    redact_plan plan;
    redact_plan_init(&plan, r);
    return scan_masked(&plan, s, len, spans, cap);
}

uint32_t redact_scan_all(const redact_rule *r, const char *s, size_t len, redact_span *spans,
                         uint32_t cap)
{
    redact_plan plan;
    redact_plan_init(&plan, r);
    return scan_all(&plan, s, len, spans, cap);
}

/* ----------------------------------------------------------------- apply -- */

static int rebuild_buf(buf *out, const char *s, size_t len, const redact_span *sp, uint32_t n)
{
    buf_reset(out);
    size_t at = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (buf_append(out, s + at, sp[i].start - at) != 0)
            return -1;
        if (buf_puts_lit(out, REDACT_MASK) != 0)
            return -1;
        at = sp[i].end;
    }
    return buf_append(out, s + at, len - at);
}

static const char *rebuild_arena(arena *a, const char *s, size_t len, const redact_span *sp,
                                 uint32_t n, size_t *out_len)
{
    size_t need = len;
    for (uint32_t i = 0; i < n; i++)
        need = need - (sp[i].end - sp[i].start) + REDACT_MASK_LEN;
    char *dst = arena_alloc(a, need);
    if (!dst)
        return nullptr;
    size_t o = 0, at = 0;
    for (uint32_t i = 0; i < n; i++) {
        memcpy(dst + o, s + at, sp[i].start - at);
        o += sp[i].start - at;
        memcpy(dst + o, REDACT_MASK, REDACT_MASK_LEN);
        o += REDACT_MASK_LEN;
        at = sp[i].end;
    }
    memcpy(dst + o, s + at, len - at);
    *out_len = need;
    return dst;
}

uint32_t redact_apply(const redact_rule *r, arena *scratch, buf *out, const char **msg,
                      size_t *msg_len, log_field *fields, uint32_t field_count)
{
    redact_plan plan;
    redact_plan_init(&plan, r);
    return redact_apply_plan(&plan, scratch, out, msg, msg_len, fields, field_count);
}

uint32_t redact_apply_plan(const redact_plan *plan, arena *scratch, buf *out, const char **msg,
                           size_t *msg_len, log_field *fields, uint32_t field_count)
{
    redact_span spans[REDACT_MAX_SPANS];
    uint32_t    total = 0;

    if (*msg && *msg_len) {
        uint32_t n = scan_masked(plan, *msg, *msg_len, spans, REDACT_MAX_SPANS);
        if (n) {
            if (rebuild_buf(out, *msg, *msg_len, spans, n) == 0) {
                *msg     = out->p;
                *msg_len = out->len;
            } else {
                *msg     = REDACT_MASK; /* over-mask, never leak */
                *msg_len = REDACT_MASK_LEN;
            }
            total += n;
        }
    }

    for (uint32_t f = 0; f < field_count; f++) {
        log_field *fld = &fields[f];
        if (fld->val_len == 0)
            continue;
        if (key_names_secret(plan, fld->key, fld->key_len)) {
            if (is_mask(fld->val, fld->val_len))
                continue;
            fld->val     = REDACT_MASK;
            fld->val_len = REDACT_MASK_LEN;
            total++;
            continue;
        }
        uint32_t n = scan_masked(plan, fld->val, fld->val_len, spans, REDACT_MAX_SPANS);
        if (!n)
            continue;
        size_t      rlen = 0;
        const char *re   = rebuild_arena(scratch, fld->val, fld->val_len, spans, n, &rlen);
        if (re) {
            fld->val     = re;
            fld->val_len = (uint32_t)rlen;
        } else {
            fld->val     = REDACT_MASK; /* over-mask, never leak */
            fld->val_len = REDACT_MASK_LEN;
        }
        total += n;
    }
    return total;
}
