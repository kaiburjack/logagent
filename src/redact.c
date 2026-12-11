/* redact.c -- the scanners behind redact.h.
 *
 * One pass, index always moving forward. Every detector sits behind a
 * first-byte gate and a word boundary, so the common line -- one with no
 * secrets on it -- costs a walk and nothing else: no allocation, no copy,
 * no touched output buffer. Only a hit pays for a rebuild.
 *
 * The walk stops where something can begin and nowhere else. A pair can only
 * begin where a key token does. A shape can only begin at a gate byte with no
 * word byte in front of it, which is a token's first byte or the one behind a
 * separator inside it. Everything between those places is stepped over a
 * class lookup at a time (token_next, and the skip at the foot of
 * scan_all), and every such place is visited: there is no length of token
 * past which the scanner stops looking inside it.
 *
 * And most lines are not walked at all. Each of those places is the first
 * byte of a key or of a shape's opening, so a text that holds none of them
 * holds nothing to mask; redact_may_mask() looks for them sixteen bytes at a
 * time before the walk is begun.
 *
 * And it is linear in the line, whatever the line says. A detector that
 * gives up after reading a long run either cannot be asked again about the
 * same run (scan_jwt) or never reads further than its own fixed length
 * (everything else): a container that writes a quarter of a megabyte of
 * near-misses costs a walk too.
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
/* A text of one to fifteen bytes as the sixteen places of one step, without
 * reading past it and without a copy: its first and its last w bytes -- eight,
 * four, two or one, the widest that fit, the two overlapping unless the length
 * is twice that -- in the low and high halves of a vector, and for each place
 * the lane its byte is in, or X past the end, which the byte shuffle turns
 * into a zero and the fold into a blank. */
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

/* The last step of a longer text, whose sixteen places begin at i and whose
 * next sixteen hold the r = len - i - 16 bytes left after them: those are the
 * last r of the sixteen that end the text, moved down to the front, and
 * blanks after them. */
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


/* Every character class the scanner asks about, as bits in one table, so the
 * hot loops classify a byte with one load instead of a chain of range
 * compares -- this runs on every byte of every line the fleet writes. Filled
 * once; the agent is single-threaded by design (util.h). */
enum {
    C_KEY  = 1u << 0, /* [A-Za-z0-9_.-]: what a key token is made of (text.c's key_char) */
    C_WORD = 1u << 1, /* [A-Za-z0-9]: the boundary class shapes respect */
    C_B64  = 1u << 2, /* base64url */
    C_BEAR = 1u << 3, /* RFC 6750 token68. '[' is deliberately absent, which is
                       * what makes "Bearer [REDACTED]" scan to nothing on a
                       * second pass. */
    C_VEND = 1u << 4, /* ends an unquoted value. ']' is not here on purpose:
                       * the mask ends in one, and cutting "[REDACTED]" short
                       * would make the idempotence check miss it. */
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

/* One byte of a key, canonicalised: case folded, and '-' folded onto '_' so
 * that a configured "api_key" covers X-Api-Key -- the header spelling and
 * the logfmt spelling are the same name in different dialects. Exact over
 * the key alphabet: no two distinct bytes of [A-Za-z0-9_.] land together. */
static char key_fold(char c)
{
    return (char)((c == '-' ? '_' : c) | 0x20);
}

/* Whether tok[p..] equals `key`, folded, in place -- the key_rank()
 * discipline from parse.c: no strlen on the candidate, the first byte
 * settles nearly every comparison. */
static bool tail_is(const char *tok, size_t p, size_t tok_len, const char *key)
{
    if (key_fold(tok[p]) != key_fold(key[0]))
        return false;
    size_t j = 1;
    while (p + j < tok_len && key[j] != '\0' && key_fold(tok[p + j]) == key_fold(key[j]))
        j++;
    return p + j == tok_len && key[j] == '\0';
}

/* One opening of a masked span into the tables redact_may_mask() reads:
 * four of its bytes, or as many as it has, in a group. The text is read with
 * every byte's 0x20 bit set, so an opening's bytes are entered the same way:
 * that is case folded for the letters, and a false alarm or two among the
 * rest, which the comparison behind the tables settles. Past an opening
 * shorter than four bytes, anything at all will do. */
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

/* How often a byte turns up in what a node writes, very roughly: English
 * letter frequencies, and the punctuation of logs. Only for choosing which
 * four bytes of an opening to look for, so only the order matters. */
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

/* Two halves standing for a byte let a group take what none of its openings
 * has, wherever two of them, or two spellings of one, differ in both halves
 * at the same place -- the comparison behind the tables is what makes that
 * only a false alarm. Every spelling of a key's '-' and '_' is entered, since
 * the scanner takes either for either; an opening shorter than four bytes,
 * which takes anything at all after it and would lend that to every opening
 * in its group, goes in the last group with the other short ones, and the
 * rest take turns in the first seven. */
static void open_add(redact_plan *pl, unsigned *turn, const char *lit, size_t n, unsigned how)
{
    /* An opening left out would have the proof clear a text that holds it:
     * without room for it there is no proof. */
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

/* Whether opening `o` stands in `s` with its four looked-for bytes at `pos`,
 * compared as the scanner compares it: a key folded by key_fold(), a scheme
 * by lit_ci()'s rule, the rest byte for byte. */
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

/* A place the tables passed, with the groups that passed it: whether any of
 * those groups' openings is really there. */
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

/* The configured keys by the byte they open with, and how long each is, so
 * that a place a key could begin is settled by one lookup when no key opens
 * with that letter, and by a comparison with only the keys that do -- and of
 * those, only the ones as long as what is left of the token. And what every
 * span can begin with, for redact_may_mask(). */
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
    /* Each shape by what its scanner compares first: lit_ci for the two
     * schemes, memcmp for the rest. */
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

/* Which groups' openings may have their four looked-for bytes in each of
 * the sixteen places of `a`, the byte at each place and the three after it
 * read on into `b`, the next sixteen. The tables split every byte in two, so
 * a group says yes where each of its four bytes has one of its openings' low
 * halves and one of their high halves -- every opening that is there, and
 * some pairings of halves that are none, for open_found() to turn away. Each
 * argument is a text's bytes with 0x20 set, split: `al` its low halves, `ah`
 * its high ones. (Geoff Langdale's "Teddy", as Hyperscan names it.) */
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

/* The places of a step the tables passed, each compared whole. `base` is
 * where in `s` the step's first place is; a place at or past `len` is one of
 * the blanks a tail is read from. Out of line and asked only when some place
 * passed, which in clean text is seldom: a call on every step makes the
 * caller keep its tables and halves in memory across it. */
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

    /* The last sixteen to thirty-one places: the sixteen at i, already split,
     * and after them what is left, taken from the sixteen bytes that end the
     * text, with blanks past its end. An opening in the text is in the text's
     * own bytes, and the comparison reads those, so the blanks can hide none,
     * and no byte past the text is read. */
    x = vqtbl1q_u8(vld1q_u8(u + (len - 16)), vld1q_u8(TAIL_PLACE[len - i - 16]));
    x = vorrq_u8(x, fold);
    uint8x16_t bl = vandq_u8(x, low), bh = vshrq_n_u8(x, 4);
    /* Both steps before either is looked into, so that nothing but their
     * masks is live across a call that is seldom made. */
    uint8x16_t m0 = open_mask_neon(t, al, ah, bl, bh);
    uint8x16_t m1 = open_mask_neon(t, bl, bh, vdupq_n_u8(0x20 & 0x0f), vdupq_n_u8(0x20 >> 4));
    if (__builtin_expect(vmaxvq_u8(vorrq_u8(m0, m1)) == 0, 1))
        return false;
    return step_found_neon(pl, s, len, i, m0) || step_found_neon(pl, s, len, i + 16, m1);
}
#undef TABLES_NEON
#elif defined(__x86_64__)
/* The same with SSSE3's byte shuffle, which is a lookup in a sixteen-byte
 * table by the low four bits of each index -- in every x86-64 processor
 * since 2006, and asked after rather than assumed. */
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

/* The same tables a place at a time, for a processor with neither: what the
 * vector ways compute, said plainly, and what the tests hold them to. */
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

/* A text of sixteen bytes or more is stepped through; a shorter one is one
 * step, from its halves. Short texts are most field values -- a status, a
 * duration, a thread's name -- and they are proven too, not passed straight
 * to the scanner, which spends on one what the proof spends on a step. One
 * shorter than every opening holds none and is not looked at. */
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

/* Whether a key token names a secret: the whole token, or its tail after a
 * '-', '_' or '.'. The separator rule is what lets "password" cover
 * DB_PASSWORD, X-Api-Key's "key", and user.password without a pattern
 * language -- a separator is a word boundary the application chose, where
 * "oauth" containing "auth" is just spelling. A token of any length: a
 * lifted field's name is a key however long it is, and what a long one
 * names is in its tail; whether a token in text is a key at all is
 * match_pair's to say. */
static bool key_names_secret(const redact_plan *pl, const char *tok, size_t tok_len)
{
    if (tok_len == 0)
        return false;
    /* A form body's name in brackets, user[password] or a[b][api_key], as a
     * JSON key or a lifted field's name: the last bracket's inside is the
     * key. (A token read from text holds no bracket; match_pair reads that
     * spelling itself.) */
    if (tok[tok_len - 1] == ']') {
        size_t lb = tok_len - 1;
        while (lb > 0 && tok[lb - 1] != '[')
            lb--;
        return lb > 0 && key_names_secret(pl, tok + lb, tok_len - 1 - lb);
    }
    /* A key that is the token or its tail ends where the token ends, so the
     * token's last byte says which keys it can be at all -- for nearly every
     * token, none, and that is the answer. This is asked of the name of
     * every lifted field of every record, and of every word a line has
     * standing in front of a colon. */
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

/* "Bearer <token>" / "Basic <token>". The scheme word survives -- it is how a
 * reader knows what was masked -- only the token span is returned. A token
 * shorter than 16 bytes declines: prose writes "Basic auth failed" and
 * "Bearer of bad news". A pair whose *key* names a secret is masked by the
 * key detector regardless of length, where the context is evidence enough.
 *
 * Basic's credential can be shorter than that and still be one -- base64 of
 * root:root is twelve characters -- and what tells it from "settings" and
 * "checksum", which are base64 too, is what it decodes to: a user, a colon
 * and a password, in printable characters. */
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

/* The blanks between a scheme and its token: one space is what a client
 * writes, and a header may carry more, or a tab. */
static size_t skip_scheme_gap(const char *s, size_t len, size_t j)
{
    while (j < len && (s[j] == ' ' || s[j] == '\t'))
        j++;
    return j;
}

/* Where a token of a scheme's that begins at j ends. In a string that was
 * serialised its '/' may come escaped as "\/" (PHP's encoder) and its '+',
 * '/' or '=' as "\u002B", "\u002F", "\u003D" (.NET's): part of the token,
 * as the characters they stand for are. */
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

/* A JWT in compact serialisation: eyJ + base64url, '.', eyJ + base64url,
 * optionally '.' + signature. Requiring *both* leading segments to open with
 * eyJ -- the base64 of '{"' -- and to carry at least eight payload bytes is
 * what keeps ordinary base64 from matching; a token cut after two segments
 * (a truncated line) still does, which is the failing-closed direction.
 *
 * *none_before is moved up when a first segment was read and came to nothing.
 * That segment is a whole run of base64url, so a token beginning anywhere
 * further along the same run ends where this one did, is no longer than this
 * one, and meets the same dot and the same second segment: it comes to
 * nothing too, and the caller need not ask. Without it, a line of "eyJ"s
 * strung on dashes is read to its end once for each of them. */
static bool scan_jwt(const char *s, size_t len, size_t i, size_t *end, size_t *none_before)
{
    if (len - i < 11 + 1 + 11) /* two minimum segments and their dot */
        return false;
    if (memcmp(s + i, "eyJ", 3) != 0)
        return false;
    size_t j = i + 3;
    while (j < len && b64url_char(s[j]))
        j++;
    *none_before = j; /* taken back below, if this one is a token after all */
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

/* An AWS access key ID: AKIA then exactly sixteen of [A-Z0-9], with a
 * non-alphanumeric byte (or the end) on both flanks. Fifteen or seventeen is
 * some other token that happens to start the same way. */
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

/* GCP-issued credentials that carry their own prefix: an API key ("AIza" +
 * exactly 35 of base64url), an OAuth access token ("ya29." + a long run),
 * and a GCS HMAC access ID for the S3-interoperable API ("GOOG1" + 20 or
 * more of [A-Z0-9]). A service account's JSON key needs no shape of its own:
 * its private_key value is a PEM block, which the pem shape masks wherever
 * it appears -- and the matching HMAC *secret* is 40 bytes of unmarked
 * base64, which only a key name can identify. */
static bool scan_gcp(const char *s, size_t len, size_t i, size_t *end)
{
    size_t j;
    switch (s[i]) {
    case 'A': /* AIza + 35, exact: longer is some other token */
        if (len - i < 39 || memcmp(s + i, "AIza", 4) != 0)
            return false;
        /* Thirty-five and then a look at the thirty-sixth, not a walk to
         * wherever the run ends: a key that is too long is known to be at
         * its fortieth byte, however much longer it goes on. */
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

/* A PEM private-key block: "-----BEGIN <label> PRIVATE KEY-----" through the
 * matching END armor. The label search is capped at 48 bytes past BEGIN,
 * which covers the labels openssl and openssh write (RSA, EC, DSA,
 * ENCRYPTED, OPENSSH, or nothing). No END armor -- a block cut by a size
 * limit -- masks through to the end of the text. A certificate's armor never
 * says PRIVATE KEY and is left alone: certificates are handed out, not
 * leaked. Newlines are just bytes here, which is what lets one detector
 * cover a block the joiner reassembled into a single record.
 *
 * A PGP private key says "PRIVATE KEY BLOCK-----", so the words are what is
 * looked for and either ending is taken after them. */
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

    /* The search for the END armor stops where the next block begins. A PEM
     * body is base64 and never holds "-----BEGIN ", so anything past that
     * point belongs to another block -- and the terminator this is looking
     * for, "PRIVATE KEY-----", is exactly what that block's own header ends
     * with. Without the stop, an END that never completes takes the next
     * header's dashes as its own, swallows the "-----BEGIN " that would have
     * been recognised on its own, and leaves the key underneath it in the
     * clear. "-----END CERTIFICATE-----" in front of a private key is enough
     * to do it. A block with no armor of its own before the next one starts
     * is a truncated block, and masks through to the end as one. */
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

/* How many backslashes a quote wears when the text around it is a string
 * that was serialised: one round of JSON escaping writes \", a second
 * \\\", a third seven of them. A document logged inside a document is
 * the ordinary case -- a request body as a member of a JSON line, a line
 * that is itself the message of another -- and its pairs are still pairs.
 * Zero for any other count: a bare quote, or one behind literal backslashes
 * that say nothing about nesting. */
static size_t quote_depth(size_t backslashes)
{
    return backslashes == 1 || backslashes == 3 || backslashes == 7 ? backslashes : 0;
}

/* The backslashes straight before s[i], counted no further than a quote's
 * escaping can reach. */
static size_t backslashes_before(const char *s, size_t i)
{
    size_t run = 0;
    while (run < i && run < 8 && s[i - 1 - run] == '\\')
        run++;
    return run;
}

/* From i, which is inside a key token -- the byte before it is one of the
 * token's -- to the next place in s[..stop) where anything can begin: the
 * first byte that is not the token's, or, when shapes are being looked for,
 * a gate byte behind one of the token's own separators. A pair cannot begin
 * inside a token, and a shape begins only where no word byte precedes it, so
 * nothing in between is of interest to anybody. */
static size_t token_next(const char *s, size_t stop, size_t i, bool gates)
{
    while (i < stop) {
        uint8_t c = class_of(s[i]);
        if (!(c & C_KEY))
            break;
        if (gates && (c & C_GATE) && !(class_of(s[i - 1]) & C_WORD))
            break;
        i++;
        /* That was a letter or a digit, and nothing begins at the letters
         * and digits that follow one: on to the end of the run. */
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

/* Where the terminal control sequence that begins at s[i] ends -- ESC '[',
 * parameter bytes and a final byte: a colour, or a cursor's move -- or 0
 * when none begins there. Loggers colour what they write when it is piped
 * as well, and the codes are no part of a word: what stands behind one
 * stands at a boundary. The grammar's intermediate bytes, which no colour
 * has, are not taken: one is the space, and a space and the letter behind
 * it are text. */
static size_t csi_end(const char *s, size_t len, size_t i)
{
    if (i + 2 >= len || s[i] != '\x1b' || s[i + 1] != '[')
        return 0;
    size_t j = i + 2;
    while (j < len && (unsigned char)(s[j] - 0x30) <= 0x0f)
        j++;
    return j < len && (unsigned char)(s[j] - 0x40) <= 0x3e ? j + 1 : 0;
}

/* Past whatever control sequences stand at s[j]. */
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

/* Whether s[i] follows a JSON \uXXXX escape: the character it stands for is
 * what stands before, and Go's encoder writes '&', '<' and '>' so. */
static bool behind_unicode_escape(const char *s, size_t i)
{
    return i >= 6 && s[i - 6] == '\\' && s[i - 5] == 'u' && hex_digit(s[i - 4]) &&
           hex_digit(s[i - 3]) && hex_digit(s[i - 2]) && hex_digit(s[i - 1]);
}

/* The line break at s[j] -- "\n" or "\r\n", or in a string that was
 * serialised the same escaped -- and how long it is, or 0. */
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

/* A YAML block scalar's header at s[j] -- '|' or '>', its chomping and
 * indentation indicators, then the end of the line -- and where the line
 * after it begins, or 0. */
static size_t block_header_end(const char *s, size_t len, size_t j)
{
    if (j >= len || (s[j] != '|' && s[j] != '>'))
        return 0;
    size_t k = j + 1;
    for (int n = 0; n < 2 && k < len && (s[k] == '-' || s[k] == '+' || (s[k] >= '1' && s[k] <= '9'));
         n++)
        k++;
    k        = skip_blanks(s, len, k);
    size_t b = line_break_at(s, len, k);
    return b ? k + b : 0;
}

/* The block scalar whose first line begins at s[from]: every line indented
 * as far as that one, blank lines among them. *v0 is where its text begins
 * and the return where it ends, before the break that ends its last line;
 * 0 when the first line is not indented, which makes it no block. */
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

/* Whether the blank at s[j] has a separator behind it, more blanks or none
 * between: 0 when it has not, and otherwise where the separator is. Asked
 * of nearly every word and every token of a line, since a blank is what
 * most of them are followed by -- so the first question is the one nearly
 * all of them answer no to. The byte behind the blank is the next word's
 * letter, and a letter is past '=' in the alphabet; the few that are not
 * are looked up in a word of bits. */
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

/* Where the quoted run that opens at s[q] ends: just past the quote that
 * closes it, or len when nothing does. A quote that was serialised closes
 * at one wearing the same escaping -- see quote_depth() -- and a bare one at
 * the next that no backslash stands in front of. */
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

/* Where what the opener at s[at] wraps ends: just past the closer that
 * balances it, quoted runs stepped over whole, or len when it is never
 * closed -- which masks to the end, the direction to fail in. */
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

/* Whether a pair begins at s[at]: a run of key bytes -- a form body's
 * brackets among them, user[name] -- and then `sep`. */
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

/* Where an unquoted value that begins at s[from] ends.
 *
 * At white space, at a quote, at a closing brace or parenthesis -- and at a
 * comma, a semicolon or an ampersand when it is one that separates: with
 * white space, a quote, a closer or the next pair behind it. One with
 * anything else behind it is part of the value, which for a password is
 * where such a character is. In a header (`colon`) the pairs that follow a
 * semicolon or a comma are the header's own parameters -- a Cookie's other
 * cookies, a Digest's fields, their values quoted or not -- and the value
 * goes on through them; the next header, which is a name and a colon, is
 * where it ends.
 *
 * What comes wrapped is taken whole: from an opener that begins the value
 * or has a quote straight behind it -- ["a","b"], Some("x"), {"k":"v"} -- to
 * the closer that balances it, and a string with a prefix on it -- b'x' --
 * to its closing quote. The walk goes on after either, because what follows
 * may still be the value: {bcrypt}$2a$10$...
 *
 * In a string that was serialised (`esc`) a backslash ends the value: what
 * follows a bare number or word there is the next escaped quote, or the
 * line break before the next pair. */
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
                        (j + 1 < len && (s[j + 1] == '"' || s[j + 1] == '\'' || s[j + 1] == '\\')))) {
                j = wrapped_end(s, len, j);
                continue;
            }
            j++;
            continue;
        }
        if (c == '"' || c == '\'') {
            /* A string with a prefix on it, or a header parameter's quoted
             * value: realm="x". Not a quoted string with a separator behind
             * it, which is the key of the next pair. */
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

/* Attempts to read a `key=value`, `key: value` or `"key":"value"` pair whose
 * key token starts at i -- the last also in its serialised spelling,
 * `\"key\":\"value\"`, at any depth quote_depth() knows. True only for a
 * configured key with a non-empty value that is not already the mask; *v0
 * and *v1 then bound the value bytes.
 *
 * *resume is where scanning continues, and is the same place whether the
 * pair came to something or to nothing: just inside a quoted key's quote,
 * and for a bare token the first place inside it a shape could begin -- a
 * gate byte behind a '.', '-' or '_' -- or its end. A match hides nothing:
 * what is inside the value, or glued on behind it, is scanned like any
 * other text and found as what it is -- the next pair, whose key this value
 * took with it; a scheme and its token; a PEM block -- and a credential
 * glued into the key itself is still seen at its own boundary.
 *
 * A pair is not always written tight. Blanks may stand on either side of
 * the separator ("key" : "value", key = value); the separator may be a
 * rocket (=>); and a key may wear what its dialect puts round one -- an
 * apostrophe ('key': ...), a form body's brackets (user[key]=...).
 *
 * *quoted says the value was a quoted one, which ends where its quote does
 * whatever is in it. */
static bool match_pair(const redact_plan *pl, const char *s, size_t len, size_t i, size_t *v0,
                       size_t *v1, size_t *resume, bool *quoted)
{
    const redact_rule *r = pl->rule;
    size_t k0  = i + (s[i] == '"' ? 1 : 0);
    bool   quoted_key = s[i] == '"';
    /* The escaping the key's own quote wears, which its closing quote has
     * to wear too. */
    size_t esc = quoted_key ? quote_depth(backslashes_before(s, i)) : 0;

    /* The token, read once. `gate` is the first place inside it a shape
     * could begin, which is where the caller goes next; with no shapes
     * configured there is no such place and the token is stepped over
     * whole.
     *
     * The walk is capped at one byte more than a key may be. A token that
     * is still going there is a payload, not a key -- unless it is a name
     * in segments, the last of which is one; see below. */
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
        /* Longer than a key may be. A property name is, quoted or not: its
         * segments add up -- spring.security.oauth2.client.registration.x.
         * client-secret -- and its last one is the key. Read on to the
         * token's end, no further than a name goes, and take the tail that
         * begins at a segment and fits. Anything longer still is a payload,
         * and the caller's to step through. */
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

    /* The separator, which nearly always touches the key or is not there
     * at all: that is asked first, and the rest only of what is neither. */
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
            /* The quote or bracket a dialect puts round a key, closing the
             * one that stands in front of it; then blanks. A bracketed name
             * may be a JSON key's, user[password], and then its closing
             * quote is next, escaped as the string it is in is. */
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

    /* A value on the line after its key's, past its indentation -- the line
     * broken for real, or escaped in a string that was serialised, where
     * only indentation behind the escape says it is a break and not a
     * value that begins with a backslash. A pair there is the next pair, and
     * the key's own value was empty. A block scalar's header is followed by
     * the block, which is the value however many lines it has. */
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
        /* An escape with nothing indented behind it is no break: the value
         * begins with the backslash, and is read from there. */
        if (s[j] != '\\' || at != j + nl) {
            if (at >= len || line_break_at(s, len, at) || pair_begins(s, len, at, '=') ||
                pair_begins(s, len, at, ':'))
                return false;
            j = at;
        }
    }

    /* Whether the text is a string that was serialised: the key's quote was
     * escaped, or -- below -- the key had an escape's letter against it. */
    bool serialised = esc != 0 || behind_unicode_escape(s, k0);
    if (!key_names_secret(pl, s + k0, klen)) {
        /* An escape letter in front of the key: in a string that was
         * serialised, "\nPASSWORD=" is a line break and then the key, and
         * the token read from its 'n'. */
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

    /* A value quoted under escaping, whatever the key wore: a logfmt pair
     * inside a serialised string writes password=\"...\" with a bare key. */
    size_t vrun = 0;
    while (vrun < 8 && j + vrun < len && s[j + vrun] == '\\')
        vrun++;
    size_t vesc = j + vrun < len && s[j + vrun] == '"' ? quote_depth(vrun) : 0;

    if (vesc) {
        /* The value ends at the next quote wearing exactly this escaping.
         * Each round of serialisation doubles the backslashes in front of
         * a quote and adds one, so a quote that belongs to the value -- one
         * the string itself contains -- wears more, and a count's low bits
         * tell the two apart: at one backslash the closing quote has 1, 5,
         * 9, and a quote inside the value 3, 7, 11. */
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
        /* The closing quote's own backslashes are its, not the value's.
         * Unterminated: through to the end -- fail closed. */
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
        /* An unquoted value spelled Bearer or Basic is a scheme, not a
         * secret; the secret is the token after it. Here the key is the
         * evidence, so unlike the standalone shape there is no length floor.
         *
         * Repeated, because a client that prepends a scheme to a value that
         * already carries one writes "Bearer Bearer <token>", and the token
         * is behind the second.
         *
         * In a header those two are not the only schemes -- Token, ApiKey,
         * Negotiate, NTLM, SSWS, Digest -- and a value that is one word of
         * letters with something behind it is read as one: "is not set"
         * after "password:" loses two words and no more. What the scheme
         * carries is a token, or a Digest's fields, which are parameters
         * like a Cookie's. */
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

        /* A value that opens a PEM block runs to its END armor, which is
         * several spaces and newlines past where the token walk above
         * stopped -- inside the header line. The key already said this
         * value is a secret; the block is what says where it ends.
         *
         * Looked for at `tok` and not at *v0, because the scheme walk above
         * may have moved on: in "api_key: Basic -----BEGIN ..." the value is
         * the scheme and the marker is the token after it. Not gated on the
         * PEM shape being configured, for the same reason the scheme walk is
         * not: this is how far a value a configured key named reaches, not a
         * detector the operator declined. */
        size_t pem_end;
        if (scan_pem(s, len, tok, &pem_end) && pem_end > *v1)
            *v1 = pem_end;
    }

    if (*v1 == *v0)
        return false; /* "password=" carries nothing to hide */
    if (is_mask(s + *v0, *v1 - *v0))
        return false; /* already masked; counting it again would lie */
    return true;
}

/* ------------------------------------------------------------------ scan -- */

/* Adds [start, end) to the spans, which stay sorted and disjoint: a range
 * that touches or overlaps ones already there is merged into them. Ranges
 * do not arrive in order -- a shape inside a key is found after the value
 * behind that key, an inner pair's value inside the outer one's -- but
 * never far out of it, so the place is looked for from the end.
 *
 * False means the table overflowed: the last span now runs to the end, from
 * wherever this range would have begun if that is earlier, and the caller
 * stops scanning. Whatever the unscanned tail held, it is masked. */
static bool push_span(redact_span *spans, uint32_t cap, uint32_t *n, size_t start, size_t end,
                      size_t len)
{
    uint32_t at = *n;
    while (at > 0 && spans[at - 1].start > start)
        at--;
    /* `at` is where the range goes by its start. It is merged with the one
     * before it when that one reaches it, and swallows the ones after it
     * that it reaches. */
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
                /* And nothing before it may now overlap it. */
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

/* A pair read from a key at i, its value masked: *resume is where to look
 * next, and a quoted value is remembered as the region no shape opens in.
 * *paired says whether there was one. False when the span table overflowed,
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
    /* A quoted value inside the one before it changes nothing; one that
     * begins in it and ends behind it makes it longer. */
    if (quoted && v0 >= *quoted_hi) {
        *quoted_lo = v0;
        *quoted_hi = v1;
    } else if (quoted && v1 > *quoted_hi) {
        *quoted_hi = v1;
    }
    return true;
}

/* Whether the word s[i..j), which is followed by neither a token byte nor a
 * separator, can still be a key: with blanks before its separator, or
 * wearing the apostrophes or brackets some dialect puts round one. */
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
    /* The quoted value of the pair matched last, s[quoted_lo..quoted_hi).
     * No shape is looked for in there: a quoted value ends at its quote,
     * and a PEM header inside one that never reaches its END armor does
     * not get to run on past it to the end of the text. Pairs are looked
     * for in there all the same -- they are how a key the value took with
     * it is found -- and shapes in front of it are, the key of the pair
     * included. */
    size_t   quoted_lo = 0, quoted_hi = 0;
    /* Where the last control sequence ended: whatever stands there stands at
     * a boundary, whatever the sequence's own last byte is. */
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
        /* A JSON \uXXXX escape: the character it stands for -- an '&', a
         * '<', as Go's encoder writes them -- is what stands before what
         * follows it, which is at a boundary as a key or a credential. */
        if (c == 'u' && !p_cls && i > 0 && s[i - 1] == '\\' && i + 5 <= len &&
            behind_unicode_escape(s, i + 5)) {
            i = bound = i + 5;
            continue;
        }
        /* The letter of an escaped line break or tab -- \n, \r, \t in a
         * string that was serialised -- stands for white space, and what
         * follows it is at a boundary: a PEM block after another one, a
         * token on the next line. The letter may open a key all the same
         * ("\token=" in a Windows path is one), so that is tried first. */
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

        /* A detector fires only at a boundary: half a token is nobody's key
         * and nobody's credential. Bytes >= 0x80 are in no class at all, so
         * a span can neither open nor close inside a UTF-8 sequence.
         *
         * A hit does not end the looking. What a shape covers is scanned
         * on, from the byte after its first, and so is the value of a pair
         * that matched, from just behind its key: a key glued to the end of
         * a credential -- "Basic cm9v...-x-api-key: ..." -- is a key, and
         * its value is what would otherwise be left standing. */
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
            /* 'A' opens both AKIA and AIza, so the GCP scanner is a second
             * chance rather than an else-if branch of its own. */
            if (!hit && (c == 'A' || c == 'y' || c == 'G') && (r->shapes & REDACT_SHAPE_GCP_KEY))
                hit = scan_gcp(s, len, i, &sp1);
            if (hit && !push_span(spans, cap, &n, sp0, sp1, len))
                return n;
        }

        /* A key begins where no key byte stands in front of it. A quoted
         * one begins at its quote whatever stands there -- the letter of an
         * escape does, in a string that was serialised: \t"password" -- as
         * long as a key byte follows the quote, which is what tells an
         * opening quote from the closing one of the value before it. */
        if (r->key_count &&
            (c_cls & (C_KEY | C_QK)) &&
            (!(p_cls & C_KEY) ||
             ((c_cls & C_QK) && i + 1 < len && (class_of(s[i + 1]) & C_KEY)))) {
            /* Most of every line is plain words: letters and digits, and
             * then a byte that neither continues the token nor could make
             * a pair of it. Such a word is nobody's key, and has no
             * separator for a shape to hide behind, so it is stepped over
             * here without being read as a pair that it cannot be. */
            if (c_cls & C_WORD) {
                size_t j = i + 1;
                while (j < len && (class_of(s[j]) & C_WORD))
                    j++;
                if (j == len || (!(class_of(s[j]) & C_KEY) && s[j] != '=' && s[j] != ':' &&
                                 !word_may_be_key(s, len, i, j))) {
                    i = j;
                    continue;
                }
                /* And a word with its separator right behind it -- the
                 * "http:" of every URL, the "host:" of every address with a
                 * port -- is a pair only if the word names a secret, which
                 * is one look at its last letter. What is not one is left
                 * as match_pair would leave it, at the separator, without
                 * being read as the pair it is not. A word behind a
                 * backslash is the exception: its first letter may be an
                 * escape's, and match_pair is what knows. */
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

        /* Nothing began here. On to the next place something can: inside a
         * token that is its next gate or its end, and between tokens it is
         * the next byte a token or a quoted key could open with. Every gate
         * byte is a token byte, so no shape begins in what is skipped. */
        i++;
        if (c_cls & C_KEY)
            i = token_next(s, len, i, r->shapes != 0);
        else
            while (i < len && !(class_of(s[i]) & (C_KEY | C_QK)) && s[i] != '\x1b')
                i++;
    }
    return n;
}

/* What the agent scans with: the proof first, and the walk only for a text
 * the proof cannot clear. Nearly every line a node writes is cleared by it. */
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
