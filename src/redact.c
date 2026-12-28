#include <string.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#elif defined(__x86_64__)
#include <cpuid.h>
#include <immintrin.h>
#endif

#include "redact.h"

#if defined(__aarch64__) || defined(__x86_64__)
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
    { X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X },
    { 0, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X },
    { 0, 1, X, X, X, X, X, X, X, X, X, X, X, X, X, X },
    { 0, 1, 3, X, X, X, X, X, X, X, X, X, X, X, X, X },
    { 0, 1, 2, 3, X, X, X, X, X, X, X, X, X, X, X, X },
    { 0, 1, 2, 3, 7, X, X, X, X, X, X, X, X, X, X, X },
    { 0, 1, 2, 3, 6, 7, X, X, X, X, X, X, X, X, X, X },
    { 0, 1, 2, 3, 5, 6, 7, X, X, X, X, X, X, X, X, X },
    { 0, 1, 2, 3, 4, 5, 6, 7, X, X, X, X, X, X, X, X },
    { 0, 1, 2, 3, 4, 5, 6, 7, 15, X, X, X, X, X, X, X },
    { 0, 1, 2, 3, 4, 5, 6, 7, 14, 15, X, X, X, X, X, X },
    { 0, 1, 2, 3, 4, 5, 6, 7, 13, 14, 15, X, X, X, X, X },
    { 0, 1, 2, 3, 4, 5, 6, 7, 12, 13, 14, 15, X, X, X, X },
    { 0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 13, 14, 15, X, X, X },
    { 0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 15, X, X },
    { 0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, X },
};

alignas(16) static const uint8_t TAIL_PLACE[16][16] = {
    { X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X },
    { 15, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X },
    { 14, 15, X, X, X, X, X, X, X, X, X, X, X, X, X, X },
    { 13, 14, 15, X, X, X, X, X, X, X, X, X, X, X, X, X },
    { 12, 13, 14, 15, X, X, X, X, X, X, X, X, X, X, X, X },
    { 11, 12, 13, 14, 15, X, X, X, X, X, X, X, X, X, X, X },
    { 10, 11, 12, 13, 14, 15, X, X, X, X, X, X, X, X, X, X },
    { 9, 10, 11, 12, 13, 14, 15, X, X, X, X, X, X, X, X, X },
    { 8, 9, 10, 11, 12, 13, 14, 15, X, X, X, X, X, X, X, X },
    { 7, 8, 9, 10, 11, 12, 13, 14, 15, X, X, X, X, X, X, X },
    { 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, X, X, X, X, X, X },
    { 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, X, X, X, X, X },
    { 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, X, X, X, X },
    { 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, X, X, X },
    { 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, X, X },
    { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, X },
};
#undef X
#endif

enum {
    C_KEY  = 1u << 0,
    C_WORD = 1u << 1,
    C_B64  = 1u << 2,
    C_BEAR = 1u << 3,
    C_VEND = 1u << 4,
    C_SEG  = 1u << 5,
    C_GATE = 1u << 6,
    C_QK   = 1u << 7,
};

static uint8_t g_class[256];
static uint8_t g_rank[256];
static bool    g_class_ready;

static unsigned commonness(unsigned char c);

static void class_init(void)
{
    for (unsigned c = 0; c < 256; c++) {
        g_rank[c] = (uint8_t)commonness((unsigned char)c);
        uint8_t v = 0;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
            v |= C_WORD | C_KEY | C_B64 | C_BEAR;
        if (c == '_')
            v |= C_KEY | C_B64 | C_BEAR | C_SEG;
        if (c == '-')
            v |= C_KEY | C_B64 | C_BEAR | C_SEG | C_GATE;
        if (c == '.')
            v |= C_KEY | C_BEAR | C_SEG;
        if (c == '~' || c == '+' || c == '/' || c == '=')
            v |= C_BEAR;
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == ';' || c == '&' ||
            c == '"' || c == '\'' || c == '}' || c == ')')
            v |= C_VEND;
        if (c == 'B' || c == 'b' || c == 'e' || c == 'A' || c == 'y' || c == 'G')
            v |= C_GATE;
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

static char key_fold(char c)
{
    return (char)((c == '-' ? '_' : c) | 0x20);
}

static bool tail_is(const char *tok, size_t p, size_t tok_len, const char *key)
{
    if (key_fold(tok[p]) != key_fold(key[0]))
        return false;
    size_t j = 1;
    while (p + j < tok_len && key[j] != '\0' && key_fold(tok[p + j]) == key_fold(key[j]))
        j++;
    return p + j == tok_len && key[j] == '\0';
}

enum { OPEN_KEY, OPEN_SCHEME, OPEN_EXACT };

static constexpr unsigned URL_GROUP = 7;

// NEON indexes 32 entries at once. Check the high nibble on the first
// two bytes too, so digits rarely trigger full checks for short keys.
// With 16-entry shuffles, check both nibbles at all four positions.
// open_at always verifies the entire literal.
static void open_byte(redact_plan *pl, size_t k, uint8_t bit, unsigned char c)
{
    pl->open_lo[k][c & (_Countof(pl->open_lo[k]) - 1u)] |= bit;
    if (k < _Countof(pl->open_hi)) {
        // Set both cases in the table instead of folding each input byte.
        pl->open_hi[k][c >> 4] |= bit;
        pl->open_hi[k][(c >> 4) ^ 2u] |= bit;
    }
}

static unsigned byte_groups(const redact_plan *pl, size_t k, unsigned char c)
{
    unsigned groups = pl->open_lo[k][c & (_Countof(pl->open_lo[k]) - 1u)];
    if (k < _Countof(pl->open_hi))
        groups &= pl->open_hi[k][c >> 4];
    return groups;
}

static unsigned commonness(unsigned char c)
{
    static const uint8_t LETTER[26] = {
        8, 2, 3, 4, 13, 2, 2, 6, 7, 0, 1, 4, 2,
        7, 8, 2, 0, 6, 6, 9, 3, 1, 2, 0, 2, 0,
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

static unsigned open_group(const redact_plan *pl, unsigned *turn, unsigned groups,
                           const unsigned char b[4])
{
    unsigned one = 0, two = 0, three = 0;
    for (unsigned i = 0; i < 4; i++) {
        unsigned hits = byte_groups(pl, i, b[i]) & ((1u << groups) - 1u);
        three |= two & hits;
        two |= one & hits;
        one |= hits;
    }
    return three ? (unsigned)__builtin_ctz(three) : (*turn)++ % groups;
}

static void open_rest(redact_plan *pl, size_t from, uint8_t bit)
{
    for (size_t k = from; k < _Countof(pl->open_lo); k++)
        for (size_t j = 0; j < _Countof(pl->open_lo[k]); j++)
            pl->open_lo[k][j] |= bit;
    for (size_t k = from; k < _Countof(pl->open_hi); k++)
        for (size_t j = 0; j < _Countof(pl->open_hi[k]); j++)
            pl->open_hi[k][j] |= bit;
}

static void open_add(redact_plan *pl, unsigned *turn, unsigned groups, const char *lit, size_t n,
                     unsigned how)
{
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
                score += g_rank[(unsigned char)lit[w + k]];
            if (score < best) {
                best = score;
                at   = w;
            }
        }
    }
    unsigned id    = pl->open_count++;
    if (n < pl->open_min)
        pl->open_min = (uint8_t)n;
    pl->open[id].lit  = lit;
    pl->open[id].len  = (uint8_t)n;
    pl->open[id].at   = (uint8_t)at;
    pl->open[id].how  = (uint8_t)how;

    unsigned char b[4] = { 0 };
    for (size_t k = 0; k < m; k++)
        b[k] = (unsigned char)lit[at + k] | 0x20u;
    unsigned group = m < 4 ? groups : open_group(pl, turn, groups, b);
    pl->group_open[group] |= 1u << id;
    // Positions are independent. Set both spellings of each separator
    // directly, and let every byte match beyond the end of a short key.
    uint8_t bit = (uint8_t)(1u << group);
    unsigned char same[4] = { 0 };
    for (size_t k = 0; k < m; k++) {
        char c = lit[at + k];
        if (how == OPEN_KEY && (c == '-' || c == '_')) {
            open_byte(pl, k, bit, '-');
            open_byte(pl, k, bit, '_');
        } else {
            open_byte(pl, k, bit, b[k]);
            same[k] = 0xff;
        }
    }
    memcpy(&pl->open[id].same, same, sizeof(same));
    memcpy(&pl->open[id].window, b, sizeof(b));
    open_rest(pl, m, bit);
}

static constexpr size_t SHORTEST_URL = sizeof("x://:p@") - 1;

static void open_url(redact_plan *pl)
{
    pl->open_lo[0]['@' & (_Countof(pl->open_lo[0]) - 1u)] |= 1u << URL_GROUP;
    pl->open_hi[0]['@' >> 4] |= 1u << URL_GROUP;
    open_rest(pl, 1, 1u << URL_GROUP);
    pl->open_min = LA_MIN(pl->open_min, SHORTEST_URL);
    pl->scan_min = LA_MIN(pl->scan_min, SHORTEST_URL);
}

static bool url_before(const char *s, size_t at)
{
    unsigned colons = 0;
    while (at > 0 && colons < 2) {
        char c = s[--at];
        if (c == '@')
            return colons > 0;
        if ((unsigned char)c <= ' ' || c == '"')
            return false;
        colons += c == ':';
    }
    return colons == 2;
}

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
    case OPEN_SCHEME:
        for (size_t i = 0; i < n; i++)
            if ((char)(t[i] | 0x20) != lit[i])
                return false;
        return t + n < s + len && (t[n] == ' ' || t[n] == '\t' || t[n] == '\\');
    default:
        for (size_t i = 0; i < n; i++)
            if (t[i] != lit[i])
                return false;
        return true;
    }
}

static bool open_found(const redact_plan *pl, const char *s, size_t len, size_t pos,
                       unsigned groups)
{
    if ((groups >> URL_GROUP & 1u) && url_before(s, pos))
        return true;
    bool     whole = len - pos >= sizeof(uint32_t);
    uint32_t text  = whole ? load_u32(s + pos) | 0x20202020u : 0;
    for (; groups; groups &= groups - 1) {
        unsigned g = (unsigned)__builtin_ctz(groups);
        for (uint32_t os = pl->group_open[g]; os; os &= os - 1) {
            unsigned o = (unsigned)__builtin_ctz(os);
            if ((!whole || !((text ^ pl->open[o].window) & pl->open[o].same)) &&
                open_at(pl, o, s, len, pos))
                return true;
        }
    }
    return false;
}

static constexpr int BEARER_MIN_TOKEN = 16;
// One Base64 quartet can encode a one-byte user, colon and one-byte password.
static constexpr int BASIC_MIN_TOKEN  = 4;
static constexpr int SHORTEST_SHAPE   = sizeof("Basic ") - 1 + BASIC_MIN_TOKEN;

void redact_plan_init(redact_plan *plan, const redact_rule *r)
{
    if (!g_class_ready)
        class_init();

    plan->rule = r;
    memset(plan->by_last, 0, sizeof(plan->by_last));
    memset(plan->by_previous, 0, sizeof(plan->by_previous));
    memset(plan->key_len, 0, sizeof(plan->key_len));
    memset(plan->open_lo, 0, sizeof(plan->open_lo));
    memset(plan->open_hi, 0, sizeof(plan->open_hi));
    memset(plan->group_open, 0, sizeof(plan->group_open));
    plan->open_count = 0;
    plan->open_min   = UINT8_MAX;
    plan->scan_min   = r->shapes ? SHORTEST_SHAPE : UINT8_MAX;
    plan->key_min    = UINT8_MAX;
    plan->unproven   = false;
    plan->urls       = false;
    unsigned turn = 0, groups = URL_GROUP;
    for (uint32_t k = 0; k < r->key_count && k < REDACT_MAX_KEYS; k++)
        if (strlen(r->keys[k]) < 4)
            groups = URL_GROUP - 1;
    for (uint32_t k = 0; k < r->key_count && k < REDACT_MAX_KEYS; k++) {
        size_t n = strlen(r->keys[k]);
        plan->key_len[k] = n > REDACT_MAX_KEY_LEN ? 255 : (uint8_t)n;
        if (n)
            plan->by_last[(uint8_t)key_fold(r->keys[k][n - 1]) & 31u] |= (uint16_t)(1u << k);
        if (n >= 2)
            plan->by_previous[(uint8_t)key_fold(r->keys[k][n - 2]) & 31u] |= (uint16_t)(1u << k);
        else if (n == 1)
            for (unsigned i = 0; i < _Countof(plan->by_previous); i++)
                plan->by_previous[i] |= (uint16_t)(1u << k);
        if (n && n <= REDACT_MAX_KEY_LEN) {
            if (n < plan->key_min)
                plan->key_min = (uint8_t)n;
            if (n + 2 < plan->scan_min)
                plan->scan_min = (uint8_t)(n + 2);
            open_add(plan, &turn, groups, r->keys[k], n, OPEN_KEY);
        }
        plan->urls |= tail_is("password", 0, sizeof("password") - 1, r->keys[k]);
    }
    if (plan->urls)
        open_url(plan);
    memset(plan->checked_json, 0, sizeof(plan->checked_json));
    plan->checked_spring = false;
    plan->spring_keys    = true;
    if (r->shapes & REDACT_SHAPE_BEARER) {
        open_add(plan, &turn, groups, "bearer", 6, OPEN_SCHEME);
        open_add(plan, &turn, groups, "basic", 5, OPEN_SCHEME);
    }
    if (r->shapes & REDACT_SHAPE_AWS_KEY)
        open_add(plan, &turn, groups, "AKIA", 4, OPEN_EXACT);
    if (r->shapes & REDACT_SHAPE_GCP_KEY) {
        open_add(plan, &turn, groups, "AIza", 4, OPEN_EXACT);
        open_add(plan, &turn, groups, "ya29.", 5, OPEN_EXACT);
        open_add(plan, &turn, groups, "GOOG1", 5, OPEN_EXACT);
    }
    if (r->shapes & REDACT_SHAPE_JWT)
        open_add(plan, &turn, groups, ".eyJ", 4, OPEN_EXACT);
    if (r->shapes & REDACT_SHAPE_PEM)
        open_add(plan, &turn, groups, "-----BEGIN ", 11, OPEN_EXACT);
}

#if defined(__aarch64__) || defined(__x86_64__)
// Each nonzero byte is a set of candidate groups for that position.
static bool verify_groups(const redact_plan *pl, const char *s, size_t len, size_t base,
                          const uint8_t groups[16])
{
    for (size_t i = 0; i < 16; i += 8) {
        uint64_t bits = load_u64(groups + i);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        bits = __builtin_bswap64(bits);
#endif
        while (bits) {
            unsigned shift = (unsigned)__builtin_ctzll(bits) & ~7u;
            size_t pos = base + i + (shift >> 3);
            if (pos >= len)
                return false;
            if (open_found(pl, s, len, pos, (uint8_t)(bits >> shift)))
                return true;
            bits &= ~(UINT64_C(255) << shift);
        }
    }
    return false;
}
#endif

#if defined(__aarch64__)
static inline uint8x16x4_t byte_masks_neon(const redact_plan *pl, uint8x16_t x)
{
    uint8x16_t lo = vandq_u8(x, vdupq_n_u8(31)), hi = vshrq_n_u8(x, 4);
    uint8x16x4_t v;
    for (unsigned k = 0; k < _Countof(pl->open_lo); k++)
        v.val[k] = vqtbl2q_u8(vld1q_u8_x2(pl->open_lo[k]), lo);
    v.val[0] = vandq_u8(v.val[0], vqtbl1q_u8(vld1q_u8(pl->open_hi[0]), hi));
    if (pl->open_min <= 2)
        v.val[1] = vandq_u8(v.val[1], vqtbl1q_u8(vld1q_u8(pl->open_hi[1]), hi));
    return v;
}

static inline uint8x16_t open_mask_neon(uint8x16x4_t a, uint8x16x4_t b)
{
    uint8x16_t m = vandq_u8(a.val[0], vextq_u8(a.val[1], b.val[1], 1));
    m = vandq_u8(m, vextq_u8(a.val[2], b.val[2], 2));
    return vandq_u8(m, vextq_u8(a.val[3], b.val[3], 3));
}

[[gnu::noinline]] static bool step_verify_neon(const redact_plan *pl, const char *s, size_t len,
                                               size_t base, uint8x16_t m)
{
    uint8_t groups[16];
    vst1q_u8(groups, m);
    return verify_groups(pl, s, len, base, groups);
}

static inline bool step_found_neon(const redact_plan *pl, const char *s, size_t len, size_t base,
                                   uint8x16_t m)
{
    return __builtin_expect(vmaxvq_u8(m) != 0, 0) && step_verify_neon(pl, s, len, base, m);
}

[[gnu::always_inline]] static inline bool may_mask_neon_short(const redact_plan *pl,
                                                             const char *s, size_t len)
{
    uint64_t lo, hi;
    short_halves(s, len, &lo, &hi);
    uint8x16_t x = vcombine_u8(vcreate_u8(lo), vcreate_u8(hi));
    x            = vqtbl1q_u8(x, vld1q_u8(SHORT_PLACE[len]));
    uint8x16x4_t a = byte_masks_neon(pl, x);
    return step_found_neon(pl, s, len, 0, open_mask_neon(a, a));
}

[[gnu::noinline]] static bool may_mask_neon(const redact_plan *pl, const char *s, size_t len)
{
    const uint8_t *u = (const uint8_t *)s;

    uint8x16x4_t a = byte_masks_neon(pl, vld1q_u8(u));
    size_t       i = 0;
    for (; i + 32 <= len; i += 16) {
        uint8x16x4_t b = byte_masks_neon(pl, vld1q_u8(u + i + 16));
        if (step_found_neon(pl, s, len, i, open_mask_neon(a, b)))
            return true;
        a = b;
    }

    // The final block can supply its own lookahead. Short literals
    // ignore unused positions and open_at rejects truncated matches.
    uint8x16_t x = vqtbl1q_u8(vld1q_u8(u + (len - 16)), vld1q_u8(TAIL_PLACE[len - i - 16]));
    uint8x16x4_t b = byte_masks_neon(pl, x);
    uint8x16_t m0 = open_mask_neon(a, b), m1 = open_mask_neon(b, b);
    if (__builtin_expect(vmaxvq_u8(vorrq_u8(m0, m1)) == 0, 1))
        return false;
    return step_found_neon(pl, s, len, i, m0) || step_found_neon(pl, s, len, i + 16, m1);
}
#elif defined(__x86_64__)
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
    return verify_groups(pl, s, len, base, groups);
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
    const __m128i low = _mm_set1_epi8(0x0f);
#define LO(x) _mm_and_si128((x), low)
#define HI(x) _mm_and_si128(_mm_srli_epi16((x), 4), low)

    __m128i x  = LOAD(s);
    __m128i al = LO(x), ah = HI(x);
    size_t  i  = 0;
    for (; i + 32 <= len; i += 16) {
        x          = LOAD(s + i + 16);
        __m128i bl = LO(x), bh = HI(x);
        if (step_found_ssse3(pl, s, len, i, open_mask_ssse3(t, al, ah, bl, bh)))
            return true;
        al = bl;
        ah = bh;
    }

    x = _mm_shuffle_epi8(LOAD(s + (len - 16)), LOAD(TAIL_PLACE[len - i - 16]));
    __m128i bl = LO(x), bh = HI(x);
    __m128i m0 = open_mask_ssse3(t, al, ah, bl, bh);
    __m128i m1 = open_mask_ssse3(t, bl, bh, _mm_setzero_si128(), _mm_setzero_si128());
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
    x         = _mm_shuffle_epi8(x, LOAD(SHORT_PLACE[len]));
    return step_found_ssse3(pl, s, len, 0,
                            open_mask_ssse3(t, _mm_and_si128(x, low),
                                            _mm_and_si128(_mm_srli_epi16(x, 4), low),
                                            _mm_setzero_si128(), _mm_setzero_si128()));
#undef LOAD
}

static bool cpu_shuffles_bytes(void)
{
    static int known;
    if (!known) {
        unsigned a = 0, b = 0, c = 0, d = 0;
        known = __get_cpuid(1, &a, &b, &c, &d) && (c & (1u << 9)) ? 1 : -1;
    }
    return known > 0;
}
#endif

static bool may_mask_scalar(const redact_plan *pl, const char *s, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned groups = 0xffu;
        for (unsigned k = 0; k < 4 && groups; k++) {
            unsigned char c = (unsigned char)(i + k < len ? s[i + k] : ' ');
            groups &= byte_groups(pl, k, c);
        }
        if (groups && open_found(pl, s, len, i, groups))
            return true;
    }
    return false;
}

static constexpr size_t PROOF_MIN = 16;

static inline bool may_mask(const redact_plan *plan, const char *s, size_t len, uint8_t min_len)
{
    if (plan->unproven)
        return true;
    if (len < min_len)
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

bool redact_may_mask(const redact_plan *plan, const char *s, size_t len)
{
    return may_mask(plan, s, len, plan->open_min);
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

static bool matching_suffix(const redact_plan *pl, const char *tok, size_t tok_len, unsigned ks)
{
    for (; ks; ks &= ks - 1) {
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

[[gnu::always_inline]] static inline bool key_names_secret(const redact_plan *pl, const char *tok,
                                                          size_t tok_len)
{
    while (tok_len >= pl->key_min) {
        char last = tok[tok_len - 1];
        if (last != ']') {
            unsigned ks = pl->by_last[(uint8_t)key_fold(last) & 31u];
            if (tok_len >= 2)
                ks &= pl->by_previous[(uint8_t)key_fold(tok[tok_len - 2]) & 31u];
            return ks && matching_suffix(pl, tok, tok_len, ks);
        }
        size_t lb = tok_len - 1;
        while (lb > 0 && tok[lb - 1] != '[')
            lb--;
        if (!lb)
            break;
        tok_len -= lb + 1;
        tok += lb;
    }
    return false;
}

static bool is_mask(const char *s, size_t len)
{
    return len == REDACT_MASK_LEN && memcmp(s, REDACT_MASK, REDACT_MASK_LEN) == 0;
}

static bool lit_ci(const char *s, size_t len, size_t i, const char *lit, size_t lit_len)
{
    if (len - i < lit_len)
        return false;
    for (size_t j = 0; j < lit_len; j++)
        if ((char)(s[i + j] | 0x20) != lit[j])
            return false;
    return true;
}

static size_t quote_depth(size_t backslashes)
{
    return (backslashes ^ (backslashes + 1)) >> 1;
}

static size_t backslashes_before(const char *s, size_t i)
{
    size_t run = 0;
    while (run < i && run < 8 && s[i - 1 - run] == '\\')
        run++;
    return run;
}

static size_t escape_unit(size_t run)
{
    return run >= 8 ? 8 : run >= 4 ? 4 : run >= 2 ? 2 : run;
}

static bool hex_digit(char c)
{
    return (c >= '0' && c <= '9') || ((c | 0x20) >= 'a' && (c | 0x20) <= 'f');
}

static unsigned hex_value(char c)
{
    return c <= '9' ? (unsigned)(c - '0') : (unsigned)((c | 0x20) - 'a') + 10;
}

static size_t code_width(const char *s, size_t len, size_t k)
{
    size_t digits = k >= len ? 0 : s[k] == 'u' ? 4 : s[k] == 'x' ? 2 : 0;
    if (!digits || len - k <= digits)
        return 0;
    for (size_t d = 1; d <= digits; d++)
        if (!hex_digit(s[k + d]))
            return 0;
    return digits + 1;
}

static size_t run_before_code(const char *s, size_t i)
{
    for (size_t n = 3; n <= 5; n += 2)
        if (i > n && code_width(s, i, i - n) == n)
            return backslashes_before(s, i - n);
    return 0;
}

typedef struct {
    char   c;
    size_t run;
    size_t width;
} sign;

static bool quote_sign(sign x)
{
    return x.c == '"' || x.c == '\'';
}

static bool separator_sign(sign x)
{
    return x.c == '=' || x.c == ':';
}

static sign escape_at(const char *s, size_t len, size_t j)
{
    size_t k = j;
    while (k < len && k - j < 8 && s[k] == '\\')
        k++;
    size_t run = k - j;
    char   c   = k < len ? s[k] : '\0';
    size_t own = c == '/' ? run : c == '"' || c == '\'' ? quote_depth(run) : 0;
    if (own)
        return own == run ? (sign){ c, run, run + 1 } : (sign){ '\\', run - own, run - own };
    size_t n = code_width(s, len, k);
    if (!n)
        return (sign){ '\\', run, run };
    if (n == 5 && (s[k + 1] != '0' || s[k + 2] != '0'))
        return (sign){ '\xff', run, run + n };
    return (sign){ (char)(hex_value(s[k + n - 2]) << 4 | hex_value(s[k + n - 1])), run, run + n };
}

[[gnu::always_inline]] static inline sign sign_at(const char *s, size_t len, size_t j)
{
    return j < len && s[j] != '\\' ? (sign){ s[j], 0, 1 } : escape_at(s, len, j);
}

// The scanner and the short Basic check must accept the same JSON escapes.
static size_t bearer_escape(const char *s, size_t n, char *out)
{
    sign x = sign_at(s, n, 0);
    if (x.c != '+' && x.c != '/' && x.c != '=')
        return 0;
    *out = x.c;
    return x.width;
}

static bool basic_is_user_and_password(const char *tok, size_t n)
{
    // Decode only the validation copy. The mask covers the original token.
    char normalized[BEARER_MIN_TOKEN];
    if (n > sizeof(normalized))
        return false;
    if (memchr(tok, '\\', n)) {
        size_t used = 0;
        for (size_t i = 0; i < n;) {
            if (tok[i] != '\\') {
                normalized[used++] = tok[i++];
                continue;
            }
            size_t width = bearer_escape(tok + i, n - i, &normalized[used]);
            if (!width)
                return false;
            i += width;
            used++;
        }
        tok = normalized;
        n = used;
    }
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

static size_t skip_blanks(const char *s, size_t len, size_t j)
{
    while (j < len && (s[j] == ' ' || s[j] == '\t' || s[j] == '\\')) {
        sign   x = sign_at(s, len, j);
        size_t e = j + x.width;
        if (x.c == '\\' && e < len && s[e] == 't')
            e++;
        else if (x.c != ' ' && x.c != '\t')
            break;
        j = e;
    }
    return j;
}

static size_t bearer_token_end(const char *s, size_t len, size_t j)
{
    while (j < len) {
        if (bearer_char(s[j])) {
            j++;
        } else if (s[j] == '\\') {
            char ignored;
            size_t width = bearer_escape(s + j, len - j, &ignored);
            if (!width)
                break;
            j += width;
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
    size_t t0 = skip_blanks(s, len, i + wlen);
    if (t0 == i + wlen || (s[i + wlen] == '\\' && i > 0 && s[i - 1] == '\\'))
        return false;
    size_t j = bearer_token_end(s, len, t0);
    if (j - t0 < BEARER_MIN_TOKEN &&
        !(wlen == 5 && j - t0 >= BASIC_MIN_TOKEN && basic_is_user_and_password(s + t0, j - t0)))
        return false;
    *tok_start = t0;
    *end       = j;
    return true;
}

static bool scan_jwt(const char *s, size_t len, size_t i, size_t *end, size_t *none_before)
{
    if (len - i < 11 + 1 + 11)
        return false;
    if (memcmp(s + i, "eyJ", 3) != 0)
        return false;
    size_t j = i + 3;
    while (j < len && b64url_char(s[j]))
        j++;
    *none_before = j;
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

static bool scan_gcp(const char *s, size_t len, size_t i, size_t *end)
{
    size_t j;
    switch (s[i]) {
    case 'A':
        if (len - i < 39 || memcmp(s + i, "AIza", 4) != 0)
            return false;
        for (j = i + 4; j < i + 39; j++)
            if (!b64url_char(s[j]))
                return false;
        if (j < len && b64url_char(s[j]))
            return false;
        break;
    case 'y':
        if (len - i < 5 + 20 || memcmp(s + i, "ya29.", 5) != 0)
            return false;
        j = i + 5;
        while (j < len && (b64url_char(s[j]) || s[j] == '.'))
            j++;
        if (j - (i + 5) < 20)
            return false;
        break;
    case 'G':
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

static size_t find_past(const char *s, size_t from, size_t stop, const char *lit, size_t lit_len)
{
    if (stop < lit_len)
        return 0;
    for (size_t j = from; j + lit_len <= stop; j++)
        if (s[j] == lit[0] && memcmp(s + j, lit, lit_len) == 0)
            return j + lit_len;
    return 0;
}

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

    size_t next_begin = find_past(s, hdr_end, len, BEGIN, sizeof(BEGIN) - 1);
    size_t stop_at    = next_begin ? next_begin - (sizeof(BEGIN) - 1) : len;

    size_t at = hdr_end;
    for (;;) {
        size_t end_word = find_past(s, at, stop_at, END, sizeof(END) - 1);
        if (!end_word) {
            *end = len;
            return true;
        }
        size_t armor_end =
            find_private_key(s, end_word, LA_MIN(stop_at, end_word + 48 + sizeof(PK) - 1));
        if (armor_end) {
            *end = armor_end;
            return true;
        }
        at = end_word;
    }
}

static size_t token_next(const char *s, size_t stop, size_t i, bool gates)
{
    while (i < stop) {
        uint8_t c = class_of(s[i]);
        if (!(c & C_KEY))
            break;
        if (gates && (c & C_GATE) && !(class_of(s[i - 1]) & C_WORD))
            break;
        i++;
        if (c & C_WORD)
            while (i < stop && (class_of(s[i]) & C_WORD))
                i++;
    }
    return i;
}

static size_t csi_end(const char *s, size_t len, size_t i)
{
    if (i >= len || (s[i] != '\x1b' && s[i] != '\\'))
        return 0;
    sign   esc = sign_at(s, len, i);
    size_t j   = i + esc.width;
    if (esc.c != '\x1b' || j >= len || s[j] != '[')
        return 0;
    do
        j++;
    while (j < len && (unsigned char)(s[j] - 0x30) <= 0x0f);
    return j < len && s[j] != '\\' && (unsigned char)(s[j] - 0x40) <= 0x3e ? j + 1 : 0;
}

static size_t skip_csi(const char *s, size_t len, size_t j)
{
    size_t e = csi_end(s, len, j);
    while (e) {
        j = e;
        e = csi_end(s, len, j);
    }
    return j;
}

static size_t skip_gap(const char *s, size_t len, size_t j)
{
    size_t e = 0;
    do {
        j = skip_blanks(s, len, e ? e : j);
        e = csi_end(s, len, j);
    } while (e);
    return j;
}

static size_t break_width(const char *s, size_t len, size_t j)
{
    if (s[j] != '\\' || s[j - 1] != '\\') {
        sign   x  = sign_at(s, len, j);
        size_t cr = x.c == '\r' ? x.width : 0;
        x         = sign_at(s, len, j + cr);
        if (x.c == '\n')
            return cr + x.width;
    }
    if (j + 1 >= len || s[j] != '\\')
        return 0;
    if (s[j + 1] == 'n')
        return 2;
    return j + 3 < len && s[j + 1] == 'r' && s[j + 2] == '\\' && s[j + 3] == 'n' ? 4 : 0;
}

static inline size_t line_break_at(const char *s, size_t len, size_t j)
{
    return j < len && (s[j] == '\n' || s[j] == '\r' || s[j] == '\\') ? break_width(s, len, j) : 0;
}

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
                break;
            end = eol;
        }
        size_t b = line_break_at(s, len, eol);
        if (!b)
            break;
        line = eol + b;
    }
    return end;
}

static size_t closing_sign(const char *s, size_t len, size_t at, sign open)
{
    const char *text = s + at + open.run;
    size_t      n    = open.width - open.run;
    size_t      low  = open.run ? 4 * escape_unit(open.run) - 1 : 1, run = 0;
    for (size_t j = at + open.width; j < len; j++) {
        if (s[j] == '\\') {
            run++;
            continue;
        }
        if (s[j] == *text && (run & low) == open.run && len - j >= n && memcmp(s + j, text, n) == 0)
            return j - open.run;
        if (s[j] == open.c && quote_depth(run) < open.run)
            return j - quote_depth(run);
        size_t code = n > 1 ? code_width(s, len, j) : 0;
        if (code && sign_at(s, len, j - 1).c == '\\')
            j += code - 1 + sign_at(s, len, j + code).width;
        run = 0;
    }
    return len;
}

static bool closed_at(const char *s, size_t len, size_t at, sign open)
{
    return at < len && sign_at(s, len, at).run == open.run;
}

static size_t quoted_end(const char *s, size_t len, size_t at, sign open)
{
    size_t close = closing_sign(s, len, at, open);
    return closed_at(s, len, close, open) ? close + open.width : close;
}

static size_t wrapped_end(const char *s, size_t len, size_t at)
{
    char   open  = sign_at(s, len, at).c;
    char   close = open == '(' ? ')' : open == '[' ? ']' : '}';
    size_t depth = 0, run = 0;
    for (size_t j = at; j < len;) {
        if (word_char(s[j])) {
            j++;
            continue;
        }
        sign x = sign_at(s, len, j);
        if (quote_sign(x)) {
            if (x.c == '"' && x.run < run)
                return j;
            run = x.c == '"' ? x.run : run;
            j = quoted_end(s, len, j, x);
            continue;
        }
        if (x.c == open)
            depth++;
        else if (x.c == close && --depth == 0)
            return j + x.width;
        j += x.width;
    }
    return len;
}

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
        if (m >= len || s[m] != ']')
            break;
        n = m + 1;
    }
    return sign_at(s, len, skip_csi(s, len, n)).c == sep;
}

static bool separates(const char *s, size_t len, size_t at)
{
    return at >= len || s[at] == '\\' || s[at] == '\x1b' || (class_of(s[at]) & C_VEND) ||
           pair_begins(s, len, at, '=') || pair_begins(s, len, at, ':');
}

static size_t blank_width(const char *s, size_t len, size_t j)
{
    sign   x = sign_at(s, len, j);
    size_t e = j + x.width;
    if (x.c == ' ' || (x.c >= '\t' && x.c <= '\r'))
        return x.width;
    bool letter = x.c == '\\' && e < len && (s[e] == 'n' || s[e] == 'r' || s[e] == 't');
    return letter ? x.width + 1 : 0;
}

static size_t slashes_end(const char *s, size_t len, size_t j)
{
    for (int n = 0; n < 2; n++) {
        sign x = sign_at(s, len, j);
        if (x.c != '/')
            return 0;
        j += x.width;
    }
    return j;
}

static bool ends_host(char c)
{
    static constexpr char SIGNS[] = "/?#<>[]{|`\\";
    return (class_of(c) & C_VEND) || memchr(SIGNS, c, sizeof(SIGNS) - 1);
}

static bool scan_url(const char *s, size_t len, size_t i, size_t *from, size_t *to)
{
    size_t j = slashes_end(s, len, i), at = 0, pw = 0;
    if (!j)
        return false;
    for (size_t past; j < len; j = past) {
        sign x = sign_at(s, len, j);
        past   = j + x.width;
        if (word_char(x.c))
            continue;
        if ((unsigned char)x.c <= ' ' || x.c == '"' || blank_width(s, len, j) ||
            (s[j] == ':' && slashes_end(s, len, past)))
            break;
        bool list = x.c == ',' || x.c == ';' || x.c == '&';
        if (at >= pw && x.c != '\\' && ends_host(x.c) &&
            !(list && at > pw && !separates(s, len, past)))
            break;
        if (at && (x.c == '/' || x.c == '?' || x.c == '#'))
            break;
        if (s[j] == '@') {
            at = j;
        } else if (s[j] == ':' && !pw) {
            size_t d = pw = past;
            while (d < len && s[d] >= '0' && s[d] <= '9')
                d++;
            if (d > pw && ends_host(sign_at(s, len, d).c))
                return false;
        }
    }
    *from = pw;
    *to   = at;
    return pw && at > pw && !is_mask(s + pw, at - pw) && !lit_ci(s, len, at + 1, "sha256:", 7);
}

static size_t cdata_end(const char *s, size_t len, size_t j)
{
    static constexpr char OPEN[] = "![CDATA[";
    static constexpr size_t N = sizeof(OPEN) - 1;
    if (len - j < N || memcmp(s + j, OPEN, N) != 0)
        return 0;
    for (j += N; len - j > 2; j++) {
        sign after = s[j] == ']' && s[j + 1] == ']' ? sign_at(s, len, j + 2) : (sign){ 0 };
        if (after.c == '>')
            return j + 2 + after.width;
        if (s[j] == '!' && len - j >= N && memcmp(s + j, OPEN, N) == 0)
            break;
    }
    return 0;
}

static bool scan_element(const redact_plan *pl, const char *s, size_t len, size_t i, size_t *from,
                         size_t *to)
{
    size_t j = i, name = i;
    while (j < len && (key_char(s[j]) || s[j] == ':')) {
        if (s[j] == ':')
            name = j + 1;
        j++;
    }
    size_t tag = j - i;
    sign   x   = sign_at(s, len, j);
    if (!key_names_secret(pl, s + name, j - name) || (x.c != '>' && !blank_width(s, len, j)))
        return false;
    char last = 0;
    while (j < len && x.c != '>' && x.c != '<') {
        last = x.c;
        j += x.width;
        x = sign_at(s, len, j);
    }
    if (x.c != '>' || last == '/')
        return false;

    size_t next = j + x.width;
    bool   some = false, section = false;
    *from       = next;
    do {
        j            = next;
        x            = sign_at(s, len, j);
        size_t blank = blank_width(s, len, j);
        next         = j + (blank ? blank : x.width);
        size_t cdata = x.c == '<' && !section ? cdata_end(s, len, next) : 0;
        if (x.c == '<' && !cdata)
            break;
        if (cdata) {
            next    = cdata;
            section = true;
        }
        some |= !blank;
    } while (next < len);
    sign slash = sign_at(s, len, next);
    next += slash.width;
    if (!some || slash.c != '/' || len - next < tag || memcmp(s + next, s + i, tag) != 0)
        return false;
    next += tag;
    *to = j;
    return (sign_at(s, len, next).c == '>' || blank_width(s, len, next)) &&
           !is_mask(s + *from, *to - *from);
}

static bool parameter_begins(const char *s, size_t len, size_t at)
{
    size_t n = at;
    while (n < len && (class_of(s[n]) & C_KEY))
        n++;
    char c = sign_at(s, len, n).c;
    return n > at && (n == len || c == '=' || c == ';');
}

enum { VALUE_PLAIN, VALUE_HEADER, VALUE_SIGNED };

static size_t unquoted_end(const char *s, size_t len, size_t from, unsigned kind, size_t unit)
{
    char last = 0;
    for (size_t j = from; j < len;) {
        if (word_char(s[j])) {
            last = 0;
            j++;
            continue;
        }
        sign   x    = sign_at(s, len, j);
        size_t next = j + x.width;
        switch (x.c) {
        case '"':
        case '\'': {
            bool param = kind && last == '=';
            if (!param && !string_prefix(s, from, j))
                return j;
            next = quoted_end(s, len, j, x);
            if (param && (word_char(sign_at(s, len, next).c) ||
                          separator_sign(sign_at(s, len, skip_blanks(s, len, next)))))
                return j;
            break;
        }
        case '(':
        case '[':
        case '{':
            if (j == from ||
                (next < len && (s[next] == '"' || s[next] == '\'' || s[next] == '\\')))
                next = wrapped_end(s, len, j);
            break;
        case '\\':
            if (x.width == x.run && unit && x.run % (2 * unit))
                return j;
            break;
        case '\x1b':
            if (csi_end(s, len, j))
                next = csi_end(s, len, j);
            break;
        case ',':
        case ';':
        case '&': {
            size_t k = next < len && s[next] == ' ' ? next + 1 : next;
            if (kind && (x.c != '&' || kind == VALUE_SIGNED) &&
                (x.c == ';' ? parameter_begins(s, len, k) : pair_begins(s, len, k, '='))) {
                next = k;
                break;
            }
            if (separates(s, len, next))
                return j;
            break;
        }
        default:
            if (class_of(x.c) & C_VEND)
                return j;
        }
        last = x.c == last ? '\0' : x.c;
        j    = next;
    }
    return len;
}

static bool signing_scheme(const char *s, size_t from, size_t to)
{
    static constexpr char SAS[] = "sharedaccesssignature";
    if (lit_ci(s, to, from, SAS, sizeof(SAS) - 1))
        return true;
    for (size_t i = from; i < to; i++)
        if (!word_char(s[i]) && s[i] != '-')
            return false;
    size_t end = to;
    while (end - from > 5 && (unsigned char)s[end - 1] <= '9')
        end--;
    return end - from >= 5 && lit_ci(s, to, end - 4, "-sha", 4);
}

static bool scheme_word(const char *s, size_t from, size_t to)
{
    if (to - from < 2 || to - from > 16)
        return false;
    for (size_t i = from; i < to; i++)
        if ((unsigned char)((s[i] | 0x20) - 'a') > 'z' - 'a' && (s[i] != '-' || i == from))
            return false;
    return true;
}

static size_t key_closed(const char *s, size_t len, size_t k0, size_t j)
{
    if (k0 > 0 && s[k0 - 1] == '[' && j < len && s[j] == ']') {
        sign q = sign_at(s, len, j + 1);
        return j + 1 + (quote_sign(q) ? q.width : 0);
    }
    sign q = sign_at(s, len, j);
    if ((!quote_sign(q) && q.c != '`') || (q.c == '"' && q.width == q.run + 1) || q.width > k0 ||
        memcmp(s + k0 - q.width, s + j, q.width) != 0)
        return j;
    return j + q.width;
}

static size_t skip_space(const char *s, size_t len, size_t j)
{
    size_t w = blank_width(s, len, j);
    while (w) {
        j += w;
        w = blank_width(s, len, j);
    }
    return j;
}

static bool next_element(const char *s, size_t len, size_t j, sign quote, size_t *v0, size_t *v1)
{
    j = skip_space(s, len, j + quote.width);
    if (j < len && s[j] == ',')
        j = skip_space(s, len, j + 1);
    sign open = sign_at(s, len, j);
    if (open.c != quote.c || open.width != quote.width)
        return false;
    *v0 = j + open.width;
    *v1 = closing_sign(s, len, j, open);
    return *v1 < len && s[*v0] != '-' &&
           sign_at(s, len, skip_space(s, len, *v1 + open.width)).c != ':';
}

static bool closes_string(const char *s, size_t len, size_t from, size_t to, sign quote)
{
    static constexpr char SIGNS[] = "([{,;:+)]}";
    size_t at = from + (from < to && s[from] == ' '), j = at;
    while (j < to && memchr(SIGNS, s[j], sizeof(SIGNS) - 1))
        j++;
    if (j > at) {
        size_t run = sign_at(s, len, j).run;
        return !memchr(SIGNS, s[at], 3) &&
               (j == to || (blank_width(s, len, j) && (!run || run == escape_unit(quote.run))));
    }
    while (j < to && key_char(s[j]))
        j++;
    if (at == from || j == at || j == to || s[j] != '=')
        return false;
    if (!closed_at(s, len, to, quote))
        return j + 1 < to && s[j + 1] != '=';
    size_t next  = to + quote.width;
    sign   after = sign_at(s, len, next);
    return next < len && !blank_width(s, len, next) &&
           (after.run > quote.run || !(class_of(after.c) & C_VEND));
}

static size_t run_between(const char *s, size_t len, size_t from, size_t to)
{
    size_t run = 0;
    for (size_t k = from; !run && k < to; k++)
        run = sign_at(s, len, k).run;
    return run;
}

static bool next_argument(const char *s, size_t len, size_t j, size_t *v0, size_t *v1, bool *quoted)
{
    static constexpr char OTHERS[] = "-<[(";
    size_t at   = skip_gap(s, len, j);
    sign   open = sign_at(s, len, at);
    if (at == skip_csi(s, len, j) || memchr(OTHERS, open.c, sizeof(OTHERS) - 1))
        return false;
    *quoted = quote_sign(open);
    if (*quoted) {
        *v0 = at + open.width;
        *v1 = closing_sign(s, len, at, open);
        return *v1 < len && !word_char(sign_at(s, len, *v1 + open.width).c);
    }
    size_t end = at;
    while (end < len && (unsigned char)s[end] > ' ')
        end++;
    *v0 = at;
    *v1 = unquoted_end(s, end, at, VALUE_PLAIN, escape_unit(run_between(s, len, j, at)));
    for (size_t d = at; d < *v1; d++)
        if (s[d] >= '0' && s[d] <= '9')
            return true;
    return false;
}

static bool match_option(const char *s, size_t len, size_t k0, size_t j, size_t *v0, size_t *v1,
                         bool *quoted)
{
    size_t name = k0;
    while (name < j && s[name] == '-')
        name++;
    if (lit_ci(s, j, name, "no-", 3))
        return false;
    sign shut = sign_at(s, len, j);
    *quoted   = quote_sign(shut) && shut.width <= k0 &&
                memcmp(s + k0 - shut.width, s + j, shut.width) == 0;
    bool found = *quoted ? next_element(s, len, j, shut, v0, v1)
                         : next_argument(s, len, j, v0, v1, quoted);
    return found && *v1 > *v0 && !is_mask(s + *v0, *v1 - *v0);
}

static bool match_pair(const redact_plan *pl, const char *s, size_t len, size_t i, size_t *v0,
                       size_t *v1, size_t *resume, bool *quoted)
{
    const redact_rule *r = pl->rule;
    size_t k0  = i + (s[i] == '"' ? 1 : 0);
    bool   quoted_key = s[i] == '"';
    size_t esc = quoted_key ? quote_depth(backslashes_before(s, i)) : 0;

    // The configured suffix is bounded, but a property's prefix is not.
    // Walk the whole key once and remember where shape checks must resume.
    size_t j    = k0;
    size_t gate = 0;
    if (j < len && key_char(s[j])) {
        j = token_next(s, len, k0 + 1, r->shapes != 0);
        if (j < len && key_char(s[j])) {
            gate = j;
            do
                j++;
            while (j < len && key_char(s[j]));
        }
    }
    size_t klen = j - k0;
    *resume     = quoted_key ? i + 1 : gate ? gate : j;

    bool letter = !quoted_key && k0 > 0 && s[k0 - 1] == '\\' &&
                  (s[k0] == 'n' || s[k0] == 'r' || s[k0] == 't') &&
                  key_names_secret(pl, s + k0 + 1, klen - 1);
    if (!letter && !key_names_secret(pl, s + k0, klen))
        return false;

    if (quoted_key) {
        if (len - j <= esc || s[j + esc] != '"')
            return false;
        for (size_t b = 0; b < esc; b++)
            if (s[j + b] != '\\')
                return false;
        j += esc + 1;
    } else {
        j = key_closed(s, len, k0, j);
    }

    bool closed = j > k0 + klen;
    j           = skip_gap(s, len, j);
    sign sep    = sign_at(s, len, j);
    if (!separator_sign(sep))
        return s[k0] == '-' && match_option(s, len, k0, k0 + klen, v0, v1, quoted);
    bool colon = sep.c == ':';
    j += sep.width;
    if (!colon) {
        sign rocket = sign_at(s, len, j);
        if (rocket.c == '>')
            j += rocket.width;
    }
    size_t tight = skip_csi(s, len, j);
    j            = skip_gap(s, len, j);
    if (!colon && j > tight && pair_begins(s, len, j, '='))
        return false;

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
        if (sign_at(s, len, j).c != '\\' || at != j + nl) {
            if (at >= len || line_break_at(s, len, at) || pair_begins(s, len, at, '=') ||
                pair_begins(s, len, at, ':'))
                return false;
            j = at;
        }
    }

    size_t run = quoted_key ? esc : letter ? backslashes_before(s, k0) : run_before_code(s, k0);
    if (!run)
        run = run_between(s, len, k0 + klen, j);
    if (j >= len)
        return false;
    if (block_end) {
        *v0     = j;
        *v1     = block_end;
        *quoted = false;
        // A block containing only blank lines has no value to replace.
        return *v1 > *v0 && !is_mask(s + *v0, *v1 - *v0);
    }

    size_t unit = escape_unit(run);
    sign   open = sign_at(s, len, j);
    *quoted     = quote_sign(open);
    if (*quoted) {
        *v0 = j + open.width;
        *v1 = closing_sign(s, len, j, open);
        if (!closed && closes_string(s, len, *v0, *v1, open))
            return false;
    } else {
        *v0 = j;
        *v1 = unquoted_end(s, len, j, colon ? VALUE_HEADER : VALUE_PLAIN, unit);
        size_t tok = *v0, gap = skip_blanks(s, len, *v1);
        while (gap > *v1) {
            bool known = (*v1 - tok == 6 && lit_ci(s, len, tok, "bearer", 6)) ||
                         (*v1 - tok == 5 && lit_ci(s, len, tok, "basic", 5));
            bool first = colon && tok == *v0;
            bool signs = first && signing_scheme(s, tok, *v1);
            if (!known && !signs && !(first && scheme_word(s, tok, *v1)))
                break;
            size_t t = known ? bearer_token_end(s, len, gap)
                             : unquoted_end(s, len, gap, signs ? VALUE_SIGNED : VALUE_HEADER, unit);
            if (t == gap)
                break;
            tok = gap;
            *v1 = t;
            gap = skip_blanks(s, len, t);
        }

        size_t pem_end;
        if (scan_pem(s, len, tok, &pem_end) && pem_end > *v1)
            *v1 = pem_end;
    }

    if (*v1 == *v0)
        return false;
    if (is_mask(s + *v0, *v1 - *v0))
        return false;
    return true;
}

static bool push_span(redact_span *spans, uint32_t cap, uint32_t *n, size_t start, size_t end,
                      size_t len)
{
    uint32_t at = *n;
    while (at > 0 && spans[at - 1].start > start)
        at--;
    if (at > 0 && spans[at - 1].end >= start) {
        at--;
        if (spans[at].end >= end)
            return true;
        spans[at].end = (uint32_t)end;
    } else {
        if (*n >= cap) {
            if (cap) {
                if (spans[cap - 1].start > start)
                    spans[cap - 1].start = (uint32_t)start;
                spans[cap - 1].end = (uint32_t)len;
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

static bool try_pair(const redact_plan *pl, const char *s, size_t len, size_t i,
                     redact_span *spans, uint32_t cap, uint32_t *n, size_t *resume,
                     size_t *quoted_lo, size_t *quoted_hi, bool *paired, size_t inner_end)
{
    size_t v0 = 0, v1 = 0;
    bool   quoted = false;
    *paired       = match_pair(pl, s, len, i, &v0, &v1, resume, &quoted);
    if (!*paired)
        return true;
    if (v0 <= inner_end && v1 > inner_end)
        v1 = inner_end;
    if (!push_span(spans, cap, n, v0, v1, len))
        return false;
    if (quoted && v0 >= *quoted_hi) {
        *quoted_lo = v0;
        *quoted_hi = v1;
    } else if (quoted && v1 > *quoted_hi) {
        *quoted_hi = v1;
    }
    return true;
}

static bool try_element(const redact_plan *pl, const char *s, size_t len, size_t i,
                        redact_span *spans, uint32_t cap, uint32_t *n, size_t *inner_end)
{
    size_t from, to;
    if (!scan_element(pl, s, len, i, &from, &to))
        return true;
    if (to > *inner_end)
        *inner_end = to;
    return push_span(spans, cap, n, from, to, len);
}

static inline bool word_may_be_key(const char *s, size_t len, size_t i, size_t j)
{
    char n = s[j];
    if (n == ' ' || n == '\t') {
        if (j + 1 == len || (class_of(s[j + 1]) & C_WORD))
            return false;
    } else if (n != '\'' && n != '`' && n != ']' && n != '\\' && n != '\x1b') {
        return false;
    }
    return key_closed(s, len, i, j) != j ||
           separator_sign(sign_at(s, len, skip_gap(s, len, j)));
}

static uint32_t scan_all(const redact_plan *pl, const char *s, size_t len, redact_span *spans,
                         uint32_t cap)
{
    const redact_rule *r = pl->rule;
    uint32_t n = 0;
    size_t   i = 0;
    size_t   jwt_from = 0;
    size_t   quoted_lo = 0, quoted_hi = 0;
    size_t   bound = 0;
    size_t   inner_end = 0;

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
        if (i > 0 && s[i - 1] == '\\') {
            size_t code = code_width(s, len, i);
            if (code) {
                size_t e   = csi_end(s, len, i - 1);
                bool   tag = sign_at(s, len, i - 1).c == '<';
                i = bound = e ? e : i + code;
                if (tag && !try_element(pl, s, len, i, spans, cap, &n, &inner_end))
                    return n;
                continue;
            }
            if (c == 'n' || c == 'r' || c == 't') {
                size_t resume = i;
                bool   paired = false;
                if (r->key_count && !try_pair(pl, s, len, i, spans, cap, &n, &resume, &quoted_lo,
                                              &quoted_hi, &paired, inner_end))
                    return n;
                if (paired) {
                    i = resume > i ? resume : i + 1;
                    continue;
                }
                i = bound = i + 1;
                continue;
            }
        }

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
            if (!hit && (c == 'A' || c == 'y' || c == 'G') && (r->shapes & REDACT_SHAPE_GCP_KEY))
                hit = scan_gcp(s, len, i, &sp1);
            if (hit && !push_span(spans, cap, &n, sp0, sp1, len))
                return n;
        }

        if (r->key_count &&
            (c_cls & (C_KEY | C_QK)) &&
            (!(p_cls & C_KEY) ||
             ((c_cls & C_QK) && i + 1 < len && (class_of(s[i + 1]) & C_KEY)))) {
            if (!p_cls && i > 0 && s[i - 1] == '<' &&
                !try_element(pl, s, len, i, spans, cap, &n, &inner_end))
                return n;
            if (c_cls & C_WORD) {
                size_t j = i + 1;
                while (j < len && (class_of(s[j]) & C_WORD))
                    j++;
                if (j == len || (!(class_of(s[j]) & C_KEY) && s[j] != '=' && s[j] != ':' &&
                                 !word_may_be_key(s, len, i, j))) {
                    i = j;
                    continue;
                }
                if ((s[j] == '=' || s[j] == ':') && (i == 0 || s[i - 1] != '\\') &&
                    j - i <= REDACT_MAX_KEY_LEN && !key_names_secret(pl, s + i, j - i)) {
                    i = j;
                    continue;
                }
            }

            size_t resume = i;
            bool   paired = false;
            if (!try_pair(pl, s, len, i, spans, cap, &n, &resume, &quoted_lo, &quoted_hi, &paired,
                          inner_end))
                return n;
            i = resume > i ? resume : i + 1;
            continue;
        }

        i++;
        if (c_cls & C_KEY) {
            i = token_next(s, len, i, r->shapes != 0);
            continue;
        }
        size_t from, to;
        if (c == ':' && (p_cls & C_KEY) && pl->urls && scan_url(s, len, i, &from, &to)) {
            if (!push_span(spans, cap, &n, from, to, len))
                return n;
            if (to > inner_end)
                inner_end = to;
        }
        while (i < len && !(class_of(s[i]) & (C_KEY | C_QK)) && s[i] != '\x1b')
            i++;
    }
    return n;
}

static uint32_t scan_masked(const redact_plan *pl, const char *s, size_t len, redact_span *spans,
                            uint32_t cap)
{
    if (!may_mask(pl, s, len, pl->scan_min))
        return 0;
    return scan_all(pl, s, len, spans, cap);
}

uint32_t redact_scan_all(const redact_rule *r, const char *s, size_t len, redact_span *spans,
                         uint32_t cap)
{
    redact_plan plan;
    redact_plan_init(&plan, r);
    return scan_all(&plan, s, len, spans, cap);
}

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

static uint32_t apply_plan(const redact_plan *plan, arena *scratch, buf *out, const char **msg,
                           size_t *msg_len, log_field *fields, uint32_t field_count,
                           bool in_message, bool names_clear)
{
    redact_span spans[REDACT_MAX_SPANS];
    uint32_t    total = 0;

    if (*msg && *msg_len) {
        bool possible = may_mask(plan, *msg, *msg_len, plan->scan_min);
        if (!possible && *msg_len >= plan->scan_min && field_count) {
            if (in_message && (names_clear || fields[0].key == *msg))
                return 0;
            if (fields[0].key == *msg) {
                uint32_t i = 0;
                while (i < field_count && log_field_in_message(&fields[i], *msg, *msg_len))
                    i++;
                if (i == field_count)
                    return 0;
            }
        }
        uint32_t n = possible ? scan_all(plan, *msg, *msg_len, spans, REDACT_MAX_SPANS) : 0;
        if (n) {
            if (rebuild_buf(out, *msg, *msg_len, spans, n) == 0) {
                *msg     = out->p;
                *msg_len = out->len;
            } else {
                *msg     = REDACT_MASK;
                *msg_len = REDACT_MASK_LEN;
            }
            total += n;
        }
    }

    for (uint32_t f = 0; f < field_count; f++) {
        log_field *fld = &fields[f];
        if (fld->val_len == 0)
            continue;
        if (!names_clear && key_names_secret(plan, fld->key, fld->key_len)) {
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
            fld->val     = REDACT_MASK;
            fld->val_len = REDACT_MASK_LEN;
        }
        total += n;
    }
    return total;
}

uint32_t redact_apply_plan(const redact_plan *plan, arena *scratch, buf *out, const char **msg,
                           size_t *msg_len, log_field *fields, uint32_t field_count)
{
    return apply_plan(plan, scratch, out, msg, msg_len, fields, field_count, false, false);
}

static bool masks_any_key(const redact_plan *plan, const parsed_line *pl)
{
    for (uint32_t i = 0; i < pl->field_count; i++)
        if (key_names_secret(plan, pl->fields[i].key, pl->fields[i].key_len))
            return true;
    return false;
}

uint32_t redact_apply_line(redact_plan *plan, arena *scratch, buf *out, parsed_line *pl)
{
    uint32_t count       = pl->field_count;
    bool     names_clear = false;
    if (pl->layout == RECORD_KEYS_JSON && pl->layout_id && !plan->unproven) {
        // The layout verifies every key. Only the decision about names
        // survives a line. Each new value is still checked by length.
        uint64_t *checked = &plan->checked_json[pl->layout_id % JSON_KEY_SETS];
        if (*checked >> 1 != pl->layout_id)
            *checked = pl->layout_id << 1 | masks_any_key(plan, pl);
        names_clear = !(*checked & 1);
        if (names_clear && pl->json_longest < plan->scan_min)
            count = 0;
    } else if (pl->layout == RECORD_KEYS_SPRING && count == 4) {
        if (!plan->checked_spring) {
            plan->checked_spring = true;
            plan->spring_keys    = masks_any_key(plan, pl);
        }
        names_clear = !plan->spring_keys;
        // These four values share the input with the message suffix.
        // Screen them together, bounding the extra work on padded headers.
        const char *start  = pl->fields[0].val;
        size_t      header = (size_t)(pl->msg - start);
        if (names_clear && header <= 256 &&
            !may_mask(plan, start, header + pl->msg_len, plan->scan_min))
            return 0;
    }
    bool in_message = pl->layout == RECORD_KEYS_LOGFMT && pl->layout_id && !pl->lift_incomplete;
    // A verified, unescaped raw JSON line contains all the values.
    // A negative literal scan covers those spans, but a hit still needs
    // the field scan, since token boundaries can differ in a substring.
    in_message |= names_clear && pl->layout == RECORD_KEYS_JSON && pl->json_in_message;
    return apply_plan(plan, scratch, out, &pl->msg, &pl->msg_len, pl->fields, count,
                      in_message, names_clear);
}
