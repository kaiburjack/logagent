#include "deflate.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__)
#include <arm_acle.h>
#include <arm_neon.h>
#if defined(__linux__)
#include <sys/auxv.h>
#endif
#elif defined(__x86_64__)
#include <cpuid.h>
#include <immintrin.h>
#endif

#ifndef DF_WINDOW
#define DF_WINDOW 32768u
#endif
static_assert((DF_WINDOW & (DF_WINDOW - 1u)) == 0u && DF_WINDOW <= 32768u,
              "DF_WINDOW must be a power of two and at most 32 KB");

static constexpr unsigned DF_MIN_MATCH = 4u;
static constexpr unsigned DF_MAX_MATCH = 258u;

#ifndef DF_HASH_BITS
#define DF_HASH_BITS 15u
#endif
static constexpr unsigned DF_HASH_BITS_MIN = 10u;
static constexpr unsigned DF_HASH_SIZE     = 1u << DF_HASH_BITS;
static_assert(DF_HASH_BITS >= DF_HASH_BITS_MIN && DF_HASH_BITS <= 16u,
              "the hash is between a thousand heads and a head for every value of a slot");

#ifndef DF_MAX_CHAIN
#define DF_MAX_CHAIN 8u
#endif

#ifndef DF_INSERT_LONG
#define DF_INSERT_LONG 32u
#endif
#ifndef DF_INSERT_EDGE
#define DF_INSERT_EDGE 4u
#endif
#ifndef DF_INSERT_STRIDE
#define DF_INSERT_STRIDE 32u
#endif
static_assert(DF_INSERT_STRIDE >= 1u, "a stride of nothing does not advance");
static_assert(DF_INSERT_LONG > 2u * DF_INSERT_EDGE, "a long match has an inside");

static uint32_t g_crc_table[8][256];
static bool     g_crc_ready;

static void crc_init(void)
{
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
        g_crc_table[0][i] = c;
    }
    for (uint32_t i = 0; i < 256; i++)
        for (int t = 1; t < 8; t++)
            g_crc_table[t][i] =
                g_crc_table[0][g_crc_table[t - 1][i] & 0xff] ^ (g_crc_table[t - 1][i] >> 8);
    g_crc_ready = true;
}

static uint32_t crc_tables(uint32_t c, const unsigned char *p, size_t n)
{
    if (!g_crc_ready)
        crc_init();
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    for (; n >= 8; n -= 8, p += 8) {
        uint64_t w = load_u64(p) ^ c;
        c = g_crc_table[7][w & 0xff] ^ g_crc_table[6][(w >> 8) & 0xff] ^
            g_crc_table[5][(w >> 16) & 0xff] ^ g_crc_table[4][(w >> 24) & 0xff] ^
            g_crc_table[3][(w >> 32) & 0xff] ^ g_crc_table[2][(w >> 40) & 0xff] ^
            g_crc_table[1][(w >> 48) & 0xff] ^ g_crc_table[0][w >> 56];
    }
#endif
    for (size_t i = 0; i < n; i++)
        c = g_crc_table[0][(c ^ p[i]) & 0xff] ^ (c >> 8);
    return c;
}

#if defined(__aarch64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define DF_CRC_ARM 1
__attribute__((target("+crc"))) static uint32_t crc_arm(uint32_t c, const unsigned char *p,
                                                        size_t n)
{
    for (; n >= 32; n -= 32, p += 32) {
        c = __crc32d(c, load_u64(p));
        c = __crc32d(c, load_u64(p + 8));
        c = __crc32d(c, load_u64(p + 16));
        c = __crc32d(c, load_u64(p + 24));
    }
    for (; n >= 8; n -= 8, p += 8)
        c = __crc32d(c, load_u64(p));
    for (size_t i = 0; i < n; i++)
        c = __crc32b(c, p[i]);
    return c;
}

#define DF_PMULL_LO(x, k) vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64((x), 0), (k)))
#define DF_PMULL_HI(x, k) vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64((x), 1), (k)))
#define DF_FOLD_EOR(x, k_lo, k_hi, next)                                                          \
    veorq_u64(veorq_u64(DF_PMULL_LO(x, k_lo), DF_PMULL_HI(x, k_hi)), (next))
#define DF_FOLD_EOR3(x, k_lo, k_hi, next)                                                         \
    veor3q_u64(DF_PMULL_LO(x, k_lo), DF_PMULL_HI(x, k_hi), (next))
#define DF_LOAD(at) vreinterpretq_u64_u8(vld1q_u8(at))
#define DF_CRC_PMULL(FOLD)                                                                        \
    if (n < 128)                                                                                  \
        return crc_arm(c, p, n);                                                                  \
    const poly64_t k1024_lo = 0x01e88ef372, k1024_hi = 0x014a7fe880; \
    const poly64_t k512_lo = 0x0154442bd4, k512_hi = 0x01c6e41596; \
    const poly64_t k128_lo = 0x01751997d0, k128_hi = 0x00ccaa009e; \
    uint64x2_t     x1      = veorq_u64(DF_LOAD(p), vsetq_lane_u64(c, vdupq_n_u64(0), 0));         \
    uint64x2_t     x2 = DF_LOAD(p + 16), x3 = DF_LOAD(p + 32), x4 = DF_LOAD(p + 48);              \
    uint64x2_t     x5 = DF_LOAD(p + 64), x6 = DF_LOAD(p + 80), x7 = DF_LOAD(p + 96);              \
    uint64x2_t     x8 = DF_LOAD(p + 112);                                                         \
    p += 128;                                                                                     \
    n -= 128;                                                                                     \
    for (; n >= 128; n -= 128, p += 128) {                                                        \
        x1 = FOLD(x1, k1024_lo, k1024_hi, DF_LOAD(p));                                            \
        x2 = FOLD(x2, k1024_lo, k1024_hi, DF_LOAD(p + 16));                                       \
        x3 = FOLD(x3, k1024_lo, k1024_hi, DF_LOAD(p + 32));                                       \
        x4 = FOLD(x4, k1024_lo, k1024_hi, DF_LOAD(p + 48));                                       \
        x5 = FOLD(x5, k1024_lo, k1024_hi, DF_LOAD(p + 64));                                       \
        x6 = FOLD(x6, k1024_lo, k1024_hi, DF_LOAD(p + 80));                                       \
        x7 = FOLD(x7, k1024_lo, k1024_hi, DF_LOAD(p + 96));                                       \
        x8 = FOLD(x8, k1024_lo, k1024_hi, DF_LOAD(p + 112));                                      \
    }                                                                                             \
    x1 = FOLD(x1, k512_lo, k512_hi, x5);                                                          \
    x2 = FOLD(x2, k512_lo, k512_hi, x6);                                                          \
    x3 = FOLD(x3, k512_lo, k512_hi, x7);                                                          \
    x4 = FOLD(x4, k512_lo, k512_hi, x8);                                                          \
    x1 = FOLD(x1, k128_lo, k128_hi, x2);                                                          \
    x1 = FOLD(x1, k128_lo, k128_hi, x3);                                                          \
    x1 = FOLD(x1, k128_lo, k128_hi, x4);                                                          \
    for (; n >= 16; n -= 16, p += 16)                                                             \
        x1 = FOLD(x1, k128_lo, k128_hi, DF_LOAD(p));                                              \
    c = __crc32d(0, vgetq_lane_u64(x1, 0));                                                       \
    c = __crc32d(c, vgetq_lane_u64(x1, 1));                                                       \
    return crc_arm(c, p, n)

__attribute__((target("+crc+aes"))) static uint32_t crc_arm_pmull(uint32_t c,
                                                                  const unsigned char *p, size_t n)
{
    DF_CRC_PMULL(DF_FOLD_EOR);
}

__attribute__((target("+crc+aes+sha3"))) static uint32_t crc_arm_pmull_eor3(uint32_t c,
                                                                           const unsigned char *p,
                                                                           size_t n)
{
    DF_CRC_PMULL(DF_FOLD_EOR3);
}
#undef DF_CRC_PMULL
#undef DF_LOAD
#undef DF_FOLD_EOR3
#undef DF_FOLD_EOR
#undef DF_PMULL_HI
#undef DF_PMULL_LO

static unsigned cpu_arm_features(void)
{
    enum { HAS_PMULL = 1u, HAS_SHA3 = 2u, KNOWN = 4u };
    static unsigned known;
    if (!known) {
#if defined(__linux__)
        unsigned long hw = getauxval(AT_HWCAP);
        known = KNOWN | ((hw & (1ul << 4)) ? HAS_PMULL : 0u) | ((hw & (1ul << 17)) ? HAS_SHA3 : 0u);
#elif defined(__APPLE__)
        known = KNOWN | HAS_PMULL | HAS_SHA3;
#else
        known = KNOWN;
#endif
    }
    return known;
}

static bool cpu_multiplies_polynomials(void)
{
    return cpu_arm_features() & 1u;
}

static bool cpu_adds_three_ways(void)
{
    return (cpu_arm_features() & 3u) == 3u;
}
#endif

#if defined(__x86_64__)
#define DF_CRC_CLMUL 1
__attribute__((target("pclmul"))) static uint32_t crc_clmul(uint32_t c, const unsigned char *p,
                                                            size_t n)
{
    const __m128i k1024 = _mm_set_epi64x(0x014a7fe880, 0x01e88ef372);
    const __m128i k512  = _mm_set_epi64x(0x01c6e41596, 0x0154442bd4);
    const __m128i k128  = _mm_set_epi64x(0x00ccaa009e, 0x01751997d0);
    const __m128i k5    = _mm_set_epi64x(0, 0x0163cd6124);
    const __m128i poly  = _mm_set_epi64x(0x01f7011641, 0x01db710641);
    const __m128i low32 = _mm_set_epi32(0, -1, 0, -1);
    if (n < 128)
        return crc_tables(c, p, n);

#define LOAD(at) _mm_loadu_si128((const __m128i *)(const void *)(at))
#define FOLD(x, k, next)                                                                       \
    _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128((x), (k), 0x00),                          \
                                _mm_clmulepi64_si128((x), (k), 0x11)),                         \
                  (next))
    __m128i x1 = _mm_xor_si128(LOAD(p), _mm_cvtsi32_si128((int)c));
    __m128i x2 = LOAD(p + 16), x3 = LOAD(p + 32), x4 = LOAD(p + 48);
    __m128i x5 = LOAD(p + 64), x6 = LOAD(p + 80), x7 = LOAD(p + 96), x8 = LOAD(p + 112);
    p += 128;
    n -= 128;
    for (; n >= 128; n -= 128, p += 128) {
        x1 = FOLD(x1, k1024, LOAD(p));
        x2 = FOLD(x2, k1024, LOAD(p + 16));
        x3 = FOLD(x3, k1024, LOAD(p + 32));
        x4 = FOLD(x4, k1024, LOAD(p + 48));
        x5 = FOLD(x5, k1024, LOAD(p + 64));
        x6 = FOLD(x6, k1024, LOAD(p + 80));
        x7 = FOLD(x7, k1024, LOAD(p + 96));
        x8 = FOLD(x8, k1024, LOAD(p + 112));
    }
    x1 = FOLD(x1, k512, x5);
    x2 = FOLD(x2, k512, x6);
    x3 = FOLD(x3, k512, x7);
    x4 = FOLD(x4, k512, x8);
    x1 = FOLD(x1, k128, x2);
    x1 = FOLD(x1, k128, x3);
    x1 = FOLD(x1, k128, x4);
    for (; n >= 16; n -= 16, p += 16)
        x1 = FOLD(x1, k128, LOAD(p));
#undef FOLD
#undef LOAD

    x1 = _mm_xor_si128(_mm_srli_si128(x1, 8), _mm_clmulepi64_si128(x1, k128, 0x10));
    x1 = _mm_xor_si128(_mm_srli_si128(x1, 4),
                       _mm_clmulepi64_si128(_mm_and_si128(x1, low32), k5, 0x00));
    __m128i q = _mm_clmulepi64_si128(_mm_and_si128(x1, low32), poly, 0x10);
    q         = _mm_clmulepi64_si128(_mm_and_si128(q, low32), poly, 0x00);
    x1        = _mm_xor_si128(x1, q);
    return crc_tables((uint32_t)_mm_cvtsi128_si32(_mm_srli_si128(x1, 4)), p, n);
}

static bool cpu_multiplies_without_carries(void)
{
    static int known;
    if (!known) {
        unsigned a = 0, b = 0, c = 0, d = 0;
        known = __get_cpuid(1, &a, &b, &c, &d) && (c & 2u) ? 1 : -1;
    }
    return known > 0;
}
#endif

typedef uint32_t crc_fn(uint32_t c, const unsigned char *p, size_t n);

[[gnu::noinline]] static crc_fn *crc_here(void)
{
    static crc_fn *fn;
    if (!fn) {
#if defined(DF_CRC_ARM)
        fn = cpu_adds_three_ways()          ? crc_arm_pmull_eor3
             : cpu_multiplies_polynomials() ? crc_arm_pmull
                                            : crc_arm;
#elif defined(DF_CRC_CLMUL)
        fn = cpu_multiplies_without_carries() ? crc_clmul : crc_tables;
#else
        fn = crc_tables;
#endif
    }
    return fn;
}

uint32_t gzip_crc32(const void *data, size_t n)
{
    return gzip_crc32_more(0, data, n);
}

uint32_t gzip_crc32_more(uint32_t crc, const void *data, size_t n)
{
    return crc_here()(crc ^ 0xFFFFFFFFu, data, n) ^ 0xFFFFFFFFu;
}

bool gzip_crc32_by(const char *way, const void *data, size_t n, uint32_t *out)
{
    crc_fn *fn = strcmp(way, "tables") == 0 ? crc_tables : nullptr;
#if defined(DF_CRC_ARM)
    if (strcmp(way, "crc32") == 0)
        fn = crc_arm;
    if (strcmp(way, "pmull") == 0 && cpu_multiplies_polynomials())
        fn = crc_arm_pmull;
    if (strcmp(way, "pmull-eor3") == 0 && cpu_adds_three_ways())
        fn = crc_arm_pmull_eor3;
#endif
#if defined(DF_CRC_CLMUL)
    if (strcmp(way, "pclmulqdq") == 0 && cpu_multiplies_without_carries())
        fn = crc_clmul;
#endif
    if (!fn)
        return false;
    *out = fn(0xFFFFFFFFu, data, n) ^ 0xFFFFFFFFu;
    return true;
}

typedef struct {
    unsigned char *out;
    uint64_t       acc;
    unsigned       nbits;
} bitw;

static inline void bw_put(bitw *w, uint32_t v, unsigned n)
{
    w->acc |= (uint64_t)v << w->nbits;
    w->nbits += n;
    if (w->nbits >= 32) {
        w->out[0] = (unsigned char)w->acc;
        w->out[1] = (unsigned char)(w->acc >> 8);
        w->out[2] = (unsigned char)(w->acc >> 16);
        w->out[3] = (unsigned char)(w->acc >> 24);
        w->out += 4;
        w->acc >>= 32;
        w->nbits -= 32;
    }
}

static void bw_flush(bitw *w)
{
    while (w->nbits > 0) {
        *w->out++ = (unsigned char)w->acc;
        w->acc >>= 8;
        w->nbits = w->nbits > 8 ? w->nbits - 8 : 0;
    }
}

const uint16_t DEFLATE_LEN_BASE[29] = { 3,  4,  5,  6,  7,  8,  9,  10,  11,  13,
                                       15, 17, 19, 23, 27, 31, 35, 43,  51,  59,
                                       67, 83, 99, 115, 131, 163, 195, 227, 258 };
const uint8_t  DEFLATE_LEN_EXTRA[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                        2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
const uint16_t DEFLATE_DIST_BASE[30] = { 1,    2,    3,    4,    5,    7,     9,     13,
                                        17,   25,   33,   49,   65,   97,    129,   193,
                                        257,  385,  513,  769,  1025, 1537,  2049,  3073,
                                        4097, 6145, 8193, 12289, 16385, 24577 };
const uint8_t DEFLATE_DIST_EXTRA[30] = { 0, 0, 0,  0,  1,  1,  2,  2,  3,  3,
                                        4, 4, 5,  5,  6,  6,  7,  7,  8,  8,
                                        9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

static uint16_t g_lit[256];
static uint32_t g_len[DF_MAX_MATCH + 1];
static uint8_t  g_dist_slot_near[256];
static uint8_t  g_dist_slot_far[256];
static uint8_t  g_dist_code[30];
static uint32_t g_end_of_block;
static bool     g_tables_ready;

static uint16_t reverse_bits(uint16_t v, unsigned n)
{
    uint16_t r = 0;
    for (unsigned i = 0; i < n; i++) {
        r = (uint16_t)((r << 1) | (v & 1));
        v >>= 1;
    }
    return r;
}

static void tables_init(void)
{
    uint8_t bits[288];
    for (unsigned i = 0; i < 144; i++)
        bits[i] = 8;
    for (unsigned i = 144; i < 256; i++)
        bits[i] = 9;
    for (unsigned i = 256; i < 280; i++)
        bits[i] = 7;
    for (unsigned i = 280; i < 288; i++)
        bits[i] = 8;

    unsigned count[16] = { 0 };
    for (unsigned i = 0; i < 288; i++)
        count[bits[i]]++;

    uint16_t next[16] = { 0 };
    uint16_t code     = 0;
    for (unsigned b = 1; b < 16; b++) {
        code    = (uint16_t)((code + count[b - 1]) << 1);
        next[b] = code;
    }
    uint16_t codes[288];
    for (unsigned i = 0; i < 288; i++)
        codes[i] = reverse_bits(next[bits[i]]++, bits[i]);

    for (unsigned i = 0; i < 256; i++)
        g_lit[i] = (uint16_t)((unsigned)bits[i] << 12 | codes[i]);
    g_end_of_block = (uint32_t)bits[256] << 24 | codes[256];

    for (unsigned slot = 0; slot < 29; slot++) {
        unsigned last = slot == 28 ? DF_MAX_MATCH : DEFLATE_LEN_BASE[slot + 1] - 1u;
        if (slot == 27)
            last = DF_MAX_MATCH - 1;
        for (unsigned len = DEFLATE_LEN_BASE[slot]; len <= last; len++) {
            unsigned sym = 257 + slot;
            uint32_t v   = codes[sym] | (uint32_t)(len - DEFLATE_LEN_BASE[slot]) << bits[sym];
            g_len[len]   = (uint32_t)(bits[sym] + DEFLATE_LEN_EXTRA[slot]) << 24 | v;
        }
    }

    for (unsigned slot = 0; slot < 30; slot++) {
        g_dist_code[slot] = (uint8_t)reverse_bits((uint16_t)slot, 5);
        unsigned last     = slot == 29 ? 32768u : DEFLATE_DIST_BASE[slot + 1] - 1u;
        for (unsigned d = DEFLATE_DIST_BASE[slot]; d <= last; d++) {
            if (d <= 256)
                g_dist_slot_near[d - 1] = (uint8_t)slot;
            else
                g_dist_slot_far[(d - 1) >> 7] = (uint8_t)slot;
        }
    }

    g_tables_ready = true;
}

static inline void emit_literal(bitw *w, unsigned c)
{
    bw_put(w, g_lit[c] & 0xfffu, g_lit[c] >> 12);
}

static inline void emit_match(bitw *w, unsigned len, unsigned dist)
{
    uint32_t l     = g_len[len];
    unsigned lbits = l >> 24;
    unsigned slot  = dist <= 256 ? g_dist_slot_near[dist - 1] : g_dist_slot_far[(dist - 1) >> 7];
    uint32_t d     = g_dist_code[slot] | (uint32_t)(dist - DEFLATE_DIST_BASE[slot]) << 5;
    bw_put(w, (l & 0xffffffu) | d << lbits, lbits + 5u + DEFLATE_DIST_EXTRA[slot]);
}

struct gzip_ctx {
    uint16_t *head;
    uint16_t *prev;

    buf           *win;
    buf            own;
    size_t         taken;
    size_t         ran;
    size_t         pos, anchor;
    unsigned       rep;
    unsigned       shift;
    uint64_t       acc;
    unsigned       nbits;
    uint32_t       crc;
    uint64_t       total;
};

static constexpr uint16_t DF_NIL = 0xffff;
static_assert(DF_NIL >= DF_WINDOW, "DF_NIL has to be a value no position in the window takes");

static inline unsigned hash4(uint32_t v, unsigned shift)
{
    return (v * 2654435761u) >> shift;
}

static inline unsigned same_bytes(const unsigned char *a, const unsigned char *b, unsigned max)
{
    unsigned l = 0;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    while (l + 32 <= max) {
        uint64_t x0 = load_u64(a + l) ^ load_u64(b + l);
        uint64_t x1 = load_u64(a + l + 8) ^ load_u64(b + l + 8);
        uint64_t x2 = load_u64(a + l + 16) ^ load_u64(b + l + 16);
        uint64_t x3 = load_u64(a + l + 24) ^ load_u64(b + l + 24);
        if (x0 | x1 | x2 | x3) {
            if (x0)
                return l + ((unsigned)__builtin_ctzll(x0) >> 3);
            if (x1)
                return l + 8 + ((unsigned)__builtin_ctzll(x1) >> 3);
            if (x2)
                return l + 16 + ((unsigned)__builtin_ctzll(x2) >> 3);
            return l + 24 + ((unsigned)__builtin_ctzll(x3) >> 3);
        }
        l += 32;
    }
    while (l + 8 <= max) {
        uint64_t x = load_u64(a + l) ^ load_u64(b + l);
        if (x)
            return l + ((unsigned)__builtin_ctzll(x) >> 3);
        l += 8;
    }
#endif
    while (l < max && a[l] == b[l])
        l++;
    return l;
}

static inline void insert(uint16_t *head, uint16_t *prev, const unsigned char *at, size_t pos,
                          unsigned shift)
{
    unsigned h                  = hash4(load_u32(at), shift);
    prev[pos & (DF_WINDOW - 1)] = head[h];
    head[h]                     = (uint16_t)(pos & (DF_WINDOW - 1));
}

[[gnu::always_inline]] static inline void df_find(gzip_ctx *ctx, bitw *wp,
                                                  const unsigned char *win, size_t end,
                                                  size_t limit, unsigned shift)
{
#define AT(x) (win + (x))
    size_t    pos    = ctx->pos;
    size_t    anchor = ctx->anchor;
    unsigned  rep    = ctx->rep;
    uint16_t *head   = ctx->head;
    uint16_t *prev   = ctx->prev;
    bitw      lw     = *wp;
    bitw     *w      = &lw;

    while (pos + DF_MIN_MATCH <= end && pos < limit) {
        unsigned maxlen = end - pos > DF_MAX_MATCH ? DF_MAX_MATCH : (unsigned)(end - pos);
        uint32_t here   = load_u32(AT(pos));
        unsigned best = 0, best_dist = 0;

        if (rep && load_u32(AT(pos - rep)) == here) {
            best      = same_bytes(AT(pos), AT(pos - rep), maxlen);
            best_dist = rep;
        }

        unsigned h    = hash4(here, shift);
        uint16_t slot = head[h];
        if (best < maxlen) {
            unsigned last = 0;
            for (unsigned chain = 0; chain < DF_MAX_CHAIN && slot < DF_WINDOW; chain++) {
                unsigned dist = (((unsigned)pos - slot - 1u) & (DF_WINDOW - 1)) + 1u;
                if (dist <= last || dist > pos)
                    break;
                last                     = dist;
                const unsigned char *cand = AT(pos - dist);
                if (load_u32(cand) == here && cand[best] == AT(pos)[best]) {
                    unsigned l = same_bytes(AT(pos), cand, maxlen);
                    if (l > best) {
                        best      = l;
                        best_dist = dist;
                        if (best >= maxlen)
                            break;
                    }
                }
                slot = prev[slot];
            }
        }

        prev[pos & (DF_WINDOW - 1)] = head[h];
        head[h]                     = (uint16_t)(pos & (DF_WINDOW - 1));

        if (best < DF_MIN_MATCH) {
            pos++;
            continue;
        }

        size_t from = pos;
        unsigned len  = best;
        while (from > anchor && from > best_dist && len < DF_MAX_MATCH &&
               *AT(from - 1) == *AT(from - 1 - best_dist)) {
            from--;
            len++;
        }
        for (size_t i = anchor; i < from; i++)
            emit_literal(w, *AT(i));
        emit_match(w, len, best_dist);
        rep = best_dist;

        size_t mend = pos + best;
        size_t stop = mend + DF_MIN_MATCH <= end ? mend : end - DF_MIN_MATCH + 1;
        size_t k    = pos + 1;
        if (best >= DF_INSERT_LONG) {
            size_t lead = pos + 1 + DF_INSERT_EDGE;
            size_t tail = mend - DF_INSERT_EDGE;
            if (lead > stop)
                lead = stop;
            if (tail > stop)
                tail = stop;
            for (; k < lead; k++)
                insert(head, prev, AT(k), k, shift);
            for (; k < tail; k += DF_INSERT_STRIDE)
                insert(head, prev, AT(k), k, shift);
            k = tail;
        }
        for (; k < stop; k++)
            insert(head, prev, AT(k), k, shift);
        pos    = mend;
        anchor = mend;
    }
#undef AT
    ctx->pos    = pos;
    ctx->anchor = anchor;
    ctx->rep    = rep;
    *wp         = lw;
}

gzip_ctx *gzip_new(void)
{
    gzip_ctx *ctx = calloc(1, sizeof(*ctx));
    if (!ctx)
        return nullptr;
    ctx->win  = &ctx->own;
    ctx->head = malloc(DF_HASH_SIZE * sizeof(*ctx->head));
    ctx->prev = malloc(DF_WINDOW * sizeof(*ctx->prev));
    if (!ctx->head || !ctx->prev) {
        gzip_free(ctx);
        return nullptr;
    }
    return ctx;
}

static gzip_ctx *g_gzip_shared;

gzip_ctx *gzip_shared(void)
{
    if (!g_gzip_shared) {
        g_gzip_shared = gzip_new();
        if (g_gzip_shared)
            g_gzip_shared->win = stream_window();
    }
    return g_gzip_shared;
}

void gzip_shared_free(void)
{
    gzip_free(g_gzip_shared);
    g_gzip_shared = nullptr;
}

void gzip_free(gzip_ctx *ctx)
{
    if (!ctx)
        return;
    free(ctx->head);
    free(ctx->prev);
    buf_free(&ctx->own);
    free(ctx);
}

static constexpr size_t DF_STREAM_WIN = 4 * (size_t)DF_WINDOW;
static_assert(DF_STREAM_WIN <= STREAM_WINDOW_KEEP,
              "a window kept smaller than its working size is made again every stream");
static constexpr size_t DF_SLIDE_AT   = 3 * (size_t)DF_WINDOW;

static constexpr size_t DF_LOOKAHEAD = DF_MAX_MATCH;

static constexpr size_t DF_RUN_EVERY = (size_t)DF_WINDOW / 4;

static_assert(DF_SLIDE_AT + DF_LOOKAHEAD + 2 * DF_RUN_EVERY <= DF_STREAM_WIN,
              "a stream fed through gzip_stream_feed() has to stay inside its window");

int gzip_stream_begin(gzip_ctx *ctx, buf *out, size_t hint)
{
    if (!ctx)
        return -1;
    if (!g_tables_ready)
        tables_init();
    buf_reset(ctx->win);
    if (ctx->win->cap > STREAM_WINDOW_KEEP)
        buf_free(ctx->win);
    if (buf_reserve(ctx->win, DF_STREAM_WIN) != 0)
        return -1;
    static const unsigned char HDR[10] = { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff };
    if (buf_append(out, HDR, sizeof(HDR)) != 0)
        return -1;
    ctx->acc   = 1u | 1u << 1;
    ctx->nbits = 3;

    unsigned bits = DF_HASH_BITS_MIN;
    while (bits < DF_HASH_BITS && ((size_t)1 << bits) < hint)
        bits++;
    ctx->shift = 32u - bits;
    memset(ctx->head, 0xff, ((size_t)1 << bits) * sizeof(*ctx->head));

    ctx->taken = ctx->ran = 0;
    ctx->pos = ctx->anchor = 0;
    ctx->rep                = 0;
    ctx->crc                = 0xFFFFFFFFu;
    ctx->total              = 0;
    return 0;
}

buf *gzip_stream_room(gzip_ctx *ctx)
{
    return ctx->win;
}

static int stream_slide(gzip_ctx *ctx, buf *out)
{
    size_t keep = ctx->pos > DF_WINDOW ? (ctx->pos - DF_WINDOW) & ~((size_t)DF_WINDOW - 1) : 0;
    if (keep == 0)
        return 0;
    const unsigned char *win = (const unsigned char *)ctx->win->p;
    if (ctx->anchor < keep) {
        if (buf_reserve(out, (keep - ctx->anchor) * 9 / 8 + 32) != 0)
            return -1;
        bitw w = { .out = (unsigned char *)out->p + out->len, .acc = ctx->acc, .nbits = ctx->nbits };
        for (size_t i = ctx->anchor; i < keep; i++)
            emit_literal(&w, win[i]);
        ctx->anchor = keep;
        out->len    = (size_t)(w.out - (unsigned char *)out->p);
        ctx->acc    = w.acc;
        ctx->nbits  = w.nbits;
    }
    memmove(ctx->win->p, ctx->win->p + keep, ctx->win->len - keep);
    ctx->win->len -= keep;
    ctx->taken -= keep;
    ctx->ran -= keep;
    ctx->pos -= keep;
    ctx->anchor -= keep;
    return 0;
}

static int stream_run(gzip_ctx *ctx, buf *out, bool final)
{
    if (ctx->taken > ctx->ran) {
        ctx->crc = crc_here()(ctx->crc, (const unsigned char *)ctx->win->p + ctx->ran,
                              ctx->taken - ctx->ran);
        ctx->total += ctx->taken - ctx->ran;
        ctx->ran = ctx->taken;
    }
    const unsigned char *win   = (const unsigned char *)ctx->win->p;
    size_t               end   = ctx->ran;
    size_t               limit = final ? end : end > DF_LOOKAHEAD ? end - DF_LOOKAHEAD : 0;
    if (final || limit > ctx->pos) {
        if (buf_reserve(out, (end - ctx->anchor) * 9 / 8 + 32) != 0)
            return -1;
        bitw w = { .out = (unsigned char *)out->p + out->len, .acc = ctx->acc, .nbits = ctx->nbits };
        df_find(ctx, &w, win, end, limit, ctx->shift);
        if (final) {
            for (size_t i = ctx->anchor; i < end; i++)
                emit_literal(&w, win[i]);
            ctx->anchor = end;
        }
        out->len   = (size_t)(w.out - (unsigned char *)out->p);
        ctx->acc   = w.acc;
        ctx->nbits = w.nbits;
    }
    return !final && ctx->pos >= DF_SLIDE_AT ? stream_slide(ctx, out) : 0;
}

int gzip_stream_take(gzip_ctx *ctx, buf *out)
{
    ctx->taken = ctx->win->len;
    return ctx->taken - ctx->ran >= DF_RUN_EVERY ? stream_run(ctx, out, false) : 0;
}

int gzip_stream_feed(gzip_ctx *ctx, buf *out, const void *data, size_t n)
{
    const char *in = data;
    while (n > 0) {
        size_t piece = n < DF_RUN_EVERY ? n : DF_RUN_EVERY;
        if (buf_append(ctx->win, in, piece) != 0 || gzip_stream_take(ctx, out) != 0)
            return -1;
        in += piece;
        n -= piece;
    }
    return 0;
}

int gzip_stream_end(gzip_ctx *ctx, buf *out)
{
    ctx->taken = ctx->win->len;
    if (stream_run(ctx, out, true) != 0 || buf_reserve(out, 16) != 0)
        return -1;
    bitw w = { .out = (unsigned char *)out->p + out->len, .acc = ctx->acc, .nbits = ctx->nbits };
    bw_put(&w, g_end_of_block & 0xffffffu, g_end_of_block >> 24);
    bw_flush(&w);
    uint32_t crc   = ctx->crc ^ 0xFFFFFFFFu;
    uint32_t isize = (uint32_t)(ctx->total & 0xffffffffu);
    for (int i = 0; i < 4; i++)
        *w.out++ = (unsigned char)(crc >> (8 * i));
    for (int i = 0; i < 4; i++)
        *w.out++ = (unsigned char)(isize >> (8 * i));
    out->len = (size_t)(w.out - (unsigned char *)out->p);
    return 0;
}

size_t gzip_rest(gzip_ctx *ctx)
{
    if (!ctx)
        return 0;
    size_t held = ctx->win->cap;
    buf_free(ctx->win);
    return held;
}

size_t gzip_stream_slack(size_t n)
{
    size_t m = n < DF_STREAM_WIN ? n : DF_STREAM_WIN;
    return m * 9 / 8 + 32;
}
