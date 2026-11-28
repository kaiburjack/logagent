#include "aesgcm.h"

#include <string.h>

/* Defined either way, so that a test of one with #if cannot quietly take
 * the wrong branch for a name nobody defined. */
#if defined(__aarch64__)
#include <arm_neon.h>
#if defined(__linux__)
#include <sys/auxv.h>
#endif
#define AESGCM_ARM 1
#define AESGCM_X86 0
#elif defined(__x86_64__)
#include <cpuid.h>
#include <immintrin.h>
#define AESGCM_ARM 0
#define AESGCM_X86 1
#else
#define AESGCM_ARM 0
#define AESGCM_X86 0
#endif

/* How many records have been sealed here: what tells a test that the link
 * sent a record this way and not to the library, whose bytes are the same. */
static uint64_t g_sealed;

/* GCM, as NIST SP 800-38D has it, for a 96-bit nonce:
 *
 *   J0      = nonce || 0x00000001
 *   C       = P xor AES(J0 + 1), AES(J0 + 2), ...   the counter in the last
 *                                                    four bytes, big-endian
 *   S       = GHASH_H(A padded || C padded || len(A) || len(C)), H = AES(0)
 *   tag     = S xor AES(J0)
 *
 * GHASH is multiplication in GF(2^128) by H, and the field's bits run the
 * opposite way to a processor's: the first bit of a block is the lowest
 * coefficient. The arithmetic below follows Gueron and Kounavis, "Intel
 * Carry-Less Multiplication Instruction and its Usage for Computing the GCM
 * Mode" (Intel, rev. 2.02): each block's bytes are reversed, so that a
 * carry-less product of two of them is the field product shifted down by one
 * bit; the 256-bit product is shifted back up and reduced modulo
 * x^128 + x^7 + x^2 + x + 1 with shifts and exclusive ors. A product's
 * reduction distributes over addition, so four products are added first and
 * reduced once -- X = (X + C1)H^4 + C2 H^3 + C3 H^2 + C4 H -- which is the
 * other half of doing four blocks at a time.
 *
 * Constant time throughout: the instructions do the S-box and the
 * multiplications, nothing indexes a table by a secret, and no branch looks
 * at one. */

#if AESGCM_ARM || AESGCM_X86
/* The round keys and how many rounds: 10 for a 128-bit key, 14 for 256. */
enum { AESGCM_MAX_ROUND_KEYS = 15 };

/* FIPS-197's expansion, with SubWord done by the processor's AES round: a
 * word repeated across a state has every row constant, so ShiftRows leaves
 * it as it is and what comes out of one round with a zero key is the S-box
 * applied to each byte. The words are little-endian, as the key's bytes lie:
 * RotWord is a rotation right by eight, and Rcon goes into the low byte. */
static bool expand_key(const uint8_t *key, size_t key_len, uint32_t (*sub_word)(uint32_t),
                       uint8_t rk[AESGCM_MAX_ROUND_KEYS][16], int *rounds)
{
    static const uint8_t RCON[10] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36 };
    if (key_len != 16 && key_len != 32)
        return false;
    size_t   nk = key_len / 4;
    int      nr = nk == 4 ? 10 : 14;
    uint32_t w[4 * AESGCM_MAX_ROUND_KEYS];
    memcpy(w, key, key_len);
    for (size_t i = nk; i < 4 * (size_t)(nr + 1); i++) {
        uint32_t t = w[i - 1];
        if (i % nk == 0)
            t = sub_word((t >> 8) | (t << 24)) ^ RCON[i / nk - 1];
        else if (nk == 8 && i % nk == 4)
            t = sub_word(t);
        w[i] = w[i - nk] ^ t;
    }
    memcpy(rk, w, 16 * (size_t)(nr + 1));
    volatile uint32_t *wipe = w;
    for (size_t i = 0; i < _Countof(w); i++)
        wipe[i] = 0;
    *rounds = nr;
    return true;
}

static void wipe(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--)
        *v++ = 0;
}

/* The bit lengths of the additional data and the text, big-endian, as the
 * last block hashed. */
static void lengths_block(uint8_t out[16], size_t ad_len, size_t len)
{
    uint64_t a = (uint64_t)ad_len * 8, c = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) {
        out[i]     = (uint8_t)(a >> (56 - 8 * i));
        out[8 + i] = (uint8_t)(c >> (56 - 8 * i));
    }
}

#endif /* AESGCM_ARM || AESGCM_X86 */

/* ------------------------------------------------------------------ arm64 -- */

#if AESGCM_ARM
__attribute__((target("+aes"))) static uint32_t sub_word_arm(uint32_t w)
{
    uint8x16_t s = vaeseq_u8(vreinterpretq_u8_u32(vdupq_n_u32(w)), vdupq_n_u8(0));
    return vgetq_lane_u32(vreinterpretq_u32_u8(s), 0);
}

typedef struct {
    uint8x16_t rk[AESGCM_MAX_ROUND_KEYS];
    int        nr;
} arm_keys;

__attribute__((target("+aes"))) static inline uint8x16_t arm_block(const arm_keys *k,
                                                                   uint8x16_t s)
{
    for (int r = 0; r < k->nr - 1; r++)
        s = vaesmcq_u8(vaeseq_u8(s, k->rk[r]));
    return veorq_u8(vaeseq_u8(s, k->rk[k->nr - 1]), k->rk[k->nr]);
}

/* Four blocks, a round of each in turn: the rounds of one block wait on one
 * another, those of four do not. */
__attribute__((target("+aes"))) static inline void arm_block4(const arm_keys *k, uint8x16_t *s0,
                                                              uint8x16_t *s1, uint8x16_t *s2,
                                                              uint8x16_t *s3)
{
    uint8x16_t a = *s0, b = *s1, c = *s2, d = *s3;
    for (int r = 0; r < k->nr - 1; r++) {
        a = vaesmcq_u8(vaeseq_u8(a, k->rk[r]));
        b = vaesmcq_u8(vaeseq_u8(b, k->rk[r]));
        c = vaesmcq_u8(vaeseq_u8(c, k->rk[r]));
        d = vaesmcq_u8(vaeseq_u8(d, k->rk[r]));
    }
    uint8x16_t last = k->rk[k->nr], penult = k->rk[k->nr - 1];
    *s0 = veorq_u8(vaeseq_u8(a, penult), last);
    *s1 = veorq_u8(vaeseq_u8(b, penult), last);
    *s2 = veorq_u8(vaeseq_u8(c, penult), last);
    *s3 = veorq_u8(vaeseq_u8(d, penult), last);
}

static inline uint8x16_t arm_reverse(uint8x16_t x)
{
    x = vrev64q_u8(x);
    return vextq_u8(x, x, 8);
}

/* A carry-less 128 x 128 product, not reduced: low and high halves. */
typedef struct {
    uint64x2_t lo, hi;
} arm_wide;

__attribute__((target("+aes"))) static inline arm_wide arm_clmul(uint64x2_t a, uint64x2_t b)
{
    uint64x2_t t0 = vreinterpretq_u64_p128(
        vmull_p64((poly64_t)vgetq_lane_u64(a, 0), (poly64_t)vgetq_lane_u64(b, 0)));
    uint64x2_t t1 = vreinterpretq_u64_p128(
        vmull_p64((poly64_t)vgetq_lane_u64(a, 1), (poly64_t)vgetq_lane_u64(b, 1)));
    uint64x2_t m = veorq_u64(
        vreinterpretq_u64_p128(
            vmull_p64((poly64_t)vgetq_lane_u64(a, 0), (poly64_t)vgetq_lane_u64(b, 1))),
        vreinterpretq_u64_p128(
            vmull_p64((poly64_t)vgetq_lane_u64(a, 1), (poly64_t)vgetq_lane_u64(b, 0))));
    uint64x2_t z = vdupq_n_u64(0);
    return (arm_wide){ veorq_u64(t0, vextq_u64(z, m, 1)), veorq_u64(t1, vextq_u64(m, z, 1)) };
}

/* The register shifted by n bytes as one 128-bit value: up (PSLLDQ) and
 * down (PSRLDQ). */
#define ARM_UP(x, n)   vreinterpretq_u32_u8(vextq_u8(vdupq_n_u8(0), vreinterpretq_u8_u32(x), 16 - (n)))
#define ARM_DOWN(x, n) vreinterpretq_u32_u8(vextq_u8(vreinterpretq_u8_u32(x), vdupq_n_u8(0), (n)))

/* Shifted up a bit and reduced: the field product, in the reversed bytes. */
static inline uint64x2_t arm_reduce(arm_wide p)
{
    uint32x4_t t3 = vreinterpretq_u32_u64(p.lo), t6 = vreinterpretq_u32_u64(p.hi);
    uint32x4_t t7 = vshrq_n_u32(t3, 31), t8 = vshrq_n_u32(t6, 31);
    t3            = vshlq_n_u32(t3, 1);
    t6            = vshlq_n_u32(t6, 1);
    uint32x4_t t9 = ARM_DOWN(t7, 12);
    t8            = ARM_UP(t8, 4);
    t7            = ARM_UP(t7, 4);
    t3            = vorrq_u32(t3, t7);
    t6            = vorrq_u32(vorrq_u32(t6, t8), t9);

    t7 = veorq_u32(veorq_u32(vshlq_n_u32(t3, 31), vshlq_n_u32(t3, 30)), vshlq_n_u32(t3, 25));
    t8 = ARM_DOWN(t7, 4);
    t7 = ARM_UP(t7, 12);
    t3 = veorq_u32(t3, t7);
    uint32x4_t t2 = veorq_u32(veorq_u32(vshrq_n_u32(t3, 1), vshrq_n_u32(t3, 2)),
                              veorq_u32(vshrq_n_u32(t3, 7), t8));
    t3 = veorq_u32(t3, t2);
    return vreinterpretq_u64_u32(veorq_u32(t6, t3));
}
#undef ARM_UP
#undef ARM_DOWN

__attribute__((target("+aes"))) static inline uint64x2_t arm_mul(uint64x2_t a, uint64x2_t b)
{
    return arm_reduce(arm_clmul(a, b));
}

/* A block of the text or the additional data, hashed into x: reversed into
 * the multiplier's order and multiplied by H. */
__attribute__((target("+aes"))) static inline uint64x2_t arm_absorb(uint64x2_t x, uint8x16_t blk,
                                                                    uint64x2_t h)
{
    return arm_mul(veorq_u64(x, vreinterpretq_u64_u8(arm_reverse(blk))), h);
}

__attribute__((target("+aes"))) static inline uint8x16_t arm_counter(uint8x16_t j0, uint32_t n)
{
    return vreinterpretq_u8_u32(
        vsetq_lane_u32(__builtin_bswap32(n), vreinterpretq_u32_u8(j0), 3));
}

/* Hashes `n` bytes, the last block padded with zeros. */
__attribute__((target("+aes"))) static uint64x2_t arm_absorb_bytes(uint64x2_t x, const uint8_t *p,
                                                                   size_t n, uint64x2_t h)
{
    for (; n >= 16; n -= 16, p += 16)
        x = arm_absorb(x, vld1q_u8(p), h);
    if (n) {
        uint8_t last[16] = { 0 };
        memcpy(last, p, n);
        x = arm_absorb(x, vld1q_u8(last), h);
    }
    return x;
}

__attribute__((target("+aes"))) static void arm_seal(const uint8_t rk[][16], int nr,
                                                     const uint8_t nonce[12], const uint8_t *ad,
                                                     size_t ad_len, const uint8_t *in, size_t len,
                                                     uint8_t *out, uint8_t tag[16])
{
    arm_keys k;
    k.nr = nr;
    for (int r = 0; r < AESGCM_MAX_ROUND_KEYS; r++)
        k.rk[r] = vld1q_u8(rk[r]);

    uint64x2_t h  = vreinterpretq_u64_u8(arm_reverse(arm_block(&k, vdupq_n_u8(0))));
    uint64x2_t h2 = arm_mul(h, h), h3 = arm_mul(h2, h), h4 = arm_mul(h3, h);

    uint8_t j0b[16] = { 0 };
    memcpy(j0b, nonce, 12);
    j0b[15]         = 1;
    uint8x16_t j0   = vld1q_u8(j0b);
    uint8x16_t ej0  = arm_block(&k, j0);

    uint64x2_t x   = arm_absorb_bytes(vdupq_n_u64(0), ad, ad_len, h);
    uint32_t   ctr = 2;
    size_t     n   = len;

    for (; n >= 64; n -= 64, in += 64, out += 64, ctr += 4) {
        uint8x16_t s0 = arm_counter(j0, ctr), s1 = arm_counter(j0, ctr + 1),
                   s2 = arm_counter(j0, ctr + 2), s3 = arm_counter(j0, ctr + 3);
        arm_block4(&k, &s0, &s1, &s2, &s3);
        uint8x16_t c0 = veorq_u8(vld1q_u8(in), s0), c1 = veorq_u8(vld1q_u8(in + 16), s1),
                   c2 = veorq_u8(vld1q_u8(in + 32), s2), c3 = veorq_u8(vld1q_u8(in + 48), s3);
        vst1q_u8(out, c0);
        vst1q_u8(out + 16, c1);
        vst1q_u8(out + 32, c2);
        vst1q_u8(out + 48, c3);

        arm_wide p0 = arm_clmul(veorq_u64(x, vreinterpretq_u64_u8(arm_reverse(c0))), h4);
        arm_wide p1 = arm_clmul(vreinterpretq_u64_u8(arm_reverse(c1)), h3);
        arm_wide p2 = arm_clmul(vreinterpretq_u64_u8(arm_reverse(c2)), h2);
        arm_wide p3 = arm_clmul(vreinterpretq_u64_u8(arm_reverse(c3)), h);
        p0.lo = veorq_u64(veorq_u64(p0.lo, p1.lo), veorq_u64(p2.lo, p3.lo));
        p0.hi = veorq_u64(veorq_u64(p0.hi, p1.hi), veorq_u64(p2.hi, p3.hi));
        x     = arm_reduce(p0);
    }
    for (; n >= 16; n -= 16, in += 16, out += 16, ctr++) {
        uint8x16_t c = veorq_u8(vld1q_u8(in), arm_block(&k, arm_counter(j0, ctr)));
        vst1q_u8(out, c);
        x = arm_absorb(x, c, h);
    }
    if (n) {
        uint8_t ks[16] = { 0 }, last[16] = { 0 };
        vst1q_u8(ks, arm_block(&k, arm_counter(j0, ctr)));
        for (size_t i = 0; i < n; i++)
            last[i] = in[i] ^ ks[i];
        memcpy(out, last, n);
        x = arm_absorb(x, vld1q_u8(last), h);
        wipe(ks, sizeof(ks));
    }

    uint8_t lens[16];
    lengths_block(lens, ad_len, len);
    x = arm_absorb(x, vld1q_u8(lens), h);
    vst1q_u8(tag, veorq_u8(arm_reverse(vreinterpretq_u8_u64(x)), ej0));
    wipe(&k, sizeof(k));
}

/* AES and PMULL are in nearly every arm64 core and required of none, so they
 * are asked after: of the kernel on Linux, by the bits' numbers, which have
 * been those since the port; an Apple processor has both. */
static bool arm_can(void)
{
    static int known; /* 0 not asked yet, 1 it can, -1 it cannot */
    if (!known) {
#if defined(__linux__)
        unsigned long hw = getauxval(AT_HWCAP);
        known            = (hw & (1ul << 3)) && (hw & (1ul << 4)) ? 1 : -1;
#elif defined(__APPLE__)
        known = 1;
#else
        known = -1;
#endif
    }
    return known > 0;
}
#endif /* AESGCM_ARM */

/* ----------------------------------------------------------------- x86-64 -- */

#if AESGCM_X86
#define AESGCM_X86_TARGET __attribute__((target("aes,pclmul,ssse3,sse4.1")))

AESGCM_X86_TARGET static uint32_t sub_word_x86(uint32_t w)
{
    __m128i s = _mm_aesenclast_si128(_mm_set1_epi32((int)w), _mm_setzero_si128());
    return (uint32_t)_mm_cvtsi128_si32(s);
}

typedef struct {
    __m128i rk[AESGCM_MAX_ROUND_KEYS];
    int     nr;
} x86_keys;

AESGCM_X86_TARGET static inline __m128i x86_block(const x86_keys *k, __m128i s)
{
    s = _mm_xor_si128(s, k->rk[0]);
    for (int r = 1; r < k->nr; r++)
        s = _mm_aesenc_si128(s, k->rk[r]);
    return _mm_aesenclast_si128(s, k->rk[k->nr]);
}

AESGCM_X86_TARGET static inline void x86_block4(const x86_keys *k, __m128i *s0, __m128i *s1,
                                                __m128i *s2, __m128i *s3)
{
    __m128i a = _mm_xor_si128(*s0, k->rk[0]), b = _mm_xor_si128(*s1, k->rk[0]),
            c = _mm_xor_si128(*s2, k->rk[0]), d = _mm_xor_si128(*s3, k->rk[0]);
    for (int r = 1; r < k->nr; r++) {
        a = _mm_aesenc_si128(a, k->rk[r]);
        b = _mm_aesenc_si128(b, k->rk[r]);
        c = _mm_aesenc_si128(c, k->rk[r]);
        d = _mm_aesenc_si128(d, k->rk[r]);
    }
    *s0 = _mm_aesenclast_si128(a, k->rk[k->nr]);
    *s1 = _mm_aesenclast_si128(b, k->rk[k->nr]);
    *s2 = _mm_aesenclast_si128(c, k->rk[k->nr]);
    *s3 = _mm_aesenclast_si128(d, k->rk[k->nr]);
}

AESGCM_X86_TARGET static inline __m128i x86_reverse(__m128i x)
{
    return _mm_shuffle_epi8(x, _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15));
}

typedef struct {
    __m128i lo, hi;
} x86_wide;

AESGCM_X86_TARGET static inline x86_wide x86_clmul(__m128i a, __m128i b)
{
    __m128i t3 = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i t6 = _mm_clmulepi64_si128(a, b, 0x11);
    __m128i m  = _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x10), _mm_clmulepi64_si128(a, b, 0x01));
    return (x86_wide){ _mm_xor_si128(t3, _mm_slli_si128(m, 8)),
                       _mm_xor_si128(t6, _mm_srli_si128(m, 8)) };
}

AESGCM_X86_TARGET static inline __m128i x86_reduce(x86_wide p)
{
    __m128i t3 = p.lo, t6 = p.hi;
    __m128i t7 = _mm_srli_epi32(t3, 31), t8 = _mm_srli_epi32(t6, 31);
    t3         = _mm_slli_epi32(t3, 1);
    t6         = _mm_slli_epi32(t6, 1);
    __m128i t9 = _mm_srli_si128(t7, 12);
    t8         = _mm_slli_si128(t8, 4);
    t7         = _mm_slli_si128(t7, 4);
    t3         = _mm_or_si128(t3, t7);
    t6         = _mm_or_si128(_mm_or_si128(t6, t8), t9);

    t7 = _mm_xor_si128(_mm_xor_si128(_mm_slli_epi32(t3, 31), _mm_slli_epi32(t3, 30)),
                       _mm_slli_epi32(t3, 25));
    t8 = _mm_srli_si128(t7, 4);
    t7 = _mm_slli_si128(t7, 12);
    t3 = _mm_xor_si128(t3, t7);
    __m128i t2 = _mm_xor_si128(_mm_xor_si128(_mm_srli_epi32(t3, 1), _mm_srli_epi32(t3, 2)),
                               _mm_xor_si128(_mm_srli_epi32(t3, 7), t8));
    t3 = _mm_xor_si128(t3, t2);
    return _mm_xor_si128(t6, t3);
}

AESGCM_X86_TARGET static inline __m128i x86_mul(__m128i a, __m128i b)
{
    return x86_reduce(x86_clmul(a, b));
}

AESGCM_X86_TARGET static inline __m128i x86_absorb(__m128i x, __m128i blk, __m128i h)
{
    return x86_mul(_mm_xor_si128(x, x86_reverse(blk)), h);
}

AESGCM_X86_TARGET static inline __m128i x86_counter(__m128i j0, uint32_t n)
{
    return _mm_insert_epi32(j0, (int)__builtin_bswap32(n), 3);
}

AESGCM_X86_TARGET static __m128i x86_absorb_bytes(__m128i x, const uint8_t *p, size_t n,
                                                  __m128i h)
{
    for (; n >= 16; n -= 16, p += 16)
        x = x86_absorb(x, _mm_loadu_si128((const __m128i *)(const void *)p), h);
    if (n) {
        uint8_t last[16] = { 0 };
        memcpy(last, p, n);
        x = x86_absorb(x, _mm_loadu_si128((const __m128i *)(const void *)last), h);
    }
    return x;
}

#define X86_LOAD(p)     _mm_loadu_si128((const __m128i *)(const void *)(p))
#define X86_STORE(p, v) _mm_storeu_si128((__m128i *)(void *)(p), (v))

AESGCM_X86_TARGET static void
x86_seal(const uint8_t rk[][16], int nr, const uint8_t nonce[12], const uint8_t *ad,
         size_t ad_len, const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16])
{
    x86_keys k;
    k.nr = nr;
    for (int r = 0; r < AESGCM_MAX_ROUND_KEYS; r++)
        k.rk[r] = X86_LOAD(rk[r]);

    __m128i h  = x86_reverse(x86_block(&k, _mm_setzero_si128()));
    __m128i h2 = x86_mul(h, h), h3 = x86_mul(h2, h), h4 = x86_mul(h3, h);

    uint8_t j0b[16] = { 0 };
    memcpy(j0b, nonce, 12);
    j0b[15]     = 1;
    __m128i j0  = X86_LOAD(j0b);
    __m128i ej0 = x86_block(&k, j0);

    __m128i  x   = x86_absorb_bytes(_mm_setzero_si128(), ad, ad_len, h);
    uint32_t ctr = 2;
    size_t   n   = len;

    for (; n >= 64; n -= 64, in += 64, out += 64, ctr += 4) {
        __m128i s0 = x86_counter(j0, ctr), s1 = x86_counter(j0, ctr + 1),
                s2 = x86_counter(j0, ctr + 2), s3 = x86_counter(j0, ctr + 3);
        x86_block4(&k, &s0, &s1, &s2, &s3);
        __m128i c0 = _mm_xor_si128(X86_LOAD(in), s0), c1 = _mm_xor_si128(X86_LOAD(in + 16), s1),
                c2 = _mm_xor_si128(X86_LOAD(in + 32), s2),
                c3 = _mm_xor_si128(X86_LOAD(in + 48), s3);
        X86_STORE(out, c0);
        X86_STORE(out + 16, c1);
        X86_STORE(out + 32, c2);
        X86_STORE(out + 48, c3);

        x86_wide p0 = x86_clmul(_mm_xor_si128(x, x86_reverse(c0)), h4);
        x86_wide p1 = x86_clmul(x86_reverse(c1), h3);
        x86_wide p2 = x86_clmul(x86_reverse(c2), h2);
        x86_wide p3 = x86_clmul(x86_reverse(c3), h);
        p0.lo = _mm_xor_si128(_mm_xor_si128(p0.lo, p1.lo), _mm_xor_si128(p2.lo, p3.lo));
        p0.hi = _mm_xor_si128(_mm_xor_si128(p0.hi, p1.hi), _mm_xor_si128(p2.hi, p3.hi));
        x     = x86_reduce(p0);
    }
    for (; n >= 16; n -= 16, in += 16, out += 16, ctr++) {
        __m128i c = _mm_xor_si128(X86_LOAD(in), x86_block(&k, x86_counter(j0, ctr)));
        X86_STORE(out, c);
        x = x86_absorb(x, c, h);
    }
    if (n) {
        uint8_t ks[16] = { 0 }, last[16] = { 0 };
        X86_STORE(ks, x86_block(&k, x86_counter(j0, ctr)));
        for (size_t i = 0; i < n; i++)
            last[i] = in[i] ^ ks[i];
        memcpy(out, last, n);
        x = x86_absorb(x, X86_LOAD(last), h);
        wipe(ks, sizeof(ks));
    }

    uint8_t lens[16];
    lengths_block(lens, ad_len, len);
    x = x86_absorb(x, X86_LOAD(lens), h);
    X86_STORE(tag, _mm_xor_si128(x86_reverse(x), ej0));
    wipe(&k, sizeof(k));
}
#undef X86_LOAD
#undef X86_STORE

/* Leaf 1, ECX: bit 25 AES-NI, bit 1 PCLMULQDQ, bit 9 SSSE3, bit 19 SSE4.1 --
 * all of them in every x86-64 processor sold in the last ten years, and
 * asked after once. */
static bool x86_can(void)
{
    static int known; /* 0 not asked yet, 1 it can, -1 it cannot */
    if (!known) {
        unsigned a = 0, b = 0, c = 0, d = 0;
        unsigned want = (1u << 25) | (1u << 1) | (1u << 9) | (1u << 19);
        known         = __get_cpuid(1, &a, &b, &c, &d) && (c & want) == want ? 1 : -1;
    }
    return known > 0;
}
#endif /* AESGCM_X86 */

/* -------------------------------------------------------------------- api -- */

bool aesgcm_seal(const uint8_t *key, size_t key_len, const uint8_t nonce[12], const uint8_t *ad,
                 size_t ad_len, const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16])
{
#if AESGCM_ARM || AESGCM_X86
    /* Every slot written, the ones past the last round key as zeros: the
     * sealers load all of them. */
    uint8_t rk[AESGCM_MAX_ROUND_KEYS][16] = { { 0 } };
    int     nr = 0;
#if AESGCM_ARM
    bool ok = arm_can() && expand_key(key, key_len, sub_word_arm, rk, &nr);
    if (ok)
        arm_seal(rk, nr, nonce, ad, ad_len, in, len, out, tag);
#else
    bool ok = x86_can() && expand_key(key, key_len, sub_word_x86, rk, &nr);
    if (ok)
        x86_seal(rk, nr, nonce, ad, ad_len, in, len, out, tag);
#endif
    wipe(rk, sizeof(rk));
    g_sealed += ok;
    return ok;
#else
    (void)key;
    (void)key_len;
    (void)nonce;
    (void)ad;
    (void)ad_len;
    (void)in;
    (void)len;
    (void)out;
    (void)tag;
    return false;
#endif
}

uint64_t aesgcm_sealed(void)
{
    return g_sealed;
}

const char *aesgcm_method(void)
{
#if AESGCM_ARM
    return arm_can() ? "aese+pmull" : "none";
#elif AESGCM_X86
    return x86_can() ? "aesni+pclmulqdq" : "none";
#else
    return "none";
#endif
}
