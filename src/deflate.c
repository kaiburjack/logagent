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

/* The window DEFLATE allows, and the match lengths it can name. A distance is
 * at most 32768 back and a match at most 258 long, both from RFC 1951.
 *
 * What is being compressed is a request body: a thousand records, each the
 * same keys and much the same values as the one before it, a few hundred
 * bytes apart. Every choice below was made on such bodies -- the ones the
 * Elasticsearch and OTLP sinks send, kept from a drill and from this
 * cluster's own logs (KEEP= in scripts/gcp-stub.py; tests/bench/bench_gzip.c
 * takes them as arguments) -- by two numbers that pull against each other:
 * the bytes that come out, and the instructions it takes.
 *
 * The tunables are #ifndef so that `make bench-gzip` can be rebuilt over them
 * without editing anything. That is also why they, alone in this file, are
 * macros rather than constexpr: a -D on the command line can override a macro
 * and cannot touch an object. */
#ifndef DF_WINDOW
#define DF_WINDOW 32768u
#endif
/* Checked rather than trusted: positions are masked with DF_WINDOW - 1, which
 * is only the window's low bits if the window is a power of two, and DEFLATE
 * itself has no way to name a distance beyond 32 KB. */
static_assert((DF_WINDOW & (DF_WINDOW - 1u)) == 0u && DF_WINDOW <= 32768u,
              "DF_WINDOW must be a power of two and at most 32 KB");

/* The shortest match that is looked for, and the width of what is hashed.
 * DEFLATE can name a match of three, and at these codes one is worth little:
 * a length and a distance are twelve bits at the least and twenty-five at the
 * most, against the twenty-four to twenty-seven of three literals. Four is
 * what one load compares, and what keeps a chain to the positions worth
 * looking at: with three bytes hashed a chain is mostly positions that agree
 * in three bytes and nothing more, and walking sixty-four of them at every
 * byte that is not part of a match was most of what this file did. On a real
 * body the difference in size is under one per cent. */
static constexpr unsigned DF_MIN_MATCH = 4u;
static constexpr unsigned DF_MAX_MATCH = 258u;

/* Fifteen bits of hash: a head for every position of the window, of which a
 * call clears and uses as many as its input has bytes, and never fewer than
 * DF_HASH_BITS_MIN's worth.
 *
 * On the bodies a drill sends, thirteen bits compress the same and cost the
 * same. On bodies made of a cluster's own logs -- a dozen workloads' records
 * one after another -- two chain steps in three at thirteen bits went to
 * positions that shared the hash and nothing else: fifteen bits are 7% off
 * the whole encoder on such an Elasticsearch body and 12% on an OTLP one, at
 * the same size. */
#ifndef DF_HASH_BITS
#define DF_HASH_BITS 15u
#endif
static constexpr unsigned DF_HASH_BITS_MIN = 10u;
static constexpr unsigned DF_HASH_SIZE     = 1u << DF_HASH_BITS;
static_assert(DF_HASH_BITS >= DF_HASH_BITS_MIN && DF_HASH_BITS <= 16u,
              "the hash is between a thousand heads and a head for every value of a slot");

/* How far down a chain to look. The most recent position is the same place
 * in the record before, but it is not always the first in the chain: a key
 * that occurs several times in one record puts those occurrences in front of
 * it. On this cluster's own Elasticsearch and OTLP bodies, four steps are
 * 1.5% less work than eight and 4% larger -- 8% on OTLP, whose records carry
 * the same attribute keys at several places -- and sixteen are 7.5% more
 * work for 3.4% smaller, nearly all of it OTLP's. A drill's mixed bodies
 * flatter the shorter chain: 14% less work there, for 2% larger.
 *
 * There is no length at which the looking stops early. A match of sixty-four
 * is not good enough when one of two hundred and fifty-eight is a chain step
 * away, which in a body of records it usually is: stopping at sixty-four, or
 * at twice that, makes an Elasticsearch body twelve per cent larger. */
#ifndef DF_MAX_CHAIN
#define DF_MAX_CHAIN 8u
#endif

/* Which of the positions a match covers go into the chains. All of them, for
 * a match shorter than DF_INSERT_LONG. For a longer one: its first
 * DF_INSERT_EDGE, its last DF_INSERT_EDGE, and every DF_INSERT_STRIDE-th in
 * between.
 *
 * A position is put in so that a later match can be found there. In a body of
 * records the later match nearly always begins where this one did or where it
 * ended -- the next record has the same shape -- and one that begins
 * somewhere inside is found at the next position that is in, at most a stride
 * further on, and begun from where it really begins: see the main loop.
 * Putting every position in is a hash and two stores a byte: on this
 * cluster's own bodies it takes 3.7 times as long as these values, for the
 * same size to a tenth of a per cent.
 *
 * The neighbours, each measured against these on the same bodies: a stride of
 * sixteen is 11% more work for 0.4% smaller, and one of sixty-four is 5% less
 * for 0.3% larger; edges of eight are 17% more work for nothing smaller, edges
 * of two 8% less and 0.7% larger -- 1.3% on OTLP. */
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

static inline uint32_t load32(const unsigned char *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint64_t load64(const unsigned char *p)
{
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

/* ------------------------------------------------------------------ crc -- */

/* CRC-32 as gzip has it, by whichever of four ways the processor allows.
 * It is over every byte of every body, so after the search has been made
 * cheap it is what is left: from tables it was nearly half of this file's
 * work.
 *
 * From tables, eight bytes a step: eight tables, each the first one's entries
 * carried a byte further through the register, so that a word of input is
 * eight lookups and no loop. This is the way that runs anywhere, and the one
 * the other two are held to by the tests. */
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

/* The register carried over `n` more bytes. The register, not the checksum:
 * what goes in and comes out is not inverted, so that a body can be taken in
 * two parts by two ways. */
static uint32_t crc_tables(uint32_t c, const unsigned char *p, size_t n)
{
    if (!g_crc_ready)
        crc_init();
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    for (; n >= 8; n -= 8, p += 8) {
        uint64_t w = load64(p) ^ c;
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

uint32_t gzip_crc32_tables(const void *data, size_t n)
{
    return crc_tables(0xFFFFFFFFu, data, n) ^ 0xFFFFFFFFu;
}

#if defined(__aarch64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define DF_CRC_ARM 1
/* On arm64, by the instruction for it: one a word, four words a step. The
 * instruction is the CRC32 extension, which every core since ARMv8.1 has and
 * which is assumed here rather than asked after -- an arm64 without it does
 * not run this. Only the function is compiled for the extension, so nothing
 * else in the program comes to depend on it. */
__attribute__((target("+crc"))) static uint32_t crc_arm(uint32_t c, const unsigned char *p,
                                                        size_t n)
{
    for (; n >= 32; n -= 32, p += 32) {
        c = __crc32d(c, load64(p));
        c = __crc32d(c, load64(p + 8));
        c = __crc32d(c, load64(p + 16));
        c = __crc32d(c, load64(p + 24));
    }
    for (; n >= 8; n -= 8, p += 8)
        c = __crc32d(c, load64(p));
    for (size_t i = 0; i < n; i++)
        c = __crc32b(c, p[i]);
    return c;
}

/* The same by polynomial multiplication, where the processor has PMULL --
 * the arrangement of crc_clmul() below, which says how it works, with the
 * same constants.
 *
 * Not for fewer instructions: for instructions that do not wait for one
 * another. A CRC instruction takes the register the one before it left, so
 * a body is one chain as long as itself, a word every three cycles however
 * wide the processor. A lane is a chain too -- a fold is two multiplications
 * and the additions behind them, five to seven cycles -- so the lanes are as
 * many as it takes for the processor's width, and not their latency, to be
 * what bounds the step: eight, a hundred and twenty-eight bytes. On an M4
 * that is 67 GB/s, against 34 for four lanes; and 83 when a fold's two
 * additions are one three-way EOR3, which the SHA3 extension has and which
 * the kernel reports (an Apple processor has it). A body of records
 * compresses at five to six gigabytes a second, so at four lanes the
 * checksum was a fifth of what gzip took.
 *
 * What the lanes fold down to is sixteen bytes that have the checksum of
 * everything before them, and the CRC instruction finishes those and
 * whatever of the body is left. `n` is at least 128.
 *
 * The constants, each a power of x mod P as crc_clmul() describes them,
 * name how far a fold moves a lane: 1024 bits in the loop, 512 to bring
 * eight lanes to four, 128 to bring four to one. */
#define DF_PMULL_LO(x, k) vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64((x), 0), (k)))
#define DF_PMULL_HI(x, k) vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64((x), 1), (k)))
#define DF_FOLD_EOR(x, k_lo, k_hi, next)                                                          \
    veorq_u64(veorq_u64(DF_PMULL_LO(x, k_lo), DF_PMULL_HI(x, k_hi)), (next))
#define DF_FOLD_EOR3(x, k_lo, k_hi, next)                                                         \
    veor3q_u64(DF_PMULL_LO(x, k_lo), DF_PMULL_HI(x, k_hi), (next))
#define DF_LOAD(at) vreinterpretq_u64_u8(vld1q_u8(at))
#define DF_CRC_PMULL(FOLD)                                                                        \
    const poly64_t k1024_lo = 0x01e88ef372, k1024_hi = 0x014a7fe880; /* x^1056, x^992 */          \
    const poly64_t k512_lo = 0x0154442bd4, k512_hi = 0x01c6e41596;   /* x^544, x^480 */           \
    const poly64_t k128_lo = 0x01751997d0, k128_hi = 0x00ccaa009e;   /* x^160, x^96 */            \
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

/* PMULL is in nearly every arm64 core and required of none, so it is asked
 * after, and so is SHA3, which Neoverse N1 for one lacks: of the kernel on
 * Linux, by the bits' numbers, which have been those since the port; an
 * Apple processor has both. */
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
/* On x86-64 the instruction called crc32 is for another polynomial, and
 * gzip's is computed by multiplying without carries instead (Gopal and
 * others, "Fast CRC Computation for Generic Polynomials Using PCLMULQDQ
 * Instruction", Intel 2009; this is the arrangement zlib's forks use).
 *
 * The register is eight lanes of 128 bits. A step takes a hundred and
 * twenty-eight bytes: each lane is multiplied by x^1056 and x^992 mod P --
 * which is what moving it 1024 bits further along the message does to it --
 * and the next sixteen bytes are added. At the end the eight lanes are
 * folded into four by 512 bits and those into one, 128 bits at a time, the
 * one into 64 bits, and those reduced to 32 by Barrett's method, which is two
 * more multiplications, by P's inverse and by P. Eight lanes rather than
 * four because a lane is a chain of a multiplication and two additions,
 * about nine cycles where the multiplier takes one product a cycle: four
 * lanes leave it idle part of the time, eight do not.
 *
 * The constants are those powers of x mod P, bit-reflected like everything
 * else in this checksum and shifted up one, since a carry-less product of two
 * reflected values comes out one bit low. They can be had from the
 * polynomial in a dozen lines, and the tests hold what this computes to the
 * tables at every length and alignment.
 *
 * `n` is at least 128 and a multiple of 16; the caller takes the rest from
 * the tables. PCLMULQDQ is in every x86-64 processor since 2010 and is asked
 * for once; only this function is compiled for it. */
__attribute__((target("pclmul"))) static uint32_t crc_clmul(uint32_t c, const unsigned char *p,
                                                            size_t n)
{
    const __m128i k1024 = _mm_set_epi64x(0x014a7fe880, 0x01e88ef372); /* x^992, x^1056 */
    const __m128i k512  = _mm_set_epi64x(0x01c6e41596, 0x0154442bd4); /* x^480, x^544 */
    const __m128i k128  = _mm_set_epi64x(0x00ccaa009e, 0x01751997d0); /* x^96, x^160 */
    const __m128i k5    = _mm_set_epi64x(0, 0x0163cd6124);            /* x^64 */
    const __m128i poly  = _mm_set_epi64x(0x01f7011641, 0x01db710641); /* 1/P, P */
    const __m128i low32 = _mm_set_epi32(0, -1, 0, -1);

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

    /* 128 bits to 64, and 64 to 32 with the bits to reduce below them. */
    x1 = _mm_xor_si128(_mm_srli_si128(x1, 8), _mm_clmulepi64_si128(x1, k128, 0x10));
    x1 = _mm_xor_si128(_mm_srli_si128(x1, 4),
                       _mm_clmulepi64_si128(_mm_and_si128(x1, low32), k5, 0x00));
    /* Barrett: the quotient by P, times P, taken away. */
    __m128i q = _mm_clmulepi64_si128(_mm_and_si128(x1, low32), poly, 0x10);
    q         = _mm_clmulepi64_si128(_mm_and_si128(q, low32), poly, 0x00);
    x1        = _mm_xor_si128(x1, q);
    return (uint32_t)_mm_cvtsi128_si32(_mm_srli_si128(x1, 4));
}

static bool cpu_multiplies_without_carries(void)
{
    static int known; /* 0 not asked yet, 1 it does, -1 it does not */
    if (!known) {
        unsigned a = 0, b = 0, c = 0, d = 0;
        /* Leaf 1, ECX bit 1: PCLMULQDQ. */
        known = __get_cpuid(1, &a, &b, &c, &d) && (c & 2u) ? 1 : -1;
    }
    return known > 0;
}
#endif

/* The ways there are, by the names gzip_crc32_method() gives them. Each is
 * the register carried over the bytes, with the inversions left to the
 * caller; false is a way this machine or this build does not have. */
/* Each way as one signature, so that a way is chosen once and called through
 * a pointer after: the choice is string compares and a look at the processor,
 * which over a stream fed a document at a time would be paid per document. */
typedef uint32_t crc_fn(uint32_t c, const unsigned char *p, size_t n);

#if defined(DF_CRC_ARM)
__attribute__((target("+crc+aes"))) static uint32_t crc_arm_pmull_any(uint32_t c,
                                                                     const unsigned char *p,
                                                                     size_t n)
{
    return n < 128 ? crc_arm(c, p, n) : crc_arm_pmull(c, p, n);
}

__attribute__((target("+crc+aes+sha3"))) static uint32_t crc_arm_pmull_eor3_any(uint32_t c,
                                                                               const unsigned char *p,
                                                                               size_t n)
{
    return n < 128 ? crc_arm(c, p, n) : crc_arm_pmull_eor3(c, p, n);
}
#endif

#if defined(DF_CRC_CLMUL)
static uint32_t crc_clmul_any(uint32_t c, const unsigned char *p, size_t n)
{
    if (n >= 128) {
        size_t whole = n & ~(size_t)15;
        c            = crc_clmul(c, p, whole);
        p += whole;
        n -= whole;
    }
    return crc_tables(c, p, n);
}
#endif

/* The way named, or nothing when this machine or this build cannot go it. */
static crc_fn *crc_for(const char *way)
{
    if (strcmp(way, "tables") == 0)
        return crc_tables;
#if defined(DF_CRC_ARM)
    if (strcmp(way, "crc32") == 0)
        return crc_arm;
    if (strcmp(way, "pmull") == 0)
        return cpu_multiplies_polynomials() ? crc_arm_pmull_any : nullptr;
    if (strcmp(way, "pmull-eor3") == 0)
        return cpu_multiplies_polynomials() && cpu_adds_three_ways() ? crc_arm_pmull_eor3_any
                                                                     : nullptr;
#endif
#if defined(DF_CRC_CLMUL)
    if (strcmp(way, "pclmulqdq") == 0)
        return cpu_multiplies_without_carries() ? crc_clmul_any : nullptr;
#endif
    return nullptr;
}

/* This machine's way, chosen once. gzip_crc32_method() names only a way the
 * machine has, but the tables are what every machine has, and what a way that
 * turned out not to be there falls back on rather than a call through
 * nothing. */
static crc_fn *crc_here(void)
{
    static crc_fn *fn;
    if (!fn) {
        crc_fn *way = crc_for(gzip_crc32_method());
        fn          = way ? way : crc_tables;
    }
    return fn;
}

const char *gzip_crc32_method(void)
{
#if defined(DF_CRC_ARM)
    if (cpu_adds_three_ways())
        return "pmull-eor3";
    return cpu_multiplies_polynomials() ? "pmull" : "crc32";
#else
#if defined(DF_CRC_CLMUL)
    if (cpu_multiplies_without_carries())
        return "pclmulqdq";
#endif
    return "tables";
#endif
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
    crc_fn *fn = crc_for(way);
    if (!fn)
        return false;
    *out = fn(0xFFFFFFFFu, data, n) ^ 0xFFFFFFFFu;
    return true;
}

/* ----------------------------------------------------------- bit writer -- */

/* DEFLATE packs bits from the least significant end of each byte, so a value
 * of n bits is shifted in above whatever is already waiting. Huffman codes are
 * the exception the RFC calls out -- they are stored most significant bit
 * first -- and are reversed once when the code tables are built rather than
 * once per symbol here.
 *
 * The bits go into a word and leave it four bytes at a time, straight into
 * memory the caller reserved for the worst case before the first of them: a
 * symbol is a shift, an or and a compare, and nothing here can fail. No more
 * than thirty-one bits are put at once, which with fewer than thirty-two
 * waiting always fits. */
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

/* --------------------------------------------------------- fixed tables -- */

/* The length and distance alphabets, from RFC 1951 section 3.2.5. */
static const uint16_t LEN_BASE[29] = { 3,  4,  5,  6,  7,  8,  9,  10,  11,  13,
                                       15, 17, 19, 23, 27, 31, 35, 43,  51,  59,
                                       67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const uint8_t  LEN_EXTRA[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                        2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const uint16_t DIST_BASE[30] = { 1,    2,    3,    4,    5,    7,     9,     13,
                                        17,   25,   33,   49,   65,   97,    129,   193,
                                        257,  385,  513,  769,  1025, 1537,  2049,  3073,
                                        4097, 6145, 8193, 12289, 16385, 24577 };
static const uint8_t DIST_EXTRA[30] = { 0, 0, 0,  0,  1,  1,  2,  2,  3,  3,
                                        4, 4, 5,  5,  6,  6,  7,  7,  8,  8,
                                        9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

/* What a fixed block writes for each thing it can say, ready to be shifted
 * in: the bits, and above them how many there are.
 *
 * A literal is its code. A length is its code with its extra bits above it,
 * one entry for every length there is, so that a match costs no search for
 * the slot its length falls in. A distance is found by slot -- from the
 * distance itself up to 256, and from its top bits beyond, where a slot is at
 * least 128 wide -- and is the slot's five-bit code with the extra bits above.
 *
 * Built rather than written out: the RFC gives the code *lengths* and says the
 * codes follow from them by the canonical rule, so deriving them here is the
 * same statement with no second copy to get wrong. */
static uint16_t g_lit[256];              /* bits << 12 | code */
static uint32_t g_len[DF_MAX_MATCH + 1]; /* bits << 24 | code and extra */
static uint8_t  g_dist_slot_near[256];   /* by distance - 1 */
static uint8_t  g_dist_slot_far[256];    /* by (distance - 1) >> 7 */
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
    /* RFC 1951 section 3.2.6, verbatim as lengths. */
    uint8_t bits[288];
    for (unsigned i = 0; i < 144; i++)
        bits[i] = 8;
    for (unsigned i = 144; i < 256; i++)
        bits[i] = 9;
    for (unsigned i = 256; i < 280; i++)
        bits[i] = 7;
    for (unsigned i = 280; i < 288; i++)
        bits[i] = 8;

    /* The canonical assignment: count the lengths, give each length a starting
     * code one past the end of the shorter ones, hand them out in order. */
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
        unsigned last = slot == 28 ? DF_MAX_MATCH : LEN_BASE[slot + 1] - 1u;
        /* The last slot is a length on its own, 258, and the one before it
         * stops a length short of it. */
        if (slot == 27)
            last = DF_MAX_MATCH - 1;
        for (unsigned len = LEN_BASE[slot]; len <= last; len++) {
            unsigned sym = 257 + slot;
            uint32_t v   = codes[sym] | (uint32_t)(len - LEN_BASE[slot]) << bits[sym];
            g_len[len]   = (uint32_t)(bits[sym] + LEN_EXTRA[slot]) << 24 | v;
        }
    }

    /* Distances are a flat five-bit code, 0 through 29. */
    for (unsigned slot = 0; slot < 30; slot++) {
        g_dist_code[slot] = (uint8_t)reverse_bits((uint16_t)slot, 5);
        unsigned last     = slot == 29 ? 32768u : DIST_BASE[slot + 1] - 1u;
        for (unsigned d = DIST_BASE[slot]; d <= last; d++) {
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

/* A length and its distance, in one go: thirteen bits at the most and
 * eighteen. */
static inline void emit_match(bitw *w, unsigned len, unsigned dist)
{
    uint32_t l     = g_len[len];
    unsigned lbits = l >> 24;
    unsigned slot  = dist <= 256 ? g_dist_slot_near[dist - 1] : g_dist_slot_far[(dist - 1) >> 7];
    uint32_t d     = g_dist_code[slot] | (uint32_t)(dist - DIST_BASE[slot]) << 5;
    bw_put(w, (l & 0xffffffu) | d << lbits, lbits + 5u + DIST_EXTRA[slot]);
}

/* ------------------------------------------------------- the match finder -- */

/* head maps a hash to the most recent windowed position carrying it; prev
 * threads each hash's positions backwards.
 *
 * Only `head` is cleared between calls, and that is not an oversight. A chain
 * is only ever entered through `head`, and inserting a position writes its
 * `prev` in the same breath -- so every prev entry a walk can reach was
 * written during that same call. Clearing prev as well would be clearing
 * sixty-four kilobytes that nothing can read.
 *
 * The tables hold positions modulo the window, which is what keeps them at
 * two bytes an entry. An entry names the one position in the last window's
 * worth that has those low bits, so how far back it is follows from the
 * position asking: one subtraction and one mask. */
struct gzip_ctx {
    uint16_t *head;
    uint16_t *prev;

    /* A member written a piece at a time (gzip_stream_*): the last stretch of
     * the stream, matches looked for in it, made at the first stream; where
     * the finder has got to in it; and the bit writer, the checksum and the
     * length, which go on from one piece to the next. */
    buf           *win;  /* own, or the process's: see gzip_shared() */
    buf            own;
    size_t         taken; /* written and given to the stream */
    size_t         ran;   /* checksummed and looked at */
    size_t         pos, anchor;
    unsigned       rep;
    unsigned       shift;
    uint64_t       acc;
    unsigned       nbits;
    uint32_t       crc;
    uint64_t       total;
};

/* What a head holds that has no position: every byte 0xff, which is what the
 * clearing writes. */
static constexpr uint16_t DF_NIL = 0xffff;
static_assert(DF_NIL >= DF_WINDOW, "DF_NIL has to be a value no position in the window takes");

/* `shift` is thirty-two less the bits of hash this call uses. */
static inline unsigned hash4(uint32_t v, unsigned shift)
{
    return (v * 2654435761u) >> shift;
}

/* How many bytes at a and at b are the same, up to max. Thirty-two at a
 * step while they are -- a match in a body of records is a hundred and fifty
 * bytes on average, and every byte of it is looked at here -- then eight; the
 * first that differ are found in the word they are in. */
static inline unsigned same_bytes(const unsigned char *a, const unsigned char *b, unsigned max)
{
    unsigned l = 0;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    while (l + 32 <= max) {
        uint64_t x0 = load64(a + l) ^ load64(b + l);
        uint64_t x1 = load64(a + l + 8) ^ load64(b + l + 8);
        uint64_t x2 = load64(a + l + 16) ^ load64(b + l + 16);
        uint64_t x3 = load64(a + l + 24) ^ load64(b + l + 24);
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
        uint64_t x = load64(a + l) ^ load64(b + l);
        if (x)
            return l + ((unsigned)__builtin_ctzll(x) >> 3);
        l += 8;
    }
#endif
    while (l < max && a[l] == b[l])
        l++;
    return l;
}

/* `at` is where the bytes at position `pos` are. */
static inline void insert(uint16_t *head, uint16_t *prev, const unsigned char *at, size_t pos,
                          unsigned shift)
{
    unsigned h                  = hash4(load32(at), shift);
    prev[pos & (DF_WINDOW - 1)] = head[h];
    head[h]                     = (uint16_t)(pos & (DF_WINDOW - 1));
}

/* The match finder, over win[0..end): every position from ctx->pos up to
 * `limit` is looked at, and each match written with the literals before it. A
 * stream asks for less than all it has, keeping a longest match's worth back,
 * so that each position is looked at with as much ahead of it as one call over
 * the whole input would have given it; one call over the whole input asks for
 * everything.
 *
 * Positions are offsets into win[]. The tables keep them modulo the window,
 * and a stream's win[] begins at a multiple of the window -- see
 * stream_slide() -- so an offset has the low bits of the stream position it
 * stands for, which are all the tables hold, and nothing needs translating
 * when the window moves. A match reaches back at most the window, so win[]
 * need hold no more than the window before the first position looked at.
 *
 * Inlined into both callers, so that one call over a whole input -- its limit
 * at the end -- costs nothing for the stream it is not; and the bit writer,
 * the tables and where the finder is are locals for the loop's duration, so
 * that nothing of them goes back to memory per byte. */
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
        uint32_t here   = load32(AT(pos));
        unsigned best = 0, best_dist = 0;

        /* How far back the last match was. A body of records repeats itself
         * a record apart, so where one match ended the next is very often to
         * be had at the same distance: that is looked at first, and a match
         * found there that is as long as a match can be is taken without a
         * search. */
        if (rep && load32(AT(pos - rep)) == here) {
            best      = same_bytes(AT(pos), AT(pos - rep), maxlen);
            best_dist = rep;
        }

        unsigned h    = hash4(here, shift);
        uint16_t slot = head[h];
        if (best < maxlen) {
            unsigned last = 0;
            /* The bound, stated rather than relied upon. Every value in
             * these tables is a position masked into the window or
             * DF_NIL, so a slot at or past the window can only be the
             * empty one -- but that is an invariant this file keeps in
             * four places and declares in none, and the last line of
             * this loop indexes a heap array with it. */
            for (unsigned chain = 0; chain < DF_MAX_CHAIN && slot < DF_WINDOW; chain++) {
                /* 1 to DF_WINDOW back. A chain goes back in time; an entry
                 * that does not is one the window has since written over,
                 * and nothing behind it is this chain's any more. */
                unsigned dist = (((unsigned)pos - slot - 1u) & (DF_WINDOW - 1)) + 1u;
                if (dist <= last || dist > pos)
                    break;
                last                     = dist;
                const unsigned char *cand = AT(pos - dist);
                /* The four bytes that were hashed, and the byte that would
                 * make this candidate longer than the best so far: most
                 * fail on one of them, and failing there is two compares
                 * rather than a walk. */
                if (load32(cand) == here && cand[best] == AT(pos)[best]) {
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

        /* The match, begun as far back as it goes. It was found where the
         * chains had a position to offer, which inside an earlier long
         * match is one in DF_INSERT_STRIDE: the bytes before it that are
         * the same at the same distance are the match's too, and are
         * waiting as literals that have not been written. */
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

        /* The positions the match covers go into the chains -- see
         * DF_INSERT_LONG for which -- as far as there are four bytes
         * left to hash. */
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

/* ------------------------------------------------------------------ gzip -- */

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
    /* Neither is cleared here: a call clears the heads it is going to use,
     * and until then the tables are memory that has been asked for and not
     * touched. */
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

size_t gzip_max_compressed_len(size_t n)
{
    /* Nine bits a byte at worst, plus the ten-byte header, the eight-byte
     * trailer, the three-bit block header and a byte of flush slack. */
    return n + n / 8 + 32;
}

int gzip_compress(gzip_ctx *ctx, buf *out, const char *in, size_t n)
{
    if (!ctx)
        return -1;
    if (!g_tables_ready)
        tables_init();

    /* Room for the worst case, once: everything below writes into it without
     * asking again. */
    if (buf_reserve(out, gzip_max_compressed_len(n)) != 0)
        return -1;

    /* RFC 1952: magic, deflate, no flags, no mtime, no extra flags, unknown
     * operating system. Nothing here identifies the machine that wrote it,
     * which is one fewer thing leaving the node. */
    static const unsigned char HDR[10] = { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff };
    unsigned char *start = (unsigned char *)out->p + out->len;
    memcpy(start, HDR, sizeof(HDR));

    bitw w = { .out = start + sizeof(HDR) };

    /* One fixed-Huffman block for the whole input: BFINAL=1, BTYPE=01. */
    bw_put(&w, 1, 1);
    bw_put(&w, 1, 2);

    const unsigned char *p = (const unsigned char *)in;
    /* Where the literals not yet written begin (ctx->anchor). A literal is
     * written when the match behind it is known, because that match may turn
     * out to have begun before the place it was found at. */
    ctx->pos = ctx->anchor = 0;
    ctx->rep                = 0;
    if (n >= DF_MIN_MATCH) {
        /* As many heads as the input has bytes, up to all there are: a body
         * of three kilobytes neither clears nor spreads itself over the
         * table a megabyte needs.
         *
         * Every call starts from empty: a match naming a position in the
         * previous input would still be verified byte by byte against this
         * one and so could never be wrong, but it would be a chain walked for
         * nothing, and it would make one member's size depend on what was
         * compressed before it. */
        unsigned bits = DF_HASH_BITS_MIN;
        while (bits < DF_HASH_BITS && ((size_t)1 << bits) < n)
            bits++;
        const unsigned shift = 32u - bits;
        memset(ctx->head, 0xff, ((size_t)1 << bits) * sizeof(*ctx->head));
        df_find(ctx, &w, p, n, n, shift);
    }
    for (size_t i = ctx->anchor; i < n; i++)
        emit_literal(&w, p[i]);

    bw_put(&w, g_end_of_block & 0xffffffu, g_end_of_block >> 24);
    bw_flush(&w);

    uint32_t crc   = gzip_crc32(p, n);
    uint32_t isize = (uint32_t)(n & 0xffffffffu);
    for (int i = 0; i < 4; i++)
        *w.out++ = (unsigned char)(crc >> (8 * i));
    for (int i = 0; i < 4; i++)
        *w.out++ = (unsigned char)(isize >> (8 * i));

    out->len = (size_t)(w.out - (unsigned char *)out->p);
    return 0;
}

/* -------------------------------------------------------------- stream -- */

/* A stream's window is a buffer the input is written into -- copied there by
 * gzip_stream_feed(), or encoded there in the first place by a caller of
 * gzip_stream_room() -- and that the finder reads where it lies.
 *
 * It keeps at least the last DF_WINDOW of what it was given, which is as far
 * back as a match can name. Once the finder is DF_SLIDE_AT in, a slide drops
 * whole windows' worth (stream_slide), which keeps one to two of them: a slide
 * moves at most half what it makes room for, and the window holds a little
 * over DF_SLIDE_AT and what was written since the finder last ran -- inside
 * DF_STREAM_WIN while that is under two runs' worth, which is what
 * gzip_stream_feed() keeps it to. */
static constexpr size_t DF_STREAM_WIN = 4 * (size_t)DF_WINDOW;
static_assert(DF_STREAM_WIN <= STREAM_WINDOW_KEEP,
              "a window kept smaller than its working size is made again every stream");
static constexpr size_t DF_SLIDE_AT   = 3 * (size_t)DF_WINDOW;

/* What a stream keeps back from the finder until more has come or the stream
 * ends: a longest match's worth, so that a position is never looked at with
 * less ahead of it than it would have had in one call over everything. */
static constexpr size_t DF_LOOKAHEAD = DF_MAX_MATCH;

/* How much is gathered before the finder runs over it. A run is a call, a
 * reserve and a checksum begun, which at a document of a kilobyte a time
 * would be measurable against the compression. */
static constexpr size_t DF_RUN_EVERY = (size_t)DF_WINDOW / 4;

static_assert(DF_SLIDE_AT + DF_LOOKAHEAD + 2 * DF_RUN_EVERY <= DF_STREAM_WIN,
              "a stream fed through gzip_stream_feed() has to stay inside its window");

int gzip_stream_begin(gzip_ctx *ctx, buf *out, size_t hint)
{
    if (!ctx)
        return -1;
    if (!g_tables_ready)
        tables_init();
    /* Made at its working size once. One a document larger than that grew
     * is given back here, rather than kept for a size it may not see again. */
    buf_reset(ctx->win);
    if (ctx->win->cap > STREAM_WINDOW_KEEP)
        buf_free(ctx->win);
    if (buf_reserve(ctx->win, DF_STREAM_WIN) != 0)
        return -1;
    static const unsigned char HDR[10] = { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff };
    if (buf_append(out, HDR, sizeof(HDR)) != 0)
        return -1;
    /* One fixed-Huffman block for the whole member: BFINAL=1, BTYPE=01. */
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

/* Makes room by dropping what no match can name any more, in whole windows'
 * worth, so that what is kept still begins at a multiple of the window in the
 * stream (see df_find). Literals not yet written from before that point are
 * written first, so that nothing dropped is still owed. */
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

/* Everything taken, checksummed and counted, then looked at: up to a longest
 * match from its end, or with `final` all of it and the literals after the
 * last match; then a slide, when the finder is far enough in. */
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
        /* Room for every byte from the anchor on as a nine-bit literal -- a
         * match is never longer than the literals it stands for -- and for
         * the bits still waiting and the end of the block. */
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
    /* stream_run's and stream_slide's reserve: every byte not yet written as
     * a nine-bit literal, which the window bounds. */
    size_t m = n < DF_STREAM_WIN ? n : DF_STREAM_WIN;
    return m * 9 / 8 + 32;
}
