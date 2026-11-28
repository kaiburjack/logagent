/* test_tlscrypto.c -- what the build in third_party/ promises about the
 * cryptography under TLS.
 *
 * logagent_crypto_config.h tells the library that a buffer handed to it is
 * the caller's alone, and the library then works on that buffer rather than
 * on a copy of it. Mbed TLS protects and opens every record where it lies --
 * input and output are one pointer -- so the setting is only as good as each
 * cipher's ability to work in place. This holds every cipher a handshake can
 * select to that: both directions, at the lengths around a block boundary and
 * at a full record, against the same operation done from one buffer into
 * another. A vendored library that stopped keeping the promise would deliver
 * records the far side cannot read, and this is where that would show first. */
#include <string.h>

#include "suites.h"
#include "test.h"

#if LOGAGENT_HAVE_TLS
#include <psa/crypto.h>

#include "aesgcm.h"

/* A full TLS record, and room for a tag after it. */
static constexpr size_t RECORD = 16384;
static constexpr size_t ROOM   = RECORD + 64;

static const size_t LENGTHS[] = { 0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 1024, 4097, RECORD };

/* The thirteen bytes TLS 1.2 authenticates beside a record, and the five of
 * TLS 1.3: what matters here is only that there are some. */
static const unsigned char AAD[13] = { 0, 0, 0, 0, 0, 0, 0, 1, 23, 3, 3, 0x40, 0 };

static void fill(unsigned char *p, size_t n, unsigned seed)
{
    for (size_t i = 0; i < n; i++)
        p[i] = (unsigned char)(i * 131u + seed * 17u + (i >> 8));
}

static psa_key_id_t import_key(psa_key_type_t type, size_t bits, psa_algorithm_t alg)
{
    unsigned char key[32];
    fill(key, sizeof(key), 7);

    psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&at, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&at, alg);
    psa_set_key_type(&at, type);
    psa_set_key_bits(&at, bits);

    psa_key_id_t id = 0;
    CHECK(psa_import_key(&at, key, bits / 8, &id) == PSA_SUCCESS);
    return id;
}

/* One AEAD at one length: sealed from one buffer into another, then sealed
 * where it lies, then opened where it lies. The three must agree, and a
 * record changed on the way must not open. */
static void aead_in_place(psa_key_id_t key, psa_algorithm_t alg, size_t n)
{
    static unsigned char plain[RECORD], apart[ROOM], here[ROOM];
    unsigned char        nonce[12];
    size_t               apart_len = 0, here_len = 0, opened = 0;

    fill(plain, n, (unsigned)n);
    fill(nonce, sizeof(nonce), (unsigned)n + 1);

    CHECK(psa_aead_encrypt(key, alg, nonce, sizeof(nonce), AAD, sizeof(AAD), plain, n, apart,
                           sizeof(apart), &apart_len) == PSA_SUCCESS);
    CHECK(apart_len > n); /* the tag follows the text */

    memcpy(here, plain, n);
    CHECK(psa_aead_encrypt(key, alg, nonce, sizeof(nonce), AAD, sizeof(AAD), here, n, here,
                           sizeof(here), &here_len) == PSA_SUCCESS);
    CHECK_U64(here_len, apart_len);
    CHECK(memcmp(here, apart, apart_len) == 0);

    CHECK(psa_aead_decrypt(key, alg, nonce, sizeof(nonce), AAD, sizeof(AAD), here, here_len, here,
                           sizeof(here), &opened) == PSA_SUCCESS);
    CHECK_U64(opened, n);
    CHECK(memcmp(here, plain, n) == 0);

    /* One bit of what was sealed, changed: refused, in place as anywhere. */
    memcpy(here, apart, apart_len);
    here[apart_len / 2] ^= 0x20;
    CHECK(psa_aead_decrypt(key, alg, nonce, sizeof(nonce), AAD, sizeof(AAD), here, apart_len, here,
                           sizeof(here), &opened) == PSA_ERROR_INVALID_SIGNATURE);
}

static void aead_at_every_length(psa_key_type_t type, size_t bits, psa_algorithm_t alg)
{
    CHECK(psa_crypto_init() == PSA_SUCCESS);
    psa_key_id_t key = import_key(type, bits, alg);
    for (size_t i = 0; i < _Countof(LENGTHS); i++)
        aead_in_place(key, alg, LENGTHS[i]);
    CHECK(psa_destroy_key(key) == PSA_SUCCESS);
    /* And stopped, so that what the library allocated for itself is not left
     * for the leak checkers to find at exit. */
    mbedtls_psa_crypto_free();
}

/* TLS 1.3's three, and what TLS 1.2 calls the same ciphers. */
static void test_gcm_in_place(void)
{
    aead_at_every_length(PSA_KEY_TYPE_AES, 128, PSA_ALG_GCM);
    aead_at_every_length(PSA_KEY_TYPE_AES, 256, PSA_ALG_GCM);
}

static void test_chachapoly_in_place(void)
{
    aead_at_every_length(PSA_KEY_TYPE_CHACHA20, 256, PSA_ALG_CHACHA20_POLY1305);
}

/* CCM with its whole tag, and with the eight bytes the _CCM_8 suites keep. */
static void test_ccm_in_place(void)
{
    aead_at_every_length(PSA_KEY_TYPE_AES, 128, PSA_ALG_CCM);
    aead_at_every_length(PSA_KEY_TYPE_AES, 256, PSA_ALG_CCM);
    aead_at_every_length(PSA_KEY_TYPE_AES, 128, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, 8));
}

/* The CBC suites of TLS 1.2 go through the cipher interface instead, a
 * record at a time and in place like the rest: whole blocks, an explicit IV. */
static size_t cbc(psa_key_id_t key, bool encrypt, const unsigned char *iv, const unsigned char *in,
                  size_t n, unsigned char *out, size_t cap)
{
    psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
    size_t                 done = 0, last = 0;

    CHECK((encrypt ? psa_cipher_encrypt_setup(&op, key, PSA_ALG_CBC_NO_PADDING)
                   : psa_cipher_decrypt_setup(&op, key, PSA_ALG_CBC_NO_PADDING)) == PSA_SUCCESS);
    CHECK(psa_cipher_set_iv(&op, iv, 16) == PSA_SUCCESS);
    CHECK(psa_cipher_update(&op, in, n, out, cap, &done) == PSA_SUCCESS);
    CHECK(psa_cipher_finish(&op, out + done, cap - done, &last) == PSA_SUCCESS);
    return done + last;
}

static void test_cbc_in_place(void)
{
    static const size_t  BLOCKS[] = { 16, 32, 48, 1024, RECORD };
    static unsigned char plain[RECORD], apart[ROOM], here[ROOM];
    unsigned char        iv[16];

    CHECK(psa_crypto_init() == PSA_SUCCESS);
    for (size_t bits = 128; bits <= 256; bits += 128) {
        psa_key_id_t key = import_key(PSA_KEY_TYPE_AES, bits, PSA_ALG_CBC_NO_PADDING);
        for (size_t i = 0; i < _Countof(BLOCKS); i++) {
            size_t n = BLOCKS[i];
            fill(plain, n, (unsigned)(n + bits));
            fill(iv, sizeof(iv), (unsigned)n);

            CHECK_U64(cbc(key, true, iv, plain, n, apart, sizeof(apart)), n);

            memcpy(here, plain, n);
            CHECK_U64(cbc(key, true, iv, here, n, here, sizeof(here)), n);
            CHECK(memcmp(here, apart, n) == 0);
            CHECK(memcmp(here, plain, n) != 0); /* and it is not the text it was */

            CHECK_U64(cbc(key, false, iv, here, n, here, sizeof(here)), n);
            CHECK(memcmp(here, plain, n) == 0);
        }
        CHECK(psa_destroy_key(key) == PSA_SUCCESS);
    }
    mbedtls_psa_crypto_free();
}
/* ----------------------------------------- sealing by the processor's own -- */

static size_t unhex(const char *h, unsigned char *out)
{
    size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        for (int k = 0; k < 2; k++) {
            char c = h[2 * i + (size_t)k];
            v      = v * 16 + (unsigned)(c <= '9' ? c - '0' : c - 'a' + 10);
        }
        out[i] = (unsigned char)v;
    }
    return n;
}

/* The test cases of the GCM specification (McGrew and Viega, "The Galois/
 * Counter Mode of Operation", appendix B) that have a 96-bit nonce: 2 to 4
 * under a 128-bit key, 14 to 16 under a 256-bit one. */
static void test_gcm_vectors(void)
{
    static const char P[] = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
    static const char K[] = "feffe9928665731c6d6a8f9467308308";
    static const struct {
        const char *key, *nonce, *ad, *pt, *ct, *tag;
        size_t      pt_len;
    } V[] = {
        { "00000000000000000000000000000000", "000000000000000000000000", "",
          "00000000000000000000000000000000", "0388dace60b6a392f328c2b971b2fe78",
          "ab6e47d42cec13bdf53a67b21257bddf", 16 },
        { K, "cafebabefacedbaddecaf888", "", P,
          "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
          "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
          "4d5c2af327cd64a62cf35abd2ba6fab4", 64 },
        { K, "cafebabefacedbaddecaf888", "feedfacedeadbeeffeedfacedeadbeefabaddad2", P,
          "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
          "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
          "5bc94fbc3221a5db94fae95ae7121a47", 60 },
        { "0000000000000000000000000000000000000000000000000000000000000000",
          "000000000000000000000000", "", "00000000000000000000000000000000",
          "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919", 16 },
        { "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
          "cafebabefacedbaddecaf888", "", P,
          "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
          "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
          "b094dac5d93471bdec1a502270e3cc6c", 64 },
        { "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
          "cafebabefacedbaddecaf888", "feedfacedeadbeeffeedfacedeadbeefabaddad2", P,
          "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
          "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
          "76fc6ece0f4e1768cddf8853bb2d551b", 60 },
    };
    if (strcmp(aesgcm_method(), "none") == 0)
        return; /* nothing of ours to hold to them here */
    for (size_t i = 0; i < _Countof(V); i++) {
        unsigned char key[32], nonce[12], ad[32], pt[64], want[64], tag_want[16], out[64], tag[16];
        size_t        kl = unhex(V[i].key, key);
        unhex(V[i].nonce, nonce);
        size_t al = unhex(V[i].ad, ad);
        unhex(V[i].pt, pt);
        unhex(V[i].ct, want);
        unhex(V[i].tag, tag_want);
        CHECK(aesgcm_seal(key, kl, nonce, ad, al, pt, V[i].pt_len, out, tag));
        CHECK(memcmp(out, want, V[i].pt_len) == 0);
        CHECK(memcmp(tag, tag_want, 16) == 0);
        /* And where it lies. */
        CHECK(aesgcm_seal(key, kl, nonce, ad, al, pt, V[i].pt_len, pt, tag));
        CHECK(memcmp(pt, want, V[i].pt_len) == 0);
        CHECK(memcmp(tag, tag_want, 16) == 0);
    }
}

psa_status_t __real_mbedtls_psa_aead_encrypt(const psa_key_attributes_t *attributes,
                                             const uint8_t *key_buffer, size_t key_buffer_size,
                                             psa_algorithm_t alg, const uint8_t *nonce,
                                             size_t nonce_length, const uint8_t *additional_data,
                                             size_t additional_data_length,
                                             const uint8_t *plaintext, size_t plaintext_length,
                                             uint8_t *ciphertext, size_t ciphertext_size,
                                             size_t *ciphertext_length);

/* The library's own GCM is the oracle: every key length TLS uses, nonces and
 * additional data of every shape, texts of every length up to a few blocks
 * of four and then a record, sealed apart and in place -- the same bytes
 * from both, and the same tag. */
static void test_gcm_against_the_library(void)
{
    if (strcmp(aesgcm_method(), "none") == 0)
        return;
    CHECK(psa_crypto_init() == PSA_SUCCESS);
    static unsigned char pt[ROOM], ours[ROOM], theirs[ROOM];
    uint32_t             s = 99;
    int                  wrong = 0, cases = 0;
    for (unsigned round = 0; round < 600; round++) {
        size_t kl = round & 1 ? 32 : 16;
        size_t n  = round < 300 ? round : round < 590 ? (round * 37u) % 4200u : RECORD - round % 3;
        size_t al = (round * 7u) % 70u;
        unsigned char key[32] = { 0 }, nonce[12], ad[70];
        for (size_t i = 0; i < kl; i++)
            key[i] = (unsigned char)((s = s * 1103515245u + 12345u) >> 16);
        for (size_t i = 0; i < 12; i++)
            nonce[i] = (unsigned char)((s = s * 1103515245u + 12345u) >> 16);
        for (size_t i = 0; i < al; i++)
            ad[i] = (unsigned char)((s = s * 1103515245u + 12345u) >> 16);
        for (size_t i = 0; i < n; i++)
            pt[i] = (unsigned char)((s = s * 1103515245u + 12345u) >> 16);

        psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
        psa_set_key_type(&at, PSA_KEY_TYPE_AES);
        psa_set_key_bits(&at, kl * 8);
        psa_set_key_algorithm(&at, PSA_ALG_GCM);
        psa_set_key_usage_flags(&at, PSA_KEY_USAGE_ENCRYPT);
        size_t len = 0;
        CHECK(__real_mbedtls_psa_aead_encrypt(&at, key, kl, PSA_ALG_GCM, nonce, 12, ad, al, pt, n,
                                              theirs, sizeof(theirs), &len) == PSA_SUCCESS);
        CHECK_U64(len, n + 16);

        bool here = round % 3 == 0;
        if (here)
            memcpy(ours, pt, n);
        cases++;
        if (!aesgcm_seal(key, kl, nonce, ad, al, here ? ours : pt, n, ours, ours + n) ||
            memcmp(ours, theirs, n + 16) != 0)
            wrong++;
    }
    CHECK(cases == 600);
    CHECK_U64(wrong, 0);
    mbedtls_psa_crypto_free();
}

/* What a record goes through: psa_aead_encrypt() reaches aesgcm_seal() by the
 * link's redirect, and what it sealed the library opens. Under a key of a
 * length aesgcm.c does not take, or with a shortened tag, the library seals
 * as it always has. */
static void test_records_go_the_fast_way(void)
{
#if defined(__aarch64__)
    CHECK(strcmp(aesgcm_method(), "aese+pmull") == 0);
#elif defined(__x86_64__)
    CHECK(strcmp(aesgcm_method(), "aesni+pclmulqdq") == 0);
#endif
    CHECK(psa_crypto_init() == PSA_SUCCESS);
    static unsigned char plain[RECORD], sealed[ROOM], direct[ROOM];
    unsigned char        key[32], nonce[12];
    fill(key, sizeof(key), 7); /* import_key()'s */
    fill(nonce, sizeof(nonce), 3);
    fill(plain, RECORD, 5);
    for (size_t bits = 128; bits <= 256; bits += 128) {
        psa_key_id_t id     = import_key(PSA_KEY_TYPE_AES, bits, PSA_ALG_GCM);
        size_t       len    = 0, opened = 0;
        uint64_t     before = aesgcm_sealed();
        CHECK(psa_aead_encrypt(id, PSA_ALG_GCM, nonce, 12, AAD, sizeof(AAD), plain, RECORD, sealed,
                               sizeof(sealed), &len) == PSA_SUCCESS);
        CHECK_U64(len, RECORD + 16);
        /* Sealed here, not by the library: the bytes would be the same. */
        if (strcmp(aesgcm_method(), "none") != 0)
            CHECK_U64(aesgcm_sealed(), before + 1);
        if (strcmp(aesgcm_method(), "none") != 0) {
            CHECK(aesgcm_seal(key, bits / 8, nonce, AAD, sizeof(AAD), plain, RECORD, direct,
                              direct + RECORD));
            CHECK(memcmp(sealed, direct, RECORD + 16) == 0);
        }
        CHECK(psa_aead_decrypt(id, PSA_ALG_GCM, nonce, 12, AAD, sizeof(AAD), sealed, len, sealed,
                               sizeof(sealed), &opened) == PSA_SUCCESS);
        CHECK_U64(opened, RECORD);
        CHECK(memcmp(sealed, plain, RECORD) == 0);
        CHECK(psa_destroy_key(id) == PSA_SUCCESS);
    }
    /* A 192-bit key: the library's. */
    psa_key_id_t id     = import_key(PSA_KEY_TYPE_AES, 192, PSA_ALG_GCM);
    size_t       len    = 0, opened = 0;
    uint64_t     before = aesgcm_sealed();
    CHECK(psa_aead_encrypt(id, PSA_ALG_GCM, nonce, 12, AAD, sizeof(AAD), plain, 100, sealed,
                           sizeof(sealed), &len) == PSA_SUCCESS);
    CHECK_U64(aesgcm_sealed(), before);
    CHECK(psa_aead_decrypt(id, PSA_ALG_GCM, nonce, 12, AAD, sizeof(AAD), sealed, len, sealed,
                           sizeof(sealed), &opened) == PSA_SUCCESS);
    CHECK(opened == 100 && memcmp(sealed, plain, 100) == 0);
    CHECK(psa_destroy_key(id) == PSA_SUCCESS);
    unsigned char k192[24];
    fill(k192, sizeof(k192), 7);
    CHECK(!aesgcm_seal(k192, 24, nonce, AAD, sizeof(AAD), plain, 100, direct, direct + 100));
    mbedtls_psa_crypto_free();
}
#endif /* LOGAGENT_HAVE_TLS */

void suite_tlscrypto(void)
{
#if LOGAGENT_HAVE_TLS
    test_run("tlscrypto/gcm-vectors", test_gcm_vectors);
    test_run("tlscrypto/gcm-against-the-library", test_gcm_against_the_library);
    test_run("tlscrypto/records-go-the-fast-way", test_records_go_the_fast_way);
    test_run("tlscrypto/gcm-in-place", test_gcm_in_place);
    test_run("tlscrypto/chachapoly-in-place", test_chachapoly_in_place);
    test_run("tlscrypto/ccm-in-place", test_ccm_in_place);
    test_run("tlscrypto/cbc-in-place", test_cbc_in_place);
#endif
}
