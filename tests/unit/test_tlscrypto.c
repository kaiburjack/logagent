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
#endif /* LOGAGENT_HAVE_TLS */

void suite_tlscrypto(void)
{
#if LOGAGENT_HAVE_TLS
    test_run("tlscrypto/gcm-in-place", test_gcm_in_place);
    test_run("tlscrypto/chachapoly-in-place", test_chachapoly_in_place);
    test_run("tlscrypto/ccm-in-place", test_ccm_in_place);
    test_run("tlscrypto/cbc-in-place", test_cbc_in_place);
#endif
}
