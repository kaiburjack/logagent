/* logagent_crypto_config.h -- what we keep of TF-PSA-Crypto, the cryptography
 * library Mbed TLS sits on. Its half of what logagent_mbedtls_config.h says
 * about TLS, and written the same way: a diff against the upstream default,
 * so that replacing the vendored tree is the whole of an upgrade and a new
 * default arrives as upstream set it.
 *
 * The agent is a TLS client and does no cryptography of its own. What goes
 * below is what no handshake with the apiserver, Google's APIs or a Loki
 * behind HTTPS can reach.
 */
#ifndef LOGAGENT_CRYPTO_CONFIG_H
#define LOGAGENT_CRYPTO_CONFIG_H

#include "psa/crypto_config.h"

/* Ciphers and modes no TLS 1.2 or 1.3 server in this decade will select. */
#undef PSA_WANT_KEY_TYPE_ARIA
#undef PSA_WANT_KEY_TYPE_CAMELLIA
#undef PSA_WANT_ALG_RIPEMD160
#undef PSA_WANT_ALG_CFB
#undef PSA_WANT_ALG_OFB
#undef MBEDTLS_NIST_KW_C

/* J-PAKE: a password-authenticated exchange nothing we talk to offers. */
#undef PSA_WANT_ALG_JPAKE
#undef PSA_WANT_ALG_TLS12_ECJPAKE_TO_PMS

/* Encrypted PKCS#5 private keys. The agent holds no private key at all. */
#undef MBEDTLS_PKCS5_C

/* Built-in self tests and their vectors. */
#undef MBEDTLS_SELF_TEST

/* The library is told that a buffer handed to it is the caller's alone.
 *
 * Without this, every call into the cryptography copies its input into a
 * buffer it allocates, writes its output into a second one, copies that back
 * and frees both: a defence for a caller on the far side of a trust boundary,
 * who could change the bytes while they are being read. There is no such
 * caller here. The agent is one process with one thread, and the only buffers
 * that reach the library are the TLS records Mbed TLS itself assembles.
 *
 * It is what the option's own description says it is for, and for a TLS
 * record it is two sixteen-kilobyte allocations and two copies of the record
 * per record sent or received -- on top of the one copy into the record
 * buffer, which stays. The records are encrypted in place, which each of the
 * built-in AEADs is written to do: GCM documents it, ChaCha20-Poly1305
 * authenticates the ciphertext before or after touching it as the direction
 * requires, and CCM decrypts through a block of its own. */
#define MBEDTLS_PSA_ASSUME_EXCLUSIVE_BUFFERS

/* Deliberately kept, and worth saying why:
 *
 *   MBEDTLS_FS_IO        a ca_file has to be readable from disk; the
 *                        apiserver's CA arrives as a projected file.
 *   SHA-1                still signs some intermediates in chains that are
 *                        otherwise perfectly current.
 *   finite-field DH      the RFC 7919 groups TLS 1.3 can negotiate. Nothing
 *                        we talk to needs them, but a Loki behind an unusual
 *                        proxy might, and the cost is a few kilobytes against
 *                        a failure mode that looks like a network problem.
 *   MBEDTLS_HAVE_TIME_DATE  without a clock, certificate expiry is not
 *                        checked at all.
 *
 *   the elliptic curves   all of them, including the Koblitz and Brainpool
 *                        families nothing on the public internet negotiates.
 *                        Dropping them is a small saving, set against a
 *                        failure that would look like an intermittent
 *                        network fault at some customer site.
 *
 *   the random generator  the library's own, seeded from the kernel. There
 *                        is no entropy or DRBG context for the agent to hold:
 *                        psa_crypto_init() in src/conn.c is the whole of it.
 */

#endif /* LOGAGENT_CRYPTO_CONFIG_H */
