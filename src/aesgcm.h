/* aesgcm.h -- sealing a TLS record with AES-GCM, four blocks at a time.
 *
 * Every record the agent sends over TLS is sealed with AES-GCM: Google's
 * endpoints choose AES-256-GCM whatever order a client offers, and most
 * servers anywhere choose one of the two GCM suites. Mbed TLS seals a record
 * one sixteen-byte block at a time, through its generic cipher layer -- a
 * call into the block cipher, a call into the hash, each waiting on the one
 * before -- and on the agent's production path that was a third of its
 * instructions. Here the processor's own instructions do it, AES on four
 * counter blocks at once and the hash folded over four blocks with one
 * reduction: AESE and PMULL on arm64, AES-NI and PCLMULQDQ on x86-64, each
 * asked after at run time.
 *
 * Only sealing, and only what TLS uses -- a 96-bit nonce, a 128-bit tag, a
 * 128- or 256-bit key. Everything else is Mbed TLS's to do, as it was: see
 * conn.c, where records reach this. Records the agent receives are a server's
 * short answers, and are opened by the library.
 */
#ifndef LOGAGENT_AESGCM_H
#define LOGAGENT_AESGCM_H

#include <stddef.h>
#include <stdint.h>

/* Seals `len` bytes of `in` into `out`, which may be `in` itself, under the
 * key with the nonce and the additional data, and writes the tag. False when
 * this machine has neither way, or the key is neither 16 nor 32 bytes long:
 * nothing is written then, and the caller seals some other way. */
bool aesgcm_seal(const uint8_t *key, size_t key_len, const uint8_t nonce[12], const uint8_t *ad,
                 size_t ad_len, const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16]);

/* Which way aesgcm_seal() goes here: "aese+pmull", "aesni+pclmulqdq", or
 * "none" for a machine that seals with the library. */
const char *aesgcm_method(void);

/* How many times aesgcm_seal() has sealed something, for the tests. */
uint64_t aesgcm_sealed(void);

#endif /* LOGAGENT_AESGCM_H */
