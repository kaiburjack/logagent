/* aesgcm.h -- sealing a TLS record with AES-GCM, four blocks at a time.
 *
 * Most servers, and all of Google's, choose a GCM suite. Mbed TLS seals one
 * 16-byte block at a time through its generic cipher layer, which costs a
 * third of the agent's instructions. Here the processor's instructions run
 * AES on four counter blocks at once and fold the hash over four blocks with
 * one reduction: AESE and PMULL on arm64, AES-NI and PCLMULQDQ on x86-64,
 * both detected at run time.
 *
 * Only sealing, and only what TLS uses: a 96-bit nonce, a 128-bit tag, a
 * 128- or 256-bit key. Mbed TLS does the rest (see conn.c) and opens the
 * short responses the agent receives. */
#ifndef LOGAGENT_AESGCM_H
#define LOGAGENT_AESGCM_H

#include <stddef.h>
#include <stdint.h>

/* Seals `len` bytes of `in` into `out` (may be `in`) and writes the tag.
 * False, writing nothing, when this machine has neither way or the key is
 * not 16 or 32 bytes; the caller then seals another way. */
bool aesgcm_seal(const uint8_t *key, size_t key_len, const uint8_t nonce[12], const uint8_t *ad,
                 size_t ad_len, const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16]);

/* Which way aesgcm_seal() goes here: "aese+pmull", "aesni+pclmulqdq", or
 * "none" for a machine that seals with the library. */
const char *aesgcm_method(void);

/* How many times aesgcm_seal() has sealed something, for the tests. */
uint64_t aesgcm_sealed(void);

#endif /* LOGAGENT_AESGCM_H */
