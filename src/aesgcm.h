#ifndef LOGAGENT_AESGCM_H
#define LOGAGENT_AESGCM_H

#include <stddef.h>
#include <stdint.h>

bool aesgcm_seal(const uint8_t *key, size_t key_len, const uint8_t nonce[12], const uint8_t *ad,
                 size_t ad_len, const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16]);

const char *aesgcm_method(void);

uint64_t aesgcm_sealed(void);

#endif
