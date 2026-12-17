#ifndef LOGAGENT_TESTS_LZ4_REF_H
#define LOGAGENT_TESTS_LZ4_REF_H

#include <stddef.h>
#include <stdint.h>

#include "util.h"

bool lz4_ref_uncompress(const char *in, size_t n, buf *out);

uint32_t lz4_ref_xxh32(const void *data, size_t n);

#endif
