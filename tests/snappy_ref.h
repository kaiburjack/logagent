#ifndef LOGAGENT_TESTS_SNAPPY_REF_H
#define LOGAGENT_TESTS_SNAPPY_REF_H

#include <stddef.h>

#include "util.h"

bool snappy_ref_uncompress(const char *in, size_t n, buf *out);

#endif
