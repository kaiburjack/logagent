/* The reference decoder for src/snappy.c; see snappy_ref.c. */
#ifndef LOGAGENT_TESTS_SNAPPY_REF_H
#define LOGAGENT_TESTS_SNAPPY_REF_H

#include <stddef.h>

#include "util.h"

/* Undoes what src/snappy.c did, decoded from the format description rather
 * than from that encoder. Returns false on anything malformed, including a
 * body whose declared length does not match what came out. */
bool snappy_ref_uncompress(const char *in, size_t n, buf *out);

#endif /* LOGAGENT_TESTS_SNAPPY_REF_H */
