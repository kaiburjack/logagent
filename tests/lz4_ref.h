/* The reference decoder for src/lz4.c; see lz4_ref.c. */
#ifndef LOGAGENT_TESTS_LZ4_REF_H
#define LOGAGENT_TESTS_LZ4_REF_H

#include <stddef.h>
#include <stdint.h>

#include "util.h"

/* Undoes what src/lz4.c did, decoded from lz4_Frame_format.md and
 * lz4_Block_format.md rather than from that encoder: one frame, every rule a
 * strict decoder holds a block to, and the descriptor's checksum and any
 * other the frame declares verified; blocks independent or linked, as the
 * descriptor says. Returns false on anything malformed. */
bool lz4_ref_uncompress(const char *in, size_t n, buf *out);

/* xxHash32, seed 0, of all of data[0..n): written here from the specification,
 * so the encoder's own short one is checked against something else. */
uint32_t lz4_ref_xxh32(const void *data, size_t n);

#endif /* LOGAGENT_TESTS_LZ4_REF_H */
