/* nghttp2's HPACK coder, built to decode header fields as long as
 * H2_MAX_FIELD_BYTES (src/h2limits.h) instead of upstream's NGHTTP2_HD_MAX_NV.
 *
 * The vendored tree stays as released, so that upgrading it is replacing it;
 * the Makefile builds this file in place of lib/nghttp2_hd.c. The library's
 * header is read first, which sets its include guard: the include at the top
 * of nghttp2_hd.c then reads nothing, and the number defined here is the one
 * its decoder is compiled with. */
#include "h2limits.h"
#include "nghttp2_hd.h"

#ifndef NGHTTP2_HD_MAX_NV
#error "nghttp2 no longer calls its longest header field NGHTTP2_HD_MAX_NV: see this file"
#endif
#undef NGHTTP2_HD_MAX_NV
#define NGHTTP2_HD_MAX_NV H2_MAX_FIELD_BYTES

#include "nghttp2_hd.c"
