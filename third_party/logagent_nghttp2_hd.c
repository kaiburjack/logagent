#include "h2limits.h"
#include "nghttp2_hd.h"

#ifndef NGHTTP2_HD_MAX_NV
#error "nghttp2 no longer calls its longest header field NGHTTP2_HD_MAX_NV"
#endif
#undef NGHTTP2_HD_MAX_NV
#define NGHTTP2_HD_MAX_NV H2_MAX_FIELD_BYTES

#include "nghttp2_hd.c"
