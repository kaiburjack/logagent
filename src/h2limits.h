/* h2limits.h -- the longest header field the agent's HTTP/2 decodes.
 *
 * A name or value as it arrives (Huffman decoding grows it up to 8/5). Used by
 * grpc.c's CONTINUATION limit and by nghttp2's decoder
 * (third_party/logagent_nghttp2_hd.c), so a macro C11 reads too. nghttp2's
 * default is 64 KiB, but a Cloud Logging response rejecting a thousand entries
 * quotes each in grpc-status-details-bin, and an unreadable response would
 * have its batch resent and rejected forever.
 */
#ifndef LOGAGENT_H2LIMITS_H
#define LOGAGENT_H2LIMITS_H

#define H2_MAX_FIELD_BYTES (1024 * 1024)

#endif
