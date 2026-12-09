/* h2limits.h -- the longest header field the agent's HTTP/2 decodes.
 *
 * Name or value, counted as it arrives: a value Huffman-coded on the wire
 * decodes to up to 8/5 of it. One number in two builds -- h2.c's, which lets a
 * header block take as many CONTINUATION frames as one such field needs, and
 * nghttp2's decoder, which third_party/logagent_nghttp2_hd.c builds with it --
 * so a macro, in a header that C11 reads too.
 *
 * nghttp2's own is 64 KiB. A Cloud Logging answer that refuses entries names
 * each one in grpc-status-details-bin, and a thousand of them, quoting what
 * they refused, come to several times that. An answer with a field longer
 * than this cannot be read at all, which is no verdict: the batch goes again,
 * is refused again in the same words, and everything behind it waits.
 */
#ifndef LOGAGENT_H2LIMITS_H
#define LOGAGENT_H2LIMITS_H

#define H2_MAX_FIELD_BYTES (1024 * 1024)

#endif
