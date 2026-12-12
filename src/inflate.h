/* inflate.h -- reading back a file the kubelet compressed.
 *
 * At each rotation the kubelet compresses the previous rotated log,
 * "0.log.<timestamp>", into "0.log.<timestamp>.gz" and deletes the plain
 * file. Whatever of it was not yet delivered -- the agent was down at that
 * moment, or behind and then stopped -- is then only in the compressed copy.
 * This decodes such a copy: a whole gzip file held in memory, any number of
 * members (RFC 1952), each a DEFLATE stream (RFC 1951) checked against its
 * CRC-32 and its length.
 *
 * Nothing about the input is trusted. The kubelet writes the container's own
 * output through Go's compress/gzip, and a power cut can leave the file short
 * or holding blocks of zeros: every code, length and distance is checked
 * before it is used, and a stream that breaks the rules ends the decoding
 * with what came before it already handed over.
 */
#ifndef LOGAGENT_INFLATE_H
#define LOGAGENT_INFLATE_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    GUNZIP_OK,        /* every member decoded, and its CRC-32 and length match */
    GUNZIP_STOPPED,   /* the caller's function asked to stop */
    GUNZIP_TRUNCATED, /* the input ends inside a member, or is empty */
    GUNZIP_CORRUPT,   /* not gzip, a code or distance the stream cannot have, or
                       * a member whose CRC-32 or length does not match */
    GUNZIP_NOMEM,
} gunzip_status;

/* Takes the output in order, in pieces of at most 64 KB. False stops the
 * decoding: gunzip() then returns GUNZIP_STOPPED. */
typedef bool gunzip_out(void *ud, const unsigned char *p, size_t n);

/* Decodes `in`, `n` bytes, and hands every byte of output to `out`. What
 * follows the last whole member and does not start another -- zeros a
 * filesystem put after the end, say -- is ignored, as gzip(1) does.
 *
 * Output is handed over as it is decoded and before the member's checks can
 * be made: on GUNZIP_TRUNCATED or GUNZIP_CORRUPT, what `out` had is what the
 * stream decoded to up to the fault, which is the file's bytes for as far as
 * the stream was whole. `produced`, when not null, is set to how many bytes
 * that was. About 70 KB is allocated for the call and freed before it
 * returns. */
gunzip_status gunzip(const void *in, size_t n, gunzip_out *out, void *ud, uint64_t *produced);

/* "ok", "stopped", "truncated", "corrupt", "out of memory". */
const char *gunzip_status_name(gunzip_status s);

#endif
